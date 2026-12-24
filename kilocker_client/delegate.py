"""KiLocker client SDK: use a key you were granted, without ever holding it.

    kl = KiLocker("delegate.kilocker.com:443", client_id, client_secret)
    await kl.connect()
    conn = await kl.open("gr_...", "api.openai.com")
    resp = await conn.request("POST", "/v1/chat/completions",
                              [("Content-Type", "application/json")], body)
    print(resp.status, await resp.read())

The client opens the TCP connection to the provider itself and sends every
byte; KiLocker only takes part in the handshake, writes the request head
(with the key), and hands out per-record material for the body. Responses
are read here and never touch KiLocker.
"""
import asyncio
import base64
import binascii
import itertools
import os
import shutil
import ssl
import tempfile
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import __version__, meter, tickets, wire
from .net import keepalive
from .http1 import ResponseParser
from .servercheck import CheckError, default_roots, verify_handshake
from .tls import ResponseReader, app_aad, body_chunks, seal_body_record

CONNECT_TIMEOUT = 5.0       # seconds to reach KiLocker: TCP, TLS and WELCOME together; also check()'s limit


class KiLockerError(Exception):
    """code / phase as KiLocker reports them. use_id is set once KiLocker wrote the head
    (the use is in the ledger), so a platform can reconcile a failed call.
    fatal is False only for an ERROR frame in which KiLocker said so (it keeps its stream open);
    every other error, this client's own included, is fatal."""

    def __init__(self, code, message="", phase="before_head", retry_after=None, use_id=None, fatal=True):
        super().__init__(f"{code}: {message}" if message else code)
        self.code, self.phase, self.retry_after, self.use_id = code, phase, retry_after, use_id
        self.fatal = fatal


def load_app_key(path):
    """The app's Ed25519 private key from a PEM file (kilocker-sidecar --new-app-key writes one)."""
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    with open(path, "rb") as f:
        k = load_pem_private_key(f.read(), None)
    if not isinstance(k, Ed25519PrivateKey):
        raise ValueError(f"{path}: not an Ed25519 private key")
    return k


def new_app_key(path):
    """Write a new Ed25519 private key to `path` (mode 0600, never overwritten); returns the public key line
    to register in the KiLocker console: "ed25519:<base64url>"."""
    from cryptography.hazmat.primitives import serialization
    k = Ed25519PrivateKey.generate()
    pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return public_key_text(k)


def public_key_text(key):
    from cryptography.hazmat.primitives import serialization
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "ed25519:" + base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def app_proof_message(grant, host, challenge):
    """What the app signs on each provider connection: the custodian's fresh challenge, bound to
    the grant and the provider host."""
    return f"kilocker-app-proof/1|{grant}|{host}|".encode() + challenge


class KiLocker:
    def __init__(self, endpoint, client_id, client_secret=None, app_key=None, ca=None, server_hostname=None,
                 agent=f"kilocker-client/{__version__}", *, ticket=None, session_key=None, ca_bundle=None,
                 meter_ca=None, retain_dir=None):
        """App mode (the platform's own machine): client_secret + app_key (the app's Ed25519 private key, an
        Ed25519PrivateKey or the path of its PEM file); KiLocker writes a key only after the sidecar signs a fresh
        challenge with it on each provider connection.

        Ticket mode (an end user's machine): ticket (the path of a ticket file, or (ticket bytes, ticket_sig)) +
        session_key (Ed25519PrivateKey or PEM path); no client secret, no app key. Responses are decrypted by the
        ticket's meter and checked here afterwards.

        ca: roots for the KiLocker endpoint (development). ca_bundle: roots for the provider check (default the
        certifi store). meter_ca: roots for the meter (development). retain_dir: base of the private directory
        for kept server bytes (ticket mode)."""
        host, _, port = endpoint.rpartition(":")
        self.host, self.port = host, int(port)
        self.client_id = client_id
        self.ca, self.server_hostname, self.agent = ca, server_hostname or host, agent
        self.roots = ca_bundle or default_roots()
        self.ticket = None
        if ticket is not None:
            if client_secret is not None or app_key is not None:
                raise ValueError("ticket mode takes no client secret and no app key")
            if session_key is None:
                raise ValueError("ticket mode needs the session key")
            if isinstance(ticket, (str, os.PathLike)):
                self.ticket, self.ticket_bytes, self.ticket_sig = tickets.load_ticket_file(ticket)
            else:
                self.ticket_bytes, self.ticket_sig = ticket
                self.ticket = tickets.parse(self.ticket_bytes)
            if self.ticket.app != client_id:
                raise ValueError(f"the ticket is for app {self.ticket.app}, not {client_id}")
            self.tid = tickets.tid(self.ticket_bytes)
            self.session_key = (session_key if isinstance(session_key, Ed25519PrivateKey)
                                else tickets.load_session_key(session_key))
            self.client_secret = self.app_key = None
            mh, mp = self.ticket.meter_addr
            self.meter = meter.MeterLink(mh, mp, meter_ca)
            self.retain = tempfile.mkdtemp(prefix="c-", dir=meter.private_dir(retain_dir or meter.default_retain_base()))
            self.checks = meter.Checks()
            self._check_tasks = set()
        else:
            if not client_secret or app_key is None:
                raise ValueError("app mode needs the client secret and the app key")
            self.client_secret = client_secret
            self.app_key = app_key if isinstance(app_key, Ed25519PrivateKey) else load_app_key(app_key)
        self._ids = itertools.count(1, 2)
        self._queues = {}
        self._writer = None
        self._lock = asyncio.Lock()
        self._reader_task = None
        self._check_lock = asyncio.Lock()
        self.welcome = None

    @property
    def mode(self):
        return "ticket" if self.ticket else "app"

    async def connect(self, timeout=CONNECT_TIMEOUT):
        """Connect to KiLocker unless the link is up. The limit covers TCP, TLS and WELCOME together, and the wait
        for another caller's attempt; past it, TimeoutError."""
        try:
            await asyncio.wait_for(self._connect(), timeout)
        except TimeoutError as e:
            if e.errno is not None:     # the socket's own ETIMEDOUT, not this limit
                raise
            raise TimeoutError(f"no answer within {timeout:g} s") from None

    async def _connect(self):
        async with self._lock:
            if self._writer is not None and not self._writer.is_closing():
                return
            ctx = ssl.create_default_context(cafile=self.ca) if self.ca else ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            reader, writer = await asyncio.open_connection(self.host, self.port, ssl=ctx,
                                                           server_hostname=self.server_hostname)
            try:
                keepalive(writer)
                if self.ticket:
                    hello = {"v": 2, "client_id": self.client_id, "agent": self.agent, "mode": "ticket"}
                else:
                    hello = {"v": 2, "client_id": self.client_id, "client_secret": self.client_secret,
                             "agent": self.agent}
                writer.write(wire.encode(0, wire.HELLO, hello))
                await writer.drain()
                try:
                    sid, op, obj, _ = await wire.read_frame(reader)
                except asyncio.IncompleteReadError:
                    raise ConnectionError("the connection was closed before KiLocker answered") from None
                if op != wire.WELCOME:
                    raise KiLockerError(obj.get("code", "unauthorized"), obj.get("message", ""))
            except BaseException:       # also the time limit: nothing half-open is left behind
                writer.close()
                raise
            self.welcome = obj
            self._reader, self._writer = reader, writer
            self._reader_task = asyncio.create_task(self._read_loop(reader))

    async def check(self, timeout=CONNECT_TIMEOUT):
        """Is KiLocker reachable right now? Reconnects first if the link is down (as
        the next open() would), then makes a PING/PONG round trip on it. Returns None
        when up, else the reason. A link that does not answer in time is dropped, so
        the next use reconnects."""
        async with self._check_lock:
            q = self._queues[0] = asyncio.Queue()
            try:
                if self._writer is None:
                    await self.connect(timeout)
                await self.send(0, wire.PING, {})
                op, obj, _ = await asyncio.wait_for(q.get(), timeout)
                if op != wire.PONG:
                    return f"{obj.get('code', 'connection_lost')}: {obj.get('message', '')}"
                return None
            except asyncio.TimeoutError as e:
                if e.errno is not None:     # the socket's own ETIMEDOUT (keepalive): the link is dead
                    return f"cannot reach KiLocker at {self.host}:{self.port}: {e}"
                if self._writer is not None:
                    self._writer.transport.abort()
                return f"no answer from KiLocker at {self.host}:{self.port} within {timeout} s"
            except (OSError, ssl.SSLError, KiLockerError) as e:
                return f"cannot reach KiLocker at {self.host}:{self.port}: {e}"
            finally:
                self._queues.pop(0, None)

    async def _read_loop(self, reader):
        try:
            while True:
                sid, op, obj, payload = await wire.read_frame(reader)
                q = self._queues.get(sid)
                if q is not None:
                    q.put_nowait((op, obj, payload))
        except Exception as e:
            for q in self._queues.values():
                q.put_nowait((None, {"code": "connection_lost", "message": str(e)}, b""))
        finally:
            self._writer = None

    async def send(self, sid, op, obj=None, *parts):
        if self._writer is None:
            raise KiLockerError("connection_lost", "not connected to KiLocker")
        self._writer.write(wire.encode(sid, op, obj, *parts))
        await self._writer.drain()

    async def open(self, grant, host, port=443, connect_host=None):
        """Open a delegated connection to `host` (the provider) under `grant` (in ticket mode: the ticket's)."""
        if self.ticket and grant != self.ticket.grant:
            raise KiLockerError("grant_not_found", f"this machine's ticket is for {self.ticket.grant}, not {grant}")
        if self._writer is None:
            try:
                await self.connect()
            except (OSError, asyncio.TimeoutError, ssl.SSLError) as e:
                # KiLocker itself is unreachable: not the provider
                raise KiLockerError("connection_lost", f"cannot reach KiLocker at {self.host}:{self.port}: {e}")
        sid = next(self._ids)
        q = self._queues[sid] = asyncio.Queue()
        conn = DelegatedConnection(self, sid, q, grant, host)
        tcp = asyncio.create_task(asyncio.open_connection(connect_host or host, port))
        try:
            if self.ticket:
                await self.send(sid, wire.OPEN, {"host": host, "ticket": base64.b64encode(self.ticket_bytes).decode(),
                                                 "ticket_sig": base64.b64encode(self.ticket_sig).decode()})
            else:
                await self.send(sid, wire.OPEN, {"grant": grant, "host": host})
            hello = await conn._expect(wire.HS_OUT)
            try:
                challenge = base64.b64decode(hello[1]["challenge"], validate=True)
            except (KeyError, TypeError, ValueError, binascii.Error):
                raise KiLockerError("protocol_violation", "KiLocker sent no challenge for the app key")
            if self.ticket:
                msg = tickets.session_proof_message(self.tid, host, challenge)
                first = {"session_sig": base64.b64encode(self.session_key.sign(msg)).decode()}
            else:
                first = {"app_sig": base64.b64encode(self.app_key.sign(app_proof_message(grant, host, challenge))).decode()}
            try:
                conn._r, conn._w = await tcp
                keepalive(conn._w)
            except (OSError, asyncio.TimeoutError) as e:
                raise KiLockerError("provider_unreachable", f"cannot connect to {host}: {e}")
            conn._w.write(hello[2])
            await conn._w.drain()
            server_bytes = bytearray()      # every server byte up to READY: the client checks the server itself
            while True:
                data = await conn._r.read(65536)
                if not data:
                    raise KiLockerError("handshake_failed", "provider closed the connection during the handshake")
                server_bytes += data
                await self.send(sid, wire.HS_IN, first, data)
                first = {}
                op, obj, payload = await conn._expect(wire.HS_OUT, wire.READY)
                if op == wire.READY:
                    await self._ready(conn, host, hello[2], bytes(server_bytes), obj, payload)
                    return conn
        except BaseException:
            tcp.cancel()
            await conn.close()
            raise

    async def _ready(self, conn, host, client_hello, server_bytes, obj, payload):
        """Check the provider before sending the flight; then set up the response path."""
        try:
            flight, slot2, leftover = wire.split_parts(obj, payload)
        except (wire.WireError, TypeError, ValueError):
            raise KiLockerError("protocol_violation", "READY must carry flight, response key and leftover")
        try:
            hs_secret = base64.b64decode(obj["server_hs_secret"], validate=True)
        except (KeyError, TypeError, ValueError, binascii.Error):
            raise KiLockerError("cert_invalid", "cannot check the provider's certificate: KiLocker sent no "
                                "server_hs_secret in READY (the service is older than this client)")
        try:
            mine, info = verify_handshake(client_hello, server_bytes, hs_secret, obj.get("suite"), host, self.roots)
        except (CheckError, KeyError) as e:
            raise KiLockerError("cert_invalid", f"provider check failed: {e}")
        if mine != leftover:
            raise KiLockerError("cert_invalid", "READY leftover is not what followed the server Finished")
        conn.server_check = info
        conn.mode, conn.suite, conn.rx_seq, conn.conn_id = obj["mode"], obj["suite"], obj["rx_seq"], obj.get("conn")
        if self.ticket:
            if obj.get("rx") != "sealed" or not isinstance(conn.conn_id, str) or len(conn.conn_id) != 32:
                raise KiLockerError("protocol_violation", "ticket mode READY must carry a sealed response key and conn")
            await self._meter_open(conn, slot2, leftover)
        else:
            if obj.get("rx") != "secret":
                raise KiLockerError("protocol_violation", "app mode READY must carry the response key")
            conn._tls = ResponseReader(obj["suite"], slot2, obj["rx_seq"])
            conn._tls.feed(leftover)
        conn._w.write(flight)
        await conn._w.drain()

    async def _meter_open(self, conn, envelope, leftover):
        link = self.meter
        link.stream(conn.sid)
        conn._retained = meter.Retained(self.retain, f"{conn.sid}-{conn.conn_id}")
        conn._tls = meter.MeteredReader(link, conn.sid, conn._retained)
        try:
            await link.ask(conn.sid, wire.M_OPEN, {"ticket": base64.b64encode(self.ticket_bytes).decode(),
                                                   "conn": conn.conn_id}, envelope, expect=wire.M_OPEN)
            if leftover:
                await conn._tls.feed(leftover)
        except (meter.MeterError, OSError, ssl.SSLError, asyncio.TimeoutError) as e:
            conn._retained.discard()
            conn._retained = None
            link.forget(conn.sid)
            raise KiLockerError("meter_unavailable", f"the response meter {link.host}:{link.port} refused or is "
                                f"unreachable: {e}")

    def _start_check(self, conn, waiting=b""):
        """After CLOSE, in the background: the server bytes still waiting to the meter, M_END, then ask the meter
        for the key and compare. In the background so that closing never waits on the meter."""
        async def end_and_check():
            try:
                if waiting:
                    await conn._feed(waiting)
            except KiLockerError:
                pass
            finally:
                try:
                    await self.meter.send(conn.sid, wire.M_END, {})
                except Exception:
                    pass
            await meter.release_and_check(self.meter, conn.sid, conn.conn_id, conn.host, conn.suite, conn.rx_seq,
                                          conn._retained, self.checks)
        t = asyncio.ensure_future(end_and_check())
        self._check_tasks.add(t)
        t.add_done_callback(self._check_tasks.discard)

    async def wait_checks(self):
        """Wait for every running response check (tests, shutdown)."""
        while self.ticket and self._check_tasks:
            await asyncio.gather(*list(self._check_tasks), return_exceptions=True)

    def _forget(self, sid):
        self._queues.pop(sid, None)

    async def close(self):
        if self._writer is not None:
            self._writer.close()
        if self._reader_task:
            self._reader_task.cancel()
        if self.ticket:
            await self.meter.close()
            shutil.rmtree(self.retain, ignore_errors=True)


class Response:
    def __init__(self, conn, method, use_id):
        self.conn, self.use_id = conn, use_id
        self._parser = ResponseParser(method)
        self.status = self.reason = None
        self.headers, self.raw_head = [], b""
        self._pending = b""

    async def _read_head(self):
        while self._parser.head is None:
            if not await self._pull() and self._parser.head is None:
                raise KiLockerError("provider_closed", "provider closed before responding", phase="after_head",
                                    use_id=self.use_id)

    def _take(self):
        """Hand what has been decrypted so far to the HTTP parser; was there anything?"""
        took = False
        for pt in self.conn._tls.records():
            took = True
            head, body = self._parser.feed(pt)
            if head:
                self.status, self.reason, self.headers, self.raw_head = head
            self._pending += body
        return took

    async def _pull(self):
        """One step: hand on what the last read brought, or else read once more; returns False at EOF. A step
        that handed something on returns at once, so a head, or a piece of the body, reaches the caller when it
        arrives, not when the next piece does (until 0.5.0 it waited for the next read, so a head followed by a
        long silence arrived after the silence)."""
        c = self.conn
        took = self._take()
        if c._tls.closed:              # close_notify: nothing more will come
            self._parser.eof()
            return False
        if self._parser.done or took:
            return True
        data = await c._r.read(65536)
        if not data:
            self._parser.eof()
            return False
        await c._feed(data)
        return True

    async def raw_body(self):
        """Body bytes exactly as sent (chunked framing included), as they arrive."""
        while True:
            if self._pending:
                out, self._pending = self._pending, b""
                yield out
            if self._parser.done:
                break
            if not await self._pull() and not self._pending:
                break
        await self.conn._finished(self._parser)

    async def read(self):
        return b"".join([b async for b in self.raw_body()])


class DelegatedConnection:
    def __init__(self, kl, sid, queue, grant, host):
        self.kl, self.sid, self.q, self.grant, self.host = kl, sid, queue, grant, host
        self._r = self._w = self._tls = None
        self.mode = self.suite = self.rx_seq = self.conn_id = self.server_check = None
        self._retained = None
        self.busy = False
        self.reusable = True
        self.closed = False
        self.idle_since = time.monotonic()
        self.requests = 0

    async def _feed(self, data):
        """Server bytes read from the provider: decrypted here (app mode) or by the meter (ticket mode)."""
        if self._retained is None:
            self._tls.feed(data)
            return
        try:
            await self._tls.feed(data)
        except (meter.MeterError, OSError, ssl.SSLError, asyncio.TimeoutError) as e:
            self.reusable = False
            raise KiLockerError("meter_unavailable", f"response meter: {e}", phase="after_head")

    async def _expect(self, *ops):
        """The next frame on this stream, which must be one of `ops`. An ERROR from KiLocker is raised with its
        own `fatal`; a lost link (op None) and an unexpected frame are fatal. What an error means for the
        connection is decided in one place, _usable_after()."""
        op, obj, payload = await asyncio.wait_for(self.q.get(), 60)
        if op == wire.ERROR:
            raise KiLockerError(obj.get("code", "connection_lost"), obj.get("message", ""),
                                obj.get("phase", "before_head"), obj.get("retry_after"),
                                fatal=obj.get("fatal") is not False)
        if op is None:
            raise KiLockerError(obj["code"], obj["message"])
        if op not in ops:
            raise KiLockerError("protocol_violation", f"unexpected frame {wire.NAMES.get(op, op)}")
        return op, obj, payload

    def _usable_after(self, e, sent, use_id):
        """The one rule: may this connection carry another request after request() failed
        with `e`? `sent`: the REQUEST went to KiLocker. `use_id`: KiLocker's HEAD for it arrived here.

        A ticket with a permit key: only the meter's own refusal keeps the connection (no permit was issued, no
        REQUEST was sent). After that the meter holds an issued permit for this request alone and gives that
        request number again only to the identical request, so after any refusal from KiLocker the connection
        must not carry a different one.

        App mode, or a ticket without a permit key: a refusal that KiLocker marked not fatal, in answer to the
        REQUEST and before the head, keeps the connection. KiLocker left the stream open, wrote no head and moved
        no sequence number; this client sends the provider nothing for a request before its HEAD arrives. So the
        provider connection and the stream are where they were before the REQUEST.

        Everything else ends the connection: a fatal error, any error once the head was written, an unexpected
        frame, a lost link, a meter error."""
        if self.kl.ticket is not None and self.kl.ticket.permit_key:
            return e.code == "permit_refused" and not sent
        return not e.fatal and e.phase == "before_head" and use_id is None

    def stale(self):
        """Is this idle connection over — closed by the provider, or its stream ended by KiLocker?"""
        if self.closed or not self.reusable or self._r is None or self._r.at_eof():
            return True
        if not self.q.empty():
            # KiLocker says nothing about an idle stream except that it is over (an ERROR, or the link was lost).
            # Left unread, that frame would be taken for the answer to the next request (2026-11-23).
            return True
        if getattr(self._r, "_buffer", None):   # e.g. a close_notify waiting unread
            return True
        try:
            for _ in self._tls.records():
                return True          # unsolicited data: not reusable
        except Exception:
            return True
        return self._tls.closed or self._tls.peer_requested_update

    async def idle_ok(self):
        """May this pooled connection carry the next request? Server bytes that arrived while it was idle
        (session tickets right after the handshake) go through the reader first; then stale() decides on what
        they were: application data, a close or a key update mean no."""
        if self.closed or not self.reusable or self._r is None:
            return False
        waiting = len(getattr(self._r, "_buffer", b""))
        if waiting:
            try:
                await self._feed(await self._r.read(waiting))
            except (KiLockerError, OSError):    # a reset after the bytes: close() still hands them to the meter
                return False
        return not self.stale()

    async def _permit(self, method, path, body_length):
        """A ticket with a permit_key: ask the meter for this request's permit (M_PERMIT on this connection's
        meter stream). k counts the heads KiLocker wrote on this connection, so a permit whose head was not
        written is asked for again with the same k."""
        link = self.kl.meter
        try:
            obj, _ = await link.ask(self.sid, wire.M_PERMIT, {
                "k": self.requests + 1, "host": self.host, "method": method, "path": path,
                "body_length": body_length}, expect=wire.M_PERMIT)
            permit = obj.get("permit")
            if not isinstance(permit, str) or len(base64.b64decode(permit, validate=True)) != 64:
                raise meter.MeterError("protocol_violation", "bad M_PERMIT")
            return permit
        except meter.MeterError as e:
            if e.code == "permit_refused":
                raise KiLockerError("permit_refused", f"the meter {link.host}:{link.port} gave no permit for this "
                                    f"request: {e.message}")
            raise KiLockerError("meter_unavailable", f"response meter: {e}")
        except (OSError, ssl.SSLError, asyncio.TimeoutError, ValueError) as e:
            raise KiLockerError("meter_unavailable", f"the response meter {link.host}:{link.port} is unreachable "
                                f"or answered wrongly: {e!r}")

    async def request(self, method, path, headers=(), body=b"", request_id=None, attempt=1, keep_alive=True,
                      head_timeout=None, give_up=None):
        """Send one request; returns the Response once its head arrived. head_timeout
        bounds the wait for the provider's response head (KiLockerError
        provider_timeout, phase after_head). After an error the connection either stays usable for the next
        request (`reusable`) or is over: _usable_after() is the rule. In short: without permits, a refusal KiLocker
        marked not fatal before the head (rate_limited, method_not_allowed, ...) keeps it; on a ticket with a
        permit key only the meter's own permit_refused does. `give_up()`, asked right before the REQUEST goes to
        KiLocker: True ends the request there (KiLockerError client_gone; nothing was sent)."""
        if self.busy or not self.reusable:
            raise KiLockerError("protocol_violation", "connection not available")
        self.busy = True
        use_id, sent = None, False
        try:
            req = {"method": method, "path": path, "headers": [list(h) for h in headers], "body_length": len(body),
                   "request_id": request_id, "attempt": attempt, "keep_alive": keep_alive}
            if self.kl.ticket is not None and self.kl.ticket.permit_key:
                req["permit"] = await self._permit(method, path, len(body))
            if give_up is not None and give_up():
                raise KiLockerError("client_gone", "the local client left before the request was sent")
            sent = True
            await self.kl.send(self.sid, wire.REQUEST, req)
            _, head, records = await self._expect(wire.HEAD)
            use_id = head["use_id"]
            self.requests += 1
            self.dropped_headers = head.get("dropped_headers", [])
            self._w.write(records)
            chunks = body_chunks(body)
            seq, i = head["body_seq"], 0
            while i < len(chunks):
                if i:
                    await self.kl.send(self.sid, wire.MORE, {"seq": seq + i})
                _, ks, payload = await self._expect(wire.KEYSTREAM)
                lens = ks["lengths"]
                total = sum(lens)
                stream, otks = payload[:total], payload[total:]
                off, cts, wire_out = 0, [], []
                for j, n in enumerate(lens):
                    otk = otks[32 * j:32 * j + 32] if self.mode == "onetime_key" else None
                    ct, rec = seal_body_record(chunks[i + j], stream[off:off + n], otk)
                    off += n
                    cts.append(ct)
                    wire_out.append(rec)
                if self.mode == "tag":
                    await self.kl.send(self.sid, wire.TAG, {"seq": seq + i, "lengths": lens}, *cts)
                    _, _, tags = await self._expect(wire.TAGS)
                    wire_out = [app_aad(len(ct) + 16) + ct + tags[16 * k:16 * k + 16] for k, ct in enumerate(cts)]
                self._w.write(b"".join(wire_out))
                await self._w.drain()
                i += len(lens)
            await self._w.drain()
            self._keep_alive = keep_alive
            resp = Response(self, method, use_id)
            try:
                await asyncio.wait_for(resp._read_head(), head_timeout)
            except asyncio.TimeoutError as e:
                if e.errno is not None:     # the socket's ETIMEDOUT (keepalive found the path dead), not ours
                    raise
                raise KiLockerError("provider_timeout", f"no response head from {self.host} within {head_timeout} s",
                                    phase="after_head", use_id=use_id)
            return resp
        except KiLockerError as e:
            if not self._usable_after(e, sent, use_id):
                self.reusable = False
            self.busy = False
            if use_id and e.use_id is None:
                e.use_id = use_id
            raise
        except OSError as e:
            self.reusable = False
            self.busy = False
            if use_id is None:              # before the head: the link to KiLocker (or the meter) failed
                raise KiLockerError("connection_lost", f"connection to KiLocker failed: {e}", phase="before_head")
            raise KiLockerError("provider_closed", f"connection to {self.host} failed: {e}", phase="after_head",
                                use_id=use_id)
        except BaseException:
            self.reusable = False
            self.busy = False
            raise

    async def _finished(self, parser):
        if not self.busy:
            return
        self.busy = False
        try:
            await self.kl.send(self.sid, wire.DONE, {"outcome": "complete" if parser.done else "aborted"})
        except KiLockerError:
            self.reusable = False
        if not (parser.done and parser.keep_alive and self._keep_alive) or self._tls.peer_requested_update:
            self.reusable = False
            await self.close()
        self.idle_since = time.monotonic()

    async def close(self):
        if self.closed:
            return
        self.closed = True
        self.reusable = False
        try:
            await self.kl.send(self.sid, wire.CLOSE, {})
        except Exception:
            pass
        self.kl._forget(self.sid)
        if self._retained is not None:      # ticket mode: tell the meter, then check it, in the background
            # Every server byte read goes to the meter before M_END, also what arrived while the connection sat
            # idle (a provider's close_notify on a connection that ages out of a pool), so the meter can tell a
            # provider's close from a withheld response. Taken from the reader's buffer
            # directly: read() would raise a reset that came after them and lose them. Also after a meter exchange
            # that was cut off: the meter takes M_DATA in order whatever this side read of its answers, and an
            # answer left unread only ends this side's check as "not checked" (M_RELEASE then gets an M_PLAIN).
            waiting = b""
            buf = getattr(self._r, "_buffer", None)
            if buf and not self._tls.closed:
                waiting = bytes(buf)
                buf.clear()
            self.kl._start_check(self, waiting)
        if self._w is not None:
            try:
                self._w.close()
            except Exception:
                pass
