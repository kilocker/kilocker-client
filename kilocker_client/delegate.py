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
import contextlib
import itertools
import os
import re
import shutil
import ssl
import struct
import tempfile
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import __version__, channel, meter, tickets, wire
from .net import NotPublic, OneAttempt, connect_any, connect_public, drop, keepalive, unconfirmed
from .http1 import ResponseParser
from .servercheck import CheckError, check_client_hello, default_roots, verify_handshake
from .tls import ResponseReader, TLSAlert, app_aad, body_chunks, seal_body_record

CONNECT_TIMEOUT = 5.0       # seconds to reach KiLocker: TCP, TLS and WELCOME together; also check()'s limit
# Seconds a provider has until a connection to it is up: its name, TCP and its part of the TLS handshake together. KiLocker's own
# part does not count (reply() and _watch() have limits for that): beside a large body on a slow line its frames take a while.
OPEN_TIMEOUT = 20.0
REPLY_TIMEOUT = 60.0        # seconds KiLocker has for one answer on a stream; it takes milliseconds
# Seconds without a single byte from KiLocker, while something is waited for, after which the link is dead (KiLocker._watch).
# While more than LARGE bytes of request bodies are on their way up (TAG frames, for providers that speak only AES-GCM),
# SEND_STALL: on a slow line that is what they take, and nothing can come back before.
SILENCE, LARGE = 15.0, 64 * 1024
SEND_STALL = 60.0           # seconds the other side may take nothing at all of what is sent
TAG_RECORDS = 16            # of a body in one TAG frame (256 KiB), so that on a slow line the answers come one by one
MAX_SERVER_HANDSHAKE = 256 * 1024       # bytes a provider may send before its handshake is done; real ones send 3 to 10 KiB
# What a provider's bytes can raise here when they are no TLS record or no HTTP response.
_NOT_AN_ANSWER = (TLSAlert, InvalidTag, ValueError, IndexError, struct.error)


_WORD, _USE_ID = re.compile(r"[a-z0-9_]{1,64}"), re.compile(r"use_[A-Za-z0-9_-]{1,64}")


class KiLockerError(Exception):
    """code / phase as KiLocker reports them. use_id is set once KiLocker wrote the head
    (the use is in the ledger), so a platform can reconcile a failed call.
    fatal is False only for an ERROR frame in which KiLocker said so (it keeps its stream open);
    every other error, this client's own included, is fatal.
    What KiLocker or a meter says here goes on into the head of an answer (sidecar): a code is one word, a time a number."""

    def __init__(self, code, message="", phase="before_head", retry_after=None, use_id=None, fatal=True):
        code = code if isinstance(code, str) and _WORD.fullmatch(code) else "protocol_violation"
        retry_after = retry_after if type(retry_after) is int and retry_after > 0 else None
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


def app_proof_message(grant, host, challenge, client_key=None):
    """What the app signs on each provider connection: the custodian's fresh challenge, bound to
    the grant and the provider host, and the key this client made for the connection (channel.py; None:
    this KiLocker has no channel yet)."""
    if client_key is None:
        return f"kilocker-app-proof/1|{grant}|{host}|".encode() + challenge
    return f"kilocker-app-proof/2|{grant}|{host}|".encode() + challenge + client_key


def mode_of(suite):
    """How a body's records are made: with a one-time key for each (ChaCha20-Poly1305), or with tags asked for (AES-GCM)."""
    return "onetime_key" if suite == "TLS_CHACHA20_POLY1305_SHA256" else "tag"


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
        self._writer = self._pulse = None
        self._waits, self._since, self._watcher = 0, 0.0, None      # how many wait for KiLocker, since when, and _watch()
        self._rising = {}               # stream -> bytes of its body that are on their way to KiLocker
        self._attempt, self._tls = OneAttempt(self._connect), None
        self._reader_task = None
        self._check_lock = asyncio.Lock()
        self.welcome = None

    @property
    def mode(self):
        return "ticket" if self.ticket else "app"

    async def connect(self, timeout=CONNECT_TIMEOUT):
        """Connect to KiLocker unless the link is up: one attempt for everybody who needs it. `timeout`: how long this caller
        waits; past it, TimeoutError."""
        if not self.linked:
            await self._attempt.wait(timeout)

    async def _connect(self):
        """One attempt: TCP, TLS and WELCOME within CONNECT_TIMEOUT."""
        if self._tls is None:           # it takes a while to read the roots: once, not for every call while KiLocker is away
            self._tls = ssl.create_default_context(cafile=self.ca)
            self._tls.minimum_version = ssl.TLSVersion.TLSv1_3
        async with asyncio.timeout(CONNECT_TIMEOUT):
            reader, writer = await asyncio.open_connection(self.host, self.port, ssl=self._tls,
                                                           server_hostname=self.server_hostname)
            try:
                keepalive(writer)
                if self.ticket:
                    hello = {"v": 2, "client_id": self.client_id, "agent": self.agent, "channels": [channel.VERSION],
                             "mode": "ticket"}
                else:
                    hello = {"v": 2, "client_id": self.client_id, "client_secret": self.client_secret,
                             "agent": self.agent, "channels": [channel.VERSION]}
                writer.write(wire.encode(0, wire.HELLO, hello))
                await writer.drain()
                try:
                    sid, op, obj, _ = await wire.read_frame(reader)
                except asyncio.IncompleteReadError:
                    raise ConnectionError("the connection was closed before KiLocker answered") from None
                if op != wire.WELCOME:
                    raise KiLockerError(obj.get("code", "unauthorized"), obj.get("message", ""), retry_after=obj.get("retry_after"))
                if obj.get("channel") not in (None, channel.VERSION):
                    raise KiLockerError("protocol_violation", "KiLocker named a channel this client does not know")
            except BaseException:       # also the time limit: nothing half-open is left behind
                writer.close()
                raise
        self.welcome = obj
        self._writer, self._pulse = writer, wire.Pulse(reader)
        self._reader_task = asyncio.create_task(self._read_loop(self._pulse, writer))

    @property
    def linked(self):
        return self._writer is not None and not self._writer.is_closing()

    async def up(self):
        """Connect to KiLocker unless the link is up. That it cannot be reached is nobody else's fault: connection_lost."""
        if not self.linked:
            try:
                await self.connect()
            except (OSError, ssl.SSLError) as e:
                raise KiLockerError("connection_lost", f"cannot reach KiLocker at {self.host}:{self.port}: {e}") from None

    async def check(self, timeout=CONNECT_TIMEOUT):
        """Is KiLocker reachable right now? Reconnects first if the link is down (as
        the next open() would), then makes a PING/PONG round trip on it. Returns None
        when up, else the reason. That a link is dead is not for this to say but for _watch(): others may be waiting on it,
        and theirs is the longer limit."""
        async with self._check_lock:
            q = self._queues[0] = asyncio.Queue()
            try:
                await self.connect(timeout)
                with self._waiting():
                    asked, pulse = time.monotonic(), self._pulse
                    self._ping()
                    try:
                        async with asyncio.timeout(timeout):
                            op, obj, _ = await q.get()
                    except TimeoutError:
                        if pulse.at >= asked:       # it is there, and busy with something else on a slow line
                            return None
                        return f"no answer from KiLocker at {self.host}:{self.port} within {timeout} s"
                if op != wire.PONG:
                    return f"{obj.get('code', 'connection_lost')}: {obj.get('message', '')}"
                return None
            except (OSError, ssl.SSLError, KiLockerError) as e:
                return f"cannot reach KiLocker at {self.host}:{self.port}: {e}"
            finally:
                self._queues.pop(0, None)

    async def _read_loop(self, pulse, writer):
        why = "this client closed the link to KiLocker"
        try:
            while True:
                sid, op, obj, payload = await wire.read_frame(pulse)
                q = self._queues.get(sid)
                if q is not None:
                    q.put_nowait((op, obj, payload))
        except asyncio.IncompleteReadError:
            why = pulse.why or "KiLocker closed the link"
        except Exception as e:
            why = pulse.why or f"the link to KiLocker broke: {e}"
        finally:
            if self._writer is writer:
                self._writer = None
            for q in self._queues.values():
                q.put_nowait((None, {"code": "connection_lost", "message": why}, b""))

    def tell(self, sid, op, obj=None, *parts):
        """Write a frame behind those that are there, and do not wait for it to go out."""
        if not self.linked:
            raise KiLockerError("connection_lost", "not connected to KiLocker")
        self._writer.write(wire.encode(sid, op, obj, *parts))

    def _ping(self):
        self.tell(0, wire.PING)
        self._pulse.asked = time.monotonic()

    async def send(self, sid, op, obj=None, *parts):
        self.tell(sid, op, obj, *parts)
        pulse, writer = self._pulse, self._writer
        with self._waiting():
            try:
                await writer.drain()
            except OSError as e:
                raise KiLockerError("connection_lost", pulse.why or f"the link to KiLocker broke: {e}") from None

    async def reply(self, q):
        """The next frame on a stream. A link that lives stays, whatever one of its streams does."""
        if not q.empty():
            return q.get_nowait()
        with self._waiting():
            try:
                async with asyncio.timeout(REPLY_TIMEOUT):      # not wait_for(): on Python 3.11 that can swallow a cancellation
                    return await q.get()
            except TimeoutError:
                raise KiLockerError("connection_lost", f"no answer from KiLocker within {REPLY_TIMEOUT:g} s") from None

    @property
    def _large(self):
        return sum(self._rising.values()) > LARGE

    @contextlib.contextmanager
    def _waiting(self):
        """Around whatever waits for an answer from KiLocker. _watch() looks whether it is there. The silence counts from when the
        first of them began to wait; who comes later does not start it anew, also when the others have left meanwhile."""
        if not self._waits and not self._unanswered:
            self._since = time.monotonic()
        self._waits += 1
        if self._watcher is None:
            self._watcher = asyncio.create_task(self._watch())
        try:
            yield
        finally:
            self._waits -= 1

    @property
    def _unanswered(self):
        """Has KiLocker been asked something, and not a byte has come since? Who asks and soon leaves has asked all the same."""
        return self.linked and self._pulse.at < max(self._since, self._pulse.asked)

    async def _watch(self):
        """KiLocker answers in milliseconds. When not a byte comes in for a moment (SILENCE / 15), it is asked whether it is there
        (PING). When none has come by the end of SILENCE, the link is dead without having been closed: a machine that is gone, a
        firewall that forgot the flow. Then it is dropped. So everybody who waits on it is told at once, and the next call
        makes a new link. An answer that takes long is no reason, nor is a line on which everything takes long."""
        try:
            while self._waits or self._unanswered:
                await asyncio.sleep(SILENCE / 30)
                if not self.linked or not (self._waits or self._unanswered):
                    continue
                pulse, limit = self._pulse, SEND_STALL if self._large else SILENCE
                quiet = time.monotonic() - max(pulse.at, self._since)
                if quiet >= limit:
                    pulse.why = f"no answer from KiLocker at {self.host}:{self.port} for {limit:g} s"
                    self._writer.transport.abort()
                elif quiet >= SILENCE / 15 and pulse.asked <= pulse.at:
                    self._ping()
        finally:
            self._watcher = None

    async def open(self, grant, host, port=443, connect_host=None, waited=0.0, ahead=False):
        """Open a delegated connection to `host` (the provider) under `grant` (in ticket mode: the ticket's).
        `connect_host`: connect there instead of looking `host` up. Without it, app mode (the platform's machine)
        connects to public addresses only (net.connect_public); an end user's machine is not held to that, since VPN
        software there may answer every name with a private address of its own. `waited`: how much of OPEN_TIMEOUT the caller
        has used already, in a line for this provider. `ahead`: nobody has asked for anything yet; if the grant or the ticket is over
        by now, or at its limit, the refusal does not go into the key owner's record."""
        if self.ticket and grant != self.ticket.grant:
            raise KiLockerError("grant_not_found", f"this machine's ticket is for {self.ticket.grant}, not {grant}")
        await self.up()
        sid = next(self._ids)
        q = self._queues[sid] = asyncio.Queue()
        conn = DelegatedConnection(self, sid, q, grant, host)
        tcp = asyncio.create_task(
            connect_public(host, port) if self.ticket is None and connect_host is None
            else connect_any(connect_host or host, port))
        try:
            async with asyncio.timeout(max(0, OPEN_TIMEOUT - waited)) as limit:
                return await self._open(conn, tcp, grant, host, limit, {"ahead": True} if ahead else {})
        except TimeoutError:
            code, why = ("provider_unreachable", f"cannot connect to {host}: no answer") if conn._w is None else \
                ("handshake_failed", f"{host} did not finish the TLS handshake")
            await self._undo(conn, tcp)
            raise KiLockerError(code, f"{why} within {OPEN_TIMEOUT:g} s") from None
        except BaseException:
            await self._undo(conn, tcp)
            raise

    @staticmethod
    async def _undo(conn, tcp):
        if conn._w is None:             # it may be connected by now, or in a moment
            tcp.add_done_callback(drop)
            tcp.cancel()
        await conn.close()

    @staticmethod
    @contextlib.contextmanager
    def _not_the_provider(limit):
        """While KiLocker or the meter is waited for, the provider's time (`limit`, a running asyncio.timeout) stands still."""
        clock = asyncio.get_running_loop().time
        left = limit.when() - clock()
        limit.reschedule(None)
        try:
            yield
        finally:
            limit.reschedule(clock() + left)

    async def _open(self, conn, tcp, grant, host, limit, more):
        """The steps of open(); `more` goes into OPEN."""
        sid = conn.sid
        with self._not_the_provider(limit):
            if self.ticket:
                await self.send(sid, wire.OPEN, {"host": host, "ticket": base64.b64encode(self.ticket_bytes).decode(),
                                                 "ticket_sig": base64.b64encode(self.ticket_sig).decode(), **more})
            else:
                await self.send(sid, wire.OPEN, {"grant": grant, "host": host, **more})
            hello = await conn._expect(wire.HS_OUT)
        try:
            challenge = base64.b64decode(hello[1]["challenge"], validate=True)
        except (KeyError, TypeError, ValueError, binascii.Error):
            raise KiLockerError("protocol_violation", "KiLocker sent no challenge for the app key")
        try:
            check_client_hello(hello[2], host)
        except CheckError as e:
            raise KiLockerError("protocol_violation", f"what KiLocker sent to open the connection with is not sent on: {e}")
        first = {}
        if self.welcome.get("channel"):
            conn._private, public = channel.new_key()
            first["key"] = base64.b64encode(public).decode()
        else:
            public = None
        if self.ticket:
            msg = tickets.session_proof_message(self.tid, host, challenge, public)
            first["session_sig"] = base64.b64encode(self.session_key.sign(msg)).decode()
        else:
            first["app_sig"] = base64.b64encode(self.app_key.sign(app_proof_message(grant, host, challenge, public))).decode()
        try:
            conn._r, conn._w = await tcp
        except (OSError, asyncio.TimeoutError) as e:
            how = "; if that is meant, name where to connect (kilocker-sidecar --connect HOST=ADDR:PORT)" \
                if isinstance(e, NotPublic) else ""
            raise KiLockerError("provider_unreachable", f"cannot connect to {host}: {e}{how}")
        keepalive(conn._w)
        server_bytes = bytearray()          # every server byte up to READY: the client checks the server itself
        out = hello[2]
        while True:
            try:
                if out:
                    conn._w.write(out)
                    await conn._w.drain()
                data = await conn._r.read(65536)
            except OSError as e:
                raise KiLockerError("handshake_failed", f"the connection to {host} broke during the TLS handshake: {e}")
            if not data:
                raise KiLockerError("handshake_failed", "provider closed the connection during the handshake")
            out = b""
            server_bytes += data
            if len(server_bytes) > MAX_SERVER_HANDSHAKE:
                raise KiLockerError("handshake_failed", f"{host} sent {len(server_bytes)} bytes without an end of the TLS handshake")
            with self._not_the_provider(limit):
                await self.send(sid, wire.HS_IN, first, data)
                first = {}
                op, obj, payload = await conn._expect(wire.HS_OUT, wire.READY)
                if op == wire.READY:
                    flight = await self._ready(conn, grant, host, hello[2], bytes(server_bytes), obj, payload)
            if op == wire.READY:
                try:
                    conn._w.write(flight)
                    await conn._w.drain()
                except OSError as e:
                    raise KiLockerError("handshake_failed", f"the connection to {host} broke during the TLS handshake: {e}")
                return conn

    async def _ready(self, conn, grant, host, client_hello, server_bytes, obj, payload):
        """Check the provider, then set up the response path. Returns the flight, which may go out now."""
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
        conn.mode, conn.suite, conn.rx_seq, conn.conn_id = mode_of(info["suite"]), info["suite"], obj.get("rx_seq"), obj.get("conn")
        if conn._private is not None:
            beside = self._channel(conn, grant, info["transcript"], obj)
        if self.ticket:
            if obj.get("rx") != "sealed" or not isinstance(conn.conn_id, str) or len(conn.conn_id) != 32:
                raise KiLockerError("protocol_violation", "ticket mode READY must carry a sealed response key and conn")
            await self._meter_open(conn, slot2, leftover)
        else:
            if obj.get("rx") != ("secret" if conn.channel is None else "channel"):
                raise KiLockerError("protocol_violation", "app mode READY must carry the response key")
            if conn.channel is not None:
                try:
                    suite, conn.rx_seq, slot2 = meter.parse_rx(beside)
                except (KeyError, ValueError):
                    suite = None
                if suite != conn.suite:
                    raise KiLockerError("protocol_violation", "KiLocker's channel carries no key for this connection's answers")
            conn._tls = ResponseReader(conn.suite, slot2, conn.rx_seq)
            conn._tls.feed(leftover)
        return flight

    def _channel(self, conn, grant, transcript, obj):
        """Open what KiLocker's sealed code sent to this connection's key; returns what came beside the channel's secret."""
        try:
            envelope = base64.b64decode(obj["channel"], validate=True)
        except (KeyError, TypeError, ValueError, binascii.Error):
            raise KiLockerError("protocol_violation", "READY carries no channel")
        try:
            conn.channel, beside = channel.Channel.open(conn._private, envelope, self.tid if self.ticket else grant, conn.conn_id, transcript)
        except channel.ChannelError as e:
            raise KiLockerError("protocol_violation", str(e))
        conn._private = None
        return beside

    async def _meter_open(self, conn, envelope, leftover):
        link = self.meter
        link.stream(conn.sid)
        conn._retained = meter.Retained(self.retain, f"{conn.sid}-{conn.conn_id}")
        conn._tls = meter.MeteredReader(link, conn.sid, conn._retained)
        try:
            await link.ask(conn.sid, wire.M_OPEN, {"ticket": base64.b64encode(self.ticket_bytes).decode(),
                                                   "conn": conn.conn_id}, envelope, expect=wire.M_OPEN, seconds=meter.METER_OPEN)
            if leftover:
                await conn._tls.feed(leftover, meter.METER_OPEN)
        except BaseException as e:          # also when the caller leaves here: there is nothing to check yet
            conn._retained.discard()
            conn._retained = None
            link.forget(conn.sid)
            if not isinstance(e, (meter.MeterError, OSError, ssl.SSLError)):
                raise
            raise KiLockerError("meter_unavailable", f"the response meter {link.host}:{link.port} refused or is "
                                f"unreachable: {str(e) or 'no answer'}")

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
        """Wait for every running response check (tests)."""
        while self.ticket and self._check_tasks:
            await asyncio.gather(*list(self._check_tasks), return_exceptions=True)

    def _forget(self, sid):
        self._queues.pop(sid, None)
        self._rising.pop(sid, None)

    @property
    def streams(self):
        """How many connections to providers are open on this link; KiLocker takes welcome["max_streams"] at a time."""
        return len(self._queues) - (0 in self._queues)

    async def close(self):
        self._attempt.cancel()
        if self._writer is not None:
            self._writer.close()
        for t in (self._reader_task, self._watcher):
            if t:
                t.cancel()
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
        self._broken = None         # why the provider's bytes cannot be read any further

    def _fail(self, why):
        return KiLockerError("provider_closed", f"{self.conn.host} broke off its answer: {why}", phase="after_head",
                             use_id=self.use_id)

    async def _read_head(self):
        while self._parser.head is None:
            if not await self._pull() and self._parser.head is None:
                raise KiLockerError("provider_closed", "provider closed before responding", phase="after_head",
                                    use_id=self.use_id)

    def _take(self):
        """Hand what has been decrypted so far to the HTTP parser; was there anything? Bytes that are no answer end it
        (`_broken`), after what came before them has been handed on."""
        took = False
        if self._broken is not None:
            return took
        try:
            for pt in self.conn._tls.records():
                took = True
                head, body = self._parser.feed(pt)
                if head:
                    self.status, self.reason, self.headers, self.raw_head = head
                self._pending += body
                if self._parser.broken:
                    raise ValueError(self._parser.broken)
        except _NOT_AN_ANSWER as e:
            self._broken = str(e) or type(e).__name__
            self._parser.keep_alive = False
        return took

    async def _pull(self):
        """One step: hand on what the last read brought, or else read once more; returns False at EOF. A step
        that handed something on returns at once, so a head, or a piece of the body, reaches the caller when it
        arrives, not when the next piece does (until 0.5.0 it waited for the next read, so a head followed by a
        long silence arrived after the silence)."""
        c = self.conn
        took = self._take()
        if self._broken is not None and not (took and self._parser.head is not None):
            raise self._fail(self._broken)
        if c._tls.closed:              # close_notify: nothing more will come
            self._parser.eof()
            return False
        if self._parser.done or took:
            return True
        try:
            data = await c._r.read(65536)
        except OSError as e:
            raise self._fail(e)
        if not data:            # no close_notify: whoever sits on the way can end a connection like this, and an answer without
            return False        # a length would seem whole wherever they did (RFC 9112 9.8)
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
        if not self._parser.done:
            raise self._fail("the connection ended before the answer did")

    async def read(self):
        return b"".join([b async for b in self.raw_body()])


class DelegatedConnection:
    def __init__(self, kl, sid, queue, grant, host):
        self.kl, self.sid, self.q, self.grant, self.host = kl, sid, queue, grant, host
        self._r = self._w = self._tls = None
        self.mode = self.suite = self.rx_seq = self.conn_id = self.server_check = None
        self._private = self.channel = None         # this connection's key until READY, and what it opened (channel.py)
        self._retained = None
        self.redirects = True           # False: from a host that the platform's link named, or in ticket mode (request())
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
        op, obj, payload = await self.kl.reply(self.q)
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
        """Is this idle connection over — closed or reset by the provider, or its stream ended by KiLocker?"""
        # KiLocker says nothing about an idle stream except that it is over (an ERROR, or the link was lost). Left unread,
        # that frame would be taken for the answer to the next request (2026-11-23).
        if self.over():
            return True
        if getattr(self._r, "_buffer", None):   # e.g. a close_notify waiting unread
            return True
        try:
            for _ in self._tls.records():
                return True          # unsolicited data: not reusable
        except Exception:
            return True
        return self._tls.closed or self._tls.peer_requested_update

    def over(self):
        """Can this idle connection be given up without reading from it? (The other answers need stale().)"""
        return self.closed or not self.reusable or self._r is None or self._r.at_eof() or \
            self._r.exception() is not None or not self.q.empty() or \
            (self._retained is not None and self.kl.meter.lost(self.sid))       # nobody could read the next answer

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
                      head_timeout=None, give_up=None, taken=None):
        """Send one request; returns the Response once its head arrived. head_timeout
        bounds the wait for the provider's response head (KiLockerError
        provider_timeout, phase after_head). After an error the connection either stays usable for the next
        request (`reusable`) or is over: _usable_after() is the rule. In short: without permits, a refusal KiLocker
        marked not fatal before the head (rate_limited, method_not_allowed, ...) keeps it; on a ticket with a
        permit key only the meter's own permit_refused does. `give_up()`, asked right before the REQUEST goes to
        KiLocker: True ends the request there (KiLockerError client_gone; nothing was sent). `taken()` is called
        once KiLocker has let the request through and its head is there to be sent."""
        if self.busy or not self.reusable:
            raise KiLockerError("protocol_violation", "connection not available")
        self.busy = True
        use_id, sent = None, False
        try:
            req = {"method": method, "path": path, "headers": [list(h) for h in headers], "body_length": len(body),
                   "request_id": request_id, "attempt": attempt, "keep_alive": keep_alive}
            if self.kl.ticket is not None and self.kl.ticket.permit_key:
                req["permit"] = await self._permit(method, path, len(body))
            if self.channel is not None:
                mac = self.channel.request(self.requests + 1, method, path, req["headers"], len(body), keep_alive)
                req["mac"] = base64.b64encode(mac).decode()
            if give_up is not None and give_up():
                raise KiLockerError("client_gone", "the local client left before the request was sent")
            sent = True
            try:
                await self.kl.send(self.sid, wire.REQUEST, req)
            except wire.WireError:
                raise KiLockerError("bad_request", "the request's path and headers are too long (64 KiB together)") from None
            _, head, records = await self._expect(wire.HEAD)
            if self.channel is not None:            # written for this request, by the sealed code: before it counts as one that went out
                records = self._from_sealed(self.channel.head, mac, head.get("body_seq"), head.get("keep_alive"), records)
            if not isinstance(head.get("use_id"), str) or not _USE_ID.fullmatch(head["use_id"]):
                raise KiLockerError("protocol_violation", "KiLocker named no use")
            use_id = head["use_id"]
            self.requests += 1
            if taken is not None:
                taken()
            dropped, sent_names = head.get("dropped_headers"), {h[0] for h in headers}
            self.dropped_headers = [h for h in dropped if isinstance(h, str) and h in sent_names] if isinstance(dropped, list) else []
            # In ticket mode the platform's meter says what the provider answered, and only the check at the end shows whether it did.
            self.redirects = head.get("redirects") is not False and self._retained is None
            self._w.write(records)
            chunks = body_chunks(body)
            seq, i = head["body_seq"], 0
            while i < len(chunks):
                if i:
                    await self.kl.send(self.sid, wire.MORE, {"seq": seq + i})
                _, ks, payload = await self._expect(wire.KEYSTREAM)
                if self.channel is not None:
                    payload = self._from_sealed(self.channel.window, seq + i, payload)
                lens = ks.get("lengths")
                if not isinstance(lens, list) or not lens or lens != [len(c) + 1 for c in chunks[i:i + len(lens)]]:
                    raise KiLockerError("protocol_violation", "KiLocker cut the body into other records", phase="after_head")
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
                    parts, tags = range(0, len(cts), TAG_RECORDS), b""
                    self.kl._rising[self.sid] = total
                    for k in parts:
                        some = cts[k:k + TAG_RECORDS]
                        of = {"seq": seq + i + k, "lengths": lens[k:k + TAG_RECORDS]}
                        if self.channel is not None:
                            of["mac"] = base64.b64encode(self.channel.tags(of["seq"], some)).decode()
                        await self.kl.send(self.sid, wire.TAG, of, *some)
                    for k in parts:
                        tags += (await self._expect(wire.TAGS))[2]
                        self.kl._rising[self.sid] -= sum(lens[k:k + TAG_RECORDS])
                    wire_out = [app_aad(len(ct) + 16) + ct + tags[16 * k:16 * k + 16] for k, ct in enumerate(cts)]
                self._w.write(b"".join(wire_out))
                await self._sent()
                i += len(lens)
            await self._sent()
            self._keep_alive = keep_alive and head.get("keep_alive") is not False       # a request with a body is the last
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
            if use_id:                      # the provider has the head, whatever failed after it
                e.phase, e.use_id = "after_head", e.use_id or use_id
            raise
        except OSError as e:
            self.reusable = False
            self.busy = False
            if use_id is None:              # nothing has gone to the provider yet
                raise KiLockerError("connection_lost", f"connection to KiLocker failed: {e}", phase="before_head")
            raise KiLockerError("provider_closed", f"connection to {self.host} failed: {e}", phase="after_head",
                                use_id=use_id)
        except BaseException:
            self.reusable = False
            self.busy = False
            raise

    @staticmethod
    def _from_sealed(opened, *args):
        try:
            return opened(*args)
        except channel.ChannelError as e:
            raise KiLockerError("protocol_violation", str(e)) from None

    async def _sent(self):
        """Wait until the provider has taken what was written, however slowly it does. One that takes nothing at all for
        SEND_STALL has stopped."""
        left = unconfirmed(self._w)
        while True:
            try:
                return await asyncio.wait_for(self._w.drain(), SEND_STALL)
            except TimeoutError as e:
                if e.errno is not None:         # the socket's own ETIMEDOUT
                    raise
            before, left = left, unconfirmed(self._w)
            if left >= before:
                raise KiLockerError("provider_timeout", f"{self.host} stopped reading the request body", phase="after_head")

    async def _finished(self, parser):
        if not self.busy:
            return
        self.busy = False
        try:
            self.kl.tell(self.sid, wire.DONE, {"outcome": "complete" if parser.done else "aborted"})
        except KiLockerError:
            await self.close()              # the link is gone, and the stream with it
        if not (parser.done and parser.keep_alive and self._keep_alive) or self._tls.peer_requested_update:
            self.reusable = False
            await self.close()
        self.idle_since = time.monotonic()

    async def close(self):
        """Waits for nothing: whoever closes may be leaving, and closing must not stop half-way."""
        if self.closed:
            return
        self.closed = True
        self.reusable = False
        try:
            self.kl.tell(self.sid, wire.CLOSE)
        except KiLockerError:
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
                if self._w.transport.get_write_buffer_size():       # a provider that stopped reading: do not wait for it
                    self._w.transport.abort()
                else:
                    self._w.close()
            except Exception:
                pass
