"""kilocker-sidecar: a local HTTP proxy in front of the KiLocker client SDK.

Point any HTTP client (litellm, an OpenAI/Anthropic SDK, curl) at

    http://127.0.0.1:8787/<grant>/<provider host>/<the provider's path>

e.g. litellm `api_base = "http://127.0.0.1:8787/gr_.../api.openai.com/v1"`.
The sidecar opens the delegated connection, KiLocker writes the request head
with the key, the body and the response go straight between this machine and
the provider. The key never reaches this machine; any Authorization / api-key
header the local client sends is dropped. Responses (including SSE streams)
are passed through byte for byte.

    kilocker-sidecar --new-app-key /secure/app.key     # once: prints the public key to register
    KILOCKER_CLIENT_ID=cli_... KILOCKER_CLIENT_SECRET=cks_... KILOCKER_APP_KEY_FILE=/secure/app.key \\
    kilocker-sidecar --listen 127.0.0.1:8787 [--endpoint delegate.kilocker.com:443]

(--listen / --endpoint / --app-key also read KILOCKER_LISTEN / KILOCKER_ENDPOINT / KILOCKER_APP_KEY_FILE.)
The app key proves to KiLocker's sealed code that this sidecar is the app the key owner approved: it signs a
fresh challenge on every provider connection. Its private half never leaves this machine.

`GET /healthz` answers 200 {"ok": true, "version", "endpoint", "connected": true}
when the sidecar can reach KiLocker right now (a round trip, reconnecting if
needed), else 503 with "connected": false and "error". Grants start with `gr_`,
so it never collides with the proxy routes.

Errors from KiLocker come back as HTTP errors with `X-KiLocker-Error: <code>`
and a JSON body {"error": {"type": "kilocker_error", "code", "message",
"phase"}}, so they can be told apart from provider errors: a header of a
provider whose name starts with X-KiLocker- is not passed on. An answer the
provider breaks off ends your connection at once.

Ticket mode (an end user's machine): no client secret, no app key:

    kilocker-sidecar --new-session-key ~/.kilocker/session.key   # once: give the printed key to the platform
    kilocker-sidecar --ticket ticket.json --session-key ~/.kilocker/session.key

Responses are decrypted by the platform's meter named in the ticket; the sidecar
checks the meter afterwards and counts the results in /healthz "response_checks".
In both modes the sidecar checks the provider's certificate itself (certifi
roots, or --ca-bundle) before it sends anything on the connection.

On the platform's machine (no ticket) a provider's host must point to public
addresses only; otherwise the request ends in 502 provider_unreachable and
nothing is connected to. A provider you reach on a private address on purpose
(a cloud's private endpoint) is named with --connect HOST=ADDR:PORT, or
HOST=HOST:443 to keep looking its name up.
"""
import argparse
import asyncio
import contextlib
import json
import logging
import os
import signal
import socket
import struct
import sys
import time
import uuid

from . import __version__
from . import meter, tickets
from .delegate import OPEN_TIMEOUT, KiLocker, KiLockerError, load_app_key, new_app_key
from .http1 import HEADER
from .net import keepalive

log = logging.getLogger("kilocker.sidecar")

DROP = {"host", "connection", "keep-alive", "proxy-connection", "transfer-encoding", "content-length", "te",
        "trailer", "upgrade", "authorization", "x-api-key", "api-key", "proxy-authorization", "cookie", "expect"}
STATUS = {"grant_not_found": 403, "grant_revoked": 403, "grant_expired": 403, "grant_exhausted": 403,
          "key_unavailable": 403, "key_expired": 403, "host_not_allowed": 403, "method_not_allowed": 405, "path_not_allowed": 403,
          "body_too_large": 413, "rate_limited": 429, "unauthorized": 401, "too_many_streams": 503,
          "connection_lost": 503, "kms_unavailable": 503, "kms_not_ready": 503, "kms_policy_unsafe": 503, "app_proof_invalid": 403, "grant_invalid": 403, "client_upgrade_required": 401, "provider_unreachable": 502, "provider_closed": 502, "provider_timeout": 504,
          "cert_invalid": 502, "handshake_failed": 502, "meter_unavailable": 502, "ticket_invalid": 403,
          "ticket_expired": 403, "ticket_revoked": 403, "ticket_exhausted": 403, "ticket_not_allowed": 403,
          "permit_invalid": 403, "permit_refused": 403, "bad_request": 400}
IDLE_MAX = 30.0             # seconds a connection to a provider is kept for the next request
# The same for one that carried no request yet: several providers close such a connection after 15 s, to the tenth of a second
# (measured 2026-12-31), and a request that meets that moment is lost.
SPARE_MAX = 10.0
SPARE_AFTER = 0.1           # seconds between a request that was let through and the next connection: a burst of calls goes first
TIDY_EVERY = 5.0            # seconds between two looks for idle connections that are over
# Ticket mode: how long a request is carried on after its local client left. KiLocker's own limit for a response
# in flight (`response_open_seconds`): nothing is carried longer than KiLocker keeps it open.
CARRY_MAX = 7200.0


SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


class BadRequest(Exception):
    pass


class ClientGone(Exception):
    pass


class CarryExpired(Exception):
    """A request carried on after its local client left reached CARRY_MAX."""


class Local:
    """The local client of one proxied request, and whether it is still there."""

    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        self.gone, self.left_at = False, None

    def there(self):
        """A clean hang-up shows as EOF; a client that reset the connection leaves an exception on the reader
        instead (Python 3.12), so both count."""
        return not (self.gone or self.reader.at_eof() or self.reader.exception() is not None)

    def leave(self, use_id=None):
        """It hung up: close our side at once (a client that only half-closed does not wait for an answer that
        will not come) and write nothing more to it."""
        if self.gone:
            return
        self.gone, self.left_at = True, time.monotonic()
        log.info("the local client left; carrying the request to its end for the meter (use %s)",
                 use_id or "not known yet")
        try:
            self.writer.close()
        except Exception:
            pass

    def check(self, use_id=None):
        """Has it gone? (and if so, leave)"""
        if not self.there():
            self.leave(use_id)
        return self.gone


async def read_request(reader, writer=None):
    try:
        head = await reader.readuntil(b"\r\n\r\n")
    except asyncio.LimitOverrunError:
        raise BadRequest("request head too large")
    lines = head.decode("latin-1").split("\r\n")
    try:
        method, target, version = lines[0].split(" ")
    except ValueError:
        raise BadRequest("bad request line")
    headers = []
    for ln in lines[1:]:
        if ln:
            k, _, v = ln.partition(":")
            headers.append((k.strip(), v.strip()))
    low = {k.lower(): v for k, v in headers}
    if low.get("expect", "").lower() == "100-continue" and version == "HTTP/1.1" and writer is not None:
        writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")       # curl waits a second for it, others for ever
    if "chunked" in low.get("transfer-encoding", "").lower():
        body = b""
        while True:
            size = int((await reader.readuntil(b"\r\n")).split(b";")[0].strip() or b"0", 16)
            if size == 0:
                while (await reader.readuntil(b"\r\n")) != b"\r\n":
                    pass
                break
            body += await reader.readexactly(size)
            await reader.readexactly(2)
    else:
        n = int(low.get("content-length", "0") or 0)
        body = await reader.readexactly(n) if n else b""
    keep = low.get("connection", "").lower() != "close" and version == "HTTP/1.1"
    return method, target, headers, low, body, keep


class Ahead:
    """What is being opened for the next calls to one (grant, host). A request with a body is the last on its
    connection, so each such call opens the connection for the next one while it waits for its own answer."""

    def __init__(self):
        self.calls = 0          # calls with a body that are going on
        self.opening = set()    # tasks: each ends with a connection in the pool, or without one
        self.hoping = 0         # calls that wait for one of these


class Sidecar:
    def __init__(self, kl, connect_map=None, head_timeout=600.0):
        self.kl = kl
        self.head_timeout = head_timeout         # seconds to wait for a provider's response head
        self.connect_map = connect_map or {}     # host -> (connect host, port): the operator's own choice
        self.idle = {}                           # (grant, host) -> [DelegatedConnection], the last used at the end
        self._tidier = None
        self._gates = {}                         # host -> [semaphore, how many use it] (_set_up)
        self._ahead = {}                         # (grant, host) -> Ahead

    def _most(self):
        """KiLocker takes so many streams on a link; an idle connection is one of them. The longest idle makes room, a
        little before the last one is taken: closing takes a moment on the other side."""
        most = (self.kl.welcome or {}).get("max_streams", 256)
        return most - min(8, most // 8)

    @staticmethod
    def _old(c):
        return time.monotonic() - c.idle_since >= (IDLE_MAX if c.requests else SPARE_MAX)

    async def _conn(self, grant, host, fresh=False, ahead=False):
        came = time.monotonic()
        while not fresh:
            if (c := self._take(grant, host)) is not None:
                if not self._old(c) and await c.idle_ok():
                    return c, True
                await c.close()
            elif not await self._next_comes((grant, host)):
                break
        while True:
            await self.kl.up()              # everybody together, before they stand in line: there they wait for the provider only
            most = self._most()
            async with self._set_up(host, max(1, most // 4), came + OPEN_TIMEOUT - time.monotonic()):
                if not self.kl.linked:      # KiLocker went away meanwhile
                    continue
                while self.kl.streams >= most and self.idle:
                    grant_host = min(self.idle, key=lambda k: self.idle[k][0].idle_since)
                    await self._take(*grant_host, oldest=True).close()
                ch, port = self.connect_map.get(host, (None, 443))
                return await self.kl.open(grant, host, port=port, connect_host=ch, waited=time.monotonic() - came, ahead=ahead), False

    async def _next_comes(self, key):
        """Wait for a connection that is being opened for the next call, if nobody else does: it began before ours would."""
        a = self._ahead.get(key)
        if a is None or len(a.opening) <= a.hoping:
            return False
        a.hoping += 1
        try:
            await asyncio.wait(a.opening, return_when=asyncio.FIRST_COMPLETED)
        finally:
            a.hoping -= 1
            self._forget(key)
        return True

    def _forget(self, key):
        a = self._ahead.get(key)
        if a and not (a.calls or a.opening or a.hoping):
            del self._ahead[key]

    def _open_next(self, key):
        """Open a connection for the next call, unless as many are there, or coming, as calls are going on. In ticket mode one
        of the ticket's streams stays free, on a full link a quarter of them: for a call to somewhere else."""
        a, room = self._ahead.get(key), self.kl.ticket.max_streams - 1 if self.kl.ticket else self._most() * 3 // 4
        if a is None or self.kl.streams >= room:
            return
        if sum(not self._old(c) for c in self.idle.get(key, ())) + len(a.opening) - a.hoping < a.calls:
            t = asyncio.create_task(self._opened_ahead(key))
            a.opening.add(t)
            t.add_done_callback(lambda t: (a.opening.discard(t), self._forget(key)))

    async def _opened_ahead(self, key):
        try:
            c, _ = await self._conn(*key, fresh=True, ahead=True)
        except KiLockerError as e:          # the next call opens its own, and says so if that fails too
            log.info("no connection ahead to %s: %s", key[1], e.code)
        else:
            self._release(*key, c)

    @contextlib.asynccontextmanager
    async def _set_up(self, host, most, seconds):
        """At most so many connections to one host are being set up at a time; the next ones wait here for their turn. A
        provider that takes connections and then says nothing keeps each for OPEN_TIMEOUT, and with enough calls would
        have all of the link's streams: every other provider's calls would be refused meanwhile."""
        gate = self._gates.setdefault(host, [asyncio.Semaphore(most), 0])
        gate[1] += 1
        try:
            try:
                async with asyncio.timeout(max(0, seconds)):
                    await gate[0].acquire()
            except TimeoutError:
                raise KiLockerError("provider_unreachable", f"{most} connections to {host} are being set up already, and none got "
                                    f"ready within {OPEN_TIMEOUT:g} s") from None
            try:
                yield
            finally:
                gate[0].release()
        finally:
            gate[1] -= 1
            if not gate[1]:
                self._gates.pop(host, None)

    def _take(self, grant, host, oldest=False):
        """An idle connection out of its pool, or None; an empty pool leaves nothing behind."""
        pool = self.idle.get((grant, host))
        if not pool:
            return None
        c = pool.pop(0 if oldest else -1)
        if not pool:
            del self.idle[(grant, host)]
        return c

    def _release(self, grant, host, c):
        if c.reusable and not c.closed:
            self.idle.setdefault((grant, host), []).append(c)

    async def _tidy(self):
        """Close idle connections that are over: nobody may ask for the same grant and host again, and each one holds a
        socket here and a stream at KiLocker."""
        while True:
            await asyncio.sleep(TIDY_EVERY)
            try:
                over = []                   # all of them leave their pools before anything is waited for
                for key, pool in list(self.idle.items()):
                    over += (gone := [c for c in pool if self._old(c) or c.over()])
                    pool[:] = [c for c in pool if c not in gone]
                    if not pool:
                        del self.idle[key]
                for c in over:
                    await c.close()
            except Exception:               # this task has nobody who would notice that it ended
                log.exception("closing idle connections")

    async def handle(self, reader, writer):
        keepalive(writer)       # the local client's connection is as silent as the provider's during a long answer
        try:
            while True:
                try:
                    method, target, headers, low, body, keep = await read_request(reader, writer)
                except (asyncio.IncompleteReadError, ConnectionError):
                    return
                except BadRequest as e:
                    await self._error(writer, 400, "bad_request", str(e), "before_head")
                    return
                keep = await self._proxy(reader, writer, method, target, headers, low, body) and keep
                if not keep:
                    return
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _proxy(self, reader, writer, method, target, headers, low, body):
        local = Local(reader, writer)
        if target.split("?", 1)[0] == "/healthz" and method in ("GET", "HEAD"):
            await self._health(writer, method)
            return True
        parts = target.split("/", 3)
        if len(parts) < 3 or not parts[1].startswith("gr_") or not parts[2]:
            await self._error(writer, 404, "bad_path", "use /<grant>/<provider host>/<path>", "before_head", method=method)
            return True
        grant, host = parts[1], parts[2].lower()
        path = "/" + (parts[3] if len(parts) > 3 else "")
        if not body:
            return await self._call(local, method, grant, host, path, headers, low, body)
        key, timers = (grant, host), []

        def taken():
            """Only behind a request that KiLocker let through: the opening of another connection after a refusal (a revoked
            grant, for instance) would be refused as well, and stand in the key owner's record as a second one."""
            timers.append(asyncio.get_running_loop().call_later(SPARE_AFTER, self._open_next, key))
        ahead = self._ahead.setdefault(key, Ahead())
        ahead.calls += 1
        try:
            return await self._call(local, method, grant, host, path, headers, low, body, taken)
        finally:
            for t in timers:
                t.cancel()
            ahead.calls -= 1
            self._forget(key)

    async def _call(self, local, method, grant, host, path, headers, low, body, taken=None):
        writer = local.writer
        fwd = [(k, v) for k, v in headers if k.lower() not in DROP and not k.lower().startswith("x-kilocker-")]
        request_id = low.get("x-kilocker-request-id") or low.get("x-request-id") or uuid.uuid4().hex
        try:
            attempt = int(low.get("x-kilocker-attempt", "1"))
        except ValueError:
            attempt = 1
        # Ticket mode: a request is never cancelled half-way (cancelled inside a meter exchange it would leave the
        # meter's answer unread). If the local client has left by the time the REQUEST would go to KiLocker, it is
        # not sent; once sent, it is carried to its end, so the platform's meter sees the whole response.
        # App mode: the caller's cancel ends the request at once, as before.
        carry = self.kl.ticket is not None
        give_up = (lambda: not local.there()) if carry else None
        resent_from = None
        for tries in (1, 2):
            c, reused = None, False
            try:
                # (ticket mode: open() has its own limit, and nothing was sent yet; give_up asks before anything is)
                opening = self._conn(grant, host, fresh=tries == 2)
                c, reused = await (opening if carry else self._while_client_there(local, opening))
                resp = await self._while_client_there(local, c.request(
                    method, path, fwd, body, request_id=request_id, attempt=attempt, keep_alive=True,
                    head_timeout=self.head_timeout, give_up=give_up, taken=taken), carry)
            except ClientGone:
                if c is not None:
                    await c.close()
                return False
            except CarryExpired:            # carried on for CARRY_MAX: given up (KiLocker's limit is the same)
                log.info("request carried on for %.0f s after the local client left; closed", CARRY_MAX)
                await c.close()
                return False
            except KiLockerError as e:
                gone = carry and local.check(e.use_id)
                if c is not None:
                    if c.reusable and not c.closed and not gone:   # request() left it usable (_usable_after)
                        self._release(grant, host, c)
                    else:
                        await c.close()
                if gone:                    # nobody to answer, nothing to re-send
                    log.info("request after the local client left ended in %s (use %s)", e.code, e.use_id)
                    return False
                # A pooled connection the provider had already closed: try once on a
                # fresh one, but only if the provider certainly did not get the request
                # (nothing written yet), or the method is safe to repeat. A POST whose
                # head and body went out may have run and been charged: never re-sent;
                # the caller gets the use id to reconcile.
                safe = e.phase == "before_head" or method in SAFE_METHODS
                if reused and tries == 1 and safe and e.code in ("connection_lost", "provider_closed"):
                    if e.use_id:
                        resent_from, attempt = e.use_id, attempt + 1
                    continue
                await self._error(writer, STATUS.get(e.code, 502), e.code, str(e), e.phase, e.retry_after, e.use_id,
                                  resent_from, method)
                return True
            except Exception:
                # nothing we know of: the stream must not stay open at KiLocker until a limit there closes it, and the
                # caller gets an answer, not a connection that just ends
                log.exception("request %s to %s failed inside the sidecar", request_id, host)
                if c is not None:
                    await c.close()
                await self._error(writer, 502, "internal", "the request failed inside the sidecar", "after_head", None, None,
                                  resent_from, method)
                return False
            break
        extra = [f"X-KiLocker-Use: {resp.use_id}"]
        if c.dropped_headers:      # headers KiLocker did not pass to the provider
            extra.append(f"X-KiLocker-Dropped-Headers: {', '.join(c.dropped_headers)}")
        if resent_from:
            extra.append(f"X-KiLocker-Resent: {resent_from}")
        parser = resp._parser
        if not (carry and local.check(resp.use_id)):
            writer.write(local_head(resp.raw_head, extra, last=not parser.plain, redirect=c.redirects or not 300 <= resp.status < 400))

        async def relay():
            # Carried on, the body is still read to its end (raw_body() ends with DONE), only not written.
            async for chunk in resp.raw_body():
                if carry and local.check(resp.use_id):
                    continue
                try:
                    writer.write(chunk)
                    await writer.drain()
                except (ConnectionError, OSError):
                    if not carry:
                        raise
                    local.leave(resp.use_id)
        try:
            await self._while_client_there(local, relay(), carry)
        except CarryExpired:
            log.info("response carried on for %.0f s after the local client left; closed (use %s)", CARRY_MAX,
                     resp.use_id)
            await c.close()
            return False
        except (ClientGone, ConnectionError, OSError):
            await c.close()
            return False
        except Exception as e:          # the provider (or the meter) broke off: the caller must see that now, not at its own limit
            log.info("response of %s broken off (use %s): %s", host, resp.use_id, e)
            await c.close()
            if parser._mode == "close":
                reset(writer)           # a clean end would look like the end of the answer
            return False
        if local.gone:                  # read to its end for the meter; the connection is not pooled
            log.info("response read to its end for the meter after the local client left (use %s)", resp.use_id)
            await c.close()
            return False
        self._release(grant, host, c)
        if body:
            self._open_next((grant, host))
        # A response delimited by the provider closing the connection must reach the
        # local client the same way: close our side too. And one whose head can be read in two ways is the last on it.
        return parser._mode != "close" and parser.plain

    @staticmethod
    async def _while_client_there(local, coro, carry=False):
        """Run coro. If the local client hangs up first: app mode cancels it and raises ClientGone, so the provider
        connection and KiLocker's stream are released; ticket mode (`carry`) closes the local side and
        lets coro run to its end, bounded by CARRY_MAX from the moment the client left (CarryExpired). A socket's
        own ETIMEDOUT (keepalive found the path dead) is a TimeoutError too, so the limit has its own exception."""
        task = asyncio.ensure_future(coro)
        try:
            while not local.gone:
                done, _ = await asyncio.wait({task}, timeout=0.5)
                if done:
                    return task.result()
                if not local.there():
                    if not carry:
                        task.cancel()
                        raise ClientGone()
                    local.leave()
            try:
                return await asyncio.wait_for(task, max(0.0, CARRY_MAX - (time.monotonic() - local.left_at)))
            except TimeoutError as e:
                if e.errno is None:
                    raise CarryExpired() from None
                raise
        except BaseException:
            task.cancel()
            raise

    async def _health(self, writer, method):
        error = await self.kl.check()
        state = {"ok": error is None, "version": __version__, "endpoint": f"{self.kl.host}:{self.kl.port}",
                 "connected": error is None, "mode": self.kl.mode}
        if self.kl.ticket:          # the client's checks of the meter
            state["response_checks"] = dict(self.kl.checks.counts)
        if error:
            state["error"] = error
        body = json.dumps(state).encode()
        writer.write(f"HTTP/1.1 {200 if error is None else 503} {'OK' if error is None else 'Service Unavailable'}\r\n"
                     f"content-type: application/json\r\ncache-control: no-store\r\ncontent-length: {len(body)}\r\n\r\n"
                     .encode() + (body if method == "GET" else b""))
        await writer.drain()

    async def _error(self, writer, status, code, message, phase, retry_after=None, use_id=None, resent_from=None, method=None):
        body = json.dumps({"error": {"type": "kilocker_error", "code": code, "message": message,
                                     "phase": phase}}).encode()
        extra = f"Retry-After: {retry_after}\r\n" if retry_after else ""
        if use_id:          # the head was written: this use is in the ledger
            extra += f"X-KiLocker-Use: {use_id}\r\n"
        if resent_from:     # this error is the second send's; the first send is in the ledger too
            extra += f"X-KiLocker-Resent: {resent_from}\r\n"
        writer.write(f"HTTP/1.1 {status} KiLocker\r\ncontent-type: application/json\r\ncontent-length: {len(body)}\r\n"
                     f"X-KiLocker-Error: {code}\r\n{extra}\r\n".encode()
                     + (b"" if method == "HEAD" else body))      # its client reads none: the next answer would seem to begin with it
        await writer.drain()

    async def serve(self, host, port):
        self.server = await asyncio.start_server(self.handle, host, port, limit=1 << 16)
        self.port = self.server.sockets[0].getsockname()[1]
        self._tidier = asyncio.create_task(self._tidy())
        return self


def reset(writer):
    """End a local connection the hard way (TCP RST), so that its client sees an error and not an end."""
    try:
        writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                                                   struct.pack("hh" if os.name == "nt" else "ii", 1, 0))
    except OSError:
        pass
    writer.transport.abort()


def local_head(raw, extra, last=False, redirect=True):
    """The provider's response head as the local client gets it: every header line as it came, except those under
    KiLocker's own names and lines that are no header; `extra` (KiLocker's) behind them. `last`: this response ends the
    local connection. `redirect` False: without the address it sends the client to. Many libraries follow it by themselves,
    from the platform's machine and without the key: that can only lead somewhere the provider wants them, such as
    http://127.0.0.1 or an internal host, and past the rule that this sidecar connects to public addresses only."""
    first, *lines = raw[:-4].split(b"\r\n")
    keep = []
    for ln in lines:
        h = HEADER.fullmatch(ln.decode("latin-1"))
        name = h and h[1].lower()
        if h is None or name.startswith("x-kilocker-") or (last and name == "connection") or \
                (not redirect and name in ("location", "uri", "refresh")):
            continue
        keep.append(ln)
    extra = [x.encode() for x in extra] + ([b"Connection: close"] if last else [])
    return b"\r\n".join([first, *keep, *extra]) + b"\r\n\r\n"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="kilocker-sidecar")
    ap.add_argument("--version", action="version", version=f"kilocker-sidecar {__version__}")
    ap.add_argument("--listen", default=os.environ.get("KILOCKER_LISTEN", "127.0.0.1:8787"))
    ap.add_argument("--endpoint", default=os.environ.get("KILOCKER_ENDPOINT", "delegate.kilocker.com:443"))
    ap.add_argument("--ca", default=os.environ.get("KILOCKER_CA"), help="CA for the KiLocker endpoint (development)")
    ap.add_argument("--app-key", default=os.environ.get("KILOCKER_APP_KEY_FILE"),
                    help="the app's Ed25519 private key (PEM); default $KILOCKER_APP_KEY_FILE")
    ap.add_argument("--new-app-key", metavar="PATH",
                    help="write a new app key to PATH (0600), print its public key for the console, and exit")
    ap.add_argument("--ticket", default=os.environ.get("KILOCKER_TICKET_FILE"),
                    help="ticket mode: the ticket file from the platform; default $KILOCKER_TICKET_FILE")
    ap.add_argument("--session-key", default=os.environ.get("KILOCKER_SESSION_KEY_FILE"),
                    help="ticket mode: this machine's Ed25519 session key (PEM); default $KILOCKER_SESSION_KEY_FILE")
    ap.add_argument("--new-session-key", metavar="PATH",
                    help="write a new session key to PATH (0600), print its public key for the platform, and exit")
    ap.add_argument("--ca-bundle", default=os.environ.get("KILOCKER_CA_BUNDLE"),
                    help="roots for checking the provider's certificate (default: the certifi store)")
    ap.add_argument("--meter-ca", default=os.environ.get("KILOCKER_METER_CA"),
                    help="CA for the response meter (development)")
    ap.add_argument("--retain-dir", default=os.environ.get("KILOCKER_RETAIN_DIR"),
                    help="ticket mode: private directory for kept server bytes (default under the temp directory)")
    ap.add_argument("--head-timeout", type=float, default=600.0,
                    help="seconds to wait for the provider's response head (default 600)")
    ap.add_argument("--connect", action="append", default=[],
                    help="HOST=ADDR:PORT: open the provider connection for HOST at ADDR:PORT, also when that is a "
                         "private address (a private endpoint, a local test provider)")
    a = ap.parse_args(argv)
    if a.new_app_key:
        try:
            print(new_app_key(a.new_app_key))
        except FileExistsError:
            raise SystemExit(f"kilocker-sidecar: {a.new_app_key} exists; not overwritten")
        print(f"Private key written to {a.new_app_key} (keep it on this machine). Paste the line above into "
              "your app's settings in the KiLocker console.", file=sys.stderr)
        return
    if a.new_session_key:
        try:
            print(tickets.new_session_key(a.new_session_key))
        except FileExistsError:
            raise SystemExit(f"kilocker-sidecar: {a.new_session_key} exists; not overwritten")
        print(f"Session key written to {a.new_session_key} (keep it on this machine). Give the line above to the "
              "platform that issues your ticket.", file=sys.stderr)
        return
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    cid = os.environ.get("KILOCKER_CLIENT_ID")
    if a.ticket:            # ticket mode: no client secret, no app key
        if not a.session_key:
            raise SystemExit("ticket mode: set KILOCKER_SESSION_KEY_FILE (or --session-key); make one with "
                             "kilocker-sidecar --new-session-key PATH")
        try:
            ticket, raw, sig = tickets.load_ticket_file(a.ticket)
            session_key = tickets.load_session_key(a.session_key)
        except (OSError, ValueError) as e:
            raise SystemExit(f"kilocker-sidecar: cannot read the ticket or session key: {e}")
        if cid and cid != ticket.app:
            raise SystemExit(f"kilocker-sidecar: the ticket is for {ticket.app}, not KILOCKER_CLIENT_ID={cid}")
        retain = a.retain_dir or meter.default_retain_base()
        meter.purge_retain(retain)          # whatever a previous run left
        make_kl = lambda: KiLocker(a.endpoint, ticket.app, ca=a.ca, ticket=(raw, sig), session_key=session_key,
                                   ca_bundle=a.ca_bundle, meter_ca=a.meter_ca, retain_dir=retain)
    else:
        secret = os.environ.get("KILOCKER_CLIENT_SECRET")
        if not cid or not secret:
            raise SystemExit("set KILOCKER_CLIENT_ID and KILOCKER_CLIENT_SECRET (or --ticket for ticket mode)")
        if not a.app_key:
            raise SystemExit("set KILOCKER_APP_KEY_FILE (or --app-key) to the app's private key; make one with "
                             "kilocker-sidecar --new-app-key PATH")
        try:
            app_key = load_app_key(a.app_key)
        except (OSError, ValueError) as e:
            raise SystemExit(f"kilocker-sidecar: cannot read the app key: {e}")
        make_kl = lambda: KiLocker(a.endpoint, cid, secret, app_key, ca=a.ca, ca_bundle=a.ca_bundle)
    cmap = {}
    for m in a.connect:
        h, _, addr = m.partition("=")
        ah, _, ap_ = addr.rpartition(":")
        cmap[h.lower()] = (ah, int(ap_))
    lh, _, lp = a.listen.rpartition(":")

    async def run():
        # first of all: SIGTERM (docker stop, systemd, Kubernetes) ends it at once, also as PID 1
        stop = asyncio.Event()
        with contextlib.suppress(NotImplementedError):          # Windows: Ctrl-C ends it as it does any program
            for sig in (signal.SIGTERM, signal.SIGINT):
                asyncio.get_running_loop().add_signal_handler(sig, stop.set)
        kl = make_kl()
        sc = await Sidecar(kl, cmap, a.head_timeout).serve(lh, int(lp))
        log.info("kilocker-sidecar %s listening on %s:%s -> %s", __version__, lh, sc.port, a.endpoint)

        async def look():
            try:
                await kl.connect()
            except KiLockerError as e:
                if e.code in ("unauthorized", "client_upgrade_required"):
                    raise               # nothing here would ever work
                log.warning("KiLocker at %s takes no new link at the moment: %s", a.endpoint, e)
            except OSError as e:        # KiLocker is away: every call says so until it is back
                log.warning("cannot reach KiLocker at %s: %s", a.endpoint, e)
            await stop.wait()
        first, end = asyncio.ensure_future(look()), asyncio.ensure_future(stop.wait())
        await asyncio.wait({first, end}, return_when=asyncio.FIRST_COMPLETED)
        if first.done():
            first.result()
        first.cancel()
        log.info("stopping")
        sc.server.close()
        if kl.ticket:
            log.info("response checks: %s", kl.checks.counts)
        await kl.close()
        logging.shutdown()
        os._exit(0)             # not by returning: Python would wait for every lookup of a name, and some name servers never answer

    try:
        asyncio.run(run())
    except (KiLockerError, OSError) as e:    # bad credentials, port in use
        raise SystemExit(f"kilocker-sidecar: cannot start: {e}")


if __name__ == "__main__":
    main()
