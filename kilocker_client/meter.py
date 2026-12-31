"""Ticket mode's response path: the client never holds the response key; the platform's meter does.

In ticket mode KiLocker seals each connection's server-direction traffic secret (`rx_secret`) to the ticket's
meter key (HPKE envelope in READY). The client sends every server byte it reads to the meter (`M_DATA`), the meter
decrypts and returns the plaintext records (`M_PLAIN`), so the platform sees and can count every response.

The client checks the meter afterwards: it keeps the connection's server bytes in a private temp file
and a running SHA-256 of the plaintext records the meter returned; after the connection is closed it asks the meter
for the key (`M_RELEASE` → `M_KEY`), decrypts the kept bytes itself and compares. A meter that changed a byte, or
released a key that does not decrypt them, is reported as `response_mismatch`. Above RETAIN_MAX the bytes are not
kept and the connection is reported "not checked", never "passed".

This module also holds what a platform needs to build a meter: the op numbers (in `wire`), `hpke_info`,
`open_envelope`, `parse_rx`.
"""
import asyncio
import collections
import hashlib
import logging
import os
import shutil
import ssl
import stat
import tempfile
import time

from cryptography.hazmat.primitives import hpke

from . import wire
from .net import OneAttempt, keepalive
from .tls import ResponseReader

log = logging.getLogger("kilocker.meter")

HPKE_SUITE = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.CHACHA20_POLY1305)
RX_MAGIC = "kilocker-rx/1"
RETAIN_MAX = 64 * 1024 * 1024     # server bytes kept per connection; above → "not checked"
RELEASE_TIMEOUT = 60.0            # seconds the client keeps asking M_RELEASE while the meter says "pending"
RELEASE_RETRY = 0.5               # seconds between M_RELEASE asks while pending
METER_TIMEOUT = 30.0              # seconds for any one meter answer
METER_OPEN = 10.0                 # for the first one on a connection, reaching the meter included: a part of setting it up
RESULTS_KEPT = 200                # recent check results kept in memory (bounded)


def hpke_info(tid, conn):
    return f"kilocker-meter/1|{tid}|{conn}".encode()


def rx_plaintext(suite, rx_seq, rx_secret):
    return f"{RX_MAGIC}\nsuite={suite}\nrx_seq={rx_seq}\nrx_secret={rx_secret.hex()}\n".encode()


def parse_rx(data):
    """-> (suite, rx_seq, rx_secret bytes) from the exact envelope plaintext."""
    lines = data.decode("ascii").split("\n")
    if len(lines) != 5 or lines[0] != RX_MAGIC or lines[4] != "":
        raise ValueError("not a kilocker-rx/1 plaintext")
    kv = dict(ln.split("=", 1) for ln in lines[1:4])
    suite, seq, secret = kv["suite"], int(kv["rx_seq"]), bytes.fromhex(kv["rx_secret"])
    if rx_plaintext(suite, seq, secret) != data:
        raise ValueError("rx plaintext not canonical")
    return suite, seq, secret


def open_envelope(meter_private, tid, conn, envelope):
    """For a meter: the envelope from READY (enc ‖ ciphertext, RFC 9180 base mode) → (suite, rx_seq, rx_secret)."""
    return parse_rx(HPKE_SUITE.decrypt(envelope, meter_private, hpke_info(tid, conn)))


# --- the private directory for kept server bytes ----------------------------------------------------

def default_retain_base():
    uid = os.getuid() if hasattr(os, "getuid") else os.environ.get("USERNAME", "user")
    return os.path.join(tempfile.gettempdir(), f"kilocker-retain-{uid}")


def private_dir(base):
    """Create (0700) or check `base`: ours, not a symlink, no access for group/others."""
    os.makedirs(base, mode=0o700, exist_ok=True)
    st = os.lstat(base)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise RuntimeError(f"{base}: not a directory")
    if hasattr(os, "getuid"):
        if st.st_uid != os.getuid():
            raise RuntimeError(f"{base}: owned by another user")
        if st.st_mode & 0o077:
            os.chmod(base, 0o700)
    return base


def purge_retain(base):
    """At start: delete everything a previous run left (crash, kill)."""
    private_dir(base)
    for name in os.listdir(base):
        p = os.path.join(base, name)
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p, ignore_errors=True)
        else:
            try:
                os.unlink(p)
            except OSError:
                pass


class Retained:
    """One connection's server bytes (file) and the running hash of the meter's plaintext records."""

    def __init__(self, directory, name):
        self.path = os.path.join(directory, name)
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        self._f = os.fdopen(fd, "wb")
        self.size = 0
        self.over = False
        self.records = 0
        self._h = hashlib.sha256()

    def add_wire(self, data):
        if self.over or not data:
            return
        if self.size + len(data) > RETAIN_MAX:
            self.over = True
            self.discard()
            return
        self._f.write(data)
        self.size += len(data)

    def add_plain(self, record):
        self._h.update(len(record).to_bytes(4, "big") + record)
        self.records += 1

    def check(self, suite, rx_seq, rx_secret):
        """-> ("passed" | "mismatch" | "not_checked", reason). Deletes the file."""
        try:
            if self.over:
                return "not_checked", f"over RETAIN_MAX ({RETAIN_MAX} bytes)"
            self._f.close()
            with open(self.path, "rb") as f:
                data = f.read()
            h, n = hashlib.sha256(), 0
            try:
                r = ResponseReader(suite, rx_secret, rx_seq)
                r.feed(data)
                for pt in r.records():
                    h.update(len(pt).to_bytes(4, "big") + pt)
                    n += 1
            except Exception as e:
                return "mismatch", f"the released key does not decrypt the server bytes ({type(e).__name__})"
            if n != self.records or h.digest() != self._h.digest():
                return "mismatch", f"meter plaintext differs from the server's ({self.records} vs {n} records)"
            return "passed", f"{n} records"
        finally:
            self.discard()

    def discard(self):
        try:
            self._f.close()
        except Exception:
            pass
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass


# --- the link to the meter ----------------------------------------------------------------------------

class MeterError(Exception):
    """`fatal`: what the meter's ERROR frame said (absent: fatal); a lost link and a meter that breaks the
    protocol are fatal."""

    def __init__(self, code, message="", fatal=True):
        super().__init__(f"{code}: {message}" if message else code)
        self.code, self.message, self.fatal = code, message, fatal


class _Answers(asyncio.Queue):
    """What the meter says on one stream: an answer to each question, and one word more when the stream is over there. The meter
    is the platform's; without this it could fill the memory of its user's machine."""
    due = 1


class _Line:
    """One TLS connection to the meter and the streams on it."""

    def __init__(self, reader, writer):
        self.writer, self.pulse, self.queues = writer, wire.Pulse(reader), {}
        self.over = None                # why it ended; None while it lives
        self._task = asyncio.create_task(self._read())

    async def _read(self):
        why = "this client closed the link to the meter"
        try:
            while True:
                sid, op, obj, payload = await wire.read_frame(self.pulse)
                q = self.queues.get(sid)
                if q is not None:
                    q.due -= 1
                    if q.due < 0:
                        raise MeterError("protocol_violation", "it answers more than it was asked")
                    q.put_nowait((op, obj, payload))
        except asyncio.IncompleteReadError:
            why = "the meter closed the link"
        except Exception as e:
            why = f"the link to the meter broke: {e}"
        finally:
            self.end(why)

    def end(self, why):
        if self.over is None:
            self.over = why
            for q in self.queues.values():
                q.put_nowait((None, {"code": "meter_lost", "message": why}, b""))
            self.writer.close()
            self._task.cancel()


class MeterLink:
    """The way to a meter: a TLS connection, multiplexed by stream id (the delegated connection's id). When an answer is late and
    nothing else came either, the meter may be slow or gone: nothing asks it, so from here that looks the same. Then the
    connection gets nothing new, and the next stream makes another one. What is on its way there stays on it, until it is done or
    its own limits end it: a slow answer to one call must not cost another its own."""

    def __init__(self, host, port, ca=None):
        self.host, self.port, self.ca = host, port, ca
        self._line = self._tls = None       # _line: the connection for whatever is new
        self._streams = {}                  # stream -> [its queue, the connection it is on (None before its first question)]
        self._attempt = OneAttempt(self._connect)

    async def _connect(self):
        if self._tls is None:
            self._tls = ssl.create_default_context(cafile=self.ca)
            self._tls.minimum_version = ssl.TLSVersion.TLSv1_2
        async with asyncio.timeout(METER_OPEN):
            r, w = await asyncio.open_connection(self.host, self.port, ssl=self._tls, server_hostname=self.host)
        keepalive(w)
        self._line = _Line(r, w)

    def stream(self, sid):
        self._streams[sid] = [_Answers(), None]

    def forget(self, sid):
        _, line = self._streams.pop(sid, (None, None))
        if line is not None:
            line.queues.pop(sid, None)
            if not line.queues and line is not self._line:
                line.end("nothing is left on it")

    def lost(self, sid):
        """May no other request begin on this stream? Its connection has ended or answers late, and between two requests the
        meter has nothing to say on a stream except that."""
        queue, line = self._streams.get(sid, (None, None))
        return line is None or line is not self._line or line.over is not None or not queue.empty()

    async def send(self, sid, op, obj=None, *parts):
        stream = self._streams[sid]
        if stream[1] is None:
            if self._line is None or self._line.over is not None:
                await self._attempt.wait(METER_OPEN)
            if self._line is None:
                raise MeterError("meter_lost", "the link to the meter was given up at once")
            stream[1] = self._line
            self._line.queues[sid] = stream[0]
        line = stream[1]
        if line.over is not None:
            raise MeterError("meter_lost", line.over)
        line.writer.write(wire.encode(sid, op, obj, *parts))
        await line.writer.drain()

    async def ask(self, sid, op, obj=None, *parts, expect, seconds=None):
        stream, asked = self._streams[sid], time.monotonic()
        stream[0].due += 1
        try:
            async with asyncio.timeout(seconds or METER_TIMEOUT):
                await self.send(sid, op, obj, *parts)
                rop, robj, payload = await stream[0].get()
        except TimeoutError:
            line = stream[1]
            if line is not None and line is self._line and line.pulse.at < asked:
                self._line = None
            raise
        if rop == wire.ERROR or rop is None:
            raise MeterError(robj.get("code", "meter_error"), robj.get("message", ""),
                             fatal=rop is None or robj.get("fatal") is not False)
        if rop != expect:
            raise MeterError("protocol_violation", f"meter sent {wire.NAMES.get(rop, rop)}")
        return robj, payload

    async def close(self):
        self._attempt.cancel()
        for line in {self._line, *(line for _, line in self._streams.values())} - {None}:
            line.end("this client closed the link to the meter")


class MeteredReader:
    """Stands in for tls.ResponseReader on a ticket-mode connection: plaintext comes from the meter."""

    def __init__(self, link, sid, retained):
        self.link, self.sid, self.retained = link, sid, retained
        self._left = 0                  # bytes the meter has got and not answered for: what they hold is shorter than they are
        self.closed = False
        self.peer_requested_update = False
        self._plain = collections.deque()

    async def feed(self, data, seconds=None):
        self.retained.add_wire(data)
        self._left += len(data)
        obj, payload = await self.link.ask(self.sid, wire.M_DATA, {}, data, expect=wire.M_PLAIN, seconds=seconds)
        lens = obj.get("recs", [])
        if not isinstance(lens, list) or sum(lens) != len(payload) or any(
                not isinstance(n, int) or n < 0 for n in lens) or len(payload) > self._left:
            raise MeterError("protocol_violation", "bad M_PLAIN")
        self._left -= len(payload)
        off = 0
        for n in lens:
            rec = payload[off:off + n]
            off += n
            self.retained.add_plain(rec)
            self._plain.append(rec)
        self.closed = self.closed or bool(obj.get("closed"))
        self.peer_requested_update = self.peer_requested_update or bool(obj.get("update_requested"))

    def records(self):
        while self._plain:
            yield self._plain.popleft()


class Checks:
    """Counters and recent results of the meter checks (sidecar log and /healthz)."""

    def __init__(self):
        self.counts = {"passed": 0, "mismatch": 0, "not_checked": 0}
        self.recent = collections.deque(maxlen=RESULTS_KEPT)

    def record(self, conn, host, result, reason):
        self.counts[result] += 1
        self.recent.append({"conn": conn, "host": host, "result": result, "reason": reason})
        if result == "mismatch":
            log.error("response_mismatch conn=%s host=%s: %s", conn, host, reason)
        else:
            log.info("response check %s conn=%s host=%s: %s", result, conn, host, reason)


async def release_and_check(link, sid, conn, host, suite, rx_seq, retained, checks, timeout=None):
    """After the connection is closed: M_RELEASE until the meter answers (or refuses / times out), then compare.
    suite and rx_seq come from KiLocker's READY; only rx_secret is taken from the meter."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + (timeout or RELEASE_TIMEOUT)
    try:
        while True:
            try:
                obj, payload = await link.ask(sid, wire.M_RELEASE, {}, expect=wire.M_KEY)
                break
            except MeterError as e:
                if e.code == "release_pending" and loop.time() + RELEASE_RETRY < deadline:
                    await asyncio.sleep(RELEASE_RETRY)
                    continue
                checks.record(conn, host, "not_checked", f"meter did not release the key: {e}")
                retained.discard()
                return
            except (asyncio.TimeoutError, OSError, ssl.SSLError) as e:
                checks.record(conn, host, "not_checked", f"meter unreachable: {e!r}")
                retained.discard()
                return
        try:
            rx_secret = bytes.fromhex(obj["rx_secret"])
        except (KeyError, TypeError, ValueError):
            checks.record(conn, host, "mismatch", "meter sent a malformed M_KEY")
            retained.discard()
            return
        checks.record(conn, host, *retained.check(suite, rx_seq, rx_secret))
    finally:
        link.forget(sid)
