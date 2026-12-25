"""What every connection here has in common: connecting to a provider on a public address only, and TCP keepalive.

Public addresses. The name of a provider's host is looked up once; unless every address it has is a public one,
nothing is connected to, and the connection goes to an address that was looked at, not to the name again. A name
whose owner points it at a private address (this machine, its cloud's metadata service, a database next to it)
therefore reaches nothing. The service does this for its own checks of a provider, the client in app mode (the
platform's machine) for every provider connection.

TCP keepalive, on every connection the client opens or accepts, and on the service's side of the link.

While a provider computes a long non-streamed answer, nothing crosses the provider connection or the link to
KiLocker, sometimes for many minutes. Devices on the path that forget silent flows (NAT gateways, firewalls,
connection tracking; AWS's are 350 s) then drop the answer when it finally comes. A keepalive probe answered by
the peer every KEEPALIVE_IDLE seconds keeps the flow known. A peer that stopped answering is noticed after
KEEPALIVE_IDLE + KEEPALIVE_COUNT * KEEPALIVE_INTERVAL seconds (210 s): the next read fails with ETIMEDOUT,
which Python raises as the built-in TimeoutError (errno set, unlike asyncio's own timeouts).
"""
import asyncio
import ipaddress
import logging
import socket
import struct
import time
import weakref
from concurrent.futures import ThreadPoolExecutor

try:
    import fcntl
    import termios
except ImportError:             # Windows
    fcntl = None

log = logging.getLogger("kilocker.net")

# Seconds of silence before the first probe; seconds between unanswered probes; unanswered probes before the
# connection counts as dead. Well under the 350 s idle limits on AWS.
KEEPALIVE_IDLE, KEEPALIVE_INTERVAL, KEEPALIVE_COUNT = 60, 30, 5
# A provider's name often has several addresses, and one of them may be dead: the next is tried when one has failed, or has
# not answered for this long (RFC 8305, "Connection Attempt Delay"). Left alone, the system waits two minutes for the first.
NEXT_ADDRESS = 0.3
# The system asks a second time after 5 s, when a packet was lost or the first name server is down: enough for that answer.
LOOKUP_SECONDS = 11.0
_LOOKUPS, _lookups = ThreadPoolExecutor(128, "provider-names"), weakref.WeakKeyDictionary()     # event loop -> {(host, port): lookup}

# The TCP options for those three numbers, where this platform has them. Linux and Windows (10 1709 and later)
# name the first TCP_KEEPIDLE; macOS names it TCP_KEEPALIVE.
_IDLE = getattr(socket, "TCP_KEEPIDLE", None) or getattr(socket, "TCP_KEEPALIVE", None)
OPTIONS = tuple((name, opt, value) for name, opt, value in (
    ("idle", _IDLE, KEEPALIVE_IDLE),
    ("interval", getattr(socket, "TCP_KEEPINTVL", None), KEEPALIVE_INTERVAL),
    ("count", getattr(socket, "TCP_KEEPCNT", None), KEEPALIVE_COUNT)) if opt is not None)

_warned = set()
# IPv6 forms that carry an IPv4 address in their last 32 bits: IPv4-mapped, and NAT64 (RFC 6052), which a network
# with DNS64 answers for every provider that has only IPv4.
_CARRIES_V4 = [ipaddress.ip_network(n) for n in ("::ffff:0:0/96", "64:ff9b::/96")]
_V6_PUBLIC, _V6_6TO4 = ipaddress.ip_network("2000::/3"), ipaddress.ip_network("2002::/16")


class NotPublic(OSError):
    """The name points at an address that is not on the public internet."""


def is_public(address):
    """Is this address (text) one of the public internet: not private, loopback, link-local, shared (100.64/10),
    reserved, documentation or multicast. An IPv6 form that carries an IPv4 address is judged by that address."""
    ip = ipaddress.ip_address(address)
    if ip.version == 6:
        if any(ip in n for n in _CARRIES_V4):
            return is_public(str(ipaddress.IPv4Address(int(ip) & 0xffffffff)))
        if ip not in _V6_PUBLIC or ip in _V6_6TO4:
            return False
    return ip.is_global and not ip.is_multicast


async def lookup(host, port):
    """What the system's resolver says about a name. Its owner's name servers may never answer, and a lookup holds a thread
    until the resolver gives up: so the lookups have threads of their own, a name has one at a time that everybody who asks
    waits for, and nobody waits longer than LOOKUP_SECONDS. One provider's broken name then costs the others nothing."""
    loop = asyncio.get_running_loop()
    running = _lookups.setdefault(loop, {})
    if (found := running.get((host, port))) is None:
        found = running[host, port] = loop.run_in_executor(_LOOKUPS, lambda: socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        found.add_done_callback(lambda f: (running.pop((host, port)), f.cancelled() or f.exception()))
    await asyncio.wait({found}, timeout=LOOKUP_SECONDS)         # who stops waiting ends nobody else's lookup
    if not found.done():
        raise OSError(f"the address of {host} did not come within {LOOKUP_SECONDS:g} s")
    return found.result()


async def resolve_public(host, port=443):
    """The addresses of `host`, in the resolver's order; NotPublic unless every one of them is public."""
    found = await lookup(host, port)
    addresses = list(dict.fromkeys(info[4][0] for info in found))
    for a in addresses:
        if not is_public(a):
            raise NotPublic(f"{host} points to {a}, which is not a public address")
    return addresses


async def connect_public(host, port=443):
    """asyncio.open_connection to `host`, on public addresses only, whichever of them answers first; the name is not looked
    up a second time."""
    return await connect_first(await resolve_public(host, port), port)


async def connect_any(host, port=443):
    """The same without the look at where the name leads."""
    return await connect_first(list(dict.fromkeys(info[4][0] for info in await lookup(host, port))), port)


async def connect_first(addresses, port, delay=NEXT_ADDRESS):
    """The first of `addresses` that answers, tried in their order, each `delay` seconds after the one before or as soon as
    that has failed. OSError (the first one's) when none does; how long to wait in all is the caller's to say."""
    left, tries, error = list(addresses), set(), None
    try:
        while left or tries:
            if left:
                tries.add(asyncio.ensure_future(asyncio.open_connection(left.pop(0), port)))
            done, tries = await asyncio.wait(tries, timeout=delay if left else None, return_when=asyncio.FIRST_COMPLETED)
            up = [t for t in done if t.exception() is None]
            tries |= set(up[1:])                    # two at once: one is enough
            if up:
                return up[0].result()
            for t in done:
                error = error or t.exception()
        raise error or OSError(f"no address to connect to on port {port}")
    finally:
        for t in tries:
            t.add_done_callback(drop)
            t.cancel()


class OneAttempt:
    """Connecting a link that many use: one attempt at a time, for everybody who needs it. It runs by itself and has a limit of its
    own (`connect` sets it); a caller waits for it as long as it has time, and when it leaves, the attempt goes on for the others.
    If it were the caller's, it would end with the caller's time. Under a steady stream of calls the next in line would then have
    only the little by which it came later, too little to connect, and so would the one after it: the link would stay down for as
    long as the calls keep coming, although the other side is back."""

    def __init__(self, connect):
        self._connect, self._task = connect, None

    async def wait(self, seconds):
        """Until an attempt succeeds. Raises what it failed with; past `seconds`, TimeoutError."""
        ends, joined = time.monotonic() + seconds, self._task is not None
        while (left := ends - time.monotonic()) > 0:
            if self._task is None:
                self._task = asyncio.create_task(self._connect())
                self._task.add_done_callback(self._ended)
            task = self._task
            await asyncio.wait({task}, timeout=left)
            if not task.done():
                break
            if task.cancelled():
                raise ConnectionError("this client was closed")
            if (e := task.exception()) is None:
                return
            # An attempt that was under way when this caller came may have begun before the other side was back, and one that ran
            # out of its own time has said nothing: another one counts. Anything else is the answer.
            if not joined and not (isinstance(e, TimeoutError) and e.errno is None):
                raise e
            joined = False
        raise TimeoutError(f"no answer within {seconds:g} s")

    def _ended(self, task):
        self._task = None
        if not task.cancelled():
            task.exception()            # looked at, also when everybody has left

    def cancel(self):
        if self._task is not None:
            self._task.cancel()


def drop(attempt):
    """An attempt that is not needed any more, and may have succeeded before it was cancelled."""
    if not attempt.cancelled() and attempt.exception() is None:
        attempt.result()[1].transport.abort()


def unconfirmed(writer):
    """How many of the bytes written to a connection its other end has not confirmed yet: those that wait in this process,
    and on Linux also those the system holds."""
    n = writer.transport.get_write_buffer_size()
    try:
        return n + struct.unpack("i", fcntl.ioctl(writer.get_extra_info("socket").fileno(), termios.TIOCOUTQ, bytes(4)))[0]
    except (AttributeError, OSError, ValueError):       # no fcntl, another system, or a connection that is closed
        return n


def keepalive(writer):
    """Turn keepalive on for the socket under an asyncio StreamWriter (plain TCP or TLS). Best effort: an option
    the platform refuses is logged once and the connection is used as it is (the system's defaults apply)."""
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    if len(OPTIONS) < 3 and "missing" not in _warned:
        _warned.add("missing")
        log.warning("this platform sets only %s of the keepalive timings; the system's defaults apply to the rest",
                    [n for n, _, _ in OPTIONS] or "none")
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        for name, opt, value in OPTIONS:
            sock.setsockopt(socket.IPPROTO_TCP, opt, value)
    except OSError as e:
        if type(e).__name__ not in _warned:
            _warned.add(type(e).__name__)
            log.warning("TCP keepalive not fully set on this platform (%s); the system's defaults apply", e)
