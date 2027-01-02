"""Frames of the delegation protocol between L (this client) and C (KiLocker's sealed code)."""
import asyncio
import json
import struct
import time

MAX_FRAME = 4 * 1024 * 1024
_HEAD = struct.Struct("!IIBH")      # bytes that follow, stream, op, length of the JSON

HELLO, WELCOME, PING, PONG = 0x01, 0x02, 0x03, 0x04
OPEN, HS_OUT, HS_IN, READY = 0x10, 0x11, 0x12, 0x13
REQUEST, HEAD, KEYSTREAM, MORE, TAG, TAGS, DONE = 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26
CLOSE, ERROR = 0x30, 0x7F
# response meter link, on its own TLS connection to the ticket's meter
M_OPEN, M_DATA, M_PLAIN, M_END, M_RELEASE, M_KEY = 0x40, 0x41, 0x42, 0x43, 0x44, 0x45
M_PERMIT = 0x46     # ask / answer: the meter's permit for one request (a ticket with a permit_key)
NAMES = {v: k for k, v in dict(globals()).items() if k.isupper() and isinstance(v, int) and k != "MAX_FRAME"}


class WireError(Exception):
    pass


def encode(stream, op, obj=None, *parts):
    obj = dict(obj or {})
    if len(parts) > 1 or (parts and "parts" in obj):
        obj["parts"] = [len(p) for p in parts]
    j = json.dumps(obj, separators=(",", ":")).encode()
    payload = b"".join(parts)
    n = 4 + 1 + 2 + len(j) + len(payload)
    if n > MAX_FRAME or len(j) > 0xffff:
        raise WireError("frame too large")
    return _HEAD.pack(n, stream, op, len(j)) + j + payload


class Pulse:
    """The reading side of a link, and when bytes last came in (`at`, time.monotonic). It counts pieces, not frames: one of a
    megabyte takes a while on a slow line. `asked`: when the other side was last asked whether it is there (PING)."""

    def __init__(self, reader):
        self.reader, self.at, self.asked = reader, time.monotonic(), 0.0
        self.why = None         # why this side gave the link up

    async def readexactly(self, n):
        out = bytearray()
        while len(out) < n:
            piece = await self.reader.read(n - len(out))
            if not piece:
                raise asyncio.IncompleteReadError(bytes(out), n)
            out += piece
            self.at = time.monotonic()
        return bytes(out)


def split_parts(obj, payload):
    if "parts" not in obj:
        return [payload]
    out, off = [], 0
    for n in obj["parts"]:
        out.append(payload[off:off + n])
        off += n
    if off != len(payload):
        raise WireError("parts do not add up")
    return out


async def read_frame(reader):
    """Returns (stream, op, obj, payload). Raises asyncio.IncompleteReadError at EOF."""
    stream, op, jl, pl = await read_head(reader)
    return stream, op, *await read_rest(reader, jl, pl)


async def read_head(reader):
    """How a frame begins: (stream, op, length of its JSON, length of its payload). So what the rest takes is known before it is read."""
    n, stream, op, jl = _HEAD.unpack(await reader.readexactly(_HEAD.size))
    if not 7 <= n <= MAX_FRAME:
        raise WireError("bad frame length")
    if 7 + jl > n:
        raise WireError("bad JSON length")
    return stream, op, jl, n - 7 - jl


async def read_rest(reader, jl, pl):
    """(obj, payload) of the frame whose beginning was read_head's."""
    body = await reader.readexactly(jl + pl)
    try:
        obj = json.loads(body[:jl]) if jl else {}
    except (ValueError, RecursionError):
        raise WireError("bad JSON")
    if not isinstance(obj, dict):
        raise WireError("JSON must be an object")
    return obj, body[jl:]
