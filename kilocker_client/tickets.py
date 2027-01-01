"""Tickets: an app's signed permission for one end user's machine to use one grant (ticket mode).

A platform's server issues a ticket for an end user: it names the end user's session key (Ed25519, its private
half stays on the end user's machine and signs each stream's challenge), the platform's meter key (X25519; the
response key of every connection is sealed to it) and limits. The app key signs the exact ticket bytes.

Format `kilocker-ticket/2`: UTF-8, the magic line, then one `name=value` line per field in exactly this order,
each ending in "\\n", nothing else, at most 4096 bytes:

    kilocker-ticket/2
    ticket=tk_…                 id, [A-Za-z0-9_.-]{1,128}
    grant=gr_…
    app=cli_…
    session_key=<64 hex>        raw Ed25519 public key
    meter_key=<64 hex>          raw X25519 public key
    meter=<host>:<port>         the platform's response meter
    permit_key=<64 hex>|none    raw Ed25519 public key: every request needs a permit signed by it; none = no permits
    hosts=*|<h1>,<h2>           sorted, lower-case
    methods=*|<M1>,<M2>         sorted, upper-case
    paths=<p1>,<p2>             sorted, required; "/" + segments, "*" = one whole segment; never only "*"s
    uses=<n>|unlimited
    per_minute=<n>|unlimited
    bytes=<n>|unlimited         total declared request body bytes
    max_body_bytes=<n>
    max_streams=<n>
    ends=YYYY-MM-DDTHH:MM:SSZ
    created=YYYY-MM-DDTHH:MM:SSZ
    nonce=<32 hex>

Numbers are decimal without leading zeros. Parsing re-encodes and compares, so one byte string stands for given
fields. `tid` = lower-case hex SHA-256 of the bytes; the session proof, the meter envelope and every permit
bind it.

A permit (ticket with a `permit_key`) is the raw 64-byte Ed25519 signature by that key over

    kilocker-permit/1|<tid>|<conn>|<k>|<host>|<method>|<body_length>|<path>

`conn` is the connection id of READY (32 hex), `k` the number of the request on that connection (heads written so
far + 1), `host` the provider host of the stream, `method` / `path` / `body_length` those of the REQUEST; numbers
are decimal without leading zeros; the path is last because it may contain "|". The platform's meter signs one
before each request (`M_PERMIT`) and the client passes it in REQUEST; KiLocker writes no head without it.

The ticket file the sidecar reads (`--ticket FILE`) is JSON: {"ticket": "<exact text>", "ticket_sig": "<base64>"}.
"""
import base64
import dataclasses
import datetime as dt
import hashlib
import json
import os
import re

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

MAGIC = "kilocker-ticket/2"
PROOF_MAGIC = b"kilocker-ticket-proof/1|"
PROOF_MAGIC_2 = b"kilocker-ticket-proof/2|"
PERMIT_MAGIC = b"kilocker-permit/1|"
FIELDS = ("ticket", "grant", "app", "session_key", "meter_key", "meter", "permit_key", "hosts", "methods", "paths",
          "uses", "per_minute", "bytes", "max_body_bytes", "max_streams", "ends", "created", "nonce")
MAX_BYTES = 4096        # <= 4096 bytes, as grant terms

# Patterns end in \Z, never "$": "$" also matches before a final "\n".
_ID = re.compile(r"^[A-Za-z0-9_.-]{1,128}\Z")
_HEX64 = re.compile(r"^[0-9a-f]{64}\Z")
_HEX32 = re.compile(r"^[0-9a-f]{32}\Z")
_NUM = re.compile(r"^[1-9][0-9]{0,11}\Z")
_PORT = re.compile(r"^[1-9][0-9]{0,4}\Z")
_TIME = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\Z")
_HOST = re.compile(r"^[a-z0-9.-]{1,253}\Z")
_METHOD = re.compile(r"^[A-Z]{1,16}\Z")
# Same rule as KiLocker's sealed parser: the connector path syntax.
_PATH = re.compile(r"^(/([A-Za-z0-9._~:@!+=-]+|\*))+\$?\Z")   # "*" only as a whole segment


class TicketError(ValueError):
    pass


def fmt_time(t):
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _time(v):
    if not _TIME.match(v):
        raise TicketError("bad time")
    try:
        return dt.datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        raise TicketError("bad time")


def _check_path(p):
    if not _PATH.match(p):
        raise TicketError(f"bad path {p!r}")
    if all(seg in ("*", "") for seg in p.rstrip("$").split("/")):
        raise TicketError(f"path {p!r} names no endpoint")


@dataclasses.dataclass(frozen=True)
class Ticket:
    ticket: str
    grant: str
    app: str
    session_key: str
    meter_key: str
    meter: str
    permit_key: str | None  # None = "none": no permits
    hosts: tuple            # () = "*"
    methods: tuple          # () = "*"
    paths: tuple
    uses: int | None
    per_minute: int | None
    bytes: int | None
    max_body_bytes: int
    max_streams: int
    ends: dt.datetime
    created: dt.datetime
    nonce: str

    def encode(self):
        unl = lambda n: "unlimited" if n is None else str(n)
        v = {"ticket": self.ticket, "grant": self.grant, "app": self.app, "session_key": self.session_key,
             "meter_key": self.meter_key, "meter": self.meter, "permit_key": self.permit_key or "none",
             "hosts": ",".join(self.hosts) or "*",
             "methods": ",".join(self.methods) or "*", "paths": ",".join(self.paths), "uses": unl(self.uses),
             "per_minute": unl(self.per_minute), "bytes": unl(self.bytes),
             "max_body_bytes": str(self.max_body_bytes), "max_streams": str(self.max_streams),
             "ends": fmt_time(self.ends), "created": fmt_time(self.created), "nonce": self.nonce}
        return ("".join([MAGIC + "\n"] + [f"{k}={v[k]}\n" for k in FIELDS])).encode()

    @property
    def tid(self):
        return tid(self.encode())

    @property
    def meter_addr(self):
        h, _, p = self.meter.rpartition(":")
        return h, int(p)


def tid(ticket_bytes):
    return hashlib.sha256(ticket_bytes).hexdigest()


def parse(data):
    """Ticket from its exact bytes (or str), or TicketError."""
    if isinstance(data, str):
        data = data.encode()
    if not isinstance(data, bytes) or len(data) > MAX_BYTES:
        raise TicketError(f"a ticket is at most {MAX_BYTES} bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise TicketError("a ticket is UTF-8")
    lines = text.split("\n")
    if lines[-1] != "" or lines[0] != MAGIC or len(lines) != len(FIELDS) + 2:
        raise TicketError(f"not a {MAGIC} ticket")
    v = {}
    for name, line in zip(FIELDS, lines[1:-1]):
        k, sep, val = line.partition("=")
        if k != name or not sep:
            raise TicketError(f"expected {name}")
        v[name] = val
    for k in ("ticket", "grant", "app"):
        if not _ID.match(v[k]):
            raise TicketError(f"bad {k}")
    for k in ("session_key", "meter_key"):
        if not _HEX64.match(v[k]):
            raise TicketError(f"bad {k}")
    if not _HEX32.match(v["nonce"]):
        raise TicketError("bad nonce")
    if v["permit_key"] != "none" and not _HEX64.match(v["permit_key"]):
        raise TicketError("bad permit_key")
    mh, sep, mp = v["meter"].rpartition(":")
    if not sep or not _HOST.match(mh) or not _PORT.match(mp) or int(mp) > 65535:
        raise TicketError("bad meter")

    def lst(k, pat):
        if v[k] == "*":
            return ()
        items = tuple(v[k].split(","))
        if any(not pat.match(x) for x in items) or list(items) != sorted(set(items)):
            raise TicketError(f"bad {k}")
        return items
    hosts, methods = lst("hosts", _HOST), lst("methods", _METHOD)
    paths = tuple(v["paths"].split(","))
    for p in paths:
        _check_path(p)
    if list(paths) != sorted(set(paths)):
        raise TicketError("paths must be sorted and distinct")

    def num(k, unlimited=False):
        if unlimited and v[k] == "unlimited":
            return None
        if not _NUM.match(v[k]):
            raise TicketError(f"bad {k}")
        return int(v[k])
    t = Ticket(ticket=v["ticket"], grant=v["grant"], app=v["app"], session_key=v["session_key"],
               meter_key=v["meter_key"], meter=v["meter"],
               permit_key=None if v["permit_key"] == "none" else v["permit_key"], hosts=hosts, methods=methods,
               paths=paths,
               uses=num("uses", True), per_minute=num("per_minute", True), bytes=num("bytes", True),
               max_body_bytes=num("max_body_bytes"), max_streams=num("max_streams"),
               ends=_time(v["ends"]), created=_time(v["created"]), nonce=v["nonce"])
    if t.ends <= t.created:
        raise TicketError("the ticket ends before it starts")
    if t.encode() != data:
        raise TicketError("ticket is not in canonical form")
    return t


def _raw(pub):
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def make_ticket(*, ticket, grant, app, session_key, meter_key, meter, paths, permit_key=None, hosts=(), methods=(),
                uses=None, per_minute=None, bytes=None, max_body_bytes, max_streams, ends, created=None, nonce=None):
    """Encode a ticket (sorting the lists). session_key / meter_key / permit_key: public key objects or 64-hex
    strings; permit_key None = a ticket without permits."""
    hexkey = lambda k: k if isinstance(k, str) else _raw(k).hex()
    t = Ticket(ticket=ticket, grant=grant, app=app, session_key=hexkey(session_key), meter_key=hexkey(meter_key),
               meter=meter, permit_key=None if permit_key is None else hexkey(permit_key),
               hosts=tuple(sorted(set(h.lower() for h in hosts))),
               methods=tuple(sorted(set(m.upper() for m in methods))), paths=tuple(sorted(set(paths))),
               uses=uses, per_minute=per_minute, bytes=bytes, max_body_bytes=max_body_bytes,
               max_streams=max_streams, ends=ends,
               created=(created or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0),
               nonce=nonce or os.urandom(16).hex())
    data = t.encode()
    parse(data)             # same rules as a reader applies
    return data


def sign_ticket(app_key, ticket_bytes):
    """The app key's Ed25519 signature over the exact ticket bytes (for the platform's server)."""
    parse(ticket_bytes)
    return app_key.sign(ticket_bytes)


def verify_ticket(app_public_key, ticket_bytes, sig):
    """app_public_key: Ed25519PublicKey or "ed25519:<base64url>". Raises TicketError."""
    if isinstance(app_public_key, str):
        if not app_public_key.startswith("ed25519:"):
            raise TicketError("bad app public key")
        b = app_public_key[8:]
        app_public_key = Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(b + "=" * (-len(b) % 4)))
    try:
        app_public_key.verify(sig, ticket_bytes)
    except Exception:
        raise TicketError("ticket signature does not verify")
    return parse(ticket_bytes)


def session_proof_message(ticket_id_hash, host, challenge, client_key=None):
    """What the session key signs on each stream: tid | host | the 32 challenge bytes, and behind them the key this client
    made for the connection (channel.py; None: this KiLocker has no channel yet)."""
    message = ticket_id_hash.encode() + b"|" + host.encode() + b"|" + challenge
    return PROOF_MAGIC + message if client_key is None else PROOF_MAGIC_2 + message + client_key


# --- permits ------------------------------------------------------------------------------------------

def _count(n, least):
    return isinstance(n, int) and not isinstance(n, bool) and n >= least


def permit_message(tid, conn, k, host, method, body_length, path):
    """The exact bytes a permit signs. host and method never contain "|" (the path, last, may)."""
    if not (isinstance(tid, str) and _HEX64.match(tid) and isinstance(conn, str) and _HEX32.match(conn)):
        raise TicketError("bad permit: tid is 64 hex, conn 32 hex")
    if not (_count(k, 1) and _count(body_length, 0)):
        raise TicketError("bad permit: k is a whole number from 1, body_length from 0")
    if not all(isinstance(x, str) for x in (host, method, path)) or "|" in host or "|" in method:
        raise TicketError("bad permit: host, method and path are text, host and method without '|'")
    try:
        return PERMIT_MAGIC + f"{tid}|{conn}|{k}|{host}|{method}|{body_length}|{path}".encode()
    except UnicodeEncodeError:
        raise TicketError("bad permit: not UTF-8")


def sign_permit(permit_private_key, tid, conn, k, host, method, body_length, path):
    """For the platform's meter: the permit (raw 64-byte Ed25519 signature) for request k of connection conn."""
    return permit_private_key.sign(permit_message(tid, conn, k, host, method, body_length, path))


def verify_permit(permit_key, permit, tid, conn, k, host, method, body_length, path):
    """permit_key: the ticket's permit_key (64 hex) or an Ed25519PublicKey. Raises TicketError unless `permit` is
    that key's signature for exactly this request."""
    if isinstance(permit_key, str):
        if not _HEX64.match(permit_key):
            raise TicketError("bad permit key")
        permit_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(permit_key))
    msg = permit_message(tid, conn, k, host, method, body_length, path)
    if not isinstance(permit, bytes) or len(permit) != 64:
        raise TicketError("a permit is a 64-byte Ed25519 signature")
    try:
        permit_key.verify(permit, msg)
    except Exception:
        raise TicketError("permit does not verify")


# --- key files ----------------------------------------------------------------------------------------

def _write_private(path, key):
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)


def _load_private(path, kind):
    with open(path, "rb") as f:
        k = serialization.load_pem_private_key(f.read(), None)
    if not isinstance(k, kind):
        raise ValueError(f"{path}: not an {kind.__name__.replace('PrivateKey', '')} private key")
    return k


def new_session_key(path):
    """Write a new Ed25519 session key to `path` (0600, never overwritten); returns the public key as 64 hex,
    for the platform's server to put in the ticket."""
    k = Ed25519PrivateKey.generate()
    _write_private(path, k)
    return _raw(k.public_key()).hex()


def load_session_key(path):
    return _load_private(path, Ed25519PrivateKey)


def new_meter_key(path):
    """Write a new X25519 meter key (for the platform's meter); returns the public key as 64 hex."""
    k = X25519PrivateKey.generate()
    _write_private(path, k)
    return _raw(k.public_key()).hex()


def load_meter_key(path):
    return _load_private(path, X25519PrivateKey)


def new_permit_key(path):
    """Write a new Ed25519 permit key (for the platform's meter, which signs permits with it); returns the public
    key as 64 hex, for the ticket's permit_key."""
    k = Ed25519PrivateKey.generate()
    _write_private(path, k)
    return _raw(k.public_key()).hex()


def load_permit_key(path):
    return _load_private(path, Ed25519PrivateKey)


def write_ticket_file(path, ticket_bytes, sig):
    parse(ticket_bytes)
    body = json.dumps({"ticket": ticket_bytes.decode(), "ticket_sig": base64.b64encode(sig).decode()}, indent=1)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(body + "\n")


def load_ticket_file(path):
    """-> (Ticket, exact ticket bytes, signature bytes). The signature is checked by KiLocker, not here (the
    end user's machine need not know the app key)."""
    with open(path) as f:
        try:
            j = json.load(f)
            raw = j["ticket"].encode()
            sig = base64.b64decode(j["ticket_sig"], validate=True)
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            raise TicketError(f"{path}: not a ticket file ({e})")
    if len(sig) != 64:
        raise TicketError(f"{path}: ticket_sig is not an Ed25519 signature")
    return parse(raw), raw, sig
