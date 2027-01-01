"""The client's own check of the provider: before it sends the final flight, the client
authenticates the server from the bytes it carried itself.

KiLocker built the ClientHello and finished the handshake, but every byte went through this machine. With the
server handshake traffic secret (READY `server_hs_secret`, server direction only, it opens nothing the client
could write with) the client decrypts the server's handshake records and checks:

  - no HelloRetryRequest; TLS 1.3; the suite READY names; ClientHello SNI == the host it asked for;
  - the certificate chain and host name against public roots (certifi, the same Mozilla store KiLocker pins, or a
    bundle the operator names), with cryptography's web-PKI policy (validity, key usage, SAN);
  - CertificateVerify: the leaf key signed this transcript (this ClientHello, this ServerHello);
  - the server Finished under that secret, and that READY's `leftover` is exactly what followed it.

Any failure → CheckError; the caller closes the stream without sending the flight.
"""
import functools
import hashlib
import hmac
import ipaddress
import struct
import warnings

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.x509.verification import PolicyBuilder, Store

from .tls import SUITES, _expand_label

SUITE_IDS = {0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
             0x1303: "TLS_CHACHA20_POLY1305_SHA256"}
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
CT_CCS, CT_ALERT, CT_HANDSHAKE, CT_APP = 20, 21, 22, 23
HS_CLIENT_HELLO, HS_SERVER_HELLO, HS_EE, HS_CERT, HS_CERT_REQ, HS_CV, HS_FINISHED = 1, 2, 8, 11, 13, 15, 20
SIG_SCHEMES = {
    0x0403: ("ecdsa", hashes.SHA256, ec.SECP256R1), 0x0503: ("ecdsa", hashes.SHA384, ec.SECP384R1),
    0x0603: ("ecdsa", hashes.SHA512, ec.SECP521R1),
    0x0804: ("rsa_pss", hashes.SHA256, None), 0x0805: ("rsa_pss", hashes.SHA384, None),
    0x0806: ("rsa_pss", hashes.SHA512, None), 0x0807: ("ed25519", None, None),
}
MAX_CHAIN = 10          # certificates a server may send: real ones send 2 to 5


class CheckError(Exception):
    pass


def default_roots():
    import certifi
    return certifi.where()


@functools.lru_cache(maxsize=8)
def load_roots(path):
    with open(path, "rb") as f, warnings.catch_warnings():
        warnings.simplefilter("ignore")
        certs = x509.load_pem_x509_certificates(f.read())
    return Store(certs)


def _records(data):
    """-> [(type, header, body)], rest (an incomplete record at the end)."""
    out, off = [], 0
    while len(data) - off >= 5:
        n = struct.unpack("!H", data[off + 3:off + 5])[0]
        if len(data) - off < 5 + n:
            break
        out.append((data[off], data[off:off + 5], data[off + 5:off + 5 + n]))
        off += 5 + n
    return out, data[off:]


def _messages(buf):
    """Split complete handshake messages off the front of buf (bytearray). -> [(type, full message)]."""
    out = []
    while len(buf) >= 4:
        n = int.from_bytes(buf[1:4], "big")
        if len(buf) < 4 + n:
            break
        out.append((buf[0], bytes(buf[:4 + n])))
        del buf[:4 + n]
    return out


def client_hello_sni(msg):
    """The server_name of a ClientHello handshake message (type + length + body)."""
    b = msg[4:]
    off = 2 + 32
    off += 1 + b[off]
    off += 2 + struct.unpack("!H", b[off:off + 2])[0]
    off += 1 + b[off]
    end = off + 2 + struct.unpack("!H", b[off:off + 2])[0]
    off += 2
    while off + 4 <= end:
        t, n = struct.unpack("!HH", b[off:off + 4])
        d = b[off + 4:off + 4 + n]
        off += 4 + n
        if t == 0:              # server_name: list<name_type u8, name u16-vector>
            if len(d) >= 5 and d[2] == 0:
                ln = struct.unpack("!H", d[3:5])[0]
                return d[5:5 + ln].decode("ascii", "replace").lower()
    return None


def _server_hello(msg):
    """-> (suite id, version bytes). Raises on HelloRetryRequest."""
    b = msg[4:]
    if b[2:34] == HRR_RANDOM:
        raise CheckError("server sent HelloRetryRequest (refused)")
    off = 34
    off += 1 + b[off]
    suite = struct.unpack("!H", b[off:off + 2])[0]
    off += 3
    end = off + 2 + struct.unpack("!H", b[off:off + 2])[0]
    off += 2
    version = None
    while off + 4 <= end:
        t, n = struct.unpack("!HH", b[off:off + 4])
        if t == 43:
            version = b[off + 4:off + 4 + n]
        off += 4 + n
    return suite, version


def _cert_list(body):
    """The DER certificates of a Certificate message (RFC 8446 4.4.2). Every length in it is held against what is there before
    anything is read or counted by it: whoever is on the way to the provider can write it."""
    def vector(at, width, end):
        start = at + width
        stop = start + int.from_bytes(body[at:start], "big")
        if start > end or stop > end:
            raise CheckError("the server's certificate message is cut short")
        return start, stop

    off, end = vector(vector(0, 1, len(body))[1], 3, len(body))
    if end != len(body):
        raise CheckError("the server's certificate message has bytes behind its list")
    ders = []
    while off < end:
        start, stop = vector(off, 3, end)
        if start == stop or len(ders) == MAX_CHAIN:
            raise CheckError(f"the server sent an empty certificate, or more than {MAX_CHAIN}")
        ders.append(body[start:stop])
        off = vector(stop, 2, end)[1]               # behind this certificate's extensions
    return ders


def _verify_chain(ders, host, roots):
    if not ders:
        raise CheckError("server sent no certificate")
    try:
        certs = [x509.load_der_x509_certificate(d) for d in ders]
        try:
            name = x509.IPAddress(ipaddress.ip_address(host))
        except ValueError:
            name = x509.DNSName(host)
        chain = PolicyBuilder().store(load_roots(roots)).build_server_verifier(name).verify(certs[0], certs[1:])
    except Exception as e:
        raise CheckError(f"certificate rejected for {host}: {e}") from e
    return certs[0], len(chain)


def _verify_cv(leaf, cv_body, digest):
    scheme = int.from_bytes(cv_body[0:2], "big")
    sig = cv_body[4:4 + int.from_bytes(cv_body[2:4], "big")]
    if scheme not in SIG_SCHEMES:
        raise CheckError(f"unsupported CertificateVerify scheme 0x{scheme:04x}")
    kind, h, curve = SIG_SCHEMES[scheme]
    content = b"\x20" * 64 + b"TLS 1.3, server CertificateVerify\x00" + digest
    pub = leaf.public_key()
    try:
        if kind == "ecdsa":
            if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, curve):
                raise CheckError("CertificateVerify scheme does not match the certificate key")
            pub.verify(sig, content, ec.ECDSA(h()))
        elif kind == "rsa_pss":
            if not isinstance(pub, rsa.RSAPublicKey):
                raise CheckError("CertificateVerify scheme does not match the certificate key")
            pub.verify(sig, content, padding.PSS(mgf=padding.MGF1(h()), salt_length=h.digest_size), h())
        else:
            if not isinstance(pub, ed25519.Ed25519PublicKey):
                raise CheckError("CertificateVerify scheme does not match the certificate key")
            pub.verify(sig, content)
    except CheckError:
        raise
    except Exception as e:
        raise CheckError(f"CertificateVerify signature invalid: {e}") from e
    return f"0x{scheme:04x}"


def check_client_hello(data, host):
    """`data` is one ClientHello that names `host`, and nothing besides. Returns the message. Checked before a byte of it goes out:
    it comes from KiLocker, and it goes to the provider from this machine's address."""
    recs, rest = _records(data)
    if rest or not recs or any(t != CT_HANDSHAKE for t, _, _ in recs):
        raise CheckError("ClientHello is not a handshake record")
    buf = bytearray(b"".join(b for _, _, b in recs))
    msgs = _messages(buf)
    if len(msgs) != 1 or buf or msgs[0][0] != HS_CLIENT_HELLO:
        raise CheckError("not one ClientHello")
    ch = msgs[0][1]
    try:
        sni = client_hello_sni(ch)
    except (IndexError, struct.error):
        raise CheckError("ClientHello is cut short") from None
    if sni != host.lower():
        raise CheckError(f"ClientHello names {sni!r}, not {host.lower()!r}")
    return ch


def verify_handshake(client_hello, server_bytes, server_hs_secret, suite_name, host, roots=None):
    """client_hello: the bytes the client sent (KiLocker's HS_OUT payload). server_bytes: every byte read from the
    server up to READY. Returns (leftover, info): the server bytes after the server Finished, and a summary."""
    host = host.lower()
    roots = roots or default_roots()
    transcript = [check_client_hello(client_hello, host)]
    if suite_name not in SUITES:
        raise CheckError(f"unknown suite {suite_name!r}")
    hname, key_len, aead = SUITES[suite_name]

    data, off, plain = bytes(server_bytes), 0, bytearray()
    state, seq, cipher, iv = "sh", 0, None, None
    leaf = None
    info = {"host": host}
    while True:
        if len(data) - off < 5:
            raise CheckError("server handshake incomplete")
        ctype = data[off]
        n = struct.unpack("!H", data[off + 3:off + 5])[0]
        if len(data) - off < 5 + n:
            raise CheckError("server handshake incomplete")
        header, body = data[off:off + 5], data[off + 5:off + 5 + n]
        off += 5 + n
        if ctype == CT_CCS:
            continue
        if ctype == CT_ALERT:
            raise CheckError(f"server alert {body.hex()}")
        if state == "sh":
            if ctype != CT_HANDSHAKE:
                raise CheckError(f"record type {ctype} before ServerHello")
            plain += body
            msgs = _messages(plain)
            if not msgs:
                continue
            t, sh = msgs[0]
            if t != HS_SERVER_HELLO or len(msgs) > 1 or plain:
                raise CheckError("expected exactly a ServerHello")
            suite_id, version = _server_hello(sh)
            if version != b"\x03\x04":
                raise CheckError("server did not negotiate TLS 1.3")
            if SUITE_IDS.get(suite_id) != suite_name:
                raise CheckError(f"ServerHello suite 0x{suite_id:04x} is not {suite_name}")
            transcript.append(sh)
            key = _expand_label(hname, server_hs_secret, b"key", key_len)
            iv = _expand_label(hname, server_hs_secret, b"iv", 12)
            cipher = ChaCha20Poly1305(key) if aead == "chacha" else AESGCM(key)
            state = "ee"
            continue
        if ctype != CT_APP:
            raise CheckError(f"unexpected record type {ctype} in the server flight")
        nonce = (int.from_bytes(iv, "big") ^ seq).to_bytes(12, "big")
        try:
            inner = cipher.decrypt(nonce, body, header)
        except Exception:
            raise CheckError("server handshake record does not decrypt with server_hs_secret")
        seq += 1
        inner = inner.rstrip(b"\x00")
        if not inner or inner[-1] != CT_HANDSHAKE:
            raise CheckError("non-handshake record before the server Finished")
        plain += inner[:-1]
        for t, msg in _messages(plain):
            if state == "ee" and t == HS_EE:
                state = "cert"
            elif state == "cert" and t == HS_CERT:
                leaf, info["chain_len"] = _verify_chain(_cert_list(msg[4:]), host, roots)
                state = "cv"
            elif state == "cv" and t == HS_CV:
                info["sig"] = _verify_cv(leaf, msg[4:], hashlib.new(hname, b"".join(transcript)).digest())
                state = "fin"
            elif state == "fin" and t == HS_FINISHED:
                fk = _expand_label(hname, server_hs_secret, b"finished", hashlib.new(hname).digest_size)
                want = hmac.new(fk, hashlib.new(hname, b"".join(transcript)).digest(), hname).digest()
                if not hmac.compare_digest(want, msg[4:]):
                    raise CheckError("server Finished does not verify")
                if plain:
                    raise CheckError("handshake bytes after the server Finished")
                info["transcript"] = hashlib.new(hname, b"".join([*transcript, msg])).digest()
                info.update(subject=leaf.subject.rfc4514_string(), issuer=leaf.issuer.rfc4514_string(),
                            not_after=leaf.not_valid_after_utc.isoformat(), suite=suite_name)
                return data[off:], info
            else:
                raise CheckError(f"unexpected handshake message {t} (expecting {state})")
            transcript.append(msg)
