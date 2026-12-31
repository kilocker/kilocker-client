"""The client side's share of TLS 1.3: reading responses, sealing body records.

Names: L is this client (the sidecar or SDK), C is KiLocker's sealed code (the custodian), which alone
holds the key. L holds the server-direction traffic secret (to read responses) and, per
body record, the keystream (and in onetime_key mode the record's one-time
Poly1305 key) that C hands out. L never holds a client write key. This module
does not import the service package: it ships on its own.
"""
import hashlib
import hmac
import struct

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.poly1305 import Poly1305

CT_ALERT, CT_HANDSHAKE, CT_APPLICATION_DATA, CT_CCS = 21, 22, 23, 20
MAX_PLAINTEXT = 16384
MAX_HANDSHAKE = 1 << 18      # a message after the handshake: the largest session ticket is half of it
SUITES = {  # name -> (hash, key length, aead)
    "TLS_AES_128_GCM_SHA256": ("sha256", 16, "gcm"),
    "TLS_AES_256_GCM_SHA384": ("sha384", 32, "gcm"),
    "TLS_CHACHA20_POLY1305_SHA256": ("sha256", 32, "chacha"),
}


class TLSAlert(Exception):
    def __init__(self, level, desc):
        super().__init__(f"TLS alert level={level} description={desc}")
        self.level, self.desc = level, desc


def _expand_label(hash_name, secret, label, length):
    full = b"tls13 " + label
    info = struct.pack("!H", length) + bytes([len(full)]) + full + b"\x00"
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(secret, t + info + bytes([i]), hash_name).digest()
        out += t
        i += 1
    return out[:length]


def app_aad(n):
    return bytes([CT_APPLICATION_DATA]) + b"\x03\x03" + struct.pack("!H", n)


def body_chunks(body):
    """The record split C uses: 16384-byte plaintext chunks."""
    return [body[i:i + MAX_PLAINTEXT] for i in range(0, len(body), MAX_PLAINTEXT)]


def seal_body_record(chunk, keystream, onetime_key=None):
    """Return (ciphertext, wire_record_or_None). With a one-time key the record is
    complete; without one (AES-GCM) C supplies the tag for the ciphertext."""
    inner = chunk + bytes([CT_APPLICATION_DATA])
    if len(keystream) != len(inner):
        raise ValueError("keystream length does not match the record")
    ct = (int.from_bytes(inner, "big") ^ int.from_bytes(keystream, "big")).to_bytes(len(inner), "big")
    if onetime_key is None:
        return ct, None
    aad = app_aad(len(ct) + 16)
    pad = lambda b: b + b"\x00" * (-len(b) % 16)
    tag = Poly1305.generate_tag(onetime_key, pad(aad) + pad(ct) + struct.pack("<QQ", len(aad), len(ct)))
    return ct, aad + ct + tag


class ResponseReader:
    """Decrypts the server's records in order. feed() raw bytes, then read() plaintext."""

    def __init__(self, suite_name, server_secret, rx_seq=0):
        self.hash_name, self.key_len, self.aead = SUITES[suite_name]
        self.hash_len = hashlib.new(self.hash_name).digest_size
        self._set_secret(server_secret)
        self.seq = rx_seq
        self.buf = bytearray()
        self.hs = bytearray()        # a handshake message that is not whole yet
        self.closed = False          # close_notify received
        self.peer_requested_update = False

    def _set_secret(self, secret):
        self.secret = secret
        key = _expand_label(self.hash_name, secret, b"key", self.key_len)
        self.iv = _expand_label(self.hash_name, secret, b"iv", 12)
        self.cipher = ChaCha20Poly1305(key) if self.aead == "chacha" else AESGCM(key)

    def feed(self, data):
        self.buf += data

    def records(self):
        """Yield application-data plaintext from every complete record buffered."""
        while len(self.buf) >= 5:
            n = struct.unpack("!H", self.buf[3:5])[0]
            if len(self.buf) < 5 + n:
                return
            header, body = bytes(self.buf[:5]), bytes(self.buf[5:5 + n])
            del self.buf[:5 + n]
            if header[0] == CT_CCS:
                continue
            if header[0] == CT_ALERT and len(body) == 2:       # plaintext alert (should not happen after the handshake)
                raise TLSAlert(body[0], body[1])
            nonce = (int.from_bytes(self.iv, "big") ^ self.seq).to_bytes(12, "big")
            inner = self.cipher.decrypt(nonce, body, header)
            self.seq += 1
            i = len(inner) - 1
            while i >= 0 and inner[i] == 0:
                i -= 1
            ctype, pt = inner[i], inner[:i]
            if self.hs and ctype != CT_HANDSHAKE:
                raise ValueError("another record inside a TLS handshake message")
            if ctype == CT_APPLICATION_DATA:
                yield pt
            elif ctype == CT_ALERT:
                if len(pt) != 2:
                    raise ValueError("a malformed TLS alert")
                if pt[1] == 0:
                    self.closed = True
                    return
                if pt[1] == 90:         # user_canceled: a close_notify follows (RFC 8446 6.1), what came before stands
                    continue
                raise TLSAlert(pt[0], pt[1])
            elif ctype == CT_HANDSHAKE:
                self._handshake(pt)

    def _handshake(self, data):
        self.hs += data                         # a message may span records, and a record hold several (RFC 8446 5.1)
        while len(self.hs) >= 4:
            t, n = self.hs[0], int.from_bytes(self.hs[1:4], "big")
            if n > MAX_HANDSHAKE:
                raise ValueError("a TLS handshake message too long")
            if len(self.hs) < 4 + n:
                return
            body = bytes(self.hs[4:4 + n])
            del self.hs[:4 + n]
            if t == 24:                         # KeyUpdate from the server: the last thing in its record (RFC 8446 5.1)
                if self.hs:
                    raise ValueError("data after a KeyUpdate in the same record")
                self._set_secret(_expand_label(self.hash_name, self.secret, b"traffic upd", self.hash_len))
                self.seq = 0
                if body and body[0] == 1:
                    self.peer_requested_update = True   # finish this response, then close
            # NewSessionTicket (4) and anything else post-handshake: ignored
