"""The channel between this client and KiLocker's sealed code, one per connection to a provider.

KiLocker's service carries what the two say to each other; it can neither read the material for a request's body nor make a
request of its own. For each connection the client makes an X25519 key and signs its public half together with the challenge. Once the
provider's handshake is done the sealed code sends a secret that only this key opens, and only on the connection whose handshake
this client carried and checked. Under it the client puts a MAC on every request, and gets the head written for that request and
the body's material encrypted.
"""
import hashlib
import hmac

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from .meter import HPKE_SUITE

VERSION = 1
SECRET_BYTES = 32


class ChannelError(Exception):
    pass


def new_key():
    """(the private key, its public half as bytes)"""
    k = X25519PrivateKey.generate()
    return k, k.public_key().public_bytes_raw()


def packed(label, *items):
    """One byte string for a list of values, each behind its length: no two lists give the same."""
    parts = [x if isinstance(x, bytes) else str(x).encode() for x in (label, *items)]
    return b"".join(len(p).to_bytes(4, "big") + p for p in parts)


def info(name, conn, transcript):
    return f"kilocker-channel/{VERSION}|{name}|{conn}|".encode() + transcript


class Channel:
    def __init__(self, secret):
        key = lambda use: HKDFExpand(SHA256(), 32, f"kilocker-channel/{VERSION} {use}".encode()).derive(secret)
        self._mac, self._box = key("request"), ChaCha20Poly1305(key("window"))

    @classmethod
    def open(cls, private, envelope, name, conn, transcript):
        """(the channel, what came beside its secret). `transcript`: the hash of the handshake this client checked itself."""
        try:
            got = HPKE_SUITE.decrypt(envelope, private, info(name, conn, transcript))
        except (InvalidTag, TypeError, ValueError):
            raise ChannelError("KiLocker's channel does not open: it is not for this connection") from None
        if len(got) < SECRET_BYTES:
            raise ChannelError("KiLocker's channel has no secret")
        return cls(got[:SECRET_BYTES]), got[SECRET_BYTES:]

    def _sign(self, message):
        return hmac.new(self._mac, message, hashlib.sha256).digest()

    def request(self, number, method, path, headers, body_length, keep_alive):
        """The MAC for the n-th request of the connection."""
        return self._sign(packed("kilocker-request/1", number, method, path, body_length, int(keep_alive), len(headers),
                                 *[x for h in headers for x in h]))

    def tags(self, seq, ciphertexts):
        """The MAC for the ciphertexts whose tags are asked for, from record `seq` on."""
        return self._sign(packed("kilocker-tags/1", seq, len(ciphertexts), *ciphertexts))

    def _opened(self, seq, sealed, aad, what):
        try:
            return self._box.decrypt(seq.to_bytes(12, "big"), sealed, aad)
        except (InvalidTag, OverflowError, TypeError, ValueError):
            raise ChannelError(f"{what} is not what KiLocker's sealed code sent for this request") from None

    def head(self, mac, body_seq, keep_alive, sealed):
        """The records of the head written for the request that `mac` was made for."""
        if type(body_seq) is not int or type(keep_alive) is not bool:
            raise ChannelError("KiLocker's answer to the request is not one")
        return self._opened(body_seq - 1, sealed, packed("kilocker-head/1", mac, body_seq, int(keep_alive)), "the request's head")

    def window(self, seq, sealed):
        """The keystream and one-time keys of the window that begins with record `seq`."""
        return self._opened(seq, sealed, packed("kilocker-window/1"), "the material for the request's body")
