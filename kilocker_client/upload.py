"""Upload an API key to KiLocker so that only the sealed code can read it.

    kilocker-upload add    --server https://app.kilocker.com --email you@example.com --connector openai \
                           --pcr0 <published PCR0> [--label NAME] [--hours N] [--key-file PATH]
                           [--new-authenticator | --owner own_... --seed-file PATH | --code N]
                           [--host HOST [--base /PREFIX]]
    --host: a provider whose keys each have a host of their own needs it: --connector azure-openai
    --host your-resource.openai.azure.com, or --connector openai-compatible --host api.example.com for any provider
    that speaks the OpenAI API (--base: the path its API lives under, if any). The key is only ever sent there.
    kilocker-upload rotate --server ... --email ... --key-id key_... --connector openai --pcr0 <published PCR0>
                           [--key-file PATH] --owner own_... --seed-file PATH | --code N
                           [--host HOST [--base /PREFIX]]
    --connector, --host and --base as the key was stored: the command refuses when the service lists others, because
    they decide who receives the new key.
    kilocker-upload approve --server ... --token kot_... --app cli_... --app-key ed25519:... --key-id key_...
                           --seed-file PATH | --code N --pcr0 <published PCR0> [--uses N] [--per-minute N] [--days N] [--max-body-mb N] [--direct]
                           [--host HOST [--base /PREFIX]] [--redirect-uri URI --state S]
    kilocker-upload verify --server https://app.kilocker.com --pcr0 <PCR0[,PCR0...]> | --pcr0 @kilocker-pcr0.json
    kilocker-upload verify DOCUMENT_FILE --pcr0 ... [--nonce HEX] [--allow-local]

verify asks the server for a fresh attestation (no account needed: GET /v1/attestation?nonce=<hex>) and checks
it here: signed by AWS (chain to the pinned Nitro Enclaves root), made for the nonce it just sent, the running
code's measurement (PCR0) in your list and not a debug-mode enclave; then the sealed code's own reading of the KMS
key policy that guards stored keys: passed its check, read within the last 5 minutes, and every code measurement
the policy lets decrypt is in your list. Exit 0 only if all of that holds. The list of published measurements:
https://kilocker.com/.well-known/kilocker-pcr0.json (pass it with --pcr0 @FILE).

add / rotate / approve sign in with the emailed link (--email), or with an owner token (--token, or
KILOCKER_OWNER_TOKEN) made on the console's Keys page for scripts such as a platform's CI test seller.

What it does, all on your machine:
 1. signs in with the emailed sign-in link (you paste it; the session ends when the command does);
 2. fetches the sealed code's upload key with an attestation document, made for a fresh random nonce;
 3. verifies the document itself: COSE_Sign1 ES384 signature, certificate chain to the AWS Nitro
    Enclaves root (pinned by its SHA-256 fingerprint below), certificates valid at the document's time,
    PCR0 (the measurement of the sealed code) in the list you pass, the nonce; and the sealed code's own
    reading of the KMS key policy, as `verify` does: pass the whole published list (--pcr0 @FILE), for the
    policy may name more than one measurement;
 4. encrypts the key to the upload key in the document (envelope below) and posts only the envelope.
It shares no code with the service: everything a verifier must trust is in this file.

Approval method. Every key is bound to its owner's approval method, which approves each grant: a passkey
(set up in the console) or an authenticator app. On the account's first key, `--new-authenticator` sets up an
authenticator app: the sealed code makes the seed and returns it encrypted to this command only, which prints
the otpauth:// link and the secret to add to your app, then asks for a code to confirm. Later keys name the
account's existing method (the command prints which) and need a proof from it (next paragraph).

Store proof. Storing a key under an approval method that already exists (a further key with `add`, or `rotate`)
needs a proof from that method for exactly this envelope; the sealed code checks it before it seals anything, so
signing in to an account is not enough to put a key under its owner's approval method. For an authenticator-app
account pass --seed-file (the base32 secret; the command computes the code) or --code: the code is encrypted to
the sealed code bound to the store message below and posted with the envelope as `proof`. A passkey signs in a
browser, so further keys of a passkey account are stored on the page; this command refuses before it sends
anything. The account's first key sets the method and sends no proof. One code may be used once to store and once
to approve; with --seed-file a code already used is retried once at the next step.

Scripted approval (`approve`, authenticator accounts): asks the service for the exact terms of a grant to an
app, computes the code from the seed you stored (--seed-file: the base32 secret) or takes --code, encrypts it to
the sealed code bound to SHA-256 of those terms (a code box) and posts terms and box. The sealed code checks the
code against the seed it sealed, once per 30-second step; with --seed-file a code already used is retried once
at the next step. The token alone approves nothing.

Attestation kinds
  nitro  produced by the AWS Nitro Secure Module inside an enclave. The only kind accepted by default.
  local  the sealed code runs as an ordinary process (development, and production before the
         enclave). Same document shape, but signed by a certificate the process made for itself
         (module_id "kilocker-local-not-attested", PCRs all zero): it proves nothing about the code.
         Accepted only with --allow-local / allow_local=True.

user_data of the document (CBOR): {"v": 1, "upload_key": <65-byte uncompressed P-256 point>,
  "started": <epoch s the sealed code started>, "kms": null | {"key": <32 bytes, SHA-256 of the KMS key ARN>,
  "policy": <32 bytes, SHA-256 of the key policy as canonical JSON (sorted keys, no whitespace)> | null,
  "ok": true | false | null, "images": [<48-byte PCR0 the policy lets decrypt>, ...], "refused": [text],
  "reported": [text], "checked": <epoch s the sealed code last read the policy> | null}}
  "kms" is the sealed code's own reading of the key policy and grants of the KMS key that wraps every stored key,
  read inside the enclave over its own TLS connection to KMS, every 60 s. ok false: the sealed code found the
  policy unsafe and serves no key any more.

Envelope v1 (the only thing that leaves your machine), base64url without padding of the JSON
  {"v": 1, "alg": "ECDH-P256+HKDF-SHA256+A256GCM", "kid": <hex, first 16 bytes of SHA-256(upload_key)>,
   "epk": <b64url 65-byte ephemeral P-256 point>, "iv": <b64url 12 bytes>, "ct": <b64url ciphertext||tag>,
   "owner_key": null}
  shared = ECDH(ephemeral private key, upload_key)
  k      = HKDF-SHA256(shared, salt = epk || upload_key, info = "kilocker-upload/1", 32 bytes)
  ct     = AES-256-GCM(k, iv, the key as UTF-8, aad)
  aad    = "kilocker-upload/1|<connector>|<slot>|<account>|<version>|<owner_key>"
           and for a key with a host of its own (a provider without fixed hosts)
           "kilocker-upload/2|<connector>|<slot>|<account>|<version>|<owner_key>|<address>": the host in lower case
           (own_host), directly followed by the path prefix if there is one: api.example.com/openai
           slot is "new" with version 1 for a new key, else the key id with the next version
           (rotation). The sealed code rebuilds aad from what the service asks it to store, so the
           service cannot file the key under another provider, account, slot, version, approval method or address.
  owner_key, the owner's approval method the key is bound to (required):
           "passkey:<credential id b64u>:<COSE alg -7|-257>:<SPKI DER b64u>"   first key, a new passkey
           "totp:new"                                                        first key, a new authenticator app
           "ref:<owner id>"                                                  every later key
  reply  = HKDF-SHA256(shared, salt = epk || upload_key, info = "kilocker-upload-reply/1", 32 bytes): only the
           sender and the sealed code know it. For "totp:new" the sealed code returns the new seed as
           seed_box = iv(12) || AES-256-GCM(reply, iv, seed, "kilocker-seed/1|<account>|<owner id>").

Code box (an authenticator code sent to the sealed code; same envelope fields, owner_key null, the code as
plaintext): aad "kilocker-approve/1|<account>|<owner id>|<hex SHA-256 of the grant terms>" to approve a grant,
"kilocker-confirm/1|<account>|<owner id>" to confirm a new authenticator, the store message to store a key. The
service relays it and can neither read the code nor attach it to other terms or another envelope.

Store proof (required with owner_key "ref:<owner id>", absent on a first key), bound to the store message
  message = "kilocker-store/1|<account>|<owner id>|<hex SHA-256 of the envelope string as sent>"
  authenticator app  {"kind": "totp", "box": <code box with aad = message>}
  passkey            a WebAuthn assertion whose challenge is SHA-256(message) (made by the page, not here)
  The sealed code accepts a code within one 30-second step of its clock, each step once to store and once to
  approve.

HTTP (owner endpoints; session cookie from the sign-in link, X-CSRF-Token from upload-key):
  GET  /v1/owner/upload-key?nonce=<32 hex>  -> {kind, attestation (b64url), account, csrf,
                                                owner: null | {id, kind, credential_id}}
  GET  /v1/owner/keys                       -> {keys: [{id, label, connector, host, base, version, hint}]}
  POST /v1/owner/keys            {connector, label, key_hours, host, base, envelope[, proof]}
                                                                           -> {id, version, hint, owner}
                                 host: the key's own host, for a provider without fixed ones (Azure's resource
                                 host, or any host of connector openai-compatible); base: its path prefix, if any
                                 proof: the store proof; left out on the account's first key
                                 owner: {id, kind, new, seed_box (b64url, "totp:new" only)}
  POST /v1/owner/keys/<id>/rotate {key_hours, envelope, proof}             -> {id, version, hint}
  POST /v1/owner/factor/confirm  {box}                                     -> {confirmed: true}
  POST /v1/owner/grant-terms     {app, key, uses, per_minute, days, max_body_mb, direct[, base]} -> {terms}
                                 base: the path prefix the grant is for; left out, the one the key was stored with
  POST /v1/owner/grants          {terms, proof: {kind: "totp", box}[, redirect_uri, state]}
                                                                           -> {grant[, redirect]}
  Every endpoint also takes "Authorization: Bearer kot_…" (an owner token) instead of the session cookie;
  token requests need no X-CSRF-Token.
"""
import argparse
import base64
import datetime as dt
import getpass
import hashlib
import hmac
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# AWS Nitro Enclaves root certificate G1, SHA-256 of its DER encoding, as AWS publishes it:
# https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html
AWS_NITRO_ROOT_SHA256 = "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b"
LOCAL_MODULE_ID = "kilocker-local-not-attested"
DEFAULT_DAYS, DEFAULT_BODY_MB = 30, 10          # a grant's length and largest request when approve names none
ALG = "ECDH-P256+HKDF-SHA256+A256GCM"
INFO = b"kilocker-upload/1"
REPLY_INFO = b"kilocker-upload-reply/1"
_ID = re.compile(r"^[A-Za-z0-9_.-]{1,128}\Z")
_PCR0 = re.compile(r"^[0-9a-f]{96}\Z")
# "passkey:…", "totp:new" or "ref:<owner id>"; the id comes from the service, so nothing else may ride in it
_OWNER_KEY = re.compile(r"^[A-Za-z0-9_:+/=.-]{1,4096}\Z")
_ADDRESS = re.compile(r"^[a-z0-9.-]{1,253}(?:/[A-Za-z0-9._~-]{1,64}){0,4}\Z")
# The sealed code re-reads the key policy every 60 s; a reading older than this (at the document's time) means it
# has stopped re-reading, and the document no longer says what the policy is now.
MAX_CHECK_AGE = 300
# And a reading that is later than the document by more than two clocks of one machine can be apart is none.
MAX_CHECK_AHEAD = 60


class AttestationError(Exception):
    pass


# ---- CBOR (RFC 8949): the subset an attestation document uses ---------------------------------

def cbor_decode(data):
    try:
        v, i = _item(memoryview(data), 0, 0)
    except (IndexError, ValueError, UnicodeDecodeError, TypeError) as e:
        raise AttestationError(f"malformed CBOR ({type(e).__name__})")
    if i != len(data):
        raise AttestationError("malformed CBOR (trailing bytes)")
    return v


def _item(b, i, depth):
    if depth > 16:
        raise ValueError("too deep")
    ib = b[i]
    i += 1
    major, ai = ib >> 5, ib & 31
    if ai == 31 and major in (2, 3, 4, 5):   # indefinite length (the Nitro payload map uses it)
        out = [] if major in (2, 3, 4) else {}
        while b[i] != 0xFF:
            if major == 5:
                k, i = _item(b, i, depth + 1)
                out[k], i = _item(b, i, depth + 1)
            else:
                if major in (2, 3) and b[i] >> 5 != major:
                    raise ValueError("bad chunk")
                v, i = _item(b, i, depth + 1)
                out.append(v)
        i += 1
        if major == 2:
            return b"".join(out), i
        if major == 3:
            return "".join(out), i
        return out, i
    if ai < 24:
        n = ai
    elif ai in (24, 25, 26, 27):
        w = 1 << (ai - 24)
        if i + w > len(b):
            raise IndexError
        n = int.from_bytes(b[i:i + w], "big")
        i += w
    else:
        raise ValueError("reserved additional information")
    if major == 0:
        return n, i
    if major == 1:
        return -1 - n, i
    if major in (2, 3):
        if i + n > len(b):
            raise IndexError
        raw = bytes(b[i:i + n])
        return (raw if major == 2 else raw.decode("utf-8")), i + n
    if major == 4:
        out = []
        for _ in range(n):
            v, i = _item(b, i, depth + 1)
            out.append(v)
        return out, i
    if major == 5:
        out = {}
        for _ in range(n):
            k, i = _item(b, i, depth + 1)
            v, i = _item(b, i, depth + 1)
            out[k] = v
        return out, i
    if major == 6:                      # a tag (COSE_Sign1 may carry tag 18): the content is what counts
        return _item(b, i, depth + 1)
    if ai == 20:
        return False, i
    if ai == 21:
        return True, i
    if ai in (22, 23):
        return None, i
    raise ValueError("unsupported simple value")


def _cbor_head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, w in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * w):
            return bytes([major << 5 | ai]) + n.to_bytes(w, "big")
    raise ValueError("too long")


def _sig_structure(protected, payload):
    """COSE Sig_structure ["Signature1", protected, h'', payload] (RFC 9052 4.4)."""
    ctx = b"Signature1"
    return (b"\x84" + _cbor_head(3, len(ctx)) + ctx + _cbor_head(2, len(protected)) + protected
            + _cbor_head(2, 0) + _cbor_head(2, len(payload)) + payload)


# ---- attestation ------------------------------------------------------------------------------

def _need(cond, what):
    if not cond:
        raise AttestationError(what)


def verify_attestation(document, nonce, pcr0_allowed=(), allow_local=False):
    """Verify an attestation document (bytes). `nonce`: the bytes you sent, or None to skip the
    check (only for looking at an old document). Returns {kind, module_id, timestamp, pcr0,
    upload_key (65 bytes or None)}. Raises AttestationError."""
    cose = cbor_decode(document)
    _need(isinstance(cose, list) and len(cose) == 4, "not a COSE_Sign1 structure")
    protected, _unprotected, payload, sig = cose
    _need(isinstance(protected, bytes) and isinstance(payload, bytes) and isinstance(sig, bytes), "not COSE_Sign1")
    _need(cbor_decode(protected) == {1: -35}, "the signature algorithm must be ES384")
    p = cbor_decode(payload)
    _need(isinstance(p, dict), "payload is not a map")
    for k, t in (("module_id", str), ("digest", str), ("timestamp", int), ("pcrs", dict), ("certificate", bytes),
                 ("cabundle", list)):
        _need(isinstance(p.get(k), t), f"payload field {k} missing or wrong type")
    _need(p["digest"] == "SHA384", "digest must be SHA384")
    _need(p["cabundle"] and all(isinstance(c, bytes) for c in p["cabundle"]), "empty or bad cabundle")
    local = p["module_id"] == LOCAL_MODULE_ID
    if local:
        _need(allow_local, "this document comes from a sealed process outside an enclave (not attested); "
                           "it is accepted only when local documents are explicitly allowed")
    try:
        bundle = [x509.load_der_x509_certificate(c) for c in p["cabundle"]]
        leaf = x509.load_der_x509_certificate(p["certificate"])
    except ValueError:
        raise AttestationError("a certificate does not parse")
    root_fp = bundle[0].fingerprint(hashes.SHA256()).hex()
    if not local:
        _need(root_fp == AWS_NITRO_ROOT_SHA256, "the chain does not start at the AWS Nitro Enclaves root")
    chain = bundle + [leaf]
    when = dt.datetime.fromtimestamp(p["timestamp"] / 1000, dt.timezone.utc)
    try:
        bundle[0].verify_directly_issued_by(bundle[0])
        for issuer, cert in zip(chain, chain[1:]):
            cert.verify_directly_issued_by(issuer)
    except (ValueError, TypeError, InvalidSignature):
        raise AttestationError("the certificate chain does not verify")
    for c in chain:
        _need(c.not_valid_before_utc <= when <= c.not_valid_after_utc, "a certificate was not valid at the "
                                                                       "document's time")
    key = leaf.public_key()
    _need(isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == "secp384r1", "leaf key must be P-384")
    _need(len(sig) == 96, "bad ES384 signature length")
    try:
        key.verify(encode_dss_signature(int.from_bytes(sig[:48], "big"), int.from_bytes(sig[48:], "big")),
                   _sig_structure(protected, payload), ec.ECDSA(hashes.SHA384()))
    except InvalidSignature:
        raise AttestationError("the document's signature does not verify")
    pcr0 = p["pcrs"].get(0)
    _need(isinstance(pcr0, bytes) and len(pcr0) == 48, "PCR0 missing")
    if local:
        _need(pcr0 == bytes(48), "a local document must have PCR0 all zero")
    else:
        _need(pcr0 != bytes(48), "the enclave runs in debug mode (PCR0 all zero): whoever runs it can read its memory")
        allowed = {x.lower() for x in pcr0_allowed}
        _need(pcr0.hex() in allowed, f"PCR0 {pcr0.hex()} is not in the allowed list")
    if nonce is not None:
        _need(p.get("nonce") == nonce, "the document was not made for this request (nonce)")
    upload_key = None                   # None: the document carries no upload key (callers that upload refuse)
    try:
        ud = cbor_decode(p["user_data"]) if isinstance(p.get("user_data"), bytes) else None
    except AttestationError:
        ud = None
    if isinstance(ud, dict) and ud.get("v") == 1 and isinstance(ud.get("upload_key"), bytes):
        upload_key = ud["upload_key"]
        _need(len(upload_key) == 65, "the upload key must be an uncompressed point")
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), upload_key)
        except ValueError:
            raise AttestationError("the upload key is not a P-256 point")
    return {"kind": "local" if local else "nitro", "module_id": p["module_id"], "timestamp": when.isoformat(),
            "pcr0": pcr0.hex(), "upload_key": upload_key, "root_sha256": root_fp,
            "sealed": _sealed_state(ud) if upload_key else None}


def _sealed_state(ud):
    """{started, kms} from user_data (format in the module docstring); kms None when the document has none."""
    started = ud.get("started")
    kms = ud.get("kms")
    if not isinstance(kms, dict):
        return {"started": started if isinstance(started, int) else None, "kms": None}
    for k, t in (("key", bytes), ("images", list), ("refused", list), ("reported", list)):
        _need(isinstance(kms.get(k), t), f"user_data kms.{k} missing or wrong type")
    _need(kms.get("ok") in (True, False, None), "user_data kms.ok must be true, false or null")
    _need(kms.get("policy") is None or isinstance(kms["policy"], bytes), "user_data kms.policy wrong type")
    _need(kms.get("checked") is None or isinstance(kms["checked"], int), "user_data kms.checked wrong type")
    _need(all(isinstance(x, bytes) and len(x) == 48 for x in kms["images"]), "user_data kms.images wrong type")
    _need(all(isinstance(x, str) for x in kms["refused"] + kms["reported"]), "user_data kms findings wrong type")
    return {"started": started if isinstance(started, int) else None,
            "kms": {"key": kms["key"].hex(), "policy": kms["policy"].hex() if kms.get("policy") else None,
                    "ok": kms["ok"], "images": [x.hex() for x in kms["images"]], "refused": kms["refused"],
                    "reported": kms["reported"], "checked": kms.get("checked")}}


def _when(epoch):
    return dt.datetime.fromtimestamp(epoch, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def judge(att, pcr0_allowed, allow_local=False):
    """The plain-English report on a verified document (verify_attestation's result) and the problems that make it
    fail: (lines, problems). Problems: no key-policy reading (unless allow_local), a reading that failed the sealed
    code's check or is not there yet, one older than MAX_CHECK_AGE at the document's time, without a time or later than
    the document, or a code measurement the policy lets decrypt that is not in pcr0_allowed."""
    allowed = {x.lower() for x in pcr0_allowed}
    doc_time = dt.datetime.fromisoformat(att["timestamp"]).timestamp()
    lines, problems = [], []
    nitro = att["kind"] == "nitro"
    lines.append("Sealed code")
    signer = f"AWS (chain to the AWS Nitro Enclaves root, sha256 {att['root_sha256'][:16]}…)" if nitro else \
        "itself: NOT ATTESTED (a development server)"
    lines.append(f"  signed by           {signer}")
    lines.append(f"  code measurement    PCR0 {att['pcr0']}" + ("  (in your list)" if nitro else ""))
    lines.append(f"  document made       {_when(doc_time)}")
    st = att.get("sealed") or {}
    if st.get("started"):
        lines.append(f"  running since       {_when(st['started'])}")
    k = st.get("kms")
    if k is None:
        lines.append("KMS key policy: the document carries no reading of it")
        if not allow_local:
            problems.append("the sealed code reports no KMS key policy reading (it is not using the attested KMS key)")
        return lines, problems
    lines.append("KMS key that wraps every stored key, as the sealed code itself last read its policy")
    lines.append(f"  key fingerprint     sha256 {k['key']}")
    lines.append(f"  policy              sha256 {k['policy'] or '(not read yet)'}")
    if k["checked"] is not None:
        age = doc_time - k["checked"]
        lines.append(f"  last read           {_when(k['checked'])} ({age:.0f} s before the document)")
        if age > MAX_CHECK_AGE:
            problems.append(f"the sealed code last read the key policy {age:.0f} s before the document (it re-reads "
                            f"every 60 s; more than {MAX_CHECK_AGE} s means it has stopped)")
        elif age < -MAX_CHECK_AHEAD:
            problems.append(f"the sealed code says that it read the key policy {-age:.0f} s after the document was made")
    elif k["ok"] is not None:
        problems.append("the sealed code does not say when it read the key policy")
    if k["ok"] is None:
        problems.append("the sealed code has not read the key policy yet")
        lines.append("  verdict             not read yet")
    elif not k["ok"]:
        problems.append("the sealed code found the key policy unsafe and has stopped serving keys: "
                        + "; ".join(k["refused"]))
        lines.append("  verdict             UNSAFE (the sealed code serves no key)")
    else:
        lines.append("  verdict             passed: only the code measurements below can decrypt")
    for img in k["images"]:
        tags = [t for t, c in (("running now", img == att["pcr0"]), ("in your list", img in allowed),
                               ("NOT in your list", img not in allowed)) if c]
        lines.append(f"    {img}  ({', '.join(tags)})")
        if img not in allowed:
            problems.append(f"the key policy also lets code measurement {img} decrypt, which is not in your list")
    if k["ok"] and att["pcr0"] not in k["images"]:
        problems.append("the running code's measurement is not among those the policy lets decrypt")
    lines.append("  problems found      " + ("; ".join(k["refused"]) if k["refused"] else "none"))
    for r in k["reported"]:
        lines.append(f"  noted               {r}")
    return lines, problems


def parse_pcr0_list(values):
    """--pcr0 values: hex, comma-separated hex, or @FILE (the published kilocker-pcr0.json, whose entries with a
    "from" date and no "until" date are the accepted ones, or plain text with one or more hex values)."""
    out = []
    for v in values:
        if v.startswith("@"):
            with open(v[1:], encoding="utf-8") as f:
                text = f.read()
            try:
                j = json.loads(text)
            except ValueError:
                out += re.split(r"[\s,]+", text.strip())
                continue
            entries = j.get("measurements") if isinstance(j, dict) else j
            if not isinstance(entries, list):
                raise ValueError(f"{v[1:]}: no list of measurements")
            for e in entries:
                if isinstance(e, str):
                    out.append(e)
                elif isinstance(e, dict) and e.get("from") and not e.get("until"):
                    out.append(str(e.get("pcr0", "")))
        else:
            out += v.split(",")
    out = [x.strip().lower() for x in out if x.strip()]
    for x in out:
        if not _PCR0.match(x):
            raise ValueError(f"not a PCR0 (96 hex digits): {x[:100]!r}")
        if x == "0" * 96:
            raise ValueError("an all-zero PCR0 is a debug-mode enclave and is never accepted")
    return list(dict.fromkeys(out))


def check_server(server):
    u = urllib.parse.urlsplit(server)
    if u.scheme != "https" and not (u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost")):
        raise SystemExit("the server must be https:// (http:// only for localhost)")
    return server.rstrip("/")


def fetch_attestation(server, nonce):
    """The server's public attestation for `nonce` (bytes). No account, no cookie."""
    req = urllib.request.Request(check_server(server) + "/v1/attestation?nonce=" + nonce.hex(),
                                 headers={"Accept": "application/json"})
    try:
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=30) as r:
            body = r.read(1 << 16)
    except urllib.error.HTTPError as e:
        raise AttestationError(f"the server answered HTTP {e.code}")
    except (urllib.error.URLError, OSError) as e:
        raise AttestationError(f"could not reach the server: {e}")
    try:
        return unb64u(json.loads(body)["attestation"])
    except (ValueError, KeyError, TypeError):
        raise AttestationError("the server's answer is not an attestation")


# ---- envelope ---------------------------------------------------------------------------------

def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def key_id(upload_key):
    return hashlib.sha256(upload_key).hexdigest()[:32]


def own_host(text):
    """A key's own host as every side writes it (the envelope is bound to this text): lower case, and only the host
    when the provider's portal shows the endpoint as a URL. The page does the same (upload.js ownHost)."""
    v = text.strip().lower()
    if "://" not in v:
        return v
    v = re.split(r"[/?#]", v.split("://", 1)[1])[0]
    return re.sub(r":[0-9]*\Z", "", v[v.rfind("@") + 1:])


def aad(connector, slot, account, version, owner_key, address=None):
    for v in (connector, slot, account):
        if not isinstance(v, str) or not _ID.match(v):
            raise ValueError("connector, slot and account must be short ids")
    if not isinstance(version, int) or version < 1 or (version == 1) != (slot == "new"):
        raise ValueError('slot is "new" exactly when version is 1')
    if not isinstance(owner_key, str) or not owner_key:
        raise ValueError("a key must name its owner's approval method")
    if not _OWNER_KEY.match(owner_key):
        raise ValueError(f"{owner_key[:200]!r} is not an approval method")
    if address is not None and not _ADDRESS.match(address):
        raise ValueError("the host must be a domain name, like api.example.com, and the prefix a path, like /openai")
    bound = f"{connector}|{slot}|{account}|{version}|{owner_key}"
    return (f"kilocker-upload/2|{bound}|{address}" if address else f"kilocker-upload/1|{bound}").encode()


def _seal(upload_key, plaintext, aad_bytes, owner_key):
    recipient = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), upload_key)
    eph = ec.generate_private_key(ec.SECP256R1())
    epk = eph.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    shared = eph.exchange(ec.ECDH(), recipient)
    k = HKDF(hashes.SHA256(), 32, salt=epk + upload_key, info=INFO).derive(shared)
    iv = os.urandom(12)
    ct = AESGCM(k).encrypt(iv, plaintext, aad_bytes)
    env = {"v": 1, "alg": ALG, "kid": key_id(upload_key), "epk": b64u(epk), "iv": b64u(iv), "ct": b64u(ct),
           "owner_key": owner_key}
    reply = HKDF(hashes.SHA256(), 32, salt=epk + upload_key, info=REPLY_INFO).derive(shared)
    return b64u(json.dumps(env, separators=(",", ":")).encode()), reply


def encrypt_key(upload_key, credential, connector, slot, account, version, owner_key, address=None):
    """(envelope string, reply key) for `credential`: readable only by the holder of upload_key's private half,
    bound to the owner's approval method `owner_key` and, for a provider without fixed hosts, to the one `address` the
    key may be sent to (own_host's form, then the path prefix if there is one). The reply key opens what the sealed code returns to this sender only
    (open_seed)."""
    return _seal(upload_key, credential.encode("utf-8"), aad(connector, slot, account, version, owner_key, address),
                 owner_key)


def open_seed(reply, seed_box, account, owner_id):
    """The authenticator seed the sealed code made for a "totp:new" upload."""
    return AESGCM(reply).decrypt(seed_box[:12], seed_box[12:], f"kilocker-seed/1|{account}|{owner_id}".encode())


def approve_aad(account, owner_id, terms):
    """What a code box that approves `terms` (the exact bytes) is bound to."""
    t = terms.encode() if isinstance(terms, str) else terms
    return f"kilocker-approve/1|{account}|{owner_id}|{hashlib.sha256(t).hexdigest()}".encode()


def confirm_aad(account, owner_id):
    return f"kilocker-confirm/1|{account}|{owner_id}".encode()


def store_message(account, owner, envelope):
    """What a store proof is bound to: this account, this approval method (owner id) and exactly this envelope
    (the string as sent). A code box takes it as associated data; a passkey signs its SHA-256 as the challenge."""
    return f"kilocker-store/1|{account}|{owner}|{hashlib.sha256(envelope.encode()).hexdigest()}".encode()


def encrypt_code(upload_key, code, aad_bytes):
    """A code box: the authenticator code encrypted to the sealed code, bound to aad_bytes."""
    return _seal(upload_key, code.encode("ascii"), aad_bytes, None)[0]


def store_proof(upload_key, code, account, owner, envelope):
    """The store proof of an authenticator-app account for `envelope`: the code in a box that opens only with
    this envelope's store message."""
    return {"kind": "totp", "box": encrypt_code(upload_key, code, store_message(account, owner, envelope))}


def totp_code(seed, at=None):
    """RFC 6238: SHA-1, 6 digits, 30-second steps (what common authenticator apps use)."""
    step = int((time.time() if at is None else at) // 30)
    mac = hmac.new(seed, step.to_bytes(8, "big"), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    return f"{(int.from_bytes(mac[o:o + 4], 'big') & 0x7FFFFFFF) % 1000000:06d}"


def totp_uri(seed, email):
    secret = base64.b32encode(seed).decode().rstrip("=")
    label = urllib.parse.quote(f"KiLocker:{email}")
    return f"otpauth://totp/{label}?secret={secret}&issuer=KiLocker&algorithm=SHA1&digits=6&period=30"


# ---- the command line -------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


class Owner:
    """A signed-in owner session against a KiLocker server (stdlib HTTP only)."""

    def __init__(self, server):
        self.server = check_server(server)
        self.host = urllib.parse.urlsplit(server).netloc
        self.cookie = None
        self.csrf = None
        self.token = None
        self._http = urllib.request.build_opener(_NoRedirect)

    def _req(self, method, path, form=None, body=None, headers=None):
        h = dict(headers or {})
        data = None
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
            h["Content-Type"] = "application/x-www-form-urlencoded"
        elif body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        if self.cookie:
            h["Cookie"] = self.cookie
        if self.token:
            h["Authorization"] = "Bearer " + self.token
        if self.csrf and method == "POST":
            h["X-CSRF-Token"] = self.csrf
        r = urllib.request.Request(self.server + path, data=data, method=method, headers=h)
        try:
            resp = self._http.open(r, timeout=60)
        except urllib.error.HTTPError as e:
            resp = e
        return resp.status, dict(resp.headers.items()), resp.read()

    def sign_in(self, email, get_link):
        st, _, _ = self._req("POST", "/signin", form={"email": email, "next": "/"})
        if st != 200:
            raise SystemExit(f"sign-in request failed (HTTP {st})")
        link = urllib.parse.urlsplit(get_link().strip())
        tok = urllib.parse.parse_qs(link.query).get("t", [""])[0]
        if link.netloc != self.host or link.path != "/signin/verify" or not tok:
            raise SystemExit(f"that is not a sign-in link for {self.host}")
        st, h, _ = self._req("POST", "/signin/verify", form={"t": tok})
        m = re.search(r"\bkl_s=([^;]+)", " ".join(v for k, v in h.items() if k.lower() == "set-cookie"))
        if st != 303 or not m:
            raise SystemExit("the sign-in link was not accepted (expired or already used?)")
        self.cookie = "kl_s=" + m.group(1)

    def upload_key(self, nonce):
        st, _, body = self._req("GET", "/v1/owner/upload-key?nonce=" + nonce.hex())
        if st != 200:
            raise SystemExit(f"could not fetch the upload key (HTTP {st})")
        j = json.loads(body)
        self.csrf = j["csrf"]
        return j

    def keys(self):
        st, _, body = self._req("GET", "/v1/owner/keys")
        if st != 200:
            raise SystemExit(f"could not list keys (HTTP {st})")
        return json.loads(body)["keys"]

    def post(self, path, body):
        st, _, out = self._req("POST", path, body=body)
        try:
            j = json.loads(out)
        except ValueError:
            j = {"error": {"message": out[:200].decode(errors="replace")}}
        return st, j

    def sign_out(self):
        if self.cookie and self.csrf and not self.token:
            self._req("POST", "/signout", form={"csrf": self.csrf})


def _read_key(path):
    if path:
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    return getpass.getpass("API key (not shown): ").strip()


def _print_attestation(att, out):
    print(f"attestation: {att['kind']}  module {att['module_id']}  at {att['timestamp']}", file=out)
    print(f"  PCR0 {att['pcr0']}", file=out)
    print(f"  root sha256 {att['root_sha256']}" + ("  (AWS Nitro Enclaves root)" if att["kind"] == "nitro" else
                                                  "  (self-made: NOT ATTESTED)"), file=out)
    print(f"  upload key {key_id(att['upload_key']) if att['upload_key'] else 'none'}", file=out)


def _count(text):
    """A limit typed on the command line: a whole number, as the terms write it; blank = left out."""
    if text and not re.fullmatch(r"[1-9][0-9]{0,9}", text):
        raise argparse.ArgumentTypeError(f"{text!r} is not a whole number")
    return text


def run(argv=None, get_link=None, out=sys.stdout, get_code=None):
    ap = argparse.ArgumentParser(prog="kilocker-upload", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("add", "rotate", "approve"):
        s = sub.add_parser(name)
        s.add_argument("--server", required=True)
        s.add_argument("--email", help="sign in with the emailed link sent to this address")
        s.add_argument("--token", default=os.environ.get("KILOCKER_OWNER_TOKEN"),
                       help="sign in with an owner token (default $KILOCKER_OWNER_TOKEN)")
        s.add_argument("--pcr0", action="append", default=[], help="an allowed PCR0 (hex); repeat for several")
        s.add_argument("--allow-local", action="store_true", help="accept a sealed process that is NOT attested")
        s.add_argument("--seed-file", help="file with the authenticator secret (base32), to compute the code")
        s.add_argument("--code", help="the 6-digit code, instead of --seed-file")
        if name == "approve":
            s.add_argument("--app", required=True)
            s.add_argument("--app-key", required=True,
                           help="the app's public key (ed25519:…), as the platform gives it: by this key the sealed code "
                                "recognises the app, so the terms must name it and not one that the service puts there")
            s.add_argument("--key-id", required=True)
            for n, none in (("uses", "no limit"), ("per-minute", "no limit"), ("days", DEFAULT_DAYS), ("max-body-mb", DEFAULT_BODY_MB)):
                s.add_argument("--" + n, default="", type=_count, help=f"left out: {none}")
            s.add_argument("--direct", action="store_true",
                           help="also let the app's users connect from their own machines (the terms then say "
                                "direct=yes; on the page this is the box the owner ticks)")
            s.add_argument("--host", default="", help="the key's own host, if it has one (as for add)")
            s.add_argument("--base", help="the path prefix the grant is for, as the key was stored (\"\" = none)")
            s.add_argument("--redirect-uri")
            s.add_argument("--state")
            continue
        s.add_argument("--key-file", help="read the key from this file instead of the terminal")
        s.add_argument("--hours", default="", help="hours until a short-term key stops working")
        s.add_argument("--host", default="", help="the key's own host, for a provider without fixed ones: your "
                                                  "Azure OpenAI resource, or the host of an OpenAI-compatible API")
        s.add_argument("--base", default="", help="the path prefix of that API (connector openai-compatible), like "
                                                  "/openai")
        s.add_argument("--owner", help="the id of your approval method (own_…), as it was shown when you set it up: a key can "
                                       "be used by whoever holds the method it is stored under")
        s.add_argument("--connector", required=True, help="the provider the key is for, like openai; for rotate, the one "
                                                          "of the key that is replaced")
        if name == "add":
            s.add_argument("--label", default="")
            s.add_argument("--new-authenticator", action="store_true",
                           help="first key of the account: set up an authenticator app to approve grants")
        else:
            s.add_argument("--key-id", required=True)
    v = sub.add_parser("verify")
    v.add_argument("document", nargs="?", help="a saved document (base64 or raw) instead of --server")
    v.add_argument("--server", help="ask this server for a fresh attestation (no account needed)")
    v.add_argument("--pcr0", action="append", default=[],
                   help="accepted PCR0s: hex, comma-separated, or @FILE (kilocker-pcr0.json or text)")
    v.add_argument("--nonce", help="with a saved document: the hex nonce it must carry")
    v.add_argument("--allow-local", action="store_true", help="accept a development server (NOT attested)")
    a = ap.parse_args(argv)
    try:
        a.pcr0 = parse_pcr0_list(a.pcr0)
    except (ValueError, OSError) as e:
        ap.error(f"--pcr0: {e}")
    if not a.pcr0 and not a.allow_local:
        ap.error("pass the published PCR0 with --pcr0 (or --allow-local for a development server)")

    if a.cmd == "verify":
        return _verify(a, ap, out)
    if not a.email and not a.token:
        ap.error("sign in with --email or --token")
    if a.base and not (a.host and a.base.startswith("/")):
        ap.error("--base is a path, like /openai, and goes with --host")
    owner = Owner(a.server)
    if a.token:
        owner.token = a.token
    else:
        owner.sign_in(a.email, get_link or (lambda: input(f"Paste the sign-in link sent to {a.email}: ")))
    try:
        try:
            j, att = _sealed_code(owner, a)
        except AttestationError as e:
            print(f"REFUSED: the server's sealed code did not verify: {e}. Nothing was sent.", file=out)
            return 1
        _print_attestation(att, out)
        if a.cmd == "approve":
            return _approve(a, owner, j, att, out)
        factor = j.get("owner")
        seed = None
        if a.owner and (not factor or factor["id"] != a.owner):
            print(f"REFUSED: the service names {repr(factor['id']) if factor else 'no approval method'} for this account, not "
                  f"{a.owner!r}. Nothing was sent.", file=out)
            return 1
        if factor:              # an existing approval method: the key goes under it only with a proof from it
            owner_key = "ref:" + factor["id"]
            print(f"approval method: {'passkey' if factor['kind'] == 'passkey' else 'authenticator app'} "
                  f"({factor['id']})", file=out)
            if factor["kind"] != "totp":
                print("REFUSED: this account approves with a passkey, and a passkey signs in a browser: store "
                      "further keys and replace keys on the page. Nothing was sent.", file=out)
                return 1
            if not a.owner:
                print("REFUSED: whoever holds the method a key is stored under can approve its use. Compare this id with the one "
                      f"you were shown when you set it up, and say it: --owner {factor['id']}. Nothing was sent.", file=out)
                return 1
            ok, seed = _code_source(a, out)
            if not ok:
                return 1
        elif a.cmd == "add" and a.new_authenticator:
            owner_key = "totp:new"
        else:
            print("REFUSED: this account has no approval method yet. Add the first key in the console (passkey) or "
                  "pass --new-authenticator. Nothing was sent.", file=out)
            return 1
        host = own_host(a.host)
        address = host + a.base if host else None
        if a.cmd == "add":
            slot, version, connector = "new", 1, a.connector
        else:
            k = next((k for k in owner.keys() if k["id"] == a.key_id), None)
            if k is None:
                print(f"REFUSED: no active key {a.key_id} in this account.", file=out)
                return 1
            slot, version, connector = k["id"], k["version"] + 1, a.connector
            # Where the new key will be sent is the owner's to say, not the service's: a list that names another provider,
            # or another host for a provider whose host is free, would otherwise be enough to have it encrypted for that.
            listed = (k["host"] + (k.get("base") or "")) if k.get("host") else None
            print(f"replacing {k['id']} ({k['label']!r}): provider {k['connector']!r}"
                  + (f", sent only to {k['host']!r}" if listed else "")
                  + (f", checked below {k['base']!r}" if listed and k.get("base") else ""), file=out)
            if k["connector"] != connector:
                print(f"REFUSED: the service lists this key for {k['connector']!r}, not {connector!r}. Nothing was sent.", file=out)
                return 1
            if listed != address:
                print(f"REFUSED: the service lists this key for {listed or 'a provider with fixed hosts'}. If that is "
                      f"right, say so with --host{' and --base' if a.base or k.get('base') else ''}. Nothing was sent."
                      if listed else "REFUSED: this key's provider has fixed hosts; leave --host out. Nothing was sent.",
                      file=out)
                return 1
        credential = _read_key(a.key_file)
        try:
            env, reply = encrypt_key(att["upload_key"], credential, connector, slot, j["account"], version, owner_key,
                                     address)
        except ValueError as e:
            print(f"REFUSED: {e}. Nothing was sent.", file=out)
            return 1
        credential = None
        if a.cmd == "add":
            path, body = "/v1/owner/keys", {"connector": connector, "label": a.label, "key_hours": a.hours,
                                            "host": host, "base": a.base, "envelope": env}
        else:
            path, body = f"/v1/owner/keys/{slot}/rotate", {"key_hours": a.hours, "envelope": env}
        if factor:
            st, r = _post_with_code(a, seed, out, lambda code: owner.post(path, dict(
                body, proof=store_proof(att["upload_key"], code, j["account"], factor["id"], env))))
        else:                   # the account's first key sets the approval method: there is nothing to prove with
            st, r = owner.post(path, body)
        if st not in (200, 201):
            print(f"REFUSED (HTTP {st}): {r.get('error', {}).get('message', r)}", file=out)
            return 1
        print(f"stored: {r['id']} version {r['version']} ({r['hint']})", file=out)
        if owner_key == "totp:new":
            o = r["owner"]
            seed = open_seed(reply, unb64u(o["seed_box"]), j["account"], o["id"])
            print("Add this to your authenticator app (shown once):", file=out)
            print(f"  {totp_uri(seed, a.email or 'owner')}", file=out)
            print(f"  secret: {base64.b32encode(seed).decode().rstrip('=')}  (approval method {o['id']})", file=out)
            seed = None
            for _ in range(3):
                code = (get_code or (lambda: input("Type the 6-digit code it shows: ")))().strip()
                try:
                    _, att2 = _sealed_code(owner, a)
                except AttestationError as e:
                    print(f"REFUSED: the server's sealed code did not verify: {e}. The code was not sent.", file=out)
                    return 1
                st, r2 = owner.post("/v1/owner/factor/confirm",
                                    {"box": encrypt_code(att2["upload_key"], code, confirm_aad(j["account"], o["id"]))})
                if st == 200:
                    print("authenticator confirmed", file=out)
                    return 0
                print(f"not accepted: {r2.get('error', {}).get('message', r2)}", file=out)
            return 1
        return 0
    finally:
        owner.sign_out()


def _sealed_code(owner, a):
    """(what the service says of this account, the verified document with the sealed code's upload key). What `verify`
    checks holds before anything is encrypted to that key; AttestationError otherwise."""
    nonce = os.urandom(16)
    j = owner.upload_key(nonce)
    att = verify_attestation(unb64u(j["attestation"]), nonce, a.pcr0, a.allow_local)
    if att["upload_key"] is None:
        raise AttestationError("the attestation carries no upload key")
    problems = judge(att, a.pcr0, a.allow_local)[1]
    if problems:
        raise AttestationError("; ".join(problems))
    return j, att


def _verify(a, ap, out):
    """kilocker-upload verify: exit 0 only when the document and the key-policy reading in it pass every check."""
    if bool(a.server) == bool(a.document):
        ap.error("verify needs --server URL or a saved DOCUMENT, not both")
    try:
        if a.server:
            nonce = os.urandom(32)
            print(f"asking {a.server} for an attestation for nonce {nonce.hex()}", file=out)
            doc = fetch_attestation(a.server, nonce)
        else:
            raw = open(a.document, "rb").read()
            try:
                doc = base64.b64decode(b"".join(raw.split()), validate=True)
            except ValueError:
                doc = raw
            nonce = bytes.fromhex(a.nonce) if a.nonce else None
        att = verify_attestation(doc, nonce, a.pcr0, a.allow_local)
    except AttestationError as e:
        print(f"NOT VERIFIED: {e}", file=out)
        return 1
    if att["sealed"] is None:
        print("NOT VERIFIED: the document carries no sealed-code state (upload key and key-policy reading)", file=out)
        return 1
    lines, problems = judge(att, a.pcr0, a.allow_local)
    print("\n".join(lines), file=out)
    if nonce is None:
        problems.append("no nonce given: this saved document may be old (pass --nonce, or use --server)")
    if problems:
        print("NOT VERIFIED:", file=out)
        for p in problems:
            print(f"  - {p}", file=out)
        return 1
    if att["kind"] != "nitro":              # --allow-local
        print("ACCEPTED AS A DEVELOPMENT SERVER (--allow-local): it signed this document itself. Nothing here is proven.",
              file=out)
        return 0
    print("VERIFIED: AWS signed this document for the nonce just sent; the running code is a measurement in your "
          "list; the KMS key that wraps stored keys lets only measurements in your list decrypt, as the sealed code "
          "read its policy within the last minutes." if a.server else
          "VERIFIED (saved document, for the nonce given).", file=out)
    print("Not covered: whoever controls the AWS account that holds the key can change its policy or list another "
          "measurement; such a change shows here within about a minute.", file=out)
    return 0


def _approve(a, owner, j, att, out):
    """Scripted approval of a grant with an authenticator code (see the module docstring)."""
    factor = j.get("owner")
    if not factor or factor["kind"] != "totp":
        print("REFUSED: scripted approval needs an account that approves with an authenticator app.", file=out)
        return 1
    ok, seed = _code_source(a, out)
    if not ok:
        return 1
    st, r = owner.post("/v1/owner/grant-terms", {"app": a.app, "key": a.key_id, "uses": a.uses,
                                                 "per_minute": a.per_minute, "days": a.days,
                                                 "max_body_mb": a.max_body_mb, "direct": a.direct,
                                                 "base": a.base})
    if st != 200:
        print(f"REFUSED (HTTP {st}): {r.get('error', {}).get('message', r)}", file=out)
        return 1
    terms = r["terms"]
    print("terms to approve:\n  " + "\n  ".join(terms.splitlines()), file=out)
    # The code signs whatever stands here, so what was asked for must be what came back.
    got = dict(line.partition("=")[::2] for line in terms.splitlines()[1:])
    got["days"] = _days(got)
    want = {"app": a.app, "key": a.key_id, "hosts": own_host(a.host) or "*", "base": a.base or "",
            "direct": "yes" if a.direct else "no", "uses": a.uses or "unlimited", "per_minute": a.per_minute or "unlimited",
            "days": a.days or str(DEFAULT_DAYS), "max_body_bytes": str(int(a.max_body_mb or DEFAULT_BODY_MB) * 2 ** 20)}
    try:
        want["app_key"] = hashlib.sha256(unb64u(a.app_key.removeprefix("ed25519:"))).hexdigest()
    except ValueError:
        print("REFUSED: --app-key is not a public key (ed25519:…). Nothing was approved.", file=out)
        return 1
    wrong = [k for k, v in want.items() if got.get(k, "") != v]
    if wrong:
        print("REFUSED: the service proposed other terms than you asked for: " + ", ".join(
            f"{k} is {got.get(k, 'missing')!r}, not {want[k]!r}" for k in wrong)
            + (" (a key with a host of its own needs --host)" if "hosts" in wrong else "") + ". Nothing was approved.",
            file=out)
        return 1

    def send(code):
        box = encrypt_code(att["upload_key"], code, approve_aad(j["account"], factor["id"], terms))
        body = {"terms": terms, "proof": {"kind": "totp", "box": box}}
        if a.redirect_uri:
            body.update(redirect_uri=a.redirect_uri, state=a.state)
        return owner.post("/v1/owner/grants", body)
    st, r = _post_with_code(a, seed, out, send)
    if st == 201:
        print(f"grant: {r['grant']}", file=out)
        if r.get("redirect"):
            print(f"redirect: {r['redirect']}", file=out)
        return 0
    print(f"REFUSED (HTTP {st}, {r.get('error', {}).get('code')}): {r.get('error', {}).get('message', r)}", file=out)
    return 1


def _days(terms):
    """The length of the terms in whole days, as text; None when it is not one."""
    try:
        start, end = (dt.datetime.strptime(terms[k], "%Y-%m-%dT%H:%M:%SZ") for k in ("created", "ends"))
    except (KeyError, ValueError):
        return None
    days, rest = divmod((end - start).total_seconds(), 86400)
    return str(int(days)) if rest == 0 else None


def _code_source(a, out):
    """(ok, seed) from --seed-file / --code: the authenticator seed to compute codes from, or None with --code.
    Not ok (said on `out`, nothing sent) unless exactly one of the two is given and the seed file reads."""
    if bool(a.seed_file) == bool(a.code):
        print("REFUSED: this account approves with an authenticator app: pass --seed-file or --code. "
              "Nothing was sent.", file=out)
        return False, None
    if not a.seed_file:
        return True, None
    try:
        with open(a.seed_file, encoding="ascii") as f:
            secret = f.read().strip().replace(" ", "").upper()
        seed = base64.b32decode(secret + "=" * (-len(secret) % 8))
    except (OSError, ValueError):
        seed = b""
    if not seed:
        print(f"REFUSED: {a.seed_file} does not hold an authenticator secret (base32). Nothing was sent.", file=out)
        return False, None
    return True, seed


def _post_with_code(a, seed, out, send):
    """send(code) -> (status, JSON), with the code from the seed or --code. The sealed code takes each 30-second
    step once per purpose (store, approve): with a seed, a code it already used is retried once at the next step."""
    for attempt in (1, 2):
        st, r = send(totp_code(seed) if seed else a.code)
        if attempt == 1 and seed and st not in (200, 201) and r.get("error", {}).get("code") == "code_reused":
            wait = 30.2 - time.time() % 30
            print(f"that code was used already; waiting {wait:.0f} s for the next one", file=out)
            time.sleep(wait)
            continue
        return st, r


def main():
    sys.exit(run())


if __name__ == "__main__":
    main()
