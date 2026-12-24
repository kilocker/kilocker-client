# Changelog — kilocker-client

All notable changes to the KiLocker client (SDK and `kilocker-sidecar`) are recorded here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.5] - 2026-12-24

### Added
- An error answer to a request the sidecar sent a second time carries `X-KiLocker-Resent: <first use id>`, as a
  successful answer already did. Before, a refusal of the second send did not name the first use.

### Changed
- **Connecting to KiLocker has a limit of 5 s** (`CONNECT_TIMEOUT`; TCP, TLS and KiLocker's `WELCOME` together, the
  limit `check()` already had). Past it a request ends as `connection_lost` (503, phase `before_head`; safe to
  re-send), like a refused connection. Before, a host that dropped packets held the request until the system's TCP
  timeout. The sidecar's own start has the same limit: it exits with `cannot start` instead of waiting.

### Fixed
- A connection KiLocker closes before `WELCOME` (while it restarts) is reported the same way, `connection_lost`, and by
  `/healthz` as 503. Before, the local connection closed without an answer.

## [0.5.4] - 2026-12-05

### Added
- **TCP keepalive on every connection of a delegated call**: the link to KiLocker, the provider connection, the
  meter link (ticket mode) and the sidecar's accepted local connections. Idle 60 s, then a probe every 60 s while
  the peer answers; 5 unanswered probes 30 s apart end the connection (`kilocker_client/net.py`). While a provider
  computes a long non-streamed answer these connections carry nothing for minutes, and NAT gateways, firewalls and
  connection tracking forget flows that are silent that long (350 s on AWS), so the answer never arrived. A platform
  that refuses one of the options keeps the connection (system defaults; logged once).

### Changed
- A path that dies while waiting for the response head now ends as `provider_closed` (502, phase `after_head`, with
  the use id) within about 210 s, instead of `provider_timeout` (504) after `--head-timeout`.
- A link to KiLocker that fails before the head ends as `connection_lost` (503, phase `before_head`; safe to re-send)
  instead of the local connection closing without an answer.
- Ticket mode: a dead path while a request is carried on after its local client left is no longer logged as the
  `CARRY_MAX` limit.

## [0.5.3] - 2026-12-05

### Changed
- Source published under the Apache License 2.0 (`LICENSE`, package metadata). No change in behaviour.

## [0.5.2] - 2026-11-25

### Changed
- **Ticket mode: a request that reached KiLocker is carried to its end when the local client leaves.** The sidecar
  closes the local side, reads the provider's response to its end for the platform's meter, sends `DONE`, and
  closes the connection (it is not pooled). Before, it closed the provider connection at once, so the meter never
  saw the rest of the response and the check ended `not checked`. A request whose `REQUEST` had not gone out yet is
  not sent. Carrying on is bounded by `CARRY_MAX` (7200 s, KiLocker's own limit for a response in flight). The
  provider keeps generating as for a client that stayed: on a ticket, a cancel saves no output. App mode is
  unchanged. A sidecar that is itself stopped still ends at once.
- Ticket mode never cancels a request half-way; whether the local client is still there is asked right before the
  `REQUEST` goes out (`DelegatedConnection.request(give_up=)`). A request cancelled inside a meter exchange used to
  leave the meter's answer unread, which later spoiled the connection's check.

### Fixed
- Every server byte read reaches the meter before `M_END`, also on a connection that is closed without being used
  again (aged out of the pool): a provider's close_notify that arrived while it sat idle used to be dropped. The
  waiting bytes, `M_END` and the check now run in the background, so closing a connection never waits on the meter.
- A local client that resets its connection (a killed process with unread bytes) is noticed like one that closes
  it; before, only a clean close was.
- A pooled connection whose provider reset it while it was idle is closed instead of escaping as an error.

## [0.5.1] - 2026-11-23

### Fixed
- A response head, and each piece of a response body, is handed on when it arrives. Until now it was handed on when
  the *next* piece arrived: a head followed by a long silence (a model that thinks before its first token) reached
  the caller only after the silence, and the last event before a pause in a stream waited for the pause to end.
- A pooled provider connection whose stream KiLocker has ended is not reused. KiLocker's `ERROR` for an idle
  stream used to stay unread and was taken for the answer to the next request on that connection
  (`stream_idle (before_head)` one second into a new request). The service-side cause — a response longer than
  90 s counted as an idle stream — is fixed in the service since 2026-11-23; this is the client's half.
- The sidecar closes the delegated connection when a request fails in a way it has no answer for (a TLS alert
  from the provider, a frame from KiLocker that never came), instead of leaving the stream open at KiLocker.

### Changed
- `MeterError` has `fatal`: what the meter's `ERROR` frame said (absent: fatal); a lost meter link is fatal.
  `MeterLink.ask` used to drop it.

### Notes
- While a response is being read, the client sends nothing to KiLocker; the link is silent until `DONE`. The
  sidecar's `/healthz` sends a `PING`. An application that embeds the library and puts a network device with an
  idle timeout between itself and KiLocker should call `KiLocker.check()` periodically.

## [0.5.0] - 2026-11-23

**Breaking:** storing a key under an account's existing approval method (`kilocker-upload add` for a further key,
`kilocker-upload rotate`) needs a proof from that method. A KiLocker service that asks for the proof refuses
0.4.0's `add` / `rotate`; this client's proof needs such a service.

### Added
- Platform sign-in: `kilocker_client.connect.user_params(app_key, client_id, user, user_name, redirect_uri, state)`
  makes the five link parameters (`user`, `user_name`, `user_at`, `user_nonce`, `user_sig`) with which a platform
  signs one of its own users in to KiLocker's connect page; `connect.user_message(…)` is the exact text the app key
  signs. `user` is `[A-Za-z0-9_-]{1,64}`, `user_name` 1-64 characters; `state` is required.
- `kilocker_client.upload`: `store_message(account, owner, envelope)` and `store_proof(upload_key, code, account,
  owner, envelope)`.
- `kilocker-upload approve --direct`: the owner also lets the app's users connect from their own machines (the
  terms then say `direct=yes`; on the page this is the box the owner ticks). Before, a scripted approval could not
  give direct access.

### Changed
- `kilocker-upload add` (an account that already has an approval method) and `rotate` take `--seed-file PATH` or
  `--code N` and send the store proof as `proof` with the envelope. One authenticator code may be used once to
  store and once to approve; with `--seed-file` a code already used is retried once at the next step, as `approve`
  does. The account's first key sends no proof.
- For an account that approves with a passkey, `add` and `rotate` stop before they send anything: further keys of
  a passkey account are stored on the page.
- A seed file that is missing, empty or not base32 is refused with a plain message before anything is sent.
- A request KiLocker refuses no longer costs the provider connection. After an error that KiLocker marks not fatal
  and sends before the head (`rate_limited`, `method_not_allowed`, `path_not_allowed`, `body_too_large`, …) the
  connection stays usable and the sidecar's next request goes out on it without a new handshake (app mode, and
  tickets without a `permit_key`); the caller gets the same error, HTTP status, `X-KiLocker-Error` and
  `Retry-After` as before. `KiLockerError.fatal` is `False` for such an error. Unchanged: a fatal error, any error
  after the head, and on a ticket with a `permit_key` every refusal from KiLocker end the connection (there only
  the meter's `permit_refused` keeps it).

## [0.4.0] - 2026-11-23

**Breaking:** ticket format `kilocker-ticket/2` (one new line, `permit_key`, after `meter`). A `/1` ticket is
refused by this client and by a KiLocker service that speaks `/2`; platforms issue `/2` tickets and ship this
client together.

### Added
- Per-request permit. A ticket may name a `permit_key` (Ed25519, `make_ticket(permit_key=…)`; `none` =
  as before). Then the client asks the platform's meter for a permit before each request (`M_PERMIT = 0x46` on the
  meter link, `k` = heads written on the connection + 1) and passes it in `REQUEST`. `kilocker_client.tickets`:
  `new_permit_key` / `load_permit_key`, `permit_message`, `sign_permit`, `verify_permit` for the platform's meter.
- Errors: `permit_refused` (the meter gave no permit; nothing was sent to KiLocker and the connection is kept) and
  `permit_invalid` (KiLocker refused the permit; the connection is not used again). Both are phase `before_head`;
  the sidecar answers 403 with `X-KiLocker-Error`.

### Changed
- An interim `1xx` response (100 Continue, 103 Early Hints) is skipped: the response is the final one. Before, a
  1xx head was taken for the whole response.
- Ids, keys, hosts and numbers that end in a newline are refused (`tickets`, `upload`): the patterns matched with
  `$`, which also matches before a final newline.
- A pooled connection that only holds the provider's session tickets is kept; before it was taken for stale and
  replaced.

## [0.3.0] - 2026-11-09

**Breaking:** the client now checks the provider's certificate itself (below) and needs a KiLocker service that
sends `server_hs_secret` in READY; against an older service every connection fails with `cert_invalid`.

### Added
- The client checks the provider itself before it sends the final handshake flight, in both modes: with the
  server handshake secret from READY it decrypts the server's handshake records it carried and checks the chain and
  host name (the host it asked for) against the certifi roots (`--ca-bundle FILE` / `ca_bundle=` for other roots),
  CertificateVerify over this handshake and the server Finished; HelloRetryRequest is refused. Any failure:
  the stream is closed, `cert_invalid`. New dependency: `certifi`.
- Ticket mode, for an end user's machine: `kilocker-sidecar --ticket FILE --session-key FILE`
  (no client secret, no app key); `--new-session-key PATH` makes the session key and prints its public half for
  the platform. Responses are decrypted by the platform's meter named in the ticket; afterwards the sidecar asks
  the meter for the connection's key, decrypts the server bytes it kept (private 0700 directory, at most
  64 MiB per connection) and compares: `response_mismatch` in the log, counts in `/healthz` `response_checks`.
- `kilocker_client.tickets` (encode, sign, parse tickets; session and meter key files) and
  `kilocker_client.meter` (meter link ops, envelope opening) for platforms building ticket issuing and a meter.
- `kilocker-upload verify --server URL --pcr0 …`: asks the service for a fresh attestation (public
  `GET /v1/attestation?nonce=`, no account) and checks it on your machine: AWS signature to the pinned Nitro
  Enclaves root, the nonce it just sent, the running PCR0 in your list, not debug mode; then the sealed code's own
  reading of the KMS key policy in the document: passed its check, read within 5 minutes, every measurement allowed
  to decrypt in your list. Prints what it checked; exit 0 only when all pass. `verify DOCUMENT --nonce HEX` checks a
  saved document.
- `--pcr0` (every command) takes comma-separated values and `@FILE`: the published
  `https://kilocker.com/.well-known/kilocker-pcr0.json` (entries with a `from` and no `until` date) or plain text.

### Changed
- A Nitro document with an all-zero PCR0 (debug-mode enclave) is refused even when the list holds zeros, for
  uploads too.

## [0.2.0] - 2026-11-06

KiLocker now writes a key only for a grant its owner approved, used by the app the grant names. **Breaking:**
KiLocker accepts only this version's handshake; 0.1.0 is refused with `client_upgrade_required`.

### Added
- App key: `kilocker-sidecar --new-app-key PATH` writes an Ed25519 private key (mode 0600, never overwritten)
  and prints the public key (`ed25519:…`) to register on the app's page in the console. The sidecar reads it
  from `KILOCKER_APP_KEY_FILE` (or `--app-key`) and signs a fresh challenge from KiLocker's sealed code on every
  provider connection (HELLO v2). SDK: `KiLocker(endpoint, client_id, client_secret, app_key)`.
- New refusals: `app_proof_invalid` (403: the app key is not the one the owner approved), `grant_invalid` (403: the
  grant or the key is not the one the owner approved), `client_upgrade_required` (at start).
- `kilocker-upload add --new-authenticator`: the account's first key sets up an authenticator app (the seed is
  made by the sealed code and printed once); later keys are bound to the account's approval method.
- `kilocker-upload approve`: approve a grant from a script with an authenticator code (`--seed-file` or
  `--code`), the code encrypted to the sealed code and bound to the exact terms; `--token` / `KILOCKER_OWNER_TOKEN`
  signs in with an owner token instead of the emailed link.

### Changed
- HELLO is v2; the delegated connection fails at OPEN without a valid app signature.
- Upload envelopes must name the owner's approval method (`owner_key`, bound in the envelope's AAD).
- Container image `kilocker-sidecar:0.2.0`; the packaging examples mount the app key as a secret.

## [Unreleased before 0.2.0]

### Added
- `kilocker-upload` (`kilocker_client/upload.py`): add or rotate a key so that only KiLocker's sealed code can
  read it. It verifies the sealed code's attestation document itself (COSE ES384 signature, certificate chain to
  the AWS Nitro Enclaves root pinned by fingerprint, PCR0 in the list you pass, a fresh nonce), encrypts the key
  locally (ECDH P-256, HKDF-SHA256, AES-256-GCM, bound to provider, account, key slot and version) and sends only
  the envelope. `kilocker-upload verify <document>` checks a document on its own.

## [0.1.0] - 2026-11-05

First release.

### Added
- `kilocker-sidecar`: a local HTTP proxy at `http://<sidecar>/<grant>/<provider host>/<path>`; any
  credential header the caller sends is dropped; responses, including streams, pass through unchanged.
- KiLocker errors are marked with `X-KiLocker-Error: <code>` and a JSON body; `X-KiLocker-Use` carries the
  ledger id of every call, also on errors after the request reached the provider.
- `GET /healthz`: 200 when KiLocker is reachable right now, 503 with the reason otherwise.
- `kilocker-sidecar --version`; `kilocker_client.__version__`.
- Configuration from the environment: `KILOCKER_CLIENT_ID`, `KILOCKER_CLIENT_SECRET`, `KILOCKER_LISTEN`,
  `KILOCKER_ENDPOINT`.
- Stops at once on SIGTERM (containers, systemd).
- Container image `kilocker-sidecar:0.1.0` (`packaging/sidecar/Dockerfile`).
