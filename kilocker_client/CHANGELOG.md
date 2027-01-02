# Changelog — kilocker-client

All notable changes to the KiLocker client (SDK and `kilocker-sidecar`) are recorded here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.7.1] - 2027-01-02

Only the command `kilocker-upload` works differently. The sidecar does what it did in 0.7.0, so a running one needs no update.

### Security
- `kilocker-upload add`, `rotate` and `approve` now ask for all that `verify` asks for, before they send anything: besides AWS's signature
  and the measurement of the running code, the sealed code's own reading of the KMS key policy has to pass, to be from the last five minutes,
  and to let nothing decrypt that is not in your list. Pass the whole published list (`--pcr0 @kilocker-pcr0.json`): the policy names every
  measurement that may decrypt, and there can be more than the one that is running.
- All of them, `verify` too, refuse a reading that says it has passed and not when it was made, or that it was made after the document.

## [0.7.0] - 2027-01-01

**Every sidecar needs this version before KiLocker's next sealed code goes live**: from then on an older one is refused at once with
`client_upgrade_required`. The day will be told beforehand. Until then this version works with KiLocker as it is today, and nothing
changes for your application, your meter or your tickets.

### Security
- **A request is written only if this sidecar asked for it.** Where KiLocker's sealed code offers it, the sidecar and the sealed code
  have a channel of their own on every connection to a provider. The service between them, which carries the frames, cannot make a
  request, change one, or put one in another's place; it cannot read a request's body, and, where the sidecar runs with the app's
  own credentials, it cannot read the answer either.
- What comes back for a request (its head, the material for its body) is taken only if the sealed code sent it for exactly that
  request. Anything else ends the connection with `protocol_violation` before a byte of it reaches the provider, and is not sent again.
- How the records of a body are made follows from the cipher suite that the sidecar checked itself, not from what the service says.
- The first bytes to a provider, which KiLocker's service hands over, are looked at before they leave your machine: one TLS ClientHello
  for the host you asked for, or nothing.

### Changed
- When KiLocker cannot use any key for the moment (`kms_unavailable`, `kms_not_ready`, `kms_policy_unsafe`), the sidecar answers 503,
  as for `connection_lost`, and no longer 502: nothing reached the provider, and the call can go elsewhere.
- The container image has `cryptography` 51.0.1 (OpenSSL 4.1.1).
- A connection that is opened ahead says so to KiLocker. Is the access over by then (revoked, expired, a ticket used up), nobody has
  tried to use the key, and no attempt stands in the key owner's record. The call that comes stands there, as always.

## [0.6.4] - 2026-12-31

### Fixed
- 0.6.3 opened the next connection a tenth of a second after a call had its own, whether the call was let through or not. Where
  KiLocker's answer takes longer than that, a refused call (a revoked grant, for instance) stood in the key owner's record twice.
  Now the next connection is opened only behind a request that KiLocker let through.

## [0.6.3] - 2026-12-31

### Added
- **The connection for the next call is opened ahead.** Since 2026-12-31 a request with a body is the last on its connection to
  the provider, with every version of the sidecar (KiLocker ends it there). So that the next call does not wait for a handshake,
  the sidecar opens a new connection while the answer is on its way, and keeps it for ten seconds. Measured from us-east-1, call
  after call: Qwen in Singapore 753 ms before, 302 ms now; the others, whose handshake is short, up to 12 ms less.
  You will see more connections to your providers, some of them closed without a request. In ticket mode this happens only
  while one more of the ticket's `max_streams` stays free: with `max_streams=1` never.

### Security
- The provider's certificate list is held against what really arrived before anything is counted by it. Whoever is on the way to
  the provider could announce 16 MB in a few bytes and keep the sidecar busy for seconds.

## [0.6.2] - 2026-12-31

### Security
- **`kilocker-upload` no longer goes on without what only you can know.** `approve` needs the app's public key (`--app-key`, as
  the platform gives it), and `add` / `rotate` on an account that has an approval method need that method's id (`--owner`, shown
  when it was set up). Both could be left out: the command then said that it had compared nothing and took what the service named,
  and a service that means harm could name one of its own. **A script that leaves them out now stops before anything is sent.**
- **Ticket mode: the platform's response meter could fill the memory** of the machine the sidecar runs on with answers that
  nobody had asked for. An answer too many, or one longer than the bytes it is for, now ends the link to it.
- **Ticket mode: a redirect arrives without the address it leads to**, as it does since 0.6.0 for a host that the platform's link
  named. There the platform's meter says what the provider answered, and many libraries follow a redirect by themselves.
- What KiLocker says about a call (error code, use id, time to wait, dropped headers) is looked at before it becomes a header of
  the answer: it could have added headers of its own, or a whole answer.

### Fixed
- **An answer without a length counted as whole when the connection just ended.** Anybody on the way can end a connection, so only
  the provider's own end of TLS (close_notify) ends such an answer now. Without it your connection ends with a reset, and in the
  SDK `Response.read()` raises `provider_closed`. Answers with a length and chunked ones, which is what providers send, always
  had this check.
- A TLS message of the provider that came in pieces (a long session ticket, for example) was misread, and could end the call.

## [0.6.1] - 2026-12-27

### Security
- **The list of public authorities by which the sidecar recognises a provider is renewed** (certifi 2026.11.20, was 2026.7.22). The
  old one still held a root that browsers withdrew in October 2026: the keys of authorities below it can be worked out by anybody
  (CVE-2026-144304, CVE-2026-111943). KiLocker's sealed code makes the same check before a key is used, with the renewed list
  since 2026-12-27, so your users' keys are covered with an older sidecar too. Installed with pip, the package now asks for certifi
  2026.11.20 or later.

### Changed
- The container image is built on the base of 2026-12-19: the same Python, Debian's security updates.

## [0.6.0] - 2026-12-25

### Fixed
- **Bytes a provider sent behind the end of its answer were passed on**, and the next request on the same local connection,
  another caller's to another provider, got them as its answer. Now nothing behind the end is handed on, and that
  provider's connection is not used again. A response head that can be read in two ways (a length beside
  `Transfer-Encoding`, lines that are no headers) is the last on your connection, which the sidecar then closes; a line of
  the chunked framing that another library could read differently ends the answer. Tried with httpx, aiohttp, requests, the
  OpenAI SDK and Node.js.
  **Upgrade for this alone** if one sidecar serves several providers.
- **A provider that broke off an answer left the caller waiting** for its own timeout. Your connection now ends at once, as
  it would without the sidecar. In the SDK `Response.read()` raises `provider_closed` instead of returning half an answer.
- **Under a steady stream of calls the sidecar did not find its way back** when KiLocker could not be reached for more than about
  five seconds: each attempt to connect ended with the time of the call that had begun it, and the next call had next to none
  left. Now one attempt serves every call that needs the link and does not end with any of them; if KiLocker refuses the sign-in,
  every call says so. **0.5.x has this fault: if calls keep ending as `connection_lost` although KiLocker is back, restart the
  sidecar.**
- **Nothing waits without a limit any more.** A provider that has not done its part of the connection within 20 seconds ends the
  call as `provider_unreachable` or `handshake_failed`; one that takes nothing at all of a request body for 60 seconds as
  `provider_timeout`, however slow a line may be. A caller that leaves while the connection is being set up releases it.
- **A KiLocker that goes silent without closing the connection** (its machine is gone, a firewall forgot the flow) is noticed
  within 15 seconds without a single byte from it (60 while a large body for a provider that speaks only AES-GCM is on its
  way up), also when your callers give up sooner: the calls end as `connection_lost`, the link is dropped, and the next call
  does not wait again. Callers used to wait one or two minutes and then got no HTTP answer. A health check (`/healthz`) says
  after five seconds that no answer comes, and no longer drops the link that other calls are waiting on.
- A link lost while a request body was on its way was reported as `before_head`, or as the provider's failure; it is
  `connection_lost`, `after_head`, and the answer names the use.
- **A refused `HEAD` request was answered with a body**, which the next answer on that connection then seemed to begin with:
  behind a gateway, another customer's call was lost although it had run.
- **Ticket mode: a response meter that is gone** is called `meter_unavailable` within 10 seconds, connecting included, and the
  next call goes over a new link. When the meter is only slow over one call, no other call loses its answer. A connection
  whose meter was restarted is not used again: the request ran, and its answer could not be read.
- A provider with several addresses: a dead one costs 0.3 seconds, not the two minutes the system waits. The next address is
  tried side by side.
- **One provider in trouble no longer stops the others.** Connections that are being set up to one host take at most a quarter
  of the link's 256; the next ones wait. Names are looked up on threads of their own, one lookup for a name at a time, and
  no longer than 11 seconds (the system asks a second time after five).
- Idle connections to providers are closed after 30 seconds. They used to stay for the life of the sidecar when nobody asked
  for the same grant and host again; hundreds of grants used one after the other ran into the limit of 256 per link.
- A TLS alert, a reset during the handshake or an answer that is not HTTP ended your connection without a word. Every
  failure now has a status, `X-KiLocker-Error` and, when the request may have run, `X-KiLocker-Use`.
- A kept connection that the provider had reset was used again, and the request reported as one that may have run.
- Headers of a provider whose name begins with `X-KiLocker-` are taken out: only KiLocker speaks under these names.
- `Expect: 100-continue` is answered (curl waited a second for each large body).
- An answer that was complete stands when the provider then ends the connection with `user_canceled` (Java does).
- `kilocker-upload verify --allow-local` no longer says that AWS signed what a development server signed itself.
- The compose and Kubernetes examples could not read the app key, and kept a gateway from starting while KiLocker is away.

### Changed
- **A redirect of a provider that your connect link named arrives without `Location`** (also `URI`, `Refresh`): your HTTP
  library would follow it from your machine, without the key, to wherever that provider wants, an internal address
  included. Redirects of the providers on KiLocker's list are passed on.
- The sidecar listens at once, also when KiLocker cannot be reached or has no room for another link at the moment: calls get
  `503 connection_lost` (or `429 rate_limited`) until it can, and it can be stopped from the first moment, also while a
  provider's name is being looked up. Wrong credentials still end it.
- **The platform's sidecar connects to public addresses only.** In app mode a provider's name is looked up once, and
  unless every address it has is public (not private, loopback, link-local, shared or multicast) the request ends as
  `provider_unreachable` (502, phase `before_head`) and nothing is connected to; the connection goes to an address that
  was looked at. **If you reach a provider on a private address on purpose** (a cloud's private endpoint, a resolver
  that answers with addresses of its own), name it when you start the sidecar: `--connect HOST=ADDR:PORT`, or
  `--connect HOST=HOST:443` to keep looking its name up. In the SDK: `open(…, connect_host=…)`. Ticket mode is unchanged.
- **`kilocker-upload` binds a key that has a host of its own to that host**: `add --host` for Azure OpenAI needs this
  version from now on. It also looks at the id of your approval method, which comes from the service, before it binds
  anything to it.
- **`kilocker-upload rotate` needs `--connector`**, the provider of the key that is replaced (and `--host` / `--base` for a
  key that has a host of its own). The command refuses, before it reads the new key, when the service lists another
  provider or address: they decide who receives the key. Before, it took the provider from the service's list.
- **`kilocker-upload approve` signs only the terms you asked for**: app, key, hosts, prefix, `direct`, uses, uses per
  minute, length and largest request must be what you typed, or the defaults (no limit, no limit, 30 days, 10 MiB) for
  what you left out. A key with a host of its own needs `--host` (and `--base`). New: `--app-key ed25519:…` compares the
  app's public key as well. Before, it signed the terms the service returned.
- A provider that puts anything behind a TLS KeyUpdate in the same record is refused, as RFC 8446 (5.1) asks.

### Added
- `kilocker-upload add` / `rotate --owner own_…`: the key is sent only when the account's approval method is the one you
  set up (its id was printed then).
- Providers whose host the connect link names (connector `openai-compatible`: any provider that speaks the OpenAI API).
  `connect.user_params(…, host=…, base=…, provider_name=…)` signs the link for them (`kilocker-user/2`) and returns
  these parameters with the rest; links without a host are signed as before. `kilocker-upload add --connector
  openai-compatible --host HOST [--base /PREFIX]`.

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
