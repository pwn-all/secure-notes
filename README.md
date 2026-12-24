# SecNote

[![CI](https://github.com/pwn-all/secure-notes/actions/workflows/rust.yml/badge.svg)](https://github.com/pwn-all/secure-notes/actions/workflows/rust.yml)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue.svg)](LICENSE)
[![Rust 2024](https://img.shields.io/badge/rust-2024%20edition-orange.svg?logo=rust)](Cargo.toml)
[![i18n](https://img.shields.io/badge/i18n-12%20languages-informational.svg)](website/langs/)
[![Tor Browser](https://img.shields.io/badge/Tor%20Browser-compatible-7D4698.svg)](website/)
[![Offline](https://img.shields.io/badge/frontend-works%20offline-success.svg)](website/)

![](website/og.svg)

![](table.png)

> [Watch the demo on YouTube](https://www.youtube.com/watch?v=5vwtcVFniRk)

RAM-only service for self-destructing end-to-end encrypted notes.

With a trusted frontend, the server receives ciphertext and a secret read token, never the decryption key. Notes are kept in process memory and atomically removed on the first authorized read. Self-hosting requires TLS certificates.

See [the security review](docs/security-review.ru.md) for findings, fixes, OWASP mapping, and deployment limits.

---

## How it works

1. The browser encrypts the note with AES-256-GCM (WebCrypto). The key never leaves the client.
2. The server receives only ciphertext and stores it in RAM — no disk writes.
3. The key lives in the URL `#fragment`, which browsers never include in HTTP requests.
4. The note is atomically deleted on the first read (or when its TTL expires / the process restarts).

The interface is a chat. Type a secret into the composer at the bottom and press Enter (Shift+Enter adds a line). The service answers like a chat partner: while it "types", the status line shows *Checking that you are not a robot…* (the browser solves the Argon2id proof-of-work), *You are not a robot*, *Handing you the link…*, and then it replies with the one-time link, a copy button and a QR code; the sent secret is blurred in the conversation. When the operator enables attachments (`MAX_FILE_BYTES`), the paperclip and drag & drop add files that are encrypted together with the text. A recipient who opens a link gets the same chat with a *Read and destroy* prompt. The top-right corner shows a server health signal and a gear for settings (language, link lifetime, server, signed server info). Commands: `/faq` plays an animated seven-scene explainer of the whole flow (plain-language captions plus a technical line, in the user's language; the PoW figures come from the server's live parameters), `/help` lists commands, `/clear` wipes the conversation from the screen (opening another link does not), `/open <link>` opens a received link with this copy of the page. Pasting a bare SecNote link (`https://…/?p=…&pin=…#key`, from this or another server) and pressing Enter opens it the same way instead of encrypting it; a link from another server goes through the external-server warning and the pinned-key check, and once its note is handled the chat offers to switch new notes back to the user's own server.

## Offline / Tor Browser use

The entire frontend is plain HTML + JS + CSS with no build step, no CDN dependencies, and no server-side rendering. You can:

- **Download once, use anywhere** — copy the entire [`website/`](website/) directory and open `index.html` directly in a browser supporting WebCrypto AES-GCM and Ed25519. Keep the relative paths, including translations and the QR library.
- **Point at any backend** — use `?api=https://your-server` in the URL (or enter it in the settings panel) to connect the local frontend to any SecNote instance.
- **Distrust the server's frontend delivery** — if you don't trust that the server is serving unmodified JS, audit the files once and use your own copy. The server never needs to touch your frontend again.
- **Full functionality offline** — encryption, PoW solving, QR code generation, and i18n all run locally. Only the API calls (`/api/v1/*`) go to the network.

No apps to install, no packages to build, no runtime to configure. Works in air-gapped environments and high-privacy contexts where installing software is not an option.

## Security properties

| Property | Detail |
|---|---|
| Zero-knowledge server | Stores `nid`, `blob`, a hash of the read token, and expiry — never the AES key when using a trusted frontend |
| Burn protection | Reading requires `view_token = SHA-256(aes_key)`; knowing only `nid` is not enough |
| Memory-hard, payload-bound PoW | Argon2id (RFC 9106, 4 MiB per evaluation) over each 8-byte `nonce` chunk with salt `SHA-256(domain ‖ challenge ‖ SHA-256(ttl ‖ blob))`; `rounds` distinct solutions per request; pure-JS client without WebAssembly. There is no other scheme and no fallback. See [docs/pow-spec.md](docs/pow-spec.md) |
| One-time challenge | A challenge is removed before its proof is verified (one challenge = at most one Argon2id verification, a rejected proof burns it); notes are consumed atomically on read |
| Optional encrypted files | With `MAX_FILE_BYTES` > 0, files are packed into the same AES-256-GCM blob in the browser; the server only enforces sizes and never sees names, types or contents |
| IP privacy | Anti-abuse state keyed on `SHA-256(IP ‖ server_salt)`, for IPv6 of the /64 network; raw IPs never stored |
| Ephemeral salt | `server_salt` is random per process start; all anti-abuse state lost on restart |
| Authenticated API responses | Ed25519 signatures bind response bytes, status, method, path/query, request body hash, and a fresh client nonce; protection requires a trusted frontend and signing key |
| Strict CSP | `default-src 'none'` with minimal allowlist |
| Offline shell | Service worker caches allowlisted public assets using URLs without queries; API calls always bypass the cache |
| RAM-only hardening | Core dumps disabled, process non-dumpable, memory pinned with `mlockall` when the memlock limit allows, stored ciphertext zeroized on read/expiry (defense in depth). The signed `/info` carries a self-reported instance passport (binary SHA-256, uptime, these flags) — transparency, not attestation. See [docs/ram-only.md](docs/ram-only.md) |

---

## Comparison with similar projects

> Legend: ✅ Yes &nbsp;|&nbsp; ⚠️ Partial / optional &nbsp;|&nbsp; ❌ No

| Feature | **SecNote** | [PrivateBin](https://github.com/PrivateBin/PrivateBin) | [Cryptgeon](https://github.com/cupcakearmy/cryptgeon) | [Yopass](https://github.com/jhaals/yopass) | [One-Time Secret](https://github.com/onetimesecret/onetimesecret) |
|---|:---:|:---:|:---:|:---:|:---:|
| **Backend language** | Rust | PHP | Rust + TS | Go | Ruby |
| **Storage** | RAM only | Filesystem / DB | Redis / RAM | Memcached / Redis | Redis |
| **External service required** | ✅ None | ✅ None | ⚠️ Optional | ❌ Required | ❌ Required |
| **Client-side encryption** | ✅ | ✅ | ✅ | ✅ | ❌ Server-side |
| **Zero-knowledge server** | ✅ | ✅ | ✅ | ✅ | ❌ |
| **Burn after read** | ✅ | ✅ | ✅ | ✅ | ✅ |
| **Authenticated API responses** | ✅ Ed25519 per-response | ❌ | ❌ | ❌ | ❌ |
| **Anti-spam / bot protection** | ✅ Memory-hard PoW (Argon2id) | ⚠️ CAPTCHA opt-in | ❌ | ❌ | ❌ |
| **Burn-read protection¹** | ✅ `view_token` | ❌ | ❌ | ❌ | ❌ |
| **IP privacy by design** | ✅ Hashed | ❌ Raw IPs | ❌ Raw IPs | ❌ Raw IPs | ❌ Raw IPs |
| **Built-in TLS** | ✅ Rustls | ❌ Web server | ❌ Proxy | ❌ Proxy | ❌ Proxy |
| **PWA + offline support** | ✅ | ❌ | ❌ | ❌ | ❌ |
| **Downloadable offline frontend²** | ✅ Open as local file | ❌ Needs PHP | ❌ Needs build | ❌ Needs build | ❌ Server-rendered |
| **Tor Browser compatible** | ✅ | ⚠️ JS-heavy | ❌ | ❌ | ❌ |
| **i18n** | ✅ 12 languages | ✅ Many | ⚠️ Few | ❌ English only | ❌ English only |
| **Self-host: zero config** | ✅ | ✅ | ⚠️ Needs Docker | ⚠️ Needs Docker | ⚠️ Needs Redis |
| **License** | GPL-3.0 | zlib | AGPL-3.0 | Apache-2.0 | MIT |

¹ *Burn-read protection means knowing the note ID alone is not sufficient to read the note — a second secret derived from the encryption key is also required. Without this, anyone who observes a note ID (e.g. from a server log) can burn the note before the intended recipient reads it.*

² *Downloadable offline frontend means you can save the static files locally and open them directly in a browser (including Tor Browser) without any server, build tool, or package manager. Use `?api=https://your-server` to point your local copy at any backend.*

**Where SecNote trades off:** state is volatile — notes are lost if the server restarts. There is no persistent backend; RAM-only storage is the threat model, not a limitation to work around.

---

## Running locally

```bash
cargo run
```

No configuration required — the API URL and privacy policy auto-detect from the page origin. The server starts on `0.0.0.0:443` (HTTPS) and `0.0.0.0:80` (redirect) and requires TLS certificates at startup.

Default TLS paths: `/etc/letsencrypt/live/localhost/fullchain.pem` and `privkey.pem`.  
Override with `TLS_CERT_PATH` / `TLS_KEY_PATH` or copy `.env.example` → `.env`.

## One-click setup (certbot + .env)

`scripts/1click.sh` gets a Let's Encrypt certificate and writes the paths into `.env` in one step.

```bash
sudo ./scripts/1click.sh example.com admin@example.com
```

- Runs certbot in standalone mode (binds `:80` temporarily — requires root and a free port 80).
- Idempotent: skips certbot while a working certificate exists. An expired certificate, or a staging one when you switch to production, is replaced.
- Creates `.env` from `.env.example` if it doesn't exist yet, then sets `TLS_CERT_PATH`, `TLS_KEY_PATH`, and `PUBLIC_HOST` automatically.
- Stores a new random `SIGNING_KEY` if none is set, and never replaces an existing one. Back it up privately: browsers that trusted the server refuse a different key.
- Writes `.env` with mode 0600. With `sudo`, the file belongs to root.

For production, build the release binary and run it through a service configured for a dedicated user:

```bash
cargo build --release --locked
```

Configure the service manager to load the private `.env` and grant the service user read access to private certificate copies. Use high listener ports behind an ingress or grant only the low-port bind capability. An ordinary `cargo run` cannot read the root-owned `.env` and Let's Encrypt private key created by this setup. Keep those files private, and configure certificate renewal followed by SIGHUP to the running server.

**Optional env vars for the script:**

| Variable | Default | Description |
|---|---|---|
| `LETSENCRYPT_DIR` | `/etc/letsencrypt/live` | Directory with the `<domain>/fullchain.pem` and `privkey.pem` files. For certbot to create them, it must be the `live` directory of a certbot configuration directory |
| `LETSENCRYPT_STAGING` | `0` | Set to `1` to use Let's Encrypt staging CA (for testing) |
| `ENV_FILE` | `<repo-root>/.env` | Path to the `.env` file to write |

## Docker

The image builds the application, can obtain its initial certificate, and starts the server as UID/GID 65532 after certificate setup. Docker can fetch the source directly from GitHub.

Before production startup, create a private `.env.production` (mode 0600) containing your unique `SIGNING_KEY` and `PUBLIC_HOST=example.com`. Generate the signing seed with the command under [Response signing](#response-signing). These values keep client pins stable and fix the HTTP redirect destination. The file is excluded from Git and the Docker build context.

### One-click (auto Let's Encrypt)

```bash
docker build -t secnote https://github.com/pwn-all/secure-notes.git

docker run -d \
  --name secnote \
  --restart unless-stopped \
  --env-file .env.production \
  -p 80:80 \
  -p 443:443 \
  -v letsencrypt:/etc/letsencrypt \
  -e DOMAIN=example.com \
  -e EMAIL=admin@example.com \
  secnote
```

On startup the container runs certbot, which keeps certificates that are not due for renewal. If certbot fails, the server starts with the current certificate as long as it covers `DOMAIN` and has not expired. The `/etc/letsencrypt` volume persists ACME material. The entrypoint copies the certificate and private key into `/run/secnote` with restricted access, then drops root privileges before running the server. The application retains only `NET_BIND_SERVICE` for low listener ports, or no capabilities for high ports, and enables `no_new_privs`.

The entrypoint does not schedule ongoing renewal. Configure an ACME renewal service; standalone validation requires a free port 80, so use a suitable DNS/webroot validation or a separate ACME listener for renewal while SecNote is running. After renewal, update the running container's private copy and request TLS reload:

```bash
docker exec --user 0 secnote /app/entrypoint.sh --reload-tls
```

Confirm `TLS certificate reloaded without restarting the server` in the server logs. A malformed certificate/key pair keeps the previous active TLS configuration. Successful reload preserves notes and the signing key; restarting the container clears notes.

Set `-e LETSENCRYPT_STAGING=1` to use the Let's Encrypt staging CA while testing. Without it, the next start replaces the staging certificate with a real one.

### Bring your own certificate

If you already have a certificate (from certbot, another ACME client, or a CA):

```bash
docker run -d \
  --name secnote \
  --restart unless-stopped \
  --env-file .env.production \
  -p 80:80 \
  -p 443:443 \
  -v /etc/letsencrypt:/etc/letsencrypt:ro \
  -e TLS_CERT_PATH=/etc/letsencrypt/live/example.com/fullchain.pem \
  -e TLS_KEY_PATH=/etc/letsencrypt/live/example.com/privkey.pem \
  secnote
```

Notes hold no state outside the process — there is no data volume to mount. Restarting the container clears all notes (by design).

To let the server pin its memory so note ciphertext can never reach swap, give the container an unlimited memlock limit: `docker run --ulimit memlock=-1:-1 …`. The entrypoint drops `CAP_IPC_LOCK`, so the rlimit is the only way `mlockall` can succeed; without it the server runs unlocked and says so in `/info` (`memory_locked: false`). Pinned memory cannot be swapped, so size the container memory limit for the note store plus request buffers (see `MAX_FILE_BYTES`).

For an explicitly nonroot container, mount certificate/key files readable by that user and select high listener ports. In that mode the entrypoint uses the supplied files directly; update them and send SIGHUP to the server after renewal. If the published HTTPS port differs from the listener port, as with `-p 443:8443`, name it in `PUBLIC_HOST=example.com:443` so that redirects lead to the public port.

## Environment variables

The defaults support startup when the default TLS files exist. Production should set `PUBLIC_HOST`, a stable private `SIGNING_KEY`, and the instance's certificate paths or Docker ACME settings.

Unset and empty variables use the default. The server refuses to start with a value it cannot parse, such as `MAX_FILE_BYTES=5MB`, and with a `.env` file that contains a malformed line. A `.env` it may not read is skipped with a warning, because a service manager may have loaded it already.

| Variable | Default | Description |
|---|---|---|
| `HTTP_BIND_ADDR` | `0.0.0.0:80` | HTTP redirect listener |
| `HTTPS_BIND_ADDR` | `0.0.0.0:443` | HTTPS listener (`BIND_ADDR` is a legacy alias) |
| `PUBLIC_HOST` | (from `Host` header) | Hostname used in HTTP→HTTPS redirects, with the public HTTPS port if it differs from the listener's (`example.com:443`); inferred from the request `Host` header if not set |
| `TRUSTED_PROXIES` | (unset) | Comma-separated addresses or prefixes of your reverse proxies (`127.0.0.1,10.0.0.0/8`). For requests from them, limits and bans use the last `X-Forwarded-For` address that is not itself a listed proxy. Otherwise the header is ignored |
| `TLS_CERT_PATH` | `/etc/letsencrypt/live/localhost/fullchain.pem` | TLS certificate chain |
| `TLS_KEY_PATH` | `/etc/letsencrypt/live/localhost/privkey.pem` | TLS private key |
| `RUNTIME_CONFIG_PATH` | (unset) | Optional JSON settings file read at startup and on Unix `SIGHUP` |
| `CHALLENGE_TTL_SECS` | `150` | PoW challenge lifetime, clamped to 30–86400 |
| `POW_BITS_CREATE` | `4` | Base difficulty for note creation, in leading zero bits per Argon2id solution, 1–12 (alias: `POW_BITS`) |
| `POW_BITS_CREATE_MAX` | `7` | Max creation difficulty under load or while the note store fills up, up to 12 (alias: `POW_BITS_MAX`) |
| `POW_BITS_VIEW` | `3` | Base difficulty for note reading, 1–12 |
| `POW_BITS_VIEW_MAX` | `5` | Max reading difficulty under load, up to 12 |
| `POW_ROUNDS_CREATE` | `4` | Distinct solutions required per create request (1–16); expected work is `rounds × 2^bits` evaluations |
| `POW_ROUNDS_VIEW` | `2` | Distinct solutions required per read request (1–16) |
| `POW_ARGON2_M_KIB` | `4096` | Argon2id memory per evaluation in KiB (256–65536); the client allocates the same amount |
| `POW_ARGON2_T` | `1` | Argon2id passes per evaluation (1–8) |
| `POW_VERIFY_CONCURRENCY` | CPU count | Argon2id verifications running at once (1–64); bounds verifier RAM to this × `POW_ARGON2_M_KIB` |
| `MAX_PLAINTEXT_BYTES` | `32768` | Maximum text size, clamped to 1–32768 UTF-8 bytes |
| `MAX_BLOB_BYTES` | `49152` | Maximum base64url-encoded blob size for text notes, clamped to 39–49152 bytes |
| `MAX_FILE_BYTES` | `0` | Total size of encrypted file attachments per note, 0–67108864 (64 MiB); `0` disables uploads. When set, the accepted blob grows to `base64url(12 + 16 + MAX_PLAINTEXT_BYTES + 16384 + MAX_FILE_BYTES)` |
| `UPLOAD_TIMEOUT_SECS` | `120` | Deadline for the body of a create request and, separately, for handling any API request while `MAX_FILE_BYTES` > 0 (10–600); otherwise 10 seconds, which is always the limit for other request bodies |
| `PUBLISH_PASSPORT` | `1` | Include the instance passport (version, start time, binary SHA-256, hardening flags) in the signed `/info` response; `0` omits it |
| `MAX_NOTE_STORAGE_BYTES` | `67108864` | Budget for encoded ciphertext in the store and in read responses still being sent (64 MiB); excludes map overhead, TLS, and request buffers. Once the store is half full, a client that holds more than an eighth of it receives 429 until its share fades (within a day) |
| `MAX_NOTES` | `50000` | Maximum active notes |
| `MAX_ACTIVE_CHALLENGES` | `10000` | Maximum active PoW challenges. Once the table is half full, a client that holds 1/256 of it unused (39 by default, at least 4) receives 429 for another one. Once it is full, a new challenge replaces the oldest one of the client that holds the most |
| `MAX_TRACKING_ENTRIES` | `100000` | Maximum entries in each anti-abuse tracking map |
| `MAX_CONCURRENT_API_REQUESTS` | `64` | API requests processed concurrently, clamped to 1–1024; excess requests receive 503. One client may hold an eighth of them (at least one) with unfinished uploads and receives 429 beyond that; all clients together may hold three quarters (at least one), so with two or more reading keeps working while uploads stall |
| `POW_FAIL_WINDOW_SECS` | `600` | Window for counting PoW failures per client |
| `BAN_SHORT_SECS` | `300` | Ban after 3 failures within the window; each further failure within it bans again |
| `SIGNING_KEY` | (random at startup) | Base64url-encoded 32-byte Ed25519 signing key seed. Set this to keep the public key stable across restarts so pinned clients don't need to re-trust after a redeploy |
| `CLEANUP_INTERVAL_SECS` | `30` | Expired entry cleanup interval |
| `RATE_INIT_PER_MIN` | `30` | `/api/v1/init` rate limit per client; `0` switches it off, together with the per-client limit on unused challenges |
| `RATE_CREATE_PER_MIN` | `30` | Note creation rate limit per client; `0` switches it off, together with the per-client limits on unfinished uploads and on the share of the store |
| `RATE_VIEW_PER_MIN` | `60` | Note reading rate limit per client; `0` switches it off |

In all of these limits a client is one IPv4 address or one IPv6 /64 network.

`POW_ALG` no longer exists as a switch: the server refuses to start if it is set to anything but `argon2id`, and if any `POW_BITS*` value exceeds 12 (an old SHA-256 difficulty such as 17 would mean hours of Argon2id work per note).

### Reloading PoW and note size limits

Set `RUNTIME_CONFIG_PATH` at startup to a JSON file readable by the service user. Start with `{}` to use the startup environment settings. To change the settings, write a replacement file in the same directory, rename it over the original, then send `SIGHUP` to the SecNote process. In Docker, mount the directory containing the file so the container sees the replacement, then run `docker kill --signal=HUP secnote`.

```json
{
  "pow_bits_create": 3,
  "pow_bits_create_max": 7,
  "pow_rounds_create": 3,
  "pow_bits_view": 2,
  "pow_bits_view_max": 5,
  "pow_rounds_view": 2,
  "pow_argon2_m_kib": 4096,
  "pow_argon2_t": 1,
  "max_plaintext_bytes": 32768,
  "max_blob_bytes": 49152,
  "max_file_bytes": 5242880,
  "max_note_storage_bytes": 67108864
}
```

All shown fields are optional and use the ranges in the table above. Omitted fields use the startup environment, so `{}` restores those values. Invalid files prevent startup or leave the active settings in place on reload. Check the log for `Runtime settings reloaded without restarting the server`. The same signal also triggers the existing TLS reload.

New challenges use the updated PoW settings. Issued challenges remain valid with their original parameters until spent or expired. Per-note upload limits apply from the start of each upload request. The total storage budget is checked when storing a new note. Lowering it can block new writes until existing notes are read or expire, and stored notes retain their original lifetime and remain readable after an upload limit is reduced.

**File uploads and memory.** Notes live in RAM, so `MAX_FILE_BYTES` is a memory decision. `MAX_NOTE_STORAGE_BYTES` caps the total of stored notes and of read notes still on their way to the reader (the server warns at startup if it is smaller than one maximum-size note). A reader has 60 seconds plus one second per 16 KiB to receive a note; after that the server drops it. Request handling buffers each body and signed response, so peak transient memory is roughly `MAX_CONCURRENT_API_REQUESTS × 3 × max_blob_bytes` on top of stored notes — about 17 GiB for 64 requests at the 64 MiB maximum. Lower `MAX_CONCURRENT_API_REQUESTS` or the file limit accordingly, and remember that with memory pinned (`--ulimit memlock=-1:-1`) none of it can be swapped out.

## API

Base URL is the server's own origin; no API key required. Creating and reading notes require a solved proof-of-work challenge. The protocol, its parameters and test vectors are specified in [docs/pow-spec.md](docs/pow-spec.md).

### Response signing

Responses from `/info` and `/api/v1/*` after the bounded request body has been read carry an Ed25519 signature. The official client supplies a fresh, random 16-byte base64url nonce in `x-secnote-request-id` and requires:

```text
x-secnote-sig-v2: <base64url(Ed25519 signature)>
```

The signed message is the following UTF-8 prefix followed by the **raw response body bytes**, with a newline after every prefix line:

```text
secnote-response-v2
<uppercase HTTP method>
<exact path and query>
<x-secnote-request-id>
<base64url(SHA-256(raw request body bytes))>
<decimal HTTP status>
```

Use the SHA-256 of an empty body for a bodyless request. A client must compare the signature with its own request context and a new nonce for every request. The official frontend verifies the raw bytes before decoding JSON. It rejects missing/invalid v2 signatures and never falls back to the legacy signature. The body of a create request and the handling of any request each have a 10-second deadline (`UPLOAD_TIMEOUT_SECS` when file uploads are enabled); any other body has 10 seconds. Requests other than note creation may carry at most 2 KiB. Invalid request IDs, too many or too slow uploads, and failures while reading the request body are rejected before a complete signing context exists; these early errors are unsigned and are treated as untrusted failures by the official client.

The legacy header is retained for API compatibility; it authenticates **only the body** and provides no replay or request-context protection:

```
x-secnote-sig: <base64url(Ed25519 signature of the raw response body bytes)>
```

The server's Ed25519 public key is returned by `GET /info` as `pubkey` (base64url, 32 bytes). By default it changes on every restart. Once the client trusts a key, v2 signatures detect forged/replayed responses even if TLS is intercepted, provided the client code itself remains trusted. Signatures do not hide requests or protect the frontend delivered by a compromised server.

#### Public key trust model

Because the signing key is ephemeral, the client must learn the server's current public key before it can verify responses. The trust flow works as follows:

1. **First connect** — without an existing trusted key, the client fetches `GET /info` without signature verification to retrieve `pubkey`. Same-origin keys are learned automatically; a new external API requires a trust decision. This first exchange relies on the transport and frontend delivery being trustworthy.
2. **TOFU storage** — the fetched key is saved in `localStorage` keyed by API origin. All subsequent requests to that origin are verified against the stored key before any response body is parsed.
3. **Pre-pinning** — if you obtained the public key out-of-band (e.g. from the server's startup log), you can supply it as `<api-url>|<base64url-pubkey>` in the `?api=` query parameter or in the settings panel. The client then skips the TOFU round-trip and trusts only that key from the start.
4. **Stable key across restarts** — by default the key is regenerated on every restart, which invalidates stored trust. Set the `SIGNING_KEY` environment variable (base64url, 32-byte Ed25519 seed) to keep the public key constant so pinned clients don't need to re-trust after a redeploy.
5. **Changed key** — when answers no longer match the stored key, the page shows the old and the new key and asks. It never trusts the new one by itself.

An attacker present during the first unpinned connection can substitute their own key. For that threat model, distribute a trusted frontend and obtain the signing public key through an independent channel. A TLS interceptor can also observe read tokens, alter or block requests, and deny service; response signing does not prevent these actions.

To generate a unique stable signing seed, run:

```bash
python3 -c "import secrets,base64; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip('='))"
```

Store the seed in a private `.env` or secret store as `SIGNING_KEY`. Do not commit it. If a legitimate signing key changes, verify the replacement and accept it in the dialog the page shows, or enter `<api-url>|<new-public-key>` in settings.

### `GET /api/v1/init?scope=create|view`

Returns a proof-of-work challenge, encryption parameters, and server limits.

```json
{
  "ok": true,
  "server_time": 1700000000,
  "pow": {
    "scope": "create",
    "alg": "argon2id-leading-zero-bits",
    "bits": 4,
    "rounds": 4,
    "params": { "m_kib": 4096, "t": 1, "p": 1, "tag_bytes": 32, "nonce_bytes": 8 },
    "expires_at": 1700000150,
    "challenge": "<base64url>"
  },
  "encryption": { "alg": "aes-256-gcm", "key_bytes": 32, "nonce_bytes": 12, "tag_bytes": 16 },
  "limits": { "max_plaintext_bytes": 32768, "max_blob_bytes": 49152, "max_file_bytes": 0, "ttls": [43200, 86400] }
}
```

`nonce` is `rounds × 8` bytes: each 8-byte chunk must be a distinct solution with `bits` leading zero bits in `Argon2id(P = chunk, S = SHA-256("secnote-pow-argon2id-v1" ‖ challenge ‖ payload_hash), m = m_kib, t, p = 1, T = 32)`. The create payload hash is `SHA-256(ttl_be64 ‖ blob)`; reading uses `SHA-256("view:" ‖ nid)`. `alg` is always `argon2id-leading-zero-bits`; a client must reject anything else.

`limits.max_plaintext_bytes` is the text limit. `limits.max_file_bytes` is `0` when file uploads are disabled; otherwise it is the total attachment budget and `max_blob_bytes` grows to fit it. For `scope=create`, `max_blob_bytes` is the upload limit. For `scope=view`, it also covers notes accepted with a higher upload limit earlier in the process lifetime. Files travel inside the encrypted blob: the official client encrypts the envelope `00 53 4E 46 01` ‖ `u32_be(header_len)` ‖ header JSON `{"v":1,"text":<text bytes>,"files":[{"name","type","size"}]}` ‖ text ‖ file bytes, with 16384 bytes reserved for magic, length and header. Text-only notes remain raw UTF-8, except a text that itself starts with those five bytes: it is sent as an envelope with an empty `files` list. The server never parses either form.

### `POST /api/v1/notes`

```json
{
  "alg": "aes-256-gcm",
  "challenge": "<base64url>",
  "nonce": "<base64url(rounds × 8-byte solutions)>",
  "ttl": 43200,
  "blob": "<base64url(iv ‖ ciphertext ‖ tag)>",
  "view_token": "<base64url(SHA-256(aes_key_bytes))>"
}
```

Response: `{ "ok": true, "nid": "<base64url>", "expires_at": 1700086400 }`

### `POST /api/v1/notes/{nid}/view`

```json
{
  "challenge": "<base64url>",
  "nonce": "<base64url(rounds × 8-byte solutions)>",
  "view_token": "<base64url(SHA-256(aes_key_bytes))>"
}
```

Response: `{ "ok": true, "blob": "<base64url(iv ‖ ciphertext ‖ tag)>", "deleted": true }`  
Gone/expired: `410` with `{ "ok": false, "error": { "code": "gone", "message": "note is gone" } }`

### `GET /info`

```json
{
  "ok": true, "notes": 42, "ram_usage": "2 mb", "pubkey": "<base64url>",
  "max_plaintext_bytes": 32768, "max_blob_bytes": 49152, "max_file_bytes": 0,
  "passport": {
    "version": "0.1.0", "started_at": 1762560000, "uptime_secs": 86400,
    "binary_sha256": "<hex>",
    "ram_only": { "dumpable": false, "core_dump_limit_zero": true, "memory_locked": false,
                  "memory_lock_detail": "RLIMIT_MEMLOCK is finite; …", "swap_present": false, "zeroize_on_drop": true }
  }
}
```

Anonymous aggregate, the server's Ed25519 public key, the current upload limits, and the instance passport (omitted with `PUBLISH_PASSPORT=0`). The client fetches this endpoint on first connect to obtain the key for signature verification (see [Public key trust model](#public-key-trust-model) above) and refreshes upload limits with its regular server status checks. The passport is self-reported by the process: the signature shows it was not altered in transit, not that the operator runs an unmodified binary — see [docs/ram-only.md](docs/ram-only.md).

## Frontend

Static files served from `website/`. The Rust backend handles only `/api/v1/*`, `/info`, and `/.well-known/api-catalog`; everything else is served by `ServeDir`.

| File | Purpose |
|---|---|
| `index.html` | App shell: chat log, composer, settings drawer, privacy policy and trust dialogs |
| `app-config.js` | Runtime config, empty by default: the API URL auto-detects from `location.origin`; `enableModelContextTools: true` turns on the WebMCP tool for browser AI agents |
| `app.js` | Client logic: chat UI and commands, encryption (text and the `\0SNF` file envelope), PoW, signature checks, key pinning, i18n |
| `pow-worker.js` | Argon2id proof-of-work solver (Web Worker) |
| `argon2.js` | Argon2id / BLAKE2b in plain JavaScript (RFC 9106, no WebAssembly); used by the worker and the file:// fallback |
| `styles.css` | Styles |
| `sw.js` | Service worker (offline shell cache) |
| `manifest.json` | PWA manifest |
| `langs/*.json` | UI translations (12 languages); the language follows the browser unless chosen in settings, and English is built into `app.js` for offline use |

The frontend auto-connects to the API at its own origin — no configuration needed. Use `?api=https://other-host` to point at a different backend.

Privacy Policy and contact email are rendered client-side from `location.host`, so self-hosted instances get the correct operator information without any setup.

## AI agents

Agents use the same REST API as the page. `website/index.md` describes it byte for byte (proof of work, share link format,
errors), and the agent skill `website/.well-known/agent-skills/create-encrypted-note/SKILL.md` walks an agent through
creating and reading a note with tested Python code. Discovery: `/llms.txt`, `/.well-known/agent-skills/index.json`
([Agent Skills Discovery 0.2.0](https://github.com/cloudflare/agent-skills-discovery-rfc), with a SHA-256 digest of the
skill that `tests/agent-discovery.test.cjs` keeps current), and the RFC 9727 catalog at `/.well-known/api-catalog`,
announced in a `Link` header on the home page and on the catalog itself. In a browser with WebMCP, the page registers
the tool `create_encrypted_note` through `document.modelContext.registerTool()` when the operator sets
`enableModelContextTools: true` in `app-config.js`. There is no MCP server.

## Self-hosting

1. Clone the repo and build: `cargo build --release`
2. Get a TLS certificate for your domain (see above)
3. Set `TLS_CERT_PATH` / `TLS_KEY_PATH` pointing to your cert, then run the binary
4. Open your domain — the UI connects to your API automatically

The Privacy Policy shown to users will automatically display your domain and `legal@yourdomain` as the contact. Update the policy text in `website/index.html` if needed to reflect your jurisdiction.

## Tests

Enable the local pre-push checks once per clone. Install Rust's `rustfmt` and `clippy` components, Node.js, and OpenSSL before running the hook.

```bash
cargo install cargo-audit --version 0.22.2 --locked
git config --local core.hooksPath .githooks
```

The hook checks outgoing commits in temporary directories. It first reports available crate versions with `cargo update --dry-run --verbose`, then runs RustSec, formatting, Clippy, build, Rust and JavaScript tests, and an HTTPS smoke test. Available updates are informational. A failed check blocks the push.

```bash
cargo test --locked
node --test tests/*.test.cjs
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo audit --deny warnings
cargo build --release --locked
node tests/runtime-smoke.cjs --binary target/release/secure_notes
```

The runtime smoke uses isolated temporary certificates and a test signing seed. It checks real TLS/HTTP2, Argon2id proof-of-work solved with the frontend implementation, signed API operations, burn protection, file-budget limits, the instance passport against the binary under test, live certificate reload, refusal of malformed settings, and the deadline for silent connections. It requires Node.js with WebCrypto, OpenSSL, and permission to bind local test ports.

The frontend uses only relative paths, so `website/` can be served from a domain root or under a path such as `/notes/`; the API itself always sits at the root of its origin. A browser check covers `https://domain.test/`, `https://sub.domain.test/`, `https://domain.test/notes/` and `https://sub.domain.test/notes/`: language files, service worker scope, the app manifest, sending and opening a note, offline reload, and that no request leaves the page directory except API calls. It needs Playwright with Chromium:

```bash
PLAYWRIGHT=/path/to/node_modules/playwright node tests/browser-paths.cjs --binary target/release/secure_notes
```

## Third-party code

[qrcode-svg](https://github.com/datalog/qrcode-svg) — MIT License. Copyright and license notice retained in this repository.

## Deployment security

Set `PUBLIC_HOST` to your instance hostname to give HTTP redirects a fixed destination. The certificate setup scripts set it from the supplied domain. Keep `SIGNING_KEY` private and stable across redeploys, and publish the backend and frontend together because the official client requires signature v2.

The server limits HTTP/1 headers to 32 KiB/64 fields with a 10-second read deadline, and closes a new connection that sends no complete request headers for 10 seconds. HTTP/2 permits 64 concurrent streams and a 16 KiB header list, with keepalive checks. Configure ingress limits for total connections, idle sockets, and aggregate request rate.

Behind an HTTP reverse proxy or a CDN, set `TRUSTED_PROXIES`. Without it, every visitor has the proxy's address: three wrong proofs from one of them ban everyone for `BAN_SHORT_SECS`, and the rate limits apply to all visitors together. A proxy that only forwards TCP hides the address completely: limit clients in that proxy and set `BAN_SHORT_SECS` and the `RATE_*` limits to `0`.

Before opening a Docker deployment to the public, build and run the exact image on Linux, exercise note creation/read and certificate renewal/reload, and verify its runtime identity:

```bash
docker exec secnote sh -c 'awk "/^(Uid|Gid|CapEff|CapBnd|NoNewPrivs):/" /proc/1/status'
```

Expect UID/GID 65532, `NoNewPrivs: 1`, and only the low-port bind capability (`0000000000000400`) for default ports, or zero capabilities for high ports. Root is used for setup and the explicit TLS-copy refresh. The root entrypoint needs permission to change UID/GID and capabilities during initialization; it fails if privilege reduction cannot complete. Validate the public certificate chain, redirect, headers, and CI result for the release as well.

RAM-only application storage disables core dumps and peer tracing for its own process, pins memory when permitted, and zeroizes stored ciphertext on release as defense in depth ([docs/ram-only.md](docs/ram-only.md)); it does not control host swap configuration, VM snapshots, transient request/response buffers, browser history, clipboard history, or recipients' ability to copy plaintext. The note is removed when the API accepts an authorized read, before delivery and browser decryption; a network failure can therefore lose the note. Physical removal of expired entries occurs on the cleanup interval, though expired notes cannot be read. Publish an instance privacy notice that matches your actual logs and infrastructure.
