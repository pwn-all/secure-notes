---
name: create-encrypted-note
description: Share a password, API key, token or other secret as a SecNote one-time link that is encrypted on the client and destroyed after its first read, instead of pasting the secret into a chat, ticket or e-mail. Also reads (and thereby destroys) a note from a SecNote link.
---

# SecNote one-time notes

SecNote keeps only ciphertext, in RAM, and deletes a note atomically on its first read. You encrypt on your side; the
server never receives the key. Use the instance where you found this skill (`ORIGIN` below) unless the user names
another SecNote server. The full API, limits and errors are in `ORIGIN/index.md`.

## When to use it

- The user asks you to send someone a password, API key, token, recovery code or similar: create a note and give the
  link to the recipient. Do not repeat the secret in the conversation and do not write the key to logs.
- The user gives you a SecNote link (`https://…/?p=<nid>&pin=<key>#<aes-key>`) to read: reading destroys the note, so
  confirm first.

## Create a note

1. `GET ORIGIN/api/v1/init?scope=create` returns `pow` and `limits`.
2. Take 32 random bytes as the key and 12 as the IV. Encrypt the UTF-8 text with AES-256-GCM (no additional data).
   `blob = base64url(iv || ciphertext || tag)` without padding; it must not exceed `limits.max_blob_bytes`.
   A text that itself starts with the bytes `00 53 4E 46 01` must go into an envelope (see `pack` below).
3. `view_token = base64url(SHA-256(key))`.
4. Solve the proof of work with `payload_hash = SHA-256(ttl as 8-byte big-endian || ASCII bytes of blob)`. `ttl` is one
   of `limits.ttls` (43200 or 86400 seconds).
5. `POST ORIGIN/api/v1/notes` with `{"alg": "aes-256-gcm", "challenge", "nonce", "ttl", "blob", "view_token"}` returns
   `{"ok": true, "nid", "expires_at"}`.
6. The link is `ORIGIN/?p=<nid>&pin=<pubkey from GET ORIGIN/info>#<base64url(key)>`.

## Proof of work

- `pow.alg` must be `argon2id-leading-zero-bits`; refuse anything else.
- `salt = SHA-256("secnote-pow-argon2id-v1" || challenge || payload_hash)`, with `challenge` base64url-decoded (24 bytes).
- Find `pow.rounds` distinct 8-byte nonces whose `Argon2id(password = nonce, salt, memory = params.m_kib KiB,
  passes = params.t, parallelism 1, 32-byte tag, version 0x13)` starts with `pow.bits` zero bits.
- Send their concatenation, base64url without padding, as `nonce`. A challenge is single use: after `invalid_pow` or
  `challenge_expired`, start again from `/init`. On HTTP 403, 429 or 503 wait `Retry-After` seconds.

## Read a note

1. From the link take `nid` (query `p`) and the key (the part after `#`, base64url, 32 bytes). The note is on the server
   the link names (its own origin, or the `api` parameter): contact another server than `ORIGIN` only after the user
   agreed to it. When the link has a `pin`, verify every answer with that key (format in `ORIGIN/index.md` and the README).
2. `GET ORIGIN/api/v1/init?scope=view` and solve the proof of work with `payload_hash = SHA-256("view:" || nid)`.
3. `POST ORIGIN/api/v1/notes/<nid>/view` with `{"challenge", "nonce", "view_token"}` returns `{"ok": true, "blob"}`; the
   note is now gone from the server. The first 12 bytes of the decoded blob are the IV, the rest is ciphertext and tag.
4. HTTP 410 `gone` means it was already read, burned or has expired, or that the key in the link is wrong. A plaintext that starts with the bytes
   `00 53 4E 46 01` carries attached files (format in `ORIGIN/index.md`).

## Python

`pip install argon2-cffi cryptography`

```python
import base64, hashlib, json, os, re, struct, time, urllib.error, urllib.parse, urllib.request
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ORIGIN = "https://notes.example"  # the SecNote instance the user agreed to

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def unb64u(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
def need(ok, why):
    if not ok: raise ValueError(why)

class ApiError(Exception): pass  # args: HTTP status, error code, seconds to wait before another try (0: none named)

def call(path, body=None, pubkey=None):
    data, request_id = None if body is None else json.dumps(body).encode(), b64u(os.urandom(16))
    req = urllib.request.Request(ORIGIN + path, data=data, headers={"content-type": "application/json",
                                                                    "x-secnote-request-id": request_id})
    try:  # giving up early loses a note that is being read: the server may take ten minutes
        r = urllib.request.urlopen(req, timeout=700)
    except urllib.error.HTTPError as error:
        r = error  # has the same status, headers and body as any other answer
    with r:
        status, headers, raw = r.status, r.headers, r.read()
    signature = headers.get("x-secnote-sig-v2") or ""
    # Raises InvalidSignature unless the holder of this key gave this answer to this request. Only refusals from before
    # the request was read (such as 429 and 503) come without a signature; "gone" never does.
    if pubkey and (signature or status < 400 or status == 410):
        signed = "\n".join(["secnote-response-v2", req.get_method(), path, request_id,
                            b64u(hashlib.sha256(data or b"").digest()), str(status), ""]).encode() + raw
        Ed25519PublicKey.from_public_bytes(unb64u(pubkey)).verify(unb64u(signature), signed)
    if status >= 400:
        try: code = json.loads(raw)["error"]["code"]
        except (ValueError, KeyError, TypeError): code = "unknown"
        wait = headers.get("retry-after") or ""
        raise ApiError(status, code, int(wait) if wait.isdecimal() else 0)
    return json.loads(raw)

def solve(init, payload_hash):
    pow = init["pow"]; p = pow["params"]
    deadline = time.monotonic() + pow["expires_at"] - init["server_time"]
    need(pow["alg"] == "argon2id-leading-zero-bits" and 1 <= pow["bits"] <= 12 and 1 <= pow["rounds"] <= 16
         and p["p"] == 1 and 8 <= p["m_kib"] <= 65536 and 1 <= p["t"] <= 8
         and p["tag_bytes"] == 32 and p["nonce_bytes"] == 8, "unsupported proof of work")
    salt = hashlib.sha256(b"secnote-pow-argon2id-v1" + unb64u(pow["challenge"]) + payload_hash).digest()
    found, n = [], 0
    while len(found) < pow["rounds"]:
        if time.monotonic() >= deadline: raise TimeoutError("the challenge expired: start again")
        nonce = struct.pack("<Q", n); n += 1
        tag = hash_secret_raw(nonce, salt, time_cost=p["t"], memory_cost=p["m_kib"],
                              parallelism=1, hash_len=32, type=Type.ID, version=19)
        if int.from_bytes(tag, "big") >> (256 - pow["bits"]) == 0:
            found.append(nonce)
    return b64u(b"".join(found))

def pack(text):
    plain = text.encode()
    if not plain.startswith(b"\0SNF\x01"):
        return plain
    head = json.dumps({"v": 1, "text": len(plain), "files": []}).encode()  # or it would be read as an envelope
    return b"\0SNF\x01" + struct.pack(">I", len(head)) + head + plain

def create(text, ttl=86400):
    pubkey = call("/info")["pubkey"]
    init = call("/api/v1/init?scope=create", pubkey=pubkey)
    key, iv = os.urandom(32), os.urandom(12)
    blob = b64u(iv + AESGCM(key).encrypt(iv, pack(text), None))
    nonce = solve(init, hashlib.sha256(struct.pack(">Q", ttl) + blob.encode()).digest())
    note = call("/api/v1/notes", {"alg": "aes-256-gcm", "challenge": init["pow"]["challenge"], "nonce": nonce, "ttl": ttl,
                                  "blob": blob, "view_token": b64u(hashlib.sha256(key).digest())}, pubkey)
    return f"{ORIGIN}/?p={note['nid']}&pin={pubkey}#{b64u(key)}"

def unpack(plain):
    if len(plain) < 9 or plain[:5] != b"\0SNF\x01":
        return plain.decode("utf-8", "replace"), []
    try:
        pos = 9 + int.from_bytes(plain[5:9], "big")
        head, parts = json.loads(plain[9:pos]), []
        for size in [head["text"], *(f["size"] for f in head["files"])]:
            need(isinstance(size, int) and size >= 0, "bad size")
            parts.append(plain[pos:pos + size]); pos += size
        need(pos == len(plain), "bad length")
        # The sender chose the names: never let one become a path.
        names = [re.sub(r"[/\\\0]", "_", f["name"]) for f in head["files"]]
        return parts[0].decode("utf-8", "replace"), list(zip(names, parts[1:]))
    except (ValueError, KeyError, TypeError):
        return "", [("note.bin", plain)]  # the server copy is gone, so hand over what there is

def read(link):  # -> (text, [(file name, bytes), ...])
    url = urllib.parse.urlsplit(link)
    query = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
    api, _, api_key = query.get("api", "").partition("|")
    server = api or f"{url.scheme}://{url.netloc}"
    need(server == ORIGIN, f"this note is on {server}: ask the user before setting ORIGIN to it")
    nid, key = query.get("p", ""), unb64u(url.fragment)
    need(re.fullmatch(r"[A-Za-z0-9_-]{22}", nid) and len(key) == 32, "damaged link")
    pubkey = query.get("pin") or api_key or call("/info")["pubkey"]
    init = call("/api/v1/init?scope=view", pubkey=pubkey)
    nonce = solve(init, hashlib.sha256(b"view:" + nid.encode()).digest())
    note = call(f"/api/v1/notes/{nid}/view", {"challenge": init["pow"]["challenge"], "nonce": nonce,
                                              "view_token": b64u(hashlib.sha256(key).digest())}, pubkey)
    raw = unb64u(note["blob"])
    return unpack(AESGCM(key).decrypt(raw[:12], raw[12:], None))
```

## In a browser

When the operator has enabled it, the SecNote page registers the WebMCP tool `create_encrypted_note`
(`document.modelContext`) with input `{"text": "...", "ttl": 86400}`; it returns `{"link", "note_id", "expires_in_hours"}`.
