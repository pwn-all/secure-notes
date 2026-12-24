'use strict';
// Files that tell AI agents how to use an instance: they must match the specs they follow and the files they point at.
const test = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { existsSync, readFileSync } = require('node:fs');
const path = require('node:path');

const site = path.join(__dirname, '..', 'website');
const read = (p) => readFileSync(path.join(site, p));

test('agent-skills index follows Agent Skills Discovery 0.2.0 and its digests match the files', () => {
  const index = JSON.parse(read('.well-known/agent-skills/index.json'));
  assert.equal(index.$schema, 'https://schemas.agentskills.io/discovery/0.2.0/schema.json');
  assert.ok(index.skills.length > 0);
  for (const skill of index.skills) {
    assert.match(skill.name, /^(?!.*--)[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/);
    assert.equal(skill.type, 'skill-md');
    assert.ok(skill.description.length > 0 && skill.description.length <= 1024);
    assert.match(skill.url, /^\/\.well-known\/agent-skills\//);
    const file = read(skill.url.slice(1));
    assert.equal(skill.digest, 'sha256:' + createHash('sha256').update(file).digest('hex'), `${skill.url} changed: update its digest`);
    const front = /^---\n([\s\S]*?)\n---\n/.exec(file.toString('utf8'));
    assert.ok(front, 'SKILL.md needs YAML frontmatter');
    assert.match(front[1], new RegExp(`^name: ${skill.name}$`, 'm'));
    assert.equal(/^description: (.*)$/m.exec(front[1])[1], skill.description);
  }
});

test('llms.txt and the page point agents at files that exist', () => {
  const llms = read('llms.txt').toString('utf8');
  assert.match(llms, /^# SecNote\n\n> /);
  for (const [, href] of llms.matchAll(/\]\(([^)]+)\)/g)) {
    if (/^https:/.test(href) || href === '/.well-known/api-catalog') continue; // remote or served by the backend
    assert.ok(existsSync(path.join(site, href.replace(/^\//, ''))), `${href} is missing`);
  }
  assert.match(read('index.html').toString('utf8'), /<link rel="alternate" type="text\/markdown" href="index\.md"/);
  // no MCP server card: SecNote has no MCP transport to describe
  assert.equal(existsSync(path.join(site, '.well-known/mcp')), false);
});

// The third-party modules are replaced by stand-ins (decryption returns its input, any nonce solves the proof), so only
// the published code itself is under test.
const PYTHON_DRIVER = String.raw`
import email.message, io, json, struct, sys, types
def module(name, **attrs): sys.modules[name] = types.ModuleType(name); vars(sys.modules[name]).update(attrs)
class AESGCM:
    def __init__(self, key): pass
    def decrypt(self, iv, data, aad): return data
    def encrypt(self, iv, data, aad): return data
class Ed25519PublicKey:
    @classmethod
    def from_public_bytes(cls, raw): return cls()
    def verify(self, signature, data):
        if signature != b"good": raise RuntimeError("signature refused")
for name in ["argon2", "cryptography", "cryptography.hazmat", "cryptography.hazmat.primitives",
             "cryptography.hazmat.primitives.asymmetric", "cryptography.hazmat.primitives.ciphers"]: module(name)
module("argon2.low_level", Type=types.SimpleNamespace(ID=2), hash_secret_raw=lambda *a, **k: bytes(32))
module("cryptography.hazmat.primitives.asymmetric.ed25519", Ed25519PublicKey=Ed25519PublicKey)
module("cryptography.hazmat.primitives.ciphers.aead", AESGCM=AESGCM)
exec(sys.stdin.read())

calls, sent, answer, POW = [], [], {}, {"alg": "argon2id-leading-zero-bits", "bits": 4, "rounds": 2, "challenge": "A" * 32,
                              "expires_at": 1150, "params": {"m_kib": 4096, "t": 1, "p": 1, "tag_bytes": 32, "nonce_bytes": 8}}
class Response(io.BytesIO):
    status = 200
    headers = property(lambda self: {"x-secnote-sig-v2": answer.get("signature", b64u(b"good"))})
def urlopen(req, timeout):
    calls.append(req.full_url)
    if timeout < 600: raise SystemExit("gives up while the server may still be reading the note")
    if "error" in answer and "/init" not in req.full_url:
        status, code, signature, wait = answer["error"]
        headers = email.message.Message()
        if signature: headers["x-secnote-sig-v2"] = b64u(signature)
        if wait: headers["retry-after"] = wait
        raise urllib.error.HTTPError(req.full_url, status, "", headers, io.BytesIO(json.dumps({"ok": False, "error": {"code": code}}).encode()))
    if req.data: sent.append(json.loads(req.data))
    body = {"pubkey": "K" * 43, "pow": {**POW, **answer.get("pow", {})}, "nid": "n" * 22, "server_time": 1000,
            "blob": b64u(bytes(12) + answer.get("plain", b""))}
    return Response(json.dumps(body).encode())
urllib.request.urlopen = urlopen
link = "/?p=" + "n" * 22 + "&pin=" + "K" * 43 + "#" + b64u(bytes(32))

def envelope(text, files, sizes=None):
    head = json.dumps({"v": 1, "text": len(text), "files": [{"name": n, "type": "x/y", "size": s} for (n, d), s in
                       zip(files, sizes or [len(d) for n, d in files])]}).encode()
    return b"\0SNF\x01" + struct.pack(">I", len(head)) + head + text + b"".join(d for n, d in files)
def check(ok, *what):  # not assert: "python -O" drops those
    if not ok: raise SystemExit("failed: " + repr(what))
def refused(link, kind=ValueError):
    calls.clear()
    try: read(link)
    except kind as error: return error
    raise SystemExit("accepted: " + link)
def not_read(link, kind=ValueError):
    refused(link, kind); check(not any(c.endswith("/view") for c in calls), calls)

png = b"\x89PNG\xff\x00"
for plain, expected in [
    ("пароль".encode(), ("пароль", [])),
    (envelope(b"see file", [("a.png", png), ("../b/c.txt", b"hi")]), ("see file", [("a.png", png), (".._b_c.txt", b"hi")])),
    (envelope(b"", [("a.png", png)], [99]), ("", [("note.bin", envelope(b"", [("a.png", png)], [99]))])),
]:
    answer["plain"] = plain
    got = read(ORIGIN + link)
    check(got == expected, got)
for text in ["пароль", "\0SNF\x01abcd"]:  # the second would be taken for a damaged envelope if it was sent as it is
    made = create(text)
    check(made.startswith(ORIGIN + "/?p=" + "n" * 22 + "&pin=" + "K" * 43 + "#"), made)
    check(unpack(unb64u(sent[-1]["blob"])[12:]) == (text, []), sent[-1])
for foreign in ["https://elsewhere.example" + link, ORIGIN + link.replace("/?", "/?api=https%3A%2F%2Felsewhere.example&"),
                ORIGIN + link.replace("n" * 22, "../info")]:
    refused(foreign); check(calls == [], calls)
answer["signature"] = ""
not_read(ORIGIN + link, RuntimeError)
del answer["signature"]
for bad in [{"alg": "other"}, {"bits": 40}, {"rounds": 10**9}, {"params": {**POW["params"], "m_kib": 10**9}},
            {"params": {**POW["params"], "tag_bytes": 16}}, {"params": {**POW["params"], "nonce_bytes": 16}}]:
    answer["pow"] = bad
    not_read(ORIGIN + link)
answer["pow"] = {"expires_at": 1000}
not_read(ORIGIN + link, TimeoutError)
del answer["pow"]
for error, expected in [((410, "gone", b"good", None), (410, "gone", 0)), ((429, "rate_limited", b"good", "7"), (429, "rate_limited", 7)),
                        ((503, "server_busy", None, "5"), (503, "server_busy", 5))]:
    answer["error"] = error
    got = refused(ORIGIN + link, ApiError).args
    check(got == expected, got)
for forged in [(410, "gone", None, None), (429, "rate_limited", b"bad", "7")]:
    answer["error"] = forged
    refused(ORIGIN + link, RuntimeError)
print("ok")
`;

test('the published Python example creates notes, reads text and files, and refuses other servers and unsigned answers', (t) => {
  if (spawnSync('python3', ['--version']).status !== 0) return t.skip('python3 is not installed');
  const [, code] = /```python\n([\s\S]*?)```/.exec(read('.well-known/agent-skills/create-encrypted-note/SKILL.md').toString('utf8'));
  for (const flags of [[], ['-O']]) { // -O drops assert statements, so the checks must not rely on them
    const result = spawnSync('python3', [...flags, '-I', '-c', PYTHON_DRIVER], { input: code, encoding: 'utf8' });
    assert.equal(result.stdout.trim(), 'ok', result.stderr);
    assert.equal(result.status, 0, result.stderr);
  }
});
