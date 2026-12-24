// Exercise a compiled binary through real TLS. Certificates and signing keys
// below are isolated test material, never production configuration.
const assert = require('node:assert/strict');
const https = require('node:https');
const http = require('node:http');
const http2 = require('node:http2');
const net = require('node:net');
const tls = require('node:tls');
const { once } = require('node:events');
const { spawn, spawnSync, execFileSync } = require('node:child_process');
const { mkdtempSync, mkdirSync, readFileSync, writeFileSync, renameSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { resolve, join } = require('node:path');
const { createHash, randomBytes, createPublicKey, verify, webcrypto } = require('node:crypto');

const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
const b64 = bytes => Buffer.from(bytes).toString('base64url');
const hash = bytes => createHash('sha256').update(bytes).digest();

async function unusedPort() {
  const listener = net.createServer();
  listener.listen(0, '127.0.0.1');
  await once(listener, 'listening');
  const port = listener.address().port;
  await new Promise(resolve => listener.close(resolve));
  return port;
}

function certificate(directory, suffix) {
  const cert = join(directory, `cert-${suffix}.pem`);
  const key = join(directory, `key-${suffix}.pem`);
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', key, '-out', cert, '-days', '1', '-subj', '/CN=localhost',
    '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'], { stdio: 'ignore' });
  return { cert, key };
}

// The frontend's Argon2id implementation, evaluated in this global context the way a
// browser or worker loads it (a vm sandbox would be an order of magnitude slower).
(0, eval)(readFileSync(resolve('website/argon2.js'), 'utf8'));
const { argon2id } = globalThis.SecNoteArgon2;

function hasLeadingZeroBits(digest, bits) {
  const full = Math.floor(bits / 8), remainder = bits % 8;
  return digest.subarray(0, full).every(byte => byte === 0) &&
    (!remainder || (digest[full] & (255 << (8 - remainder))) === 0);
}

// Solves the Argon2id challenge /api/v1/init advertised (docs/pow-spec.md).
function solve(pow, payloadHash) {
  assert.equal(pow.alg, 'argon2id-leading-zero-bits');
  const challengeBytes = Buffer.from(pow.challenge, 'base64url');
  const salt = hash(Buffer.concat([Buffer.from('secnote-pow-argon2id-v1'), challengeBytes, payloadHash]));
  const opts = { m: pow.params.m_kib, t: pow.params.t, p: pow.params.p, tagLength: pow.params.tag_bytes };
  const solutions = [];
  for (let counter = 0n; solutions.length < pow.rounds; counter++) {
    const nonce = Buffer.alloc(8);
    nonce.writeBigUInt64LE(counter);
    if (hasLeadingZeroBits(Buffer.from(argon2id(new Uint8Array(nonce), new Uint8Array(salt), opts)), pow.bits)) {
      solutions.push(nonce);
    }
  }
  return b64(Buffer.concat(solutions));
}

function createPayloadHash(ttl, blob) {
  const ttlBytes = Buffer.alloc(8);
  ttlBytes.writeBigUInt64BE(BigInt(ttl));
  return hash(Buffer.concat([ttlBytes, Buffer.from(blob)]));
}

async function main() {
  const directory = mkdtempSync(join(tmpdir(), 'secnote-runtime-'));
  let child, logs = '';
  try {
    const initial = certificate(directory, 'initial');
    const settingsPath = join(directory, 'settings.json');
    writeFileSync(settingsPath, JSON.stringify({ pow_rounds_create: 3 }));
    const httpsPort = await unusedPort(), httpPort = await unusedPort();
    let ca = readFileSync(initial.cert);
    const fixture = require('./fixtures/signed-response.json');
    const binaryArg = process.argv.indexOf('--binary');
    const binary = resolve(binaryArg === -1 ? 'target/release/secure_notes' : process.argv[binaryArg + 1]);

    // Settings that cannot be honoured stop the server instead of being clamped or dropped.
    function refuses(message, settings, cwd = resolve('.')) {
      const refused = spawnSync(binary, [], { cwd, encoding: 'utf8', timeout: 5000,
        env: { ...process.env, HTTP_BIND_ADDR: '127.0.0.1:0', HTTPS_BIND_ADDR: '127.0.0.1:0',
          TLS_CERT_PATH: initial.cert, TLS_KEY_PATH: initial.key, RUST_LOG: 'secure_notes=info', ...settings } });
      const output = refused.stdout + refused.stderr;
      assert.ok(refused.status > 0, `must stop the server: ${message}`);
      assert.match(output, message);
      return output;
    }
    refuses(/POW_ALG=sha256 is not supported/, { POW_ALG: 'sha256' });
    refuses(/POW_BITS_CREATE=17 exceeds 12/, { POW_BITS_CREATE: '17' });
    refuses(/MAX_FILE_BYTES=5MB is not a valid/, { MAX_FILE_BYTES: '5MB' });
    const brokenEnv = join(directory, 'broken-env');
    mkdirSync(brokenEnv);
    writeFileSync(join(brokenEnv, '.env'), 'MAX_NOTES=10\nSIGNING_KEY test-only-placeholder\n');
    assert.doesNotMatch(refuses(/\.env contains a line that does not parse/, {}, brokenEnv), /placeholder/);
    console.log('PASS: legacy, malformed and half-read settings are refused at startup');

    child = spawn(binary, [], { cwd: resolve('.'), env: { ...process.env,
      HTTP_BIND_ADDR: `127.0.0.1:${httpPort}`, HTTPS_BIND_ADDR: `127.0.0.1:${httpsPort}`,
      PUBLIC_HOST: 'localhost', TLS_CERT_PATH: initial.cert, TLS_KEY_PATH: initial.key,
      SIGNING_KEY: fixture.seed, POW_BITS_CREATE: '1', POW_BITS_CREATE_MAX: '1',
      POW_BITS_VIEW: '1', POW_BITS_VIEW_MAX: '1', POW_ARGON2_M_KIB: '256', POW_ARGON2_T: '1',
      POW_ROUNDS_CREATE: '4', POW_ROUNDS_VIEW: '2', MAX_FILE_BYTES: '200000',
      RUNTIME_CONFIG_PATH: settingsPath,
      RATE_INIT_PER_MIN: '500', RATE_CREATE_PER_MIN: '500', RATE_VIEW_PER_MIN: '500',
      MAX_PLAINTEXT_BYTES: '32768', MAX_BLOB_BYTES: '49152',
      MAX_NOTES: '50000', MAX_NOTE_STORAGE_BYTES: '67108864',
      MAX_ACTIVE_CHALLENGES: '10000', MAX_TRACKING_ENTRIES: '100000',
      MAX_CONCURRENT_API_REQUESTS: '64', CLEANUP_INTERVAL_SECS: '5',
      RUST_LOG: 'secure_notes=info',
    }, stdio: ['ignore', 'pipe', 'pipe'] });
    child.stdout.on('data', chunk => { logs += chunk; });
    child.stderr.on('data', chunk => { logs += chunk; });
    child.on('error', error => { logs += error.message; });

    function request(path, method = 'GET', payload, extraHeaders = {}, plain = false) {
      const body = payload === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(payload));
      const requestId = b64(randomBytes(16));
      return new Promise((resolve, reject) => {
        const transport = plain ? http : https;
        const req = transport.request({ hostname: '127.0.0.1', port: plain ? httpPort : httpsPort,
          path, method, ca, agent: false, timeout: 5000, headers: {
            'x-secnote-request-id': requestId, ...(body.length ? {
              'content-type': 'application/json', 'content-length': body.length,
            } : {}), ...extraHeaders,
          } }, response => {
          const chunks = [];
          response.on('data', chunk => chunks.push(chunk));
          response.on('end', () => resolve({ status: response.statusCode,
            headers: response.headers, bytes: Buffer.concat(chunks), requestId, requestBody: body, path, method }));
        });
        req.on('error', reject);
        req.on('timeout', () => req.destroy(new Error('request timeout')));
        req.end(body);
      });
    }
    const publicKey = createPublicKey({ format: 'der', type: 'spki', key: Buffer.concat([
      Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(fixture.pubkey, 'base64url'),
    ]) });
    async function api(path, method, payload) {
      const result = await request(path, method, payload);
      assert.ok(result.headers['x-secnote-sig-v2'], 'signature v2 missing');
      const prefix = `secnote-response-v2\n${result.method}\n${result.path}\n${result.requestId}\n${b64(hash(result.requestBody))}\n${result.status}\n`;
      assert.equal(verify(null, Buffer.concat([Buffer.from(prefix), result.bytes]), publicKey,
        Buffer.from(result.headers['x-secnote-sig-v2'], 'base64url')), true, 'invalid signature');
      result.body = JSON.parse(result.bytes);
      return result;
    }
    let ready = false;
    for (let attempt = 0; attempt < 100; attempt++) {
      try { assert.equal((await api('/info')).body.pubkey, fixture.pubkey); ready = true; break; }
      catch { if (child.exitCode !== null) break; await delay(50); }
    }
    assert.ok(ready, 'server did not start: ' + logs);
    console.log('PASS: compiled server starts with real TLS and verifies response signatures');

    const info = (await api('/info')).body;
    assert.equal(info.max_file_bytes, 200000);
    const passport = info.passport;
    assert.ok(passport, 'signed /info carries the instance passport');
    assert.match(passport.binary_sha256, /^[0-9a-f]{64}$/);
    assert.equal(passport.binary_sha256, createHash('sha256').update(readFileSync(binary)).digest('hex'),
      'passport hash matches the binary under test');
    assert.ok(Number.isInteger(passport.uptime_secs) && passport.uptime_secs >= 0);
    assert.equal(passport.ram_only.zeroize_on_drop, true);
    if (process.platform === 'linux') {
      assert.equal(passport.ram_only.dumpable, false);
      assert.equal(passport.ram_only.core_dump_limit_zero, true);
      assert.equal(typeof passport.ram_only.memory_locked, 'boolean');
      assert.equal(typeof passport.ram_only.swap_present, 'boolean');
    }
    assert.ok(logs.includes('Instance passport collected'), 'startup log reports hardening outcome');
    console.log('PASS: instance passport is published, hashes the running binary and reports hardening');

    const home = await request('/');
    assert.equal(home.status, 200);
    for (const header of ['content-security-policy', 'strict-transport-security',
      'x-content-type-options', 'referrer-policy', 'cache-control']) assert.ok(home.headers[header], header);
    const redirect = await request('/?p=test', 'GET', undefined, { host: 'attacker.example' }, true);
    assert.equal(redirect.status, 308);
    assert.equal(redirect.headers.location, `https://localhost:${httpsPort}/?p=test`);
    const preflight = await request('/api/v1/notes', 'OPTIONS', undefined, { origin: 'null',
      'access-control-request-method': 'POST',
      'access-control-request-headers': 'content-type,x-secnote-request-id' });
    assert.equal(preflight.headers['access-control-allow-origin'], '*');
    assert.ok(preflight.headers['access-control-allow-headers'].includes('x-secnote-request-id'));
    console.log('PASS: static security headers, fixed redirect host and offline-origin CORS');

    const h2 = http2.connect(`https://localhost:${httpsPort}`, { ca });
    try {
      const [settings] = await once(h2, 'remoteSettings');
      assert.equal(settings.maxConcurrentStreams, 64);
      assert.equal(settings.maxHeaderListSize, 16 * 1024);
      const requestId = b64(randomBytes(16));
      const stream = h2.request({ ':path': '/info', 'x-secnote-request-id': requestId });
      const chunks = [], responsePromise = once(stream, 'response'), endPromise = once(stream, 'end');
      stream.on('data', chunk => chunks.push(chunk));
      stream.end();
      const [headers] = await responsePromise;
      await endPromise;
      assert.equal(headers[':status'], 200);
      const bytes = Buffer.concat(chunks);
      const prefix = `secnote-response-v2\nGET\n/info\n${requestId}\n${b64(hash(Buffer.alloc(0)))}\n200\n`;
      assert.equal(verify(null, Buffer.concat([Buffer.from(prefix), bytes]), publicKey,
        Buffer.from(headers['x-secnote-sig-v2'], 'base64url')), true);
    } finally { h2.close(); await once(h2, 'close'); }
    console.log('PASS: HTTP/2 negotiated limits and signed API response');

    const keyBytes = randomBytes(32), iv = randomBytes(12);
    const key = await webcrypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
    const plaintext = 'я'.repeat(16384);
    const ciphertext = Buffer.from(await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, Buffer.from(plaintext)));
    const blob = b64(Buffer.concat([iv, ciphertext])), viewToken = b64(hash(keyBytes));
    const ttl = 43200;

    // A repeated single solution is not a proof of several rounds, and it burns the challenge.
    const burned = (await api('/api/v1/init?scope=create')).body;
    const burnedNonce = solve(burned.pow, createPayloadHash(ttl, blob));
    const firstSolution = Buffer.from(burnedNonce, 'base64url').subarray(0, 8);
    const repeated = await api('/api/v1/notes', 'POST', { alg: 'aes-256-gcm', ttl, blob, view_token: viewToken,
      challenge: burned.pow.challenge, nonce: b64(Buffer.concat([firstSolution, firstSolution, firstSolution])) });
    assert.equal(repeated.status, 400);
    assert.equal(repeated.body.error.code, 'invalid_pow');
    const reused = await api('/api/v1/notes', 'POST', { alg: 'aes-256-gcm', ttl, blob, view_token: viewToken,
      challenge: burned.pow.challenge, nonce: burnedNonce });
    assert.equal(reused.status, 400);
    assert.equal(reused.body.error.code, 'invalid_challenge');

    const init = (await api('/api/v1/init?scope=create')).body;
    assert.equal(init.pow.alg, 'argon2id-leading-zero-bits');
    assert.deepEqual(init.pow.params, { m_kib: 256, t: 1, p: 1, tag_bytes: 32, nonce_bytes: 8 });
    assert.equal(init.pow.rounds, 3);
    assert.equal(init.limits.max_file_bytes, 200000);
    assert.equal(init.limits.max_plaintext_bytes, 32768);
    assert.ok(init.limits.max_blob_bytes > 200000 * 4 / 3);
    const nonce = solve(init.pow, createPayloadHash(ttl, blob));
    assert.equal(Buffer.from(nonce, 'base64url').length, 24);
    const created = await api('/api/v1/notes', 'POST', { alg: 'aes-256-gcm', ttl, blob,
      view_token: viewToken, challenge: init.pow.challenge, nonce });
    assert.equal(created.status, 200, JSON.stringify(created.body));
    const nid = created.body.nid;
    console.log('PASS: Argon2id proof-of-work solved with the frontend implementation; repeated solution rejected and burned');
    async function view(token, noteId = nid) {
      const init = (await api('/api/v1/init?scope=view')).body;
      assert.equal(init.pow.rounds, 2);
      return api(`/api/v1/notes/${noteId}/view`, 'POST', { challenge: init.pow.challenge,
        nonce: solve(init.pow, hash(Buffer.from('view:' + noteId))), view_token: token });
    }
    assert.equal((await view(b64(randomBytes(32)))).status, 410);
    assert.equal((await api('/info')).body.notes, 1);
    console.log('PASS: maximum UTF-8 note creation and wrong-token burn protection');

    if (process.platform !== 'win32') {
      const replacement = certificate(directory, 'replacement');
      const nextCert = readFileSync(replacement.cert), nextKey = readFileSync(replacement.key);
      writeFileSync(initial.cert, nextCert);
      writeFileSync(initial.key, nextKey, { mode: 0o600 });
      process.kill(child.pid, 'SIGHUP');
      ca = nextCert;
      let reloaded = false;
      for (let attempt = 0; attempt < 100; attempt++) {
        try { assert.equal((await api('/info')).body.notes, 1); reloaded = true; break; }
        catch { await delay(50); }
      }
      assert.ok(reloaded, 'valid TLS reload failed: ' + logs);
      writeFileSync(initial.key, 'invalid test key');
      process.kill(child.pid, 'SIGHUP');
      for (let attempt = 0; attempt < 100 && !logs.includes('TLS certificate reload failed'); attempt++) await delay(25);
      assert.ok(logs.includes('TLS certificate reload failed'), 'invalid reload was not reported');
      assert.equal((await api('/info')).body.notes, 1);
      writeFileSync(initial.key, nextKey, { mode: 0o600 });
      console.log('PASS: live certificate reload preserves notes; invalid reload retains active TLS');
    }

    const read = await view(viewToken);
    assert.equal(read.status, 200);
    const encrypted = Buffer.from(read.body.blob, 'base64url');
    const recovered = await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv: encrypted.subarray(0, 12) }, key, encrypted.subarray(12));
    assert.equal(Buffer.from(recovered).toString(), plaintext);
    assert.equal((await view(viewToken)).status, 410);
    assert.equal((await api('/info')).body.notes, 0);
    console.log('PASS: decrypt maximum note, burn once, then return signed 410');

    // A ~100 KB encrypted file envelope fits the MAX_FILE_BYTES budget and reads back intact.
    const fileBytes = randomBytes(100000);
    const header = Buffer.from(JSON.stringify({ v: 1, text: 2, files: [{ name: 'a.bin', type: 'application/octet-stream', size: fileBytes.length }] }));
    const headerLength = Buffer.alloc(4);
    headerLength.writeUInt32BE(header.length);
    const envelope = Buffer.concat([Buffer.from([0x00, 0x53, 0x4e, 0x46, 0x01]), headerLength, header, Buffer.from('hi'), fileBytes]);
    const fileIv = randomBytes(12);
    const fileBlob = b64(Buffer.concat([fileIv, Buffer.from(await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv: fileIv }, key, envelope))]));
    assert.ok(fileBlob.length > 49152);
    const fileInit = (await api('/api/v1/init?scope=create')).body;
    const fileNote = await api('/api/v1/notes', 'POST', { alg: 'aes-256-gcm', ttl, blob: fileBlob,
      view_token: viewToken, challenge: fileInit.pow.challenge, nonce: solve(fileInit.pow, createPayloadHash(ttl, fileBlob)) });
    assert.equal(fileNote.status, 200, JSON.stringify(fileNote.body));
    const fileRead = await view(viewToken, fileNote.body.nid);
    assert.equal(fileRead.status, 200);
    const fileEncrypted = Buffer.from(fileRead.body.blob, 'base64url');
    const fileRecovered = Buffer.from(await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv: fileEncrypted.subarray(0, 12) }, key, fileEncrypted.subarray(12)));
    assert.ok(fileRecovered.equals(envelope));
    const tooLarge = b64(randomBytes(12 + 16 + 32768 + 16384 + 200000 + 1));
    const tooLargeInit = (await api('/api/v1/init?scope=create')).body;
    const rejected = await api('/api/v1/notes', 'POST', { alg: 'aes-256-gcm', ttl, blob: tooLarge,
      view_token: viewToken, challenge: tooLargeInit.pow.challenge, nonce: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' });
    assert.equal(rejected.status, 413);
    assert.equal(rejected.body.error.code, 'blob_too_large');
    console.log('PASS: encrypted file envelope within MAX_FILE_BYTES round-trips; larger blob is refused');

    if (process.platform !== 'win32') {
      async function reload(settings, expectedLog = 'Runtime settings reloaded') {
        const nextPath = settingsPath + '.next';
        writeFileSync(nextPath, typeof settings === 'string' ? settings : JSON.stringify(settings));
        renameSync(nextPath, settingsPath);
        const logStart = logs.length;
        process.kill(child.pid, 'SIGHUP');
        for (let attempt = 0; attempt < 100; attempt++) {
          if (logs.slice(logStart).includes(expectedLog)) return;
          await delay(25);
        }
        assert.fail('runtime settings status missing: ' + logs.slice(logStart));
      }

      const getInit = async scope => (await api('/api/v1/init?scope=' + scope)).body;
      const createWith = (pow, blob) => api('/api/v1/notes', 'POST', {
        alg: 'aes-256-gcm', ttl, blob, view_token: viewToken,
        challenge: pow.challenge, nonce: solve(pow, createPayloadHash(ttl, blob)),
      });
      const viewWith = (pow, nid) => api('/api/v1/notes/' + nid + '/view', 'POST', {
        challenge: pow.challenge, nonce: solve(pow, hash(Buffer.from('view:' + nid))), view_token: viewToken,
      });
      const oldCreate = (await getInit('create')).pow;
      const oldView = (await getInit('view')).pow;
      await reload({ pow_bits_create: 2, pow_bits_create_max: 2, pow_bits_view: 2, pow_bits_view_max: 2,
        pow_rounds_create: 1, pow_rounds_view: 1, pow_argon2_m_kib: 512, pow_argon2_t: 2,
        max_file_bytes: 2500000 });
      const expanded = await getInit('create');
      const expandedBlobLimit = Math.ceil((12 + 16 + 32768 + 16384 + 2500000) * 4 / 3);
      assert.deepEqual(expanded.limits, { max_plaintext_bytes: 32768, max_file_bytes: 2500000,
        max_blob_bytes: expandedBlobLimit, ttls: [43200, 86400] });
      assert.deepEqual([expanded.pow.bits, expanded.pow.rounds, expanded.pow.params.m_kib, expanded.pow.params.t], [2, 1, 512, 2]);
      const expandedView = await getInit('view');
      assert.deepEqual([expandedView.pow.bits, expandedView.pow.rounds], [2, 1]);
      assert.equal((await api('/info')).body.max_file_bytes, 2500000);

      // The upload exceeds the old middleware cap and the default Axum JSON limit.
      const largeFile = randomBytes(1600000);
      const largeEnvelopeHeader = Buffer.from(JSON.stringify({ v: 1, text: 0,
        files: [{ name: 'large.bin', type: 'application/octet-stream', size: largeFile.length }] }));
      const largeHeaderLength = Buffer.alloc(4);
      largeHeaderLength.writeUInt32BE(largeEnvelopeHeader.length);
      const largeEnvelope = Buffer.concat([Buffer.from([0x00, 0x53, 0x4e, 0x46, 0x01]),
        largeHeaderLength, largeEnvelopeHeader, largeFile]);
      const largeIv = randomBytes(12);
      const largeBlob = b64(Buffer.concat([largeIv, Buffer.from(await webcrypto.subtle.encrypt(
        { name: 'AES-GCM', iv: largeIv }, key, largeEnvelope))]));
      assert.ok(largeBlob.length > 2 * 1024 * 1024);
      const large = await createWith(expanded.pow, largeBlob);
      assert.equal(large.status, 200, JSON.stringify(large.body));

      const smallBlob = b64(randomBytes(128));
      const oldProof = await createWith(oldCreate, smallBlob);
      assert.equal(oldProof.status, 200, JSON.stringify(oldProof.body));
      assert.equal((await viewWith(oldView, oldProof.body.nid)).body.blob, smallBlob);

      const reduced = { pow_bits_create: 1, pow_rounds_create: 1, pow_rounds_view: 1,
        max_file_bytes: 0, max_plaintext_bytes: 128, max_blob_bytes: 512, max_note_storage_bytes: 1 };
      await reload(reduced);
      await reload('{', 'Runtime settings reload failed');
      await reload({ ...reduced, pow_rounds_create: 5, max_file_bytes: 67108865 }, 'Runtime settings reload failed');
      await reload({ ...reduced, pow_bits_view: 3 }, 'Runtime settings reload failed');
      const current = await getInit('create');
      assert.equal(current.pow.bits, 1);
      assert.equal(current.pow.rounds, 1);
      assert.deepEqual(current.limits, { max_plaintext_bytes: 128, max_file_bytes: 0,
        max_blob_bytes: 512, ttls: [43200, 86400] });
      const afterReload = (await api('/info')).body;
      assert.equal(afterReload.passport.started_at, passport.started_at);
      assert.equal(afterReload.pubkey, info.pubkey);
      assert.equal(afterReload.max_file_bytes, 0);
      assert.equal(afterReload.max_plaintext_bytes, 128);
      assert.equal(afterReload.max_blob_bytes, 512);
      assert.equal(afterReload.notes, 1);
      assert.equal((await createWith((await getInit('create')).pow, b64(randomBytes(180)))).body.error.code,
        'plaintext_too_large');
      assert.equal((await createWith((await getInit('create')).pow, b64(randomBytes(500)))).body.error.code,
        'blob_too_large');
      const overBodyLimit = await request('/api/v1/notes', 'POST', { blob: 'A'.repeat(3000) });
      assert.equal(overBodyLimit.status, 413);
      assert.equal(JSON.parse(overBodyLimit.bytes).error.code, 'body_too_large');
      const full = await createWith((await getInit('create')).pow, smallBlob);
      assert.equal(full.status, 503);
      assert.equal((await api('/info')).body.notes, 1);

      const readInit = await getInit('view');
      assert.equal(readInit.limits.max_blob_bytes, largeBlob.length);
      const readLarge = await viewWith(readInit.pow, large.body.nid);
      assert.equal(readLarge.status, 200);
      const recoveredLarge = Buffer.from(readLarge.body.blob, 'base64url');
      assert.deepEqual(Buffer.from(await webcrypto.subtle.decrypt(
        { name: 'AES-GCM', iv: recoveredLarge.subarray(0, 12) }, key, recoveredLarge.subarray(12))), largeEnvelope);
      assert.equal((await viewWith((await getInit('view')).pow, large.body.nid)).status, 410);
      assert.equal((await api('/info')).body.notes, 0);

      await reload({});
      const restored = await getInit('create');
      assert.equal(restored.pow.rounds, 4);
      assert.equal(restored.limits.max_file_bytes, 200000);
      assert.equal((await createWith(restored.pow, smallBlob)).status, 200);
      console.log('PASS: live PoW and size reload preserves issued challenges, signed large notes and burn-on-read');
    }

    await Promise.all([['incomplete headers', httpsPort, 'GET /info HTTP/1.1\r\nHost: localhost\r\n'],
      ['a silent TLS connection', httpsPort, ''], ['a silent HTTP connection', httpPort, '']].map(async ([name, port, bytes]) => {
      const socket = port === httpPort ? net.connect(port, '127.0.0.1') : tls.connect({ host: '127.0.0.1', port, ca });
      await once(socket, port === httpPort ? 'connect' : 'secureConnect');
      socket.write(bytes);
      await new Promise((resolve, reject) => {
        const timer = setTimeout(() => { socket.destroy(); reject(new Error(name + ' stayed open')); }, 12500);
        socket.on('data', () => {});
        socket.on('error', () => {});
        socket.on('close', () => { clearTimeout(timer); resolve(); });
      });
    }));
    console.log('PASS: incomplete headers and silent connections are closed within the deadline');
  } finally {
    if (child && child.exitCode === null) {
      child.kill('SIGTERM');
      await new Promise(resolve => {
        const timer = setTimeout(() => { if (child.exitCode === null) child.kill('SIGKILL'); resolve(); }, 12000);
        child.once('exit', () => { clearTimeout(timer); resolve(); });
      });
    }
    rmSync(directory, { recursive: true, force: true });
  }
}
main().catch(error => { console.error(error.message); process.exitCode = 1; });
