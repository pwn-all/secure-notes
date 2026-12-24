const assert = require('node:assert/strict');
const { test } = require('node:test');
const { readFileSync, readdirSync, mkdtempSync, mkdirSync, writeFileSync, statSync, symlinkSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join, resolve } = require('node:path');
const { spawnSync } = require('node:child_process');
const vm = require('node:vm');
const { createHash, webcrypto } = require('node:crypto');
const fixture = require('./fixtures/signed-response.json');
const { certificate } = require('./fixtures/certificates.cjs');

const POW = { alg: 'argon2id-leading-zero-bits', bits: 4, rounds: 4, params: { m_kib: 4096, t: 1, p: 1, tag_bytes: 32, nonce_bytes: 8 } };

// A small DOM: enough tree, class, attribute and event behaviour for website/app.js.
function makeDom() {
  const byId = new Map();
  function events(target) {
    const listeners = new Map();
    target.handlers = {};
    target.listenerCount = event => listeners.get(event)?.size || 0;
    target.addEventListener = (event, handler) => {
      if (!listeners.has(event)) listeners.set(event, new Set());
      listeners.get(event).add(handler);
      target.handlers[event] = async (...args) => {
        for (const listener of [...(listeners.get(event) || [])]) await listener(...args);
      };
    };
    target.removeEventListener = (event, handler) => { listeners.get(event)?.delete(handler); };
  }
  class TextNode {
    constructor(text) { this.nodeType = 3; this.parentNode = null; this.nodeValue = String(text); }
    get textContent() { return this.nodeValue; }
    set textContent(value) { this.nodeValue = String(value); }
    remove() { this.parentNode?.removeChild(this); }
  }
  class Element {
    constructor(tag, fragment = false) {
      this.tagName = String(tag).toUpperCase();
      this.nodeType = fragment ? 11 : 1;
      this.isFragment = fragment;
      this.childNodes = [];
      this.parentNode = null;
      this._text = '';
      this.dataset = {};
      this.style = {};
      this.attrs = new Map();
      this.hidden = false;
      this.disabled = false;
      this.value = '';
      this.offsetWidth = 0;
      const classes = new Set();
      this._classes = classes;
      this.classList = {
        add: (...names) => names.forEach(name => classes.add(name)),
        remove: (...names) => names.forEach(name => classes.delete(name)),
        contains: name => classes.has(name),
        toggle(name, force) { const add = force === undefined ? !classes.has(name) : force; if (add) classes.add(name); else classes.delete(name); return add; },
      };
      events(this);
    }
    get className() { return [...this._classes].join(' '); }
    set className(value) { this._classes.clear(); String(value).split(/\s+/).filter(Boolean).forEach(name => this._classes.add(name)); }
    get children() { return this.childNodes.filter(node => node.nodeType === 1); }
    get firstChild() { return this.childNodes[0] || null; }
    get textContent() { return this._text + this.childNodes.map(node => node.textContent).join(''); }
    set textContent(value) { this.childNodes.forEach(node => { node.parentNode = null; }); this.childNodes = []; this._text = String(value ?? ''); }
    set innerHTML(html) { this.content = new Element('#fragment', true); this.content.appendChild(new TextNode(String(html).replace(/<[^>]*>/g, ''))); }
    appendChild(node) {
      if (node.isFragment) { [...node.childNodes].forEach(child => this.appendChild(child)); return node; }
      node.parentNode?.removeChild(node);
      node.parentNode = this;
      this.childNodes.push(node);
      return node;
    }
    append(...nodes) { nodes.forEach(node => this.appendChild(typeof node === 'string' ? new TextNode(node) : node)); }
    removeChild(node) { const i = this.childNodes.indexOf(node); if (i >= 0) this.childNodes.splice(i, 1); node.parentNode = null; return node; }
    remove() { this.parentNode?.removeChild(this); }
    replaceChildren(...nodes) { this.textContent = ''; this.append(...nodes); }
    replaceWith(...nodes) { const parent = this.parentNode; if (!parent) return; const i = parent.childNodes.indexOf(this); parent.removeChild(this); nodes.forEach((node, k) => { node.parentNode = parent; parent.childNodes.splice(i + k, 0, node); }); }
    setAttribute(name, value) { this.attrs.set(name, String(value)); if (name === 'class') this.className = value; if (name === 'id') byId.set(String(value), this); }
    getAttribute(name) { return this.attrs.has(name) ? this.attrs.get(name) : null; }
    hasAttribute(name) { return this.attrs.has(name); }
    removeAttribute(name) { this.attrs.delete(name); }
    get attributes() { return [...this.attrs.keys()].map(name => ({ name })); }
    set id(value) { this.setAttribute('id', value); }
    get id() { return this.getAttribute('id') || ''; }
    set title(value) { this.attrs.set('title', String(value)); }
    get title() { return this.getAttribute('title') || ''; }
    descendants() { return this.childNodes.flatMap(node => node.nodeType === 1 ? [node, ...node.descendants()] : []); }
    querySelectorAll(selector) {
      const match = /^\.([\w-]+)$/.exec(selector) || /^([a-z]+)$/i.exec(selector);
      if (!match) return [];
      return this.descendants().filter(node => selector.startsWith('.') ? node.classList.contains(match[1]) : node.tagName === match[1].toUpperCase());
    }
    querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
    contains(node) { return node === this || this.descendants().includes(node); }
    focus() {} blur() {}
    click() { return this.handlers.click?.({ target: this, preventDefault() {} }); }
  }
  function element(id) {
    if (!byId.has(id)) { const el = new Element('div'); el.attrs.set('id', id); byId.set(id, el); }
    return byId.get(id);
  }
  const document = {
    body: new Element('body'),
    documentElement: { dir: 'ltr', lang: 'en' },
    visibilityState: 'visible',
    getElementById: element,
    createElement: tag => new Element(tag),
    createElementNS: (ns, tag) => new Element(tag),
    createTextNode: text => new TextNode(text),
    createDocumentFragment: () => new Element('#fragment', true),
    createTreeWalker: () => ({ nextNode: () => null }),
    querySelectorAll: () => [],
    querySelector: () => ({ value: '43200' }),
  };
  events(document);
  return { document, element };
}

function frontend({ languages = ['en'], fetchImpl, href = 'https://notes.example/', config = {}, globals = {}, saved = {} } = {}) {
  const { document, element } = makeDom();
  const storage = new Map(Object.entries(saved));
  const context = {
    window: { SECNOTE_CONFIG: config, addEventListener() {} },
    location: new URL(href),
    localStorage: { getItem: key => storage.get(key) || null, setItem: (key, value) => storage.set(key, value) },
    document,
    Node: { ELEMENT_NODE: 1, TEXT_NODE: 3 }, NodeFilter: { SHOW_TEXT: 4 },
    navigator: { languages, clipboard: { writeText: async () => {} } },
    history: { replaceState() {}, pushState() {} },
    URL, URLSearchParams, Headers, Response, Blob, TextEncoder, TextDecoder, Uint8Array, DataView,
    AbortController, crypto: webcrypto, atob, btoa, clearTimeout,
    // A challenge refresh is due minutes later: it must not keep the test process alive.
    setTimeout: (fn, ms) => { const timer = setTimeout(fn, ms); if (ms > 10000) timer.unref(); return timer; },
    requestAnimationFrame() {}, fetch: fetchImpl || (async () => { throw new Error('unexpected network request'); }),
    ...globals,
  };
  const source = readFileSync('website/app.js', 'utf8');
  const boundary = source.indexOf("window.addEventListener('popstate'");
  assert.ok(boundary > 0);
  vm.runInNewContext(source.slice(0, boundary) + `
    window.security = { encrypt, decrypt, fromb64u, fetchJson, verifyResponseSignature, parseSharedLink, route,
      saveTrustedApi, getTrustedPubkey, getTrustedApis, showApiConfirmModal, setApiPubKey: key => useApi(apiUrl, key),
      startComposeWarmup: () => startComposeWarmup(), checkHealth, createNote, solvePoW: (...args) => solvePoW(...args), clearPowCache, cancelledError, sendNote,
      mockSolver: () => { solvePoW = async () => 'test-nonce'; },
      showApiTrustModal, showPinnedApiTrustResult: (...args) => showPinnedApiTrustResult(...args), currentNote: () => ({ nid: curNid, key: curKey }),
      currentPubkey: () => apiPubKeyB64,
      mockTrust: (hooks) => {
        fetchApiPubkey = hooks.fetchApiPubkey;
        showExternalApiWarningModal = hooks.warning;
        if (hooks.pinned) showPinnedApiTrustResult = hooks.pinned;
      },
      disableWarmup: () => { startComposeWarmup = async () => {}; pingApi = async () => true; },
      disableRoutingNetwork: () => { startComposeWarmup = async () => {}; pingApi = async () => true; startPresolveView = () => {}; },
      recordWarmup: fn => { startComposeWarmup = async () => { fn(apiUrl); }; startPresolveView = () => {}; },
      setCurrentKey: key => { curKey = key; }, currentKey: () => curKey,
      prepareCreate: () => {
        powCache.create = { challenge: 'A'.repeat(32), alg: '${POW.alg}', bits: 1, rounds: 1,
          params: { m_kib: 256, t: 1, p: 1, tag_bytes: 32, nonce_bytes: 8 }, expiresAt: Date.now() / 1000 + 60 };
        apiReachable = true;
        solvePoW = async () => 'test-nonce';
      },
      mockFetchJson: fn => { fetchJson = fn; },
      pingApi, getPowInit, updateServerInfo, renderNote, burnNote, renderFaq, renderGate, renderLinkReply, addMessage, loadLang, detectLang,
      parseCommand, validatePowScheme, applyServerLimits, addFiles, cleanFileName, decodeNotePlaintext, t,
      limits: () => ({ maxPlaintextBytes, maxBlobBytes, maxFileBytes }),
      attachmentCount: () => attachments.length,
      chatText: () => $('chatLog').textContent,
      isGateVisible, renderHealth, sharedLinkFromText, cancelGate, registerAgentTools,
      mockCreateNote: fn => { createNote = fn; },
    };
  })();`, context, { filename: 'website/app.js' });
  return { api: context.window.security, context, element, storage };
}

function fakeFile(name, bytes, type = 'application/octet-stream') {
  const data = Uint8Array.from(bytes);
  return { name, type, size: data.length, arrayBuffer: async () => data.slice().buffer };
}

test('AES-GCM roundtrips maximum size and rejects changed ciphertext or key', async () => {
  const { api } = frontend();
  for (const text of ['a'.repeat(32768), 'я'.repeat(16384)]) {
    const encrypted = await api.encrypt(text);
    assert.ok(encrypted.blob.length > 32768);
    assert.equal((await api.decrypt(encrypted.blob, encrypted.keyB64)).text, text);
    const bytes = Buffer.from(encrypted.blob, 'base64url');
    bytes[12] ^= 1;
    await assert.rejects(api.decrypt(bytes.toString('base64url'), encrypted.keyB64));
    await assert.rejects(api.decrypt(encrypted.blob, Buffer.alloc(32).toString('base64url')));
  }
  await assert.rejects(api.encrypt('a'.repeat(32769)), /exceeds/);
});

test('text-only notes stay raw UTF-8 so third-party API clients remain compatible', async () => {
  const { api } = frontend();
  const key = webcrypto.getRandomValues(new Uint8Array(32));
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const cryptoKey = await webcrypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
  const ciphertext = new Uint8Array(await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv }, cryptoKey, new TextEncoder().encode('plain text from a CLI')));
  const blob = Buffer.concat([iv, ciphertext]).toString('base64url');
  const note = await api.decrypt(blob, Buffer.from(key).toString('base64url'));
  assert.equal(note.text, 'plain text from a CLI');
  assert.equal(note.files.length, 0);
});

test('file notes are packed into one encrypted envelope within the server file limit', async () => {
  const { api } = frontend();
  api.applyServerLimits({ max_plaintext_bytes: 32768, max_blob_bytes: Math.ceil((28 + 32768 + 16384 + 5000) * 4 / 3), max_file_bytes: 5000, ttls: [43200, 86400] });
  assert.equal(api.limits().maxFileBytes, 5000);
  const png = [0x89, 0x50, 0x4e, 0x47, 1, 2, 3, 4];
  const files = [fakeFile('../../etc/pass‮wd.png', png, 'image/png'), fakeFile('notes.txt', [104, 105], 'text/plain; charset=utf-8')];
  const encrypted = await api.encrypt('caption', files);
  const note = await api.decrypt(encrypted.blob, encrypted.keyB64);
  assert.equal(note.text, 'caption');
  assert.equal(note.files.length, 2);
  assert.deepEqual([...note.files[0].data], png);
  assert.equal(note.files[0].type, 'image/png');
  assert.equal(note.files[0].name, '_.._etc_passwd.png', 'path separators and bidi overrides are neutralised');
  assert.equal(note.files[1].type, 'application/octet-stream', 'MIME parameters are not trusted');
  assert.deepEqual([...note.files[1].data], [104, 105]);

  await assert.rejects(api.encrypt('', [fakeFile('big.bin', new Uint8Array(5001))]), /too large/);
});

test('an envelope from another client is unpacked, or handed over whole when it does not add up', () => {
  const { api } = frontend();
  const envelope = (header, rest = '') => {
    const json = Buffer.from(typeof header === 'string' ? header : JSON.stringify(header)), length = Buffer.alloc(4);
    length.writeUInt32BE(json.length);
    return new Uint8Array(Buffer.concat([Buffer.from('\0SNF\x01'), length, json, Buffer.from(rest)]));
  };
  const file = { name: 'a.txt', type: 'text/plain', size: 1 };
  const many = api.decodeNotePlaintext(envelope({ v: 1, text: 2, files: Array(21).fill(file) }, 'hi' + 'x'.repeat(21)));
  assert.equal(many.text, 'hi');
  assert.equal(many.files.length, 21, 'only the size of the header limits the number of files');
  for (const damaged of [
    new Uint8Array(Buffer.from('\0SNF\x01abcd')), // a raw text that merely starts like an envelope
    envelope('{}'), envelope('nonsense'), envelope('null'),
    envelope({ v: 1, text: 0, files: [file] }), // cut off
    envelope({ v: 1, text: 0, files: [file] }, 'xx'), // padded
    envelope({ v: 1, text: 0, files: [{ ...file, size: -1 }] }),
    envelope({ v: 1, text: 0, files: [null] }),
    envelope({ v: 1, text: 0, files: [], pad: ' '.repeat(16384) }),
  ]) {
    const note = api.decodeNotePlaintext(damaged);
    assert.deepEqual([note.text, note.files.length, note.files[0].name], ['', 1, 'note.bin']);
    assert.deepEqual([...note.files[0].data], [...damaged]);
  }
});

test('attachments respect the operator switch and the total size limit', () => {
  const { api } = frontend();
  api.addFiles([fakeFile('a.bin', [1])]);
  assert.equal(api.attachmentCount(), 0, 'uploads are disabled until the server allows them');
  assert.match(api.chatText(), /does not accept files/);
  api.applyServerLimits({ max_plaintext_bytes: 32768, max_blob_bytes: Math.ceil((28 + 32768 + 16384 + 10) * 4 / 3), max_file_bytes: 10, ttls: [43200, 86400] });
  api.addFiles([fakeFile('a.bin', new Uint8Array(6)), fakeFile('b.bin', new Uint8Array(6))]);
  assert.equal(api.attachmentCount(), 1);
  assert.match(api.chatText(), /too large/);
  assert.throws(() => api.applyServerLimits({ max_plaintext_bytes: 32768, max_blob_bytes: 49152, max_file_bytes: 2 ** 27 }), /file limit/);
  assert.throws(() => api.applyServerLimits({ max_plaintext_bytes: 32768, max_blob_bytes: 2 ** 30 }), /blob limit/);
  assert.equal(api.cleanFileName('...'), 'file');
  assert.equal(api.cleanFileName('a\u0000b\\c'), 'a_b_c');
});

test('lowering upload limits preserves draft files and older encrypted attachments', async () => {
  const { api, element } = frontend();
  const file = fakeFile('draft.bin', new Uint8Array(100000).fill(42));
  api.setApiPubKey(fixture.pubkey);
  let limits = { max_plaintext_bytes: 32768, max_blob_bytes: 200000, max_file_bytes: 100000 };
  api.mockFetchJson(async () => ({ response: { ok: true }, body: limits }));
  assert.equal(await api.pingApi('https://notes.example/'), true);
  assert.equal(element('attachBtn').hidden, false);
  api.addFiles([file]);
  element('noteInput').value = 'draft';
  const oldNote = await api.encrypt('existing note', [file]);
  limits = { max_plaintext_bytes: 128, max_blob_bytes: 512, max_file_bytes: 0 };
  assert.equal(await api.pingApi('https://notes.example/'), true);
  assert.equal(element('attachBtn').hidden, true);
  await element('composer').handlers.submit({ preventDefault() {} });
  assert.equal(element('noteInput').value, 'draft');
  assert.equal(api.attachmentCount(), 1);
  assert.match(api.chatText(), /does not accept files/);
  const decrypted = await api.decrypt(oldNote.blob, oldNote.keyB64);
  assert.equal(decrypted.text, 'existing note');
  assert.deepEqual(Buffer.from(decrypted.files[0].data), Buffer.alloc(file.size, 42));
});

test('only bounded Argon2id proof-of-work parameters are accepted (no legacy fallback)', () => {
  const { api } = frontend();
  const plain = value => JSON.parse(JSON.stringify(value));
  assert.deepEqual(plain(api.validatePowScheme(POW)), POW);
  assert.throws(() => api.validatePowScheme({ alg: 'sha256-leading-zero-bits', bits: 17, rounds: 1 }), /unsupported/);
  assert.throws(() => api.validatePowScheme({ bits: 17 }), /unsupported/, 'a missing alg is not treated as SHA-256');
  assert.throws(() => api.validatePowScheme({ ...POW, bits: 13 }), /difficulty/);
  assert.throws(() => api.validatePowScheme({ ...POW, rounds: 17 }), /rounds/);
  assert.throws(() => api.validatePowScheme({ ...POW, rounds: undefined }), /rounds/);
  assert.throws(() => api.validatePowScheme({ ...POW, params: { ...POW.params, m_kib: 1 << 20 } }), /memory/);
  assert.throws(() => api.validatePowScheme({ ...POW, params: { ...POW.params, t: 9 } }), /time/);
  assert.throws(() => api.validatePowScheme({ ...POW, params: { ...POW.params, p: 8 } }), /parallelism/);
  assert.throws(() => api.validatePowScheme({ ...POW, params: { ...POW.params, tag_bytes: 16 } }), /unsupported/);
  const source = readFileSync('website/app.js', 'utf8') + readFileSync('website/pow-worker.js', 'utf8');
  assert.doesNotMatch(source, /sha256-leading-zero-bits/);
});

test('a challenge lives as long as the server says, whatever the local clock shows', async () => {
  for (const skew of [-7200, 0, 7200]) {
    const { api } = frontend();
    api.setApiPubKey(fixture.pubkey);
    const server = Math.floor(Date.now() / 1000) + skew;
    const init = lifetime => async () => ({ response: { ok: true }, body: { ok: true, server_time: server,
      pow: { ...POW, challenge: 'A'.repeat(32), expires_at: server + lifetime }, limits: { max_plaintext_bytes: 32768, max_blob_bytes: 49152 } } });
    api.mockFetchJson(init(150));
    const left = (await api.getPowInit('create')).expiresAt - Date.now() / 1000;
    assert.ok(left > 145 && left <= 150, `skew ${skew}: ${left} s left`);
    api.mockFetchJson(init(0));
    await assert.rejects(api.getPowInit('view'), /invalid expires_at/);
  }
});

test('/faq shows the figures of the server in use', async () => {
  const { api, element } = frontend();
  api.setApiPubKey(fixture.pubkey);
  api.mockFetchJson(async () => ({ response: { ok: true }, body: { ok: true, server_time: 1, limits: { max_plaintext_bytes: 32768, max_blob_bytes: 49152 },
    pow: { ...POW, rounds: 9, challenge: 'A'.repeat(32), expires_at: 151 } } }));
  await api.getPowInit('create');
  const shown = () => { element('chatLog').replaceChildren(); api.renderFaq().player.goTo(2); return api.chatText(); };
  assert.match(shown(), /9 solutions/);
  api.mockFetchJson(async () => { throw Object.assign(new Error('network error'), { network: true }); });
  await connect(element, 'https://other.example|' + fixture.pubkey);
  assert.doesNotMatch(shown(), /9 solutions/);
});

test('slash commands are recognised only for known names', () => {
  const { api } = frontend();
  assert.deepEqual(JSON.parse(JSON.stringify(api.parseCommand(' /FAQ '))), { name: '/faq', arg: '' });
  assert.equal(api.parseCommand('/open https://x.example/?p=a#b').arg, 'https://x.example/?p=a#b');
  assert.equal(api.parseCommand('/etc/passwd: root:x:0:0'), null, 'a secret that starts with a slash is sent as a secret');
  assert.equal(api.parseCommand('see /faq'), null);
});

test('the browser language is used, and /faq answers in that language', async () => {
  const langs = {};
  for (const file of readdirSync('website/langs')) langs[file] = readFileSync(join('website/langs', file), 'utf8');
  const fetchImpl = async url => {
    const name = String(url).replace(/^langs\//, '');
    return langs[name] ? new Response(langs[name], { status: 200 }) : new Response('', { status: 404 });
  };
  const { api } = frontend({ languages: ['ru-RU', 'en'], fetchImpl });
  assert.equal(api.detectLang(), 'ru');
  await api.loadLang(api.detectLang());
  const faq = api.renderFaq();
  const text = api.chatText();
  assert.match(text, /Как работает SecNote/);
  assert.match(text, /1 \/ 7.*Вы пишете секрет/s, 'the explainer starts at scene 1 with a Russian caption');
  faq.player.goTo(2);
  assert.match(api.chatText(), /Argon2id, 4 MB памяти на попытку · решений: 4 · попыток в среднем: ≈ 64/, 'scene 3 states the real PoW parameters');
  faq.player.goTo(6);
  assert.match(api.chatText(), /7 \/ 7.*И её больше нет/s);
  assert.equal(frontend({ languages: ['uk'] }).api.detectLang(), 'ua');
  assert.equal(frontend({ languages: ['xx-YY'] }).api.detectLang(), 'en');
});

test('the greeting steps aside while the composer is in use', async () => {
  const { element } = frontend();
  const input = element('noteInput');
  assert.equal(element('hero').classList.contains('away'), false);
  input.value = 'a';
  await input.handlers.input();
  assert.equal(element('hero').classList.contains('away'), true);
  input.value = '';
  await input.handlers.input();
  assert.equal(element('hero').classList.contains('away'), false);
});

test('every language file has exactly the English keys, placeholders and markup', () => {
  const en = JSON.parse(readFileSync('website/langs/en.json', 'utf8'));
  const tokens = value => (value.match(/\{[a-z_]+\}/g) || []).sort().join(',');
  const tags = value => [...new Set((value.match(/<\/?([a-z]+)[^>]*>/g) || []).map(tag => tag.replace(/[<>/]/g, '').split(' ')[0]))].sort().join(',');
  const files = readdirSync('website/langs').filter(name => name.endsWith('.json'));
  assert.equal(files.length, 12);
  for (const file of files) {
    const lang = JSON.parse(readFileSync(join('website/langs', file), 'utf8'));
    assert.deepEqual(Object.keys(lang), Object.keys(en), file + ' keys');
    for (const [key, value] of Object.entries(en)) {
      assert.ok(lang[key].trim(), file + ' ' + key + ' is empty');
      assert.equal(tokens(lang[key]), tokens(value), file + ' ' + key + ' placeholders');
      if (key !== 'ERR_OPEN_USAGE') assert.equal(tags(lang[key]), tags(value), file + ' ' + key + ' markup');
    }
  }
  // The English dictionary embedded in app.js (used offline) is the same as en.json.
  const source = readFileSync('website/app.js', 'utf8');
  const start = source.indexOf('const BUILTIN_I18N = {');
  const builtin = vm.runInNewContext('(' + source.slice(start + 'const BUILTIN_I18N = '.length, source.indexOf('let currentLangCode')).replace(/;\s*$/, '') + ')');
  assert.deepEqual(JSON.parse(JSON.stringify(builtin.en)), en);
});

test('contextual signature accepts shared vector and rejects replay and metadata changes', async () => {
  const { api } = frontend();
  const bytes = new TextEncoder().encode(fixture.body);
  const response = new Response(fixture.body, { status: fixture.status, headers: { 'x-secnote-sig-v2': fixture.signature } });
  await api.verifyResponseSignature(response, bytes, fixture.pubkey, fixture.context);
  for (const [key, value] of Object.entries({ method: 'POST', target: '/api/v1/init', requestId: 'fresh-request', requestHash: 'changed-body' })) {
    await assert.rejects(api.verifyResponseSignature(response, bytes, fixture.pubkey, { ...fixture.context, [key]: value }), /invalid/);
  }
  await assert.rejects(api.verifyResponseSignature(new Response(fixture.body, { status: 410, headers: response.headers }), bytes, fixture.pubkey, fixture.context), /invalid/);
  await assert.rejects(api.verifyResponseSignature(response, new TextEncoder().encode('changed'), fixture.pubkey, fixture.context), /invalid/);
  await assert.rejects(api.verifyResponseSignature(new Response(fixture.body, { headers: { 'x-secnote-sig': fixture.signature } }), bytes, fixture.pubkey, fixture.context), /missing/);
});

test('fetch uses fresh nonce and rejects a previously signed response', async () => {
  const { api, context } = frontend();
  api.setApiPubKey(fixture.pubkey);
  const requests = [];
  context.fetch = async (url, options) => {
    requests.push(options.headers.get('x-secnote-request-id'));
    return new Response(fixture.body, { headers: { 'x-secnote-sig-v2': fixture.signature } });
  };
  await assert.rejects(api.fetchJson('https://notes.example/info'), /invalid/);
  await assert.rejects(api.fetchJson('https://notes.example/info'), /invalid/);
  assert.notEqual(requests[0], requests[1]);
  assert.equal(Buffer.from(requests[0], 'base64url').length, 16);
});

test('an explicit pin cannot be bypassed by a different stored key', async () => {
  const { api } = frontend();
  const stored = Buffer.alloc(32, 8).toString('base64url');
  const pinned = fixture.pubkey;
  api.saveTrustedApi('https://external.example', stored);
  let pinChecked = false;
  api.mockTrust({
    fetchApiPubkey: async () => { throw new Error('stored key must not bypass explicit pin'); },
    warning: async () => true,
    pinned: async (url, key) => { pinChecked = true; assert.equal(key, pinned); return false; },
  });
  assert.equal(await api.showApiConfirmModal('https://external.example', pinned), false);
  assert.equal(pinChecked, true);
  assert.equal(api.getTrustedPubkey('https://external.example'), stored);
});

test('saving same origin settings preserves the previously trusted signing key', async () => {
  const { api, element } = frontend();
  api.saveTrustedApi('https://notes.example', fixture.pubkey);
  api.setApiPubKey(fixture.pubkey);
  api.disableWarmup();
  element('apiInp').value = 'https://notes.example';
  await element('saveSettings').handlers.click();
  assert.equal(api.currentPubkey(), fixture.pubkey);
});

test('manually replacing a key works for an already confirmed external API', async () => {
  const { api, element } = frontend();
  api.disableWarmup();
  element('apiInp').value = 'https://external.example|' + fixture.pubkey;
  await element('saveSettings').handlers.click();
  const replacement = Buffer.alloc(32, 9).toString('base64url');
  element('apiInp').value = 'https://external.example|' + replacement;
  await element('saveSettings').handlers.click();
  assert.equal(api.currentPubkey(), replacement);
  assert.equal(api.getTrustedPubkey('https://external.example'), replacement);
});

test('a shared link with two different explicit pins is rejected', () => {
  const { api } = frontend();
  const url = new URL('https://notes.example');
  url.searchParams.set('p', Buffer.alloc(16, 1).toString('base64url'));
  url.searchParams.set('api', 'https://external.example|' + fixture.pubkey);
  url.searchParams.set('pin', Buffer.alloc(32, 8).toString('base64url'));
  url.hash = fixture.pubkey;
  assert.throws(() => api.parseSharedLink(url.toString()), /conflicting/);
});

test('a second submit while sending is ignored, and a stored note keeps its link after the API changes', async () => {
  const { api, element } = frontend();
  api.setApiPubKey(fixture.pubkey);
  api.prepareCreate();
  api.disableWarmup();
  element('noteInput').value = 'sensitive message';
  let complete, started, calls = 0;
  const began = new Promise(resolve => { started = resolve; });
  api.mockFetchJson(() => { calls++; started(); return new Promise(resolve => { complete = resolve; }); });
  const sending = element('composer').handlers.submit({ preventDefault() {} });
  await began;
  assert.equal(element('sendBtn').disabled, true);
  assert.match(api.chatText(), /sensitive message/, 'the secret appears as the outgoing message');
  element('noteInput').value = 'second';
  await element('composer').handlers.submit({ preventDefault() {} });
  assert.equal(calls, 1, 'a second submit while sending is ignored');
  element('noteInput').value = '';
  element('apiInp').value = 'https://external.example|' + fixture.pubkey;
  await element('saveSettings').handlers.click();
  complete({ response: { ok: true }, body: { ok: true, nid: Buffer.alloc(16, 1).toString('base64url') } });
  await sending;
  assert.match(api.chatText(), new RegExp('https://notes\\.example/\\?p=AQEBAQEBAQEBAQEBAQEBAQ&pin=' + fixture.pubkey), 'the link names the server that has the note');
  assert.equal(element('noteInput').value, '', 'a message that was sent does not come back as a draft');
});

test('a successful send blurs the secret, shows the typing statuses, then a blurred link reply', async () => {
  const { api, element } = frontend();
  api.setApiPubKey(fixture.pubkey);
  api.prepareCreate();
  api.disableWarmup();
  const nid = Buffer.alloc(16, 1).toString('base64url');
  let statusDuringUpload = '';
  let maskedDuringUpload = false;
  api.mockFetchJson(async () => {
    statusDuringUpload = api.chatText();
    maskedDuringUpload = element('chatLog').children[0].querySelector('.bubble').classList.contains('masked');
    return { response: { ok: true }, body: { ok: true, nid } };
  });
  element('noteInput').value = 'top secret';
  await element('composer').handlers.submit({ preventDefault() {} });
  assert.match(statusDuringUpload, /not a robot/);
  assert.ok(maskedDuringUpload, 'the sent secret is blurred as soon as it appears in the chat');
  const text = api.chatText();
  assert.match(text, /one-time link/);
  assert.match(text, new RegExp('https://notes\\.example/\\?p=' + nid + '&pin=' + fixture.pubkey + '#[A-Za-z0-9_-]{43}'));
  assert.equal(element('noteInput').value, '');
  const secret = element('chatLog').children[0].querySelector('.bubble');
  assert.ok(secret.classList.contains('masked'), 'the sent secret stays blurred until hovered or tapped');
  assert.doesNotMatch(text, /expires in|opens once|id: /, 'no metadata clutter under the link');
  assert.doesNotMatch(text, /click to show|hidden/i, 'no "hidden, click to show" hint');
  const box = element('chatLog').querySelector('.link-box');
  assert.ok(box.classList.contains('masked'), 'the link is blurred until hovered or tapped');
  await secret.click();
  await box.click();
  assert.ok(secret.classList.contains('revealed'), 'a tap shows the secret');
  assert.ok(box.classList.contains('revealed'), 'a tap shows the link');
  await new Promise(resolve => setTimeout(resolve, 3100));
  assert.equal(secret.classList.contains('revealed'), false, 'the secret blurs again after 3 s');
  assert.equal(box.classList.contains('revealed'), false, 'and so does the link');
});

test('a pasted share link opens the note instead of being encrypted as a new secret', async () => {
  const { api, element, context } = frontend();
  api.disableRoutingNetwork();
  api.saveTrustedApi('https://notes.example', fixture.pubkey);
  let pinned = 0;
  api.mockTrust({ fetchApiPubkey: async () => fixture.pubkey, warning: async () => true, pinned: async (url, key) => { pinned++; return key; } });
  let fetched = false;
  api.mockFetchJson(async () => { fetched = true; throw new Error('a pasted link must not be sent as a note'); });
  const nid = Buffer.alloc(16, 5).toString('base64url');
  const link = 'https://notes.example/?p=' + nid + '&pin=' + fixture.pubkey + '#' + Buffer.alloc(32, 6).toString('base64url');
  assert.equal(api.sharedLinkFromText('  ' + link + '\n'), link.trim());
  assert.equal(api.sharedLinkFromText('look: ' + link), null, 'text around a link keeps it a secret');
  assert.equal(api.sharedLinkFromText('https://example.com/?p=short#x'), null);
  context.history.pushState = (state, title, url) => { context.location = new URL(url); };
  element('noteInput').value = link;
  await element('composer').handlers.submit({ preventDefault() {} });
  assert.equal(fetched, false);
  assert.equal(pinned, 1, 'the pinned key is still checked');
  assert.equal(api.currentNote().nid, nid);
  assert.equal(api.isGateVisible(), true);
  assert.equal(element('noteInput').value, '');
});

test('after a note from another server the user is offered their own server back', async () => {
  const { api, element, context } = frontend();
  api.disableRoutingNetwork();
  api.saveTrustedApi('https://notes.example', fixture.pubkey);
  const otherKey = Buffer.alloc(32, 9).toString('base64url');
  api.mockTrust({ fetchApiPubkey: async () => otherKey, warning: async () => true, pinned: async (url, key) => key });
  const nid = Buffer.alloc(16, 7).toString('base64url');
  context.location = new URL('https://notes.example/?api=' + encodeURIComponent('https://other.example|' + otherKey) + '&p=' + nid + '#' + Buffer.alloc(32, 8).toString('base64url'));
  await api.route();
  assert.equal(api.currentPubkey(), otherKey);
  assert.equal(element('serverHost').textContent, 'other.example');
  api.cancelGate();
  assert.match(api.chatText(), /now sent through other\.example/);
  assert.match(api.chatText(), /Switch back to notes\.example/);
  const back = element('chatLog').querySelectorAll('button').find(btn => /Switch back/.test(btn.textContent));
  await back.click();
  assert.equal(element('serverHost').textContent, 'notes.example');
  assert.equal(api.currentPubkey(), fixture.pubkey);
  assert.doesNotMatch(api.chatText(), /Switch back/);
});

test('refusing the server or key of a shared link leaves the user on their own server and key', async () => {
  const attacker = Buffer.alloc(32, 9).toString('base64url');
  const nid = Buffer.alloc(16, 7).toString('base64url');
  const key = Buffer.alloc(32, 8).toString('base64url');
  for (const query of ['api=' + encodeURIComponent('https://evil.example|' + attacker) + '&p=' + nid, 'pin=' + attacker + '&p=' + nid]) {
    const { api, element, context } = frontend();
    const pinged = [];
    api.recordWarmup(url => pinged.push(url));
    api.saveTrustedApi('https://notes.example', fixture.pubkey);
    api.setApiPubKey(fixture.pubkey);
    api.mockTrust({ fetchApiPubkey: async () => attacker, warning: async () => false, pinned: async () => false });
    context.location = new URL('https://notes.example/?' + query + '#' + key);
    await api.route();
    assert.deepEqual(pinged, ['https://notes.example'], query + ': the refused server is not contacted');
    assert.equal(element('serverHost').textContent, 'notes.example');
    assert.equal(api.currentPubkey(), fixture.pubkey, query);
    assert.equal(api.getTrustedPubkey('https://notes.example'), fixture.pubkey);
    assert.equal(api.isGateVisible(), false);
    assert.match(api.chatText(), /was not trusted/);
  }
});

test('a pin that differs from the trusted key is shown as a changed key and saved only on consent', async () => {
  const attacker = Buffer.alloc(32, 9).toString('base64url');
  for (const accept of [false, true]) {
    const { api, element } = frontend();
    api.saveTrustedApi('https://notes.example', fixture.pubkey);
    api.setApiPubKey(attacker);
    api.mockTrust({ fetchApiPubkey: async (url, expected) => expected || attacker, warning: async () => true });
    const pending = api.showPinnedApiTrustResult('https://notes.example', attacker);
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(element('apiTrustStatus').classList.contains('err'), true);
    assert.equal(element('apiTrustExpected').textContent.replace(/\?/g, ''), fixture.pubkey);
    api.mockFetchJson(async () => ({ response: new Response('{}'), body: { ok: true, pubkey: attacker } }));
    await api.pingApi('https://notes.example');
    assert.equal(api.getTrustedPubkey('https://notes.example'), fixture.pubkey, 'a ping behind the dialog must not save the key');
    await element(accept ? 'apiTrustAccept' : 'apiTrustReject').handlers.click();
    assert.equal(await pending, accept ? attacker : false);
    assert.equal(api.getTrustedPubkey('https://notes.example'), accept ? attacker : fixture.pubkey);
  }
});

// Answers /info, /init, create and view like a server; `hold` delays the answer of matching calls.
function fakeServer({ pubkey = fixture.pubkey, blob = '', hold = {} } = {}) {
  const calls = [];
  let challenges = 0;
  const server = async (url, options = {}) => {
    const { origin, pathname, search } = new URL(url);
    calls.push({ origin, path: pathname + search, body: options.body && JSON.parse(options.body), signed: options.allowUnsigned !== true });
    const wait = Object.keys(hold).find(part => (pathname + search).includes(part));
    if (wait) await hold[wait];
    const now = Math.floor(Date.now() / 1000);
    const limits = { max_plaintext_bytes: 32768, max_blob_bytes: 49152, max_file_bytes: 0 };
    let body = { ok: true, pubkey, notes: 7, ...limits };
    if (pathname === '/api/v1/init') {
      const challenge = Buffer.alloc(24, ++challenges).toString('base64url');
      body = { ok: true, server_time: now, limits, pow: { ...POW, challenge, expires_at: now + 150 } };
    } else if (pathname === '/api/v1/notes') body = { ok: true, nid: Buffer.alloc(16, challenges).toString('base64url') };
    else if (pathname.endsWith('/view')) body = { ok: true, blob };
    return { response: { ok: true, status: 200 }, body };
  };
  return { server, calls };
}
const settle = () => new Promise(resolve => setTimeout(resolve, 60));
function deferred() { let open; const promise = new Promise(resolve => { open = resolve; }); return { promise, open }; }
const noteUrl = (keyB64, n = 7) => new URL('https://notes.example/?p=' + Buffer.alloc(16, n).toString('base64url') + '#' + keyB64);
// Lets pushState and replaceState move the page, as in a browser.
function followHistory(context) {
  context.history.pushState = context.history.replaceState = (state, title, url) => { context.location = new URL(url); };
}
const button = (element, label) => element('chatLog').querySelectorAll('button').find(btn => label.test(btn.textContent));
async function connect(element, server) { element('apiInp').value = server; await element('saveSettings').handlers.click(); }

test('a note that is being opened is shown even when the settings are saved meanwhile', async () => {
  for (const next of ['https://notes.example', 'https://external.example|' + Buffer.alloc(32, 9).toString('base64url')]) {
    const { api, element, context } = frontend();
    const note = await api.encrypt('only copy');
    const answer = deferred();
    const { server, calls } = fakeServer({ blob: note.blob, hold: { '/view': answer.promise } });
    api.mockFetchJson(server);
    api.mockSolver();
    api.saveTrustedApi('https://notes.example', fixture.pubkey);
    context.location = new URL('https://notes.example/?p=' + Buffer.alloc(16, 7).toString('base64url') + '#' + note.keyB64);
    await api.route();
    await settle();
    assert.equal(element('revealBtn').disabled, false);
    const reading = element('revealBtn').click();
    await settle();
    await connect(element, next);
    await element('noteInput').handlers.focus();
    element('noteInput').value = '/clear';
    await element('composer').handlers.submit({ preventDefault() {} });
    answer.open();
    await reading;
    assert.match(api.chatText(), /only copy/, next);
    assert.equal(calls.filter(call => call.path.endsWith('/view')).length, 1);
  }
});

test('a read waits longer than the server may take to hand the note over', async () => {
  const { api, element, context } = frontend();
  const note = await api.encrypt('slow line');
  const { server } = fakeServer({ blob: note.blob });
  let patience = 0;
  api.mockFetchJson((url, options, timeout) => { if (url.endsWith('/view')) patience = timeout; return server(url, options); });
  api.mockSolver();
  api.saveTrustedApi('https://notes.example', fixture.pubkey);
  context.location = noteUrl(note.keyB64);
  await api.route();
  await settle();
  await element('revealBtn').click();
  assert.match(api.chatText(), /slow line/);
  const grace = Number(/DELIVERY_GRACE_SECS: u64 = (\d+);/.exec(readFileSync('src/lib.rs', 'utf8'))[1]);
  const handling = Number(/UPLOAD_TIMEOUT_SECS_MAX: u64 = (\d+);/.exec(readFileSync('src/lib.rs', 'utf8'))[1]);
  assert.ok(patience > 1000 * (grace + handling + 49152 / 16384), patience + ' ms');
});

// A page with one note waiting at its prompt; `view` and `init` hold back or change those answers.
async function waitingNote({ text = 'only copy', url = noteUrl, fetch: wrap = server => server, ...options } = {}) {
  const page = frontend();
  followHistory(page.context);
  const note = await page.api.encrypt(text);
  const { server, calls } = fakeServer({ blob: note.blob, ...options });
  page.api.mockFetchJson(wrap(server));
  page.api.mockSolver();
  for (const origin of ['https://notes.example', 'https://other.example']) page.api.saveTrustedApi(origin, fixture.pubkey);
  page.context.location = url(note.keyB64);
  await page.api.route();
  await settle();
  return { ...page, note, calls, views: () => calls.filter(call => call.path.endsWith('/view')) };
}
const otherUrl = (keyB64, n) => { const url = noteUrl(keyB64, n); url.searchParams.set('api', 'https://other.example'); return url; };

test('an old "try again" does not interrupt the read that is running', async () => {
  const first = deferred(), second = deferred();
  let reads = 0;
  const { api, element, context, note, views } = await waitingNote({
    fetch: server => async (url, options) => {
      if (!url.endsWith('/view')) return server(url, options);
      if (++reads === 1) { await first.promise; throw Object.assign(new Error('network error'), { network: true }); }
      const answer = await server(url, options);
      await second.promise;
      return answer;
    },
  });
  const failing = element('revealBtn').click();
  await settle();
  await connect(element, 'https://other.example');
  first.open();
  await failing;
  const again = button(element, /Try again/);
  context.location = noteUrl(note.keyB64, 8);
  await api.route();
  await settle();
  const reading = element('revealBtn').click();
  await settle();
  await again.click();
  second.open();
  await reading;
  await settle();
  assert.match(api.chatText(), /only copy/);
  assert.equal(views().length, 1);
});

test('the size limit of a note comes from its own challenge, not from one requested for an earlier link', async () => {
  const early = deferred();
  let inits = 0, allowed;
  const { api, element, context, note } = await waitingNote({
    fetch: server => async (url, options) => {
      if (url.endsWith('/view')) allowed = options.maxResponseBytes;
      if (!url.includes('scope=view')) return server(url, options);
      const answer = await server(url, options);
      if (++inits === 1) await early.promise;
      else answer.body.limits.max_blob_bytes = 200000;
      return answer;
    },
  });
  context.location = noteUrl(note.keyB64, 8);
  await api.route();
  await settle();
  early.open();
  await settle();
  await element('revealBtn').click();
  assert.match(api.chatText(), /only copy/);
  assert.ok(allowed > 200000, allowed + ' bytes');
});

test('a proof that expired while the device slept is renewed by the click that needs it', async () => {
  const { api, element, context, views } = await waitingNote();
  const { now } = Date;
  vm.runInNewContext('Date.now = () => real() + 600000', Object.assign(context, { real: now }));
  await element('revealBtn').click();
  await settle();
  assert.equal(views().length, 0);
  await element('revealBtn').click();
  assert.equal(views().length, 1);
  assert.match(api.chatText(), /only copy/);
});

test('a connection that breaks while the answer arrives is called unreachable', async () => {
  const broken = () => new Response(new ReadableStream({ pull(controller) { controller.error(new TypeError('terminated')); } }));
  const { api } = frontend({ fetchImpl: async () => broken() });
  await assert.rejects(api.fetchJson('https://notes.example/info', { allowUnsigned: true, verifyPubkeyB64: null }), { network: true });
});

test('a browser that refuses to change its history loses no note and no pasted link', async () => {
  const { api, element, context } = await waitingNote({ url: otherUrl });
  context.history.pushState = context.history.replaceState = () => { throw new Error('too many calls'); };
  await element('revealBtn').click();
  assert.match(api.chatText(), /only copy/);
  assert.match(api.chatText(), /Switch back/, 'nothing after the refusal is skipped');
  assert.doesNotMatch(api.chatText(), /too many calls/);
  element('noteInput').value = noteUrl('A'.repeat(43), 8).href;
  await element('composer').handlers.submit({ preventDefault() {} });
  assert.equal(element('noteInput').value, noteUrl('A'.repeat(43), 8).href);
});

test('burning a note that was read leaves the key of the next one alone', async () => {
  const { api, element, context, note, views } = await waitingNote();
  await element('revealBtn').click();
  context.location = noteUrl(note.keyB64, 8);
  await api.route();
  await settle();
  await button(element, /Burn/).click();
  await element('revealBtn').click();
  assert.equal(views().length, 2);
  assert.match(api.chatText(), /only copy/);
});

test('switching back to the own server closes a waiting note and keeps the address of one being read', async () => {
  for (const reading of [false, true]) {
    const answer = deferred();
    let reads = 0;
    const { api, element, context, note, views } = await waitingNote({
      url: otherUrl,
      fetch: server => async (url, options) => {
        if (url.endsWith('/view') && ++reads === 2) await answer.promise;
        return server(url, options);
      },
    });
    await element('revealBtn').click();
    const back = button(element, /Switch back/);
    context.location = otherUrl(note.keyB64, 8);
    await api.route();
    await settle();
    const read = reading && element('revealBtn').click();
    await settle();
    await back.click();
    await settle();
    assert.equal(element('serverHost').textContent, 'notes.example');
    assert.equal(api.isGateVisible(), reading, 'a prompt that cannot work any more is closed');
    assert.equal(context.location.searchParams.has('p'), reading, 'a read that fails can still be repeated');
    answer.open();
    await read;
    assert.equal(context.location.href, 'https://notes.example/');
    assert.equal(button(element, /Switch back/), undefined, 'nothing is left to switch back to');
    assert.deepEqual([...new Set(views().map(call => call.origin))], ['https://other.example']);
  }
});

test('a chosen server is still chosen after a reload', async () => {
  const { api, element, context } = await waitingNote({ url: otherUrl });
  await element('revealBtn').click();
  assert.equal(context.location.searchParams.get('api'), 'https://other.example');
  await connect(element, 'https://notes.example');
  assert.equal(context.location.href, 'https://notes.example/');
  await api.route();
  assert.equal(element('serverHost').textContent, 'notes.example');
});

test('an outage does not make the page forget the saved server', async () => {
  const offline = Object.assign(new Error('network error'), { network: true });
  const proxy = Object.assign(new Error('response signature missing'), { status: 502 });
  const changedKey = Object.assign(new Error('response signature invalid'), { code: 'bad_signature' });
  // [answer to the check of the accepted key, is the user asked about the server again]
  for (const [answer, asked] of [[offline, false], [proxy, false], [changedKey, true]]) {
    const { api, element, storage } = frontend({ saved: { sn_api: 'https://other.example' } });
    api.saveTrustedApi('https://other.example', fixture.pubkey);
    let questions = 0;
    api.disableWarmup();
    api.mockTrust({ fetchApiPubkey: async (url, key) => (key ? answer : offline), warning: async () => { questions++; return true; } });
    await api.route();
    assert.equal(questions > 0, asked, answer.message);
    assert.equal(storage.get('sn_api'), 'https://other.example');
    assert.equal(element('serverHost').textContent, 'other.example', 'new notes go nowhere else');
  }
  const { api, storage } = frontend({ saved: { sn_api: 'https://other.example' } });
  api.disableWarmup();
  api.mockTrust({ fetchApiPubkey: async () => offline, warning: async () => false });
  await api.route();
  assert.equal(storage.get('sn_api'), '', 'turning the server down returns to the server of this page');
});

test('/clear drops a waiting note with its key and address, and waits for one that is being read', async () => {
  const send = element => element('composer').handlers.submit({ preventDefault() {} });
  const { api, element, context } = await waitingNote();
  element('noteInput').value = '/clear';
  await send(element);
  assert.equal(api.isGateVisible(), false);
  assert.deepEqual({ ...api.currentNote() }, { nid: '', key: '' });
  assert.equal(context.location.href, 'https://notes.example/');
  assert.equal(api.chatText(), '');

  const answer = deferred();
  const busy = await waitingNote({ hold: { '/view': answer.promise } });
  const reading = busy.element('revealBtn').click();
  await settle();
  busy.element('noteInput').value = '/clear';
  await send(busy.element);
  assert.equal(busy.element('noteInput').value, '/clear', 'the command is not swallowed');
  answer.open();
  await reading;
  assert.match(busy.api.chatText(), /only copy/);
});

test('a pasted link can be sent with the button even when texts must be shorter', () => {
  const { api, element } = frontend();
  api.applyServerLimits({ max_plaintext_bytes: 32, max_blob_bytes: 49152 });
  const type = value => { element('noteInput').value = value; element('noteInput').handlers.input?.(); return element('sendBtn').disabled; };
  assert.equal(type(noteUrl('A'.repeat(43)).href), false);
  assert.equal(type('x'.repeat(33)), true);
});

test('going to another link or back while a note is being opened shows that note first', async () => {
  for (const leave of ['paste', '/open', 'back']) {
    const { api, element, context } = frontend();
    followHistory(context);
    const note = await api.encrypt('only copy');
    const answer = deferred();
    const { server, calls } = fakeServer({ blob: note.blob, hold: { '/view': answer.promise } });
    api.mockFetchJson(server);
    api.mockSolver();
    api.saveTrustedApi('https://notes.example', fixture.pubkey);
    context.location = noteUrl(note.keyB64);
    await api.route();
    await settle();
    const reading = element('revealBtn').click();
    await settle();
    const other = noteUrl('A'.repeat(43), 8);
    if (leave === 'back') {
      context.location = new URL('https://notes.example/');
      api.route();
    } else {
      element('noteInput').value = (leave === '/open' ? '/open ' : '') + other;
      await element('composer').handlers.submit({ preventDefault() {} });
    }
    answer.open();
    await reading;
    await settle();
    assert.match(api.chatText(), /only copy/, leave);
    assert.equal(calls.filter(call => call.path.endsWith('/view')).length, 1);
    assert.equal(api.isGateVisible(), leave !== 'back', 'then the other link is opened');
    assert.equal(context.location.href, leave === 'back' ? 'https://notes.example/' : other.href);
  }
});

test('a link that cannot be opened stays in the composer, and a damaged one is named', async () => {
  const { api, element, context } = frontend();
  api.disableRoutingNetwork();
  element('noteInput').value = '/open https://notes.example/?p=short#x';
  await element('composer').handlers.submit({ preventDefault() {} });
  assert.match(api.chatText(), /invalid note id/);
  assert.match(element('noteInput').value, /short/);
  for (const damaged of [noteUrl('A'.repeat(42)), noteUrl(''), new URL('https://notes.example/?p=short#' + 'A'.repeat(43))]) {
    element('chatLog').replaceChildren();
    context.location = damaged;
    await api.route();
    assert.match(api.chatText(), /link may be damaged/, damaged.href);
    assert.equal(api.isGateVisible(), false);
  }
});

test('a read that fails after a server change is not repeated on the new server', async () => {
  const { api, element, context } = frontend();
  followHistory(context);
  const note = await api.encrypt('still sealed');
  const answer = deferred();
  const { server, calls } = fakeServer({ blob: note.blob, hold: { '/view': answer.promise } });
  let fail = true;
  api.mockFetchJson(async (url, options) => {
    const result = await server(url, options);
    if (!url.endsWith('/view') || !fail) return result;
    fail = false;
    throw Object.assign(new Error('network error'), { network: true });
  });
  api.mockSolver();
  api.saveTrustedApi('https://notes.example', fixture.pubkey);
  context.location = noteUrl(note.keyB64);
  await api.route();
  await settle();
  const reading = element('revealBtn').click();
  await settle();
  await connect(element, 'https://other.example|' + fixture.pubkey);
  answer.open();
  await reading;
  await settle();
  assert.equal(api.isGateVisible(), false);
  assert.match(api.chatText(), /unreachable/);
  await button(element, /Try again/).click();
  await settle();
  await element('revealBtn').click();
  assert.match(api.chatText(), /still sealed/);
  assert.deepEqual([...new Set(calls.filter(call => call.path.endsWith('/view')).map(call => call.origin))], ['https://notes.example']);
});

test('a message that could not be sent, or is on its way, survives opening and declining a link', async () => {
  const { api, element, context } = frontend();
  followHistory(context);
  api.saveTrustedApi('https://notes.example', fixture.pubkey);
  api.setApiPubKey(fixture.pubkey);
  api.mockSolver();
  const upload = deferred();
  const { server, calls } = fakeServer({ hold: { '/api/v1/notes': upload.promise } });
  let offline = true;
  api.mockFetchJson((url, options) => {
    if (offline && url.endsWith('/notes')) throw Object.assign(new Error('network error'), { network: true });
    return server(url, options);
  });
  const send = () => element('composer').handlers.submit({ preventDefault() {} });
  element('noteInput').value = 'long draft';
  await send();
  assert.match(api.chatText(), /unreachable/);
  context.location = noteUrl('A'.repeat(43));
  await api.route();
  await settle();
  assert.match(api.chatText(), /long draft.*unreachable.*one-time secret/s);
  offline = false;
  const retried = button(element, /Try again/).click();
  await settle();
  api.cancelGate();
  upload.open();
  await retried;
  await new Promise(resolve => setTimeout(resolve, 3500));
  assert.match(api.chatText(), /one-time link/, '"not now" concerns the received note only');
  assert.equal(calls.filter(call => call.path === '/api/v1/notes').length, 1);
});

test('an upload that fails at once is reported in the chat only', async () => {
  const { api, element } = frontend();
  api.setApiPubKey(fixture.pubkey);
  api.prepareCreate();
  api.disableWarmup();
  api.mockFetchJson(async () => { throw Object.assign(new Error('network error'), { network: true }); });
  const unhandled = [];
  const listener = reason => unhandled.push(reason);
  process.on('unhandledRejection', listener);
  element('noteInput').value = 'secret';
  await element('composer').handlers.submit({ preventDefault() {} });
  process.off('unhandledRejection', listener);
  assert.deepEqual(unhandled, []);
  assert.match(api.chatText(), /unreachable/);
});

test('a cancelled or failed message is kept when another draft is in the composer', async () => {
  const { api, element } = frontend();
  api.setApiPubKey(fixture.pubkey);
  api.mockSolver();
  const challenge = deferred();
  const { server } = fakeServer({ hold: { 'scope=create': challenge.promise } });
  api.mockFetchJson(server);
  element('noteInput').value = 'first draft';
  const sending = element('composer').handlers.submit({ preventDefault() {} });
  await settle();
  element('noteInput').value = 'second draft';
  await connect(element, 'https://external.example|' + fixture.pubkey);
  challenge.open();
  await sending;
  assert.equal(element('noteInput').value, 'second draft');
  assert.match(api.chatText(), /first draft/, 'the unsent message stays in the chat');
  const retry = element('chatLog').querySelectorAll('button').find(btn => /Try again/.test(btn.textContent));
  // While something else is being sent, "try again" must not drop the message.
  const other = deferred();
  api.mockCreateNote(() => other.promise);
  const busy = api.sendNote({ text: 'other', files: [] });
  await retry.click();
  assert.match(api.chatText(), /first draft/);
  other.open({ nid: 'x', url: 'https://external.example/?p=x#k' });
  await busy;
});

test('the link names the server that took the note even when the server changes before it is shown', async () => {
  const { api, element } = frontend();
  api.setApiPubKey(fixture.pubkey);
  api.mockSolver();
  const { server } = fakeServer();
  api.mockFetchJson(async (url, options) => {
    const result = await server(url, options);
    if (new URL(url).pathname === '/api/v1/notes') setTimeout(() => connect(element, 'https://other.example|' + Buffer.alloc(32, 9).toString('base64url')), 1800);
    return result;
  });
  element('noteInput').value = 'secret';
  await element('composer').handlers.submit({ preventDefault() {} });
  assert.equal(element('serverHost').textContent, 'other.example', 'the server changed while the link was on its way');
  assert.match(api.chatText(), new RegExp('https://notes\\.example/\\?p=[\\w-]{22}&pin=' + fixture.pubkey));
});

test('a first visit through an unpinned link learns the key before it prepares the read', async () => {
  const { api, element, context } = frontend();
  const info = deferred();
  const { server, calls } = fakeServer({ hold: { '/info': info.promise } });
  api.mockFetchJson(server);
  api.mockSolver();
  context.location = new URL('https://notes.example/?p=' + Buffer.alloc(16, 7).toString('base64url') + '#' + Buffer.alloc(32, 8).toString('base64url'));
  await api.route();
  await settle();
  assert.deepEqual(calls.map(call => call.path), ['/info'], 'nothing signed is requested without a key');
  assert.notEqual(element('infoNotes').textContent, '7');
  info.open();
  await settle();
  assert.equal(api.currentPubkey(), fixture.pubkey);
  assert.equal(element('revealBtn').disabled, false);
  assert.equal(calls.filter(call => call.path === '/info').length, 2, 'the server info shown was verified with the learned key');
  assert.equal(element('infoNotes').textContent, '7');
});

test('opening the settings during the first contact does not lose its result', async () => {
  const { api, element, context } = frontend();
  const answers = [deferred(), deferred()];
  const { server } = fakeServer();
  let asked = 0;
  api.mockFetchJson(async (url, options) => {
    if (url.endsWith('/info') && !api.currentPubkey()) await answers[asked++].promise;
    return server(url, options);
  });
  api.mockSolver();
  context.location = noteUrl('A'.repeat(43));
  await api.route();
  await element('cogBtn').handlers.click();
  for (const answer of answers) {
    answer.open();
    await settle();
  }
  assert.equal(element('revealBtn').disabled, false);
});

test('a first message goes to the server that was chosen when it was sent, or nowhere', async () => {
  const { api, element } = frontend();
  const info = deferred();
  const { server, calls } = fakeServer({ hold: { '/info': info.promise } });
  api.mockFetchJson(server);
  api.mockSolver();
  const waiting = assert.rejects(api.createNote({ text: 'secret', ttl: 43200 }), err => err.cancelled === true);
  await connect(element, 'https://other.example|' + fixture.pubkey);
  info.open();
  await waiting;
  assert.ok(calls.every(call => call.path !== '/api/v1/notes'));

  const fresh = frontend();
  fresh.api.mockFetchJson(fakeServer().server);
  fresh.api.mockSolver();
  // Notes created during the first contact share its result.
  assert.equal((await Promise.all(['a', 'b'].map(text => fresh.api.createNote({ text, ttl: 43200 })))).length, 2);
});

test('links name their server when the page would pick another one', async () => {
  const config = { defaultApiUrl: 'https://remote.example' };
  const bare = noteUrl('A'.repeat(43)).href;
  assert.equal(frontend({ config }).api.parseSharedLink(bare).api, 'https://remote.example', 'pasted or opened, a link means the same');
  assert.equal(frontend().api.parseSharedLink(bare).api, 'https://notes.example');
  for (const [settings, server] of [[config, 'https://notes.example'], [config, 'https://remote.example'], [{}, 'https://notes.example']]) {
    const { api, element, context } = frontend({ config: settings });
    api.mockFetchJson(fakeServer().server);
    api.mockSolver();
    await connect(element, server + '|' + fixture.pubkey);
    const { url } = await api.createNote({ text: 'secret', ttl: 43200 });
    assert.equal(api.parseSharedLink(url).api, server);
    if (new URL(url).origin !== 'https://notes.example') continue; // opens the other server's own page
    const reader = frontend({ config: settings, href: url });
    reader.api.mockTrust({ fetchApiPubkey: async () => fixture.pubkey, warning: async () => true, pinned: async (api, key) => key });
    const { server: answers, calls } = fakeServer();
    reader.api.mockFetchJson(answers);
    await reader.api.route();
    await settle();
    assert.deepEqual([...new Set(calls.map(call => call.origin))], [server], JSON.stringify(settings));
    assert.equal(url.includes('api='), settings === config, 'the usual link stays short');
  }
});

test('a downloaded copy shows a second link for the same server', async () => {
  const { api, element } = frontend({ href: 'file:///home/me/website/index.html' });
  api.mockFetchJson(fakeServer().server);
  api.mockSolver();
  await connect(element, 'https://notes.example|' + fixture.pubkey);
  const links = await api.createNote({ text: 'secret', ttl: 43200 });
  await connect(element, 'https://other.example|' + fixture.pubkey);
  api.renderLinkReply(api.addMessage('bot'), links);
  const shown = element('chatLog').querySelectorAll('.link-text').map(node => node.textContent);
  assert.equal(shown.length, 2);
  assert.match(shown[0], /^https:\/\/notes\.example\/\?p=/);
  assert.match(shown[1], /^file:.*api=https%3A%2F%2Fnotes\.example%7C/);
});

test('plain HTTP is accepted only for the addresses that the page policy lets it reach', () => {
  const { api } = frontend();
  const policy = readFileSync('website/index.html', 'utf8').match(/connect-src ([^;"]+)/)[1];
  assert.deepEqual(policy.match(/http:\/\/[^\s:]+/g), ['http://localhost', 'http://127.0.0.1']);
  const accepts = server => { try { return !!api.parseSharedLink('https://notes.example/?p=' + 'A'.repeat(22) + '&api=' + encodeURIComponent(server) + '#' + 'A'.repeat(43)); } catch { return false; } };
  assert.deepEqual(['http://localhost:8080', 'http://127.0.0.1', 'https://[::1]', 'http://[::1]:8080', 'http://127.0.0.2', 'http://notes.example'].map(accepts),
    [true, true, true, false, false, false]);
});

test('a server named by a link is not contacted or used before the user accepts it', async () => {
  const { api, element, context } = frontend();
  const { server, calls } = fakeServer();
  api.mockFetchJson(server);
  api.mockSolver();
  api.saveTrustedApi('https://notes.example', fixture.pubkey);
  context.location = new URL('https://notes.example/?api=' + encodeURIComponent('https://evil.example') + '&p=' + Buffer.alloc(16, 7).toString('base64url') + '#' + Buffer.alloc(32, 8).toString('base64url'));
  const routing = api.route();
  await settle();
  assert.equal(element('serverHost').textContent, 'notes.example');
  await api.startComposeWarmup();
  await element('apiConfirmReject').handlers.click();
  await routing;
  await settle();
  assert.deepEqual([...new Set(calls.map(call => call.origin))], ['https://notes.example']);
  assert.ok(calls.every(call => !call.path.endsWith('/view') && !call.path.includes('scope=view')), 'the note is not looked up on another server');
  assert.match(api.chatText(), /was not trusted/);
});

test('refusing an unpinned server in a link keeps the saved server', async () => {
  const { api, element, context, storage } = frontend();
  const mine = Buffer.alloc(32, 9).toString('base64url');
  api.mockFetchJson(fakeServer({ pubkey: mine }).server);
  await connect(element, 'https://mine.example|' + mine);
  context.location = new URL('https://notes.example/?api=' + encodeURIComponent('https://evil.example'));
  const routing = api.route();
  await settle();
  await element('apiConfirmReject').handlers.click();
  await routing;
  assert.equal(storage.get('sn_api'), 'https://mine.example');
  assert.equal(element('serverHost').textContent, 'mine.example');
  assert.equal(api.currentPubkey(), mine);
});

test('switching away from an external server and back restores its own key', async () => {
  const { api, element } = frontend();
  const external = Buffer.alloc(32, 9).toString('base64url');
  api.saveTrustedApi('https://notes.example', fixture.pubkey);
  api.setApiPubKey(fixture.pubkey);
  let own;
  api.mockFetchJson(async (url, options) => {
    const isOwn = new URL(url).hostname === 'notes.example';
    if (isOwn) await own.promise;
    return fakeServer({ pubkey: isOwn ? fixture.pubkey : external }).server(url, options);
  });
  await connect(element, 'https://external.example|' + external);
  await settle();
  assert.equal(element('infoPubKey').textContent, external);
  own = deferred();
  await connect(element, 'https://notes.example');
  assert.equal(api.currentPubkey(), fixture.pubkey);
  assert.equal(element('infoPubKey').textContent, '—', 'nothing of the previous server stays in the panel');
  own.open();
  await settle();
  await connect(element, 'https://external.example');
  assert.equal(element('serverHost').textContent, 'external.example');
  assert.equal(api.currentPubkey(), external);
});

test('notes created at the same time never share a challenge', async () => {
  const { api } = frontend();
  api.setApiPubKey(fixture.pubkey);
  const { server, calls } = fakeServer();
  api.mockFetchJson(server);
  api.mockSolver();
  await api.startComposeWarmup();
  const links = await Promise.all(['a', 'b', 'c'].map(text => api.createNote({ text, ttl: 43200 })));
  assert.equal(new Set(calls.filter(call => call.body).map(call => call.body.challenge)).size, 3);
  assert.equal(links.length, 3);
});

test('a text keeps its byte order mark and may start with the envelope marker', async () => {
  const { api } = frontend();
  for (const text of ['\ufeffwith a mark', '\0SNF\x01 looks like an envelope', '\0SNF\x01']) {
    const { blob, keyB64 } = await api.encrypt(text);
    assert.deepEqual(JSON.parse(JSON.stringify(await api.decrypt(blob, keyB64))), { text, files: [] });
  }
  assert.ok(Buffer.from((await api.encrypt('\0SNF\x01')).blob, 'base64url').length > 28 + 5, 'also the bare marker is wrapped, as other clients expect');
  // The envelope counts against the limit that the server applies to a note without files.
  const plaintext = text => api.encrypt(text).then(({ blob }) => Buffer.from(blob, 'base64url').length - 28);
  assert.equal(await plaintext('\0SNF\x01' + 'a'.repeat(32768 - 5 - 40)), 32768);
  await assert.rejects(api.encrypt('\0SNF\x01' + 'a'.repeat(32768 - 5 - 39)), /exceeds/);
});

test('cancelling stops the proof-of-work worker and starts no fallback', async () => {
  const workers = [];
  class Worker { constructor() { workers.push(this); } addEventListener() {} postMessage() {} terminate() { this.terminated = true; } }
  const { api } = frontend({ globals: { Worker, SecNoteArgon2: { argon2id() { throw new Error('fallback started'); }, releaseMemory() {} } } });
  const solving = api.solvePoW({ challenge: Buffer.alloc(24, 1).toString('base64url'), payloadHash: new Uint8Array(32), bits: 1, rounds: 1, params: POW.params, expiresAt: Date.now() / 1000 + 60 });
  api.clearPowCache();
  await assert.rejects(solving, err => err.cancelled === true);
  assert.equal(workers.length, 1);
  assert.equal(workers[0].terminated, true);
});

test('a changed key of this site is offered to the user and never trusted silently', async () => {
  const replacement = Buffer.alloc(32, 9).toString('base64url');
  for (const accept of [false, true]) {
    const { api, element } = frontend();
    api.saveTrustedApi('https://notes.example', fixture.pubkey);
    api.setApiPubKey(fixture.pubkey);
    const { server } = fakeServer({ pubkey: replacement });
    let offline = 0;
    api.mockFetchJson(async (url, options) => {
      const key = 'verifyPubkeyB64' in options ? options.verifyPubkeyB64 : api.currentPubkey();
      if (!key && offline-- > 0) throw Object.assign(new Error('network error'), { network: true });
      if (key && key !== replacement) throw Object.assign(new Error('response signature invalid'), { code: 'bad_signature' });
      return server(url, options);
    });
    for (const id of ['oApiTrust', 'oApiConfirm']) element(id).classList.add('hidden');
    // An open tab notices it with the regular health check; one lost answer must not use up the question.
    offline = 1;
    await api.checkHealth();
    await settle();
    assert.equal(element('oApiTrust').classList.contains('hidden'), true);
    await api.checkHealth();
    await settle();
    assert.equal(element('apiTrustStatus').textContent, 'Public key differs from the key trusted before.');
    assert.equal(api.currentPubkey(), fixture.pubkey);
    await element(accept ? 'apiTrustAccept' : 'apiTrustReject').handlers.click();
    await settle();
    assert.equal(api.currentPubkey(), accept ? replacement : fixture.pubkey);
    assert.equal(api.getTrustedPubkey('https://notes.example'), accept ? replacement : fixture.pubkey);
    assert.equal(element('healthLbl').textContent, accept ? 'online' : 'offline');
  }
});

test('an unsigned overload answer is reported as a busy server, not as tampering', async () => {
  for (const [status, message] of [[503, /server is busy/], [429, /Too many requests/], [413, /too large/], [408, /unreachable/]]) {
    const { api, element } = frontend({ fetchImpl: async () => new Response('{"error":{"message":"<injected>"}}', { status }) });
    api.setApiPubKey(fixture.pubkey);
    api.mockSolver();
    element('noteInput').value = 'secret';
    await element('composer').handlers.submit({ preventDefault() {} });
    assert.match(api.chatText(), message);
    assert.doesNotMatch(api.chatText(), /injected|signature/);
  }
});

test('a first visitor who sends at once waits for the key instead of being told that signing is off', async () => {
  const { api, element } = frontend();
  const info = deferred();
  const { server, calls } = fakeServer({ hold: { '/info': info.promise } });
  api.mockFetchJson(server);
  api.mockSolver();
  element('oNoPubkey').classList.add('hidden');
  element('noteInput').value = 'quick';
  const sending = element('composer').handlers.submit({ preventDefault() {} });
  await settle();
  assert.deepEqual([...new Set(calls.map(call => call.path))], ['/info']);
  info.open();
  await sending;
  assert.match(api.chatText(), /one-time link/);
  assert.equal(element('oNoPubkey').classList.contains('hidden'), true);
});

test('changing the server while a note waits never sends its token to the new server', async () => {
  const { api, element, context } = frontend();
  const { server, calls } = fakeServer();
  api.mockFetchJson(server);
  api.mockSolver();
  api.saveTrustedApi('https://notes.example', fixture.pubkey);
  context.location = new URL('https://notes.example/?p=' + Buffer.alloc(16, 7).toString('base64url') + '#' + Buffer.alloc(32, 8).toString('base64url'));
  await api.route();
  await settle();
  const reveal = element('revealBtn');
  await connect(element, 'https://other.example|' + fixture.pubkey);
  await settle();
  assert.equal(api.isGateVisible(), false);
  await reveal.click();
  assert.ok(calls.every(call => !call.path.endsWith('/view')));
  assert.match(api.chatText(), /stays sealed/);
});

test('an accepted server that does not answer is called unreachable or busy, not unsigned', async () => {
  for (const [fetchImpl, message] of [[async () => { throw new TypeError('offline'); }, /unreachable/], [async () => new Response('', { status: 503 }), /server is busy/]]) {
    const { api, element } = frontend({ fetchImpl });
    element('oNoPubkey').classList.add('hidden');
    const connecting = connect(element, 'https://down.example');
    await settle();
    await element('apiConfirmAccept').handlers.click();
    await connecting;
    assert.match(api.chatText(), message);
    assert.equal(element('oNoPubkey').classList.contains('hidden'), true);
  }
});

test('QR codes of long links match output that was decoded with an independent reader', () => {
  const node = tag => ({ tag, attrs: {}, nodes: [], setAttribute(name, value) { this.attrs[name] = value; }, appendChild(child) { this.nodes.push(child); } });
  const context = { document: { createElementNS: (ns, tag) => node(tag) } };
  vm.runInNewContext(readFileSync('website/qrcode.min.js', 'utf8') + ';this.QRCode = QRCode;', context);
  // [link length, modules per side, SHA-256 of the drawn path]; versions 7, 14, 16 and 20
  for (const [length, size, digest] of [[120, 47, '5394f45ebef8a135e85d275b2193012d15416645ddcc0b6838f5729af814e4a7'],
    [340, 75, 'fa84a506343ebcbde20664f002268a4eda28023bb487af6c39ef1b2335b5fb75'],
    [470, 87, '6130b0bcc959b8d3555e4ac1bafdeef37c63d80fffc96620ea27a941659a8a17'],
    [700, 103, '251e84fe0023413e7fdcbcab5f2d60c6b5f7a753b2698d461dc26a8d7075c249']]) {
    const svg = context.QRCode({ msg: ('https://notes.example/?p=' + 'aB3-'.repeat(200)).slice(0, length), dim: 168, pad: 1, ecl: 'M' });
    assert.equal(svg.attrs.viewBox, `0 0 ${size} ${size}`);
    assert.equal(createHash('sha256').update(svg.nodes[0].attrs.d).digest('hex'), digest, length + ' characters');
  }
});

test('closing a read note removes plaintext from the DOM', () => {
  const { api } = frontend();
  const opened = api.renderNote({ text: 'sensitive text', files: [{ name: 'a.txt', type: 'text/plain', size: 3, data: new Uint8Array([1, 2, 3]) }] });
  assert.match(api.chatText(), /sensitive text/);
  const data = opened.note.files[0].data;
  api.burnNote(opened);
  assert.doesNotMatch(api.chatText(), /sensitive text|a\.txt/);
  assert.deepEqual([...data], [0, 0, 0], 'decrypted file bytes are zeroed');
});

test('canceling a trust dialog removes its handlers and prevents a late click from trusting the key', async () => {
  const { api, element } = frontend();
  const controller = new AbortController();
  const url = 'https://external.example';
  const pending = api.showApiTrustModal({ url, pubkey: fixture.pubkey, signal: controller.signal });
  assert.equal(element('apiTrustAccept').listenerCount('click'), 1);
  controller.abort();
  assert.equal(await pending, false);
  assert.equal(element('apiTrustAccept').listenerCount('click'), 0);
  await element('apiTrustAccept').handlers.click();
  assert.equal(api.getTrustedPubkey(url), null);
  assert.equal(api.currentPubkey(), null);
});

test('a slow previous navigation cannot replace the current note or signing key', async () => {
  const { api, context } = frontend();
  api.disableRoutingNetwork();
  const oldUrl = 'https://old.example';
  const oldKey = Buffer.alloc(32, 8).toString('base64url');
  api.saveTrustedApi(oldUrl, oldKey);
  api.saveTrustedApi('https://notes.example', fixture.pubkey);
  let complete, started;
  const began = new Promise(resolve => { started = resolve; });
  api.mockTrust({
    fetchApiPubkey: () => { started(); return new Promise(resolve => { complete = resolve; }); },
    warning: () => { throw new Error('canceled lookup must not open another dialog'); },
    pinned: () => { throw new Error('unexpected pinned dialog'); },
  });
  const oldNid = Buffer.alloc(16, 1).toString('base64url');
  const currentNid = Buffer.alloc(16, 2).toString('base64url');
  const currentKey = Buffer.alloc(32, 3).toString('base64url');
  context.location = new URL('https://notes.example/?api=' + encodeURIComponent(oldUrl) + '&p=' + oldNid + '#' + oldKey);
  const previous = api.route();
  await began;
  context.location = new URL('https://notes.example/?api=https%3A%2F%2Fnotes.example&p=' + currentNid + '#' + currentKey);
  await api.route();
  complete(oldKey);
  await previous;
  assert.equal(api.currentNote().nid, currentNid);
  assert.equal(api.currentNote().key, currentKey);
  assert.equal(api.currentPubkey(), fixture.pubkey);
  assert.equal(api.isGateVisible(), true);
});

test('navigating away closes the previous endpoint confirmation without trusting that endpoint', async () => {
  const { api, context, element } = frontend();
  api.disableRoutingNetwork();
  api.saveTrustedApi('https://notes.example', fixture.pubkey);
  context.location = new URL('https://notes.example/?api=https%3A%2F%2Funtrusted.example');
  const previous = api.route();
  assert.equal(element('apiConfirmAccept').listenerCount('click'), 1);
  const nid = Buffer.alloc(16, 4).toString('base64url');
  context.location = new URL('https://notes.example/?api=https%3A%2F%2Fnotes.example&p=' + nid + '#' + fixture.pubkey);
  await api.route();
  await previous;
  assert.equal(element('apiConfirmAccept').listenerCount('click'), 0);
  assert.equal(element('oApiConfirm').classList.contains('hidden'), true);
  await element('apiConfirmAccept').handlers.click();
  assert.equal(api.getTrustedPubkey('https://untrusted.example'), null);
  assert.equal(api.currentNote().nid, nid);
  assert.equal(api.currentPubkey(), fixture.pubkey);
});

test('leaving a sealed note drops its key and prompt but nothing that exists only in the chat', async () => {
  const { api, element, context } = frontend();
  api.disableRoutingNetwork();
  api.renderNote({ text: 'only copy', files: [] });
  api.renderLinkReply(api.addMessage('bot'), { url: 'https://notes.example/?p=x#secret-key' });
  context.location = noteUrl('A'.repeat(43));
  await api.route();
  assert.match(api.chatText(), /only copy.*#secret-key.*one-time secret/s);
  context.location = new URL('https://notes.example/');
  await api.route();
  assert.match(api.chatText(), /only copy.*#secret-key/s);
  assert.doesNotMatch(api.chatText(), /one-time secret/);
  assert.equal(api.currentKey(), '');
  element('noteInput').value = '/clear';
  await element('composer').handlers.submit({ preventDefault() {} });
  assert.equal(api.chatText(), '');
});

test('an external cancellation aborts an API fetch while its body is pending', async () => {
  const { api, context } = frontend();
  const controller = new AbortController();
  let began;
  const started = new Promise(resolve => { began = resolve; });
  context.fetch = async (url, options) => {
    began();
    return new Response(new ReadableStream({
      start(stream) {
        options.signal.addEventListener('abort', () => {
          stream.error(Object.assign(new Error('aborted'), { name: 'AbortError' }));
        });
      },
    }));
  };
  const pending = api.fetchJson('https://notes.example/info', { allowUnsigned: true, signal: controller.signal });
  await started;
  controller.abort();
  await assert.rejects(pending, /timed out/);
});

test('trust storage tolerates invalid JSON shapes and base64 decoding requires canonical values', () => {
  const { api, storage } = frontend();
  for (const value of ['null', '[]', '42']) {
    storage.set('sn_trusted', value);
    api.saveTrustedApi('https://notes.example', fixture.pubkey);
    assert.equal(api.getTrustedPubkey('https://notes.example'), fixture.pubkey);
  }
  assert.throws(() => api.fromb64u('Zh', 1), /canonical/);
});

test('settings panel renders the signed instance passport without trusting malformed values', () => {
  const { api, element } = frontend();
  api.updateServerInfo({ ok: true, notes: 3, ram_usage: '1 mb', pubkey: 'k', max_file_bytes: 10 * 1024 * 1024, passport: {
    version: '0.1.0', started_at: 1700000000, uptime_secs: 93784,
    binary_sha256: 'ab'.repeat(32),
    ram_only: { dumpable: false, core_dump_limit_zero: true, memory_locked: false,
      memory_lock_detail: 'RLIMIT_MEMLOCK is finite', swap_present: false, zeroize_on_drop: true },
  } });
  assert.equal(element('infoUptime').textContent, '1d 2h');
  assert.equal(element('infoRamOnly').textContent, 'dumpable:no · coredump:off · mlock:no · swap:no · zeroize:yes');
  assert.equal(element('infoRamOnly').title, 'RLIMIT_MEMLOCK is finite');
  assert.equal(element('infoBinary').textContent, 'sha256:' + 'ab'.repeat(32) + ' · v0.1.0');
  assert.equal(element('infoFiles').textContent, 'up to 10 MB');

  // Non-hex digests, missing flags and absent passports degrade to placeholders.
  api.updateServerInfo({ ok: true, max_file_bytes: 0, passport: { binary_sha256: '<script>', ram_only: { dumpable: 'maybe' }, uptime_secs: -5 } });
  assert.equal(element('infoBinary').textContent, '—');
  assert.equal(element('infoUptime').textContent, '—');
  assert.equal(element('infoRamOnly').textContent, 'dumpable:? · coredump:? · mlock:? · swap:? · zeroize:?');
  assert.equal(element('infoFiles').textContent, 'disabled');
  api.updateServerInfo({ ok: true, notes: 0, ram_usage: '0 mb' });
  assert.equal(element('infoRamOnly').textContent, '—');
  assert.equal(element('infoUptime').textContent, '—');
});

test('settings show the current server as one card and open the address form on demand', async () => {
  const { api, element } = frontend();
  api.setApiPubKey(fixture.pubkey);
  api.disableWarmup();
  await element('cogBtn').handlers.click();
  assert.equal(element('oSettings').classList.contains('hidden'), false);
  assert.equal(element('serverHost').textContent, 'notes.example');
  assert.equal(element('serverBadge').textContent, 'this site');
  assert.match(element('serverMeta').textContent, /6kpsY-…G0iw/, 'a short signing-key fingerprint is shown');
  assert.equal(element('defaultBtn').hidden, true, '"use this site" is hidden when already on this site');
  assert.equal(element('serverForm').hidden, true, 'the address form is closed by default');
  await element('changeServerBtn').handlers.click();
  assert.equal(element('serverForm').hidden, false);
  assert.equal(element('changeServerBtn').getAttribute('aria-expanded'), 'true');
  assert.equal(element('apiInp').value, 'https://notes.example');
  await element('cancelSettings').handlers.click();
  assert.equal(element('serverForm').hidden, true);
  element('apiInp').value = 'https://external.example|' + fixture.pubkey;
  await element('saveSettings').handlers.click();
  assert.equal(element('serverHost').textContent, 'external.example');
  assert.equal(element('serverBadge').textContent, 'external');
  assert.equal(element('defaultBtn').hidden, false);
  assert.equal(element('serverForm').hidden, true, 'connecting closes the form');
});

// The frontend must work wherever it is served: a domain root, a subdomain, or a path such as /notes/.
const DEPLOYMENTS = ['https://domain.test/', 'https://sub.domain.test/', 'https://domain.test/notes/', 'https://sub.domain.test/notes/'];

function serviceWorker(base, { offline = false } = {}) {
  const events = {}, fetched = [], cached = new Map();
  const cache = {
    addAll: async urls => urls.forEach(u => cached.set(u, 'shell')),
    put: async (key) => cached.set(key, 'fetched'),
    match: async key => (cached.has(key) ? new Response('cached ' + key) : undefined),
  };
  const location = new URL('sw.js', base);
  const context = {
    self: { location, addEventListener: (name, fn) => { events[name] = fn; }, skipWaiting() {}, clients: { claim() {} } },
    URL, Response, caches: { open: async () => cache, keys: async () => [], delete: async () => true },
    fetch: async (request) => {
      fetched.push(typeof request === 'string' ? request : request.url);
      if (offline) throw new TypeError('offline');
      return new Response('public asset');
    },
  };
  vm.runInNewContext(readFileSync('website/sw.js', 'utf8'), context);
  async function install() {
    let done; events.install({ waitUntil: promise => { done = promise; } }); await done;
  }
  async function request(url, mode = 'no-cors', cache = 'default') {
    const waits = []; let result;
    events.fetch({ request: { url, method: 'GET', mode, cache },
      respondWith: promise => { result = promise; }, waitUntil: promise => waits.push(promise) });
    const response = await result; await Promise.all(waits);
    return response;
  }
  return { install, request, fetched, cached };
}

for (const base of DEPLOYMENTS) {
  test(`service worker at ${base} caches its own shell and bypasses API, notes and other paths`, async () => {
    const origin = new URL(base).origin;
    const sw = serviceWorker(base);
    await sw.install();
    const shell = [...sw.cached.keys()];
    assert.ok(shell.includes(base) && shell.includes(base + 'app.js') && shell.includes(base + 'argon2.js'), 'the shell is cached under the page directory');
    const languages = readdirSync('website/langs').map(name => base + 'langs/' + name);
    assert.deepEqual(shell.filter(url => url.includes('/langs/')).sort(), languages.sort(), 'every language works offline after the first visit');
    assert.ok(shell.every(url => url.startsWith(base)), 'nothing outside the page directory is cached: ' + shell.join(' '));
    sw.cached.clear();

    await sw.request(base + '?p=secret-note-id&pin=public-key', 'navigate');
    assert.deepEqual(sw.fetched, [base], 'a note link is fetched and cached without its query');
    await sw.request(base + 'index.html?p=other-note');
    assert.deepEqual([...sw.cached.keys()], [base], 'index.html shares the directory cache entry');

    for (const passthrough of [origin + '/info', origin + '/api/v1/init?scope=create', base + 'private?token=secret',
      'https://elsewhere.test/app.js', ...(base === origin + '/' ? [] : [origin + '/app.js'])]) {
      await sw.request(passthrough);
    }
    assert.deepEqual([...sw.cached.keys()], [base], 'API calls, unknown paths and other directories are never cached');

    // The page asks for them exactly like this; "no-store" would bypass the worker.
    const mode = /fetch\('langs\/'.*cache: '([a-z-]+)'/.exec(readFileSync('website/app.js', 'utf8'))[1];
    await sw.request(base + 'langs/ru.json', 'cors', mode);
    assert.ok(sw.cached.has(base + 'langs/ru.json'), 'language files are cached under the page directory');
  });

  test(`service worker at ${base} serves the cached page when offline`, async () => {
    const sw = serviceWorker(base, { offline: true });
    await sw.install();
    const page = await sw.request(base + '?p=note#key', 'navigate');
    assert.equal(await page.text(), 'cached ' + base);
    const script = await sw.request(base + 'app.js');
    assert.equal(await script.text(), 'cached ' + base + 'app.js');
  });

  test(`a link created at ${base} with the API on the same origin opens that same page`, async () => {
    const { api, element } = frontend({ href: base });
    api.setApiPubKey(fixture.pubkey);
    api.prepareCreate();
    api.disableWarmup();
    const nid = Buffer.alloc(16, 2).toString('base64url');
    api.mockFetchJson(async () => ({ response: { ok: true }, body: { ok: true, nid } }));
    element('noteInput').value = 'path check';
    await element('composer').handlers.submit({ preventDefault() {} });
    const escaped = base.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
    assert.match(api.chatText(), new RegExp(escaped + '\\?p=' + nid + '&pin=' + fixture.pubkey + '#[A-Za-z0-9_-]{43}'));
  });
}

test('a link for an external API opens that server, not this page path', async () => {
  const { api, element } = frontend({ href: 'https://domain.test/notes/' });
  element('apiInp').value = 'https://api.other.test|' + fixture.pubkey;
  await element('saveSettings').handlers.click();
  api.prepareCreate();
  api.disableWarmup();
  const nid = Buffer.alloc(16, 3).toString('base64url');
  api.mockFetchJson(async () => ({ response: { ok: true }, body: { ok: true, nid } }));
  element('noteInput').value = 'external';
  await element('composer').handlers.submit({ preventDefault() {} });
  assert.match(api.chatText(), new RegExp('https://api\\.other\\.test/\\?p=' + nid + '&pin=' + fixture.pubkey + '#'));
});

test('the WebMCP tool is off by default and registers with registerTool or the older provideContext', async () => {
  const calls = [];
  const modern = { registerTool: async (tool) => { calls.push(tool); } };
  assert.equal(frontend().api.registerAgentTools(modern), false);
  assert.equal(calls.length, 0);

  const { api } = frontend({ config: { enableModelContextTools: true } });
  assert.equal(api.registerAgentTools(undefined), false);
  assert.equal(api.registerAgentTools(modern), true);
  const legacy = [];
  assert.equal(api.registerAgentTools({ provideContext: ({ tools }) => legacy.push(...tools) }), true);
  assert.deepEqual([calls[0].name, legacy[0].name], ['create_encrypted_note', 'create_encrypted_note']);
  assert.equal(calls[0].annotations.readOnlyHint, false);

  const tool = calls[0];
  api.mockCreateNote(async ({ text, ttl }) => ({ nid: 'n' + text.length + '_' + ttl, url: 'https://notes.example/?p=n6#key' }));
  const out = await tool.execute({ text: 'secret', ttl: 43200 });
  assert.equal(out.note_id, 'n6_43200');
  assert.equal(out.expires_in_hours, 12);
  assert.equal(out.link, 'https://notes.example/?p=n6#key');
  // failures reject (WebMCP turns a rejection into a tool error); a resolved { error } would read as success
  await assert.rejects(tool.execute({ text: '  ' }), /text is required/);
  await assert.rejects(tool.execute({ text: 'x', ttl: 60 }), /ttl must be/);
  await assert.rejects(tool.execute({ text: 'x'.repeat(40000) }), /exceeds/);
});

test('the page, manifest and service worker registration use only relative paths', () => {
  const html = readFileSync('website/index.html', 'utf8');
  const absolute = [...html.matchAll(/\b(?:src|href|content|action)="(\/(?!\/)[^"]*)"/g)].map(m => m[1]);
  assert.deepEqual(absolute, [], 'root-relative URLs break a frontend served under a path');
  assert.match(html, /<meta name="mobile-web-app-capable" content="yes">/);
  const manifest = JSON.parse(readFileSync('website/manifest.json', 'utf8'));
  const urls = [manifest.start_url, manifest.scope, ...manifest.icons.map(i => i.src), ...manifest.shortcuts.map(s => s.url)];
  assert.ok(urls.every(u => !u.startsWith('/')), 'manifest URLs are relative: ' + urls.join(' '));
  const register = readFileSync('website/sw-register.js', 'utf8');
  assert.match(register, /register\('sw\.js'\)/);
  assert.doesNotMatch(readFileSync('website/sw.js', 'utf8'), /['"]\/(?:app|styles|argon2|langs|index)/, 'the worker shell is relative');
});

test('certificate setup creates a private env file and safely preserves existing values', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'secnote-setup-'));
  try {
    const put = (folder, { cert, key }) => {
      mkdirSync(folder, { recursive: true });
      writeFileSync(join(folder, 'fullchain.pem'), cert);
      writeFileSync(join(folder, 'privkey.pem'), key);
    };
    const real = certificate('Test CA'), staging = certificate("(STAGING) Let's Encrypt");
    const certificates = join(directory, 'certs&backup|local');
    put(join(certificates, 'example.test'), real);
    const envFile = join(directory, '.env');
    const env = { ...process.env, ENV_FILE: envFile, LETSENCRYPT_DIR: certificates };
    delete env.SIGNING_KEY;
    delete env.LETSENCRYPT_STAGING;
    const run = extra => spawnSync('bash', [resolve('scripts/1click.sh'), 'example.test', 'admin@example.test'], { env: { ...env, ...extra }, encoding: 'utf8' });
    function setup() {
      const result = run();
      assert.equal(result.status, 0, result.stdout + result.stderr);
      return result.stdout;
    }
    // The first run stores a signing seed, never shows it, and later runs keep it.
    const output = setup();
    assert.equal(statSync(envFile).mode & 0o777, 0o600);
    assert.ok(readFileSync(envFile, 'utf8').includes('PUBLIC_HOST=example.test'));
    const seed = readFileSync(envFile, 'utf8').match(/^SIGNING_KEY=(.*)$/m)[1];
    assert.equal(Buffer.from(seed, 'base64url').length, 32);
    assert.equal(Buffer.from(seed, 'base64url').toString('base64url'), seed);
    assert.ok(!output.includes(seed));
    setup();
    assert.equal(readFileSync(envFile, 'utf8').match(/^SIGNING_KEY=.*$/mg).join(), 'SIGNING_KEY=' + seed);

    writeFileSync(envFile, 'SIGNING_KEY=test-only-placeholder\nTLS_CERT_PATH=old\nTLS_KEY_PATH=old');
    setup();
    const contents = readFileSync(envFile, 'utf8');
    assert.equal(contents.match(/SIGNING_KEY=.*/g).join(), 'SIGNING_KEY=test-only-placeholder');
    assert.ok(contents.includes('TLS_CERT_PATH=' + join(certificates, 'example.test/fullchain.pem')));
    assert.ok(contents.includes('TLS_KEY_PATH=' + join(certificates, 'example.test/privkey.pem')));
    // The public port an operator added survives a rerun; another host does not.
    for (const [before, after] of [['example.test:443', 'example.test:443'], ['old.test:443', 'example.test'], ['"Example.test:443" # public', '"Example.test:443" # public']]) {
      writeFileSync(envFile, 'SIGNING_KEY=test-only-placeholder\nPUBLIC_HOST=' + before + '\n');
      setup();
      assert.equal(readFileSync(envFile, 'utf8').match(/^PUBLIC_HOST=.*$/mg).join(), 'PUBLIC_HOST=' + after);
    }
    // The file is read as the server reads it: quotes, comments and "export" are not part of a value.
    for (const empty of ['SIGNING_KEY=', 'SIGNING_KEY=""', 'SIGNING_KEY=" "', "SIGNING_KEY=''", 'export SIGNING_KEY = # later']) {
      writeFileSync(envFile, empty + '\nexport TLS_KEY_PATH="old"\n');
      setup();
      const lines = readFileSync(envFile, 'utf8').trim().split('\n');
      assert.match(lines[0], /^SIGNING_KEY=[\w-]{43}$/, empty);
      assert.equal(lines[1], 'TLS_KEY_PATH=' + join(certificates, 'example.test/privkey.pem'), 'the first assignment is the one that counts');
    }
    writeFileSync(envFile, 'SIGNING_KEY=\nSIGNING_KEY=unused-older-one\n');
    setup();
    assert.match(readFileSync(envFile, 'utf8'), /^SIGNING_KEY=[\w-]{43}\nSIGNING_KEY=unused-older-one\n/);
    for (const kept of ['SIGNING_KEY="test-only"', "export SIGNING_KEY='test-only'"]) {
      writeFileSync(envFile, kept + '\n');
      setup();
      assert.equal(readFileSync(envFile, 'utf8').match(/^.*SIGNING_KEY.*$/mg).join(), kept);
    }
    // A key that could not be made is not reported as stored.
    const broken = join(directory, 'broken');
    mkdirSync(broken);
    writeFileSync(join(broken, 'base64'), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
    writeFileSync(envFile, 'SIGNING_KEY=\n');
    const keyless = run({ PATH: broken + ':' + process.env.PATH });
    assert.equal(keyless.status, 1);
    assert.match(keyless.stdout, /Could not generate a signing key/);
    assert.doesNotMatch(keyless.stdout, /was stored/);
    const symlink = join(directory, 'linked.env');
    symlinkSync(envFile, symlink);
    const rejected = run({ ENV_FILE: symlink });
    assert.equal(rejected.status, 1);
    assert.match(rejected.stdout, /symlink/);

    // A test certificate is not good enough for production, and .env is written only after
    // certbot delivered a usable pair to the directory the script will point at.
    put(join(certificates, 'example.test'), staging);
    assert.equal(run({ LETSENCRYPT_STAGING: '1' }).status, 0);
    for (const unusable of [staging, certificate('Test CA', { host: 'other.test' }), { ...real, key: staging.key }, { ...real, key: 'test key' }]) {
      put(join(certificates, 'example.test'), unusable);
      const misplaced = run();
      assert.equal(misplaced.status, 1);
      assert.match(misplaced.stdout, /directory named live/);
    }
    await t.test('certbot is run for the right directory, and .env waits for its result', { skip: process.getuid() !== 0 && 'the script asks for root' }, () => {
      const live = join(directory, 'acme/live'), bin = join(directory, 'bin');
      mkdirSync(bin);
      writeFileSync(join(bin, 'certbot'), `#!/usr/bin/env bash
printf '%s\\n' "$*" >> "$HARNESS_LOG"
if [[ -n "\${ISSUED:-}" ]]; then mkdir -p "${live}/example.test"; cp "$ISSUED"/* "${live}/example.test/"; fi
`, { mode: 0o755 });
      const log = join(directory, 'certbot.log'), issued = join(directory, 'issued');
      put(issued, real);
      const acme = { LETSENCRYPT_DIR: live, HARNESS_LOG: log, PATH: bin + ':' + process.env.PATH };
      const before = readFileSync(envFile, 'utf8');
      assert.equal(run(acme).status, 1);
      assert.equal(readFileSync(envFile, 'utf8'), before);
      assert.equal(run({ ...acme, ISSUED: issued }).status, 0);
      assert.ok(readFileSync(envFile, 'utf8').includes('TLS_CERT_PATH=' + join(live, 'example.test/fullchain.pem')));
      assert.ok(readFileSync(log, 'utf8').includes('--config-dir ' + join(directory, 'acme') + ' '));
      put(join(live, 'example.test'), staging);
      assert.equal(run({ ...acme, ISSUED: issued }).status, 0);
      assert.match(readFileSync(log, 'utf8').trim().split('\n').at(-1), /--force-renewal$/);
    });
  } finally { rmSync(directory, { recursive: true, force: true }); }
});
