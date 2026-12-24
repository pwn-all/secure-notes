'use strict';
// Throwaway self-signed certificates with their keys, as { cert, key }.
const { execFileSync } = require('node:child_process');
const { mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');

function certificate(issuer, { expired = false, host = 'example.test' } = {}) {
  const directory = mkdtempSync(join(tmpdir(), 'secnote-certificate-'));
  const file = name => join(directory, name);
  try {
    writeFileSync(file('ca.cnf'), `[ca]\ndefault_ca = own\n[own]\ndatabase = ${file('index')}\nnew_certs_dir = ${directory}\n` +
      'rand_serial = yes\ndefault_md = sha256\npolicy = names\n[names]\norganizationName = supplied\ncommonName = supplied\n');
    writeFileSync(file('index'), '');
    const openssl = (...args) => execFileSync('openssl', args, { stdio: 'ignore' });
    openssl('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', file('key'), '-out', file('request'),
      '-subj', `/O=${issuer}/CN=${host}`);
    // `openssl ca` is the one command that takes dates in the past in every version.
    openssl('ca', '-batch', '-notext', '-selfsign', '-config', file('ca.cnf'), '-keyfile', file('key'), '-in', file('request'), '-out', file('cert'),
      ...(expired ? ['-startdate', '20200101000000Z', '-enddate', '20200102000000Z'] : ['-days', '30']));
    return { cert: readFileSync(file('cert'), 'utf8'), key: readFileSync(file('key'), 'utf8') };
  } finally { rmSync(directory, { recursive: true, force: true }); }
}

module.exports = { certificate };
