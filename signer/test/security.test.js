// Regresi audit GPT: file key/state signer, dataPrefix, conduit,
// host privat. Offline, kunci mainan, folder tmp.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs'), os = require('os'), path = require('path');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'signer-test-'));
process.env.WALLET_APPROVAL_DIR = path.join(tmp, 'approvals');
process.env.AGENT_WALLET_AUTO_POLICY = path.join(tmp, 'auto-policy.json');
process.env.AGENT_WALLET_WC_STORAGE = path.join(tmp, 'wc-storage.json');
process.env.AGENT_WALLET_WC_REGISTRY = path.join(tmp, 'wc-registry.json');

const secureFile = require('../secure-file');
const gate = require('../gate');
const autoPolicy = require('../auto-policy');
const wcstore = require('../wc-storage');
const validate = require('../validate');

function write(file, content, mode) {
  fs.writeFileSync(file, content, { mode });
  fs.chmodSync(file, mode);
  return file;
}

test('readSecretFile: valid 600 lolos, longgar/symlink/dir/tidak ada ditolak', () => {
  const key = write(path.join(tmp, 'evm.key'), '0x' + '11'.repeat(32), 0o600);
  assert.match(secureFile.readSecretFile(key, 'key'), /^0x1111/);
  const loose = write(path.join(tmp, 'loose.key'), 'x', 0o644);
  assert.throws(() => secureFile.readSecretFile(loose, 'key'), /600/);
  const ro = write(path.join(tmp, 'ro.key'), 'x', 0o400);
  assert.throws(() => secureFile.readSecretFile(ro, 'key'), /persis 600/);
  const link = path.join(tmp, 'link.key');
  fs.symlinkSync(key, link);
  assert.throws(() => secureFile.readSecretFile(link, 'key'), /symlink/);
  assert.throws(() => secureFile.readSecretFile(tmp, 'key'), /reguler|symlink/);
  assert.throws(() => secureFile.readSecretFile(path.join(tmp, 'nope'), 'key'),
    e => e.code === 'ENOENT');
});

test('writePrivateFileAtomic: 600, symlink tmp tidak diikuti', () => {
  const f = path.join(tmp, 'state.json');
  secureFile.writePrivateFileAtomic(f, '{"a":1}', 'state');
  assert.equal(fs.readFileSync(f, 'utf8'), '{"a":1}');
  assert.equal(fs.statSync(f).mode & 0o777, 0o600);
  secureFile.writePrivateFileAtomic(f, '{"a":2}', 'state');
  assert.equal(secureFile.readPrivateFile(f, 'state'), '{"a":2}');
});

test('wc-storage: korup/longgar/symlink fail closed, registry korup throw', () => {
  const f = path.join(tmp, 'store.json');
  write(f, 'bukan json', 0o600);
  assert.throws(() => new wcstore.FileKeyValueStorage(f), /korup/);
  write(f, '{}', 0o644);
  assert.throws(() => new wcstore.FileKeyValueStorage(f), /600/);
  const link = path.join(tmp, 'store-link.json');
  fs.symlinkSync(f, link);
  assert.throws(() => new wcstore.FileKeyValueStorage(link), /symlink/);
  write(f, '{"k":"v"}', 0o600);
  const s = new wcstore.FileKeyValueStorage(f);
  assert.equal(s.data.k, 'v');
  write(process.env.AGENT_WALLET_WC_REGISTRY, 'rusak', 0o600);
  assert.throws(() => wcstore.loadRegistry(), /korup/);
  fs.unlinkSync(process.env.AGENT_WALLET_WC_REGISTRY);
  assert.deepEqual(wcstore.loadRegistry(), {});
});

const NFT = '0x' + '11'.repeat(20);
const word = h => h.replace(/^0x/, '').padStart(64, '0');
function approvalTx(data) {
  return { to: NFT, data, value: 0, gas: 100000, maxFeePerGas: 1000000000 };
}
function writeApproval(obj) {
  gate.ensureDir();
  write(path.join(gate.DIR, 'approve.json'), JSON.stringify({
    origin: 'https://opensea.io', chainId: 8453, to: NFT, value: 0,
    maxGas: 200000, maxFeePerGas: 2000000000,
    maxTotalFee: '400000000000000', expiresAt: Date.now() + 60000,
    ...obj }), 0o600);
}

test('gate: calldata exact lolos, trailing beda dan dataPrefix ditolak', () => {
  const data = '0x161ac21f' + word(NFT) + word('0x' + '22'.repeat(20)) +
    word('0x' + '00'.repeat(20)) + word('0x1');
  writeApproval({ data });
  const ok = gate.checkTx(approvalTx(data), 8453, 'https://opensea.io', {});
  assert.equal(ok.value, 0n);
  // Trailing parameter beda (quantity 2) tidak cocok approval exact.
  const data2 = data.slice(0, -1) + '2';
  writeApproval({ data });
  assert.throws(() => gate.checkTx(approvalTx(data2), 8453,
    'https://opensea.io', {}), /tidak cocok/);
  // dataPrefix ditolak walau prefix-nya cocok.
  writeApproval({ dataPrefix: '0x161ac21f' });
  assert.throws(() => gate.checkTx(approvalTx(data), 8453,
    'https://opensea.io', {}), /dataPrefix/);
  // Selector beda ditolak.
  writeApproval({ data });
  assert.throws(() => gate.checkTx(
    approvalTx('0xa22cb465' + data.slice(10)), 8453,
    'https://opensea.io', {}), /tidak cocok|allowDanger/);
});

test('auto-policy conduit: alamat terverifikasi lolos, lama/asing tidak', () => {
  assert.equal(autoPolicy.CONDUIT,
    '0x1e0049783f008a0085193e00003d00cd54003c71');
  const p = JSON.parse(JSON.stringify(autoPolicy.DEFAULT));
  p.enabled = true; p.collections = [NFT]; p.chainIds = [8453];
  autoPolicy.save(p);
  const mk = operator => ({
    to: NFT, value: 0, gas: 100000, maxFeePerGas: 1000000000,
    data: '0xa22cb465' + word(operator) + word('0x1') });
  const ok = autoPolicy.matchTx(mk(autoPolicy.CONDUIT), 8453,
    'https://opensea.io', NFT);
  assert.equal(ok && ok.kind, 'opensea-conduit-approval');
  // Alamat lama yang tidak terverifikasi tidak auto.
  assert.equal(autoPolicy.matchTx(
    mk('0x00963f00d3ff000064ffcba824b800c0000000c3'), 8453,
    'https://opensea.io', NFT), null);
  // Chain di luar peta conduit tidak auto.
  assert.equal(autoPolicy.matchTx(mk(autoPolicy.CONDUIT), 137,
    'https://opensea.io', NFT), null);
});

test('validate: host privat/reserved/fake-ip ditolak', () => {
  for (const h of ['127.0.0.1', '10.0.0.5', '192.168.1.1', '169.254.169.254',
                   '198.18.1.1', '198.19.1.1', '192.0.2.1', '198.51.100.1',
                   '203.0.113.1', '240.0.0.1', '100.64.1.1', '::1',
                   'fd00::1', 'fe80::1', '2001:db8::1', 'localhost',
                   'x.local', 'x.internal'])
    assert.equal(validate.isPrivateHost(h), true, h);
  for (const h of ['8.8.8.8', 'rpc.example', '2606:4700:4700::1111'])
    assert.equal(validate.isPrivateHost(h), false, h);
  assert.throws(() => validate.validateRpcUrl('https://198.18.1.1'),
    /privat/);
});
