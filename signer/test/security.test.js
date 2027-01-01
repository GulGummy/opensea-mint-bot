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
  // Tanpa bukti on-chain: tidak auto (jatuh manual).
  assert.equal(autoPolicy.matchTx(mk(autoPolicy.CONDUIT), 8453,
    'https://opensea.io', NFT), null);
  // Bukti chain lain tidak berlaku.
  assert.equal(autoPolicy.matchTx(mk(autoPolicy.CONDUIT), 8453,
    'https://opensea.io', NFT,
    { conduitOperator: autoPolicy.CONDUIT, conduitChainId: 1 }), null);
  const ok = autoPolicy.matchTx(mk(autoPolicy.CONDUIT), 8453,
    'https://opensea.io', NFT,
    { conduitOperator: autoPolicy.CONDUIT, conduitChainId: 8453 });
  assert.equal(ok && ok.kind, 'opensea-conduit-approval');
  // Alamat lama yang tidak terverifikasi tidak auto.
  assert.equal(autoPolicy.matchTx(
    mk('0x00963f00d3ff000064ffcba824b800c0000000c3'), 8453,
    'https://opensea.io', NFT), null);
  // Chain di luar peta conduit tidak auto.
  assert.equal(autoPolicy.matchTx(mk(autoPolicy.CONDUIT), 137,
    'https://opensea.io', NFT,
    { conduitOperator: autoPolicy.CONDUIT, conduitChainId: 137 }), null);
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


test('conduit on-chain: bukti live wajib, exists/code/chain dicek', async () => {
  const wordAddr = a => '0'.repeat(24) + a.slice(2);
  const mkRpc = over => async (method, params) => {
    if (method === 'eth_chainId') return over.chainId || '0x2105'; // 8453
    if (method === 'eth_getCode')
      return params[0].toLowerCase() ===
        autoPolicy.CONDUIT_CONTROLLER ? (over.controllerCode ?? '0x6000')
        : (over.conduitCode ?? '0x6000');
    if (method === 'eth_call') {
      assert.equal(params[0].to.toLowerCase(),
        autoPolicy.CONDUIT_CONTROLLER);
      assert.ok(params[0].data.startsWith('0x6e9bfd9f'));
      return '0x' + wordAddr(over.operator || autoPolicy.CONDUIT) +
        word(over.exists === false ? '0x0' : '0x1');
    }
    throw new Error(method);
  };
  const ok = await autoPolicy.verifyConduitOnChain(8453, mkRpc({}));
  assert.equal(ok.conduitOperator, autoPolicy.CONDUIT);
  assert.equal(ok.conduitChainId, 8453);
  // Belum ter-deploy (exists=false) / tanpa code / operator asing /
  // chain RPC salah / RPC mati: semua null = manual.
  assert.equal(await autoPolicy.verifyConduitOnChain(8453,
    mkRpc({ exists: false })), null);
  assert.equal(await autoPolicy.verifyConduitOnChain(8453,
    mkRpc({ conduitCode: '0x' })), null);
  assert.equal(await autoPolicy.verifyConduitOnChain(8453,
    mkRpc({ controllerCode: '0x' })), null);
  assert.equal(await autoPolicy.verifyConduitOnChain(8453,
    mkRpc({ operator: '0x' + '22'.repeat(20) })), null);
  assert.equal(await autoPolicy.verifyConduitOnChain(8453,
    mkRpc({ chainId: '0x1' })), null);
  assert.equal(await autoPolicy.verifyConduitOnChain(8453,
    async () => { throw new Error('rpc mati'); }), null);
  assert.equal(await autoPolicy.verifyConduitOnChain(137, mkRpc({})),
    null);
});

test('secure-file: race direktori ditolak, home tidak di-chmod', () => {
  // Folder state symlink ditolak.
  const real = path.join(tmp, 'real-state');
  fs.mkdirSync(real, { mode: 0o700 });
  const linkDir = path.join(tmp, 'link-state');
  fs.symlinkSync(real, linkDir);
  assert.throws(() => secureFile.ensurePrivateDir(linkDir, 'state'),
    /bukan direktori asli/);
  assert.throws(() => secureFile.writePrivateFileAtomic(
    path.join(linkDir, 'x.json'), '{}', 'state'), /bukan direktori asli/);
  // Folder induk bisa ditulis user lain (non-sticky) ditolak.
  const shared = path.join(tmp, 'shared');
  fs.mkdirSync(shared, { mode: 0o777 });
  fs.chmodSync(shared, 0o777);
  const keyInShared = write(path.join(shared, 'k.key'), 'x', 0o600);
  assert.throws(() => secureFile.readSecretFile(keyInShared, 'key'),
    /bisa ditulis user lain/);
  // Folder longgar milik sendiri dirapikan ke 700 lewat descriptor.
  const loose = path.join(tmp, 'loose-state');
  fs.mkdirSync(loose, { mode: 0o755 });
  fs.chmodSync(loose, 0o755);
  secureFile.ensurePrivateDir(loose, 'state');
  assert.equal(fs.statSync(loose).mode & 0o777, 0o700);
  // Baca key di folder 755 milik sendiri: boleh, folder TIDAK diubah.
  const homeLike = path.join(tmp, 'home-like');
  fs.mkdirSync(homeLike, { mode: 0o755 });
  fs.chmodSync(homeLike, 0o755);
  const key = write(path.join(homeLike, 'evm.key'),
    '0x' + '11'.repeat(32), 0o600);
  assert.match(secureFile.readSecretFile(key, 'key'), /^0x1111/);
  assert.equal(fs.statSync(homeLike).mode & 0o777, 0o755);
  // Komponen symlink di tengah jalur state baru ditolak.
  assert.throws(() => secureFile.ensurePrivateDir(
    path.join(linkDir, 'sub'), 'state'), /bukan direktori asli/);
});

test('validate: DNS pinning RPC, rebinding ditolak', async () => {
  // Resolve ke internal = tolak sebelum koneksi.
  await assert.rejects(validate.verifyRpcChainId(
    'https://rpc.example', 8453, 1000,
    { lookupAll: async () => [{ address: '127.0.0.1', family: 4 }] }),
    /non-publik/);
  await assert.rejects(validate.verifyRpcChainId(
    'https://rpc.example', 8453, 1000,
    { lookupAll: async () => [
      { address: '93.184.216.34', family: 4 },
      { address: '10.0.0.1', family: 4 }] }), /non-publik/);
  // Lookup terpin selalu mengembalikan IP hasil validasi.
  const pinned = await validate.resolvePinnedHost('rpc.example',
    async () => [{ address: '93.184.216.34', family: 4 }]);
  const lookup = validate.pinnedLookup(pinned);
  const got = await new Promise((res, rej) =>
    lookup('rpc.example', {}, (e, addr, fam) =>
      e ? rej(e) : res([addr, fam])));
  assert.deepEqual(got, ['93.184.216.34', 4]);
  const gotAll = await new Promise((res, rej) =>
    lookup('rpc.example', { all: true }, (e, addrs) =>
      e ? rej(e) : res(addrs)));
  assert.deepEqual(gotAll, [{ address: '93.184.216.34', family: 4 }]);
});

const pinnedRpc = require('../pinned-rpc');
const { EventEmitter } = require('events');

function mockHttps(capture, replyBody) {
  return (opts, cb) => {
    capture.opts = opts;
    const req = new EventEmitter();
    req.write = b => { capture.body = Buffer.from(b).toString(); };
    req.end = () => {
      const res = new EventEmitter();
      res.statusCode = 200; res.statusMessage = 'OK';
      res.headers = { 'content-type': 'application/json' };
      cb(res);
      res.emit('data', Buffer.from(replyBody));
      res.emit('end');
    };
    req.destroy = e => req.emit('error', e);
    return req;
  };
}

test('pinned-rpc: konek IP terpin, TLS hostname asli, resolve sekali', async () => {
  let lookups = 0;
  const capture = {};
  const deps = {
    lookupAll: async () => { lookups++;
      return [{ address: '93.184.216.34', family: 4 }]; },
    httpsRequest: mockHttps(capture, '{"jsonrpc":"2.0","id":1,"result":"0x2105"}'),
  };
  const cache = new Map();
  const req = { method: 'POST', headers: {}, body: '{"id":1}' };
  const out = await pinnedRpc.pinnedHttpsRequest(
    'https://rpc.example', req, deps, cache);
  assert.equal(out.statusCode, 200);
  assert.match(out.body.toString(), /0x2105/);
  assert.equal(capture.opts.hostname, 'rpc.example');
  assert.equal(capture.opts.servername, 'rpc.example');
  assert.equal(capture.opts.rejectUnauthorized, true);
  // Lookup terpin mengembalikan IP tervalidasi, bukan DNS baru.
  const got = await new Promise((res, rej) =>
    capture.opts.lookup('rpc.example', {}, (e, a, f) =>
      e ? rej(e) : res([a, f])));
  assert.deepEqual(got, ['93.184.216.34', 4]);
  // Request kedua dalam TTL memakai pin cache: resolve tetap sekali.
  await pinnedRpc.pinnedHttpsRequest('https://rpc.example', req,
    deps, cache);
  assert.equal(lookups, 1);
});

test('pinned-rpc: rebinding/internal ditolak sebelum koneksi', async () => {
  let connected = false;
  const deps = {
    lookupAll: async () => [{ address: '127.0.0.1', family: 4 }],
    httpsRequest: () => { connected = true; throw new Error('x'); },
  };
  await assert.rejects(pinnedRpc.pinnedHttpsRequest(
    'https://rpc.example', { method: 'POST', body: '{}' }, deps),
    /non-publik/);
  assert.equal(connected, false);
  // Campuran publik+internal juga ditolak seluruhnya.
  await assert.rejects(pinnedRpc.pinnedHttpsRequest(
    'https://rpc.example', { method: 'POST', body: '{}' },
    { lookupAll: async () => [
        { address: '93.184.216.34', family: 4 },
        { address: '10.0.0.1', family: 4 }],
      httpsRequest: deps.httpsRequest }), /non-publik/);
  assert.equal(connected, false);
});

test('pinned-rpc: provider ethers memakai getUrlFunc pinned (mock login/tx)', async () => {
  // Mock ethers minimal: FetchRequest/FetchResponse/JsonRpcProvider
  // meniru permukaan yang dipakai createPinnedProvider, plus alur
  // request tx JSON-RPC lewat transport pinned.
  const capture = {};
  class FetchRequest {
    constructor(url) { this.url = url; this.method = 'POST';
      this.headers = {}; this.body = null; }
  }
  class FetchResponse {
    constructor(statusCode, statusMessage, headers, body, request) {
      Object.assign(this, { statusCode, statusMessage, headers,
        body, request });
    }
  }
  class JsonRpcProvider {
    constructor(req, chainId, opts) {
      this.req = req; this.chainId = chainId; this.opts = opts;
    }
    async send(method, params) {
      this.req.body = JSON.stringify(
        { jsonrpc: '2.0', id: 1, method, params });
      const res = await this.req.getUrlFunc(this.req);
      return JSON.parse(res.body.toString()).result;
    }
  }
  const ethers = { FetchRequest, FetchResponse, JsonRpcProvider };
  const deps = {
    lookupAll: async () => [{ address: '93.184.216.34', family: 4 }],
    httpsRequest: mockHttps(capture,
      '{"jsonrpc":"2.0","id":1,"result":"0x2105"}'),
  };
  const provider = pinnedRpc.createPinnedProvider(
    ethers, 'https://rpc.example', 8453, deps);
  assert.equal(provider.chainId, 8453);
  assert.equal(await provider.send('eth_chainId', []), '0x2105');
  assert.match(capture.body, /eth_chainId/);
  // Kegagalan pinning = throw (request ditolak/manual), bukan
  // fallback diam-diam ke hostname biasa.
  const bad = pinnedRpc.createPinnedProvider(
    ethers, 'https://rpc.example', 8453,
    { lookupAll: async () => [{ address: '169.254.169.254',
        family: 4 }],
      httpsRequest: () => { throw new Error('tidak boleh konek'); } });
  await assert.rejects(bad.send('eth_sendRawTransaction', ['0x00']),
    /non-publik/);
});

test('integrasi RPC signer: mock testnet Sepolia read-only via pinned', async () => {
  // Mock jaringan uji (Sepolia 11155111): server JSON-RPC palsu di
  // balik transport pinned. Read-only saja: tidak ada key asli,
  // tidak ada eth_sendRawTransaction yang boleh terkirim.
  const SEPOLIA = 11155111;
  const results = {
    eth_chainId: '0xaa36a7',
    eth_blockNumber: '0x123456',
    eth_getCode: '0x60006000',
    eth_call: '0x' + '0'.repeat(63) + '1',
    eth_estimateGas: '0x5208',
    eth_gasPrice: '0x3b9aca00',
  };
  const seen = [];
  const httpsRequest = (opts, cb) => {
    const req = new EventEmitter();
    let body = '';
    req.write = b => { body += Buffer.from(b).toString(); };
    req.end = chunk => {
      if (chunk) body += Buffer.from(chunk).toString();
      const call = JSON.parse(body);
      seen.push(call.method);
      assert.notEqual(call.method, 'eth_sendRawTransaction');
      const res = new EventEmitter();
      res.statusCode = 200; res.statusMessage = 'OK';
      res.headers = { 'content-type': 'application/json' };
      res.resume = () => {};
      res.setEncoding = () => {};
      cb(res);
      res.emit('data', Buffer.from(JSON.stringify({
        jsonrpc: '2.0', id: call.id,
        result: results[call.method] ?? null })));
      res.emit('end');
    };
    req.destroy = e => req.emit('error', e);
    return req;
  };
  const deps = {
    lookupAll: async () => [{ address: '93.184.216.34', family: 4 }],
    httpsRequest,
  };
  // verifyRpcChainId menerima chain testnet yang benar...
  assert.equal(await validate.verifyRpcChainId(
    'https://rpc.sepolia.example', SEPOLIA, 1000, deps), true);
  // ...dan menolak RPC yang menjawab chain lain.
  await assert.rejects(validate.verifyRpcChainId(
    'https://rpc.sepolia.example', 8453, 1000, deps), /tidak cocok/);
  // Provider pinned membaca state testnet read-only berurutan,
  // resolve DNS sekali (pin cache), tanpa transaksi.
  class FetchRequest {
    constructor(url) { this.url = url; this.method = 'POST';
      this.headers = {}; this.body = null; }
  }
  class FetchResponse {
    constructor(statusCode, statusMessage, headers, body, request) {
      Object.assign(this, { statusCode, statusMessage, headers,
        body, request });
    }
  }
  class JsonRpcProvider {
    constructor(req, chainId, opts) {
      this.req = req; this.chainId = chainId; this.opts = opts;
    }
    async send(method, params) {
      this.req.body = JSON.stringify(
        { jsonrpc: '2.0', id: 1, method, params });
      const res = await this.req.getUrlFunc(this.req);
      return JSON.parse(res.body.toString()).result;
    }
  }
  const provider = pinnedRpc.createPinnedProvider(
    { FetchRequest, FetchResponse, JsonRpcProvider },
    'https://rpc.sepolia.example', SEPOLIA, deps);
  assert.equal(await provider.send('eth_chainId', []), '0xaa36a7');
  assert.equal(await provider.send('eth_blockNumber', []), '0x123456');
  assert.equal(await provider.send('eth_getCode',
    ['0x' + '11'.repeat(20), 'latest']), '0x60006000');
  assert.equal(await provider.send('eth_call',
    [{ to: '0x' + '11'.repeat(20), data: '0x' }, 'latest']),
    '0x' + '0'.repeat(63) + '1');
  assert.equal(await provider.send('eth_estimateGas',
    [{ to: '0x' + '11'.repeat(20) }]), '0x5208');
  assert.ok(!seen.includes('eth_sendRawTransaction'));
});

test('integrasi: verifyRpcChainId menolak id/result tidak valid', async () => {
  const lookupAll = async () => [{ address: '93.184.216.34', family: 4 }];
  for (const body of [
    '{"jsonrpc":"2.0","id":99,"result":"0x2105"}',
    '{"jsonrpc":"2.0","id":1}',
    '{"jsonrpc":"1.0","id":1,"result":"0x2105"}',
  ]) {
    const httpsRequest = (opts, cb) => {
      const req = new EventEmitter();
      req.write = () => {};
      req.destroy = e => req.emit('error', e);
      req.end = () => {
        const res = new EventEmitter();
        res.statusCode = 200; res.headers = {};
        res.setEncoding = () => {}; res.resume = () => {};
        cb(res);
        res.emit('data', body);
        res.emit('end');
      };
      return req;
    };
    await assert.rejects(validate.verifyRpcChainId(
      'https://rpc.example', 8453, 1000,
      { lookupAll, httpsRequest }), /tidak valid/);
  }
});

test('integrasi: pin IP mati coba IP lain lalu resolve ulang', async () => {
  let lookups = 0;
  const lookupAll = async () => {
    lookups++;
    return lookups === 1
      ? [{ address: '93.184.216.34', family: 4 },
         { address: '93.184.216.35', family: 4 }]
      : [{ address: '93.184.216.36', family: 4 }];
  };
  const tried = [];
  const httpsRequest = (opts, cb) => {
    const req = new EventEmitter();
    req.write = () => {};
    req.destroy = e => req.emit('error', e);
    req.end = () => {
      opts.lookup('rpc.example', {}, (e, addr) => {
        tried.push(addr);
        if (addr !== '93.184.216.36') {
          const err = new Error('connect ECONNREFUSED');
          err.code = 'ECONNREFUSED';
          req.emit('error', err);
          return;
        }
        const res = new EventEmitter();
        res.statusCode = 200; res.statusMessage = 'OK'; res.headers = {};
        cb(res);
        res.emit('data', Buffer.from('{"ok":true}'));
        res.emit('end');
      });
    };
    return req;
  };
  const cache = new Map();
  const out = await pinnedRpc.pinnedHttpsRequest(
    'https://rpc.example', { method: 'POST', body: '{}' },
    { lookupAll, httpsRequest }, cache);
  assert.equal(out.statusCode, 200);
  assert.deepEqual(tried,
    ['93.184.216.34', '93.184.216.35', '93.184.216.36']);
  assert.equal(lookups, 2);
});

test('integrasi: TLS gagal tidak coba IP lain', async () => {
  let attempts = 0;
  const httpsRequest = (opts, cb) => {
    const req = new EventEmitter();
    req.write = () => {};
    req.destroy = e => req.emit('error', e);
    req.end = () => {
      attempts++;
      const err = new Error('certificate hostname mismatch');
      err.code = 'ERR_TLS_CERT_ALTNAME_INVALID';
      req.emit('error', err);
    };
    return req;
  };
  await assert.rejects(pinnedRpc.pinnedHttpsRequest(
    'https://rpc.example', { method: 'POST', body: '{}' },
    { lookupAll: async () => [
        { address: '93.184.216.34', family: 4 },
        { address: '93.184.216.35', family: 4 }],
      httpsRequest }), /tidak fallback/);
  assert.equal(attempts, 1);
});
