// Shared input validation for the signer: tx target, typed-data target,
// RPC URLs. Pure/local only -- no network except verifyRpcChainId
// (explicit call, DNS-pinned). Generic: no operator-specific paths
// or accounts.
const dns = require('dns'), https = require('https');
const ADDR = /^0x[0-9a-fA-F]{40}$/;
const ZERO = '0x0000000000000000000000000000000000000000';
const isAddress = a => typeof a === 'string' && ADDR.test(a);
const isNonZeroAddress = a => isAddress(a) && a.toLowerCase() !== ZERO;

function parseUint(v, label) {
  let n;
  try { n = BigInt(v); } catch { throw new Error('STOP ' + label + ' tidak valid: ' + v); }
  if (n < 0n) throw new Error('STOP ' + label + ' negatif ditolak');
  return n;
}
function validData(data) {
  return typeof data === 'string' && /^0x([0-9a-fA-F]{2})*$/.test(data);
}
// A mint/tx target must be a real, non-zero address with well-formed
// calldata. Contract deployment (missing `to`) is rejected outright:
// an approval for "no target" is too easy to misread as a mint, and
// this wallet exists to call contracts, not deploy them.
function validateTx(tx, opts = {}) {
  if (!tx || typeof tx !== 'object' || Array.isArray(tx)) throw new Error('STOP tx bukan objek');
  if (!isNonZeroAddress(tx.to))
    throw new Error('STOP target tx tidak valid (to wajib alamat non-zero, deploy tanpa to ditolak): ' + tx.to);
  const data = tx.data == null ? '0x' : tx.data;
  if (!validData(data)) throw new Error('STOP data tx bukan hex genap: ' + String(data).slice(0, 66));
  const value = parseUint(tx.value == null ? '0x0' : tx.value, 'value tx');
  if (tx.from != null) {
    if (!isAddress(tx.from)) throw new Error('STOP from tx tidak valid: ' + tx.from);
    if (opts.from && tx.from.toLowerCase() !== String(opts.from).toLowerCase())
      throw new Error('STOP from tx bukan wallet signer: ' + tx.from);
  }
  for (const k of ['gas', 'gasLimit', 'maxFeePerGas', 'maxPriorityFeePerGas', 'gasPrice'])
    if (tx[k] != null) parseUint(tx[k], k + ' tx');
  return { to: tx.to, data: data.toLowerCase(), value };
}
// Calldata to an address with no code is almost always a wrong target
// (value would go to an EOA and the "mint" silently does nothing).
function assertContractTarget(code, data) {
  if (data && data !== '0x' && (!code || code === '0x' || code === '0x0'))
    throw new Error('STOP target bukan kontrak (tidak ada code) tapi data tidak kosong');
}
function validateTypedTarget(t) {
  const dom = (t && t.domain) || {};
  if (!Number.isInteger(Number(dom.chainId)) || Number(dom.chainId) <= 0)
    throw new Error('STOP typed-data domain.chainId tidak valid: ' + dom.chainId);
  if (!isNonZeroAddress(dom.verifyingContract))
    throw new Error('STOP typed-data verifyingContract bukan alamat non-zero: ' + dom.verifyingContract);
  return dom;
}

// --- RPC URL validation (configured RPCs) ---
function isPrivateHost(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!h || h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal')) return true;
  const v4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    if ([a, b, Number(v4[3]), Number(v4[4])].some(n => n > 255)) return true;
    const c = Number(v4[3]);
    return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) || a >= 224 ||
      (a === 198 && (b === 18 || b === 19)) || // benchmarking/fake-ip
      (a === 192 && b === 0 && (c === 0 || c === 2)) || // IETF special/TEST-NET-1
      (a === 198 && b === 51 && c === 100) || // TEST-NET-2
      (a === 203 && b === 0 && c === 113); // TEST-NET-3
  }
  if (h.includes(':')) { // IPv6 literal
    if (h === '::1' || h === '::') return true;
    if (/^fe[89ab]/.test(h) || /^f[cd]/.test(h)) return true; // link-local / ULA
    if (h.startsWith('2001:db8:') || h === '2001:db8::') return true; // documentation
    if (h.startsWith('64:ff9b:1:')) return true; // local-use NAT64
    const mapped = h.match(/::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isPrivateHost(mapped[1]);
    return false;
  }
  return false;
}
function validateRpcUrl(url) {
  let u;
  try { u = new URL(String(url || '')); } catch { throw new Error('STOP RPC url tidak valid: ' + url); }
  if (u.protocol !== 'https:') throw new Error('STOP RPC wajib https: ' + url);
  if (u.username || u.password) throw new Error('STOP RPC tidak boleh berisi kredensial/userinfo');
  if (u.port && u.port !== '443') throw new Error('STOP RPC port non-443 ditolak: ' + u.port);
  if (u.search || u.hash) throw new Error('STOP RPC tidak boleh berisi query/fragment');
  if (isPrivateHost(u.hostname)) throw new Error('STOP RPC host privat/loopback ditolak: ' + u.hostname);
  return u.toString();
}
function validateChainParams(c) {
  if (!c || typeof c !== 'object') throw new Error('STOP parameter chain tidak valid');
  if (!/^0x[0-9a-fA-F]+$/.test(String(c.chainId || ''))) throw new Error('STOP chainId wajib hex 0x..: ' + c.chainId);
  const id = parseInt(c.chainId, 16);
  if (!Number.isSafeInteger(id) || id <= 0) throw new Error('STOP chainId tidak valid: ' + c.chainId);
  if (!Array.isArray(c.rpcUrls) || !c.rpcUrls.length) throw new Error('STOP rpcUrls wajib array tidak kosong');
  return { id, url: validateRpcUrl(c.rpcUrls[0]) };
}
// Resolve a hostname ONCE and require every answer to be a public
// IP. The pinned address is then handed to https.request via the
// lookup option, so a second (rebinding) DNS answer can never steer
// the connection internal. TLS still verifies the hostname (SNI +
// certificate), so pinning does not weaken TLS.
async function resolvePinnedHosts(hostname, lookupAll) {
  const lookup = lookupAll ||
    (h => dns.promises.lookup(h, { all: true, verbatim: true }));
  let addrs;
  try { addrs = await lookup(hostname); }
  catch (e) {
    throw new Error('STOP resolusi DNS RPC ' + hostname +
      ' gagal (' + e.message + '); ditolak (fail closed)');
  }
  if (!Array.isArray(addrs) || !addrs.length)
    throw new Error('STOP resolusi DNS RPC ' + hostname +
      ' kosong; ditolak (fail closed)');
  for (const a of addrs)
    if (!a || isPrivateHost(a.address))
      throw new Error('STOP host RPC ' + hostname +
        ' resolve ke IP non-publik ' + (a && a.address) +
        '; ditolak (anti DNS rebinding)');
  return addrs;
}
async function resolvePinnedHost(hostname, lookupAll) {
  return (await resolvePinnedHosts(hostname, lookupAll))[0];
}
function pinnedLookup(pinned) {
  return (hostname, options, callback) => {
    if (typeof options === 'function') { callback = options; options = {}; }
    if (options && options.all)
      return callback(null, [{ address: pinned.address,
                               family: pinned.family }]);
    return callback(null, pinned.address, pinned.family);
  };
}
// An RPC that answers for a different chain must never be registered:
// simulation/fee reads would describe another network than the approval.
async function verifyRpcChainId(url, expectedId, timeoutMs = 4000, deps = {}) {
  const clean = validateRpcUrl(url);
  const u = new URL(clean);
  const pinned = await resolvePinnedHost(u.hostname, deps.lookupAll);
  const body = JSON.stringify({ jsonrpc: '2.0', id: 1,
    method: 'eth_chainId', params: [] });
  const request = deps.httpsRequest || https.request;
  const j = await new Promise((resolve, reject) => {
    const req = request({
      protocol: 'https:', hostname: u.hostname, port: 443,
      path: u.pathname || '/', method: 'POST',
      headers: { 'Content-Type': 'application/json',
                 'Content-Length': Buffer.byteLength(body) },
      servername: u.hostname, rejectUnauthorized: true,
      lookup: pinnedLookup(pinned),
      timeout: timeoutMs,
    }, res => {
      if (res.statusCode !== 200) {
        res.resume();
        return reject(new Error('STOP RPC eth_chainId HTTP ' +
          res.statusCode));
      }
      let data = '';
      res.setEncoding('utf8');
      res.on('data', c => { data += c;
        if (data.length > 65536) req.destroy(
          new Error('respons RPC terlalu besar')); });
      res.on('end', () => {
        try { resolve(JSON.parse(data)); } catch { resolve(null); }
      });
    });
    req.on('timeout', () => req.destroy(
      new Error('RPC eth_chainId timeout')));
    req.on('error', e => reject(new Error(
      'STOP RPC tidak bisa diverifikasi chainId-nya: ' + e.message)));
    req.end(body);
  });
  if (!j || j.jsonrpc !== '2.0' || j.id !== 1 ||
      !('result' in j) || ('error' in j && j.error != null))
    throw new Error('STOP respons RPC eth_chainId tidak valid ' +
      '(jsonrpc/id/result); ditolak');
  const got = /^0x[0-9a-fA-F]+$/.test(String(j.result || ''))
    ? parseInt(j.result, 16) : null;
  if (got !== expectedId) throw new Error('STOP RPC chainId ' + got + ' tidak cocok dengan chain diminta ' + expectedId);
  return true;
}

module.exports = { ADDR, isAddress, isNonZeroAddress, parseUint, validData, validateTx,
  assertContractTarget, validateTypedTarget, isPrivateHost, validateRpcUrl,
  validateChainParams, verifyRpcChainId, resolvePinnedHost,
  resolvePinnedHosts, pinnedLookup };
