// Approval gates shared by signer-server.js, wc-signer.js and the CLIs
// (sign.js, solana-signer.js). Every approval is a one-time JSON file in
// WALLET_APPROVAL_DIR (default ~/.agent-wallet/approvals, mode 0700;
// approval files must be regular, owner-owned, mode 0600, no symlinks),
// bound to the exact
// request AND the requesting origin, must carry expiresAt (epoch ms, max
// 15 min ahead), and is claimed atomically by rename only after it
// validates -- a mismatched request does not burn a legitimate approval.
// Formats:
//   approve.json        {origin,chainId,to,data,value,maxGas,maxFeePerGas,
//                        maxTotalFee,expiresAt,allowDanger?}
//                        maxFeePerGas + maxTotalFee (wei) cap the gas PRICE
//                        and total fee, not just gas units. allowDanger is a
//                        selector or array of selectors (multicall wrappers
//                        need every nested danger selector listed).
//   approve-typed.json  {origin,chainId,verifyingContract,typedHash,spender?,
//                        authorities?,amounts?,tokens?,expiresAt}
//                       typedHash = gate.typedDigest(typedData) binds the
//                       whole message (amount, token, deadline, ...);
//                       amounts/tokens must also match exactly when present.
//   approve-sign.json   {origin,messageHash,expiresAt}  messageHash=keccak256(bytes)
//   approve-solana.json {origin,messageHash,expiresAt}  messageHash=sha256 hex
//   approve-wc.json     {origin,expiresAt}  WalletConnect session pairing,
//                       origin = canonical https origin of proposer metadata
//                       url (path/query/userinfo stripped, http rejected) AND
//                       must be in the origin allowlist. No auto-approve.
//                       Metadata is self-claimed: only pair URIs from a dapp
//                       you actually opened; allowlist+approval+canonical
//                       origin stop spelling/userinfo tricks and approval
//                       consumption by a different origin, not impersonation
//                       of an allowlisted origin by a URI you paste yourself.
// Auto-approval (auto-policy.js) is default OFF: it needs an explicit
// operator policy file plus full dissection of recipients/token/price;
// a self-claimed WalletConnect origin alone never enables it, and
// personal_sign/SIWE is never auto-approved. Everything else falls
// back to the one-time manual approvals above.
// Origin values: browser Origin header, WalletConnect peer url, 'cli' for
// the local CLIs, 'local' for local tools without an Origin header.
// Absolute value cap: a tx value above AGENT_WALLET_MAX_VALUE_WEI (default
// 0.05 native token) is rejected even with a matching approval. An approval
// can bind a value exactly, but it cannot raise this policy ceiling; only
// the operator restarting the signer with a different env value can.
const fs = require('fs'), path = require('path'), crypto = require('crypto'), os = require('os');
const validate = require('./validate');
const DIR = process.env.WALLET_APPROVAL_DIR || path.join(os.homedir(), '.agent-wallet', 'approvals');
// Approval dir must be private: not a symlink, owned by us, mode 0700.
// A shared/world-readable dir would let other local users plant approvals.
function ensureDir() {
  fs.mkdirSync(DIR, { recursive: true, mode: 0o700 });
  const st = fs.lstatSync(DIR);
  if (st.isSymbolicLink() || !st.isDirectory()) throw new Error('STOP folder approval bukan direktori asli: ' + DIR);
  if (process.getuid && st.uid !== process.getuid()) throw new Error('STOP folder approval bukan milik user ini: ' + DIR);
  if (st.mode & 0o077) fs.chmodSync(DIR, 0o700);
  return DIR;
}
function safeRead(name) { // regular, owner-owned, 0600, no symlink
  ensureDir();
  const src = path.join(DIR, name), st = fs.lstatSync(src);
  if (st.isSymbolicLink() || !st.isFile()) throw new Error('STOP file approval bukan file asli: ' + name);
  if (process.getuid && st.uid !== process.getuid()) throw new Error('STOP file approval bukan milik user ini: ' + name);
  if (st.mode & 0o077) throw new Error('STOP file approval ' + name + ' harus chmod 600');
  return fs.readFileSync(src, 'utf8');
}
const MAX_TTL = 15 * 60 * 1000;
const MAX_VALUE = (() => { try { const v = BigInt(process.env.AGENT_WALLET_MAX_VALUE_WEI || '50000000000000000'); return v > 0n ? v : 0n; } catch { return 0n; } })();
function checkValueCap(value) {
  if (MAX_VALUE <= 0n) throw new Error('STOP AGENT_WALLET_MAX_VALUE_WEI tidak valid, tx ditolak');
  if (BigInt(value) > MAX_VALUE)
    throw new Error('STOP value ' + value + ' melebihi cap nilai mutlak ' + MAX_VALUE + ' wei (AGENT_WALLET_MAX_VALUE_WEI)');
}

function parseApproval(raw, name) {
  const ap = JSON.parse(raw), now = Date.now();
  if (!ap.expiresAt || ap.expiresAt < now || ap.expiresAt > now + MAX_TTL)
    throw new Error(name + ' kedaluwarsa / expiresAt tidak valid (maks 15 menit)');
  return ap;
}
// Validate first (peek), claim by rename second, re-validate the claimed
// copy. A request that does not match leaves the approval in place.
function claim(name, validate) {
  const src = path.join(DIR, name);
  let raw;
  try { raw = safeRead(name); } catch (e) { if (e.code === 'ENOENT') return null; throw e; }
  validate(parseApproval(raw, name)); // throws without consuming
  const dst = src + '.claimed.' + crypto.randomBytes(4).toString('hex');
  try { fs.renameSync(src, dst); } catch { return null; } // raced: already claimed
  try {
    const ap = parseApproval(fs.readFileSync(dst, 'utf8'), name); // claimed copy, same private dir
    validate(ap);
    return ap;
  } finally { try { fs.unlinkSync(dst); } catch {} }
}
function need(name, what, validate) {
  const ap = claim(name, validate);
  if (!ap) throw new Error('STOP ' + what + ' butuh approval user (' + name + ')');
  return ap;
}
const eq = (a, b) => String(a || '').toLowerCase() === String(b || '').toLowerCase();
function checkOrigin(ap, origin, what) {
  if (!origin || ap.origin !== origin)
    throw new Error('STOP approval ' + what + ' origin tidak cocok (minta: ' + origin + ', approval: ' + ap.origin + ')');
}
const normInt = v => { try { return BigInt(v).toString(); } catch { return String(v); } };
const multisetEq = (a, b, norm) => Array.isArray(a) && a.length === b.length &&
  a.map(norm).sort().join('|') === b.map(norm).sort().join('|');

// --- typed data ---
function canonical(v) {
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  if (v && typeof v === 'object')
    return '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
  return JSON.stringify(v);
}
function typedDigest(t) {
  // types included: the type table decides how the message is hashed, so
  // swapping definitions must change the digest too.
  const body = canonical({ domain: t.domain || {}, primaryType: t.primaryType || '', types: t.types || {}, message: t.message || {} });
  return crypto.createHash('sha256').update(body).digest('hex');
}
const ADDR = /^0x[0-9a-fA-F]{40}$/;
function typedFields(t) {
  const authorities = [], amounts = [], tokens = [];
  (function walk(v) {
    if (Array.isArray(v)) return v.forEach(walk);
    if (!v || typeof v !== 'object') return;
    for (const [k, val] of Object.entries(v)) {
      if (['spender', 'operator', 'delegatee'].includes(k) && ADDR.test(String(val))) authorities.push(String(val).toLowerCase());
      else if (['amount', 'value', 'amountIn', 'maxAmount'].includes(k) && /^\d+$/.test(String(val))) amounts.push(normInt(val));
      else if (['token', 'tokenAddress', 'asset', 'currency'].includes(k) && ADDR.test(String(val))) tokens.push(String(val).toLowerCase());
      else walk(val);
    }
  })(t.message || {});
  return { authorities, amounts, tokens };
}
function typedSpenders(t) { return typedFields(t).authorities; }
function checkTyped(t, chainId, origin, opts) {
  const dom = t.domain || {}, f = typedFields(t), digest = typedDigest(t);
  const detail = 'chainId=' + dom.chainId + ' verifyingContract=' + dom.verifyingContract +
    ' spender=' + (f.authorities.join(',') || '-') + ' amounts=' + (f.amounts.join(',') || '-') +
    ' tokens=' + (f.tokens.join(',') || '-') + ' typedHash=' + digest + ' origin=' + origin;
  if (dom.chainId == null) throw new Error('STOP typed-data tanpa domain.chainId ditolak (replay lintas chain). ' + detail);
  if (!dom.verifyingContract) throw new Error('STOP typed-data tanpa verifyingContract ditolak. ' + detail);
  validate.validateTypedTarget(t); // verifyingContract alamat non-zero, chainId bulat positif
  const autoT = require('./auto-policy').matchTyped(t, chainId, origin, opts && opts.walletAddress);
  if (autoT) return autoT;
  return need('approve-typed.json', 'typed-data. ' + detail, ap => {
    checkOrigin(ap, origin, 'typed-data');
    if (Number(ap.chainId) !== Number(dom.chainId) || Number(ap.chainId) !== Number(chainId))
      throw new Error('STOP approval typed-data chain tidak cocok. ' + detail);
    if (!eq(ap.verifyingContract, dom.verifyingContract))
      throw new Error('STOP approval typed-data verifyingContract tidak cocok. ' + detail);
    if (!eq(ap.typedHash, digest))
      throw new Error('STOP approval typed-data typedHash tidak cocok (jumlah/token/isi berubah?). ' + detail);
    if (f.authorities.length && !multisetEq(ap.authorities, f.authorities, s => String(s).toLowerCase()) &&
        !f.authorities.every(s => eq(s, ap.spender)))
      throw new Error('STOP approval typed-data spender/operator tidak cocok. ' + detail);
    if (f.amounts.length && !multisetEq(ap.amounts, f.amounts, normInt))
      throw new Error('STOP approval typed-data amounts tidak cocok. ' + detail);
    if (f.tokens.length && !multisetEq(ap.tokens, f.tokens, s => String(s).toLowerCase()))
      throw new Error('STOP approval typed-data tokens tidak cocok. ' + detail);
  });
}
// --- personal_sign ---
function checkSign(bytes, origin) {
  const { ethers } = require('ethers');
  const h = ethers.keccak256(bytes);
  return need('approve-sign.json', 'personal_sign messageHash=' + h + ' origin=' + origin, ap => {
    checkOrigin(ap, origin, 'personal_sign');
    if (!eq(ap.messageHash, h)) throw new Error('STOP approval personal_sign messageHash tidak cocok: ' + h);
  });
}
// --- solana signMessage ---
function checkSolana(msgBuf, origin) {
  const h = crypto.createHash('sha256').update(msgBuf).digest('hex');
  return need('approve-solana.json', 'solana sign messageHash=' + h + ' origin=' + origin, ap => {
    checkOrigin(ap, origin, 'solana sign');
    if (!eq(ap.messageHash, h)) throw new Error('STOP approval solana messageHash tidak cocok: ' + h);
  });
}
// --- WalletConnect session pairing (never auto-approve) ---
// Proposer/peer metadata url is self-claimed, so canonicalize it hard:
// https only, no credentials, origin only (no path/query/fragment).
// Any userinfo ('https://trusted.example@evil.example') is rejected
// outright, so it cannot consume a trusted.example approval/allowlist.
function normalizeWcOrigin(url) {
  let u;
  try { u = new URL(String(url || '')); } catch { throw new Error('STOP origin WalletConnect tidak valid: ' + url); }
  if (u.protocol !== 'https:' || u.username || u.password || !u.hostname)
    throw new Error('STOP origin WalletConnect harus https tanpa kredensial: ' + url);
  return u.origin;
}
function checkWcSession(url) {
  const origin = normalizeWcOrigin(url);
  if (!allowedOrigins().has(origin))
    throw new Error('STOP origin WalletConnect tidak di allowlist: ' + origin + ' (tambah ke allowed-origins.txt dulu)');
  return need('approve-wc.json', 'sesi WalletConnect origin=' + origin, ap => checkOrigin(ap, origin, 'sesi WalletConnect'));
}
// --- transaction (+ contract-check danger binding, gas cap) ---
function checkTx(tx, chainId, origin, opts) {
  const norm = validate.validateTx(tx); // target non-zero, data hex genap, deploy ditolak
  const value = norm.value;
  checkValueCap(value); // policy ceiling first: approval cannot override it
  const gasReq = tx.gas != null ? BigInt(tx.gas) : (tx.gasLimit != null ? BigInt(tx.gasLimit) : null);
  const feeReq = tx.maxFeePerGas != null ? BigInt(tx.maxFeePerGas) : (tx.gasPrice != null ? BigInt(tx.gasPrice) : null);
  const cc = require('./contract-check').check(tx);
  if (!cc.tooDeep && !cc.undecodable) { const auto = require('./auto-policy').matchTx(tx, chainId, origin, opts && opts.walletAddress); if (auto) return { ...auto, cc }; }
  let maxGas, maxFeePerGas, maxTotalFee;
  const ap = need('approve.json', 'tx ' + tx.to + ' value ' + value + ' origin=' + origin, a => {
    checkOrigin(a, origin, 'tx');
    if (Number(a.chainId) !== Number(chainId)) throw new Error('STOP approval tx chainId wajib & harus cocok');
    const dataOk = a.dataPrefix ? norm.data.startsWith(String(a.dataPrefix).toLowerCase()) : String(a.data || '0x').toLowerCase() === norm.data;
    if (!eq(a.to, tx.to) || !dataOk || validate.parseUint(a.value == null ? 0 : a.value, 'value approval') !== value)
      throw new Error('STOP approval tx to/data/value tidak cocok');
    maxGas = a.maxGas != null ? BigInt(a.maxGas) : 0n;
    if (maxGas <= 0n) throw new Error('STOP approval tx wajib maxGas > 0');
    if (gasReq != null && gasReq > maxGas)
      throw new Error('STOP gas diminta ' + gasReq + ' melebihi maxGas approval ' + maxGas);
    maxFeePerGas = a.maxFeePerGas != null ? BigInt(a.maxFeePerGas) : 0n;
    maxTotalFee = a.maxTotalFee != null ? BigInt(a.maxTotalFee) : 0n;
    if (maxFeePerGas <= 0n || maxTotalFee <= 0n)
      throw new Error('STOP approval tx wajib maxFeePerGas + maxTotalFee > 0 (cap harga & total fee, wei)');
    if (feeReq == null || feeReq <= 0n) throw new Error('STOP harga gas jaringan tidak diketahui, fee tidak bisa dicek terhadap cap');
    if (feeReq > maxFeePerGas)
      throw new Error('STOP harga gas ' + feeReq + ' melebihi maxFeePerGas approval ' + maxFeePerGas);
    const gasForFee = gasReq != null ? gasReq : maxGas;
    // Worst case must fit maxTotalFee: the tx is sent with an explicit fee
    // ceiling, so gasLimit x ceiling (not gasLimit x today's network price)
    // is what the chain may charge. Checking only the network price let a
    // cap-priced send exceed maxTotalFee.
    if (gasForFee * maxFeePerGas > maxTotalFee)
      throw new Error('STOP total fee terburuk ' + (gasForFee * maxFeePerGas) + ' (gas x maxFeePerGas) melebihi maxTotalFee approval ' + maxTotalFee);
    if (gasForFee * feeReq > maxTotalFee)
      throw new Error('STOP total fee maks ' + (gasForFee * feeReq) + ' melebihi maxTotalFee approval ' + maxTotalFee);
    if (cc.tooDeep || cc.undecodable)
      throw new Error('STOP multicall terlalu dalam / tidak bisa didecode (' + (cc.reason || 'nested wrapper') + '), ditolak walau allowDanger lengkap');
    if (cc.block) {
      const allowed = new Set([].concat(a.allowDanger || []).map(x => String(x).toLowerCase()));
      const missing = [...new Set(cc.dangers.map(d => d.selector))].filter(sel => !allowed.has(sel));
      if (missing.length)
        throw new Error('STOP fungsi bahaya ' + cc.dangers.map(d => d.name + ' (' + d.selector + ')').join(', ') +
          ' butuh allowDanger lengkap di approval, kurang: ' + missing.join(','));
    }
  });
  // feePerGas is the ONLY price callers may send: min(network, cap).
  // Sending the cap itself would re-open the maxTotalFee hole above.
  return { ap, value, cc, maxGas, maxFeePerGas, maxTotalFee,
    gasLimit: gasReq != null ? gasReq : maxGas,
    feePerGas: feeReq < maxFeePerGas ? feeReq : maxFeePerGas };
}
// --- origin allowlist: env AGENT_WALLET_ALLOWED_ORIGINS (comma) or
//     $WALLET_APPROVAL_DIR/allowed-origins.txt (one per line, read per request).
//     No Origin header = local tool (curl), allowed. Browser origins must match exactly.
function allowedOrigins() {
  const out = new Set((process.env.AGENT_WALLET_ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean));
  try { for (const l of safeRead('allowed-origins.txt').split('\n')) if (l.trim()) out.add(l.trim()); } catch {}
  return out;
}
function originOk(origin) { return !origin || allowedOrigins().has(origin); }

module.exports = { DIR, MAX_VALUE, checkValueCap, ensureDir, safeRead, claim, checkTyped, checkSign, checkSolana, checkTx, checkWcSession, normalizeWcOrigin, typedSpenders, typedFields, typedDigest, originOk, allowedOrigins };
if (require.main === module && process.argv[2] === 'typed-hash')
  console.log(typedDigest(JSON.parse(process.argv[3])));
