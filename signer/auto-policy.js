// Standing auto-approval policy for OpenSea. DEFAULT OFF.
//
// Auto-approval requires BOTH:
//   1. an explicit operator-created policy file (0600, owner-owned, no
//      symlink) with enabled:true AND a non-empty collections allowlist
//      -- a self-claimed WalletConnect origin alone never enables it;
//   2. full dissection of the tx / typed data below: every recipient,
//      token/collection, quantity and price must match the policy.
// Anything that cannot be fully dissected returns null and falls back
// to one-time manual approval in gate.js. Nothing here signs anything.
const fs = require('fs'), path = require('path'), os = require('os');
const secureFile = require('./secure-file');
const FILE = process.env.AGENT_WALLET_AUTO_POLICY ||
  path.join(os.homedir(), '.agent-wallet', 'auto-policy.json');
// Official OpenSea contracts. Conduit operator verified per chain:
// ConduitController.getConduit(standard conduit key) returns
// 0x1E0049783F008A0085193E00003D00cd54003c71 (checked on-chain on Ink
// 57073; same CREATE2 address documented by ProjectOpenSea/seaport
// for Ethereum/Base). The previous 0x00963f... value was unverified
// and is refused. Chains outside this map get no conduit auto-approval.
const CONDUIT = '0x1e0049783f008a0085193e00003d00cd54003c71';
const CONDUITS_BY_CHAIN = { 1: CONDUIT, 8453: CONDUIT, 57073: CONDUIT };
// On-chain verification (v1.4.1): the hardcoded map above is only an
// expectation. Auto-approval that touches a conduit additionally
// requires a live ConduitController.getConduit(standard key) read on
// the SAME chain returning that operator with exists=true and code
// deployed at both controller and conduit. No live proof (RPC down,
// conduit not deployed yet, wrong chain) = manual approval fallback.
const CONDUIT_CONTROLLER = '0x00000000f9490004c11cef243f5400493c00ad63';
const OPENSEA_CONDUIT_KEY =
  '0x0000007b02230091a7ed01230072f7006a004d60a8d4e71d599b8104250f0000';
const GET_CONDUIT_SELECTOR = '0x6e9bfd9f'; // getConduit(bytes32)
const SEADROP = '0x00005ea00ac477b1030ce78506496e8c2de24bf5';
const SEAPORT = ['0x0000000000000068f116a894984e2db1123eb395',
  '0x00000000000000adc04c56bf30ac9d3c0aaf14dc',
  '0x00000000000001ad428e4906ae43d8f9852d0dd6'];
const OPENSEA_FEE_RECIPIENT = '0x0000a26b00c1f0df003000390027140000faa719';
const ZERO = '0x0000000000000000000000000000000000000000';
const ZERO32 = '0x' + '00'.repeat(32);
const SELECTORS = { fulfillBasicOrder: '0xe7acab24', setApprovalForAll: '0xa22cb465', seadropMintPublic: '0x161ac21f' };
// Template only: disabled, no collections. `set --enable --collection
// 0x...` is the explicit opt-in that turns auto-approval on.
const DEFAULT = { enabled: false, origin: 'https://opensea.io', chainIds: [57073, 8453, 1],
  collections: [], feeRecipients: [OPENSEA_FEE_RECIPIENT], allowedConduitKeys: [],
  maxValueWei: '200000000000000', maxGas: '600000', maxFeePerGasWei: '5000000000',
  maxTotalFeeWei: '3000000000000000', maxQuantity: 10,
  listing: { minPriceWei: '10000000000000', maxPriceWei: '10000000000000000',
    maxDurationSec: 2592000, maxFeeBps: 1000 } };
const eq = (a, b) => String(a || '').toLowerCase() === String(b || '').toLowerCase();
const ADDR = /^0x[0-9a-fA-F]{40}$/;
const isAddr = a => typeof a === 'string' && ADDR.test(a) && !eq(a, ZERO);
const inList = (list, a) => Array.isArray(list) && list.some(x => eq(x, a));

function load() {
  let raw;
  try { raw = secureFile.readPrivateFile(FILE, 'auto-policy'); }
  catch (e) { if (e.code === 'ENOENT') return null; throw e; }
  const p = JSON.parse(raw);
  if (!p || p.enabled !== true) return null; // default/opt-out: no auto
  return validPolicy(p) ? p : null; // malformed policy: manual approval
}
// A policy that widens beyond the official contracts, names no
// collection, or carries non-positive caps is not a valid opt-in.
function validPolicy(p) {
  try {
    if (p.origin !== 'https://opensea.io') return false;
    if (!Array.isArray(p.chainIds) || !p.chainIds.length ||
        !p.chainIds.every(c => [57073, 8453, 1].includes(Number(c)))) return false;
    if (!Array.isArray(p.collections) || !p.collections.length || !p.collections.every(isAddr)) return false;
    if (!Array.isArray(p.feeRecipients) || !p.feeRecipients.every(isAddr)) return false;
    if (p.allowedConduitKeys != null &&
        (!Array.isArray(p.allowedConduitKeys) ||
         !p.allowedConduitKeys.every(k => /^0x[0-9a-fA-F]{64}$/.test(String(k))))) return false;
    for (const k of ['maxValueWei', 'maxGas', 'maxFeePerGasWei', 'maxTotalFeeWei'])
      if (BigInt(p[k]) <= 0n) return false;
    if (!Number.isInteger(Number(p.maxQuantity)) || Number(p.maxQuantity) < 1 || Number(p.maxQuantity) > 100) return false;
    const l = p.listing || {};
    if (BigInt(l.minPriceWei) < 0n || BigInt(l.maxPriceWei) <= 0n ||
        BigInt(l.minPriceWei) > BigInt(l.maxPriceWei)) return false;
    if (!(Number(l.maxDurationSec) > 0) || !(Number(l.maxFeeBps) >= 0 && Number(l.maxFeeBps) <= 10000)) return false;
    return true;
  } catch { return false; }
}
function save(p) {
  secureFile.writePrivateFileAtomic(FILE, JSON.stringify(p, null, 2) + '\n', 'auto-policy');
}
function caps(p, tx, chainId, origin) {
  if (origin !== p.origin || !p.chainIds.map(Number).includes(Number(chainId))) return null;
  let value, gas, fee;
  try {
    value = BigInt(tx.value || 0);
    gas = tx.gas != null ? BigInt(tx.gas) : (tx.gasLimit != null ? BigInt(tx.gasLimit) : null);
    fee = tx.maxFeePerGas != null ? BigInt(tx.maxFeePerGas) : (tx.gasPrice != null ? BigInt(tx.gasPrice) : null);
  } catch { return null; }
  if (value < 0n || value > BigInt(p.maxValueWei) || gas == null || fee == null ||
      gas <= 0n || fee <= 0n || gas > BigInt(p.maxGas) || fee > BigInt(p.maxFeePerGasWei)) return null;
  if (gas * BigInt(p.maxFeePerGasWei) > BigInt(p.maxTotalFeeWei) ||
      gas * fee > BigInt(p.maxTotalFeeWei)) return null;
  return { value, gas, fee };
}
// --- minimal ABI word reader: bounds-checked, address words must have
// zero high bytes. Any malformed encoding returns null (manual path).
function words(data) {
  const hex = String(data || '').toLowerCase();
  if (!/^0x([0-9a-f]{2})+$/.test(hex) || hex.length < 10) return null;
  const body = hex.slice(10);
  if (body.length % 64) return null;
  const out = [];
  for (let i = 0; i < body.length; i += 64) out.push(body.slice(i, i + 64));
  return { sel: hex.slice(0, 10), w: out };
}
const uintAt = (w, i) => (i < w.length ? BigInt('0x' + w[i]) : null);
function addrAt(w, i) {
  if (i >= w.length || !/^0{24}[0-9a-f]{40}$/.test(w[i])) return null;
  return '0x' + w[i].slice(24);
}
const bytes32At = (w, i) => (i < w.length ? '0x' + w[i] : null);
// Non-zero conduit key: operator-allowlisted AND verified on-chain
// for this chain (opts.verifiedConduitKeys, filled by the signer
// after verifyConduitKeyOnChain). Allowlist alone is not proof the
// key maps to a real conduit on this chain.
const conduitKeyOk = (p, k, opts) => eq(k, ZERO32) ||
  (inList(p.allowedConduitKeys || [], k) &&
   inList((opts && opts.verifiedConduitKeys) || [], k));

// setApprovalForAll(address,bool): operator must be the official
// OpenSea conduit, approved=true, and the NFT contract (tx.to) must be
// an allowlisted collection. Exact calldata length, zero value.
function dissectSetApproval(p, tx, d, value, chainId, opts) {
  if (value !== 0n || d.w.length !== 2 || !inList(p.collections, tx.to)) return null;
  const operator = addrAt(d.w, 0), flag = uintAt(d.w, 1);
  const conduit = CONDUITS_BY_CHAIN[Number(chainId)];
  if (!conduit || !eq(operator, conduit) || flag !== 1n) return null;
  // Live on-chain proof for THIS chain is mandatory (see header):
  // opts.conduitOperator/conduitChainId come from
  // verifyConduitOnChain in the signer, never from the dapp.
  if (!opts || Number(opts.conduitChainId) !== Number(chainId) ||
      !eq(opts.conduitOperator, conduit)) return null;
  return 'opensea-conduit-approval';
}
// SeaDrop mintPublic(address nftContract,address feeRecipient,
// address minterIfNotPayer,uint256 quantity): collection allowlisted,
// fee recipient allowlisted (official by default), tokens minted to
// the signer wallet (zero = payer) only, bounded quantity.
function dissectSeaDrop(p, tx, d, walletAddress) {
  if (!eq(tx.to, SEADROP) || d.w.length !== 4) return null;
  const nft = addrAt(d.w, 0), feeRecipient = addrAt(d.w, 1),
    minter = addrAt(d.w, 2), quantity = uintAt(d.w, 3);
  if (!inList(p.collections, nft) || !inList(p.feeRecipients, feeRecipient)) return null;
  if (!eq(minter, ZERO) && !(walletAddress && eq(minter, walletAddress))) return null;
  if (quantity == null || quantity < 1n || quantity > BigInt(p.maxQuantity)) return null;
  return 'seadrop-mint';
}
// Seaport fulfillBasicOrder(BasicOrderParameters): only native-token
// full fills (basicOrderType 0 = ETH->ERC721, 2 = ETH->ERC1155) of an
// allowlisted collection. Price dissected: tx.value must equal exactly
// considerationAmount (to offerer) + every additionalRecipient amount,
// each additional recipient allowlisted as a fee recipient, and the
// total within the value cap (checked in caps()). Conduit keys must be
// zero or explicitly allowlisted by the operator; signature and the
// dynamic tails must decode fully with no trailing bytes.
function dissectFulfill(p, tx, d, value, opts) {
  if (!inList(SEAPORT, tx.to)) return null;
  const w = d.w;
  if (uintAt(w, 0) !== 32n || w.length < 19) return null; // tuple offset
  const t = i => i + 1; // tuple field i -> word index
  const considerationToken = addrAt(w, t(0)), considerationAmount = uintAt(w, t(2)),
    offerer = addrAt(w, t(3)), offerToken = addrAt(w, t(5)),
    offerAmount = uintAt(w, t(7)), basicOrderType = uintAt(w, t(8)),
    startTime = uintAt(w, t(9)), endTime = uintAt(w, t(10)),
    offererConduitKey = bytes32At(w, t(13)), fulfillerConduitKey = bytes32At(w, t(14)),
    totalOriginal = uintAt(w, t(15));
  if (!eq(considerationToken, ZERO) || !isAddr(offerer) || !inList(p.collections, offerToken)) return null;
  if (basicOrderType !== 0n && basicOrderType !== 2n) return null;
  if (considerationAmount == null || considerationAmount <= 0n) return null;
  if (offerAmount == null || offerAmount < 1n || offerAmount > BigInt(p.maxQuantity)) return null;
  const now = BigInt(Math.floor(Date.now() / 1000));
  if (startTime == null || endTime == null || startTime > now || endTime <= now) return null;
  if (!conduitKeyOk(p, offererConduitKey, opts) || !conduitKeyOk(p, fulfillerConduitKey, opts)) return null;
  // additionalRecipients: offset (from tuple start) -> length, then
  // (amount, recipient) pairs. Signature: offset -> length + bytes.
  const recOff = uintAt(w, t(16)), sigOff = uintAt(w, t(17));
  if (recOff == null || sigOff == null || recOff % 32n || sigOff % 32n) return null;
  const recAt = 1 + Number(recOff / 32n), sigAt = 1 + Number(sigOff / 32n);
  if (recAt < 19 || sigAt < 19 || recAt >= w.length || sigAt >= w.length) return null;
  const recLen = uintAt(w, recAt);
  if (recLen == null || recLen > 16n || totalOriginal !== recLen) return null;
  if (recAt + 1 + Number(recLen) * 2 > w.length) return null;
  let total = considerationAmount;
  for (let i = 0; i < Number(recLen); i++) {
    const amount = uintAt(w, recAt + 1 + i * 2), recipient = addrAt(w, recAt + 2 + i * 2);
    if (amount == null || amount <= 0n || !inList(p.feeRecipients, recipient)) return null;
    total += amount;
  }
  const sigLen = uintAt(w, sigAt);
  if (sigLen !== 65n && sigLen !== 64n) return null;
  const sigWords = Number((sigLen + 31n) / 32n);
  if (sigAt + 1 + sigWords > w.length) return null;
  // No trailing/unaccounted words beyond the two dynamic tails.
  const end = Math.max(recAt + 1 + Number(recLen) * 2, sigAt + 1 + sigWords);
  if (end !== w.length) return null;
  if (total !== value || total > BigInt(p.maxValueWei)) return null;
  return 'seaport-fulfill';
}
function matchTx(tx, chainId, origin, walletAddress, opts) {
  const p = load(); if (!p) return null;
  const c = caps(p, tx, chainId, origin); if (!c) return null;
  const d = words(tx.data); if (!d) return null;
  let kind = null;
  if (d.sel === SELECTORS.fulfillBasicOrder) kind = dissectFulfill(p, tx, d, c.value, opts);
  else if (d.sel === SELECTORS.seadropMintPublic) kind = dissectSeaDrop(p, tx, d, walletAddress);
  else if (d.sel === SELECTORS.setApprovalForAll) kind = dissectSetApproval(p, tx, d, c.value, chainId, opts);
  if (!kind) return null;
  return { auto: true, kind, ap: { origin, chainId: Number(chainId), autoPolicy: true },
    value: c.value, maxGas: BigInt(p.maxGas), maxFeePerGas: BigInt(p.maxFeePerGasWei),
    maxTotalFee: BigInt(p.maxTotalFeeWei), gasLimit: c.gas, feePerGas: c.fee };
}
// Seaport listing (OrderComponents typed data): offerer is the signer
// wallet, offered items are allowlisted-collection NFTs, consideration
// is native token only and every recipient is the seller or an
// allowlisted fee recipient (fees bounded by maxFeeBps of the total),
// price within [min,max], open order type, sane time window, conduit
// key zero or explicitly allowlisted.
function matchTyped(t, chainId, origin, walletAddress, opts) {
  const p = load(); if (!p) return null;
  if (origin !== p.origin || !p.chainIds.map(Number).includes(Number(chainId))) return null;
  const d = (t && t.domain) || {}, m = (t && t.message) || {};
  if (Number(d.chainId) !== Number(chainId) || !inList(SEAPORT, d.verifyingContract)) return null;
  if (!/seaport/i.test(String(d.name || '')) || t.primaryType !== 'OrderComponents') return null;
  if (!walletAddress || !eq(m.offerer, walletAddress)) return null;
  if (![0, 1].includes(Number(m.orderType))) return null; // open orders only
  if (!conduitKeyOk(p, m.conduitKey || ZERO32, opts)) return null;
  if (!Array.isArray(m.offer) || !m.offer.length || m.offer.length > 16 ||
      !Array.isArray(m.consideration) || !m.consideration.length || m.consideration.length > 16) return null;
  for (const o of m.offer) {
    if (![2, 3].includes(Number(o.itemType)) || !inList(p.collections, o.token)) return null;
    let start, end;
    try { start = BigInt(o.startAmount); end = BigInt(o.endAmount); } catch { return null; }
    if (start <= 0n || start !== end || start > BigInt(p.maxQuantity)) return null;
  }
  let total = 0n, sellerTotal = 0n, feeTotal = 0n;
  for (const c of m.consideration) {
    if (Number(c.itemType) !== 0 || !eq(c.token, ZERO) || !isAddr(c.recipient)) return null;
    let start, end;
    try { start = BigInt(c.startAmount); end = BigInt(c.endAmount); } catch { return null; }
    if (start <= 0n || start !== end) return null;
    if (eq(c.recipient, walletAddress)) sellerTotal += start;
    else if (inList(p.feeRecipients, c.recipient)) feeTotal += start;
    else return null; // any other recipient: manual approval only
    total += start;
  }
  if (sellerTotal <= 0n) return null;
  if (feeTotal * 10000n > total * BigInt(p.listing.maxFeeBps)) return null;
  if (total < BigInt(p.listing.minPriceWei) || total > BigInt(p.listing.maxPriceWei)) return null;
  const now = Math.floor(Date.now() / 1000), start = Number(m.startTime), end = Number(m.endTime);
  if (!Number.isFinite(start) || !Number.isFinite(end) ||
      !(start <= now + 300 && end > now && end - start <= Number(p.listing.maxDurationSec))) return null;
  return { auto: true, kind: 'seaport-listing', totalWei: total.toString() };
}

// --- live conduit verification -------------------------------------
// rpcCall(method, params) -> Promise<result hex>. Injected so tests
// run offline with a mock; the signer passes its chain RPC. Every
// failure returns null (manual approval), never throws into signing.
async function verifyConduitKeyOnChain(chainId, conduitKey, rpcCall) {
  try {
    if (typeof rpcCall !== 'function') return null;
    if (!/^0x[0-9a-fA-F]{64}$/.test(String(conduitKey || ''))) return null;
    const cid = await rpcCall('eth_chainId', []);
    if (parseInt(cid, 16) !== Number(chainId)) return null;
    const controllerCode = await rpcCall('eth_getCode',
      [CONDUIT_CONTROLLER, 'latest']);
    if (!controllerCode || controllerCode === '0x') return null;
    const raw = await rpcCall('eth_call', [{
      to: CONDUIT_CONTROLLER,
      data: GET_CONDUIT_SELECTOR + String(conduitKey).slice(2).toLowerCase(),
    }, 'latest']);
    const hex = String(raw || '').toLowerCase();
    if (!/^0x[0-9a-f]{128}$/.test(hex)) return null;
    const operator = '0x' + hex.slice(2 + 24, 2 + 64);
    const exists = BigInt('0x' + hex.slice(2 + 64)) === 1n;
    if (!exists || eq(operator, ZERO)) return null;
    const conduitCode = await rpcCall('eth_getCode', [operator, 'latest']);
    if (!conduitCode || conduitCode === '0x') return null;
    return operator;
  } catch { return null; }
}
// Standard OpenSea conduit: verified operator must also equal the
// expected per-chain address. Returns opts for matchTx, or null.
async function verifyConduitOnChain(chainId, rpcCall) {
  const expected = CONDUITS_BY_CHAIN[Number(chainId)];
  if (!expected) return null;
  const operator = await verifyConduitKeyOnChain(
    chainId, OPENSEA_CONDUIT_KEY, rpcCall);
  if (!operator || !eq(operator, expected)) return null;
  return { conduitOperator: operator, conduitChainId: Number(chainId) };
}
if (require.main === module) {
  const cmd = process.argv[2], args = process.argv.slice(3);
  const opt = name => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : null; };
  const optAll = name => args.flatMap((a, i) => (a === name && args[i + 1] ? [args[i + 1]] : []));
  if (cmd === 'set') {
    if (!args.includes('--enable')) {
      console.error('auto-policy TIDAK diaktifkan: opt-in eksplisit wajib, pakai: node auto-policy.js set --enable --collection 0x... [--collection 0x...] [--fee-recipient 0x...] [--conduit-key 0x...] [--min-listing-wei N]');
      process.exit(1);
    }
    const collections = optAll('--collection');
    if (!collections.length || !collections.every(isAddr)) {
      console.error('auto-policy TIDAK diaktifkan: --collection 0x... (alamat koleksi yang diizinkan) wajib minimal satu');
      process.exit(1);
    }
    const p = JSON.parse(JSON.stringify(DEFAULT));
    p.enabled = true; p.collections = collections;
    const fees = optAll('--fee-recipient');
    if (fees.length) { if (!fees.every(isAddr)) { console.error('--fee-recipient tidak valid'); process.exit(1); } p.feeRecipients = fees; }
    const keys = optAll('--conduit-key');
    if (keys.length) { if (!keys.every(k => /^0x[0-9a-fA-F]{64}$/.test(k))) { console.error('--conduit-key tidak valid'); process.exit(1); } p.allowedConduitKeys = keys; }
    const min = opt('--min-listing-wei');
    if (min) p.listing.minPriceWei = min;
    if (!validPolicy(p)) { console.error('auto-policy tidak valid, tidak disimpan'); process.exit(1); }
    save(p); console.log('auto-policy AKTIF (opt-in operator) tersimpan', FILE);
  } else if (cmd === 'show') {
    const p = load();
    console.log(p ? JSON.stringify(p, null, 2) : 'auto-policy tidak aktif (default mati / belum opt-in)');
  } else if (cmd === 'off') {
    let p; try { p = JSON.parse(secureFile.readPrivateFile(FILE, 'auto-policy')); } catch { p = JSON.parse(JSON.stringify(DEFAULT)); }
    p.enabled = false; save(p); console.log('auto-policy mati');
  } else {
    console.log('pakai: node auto-policy.js set --enable --collection 0x... | show | off');
    process.exit(1);
  }
}
module.exports = { FILE, DEFAULT, SELECTORS, CONDUIT, CONDUITS_BY_CHAIN, SEADROP, SEAPORT,
  CONDUIT_CONTROLLER, OPENSEA_CONDUIT_KEY,
  OPENSEA_FEE_RECIPIENT, load, save, validPolicy, matchTx, matchTyped,
  verifyConduitOnChain, verifyConduitKeyOnChain };
