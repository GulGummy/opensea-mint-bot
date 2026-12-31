// Fast pre-sign check: selector, value, dangerous functions, including
// danger wrapped inside multicall/aggregate batches. No network.
// Returns every danger selector found (outer + nested); gate.js requires
// allowDanger to list ALL of them. Nesting deeper than MAX_DEPTH, a wrapper
// that cannot be decoded, or too many inner calls set tooDeep/undecodable:
// gate.js rejects those outright (allowDanger cannot waive them), so a
// danger hidden past the peek depth can never slip through as 'just a
// multicall selector'.
const DANGER = {
  '0x095ea7b3': 'approve token', '0xa22cb465': 'setApprovalForAll',
  '0x23b872dd': 'transferFrom', '0x42842e0e': 'safeTransferFrom',
  '0xb88d4fde': 'safeTransferFrom(data)', '0xa9059cbb': 'transfer',
  '0x2e1a7d4d': 'withdraw', '0x853828b6': 'burnFrom',
  '0xd505accf': 'permit', '0x39509351': 'increaseAllowance',
  '0x87517c45': 'permit2 approve',
  '0xac9650d8': 'multicall(bytes[])', '0x5ae401dc': 'multicall(uint256,bytes[])',
  '0x252dba42': 'aggregate((address,bytes)[])', '0xbce38bd7': 'tryAggregate(bool,(address,bytes)[])',
  '0x82ad56cb': 'aggregate3((address,bool,bytes)[])', '0x174dea71': 'aggregate3Value((address,bool,uint256,bytes)[])',
};
const word = (hex, byteOff) => { const s = hex.slice(byteOff * 2, byteOff * 2 + 64); return s.length === 64 ? BigInt('0x' + s) : null; };
// Return null on malformed/out-of-bounds encoding (never a partial list):
// a wrapper we cannot fully decode is undecodable, not 'no inner danger'.
function sliceBytes(hex, at, n) {
  if (n == null || n > 1000000n || at < 0 || (at + 32 + Number(n)) * 2 > hex.length) return null;
  return '0x' + hex.slice((at + 32) * 2, (at + 32 + Number(n)) * 2);
}
function decodeBytesArray(hex, headOff) {
  const out = [], rel = word(hex, headOff); if (rel == null) return null;
  const base = 4 + Number(rel), len = word(hex, base); if (len == null || len > 256n) return null;
  for (let i = 0; i < Number(len); i++) {
    const off = word(hex, base + 32 + i * 32); if (off == null) return null;
    const at = base + 32 + Number(off), inner = sliceBytes(hex, at, word(hex, at));
    if (inner == null) return null;
    out.push(inner);
  }
  return out;
}
function decodeTupleBytesArray(hex, headOff, bytesField) {
  const out = [], rel = word(hex, headOff); if (rel == null) return null;
  const base = 4 + Number(rel), len = word(hex, base); if (len == null || len > 256n) return null;
  for (let i = 0; i < Number(len); i++) {
    const off = word(hex, base + 32 + i * 32); if (off == null) return null;
    const tuple = base + 32 + Number(off);
    const boff = word(hex, tuple + bytesField * 32); if (boff == null) return null;
    const at = tuple + Number(boff), inner = sliceBytes(hex, at, word(hex, at));
    if (inner == null) return null;
    out.push(inner);
  }
  return out;
}
function innerCalls(sel, hex) {
  if (sel === '0xac9650d8') return decodeBytesArray(hex, 4);
  if (sel === '0x5ae401dc') return decodeBytesArray(hex, 36);
  if (sel === '0x252dba42') return decodeTupleBytesArray(hex, 4, 1);
  if (sel === '0xbce38bd7') return decodeTupleBytesArray(hex, 36, 1);
  if (sel === '0x82ad56cb') return decodeTupleBytesArray(hex, 4, 2);
  if (sel === '0x174dea71') return decodeTupleBytesArray(hex, 4, 3);
  return [];
}
const WRAPPERS = new Set(['0xac9650d8', '0x5ae401dc', '0x252dba42', '0xbce38bd7', '0x82ad56cb', '0x174dea71']);
const MAX_DEPTH = 8, MAX_CALLS = 512;
function collect(data, depth, out, state) {
  const hex = String(data || '0x').replace(/^0x/, '').toLowerCase();
  const sel = '0x' + hex.slice(0, 8);
  if (DANGER[sel]) out.push({ selector: sel, name: DANGER[sel] });
  if (!WRAPPERS.has(sel)) return sel;
  if (depth >= MAX_DEPTH) { state.tooDeep = true; state.reason = 'multicall bersarang > ' + MAX_DEPTH + ' lapis'; return sel; }
  const inners = innerCalls(sel, hex);
  if (inners == null) { state.undecodable = true; state.reason = 'isi multicall/aggregate tidak bisa didecode penuh'; return sel; }
  state.calls += inners.length;
  if (state.calls > MAX_CALLS) { state.tooDeep = true; state.reason = 'inner call > ' + MAX_CALLS; return sel; }
  for (const inner of inners) collect(inner, depth + 1, out, state);
  return sel;
}
function check(tx) {
  const dangers = [], state = { calls: 0 };
  const raw = String(tx.data || '0x');
  if (!/^0x([0-9a-fA-F]{2})*$/.test(raw) || (raw.length > 2 && raw.length < 10)) {
    state.undecodable = true; state.reason = 'data tx bukan hex genap / selector tidak utuh';
    return { selector: '0x', value: '0', dangers, danger: null, block: true,
      tooDeep: false, undecodable: true, reason: state.reason };
  }
  const sel = collect(tx.data || '0x', 0, dangers, state);
  const value = BigInt(tx.value || 0);
  return { selector: sel, value: value.toString(), dangers,
    danger: dangers.length ? dangers.map(d => d.name).join(', ') : null,
    block: dangers.length > 0 || !!state.tooDeep || !!state.undecodable,
    tooDeep: !!state.tooDeep, undecodable: !!state.undecodable, reason: state.reason || null };
}
if (require.main === module) console.log(check({ data: process.argv[2] || '0x', value: process.argv[3] || 0 }));
module.exports = { check, DANGER, MAX_DEPTH, MAX_CALLS };
