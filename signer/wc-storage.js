// Persistent WalletConnect storage (IKeyValueStorage) in a private file.
// Default: ~/.agent-wallet/wc-storage.json (dir 0700, file 0600, atomic
// write via tmp+rename). Override with AGENT_WALLET_WC_STORAGE.
// Contains session keys: treat like a credential, never commit/share.
const fs = require('fs'), path = require('path'), os = require('os');
const FILE = process.env.AGENT_WALLET_WC_STORAGE ||
  path.join(os.homedir(), '.agent-wallet', 'wc-storage.json');
function ensurePrivateDir(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const st = fs.lstatSync(dir);
  if (st.isSymbolicLink() || !st.isDirectory()) throw new Error('STOP folder storage WC bukan direktori asli: ' + dir);
  if (process.getuid && st.uid !== process.getuid()) throw new Error('STOP folder storage WC bukan milik user ini: ' + dir);
  if (st.mode & 0o077) fs.chmodSync(dir, 0o700);
}
class FileKeyValueStorage {
  constructor(file = FILE) {
    this.file = file;
    ensurePrivateDir(path.dirname(file));
    this.data = {};
    try {
      const st = fs.lstatSync(file);
      if (st.isSymbolicLink() || !st.isFile()) throw new Error('STOP file storage WC bukan file asli: ' + file);
      if (process.getuid && st.uid !== process.getuid()) throw new Error('STOP file storage WC bukan milik user ini: ' + file);
      if (st.mode & 0o077) fs.chmodSync(file, 0o600);
      this.data = JSON.parse(fs.readFileSync(file, 'utf8')) || {};
    } catch (e) { if (e.code !== 'ENOENT') throw e; }
  }
  persist() {
    ensurePrivateDir(path.dirname(this.file));
    const tmp = this.file + '.tmp.' + process.pid;
    fs.writeFileSync(tmp, JSON.stringify(this.data), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
    fs.chmodSync(this.file, 0o600);
  }
  async getKeys() { return Object.keys(this.data); }
  async getItem(key) { return this.data[key]; }
  async setItem(key, value) { this.data[key] = value; this.persist(); }
  async removeItem(key) { delete this.data[key]; this.persist(); }
}
// Registry of sessions approved through the gate: topic -> {origin,...}.
// Restored sessions must match this registry (or, for sessions created
// before this registry existed, at least the origin allowlist).
const REGISTRY = process.env.AGENT_WALLET_WC_REGISTRY ||
  path.join(path.dirname(FILE), 'wc-approved-sessions.json');
function loadRegistry() {
  try {
    const st = fs.lstatSync(REGISTRY);
    if (st.isSymbolicLink() || !st.isFile()) return {};
    if (st.mode & 0o077) fs.chmodSync(REGISTRY, 0o600);
    return JSON.parse(fs.readFileSync(REGISTRY, 'utf8')) || {};
  } catch { return {}; }
}
function saveRegistry(reg) {
  ensurePrivateDir(path.dirname(REGISTRY));
  const tmp = REGISTRY + '.tmp.' + process.pid;
  fs.writeFileSync(tmp, JSON.stringify(reg), { mode: 0o600 });
  fs.renameSync(tmp, REGISTRY);
  fs.chmodSync(REGISTRY, 0o600);
}
module.exports = { FileKeyValueStorage, loadRegistry, saveRegistry, FILE, REGISTRY };
