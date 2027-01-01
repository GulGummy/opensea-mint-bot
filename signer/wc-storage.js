// Persistent WalletConnect storage (IKeyValueStorage) in a private file.
// Default: ~/.agent-wallet/wc-storage.json (dir 0700, file 0600, atomic
// write via O_EXCL tmp+rename). Override with AGENT_WALLET_WC_STORAGE.
// Contains session keys: treat like a credential, never commit/share.
// Reads go through secure-file.js: O_NOFOLLOW descriptor + fstat,
// regular file, owner-owned, no group/other permission bits. A loose,
// symlinked, foreign-owned or corrupt file fails closed instead of
// being silently chmod-fixed or treated as empty.
const path = require('path'), os = require('os');
const secureFile = require('./secure-file');
const FILE = process.env.AGENT_WALLET_WC_STORAGE ||
  path.join(os.homedir(), '.agent-wallet', 'wc-storage.json');

function readJsonPrivate(file, label) {
  let raw;
  try { raw = secureFile.readPrivateFile(file, label); }
  catch (e) { if (e.code === 'ENOENT') return null; throw e; }
  let data;
  try { data = JSON.parse(raw); }
  catch { throw new Error('STOP file ' + label + ' korup (bukan JSON valid): ' + file); }
  if (!data || typeof data !== 'object' || Array.isArray(data))
    throw new Error('STOP file ' + label + ' korup (bukan objek JSON): ' + file);
  return data;
}

class FileKeyValueStorage {
  constructor(file = FILE) {
    this.file = file;
    secureFile.ensurePrivateDir(path.dirname(file), 'storage WC');
    this.data = readJsonPrivate(file, 'storage WC') || {};
  }
  persist() {
    secureFile.writePrivateFileAtomic(
      this.file, JSON.stringify(this.data), 'storage WC');
  }
  async getKeys() { return Object.keys(this.data); }
  async getItem(key) { return this.data[key]; }
  async setItem(key, value) { this.data[key] = value; this.persist(); }
  async removeItem(key) { delete this.data[key]; this.persist(); }
}
// Registry of sessions approved through the gate: topic -> {origin,...}.
// Restored sessions must match this registry (or, for sessions created
// before this registry existed, at least the origin allowlist).
// Missing registry = empty; symlinked/loose/corrupt registry throws
// (fail closed) instead of silently dropping the approval record.
const REGISTRY = process.env.AGENT_WALLET_WC_REGISTRY ||
  path.join(path.dirname(FILE), 'wc-approved-sessions.json');
function loadRegistry() {
  return readJsonPrivate(REGISTRY, 'registry WC') || {};
}
function saveRegistry(reg) {
  secureFile.writePrivateFileAtomic(
    REGISTRY, JSON.stringify(reg), 'registry WC');
}
module.exports = { FileKeyValueStorage, loadRegistry, saveRegistry, FILE, REGISTRY };
