// Secure local-file handling for signer secrets/state.
//
// Rules (fail closed, POSIX): open with O_NOFOLLOW so a symlink swap
// cannot redirect the read, fstat the descriptor that was actually
// opened (no check-then-open race), require a regular file owned by
// the current user, and require private permissions. Secret files
// (private key) must be exactly 0600; state/approval files must have
// no group/other bits. On platforms without POSIX uid/mode semantics
// or O_NOFOLLOW (e.g. Windows) verification is impossible, so reads
// of secret/state files are refused instead of pretending the checks
// applied. File contents are never included in errors or logs.
const fs = require('fs'), path = require('path'), crypto = require('crypto');

function assertVerifiable(label) {
  if (process.platform === 'win32' || !process.getuid ||
      fs.constants.O_NOFOLLOW == null)
    throw new Error('STOP keamanan file ' + label +
      ' tidak bisa diverifikasi di platform ini (butuh POSIX uid/mode + O_NOFOLLOW); ditolak');
}

function checkStat(st, file, label, exact600) {
  if (!st.isFile())
    throw new Error('STOP file ' + label + ' bukan file reguler: ' + file);
  if (st.uid !== process.getuid())
    throw new Error('STOP file ' + label + ' bukan milik user ini: ' + file);
  const mode = st.mode & 0o777;
  if (exact600 ? mode !== 0o600 : (mode & 0o077) !== 0)
    throw new Error('STOP file ' + label + ' izinnya ' +
      mode.toString(8) + ', wajib ' + (exact600 ? 'persis 600' : '600') +
      ' (chmod 600): ' + file);
}

// Read a private file through a single O_NOFOLLOW descriptor.
// exact600=true for private-key material.
function readPrivateFile(file, label, exact600 = false) {
  assertVerifiable(label);
  let fd;
  try {
    fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  } catch (e) {
    if (e.code === 'ELOOP')
      throw new Error('STOP file ' + label + ' adalah symlink; ditolak: ' + file);
    throw e; // ENOENT etc. keep their code for callers
  }
  try {
    checkStat(fs.fstatSync(fd), file, label, exact600);
    return fs.readFileSync(fd, 'utf8');
  } finally { fs.closeSync(fd); }
}

function readSecretFile(file, label = 'key') {
  return readPrivateFile(file, label, true);
}

// Private directory: create 0700 if needed, refuse symlink/non-dir/
// foreign owner, tighten loose mode. Checked with lstat after mkdir.
function ensurePrivateDir(dir, label = 'state') {
  assertVerifiable(label);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const st = fs.lstatSync(dir);
  if (st.isSymbolicLink() || !st.isDirectory())
    throw new Error('STOP folder ' + label + ' bukan direktori asli: ' + dir);
  if (st.uid !== process.getuid())
    throw new Error('STOP folder ' + label + ' bukan milik user ini: ' + dir);
  if (st.mode & 0o077) fs.chmodSync(dir, 0o700);
  return dir;
}

// Atomic private write: O_EXCL tmp file (0600) in the same private
// directory, fsync, rename over the target. A pre-planted symlink at
// the tmp path fails O_EXCL instead of being followed.
function writePrivateFileAtomic(file, content, label = 'state') {
  ensurePrivateDir(path.dirname(file), label);
  const tmp = file + '.tmp.' + process.pid + '.' +
    crypto.randomBytes(4).toString('hex');
  let fd;
  try {
    fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT |
      fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
    fs.writeSync(fd, content);
    fs.fsyncSync(fd);
    fs.closeSync(fd); fd = null;
    fs.renameSync(tmp, file);
  } catch (e) {
    if (fd != null) { try { fs.closeSync(fd); } catch {} }
    try { fs.unlinkSync(tmp); } catch {}
    throw e;
  }
}

module.exports = { readPrivateFile, readSecretFile, ensurePrivateDir,
  writePrivateFileAtomic };
