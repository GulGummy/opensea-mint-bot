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
//
// Directory race: path-based checks alone can be swapped between
// check and use by another local user who can write the parent.
// So (a) every ancestor of the real parent path must be owned by
// this user or root and must NOT be group/other-writable (sticky
// dirs like /tmp are OK: only the owner can rename inside them),
// (b) directories are opened O_DIRECTORY|O_NOFOLLOW and verified /
// tightened through that descriptor (fstat/fchmod, never chmod by
// path), and (c) the parent directory identity (dev+ino) is
// re-checked after opening/writing; a swap aborts. A same-uid
// attacker is out of scope: they can already read the key file.
const fs = require('fs'), path = require('path'), crypto = require('crypto');

function assertVerifiable(label) {
  if (process.platform === 'win32' || !process.getuid ||
      fs.constants.O_NOFOLLOW == null || fs.constants.O_DIRECTORY == null)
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

// Ancestors of a real (symlink-free) directory path must not let
// another local user swap components: owner is us or root, and no
// group/other write bit unless the sticky bit protects renames.
function assertAncestorsSafe(realDir, label) {
  const parts = realDir.split(path.sep).filter(Boolean);
  let cur = path.sep;
  const chain = [cur];
  for (const part of parts) { cur = path.join(cur, part); chain.push(cur); }
  for (const dir of chain) {
    const st = fs.lstatSync(dir);
    if (st.isSymbolicLink() || !st.isDirectory())
      throw new Error('STOP folder induk ' + label +
        ' bukan direktori asli: ' + dir);
    if (st.uid !== process.getuid() && st.uid !== 0)
      throw new Error('STOP folder induk ' + label +
        ' milik user lain: ' + dir);
    const writableByOthers = st.mode & 0o022;
    const sticky = st.mode & 0o1000;
    if (writableByOthers && !sticky)
      throw new Error('STOP folder induk ' + label + ' bisa ditulis ' +
        'user lain (race tukar folder): ' + dir +
        ' -- pindahkan ke folder privat 700');
  }
}

// Open a directory descriptor without following a final symlink.
// private=true: owner must be this user and loose mode is tightened
// through the descriptor. private=false (parent of a secret file,
// e.g. home or /tmp): owner may be this user or root, mode is left
// alone -- only the ancestor-safety rules above apply.
function openDirVerified(dir, label, priv) {
  assertVerifiable(label);
  const abs = path.resolve(dir);
  const st = fs.lstatSync(abs); // ENOENT propagates: reads never create
  if (st.isSymbolicLink() || !st.isDirectory())
    throw new Error('STOP folder ' + label + ' bukan direktori asli: ' + dir);
  const real = fs.realpathSync(abs);
  assertAncestorsSafe(real, label);
  const fd = fs.openSync(real,
    fs.constants.O_RDONLY | fs.constants.O_DIRECTORY |
    fs.constants.O_NOFOLLOW);
  try {
    const fst = fs.fstatSync(fd);
    if (!fst.isDirectory())
      throw new Error('STOP folder ' + label + ' bukan direktori: ' + dir);
    if (priv ? fst.uid !== process.getuid()
             : (fst.uid !== process.getuid() && fst.uid !== 0))
      throw new Error('STOP folder ' + label +
        ' bukan milik user ini: ' + dir);
    if (priv && (fst.mode & 0o077)) fs.fchmodSync(fd, 0o700);
    return { fd, real, dev: fst.dev, ino: fst.ino, priv: !!priv,
             close() { try { fs.closeSync(fd); } catch {} } };
  } catch (e) { try { fs.closeSync(fd); } catch {} throw e; }
}

function openPrivateDir(dir, label) {
  assertVerifiable(label);
  const abs = path.resolve(dir);
  let st = null;
  try { st = fs.lstatSync(abs); }
  catch (e) { if (e.code !== 'ENOENT') throw e; }
  if (!st) {
    // Create missing components one by one (0700); existing
    // ancestors are only verified, never tightened. Recursive
    // mkdir by path would happily follow a planted symlink.
    const parent = path.dirname(abs);
    if (parent !== abs) {
      let pst = null;
      try { pst = fs.lstatSync(parent); }
      catch (e) { if (e.code !== 'ENOENT') throw e; }
      if (pst) openDirVerified(parent, label, false).close();
      else openPrivateDir(parent, label).close();
    }
    try { fs.mkdirSync(abs, { mode: 0o700 }); }
    catch (e) { if (e.code !== 'EEXIST') throw e; }
  }
  return openDirVerified(abs, label, true);
}

// Re-open and confirm the directory is still the same inode.
function assertDirUnchanged(opened, label) {
  const again = openDirVerified(opened.real, label, opened.priv);
  try {
    if (again.dev !== opened.dev || again.ino !== opened.ino)
      throw new Error('STOP folder ' + label +
        ' tertukar di tengah operasi (race); dibatalkan');
  } finally { again.close(); }
}

// Private directory: create 0700 if needed, refuse symlink/non-dir/
// foreign owner/other-writable ancestors, tighten loose mode via fd.
function ensurePrivateDir(dir, label = 'state') {
  const opened = openPrivateDir(dir, label);
  opened.close();
  return opened.real;
}

// Read a private file through a single O_NOFOLLOW descriptor, with
// the parent chain verified before and re-checked after the open.
// exact600=true for private-key material.
function readPrivateFile(file, label, exact600 = false) {
  assertVerifiable(label);
  const abs = path.resolve(file);
  const parent = openDirVerified(path.dirname(abs), label, false);
  let fd;
  try {
    try {
      fd = fs.openSync(path.join(parent.real, path.basename(abs)),
        fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    } catch (e) {
      if (e.code === 'ELOOP')
        throw new Error('STOP file ' + label +
          ' adalah symlink; ditolak: ' + file);
      throw e; // ENOENT etc. keep their code for callers
    }
    try {
      checkStat(fs.fstatSync(fd), file, label, exact600);
      assertDirUnchanged(parent, label);
      return fs.readFileSync(fd, 'utf8');
    } finally { fs.closeSync(fd); }
  } finally { parent.close(); }
}

function readSecretFile(file, label = 'key') {
  return readPrivateFile(file, label, true);
}

// Atomic private write: O_EXCL tmp file (0600) in the same private
// directory, fsync, rename over the target. A pre-planted symlink at
// the tmp path fails O_EXCL instead of being followed. The parent
// directory identity is verified before the rename, so a swapped
// directory aborts instead of receiving the state file.
function writePrivateFileAtomic(file, content, label = 'state') {
  const abs = path.resolve(file);
  const parent = openPrivateDir(path.dirname(abs), label);
  const target = path.join(parent.real, path.basename(abs));
  const tmp = target + '.tmp.' + process.pid + '.' +
    crypto.randomBytes(4).toString('hex');
  let fd;
  try {
    fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT |
      fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.uid !== process.getuid() ||
        (st.mode & 0o777) !== 0o600)
      throw new Error('STOP file tmp ' + label + ' tidak privat; dibatalkan');
    fs.writeSync(fd, content);
    fs.fsyncSync(fd);
    fs.closeSync(fd); fd = null;
    assertDirUnchanged(parent, label);
    fs.renameSync(tmp, target);
    assertDirUnchanged(parent, label);
  } catch (e) {
    if (fd != null) { try { fs.closeSync(fd); } catch {} }
    try { fs.unlinkSync(tmp); } catch {}
    throw e;
  } finally { parent.close(); }
}

module.exports = { readPrivateFile, readSecretFile, ensurePrivateDir,
  writePrivateFileAtomic, openPrivateDir, openDirVerified,
  assertAncestorsSafe };
