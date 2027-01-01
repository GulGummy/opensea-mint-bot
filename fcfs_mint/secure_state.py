"""File state JSON lokal aman symlink (Radar + idempotency).

Satu pola untuk semua state persisten yang menentukan mint boleh
jalan atau tidak:

- folder parent adalah folder khusus izin persis 700. Folder yang
  sudah ada hanya diverifikasi (direktori asli bukan symlink,
  milik user saat ini, 700) dan TIDAK pernah di-chmod; tidak aman
  = fail closed, izin lama dibiarkan apa adanya. Folder khusus
  hanya dibuat 700 bila belum ada; ancestor lama di atasnya hanya
  diverifikasi, tidak diubah.
- file lock/state dibuka lewat descriptor parent terverifikasi
  (``dir_fd``) dengan ``O_NOFOLLOW`` lalu ``fstat``: symlink,
  bukan file reguler, atau milik user lain ditolak. Baca state
  hanya dari descriptor yang sudah terverifikasi itu, tidak
  pernah membuka ulang lewat path.
- tulis atomik: temp unik acak di folder yang sama dibuka
  ``O_CREAT|O_EXCL|O_NOFOLLOW`` izin 600 (temp/symlink yang
  ditanam duluan tidak pernah diikuti/ditimpa), fsync file,
  ``os.replace`` lewat ``dir_fd``, lalu fsync folder. State lama
  yang berupa symlink ditolak sebelum replace, jadi target
  symlink tidak pernah tertimpa dan symlink-nya tidak dihapus
  diam-diam.
"""
import contextlib
import os
import secrets
import stat


def _flags(base):
    flags = base
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    return flags


def _dir_flags():
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    return _flags(flags)


def _owner_ok(st):
    return not hasattr(os, "getuid") or st.st_uid == os.getuid()


def _verify_parent_stat(parent, st, label, error_cls):
    if stat.S_ISLNK(st.st_mode):
        raise error_cls(
            "folder parent %s %s adalah symlink; ditolak, pakai "
            "folder khusus asli izin 700" % (label, parent))
    if not stat.S_ISDIR(st.st_mode):
        raise error_cls(
            "folder parent %s %s bukan direktori; ditolak"
            % (label, parent))
    if not _owner_ok(st):
        raise error_cls(
            "folder parent %s %s bukan milik user saat ini; "
            "ditolak tanpa mengubah izinnya" % (label, parent))
    mode = stat.S_IMODE(st.st_mode)
    if mode != 0o700:
        raise error_cls(
            "folder parent %s %s izinnya %o, wajib persis 700; "
            "folder lama tidak di-chmod otomatis, pindahkan "
            "state_file ke folder khusus 700"
            % (label, parent, mode))


def _open_verified_parent(parent, label, error_cls, before=None):
    """Buka parent terverifikasi; return fd (pemanggil menutup)."""
    try:
        st = os.lstat(parent)
    except OSError as err:
        raise error_cls(
            "folder parent %s %s tidak bisa diverifikasi (%s); "
            "ditolak" % (label, parent, err)) from err
    _verify_parent_stat(parent, st, label, error_cls)
    if before is not None and (st.st_dev, st.st_ino) != before:
        raise error_cls(
            "folder parent %s %s berubah saat diverifikasi; "
            "ditolak" % (label, parent))
    try:
        fd = os.open(parent, _dir_flags())
    except OSError as err:
        raise error_cls(
            "folder parent %s %s tidak bisa dibuka aman (%s); "
            "ditolak" % (label, parent, err)) from err
    try:
        fst = os.fstat(fd)
        _verify_parent_stat(parent, fst, label, error_cls)
        if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
            raise error_cls(
                "folder parent %s %s berubah saat diverifikasi; "
                "ditolak" % (label, parent))
    except BaseException:
        os.close(fd)
        raise
    return fd


def _verify_existing_ancestor(ancestor, label, error_cls):
    """Ancestor lama di atas folder khusus: tidak di-chmod."""
    try:
        st = os.stat(ancestor)
    except OSError as err:
        raise error_cls(
            "folder induk %s %s tidak bisa diverifikasi (%s); "
            "ditolak" % (label, ancestor, err)) from err
    if not stat.S_ISDIR(st.st_mode):
        raise error_cls(
            "folder induk %s %s bukan direktori; ditolak"
            % (label, ancestor))
    if hasattr(os, "getuid") and st.st_uid not in (os.getuid(), 0):
        raise error_cls(
            "folder induk %s %s milik user lain; ditolak tanpa "
            "mengubah izinnya" % (label, ancestor))
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o002 and not mode & 0o1000:
        raise error_cls(
            "folder induk %s %s bisa ditulis semua user; "
            "ditolak, pakai folder khusus 700 di bawah folder "
            "yang aman" % (label, ancestor))


def _create_dedicated_parent(parent, label, error_cls):
    """Buat folder khusus yang belum ada, izin persis 700.

    Komponen lama di atasnya hanya diverifikasi, tidak pernah
    di-chmod. Hanya folder yang baru dibuat proses ini yang boleh
    di-fchmod ke 700 (melawan umask/setgid warisan).
    """
    missing = []
    cursor = parent
    while True:
        try:
            os.lstat(cursor)
            break
        except FileNotFoundError:
            missing.append(cursor)
            upper = os.path.dirname(cursor)
            if upper == cursor:
                break
            cursor = upper
        except OSError as err:
            raise error_cls(
                "folder parent %s %s tidak bisa diperiksa (%s); "
                "ditolak" % (label, parent, err)) from err
    _verify_existing_ancestor(cursor, label, error_cls)
    for path in reversed(missing):
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            # Proses lain membuat duluan: folder existing,
            # verifikasi saja tanpa chmod.
            fd = _open_verified_parent(path, label, error_cls)
            os.close(fd)
            continue
        except OSError as err:
            raise error_cls(
                "folder khusus %s %s tidak bisa dibuat (%s); "
                "ditolak" % (label, path, err)) from err
        try:
            fd = os.open(path, _dir_flags())
        except OSError as err:
            raise error_cls(
                "folder khusus %s %s tidak bisa dibuka aman (%s); "
                "ditolak" % (label, path, err)) from err
        try:
            fst = os.fstat(fd)
            if not stat.S_ISDIR(fst.st_mode) or not _owner_ok(fst):
                raise error_cls(
                    "folder khusus %s %s bukan direktori milik "
                    "user saat ini; ditolak" % (label, path))
            # Folder ini baru dibuat proses ini: rapikan ke
            # persis 700 lewat descriptor, bukan chmod path.
            os.fchmod(fd, 0o700)
            fst = os.fstat(fd)
            if stat.S_IMODE(fst.st_mode) != 0o700:
                raise error_cls(
                    "folder khusus %s %s izinnya %o sesudah "
                    "dibuat, wajib persis 700; ditolak"
                    % (label, path, stat.S_IMODE(fst.st_mode)))
        finally:
            os.close(fd)


@contextlib.contextmanager
def parent_dir_fd(state_path, label, error_cls):
    """Descriptor folder parent khusus 700 terverifikasi.

    Folder lama diverifikasi tanpa chmod; folder yang belum ada
    dibuat 700. Semua operasi file state/lock/temp memakai
    ``dir_fd`` ini, jadi parent yang tertukar sesudah verifikasi
    tidak mengalihkan operasi ke folder lain.
    """
    parent = os.path.dirname(state_path) or "."
    try:
        os.lstat(parent)
    except FileNotFoundError:
        _create_dedicated_parent(parent, label, error_cls)
    except OSError as err:
        raise error_cls(
            "folder parent %s %s tidak bisa diperiksa (%s); "
            "ditolak" % (label, parent, err)) from err
    fd = _open_verified_parent(parent, label, error_cls)
    try:
        yield fd, parent
    finally:
        os.close(fd)


def _verify_file_fd(fd, path, label, error_cls, kind):
    fst = os.fstat(fd)
    if not stat.S_ISREG(fst.st_mode):
        raise error_cls(
            "file %s %s %s bukan file reguler; ditolak"
            % (kind, label, path))
    if not _owner_ok(fst):
        raise error_cls(
            "file %s %s %s bukan milik user saat ini; ditolak"
            % (kind, label, path))
    if stat.S_IMODE(fst.st_mode) != 0o600:
        # Rapikan lewat descriptor terverifikasi, bukan chmod
        # path yang bisa menunjuk file lain sesudah race.
        os.fchmod(fd, 0o600)
        if stat.S_IMODE(os.fstat(fd).st_mode) != 0o600:
            raise error_cls(
                "file %s %s %s izinnya tidak bisa dirapikan ke "
                "600; ditolak" % (kind, label, path))
    return fst


def open_lock_file(lock_path, label, error_cls):
    """Buka/buat file lock aman symlink; return fd terverifikasi.

    Symlink lock yang ditanam duluan ditolak ``O_NOFOLLOW``
    (targetnya tidak pernah dibuka/ditimpa), file reguler lama
    diverifikasi ``fstat`` milik user saat ini izin 600.
    """
    with parent_dir_fd(lock_path, label, error_cls) as (dir_fd, _p):
        name = os.path.basename(lock_path)
        try:
            fd = os.open(name, _flags(os.O_CREAT | os.O_RDWR),
                         0o600, dir_fd=dir_fd)
        except OSError as err:
            raise error_cls(
                "file lock %s %s tidak bisa dibuka aman (%s); "
                "ditolak, symlink lock tidak diikuti"
                % (label, lock_path, err)) from err
        try:
            _verify_file_fd(fd, lock_path, label, error_cls, "lock")
        except BaseException:
            os.close(fd)
            raise
        return fd


def read_state_text(state_path, label, error_cls):
    """Baca state dari fd terverifikasi; None bila belum ada.

    Symlink state ditolak ``O_NOFOLLOW`` sebelum targetnya
    dibaca; identitas file dicek ``fstat`` pada descriptor yang
    sama dengan yang dibaca.
    """
    with parent_dir_fd(state_path, label, error_cls) as (dir_fd, _p):
        name = os.path.basename(state_path)
        try:
            fd = os.open(name, _flags(os.O_RDONLY), dir_fd=dir_fd)
        except FileNotFoundError:
            return None
        except OSError as err:
            raise error_cls(
                "%s %s tidak bisa dibuka aman (%s); ditolak, "
                "symlink state tidak diikuti, tidak menebak "
                "riwayat mint" % (label, state_path, err)) from err
        try:
            _verify_file_fd(fd, state_path, label, error_cls,
                            "state")
            with os.fdopen(fd, "r", encoding="utf-8") as fh:
                fd = None
                return fh.read()
        finally:
            if fd is not None:
                os.close(fd)


def _reject_existing_destination(dir_fd, name, state_path, label,
                                 error_cls):
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    except OSError as err:
        raise error_cls(
            "%s %s tidak bisa diverifikasi (%s); ditolak"
            % (label, state_path, err)) from err
    if stat.S_ISLNK(st.st_mode):
        raise error_cls(
            "%s %s adalah symlink; ditolak, target symlink "
            "tidak ditimpa" % (label, state_path))
    if not stat.S_ISREG(st.st_mode):
        raise error_cls(
            "%s %s bukan file reguler; ditolak"
            % (label, state_path))
    if not _owner_ok(st):
        raise error_cls(
            "%s %s bukan milik user saat ini; ditolak"
            % (label, state_path))


def _temp_token():
    return secrets.token_hex(8)


def write_state_text(state_path, text, label, error_cls):
    """Tulis state atomik: temp unik O_EXCL + fsync + replace.

    Nama temp acak dan dibuka ``O_CREAT|O_EXCL|O_NOFOLLOW``:
    temp/symlink yang ditanam duluan dengan nama yang sama tidak
    pernah diikuti atau ditimpa (percobaan berikutnya memakai
    nama acak baru). Destination symlink ditolak sebelum dan
    sesudah temp siap, sebelum ``os.replace`` lewat ``dir_fd``.
    """
    with parent_dir_fd(state_path, label, error_cls) as (dir_fd, _p):
        name = os.path.basename(state_path)
        _reject_existing_destination(
            dir_fd, name, state_path, label, error_cls)
        tmp_name = None
        fd = None
        for _attempt in range(16):
            candidate = ".%s.tmp.%d.%s" % (
                name, os.getpid(), _temp_token())
            try:
                fd = os.open(
                    candidate,
                    _flags(os.O_CREAT | os.O_EXCL | os.O_WRONLY),
                    0o600, dir_fd=dir_fd)
            except FileExistsError:
                continue
            except OSError as err:
                raise error_cls(
                    "file temp %s %s tidak bisa dibuat aman (%s); "
                    "ditolak" % (label, state_path, err)) from err
            tmp_name = candidate
            break
        if fd is None:
            raise error_cls(
                "file temp %s %s selalu sudah ada; ditolak, "
                "tidak menimpa file yang ditanam"
                % (label, state_path))
        try:
            _verify_file_fd(fd, state_path, label, error_cls,
                            "temp")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fd = None
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            _reject_existing_destination(
                dir_fd, name, state_path, label, error_cls)
            os.replace(tmp_name, name, src_dir_fd=dir_fd,
                       dst_dir_fd=dir_fd)
            tmp_name = None
            os.fsync(dir_fd)
        finally:
            if fd is not None:
                os.close(fd)
            if tmp_name is not None:
                # Hanya temp yang dibuat proses ini (O_EXCL);
                # unlink lewat dir_fd tidak mengikuti symlink.
                try:
                    os.unlink(tmp_name, dir_fd=dir_fd)
                except OSError:
                    pass
