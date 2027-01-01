"""File state JSON lokal aman symlink (Radar + idempotency).

Satu pola untuk semua state persisten yang menentukan mint boleh
jalan atau tidak:

- semua komponen path folder parent divalidasi satu per satu
  dari root memakai ``lstat`` relatif terhadap ``dir_fd`` level
  sebelumnya, lalu dibuka ``O_DIRECTORY|O_NOFOLLOW`` dan dicek
  ulang ``fstat`` (inode sama dengan ``lstat``, direktori asli
  bukan symlink, owner, mode). Symlink di komponen tengah,
  ancestor, maupun parent akhir ditolak fail closed; operasi
  tidak pernah mengikuti symlink untuk sampai ke folder state.
- ancestor lama hanya diverifikasi (milik user saat ini/root,
  tidak bisa ditulis semua user kecuali sticky) dan tidak pernah
  di-chmod. Folder parent akhir khusus izin persis 700 milik
  user saat ini. Komponen yang belum ada hanya dibuat 700 lewat
  ``mkdir(dir_fd=...)``; hanya folder yang baru dibuat proses
  ini yang boleh di-fchmod ke 700.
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
import time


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


def _verify_component_stat(path, st, label, error_cls, final=False,
                           dedicated=False, check_mode=True):
    """Cek satu komponen path dari lstat/fstat.

    ``final`` = folder parent akhir khusus 700. ``dedicated`` =
    komponen yang belum ada saat traversal (baru dibuat proses
    ini atau balapan proses lain membuatnya): wajib folder
    khusus 700 milik user saat ini, bukan ancestor umum.
    Ancestor lama: milik user saat ini/root dan tidak world-
    writable kecuali sticky (mis. /tmp).
    """
    if stat.S_ISLNK(st.st_mode):
        raise error_cls(
            "komponen path %s %s adalah symlink; ditolak, "
            "semua komponen folder parent wajib direktori asli, "
            "pakai folder khusus izin 700 tanpa symlink di "
            "tengah/ancestor" % (label, path))
    if not stat.S_ISDIR(st.st_mode):
        raise error_cls(
            "komponen path %s %s bukan direktori; ditolak"
            % (label, path))
    mode = stat.S_IMODE(st.st_mode)
    if final or dedicated:
        if not _owner_ok(st):
            raise error_cls(
                "folder parent %s %s bukan milik user saat ini; "
                "ditolak tanpa mengubah izinnya" % (label, path))
        if check_mode and mode != 0o700:
            raise error_cls(
                "folder parent %s %s izinnya %o, wajib persis "
                "700; folder lama tidak di-chmod otomatis, "
                "pindahkan state_file ke folder khusus 700"
                % (label, path, mode))
        return
    if hasattr(os, "getuid") and st.st_uid not in (os.getuid(), 0):
        raise error_cls(
            "folder induk %s %s milik user lain; ditolak tanpa "
            "mengubah izinnya" % (label, path))
    if mode & 0o002 and not mode & 0o1000:
        raise error_cls(
            "folder induk %s %s bisa ditulis semua user; "
            "ditolak, pakai folder khusus 700 di bawah folder "
            "yang aman" % (label, path))


def _open_component(parent_fd, name, path, expected, label,
                    error_cls, final=False, dedicated=False,
                    created=False):
    """Buka satu komponen lewat dir_fd + O_NOFOLLOW, cek fstat.

    Inode fstat wajib sama dengan inode lstat komponen itu, jadi
    komponen yang tertukar di antara lstat dan open ditolak.
    Folder yang baru dibuat proses ini (``created``) di-fchmod
    persis 700 lewat descriptor; folder lama tidak pernah
    di-chmod.
    """
    try:
        fd = os.open(name, _dir_flags(), dir_fd=parent_fd)
    except OSError as err:
        raise error_cls(
            "komponen path %s %s tidak bisa dibuka aman (%s); "
            "ditolak" % (label, path, err)) from err
    try:
        fst = os.fstat(fd)
        if (fst.st_dev, fst.st_ino) != (expected.st_dev,
                                        expected.st_ino):
            raise error_cls(
                "komponen path %s %s berubah saat diverifikasi; "
                "ditolak" % (label, path))
        _verify_component_stat(
            path, fst, label, error_cls, final=final,
            dedicated=dedicated, check_mode=not created)
        if created:
            os.fchmod(fd, 0o700)
            fst = os.fstat(fd)
            _verify_component_stat(
                path, fst, label, error_cls, final=final,
                dedicated=True)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _open_root(label, error_cls):
    try:
        st = os.lstat("/")
    except OSError as err:
        raise error_cls(
            "komponen path %s / tidak bisa diverifikasi (%s); "
            "ditolak" % (label, err)) from err
    _verify_component_stat("/", st, label, error_cls)
    try:
        fd = os.open("/", _dir_flags())
    except OSError as err:
        raise error_cls(
            "komponen path %s / tidak bisa dibuka aman (%s); "
            "ditolak" % (label, err)) from err
    try:
        fst = os.fstat(fd)
        if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
            raise error_cls(
                "komponen path %s / berubah saat diverifikasi; "
                "ditolak" % (label, ))
        _verify_component_stat("/", fst, label, error_cls)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _create_component(parent_fd, name, path, label, error_cls,
                      final):
    """Buat komponen yang belum ada lewat mkdir(dir_fd=...).

    Balapan proses lain membuat duluan: komponen existing itu
    diverifikasi sebagai folder khusus 700 tanpa chmod (retry
    singkat hanya untuk jendela fchmod proses pembuatnya).
    Symlink yang ditanam balapan tetap ditolak lstat.
    """
    try:
        os.mkdir(name, 0o700, dir_fd=parent_fd)
    except FileExistsError:
        last_err = None
        for _attempt in range(50):
            try:
                st = os.lstat(name, dir_fd=parent_fd)
            except OSError as err:
                raise error_cls(
                    "komponen path %s %s tidak bisa "
                    "diverifikasi (%s); ditolak"
                    % (label, path, err)) from err
            try:
                _verify_component_stat(
                    path, st, label, error_cls, final=final,
                    dedicated=True)
                return _open_component(
                    parent_fd, name, path, st, label, error_cls,
                    final=final, dedicated=True)
            except error_cls as err:
                # Hanya mode belum 700 sesaat yang boleh
                # ditunggu; symlink/owner/bukan direktori
                # langsung fail closed.
                if stat.S_ISLNK(st.st_mode) \
                        or not stat.S_ISDIR(st.st_mode) \
                        or not _owner_ok(st):
                    raise
                last_err = err
                time.sleep(0.01)
        raise last_err
    except OSError as err:
        raise error_cls(
            "folder khusus %s %s tidak bisa dibuat (%s); "
            "ditolak" % (label, path, err)) from err
    try:
        st = os.lstat(name, dir_fd=parent_fd)
    except OSError as err:
        raise error_cls(
            "folder khusus %s %s tidak bisa diverifikasi (%s); "
            "ditolak" % (label, path, err)) from err
    _verify_component_stat(
        path, st, label, error_cls, final=final, dedicated=True,
        check_mode=False)
    return _open_component(
        parent_fd, name, path, st, label, error_cls, final=final,
        dedicated=True, created=True)


def _traverse_parent(parent, label, error_cls):
    """Traversal semua komponen parent dari root lewat dir_fd.

    Return fd folder parent akhir terverifikasi (pemanggil
    menutup). Komponen ``..`` ditolak: path state wajib path
    direktori eksplisit tanpa lompatan relatif, supaya tidak ada
    komponen yang terlewat dari validasi lstat per level.
    """
    if not os.path.isabs(parent):
        parent = os.path.join(os.getcwd(), parent)
    components = [part for part in parent.split(os.sep)
                  if part not in ("", ".")]
    if ".." in components:
        raise error_cls(
            "folder parent %s %s mengandung komponen '..'; "
            "ditolak, pakai path folder khusus 700 eksplisit "
            "tanpa symlink" % (label, parent))
    fd = _open_root(label, error_cls)
    if not components:
        # Parent adalah root sendiri: wajib lolos cek folder
        # khusus akhir (700 milik user saat ini), bukan ancestor.
        try:
            _verify_component_stat(
                "/", os.fstat(fd), label, error_cls, final=True)
        except BaseException:
            os.close(fd)
            raise
        return fd
    display = ""
    try:
        for index, name in enumerate(components):
            final = index == len(components) - 1
            display = display + os.sep + name
            try:
                st = os.lstat(name, dir_fd=fd)
            except FileNotFoundError:
                next_fd = _create_component(
                    fd, name, display, label, error_cls, final)
            except OSError as err:
                raise error_cls(
                    "komponen path %s %s tidak bisa "
                    "diverifikasi (%s); ditolak"
                    % (label, display, err)) from err
            else:
                _verify_component_stat(
                    display, st, label, error_cls, final=final)
                next_fd = _open_component(
                    fd, name, display, st, label, error_cls,
                    final=final)
            os.close(fd)
            fd = next_fd
    except BaseException:
        os.close(fd)
        raise
    return fd


@contextlib.contextmanager
def parent_dir_fd(state_path, label, error_cls):
    """Descriptor folder parent khusus 700 terverifikasi.

    Semua komponen path parent divalidasi lstat + dibuka
    dir_fd O_DIRECTORY|O_NOFOLLOW per level + fstat inode/
    owner/mode; symlink tengah/ancestor/akhir ditolak. Folder
    lama diverifikasi tanpa chmod; komponen yang belum ada
    dibuat 700. Semua operasi file state/lock/temp memakai
    ``dir_fd`` akhir ini, jadi parent yang tertukar sesudah
    verifikasi tidak mengalihkan operasi ke folder lain.
    """
    parent = os.path.dirname(os.path.expanduser(state_path)) or "."
    fd = _traverse_parent(parent, label, error_cls)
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
