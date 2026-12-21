use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::{fs, io, io::Error, path::Path, path::PathBuf};

#[cfg(target_family = "unix")] // Otherwise, clippy complains about lack of use.
use std::io::ErrorKind::AlreadyExists;
#[cfg(target_family = "unix")]
use std::os::unix::fs::MetadataExt;

#[cfg(target_os = "linux")]
use thiserror::Error;

/// Converts the return value of a libc call that signals failure by returning
/// `-1` into an `io::Result`, capturing `errno` on failure (like the `cvt`
/// helper in `libstd`).
#[cfg(target_family = "unix")]
pub fn cvt<T: Copy + PartialEq + From<i8>>(ret: T) -> io::Result<T> {
    if ret == T::from(-1) {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

/// Like [`cvt`], but retries the call as long as it fails with `EINTR`.
#[cfg(target_family = "unix")]
pub fn cvt_r<T: Copy + PartialEq + From<i8>>(mut f: impl FnMut() -> T) -> io::Result<T> {
    loop {
        match cvt(f()) {
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
            other => return other,
        }
    }
}

/// Represents an action that should be run when this objects runs out of scope,
/// unless it's explicitly deactivated.
///
/// This helps with implementing functions that have transactional semantics:
///
/// ```text
/// do_x()?;
/// let mut guard_x = OnScopeExit::new(|| undo_x());
///
/// // If this fails, undo_x() is called
/// do_y()?;
/// let mut guard_y = OnScopeExit::new(|| undo_y());
///
/// // If this fails, both undo_x and undo_y are called.
/// let goods = get_goods()?;
///
/// // The transaction is complete, deactivate the undo actions.
/// guard_x.deactivate();
/// guard_y.deactivate();
///
/// return goods;
/// ```
struct OnScopeExit<F>
where
    F: FnOnce(),
{
    action: Option<F>,
}

#[cfg(target_family = "unix")] // Otherwise, clippy complains about lack of use.
impl<F> OnScopeExit<F>
where
    F: FnOnce(),
{
    fn new(action: F) -> Self {
        Self {
            action: Some(action),
        }
    }

    fn deactivate(&mut self) {
        self.action = None
    }
}

impl<F> Drop for OnScopeExit<F>
where
    F: FnOnce(),
{
    fn drop(&mut self) {
        if let Some(action) = self.action.take() {
            action()
        }
    }
}

/// Whether the destination file may be overwritten.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum Clobber {
    Yes,
    No,
}

/// Atomically writes to `dst` file, using `tmp` as a buffer.
///
/// Creates `tmp` if necessary and removes it if write fails with an error.
///
/// # Pre-conditions
///   * `dst` and `tmp` are not directories.
///   * `dst` and `tmp` are on the same file system.
///
/// If clobber is set to Clobber::No, then `dst` will only be created if it doesn't exist, otherwise
/// the function returns EEXIST. The check is done atomically.
#[cfg(target_family = "unix")]
pub fn write_atomically_using_tmp_file<PDst, PTmp, F>(
    dst: PDst,
    tmp: PTmp,
    clobber: Clobber,
    action: F,
) -> io::Result<()>
where
    F: FnOnce(&mut io::BufWriter<&std::fs::File>) -> io::Result<()>,
    PDst: AsRef<Path>,
    PTmp: AsRef<Path>,
{
    let mut cleanup = OnScopeExit::new(|| {
        let _ = fs::remove_file(tmp.as_ref());
    });

    if clobber == Clobber::No && dst.as_ref().exists() {
        return Err(Error::new(
            AlreadyExists,
            format!("File {} already exists", dst.as_ref().display()),
        ));
    }

    let f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true) // Otherwise we'd overwrite existing content
        .open(tmp.as_ref())?;
    {
        let mut w = io::BufWriter::new(&f);
        action(&mut w)?;
        w.flush()?;
    }
    f.sync_all()?;
    match clobber {
        Clobber::Yes => {
            // rename overwrites dst if it exists
            fs::rename(tmp.as_ref(), dst.as_ref())?;
            cleanup.deactivate();
        }
        Clobber::No => {
            // hard_link returns EEXIST if dst already exists
            fs::hard_link(tmp.as_ref(), dst.as_ref())?;
        }
    }

    sync_path(dst.as_ref().parent().unwrap_or_else(|| Path::new("/")))?;

    Ok(())
}

/// Invokes sync_all on the file or directory located at given path.
pub fn sync_path<P>(path: P) -> std::io::Result<()>
where
    P: AsRef<Path>,
{
    // There is no special API for syncing directories, so we do the same thing
    // for both files and directories. This works because directories are just
    // files treated in a special way by the kernel.
    let f = std::fs::File::open(path.as_ref())?;
    f.sync_all().map_err(|e| {
        Error::new(
            e.kind(),
            format!("failed to sync path {}: {}", path.as_ref().display(), e),
        )
    })
}

#[cfg(target_os = "linux")]
/// Copies only valid regions of file preserving the sparseness
/// of the file. Also utilizes copy_file_range which performs
/// in_kernel copy without the additional cost of transferring data
/// from the kernel to user space and then back into the kernel. Also
/// on certain file systems that support COW (btrfs/zfs), copy_file_range
/// is a metadata operation and is extremely efficient.
pub fn copy_file_sparse(from: &Path, to: &Path) -> io::Result<u64> {
    if *crate::IS_WSL {
        return copy_file_sparse_portable(from, to);
    }

    use fs::OpenOptions;
    use io::{ErrorKind, Read};
    use libc::{ftruncate64, lseek64};
    use std::os::unix::{fs::OpenOptionsExt, fs::PermissionsExt, io::AsRawFd};

    unsafe fn copy_file_range(
        fd_in: libc::c_int,
        off_in: *mut libc::loff_t,
        fd_out: libc::c_int,
        off_out: *mut libc::loff_t,
        len: libc::size_t,
        flags: libc::c_uint,
    ) -> libc::c_long {
        unsafe {
            libc::syscall(
                libc::SYS_copy_file_range,
                fd_in,
                off_in,
                fd_out,
                off_out,
                len,
                flags,
            )
        }
    }

    let mut reader = std::fs::File::open(from)?;

    let (mode, len) = {
        let metadata = reader.metadata()?;
        if !metadata.is_file() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "the source path is not an existing regular file",
            ));
        }
        (metadata.permissions().mode(), metadata.len())
    };

    let bytes_to_copy: i64 = len as i64;

    let mut writer = OpenOptions::new()
        // prevent world readable/writeable file in case of empty umask
        .mode(0o000)
        .write(true)
        .create(true)
        .truncate(true)
        .open(to)?;

    let fd_in = reader.as_raw_fd();
    let fd_out = writer.as_raw_fd();

    cvt_r(|| unsafe { libc::fchmod(fd_out, mode) })?;
    match cvt_r(|| unsafe { ftruncate64(fd_out, bytes_to_copy) }) {
        Ok(_) => {}
        Err(err) => return Err(err),
    };

    let mut srcpos: i64 = 0;

    let (mut can_handle_sparse, mut next_beg) = {
        let ret = unsafe { lseek64(fd_in, srcpos, libc::SEEK_DATA) };
        if ret == -1 { (false, 0) } else { (true, ret) }
    };

    let mut next_end: libc::loff_t = bytes_to_copy;
    if can_handle_sparse {
        let ret = unsafe { lseek64(fd_in, next_beg, libc::SEEK_HOLE) };
        if ret == -1 {
            can_handle_sparse = false;
        } else {
            next_end = ret
        }
    }

    let mut next_len = next_end - next_beg;
    let mut use_copy_file_range = true;

    while srcpos < bytes_to_copy {
        if srcpos != 0 {
            if can_handle_sparse {
                next_beg = match cvt(unsafe { lseek64(fd_in, srcpos, libc::SEEK_DATA) }) {
                    Ok(beg) => beg,
                    Err(err) => match err.raw_os_error() {
                        Some(libc::ENXIO) => {
                            // Remaining portion is hole
                            return Ok(srcpos as u64);
                        }
                        _ => {
                            return Err(err);
                        }
                    },
                };

                next_end = cvt(unsafe { lseek64(fd_in, next_beg, libc::SEEK_HOLE) })?;
                next_len = next_end - next_beg;
            } else {
                next_beg = srcpos;
                next_end = bytes_to_copy - srcpos;
            }
        }

        if next_len <= 0 {
            srcpos = next_end;
            continue;
        }

        let num = if use_copy_file_range {
            match cvt(unsafe {
                copy_file_range(
                    fd_in,
                    &mut next_beg,
                    fd_out,
                    &mut next_beg,
                    next_len as usize,
                    0,
                )
            }) {
                Ok(n) => n as isize,
                Err(err) => match err.raw_os_error() {
                    // Try fallback if either:
                    // - Kernel version is < 4.5 (ENOSYS)
                    // - Files are mounted on different fs (EXDEV)
                    // - copy_file_range is disallowed, for example by seccomp (EPERM)
                    Some(libc::ENOSYS) | Some(libc::EPERM) => {
                        use_copy_file_range = false;
                        continue;
                    }
                    Some(libc::EXDEV) | Some(libc::EINVAL) => {
                        use_copy_file_range = false;
                        continue;
                    }
                    _ => {
                        return Err(err);
                    }
                },
            }
        } else {
            if can_handle_sparse {
                cvt(unsafe { lseek64(fd_in, next_beg, libc::SEEK_SET) })?;
                if next_beg != 0 {
                    cvt(unsafe { lseek64(fd_out, next_beg, libc::SEEK_SET) })?;
                }
            }
            const DEFAULT_BUF_SIZE: usize = 16 * 1024;
            let mut buf = unsafe {
                let buf: [u8; DEFAULT_BUF_SIZE] = std::mem::zeroed();
                buf
            };

            let mut written = 0;
            while next_len > 0 {
                let slice_len = next_len.min(DEFAULT_BUF_SIZE as i64) as usize;
                let len = match reader.read(&mut buf[..slice_len]) {
                    Ok(0) => {
                        // break early out of copy loop, because nothing is to be read anymore
                        srcpos += written;
                        break;
                    }
                    Ok(len) => len,
                    Err(ref err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err),
                };
                writer.write_all(&buf[..len])?;
                written += len as i64;
                next_len -= len as i64;
            }
            written as isize
        };
        srcpos += num as i64;
    }

    Ok(srcpos as u64)
}

#[cfg(not(target_os = "linux"))]
pub fn copy_file_sparse(from: &Path, to: &Path) -> io::Result<u64> {
    copy_file_sparse_portable(from, to)
}

fn copy_file_sparse_portable(from: &Path, to: &Path) -> io::Result<u64> {
    fs::copy(from, to)
}

/// Atomically write to `dst` file, using a random file in the parent directory
/// of `dst` as the temporary file.  The `clobber` parameter controls whether `dst` may be
/// overwritten if it already exists.
///
/// # Pre-conditions
///   * `dst` is not a directory.
///   * The parent directory of `dst` must be writeable.
///
/// # Panics
///
///   Doesn't panic unless `action` panics.
#[cfg(target_family = "unix")]
pub fn write_atomically<PDst, F>(dst: PDst, clobber: Clobber, action: F) -> io::Result<()>
where
    F: FnOnce(&mut io::BufWriter<&std::fs::File>) -> io::Result<()>,
    PDst: AsRef<Path>,
{
    // `.parent()` returns `None` for either `/` or a prefix (e.g. 'c:\\` on
    // windows). `write_atomically` is only available on UNIX, so we default to
    // `/` in case `.parent()` returns `None`.
    let tmp_path = dst
        .as_ref()
        .parent()
        .unwrap_or_else(|| Path::new("/"))
        .join(tmp_name());

    write_atomically_using_tmp_file(dst, tmp_path.as_path(), clobber, action)
}

/// Append .tmp to given file path
///
/// Examples:
/// bla.txt -> bla.txt.tmp
/// /tmp/bla.txt -> /tmp/bla.txt.tmp
/// /tmp/bla -> /tmp/bla.tmp
/// /tmp/ -> /tmp.tmp
pub fn get_tmp_for_path<P>(path: P) -> PathBuf
where
    P: AsRef<Path>,
{
    let extension = match path.as_ref().extension() {
        None => OsString::from("tmp"),
        Some(extension) => {
            let mut extension = OsString::from(extension);
            extension.push(OsStr::new(".tmp"));
            extension
        }
    };
    path.as_ref().with_extension(extension)
}

#[cfg(target_family = "unix")]
/// Write the given string to file `dest` in a crash-safe mannger
pub fn write_string_using_tmp_file<P>(dest: P, content: &str) -> io::Result<()>
where
    P: AsRef<Path>,
{
    write_using_tmp_file(dest, |f| f.write_all(content.as_bytes()))
}

#[cfg(target_family = "unix")]
/// Serialize given protobuf message to file `dest` in a crash-safe manner
pub fn write_protobuf_using_tmp_file<P>(dest: P, message: &impl prost::Message) -> io::Result<()>
where
    P: AsRef<Path>,
{
    write_using_tmp_file(dest, |writer| {
        let encoded_message = message.encode_to_vec();
        writer.write_all(&encoded_message)?;
        Ok(())
    })
}

#[cfg(target_family = "unix")]
/// Serialize given protobuf message to file `dest` without a temp file or
/// `fsync`. This is intended for batch writing multiple files with as little
/// overhead as possible.
pub fn write_protobuf_simple<P>(dest: P, message: &impl prost::Message) -> io::Result<()>
where
    P: AsRef<Path>,
{
    write_to_file_simple(dest, |writer| {
        let encoded_message = message.encode_to_vec();
        writer.write_all(&encoded_message)?;
        Ok(())
    })
}

#[cfg(target_family = "unix")]
/// Determines if two regular POSIX files reference the same data, i.e., both point to the same
/// inode number. Returns `true` if the files are hard links to the same inode, `false` if either
/// file is not a regular file. If either file does not exist, an error with
/// `err.kind() == NotFound` is returned.
pub fn are_hard_links_to_the_same_inode<P, Q>(p: &P, q: &Q) -> io::Result<bool>
where
    P: AsRef<Path>,
    Q: AsRef<Path>,
{
    if !is_regular_file(p)? || !is_regular_file(q)? {
        return Ok(false);
    }
    let original_metadata = fs::metadata(p)?;
    let link_metadata = fs::metadata(q)?;
    Ok(original_metadata.ino() == link_metadata.ino())
}

#[cfg(target_family = "unix")]
/// Create a new hard link to an existing file. Returns an error if the original path is not a file
/// or doesn't exist, or if the link already exists.
pub fn create_hard_link_to_existing_file<P, Q>(original: &P, link: &Q) -> io::Result<()>
where
    P: AsRef<Path>,
    Q: AsRef<Path>,
{
    fs::hard_link(original, link)
}

#[cfg(target_family = "unix")]
/// Checks if `file_name` points to an existing, POSIX regular file, which the current process can
/// access. In particular, this function returns true for regular files (and hard links), and false
/// for directories and symbolic links.
pub fn is_regular_file<P>(file_name: &P) -> io::Result<bool>
where
    P: AsRef<Path>,
{
    let symlink_metadata = std::fs::symlink_metadata(file_name)?;
    Ok(symlink_metadata.is_file())
}

#[cfg(target_family = "unix")]
/// Open an existing file for writing to it.
pub fn open_existing_file_for_write<P>(path: P) -> io::Result<std::fs::File>
where
    P: AsRef<Path>,
{
    std::fs::OpenOptions::new()
        .write(true)
        .read(true)
        .create(false)
        .open(&path)
}

#[cfg(target_family = "unix")]
/// Removes a file from the filesystem.
pub fn remove_file<P>(path: P) -> io::Result<()>
where
    P: AsRef<Path>,
{
    std::fs::remove_file(path)
}

#[cfg(target_family = "unix")]
/// Create and open a file exclusively with the given name.
///
/// If the file already exists, attempt to remove the file and retry.
fn create_file_exclusive_and_open<P>(f: P) -> io::Result<std::fs::File>
where
    P: AsRef<Path>,
{
    loop {
        // Important is to use create_new, which on Unix uses O_CREATE | O_EXCL
        // https://github.com/rust-lang/rust/blob/5ab502c6d308b0ccac8127c0464e432334755a60/library/std/src/sys/unix/fs.rs#L774
        let file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(f.as_ref());

        match file {
            Err(ref e) if e.kind() == AlreadyExists => {
                std::fs::remove_file(f.as_ref())?;
            }
            Err(e) => {
                return Err(e);
            }
            Ok(f) => {
                return Ok(f);
            }
        }
    }
}

#[cfg(target_family = "unix")]
/// Write to file `dest` using `action` in a crash-safe manner
///
/// A new temporary file `dest.tmp` will be created. If it already exists,
/// it will be deleted first. The file will be opened in exclusive mode
/// and `action` executed with the BufWriter to that file.
///
/// The buffer and file will then be fsynced followed by renaming the
/// `dest.tmp` to `dest`. Target file `dest` will be overwritten in that
/// process if it already exists.
///
/// After renaming, the parent directory of `dest` will be fsynced.
///
/// The function will fail if `dest` exists but is a directory.
pub fn write_using_tmp_file<P, F>(dest: P, action: F) -> io::Result<()>
where
    P: AsRef<Path>,
    F: FnOnce(&mut io::BufWriter<&std::fs::File>) -> io::Result<()>,
{
    let dest_tmp = get_tmp_for_path(&dest);

    {
        let file = create_file_exclusive_and_open(&dest_tmp)?;
        let mut w = io::BufWriter::new(&file);
        action(&mut w)?;
        w.flush()?;
        file.sync_all()?;
    }

    let dest = dest.as_ref();
    fs::rename(dest_tmp.as_path(), dest)?;

    sync_path(dest.parent().unwrap_or_else(|| Path::new("/")))?;
    Ok(())
}

#[cfg(target_family = "unix")]
/// Write to file `dest` using `action` without a temp file or `fsync`.
/// This is intended for batch writing multiple files with as little
/// overhead as possible.
///
/// If the file already exists, it will be deleted first. The file will
/// be opened in exclusive mode and `action` executed with the BufWriter
/// to that file.
///
/// The function will fail if `dest` exists but is a directory.
pub fn write_to_file_simple<P, F>(dest: P, action: F) -> io::Result<()>
where
    P: AsRef<Path>,
    F: FnOnce(&mut io::BufWriter<&std::fs::File>) -> io::Result<()>,
{
    let file = create_file_exclusive_and_open(&dest)?;
    let mut w = io::BufWriter::new(&file);
    action(&mut w)?;
    Ok(())
}

#[cfg(target_family = "unix")]
fn tmp_name() -> String {
    /// The character length of the random string used for temporary file names.
    const TMP_NAME_LEN: usize = 7;

    use rand::{RngExt, distr::Alphanumeric};

    let mut rng = rand::rng();
    std::iter::repeat(())
        .map(|_| rng.sample(Alphanumeric))
        .map(char::from)
        .take(TMP_NAME_LEN)
        .collect()
}

/// Reads exactly `buf.len()` bytes of `file` at `offset`, like
/// [`std::os::unix::fs::FileExt::read_exact_at`], without keeping the pages it
/// reads from disk in the page cache (`RWF_DONTCACHE`); pages already cached are
/// read from the cache and stay there. Reads through the page cache where the
/// kernel or the file system doesn't support that (before Linux 6.14, or e.g. on
/// tmpfs).
///
/// Meant for bulk reads of data that nothing else on this node is likely to need
/// soon, which would otherwise evict data that it does need.
///
/// Returns an `ErrorKind::UnexpectedEof` error if the file ends before `buf` is
/// filled; the contents of `buf` are then unspecified.
#[cfg(target_os = "linux")]
pub fn read_exact_at_uncached(file: &fs::File, mut buf: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::unix::{fs::FileExt, io::AsRawFd};

    let mut offset =
        libc::off_t::try_from(offset).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    while !buf.is_empty() {
        let iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // SAFETY: `iov` describes `buf`, which outlives the call.
        let read = cvt_r(|| unsafe {
            libc::preadv2(file.as_raw_fd(), &iov, 1, offset, libc::RWF_DONTCACHE)
        });
        match read {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "failed to fill whole buffer",
                ));
            }
            Ok(read) => {
                buf = &mut buf[read as usize..];
                offset += read as libc::off_t;
            }
            // `RWF_DONTCACHE` (or `preadv2`) is not supported here.
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::EOPNOTSUPP | libc::EINVAL | libc::ENOSYS)
                ) =>
            {
                return file.read_exact_at(buf, offset as u64);
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Reads exactly `buf.len()` bytes of `file` at `offset`, through the page cache
/// (see the Linux version for reads that bypass it).
#[cfg(all(target_family = "unix", not(target_os = "linux")))]
pub fn read_exact_at_uncached(file: &fs::File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;

    file.read_exact_at(buf, offset)
}

#[cfg(target_os = "linux")]
#[derive(Clone, Eq, PartialEq, Debug, Error)]
pub enum CopyFileRangeAllError {
    #[error(transparent)]
    Nix(#[from] nix::Error),
    #[error("zero bytes copied")]
    WriteZero,
}

/// Copy a range of data from one file to another
///
/// As opposed to `nix::fcntl::copy_file_range` that it is based on, this
/// function either copies all bytes or returns an error
#[cfg(target_os = "linux")]
pub fn copy_file_range_all(
    src: &std::fs::File,
    mut src_offset: i64,
    dst: &std::fs::File,
    mut dst_offset: i64,
    len: usize,
) -> Result<(), CopyFileRangeAllError> {
    let mut copied_total = 0;
    while copied_total < len {
        let copied = nix::fcntl::copy_file_range(
            src,
            Some(&mut src_offset),
            dst,
            Some(&mut dst_offset),
            len - copied_total,
        );
        match copied {
            Ok(0) => return Err(CopyFileRangeAllError::WriteZero),
            Ok(copied) => copied_total += copied,
            Err(nix::errno::Errno::EINTR) | Err(nix::errno::Errno::EAGAIN) => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

/// Error indicating that a call to clone_file has failed.
#[derive(Debug)]
pub enum FileCloneError {
    /// The underlying file system doesn't support reflinks (file clones).
    OperationNotSupported,
    /// Source and destination are not on the same filesystem.
    DifferentFileSystems,
    /// Unexpected IO error happened when we called the syscall that clones a
    /// file.
    IoError(std::io::Error),
}

impl std::fmt::Display for FileCloneError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OperationNotSupported => write!(f, "filesystem doesn't support reflinks"),
            Self::DifferentFileSystems => write!(f, "src and dst aren't on the same filesystem"),
            Self::IoError(err) => write!(f, "IO error: {err}"),
        }
    }
}

impl std::error::Error for FileCloneError {}

/// Makes a copy-on-write copy of file located at src into dst.  This is
/// typically a much faster operation than copying file contents, but it's
/// supported not by all file systems. Note that cloning is only supported
/// between paths located on the same filesystem.
///
/// # Errors
///
/// * Returns Err(OperationNotSupported) if the underlying filesystem doesn't
///   support clones.
///
/// * Returns low-level Err(IoError(e)) if one of files can't be open or the
///   corresponding syscall fails for some reason.
pub fn clone_file(src: &Path, dst: &Path) -> Result<(), FileCloneError> {
    if *crate::IS_WSL {
        Err(FileCloneError::OperationNotSupported)
    } else {
        clone_file_impl(src, dst)
    }
}

fn handle_last_os_error() -> FileCloneError {
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::EOPNOTSUPP) | Some(libc::ENOSYS) => FileCloneError::OperationNotSupported,
        // EOPNOTSUPP and ENOTSUP have the same value on Linux, but different
        // values on macOS.  So ENOTSUP is handled in a separate clause compiled
        // conditionally to avoid "unreachable-patterns" warning.
        #[cfg(target_os = "macos")]
        Some(libc::ENOTSUP) => FileCloneError::OperationNotSupported,
        Some(libc::EXDEV) => FileCloneError::DifferentFileSystems,
        _ => FileCloneError::IoError(err),
    }
}

#[cfg(target_os = "linux")]
fn clone_file_impl(src: &Path, dst: &Path) -> Result<(), FileCloneError> {
    use std::fs::OpenOptions;
    use std::os::unix::io::AsRawFd;

    // This number is obtained by running the following C program:
    //
    // ```
    // #include <linux/fs.h>
    // #include <stdio.h>
    // int main() { printf("FICLONE = %d\n", FICLONE); }
    // ```
    //
    // The constant is fixed on all Linux kernels and isn't going to change as
    // this would break binary compatibility.
    //
    // NOTE: we use a macro here because the type of the second argument of
    // libc::ioctl is different on different platforms (can be either u_long or
    // u32).
    macro_rules! FICLONE_IO_REQ {
        () => {
            1074041865
        };
    }

    let src_f = OpenOptions::new()
        .read(true)
        .open(src)
        .map_err(FileCloneError::IoError)?;

    let dst_f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst)
        .map_err(FileCloneError::IoError)?;

    // See https://www.man7.org/linux/man-pages/man2/ioctl_ficlonerange.2.html
    //
    // int ioctl(int dest_fd, FICLONE, int src_fd);
    let ec = unsafe { libc::ioctl(dst_f.as_raw_fd(), FICLONE_IO_REQ!(), src_f.as_raw_fd()) };
    if ec < 0 {
        Err(handle_last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn clone_file_impl(src: &Path, dst: &Path) -> Result<(), FileCloneError> {
    use libc::{c_char, c_int};
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    unsafe extern "C" {
        fn clonefile(src: *const c_char, dst: *const c_char, flags: c_int) -> c_int;
    }

    // Arguments of clonefile must be null-terminated, Rust Paths aren't.
    fn cstring(p: &Path) -> Result<CString, FileCloneError> {
        CString::new(p.as_os_str().as_bytes()).map_err(|e| FileCloneError::IoError(e.into()))
    }

    let ec = unsafe { clonefile(cstring(src)?.as_ptr(), cstring(dst)?.as_ptr(), 0) };
    if ec < 0 {
        Err(handle_last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn clone_file_impl(_src: &Path, _dst: &Path) -> Result<(), FileCloneError> {
    Err(FileCloneError::OperationNotSupported)
}

#[cfg(test)]
mod tests {
    use super::{Clobber, write_atomically_using_tmp_file};
    use std::fs;
    use std::io::{ErrorKind, Write};
    use std::sync::atomic::{AtomicBool, Ordering};

    #[cfg(target_family = "unix")]
    #[test]
    fn cvt_captures_errno_and_cvt_r_retries_on_eintr() {
        use super::{cvt, cvt_r};
        use nix::errno::Errno;

        assert_eq!(cvt(42_i64).unwrap(), 42);
        Errno::EBADF.set();
        assert_eq!(cvt(-1_i32).unwrap_err().raw_os_error(), Some(libc::EBADF));

        let mut calls = 0;
        let result = cvt_r(|| {
            calls += 1;
            if calls < 3 {
                Errno::EINTR.set();
                -1_i32
            } else {
                5
            }
        });
        assert_eq!((result.unwrap(), calls), (5, 3));
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn read_exact_at_uncached_reads_the_range_or_fails_at_eof() {
        use super::read_exact_at_uncached;

        let tmp_dir = tempfile::TempDir::new().unwrap();
        let path = tmp_dir.path().join("data");
        let data: Vec<u8> = (0..3 * 4096 + 100).map(|i| (i % 251) as u8).collect();
        fs::write(&path, &data).unwrap();
        let file = fs::File::open(&path).unwrap();

        // Deliberately unaligned offset and length: unlike `O_DIRECT` reads, these must
        // succeed for any range.
        let mut buf = vec![0; 5000];
        read_exact_at_uncached(&file, &mut buf, 1000).unwrap();
        assert_eq!(buf, data[1000..6000]);

        let mut buf = vec![0; 200];
        let err = read_exact_at_uncached(&file, &mut buf, data.len() as u64 - 100).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    }

    #[test]
    fn test_write_success() {
        let tmp_dir = tempfile::TempDir::new().expect("failed to create a temporary directory");
        let dst = tmp_dir.path().join("target.txt");
        let tmp = tmp_dir.path().join("target_tmp.txt");

        write_atomically_using_tmp_file(&dst, &tmp, Clobber::Yes, |buf| {
            buf.write_all(b"test")?;
            Ok(())
        })
        .expect("failed to write atomically");

        assert!(!tmp.exists());
        assert_eq!(
            fs::read(&dst).expect("failed to read destination file"),
            b"test".to_vec()
        );
    }

    #[test]
    fn test_write_noclobber() {
        let tmp_dir = tempfile::TempDir::new().expect("failed to create a temporary directory");
        let dst = tmp_dir.path().join("target.txt");
        let tmp = tmp_dir.path().join("target_tmp.txt");

        write_atomically_using_tmp_file(&dst, &tmp, Clobber::No, |buf| {
            buf.write_all(b"test")?;
            Ok(())
        })
        .expect("failed to write atomically");

        assert!(!tmp.exists());
        assert_eq!(
            fs::read(&dst).expect("failed to read destination file"),
            b"test".to_vec()
        );

        // Attempt to write again, should fail because of noclobber
        let result = write_atomically_using_tmp_file(&dst, &tmp, Clobber::No, |_buf| {
            panic!("This should not be executed");
        });

        assert_eq!(
            result.expect_err("Expected an error").kind(),
            ErrorKind::AlreadyExists
        );
    }

    #[test]
    fn test_write_noclobber_concurrent() {
        let tmp_dir = tempfile::TempDir::new().expect("failed to create a temporary directory");

        let dst = tmp_dir.path().join("target.txt");
        let tmp = tmp_dir.path().join("target_tmp.txt");
        // Poor man's no-dep semaphore
        let foreground_done_writing_file = AtomicBool::new(false);
        let background_action_started = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let background_write = scope.spawn(|| {
                write_atomically_using_tmp_file(&dst, &tmp, Clobber::No, |buf| {
                    background_action_started.store(true, Ordering::Release);
                    // Wait until foreground thread is finished writing the file.
                    while !foreground_done_writing_file.load(Ordering::Acquire) {
                        std::thread::yield_now();
                    }
                    buf.write_all("background".as_bytes())?;
                    Ok(())
                })
            });

            // Wait until action has been invoked on background thread.
            while !background_action_started.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            fs::write(&dst, "foreground").expect("failed to write to destination file");
            foreground_done_writing_file.store(true, Ordering::Release);

            assert_eq!(
                background_write
                    .join()
                    .unwrap()
                    .expect_err("Expected slow write to fail")
                    .kind(),
                ErrorKind::AlreadyExists
            );
        });
        assert_eq!(
            fs::read(&dst).expect("failed to read destination file"),
            b"foreground".to_vec()
        );
        assert!(!tmp.exists(), "Temporary file should not exist");
    }

    #[test]
    fn test_write_failure() {
        let tmp_dir = tempfile::TempDir::new().expect("failed to create a temporary directory");
        let dst = tmp_dir.path().join("target.txt");
        let tmp = tmp_dir.path().join("target_tmp.txt");

        fs::write(&dst, b"original contents").expect("failed to write to the destination file");

        let result = write_atomically_using_tmp_file(&dst, &tmp, Clobber::Yes, |buf| {
            buf.write_all(b"new shiny contents")?;
            Err(std::io::Error::other("something went wrong"))
        });

        assert!(!tmp.exists());
        assert!(
            result.is_err(),
            "expected action result to be an error, got {result:?}"
        );
        assert_eq!(
            fs::read(&dst).expect("failed to read destination file"),
            b"original contents".to_vec()
        );
    }

    #[cfg(target_family = "unix")]
    mod are_hard_links_to_the_same_inode {
        use crate::fs::write_string_using_tmp_file;
        use crate::fs::{are_hard_links_to_the_same_inode, create_hard_link_to_existing_file};
        use assert_matches::assert_matches;
        use std::fs;
        use std::io::ErrorKind::NotFound;

        #[test]
        fn should_return_true_for_hard_linked_files() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let source = temp_dir.as_ref().join("source_file");
            write_string_using_tmp_file(&source, "test content").expect("error writing to file");
            let link = temp_dir.as_ref().join("link");
            create_hard_link_to_existing_file(&source, &link).expect("error creating hard link");
            assert_matches!(are_hard_links_to_the_same_inode(&source, &link), Ok(true));
        }

        #[test]
        fn should_return_false_for_symbolic_link() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let test_file = temp_dir.as_ref().join("source_file");
            write_string_using_tmp_file(&test_file, "test content").expect("error writing to file");
            let sym_link = temp_dir.as_ref().join("link");
            std::os::unix::fs::symlink(&test_file, &sym_link)
                .expect("error creating symbolic link");
            assert_matches!(
                are_hard_links_to_the_same_inode(&test_file, &sym_link),
                Ok(false)
            );
        }

        #[test]
        fn should_return_false_for_directory_and_file() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let test_file = temp_dir.as_ref().join("first");
            write_string_using_tmp_file(&test_file, "test content").expect("error writing to file");
            let test_dir = temp_dir.as_ref().join("second");
            fs::create_dir(&test_dir).expect("error creating directory");
            assert_matches!(
                are_hard_links_to_the_same_inode(&test_file, &test_dir),
                Ok(false)
            );
        }

        #[test]
        fn should_return_false_for_same_directory_twice() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let test_dir = temp_dir.as_ref().join("subdir");
            fs::create_dir(&test_dir).expect("error creating directory");
            assert_matches!(
                are_hard_links_to_the_same_inode(&test_dir, &test_dir),
                Ok(false)
            );
        }

        #[test]
        fn should_return_false_for_copied_files() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let source = temp_dir.as_ref().join("source_file");
            write_string_using_tmp_file(&source, "test content").expect("error writing to file");
            let copy = temp_dir.as_ref().join("copy");
            fs::copy(&source, &copy).expect("error copying files");
            assert_matches!(are_hard_links_to_the_same_inode(&source, &copy), Ok(false));
        }

        #[test]
        fn should_return_not_found_error_if_source_does_not_exist() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let original = temp_dir.as_ref().join("original");
            let link = temp_dir.as_ref().join("link");
            write_string_using_tmp_file(&link, "test content").expect("error writing to file");
            assert_matches!(
                are_hard_links_to_the_same_inode(&original, &link),
                Err(err) if err.kind() == NotFound);
        }

        #[test]
        fn should_return_not_found_error_if_destination_does_not_exist() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let original = temp_dir.as_ref().join("original");
            let link = temp_dir.as_ref().join("link");
            write_string_using_tmp_file(&original, "test content").expect("error writing to file");
            assert_matches!(
                are_hard_links_to_the_same_inode(&original, &link),
                Err(err) if err.kind() == NotFound);
        }

        #[test]
        fn should_return_not_found_error_if_neither_source_nor_destination_exists() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let original = temp_dir.as_ref().join("original");
            let link = temp_dir.as_ref().join("link");
            assert_matches!(
                are_hard_links_to_the_same_inode(&original, &link),
                Err(err) if err.kind() == NotFound);
        }
    }

    #[cfg(target_family = "unix")]
    mod create_hard_link_to_existing_file {
        use super::super::create_hard_link_to_existing_file;
        use super::super::write_string_using_tmp_file;
        use assert_matches::assert_matches;
        use std::fs;
        use std::io::ErrorKind;

        #[test]
        fn should_succeed_when_creating_a_hard_link_to_a_regular_file() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let source = temp_dir.as_ref().join("source_file");
            write_string_using_tmp_file(&source, "test content").expect("error writing to file");
            let destination = temp_dir.as_ref().join("destination");
            assert_matches!(
                create_hard_link_to_existing_file(&source, &destination),
                Ok(())
            );
        }

        #[test]
        fn should_return_an_error_when_creating_a_hard_link_to_a_directory() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let source = temp_dir.as_ref().join("source_file");
            fs::create_dir(&source).expect("error creating directory");
            let destination = temp_dir.as_ref().join("destination");
            assert_matches!(create_hard_link_to_existing_file(&source, &destination),
                Err(ref e) if e.kind() == ErrorKind::PermissionDenied
            );
        }

        #[test]
        fn should_return_an_error_when_creating_a_hard_link_to_a_file_that_does_not_exists() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let source = temp_dir.as_ref().join("source_file");
            let destination = temp_dir.as_ref().join("destination");
            assert_matches!(create_hard_link_to_existing_file(&source, &destination),
                Err(ref e) if e.kind() == ErrorKind::NotFound
            );
        }

        #[test]
        fn should_return_an_error_when_creating_a_hard_link_where_the_destination_already_exists() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let source = temp_dir.as_ref().join("source_file");
            write_string_using_tmp_file(&source, "test content").expect("error writing to file");
            let destination = temp_dir.as_ref().join("destination");
            fs::copy(&source, &destination).expect("error copying file");
            assert!(destination.exists());
            assert_matches!(create_hard_link_to_existing_file(&source, &destination),
                Err(ref e) if e.kind() == ErrorKind::AlreadyExists
            );
        }
    }

    #[cfg(target_family = "unix")]
    mod is_regular_file {
        use crate::fs::{
            create_hard_link_to_existing_file, is_regular_file, write_string_using_tmp_file,
        };
        use assert_matches::assert_matches;
        use std::fs;
        use std::io::ErrorKind::NotFound;

        #[test]
        fn should_return_true_if_file_is_a_regular_file() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let test_file = temp_dir.as_ref().join("test_file");
            write_string_using_tmp_file(&test_file, "test content").expect("error writing to file");
            assert!(
                is_regular_file(&test_file).expect("error determining if file is a regular file")
            );
        }

        #[test]
        fn should_return_true_if_file_is_a_hard_link_to_a_regular_file() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let test_file = temp_dir.as_ref().join("test_file");
            write_string_using_tmp_file(&test_file, "test content").expect("error writing to file");
            let test_hard_link = temp_dir.as_ref().join("test_link");
            create_hard_link_to_existing_file(&test_file, &test_hard_link)
                .expect("error creating hard link");
            assert!(
                is_regular_file(&test_file).expect("error determining if file is a regular file")
            );
        }

        #[test]
        fn should_return_false_if_file_is_a_directory() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let test_file = temp_dir.as_ref().join("test_file");
            fs::create_dir(&test_file).expect("error creating directory");
            assert!(
                !is_regular_file(&test_file).expect("error determining if file is a regular file")
            );
        }

        #[test]
        fn should_return_false_if_file_is_a_symbolic_link_to_a_file() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let test_file = temp_dir.as_ref().join("test_file");
            write_string_using_tmp_file(&test_file, "test content").expect("error writing to file");
            let test_sym_link = temp_dir.as_ref().join("test_sym_link");
            std::os::unix::fs::symlink(&test_file, &test_sym_link)
                .expect("error creating symbolic link");
            assert!(
                !is_regular_file(&test_sym_link)
                    .expect("error determining if file is a regular file")
            );
        }

        #[test]
        fn should_return_false_if_file_is_a_hard_link_to_a_symbolic_link_to_a_file() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let test_file = temp_dir.as_ref().join("test_file");
            write_string_using_tmp_file(&test_file, "test content").expect("error writing to file");
            let test_sym_link = temp_dir.as_ref().join("test_sym_link");
            std::os::unix::fs::symlink(&test_file, &test_sym_link)
                .expect("error creating symbolic link");
            let test_hard_link = temp_dir.as_ref().join("test_hard_link");
            create_hard_link_to_existing_file(&test_sym_link, &test_hard_link)
                .expect("error creating hard link");
            assert!(
                !is_regular_file(&test_hard_link)
                    .expect("error determining if file is a regular file")
            );
        }

        #[test]
        fn should_return_not_found_error_if_file_does_not_exist() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let test_file = temp_dir.as_ref().join("test_file");
            assert_matches!(
                is_regular_file(&test_file),
                Err(err) if err.kind() == NotFound
            );
        }
    }

    #[cfg(target_family = "unix")]
    mod open_existing_file_for_write {
        use crate::fs::{open_existing_file_for_write, write_string_using_tmp_file};
        use assert_matches::assert_matches;
        use std::fs::Permissions;
        use std::fs::create_dir;
        use std::io::ErrorKind::{NotFound, PermissionDenied};
        use std::os::unix::fs::PermissionsExt;

        #[test]
        fn should_succeed_if_file_exists() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let test_file = temp_dir.as_ref().join("test_file");
            write_string_using_tmp_file(&test_file, "test content").expect("error writing to file");
            open_existing_file_for_write(test_file).expect("error opening existing file for write");
        }

        #[test]
        fn should_return_error_if_file_does_not_exist() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let test_file = temp_dir.as_ref().join("test_file");
            assert_matches!(
                open_existing_file_for_write(test_file),
                Err(err) if err.kind() == NotFound
            );
        }

        #[test]
        fn should_return_error_if_file_is_a_directory() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let test_file = temp_dir.as_ref().join("test_file");
            create_dir(&test_file).expect("error creating directory");
            assert_matches!(
                open_existing_file_for_write(test_file),
                Err(err) if format!("{err:?}").contains("Is a directory")  // ErrorKind::IsADirectory is unstable
            );
        }

        // Root bypasses file permission bits (CAP_DAC_OVERRIDE), so to get
        // the permission denial this test expects, drop that capability for
        // the duration of the test (test actions run as root under Bazel
        // remote execution).
        #[test]
        #[ic_test_utilities_privileges::enforce_file_permissions]
        fn should_return_error_if_permission_is_denied() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let test_file = temp_dir.as_ref().join("test_file");
            write_string_using_tmp_file(&test_file, "test content").expect("error writing to file");
            std::fs::set_permissions(&test_file, Permissions::from_mode(0o400))
                .expect("Could not set the permissions of the test file.");
            assert_matches!(
                open_existing_file_for_write(&test_file),
                Err(err) if err.kind() == PermissionDenied
            );
            std::fs::set_permissions(&test_file, Permissions::from_mode(0o700)).expect(
                "failed to change permissions of test_file so that writing is possible \
                again, so that the directory can automatically be cleaned up",
            );
        }
    }

    #[cfg(target_family = "unix")]
    mod remove_file {
        use crate::fs::{remove_file, write_string_using_tmp_file};
        use assert_matches::assert_matches;
        use std::fs::Permissions;
        use std::fs::create_dir;
        use std::io::ErrorKind::{NotFound, PermissionDenied};
        use std::os::unix::fs::PermissionsExt;

        #[test]
        fn should_succeed_if_file_exists() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let test_file = temp_dir.as_ref().join("test_file");
            write_string_using_tmp_file(&test_file, "test content").expect("error writing to file");
            remove_file(&test_file).expect("error removing file");
        }

        #[test]
        fn should_return_error_if_file_does_not_exist() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let test_file = temp_dir.as_ref().join("test_file");
            assert_matches!(
                remove_file(test_file),
                Err(err) if err.kind() == NotFound
            );
        }

        #[test]
        fn should_return_error_if_file_is_a_directory() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let test_file = temp_dir.as_ref().join("test_file");
            create_dir(&test_file).expect("error creating directory");
            #[cfg(target_os = "linux")]
            assert_matches!(
                remove_file(test_file),
                Err(err) if format!("{err:?}").contains("Is a directory")
            );
            #[cfg(target_os = "macos")]
            assert_matches!(
                remove_file(test_file),
                Err(err) if err.kind() == PermissionDenied
            );
        }

        // Root bypasses file permission bits (CAP_DAC_OVERRIDE), so to get
        // the permission denial this test expects, drop that capability for
        // the duration of the test (test actions run as root under Bazel
        // remote execution).
        #[test]
        #[ic_test_utilities_privileges::enforce_file_permissions]
        fn should_return_error_if_permission_is_denied() {
            let temp_dir =
                tempfile::TempDir::new().expect("failed to create a temporary directory");
            let test_file = temp_dir.as_ref().join("test_file");
            write_string_using_tmp_file(&test_file, "test content").expect("error writing to file");
            std::fs::set_permissions(temp_dir.path(), Permissions::from_mode(0o400))
                .expect("Could not set the permissions of the test file.");
            assert_matches!(
                remove_file(test_file),
                Err(err) if err.kind() == PermissionDenied
            );
            std::fs::set_permissions(temp_dir.path(), Permissions::from_mode(0o700)).expect(
                "failed to change permissions of test_file so that writing is possible \
                again, so that the directory can automatically be cleaned up",
            );
        }
    }
}
