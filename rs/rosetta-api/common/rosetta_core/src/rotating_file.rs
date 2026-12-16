//! A log file that rotates by size.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Component, Path, PathBuf};

/// Appends to a file and rotates it by size.
///
/// Before a write that finds the file holding `max_bytes` or more, it rotates the file: it renames
/// `<path>.<n>` to `<path>.<n + 1>` for `n` from `m - 1` down to 1, where `<path>.<m>` is the first
/// rotated file that doesn't exist, or the oldest one, `<path>.<keep>`, which this replaces. Then
/// it renames the file to `<path>.1` and starts a new one. So a rotated file that something
/// deleted leaves a gap, which the next rotation fills.
///
/// Only a regular file is rotated. If `path` leads to it through symlinks, they are resolved when
/// the file is opened: the file itself is rotated, its rotated files are next to it, and the
/// links keep leading to the current file. Other files, such as `/dev/null` or a FIFO, are only
/// appended to. So is a file that `path` with symlinks resolved doesn't name, as when `path` leads
/// through `/proc/<pid>/root` of a process in another mount namespace, and a file that `path`
/// leads to whatever it is named, such as the file that `/dev/stdout` leads to when stdout is
/// redirected to one. On Linux, a path whose last component leads to the file through a symlink
/// in the procfs mounted at `/proc`, as `/dev/stdout` does, is recognized when the file is opened,
/// and nothing is renamed for it. Any other path that leads to the file whatever it is named, also
/// one that only comes to do so after the file was opened, is recognized at the file's first
/// rotation: by then that rotation has shifted the rotated files next to the file, replacing the
/// oldest, and it gives the file its name back.
///
/// On Unix, before each write, if `path` no longer leads to the current file, or a file that is
/// rotated is no longer where resolving the symlinks in `path` led, for example because something
/// deleted, renamed or replaced it or a symlink on the way, `path` is opened again, creating the
/// file and a deleted directory if needed, and what it opened is handled as
/// [`RotatingFile::new`] does. The length of the current file is read again too, so a file that
/// something else emptied is rotated once it holds `max_bytes` again.
///
/// If `path` can't be opened again, the write appends to the current file without rotating it,
/// and if a rotation fails, the write still appends to the current file. Either way, the next
/// write tries again, and a rotation that failed starts again at the rename that failed, also
/// after a restart, so no file is renamed twice. Of consecutive writes for which this fails, the
/// first prints a warning to stderr.
///
/// `write` makes a single attempt, like [`File::write`], so an error means that nothing was
/// written. `write_all` and `write_fmt` write the whole buffer to one file.
pub struct RotatingFile {
    /// The path given to `new`, made absolute.
    path: PathBuf,
    /// Where `file` is rotated: `path` with symlinks resolved if `file` was to be rotated when it
    /// was opened, and `path` otherwise.
    rotation_path: PathBuf,
    file: File,
    len: u64,
    max_bytes: u64,
    keep: usize,
    /// Whether `file` is rotated: a regular file is if, when it was opened, `path` with symlinks
    /// resolved named it and `path`'s last component didn't lead to it through a symlink in the
    /// procfs mounted at `/proc`, until a rotation finds that `path` still leads to it after
    /// renaming it.
    rotates: bool,
    /// Whether a rotation renamed `file` to `<rotation_path>.1` but couldn't open `path` again yet.
    awaiting_new_file: bool,
    /// Whether opening `path` again or rotating failed before the last write.
    failing: bool,
    rename: fn(&Path, &Path) -> io::Result<()>,
    open: fn(&Path) -> io::Result<File>,
    write: fn(&mut File, &[u8]) -> io::Result<usize>,
    #[cfg_attr(not(unix), allow(dead_code))]
    metadata: fn(&File) -> io::Result<fs::Metadata>,
    symlink_metadata: fn(&Path) -> io::Result<fs::Metadata>,
    canonicalize: fn(&Path) -> io::Result<PathBuf>,
    warn: fn(&str),
}

impl RotatingFile {
    /// Opens `path` for appending, creating it if needed. Its current length counts toward
    /// `max_bytes`. A relative `path` is resolved here against the path of the current working
    /// directory, so later changes to the working directory don't affect it. So this fails if the
    /// working directory was deleted or a directory above it can't be searched, even where the
    /// relative `path` itself could be opened. It also fails if resolving the symlinks in `path`,
    /// or looking up the file that the result names, fails for another reason than a missing
    /// file, for example because the result is too long.
    ///
    /// # Panics
    ///
    /// If `keep` is 0.
    pub fn new(path: impl Into<PathBuf>, max_bytes: u64, keep: usize) -> io::Result<Self> {
        assert!(keep > 0, "keep must be at least 1");
        let canonicalize: fn(&Path) -> io::Result<PathBuf> = |path| fs::canonicalize(path);
        let symlink_metadata: fn(&Path) -> io::Result<fs::Metadata> =
            |path| fs::symlink_metadata(path);
        let path = absolute(&path.into())?;
        let file = open_for_append(&path)?;
        let opened = Opened::inspect(&path, &file, canonicalize, symlink_metadata)?;
        Ok(Self {
            path,
            rotation_path: opened.rotation_path,
            file,
            len: opened.len,
            max_bytes,
            keep,
            rotates: opened.rotates,
            awaiting_new_file: false,
            failing: false,
            rename: rename_if_exists,
            open: open_for_append,
            write: write_once,
            metadata: File::metadata,
            symlink_metadata,
            canonicalize,
            warn: warn_on_stderr,
        })
    }

    fn rotated_path(&self, n: usize) -> PathBuf {
        let mut path = self.rotation_path.clone().into_os_string();
        path.push(format!(".{n}"));
        PathBuf::from(path)
    }

    /// Before a write: opens `path` again if needed, and rotates a full file.
    fn prepare_write(&mut self) {
        let result = match self.reopen_if_needed() {
            Ok(()) => self
                .rotate_if_full()
                .map_err(|err| (format!("rotate {}", self.rotation_path.display()), err)),
            Err(err) => Err((format!("open {} again", self.path.display()), err)),
        };
        match result {
            Ok(()) => self.failing = false,
            Err((action, err)) => {
                if !self.failing {
                    (self.warn)(&format!(
                        "WARNING: failed to {action}, appending to the current file: {err}"
                    ));
                }
                self.failing = true;
            }
        }
    }

    /// Opens `path` again if a rotation renamed the current file away, which `moved` doesn't tell
    /// on every platform, or if the current file `moved`.
    fn reopen_if_needed(&mut self) -> io::Result<()> {
        if self.awaiting_new_file || self.moved() {
            self.open_again()?;
        }
        Ok(())
    }

    fn rotate_if_full(&mut self) -> io::Result<()> {
        if self.rotates && self.len >= self.max_bytes {
            self.rotate()?;
        }
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        for n in (2..=self.first_missing_rotated_file()?).rev() {
            (self.rename)(&self.rotated_path(n - 1), &self.rotated_path(n))?;
        }
        (self.rename)(&self.rotation_path, &self.rotated_path(1))?;
        if self.path_leads_to_current_file() {
            // `path` leads to the file whatever it is named, so the file is only appended to.
            let _ = (self.rename)(&self.rotated_path(1), &self.rotation_path);
            self.rotates = false;
            return Err(io::Error::other(format!(
                "{} leads to the file whatever it is named",
                self.path.display()
            )));
        }
        self.awaiting_new_file = true;
        self.open_again()
    }

    /// The `n` of the first `<rotation_path>.<n>` that doesn't exist, or `keep`. After a rotation
    /// that failed, that is the target of the rename that failed, so the next rotation starts
    /// with that rename. Fails if it can't tell whether a rotated file exists.
    fn first_missing_rotated_file(&self) -> io::Result<usize> {
        for n in 1..self.keep {
            match (self.symlink_metadata)(&self.rotated_path(n)) {
                Ok(_) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => return Ok(n),
                Err(err) => return Err(err),
            }
        }
        Ok(self.keep)
    }

    /// Opens `path` again, creating the file and a deleted directory if needed, and handles the
    /// file it opened as `new` does.
    fn open_again(&mut self) -> io::Result<()> {
        let file = self.open_path()?;
        let opened = Opened::inspect(&self.path, &file, self.canonicalize, self.symlink_metadata)?;
        self.file = file;
        self.rotation_path = opened.rotation_path;
        self.len = opened.len;
        self.rotates = opened.rotates;
        self.awaiting_new_file = false;
        Ok(())
    }

    /// Opens `path` for appending. If a directory on the way is missing, it creates `path`'s
    /// directory or, if that doesn't help, for example because `path` leads through a symlink to
    /// a deleted directory, the directory the current file was opened in, and tries again.
    fn open_path(&self) -> io::Result<File> {
        let mut result = (self.open)(&self.path);
        for dir in [self.path.parent(), self.rotation_path.parent()]
            .into_iter()
            .flatten()
        {
            match &result {
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    if fs::create_dir_all(dir).is_ok() {
                        result = (self.open)(&self.path);
                    }
                }
                _ => break,
            }
        }
        result
    }

    /// Whether `path` no longer leads to the current file or, if the file is rotated,
    /// `rotation_path` no longer names it. Also reads the length of the current file, which
    /// something else may have changed.
    #[cfg(unix)]
    fn moved(&mut self) -> bool {
        let current = (self.metadata)(&self.file);
        if self.rotates
            && let Ok(current) = &current
        {
            self.len = current.len();
        }
        let leads_to_current = |at_path: io::Result<fs::Metadata>| match (&current, at_path) {
            (Ok(current), Ok(at_path)) => same_file(current, &at_path),
            // Nor does a path that can't be looked up, for example because a symlink on the way
            // loops or a directory on the way can't be searched, so the file isn't rotated while
            // `path` can't be opened again.
            (Ok(_), Err(_)) => false,
            // A current file that can't be inspected, such as one whose NFS handle went stale
            // because another host deleted it, can't be written to either.
            (Err(_), _) => false,
        };
        // `rotation_path` had no symlinks when the file was opened, so a symlink there replaced
        // the file, even one that leads to it.
        !leads_to_current(fs::metadata(&self.path))
            || (self.rotates && !leads_to_current((self.symlink_metadata)(&self.rotation_path)))
    }

    #[cfg(not(unix))]
    fn moved(&mut self) -> bool {
        false
    }

    #[cfg(unix)]
    fn path_leads_to_current_file(&self) -> bool {
        matches!(
            (fs::metadata(&self.path), (self.metadata)(&self.file)),
            (Ok(at_path), Ok(current)) if same_file(&at_path, &current)
        )
    }

    #[cfg(not(unix))]
    fn path_leads_to_current_file(&self) -> bool {
        false
    }
}

impl Write for RotatingFile {
    /// Makes a single attempt to write `buf`, like [`File::write`]: an error means that nothing
    /// was written.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.prepare_write();
        let written = (self.write)(&mut self.file, buf)?;
        self.len += written as u64;
        Ok(written)
    }

    /// Writes all of `buf` to one file: unlike repeated calls to `write`, it doesn't rotate or
    /// open the file again partway through.
    fn write_all(&mut self, mut buf: &[u8]) -> io::Result<()> {
        self.prepare_write();
        while !buf.is_empty() {
            match (self.write)(&mut self.file, buf) {
                Ok(0) => {
                    return Err(io::Error::new(
                        ErrorKind::WriteZero,
                        "failed to write whole buffer",
                    ));
                }
                Ok(written) => {
                    self.len += written as u64;
                    buf = &buf[written..];
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    /// Formats `args` first and writes the result with `write_all`, so that what a `write!`
    /// writes also goes to one file.
    fn write_fmt(&mut self, args: fmt::Arguments<'_>) -> io::Result<()> {
        match args.as_str() {
            Some(text) => self.write_all(text.as_bytes()),
            None => self.write_all(fmt::format(args).as_bytes()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// What `RotatingFile` uses of a file it has just opened at `path`.
struct Opened {
    /// Whether the file is rotated: a regular file is if `path` with symlinks resolved names it and
    /// `path`'s last component doesn't lead to it through a symlink in the procfs mounted at
    /// `/proc`.
    rotates: bool,
    /// Where the file is rotated: `path` with symlinks resolved if the file is rotated, and `path`
    /// otherwise.
    rotation_path: PathBuf,
    len: u64,
}

impl Opened {
    /// Inspects `file`, which was just opened at `path`, resolving symlinks with `canonicalize`
    /// and looking up what they resolve to with `symlink_metadata`.
    fn inspect(
        path: &Path,
        file: &File,
        canonicalize: fn(&Path) -> io::Result<PathBuf>,
        symlink_metadata: fn(&Path) -> io::Result<fs::Metadata>,
    ) -> io::Result<Self> {
        let metadata = file.metadata()?;
        let resolved = if metadata.is_file() && !through_proc_link(path) {
            resolve_by_name(path, &metadata, canonicalize, symlink_metadata)?
        } else {
            None
        };
        Ok(Self {
            rotates: resolved.is_some(),
            rotation_path: resolved.unwrap_or_else(|| path.to_path_buf()),
            len: metadata.len(),
        })
    }
}

/// `path` with symlinks resolved by `canonicalize`, if that names the file just opened at `path`,
/// whose metadata is `opened`. It may name another file or none, for example if `path` leads
/// through `/proc/<pid>/root` of a process in another mount namespace, because a symlink in procfs
/// can lead to a file whatever the file is named. Fails if it can't tell.
#[cfg(unix)]
fn resolve_by_name(
    path: &Path,
    opened: &fs::Metadata,
    canonicalize: fn(&Path) -> io::Result<PathBuf>,
    symlink_metadata: fn(&Path) -> io::Result<fs::Metadata>,
) -> io::Result<Option<PathBuf>> {
    let resolved = match canonicalize(path) {
        Ok(resolved) => resolved,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let names_it = match symlink_metadata(&resolved) {
        Ok(at) => same_file(&at, opened),
        Err(err) if err.kind() == ErrorKind::NotFound => false,
        Err(err) => return Err(err),
    };
    Ok(names_it.then_some(resolved))
}

#[cfg(not(unix))]
fn resolve_by_name(
    path: &Path,
    _opened: &fs::Metadata,
    canonicalize: fn(&Path) -> io::Result<PathBuf>,
    _symlink_metadata: fn(&Path) -> io::Result<fs::Metadata>,
) -> io::Result<Option<PathBuf>> {
    canonicalize(path).map(Some)
}

/// Whether `path`'s last component leads to a file through a symlink in the procfs mounted at
/// `/proc`, such as `/proc/self/fd/1`, which `/dev/stdout` leads to. Such a symlink leads to an
/// open file whatever the file is named.
#[cfg(target_os = "linux")]
fn through_proc_link(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(proc) = fs::symlink_metadata("/proc/self") else {
        return false;
    };
    let mut path = path.to_path_buf();
    // Like the kernel, this follows at most 40 symlinks.
    for _ in 0..40 {
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
            return false;
        };
        let Ok(dir) = fs::canonicalize(dir) else {
            return false;
        };
        let link = dir.join(name);
        let Ok(target) = fs::read_link(&link) else {
            return false;
        };
        if fs::symlink_metadata(&link).is_ok_and(|link| link.dev() == proc.dev()) {
            return true;
        }
        path = dir.join(target);
    }
    false
}

#[cfg(not(target_os = "linux"))]
fn through_proc_link(_path: &Path) -> bool {
    false
}

/// Whether `a` and `b` are the metadata of the same file.
#[cfg(unix)]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

/// `path` made absolute without resolving symlinks. Unlike [`std::path::absolute`], this also
/// applies a leading `..` to the path of the working directory, which has no symlinks, so a path
/// that leaves the working directory keeps leading to the same file after the working directory
/// is deleted.
fn absolute(path: &Path) -> io::Result<PathBuf> {
    let mut components = path.components().peekable();
    components.next_if_eq(&Component::CurDir);
    if components.peek() != Some(&Component::ParentDir) {
        return std::path::absolute(path);
    }
    let mut resolved = std::env::current_dir()?;
    while components.next_if_eq(&Component::ParentDir).is_some() {
        resolved.pop();
    }
    resolved.extend(components);
    // Like `std::path::absolute`, this keeps a trailing separator, which says that `path` names a
    // directory.
    let last_byte = path.as_os_str().as_encoded_bytes().last();
    if last_byte.is_some_and(|&byte| std::path::is_separator(byte.into())) {
        resolved.push("");
    }
    Ok(resolved)
}

fn open_for_append(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

/// Makes a single attempt to write `buf` to `file`.
#[allow(clippy::disallowed_methods)]
fn write_once(file: &mut File, buf: &[u8]) -> io::Result<usize> {
    file.write(buf)
}

fn rename_if_exists(from: &Path, to: &Path) -> io::Result<()> {
    match fs::rename(from, to) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// Prints `message` to stderr, ignoring errors: `eprintln!` panics if writing to stderr fails,
/// for example to a pipe whose reader has exited, which would end the logging thread and with it
/// all logging to the file.
fn warn_on_stderr(message: &str) {
    let _ = writeln!(io::stderr(), "{message}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// The contents of `log` and of `log.1` to `log.<last>`, with `None` for a missing file.
    fn contents(dir: &Path, last: usize) -> Vec<Option<String>> {
        std::iter::once(dir.join("log"))
            .chain((1..=last).map(|n| dir.join(format!("log.{n}"))))
            .map(|path| fs::read_to_string(path).ok())
            .collect()
    }

    fn some(texts: &[&str]) -> Vec<Option<String>> {
        texts.iter().map(|text| Some(text.to_string())).collect()
    }

    #[test]
    fn should_rotate_by_size_and_keep_the_newest_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = RotatingFile::new(dir.path().join("log"), 10, 2).unwrap();
        for text in ["0123456789", "abcde", "fghij", "ABCDEFGHIJK", "klm"] {
            file.write_all(text.as_bytes()).unwrap();
        }
        assert_eq!(
            contents(dir.path(), 3),
            [some(&["klm", "ABCDEFGHIJK", "abcdefghij"]), vec![None]].concat()
        );
    }

    #[test]
    fn should_count_the_existing_content() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("log"), "0123456789").unwrap();
        let mut file = RotatingFile::new(dir.path().join("log"), 10, 1).unwrap();
        file.write_all(b"x").unwrap();
        assert_eq!(contents(dir.path(), 1), some(&["x", "0123456789"]));
    }

    #[test]
    fn should_keep_rotating_when_rotated_files_are_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = RotatingFile::new(dir.path().join("log"), 1, 3).unwrap();
        for text in ["a", "b", "c"] {
            file.write_all(text.as_bytes()).unwrap();
        }
        assert_eq!(contents(dir.path(), 2), some(&["c", "b", "a"]));

        // The next rotation fills the gap.
        fs::remove_file(dir.path().join("log.1")).unwrap();
        file.write_all(b"d").unwrap();
        assert_eq!(
            contents(dir.path(), 3),
            [some(&["d", "c", "a"]), vec![None]].concat()
        );

        for text in ["e", "f"] {
            file.write_all(text.as_bytes()).unwrap();
        }
        assert_eq!(
            contents(dir.path(), 4),
            [some(&["f", "e", "d", "c"]), vec![None]].concat()
        );
    }

    #[test]
    #[should_panic(expected = "keep must be at least 1")]
    fn should_panic_if_keep_is_zero() {
        let dir = tempfile::tempdir().unwrap();
        let _ = RotatingFile::new(dir.path().join("log"), 1, 0);
    }

    thread_local! {
        static SHORT_WRITES: Cell<usize> = const { Cell::new(0) };
        static FAILING_WRITES: Cell<usize> = const { Cell::new(0) };
        static FAILING_OPENS: Cell<usize> = const { Cell::new(0) };
        static FAILING_RENAMES_TO: Cell<(&'static str, usize)> = const { Cell::new(("", 0)) };
        static FAILING_METADATA: Cell<usize> = const { Cell::new(0) };
        static FAILING_SYMLINK_METADATA_OF: Cell<(&'static str, usize)> =
            const { Cell::new(("", 0)) };
        static WARNINGS: Cell<usize> = const { Cell::new(0) };
        static OPENS: Cell<usize> = const { Cell::new(0) };
        static RENAMES: Cell<usize> = const { Cell::new(0) };
        static RESOLVING_TO: Cell<Option<Result<&'static str, ErrorKind>>> =
            const { Cell::new(None) };
    }

    /// While `SHORT_WRITES` is positive, decrements it and writes only the first half of `buf`.
    /// Otherwise, while `FAILING_WRITES` is positive, decrements it and fails without writing.
    /// Writes all of `buf` otherwise.
    fn flaky_write(file: &mut File, buf: &[u8]) -> io::Result<usize> {
        if SHORT_WRITES.get() > 0 {
            SHORT_WRITES.set(SHORT_WRITES.get() - 1);
            file.write_all(&buf[..buf.len() / 2])?;
            return Ok(buf.len() / 2);
        }
        if FAILING_WRITES.get() > 0 {
            FAILING_WRITES.set(FAILING_WRITES.get() - 1);
            return Err(io::Error::other("injected failure"));
        }
        file.write_all(buf)?;
        Ok(buf.len())
    }

    /// Counts the call in `OPENS`. Fails while `FAILING_OPENS` is positive, decrementing it, and
    /// opens the file otherwise.
    fn flaky_open(path: &Path) -> io::Result<File> {
        OPENS.set(OPENS.get() + 1);
        if FAILING_OPENS.get() > 0 {
            FAILING_OPENS.set(FAILING_OPENS.get() - 1);
            return Err(io::Error::other("injected failure"));
        }
        open_for_append(path)
    }

    /// Counts the call in `RENAMES`. Fails a rename into the file named by `FAILING_RENAMES_TO`
    /// while its count is positive, decrementing the count, and renames otherwise.
    fn flaky_rename(from: &Path, to: &Path) -> io::Result<()> {
        RENAMES.set(RENAMES.get() + 1);
        let (name, count) = FAILING_RENAMES_TO.get();
        if count > 0 && to.file_name().is_some_and(|file_name| file_name == name) {
            FAILING_RENAMES_TO.set((name, count - 1));
            return Err(io::Error::other("injected failure"));
        }
        rename_if_exists(from, to)
    }

    /// Fails while `FAILING_METADATA` is positive, decrementing it, and reads the metadata
    /// otherwise.
    fn flaky_metadata(file: &File) -> io::Result<fs::Metadata> {
        if FAILING_METADATA.get() > 0 {
            FAILING_METADATA.set(FAILING_METADATA.get() - 1);
            return Err(io::Error::other("injected failure"));
        }
        file.metadata()
    }

    /// Fails for the file named by `FAILING_SYMLINK_METADATA_OF` while its count is positive,
    /// decrementing the count, and reads the metadata otherwise.
    fn flaky_symlink_metadata(path: &Path) -> io::Result<fs::Metadata> {
        let (name, count) = FAILING_SYMLINK_METADATA_OF.get();
        if count > 0 && path.file_name().is_some_and(|file_name| file_name == name) {
            FAILING_SYMLINK_METADATA_OF.set((name, count - 1));
            return Err(io::Error::other("injected failure"));
        }
        fs::symlink_metadata(path)
    }

    /// While `RESOLVING_TO` is set, gives the file it names next to `path`, or fails with the error
    /// it names. Resolves the symlinks in `path` otherwise.
    fn flaky_canonicalize(path: &Path) -> io::Result<PathBuf> {
        match RESOLVING_TO.get() {
            Some(Ok(name)) => Ok(path.with_file_name(name)),
            Some(Err(kind)) => Err(kind.into()),
            None => fs::canonicalize(path),
        }
    }

    fn count_warning(_message: &str) {
        WARNINGS.set(WARNINGS.get() + 1);
    }

    /// Gives `file` the flaky hooks, with no failure injected and nothing counted yet.
    fn with_flaky_hooks(mut file: RotatingFile) -> RotatingFile {
        SHORT_WRITES.set(0);
        FAILING_WRITES.set(0);
        FAILING_OPENS.set(0);
        FAILING_RENAMES_TO.set(("", 0));
        FAILING_METADATA.set(0);
        FAILING_SYMLINK_METADATA_OF.set(("", 0));
        WARNINGS.set(0);
        OPENS.set(0);
        RENAMES.set(0);
        RESOLVING_TO.set(None);
        file.rename = flaky_rename;
        file.open = flaky_open;
        file.write = flaky_write;
        file.metadata = flaky_metadata;
        file.symlink_metadata = flaky_symlink_metadata;
        file.canonicalize = flaky_canonicalize;
        file.warn = count_warning;
        file
    }

    fn flaky_file(dir: &Path, max_bytes: u64, keep: usize) -> RotatingFile {
        with_flaky_hooks(RotatingFile::new(dir.join("log"), max_bytes, keep).unwrap())
    }

    #[test]
    #[allow(clippy::disallowed_methods)] // It tests `write`.
    fn should_report_what_a_write_wrote() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = flaky_file(dir.path(), 4, 1);

        // A short write reports what it wrote, and a failed one wrote nothing.
        SHORT_WRITES.set(1);
        assert_eq!(file.write(b"abcd").unwrap(), 2);
        FAILING_WRITES.set(1);
        assert!(file.write(b"cd").is_err());
        assert_eq!(file.len, 2);
        assert_eq!(contents(dir.path(), 1), vec![Some("ab".into()), None]);

        // A write rotates a full file too.
        for text in ["cd", "e"] {
            assert_eq!(file.write(text.as_bytes()).unwrap(), text.len());
        }
        assert_eq!(contents(dir.path(), 1), some(&["e", "abcd"]));
    }

    #[test]
    fn should_count_what_a_failed_write_all_wrote() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = flaky_file(dir.path(), 4, 1);

        // Writes `ab` and then fails.
        SHORT_WRITES.set(1);
        FAILING_WRITES.set(1);
        assert!(file.write_all(b"abcd").is_err());
        assert_eq!(file.len, 2);
        assert_eq!(contents(dir.path(), 1), vec![Some("ab".into()), None]);
    }

    #[test]
    fn should_write_a_whole_buffer_to_one_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = flaky_file(dir.path(), 4, 1);
        file.write_all(b"ab").unwrap();

        // The first short write fills the file to 5 bytes, and the rest of the buffer still goes
        // to the same file.
        SHORT_WRITES.set(2);
        file.write_all(b"cdefgh").unwrap();
        file.write_all(b"x").unwrap();
        assert_eq!(contents(dir.path(), 1), some(&["x", "abcdefgh"]));
    }

    #[test]
    fn should_write_a_formatted_record_to_one_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = RotatingFile::new(dir.path().join("log"), 4, 1).unwrap();
        for record in ["abcd", "efgh"] {
            writeln!(file, "{record}").unwrap();
        }
        assert_eq!(contents(dir.path(), 1), some(&["efgh\n", "abcd\n"]));
    }

    #[test]
    fn should_not_shift_rotated_files_again_when_starting_the_new_file_fails() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = flaky_file(dir.path(), 1, 3);
        for text in ["a", "b", "c"] {
            file.write_all(text.as_bytes()).unwrap();
        }

        // The file is renamed to `log.1` before opening the new one fails, so `d` to `f` are
        // appended to `log.1`.
        FAILING_OPENS.set(3);
        for text in ["d", "e", "f", "g"] {
            file.write_all(text.as_bytes()).unwrap();
        }
        assert_eq!(
            contents(dir.path(), 4),
            [some(&["g", "cdef", "b", "a"]), vec![None]].concat()
        );
        assert!(!file.awaiting_new_file);
        assert_eq!(WARNINGS.get(), 1);
    }

    #[test]
    fn should_resume_a_rotation_at_the_rename_that_failed() {
        for failing_rename in ["log.3", "log.2", "log.1"] {
            let dir = tempfile::tempdir().unwrap();
            let mut file = flaky_file(dir.path(), 1, 3);
            for text in ["a", "b", "c"] {
                file.write_all(text.as_bytes()).unwrap();
            }

            // While the renames fail, `d` and `e` are appended to the current file.
            FAILING_RENAMES_TO.set((failing_rename, 2));
            for text in ["d", "e", "f"] {
                file.write_all(text.as_bytes()).unwrap();
            }
            assert_eq!(
                contents(dir.path(), 4),
                [some(&["f", "cde", "b", "a"]), vec![None]].concat(),
                "{failing_rename}"
            );
        }
    }

    #[test]
    fn should_resume_a_rotation_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = flaky_file(dir.path(), 1, 4);
        for text in ["a", "b", "c", "d", "e"] {
            file.write_all(text.as_bytes()).unwrap();
        }

        // The rotation stops after renaming `log.3` and `log.2`, and the process restarts.
        FAILING_RENAMES_TO.set(("log.2", 1));
        file.write_all(b"f").unwrap();
        drop(file);
        let mut file = RotatingFile::new(dir.path().join("log"), 1, 4).unwrap();
        file.write_all(b"g").unwrap();
        assert_eq!(contents(dir.path(), 4), some(&["g", "ef", "d", "c", "b"]));
    }

    #[test]
    fn should_not_shift_rotated_files_again_after_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = flaky_file(dir.path(), 1, 3);
        for text in ["a", "b", "c"] {
            file.write_all(text.as_bytes()).unwrap();
        }

        // The file itself can't be renamed, and the process restarts after each write.
        for _ in 0..3 {
            FAILING_RENAMES_TO.set(("log.1", usize::MAX));
            file.write_all(b"x").unwrap();
            file = flaky_file(dir.path(), 1, 3);
        }
        assert_eq!(
            contents(dir.path(), 3),
            vec![
                Some("cxxx".into()),
                None,
                Some("b".into()),
                Some("a".into())
            ]
        );
    }

    #[test]
    fn should_not_rotate_past_a_rotated_file_it_cannot_check() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = flaky_file(dir.path(), 1, 4);
        for text in ["a", "b", "c", "d", "e"] {
            file.write_all(text.as_bytes()).unwrap();
        }

        // Checking whether `log.2`, which was deleted, exists fails once, so `f` is appended to
        // the current file, and the next rotation fills the gap rather than replacing `log.4`.
        fs::remove_file(dir.path().join("log.2")).unwrap();
        FAILING_SYMLINK_METADATA_OF.set(("log.2", 1));
        for text in ["f", "g"] {
            file.write_all(text.as_bytes()).unwrap();
        }
        assert_eq!(contents(dir.path(), 4), some(&["g", "ef", "d", "b", "a"]));
        assert_eq!(WARNINGS.get(), 1);
    }

    #[test]
    fn should_warn_once_per_run_of_failed_rotations() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = flaky_file(dir.path(), 1, 1);
        file.write_all(b"a").unwrap();

        // Two runs of failed rotations, each ended by a rotation that succeeds.
        for _ in 0..2 {
            FAILING_RENAMES_TO.set(("log.1", 2));
            for text in ["b", "c", "d"] {
                file.write_all(text.as_bytes()).unwrap();
            }
        }
        assert_eq!(WARNINGS.get(), 2);
    }

    #[test]
    #[cfg(unix)]
    fn should_warn_once_for_consecutive_failures_of_either_kind() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = flaky_file(dir.path(), 1, 1);
        file.write_all(b"a").unwrap();

        // A rotation fails, and then opening the path of the moved file again fails.
        FAILING_RENAMES_TO.set(("log.1", 1));
        file.write_all(b"b").unwrap();
        fs::rename(dir.path().join("log"), dir.path().join("log.old")).unwrap();
        FAILING_OPENS.set(1);
        file.write_all(b"c").unwrap();
        assert_eq!(WARNINGS.get(), 1);

        // A write for which nothing fails ends the run.
        file.write_all(b"d").unwrap();
        FAILING_RENAMES_TO.set(("log.1", 1));
        file.write_all(b"e").unwrap();
        assert_eq!(WARNINGS.get(), 2);
        let read = |name: &str| fs::read_to_string(dir.path().join(name)).unwrap();
        assert_eq!(["log", "log.old"].map(read), ["de", "abc"]);
    }

    #[test]
    #[cfg(unix)]
    fn should_rotate_the_target_of_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("target"), "").unwrap();
        std::os::unix::fs::symlink(dir.path().join("target"), dir.path().join("log")).unwrap();
        let mut file = RotatingFile::new(dir.path().join("log"), 2, 1).unwrap();
        for text in ["ab", "c"] {
            file.write_all(text.as_bytes()).unwrap();
        }
        assert_eq!(
            fs::read_link(dir.path().join("log")).unwrap(),
            dir.path().join("target")
        );
        assert_eq!(fs::read_to_string(dir.path().join("log")).unwrap(), "c");
        assert_eq!(
            fs::read_to_string(dir.path().join("target.1")).unwrap(),
            "ab"
        );
        assert!(!dir.path().join("log.1").exists());
    }

    #[test]
    #[cfg(unix)]
    fn should_only_append_to_files_that_are_not_regular() {
        let mut file = RotatingFile::new("/dev/null", 1, 1).unwrap();
        assert!(!file.rotates);
        for text in ["a", "b"] {
            file.write_all(text.as_bytes()).unwrap();
        }
        assert!(!file.awaiting_new_file);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn should_only_append_to_a_file_the_path_leads_to_whatever_it_is_named() {
        use std::os::fd::AsRawFd;
        let dir = tempfile::tempdir().unwrap();
        let rotated = ["log.1", "log.2", "log.3"];
        for name in rotated {
            fs::write(dir.path().join(name), name).unwrap();
        }

        // As `/dev/stdout` leads to the file that stdout is redirected to, directly or through more
        // symlinks, relative ones too, as `ln -s /dev/stdout log/rosetta-api.log` makes for ICP.
        let stdout = open_for_append(&dir.path().join("log")).unwrap();
        let fd = PathBuf::from(format!("/proc/self/fd/{}", stdout.as_raw_fd()));
        std::os::unix::fs::symlink(&fd, dir.path().join("stdout")).unwrap();
        std::os::unix::fs::symlink("stdout", dir.path().join("relative")).unwrap();
        std::os::unix::fs::symlink("./relative", dir.path().join("twice")).unwrap();
        let paths = ["stdout", "relative", "twice"].map(|name| dir.path().join(name));
        for path in std::iter::once(fd).chain(paths) {
            let mut file = with_flaky_hooks(RotatingFile::new(path, 1, 3).unwrap());
            for text in ["a", "b"] {
                file.write_all(text.as_bytes()).unwrap();
            }
            assert!(!file.rotates);
            assert_eq!(WARNINGS.get(), 0);
            // Nothing is renamed, and the path, which keeps leading to the file, isn't opened
            // again.
            assert_eq!((RENAMES.get(), OPENS.get()), (0, 0));
        }

        // So the rotated files next to the file stay as they are.
        let read = |name: &str| fs::read_to_string(dir.path().join(name)).unwrap();
        assert_eq!(read("log"), "ab".repeat(4));
        assert_eq!(rotated.map(read), rotated);
    }

    #[test]
    #[cfg(unix)]
    fn should_only_append_to_a_file_that_the_path_with_symlinks_resolved_does_not_name() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("other"), "other").unwrap();
        let mut file = flaky_file(dir.path(), 1, 1);

        // As where `path` leads through `/proc/<pid>/root` of a process in another mount
        // namespace, so resolving its symlinks by name gives another file, or none. The file at
        // the path is replaced, so the next write opens it again.
        for resolved in [Ok("other"), Err(ErrorKind::NotFound)] {
            RESOLVING_TO.set(Some(resolved));
            fs::remove_file(dir.path().join("log")).unwrap();
            for text in ["a", "b"] {
                file.write_all(text.as_bytes()).unwrap();
            }
            assert!(!file.rotates);
        }
        assert_eq!(fs::read_to_string(dir.path().join("log")).unwrap(), "ab");
        assert_eq!(
            fs::read_to_string(dir.path().join("other")).unwrap(),
            "other"
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
        assert_eq!(WARNINGS.get(), 0);

        // Any other error fails opening the path again, which the next write tries again.
        RESOLVING_TO.set(Some(Err(ErrorKind::PermissionDenied)));
        fs::remove_file(dir.path().join("log")).unwrap();
        file.write_all(b"c").unwrap();
        assert_eq!(WARNINGS.get(), 1);
        RESOLVING_TO.set(None);
        file.write_all(b"d").unwrap();
        assert!(file.rotates);
        assert_eq!(fs::read_to_string(dir.path().join("log")).unwrap(), "d");
    }

    #[test]
    #[cfg(unix)]
    fn should_open_the_path_again_if_the_resolved_path_cannot_be_looked_up() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = flaky_file(dir.path(), 10, 1);
        file.write_all(b"a").unwrap();
        FAILING_SYMLINK_METADATA_OF.set(("log", 1));
        file.write_all(b"b").unwrap();
        assert_eq!(OPENS.get(), 1);
        assert_eq!(contents(dir.path(), 1), vec![Some("ab".into()), None]);
        assert_eq!(WARNINGS.get(), 0);
    }

    #[test]
    #[cfg(unix)]
    fn should_keep_rotating_if_the_resolved_path_cannot_be_looked_up_when_opening_it_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = flaky_file(dir.path(), 2, 1);
        file.write_all(b"a").unwrap();

        // The lookup fails for `moved`, so `b` opens the path again, and then for inspecting the
        // file it opened. So `b` is appended to the current file...
        FAILING_SYMLINK_METADATA_OF.set(("log", 2));
        file.write_all(b"b").unwrap();
        assert_eq!(WARNINGS.get(), 1);
        assert!(file.rotates);

        // ... which is still rotated once the lookup works again.
        file.write_all(b"c").unwrap();
        assert_eq!(contents(dir.path(), 1), some(&["c", "ab"]));
        assert_eq!(WARNINGS.get(), 1);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn should_give_the_file_its_name_back_if_the_path_still_leads_to_it_after_renaming_it() {
        use std::os::fd::AsRawFd;
        let dir = tempfile::tempdir().unwrap();
        let stdout = open_for_append(&dir.path().join("log")).unwrap();
        let path = format!("/proc/self/fd/{}", stdout.as_raw_fd());
        let mut file = with_flaky_hooks(RotatingFile::new(path, 1, 3).unwrap());

        // As on a system where such a path isn't recognized when the file is opened.
        file.rotates = true;
        file.rotation_path = fs::canonicalize(dir.path().join("log")).unwrap();
        for text in ["a", "b", "c", "d"] {
            file.write_all(text.as_bytes()).unwrap();
        }
        assert_eq!(contents(dir.path(), 1), vec![Some("abcd".into()), None]);
        assert!(!file.rotates);
        assert_eq!(WARNINGS.get(), 1);
        // Renamed once by the first rotation and once back, and never opened again.
        assert_eq!((RENAMES.get(), OPENS.get()), (2, 0));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn should_only_append_to_a_file_the_path_leads_to_when_its_name_does_not() {
        use std::os::fd::AsRawFd;
        let dir = tempfile::tempdir().unwrap();
        let stdout = open_for_append(&dir.path().join("log")).unwrap();
        let path = format!("/proc/self/fd/{}", stdout.as_raw_fd());
        let mut file = with_flaky_hooks(RotatingFile::new(&path, 1, 2).unwrap());
        file.write_all(b"a").unwrap();

        // `/dev/stdout` still leads to the file that stdout is redirected to after the file is
        // deleted, while resolving its symlinks by name gives `log (deleted)`, which leads to no
        // file. That holds after a restart too...
        fs::remove_file(dir.path().join("log")).unwrap();
        file.write_all(b"b").unwrap();
        assert!(!file.rotates);
        assert_eq!(WARNINGS.get(), 0);
        file = with_flaky_hooks(RotatingFile::new(&path, 1, 2).unwrap());
        file.write_all(b"c").unwrap();

        // ... where `log (deleted)` may also lead to another file, with rotated files of its own.
        let other = ["log (deleted)", "log (deleted).1"];
        for name in other {
            fs::write(dir.path().join(name), name).unwrap();
        }
        file = with_flaky_hooks(RotatingFile::new(&path, 1, 2).unwrap());
        for text in ["d", "e"] {
            file.write_all(text.as_bytes()).unwrap();
        }
        assert_eq!(fs::read_to_string(&path).unwrap(), "abcde");
        let read = |name: &str| fs::read_to_string(dir.path().join(name)).unwrap();
        assert_eq!(other.map(read), other);
        assert!(!dir.path().join("log (deleted).2").exists());
        assert!(!file.rotates);
        assert_eq!(WARNINGS.get(), 0);
    }

    #[test]
    #[cfg(unix)]
    fn should_start_a_new_file_when_the_current_one_is_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = RotatingFile::new(dir.path().join("log"), 10, 1).unwrap();
        file.write_all(b"ab").unwrap();
        fs::remove_file(dir.path().join("log")).unwrap();
        file.write_all(b"c").unwrap();
        assert_eq!(contents(dir.path(), 1), vec![Some("c".into()), None]);
    }

    #[test]
    #[cfg(unix)]
    fn should_start_a_new_file_when_the_current_one_is_renamed() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = RotatingFile::new(dir.path().join("log"), 10, 1).unwrap();
        file.write_all(b"ab").unwrap();
        fs::rename(dir.path().join("log"), dir.path().join("log.old")).unwrap();
        file.write_all(b"c").unwrap();
        assert_eq!(fs::read_to_string(dir.path().join("log")).unwrap(), "c");
        assert_eq!(
            fs::read_to_string(dir.path().join("log.old")).unwrap(),
            "ab"
        );

        // Another file created at `log`, for example by an external log rotation, is appended to.
        fs::rename(dir.path().join("log"), dir.path().join("log.old")).unwrap();
        fs::write(dir.path().join("log"), "new").unwrap();
        file.write_all(b"d").unwrap();
        assert_eq!(fs::read_to_string(dir.path().join("log")).unwrap(), "newd");
    }

    #[test]
    #[cfg(unix)]
    fn should_start_a_new_file_when_the_current_one_cannot_be_inspected() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = flaky_file(dir.path(), 10, 1);
        file.write_all(b"ab").unwrap();

        // As when the file's NFS handle went stale because another host deleted it.
        fs::remove_file(dir.path().join("log")).unwrap();
        FAILING_METADATA.set(1);
        file.write_all(b"c").unwrap();
        assert_eq!(contents(dir.path(), 1), vec![Some("c".into()), None]);

        // Or because another host replaced it, so the path still leads to a file.
        fs::remove_file(dir.path().join("log")).unwrap();
        fs::write(dir.path().join("log"), "new").unwrap();
        FAILING_METADATA.set(1);
        file.write_all(b"d").unwrap();
        assert_eq!(contents(dir.path(), 1), vec![Some("newd".into()), None]);
    }

    #[test]
    #[cfg(unix)]
    fn should_append_to_the_current_file_until_the_path_opens_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = flaky_file(dir.path(), 10, 1);
        file.write_all(b"a").unwrap();
        fs::rename(dir.path().join("log"), dir.path().join("log.old")).unwrap();

        // Opening `log` again fails twice, so `b` and `c` are appended to the current file, and
        // `d` starts a new one.
        FAILING_OPENS.set(2);
        for text in ["b", "c", "d"] {
            file.write_all(text.as_bytes()).unwrap();
        }
        let read = |name: &str| fs::read_to_string(dir.path().join(name)).unwrap();
        assert_eq!(["log", "log.old"].map(read), ["d", "abc"]);
        assert_eq!(WARNINGS.get(), 1);
    }

    #[test]
    #[cfg(unix)]
    fn should_not_rotate_while_the_path_cannot_be_opened_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = flaky_file(dir.path(), 1, 2);
        for text in ["a", "b"] {
            file.write_all(text.as_bytes()).unwrap();
        }

        // A directory takes the place of the full file, so `c` is appended to the current file,
        // and nothing is renamed.
        fs::remove_file(dir.path().join("log")).unwrap();
        fs::create_dir(dir.path().join("log")).unwrap();
        file.write_all(b"c").unwrap();
        assert!(dir.path().join("log").is_dir());
        assert_eq!(
            contents(dir.path(), 2),
            [vec![None], some(&["a"]), vec![None]].concat()
        );

        fs::remove_dir(dir.path().join("log")).unwrap();
        file.write_all(b"d").unwrap();
        assert_eq!(
            contents(dir.path(), 2),
            [some(&["d", "a"]), vec![None]].concat()
        );
        assert_eq!(WARNINGS.get(), 1);
    }

    #[test]
    #[cfg(unix)]
    fn should_not_rotate_while_the_path_cannot_be_looked_up() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("target"), "").unwrap();
        std::os::unix::fs::symlink(dir.path().join("target"), dir.path().join("log")).unwrap();
        let mut file = with_flaky_hooks(RotatingFile::new(dir.path().join("log"), 2, 1).unwrap());
        file.write_all(b"ab").unwrap();

        // A symlink that loops replaces the symlink, so the full file keeps its name.
        fs::remove_file(dir.path().join("log")).unwrap();
        std::os::unix::fs::symlink("log", dir.path().join("log")).unwrap();
        for text in ["c", "d"] {
            file.write_all(text.as_bytes()).unwrap();
        }
        let read = |name: &str| fs::read_to_string(dir.path().join(name)).ok();
        assert_eq!(
            [read("target"), read("target.1")],
            [Some("abcd".into()), None]
        );
        assert_eq!(WARNINGS.get(), 1);

        // Once the symlink leads to the file again, the file is rotated.
        fs::remove_file(dir.path().join("log")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("target"), dir.path().join("log")).unwrap();
        file.write_all(b"e").unwrap();
        assert_eq!(
            [read("target"), read("target.1")],
            [Some("e".into()), Some("abcd".into())]
        );
    }

    #[test]
    #[cfg(unix)]
    fn should_rotate_by_what_the_file_holds() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = RotatingFile::new(dir.path().join("log"), 4, 1).unwrap();
        file.write_all(b"abc").unwrap();

        // Something else empties the file, so it takes 4 more bytes to rotate it.
        fs::write(dir.path().join("log"), "").unwrap();
        for text in ["de", "f"] {
            file.write_all(text.as_bytes()).unwrap();
        }
        assert_eq!(contents(dir.path(), 1), vec![Some("def".into()), None]);

        // What something else appends counts too.
        OpenOptions::new()
            .append(true)
            .open(dir.path().join("log"))
            .unwrap()
            .write_all(b"g")
            .unwrap();
        file.write_all(b"h").unwrap();
        assert_eq!(contents(dir.path(), 1), some(&["h", "defg"]));
    }

    #[test]
    #[cfg(unix)]
    fn should_start_a_new_file_when_the_current_one_is_deleted_during_an_unfinished_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = flaky_file(dir.path(), 1, 2);
        for text in ["a", "b"] {
            file.write_all(text.as_bytes()).unwrap();
        }

        // `log.1` can't be renamed onto the directory `log.2`, so the rotation stays unfinished.
        fs::create_dir(dir.path().join("log.2")).unwrap();
        file.write_all(b"c").unwrap();
        assert_eq!(contents(dir.path(), 1), some(&["bc", "a"]));
        fs::remove_file(dir.path().join("log")).unwrap();
        file.write_all(b"d").unwrap();
        assert_eq!(fs::read_to_string(dir.path().join("log")).unwrap(), "d");

        // Once the rename works, the rotation resumes where it stopped.
        fs::remove_dir(dir.path().join("log.2")).unwrap();
        file.write_all(b"e").unwrap();
        assert_eq!(contents(dir.path(), 2), some(&["e", "d", "a"]));
        assert_eq!(WARNINGS.get(), 1);
    }

    #[test]
    #[cfg(unix)]
    fn should_rotate_another_file_the_path_leads_to_with_its_own_rotated_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = flaky_file(dir.path(), 1, 3);
        for text in ["a", "b"] {
            file.write_all(text.as_bytes()).unwrap();
        }
        FAILING_RENAMES_TO.set(("log.1", usize::MAX));
        file.write_all(b"c").unwrap();

        // A symlink to another file with rotated files of its own replaces the file. It is
        // opened, which ends the run of failed rotations, so failing to rotate it warns again.
        for (name, text) in [("other", ""), ("other.1", "y"), ("other.2", "x")] {
            fs::write(dir.path().join(name), text).unwrap();
        }
        fs::remove_file(dir.path().join("log")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("other"), dir.path().join("log")).unwrap();
        file.write_all(b"d").unwrap();
        FAILING_RENAMES_TO.set(("other.3", 1));
        for text in ["e", "f"] {
            file.write_all(text.as_bytes()).unwrap();
        }
        let read = |name: &str| fs::read_to_string(dir.path().join(name)).unwrap();
        assert_eq!(
            ["other", "other.1", "other.2", "other.3"].map(read),
            ["f", "de", "y", "x"]
        );
        assert_eq!(WARNINGS.get(), 2);
    }

    #[test]
    #[cfg(unix)]
    fn should_rotate_the_target_of_a_symlink_that_replaces_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = RotatingFile::new(dir.path().join("log"), 2, 1).unwrap();
        file.write_all(b"ab").unwrap();
        fs::remove_file(dir.path().join("log")).unwrap();
        fs::write(dir.path().join("target"), "").unwrap();
        std::os::unix::fs::symlink(dir.path().join("target"), dir.path().join("log")).unwrap();
        for text in ["cd", "e"] {
            file.write_all(text.as_bytes()).unwrap();
        }
        assert_eq!(
            fs::read_link(dir.path().join("log")).unwrap(),
            dir.path().join("target")
        );
        assert_eq!(fs::read_to_string(dir.path().join("log")).unwrap(), "e");
        assert_eq!(
            fs::read_to_string(dir.path().join("target.1")).unwrap(),
            "cd"
        );
        assert!(!dir.path().join("log.1").exists());
    }

    #[test]
    #[cfg(unix)]
    fn should_rotate_the_file_when_a_symlink_to_it_replaces_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = RotatingFile::new(dir.path().join("log"), 2, 1).unwrap();
        file.write_all(b"ab").unwrap();

        // The file is moved, and a symlink to it takes its place.
        fs::rename(dir.path().join("log"), dir.path().join("real")).unwrap();
        std::os::unix::fs::symlink("real", dir.path().join("log")).unwrap();
        file.write_all(b"c").unwrap();
        assert_eq!(
            fs::read_link(dir.path().join("log")).unwrap(),
            Path::new("real")
        );
        assert_eq!(fs::read_to_string(dir.path().join("real")).unwrap(), "c");
        assert_eq!(fs::read_to_string(dir.path().join("real.1")).unwrap(), "ab");
        assert!(!dir.path().join("log.1").exists());
    }

    #[test]
    #[cfg(unix)]
    fn should_rotate_a_moved_file_where_it_is_if_the_path_follows_it() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["a", "b"] {
            fs::create_dir(dir.path().join(name)).unwrap();
        }
        std::os::unix::fs::symlink(dir.path().join("a"), dir.path().join("logs")).unwrap();
        let mut file = RotatingFile::new(dir.path().join("logs/log"), 2, 1).unwrap();
        file.write_all(b"x").unwrap();

        // The file moves to another directory, and the directory symlink follows it.
        fs::rename(dir.path().join("a/log"), dir.path().join("b/log")).unwrap();
        fs::remove_file(dir.path().join("logs")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("b"), dir.path().join("logs")).unwrap();
        for text in ["y", "z"] {
            file.write_all(text.as_bytes()).unwrap();
        }
        assert_eq!(contents(&dir.path().join("b"), 1), some(&["z", "xy"]));
    }

    #[test]
    #[cfg(unix)]
    fn should_follow_changes_to_a_symlink_at_the_path() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["a", "b"] {
            fs::write(dir.path().join(name), "").unwrap();
        }
        std::os::unix::fs::symlink(dir.path().join("a"), dir.path().join("log")).unwrap();
        let mut file = RotatingFile::new(dir.path().join("log"), 10, 1).unwrap();
        file.write_all(b"1").unwrap();

        // The symlink is pointed at another file.
        fs::remove_file(dir.path().join("log")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("b"), dir.path().join("log")).unwrap();
        file.write_all(b"2").unwrap();

        // A regular file replaces the symlink.
        fs::remove_file(dir.path().join("log")).unwrap();
        fs::write(dir.path().join("log"), "").unwrap();
        file.write_all(b"3").unwrap();
        let read = |name: &str| fs::read_to_string(dir.path().join(name)).unwrap();
        assert_eq!(["a", "b", "log"].map(read), ["1", "2", "3"]);

        // The file is deleted.
        fs::remove_file(dir.path().join("log")).unwrap();
        file.write_all(b"4").unwrap();
        assert_eq!(read("log"), "4");
    }

    #[test]
    #[cfg(unix)]
    fn should_follow_the_file_at_the_path_between_kinds_of_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = RotatingFile::new(dir.path().join("log"), 2, 1).unwrap();
        file.write_all(b"a").unwrap();

        // A symlink to `/dev/null` replaces the file: it is only appended to, not rotated.
        fs::remove_file(dir.path().join("log")).unwrap();
        std::os::unix::fs::symlink("/dev/null", dir.path().join("log")).unwrap();
        for text in ["b", "c", "d"] {
            file.write_all(text.as_bytes()).unwrap();
        }
        assert_eq!(
            fs::read_link(dir.path().join("log")).unwrap(),
            Path::new("/dev/null")
        );
        assert!(!dir.path().join("log.1").exists());

        // A regular file replaces the symlink: it is appended to and rotated again.
        fs::remove_file(dir.path().join("log")).unwrap();
        fs::write(dir.path().join("log"), "e").unwrap();
        for text in ["f", "g"] {
            file.write_all(text.as_bytes()).unwrap();
        }
        assert_eq!(contents(dir.path(), 1), some(&["g", "ef"]));
    }

    #[test]
    #[cfg(unix)]
    fn should_only_append_to_a_file_that_is_not_regular_found_when_finishing_a_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = flaky_file(dir.path(), 1, 1);
        file.write_all(b"a").unwrap();

        // The file is renamed to `log.1` before opening the new one fails, which warns. Then a
        // symlink to `/dev/null` takes its place.
        FAILING_OPENS.set(1);
        file.write_all(b"b").unwrap();
        assert_eq!(WARNINGS.get(), 1);
        std::os::unix::fs::symlink("/dev/null", dir.path().join("log")).unwrap();
        for text in ["c", "d", "e"] {
            file.write_all(text.as_bytes()).unwrap();
        }
        assert_eq!(
            fs::read_link(dir.path().join("log")).unwrap(),
            Path::new("/dev/null")
        );
        assert_eq!(contents(dir.path(), 1)[1], Some("ab".into()));
        assert_eq!(WARNINGS.get(), 1);
    }

    #[test]
    #[cfg(unix)]
    fn should_recreate_a_deleted_directory() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("logs")).unwrap();
        let mut file = RotatingFile::new(dir.path().join("logs/log"), 10, 1).unwrap();
        file.write_all(b"ab").unwrap();
        fs::remove_dir_all(dir.path().join("logs")).unwrap();
        file.write_all(b"c").unwrap();
        assert_eq!(
            contents(&dir.path().join("logs"), 1),
            vec![Some("c".into()), None]
        );
    }

    #[test]
    #[cfg(unix)]
    fn should_recreate_the_deleted_directory_a_symlink_leads_to() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("volume")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("volume"), dir.path().join("logs")).unwrap();
        let mut file = RotatingFile::new(dir.path().join("logs/log"), 10, 1).unwrap();
        file.write_all(b"ab").unwrap();
        fs::remove_dir_all(dir.path().join("volume")).unwrap();
        file.write_all(b"c").unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join("volume/log")).unwrap(),
            "c"
        );

        // The symlink is deleted too, so `path`'s own directory is created instead of `volume`.
        fs::remove_dir_all(dir.path().join("volume")).unwrap();
        fs::remove_file(dir.path().join("logs")).unwrap();
        file.write_all(b"d").unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join("logs/log")).unwrap(),
            "d"
        );
        assert!(!dir.path().join("volume").exists());
    }

    #[test]
    #[cfg(unix)]
    fn should_start_a_new_file_when_the_working_directory_is_deleted() {
        // The working directory belongs to the whole process, so a child process runs the test.
        const NAME: &str = "should_start_a_new_file_when_the_working_directory_is_deleted";
        if let Some(work) = std::env::var_os("ROTATING_FILE_TEST_WORKING_DIRECTORY") {
            std::env::set_current_dir(&work).unwrap();
            let mut file = RotatingFile::new("logs/log", 10, 1).unwrap();
            file.write_all(b"ab").unwrap();
            fs::remove_dir_all(&work).unwrap();
            file.write_all(b"c").unwrap();
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let work = dir.path().join("work");
        fs::create_dir_all(work.join("logs")).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg(NAME)
            .env("ROTATING_FILE_TEST_WORKING_DIRECTORY", &work)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            contents(&work.join("logs"), 1),
            vec![Some("c".into()), None]
        );
    }

    #[test]
    #[cfg(unix)]
    fn should_keep_rotating_a_file_outside_the_deleted_working_directory() {
        // The working directory belongs to the whole process, so a child process runs the test.
        const NAME: &str = "should_keep_rotating_a_file_outside_the_deleted_working_directory";
        if let Some(work) = std::env::var_os("ROTATING_FILE_TEST_WORKING_DIRECTORY_TO_LEAVE") {
            std::env::set_current_dir(&work).unwrap();
            let mut file = RotatingFile::new("../logs/log", 2, 1).unwrap();
            file.write_all(b"ab").unwrap();
            fs::remove_dir(&work).unwrap();
            for text in ["c", "d"] {
                file.write_all(text.as_bytes()).unwrap();
            }
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let work = dir.path().join("work");
        for name in ["work", "logs"] {
            fs::create_dir(dir.path().join(name)).unwrap();
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg(NAME)
            .env("ROTATING_FILE_TEST_WORKING_DIRECTORY_TO_LEAVE", &work)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");

        // The file keeps rotating, and the deleted working directory isn't created again.
        assert_eq!(contents(&dir.path().join("logs"), 1), some(&["cd", "ab"]));
        assert!(!work.exists());
    }

    #[test]
    fn should_resolve_only_a_leading_dot_dot() {
        let work = std::env::current_dir().unwrap();
        let resolved = |path: &str| absolute(Path::new(path)).unwrap().into_os_string();
        // `..` of `/` is `/`, as `pop` leaves it.
        let mut parent = work.clone();
        parent.pop();
        let mut grandparent = parent.clone();
        grandparent.pop();
        assert_eq!(
            resolved("./../a/../b/"),
            parent.join("a/../b/").into_os_string()
        );
        assert_eq!(resolved("../../a"), grandparent.join("a").into_os_string());
        assert_eq!(resolved("a/../b"), work.join("a/../b").into_os_string());
    }

    #[test]
    fn should_keep_logging_when_the_file_is_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = RotatingFile::new(dir.path().join("log"), 2, 1).unwrap();
        file.write_all(b"ab").unwrap();
        fs::remove_file(dir.path().join("log")).unwrap();
        file.write_all(b"c").unwrap();
        assert_eq!(contents(dir.path(), 1), vec![Some("c".into()), None]);
    }
}
