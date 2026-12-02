//! A log file that rotates by size.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

/// Appends to a file and rotates it by size.
///
/// Before a write that finds the file holding `max_bytes` or more, it renames `<path>.<n>` to
/// `<path>.<n + 1>` for `n` from `keep - 1` down to 1, which replaces the oldest rotated file
/// `<path>.<keep>`, then renames the file to `<path>.1` and starts a new one. Rotated files that
/// don't exist, for example because something deleted them, are skipped.
///
/// If a rotation fails, the write still appends to the current file, and the next write resumes
/// the rotation at the step that failed, so no file is renamed twice. The first of a run of
/// failed rotations prints a warning to stderr.
///
/// Only a regular file is rotated. A symlink is resolved, so its target is rotated and the link
/// keeps pointing to the current file. Other files, such as `/dev/null` or a FIFO, are only
/// appended to. On Unix, if the current file is no longer at `path`, for example because something
/// deleted or renamed it, the next write starts a new file there, recreating its directory if
/// needed.
pub struct RotatingFile {
    path: PathBuf,
    file: File,
    len: u64,
    max_bytes: u64,
    keep: usize,
    /// Whether `path` is a regular file, which is rotated.
    rotates: bool,
    /// The step at which an unfinished rotation resumes: `n` from `keep` down to 1 renames into
    /// `<path>.<n>`, and 0 starts the new file.
    rotation_step: Option<usize>,
    /// Whether the last rotation attempt failed.
    rotation_failed: bool,
    rename: fn(&Path, &Path) -> io::Result<()>,
    open: fn(&Path) -> io::Result<File>,
    write_all: fn(&mut File, &[u8]) -> io::Result<()>,
}

impl RotatingFile {
    /// Opens `path` for appending, creating it if needed. Its current length counts toward
    /// `max_bytes`.
    ///
    /// # Panics
    ///
    /// If `keep` is 0.
    pub fn new(path: impl Into<PathBuf>, max_bytes: u64, keep: usize) -> io::Result<Self> {
        assert!(keep > 0, "keep must be at least 1");
        let path = path.into();
        let file = open_for_append(&path)?;
        let metadata = file.metadata()?;
        let rotates = metadata.is_file();
        let path = if rotates {
            fs::canonicalize(&path)?
        } else {
            path
        };
        Ok(Self {
            path,
            file,
            len: metadata.len(),
            max_bytes,
            keep,
            rotates,
            rotation_step: None,
            rotation_failed: false,
            rename: rename_if_exists,
            open: open_for_append,
            write_all: File::write_all,
        })
    }

    fn rotated_path(&self, n: usize) -> PathBuf {
        let mut path = self.path.clone().into_os_string();
        path.push(format!(".{n}"));
        PathBuf::from(path)
    }

    fn rotate(&mut self) -> io::Result<()> {
        let mut step = self.rotation_step.unwrap_or(self.keep);
        while step > 0 {
            self.rotation_step = Some(step);
            let from = match step {
                1 => self.path.clone(),
                _ => self.rotated_path(step - 1),
            };
            (self.rename)(&from, &self.rotated_path(step))?;
            step -= 1;
        }
        self.rotation_step = Some(0);
        self.file = self.open_new_file()?;
        self.rotation_step = None;
        self.len = 0;
        Ok(())
    }

    /// Opens a new file at `path`, creating its directory if it was deleted.
    fn open_new_file(&self) -> io::Result<File> {
        match (self.open)(&self.path) {
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if let Some(dir) = self.path.parent() {
                    fs::create_dir_all(dir)?;
                }
                (self.open)(&self.path)
            }
            result => result,
        }
    }

    /// Starts a new file at `path` if the current file is no longer there, so writes go where the
    /// log is expected.
    #[cfg(unix)]
    fn reopen_if_moved(&mut self) {
        use std::os::unix::fs::MetadataExt;
        let Ok(current) = self.file.metadata() else {
            return;
        };
        let moved = match fs::metadata(&self.path) {
            Ok(at_path) => (at_path.dev(), at_path.ino()) != (current.dev(), current.ino()),
            Err(err) => err.kind() == ErrorKind::NotFound,
        };
        if moved && let Ok(file) = self.open_new_file() {
            self.len = file.metadata().map_or(0, |metadata| metadata.len());
            self.file = file;
        }
    }

    #[cfg(not(unix))]
    fn reopen_if_moved(&mut self) {}
}

impl Write for RotatingFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.rotates && self.rotation_step.is_none() {
            self.reopen_if_moved();
        }
        if self.rotates && self.len >= self.max_bytes {
            match self.rotate() {
                Ok(()) => self.rotation_failed = false,
                Err(err) if !self.rotation_failed => {
                    self.rotation_failed = true;
                    // `eprintln!` would panic if stderr is closed, which would stop all logging.
                    let _ = writeln!(
                        io::stderr(),
                        "WARNING: failed to rotate {}, appending to the current file: {err}",
                        self.path.display()
                    );
                }
                Err(_) => {}
            }
        }
        if let Err(err) = (self.write_all)(&mut self.file, buf) {
            // Part of `buf` may have been written, so take the length from the file.
            if let Ok(metadata) = self.file.metadata() {
                self.len = metadata.len();
            }
            return Err(err);
        }
        self.len += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn open_for_append(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

fn rename_if_exists(from: &Path, to: &Path) -> io::Result<()> {
    match fs::rename(from, to) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

        fs::remove_file(dir.path().join("log.1")).unwrap();
        file.write_all(b"d").unwrap();
        assert_eq!(
            contents(dir.path(), 3),
            vec![Some("d".into()), Some("c".into()), None, Some("a".into())]
        );

        for text in ["e", "f"] {
            file.write_all(text.as_bytes()).unwrap();
        }
        assert_eq!(
            contents(dir.path(), 4),
            [some(&["f", "e", "d", "c"]), vec![None]].concat()
        );
    }

    thread_local! {
        static FAILING_WRITES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        static FAILING_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        static FAILING_RENAMES_TO: std::cell::Cell<(&'static str, usize)> =
            const { std::cell::Cell::new(("", 0)) };
    }

    /// While `FAILING_WRITES` is positive, decrements it, writes the first half of `buf` and fails.
    /// Writes all of `buf` otherwise.
    fn flaky_write_all(file: &mut File, buf: &[u8]) -> io::Result<()> {
        if FAILING_WRITES.get() > 0 {
            FAILING_WRITES.set(FAILING_WRITES.get() - 1);
            file.write_all(&buf[..buf.len() / 2])?;
            return Err(io::Error::other("injected failure"));
        }
        file.write_all(buf)
    }

    /// Fails while `FAILING_OPENS` is positive, decrementing it, and opens the file otherwise.
    fn flaky_open(path: &Path) -> io::Result<File> {
        if FAILING_OPENS.get() > 0 {
            FAILING_OPENS.set(FAILING_OPENS.get() - 1);
            return Err(io::Error::other("injected failure"));
        }
        open_for_append(path)
    }

    /// Fails a rename into the file named by `FAILING_RENAMES_TO` while its count is positive,
    /// decrementing the count, and renames otherwise.
    fn flaky_rename(from: &Path, to: &Path) -> io::Result<()> {
        let (name, count) = FAILING_RENAMES_TO.get();
        if count > 0 && to.file_name().is_some_and(|file_name| file_name == name) {
            FAILING_RENAMES_TO.set((name, count - 1));
            return Err(io::Error::other("injected failure"));
        }
        rename_if_exists(from, to)
    }

    fn flaky_file(dir: &Path, max_bytes: u64, keep: usize) -> RotatingFile {
        let mut file = RotatingFile::new(dir.join("log"), max_bytes, keep).unwrap();
        file.rename = flaky_rename;
        file.open = flaky_open;
        file.write_all = flaky_write_all;
        file
    }

    #[test]
    fn should_count_what_a_failed_write_wrote() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = flaky_file(dir.path(), 4, 1);
        file.write_all(b"ab").unwrap();

        // Writes `cd` and fails, which fills the file to 4 bytes.
        FAILING_WRITES.set(1);
        assert!(file.write_all(b"cdef").is_err());
        file.write_all(b"x").unwrap();
        assert_eq!(contents(dir.path(), 1), some(&["x", "abcd"]));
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
        assert_eq!(file.rotation_step, None);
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
    fn should_keep_logging_when_the_file_is_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = RotatingFile::new(dir.path().join("log"), 2, 1).unwrap();
        file.write_all(b"ab").unwrap();
        fs::remove_file(dir.path().join("log")).unwrap();
        file.write_all(b"c").unwrap();
        assert_eq!(contents(dir.path(), 1), vec![Some("c".into()), None]);
    }
}
