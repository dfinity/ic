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
/// A write fails if the rotation it starts fails, and the next write tries again. Once the file has
/// been renamed to `<path>.1`, a retry only tries to start the new file, so retries don't shift
/// the rotated files again.
pub struct RotatingFile {
    path: PathBuf,
    file: File,
    len: u64,
    max_bytes: u64,
    keep: usize,
    /// Whether a rotation renamed the file but couldn't start a new one yet.
    renamed: bool,
    open: fn(&Path) -> io::Result<File>,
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
        let len = file.metadata()?.len();
        Ok(Self {
            path,
            file,
            len,
            max_bytes,
            keep,
            renamed: false,
            open: open_for_append,
        })
    }

    fn rotated_path(&self, n: usize) -> PathBuf {
        let mut path = self.path.clone().into_os_string();
        path.push(format!(".{n}"));
        PathBuf::from(path)
    }

    fn rotate(&mut self) -> io::Result<()> {
        if !self.renamed {
            for n in (2..=self.keep).rev() {
                rename_if_exists(&self.rotated_path(n - 1), &self.rotated_path(n))?;
            }
            rename_if_exists(&self.path, &self.rotated_path(1))?;
            self.renamed = true;
        }
        self.file = (self.open)(&self.path)?;
        self.renamed = false;
        self.len = 0;
        Ok(())
    }
}

impl Write for RotatingFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.len >= self.max_bytes {
            self.rotate()?;
        }
        self.file.write_all(buf)?;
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
        static FAILING_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// Fails while `FAILING_OPENS` is positive, decrementing it, and opens the file otherwise.
    fn flaky_open(path: &Path) -> io::Result<File> {
        if FAILING_OPENS.get() > 0 {
            FAILING_OPENS.set(FAILING_OPENS.get() - 1);
            return Err(io::Error::other("injected failure"));
        }
        open_for_append(path)
    }

    #[test]
    fn should_not_shift_rotated_files_again_when_starting_the_new_file_fails() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = RotatingFile::new(dir.path().join("log"), 1, 3).unwrap();
        file.open = flaky_open;
        for text in ["a", "b", "c"] {
            file.write_all(text.as_bytes()).unwrap();
        }

        FAILING_OPENS.set(3);
        for text in ["d", "e", "f"] {
            assert!(file.write_all(text.as_bytes()).is_err());
        }
        file.write_all(b"g").unwrap();
        assert_eq!(
            contents(dir.path(), 4),
            [some(&["g", "c", "b", "a"]), vec![None]].concat()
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
