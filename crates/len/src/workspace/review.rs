//! Invocation-local, byte-addressed LawStep review. Only the two root descriptors
//! and per-entry metadata survive navigation. No lock or file is held open.
use super::{WorkspaceError, map_lenrek_error};
use lenrek::fs::SafeDir;
use lenrek::kernel::{BlobHasher, CONFIG_FILE, Entry, LawConfig, Tree, is_protected};
use std::io::Read;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

const WINDOW: usize = 64 * 1024;
const PAGE: usize = 4096;

struct Side {
    path: String,
    label: &'static str,
    live: bool,
    entry: Option<Entry>,
    start: usize,
}

struct Sources {
    live: SafeDir,
    shadow: SafeDir,
    sides: Vec<Side>,
    pages: usize,
    failed: AtomicBool,
}

#[derive(Clone)]
pub struct AmendReview(Arc<Sources>);

impl std::fmt::Debug for AmendReview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AmendReview")
            .field("pages", &self.pages())
            .finish()
    }
}

impl PartialEq for AmendReview {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for AmendReview {}

fn pin(dir: &SafeDir) -> Result<SafeDir, WorkspaceError> {
    Ok(SafeDir {
        fd: dir.fd.try_clone()?,
        root_dev: dir.root_dev,
    })
}

impl AmendReview {
    #[cfg(test)]
    pub(crate) fn candidate_fixture(root: &std::path::Path, law: &str) -> Self {
        std::fs::write(root.join(CONFIG_FILE), law).unwrap();
        let dir = SafeDir::open_root(root).unwrap();
        let config = LawConfig::default();
        let new = Tree::from([(
            CONFIG_FILE.into(),
            Entry::File {
                sha256: lenrek::kernel::hash_blob(law.as_bytes()),
                exec: false,
            },
        )]);
        Self::prepare(
            &dir,
            &dir,
            &Tree::new(),
            (&Tree::new(), &config),
            (&new, &config),
        )
        .unwrap()
    }

    pub(super) fn prepare(
        live: &SafeDir,
        shadow: &SafeDir,
        newly_visible: &Tree,
        (old, old_law): (&Tree, &LawConfig),
        (new, new_law): (&Tree, &LawConfig),
    ) -> Result<Self, WorkspaceError> {
        let mut sources = Sources {
            live: pin(live)?,
            shadow: pin(shadow)?,
            sides: Vec::new(),
            pages: 0,
            failed: AtomicBool::new(false),
        };
        // Include classification-only changes even when the tree delta is empty
        // for this path. Always include both configurations.
        let paths = old
            .keys()
            .chain(new.keys())
            .collect::<std::collections::BTreeSet<_>>();
        for path in paths {
            let was = is_protected(old_law, path);
            let now = is_protected(new_law, path);
            if path != CONFIG_FILE && old.get(path) == new.get(path) && was == now {
                continue;
            }
            for (label, from_live, entry) in [
                (
                    if was { "OLD Law" } else { "OLD World" },
                    true,
                    old.get(path),
                ),
                (
                    if now { "NEW Law" } else { "NEW World" },
                    newly_visible.contains_key(path),
                    new.get(path),
                ),
            ] {
                let side = Side {
                    path: path.clone(),
                    label,
                    live: from_live,
                    entry: entry.cloned(),
                    start: sources.pages,
                };
                let bytes = sources.read(&side, 0)?.0;
                sources.pages += bytes.div_ceil(PAGE).max(1);
                sources.sides.push(side);
            }
        }
        Ok(Self(Arc::new(sources)))
    }

    pub fn pages(&self) -> usize {
        self.0.pages
    }

    /// A bounded index only. Navigation visits all sides, including unchanged
    /// files whose classification changed.
    pub(super) fn index(&self) -> String {
        use std::fmt::Write;
        let mut text = format!("{} review pages", self.pages());
        for pair in self.0.sides.as_chunks::<2>().0.iter().take(32) {
            let _ = write!(
                text,
                "\nold {} / new {}  {}",
                pair[0].start + 1,
                pair[1].start + 1,
                pair[0].path.escape_default()
            );
        }
        if self.0.sides.len() > 64 {
            text.push_str("\nMore paths available with Tab");
        }
        text
    }

    /// UI pages are one-based, with zero reserved for the index.
    pub(crate) fn adjacent_side(&self, page: usize, forward: bool) -> usize {
        let sides = &self.0.sides;
        let i = sides.partition_point(|s| s.start < page);
        if forward {
            sides.get(i).map_or(self.pages(), |s| s.start + 1)
        } else if i < 2 {
            0
        } else {
            sides[i - 2].start + 1
        }
    }

    pub(crate) fn check(&self) -> Result<(), WorkspaceError> {
        if self.0.failed.load(Ordering::Acquire) {
            return Err(WorkspaceError::Rejected(
                "incomplete /amend review; stage again".into(),
            ));
        }
        Ok(())
    }

    /// A page read failure permanently consumes the review, even if the source
    /// is subsequently restored before the user attempts to authorize it.
    pub fn page(&self, index: usize) -> Result<String, WorkspaceError> {
        self.check()?;
        if index >= self.pages() {
            return Err(WorkspaceError::Rejected("invalid review page".into()));
        }
        let side = &self.0.sides[self.0.sides.partition_point(|s| s.start <= index) - 1];
        let offset = (index - side.start) * PAGE;
        let (size, start, text) = self.0.read(side, offset).inspect_err(|_| {
            self.0.failed.store(true, Ordering::Release);
        })?;
        let kind = match side.entry {
            None => "absent",
            Some(Entry::Symlink { .. }) => "symlink target",
            Some(Entry::File { exec: true, .. }) => "file +x",
            Some(Entry::File { exec: false, .. }) => "file -x",
        };
        let end = start + text.len();
        let path = side.path.escape_default();
        let mut escaped = String::new();
        for c in text.chars() {
            escaped.extend(c.escape_default());
            if c == '\n' {
                escaped.push('\n');
            }
        }
        Ok(format!(
            "{} {path}\n{kind} | bytes [{start},{end}) of {size}\n{escaped}",
            side.label
        ))
    }
}

impl Sources {
    fn read(&self, side: &Side, offset: usize) -> Result<(usize, usize, String), WorkspaceError> {
        let Some(entry) = &side.entry else {
            return Ok((0, 0, String::new()));
        };
        let dir = if side.live { &self.live } else { &self.shadow };
        let (size, bytes) = match entry {
            Entry::Symlink { target } => {
                let (parent, leaf) = dir.open_parent(&side.path).map_err(map_lenrek_error)?;
                let actual = rustix::fs::readlinkat(parent, leaf, Vec::new())
                    .map_err(std::io::Error::from)?;
                if actual.as_bytes() != target.as_bytes() {
                    return Err(WorkspaceError::BaselineDrifted(side.path.clone()));
                }
                (
                    target.len(),
                    target.as_bytes()[offset..target.len().min(offset + PAGE + 3)].to_vec(),
                )
            }
            Entry::File { sha256, exec } => {
                let (fd, stat) = dir.open_file_ro(&side.path).map_err(map_lenrek_error)?;
                if (stat.st_mode & 0o111 != 0) != *exec {
                    return Err(WorkspaceError::BaselineDrifted(side.path.clone()));
                }
                stream(std::fs::File::from(fd), &side.path, sha256, offset)?
            }
        };
        // A scalar crossing a boundary belongs entirely to the earlier page.
        let continuation = |b: &u8| b & 0xc0 == 0x80;
        let skip = bytes.iter().take_while(|b| continuation(b)).count();
        let mut end = PAGE.min(bytes.len());
        while bytes.get(end).is_some_and(continuation) {
            end += 1;
        }
        let text = std::str::from_utf8(&bytes[skip..end])
            .map_err(|_| WorkspaceError::BinaryOrInvalidUtf8(side.path.clone()))?;
        Ok((size, offset + skip, text.to_owned()))
    }
}

// Verify exactly the stream used to obtain the requested range. Hashing in a
// separate pass could authenticate different bytes from those displayed.
fn stream(
    mut reader: impl Read,
    path: &str,
    expected: &str,
    offset: usize,
) -> Result<(usize, Vec<u8>), WorkspaceError> {
    let binary = || WorkspaceError::BinaryOrInvalidUtf8(path.to_owned());
    let mut buf = vec![0; WINDOW];
    let mut hash = BlobHasher::new();
    let mut range = Vec::with_capacity(PAGE + 3);
    let mut carry = 0;
    let mut total = 0;
    loop {
        let n = reader.read(&mut buf[carry..])?;
        if n == 0 {
            break;
        }
        let bytes = &buf[carry..carry + n];
        if bytes.contains(&0) {
            return Err(binary());
        }
        hash.update(bytes);
        let lo = offset.saturating_sub(total).min(n);
        let hi = (offset + PAGE + 3).saturating_sub(total).min(n);
        range.extend_from_slice(&bytes[lo..hi]);
        total += n;
        let len = carry + n;
        carry = match std::str::from_utf8(&buf[..len]) {
            Ok(_) => 0,
            Err(e) if e.error_len().is_none() => len - e.valid_up_to(),
            Err(_) => return Err(binary()),
        };
        buf.copy_within(len - carry..len, 0);
    }
    if carry != 0 {
        return Err(binary());
    }
    if hash.finish() != expected {
        return Err(WorkspaceError::BaselineDrifted(path.to_owned()));
    }
    Ok((total, range))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::tools::UnifiedDiffAcc;
    use lenrek::kernel::hash_blob;

    #[test]
    fn review_ranges_reconstruct_split_scalars_and_line_endings_both_ways() {
        let temp = tempfile::tempdir().unwrap();
        let dir = SafeDir::open_root(temp.path()).unwrap();
        let law = LawConfig::default();
        for n in [65535, 65536, 65537, 131072] {
            let mut text = "x".repeat(n);
            text.replace_range(PAGE - 1..PAGE + 3, "🦀");
            if n > WINDOW + 3 {
                text.replace_range(WINDOW - 1..WINDOW + 3, "🦀");
            }
            text.replace_range(n - 6.., "\r\n\x1bEND");
            std::fs::write(temp.path().join("data"), &text).unwrap();
            let old = Tree::from([(
                "data".into(),
                Entry::File {
                    sha256: hash_blob(text.as_bytes()),
                    exec: false,
                },
            )]);
            let empty = Tree::new();
            for (a, b) in [(&old, &empty), (&empty, &old)] {
                let review =
                    AmendReview::prepare(&dir, &dir, &empty, (a, &law), (b, &law)).unwrap();
                assert_eq!(review.pages(), n.div_ceil(PAGE) + 1);
                let start = usize::from(a.is_empty());
                let mut pages = Vec::new();
                for p in (start..start + n.div_ceil(PAGE)).rev() {
                    let page = review.page(p).unwrap();
                    assert!(page.is_ascii());
                    pages.push(page.splitn(3, '\n').nth(2).unwrap().replace('\n', ""));
                }
                pages.reverse();
                assert_eq!(pages.concat(), text.escape_default().to_string());
                assert_eq!(review.0.sides.len(), 2);
            }
        }
    }

    #[test]
    fn review_includes_mode_type_and_classification_only_changes() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let old = tempfile::tempdir().unwrap();
        let new = tempfile::tempdir().unwrap();
        let law = LawConfig::default();
        let next = LawConfig {
            protect: vec!["reclassified".into()],
            ..Default::default()
        };
        for path in ["mode", "reclassified", "type"] {
            std::fs::write(old.path().join(path), "old").unwrap();
        }
        std::fs::write(new.path().join("reclassified"), "old").unwrap();
        std::fs::write(new.path().join("mode"), "old").unwrap();
        std::fs::set_permissions(
            new.path().join("mode"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        symlink("mode", new.path().join("type")).unwrap();
        let a = SafeDir::open_root(old.path()).unwrap();
        let b = SafeDir::open_root(new.path()).unwrap();
        let review = AmendReview::prepare(
            &a,
            &b,
            &Tree::new(),
            (&a.scan_tree(&law).unwrap(), &law),
            (&b.scan_tree(&next).unwrap(), &next),
        )
        .unwrap();
        assert_eq!(review.pages(), 6);
        assert!(review.page(0).unwrap().contains("file -x"));
        assert!(review.page(1).unwrap().contains("file +x"));
        assert!(review.page(2).unwrap().contains("OLD World reclassified"));
        assert!(review.page(3).unwrap().contains("NEW Law reclassified"));
        assert!(review.page(4).unwrap().contains("file -x"));
        assert!(review.page(5).unwrap().contains("symlink target"));
    }

    #[test]
    fn review_validation_is_independent_of_tool_summary_limits() {
        for lines in [399, 400, 401] {
            let text = format!("{}FINAL\n", "x\n".repeat(lines - 5));
            let mut summary = UnifiedDiffAcc::default();
            summary.push_entry("x", false, true, Some(b""), Some(text.as_bytes()));
            let (out, truncated) = summary.finish();
            assert_eq!(out.lines().count(), lines.min(400));
            assert_eq!(truncated, lines > 400);
            assert_eq!(
                stream(text.as_bytes(), "x", &hash_blob(text.as_bytes()), 0)
                    .unwrap()
                    .1,
                text.as_bytes()
            );
        }
        let mut summary = UnifiedDiffAcc::default();
        summary.push_entry("x", false, true, Some(b""), None);
        assert!(!summary.finish().1);
        for bad in [b"\0".as_slice(), b"\xff", b"\xe2\x82"] {
            assert!(matches!(
                stream(bad, "x", &hash_blob(bad), 0),
                Err(WorkspaceError::BinaryOrInvalidUtf8(_))
            ));
        }
    }
}
