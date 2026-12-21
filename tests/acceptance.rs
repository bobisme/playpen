//! The native profile's acceptance (bn-284, docs/sandbox-plan.md 19.1): a
//! real project's build and tests, confined, with the same result as an
//! unconfined run on an identical copy.
//!
//! The project is a bones checkout, named by `PLAYPEN_ACCEPTANCE_BONES`;
//! the binary under test is `PLAYPEN_ACCEPTANCE_BIN` (an installed
//! release build, by its absolute path) or this crate's own. These tests
//! are ignored by default: each builds the bones workspace, which takes
//! minutes. Run them one at a time, so that their builds do not compete:
//!
//! ```text
//! PLAYPEN_ACCEPTANCE_BONES=~/src/bones PLAYPEN_ACCEPTANCE_BIN=/path/to/playpen \
//!   PLAYPEN_ACCEPTANCE_BONES_REVISION=86de2f863a238399b96d3c1392a4705bd433e3aa \
//!   cargo test --test acceptance -- --ignored --test-threads=1 --nocapture
//! ```
//!
//! The copy each test runs is a commit of the checkout, never its working
//! tree: `PLAYPEN_ACCEPTANCE_BONES_REVISION` if set, else the checkout's
//! HEAD. It is written from the commit's raw blobs, read in a fresh
//! repository that shares only the checkout's objects, and checked to hold
//! exactly the commit's files and its links to them (review th-1jlntx). The cargo registry, the
//! toolchains and the ONNX Runtime cache stay host inputs, granted
//! read-only. Each test prints the workload it ran (bn-2hn2): the commit,
//! its tree, a digest of the copy, the paths where the working tree
//! differs from the commit (not used), and the host inputs. It ends by
//! printing the playpen that ran, as the
//! kernel names the launcher's file: `playpen that ran: PATH` and
//! `playpen inode that ran: DEV:INO`.
//!
//! A test that cannot start says `missing prerequisite:` and what is
//! missing. Without the variables a run with `--ignored` fails: it never
//! passes without having run. A failure says which side failed: `control
//! failed` (the unconfined run), `confined run failed`, or `unexplained
//! difference` between the two.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
// Its progress lines go to the test's stderr, as the other suites' do.
#![allow(clippy::disallowed_macros)]

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use sha2::Digest as _;

mod common;

const TREE_VAR: &str = "PLAYPEN_ACCEPTANCE_BONES";
const BIN_VAR: &str = "PLAYPEN_ACCEPTANCE_BIN";
const REVISION_VAR: &str = "PLAYPEN_ACCEPTANCE_BONES_REVISION";

/// The project's dependencies, already on the host below the home
/// directory, and what each is: the registry and git checkouts, the
/// toolchains, and the download cache the ONNX Runtime crate reads at
/// build time (plan 19.1).
const GRANTS: [(&str, &str); 4] = [
    (".cargo/registry", "the cargo registry"),
    (".cargo/git", "cargo's git checkouts"),
    (".rustup", "the rustup toolchains"),
    (".cache/ort.pyke.io", "the ONNX Runtime download cache"),
];

/// Fails the test, saying that the input `what` is missing: the test did
/// not run, and so never passes.
fn missing(what: &str) -> ! {
    panic!("missing prerequisite: {what}")
}

/// What a test needs: the binary, a copy of the project as the host tree,
/// and a directory for the rest, removed when dropped.
struct Setup {
    bin: PathBuf,
    base: PathBuf,
    host: PathBuf,
    cache: PathBuf,
    grants: Vec<PathBuf>,
}

impl Drop for Setup {
    fn drop(&mut self) {
        // A run that did not end normally leaves its copy, owned by the
        // command's ID, for `cleanup` to remove (bn-3i2).
        let _ = Command::new(&self.bin)
            .arg("cleanup")
            .env("XDG_CACHE_HOME", &self.cache)
            .stdin(Stdio::null())
            .output();
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn setup(name: &str) -> Setup {
    let Some(tree) = std::env::var_os(TREE_VAR).map(PathBuf::from) else {
        missing(&format!(
            "{TREE_VAR} is not set; it names the bones checkout (see this file's header)"
        ));
    };
    if !tree.is_dir() {
        missing(&format!(
            "the workload {TREE_VAR}={} is not a directory",
            tree.display()
        ));
    }
    if !tree.join("Cargo.toml").is_file() {
        missing(&format!(
            "the workload {TREE_VAR}={} has no Cargo.toml",
            tree.display()
        ));
    }
    let bin = common::select_named(
        BIN_VAR,
        std::env::var_os(BIN_VAR),
        env!("CARGO_BIN_EXE_playpen"),
    )
    .map_or_else(|e| missing(&e), PathBuf::from);
    let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
    let grants: Vec<PathBuf> = GRANTS.iter().map(|(g, _)| home.join(g)).collect();
    for (g, (_, what)) in grants.iter().zip(GRANTS) {
        if !g.is_dir() {
            missing(&format!("{what}, {}, is not a directory", g.display()));
        }
    }
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("acceptance-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let host = base.join("host");
    let cache = base.join("cache");
    for d in [&host, &cache] {
        std::fs::create_dir_all(d).unwrap_or_else(|e| panic!("mkdir {}: {e}", d.display()));
    }
    // Made before the copy, so a copy that fails is removed too.
    let setup = Setup {
        bin,
        base,
        host,
        cache,
        grants,
    };
    let named = std::env::var_os(REVISION_VAR).map(|n| n.to_string_lossy().trim().to_owned());
    let exported = workload_copy(&tree, named.as_deref(), &setup.base, &setup.host);
    record_workload(&tree, &exported, &setup.host, &setup.grants);
    setup
}

/// The workload as it was exported: the commit, its tree, how many files,
/// and how the checkout's working tree differs from the commit (reported,
/// never used).
struct Exported {
    commit: String,
    /// Whether the commit was named (`PLAYPEN_ACCEPTANCE_BONES_REVISION`)
    /// rather than the checkout's HEAD.
    named: bool,
    tree: String,
    files: usize,
    changes: Vec<String>,
}

/// Writes the commit `named` (else the checkout's HEAD, resolved once) of
/// the checkout `tree` into the empty directory `into`, from the commit's
/// raw blobs, never from the working tree (review th-1jlntx). A modified,
/// untracked or ignored file in the checkout does not reach the copy.
fn workload_copy(tree: &Path, named: Option<&str>, base: &Path, into: &Path) -> Exported {
    export_with(tree, named, base, into, |_| {})
}

/// [`workload_copy`], with `after_write` run on the copy between writing
/// and checking it: a test's stand-in for tampering.
fn export_with(
    tree: &Path,
    named: Option<&str>,
    base: &Path,
    into: &Path,
    after_write: impl FnOnce(&Path),
) -> Exported {
    let mirror = Mirror::new(tree, named, &base.join("mirror"));
    let files = mirror.files();
    mirror.extract(&files, into);
    after_write(into);
    mirror.verify(&files, into);
    Exported {
        changes: mirror.status(tree),
        commit: mirror.commit,
        named: named.is_some(),
        tree: mirror.tree,
        files: files.len(),
    }
}

/// `git` that ignores what the checkout's local state could substitute
/// or run, as qualify's does (bn-378): replacement refs, the system config
/// and attributes, the fsmonitor, hooks, the untracked cache, an
/// attributes file and eol conversion; and that the caller's environment
/// does not point at another repository.
fn git() -> Command {
    let mut cmd = Command::new("git");
    for name in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_NAMESPACE",
        "GIT_REPLACE_REF_BASE",
        "GIT_GRAFT_FILE",
        "GIT_CONFIG",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
    ] {
        cmd.env_remove(name);
    }
    cmd.env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.untrackedCache=false",
            "-c",
            "core.attributesFile=/dev/null",
            "-c",
            "core.autocrlf=false",
            "-c",
            "core.safecrlf=false",
        ])
        .stdin(Stdio::null());
    cmd
}

/// The stdout of `cmd`, which must succeed; else `fail` is called with
/// git's message.
fn run_git(cmd: &mut Command, fail: impl FnOnce(String) -> String) -> Vec<u8> {
    let out = cmd
        .output()
        .unwrap_or_else(|e| missing(&format!("git cannot run: {e}")));
    assert!(
        out.status.success(),
        "{}",
        fail(text(&out.stderr).trim().to_owned())
    );
    out.stdout
}

/// Runs `cmd` with `input` on its stdin; its stdout, which must succeed.
fn git_with_input(cmd: &mut Command, input: Vec<u8>, what: &str) -> Vec<u8> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| missing(&format!("git cannot run: {e}")));
    let mut stdin = child
        .stdin
        .take()
        .unwrap_or_else(|| panic!("git {what} has no stdin"));
    let feeder = std::thread::spawn(move || {
        use std::io::Write as _;
        stdin.write_all(&input)
    });
    let out = child
        .wait_with_output()
        .unwrap_or_else(|e| panic!("git {what}: {e}"));
    let fed = feeder.join();
    assert!(
        out.status.success() && matches!(fed, Ok(Ok(()))),
        "the workload export: git {what} failed: {}",
        text(&out.stderr).trim()
    );
    out.stdout
}

/// A fresh repository that takes nothing from the checkout's `.git` but its
/// objects, through an alternate; every read of the commit runs here.
struct Mirror {
    dir: PathBuf,
    /// The checkout's index, which `status` reads from a copy.
    source_index: PathBuf,
    commit: String,
    tree: String,
}

/// What one exported entry of the commit is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    /// A regular file, and whether it is executable.
    File(bool),
    /// A symbolic link with this target, a regular file of the commit.
    Link(String),
}

/// One entry of the commit: its path, what it is, its blob.
type TreeFile = (String, Kind, String);

/// The tree mode of `kind`.
const fn mode_of(kind: &Kind) -> &'static str {
    match kind {
        Kind::File(false) => "100644",
        Kind::File(true) => "100755",
        Kind::Link(_) => "120000",
    }
}

/// The path, from the commit's root, that the link at `path` with target
/// `target` (a relative path with no `.` or `..`) names.
fn link_resolved(path: &str, target: &str) -> String {
    path.rsplit_once('/')
        .map_or_else(|| target.to_owned(), |(dir, _)| format!("{dir}/{target}"))
}

impl Mirror {
    fn new(tree: &Path, named: Option<&str>, dir: &Path) -> Self {
        let not_checkout = |e: String| {
            format!(
                "missing prerequisite: the workload {} is not a git checkout, so no commit of it can be exported: {e}",
                tree.display()
            )
        };
        let info = text(&run_git(
            git().arg("-C").arg(tree).args([
                "rev-parse",
                "--is-shallow-repository",
                "--git-common-dir",
                "--git-path",
                "index",
                "--show-object-format",
            ]),
            not_checkout,
        ));
        let mut lines = info.lines();
        let mut next = || lines.next().unwrap_or_default().to_owned();
        let (shallow, common, index, format) = (next(), next(), next(), next());
        let at = |p: String| {
            let p = PathBuf::from(p);
            if p.is_absolute() { p } else { tree.join(p) }
        };
        let (common, source_index) = (at(common), at(index));
        if shallow == "true" || common.join("info/grafts").exists() {
            missing(&format!(
                "the workload {} is a shallow clone or has grafts: its history is local state",
                tree.display()
            ));
        }
        let commit = named.map_or_else(
            || {
                text(&run_git(
                    git()
                        .arg("-C")
                        .arg(tree)
                        .args(["rev-parse", "--verify", "HEAD^{commit}"]),
                    not_checkout,
                ))
                .trim()
                .to_owned()
            },
            str::to_owned,
        );
        if commit.is_empty() || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
            missing(&format!(
                "the workload commit {commit:?} is not a full commit ID"
            ));
        }
        let objects = std::fs::canonicalize(common.join("objects"))
            .unwrap_or_else(|e| missing(&format!("the objects of {}: {e}", tree.display())));
        let _ = std::fs::remove_dir_all(dir);
        run_git(
            git()
                .args(["init", "-q", "--object-format", &format])
                .arg(dir),
            |e| format!("the workload export: git init: {e}"),
        );
        let gitdir = dir.join(".git");
        std::fs::write(
            gitdir.join("objects/info/alternates"),
            format!("{}\n", objects.display()),
        )
        .and_then(|()| std::fs::write(gitdir.join("HEAD"), format!("{commit}\n")))
        .unwrap_or_else(|e| panic!("the workload export: {e}"));
        let mut mirror = Self {
            dir: dir.to_path_buf(),
            source_index,
            commit,
            tree: String::new(),
        };
        mirror.verify_commit(tree);
        mirror
    }

    /// Checks that the commit's object hashes to its ID, and takes its
    /// tree from it.
    fn verify_commit(&mut self, tree: &Path) {
        let object = run_git(
            self.git("index").args(["cat-file", "commit", &self.commit]),
            |e| {
                format!(
                    "missing prerequisite: the workload {} has no commit {}: {e}",
                    tree.display(),
                    self.commit
                )
            },
        );
        let hashed = git_with_input(
            self.git("index")
                .args(["hash-object", "-t", "commit", "--stdin"]),
            object.clone(),
            "hash-object",
        );
        assert_eq!(
            text(&hashed).trim(),
            self.commit,
            "the workload export: the object of commit {} does not hash to it",
            self.commit
        );
        self.tree = text(&object)
            .lines()
            .next()
            .and_then(|l| l.strip_prefix("tree "))
            .unwrap_or_default()
            .to_owned();
    }

    /// git in this repository, with the index file `index` in it.
    fn git(&self, index: &str) -> Command {
        let mut cmd = git();
        cmd.env("GIT_DIR", self.dir.join(".git"))
            .env("GIT_INDEX_FILE", self.dir.join(index))
            .current_dir(&self.dir);
        cmd
    }

    /// The commit's entries: regular files (modes 100644 and 100755) and
    /// symbolic links (120000) to a regular file of the same commit, at
    /// paths safe to write below the copy. Anything else is refused,
    /// naming the entry. The listing must build the commit's own tree.
    fn files(&self) -> Vec<TreeFile> {
        let listing = run_git(
            self.git("index")
                .args(["ls-tree", "-r", "-z", "--full-tree", &self.commit]),
            |e| format!("the workload export: git ls-tree: {e}"),
        );
        let mut files = Vec::new();
        let mut links = Vec::new();
        for entry in listing.split(|b| *b == 0).filter(|e| !e.is_empty()) {
            let entry = text(entry);
            let (head, path) = entry
                .split_once('\t')
                .unwrap_or_else(|| panic!("the workload export: odd listing {entry:?}"));
            assert!(
                safe_path(path),
                "the workload export: commit {} names the unsafe path {path:?}",
                self.commit
            );
            match head.split(' ').collect::<Vec<_>>().as_slice() {
                ["100644", "blob", id] => {
                    files.push((path.to_owned(), Kind::File(false), (*id).to_owned()));
                }
                ["100755", "blob", id] => {
                    files.push((path.to_owned(), Kind::File(true), (*id).to_owned()));
                }
                ["120000", "blob", id] => links.push((path.to_owned(), (*id).to_owned())),
                _ => panic!(
                    "the workload export: commit {} has {path} as {head}: only regular files and links to them are exported",
                    self.commit
                ),
            }
        }
        // Checked against the regular files alone: a link to a link is
        // refused.
        let mut checked = Vec::new();
        for (path, blob) in links {
            let target = self.link_target(&path, &blob, &files);
            checked.push((path, Kind::Link(target), blob));
        }
        files.extend(checked);
        let info = files
            .iter()
            .fold(String::new(), |mut all, (path, kind, blob)| {
                use std::fmt::Write as _;
                let _ = write!(all, "{} {blob}\t{path}\0", mode_of(kind));
                all
            });
        git_with_input(
            self.git("listing-index")
                .args(["update-index", "-z", "--index-info"]),
            info.into_bytes(),
            "update-index",
        );
        let written = run_git(self.git("listing-index").arg("write-tree"), |e| {
            format!("the workload export: git write-tree: {e}")
        });
        assert_eq!(
            text(&written).trim(),
            self.tree,
            "the workload export: the listing of {} does not build its tree",
            self.commit
        );
        files
    }

    /// The bytes of `blob`, as `git cat-file blob` gives them.
    fn blob(&self, blob: &str) -> Vec<u8> {
        run_git(self.git("index").args(["cat-file", "blob", blob]), |e| {
            format!("the workload export: git cat-file blob {blob}: {e}")
        })
    }

    /// The target of the link at `path` whose blob is `blob`: non-empty
    /// UTF-8, a relative path with no empty, `.`, `..` or `.git` component,
    /// that names, from the link's own directory, one of the commit's
    /// regular files in `regular`. Anything else is refused.
    fn link_target(&self, path: &str, blob: &str, regular: &[TreeFile]) -> String {
        let bytes = self.blob(blob);
        let shown = String::from_utf8_lossy(&bytes).into_owned();
        let refuse = |why: &str| -> ! {
            panic!(
                "the workload export: commit {} has the link {path} -> {shown:?}, which {why}",
                self.commit
            )
        };
        let Ok(target) = String::from_utf8(bytes) else {
            refuse("is not UTF-8")
        };
        if target.is_empty() || !safe_path(&target) {
            refuse("is not a relative path without an empty, `.`, `..` or `.git` component");
        }
        let resolved = link_resolved(path, &target);
        if !regular
            .iter()
            .any(|(p, k, _)| *p == resolved && matches!(k, Kind::File(_)))
        {
            refuse("does not name a regular file of the commit");
        }
        target
    }

    /// Writes each regular file's raw blob bytes below `into` (0755 for
    /// 100755, else 0644), and each link with exactly its blob's bytes.
    fn extract(&self, files: &[TreeFile], into: &Path) {
        use std::io::{BufRead as _, Read as _, Write as _};
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let ids = files.iter().fold(String::new(), |mut all, (_, _, blob)| {
            all.push_str(blob);
            all.push('\n');
            all
        });
        let mut child = self
            .git("index")
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("the workload export: git cat-file: {e}"));
        let mut stdin = child
            .stdin
            .take()
            .unwrap_or_else(|| panic!("git cat-file has no stdin"));
        let feeder = std::thread::spawn(move || stdin.write_all(ids.as_bytes()));
        let mut out = std::io::BufReader::new(
            child
                .stdout
                .take()
                .unwrap_or_else(|| panic!("git cat-file has no stdout")),
        );
        for (path, kind, blob) in files {
            let mut header = String::new();
            out.read_line(&mut header)
                .unwrap_or_else(|e| panic!("the workload export: git cat-file: {e}"));
            let fields: Vec<&str> = header.trim_end().split(' ').collect();
            let size: u64 = match fields.as_slice() {
                [id, "blob", size] if id == blob => size.parse().unwrap_or(u64::MAX),
                _ => panic!("the workload export: no blob {blob} for {path}: {header:?}"),
            };
            let at = into.join(path);
            if let Some(parent) = at.parent() {
                std::fs::create_dir_all(parent)
                    .unwrap_or_else(|e| panic!("mkdir {}: {e}", parent.display()));
            }
            let mut bytes = Vec::new();
            let copied = match kind {
                Kind::File(exec) => {
                    let mode = if *exec { 0o755 } else { 0o644 };
                    let mut file = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(mode)
                        .open(&at)
                        .unwrap_or_else(|e| panic!("the workload export: write {path}: {e}"));
                    let copied = std::io::copy(&mut (&mut out).take(size), &mut file)
                        .unwrap_or_else(|e| panic!("the workload export: write {path}: {e}"));
                    file.set_permissions(std::fs::Permissions::from_mode(mode))
                        .unwrap_or_else(|e| panic!("chmod {path}: {e}"));
                    copied
                }
                Kind::Link(target) => {
                    let copied = (&mut out)
                        .take(size)
                        .read_to_end(&mut bytes)
                        .unwrap_or_else(|e| panic!("the workload export: read {path}: {e}"));
                    assert_eq!(
                        bytes,
                        target.as_bytes(),
                        "the workload export: the blob of the link {path} changed"
                    );
                    std::os::unix::fs::symlink(target, &at)
                        .unwrap_or_else(|e| panic!("the workload export: link {path}: {e}"));
                    copied as u64
                }
            };
            let mut newline = [0_u8; 1];
            assert!(
                copied == size && out.read_exact(&mut newline).is_ok() && newline == *b"\n",
                "the workload export: blob {blob} of {path} was cut short"
            );
        }
        let status = child
            .wait()
            .unwrap_or_else(|e| panic!("the workload export: git cat-file: {e}"));
        assert!(
            status.success() && matches!(feeder.join(), Ok(Ok(()))),
            "the workload export: git cat-file --batch ended {status}"
        );
    }

    /// The copy holds exactly the commit's entries: regular files with
    /// their mode's exec bits that, hashed with no filters, are their
    /// blobs; and the commit's links, each reading exactly its blob's bytes
    /// and leading to a regular file of the copy. No other link or special
    /// file.
    fn verify(&self, files: &[TreeFile], into: &Path) {
        let mut found = Vec::new();
        let mut pending = vec![into.to_path_buf()];
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{e}")) {
                let path = entry.unwrap_or_else(|e| panic!("{e}")).path();
                let m = std::fs::symlink_metadata(&path).unwrap_or_else(|e| panic!("{e}"));
                let rel = path
                    .strip_prefix(into)
                    .unwrap_or(&path)
                    .display()
                    .to_string();
                if m.is_dir() {
                    pending.push(path);
                } else if m.is_symlink() {
                    found.push((rel, None));
                } else {
                    assert!(
                        m.is_file(),
                        "the workload export holds a special file {}",
                        path.display()
                    );
                    found.push((rel, Some(m.mode() & 0o111 != 0)));
                }
            }
        }
        found.sort();
        let mut want: Vec<(String, Option<bool>)> = files
            .iter()
            .map(|(path, kind, _)| {
                (
                    path.clone(),
                    match kind {
                        Kind::File(exec) => Some(*exec),
                        Kind::Link(_) => None,
                    },
                )
            })
            .collect();
        want.sort();
        assert_eq!(
            found, want,
            "the workload export does not hold exactly the files, links and modes of {}",
            self.commit
        );
        for (path, kind, blob) in files {
            let Kind::Link(target) = kind else { continue };
            let read = std::fs::read_link(into.join(path))
                .unwrap_or_else(|e| panic!("the workload export: readlink {path}: {e}"));
            assert_eq!(
                read.as_os_str().as_encoded_bytes(),
                self.blob(blob).as_slice(),
                "the workload export: the link {path} does not read as its blob"
            );
            let resolved = into.join(link_resolved(path, target));
            assert!(
                std::fs::symlink_metadata(&resolved).is_ok_and(|m| m.is_file()),
                "the workload export: the link {path} does not lead to a regular file of the copy"
            );
        }
        let regular: Vec<&TreeFile> = files
            .iter()
            .filter(|(_, k, _)| matches!(k, Kind::File(_)))
            .collect();
        let paths = regular.iter().fold(String::new(), |mut all, (path, _, _)| {
            all.push_str(&into.join(path).display().to_string());
            all.push('\n');
            all
        });
        let hashed = git_with_input(
            self.git("index")
                .args(["hash-object", "--no-filters", "--stdin-paths"]),
            paths.into_bytes(),
            "hash-object",
        );
        let hashed = text(&hashed);
        let got: Vec<&str> = hashed.lines().collect();
        let blobs: Vec<&str> = regular.iter().map(|(_, _, b)| b.as_str()).collect();
        assert_eq!(
            got, blobs,
            "the workload export's files do not hash to the blobs of {}",
            self.commit
        );
    }

    /// How the checkout's working tree differs from the commit, untracked
    /// and ignored paths included: `git status`, run here on a copy of the
    /// checkout's index, so nothing in the checkout's `.git` runs. For the
    /// record only; the copy does not use the working tree.
    fn status(&self, tree: &Path) -> Vec<String> {
        let copy = self.dir.join("status-index");
        if self.source_index.is_file() {
            let _ = std::fs::copy(&self.source_index, &copy);
        }
        let out = self
            .git("status-index")
            .env("GIT_WORK_TREE", tree)
            .current_dir(tree)
            .args(["status", "--porcelain=v1", "--ignored=matching"])
            .output();
        match out {
            Ok(out) if out.status.success() => {
                text(&out.stdout).lines().map(str::to_owned).collect()
            }
            Ok(out) => vec![format!("(git status failed: {})", text(&out.stderr).trim())],
            Err(e) => vec![format!("(git status failed: {e})")],
        }
    }
}

/// A path from the commit's listing is safe to write below the copy:
/// relative, with no empty, `.`, `..` or `.git` component.
fn safe_path(path: &str) -> bool {
    !path.starts_with('/')
        && path
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != ".." && !c.eq_ignore_ascii_case(".git"))
}

/// How many working-tree differences the record names.
const CHANGES_SHOWN: usize = 20;

/// Prints which workload the test runs: the checkout, the commit it was
/// exported from, the commit's tree, and a digest of every file in the
/// copy; how the checkout's working tree differs from the commit, which
/// the copy did not use; and the host inputs the copy cannot hold.
fn record_workload(tree: &Path, exported: &Exported, copy: &Path, grants: &[PathBuf]) {
    let digest = hex(&sha2::Sha256::digest(manifest(copy).join("\n")));
    let changes = if exported.changes.is_empty() {
        "working tree as committed".to_owned()
    } else {
        let mut shown = exported
            .changes
            .iter()
            .take(CHANGES_SHOWN)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        if exported.changes.len() > CHANGES_SHOWN {
            use std::fmt::Write as _;
            let _ = write!(
                shown,
                " and {} more",
                exported.changes.len() - CHANGES_SHOWN
            );
        }
        format!(
            "working tree differs from the commit in {} paths, not used: {shown}",
            exported.changes.len()
        )
    };
    eprintln!(
        "acceptance: workload {} at {}{}, tree {}, {} files exported from the commit; copy digest sha256:{digest}; {changes}",
        tree.display(),
        exported.commit,
        if exported.named {
            " (the named revision)"
        } else {
            " (its HEAD)"
        },
        exported.tree,
        exported.files,
    );
    eprintln!(
        "acceptance: host inputs, granted read-only and not in the copy: {}",
        grants
            .iter()
            .map(|g| g.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut h, b| {
        use std::fmt::Write as _;
        let _ = write!(h, "{b:02x}");
        h
    })
}

/// The file the process `pid` runs, as the kernel names it, with its
/// device and inode: `(path, "DEV:INO")`. Read while the process runs.
fn launcher_file(pid: u32) -> Result<(PathBuf, String), String> {
    let exe = format!("/proc/{pid}/exe");
    let path = std::fs::read_link(&exe).map_err(|e| format!("read {exe}: {e}"))?;
    let meta = std::fs::metadata(&exe).map_err(|e| format!("stat {exe}: {e}"))?;
    Ok((path, format!("{}:{}", meta.dev(), meta.ino())))
}

/// Checks that the run's launcher was the selected playpen, and prints
/// what ran in the lines `qualify` reads. The test's last lines.
fn confirm_selected(s: &Setup, ran: Result<(PathBuf, String), String>) {
    let (path, inode) =
        ran.unwrap_or_else(|e| panic!("which playpen ran is unknown: the launcher's file: {e}"));
    let expected = std::fs::canonicalize(&s.bin)
        .unwrap_or_else(|e| panic!("canonicalize {}: {e}", s.bin.display()));
    assert_eq!(
        path, expected,
        "the run's launcher is not the selected playpen"
    );
    eprintln!("playpen that ran: {}", path.display());
    eprintln!("playpen inode that ran: {inode}");
}

/// `from` copied to `to` without its build output or maw workspaces.
/// Both tars are checked: a reader that fails partway can still hand the
/// extractor a valid, shorter archive (review cr-2mm0n8).
fn copy_tree(from: &Path, to: &Path) {
    let mut reader = Command::new("tar")
        .arg("-C")
        .arg(from)
        .args(["--exclude=./target", "--exclude=./.maw", "-cf", "-", "."])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run tar: {e}"));
    let archive = reader
        .stdout
        .take()
        .unwrap_or_else(|| panic!("tar has no stdout"));
    let extracted = Command::new("tar")
        .arg("-C")
        .arg(to)
        .args(["-xf", "-"])
        .stdin(archive)
        .status()
        .unwrap_or_else(|e| panic!("cannot run tar: {e}"));
    let read = reader.wait().unwrap_or_else(|e| panic!("{e}"));
    assert!(
        read.success() && extracted.success(),
        "copying {} failed: reading {read}, extracting {extracted}",
        from.display()
    );
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// `playpen run --profile native --workspace-copy <host> --no-network`
/// with the project's grants, more `--ro` grants, a report file if given
/// and the command, run in the host tree.
fn native(s: &Setup, more: &[&Path], report: Option<&Path>, command: &[&str]) -> Command {
    let mut cmd = Command::new(&s.bin);
    cmd.args(["run", "--profile", "native", "--workspace-copy"])
        .arg(&s.host)
        .arg("--no-network");
    for g in s
        .grants
        .iter()
        .map(PathBuf::as_path)
        .chain(more.iter().copied())
    {
        cmd.arg("--ro").arg(g);
    }
    if let Some(r) = report {
        cmd.arg("--report").arg(r);
    }
    cmd.arg("--")
        .args(command)
        .current_dir(&s.host)
        .env("XDG_CACHE_HOME", &s.cache)
        .stdin(Stdio::null());
    cmd
}

/// What one run of a command left: its exit code, its stdout and stderr
/// in the order written, and the file its process ran, read as it started.
struct Ran {
    code: Option<i32>,
    out: String,
    file: Result<(PathBuf, String), String>,
}

/// Runs `cmd` with its stdout and stderr in one pipe, in the order written.
fn interleaved(mut cmd: Command) -> Ran {
    use std::io::Read as _;
    let (mut r, w) = std::io::pipe().unwrap_or_else(|e| panic!("pipe: {e}"));
    cmd.stdout(w.try_clone().unwrap_or_else(|e| panic!("{e}")))
        .stderr(w);
    // spawn returns once the new process has started the command's file.
    let mut child = Launcher(cmd.spawn().unwrap_or_else(|e| panic!("cannot start: {e}")));
    let file = launcher_file(child.0.id());
    drop(cmd);
    let mut out = String::new();
    r.read_to_string(&mut out)
        .unwrap_or_else(|e| panic!("reading the output: {e}"));
    let status = child.0.wait().unwrap_or_else(|e| panic!("{e}"));
    Ran {
        code: status.code(),
        out,
        file,
    }
}

/// A nested cargo test's output, each line behind `  | `: inside this
/// test's own output, its `failures:`, `---- NAME stdout ----` and `test
/// result:` lines must not read as this harness's own (qualify parses
/// them).
fn quoted(out: &str) -> String {
    out.lines().fold(String::new(), |mut q, l| {
        q.push_str("  | ");
        q.push_str(l);
        q.push('\n');
        q
    })
}

/// The lines of cargo's output that say what failed: each failed test,
/// the line after each panic, which holds its message, and cargo's own
/// errors. Not every line that starts with `error`: the tests print those.
fn failures(out: &str) -> String {
    const CARGO: [&str; 4] = [
        "error: test failed",
        "error: could not compile",
        "error: failed to",
        "error: no matching package",
    ];
    let all: Vec<&str> = out.lines().map(str::trim).collect();
    let mut lines = Vec::new();
    for (i, l) in all.iter().enumerate() {
        if (l.starts_with("test ") && l.ends_with(" FAILED"))
            || CARGO.iter().any(|c| l.starts_with(c))
        {
            lines.push(*l);
        } else if l.starts_with("thread '") && l.contains(" panicked at ") {
            lines.push(*l);
            lines.extend(all.get(i + 1));
        }
    }
    if lines.is_empty() {
        "no failed test named".to_owned()
    } else {
        lines.join("\n")
    }
}

/// Where the confined run's test binaries ended other than the control's:
/// those only one side ran, and those whose counts differ. Empty when they
/// are alike, in the same order.
fn differences(control: &[(String, String)], confined: &[(String, String)]) -> Vec<String> {
    let mut only_confined: Vec<&(String, String)> = confined.iter().collect();
    let mut found = Vec::new();
    for c in control {
        if let Some(i) = only_confined.iter().position(|g| *g == c) {
            only_confined.remove(i);
        } else if let Some((_, r)) = confined.iter().find(|(b, _)| *b == c.0) {
            found.push(format!("{}: control {}, confined {r}", c.0, c.1));
        } else {
            found.push(format!("{}: control {}, confined did not run it", c.0, c.1));
        }
    }
    for (b, r) in only_confined {
        if !control.iter().any(|(cb, _)| cb == b) {
            found.push(format!("{b}: confined {r}, control did not run it"));
        }
    }
    if found.is_empty() && control != confined {
        found.push("the same results in another order".to_owned());
    }
    found
}

/// Each test binary cargo ran, with its result line: the binary without
/// its hash, the counts without the time taken.
fn results(out: &str) -> Vec<(String, String)> {
    let mut binary = None;
    let mut found = Vec::new();
    for line in out.lines().map(str::trim) {
        if line.starts_with("Running ") || line.starts_with("Doc-tests ") {
            binary = Some(binary_name(line));
        } else if let Some(result) = line.strip_prefix("test result: ") {
            let counts = result.split("; finished in").next().unwrap_or(result);
            found.push((
                binary.take().unwrap_or_else(|| "(unnamed)".to_owned()),
                counts.to_owned(),
            ));
        }
    }
    found
}

/// A `Running` or `Doc-tests` line with the binary's path cut to its file
/// name, without cargo's hash: the two runs build in different places.
/// `Running unittests src/lib.rs (/x/target/debug/deps/name-0123456789abcdef)`
/// becomes `Running unittests src/lib.rs (name)`.
fn binary_name(line: &str) -> String {
    let Some((head, path)) = line.strip_suffix(')').and_then(|l| l.rsplit_once(" (")) else {
        return line.to_owned();
    };
    let file = path.rsplit('/').next().unwrap_or(path);
    let file = match file.rsplit_once('-') {
        Some((name, hash)) if hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit()) => {
            name
        }
        _ => file,
    };
    format!("{head} ({file})")
}

/// A line for each file and directory below `dir`: path, mode, size and a
/// digest of the content.
fn manifest(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(p) = pending.pop() {
        let m = std::fs::symlink_metadata(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        let rel = p.strip_prefix(dir).unwrap_or(&p).display().to_string();
        if m.is_dir() {
            out.push(format!("{rel}/ {:o}", m.mode()));
            for e in std::fs::read_dir(&p).unwrap_or_else(|e| panic!("{e}")) {
                pending.push(e.unwrap_or_else(|e| panic!("{e}")).path());
            }
        } else if m.file_type().is_symlink() {
            let t = std::fs::read_link(&p).unwrap_or_default();
            out.push(format!("{rel} -> {}", t.display()));
        } else {
            let bytes = std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            let sum = hex(&sha2::Sha256::digest(&bytes));
            out.push(format!("{rel} {:o} {} {sum}", m.mode(), m.len()));
        }
    }
    out.sort();
    out
}

/// The toolchain as a command in `dir` sees it: rustc's and cargo's
/// versions, and the binaries rustup resolves them to.
const TOOLCHAIN: &str = "rustc -vV && cargo -vV && rustup which rustc && rustup which cargo";

#[test]
fn a_binary_is_named_without_its_place_or_hash() {
    for (line, want) in [
        (
            "Running unittests src/lib.rs (target/debug/deps/bones_core-0123456789abcdef)",
            "Running unittests src/lib.rs (bones_core)",
        ),
        (
            "Running tests/e2e.rs (/x/control-target/debug/build/bones-cli/c1428ee4482fc2a7/out/e2e)",
            "Running tests/e2e.rs (e2e)",
        ),
        ("Doc-tests bones_core", "Doc-tests bones_core"),
        ("Running x (a/name-with-dash)", "Running x (name-with-dash)"),
    ] {
        assert_eq!(binary_name(line), want);
    }
}

#[test]
fn a_binary_one_side_did_not_run_or_ended_otherwise_is_a_difference() {
    let r = |b: &str, c: &str| (b.to_owned(), c.to_owned());
    let control = vec![
        r("Running a (a)", "ok. 3 passed; 0 failed; 0 ignored"),
        r("Running b (b)", "ok. 2 passed; 0 failed; 1 ignored"),
    ];
    assert_eq!(differences(&control, &control), Vec::<String>::new());
    assert_eq!(
        differences(&control, &control[..1]),
        ["Running b (b): control ok. 2 passed; 0 failed; 1 ignored, confined did not run it"]
    );
    let mut more = control.clone();
    more.push(r("Running c (c)", "ok. 1 passed; 0 failed; 0 ignored"));
    assert_eq!(
        differences(&control, &more),
        ["Running c (c): confined ok. 1 passed; 0 failed; 0 ignored, control did not run it"]
    );
    let other = vec![
        control[0].clone(),
        r("Running b (b)", "ok. 3 passed; 0 failed; 0 ignored"),
    ];
    assert_eq!(
        differences(&control, &other),
        [
            "Running b (b): control ok. 2 passed; 0 failed; 1 ignored, confined ok. 3 passed; 0 failed; 0 ignored"
        ]
    );
    let swapped = vec![control[1].clone(), control[0].clone()];
    assert_eq!(
        differences(&control, &swapped),
        ["the same results in another order"]
    );
    assert_eq!(differences(&control, &[]).len(), 2);
}

/// Runs git in `repo` to build a fixture, as a committer.
fn fixture_git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("git: {e}"));
    assert!(out.status.success(), "git {args:?}: {}", text(&out.stderr));
    text(&out.stdout).trim().to_owned()
}

/// The copy a case runs is the commit's, never the checkout's working
/// tree: a modified, untracked or ignored file does not reach it, and the
/// record names those as not used (review th-1jlntx).
#[test]
fn the_workload_copy_holds_the_commit_not_the_working_tree() {
    use std::os::unix::fs::PermissionsExt as _;
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("acceptance-export-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let repo = base.join("repo");
    std::fs::create_dir_all(repo.join("tests")).unwrap_or_else(|e| panic!("{e}"));
    let write = |p: &str, t: &str| {
        std::fs::write(repo.join(p), t).unwrap_or_else(|e| panic!("{p}: {e}"));
    };
    write("Cargo.toml", "marker = \"first\"\n");
    write("tests/t.rs", "// committed\n");
    write("run.sh", "#!/bin/sh\n");
    write(".gitignore", "ignored.txt\n");
    std::fs::set_permissions(repo.join("run.sh"), std::fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|e| panic!("{e}"));
    fixture_git(&repo, &["init", "-q"]);
    fixture_git(&repo, &["add", "-A"]);
    fixture_git(&repo, &["commit", "-q", "-m", "first"]);
    let first = fixture_git(&repo, &["rev-parse", "HEAD"]);
    write("Cargo.toml", "marker = \"committed\"\n");
    fixture_git(&repo, &["commit", "-q", "-am", "second"]);
    let second = fixture_git(&repo, &["rev-parse", "HEAD"]);
    // What would change the build or a test, but is not committed.
    write("Cargo.toml", "marker = \"modified\"\n");
    write("tests/untracked.rs", "// untracked\n");
    write("ignored.txt", "ignored\n");

    let into = base.join("copy");
    std::fs::create_dir_all(&into).unwrap_or_else(|e| panic!("{e}"));
    let exported = workload_copy(&repo, None, &base, &into);
    let read = |p: &str| std::fs::read_to_string(into.join(p)).unwrap_or_default();
    assert_eq!(read("Cargo.toml"), "marker = \"committed\"\n");
    assert_eq!(read("tests/t.rs"), "// committed\n");
    assert!(!into.join("tests/untracked.rs").exists());
    assert!(!into.join("ignored.txt").exists());
    assert!(!into.join(".git").exists());
    let mode = std::fs::metadata(into.join("run.sh")).map_or(0, |m| m.mode() & 0o777);
    assert_eq!(mode, 0o755);
    assert_eq!(exported.commit, second);
    assert!(!exported.named);
    assert_eq!(exported.files, 4);
    for change in [" M Cargo.toml", "?? tests/untracked.rs", "!! ignored.txt"] {
        assert!(
            exported.changes.iter().any(|c| c == change),
            "{change}: {:?}",
            exported.changes
        );
    }

    // A named commit is exported whatever HEAD is.
    let into = base.join("named");
    std::fs::create_dir_all(&into).unwrap_or_else(|e| panic!("{e}"));
    let exported = workload_copy(&repo, Some(&first), &base, &into);
    assert!(exported.named);
    assert_eq!(read_in(&into, "Cargo.toml"), "marker = \"first\"\n");
    let _ = std::fs::remove_dir_all(&base);
}

/// A committed fixture repository under `base` with `Cargo.toml`,
/// `docs/AGENTS.md` and the symbolic links `links` (path, target).
fn repo_with_links(base: &Path, links: &[(&str, &str)]) -> PathBuf {
    let _ = std::fs::remove_dir_all(base);
    let repo = base.join("repo");
    std::fs::create_dir_all(repo.join("docs")).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(repo.join("Cargo.toml"), "marker = \"committed\"\n")
        .unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(repo.join("docs/AGENTS.md"), "agents\n").unwrap_or_else(|e| panic!("{e}"));
    for (path, target) in links {
        std::os::unix::fs::symlink(target, repo.join(path)).unwrap_or_else(|e| panic!("{e}"));
    }
    fixture_git(&repo, &["init", "-q"]);
    fixture_git(&repo, &["add", "-A"]);
    fixture_git(&repo, &["commit", "-q", "-m", "links"]);
    repo
}

/// What the export of `repo`'s HEAD into a new `base/copy` panics with,
/// `after_write` run between writing and checking; `None` if it does not.
fn export_refusal(repo: &Path, base: &Path, after_write: impl FnOnce(&Path)) -> Option<String> {
    let into = base.join("copy");
    let _ = std::fs::remove_dir_all(&into);
    std::fs::create_dir_all(&into).unwrap_or_else(|e| panic!("{e}"));
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        export_with(repo, None, base, &into, after_write);
    }))
    .err()
    .map(|p| {
        p.downcast_ref::<String>()
            .cloned()
            .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_owned()))
            .unwrap_or_default()
    })
}

/// A link to a regular file of the same commit is exported as a link with
/// its exact target; a link written otherwise is caught.
#[test]
fn a_link_to_a_committed_file_is_exported_as_that_link() {
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("acceptance-links-{}", std::process::id()));
    let repo = repo_with_links(
        &base,
        &[("CLAUDE.md", "Cargo.toml"), ("docs/CLAUDE.md", "AGENTS.md")],
    );
    assert_eq!(export_refusal(&repo, &base, |_| {}), None);
    let into = base.join("copy");
    for (path, target) in [("CLAUDE.md", "Cargo.toml"), ("docs/CLAUDE.md", "AGENTS.md")] {
        let read = std::fs::read_link(into.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert_eq!(read, Path::new(target));
    }
    assert_eq!(read_in(&into, "docs/CLAUDE.md"), "agents\n");

    // A link retargeted after it was written, still to a file of the copy.
    let tampered = export_refusal(&repo, &base, |into| {
        let link = into.join("docs/CLAUDE.md");
        std::fs::remove_file(&link).unwrap_or_else(|e| panic!("{e}"));
        std::os::unix::fs::symlink("../Cargo.toml", &link).unwrap_or_else(|e| panic!("{e}"));
    });
    assert!(
        tampered
            .as_deref()
            .is_some_and(|m| m.contains("the link docs/CLAUDE.md does not read as its blob")),
        "{tampered:?}"
    );
    let _ = std::fs::remove_dir_all(&base);
}

/// A link that leaves the commit, is absolute, or names a directory, a
/// missing path or another link is refused, naming it.
#[test]
fn a_link_to_anything_but_a_committed_file_is_refused() {
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("acceptance-bad-links-{}", std::process::id()));
    for (links, path, why) in [
        (
            &[("out", "../outside")][..],
            "out",
            "is not a relative path",
        ),
        (
            &[("abs", "/etc/passwd")][..],
            "abs",
            "is not a relative path",
        ),
        (
            &[("dir", "docs")][..],
            "dir",
            "does not name a regular file",
        ),
        (
            &[("gone", "nope")][..],
            "gone",
            "does not name a regular file",
        ),
        (
            &[("CLAUDE.md", "Cargo.toml"), ("again", "CLAUDE.md")][..],
            "again",
            "does not name a regular file",
        ),
    ] {
        let repo = repo_with_links(&base, links);
        let refused = export_refusal(&repo, &base, |_| {});
        assert!(
            refused
                .as_deref()
                .is_some_and(|m| m.contains(&format!("has the link {path} -> ")) && m.contains(why)),
            "{links:?}: {refused:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&base);
}

fn read_in(dir: &Path, p: &str) -> String {
    std::fs::read_to_string(dir.join(p)).unwrap_or_default()
}

/// A nested run's output, quoted in a failure, gives qualify none of the
/// harness lines it reads as the end of this test's own output.
#[test]
fn a_nested_output_is_quoted_apart_from_the_harness_lines() {
    let nested = "test a ... ok\nfailures:\n\n---- a stdout ----\nsuccesses:\ntest result: FAILED. 1 passed\n";
    let q = quoted(nested);
    assert_eq!(q.lines().count(), nested.lines().count());
    for line in q.lines() {
        assert!(line.starts_with("  | "), "{line:?}");
        assert!(
            !(line == "failures:"
                || line == "successes:"
                || line.starts_with("---- ")
                || line.starts_with("test result: ")),
            "{line:?}"
        );
    }
}

#[test]
fn the_failed_tests_and_cargo_errors_are_named() {
    let out = "test a ... ok\nerror: invalid kind 'epic'\ntest slow::rebuild ... FAILED\n\n---- slow::rebuild stdout ----\n\nthread 'slow::rebuild' (7) panicked at src/r.rs:9:9:\nrebuild took 1104ms, expected <1000ms\nnote: run with `RUST_BACKTRACE=1`\n\nfailures:\nerror: test failed, to rerun pass `-p x --lib`\n";
    assert_eq!(
        failures(out),
        "test slow::rebuild ... FAILED\nthread 'slow::rebuild' (7) panicked at src/r.rs:9:9:\nrebuild took 1104ms, expected <1000ms\nerror: test failed, to rerun pass `-p x --lib`"
    );
    assert_eq!(failures("test a ... ok\n"), "no failed test named");
}

/// Checks 1 to 4 of the bone: the project's tests under the profile end as
/// they do unconfined on an identical copy, with the same toolchain, and
/// the host tree is unchanged.
#[test]
#[ignore = "builds a bones checkout; see the file header"]
fn the_bones_tests_end_alike_under_native_and_unconfined() {
    let s = setup("alike");
    let (expected, control_tools, control_time) = control(&s);

    let before = manifest(&s.host);
    let report = s.base.join("report.json");
    let cmd = native(&s, &[], Some(&report), &["cargo", "test", "--offline"]);
    let started = Instant::now();
    let ran = interleaved(cmd);
    let native_time = started.elapsed();
    // The cost of the run, for whoever reads the test's output: the times,
    // and what the report says the run used (its changes are in memory
    // since bn-2z7).
    let used: serde_json::Value = std::fs::read(&report)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    eprintln!(
        "acceptance: cargo test --offline took {:.1} s unconfined and {:.1} s under native; resources {}; workspace upper {}",
        control_time.as_secs_f64(),
        native_time.as_secs_f64(),
        used["resources"],
        used["workspace"]["upper"]
    );
    for word in ["Invalid cross-device link", "No space left on device"] {
        if ran.out.contains(word) {
            eprintln!("acceptance: the native run's output says {word:?}");
        }
    }
    if ran.code != Some(0) {
        side_failed(
            "confined run failed",
            "playpen run --profile native ... cargo test --offline; the control passed",
            &ran,
        );
    }
    let got = results(&ran.out);
    let diff = differences(&expected, &got);
    assert!(
        diff.is_empty(),
        "unexplained difference: {} of the control's {} test binaries ended otherwise under native:\n{}\n--- the confined run's output ---\n{}--- end ---\nunexplained difference between the control and the confined run:\n{}",
        diff.len(),
        expected.len(),
        diff.join("\n"),
        quoted(&ran.out),
        diff.join("\n")
    );
    let report: serde_json::Value = serde_json::from_slice(
        &std::fs::read(&report).unwrap_or_else(|e| panic!("confined run failed: the report: {e}")),
    )
    .unwrap_or_else(|e| panic!("confined run failed: the report: {e}"));
    assert_eq!(
        report["native"]["profile"], "native",
        "confined run failed: the report names another profile: {report}"
    );
    assert_eq!(
        report["startup_evidence"], "exec_and_exit",
        "confined run failed: the report does not show the command started: {report}"
    );

    // The toolchain inside is the one outside: an equal count alone does
    // not show it (plan 14.5).
    let inside = toolchain(
        "confined",
        &mut native(&s, &[], None, &["sh", "-c", TOOLCHAIN]),
    );
    assert_eq!(
        inside, control_tools,
        "unexplained difference: the toolchain inside differs from the control's"
    );

    assert_eq!(
        manifest(&s.host),
        before,
        "confined run failed: the host tree changed"
    );
    eprintln!(
        "acceptance: {} test binaries ended alike; toolchain:\n{inside}",
        got.len()
    );
    confirm_selected(&s, ran.file);
}

/// The control: the same command as the confined run, unconfined, on an
/// identical copy, with a build directory of its own. Its test binaries'
/// results, its toolchain and the time it took; it fails the test, as the
/// control, unless it ran and passed tests.
fn control(s: &Setup) -> (Vec<(String, String)>, String, Duration) {
    let control = s.base.join("control");
    std::fs::create_dir_all(&control).unwrap_or_else(|e| panic!("{e}"));
    copy_tree(&s.host, &control);
    let mut cmd = Command::new("cargo");
    cmd.args(["test", "--offline"])
        .current_dir(&control)
        .env("CARGO_TARGET_DIR", s.base.join("control-target"))
        .stdin(Stdio::null());
    let started = Instant::now();
    let ran = interleaved(cmd);
    let control_time = started.elapsed();
    if ran.code != Some(0) {
        side_failed(
            "control failed",
            "the unconfined cargo test --offline on the copy; the confined run was not started",
            &ran,
        );
    }
    let expected = results(&ran.out);
    if expected.is_empty() {
        side_failed("control failed", "it ran no test binary", &ran);
    }
    if !expected.iter().any(|(_, r)| !r.contains(" 0 passed")) {
        side_failed(
            "control failed",
            &format!("it passed no test: {expected:?}"),
            &ran,
        );
    }
    let control_tools = toolchain(
        "control",
        Command::new("sh")
            .args(["-c", TOOLCHAIN])
            .current_dir(&control),
    );
    (expected, control_tools, control_time)
}

/// Fails the test for one side's run: `side` and `why` first and last, the
/// run's whole output between, and the failed tests at the end, where a
/// reader of the last lines finds them.
fn side_failed(side: &str, why: &str, ran: &Ran) -> ! {
    panic!(
        "{side}: {why}; exit {:?}\n--- its output ---\n{}--- end ---\n{side}: {why}; exit {:?}; what failed:\n{}",
        ran.code,
        quoted(&ran.out),
        ran.code,
        failures(&ran.out)
    )
}

/// What `cmd` prints of [`TOOLCHAIN`]: its stdout, after checking it ran,
/// without cargo's `os:` line. That line names the host's distribution
/// from `/etc/os-release`, which the run's own `/etc` does not have; it
/// says nothing about the toolchain.
fn toolchain(side: &str, cmd: &mut Command) -> String {
    let out: Output = cmd
        .output()
        .unwrap_or_else(|e| panic!("{side} failed: {e}"));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{side} failed: the toolchain query failed: {}",
        text(&out.stderr)
    );
    let said = text(&out.stdout);
    assert!(said.contains("rustc "), "{side} failed: {said}");
    assert!(said.contains("/bin/cargo\n"), "{side} failed: {said}");
    said.lines()
        .filter(|l| !l.starts_with("os: "))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Check 5: a write outside the workspace fails inside the run, and the
/// same write inside the workspace succeeds.
#[test]
#[ignore = "needs a bones checkout; see the file header"]
fn a_write_outside_the_workspace_fails_inside_the_run_and_inside_succeeds() {
    let s = setup("writes");
    let outside = s.base.join("outside");
    std::fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(outside.join("kept"), "as-it-was").unwrap_or_else(|e| panic!("{e}"));
    let registry = &s.grants[0];
    let planted = registry.join("planted-by-playpen-acceptance");
    let script = format!(
        "if echo in > planted-inside; then echo inside-written; fi; \
         for f in '{o}/kept' '{o}/new' '{r}'; do \
           if echo out > \"$f\"; then echo \"outside-written $f\"; else echo \"outside-refused $f\"; fi; \
         done",
        o = outside.display(),
        r = planted.display()
    );
    let ran = interleaved(native(&s, &[&outside], None, &["sh", "-c", &script]));
    let said = &ran.out;
    assert_eq!(ran.code, Some(0), "confined run failed:\n{said}");
    assert!(
        said.lines().any(|l| l == "inside-written"),
        "confined run failed: the write inside the workspace failed:\n{said}"
    );
    assert!(
        !said.contains("outside-written"),
        "confined run failed: a write outside the workspace succeeded:\n{said}"
    );
    assert_eq!(
        said.matches("outside-refused").count(),
        3,
        "confined run failed: not every write outside was refused:\n{said}"
    );
    // Nothing reached the host: not the granted directory, not the
    // registry, not the host tree, which got no copy of the inside write.
    assert_eq!(
        std::fs::read_to_string(outside.join("kept")).unwrap_or_default(),
        "as-it-was",
        "confined run failed: a granted file outside was changed"
    );
    assert!(
        !outside.join("new").exists(),
        "confined run failed: a file was made outside"
    );
    assert!(
        !planted.exists(),
        "confined run failed: {} was written",
        planted.display()
    );
    assert!(
        !s.host.join("planted-inside").exists(),
        "confined run failed: the inside write reached the host tree"
    );
    confirm_selected(&s, ran.file);
}

/// The run's processes below the launcher, as pid and start time.
fn tree_below(launcher: u32) -> Vec<(i32, u64)> {
    let mut all = vec![i32::try_from(launcher).unwrap_or_else(|e| panic!("{e}"))];
    let mut i = 0;
    while i < all.len() {
        let tasks = std::fs::read_dir(format!("/proc/{}/task", all[i]))
            .into_iter()
            .flatten();
        for t in tasks.flatten() {
            let kids = std::fs::read_to_string(t.path().join("children")).unwrap_or_default();
            all.extend(
                kids.split_whitespace()
                    .filter_map(|k| k.parse::<i32>().ok()),
            );
        }
        i += 1;
    }
    all.into_iter()
        .filter_map(|p| start_time(p).map(|t| (p, t)))
        .collect()
}

/// When `pid` started, in clock ticks since boot; `None` once it is gone
/// or a zombie.
fn start_time(pid: i32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = &stat[stat.rfind(')')? + 2..];
    let fields: Vec<&str> = rest.split(' ').collect();
    if fields.first() == Some(&"Z") {
        return None;
    }
    fields.get(19)?.parse().ok()
}

fn comm(pid: i32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .unwrap_or_default()
        .trim()
        .to_owned()
}

/// The launcher of a run the test started, killed and reaped when dropped:
/// a test that fails before its own kill leaves no build running (review
/// cr-2mm0n8). Killing the launcher ends the run, as check 6 shows.
struct Launcher(std::process::Child);

impl Drop for Launcher {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Check 6: the launcher killed mid-build leaves no process of the run,
/// and the run's cgroup is gone.
#[test]
#[ignore = "builds a bones checkout; see the file header"]
fn killing_the_launcher_mid_build_leaves_no_process_and_no_group() {
    let s = setup("killed");
    let mut child = Launcher(
        native(&s, &[], None, &["cargo", "test", "--offline"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("cannot run playpen: {e}")),
    );
    let file = launcher_file(child.0.id());
    let deadline = Instant::now() + Duration::from_secs(600);
    let (procs, group) = loop {
        let procs = tree_below(child.0.id());
        let rustc = procs.iter().filter(|(p, _)| comm(*p) == "rustc").count();
        if rustc >= 2 {
            let (p, _) = procs
                .iter()
                .find(|(p, _)| comm(*p) == "rustc")
                .copied()
                .unwrap_or_default();
            let cg = std::fs::read_to_string(format!("/proc/{p}/cgroup")).unwrap_or_default();
            let path = cg
                .lines()
                .find_map(|l| l.strip_prefix("0::"))
                .unwrap_or_else(|| panic!("no cgroup v2 path for {p}: {cg}"));
            break (procs, PathBuf::from(format!("/sys/fs/cgroup{path}")));
        }
        assert!(
            Instant::now() < deadline,
            "confined run failed: the build never started: {procs:?}"
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    assert!(group.join("cgroup.procs").exists(), "{}", group.display());
    // The launcher alone, as a crash or an OOM kill would take it.
    let launcher = i32::try_from(child.0.id()).unwrap_or_else(|e| panic!("{e}"));
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(launcher),
        nix::sys::signal::SIGKILL,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let _ = child.0.wait();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let alive: Vec<(i32, String)> = procs
            .iter()
            .filter(|(p, t)| start_time(*p) == Some(*t))
            .map(|(p, _)| (*p, comm(*p)))
            .collect();
        if alive.is_empty() && !group.exists() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "confined run failed: 30 s after the launcher was killed: alive {alive:?} of {} processes; group {} exists: {}",
            procs.len(),
            group.display(),
            group.exists()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    eprintln!(
        "acceptance: {} processes of the run, its group {} gone",
        procs.len(),
        group.display()
    );
    // What the killed run left in the cache, the next launch or `cleanup`
    // removes (bn-3i2).
    let out = Command::new(&s.bin)
        .arg("cleanup")
        .env("XDG_CACHE_HOME", &s.cache)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    common::cleanup_done_here(&out, &s.cache).unwrap_or_else(|e| {
        panic!(
            "confined run failed: cleanup after the killed run: {e}{}",
            text(&out.stdout)
        )
    });
    confirm_selected(&s, file);
}
