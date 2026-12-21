//! `playpen hostile install-guest --download` (bn-cxk2; plan §14.18,
//! "Downloading the guest images"): the guest kernel and root image are
//! downloaded over HTTPS into a staged directory and installed by the same
//! code as `install-guest DIR`, so only the pinned bytes are installed,
//! whatever the server sends.
//!
//! The server is `tests/hostile_download_server.py`, on the loopback: two
//! HTTPS addresses (127.0.0.1 as `localhost`, and 127.0.0.2, another host)
//! and one plain HTTP port. Its certificate is signed by a CA it makes for
//! this test, which only the playpen the test runs is given
//! (`CURL_CA_BUNDLE`). It serves the real images: from
//! `PLAYPEN_GUEST_IMAGES` (a build's `OUT`, or the release assets), else
//! from the cache a run reads (`$XDG_CACHE_HOME/playpen/guest`). Without
//! them each case fails, unless `PLAYPEN_HOSTILE_NO_IMAGES` is set, which
//! skips them. It needs `openssl` and `/usr/bin/python3`. Each case
//! installs into a cache home of its own under `$TMPDIR` (else the target
//! directory's scratch). `PLAYPEN_BIN` names the executable under test.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

mod common;

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sha2::{Digest as _, Sha256};

const LOCK: &str = include_str!("../packaging/guest/guest.lock");
const IMAGES: [&str; 2] = ["vmlinux", "rootfs.ext4"];
/// How long one download may take before the case fails: far more than a
/// whole download over the loopback takes.
const LIMIT: Duration = Duration::from_secs(180);

/// The lock's `output` line for `name`: its SHA-256 and size.
fn pin(name: &str) -> (String, u64) {
    LOCK.lines()
        .find_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            if w.len() == 4 && w[0] == "output" && w[1] == name {
                Some((w[2].to_owned(), w[3].parse().ok()?))
            } else {
                None
            }
        })
        .unwrap_or_else(|| panic!("the lock pins no SHA-256 and size for {name}"))
}

fn hex_sha256(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn sha256_of(path: &Path) -> String {
    hex_sha256(&std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
}

/// Where the real images are, checked against the lock (digest and size),
/// or `None` when they are absent and the case may be skipped.
fn real_images() -> Option<PathBuf> {
    let dir = std::env::var_os("PLAYPEN_GUEST_IMAGES").map_or_else(
        || {
            std::env::var_os("XDG_CACHE_HOME")
                .map_or_else(
                    || PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".cache"),
                    PathBuf::from,
                )
                .join("playpen/guest")
        },
        PathBuf::from,
    );
    let there = IMAGES.iter().all(|n| dir.join(n).is_file());
    if !there && std::env::var_os("PLAYPEN_HOSTILE_NO_IMAGES").is_some() {
        println!("SKIPPED: no guest images in {}", dir.display());
        return None;
    }
    assert!(
        there,
        "no guest images in {} (build them with packaging/guest/build-guest.sh build DL OUT and set PLAYPEN_GUEST_IMAGES=OUT, or set PLAYPEN_HOSTILE_NO_IMAGES=1 to skip)",
        dir.display()
    );
    for n in IMAGES {
        let (sha, size) = pin(n);
        let path = dir.join(n);
        assert_eq!(
            sha256_of(&path),
            sha,
            "{} is not the pinned image",
            path.display()
        );
        let len = std::fs::metadata(&path).map_or(0, |m| m.len());
        assert_eq!(len, size, "{} is not the pinned size", path.display());
    }
    Some(dir)
}

/// Where the cases make their directories: `$TMPDIR`, else the target
/// directory's scratch. It must be on a durable local filesystem, as the
/// guest image cache must.
fn scratch_root() -> PathBuf {
    std::env::var_os("TMPDIR")
        .filter(|t| !t.is_empty())
        .map_or_else(|| PathBuf::from(env!("CARGO_TARGET_TMPDIR")), PathBuf::from)
}

/// A new 0700 directory under [`scratch_root`], removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let p = scratch_root().join(format!("playpen-hd-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("{e}"));
        Self(p)
    }

    fn cache(&self) -> PathBuf {
        self.0.join("cache")
    }

    fn guest(&self) -> PathBuf {
        self.cache().join("playpen/guest")
    }

    /// The names in `dir` under the cache's `playpen`, sorted.
    fn names(&self, dir: &str) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(self.cache().join(dir)).map_or_else(
            |_| Vec::new(),
            |rd| {
                rd.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            },
        );
        v.sort();
        v
    }

    /// The guest directory's images with their digests.
    fn state(&self) -> Vec<(String, String)> {
        self.names("playpen/guest")
            .into_iter()
            .map(|n| {
                let d = sha256_of(&self.guest().join(&n));
                (n, d)
            })
            .collect()
    }

    /// No download directory is left in the cache's `playpen` directory.
    fn no_download_left(&self) {
        let left: Vec<String> = self
            .names("playpen")
            .into_iter()
            .filter(|n| n.starts_with(".guest-download-"))
            .collect();
        assert!(left.is_empty(), "left in the cache: {left:?}");
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The test's release server and what it logged.
struct Server {
    child: Child,
    stdin: Option<ChildStdin>,
    /// HTTPS on 127.0.0.1 (reached as `localhost`).
    a: u16,
    /// HTTPS on 127.0.0.2: another host.
    b: u16,
    /// Plain HTTP on 127.0.0.1.
    h: u16,
    ca: PathBuf,
    log: Arc<Mutex<Vec<String>>>,
    _dir: Scratch,
}

impl Server {
    /// Starts a server for the case named `case`, in a directory of its
    /// own (the cases run in parallel).
    fn start(images: &Path, case: &str) -> Self {
        let dir = Scratch::new(&format!("server-{case}"));
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/hostile_download_server.py");
        let mut child = Command::new("/usr/bin/python3")
            .arg("-I")
            .arg(&script)
            .arg(&dir.0)
            .arg(images)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap_or_else(|e| panic!("/usr/bin/python3: {e}"));
        let mut out = BufReader::new(child.stdout.take().unwrap_or_else(|| panic!("no stdout")));
        let mut ready = String::new();
        out.read_line(&mut ready)
            .unwrap_or_else(|e| panic!("the server: {e}"));
        let w: Vec<&str> = ready.split_whitespace().collect();
        assert!(
            w.len() == 5 && w[0] == "READY",
            "the server did not start: {ready:?}"
        );
        let port = |s: &str| s.parse().unwrap_or_else(|e| panic!("{s}: {e}"));
        let log = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&log);
        std::thread::spawn(move || {
            for line in out.lines().map_while(Result::ok) {
                println!("server: {line}");
                if let Ok(mut l) = sink.lock() {
                    l.push(line);
                }
            }
        });
        Self {
            stdin: child.stdin.take(),
            a: port(w[1]),
            b: port(w[2]),
            h: port(w[3]),
            ca: PathBuf::from(w[4]),
            child,
            log,
            _dir: dir,
        }
    }

    /// The base URL of `mode` on the first HTTPS address.
    fn base(&self, mode: &str) -> String {
        format!("https://localhost:{}/{mode}", self.a)
    }

    /// The requests logged so far (`REQ LISTENER HOST PATH STATUS SENT
    /// END`), after a moment for the last lines to come.
    fn requests(&self) -> Vec<String> {
        std::thread::sleep(Duration::from_millis(300));
        self.log.lock().map_or_else(|_| Vec::new(), |l| l.clone())
    }

    fn clear(&self) {
        if let Ok(mut l) = self.log.lock() {
            l.clear();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(mut s) = self.stdin.take() {
            let _ = s.flush();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// What a `playpen` run gave.
struct Ran {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    took: Duration,
}

impl Ran {
    fn show(&self) -> String {
        format!(
            "exit {:?} after {:?}\nstdout: {}\nstderr: {}",
            self.code, self.took, self.stdout, self.stderr
        )
    }

    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|e| panic!("{e}: {}", self.show()))
    }

    /// The message of the JSON error on standard error's last line.
    fn error(&self) -> String {
        let last = self.stderr.lines().last().unwrap_or_default();
        let v: serde_json::Value =
            serde_json::from_str(last).unwrap_or_else(|e| panic!("{e}: {}", self.show()));
        v["error"]["message"]
            .as_str()
            .unwrap_or_else(|| panic!("no error message: {}", self.show()))
            .to_owned()
    }
}

/// `playpen --format json hostile install-guest --download --url BASE`
/// with `t`'s cache home, the test's CA and no proxy, in a session of its
/// own (so `curl` goes with it), killed after [`LIMIT`].
fn download(t: &Scratch, server: &Server, base: &str) -> Ran {
    let n = std::fs::read_dir(&t.0).map_or(0, Iterator::count);
    let out = t.0.join(format!("out-{n}"));
    std::fs::create_dir_all(&out).unwrap_or_else(|e| panic!("{e}"));
    let file = |n: &str| {
        std::fs::File::create(out.join(n)).unwrap_or_else(|e| panic!("{}: {e}", out.display()))
    };
    let mut cmd = Command::new(common::bin());
    cmd.args([
        "--format",
        "json",
        "hostile",
        "install-guest",
        "--download",
        "--url",
        base,
    ])
    .env("XDG_CACHE_HOME", t.cache())
    .env("CURL_CA_BUNDLE", &server.ca)
    .env("NO_PROXY", "*")
    .env_remove("http_proxy")
    .env_remove("https_proxy")
    .env_remove("HTTPS_PROXY")
    .env_remove("ALL_PROXY")
    .env_remove("all_proxy")
    .stdin(Stdio::null())
    .stdout(file("stdout"))
    .stderr(file("stderr"));
    let start = Instant::now();
    let mut g = common::Guard::spawn(&mut cmd).unwrap_or_else(|e| panic!("{}: {e}", common::bin()));
    let status = loop {
        if let Some(s) = g.try_wait().unwrap_or_else(|e| panic!("{e}")) {
            break s;
        }
        assert!(
            start.elapsed() < LIMIT,
            "the download of {base} did not end within {LIMIT:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let read = |n: &str| std::fs::read_to_string(out.join(n)).unwrap_or_default();
    let ran = Ran {
        code: status.code(),
        stdout: read("stdout"),
        stderr: read("stderr"),
        took: start.elapsed(),
    };
    println!("{base}: {}", ran.show());
    ran
}

/// The image `name` of `images` with the byte the server's `tamper`
/// changes changed: its SHA-256.
fn tampered(images: &Path, name: &str) -> String {
    let mut b = std::fs::read(images.join(name)).unwrap_or_else(|e| panic!("{e}"));
    let at = b.len() / 2;
    b[at] ^= 1;
    hex_sha256(&b)
}

/// The pinned images in `t`'s guest directory, as `install-guest` makes
/// them, and no download left.
fn installed(t: &Scratch) {
    let want: Vec<(String, String)> = ["rootfs.ext4", "vmlinux"]
        .iter()
        .map(|n| ((*n).to_owned(), pin(n).0))
        .collect();
    assert_eq!(t.state(), want);
    for n in IMAGES {
        let mode = std::fs::metadata(t.guest().join(n))
            .unwrap_or_else(|e| panic!("{e}"))
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o444, "{n}");
    }
    t.no_download_left();
}

/// A download refused or failed with `code`, a message holding each of
/// `says`, and the cache left as `before` with no download in it.
fn nothing_installed(
    t: &Scratch,
    ran: &Ran,
    code: i32,
    says: &[&str],
    before: &[(String, String)],
) {
    assert_eq!(ran.code, Some(code), "{}", ran.show());
    let msg = ran.error();
    for s in says {
        assert!(msg.contains(s), "{s:?} not in {msg:?}");
    }
    assert_eq!(t.state(), before, "the cache changed: {}", ran.show());
    t.no_download_left();
}

/// A fresh cache home gets the pinned images from a release with one
/// command: both are downloaded from the server, installed as
/// `install-guest DIR` installs them, and the download's own directory is
/// gone.
#[test]
fn a_fresh_cache_home_downloads_and_installs_the_pinned_images() {
    let Some(images) = real_images() else { return };
    let server = Server::start(&images, "fresh");
    let t = Scratch::new("fresh");
    let ran = download(&t, &server, &server.base("good"));
    assert_eq!(ran.code, Some(0), "{}", ran.show());
    let out = ran.json();
    assert_eq!(out["source"], server.base("good"), "{out}");
    for (i, name) in IMAGES.iter().enumerate() {
        assert_eq!(out["images"][i]["name"], *name, "{out}");
        assert_eq!(out["images"][i]["sha256"], pin(name).0.as_str(), "{out}");
        assert_eq!(
            out["images"][i]["path"],
            t.guest().join(name).display().to_string(),
            "{out}"
        );
    }
    installed(&t);
    let got: Vec<String> = server
        .requests()
        .iter()
        .map(|l| {
            l.split_whitespace()
                .skip(1)
                .take(6)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect();
    let (_, kernel) = pin("vmlinux");
    let (_, root) = pin("rootfs.ext4");
    assert_eq!(
        got,
        vec![
            format!("A localhost:{} /good/vmlinux 200 {kernel} done", server.a),
            format!("A localhost:{} /good/rootfs.ext4 200 {root} done", server.a),
        ]
    );
}

/// A download with one byte changed installs nothing: the install's pin
/// check refuses it, naming both digests, and the cache keeps the images
/// it had. A changed root image beside the right kernel installs neither.
#[test]
fn a_tampered_download_installs_nothing() {
    let Some(images) = real_images() else { return };
    let server = Server::start(&images, "tamper");
    let t = Scratch::new("tamper");
    let first = download(&t, &server, &server.base("tamper"));
    nothing_installed(
        &t,
        &first,
        2,
        &[
            "vmlinux",
            &pin("vmlinux").0,
            &tampered(&images, "vmlinux"),
            "nothing was installed",
        ],
        &[],
    );
    assert_eq!(download(&t, &server, &server.base("good")).code, Some(0));
    let before = t.state();
    let ran = download(&t, &server, &server.base("tamper-rootfs"));
    nothing_installed(
        &t,
        &ran,
        2,
        &[
            "rootfs.ext4",
            &pin("rootfs.ext4").0,
            &tampered(&images, "rootfs.ext4"),
        ],
        &before,
    );
}

/// A download cut short installs nothing: a connection that closes before
/// the length it announced is a failed transfer (exit 1), and a whole
/// response shorter than the pin is refused, naming both sizes (exit 2).
#[test]
fn a_truncated_download_installs_nothing() {
    let Some(images) = real_images() else { return };
    let server = Server::start(&images, "short");
    let t = Scratch::new("short");
    let (_, size) = pin("vmlinux");
    let short = download(&t, &server, &server.base("short"));
    let url = format!("{}/vmlinux", server.base("short"));
    nothing_installed(&t, &short, 1, &[&url, "failed"], &[]);
    let cut = download(&t, &server, &server.base("cut"));
    let url = format!("{}/vmlinux", server.base("cut"));
    let gave = format!("gave {} bytes", size / 2);
    let pins = format!("at {size} bytes");
    nothing_installed(&t, &cut, 2, &[&url, &gave, &pins], &[]);
}

/// A redirect to another host is followed over HTTPS and the pins decide:
/// the pinned bytes from 127.0.0.2 install, other bytes from there install
/// nothing, and a redirect to plain HTTP is refused before any byte, the
/// HTTP port never asked.
#[test]
fn a_redirect_to_another_host_is_followed_and_the_pins_decide() {
    let Some(images) = real_images() else { return };
    let server = Server::start(&images, "redirect");
    let t = Scratch::new("redirect");
    let other = download(&t, &server, &server.base("redirect-other-tamper"));
    nothing_installed(
        &t,
        &other,
        2,
        &[&pin("vmlinux").0, &tampered(&images, "vmlinux")],
        &[],
    );
    let reqs = server.requests();
    let b = format!("B 127.0.0.2:{} /tamper/vmlinux 200", server.b);
    assert!(reqs.iter().any(|l| l.contains(&b)), "{reqs:#?}");
    server.clear();
    let http = download(&t, &server, &server.base("redirect-http"));
    let url = format!("{}/vmlinux", server.base("redirect-http"));
    nothing_installed(&t, &http, 1, &[&url, "failed"], &[]);
    let reqs = server.requests();
    assert!(
        !reqs.iter().any(|l| l.starts_with("REQ H ")),
        "the plain HTTP port was asked: {reqs:#?}"
    );
    server.clear();
    let good = download(&t, &server, &server.base("redirect-other"));
    assert_eq!(good.code, Some(0), "{}", good.show());
    installed(&t);
    let reqs = server.requests();
    for name in IMAGES {
        let b = format!("B 127.0.0.2:{} /good/{name} 200", server.b);
        assert!(reqs.iter().any(|l| l.contains(&b)), "{reqs:#?}");
    }
}

/// A body larger than the pinned size is refused once it passes the pin
/// plus one byte, however long the server would go on: a body with no
/// length that never ends, and one that announces more than the pin. The
/// command ends at once, installs nothing, and the server saw the client
/// go away after well under twice the pinned size.
#[test]
fn a_download_larger_than_its_pin_is_cut_there_and_installs_nothing() {
    let Some(images) = real_images() else { return };
    let server = Server::start(&images, "endless");
    let t = Scratch::new("endless");
    let (_, size) = pin("vmlinux");
    let over = format!("larger than {size} bytes");
    let endless = download(&t, &server, &server.base("endless"));
    nothing_installed(
        &t,
        &endless,
        2,
        &["vmlinux", &over, "nothing was installed"],
        &[],
    );
    assert!(endless.took < Duration::from_secs(60), "{}", endless.show());
    let reqs = server.requests();
    let line = reqs
        .iter()
        .find(|l| l.contains("/endless/vmlinux"))
        .unwrap_or_else(|| panic!("no request for the endless body: {reqs:#?}"));
    let w: Vec<&str> = line.split_whitespace().collect();
    // REQ LISTENER HOST PATH STATUS SENT END
    let sent: u64 = w.get(5).and_then(|n| n.parse().ok()).unwrap_or(u64::MAX);
    let end = w.get(6).copied().unwrap_or("done");
    assert!(
        sent > size && sent < 2 * size && end != "done",
        "the server sent {sent} bytes and ended {end:?}: {line}"
    );
    let big = download(&t, &server, &server.base("big"));
    nothing_installed(&t, &big, 2, &["vmlinux", &over], &[]);
}

/// A base is one URL, never a pattern of several: `curl` gets
/// `--globoff`, so `https://127.0.0.[1-2]:PORT/good`, which without it
/// asks both 127.0.0.1 and 127.0.0.2 (they share the port), asks
/// neither, and installs nothing (bn-cxk2 review).
#[test]
fn a_url_is_never_expanded_into_several() {
    let Some(images) = real_images() else { return };
    let server = Server::start(&images, "glob");
    assert_eq!(server.a, server.b, "A and B must share a port");
    let t = Scratch::new("glob");
    let base = format!("https://127.0.0.[1-2]:{}/good", server.a);
    let ran = download(&t, &server, &base);
    let url = format!("{base}/vmlinux");
    nothing_installed(&t, &ran, 1, &[&url, "failed"], &[]);
    assert_eq!(server.requests(), Vec::<String>::new(), "{}", ran.show());
}

/// A URL that is not HTTPS is refused before anything is asked or made.
#[test]
fn a_url_that_is_not_https_is_refused_before_anything() {
    let Some(images) = real_images() else { return };
    let server = Server::start(&images, "nothttps");
    let t = Scratch::new("nothttps");
    let base = format!("http://127.0.0.1:{}/good", server.h);
    let ran = download(&t, &server, &base);
    assert_eq!(ran.code, Some(2), "{}", ran.show());
    assert!(
        ran.error().contains("is not an https:// URL"),
        "{}",
        ran.show()
    );
    assert_eq!(server.requests(), Vec::<String>::new());
    assert!(!t.cache().exists(), "a refused download made the cache");
}

/// A base with a user name and password is refused before anything is
/// asked, and the password is printed nowhere (bn-cxk2 review, F4).
#[test]
fn a_url_with_a_user_name_or_password_is_refused_and_not_printed() {
    let Some(images) = real_images() else { return };
    let server = Server::start(&images, "userinfo");
    let t = Scratch::new("userinfo");
    let base = format!("https://someone:hunter2secret@localhost:{}/good", server.a);
    let ran = download(&t, &server, &base);
    assert_eq!(ran.code, Some(2), "{}", ran.show());
    assert!(
        ran.error().contains("user name or password"),
        "{}",
        ran.show()
    );
    assert!(
        !ran.stdout.contains("hunter2secret") && !ran.stderr.contains("hunter2secret"),
        "the password was printed: {}",
        ran.show()
    );
    assert_eq!(server.requests(), Vec::<String>::new());
    assert!(!t.cache().exists(), "a refused download made the cache");
}

/// A server that stops sending ends the download within `curl`'s stall
/// limit (30 s under 1 KiB/s), not its hour for a whole transfer: a failed
/// transfer that installs nothing and leaves no directory (bn-cxk2 review,
/// F6).
#[test]
fn a_stalled_server_ends_the_download_early_and_installs_nothing() {
    let Some(images) = real_images() else { return };
    let server = Server::start(&images, "stall");
    let t = Scratch::new("stall");
    let ran = download(&t, &server, &server.base("stall"));
    let url = format!("{}/vmlinux", server.base("stall"));
    nothing_installed(&t, &ran, 1, &[&url, "failed"], &[]);
    // A failed download's advice names the other way: build and install
    // from a directory, which needs no release (F7).
    let last = ran.stderr.lines().last().unwrap_or_default();
    let v: serde_json::Value =
        serde_json::from_str(last).unwrap_or_else(|e| panic!("{e}: {}", ran.show()));
    assert!(
        v["advice"][0].as_str().is_some_and(
            |a| a.contains("build-guest.sh build DL OUT") && a.contains("install-guest OUT")
        ),
        "{}",
        ran.show()
    );
    assert!(
        ran.took >= Duration::from_secs(25) && ran.took < Duration::from_secs(90),
        "{}",
        ran.show()
    );
}

/// A playpen killed during a download takes its `curl` with it
/// (`PR_SET_PDEATHSIG`), even while the server holds the connection open.
/// It leaves its staged directory, which the next download removes before
/// it installs (bn-cxk2 review, F5).
#[test]
fn a_killed_download_leaves_no_curl_and_the_next_download_cleans_up() {
    let Some(images) = real_images() else { return };
    let server = Server::start(&images, "killed");
    let t = Scratch::new("killed");
    let base = server.base("stall");
    // Only curl's command line holds an image's URL; playpen's holds the base.
    let token = format!("{base}/vmlinux");
    let mut cmd = Command::new(common::bin());
    cmd.args([
        "--format",
        "json",
        "hostile",
        "install-guest",
        "--download",
        "--url",
        &base,
    ])
    .env("XDG_CACHE_HOME", t.cache())
    .env("CURL_CA_BUNDLE", &server.ca)
    .env("NO_PROXY", "*")
    .env_remove("http_proxy")
    .env_remove("https_proxy")
    .env_remove("HTTPS_PROXY")
    .env_remove("ALL_PROXY")
    .env_remove("all_proxy")
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::inherit());
    let mut g = common::Guard::spawn(&mut cmd).unwrap_or_else(|e| panic!("{}: {e}", common::bin()));
    // Wait for curl to run and the first bytes to reach the staged file.
    let staged_bytes = || {
        t.names("playpen")
            .iter()
            .filter(|n| n.starts_with(".guest-download-"))
            .map(|n| {
                std::fs::metadata(t.cache().join("playpen").join(n).join("vmlinux"))
                    .map_or(0, |m| m.len())
            })
            .sum::<u64>()
    };
    let start = Instant::now();
    while common::processes_with(&token).is_empty() || staged_bytes() == 0 {
        assert!(
            g.try_wait().unwrap_or_else(|e| panic!("{e}")).is_none(),
            "playpen ended before the transfer began"
        );
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "no transfer began"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let curl = common::processes_with(&token);
    g.kill().unwrap_or_else(|e| panic!("{e}"));
    let _ = g.wait();
    // Checked before the guard's drop, which would kill the session anyway.
    common::assert_none_left(&token);
    println!("curl {curl:?} ended with playpen");
    let left: Vec<String> = t
        .names("playpen")
        .into_iter()
        .filter(|n| n.starts_with(".guest-download-"))
        .collect();
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(
        t.state(),
        Vec::new(),
        "the killed download installed something"
    );
    drop(g);
    let next = download(&t, &server, &server.base("good"));
    assert_eq!(next.code, Some(0), "{}", next.show());
    assert!(
        next.stderr.contains(&format!(
            "removed {}",
            t.cache().join("playpen").join(&left[0]).display()
        )),
        "{}",
        next.show()
    );
    installed(&t);
}
