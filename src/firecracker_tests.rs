//! Tests of the pinned-release fetch and lookup. No network: every archive
//! is built here, and the pins come from `Pin::for_test`.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use super::*;

/// A directory under `/var/tmp` (a durable filesystem here), removed on
/// drop. Made 0700 so that it may be a cache home.
struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        let p = Path::new("/var/tmp").join(format!("playpen-fc-{name}-{}", std::process::id()));
        if p.exists() {
            make_writable(&p);
            let _ = std::fs::remove_dir_all(&p);
        }
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&p)
            .unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        Self(p)
    }

    fn cache(&self) -> Cache {
        Cache::at(self.0.join("cache"))
    }

    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, bytes).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        p
    }
}

/// Gives the owner write on every directory below `p`, so it can be removed.
fn make_writable(p: &Path) {
    if let Ok(m) = std::fs::symlink_metadata(p)
        && m.is_dir()
    {
        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700));
        if let Ok(rd) = std::fs::read_dir(p) {
            for e in rd.flatten() {
                make_writable(&e.path());
            }
        }
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        make_writable(&self.0);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn message(r: &Result<Verified, Error>) -> String {
    r.as_ref()
        .err()
        .map_or_else(String::new, ToString::to_string)
}

fn parent(p: &Path) -> PathBuf {
    p.parent().map_or_else(PathBuf::new, Path::to_path_buf)
}

fn sha(b: &[u8]) -> Sha256Digest {
    Sha256::digest(b).into()
}

/// One tar entry: a name, a type flag, data, and a link target.
struct Member {
    name: String,
    kind: u8,
    data: Vec<u8>,
    link: String,
}

fn file(name: &str, data: &[u8]) -> Member {
    Member {
        name: name.into(),
        kind: b'0',
        data: data.to_vec(),
        link: String::new(),
    }
}

fn special(name: &str, kind: u8, link: &str) -> Member {
    Member {
        name: name.into(),
        kind,
        data: Vec::new(),
        link: link.into(),
    }
}

fn put(h: &mut [u8], at: usize, s: &[u8]) {
    h[at..at + s.len()].copy_from_slice(s);
}

/// A ustar header; names over 100 bytes are not needed here.
fn header(name: &str, kind: u8, size: u64, link: &str) -> [u8; 512] {
    let mut h = [0u8; 512];
    put(&mut h, 0, name.as_bytes());
    put(&mut h, 100, b"0000755\0");
    put(&mut h, 108, b"0000000\0");
    put(&mut h, 116, b"0000000\0");
    put(&mut h, 124, format!("{size:011o}\0").as_bytes());
    put(&mut h, 136, b"00000000000\0");
    put(&mut h, 148, b"        ");
    h[156] = kind;
    put(&mut h, 157, link.as_bytes());
    put(&mut h, 257, b"ustar\0");
    put(&mut h, 263, b"00");
    let sum: u64 = h.iter().map(|&b| u64::from(b)).sum();
    put(&mut h, 148, format!("{sum:06o}\0 ").as_bytes());
    h
}

fn tar(members: &[Member]) -> Vec<u8> {
    let mut out = Vec::new();
    for m in members {
        out.extend_from_slice(&header(&m.name, m.kind, m.data.len() as u64, &m.link));
        out.extend_from_slice(&m.data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

fn gzip(b: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(b).unwrap_or_else(|e| panic!("{e}"));
    e.finish().unwrap_or_else(|e| panic!("{e}"))
}

const BIN: &[u8] = b"\x7fELF a stand-in for the firecracker binary";
const JAILER: &[u8] = b"\x7fELF a stand-in for the jailer";

/// `SHA256SUMS` for these (name, data) pairs.
fn sums(files: &[(&str, &[u8])]) -> Vec<u8> {
    use std::fmt::Write as _;
    files
        .iter()
        .fold(String::new(), |mut s, (n, d)| {
            let _ = writeln!(s, "{}  {n}", hex(&sha(d)));
            s
        })
        .into_bytes()
}

/// A release like the real one: the directory, the binary, another member,
/// and `SHA256SUMS` over both, with `listed` (the bytes `SHA256SUMS` is made
/// from) apart from what the archive holds.
fn release_with(binary: &[u8], jailer: &[u8], listed: (&[u8], &[u8])) -> Vec<u8> {
    gzip(&tar(&[
        special("release-test/", b'5', ""),
        file("release-test/firecracker-test", binary),
        file("release-test/jailer-test", jailer),
        file(
            "release-test/SHA256SUMS",
            &sums(&[("firecracker-test", listed.0), ("jailer-test", listed.1)]),
        ),
    ]))
}

fn release(binary: &[u8], jailer: &[u8]) -> Vec<u8> {
    release_with(binary, jailer, (binary, jailer))
}

fn pin_for(tgz: &[u8]) -> Pin {
    Pin::for_test(sha(tgz), sha(BIN))
}

fn mismatch(r: Result<Verified, Error>) -> (String, Sha256Digest, Sha256Digest, &'static str) {
    match r {
        Err(Error::Mismatch {
            file,
            expected,
            actual,
            expected_from,
        }) => (file, expected, actual, expected_from),
        other => panic!("expected a digest mismatch, got {other:?}"),
    }
}

fn refused(r: Result<impl std::fmt::Debug, Error>) -> String {
    match r {
        Err(Error::Refused(m)) => m,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// Acceptance: fetch, then lookup returns the binary; its hash equals the pin.
#[test]
fn fetch_then_lookup_returns_the_pinned_binary() {
    let t = TestDir::new("positive");
    let tgz = release(BIN, JAILER);
    let tarball = t.file("release.tgz", &tgz);
    let pin = pin_for(&tgz);
    let cache = t.cache();
    let fetched = fetch(&pin, &cache, Source::Tarball(&tarball)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(fetched.path(), cache.binary_path(&pin));
    let v = lookup(&pin, &cache).unwrap_or_else(|e| panic!("{e}"));
    let bytes = std::fs::read(v.path()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(bytes, BIN);
    assert_eq!(sha(&bytes), *pin.binary_sha256());
    assert_eq!(v.sha256(), pin.binary_sha256());
    let mut from_fd = Vec::new();
    v.into_file()
        .read_to_end(&mut from_fd)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        from_fd, BIN,
        "the returned file is the hashed binary, at offset 0"
    );
    println!(
        "fetched and looked up {} sha256 {}",
        fetched.path().display(),
        hex(&sha(&bytes))
    );
    // The two directories of its own are 0700; the binary is 0500; the
    // work directory and the partial file are gone.
    let ver = parent(&cache.binary_path(&pin));
    for d in [ver.clone(), parent(&ver)] {
        let m = std::fs::symlink_metadata(&d).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(m.mode() & 0o7777, 0o700, "{}", d.display());
    }
    let m = std::fs::symlink_metadata(v_path(&cache, &pin)).unwrap_or_else(|e| panic!("{e}"));
    assert!(m.file_type().is_file());
    assert_eq!(m.mode() & 0o7777, 0o500);
    let left: Vec<_> = std::fs::read_dir(&ver)
        .unwrap_or_else(|e| panic!("{e}"))
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert_eq!(
        left,
        ["firecracker"],
        "only the binary stays in {}",
        ver.display()
    );
}

fn v_path(cache: &Cache, pin: &Pin) -> PathBuf {
    cache.binary_path(pin)
}

/// Plant: the tarball with one byte changed is refused, naming the file.
#[test]
fn a_tarball_with_one_byte_changed_is_refused() {
    let t = TestDir::new("byte");
    let tgz = release(BIN, JAILER);
    let pin = pin_for(&tgz);
    let mut bad = tgz.clone();
    let at = bad.len() / 2;
    bad[at] ^= 1;
    let tarball = t.file("release.tgz", &bad);
    let r = fetch(&pin, &t.cache(), Source::Tarball(&tarball));
    let msg = message(&r);
    let (file, expected, actual, from) = mismatch(r);
    println!("refused: {msg}");
    assert_eq!(file, tarball.display().to_string());
    assert_eq!((expected, actual, from), (sha(&tgz), sha(&bad), "the pin"));
    assert!(msg.contains(&hex(&sha(&tgz))) && msg.contains(&hex(&sha(&bad))));
    assert!(
        !t.cache().binary_path(&pin).exists(),
        "nothing is installed"
    );
}

/// Plant: a member changed with `SHA256SUMS` made again to match is refused
/// by the tarball's pin, naming the tarball.
#[test]
fn a_member_changed_with_sums_regenerated_is_refused() {
    let t = TestDir::new("regen");
    let good = release(BIN, JAILER);
    let pin = pin_for(&good);
    let evil_bin = b"\x7fELF an attacker's firecracker";
    let bad = release(evil_bin, JAILER);
    let tarball = t.file("release.tgz", &bad);
    let r = fetch(&pin, &t.cache(), Source::Tarball(&tarball));
    let msg = message(&r);
    println!("refused: {msg}");
    let (file, _, actual, from) = mismatch(r);
    assert_eq!(
        (file.as_str(), actual, from),
        (tarball.display().to_string().as_str(), sha(&bad), "the pin")
    );
    assert!(!t.cache().binary_path(&pin).exists());
}

/// The same archive under a tarball pin that matches it: the binary's own
/// pin still refuses it, naming the member.
#[test]
fn a_binary_changed_with_sums_regenerated_fails_the_binary_pin() {
    let t = TestDir::new("binpin");
    let evil_bin: &[u8] = b"\x7fELF an attacker's firecracker";
    let bad = release(evil_bin, JAILER);
    let pin = Pin::for_test(sha(&bad), sha(BIN));
    let tarball = t.file("release.tgz", &bad);
    let r = fetch(&pin, &t.cache(), Source::Tarball(&tarball));
    let msg = message(&r);
    println!("refused: {msg}");
    let (file, expected, actual, from) = mismatch(r);
    assert_eq!(
        file,
        format!(
            "{}: member release-test/firecracker-test",
            tarball.display()
        )
    );
    assert_eq!(
        (expected, actual, from),
        (sha(BIN), sha(evil_bin), "the pin")
    );
    assert!(!t.cache().binary_path(&pin).exists());
}

/// A member that differs from `SHA256SUMS` (under a tarball pin that matches
/// the archive) is refused, naming the member and both digests.
#[test]
fn a_member_that_differs_from_sums_is_refused() {
    let t = TestDir::new("sums");
    let bad = release_with(BIN, b"a changed jailer", (BIN, JAILER));
    let pin = Pin::for_test(sha(&bad), sha(BIN));
    let tarball = t.file("release.tgz", &bad);
    let r = fetch(&pin, &t.cache(), Source::Tarball(&tarball));
    let msg = message(&r);
    println!("refused: {msg}");
    let (file, expected, actual, from) = mismatch(r);
    assert_eq!(
        file,
        format!("{}: member release-test/jailer-test", tarball.display())
    );
    assert_eq!(
        (expected, actual, from),
        (sha(JAILER), sha(b"a changed jailer"), "SHA256SUMS")
    );
    assert!(!t.cache().binary_path(&pin).exists());
}

/// Plant: the cached binary changed after the fetch is refused by the
/// lookup, naming the file and both digests.
#[test]
fn a_cached_binary_changed_after_fetch_is_refused() {
    let t = TestDir::new("cached");
    let tgz = release(BIN, JAILER);
    let tarball = t.file("release.tgz", &tgz);
    let pin = pin_for(&tgz);
    let cache = t.cache();
    fetch(&pin, &cache, Source::Tarball(&tarball)).unwrap_or_else(|e| panic!("{e}"));
    let path = cache.binary_path(&pin);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|e| panic!("{e}"));
    let mut changed = BIN.to_vec();
    changed[5] ^= 0x20;
    std::fs::write(&path, &changed).unwrap_or_else(|e| panic!("{e}"));
    let r = lookup(&pin, &cache);
    let msg = message(&r);
    println!("refused: {msg}");
    let (file, expected, actual, from) = mismatch(r);
    assert_eq!(file, path.display().to_string());
    assert_eq!(
        (expected, actual, from),
        (sha(BIN), sha(&changed), "the pin")
    );
    assert!(msg.contains(&path.display().to_string()));
    assert!(msg.contains(&hex(&sha(BIN))) && msg.contains(&hex(&sha(&changed))));
}

#[test]
fn lookup_before_fetch_says_to_fetch() {
    let t = TestDir::new("unfetched");
    let pin = Pin::for_test(sha(b""), sha(BIN));
    let m = refused(lookup(&pin, &t.cache()));
    assert!(m.contains("playpen hostile fetch"), "{m}");
}

/// Unpacks `members` under a tarball pin that matches them (as a wrong pin
/// would) and returns the refusal.
fn unpack_refusal(name: &str, members: &[Member]) -> String {
    let t = TestDir::new(name);
    let tgz = gzip(&tar(members));
    let tarball = t.file("release.tgz", &tgz);
    let pin = Pin::for_test(sha(&tgz), sha(BIN));
    let r = fetch(&pin, &t.cache(), Source::Tarball(&tarball));
    assert!(
        !t.cache().binary_path(&pin).exists(),
        "nothing is installed"
    );
    let m = refused(r);
    println!("refused: {m}");
    assert!(
        m.starts_with(&tarball.display().to_string()),
        "names the archive: {m}"
    );
    m
}

/// A well-formed release, then `extra`.
fn with(extra: Member) -> Vec<Member> {
    vec![
        file("release-test/firecracker-test", BIN),
        file(
            "release-test/SHA256SUMS",
            &sums(&[("firecracker-test", BIN)]),
        ),
        extra,
    ]
}

#[test]
fn hostile_archive_entries_are_refused() {
    let cases: Vec<(&str, Vec<Member>, &str)> = vec![
        ("abs", with(file("/etc/passwd", b"x")), "an absolute name"),
        (
            "dotdot",
            with(file("release-test/../evil", b"x")),
            "a .. component",
        ),
        (
            "dot",
            with(file("release-test/./x", b"x")),
            "an empty or . component",
        ),
        (
            "symlink",
            with(special("release-test/link", b'2', "/etc/shadow")),
            "a symbolic link",
        ),
        (
            "hardlink",
            with(special("release-test/hard", b'1', "/etc/shadow")),
            "a hard link",
        ),
        (
            "chardev",
            with(special("release-test/null", b'3', "")),
            "a device",
        ),
        (
            "blockdev",
            with(special("release-test/sda", b'4', "")),
            "a device",
        ),
        (
            "fifo",
            with(special("release-test/fifo", b'6', "")),
            "a FIFO",
        ),
        (
            "pax",
            with(special("release-test/pax", b'x', "")),
            "ends with a pax extended header",
        ),
        (
            "paxglobal",
            with(special("release-test/g", b'g', "")),
            "a pax global header",
        ),
        (
            "longname",
            with(special("././@LongLink", b'L', "")),
            "a GNU long name header",
        ),
        (
            "outside",
            with(file("other/x", b"x")),
            "outside the release directory",
        ),
        (
            "dup",
            with(file("release-test/firecracker-test", BIN)),
            "twice",
        ),
        (
            "unlisted",
            with(file("release-test/extra", b"x")),
            "is not listed in SHA256SUMS",
        ),
    ];
    for (name, members, want) in cases {
        let m = unpack_refusal(name, &members);
        assert!(m.contains(want), "{name}: {m}");
    }
}

#[test]
fn sums_listing_a_missing_member_or_no_binary_is_refused() {
    let m = unpack_refusal(
        "missing",
        &[
            file("release-test/firecracker-test", BIN),
            file(
                "release-test/SHA256SUMS",
                &sums(&[("firecracker-test", BIN), ("gone", b"x")]),
            ),
        ],
    );
    assert!(
        m.contains("lists \"gone\", which the archive does not hold"),
        "{m}"
    );
    let m = unpack_refusal(
        "nobin",
        &[
            file("release-test/jailer-test", JAILER),
            file("release-test/SHA256SUMS", &sums(&[("jailer-test", JAILER)])),
        ],
    );
    assert!(m.contains("has no release-test/firecracker-test"), "{m}");
    let m = unpack_refusal("nosums", &[file("release-test/firecracker-test", BIN)]);
    assert!(m.contains("has no release-test/SHA256SUMS"), "{m}");
}

#[test]
fn oversized_members_and_bad_headers_are_refused() {
    // A size field past the cap is refused from the header, before any
    // data is read (the archive holds none).
    let mut t = tar(&[file("release-test/jailer-test", b"")]);
    let h = header("release-test/jailer-test", b'0', MAX_MEMBER + 1, "");
    t[..512].copy_from_slice(&h);
    let tgz = gzip(&t);
    let dir = TestDir::new("big");
    let tarball = dir.file("release.tgz", &tgz);
    let pin = Pin::for_test(sha(&tgz), sha(BIN));
    let m = refused(fetch(&pin, &dir.cache(), Source::Tarball(&tarball)));
    println!("refused: {m}");
    assert!(
        m.contains(&format!(
            "of {} bytes, more than {MAX_MEMBER}",
            MAX_MEMBER + 1
        )),
        "{m}"
    );

    // A header whose checksum does not add up.
    let mut t = tar(&with(file("release-test/x", b"x")));
    t[0] ^= 1;
    let tgz = gzip(&t);
    let tarball = dir.file("bad-sum.tgz", &tgz);
    let pin = Pin::for_test(sha(&tgz), sha(BIN));
    let m = refused(fetch(&pin, &dir.cache(), Source::Tarball(&tarball)));
    println!("refused: {m}");
    assert!(m.contains("a header whose checksum is"), "{m}");

    // Not gzip at all.
    let tarball = dir.file("plain.tar", b"not gzip");
    let pin = Pin::for_test(sha(b"not gzip"), sha(BIN));
    let m = refused(fetch(&pin, &dir.cache(), Source::Tarball(&tarball)));
    assert!(m.contains("not a gzip'd tar archive"), "{m}");
}

#[test]
fn the_unpacked_size_is_capped() {
    let mut r = Capped {
        inner: &[0u8; 100][..],
        left: 64,
    };
    let e = io::copy(&mut r, &mut io::sink())
        .err()
        .map(|e| e.to_string());
    assert_eq!(
        e,
        Some(format!("unpacks to more than {MAX_UNPACKED} bytes"))
    );
    let mut r = Capped {
        inner: &[0u8; 64][..],
        left: 64,
    };
    assert_eq!(io::copy(&mut r, &mut io::sink()).ok(), Some(64));
}

#[test]
fn an_operator_tarball_that_is_a_symlink_is_refused() {
    let t = TestDir::new("tlink");
    let tgz = release(BIN, JAILER);
    let real = t.file("release.tgz", &tgz);
    let link = t.0.join("link.tgz");
    std::os::unix::fs::symlink(&real, &link).unwrap_or_else(|e| panic!("{e}"));
    let m = refused(fetch(&pin_for(&tgz), &t.cache(), Source::Tarball(&link)));
    assert!(m.contains("is a symbolic link"), "{m}");
}

#[test]
fn a_cache_with_a_symlink_or_open_mode_is_refused() {
    let t = TestDir::new("cachelink");
    let tgz = release(BIN, JAILER);
    let tarball = t.file("release.tgz", &tgz);
    let pin = pin_for(&tgz);
    let cache = t.cache();
    fetch(&pin, &cache, Source::Tarball(&tarball)).unwrap_or_else(|e| panic!("{e}"));
    let ver = parent(&cache.binary_path(&pin));
    let fc = parent(&ver);

    // The version directory opened up to the group.
    std::fs::set_permissions(&ver, std::fs::Permissions::from_mode(0o750))
        .unwrap_or_else(|e| panic!("{e}"));
    let m = refused(lookup(&pin, &cache));
    println!("refused: {m}");
    assert!(m.contains("mode 0750") && m.contains("mode 0700"), "{m}");
    std::fs::set_permissions(&ver, std::fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|e| panic!("{e}"));

    // The binary open to others.
    let bin = cache.binary_path(&pin);
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o505))
        .unwrap_or_else(|e| panic!("{e}"));
    let m = refused(lookup(&pin, &cache));
    assert!(m.contains("no one else can use"), "{m}");
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o500))
        .unwrap_or_else(|e| panic!("{e}"));
    lookup(&pin, &cache).unwrap_or_else(|e| panic!("{e}"));

    // The binary replaced by a symbolic link to a copy with the right bytes.
    let copy = t.file("copy", BIN);
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o500))
        .unwrap_or_else(|e| panic!("{e}"));
    std::fs::rename(&bin, t.0.join("moved")).unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(&copy, &bin).unwrap_or_else(|e| panic!("{e}"));
    let m = refused(lookup(&pin, &cache));
    assert!(m.contains("is a symbolic link"), "{m}");

    // The version directory replaced by a symbolic link to a real one.
    let elsewhere = t.0.join("elsewhere");
    std::fs::rename(&ver, &elsewhere).unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(&elsewhere, &ver).unwrap_or_else(|e| panic!("{e}"));
    let m = refused(lookup(&pin, &cache));
    println!("refused: {m}");
    assert!(m.contains("is a symbolic link or not a directory"), "{m}");
    let m = refused(fetch(&pin, &cache, Source::Tarball(&tarball)));
    assert!(m.contains("is a symbolic link or not a directory"), "{m}");
    assert!(fc.is_dir());
}

#[test]
fn a_cache_in_memory_is_refused() {
    let p = Path::new("/dev/shm").join(format!("playpen-fc-shm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    let tgz = release(BIN, JAILER);
    let t = TestDir::new("shm");
    let tarball = t.file("release.tgz", &tgz);
    let r = fetch(
        &pin_for(&tgz),
        &Cache::at(p.clone()),
        Source::Tarball(&tarball),
    );
    let _ = std::fs::remove_dir_all(&p);
    let m = refused(r);
    println!("refused: {m}");
    assert!(m.contains("not known to be durable"), "{m}");
}

#[test]
fn the_download_streams_to_the_file_and_is_capped() {
    let t = TestDir::new("download");
    let src = t.file("src", b"0123456789");
    let open = |name: &str| {
        std::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(t.0.join(name))
            .unwrap_or_else(|e| panic!("{e}"))
    };
    let arg = vec![src.display().to_string()];
    let mut out = open("a");
    assert_eq!(download_with("cat", &arg, &mut out, 10), Ok(10));
    assert_eq!(
        std::fs::read(t.0.join("a")).ok().as_deref(),
        Some(&b"0123456789"[..])
    );
    let mut out = open("b");
    let e = download_with("cat", &arg, &mut out, 9).err();
    assert_eq!(e, Some(DownloadError::Over(9)));
    assert_eq!(DownloadError::Over(9).to_string(), "more than 9 bytes");
    let mut out = open("c");
    let e = download_with("false", &[], &mut out, 9)
        .err()
        .map_or_else(String::new, |e| e.to_string());
    assert!(e.starts_with("false exit status: 1"), "{e}");
    // curl's own refusal of a body it was told is larger than the cap
    // (exit status 63) is the cap, not a failure (bn-cxk2).
    let mut out = open("d");
    let exit63 = ["-c".to_owned(), "exit 63".to_owned()];
    assert_eq!(
        download_with("sh", &exit63, &mut out, 9).err(),
        Some(DownloadError::Over(9))
    );
}

#[test]
fn curl_is_asked_for_https_only_and_no_curlrc() {
    let a = curl_args(FIRECRACKER.url(), MAX_TARBALL);
    assert_eq!(
        a.first().map(String::as_str),
        Some("-q"),
        "-q must come first"
    );
    let has = |pair: [&str; 2]| a.windows(2).any(|w| w[0] == pair[0] && w[1] == pair[1]);
    assert!(has(["--proto", "=https"]) && has(["--proto-redir", "=https"]));
    assert!(has(["--max-filesize", &MAX_TARBALL.to_string()]));
    assert!(has(["--output", "-"]) && has(["--url", FIRECRACKER.url()]));
    assert!(a.iter().any(|s| s == "--fail") && a.iter().any(|s| s == "--tlsv1.2"));
    assert!(
        a.iter().any(|s| s == "--globoff"),
        "a URL must not expand to several"
    );
    assert!(has(["--speed-limit", "1024"]) && has(["--speed-time", "30"]));
    assert!(has(["--max-time", "3600"]));
    assert!(
        FIRECRACKER
            .url()
            .starts_with("https://github.com/firecracker-microvm/")
    );
}

/// The compiled-in pin is the one S16 checked against the release's
/// published `.sha256.txt` (plan §14.18, "Pinned artifacts"), and the one
/// `packaging/guest/test-guest.sh` boots its images with.
#[test]
fn the_pin_is_the_checked_release() {
    assert_eq!(FIRECRACKER.version(), "v1.18.0");
    assert_eq!(
        hex(&FIRECRACKER.tarball_sha256),
        "1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd"
    );
    assert_eq!(
        hex(FIRECRACKER.binary_sha256()),
        "b33f46cd6d88834cf6a4f8d184f08f219809c636236bffd286d233a60602a2ba"
    );
    let script = include_str!("../packaging/guest/test-guest.sh");
    let want = format!("FIRECRACKER_SHA256={}", hex(FIRECRACKER.binary_sha256()));
    assert!(
        script.lines().any(|l| l == want),
        "test-guest.sh has no line {want}"
    );
    assert_eq!(
        FIRECRACKER.url(),
        "https://github.com/firecracker-microvm/firecracker/releases/download/v1.18.0/firecracker-v1.18.0-x86_64.tgz"
    );
}

#[test]
fn sums_lines_are_parsed_strictly() {
    let d = hex(&sha(b"x"));
    assert_eq!(
        parse_sums(format!("{d}  a\n{d} *b\n{d}  ./c\n").as_bytes()),
        Ok(vec![
            ("a".into(), sha(b"x")),
            ("b".into(), sha(b"x")),
            ("c".into(), sha(b"x"))
        ])
    );
    for bad in [
        format!("{d} a\n"),
        format!("{}  a\n", &d[..63]),
        format!("{}  a\n", d.to_uppercase()),
        format!("{d}  \n"),
        format!("{d}  a\n{d}  ./a\n"),
        format!("{d}  ../a\n"),
        format!("{d}  /a\n"),
    ] {
        assert!(parse_sums(bad.as_bytes()).is_err(), "{bad:?}");
    }
}

/// A pax record `LEN key=value\n`.
fn pax_record(key: &str, value: &str) -> String {
    let body = format!(" {key}={value}\n");
    let mut len = body.len() + 1;
    while format!("{len}{body}").len() != len {
        len += 1;
    }
    format!("{len}{body}")
}

fn pax(records: &[(&str, &str)]) -> Member {
    Member {
        name: "PaxHeaders/x".into(),
        kind: b'x',
        data: records
            .iter()
            .map(|(k, v)| pax_record(k, v))
            .collect::<String>()
            .into_bytes(),
        link: String::new(),
    }
}

/// The real release has a pax header before each member: its path and
/// size apply to the next entry, and are checked as a name is.
#[test]
fn pax_headers_set_the_next_name_and_are_checked() {
    let t = TestDir::new("paxok");
    let tgz = gzip(&tar(&[
        pax(&[("path", "release-test/firecracker-test"), ("mtime", "1.5")]),
        file("short-name", BIN),
        pax(&[("uname", "builder"), ("path", "release-test/SHA256SUMS")]),
        file("other", &sums(&[("firecracker-test", BIN)])),
    ]));
    let tarball = t.file("release.tgz", &tgz);
    let pin = pin_for(&tgz);
    let v = fetch(&pin, &t.cache(), Source::Tarball(&tarball)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(std::fs::read(v.path()).ok().as_deref(), Some(BIN));

    let mut members = with(pax(&[("path", "release-test/../../etc/passwd")]));
    members.push(file("x", b"x"));
    let m = unpack_refusal("paxdotdot", &members);
    assert!(m.contains("a .. component"), "{m}");
    let mut members = with(pax(&[("linkpath", "/etc/shadow")]));
    members.push(file("release-test/y", b"y"));
    let m = unpack_refusal("paxlink", &members);
    assert!(
        m.contains("a pax extended header with the key \"linkpath\""),
        "{m}"
    );
    assert_eq!(
        parse_pax(pax_record("size", "12").as_bytes()),
        Ok(Pax {
            path: None,
            size: Some(12)
        })
    );
    assert!(parse_pax(b"99 path=x\n").is_err());
    assert!(parse_pax(b"9 path=x ").is_err());
}
