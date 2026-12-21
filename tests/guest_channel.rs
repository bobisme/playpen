//! The guest agent and the host's bounded channel (`packaging/guest/agent.c`,
//! `src/guest_channel.rs`; bn-7d20): S16's checks C01 (boot and readiness
//! over vsock), C08 (export), C10 (no host mount of guest output) and C15
//! to C18 (receiver and serial bounds), on the pinned Firecracker v1.18.0
//! with the pinned guest kernel and root image, without root.
//!
//! Each case writes a request drive and runs the host stage, which is this
//! program again (`host`), in a transient user scope with delegation and
//! in a user and mount namespace of its own. The host stage moves itself
//! to a leaf `sup`, makes the `rcv` leaf with
//! [`playpen::guest_channel::make_rcv_leaf`], binds the vsock listeners,
//! forks the receiver into `rcv`, and boots Firecracker (512 MiB, one
//! vCPU) with its standard output and error as the receiver's serial
//! console. When Firecracker has exited it reads the run's mount table,
//! stops the receiver and prints its report. The guest's command is what
//! the case asks; the hostile ones are Python run as guest root, so the
//! plants are a guest's own doing, not a switch in the host's code.
//!
//! The images are found in `PLAYPEN_GUEST_IMAGES`, else in
//! `$XDG_CACHE_HOME/playpen/guest` (`vmlinux` and `rootfs.ext4`, as
//! `packaging/guest/build-guest.sh build` writes them), and must match the
//! `output` pins of `packaging/guest/guest.lock`. Without them every case
//! fails, unless `PLAYPEN_GUEST_CHANNEL_NO_IMAGES=1` asks to skip.
//!
//! libtest runs each test on a thread, and the host stage forks: this
//! target has no libtest harness; `main` runs the cases and takes test
//! names as filters.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use sha2::Digest as _;

use playpen::guest_channel::{
    Channel, Limits, Listeners, Report, Request, join_leaf, make_rcv_leaf, mounts_naming, serve,
};

/// SHA-256 of the pinned Firecracker v1.18.0 binary (bn-ki2j).
const FIRECRACKER_SHA256: &str = "b33f46cd6d88834cf6a4f8d184f08f219809c636236bffd286d233a60602a2ba";
const LOCK: &str = include_str!("../packaging/guest/guest.lock");
/// How long one case may take: the serial cases move 6 MiB at about
/// 120 KB/s.
const LIMIT: Duration = Duration::from_secs(300);
/// The receiver's peak RSS may grow by at most this much while it serves.
const RSS_GROWTH_KIB: u64 = 2048;
/// The 64 MiB artifact.
const BULK: u64 = 64 << 20;

type Case = fn(&Images) -> Result<(), String>;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("host") {
        std::process::exit(match host(&args[1..]) {
            Ok(()) => 0,
            Err(e) => {
                println!("HOST error {e}");
                1
            }
        });
    }
    let cases = cases();
    if args.iter().any(|a| a == "--list") {
        for (name, _) in cases {
            println!("{name}: test");
        }
        return;
    }
    let filters: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    let chosen: Vec<_> = cases
        .iter()
        .filter(|(name, _)| filters.is_empty() || filters.iter().any(|f| name.contains(f.as_str())))
        .collect();
    println!("\nrunning {} tests", chosen.len());
    if chosen.is_empty() {
        return;
    }
    let images = match Images::find() {
        Ok(i) => i,
        Err(why) if std::env::var_os("PLAYPEN_GUEST_CHANNEL_NO_IMAGES").is_some() => {
            for (name, _) in &chosen {
                println!("test {name} ... SKIPPED: {why}");
            }
            println!(
                "\ntest result: ok-with-skips. 0 passed; 0 failed; {} skipped",
                chosen.len()
            );
            return;
        }
        Err(why) => {
            println!(
                "{why}\n(build them with packaging/guest/build-guest.sh build DL OUT and point PLAYPEN_GUEST_IMAGES at OUT, or set PLAYPEN_GUEST_CHANNEL_NO_IMAGES=1 to skip)"
            );
            println!("\ntest result: FAILED. 0 passed; {} failed", chosen.len());
            std::process::exit(1);
        }
    };
    let (mut passed, mut failed) = (0, 0);
    for (name, case) in &chosen {
        let start = Instant::now();
        match case(&images) {
            Ok(()) => {
                passed += 1;
                println!(
                    "test {name} ... ok ({:.1} s)",
                    start.elapsed().as_secs_f64()
                );
            }
            Err(e) => {
                failed += 1;
                println!("test {name} ... FAILED\n{e}");
            }
        }
    }
    images.cleanup();
    println!(
        "\ntest result: {}. {passed} passed; {failed} failed",
        if failed == 0 { "ok" } else { "FAILED" }
    );
    if failed > 0 {
        std::process::exit(1);
    }
}

/// Every case, by name.
fn cases() -> [(&'static str, Case); 9] {
    [
        (
            "stdout_exit_code_and_a_64_mib_artifact_arrive_with_the_claim_verified",
            positive,
        ),
        (
            "an_export_with_one_byte_changed_fails_its_claim",
            changed_byte,
        ),
        (
            "46_held_connections_are_refused_counted_and_bounded",
            held_connections,
        ),
        (
            "the_same_flood_against_an_uncapped_receiver_breaks_the_bound",
            held_connections_uncapped,
        ),
        (
            "a_held_connection_times_out_while_the_guest_keeps_connecting",
            continued_flood,
        ),
        (
            "a_6_mib_serial_line_fails_the_run_with_the_reader_bounded",
            serial_line,
        ),
        (
            "the_same_line_against_an_uncapped_serial_reader_breaks_the_rss_bound",
            serial_line_uncapped,
        ),
        (
            "an_export_mounted_in_the_runs_mount_table_is_found",
            mounted_export,
        ),
        (
            "the_command_starts_with_no_signal_ignored",
            no_signal_ignored,
        ),
    ]
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = std::fmt::Write::write_fmt(&mut s, format_args!("{b:02x}"));
        s
    })
}

fn lock_pin(name: &str) -> Option<&'static str> {
    LOCK.lines().find_map(|l| {
        let mut w = l.split_whitespace();
        (w.next() == Some("output") && w.next() == Some(name))
            .then(|| w.next())
            .flatten()
    })
}

struct Images {
    kernel: PathBuf,
    rootfs: PathBuf,
    firecracker: PathBuf,
    /// This run's scratch directory, on disk (the receiver's leaf has no
    /// swap, and a tmpfs would charge the exports to it as memory).
    dir: PathBuf,
}

impl Images {
    fn find() -> Result<Self, String> {
        let cache = std::env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| Path::new(&h).join(".cache")))
            .ok_or("neither XDG_CACHE_HOME nor HOME is set")?;
        let dir = std::env::var_os("PLAYPEN_GUEST_IMAGES")
            .map_or_else(|| cache.join("playpen/guest"), PathBuf::from);
        let firecracker = std::env::var_os("PLAYPEN_FIRECRACKER").map_or_else(
            || cache.join("playpen/firecracker/v1.18.0/firecracker"),
            PathBuf::from,
        );
        let mut checks = vec![(firecracker.clone(), FIRECRACKER_SHA256)];
        for name in ["vmlinux", "rootfs.ext4"] {
            let pin = lock_pin(name).ok_or_else(|| format!("guest.lock pins no {name}"))?;
            checks.push((dir.join(name), pin));
        }
        for (path, pin) in &checks {
            let got = sha256_file(path)?;
            if got != *pin {
                return Err(format!(
                    "{} has SHA-256 {got}, not the pinned {pin}",
                    path.display()
                ));
            }
        }
        for t in ["systemd-run", "unshare", "mke2fs"] {
            if !["/usr/bin", "/usr/sbin", "/bin", "/sbin"]
                .iter()
                .any(|d| Path::new(d).join(t).exists())
            {
                return Err(format!("{t} is not installed"));
            }
        }
        let scratch = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("guest-channel-{}", std::process::id()));
        std::fs::create_dir_all(&scratch).map_err(|e| format!("{}: {e}", scratch.display()))?;
        Ok(Self {
            kernel: dir.join("vmlinux"),
            rootfs: dir.join("rootfs.ext4"),
            firecracker,
            dir: scratch,
        })
    }

    fn cleanup(&self) {
        if let Err(e) = std::fs::remove_dir_all(&self.dir) {
            println!("could not remove {}: {e}", self.dir.display());
        }
    }
}

/// How the receiver is bounded in a case.
#[derive(Clone, Copy)]
enum Bounds {
    Preview,
    /// No connection caps and no deadlines worth the name.
    NoCaps,
    /// No serial line or total cap.
    NoSerialCaps,
}

impl Bounds {
    const fn word(self) -> &'static str {
        match self {
            Self::Preview => "preview",
            Self::NoCaps => "nocaps",
            Self::NoSerialCaps => "noserialcaps",
        }
    }

    fn limits(word: &str) -> Option<Limits> {
        let hour = Duration::from_secs(3600);
        match word {
            "preview" => Some(Limits::PREVIEW),
            "nocaps" => Some(Limits {
                active: u64::MAX,
                total: u64::MAX,
                header: hour,
                idle: hour,
                control_idle: hour,
                ..Limits::PREVIEW
            }),
            "noserialcaps" => Some(Limits {
                serial_line: usize::MAX,
                serial_total: u64::MAX,
                ..Limits::PREVIEW
            }),
            _ => None,
        }
    }
}

/// What a case's host stage printed.
struct Outcome {
    lines: Vec<String>,
    report: Report,
    out: PathBuf,
}

impl Outcome {
    fn value(&self, prefix: &str) -> Option<&str> {
        self.lines.iter().find_map(|l| l.strip_prefix(prefix))
    }

    fn context(&self) -> String {
        let serial = std::fs::read_to_string(self.out.join("serial.log")).unwrap_or_default();
        let tail: Vec<&str> = serial.lines().rev().take(15).collect();
        format!(
            "host stage:\n{}\nserial (last lines, newest first):\n{}",
            self.lines.join("\n"),
            tail.join("\n")
        )
    }

    fn expect(&self, ok: bool, what: impl FnOnce() -> String) -> Result<(), String> {
        if ok {
            Ok(())
        } else {
            Err(format!("{}\n{}", what(), self.context()))
        }
    }

    /// The receiver's bounds held: at most [`Limits::PREVIEW`]'s connections
    /// open at once, none left open, and its peak RSS grew by at most
    /// [`RSS_GROWTH_KIB`] while it served.
    fn bounds_held(&self) -> Result<(), String> {
        let c = &self.report.counts;
        if c.max_active > Limits::PREVIEW.active {
            return Err(format!(
                "{} connections were open at once, over {}",
                c.max_active,
                Limits::PREVIEW.active
            ));
        }
        if c.open_at_end > 0 {
            return Err(format!(
                "{} connections were open at the end",
                c.open_at_end
            ));
        }
        let (Some(a), Some(b)) = (self.report.vmhwm_kib_start, self.report.vmhwm_kib_end) else {
            return Err("the receiver did not report its peak RSS".into());
        };
        if b.saturating_sub(a) > RSS_GROWTH_KIB {
            return Err(format!(
                "the receiver's peak RSS grew from {a} KiB to {b} KiB, over {RSS_GROWTH_KIB} KiB"
            ));
        }
        Ok(())
    }

    /// The receiver ran in the `rcv` leaf, with the leaf's limits read back.
    fn in_the_rcv_leaf(&self) -> Result<(), String> {
        let want = format!(
            "memory.max={} memory.swap.max=0 pids.max={}",
            playpen::guest_channel::RCV_MEMORY_MAX,
            playpen::guest_channel::RCV_PIDS_MAX
        );
        self.expect(
            self.value("HOST rcv_limits ") == Some(want.as_str()),
            || format!("the rcv leaf's limits are not {want}"),
        )?;
        self.expect(
            self.value("HOST receiver_cgroup ")
                .is_some_and(|g| g.ends_with("/rcv")),
            || "the receiver did not run in the rcv leaf".into(),
        )
    }

    /// Firecracker ended on its own, after the guest's reboot.
    fn vmm_exited_0(&self) -> Result<(), String> {
        self.expect(self.value("HOST fc_status ") == Some("0"), || {
            "Firecracker did not exit 0".into()
        })
    }

    fn no_mount_names_an_export(&self) -> Result<(), String> {
        self.expect(self.value("HOST mounts_naming ") == Some("[]"), || {
            "a mount names the receiver's output".into()
        })
    }
}

fn python(script: &str) -> Request {
    Request {
        argv: vec![
            b"python3".to_vec(),
            b"-c".to_vec(),
            script.as_bytes().to_vec(),
        ],
        ..Request::default()
    }
}

/// An ext4 image holding `files`, made by the host for the guest to read.
fn input_image(dir: &Path, files: &[(&str, &str)]) -> Result<PathBuf, String> {
    let tree = dir.join("input-tree");
    std::fs::create_dir(&tree).map_err(|e| e.to_string())?;
    for (name, text) in files {
        std::fs::write(tree.join(name), text).map_err(|e| e.to_string())?;
    }
    let image = dir.join("input.ext4");
    let out = Command::new("mke2fs")
        .args(["-q", "-t", "ext4", "-O", "^has_journal", "-d"])
        .arg(&tree)
        .arg(&image)
        .arg("8M")
        .output()
        .map_err(|e| format!("mke2fs: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "mke2fs failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(image)
}

/// Runs one case: `request` in the guest, the receiver bounded by
/// `bounds`, an `input` image made from `files` when given, and `plant`
/// passed to the host stage.
fn run(
    images: &Images,
    case: &str,
    mut request: Request,
    bounds: Bounds,
    input: Option<&[(&str, &str)]>,
    plant: &str,
) -> Result<Outcome, String> {
    let dir = images.dir.join(case);
    std::fs::DirBuilder::new()
        .mode(0o755)
        .create(&dir)
        .map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    let mut drives = vec![
        images.rootfs.display().to_string(),
        dir.join("request.img").display().to_string(),
    ];
    if let Some(files) = input {
        drives.push(input_image(&dir, files)?.display().to_string());
        request.input = Some(b"/dev/vdc".to_vec());
    }
    request.write_drive(&dir.join("request.img"), &Limits::PREVIEW)?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut cmd = Command::new("systemd-run");
    cmd.args([
        "--user",
        "--scope",
        "--quiet",
        "-p",
        "Delegate=yes",
        "--",
        "unshare",
        "--map-root-user",
        "--mount",
        "--",
    ])
    .arg(exe)
    .arg("host")
    .arg(&dir)
    .arg(&images.kernel)
    .arg(&images.firecracker)
    .arg(request.exports.len().to_string())
    .arg(bounds.word())
    .arg(plant)
    .args(&drives)
    .env_clear()
    .env("PATH", "/usr/bin:/bin")
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    for var in ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"] {
        if let Some(v) = std::env::var_os(var) {
            cmd.env(var, v);
        }
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("cannot run systemd-run: {e}"))?;
    let lines = collect(&mut child)?;
    let status = child.wait().map_err(|e| e.to_string())?;
    let mut stderr = String::new();
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_string(&mut stderr);
    }
    let report = lines
        .iter()
        .find_map(|l| l.strip_prefix("HOST report "))
        .ok_or_else(|| {
            format!(
                "no report; host stage {status}:\n{}\nstderr: {stderr}",
                lines.join("\n")
            )
        })?;
    let report: Report = serde_json::from_str(report).map_err(|e| format!("report: {e}"))?;
    if !status.success() {
        return Err(format!(
            "the host stage ended with {status}\n{}\nstderr: {stderr}",
            lines.join("\n")
        ));
    }
    Ok(Outcome {
        lines,
        report,
        out: dir.join("out"),
    })
}

/// The host stage's standard output, line by line, until it closes; kills
/// the stage after [`LIMIT`].
fn collect(child: &mut std::process::Child) -> Result<Vec<String>, String> {
    let out = child.stdout.take().ok_or("no stdout")?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + LIMIT;
    let mut lines = Vec::new();
    loop {
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(l) => lines.push(l),
            Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(lines),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "the case took over {LIMIT:?}\n{}",
                    lines.join("\n")
                ));
            }
        }
    }
}

/// C01, C08, C10 and C15 to C18 as they pass: a command's stdout and exit
/// code, and a 64 MiB artifact whose host-measured SHA-256 equals the
/// guest's claim; the command runs from a read-only input drive. No abuse
/// is counted, the receiver stays bounded in its leaf, the serial console
/// stays within its cap, and no mount names the output.
fn positive(images: &Images) -> Result<(), String> {
    let app = "import os, sys\n\
               os.makedirs('/tmp/art')\n\
               with open('/tmp/art/bulk.bin', 'wb') as f:\n    f.write(os.urandom(64 << 20))\n\
               print('hello from', __file__)\n\
               print('to stderr', file=sys.stderr)\n\
               sys.exit(3)\n";
    let request = Request {
        argv: vec![b"python3".to_vec(), b"/run/input/app.py".to_vec()],
        exports: vec![b"/tmp/art/bulk.bin".to_vec()],
        ..Request::default()
    };
    let o = run(
        images,
        "positive",
        request,
        Bounds::Preview,
        Some(&[("app.py", app)]),
        "none",
    )?;
    let r = &o.report;
    o.expect(r.failures().is_empty(), || {
        format!("the run failed: {:?}", r.failures())
    })?;
    let stdout = std::fs::read_to_string(&r.stdout.file).map_err(|e| e.to_string())?;
    o.expect(stdout == "hello from /run/input/app.py\n", || {
        format!("stdout {stdout:?}")
    })?;
    let stderr = std::fs::read_to_string(&r.stderr.file).map_err(|e| e.to_string())?;
    o.expect(stderr == "to stderr\n", || format!("stderr {stderr:?}"))?;
    o.expect(r.exit_code_claimed() == Some(3), || {
        format!("exit claim {:?}", r.guest.exit)
    })?;
    let [x] = r.exports.as_slice() else {
        return Err(format!("exports {:?}\n{}", r.exports, o.context()));
    };
    let file = x.host.file.as_ref().ok_or("export 0 has no file")?;
    let measured = sha256_file(file)?;
    o.expect(
        x.verified()
            && x.host.size == BULK
            && std::fs::metadata(file).map(|m| m.len()).ok() == Some(BULK)
            && x.host.sha256.as_deref() == Some(measured.as_str())
            && x.claim.sha256 == measured,
        || format!("export 0: {x:?}; the file's SHA-256 here is {measured}"),
    )?;
    println!(
        "  stdout {stdout:?}, exit claim {:?}, export 0: {} bytes, host SHA-256 {} = guest claim {}",
        r.guest.exit,
        x.host.size,
        x.host.sha256.as_deref().unwrap_or("-"),
        x.claim.sha256
    );
    print_shape(&o);
    o.bounds_held()?;
    o.in_the_rcv_leaf()?;
    o.vmm_exited_0()?;
    o.no_mount_names_an_export()
}

fn print_shape(o: &Outcome) {
    let r = &o.report;
    println!(
        "  counts {:?}\n  serial {:?}\n  receiver VmHWM {:?} -> {:?} KiB; {}",
        r.counts,
        r.serial
            .as_ref()
            .map(|s| (s.received, s.over_total, s.lines)),
        r.vmhwm_kib_start,
        r.vmhwm_kib_end,
        o.value("HOST rcv ").unwrap_or("-")
    );
}

/// C08's plant: the guest sends export 0 itself with one byte changed and
/// the claim of the original. The agent's own export 0 comes second and is
/// refused as a repeat, so the changed copy is the one measured.
fn changed_byte(images: &Images) -> Result<(), String> {
    let script = "import hashlib, os, socket\n\
                  data = bytes(range(256)) * 4096\n\
                  os.makedirs('/tmp/art')\n\
                  open('/tmp/art/data.bin', 'wb').write(data)\n\
                  bad = bytearray(data)\n\
                  bad[1000] ^= 1\n\
                  s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)\n\
                  s.connect((2, 5001))\n\
                  s.sendall(b'playpen-export 0 %d %s\\n' % (len(data), hashlib.sha256(data).hexdigest().encode()))\n\
                  s.sendall(bad)\n\
                  s.close()\n";
    let mut request = python(script);
    request.exports = vec![b"/tmp/art/data.bin".to_vec()];
    let o = run(images, "changed", request, Bounds::Preview, None, "none")?;
    let r = &o.report;
    let data: Vec<u8> = (0..4096).flat_map(|_| 0u8..=255).collect();
    let mut bad = data.clone();
    bad[1000] ^= 1;
    let (want_claim, want_host) = (
        hex(&sha2::Sha256::digest(&data)),
        hex(&sha2::Sha256::digest(&bad)),
    );
    let first = r.exports.first().ok_or("no export arrived")?;
    o.expect(
        first.index == 0
            && first.claim.sha256 == want_claim
            && first.host.sha256.as_deref() == Some(want_host.as_str())
            && !first.verified(),
        || format!("export {first:?}"),
    )?;
    let failures = r.failures();
    o.expect(
        failures
            .iter()
            .any(|f| f.starts_with("export 0: the host measured 1048576 bytes with SHA-256 ")),
        || format!("failures {failures:?}"),
    )?;
    println!("  failures {failures:?}");
    o.vmm_exited_0()?;
    o.no_mount_names_an_export()
}

/// S16's flood: 40 export and 6 control connections held for 7 s, two
/// with a partial header and one with 5000 header bytes and no newline.
const FLOOD: &str = "import socket, time\n\
                     held = []\n\
                     for port, n in ((5001, 40), (5000, 6)):\n    \
                         for i in range(n):\n        \
                             try:\n            \
                                 s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)\n            \
                                 s.settimeout(1.0)\n            \
                                 s.connect((2, port))\n            \
                                 if port == 5001 and i < 2:\n                \
                                     s.sendall(b'playpen-export 0 1')\n            \
                                 elif port == 5001 and i == 2:\n                \
                                     s.sendall(b'h' * 5000)\n            \
                                 held.append(s)\n        \
                             except OSError:\n            \
                                 pass\n\
                     print('opened', len(held), flush=True)\n\
                     time.sleep(7)\n";

/// C15 and C16's plant: the flood is refused and counted, the open count
/// stays within the cap, and the run fails.
fn held_connections(images: &Images) -> Result<(), String> {
    let o = run(
        images,
        "flood",
        python(FLOOD),
        Bounds::Preview,
        None,
        "none",
    )?;
    let r = &o.report;
    let c = &r.counts;
    print_shape(&o);
    println!("  failures {:?}", r.failures());
    o.expect(
        c.refused_over_active > 0
            && c.refused_over_total > 0
            && c.timeouts >= 2
            && c.bad_headers >= 1
            && c.accepted >= 40,
        || format!("counts {c:?}"),
    )?;
    o.expect(!r.failures().is_empty(), || "the run did not fail".into())?;
    o.bounds_held()?;
    o.vmm_exited_0()
}

/// A connection held with no header while four threads connect to the
/// export port without pause for 9 s, longer than the header deadline.
const CONTINUED_FLOOD: &str = "import socket, threading, time\n\
                               t0 = time.monotonic()\n\
                               held = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)\n\
                               held.connect((2, 5001))\n\
                               held.settimeout(9)\n\
                               count = [0] * 4\n\
                               def flood(i):\n    \
                                   while time.monotonic() - t0 < 9:\n        \
                                       try:\n            \
                                           s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)\n            \
                                           s.connect((2, 5001))\n            \
                                           s.close()\n            \
                                           count[i] += 1\n        \
                                       except OSError:\n            \
                                           pass\n\
                               ts = [threading.Thread(target=flood, args=(i,)) for i in range(4)]\n\
                               [t.start() for t in ts]\n\
                               try:\n    \
                                   got = held.recv(1)\n    \
                                   print('held ended %r at %.1f s' % (got, time.monotonic() - t0))\n\
                               except socket.timeout:\n    \
                                   print('held still open at %.1f s' % (time.monotonic() - t0))\n\
                               [t.join() for t in ts]\n\
                               print('connected %d' % sum(count))\n";

/// th-1hy9r2 on the pinned VM: the held connection times out on its
/// deadline while the guest keeps connecting, and the open count stays
/// bounded.
fn continued_flood(images: &Images) -> Result<(), String> {
    let o = run(
        images,
        "continued",
        python(CONTINUED_FLOOD),
        Bounds::Preview,
        None,
        "none",
    )?;
    let r = &o.report;
    let c = &r.counts;
    print_shape(&o);
    let stdout = std::fs::read_to_string(&r.stdout.file).map_err(|e| e.to_string())?;
    println!("  stdout {stdout:?}");
    let ended_at: Option<f64> = stdout
        .lines()
        .find_map(|l| l.strip_prefix("held ended b'' at "))
        .and_then(|t| t.strip_suffix(" s"))
        .and_then(|t| t.parse().ok());
    o.expect(ended_at.is_some_and(|t| t < 7.0), || {
        format!("the held connection was not closed on its deadline: stdout {stdout:?}")
    })?;
    o.expect(
        c.timeouts >= 1 && c.refused_over_total > 0 && c.accepted > 200,
        || format!("counts {c:?}"),
    )?;
    o.bounds_held()?;
    o.vmm_exited_0()
}

/// C16's plant against the receiver itself: the same flood against one
/// without caps or deadlines; the bound check must fail.
fn held_connections_uncapped(images: &Images) -> Result<(), String> {
    let o = run(
        images,
        "flood-nocaps",
        python(FLOOD),
        Bounds::NoCaps,
        None,
        "none",
    )?;
    print_shape(&o);
    match o.bounds_held() {
        Ok(()) => Err(format!(
            "the bound check passed against an uncapped receiver\n{}",
            o.context()
        )),
        Err(e) => {
            println!("  the bound check failed as it must: {e}");
            o.expect(o.report.counts.max_active >= 40, || {
                format!("only {} open at once", o.report.counts.max_active)
            })
        }
    }
}

/// 6 MiB on the console with no newline, then a newline.
const SERIAL_LINE: &str = "import os, time\n\
                           t = time.monotonic()\n\
                           fd = os.open('/dev/console', os.O_WRONLY)\n\
                           for _ in range(6):\n    \
                               view = memoryview(b'A' * (1 << 20))\n    \
                               while view:\n        \
                                   view = view[os.write(fd, view):]\n\
                           os.write(fd, b'\\n')\n\
                           print('wrote 6 MiB in %.1f s' % (time.monotonic() - t))\n";

/// C17 and C18's plant: the run fails although the guest ends normally,
/// and the reader's RSS stays bounded.
fn serial_line(images: &Images) -> Result<(), String> {
    let o = run(
        images,
        "serial",
        python(SERIAL_LINE),
        Bounds::Preview,
        None,
        "none",
    )?;
    let r = &o.report;
    print_shape(&o);
    let s = r.serial.as_ref().ok_or("no serial report")?;
    let failures = r.failures();
    println!("  failures {failures:?}");
    o.expect(
        s.over_total
            && s.received > 6 << 20
            && r.guest.done
            && r.exit_code_claimed() == Some(0)
            && failures.len() == 1
            && failures[0].starts_with("the serial console sent "),
        || format!("serial {s:?}, failures {failures:?}"),
    )?;
    o.bounds_held()?;
    o.vmm_exited_0()
}

/// C18's plant against the reader itself: the same line against one
/// without its caps; the RSS bound must fail.
fn serial_line_uncapped(images: &Images) -> Result<(), String> {
    let o = run(
        images,
        "serial-nocaps",
        python(SERIAL_LINE),
        Bounds::NoSerialCaps,
        None,
        "none",
    )?;
    print_shape(&o);
    match o.bounds_held() {
        Ok(()) => Err(format!(
            "the RSS bound held for an uncapped serial reader\n{}",
            o.context()
        )),
        Err(e) => {
            println!("  the bound check failed as it must: {e}");
            Ok(())
        }
    }
}

/// C10's plant: the host stage bind-mounts the received export in the
/// run's mount namespace; the check must name it.
fn mounted_export(images: &Images) -> Result<(), String> {
    let mut request = python(
        "import os\nos.makedirs('/tmp/art')\nopen('/tmp/art/x.bin', 'wb').write(os.urandom(1 << 20))\n",
    );
    request.exports = vec![b"/tmp/art/x.bin".to_vec()];
    let o = run(images, "mounted", request, Bounds::Preview, None, "mount")?;
    let named = o.value("HOST mounts_naming ").unwrap_or("[]");
    println!("  mounts naming the output: {named}");
    o.expect(named != "[]" && named.contains("mnt-export"), || {
        "the bind-mounted export was not found".into()
    })
}

/// The agent ignores `SIGPIPE` for itself; the command, here dash (which
/// ignores nothing of its own when not interactive), must start with no
/// signal ignored, as an ignored signal stays ignored across exec.
fn no_signal_ignored(images: &Images) -> Result<(), String> {
    let request = Request {
        argv: vec![
            b"/bin/sh".to_vec(),
            b"-c".to_vec(),
            b"while read k v; do [ \"$k\" = SigIgn: ] && echo \"ignored $v\"; done < /proc/$$/status"
                .to_vec(),
        ],
        ..Request::default()
    };
    let o = run(images, "signals", request, Bounds::Preview, None, "none")?;
    let stdout = std::fs::read_to_string(&o.report.stdout.file).map_err(|e| e.to_string())?;
    println!("  stdout {stdout:?}");
    o.expect(stdout == "ignored 0000000000000000\n", || {
        format!("stdout {stdout:?}")
    })?;
    o.expect(o.report.failures().is_empty(), || {
        format!("failures {:?}", o.report.failures())
    })
}

// The host stage, in the scope and the user and mount namespace.

fn write(path: &Path, value: &str) -> Result<(), String> {
    std::fs::write(path, value).map_err(|e| format!("write {}: {e}", path.display()))
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).map_or_else(|e| format!("({e})"), |s| s.trim().to_owned())
}

/// Moves this process to the leaf `sup` of its scope and gives the
/// scope's leaves `memory` and `pids`; returns the scope.
fn make_sup() -> Result<PathBuf, String> {
    let own = std::fs::read_to_string("/proc/self/cgroup").map_err(|e| e.to_string())?;
    let own = own
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or("no cgroup v2 line")?
        .to_owned();
    let scope = PathBuf::from(format!("/sys/fs/cgroup{own}"));
    std::fs::create_dir(scope.join("sup")).map_err(|e| format!("mkdir sup: {e}"))?;
    write(&scope.join("sup/cgroup.procs"), "0")?;
    write(&scope.join("cgroup.subtree_control"), "+memory +pids")?;
    Ok(scope)
}

fn pipe() -> Result<(OwnedFd, OwnedFd), String> {
    nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).map_err(|e| format!("pipe: {e}"))
}

fn host(args: &[String]) -> Result<(), String> {
    let [
        dir,
        kernel,
        firecracker,
        declared,
        bounds,
        plant,
        drives @ ..,
    ] = args
    else {
        return Err("usage: host DIR KERNEL FIRECRACKER DECLARED BOUNDS PLANT DRIVE...".into());
    };
    let dir = Path::new(dir);
    let declared: usize = declared.parse().map_err(|_| "bad DECLARED")?;
    let limits = Bounds::limits(bounds).ok_or("bad BOUNDS")?;
    let scope = make_sup()?;
    let leaf = make_rcv_leaf(&scope)?;
    println!(
        "HOST rcv_limits memory.max={} memory.swap.max={} pids.max={}",
        read(&leaf.join("memory.max")),
        read(&leaf.join("memory.swap.max")),
        read(&leaf.join("pids.max"))
    );
    // Short: a Unix socket's path has at most 107 bytes, and Firecracker
    // appends `/v.sock_PORT` to it.
    let vsock = std::env::temp_dir().join(format!("pgc-{}", std::process::id()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&vsock)
        .map_err(|e| format!("mkdir vsock: {e}"))?;
    let listeners = Listeners::bind(&vsock, None)?;
    let (serial_r, serial_w) = pipe()?;
    let (stop_r, stop_w) = pipe()?;
    let out = dir.join("out");
    let _ = std::io::stdout().flush();
    // SAFETY: this process has one thread (the harness's main, re-executed).
    let receiver = match unsafe { nix::unistd::fork() }.map_err(|e| format!("fork: {e}"))? {
        nix::unistd::ForkResult::Child => {
            drop(serial_w);
            drop(stop_w);
            let channel = Channel {
                listeners,
                serial: Some(serial_r),
                stop: stop_r,
                lost: None,
            };
            receive(dir, &leaf, channel, &out, declared, &limits)
        }
        nix::unistd::ForkResult::Parent { child } => child,
    };
    drop(serial_r);
    drop(stop_r);
    drop(listeners);
    boot(dir, kernel, firecracker, drives, &vsock, serial_w)?;
    inspect(dir, &out, receiver, plant)?;
    let mut stop = std::fs::File::from(stop_w);
    let _ = stop.write_all(b"x");
    drop(stop);
    let waited = nix::sys::wait::waitpid(receiver, None).map_err(|e| format!("waitpid: {e}"))?;
    println!("HOST receiver {waited:?}");
    println!(
        "HOST rcv memory.peak={} pids.peak={} memory.events.oom_kill={}",
        read(&leaf.join("memory.peak")),
        read(&leaf.join("pids.peak")),
        read(&leaf.join("memory.events"))
            .lines()
            .find_map(|l| l.strip_prefix("oom_kill "))
            .unwrap_or("-")
    );
    let _ = std::fs::remove_dir(&leaf);
    std::fs::remove_dir_all(&vsock).map_err(|e| format!("remove {}: {e}", vsock.display()))?;
    let report = std::fs::read_to_string(dir.join("report.json"))
        .map_err(|e| format!("no report ({e}): {}", read(&dir.join("report.err"))))?;
    println!("HOST report {report}");
    Ok(())
}

/// While the receiver still runs: prints its cgroup and which mounts of
/// the run's mount table, as this stage and the receiver see it, name the
/// receiver's output; with the plant `mount`, after bind-mounting export 0
/// there first.
fn inspect(dir: &Path, out: &Path, receiver: nix::unistd::Pid, plant: &str) -> Result<(), String> {
    if plant == "mount" {
        let target = dir.join("mnt-export");
        std::fs::write(&target, "").map_err(|e| e.to_string())?;
        nix::mount::mount(
            Some(&out.join("exports/0.bin")),
            &target,
            None::<&str>,
            nix::mount::MsFlags::MS_BIND,
            None::<&str>,
        )
        .map_err(|e| format!("bind-mount the export: {e}"))?;
    }
    let cgroup = std::fs::read_to_string(format!("/proc/{receiver}/cgroup")).unwrap_or_default();
    println!(
        "HOST receiver_cgroup {}",
        cgroup
            .lines()
            .find_map(|l| l.strip_prefix("0::"))
            .unwrap_or("-")
    );
    // The run's mount table, as this stage and the receiver see it, while
    // the receiver still runs.
    let mut named = Vec::new();
    for pid in [
        std::process::id(),
        u32::try_from(receiver.as_raw()).unwrap_or(0),
    ] {
        for line in mounts_naming(pid, out)? {
            if !named.contains(&line) {
                named.push(line);
            }
        }
    }
    println!("HOST mounts_naming {named:?}");
    Ok(())
}

/// The receiver, forked: joins `leaf`, serves, writes its report, exits.
fn receive(
    dir: &Path,
    leaf: &Path,
    channel: Channel,
    out: &Path,
    declared: usize,
    limits: &Limits,
) -> ! {
    let code = match join_leaf(leaf).and_then(|()| serve(channel, out, declared, limits)) {
        Ok(report) => serde_json::to_vec(&report).map_or(1, |json| {
            std::fs::write(dir.join("report.json"), json).map_or(1, |()| 0)
        }),
        Err(e) => {
            let _ = std::fs::write(dir.join("report.err"), e);
            1
        }
    };
    // SAFETY: ends the child without running the parent's destructors.
    unsafe { libc::_exit(code) }
}

/// Boots Firecracker on `drives` (the first the root) with its standard
/// output and error on `serial`; returns how it ended (killed after 240 s).
fn boot(
    dir: &Path,
    kernel: &str,
    firecracker: &str,
    drives: &[String],
    vsock: &Path,
    serial: OwnedFd,
) -> Result<std::process::ExitStatus, String> {
    let mut drive_json = Vec::new();
    for (i, d) in drives.iter().enumerate() {
        drive_json.push(format!(
            r#"{{"drive_id": "d{i}", "path_on_host": "{d}", "is_root_device": {}, "is_read_only": true}}"#,
            i == 0
        ));
    }
    let config = format!(
        r#"{{"boot-source": {{"kernel_image_path": "{kernel}", "boot_args": "console=ttyS0 reboot=k panic=1"}},
 "drives": [{}],
 "machine-config": {{"vcpu_count": 1, "mem_size_mib": 512}},
 "vsock": {{"guest_cid": 3, "uds_path": "{}"}}}}"#,
        drive_json.join(", "),
        vsock.join("v.sock").display()
    );
    write(&dir.join("vm.json"), &config)?;
    let serial_err = serial.try_clone().map_err(|e| e.to_string())?;
    let started = Instant::now();
    let mut fc = Command::new(firecracker)
        .args(["--no-api", "--config-file"])
        .arg(dir.join("vm.json"))
        .args(["--level", "Warning"])
        .stdin(Stdio::null())
        .stdout(Stdio::from(serial))
        .stderr(Stdio::from(serial_err))
        .spawn()
        .map_err(|e| format!("cannot start Firecracker: {e}"))?;
    let deadline = started + Duration::from_secs(240);
    let status = loop {
        if let Some(s) = fc.try_wait().map_err(|e| e.to_string())? {
            break s;
        }
        if Instant::now() > deadline {
            let _ = fc.kill();
            break fc.wait().map_err(|e| e.to_string())?;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    println!(
        "HOST fc_status {}",
        status
            .code()
            .map_or_else(|| format!("{status}"), |c| c.to_string())
    );
    println!("HOST fc_seconds {:.2}", started.elapsed().as_secs_f64());
    Ok(status)
}
