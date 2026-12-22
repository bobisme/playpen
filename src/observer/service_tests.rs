use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::*;

const GOOD: &str = "\
# a comment
service_uid=990
service_gid=991

operator_uid=1000
operator_uid = 1001
state_dir=/srv/obs/state
status_dir=/var/log/obs
";

#[test]
fn a_configuration_parses_with_its_defaults() {
    let cfg = Config::parse(GOOD).expect("parse");
    assert_eq!(
        cfg,
        Config {
            service_uid: 990,
            service_gid: 991,
            operators: vec![1000, 1001],
            state_dir: PathBuf::from("/srv/obs/state"),
            status_dir: PathBuf::from("/var/log/obs"),
            runtime_dir: PathBuf::from(RUNTIME_DIR),
        }
    );
}

fn refusal(text: &str) -> String {
    Config::parse(text)
        .expect_err("the configuration must be refused")
        .0
}

#[test]
fn a_service_uid_that_is_an_operators_is_refused() {
    let e = refusal(&GOOD.replace("service_uid=990", "service_uid=1001"));
    assert!(
        e.starts_with("service_uid 1001 is also an operator_uid"),
        "{e}"
    );
}

#[test]
fn root_as_the_service_uid_or_gid_is_refused() {
    let e = refusal(&GOOD.replace("service_uid=990", "service_uid=0"));
    assert!(e.starts_with("service_uid is 0"), "{e}");
    let e = refusal(&GOOD.replace("service_gid=991", "service_gid=0"));
    assert!(e.starts_with("service_gid is 0"), "{e}");
}

#[test]
fn malformed_configurations_are_refused() {
    for (text, want) in [
        (
            GOOD.replace("service_gid=991\n", ""),
            "service_gid is missing",
        ),
        (
            GOOD.replace("state_dir=/srv/obs/state\n", ""),
            "state_dir is missing",
        ),
        (
            GOOD.replace("operator_uid=1000\noperator_uid = 1001\n", ""),
            "no operator_uid is given",
        ),
        (
            format!("{GOOD}service_uid=992\n"),
            "line 9: service_uid is given twice",
        ),
        (
            format!("{GOOD}operator_uid=1000\n"),
            "line 9: operator_uid=1000 is given twice",
        ),
        (format!("{GOOD}colour=blue\n"), "line 9: unknown key colour"),
        (
            format!("{GOOD}just words\n"),
            "line 9: not key=value: just words",
        ),
        (
            GOOD.replace("=990", "=-1"),
            "service_uid=-1: not a decimal ID",
        ),
        (
            GOOD.replace("=990", "=4294967295"),
            "service_uid=4294967295: not a decimal ID",
        ),
        (
            GOOD.replace("=990", "=0x10"),
            "service_uid=0x10: not a decimal ID",
        ),
        (
            GOOD.replace("/srv/obs/state", "srv/obs"),
            "state_dir=srv/obs: not an absolute path",
        ),
        (
            GOOD.replace("/srv/obs/state", "/srv/../etc"),
            "state_dir=/srv/../etc: not an absolute path",
        ),
        (
            GOOD.replace("/srv/obs/state", "/srv/./obs"),
            "state_dir=/srv/./obs: not an absolute path",
        ),
        (
            GOOD.replace("/srv/obs/state", "/"),
            "state_dir=/: not an absolute path",
        ),
        (
            GOOD.replace("/var/log/obs", "/srv/obs/state/status"),
            "state_dir /srv/obs/state and status_dir /srv/obs/state/status overlap",
        ),
        (
            format!("{GOOD}runtime_dir=/srv\n"),
            "state_dir /srv/obs/state and runtime_dir /srv overlap",
        ),
    ] {
        let e = refusal(&text);
        assert!(e.starts_with(want), "want {want:?}, got {e:?}");
    }
}

#[test]
fn the_layout_gives_each_directory_its_owner_and_mode() {
    let cfg = Config::parse(GOOD).expect("parse");
    let got: Vec<(String, Owner, u32)> = cfg
        .layout()
        .into_iter()
        .map(|d| (d.path.display().to_string(), d.owner, d.mode))
        .collect();
    let want: Vec<(String, Owner, u32)> = [
        ("/srv/obs/state", Owner::Root, 0o755),
        ("/srv/obs/state/journal", Owner::Service, 0o700),
        ("/srv/obs/state/probe", Owner::Service, 0o700),
        ("/srv/obs/state/reports", Owner::Service, 0o755),
        ("/var/log/obs", Owner::Service, 0o700),
        ("/run/playpen/observer", Owner::Root, 0o755),
        ("/run/playpen/observer/shared", Owner::Service, 0o755),
        ("/run/playpen/observer/operator", Owner::Root, 0o755),
        (
            "/run/playpen/observer/operator/1000",
            Owner::Operator(1000),
            0o700,
        ),
        (
            "/run/playpen/observer/operator/1001",
            Owner::Operator(1001),
            0o700,
        ),
    ]
    .into_iter()
    .map(|(p, o, m)| (p.to_owned(), o, m))
    .collect();
    assert_eq!(got, want);
    assert_eq!(cfg.ids(Owner::Service), (990, 991));
    assert_eq!(cfg.ids(Owner::Root), (0, 0));
    assert_eq!(cfg.ids(Owner::Operator(1001)), (1001, 0));
}

const SAMPLE_CONFIG: &str = include_str!("../../packaging/systemd/observer.conf");
const TMPFILES: &str = include_str!("../../packaging/systemd/playpen-observer.tmpfiles");
const SYSUSERS: &str = include_str!("../../packaging/systemd/playpen-observer.sysusers");
const UNIT: &str = include_str!("../../packaging/systemd/playpen-observer.service");

/// The packaged tmpfiles lines, as (path, owner, mode).
fn tmpfiles_dirs() -> Vec<(PathBuf, Owner, u32)> {
    TMPFILES
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            assert_eq!(w.len(), 6, "a tmpfiles line of six fields: {l}");
            assert_eq!(w[0], "d", "only d lines: {l}");
            assert_eq!(w[5], "-", "no age, so nothing is cleaned: {l}");
            let owner = match (w[3], w[4]) {
                ("root", "root") => Owner::Root,
                ("playpen-observer", "playpen-observer") => Owner::Service,
                other => panic!("an owner neither root nor the service's: {other:?} in {l}"),
            };
            let mode = u32::from_str_radix(w[2], 8).expect("an octal mode");
            (PathBuf::from(w[1]), owner, mode)
        })
        .collect()
}

/// The packaged files agree with the code: the sample configuration
/// parses once its IDs are filled in, the tmpfiles file makes exactly the
/// layout's directories for it (operator directories aside, which the
/// service makes) with the same owners and modes, plus root's 0755
/// directories above them; the user is the one the tmpfiles lines name;
/// the unit starts `observer serve` with the default configuration.
#[test]
fn the_packaged_files_agree_with_the_service_layout() {
    let text = SAMPLE_CONFIG
        .replace("@SERVICE_UID@", "990")
        .replace("@SERVICE_GID@", "990")
        .replace("@OPERATOR_UID@", "1000");
    let cfg = Config::parse(&text).expect("the sample configuration parses");
    let packaged = tmpfiles_dirs();
    let layout: Vec<(PathBuf, Owner, u32)> = cfg
        .layout()
        .into_iter()
        .filter(|d| !matches!(d.owner, Owner::Operator(_)))
        .map(|d| (d.path, d.owner, d.mode))
        .collect();
    for d in &layout {
        assert!(
            packaged.contains(d),
            "{d:?} is in the layout and not in the tmpfiles file"
        );
    }
    let tops = [&cfg.state_dir, &cfg.status_dir, &cfg.runtime_dir];
    for p in &packaged {
        let above_a_top = tops
            .iter()
            .any(|t| t.starts_with(&p.0) && t.as_path() != p.0.as_path());
        assert!(
            layout.contains(p) || (above_a_top && p.1 == Owner::Root && p.2 == 0o755),
            "{p:?} is in the tmpfiles file and is neither a layout directory nor root's 0755 directory above one"
        );
    }
    let users: Vec<&str> = SYSUSERS
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .collect();
    assert_eq!(users.len(), 1, "{users:?}");
    assert!(users[0].starts_with("u playpen-observer - "), "{users:?}");
    assert!(
        UNIT.lines().any(|l| l
            == format!(
                "ExecStart={} observer serve --config {CONFIG}",
                crate::observer::install::BIN
            )),
        "the unit does not start the service with {CONFIG}"
    );
    assert!(
        !UNIT
            .lines()
            .any(|l| l.starts_with("User=") || l.starts_with("Group=")),
        "the unit must start the service as root: it drops by itself"
    );
}

/// The unit does not bound the stop (bn-3aka, the lead's decision of
/// 2026-12-15): `TimeoutStopSec` is `infinity`, since the service does not
/// exit while an admitted run's origin has a live task, and a `SIGKILL` at a
/// timeout would leave that task running unobserved. When every task ends,
/// the stop still ends within [`STOP_SETTLE`], which covers
/// [`STOP_RESPONSES`], which the responses share, a margin of one whole
/// response for what is outside their waits, and two close drains. Nothing
/// else bounds its life or stop, and it kills only its own cgroup (bn-j1by,
/// review th-zbpdd7).
#[test]
fn the_units_stop_waits_for_the_origins_and_kills_only_its_own_cgroup() {
    let timeout: Vec<&str> = UNIT
        .lines()
        .filter_map(|l| l.strip_prefix("TimeoutStopSec="))
        .collect();
    assert_eq!(timeout, ["infinity"], "the unit's TimeoutStopSec");
    let longest = Procedure::SERVICE.longest(super::super::admission::LAUNCHER_WAIT);
    assert_eq!(longest, Duration::from_millis(5250));
    let drain = collect::Config::default().close_drain;
    assert!(
        STOP_RESPONSES + longest + drain * 2 <= STOP_SETTLE,
        "the closes after the responses fit the settle: {STOP_RESPONSES:?} + {longest:?} + 2 x {drain:?} > {STOP_SETTLE:?}"
    );
    assert!(
        drain * 2 <= STOP_CLOSE_GRACE,
        "a close after the last live task fits the grace: 2 x {drain:?} > {STOP_CLOSE_GRACE:?}"
    );
    let p = Procedure::SERVICE;
    assert!(
        p.forced == respond::Forcing::NONE && p.on_stop == respond::OnStop::Respond,
        "the service's procedure forces nothing: {p:?}"
    );
    for key in [
        "TimeoutSec=",
        "SendSIGKILL=",
        "RuntimeMaxSec=",
        "WatchdogSec=",
        "TimeoutAbortSec=",
        "FinalKillSignal=",
    ] {
        assert!(
            !UNIT.lines().any(|l| l.starts_with(key)),
            "the unit sets {key}, which can end the response"
        );
    }
    let modes: Vec<&str> = UNIT
        .lines()
        .filter_map(|l| l.strip_prefix("KillMode="))
        .collect();
    assert_eq!(modes, vec!["control-group"]);
}

/// The unit sets its own start timeout, room for recovery's responses and
/// a minute for the sensor's load and the probe run, so a host's lower
/// default cannot cut a start short (review R9 of bn-9e1y).
#[test]
fn the_unit_gives_the_start_recoverys_time_and_more() {
    let start: Vec<&str> = UNIT
        .lines()
        .filter_map(|l| l.strip_prefix("TimeoutStartSec="))
        .collect();
    assert_eq!(start, vec![START_TIMEOUT.as_secs().to_string().as_str()]);
    assert!(START_TIMEOUT >= RECOVERY_RESPONSES + Duration::from_secs(60));
}

/// `/proc/PID/status` of a process dropped to 990/991, abridged.
const DROPPED: &str = "\
Name:\tplaypen
Umask:\t0022
State:\tS (sleeping)
Uid:\t990\t990\t990\t990
Gid:\t991\t991\t991\t991
Groups:\t
NoNewPrivs:\t1
CapInh:\t0000000000000000
CapPrm:\t0000000000000000
CapEff:\t0000000000000000
CapBnd:\t0000000000000000
CapAmb:\t0000000000000000
";

#[test]
fn a_dropped_status_has_no_defect() {
    assert_eq!(drop_defects(DROPPED, 990, 991), Vec::<String>::new());
}

#[test]
fn each_privilege_left_is_a_defect() {
    for (from, to, want) in [
        (
            "CapBnd:\t0000000000000000",
            "CapBnd:\t000001ffffffffff",
            "CapBnd is Some(\"000001ffffffffff\"), not 0",
        ),
        (
            "CapInh:\t0000000000000000",
            "CapInh:\t0000000000000400",
            "CapInh is Some(\"0000000000000400\"), not 0",
        ),
        ("CapAmb:\t0000000000000000\n", "", "CapAmb is None, not 0"),
        (
            "NoNewPrivs:\t1",
            "NoNewPrivs:\t0",
            "NoNewPrivs is Some(\"0\"), not 1",
        ),
        (
            "Uid:\t990\t990\t990\t990",
            "Uid:\t990\t990\t0\t990",
            "Uid is Some([\"990\", \"990\", \"0\", \"990\"]), not 990 four times",
        ),
        (
            "Gid:\t991\t991\t991\t991",
            "Gid:\t991\t0\t991\t991",
            "Gid is Some([\"991\", \"0\", \"991\", \"991\"]), not 991 four times",
        ),
        (
            "Groups:\t",
            "Groups:\t10",
            "Groups is Some(\"10\"), not empty",
        ),
    ] {
        assert!(DROPPED.contains(from), "{from}");
        let status = DROPPED.replace(from, to);
        assert_eq!(drop_defects(&status, 990, 991), vec![want.to_owned()]);
    }
    // Another service UID than the one asked for.
    assert_eq!(drop_defects(DROPPED, 992, 991).len(), 1);
}

#[test]
fn a_status_field_is_matched_whole() {
    // "CapBnd" must not match a longer name that starts with it.
    let status = DROPPED.replace("CapBnd:\t0000000000000000", "CapBndX:\t0\nCapBnd:\t1");
    assert_eq!(
        drop_defects(&status, 990, 991),
        vec!["CapBnd is Some(\"1\"), not 0".to_owned()]
    );
    assert_eq!(status_field("A:\t x \n", "A"), Some("x"));
    assert_eq!(status_field("AB:\tx\n", "A"), None);
}

#[test]
fn ancestors_are_checked_from_the_root_down() {
    // / is root's and not writable by others on any host these tests run
    // on; a path below the user's own directory is not root's.
    assert_eq!(root_guarded(Path::new("/")), Ok(()));
    let tmp = std::env::temp_dir();
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let dir = tmp.join(format!("playpen-service-test-{}", std::process::id()));
    std::fs::create_dir(&dir).expect("mkdir");
    let e = ancestors_guarded(&dir.join("x")).expect_err("a directory of the user's");
    std::fs::remove_dir(&dir).expect("rmdir");
    assert!(
        e.contains("can be changed by a user other than root"),
        "{e}"
    );
}

/// A file of the test's own for a probe child to write.
fn scratch_file(name: &str) -> (std::fs::File, PathBuf) {
    let path = std::env::temp_dir().join(format!("playpen-service-{name}-{}", std::process::id()));
    let f = std::fs::File::create(&path).expect("create");
    (f, path)
}

/// th-3ea5bn: once the probe child was reaped, its PID may name another
/// process; the child's kill (and its drop) sends nothing then.
#[test]
fn a_reaped_child_is_not_signalled() {
    let (f, path) = scratch_file("reaped");
    let mut child = fork_probe(&f, &[], &[], &Outcomes::new(0).expect("map")).expect("fork");
    assert_eq!(nix::unistd::write(&child.go, b"g"), Ok(1));
    let end = Instant::now() + Duration::from_secs(10);
    let st = loop {
        if let Some(st) = child.try_reap().expect("waitpid") {
            break st;
        }
        assert!(Instant::now() < end, "the child did not exit");
        std::thread::sleep(Duration::from_millis(1));
    };
    assert_eq!(st, 0);
    assert!(!child.kill(), "a signal was sent to a reaped child's PID");
    drop(child);
    assert_eq!(std::fs::read(&path).expect("read").len(), 16);
    std::fs::remove_file(&path).expect("rm");
}

/// A child that is still parked is killed through its pidfd and reaped.
#[test]
fn a_running_child_is_killed_through_its_pidfd() {
    let (f, path) = scratch_file("running");
    let mut child = fork_probe(&f, &[], &[], &Outcomes::new(0).expect("map")).expect("fork");
    let pid = child.pid;
    assert!(child.kill(), "no signal was sent to the running child");
    assert_eq!(child.reaped, Some(128 + libc::SIGKILL));
    // Reaped: the PID is no child of ours any more.
    // SAFETY: a non-blocking wait for a PID that must not be our child.
    let r = unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
    assert_eq!(r, -1);
    drop(child);
    assert_eq!(std::fs::read(&path).expect("read").len(), 0);
    std::fs::remove_file(&path).expect("rm");
}

/// The descriptors of process `pid` that are open on `target`, a link of
/// `/proc/PID/fd`, each with its flags.
fn open_on(pid: i32, target: &Path) -> Vec<i32> {
    std::fs::read_dir(format!("/proc/{pid}/fd"))
        .expect("its descriptors")
        .flatten()
        .filter(|e| std::fs::read_link(e.path()).is_ok_and(|l| l == target))
        .map(|e| {
            let at = format!("/proc/{pid}/fdinfo/{}", e.file_name().display());
            std::fs::read_to_string(at)
                .expect("fdinfo")
                .lines()
                .find_map(|l| l.strip_prefix("flags:"))
                .and_then(|v| i32::from_str_radix(v.trim(), 8).ok())
                .expect("its flags")
        })
        .collect()
}

/// bn-110p: the parked child has closed its copies of the protected files
/// the service holds and of its own go pipe's write end.
#[test]
fn a_parked_probe_child_holds_no_protected_file_and_no_write_end_of_its_pipe() {
    let (f, path) = scratch_file("parked");
    let (_h, held_path) = scratch_file("held");
    let held = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(&held_path)
        .expect("open");
    let mut child = fork_probe(
        &f,
        &[held.as_raw_fd()],
        &[],
        &Outcomes::new(0).expect("map"),
    )
    .expect("fork");
    let go = std::fs::read_link(format!("/proc/self/fd/{}", child.go.as_raw_fd())).expect("go");
    let o_path = |fds: Vec<i32>| fds.iter().filter(|f| *f & libc::O_PATH != 0).count();
    let end = Instant::now() + Duration::from_secs(10);
    let (mut held_open, mut pipe);
    loop {
        held_open = o_path(open_on(child.pid, &held_path));
        pipe = open_on(child.pid, &go);
        if (held_open, pipe.len()) == (0, 1) || Instant::now() > end {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    child.kill();
    let ours = o_path(open_on(
        i32::try_from(std::process::id()).expect("pid"),
        &held_path,
    ));
    std::fs::remove_file(&path).expect("rm");
    std::fs::remove_file(&held_path).expect("rm");
    assert_eq!(held_open, 0, "the child holds the protected file");
    assert_eq!(pipe.len(), 1, "the child's ends of its go pipe: {pipe:?}");
    assert_eq!(pipe[0] & libc::O_ACCMODE, libc::O_RDONLY);
    assert_eq!(ours, 1, "the service's own copy");
}

/// bn-110p: a service that ends before the go byte leaves no child waiting:
/// it exits, having made no attempt and no write. Alone: another test's
/// fork would hold a copy of the pipe.
#[test]
fn a_probe_child_ends_with_a_service_that_dies_before_the_go_byte() {
    let out = crate::forked_tests::run_alone(
        "observer::service::tests::probe_child_without_a_service_alone",
        Duration::from_secs(60),
    );
    assert!(out.contains("PROBE-CHILD-ENDED"), "{out}");
}

#[test]
#[ignore = "run alone by a_probe_child_ends_with_a_service_that_dies_before_the_go_byte"]
fn probe_child_without_a_service_alone() {
    let (f, path) = scratch_file("orphan");
    let root = File::open("/").expect("open");
    let out = Outcomes::new(1).expect("map");
    let mut child = fork_probe(
        &f,
        &[],
        &[(root.as_raw_fd(), super::super::guard::What::Dir)],
        &out,
    )
    .expect("fork");
    // As the service's end does.
    child.go = File::open("/dev/null").expect("open").into();
    let end = Instant::now() + Duration::from_secs(10);
    let st = loop {
        if let Some(st) = child.try_reap().expect("waitpid") {
            break st;
        }
        assert!(Instant::now() < end, "the child still waits");
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(st, 2);
    assert_eq!(out.read(), [super::super::guard::NOT_MADE]);
    assert_eq!(std::fs::read(&path).expect("read").len(), 0);
    std::fs::remove_file(&path).expect("rm");
    eprintln!("PROBE-CHILD-ENDED");
}

/// The child's attempts reach the service, each in its own slot, before
/// its writes.
#[test]
fn the_probe_childs_attempts_reach_the_service_in_order() {
    use super::super::guard::What;
    let (f, path) = scratch_file("attempts");
    let root = File::open("/").expect("open");
    let exe = File::open("/proc/self/exe").expect("open");
    let out = Outcomes::new(3).expect("map");
    let attempts = [
        (root.as_raw_fd(), What::Dir),
        // A file is no directory: ENOTDIR.
        (exe.as_raw_fd(), What::Dir),
        (exe.as_raw_fd(), What::File),
    ];
    let mut child = fork_probe(&f, &[], &attempts, &out).expect("fork");
    assert_eq!(out.read(), [super::super::guard::NOT_MADE; 3]);
    assert_eq!(nix::unistd::write(&child.go, b"g"), Ok(1));
    let end = Instant::now() + Duration::from_secs(10);
    while child.try_reap().expect("waitpid").is_none() {
        assert!(Instant::now() < end, "the child did not exit");
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(child.reaped, Some(0));
    assert_eq!(out.read(), [0, libc::ENOTDIR, 0]);
    assert_eq!(std::fs::read(&path).expect("read").len(), 16);
    std::fs::remove_file(&path).expect("rm");
}

#[test]
fn notify_reaches_a_path_and_an_abstract_socket() {
    use std::os::linux::net::SocketAddrExt as _;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let path = std::env::temp_dir().join(format!("playpen-notify-{}", std::process::id()));
    let rx = UnixDatagram::bind(&path).expect("bind");
    let n = Notify::connect(path.as_os_str()).expect("connect");
    n.send("READY=1").expect("send");
    let mut buf = [0_u8; 64];
    let k = rx.recv(&mut buf).expect("recv");
    assert_eq!(&buf[..k], b"READY=1");
    std::fs::remove_file(&path).expect("rm");

    let name = format!("playpen-notify-test-{}", std::process::id());
    let rx =
        UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(name.as_bytes()).expect("addr"))
            .expect("bind abstract");
    let n = Notify::connect(std::ffi::OsStr::new(&format!("@{name}"))).expect("connect");
    n.send("READY=1").expect("send");
    let k = rx.recv(&mut buf).expect("recv");
    assert_eq!(&buf[..k], b"READY=1");

    for bad in ["", "relative/sock", "x"] {
        assert!(
            Notify::connect(std::ffi::OsStr::new(bad)).is_err(),
            "{bad:?}"
        );
    }
}

/// Every asynchronous signal that would end the service is a stop request
/// (review S7 of bn-3aka: `SIGHUP` once ended it with its runs alive):
/// blocked, seen pending, and taken as itself; the faults too, sent as a
/// process would send them (review th-248383), and every real-time signal,
/// 32 to 64, the C library's own too (review R1 of the recheck). `SIGPIPE`
/// is not in the set but ignored, nor are `SIGKILL`, `SIGSTOP` and the
/// signals whose default does nothing, continues or stops. The signals are
/// raised at a thread of this test's own, whose mask alone changes; it sets
/// the mask as [`block_stop_signals`] does, which refuses a process with
/// more than one thread (below).
#[test]
fn every_terminating_signal_is_blocked_and_taken_as_a_stop() {
    let set: Vec<libc::c_int> = stop_signals().collect();
    let mut want_in = vec![
        libc::SIGTERM,
        libc::SIGINT,
        libc::SIGHUP,
        libc::SIGQUIT,
        libc::SIGUSR1,
        libc::SIGUSR2,
        libc::SIGALRM,
        libc::SIGVTALRM,
        libc::SIGPROF,
        libc::SIGXCPU,
        libc::SIGXFSZ,
        libc::SIGIO,
        libc::SIGPWR,
        libc::SIGSTKFLT,
        libc::SIGABRT,
        libc::SIGTRAP,
        libc::SIGSEGV,
        libc::SIGBUS,
        libc::SIGFPE,
        libc::SIGILL,
        libc::SIGSYS,
    ];
    want_in.extend(32..=64);
    for &sig in &want_in {
        assert!(set.contains(&sig), "signal {sig} is not a stop signal");
    }
    let not = [
        libc::SIGKILL,
        libc::SIGSTOP,
        libc::SIGPIPE,
        libc::SIGCHLD,
        libc::SIGCONT,
        libc::SIGTSTP,
        libc::SIGTTIN,
        libc::SIGTTOU,
        libc::SIGURG,
        libc::SIGWINCH,
    ];
    for sig in not {
        assert!(!set.contains(&sig), "signal {sig} is a stop signal");
    }
    // Signals 1 to 64 are each a stop or one of the few that are not.
    assert_eq!(set.len() + not.len(), 64, "{set:?}");
    let taken = std::thread::spawn(|| {
        block_calling_thread(STOP_MASK).expect("block");
        // SAFETY: ignoring SIGPIPE, as block_stop_signals does.
        assert_ne!(
            unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) },
            libc::SIG_ERR
        );
        let mask = STOP_MASK;
        let mut taken = Vec::new();
        for sig in stop_signals() {
            assert!(!stop_pending(mask), "a stop pending before signal {sig}");
            // SAFETY: tgkill sends `sig` to this thread, which blocks it
            // (raw, as the C libraries' raise may refuse their own).
            assert_eq!(
                unsafe { libc::syscall(libc::SYS_tgkill, libc::getpid(), libc::gettid(), sig) },
                0,
                "tgkill {sig}"
            );
            assert!(stop_pending(mask), "signal {sig} is not seen pending");
            taken.push(stop_requested(mask));
        }
        assert_eq!(stop_requested(mask), None);
        // SIGPIPE is ignored, so a sent one is discarded and ends nothing.
        // SAFETY: raise sends SIGPIPE to this thread; it is ignored.
        assert_eq!(unsafe { libc::raise(libc::SIGPIPE) }, 0, "raise SIGPIPE");
        assert!(!stop_pending(mask), "SIGPIPE is pending");
        taken
    })
    .join()
    .expect("the signals' thread");
    let want: Vec<Option<libc::c_int>> = set.into_iter().map(Some).collect();
    assert_eq!(taken, want);
}

/// The C library's own real-time signals are stops like the others
/// (review R1 of the recheck of bn-3aka): glibc keeps 32 and 33 and musl
/// 32 to 34, refused by their `sigaddset` and `sigprocmask`, so a mask set
/// through them left those signals to end the service at once. In a forked
/// child, single-threaded as the service is, [`block_stop_signals`] blocks
/// them: each, sent to the process by the raw `kill` system call, is
/// pending, not fatal, and taken as itself. The child exits 0; one killed
/// by a signal fails the test, which runs on both C libraries.
#[test]
fn the_c_librarys_own_signals_are_stops_too() {
    // SAFETY: the child calls only what allocates nothing (open, read,
    // rt_sig* and kill system calls, _exit).
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
    if pid == 0 {
        let code = (|| {
            let Ok(mask) = block_stop_signals() else {
                return 3;
            };
            for sig in [32, 33, 34] {
                if stop_pending(mask) {
                    return 4;
                }
                // SAFETY: kill sends `sig` to this process, which blocks it.
                if unsafe { libc::syscall(libc::SYS_kill, libc::getpid(), sig) } != 0 {
                    return 5;
                }
                if !stop_pending(mask) {
                    return 6;
                }
                if stop_requested(mask) != Some(sig) {
                    return 7;
                }
            }
            0
        })();
        // SAFETY: the child never returns.
        unsafe { libc::_exit(code) };
    }
    let mut st = 0;
    // SAFETY: reaping our own child.
    assert_eq!(unsafe { libc::waitpid(pid, &raw mut st, 0) }, pid);
    assert!(
        libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
        "the child's status {st:#x}: exit {}, killed by signal {}",
        if libc::WIFEXITED(st) {
            libc::WEXITSTATUS(st)
        } else {
            -1
        },
        if libc::WIFSIGNALED(st) {
            libc::WTERMSIG(st)
        } else {
            0
        }
    );
}

/// [`block_stop_signals`] refuses a process with more than one thread
/// (review R1 of the recheck of bn-3aka): blocking the C library's own
/// signals is safe only with one, and the mask is the calling thread's.
/// This test holds a second thread of its own while it asks.
#[test]
fn the_stop_signals_are_not_blocked_with_a_second_thread() {
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let held = std::thread::spawn(move || {
        let _ = rx.recv();
    });
    assert!(
        thread_count().is_some_and(|n| n >= 2),
        "{:?}",
        thread_count()
    );
    let e = block_stop_signals().expect_err("blocked with a second thread");
    assert!(e.contains("only with one thread"), "{e}");
    drop(tx);
    held.join().expect("the held thread");
}

/// The stop's notifications do not wait (review N3 of bn-3aka): to a
/// socket nobody reads, `send_now` fails with `WouldBlock` once the queue
/// is full, where `send` would wait for the reader. It runs on a thread of
/// its own, so a send that waits fails the test instead of hanging it.
#[test]
fn a_stop_notification_to_a_full_socket_does_not_wait() {
    use std::os::unix::net::UnixDatagram;
    let path = std::env::temp_dir().join(format!("playpen-notify-full-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let rx = UnixDatagram::bind(&path).expect("bind");
    let n = Notify::connect(path.as_os_str()).expect("connect");
    let (tx, done) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut sent = 0_u32;
        let r = loop {
            match n.send_now("STATUS=stopping: waiting for 1 admitted run(s) to close") {
                Ok(()) if sent < 1_000_000 => sent += 1,
                other => break other.map_err(|e| e.kind()),
            }
        };
        let _ = tx.send((sent, r));
    });
    let (sent, r) = done
        .recv_timeout(Duration::from_secs(20))
        .expect("send_now waited for a reader");
    assert!(sent > 0, "nothing was sent");
    assert_eq!(
        r,
        Err(io::ErrorKind::WouldBlock),
        "after {sent} notification(s)"
    );
    drop(rx);
    std::fs::remove_file(&path).expect("rm");
}

/// After a journal failure the stop's `STATUS=` texts keep it in front
/// (review N6 of bn-3aka); without one they are the texts alone.
#[test]
fn a_stop_status_keeps_the_journal_failure_in_front() {
    assert_eq!(
        stop_status(None, "stopping: ending 1 admitted run(s)"),
        "STATUS=stopping: ending 1 admitted run(s)"
    );
    assert_eq!(
        stop_status(Some(28), "stopping: waiting for 1 admitted run(s) to close"),
        "STATUS=journal failure errno 28; stopping: waiting for 1 admitted run(s) to close"
    );
}

/// The service ignores `SIGPIPE` itself (review th-248383), not trusting
/// the Rust runtime's: in a child that put `SIGPIPE` back to its default,
/// [`block_stop_signals`] makes a raised `SIGPIPE` end nothing, and the
/// child exits 0 instead of dying by it. The child calls only what
/// allocates nothing, as it must after a fork of this multi-threaded test.
#[test]
fn the_service_ignores_sigpipe_whatever_it_inherited() {
    // SAFETY: the child calls signal, raise and _exit and what
    // block_stop_signals calls, which allocates nothing unless it fails.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
    if pid == 0 {
        // SAFETY: as above; the child never returns.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            let code = if block_stop_signals().is_ok() && libc::raise(libc::SIGPIPE) == 0 {
                0
            } else {
                3
            };
            libc::_exit(code);
        }
    }
    let mut st = 0;
    // SAFETY: reaping our own child.
    assert_eq!(unsafe { libc::waitpid(pid, &raw mut st, 0) }, pid);
    assert!(
        libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
        "the child's status {st:#x}: killed by signal {}",
        if libc::WIFSIGNALED(st) {
            libc::WTERMSIG(st)
        } else {
            0
        }
    );
}

/// A ring of `left` records of no run (they do not decode: counted, and
/// charged to no open run, since none is), for the serving loop's wait.
struct Backlog {
    left: u64,
    read: u64,
    /// The sensor's lost socket releases (`G_RELEASE_LOST`).
    lost: u64,
    /// Their read fails with this errno.
    lost_fails: Option<i32>,
}

impl collect::Source for Backlog {
    fn next_record(&mut self, f: &mut dyn FnMut(&[u8])) -> bool {
        if self.left == 0 {
            return false;
        }
        self.left -= 1;
        self.read += 1;
        f(&[0_u8; 8]);
        true
    }
    fn counters(&self, _slot: u64) -> std::io::Result<crate::observer::origin::RunCounters> {
        Ok(crate::observer::origin::RunCounters::default())
    }
    fn misses(&self) -> std::io::Result<Vec<crate::observer::load::Misses>> {
        Ok(Vec::new())
    }
    fn fown_lost(&self) -> std::io::Result<u64> {
        Ok(0)
    }
    fn release_lost(&self) -> std::io::Result<u64> {
        self.lost_fails
            .map_or(Ok(self.lost), |e| Err(std::io::Error::from_raw_os_error(e)))
    }
    /// One unit a record, as the positions count.
    fn ring_bytes(&self) -> u64 {
        1000
    }
    fn positions(&self) -> collect::RingPositions {
        collect::RingPositions {
            consumer: self.read,
            producer: self.read + self.left,
        }
    }
    fn epoch(&self) -> u64 {
        1
    }
    fn closure(
        &self,
        _slot: u64,
        _holder: u64,
    ) -> std::io::Result<Option<crate::observer::origin::RunCounters>> {
        Ok(None)
    }
    fn helper_matched(
        &self,
        _slot: u64,
        _holder: u64,
    ) -> std::io::Result<Option<collect::HelperState>> {
        Ok(None)
    }
}

/// bn-314e: the serving loop does not wait while the collector's last turn
/// ended at its bound with records left in the ring, and waits its idle
/// time once a turn drained it. A 10 ms wait at every turn held the drain
/// below the rate one run fills the ring at.
#[test]
fn the_serving_loop_waits_only_once_the_ring_is_drained() {
    use crate::observer::journal::tests::{config, start, tmpdir};
    let dir = tmpdir("serving-wait");
    let cfg = collect::Config {
        turn_records: 100,
        ..collect::Config::default()
    };
    let mut c = Collector::new(1, start(&config(&dir)), cfg, &[]).expect("collector");
    assert_eq!(serving_wait(&c), Duration::ZERO, "no turn has run yet");
    let mut src = Backlog {
        left: 250,
        read: 0,
        lost: 0,
        lost_fails: None,
    };
    let turn = c.poll(&mut src, Instant::now());
    assert_eq!((turn.read, turn.drained), (100, false));
    assert_eq!(serving_wait(&c), Duration::ZERO, "records are left");
    c.poll(&mut src, Instant::now());
    let turn = c.poll(&mut src, Instant::now());
    assert!(turn.drained);
    assert_eq!(serving_wait(&c), IDLE, "the ring is drained");
    src.left = 1;
    let turn = c.poll(&mut src, Instant::now());
    assert_eq!((turn.read, turn.drained), (1, true));
    assert_eq!(serving_wait(&c), IDLE);
}

/// bn-ut3f: once each [`LAG_EVERY`] at most, the serving loop says when the
/// collector fell behind the ring since its last line: the turns that ended
/// behind, the ring's fill at its peak, the longest journal sync wait and
/// the sensor's lost socket releases; a `STATUS=` and a status-log line.
/// A look within [`LAG_EVERY`] of the last says nothing, however far
/// behind; one that finds the collector kept up after a line says so in
/// `STATUS=` alone; a rise in the lost releases is said with no turn
/// behind.
#[test]
fn the_lag_line_says_how_far_the_collector_fell_behind_at_most_once_each_interval() {
    use crate::observer::journal::tests::{config, start, tmpdir};
    let dir = tmpdir("lag-line");
    let cfg = collect::Config {
        turn_records: 100,
        ..collect::Config::default()
    };
    let mut c = Collector::new(1, start(&config(&dir)), cfg, &[]).expect("collector");
    let mut src = Backlog {
        left: 250,
        read: 0,
        lost: 0,
        lost_fails: None,
    };
    let mut r = LagReport::default();
    let t0 = Instant::now();
    assert_eq!(lag_turn(&mut c, &src, t0, &mut r), None, "nothing to say");
    // A turn ends behind with 250 records of a ring of 1000 at its peak.
    let turn = c.poll(&mut src, t0);
    assert_eq!((turn.read, turn.drained), (100, false));
    assert_eq!(
        lag_turn(&mut c, &src, t0 + LAG_EVERY / 2, &mut r),
        None,
        "within the interval of the last look"
    );
    let line = lag_turn(&mut c, &src, t0 + LAG_EVERY, &mut r).expect("a line");
    assert_eq!(
        line.status,
        "STATUS=collector behind the ring in 1 turn(s): peak fill 25.0% of 1000 bytes, longest journal sync wait 0 ms, socket releases lost 0"
    );
    assert_eq!(
        line.log.as_deref(),
        Some(
            "LAG behind-turns=1 peak-fill=25.0% peak-bytes=250 ring-bytes=1000 sync-wait-ms=0 release-lost=0"
        )
    );
    // Behind again at once: the peak started over (150 left), and the next
    // line waits for the interval.
    let turn = c.poll(&mut src, t0);
    assert_eq!((turn.read, turn.drained), (100, false));
    let t1 = t0 + LAG_EVERY;
    for after in [
        Duration::from_millis(1),
        LAG_EVERY / 2,
        LAG_EVERY.saturating_sub(Duration::from_millis(1)),
    ] {
        assert_eq!(
            lag_turn(&mut c, &src, t1 + after, &mut r),
            None,
            "{after:?} after a line"
        );
    }
    let line = lag_turn(&mut c, &src, t1 + LAG_EVERY, &mut r).expect("a second line");
    assert_eq!(
        line.log.as_deref(),
        Some(
            "LAG behind-turns=1 peak-fill=15.0% peak-bytes=150 ring-bytes=1000 sync-wait-ms=0 release-lost=0"
        )
    );
    // Drained: the next look says the collector keeps up, in STATUS= alone,
    // and the one after says nothing.
    let turn = c.poll(&mut src, t0);
    assert!(turn.drained);
    let t2 = t1 + LAG_EVERY;
    let line = lag_turn(&mut c, &src, t2 + LAG_EVERY, &mut r).expect("keeping up");
    assert_eq!(
        line,
        LagLine {
            status: "STATUS=collector keeping up with the ring".to_owned(),
            log: None
        }
    );
    assert_eq!(lag_turn(&mut c, &src, t2 + 2 * LAG_EVERY, &mut r), None);
    // Lost releases rising are said with no turn behind, as lost releases
    // and not as a collector behind (review th-32qt7q).
    src.lost = 3;
    let line = lag_turn(&mut c, &src, t2 + 3 * LAG_EVERY, &mut r).expect("releases lost");
    assert_eq!(
        line.status,
        "STATUS=socket releases lost for want of ring space: peak fill 5.0% of 1000 bytes, longest journal sync wait 0 ms, socket releases lost 3"
    );
    assert_eq!(
        line.log.as_deref(),
        Some(
            "LAG behind-turns=0 peak-fill=5.0% peak-bytes=50 ring-bytes=1000 sync-wait-ms=0 release-lost=3"
        )
    );
    // The next look with no new loss clears that STATUS=, and the one
    // after says nothing.
    assert_eq!(
        lag_turn(&mut c, &src, t2 + 4 * LAG_EVERY, &mut r),
        Some(LagLine {
            status: "STATUS=collector keeping up with the ring".to_owned(),
            log: None
        }),
        "the releases' STATUS= cleared"
    );
    assert_eq!(
        lag_turn(&mut c, &src, t2 + 5 * LAG_EVERY, &mut r),
        None,
        "said"
    );
}

/// bn-ut3f, review th-33opii: a look that cannot read the sensor's lost
/// socket releases says so once, and an unknown count is not taken for
/// recovery: the warning stays until they read again.
#[test]
fn an_unreadable_release_count_is_said_and_does_not_clear_the_warning() {
    use crate::observer::journal::tests::{config, start, tmpdir};
    let dir = tmpdir("lag-unread");
    let mut c = Collector::new(1, start(&config(&dir)), collect::Config::default(), &[])
        .expect("collector");
    let mut src = Backlog {
        left: 0,
        read: 0,
        lost: 0,
        lost_fails: None,
    };
    let mut r = LagReport::default();
    // Lost releases said, then unreadable: the failed read is said once,
    // and an unknown count does not clear the warning (review th-33opii).
    src.lost = 5;
    let t3 = Instant::now();
    assert!(
        lag_turn(&mut c, &src, t3, &mut r).is_some(),
        "releases lost"
    );
    src.lost_fails = Some(libc::EIO);
    let line = lag_turn(&mut c, &src, t3 + LAG_EVERY, &mut r).expect("the read failed");
    assert_eq!(
        line.status,
        "STATUS=socket releases lost cannot be read: peak fill 0.0% of 1000 bytes, longest journal sync wait 0 ms, socket releases lost unread(5)"
    );
    assert_eq!(
        line.log.as_deref(),
        Some(
            "LAG behind-turns=0 peak-fill=0.0% peak-bytes=0 ring-bytes=1000 sync-wait-ms=0 release-lost=unread(5)"
        )
    );
    for k in 2..4 {
        assert_eq!(
            lag_turn(&mut c, &src, t3 + k * LAG_EVERY, &mut r),
            None,
            "still unread: neither said again nor cleared"
        );
    }
    // Read again, with no new loss: cleared.
    src.lost_fails = None;
    assert_eq!(
        lag_turn(&mut c, &src, t3 + 4 * LAG_EVERY, &mut r),
        Some(LagLine {
            status: "STATUS=collector keeping up with the ring".to_owned(),
            log: None
        }),
        "read again"
    );
    // A first look that cannot read them says so too.
    let mut fresh = LagReport::default();
    src.lost_fails = Some(libc::EPERM);
    let line = lag_turn(&mut c, &src, t3 + 5 * LAG_EVERY, &mut fresh).expect("unread at once");
    assert!(
        line.status
            .starts_with("STATUS=socket releases lost cannot be read: "),
        "{}",
        line.status
    );
}

/// bn-ut3f: the service reads `G_RELEASE_LOST` from the `gc` slot the
/// sensor counts it in.
#[test]
fn the_release_lost_slot_is_the_sensors() {
    let src = include_str!("bpf/sensor.bpf.c");
    let line = src
        .lines()
        .find(|l| l.starts_with("enum { G_RESERVE_NORUN"))
        .expect("the gc enum");
    let names: Vec<&str> = line
        .trim_start_matches("enum {")
        .trim_end_matches("};")
        .split(',')
        .map(|n| n.split('=').next().unwrap_or("").trim())
        .collect();
    let at = |name: &str| names.iter().position(|n| *n == name).expect(name);
    assert_eq!(
        u32::try_from(at("G_RELEASE_LOST")).ok(),
        Some(crate::observer::guard::G_RELEASE_LOST)
    );
    assert_eq!(
        u32::try_from(at("G_FOWN_LOST")).ok(),
        Some(crate::observer::guard::G_FOWN_LOST)
    );
    assert_eq!(
        u32::try_from(at("G_HELPER_CAS_REFUSED")).ok(),
        Some(crate::observer::guard::G_HELPER_CAS_REFUSED)
    );
}
