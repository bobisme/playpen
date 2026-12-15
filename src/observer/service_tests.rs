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

/// The unit never kills the service while it waits for its admitted runs
/// (`TimeoutStopSec=infinity`, and nothing else that bounds its life or
/// stop), and kills only its own cgroup (bn-j1by, review th-zbpdd7).
#[test]
fn the_unit_waits_for_the_runs_and_kills_only_its_own_cgroup() {
    let timeout: Vec<&str> = UNIT
        .lines()
        .filter_map(|l| l.strip_prefix("TimeoutStopSec="))
        .collect();
    assert_eq!(timeout, vec!["infinity"], "the stop waits for every run");
    for key in [
        "TimeoutSec=",
        "RuntimeMaxSec=",
        "WatchdogSec=",
        "TimeoutAbortSec=",
        "FinalKillSignal=",
    ] {
        assert!(
            !UNIT.lines().any(|l| l.starts_with(key)),
            "the unit sets {key}, which can end the wait"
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
    let mut child = fork_probe(&f).expect("fork");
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
    let mut child = fork_probe(&f).expect("fork");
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
