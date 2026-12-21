use super::*;
use std::os::fd::{AsFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

/// `/proc/devices` of the 7.3.8 reference host, with the packet drivers'
/// regions as a guest that loaded them lists them (231 holds RDMA's MAD
/// and verbs regions), and a block section whose majors and names must not
/// be read as char ones.
const DEVICES: &str = "Character devices:
  1 mem
  4 /dev/vc/0
  4 tty
  4 ttyS
  5 /dev/tty
  5 /dev/console
  5 /dev/ptmx
 10 misc
108 ppp
128 ptm
136 pts
231 infiniband_mad
231 infiniband_verbs
240 vfio-dev
241 vfio
245 uio
246 vhost-vdpa
247 ipvtap
248 macvtap
249 rtc
250 dma_heap
511 aux

Block devices:
  8 sd
200 macvtap
254 virtblk
";

/// `/proc/misc` of the same host, with the packet drivers' devices.
const MISC: &str = "200 tun
238 vhost-net
241 vhost-vsock
122 rdma_cm
196 vfio
229 fuse
223 uinput
232 kvm
";

fn packet(driver: &'static str, registered: &str) -> Kind {
    Kind::Packet {
        driver,
        registered: registered.to_owned(),
    }
}

/// Each packet device the bone names, by its number: tun 10:200,
/// vhost-net 10:238, macvtap's and ipvtap's dynamic majors, PPP 108,
/// InfiniBand 231 (MAD at minor 0, verbs at 192), and the others of
/// `DEVICE_FOPS`.
#[test]
fn packet_devices_are_named_by_their_driver() {
    let cases = [
        (10, 200, packet("tun", "misc device \"tun\"")),
        (10, 238, packet("vhost_net", "misc device \"vhost-net\"")),
        (
            10,
            241,
            packet("vhost_vsock", "misc device \"vhost-vsock\""),
        ),
        (10, 122, packet("rdma_ucm", "misc device \"rdma_cm\"")),
        (10, 196, packet("vfio", "misc device \"vfio\"")),
        (108, 0, packet("ppp_generic", "char region \"ppp\"")),
        (108, 3, packet("ppp_generic", "char region \"ppp\"")),
        (231, 0, packet("ib_umad", "char region \"infiniband_mad\"")),
        (
            231,
            192,
            packet("ib_umad", "char region \"infiniband_mad\""),
        ),
        (248, 7, packet("tap", "char region \"macvtap\"")),
        (247, 0, packet("tap", "char region \"ipvtap\"")),
        (246, 0, packet("vhost_vdpa", "char region \"vhost-vdpa\"")),
        (241, 0, packet("vfio", "char region \"vfio\"")),
        (240, 0, packet("vfio", "char region \"vfio-dev\"")),
        (245, 0, packet("uio", "char region \"uio\"")),
    ];
    for (major, minor, want) in cases {
        assert_eq!(
            kind_of(major, minor, DEVICES, MISC),
            want,
            "{major}:{minor}"
        );
    }
}

/// The streams people give: `/dev/null`, `/dev/zero`, `/dev/urandom`
/// (mem 1:3, 1:5, 1:9), virtual consoles and serial lines (4), `/dev/tty`,
/// `/dev/console` and `/dev/ptmx` (5:0, 5:1, 5:2), pseudo-terminals (136,
/// and 128 for a BSD master), and misc devices of other drivers. The block
/// section's 200 "macvtap" is not a char major.
#[test]
fn ordinary_devices_are_let_through() {
    for (major, minor) in [
        (1, 3),
        (1, 5),
        (1, 9),
        (4, 1),
        (4, 64),
        (5, 0),
        (5, 1),
        (5, 2),
        (136, 4),
        (128, 0),
        (10, 229),
        (10, 223),
        (249, 0),
    ] {
        let k = kind_of(major, minor, DEVICES, MISC);
        assert!(matches!(k, Kind::Other { .. }), "{major}:{minor}: {k:?}");
        assert_eq!(
            refusal("standard output", "/dev/x", libc::makedev(major, minor), &k),
            None
        );
    }
    assert_eq!(
        kind_of(4, 64, DEVICES, MISC),
        Kind::Other {
            registered: "char region \"/dev/vc/0\", \"tty\", \"ttyS\"".to_owned()
        }
    );
}

/// Fails closed: a misc minor `/proc/misc` does not list, a major
/// `/proc/devices` does not list (as a static node of a driver not loaded,
/// opened `O_PATH`), a block major only, and empty tables are refused.
#[test]
fn a_device_that_cannot_be_named_is_unknown_and_refused() {
    for (major, minor, devices, misc, why) in [
        (
            10,
            250,
            DEVICES,
            MISC,
            "/proc/misc lists no misc device 250",
        ),
        (10, 200, DEVICES, "", "/proc/misc lists no misc device 200"),
        (
            300,
            0,
            DEVICES,
            MISC,
            "/proc/devices lists no char major 300",
        ),
        (
            254,
            0,
            DEVICES,
            MISC,
            "/proc/devices lists no char major 254",
        ),
        (108, 0, "", MISC, "/proc/devices lists no char major 108"),
        (
            108,
            0,
            "Block devices:\n108 ppp\n",
            MISC,
            "/proc/devices lists no char major 108",
        ),
    ] {
        let k = kind_of(major, minor, devices, misc);
        assert_eq!(k, Kind::Unknown(why.to_owned()), "{major}:{minor}");
        let r = refusal("standard input", "/dev/x", libc::makedev(major, minor), &k)
            .unwrap_or_else(|| panic!("{major}:{minor} let through"));
        assert!(
            r.starts_with(&format!(
                "standard input is /dev/x (character device {major}:{minor}), whose driver playpen cannot name ({why})"
            )),
            "{r}"
        );
    }
}

#[test]
fn the_refusal_names_the_stream_the_path_the_number_and_the_driver() {
    let k = kind_of(10, 200, DEVICES, MISC);
    let r = refusal(
        "standard output",
        "/dev/net/tun",
        libc::makedev(10, 200),
        &k,
    )
    .unwrap_or_else(|| panic!("let through"));
    assert!(
        r.starts_with("standard output is /dev/net/tun (character device 10:200, misc device \"tun\" of the packet driver tun), through which the command could put packets on the host's network without a socket, outside the filter."),
        "{r}"
    );
    assert!(r.contains("< /dev/null"), "{r}");
}

/// The drivers here are the sensor's (`observer::load::DEVICE_FOPS`,
/// bn-1bh9), each named by at least one registration, and no other.
#[test]
fn the_drivers_are_the_sensors() {
    use crate::observer::load::DEVICE_FOPS;
    let here: Vec<&str> = PACKET_REGIONS
        .iter()
        .chain(PACKET_MISC)
        .map(|(_, d)| *d)
        .collect();
    for (_, d) in DEVICE_FOPS {
        assert!(
            here.contains(d),
            "{d} of DEVICE_FOPS has no registration here"
        );
    }
    for d in &here {
        assert!(
            DEVICE_FOPS.iter().any(|(_, s)| s == d),
            "{d} is not a driver of DEVICE_FOPS"
        );
    }
}

/// Opens `path` with `O_PATH` (no driver is opened, nothing loaded).
fn o_path(path: &str) -> Option<OwnedFd> {
    let p = std::ffi::CString::new(path).ok()?;
    // SAFETY: open of a NUL-terminated path.
    let fd = unsafe { libc::open(p.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    // SAFETY: a descriptor this call opened, owned once.
    (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) })
}

/// On this host's own `/proc`, the ordinary streams' devices are named
/// and let through, by their nodes' numbers: `/dev/null`, `/dev/zero`,
/// `/dev/urandom`, `/dev/random`, `/dev/full`, `/dev/tty`, `/dev/console`,
/// `/dev/ptmx`, `/dev/tty0` to `/dev/tty2`, `/dev/ttyS0`, every node of
/// `/dev/pts` there is, and a new pseudo-terminal's both ends, open. The
/// fail-closed rule refuses none of them.
#[test]
fn this_hosts_ordinary_streams_are_let_through() {
    let mut nodes: Vec<String> = [
        "/dev/null",
        "/dev/zero",
        "/dev/urandom",
        "/dev/random",
        "/dev/full",
        "/dev/tty",
        "/dev/console",
        "/dev/ptmx",
        "/dev/tty0",
        "/dev/tty1",
        "/dev/tty2",
        "/dev/ttyS0",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    if let Ok(d) = std::fs::read_dir("/dev/pts") {
        nodes.extend(d.flatten().map(|e| e.path().display().to_string()));
    }
    let mut judged = 0;
    for n in &nodes {
        let Ok(m) = std::fs::metadata(n) else {
            continue;
        };
        if !m.file_type().is_char_device() {
            continue;
        }
        let k = kind(m.rdev());
        assert!(matches!(k, Kind::Other { .. }), "{n}: {k:?}");
        judged += 1;
    }
    assert!(judged >= 6, "only {judged} of {nodes:?} judged");
    let pty = nix::pty::openpty(None, None).unwrap_or_else(|e| panic!("{e}"));
    for (end, fd) in [("master", pty.master.as_fd()), ("slave", pty.slave.as_fd())] {
        assert_eq!(stream_refusal("standard output", fd), None, "pty {end}");
    }
    let null = std::fs::File::open("/dev/null").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(stream_refusal("standard input", null.as_fd()), None);
    let null_path = o_path("/dev/null").unwrap_or_else(|| panic!("O_PATH /dev/null"));
    assert_eq!(stream_refusal("standard input", null_path.as_fd()), None);
    let (r, w) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(stream_refusal("standard input", r.as_fd()), None);
    assert_eq!(stream_refusal("standard output", w.as_fd()), None);
    let exe = std::fs::File::open("/proc/self/exe").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(stream_refusal("standard input", exe.as_fd()), None);
}

/// `/dev/net/tun`, `/dev/vhost-net` and `/dev/ppp` opened `O_PATH` (which
/// `fstat` reads, and through `/proc/self/fd` the command could open), and
/// a `dup` of each, are refused: by driver when it is loaded, as unknown
/// when it is not (a static node).
#[test]
fn this_hosts_packet_device_nodes_are_refused_even_o_path() {
    let mut seen = 0;
    for (path, driver) in [
        ("/dev/net/tun", "tun"),
        ("/dev/vhost-net", "vhost_net"),
        ("/dev/ppp", "ppp_generic"),
    ] {
        let Some(fd) = o_path(path) else {
            eprintln!("{path}: not on this host");
            continue;
        };
        seen += 1;
        let copy = fd.try_clone().unwrap_or_else(|e| panic!("{e}"));
        for f in [&fd, &copy] {
            let r = stream_refusal("standard error", f.as_fd())
                .unwrap_or_else(|| panic!("{path} let through"));
            assert!(
                r.starts_with(&format!("standard error is {path} (character device ")),
                "{r}"
            );
            let named = format!("of the packet driver {driver})");
            assert!(
                r.contains(&named) || r.contains("whose driver playpen cannot name"),
                "{r}"
            );
        }
    }
    eprintln!("{seen} packet device nodes on this host");
}

/// The tables are read from the kernel's own procfs only: `/proc` itself
/// reads; a directory that is not a procfs root (a temporary directory, a
/// procfs subdirectory, a link to one) is refused, and so is an entry reached through a
/// link (`self/comm`, `self` a magic link).
#[test]
fn the_tables_are_read_from_procfs_own_entries_only() {
    let proc = std::path::Path::new("/proc");
    for name in ["devices", "misc"] {
        read_proc_table(proc, name).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    let tmp = std::env::temp_dir();
    let e = read_proc_table(&tmp, "misc").expect_err("a temporary directory");
    assert!(e.ends_with("is not the root of a procfs"), "{e}");
    let e = read_proc_table(std::path::Path::new("/proc/sys"), "kernel").expect_err("/proc/sys");
    assert!(e.ends_with("is not the root of a procfs"), "{e}");
    let e = read_proc_table(std::path::Path::new("/proc/self"), "comm").expect_err("/proc/self");
    assert!(e.starts_with("cannot open /proc/self"), "{e}");
    let e = read_proc_table(proc, "self/comm").expect_err("through /proc/self");
    assert!(
        e.starts_with("cannot open /proc/self/comm as procfs's own"),
        "{e}"
    );
}
