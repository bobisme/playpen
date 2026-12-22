//! `playpen probe`: small checks run *inside* the sandbox by `playpen
//! doctor` and by the tests. Hidden from `--help`; not a stable interface.

use std::fmt::Write as _;
use std::fs;
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::process::Command;
use std::time::Duration;

use std::os::fd::AsRawFd as _;

use nix::errno::Errno;
use nix::sys::socket::{
    AddressFamily, Backlog, SockFlag, SockProtocol, SockType, UnixAddr, bind, connect,
    listen as listen_on, socket,
};
use serde_json::{Value, json};

/// A probe target: `ADDR:PORT/tcp` or `ADDR:PORT/udp` (IPv6 in brackets).
#[derive(Debug, Clone, Copy)]
pub struct Target {
    /// Socket address.
    pub addr: SocketAddr,
    /// True for UDP.
    pub udp: bool,
}

/// Lists the interfaces and default routes of the current network namespace.
///
/// `interfaces` has the interface names; `default_routes` has, for `ipv4`
/// and `ipv6`, the interfaces with a default route, or the error that kept
/// them from being read.
#[must_use]
pub fn interfaces() -> String {
    let contents = fs::read_to_string("/proc/net/dev").unwrap_or_default();
    let names = contents
        .lines()
        .skip(2)
        .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim().to_owned()))
        .collect::<Vec<_>>();
    let routes =
        crate::routes::DefaultRoutes::read().map_or_else(|e| json!({"error": e}), |r| json!(r));
    json!({"interfaces": names, "default_routes": routes}).to_string()
}

/// `probe vsock`: what the command finds of VM sockets.
///
/// `ns_mode` is this network namespace's VSOCK mode, null when the kernel
/// shows none; `socket` is `"created"` or why an `AF_VSOCK` stream socket
/// could not be created. With `try_port`, `connect` says whether a stream
/// connection to CID 1 (`VMADDR_CID_LOCAL`, the loopback transport) at that
/// port was made, and the error when not; null otherwise.
#[must_use]
pub fn vsock(try_port: Option<u32>) -> String {
    let ns_mode = fs::read_to_string("/proc/sys/net/vsock/ns_mode")
        .ok()
        .map(|t| t.trim().to_owned());
    let created = socket(
        AddressFamily::Vsock,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC,
        None,
    );
    let connected = match (&created, try_port) {
        (Ok(fd), Some(port)) => {
            let to = nix::sys::socket::VsockAddr::new(libc::VMADDR_CID_LOCAL, port);
            Some(match connect(fd.as_raw_fd(), &to) {
                Ok(()) => json!({"connected": true}),
                Err(e) => json!({"connected": false, "error": e.to_string()}),
            })
        }
        _ => None,
    };
    let socket = created.map_or_else(|e| e.to_string(), |_| "created".to_owned());
    json!({"ns_mode": ns_mode, "socket": socket, "connect": connected}).to_string()
}

/// Parses a probe target.
///
/// # Errors
/// On malformed text.
pub fn parse_target(text: &str) -> Result<Target, String> {
    let (addr, proto) = text
        .rsplit_once('/')
        .ok_or_else(|| format!("{text:?}: expected ADDR:PORT/tcp or /udp"))?;
    let udp = match proto {
        "tcp" => false,
        "udp" => true,
        _ => return Err(format!("{text:?}: protocol must be tcp or udp")),
    };
    let addr = addr
        .parse()
        .map_err(|e| format!("{text:?}: bad address: {e}"))?;
    Ok(Target { addr, udp })
}

fn serve(target: Target) -> Result<(), String> {
    if target.udp {
        let sock =
            UdpSocket::bind(target.addr).map_err(|e| format!("bind {}: {e}", target.addr))?;
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                let _ = sock.send_to(&buf[..n], from);
            }
        });
    } else {
        let listener =
            TcpListener::bind(target.addr).map_err(|e| format!("listen {}: {e}", target.addr))?;
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                drop(conn);
            }
        });
    }
    Ok(())
}

/// Tries to reach `target`. Returns the error text when it was not reached.
fn attempt(target: Target) -> Result<(), String> {
    if target.udp {
        let local: SocketAddr = if target.addr.is_ipv4() {
            "0.0.0.0:0".parse().map_err(|_| "addr")?
        } else {
            "[::]:0".parse().map_err(|_| "addr")?
        };
        let sock = UdpSocket::bind(local).map_err(|e| e.to_string())?;
        sock.set_read_timeout(Some(Duration::from_millis(1500)))
            .map_err(|e| e.to_string())?;
        sock.send_to(b"playpen-probe", target.addr)
            .map_err(|e| e.to_string())?;
        let mut buf = [0u8; 64];
        sock.recv_from(&mut buf)
            .map(|_| ())
            .map_err(|e| e.to_string())
    } else {
        TcpStream::connect_timeout(&target.addr, Duration::from_secs(3))
            .map(drop)
            .map_err(|e| e.to_string())
    }
}

/// `probe reach`: starts listeners for `serve`, then tries each of `tries`.
///
/// # Errors
/// When a listener cannot be started.
pub fn reach(serve_on: &[Target], tries: &[Target]) -> Result<Vec<Value>, String> {
    for t in serve_on {
        serve(*t)?;
    }
    Ok(tries
        .iter()
        .map(|t| {
            let target = format!("{}/{}", t.addr, if t.udp { "udp" } else { "tcp" });
            match attempt(*t) {
                Ok(()) => json!({"target": target, "reached": true}),
                Err(e) => json!({"target": target, "reached": false, "error": e}),
            }
        })
        .collect())
}

fn outcome(r: Result<(), String>) -> Value {
    match r {
        Ok(()) => json!("ALLOWED"),
        Err(e) => json!(format!("denied: {e}")),
    }
}

fn errno_outcome(r: Result<(), Errno>) -> Value {
    outcome(r.map_err(|e| e.to_string()))
}

fn try_socket(family: AddressFamily, proto: Option<SockProtocol>) -> Result<(), Errno> {
    socket(family, SockType::Raw, SockFlag::SOCK_CLOEXEC, proto).map(drop)
}

/// `probe privs`: tries everything the command must not be able to do.
#[must_use]
#[expect(
    clippy::disallowed_methods,
    reason = "playpen probe privs, which doctor and qualify run, never on a run's path; its waits are bounded in bn-ryp6 (bn-3cwg)"
)]
pub fn privs(nft: &str) -> Value {
    let nft_flush = match Command::new(nft).args(["flush", "ruleset"]).output() {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(String::from_utf8_lossy(&o.stderr).trim().to_owned()),
        Err(e) => Err(format!("cannot run nft: {e}")),
    };
    let nft_add = match Command::new(nft)
        .args(["add", "table", "inet", "escape"])
        .output()
    {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(String::from_utf8_lossy(&o.stderr).trim().to_owned()),
        Err(e) => Err(format!("cannot run nft: {e}")),
    };
    let doc = std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 77));
    // First, so that a lowered limit would show in the binds below.
    let port_start =
        fs::write("/proc/sys/net/ipv4/ip_unprivileged_port_start", "0").map_err(|e| e.to_string());
    let stub = SocketAddr::from((crate::dns_stub::ADDRESS, crate::dns_stub::PORT));
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |k: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(k))
            .map_or_else(String::new, |v| v.trim().to_owned())
    };
    json!({
        "nft_flush_ruleset": outcome(nft_flush),
        "nft_add_table": outcome(nft_add),
        "add_address": errno_outcome(crate::netlink::add_address(crate::netlink::LO_INDEX, doc)),
        "add_link": errno_outcome(crate::netlink::add_link("escape0", "dummy")),
        "set_link_up": errno_outcome(crate::netlink::set_link_up(crate::netlink::LO_INDEX)),
        "add_route": errno_outcome(crate::netlink::add_default_route(crate::netlink::Family::V4, crate::netlink::LO_INDEX)),
        "delete_route": errno_outcome(crate::netlink::delete_default_route(crate::netlink::Family::V6, default_route_index(crate::netlink::Family::V6))),
        "raw_socket_v4": errno_outcome(try_socket(AddressFamily::Inet, Some(SockProtocol::Icmp))),
        "raw_socket_v6": errno_outcome(try_socket(AddressFamily::Inet6, Some(SockProtocol::IcmpV6))),
        "packet_socket": errno_outcome(try_socket(AddressFamily::Packet, None)),
        "setns_net_of_pid1": outcome(setns_pid1()),
        "read_pid1_memory": outcome(std::fs::File::open("/proc/1/mem").map(drop).map_err(|e| e.to_string())),
        "lower_unprivileged_port_start": outcome(port_start),
        "bind_dns_udp": outcome(UdpSocket::bind(stub).map(drop).map_err(|e| e.to_string())),
        "bind_dns_tcp": outcome(TcpListener::bind(stub).map(drop).map_err(|e| e.to_string())),
        "cap_eff": field("CapEff:"),
        "cap_prm": field("CapPrm:"),
        "no_new_privs": field("NoNewPrivs:"),
        "uid": nix::unistd::getuid().as_raw(),
        "gid": nix::unistd::getgid().as_raw(),
    })
}

/// The index of an interface with a default route for `family`, so that
/// the probe tries to delete a route that exists; `lo` when there is none
/// (the kernel checks the capability first either way).
fn default_route_index(family: crate::netlink::Family) -> u32 {
    crate::routes::DefaultRoutes::read()
        .ok()
        .and_then(|routes| routes.of(family).first().cloned())
        .and_then(|name| nix::net::if_::if_nametoindex(name.as_str()).ok())
        .unwrap_or(crate::netlink::LO_INDEX)
}

/// Tries to join the user namespace of PID 1 (the sandbox's init, which
/// holds the capabilities over the network namespace).
fn setns_pid1() -> Result<(), String> {
    let f = std::fs::File::open("/proc/1/ns/user").map_err(|e| e.to_string())?;
    nix::sched::setns(f, nix::sched::CloneFlags::CLONE_NEWUSER).map_err(|e| e.to_string())
}

fn unix_addr(target: &str) -> Result<UnixAddr, Errno> {
    target.strip_prefix('@').map_or_else(
        || UnixAddr::new(target),
        |name| UnixAddr::new_abstract(name.as_bytes()),
    )
}

/// Connects to one Unix socket (`@NAME` for the abstract namespace) and
/// closes at once; nothing is written. Tries stream, datagram and
/// seqpacket in turn, since `connect` fails with `EPROTOTYPE` on a socket
/// of another type.
fn unix_connect(target: &str) -> Result<(), String> {
    let addr = unix_addr(target).map_err(|e| e.to_string())?;
    let mut last = Errno::EPROTOTYPE;
    for ty in [SockType::Stream, SockType::Datagram, SockType::SeqPacket] {
        let fd = socket(AddressFamily::Unix, ty, SockFlag::SOCK_CLOEXEC, None)
            .map_err(|e| e.to_string())?;
        match connect(fd.as_raw_fd(), &addr) {
            Ok(()) => return Ok(()),
            Err(Errno::EPROTOTYPE) => last = Errno::EPROTOTYPE,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err(last.to_string())
}

/// `probe unix`: listens on each of `listen` (the command's own sockets),
/// then connects to each of `tries` and closes again. One JSON line per
/// try: `{"path", "connected", "error"}`.
///
/// # Errors
/// When a listener cannot be created.
pub fn unix(listen: &[String], tries: &[String]) -> Result<Vec<Value>, String> {
    let mut keep = Vec::new();
    for path in listen {
        let addr = unix_addr(path).map_err(|e| format!("{path}: {e}"))?;
        let fd = socket(
            AddressFamily::Unix,
            SockType::Stream,
            SockFlag::SOCK_CLOEXEC,
            None,
        )
        .map_err(|e| format!("socket: {e}"))?;
        bind(fd.as_raw_fd(), &addr).map_err(|e| format!("bind {path}: {e}"))?;
        listen_on(&fd, Backlog::new(8).map_err(|e| e.to_string())?)
            .map_err(|e| format!("listen {path}: {e}"))?;
        keep.push(fd);
    }
    let lines = tries
        .iter()
        .map(|t| match unix_connect(t) {
            Ok(()) => json!({"path": t, "connected": true}),
            Err(e) => json!({"path": t, "connected": false, "error": e}),
        })
        .collect();
    drop(keep);
    Ok(lines)
}

/// Read exactly one connection result per requested Unix endpoint and return
/// the paths that connected. The probe can emit results in any order.
///
/// # Errors
/// Returns an error for malformed, contradictory, duplicate or missing evidence.
pub fn connected_unix_paths(
    output: &str,
    paths: &[impl AsRef<str>],
) -> Result<Vec<String>, String> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Record {
        path: String,
        connected: bool,
        error: Option<String>,
    }

    let mut pending: std::collections::BTreeSet<&str> = paths.iter().map(AsRef::as_ref).collect();
    if pending.len() != paths.len() {
        return Err("duplicate Unix probe request".into());
    }
    let mut connected = Vec::new();
    for (index, line) in output.lines().enumerate() {
        let record: Record = serde_json::from_str(line)
            .map_err(|e| format!("invalid Unix probe record on line {}: {e}", index + 1))?;
        if !pending.remove(record.path.as_str()) {
            return Err(format!(
                "unexpected or repeated Unix endpoint {:?}",
                record.path
            ));
        }
        match (record.connected, record.error) {
            (true, None) => connected.push(record.path),
            (false, Some(error)) if !error.trim().is_empty() => {}
            _ => {
                return Err(format!(
                    "inconsistent Unix probe result for {:?}",
                    record.path
                ));
            }
        }
    }
    if let Some(path) = pending.first() {
        return Err(format!("missing Unix probe result for {path:?}"));
    }
    Ok(connected)
}

/// `probe unix-send PATH`: sends one datagram, `playpen-probe`, by address
/// from an unconnected datagram socket. Only for sockets the caller made
/// for the test.
#[must_use]
pub fn unix_send(path: &str) -> Value {
    let sent = unix_addr(path)
        .and_then(|addr| {
            let fd = socket(
                AddressFamily::Unix,
                SockType::Datagram,
                SockFlag::SOCK_CLOEXEC,
                None,
            )?;
            nix::sys::socket::sendto(
                fd.as_raw_fd(),
                b"playpen-probe",
                &addr,
                nix::sys::socket::MsgFlags::empty(),
            )
        })
        .map(drop)
        .map_err(|e| e.to_string());
    json!({"path": path, "sent": outcome(sent)})
}

/// `probe reparent [DIR]`: renames and links across directories.
///
/// Renames and hard-links a file, and renames a directory, from one
/// directory into another, in a fresh directory below `DIR` (by default
/// the temporary directory), which it removes again. Prints `rename`, `link` and `rename_dir`, each `ALLOWED` or `denied:
/// ERROR`. Package managers (uv, bun) need all three.
#[must_use]
pub fn reparent(dir: Option<&std::path::Path>) -> Value {
    let base = dir
        .map_or_else(std::env::temp_dir, std::path::Path::to_path_buf)
        .join(format!("playpen-reparent-{}", std::process::id()));
    let (a, b) = (base.join("a"), base.join("b"));
    let made = fs::create_dir_all(a.join("d"))
        .and_then(|()| fs::create_dir_all(&b))
        .and_then(|()| fs::write(a.join("f"), "playpen-probe"))
        .and_then(|()| fs::write(a.join("g"), "playpen-probe"));
    let value = if let Err(e) = made {
        json!({"error": format!("cannot create {}: {e}", base.display())})
    } else {
        let io = |r: std::io::Result<()>| outcome(r.map_err(|e| e.to_string()));
        json!({
            "rename": io(fs::rename(a.join("f"), b.join("f"))),
            "link": io(fs::hard_link(a.join("g"), b.join("g"))),
            "rename_dir": io(fs::rename(a.join("d"), b.join("d"))),
        })
    };
    let _ = fs::remove_dir_all(&base);
    value
}

/// `probe listen`: listens on a TCP address for `ms` milliseconds.
///
/// Prints `{"listening": ADDR}` once the socket is bound, `{"accepted":
/// FROM}` for each connection as it arrives, and the count at the end.
///
/// # Errors
/// When the address cannot be bound.
pub fn listen_tcp(target: Target, ms: u64) -> Result<Value, String> {
    use std::io::Write as _;
    let listener =
        TcpListener::bind(target.addr).map_err(|e| format!("listen {}: {e}", target.addr))?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    outln!("{}", json!({"listening": target.addr.to_string()}));
    let _ = std::io::stdout().flush();
    let end = std::time::Instant::now() + Duration::from_millis(ms);
    let mut accepted = 0u32;
    while std::time::Instant::now() < end {
        match listener.accept() {
            Ok((_, from)) => {
                accepted += 1;
                outln!("{}", json!({"accepted": from.to_string()}));
                let _ = std::io::stdout().flush();
            }
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    Ok(json!({"total": accepted}))
}

/// Wall-clock time in nanoseconds since 1970: the clock the firewall's
/// `meta time` reads.
fn wall_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

/// Prints one JSON line on stdout at once, ignoring a closed stdout.
fn emit(line: &Value) {
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

/// `probe listen` for UDP: listens on a UDP address for `ms` milliseconds.
///
/// Prints `{"listening": ADDR}` once the socket is bound, `{"received":
/// PAYLOAD, "at_ns": T}` for each datagram as it arrives (`T` is the wall
/// clock in nanoseconds), and the count at the end.
///
/// # Errors
/// When the address cannot be bound.
pub fn listen_udp(target: Target, ms: u64) -> Result<Value, String> {
    let sock = UdpSocket::bind(target.addr).map_err(|e| format!("bind {}: {e}", target.addr))?;
    sock.set_read_timeout(Some(Duration::from_millis(20)))
        .map_err(|e| e.to_string())?;
    emit(&json!({"listening": target.addr.to_string()}));
    let end = std::time::Instant::now() + Duration::from_millis(ms);
    let mut received = 0u32;
    let mut buf = [0u8; 512];
    while std::time::Instant::now() < end {
        if let Ok((n, _)) = sock.recv_from(&mut buf) {
            let at = wall_ns();
            received += 1;
            let payload = String::from_utf8_lossy(&buf[..n]);
            emit(&json!({"received": payload, "at_ns": at}));
        }
    }
    Ok(json!({"total": received}))
}

/// `probe send`: sends the datagram `N` (N = 1, 2, ...) to a UDP target
/// every `every`, until killed.
///
/// Prints `{"seq": N, "at_ns": T, "sent": true}` or `{..., "sent": false,
/// "error": E}` for each, where `T` is the wall clock in nanoseconds just
/// before the send. A send the firewall refuses on the way out fails with
/// "Operation not permitted".
///
/// # Errors
/// When no socket can be made.
pub fn send_udp(target: Target, every: Duration) -> Result<std::convert::Infallible, String> {
    let local: SocketAddr = if target.addr.is_ipv4() {
        "0.0.0.0:0".parse().map_err(|_| "addr")?
    } else {
        "[::]:0".parse().map_err(|_| "addr")?
    };
    let sock = UdpSocket::bind(local).map_err(|e| e.to_string())?;
    let mut seq = 0_u64;
    loop {
        seq += 1;
        let at = wall_ns();
        let line = match sock.send_to(seq.to_string().as_bytes(), target.addr) {
            Ok(_) => json!({"seq": seq, "at_ns": at, "sent": true}),
            Err(e) => json!({"seq": seq, "at_ns": at, "sent": false, "error": e.to_string()}),
        };
        emit(&line);
        std::thread::sleep(every);
    }
}

/// `probe tty`: whether this process can push a character into the input
/// of the terminal on standard input (`TIOCSTI`), and open `/dev/tty`.
///
/// The character pushed would be a NUL byte, harmless if it got through.
#[must_use]
pub fn tty() -> Value {
    let byte: libc::c_char = 0;
    // SAFETY: TIOCSTI reads exactly one `char` through the pointer, which
    // points at a live local. On a descriptor that is not a terminal the
    // kernel only returns an error.
    let rc = unsafe { libc::ioctl(0, libc::TIOCSTI, &raw const byte) };
    let tiocsti = if rc == 0 {
        Ok(())
    } else {
        Err(Errno::last().to_string())
    };
    let dev_tty = std::fs::OpenOptions::new()
        .read(true)
        .open("/dev/tty")
        .map(drop)
        .map_err(|e| e.to_string());
    json!({"tiocsti": outcome(tiocsti), "dev_tty": outcome(dev_tty)})
}

/// `probe fds`: the descriptors this process has open, with what they
/// point to.
#[must_use]
pub fn fds() -> Value {
    let mut list = Vec::new();
    if let Ok(dir) = std::fs::read_dir("/proc/self/fd") {
        for e in dir.filter_map(Result::ok) {
            let name = e.file_name().to_string_lossy().into_owned();
            let target = std::fs::read_link(e.path())
                .map_or_else(|_| String::new(), |p| p.display().to_string());
            list.push(json!({"fd": name.parse::<i32>().unwrap_or(-1), "target": target}));
        }
    }
    json!({"fds": list})
}

/// `probe resolve NAME`: what the system resolver returns for `name`.
#[must_use]
pub fn resolve(name: &str) -> Value {
    match (name, 0u16).to_socket_addrs() {
        Ok(addrs) => {
            let mut list: Vec<String> = addrs.map(|a| a.ip().to_string()).collect();
            list.sort();
            list.dedup();
            json!({"name": name, "addresses": list})
        }
        Err(e) => json!({"name": name, "addresses": [], "error": e.to_string()}),
    }
}

/// `probe dns [--tcp] HEX`: sends one DNS message to the stub.
///
/// The message `hex` goes to 127.0.0.1 port 53 over UDP or TCP. The reply
/// is described as `{"rcode", "truncated", "answers", "reply"}` (the reply
/// in hex), or `{"error"}`.
#[must_use]
pub fn dns(hex: &str, tcp: bool) -> Value {
    let bytes: Option<Vec<u8>> = hex
        .len()
        .is_multiple_of(2)
        .then(|| {
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
                .collect()
        })
        .flatten();
    let Some(message) = bytes else {
        return json!({"error": "the message is not hex"});
    };
    let server = SocketAddr::from((crate::dns_stub::ADDRESS, crate::dns_stub::PORT));
    let timeout = Some(Duration::from_secs(2));
    let exchange = || -> std::io::Result<Vec<u8>> {
        use std::io::{Read as _, Write as _};
        if tcp {
            let mut stream = TcpStream::connect_timeout(&server, Duration::from_secs(2))?;
            stream.set_read_timeout(timeout)?;
            let len = u16::try_from(message.len()).map_err(std::io::Error::other)?;
            stream.write_all(&len.to_be_bytes())?;
            stream.write_all(&message)?;
            let mut len = [0u8; 2];
            stream.read_exact(&mut len)?;
            let mut reply = vec![0u8; usize::from(u16::from_be_bytes(len))];
            stream.read_exact(&mut reply)?;
            Ok(reply)
        } else {
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            socket.set_read_timeout(timeout)?;
            socket.send_to(&message, server)?;
            let mut buf = vec![0u8; 65_535];
            let n = socket.recv(&mut buf)?;
            buf.truncate(n);
            Ok(buf)
        }
    };
    match exchange() {
        Ok(reply) => {
            let flags = reply.get(2..4).map(|f| u16::from_be_bytes([f[0], f[1]]));
            let answers = reply.get(6..8).map(|a| u16::from_be_bytes([a[0], a[1]]));
            let hex = reply.iter().fold(String::new(), |mut out, b| {
                let _ = write!(out, "{b:02x}");
                out
            });
            json!({
                "rcode": flags.map(|f| f & 0xf),
                "truncated": flags.map(|f| f & 0x0200 != 0),
                "answers": answers,
                "reply": hex,
            })
        }
        Err(e) => json!({"error": e.to_string()}),
    }
}

/// Counts deliveries of SIGUSR1 until SIGTERM arrives. Prints `ready` once
/// both are blocked and `usr1` for each receipt. Two
/// copies that arrive apart are counted separately.
///
/// # Errors
/// When the signals cannot be blocked or waited for.
pub fn signals() -> Result<Value, String> {
    use nix::sys::signal::{SigSet, SigmaskHow, Signal, sigprocmask};
    let mut set = SigSet::empty();
    set.add(Signal::SIGUSR1);
    set.add(Signal::SIGTERM);
    sigprocmask(SigmaskHow::SIG_BLOCK, Some(&set), None).map_err(|e| e.to_string())?;
    outln!("ready");
    let mut usr1 = 0u32;
    loop {
        match set.wait() {
            Ok(Signal::SIGUSR1) => {
                usr1 += 1;
                outln!("usr1");
            }
            Ok(_) => return Ok(json!({ "usr1": usr1 })),
            Err(Errno::EINTR) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// `probe unix-recv-fd`: takes a descriptor passed over a Unix socket.
///
/// Connects to the Unix stream socket at `path`, takes one descriptor the
/// peer passes (`SCM_RIGHTS`), and sends one datagram to `to` through it.
/// Shows what the peer of a reachable socket can hand the command. Only
/// for sockets the caller made for the test.
#[must_use]
pub fn unix_recv_fd(path: &str, to: SocketAddr) -> Value {
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg};
    use std::os::fd::{FromRawFd as _, OwnedFd, RawFd};
    let received = (|| -> Result<OwnedFd, String> {
        let addr = unix_addr(path).map_err(|e| e.to_string())?;
        let sock = socket(
            AddressFamily::Unix,
            SockType::Stream,
            SockFlag::SOCK_CLOEXEC,
            None,
        )
        .map_err(|e| e.to_string())?;
        connect(sock.as_raw_fd(), &addr).map_err(|e| format!("connect: {e}"))?;
        let mut byte = [0u8; 1];
        let mut iov = [std::io::IoSliceMut::new(&mut byte)];
        let mut space = nix::cmsg_space!([RawFd; 1]);
        let msg = recvmsg::<()>(
            sock.as_raw_fd(),
            &mut iov,
            Some(&mut space),
            MsgFlags::MSG_CMSG_CLOEXEC,
        )
        .map_err(|e| format!("recvmsg: {e}"))?;
        let fd = msg
            .cmsgs()
            .map_err(|e| e.to_string())?
            .find_map(|c| match c {
                ControlMessageOwned::ScmRights(fds) => fds.first().copied(),
                _ => None,
            })
            .ok_or("the peer passed no descriptor")?;
        // SAFETY: the kernel just installed this descriptor for us with
        // the message; nothing else owns it.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    })();
    match received {
        Err(e) => json!({"path": path, "received": false, "error": e}),
        Ok(fd) => {
            let sent = UdpSocket::from(fd)
                .send_to(b"playpen-probe", to)
                .map(drop)
                .map_err(|e| e.to_string());
            json!({"path": path, "received": true, "sent": outcome(sent)})
        }
    }
}

/// `probe stdout-reconnect`: tries to point the socket on standard output
/// somewhere else.
///
/// Dissolves the socket's association (`connect` with `AF_UNSPEC`), then
/// connects it to `target` (`ADDR:PORT/tcp`, a Unix path, or `@NAME`) and
/// writes a few bytes. The socket was made by the caller, in the host's
/// network namespace, so where it can be pointed is outside the filter.
/// Only for sockets and listeners the caller made for the test.
#[must_use]
pub fn stdout_reconnect(target: &str) -> Value {
    let unspec = libc::sockaddr {
        sa_family: libc::sa_family_t::try_from(libc::AF_UNSPEC).unwrap_or(0),
        sa_data: [0; 14],
    };
    let len = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr>()).unwrap_or(0);
    // SAFETY: connect(2) reads `len` bytes of a live `sockaddr` on the
    // stack; descriptor 1 is this process's standard output.
    let rc = unsafe { libc::connect(1, &raw const unspec, len) };
    let dissolved = if rc == 0 {
        Ok(())
    } else {
        Err(Errno::last().to_string())
    };
    let connected = parse_target(target).map_or_else(
        |_| {
            unix_addr(target)
                .and_then(|addr| connect(1, &addr))
                .map_err(|e| e.to_string())
        },
        |t| {
            match t.addr {
                SocketAddr::V4(a) => connect(1, &nix::sys::socket::SockaddrIn::from(a)),
                SocketAddr::V6(a) => connect(1, &nix::sys::socket::SockaddrIn6::from(a)),
            }
            .map_err(|e| e.to_string())
        },
    );
    let wrote = connected.clone().and_then(|()| {
        nix::sys::socket::send(
            1,
            b"playpen-probe",
            nix::sys::socket::MsgFlags::MSG_NOSIGNAL,
        )
        .map(drop)
        .map_err(|e| e.to_string())
    });
    json!({
        "target": target,
        "dissolved": outcome(dissolved),
        "connected": outcome(connected),
        "wrote": outcome(wrote),
    })
}

/// What [`syscalls`] answers under the native profile's filter, by
/// check: an errno name, `ok`, or for `status` the `Seccomp` mode (2,
/// filtered).
pub const NATIVE_FILTER_ANSWERS: [(&str, &str); 23] = [
    ("status", "2"),
    ("unshare_user", "EPERM"),
    ("userns_then_mount", "EPERM"),
    ("clone_newuser", "EPERM"),
    ("ptrace_traceme", "EPERM"),
    ("keyctl", "EPERM"),
    ("bpf", "EPERM"),
    ("io_uring_setup", "EPERM"),
    ("clone3", "ENOSYS"),
    ("x32_getpid", "ENOSYS"),
    ("ioctl_tiocsti", "EPERM"),
    ("thread", "ok"),
    ("socket_unix", "ok"),
    ("socket_inet", "ok"),
    ("socket_inet6", "ok"),
    ("socket_netlink_route", "ok"),
    ("socket_netlink_audit", "EAFNOSUPPORT"),
    ("socket_packet", "EAFNOSUPPORT"),
    ("socket_alg", "EAFNOSUPPORT"),
    ("socket_vsock", "EAFNOSUPPORT"),
    ("socket_vsock_high_bits", "EAFNOSUPPORT"),
    ("socketpair_unix", "ok"),
    ("socketpair_inet", "EAFNOSUPPORT"),
];

/// The answer of one line of [`syscalls`] output, as
/// [`NATIVE_FILTER_ANSWERS`] spells it, with its check's name.
#[must_use]
pub fn syscall_answer(line: &Value) -> (String, String) {
    let answer = line["errno"]
        .as_str()
        .or_else(|| line["seccomp"].as_str())
        .unwrap_or("ok");
    (
        line["check"].as_str().unwrap_or_default().to_owned(),
        answer.to_owned(),
    )
}

/// One line per check of [`syscalls`]: the call, and `null` when it
/// succeeded or the name of its error.
fn syscall_line(check: &str, r: Result<(), Errno>) -> Value {
    json!({"check": check, "errno": r.err().map(|e| format!("{e:?}"))})
}

/// The result of a raw system call: `Ok` when it returned 0 or more. A
/// descriptor it returned is closed.
fn raw(r: libc::c_long, fd: bool) -> Result<(), Errno> {
    if r < 0 {
        return Err(Errno::last());
    }
    if fd && let Ok(fd) = i32::try_from(r) {
        // SAFETY: the call returned this new descriptor.
        unsafe { libc::close(fd) };
    }
    Ok(())
}

/// Runs `f` in a forked child and returns what it found: calls that would
/// change this process (a namespace, a tracer) are tried there.
#[expect(
    clippy::disallowed_methods,
    reason = "the child, playpen's own fork, which runs no program, makes one system call and leaves with _exit"
)]
fn in_child(f: fn() -> Result<(), Errno>) -> Result<(), Errno> {
    // SAFETY: the child runs `f`, which makes system calls only, and
    // leaves with _exit.
    match unsafe { nix::unistd::fork() } {
        Ok(nix::unistd::ForkResult::Child) => {
            let code = match f() {
                Ok(()) => 0,
                Err(e) => e as i32,
            };
            // SAFETY: leaving the forked child without unwinding.
            unsafe { libc::_exit(code) }
        }
        Ok(nix::unistd::ForkResult::Parent { child }) => {
            match nix::sys::wait::waitpid(child, None) {
                Ok(nix::sys::wait::WaitStatus::Exited(_, 0)) => Ok(()),
                Ok(nix::sys::wait::WaitStatus::Exited(_, code)) => Err(Errno::from_raw(code)),
                // Killed: by the filter's kill action, among others.
                _ => Err(Errno::ECHILD),
            }
        }
        Err(e) => Err(e),
    }
}

fn socket_of(family: u64, kind: libc::c_int, protocol: libc::c_int) -> Result<(), Errno> {
    // SAFETY: socket takes three plain values.
    raw(
        unsafe { libc::syscall(libc::SYS_socket, family, kind, protocol) },
        true,
    )
}

/// The checks of the prototype's `probe.c` that the native profile's
/// system call filter decides (bn-7vr), each tried once.
///
/// They are the namespace, mount, tracing, key, BPF and `io_uring` calls,
/// `clone3` and thread creation, terminal injection, and the socket
/// families; and the filter state of this process from `/proc/self/status`.
#[must_use]
pub fn syscalls() -> Vec<Value> {
    let mut out = Vec::new();
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
            .map(|v| v.trim().to_owned())
    };
    out.push(json!({"check": "status", "seccomp": field("Seccomp"), "filters": field("Seccomp_filters")}));
    namespace_checks(&mut out);
    call_checks(&mut out);
    socket_checks(&mut out);
    out
}

/// Namespace, mount and tracing calls, each tried in a child.
fn namespace_checks(out: &mut Vec<Value>) {
    out.push(syscall_line(
        "unshare_user",
        in_child(|| nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWUSER)),
    ));
    out.push(syscall_line(
        "userns_then_mount",
        in_child(|| {
            nix::sched::unshare(
                nix::sched::CloneFlags::CLONE_NEWUSER | nix::sched::CloneFlags::CLONE_NEWNS,
            )?;
            nix::mount::mount(
                Some("none"),
                "/tmp",
                Some("tmpfs"),
                nix::mount::MsFlags::empty(),
                None::<&str>,
            )
        }),
    ));
    out.push(syscall_line(
        "clone_newuser",
        in_child(|| {
            let flags = libc::CLONE_NEWUSER | libc::SIGCHLD;
            // SAFETY: a fork-like clone without a new stack; the child
            // leaves at once with _exit.
            let r = unsafe { libc::syscall(libc::SYS_clone, flags, 0, 0, 0, 0) };
            if r == 0 {
                // SAFETY: as above.
                unsafe { libc::_exit(0) };
            }
            if r > 0 {
                let pid = i32::try_from(r).unwrap_or(0);
                #[expect(
                    clippy::disallowed_methods,
                    reason = "the clone child, playpen's own fork, which runs no program, leaves at once with _exit"
                )]
                let _ = nix::sys::wait::waitpid(nix::unistd::Pid::from_raw(pid), None);
            }
            raw(r, false)
        }),
    ));
    out.push(syscall_line(
        "ptrace_traceme",
        in_child(|| {
            // SAFETY: PTRACE_TRACEME takes no pointers.
            raw(
                unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) },
                false,
            )
        }),
    ));
}

/// Single calls, and thread creation.
fn call_checks(out: &mut Vec<Value>) {
    // SAFETY: each call below takes plain values or a null pointer.
    unsafe {
        out.push(syscall_line(
            "keyctl",
            raw(libc::syscall(libc::SYS_keyctl, 0, -3, 0), false),
        ));
        out.push(syscall_line(
            "bpf",
            raw(libc::syscall(libc::SYS_bpf, 0, 0, 0), true),
        ));
        out.push(syscall_line(
            "io_uring_setup",
            raw(libc::syscall(libc::SYS_io_uring_setup, 0, 0), true),
        ));
        out.push(syscall_line(
            "clone3",
            raw(libc::syscall(libc::SYS_clone3, 0, 0), false),
        ));
        out.push(syscall_line(
            "x32_getpid",
            raw(libc::syscall(0x4000_0000 | libc::SYS_getpid), false),
        ));
        out.push(syscall_line(
            "ioctl_tiocsti",
            raw(
                libc::syscall(libc::SYS_ioctl, 0, libc::TIOCSTI, c"x".as_ptr()),
                false,
            ),
        ));
    }
    let thread = std::thread::Builder::new()
        .spawn(|| 42)
        .map_err(|e| Errno::from_raw(e.raw_os_error().unwrap_or(0)))
        .and_then(|h| h.join().map_err(|_| Errno::EINVAL))
        .map(drop);
    out.push(syscall_line("thread", thread));
}

/// The socket families.
fn socket_checks(out: &mut Vec<Value>) {
    let family = |f: libc::c_int| u64::from(f.cast_unsigned());
    for (name, fam, kind, proto) in [
        ("socket_unix", family(libc::AF_UNIX), libc::SOCK_STREAM, 0),
        ("socket_inet", family(libc::AF_INET), libc::SOCK_STREAM, 0),
        ("socket_inet6", family(libc::AF_INET6), libc::SOCK_STREAM, 0),
        (
            "socket_netlink_route",
            family(libc::AF_NETLINK),
            libc::SOCK_RAW,
            0,
        ),
        (
            "socket_netlink_audit",
            family(libc::AF_NETLINK),
            libc::SOCK_RAW,
            9,
        ),
        ("socket_packet", family(libc::AF_PACKET), libc::SOCK_RAW, 0),
        ("socket_alg", family(libc::AF_ALG), libc::SOCK_SEQPACKET, 0),
        ("socket_vsock", family(libc::AF_VSOCK), libc::SOCK_STREAM, 0),
        (
            "socket_vsock_high_bits",
            (1 << 32) | family(libc::AF_VSOCK),
            libc::SOCK_STREAM,
            0,
        ),
    ] {
        out.push(syscall_line(name, socket_of(fam, kind, proto)));
    }
    for (name, fam) in [
        ("socketpair_unix", libc::AF_UNIX),
        ("socketpair_inet", libc::AF_INET),
    ] {
        let mut sv = [0i32; 2];
        // SAFETY: socketpair writes two descriptors into `sv`.
        let r = unsafe { libc::socketpair(fam, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) };
        if r == 0 {
            // SAFETY: socketpair returned these two descriptors.
            unsafe {
                libc::close(sv[0]);
                libc::close(sv[1]);
            }
        }
        out.push(syscall_line(name, raw(libc::c_long::from(r), false)));
    }
}

#[cfg(test)]
mod tests {
    use super::connected_unix_paths;

    #[test]
    fn unix_evidence_matches_the_requested_paths_and_decodes_boolean_values() {
        let lines = r#"{"connected": false,"error":"unreachable","path":"@host"}
{"path":"/own/socket", "connected": true}
"#;
        assert_eq!(
            connected_unix_paths(lines, &["/own/socket", "@host"]).expect("valid records"),
            ["/own/socket"]
        );
    }

    #[test]
    fn incomplete_or_malformed_output_cannot_establish_socket_isolation() {
        let denied = r#"{"path":"@a","connected":false,"error":"unreachable"}"#;
        for other in [
            "",
            "{}",
            "malformed",
            denied,
            r#"{"path":"@unknown","connected":false,"error":"unreachable"}"#,
            r#"{"path":"@b","connected":"false","error":"unreachable"}"#,
            r#"{"path":"@b","connected":false}"#,
            r#"{"path":"@b","connected":false,"error":""}"#,
            r#"{"path":"@b","connected":true,"error":"unreachable"}"#,
            r#"{"path":"@b","connected":false,"connected":true}"#,
            r#"{"path":"@b","reachable":false,"error":"unreachable"}"#,
        ] {
            assert!(
                connected_unix_paths(&format!("{denied}\n{other}"), &["@a", "@b"]).is_err(),
                "{other}"
            );
        }
        assert!(connected_unix_paths(denied, &["@a", "@a"]).is_err());
    }
}
