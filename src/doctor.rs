//! `playpen doctor`: checks this machine without changing anything, except
//! that, like every run, it loads the `vsock` module where it is not loaded
//! (see [`crate::vsock`]).
//!
//! Besides looking for the tools and kernel settings, it runs the real
//! mechanism once: a sandbox whose only reachable destinations are
//! documentation addresses added to the sandbox's own `lo`, so no packet can
//! leave the machine even if something were wrong. It also checks that
//! every address family has a default route in the sandbox, so that a
//! packet to any address reaches the firewall (see [`crate::routes`]), and
//! that the command's VM sockets reach only the sandbox's own.

use crate::cli::discovery::Format;
use std::path::Path;
use std::process::Command;

use clap::ValueEnum;
use serde::Serialize;

#[derive(Debug, Serialize)]
struct Check {
    name: &'static str,
    ok: bool,
    detail: String,
}

#[derive(Clone, Copy, Debug, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Offline,
    Egress,
}

impl Mode {
    const fn name(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::Egress => "egress",
        }
    }
}

/// Something doctor reports that does not change whether a mode is
/// available.
#[derive(Debug, Serialize)]
struct Warning {
    name: &'static str,
    detail: String,
}

#[derive(Debug, Serialize)]
struct ProbeResult {
    name: &'static str,
    status: &'static str,
    ok: Option<bool>,
    detail: String,
}

#[derive(Debug, Serialize)]
struct Capability {
    mode: &'static str,
    status: &'static str,
    detail: String,
}

fn read_sysctl(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_owned())
}

fn apparmor_userns_check(value: &str) -> Check {
    Check {
        name: "AppArmor user namespace restriction",
        ok: true,
        detail: if value == "0" {
            "kernel.apparmor_restrict_unprivileged_userns = 0".into()
        } else {
            format!(
                "kernel.apparmor_restrict_unprivileged_userns = {value}; the live namespace probe will determine whether an AppArmor profile permits playpen"
            )
        },
    }
}

/// The command that unloads the test-only profile without its file.
const UNLOAD_TEST_PROFILE: &str =
    "echo -n playpen-qualify | sudo tee /sys/kernel/security/apparmor/.remove";

/// How root checks whether the test-only profile is loaded.
const CHECK_TEST_PROFILE: &str =
    "sudo grep '^playpen-qualify (' /sys/kernel/security/apparmor/profiles";

/// The warning about the test-only `AppArmor` profile `playpen-qualify`
/// (bn-3r94), from whether it is loaded (`loaded`, from
/// [`crate::qualification::host_test_profile_loaded`]: `Ok(false)` also
/// where `AppArmor` has no list of loaded profiles) and
/// `kernel.apparmor_restrict_unprivileged_userns` (`restrict`). It is
/// meant to be loaded only while `playpen qualify` runs, and while it is
/// loaded anyone it is granted to may make user namespaces with full
/// capabilities in them. Loaded: a warning with the unload command. Not
/// known (the list is unreadable and the request for the profile failed
/// with something other than `ENOENT`, for example because the profile
/// `playpen` was unloaded first): a warning with the root check and the
/// unload command, where the restriction is on, the only place the
/// profile grants anything.
fn test_profile_warning(loaded: &Result<bool, String>, restrict: Option<&str>) -> Option<String> {
    let name = crate::qualification::TEST_PROFILE;
    match loaded {
        Ok(true) => Some(format!(
            "the test-only AppArmor profile {name} is loaded. It allows user namespaces and is \
             meant to be loaded only while `playpen qualify` runs; unless a qualify is \
             running now, unload it: {UNLOAD_TEST_PROFILE}"
        )),
        Err(why) if restrict.map(str::trim) == Some("1") => Some(format!(
            "cannot tell whether the test-only AppArmor profile {name} is loaded: {why}. It \
             allows user namespaces and is meant to be loaded only while `playpen qualify` \
             runs. Check as root ({CHECK_TEST_PROFILE} prints its line when it is loaded); \
             if it is loaded and no qualify is running, unload it: {UNLOAD_TEST_PROFILE}"
        )),
        Ok(false) | Err(_) => None,
    }
}

/// The warnings from the facts [`test_profile_warning`] takes.
fn warnings(loaded: &Result<bool, String>, restrict: Option<&str>) -> Vec<Warning> {
    test_profile_warning(loaded, restrict)
        .map(|detail| Warning {
            name: "AppArmor test profile",
            detail,
        })
        .into_iter()
        .collect()
}

/// The warnings for this host.
fn host_warnings() -> Vec<Warning> {
    warnings(
        &crate::qualification::host_test_profile_loaded(),
        read_sysctl("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").as_deref(),
    )
}

/// The lines `print_result` prints for `warnings` in a text or pretty
/// report.
fn warning_lines(warnings: &[Warning], format: Format) -> Vec<String> {
    warnings
        .iter()
        .map(|w| {
            if format == Format::Text {
                format!("{}  warning  {}", w.name, w.detail)
            } else {
                format!("WARN {}: {}", w.name, w.detail)
            }
        })
        .collect()
}

fn userns_checks(out: &mut Vec<Check>) {
    let max = read_sysctl("/proc/sys/user/max_user_namespaces");
    out.push(match max.as_deref() {
        Some("0") => Check {
            name: "user namespaces",
            ok: false,
            detail: "user.max_user_namespaces is 0; an administrator must raise it".into(),
        },
        Some(v) => Check {
            name: "user namespaces",
            ok: true,
            detail: format!("user.max_user_namespaces = {v}"),
        },
        None => Check {
            name: "user namespaces",
            ok: false,
            detail: "the kernel has no user namespace support (/proc/sys/user/max_user_namespaces missing)".into(),
        },
    });
    if let Some(v) = read_sysctl("/proc/sys/kernel/unprivileged_userns_clone") {
        out.push(Check {
            name: "unprivileged user namespaces",
            ok: v == "1",
            detail: if v == "1" {
                "kernel.unprivileged_userns_clone = 1".into()
            } else {
                format!("kernel.unprivileged_userns_clone = {v}; an administrator must set it to 1")
            },
        });
    }
    if let Some(v) = read_sysctl("/proc/sys/kernel/apparmor_restrict_unprivileged_userns") {
        out.push(apparmor_userns_check(&v));
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "playpen doctor, never on a run's path; its waits are bounded in bn-ryp6 (bn-3cwg)"
)]
fn tool_check(
    name: &'static str,
    found: &Result<Option<std::path::PathBuf>, String>,
    hint: &str,
) -> Check {
    let path = match found {
        Ok(Some(path)) => path.as_path(),
        Ok(None) => {
            return Check {
                name,
                ok: false,
                detail: format!("not found; {hint}"),
            };
        }
        // The search itself did not finish (bn-1nil).
        Err(e) => {
            return Check {
                name,
                ok: false,
                detail: e.clone(),
            };
        }
    };
    match Command::new(path).arg("--version").output() {
        Ok(o) if o.status.success() => Check {
            name,
            ok: true,
            detail: format!(
                "{} ({})",
                path.display(),
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
            ),
        },
        Ok(o) => Check {
            name,
            ok: false,
            detail: format!("{} --version failed: {}", path.display(), o.status),
        },
        Err(e) => Check {
            name,
            ok: false,
            detail: format!("cannot run {}: {e}", path.display()),
        },
    }
}

/// Runs `playpen run ARGS -- playpen probe PROBE...` and returns stdout.
#[expect(
    clippy::disallowed_methods,
    reason = "playpen doctor, never on a run's path; its waits are bounded in bn-ryp6 (bn-3cwg)"
)]
fn self_run(run_args: &[&str], probe: &[&str]) -> Result<String, String> {
    let me = std::env::current_exe().map_err(|e| format!("cannot find own binary: {e}"))?;
    let out = Command::new(&me)
        .args(["run", "--format", "text"])
        .args(run_args)
        .arg("--")
        .arg(&me)
        .arg("probe")
        .args(probe)
        .output()
        .map_err(|e| format!("cannot run {}: {e}", me.display()))?;
    if !out.status.success() {
        return Err(format!(
            "{}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
                .trim()
                .replace('\n', " | ")
        ));
    }
    String::from_utf8(out.stdout).map_err(|e| format!("invalid probe stdout: {e}"))
}

#[expect(
    clippy::disallowed_methods,
    reason = "playpen doctor, never on a run's path; its waits are bounded in bn-ryp6 (bn-3cwg)"
)]
fn self_command(run_args: &[&str], command: &[&str]) -> Check {
    let name = "offline command";
    let Some((executable, arguments)) = command.split_first() else {
        return Check {
            name,
            ok: false,
            detail: "no command was configured".into(),
        };
    };
    let me = match std::env::current_exe() {
        Ok(me) => me,
        Err(e) => {
            return Check {
                name,
                ok: false,
                detail: format!("cannot find own binary: {e}"),
            };
        }
    };
    let out = Command::new(&me)
        .args(["run", "--format", "text"])
        .args(run_args)
        .arg("--")
        .arg(executable)
        .args(arguments)
        .output();
    match out {
        Ok(o) if o.status.success() => Check {
            name,
            ok: true,
            detail: "a real --no-network command ran successfully".into(),
        },
        Ok(o) => Check {
            name,
            ok: false,
            detail: format!(
                "{}: {}",
                o.status,
                String::from_utf8_lossy(&o.stderr)
                    .trim()
                    .replace('\n', " | ")
            ),
        },
        Err(e) => Check {
            name,
            ok: false,
            detail: format!("cannot run {}: {e}", me.display()),
        },
    }
}

/// Runs `playpen run --format json ARGS -- playpen probe PROBE...` and
/// returns the run's report, which JSON mode prints on stdout.
#[expect(
    clippy::disallowed_methods,
    reason = "playpen doctor, never on a run's path; its waits are bounded in bn-ryp6 (bn-3cwg)"
)]
fn self_report(run_args: &[&str], probe: &[&str]) -> Result<serde_json::Value, String> {
    let me = std::env::current_exe().map_err(|e| format!("cannot find own binary: {e}"))?;
    let out = Command::new(&me)
        .args(["run", "--format", "json"])
        .args(run_args)
        .arg("--")
        .arg(&me)
        .arg("probe")
        .args(probe)
        .output()
        .map_err(|e| format!("cannot run {}: {e}", me.display()))?;
    serde_json::from_slice(&out.stdout).map_err(|e| {
        format!(
            "no report ({e}), {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
                .trim()
                .replace('\n', " | ")
        )
    })
}

/// The interface names and the default routes `probe interfaces` printed.
fn interfaces_and_routes(out: &str) -> (Vec<String>, crate::routes::DefaultRoutes) {
    let value = serde_json::from_str::<serde_json::Value>(out.trim()).unwrap_or_default();
    let list = |v: &serde_json::Value| -> Vec<String> {
        v.as_array()
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
            .map(str::to_owned)
            .collect()
    };
    let routes = &value["default_routes"];
    (
        list(&value["interfaces"]),
        crate::routes::DefaultRoutes {
            ipv4: list(&routes["ipv4"]),
            ipv6: list(&routes["ipv6"]),
        },
    )
}

/// The offline sandbox has `lo` and the discard interface, both default
/// routes lead to the discard interface, and a packet to another host is
/// refused and counted.
fn offline_interfaces_check() -> Check {
    let name = "offline loopback only";
    let fail = |detail: String| Check {
        name,
        ok: false,
        detail,
    };
    let out = match self_run(&["--no-network"], &["interfaces"]) {
        Ok(out) => out,
        Err(e) => return fail(e),
    };
    let discard = crate::routes::DISCARD;
    let (names, routes) = interfaces_and_routes(&out);
    if names != ["lo", discard] {
        return fail(format!(
            "expected lo and {discard}, found {}",
            names.join(", ")
        ));
    }
    if routes.ipv4 != [discard] || routes.ipv6 != [discard] {
        return fail(format!(
            "expected the IPv4 and IPv6 default routes on {discard}, found {routes:?}"
        ));
    }
    // Documentation addresses: refused before they reach the discard
    // interface, and so before anything could leave.
    let tries = ["192.0.2.1:9/tcp", "[2001:db8::1]:9/udp"];
    let report = match self_report(
        &["--no-network"],
        &["reach", "--try", tries[0], "--try", tries[1]],
    ) {
        Ok(r) => r,
        Err(e) => return fail(e),
    };
    let counted = |address: &str, protocol: &str| {
        report["dropped"]["destinations"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|d| d["address"] == address && d["protocol"] == protocol && d["port"] == 9)
    };
    if !counted("192.0.2.1", "tcp")
        || !counted("2001:db8::1", "udp")
        || !report["uncounted"].is_null()
    {
        return fail(format!(
            "attempts to {} were not all refused and counted: dropped {}, uncounted {}",
            tries.join(" and "),
            report["dropped"],
            report["uncounted"]
        ));
    }
    Check {
        name,
        ok: true,
        detail: format!(
            "the sandbox has its loopback interface and {discard}, which discards what is sent to it; both default routes lead to {discard}, and IPv4 and IPv6 attempts to other hosts were refused and counted"
        ),
    }
}

/// Every address family has a default route in a sandbox with pasta, and
/// says which ones playpen added because this host has none.
fn routes_check() -> Check {
    let name = "default routes";
    let out = match self_run(SANDBOX, &["interfaces"]) {
        Ok(out) => out,
        Err(e) => {
            return Check {
                name,
                ok: false,
                detail: e,
            };
        }
    };
    let (_, inside) = interfaces_and_routes(&out);
    let host = crate::routes::DefaultRoutes::read().unwrap_or_default();
    let mut said = Vec::new();
    let mut ok = true;
    for family in crate::netlink::Family::BOTH {
        let f = family.name();
        said.push(match (host.of(family).is_empty(), inside.of(family).is_empty()) {
            (_, true) => {
                ok = false;
                format!("{f}: the sandbox has no default route, so {f} attempts fail at routing and are not counted")
            }
            (false, false) => format!("{f}: this host's default route"),
            (true, false) => format!(
                "{f}: this host has no default route, so playpen adds one into pasta's interface; {f} attempts are refused and counted, and approved {f} destinations are reachable only where this host has a route to them"
            ),
        });
    }
    Check {
        name,
        ok,
        detail: said.join("; "),
    }
}

const SANDBOX: &[&str] = &[
    "--allow",
    "192.0.2.1:9101/tcp",
    "--allow",
    "192.0.2.1:9102/udp",
    "--allow",
    "[2001:db8::1]:9101/tcp",
    "--lo-addr",
    "192.0.2.1",
    "--lo-addr",
    "192.0.2.2",
    "--lo-addr",
    "2001:db8::1",
    "--lo-addr",
    "2001:db8::2",
];

fn reach_check() -> Check {
    let probe = [
        "reach",
        "--serve",
        "192.0.2.1:9101/tcp",
        "--serve",
        "192.0.2.1:9103/tcp",
        "--serve",
        "192.0.2.2:9101/tcp",
        "--serve",
        "192.0.2.1:9102/udp",
        "--serve",
        "192.0.2.2:9102/udp",
        "--serve",
        "[2001:db8::1]:9101/tcp",
        "--serve",
        "[2001:db8::2]:9101/tcp",
        "--try",
        "192.0.2.1:9101/tcp",
        "--try",
        "192.0.2.1:9103/tcp",
        "--try",
        "192.0.2.2:9101/tcp",
        "--try",
        "192.0.2.1:9102/udp",
        "--try",
        "192.0.2.2:9102/udp",
        "--try",
        "[2001:db8::1]:9101/tcp",
        "--try",
        "[2001:db8::2]:9101/tcp",
    ];
    let expected = [true, false, false, true, false, true, false];
    let name = "allowed reached, others blocked";
    let out = match self_run(SANDBOX, &probe) {
        Ok(o) => o,
        Err(e) => {
            return Check {
                name,
                ok: false,
                detail: e,
            };
        }
    };
    let got: Vec<(String, bool)> = out
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .map(|v| {
            (
                v["target"].as_str().unwrap_or("").to_owned(),
                v["reached"].as_bool().unwrap_or(true),
            )
        })
        .collect();
    let wrong: Vec<String> = got
        .iter()
        .zip(expected)
        .filter(|((_, r), want)| r != want)
        .map(|((t, r), _)| format!("{t} {}", if *r { "was reached" } else { "was not reached" }))
        .collect();
    if got.len() != expected.len() || !wrong.is_empty() {
        return Check {
            name,
            ok: false,
            detail: format!("unexpected results: {}", wrong.join(", ")),
        };
    }
    Check {
        name,
        ok: true,
        detail: "TCP, UDP and IPv6 to in-sandbox addresses: approved reached, others dropped"
            .into(),
    }
}

fn privs_check(nft: &Path, offline: bool) -> Check {
    let name = "command cannot change the network";
    let nft_s = nft.display().to_string();
    let run_args: &[&str] = if offline { &["--no-network"] } else { SANDBOX };
    let out = match self_run(run_args, &["privs", "--nft", &nft_s]) {
        Ok(o) => o,
        Err(e) => {
            return Check {
                name,
                ok: false,
                detail: e,
            };
        }
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(out.trim()) else {
        return Check {
            name,
            ok: false,
            detail: format!("unexpected probe output: {out}"),
        };
    };
    let allowed: Vec<String> = v
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, val)| val.as_str() == Some("ALLOWED"))
        .map(|(k, _)| k.clone())
        .collect();
    if allowed.is_empty()
        && v["cap_eff"]
            .as_str()
            .is_some_and(|c| c.bytes().all(|b| b == b'0'))
    {
        Check {
            name,
            ok: true,
            detail: "nft, netlink address, link and route changes, raw and packet sockets, binding port 53 all denied; no capabilities".into(),
        }
    } else {
        Check {
            name,
            ok: false,
            detail: format!("the command could: {}", allowed.join(", ")),
        }
    }
}

fn landlock_check() -> Check {
    let name = "Landlock (host Unix sockets)";
    match crate::landlock::abi() {
        Some(v) if v >= crate::landlock::RESOLVE_UNIX_ABI => Check {
            name,
            ok: true,
            detail: format!("ABI {v}: connections to host Unix sockets can be refused"),
        },
        _ => Check {
            name,
            ok: false,
            detail: crate::sandbox::landlock_missing(),
        },
    }
}

fn terminal_check() -> Check {
    Check {
        name: "terminal input injection (TIOCSTI)",
        ok: true,
        detail: if crate::sandbox::tiocsti_allowed() {
            "this kernel allows TIOCSTI: the default workload has no controlling terminal".into()
        } else {
            "refused by the kernel (dev.tty.legacy_tiocsti = 0): the default workload keeps the terminal and job control".into()
        },
    }
}

fn prerequisites_ok(checks: &[Check]) -> bool {
    checks.iter().all(|check| check.ok)
}

/// A host socket (in a fresh private directory) and a host abstract
/// socket must not be connectable from inside.
fn sockets_check() -> Check {
    let name = "host Unix sockets unreachable";
    let fail = |detail: String| Check {
        name,
        ok: false,
        detail,
    };
    let dir = match crate::sandbox::private_dir() {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    let path = dir.join("doctor.sock");
    let abstract_name = format!("playpen-doctor-{}", std::process::id());
    let listeners = (|| {
        use std::os::linux::net::SocketAddrExt as _;
        let a = std::os::unix::net::UnixListener::bind(&path)?;
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(abstract_name.as_bytes())?;
        let b = std::os::unix::net::UnixListener::bind_addr(&addr)?;
        Ok::<_, std::io::Error>((a, b))
    })();
    let path_s = path.display().to_string();
    let at = format!("@{abstract_name}");
    let control = format!("{at}-inside");
    let result = match listeners {
        Ok(_held) => self_run(
            &["--no-network"],
            &[
                "unix", "--listen", &control, "--try", &path_s, "--try", &at, "--try", &control,
            ],
        )
        .and_then(|out| crate::probe::connected_unix_paths(&out, &[&path_s, &at, &control])),
        Err(e) => Err(format!("cannot create the test sockets: {e}")),
    };
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir(&dir);
    match result {
        Ok(connected) if connected == [control.as_str()] => Check {
            name,
            ok: true,
            detail:
                "private control socket reached; host pathname and abstract sockets unreachable"
                    .into(),
        },
        Ok(connected) => fail(format!(
            "expected only the private control {control:?} to connect; reached {connected:?}"
        )),
        Err(e) => fail(e),
    }
}

/// Renames and hard links across directories must work under the default
/// guard: Landlock refuses them with `EXDEV` unless the ruleset grants
/// `REFER`, and package managers such as uv and bun then fail.
fn reparent_check() -> Check {
    let name = "renames and links across directories";
    let out = match self_run(&["--no-network"], &["reparent"]) {
        Ok(out) => out,
        Err(e) => {
            return Check {
                name,
                ok: false,
                detail: e,
            };
        }
    };
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap_or_default();
    let failed: Vec<String> = ["rename", "link", "rename_dir"]
        .iter()
        .filter(|k| v[**k].as_str() != Some("ALLOWED"))
        .map(|k| format!("{k}: {}", v[*k].as_str().unwrap_or("no result")))
        .collect();
    if v.get("error").is_none() && failed.is_empty() {
        Check {
            name,
            ok: true,
            detail:
                "a file renamed and hard-linked, and a directory renamed, into another directory"
                    .into(),
        }
    } else {
        Check {
            name,
            ok: false,
            detail: v["error"]
                .as_str()
                .map_or_else(|| failed.join(", "), str::to_owned),
        }
    }
}

/// A VM-socket listener of the caller in the caller's network namespace, on
/// a port the kernel picks: the socket and the port. Creating it loads the
/// `vsock` module where it is not loaded, as `playpen run` does.
fn vsock_listener() -> Result<(std::os::fd::OwnedFd, u32), nix::errno::Errno> {
    use nix::sys::socket::{
        AddressFamily, Backlog, SockFlag, SockType, VsockAddr, bind, getsockname, listen, socket,
    };
    use std::os::fd::AsRawFd as _;
    let fd = socket(
        AddressFamily::Vsock,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC,
        None,
    )?;
    bind(
        fd.as_raw_fd(),
        &VsockAddr::new(libc::VMADDR_CID_ANY, libc::VMADDR_PORT_ANY),
    )?;
    listen(&fd, Backlog::new(4)?)?;
    let port = getsockname::<VsockAddr>(fd.as_raw_fd())?.port();
    Ok((fd, port))
}

/// VM sockets (`AF_VSOCK`): inside a sandbox, the command reads VSOCK mode
/// `local`, and cannot connect over the loopback transport (CID 1) to a
/// listener doctor holds outside; or the kernel offers no VM sockets.
fn vsock_check(run_args: &[&str]) -> Check {
    let name = "VM sockets (AF_VSOCK)";
    let fail = |detail: String| Check {
        name,
        ok: false,
        detail,
    };
    // Held until the probe has tried it; a connection that got through
    // waits in its backlog.
    let listener = vsock_listener();
    let port = listener.as_ref().ok().map(|(_, port)| port.to_string());
    let mut probe = vec!["vsock"];
    if let Some(port) = port.as_deref() {
        probe.extend(["--try", port]);
    }
    let out = match self_run(run_args, &probe) {
        Ok(out) => out,
        Err(e) => return fail(e),
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(out.trim()) else {
        return fail(format!("unexpected probe output: {out}"));
    };
    let socket = v["socket"].as_str().unwrap_or_default();
    match v["ns_mode"].as_str() {
        Some("local") => match (&v["connect"]["connected"], port) {
            (serde_json::Value::Bool(false), Some(port)) => Check {
                name,
                ok: true,
                detail: format!(
                    "the sandbox has VSOCK mode local: the command's VM sockets reach only the sandbox's own; a listener outside at CID 1 port {port} was not reachable ({})",
                    v["connect"]["error"].as_str().unwrap_or("refused")
                ),
            },
            (serde_json::Value::Bool(true), Some(port)) => fail(format!(
                "the sandbox has VSOCK mode local, but the command connected to a listener outside at CID 1 port {port}"
            )),
            _ => fail(format!(
                "the sandbox has VSOCK mode local, but the reach of its VM sockets could not be tried: {}",
                listener.err().map_or_else(
                    || format!("the probe could not connect ({socket})"),
                    |e| format!("no listener outside ({e})")
                )
            )),
        },
        Some(other) => fail(format!(
            "the sandbox has VSOCK mode {other}: the command's VM sockets reach the hypervisor, this machine's VMs and VM-socket listeners"
        )),
        None if socket == "created" => fail(
            "not confined: this kernel has no VSOCK namespace mode (Linux 7.0 has it), so the command's VM sockets reach the hypervisor, this machine's VMs and VM-socket listeners; --hide /dev/vhost-vsock at least keeps it from acting as a VM".into(),
        ),
        None => Check {
            name,
            ok: true,
            detail: format!("the command cannot create VM sockets ({socket})"),
        },
    }
}

/// The conditions of `--profile native`'s separate ID. The profile is not
/// released: they are shown, and do not change whether the default profile
/// is available.
/// The native profile's system call filter (bn-7vr), seen from inside a
/// native run of `playpen probe syscalls`: every answer as
/// [`crate::probe::NATIVE_FILTER_ANSWERS`] has it.
fn syscall_filter_check() -> Check {
    let name = SYSCALL_FILTER;
    let fail = |detail: String| Check {
        name,
        ok: false,
        detail,
    };
    let me = match std::env::current_exe() {
        Ok(me) => me,
        Err(e) => return fail(format!("cannot find own binary: {e}")),
    };
    let args = filter_probe_args(&me);
    let args = args.iter().map(String::as_str).collect::<Vec<_>>();
    let out = match self_run(&args, &["syscalls"]) {
        Ok(out) => out,
        Err(e) => return fail(e),
    };
    match syscall_filter_verdict(&out) {
        Ok(detail) => Check {
            name,
            ok: true,
            detail,
        },
        Err(e) => fail(e),
    }
}

/// The filter check's verdict on what `playpen probe syscalls` printed.
///
/// `Ok` with the check's detail only when every answer is the one
/// [`crate::probe::NATIVE_FILTER_ANSWERS`] has, `Err` naming each one that
/// is not. A probe that ran without the filter fails it (bn-2y72).
///
/// # Errors
/// An unreadable line, or a wrong or missing answer.
pub fn syscall_filter_verdict(out: &str) -> Result<String, String> {
    let mut got = Vec::new();
    for line in out.lines() {
        match serde_json::from_str::<serde_json::Value>(line) {
            Ok(v) => got.push(crate::probe::syscall_answer(&v)),
            Err(e) => return Err(format!("unreadable probe line {line:?}: {e}")),
        }
    }
    let wrong = crate::probe::NATIVE_FILTER_ANSWERS
        .iter()
        .filter_map(|(check, want)| {
            let have = got
                .iter()
                .find(|(c, _)| c == check)
                .map(|(_, a)| a.as_str());
            (have != Some(*want))
                .then(|| format!("{check}: {} (expected {want})", have.unwrap_or("missing")))
        })
        .collect::<Vec<_>>();
    if wrong.is_empty() {
        Ok(format!(
            "{} calls and socket families answered as the filter decides",
            crate::probe::NATIVE_FILTER_ANSWERS.len()
        ))
    } else {
        Err(wrong.join("; "))
    }
}

const SYSCALL_FILTER: &str = "native system call filter";

/// The run options of the filter probe. The private root has no playpen of
/// its own, so the probe grants this binary read-only, unless the root
/// shows it already: installed under `/usr`, a grant of it is refused.
fn filter_probe_args(me: &Path) -> Vec<String> {
    let mut args = ["--profile", "native", "--no-network"]
        .map(String::from)
        .to_vec();
    if !crate::grants::shown_by_root(me) {
        args.extend(["--ro".to_owned(), me.display().to_string()]);
    }
    args
}

/// The native filter's check where the native profile can run; elsewhere
/// an untested probe, not a failed one (the native conditions, or the
/// architecture, say why).
fn native_filter_probe() -> Result<Check, ProbeResult> {
    native_filter_blocker(&native_checks(), crate::seccomp::program().map(drop)).map_or_else(
        || Ok(syscall_filter_check()),
        |why| {
            Err(ProbeResult {
                name: SYSCALL_FILTER,
                status: "untested",
                ok: None,
                detail: format!("the native profile cannot run here: {why}"),
            })
        },
    )
}

/// Why the native profile cannot run here, from its conditions and
/// whether this architecture has a filter (cr-20klrx: a host whose
/// conditions hold but which has no filter refuses the profile, and its
/// probe would fail the offline mode).
fn native_filter_blocker(native: &[Check], filter: Result<(), String>) -> Option<String> {
    let mut why = native
        .iter()
        .filter(|c| !c.ok)
        .map(|c| format!("{}: {}", c.name, c.detail))
        .collect::<Vec<_>>();
    if let Err(e) = filter {
        why.push(e);
    }
    (!why.is_empty()).then(|| why.join("; "))
}

fn native_checks() -> Vec<Check> {
    let mut checks: Vec<Check> = crate::identity::conditions()
        .into_iter()
        .map(|c| Check {
            name: c.name,
            ok: c.ok,
            detail: c.detail,
        })
        .collect();
    // Without these every default native run is refused, whatever the
    // rows above say (found by bn-j64, bn-pej).
    let check = |name, r: Result<String, String>| Check {
        name,
        ok: r.is_ok(),
        detail: r.unwrap_or_else(|e| e),
    };
    checks.push(check(
        "native: ID lock",
        crate::slots::dir().map(|d| format!("each run locks its ID in {}", d.display())),
    ));
    checks.push(check("native: user manager", crate::cgroup::manager()));
    checks
}

/// The hostile preview's conditions (plan 14.18): which identity its VMM
/// would open `/dev/kvm` with here (bn-200y). Informational, as the native
/// rows are: it does not change whether the mode doctor checks is
/// available.
fn hostile_checks() -> Vec<Check> {
    let r = crate::kvm_access::doctor_line();
    vec![Check {
        name: "hostile: /dev/kvm access",
        ok: r.is_ok(),
        detail: r.unwrap_or_else(|e| e),
    }]
}

/// The probes a mode runs, by name, for the report when none could.
const fn skipped_probes(mode: Mode) -> &'static [&'static str] {
    match mode {
        Mode::Offline => &[
            "offline command",
            "offline loopback only",
            "command cannot change the network",
            "host Unix sockets unreachable",
            "renames and links across directories",
            "VM sockets (AF_VSOCK)",
            SYSCALL_FILTER,
        ],
        Mode::Egress => &[
            "allowed reached, others blocked",
            "default routes",
            "command cannot change the network",
            "host Unix sockets unreachable",
            "renames and links across directories",
            "VM sockets (AF_VSOCK)",
        ],
    }
}

/// Runs every check and prints the result. Returns the exit status.
#[must_use]
pub fn run(mode: Mode, json: bool) -> i32 {
    run_formatted(mode, if json { Format::Json } else { Format::Pretty })
}

pub(crate) fn run_formatted(mode: Mode, format: Format) -> i32 {
    let mut checks = Vec::new();
    userns_checks(&mut checks);
    let nft = crate::tools::nft();
    checks.push(tool_check(
        "nft",
        &nft,
        "install nftables (it provides /usr/bin/nft) or set PLAYPEN_NFT",
    ));
    if matches!(mode, Mode::Egress) {
        let found = crate::tools::pasta();
        checks.push(tool_check(
            "pasta",
            &found,
            "install passt (it provides /usr/bin/pasta) or set PLAYPEN_PASTA",
        ));
    }
    checks.push(landlock_check());
    checks.push(terminal_check());

    let prereq_end = checks.len() - 1; // terminal behavior is informational
    let prereqs_ok = prerequisites_ok(&checks[..prereq_end]);
    let prereq_detail = checks[..prereq_end]
        .iter()
        .filter(|c| !c.ok)
        .map(|c| format!("{}: {}", c.name, c.detail))
        .collect::<Vec<_>>()
        .join("; ");
    let mut probes = Vec::new();

    if prereqs_ok && let Ok(Some(nft)) = nft.as_ref().map(Option::as_deref) {
        let executed = match mode {
            Mode::Offline => vec![
                self_command(&["--no-network"], &["true"]),
                offline_interfaces_check(),
                privs_check(nft, true),
                sockets_check(),
                reparent_check(),
                vsock_check(&["--no-network"]),
            ],
            Mode::Egress => vec![
                reach_check(),
                routes_check(),
                privs_check(nft, false),
                sockets_check(),
                reparent_check(),
                vsock_check(SANDBOX),
            ],
        };
        let mut executed = executed;
        if matches!(mode, Mode::Offline) {
            match native_filter_probe() {
                Ok(check) => executed.push(check),
                Err(untested) => probes.push(untested),
            }
        }
        for check in executed {
            probes.push(ProbeResult {
                name: check.name,
                status: "executed",
                ok: Some(check.ok),
                detail: check.detail.clone(),
            });
            checks.push(check);
        }
    }

    if probes.is_empty() {
        let skipped = skipped_probes(mode);
        for name in skipped {
            probes.push(ProbeResult {
                name,
                status: "untested",
                ok: None,
                detail: format!("not run because prerequisites are unavailable: {prereq_detail}"),
            });
        }
        checks.push(Check {
            name: "namespace self-test",
            ok: false,
            detail: format!("untested; prerequisites are unavailable: {prereq_detail}"),
        });
    }

    let ok = checks.iter().all(|c| c.ok);
    let capability = capability(mode, prereqs_ok, prereq_detail, &probes);
    let native = native_checks();
    let hostile = hostile_checks();
    let warnings = host_warnings();
    print_result(
        mode,
        ok,
        &capability,
        &checks,
        &probes,
        &[&native, &hostile],
        &warnings,
        format,
    );
    i32::from(!ok)
}

fn capability(
    mode: Mode,
    prereqs_ok: bool,
    prereq_detail: String,
    probes: &[ProbeResult],
) -> Capability {
    // A probe left untested for a reason of its own (the native filter
    // where the native profile cannot run) does not fail the mode.
    let probe_ok = probes
        .iter()
        .filter(|p| p.status == "executed")
        .all(|p| p.ok == Some(true));
    Capability {
        mode: mode.name(),
        status: if !prereqs_ok {
            "unavailable"
        } else if probe_ok {
            "available"
        } else {
            "failed"
        },
        detail: if prereqs_ok {
            if probe_ok {
                format!(
                    "{} mode was demonstrated by every requested probe",
                    mode.name()
                )
            } else {
                format!(
                    "{} mode has one or more failed executed probes",
                    mode.name()
                )
            }
        } else {
            prereq_detail
        },
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "one argument per part of the report"
)]
fn print_result(
    mode: Mode,
    ok: bool,
    capability: &Capability,
    checks: &[Check],
    probes: &[ProbeResult],
    [native, hostile]: &[&[Check]; 2],
    warnings: &[Warning],
    format: Format,
) {
    if format == Format::Json {
        outln!(
            "{}",
            serde_json::json!({
                "ok": ok,
                "mode": mode,
                "capability": capability,
                "probes": probes,
                "checks": checks, "native": native, "hostile": hostile, "warnings": warnings, "advice": [],
            })
        );
    } else if format == Format::Text {
        outln!("{}  {}", mode.name(), capability.status);
        for c in checks {
            outln!(
                "{}  {}  {}",
                c.name,
                if c.ok { "ok" } else { "failed" },
                c.detail
            );
        }
        for p in probes.iter().filter(|p| p.status == "untested") {
            outln!("{}  untested  {}", p.name, p.detail);
        }
        for c in native.iter().chain(hostile.iter()) {
            outln!(
                "{}  {}  {}",
                c.name,
                if c.ok { "ok" } else { "unavailable" },
                c.detail
            );
        }
        for line in warning_lines(warnings, format) {
            outln!("{line}");
        }
    } else {
        for c in checks {
            outln!(
                "{} {}: {}",
                if c.ok { "ok  " } else { "FAIL" },
                c.name,
                c.detail
            );
        }
        for probe in probes {
            if probe.status == "untested" {
                outln!("untested {}: {}", probe.name, probe.detail);
            }
        }
        for c in native.iter().chain(hostile.iter()) {
            outln!(
                "{} {}: {}",
                if c.ok { "ok  " } else { "no  " },
                c.name,
                c.detail
            );
        }
        for line in warning_lines(warnings, format) {
            outln!("{line}");
        }
        outln!(
            "{}",
            if ok {
                format!("playpen {} mode is available.", mode.name())
            } else {
                format!(
                    "playpen {} mode is not available until the FAIL lines are fixed.",
                    mode.name()
                )
            }
        );
    }
}

#[cfg(test)]
mod tests {

    /// bn-1nil: a tool search that did not finish fails the tool's check
    /// with what it said, where a tool not found says how to get it.
    #[test]
    fn a_tool_search_that_did_not_finish_fails_its_check() {
        let stalled =
            "cannot look for pasta: checking /x/pasta did not finish within 5 s and was killed";
        let c = super::tool_check("pasta", &Err(stalled.to_owned()), "install passt");
        assert!(!c.ok);
        assert_eq!(c.detail, stalled);
        let c = super::tool_check("pasta", &Ok(None), "install passt");
        assert!(!c.ok);
        assert_eq!(c.detail, "not found; install passt");
    }

    #[test]
    fn the_native_filter_probe_is_untested_without_a_filter_for_the_architecture() {
        let ok = |name| Check {
            name,
            ok: true,
            detail: String::new(),
        };
        let conditions = [ok("native: no_new_privs"), ok("native: user namespace")];
        assert_eq!(native_filter_blocker(&conditions, Ok(())), None);
        let why = native_filter_blocker(&conditions, Err("no filter for riscv64".into()));
        assert_eq!(why.as_deref(), Some("no filter for riscv64"));
        let failed = [Check {
            name: "native: subordinate ranges",
            ok: false,
            detail: "none".into(),
        }];
        let why = native_filter_blocker(&failed, Err("no filter".into()));
        assert_eq!(
            why.as_deref(),
            Some("native: subordinate ranges: none; no filter")
        );
    }

    use super::{
        CHECK_TEST_PROFILE, Check, UNLOAD_TEST_PROFILE, apparmor_userns_check, filter_probe_args,
        native_filter_blocker, prerequisites_ok, test_profile_warning, warning_lines, warnings,
    };

    /// A binary the private root shows already (under `/usr`, as an
    /// installed playpen is) gets no `--ro`, which would be refused; one
    /// elsewhere is granted (found on hosts in bn-j64, bn-2vu).
    #[test]
    fn the_filter_probe_grants_its_binary_only_where_the_root_does_not_show_it() {
        let installed = std::path::Path::new("/usr/bin/true");
        assert!(
            crate::grants::check(installed, &[]).is_err(),
            "a grant under /usr is refused"
        );
        let args = filter_probe_args(installed);
        assert_eq!(args, ["--profile", "native", "--no-network"]);
        let built = std::env::current_exe().unwrap_or_else(|e| panic!("{e}"));
        let args = filter_probe_args(&built);
        assert_eq!(args[3..], ["--ro".to_owned(), built.display().to_string()]);
        assert!(crate::grants::check(&built, &[]).is_ok());
    }

    #[test]
    fn unavailable_shared_prerequisite_blocks_either_mode() {
        let checks = [
            Check {
                name: "user namespaces",
                ok: false,
                detail: "unavailable in this simulated host".into(),
            },
            Check {
                name: "nft",
                ok: true,
                detail: "available".into(),
            },
            Check {
                name: "Landlock (host Unix sockets)",
                ok: true,
                detail: "available".into(),
            },
        ];
        assert!(!prerequisites_ok(&checks));
    }

    #[test]
    fn restricted_but_profile_permitted_apparmor_does_not_block_live_probes() {
        let checks = [
            Check {
                name: "user namespaces",
                ok: true,
                detail: "namespaces are enabled".into(),
            },
            Check {
                name: "nft",
                ok: true,
                detail: "available".into(),
            },
            Check {
                name: "Landlock (host Unix sockets)",
                ok: true,
                detail: "available".into(),
            },
            apparmor_userns_check("1"),
        ];
        assert!(checks[3].detail.contains("live namespace probe"));
        assert!(prerequisites_ok(&checks));
    }

    #[test]
    fn a_loaded_test_profile_is_a_warning_that_names_the_unload_command() {
        use crate::qualification::test_profile_loaded;
        let never = || -> std::io::Result<()> { panic!("probed with the list readable") };
        let loaded = "playpen-qualify (enforce)\nplaypen//command (enforce)\nplaypen (enforce)\n";
        let warning = test_profile_warning(&test_profile_loaded(Ok(loaded), never), Some("1"))
            .expect("a warning while playpen-qualify is listed");
        assert!(warning.contains("playpen-qualify is loaded"), "{warning}");
        assert!(warning.contains(UNLOAD_TEST_PROFILE), "{warning}");
        // Not listed, or only a profile whose name starts the same.
        for list in [
            "playpen//command (enforce)\nplaypen (enforce)\n",
            "playpen-qualify-x (enforce)\n",
            "",
        ] {
            let got = test_profile_loaded(Ok(list), never);
            assert_eq!(got, Ok(false), "{list:?}");
            assert_eq!(test_profile_warning(&got, Some("1")), None, "{list:?}");
        }
        // An unreadable list (Ubuntu, not root): the request decides.
        let unread = || Err("Permission denied (os error 13)".to_owned());
        let errno = |n| move || Err(std::io::Error::from_raw_os_error(n));
        assert_eq!(test_profile_loaded(unread(), || Ok(())), Ok(true));
        assert_eq!(
            test_profile_loaded(unread(), errno(libc::ENOENT)),
            Ok(false)
        );
        let unknown = test_profile_loaded(unread(), errno(libc::EACCES));
        assert!(unknown.is_err(), "{unknown:?}");
    }

    /// th-dudu6m: where the list is unreadable and the request is refused
    /// (the profile `playpen` unloaded or replaced first), doctor cannot
    /// tell, and says so where the restriction is on.
    #[test]
    fn doctor_warns_when_it_cannot_tell_whether_the_test_profile_is_loaded() {
        use crate::cli::discovery::Format;
        use crate::qualification::test_profile_loaded;
        let unread = || Err("Permission denied (os error 13)".to_owned());
        let denied = || Err(std::io::Error::from_raw_os_error(libc::EACCES));
        let unknown = test_profile_loaded(unread(), denied);
        let got = warnings(&unknown, Some("1\n"));
        assert_eq!(got.len(), 1, "{got:?}");
        let json = serde_json::to_value(&got).expect("warnings serialize");
        assert_eq!(json[0]["name"], "AppArmor test profile");
        let detail = json[0]["detail"].as_str().expect("a detail string");
        assert!(
            detail.starts_with("cannot tell whether the test-only AppArmor profile playpen-qualify is loaded: the list of loaded profiles is unreadable (Permission denied (os error 13))"),
            "{detail}"
        );
        assert!(detail.contains(CHECK_TEST_PROFILE), "{detail}");
        assert!(detail.contains(UNLOAD_TEST_PROFILE), "{detail}");
        let pretty = warning_lines(&got, Format::Pretty);
        assert_eq!(pretty, [format!("WARN AppArmor test profile: {detail}")]);
        let text = warning_lines(&got, Format::Text);
        assert_eq!(text, [format!("AppArmor test profile  warning  {detail}")]);
        // Where it does not matter: no restriction, or no sysctl (no
        // AppArmor; there the list is absent and loaded is Ok(false)).
        for restrict in [Some("0\n"), None] {
            assert!(warnings(&unknown, restrict).is_empty(), "{restrict:?}");
        }
        assert!(warnings(&Ok(false), Some("1")).is_empty());
        assert!(warnings(&Ok(false), None).is_empty());
        // Loaded is a warning whatever the restriction.
        assert_eq!(warnings(&Ok(true), Some("0")).len(), 1);
    }

    /// th-34arg4: a missing list of loaded profiles is not "no `AppArmor`"
    /// unless `AppArmor` says it is disabled or is not in the kernel;
    /// otherwise (securityfs not mounted here) the request decides, and
    /// doctor's warning follows it.
    #[test]
    fn a_missing_profile_list_goes_to_the_probe_unless_apparmor_is_disabled() {
        use crate::cli::discovery::Format;
        use crate::qualification::test_profile_loaded_here;
        use std::io::{Error, ErrorKind};
        let missing = || Err(Error::from(ErrorKind::NotFound));
        let never = || -> std::io::Result<()> { panic!("probed where AppArmor is disabled") };
        let errno = |n| move || Err(Error::from_raw_os_error(n));
        let lines = |loaded: &Result<bool, String>| {
            warning_lines(&warnings(loaded, Some("1")), Format::Pretty)
        };
        // Enabled, the parameter unreadable, or the parameter missing too
        // (round 5): the request decides.
        for enabled in [
            Ok("Y\n".to_owned()),
            Err(Error::from(ErrorKind::PermissionDenied)),
            Err(Error::from(ErrorKind::NotFound)),
        ] {
            let granted = test_profile_loaded_here(missing(), &enabled, || Ok(()));
            assert_eq!(granted, Ok(true));
            let got = lines(&granted);
            assert_eq!(got.len(), 1, "{got:?}");
            assert!(got[0].starts_with("WARN AppArmor test profile: the test-only AppArmor profile playpen-qualify is loaded"), "{got:?}");
            let absent = test_profile_loaded_here(missing(), &enabled, errno(libc::ENOENT));
            assert_eq!(absent, Ok(false));
            assert_eq!(lines(&absent), Vec::<String>::new());
            // AppArmor not active for this task.
            let inactive = test_profile_loaded_here(missing(), &enabled, errno(libc::EINVAL));
            assert_eq!(inactive, Ok(false));
            assert_eq!(lines(&inactive), Vec::<String>::new());
            let denied = test_profile_loaded_here(missing(), &enabled, errno(libc::EACCES));
            let got = lines(&denied);
            assert_eq!(got.len(), 1, "{got:?}");
            assert!(got[0].starts_with("WARN AppArmor test profile: cannot tell whether the test-only AppArmor profile playpen-qualify is loaded"), "{got:?}");
            // Unknown is a warning only where the restriction is on.
            assert_eq!(
                warning_lines(&warnings(&denied, Some("0")), Format::Pretty),
                Vec::<String>::new()
            );
            assert_eq!(
                warning_lines(&warnings(&denied, None), Format::Pretty),
                Vec::<String>::new()
            );
        }
        // Disabled: nothing loaded, no probe.
        let got = test_profile_loaded_here(missing(), &Ok("N\n".to_owned()), never);
        assert_eq!(got, Ok(false));
        assert_eq!(lines(&got), Vec::<String>::new());
    }
}
