//! The guest's network in the supervisor's namespace (docs/sandbox-plan.md
//! 14.18; bn-9bo1).
//!
//! S16's `super.sh` made a persistent TAP owned by the VMM's ID in the
//! supervisor's network namespace, addressed it, turned forwarding on
//! there, took the uplink from pasta and loaded the forward gate before the
//! VMM started. This module does the same, as root of the run's user
//! namespace inside the run's network namespace. The VMM's jail refuses
//! `TUNSETPERSIST` ([`crate::seccomp::tunsetpersist_program`]), so the
//! launcher side makes the device and the VMM only attaches to it by name.
//!
//! The order is in the types. Each step consumes the one before:
//!
//! 1. [`Tap::create`]: the TAP, owned by the VMM's IDs, read back from the
//!    kernel, with IPv6 off on it, down and without an address. A down TAP
//!    takes no frame from a descriptor attached to it (the kernel answers
//!    `EIO`), and with no address and no gate nothing could be refused on
//!    its way to the supervisor's own sockets. Forwarding stays off.
//! 2. pasta, started from outside the run's user namespace with
//!    [`crate::pasta::start`], gives the namespace its uplink;
//!    [`Tap::uplink`] waits for its IPv4 default route and names the
//!    interface.
//! 3. [`Uplinked::load_gate`]: refuses when anything has attached to the
//!    TAP (a VMM started first); loads [`crate::ruleset::render_forward`],
//!    reads it back with [`crate::ruleset::verify_forward`] (its input chain
//!    refuses everything from the TAP, its forward chain all but the
//!    grants), and only then addresses the TAP, brings it up, and turns
//!    IPv4 forwarding on in this namespace, reading each back.
//! 4. [`Gated::start_vmm`]: checks the TAP, the gate and forwarding again
//!    and starts the VMM's jail ([`crate::vmm_jail::spawn`]). Only a
//!    [`Gated`] has it, so a launcher cannot start the VMM through this
//!    module before the gate is read back:
//!
//! ```
//! fn start(net: &playpen::guest_net::Gated, jail: &playpen::vmm_jail::Spec<'_>) {
//!     let _ = net.start_vmm(jail, std::path::Path::new("/firecracker"), &[]);
//! }
//! ```
//!
//! ```compile_fail
//! fn start(net: &playpen::guest_net::Uplinked, jail: &playpen::vmm_jail::Spec<'_>) {
//!     let _ = net.start_vmm(jail, std::path::Path::new("/firecracker"), &[]);
//! }
//! ```
//!
//! [`Tap::teardown`] (and the same on [`Uplinked`] and [`Gated`]) deletes
//! the TAP and checks the kernel no longer has it. Dropping any of them
//! deletes the TAP without the check.
//!
//! What a launcher could still do wrong outside this module, such as
//! calling [`crate::vmm_jail::spawn`] directly with the TAP's name in the
//! VM's config, step 3 catches from the kernel: the TAP must have had no
//! carrier since it was made (a TAP has one while a descriptor is attached)
//! when the gate is loaded.

use std::ffi::{CString, OsString};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nix::errno::Errno;

use crate::approval::Approval;
use crate::netlink::{self, Family, Link};
use crate::ruleset::{ForwardLinks, ForwardReadback, IfName};
use crate::vmm_jail::{Identity, JailError, Jailed, Spec};

/// `IFF_TAP`: an Ethernet device.
const IFF_TAP: u16 = 0x0002;
/// `IFF_NO_PI`: no packet information header.
const IFF_NO_PI: u16 = 0x1000;
/// `IFF_VNET_HDR`: what Firecracker asks for when it attaches.
const IFF_VNET_HDR: u16 = 0x4000;
/// `IFF_TUN_EXCL`: fail when a device of that name exists, rather than
/// attach to it.
const IFF_TUN_EXCL: u16 = 0x8000;
/// The kernel's `IFLA_TUN_TYPE` for a TAP.
const TUN_TYPE_TAP: u8 = 2;
/// `IFF_UP`.
const IFF_UP: u32 = 0x1;
/// IPv4 forwarding of the namespace the caller is in: `/proc/sys/net` is
/// the opener's network namespace.
const IP_FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";
/// IPv6 on one interface of the namespace the caller is in.
fn disable_ipv6_path(name: &IfName) -> String {
    format!("/proc/sys/net/ipv6/conf/{}/disable_ipv6", name.as_str())
}
/// How often [`Tap::uplink`] looks for the default route.
const POLL: Duration = Duration::from_millis(10);

/// The TAP to make.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TapSpec {
    /// Its name.
    pub name: IfName,
    /// Whose identity the VMM attaches with ([`crate::kvm_access`]
    /// chooses): the owner follows it.
    pub identity: Identity,
    /// The TAP's owner in the run's user namespace: the VMM's own ID, not
    /// 0, for [`Identity::Subordinate`]; 0, the operator, for
    /// [`Identity::CallerMapped`], whose VMM runs with the operator's host
    /// IDs through a user namespace of its own.
    pub uid: u32,
    /// The TAP's group there, likewise.
    pub gid: u32,
    /// The host side's address on the guest's link (S16: 192.0.2.1).
    pub address: Ipv4Addr,
    /// Its prefix length (S16: 30).
    pub prefix: u8,
}

/// The TAP, made and read back. Forwarding is off.
#[derive(Debug)]
pub struct Tap {
    name: IfName,
    index: u32,
    identity: Identity,
    uid: u32,
    gid: u32,
    /// How many times its carrier had come on when it was made.
    ups: u32,
    /// The host side's address and prefix length, added once the gate is
    /// read back.
    address: Ipv4Addr,
    prefix: u8,
    /// Set once the TAP is deleted, so [`Drop`] does nothing.
    gone: bool,
}

/// The TAP and the uplink pasta gave the namespace.
#[derive(Debug)]
pub struct Uplinked {
    tap: Tap,
    links: ForwardLinks,
}

/// The TAP, the uplink, and the forward gate loaded and read back, with
/// forwarding on: what the VMM may start with.
#[derive(Debug)]
pub struct Gated {
    tap: Tap,
    links: ForwardLinks,
    approval: Approval,
    leased: bool,
    nft: PathBuf,
    readback: ForwardReadback,
}

fn err(what: &str, e: impl std::fmt::Display) -> String {
    format!("the guest's TAP: {what}: {e}")
}

/// `struct ifreq` for `TUNSETIFF`: the name, then the flags.
fn ifreq(name: &str, flags: u16) -> [u8; 40] {
    let mut ifr = [0u8; 40];
    ifr[..name.len()].copy_from_slice(name.as_bytes());
    ifr[16..18].copy_from_slice(&flags.to_ne_bytes());
    ifr
}

/// The name the kernel wrote back into `ifr`.
fn ifreq_name(ifr: &[u8; 40]) -> &[u8] {
    let end = ifr[..16].iter().position(|&b| b == 0).unwrap_or(16);
    &ifr[..end]
}

/// Checks that the TAP's owner and group follow the VMM's mode.
///
/// The subordinate VMM's own IDs (never 0, the operator), or for the
/// caller-mapped VMM the operator's, 0 here, which its own user namespace
/// maps its IDs to.
///
/// # Errors
/// When they do not.
pub fn owner_follows_mode(identity: Identity, uid: u32, gid: u32) -> Result<(), String> {
    match identity {
        Identity::Subordinate if uid == 0 || gid == 0 => Err(err(
            "owner",
            "0 is the operator; the subordinate VMM's TAP belongs to the VMM's own ID",
        )),
        Identity::CallerMapped if uid != 0 || gid != 0 => Err(err(
            "owner",
            format!(
                "the caller-mapped VMM attaches with the operator's IDs, 0:0 here, not {uid}:{gid}"
            ),
        )),
        _ => Ok(()),
    }
}

/// Checks that the VMM `spec` describes may attach to a TAP of `identity`.
///
/// The TAP is owned by `uid` and `gid`. The modes must be the same; for
/// the subordinate VMM the IDs its own; for the caller-mapped VMM the TAP
/// must be the operator's (0:0 here), as its IDs map to the operator's.
///
/// # Errors
/// What differs.
pub fn vmm_may_attach(
    spec: &Spec<'_>,
    identity: Identity,
    uid: u32,
    gid: u32,
) -> Result<(), String> {
    if spec.identity != identity {
        return Err(err(
            "VMM",
            format!(
                "the VMM's mode is {:?}, the TAP was made for {identity:?}",
                spec.identity
            ),
        ));
    }
    owner_follows_mode(identity, uid, gid)?;
    if identity == Identity::Subordinate && (spec.uid != uid || spec.gid != gid) {
        return Err(err(
            "VMM",
            format!(
                "the VMM runs as {}:{}, the TAP belongs to {uid}:{gid}",
                spec.uid, spec.gid
            ),
        ));
    }
    Ok(())
}

/// Checks what the kernel reports of the TAP `link` against the VMM's IDs:
/// a TAP, persistent, owned by `uid` and of group `gid`, as this user
/// namespace maps them.
///
/// # Errors
/// What differs.
pub fn check_tap(link: &Link, uid: u32, gid: u32) -> Result<(), String> {
    let tun = match (link.kind.as_deref(), link.tun) {
        (Some("tun"), Some(tun)) => tun,
        (kind, _) => {
            return Err(err(
                "kind",
                format!("{} is not a tun device", kind.unwrap_or("none")),
            ));
        }
    };
    if tun.kind != Some(TUN_TYPE_TAP) {
        return Err(err("type", format!("{:?} is not a TAP", tun.kind)));
    }
    if tun.persist != Some(true) {
        return Err(err("persist", "the device is not persistent"));
    }
    if tun.owner != Some(uid) {
        return Err(err(
            "owner",
            format!("the kernel reports {:?}, not the VMM's ID {uid}", tun.owner),
        ));
    }
    if tun.group != Some(gid) {
        return Err(err(
            "group",
            format!(
                "the kernel reports {:?}, not the VMM's group {gid}",
                tun.group
            ),
        ));
    }
    Ok(())
}

/// Checks that nothing is attached to the TAP `link`, and nothing has been
/// since its carrier had come on `ups` times: it has no carrier, and the
/// count is still `ups`.
///
/// # Errors
/// When something is or was attached, or the kernel did not say.
pub fn check_unattached(link: &Link, ups: u32) -> Result<(), String> {
    if link.carrier != Some(false) || link.carrier_ups != Some(ups) {
        return Err(err(
            "attached",
            format!(
                "carrier {:?}, carrier up {:?} times where it was {ups}: the VMM must not start before the gate is loaded and read back",
                link.carrier, link.carrier_ups
            ),
        ));
    }
    Ok(())
}

/// Reads IPv4 forwarding of this namespace.
fn forwarding() -> Result<bool, String> {
    let text = std::fs::read_to_string(IP_FORWARD).map_err(|e| err(IP_FORWARD, e))?;
    match text.trim() {
        "0" => Ok(false),
        "1" => Ok(true),
        other => Err(err(IP_FORWARD, format!("unexpected value {other:?}"))),
    }
}

/// Turns IPv4 forwarding on in this namespace and reads it back.
fn enable_forwarding() -> Result<(), String> {
    std::fs::write(IP_FORWARD, "1").map_err(|e| err(IP_FORWARD, e))?;
    if !forwarding()? {
        return Err(err(IP_FORWARD, "still 0 after writing 1"));
    }
    Ok(())
}

impl Tap {
    /// Makes the TAP `spec` names in this network namespace: a new device
    /// (never an existing one), owned by the VMM's IDs and persistent, so
    /// that the VMM, under those IDs, can attach to it by name. Reads the
    /// device back from the kernel, turns IPv6 off on it, and leaves it
    /// down and without an address until the gate is read back.
    ///
    /// The caller must be root of the run's user namespace, which maps the
    /// VMM's IDs, in the run's network namespace.
    ///
    /// # Errors
    /// When an ID is 0 (the operator), the device exists already, any
    /// step fails, or the kernel reports anything other than what was
    /// asked. A device it made is then torn down as [`Tap::teardown`]
    /// does.
    pub fn create(spec: &TapSpec) -> Result<Self, String> {
        owner_follows_mode(spec.identity, spec.uid, spec.gid)?;
        let name = spec.name.as_str();
        if name == "lo" {
            return Err(err("name", "lo"));
        }
        match netlink::get_link(name) {
            Err(Errno::ENODEV) => {}
            Ok(_) => return Err(err("name", format!("{name} exists already"))),
            Err(e) => return Err(err("look for an existing device", e)),
        }
        make_persistent(name, spec.uid, spec.gid)?;
        let link = match netlink::get_link(name) {
            Ok(link) => link,
            Err(e) => {
                if let Ok(index) = nix::net::if_::if_nametoindex(name) {
                    let _ = netlink::delete_link(index);
                }
                return Err(err("read back", e));
            }
        };
        // From here the device is this value's: an error tears it down.
        let tap = Self {
            name: spec.name.clone(),
            index: link.index,
            identity: spec.identity,
            uid: spec.uid,
            gid: spec.gid,
            ups: link.carrier_ups.unwrap_or(0),
            address: spec.address,
            prefix: spec.prefix,
            gone: false,
        };
        match tap.configure(&link, spec) {
            Ok(()) => Ok(tap),
            Err(e) => Err(tap.fail(e)),
        }
    }

    /// [`Tap::create`] once the device exists: checks what the kernel
    /// reports, turns IPv6 off on the device and checks it is down.
    fn configure(&self, link: &Link, spec: &TapSpec) -> Result<(), String> {
        check_tap(link, spec.uid, spec.gid)?;
        if link.carrier_ups.is_none() {
            return Err(err("read back", "the kernel reports no carrier count"));
        }
        check_unattached(link, self.ups)?;
        if link.flags & IFF_UP != 0 {
            return Err(err("up", "a new device is up before the gate"));
        }
        // No IPv6 on the TAP: no link-local address when it comes up, and
        // nothing the guest sends over IPv6 is delivered here.
        let path = disable_ipv6_path(&self.name);
        std::fs::write(&path, "1").map_err(|e| err(&path, e))?;
        self.check_ipv6_off()?;
        if forwarding()? {
            // Forwarding goes on after the gate; on before it would pass
            // what the guest sends with no rule in the way.
            return Err(err(
                IP_FORWARD,
                "forwarding is on before the gate; this is not a fresh namespace",
            ));
        }
        Ok(())
    }

    /// Checks IPv6 is off on the TAP.
    fn check_ipv6_off(&self) -> Result<(), String> {
        let path = disable_ipv6_path(&self.name);
        let text = std::fs::read_to_string(&path).map_err(|e| err(&path, e))?;
        if text.trim() != "1" {
            return Err(err(&path, format!("IPv6 is on ({:?})", text.trim())));
        }
        Ok(())
    }

    /// Addresses the TAP and brings it up: only once the gate is read
    /// back.
    fn open_up(&self) -> Result<(), String> {
        self.check_ipv6_off()?;
        netlink::add_prefix_address(self.index, IpAddr::V4(self.address), self.prefix)
            .map_err(|e| err("address", format!("{}/{}: {e}", self.address, self.prefix)))?;
        netlink::set_link_up(self.index).map_err(|e| err("up", e))?;
        if self.read()?.flags & IFF_UP == 0 {
            return Err(err("up", "the device is still down"));
        }
        Ok(())
    }

    /// The TAP's name, for the VM's config.
    #[must_use]
    pub const fn name(&self) -> &IfName {
        &self.name
    }

    /// The TAP as the kernel reports it now; checks it is the same device.
    fn read(&self) -> Result<Link, String> {
        let link = netlink::get_link(self.name.as_str()).map_err(|e| err("read back", e))?;
        if link.index != self.index {
            return Err(err(
                "read back",
                format!(
                    "{} now has index {}, not {}",
                    self.name.as_str(),
                    link.index,
                    self.index
                ),
            ));
        }
        Ok(link)
    }

    /// Checks the TAP is still the VMM's and nothing is attached.
    fn check_unattached(&self) -> Result<(), String> {
        let link = self.read()?;
        check_tap(&link, self.uid, self.gid)?;
        check_unattached(&link, self.ups)
    }

    /// Waits up to `wait` for an IPv4 default route, which pasta adds once
    /// it is attached to this namespace, and takes its interface as the
    /// uplink.
    ///
    /// # Errors
    /// When there is none in time, it is the TAP or `lo`, or its name is
    /// not one the gate can use. The TAP is then torn down as
    /// [`Tap::teardown`] does.
    pub fn uplink(self, wait: Duration) -> Result<Uplinked, String> {
        match self.find_uplink(wait) {
            Ok(links) => Ok(Uplinked { tap: self, links }),
            Err(e) => Err(self.fail(e)),
        }
    }

    fn find_uplink(&self, wait: Duration) -> Result<ForwardLinks, String> {
        let end = Instant::now() + wait;
        let index = loop {
            match netlink::default_route_interface(Family::V4) {
                Ok(Some(index)) => break index,
                Ok(None) => {}
                Err(e) => return Err(err("default route", e)),
            }
            if Instant::now() >= end {
                return Err(err(
                    "uplink",
                    format!("no IPv4 default route after {} ms", wait.as_millis()),
                ));
            }
            std::thread::sleep(POLL);
        };
        if index == self.index || index == netlink::LO_INDEX {
            return Err(err("uplink", "the default route is not pasta's interface"));
        }
        let uplink = nix::net::if_::if_indextoname(index).map_err(|e| err("uplink's name", e))?;
        let uplink = uplink
            .to_str()
            .map_err(|_| err("uplink's name", "not UTF-8"))?
            .to_owned();
        ForwardLinks::new(self.name.as_str(), &uplink)
            .map_err(|e| err("uplink", format!("{uplink}: {e}")))
    }

    /// Tears the TAP down after the step that failed with `e`; `e`, with
    /// what the teardown found when it failed too.
    fn fail(self, e: String) -> String {
        match self.teardown() {
            Ok(()) => e,
            Err(t) => format!("{e}; {t}"),
        }
    }

    /// Deletes the TAP and checks the kernel no longer has it.
    ///
    /// # Errors
    /// When the deletion fails or the device is still there.
    pub fn teardown(mut self) -> Result<(), String> {
        let done = self.delete();
        self.gone = true;
        done
    }

    fn delete(&self) -> Result<(), String> {
        match netlink::delete_link(self.index) {
            Ok(()) | Err(Errno::ENODEV) => {}
            Err(e) => return Err(err("delete", e)),
        }
        match netlink::get_link(self.name.as_str()) {
            Err(Errno::ENODEV) => Ok(()),
            Ok(_) => Err(err(
                "teardown",
                format!("{} is still there", self.name.as_str()),
            )),
            Err(e) => Err(err("teardown", e)),
        }
    }
}

impl Drop for Tap {
    fn drop(&mut self) {
        if !self.gone {
            let _ = netlink::delete_link(self.index);
        }
    }
}

/// `TUNSETIFF` for a new TAP `name`, then owner, group and persistence,
/// as `ip tuntap add dev NAME mode tap user UID group GID` does.
fn make_persistent(name: &str, uid: u32, gid: u32) -> Result<(), String> {
    let path = CString::new("/dev/net/tun").map_err(|e| err("open", e))?;
    // SAFETY: a valid C string; the descriptor is owned below.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(err("open /dev/net/tun", Errno::last()));
    }
    // SAFETY: `fd` was just returned to us and nothing else owns it.
    let tun = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut ifr = ifreq(name, IFF_TAP | IFF_NO_PI | IFF_VNET_HDR | IFF_TUN_EXCL);
    // SAFETY: a 40-byte ifreq for the kernel to read and write.
    if unsafe { libc::ioctl(tun.as_raw_fd(), libc::TUNSETIFF, ifr.as_mut_ptr()) } != 0 {
        return Err(err("TUNSETIFF", Errno::last()));
    }
    if ifreq_name(&ifr) != name.as_bytes() {
        // Not persistent: closing the descriptor removes it.
        return Err(err(
            "TUNSETIFF",
            format!(
                "the kernel named the device {:?}",
                String::from_utf8_lossy(ifreq_name(&ifr))
            ),
        ));
    }
    for (req, arg, what) in [
        (libc::TUNSETOWNER, u64::from(uid), "TUNSETOWNER"),
        (libc::TUNSETGROUP, u64::from(gid), "TUNSETGROUP"),
        (libc::TUNSETPERSIST, 1, "TUNSETPERSIST"),
    ] {
        // SAFETY: these take an integer argument.
        if unsafe { libc::ioctl(tun.as_raw_fd(), req, arg) } != 0 {
            // Not yet persistent: closing the descriptor removes it.
            return Err(err(what, Errno::last()));
        }
    }
    Ok(())
}

impl Uplinked {
    /// The TAP and the uplink.
    #[must_use]
    pub const fn links(&self) -> &ForwardLinks {
        &self.links
    }

    /// Loads the forward gate for `approval` with `nft`, reads it back, and
    /// then addresses the TAP, brings it up and turns IPv4 forwarding on in
    /// this namespace.
    ///
    /// # Errors
    /// When anything has attached to the TAP already (the VMM was started
    /// first), the TAP is not the VMM's, nft refuses, or the loaded gate
    /// differs from the approval. Forwarding then stays off, and the TAP
    /// is torn down as [`Tap::teardown`] does.
    ///
    /// A `leased` gate forwards nothing until its lease is granted.
    pub fn load_gate(self, nft: &Path, approval: &Approval, leased: bool) -> Result<Gated, String> {
        match self.gate(nft, approval, leased) {
            Ok(readback) => Ok(Gated {
                tap: self.tap,
                links: self.links,
                approval: approval.clone(),
                leased,
                nft: nft.to_path_buf(),
                readback,
            }),
            Err(e) => Err(self.tap.fail(e)),
        }
    }

    fn gate(
        &self,
        nft: &Path,
        approval: &Approval,
        leased: bool,
    ) -> Result<ForwardReadback, String> {
        self.tap.check_unattached()?;
        let text = crate::ruleset::render_forward(approval, &self.links, leased);
        crate::sandbox::load_ruleset(nft, &text).map_err(|e| err("forward gate", e))?;
        let readback = verify_gate(nft, approval, &self.links, leased)?;
        // Again: the gate must have been in place before anything attached.
        self.tap.check_unattached()?;
        self.tap.open_up()?;
        self.tap.check_unattached()?;
        enable_forwarding()?;
        Ok(readback)
    }

    /// As [`Tap::teardown`].
    ///
    /// # Errors
    /// As [`Tap::teardown`].
    pub fn teardown(self) -> Result<(), String> {
        self.tap.teardown()
    }
}

fn verify_gate(
    nft: &Path,
    approval: &Approval,
    links: &ForwardLinks,
    leased: bool,
) -> Result<ForwardReadback, String> {
    let json = crate::sandbox::list_table(nft).map_err(|e| err("forward gate", e))?;
    crate::ruleset::verify_forward(&json, approval, links, leased).map_err(|e| {
        err(
            "forward gate",
            format!("the loaded gate is not the one playpen built: {e}"),
        )
    })
}

impl Gated {
    /// The TAP's name, for the VM's config (`host_dev_name`).
    #[must_use]
    pub const fn tap_name(&self) -> &IfName {
        self.tap.name()
    }

    /// The TAP and the uplink.
    #[must_use]
    pub const fn links(&self) -> &ForwardLinks {
        &self.links
    }

    /// What the gate's readback found.
    #[must_use]
    pub const fn readback(&self) -> &ForwardReadback {
        &self.readback
    }

    /// [`Gated::confirm`] and [`Confirmed::start`].
    ///
    /// # Errors
    /// As they.
    pub fn start_vmm(
        &self,
        spec: &Spec<'_>,
        program: &Path,
        args: &[OsString],
    ) -> Result<Jailed, JailError> {
        self.confirm(spec)?.start(program, args)
    }

    /// Checks, just before the VMM starts, that the TAP is still the
    /// VMM's and unattached, that the gate reads back as loaded, a leased
    /// one with its lease not granted yet, and that forwarding is on.
    /// `spec`'s mode must be the TAP's, and the TAP's owner follow it
    /// ([`vmm_may_attach`]).
    ///
    /// # Errors
    /// When a check fails.
    pub fn confirm<'a>(&'a self, spec: &'a Spec<'a>) -> Result<Confirmed<'a>, JailError> {
        vmm_may_attach(spec, self.tap.identity, self.tap.uid, self.tap.gid)?;
        self.tap.check_unattached()?;
        let again = verify_gate(&self.nft, &self.approval, &self.links, self.leased)?;
        if again != self.readback {
            return Err(JailError::Jail(err(
                "forward gate",
                "the gate changed since it was read back",
            )));
        }
        if !forwarding()? {
            return Err(JailError::Jail(err(IP_FORWARD, "forwarding is off")));
        }
        Ok(Confirmed { spec })
    }

    /// As [`Tap::teardown`].
    ///
    /// # Errors
    /// As [`Tap::teardown`].
    pub fn teardown(self) -> Result<(), String> {
        self.tap.teardown()
    }
}

/// A gate that [`Gated::confirm`] has just checked: the VMM may start, once.
#[derive(Debug)]
pub struct Confirmed<'a> {
    spec: &'a Spec<'a>,
}

impl Confirmed<'_> {
    /// Starts the VMM in its jail ([`crate::vmm_jail::spawn`]).
    ///
    /// # Errors
    /// As [`crate::vmm_jail::spawn`].
    pub fn start(self, program: &Path, args: &[OsString]) -> Result<Jailed, JailError> {
        crate::vmm_jail::spawn(self.spec, program, args)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::Tun;

    fn tap_link(tun: Tun) -> Link {
        Link {
            index: 2,
            flags: 0,
            carrier: Some(false),
            carrier_ups: Some(1),
            kind: Some("tun".into()),
            tun: Some(tun),
        }
    }

    fn vmm_tap() -> Tun {
        Tun {
            owner: Some(65000),
            group: Some(65000),
            kind: Some(TUN_TYPE_TAP),
            persist: Some(true),
        }
    }

    #[test]
    fn the_vmms_unattached_persistent_tap_passes() {
        let link = tap_link(vmm_tap());
        assert_eq!(check_tap(&link, 65000, 65000), Ok(()));
        assert_eq!(check_unattached(&link, 1), Ok(()));
    }

    #[test]
    fn a_tap_of_the_operator_or_of_no_one_is_refused() {
        for owner in [Some(0), None, Some(65001)] {
            let link = tap_link(Tun { owner, ..vmm_tap() });
            let e = check_tap(&link, 65000, 65000).expect_err("refused");
            assert!(e.contains("owner"), "{e}");
        }
        let link = tap_link(Tun {
            group: Some(0),
            ..vmm_tap()
        });
        let e = check_tap(&link, 65000, 65000).expect_err("refused");
        assert!(e.contains("group"), "{e}");
    }

    #[test]
    fn a_tap_attached_now_or_since_it_was_made_is_refused() {
        let attached = Link {
            carrier: Some(true),
            carrier_ups: Some(2),
            ..tap_link(vmm_tap())
        };
        let e = check_unattached(&attached, 1).expect_err("refused");
        assert!(e.contains("must not start before the gate"), "{e}");
        // Attached and let go again: no carrier, but it came on once more.
        let detached = Link {
            carrier: Some(false),
            carrier_ups: Some(2),
            ..tap_link(vmm_tap())
        };
        assert!(check_unattached(&detached, 1).is_err());
        let unknown = Link {
            carrier: None,
            ..tap_link(vmm_tap())
        };
        assert!(check_unattached(&unknown, 1).is_err());
    }

    #[test]
    fn a_tun_device_a_transient_tap_or_another_kind_is_refused() {
        let tun = tap_link(Tun {
            kind: Some(1),
            ..vmm_tap()
        });
        assert!(check_tap(&tun, 65000, 65000).is_err());
        let transient = tap_link(Tun {
            persist: Some(false),
            ..vmm_tap()
        });
        assert!(check_tap(&transient, 65000, 65000).is_err());
        let dummy = Link {
            kind: Some("dummy".into()),
            tun: None,
            ..tap_link(vmm_tap())
        };
        assert!(check_tap(&dummy, 65000, 65000).is_err());
    }

    #[test]
    fn the_ifreq_holds_the_name_and_flags() {
        let ifr = ifreq("tap0", IFF_TAP | IFF_NO_PI);
        assert_eq!(ifreq_name(&ifr), b"tap0");
        assert_eq!(u16::from_ne_bytes([ifr[16], ifr[17]]), 0x1002);
    }

    #[test]
    fn the_operator_cannot_own_the_tap() {
        let spec = TapSpec {
            name: IfName::new("tap0").expect("name"),
            identity: Identity::Subordinate,
            uid: 0,
            gid: 65000,
            address: Ipv4Addr::new(192, 0, 2, 1),
            prefix: 30,
        };
        let e = Tap::create(&spec).expect_err("refused");
        assert!(e.contains("operator"), "{e}");
        // The caller-mapped VMM's TAP is the operator's, and nobody else's.
        let spec = TapSpec {
            identity: Identity::CallerMapped,
            uid: 65000,
            gid: 65000,
            ..spec
        };
        let e = Tap::create(&spec).expect_err("refused");
        assert!(e.contains("0:0 here"), "{e}");
    }

    fn jail(identity: Identity, uid: u32, gid: u32) -> Spec<'static> {
        Spec {
            leaf: Path::new("/sys/fs/cgroup"),
            identity,
            uid,
            gid,
            entries: &[],
            #[cfg(feature = "test-plants")]
            test_pause: None,
            #[cfg(feature = "test-plants")]
            test_weaken: None,
        }
    }

    /// The owner follows the VMM's mode: the subordinate VMM attaches to
    /// its own TAP, the caller-mapped one to the operator's (0:0 in the
    /// run's namespace), and neither to the other's.
    #[test]
    fn the_taps_owner_follows_the_vmms_mode() {
        let sub = Identity::Subordinate;
        let caller = Identity::CallerMapped;
        assert_eq!(owner_follows_mode(sub, 1000, 1000), Ok(()));
        assert_eq!(owner_follows_mode(caller, 0, 0), Ok(()));
        assert!(owner_follows_mode(sub, 0, 0).is_err());
        assert!(owner_follows_mode(sub, 1000, 0).is_err());
        assert!(owner_follows_mode(caller, 1000, 1000).is_err());
        assert!(owner_follows_mode(caller, 0, 1000).is_err());
        // Subordinate: the VMM's IDs are the TAP's.
        assert_eq!(
            vmm_may_attach(&jail(sub, 1000, 1000), sub, 1000, 1000),
            Ok(())
        );
        assert!(vmm_may_attach(&jail(sub, 1001, 1000), sub, 1000, 1000).is_err());
        assert!(vmm_may_attach(&jail(sub, 1000, 1001), sub, 1000, 1000).is_err());
        // Caller-mapped: the VMM's IDs are in its own namespace and map to
        // the operator, whose TAP it is.
        assert_eq!(
            vmm_may_attach(&jail(caller, 1000, 1000), caller, 0, 0),
            Ok(())
        );
        assert!(vmm_may_attach(&jail(caller, 1000, 1000), caller, 1000, 1000).is_err());
        // A mode other than the TAP's.
        let e = vmm_may_attach(&jail(caller, 1000, 1000), sub, 1000, 1000).expect_err("mode");
        assert!(e.contains("made for"), "{e}");
        assert!(vmm_may_attach(&jail(sub, 1000, 1000), caller, 0, 0).is_err());
    }
}
