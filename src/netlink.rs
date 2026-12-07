//! A few route-netlink requests, built by hand.
//!
//! They bring an interface up, add an address, create, read and delete a
//! link, and add, find or delete a default route. Used to set up `lo` and
//! the routes inside the namespace (see [`crate::routes`]), the guest's TAP
//! (see [`crate::guest_net`]), and by the probes that check the command
//! cannot change the network.

use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd};

use nix::errno::Errno;
use nix::sys::socket::{
    AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, recv, sendto, socket,
};

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_MULTI: u16 = 0x2;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const IFF_UP: u32 = 0x1;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_F_NODAD: u8 = 0x02;
const IFLA_IFNAME: u16 = 3;
const IFLA_LINKINFO: u16 = 18;
const IFLA_CARRIER: u16 = 33;
const IFLA_CARRIER_UP_COUNT: u16 = 47;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const IFLA_TUN_OWNER: u16 = 1;
const IFLA_TUN_GROUP: u16 = 2;
const IFLA_TUN_TYPE: u16 = 3;
const IFLA_TUN_PERSIST: u16 = 6;
/// The bits of an attribute's type that are its type (not the nested and
/// byte-order flags).
const NLA_TYPE_MASK: u16 = 0x3fff;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const RT_SCOPE_HOST: u8 = 254;
const RT_SCOPE_LINK: u8 = 253;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_TABLE_MAIN: u8 = 254;
const RTPROT_STATIC: u8 = 4;
const RTN_UNICAST: u8 = 1;
const RTA_OIF: u16 = 4;
const RTA_TABLE: u16 = 15;
/// The receive buffer: a link's message with its statistics is a few KiB.
const RECV_BUF: usize = 32 * 1024;

/// An IP address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

impl Family {
    /// Both families, IPv4 first.
    pub const BOTH: [Self; 2] = [Self::V4, Self::V6];

    /// `IPv4` or `IPv6`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V4 => "IPv4",
            Self::V6 => "IPv6",
        }
    }

    const fn af(self) -> u8 {
        match self {
            Self::V4 => AF_INET,
            Self::V6 => AF_INET6,
        }
    }
}

/// Interface index of `lo`, which is always 1 in a new network namespace.
pub const LO_INDEX: u32 = 1;

fn attr(buf: &mut Vec<u8>, ty: u16, data: &[u8]) {
    let len = u16::try_from(4 + data.len()).unwrap_or(u16::MAX);
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&ty.to_ne_bytes());
    buf.extend_from_slice(data);
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

fn message(ty: u16, flags: u16, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(16 + body.len()).unwrap_or(u32::MAX);
    let mut msg = Vec::with_capacity(16 + body.len());
    msg.extend_from_slice(&len.to_ne_bytes());
    msg.extend_from_slice(&ty.to_ne_bytes());
    msg.extend_from_slice(&(flags | NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    msg.extend_from_slice(&1u32.to_ne_bytes()); // sequence
    msg.extend_from_slice(&0u32.to_ne_bytes()); // port id: kernel assigns
    msg.extend_from_slice(body);
    msg
}

fn open() -> Result<OwnedFd, Errno> {
    socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkRoute,
    )
}

/// Sends one request and waits for the kernel's acknowledgement.
fn request(msg: &[u8]) -> Result<(), Errno> {
    let fd = open()?;
    let kernel = NetlinkAddr::new(0, 0);
    sendto(fd.as_raw_fd(), msg, &kernel, MsgFlags::empty())?;
    let mut buf = [0u8; 4096];
    let n = recv(fd.as_raw_fd(), &mut buf, MsgFlags::empty())?;
    if n < 20 {
        return Err(Errno::EPROTO);
    }
    let ty = u16::from_ne_bytes([buf[4], buf[5]]);
    if ty != NLMSG_ERROR {
        return Err(Errno::EPROTO);
    }
    let code = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
    if code == 0 {
        Ok(())
    } else {
        Err(Errno::from_raw(-code))
    }
}

/// Sets interface `index` up.
///
/// # Errors
/// The kernel's error, for example `EPERM` without `CAP_NET_ADMIN`.
pub fn set_link_up(index: u32) -> Result<(), Errno> {
    let mut body = Vec::new();
    body.push(0); // family: unspecified
    body.push(0); // pad
    body.extend_from_slice(&0u16.to_ne_bytes()); // device type
    body.extend_from_slice(&index.to_ne_bytes());
    body.extend_from_slice(&IFF_UP.to_ne_bytes()); // flags
    body.extend_from_slice(&IFF_UP.to_ne_bytes()); // change mask
    request(&message(RTM_NEWLINK, 0, &body))
}

/// Adds `addr` with a full-length prefix and host scope to interface
/// `index`: for addresses on `lo`, which are never a source for another
/// interface.
///
/// # Errors
/// The kernel's error.
pub fn add_address(index: u32, addr: IpAddr) -> Result<(), Errno> {
    address(index, addr, RT_SCOPE_HOST)
}

/// Adds `addr` with a full-length prefix and global scope to `index`.
///
/// The kernel then picks it as the source of a packet routed out of that
/// interface. IPv6 addresses skip duplicate address detection.
///
/// # Errors
/// The kernel's error.
pub fn add_source_address(index: u32, addr: IpAddr) -> Result<(), Errno> {
    address(index, addr, RT_SCOPE_UNIVERSE)
}

fn address(index: u32, addr: IpAddr, scope: u8) -> Result<(), Errno> {
    let full = if addr.is_ipv4() { 32 } else { 128 };
    prefixed_address(index, addr, full, scope)
}

/// Adds `addr` with prefix length `prefix` and global scope to `index`;
/// the kernel adds the route to the prefix on that interface.
///
/// # Errors
/// `EINVAL` for a prefix longer than the address, or the kernel's error.
pub fn add_prefix_address(index: u32, addr: IpAddr, prefix: u8) -> Result<(), Errno> {
    if prefix > if addr.is_ipv4() { 32 } else { 128 } {
        return Err(Errno::EINVAL);
    }
    prefixed_address(index, addr, prefix, RT_SCOPE_UNIVERSE)
}

fn prefixed_address(index: u32, addr: IpAddr, prefix: u8, scope: u8) -> Result<(), Errno> {
    let (family, bytes, flags): (u8, Vec<u8>, u8) = match addr {
        IpAddr::V4(a) => (AF_INET, a.octets().to_vec(), 0),
        IpAddr::V6(a) => (AF_INET6, a.octets().to_vec(), IFA_F_NODAD),
    };
    let mut body = vec![family, prefix, flags, scope];
    body.extend_from_slice(&index.to_ne_bytes());
    if family == AF_INET {
        attr(&mut body, IFA_LOCAL, &bytes);
    }
    attr(&mut body, IFA_ADDRESS, &bytes);
    request(&message(RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, &body))
}

/// Tries to create a link of `kind` (for example `dummy`) called `name`.
///
/// # Errors
/// The kernel's error.
pub fn add_link(name: &str, kind: &str) -> Result<(), Errno> {
    let mut body = vec![0u8, 0];
    body.extend_from_slice(&0u16.to_ne_bytes());
    body.extend_from_slice(&0i32.to_ne_bytes());
    body.extend_from_slice(&0u32.to_ne_bytes());
    body.extend_from_slice(&0u32.to_ne_bytes());
    let mut ifname = name.as_bytes().to_vec();
    ifname.push(0);
    attr(&mut body, IFLA_IFNAME, &ifname);
    let mut info = Vec::new();
    let mut kind_z = kind.as_bytes().to_vec();
    kind_z.push(0);
    attr(&mut info, IFLA_INFO_KIND, &kind_z);
    attr(&mut body, IFLA_LINKINFO, &info);
    request(&message(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &body))
}

/// A request for the default route of `family` in the main table, out of
/// interface `index` without a gateway (every destination is on the link).
fn default_route(ty: u16, flags: u16, family: Family, index: u32) -> Vec<u8> {
    // IPv6 ignores the scope; `ip route` gives such an IPv4 route link scope.
    let scope = match family {
        Family::V4 => RT_SCOPE_LINK,
        Family::V6 => RT_SCOPE_UNIVERSE,
    };
    // struct rtmsg: family, dst_len, src_len, tos, table, protocol, scope,
    // type, flags.
    let mut body = vec![
        family.af(),
        0,
        0,
        0,
        RT_TABLE_MAIN,
        RTPROT_STATIC,
        scope,
        RTN_UNICAST,
    ];
    body.extend_from_slice(&0u32.to_ne_bytes());
    attr(&mut body, RTA_OIF, &index.to_ne_bytes());
    message(ty, flags, &body)
}

/// Adds a default route for `family` out of interface `index`, without a
/// gateway. Fails with `EEXIST` when the main table has one already.
///
/// # Errors
/// The kernel's error.
pub fn add_default_route(family: Family, index: u32) -> Result<(), Errno> {
    request(&default_route(
        RTM_NEWROUTE,
        NLM_F_CREATE | NLM_F_EXCL,
        family,
        index,
    ))
}

/// Deletes the default route for `family` out of interface `index`.
///
/// # Errors
/// The kernel's error, for example `EPERM` without `CAP_NET_ADMIN`.
pub fn delete_default_route(family: Family, index: u32) -> Result<(), Errno> {
    request(&default_route(RTM_DELROUTE, 0, family, index))
}

/// One link as the kernel reports it to this namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// Its index.
    pub index: u32,
    /// Its flags (`IFF_UP` and so on).
    pub flags: u32,
    /// Whether it has a carrier. A TUN or TAP device has one while a
    /// descriptor is attached to it.
    pub carrier: Option<bool>,
    /// How many times its carrier came on.
    pub carrier_ups: Option<u32>,
    /// Its kind (`tun`, `dummy`, ...), when it has one.
    pub kind: Option<String>,
    /// What a `tun` link reports of itself; `None` for other kinds.
    pub tun: Option<Tun>,
}

/// What a TUN or TAP device reports (`IFLA_INFO_DATA` of kind `tun`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Tun {
    /// Its owner, as this user namespace maps it; `None` when it has none.
    pub owner: Option<u32>,
    /// Its group, likewise.
    pub group: Option<u32>,
    /// `IFF_TUN` (1) or `IFF_TAP` (2).
    pub kind: Option<u8>,
    /// Whether it outlives its last descriptor.
    pub persist: Option<bool>,
}

/// The attributes in `buf`: type (without the flag bits) and payload.
fn attributes(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while buf.len() >= 4 {
        let len = usize::from(u16::from_ne_bytes([buf[0], buf[1]]));
        let ty = u16::from_ne_bytes([buf[2], buf[3]]) & NLA_TYPE_MASK;
        if len < 4 || len > buf.len() {
            break;
        }
        out.push((ty, &buf[4..len]));
        let next = len.next_multiple_of(4).min(buf.len());
        buf = &buf[next..];
    }
    out
}

fn u32_of(data: &[u8]) -> Option<u32> {
    Some(u32::from_ne_bytes(data.get(..4)?.try_into().ok()?))
}

fn string_of(data: &[u8]) -> String {
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    String::from_utf8_lossy(&data[..end]).into_owned()
}

/// One message from the kernel: type, flags and body.
type Message<'a> = (u16, u16, &'a [u8]);

/// The messages in one datagram from the kernel.
fn messages(mut buf: &[u8]) -> Result<Vec<Message<'_>>, Errno> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        if buf.len() < 16 {
            return Err(Errno::EPROTO);
        }
        let len = usize::try_from(u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]))
            .map_err(|_| Errno::EPROTO)?;
        if len < 16 || len > buf.len() {
            return Err(Errno::EPROTO);
        }
        let ty = u16::from_ne_bytes([buf[4], buf[5]]);
        let flags = u16::from_ne_bytes([buf[6], buf[7]]);
        out.push((ty, flags, &buf[16..len]));
        let next = len.next_multiple_of(4).min(buf.len());
        buf = &buf[next..];
    }
    Ok(out)
}

/// The kernel's error code in an `NLMSG_ERROR` body, 0 for an
/// acknowledgement.
fn error_code(body: &[u8]) -> Result<i32, Errno> {
    let code = body.get(..4).ok_or(Errno::EPROTO)?;
    Ok(i32::from_ne_bytes([code[0], code[1], code[2], code[3]]))
}

/// Sends `msg` and collects the bodies of the kernel's replies of type
/// `want`, until the reply ends: a single message, or a dump's
/// `NLMSG_DONE`. An `NLMSG_ERROR` with a code is that error.
fn query(msg: &[u8], want: u16) -> Result<Vec<Vec<u8>>, Errno> {
    let fd = open()?;
    let kernel = NetlinkAddr::new(0, 0);
    sendto(fd.as_raw_fd(), msg, &kernel, MsgFlags::empty())?;
    let mut buf = vec![0u8; RECV_BUF];
    let mut out = Vec::new();
    loop {
        let n = recv(fd.as_raw_fd(), &mut buf, MsgFlags::MSG_TRUNC)?;
        if n > buf.len() {
            return Err(Errno::EMSGSIZE);
        }
        let mut more = false;
        for (ty, flags, body) in messages(&buf[..n])? {
            match ty {
                NLMSG_DONE => return Ok(out),
                NLMSG_ERROR => {
                    let code = error_code(body)?;
                    return if code == 0 {
                        Ok(out)
                    } else {
                        Err(Errno::from_raw(-code))
                    };
                }
                t if t == want => {
                    out.push(body.to_vec());
                    more |= flags & NLM_F_MULTI != 0;
                }
                _ => return Err(Errno::EPROTO),
            }
        }
        if !more {
            return Ok(out);
        }
    }
}

/// The link called `name` in this network namespace.
///
/// # Errors
/// `ENODEV` when there is none, or the kernel's error.
pub fn get_link(name: &str) -> Result<Link, Errno> {
    if name.is_empty() || name.len() >= 16 || name.contains('\0') {
        return Err(Errno::EINVAL);
    }
    // struct ifinfomsg: family, pad, type, index, flags, change.
    let mut body = vec![0u8; 16];
    let mut ifname = name.as_bytes().to_vec();
    ifname.push(0);
    attr(&mut body, IFLA_IFNAME, &ifname);
    let mut msg = message(RTM_GETLINK, 0, &body);
    // No acknowledgement: the link itself, or an error.
    let flags = NLM_F_REQUEST.to_ne_bytes();
    msg[6..8].copy_from_slice(&flags);
    let replies = query(&msg, RTM_NEWLINK)?;
    let [reply] = replies.as_slice() else {
        return Err(Errno::EPROTO);
    };
    parse_link(reply, name)
}

fn parse_link(body: &[u8], name: &str) -> Result<Link, Errno> {
    let head = body.get(..16).ok_or(Errno::EPROTO)?;
    let index = u32_of(&head[4..8]).ok_or(Errno::EPROTO)?;
    let flags = u32_of(&head[8..12]).ok_or(Errno::EPROTO)?;
    let mut link = Link {
        index,
        flags,
        carrier: None,
        carrier_ups: None,
        kind: None,
        tun: None,
    };
    let mut named = None;
    for (ty, data) in attributes(&body[16..]) {
        match ty {
            IFLA_IFNAME => named = Some(string_of(data)),
            IFLA_CARRIER => link.carrier = data.first().map(|&b| b != 0),
            IFLA_CARRIER_UP_COUNT => link.carrier_ups = u32_of(data),
            IFLA_LINKINFO => {
                let mut info = None;
                for (ty, data) in attributes(data) {
                    match ty {
                        IFLA_INFO_KIND => link.kind = Some(string_of(data)),
                        IFLA_INFO_DATA => info = Some(data),
                        _ => {}
                    }
                }
                if link.kind.as_deref() == Some("tun") {
                    link.tun = Some(parse_tun(info.unwrap_or_default()));
                }
            }
            _ => {}
        }
    }
    // The kernel answers for the name asked; anything else is not ours.
    if named.as_deref() != Some(name) {
        return Err(Errno::EPROTO);
    }
    Ok(link)
}

fn parse_tun(data: &[u8]) -> Tun {
    let mut tun = Tun::default();
    for (ty, data) in attributes(data) {
        match ty {
            IFLA_TUN_OWNER => tun.owner = u32_of(data),
            IFLA_TUN_GROUP => tun.group = u32_of(data),
            IFLA_TUN_TYPE => tun.kind = data.first().copied(),
            IFLA_TUN_PERSIST => tun.persist = data.first().map(|&b| b != 0),
            _ => {}
        }
    }
    tun
}

/// Deletes the link with index `index`.
///
/// # Errors
/// The kernel's error, `ENODEV` when there is no such link.
pub fn delete_link(index: u32) -> Result<(), Errno> {
    let mut body = vec![0u8, 0];
    body.extend_from_slice(&0u16.to_ne_bytes());
    body.extend_from_slice(&index.to_ne_bytes());
    body.extend_from_slice(&0u32.to_ne_bytes());
    body.extend_from_slice(&0u32.to_ne_bytes());
    request(&message(RTM_DELLINK, 0, &body))
}

/// The interface index of the default route of `family` in the main table,
/// if there is one; the first, when there are several.
///
/// # Errors
/// The kernel's error.
pub fn default_route_interface(family: Family) -> Result<Option<u32>, Errno> {
    // struct rtmsg, all zero but the family: every route of the family.
    let mut body = vec![0u8; 12];
    body[0] = family.af();
    let mut msg = message(RTM_GETROUTE, NLM_F_DUMP, &body);
    let flags = (NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes();
    msg[6..8].copy_from_slice(&flags);
    for route in query(&msg, RTM_NEWROUTE)? {
        let Some(head) = route.get(..12) else {
            return Err(Errno::EPROTO);
        };
        let (dst_len, mut table, kind) = (head[1], u32::from(head[4]), head[7]);
        let mut oif = None;
        for (ty, data) in attributes(&route[12..]) {
            match ty {
                RTA_TABLE => table = u32_of(data).unwrap_or(table),
                RTA_OIF => oif = u32_of(data),
                _ => {}
            }
        }
        if dst_len == 0
            && table == u32::from(RT_TABLE_MAIN)
            && kind == RTN_UNICAST
            && let Some(oif) = oif
        {
            return Ok(Some(oif));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_stop_at_a_bad_length_and_skip_padding() {
        let mut buf = Vec::new();
        attr(&mut buf, 3, b"tap0\0");
        attr(&mut buf, 0x8000 | IFLA_LINKINFO, &[1, 2, 3, 4]);
        // A length past the end.
        buf.extend_from_slice(&40u16.to_ne_bytes());
        buf.extend_from_slice(&1u16.to_ne_bytes());
        let got = attributes(&buf);
        assert_eq!(got, vec![(3, &b"tap0\0"[..]), (18, &[1, 2, 3, 4][..])]);
    }

    #[test]
    fn a_tun_link_reports_its_owner_group_type_and_carrier() {
        let mut data = Vec::new();
        attr(&mut data, IFLA_TUN_OWNER, &65000u32.to_ne_bytes());
        attr(&mut data, IFLA_TUN_GROUP, &65001u32.to_ne_bytes());
        attr(&mut data, IFLA_TUN_TYPE, &[2]);
        attr(&mut data, IFLA_TUN_PERSIST, &[1]);
        let mut info = Vec::new();
        attr(&mut info, IFLA_INFO_KIND, b"tun\0");
        attr(&mut info, IFLA_INFO_DATA, &data);
        let mut body = vec![0u8; 16];
        body[4..8].copy_from_slice(&7u32.to_ne_bytes());
        body[8..12].copy_from_slice(&IFF_UP.to_ne_bytes());
        attr(&mut body, IFLA_IFNAME, b"tap0\0");
        attr(&mut body, IFLA_CARRIER, &[0]);
        attr(&mut body, IFLA_CARRIER_UP_COUNT, &3u32.to_ne_bytes());
        attr(&mut body, IFLA_LINKINFO, &info);
        let link = parse_link(&body, "tap0").expect("parses");
        assert_eq!(link.index, 7);
        assert_eq!(link.carrier, Some(false));
        assert_eq!(link.carrier_ups, Some(3));
        assert_eq!(link.flags, IFF_UP);
        assert_eq!(link.kind.as_deref(), Some("tun"));
        assert_eq!(
            link.tun,
            Some(Tun {
                owner: Some(65000),
                group: Some(65001),
                kind: Some(2),
                persist: Some(true),
            })
        );
        // Another name than the one asked is refused.
        assert_eq!(parse_link(&body, "tap1"), Err(Errno::EPROTO));
    }

    #[test]
    fn a_tun_link_without_an_owner_reports_none() {
        let mut info = Vec::new();
        attr(&mut info, IFLA_INFO_KIND, b"tun\0");
        let mut body = vec![0u8; 16];
        attr(&mut body, IFLA_IFNAME, b"tap0\0");
        attr(&mut body, IFLA_LINKINFO, &info);
        let link = parse_link(&body, "tap0").expect("parses");
        assert_eq!(link.tun, Some(Tun::default()));
    }
}
