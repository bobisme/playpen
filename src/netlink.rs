//! A few netlink requests, built by hand.
//!
//! They bring an interface up, add an address, create, read and delete a
//! link, and add, find or delete a default route. Used to set up `lo` and
//! the routes inside the namespace (see [`crate::routes`]), the guest's TAP
//! (see [`crate::guest_net`]), and by the probes that check the command
//! cannot change the network.
//!
//! And one of nftables: the transaction that puts the forward gate's lease
//! ([`put_lease`], see [`crate::lease`]).

use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd};

use nix::errno::Errno;
use nix::sys::socket::{
    AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, recv, sendto, socket,
};

const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
const NFNL_MSG_BATCH_END: u16 = 0x11;
const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFT_MSG_NEWSETELEM: u16 = (NFNL_SUBSYS_NFTABLES << 8) | 0x0c;
const NFT_MSG_DELSETELEM: u16 = (NFNL_SUBSYS_NFTABLES << 8) | 0x0e;
const NFPROTO_INET: u8 = 1;
const NFTA_SET_ELEM_LIST_TABLE: u16 = 1;
const NFTA_SET_ELEM_LIST_SET: u16 = 2;
const NFTA_SET_ELEM_LIST_ELEMENTS: u16 = 3;
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_SET_ELEM_KEY: u16 = 1;
const NFTA_SET_ELEM_TIMEOUT: u16 = 4;
const NFTA_DATA_VALUE: u16 = 1;
/// The flag of an attribute that holds attributes.
const NLA_F_NESTED: u16 = 0x8000;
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
    numbered(ty, flags | NLM_F_REQUEST | NLM_F_ACK, 1, body)
}

/// A message with these flags alone, and this sequence number.
fn numbered(ty: u16, flags: u16, seq: u32, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(16 + body.len()).unwrap_or(u32::MAX);
    let mut msg = Vec::with_capacity(16 + body.len());
    msg.extend_from_slice(&len.to_ne_bytes());
    msg.extend_from_slice(&ty.to_ne_bytes());
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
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

/// The sequence numbers of [`lease_batch`]'s two changes.
const LEASE_DEL: u32 = 2;
const LEASE_ADD: u32 = 3;

/// What the kernel answered to [`put_lease`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseAnswer {
    /// It made the whole transaction.
    Done,
    /// The element to replace is not there: it has expired. Nothing was
    /// changed.
    Gone,
    /// Anything else. Whether it was made is not known.
    Failed(String),
}

/// `struct nfgenmsg`: family, version 0, and the subsystem or 0.
fn nfgen(family: u8, res: u16) -> Vec<u8> {
    let [a, b] = res.to_be_bytes();
    vec![family, 0, a, b]
}

/// The change `ty` of the lease's one element, with `timeout` milliseconds
/// for a new one.
fn lease_element(ty: u16, seq: u32, timeout: Option<u64>) -> Vec<u8> {
    let mut value = Vec::new();
    // In the host's byte order, as every mark.
    let mark = crate::ruleset::CUT_MARK.to_ne_bytes();
    attr(&mut value, NFTA_DATA_VALUE, &mark);
    let mut element = Vec::new();
    attr(&mut element, NLA_F_NESTED | NFTA_SET_ELEM_KEY, &value);
    let mut flags = NLM_F_REQUEST | NLM_F_ACK;
    if let Some(ms) = timeout {
        // In network byte order, as nftables' own numbers.
        attr(&mut element, NFTA_SET_ELEM_TIMEOUT, &ms.to_be_bytes());
        flags |= NLM_F_CREATE;
    }
    let mut list = Vec::new();
    attr(&mut list, NLA_F_NESTED | NFTA_LIST_ELEM, &element);
    let mut body = nfgen(NFPROTO_INET, 0);
    let named = |name: &str| [name.as_bytes(), &[0]].concat();
    let table = named(crate::ruleset::TABLE);
    attr(&mut body, NFTA_SET_ELEM_LIST_TABLE, &table);
    let set = named(crate::ruleset::LEASE_SET);
    attr(&mut body, NFTA_SET_ELEM_LIST_SET, &set);
    let list_type = NLA_F_NESTED | NFTA_SET_ELEM_LIST_ELEMENTS;
    attr(&mut body, list_type, &list);
    numbered(ty, flags, seq, &body)
}

/// One transaction: with `replace`, the lease's element deleted, which
/// fails once it has expired; and one added that expires after `ms`.
fn lease_batch(ms: u64, replace: bool) -> Vec<u8> {
    let bound = |ty, seq| numbered(ty, NLM_F_REQUEST, seq, &nfgen(0, NFNL_SUBSYS_NFTABLES));
    let mut out = bound(NFNL_MSG_BATCH_BEGIN, 1);
    if replace {
        out.extend(lease_element(NFT_MSG_DELSETELEM, LEASE_DEL, None));
    }
    out.extend(lease_element(NFT_MSG_NEWSETELEM, LEASE_ADD, Some(ms)));
    out.extend(bound(NFNL_MSG_BATCH_END, 4));
    out
}

/// Judges the kernel's datagrams for a [`lease_batch`]. Done is one
/// acknowledgement for each change, in order, and nothing else.
fn lease_answer(datagrams: &[Vec<u8>], replace: bool) -> LeaseAnswer {
    let mut got: Vec<(u16, u32, i32)> = Vec::new();
    let mut broken = false;
    for datagram in datagrams {
        // `messages` leaves the sequence number out: it is read here, at
        // the same steps.
        let mut at = 0;
        let Ok(found) = messages(datagram) else {
            broken = true;
            continue;
        };
        for (ty, _, body) in found {
            let seq = datagram.get(at + 8..).and_then(u32_of).unwrap_or(0);
            at += (16 + body.len()).next_multiple_of(4);
            match error_code(body) {
                Ok(code) => got.push((ty, seq, code)),
                Err(_) => broken = true,
            }
        }
    }
    let gone = (NLMSG_ERROR, LEASE_DEL, -libc::ENOENT);
    if replace && got.contains(&gone) {
        return LeaseAnswer::Gone;
    }
    let done = [(NLMSG_ERROR, LEASE_DEL, 0), (NLMSG_ERROR, LEASE_ADD, 0)];
    if !broken && got == done[usize::from(!replace)..] {
        return LeaseAnswer::Done;
    }
    LeaseAnswer::Failed(match got.iter().find(|(_, _, code)| *code != 0) {
        Some((_, _, code)) => format!("the kernel refused it: {}", Errno::from_raw(-code)),
        None => format!(
            "the kernel's answer is not the {} acknowledgements of this renewal ({got:?}{})",
            1 + usize::from(replace),
            if broken { ", and one cut off" } else { "" }
        ),
    })
}

/// Puts the forward gate's lease: one element that expires after `ms`,
/// in place of the one there when `replace`.
///
/// It never waits: the kernel makes the transaction inside the send and
/// has queued its answers when that returns. A socket of its own each time,
/// so an answer to an earlier call cannot be taken for this one's.
#[must_use]
pub fn put_lease(ms: u64, replace: bool) -> LeaseAnswer {
    let failed = |what: &str, e: Errno| LeaseAnswer::Failed(format!("{what}: {e}"));
    let fd = match socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
        SockProtocol::NetlinkNetFilter,
    ) {
        Ok(fd) => fd,
        Err(e) => return failed("a netfilter socket", e),
    };
    let batch = lease_batch(ms, replace);
    match sendto(
        fd.as_raw_fd(),
        &batch,
        &NetlinkAddr::new(0, 0),
        MsgFlags::empty(),
    ) {
        Ok(n) if n == batch.len() => {}
        Ok(n) => {
            return LeaseAnswer::Failed(format!("sent {n} of {} bytes", batch.len()));
        }
        Err(e) => return failed("send", e),
    }
    let mut datagrams = Vec::new();
    let mut buf = [0u8; 4096];
    // Two are due; a bound in case the kernel had more to say.
    for _ in 0..8 {
        match recv(fd.as_raw_fd(), &mut buf, MsgFlags::MSG_TRUNC) {
            // Cut off: the length it names is then past the bytes kept.
            Ok(n) => datagrams.push(buf[..n.min(buf.len())].to_vec()),
            Err(Errno::EAGAIN) => break,
            Err(Errno::EINTR) => {}
            Err(e) => return failed("receive", e),
        }
    }
    lease_answer(&datagrams, replace)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        bytes.iter().fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
    }

    /// The bytes of another encoder (Python's, playpen-evidence/bn-2nj6),
    /// whose batches this kernel took: the mark in the host's byte order
    /// (0, the same in both), the timeout, 6998, in network byte order.
    #[test]
    #[cfg(target_endian = "little")]
    fn the_lease_transaction_is_these_bytes() {
        let begin = "140000001000010001000000000000000000000a";
        let del = "400000000e0a05000200000000000000010000000c000100706c617970656e000a0002006c6561736500000014000380100001800c0001800800010000000000";
        let add = "4c0000000c0a05040300000000000000010000000c000100706c617970656e000a0002006c65617365000000200003801c0001800c00018008000100000000000c0004000000000000001b56";
        let end = "140000001100010004000000000000000000000a";
        assert_eq!(
            hex(&lease_batch(6998, true)),
            format!("{begin}{del}{add}{end}")
        );
        assert_eq!(hex(&lease_batch(6998, false)), format!("{begin}{add}{end}"));
    }

    /// An acknowledgement: the code and the header it answers.
    fn ack(ty: u16, seq: u32, code: i32) -> Vec<u8> {
        let mut body = code.to_ne_bytes().to_vec();
        body.extend([0; 16]);
        numbered(ty, 0, seq, &body)
    }

    #[test]
    fn only_both_acknowledgements_of_this_transaction_are_a_renewal() {
        let ok = |seq| ack(NLMSG_ERROR, seq, 0);
        let no = |seq, e: i32| ack(NLMSG_ERROR, seq, -e);
        assert_eq!(lease_answer(&[ok(2), ok(3)], true), LeaseAnswer::Done);
        assert_eq!(
            lease_answer(&[[ok(2), ok(3)].concat()], true),
            LeaseAnswer::Done,
            "in one datagram"
        );
        assert_eq!(lease_answer(&[ok(3)], false), LeaseAnswer::Done);
        for answers in [vec![no(2, libc::ENOENT)], vec![no(2, libc::ENOENT), ok(3)]] {
            assert_eq!(lease_answer(&answers, true), LeaseAnswer::Gone);
        }
        let short = ok(3)[..18].to_vec();
        let cut_off = ok(3)[..30].to_vec();
        for (what, answers, replace) in [
            ("none", vec![], true),
            ("one of two", vec![ok(2)], true),
            ("the other of two", vec![ok(3)], true),
            ("refused deletion", vec![no(2, libc::EPERM), ok(3)], true),
            ("refused addition", vec![ok(2), no(3, libc::ENOENT)], true),
            ("no such set, first grant", vec![no(3, libc::ENOENT)], false),
            ("short", vec![ok(2), short], true),
            ("cut off", vec![ok(2), cut_off], true),
            ("another's sequence number", vec![ok(2), ok(5)], true),
            ("out of order", vec![ok(3), ok(2)], true),
            ("another type", vec![ok(2), ack(NLMSG_DONE, 3, 0)], true),
            ("one too many", vec![ok(2), ok(3), ok(3)], true),
            // The commit failed: both changes were in order, and neither
            // was made. The kernel says so for the batch's first message.
            (
                "a failed commit",
                vec![no(1, libc::ENOMEM), ok(2), ok(3)],
                true,
            ),
            (
                "a failed commit, told last",
                vec![[ok(2), ok(3), no(1, libc::ENOMEM)].concat()],
                true,
            ),
            (
                "a failed first grant",
                vec![no(1, libc::ENOMEM), ok(3)],
                false,
            ),
        ] {
            let got = lease_answer(&answers, replace);
            assert!(matches!(got, LeaseAnswer::Failed(_)), "{what}: {got:?}");
        }
    }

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
