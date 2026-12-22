//! playpen: run a command with its network egress limited to the literal
//! addresses, ports and protocols that were approved.
//!
//! See `README.md` for usage and `docs/DESIGN.md` for the mechanism.

#![cfg_attr(
    test,
    allow(
        clippy::disallowed_macros,
        reason = "unit tests may print with the std macros"
    )
)]
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "unit tests wait on the programs they start themselves (bn-3cwg)"
    )
)]

#[macro_use]
mod say;

pub mod approval;
pub mod bounded;
pub mod broker;
pub mod capture;
pub mod cgroup;
pub mod cli;
mod compare;
mod contacts;
pub mod dns_stub;
pub mod doctor;
pub mod environ;
pub mod finishing;
pub mod firecracker;
pub mod fixture;
#[cfg(test)]
mod forked_tests;
#[cfg(test)]
mod fuse_hang;
mod grant_use;
pub mod grants;
pub mod guest_channel;
pub mod guest_image;
pub mod guest_net;
pub mod hallpass_local;
pub mod hold;
pub mod hostile;
mod hostile_record;
pub mod identity;
pub mod kvm_access;
pub mod landlock;
pub mod lease;
pub mod live_drops;
pub mod mount_scan;
pub mod netlink;
mod nft_readback;
pub mod observed;
pub mod observer;
pub mod overlay;
pub mod packet_device;
pub mod pass;
pub mod pasta;
pub mod probe;
pub mod qualification;
pub mod reap;
pub mod report;
pub mod report_file;
pub mod reread;
pub mod resolver;
pub mod root;
pub mod routes;
pub mod ruleset;
pub mod sandbox;
pub mod seccomp;
pub mod slots;
pub mod sockets;
mod suggest;
mod terminal_relay;
mod tool_start;
pub mod tools;
pub mod tripwire;
pub mod vmm_jail;
pub mod vsock;
pub mod workspace;
