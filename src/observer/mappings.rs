//! A run's mapping policy in the sensor (bn-314v; docs/sandbox-plan.md
//! 14.12, 14.17, 14.26).
//!
//! Stores and loads through a mapping raise no hook, so the sensor's
//! `lsm/mmap_file` and `lsm/file_mprotect` refuse, for a task of an
//! enrolled run, any mapping of a file the run may not read, and a shared
//! writable mapping of anything but the run's own writable filesystems and
//! the objects it created (`src/observer/bpf/sensor.bpf.c`, "Mappings").
//! What the run may read and write is its `P_authorized`, bound to kernel
//! identities ([`super::judge::Files`]). The service writes it into the
//! sensor's `map_pol` under a tag of its own, and the tag into `map_run` at
//! the run's slot ([`Mappings::install`]), before it enrolls the root with
//! [`super::origin::O_POLICY`], so no task of the run exists without its
//! policy; it takes both out again when the run closes, or when the run is
//! refused after the install ([`Mappings::remove`]). A task with
//! `O_POLICY` whose slot has no tag is refused every file mapping.
//!
//! The entries follow the judge's [`super::judge::Domain`] for reads: a
//! run filesystem by its superblock (with the write bit when the run may
//! write it; a shared writable mapping is let through only there), a host
//! tree by its mount, a device node by its number, a held object by its
//! device and inode. A single object granted with an instance has no
//! entry: the sensor cannot name an instance at a mapping, so a mapping of
//! one is refused (`native` and `observed-native` grant none).

use std::collections::BTreeMap;
use std::io;
use std::os::fd::{AsFd as _, OwnedFd};

use aya::maps::Map;

use super::judge::Files;
use super::load::Sensor;

/// `MP_SB` in the sensor: a run filesystem's superblock.
pub const MP_SB: u64 = 1;
/// `MP_MNT`: a host tree's mount, by its unique ID.
pub const MP_MNT: u64 = 2;
/// `MP_DEV`: a device node, by its number as `stat` gives it.
pub const MP_DEV: u64 = 3;
/// `MP_HELD`: an object held by identity (device, inode).
pub const MP_HELD: u64 = 4;

/// `MA_READ`: the run may read there ([`super::judge::Access::READ`]).
pub const MA_READ: u32 = 1;
/// `MA_WRITE`: the run may write there ([`super::judge::Access::WRITE`]).
pub const MA_WRITE: u32 = 2;
/// A run filesystem: a file there is never judged by its mount. Set on
/// every `MP_SB` entry, so that one with neither right is still nonzero.
pub const MA_RUN_FS: u32 = 0x10;

/// One identity's entry: `(kind, a, b)` and its bits.
pub type Entries = BTreeMap<(u64, u64, u64), u32>;

/// The entries of `files`, as the sensor's checks read them.
#[must_use]
pub fn entries(files: &Files) -> Entries {
    let mut out = Entries::new();
    let mut add = |k: (u64, u64, u64), bits: u32| *out.entry(k).or_insert(0) |= bits;
    for &sb in &files.run_filesystems {
        add((MP_SB, sb, 0), MA_RUN_FS);
    }
    for (domain, bit) in [(&files.read, MA_READ), (&files.write, MA_WRITE)] {
        for &sb in &domain.superblocks {
            add((MP_SB, sb, 0), bit | MA_RUN_FS);
        }
        for &m in &domain.mounts {
            add((MP_MNT, m, 0), bit);
        }
        for &d in &domain.devices {
            add((MP_DEV, d, 0), bit);
        }
        for o in &domain.held {
            add((MP_HELD, o.sb, o.ino), bit);
        }
    }
    out
}

/// The sensor's `map_run` and `map_pol`, taken from the loaded sensor by
/// the service before its drop, so that it can install and remove runs'
/// policies after it through the descriptors it holds.
#[derive(Debug)]
pub struct Mappings {
    run: OwnedFd,
    pol: OwnedFd,
}

/// A run's policy as installed: its tag and the keys written under it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// The run's slot.
    pub slot: u64,
    /// The tag written at the slot.
    pub tag: u64,
    keys: Vec<[u64; 4]>,
}

impl Mappings {
    /// Takes the two maps' descriptors out of `sensor`.
    ///
    /// # Errors
    ///
    /// When the sensor has either map not, or a descriptor cannot be
    /// copied.
    pub fn take(sensor: &Sensor) -> io::Result<Self> {
        let fd = |name: &str| -> io::Result<OwnedFd> {
            match sensor.ebpf().map(name) {
                Some(Map::Array(d) | Map::HashMap(d)) => d.fd().as_fd().try_clone_to_owned(),
                _ => Err(io::Error::other(format!("the sensor has no {name} map"))),
            }
        };
        Ok(Self {
            run: fd("map_run")?,
            pol: fd("map_pol")?,
        })
    }

    /// Writes `entries` under a new tag, then the tag at `slot`. A failure
    /// takes back what was written.
    ///
    /// # Errors
    ///
    /// When no tag can be drawn, or the sensor refuses an entry (a full
    /// `map_pol`).
    pub fn install(&self, slot: u64, entries: &Entries) -> io::Result<Installed> {
        let mut tag = 0_u64;
        while tag == 0 {
            let mut b = [0_u8; 8];
            getrandom(&mut b)?;
            tag = u64::from_ne_bytes(b);
        }
        let mut done = Installed {
            slot,
            tag,
            keys: Vec::with_capacity(entries.len()),
        };
        for (&(kind, a, b), bits) in entries {
            let key = [tag, kind, a, b];
            if let Err(e) = super::origin::map_update(self.pol.as_fd(), &key, bits, 0) {
                self.remove(&done);
                return Err(e);
            }
            done.keys.push(key);
        }
        let k = u32::try_from(slot).map_err(|_| io::Error::other("slot"))?;
        if let Err(e) = super::origin::map_update(self.run.as_fd(), &k, &tag, 0) {
            self.remove(&done);
            return Err(e);
        }
        Ok(done)
    }

    /// The tag at `slot`, 0 when it has none.
    ///
    /// # Errors
    ///
    /// When the sensor's map cannot be read.
    pub fn tag(&self, slot: u64) -> io::Result<u64> {
        let k = u32::try_from(slot).map_err(|_| io::Error::other("slot"))?;
        let mut tag = 0_u64;
        super::origin::map_lookup(self.run.as_fd(), &k, &mut tag)?;
        Ok(tag)
    }

    /// Clears the slot's tag when it is still `installed`'s, then removes
    /// its entries. Best effort: an entry left behind names a tag no slot
    /// holds, and is never read.
    pub fn remove(&self, installed: &Installed) {
        if let Ok(k) = u32::try_from(installed.slot) {
            let mut now = 0_u64;
            if super::origin::map_lookup(self.run.as_fd(), &k, &mut now).is_ok()
                && now == installed.tag
            {
                let _ = super::origin::map_update(self.run.as_fd(), &k, &0_u64, 0);
            }
        }
        for key in &installed.keys {
            let _ = super::origin::map_delete(self.pol.as_fd(), key);
        }
    }
}

fn getrandom(buf: &mut [u8]) -> io::Result<()> {
    // SAFETY: getrandom fills the buffer it is given, of its length.
    let n = unsafe { libc::getrandom(buf.as_mut_ptr().cast(), buf.len(), 0) };
    if usize::try_from(n).ok() == Some(buf.len()) {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::super::judge::{Access, Files, Identity, ObjectId, Place, PlaceKind};
    use super::*;

    fn place(kind: PlaceKind, access: Access, i: usize) -> Place {
        Place {
            path: format!("p{i}").into(),
            kind,
            access,
        }
    }

    /// The entries mirror what the judge reads: a run filesystem by its
    /// superblock, marked as one whatever its rights and with the write
    /// bit only where the run may write; a host tree by its mount; a
    /// device by its number; a held object by device and inode; and an
    /// object granted with an instance not at all.
    #[test]
    fn the_entries_follow_the_bound_policy() {
        let ids = [
            Identity::Superblock(41),
            Identity::Superblock(42),
            Identity::Mount(77),
            Identity::Device(259),
            Identity::Held(ObjectId { sb: 66, ino: 12 }),
            Identity::Object {
                object: ObjectId { sb: 66, ino: 13 },
                instance: Some(5),
            },
        ];
        let places = [
            place(PlaceKind::RunFilesystem, Access::OWN, 0),
            place(PlaceKind::RunFilesystem, Access::READ, 1),
            place(PlaceKind::HostTree, Access::READ_EXEC, 2),
            place(PlaceKind::Devices, Access::READ_WRITE, 3),
            place(PlaceKind::Held, Access::WRITE, 4),
            place(PlaceKind::HostTree, Access::READ, 5),
        ];
        let files = Files::bind(&places, |p| {
            let i: usize = p
                .path
                .to_str()
                .and_then(|s| s[1..].parse().ok())
                .expect("i");
            Ok(vec![ids[i]])
        })
        .expect("bind");
        let e = entries(&files);
        let want: Entries = [
            ((MP_SB, 41, 0), MA_RUN_FS | MA_READ | MA_WRITE),
            ((MP_SB, 42, 0), MA_RUN_FS | MA_READ),
            ((MP_MNT, 77, 0), MA_READ),
            ((MP_DEV, 259, 0), MA_READ | MA_WRITE),
            ((MP_HELD, 66, 12), MA_WRITE),
        ]
        .into_iter()
        .collect();
        assert_eq!(e, want);
    }

    /// The names the sensor refuses a policy run's anonymous inodes by
    /// (`anon_refused_name`) are `[userfaultfd]` and `[io_uring]`, read as
    /// two little-endian words of a 16-byte, NUL-padded buffer.
    #[test]
    fn the_refused_anonymous_inode_names_are_userfaultfd_and_io_uring() {
        let src = include_str!("bpf/sensor.bpf.c");
        for name in ["[userfaultfd]", "[io_uring]"] {
            let mut b = [0_u8; 16];
            b[..name.len()].copy_from_slice(name.as_bytes());
            let lo = u64::from_le_bytes(b[..8].try_into().expect("8"));
            let hi = u64::from_le_bytes(b[8..].try_into().expect("8"));
            let want = format!("nm[0] == {lo:#x}ULL && nm[1] == {hi:#x}ULL");
            assert!(src.contains(&want), "{name}: {want}");
        }
    }

    /// The sensor's constants are these: a test reads them from the C.
    #[test]
    fn the_sensor_names_the_same_kinds_and_bits() {
        let src = include_str!("bpf/sensor.bpf.c");
        assert!(
            src.contains("enum { MP_SB = 1, MP_MNT = 2, MP_DEV = 3, MP_HELD = 4 };"),
            "MP_*"
        );
        assert!(src.contains("#define MA_READ 1 "), "MA_READ");
        assert!(src.contains("#define MA_WRITE 2 "), "MA_WRITE");
        assert_eq!((MP_SB, MP_MNT, MP_DEV, MP_HELD), (1, 2, 3, 4));
        assert_eq!((MA_READ, MA_WRITE), (1, 2));
        assert!(
            src.contains("struct mpol_key {\n\tu64 tag, kind, a, b;\n};"),
            "the key is [tag, kind, a, b]"
        );
    }
}
