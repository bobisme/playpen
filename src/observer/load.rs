//! Loads the observer's BPF sensor, attaches every program and pins its
//! maps and links (docs/sandbox-plan.md 8.8, 14.12, 14.17; bn-n9dq).
//!
//! The sensor is `src/observer/bpf/sensor.bpf.c`, compiled by `build.rs`
//! and embedded as [`SENSOR_OBJECT`]. Each program's ELF section names its
//! attach point as `KIND/TARGET` (`fentry`, `fexit`, `tp_btf`, `lsm`, or
//! `iter` for the response's task iterator, bn-1yt3);
//! [`programs`] reads them. [`Sensor::load`] runs as root (the service's
//! start, 14.17) and refuses, naming the reason, when:
//!
//! - it is not root;
//! - `bpf` is not in `/sys/kernel/security/lsm`. A BPF LSM program attaches
//!   without error on such a kernel and never runs (8.8), so attachment
//!   success alone is not accepted;
//! - any program fails to load or attach (its target missing from the
//!   kernel, say): a missing program makes coverage incomplete (14.12), so
//!   the load stops and names that program;
//! - the pin directory exists already, or is not a directory of root's with
//!   mode 0700 after it was made.
//!
//! Each load draws a random 64-bit epoch, written to the sensor's `cfg` map
//! before any program attaches, so every record carries it. The LSM order
//! is kept as read, for the per-hook ordering of 8.8. Maps are pinned as
//! `map-NAME` and links as `link-PROGRAM` in the pin directory.
//!
//! [`Sensor::recursion_misses`] reads each tracing program's recursion-miss
//! count from `bpf_prog_info`; any increase is loss (14.13).

use std::fmt;
use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

use aya::maps::{Array, Map};
use aya::programs::Program;
use aya::programs::links::FdLink;
use aya::{Btf, Ebpf, EbpfLoader};
use object::{Object as _, ObjectSection as _, ObjectSymbol as _, SymbolKind};

/// The sensor object, compiled from `src/observer/bpf/sensor.bpf.c`.
pub static SENSOR_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sensor.bpf.o"));

/// The active LSMs, in the order the kernel calls them.
pub const LSM_LIST: &str = "/sys/kernel/security/lsm";

/// Where the installed service pins the sensor: a directory only root can
/// enter, made by the load.
pub const PIN_DIR: &str = "/sys/fs/bpf/playpen";

/// The `cfg` map's slot for the epoch (`C_EPOCH` in the sensor).
const CFG_EPOCH: u32 = 0;

/// The kind of a program: its attach type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `fentry/FUNCTION`.
    FEntry,
    /// `fexit/FUNCTION`.
    FExit,
    /// `tp_btf/TRACEPOINT`.
    TpBtf,
    /// `lsm/HOOK`.
    Lsm,
    /// `iter/TYPE`: an iterator the service runs (`iter/task`, the
    /// response's walk, bn-1yt3). It hooks nothing.
    Iter,
}

impl Kind {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "fentry" => Some(Self::FEntry),
            "fexit" => Some(Self::FExit),
            "tp_btf" => Some(Self::TpBtf),
            "lsm" => Some(Self::Lsm),
            "iter" => Some(Self::Iter),
            _ => None,
        }
    }

    /// The section prefix.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FEntry => "fentry",
            Self::FExit => "fexit",
            Self::TpBtf => "tp_btf",
            Self::Lsm => "lsm",
            Self::Iter => "iter",
        }
    }

    /// A tracing program, which the kernel's recursion guard can skip
    /// (14.13); LSM programs are not guarded, and an iterator runs only
    /// when the service reads it.
    #[must_use]
    pub const fn is_tracing(self) -> bool {
        !matches!(self, Self::Lsm | Self::Iter)
    }
}

/// One program of the object and its attach point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramSpec {
    /// The program's function name.
    pub name: String,
    /// Its attach type.
    pub kind: Kind,
    /// The kernel function, tracepoint or LSM hook it attaches to.
    pub target: String,
}

impl ProgramSpec {
    /// `KIND/TARGET`, the program's section.
    #[must_use]
    pub fn section(&self) -> String {
        format!("{}/{}", self.kind.as_str(), self.target)
    }
}

/// Why the sensor was not loaded.
#[derive(Debug)]
pub enum LoadError {
    /// The load needs root (`CAP_BPF`, `CAP_PERFMON` and bpffs).
    NotRoot,
    /// The LSM list could not be read.
    LsmUnreadable(io::Error),
    /// `bpf` is not an active LSM: its programs would attach and never run.
    BpfLsmInactive {
        /// The active LSMs, in order.
        order: Vec<String>,
    },
    /// The object is not one this loader can load.
    Object(String),
    /// A program failed to load or attach.
    Program {
        /// The program.
        name: String,
        /// Its section, `KIND/TARGET`.
        section: String,
        /// The loader's or the kernel's error.
        error: String,
    },
    /// The epoch could not be drawn.
    Epoch(io::Error),
    /// The pin directory exists already: a sensor is pinned there.
    PinDirExists(PathBuf),
    /// The pin directory could not be made, or is not root's with mode 0700.
    PinDir {
        /// The directory.
        path: PathBuf,
        /// What is wrong.
        why: String,
    },
    /// A map or link could not be pinned.
    Pin {
        /// The pin's path.
        path: PathBuf,
        /// The error.
        error: String,
    },
    /// A program's `bpf_prog_info` could not be read.
    Info {
        /// The program.
        name: String,
        /// The error.
        error: String,
    },
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRoot => write!(f, "loading the BPF sensor needs root"),
            Self::LsmUnreadable(e) => write!(f, "cannot read the active LSMs from {LSM_LIST}: {e}"),
            Self::BpfLsmInactive { order } => write!(
                f,
                "the bpf LSM is not active ({LSM_LIST}: {}): its programs would attach and never run; boot with bpf in lsm=",
                order.join(",")
            ),
            Self::Object(e) => write!(f, "the sensor object cannot be loaded: {e}"),
            Self::Program {
                name,
                section,
                error,
            } => write!(
                f,
                "sensor program {name} ({section}) did not load and attach: {error}"
            ),
            Self::Epoch(e) => write!(f, "cannot draw the sensor epoch: {e}"),
            Self::PinDirExists(p) => write!(
                f,
                "the pin directory {} exists already: a sensor is pinned there; a second load is refused",
                p.display()
            ),
            Self::PinDir { path, why } => {
                write!(f, "pin directory {}: {why}", path.display())
            }
            Self::Pin { path, error } => write!(f, "cannot pin {}: {error}", path.display()),
            Self::Info { name, error } => {
                write!(
                    f,
                    "cannot read bpf_prog_info of sensor program {name}: {error}"
                )
            }
        }
    }
}

impl std::error::Error for LoadError {}

/// The programs of `object` and their attach points, in symbol order.
///
/// # Errors
///
/// [`LoadError::Object`] when the object does not parse, holds no program,
/// or a program's section is not `KIND/TARGET` with a known kind.
pub fn programs(object: &[u8]) -> Result<Vec<ProgramSpec>, LoadError> {
    let file = object::File::parse(object).map_err(|e| LoadError::Object(e.to_string()))?;
    let mut found = Vec::new();
    for sym in file.symbols() {
        if sym.kind() != SymbolKind::Text || !sym.is_global() {
            continue;
        }
        let Some(index) = sym.section_index() else {
            continue;
        };
        let section = file
            .section_by_index(index)
            .and_then(|s| s.name().map(str::to_owned))
            .map_err(|e| LoadError::Object(e.to_string()))?;
        let name = sym
            .name()
            .map_err(|e| LoadError::Object(e.to_string()))?
            .to_owned();
        let parsed = section
            .split_once('/')
            .and_then(|(k, t)| Kind::parse(k).map(|k| (k, t)))
            .filter(|(_, t)| !t.is_empty());
        let Some((kind, target)) = parsed else {
            return Err(LoadError::Object(format!(
                "program {name} is in section {section}, not fentry/, fexit/, tp_btf/, lsm/ or iter/ with a target"
            )));
        };
        found.push(ProgramSpec {
            name,
            kind,
            target: target.to_owned(),
        });
    }
    if found.is_empty() {
        return Err(LoadError::Object("no program in the object".to_owned()));
    }
    Ok(found)
}

/// The active LSMs in `list` (the contents of [`LSM_LIST`]), in order.
#[must_use]
pub fn parse_lsm_order(list: &str) -> Vec<String> {
    list.trim()
        .split(',')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `order`, if `bpf` is in it.
///
/// # Errors
///
/// [`LoadError::BpfLsmInactive`] when it is not.
pub fn require_bpf_lsm(order: Vec<String>) -> Result<Vec<String>, LoadError> {
    if order.iter().any(|l| l == "bpf") {
        Ok(order)
    } else {
        Err(LoadError::BpfLsmInactive { order })
    }
}

/// Recursion misses of one tracing program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Misses {
    /// The program.
    pub name: String,
    /// Its kernel program ID.
    pub id: u32,
    /// `bpf_prog_info.recursion_misses`: times the kernel skipped it.
    pub misses: u64,
}

/// The program that writes a socket's release (`fentry/sk_destruct`).
///
/// Its recursion misses are not loss (bn-1wy5): a release it did not write
/// leaves an entry in the detector's table and the judge's budget, never a
/// send read clean (docs/sandbox-plan.md 14.20).
pub const RELEASE_PROGRAM: &str = "n_sk_destruct";

impl Misses {
    /// Whether a miss of this program is loss, which the collector charges
    /// to every open run: every tracing program's but the release's
    /// ([`RELEASE_PROGRAM`]).
    #[must_use]
    pub fn is_loss(&self) -> bool {
        self.name != RELEASE_PROGRAM
    }
}

/// A loaded sensor: every program attached, maps and links pinned.
pub struct Sensor {
    ebpf: Ebpf,
    epoch: u64,
    lsm_order: Vec<String>,
    programs: Vec<ProgramSpec>,
    pin_dir: PathBuf,
}

impl fmt::Debug for Sensor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sensor")
            .field("epoch", &format_args!("{:016x}", self.epoch))
            .field("lsm_order", &self.lsm_order)
            .field("programs", &self.programs.len())
            .field("pin_dir", &self.pin_dir)
            .finish_non_exhaustive()
    }
}

impl Sensor {
    /// Loads [`SENSOR_OBJECT`] and pins it in `pin_dir` (normally
    /// [`PIN_DIR`]), which must not exist yet.
    ///
    /// # Errors
    ///
    /// The [`LoadError`] of the first check that failed; nothing stays
    /// attached or pinned then.
    pub fn load(pin_dir: &Path) -> Result<Self, LoadError> {
        Self::load_object(SENSOR_OBJECT, pin_dir)
    }

    /// Loads `object`, a sensor object, as [`Sensor::load`] does.
    ///
    /// # Errors
    ///
    /// As for [`Sensor::load`].
    pub fn load_object(object: &[u8], pin_dir: &Path) -> Result<Self, LoadError> {
        if !nix::unistd::geteuid().is_root() {
            return Err(LoadError::NotRoot);
        }
        let list = std::fs::read_to_string(LSM_LIST).map_err(LoadError::LsmUnreadable)?;
        let lsm_order = require_bpf_lsm(parse_lsm_order(&list))?;
        let specs = programs(object)?;
        let epoch = draw_epoch()?;
        let btf = Btf::from_sys_fs().map_err(|e| LoadError::Object(format!("kernel BTF: {e}")))?;
        // aya has no type for task storage (`origin`); it still creates and
        // pins the map.
        let mut ebpf = EbpfLoader::new()
            .btf(&btf)
            .allow_unsupported_maps()
            .load(object)
            .map_err(|e| LoadError::Object(chain(&e)))?;
        let mut names: Vec<&str> = ebpf.programs().map(|(n, _)| n).collect();
        names.sort_unstable();
        let mut want: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        want.sort_unstable();
        if names != want {
            return Err(LoadError::Object(format!(
                "the loader found programs {names:?}, the sections name {want:?}"
            )));
        }
        set_epoch(&mut ebpf, epoch)?;
        let mut links = Vec::with_capacity(specs.len());
        for spec in &specs {
            let link = attach(&mut ebpf, spec, &btf).map_err(|error| LoadError::Program {
                name: spec.name.clone(),
                section: spec.section(),
                error,
            })?;
            links.push(link);
        }
        make_pin_dir(pin_dir)?;
        if let Err(e) = pin_all(&ebpf, &specs, links, pin_dir) {
            remove_pins(pin_dir);
            return Err(e);
        }
        Ok(Self {
            ebpf,
            epoch,
            lsm_order,
            programs: specs,
            pin_dir: pin_dir.to_owned(),
        })
    }

    /// This load's epoch.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The active LSMs at load, in the kernel's order.
    #[must_use]
    pub fn lsm_order(&self) -> &[String] {
        &self.lsm_order
    }

    /// Every program, each attached.
    #[must_use]
    pub fn programs(&self) -> &[ProgramSpec] {
        &self.programs
    }

    /// Where the maps and links are pinned.
    #[must_use]
    pub fn pin_dir(&self) -> &Path {
        &self.pin_dir
    }

    /// The loaded object.
    #[must_use]
    pub const fn ebpf(&self) -> &Ebpf {
        &self.ebpf
    }

    /// The loaded object, for the collector and enrollment.
    pub const fn ebpf_mut(&mut self) -> &mut Ebpf {
        &mut self.ebpf
    }

    /// The recursion-miss count of every tracing program, read from its
    /// `bpf_prog_info`.
    ///
    /// # Errors
    ///
    /// [`LoadError::Info`] naming the program whose information could not
    /// be read, or whose information is not that of a tracing program with
    /// the ID aya reports (a layout check).
    pub fn recursion_misses(&self) -> Result<Vec<Misses>, LoadError> {
        let mut out = Vec::new();
        for spec in self.programs.iter().filter(|s| s.kind.is_tracing()) {
            let info_err = |error: String| LoadError::Info {
                name: spec.name.clone(),
                error,
            };
            let program = self
                .ebpf
                .program(&spec.name)
                .ok_or_else(|| info_err("not in the object".to_owned()))?;
            let fd = program.fd().map_err(|e| info_err(chain(&e)))?;
            let id = program.info().map_err(|e| info_err(chain(&e)))?.id();
            let info = prog_info(fd.as_fd().as_raw_fd()).map_err(|e| info_err(e.to_string()))?;
            if info.id != id || info.prog_type != BPF_PROG_TYPE_TRACING {
                return Err(info_err(format!(
                    "bpf_prog_info gave ID {} and type {}, expected ID {id} and type {BPF_PROG_TYPE_TRACING}",
                    info.id, info.prog_type
                )));
            }
            out.push(Misses {
                name: spec.name.clone(),
                id,
                misses: info.recursion_misses,
            });
        }
        Ok(out)
    }
}

/// An error and its sources, on one line.
fn chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        s.push_str(": ");
        s.push_str(&c.to_string());
        cur = c.source();
    }
    s
}

/// A random nonzero 64-bit epoch from `getrandom(2)`.
fn draw_epoch() -> Result<u64, LoadError> {
    loop {
        let mut buf = [0_u8; 8];
        let mut got = 0;
        while got < buf.len() {
            let rest = &mut buf[got..];
            // SAFETY: the kernel writes at most rest.len() bytes into rest.
            let n = unsafe { libc::getrandom(rest.as_mut_ptr().cast(), rest.len(), 0) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(LoadError::Epoch(e));
            }
            got += n.unsigned_abs();
        }
        let epoch = u64::from_ne_bytes(buf);
        if epoch != 0 {
            return Ok(epoch);
        }
    }
}

fn set_epoch(ebpf: &mut Ebpf, epoch: u64) -> Result<(), LoadError> {
    let map = ebpf
        .map_mut("cfg")
        .ok_or_else(|| LoadError::Object("no cfg map".to_owned()))?;
    let mut cfg: Array<&mut aya::maps::MapData, u64> =
        Array::try_from(map).map_err(|e| LoadError::Object(format!("cfg map: {}", chain(&e))))?;
    cfg.set(CFG_EPOCH, &epoch, 0)
        .map_err(|e| LoadError::Object(format!("cfg map: {}", chain(&e))))
}

/// Loads and attaches one program; returns its link.
fn attach(ebpf: &mut Ebpf, spec: &ProgramSpec, btf: &Btf) -> Result<FdLink, String> {
    let program = ebpf
        .program_mut(&spec.name)
        .ok_or_else(|| "not in the object".to_owned())?;
    let target = spec.target.as_str();
    match (spec.kind, program) {
        (Kind::FEntry, Program::FEntry(p)) => {
            p.load(target, btf).map_err(|e| chain(&e))?;
            let id = p.attach().map_err(|e| chain(&e))?;
            let link = p.take_link(id).map_err(|e| chain(&e))?;
            Ok(FdLink::from(link))
        }
        (Kind::FExit, Program::FExit(p)) => {
            p.load(target, btf).map_err(|e| chain(&e))?;
            let id = p.attach().map_err(|e| chain(&e))?;
            let link = p.take_link(id).map_err(|e| chain(&e))?;
            Ok(FdLink::from(link))
        }
        (Kind::TpBtf, Program::BtfTracePoint(p)) => {
            p.load(target, btf).map_err(|e| chain(&e))?;
            let id = p.attach().map_err(|e| chain(&e))?;
            let link = p.take_link(id).map_err(|e| chain(&e))?;
            Ok(FdLink::from(link))
        }
        (Kind::Lsm, Program::Lsm(p)) => {
            p.load(target, btf).map_err(|e| chain(&e))?;
            let id = p.attach().map_err(|e| chain(&e))?;
            let link = p.take_link(id).map_err(|e| chain(&e))?;
            Ok(FdLink::from(link))
        }
        (Kind::Iter, Program::Iter(p)) => {
            p.load(target, btf).map_err(|e| chain(&e))?;
            let id = p.attach().map_err(|e| chain(&e))?;
            let link = p.take_link(id).map_err(|e| chain(&e))?;
            FdLink::try_from(link).map_err(|e| chain(&e))
        }
        (kind, other) => Err(format!(
            "the section says {}, the loader read a {:?} program",
            kind.as_str(),
            other.prog_type()
        )),
    }
}

/// Makes `dir`, which must not exist, as root's with mode 0700, and checks
/// what was made.
fn make_pin_dir(dir: &Path) -> Result<(), LoadError> {
    let bad = |why: String| LoadError::PinDir {
        path: dir.to_owned(),
        why,
    };
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            return Err(LoadError::PinDirExists(dir.to_owned()));
        }
        Err(e) => return Err(bad(format!("cannot make it: {e}"))),
    }
    let meta = std::fs::symlink_metadata(dir).map_err(|e| bad(format!("cannot stat it: {e}")))?;
    let mode = meta.mode() & 0o7777;
    if !meta.is_dir() || meta.uid() != 0 || meta.gid() != 0 || mode != 0o700 {
        let why = format!(
            "made as UID {} GID {} mode {mode:04o}{}, not root's directory with mode 0700",
            meta.uid(),
            meta.gid(),
            if meta.is_dir() {
                ""
            } else {
                " (not a directory)"
            }
        );
        remove_pins(dir);
        return Err(bad(why));
    }
    Ok(())
}

fn pin_all(
    ebpf: &Ebpf,
    specs: &[ProgramSpec],
    links: Vec<FdLink>,
    dir: &Path,
) -> Result<(), LoadError> {
    for (name, map) in ebpf.maps() {
        let path = dir.join(format!("map-{name}"));
        pin_map(map, &path)?;
    }
    for (spec, link) in specs.iter().zip(links) {
        let path = dir.join(format!("link-{}", spec.name));
        link.pin(&path).map_err(|e| LoadError::Pin {
            path: path.clone(),
            error: chain(&e),
        })?;
    }
    Ok(())
}

fn pin_map(map: &Map, path: &Path) -> Result<(), LoadError> {
    map.pin(path).map_err(|e| LoadError::Pin {
        path: path.to_owned(),
        error: chain(&e),
    })
}

/// Removes the pins in `dir` and `dir` itself, after a failed load or a
/// service start that failed before its drop. Best effort: the failure's
/// error is what is reported.
pub fn remove_pins(dir: &Path) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let _ = std::fs::remove_file(entry.path());
        }
    }
    let _ = std::fs::remove_dir(dir);
}

/// `BPF_PROG_TYPE_TRACING` (fentry, fexit, `tp_btf`).
const BPF_PROG_TYPE_TRACING: u32 = 26;
/// `BPF_OBJ_GET_INFO_BY_FD`.
const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;

/// `struct bpf_prog_info` of the UAPI, through `attach_btf_id` (Linux 6.0
/// and later have every field here).
#[repr(C)]
struct ProgInfo {
    prog_type: u32,
    id: u32,
    tag: [u8; 8],
    jited_prog_len: u32,
    xlated_prog_len: u32,
    jited_prog_insns: u64,
    xlated_prog_insns: u64,
    load_time: u64,
    created_by_uid: u32,
    nr_map_ids: u32,
    map_ids: u64,
    name: [u8; 16],
    ifindex: u32,
    gpl_compatible: u32,
    netns_dev: u64,
    netns_ino: u64,
    nr_jited_ksyms: u32,
    nr_jited_func_lens: u32,
    jited_ksyms: u64,
    jited_func_lens: u64,
    btf_id: u32,
    func_info_rec_size: u32,
    func_info: u64,
    nr_func_info: u32,
    nr_line_info: u32,
    line_info: u64,
    jited_line_info: u64,
    nr_jited_line_info: u32,
    line_info_rec_size: u32,
    jited_line_info_rec_size: u32,
    nr_prog_tags: u32,
    prog_tags: u64,
    run_time_ns: u64,
    run_cnt: u64,
    recursion_misses: u64,
    verified_insns: u32,
    attach_btf_obj_id: u32,
    attach_btf_id: u32,
}

// The UAPI offsets (include/uapi/linux/bpf.h).
const _: () = assert!(std::mem::offset_of!(ProgInfo, name) == 64);
const _: () = assert!(std::mem::offset_of!(ProgInfo, btf_id) == 128);
const _: () = assert!(std::mem::offset_of!(ProgInfo, recursion_misses) == 208);

/// The `info` member of `union bpf_attr` for `BPF_OBJ_GET_INFO_BY_FD`.
#[repr(C)]
struct InfoAttr {
    bpf_fd: u32,
    info_len: u32,
    info: u64,
}

fn prog_info(fd: i32) -> io::Result<ProgInfo> {
    // Zeroed whole, padding included: the kernel refuses (E2BIG) a buffer
    // with nonzero bytes past the fields it knows.
    // SAFETY: every field of ProgInfo is an integer or an integer array, for
    // which all zero bytes is a valid value.
    let mut info: ProgInfo = unsafe { std::mem::zeroed() };
    let attr = InfoAttr {
        bpf_fd: u32::try_from(fd).map_err(|_| io::Error::from_raw_os_error(libc::EBADF))?,
        info_len: u32::try_from(std::mem::size_of::<ProgInfo>()).unwrap_or(u32::MAX),
        info: std::ptr::from_mut(&mut info) as u64,
    };
    // SAFETY: attr is a valid bpf_attr prefix for this command, of the size
    // passed; the kernel writes at most info_len bytes to info, which lives
    // until the call returns.
    let r = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_OBJ_GET_INFO_BY_FD,
            std::ptr::from_ref(&attr),
            std::mem::size_of::<InfoAttr>(),
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every program's section the released sensor must have.
    const SECTIONS: &[&str] = &[
        "fexit/vfs_write",
        "fexit/vfs_writev",
        "fexit/do_splice",
        "fexit/do_splice_direct",
        "fexit/vfs_copy_file_range",
        "fexit/do_truncate",
        "fexit/vfs_fallocate",
        "fentry/__x64_sys_fsync",
        "fexit/__x64_sys_fsync",
        "fentry/__x64_sys_fdatasync",
        "fexit/__x64_sys_fdatasync",
        "fentry/file_write_and_wait_range",
        "fentry/__iomap_dio_rw",
        "fexit/__iomap_dio_rw",
        "fentry/iomap_dio_complete",
        "fexit/iomap_dio_complete",
        "fentry/vfs_unlink",
        "fexit/vfs_unlink",
        "fexit/vfs_rename",
        "fexit/vfs_link",
        "fexit/vfs_symlink",
        "fexit/vfs_mknod",
        "fexit/vfs_mkdir",
        "fexit/vfs_setxattr",
        "fexit/vfs_removexattr",
        "fexit/notify_change",
        "fexit/vfs_read",
        "fexit/vfs_readv",
        "fexit/do_open_execat",
        "fexit/bprm_execve",
        "tp_btf/sched_process_exec",
        "fentry/udp_sendmsg",
        "fentry/ip_send_skb",
        "fexit/udp_sendmsg",
        "fentry/udpv6_sendmsg",
        "fentry/ip6_send_skb",
        "fexit/udpv6_sendmsg",
        "lsm/unix_may_send",
        "fexit/unix_dgram_sendmsg",
        "fexit/tcp_sendmsg",
        "fexit/unix_stream_sendmsg",
        "fentry/unix_dgram_sendmsg",
        "fentry/tcp_sendmsg",
        "fentry/unix_stream_sendmsg",
        "fexit/inet_stream_connect",
        "fexit/inet_csk_accept",
        "lsm/socket_post_create",
        "lsm/unix_stream_connect",
        "lsm/socket_sendmsg",
        "fentry/netlink_unicast",
        "fentry/netlink_broadcast",
        "fentry/netlink_broadcast_filtered",
        "fentry/____sys_sendmsg",
        "fentry/xsk_bind",
        "fentry/xsk_mmap",
        "fentry/xsk_poll",
        "fentry/xsk_recvmsg",
        "fexit/unix_socketpair",
        "fexit/unix_accept",
        "fentry/sk_destruct",
        "tp_btf/cgroup_attach_task",
        "lsm/task_alloc",
        "tp_btf/task_newtask",
        "lsm/task_free",
        "tp_btf/sched_process_exit",
        "lsm/bpf",
        "lsm/task_kill",
        "lsm/ptrace_access_check",
        "lsm/file_open",
        "lsm/path_unlink",
        "lsm/path_rename",
        "lsm/path_truncate",
        "lsm/path_link",
        "lsm/path_mknod",
        "lsm/path_mkdir",
        "lsm/path_symlink",
        "lsm/path_rmdir",
        "lsm/file_set_fowner",
        "lsm/file_free_security",
        "lsm/file_send_sigiotask",
        "lsm/file_fcntl",
        "lsm/file_ioctl",
        "lsm/file_ioctl_compat",
        "lsm/file_truncate",
        "lsm/file_permission",
        "lsm/mmap_file",
        "lsm/task_setpgid",
    ];

    #[test]
    fn the_embedded_object_names_every_program_with_its_attach_point() {
        let specs = programs(SENSOR_OBJECT).expect("parse the sensor object");
        let sections: Vec<String> = specs.iter().map(ProgramSpec::section).collect();
        for want in SECTIONS {
            assert!(
                sections.iter().any(|s| s == want),
                "{want} missing from {sections:?}"
            );
        }
        assert!(
            sections.iter().any(|s| s == "iter/task"),
            "the response's walk missing from {sections:?}"
        );
        assert_eq!(specs.len(), 88, "{sections:?}");
        let mut names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), specs.len(), "a program name repeats");
    }

    /// The release program the collector does not charge misses for is the
    /// object's `fentry/sk_destruct`, a tracing program; every other
    /// program's misses are loss (bn-1wy5).
    #[test]
    fn only_the_release_programs_misses_are_not_loss() {
        let specs = programs(SENSOR_OBJECT).expect("parse the sensor object");
        let release = specs
            .iter()
            .find(|s| s.name == RELEASE_PROGRAM)
            .expect("the release program");
        assert_eq!(release.section(), "fentry/sk_destruct");
        assert!(release.kind.is_tracing());
        let misses = |name: &str| Misses {
            name: name.to_owned(),
            id: 1,
            misses: 1,
        };
        assert!(!misses(RELEASE_PROGRAM).is_loss());
        for s in specs.iter().filter(|s| s.name != RELEASE_PROGRAM) {
            assert!(misses(&s.name).is_loss(), "{}", s.name);
        }
    }

    /// The sensor's source, which the object was compiled from.
    const SENSOR_SOURCE: &str = include_str!("bpf/sensor.bpf.c");

    /// The LSM hooks the sensor attaches to that the kernel declares void
    /// (`include/linux/lsm_hook_defs.h` on 7.3.6:
    /// `LSM_HOOK(void, LSM_RET_VOID, task_free, struct task_struct *task)`):
    /// no verdict reaches the program, and the kernel ignores its return.
    const VOID_LSM_HOOKS: &[&str] = &["task_free", "file_set_fowner", "file_free_security"];

    /// The LSM programs that may refuse, and the one form their refusal
    /// may take: it keeps an earlier denial (`ret`), and refuses with
    /// `-ENOMEM` only when there was none. `task_alloc` refuses a task
    /// whose origin storage or lineage entry cannot be had (S06); each
    /// guard program refuses with its counted `deny` (14.15, bn-37h7).
    const REFUSING_LSM_PROGRAMS: &[(&str, &str)] = &[
        ("task_alloc", "return ret ? ret : -ENOMEM"),
        ("guard_bpf", "return ret ? ret : deny(GD_BPF)"),
        ("guard_task_kill", "return ret ? ret : deny(GD_KILL)"),
        ("guard_ptrace", "return ret ? ret : deny(GD_PTRACE)"),
        ("guard_file_open", "return ret ? ret : deny(GD_OPEN)"),
        ("guard_path_unlink", "return ret ? ret : deny(GD_UNLINK)"),
        ("guard_path_rename", "return ret ? ret : deny(GD_RENAME)"),
        (
            "guard_path_truncate",
            "return ret ? ret : deny(GD_TRUNCATE)",
        ),
        ("guard_path_link", "return ret ? ret : deny(GD_LINK)"),
        ("guard_path_mknod", "return ret ? ret : deny(GD_MKNOD)"),
        ("guard_path_mkdir", "return ret ? ret : deny(GD_MKDIR)"),
        ("guard_path_symlink", "return ret ? ret : deny(GD_SYMLINK)"),
        ("guard_path_rmdir", "return ret ? ret : deny(GD_RMDIR)"),
        (
            "guard_file_send_sigiotask",
            "return ret ? ret : deny(GD_SIGIO)",
        ),
        ("guard_file_fcntl", "return ret ? ret : deny(GD_FCNTL)"),
        ("guard_file_ioctl", "return ret ? ret : deny(GD_IOCTL)"),
        (
            "guard_file_ioctl_compat",
            "return ret ? ret : deny(GD_IOCTL_COMPAT)",
        ),
        (
            "guard_file_truncate",
            "return ret ? ret : deny(GD_FILE_TRUNCATE)",
        ),
        (
            "guard_file_permission",
            "return ret ? ret : deny(GD_FILE_PERMISSION)",
        ),
        ("guard_mmap_file", "return ret ? ret : deny(GD_MMAP)"),
        ("guard_task_setpgid", "return ret ? ret : deny(GD_SETPGID)"),
    ];

    /// `guard::COUNTERS` names the guard's programs in the order of the
    /// sensor's `GD_*` slots, and each program counts in its own slot.
    #[test]
    fn the_guard_counters_name_each_program_by_its_slot() {
        let start = SENSOR_SOURCE.find("\tGD_BPF,").expect("the GD_ enum");
        let end = start + SENSOR_SOURCE[start..].find("GD_N").expect("GD_N");
        let line = &SENSOR_SOURCE[start..end];
        let slots: Vec<&str> = line
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        assert_eq!(
            slots.len(),
            crate::observer::guard::COUNTERS.len(),
            "{line}"
        );
        for (slot, name) in slots.iter().zip(crate::observer::guard::COUNTERS) {
            let form = REFUSING_LSM_PROGRAMS
                .iter()
                .find(|(n, _)| *n == name)
                .unwrap_or_else(|| panic!("{name} has no refusal form"))
                .1;
            assert_eq!(form, format!("return ret ? ret : deny({slot})"), "{name}");
        }
        let specs = programs(SENSOR_OBJECT).expect("parse the sensor object");
        for name in crate::observer::guard::COUNTERS {
            assert!(
                specs.iter().any(|s| s.name == name && s.kind == Kind::Lsm),
                "{name} is not an lsm/ program of the object"
            );
        }
    }

    /// A BPF LSM program on an int hook receives the verdict of the BPF
    /// programs before it as its last argument and replaces it with its
    /// own return value. An observing program must take that `int ret` and
    /// return it on every path, or it overturns an earlier denial
    /// (cr-1bvl5w); a refusing one may return only `ret` or its refusal
    /// form above. A program on a void hook takes no `ret` and returns 0.
    #[test]
    fn every_lsm_program_returns_the_verdict_it_was_given() {
        let specs = programs(SENSOR_OBJECT).expect("parse the sensor object");
        let lsm: Vec<&ProgramSpec> = specs.iter().filter(|s| s.kind == Kind::Lsm).collect();
        assert!(!lsm.is_empty(), "no lsm/ program in the object");
        assert_eq!(
            SENSOR_SOURCE.matches("SEC(\"lsm/").count(),
            lsm.len(),
            "lsm/ sections in the source and programs in the object differ"
        );
        for spec in lsm {
            let sec = format!("SEC(\"lsm/{}\")", spec.target);
            let at = SENSOR_SOURCE
                .find(&sec)
                .unwrap_or_else(|| panic!("{sec} not in the source"));
            let rest = &SENSOR_SOURCE[at..];
            let open = rest.find('{').expect("program body");
            let close = rest.find("\n}\n").expect("end of the program");
            let signature: String = rest[sec.len()..open]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            assert!(
                signature.starts_with(&format!("int BPF_PROG({},", spec.name)),
                "{}: not a BPF_PROG named for its program: {signature}",
                spec.name
            );
            let void = VOID_LSM_HOOKS.contains(&spec.target.as_str());
            let mut allowed = vec![if void { "return 0" } else { "return ret" }];
            if void {
                assert!(
                    !signature.contains(" ret)"),
                    "{}: a void hook passes no verdict, so the program takes no `ret`: {signature}",
                    spec.name
                );
            } else {
                assert!(
                    signature.ends_with(", int ret)"),
                    "{}: the last argument must be the incoming verdict `int ret`: {signature}",
                    spec.name
                );
                allowed.extend(
                    REFUSING_LSM_PROGRAMS
                        .iter()
                        .filter(|(name, _)| *name == spec.name)
                        .map(|(_, form)| *form),
                );
            }
            let body = &rest[open..close];
            let mut returns = 0;
            for (i, _) in body.match_indices("return") {
                let stmt = body[i..].split(';').next().unwrap_or_default();
                let stmt: String = stmt.split_whitespace().collect::<Vec<_>>().join(" ");
                assert!(
                    allowed.contains(&stmt.as_str()),
                    "{}: every path must return one of {allowed:?}, not `{stmt}`",
                    spec.name
                );
                returns += 1;
            }
            assert!(returns > 0, "{}: no return", spec.name);
        }
    }

    /// The fexit programs that do not return at once for a task outside
    /// every run, and why: they read no object for their record, or their
    /// task is not the run's.
    const UNGATED_FEXIT_PROGRAMS: &[(&str, &str)] = &[
        (
            "x___iomap_dio_rw",
            "reads no object: it drops the request of a call that did not queue",
        ),
        (
            "x_iomap_dio_complete",
            "runs in whatever task completes the request, which carries its submitter's origin",
        ),
        (
            "x_bprm_execve",
            "reads no object: it drops the thread's stash of a failed exec",
        ),
    ];

    /// The fexit programs whose first statement is a call of a helper that
    /// returns at once for a task outside every run.
    const FEXIT_GATED_IN_HELPER: &[(&str, &str)] = &[
        ("x_inet_stream_connect", "inet_conn"),
        ("x_inet_csk_accept", "inet_conn"),
        ("x_udp_sendmsg", "udp_exit"),
        ("x_udpv6_sendmsg", "udp_exit"),
    ];

    /// The first statement of the C body that starts after `open` (its `{`),
    /// without line comments and with its whitespace collapsed.
    fn first_statement(body: &str) -> String {
        let code: String = body
            .lines()
            .map(|l| l.split("//").next().unwrap_or_default())
            .collect::<Vec<_>>()
            .join(" ");
        let stmt = code.split(';').next().unwrap_or_default();
        stmt.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// Whether `stmt` is `if (… || !cur_origin() || …) return…`: it returns
    /// for a task with no origin before anything else runs.
    fn returns_without_origin(stmt: &str) -> bool {
        let Some(cond) = stmt
            .strip_prefix("if (")
            .and_then(|r| r.rfind(") return").map(|at| &r[..at]))
        else {
            return false;
        };
        let tail = &stmt[4 + cond.len()..];
        (tail == ") return 0" || tail == ") return")
            && cond.split(" || ").any(|t| t == "!cur_origin()")
    }

    /// An fexit program runs when its function returns, in every task on
    /// the host that called it. One that reads an object for its record
    /// must return before it reads anything for a task outside every run,
    /// which emits nothing (bn-30fg, bn-2u2m): its first statement is the
    /// return when `!cur_origin()`, or a call of a helper whose first
    /// statement is. The exceptions are [`UNGATED_FEXIT_PROGRAMS`].
    #[test]
    fn every_fexit_program_returns_at_once_outside_every_run() {
        let specs = programs(SENSOR_OBJECT).expect("parse the sensor object");
        let fexit: Vec<&ProgramSpec> = specs.iter().filter(|s| s.kind == Kind::FExit).collect();
        assert!(!fexit.is_empty(), "no fexit/ program in the object");
        assert_eq!(
            SENSOR_SOURCE.matches("SEC(\"fexit/").count(),
            fexit.len(),
            "fexit/ sections in the source and programs in the object differ"
        );
        for (name, _) in UNGATED_FEXIT_PROGRAMS.iter().chain(FEXIT_GATED_IN_HELPER) {
            assert!(
                fexit.iter().any(|s| s.name == *name),
                "{name} is listed but is no fexit program"
            );
        }
        let body_of = |start: &str| {
            let at = SENSOR_SOURCE
                .find(start)
                .unwrap_or_else(|| panic!("{start} not in the source"));
            let rest = &SENSOR_SOURCE[at..];
            let open = rest.find('{').expect("a body");
            &rest[open + 1..]
        };
        let mut ungated = Vec::new();
        for spec in &fexit {
            let first = first_statement(body_of(&format!("SEC(\"fexit/{}\")", spec.target)));
            let gated = match FEXIT_GATED_IN_HELPER.iter().find(|(n, _)| *n == spec.name) {
                Some((_, helper)) => {
                    assert!(
                        first.starts_with(&format!("{helper}(")),
                        "{}: its first statement is not a call of {helper}: `{first}`",
                        spec.name
                    );
                    returns_without_origin(&first_statement(body_of(&format!(
                        "static __always_inline void {helper}("
                    ))))
                }
                None => returns_without_origin(&first),
            };
            let excused = UNGATED_FEXIT_PROGRAMS.iter().any(|(n, _)| *n == spec.name);
            if excused {
                assert!(!gated, "{}: listed as ungated, but it is gated", spec.name);
            } else if !gated {
                ungated.push(format!("{}: `{first}`", spec.name));
            }
        }
        assert!(
            ungated.is_empty(),
            "fexit programs that do not first return for a task outside every run:\n  {}",
            ungated.join("\n  ")
        );
    }

    /// The test-only builds of the sensor (`SENSOR_TEST`) add the `tcfg`
    /// map that injects failures; the released object must not have it.
    #[test]
    fn the_released_sensor_has_no_test_hooks() {
        let file = object::File::parse(SENSOR_OBJECT).expect("parse the sensor object");
        let names: Vec<&str> = file.symbols().filter_map(|s| s.name().ok()).collect();
        assert!(names.contains(&"lineage"), "no lineage map: {names:?}");
        assert!(names.contains(&"origin"), "no origin map: {names:?}");
        assert!(
            !names.contains(&"tcfg"),
            "the test map tcfg is in the released object"
        );
        // The same check finds it in the test build.
        let test = object::File::parse(SENSOR_TEST_OBJECT).expect("parse the test object");
        assert!(
            test.symbols().any(|s| s.name() == Ok("tcfg")),
            "no tcfg in the test build"
        );
    }

    /// The sensor built with `SENSOR_TEST` (build/sensor.rs).
    static SENSOR_TEST_OBJECT: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/sensor_test.bpf.o"));

    #[test]
    fn a_section_without_a_known_kind_is_refused() {
        // Same length, so the ELF stays well formed.
        let bytes = replace_all(
            SENSOR_OBJECT,
            b"tp_btf/cgroup_attach_task\0",
            b"tpXbtf/cgroup_attach_task\0",
        );
        let err = programs(&bytes).expect_err("an unknown kind must be refused");
        assert!(
            err.to_string()
                .contains("program cgroup_attach_task is in section tpXbtf/cgroup_attach_task"),
            "{err}"
        );
    }

    #[test]
    fn the_bpf_lsm_must_be_active() {
        let order = parse_lsm_order("capability,landlock,lockdown,yama,bpf\n");
        assert_eq!(order, ["capability", "landlock", "lockdown", "yama", "bpf"]);
        assert_eq!(
            require_bpf_lsm(order.clone()).expect("bpf is active"),
            order
        );
        let err = require_bpf_lsm(parse_lsm_order("capability,landlock,lockdown,yama\n"))
            .expect_err("no bpf");
        assert!(
            err.to_string().starts_with(
                "the bpf LSM is not active (/sys/kernel/security/lsm: capability,landlock,lockdown,yama)"
            ),
            "{err}"
        );
        // A name that only contains bpf is not bpf.
        assert!(require_bpf_lsm(parse_lsm_order("capability,bpfx")).is_err());
    }

    fn replace_all(hay: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        assert_eq!(from.len(), to.len());
        let mut out = hay.to_vec();
        let mut n = 0;
        let mut i = 0;
        while i + from.len() <= out.len() {
            if &out[i..i + from.len()] == from {
                out[i..i + from.len()].copy_from_slice(to);
                n += 1;
                i += from.len();
            } else {
                i += 1;
            }
        }
        assert!(n > 0, "{} not in the object", String::from_utf8_lossy(from));
        out
    }
}
