//! Loads the observer's BPF sensor, attaches every program and pins its
//! maps and links (docs/sandbox-plan.md 8.8, 14.12, 14.17; bn-n9dq).
//!
//! The sensor is `src/observer/bpf/sensor.bpf.c`, compiled by `build.rs`
//! and embedded as [`SENSOR_OBJECT`]. Each program's ELF section names its
//! attach point as `KIND/TARGET` (`fentry`, `fexit`, `tp_btf`, `lsm`,
//! `kprobe` or `kretprobe` for a `kprobe.multi` or `kprobe.session` program,
//! or `iter` for the response's task iterator, bn-1yt3);
//! [`programs`] reads them. aya 0.16 cannot load the two kprobe kinds with
//! the attach type the kernel needs, so the loader relocates them itself
//! from a second parse of the object, against the maps aya made, and loads
//! and links them with `bpf(2)` (14.22). [`Sensor::load`] runs as root (the service's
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
//! [`Sensor::recursion_misses`] reads each tracing or kprobe program's
//! recursion-miss count from `bpf_prog_info`, and for a kprobe program also
//! its link's `missed`; any increase is loss (14.13, 14.22).

use std::collections::HashSet;
use std::ffi::CString;
use std::fmt;
use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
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
    /// `kprobe/FUNCTION`: a `kprobe.multi` program at the function's entry
    /// (`BPF_TRACE_KPROBE_MULTI`), which a preemption cannot hold (14.22).
    KProbe,
    /// `kretprobe/FUNCTION`: a `kprobe.session` program, run at the entry
    /// and the return of each call (`BPF_TRACE_KPROBE_SESSION`).
    KSession,
}

impl Kind {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "fentry" => Some(Self::FEntry),
            "fexit" => Some(Self::FExit),
            "tp_btf" => Some(Self::TpBtf),
            "lsm" => Some(Self::Lsm),
            "iter" => Some(Self::Iter),
            "kprobe" => Some(Self::KProbe),
            "kretprobe" => Some(Self::KSession),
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
            Self::KProbe => "kprobe",
            Self::KSession => "kretprobe",
        }
    }

    /// A program the kernel can skip and counts in its `recursion_misses`:
    /// a tracing program under preemption (14.13), a kprobe program when
    /// the CPU's `bpf_prog_active` is up (it nests in an interrupt's, or a
    /// preempted BPF map system call holds it, 14.22). LSM programs are not
    /// guarded, and an iterator runs only when the service reads it.
    #[must_use]
    pub const fn is_tracing(self) -> bool {
        !matches!(self, Self::Lsm | Self::Iter)
    }

    /// A kprobe program, which the loader relocates, loads and links itself.
    #[must_use]
    pub const fn is_kprobe(self) -> bool {
        matches!(self, Self::KProbe | Self::KSession)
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
    /// The operations of the packet devices built into the kernel could not
    /// be found or given to the sensor (bn-1bh9).
    Devices(String),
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
            Self::Devices(e) => write!(
                f,
                "cannot give the sensor the packet devices built into the kernel: {e}"
            ),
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
                "program {name} is in section {section}, not fentry/, fexit/, tp_btf/, lsm/, kprobe/, kretprobe/ or iter/ with a target"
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
    /// Times the kernel skipped it: `bpf_prog_info.recursion_misses`, and
    /// for a kprobe program also its link's `missed` (fprobe's own skips).
    pub misses: u64,
}

/// The program that writes a socket's release (`fentry/sk_destruct`).
///
/// Its recursion misses are not loss (bn-1wy5): a release it did not write
/// leaves an entry in the detector's table and the judge's budget, never a
/// send read clean (docs/sandbox-plan.md 14.20).
pub const RELEASE_PROGRAM: &str = "n_sk_destruct";

/// The program that marks a root under admission that made a task sharing
/// its memory (`tp_btf/task_newtask`, bn-3r89).
///
/// A tracing program, which the
/// kernel can skip: the admission refuses a root when it was skipped
/// between the root's two checks (`mm-mark-lost`).
pub const VM_WATCH_PROGRAM: &str = "task_newtask";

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
    kprobes: Vec<KprobeProgram>,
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
        // bn-3ckf: whether the sensor names a btrfs inode by its subvolume's
        // device, decided once from the BTF it is relocated against, and
        // this process's own names of files take the same answer.
        let by_subvolume = u32::from(super::journal::reads_subvolumes(&btf));
        // aya has no type for task storage (`origin`); it still creates and
        // pins the map.
        let mut ebpf = EbpfLoader::new()
            .btf(&btf)
            .override_global("by_subvolume", &by_subvolume, true)
            .allow_unsupported_maps()
            .load(object)
            .map_err(|e| LoadError::Object(chain(&e)))?;
        // The value the sensor was frozen with, read back: the one its
        // programs read, and the one this process names btrfs files by
        // (independent review F3 of 653f5446).
        let frozen = frozen_by_subvolume(&ebpf)?;
        if frozen != by_subvolume {
            return Err(LoadError::Object(format!(
                "the loaded sensor's by_subvolume is {frozen}, not the {by_subvolume} this kernel's BTF gives; this process would name btrfs files otherwise than the sensor"
            )));
        }
        super::journal::note_sensor_reads_subvolumes(frozen != 0).map_err(LoadError::Object)?;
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
        let kallsyms = std::fs::read_to_string(KALLSYMS)
            .map_err(|e| LoadError::Devices(format!("{KALLSYMS}: {e}")))?;
        let release = nix::sys::utsname::uname()
            .map_err(|e| LoadError::Devices(format!("uname: {e}")))?
            .release()
            .to_string_lossy()
            .into_owned();
        let list = format!("/lib/modules/{release}/modules.builtin");
        let modules = std::fs::read_to_string(&list).map_err(|e| {
            LoadError::Devices(format!(
                "{list}: {e}; without it the sensor cannot tell which packet drivers are built into the kernel"
            ))
        })?;
        let builtin = builtin_device_fops(&kallsyms, &modules).map_err(LoadError::Devices)?;
        set_device_fops(&mut ebpf, &builtin)?;
        // Each link is pinned, and its descriptor closed, as it is made: the
        // pin holds it, and the service never uses the descriptor. Held to
        // the end, they made the load need one descriptor a program above
        // what the service keeps (bn-3c03).
        make_pin_dir(pin_dir)?;
        let kprobes = match attach_all(object, &mut ebpf, &btf, &specs, pin_dir) {
            Ok(k) => k,
            Err(e) => {
                let maps: Vec<String> = ebpf
                    .maps()
                    .filter(|(n, _)| pinned_map(n))
                    .map(|(n, _)| n.to_owned())
                    .collect();
                drop(ebpf);
                return Err(unpin_failed_load(pin_dir, &specs, &maps, e));
            }
        };
        Ok(Self {
            ebpf,
            kprobes,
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

    /// Replaces the sensor's table of built-in packet drivers' operations
    /// (`dev_builtin`), which the load fills from `/proc/kallsyms`: for a
    /// test that names a module's operations there.
    ///
    /// # Errors
    ///
    /// [`LoadError::Devices`] when there are too many, or the map cannot be
    /// written.
    pub fn set_builtin_devices(&mut self, list: &[(u64, &str)]) -> Result<(), LoadError> {
        set_device_fops(&mut self.ebpf, list)
    }

    /// The kernel's ID of a program of the sensor.
    ///
    /// # Errors
    ///
    /// [`LoadError::Info`] when there is no such program, or its
    /// information cannot be read.
    pub fn program_id(&self, name: &str) -> Result<u32, LoadError> {
        let info_err = |error: String| LoadError::Info {
            name: name.to_owned(),
            error,
        };
        if let Some(k) = self.kprobes.iter().find(|k| k.name == name) {
            return prog_info(k.prog.as_raw_fd())
                .map(|i| i.id)
                .map_err(|e| info_err(e.to_string()));
        }
        let program = self
            .ebpf
            .program(name)
            .ok_or_else(|| info_err("not in the object".to_owned()))?;
        Ok(program.info().map_err(|e| info_err(chain(&e)))?.id())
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
            if spec.kind.is_kprobe() {
                let k = self
                    .kprobes
                    .iter()
                    .find(|k| k.name == spec.name)
                    .ok_or_else(|| info_err("not loaded".to_owned()))?;
                let info = prog_info(k.prog.as_raw_fd()).map_err(|e| info_err(e.to_string()))?;
                if info.id != k.id || info.prog_type != BPF_PROG_TYPE_KPROBE {
                    return Err(info_err(format!(
                        "bpf_prog_info gave ID {} and type {}, expected ID {} and type {BPF_PROG_TYPE_KPROBE}",
                        info.id, info.prog_type, k.id
                    )));
                }
                let link =
                    kprobe_link_info(k.link.as_raw_fd()).map_err(|e| info_err(e.to_string()))?;
                if link.prog_id != k.id || link.link_type != BPF_LINK_TYPE_KPROBE_MULTI {
                    return Err(info_err(format!(
                        "bpf_link_info gave program {} and type {}, expected {} and type {BPF_LINK_TYPE_KPROBE_MULTI}",
                        link.prog_id, link.link_type, k.id
                    )));
                }
                out.push(Misses {
                    name: spec.name.clone(),
                    id: k.id,
                    misses: info.recursion_misses.saturating_add(link.missed),
                });
                continue;
            }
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

/// The kernel's symbol table.
const KALLSYMS: &str = "/proc/kallsyms";

/// The packet drivers' file operations, by symbol, each with its driver.
///
/// A descriptor of one of these drivers puts packets on a network without
/// a socket send (bn-1bh9). The driver is its module's name; `dev_module`
/// in the sensor names the same drivers.
pub const DEVICE_FOPS: &[(&str, &str)] = &[
    ("tun_fops", "tun"),
    ("tap_fops", "tap"),
    ("vhost_net_fops", "vhost_net"),
    ("vhost_vdpa_fops", "vhost_vdpa"),
    ("vhost_vsock_fops", "vhost_vsock"),
    ("ppp_device_fops", "ppp_generic"),
    ("uverbs_fops", "ib_uverbs"),
    ("uverbs_mmap_fops", "ib_uverbs"),
    ("umad_fops", "ib_umad"),
    ("umad_sm_fops", "ib_umad"),
    ("ucma_fops", "rdma_ucm"),
    ("vfio_device_fops", "vfio"),
    ("uio_fops", "uio"),
];

/// The sensor's room for built-in drivers' operations (`DEV_BUILTIN_N`).
pub const DEV_BUILTIN_N: usize = 16;

/// The sensor's `struct dev_builtin`.
#[repr(C)]
#[derive(Clone, Copy)]
struct DevBuiltin {
    n: u64,
    fops: [u64; DEV_BUILTIN_N],
    name: [[u64; 2]; DEV_BUILTIN_N],
}

// SAFETY: plain integers, with no padding.
unsafe impl aya::Pod for DevBuiltin {}

/// The packet drivers `modules_builtin` (the text of the kernel's
/// `modules.builtin`) lists as built into the kernel.
#[must_use]
pub fn builtin_drivers(modules_builtin: &str) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for line in modules_builtin.lines() {
        let Some(file) = line.trim().rsplit('/').next() else {
            continue;
        };
        let Some(stem) = file.strip_suffix(".ko") else {
            continue;
        };
        let stem = stem.replace('-', "_");
        if let Some((_, d)) = DEVICE_FOPS.iter().find(|(_, d)| *d == stem)
            && !out.contains(d)
        {
            out.push(d);
        }
    }
    out
}

/// The operations of `DEVICE_FOPS` built into the kernel, with drivers.
///
/// They are those `kallsyms` (the text of `/proc/kallsyms`) lists outside
/// a module, by their name or by it with a suffix from link-time
/// optimization (`tun_fops.llvm.123`): their files have no owning module
/// for the sensor to name. A driver built as a module is named by its
/// module, loaded before or after the sensor. Every packet driver that
/// `modules_builtin` (the kernel's `modules.builtin`) lists must have one
/// every one of its tables, or the sensor would read its files' use
/// clean (reviews th-2t1mrm and th-3q3ohx of cr-8hysdm).
///
/// # Errors
///
/// When a built-in driver lacks one of its tables, such a symbol's address is hidden (0:
/// `kptr_restrict`, or a reader without `CAP_SYSLOG`), or there are more
/// than [`DEV_BUILTIN_N`].
pub fn builtin_device_fops(
    kallsyms: &str,
    modules_builtin: &str,
) -> Result<Vec<(u64, &'static str)>, String> {
    let mut out = Vec::new();
    let mut found: Vec<&'static str> = Vec::new();
    for line in kallsyms.lines() {
        let mut f = line.split_whitespace();
        let (Some(addr), Some(_), Some(sym), None) = (f.next(), f.next(), f.next(), f.next())
        else {
            continue;
        };
        let base = sym.split_once(".llvm.").map_or(sym, |(b, _)| b);
        let Some((name, driver)) = DEVICE_FOPS.iter().find(|(s, _)| *s == base) else {
            continue;
        };
        found.push(*name);
        let addr = u64::from_str_radix(addr, 16)
            .map_err(|e| format!("{KALLSYMS}: the address of {sym}, {addr}: {e}"))?;
        if addr == 0 {
            return Err(format!(
                "{KALLSYMS} hides the address of {sym}, built into the kernel"
            ));
        }
        out.push((addr, *driver));
    }
    if out.len() > DEV_BUILTIN_N {
        return Err(format!(
            "{} operations of packet devices are built into the kernel; the sensor has room for {DEV_BUILTIN_N}",
            out.len()
        ));
    }
    for d in builtin_drivers(modules_builtin) {
        // Every table of the driver: the kernel picks one per device (RDMA
        // verbs: uverbs_mmap_fops for a device that maps, uverbs_fops
        // otherwise), so one found does not cover the other (review
        // th-3q3ohx of cr-8hysdm).
        let missing: Vec<&str> = DEVICE_FOPS
            .iter()
            .filter(|(sym, o)| *o == d && !found.contains(sym))
            .map(|(sym, _)| *sym)
            .collect();
        if !missing.is_empty() {
            return Err(format!(
                "the packet driver {d} is built into the kernel, but {KALLSYMS} lists not all of its operations outside a module: {} missing",
                missing.join(", ")
            ));
        }
    }
    Ok(out)
}

/// A driver's name as the sensor compares it: 16 bytes, NUL-padded,
/// little-endian.
fn driver_words(name: &str) -> [u64; 2] {
    let mut b = [0_u8; 16];
    for (d, s) in b.iter_mut().zip(name.bytes().take(15)) {
        *d = s;
    }
    let (lo, hi) = b.split_at(8);
    [
        u64::from_le_bytes(lo.try_into().unwrap_or_default()),
        u64::from_le_bytes(hi.try_into().unwrap_or_default()),
    ]
}

/// Gives the sensor the built-in drivers' operations (`dev_builtin`).
fn set_device_fops(ebpf: &mut Ebpf, list: &[(u64, &str)]) -> Result<(), LoadError> {
    if list.len() > DEV_BUILTIN_N {
        return Err(LoadError::Devices(format!(
            "{} operations; the sensor has room for {DEV_BUILTIN_N}",
            list.len()
        )));
    }
    let mut v = DevBuiltin {
        n: u64::try_from(list.len()).unwrap_or(u64::MAX),
        fops: [0; DEV_BUILTIN_N],
        name: [[0; 2]; DEV_BUILTIN_N],
    };
    for (i, (addr, driver)) in list.iter().enumerate() {
        v.fops[i] = *addr;
        v.name[i] = driver_words(driver);
    }
    let map = ebpf
        .map_mut("dev_builtin")
        .ok_or_else(|| LoadError::Devices("no dev_builtin map".to_owned()))?;
    let mut a: Array<&mut aya::maps::MapData, DevBuiltin> = Array::try_from(map)
        .map_err(|e| LoadError::Devices(format!("dev_builtin: {}", chain(&e))))?;
    a.set(0, &v, 0)
        .map_err(|e| LoadError::Devices(format!("dev_builtin: {}", chain(&e))))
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

/// A kprobe program the loader loaded and linked itself (14.22).
struct KprobeProgram {
    name: String,
    id: u32,
    prog: OwnedFd,
    link: OwnedFd,
}

/// `BPF_TRACE_KPROBE_MULTI`.
const BPF_TRACE_KPROBE_MULTI: u32 = 42;
/// `BPF_TRACE_KPROBE_SESSION`.
const BPF_TRACE_KPROBE_SESSION: u32 = 56;
/// `BPF_PROG_LOAD`.
const BPF_PROG_LOAD: libc::c_long = 5;
/// `BPF_OBJ_PIN`.
const BPF_OBJ_PIN: libc::c_long = 6;
/// `BPF_LINK_CREATE`.
const BPF_LINK_CREATE: libc::c_long = 28;

/// Loads and links every kprobe program of `specs`. aya 0.16 parses their
/// sections (`kprobe/`, `kretprobe/`) but loads a kprobe program with no
/// expected attach type, and the kernel links a program as `kprobe.multi`
/// or `kprobe.session` only when it was loaded as one. So this parses
/// `object` again with aya-obj and relocates it as aya does: CO-RE against
/// the kernel's BTF, externs (the session kfuncs), the maps aya made (by
/// name, each map's descriptor from its ID), and calls. Each program is then
/// loaded with its attach type and linked to its one function by name.
fn attach_kprobes(
    object: &[u8],
    ebpf: &Ebpf,
    btf: &Btf,
    specs: &[ProgramSpec],
) -> Result<Vec<KprobeProgram>, LoadError> {
    let wanted: Vec<&ProgramSpec> = specs.iter().filter(|s| s.kind.is_kprobe()).collect();
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    let reloc = |e: String| LoadError::Object(format!("relocating the kprobe programs: {e}"));
    let mut obj = aya_obj::Object::parse(object).map_err(|e| reloc(chain(&e)))?;
    obj.relocate_btf(btf).map_err(|e| reloc(chain(&e)))?;
    obj.resolve_externs(Some(btf))
        .map_err(|e| reloc(chain(&e)))?;
    let defs = obj.maps.clone();
    // The maps aya made, by their own descriptors, which `ebpf` keeps open
    // past every load below: no copy, so the load needs no descriptor a
    // map above what the service keeps (bn-3c03).
    let mut fds = Vec::with_capacity(defs.len());
    for name in defs.keys() {
        let map = ebpf
            .map(name)
            .ok_or_else(|| reloc(format!("aya made no map {name}")))?;
        fds.push((name.clone(), map_data(map).fd().as_fd().as_raw_fd()));
    }
    let text: HashSet<usize> = obj.functions.keys().map(|(i, _)| *i).collect();
    obj.relocate_maps(
        fds.iter()
            .filter_map(|(name, fd)| defs.get(name).map(|d| (name.as_str(), *fd, d))),
        &text,
    )
    .map_err(|e| reloc(chain(&e)))?;
    obj.relocate_externs().map_err(|e| reloc(chain(&e)))?;
    obj.relocate_calls(&text).map_err(|e| reloc(chain(&e)))?;
    obj.sanitize_functions(|| true);
    let mut out = Vec::with_capacity(wanted.len());
    for spec in wanted {
        let fail = |error: String| LoadError::Program {
            name: spec.name.clone(),
            section: spec.section(),
            error,
        };
        let prog = obj
            .programs
            .get(&spec.name)
            .ok_or_else(|| fail("not in the second parse of the object".to_owned()))?;
        let function = obj
            .functions
            .get(&prog.function_key())
            .ok_or_else(|| fail("its function is not in the object".to_owned()))?;
        let attach_type = if spec.kind == Kind::KSession {
            BPF_TRACE_KPROBE_SESSION
        } else {
            BPF_TRACE_KPROBE_MULTI
        };
        let fd = load_kprobe(
            &spec.name,
            &function.instructions,
            &prog.license,
            attach_type,
        )
        .map_err(fail)?;
        let link = link_kprobe(&fd, &spec.target, attach_type).map_err(fail)?;
        let id = prog_info(fd.as_raw_fd())
            .map_err(|e| fail(format!("bpf_prog_info: {e}")))?
            .id;
        out.push(KprobeProgram {
            name: spec.name.clone(),
            id,
            prog: fd,
            link,
        });
    }
    Ok(out)
}

/// Attaches every program of `specs` and pins each link in `pin_dir` as it
/// is made, then pins the maps; the kprobe programs, whose program and link
/// descriptors are kept.
fn attach_all(
    object: &[u8],
    ebpf: &mut Ebpf,
    btf: &Btf,
    specs: &[ProgramSpec],
    pin_dir: &Path,
) -> Result<Vec<KprobeProgram>, LoadError> {
    for spec in specs.iter().filter(|s| !s.kind.is_kprobe()) {
        let link = attach(ebpf, spec, btf).map_err(|error| LoadError::Program {
            name: spec.name.clone(),
            section: spec.section(),
            error,
        })?;
        let path = pin_dir.join(format!("link-{}", spec.name));
        link.pin(&path).map_err(|e| LoadError::Pin {
            path: path.clone(),
            error: chain(&e),
        })?;
    }
    let kprobes = attach_kprobes(object, ebpf, btf, specs)?;
    pin_all(ebpf, &kprobes, pin_dir)?;
    Ok(kprobes)
}

/// The map's data, whatever its type.
const fn map_data(map: &Map) -> &aya::maps::MapData {
    match map {
        Map::Array(d)
        | Map::ArrayOfMaps(d)
        | Map::BloomFilter(d)
        | Map::CgroupArray(d)
        | Map::CgroupStorage(d)
        | Map::CgrpStorage(d)
        | Map::CpuMap(d)
        | Map::DevMap(d)
        | Map::DevMapHash(d)
        | Map::HashMap(d)
        | Map::HashOfMaps(d)
        | Map::InodeStorage(d)
        | Map::LpmTrie(d)
        | Map::LruHashMap(d)
        | Map::PerCpuArray(d)
        | Map::PerCpuCgroupStorage(d)
        | Map::PerCpuHashMap(d)
        | Map::PerCpuLruHashMap(d)
        | Map::PerfEventArray(d)
        | Map::ProgramArray(d)
        | Map::Queue(d)
        | Map::ReusePortSockArray(d)
        | Map::RingBuf(d)
        | Map::SockHash(d)
        | Map::SockMap(d)
        | Map::SkStorage(d)
        | Map::Stack(d)
        | Map::StackTraceMap(d)
        | Map::Unsupported(d)
        | Map::XskMap(d) => d,
    }
}

/// `union bpf_attr` for `BPF_PROG_LOAD`, through `fd_array`.
#[repr(C)]
struct ProgLoadAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
    prog_ifindex: u32,
    expected_attach_type: u32,
    prog_btf_fd: u32,
    func_info_rec_size: u32,
    func_info: u64,
    func_info_cnt: u32,
    line_info_rec_size: u32,
    line_info: u64,
    line_info_cnt: u32,
    attach_btf_id: u32,
    attach_prog_fd: u32,
    core_relo_cnt: u32,
    fd_array: u64,
}

const _: () = assert!(std::mem::offset_of!(ProgLoadAttr, prog_name) == 48);
const _: () = assert!(std::mem::offset_of!(ProgLoadAttr, expected_attach_type) == 68);
const _: () = assert!(std::mem::offset_of!(ProgLoadAttr, fd_array) == 120);
const _: () = assert!(std::mem::size_of::<ProgLoadAttr>() == 128);

/// The verifier's log for a program that failed to load: 16 MiB.
const VERIFIER_LOG: usize = 16 << 20;

/// Loads `insns` as a kprobe program named `name` (the kernel keeps 15
/// bytes) with `attach_type`. A failed load is tried again with the
/// verifier's log, whose end is the error.
fn load_kprobe(
    name: &str,
    insns: &[aya_obj::generated::bpf_insn],
    license: &CString,
    attach_type: u32,
) -> Result<OwnedFd, String> {
    let mut prog_name = [0_u8; 16];
    for (d, b) in prog_name.iter_mut().zip(name.bytes().take(15)) {
        *d = b;
    }
    let mut attr = ProgLoadAttr {
        prog_type: BPF_PROG_TYPE_KPROBE,
        insn_cnt: u32::try_from(insns.len()).map_err(|_| "too many instructions".to_owned())?,
        insns: insns.as_ptr() as u64,
        license: license.as_ptr() as u64,
        log_level: 0,
        log_size: 0,
        log_buf: 0,
        kern_version: 0,
        prog_flags: 0,
        prog_name,
        prog_ifindex: 0,
        expected_attach_type: attach_type,
        prog_btf_fd: 0,
        func_info_rec_size: 0,
        func_info: 0,
        func_info_cnt: 0,
        line_info_rec_size: 0,
        line_info: 0,
        line_info_cnt: 0,
        attach_btf_id: 0,
        attach_prog_fd: 0,
        core_relo_cnt: 0,
        fd_array: 0,
    };
    if let Ok(fd) = sys_bpf_fd(BPF_PROG_LOAD, &attr) {
        return Ok(fd);
    }
    let mut log = vec![0_u8; VERIFIER_LOG];
    attr.log_level = 1;
    attr.log_size = u32::try_from(log.len()).unwrap_or(u32::MAX);
    attr.log_buf = log.as_mut_ptr() as u64;
    match sys_bpf_fd(BPF_PROG_LOAD, &attr) {
        Ok(fd) => Ok(fd),
        Err(e) => {
            let end = log.iter().position(|b| *b == 0).unwrap_or(log.len());
            let text = String::from_utf8_lossy(&log[..end]);
            let tail: String = text
                .lines()
                .rev()
                .take(12)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join(" | ");
            Err(format!("BPF_PROG_LOAD: {e}; verifier: {tail}"))
        }
    }
}

/// `union bpf_attr` for `BPF_LINK_CREATE` of a `kprobe.multi` link.
#[repr(C)]
struct KprobeMultiLinkAttr {
    prog_fd: u32,
    target_fd: u32,
    attach_type: u32,
    flags: u32,
    multi_flags: u32,
    cnt: u32,
    syms: u64,
    addrs: u64,
    cookies: u64,
}

const _: () = assert!(std::mem::offset_of!(KprobeMultiLinkAttr, multi_flags) == 16);
const _: () = assert!(std::mem::offset_of!(KprobeMultiLinkAttr, syms) == 24);

/// Links `prog` to the kernel function `target`, by name, with
/// `attach_type`: the kernel resolves the one symbol and refuses a name it
/// does not have.
fn link_kprobe(prog: &OwnedFd, target: &str, attach_type: u32) -> Result<OwnedFd, String> {
    let sym = CString::new(target).map_err(|_| format!("{target:?} holds a NUL"))?;
    let syms = [sym.as_ptr() as u64];
    let attr = KprobeMultiLinkAttr {
        prog_fd: u32::try_from(prog.as_raw_fd()).map_err(|_| "a bad descriptor".to_owned())?,
        target_fd: 0,
        attach_type,
        flags: 0,
        multi_flags: 0,
        cnt: 1,
        syms: syms.as_ptr() as u64,
        addrs: 0,
        cookies: 0,
    };
    sys_bpf_fd(BPF_LINK_CREATE, &attr).map_err(|e| format!("BPF_LINK_CREATE on {target}: {e}"))
}

/// `union bpf_attr` for `BPF_OBJ_PIN`.
#[repr(C)]
struct ObjPinAttr {
    pathname: u64,
    bpf_fd: u32,
    file_flags: u32,
    path_fd: i32,
    pad: u32,
}

/// Pins `fd` at `path`.
fn obj_pin(fd: &OwnedFd, path: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;
    let name = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    let attr = ObjPinAttr {
        pathname: name.as_ptr() as u64,
        bpf_fd: u32::try_from(fd.as_raw_fd())
            .map_err(|_| io::Error::from_raw_os_error(libc::EBADF))?,
        file_flags: 0,
        path_fd: 0,
        pad: 0,
    };
    sys_bpf(BPF_OBJ_PIN, &attr).map(|_| ())
}

/// `struct bpf_link_info` of the UAPI, through `kprobe_multi.missed`.
#[repr(C)]
struct KprobeLinkInfo {
    link_type: u32,
    id: u32,
    prog_id: u32,
    pad: u32,
    addrs: u64,
    count: u32,
    flags: u32,
    missed: u64,
}

const _: () = assert!(std::mem::offset_of!(KprobeLinkInfo, missed) == 32);

/// The link's type, program and `kprobe_multi.missed`.
fn kprobe_link_info(fd: i32) -> io::Result<KprobeLinkInfo> {
    // SAFETY: every field is an integer, for which all zero bytes is valid.
    let mut info: KprobeLinkInfo = unsafe { std::mem::zeroed() };
    let attr = InfoAttr {
        bpf_fd: u32::try_from(fd).map_err(|_| io::Error::from_raw_os_error(libc::EBADF))?,
        info_len: u32::try_from(std::mem::size_of::<KprobeLinkInfo>()).unwrap_or(u32::MAX),
        info: std::ptr::from_mut(&mut info) as u64,
    };
    sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &attr)?;
    Ok(info)
}

/// `bpf(cmd, attr, sizeof attr)`.
fn sys_bpf<T>(cmd: libc::c_long, attr: &T) -> io::Result<i64> {
    // SAFETY: attr is a valid, fully initialized bpf_attr prefix for cmd of
    // the size passed; every pointer in it points to memory that lives until
    // the call returns, of the length the attr gives.
    let r = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            std::ptr::from_ref(attr),
            std::mem::size_of::<T>(),
        )
    };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

/// `bpf(cmd, ...)` that returns a new descriptor.
fn sys_bpf_fd<T>(cmd: libc::c_long, attr: &T) -> io::Result<OwnedFd> {
    let fd = i32::try_from(sys_bpf(cmd, attr)?)
        .map_err(|_| io::Error::from_raw_os_error(libc::EBADF))?;
    // SAFETY: the kernel returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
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

/// The sensor's `by_subvolume` as its `.rodata` map holds it after the
/// load: that section is this one `u32` (a second global would make it
/// fail here, until this reads it by its offset).
///
/// # Errors
/// When the map is missing or not one `u32`.
fn frozen_by_subvolume(ebpf: &Ebpf) -> Result<u32, LoadError> {
    let map = ebpf
        .map(".rodata")
        .ok_or_else(|| LoadError::Object("the sensor has no .rodata map".into()))?;
    let rodata: aya::maps::Array<&aya::maps::MapData, u32> = aya::maps::Array::try_from(map)
        .map_err(|e| LoadError::Object(format!("the sensor's .rodata is not one u32: {e}")))?;
    rodata
        .get(&0, 0)
        .map_err(|e| LoadError::Object(format!("the sensor's .rodata cannot be read: {e}")))
}

/// Whether the map `name` is pinned (`map-NAME`): every map but a
/// section's (`.rodata`: the sensor's `by_subvolume`, bn-3ckf). bpffs
/// refuses a name with a dot, and refuses to remove one too (`EPERM`, not
/// `ENOENT`), so a failed load's unpinning must skip it as the pinning
/// does; it is frozen, and only the programs, which hold it, read it.
fn pinned_map(name: &str) -> bool {
    !name.starts_with('.')
}

fn pin_all(ebpf: &Ebpf, kprobes: &[KprobeProgram], dir: &Path) -> Result<(), LoadError> {
    for (name, map) in ebpf.maps().filter(|(n, _)| pinned_map(n)) {
        let path = dir.join(format!("map-{name}"));
        pin_map(map, &path)?;
    }
    for k in kprobes {
        let path = dir.join(format!("link-{}", k.name));
        obj_pin(&k.link, &path).map_err(|e| LoadError::Pin {
            path: path.clone(),
            error: e.to_string(),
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

/// Removes every pin a failed load can have made in `dir` (a link for
/// each of `specs`, each of `maps`), and `dir`, by name; `error` is the
/// load's failure. Links are pinned as they are made, so a pin left would
/// keep its program attached after the load failed. The caller has closed
/// the load's descriptors first, and `unlink` and `rmdir` take none, so this
/// works when the failure was the descriptor limit itself, where reading the
/// directory would not (review cr-uhgg0h of bn-3c03). A pin that exists and
/// cannot be removed is added to the error.
fn unpin_failed_load(
    dir: &Path,
    specs: &[ProgramSpec],
    maps: &[String],
    error: LoadError,
) -> LoadError {
    let names = specs
        .iter()
        .map(|s| format!("link-{}", s.name))
        .chain(maps.iter().map(|m| format!("map-{m}")));
    let mut left = Vec::new();
    for name in names {
        let path = dir.join(&name);
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => left.push(format!("{}: {e}", path.display())),
        }
    }
    if let Err(e) = std::fs::remove_dir(dir)
        && e.kind() != io::ErrorKind::NotFound
    {
        left.push(format!("{}: {e}", dir.display()));
    }
    if left.is_empty() {
        return error;
    }
    LoadError::Pin {
        path: dir.to_owned(),
        error: format!(
            "{error}; removing the failed load's pins left {}",
            left.join(", ")
        ),
    }
}

/// Removes the pins in `dir` and `dir` itself, after a service start that
/// failed before its drop. Best effort: the failure's error is what is
/// reported.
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
/// `BPF_PROG_TYPE_KPROBE` (`kprobe.multi`, `kprobe.session`).
const BPF_PROG_TYPE_KPROBE: u32 = 2;
/// `BPF_LINK_TYPE_KPROBE_MULTI`, the link of both kprobe kinds.
const BPF_LINK_TYPE_KPROBE_MULTI: u32 = 8;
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
        "kretprobe/vfs_write",
        "kretprobe/vfs_writev",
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
        "kretprobe/vfs_read",
        "kretprobe/vfs_readv",
        "fexit/do_open_execat",
        "fexit/bprm_execve",
        "tp_btf/sched_process_exec",
        "kprobe/udp_sendmsg",
        "kprobe/ip_send_skb",
        "kretprobe/udp_sendmsg",
        "kprobe/udpv6_sendmsg",
        "kprobe/ip6_send_skb",
        "kretprobe/udpv6_sendmsg",
        "lsm/unix_may_send",
        "kretprobe/unix_dgram_sendmsg",
        "kretprobe/tcp_sendmsg",
        "kretprobe/unix_stream_sendmsg",
        "kprobe/unix_dgram_sendmsg",
        "kprobe/tcp_sendmsg",
        "kprobe/unix_stream_sendmsg",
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
        "fentry/io_submit_sqes",
        "tp_btf/io_uring_register",
        "fentry/io_uring_sync_msg_ring",
        "fentry/remove_vma",
        "fexit/unix_socketpair",
        "fexit/unix_accept",
        "fentry/sk_destruct",
        "kprobe/cgroup_attach_task",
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
        "lsm/file_mprotect",
        "lsm/inode_init_security_anon",
        "lsm/inode_free_security",
        "fexit/shmem_zero_setup",
        "fexit/shmem_zero_setup_desc",
        "lsm/shm_alloc_security",
        "lsm/shm_free_security",
        "lsm/shm_shmat",
        "fexit/hugetlb_file_setup",
        "lsm/task_setpgid",
    ];

    /// Only the operations of drivers built into the kernel are taken (a
    /// module's line names its module), each with its driver; a hidden
    /// address, or more than the sensor has room for, fails the load.
    #[test]
    fn the_built_in_packet_drivers_operations_come_from_kallsyms() {
        let text = "ffffffff81000000 T _stext\n\
                    ffffffffc0a01000 r tun_fops\t[tun]\n\
                    ffffffff82e0a0c0 r tap_fops\n\
                    ffffffff82e0b000 d uverbs_fops\n\
                    ffffffff82e0b100 d uverbs_mmap_fops.llvm.8812\n\
                    ffffffff82e0c000 r tun_fops_other\n";
        let builtin = "kernel/drivers/net/tap.ko\nkernel/drivers/infiniband/core/ib_uverbs.ko\n";
        assert_eq!(
            builtin_device_fops(text, builtin),
            Ok(vec![
                (0xffff_ffff_82e0_a0c0, "tap"),
                (0xffff_ffff_82e0_b000, "ib_uverbs"),
                (0xffff_ffff_82e0_b100, "ib_uverbs"),
            ])
        );
        assert_eq!(
            builtin_device_fops("ffffffff81000000 T _stext\n", "kernel/fs/ext4/ext4.ko\n"),
            Ok(vec![])
        );
        let hidden = builtin_device_fops("0000000000000000 r tun_fops\n", "");
        assert!(
            hidden
                .as_ref()
                .is_err_and(|e| e.contains("hides the address of tun_fops")),
            "{hidden:?}"
        );
        assert_eq!(
            builtin_device_fops("0000000000000000 r tun_fops\t[tun]\n", ""),
            Ok(vec![])
        );
        let many: String = (0..=DEV_BUILTIN_N).fold(String::new(), |mut t, i| {
            use std::fmt::Write as _;
            let _ = writeln!(t, "ffffffff8200{i:04x} r ucma_fops");
            t
        });
        let too_many = builtin_device_fops(&many, "");
        assert!(
            too_many
                .as_ref()
                .is_err_and(|e| e.contains("has room for 16")),
            "{too_many:?}"
        );
    }

    /// A packet driver `modules.builtin` lists whose operations
    /// `/proc/kallsyms` does not name outside a module (absent, renamed,
    /// or only a module's) fails the load: its files would have no owner
    /// and no address to match (review th-2t1mrm of cr-8hysdm).
    #[test]
    fn a_built_in_packet_driver_without_its_operations_fails_the_load() {
        let builtin = "kernel/drivers/net/tun.ko\nkernel/drivers/net/ppp/ppp_generic.ko\n";
        assert_eq!(builtin_drivers(builtin), ["tun", "ppp_generic"]);
        assert_eq!(
            builtin_drivers("kernel/drivers/vhost/vhost-net.ko\n"),
            ["vhost_net"]
        );
        for kallsyms in [
            "ffffffff82e0a0c0 r ppp_device_fops\n",
            "ffffffff82e0a0c0 r ppp_device_fops\nffffffff82e0a100 r tun_fops_renamed\n",
            "ffffffff82e0a0c0 r ppp_device_fops\nffffffffc0a01000 r tun_fops\t[tun]\n",
        ] {
            let r = builtin_device_fops(kallsyms, builtin);
            assert!(
                r.as_ref()
                    .is_err_and(|e| e.contains("packet driver tun is built into the kernel")),
                "{kallsyms}: {r:?}"
            );
        }
        // A driver with two tables needs both (th-3q3ohx).
        let verbs = "kernel/drivers/infiniband/core/ib_uverbs.ko\n";
        let one = builtin_device_fops("ffffffff82e0a0c0 r uverbs_fops\n", verbs);
        assert!(
            one.as_ref()
                .is_err_and(|e| e.contains("ib_uverbs") && e.contains("uverbs_mmap_fops missing")),
            "{one:?}"
        );
        assert_eq!(
            builtin_device_fops(
                "ffffffff82e0a0c0 r uverbs_fops\nffffffff82e0a100 r uverbs_mmap_fops\n",
                verbs
            )
            .map(|v| v.len()),
            Ok(2)
        );
        let both = "ffffffff82e0a0c0 r ppp_device_fops\nffffffff82e0a100 r tun_fops.llvm.42\n";
        assert_eq!(
            builtin_device_fops(both, builtin),
            Ok(vec![
                (0xffff_ffff_82e0_a0c0, "ppp_generic"),
                (0xffff_ffff_82e0_a100, "tun")
            ])
        );
    }

    /// Every driver the loader can name is one the sensor's `dev_module`
    /// names by its module, in the same 16-byte form.
    #[test]
    fn the_loader_and_the_sensor_name_the_same_packet_drivers() {
        let start = SENSOR_SOURCE
            .find("static __always_inline int dev_module(")
            .expect("dev_module in the source");
        let body =
            &SENSOR_SOURCE[start..start + SENSOR_SOURCE[start..].find("\n}\n").expect("its end")];
        let mut drivers: Vec<&str> = DEVICE_FOPS.iter().map(|(_, d)| *d).collect();
        drivers.dedup();
        assert_eq!(body.matches("DEV_IS(").count(), drivers.len(), "{body}");
        for d in drivers {
            let [lo, hi] = driver_words(d);
            let want = format!("DEV_IS({lo:#x}ULL, {hi:#x}ULL)");
            assert!(body.contains(&want), "{d}: {want} not in {body}");
            assert!(
                body.contains(&format!("// \"{d}\"")),
                "{d} not named in {body}"
            );
        }
        assert_eq!(driver_words("tun"), [0x6e_7574, 0]);
    }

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
        assert_eq!(specs.len(), 102, "{sections:?}");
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

    /// The sensor's source as the released object was compiled from it:
    /// without the branches only the test build `SENSOR_HOT_TRAMPOLINE`
    /// compiles ([`released_source`]).
    /// bn-3ckf: the sensor names every inode by `ino_dev` (a btrfs
    /// subvolume's device, else the superblock's), so a record, the guard
    /// and the policies agree with userspace's `journal::sensor_name`; the
    /// superblock's own device (`sb_dev`) is read only by `ino_dev` and by
    /// the two run-filesystem (`MP_SB`) lookups, whose grants name a
    /// superblock.
    #[test]
    fn the_sensor_names_inodes_only_by_ino_dev() {
        let uses: Vec<&str> = SENSOR_SOURCE
            .lines()
            .filter(|l| l.contains("sb_dev("))
            .map(str::trim)
            .collect();
        assert_eq!(
            uses,
            [
                "static __always_inline u64 sb_dev(struct super_block *sb)",
                "return sb_dev(sb);",
                "u64 dev = sb_dev(BPF_CORE_READ(i, i_sb));",
                "return !(pol(tag, MP_SB, sb_dev(s), 0) & MA_WRITE);",
            ],
            "a new use of the superblock's device in the sensor"
        );
        let held = SENSOR_SOURCE
            .lines()
            .filter(|l| l.contains("MP_HELD,"))
            .collect::<Vec<_>>();
        assert!(
            !held.is_empty() && held.iter().all(|l| l.contains("ino_dev(")),
            "{held:?}"
        );
        assert!(
            SENSOR_SOURCE
                .contains("if (by_subvolume && BPF_CORE_READ(sb, s_magic) == BTRFS_SUPER_MAGIC) {")
        );
    }

    static SENSOR_SOURCE: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| released_source(include_str!("bpf/sensor.bpf.c")));

    /// `src` without each `#ifdef SENSOR_HOT_TRAMPOLINE` branch, up to its
    /// `#else` (whose branch stays) or `#endif`, as the preprocessor of a
    /// build without the macro leaves it.
    fn released_source(src: &str) -> String {
        let mut out = String::with_capacity(src.len());
        // Inside a skipped branch: the depth of the conditionals opened in it.
        let mut skip: Option<usize> = None;
        // The depths, counted from 0 outside, whose `#endif` closes a kept `#else`.
        let mut depth = 0_usize;
        let mut kept_else: Vec<usize> = Vec::new();
        for line in src.split_inclusive('\n') {
            let t = line.trim_start();
            match skip {
                Some(d) => {
                    if t.starts_with("#if") {
                        skip = Some(d + 1);
                    } else if d == 0 && t.starts_with("#else") {
                        skip = None;
                        kept_else.push(depth);
                    } else if t.starts_with("#endif") {
                        skip = d.checked_sub(1);
                        if d == 0 {
                            depth -= 1;
                        }
                    }
                }
                None => {
                    if t.trim_end() == "#ifdef SENSOR_HOT_TRAMPOLINE" {
                        depth += 1;
                        skip = Some(0);
                    } else if t.starts_with("#if") {
                        depth += 1;
                        out.push_str(line);
                    } else if t.starts_with("#endif") {
                        if kept_else.last() == Some(&depth) {
                            kept_else.pop();
                        } else {
                            out.push_str(line);
                        }
                        depth -= 1;
                    } else {
                        out.push_str(line);
                    }
                }
            }
        }
        assert!(skip.is_none() && depth == 0, "unbalanced conditionals");
        out
    }

    #[test]
    fn the_released_source_leaves_out_the_trampoline_builds_branches() {
        let src = "a\n#ifdef SENSOR_HOT_TRAMPOLINE\nb\n#ifdef X\nc\n#endif\n#else\nd\n#endif\n\
                   e\n#ifdef Y\nf\n#endif\n#ifdef SENSOR_HOT_TRAMPOLINE\ng\n#endif\nh\n";
        assert_eq!(released_source(src), "a\nd\ne\n#ifdef Y\nf\n#endif\nh\n");
        let s = &*SENSOR_SOURCE;
        assert!(
            !s.contains("#ifdef SENSOR_HOT_TRAMPOLINE"),
            "a branch left in"
        );
        assert!(!s.contains("SEC(\"fentry/tcp_sendmsg\")"));
        assert!(s.contains("SEC(\"kprobe/tcp_sendmsg\")"));
    }

    /// The LSM hooks the sensor attaches to that the kernel declares void
    /// (`include/linux/lsm_hook_defs.h` on 7.3.6:
    /// `LSM_HOOK(void, LSM_RET_VOID, task_free, struct task_struct *task)`):
    /// no verdict reaches the program, and the kernel ignores its return.
    const VOID_LSM_HOOKS: &[&str] = &[
        "task_free",
        "file_set_fowner",
        "file_free_security",
        "shm_free_security",
        "inode_free_security",
    ];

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
        (
            "guard_file_mprotect",
            "return ret ? ret : deny(GD_MPROTECT)",
        ),
        ("own_anon", "return ret ? ret : deny(GD_ANON)"),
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

    /// A session program (`kretprobe/`) runs at the entry of every call of
    /// its function, in every task on the host (14.22). Its entry must keep
    /// nothing and ask for no return for a task outside every run: each one
    /// first hands its entry to `ks_enter`, whose first statement returns 1
    /// (no return) for a task with no origin.
    #[test]
    fn every_session_program_asks_for_no_return_outside_every_run() {
        let specs = programs(SENSOR_OBJECT).expect("parse the sensor object");
        let sessions: Vec<&ProgramSpec> =
            specs.iter().filter(|s| s.kind == Kind::KSession).collect();
        assert!(!sessions.is_empty(), "no kretprobe/ program in the object");
        assert_eq!(
            SENSOR_SOURCE.matches("SEC(\"kretprobe/").count(),
            sessions.len(),
            "kretprobe/ sections in the source and programs in the object differ"
        );
        let body_of = |start: &str| {
            let at = SENSOR_SOURCE
                .find(start)
                .unwrap_or_else(|| panic!("{start} not in the source"));
            let rest = &SENSOR_SOURCE[at..];
            let open = rest.find('{').expect("a body");
            &rest[open + 1..]
        };
        for spec in &sessions {
            let sec = format!("SEC(\"kretprobe/{}\")", spec.target);
            let rest = &SENSOR_SOURCE[SENSOR_SOURCE.find(&sec).expect("its section")..];
            let signature = rest[sec.len()..rest.find('{').expect("a body")].trim();
            assert_eq!(
                signature,
                format!("int {}(struct pt_regs *ctx)", spec.name),
                "{}: not a session program named for itself",
                spec.name
            );
            let first = first_statement(body_of(&sec));
            // vfs_write's entry also keeps the arguments of a registered
            // helper's thread (bn-285i), whose write the return captures.
            let enter = if spec.name == "x_vfs_write" {
                "ks_enter_tracked"
            } else {
                "ks_enter"
            };
            assert!(
                first.starts_with(&format!(
                    "if (!bpf_session_is_return(ctx)) return {enter}(ctx,"
                )),
                "{}: its entry does not go to {enter} first: `{first}`",
                spec.name
            );
        }
        let enter = first_statement(body_of("static __always_inline int ks_enter("));
        assert_eq!(enter, "if (!cur_origin()) return 1");
        // A task with neither an origin nor a helper's mark keeps nothing.
        // Its first two statements: the storage, and the return for a task
        // that is neither a run task nor a helper's.
        let body = body_of("static __always_inline int ks_enter_tracked(");
        let tracked = first_statement(body);
        assert_eq!(tracked, "struct origin *o = cur_tracked()");
        let after = &body[body.find(';').expect("a statement") + 1..];
        assert_eq!(first_statement(after), "if (!o) return 1");
        let cur = first_statement(body_of(
            "static __always_inline struct origin *cur_tracked(",
        ));
        assert_eq!(
            cur,
            "struct origin *o = bpf_task_storage_get(&origin, bpf_get_current_task_btf(), 0, 0)"
        );
        assert!(
            SENSOR_SOURCE.contains("return o && (o->run || (o->flags & O_HELPER)) ? o : NULL;"),
            "cur_tracked must return only a run task's or a helper's storage"
        );
        // The kinds the source names are the kinds the loader reads.
        assert_eq!(
            SENSOR_SOURCE.matches("SEC(\"kprobe/").count(),
            specs.iter().filter(|s| s.kind == Kind::KProbe).count()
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
