//! The run journal against real `EIO` (bn-3sgz): run as root in a disposable
//! KVM guest by `tests/guest/run.sh guest_journal`. The runner's `/eio` disk
//! (ext4 without a jbd2 journal) fails every write to two sectors: block 2 of
//! `/eio/target.bin` (a data block) and the start of the inode-table block
//! whose first inode is named in `/etc/guest/eio-meta-inode` (metadata).
//!
//! Each test opens two runs, one whose journal meets the failing block and
//! one whose journal works, and checks what the rootless pipe tests check:
//! the failure is sticky, neither run closes complete, what reached the
//! working run's disk accounts for every event, the status log (on another
//! ext4 disk than the journals; the guest's /tmp and /run are tmpfs, which
//! start refuses,
//! a persistent ext4 disk of its own) names both runs, and `finish` returns
//! the failure. A third test checks, as root can, that a status log owned
//! by another user is refused.
//!
//! Every test here is `#[ignore]`d, so a plain `cargo test` on the host lists
//! them as ignored.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "the tests print the failure and the status log, shown when a test fails"
)]

use std::fs::{File, OpenOptions};
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

use playpen::observer::journal::{
    Appended, Config, Failure, GapReason, JournalFail, Journals, Kind, Op, Record, RunId, Scan,
    encode, read_journal, record_len,
};

fn payload(i: u64, n: usize) -> Vec<u8> {
    (0..n as u64)
        .map(|k| (i * 31 + k).to_le_bytes()[0])
        .collect()
}

/// Appends `n` events of 100 bytes; returns how many were buffered.
fn events(j: &mut Journals, run: RunId, n: u64) -> u64 {
    let mut buffered = 0;
    for i in 0..n {
        match j.append(run, Kind::Event, &payload(i, 100)) {
            Ok(Appended::Buffered) => buffered += 1,
            Ok(Appended::Dropped) => {}
            Err(e) => panic!("append to {run}: {e}"),
        }
    }
    buffered
}

fn read(j: &Journals, run: RunId) -> Scan {
    read_journal(&j.path(run), run).unwrap_or_else(|e| panic!("read {run}: {e}"))
}

fn kinds(s: &Scan) -> Vec<Kind> {
    s.records.iter().map(|r| r.kind).collect()
}

fn count(s: &Scan, kind: Kind) -> u64 {
    s.records.iter().filter(|r| r.kind == kind).count() as u64
}

fn status_lines(cfg: &Config) -> Vec<String> {
    std::fs::read_to_string(&cfg.status_log)
        .expect("read the status log")
        .lines()
        .map(str::to_owned)
        .collect()
}

fn naming(lines: &[String], run: RunId) -> Vec<String> {
    let word = format!("run={run}");
    lines
        .iter()
        .filter(|l| l.split(' ').any(|w| w == word))
        .cloned()
        .collect()
}

/// Makes a journal directory: mode 0700, as start requires.
fn journal_dir<P: AsRef<Path>>(dir: P) {
    let dir = dir.as_ref();
    std::fs::create_dir(dir).expect("create the journal directory");
    std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .expect("chmod the journal directory");
}

fn config(dir: &Path, status_log: PathBuf) -> Config {
    let mut cfg = Config::new(dir.to_owned(), status_log);
    cfg.reserve_bytes = 64 * 1024;
    cfg.flush_bytes = 4096;
    cfg
}

/// After the first failure, which must be `EIO` on run `bad`'s journal by
/// one of `ops`: later records dropped, no new run, neither run complete,
/// the working run's disk accounting for its `good_buffered` events, the
/// status log naming both runs, and `finish` returning the failure.
fn check_sticky(
    mut j: Journals,
    cfg: &Config,
    ops: &[Op],
    bad: RunId,
    good: RunId,
    good_buffered: u64,
) {
    let want = j
        .failure()
        .expect("no journal failure: the failing block was not hit");
    println!("failure: {want:?}");
    assert_eq!(want.errno, libc::EIO, "{want:?}");
    assert_eq!(want.run, Some(bad), "{want:?}");
    assert!(ops.contains(&want.op), "{want:?}");
    assert_eq!(j.append(good, Kind::Event, b"late"), Ok(Appended::Dropped));
    assert!(
        j.create(RunId(99)).is_err(),
        "a new run started after the failure"
    );
    let c = j.close(good, true, b"").expect("close the working run");
    assert!(!c.complete, "the run whose journal works closes incomplete");
    let c = j.close(bad, true, b"").expect("close the failing run");
    assert!(!c.complete, "the failing run closes incomplete");
    let s = read(&j, good);
    assert_eq!(s.defect, None);
    let gap = s
        .records
        .iter()
        .find_map(Record::gap)
        .unwrap_or_else(|| panic!("no gap in {:?}", kinds(&s)));
    assert_eq!(gap.reason, GapReason::JOURNAL_FAILED);
    assert_eq!(count(&s, Kind::Event) + gap.count, good_buffered);
    let n = s.records.len();
    assert_eq!(
        kinds(&s)[n - 3..],
        [Kind::Gap, Kind::JournalFail, Kind::Close]
    );
    assert_eq!(
        s.records[n - 2].journal_fail(),
        Some(JournalFail {
            op: want.op,
            errno: libc::EIO
        })
    );
    assert_eq!(s.records[n - 1].close().map(|c| c.complete), Some(false));
    let lines = status_lines(cfg);
    let first = format!("JOURNAL-FAIL op={} errno=5 run={bad}", want.op.name());
    assert!(lines.contains(&first), "{lines:?}");
    assert!(lines.contains(&"RESERVE-RELEASED".to_owned()), "{lines:?}");
    assert!(!naming(&lines, good).is_empty(), "{lines:?}");
    assert_eq!(j.finish(), Err(want));
    assert_eq!(Failure::EXIT_CODE, 3);
    let lines = status_lines(cfg);
    assert_eq!(
        lines.last(),
        Some(&format!("EXIT journal-fail op={} errno=5", want.op.name()))
    );
    for l in &lines {
        println!("status: {l}");
    }
}

/// The two tests share `/eio`, and the data test fills it for a while.
static EIO_DISK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The tests with files on `/tiny`, which the full-disk test fills.
static TINY_DISK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock(m: &'static std::sync::Mutex<()>) -> std::sync::MutexGuard<'static, ()> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The physical block of logical block `lblk` of `f`, by `FS_IOC_FIEMAP`;
/// `None` for a hole.
fn physical_block(f: &File, lblk: u64) -> Option<u64> {
    use std::os::fd::AsRawFd as _;
    const FS_IOC_FIEMAP: libc::c_ulong = 0xC020_660B;
    // struct fiemap (32 bytes) and one struct fiemap_extent (56 bytes), as u64s.
    let mut buf = [0u64; 11];
    buf[0] = lblk * 4096; // fm_start
    buf[1] = 4096; // fm_length
    buf[3] = 1; // fm_extent_count 1 (buf[2]: fm_flags 0, fm_mapped_extents out)
    // SAFETY: buf is a struct fiemap with room for the one extent it asks for.
    let r = unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_FIEMAP, buf.as_mut_ptr()) };
    assert_eq!(r, 0, "FIEMAP: {}", std::io::Error::last_os_error());
    let mapped = buf[2] >> 32;
    (mapped == 1 && buf[4] <= lblk * 4096).then(|| (buf[5] + (lblk * 4096 - buf[4])) / 4096)
}

fn fallocate(f: &File, mode: libc::c_int, offset: u64, len: u64) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;
    let (o, l) = (
        libc::off_t::try_from(offset).expect("offset"),
        libc::off_t::try_from(len).expect("len"),
    );
    // SAFETY: fallocate on an open file, no memory passed.
    if unsafe { libc::fallocate(f.as_raw_fd(), mode, o, l) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Undoes what the data test did to `/eio` when it ends, passed or not: the
/// bind mount goes, and `/eio/spare` is emptied, so the metadata test has
/// room.
struct Restore {
    bind: Option<PathBuf>,
    spare: File,
}

impl Drop for Restore {
    fn drop(&mut self) {
        if let Some(p) = self.bind.take() {
            let _ = nix::mount::umount(p.as_path());
            let _ = std::fs::remove_file(p);
        }
        let _ = self.spare.set_len(0);
        let _ = self.spare.sync_all();
    }
}

/// Fills `/eio` with zeros in `spare` (a file the runner staged, whose inode
/// is not in the failing inode-table block), after releasing ext4's reserved
/// clusters, so that a full disk holds no free block back.
fn fill_eio(spare: &mut File) {
    use std::io::Write as _;
    let mounts = std::fs::read_to_string("/proc/mounts").expect("read /proc/mounts");
    let dev = mounts
        .lines()
        .find_map(|l| {
            let mut w = l.split(' ');
            let (d, m) = (w.next()?, w.next()?);
            (m == "/eio").then(|| d.trim_start_matches("/dev/").to_owned())
        })
        .expect("/eio in /proc/mounts");
    std::fs::write(format!("/sys/fs/ext4/{dev}/reserved_clusters"), "0")
        .expect("release ext4's reserved clusters");
    let zeros = vec![0u8; 1 << 20];
    while spare.write_all(&zeros).is_ok() {}
    spare.sync_all().expect("sync the fill");
}

/// Takes every free block of `/eio` but `keep`: single blocks preallocated
/// past the end of `spare` (unwritten extents, so never written), and the
/// one that landed on `keep` punched out again.
fn occupy_all_but(keep: u64, spare: &File) {
    let mut k = spare.metadata().expect("stat spare").len().div_ceil(4096);
    let mut at = None;
    while fallocate(spare, 0, k * 4096, 4096).is_ok() {
        if physical_block(spare, k) == Some(keep) {
            at = Some(k);
        }
        k += 1;
    }
    let at = at.expect("the freed failing block was not among the free blocks");
    fallocate(
        spare,
        libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
        at * 4096,
        4096,
    )
    .expect("punch the failing block out");
    spare.sync_all().expect("sync spare");
}

/// fsync `EIO` on a data block. The failing run's journal is `/eio/target.bin`,
/// bind-mounted at its journal path in `/tiny/journal-data`. The test writes an
/// unfinished journal of 6,000-odd bytes into its blocks 0 and 1, fills the
/// disk, cuts the file to that journal (which frees block 2, the failing one,
/// and the 13 after it), takes every free block but the failing one, and
/// preallocates logical block 2 again, which can then only land there (FIEMAP
/// checks it). After the resume, which fits in block 1, the flush that
/// crosses 8 KiB writes the failing block and fails at fsync. The working
/// run and the reserve are on `/tiny`, the status log on the results disk.
#[test]
#[ignore = "needs root and the failing disk of a guest: tests/guest/run.sh guest_journal"]
fn fsync_eio_on_a_data_block_is_sticky_and_no_run_closes_complete() {
    let _disk = lock(&EIO_DISK);
    let _tiny = lock(&TINY_DISK);
    let (bad, good) = (RunId(1), RunId(2));
    let dir = Path::new("/tiny/journal-data");
    journal_dir(dir);
    // The status log may not share the journals' filesystem, and must be on
    // a durable one: the results disk is ext4 as well.
    std::fs::create_dir_all("/out/journal").expect("create the status log's directory");
    let cfg = config(dir, PathBuf::from("/out/journal/data.status"));

    let mut prefix = Vec::new();
    encode(&mut prefix, 0, bad, Kind::Open, b"open");
    let mut jseq = 1;
    while prefix.len() + record_len(100) <= 6000 {
        encode(&mut prefix, jseq, bad, Kind::Event, &payload(jseq, 100));
        jseq += 1;
    }
    let target = OpenOptions::new()
        .write(true)
        .open("/eio/target.bin")
        .expect("open /eio/target.bin");
    // mkfs.ext4 -d gave the staged file the host user's UID; the journals
    // use only files of their own UID. Its inode is in the first
    // inode-table block, not the failing one.
    nix::unistd::fchown(
        &target,
        Some(nix::unistd::Uid::from_raw(0)),
        Some(nix::unistd::Gid::from_raw(0)),
    )
    .expect("give /eio/target.bin to root");
    // It was staged 0644; the journals use only files no one else can read.
    nix::sys::stat::fchmod(&target, nix::sys::stat::Mode::from_bits_truncate(0o600))
        .expect("chmod /eio/target.bin");
    let failing = physical_block(&target, 2).expect("target.bin has a block 2");
    target
        .write_all_at(&prefix, 0)
        .expect("write the journal prefix");
    target
        .sync_all()
        .expect("the prefix reaches blocks 0 and 1");
    let spare = OpenOptions::new()
        .write(true)
        .open("/eio/spare")
        .expect("open /eio/spare");
    let mut restore = Restore { bind: None, spare };
    // Before the cut, so the fill's writes cannot take the failing block.
    fill_eio(&mut restore.spare);
    target
        .set_len(prefix.len() as u64)
        .expect("cut target.bin to the journal");
    target.sync_all().expect("sync the cut");
    assert_eq!(physical_block(&target, 2), None, "block 2 was freed");
    occupy_all_but(failing, &restore.spare);
    fallocate(&target, libc::FALLOC_FL_KEEP_SIZE, 8192, 4096).expect("preallocate block 2");
    assert_eq!(
        physical_block(&target, 2),
        Some(failing),
        "logical block 2 is back on the failing block"
    );
    drop(target);

    let mut j = Journals::start(cfg.clone()).expect("start");
    let at = j.path(bad);
    File::create(&at).expect("create the mount point");
    nix::mount::mount(
        Some("/eio/target.bin"),
        &at,
        None::<&str>,
        nix::mount::MsFlags::MS_BIND,
        None::<&str>,
    )
    .expect("bind /eio/target.bin");
    restore.bind = Some(at);

    j.create(good).expect("create the working run");
    let mut good_buffered = events(&mut j, good, 50);
    j.flush_all();
    let r = j.resume(bad).expect("resume the failing run");
    assert_eq!((r.records_kept, r.torn_bytes), (jseq, 0));
    assert_eq!(j.failure(), None, "the resume record fits in block 1");
    for _ in 0..10 {
        events(&mut j, bad, 20);
        good_buffered += events(&mut j, good, 20);
        j.flush_all();
        if j.failure().is_some() {
            break;
        }
    }
    check_sticky(j, &cfg, &[Op::Fsync], bad, good, good_buffered);
    drop(restore);
}

/// `EIO` on a metadata block: the failing run's journal gets the first inode
/// of the inode-table block that fails, so syncing its new inode fails (at
/// the directory sync of create, or at the first fsync). Every file here is
/// on `/eio/meta`, the status log on `/tiny`.
#[test]
#[ignore = "needs root and the failing disk of a guest: tests/guest/run.sh guest_journal"]
fn eio_on_an_inode_table_block_is_sticky_and_no_run_closes_complete() {
    let _disk = lock(&EIO_DISK);
    let _tiny = lock(&TINY_DISK);
    let (bad, good) = (RunId(3), RunId(4));
    let bad_ino: u64 = std::fs::read_to_string("/etc/guest/eio-meta-inode")
        .expect("read /etc/guest/eio-meta-inode")
        .trim()
        .parse()
        .expect("an inode number");
    let dir = Path::new("/eio/meta");
    // mkfs.ext4 -d gave the staged directory the host user's UID, which no
    // one is in the guest; start refuses a journal directory another user
    // owns. Its inode is in the first inode-table block, not the failing one.
    nix::unistd::chown(
        dir,
        Some(nix::unistd::Uid::from_raw(0)),
        Some(nix::unistd::Gid::from_raw(0)),
    )
    .expect("give /eio/meta to root");
    std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .expect("chmod /eio/meta");
    let cfg = config(dir, PathBuf::from("/tiny/journal-meta.status"));
    let ino = |p: &Path| std::fs::metadata(p).expect("stat").ino();

    let mut j = Journals::start(cfg.clone()).expect("start");
    j.create(good).expect("create the working run");
    let mut last = ino(&dir.join("reserve")).max(ino(&j.path(good)));
    assert!(
        last < bad_ino,
        "inode {last} is past the failing block's {bad_ino}"
    );
    // Inodes are taken first free: fill the ones before the failing block.
    let mut k = 0;
    while last + 1 < bad_ino {
        let p = PathBuf::from(format!("/eio/pad-{k}"));
        File::create(&p).expect("create a pad file");
        last = ino(&p);
        assert!(last < bad_ino, "pad inode {last} is past {bad_ino}");
        k += 1;
    }
    let mut good_buffered = events(&mut j, good, 50);
    j.flush_all();
    assert_eq!(j.failure(), None);

    let created = j.create(bad);
    println!("create of the failing run: {created:?}");
    assert_eq!(ino(&j.path(bad)), bad_ino, "the failing run's inode");
    if created.is_ok() {
        events(&mut j, bad, 5);
        good_buffered += events(&mut j, good, 5);
        j.flush_all();
    }
    check_sticky(j, &cfg, &[Op::SyncDir, Op::Fsync], bad, good, good_buffered);
}

/// A status log owned by another user, writable by root as any file is, is
/// refused and left as it was. Only root can make one, so the rootless
/// tests check this rule without a file.
#[test]
#[ignore = "needs root to chown a file: tests/guest/run.sh guest_journal"]
fn a_status_log_owned_by_another_user_is_refused() {
    let _tiny = lock(&TINY_DISK);
    let dir = Path::new("/out/journal-owner");
    journal_dir(dir);
    let log = PathBuf::from("/tiny/journal-owner.status");
    std::fs::write(&log, "old\n").expect("write the status log");
    // Writable by its owner alone: only the owner is wrong.
    std::fs::set_permissions(&log, std::os::unix::fs::PermissionsExt::from_mode(0o600))
        .expect("chmod the status log");
    nix::unistd::chown(
        &log,
        Some(nix::unistd::Uid::from_raw(1234)),
        Some(nix::unistd::Gid::from_raw(1234)),
    )
    .expect("chown the status log");
    let cfg = config(dir, log.clone());
    let e = Journals::start(cfg).expect_err("start took another user's status log");
    println!("refused: {e}");
    assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
    assert_eq!(std::fs::read_to_string(&log).expect("read"), "old\n");
    let m = std::fs::metadata(&log).expect("stat");
    assert_eq!((m.uid(), m.mode() & 0o7777), (1234, 0o600));
    assert!(!dir.join("reserve").exists(), "a reserve was made");
}

/// Removes a directory tree, or unmounts a mount point, on drop.
enum Undo {
    Tree(&'static str),
    Mount(&'static str),
}

impl Drop for Undo {
    fn drop(&mut self) {
        match *self {
            Self::Tree(p) => {
                let _ = std::fs::remove_dir_all(p);
            }
            Self::Mount(p) => {
                let _ = nix::mount::umount2(p, nix::mount::MntFlags::MNT_DETACH);
            }
        }
    }
}

/// A full disk: the journals on `/tiny` (4 MiB of ext4), the status log on
/// the results disk. The write that fails finds no free block and writes
/// nothing, so only the reserve leaves room for the gaps. (This ran
/// rootless on a userns tmpfs reached through `/proc/PID/root` until
/// start refused symbolic links in the journals' path.)
#[test]
#[ignore = "needs root for its disk: tests/guest/run.sh guest_journal"]
fn a_full_disk_releases_the_reserve_for_gaps_and_no_run_closes_complete() {
    let _tiny = lock(&TINY_DISK);
    let dir = "/tiny/enospc";
    journal_dir(dir);
    let _undo = Undo::Tree(dir);
    std::fs::create_dir_all("/out/journal").expect("create the status log's directory");
    let mut cfg = config(Path::new(dir), PathBuf::from("/out/journal/enospc.status"));
    cfg.reserve_bytes = 64 * 1024;
    cfg.flush_bytes = 4096;
    assert_eq!(record_len(96), 128);
    let mut j = Journals::start(cfg.clone()).expect("start");
    let runs = [RunId(10), RunId(11)];
    for run in runs {
        j.create(run).expect("create");
    }
    let mut buffered = [0u64; 2];
    let mut i = 0;
    while j.failure().is_none() && i < 100_000 {
        for (k, &run) in runs.iter().enumerate() {
            match j.append(run, Kind::Event, &payload(i, 96)) {
                Ok(Appended::Buffered) => buffered[k] += 1,
                Ok(Appended::Dropped) => {}
                Err(e) => panic!("append: {e}"),
            }
        }
        i += 1;
    }
    let failure = j.failure().expect("the disk never filled");
    println!("failure: {failure:?}");
    assert_eq!((failure.op, failure.errno), (Op::Write, libc::ENOSPC));
    assert!(failure.run.is_some_and(|r| runs.contains(&r)));
    assert!(
        !Path::new(dir).join("reserve").exists(),
        "the reserve is released"
    );
    for run in runs {
        let c = j.close(run, true, b"").expect("close");
        assert!(!c.complete, "run {run} closed complete on a full disk");
    }
    let lines = status_lines(&cfg);
    for l in &lines {
        println!("status: {l}");
    }
    for (k, &run) in runs.iter().enumerate() {
        let s = read(&j, run);
        assert_eq!(s.defect, None, "run {run}");
        let n = s.records.len();
        assert!(n >= 3, "run {run}: {:?}", kinds(&s));
        assert_eq!(
            kinds(&s)[n - 3..],
            [Kind::Gap, Kind::JournalFail, Kind::Close],
            "run {run}"
        );
        let gap = s.records[n - 3].gap().expect("a gap");
        assert_eq!(gap.reason, GapReason::ENOSPC);
        // Every event the collector handed over is on disk or counted.
        assert_eq!(count(&s, Kind::Event) + gap.count, buffered[k], "run {run}");
        assert_eq!(s.records[n - 1].close().map(|c| c.complete), Some(false));
        let named = naming(&lines, run);
        assert!(
            named.contains(&format!(
                "GAP run={run} reason=enospc dropped={}",
                gap.count
            )),
            "{named:?}"
        );
        assert!(
            !named.iter().any(|l| l.starts_with("UNRECORDED")),
            "{named:?}"
        );
    }
    assert!(lines.contains(&"RESERVE-RELEASED".to_owned()), "{lines:?}");
    let run = failure.run.expect("a run's failure");
    assert!(
        lines.contains(&format!("JOURNAL-FAIL op=write errno=28 run={run}")),
        "{lines:?}"
    );
    assert_eq!(j.finish(), Err(failure));
}

/// A status log on a ramfs, or a file bind-mounted on the status log's path
/// from a tmpfs or from the journals' filesystem, is refused: the
/// filesystem of the file itself is checked, not only its directory's. (The
/// rootless tests check tmpfs by /dev/shm and /tmp, FUSE by rofiles-fuse
/// and overlay in a user namespace; these mounts need root.)
#[test]
#[ignore = "needs root to mount: tests/guest/run.sh guest_journal"]
fn a_status_log_on_ramfs_or_mounted_from_another_filesystem_is_refused() {
    let _tiny = lock(&TINY_DISK);
    let dir = "/out/journal-mounts";
    journal_dir(dir);
    let _undo_dir = Undo::Tree(dir);
    let ram = "/run/journal-ram";
    std::fs::create_dir(ram).expect("create the ramfs mount point");
    nix::mount::mount(
        Some("ramfs"),
        ram,
        Some("ramfs"),
        nix::mount::MsFlags::empty(),
        Some("mode=0700"),
    )
    .expect("mount a ramfs");
    let _undo_ram = Undo::Mount(ram);
    let refused = |status_log: PathBuf, want: &str| {
        let cfg = config(Path::new(dir), status_log.clone());
        let e = Journals::start(cfg).expect_err("start took the status log");
        println!("{}: {e}", status_log.display());
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{e}");
        assert!(e.to_string().contains(want), "{e}");
        assert!(
            !Path::new(dir).join("reserve").exists(),
            "a reserve was made"
        );
    };
    refused(
        Path::new(ram).join("status.log"),
        "not known to be durable (f_type 0x858458f6)",
    );
    assert!(!Path::new(ram).join("status.log").exists());
    let at = "/tiny/journal-bind.status";
    std::fs::write(at, "").expect("create the status log");
    for (src, want) in [
        (
            "/run/journal-bind.src",
            "not known to be durable (f_type 0x1021994)",
        ),
        ("/out/journal-mounts/bind.src", "the journals' filesystem"),
    ] {
        std::fs::write(src, "").expect("create the bind source");
        std::fs::set_permissions(src, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .expect("chmod the bind source");
        nix::mount::mount(
            Some(src),
            at,
            None::<&str>,
            nix::mount::MsFlags::MS_BIND,
            None::<&str>,
        )
        .expect("bind the source on the status log");
        let undo = Undo::Mount(at);
        refused(PathBuf::from(at), want);
        drop(undo);
        assert_eq!(std::fs::metadata(src).map(|m| m.len()).ok(), Some(0));
        let _ = std::fs::remove_file(src);
    }
    let _ = std::fs::remove_file(at);
}
