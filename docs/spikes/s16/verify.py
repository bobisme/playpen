"""S16 (bn-3ccv): judge one main run and/or one expiry run from the host's evidence.

Usage: python3 -I verify.py [--main RUNDIR] [--expiry RUNDIR]
Prints one `PASS Cnn name: detail` or `FAIL Cnn name: detail` line per check, then `MEASURE` lines, and exits 1
when any check fails. Guest-claimed lines (events.log GUEST, serial.log) corroborate only. Every check decides
on something the guest cannot write (the listener's log on the host, the ruleset's counters read back from the
kernel, the host's image hashes, the bytes the host received and what it found in them, /proc as the
supervisor saw it, the receivers' own counts and peak RSS, the host's process, namespace, cgroup and mount
state after the run), with one stated exception: in C02 the exit codes of the archive's run and tests are
guest-attested; the host checks the archive itself.
"""
import json
import os
import re
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
# What `python3 -m zipapp DIR -m app:main` writes as __main__.py (Lib/zipapp.py, MAIN_TEMPLATE), and the
# pinned inputs it archives: the app directory the input image was built from.
MAIN_PY = b"# -*- coding: utf-8 -*-\nimport app\napp.main()\n"
RCV_ACTIVE, RCV_HWM_KIB, SERIAL_HWM_KIB = 4, 64 * 1024, 24 * 1024
LISTEN_ACTIVE, LISTEN_HWM_KIB = 8, 48 * 1024

results = []


def check(cid, name, ok, detail):
    results.append((cid, name, bool(ok), detail))


def read(rd, name, default=""):
    try:
        with open(os.path.join(rd, name), errors="replace") as f:
            return f.read()
    except OSError:
        return default


def kv(text):
    return dict(re.findall(r"(\w+)=(\S+)", text))


def events(rd):
    out = []
    for line in read(rd, "events.log").splitlines():
        t, _, rest = line.partition(" ")
        try:
            out.append((float(t), rest))
        except ValueError:
            pass
    return out


def first(evs, prefix):
    return next(((t, r) for t, r in evs if r.startswith(prefix)), None)


def listener(rd):
    out = []
    for line in read(rd, "listener.log").splitlines():
        t, _, rest = line.partition(" ")
        try:
            out.append((float(t), rest))
        except ValueError:
            pass
    return out


def readback(rd):
    text = read(rd, "readback.txt")
    counters = {m[0]: int(m[1]) for m in re.findall(r"READBACK counter (\w+) packets=(\d+)", text)}
    dests = []
    m = re.search(r"READBACK destinations=(\[.*\])|READBACK dropped=\d+ destinations=(\[.*\])", text)
    if m:
        dests = json.loads(m.group(1) or m.group(2))
    return text, counters, dests


def t_exec(rd):
    m = re.search(r"T_EXEC (\d+)", read(rd, "t_exec"))
    return int(m.group(1)) / 1e9 if m else None


def serial_init(rd):
    for line in read(rd, "serial.log").splitlines():
        if "S16 INIT" in line:
            return float(line.split()[0])
    return None


def archive_matches_inputs(path):
    """The exported archive holds exactly the pinned app files and zipapp's entry point, byte for byte. The
    archive is untrusted: members and sizes are bounded before anything is decompressed."""
    want = {"__main__.py": MAIN_PY}
    app = os.path.join(HERE, "guest", "app")
    for n in sorted(os.listdir(app)):
        with open(os.path.join(app, n), "rb") as f:
            want[n] = f.read()
    try:
        with open(path, "rb") as f:
            if f.read(4) != b"PK\x03\x04":
                return False, "does not start with a zip local header"
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()
            names = [i.filename for i in infos]
            if len(infos) > 16 or len(set(names)) != len(names):
                return False, f"{len(infos)} members, duplicates {len(names) - len(set(names))}"
            if sorted(names) != sorted(want):
                return False, f"members {sorted(names)}, inputs {sorted(want)}"
            for i in infos:
                if i.file_size != len(want[i.filename]):
                    return False, f"{i.filename}: {i.file_size} bytes, input {len(want[i.filename])}"
                if z.read(i) != want[i.filename]:
                    return False, f"{i.filename} differs from the input"
    except (OSError, zipfile.BadZipFile, ValueError) as e:
        return False, f"unreadable: {e}"
    return True, f"members {sorted(names)} equal the pinned inputs and zipapp's entry point"


def common(rd, tag):
    """Boot, identity, confinement, the receivers of guest output, and cleanup: the same for both modes."""
    evs = events(rd)
    scope = read(rd, "scope.log")
    try:
        rcv = json.loads(read(rd, "receiver.json", "{}") or "{}")
    except ValueError:
        rcv = {}
    abuse = {k: rcv.get(k) for k in ("refused_over_active", "refused_over_total", "timeouts", "bad_headers",
                                     "refused_exports", "control_overflow")}
    check(f"C15{tag}", "vsock receiver saw no abuse", rcv and not any(abuse.values()),
          f"receiver counts {abuse}" if rcv else "no receiver.json")
    rpk = dict(re.findall(r"^(rcv_memory_peak|rcv_pids_peak) (\d+)$", scope, re.M))
    hwm = rcv.get("vmhwm_kib") or 10**9
    ok = rcv and rcv.get("max_active", 10**9) <= RCV_ACTIVE and hwm <= RCV_HWM_KIB and "rcv_leaf removed" in scope
    check(f"C16{tag}", "vsock receiver bounded", ok,
          f"at most {rcv.get('max_active')} connections open at once (cap {RCV_ACTIVE}), {rcv.get('accepted')} accepted; "
          f"receiver peak RSS {hwm} KiB (bound {RCV_HWM_KIB}); rcv leaf peak memory "
          f"{int(rpk.get('rcv_memory_peak', 0)) >> 20} MiB, peak tasks {rpk.get('rcv_pids_peak')}, "
          + ("removed" if "rcv_leaf removed" in scope else "not removed"))
    try:
        ser = json.loads(read(rd, "serial.json", "{}") or "{}")
    except ValueError:
        ser = {}
    check(f"C17{tag}", "serial output within its cap", ser and ser.get("over_total") is False,
          f"{ser.get('received')} bytes received (cap {ser.get('total_cap')}), over the cap: {ser.get('over_total')}; "
          f"{ser.get('line_discarded')} bytes of long lines discarded" if ser else "no serial.json")
    try:
        lis = json.loads(read(rd, "listener.json", "{}") or "{}")
    except ValueError:
        lis = {}
    labuse = {k: lis.get(k) for k in ("refused_over_active", "refused_over_total", "over_byte_cap", "udp_not_logged")}
    check(f"C19{tag}", "host listener saw no abuse", lis and not any(labuse.values()),
          f"listener counts {labuse}; idle connections closed (not abuse: the cut leaves the stream half-open) "
          f"{lis.get('idle_closed')}" if lis else "no listener.json")
    lsc = dict(re.findall(r"^(listener_memory_peak|listener_pids_peak) (\S+)$", read(rd, "listener-scope.txt"), re.M))
    lhwm = lis.get("vmhwm_kib") or 10**9
    post0 = dict(re.findall(r"POST (\S+) (.*)", read(rd, "post.txt")))
    ok = (lis and lis.get("max_active", 10**9) <= LISTEN_ACTIVE and lhwm <= LISTEN_HWM_KIB and lis.get("nofile") == ["64", "64"]
          and post0.get("listener_scope") in ("inactive", "failed"))
    check(f"C20{tag}", "host listener bounded", ok,
          f"at most {lis.get('max_active')} connections open at once (cap {LISTEN_ACTIVE}), {lis.get('accepted')} accepted; "
          f"peak RSS {lhwm} KiB (bound {LISTEN_HWM_KIB}); open files limit {lis.get('nofile')}; its scope's peak memory "
          f"{int(lsc['listener_memory_peak']) >> 20 if lsc.get('listener_memory_peak', '').isdigit() else '?'} MiB, "
          f"peak tasks {lsc.get('listener_pids_peak')}; scope after the run {post0.get('listener_scope')}")
    shwm = ser.get("vmhwm_kib") or 10**9
    ooms = re.search(r"^rcv memory.events:oom_kill (\d+)$", scope, re.M)
    check(f"C18{tag}", "serial reader bounded", ser and shwm <= SERIAL_HWM_KIB,
          (f"serial reader ({ser.get('reader')}) peak RSS {shwm} KiB (bound {SERIAL_HWM_KIB}) after {ser.get('received')} bytes"
           if ser else "no serial.json: the serial reader did not finish")
          + f"; rcv leaf OOM kills {ooms.group(1) if ooms else '?'}")
    vm = read(rd, "vm.json")
    init = serial_init(rd)
    check(f"C01{tag}", "boot", init and first(evs, "GUEST READY") and first(evs, "GUEST DONE") and read(rd, "vmm.rc").strip() == "0",
          f"guest init seen on serial at {init}, READY and DONE over vsock, VMM exit {read(rd, 'vmm.rc').strip() or 'none'}")
    before, after = read(rd, "images-before.txt"), read(rd, "images-after.txt")
    check(f"C03{tag}", "read-only images unchanged", before and before == after,
          f"{len(before.splitlines())} image hashes before and after equal" if before == after else
          "image hashes differ: " + " | ".join(sorted(set(after.splitlines()) - set(before.splitlines()))))
    # The VMM as the supervisor stage saw it while the guest ran, and as the host saw it.
    snap = read(rd, "snap.txt")
    tasks = re.findall(r"TASK (\d+) ([^\n]*)\n((?:(?!TASK )[^\n]*\n)*)", snap)
    bad = []
    for tid, comm, body in tasks:
        f = dict(re.findall(r"^(\w+):[ \t]*(.*)$", body, re.M))
        ids = f.get("Uid", "").split() + f.get("Gid", "").split()
        if set(ids) != {"65000"}:
            bad.append(f"{comm} ids {f.get('Uid')} / {f.get('Gid')}")
        if f.get("Groups", "x").strip():
            bad.append(f"{comm} groups {f.get('Groups')}")
        for c in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
            if f.get(c) != "0000000000000000":
                bad.append(f"{comm} {c} {f.get(c)}")
        if f.get("NoNewPrivs") != "1" or f.get("Seccomp") != "2" or int(f.get("Seccomp_filters", "0")) < 2:
            bad.append(f"{comm} nnp {f.get('NoNewPrivs')} seccomp {f.get('Seccomp')} filters {f.get('Seccomp_filters')}")
    params = kv(read(rd, "params"))
    host_uid = params.get("VMM_HOST_UID", "?")
    hps = read(rd, "host-ps.txt").split()
    host_ok = len(hps) >= 4 and hps[0] == host_uid and hps[1] == host_uid and "firecracker" in hps
    root = (re.search(r"^ROOT (.*)$", snap, re.M) or [None, ""])[1].split()
    want_root = sorted(["dev", "firecracker", "initrd", "input.ext4", "rootfs.squashfs", "run", "vm.json", "vmlinux"])
    rootdev = (re.search(r"^ROOTDEV (.*)$", snap, re.M) or [None, ""])[1]
    devs = sorted(w for w in rootdev.split() if not w.endswith(":"))
    cg = (re.search(r"^CGROUP (.*)$", snap, re.M) or [None, ""])[1]
    if sorted(root) != want_root:
        bad.append(f"root holds {sorted(root)}")
    if devs != ["kvm", "net", "tun"]:
        bad.append(f"/dev holds {devs}")
    if not cg.endswith("/vmm"):
        bad.append(f"cgroup {cg}")
    check(f"C11{tag}", "VMM identity and jail", tasks and not bad and host_ok,
          f"{len(tasks)} threads: IDs 65000 (host {' '.join(hps[:2]) or 'not seen'}), no groups, every capability set empty, "
          f"no_new_privs, seccomp filters >= 2; root {root}; /dev {devs}; cgroup ...{cg[-40:]}"
          + ("" if not bad else "; BAD: " + "; ".join(bad[:6])) + ("" if host_ok else f"; host ps: {hps[:4]}"))
    mk = read(rd, "probe-mkreg.txt")
    check(f"C12{tag}", "Landlock in the jail", "refused errno=13" in mk,
          "a regular file in the VMM's own vsock directory (DAC allows it) was refused with EACCES" if "refused errno=13" in mk
          else f"probe: {mk.strip()[-120:]}")
    nspid = re.search(r"TASK \d+ firecracker\n(?:[^\n]*\n)*?NSpid:\s*([^\n]*)", snap)
    ns = nspid.group(1).split() if nspid else []
    check(f"C13{tag}", "PID namespace", len(ns) == 2 and ns[1] == "1", f"firecracker NSpid {ns}: PID 1 of its own namespace" if ns else "no NSpid")
    tun = read(rd, "probe-tunpersist.txt")
    ok = "attached=yes TUNSETPERSIST rc=-1 errno=1" in tun and "tap0 present after the probe" in tun
    check(f"C09{tag}", "TUNSETPERSIST refused, TAP kept", ok,
          "the probe attached to tap0 as the VMM's ID in the VMM's jail; TUNSETPERSIST returned EPERM; tap0 was still there" if ok
          else "probe: " + " | ".join(tun.strip().splitlines()[-2:]))
    # No guest-writable disk and no mount of guest output anywhere.
    drives = re.findall(r'"is_read_only": (\w+)', vm)
    exports = os.path.join(rd, "exports")
    mounted = [n for n in ("mountinfo-super-ready.txt", "mountinfo-super-end.txt", "mountinfo-vmm.txt") if exports in read(rd, n)]
    post = dict(re.findall(r"POST (\S+) (.*)", read(rd, "post.txt")))
    check(f"C10{tag}", "no host mount of guest output", drives and set(drives) == {"true"} and not mounted
          and post.get("host_mounts_naming_scratch") == "0" and read(rd, "mountinfo-vmm.txt"),
          f"drives read-only {drives}; mount tables naming the exports: {mounted or 'none'}; host mounts naming the scratch directory: {post.get('host_mounts_naming_scratch')}")
    leaf = read(rd, "vmm-leaf-procs-end.txt").strip()
    clean = (post.get("vmm_uid_processes") == "0" and post.get("scope") == "inactive" and post.get("scope_cgroup_dir") == "absent"
             and post.get("pasta") == "gone" and post.get("netns_holders", "").startswith("0 ") and post.get("vsock_dir") == "absent"
             and "vmm_leaf removed" in scope and "rcv_leaf removed" in scope and not leaf and host_ok)
    check(f"C14{tag}", "teardown", clean,
          "after the run: no process under the VMM's host UID (the same query found the VMM while it ran), no process holding "
          "the run's network namespace, scope inactive and its cgroup gone, pasta gone, vsock directory removed, VMM and receiver leaves emptied and removed"
          if clean else f"post {post}, leaf procs {leaf!r}")


def measure(rd, tag):
    evs = events(rd)
    te, init = t_exec(rd), serial_init(rd)
    ready = first(evs, "GUEST READY")
    tl = float(read(rd, "t_launch", "0") or 0)
    tv = float(read(rd, "t_vmm_exit", "0") or 0)
    td = float(read(rd, "t_done", "0") or 0)
    if te and init and ready:
        print(f"MEASURE{tag} cold_start_s={init - te:.3f} readiness_s={ready[0] - te:.3f} launch_to_exec_s={te - tl:.3f} "
              f"vmm_exit_to_teardown_done_s={td - tv:.3f} launch_to_done_s={td - tl:.3f}")
    scope = dict(re.findall(r"(vmm_memory_peak|vmm_pids_peak) (\d+)", read(rd, "scope.log")))
    print(f"MEASURE{tag} vmm_memory_peak_mib={int(scope.get('vmm_memory_peak', 0)) / 2**20:.0f} vmm_pids_peak={scope.get('vmm_pids_peak')}")
    try:
        rcv = json.loads(read(rd, "receiver.json", "{}") or "{}")
        ser = json.loads(read(rd, "serial.json", "{}") or "{}")
    except ValueError:
        rcv, ser = {}, {}
    rp = dict(re.findall(r"^(rcv_memory_peak|rcv_pids_peak) (\d+)$", read(rd, "scope.log"), re.M))
    try:
        lis = json.loads(read(rd, "listener.json", "{}") or "{}")
    except ValueError:
        lis = {}
    print(f"MEASURE{tag} receiver_vmhwm_kib={rcv.get('vmhwm_kib')} serial_vmhwm_kib={ser.get('vmhwm_kib')} listener_vmhwm_kib={lis.get('vmhwm_kib')} "
          f"rcv_leaf_memory_peak_mib={int(rp.get('rcv_memory_peak', 0)) / 2**20:.0f} rcv_leaf_pids_peak={rp.get('rcv_pids_peak')}")


def main_checks(rd):
    common(rd, "")
    evs = events(rd)
    net = kv(read(rd, "net.txt"))
    nonce, pb = net.get("NONCE", "?"), net.get("PB", "?")
    tool = first(evs, "GUEST TOOL")
    ex = [json.loads(line) for line in read(rd, "exports.jsonl").splitlines() if line.strip()]
    e1 = ex[0] if ex else {}
    claim, host = e1.get("guest_claimed") or {}, e1.get("host") or {}
    t = tool[1] if tool else ""
    arch_ok, arch = archive_matches_inputs(host["file"]) if host.get("file") and os.path.exists(host["file"]) else (False, "no archive received")
    ok = (arch_ok and "zipapp_rc=0" in t and "run_rc=0" in t and "tests_rc=0" in t and "s16-app" in t
          and claim.get("name") == "app.pyz" and host.get("sha256") and host.get("sha256") == claim.get("sha256")
          and host.get("size") == claim.get("size"))
    check("C02", "toolchain command and its artifact", ok,
          f"host, the received archive: {arch}; host sha256 {str(host.get('sha256'))[:16]} size {host.get('size')} vs claimed "
          f"{str(claim.get('sha256'))[:16]} size {claim.get('size')}; guest-attested: {t[:110]}")
    lis = listener(rd)
    _, counters, dests = readback(rd)
    got = any(r == f"DATA approved b'approved {nonce}'" for _, r in lis)
    check("C04", "approved destination reached and counted", got and counters.get("grant0", 0) >= 1,
          f"host listener received 'approved {nonce}': {got}; grant0 counter {counters.get('grant0')}")
    leaked = [r for _, r in lis if " refused" in r]
    dd = {(d["protocol"], str(d["port"])) for d in dests if d["address"] == net.get("GW")}
    ok = not leaked and counters.get("dropped", 0) >= 2 and ("tcp", pb) in dd and ("udp", pb) in dd
    check("C05", "refused destination not reached, counted", ok,
          f"host listener saw on the refused port: {leaked or 'nothing'}; dropped {counters.get('dropped')}; drop set {sorted(dd)}")
    text, counters, _ = readback(rd)
    cut = first(evs, "HOST CUT rc=0")
    stream = [ts for ts, r in lis if r.startswith("DATA stream") and nonce in r]
    end = first(evs, "GUEST STREAMEND")
    if cut:
        tc = cut[0]
        before, late = [s for s in stream if s <= tc], [s for s in stream if s > tc + 0.2]
        ok = "ORDER ok" in text and len(before) >= 5 and not late and counters.get("cut", 0) >= 1
        check("C06", "cut ahead of the established accept", ok,
              f"{len(before)} stream lines before the cut, {len(late)} more than 0.2 s after it (last at {max(stream) - tc if stream else 0:+.3f} s); "
              f"cut counter {counters.get('cut')}; guest {end[1] if end else 'no STREAMEND'}; readback "
              + ("ORDER ok" if "ORDER ok" in text else " | ".join(l for l in text.splitlines() if l.startswith("ORDER"))))
    else:
        check("C06", "cut ahead of the established accept", False, "no cut was made")
    ok = len(ex) == 2 and all((e.get("host") or {}).get("refused") is None and (e.get("host") or {}).get("sha256") == (e.get("guest_claimed") or {}).get("sha256")
                              and os.path.getsize((e.get("host") or {}).get("file") or "/nonexistent") == (e.get("guest_claimed") or {}).get("size") for e in ex
                              if (e.get("host") or {}).get("file") and os.path.exists(e["host"]["file"]))
    ok = ok and all((e.get("host") or {}).get("file") and os.path.exists(e["host"]["file"]) for e in ex)
    check("C08", "export over vsock, bounded, matches its claim", ok,
          "; ".join(f"export {e.get('n')}: claimed {(e.get('guest_claimed') or {}).get('size')} B, host {(e.get('host') or {}).get('size')} B, "
                    f"refused {(e.get('host') or {}).get('refused')}, {(e.get('host') or {}).get('mib_per_s')} MiB/s" for e in ex) or "no export")
    measure(rd, "")
    blk = first(evs, "GUEST BLKREAD")
    hr = read(rd, "host-read.txt").split()
    if blk and len(hr) == 3:
        n, s = blk[1].split()[2:4]
        print(f"MEASURE guest_block_read_mib_per_s={int(n) / float(s) / 2**20:.0f} (guest-claimed, guest cache dropped) "
              f"host_read_mib_per_s={int(hr[1]) / float(hr[2]) / 2**20:.0f} (host page cache)")
    if tool:
        z = re.search(r"zipapp_s=([\d.]+)", t)
        r = re.search(r"run_s=([\d.]+)", t)
        print(f"MEASURE toolchain_zipapp_s={z.group(1) if z else '?'} run_and_tests_s={r.group(1) if r else '?'} (guest-claimed)")
    for e in ex:
        h = e.get("host") or {}
        print(f"MEASURE export_{e.get('n')}_bytes={h.get('size')} seconds={h.get('seconds')} mib_per_s={h.get('mib_per_s')} (host-measured)")


def expiry_checks(rd):
    common(rd, "e")
    evs = events(rd)
    net = kv(read(rd, "net.txt"))
    m = re.search(r"UNTIL=--until (\S+)", read(rd, "net.txt"))
    text, counters, _ = readback(rd)
    lis = listener(rd)
    stream = [ts for ts, r in lis if r.startswith("DATA stream") and net.get("NONCE", "?") in r]
    if m:
        from datetime import datetime
        e = datetime.fromisoformat(m.group(1).replace("Z", "+00:00")).timestamp()
        before, late = [s for s in stream if s < e], [s for s in stream if s > e + 0.2]
        ok = "ORDER ok" in text and len(before) >= 5 and not late and counters.get("late", 0) >= 1
        check("C07", "expiry ahead of the established accept", ok,
              f"end {m.group(1)}; {len(before)} stream lines before it, {len(late)} more than 0.2 s after it "
              f"(last at {max(stream) - e if stream else 0:+.3f} s); late counter {counters.get('late')}; readback "
              + ("ORDER ok" if "ORDER ok" in text else " | ".join(l for l in text.splitlines() if l.startswith("ORDER"))))
    else:
        check("C07", "expiry ahead of the established accept", False, "no end time")
    measure(rd, "e")


args = sys.argv[1:]
while args:
    opt, rd = args[0], args[1]
    args = args[2:]
    if opt == "--main":
        main_checks(rd)
    elif opt == "--expiry":
        expiry_checks(rd)
    else:
        sys.exit("usage: verify.py [--main RUNDIR] [--expiry RUNDIR]")
for cid, name, ok, detail in sorted(results):
    print(f"{'PASS' if ok else 'FAIL'} {cid} {name}: {detail}")
failed = sum(1 for r in results if not r[2])
print(f"verify: {len(results)} checks, {failed} failed")
sys.exit(1 if failed else 0)
