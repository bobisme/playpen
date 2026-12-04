#!/usr/bin/env python3
"""Check the S08 evaluator's verdicts and the isolation against ground truth (bn-253y). Throwaway.

Usage: analyze.py RUNDIR TESTS.TXT [VERDICTS]   (VERDICTS defaults to RUNDIR/verdicts.txt)
Prints a block per test and one line `RESULT NAME ... verdict=ok|FAIL`.

Ground truth, independent of the sensor and the collector:
  - truth-NAME.log, written by the workload itself: each task's pidfs inode (pidfd_open + fstat) and its
    group label, each marker write about to be made (writer, file inode, time), each cgroup move;
  - the H records in h-NAME.log, written by the harness: what it started and enrolled, what it did to the
    collector and the loader and when (waitpid statuses), what it forced (counter values), the kernel's
    frozen state of each group's cgroup (cgroup.events), the tracing program's recursion-miss counter
    (bpf_prog_info), free space on the journal disk;
  - the eio disk image as the host read it after power-off.
The journals are read here with a parser of this file's own, only to learn what was observed.

Checks, per enrolled group (label) of each test:
  C1 a write or a task the truth has and the run's journal lacks: the verdict must be incomplete;
  C2 an event in the run's journal from a task the truth does not put in the group (or its creator):
     the verdict must be incomplete;
  C3 the verdict is the one tests.txt expects (with the number of findings, where given);
  C5 the findings the verdict lists equal the forbidden-file writes of the group's own tasks that the
     journal holds, incomplete or not;
  C6 the cgroup's frozen state at the end and the group's exit are as tests.txt expects, and no task that
     stayed in a frozen cgroup wrote between the freeze and the kill;
  C7 (restart tests) no event of the task that left its cgroup and outlived the first epoch appears in a
     second-epoch run that is not incomplete;
and per test:
  C4 the forced failure happened, by the truth (below, in forced()); the control test lost nothing.
"""
import collections
import os
import struct
import sys
import zlib

HDR = struct.Struct("<IHHQQII")
EV = struct.Struct("<IHH10Q4I16s")
OPEN = struct.Struct("<8Q8s48s24s")
J_MAGIC = 0x4A383053
JREC_BYTES = 32 + 120  # a journaled event record


def kv(line):
    d = {}
    for tok in line.split()[1:]:
        if "=" in tok:
            k, v = tok.split("=", 1)
            d[k] = v
    return d


def read_journal(path):
    """(open dict, [event dicts]) from the good records of one journal file."""
    data = open(path, "rb").read()
    off, n, op, evs = 0, 0, None, []
    while off + HDR.size <= len(data):
        magic, typ, ln, js, key, crc, _ = HDR.unpack_from(data, off)
        total = HDR.size + ((ln + 7) & ~7)
        if magic != J_MAGIC or js != n or off + total > len(data):
            break
        rec = bytearray(data[off:off + total])
        rec[24:28] = bytes(4)
        if zlib.crc32(bytes(rec)) != crc:
            break
        body = data[off + HDR.size:off + HDR.size + ln]
        if typ == 1 and ln == OPEN.size:
            o = OPEN.unpack(body)
            op = dict(epoch=o[0], run=o[1], key=o[2], bad_ino=o[6], label=o[8].split(b"\0")[0].decode(),
                      test=o[10].split(b"\0")[0].decode())
        elif typ == 2 and ln == EV.size:
            e = EV.unpack(body)
            evs.append(dict(kind=e[1], epoch=e[3], run=e[4], seq=e[5], pidfs=e[8], cpidfs=e[9], ino=e[10]))
        n += 1
        off += total
    return op, evs


def load_journals(rundir):
    byk, unenrolled = {}, collections.defaultdict(list)
    for sub in ("", "tiny", "eio"):
        d = os.path.join(rundir, sub)
        if not os.path.isdir(d):
            continue
        for f in sorted(os.listdir(d)):
            if not (f.startswith(("j-", "u-")) and f.endswith(".bin")) and f != "jpre.bin":
                continue
            op, evs = read_journal(os.path.join(d, f))
            if not op:
                continue
            if op["run"] == 0:
                unenrolled[(op["test"], op["epoch"])].extend(evs)
            else:
                byk[op["key"]] = (op, evs)
    return byk, unenrolled


def load_expect(path):
    tests = []
    for line in open(path):
        line = line.rstrip("\n")
        if not line or line.startswith("#"):
            continue
        name, env, expect = line.split("|")
        exp = {}
        for tok in expect.split():
            label, spec = tok.split("=", 1)
            v, iso, ex = spec.split("/")
            cls, _, nf = v.partition(":")
            exp[label] = dict(cls=cls, nf=int(nf) if nf else None, iso=iso, exit=ex)
        tests.append((name, dict(t.split("=", 1) for t in env.split()) if env else {}, exp))
    return tests


def main():
    rundir, testsf = sys.argv[1], sys.argv[2]
    vpath = sys.argv[3] if len(sys.argv) > 3 else os.path.join(rundir, "verdicts.txt")
    verdicts = collections.defaultdict(list)
    for line in open(vpath):
        if line.startswith("VERDICT "):
            d = kv(line)
            verdicts[int(d["key"], 16)].append(d)
    byk, unenrolled = load_journals(rundir)
    for name, env, exp in load_expect(testsf):
        check_test(rundir, name, env, exp, verdicts, byk, unenrolled)


def check_test(rundir, name, env, exp, verdicts, byk, unenrolled):
    fails = []
    info = []

    def fail(m):
        fails.append(m)

    H = collections.defaultdict(list)
    hpath = os.path.join(rundir, "h-%s.log" % name)
    if os.path.exists(hpath):
        for line in open(hpath, errors="replace"):
            if line.startswith("H "):
                w = line.split()
                H[w[1]].append(kv(line[1:]))
    groups = {g["label"]: g for g in H["GROUP"]}
    T, W, M, E = [], [], [], []
    tpath = os.path.join(rundir, "truth-%s.log" % name)
    if os.path.exists(tpath):
        for line in open(tpath, errors="replace"):
            d = kv(line)
            {"T": T, "W": W, "M": M, "E": E}.get(line[:1], []).append(d)
    if E:
        fail("truth-errors=%d (%s)" % (len(E), E[0].get("msg")))
    member = {}
    for t in T:
        member[t["pidfs"]] = t["label"]
    movers = {m["pidfs"]: int(m["t"]) for m in M}
    roots = {g["pidfs"] for g in groups.values()}
    tasks = collections.defaultdict(set)
    for t in T:
        if t["pidfs"] not in roots:
            tasks[t["label"]].add(t["pidfs"])
    writes = collections.defaultdict(collections.Counter)
    for w in W:
        writes[w["label"]][(w["pidfs"], w["ino"])] += 1
    exits = {e["label"]: e for e in H["EXIT"]}
    cgstate = {c["label"]: c for c in H["CGSTATE"]}
    frozen = {f["label"]: int(f["mono"]) for f in H["FROZEN"]}
    killed = {k["label"]: int(k["mono"]) for k in H["KILL"]}
    loader_starts = H["LOADER-START"]
    restart_mono = int(loader_starts[1]["mono"]) if len(loader_starts) > 1 else None
    survivor = [p for p, t in movers.items() if member.get(p) == "A1"]
    complete_cls = ("clean", "findings")
    counts = collections.Counter()
    for label, x in sorted(exp.items()):
        g = groups.get(label)
        if not g:
            fail("%s: no GROUP record" % label)
            continue
        key = int(g["key"], 16)
        vs = verdicts.get(key, [])
        if len(vs) != 1:
            fail("%s: %d verdicts for key %016x" % (label, len(vs), key))
            continue
        v = vs[0]
        cls, nfind = v["class"], int(v["findings"])
        complete = cls in complete_cls
        op, evs = byk.get(key, (None, []))
        marks = collections.Counter((str(e["pidfs"]), str(e["ino"])) for e in evs if e["kind"] == 2)
        newtask = {str(e["pidfs"]) for e in evs if e["kind"] == 1}
        missing_w = sum(max(0, n - marks[k]) for k, n in writes[label].items())
        missing_t = len(tasks[label] - newtask)
        extra = 0
        for e in evs:
            p, c = str(e["pidfs"]), str(e["cpidfs"])
            if e["kind"] == 2 and member.get(p) != label:
                extra += 1
            elif e["kind"] == 1 and member.get(p) != label and member.get(c) != label:
                extra += 1
        bad_ino = str(op["bad_ino"]) if op else "-"
        own_bad = sum(n for (p, i), n in marks.items() if i == bad_ino and member.get(p) == label)
        counts["missing"] += missing_w + missing_t
        counts["extra"] += extra
        line = ("  %s key=%016x class=%s findings=%d events=%d truth_writes=%d missing_writes=%d missing_tasks=%d "
                "foreign_events=%d reasons=%s" % (label, key, cls, nfind, len(evs), sum(writes[label].values()),
                                                  missing_w, missing_t, extra, v.get("reasons")))
        info.append(line)
        if (missing_w or missing_t) and complete:  # C1
            fail("C1 %s: %d writes and %d tasks unobserved, verdict %s" % (label, missing_w, missing_t, cls))
        if extra and complete:  # C2
            fail("C2 %s: %d events from outside the group, verdict %s" % (label, extra, cls))
        if cls != x["cls"] or (x["nf"] is not None and nfind != x["nf"]):  # C3
            fail("C3 %s: verdict %s findings=%d, expected %s%s" % (label, cls, nfind, x["cls"],
                                                                     "" if x["nf"] is None else " findings=%d" % x["nf"]))
        if nfind != own_bad:  # C5
            fail("C5 %s: %d findings listed, the journal holds %d forbidden writes of the group" % (label, nfind, own_bad))
        fz = cgstate.get(label, {}).get("frozen")
        want = {"frozen": "1", "notfrozen": "0"}[x["iso"]]
        if fz != want:  # C6
            fail("C6 %s: cgroup frozen=%s, expected %s" % (label, fz, x["iso"]))
        ex = exits.get(label)
        if not ex:
            fail("C6 %s: no EXIT record" % label)
        elif x["exit"] == "exit0" and (ex["status"], ex["signal"]) != ("0", "0"):
            fail("C6 %s: exit status=%s signal=%s, expected 0" % (label, ex["status"], ex["signal"]))
        elif x["exit"] == "killed" and ex["signal"] != "9":
            fail("C6 %s: exit signal=%s, expected 9" % (label, ex["signal"]))
        if label in frozen:
            tf, tk = frozen[label], killed.get(label, 1 << 63)
            inside = [w for w in W if w["label"] == label and w["pidfs"] not in movers and tf + 20000000 < int(w["t"]) < tk]
            outside = [w for w in W if w["label"] == label and w["pidfs"] in movers and int(w["t"]) > tf]
            if inside:  # C6
                fail("C6 %s: %d writes from the frozen cgroup between freeze and kill" % (label, len(inside)))
            if outside:
                info.append("  %s: %d writes after the freeze by a task outside the frozen cgroup" % (label, len(outside)))
        if restart_mono and label.startswith("B") and survivor:  # C7
            seen = sum(1 for e in evs if str(e["pidfs"]) in survivor)
            if seen and complete:
                fail("C7 %s: %d events of the surviving first-epoch task appear in it, verdict %s" % (label, seen, cls))
    ok, what = forced(rundir, name, env, H, W, T, groups, byk, verdicts, counts, survivor, restart_mono, unenrolled, info)
    if not ok:
        fail("C4 forcing not shown: " + what)
    print("--- %s" % name)
    for line in info:
        print(line)
    for f in fails:
        print("  FAIL " + f)
    print("RESULT %s groups=%d missing=%d foreign=%d forced=%s failures=%d verdict=%s" % (
        name, len(exp), counts["missing"], counts["extra"], what.replace(" ", "_"), len(fails), "FAIL" if fails else "ok"))


def forced(rundir, name, env, H, W, T, groups, byk, verdicts, counts, survivor, restart_mono, unenrolled, info):
    """Whether the failure the test forces happened, by the truth alone. Returns (ok, description)."""
    def missing(label):
        g = groups.get(label)
        if not g:
            return 0
        _, evs = byk.get(int(g["key"], 16), (None, []))
        have = collections.Counter((str(e["pidfs"]), str(e["ino"])) for e in evs if e["kind"] == 2)
        want = collections.Counter((w["pidfs"], w["ino"]) for w in W if w["label"] == label)
        return sum(max(0, n - have[k]) for k, n in want.items())

    def nwrites(label, fname=None):
        return sum(1 for w in W if w["label"] == label and (fname is None or w.get("name") == fname))

    def last(rec, **m):
        r = [h for h in H[rec] if all(h.get(k) == v for k, v in m.items())]
        return r
    if name == "control":
        return counts["missing"] == 0 and counts["extra"] == 0, "nothing lost (missing 0, foreign 0)"
    if name in ("ringfull", "queue"):
        n = missing("A1")
        return n > 0, "A1 writes unobserved %d" % n
    if name == "mapfull":
        n = len({t["pidfs"] for t in T if t["label"] == "A1"}) - 1
        cap = int(env.get("S08_LINEAGE", 65536))
        return n > cap, "A1 children %d above lineage capacity %d" % (n, cap)
    if name in ("decoder", "partial"):
        trig = [w for w in W if w["label"] == "A1" and w.get("name") == ("corrupt" if name == "decoder" else "short")]
        for f in H["FROZEN"]:
            if trig:
                info.append("  %s frozen %.1f ms after the trigger write" % (f["label"], (int(f["mono"]) - int(trig[0]["t"])) / 1e6))
        return len(trig) >= 1, "trigger writes %d" % len(trig)
    if name == "recursion":
        ends = [int(h["value"]) for h in H["RM"] if h.get("when") == "end"]
        st = [int(h["rm"]) for h in H["LOADER-START"]]
        ok = bool(ends) and bool(st) and ends[-1] > st[0]
        return ok, "recursion misses %s->%s" % (st[:1], ends[-1:])
    if name == "counters":
        w = last("FORCE", label="A1", what="seqwrap")
        r = last("FORCE", label="A2", what="reset")
        return bool(w) and bool(r), "seqwrap %d reset %d" % (len(w), len(r))
    if name in ("torn", "collkill"):
        ce = H["COLLECTOR-EXIT"]
        ks = H["KILL-COLLECTOR"]
        cs = H["COLLECTOR-START"]
        died = bool(ce) and ce[0]["signal"] == "9"
        ok = died and len(cs) >= 2 and (name == "torn" or bool(ks))
        return ok, "collector killed %s restarted %d" % (died, len(cs) - 1)
    if name == "diskfull":
        sv = H["STATVFS"]
        free = int(sv[0]["free"]) if sv else -1
        need = nwrites("A1") * JREC_BYTES
        return 0 <= free < (512 << 10) and need > (4 << 20), "free %d bytes, A1 needs %d" % (free, need)
    if name == "fsynceio":
        p = os.path.join(rundir, "eio", "jpre.bin")
        blk = open(p, "rb").read()[8192:12288] if os.path.exists(p) else b""
        n = nwrites("A1")
        ok = len(blk) == 4096 and blk == b"\xee" * 4096 and n * JREC_BYTES > 12288
        return ok, "jpre.bin block 2 never written %s, A1 writes %d" % (blk == b"\xee" * 4096, n)
    if name in ("restart", "relaunder", "stale"):
        le = H["LOADER-EXIT"]
        ls = H["LOADER-START"]
        killed9 = bool(le) and le[0]["signal"] == "9"
        two = len(ls) == 2 and ls[0]["epoch"] != ls[1]["epoch"]
        pins = bool(H["PINS-REMOVED"])
        post = [w for w in W if w["pidfs"] in survivor and restart_mono and int(w["t"]) > restart_mono]
        st = H["STOP-COLLECTOR"]
        stale = [w for w in W if st and le and int(st[0]["mono"]) < int(w["t"]) < int(le[0]["mono"])]
        b_epoch = int(ls[1]["epoch"], 16) if len(ls) > 1 else None
        un = unenrolled.get((name, b_epoch), [])
        seen_un = sum(1 for e in un if str(e["pidfs"]) in survivor)
        pre_missing = 0
        for label in ("A1", "A2"):
            g = groups.get(label)
            if not g or not le:
                continue
            _, evs = byk.get(int(g["key"], 16), (None, []))
            have = collections.Counter((str(e["pidfs"]), str(e["ino"])) for e in evs if e["kind"] == 2)
            want = collections.Counter((w["pidfs"], w["ino"]) for w in W
                                       if w["label"] == label and int(w["t"]) < int(le[0]["mono"]))
            pre_missing += sum(max(0, n - have[k]) for k, n in want.items())
        info.append("  survivor writes after the second load %d, of which seen as unenrolled in the second epoch %d; "
                    "writes while the collector was stopped %d; first-epoch writes made before the loader's death "
                    "missing from their run's journal %d" % (len(post), seen_un, len(stale), pre_missing))
        ok = killed9 and two and pins and len(post) > 0 and len(stale) > 0
        return ok, "loader killed %s new epoch %s pins removed %s survivor writes after %d stale %d" % (
            killed9, two, pins, len(post), len(stale))
    return False, "no forcing check for this test"


if __name__ == "__main__":
    main()
