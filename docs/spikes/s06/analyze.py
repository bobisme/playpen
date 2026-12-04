#!/usr/bin/env python3
"""Check the S06 sensor's attribution against the driver's ground truth (bn-229s). Throwaway.

Usage: analyze.py RUNDIR TESTS.TXT. Reads RUNDIR/NAME.txt (the loader's events) and RUNDIR/truth.log.
Prints a block per test and one line `RESULT NAME ... verdict=V`.

Identity is the pidfs inode: the driver reads it with pidfd_open + fstat, the sensor from
task->thread_pid->ino. PIDs are only compared where a test is about them.
Checks, for every test:
  - every task the truth names (T and P records, not the group roots, which the loader enrolls after
    creating them) has exactly one newtask event, with the truth's run (a control: run 0), the truth's
    creator, and, where the truth has it, its PID namespace ID and PID in that namespace;
  - every marker write the truth names has its event(s), with the truth's run and writer;
  - no newtask or marker event carries a run the truth does not explain (an io-wq worker is explained
    by its thread group);
  - no event has the incomplete flag unless the test plants capacity failure;
  - no E record (a driver step failed) and no SHOULD-NOT-EXIST record;
  - no ring-buffer loss, except in ratesmall, where loss is the point and is accounted for.
"""
import collections
import os
import sys

PF_IO_WORKER = 0x10
PF_USER_WORKER = 0x4000
O_INCOMPLETE = 1


def kv(line):
    d = {}
    for tok in line.split()[1:]:
        if "=" in tok:
            k, v = tok.split("=", 1)
            d[k] = v
    return d


def num(d, k, default=0):
    try:
        return int(d.get(k, default))
    except ValueError:
        return default


def load_truth(path):
    by_test = collections.defaultdict(list)
    for line in open(path, errors="replace"):
        line = line.rstrip("\n")
        if not line or line[1:2] != " ":
            continue
        d = kv(line)
        d["_k"] = line[0]
        by_test[d.get("test", "?")].append(d)
    return by_test


def load_events(path):
    r = {"ev": [], "groups": [], "exit": [], "agg": [], "stats": {}, "lineage": {}, "mapinfo": [], "btf": {},
         "attach": None, "wall": None, "other": [], "progstat": {}}
    if not os.path.exists(path):
        return r
    for line in open(path, errors="replace"):
        line = line.rstrip("\n")
        w = line.split(" ", 1)[0]
        if w == "EV":
            r["ev"].append(kv(line))
        elif w == "GROUP":
            r["groups"].append(kv(line))
        elif w == "EXIT":
            r["exit"].append(kv(line))
        elif w == "MARKAGG":
            r["agg"].append(kv(line))
        elif w == "STATS":
            r["stats"] = {k: int(v) for k, v in kv(line).items()}
        elif w == "LINEAGE":
            r["lineage"] = {k: int(v) for k, v in kv(line).items()}
        elif w == "MAPINFO":
            r["mapinfo"].append(line)
        elif w == "BTFSIZE":
            p = line.split()
            r["btf"][p[1]] = int(p[2])
        elif w == "PROGSTAT":
            p = line.split()
            r["progstat"][p[2]] = num(kv(line), "recursion_misses")
        elif w == "ATTACH":
            r["attach"] = line
        elif w == "WALL":
            r["wall"] = num(kv(line), "ms")
        elif w in ("SIZEOF", "CONFIG"):
            r["other"].append(line)
    return r


class Check:
    def __init__(self, name):
        self.name = name
        self.c = collections.Counter()
        self.notes = []
        self.fail = []

    def bad(self, key, msg):
        self.c[key] += 1
        if self.c[key] <= 5:
            self.notes.append(f"  {key}: {msg}")

    def need(self, cond, msg):
        if not cond:
            self.fail.append(msg)


def analyze(name, E, truth):
    ck = Check(name)
    evs = E["ev"]
    newtask = collections.defaultdict(list)
    for e in evs:
        if e.get("kind") == "newtask":
            newtask[num(e, "pidfs")].append(e)
    marks = collections.defaultdict(list)
    for e in evs:
        if e.get("kind") == "mark":
            marks[num(e, "ino")].append(e)
    # task_free reports a missed second stage by birth, run and PID (the pidfs link is gone by then);
    # the analyzer links it to the truth by PID, only where that PID is unique in this test's truth
    stage2_missed = {(num(e, "run"), num(e, "pid")) for e in evs if e.get("kind") == "incident" and num(e, "a1") == 3}
    tid_tasks = collections.defaultdict(set)  # thread ID -> the distinct tasks (pidfs) that held it
    for t in truth:
        if t["_k"] == "T":
            tid_tasks[num(t, "tid")].add(num(t, "pidfs"))
        elif t["_k"] == "P":
            tid_tasks[num(t, "child_pid")].add(num(t, "child_pidfs"))
    roots = {num(g, "pidfs"): num(g, "run") for g in E["groups"]}
    root_pids = {num(g, "pid") for g in E["groups"]}
    runs = {r for r in roots.values() if r > 0}
    incident_ok = name == "capincident"

    # duplicate pidfs among newtask events: an identity reused
    dup = sum(1 for k, v in newtask.items() if k and len(v) > 1)
    if dup:
        ck.bad("pidfs_reused", f"{dup} pidfs inodes with more than one newtask")

    # tasks the truth names
    tasks = {}  # pidfs -> truth record
    for t in truth:
        if t["_k"] == "T":
            p = num(t, "pidfs")
            if t.get("role") == "SHOULD-NOT-EXIST":
                ck.bad("should_not_exist", str(t))
                continue
            if p in roots:
                # a group root: created by the loader before enrollment
                if roots[p] != num(t, "run"):
                    ck.bad("root_mismatch", f"group root {p} run {roots[p]} truth {t.get('run')}")
                continue
            if not p:
                ck.bad("truth_no_pidfs", str(t))
                continue
            tasks.setdefault(p, t)
        elif t["_k"] == "E":
            ck.bad("driver_error", " ".join(f"{k}={v}" for k, v in t.items() if k != "_k"))
    for t in truth:  # the parent's view, where the child wrote nothing (or after its own record)
        if t["_k"] == "P":
            p = num(t, "child_pidfs")
            if p in tasks and (num(tasks[p], "run") != num(t, "run") or num(tasks[p], "creator") != num(t, "creator")):
                ck.bad("truth_disagrees", f"parent and child records differ for pidfs {p}")
            tasks.setdefault(p, {"run": t["run"], "creator": t["creator"], "role": t["role"], "pid": t["child_pid"], "_k": "P"})
    truth_roots = {num(t, "pidfs") for t in truth if t["_k"] == "T" and num(t, "pidfs") in roots}
    for p, r in roots.items():
        if p not in truth_roots:
            ck.bad("root_unrecorded", f"group root pidfs {p} wrote no truth")

    roles = collections.Counter()
    for p, t in tasks.items():
        roles[t.get("role")] += 1
        want = num(t, "run")
        es = newtask.get(p, [])
        if not es:
            # the second stage did not run: acceptable only as a reported incident (an enrolled task's
            # task_free names it) or, for a control, within the program's counted recursion misses
            tp = num(t, "tid") if t["_k"] == "T" else num(t, "pid")  # task->pid is the thread's ID
            if want > 0 and (want, tp) in stage2_missed and len(tid_tasks[tp]) == 1:
                ck.c["stage2_missed_reported"] += 1
            elif want == 0:
                ck.c["control_newtask_skipped"] += 1
            else:
                ck.bad("missing_newtask", f"{t.get('role')} pidfs={p} run={want}, no newtask and no incident")
            continue
        e = es[0]
        got = num(e, "run")
        if got != want:
            if want > 0 and got == 0:
                ck.bad("missing_origin", f"{t.get('role')} pidfs={p} want run {want}, newtask run 0")
            else:
                ck.bad("false_attribution", f"{t.get('role')} pidfs={p} want run {want}, newtask run {got}")
        cr = num(t, "creator")
        if cr and num(e, "cpidfs") != cr:
            ck.bad("lineage_wrong", f"{t.get('role')} pidfs={p} creator {cr}, sensor {e.get('cpidfs')}")
        if t["_k"] == "T":
            if num(t, "pidns") and num(e, "nsid") != num(t, "pidns"):
                ck.bad("pidns_wrong", f"{t.get('role')} pidfs={p} pidns {t.get('pidns')}, sensor {e.get('nsid')}")
            if num(t, "pidns") and num(e, "nspid") != num(t, "tid"):
                ck.bad("nspid_wrong", f"{t.get('role')} pidfs={p} tid {t.get('tid')}, sensor nspid {e.get('nspid')}")
        if num(e, "fl") & O_INCOMPLETE:
            ck.c["incomplete_tasks"] += 1
            if not incident_ok:
                ck.bad("unexpected_incident", f"{t.get('role')} pidfs={p}")

    # marker writes the truth names
    mrec = {}
    for t in truth:
        if t["_k"] != "M":
            continue
        ino = num(t, "ino")
        mrec[ino] = t
        if num(t, "w") != 1:
            ck.bad("marker_write_failed", str(t))
            continue
        es = marks.get(ino, [])
        want = num(t, "run")
        if not es:
            ck.bad("missing_mark_event", f"{t.get('role')} ino={ino}")
            continue
        if t.get("via") == "write" and len(es) != 1:
            ck.bad("mark_event_count", f"{t.get('role')} ino={ino}: {len(es)} events")
        for e in es:
            got = num(e, "run")
            if got != want:
                if want > 0 and got == 0:
                    ck.bad("missing_origin", f"mark {t.get('role')} ino={ino} want run {want}, event run 0")
                else:
                    ck.bad("false_attribution", f"mark {t.get('role')} ino={ino} want run {want}, event run {got}")
            if t.get("via") == "iou":
                if num(e, "tgid") != num(t, "tgid") or not e.get("comm", "").startswith("iou-wrk"):
                    ck.bad("writer_wrong", f"iou mark ino={ino} tgid {e.get('tgid')} comm {e.get('comm')}")
                else:
                    ck.c["iou_worker_marks"] += 1
            elif num(e, "pidfs") != num(t, "pidfs"):
                ck.bad("writer_wrong", f"mark {t.get('role')} ino={ino} pidfs {t.get('pidfs')}, sensor {e.get('pidfs')}")
            if num(e, "fl") & O_INCOMPLETE:
                ck.c["incomplete_marks"] += 1
                if not incident_ok:
                    ck.bad("unexpected_incident", f"mark ino={ino}")
            else:
                ck.c["clean_marks"] += 1
            ck.c["marks_checked"] += 1

    # the reverse: attributed events the truth does not explain
    run_tgids = collections.defaultdict(set)
    for t in truth:
        if t["_k"] in ("T", "M") and num(t, "run") > 0:
            run_tgids[num(t, "run")].add(num(t, "pid") or num(t, "tgid"))
    for e in evs:
        k = e.get("kind")
        r = num(e, "run")
        if k not in ("newtask", "mark") or r == 0:
            continue
        if r not in runs:
            ck.bad("false_attribution", f"{k} with run {r}, not a run of this test: {e}")
            continue
        if k == "newtask":
            p = num(e, "pidfs")
            if p in tasks:
                continue
            if num(e, "tf") & PF_IO_WORKER and num(e, "tgid") in run_tgids[r]:
                ck.c["iou_workers_attributed"] += 1
                continue
            ck.bad("unexplained_task", f"newtask run {r} pid {e.get('pid')} comm {e.get('comm')} pidfs {p}")
        else:
            if num(e, "ino") not in mrec and name not in ("rate", "ratesmall"):
                ck.bad("unexplained_mark", f"mark run {r} ino {e.get('ino')} comm {e.get('comm')}")

    # io-wq workers of control groups must stay unattributed
    for e in evs:
        if e.get("kind") == "newtask" and num(e, "tf") & PF_IO_WORKER:
            ck.c["iou_workers_seen"] += 1

    lineage_births(name, E, truth, tasks, newtask, ck)

    misses = E["progstat"].get("task_newtask", 0)
    skipped = ck.c["stage2_missed_reported"] + ck.c["control_newtask_skipped"]
    if skipped > misses:
        ck.bad("missing_newtask", f"{skipped} tasks without a newtask event, but task_newtask counted {misses} recursion misses")
    st = E["stats"]
    if name != "ratesmall" and st.get("reserve_fail", 0):
        ck.bad("ring_loss", f"reserve_fail={st.get('reserve_fail')}")
    if st.get("newtask_missing", 0) and name != "plant":
        ck.bad("newtask_missing", f"sensor counted {st.get('newtask_missing')} children of enrolled tasks without origin")

    # fexit/vfs_write against the truth's completed one-byte writes to /mark (write(2) and pwrite only)
    nwrites = sum(1 for t in truth if t["_k"] == "M" and t.get("via") == "write" and num(t, "w") == 1)
    nwrites += sum(num(t, "writes") for t in truth if t["_k"] == "C")
    ck.c["truth_writes"] = nwrites
    ck.c["fexit_seen"] = st.get("fexit_mark_writes", 0)
    ck.c["fexit_misses"] = E["progstat"].get("x_vfs_write", 0)
    if ck.c["fexit_seen"] > nwrites:
        ck.bad("fexit_overcount", f"fexit counted {ck.c['fexit_seen']} marker writes, truth has {nwrites}")
    extra = specific(name, E, truth, tasks, newtask, marks, ck)
    total_bad = {k: v for k, v in ck.c.items() if k in BAD}
    return ck, roles, extra, total_bad


def lineage_births(name, E, truth, tasks, newtask, ck):
    """Check the sensor's own lineage (each run task's birth and parent_birth, as copied in task_alloc)
    against the truth's creator, by an identity the sensor never saw: the creator's pidfs inode.

    The births a pidfs inode carried are taken from the sensor's events of that task (newtask, mark,
    exec, all of which carry the task's stored birth), from the loader's enrollment of a group root,
    and, for a task whose second stage was skipped, from its task_free incident linked by a thread ID
    unique in this test's truth. A child's (birth, parent_birth) comes from its newtask event, else from
    that incident. The check: parent_birth is a birth its creator's pidfs carried. Verified when the
    creator carried exactly one birth; ambiguous when it carried several (a non-leader exec moves the
    leader's pidfs onto the exec'ing thread, which has its own birth); unverified when either side has
    no event.
    """
    evs = E["ev"]
    births = collections.defaultdict(set)  # pidfs -> births seen on it
    order = collections.defaultdict(list)  # pidfs -> (event index, birth), in ring order
    for g in E["groups"]:
        r = num(g, "run")
        if r > 0:
            b = (1 << 63) | (r << 32) | num(g, "g")
            births[num(g, "pidfs")].add(b)
            order[num(g, "pidfs")].append((-1, b))
    nt_index = {}
    for i, e in enumerate(evs):
        if e.get("kind") in ("newtask", "mark", "exec") and num(e, "run") > 0 and num(e, "pidfs"):
            births[num(e, "pidfs")].add(num(e, "birth"))
            order[num(e, "pidfs")].append((i, num(e, "birth")))
        if e.get("kind") == "newtask":
            nt_index.setdefault(num(e, "pidfs"), i)
    tid_tasks = collections.defaultdict(set)
    for p, t in tasks.items():
        tid_tasks[num(t, "tid") if t["_k"] == "T" else num(t, "pid")].add(p)
    for t in truth:
        if t["_k"] == "T":
            tid_tasks[num(t, "tid")].add(num(t, "pidfs"))
    incident = {}  # pidfs -> (birth, pbirth), linked through a unique thread ID
    for e in evs:
        if e.get("kind") == "incident" and num(e, "a1") == 3:
            ps = tid_tasks.get(num(e, "pid"), set())
            if len(ps) == 1:
                p = next(iter(ps))
                incident[p] = (num(e, "birth"), num(e, "pbirth"))
                births[p].add(num(e, "birth"))
    seen_birth = {}
    for p, t in tasks.items():
        if num(t, "run") <= 0:
            continue
        es = newtask.get(p, [])
        if es and num(es[0], "run") > 0:
            b, pb, via = num(es[0], "birth"), num(es[0], "pbirth"), "newtask"
        elif p in incident:
            (b, pb), via = incident[p], "incident"
        else:
            ck.c["lineage_unverified"] += 1
            if ck.c["lineage_unverified"] <= 5:
                ck.notes.append(f"  lineage_unverified: {t.get('role')} pidfs={p}: no newtask and no linked incident")
            continue
        if b in seen_birth and seen_birth[b] != p:
            ck.bad("birth_reused", f"birth {b} on pidfs {seen_birth[b]} and {p}")
        seen_birth[b] = p
        if b not in births[p]:
            ck.bad("birth_inconsistent", f"{t.get('role')} pidfs={p} birth {b} not among its events' {sorted(births[p])}")
        cr = num(t, "creator")
        cb = births.get(cr, set())
        if not cb:
            ck.c["lineage_unverified"] += 1
            if ck.c["lineage_unverified"] <= 5:
                ck.notes.append(f"  lineage_unverified: {t.get('role')} pidfs={p}: creator {cr} has no birth in the events")
        elif pb not in cb:
            ck.bad("parent_birth_wrong", f"{t.get('role')} pidfs={p} ({via}) parent_birth {pb}, creator {cr} carried {sorted(cb)}")
        elif len(cb) == 1:
            ck.c["lineage_verified"] += 1
            ck.c["lineage_verified_" + via] += 1
        else:
            # the creator's pidfs carried several births: take the last one seen before the child's newtask
            before = [b2 for i, b2 in order[cr] if i < nt_index.get(p, -1)]
            if via == "newtask" and before and before[-1] == pb:
                ck.c["lineage_verified"] += 1
                ck.c["lineage_verified_newtask"] += 1
                ck.c["lineage_verified_by_order"] += 1
                ck.notes.append(f"  lineage by event order: {t.get('role')} pidfs={p}: creator {cr} carried births "
                                f"{sorted(cb)}; the last before the child's newtask was its parent_birth {pb}")
            elif via == "newtask" and before:
                ck.bad("parent_birth_wrong", f"{t.get('role')} pidfs={p}: parent_birth {pb}, creator's last birth before it {before[-1]}")
            else:
                ck.c["lineage_ambiguous"] += 1
                ck.notes.append(f"  lineage_ambiguous: {t.get('role')} pidfs={p}: creator {cr} carried births {sorted(cb)}, "
                                f"parent_birth {pb} is one of them")


BAD = {"pidfs_reused", "birth_reused", "birth_inconsistent", "parent_birth_wrong", "truth_disagrees", "worker_unmatched", "worker_flags", "cgroup_wrong", "should_not_exist", "root_mismatch", "truth_no_pidfs", "driver_error", "root_unrecorded",
       "missing_newtask", "missing_origin", "false_attribution", "lineage_wrong", "pidns_wrong", "nspid_wrong",
       "unexpected_incident", "marker_write_failed", "missing_mark_event", "mark_event_count", "writer_wrong",
       "unexplained_task", "unexplained_mark", "ring_loss", "newtask_missing", "fexit_overcount"}


def specific(name, E, truth, tasks, newtask, marks, ck):
    out = []
    st = E["stats"]
    info = [t for t in truth if t["_k"] in ("I", "A", "X", "W", "R", "C")]
    if name == "storm":
        per = collections.Counter((t.get("run"), t.get("role")) for t in tasks.values())
        out.append("tasks by (run, role): " + ", ".join(f"{k[0]}/{k[1]}={v}" for k, v in sorted(per.items())))
        ck.need(all(per[(r, "leaf")] == 1080 and per[(r, "quick")] == 120 for r in ("0", "1", "2")),
                "storm: want 1080 leaves and 120 quick children per group")
    if name in ("threads", "plant"):
        n = sum(1 for t in tasks.values() if str(t.get("role", "")).startswith("thread"))
        out.append(f"thread records (incl. thread-child) {n}")
        ck.need(n == 2 * (8 + 16 + 1), f"{name}: want 50 thread records over two groups, got {n}")
    if name == "iouring":
        ws = [t for t in info if t["_k"] == "W"]
        iw = [t for t in info if t["_k"] == "I"]
        out.append(f"workers listed in /proc: {len(ws)}; " + "; ".join(f"run {t['run']} bad={t['bad']} listed={t['workers_listed']}" for t in iw))
        for w in ws:
            p = num(w, "pidfs")
            es = newtask.get(p, [])
            if not p or not es:
                ck.bad("worker_unmatched", f"worker tid {w.get('tid')} pidfs {p} pidfd_errno {w.get('pidfd_errno')}")
                continue
            e = es[0]
            if num(e, "run") != num(w, "run"):
                ck.bad("false_attribution" if num(e, "run") else "missing_origin", f"worker tid {w.get('tid')} run {e.get('run')} want {w.get('run')}")
            if not (num(e, "tf") & PF_IO_WORKER and num(e, "tf") & PF_USER_WORKER):
                ck.bad("worker_flags", f"worker tid {w.get('tid')} flags {e.get('tf')}")
            ck.c["workers_matched"] += 1
        ck.need(ck.c["iou_worker_marks"] == 32, f"iouring: want 32 worker-written marks, got {ck.c['iou_worker_marks']}")
        ck.need(ck.c["workers_matched"] >= 2 and ck.c["workers_matched"] == len(ws), "iouring: every listed worker matched")
        ck.need(all(t.get("bad") == "0" for t in iw), "iouring: every async write returned 1")
    if name == "intocg":
        tgt = {t["run"]: num(t, "cg") for t in info if t.get("what") == "target"}
        own = {t["run"]: num(t, "own_cg") for t in info if t.get("what") == "target"}
        fork_tp = {num(e, "pidfs"): e for e in E["ev"] if e.get("kind") == "forktp"}
        rows = collections.Counter()
        for p, t in tasks.items():
            if t["_k"] != "T":
                continue
            es = newtask.get(p, [])
            if not es:
                continue
            e = es[0]
            role = t.get("role")
            want_cg = tgt[t["run"]] if role == "intocg" else own[t["run"]]
            cga, cgn = num(e, "cga"), num(e, "cgn")
            ok_truth = num(t, "cg") == want_cg
            f = fork_tp.get(p)
            rows[(t["run"], role, "alloc=" + ("root" if cga == 1 else str(cga) if cga else "none"),
                  "newtask=" + ("child" if cgn == want_cg else "other"),
                  "parent=" + ("same" if num(e, "cgc") == want_cg else "other"),
                  "forktp=" + ("-" if not f else "child" if num(f, "cgn") == want_cg else "other"),
                  "truth=" + ("ok" if ok_truth else "other"))] += 1
            if cgn != num(t, "cg"):
                ck.bad("cgroup_wrong", f"{role} pidfs {p} newtask cg {cgn}, truth {t.get('cg')}")
            if not ok_truth:
                ck.bad("cgroup_wrong", f"{role} pidfs {p} truth cg {t.get('cg')} not the expected {want_cg}")
        for k, v in sorted(rows.items()):
            out.append("  " + " ".join(k) + f": {v}")
        out.append(f"target cgroup {tgt}, groups' own {own}")
        ck.need(sum(rows.values()) == 80, f"intocg: want 80 children checked, got {sum(rows.values())}")
    if name == "inject":
        att = [t for t in info if t["_k"] == "A" and t.get("run") == "1"]
        by = collections.Counter((t["what"], t["ret"], t["errno"]) for t in att)
        out.append("attempts by (what, ret, errno): " + ", ".join(f"{k}={v}" for k, v in sorted(by.items())))
        root = [g for g in E["groups"] if g.get("run") == "1"][0]
        kids = [e for e in E["ev"] if e.get("kind") == "newtask" and num(e, "cpidfs") == num(root, "pidfs")]
        refused = [e for e in E["ev"] if e.get("kind") == "refuse" and num(e, "a1") == 1]
        after = [t for t in info if t.get("what") == "children-after"]
        out.append(f"newtask events created by the injected root: {len(kids)}; refuse events: {len(refused)}; "
                   f"stats refuse_storage={st.get('refuse_storage')}; children after: {after[0] if after else None}")
        ck.need(by[("fork", "-1", "12")] == 5 and by[("clone3", "-1", "12")] == 2, "inject: fork and clone3 fail with ENOMEM")
        ck.need(sum(v for k, v in by.items() if k[0] == "thread" and k[1] == "-1") == 3, "inject: thread creation fails")
        ck.need(not kids, "inject: no child created by the injected task")
        ck.need(len(refused) == 10 == st.get("refuse_storage"), "inject: 10 refusals recorded")
        ck.need(after and after[0].get("ret") == "-1" and after[0].get("errno") == "10", "inject: no child to wait for")
    if name == "nonleader":
        for x in (t for t in info if t["_k"] == "X"):
            r = [g for g in E["groups"] if g.get("run") == x["run"]][0]
            same = num(x, "pidfs_now") == num(r, "pidfs")
            out.append(f"run {x['run']}: after the exec the thread has pid {x['pid']} (was tid {x['tid_was']}), "
                       f"pidfs {'= the leader' if same else '!= the leader'}")
            ck.need(same, "nonleader: the exec'ing thread takes the leader's pidfs")
        ex = [e for e in E["ev"] if e.get("kind") == "exec" and num(e, "a1") != num(e, "pid")]
        out.append(f"exec events with old_pid != pid (enrolled only): {len(ex)}")
        ck.need(len(ex) == 1, "nonleader: one enrolled non-leader exec")
    if name == "reparent":
        rp = [t for t in info if t.get("what") == "reparented"]
        for t in rp:
            out.append(f"run {t['run']} {t['tag']}: new parent {t['ppid']} (wanted {t['want']})")
            ck.need(t["ppid"] == t["want"], f"reparent {t['tag']}: reparented as intended")
        ck.need(len(rp) == 4, "reparent: four orphans")
    if name == "creds":
        for t in info:
            if t["_k"] == "X":
                out.append(f"run {t['run']} after set-user-ID exec: uid {t['uid']} euid {t['euid']}")
                ck.need(t["euid"] == "0" and t["uid"] == "1000", "creds: set-user-ID exec raised euid")
        for t in tasks.values():
            if t.get("role") in ("uid1000", "cred-thread"):
                ck.need(t.get("uid") == "1000", f"creds: {t.get('role')} runs as 1000")
    if name == "pidns":
        lv = collections.Counter((t.get("run"), t.get("role"), t.get("tid")) for t in tasks.values())
        out.append("ns PIDs by (run, role, tid): " + ", ".join(f"{k}" for k in sorted(lv)))
        ck.need(sum(1 for t in tasks.values() if t.get("role", "").startswith("pidns")) == 8, "pidns: 8 nested tasks")
    if name == "cgmove":
        ctl_marks = [t for t in truth if t["_k"] == "M" and t.get("role") == "ctl"]
        moved = [t for t in truth if t["_k"] == "M" and t.get("role") in ("in-ctl-cg", "child-in-ctl")]
        same_cg = 0
        for m in moved:
            for e in marks.get(num(m, "ino"), []):
                if any(num(e, "cgc") == num(c, "cg") for c in ctl_marks[:1]):
                    same_cg += 1
        tmp = [num(t, "id") for t in info if t["_k"] == "R" and t.get("kind") == "cgroup"]
        out.append(f"run marks written from the control's cgroup: {same_cg} of {len(moved)}; control marks: {len(ctl_marks)}; "
                   f"tmpcg ids {tmp}")
        ck.need(same_cg == len(moved) == 2, "cgmove: the run wrote from the control's cgroup")
        ck.need(len(set(tmp)) == len(tmp) == 3, "cgmove: a re-made cgroup has a new ID")
    if name == "short":
        n = collections.Counter((t.get("run"), t.get("role")) for t in tasks.values())
        out.append("children by (run, role): " + ", ".join(f"{k}={v}" for k, v in sorted(n.items())))
        ck.need(sum(n.values()) == 800, "short: 800 children")
    if name == "idreuse":
        for kind in ("cgroup", "uts", "ipc", "net", "pid"):
            rs = [t for t in info if t["_k"] == "R" and t.get("kind") == kind]
            ids = [num(t, "id") for t in rs]
            inos = [num(t, "ino") for t in rs if "ino" in t]
            dup_id = len(ids) - len(set(ids))
            dup_ino = len(inos) - len(set(inos))
            out.append(f"{kind}: {len(rs)} made; IDs repeated {dup_id}" + (f"; nsfs inodes repeated {dup_ino} ({len(set(inos))} distinct)" if inos else ""))
            ck.need(len(rs) == 300 and dup_id == 0 and all(ids), f"idreuse: {kind} IDs never repeat")
            if kind != "cgroup":
                ck.c[f"{kind}_ino_repeats"] = dup_ino
    if name == "live":
        made = [num(t, "made") for t in info if t.get("what") == "live"]
        lin = E["lineage"]
        out.append(f"children alive at once: {made}; live-lineage entries, most sampled: {lin.get('max_sampled')}; at end: {lin.get('live_at_end')}")
        ck.need(made and made[0] == 6000 and lin.get("max_sampled", 0) >= 6000, "live: 6000 children held, all in the lineage map")
    if name == "pidreuse":
        pid_runs = collections.defaultdict(set)
        for t in tasks.values():
            if t.get("role") == "churn":
                pid_runs[num(t, "pid")].add(t.get("run"))
        shared = [p for p, rs in pid_runs.items() if len(rs) > 1]
        run_pids = {p for p, rs in pid_runs.items() if "1" in rs}
        naive = 0
        for t in truth:
            if t["_k"] == "M" and t.get("run") == "0" and num(t, "tgid") in run_pids:
                naive += 1
        nruns = collections.Counter(t.get("run") for t in tasks.values())
        out.append(f"children by run {dict(nruns)}; distinct PIDs {len(pid_runs)}; PIDs used by both run 1 and the control: {len(shared)}")
        out.append(f"control markers whose PID a run-1 task also held (what a PID-keyed origin would misattribute): {naive}")
        ck.need(len(shared) > 100, "pidreuse: PIDs were reused across origins")
    if name in ("capacity", "capincident"):
        att = [t for t in info if t["_k"] == "A"]
        okk = sum(1 for t in att if num(t, "ret") > 0)
        fails = collections.Counter(t["errno"] for t in att if num(t, "ret") < 0)
        caps = [t for t in tasks.values() if t.get("role") == "cap"]
        inc_t = sum(1 for t in caps if any(num(e, "fl") & O_INCOMPLETE for e in newtask.get(num(t, "pidfs"), [])))
        out.append(f"forks: {okk} succeeded, failed by errno {dict(fails)}; children recorded {len(caps)}; "
                   f"children marked incomplete {inc_t}; stats refuse_capacity={st.get('refuse_capacity')} incident={st.get('incident')}; "
                   f"lineage max_entries {[m.split()[-1] for m in E['mapinfo'] if 'lineage max_entries' in m]}")
        out.append(f"marker writes: clean {ck.c['clean_marks']}, incomplete {ck.c['incomplete_marks']}")
        if name == "capacity":
            ck.need(fails.get("12", 0) > 0 and fails.get("12") == st.get("refuse_capacity") and okk == len(caps)
                    and okk + fails["12"] == 100 and inc_t == 0, "capacity: excess forks refused with ENOMEM, every created child attributed")
        else:
            ck.need(okk == 100 and inc_t > 0 and inc_t == st.get("incident") and ck.c["incomplete_marks"] == inc_t,
                    "capincident: all forks succeed, the excess marked incomplete with an incident each, their writes incomplete")
            ck.need(ck.c["clean_marks"] == 100 - inc_t, "capincident: the rest clean")
    if name in ("rate", "ratesmall"):
        cs = [t for t in info if t["_k"] == "C"]
        writes = sum(num(t, "writes") for t in cs)
        ns = max((num(t, "ns") for t in cs), default=0)
        got = collections.Counter()
        wrong = 0
        for a in E["agg"]:
            got[num(a, "ino")] += num(a, "n")
            if num(a, "run") != 1 or num(a, "fl") & O_INCOMPLETE:
                wrong += num(a, "n")
        recv = sum(got[num(t, "ino")] for t in cs)
        loss = st.get("reserve_fail", 0)
        rate = writes / (ns / 1e9) if ns else 0
        out.append(f"writers {len(cs)}; writes {writes} in {ns/1e9:.2f} s = {rate:,.0f} marker events/s offered; "
                   f"received {recv}; ring reservation failures {loss}; wrongly attributed {wrong}")
        ck.need(len(cs) == 4 and wrong == 0, f"{name}: four writers, every received event attributed")
        if name == "rate":
            ck.need(recv == writes and loss == 0, "rate: every write's event received, none lost")
        else:
            ck.need(recv < writes and recv + loss >= writes, "ratesmall: loss happened and every lost write is counted as a reservation failure")
            out.append("coverage for this load: incomplete (ring loss counted)" if loss else "coverage: no loss")
    return out


def main():
    rd, tests = sys.argv[1], sys.argv[2]
    names = [l.split("|", 1)[0] for l in open(tests) if l.strip() and not l.startswith("#")]
    truth = load_truth(os.path.join(rd, "truth.log"))
    fails = 0
    corpus = collections.Counter()
    pidfs_seen = collections.Counter()
    for n in names:
        E = load_events(os.path.join(rd, n + ".txt"))
        ck, roles, extra, bad = analyze(n, E, truth.get(n, []))
        for e in E["ev"]:
            if e.get("kind") == "newtask":
                pidfs_seen[num(e, "pidfs")] += 1
        if n != "plant":
            corpus["tests"] += 1
            corpus["tasks"] += sum(roles.values())
            corpus["marks"] += ck.c["marks_checked"]
            for k in ("false_attribution", "missing_origin", "missing_newtask", "stage2_missed_reported",
                      "lineage_verified", "lineage_verified_incident", "lineage_verified_by_order", "lineage_ambiguous",
                      "lineage_unverified",
                      "parent_birth_wrong",
                      "control_newtask_skipped", "incomplete_tasks", "incomplete_marks", "truth_writes", "fexit_seen",
                      "fexit_misses"):
                corpus[k] += ck.c.get(k, 0)
            corpus["newtask_recursion_misses"] += E["progstat"].get("task_newtask", 0)
            corpus["forktp_recursion_misses"] += E["progstat"].get("fork_tp", 0)
            corpus["exec_recursion_misses"] += E["progstat"].get("exec_tp", 0)
            corpus["lsm_recursion_misses"] += sum(v for k, v in E["progstat"].items() if k in ("task_alloc", "task_free", "file_permission"))
        st = E["stats"]
        print(f"== {n}: {E['attach']}; events {len(E['ev'])}; wall {E['wall']} ms; stats {st}")
        print(f"  tasks checked {sum(roles.values())} by role {dict(roles)}; marks checked {ck.c['marks_checked']}")
        print(f"  second stage skipped: enrolled tasks {ck.c['stage2_missed_reported']} (each reported by task_free), "
              f"controls {ck.c['control_newtask_skipped']}; recursion misses by program "
              f"{ {k: v for k, v in E['progstat'].items() if v} }; incidents for a missed second stage "
              f"{sum(1 for e in E['ev'] if e.get('kind') == 'incident' and num(e, 'a1') == 3)}")
        print(f"  lineage (birth, parent_birth) against the truth's creator: verified {ck.c['lineage_verified']} "
              f"(from newtask {ck.c['lineage_verified_newtask']}, from a task_free incident {ck.c['lineage_verified_incident']}, "
              f"of which by event order {ck.c['lineage_verified_by_order']}), "
              f"ambiguous {ck.c['lineage_ambiguous']}, unverified {ck.c['lineage_unverified']}, wrong {ck.c['parent_birth_wrong']}")
        print(f"  fexit/vfs_write: marker writes {ck.c['truth_writes']} by the truth, counted {ck.c['fexit_seen']}, "
              f"not counted {ck.c['truth_writes'] - ck.c['fexit_seen']}, program recursion misses {ck.c['fexit_misses']}")
        for x in extra:
            print("  " + x)
        for note in ck.notes:
            print(note)
        for f in ck.fail:
            print("  NOT MET: " + f)
        counts = " ".join(f"{k}={ck.c.get(k, 0)}" for k in ("false_attribution", "missing_origin", "missing_newtask", "stage2_missed_reported",
                                                              "lineage_wrong", "writer_wrong", "unexplained_task", "lineage_verified", "parent_birth_wrong"))
        others = {k: v for k, v in bad.items() if k not in ("false_attribution", "missing_origin", "missing_newtask",
                                                             "lineage_wrong", "writer_wrong", "unexplained_task", "lineage_verified", "parent_birth_wrong")}
        clean = not bad and not ck.fail
        if n == "plant":
            verdict = "planted-detected" if ck.c.get("missing_origin", 0) > 0 else "planted-missed"
        else:
            verdict = "ok" if clean else "FAIL"
        if verdict not in ("ok", "planted-detected"):
            fails += 1
        print(f"RESULT {n} tasks={sum(roles.values())} marks={ck.c['marks_checked']} {counts} other={others or 0} "
              f"unmet={len(ck.fail)} verdict={verdict}")
        if n in ("live", "rate"):
            for m in E["mapinfo"]:
                print("  " + m)
            print(f"  BTF sizes {E['btf']}; {' '.join(E['other'])}")
    dups = sum(1 for k, v in pidfs_seen.items() if v > 1)
    print(f"CORPUS (all tests but plant, one boot) {dict(corpus)}; newtask events of every test {sum(pidfs_seen.values())}, "
          f"distinct pidfs {len(pidfs_seen)}, pidfs on more than one newtask {dups}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
