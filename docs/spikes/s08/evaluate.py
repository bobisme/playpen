#!/usr/bin/env python3
"""S08 evaluator (bn-253y). Throwaway. Classifies each run journal as clean, findings or incomplete.

Usage: evaluate.py RUNDIR [--plant NAME[,NAME...]]
Reads every run journal (RUNDIR/j-*.bin, RUNDIR/tiny/j-*.bin, RUNDIR/eio/j-*.bin, RUNDIR/eio/jpre.bin) as it
reached the disk, and the collectors' status logs (RUNDIR/cstatus-*.log). Prints one VERDICT line per
journal.

The rule under test: a run is clean only if its journal proves complete observation. Any of these makes it
incomplete, whatever else the journal says; findings already recorded stay listed:
  - a record that fails its magic, CRC or journal sequence number, or bytes after the last good record
    (a torn or unwritten tail), unless the journal ended with CLOSE;
  - no OPEN first, or no CLOSE;
  - an event of another epoch or run; event sequence numbers that are not each of (seq0, highest] exactly
    once (a hole, a duplicate, a regression, a wrap); they are checked as a set, since records of one run
    can reach the ring out of order;
  - an incident event (a failed lineage insertion, a second stage that never ran);
  - any GAP record, attributable or not; a RESUME (the collector restarted while the run was open); an
    EPOCHLOST (the sensor's maps were lost while the run was open); a STOP (the collector stopped while
    the run was open);
  - a counter snapshot with a loss counter above 0, a counter lower than in the snapshot before (reset or
    wrap), a snapshot read from another epoch, more recursion misses than at enrollment, or more decoder
    errors than in the run's first snapshot;
  - a CLOSE whose basis is not the sensor's live count reaching 0 in the run's own epoch, whose counters
    show loss, or whose sequence counter is not the last event's (records lost at the tail);
  - a status-log line naming the run's key: a failed write or fsync, a full disk, or an event that arrived
    after the run's CLOSE (the closure is then reclassified, never trusted).
A run with none of these is `findings` if it has events writing the forbidden file, else `clean`.

Plants (deliberately broken evaluators, for plants.sh; the analyzer must catch each):
  unattr        ignores loss that is not attributed to the run (decoder errors, recursion misses)
  trust-close   takes any CLOSE as closure and ignores RESUME, EPOCHLOST and STOP
  trust-journal ignores everything but OPEN, events and CLOSE
  drop-findings lists no findings for an incomplete run
"""
import glob
import os
import struct
import sys
import zlib

J_MAGIC = 0x4A383053
EV_MAGIC = 0x45383053
HDR = struct.Struct("<IHHQQII")
EV = struct.Struct("<IHH10Q4I16s")
OPEN = struct.Struct("<8Q8s48s24s")
CNT = struct.Struct("<9Q")
GAPS = struct.Struct("<4Q")
CLOSE = struct.Struct("<Q9Q")
(J_OPEN, J_EVENT, J_COUNTERS, J_GAP, J_ISOLATE, J_RESUME, J_EPOCHLOST, J_END, J_CLOSE, J_STOP) = range(1, 11)
K_NEWTASK, K_MARK, K_INCIDENT = 1, 2, 3
GAP_NAMES = {1: "seq_hole", 2: "seq_regress", 3: "loss_reserve", 4: "loss_insert", 5: "stage2", 6: "recursion",
             7: "decode", 8: "queue_drop", 9: "counter_regress", 10: "enospc", 11: "tail", 12: "unknown_run"}
CNT_FIELDS = ("snap_epoch", "seq", "live", "loss_reserve", "loss_insert", "stage2_missed", "rm", "decode_err", "drops")


def cstr(b):
    return b.split(b"\0", 1)[0].decode(errors="replace")


def records(data):
    """Yield (type, payload) for each good record; return (end offset, error) through StopIteration."""
    off, jseq = 0, 0
    out = []
    err = None
    while off + HDR.size <= len(data):
        magic, typ, ln, js, key, crc, _ = HDR.unpack_from(data, off)
        plen = (ln + 7) & ~7
        total = HDR.size + plen
        if magic != J_MAGIC:
            err = "bad-magic"
            break
        if js != jseq:
            err = "jseq"
            break
        if off + total > len(data):
            err = "short-record"
            break
        rec = bytearray(data[off:off + total])
        rec[24:28] = b"\0\0\0\0"
        if zlib.crc32(bytes(rec)) != crc:
            err = "crc"
            break
        out.append((typ, data[off + HDR.size:off + HDR.size + ln], key))
        jseq += 1
        off += total
    return out, off, err


def load_status(rundir):
    """Failures by run key, and the runs the collectors opened (OPEN lines) by key."""
    st = {}
    opened = {}
    for p in glob.glob(os.path.join(rundir, "cstatus-*.log")):
        test = os.path.basename(p)[len("cstatus-"):-len(".log")]
        for line in open(p, errors="replace"):
            w = line.split()
            if len(w) < 3:
                continue
            what = w[2]
            if what == "OPEN":
                d = dict(t.split("=", 1) for t in w[3:] if "=" in t)
                opened[int(d["key"], 16)] = (test, d["label"], int(d["run"]), int(d["epoch"], 16))
            if what not in ("FSYNC-FAIL", "WRITE-FAIL", "ENOSPC", "ENOSPC-GAP", "OPEN-FAIL", "ENOSPC-GAP-FAIL",
                            "TRUNCATE-FAIL", "LATE-EVENT"):
                continue
            for tok in w[3:]:
                if tok.startswith("key="):
                    st.setdefault(int(tok[4:], 16), set()).add(what)
    return st, opened


def evaluate(path, status, plants):
    data = open(path, "rb").read()
    recs, end, err = records(data)
    reasons = []
    findings = []

    def why(r):
        if r not in reasons:
            reasons.append(r)

    tj = "trust-journal" in plants
    tc = "trust-close" in plants or tj
    ua = "unattr" in plants
    if not recs or recs[0][0] != J_OPEN:
        return None
    o = OPEN.unpack(recs[0][1])
    epoch, run, key, seq0, rm0, coll, bad_ino, start = o[:8]
    label, cg, test = cstr(o[8]), cstr(o[9]), cstr(o[10])
    if run == 0:
        return None  # an unenrolled journal: not a run
    last_type = recs[-1][0]
    tail = data[end:]
    if last_type != J_CLOSE and not tc and any(tail):
        why("tail-" + (err or "partial"))
    seqs = []
    events = 0
    first_decode = None
    last_cnt = None
    closed = False
    for typ, p, _ in recs[1:]:
        if typ == J_EVENT:
            e = EV.unpack(p)
            magic, kind, size, ep, r, seq = e[0], e[1], e[2], e[3], e[4], e[5]
            ino = e[10]
            pidfs = e[8]
            events += 1
            if not tj:
                if ep != epoch or r != run:
                    why("foreign-event")
                if kind == K_INCIDENT:
                    why("incident-%d" % e[11])
            seqs.append(seq)
            if kind == K_MARK and ino == bad_ino and bad_ino:
                findings.append((seq, pidfs))
        elif typ == J_GAP and not tj:
            reason, count, attributable, detail = GAPS.unpack(p)
            if ua and not attributable:
                continue
            why("gap-" + GAP_NAMES.get(reason, str(reason)))
        elif typ == J_RESUME and not tc:
            why("collector-restart")
        elif typ == J_EPOCHLOST and not tc:
            why("epoch-lost")
        elif typ == J_STOP and not tc:
            why("stopped-open")
        elif typ == J_COUNTERS and not tj:
            c = dict(zip(CNT_FIELDS, CNT.unpack(p)))
            check_counters(c, last_cnt, epoch, rm0, ua, why)
            if first_decode is None:
                first_decode = c["decode_err"]
            elif c["decode_err"] > first_decode and not ua:
                why("decode-errors")
            last_cnt = c
        elif typ == J_CLOSE:
            v = CLOSE.unpack(p)
            basis, c = v[0], dict(zip(CNT_FIELDS, v[1:]))
            closed = True
            close_seq = c["seq"]
            if tc:
                continue
            if basis != 1:
                why("close-basis-%d" % basis)
            if c["snap_epoch"] != epoch:
                why("close-other-epoch")
            if c["live"] != 0:
                why("close-live")
            check_counters(c, last_cnt, epoch, rm0, ua, why)
    # Records of one run can reach the ring out of order (CPUs take numbers before they reserve), so the
    # numbers are checked as a set: each in (seq0, highest] exactly once, none missing, and the highest
    # equal to the sensor's counter at closure (else records were lost at the tail).
    if not tj:
        top = max(seqs) if seqs else seq0
        if any(q <= seq0 for q in seqs) or len(set(seqs)) != len(seqs):
            why("seq-regress")
        if len(set(q for q in seqs if q > seq0)) != top - seq0:
            why("seq-hole")
        if closed and not tc and close_seq != top:
            why("tail-missing")
    if not closed:
        why("no-close")
    if not tj:
        for s in sorted(status.get(key, ())):
            why("status-" + s)
    cls = "incomplete" if reasons else ("findings" if findings else "clean")
    if cls == "incomplete" and "drop-findings" in plants:
        findings = []
    return dict(test=test, label=label, key=key, epoch=epoch, run=run, cls=cls, findings=len(findings),
                reasons=reasons, events=events, file=path)


def check_counters(c, last, epoch, rm0, ua, why):
    if c["snap_epoch"] != epoch:
        why("counters-other-epoch")
    for f in ("loss_reserve", "loss_insert", "stage2_missed", "drops"):
        if c[f]:
            why("counter-" + f)
    if c["rm"] > rm0 and not ua:
        why("recursion-miss")
    if c["rm"] < rm0:
        why("counter-regress")
    if last:
        for f in ("seq", "loss_reserve", "loss_insert", "stage2_missed", "rm", "decode_err", "drops"):
            if c[f] < last[f]:
                why("counter-regress")


def main():
    rundir = sys.argv[1]
    plants = set()
    if len(sys.argv) > 3 and sys.argv[2] == "--plant":
        plants = set(sys.argv[3].split(","))
    status, opened = load_status(rundir)
    seen = set()
    paths = sorted(glob.glob(os.path.join(rundir, "j-*.bin")) + glob.glob(os.path.join(rundir, "tiny", "j-*.bin")) +
                   glob.glob(os.path.join(rundir, "eio", "j-*.bin")) + glob.glob(os.path.join(rundir, "eio", "jpre.bin")))
    if plants:
        print("PLANT %s" % ",".join(sorted(plants)))
    for p in paths:
        v = evaluate(p, status, plants)
        if v is None:
            continue
        seen.add(v["key"])
        print("VERDICT test=%s label=%s key=%016x epoch=%016x run=%d class=%s findings=%d events=%d reasons=%s file=%s" % (
            v["test"], v["label"], v["key"], v["epoch"], v["run"], v["cls"], v["findings"], v["events"],
            ",".join(v["reasons"]) or "-", os.path.relpath(p, rundir)))
    for key, (test, label, run, epoch) in sorted(opened.items()):
        if key not in seen:  # the collector opened the run, but no journal with its OPEN reached the disk
            print("VERDICT test=%s label=%s key=%016x epoch=%016x run=%d class=incomplete findings=0 events=0 "
                  "reasons=no-journal file=-" % (test, label, key, epoch, run))


if __name__ == "__main__":
    main()
