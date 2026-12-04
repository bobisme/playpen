#!/usr/bin/env python3
"""Summarize BENCH lines: per file, per probes state, n / median / mean / min / max (ms),
and the median of the per-pair ratio on/off."""
import re
import statistics
import sys

for path in sys.argv[1:]:
    rows = [l.split() for l in open(path) if l.startswith("BENCH ")]
    by = {"off": {}, "on": {}}
    ev = {"off": [], "on": []}
    progs = set()
    bad = 0
    for r in rows:
        kv = dict(x.split("=", 1) for x in r[2:])
        if kv["status"] != "0":
            bad += 1
        by[kv["probes"]][int(kv["sample"])] = int(kv["ns"]) / 1e6
        ev[kv["probes"]].append(int(kv["events"]))
        if kv["probes"] == "on" and "programs" in kv:
            progs.add(kv["programs"])
    print(f"{path}: {len(rows)} runs, {bad} with nonzero status, programs attached when on: {sorted(progs)}")
    for k in ("off", "on"):
        v = sorted(by[k].values())
        print(f"  {k:3s} n={len(v)} median={statistics.median(v):.1f} ms mean={statistics.mean(v):.1f} "
              f"min={v[0]:.1f} max={v[-1]:.1f} events/run={statistics.mean(ev[k]):.0f}")
    ratios = [by["on"][i] / by["off"][i] for i in by["on"] if i in by["off"]]
    print(f"  paired on/off ratio: median={statistics.median(ratios):.3f} min={min(ratios):.3f} max={max(ratios):.3f} "
          f"(n={len(ratios)})")
