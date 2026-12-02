"""Check every run report of the host trials.

    python3 -I docs/host-trials/scan-reports.py DIR/results
    python3 -I docs/host-trials/scan-reports.py --self-test

A report named native-*.report.json is of a --profile native run. For each
native run that started (startup evidence other than not_started), every
layer the profile requires must be shown by the report itself:

- the native object;
- the private root, as the entries it saw (non-empty, with no
  entries_error);
- Landlock rules and the seccomp filter;
- the identity, with host user and group IDs;
- the ceilings: memory_max and tasks_max set, and the memory and pids
  controllers delegated, unless the report says without_limits.

A layer the report says is absent is MISSING. A layer the report does not
show either way (an identity given only as identity_error, for example) is
NOT-SHOWN: the run may have had it, but this report is no evidence that it
did. Either counts against the run, and the exit status is 1 if any run has
one. DIR/results must hold every trial (CONTEXTS: arch-trial,
ubuntu2604-trial, ubuntu2610-trial, ubuntu2604hwe-trial), every context guest/trial-root.sh runs
for each with its exit-codes.txt, and every
report guest/user-checks.sh asks for must be in it; whatever is missing
counts as well.
"""

import json
import pathlib
import re
import sys

CHECKS = pathlib.Path(__file__).resolve().parent / "guest" / "user-checks.sh"
TRIAL = pathlib.Path(__file__).resolve().parent / "guest" / "trial-root.sh"

# The contexts guest/trial-root.sh runs, by result directory (run.sh's stage
# names). The self-test checks each name against trial-root.sh.
CONTEXTS = {
    "arch-trial": ["manager", "nomanager-noruntime", "nomanager-runtime"],
    "ubuntu2604-trial": ["manager", "apparmor"],
    "ubuntu2610-trial": ["manager", "uidmap", "apparmor"],
    "ubuntu2604hwe-trial": ["manager", "uidmap", "apparmor"],
}


def expected():
    """The report names user-checks.sh asks for, in each context."""
    return sorted(set(re.findall(r'--report "\$OUT/([a-z0-9-]+\.report\.json)"', CHECKS.read_text())))


def gaps(report):
    """Returns (missing, not_shown) for a native report that started."""
    n = report.get("native")
    if not isinstance(n, dict):
        return ["native object"], []
    missing, not_shown = [], []
    root = n.get("root")
    if not isinstance(root, dict):
        missing.append("private root")
    elif root.get("entries_error") or not root.get("entries"):
        not_shown.append("private root")
    if not (n.get("landlock") or {}).get("rules"):
        missing.append("landlock")
    if not (n.get("seccomp") or {}).get("instructions"):
        missing.append("seccomp")
    ids = n.get("identity") is not None and all(
        isinstance(n.get(k), int) for k in ("host_uid", "host_gid")
    )
    if not ids:
        not_shown.append("identity")
    if not report.get("without_limits"):
        r = report.get("resources")
        if not isinstance(r, dict):
            not_shown.append("ceilings")
        else:
            have = set(r.get("controllers") or [])
            if not (r.get("memory_max") and r.get("tasks_max") and {"memory", "pids"} <= have):
                missing.append("ceilings")
    return missing, not_shown


def scan(results):
    bad = 0
    names = expected()
    for trial, want in CONTEXTS.items():
        root = pathlib.Path(results) / trial
        if not root.is_dir():
            print(f"{root}: MISSING-TRIAL")
            bad += 1
            continue
        for ctx in (pathlib.Path(root) / c for c in want):
            if not (ctx / "exit-codes.txt").exists():
                print(f"{ctx}: MISSING-CONTEXT")
                bad += 1
                continue
            for name in names:
                if not (ctx / name).exists():
                    print(f"{ctx}/{name}: MISSING-REPORT")
                    bad += 1
        reports = sorted(pathlib.Path(root).glob("*/*.report.json"))
        for path in reports:
            r = json.loads(path.read_text())
            started = r.get("startup_evidence") != "not_started"
            line = (
                f"{root}/{path.relative_to(root)}: outcome={r.get('outcome')} "
                f"startup={r.get('startup_evidence')} exit={r.get('playpen_exit_status')}"
            )
            if path.name.startswith("native-") and started:
                missing, not_shown = gaps(r)
                if missing:
                    line += f" MISSING={missing}"
                if not_shown:
                    line += f" NOT-SHOWN={not_shown}"
                if missing or not_shown:
                    bad += 1
            print(line)
    print(f"problems (native runs without every layer shown; missing trials, contexts or reports): {bad}")
    return 1 if bad else 0


def self_test():
    full = {
        "startup_evidence": "exec_and_exit",
        "native": {
            "root": {"entries": ["usr"], "home": "/home/t"},
            "landlock": {"rules": [1]},
            "seccomp": {"instructions": 111},
            "identity": "subordinate",
            "host_uid": 165535,
            "host_gid": 165535,
        },
        "resources": {"memory_max": 1, "tasks_max": 1, "controllers": ["memory", "pids"]},
    }
    assert gaps(full) == ([], []), gaps(full)
    cases = {
        "no native object": ({**full, "native": None}, "native object"),
        "identity_error only": (
            {**full, "native": {**full["native"], "identity": None, "host_uid": None,
                                "identity_error": "nothing shows that the command was run"}},
            "identity"),
        "no resources": ({**full, "resources": None}, "ceilings"),
        "no pids controller": (
            {**full, "resources": {**full["resources"], "controllers": ["memory"]}}, "ceilings"),
        "root not observed": (
            {**full, "native": {**full["native"],
                                "root": {"entries": [], "entries_error": "unreadable"}}},
            "private root"),
        "no seccomp": ({**full, "native": {**full["native"], "seccomp": None}}, "seccomp"),
    }
    for name, (report, layer) in cases.items():
        missing, not_shown = gaps(report)
        assert layer in missing + not_shown, (name, missing, not_shown)
    assert gaps({**full, "resources": None, "without_limits": True}) == ([], [])
    names = expected()
    assert "native-true.report.json" in names and len(names) == 10, names
    trial = TRIAL.read_text()
    for ctx in {c for cs in CONTEXTS.values() for c in cs}:
        assert f" {ctx}" in trial, ctx
    print(f"self-test: {len(cases) + 3} cases ok")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(self_test())
    if len(sys.argv) != 2:
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        sys.exit(2)
    sys.exit(scan(sys.argv[1]))
