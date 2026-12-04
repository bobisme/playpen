"""README "Uninstall" blocks, as written (bn-7t0, review cr-3olfri).

    python3 -I uninstall-blocks.py README.md OUTDIR

Writes the ```sh blocks of README.md's "Uninstall" section, unchanged, to
OUTDIR: stage1.sh (each user: the one with `playpen cleanup`), stage2.sh
and stage2-ubuntu.sh (root: the two that start with `sudo chmod 0700
/usr/local/bin/playpen`; the Ubuntu one is the one with `groupdel`) and
stage3.sh (each user: the one with `rm -r ~/.cache/playpen`). Exits 1,
naming what is wrong, unless each is found exactly once. Used by
uninstall-live-check.sh on the host and by run.sh for the lifecycle
guests, so that neither runs a hand copy.
"""
import hashlib
import os
import re
import sys


def main():
    if len(sys.argv) != 3:
        print("usage: uninstall-blocks.py README.md OUTDIR", file=sys.stderr)
        return 2
    readme, out = sys.argv[1], sys.argv[2]
    raw = open(readme, "rb").read()
    s = raw.decode()
    try:
        u = s[s.index("### Uninstall\n"):s.index("### Where the native profile was tested")]
    except ValueError:
        print(f"{readme}: no Uninstall section", file=sys.stderr)
        return 1
    blocks = re.findall(r"```sh\n(.*?)```", u, re.S)
    root = [b for b in blocks if b.startswith("sudo chmod 0700 /usr/local/bin/playpen")]
    found = {
        "stage1.sh": [b for b in blocks if "playpen cleanup" in b],
        "stage2.sh": [b for b in root if "groupdel" not in b],
        "stage2-ubuntu.sh": [b for b in root if "groupdel" in b],
        "stage3.sh": [b for b in blocks if "rm -r ~/.cache/playpen" in b],
    }
    bad = [f"{name}: {len(b)} blocks, not 1" for name, b in found.items() if len(b) != 1]
    if len(blocks) != len(found):
        bad.append(f"the section has {len(blocks)} sh blocks, not {len(found)}")
    if bad:
        for b in bad:
            print(f"{readme}: {b}", file=sys.stderr)
        return 1
    os.makedirs(out, exist_ok=True)
    for name, b in found.items():
        with open(os.path.join(out, name), "w") as f:
            f.write(b[0])
    print(f"README.md {hashlib.sha256(raw).hexdigest()}: "
          + ", ".join(f"{n} {hashlib.sha256(b[0].encode()).hexdigest()[:12]}" for n, b in found.items()))
    return 0


sys.exit(main())
