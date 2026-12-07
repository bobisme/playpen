"""Check pinned Debian packages against signed repository metadata (bn-18wd).

    python3 -I debian.py verify LOCK DEBIAN_DIR VERIFIED_DIR
    python3 -I debian.py resolve LOCK DEBIAN_DIR VERIFIED_DIR SET NAME...

LOCK is packaging/guest/guest.lock. DEBIAN_DIR holds, for each `suite`
line of the lock, a directory named after the suite with that suite's
`Packages.xz`, and the packages themselves in `pool/`, each under its own
base name. VERIFIED_DIR holds `SUITE.InRelease`: the text gpgv printed
after it checked the suite's InRelease, never the file gpgv read.

verify: for every suite, the size and SHA-256 of `Packages.xz` must be
those the signed text gives for `main/binary-amd64/Packages.xz`; for
every `deb` line, that index must hold the package at exactly the pinned
version, with the pinned file name and SHA-256, and the file in `pool/`
must have that SHA-256 and the index's size. Anything else exits 1 and
names the package. It prints one line per package checked.

resolve: prints the `deb SET ...` lines for NAME... and everything they
need through Depends and Pre-Depends (not Recommends), from the verified
indexes of the lock's suites: the highest version over all suites, the
first alternative that can be satisfied, Provides for virtual names. It
is for updating the lock; the build reads only the lock.

The files read here are downloads: this script only hashes and parses
them and never runs anything they name.
"""

import hashlib
import lzma
import os
import re
import sys


def ver_order(c):
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def cmp_part(a, b):
    i = j = 0
    while i < len(a) or j < len(b):
        diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = ver_order(a[i]) if i < len(a) else 0
            bc = ver_order(b[j]) if j < len(b) else 0
            if ac != bc:
                return ac - bc
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not diff:
                diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if diff:
            return diff
    return 0


def split_version(v):
    epoch, _, rest = v.partition(":") if ":" in v else ("0", "", v)
    upstream, _, revision = rest.rpartition("-") if "-" in rest else (rest, "", "0")
    return int(epoch), upstream, revision


def vcmp(a, b):
    ea, ua, ra = split_version(a)
    eb, ub, rb = split_version(b)
    if ea != eb:
        return ea - eb
    return cmp_part(ua, ub) or cmp_part(ra, rb)


def satisfies(version, op, want):
    if op is None:
        return True
    c = vcmp(version, want)
    return {"<<": c < 0, "<=": c <= 0, "=": c == 0, ">=": c >= 0, ">>": c > 0}[op]


ATOM = re.compile(r"^\s*([^\s(:]+)(?::\S+)?\s*(?:\(\s*(<<|<=|=|>=|>>)\s*([^)\s]+)\s*\))?\s*$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def fail(msg):
    print(f"debian.py: {msg}", file=sys.stderr)
    sys.exit(1)


def parse_alts(field):
    clauses = []
    for clause in field.split(","):
        if not clause.strip():
            continue
        alts = []
        for alt in clause.split("|"):
            alt = re.sub(r"\[[^]]*\]|<[^>]*>", "", alt)
            m = ATOM.match(alt)
            if not m:
                fail(f"cannot parse dependency {alt!r}")
            alts.append((m.group(1), m.group(2), m.group(3)))
        clauses.append(alts)
    return clauses


def stanzas(text):
    for block in text.split("\n\n"):
        fields = {}
        key = None
        for line in block.splitlines():
            if line.startswith((" ", "\t")) and key:
                fields[key] += "\n" + line
            elif ":" in line:
                key, _, value = line.partition(":")
                fields[key] = value.strip()
        if "Package" in fields:
            yield fields


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_lock(path):
    suites, debs = [], []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            parts = line.split()
            if not parts or parts[0].startswith("#"):
                continue
            if parts[0] == "suite":
                if len(parts) != 5:
                    fail(f"{path}:{n}: a suite line is: suite NAME ARCHIVE DIST FINGERPRINT,...")
                suites.append(parts[1])
            elif parts[0] == "deb":
                if len(parts) != 7 or not HEX64.match(parts[5]):
                    fail(f"{path}:{n}: a deb line is: deb SET SUITE NAME VERSION SHA256 FILENAME")
                _, set_, suite, name, version, digest, filename = parts
                debs.append((set_, suite, name, version, digest, filename))
    for d in debs:
        if d[1] not in suites:
            fail(f"package {d[2]} names suite {d[1]}, which the lock does not declare")
    return suites, debs


def signed_index_digest(verified_path):
    """The SHA-256 and size the signed text gives for the amd64 Packages.xz."""
    with open(verified_path, encoding="utf-8") as f:
        text = f.read()
    in_sha256 = False
    for line in text.splitlines():
        if not line.startswith(" "):
            in_sha256 = line.strip() == "SHA256:"
            continue
        if in_sha256:
            parts = line.split()
            if len(parts) == 3 and parts[2] == "main/binary-amd64/Packages.xz":
                if not HEX64.match(parts[0]) or not parts[1].isdigit():
                    break
                return parts[0], int(parts[1])
    fail(f"{verified_path}: the signed text gives no SHA-256 for main/binary-amd64/Packages.xz")


def load_index(debian_dir, verified_dir, suite):
    want, size = signed_index_digest(os.path.join(verified_dir, f"{suite}.InRelease"))
    path = os.path.join(debian_dir, suite, "Packages.xz")
    got = sha256_file(path)
    if got != want or os.path.getsize(path) != size:
        fail(f"{suite}: Packages.xz has SHA-256 {got} and {os.path.getsize(path)} bytes; "
             f"the signed InRelease gives {want} and {size}")
    with lzma.open(path, "rt", encoding="utf-8") as f:
        return list(stanzas(f.read()))


def verify(lock, debian_dir, verified_dir):
    suites, debs = read_lock(lock)
    indexes = {}
    for suite in suites:
        entries = {}
        for s in load_index(debian_dir, verified_dir, suite):
            entries[(s["Package"], s.get("Version", ""))] = s
        indexes[suite] = entries
        print(f"debian.py: {suite}: Packages.xz matches the signed InRelease")
    seen = set()
    for set_, suite, name, version, digest, filename in debs:
        s = indexes[suite].get((name, version))
        if s is None:
            fail(f"{name} {version}: not in the signed index of {suite}")
        if s.get("SHA256") != digest:
            fail(f"{name} {version}: the signed index of {suite} gives SHA-256 {s.get('SHA256')}, "
                 f"the lock pins {digest}")
        if s.get("Filename") != filename:
            fail(f"{name} {version}: the signed index gives file {s.get('Filename')}, the lock {filename}")
        base = os.path.basename(filename)
        if base in seen:
            continue
        seen.add(base)
        path = os.path.join(debian_dir, "pool", base)
        if not os.path.isfile(path) or os.path.islink(path):
            fail(f"{name} {version}: {path} is missing or not a regular file")
        got = sha256_file(path)
        if got != digest:
            fail(f"{name} {version}: {base} has SHA-256 {got}, not the pinned and signed {digest}")
        if os.path.getsize(path) != int(s.get("Size", "-1")):
            fail(f"{name} {version}: {base} has {os.path.getsize(path)} bytes, the index gives {s.get('Size')}")
        print(f"debian.py: ok {set_} {name} {version} {digest}")
    print(f"debian.py: {len(seen)} packages match the lock and the signed indexes")


def resolve(lock, debian_dir, verified_dir, set_, wants):
    suites, _ = read_lock(lock)
    packages = {}
    for suite in suites:
        for s in load_index(debian_dir, verified_dir, suite):
            if s.get("Architecture") in ("amd64", "all"):
                s["_suite"] = suite
                packages.setdefault(s["Package"], []).append(s)
    providers = {}
    for versions in packages.values():
        for s in versions:
            for clause in parse_alts(s.get("Provides", "")):
                for pname, _, _ in clause:
                    providers.setdefault(pname, []).append(s)

    def best(name, op=None, want=None):
        top = None
        for s in packages.get(name, []):
            if satisfies(s["Version"], op, want) and (top is None or vcmp(s["Version"], top["Version"]) > 0):
                top = s
        return top

    chosen = {}
    queue = []

    def have(name, op, want):
        if name in chosen and satisfies(chosen[name]["Version"], op, want):
            return True
        if op is None:
            return any(chosen.get(s["Package"]) is s for s in providers.get(name, []))
        return False

    def choose(s):
        if s["Package"] in chosen:
            if chosen[s["Package"]] is not s:
                fail(f"two versions of {s['Package']} needed")
            return
        chosen[s["Package"]] = s
        queue.append(s)

    for name in wants:
        s = best(name)
        if s is None:
            fail(f"no package {name}")
        choose(s)
    while queue:
        s = queue.pop(0)
        for field in ("Pre-Depends", "Depends"):
            for clause in parse_alts(s.get(field, "")):
                if any(have(*alt) for alt in clause):
                    continue
                pick = None
                for name, op, want in clause:
                    pick = best(name, op, want)
                    if pick is None and op is None and providers.get(name):
                        pick = sorted(providers[name], key=lambda p: p["Package"])[0]
                    if pick is not None:
                        break
                if pick is None:
                    fail(f"{s['Package']}: cannot satisfy {clause}")
                choose(pick)
    for name in sorted(chosen):
        s = chosen[name]
        print(f"deb {set_} {s['_suite']} {name} {s['Version']} {s['SHA256']} {s['Filename']}")


def main():
    args = sys.argv[1:]
    if len(args) == 4 and args[0] == "verify":
        verify(args[1], args[2], args[3])
    elif len(args) >= 6 and args[0] == "resolve":
        resolve(args[1], args[2], args[3], args[4], args[5:])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
