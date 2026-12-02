"""List the archive packages an offline Ubuntu guest needs (bn-330b).

    python3 -I deb-closure.py MANIFEST PACKAGES.xz... -- NAME...

MANIFEST is the cloud image's package list (``name:arch<TAB>version``, as
published beside the image and checked against its signed SHA256SUMS).
Each PACKAGES.xz is a pocket's verified index. Prints, for each package
apt would have to fetch to install NAME... on that image, one line:
``FILENAME ALG DIGEST`` (SHA-512 where the index has it, else SHA-256). apt in the guest does the real resolution and checks
the signatures again; this only decides what to put in its local mirror.

The choice follows apt's defaults closely enough for that: the highest
version of a package that is not installed, Depends and Pre-Depends (not
Recommends), the first alternative that can be satisfied, Provides for
virtual names, and an upgrade of an installed package when a dependency
needs a newer version or NAME... has one. When it upgrades an installed package, it upgrades
every installed package built from the same source too, since those often
depend on each other's exact version. It exits 1, naming it, when a
dependency cannot be satisfied.
"""

import lzma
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
    return {
        "<<": c < 0,
        "<=": c <= 0,
        "=": c == 0,
        ">=": c >= 0,
        ">>": c > 0,
    }[op]


ATOM = re.compile(r"^\s*([^\s(:]+)(?::\S+)?\s*(?:\(\s*(<<|<=|=|>=|>>)\s*([^)\s]+)\s*\))?\s*$")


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
                sys.exit(f"cannot parse dependency {alt!r}")
            alts.append((m.group(1), m.group(2), m.group(3)))
        clauses.append(alts)
    return clauses


def stanzas(path):
    with lzma.open(path, "rt", encoding="utf-8") as f:
        text = f.read()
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


def main():
    args = sys.argv[1:]
    if "--" not in args or len(args) < 4:
        sys.exit(__doc__)
    sep = args.index("--")
    manifest, indexes, wants = args[0], args[1:sep], args[sep + 1 :]

    installed = {}
    with open(manifest, encoding="utf-8") as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 2:
                installed[parts[0].split(":")[0]] = parts[1]

    packages = {}  # name -> [stanza]
    for path in indexes:
        for s in stanzas(path):
            if s.get("Architecture") in ("amd64", "all"):
                packages.setdefault(s["Package"], []).append(s)
    providers = {}  # virtual -> [(name, stanza)]
    for name, versions in packages.items():
        for s in versions:
            for clause in parse_alts(s.get("Provides", "")):
                for pname, _, _ in clause:
                    providers.setdefault(pname, []).append(s)

    def best(name):
        versions = packages.get(name, [])
        if not versions:
            return None
        top = versions[0]
        for s in versions[1:]:
            if vcmp(s["Version"], top["Version"]) > 0:
                top = s
        return top

    def installed_stanza(name):
        for s in packages.get(name, []):
            if s["Version"] == installed.get(name):
                return s
        return None

    chosen = {}  # name -> stanza

    def have(name, op, want):
        """Whether a package installed or already chosen satisfies it."""
        if name in chosen:
            if satisfies(chosen[name]["Version"], op, want):
                return True
        elif name in installed and satisfies(installed[name], op, want):
            return True
        if op is None:
            for s in providers.get(name, []):
                p = s["Package"]
                if chosen.get(p) is s or (p not in chosen and installed.get(p) == s["Version"]):
                    return True
        return False

    queue = []

    def choose(s):
        if chosen.get(s["Package"]) is s:
            return
        chosen[s["Package"]] = s
        queue.append(s)
        if s["Package"] in installed:
            source = s.get("Source", s["Package"]).split()[0]
            for name in installed:
                if name in chosen:
                    continue
                # The installed version may be gone from the indexes.
                other = installed_stanza(name) or best(name)
                if other and other.get("Source", name).split()[0] == source:
                    top = best(name)
                    if top and vcmp(top["Version"], installed[name]) > 0:
                        choose(top)

    def candidate(name, op, want):
        s = best(name)
        if s and satisfies(s["Version"], op, want):
            return s
        if op is None:
            for p in providers.get(name, []):
                return best(p["Package"])
        return None

    for w in wants:
        s = best(w)
        if not s:
            sys.exit(f"no package {w} in the indexes")
        # apt upgrades a package named on its command line when the
        # archive has a newer one.
        if w not in installed or vcmp(s["Version"], installed[w]) > 0:
            choose(s)
    while queue:
        s = queue.pop()
        deps = parse_alts(s.get("Pre-Depends", "")) + parse_alts(s.get("Depends", ""))
        for alts in deps:
            if any(have(*a) for a in alts):
                continue
            for a in alts:
                c = candidate(*a)
                if c:
                    choose(c)
                    break
            else:
                sys.exit(f"{s['Package']} {s['Version']}: cannot satisfy {alts}")
    for name in sorted(chosen):
        s = chosen[name]
        alg = "SHA512" if "SHA512" in s else "SHA256"
        print(s["Filename"], alg.lower(), s[alg])


main()
