# install-strace-check.py TRACE DEST new|existing: check the strace -f -y
# output of `install -o root -g playpen-users -m 0750 SRC DEST` (bn-7t0).
# `new`: DEST did not exist before; `existing`: it did (in the trial, a
# 0755 file).
#
# Among the calls on DEST that succeeded, in order, it requires:
# - every open of DEST for writing (O_WRONLY, O_RDWR, O_CREAT or O_TRUNC)
#   to create a new file: O_CREAT|O_EXCL, with no group or other bits in
#   its mode; at least one such creation;
# - for `existing`: a successful unlink or unlinkat of DEST before the
#   first open for writing, unless a chmod-family call before that open
#   had already taken execute from others (an old inode written in place
#   keeps its old mode while it is written);
# - at least one chown-family and one chmod-family call, the first chown
#   before the first chmod (not counting a narrowing chmod before the
#   write, above);
# - no chmod-family call that gives others execute.
# Prints the calls on DEST in order, then the failures; exits 1 if any.
import re
import sys

trace, dest, before = sys.argv[1], sys.argv[2], sys.argv[3]
if before not in ("new", "existing"):
    sys.exit(f"install-strace-check.py: the third argument must be new or existing, not {before!r}")
d_dir, d_name = dest.rsplit("/", 1)
CHOWN = ("chown", "fchown", "lchown", "fchownat")
CHMOD = ("chmod", "fchmod", "fchmodat", "fchmodat2")
OPEN = ("open", "openat", "openat2", "creat")
UNLINK = ("unlink", "unlinkat")
RENAME = ("rename", "renameat", "renameat2")
call_re = re.compile(r"^(?:\[pid\s+)?\d*\]?\s*(\w+)\((.*)\)\s+=\s+(-?\d+)")
WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC")


def on_dest(args):
    # A path argument, or an fd that strace -y shows as <DEST>, or a
    # name relative to a directory fd shown as <DIR>.
    return (f'"{dest}"' in args or f"<{dest}>" in args
            or (f"<{d_dir}>" in args and f'"{d_name}"' in args))


def mode_of(name, args):
    parts = [p.strip() for p in args.split(", ")]
    if name in ("chmod", "fchmod", "creat"):
        i = 1
    elif name in ("fchmodat", "fchmodat2"):
        i = 2
    else:  # open, openat: the mode is the last argument when O_CREAT is set
        i = len(parts) - 1
    m = parts[i] if i < len(parts) else ""
    return int(m, 8) if re.fullmatch(r"0[0-7]*", m) else None


calls, bad = [], []
for line in open(trace, encoding="utf-8", errors="replace"):
    m = call_re.match(line.strip())
    if not m:
        continue
    name, args, ret = m.group(1), m.group(2), int(m.group(3))
    if name not in CHOWN + CHMOD + OPEN + UNLINK + RENAME:
        continue
    if not on_dest(args) or ret < 0:
        continue
    if name in OPEN and name != "creat" and not any(f in args for f in WRITE_FLAGS):
        continue  # opened for reading only
    calls.append((name, args))

for i, (name, args) in enumerate(calls):
    print(f"  {i + 1}. {name}({args})")

writes = [i for i, (n, _) in enumerate(calls) if n in OPEN]
chowns = [i for i, (n, _) in enumerate(calls) if n in CHOWN]
chmods = [i for i, (n, _) in enumerate(calls) if n in CHMOD]
unlinks = [i for i, (n, _) in enumerate(calls) if n in UNLINK]

def check_fresh(i):
    # An open that must create a new file: O_CREAT|O_EXCL (creat(2) has
    # no O_EXCL), owner bits only.
    name, args = calls[i]
    if name == "creat" or "O_CREAT" not in args or "O_EXCL" not in args:
        bad.append(f"{name} on the destination is not O_CREAT|O_EXCL: {args}")
        return
    mode = mode_of(name, args)
    if mode is None:
        bad.append(f"no creation mode read from {name}({args})")
    elif mode & 0o077:
        bad.append(f"{name} creates the destination with group or other bits: {oct(mode)}")


narrowing = []  # chmods that narrowed an existing file before it was written
if not writes:
    bad.append("no open of the destination for writing")
elif before == "new":
    for i in writes:
        check_fresh(i)
else:
    # An existing file: unlinked first, then created afresh; or, written
    # in place, only once a chmod had taken execute from others.
    first = writes[0]
    if any(i < first for i in unlinks):
        for i in writes:
            check_fresh(i)
    else:
        narrowing = [i for i in chmods if i < first]
        narrowed = False
        for i in narrowing:
            mode = mode_of(*calls[i])
            narrowed = narrowed or (mode is not None and mode & 0o001 == 0)
        if not narrowed:
            narrowing = []
            bad.append("the existing destination was opened for writing with no unlink before, "
                       "and no chmod before had taken execute from others")
if not chowns:
    bad.append("no chown-family call on the destination")
if not chmods:
    bad.append("no chmod-family call on the destination")
# The mode set after the file is written comes after its owner and group.
later = [i for i in chmods if i not in narrowing]
if chowns and later and chowns[0] > later[0]:
    bad.append("a chmod came before the first chown")
for i in chmods:
    name, args = calls[i]
    mode = mode_of(name, args)
    if mode is None:
        bad.append(f"no mode read from {name}({args})")
    elif mode & 0o001:
        bad.append(f"{name} gives others execute: {oct(mode)}")
for b in bad:
    print(f"  STRACE FAILED: {b}")
sys.exit(1 if bad else 0)
