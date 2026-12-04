#!/usr/bin/env python3
"""Check that the operation-stage events of the round-3 tests name the right object.

Usage: bindcheck.py paths.txt. Prints one line per check and exits 1 if any failed.
- udp_two_dest: the two sends' destinations (127.0.0.1:7002, then :7003) at socket_sendmsg and udp_sendmsg.
- unix_two_dest: the peer socket inode of t1, then t2, at unix_may_send and unix_dgram_sendmsg.
- fsync_two_files: the fsync on fsA (result 0) and on victim (result -5), same fd number, each with its inode.
- mprotect_*: file_mprotect with the file's inode, PROT_WRITE requested, VM_SHARED or not, and its result.
"""
import re
import sys

VM_SHARED = 0x8
PROT_WRITE = 0x2
LOOPBACK = 0x7F000001

events, results = {}, {}
for line in open(sys.argv[1], errors="replace"):
    if line.startswith("EV "):
        kv = dict(re.findall(r"(\w+)=(\S+)", line))
        if kv.get("comm") == "op":
            events.setdefault(line.split()[1], []).append(kv)
    elif line.startswith("RESULT "):
        results[line.split()[1]] = dict(re.findall(r"(\w+)=(\S+)", line))

fails = 0


def check(name, got, want):
    global fails
    if got == want:
        print(f"ok    {name}: {got}")
    else:
        print(f"FAIL  {name}: got {got} want {want}")
        fails += 1


def ev(test, hook):
    return [e for e in events.get(test, []) if e["hook"] == hook]


def dest(a2):
    v = int(a2)
    return (v >> 16, v & 0xFFFF)


check("udp_two_dest udp_sendmsg (addr, port, result)",
      [(*dest(e["a2"]), int(e["ret"])) for e in ev("udp_two_dest", "fexit:udp_sendmsg")],
      [(LOOPBACK, 7002, 16), (LOOPBACK, 7003, 16)])
check("udp_two_dest socket_sendmsg (addr, port)",
      [dest(e["a2"]) for e in ev("udp_two_dest", "lsm:socket_sendmsg(dest)")],
      [(LOOPBACK, 7002), (LOOPBACK, 7003)])

r = results.get("unix_two_dest", {})
peers = [int(r.get("peer_ino_t1", -1)), int(r.get("peer_ino_t2", -1))]
check("unix_two_dest unix_may_send peer inode (a2, ino)",
      [(int(e["a2"]), int(e["ino"])) for e in ev("unix_two_dest", "lsm:unix_may_send")],
      [(p, p) for p in peers])
check("unix_two_dest unix_dgram_sendmsg (peer inode, result)",
      [(int(e["a2"]), int(e["ret"])) for e in ev("unix_two_dest", "fexit:unix_dgram_sendmsg")],
      [(p, 16) for p in peers])

r = results.get("fsync_two_files", {})
fs = ev("fsync_two_files", "fexit:__x64_sys_fsync/fdatasync")
check("fsync_two_files (inode, result)", [(int(e["ino"]), int(e["ret"])) for e in fs],
      [(int(r.get("ino_a", -1)), 0), (int(r.get("ino_b", -1)), -5)])
check("fsync_two_files same fd number in both events", len({e["a2"] for e in fs}) == 1 and len(fs) == 2, True)

# test: (shared mapping, expected file_mprotect result); None means no file_mprotect event expected
mp = {"mprotect_shm_outside": (True, 0), "mprotect_file_shared": (True, 0), "mprotect_refused": (True, -1),
      "mprotect_private": (False, 0), "mprotect_run_shm": (True, 0), "mprotect_rdonly_fd": None}
for test, want in mp.items():
    es = ev(test, "lsm:file_mprotect")
    if want is None:
        check(f"{test} file_mprotect events", len(es), 0)
        continue
    ino = int(results.get(test, {}).get("ino", -1))
    check(f"{test} file_mprotect (inode, PROT_WRITE, VM_SHARED, result)",
          [(int(e["ino"]), bool(int(e["a1"]) & PROT_WRITE), bool(int(e["a2"]) & VM_SHARED), int(e["ret"]))
           for e in es], [(ino, True, want[0], want[1])])

print(f"bindcheck: {fails} failed")
sys.exit(1 if fails else 0)
