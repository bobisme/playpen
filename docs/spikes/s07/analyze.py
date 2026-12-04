#!/usr/bin/env python3
"""Summarize S07 paths output: for each test, the hooks raised by the operation under test.

An event belongs to the operation when its comm is "op", or it comes from an io_uring worker
("iou-wrk-*"), or from a task other than the test's main process (exec child, AIO thread) while
the main process was in "op". Events on /out (the loader's output disk) are left out.
"""
import re
import sys
from collections import OrderedDict

SYSCALLS = {0: "read", 1: "write", 2: "open", 3: "close", 9: "mmap", 10: "mprotect", 11: "munmap", 17: "pread64",
            18: "pwrite64", 19: "readv", 20: "writev", 26: "msync", 40: "sendfile", 42: "connect", 44: "sendto",
            46: "sendmsg", 59: "execve", 76: "truncate", 77: "ftruncate", 82: "rename", 87: "unlink",
            90: "chmod", 188: "setxattr", 206: "io_setup", 209: "io_submit", 208: "io_getevents", 228: "clock_gettime", 230: "clock_nanosleep",
            257: "openat", 275: "splice", 285: "fallocate", 326: "copy_file_range", 328: "pwritev2",
            425: "io_uring_setup", 426: "io_uring_enter", 157: "prctl", 56: "clone", 435: "clone3", 61: "wait4",
            202: "futex", 13: "rt_sigaction", 14: "rt_sigprocmask", 39: "getpid", 186: "gettid", 41: "socket",
            231: "exit_group", 60: "exit", 334: "rseq", 273: "set_robust_list", 24: "sched_yield", 160: "setrlimit",
            302: "prlimit64", 207: "io_destroy", 427: "io_uring_register", 16: "ioctl", 232: "epoll_wait",
            311: "process_vm_writev", 101: "ptrace", 278: "vmsplice", 86: "link", 88: "symlink", 133: "mknod",
            83: "mkdir", 92: "chown", 280: "utimensat", 197: "removexattr", 74: "fsync", 7: "poll", 4: "stat",
            5: "fstat", 8: "lseek", 12: "brk", 21: "access", 28: "madvise", 262: "newfstatat", 318: "getrandom"}

ev_re = re.compile(r"^EV (\S+) hook=(\S+) comm=(\S*) pid=(\d+) tgid=(\d+) cg=(\d+) ret=(-?\d+) a1=(\d+) a2=(\d+) ino=(\d+) dev=(\S+) fs=(\S*)")


def main(path, out_dev):
    tests = OrderedDict()
    results = {}
    for line in open(path, errors="replace"):
        m = ev_re.match(line)
        if m:
            tests.setdefault(m.group(1), []).append(m.groups())
        elif line.startswith("RESULT "):
            results[line.split()[1]] = line.strip()
    for t, evs in tests.items():
        main_tgid = evs[0][4]
        in_op = False
        sel = []
        for (_, hook, comm, pid, tgid, cg, ret, a1, a2, ino, dev, fs) in evs:
            if tgid == main_tgid and pid == tgid:
                in_op = comm == "op"
            mine = comm == "op" or comm.startswith("iou-wrk") or (tgid != main_tgid and in_op) or (pid != tgid and in_op)
            if not mine or dev == out_dev:
                continue
            if hook == "tp:sys_exit":
                nr = int(a1)
                if nr in (157,):
                    continue
                name = SYSCALLS.get(nr, str(nr))
                if a2 != "0":
                    name = f"compat#{nr}(status={a2})"
                hook = f"tp:sys_exit[{name}]"
            if pid == main_tgid:
                who = ""
            elif comm.startswith("iou-wrk"):
                who = "worker"
            elif tgid == main_tgid:
                who = "thread"
            elif "unenrolled" in hook:
                who = f"other:{comm}"
            else:
                who = "child"
            sel.append((hook, ret, fs, who, a1, a2))
        print(f"== {t}")
        print(f"   {results.get(t, 'NO RESULT')}")
        agg = OrderedDict()
        for h, r, fs, who, a1, a2 in sel:
            k = (h, r, fs, who)
            agg[k] = agg.get(k, 0) + 1
        for (h, r, fs, who), n in agg.items():
            print(f"   {h:42s} ret={r:>8s} fs={fs:8s} {who:7s} x{n}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "254:32")
