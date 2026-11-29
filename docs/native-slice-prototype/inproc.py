"""usage: python3 -I inproc.py
Question: Playpen calls unshare(CLONE_NEWUSER) in its own process and writes a one-line ID map
itself. Can it keep that shape and still get the two-range map of sandbox-plan.md 7.4, by
forking a helper first that runs newuidmap and newgidmap on it from outside? And which states of
the launcher make that fail? Each case runs in a fresh process. Throwaway spike code."""
import ctypes
import os
import subprocess

libc = ctypes.CDLL(None, use_errno=True)
PR_SET_DUMPABLE, PR_SET_NO_NEW_PRIVS = 4, 38
ME, MG, NAME = os.getuid(), os.getgid(), os.environ.get("USER") or __import__("pwd").getpwuid(os.getuid()).pw_name


def sub_range(path):
    for line in open(path, encoding="utf-8"):
        f = line.strip().split(":")
        if f[0] in (NAME, str(ME)):
            return int(f[1]), int(f[2])
    raise SystemExit(f"no entry for {NAME} in {path}")


SUB, CNT = sub_range("/etc/subuid")
GSUB, GCNT = sub_range("/etc/subgid")


def helper(target, go_r, out_w):
    """Runs outside the new namespace: waits, then maps the target."""
    os.read(go_r, 1)
    lines = []
    for tool, own, start, count in (("newuidmap", ME, SUB, CNT), ("newgidmap", MG, GSUB, GCNT)):
        p = subprocess.run([tool, str(target), "0", str(own), "1", "1", str(start), str(count)],
                           capture_output=True, text=True)
        lines.append(f"{tool} exit {p.returncode}" + (f": {p.stderr.strip()}" if p.stderr.strip() else ""))
    os.write(out_w, "; ".join(lines).encode())
    os._exit(0)


def launcher(case):
    go_r, go_w = os.pipe()
    out_r, out_w = os.pipe()
    me = os.getpid()
    if case == "no_new_privs set before the helper is forked":
        libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    h = None
    if case != "helper forked after unshare":
        h = os.fork()
        if h == 0:
            helper(me, go_r, out_w)
    if case == "no_new_privs set after the helper is forked":
        libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    if case == "launcher not dumpable":
        libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
    os.unshare(os.CLONE_NEWUSER)
    if h is None:
        h = os.fork()
        if h == 0:
            helper(me, go_r, out_w)
    os.write(go_w, b"x")
    os.waitpid(h, 0)
    report = os.read(out_r, 4096).decode()
    uid_map = " ; ".join(" ".join(l.split()) for l in open("/proc/self/uid_map", encoding="utf-8"))
    after = ""
    if uid_map:
        try:
            os.setresgid(0, 0, 0)
            os.setresuid(0, 0, 0)
            os.setgroups([])
            os.setresgid(1000, 1000, 1000)
            os.setresuid(1000, 1000, 1000)
            after = f"; became inner uid {os.getuid()} with {len(os.getgroups())} supplementary groups"
        except OSError as e:
            after = f"; credential change failed: {e}"
    print(f"CASE {case}\n     helper: {report}\n     uid_map: [{uid_map or 'empty'}]{after}", flush=True)
    os._exit(0)


for case in ("plain", "no_new_privs set after the helper is forked", "no_new_privs set before the helper is forked",
             "launcher not dumpable", "helper forked after unshare"):
    pid = os.fork()
    if pid == 0:
        launcher(case)
    os.waitpid(pid, 0)
