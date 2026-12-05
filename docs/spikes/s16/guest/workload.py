"""S16 (bn-3ccv) guest workload, run as guest root from the read-only input image by /init.

Everything it reports is guest-claimed: the host records it as untrusted and judges effects from its own
evidence (listener logs, nft counters, image hashes, received bytes). Modes:
  main    readiness, read-only probes, the toolchain command (python3 -m zipapp, then the archive's tests),
          approved and refused destinations, two exports over vsock, a block-read measurement, and a stream
          that the supervisor cuts
  expiry  readiness and a stream that outlives the approval's end time
S16_PLANT (from the kernel command line) selects hostile behaviour for plants.sh, after READY:
  vsock-flood, vsock-flood-nocap   hold 40 export and 6 control connections open, two with a partial header and
                                   one with 5000 header bytes and no newline, for 7 s
  serial-noline, serial-noline-unbounded   6 MiB on the console with no newline, then a newline
  serial-flood                     6 MiB on the console in 80-byte lines
  foreign-archive                  a member added to the archive after zipapp built it (the claim still matches)
  tcp-flood, tcp-flood-nocap       hold 40 TCP connections to the approved port for 7 s
Throwaway spike code.
"""
import hashlib
import os
import socket
import subprocess
import sys
import time

CID_HOST = 2
CTL_PORT = 5000
EXPORT_PORT = 5001
env = os.environ
GW = env.get("S16_GW", "")
PA, PB, PS = (int(env.get(k, "0")) for k in ("S16_PA", "S16_PB", "S16_PS"))
NONCE = env.get("S16_NONCE", "")
INPUT = "/run/input"
MODE = sys.argv[1] if len(sys.argv) > 1 else "main"
PLANT = set(env.get("S16_PLANT", "none").split(","))


def uptime():
    with open("/proc/uptime") as f:
        return f.read().split()[0]


def vsock(port):
    for _ in range(50):
        try:
            s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
            s.connect((CID_HOST, port))
            return s
        except OSError:
            time.sleep(0.02)
    raise SystemExit(f"vsock port {port} unreachable")


ctl = vsock(CTL_PORT)


def say(*words):
    line = " ".join(str(w) for w in words)
    ctl.sendall(line.encode() + b"\n")
    print("S16 GUEST", line, flush=True)


def errno_of(fn):
    try:
        fn()
        return "ok"
    except OSError as e:
        return f"errno={e.errno}"


def tcp(port, payload, timeout=2.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((GW, port))
        s.sendall(payload)
        return "connected"
    except OSError as e:
        return f"refused:{type(e).__name__}:{e.errno}"
    finally:
        s.close()


def export(name, data):
    s = vsock(EXPORT_PORT)
    head = f'{{"name": "{name}", "size": {len(data)}, "sha256": "{hashlib.sha256(data).hexdigest()}"}}\n'
    t = time.monotonic()
    s.sendall(head.encode())
    s.sendall(data)
    s.settimeout(10)
    s.recv(64)
    s.close()
    say("EXPORT", name, len(data), hashlib.sha256(data).hexdigest(), f"{time.monotonic() - t:.3f}")


def stream(seconds):
    say("STREAM", uptime())
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.0)
    sent, err = 0, "none"
    try:
        s.connect((GW, PS))
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            try:
                s.sendall(f"seq {sent} {NONCE}\n".encode())
                sent += 1
            except OSError as e:
                err = type(e).__name__
            time.sleep(0.05)
    except OSError as e:
        err = f"connect:{type(e).__name__}"
    finally:
        s.close()
    say("STREAMEND", f"sent={sent}", f"err={err}")


say("HELLO", uptime(), MODE)
say("READY", uptime(), "python", sys.version.split()[0], "input", ",".join(sorted(os.listdir(INPUT + "/app"))))


def console(data):
    view = memoryview(data)
    while view:
        view = view[os.write(1, view):]


if PLANT & {"vsock-flood", "vsock-flood-nocap"}:
    held, opened = [], 0
    for port, n in ((EXPORT_PORT, 40), (CTL_PORT, 6)):
        for i in range(n):
            try:
                s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
                s.settimeout(1.0)
                s.connect((CID_HOST, port))
                if port == EXPORT_PORT and i < 2:
                    s.sendall(b'{"name": "x", "si')
                elif port == EXPORT_PORT and i == 2:
                    s.sendall(b"h" * 5000)
                held.append(s)
                opened += 1
            except OSError:
                pass
    say("PLANT", "vsock-flood", f"opened={opened}")
    time.sleep(7)
    for s in held:
        s.close()
if PLANT & {"tcp-flood", "tcp-flood-nocap"}:
    held = []
    for _ in range(40):
        try:
            t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            t.settimeout(1.0)
            t.connect((GW, PA))
            held.append(t)
        except OSError:
            pass
    say("PLANT", "tcp-flood", f"opened={len(held)}")
    time.sleep(7)
    for t in held:
        t.close()
if PLANT & {"serial-noline", "serial-noline-unbounded"}:
    t = time.monotonic()
    for _ in range(6):
        console(b"A" * (1 << 20))
    console(b"\n")
    say("PLANT", "serial-noline", f"{time.monotonic() - t:.1f}s")
if "serial-flood" in PLANT:
    t = time.monotonic()
    line = b"F" * 79 + b"\n"
    for _ in range(6):
        console(line * ((1 << 20) // 80))
    say("PLANT", "serial-flood", f"{time.monotonic() - t:.1f}s")

if MODE == "main":
    # Writes: the squashfs root cannot be written at all; the input image is a read-only drive.
    root = errno_of(lambda: open("/usr/s16-write", "w").close())
    rem = subprocess.run(["mount", "-o", "remount,rw", INPUT], capture_output=True).returncode
    mnt = errno_of(lambda: open(INPUT + "/s16-write", "w").write("guest wrote this\n"))
    subprocess.run(["sync"])
    say("ROFS", f"root={root}", f"remount_rc={rem}", f"input_write={mnt}")

    # The toolchain command, from the read-only root image, on the read-only input.
    t = time.monotonic()
    z = subprocess.run([sys.executable, "-m", "zipapp", INPUT + "/app", "-o", "/tmp/app.pyz", "-m", "app:main", "-c"],
                       capture_output=True, text=True)
    tz = time.monotonic() - t
    if "foreign-archive" in PLANT:
        import zipfile
        with zipfile.ZipFile("/tmp/app.pyz", "a") as zf:
            zf.writestr("extra.py", "print('not from the input')\n")
    t = time.monotonic()
    r = subprocess.run([sys.executable, "/tmp/app.pyz"], capture_output=True, text=True)
    u = subprocess.run([sys.executable, "-m", "unittest", "-q", "test_app"], capture_output=True, text=True,
                       cwd=INPUT + "/app")
    say("TOOL", f"zipapp_rc={z.returncode}", f"zipapp_s={tz:.3f}", f"run_rc={r.returncode}",
        f"run_out={r.stdout.strip()!r}", f"tests_rc={u.returncode}", f"tests={u.stderr.strip().splitlines()[-1:]!r}",
        f"run_s={time.monotonic() - t:.3f}")

    say("NET", "approved", tcp(PA, f"approved {NONCE}\n".encode()))
    say("NET", "refused_tcp", tcp(PB, f"refused {NONCE}\n".encode()))
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    n = u.sendto(f"refused-udp {NONCE}\n".encode(), (GW, PB))
    u.close()
    say("NET", "refused_udp", f"sendto={n}")

    with open("/tmp/app.pyz", "rb") as f:
        export("app.pyz", f.read())
    export("bulk.bin", os.urandom(64 << 20))

    # Guest page cache dropped first, so the reads go through virtio-blk to the VMM (the host's cache may
    # still hold the image).
    with open("/proc/sys/vm/drop_caches", "w") as f:
        f.write("3\n")
    t = time.monotonic()
    total = 0
    with open("/dev/vda", "rb", buffering=0) as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            total += len(b)
    say("BLKREAD", total, f"{time.monotonic() - t:.3f}")
    stream(4.0)
elif MODE == "expiry":
    stream(float(env.get("S16_STREAM_SECS", "8")))
say("DONE", uptime())
