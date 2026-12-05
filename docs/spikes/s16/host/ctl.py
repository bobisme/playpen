"""S16 (bn-3ccv) control and export receiver: the host end of the vsock channel. Runs in the supervisor stage,
outside the VMM's jail, in a cgroup leaf of its own (`rcv`, with pids.max and memory.max; scope.sh), and
listens on the Unix sockets Firecracker's vsock device connects to for guest ports 5000 (control) and 5001
(export). Everything received is guest output and stays untrusted.

One thread serves every connection with a selector; nothing the guest sends starts a thread or a process.
- At most ACTIVE connections are open at once and at most TOTAL are accepted over the run; any other is closed
  at once and counted.
- Deadlines: an export's header must arrive within HEADER_S of the accept, and no connection may be idle for
  longer than IDLE_S (exports) or CTL_IDLE_S (control); a connection past its deadline is closed and counted.
- Control lines are bounded (512 bytes each, 400 in all), escaped and logged with the host's time to
  OUT/events.log; nothing in them is executed or parsed beyond the first word.
- An export is a JSON header line (at most 4 KiB) and then exactly the claimed number of bytes; a claim over
  CAP bytes, a fifth export, or a header over 4 KiB is refused. The bytes are written, create-only, to
  OUT/exports/N.bin, never interpreted or mounted. OUT/exports.jsonl keeps the guest's claim (name, size,
  SHA-256) apart from what the host measured.
On SIGTERM it writes OUT/receiver.json: the counts above, the most connections open at once, and its own peak
RSS (VmHWM). A count above zero marks the run failed (verify.py C15).

On the first READY it runs SNAP (the identity snapshot of the VMM); in mode main, 1.5 s after STREAM it closes
egress by adding the cut mark to the ruleset's cut set, and logs when. These are one thread each, started once.
Plants (plants.sh): S16_PLANT_CORRUPT changes the first byte of export 1 as it is written; S16_PLANT_NOCAP
removes the connection caps and the deadlines.
Usage: python3 -I ctl.py MODE VSOCKDIR OUT UID CAP SNAP"""
import hashlib
import json
import os
import re
import selectors
import signal
import socket
import subprocess
import sys
import threading
import time

mode, vdir, out, uid, cap, snap = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5]), sys.argv[6]
NOCAP = bool(os.environ.get("S16_PLANT_NOCAP"))
ACTIVE, TOTAL = (10**6, 10**6) if NOCAP else (4, 32)
HEADER_S, IDLE_S, CTL_IDLE_S = (1e9, 1e9, 1e9) if NOCAP else (5.0, 5.0, 20.0)
if not re.fullmatch(r"main|expiry", mode):
    sys.exit("mode")
lock = threading.Lock()
events = open(os.path.join(out, "events.log"), "a", buffering=1)
os.mkdir(os.path.join(out, "exports"), 0o700)
state = {"lines": 0, "exports": 0, "ready": False, "stream": False}
count = {"accepted": 0, "refused_over_active": 0, "refused_over_total": 0, "timeouts": 0, "bad_headers": 0,
         "refused_exports": 0, "control_overflow": 0, "max_active": 0}
stop = []
signal.signal(signal.SIGTERM, lambda *_: stop.append(1))


def log(text):
    with lock:
        events.write(f"{time.time():.6f} {text}\n")


def escape(b):
    return "".join(chr(c) if 32 <= c < 127 and c != 92 else f"\\x{c:02x}" for c in b)


def listen(port):
    path = os.path.join(vdir, f"v.sock_{port}")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(path)
    os.chown(path, uid, uid)
    os.chmod(path, 0o600)
    s.listen(8)
    s.setblocking(False)
    return s


def cut_later():
    time.sleep(1.5)
    r = subprocess.run(["nft", "add", "element", "inet", "playpen", "cut", "{ 0 }"], capture_output=True, text=True)
    log(f"HOST CUT rc={r.returncode} {r.stderr.strip()!r}")


def record(rec):
    log(f"HOST EXPORT {json.dumps(rec)}")
    with lock, open(os.path.join(out, "exports.jsonl"), "a") as f:
        f.write(json.dumps(rec) + "\n")


class Conn:
    def __init__(self, sock, kind):
        self.sock, self.kind = sock, kind
        self.buf = b""
        self.t0 = time.monotonic()
        self.deadline = self.t0 + (CTL_IDLE_S if kind == "control" else HEADER_S)
        self.rec = None  # export: set once the header is in
        self.f = self.h = None
        self.size = self.claimed = 0


conns = {}
sel = selectors.DefaultSelector()


def close(c, why=None):
    if why:
        log(f"HOST CONN {c.kind} closed: {why}")
    sel.unregister(c.sock)
    del conns[c.sock]
    c.sock.close()
    if c.f:
        c.f.close()
        if c.rec and c.rec["host"].get("refused"):
            os.unlink(c.rec["host"]["file_tmp"])


def on_control(c, data):
    if not data:
        return close(c)
    c.deadline = time.monotonic() + CTL_IDLE_S
    c.buf += data
    while b"\n" in c.buf or len(c.buf) > 512:
        line, sep, rest = c.buf.partition(b"\n")
        if not sep or len(line) > 512:
            line, rest = c.buf[:512], c.buf[512:]
            log("HOST control line over 512 bytes, cut")
        c.buf = rest
        state["lines"] += 1
        if state["lines"] > 400:
            count["control_overflow"] += 1
            return close(c, "control line limit reached")
        text = escape(line)
        log(f"GUEST {text}")
        word = text.split(" ", 1)[0]
        if word == "READY" and not state["ready"]:
            state["ready"] = True
            threading.Thread(target=lambda: log(f"HOST SNAP rc={subprocess.run(['bash', snap]).returncode}")).start()
        if word == "STREAM" and mode == "main" and not state["stream"]:
            state["stream"] = True
            threading.Thread(target=cut_later).start()


def finish_export(c, refused):
    secs = time.monotonic() - c.t0
    h = c.rec["host"]
    path = h.pop("file_tmp")
    c.f.close()
    c.f = None
    if refused:
        os.unlink(path)
        count["refused_exports"] += 1
    else:
        try:
            c.sock.setblocking(True)
            c.sock.settimeout(1.0)
            c.sock.sendall(b"ok\n")
        except OSError:
            pass
    c.rec["host"] = {"size": c.size, "sha256": None if refused else c.h.hexdigest(), "refused": refused,
                     "seconds": round(secs, 4), "mib_per_s": round(c.size / secs / 2**20, 1) if secs > 0 else None,
                     "file": None if refused else path}
    record(c.rec)
    c.rec = None
    close(c)


def on_export(c, data):
    if c.rec is None:  # the header
        if not data:
            count["bad_headers"] += 1
            return close(c, f"ended in the header after {len(c.buf)} bytes")
        c.buf += data
        if b"\n" not in c.buf:
            if len(c.buf) > 4096:
                count["bad_headers"] += 1
                return close(c, "header over 4096 bytes")
            return
        c.deadline = time.monotonic() + IDLE_S
        line, _, rest = c.buf.partition(b"\n")
        c.buf = b""
        rec = {"n": None, "guest_claimed": None, "host": {}}
        try:
            claim = json.loads(line.decode()) if len(line) <= 4096 else None
            rec["guest_claimed"] = {k: claim.get(k) for k in ("name", "size", "sha256")} if isinstance(claim, dict) else None
        except (ValueError, UnicodeDecodeError):
            rec["guest_claimed"] = None
        state["exports"] += 1
        n = rec["n"] = state["exports"]
        claimed = (rec["guest_claimed"] or {}).get("size")
        refused = None
        if n > 4:
            refused = "more than 4 exports"
        elif not isinstance(claimed, int) or isinstance(claimed, bool) or not 0 <= claimed <= cap:
            refused = f"claimed size {claimed!r} is not an integer from 0 to {cap}"
        if refused:
            rec["host"] = {"refused": refused}
            count["refused_exports"] += 1
            record(rec)
            return close(c)
        path = os.path.join(out, "exports", f"{n}.bin")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        c.f, c.h, c.claimed, c.rec = os.fdopen(fd, "wb"), hashlib.sha256(), claimed, rec
        rec["host"] = {"file_tmp": path}
        data = rest
        if not data and claimed > 0:
            return
    elif not data:
        return finish_export(c, f"connection ended after {c.size} of {c.claimed} bytes")
    c.deadline = time.monotonic() + IDLE_S
    if c.size + len(data) > c.claimed:
        return finish_export(c, f"more bytes than the {c.claimed} claimed")
    if data and os.environ.get("S16_PLANT_CORRUPT") and c.rec["n"] == 1 and c.size == 0:
        data = bytes([data[0] ^ 1]) + data[1:]  # plants.sh: one byte changed on the host side
    c.f.write(data)
    c.h.update(data)
    c.size += len(data)
    if c.size >= c.claimed:
        finish_export(c, None)


def on_accept(lsock, kind):
    try:
        s, _ = lsock.accept()
    except BlockingIOError:
        return
    count["accepted"] += 1
    if count["accepted"] > TOTAL:
        count["refused_over_total"] += 1
        if count["refused_over_total"] <= 10:
            log(f"HOST CONN {kind} refused: over {TOTAL} connections in the run")
        s.close()
        return
    if len(conns) >= ACTIVE:
        count["refused_over_active"] += 1
        if count["refused_over_active"] <= 10:
            log(f"HOST CONN {kind} refused: {ACTIVE} connections already open")
        s.close()
        return
    s.setblocking(False)
    c = Conn(s, kind)
    conns[s] = c
    count["max_active"] = max(count["max_active"], len(conns))
    sel.register(s, selectors.EVENT_READ, c)


def hwm_kib():
    with open("/proc/self/status") as f:
        m = re.search(r"^VmHWM:\s+(\d+) kB", f.read(), re.M)
    return int(m.group(1)) if m else None


a, b = listen(5000), listen(5001)
sel.register(a, selectors.EVENT_READ, "control")
sel.register(b, selectors.EVENT_READ, "export")
log("HOST ctl listening")
while not stop:
    for key, _ in sel.select(timeout=0.2):
        if isinstance(key.data, str):
            on_accept(key.fileobj, key.data)
            continue
        c = key.data
        try:
            data = c.sock.recv(4097 if c.kind == "export" and c.rec is None else (1 << 20 if c.kind == "export" else 4096))
        except BlockingIOError:
            continue
        except OSError:
            data = b""
        (on_control if c.kind == "control" else on_export)(c, data)
    now = time.monotonic()
    for c in [c for c in conns.values() if now > c.deadline]:
        count["timeouts"] += 1
        if c.kind == "export" and c.rec is not None:
            finish_export(c, f"idle over {IDLE_S} s after {c.size} of {c.claimed} bytes")
        else:
            if c.kind == "export":
                count["bad_headers"] += 1
            close(c, "deadline passed" + (" in the header" if c.kind == "export" else ""))
count["open_at_end"] = len(conns)
count["vmhwm_kib"] = hwm_kib()
count["limits"] = {"active": ACTIVE, "total": TOTAL, "header_s": HEADER_S, "idle_s": IDLE_S, "ctl_idle_s": CTL_IDLE_S}
log(f"HOST RECEIVER {json.dumps(count)}")
with open(os.path.join(out, "receiver.json"), "w") as f:
    json.dump(count, f)
os._exit(0)
