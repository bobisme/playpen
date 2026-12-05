"""S16 (bn-3ccv) ground truth on the host, outside every namespace of the run: TCP listeners on 127.0.0.1 for
the approved port, the refused port and the stream port, and a UDP socket on the refused port. Writes
"PA PB PS" to PORTS, then logs to LOG every connection, datagram and stream line it receives, with the host's
wall-clock time. Ends on SIGTERM or after SECONDS, and then writes STATUS (JSON).

What it receives comes from the guest (through the gate and pasta), so it is bounded. launch.sh runs it in a
transient scope of its own (MemoryMax, TasksMax) with RLIMIT_NOFILE 64.
- One thread and a selector; nothing the guest sends starts a thread or a process.
- At most ACTIVE TCP connections open at once and TOTAL accepted in the run; any other is closed at once and
  counted.
- At most 4 KiB per connection (64 KiB on the stream port); a connection over its cap is closed and counted.
- A connection idle for IDLE_S is closed and counted as idle, not as abuse: the cut and the expiry leave the
  stream connection half-open by design (the guest's FIN is dropped too).
- At most UDP_MAX datagrams are logged; the rest are counted.
STATUS holds the counts, the most connections open at once, the limits and the process's peak RSS (VmHWM).
verify.py C19 fails the run on any abuse count; C20 bounds the open connections and the RSS.
Plant (plants.sh): S16_PLANT_LISTEN_NOCAP removes the connection caps and the idle deadline.
Usage: python3 -I listen.py PORTS LOG SECONDS STATUS"""
import json
import os
import re
import selectors
import signal
import socket
import sys
import time

ports_file, log_file, seconds, status_file = sys.argv[1], sys.argv[2], float(sys.argv[3]), sys.argv[4]
NOCAP = bool(os.environ.get("S16_PLANT_LISTEN_NOCAP"))
ACTIVE, TOTAL, IDLE_S = (10**6, 10**6, 1e9) if NOCAP else (8, 32, 10.0)
UDP_MAX = 64
stop = []
signal.signal(signal.SIGTERM, lambda *_: stop.append(1))


def tcp():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    s.listen(16)
    s.setblocking(False)
    return s


approved, refused, stream = tcp(), tcp(), tcp()
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind(("127.0.0.1", refused.getsockname()[1]))
udp.setblocking(False)
names = {approved: "approved", refused: "refused", stream: "stream"}
with open(ports_file + ".tmp", "w") as f:
    f.write(" ".join(str(s.getsockname()[1]) for s in (approved, refused, stream)) + "\n")
os.rename(ports_file + ".tmp", ports_file)
count = {"accepted": 0, "refused_over_active": 0, "refused_over_total": 0, "over_byte_cap": 0, "udp": 0,
         "udp_not_logged": 0, "idle_closed": 0, "max_active": 0}
sel = selectors.DefaultSelector()
for s in (approved, refused, stream, udp):
    sel.register(s, selectors.EVENT_READ)
conns = {}  # socket -> [kind, buf, total, idle deadline]
deadline = time.monotonic() + seconds


def drop(s):
    sel.unregister(s)
    del conns[s]
    s.close()


with open(log_file, "w", buffering=1) as log:
    log.write(f"{time.time():.6f} READY\n")
    try:
        while not stop and time.monotonic() < deadline:
            for key, _ in sel.select(timeout=0.1):
                s, now = key.fileobj, time.time()
                if s is udp:
                    try:
                        data, peer = udp.recvfrom(4096)
                    except BlockingIOError:
                        continue
                    count["udp"] += 1
                    if count["udp"] <= UDP_MAX:
                        log.write(f"{now:.6f} UDP refused from={peer[0]} {data[:200]!r}\n")
                    else:
                        count["udp_not_logged"] += 1
                elif s in names:
                    try:
                        c, peer = s.accept()
                    except BlockingIOError:
                        continue
                    count["accepted"] += 1
                    why = (f"over {TOTAL} connections in the run" if count["accepted"] > TOTAL else
                           f"{ACTIVE} connections already open" if len(conns) >= ACTIVE else None)
                    if why:
                        count["refused_over_total" if count["accepted"] > TOTAL else "refused_over_active"] += 1
                        if count["refused_over_total"] + count["refused_over_active"] <= 10:
                            log.write(f"{now:.6f} OVERCAP {names[s]} {why}\n")
                        c.close()
                        continue
                    log.write(f"{now:.6f} TCP {names[s]} from={peer[0]}\n")
                    c.setblocking(False)
                    conns[c] = [names[s], b"", 0, time.monotonic() + IDLE_S]
                    sel.register(c, selectors.EVENT_READ)
                    count["max_active"] = max(count["max_active"], len(conns))
                else:
                    kind, buf, total, _ = conns[s]
                    try:
                        data = s.recv(4096)
                    except BlockingIOError:
                        continue
                    except OSError:
                        data = b""
                    if not data:
                        log.write(f"{now:.6f} CLOSE {kind} bytes={total}\n")
                        drop(s)
                        continue
                    total += len(data)
                    if total > (65536 if kind == "stream" else 4096):
                        count["over_byte_cap"] += 1
                        log.write(f"{now:.6f} CAP {kind}\n")
                        drop(s)
                        continue
                    buf += data
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        log.write(f"{now:.6f} DATA {kind} {line[:200]!r}\n")
                    conns[s] = [kind, buf, total, time.monotonic() + IDLE_S]
            mono = time.monotonic()
            for s in [s for s, v in conns.items() if mono > v[3]]:
                count["idle_closed"] += 1
                log.write(f"{time.time():.6f} IDLE {conns[s][0]} closed after {IDLE_S} s\n")
                drop(s)
    finally:
        log.write(f"{time.time():.6f} END\n")
        count["open_at_end"] = len(conns)
        with open("/proc/self/status") as f:
            m = re.search(r"^VmHWM:\s+(\d+) kB", f.read(), re.M)
        count["vmhwm_kib"] = int(m.group(1)) if m else None
        with open("/proc/self/limits") as f:
            m = re.search(r"^Max open files\s+(\S+)\s+(\S+)", f.read(), re.M)
        count["nofile"] = list(m.groups()) if m else None
        count["limits"] = {"active": ACTIVE, "total": TOTAL, "idle_s": IDLE_S, "udp_logged": UDP_MAX}
        with open(status_file, "w") as f:
            json.dump(count, f)
