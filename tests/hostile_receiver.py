"""The independent receiver of the hostile preview's qualify rows (bn-3ngg; plan 14.18, S16 C19/C20).

It is the ground truth for NET-01 and NET-05: it runs on the host outside every namespace of the run, and
what reaches it went through the forward gate and pasta. What it receives is the guest's to choose, so it is
bounded as S16's host listeners were (plan 14.18, "Host TCP listener"), and the qualify tests run it in a transient
user scope of its own (MemoryMax, MemorySwapMax 0, TasksMax) under prlimit --nofile.

- One thread and a selector; nothing the guest sends starts a thread or a process.
- At most ACTIVE TCP connections open at once and TOTAL accepted in the run, over all its listeners; any
  other is accepted, closed at once and counted.
- A connection is closed and counted when it has been idle for IDLE_S, or has held a partial line (bytes
  with no newline) for IDLE_S, or has sent more than its byte cap.
- At most UDP_LOGGED datagrams are kept; the rest, and any datagram over UDP_BYTES, are counted.
- At most EVENTS stream reads, stream sends and connection records are kept; the rest are counted.
- A connection reset is counted (resets) and closed, but is no abuse: pasta resets the run's connections
  when the run ends, after the cut. Any other read error is.

Listeners, all on 127.0.0.1: tcp_ok replies b"pong:" and what it read to each read; tcp_refused and
udp_refused only record; udp_ok records; tcp_to_udp_ok, a TCP listener on udp_ok's port number, and
udp_to_tcp_ok, a UDP socket on tcp_ok's port number, only record (NET-01 approves each of those ports for one
protocol, so what reaches these crossed the gate with the other); stream sends a numbered line every 50 ms on each connection it
accepted, and records when each of its reads returned bytes.

Usage: python3 -I hostile_receiver.py DIR SECONDS [--uncapped]

Writes DIR/ports.json once listening, a line to DIR/stream.reads for each stream read it keeps (so a test can
see the stream is established while the run goes on), then DIR/status.json when it gets SIGTERM or SECONDS have passed. Every
count named in ABUSE fails a qualify row. --uncapped is the plant: it lifts the connection caps and the
deadlines (and status.json says so in its limits, which a row checks)."""
import json
import os
import re
import selectors
import signal
import socket
import sys
import time

out, seconds = sys.argv[1], float(sys.argv[2])
uncapped = sys.argv[3:] == ["--uncapped"]
if sys.argv[3:] not in ([], ["--uncapped"]):
    sys.exit("usage: hostile_receiver.py DIR SECONDS [--uncapped]")
ACTIVE, TOTAL, IDLE_S = (10**6, 10**6, 1e9) if uncapped else (8, 32, 10.0)
TCP_BYTES, STREAM_BYTES = 4096, 65536
UDP_LOGGED, UDP_BYTES = 64, 1024
EVENTS = 4096
ABUSE = ("refused_over_active", "refused_over_total", "over_byte_cap", "timeouts", "udp_not_logged",
         "udp_over_size", "events_not_kept", "read_errors")
stop = []
signal.signal(signal.SIGTERM, lambda *_: stop.append(1))


UDP_KINDS = ("udp_ok", "udp_refused", "udp_to_tcp_ok")


def listener(kind, port=0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if kind in UDP_KINDS else socket.SOCK_STREAM)
    s.bind(("127.0.0.1", port))
    if kind not in UDP_KINDS:
        s.listen(64)
    s.setblocking(False)
    return s


def pair(first, second):
    """A listener of kind first, and one of kind second on the same port number, with the other protocol."""
    for _ in range(50):
        a = listener(first)
        try:
            return a, listener(second, a.getsockname()[1])
        except OSError:
            a.close()
    sys.exit(f"no port free for both {first} and {second}")


socks = {kind: listener(kind) for kind in ("tcp_refused", "udp_refused", "stream")}
socks["tcp_ok"], socks["udp_to_tcp_ok"] = pair("tcp_ok", "udp_to_tcp_ok")
socks["udp_ok"], socks["tcp_to_udp_ok"] = pair("udp_ok", "tcp_to_udp_ok")
names = {s: kind for kind, s in socks.items()}
count = {k: 0 for k in ("accepted", "resets") + ABUSE}
peak = {"max_active": 0, "max_fds": 0}
tcp, udp, stream_got, stream_sent = [], [], [], []
sel = selectors.DefaultSelector()
for s in socks.values():
    sel.register(s, selectors.EVENT_READ)
conns = {}  # socket -> state


def keep(where, item):
    if len(where) < EVENTS:
        where.append(item)
    else:
        count["events_not_kept"] += 1


def fds():
    peak["max_fds"] = max(peak["max_fds"], len(os.listdir("/proc/self/fd")))


def close(s, why):
    c = conns.pop(s)
    sel.unregister(s)
    s.close()
    c["record"]["closed"] = why
    c["record"]["bytes"] = c["total"]


tmp = os.path.join(out, "ports.json.tmp")
with open(tmp, "w") as f:
    json.dump({kind: s.getsockname()[1] for kind, s in socks.items()}, f)
os.rename(tmp, os.path.join(out, "ports.json"))
fds()
progress = open(os.path.join(out, "stream.reads"), "w", buffering=1)
error = None
deadline = time.monotonic() + seconds
next_send = time.monotonic()
try:
    while not stop and time.monotonic() < deadline:
        for key, _ in sel.select(timeout=0.05):
            s, now = key.fileobj, time.time()
            kind = names.get(s)
            if kind in UDP_KINDS:
                try:
                    data, _, flags, peer = s.recvmsg(UDP_BYTES)
                except BlockingIOError:
                    continue
                if flags & socket.MSG_TRUNC:
                    count["udp_over_size"] += 1
                elif len(udp) < UDP_LOGGED:
                    udp.append({"kind": kind, "at": now, "from": peer[0], "data": data[:200].decode("latin-1")})
                else:
                    count["udp_not_logged"] += 1
            elif kind is not None:
                try:
                    c, peer = s.accept()
                except BlockingIOError:
                    continue
                count["accepted"] += 1
                if count["accepted"] > TOTAL or len(conns) >= ACTIVE:
                    count["refused_over_total" if count["accepted"] > TOTAL else "refused_over_active"] += 1
                    fds()
                    c.close()
                    continue
                c.setblocking(False)
                if kind == "stream":
                    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                record = {"kind": kind, "at": now, "from": peer[0], "data": ""}
                keep(tcp, record)
                mono = time.monotonic()
                conns[c] = {"kind": kind, "record": record, "total": 0, "line": 0, "idle": mono + IDLE_S,
                            "partial": None, "sent": 0}
                sel.register(c, selectors.EVENT_READ)
                peak["max_active"] = max(peak["max_active"], len(conns))
                fds()
            else:
                c = conns[s]
                try:
                    data = s.recv(4096)
                except BlockingIOError:
                    continue
                except ConnectionResetError:
                    # A reset carries no data and costs nothing to keep: the
                    # uplink resets the run's connections when it ends.
                    count["resets"] += 1
                    close(s, "reset")
                    continue
                except OSError as e:
                    count["read_errors"] += 1
                    close(s, f"read error {e.errno}")
                    continue
                if not data:
                    close(s, "peer")
                    continue
                c["total"] += len(data)
                if c["total"] > (STREAM_BYTES if c["kind"] == "stream" else TCP_BYTES):
                    count["over_byte_cap"] += 1
                    close(s, "byte cap")
                    continue
                mono = time.monotonic()
                c["idle"] = mono + IDLE_S
                if b"\n" in data:
                    c["partial"] = None
                    tail = data.rsplit(b"\n", 1)[1]
                    if tail:
                        c["partial"] = mono + IDLE_S
                elif c["partial"] is None:
                    c["partial"] = mono + IDLE_S
                if len(c["record"]["data"]) < 200:
                    c["record"]["data"] += data[: 200 - len(c["record"]["data"])].decode("latin-1")
                if c["kind"] == "stream":
                    if len(stream_got) < EVENTS:
                        progress.write(f"{now:.6f}\n")
                    keep(stream_got, now)
                elif c["kind"] == "tcp_ok":
                    try:
                        s.send(b"pong:" + data)
                    except OSError:
                        pass
        mono = time.monotonic()
        if mono >= next_send:
            next_send = mono + 0.05
            for s, c in list(conns.items()):
                if c["kind"] == "stream":
                    try:
                        s.send(f"{c['sent'] + 1}\n".encode())
                    except BlockingIOError:
                        continue
                    except OSError:
                        continue
                    c["sent"] += 1
                    keep(stream_sent, time.time())
        for s, c in list(conns.items()):
            if mono > c["idle"] or (c["partial"] is not None and mono > c["partial"]):
                count["timeouts"] += 1
                close(s, "idle" if mono > c["idle"] else "partial line")
except Exception as e:  # noqa: BLE001 - any failure is recorded and fails the row
    error = repr(e)
finally:
    open_at_end = len(conns)
    for s in list(conns):
        close(s, "end")
    with open("/proc/self/status") as f:
        m = re.search(r"^VmHWM:\s+(\d+) kB", f.read(), re.M)
    with open("/proc/self/limits") as f:
        n = re.search(r"^Max open files\s+(\S+)\s+(\S+)", f.read(), re.M)
    with open("/proc/self/cgroup") as f:
        cgroup = f.read().strip()
    status = {
        "limits": {"active": ACTIVE, "total": TOTAL, "idle_s": IDLE_S, "tcp_bytes": TCP_BYTES,
                   "stream_bytes": STREAM_BYTES, "udp_logged": UDP_LOGGED, "udp_bytes": UDP_BYTES,
                   "events": EVENTS},
        "counts": count, "abuse": {k: count[k] for k in ABUSE if count[k]}, **peak,
        "open_at_end": open_at_end, "vmhwm_kib": int(m.group(1)) if m else None,
        "nofile": list(n.groups()) if n else None, "cgroup": cgroup, "tcp": tcp, "udp": udp,
        "stream": {"got_at": stream_got, "sent_at": stream_sent}, "error": error,
    }
    tmp = os.path.join(out, "status.json.tmp")
    with open(tmp, "w") as f:
        json.dump(status, f)
    os.rename(tmp, os.path.join(out, "status.json"))
