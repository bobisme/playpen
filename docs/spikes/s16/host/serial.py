"""S16 (bn-3ccv): reads the VMM's standard output (the guest's serial console and Firecracker's own log) from
standard input and writes it to LOG with the host's time per line. Untrusted guest output, so it is bounded:

- it reads at most 16 KiB at a time (os.read), never a whole line;
- the current line keeps at most 400 bytes; the rest of that line is discarded and counted;
- once TOTAL bytes (256 KiB) have arrived it logs nothing more and only drains and counts, so the VMM never
  blocks on a full pipe; the run is then marked failed (verify.py C17), whatever arrives afterwards;
- non-printable bytes are escaped.
At the end it writes STATUS (JSON): bytes received, bytes discarded from long lines, whether the total cap was
passed, lines kept, and its own peak RSS (VmHWM). Plant (plants.sh): S16_PLANT_SERIAL_LINES reads line by
line as the first version did, which holds a whole line in memory however long.
Usage: python3 -I serial.py LOG STATUS"""
import json
import os
import re
import sys
import time

TOTAL, LINE, CHUNK = 256 * 1024, 400, 16 * 1024
received = line_discarded = lines = 0
over = False
cur = bytearray()


def esc(b):
    return "".join(chr(c) if 32 <= c < 127 and c != 92 else f"\\x{c:02x}" for c in b)


with open(sys.argv[1], "w", buffering=1) as log:
    def emit(raw):
        global lines
        if not over:
            log.write(f"{time.time():.6f} {esc(bytes(raw).rstrip(b'\r'))}\n")
            lines += 1

    if os.environ.get("S16_PLANT_SERIAL_LINES"):
        for raw in sys.stdin.buffer:  # the unbounded first version
            received += len(raw)
            over = over or received > TOTAL
            emit(raw.rstrip(b"\r\n")[:LINE])
    else:
        while True:
            chunk = os.read(0, CHUNK)
            if not chunk:
                break
            received += len(chunk)
            if received > TOTAL and not over:
                if cur:
                    emit(cur)
                    cur.clear()
                log.write(f"{time.time():.6f} HOST SERIAL over {TOTAL} bytes; nothing more is logged\n")
                over = True
            if over:
                continue
            pieces = chunk.split(b"\n")
            for i, piece in enumerate(pieces):
                room = LINE - len(cur)
                cur += piece[:max(room, 0)]
                line_discarded += max(len(piece) - max(room, 0), 0)
                if i < len(pieces) - 1:
                    emit(cur)
                    cur.clear()
        if cur and not over:
            emit(cur)
    with open("/proc/self/status") as f:
        m = re.search(r"^VmHWM:\s+(\d+) kB", f.read(), re.M)
    st = {"received": received, "line_discarded": line_discarded, "over_total": over, "lines": lines,
          "total_cap": TOTAL, "line_cap": LINE, "vmhwm_kib": int(m.group(1)) if m else None,
          "reader": "lines (plant)" if os.environ.get("S16_PLANT_SERIAL_LINES") else "chunks"}
    log.write(f"{time.time():.6f} HOST SERIAL END {json.dumps(st)}\n")
with open(sys.argv[2], "w") as f:
    json.dump(st, f)
