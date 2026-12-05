#!/usr/bin/env python3
"""TCP peers for tests/forward_gate.rs: flows the guest opens before the gate
is loaded.

  serve LOG TARGET...  listen on each ADDR:PORT (IPv6 in brackets); write one
                       JSON line to LOG for each line received, with the
                       target and the wall-clock time in ns.
  send LOG TARGET...   open one connection to each target, write
                       {"connected": TARGET} to LOG for each, then send a
                       numbered line on every connection each 50 ms until
                       killed. A send that would block or fails is skipped.
"""
import json
import socket
import sys
import threading
import time

LOCK = threading.Lock()


def address(target):
    host, port = target.rsplit(":", 1)
    host = host.strip("[]")
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    return family, (host, int(port))


def log(out, record):
    with LOCK:
        out.write(json.dumps(record) + "\n")
        out.flush()


def serve_one(out, target):
    family, addr = address(target)
    listener = socket.socket(family, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(addr)
    listener.listen()
    log(out, {"listening": target})
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=read, args=(out, target, conn), daemon=True).start()


def read(out, target, conn):
    for line in conn.makefile("r"):
        log(out, {"to": target, "seq": line.strip(), "at_ns": time.time_ns()})


def serve(out, targets):
    for target in targets:
        threading.Thread(target=serve_one, args=(out, target), daemon=True).start()
    while True:
        time.sleep(3600)


def send(out, targets):
    conns = []
    for target in targets:
        family, addr = address(target)
        conn = socket.create_connection(addr, timeout=3)
        conn.setblocking(False)
        conns.append(conn)
        log(out, {"connected": target})
    seq = 0
    while True:
        seq += 1
        for conn in conns:
            try:
                conn.send(f"{seq}\n".encode())
            except OSError:
                pass
        time.sleep(0.05)


def main():
    mode, path, targets = sys.argv[1], sys.argv[2], sys.argv[3:]
    with open(path, "a", encoding="utf-8") as out:
        {"serve": serve, "send": send}[mode](out, targets)


if __name__ == "__main__":
    main()
