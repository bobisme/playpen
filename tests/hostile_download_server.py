#!/usr/bin/python3 -I
"""The release server of tests/hostile_download.rs (bn-cxk2).

    hostile_download_server.py DIR IMAGES

Makes, in DIR (new and empty, the operator's), a CA and a server
certificate for localhost, 127.0.0.1 and 127.0.0.2 signed by it (with
`openssl`), then serves the guest images in IMAGES over HTTPS on two
addresses, A (127.0.0.1) and B (127.0.0.2), on one port, and over plain
HTTP on H (127.0.0.1) on another. (A and B share their port so that one
URL with a glob such as https://127.0.0.[1-2]:PORT/ could name both.) It
prints

    READY A_PORT B_PORT H_PORT DIR/ca.pem

once all three listen, and one line per request:

    REQ LISTENER HOST PATH STATUS SENT END

where END is `done` or the error that ended the response (the client went
away). It serves until its standard input ends.

A path is /MODE/NAME, NAME one of vmlinux and rootfs.ext4:

    good                   the image
    tamper                 the image with one byte changed (same size)
    tamper-rootfs          the kernel as it is, the root image as tamper
    short                  Content-Length of the image, half of it, then the
                           connection closes
    cut                    the first half, with a Content-Length of a half
    endless                no Content-Length; four times the image's size,
                           then nothing, with the connection held open
                           for 10 minutes: a body that never ends, which
                           cannot fill the client's disk
    big                    Content-Length of the image plus 4096, then those
                           bytes
    stall                  Content-Length of the image, its first MiB, then
                           nothing, with the connection held open for 10
                           minutes: a server that stops sending
    redirect-other         302 to https://127.0.0.2:B/good/NAME
    redirect-other-tamper  302 to https://127.0.0.2:B/tamper/NAME
    redirect-http          302 to http://127.0.0.1:H/good/NAME

Any other path is 404. The test gives the CA to curl by CURL_CA_BUNDLE, in
the environment of the playpen it runs only.
"""

import http.server
import os
import ssl
import subprocess
import sys
import threading
import time

NAMES = ("vmlinux", "rootfs.ext4")
CHUNK = 1 << 16
OUT = threading.Lock()


def say(line):
    with OUT:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()


def make_certs(d):
    def run(*args):
        subprocess.run(["openssl", *args], check=True, capture_output=True)

    ca_key, ca = os.path.join(d, "ca.key"), os.path.join(d, "ca.pem")
    key, csr, cert = (os.path.join(d, n) for n in ("server.key", "server.csr", "server.pem"))
    ext = os.path.join(d, "server.ext")
    run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", ca_key, "-out", ca, "-days", "2",
        "-subj", "/CN=playpen test CA of tests-hostile_download",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    with open(ext, "w") as f:
        f.write("subjectAltName=DNS:localhost,IP:127.0.0.1,IP:127.0.0.2\n"
                "basicConstraints=critical,CA:FALSE\n"
                "keyUsage=critical,digitalSignature\n"
                "extendedKeyUsage=serverAuth\n")
    run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", key, "-out", csr, "-subj", "/CN=localhost")
    run("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key,
        "-set_serial", "1", "-out", cert, "-days", "2", "-extfile", ext)
    return ca, cert, key


def handler(listener, images, ports):
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *args):
            pass

        def do_GET(self):
            self.sent, self.status, end = 0, 404, "done"
            try:
                self.answer()
            except (BrokenPipeError, ConnectionResetError, ssl.SSLError, OSError) as e:
                end = type(e).__name__
            say(f"REQ {listener} {self.headers.get('Host', '-')} {self.path} {self.status} {self.sent} {end}")

        def send(self, b):
            self.wfile.write(b)
            self.sent += len(b)

        def answer(self):
            parts = self.path.split("/")
            if len(parts) != 3 or parts[0] or parts[2] not in NAMES:
                self.send_error(404)
                return
            mode, name = parts[1], parts[2]
            path = os.path.join(images, name)
            size = os.path.getsize(path)
            target = {
                "redirect-other": f"https://127.0.0.2:{ports['B']}/good/{name}",
                "redirect-other-tamper": f"https://127.0.0.2:{ports['B']}/tamper/{name}",
                "redirect-http": f"http://127.0.0.1:{ports['H']}/good/{name}",
            }.get(mode)
            if target:
                self.send_response(302)
                self.send_header("Location", target)
                self.send_header("Content-Length", "0")
                self.end_headers()
                self.status = 302
                return
            if mode not in ("good", "tamper", "tamper-rootfs", "short", "cut", "endless", "big", "stall"):
                self.send_error(404)
                return
            self.status = 200
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            if mode in ("good", "tamper", "tamper-rootfs", "short", "stall"):
                self.send_header("Content-Length", str(size))
            elif mode == "cut":
                self.send_header("Content-Length", str(size // 2))
            elif mode == "big":
                self.send_header("Content-Length", str(size + 4096))
            self.end_headers()
            if mode == "endless":
                block = b"\0" * CHUNK
                while self.sent < 4 * size:
                    self.send(block)
                self.wfile.flush()
                time.sleep(600)
                return
            if mode == "stall":
                with open(path, "rb") as f:
                    self.send(f.read(1 << 20))
                self.wfile.flush()
                time.sleep(600)
                return
            limit = size // 2 if mode in ("short", "cut") else size
            tampered = mode == "tamper" or (mode == "tamper-rootfs" and name == "rootfs.ext4")
            flip = size // 2 if tampered else -1
            with open(path, "rb") as f:
                while self.sent < limit:
                    b = bytearray(f.read(min(CHUNK, limit - self.sent)))
                    if not b:
                        break
                    if self.sent <= flip < self.sent + len(b):
                        b[flip - self.sent] ^= 0x01
                    self.send(b)
            if mode == "big":
                self.send(b"\0" * 4096)

    return H


def main():
    d, images = sys.argv[1], sys.argv[2]
    ca, cert, key = make_certs(d)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ports = {}
    servers = []
    for listener, addr, tls in (("A", "127.0.0.1", True), ("B", "127.0.0.2", True), ("H", "127.0.0.1", False)):
        port = ports["A"] if listener == "B" else 0
        s = http.server.ThreadingHTTPServer((addr, port), handler(listener, images, ports))
        s.daemon_threads = True
        if tls:
            s.socket = ctx.wrap_socket(s.socket, server_side=True)
        ports[listener] = s.server_address[1]
        servers.append(s)
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    say(f"READY {ports['A']} {ports['B']} {ports['H']} {ca}")
    sys.stdin.read()


if __name__ == "__main__":
    main()
