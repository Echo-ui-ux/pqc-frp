#!/usr/bin/env python3
"""Bounded synthetic TCP fixture; server never binds to a non-loopback address."""
import argparse
import hashlib
import hmac
import os
import socketserver
import struct

REQUEST = b"PQCT1"
REPLY = b"PQCR1"
MAX_BYTES = 1 << 20
FRAME = struct.Struct("!5sI32s")
TEST_BYTES = 512 * 1024
IO_TIMEOUT = 5.0

def read_exact(conn, count):
    out = bytearray()
    while len(out) < count:
        buf = conn.recv(min(64 * 1024, count - len(out)))
        if not buf:
            raise EOFError("connection closed during fixture frame")
        out.extend(buf)
    return bytes(out)

def read_frame(conn, expected_magic):
    magic, count, digest = FRAME.unpack(read_exact(conn, FRAME.size))
    if magic != expected_magic or not 1 <= count <= MAX_BYTES:
        raise ValueError("not a PQC acceptance frame")
    data = read_exact(conn, count)
    if not hmac.compare_digest(digest, hashlib.sha256(data).digest()):
        raise ValueError("fixture frame checksum mismatch")
    return data

def write_frame(conn, magic, data):
    if not 1 <= len(data) <= MAX_BYTES:
        raise ValueError("fixture payload outside permitted bounds")
    conn.sendall(FRAME.pack(magic, len(data), hashlib.sha256(data).digest()))
    conn.sendall(data)

def exchange(conn, data):
    write_frame(conn, REQUEST, data)
    if read_frame(conn, REPLY) != data[::-1]:
        raise ValueError("fixture reply did not match this request")

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        conn = self.request
        conn.settimeout(IO_TIMEOUT)
        try:
            data = read_frame(conn, REQUEST)
            write_frame(conn, REPLY, data[::-1])
            # Hold the established application connection for the failure test.
            conn.settimeout(150.0)
            if conn.recv(1):
                raise ValueError("only one request per fixture connection")
        except (OSError, EOFError, ValueError):
            pass

class Backend(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

def payload():
    return os.urandom(TEST_BYTES)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--port", type=int, required=True)
    args = p.parse_args()
    if not 1024 <= args.port <= 65535:
        p.error("fixture port must be between 1024 and 65535")
    with Backend(("127.0.0.1", args.port), Handler) as server:
        print(f"fixture ready: 127.0.0.1:{args.port}", flush=True)
        try:
            server.serve_forever(poll_interval=.2)
        except KeyboardInterrupt:
            pass

if __name__ == "__main__":
    main()
