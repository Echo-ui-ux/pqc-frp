#!/usr/bin/env python3
"""Test-only TCP business endpoint probe, for Linux/macOS/Windows."""
import argparse
import ipaddress
import socket

from probe import IO_TIMEOUT, TEST_BYTES, exchange, payload

PRIVATE = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("address",type=ipaddress.IPv4Address)
    p.add_argument("port",type=int)
    args=p.parse_args()
    if (not args.address.is_loopback and not any(args.address in n for n in PRIVATE)) or not 1024 <= args.port <= 65535:
        p.error("only private/loopback IPv4 disposable test endpoints are supported")
    with socket.create_connection((str(args.address),args.port),timeout=IO_TIMEOUT) as sock:
        exchange(sock,payload())
    print(f"PASS: {TEST_BYTES} bytes in each direction")

if __name__=="__main__":
    main()
