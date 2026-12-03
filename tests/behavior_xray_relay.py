#!/usr/bin/env python3
"""Packet-level behaviour test: real Xray, real geodata, loopback only.

Unlike validate_xray_relay.py (configuration validation), this sends actual TCP
connections through a SOCKS inbound tagged `vpn-in` and observes where each one
exits. The `direct` and `exit-a` outbounds are `freedom` outbounds with a
`redirect` to two local marker servers, so no traffic ever leaves the machine and
no real address is contacted. DNS answers come from the static `dns.hosts` table.

    tests/behavior_xray_relay.py --xray ./xray --geo-dir ./geo
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import build_xray_relay as relay_mod  # noqa: E402
import compose_xray_relay as compose_mod  # noqa: E402

HOSTS = {
    "example.ru": "93.184.216.35",
    "example.com": "93.184.216.34",
    "vk.com": "87.240.137.164",
    "force.ru": "93.184.216.36",
    "rebind.ru": "10.9.8.7",     # domestic-looking name that resolves to a private address
    "rebind.com": "10.9.8.7",    # foreign-looking name that resolves to a private address
}

UPSTREAM = {
    "kind": "throne-route-profile", "v": 1, "default_outbound": "proxy", "name": "synthetic",
    "rules": [
        {"action": "hijack-dns", "protocol": "dns", "type": "custom", "name": "u1"},
        {"action": "route", "ip_is_private": True, "outbound": "direct", "type": "custom", "name": "u2"},
        {"action": "route", "outbound": "direct", "type": "custom", "name": "u3",
         "rule_set": ["geoip-ru", "geosite-ru", "geosite-category-ru", "geosite-ru-available-only-inside"]},
    ],
}
CUSTOM = [
    {"name": "tld", "domain_suffix": ["ru"], "outbound": "direct"},
    {"name": "vk", "domain_suffix": ["vk.com"], "outbound": "direct"},
    {"name": "lan", "ip_cidr": ["192.168.0.0/16"], "outbound": "direct"},
    {"name": "proc", "process_name": ["steam"], "outbound": "direct"},
    {"name": "bt", "protocol": ["bittorrent"], "outbound": "direct"},
]
RELAY_CFG = {"force_foreign": [{"name": "ff", "domain_suffix": ["force.ru"]}], "acknowledged": {"rule_sets": ["geosite-ru"]}}
LOCAL = {"block": [{"ip": ["93.184.216.99/32"], "network": "tcp", "port": "22"}]}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Marker(threading.Thread):
    """Replies with a one-letter marker; answers HTTP probes with 204 for the observatory."""

    def __init__(self, marker: bytes):
        super().__init__(daemon=True)
        self.marker, self.sock = marker, socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]

    def run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(conn,), daemon=True).start()

    def handle(self, conn):
        with conn:
            conn.settimeout(5)
            try:
                data = conn.recv(1024)
                if data.startswith((b"GET ", b"HEAD ")):
                    conn.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                elif data:
                    conn.sendall(self.marker)
            except OSError:
                pass


def socks_probe(port: int, host: str, dport: int, timeout: float = 6.0) -> str:
    """Return the marker the connection reached ('D', 'F') or 'BLOCKED'/'REFUSED'."""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return "REFUSED"
        try:
            addr = socket.inet_pton(socket.AF_INET, host)
            req = b"\x05\x01\x00\x01" + addr
        except OSError:
            try:
                addr = socket.inet_pton(socket.AF_INET6, host)
                req = b"\x05\x01\x00\x04" + addr
            except OSError:
                req = b"\x05\x01\x00\x03" + bytes([len(host)]) + host.encode()
        s.sendall(req + struct.pack("!H", dport))
        head = s.recv(4)
        if len(head) < 4 or head[1] != 0:
            return "REFUSED"
        s.recv({1: 6, 4: 18, 3: 1}[head[3]])
        s.sendall(b"ping\n")
        try:
            data = s.recv(16)
        except (socket.timeout, OSError):
            return "BLOCKED"
        return data.decode() if data else "BLOCKED"


def make_config(doc: dict, d_port: int, f_port: int, socks_port: int) -> dict:
    base = {
        "log": {"loglevel": "warning"},
        "dns": {"hosts": HOSTS, "servers": ["localhost"]},
        "inbounds": [{"tag": "vpn-in", "listen": "127.0.0.1", "port": socks_port, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": False}}],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {"redirect": f"127.0.0.1:{d_port}"}},
            {"tag": "block", "protocol": "blackhole"},
            {"tag": "exit-a", "protocol": "freedom", "settings": {"redirect": f"127.0.0.1:{f_port}"}},
        ],
        "burstObservatory": {"subjectSelector": ["exit-"], "pingConfig": {
            "destination": "http://probe.test/generate_204", "interval": "1s", "timeout": "3s", "connectivity": "", "sampling": 1}},
        "routing": {"balancers": [{"tag": "foreign", "selector": ["exit-"], "fallbackTag": "block", "strategy": {"type": "random"}}]},
    }
    return compose_mod.compose(base, doc, LOCAL)


def run_cases(xray: str, geo_dir: str, doc: dict, cases: list[tuple[str, int, str, str]]) -> list[str]:
    d, f = Marker(b"D"), Marker(b"F")
    d.start(), f.start()
    socks_port = free_port()
    cfg = make_config(doc, d.port, f.port, socks_port)
    failures: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "config.json")
        relay_mod.atomic_write(path, relay_mod.dumps(cfg))
        proc = subprocess.Popen([xray, "run", "-c", path], env=dict(os.environ, XRAY_LOCATION_ASSET=geo_dir),
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            deadline = time.time() + 30
            while time.time() < deadline:  # wait for listener AND for the observatory to mark the exit alive
                try:
                    if socks_probe(socks_port, "probe-ready.example.org", 80, 3) == "F":
                        break
                except OSError:
                    pass
                time.sleep(0.5)
            else:
                raise RuntimeError("xray never became ready:\n" + (proc.stdout.read() if proc.poll() is not None else ""))
            for host, port, want, why in cases:
                try:
                    got = socks_probe(socks_port, host, port)
                except OSError as exc:
                    got = f"ERROR({exc})"
                status = "ok  " if got == want else "FAIL"
                print(f"  {status} {host}:{port:<5} expected {want:<7} got {got:<8} {why}")
                if got != want:
                    failures.append(f"{host}:{port} expected {want}, got {got} ({why})")
        finally:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
            d.sock.close(), f.sock.close()
    return failures


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--xray", required=True)
    ap.add_argument("--geo-dir", required=True)
    args = ap.parse_args(argv)

    doc, findings, _ = relay_mod.build_policy(UPSTREAM, CUSTOM, RELAY_CFG)
    relay_mod.validate_output(doc)
    # "probe-ready.example.org" is not in the host table: add it as a plain foreign name.
    HOSTS["probe-ready.example.org"] = "93.184.216.50"

    cases = [
        # (destination, port, expected marker, why)
        ("example.ru", 80, "D", "domain:ru custom direct rule"),
        ("vk.com", 80, "D", "custom domain_suffix direct"),
        ("example.com", 80, "F", "no domestic match -> catch-all foreign"),
        ("77.88.8.8", 80, "D", "geoip:ru upstream rule"),
        ("8.8.8.8", 80, "F", "public non-RU IP -> foreign"),
        ("force.ru", 80, "F", "force-foreign override beats domain:ru direct"),
        ("10.0.0.1", 80, "BLOCKED", "RFC1918 blocked"),
        ("192.168.1.1", 80, "BLOCKED", "client LAN-direct is NOT relay-direct"),
        ("127.0.0.1", 80, "BLOCKED", "loopback blocked"),
        ("169.254.169.254", 80, "BLOCKED", "cloud metadata blocked"),
        ("::1", 80, "BLOCKED", "IPv6 loopback blocked"),
        ("fd00:ec2::254", 80, "BLOCKED", "IPv6 ULA / AWS metadata blocked"),
        ("::ffff:10.0.0.1", 80, "BLOCKED", "IPv4-mapped private blocked"),
        ("rebind.ru", 80, "BLOCKED", "domestic name resolving to private IP blocked (IPOnDemand)"),
        ("rebind.com", 80, "BLOCKED", "foreign name resolving to private IP blocked"),
        ("93.184.216.99", 22, "BLOCKED", "deployment-local exclusion (tcp/22)"),
        ("93.184.216.99", 80, "F", "local exclusion is scoped to its port"),
    ]
    print("domainStrategy IPOnDemand:")
    failures = run_cases(args.xray, args.geo_dir, doc, cases)

    # Contrast run: shows why IPIfNonMatch is NOT the default.
    weak = copy.deepcopy(doc)
    weak["routing"]["domainStrategy"] = "IPIfNonMatch"
    print("domainStrategy IPIfNonMatch (documented risk, expected to differ):")
    failures += run_cases(args.xray, args.geo_dir, weak, [
        ("rebind.ru", 80, "D", "WEAKER: domain rule wins before the IP block is evaluated"),
    ])

    if failures:
        print("\nFAILED:\n  " + "\n  ".join(failures), file=sys.stderr)
        return 1
    print("\nALL BEHAVIOUR CHECKS PASSED (TCP only, loopback, no external traffic)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
