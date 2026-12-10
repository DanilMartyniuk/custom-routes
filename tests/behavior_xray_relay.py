#!/usr/bin/env python3
"""Packet-level behaviour test: real Xray, real geodata, loopback only.

Topology (two real Xray processes, all on 127.0.0.1, no external address is ever contacted):

    SOCKS client -> relay xray [inbound vpn-in]
                      |-- outbound `direct`  : freedom, redirected to marker server D
                      |-- outbound `exit-a`  : VLESS (dummy UUID) -> exit xray [VLESS inbound] -> freedom -> marker server F
                      `-- outbound `block`   : blackhole

Evidence for each case comes from TWO independent sources, so a failed outbound can never be mistaken for a
correct block:
  1. the relay's own routing log (`Hit route rule: [rule] so taking detour [outbound] for [dest]`), which names
     the rule and outbound Xray actually chose;
  2. end-to-end payload: expected direct -> the connection must receive marker D's reply, foreign -> marker F's,
     block -> no reply AND zero payload connections reached either marker.
`block` is therefore only reported when the log shows the blackhole detour; an unreachable exit shows up as a
FAIL (log says exit-a, no data), never as a pass.

Modes:
    behavior_xray_relay.py --xray X --geo-dir G                       synthetic policy (fixtures below)
    behavior_xray_relay.py --xray X --geo-dir G --relay-file build/My_Bypass_Russia_XrayRelay.json
        run the ACTUAL generated artifact; expectations are derived from profiles/relay.json / relay_rules.json
        (sing-box semantics), from NON_PUBLIC_CIDRS, and from samples read out of the real geodata files.

NOT covered (stated plainly): UDP, encrypted BitTorrent, real transport obfuscation/TLS/REALITY between relay and
exit, DNS behaviour beyond a static host table, and reachability from real Russian ISPs or of real foreign hosts.
"""
from __future__ import annotations

import argparse
import copy
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
import build_xray_relay as relay_mod  # noqa: E402
import compose_xray_relay as compose_mod  # noqa: E402
import validate_xray_relay as geo_mod  # noqa: E402
from test_mixed_semantics import sb_match  # noqa: E402

UUID = "11111111-2222-4333-8444-555555555555"  # dummy, loopback-only
HOSTS = {
    "example.ru": "93.184.216.35",
    "example.com": "93.184.216.34",
    "vk.com": "87.240.137.164",
    "force.ru": "93.184.216.36",
    "sensitive.ru": "93.184.216.200",     # mixed rule: outside its 93.184.216.80/28
    "ip-in-cidr.example": "93.184.216.85",
    "blocked.example": "93.184.216.201",  # mixed block rule: outside its 93.184.216.112/28
    "rebind.ru": "10.9.8.7",     # domestic-looking name that resolves to a private address
    "rebind.com": "10.9.8.7",    # foreign-looking name that resolves to a private address
    "probe-ready.example.org": "93.184.216.50",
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
    {"name": "sens", "domain_suffix": ["sensitive.ru"], "ip_cidr": ["93.184.216.80/28"], "outbound": "proxy"},
    {"name": "mblock", "domain_suffix": ["blocked.example"], "ip_cidr": ["93.184.216.112/28"], "outbound": "block"},
    {"name": "tld", "domain_suffix": ["ru"], "outbound": "direct"},
    {"name": "vk", "domain_suffix": ["vk.com"], "outbound": "direct"},
    {"name": "lan", "ip_cidr": ["192.168.0.0/16"], "outbound": "direct"},
    {"name": "proc", "process_name": ["steam"], "outbound": "direct"},
    {"name": "bt", "protocol": ["bittorrent"], "outbound": "direct"},
]
RELAY_CFG = {"force_foreign": [{"name": "ff", "domain_suffix": ["force.ru"]}], "acknowledged": {"rule_sets": ["geosite-ru"]}}
LOCAL = {"block": [{"ip": ["93.184.216.99/32"], "network": "tcp", "port": "22"}]}
OUTBOUND_NAME = {"direct": "direct", "exit-a": "foreign", "block": "block"}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Marker(threading.Thread):
    """Replies with a one-letter marker. HTTP probes (observatory) get 204 and are NOT counted as payload."""

    def __init__(self, marker: bytes):
        super().__init__(daemon=True)
        self.marker, self.payload_hits, self.lock = marker, 0, threading.Lock()
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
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
                    with self.lock:
                        self.payload_hits += 1
                    conn.sendall(self.marker)
            except OSError:
                pass


def socks_probe(port: int, host: str, dport: int, timeout: float = 6.0, *, payload: bytes = b"ping\n") -> str:
    """Return the marker reply ('D', 'F'), or 'NOREPLY' / 'REFUSED'. Says nothing about WHY: see route_of()."""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return "REFUSED"
        try:
            req = b"\x05\x01\x00\x01" + socket.inet_pton(socket.AF_INET, host)
        except OSError:
            try:
                req = b"\x05\x01\x00\x04" + socket.inet_pton(socket.AF_INET6, host)
            except OSError:
                req = b"\x05\x01\x00\x03" + bytes([len(host)]) + host.encode()
        s.sendall(req + struct.pack("!H", dport))
        head = s.recv(4)
        if len(head) < 4 or head[1] != 0:
            return "REFUSED"
        s.recv({1: 6, 4: 18, 3: 1}[head[3]])
        s.sendall(payload)
        try:
            data = s.recv(16)
        except (socket.timeout, OSError):
            return "NOREPLY"
        return data.decode() if data else "NOREPLY"


class Process:
    """An xray process whose merged stdout/stderr is captured line by line."""

    def __init__(self, xray, geo_dir, cfg: dict, tmp: str, name: str):
        self.path = os.path.join(tmp, f"{name}.json")
        relay_mod.atomic_write(self.path, relay_mod.dumps(cfg))
        self.lines: list[str] = []
        self.proc = subprocess.Popen([xray, "run", "-c", self.path], env=dict(os.environ, XRAY_LOCATION_ASSET=geo_dir),
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        for line in self.proc.stdout:
            self.lines.append(line.rstrip("\n"))

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.reader.join(2)


ROUTE_RE = re.compile(r"Hit route rule: \[(?P<rule>[^\]]*)\] so taking detour \[(?P<out>[^\]]*)\] for \[(?P<dest>.*)\]\s*$")


def dest_reprs(host: str, port: int) -> list[str]:
    """How Xray prints the destination in its routing log (IPv6 in brackets, IPv4-mapped may print as IPv4)."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return [f"tcp:{host}:{port}"]
    if ip.version == 4:
        return [f"tcp:{ip}:{port}"]
    out = [f"tcp:[{ip.compressed}]:{port}"]
    if ip.ipv4_mapped:
        out.append(f"tcp:{ip.ipv4_mapped}:{port}")
    return out


class Rig:
    """relay + exit + markers. `run_case` returns (rule, outbound, reply, d_hits, f_hits) from independent evidence."""

    def __init__(self, xray: str, geo_dir: str, doc: dict, local, hosts: dict, domain_strategy: str | None = None):
        self.xray, self.geo_dir = xray, geo_dir
        self.d, self.f = Marker(b"D"), Marker(b"F")
        self.d.start(), self.f.start()
        self.tmp = tempfile.TemporaryDirectory()
        self.socks_port, exit_port = free_port(), free_port()
        exit_cfg = {
            "log": {"loglevel": "info"},
            "inbounds": [{"tag": "exit-in", "listen": "127.0.0.1", "port": exit_port, "protocol": "vless",
                          "settings": {"clients": [{"id": UUID}], "decryption": "none"}}],
            # the VLESS inbound's built-in private-address block would reject the loopback redirect: allow it explicitly
            "outbounds": [{"tag": "out", "protocol": "freedom",
                           "settings": {"redirect": f"127.0.0.1:{self.f.port}", "finalRules": [{"action": "allow"}]}}],
        }
        base = {
            "log": {"loglevel": "info"},
            # Every name resolves from this static table (the regexp entry is a catch-all for unlisted names); the only
            # DNS server is a dead loopback port, so a lookup can never leave this machine nor depend on the host's resolver.
            "dns": {"hosts": {**hosts, "regexp:.*": "93.184.216.250"}, "servers": [{"address": "127.0.0.1", "port": free_port()}]},
            "inbounds": [{"tag": "vpn-in", "listen": "127.0.0.1", "port": self.socks_port, "protocol": "socks",
                          "settings": {"auth": "noauth", "udp": False}}],
            "outbounds": [
                {"tag": "direct", "protocol": "freedom", "settings": {"redirect": f"127.0.0.1:{self.d.port}"}},
                {"tag": "block", "protocol": "blackhole"},
                {"tag": "exit-a", "protocol": "vless", "settings": {"vnext": [
                    {"address": "127.0.0.1", "port": exit_port, "users": [{"id": UUID, "encryption": "none"}]}]}},
            ],
            "burstObservatory": {"subjectSelector": ["exit-"], "pingConfig": {
                "destination": "http://probe.test/generate_204", "interval": "10s", "timeout": "3s", "connectivity": "", "sampling": 1}},
            "routing": {"balancers": [{"tag": "foreign", "selector": ["exit-"], "fallbackTag": "block", "strategy": {"type": "random"}}]},
        }
        cfg = compose_mod.compose(base, doc, local)
        if domain_strategy:
            cfg["routing"]["domainStrategy"] = domain_strategy
        self.exit = Process(xray, geo_dir, exit_cfg, self.tmp.name, "exit")
        self.relay = Process(xray, geo_dir, cfg, self.tmp.name, "relay")
        self.wait_ready()

    def wait_ready(self):
        deadline = time.time() + 40
        while time.time() < deadline:  # listener up AND the observatory has marked the exit alive
            try:
                if socks_probe(self.socks_port, "probe-ready.example.org", 80, 3) == "F":
                    return
            except OSError:
                pass
            if self.relay.proc.poll() is not None or self.exit.proc.poll() is not None:
                break
            time.sleep(0.5)
        raise RuntimeError("xray never became ready:\n" + "\n".join(self.relay.lines[-15:] + self.exit.lines[-15:]))

    def run_case(self, host: str, port: int, *, payload: bytes = b"ping\n"):
        start = len(self.relay.lines)
        d0, f0 = self.d.payload_hits, self.f.payload_hits
        try:
            reply = socks_probe(self.socks_port, host, port, payload=payload)
        except OSError as exc:
            reply = f"ERROR({exc})"
        time.sleep(0.15)  # let the log reader catch up
        wanted = dest_reprs(host, port)
        hit = None
        for line in self.relay.lines[start:]:
            m = ROUTE_RE.search(line)
            if m and m["dest"] in wanted:
                hit = m
        rule, out = (hit["rule"], hit["out"]) if hit else (None, None)
        return rule, out, reply, self.d.payload_hits - d0, self.f.payload_hits - f0

    def stop(self):
        for p in (self.relay, self.exit):
            p.stop()
        self.d.sock.close(), self.f.sock.close()
        self.tmp.cleanup()


# case = (host, port, expected 'direct'|'foreign'|'block', why)
def judge(expected: str, got) -> str | None:
    """None if the evidence proves `expected`, else a short reason."""
    rule, out, reply, d_hits, f_hits = got
    if out is None:
        return f"no routing decision in the log (reply={reply})"
    route = OUTBOUND_NAME.get(out, out)
    if route != expected:
        return f"routed to {out} by [{rule}], expected {expected}"
    if expected == "direct" and not (reply == "D" and d_hits == 1 and f_hits == 0):
        return f"routing was correct but data did not arrive (reply={reply}, D hits={d_hits}, F hits={f_hits})"
    if expected == "foreign" and not (reply == "F" and f_hits == 1 and d_hits == 0):
        return f"routing was correct but data did not arrive (reply={reply}, D hits={d_hits}, F hits={f_hits})"
    if expected == "block" and (reply in ("D", "F") or d_hits or f_hits):
        return f"log says block but data reached a marker (reply={reply}, D hits={d_hits}, F hits={f_hits})"
    return None


def run_cases(rig: Rig, cases, label: str) -> list[str]:
    print(label)
    failures = []
    for host, port, expected, why in cases:
        got = rig.run_case(host, port)
        problem = judge(expected, got)
        print(f"  {'ok  ' if problem is None else 'FAIL'} {host}:{port:<5} {expected:<8} via [{got[0]}] {why}")
        if problem:
            failures.append(f"{host}:{port} expected {expected}: {problem} ({why})")
    return failures


# ---- case derivation ------------------------------------------------------------------------------
def nonpublic_cases() -> list:
    """One group of addresses per NON_PUBLIC_CIDRS entry: first, second, middle and last address of the network.

    Special addresses are exercised explicitly (not skipped): 0.0.0.0, multicast, broadcast, `::`, `::1`. They are judged
    like every other address: Xray must pick the blackhole for them; no connection may reach a marker.
    """
    cases = []
    for cidr in relay_mod.NON_PUBLIC_CIDRS:
        net = ipaddress.ip_network(cidr)
        picks = {net[0], net[min(1, net.num_addresses - 1)], net[net.num_addresses // 2], net[-1]}
        for ip in sorted(picks):
            cases.append((str(ip), 80, "block", f"non-public {cidr}"))
    cases += [("::ffff:10.0.0.1", 80, "block", "IPv4-mapped private"), ("::ffff:127.0.0.1", 80, "block", "IPv4-mapped loopback"),
              ("::ffff:192.168.1.1", 80, "block", "IPv4-mapped client-LAN (never relay-direct)"),
              ("169.254.169.254", 80, "block", "cloud metadata"), ("fd00:ec2::254", 80, "block", "IPv6 AWS metadata (ULA)")]
    return cases


def source_rule_cases(source_rules: list, upstream_domains=()) -> list:
    """Cases from SOURCE custom rules using sing-box semantics (never from the generated artifact itself).

    Protocol rules use their own payload tests below.
    """
    usable = [r for r in source_rules if r.get("action", "route") == "route" and not r.get("disabled")
              and not set(r) & {"process_name", "process_path", "process_path_regex", "package_name", "protocol", "invert", "rule_set"}
              and r.get("outbound") in ("direct", "proxy", "block")]
    target = {"direct": "direct", "proxy": "foreign", "block": "block"}
    cases = []

    def expect(dest):
        for r in usable:
            if sb_match(r, dest):
                if r.get("ip_cidr") and not r.get("domain_suffix") and not r.get("domain") and r["outbound"] == "direct":
                    return None  # client-LAN style direct rule: never translated, no expectation
                return target[r["outbound"]]
        return None

    for i, r in enumerate(usable):
        for suffix in r.get("domain_suffix", []):
            host = f"probe.{suffix}"
            want = expect({"domain": host, "ips": ["93.184.216.250"], "port": 80, "network": "tcp"})
            if want:
                cases.append((host, 80, want, f"source rule '{r['name']}' (domain_suffix {suffix})"))
        for dom in r.get("domain", []):
            want = expect({"domain": dom, "ips": ["93.184.216.250"], "port": 80, "network": "tcp"})
            if want:
                cases.append((dom, 80, want, f"source rule '{r['name']}' (domain)"))
        for cidr in r.get("ip_cidr", []):
            net = ipaddress.ip_network(cidr)
            if any(net.overlaps(ipaddress.ip_network(n)) for n in relay_mod.NON_PUBLIC_CIDRS):
                continue
            ip = str(net[min(5, net.num_addresses - 1)])
            want = expect({"domain": None, "ips": [ip], "port": 80, "network": "tcp"})
            if want:
                cases.append((ip, 80, want, f"source rule '{r['name']}' (ip_cidr {cidr})"))
    return cases


def override_cases(doc: dict) -> list:
    """Relay-only overrides present in the generated policy (force_foreign / direct / block)."""
    cases = []
    kinds = {"relay-force-foreign": "foreign", "relay-direct-override": "direct", "relay-sec-override-block": "block"}
    for r in doc["routing"]["rules"]:
        for prefix, want in kinds.items():
            if r["ruleTag"].startswith(prefix):
                for d in r.get("domain", []):
                    kind, _, val = d.partition(":")
                    if kind in ("domain", "full"):
                        cases.append((f"probe.{val}" if kind == "domain" else val, 80, want, f"relay override [{r['ruleTag']}] {d}"))
                for ip in r.get("ip", []):
                    if not ip.startswith("geoip:"):
                        cases.append((str(ipaddress.ip_network(ip)[1]), 80, want, f"relay override [{r['ruleTag']}] {ip}"))
    return cases


def in_nets(ip: str, nets) -> bool:
    return any(ipaddress.ip_address(ip) in ipaddress.ip_network(n) for n in nets)


def geodata_cases(geo_dir: str, custom_suffixes) -> list:
    ru = geo_mod.geoip_cidrs(os.path.join(geo_dir, "geoip.dat"), "RU")
    ru4 = [n for n in ru if ":" not in n and not any(ipaddress.ip_network(n).overlaps(ipaddress.ip_network(x)) for x in relay_mod.NON_PUBLIC_CIDRS)]
    cases = [(str(ipaddress.ip_network(ru4[0])[1]), 80, "direct", f"geoip:ru sample from the real geoip.dat ({ru4[0]})")]
    sites = [v for t, v in geo_mod.geosite_domains(os.path.join(geo_dir, "geosite.dat"), "CATEGORY-RU") if t in (2, 3)]
    sample = next((v for v in sites if not any(v == s or v.endswith("." + s) for s in custom_suffixes)), None)
    if sample:
        cases.append((sample, 80, "direct", f"geosite:category-ru sample from the real geosite.dat ({sample})"))
    return cases


def foreign_ip_not_ru(geo_dir: str) -> str:
    ru = geo_mod.geoip_cidrs(os.path.join(geo_dir, "geoip.dat"), "RU")
    for ip in ("93.184.216.34", "8.8.8.8", "1.1.1.1", "9.9.9.9"):
        if not in_nets(ip, [n for n in ru if ":" not in n]):
            return ip
    raise RuntimeError("no non-RU sample address found")


def all_exits_down(rig: Rig) -> list[str]:
    """Kill the only exit; once the observatory notices, foreign-bound traffic must go to the blackhole, never direct."""
    print("all foreign exits unavailable:")
    rig.exit.stop()
    deadline, seen = time.time() + 60, None
    while time.time() < deadline:
        got = rig.run_case("example.com", 80)
        if got[1] == "block":
            seen = got
            break
        time.sleep(2)
    if not seen:
        return ["with every exit down, foreign-bound traffic never fell back to the blackhole"]
    d0 = rig.d.payload_hits
    fails = []
    for host, port in (("example.com", 80), ("93.184.216.77", 443), ("rebind.com", 80)):
        got = rig.run_case(host, port)
        ok = got[1] == "block" and got[2] not in ("D", "F") and rig.d.payload_hits == d0 and got[4] == 0
        print(f"  {'ok  ' if ok else 'FAIL'} {host}:{port:<5} block    via [{got[0]}] all exits down -> blackhole fallback, never direct")
        if not ok:
            fails.append(f"{host}:{port} with all exits down: out={got[1]} reply={got[2]} D hits={rig.d.payload_hits - d0}")
    return fails


def load_json(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--xray", required=True)
    ap.add_argument("--geo-dir", required=True)
    ap.add_argument("--relay-file", help="test this generated artifact instead of the synthetic policy")
    ap.add_argument("--custom", help="override relay manifest with a flat JSON list")
    ap.add_argument("--skip-all-exits-down", action="store_true")
    args = ap.parse_args(argv)

    failures: list[str] = []
    if args.relay_file:
        doc = load_json(args.relay_file)
        relay_mod.validate_output(doc)
        source = load_json(args.custom) if args.custom else relay_mod.load_rules("relay")
        hosts = dict(HOSTS)
        foreign = foreign_ip_not_ru(args.geo_dir)
        hosts["foreign-sample.example.net"] = foreign
        suffixes = [s for r in source for s in r.get("domain_suffix", [])]
        cases = (nonpublic_cases() + source_rule_cases(source) + override_cases(doc) + geodata_cases(args.geo_dir, suffixes) + [
            ("foreign-sample.example.net", 80, "foreign", f"no domestic match -> catch-all foreign (resolves to {foreign})"),
            (foreign, 443, "foreign", "public non-RU IP -> foreign"),
            ("rebind.ru", 80, "block", "domestic-looking name resolving to a private IP"),
            ("rebind.com", 80, "block", "foreign-looking name resolving to a private IP"),
        ])
        print(f"ARTIFACT MODE: {args.relay_file} ({len(doc['routing']['rules'])} rules, {len(cases)} derived cases)")
        rig = Rig(args.xray, args.geo_dir, doc, None, hosts)
        try:
            failures += run_cases(rig, cases, f"domainStrategy {doc['routing']['domainStrategy']}:")
            if any(r.get("protocol") == ["bittorrent"] and r.get("outbound") == "direct" for r in source):
                handshake = b"\x13BitTorrent protocol" + bytes(48)
                for host, expected in ((foreign, "direct"), ("10.0.0.1", "block")):
                    got = rig.run_case(host, 6881, payload=handshake)
                    error = judge(expected, got)
                    if error:
                        failures.append(f"BitTorrent to {host}: {error}")
                    else:
                        print(f"  ok   BitTorrent to {host}: {expected} via [{got[0]}]")
            if not args.skip_all_exits_down:
                failures += all_exits_down(rig)
        finally:
            rig.stop()
    else:
        doc, _, _ = relay_mod.build_policy(copy.deepcopy(UPSTREAM), copy.deepcopy(CUSTOM), copy.deepcopy(RELAY_CFG))
        relay_mod.validate_output(doc)
        cases = nonpublic_cases() + [
            ("example.ru", 80, "direct", "domain:ru custom direct rule"),
            ("vk.com", 80, "direct", "custom domain_suffix direct"),
            ("example.com", 80, "foreign", "no domestic match -> catch-all foreign"),
            ("77.88.8.8", 80, "direct", "geoip:ru upstream rule"),
            ("8.8.8.8", 80, "foreign", "public non-RU IP -> foreign"),
            ("force.ru", 80, "foreign", "force-foreign override beats domain:ru direct"),
            ("sensitive.ru", 80, "foreign", "MIXED domain+ip force-foreign: domain matches, resolved IP is outside the CIDR"),
            ("93.184.216.85", 80, "foreign", "MIXED force-foreign: IP matches, no domain"),
            ("other.ru", 80, "direct", "broader .ru direct rule still applies after the mixed rule"),
            ("blocked.example", 80, "block", "MIXED domain+ip block: domain matches, resolved IP is outside the CIDR"),
            ("93.184.216.115", 80, "block", "MIXED block: IP matches, no domain"),
            ("192.168.1.1", 80, "block", "client LAN-direct is NOT relay-direct"),
            ("rebind.ru", 80, "block", "domestic name resolving to private IP blocked (IPOnDemand)"),
            ("rebind.com", 80, "block", "foreign name resolving to private IP blocked"),
            ("93.184.216.99", 22, "block", "deployment-local exclusion (tcp/22)"),
            ("93.184.216.99", 80, "foreign", "local exclusion is scoped to its port"),
        ]
        print(f"SYNTHETIC MODE ({len(cases)} cases)")
        rig = Rig(args.xray, args.geo_dir, doc, LOCAL, HOSTS)
        try:
            failures += run_cases(rig, cases, "domainStrategy IPOnDemand:")
            if not args.skip_all_exits_down:
                failures += all_exits_down(rig)
        finally:
            rig.stop()
        # Contrast run: shows why IPIfNonMatch is NOT the default.
        weak = Rig(args.xray, args.geo_dir, doc, LOCAL, HOSTS, domain_strategy="IPIfNonMatch")
        try:
            got = weak.run_case("rebind.ru", 80)
            print(f"domainStrategy IPIfNonMatch (documented risk): rebind.ru:80 -> {OUTBOUND_NAME.get(got[1], got[1])} via [{got[0]}]")
            if OUTBOUND_NAME.get(got[1]) != "direct":
                failures.append("expected the documented IPIfNonMatch weakness (domain rule before IP block) to reproduce")
        finally:
            weak.stop()

    if failures:
        print("\nFAILED:\n  " + "\n  ".join(failures), file=sys.stderr)
        return 1
    print("\nALL BEHAVIOUR CHECKS PASSED (TCP only, loopback only, no external traffic; UDP, encrypted BitTorrent, real transport "
          "obfuscation and real ISP reachability are NOT covered)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
