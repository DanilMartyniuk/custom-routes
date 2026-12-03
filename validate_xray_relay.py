#!/usr/bin/env python3
"""Validate the generated relay routing with a real Xray binary and real geodata.

This is CONFIGURATION validation only: Xray parses a complete temporary config
(dummy inbound/outbounds/balancer, no credentials, no external calls), loads the
exact geoip.dat/geosite.dat given, and must accept it. Packet-level routing
behaviour is exercised separately by tests/behavior_xray_relay.py.

    validate_xray_relay.py --xray ./xray --geo-dir ./geo [--relay FILE]
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile

import build_xray_relay as relay_mod
import compose_xray_relay as compose_mod
from build_xray_relay import RelayError

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "tests", "fixtures")


def _varint(buf: bytes, i: int):
    result = shift = 0
    while True:
        b = buf[i]
        i += 1
        result |= (b & 0x7F) << shift
        if b < 0x80:
            return result, i
        shift += 7


def dat_tags(path: str) -> set[str]:
    """Tags (upper-cased) in a geoip.dat/geosite.dat: repeated entry{ string country_code = 1; ... }."""
    with open(path, "rb") as fh:
        buf = fh.read()
    tags, i = set(), 0
    while i < len(buf):
        key, i = _varint(buf, i)
        if key & 7 != 2:
            raise RelayError(f"{path}: not a geodata protobuf file")
        length, i = _varint(buf, i)
        entry, i = buf[i:i + length], i + length
        k2, j = _varint(entry, 0)
        if k2 != 0x0A:
            raise RelayError(f"{path}: unexpected entry layout")
        n, j = _varint(entry, j)
        tags.add(entry[j:j + n].decode().upper())
    return tags


def _entries(path: str):
    """Yield (upper-cased tag, entry bytes) for every top-level entry of a geoip.dat/geosite.dat."""
    with open(path, "rb") as fh:
        buf = fh.read()
    i = 0
    while i < len(buf):
        key, i = _varint(buf, i)
        if key & 7 != 2:
            raise RelayError(f"{path}: not a geodata protobuf file")
        length, i = _varint(buf, i)
        entry, i = buf[i:i + length], i + length
        n, j = _varint(entry, 1)
        yield entry[j:j + n].decode().upper(), entry[j + n:]


def _fields(buf: bytes):
    i = 0
    while i < len(buf):
        key, i = _varint(buf, i)
        field, wire = key >> 3, key & 7
        if wire == 2:
            n, i = _varint(buf, i)
            yield field, buf[i:i + n]
            i += n
        elif wire == 0:
            val, i = _varint(buf, i)
            yield field, val
        else:
            raise RelayError("unsupported protobuf wire type in geodata")


def geosite_domains(path: str, tag: str, limit: int = 2000) -> list[tuple[int, str]]:
    """(type, value) pairs of a geosite tag; type 0 keyword, 1 regexp, 2 domain(suffix), 3 full."""
    for name, rest in _entries(path):
        if name == tag.upper():
            out = []
            for field, val in _fields(rest):
                if field == 2:
                    dtype, value = 0, ""
                    for f2, v2 in _fields(val):
                        if f2 == 1:
                            dtype = v2
                        elif f2 == 2:
                            value = v2.decode()
                    out.append((dtype, value))
                    if len(out) >= limit:
                        break
            return out
    raise RelayError(f"{path}: tag {tag!r} not found")


def geoip_cidrs(path: str, tag: str, limit: int = 4000) -> list[str]:
    import ipaddress
    for name, rest in _entries(path):
        if name == tag.upper():
            out = []
            for field, val in _fields(rest):
                if field == 2:
                    raw, prefix = b"", 0
                    for f2, v2 in _fields(val):
                        if f2 == 1:
                            raw = v2
                        elif f2 == 2:
                            prefix = v2
                    out.append(str(ipaddress.ip_network((ipaddress.ip_address(raw), prefix), strict=False)))
                    if len(out) >= limit:
                        break
            return out
    raise RelayError(f"{path}: tag {tag!r} not found")


def used_geo_tags(doc: dict) -> tuple[set[str], set[str]]:
    sites, ips = set(), set()
    for r in doc["routing"]["rules"]:
        for d in r.get("domain", []):
            if d.startswith("geosite:"):
                sites.add(d.split(":", 1)[1].split("@", 1)[0].upper())
        for ip in r.get("ip", []):
            if ip.startswith("geoip:"):
                ips.add(ip.split(":", 1)[1].upper())
    return sites, ips


def _load(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run_xray_test(xray: str, config_path: str, geo_dir: str) -> subprocess.CompletedProcess:
    env = dict(os.environ, XRAY_LOCATION_ASSET=geo_dir)
    return subprocess.run([xray, "run", "-test", "-c", config_path], env=env, capture_output=True, text=True, timeout=300)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--xray", required=True)
    ap.add_argument("--geo-dir", required=True, help="directory containing geoip.dat and geosite.dat")
    ap.add_argument("--relay", default=relay_mod.OUT_DEFAULT)
    ap.add_argument("--base", default=os.path.join(FIXTURES, "base_server_dummy.json"))
    ap.add_argument("--local", default=os.path.join(FIXTURES, "local_exclusions_example.json"))
    args = ap.parse_args(argv)
    try:
        doc = _load(args.relay)
        relay_mod.validate_output(doc)

        geoip, geosite = (os.path.join(args.geo_dir, n) for n in ("geoip.dat", "geosite.dat"))
        print(f"geoip.dat   sha256={sha256_file(geoip)}")
        print(f"geosite.dat sha256={sha256_file(geosite)}")
        sites, ips = used_geo_tags(doc)
        missing = sorted(sites - dat_tags(geosite)) + sorted("geoip:" + t for t in ips - dat_tags(geoip))
        if missing:
            raise RelayError(f"tags used by the policy are missing from the geodata: {missing}")
        print(f"geodata tags present: geosite={sorted(sites)} geoip={sorted(ips)}")

        base = _load(args.base)
        local = _load(args.local) if args.local else None
        final = compose_mod.compose(base, doc, local)
        with tempfile.TemporaryDirectory() as tmp:
            good = os.path.join(tmp, "config.json")
            relay_mod.atomic_write(good, relay_mod.dumps(final))
            res = run_xray_test(args.xray, good, args.geo_dir)
            if res.returncode != 0:
                raise RelayError(f"xray rejected the composed configuration:\n{res.stdout}{res.stderr}")
            print("xray -test: composed configuration accepted")

            # Negative control: prove the check can fail (a missing tag must be rejected).
            bad_cfg = copy.deepcopy(final)
            bad_cfg["routing"]["rules"].insert(0, {"inboundTag": ["vpn-in"], "domain": ["geosite:this-tag-does-not-exist"], "outboundTag": "block"})
            bad = os.path.join(tmp, "bad.json")
            relay_mod.atomic_write(bad, relay_mod.dumps(bad_cfg))
            if run_xray_test(args.xray, bad, args.geo_dir).returncode == 0:
                raise RelayError("negative control failed: xray accepted a nonexistent geosite tag; validation is not trustworthy")
            print("negative control: nonexistent tag correctly rejected")
    except (RelayError, OSError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print("VALID (configuration only; see tests/behavior_xray_relay.py for packet-level behaviour)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
