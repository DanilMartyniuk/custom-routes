#!/usr/bin/env python3
"""Generate native Xray routing rules for a Russia-based terminating relay.

Topology: client -> Russian Xray relay -> selected foreign Xray exit -> Internet.

Inputs (routing data only; nothing downloaded is ever executed):
  * upstream Throne profile  (Bypass_Russia, fetched over HTTPS, size-bounded)
  * profiles/relay.json         (ordered relay rule manifest)
  * relay_rules.json         (relay-only overrides; never affects clients)

Outputs:
  * generated/My_Bypass_Russia_XrayRelay.json       {"routing": {"domainStrategy", "rules"}}
  * generated/My_Bypass_Russia_XrayRelay.meta.json  provenance + conversion report (deterministic)

The output is a fragment for explicit merging into a server config (see
compose_xray_relay.py). It never contains credentials, inbounds, outbounds,
balancers, transport settings or addresses. See XRAY_RELAY.md.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import ipaddress
import json
import os
import re
import sys
import tempfile
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Optional

from rule_sources import load_rules

GENERATOR_VERSION = 1

UPSTREAM_URL = "https://raw.githubusercontent.com/throneproj/routeprofiles/profile/Bypass_Russia"
MAX_UPSTREAM_BYTES = 256 * 1024
MAX_RULES = 500
MAX_LIST_ITEMS = 20000
FETCH_TIMEOUT = 30
FETCH_ATTEMPTS = 3

OUT_DEFAULT = "generated/My_Bypass_Russia_XrayRelay.json"
META_DEFAULT = "generated/My_Bypass_Russia_XrayRelay.meta.json"
RELAY_DEFAULT = "relay_rules.json"

# Integration identifiers the consuming server must define.
INBOUND_TAG = "vpn-in"
DIRECT = "direct"
BLOCK = "block"
BALANCER = "foreign"  # balancer tag; not an outbound tag

DOMAIN_STRATEGIES = ("IPOnDemand", "IPIfNonMatch", "AsIs")
DEFAULT_DOMAIN_STRATEGY = "IPOnDemand"

# ruleTag prefixes. compose_xray_relay.py inserts deployment-local exclusions
# right after the last rule whose tag starts with SECURITY_TAG_PREFIX.
SECURITY_TAG_PREFIX = "relay-sec-"
NONPUBLIC_TAG = "relay-sec-nonpublic"
CATCHALL_TAG = "relay-catchall"

# Destinations a client must never reach through the relay (IPv4 and IPv6).
# Explicit CIDRs on purpose: they do not depend on any geoip.dat content.
# IPv4-mapped IPv6 (::ffff:0:0/96) is deliberately absent: Xray rejects that prefix
# because it normalizes mapped addresses to IPv4, where the IPv4 entries apply.
NON_PUBLIC_CIDRS = (
    # IPv4
    "0.0.0.0/8",        # "this" network
    "10.0.0.0/8",       # RFC1918
    "100.64.0.0/10",    # CGNAT (also Alibaba Cloud metadata 100.100.100.200)
    "127.0.0.0/8",      # loopback
    "169.254.0.0/16",   # link-local, cloud metadata 169.254.169.254
    "172.16.0.0/12",    # RFC1918
    "192.0.0.0/24",     # IETF protocol assignments
    "192.0.2.0/24",     # TEST-NET-1
    "192.88.99.0/24",   # deprecated 6to4 relay anycast
    "192.168.0.0/16",   # RFC1918
    "198.18.0.0/15",    # benchmarking
    "198.51.100.0/24",  # TEST-NET-2
    "203.0.113.0/24",   # TEST-NET-3
    "224.0.0.0/4",      # multicast
    "240.0.0.0/4",      # reserved + limited broadcast
    # IPv6
    "::/128",           # unspecified
    "::1/128",          # loopback
    "64:ff9b::/96",     # NAT64 well-known prefix
    "100::/64",         # discard-only
    "2001::/32",        # Teredo
    "2001:db8::/32",    # documentation
    "2002::/16",        # 6to4 (embeds IPv4)
    "fc00::/7",         # unique local (includes AWS fd00:ec2::254 metadata)
    "fe80::/10",        # link-local
    "fec0::/10",        # deprecated site-local
    "ff00::/8",         # multicast
)
_NON_PUBLIC_NETS = tuple(ipaddress.ip_network(c) for c in NON_PUBLIC_CIDRS)

# Throne/sing-box rule-set name -> (Xray field, Xray tag). ONLY verified equivalents:
# the tag must exist in the pinned geodata (checked by validate_xray_relay.py) and
# denote the same category. Evidence per entry is documented in XRAY_RELAY.md.
RULESET_MAP = {
    "geoip-ru": ("ip", "geoip:ru"),
    "geosite-category-ru": ("domain", "geosite:category-ru"),
    "geosite-ru-available-only-inside": ("domain", "geosite:ru-available-only-inside"),
}

CLIENT_PROCESS_KEYS = frozenset({"process_name", "process_path", "process_path_regex", "package_name"})
META_KEYS = frozenset({"name", "type", "action", "outbound", "disabled"})
SUPPORTED_COND_KEYS = frozenset(
    {"domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr", "port", "port_range", "network", "rule_set"}
)
DOMAIN_PREFIX = {"domain": "full:", "domain_suffix": "domain:", "domain_keyword": "keyword:", "domain_regex": "regexp:"}

LABEL_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$")
RE2_UNSUPPORTED = re.compile(r"\(\?<?[=!]|\\[1-9]|\(\?P=|\(\?\(")

INFO, WARNING = "info", "warning"


class RelayError(Exception):
    """Fatal problem: malformed input, unsafe policy, or failed fetch. Fails CI."""


@dataclass(frozen=True)
class Finding:
    level: str
    code: str
    source: str
    message: str

    def as_dict(self) -> dict:
        return {"level": self.level, "code": self.code, "source": self.source, "message": self.message}


@dataclass
class Acks:
    """Reviewed policy-loss acknowledgements from relay_rules.json (no blanket switch exists)."""
    rule_sets: frozenset = frozenset()
    findings: dict = field(default_factory=dict)  # (code, rule name) -> reason
    used: set = field(default_factory=set)


# Exclusions that are intentional because the rule is client-only. They are always INFO.
CLIENT_ONLY_CODES = frozenset({"client-action", "client-process-rule", "client-lan-rule", "bittorrent-excluded", "disabled"})


@dataclass
class Converted:
    conds: dict
    target: str  # "direct" | "block" | "foreign"
    label: str


# --------------------------------------------------------------------------- fetch / decode

def fetch_bounded(url: str, timeout: int = FETCH_TIMEOUT, max_bytes: int = MAX_UPSTREAM_BYTES,
                  attempts: int = FETCH_ATTEMPTS) -> bytes:
    """HTTPS GET with timeout, retries and a hard size bound. Never follows non-HTTPS."""
    if not url.lower().startswith("https://"):
        raise RelayError(f"refusing non-HTTPS URL: {url}")
    last: Optional[Exception] = None
    for attempt in range(1, attempts + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "custom-routes-xray-relay/1"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (https enforced)
                if not resp.geturl().lower().startswith("https://"):
                    raise RelayError("redirected to a non-HTTPS URL")
                declared = resp.headers.get("Content-Length")
                if declared and declared.isdigit() and int(declared) > max_bytes:
                    raise RelayError(f"upstream larger than {max_bytes} bytes")
                data = resp.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise RelayError(f"upstream larger than {max_bytes} bytes")
            return data
        except RelayError:
            raise
        except Exception as exc:  # network errors are retried, then fatal
            last = exc
            if attempt < attempts:
                time.sleep(2 * attempt)
    raise RelayError(f"fetching {url} failed after {attempts} attempts: {last}")


_B64_STD = re.compile(r"[A-Za-z0-9+/]*={0,2}")
_B64_URL = re.compile(r"[A-Za-z0-9_-]*={0,2}")


def strict_b64decode(text: str) -> bytes:
    """Strict Base64: standard OR URL-safe alphabet (never mixed), padding optional.

    Padding may be omitted (the upstream profile omits it) but, if present, must be exactly right.
    Whitespace, other characters, impossible lengths and non-canonical trailing bits are rejected.
    All validation happens before decoding, so no permissive decoder (and no deprecation warning
    for lenient input) is ever reached. Raises RelayError for every malformed input.
    """
    if not text or not text.isascii():
        raise RelayError("upstream is not valid base64: empty or non-ASCII")
    std, url = bool(_B64_STD.fullmatch(text)), bool(_B64_URL.fullmatch(text))
    if not (std or url):
        raise RelayError("upstream is not valid base64: illegal characters or mixed alphabets")
    body = text.rstrip("=")
    padding = len(text) - len(body)
    if len(body) % 4 == 1:
        raise RelayError("upstream is not valid base64: impossible length")
    if padding and padding != (-len(body)) % 4:
        raise RelayError("upstream is not valid base64: wrong padding")
    canonical = body.replace("-", "+").replace("_", "/") if "-" in body or "_" in body else body
    try:
        data = base64.b64decode(canonical + "=" * (-len(canonical) % 4), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise RelayError(f"upstream is not valid base64: {exc}") from exc
    if base64.b64encode(data).decode().rstrip("=") != canonical:
        raise RelayError("upstream is not valid base64: non-canonical trailing bits")
    return data


def decode_profile(raw: bytes) -> dict:
    """Decode and schema-check a throne://route/<base64 JSON> profile. Strict; no guessing."""
    try:
        text = raw.decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        raise RelayError(f"upstream is not UTF-8: {exc}") from exc
    prefix = "throne://route/"
    if text.lower().startswith(prefix):
        text = text[len(prefix):]
    if not text:
        raise RelayError("upstream profile is empty")
    payload = text.encode() if text.startswith("{") else strict_b64decode(text)
    try:
        profile = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RelayError(f"upstream profile is not valid JSON: {exc}") from exc
    if not isinstance(profile, dict):
        raise RelayError("upstream profile is not a JSON object")
    if profile.get("kind") != "throne-route-profile" or profile.get("v") != 1:
        raise RelayError("upstream profile has unexpected kind/version (want throne-route-profile v1)")
    rules = profile.get("rules")
    if not isinstance(rules, list) or not rules:
        raise RelayError("upstream profile has no rules")
    if len(rules) > MAX_RULES:
        raise RelayError(f"upstream profile has more than {MAX_RULES} rules")
    if not all(isinstance(r, dict) for r in rules):
        raise RelayError("upstream profile contains a non-object rule")
    return profile


# --------------------------------------------------------------------------- value validation

def _as_list(value, what: str, source: str) -> list:
    items = value if isinstance(value, list) else [value]
    if not items:
        raise RelayError(f"{source}: {what} is empty (an empty list would never match or match too much)")
    if len(items) > MAX_LIST_ITEMS:
        raise RelayError(f"{source}: {what} has more than {MAX_LIST_ITEMS} entries")
    return items


def _domain_entry(key: str, value, source: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RelayError(f"{source}: {key} entries must be non-empty strings")
    v = value.strip()
    if key == "domain_regex":
        if RE2_UNSUPPORTED.search(v):
            raise RelayError(f"{source}: regex {v!r} uses constructs RE2 (Xray) does not support")
        try:
            re.compile(v)
        except re.error as exc:
            raise RelayError(f"{source}: invalid regex {v!r}: {exc}") from exc
        return DOMAIN_PREFIX[key] + v
    v = v.lower()
    if key == "domain_keyword":
        if any(ch.isspace() for ch in v) or ":" in v:
            raise RelayError(f"{source}: keyword {v!r} must not contain whitespace or ':'")
        return DOMAIN_PREFIX[key] + v
    if v.startswith("."):
        raise RelayError(
            f"{source}: {key} entry {v!r} starts with '.', which has different semantics in "
            "sing-box and cannot be translated faithfully; remove the dot")
    if not LABEL_RE.match(v):
        raise RelayError(f"{source}: {key} entry {v!r} is not a plain ASCII/punycode domain name")
    return DOMAIN_PREFIX[key] + v


def _cidr_entry(value, source: str):
    if not isinstance(value, str):
        raise RelayError(f"{source}: ip_cidr entries must be strings")
    try:
        # strict=False tolerates host bits (e.g. 172.17.0.0/12) and normalizes the prefix.
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError as exc:
        raise RelayError(f"{source}: invalid ip_cidr {value!r}: {exc}") from exc


def _overlaps_non_public(net) -> bool:
    return any(net.version == n.version and net.overlaps(n) for n in _NON_PUBLIC_NETS)


def _port_part(value, source: str, is_range: bool) -> str:
    if is_range:
        if not isinstance(value, str) or ":" not in value:
            raise RelayError(f"{source}: port_range entries must look like 'a:b', got {value!r}")
        lo, _, hi = value.partition(":")
        lo_i = int(lo) if lo.strip() else 1
        hi_i = int(hi) if hi.strip() else 65535
        if not (0 <= lo_i <= hi_i <= 65535):
            raise RelayError(f"{source}: invalid port range {value!r}")
        return f"{max(lo_i, 1)}-{hi_i}"
    try:
        p = int(value)
    except (TypeError, ValueError) as exc:
        raise RelayError(f"{source}: invalid port {value!r}") from exc
    if not 1 <= p <= 65535:
        raise RelayError(f"{source}: port {p} out of range")
    return str(p)


# --------------------------------------------------------------------------- rule conversion

def convert_rule(rule: dict, source: str, *, forced_outbound: Optional[str] = None, strict: bool = False,
                 acks: Optional[Acks] = None, allow_bittorrent: bool = False) -> tuple[list[Converted], list[Finding]]:
    """Convert one Throne/sing-box rule into zero or more Xray conditions.

    sing-box default rule logic (official docs): (domain || domain_suffix || domain_keyword ||
    domain_regex || geosite || geoip || ip_cidr || ip_is_private) && (port || port_range) && other
    fields (network, protocol, process, ...). Xray ANDs different fields inside one rule, so the
    destination OR-group becomes one Xray branch per field kind (domain branch, IP branch), each
    carrying the shared port/network conditions, emitted consecutively so priority is unchanged.

    Safety contract: conditions that are ANDed with the destination group (process, protocol, ...)
    cannot be dropped without broadening the rule, so such a rule is excluded whole. Only the client
    LAN alternatives of the destination OR-group are dropped (narrowing), and that is reported.
    strict=True (relay-only overrides) turns every exclusion into an error.
    """
    acks = acks or Acks()
    findings: list[Finding] = []
    if not isinstance(rule, dict):
        raise RelayError(f"{source}: rule is not a JSON object")
    name = str(rule.get("name") or source)
    where = f"{source} ({name})" if rule.get("name") and rule.get("name") != source else source
    outbound = forced_outbound if forced_outbound is not None else rule.get("outbound")
    security = outbound in ("proxy", "block") or outbound not in ("direct",)  # unknown names: assume security-relevant
    shown = outbound if isinstance(outbound, str) else "?"

    def exclude(level: str, code: str, message: str):
        if strict:
            raise RelayError(f"{where}: {message}")
        key = (code, name)
        if level == WARNING and key in acks.findings:
            acks.used.add(key)
            level, message = INFO, f"{message} (acknowledged: {acks.findings[key]})"
        elif level == WARNING and security:
            raise RelayError(
                f"{where}: {message}. This rule enforces {shown!r}, so losing it is fatal by default. Fix or remove the rule, "
                f"or review it and acknowledge in relay_rules.json: acknowledged.findings += "
                f"{{\"code\": \"{code}\", \"rule\": \"{name}\", \"reason\": \"...\"}}")
        elif level == INFO and code in CLIENT_ONLY_CODES and outbound in ("block", "proxy"):
            message += f" (the source rule was '{outbound}' and is not enforced on the relay)"
        return [], [Finding(level, code, where, message)]

    if rule.get("disabled") is True:
        return exclude(INFO, "disabled", "rule is disabled in the source and was skipped")

    action = rule.get("action", "route")
    if action != "route":
        return exclude(INFO, "client-action", f"action {action!r} is client-specific (DNS hijack/sniff/etc.) and not translated")

    if forced_outbound is not None and rule.get("outbound") not in (None, forced_outbound):
        raise RelayError(f"{where}: outbound {rule.get('outbound')!r} conflicts with its section ({forced_outbound!r})")
    if outbound not in ("proxy", "direct", "block"):
        return exclude(WARNING, "unsupported-outbound", f"outbound {outbound!r} has no relay equivalent (only proxy/direct/block)")
    target = "foreign" if outbound == "proxy" else outbound

    keys = set(rule) - META_KEYS
    # Conditions ANDed with the destination group: dropping one would broaden the rule.
    if keys & CLIENT_PROCESS_KEYS:
        return exclude(INFO, "client-process-rule",
                       f"client process/application condition {sorted(keys & CLIENT_PROCESS_KEYS)} cannot be evaluated on the relay; whole rule excluded")
    if "protocol" in keys:
        protos = rule["protocol"] if isinstance(rule["protocol"], list) else [rule["protocol"]]
        if allow_bittorrent and keys == {"protocol"} and protos == ["bittorrent"] and target == DIRECT:
            return [Converted({"protocol": ["bittorrent"]}, DIRECT, "bittorrent")], []
        if {str(p).lower() for p in protos} == {"bittorrent"}:
            return exclude(INFO, "bittorrent-excluded",
                           "BitTorrent protocol bypass is excluded by default: Xray protocol matching needs inbound sniffing and encrypted/obfuscated traffic evades it")
        return exclude(WARNING, "protocol-unsupported", f"protocol condition {protos!r} depends on inbound sniffing and is not generated")
    if rule.get("invert") is True:
        return exclude(WARNING, "invert-unsupported", "rule-level 'invert' has no Xray equivalent; whole rule excluded")
    keys.discard("invert")
    lan_alternative = bool(rule.get("ip_is_private"))
    keys.discard("ip_is_private")  # an OR alternative of the destination group, handled below
    unknown = keys - SUPPORTED_COND_KEYS
    if unknown:
        return exclude(WARNING, "unsupported-condition", f"conditions {sorted(unknown)} are not supported by the relay; whole rule excluded")

    # ---- rule sets (sing-box ORs the list; Xray ANDs fields in one rule) -> one rule per field
    if "rule_set" in keys:
        if keys - {"rule_set"} or lan_alternative:
            return exclude(WARNING, "rule-set-combined",
                           "rule_set combined with other conditions: sing-box merges a rule-set into the destination group only when it "
                           "holds a single default rule, which cannot be verified here; whole rule excluded")
        names = _as_list(rule["rule_set"], "rule_set", where)
        mapped, unmapped = [], []
        for n in names:
            (mapped if n in RULESET_MAP else unmapped).append(n)
        for n in unmapped:
            ack = n in acks.rule_sets
            if strict:
                raise RelayError(f"{where}: rule set {n!r} has no verified Xray equivalent")
            findings.append(Finding(INFO if ack else WARNING, "unmapped-rule-set", where,
                                    f"rule set {n!r} has no verified Xray geodata equivalent and is not generated"
                                    + (" (acknowledged in relay_rules.json)" if ack else "")))
        if unmapped and target != "direct":
            # Dropping part of a block/proxy rule would let traffic escape it: exclude all.
            res, more = exclude(WARNING, "rule-set-partial", "partially mappable rule sets on a non-direct rule: whole rule excluded")
            return res, findings + more
        out: list[Converted] = []
        domains = [RULESET_MAP[n][1] for n in mapped if RULESET_MAP[n][0] == "domain"]
        ips = [RULESET_MAP[n][1] for n in mapped if RULESET_MAP[n][0] == "ip"]
        if domains:
            out.append(Converted({"domain": domains}, target, f"{name} (domains)"))
        if ips:
            out.append(Converted({"ip": ips}, target, f"{name} (IPs)"))
        return out, findings

    # ---- destination OR-group: domain matchers OR ip_cidr (OR ip_is_private, dropped)
    domains: list[str] = []
    for key in ("domain", "domain_suffix", "domain_keyword", "domain_regex"):
        if key in keys:
            domains += [_domain_entry(key, v, where) for v in _as_list(rule[key], key, where)]
    nets = [_cidr_entry(v, where) for v in _as_list(rule["ip_cidr"], "ip_cidr", where)] if "ip_cidr" in keys else []
    dropped_lan: list[str] = []
    if target == "direct":  # client LAN access is never translated into relay-direct access
        dropped_lan = [str(n) for n in nets if _overlaps_non_public(n)]
        nets = [n for n in nets if not _overlaps_non_public(n)]
    if lan_alternative:
        dropped_lan.append("ip_is_private")
    # ---- shared conditions (ANDed with the destination group, copied onto every branch)
    shared: dict = {}
    ports: list[str] = []
    if "port" in keys:
        ports += [_port_part(v, where, False) for v in _as_list(rule["port"], "port", where)]
    if "port_range" in keys:
        ports += [_port_part(v, where, True) for v in _as_list(rule["port_range"], "port_range", where)]
    if ports:
        shared["port"] = ",".join(ports)
    if "network" in keys:
        nets_ = [str(v).lower() for v in _as_list(rule["network"], "network", where)]
        if not set(nets_) <= {"tcp", "udp"}:
            return exclude(WARNING, "unsupported-network", f"network {nets_!r} unsupported (only tcp/udp)")
        shared["network"] = ",".join(n for n in ("tcp", "udp") if n in nets_)

    had_destination = bool(domains or nets or dropped_lan)
    if dropped_lan:
        note = Finding(INFO, "client-lan-rule", where,
                       f"client LAN/private alternatives {dropped_lan} of this rule are not translated into relay access; the relay blocks non-public destinations")
        if not (domains or nets):
            if strict:
                raise RelayError(f"{where}: direct rule targets non-public address space ({dropped_lan})")
            return [], [note]
        if strict:
            raise RelayError(f"{where}: direct rule targets non-public address space ({dropped_lan})")
        findings.append(note)
    if not had_destination and not shared:
        raise RelayError(f"{where}: rule has no match conditions and would match all traffic")

    branches: list[Converted] = []
    if domains:
        branches.append(Converted({"domain": domains, **shared}, target, f"{name} (domains)" if nets else name))
    if nets:
        branches.append(Converted({"ip": [str(n) for n in nets], **shared}, target, f"{name} (IPs)" if domains else name))
    if not branches:  # only port/network conditions (e.g. block udp/443)
        branches.append(Converted(dict(shared), target, name))
    return branches, findings


# --------------------------------------------------------------------------- policy assembly

def _xray_rule(conds: dict, target: str, tag: str) -> dict:
    rule: dict = {"inboundTag": [INBOUND_TAG]}
    for key in ("domain", "ip", "port", "network", "protocol"):
        if key in conds:
            rule[key] = conds[key]
    if target == "foreign":
        rule["balancerTag"] = BALANCER
    else:
        rule["outboundTag"] = target
    rule["ruleTag"] = tag
    return rule


RELAY_CONFIG_KEYS = frozenset({"version", "domain_strategy", "force_foreign", "direct", "block", "acknowledged"})


def validate_relay_config(cfg) -> dict:
    if not isinstance(cfg, dict):
        raise RelayError("relay_rules.json must be a JSON object")
    extra = set(cfg) - RELAY_CONFIG_KEYS
    if extra:
        raise RelayError(f"relay_rules.json: unknown keys {sorted(extra)}")
    if cfg.get("version", 1) != 1:
        raise RelayError("relay_rules.json: unsupported version")
    ds = cfg.get("domain_strategy", DEFAULT_DOMAIN_STRATEGY)
    if ds not in DOMAIN_STRATEGIES:
        raise RelayError(f"relay_rules.json: domain_strategy must be one of {DOMAIN_STRATEGIES}")
    for section in ("force_foreign", "direct", "block"):
        if not isinstance(cfg.get(section, []), list):
            raise RelayError(f"relay_rules.json: {section} must be a list")
    ack = cfg.get("acknowledged", {})
    if not isinstance(ack, dict) or set(ack) - {"rule_sets", "findings"}:
        raise RelayError("relay_rules.json: acknowledged may only contain 'rule_sets' and 'findings'")
    if not isinstance(ack.get("rule_sets", []), list) or not all(isinstance(x, str) and x for x in ack.get("rule_sets", [])):
        raise RelayError("relay_rules.json: acknowledged.rule_sets must be a list of rule-set names")
    findings = ack.get("findings", [])
    if not isinstance(findings, list):
        raise RelayError("relay_rules.json: acknowledged.findings must be a list")
    for item in findings:
        if not (isinstance(item, dict) and set(item) == {"code", "rule", "reason"}
                and all(isinstance(item[k], str) and item[k].strip() for k in item)):
            raise RelayError("relay_rules.json: each acknowledged finding needs non-empty 'code', 'rule' and 'reason' strings")
        if item["code"] in CLIENT_ONLY_CODES:
            raise RelayError(f"relay_rules.json: {item['code']!r} is always informational and cannot be acknowledged")
    return cfg


def make_acks(relay_cfg: dict) -> Acks:
    ack = relay_cfg.get("acknowledged", {})
    return Acks(rule_sets=frozenset(ack.get("rule_sets", [])),
                findings={(i["code"], i["rule"]): i["reason"] for i in ack.get("findings", [])})


def build_policy(profile: dict, custom_rules, relay_cfg: dict, *, allow_bittorrent: bool = False) -> tuple[dict, list[Finding], dict]:
    """Return (routing document, findings, stats). Pure function: no I/O."""
    relay_cfg = validate_relay_config(relay_cfg)
    if not isinstance(custom_rules, list) or not all(isinstance(r, dict) for r in custom_rules):
        raise RelayError("custom rules must be a JSON list of rule objects")
    acks = make_acks(relay_cfg)
    findings: list[Finding] = []

    if profile.get("default_outbound") != "proxy":
        findings.append(Finding(WARNING, "upstream-default-outbound", "upstream",
                                f"upstream default_outbound is {profile.get('default_outbound')!r}; the relay always ends with a foreign catch-all"))

    rules: list[dict] = []

    # 2. non-public block (mandatory, always first generated rule)
    rules.append(_xray_rule({"ip": list(NON_PUBLIC_CIDRS)}, BLOCK, NONPUBLIC_TAG))

    def stage(name: str, items: list, *, forced=None, strict=False, tag: str, allow_bittorrent=False):
        out: list[dict] = []
        n = 0
        for i, item in enumerate(items, 1):
            conv, fnd = convert_rule(item, f"{name} #{i}", forced_outbound=forced, strict=strict, acks=acks, allow_bittorrent=allow_bittorrent)
            findings.extend(fnd)
            for c in conv:
                n += 1
                out.append(_xray_rule(c.conds, c.target, f"{tag}-{n}"))
        return out

    # 2b/3. relay-only block overrides stay in the security tier
    rules += stage("relay block", relay_cfg.get("block", []), forced="block", strict=True, tag=SECURITY_TAG_PREFIX + "override-block")
    # 4. force-foreign exceptions before any domestic bypass
    rules += stage("relay force_foreign", relay_cfg.get("force_foreign", []), forced="proxy", strict=True, tag="relay-force-foreign")
    # 5. relay-specific direct exceptions, then supported custom (client) rules in source order
    rules += stage("relay direct", relay_cfg.get("direct", []), forced="direct", strict=True, tag="relay-direct-override")
    rules += stage("custom rule", custom_rules, tag="relay-custom", allow_bittorrent=allow_bittorrent)
    # 6. upstream domestic geo/domain rules
    upstream_rules = stage("upstream rule", profile["rules"], tag="relay-upstream")
    if any("rule_set" in r for r in profile["rules"]) and not upstream_rules:
        raise RelayError("upstream defines rule sets but none could be mapped to Xray geodata: refusing to publish a policy without domestic geo rules")
    rules += upstream_rules
    # 7. explicit TCP/UDP catch-all to the foreign balancer
    rules.append(_xray_rule({"network": "tcp,udp"}, "foreign", CATCHALL_TAG))

    for code, rule_name in sorted(set(acks.findings) - acks.used):
        findings.append(Finding(INFO, "unused-acknowledgement", "relay_rules.json",
                                f"acknowledged finding {code!r} for rule {rule_name!r} matched nothing; remove it if no longer needed"))
    doc = {"routing": {"domainStrategy": relay_cfg.get("domain_strategy", DEFAULT_DOMAIN_STRATEGY), "rules": rules}}
    stats = {"rules_total": len(rules), "upstream_rules": len(upstream_rules)}
    return doc, findings, stats


# --------------------------------------------------------------------------- output validation

RULE_KEYS = frozenset({"inboundTag", "domain", "ip", "port", "network", "outboundTag", "balancerTag", "ruleTag", "protocol"})


def validate_output(doc: dict) -> None:
    """Structural invariants of the published file. Raises RelayError on any violation."""
    if not isinstance(doc, dict) or set(doc) != {"routing"}:
        raise RelayError("output must be exactly {'routing': {...}}")
    routing = doc["routing"]
    if not isinstance(routing, dict) or set(routing) != {"domainStrategy", "rules"}:
        raise RelayError("routing must contain only domainStrategy and rules (no balancers/outbounds)")
    if routing["domainStrategy"] not in DOMAIN_STRATEGIES:
        raise RelayError("invalid domainStrategy")
    rules = routing["rules"]
    if not isinstance(rules, list) or len(rules) < 2:
        raise RelayError("rules must contain at least the non-public block and the catch-all")
    for i, r in enumerate(rules):
        if not isinstance(r, dict) or set(r) - RULE_KEYS:
            raise RelayError(f"rule {i}: unexpected keys {sorted(set(r) - RULE_KEYS) if isinstance(r, dict) else r}")
        if r.get("inboundTag") != [INBOUND_TAG]:
            raise RelayError(f"rule {i}: must be scoped to inboundTag ['{INBOUND_TAG}']")
        if ("outboundTag" in r) == ("balancerTag" in r):
            raise RelayError(f"rule {i}: needs exactly one of outboundTag/balancerTag")
        if "outboundTag" in r and r["outboundTag"] not in (DIRECT, BLOCK):
            raise RelayError(f"rule {i}: outboundTag must be direct or block")
        if "balancerTag" in r and r["balancerTag"] != BALANCER:
            raise RelayError(f"rule {i}: balancerTag must be '{BALANCER}'")
        if not r.get("ruleTag"):
            raise RelayError(f"rule {i}: missing ruleTag")
        if "protocol" in r and (
            r["protocol"] != ["bittorrent"] or r.get("outboundTag") != DIRECT
            or set(r) & {"domain", "ip", "port", "network"}
        ):
            raise RelayError(f"rule {i}: only a standalone BitTorrent direct match is supported")
        if not (set(r) & {"domain", "ip", "port", "network", "protocol"}):
            raise RelayError(f"rule {i}: no match condition")
    first, last = rules[0], rules[-1]
    if first.get("ruleTag") != NONPUBLIC_TAG or first.get("outboundTag") != BLOCK:
        raise RelayError("first rule must be the non-public block")
    if last.get("ruleTag") != CATCHALL_TAG or last.get("balancerTag") != BALANCER or last.get("network") != "tcp,udp" or set(last) - {"inboundTag", "network", "balancerTag", "ruleTag"}:
        raise RelayError("last rule must be the TCP/UDP catch-all to the foreign balancer")
    if sum(1 for r in rules if r["ruleTag"] == CATCHALL_TAG) != 1:
        raise RelayError("exactly one catch-all is allowed")
    seen = set()
    for r in rules:
        if r["ruleTag"] in seen:
            raise RelayError(f"duplicate ruleTag {r['ruleTag']}")
        seen.add(r["ruleTag"])
    sec = [i for i, r in enumerate(rules) if r["ruleTag"].startswith(SECURITY_TAG_PREFIX)]
    if sec != list(range(len(sec))):
        raise RelayError("security-tier rules must form a contiguous prefix")
    for r in rules:
        for ip in r.get("ip", []):
            if not ip.startswith("geoip:"):
                ipaddress.ip_network(ip)


# --------------------------------------------------------------------------- orchestration / IO

def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def atomic_write(path: str, text: str) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".tmp-xray-relay-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def dumps(obj) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=True) + "\n"


def _load_json(path: str, what: str):
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
        return json.loads(raw), _sha256(raw)
    except (OSError, json.JSONDecodeError) as exc:
        raise RelayError(f"cannot read {what} ({path}): {exc}") from exc


def build(*, custom_path: str | None, relay_path: str, fetcher: Callable[[str], bytes] = fetch_bounded,
          upstream_url: str = UPSTREAM_URL) -> tuple[dict, dict]:
    """Everything except writing. Returns (routing document, meta document)."""
    if custom_path is None:
        try:
            custom = load_rules("relay")
        except (OSError, ValueError) as exc:
            raise RelayError(f"cannot load relay rule sources: {exc}") from exc
        custom_sha = _sha256(json.dumps(custom, sort_keys=True).encode())
    else:
        custom, custom_sha = _load_json(custom_path, "custom rules")
    relay_cfg, relay_sha = _load_json(relay_path, "relay rules")
    raw = fetcher(upstream_url)
    if len(raw) > MAX_UPSTREAM_BYTES:
        raise RelayError("upstream larger than allowed")
    profile = decode_profile(raw)
    doc, findings, stats = build_policy(profile, custom, relay_cfg, allow_bittorrent=custom_path is None)
    validate_output(doc)
    meta = {
        "schema": 1,
        "generator": f"build_xray_relay.py v{GENERATOR_VERSION}",
        "upstream": {"url": upstream_url, "sha256": _sha256(raw), "bytes": len(raw),
                     "profile_name": profile.get("name"), "rules": len(profile["rules"])},
        "inputs": {"custom_rules_sha256": custom_sha, "relay_rules_sha256": relay_sha},
        "domain_strategy": doc["routing"]["domainStrategy"],
        "rule_set_map": {k: v[1] for k, v in sorted(RULESET_MAP.items())},
        "stats": stats,
        "findings": [f.as_dict() for f in findings],
    }
    return doc, meta


def _annotate(findings: list[dict]) -> None:
    """Make policy loss visible in CI: GitHub annotations + job summary."""
    gha = os.environ.get("GITHUB_ACTIONS") == "true"
    for f in findings:
        line = f"[{f['level']}] {f['code']}: {f['source']}: {f['message']}"
        if gha and f["level"] == WARNING:
            print(f"::warning title=xray-relay {f['code']}::{f['source']}: {f['message']}")
        else:
            print(line, file=sys.stderr)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary and findings:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("### Xray relay conversion report\n\n| level | code | source | message |\n|---|---|---|---|\n")
            for f in findings:
                fh.write(f"| {f['level']} | {f['code']} | {f['source']} | {f['message'].replace('|', '/')} |\n")


def _file_fetcher(path: str) -> Callable[[str], bytes]:
    def read(_url: str) -> bytes:
        with open(path, "rb") as fh:
            return fh.read(MAX_UPSTREAM_BYTES + 1)
    return read


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=OUT_DEFAULT)
    ap.add_argument("--meta", default=META_DEFAULT)
    ap.add_argument("--custom", help="override the relay manifest with a flat JSON list")
    ap.add_argument("--relay", default=RELAY_DEFAULT)
    ap.add_argument("--upstream-url", default=UPSTREAM_URL)
    ap.add_argument("--upstream-file", help="read the upstream profile from a local file (offline/testing)")
    ap.add_argument("--fail-on-warning", action="store_true", help="exit non-zero if any warning-level finding exists")
    args = ap.parse_args(argv)
    try:
        fetcher = _file_fetcher(args.upstream_file) if args.upstream_file else fetch_bounded
        doc, meta = build(custom_path=args.custom, relay_path=args.relay, fetcher=fetcher, upstream_url=args.upstream_url)
        _annotate(meta["findings"])
        if args.fail_on_warning and any(f["level"] == WARNING for f in meta["findings"]):
            raise RelayError("warning-level findings present and --fail-on-warning set")
        # Only now, with everything validated, touch the published files (atomically).
        atomic_write(args.out, dumps(doc))
        atomic_write(args.meta, dumps(meta))
    except (RelayError, OSError) as exc:
        if os.environ.get("GITHUB_ACTIONS") == "true":
            print(f"::error title=xray-relay::{exc}")
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"OK: {meta['stats']['rules_total']} rules -> {args.out} (domainStrategy {meta['domain_strategy']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
