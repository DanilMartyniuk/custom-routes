"""Differential tests: sing-box rule logic (reference) vs the generated Xray rules (reference evaluator).

sing-box (official docs): (domain || domain_suffix || domain_keyword || domain_regex || geoip || ip_cidr ||
ip_is_private) && (port || port_range) && other fields.  Xray: fields in one rule AND, list items OR, first
rule wins, with domainStrategy IPOnDemand a domain destination matches an `ip` condition if ANY resolved IP does.
These are pure-Python evaluators of the two documented semantics, NOT the real Xray binary; the real binary is
exercised by tests/behavior_xray_relay.py.
"""
import copy
import ipaddress
import itertools
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import build_xray_relay as b  # noqa: E402
from test_build_xray_relay import RELAY_CFG, UPSTREAM, policy, rules_of  # noqa: E402

PUBLIC_IPS = {"in": "8.8.8.8", "out": "1.2.3.4"}


# ---- reference: sing-box ---------------------------------------------------------------
def sb_match(rule, dest):
    """dest = {"domain": str|None, "ips": [str], "port": int, "network": "tcp"|"udp"}"""
    group = []
    d = dest["domain"] or ""
    if "domain" in rule:
        group.append(d in rule["domain"])
    if "domain_suffix" in rule:
        group.append(any(d == s.lstrip(".") or d.endswith("." + s.lstrip(".")) for s in rule["domain_suffix"]))
    if "domain_keyword" in rule:
        group.append(any(k in d for k in rule["domain_keyword"]))
    if "domain_regex" in rule:
        group.append(any(re.search(r, d) for r in rule["domain_regex"]))
    if "ip_cidr" in rule:
        nets = [ipaddress.ip_network(n) for n in rule["ip_cidr"]]
        group.append(any(ipaddress.ip_address(i) in n for i in dest["ips"] for n in nets))
    if group and not any(group):
        return False
    if "port" in rule or "port_range" in rule:
        ok = dest["port"] in rule.get("port", [])
        for pr in rule.get("port_range", []):
            lo, hi = pr.split(":")
            ok = ok or int(lo or 0) <= dest["port"] <= int(hi or 65535)
        if not ok:
            return False
    if "network" in rule and dest["network"] not in rule["network"]:
        return False
    return True


# ---- reference: Xray -------------------------------------------------------------------
def _domain_hit(pattern, d):
    kind, _, val = pattern.partition(":")
    if kind == "domain":
        return d == val or d.endswith("." + val)
    if kind == "full":
        return d == val
    if kind == "keyword":
        return val in d
    if kind == "regexp":
        return re.search(val, d) is not None
    raise AssertionError(f"evaluator does not know {pattern}")


def _port_hit(spec, port):
    for part in spec.split(","):
        lo, _, hi = part.partition("-")
        if int(lo) <= port <= int(hi or lo):
            return True
    return False


def xray_match(rule, dest):
    if "domain" in rule and not any(_domain_hit(p, dest["domain"] or "") for p in rule["domain"]):
        return False
    if "ip" in rule:
        nets = [ipaddress.ip_network(n) for n in rule["ip"]]
        if not any(ipaddress.ip_address(i) in n for i in dest["ips"] for n in nets):
            return False
    if "port" in rule and not _port_hit(rule["port"], dest["port"]):
        return False
    if "network" in rule and dest["network"] not in rule["network"].split(","):
        return False
    return True


def xray_route(rules, dest):
    for r in rules:
        if xray_match(r, dest):
            return r.get("outboundTag") or ("foreign" if r.get("balancerTag") else None)
    return "foreign"  # relay-catchall


TARGET = {"proxy": "foreign", "direct": "direct", "block": "block"}


class MixedSemantics(unittest.TestCase):
    base = {"domain_suffix": ["sensitive.ru"], "ip_cidr": ["8.8.8.0/24"]}

    def generated(self, rule, extra=()):
        doc, _, _ = policy([rule, *extra])
        return [r for r in rules_of(doc) if r["ruleTag"].startswith("relay-custom")]

    def dest(self, domain_in, ip_in, port=443, network="tcp"):
        return {"domain": "a.sensitive.ru" if domain_in else "other.example",
                "ips": [PUBLIC_IPS["in" if ip_in else "out"]], "port": port, "network": network}

    def test_or_matrix_all_three_actions(self):
        for action in ("proxy", "direct", "block"):
            rule = {"name": "m", **self.base, "outbound": action}
            gen = self.generated(rule)
            for dom, ip in itertools.product((True, False), repeat=2):
                d = self.dest(dom, ip)
                if action == "direct" and ip and not dom:
                    pass  # public CIDR is kept for direct rules, so the reference still applies
                expected = TARGET[action] if sb_match(rule, d) else "foreign"
                self.assertEqual(xray_route(gen, d), expected, (action, dom, ip))

    def test_domain_matches_ip_does_not(self):
        gen = self.generated({"name": "m", **self.base, "outbound": "block"})
        self.assertEqual(xray_route(gen, self.dest(True, False)), "block")

    def test_ip_matches_domain_does_not(self):
        gen = self.generated({"name": "m", **self.base, "outbound": "block"})
        self.assertEqual(xray_route(gen, self.dest(False, True)), "block")

    def test_neither_matches(self):
        gen = self.generated({"name": "m", **self.base, "outbound": "block"})
        self.assertEqual(xray_route(gen, self.dest(False, False)), "foreign")

    def test_shared_port_and_network_are_copied_to_both_branches(self):
        rule = {"name": "m", **self.base, "port": [443], "network": ["tcp"], "outbound": "block"}
        gen = self.generated(rule)
        self.assertEqual(len(gen), 2)
        for r in gen:
            self.assertEqual((r["port"], r["network"], r["inboundTag"]), ("443", "tcp", ["vpn-in"]))
        for dom, ip in itertools.product((True, False), repeat=2):
            for port, net in ((443, "tcp"), (80, "tcp"), (443, "udp"), (80, "udp")):
                d = self.dest(dom, ip, port, net)
                expected = "block" if sb_match(rule, d) else "foreign"
                self.assertEqual(xray_route(gen, d), expected, (dom, ip, port, net))

    def test_branch_order_is_domain_then_ip_and_priority_is_preserved(self):
        gen = self.generated({"name": "m", **self.base, "outbound": "block"},
                             extra=[{"name": "later", "domain_suffix": ["ru"], "outbound": "direct"}])
        kinds = [("domain" in r, "ip" in r) for r in gen]
        self.assertEqual(kinds, [(True, False), (False, True), (True, False)])
        self.assertTrue(all("domain" not in r or "ip" not in r for r in gen))

    def test_sensitive_ru_outside_cidr_still_goes_foreign_before_broader_ru_direct(self):
        rules = [{"name": "force", **self.base, "outbound": "proxy"},
                 {"name": "ru", "domain_suffix": ["ru"], "outbound": "direct"}]
        doc, _, _ = policy(rules)
        gen = [r for r in rules_of(doc) if r["ruleTag"].startswith("relay-custom")]
        d = {"domain": "www.sensitive.ru", "ips": ["1.2.3.4"], "port": 443, "network": "tcp"}  # outside 8.8.8.0/24
        self.assertEqual(xray_route(gen, d), "foreign")
        self.assertEqual(xray_route(gen, {**d, "domain": "other.ru"}), "direct")

    def test_mixed_block_rule_blocks_domain_even_outside_cidr(self):
        gen = self.generated({"name": "m", **self.base, "outbound": "block"},
                             extra=[{"name": "ru", "domain_suffix": ["ru"], "outbound": "direct"}])
        d = {"domain": "x.sensitive.ru", "ips": ["1.2.3.4"], "port": 443, "network": "tcp"}
        self.assertEqual(xray_route(gen, d), "block")

    def test_exhaustive_differential_random_rules(self):
        domains = [["sensitive.ru"], ["a.example", "b.example"]]
        cidrs = [["8.8.8.0/24"], ["1.2.3.0/24", "9.9.9.0/24"]]
        ports = [None, [443], [80, 443]]
        nets = [None, ["tcp"], ["udp"]]
        dests = [{"domain": dm, "ips": [ip], "port": p, "network": n}
                 for dm in ("sensitive.ru", "x.sensitive.ru", "a.example", "zzz.example")
                 for ip in ("8.8.8.8", "1.2.3.4", "9.9.9.9", "5.6.7.8")
                 for p in (80, 443) for n in ("tcp", "udp")]
        count = 0
        for ds, cs, ps, ns, action in itertools.product(domains, cidrs, ports, nets, ("proxy", "direct", "block")):
            rule = {"name": "d", "domain_suffix": ds, "ip_cidr": cs, "outbound": action}
            if ps:
                rule["port"] = ps
            if ns:
                rule["network"] = ns
            gen = self.generated(rule)
            for d in dests:
                expected = TARGET[action] if sb_match(rule, d) else "foreign"
                self.assertEqual(xray_route(gen, d), expected, (rule, d))
                count += 1
        self.assertGreater(count, 5000)

    def test_lan_alternative_is_dropped_but_domain_branch_stays(self):
        doc, findings, _ = policy([{"name": "lan", "domain_suffix": ["x.example"], "ip_is_private": True, "outbound": "direct"}])
        self.assertTrue([r for r in rules_of(doc) if r.get("domain") == ["domain:x.example"]])
        self.assertTrue(any(f.code == "client-lan-rule" for f in findings))


if __name__ == "__main__":
    unittest.main()
