"""Unit tests for build_xray_relay.py / compose_xray_relay.py / validate_xray_relay.py.

Run: python3 -m unittest discover -s tests -v
No network access and no Xray binary needed (those live in validate_/behavior_ scripts).
"""
import base64
import copy
import ipaddress
import json
import os
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import build_xray_relay as b  # noqa: E402
import compose_xray_relay as c  # noqa: E402
import validate_xray_relay as v  # noqa: E402

UPSTREAM = {
    "kind": "throne-route-profile", "v": 1, "default_outbound": "proxy", "name": "Bypass Russia",
    "rules": [
        {"action": "hijack-dns", "protocol": "dns", "type": "custom", "name": "imported rule #1"},
        {"action": "route", "ip_is_private": True, "outbound": "direct", "type": "custom", "name": "imported rule #2"},
        {"action": "route", "outbound": "direct", "type": "custom", "name": "imported rule #3",
         "rule_set": ["geoip-ru", "geosite-ru", "geosite-category-ru", "geosite-ru-available-only-inside"]},
    ],
}
RELAY_CFG = {"acknowledged": {"rule_sets": ["geosite-ru"]}}


def policy(custom=(), relay=None, upstream=None):
    return b.build_policy(copy.deepcopy(upstream or UPSTREAM), list(custom), relay if relay is not None else copy.deepcopy(RELAY_CFG))


def rules_of(doc):
    return doc["routing"]["rules"]


def tags(doc):
    return [r["ruleTag"] for r in rules_of(doc)]


def read(path, mode="r"):
    with open(path, mode) as fh:
        return fh.read()


def write(path, data, mode="w"):
    with open(path, mode) as fh:
        fh.write(data)


def load(path):
    with open(path) as fh:
        return json.load(fh)


def encode(profile: dict) -> bytes:
    raw = json.dumps(profile).encode()
    return b"throne://route/" + base64.b64encode(raw).rstrip(b"=")


class ConversionSemantics(unittest.TestCase):
    def test_client_lan_direct_becomes_relay_private_blocking(self):
        doc, findings, _ = policy([{"name": "lan", "ip_cidr": ["192.168.0.0/16", "10.0.0.0/8"], "outbound": "direct"}])
        first = rules_of(doc)[0]
        self.assertEqual(first["ruleTag"], b.NONPUBLIC_TAG)
        self.assertEqual(first["outboundTag"], "block")
        for needle in ("10.0.0.0/8", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "::1/128", "fe80::/10", "224.0.0.0/4", "ff00::/8"):
            self.assertIn(needle, first["ip"])
        # neither the upstream ip_is_private rule nor the custom LAN rule became a direct rule
        for r in rules_of(doc)[1:]:
            for ip in r.get("ip", []):
                if not ip.startswith("geoip:"):
                    self.assertFalse(r.get("outboundTag") == "direct" and b._overlaps_non_public(ipaddress.ip_network(ip)), r)
        self.assertEqual(sum(f.code == "client-lan-rule" for f in findings), 2)

    def test_metadata_endpoints_are_covered(self):
        nets = [ipaddress.ip_network(c_) for c_ in b.NON_PUBLIC_CIDRS]
        for addr in ("169.254.169.254", "100.100.100.200", "fd00:ec2::254", "::1", "127.0.0.1", "fe80::1", "ff02::1", "0.0.0.0"):
            ip = ipaddress.ip_address(addr)
            self.assertTrue(any(ip in n for n in nets if n.version == ip.version), addr)

    def test_process_rule_excluded_without_broadening(self):
        doc, findings, _ = policy([
            {"name": "app", "process_name": ["steam"], "domain_suffix": ["steampowered.com"], "outbound": "direct"},
        ])
        self.assertNotIn("domain:steampowered.com", json.dumps(doc))
        self.assertTrue(any(f.code == "client-process-rule" for f in findings))

    def test_all_client_process_keys_excluded(self):
        for key in ("process_name", "process_path", "process_path_regex", "package_name"):
            doc, findings, _ = policy([{"name": key, key: ["x"], "ip_cidr": ["8.8.8.0/24"], "outbound": "direct"}])
            self.assertNotIn("8.8.8.0/24", json.dumps(doc), key)

    def test_proxy_maps_to_foreign_balancer(self):
        doc, _, _ = policy([{"name": "p", "domain_suffix": ["example.com"], "outbound": "proxy"}])
        rule = next(r for r in rules_of(doc) if "domain:example.com" in r.get("domain", []))
        self.assertEqual(rule["balancerTag"], "foreign")
        self.assertNotIn("outboundTag", rule)
        self.assertNotIn('"outboundTag": "proxy"', json.dumps(doc))

    def test_direct_and_block_map_to_outbound_tags(self):
        doc, _, _ = policy([{"name": "d", "domain_suffix": ["a.ru"], "outbound": "direct"},
                            {"name": "k", "domain_suffix": ["bad.example"], "outbound": "block"}])
        by_domain = {r["domain"][0]: r for r in rules_of(doc) if "domain" in r}
        self.assertEqual(by_domain["domain:a.ru"]["outboundTag"], "direct")
        self.assertEqual(by_domain["domain:bad.example"]["outboundTag"], "block")

    def test_force_foreign_precedes_broader_direct_rules(self):
        relay = {"force_foreign": [{"name": "ff", "domain_suffix": ["bank.ru"]}], **RELAY_CFG}
        doc, _, _ = policy([{"name": "tld", "domain_suffix": ["ru"], "outbound": "direct"}], relay)
        t = tags(doc)
        ff = next(i for i, x in enumerate(t) if x.startswith("relay-force-foreign"))
        custom = next(i for i, x in enumerate(t) if x.startswith("relay-custom"))
        upstream = next(i for i, x in enumerate(t) if x.startswith("relay-upstream"))
        self.assertLess(0, ff)  # after the security tier
        self.assertLess(ff, custom)
        self.assertLess(custom, upstream)
        self.assertEqual(rules_of(doc)[ff]["balancerTag"], "foreign")

    def test_relay_block_override_stays_in_security_tier(self):
        relay = {"block": [{"name": "x", "domain_suffix": ["evil.example"]}], "force_foreign": [{"domain_suffix": ["f.example"]}], **RELAY_CFG}
        doc, _, _ = policy([], relay)
        t = tags(doc)
        self.assertEqual(t[:2], [b.NONPUBLIC_TAG, "relay-sec-override-block-1"])
        self.assertEqual(rules_of(doc)[1]["outboundTag"], "block")
        b.validate_output(doc)

    def test_stage_order_is_fixed(self):
        relay = {"block": [{"domain_suffix": ["b.example"]}], "force_foreign": [{"domain_suffix": ["f.example"]}],
                 "direct": [{"domain_suffix": ["d.example"]}], **RELAY_CFG}
        doc, _, _ = policy([{"name": "c", "domain_suffix": ["c.ru"], "outbound": "direct"}], relay)
        prefixes = [t.rsplit("-", 1)[0] for t in tags(doc)]
        self.assertEqual(prefixes, ["relay-sec-nonpublic".rsplit("-", 1)[0], "relay-sec-override-block", "relay-force-foreign",
                                    "relay-direct-override", "relay-custom", "relay-upstream", "relay-upstream", "relay-catchall".rsplit("-", 1)[0]])

    def test_rule_set_or_semantics_split_into_domain_and_ip_rules(self):
        doc, _, _ = policy()
        up = [r for r in rules_of(doc) if r["ruleTag"].startswith("relay-upstream")]
        self.assertEqual(len(up), 2)
        domain_rule = next(r for r in up if "domain" in r)
        ip_rule = next(r for r in up if "ip" in r)
        # never both fields in one Xray rule (Xray would AND them and match almost nothing)
        self.assertNotIn("ip", domain_rule)
        self.assertNotIn("domain", ip_rule)
        self.assertEqual(domain_rule["domain"], ["geosite:category-ru", "geosite:ru-available-only-inside"])
        self.assertEqual(ip_rule["ip"], ["geoip:ru"])

    def test_list_fields_stay_or(self):
        doc, _, _ = policy([{"name": "or", "domain_suffix": ["a.example", "b.example"], "domain": ["c.example"],
                             "domain_keyword": ["kw"], "domain_regex": ["^x.*\\.example$"], "outbound": "proxy"}])
        rule = next(r for r in rules_of(doc) if r["ruleTag"] == "relay-custom-1")
        self.assertEqual(set(rule["domain"]), {"domain:a.example", "domain:b.example", "full:c.example", "keyword:kw", "regexp:^x.*\\.example$"})

    def test_ports_and_network(self):
        doc, _, _ = policy([{"name": "pn", "port": [80, 443], "port_range": ["1000:2000", "8000:"], "network": ["udp", "tcp"],
                             "domain_suffix": ["q.example"], "outbound": "block"}])
        rule = next(r for r in rules_of(doc) if r["ruleTag"] == "relay-custom-1")
        self.assertEqual(rule["port"], "80,443,1000-2000,8000-65535")
        self.assertEqual(rule["network"], "tcp,udp")

    def test_partial_rule_set_on_block_rule_is_fatal_unless_acknowledged(self):
        rule = {"name": "blk", "rule_set": ["geoip-ru", "geosite-unknown"], "outbound": "block"}
        with self.assertRaises(b.RelayError) as cm:
            policy([rule])
        self.assertIn("rule-set-partial", str(cm.exception))
        self.assertIn("acknowledged.findings", str(cm.exception))
        relay = {"acknowledged": {"rule_sets": ["geosite-ru"],
                                  "findings": [{"code": "rule-set-partial", "rule": "blk", "reason": "reviewed"}]}}
        doc, findings, _ = policy([rule], relay)
        self.assertFalse([r for r in rules_of(doc) if r["ruleTag"].startswith("relay-custom")])  # still never partially applied
        self.assertTrue(any(f.code == "rule-set-partial" and f.level == b.INFO and "acknowledged" in f.message for f in findings))

    def test_rule_set_combined_with_other_condition_is_excluded(self):
        doc, findings, _ = policy([{"name": "mix", "rule_set": ["geoip-ru"], "domain_suffix": ["x.example"], "outbound": "direct"}])
        self.assertFalse([r for r in rules_of(doc) if r["ruleTag"].startswith("relay-custom")])
        self.assertTrue(any(f.code == "rule-set-combined" for f in findings))

    def test_unknown_rule_set_reported_as_warning_unless_acknowledged(self):
        up = copy.deepcopy(UPSTREAM)
        up["rules"][2]["rule_set"].append("geosite-brand-new")
        _, findings, _ = policy(upstream=up)
        by = {f.message.split("'")[1]: f for f in findings if f.code == "unmapped-rule-set"}
        self.assertEqual(by["geosite-brand-new"].level, b.WARNING)
        self.assertEqual(by["geosite-ru"].level, b.INFO)  # acknowledged in relay config

    def test_hijack_dns_and_bittorrent_excluded_with_info(self):
        _, findings, _ = policy([{"name": "bt", "protocol": ["bittorrent"], "outbound": "direct"}])
        codes = {f.code for f in findings}
        self.assertIn("client-action", codes)
        self.assertIn("bittorrent-excluded", codes)

    def test_non_bittorrent_protocol_is_a_warning(self):
        _, findings, _ = policy([{"name": "tls", "protocol": ["tls"], "outbound": "direct"}])
        self.assertTrue(any(f.code == "protocol-unsupported" and f.level == b.WARNING for f in findings))

    def test_unsupported_conditions_on_security_rules_are_fatal(self):
        for outbound in ("block", "proxy"):
            for extra in ({"invert": True}, {"source_ip_cidr": ["1.2.3.4/32"]}, {"ip_version": 6}, {"wifi_ssid": ["x"]}):
                with self.assertRaises(b.RelayError, msg=(outbound, extra)):
                    policy([{"name": "u", "domain_suffix": ["narrow.example"], "outbound": outbound, **extra}])

    def test_unsupported_conditions_on_direct_rules_warn_and_never_broaden(self):
        for extra in ({"invert": True}, {"source_ip_cidr": ["1.2.3.4/32"]}, {"ip_version": 6}, {"wifi_ssid": ["x"]}):
            doc, findings, _ = policy([{"name": "u", "domain_suffix": ["narrow.example"], "outbound": "direct", **extra}])
            self.assertNotIn("narrow.example", json.dumps(doc), extra)
            self.assertTrue(any(f.level == b.WARNING for f in findings), extra)  # --fail-on-warning blocks publication in CI

    def test_unsupported_condition_can_be_acknowledged_per_rule_and_never_broadens(self):
        rule = {"name": "u", "domain_suffix": ["narrow.example"], "outbound": "block", "wifi_ssid": ["x"]}
        relay = {"acknowledged": {"rule_sets": ["geosite-ru"],
                                  "findings": [{"code": "unsupported-condition", "rule": "u", "reason": "client-only wifi rule"}]}}
        doc, findings, _ = policy([rule], relay)
        self.assertNotIn("narrow.example", json.dumps(doc))
        self.assertFalse(any(f.level == b.WARNING for f in findings))
        other = dict(rule, name="u2")
        with self.assertRaises(b.RelayError):  # an acknowledgement is per rule name, not blanket
            policy([other], relay)

    def test_unsupported_outbound_is_fatal_unless_acknowledged(self):
        rule = {"name": "o", "domain_suffix": ["o.example"], "outbound": "some-vpn"}
        with self.assertRaises(b.RelayError):
            policy([rule])
        relay = {"acknowledged": {"rule_sets": ["geosite-ru"],
                                  "findings": [{"code": "unsupported-outbound", "rule": "o", "reason": "client-only exit"}]}}
        doc, _, _ = policy([rule], relay)
        self.assertNotIn("o.example", json.dumps(doc))

    def test_client_only_exclusions_stay_informational(self):
        _, findings, _ = policy([{"name": "p", "process_name": ["x.exe"], "outbound": "block"},
                                 {"name": "bt", "protocol": ["bittorrent"], "outbound": "block"}])
        by = {f.code: f.level for f in findings}
        self.assertEqual(by["client-process-rule"], b.INFO)
        self.assertEqual(by["bittorrent-excluded"], b.INFO)

    def test_client_only_codes_cannot_be_acknowledged_and_bad_acknowledgements_rejected(self):
        for bad in ({"findings": [{"code": "client-action", "rule": "x", "reason": "y"}]},
                    {"findings": [{"code": "unsupported-condition", "rule": "x"}]},
                    {"findings": "all"}, {"ignore_all": True}, {"rule_sets": [1]}):
            with self.assertRaises(b.RelayError, msg=str(bad)):
                b.validate_relay_config({"acknowledged": bad})

    def test_new_unsupported_security_rule_in_upstream_cannot_yield_a_publishable_build(self):
        up = copy.deepcopy(UPSTREAM)
        up["rules"].append({"action": "route", "outbound": "block", "type": "custom", "name": "imported rule #4",
                            "domain_suffix": ["bad.example"], "source_port": [1234]})
        with self.assertRaises(b.RelayError):
            policy(upstream=up)

    def test_disabled_rule_skipped(self):
        doc, findings, _ = policy([{"name": "off", "domain_suffix": ["off.example"], "outbound": "direct", "disabled": True}])
        self.assertNotIn("off.example", json.dumps(doc))

    def test_non_route_action_in_custom_rules_excluded(self):
        doc, findings, _ = policy([{"name": "s", "action": "sniff", "domain_suffix": ["x.example"]}])
        self.assertNotIn("x.example", json.dumps(doc))

    def test_cidr_with_host_bits_is_normalized(self):
        doc, _, _ = policy([{"name": "n", "ip_cidr": ["8.8.8.8/24"], "outbound": "proxy"}])
        self.assertIn("8.8.8.0/24", json.dumps(doc))

    def test_upstream_default_outbound_change_warns(self):
        up = copy.deepcopy(UPSTREAM)
        up["default_outbound"] = "direct"
        _, findings, _ = policy(upstream=up)
        self.assertTrue(any(f.code == "upstream-default-outbound" for f in findings))


class SafetyInvariants(unittest.TestCase):
    def test_final_rule_is_foreign_catch_all_never_direct(self):
        doc, _, _ = policy()
        last = rules_of(doc)[-1]
        self.assertEqual(last, {"inboundTag": ["vpn-in"], "network": "tcp,udp", "balancerTag": "foreign", "ruleTag": "relay-catchall"})
        for bad in ({"outboundTag": "direct"}, {"balancerTag": "other"}):
            d = copy.deepcopy(doc)
            d["routing"]["rules"][-1] = {"inboundTag": ["vpn-in"], "network": "tcp,udp", "ruleTag": b.CATCHALL_TAG, **bad}
            with self.assertRaises(b.RelayError):
                b.validate_output(d)

    def test_every_rule_scoped_to_vpn_in(self):
        doc, _, _ = policy([{"name": "x", "domain_suffix": ["x.example"], "outbound": "proxy"}])
        self.assertTrue(all(r["inboundTag"] == ["vpn-in"] for r in rules_of(doc)))
        d = copy.deepcopy(doc)
        del d["routing"]["rules"][1]["inboundTag"]
        with self.assertRaises(b.RelayError):
            b.validate_output(d)

    def test_output_contains_only_routing_rules_and_strategy(self):
        doc, _, _ = policy()
        self.assertEqual(set(doc), {"routing"})
        self.assertEqual(set(doc["routing"]), {"domainStrategy", "rules"})
        text = json.dumps(doc)
        for forbidden in ("inbounds", "outbounds", "balancers", "uuid", "password", "address"):
            self.assertNotIn(forbidden, text)

    def test_validate_output_rejects_unexpected_content(self):
        doc, _, _ = policy()
        for mutate in (
            lambda d: d.update(balancers=[]),
            lambda d: d["routing"].update(balancers=[]),
            lambda d: d["routing"]["rules"][1].update(process=["steam"]),
            lambda d: d["routing"]["rules"][1].update(protocol=["bittorrent"]),
            lambda d: d["routing"]["rules"][1].update(outboundTag="proxy"),
            lambda d: d["routing"]["rules"].append(dict(d["routing"]["rules"][-1])),
            lambda d: d["routing"]["rules"].__setitem__(0, d["routing"]["rules"][1]),
        ):
            d = copy.deepcopy(doc)
            mutate(d)
            with self.assertRaises(b.RelayError):
                b.validate_output(d)

    def test_deterministic_output(self):
        a, _, _ = policy([{"name": "x", "domain_suffix": ["x.example"], "outbound": "proxy"}])
        c_, _, _ = policy([{"name": "x", "domain_suffix": ["x.example"], "outbound": "proxy"}])
        self.assertEqual(b.dumps(a), b.dumps(c_))

    def test_refuses_to_publish_when_no_upstream_geo_rule_maps(self):
        up = copy.deepcopy(UPSTREAM)
        up["rules"][2]["rule_set"] = ["geosite-ru", "geosite-something-else"]
        with self.assertRaises(b.RelayError):
            policy(upstream=up)

    def test_rule_without_conditions_is_fatal(self):
        with self.assertRaises(b.RelayError):
            policy([{"name": "all", "outbound": "direct"}])

    def test_malformed_values_are_fatal(self):
        for bad in (
            {"ip_cidr": ["not-an-ip"]}, {"domain_suffix": [".leading.dot"]}, {"domain_suffix": ["bad domain"]},
            {"domain_suffix": ["geosite:evil"]}, {"domain_suffix": []}, {"port": [70000]}, {"port_range": ["x"]},
            {"domain_regex": ["(?=lookahead)"]}, {"domain_regex": ["["]}, {"domain_suffix": ["ünïcode.example"]},
        ):
            with self.assertRaises(b.RelayError, msg=str(bad)):
                policy([{"name": "bad", "outbound": "direct", **bad}])

    def test_relay_overrides_are_strict(self):
        for relay in (
            {"force_foreign": [{"process_name": ["x"]}]},
            {"direct": [{"ip_cidr": ["10.0.0.0/8"]}]},
            {"direct": [{"domain_suffix": ["a.example"], "outbound": "proxy"}]},
            {"block": [{"rule_set": ["geosite-unknown"]}]},
            {"force_foreign": [{"protocol": ["bittorrent"]}]},
            {"surprise": []},
            {"domain_strategy": "Nope"},
        ):
            with self.assertRaises(b.RelayError, msg=str(relay)):
                policy([], relay)


class FetchAndFailureHandling(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p = lambda n: os.path.join(self.tmp.name, n)  # noqa: E731
        self.out, self.meta, self.custom, self.relay = p("out.json"), p("meta.json"), p("custom.json"), p("relay.json")
        write(self.custom, json.dumps([{"name": "tld", "domain_suffix": ["ru"], "outbound": "direct"}]))
        write(self.relay, json.dumps(RELAY_CFG))
        self.argv = ["--out", self.out, "--meta", self.meta, "--custom", self.custom, "--relay", self.relay]

    def run_main(self, upstream_bytes):
        up = os.path.join(self.tmp.name, "up")
        write(up, upstream_bytes, "wb")
        return b.main(self.argv + ["--upstream-file", up])

    def test_good_run_writes_both_files(self):
        self.assertEqual(self.run_main(encode(UPSTREAM)), 0)
        doc = load(self.out)
        b.validate_output(doc)
        meta = load(self.meta)
        self.assertEqual(len(meta["upstream"]["sha256"]), 64)
        self.assertEqual(meta["rule_set_map"]["geoip-ru"], "geoip:ru")
        self.assertEqual(read(self.out), b.dumps(doc))

    def test_bad_upstream_never_replaces_last_good_artifact(self):
        self.assertEqual(self.run_main(encode(UPSTREAM)), 0)
        good_out, good_meta = read(self.out), read(self.meta)
        broken_rule_sets = copy.deepcopy(UPSTREAM)
        broken_rule_sets["rules"][2]["rule_set"] = ["geosite-ru"]
        for name, payload in {
            "empty": b"",
            "garbage": b"<html>502 Bad Gateway</html>",
            "bad base64": b"throne://route/@@@@",
            "not json": b"throne://route/" + base64.b64encode(b"nope"),
            "wrong kind": encode({**UPSTREAM, "kind": "other"}),
            "wrong version": encode({**UPSTREAM, "v": 2}),
            "no rules": encode({**UPSTREAM, "rules": []}),
            "non-object rule": encode({**UPSTREAM, "rules": [1]}),
            "unmappable geo": encode(broken_rule_sets),
            "too many rules": encode({**UPSTREAM, "rules": [UPSTREAM["rules"][0]] * (b.MAX_RULES + 1)}),
        }.items():
            with self.subTest(name):
                self.assertEqual(self.run_main(payload), 1)
                self.assertEqual(read(self.out), good_out)
                self.assertEqual(read(self.meta), good_meta)

    def test_fetch_failure_retains_previous_output(self):
        self.assertEqual(self.run_main(encode(UPSTREAM)), 0)
        before = read(self.out)

        def boom(_url):
            raise b.RelayError("simulated network failure")

        with self.assertRaises(b.RelayError):
            b.build(custom_path=self.custom, relay_path=self.relay, fetcher=boom)
        self.assertEqual(read(self.out), before)

    def test_main_returns_nonzero_on_fetch_failure_and_leaves_files(self):
        self.assertEqual(self.run_main(encode(UPSTREAM)), 0)
        before = read(self.out)
        self.argv += ["--upstream-url", "http://insecure.example/profile"]  # non-HTTPS: refused by fetch_bounded
        self.assertEqual(b.main(self.argv), 1)
        self.assertEqual(read(self.out), before)

    def test_fetch_bounded_rejects_non_https_without_network(self):
        with self.assertRaises(b.RelayError):
            b.fetch_bounded("http://example.com/x")
        with self.assertRaises(b.RelayError):
            b.fetch_bounded("file:///etc/passwd")

    def test_failed_validation_does_not_leave_partial_files(self):
        self.assertEqual(self.run_main(b"garbage"), 1)
        self.assertFalse(os.path.exists(self.out))
        self.assertFalse(os.path.exists(self.meta))
        self.assertEqual([n for n in os.listdir(self.tmp.name) if n.startswith(".tmp-")], [])

    def test_fail_on_warning(self):
        up = copy.deepcopy(UPSTREAM)
        up["rules"][2]["rule_set"].append("geosite-brand-new")
        self.assertEqual(self.run_main(encode(up)), 0)
        os.unlink(self.out)
        self.argv.append("--fail-on-warning")
        self.assertEqual(self.run_main(encode(up)), 1)
        self.assertFalse(os.path.exists(self.out))

    def test_decode_accepts_standard_urlsafe_padded_unpadded_and_plain_json(self):
        raw = json.dumps(UPSTREAM).encode()
        self.assertEqual(b.decode_profile(b"throne://route/" + base64.b64encode(raw))["name"], "Bypass Russia")
        self.assertEqual(b.decode_profile(base64.urlsafe_b64encode(raw))["name"], "Bypass Russia")
        self.assertEqual(b.decode_profile(raw)["name"], "Bypass Russia")
        self.assertEqual(b.decode_profile(base64.b64encode(raw) + b"\n")["name"], "Bypass Russia")  # surrounding whitespace only
        self.assertEqual(b.decode_profile(base64.b64encode(raw).rstrip(b"="))["name"], "Bypass Russia")
        self.assertEqual(b.decode_profile(base64.urlsafe_b64encode(raw).rstrip(b"="))["name"], "Bypass Russia")
        urlsafe_only = base64.urlsafe_b64encode(b"\xfb\xff\xfe" * 8)
        self.assertIn(b"-", urlsafe_only + b"-")
        self.assertEqual(b.strict_b64decode(urlsafe_only.decode()), b"\xfb\xff\xfe" * 8)

    def test_malformed_base64_is_a_relay_error_without_warnings(self):
        import warnings
        raw = base64.b64encode(json.dumps(UPSTREAM).encode()).decode()
        bad = ["", "!!!!", raw[:-1] + "$", "AB CD", raw + "=" * 3, "A", "AAAAA", "ab+/_-==", "+/" + "-_", raw[:10] + "\n" + raw[10:],
               "QQ=", "QR==", "é" * 4]
        with warnings.catch_warnings():
            warnings.simplefilter("error")  # any DeprecationWarning/FutureWarning would fail the test
            for text in bad:
                with self.assertRaises(b.RelayError, msg=repr(text)):
                    b.decode_profile(text.encode("utf-8"))


class Compose(unittest.TestCase):
    def setUp(self):
        self.base = load(os.path.join(HERE, "fixtures", "base_server_dummy.json"))
        self.local = load(os.path.join(HERE, "fixtures", "local_exclusions_example.json"))
        self.doc, _, _ = policy([{"name": "tld", "domain_suffix": ["ru"], "outbound": "direct"}],
                                {"force_foreign": [{"domain_suffix": ["f.example"]}], **RELAY_CFG})

    def test_order_infra_then_security_then_local_then_rest(self):
        out = c.compose(self.base, self.doc, self.local)
        t = [r["ruleTag"] for r in out["routing"]["rules"]]
        self.assertEqual(t[0], "infra-dns")
        self.assertEqual(t[1], b.NONPUBLIC_TAG)
        self.assertEqual(t[2:4], ["local-excl-1", "local-excl-2"])
        self.assertTrue(t[4].startswith("relay-force-foreign"))
        self.assertEqual(t[-1], b.CATCHALL_TAG)
        self.assertEqual(out["routing"]["domainStrategy"], "IPOnDemand")
        self.assertEqual(out["routing"]["balancers"], self.base["routing"]["balancers"])  # untouched
        self.assertEqual(out["outbounds"], self.base["outbounds"])
        self.assertTrue(all(r["outboundTag"] == "block" and r["inboundTag"] == ["vpn-in"] for r in out["routing"]["rules"][2:4]))

    def test_base_is_not_mutated_and_no_local_is_fine(self):
        before = copy.deepcopy(self.base)
        out = c.compose(self.base, self.doc, None)
        self.assertEqual(self.base, before)
        self.assertFalse(any(r["ruleTag"].startswith("local-excl") for r in out["routing"]["rules"]))

    def test_base_contract_rejections(self):
        for name, mutate in (
            ("no fallback", lambda d: d["routing"]["balancers"][0].pop("fallbackTag")),
            ("fallback direct", lambda d: d["routing"]["balancers"][0].update(fallbackTag="direct")),
            ("no balancer", lambda d: d["routing"].update(balancers=[])),
            ("no observer", lambda d: d.pop("burstObservatory")),
            ("no block outbound", lambda d: d["outbounds"].pop(1)),
            ("no vpn-in", lambda d: d["inbounds"][0].update(tag="other-in")),
        ):
            base = copy.deepcopy(self.base)
            mutate(base)
            with self.assertRaises(b.RelayError, msg=name):
                c.compose(base, self.doc, None)

    def test_invalid_local_exclusions_rejected(self):
        for bad in ({"block": [{}]}, {"block": [{"ip": ["nope"]}]}, {"block": [{"outboundTag": "direct"}]},
                    {"allow": []}, {"block": "x"}, {"block": [{"ip": []}]}):
            with self.assertRaises(b.RelayError, msg=str(bad)):
                c.compose(self.base, self.doc, bad)

    def test_invalid_generated_doc_rejected(self):
        bad = copy.deepcopy(self.doc)
        bad["routing"]["rules"][-1]["outboundTag"] = "direct"
        with self.assertRaises(b.RelayError):
            c.compose(self.base, bad, None)


class GeodataHelpers(unittest.TestCase):
    @staticmethod
    def dat(codes):
        out = b""
        for code in codes:
            entry = b"\x0a" + bytes([len(code)]) + code.encode() + b"\x12\x02\x08\x01"
            out += b"\x0a" + bytes([len(entry)]) + entry
        return out

    def test_dat_tags_uppercases_and_parses(self):
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(self.dat(["CATEGORY-RU", "RU"]))
        self.addCleanup(os.unlink, fh.name)
        self.assertEqual(v.dat_tags(fh.name), {"CATEGORY-RU", "RU"})

    def test_dat_tags_rejects_non_geodata(self):
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(b"\x00\x01\x02garbage")
        self.addCleanup(os.unlink, fh.name)
        with self.assertRaises(b.RelayError):
            v.dat_tags(fh.name)

    def test_used_geo_tags_matches_ruleset_map(self):
        doc, _, _ = policy()
        sites, ips = v.used_geo_tags(doc)
        self.assertEqual(sites, {"CATEGORY-RU", "RU-AVAILABLE-ONLY-INSIDE"})
        self.assertEqual(ips, {"RU"})
        mapped = {tag.split(":", 1)[1].upper() for _f, tag in b.RULESET_MAP.values()}
        self.assertEqual(sites | ips, mapped)


if __name__ == "__main__":
    unittest.main()
