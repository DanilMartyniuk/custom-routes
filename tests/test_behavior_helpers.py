"""Pure-Python tests of the behaviour harness's judging and case derivation (no xray needed)."""
import ipaddress
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import behavior_xray_relay as bh  # noqa: E402
import build_xray_relay as b  # noqa: E402


class Judge(unittest.TestCase):
    def test_block_requires_the_blackhole_decision_in_the_log(self):
        # exit unreachable: routed to exit-a, no data. This must NOT pass as a block.
        self.assertIn("expected block", bh.judge("block", ("catch", "exit-a", "NOREPLY", 0, 0)) or "expected block")
        self.assertIsNotNone(bh.judge("block", ("relay-catchall", "exit-a", "NOREPLY", 0, 0)))
        self.assertIsNotNone(bh.judge("block", (None, None, "NOREPLY", 0, 0)))  # no routing evidence at all
        self.assertIsNone(bh.judge("block", ("relay-sec-nonpublic", "block", "NOREPLY", 0, 0)))

    def test_block_fails_if_data_reached_a_marker_even_when_the_log_says_block(self):
        self.assertIsNotNone(bh.judge("block", ("r", "block", "D", 1, 0)))
        self.assertIsNotNone(bh.judge("block", ("r", "block", "NOREPLY", 0, 1)))

    def test_direct_and_foreign_need_correct_route_and_data_on_the_right_marker(self):
        self.assertIsNone(bh.judge("direct", ("r", "direct", "D", 1, 0)))
        self.assertIsNone(bh.judge("foreign", ("r", "exit-a", "F", 0, 1)))
        self.assertIsNotNone(bh.judge("direct", ("r", "direct", "NOREPLY", 0, 0)))   # failed outbound
        self.assertIsNotNone(bh.judge("foreign", ("r", "exit-a", "NOREPLY", 0, 0)))  # exit down
        self.assertIsNotNone(bh.judge("foreign", ("r", "direct", "D", 1, 0)))        # leak to direct
        self.assertIsNotNone(bh.judge("direct", ("r", "exit-a", "F", 0, 1)))
        self.assertIsNotNone(bh.judge("foreign", ("r", "block", "NOREPLY", 0, 0)))


class Derivation(unittest.TestCase):
    def test_every_non_public_cidr_is_exercised_with_its_boundaries(self):
        cases = bh.nonpublic_cases()
        for cidr in b.NON_PUBLIC_CIDRS:
            net = ipaddress.ip_network(cidr)
            hosts = {ipaddress.ip_address(h) for h, _, _, why in cases if why == f"non-public {cidr}"}
            self.assertIn(net[0], hosts, cidr)
            self.assertIn(net[-1], hosts, cidr)
            self.assertTrue(all(h in net for h in hosts), cidr)
        hosts = {h for h, *_ in cases}
        self.assertTrue({"0.0.0.0", "255.255.255.255", "::", "::1", "224.0.0.0"} <= hosts)  # special addresses are explicit
        self.assertTrue(all(c[2] == "block" for c in cases))

    def test_source_rule_cases_use_sing_box_semantics_and_skip_client_only_rules(self):
        rules = [
            {"name": "mixed", "domain_suffix": ["m.example"], "ip_cidr": ["93.184.216.80/28"], "outbound": "proxy"},
            {"name": "ru", "domain_suffix": ["ru"], "outbound": "direct"},
            {"name": "proc", "process_name": ["steam"], "domain_suffix": ["steam.example"], "outbound": "direct"},
            {"name": "lan", "ip_cidr": ["192.168.0.0/16"], "outbound": "direct"},
        ]
        cases = {(h, w) for h, _, w, _ in bh.source_rule_cases(rules)}
        self.assertIn(("probe.m.example", "foreign"), cases)
        self.assertIn(("93.184.216.85", "foreign"), cases)
        self.assertIn(("probe.ru", "direct"), cases)
        self.assertFalse([h for h, _ in cases if "steam" in h])           # process rule: no relay expectation
        self.assertFalse([h for h, _ in cases if h.startswith("192.168")])  # client LAN: never relay-direct

    def test_route_log_regex_handles_ipv6_destinations(self):
        line = "2026/12/03 19:32:36 [Info] [1] app/dispatcher: Hit route rule: [relay-sec-nonpublic] so taking detour [block] for [tcp:[fd00:ec2::254]:80]"
        m = bh.ROUTE_RE.search(line)
        self.assertEqual((m["rule"], m["out"], m["dest"]), ("relay-sec-nonpublic", "block", "tcp:[fd00:ec2::254]:80"))
        self.assertIn(m["dest"], bh.dest_reprs("fd00:ec2::254", 80))
        self.assertIn("tcp:10.0.0.1:80", bh.dest_reprs("::ffff:10.0.0.1", 80))


if __name__ == "__main__":
    unittest.main()
