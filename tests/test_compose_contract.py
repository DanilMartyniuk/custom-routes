"""Base-config contract, balancer observation coverage and candidate-output safety (pure Python, no Xray binary)."""
import copy
import json
import os
import stat
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import build_xray_relay as b  # noqa: E402
import compose_xray_relay as c  # noqa: E402
from test_build_xray_relay import RELAY_CFG, load, policy  # noqa: E402

FIX = os.path.join(HERE, "fixtures")


def _text(path):
    with open(path) as fh:
        return fh.read()


def _dump(obj, path):
    with open(path, "w") as fh:
        json.dump(obj, fh)


def fixture(name):
    return load(os.path.join(FIX, name))


class BaseRuleShadowing(unittest.TestCase):
    def setUp(self):
        self.base = fixture("base_server_dummy.json")
        self.doc, _, _ = policy([{"name": "tld", "domain_suffix": ["ru"], "outbound": "direct"}], copy.deepcopy(RELAY_CFG))

    def rejected(self, rule, needle=""):
        base = copy.deepcopy(self.base)
        base["routing"]["rules"].insert(0, rule)
        with self.assertRaises(b.RelayError) as cm:
            c.compose(base, self.doc, None)
        msg = str(cm.exception)
        self.assertIn("routing.rules[0]", msg)
        self.assertIn(needle, msg)
        self.assertIn("extract-infra", msg)  # actionable
        return msg

    def test_unscoped_tcp_udp_direct_catch_all(self):
        self.rejected({"network": "tcp,udp", "outboundTag": "direct"}, "no explicit non-empty inboundTag")

    def test_unscoped_tcp_udp_foreign_balancer_catch_all(self):
        self.rejected({"network": "tcp,udp", "balancerTag": "foreign"}, "no explicit non-empty inboundTag")

    def test_unscoped_conditionless_and_other_unscoped_rules(self):
        self.rejected({"outboundTag": "direct"})
        self.rejected({"domain": ["geosite:category-ru"], "outboundTag": "direct"})
        self.rejected({"ip": ["geoip:ru"], "outboundTag": "direct", "inboundTag": []})
        self.rejected({"inboundTag": "vpn-in", "outboundTag": "direct"})  # not a list
        self.rejected({"inboundTag": [""], "outboundTag": "direct"})

    def test_vpn_in_scoped_direct_and_catch_all(self):
        self.rejected({"inboundTag": ["vpn-in"], "domain": ["domain:example.ru"], "outboundTag": "direct"}, "IS user routing")
        self.rejected({"inboundTag": ["vpn-in"], "network": "tcp,udp", "balancerTag": "foreign"}, "IS user routing")

    def test_mixed_inbound_lists_containing_vpn_in(self):
        self.rejected({"inboundTag": ["dns-in", "vpn-in"], "outboundTag": "direct"}, "IS user routing")

    def test_previously_composed_rules_are_rejected(self):
        once = c.compose(self.base, self.doc, None)
        with self.assertRaises(b.RelayError):
            c.compose(once, self.doc, None)

    def test_safe_infra_rules_scoped_to_other_inbounds_are_preserved_in_front(self):
        base = copy.deepcopy(self.base)
        base["routing"]["rules"] = [
            {"inboundTag": ["dns-in"], "outboundTag": "direct", "ruleTag": "infra-dns"},
            {"inboundTag": ["health-in", "metrics-in"], "port": "9100", "outboundTag": "direct", "ruleTag": "infra-health"},
        ]
        out = c.compose(base, self.doc, None)
        self.assertEqual(out["routing"]["rules"][:2], base["routing"]["rules"])
        self.assertEqual(out["routing"]["balancers"], base["routing"]["balancers"])
        self.assertEqual(out["outbounds"], base["outbounds"])
        self.assertEqual(out["log"], base["log"])
        self.assertEqual(out["routing"]["rules"][2]["ruleTag"], b.NONPUBLIC_TAG)

    def test_existing_deployment_fixture_is_rejected_with_every_user_rule_named(self):
        base = fixture("base_existing_deployment.json")
        self.assertEqual(base["routing"]["rules"][6]["balancerTag"], "foreign")  # foreign catch-all at index 6
        with self.assertRaises(b.RelayError) as cm:
            c.compose(base, self.doc, None)
        msg = str(cm.exception)
        for i in range(1, 7):
            self.assertIn(f"routing.rules[{i}]", msg)
        self.assertNotIn("routing.rules[0]", msg)  # the DNS infra rule is fine

    def test_extract_infra_requires_confirmation_and_yields_a_valid_base(self):
        live = fixture("base_existing_deployment.json")
        base, dropped = c.extract_infra_base(live)
        self.assertEqual([i for i, _, _ in dropped], [1, 2, 3, 4, 5, 6])
        self.assertEqual([r["ruleTag"] for r in base["routing"]["rules"]], ["infra-dns"])
        self.assertEqual(base["outbounds"], live["outbounds"])
        c.compose(base, self.doc, None)  # accepted now
        with tempfile.TemporaryDirectory() as d:
            src, out = os.path.join(d, "live.json"), os.path.join(d, "base.json")
            _dump(live, src)
            self.assertEqual(c.main(["extract-infra", "--config", src, "--out", out]), 1)  # not confirmed
            self.assertFalse(os.path.exists(out))
            self.assertEqual(c.main(["extract-infra", "--config", src, "--out", out, "--confirm-drop-user-rules"]), 0)
            self.assertEqual(c.main(["check-base", "--base", out]), 0)
            self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)
            self.assertEqual(c.main(["extract-infra", "--config", src, "--out", src, "--confirm-drop-user-rules"]), 1)


class ForeignObservationCoverage(unittest.TestCase):
    def setUp(self):
        self.base = fixture("base_server_dummy.json")

    def bad(self, mutate, needle):
        base = copy.deepcopy(self.base)
        mutate(base)
        with self.assertRaises(b.RelayError) as cm:
            c.check_base(base)
        self.assertIn(needle, str(cm.exception))

    def test_safe_selection(self):
        self.assertEqual(c.check_base(self.base), ["exit-a", "exit-b"])

    def test_alternative_blackhole_fallback_tag_is_preserved(self):
        base = copy.deepcopy(self.base)
        base["outbounds"].append({"tag": "sink", "protocol": "blackhole"})
        base["routing"]["balancers"][0]["fallbackTag"] = "sink"
        self.assertEqual(c.check_base(base), ["exit-a", "exit-b"])

    def test_empty_selection(self):
        self.bad(lambda d: d["routing"]["balancers"][0].update(selector=["nothing-"]), "matches no outbound")
        self.bad(lambda d: d["routing"]["balancers"][0].update(selector=[]), "non-empty list")
        self.bad(lambda d: d["routing"]["balancers"][0].pop("selector"), "non-empty list")

    def test_empty_string_selector_is_rejected_because_it_matches_everything(self):
        self.bad(lambda d: d["routing"]["balancers"][0].update(selector=[""]), "non-empty strings")

    def test_missing_coverage(self):
        self.bad(lambda d: d["burstObservatory"].update(subjectSelector=["other-"]), "does not cover")

    def test_partial_coverage(self):
        self.bad(lambda d: d["burstObservatory"].update(subjectSelector=["exit-a"]), "['exit-b']")

    def test_prefix_semantics_not_substring(self):
        def f(d):  # 'exit' prefix covers; 'xit-' (substring) would not
            d["burstObservatory"]["subjectSelector"] = ["xit-"]
        self.bad(f, "does not cover")
        base = copy.deepcopy(self.base)
        base["burstObservatory"]["subjectSelector"] = ["exit"]
        c.check_base(base)

    def test_selected_direct_block_freedom_candidates_rejected(self):
        self.bad(lambda d: d["routing"]["balancers"][0].update(selector=["exit-", "direct"]), "not foreign exits")
        self.bad(lambda d: d["routing"]["balancers"][0].update(selector=["exit-", "block"]), "not foreign exits")
        self.bad(lambda d: d["outbounds"].append({"tag": "exit-free", "protocol": "freedom"}), "not foreign exits")
        self.bad(lambda d: d["outbounds"].append({"tag": "exit-hole", "protocol": "blackhole"}), "not foreign exits")
        self.bad(lambda d: d["routing"]["balancers"][0].update(selector=["d", "b", "e"]), "not foreign exits")  # prefixes of direct/block

    def test_ambiguous_or_unsupported_observation(self):
        self.bad(lambda d: d.update(observatory={"subjectSelector": ["exit-"], "probeUrl": "https://x.example/", "probeInterval": "10s"}), "ambiguous")
        self.bad(lambda d: d["routing"]["balancers"][0].update(strategy={"type": "weird"}), "not one of the verified")
        self.bad(lambda d: d["outbounds"].append({"tag": "exit-a", "protocol": "vless"}), "duplicate")
        self.bad(lambda d: d["routing"]["balancers"][0].update(fallbackTag="exit-a"), "blackhole")

    def test_fallback_must_be_blackhole(self):
        self.bad(lambda d: d["routing"]["balancers"][0].update(fallbackTag="direct"), "blackhole")
        self.bad(lambda d: d["routing"]["balancers"][0].update(fallbackTag="missing"), "blackhole")

    def test_plain_observatory_is_accepted_when_it_covers_all_exits(self):
        base = copy.deepcopy(self.base)
        base["observatory"] = {"subjectSelector": ["exit-"], "probeUrl": "https://x.example/", "probeInterval": "10s"}
        base.pop("burstObservatory")
        self.assertEqual(c.check_base(base), ["exit-a", "exit-b"])

    def test_dummy_fixture_exits_are_vless_not_freedom(self):
        for o in self.base["outbounds"]:
            if o["tag"].startswith("exit-"):
                self.assertEqual(o["protocol"], "vless")


class CandidateOutput(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        self.addCleanup(self.tmp.cleanup)
        self.base = os.path.join(self.d, "base.json")
        self.relay = os.path.join(self.d, "relay.json")
        self.live = os.path.join(self.d, "live.json")
        _dump(fixture("base_server_dummy.json"), self.base)
        doc, _, _ = policy([], copy.deepcopy(RELAY_CFG))
        _dump(doc, self.relay)
        with open(self.live, "w") as fh:
            fh.write('{"live": true}')
        os.chmod(self.live, 0o640)

    def run_c(self, out, *extra):
        return c.main(["compose", "--base", self.base, "--relay", self.relay, "--out", out, *extra])

    def test_candidate_is_new_private_and_leaves_inputs_and_live_untouched(self):
        out = os.path.join(self.d, "cand.json")
        before = {p: _text(p) for p in (self.base, self.relay, self.live)}
        self.assertEqual(self.run_c(out, "--protect", self.live), 0)
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)
        self.assertEqual(before, {p: _text(p) for p in before})
        self.assertEqual(stat.S_IMODE(os.stat(self.live).st_mode), 0o640)

    def test_refuses_to_overwrite_inputs_live_and_existing_candidates(self):
        self.assertEqual(self.run_c(self.base), 1)
        self.assertEqual(self.run_c(self.relay), 1)
        self.assertEqual(self.run_c(self.live, "--protect", self.live), 1)
        self.assertEqual(load(self.live), {"live": True})
        out = os.path.join(self.d, "cand.json")
        self.assertEqual(self.run_c(out), 0)
        self.assertEqual(self.run_c(out), 1)  # already exists
        self.assertEqual(self.run_c(out, "--replace-candidate"), 0)

    def test_symlink_and_alias_paths_cannot_overwrite_a_protected_file(self):
        link = os.path.join(self.d, "link.json")
        os.symlink(self.live, link)
        self.assertEqual(self.run_c(link, "--protect", self.live), 1)
        self.assertEqual(self.run_c(link, "--replace-candidate", "--protect", self.live), 1)
        self.assertEqual(load(self.live), {"live": True})
        sub = os.path.join(self.d, "sub")
        os.mkdir(sub)
        dirlink = os.path.join(self.d, "dirlink")
        os.symlink(sub, dirlink)
        target = os.path.join(sub, "live2.json")
        _dump({}, target)
        self.assertEqual(self.run_c(os.path.join(dirlink, "live2.json"), "--protect", target), 1)  # parent-dir alias
        self.assertEqual(self.run_c(os.path.join(self.d, ".", "sub", "..", "live.json"), "--protect", self.live), 1)  # dot-dot alias
        hard = os.path.join(self.d, "hard.json")
        os.link(self.live, hard)
        self.assertEqual(self.run_c(hard, "--replace-candidate", "--protect", self.live), 1)  # hard-link alias
        self.assertEqual(load(self.live), {"live": True})

    def test_failed_composition_writes_nothing(self):
        out = os.path.join(self.d, "cand.json")
        bad = copy.deepcopy(fixture("base_server_dummy.json"))
        bad["routing"]["rules"].insert(0, {"outboundTag": "direct"})
        _dump(bad, self.base)
        self.assertEqual(self.run_c(out), 1)
        self.assertFalse(os.path.exists(out))
        self.assertEqual([n for n in os.listdir(self.d) if n.startswith(".candidate-")], [])


if __name__ == "__main__":
    unittest.main()
