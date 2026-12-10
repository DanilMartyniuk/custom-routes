import unittest

from rule_sources import load_rules


class RuleSourcesTest(unittest.TestCase):
    def test_client_only_rules_stay_out_of_relay(self):
        clients = load_rules("client")
        relay = load_rules("relay")
        self.assertEqual(relay, clients[2:4])
        self.assertIn("ip_cidr", clients[0])
        self.assertIn("protocol", clients[1])
        self.assertIn("process_name", clients[4])
