import unittest

from rule_sources import load_rules


class RuleSourcesTest(unittest.TestCase):
    def test_shared_rules_keep_order_and_client_only_rules_stay_out_of_relay(self):
        clients = load_rules("clients")
        relay = load_rules("relay")
        self.assertEqual(relay, clients[1:4])
        self.assertIn("ip_cidr", clients[0])
        self.assertIn("protocol", clients[1])
        self.assertIn("process_name", clients[4])
