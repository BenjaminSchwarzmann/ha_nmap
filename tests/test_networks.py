import ipaddress
import unittest

from ha_nmap import private_network


class NetworkValidationTests(unittest.TestCase):
    def test_accepts_private_subnet(self):
        self.assertEqual(str(private_network("192.168.4.0/24")), "192.168.4.0/24")

    def test_rejects_public_subnet(self):
        with self.assertRaises(ValueError):
            private_network("8.8.8.0/24")

    def test_rejects_ipv6(self):
        with self.assertRaises(ValueError):
            private_network("fd00::/64")

    def test_rejects_network_broader_than_slash_sixteen(self):
        with self.assertRaises(ValueError):
            private_network("10.0.0.0/8")


if __name__ == "__main__":
    unittest.main()
