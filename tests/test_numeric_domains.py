"""A bare "0x" label is the number zero in an IPv4 address."""

import unittest

from pycookiecage import CookieCageError, serialize_cookie


class NumericDomainTests(unittest.TestCase):
    def test_all_numeric_domains_are_refused(self):
        for domain in ("0x.0x", "127.0.0.0x", "0x7f.0x.0x.0x1"):
            with self.subTest(domain=domain):
                with self.assertRaises(CookieCageError) as caught:
                    serialize_cookie("a", "b", domain=domain)
                self.assertEqual(caught.exception.code, "INVALID_DOMAIN")

    def test_names_with_numbers_pass(self):
        for domain in ("1.example.com", "163.com", "0x.org", "1.2.3.4.example.com"):
            with self.subTest(domain=domain):
                self.assertIn("Domain=" + domain, serialize_cookie("a", "b", domain=domain))


if __name__ == "__main__":
    unittest.main()
