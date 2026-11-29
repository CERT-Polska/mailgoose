import unittest

from libmailgoose.ssl_check import check_cert_name


class CheckCertNameTestCase(unittest.TestCase):
    def test_exact_name(self) -> None:
        self.assertTrue(check_cert_name("mx.example.com", "mx.example.com"))
        self.assertTrue(check_cert_name("mx.example.com", "MX.Example.com"))
        self.assertFalse(check_cert_name("mx.example.com", "mx2.example.com"))

    def test_wildcard_matches_one_label(self) -> None:
        self.assertTrue(check_cert_name("*.example.com", "mx.example.com"))
        self.assertFalse(check_cert_name("*.example.com", "a.b.example.com"))
        self.assertFalse(check_cert_name("*.example.com", "example.com"))
        self.assertFalse(check_cert_name("*.example.com", "mx.example.org"))

    def test_wildcard_ignores_case(self) -> None:
        self.assertTrue(check_cert_name("*.example.com", "MX.Example.COM"))
        self.assertTrue(check_cert_name("*.Example.com", "mx.example.com"))

    def test_trailing_dot(self) -> None:
        self.assertTrue(check_cert_name("mx.example.com", "mx.example.com."))
        self.assertTrue(check_cert_name("*.example.com", "mx.example.com."))
