import io
import ipaddress
import unittest
from unittest.mock import MagicMock, patch

import dns.exception
import dns.resolver
from libmailgoose.ssl_check import (
    SSLEnum,
    retrieve_MX_records,
    test_ssl_tls,
    validate_ssl,
)


class MXLookupTestCase(unittest.TestCase):
    @patch("libmailgoose.ssl_check.dns.resolver.resolve", side_effect=dns.exception.Timeout)
    @patch("libmailgoose.ssl_check.dns.resolver.Resolver")
    def test_mx_lookup_uses_configured_resolver(self, resolver_class: MagicMock, default_resolve: MagicMock) -> None:
        resolver = resolver_class.return_value
        record = MagicMock(preference=10)
        record.exchange.to_text.return_value = "mx.example.com."
        resolver.resolve.return_value = [record]

        self.assertEqual(retrieve_MX_records("example.com", ["192.0.2.53"]), [(10, "mx.example.com")])
        self.assertEqual(resolver.nameservers, ["192.0.2.53"])
        resolver.resolve.assert_called_once_with("example.com", "MX")
        default_resolve.assert_not_called()

    @patch("libmailgoose.ssl_check.socket.gethostbyname", return_value="8.8.8.8")
    @patch("libmailgoose.ssl_check.dns.resolver.resolve", side_effect=dns.exception.Timeout)
    @patch("libmailgoose.ssl_check.test_ssl_tls")
    @patch("libmailgoose.ssl_check.dns.resolver.Resolver")
    def test_mx_timeout_is_reported_without_probing_smtp(
        self, resolver_class: MagicMock, scan: MagicMock, default_resolve: MagicMock, system_lookup: MagicMock
    ) -> None:
        resolver_class.return_value.resolve.side_effect = dns.exception.Timeout

        for fallback_to_hostname in (False, True):
            with self.subTest(fallback_to_hostname=fallback_to_hostname):
                result = validate_ssl("example.com", ["192.0.2.53"], 1.0, False, fallback_to_hostname)
                self.assertIsNotNone(result)
                assert result is not None
                self.assertFalse(result.valid)
                self.assertEqual(len(result.results), 1)
                self.assertEqual(result.results[0].error, "DNS resolution error")
                self.assertIsNone(result.results[0].port)
        scan.assert_not_called()
        default_resolve.assert_not_called()
        system_lookup.assert_not_called()

    @patch("libmailgoose.ssl_check.dns.resolver.Resolver")
    def test_domain_without_mx_records(self, resolver_class: MagicMock) -> None:
        resolver_class.return_value.resolve.side_effect = dns.resolver.NoAnswer
        self.assertEqual(retrieve_MX_records("example.com"), [])


class ValidateSSLExemptCidrsTestCase(unittest.TestCase):
    """Tests for validate_ssl with exempt_cidrs to verify SSRF protection."""

    @patch("libmailgoose.ssl_check.dns.resolver.Resolver")
    @patch("libmailgoose.ssl_check.retrieve_MX_records")
    @patch("libmailgoose.ssl_check.test_ssl_tls")
    @patch("libmailgoose.ssl_check.is_private_ip")
    def test_public_ip_not_blocked_without_exempt_cidrs(
        self,
        mock_is_private_ip: MagicMock,
        mock_test_ssl_tls: MagicMock,
        mock_retrieve_mx: MagicMock,
        mock_resolver_class: MagicMock,
    ) -> None:
        """Public IP MX records are scanned normally when no exempt_cidrs are set."""
        mock_retrieve_mx.return_value = [(10, "mx.example.com")]

        mock_is_private_ip.return_value = False  # Public IP
        mock_answer = MagicMock()
        mock_answer.to_text.return_value = "10.0.0.1"
        mock_resolver = MagicMock()
        mock_resolver.resolve.return_value = [mock_answer]
        mock_resolver_class.return_value = mock_resolver

        mock_test_ssl_tls.return_value = {"port": 25, "error": None, "warning": None}

        result = validate_ssl(
            host="example.com",
            nameservers=None,
            timeout=5.0,
            parked=False,
            fallback_to_hostname=False,
            exempt_cidrs=[],
            local_hostname="scanner.example.com",
        )

        assert result is not None
        self.assertTrue(result.valid)
        self.assertEqual(mock_test_ssl_tls.call_count, 3)
        for call in mock_test_ssl_tls.call_args_list:
            self.assertEqual(call.kwargs["local_hostname"], "scanner.example.com")

    @patch("libmailgoose.ssl_check.dns.resolver.Resolver")
    @patch("libmailgoose.ssl_check.retrieve_MX_records")
    @patch("libmailgoose.ssl_check.test_ssl_tls")
    def test_public_ip_blocked_by_exempt_cidrs(
        self, mock_test_ssl_tls: MagicMock, mock_retrieve_mx: MagicMock, mock_resolver_class: MagicMock
    ) -> None:
        """A public IP that falls within exempt_cidrs should be blocked (IP is private, cannot scan)."""
        mock_retrieve_mx.return_value = [(10, "mx.example.com")]

        mock_answer = MagicMock()
        mock_answer.to_text.return_value = "1.1.1.1"
        mock_resolver = MagicMock()
        mock_resolver.resolve.return_value = [mock_answer]
        mock_resolver_class.return_value = mock_resolver

        exempt = [ipaddress.IPv4Network("1.1.1.0/24")]

        result = validate_ssl(
            host="example.com",
            nameservers=None,
            timeout=5.0,
            parked=False,
            fallback_to_hostname=False,
            exempt_cidrs=exempt,
        )

        assert result is not None
        # Should not have called test_ssl_tls because the IP is blocked at the validate_ssl level
        mock_test_ssl_tls.assert_not_called()
        self.assertFalse(result.valid)
        self.assertEqual(len(result.results), 1)
        self.assertEqual(result.results[0].error, "IP is private, cannot scan")
        self.assertEqual(result.results[0].mx, "mx.example.com")

    @patch("libmailgoose.ssl_check.dns.resolver.Resolver")
    @patch("libmailgoose.ssl_check.retrieve_MX_records")
    @patch("libmailgoose.ssl_check.test_ssl_tls")
    def test_private_ip_blocked_without_exempt_cidrs(
        self, mock_test_ssl_tls: MagicMock, mock_retrieve_mx: MagicMock, mock_resolver_class: MagicMock
    ) -> None:
        """Private IPs are always blocked even without exempt_cidrs (baseline SSRF protection)."""
        mock_retrieve_mx.return_value = [(10, "mx.internal.com")]

        mock_answer = MagicMock()
        mock_answer.to_text.return_value = "10.0.0.1"
        mock_resolver = MagicMock()
        mock_resolver.resolve.return_value = [mock_answer]
        mock_resolver_class.return_value = mock_resolver

        result = validate_ssl(
            host="internal.com",
            nameservers=None,
            timeout=5.0,
            parked=False,
            fallback_to_hostname=False,
            exempt_cidrs=[],
        )

        assert result is not None
        mock_test_ssl_tls.assert_not_called()
        self.assertFalse(result.valid)
        self.assertEqual(result.results[0].error, "IP is private, cannot scan")

    @patch("libmailgoose.ssl_check.dns.resolver.Resolver")
    @patch("libmailgoose.ssl_check.retrieve_MX_records")
    @patch("libmailgoose.ssl_check.test_ssl_tls")
    @patch("libmailgoose.ssl_check.is_private_ip")
    def test_exempt_cidrs_blocks_only_matching_range(
        self,
        mock_is_private_ip: MagicMock,
        mock_test_ssl_tls: MagicMock,
        mock_retrieve_mx: MagicMock,
        mock_resolver_class: MagicMock,
    ) -> None:
        """exempt_cidrs should only block IPs within the specified range, not others."""
        mock_retrieve_mx.return_value = [
            (10, "mx1.example.com"),
            (20, "mx2.example.com"),
        ]

        mock_is_private_ip.side_effect = [False, True]  # mx1 is public, mx2 is private
        mock_answer_1 = MagicMock()
        mock_answer_1.to_text.return_value = "10.0.0.1"  # In exempt range
        mock_answer_2 = MagicMock()
        mock_answer_2.to_text.return_value = "10.0.0.2"  # Not in exempt range

        mock_resolver = MagicMock()
        mock_resolver.resolve.side_effect = [[mock_answer_1], [mock_answer_2]]
        mock_resolver_class.return_value = mock_resolver

        mock_test_ssl_tls.return_value = {"port": 25, "error": None, "warning": None}

        result = validate_ssl(
            host="example.com",
            nameservers=None,
            timeout=5.0,
            parked=False,
            fallback_to_hostname=False,
            exempt_cidrs=[ipaddress.IPv4Network("10.0.0.2/32")],
        )

        assert result is not None
        blocked_results = [r for r in result.results if r.error == "IP is private, cannot scan"]
        self.assertEqual(len(blocked_results), 1)
        self.assertEqual(blocked_results[0].mx, "mx2.example.com")

        # test_ssl_tls should have been called for mx1 only
        for call in mock_test_ssl_tls.call_args_list:
            self.assertEqual(call[0][1], "10.0.0.1")  # ip argument

    @patch("libmailgoose.ssl_check.dns.resolver.Resolver")
    @patch("libmailgoose.ssl_check.retrieve_MX_records")
    @patch("libmailgoose.ssl_check.test_ssl_tls")
    def test_exempt_cidrs_wide_range_blocks_all_internal(
        self, mock_test_ssl_tls: MagicMock, mock_retrieve_mx: MagicMock, mock_resolver_class: MagicMock
    ) -> None:
        """A wide exempt CIDR range blocks all IPs in that range."""
        mock_retrieve_mx.return_value = [
            (10, "mx1.corp.com"),
            (20, "mx2.corp.com"),
        ]

        mock_answer_1 = MagicMock()
        mock_answer_1.to_text.return_value = "100.64.1.1"
        mock_answer_2 = MagicMock()
        mock_answer_2.to_text.return_value = "100.100.50.50"

        mock_resolver = MagicMock()
        mock_resolver.resolve.side_effect = [[mock_answer_1], [mock_answer_2]]
        mock_resolver_class.return_value = mock_resolver

        exempt = [ipaddress.IPv4Network("100.64.0.0/10")]

        result = validate_ssl(
            host="corp.com",
            nameservers=None,
            timeout=5.0,
            parked=False,
            fallback_to_hostname=False,
            exempt_cidrs=exempt,
        )

        assert result is not None
        mock_test_ssl_tls.assert_not_called()
        self.assertFalse(result.valid)
        self.assertEqual(len(result.results), 2)
        self.assertTrue(all(r.error == "IP is private, cannot scan" for r in result.results))


class SMTPHostnameTestCase(unittest.TestCase):
    @patch("libmailgoose.ssl_check.validate_tls_info")
    @patch("libmailgoose.ssl_check.ssl.create_default_context")
    @patch("libmailgoose.ssl_check.socket.create_connection")
    def test_implicit_tls_emits_configured_hostname(self, connect, create_context, validate_tls):  # type: ignore
        tls_sock = create_context.return_value.wrap_socket.return_value.__enter__.return_value
        tls_sock.recv.side_effect = [b"2", b"20 mx.example.com\r\n", b"250-mx.example.com\r\n250 SIZE 1024\r\n"]
        tls_sock.makefile.return_value = io.BytesIO(
            b"220 mx.example.com\r\n250-mx.example.com\r\n250 SIZE 1024\r\n503 Already using TLS\r\n"
        )

        result = test_ssl_tls(
            "mx.example.com",
            "8.8.8.8",
            465,
            SSLEnum.IMPLICIT,
            nameservers=None,
            timeout=5.0,
            parked=False,
            exempt_cidrs=[],
            local_hostname="scanner.example.com",
        )

        self.assertIsNone(result["error"])
        connect.assert_called_once_with(("8.8.8.8", 465), timeout=5.0)
        self.assertEqual(tls_sock.method_calls[0].args, ("rb",))
        self.assertEqual(tls_sock.sendall.call_args_list[0].args, (b"ehlo scanner.example.com\r\n",))

    @patch("libmailgoose.ssl_check.validate_tls_info")
    @patch("libmailgoose.ssl_check.ssl.create_default_context")
    @patch("libmailgoose.ssl_check.smtplib.SMTP")
    def test_starttls_uses_configured_hostname_before_and_after_tls(self, smtp_class, create_context, validate_tls):  # type: ignore
        smtp = smtp_class.return_value.__enter__.return_value
        smtp.sock.getpeername.return_value = ("8.8.8.8", 25)
        smtp.ehlo_resp = b"250 OK"
        smtp.has_extn.return_value = True

        result = test_ssl_tls(
            "mx.example.com",
            "8.8.8.8",
            25,
            SSLEnum.STARTTLS,
            nameservers=None,
            timeout=5.0,
            parked=False,
            exempt_cidrs=[],
            local_hostname="scanner.example.com",
        )

        self.assertIsNone(result["error"])
        smtp_class.assert_called_once_with("8.8.8.8", 25, timeout=5.0, local_hostname="scanner.example.com")
        self.assertEqual(smtp.ehlo.call_count, 2)
        smtp.starttls.assert_called_once_with(context=create_context.return_value)


@patch.dict("os.environ", {}, clear=True)
class SSRFProtectionTestCase(unittest.TestCase):
    @patch("libmailgoose.ssl_check.socket.create_connection")
    @patch("libmailgoose.ssl_check.smtplib.SMTP")
    def test_blocked_addresses_never_connect(self, smtp_class, connect):  # type: ignore
        for address in ("127.0.0.1", "169.254.169.254", "100.64.0.1", "100.100.100.200"):
            for ssl_type, port in ((SSLEnum.STARTTLS, 25), (SSLEnum.STARTTLS, 587), (SSLEnum.IMPLICIT, 465)):
                with self.subTest(address=address, port=port):
                    result = test_ssl_tls(
                        "mx.example.com",
                        address,
                        port,
                        ssl_type,
                        nameservers=None,
                        timeout=5.0,
                        parked=False,
                        exempt_cidrs=[],
                    )
                    self.assertEqual(result["error"], "IP is private, cannot scan")
        smtp_class.assert_not_called()
        connect.assert_not_called()

    @patch("libmailgoose.ssl_check.test_ssl_tls")
    @patch("libmailgoose.ssl_check.socket.gethostbyname", return_value="100.100.100.200")
    @patch("libmailgoose.ssl_check.dns.resolver.Resolver")
    @patch("libmailgoose.ssl_check.retrieve_MX_records", return_value=[(10, "mx.example.com")])
    def test_shared_address_blocked_in_dns_and_fallback(self, retrieve_mx, resolver_class, fallback, scan):  # type: ignore
        answer = MagicMock()
        answer.to_text.return_value = "100.100.100.200"
        resolver = resolver_class.return_value
        for use_fallback in (False, True):
            with self.subTest(use_fallback=use_fallback):
                resolver.resolve.side_effect = Exception("DNS failure") if use_fallback else None
                resolver.resolve.return_value = [answer]
                result = validate_ssl("example.com", None, 5.0, False, False)
                assert result is not None
                self.assertFalse(result.valid)
                self.assertEqual(result.results[0].error, "IP is private, cannot scan")
        scan.assert_not_called()
        fallback.assert_called_once_with("mx.example.com")
