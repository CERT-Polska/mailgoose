import datetime
import ssl
import unittest
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

import checkdmarc.mta_sts
import dns.exception
import urllib3
from libmailgoose.language import Language
from libmailgoose.mta_sts_check import (
    MTA_STS_DESCRIPTION,
    MTASTSScanResult,
    PolicyDownloadError,
    check_mta_sts,
    download_policy,
)
from libmailgoose.scan import (
    DMARCScanResult,
    DomainScanResult,
    ScanResult,
    SPFScanResult,
)
from libmailgoose.ssl_check import SSLMXScanResult, SSLScanResult
from libmailgoose.translate import translate_scan_result

RECORD = "v=STSv1; id=20261129T000000;"
ENFORCE_POLICY = "version: STSv1\nmode: enforce\nmx: mx1.example.com\nmx: *.mail.example.com\nmax_age: 604800\n"


def dns_timeout() -> dns.exception.Timeout:
    return dns.exception.Timeout(timeout=5.0)  # type: ignore


def policy(mode: str = "enforce", max_age: int = 604800, mx: List[str] = ["mx1.example.com"]) -> str:
    return "version: STSv1\n" f"mode: {mode}\n" + "".join(f"mx: {item}\n" for item in mx) + f"max_age: {max_age}\n"


class MTASTSCheckTestCase(unittest.TestCase):
    def run_check(
        self,
        record: Optional[str] = RECORD,
        record_exception: Optional[Exception] = None,
        resolved: Optional[Any] = ("8.8.8.8", 2),
        policy_text: str = ENFORCE_POLICY,
        download_exception: Optional[Exception] = None,
        mx_hosts: List[str] = ["mx1.example.com"],
        ssl_result: Optional[SSLScanResult] = None,
    ) -> MTASTSScanResult:
        with patch("libmailgoose.mta_sts_check.checkdmarc.mta_sts.query_mta_sts_record") as query, patch(
            "libmailgoose.mta_sts_check._resolve_policy_host"
        ) as resolve, patch("libmailgoose.mta_sts_check.download_policy") as download, patch.dict(
            "os.environ", {}, clear=True
        ):
            if record_exception:
                query.side_effect = record_exception
            else:
                query.return_value = {"record": record, "warnings": []}
            resolve.return_value = resolved
            if download_exception:
                download.side_effect = download_exception
            else:
                download.return_value = (policy_text, [])

            result = check_mta_sts(
                "example.com",
                mx_hosts=mx_hosts,
                ssl_result=ssl_result,
                nameservers=None,
                timeout=5.0,
            )
            self.download_mock = download
            return result

    def test_record_not_found(self) -> None:
        result = self.run_check(
            record_exception=checkdmarc.mta_sts.MTASTSRecordNotFound("An MTA-STS DNS record does not exist.")
        )
        self.assertTrue(result.valid)
        self.assertTrue(result.record_not_found)
        self.assertEqual(result.errors, [])
        self.assertEqual(result.warnings, [])
        self.assertEqual(result.additional_info, [MTA_STS_DESCRIPTION])
        self.download_mock.assert_not_called()

    def test_dns_error(self) -> None:
        result = self.run_check(record_exception=checkdmarc.mta_sts.MTASTSRecordNotFound(dns_timeout()))
        self.assertTrue(result.valid)
        self.assertTrue(result.could_not_be_tested)
        self.assertFalse(result.record_not_found)

    def test_multiple_records(self) -> None:
        result = self.run_check(
            record_exception=checkdmarc.mta_sts.MultipleMTASTSRecords("Multiple MTA-STS records are not permitted.")
        )
        self.assertFalse(result.valid)
        self.assertEqual(len(result.errors), 1)
        self.assertIn("multiple MTA-STS records at _mta-sts.example.com", result.errors[0])

    def test_invalid_record(self) -> None:
        result = self.run_check(record="v=STSv1;")
        self.assertFalse(result.valid)
        self.assertEqual(
            result.errors,
            ["The MTA-STS DNS record is invalid: The MTA-STS record is missing the required id tag."],
        )

    def test_policy_host_does_not_resolve(self) -> None:
        result = self.run_check(resolved=None)
        self.assertFalse(result.valid)
        self.assertIn("mta-sts.example.com doesn't resolve", result.errors[0])
        self.download_mock.assert_not_called()

    def test_private_policy_host_is_not_fetched(self) -> None:
        for address in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "::1"):
            with self.subTest(address=address):
                result = self.run_check(resolved=(address, 2))
                self.assertFalse(result.valid)
                self.assertEqual(result.errors, ["IP is private, cannot scan"])
                self.download_mock.assert_not_called()

    def test_download_error(self) -> None:
        result = self.run_check(download_exception=PolicyDownloadError("Some download error"))
        self.assertFalse(result.valid)
        self.assertEqual(result.errors, ["Some download error"])

    def test_invalid_policy(self) -> None:
        result = self.run_check(policy_text="version: STSv1\nmode: enforce\n")
        self.assertFalse(result.valid)
        self.assertEqual(len(result.errors), 1)
        self.assertTrue(result.errors[0].startswith("The MTA-STS policy is invalid: "))

    def test_correct_enforce_policy(self) -> None:
        result = self.run_check(mx_hosts=["mx1.example.com", "a.mail.example.com"])
        self.assertTrue(result.valid)
        self.assertEqual(result.errors, [])
        self.assertEqual(result.warnings, [])
        self.assertEqual(result.mode, "enforce")
        self.assertEqual(result.record, RECORD)
        self.assertEqual(result.policy, ENFORCE_POLICY)

    def test_mx_not_listed_in_enforce_mode(self) -> None:
        result = self.run_check(mx_hosts=["mx1.example.com", "mx2.example.com", "a.b.mail.example.com"])
        self.assertFalse(result.valid)
        self.assertEqual(
            sorted(result.errors),
            [
                "The MX server a.b.mail.example.com is not listed in the MTA-STS policy, so sending servers "
                "that support MTA-STS will refuse to deliver mail to it.",
                "The MX server mx2.example.com is not listed in the MTA-STS policy, so sending servers "
                "that support MTA-STS will refuse to deliver mail to it.",
            ],
        )

    def test_mx_not_listed_in_testing_mode(self) -> None:
        result = self.run_check(policy_text=policy(mode="testing"), mx_hosts=["mx2.example.com"])
        self.assertTrue(result.valid)
        self.assertEqual(result.errors, [])
        self.assertEqual(len(result.warnings), 2)
        self.assertTrue(any("'testing' mode" in warning for warning in result.warnings))
        self.assertTrue(any("mx2.example.com is not listed" in warning for warning in result.warnings))

    def test_none_mode(self) -> None:
        result = self.run_check(
            policy_text="version: STSv1\nmode: none\nmax_age: 86400\n", mx_hosts=["mx2.example.com"]
        )
        self.assertTrue(result.valid)
        self.assertEqual(len(result.warnings), 1)
        self.assertIn("mode is 'none'", result.warnings[0])

    def test_short_max_age(self) -> None:
        result = self.run_check(policy_text=policy(max_age=3600))
        self.assertTrue(result.valid)
        self.assertEqual(len(result.warnings), 1)
        self.assertIn("max_age is 3600 seconds", result.warnings[0])

    def test_invalid_mx_certificate_in_enforce_mode(self) -> None:
        ssl_result = SSLScanResult(
            valid=True,
            warnings=True,
            results=[
                SSLMXScanResult(
                    preference=10,
                    mx="mx1.example.com",
                    port=25,
                    warning="Certificate error: self-signed certificate in certificate chain",
                ),
                # Port 587 is used for mail submission, not delivery, so it doesn't matter for MTA-STS.
                SSLMXScanResult(
                    preference=10,
                    mx="mx1.example.com",
                    port=587,
                    warning="Certificate error: self-signed certificate in certificate chain",
                ),
            ],
        )
        result = self.run_check(ssl_result=ssl_result)
        self.assertFalse(result.valid)
        self.assertEqual(
            result.errors,
            [
                "The certificate of the MX server mx1.example.com is not valid, so sending servers that support "
                "MTA-STS will refuse to deliver mail to it."
            ],
        )


def mock_pool(status: int = 200, headers: Dict[str, str] = {"Content-Type": "text/plain"}, body: bytes = b"") -> Any:
    response = MagicMock()
    response.status = status
    response.headers = headers
    response.read.side_effect = lambda amount, decode_content: body[:amount]
    pool = MagicMock()
    pool.request.return_value = response
    return pool


class DownloadPolicyTestCase(unittest.TestCase):
    @patch("libmailgoose.mta_sts_check.urllib3.HTTPSConnectionPool")
    def test_connects_to_checked_ip_with_policy_hostname(self, pool_class: MagicMock) -> None:
        pool_class.return_value = mock_pool(body=ENFORCE_POLICY.encode())

        text, warnings = download_policy("mta-sts.example.com", "8.8.8.8", timeout=5.0)

        self.assertEqual(text, ENFORCE_POLICY)
        self.assertEqual(warnings, [])
        kwargs = pool_class.call_args.kwargs
        self.assertEqual(kwargs["host"], "8.8.8.8")
        self.assertEqual(kwargs["port"], 443)
        self.assertEqual(kwargs["server_hostname"], "mta-sts.example.com")
        self.assertEqual(kwargs["assert_hostname"], "mta-sts.example.com")
        self.assertFalse(kwargs["retries"])
        self.assertEqual(kwargs["ssl_context"].verify_mode, ssl.CERT_REQUIRED)

        request = pool_class.return_value.request
        self.assertEqual(request.call_args.args, ("GET", "/.well-known/mta-sts.txt"))
        self.assertEqual(request.call_args.kwargs["headers"]["Host"], "mta-sts.example.com")
        self.assertFalse(request.call_args.kwargs["redirect"])

    @patch("libmailgoose.mta_sts_check.urllib3.HTTPSConnectionPool")
    def test_redirect_is_not_followed(self, pool_class: MagicMock) -> None:
        pool_class.return_value = mock_pool(status=301, headers={"Location": "https://example.com/"})

        with self.assertRaisesRegex(PolicyDownloadError, "returned HTTP status 301"):
            download_policy("mta-sts.example.com", "8.8.8.8", timeout=5.0)

    @patch("libmailgoose.mta_sts_check.urllib3.HTTPSConnectionPool")
    def test_wrong_content_type(self, pool_class: MagicMock) -> None:
        pool_class.return_value = mock_pool(headers={"Content-Type": "text/html; charset=utf-8"}, body=b"x")

        _, warnings = download_policy("mta-sts.example.com", "8.8.8.8", timeout=5.0)

        self.assertEqual(len(warnings), 1)
        self.assertIn("Content-Type 'text/html'", warnings[0])

    @patch("libmailgoose.mta_sts_check.urllib3.HTTPSConnectionPool")
    def test_too_large_policy(self, pool_class: MagicMock) -> None:
        pool_class.return_value = mock_pool(body=b"a" * (64 * 1024 + 1))

        with self.assertRaisesRegex(PolicyDownloadError, "larger than 64 KiB"):
            download_policy("mta-sts.example.com", "8.8.8.8", timeout=5.0)

    @patch("libmailgoose.mta_sts_check.urllib3.HTTPSConnectionPool")
    def test_invalid_certificate(self, pool_class: MagicMock) -> None:
        verification_error = ssl.SSLCertVerificationError()
        verification_error.verify_message = "certificate has expired"
        pool_class.return_value.request.side_effect = urllib3.exceptions.SSLError(verification_error)

        with self.assertRaisesRegex(PolicyDownloadError, "is not valid.*: certificate has expired$"):
            download_policy("mta-sts.example.com", "8.8.8.8", timeout=5.0)

    @patch("libmailgoose.mta_sts_check.urllib3.HTTPSConnectionPool")
    def test_connection_error(self, pool_class: MagicMock) -> None:
        pool_class.return_value.request.side_effect = urllib3.exceptions.NewConnectionError(
            MagicMock(), "Connection refused"
        )

        with self.assertRaisesRegex(PolicyDownloadError, "Could not connect to mta-sts.example.com on port 443"):
            download_policy("mta-sts.example.com", "8.8.8.8", timeout=5.0)


def scan_result_with_mta_sts(mta_sts: Optional[MTASTSScanResult]) -> ScanResult:
    return ScanResult(
        domain=DomainScanResult(
            spf=SPFScanResult(
                record="v=spf1 -all", record_candidates=None, valid=True, errors=[], warnings=[], record_not_found=False
            ),
            dmarc=DMARCScanResult(
                location="example.com",
                record="v=DMARC1; p=reject",
                record_candidates=None,
                valid=True,
                errors=[],
                warnings=[],
                additional_info=[],
            ),
            ssl=None,
            base_domain="example.com",
            warnings=[],
            domain_does_not_exist=False,
            mta_sts=mta_sts,
        ),
        dkim=None,
        timestamp=datetime.datetime.now(),
        message_timestamp=None,
    )


class MTASTSMechanismsTestCase(unittest.TestCase):
    def test_not_configured_mta_sts_is_not_counted(self) -> None:
        result = scan_result_with_mta_sts(
            MTASTSScanResult(
                record=None,
                policy=None,
                mode=None,
                valid=True,
                errors=[],
                warnings=[],
                additional_info=[MTA_STS_DESCRIPTION],
                record_not_found=True,
            )
        )
        self.assertEqual(result.num_checked_mechanisms, 2)
        self.assertEqual(result.num_correct_mechanisms, 2)

    def test_configured_mta_sts_is_counted(self) -> None:
        result = scan_result_with_mta_sts(
            MTASTSScanResult(
                record=RECORD, policy=None, mode=None, valid=False, errors=["x"], warnings=[], additional_info=[]
            )
        )
        self.assertEqual(result.num_checked_mechanisms, 3)
        self.assertEqual(result.num_correct_mechanisms, 2)
        self.assertTrue(result.has_not_valid_mechanisms)

    def test_missing_mta_sts_result(self) -> None:
        # e.g. results stored before the MTA-STS check was added
        result = scan_result_with_mta_sts(None)
        self.assertEqual(result.num_checked_mechanisms, 2)


class MTASTSTranslationTestCase(unittest.TestCase):
    """Every message the MTA-STS check can produce should have a Polish translation."""

    def assert_translated(self, mta_sts: MTASTSScanResult) -> None:
        # translate_scan_result() raises NotImplementedError if there is no translation.
        translated = translate_scan_result(scan_result_with_mta_sts(mta_sts), Language.pl_PL)  # type: ignore
        assert translated.domain and translated.domain.mta_sts
        for message in (
            translated.domain.mta_sts.errors
            + translated.domain.mta_sts.warnings
            + translated.domain.mta_sts.additional_info
        ):
            self.assertNotIn("MTA-STS policy", message)
            self.assertNotIn("sending servers", message)

    def test_check_messages_are_translated(self) -> None:
        check_case = MTASTSCheckTestCase()
        ssl_result = SSLScanResult(
            valid=True,
            warnings=True,
            results=[SSLMXScanResult(preference=10, mx="mx2.example.com", port=25, warning="Certificate error")],
        )
        results = [
            check_case.run_check(
                record_exception=checkdmarc.mta_sts.MTASTSRecordNotFound("An MTA-STS DNS record does not exist.")
            ),
            check_case.run_check(record_exception=checkdmarc.mta_sts.MTASTSRecordNotFound(dns_timeout())),
            check_case.run_check(record_exception=checkdmarc.mta_sts.MultipleMTASTSRecords("")),
            check_case.run_check(record_exception=checkdmarc.mta_sts.MTASTSRecordInWrongLocation("")),
            check_case.run_check(record_exception=checkdmarc.mta_sts.SPFRecordFoundWhereMTASTSRecordShouldBe("")),
            check_case.run_check(record_exception=checkdmarc.mta_sts.MTASTSError("other")),
            check_case.run_check(record="v=STSv1;"),
            check_case.run_check(record="v=STSv1; id=1; foo=bar;"),
            check_case.run_check(resolved=None),
            check_case.run_check(resolved=("10.0.0.1", 2)),
            check_case.run_check(policy_text="version: STSv1\nmode: enforce\n"),
            check_case.run_check(policy_text="version: STSv1\nmode: none\nmax_age: 86400\nfoo: bar\n"),
            check_case.run_check(policy_text=policy(mode="testing", max_age=60), mx_hosts=["mx2.example.com"]),
            check_case.run_check(mx_hosts=["mx2.example.com"], ssl_result=ssl_result),
        ]
        for result in results:
            with self.subTest(result=result):
                self.assert_translated(result)

    @patch("libmailgoose.mta_sts_check.urllib3.HTTPSConnectionPool")
    def test_download_messages_are_translated(self, pool_class: MagicMock) -> None:
        verification_error = ssl.SSLCertVerificationError()
        verification_error.verify_message = "certificate has expired"
        messages = []
        for pool in (
            mock_pool(status=404),
            mock_pool(body=b"a" * (64 * 1024 + 1)),
        ):
            pool_class.return_value = pool
            try:
                download_policy("mta-sts.example.com", "8.8.8.8", timeout=5.0)
            except PolicyDownloadError as e:
                messages.append(str(e))

        for side_effect in (
            urllib3.exceptions.SSLError(verification_error),
            urllib3.exceptions.SSLError("handshake failure"),
            urllib3.exceptions.NewConnectionError(MagicMock(), "Connection refused"),
        ):
            pool_class.return_value = MagicMock()
            pool_class.return_value.request.side_effect = side_effect
            try:
                download_policy("mta-sts.example.com", "8.8.8.8", timeout=5.0)
            except PolicyDownloadError as e:
                messages.append(str(e))

        pool_class.return_value = mock_pool(headers={"Content-Type": "text/html"})
        messages.extend(download_policy("mta-sts.example.com", "8.8.8.8", timeout=5.0)[1])

        self.assertEqual(len(messages), 6)
        self.assert_translated(
            MTASTSScanResult(
                record=RECORD, policy=None, mode=None, valid=False, errors=messages, warnings=[], additional_info=[]
            )
        )


if __name__ == "__main__":
    unittest.main()
