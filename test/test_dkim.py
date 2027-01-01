from base64 import b64encode
from email import message_from_bytes
from unittest import TestCase
from unittest.mock import patch

import dkim
from libmailgoose.scan import scan, scan_dkim
from nacl.signing import SigningKey  # type: ignore


class DKIMTestCase(TestCase):
    def test_selected_signature_controls_result(self) -> None:
        key = SigningKey.generate()
        record = b"v=DKIM1; k=ed25519; p=" + b64encode(bytes(key.verify_key))
        message = b"From: user@example.org\r\nSubject: Test\r\n\r\nBody\r\n"

        def sign(domain: bytes, valid: bool) -> bytes:
            return dkim.sign(  # type: ignore
                message if valid else message + b"Different body\r\n",
                b"test",
                domain,
                b64encode(bytes(key)),
                signature_algorithm=b"ed25519-sha256",
            )

        for valid in (False, True):
            with self.subTest(valid=valid):
                provider = sign(b"provider.net", not valid)
                sender = sign(b"example.org", valid)
                with patch("libmailgoose.scan.scan_domain"), patch("subprocess.run"), patch(
                    "dkim.dnsplug.get_txt", return_value=record
                ) as lookup:
                    result = scan(
                        envelope_domain="provider.net",
                        from_domain="example.org",
                        dkim_domain="example.org",
                        message=provider + sender + message,
                        message_sender_ip=None,
                        message_timestamp=None,
                    ).dkim
                assert result is not None
                self.assertEqual(result.valid, valid)
                self.assertEqual(result.selector, "test._domainkey.example.org")
                self.assertEqual(result.record, record.decode())
                for call in lookup.call_args_list:
                    self.assertEqual(call.args[0], b"test._domainkey.example.org.")

    def test_missing_domain_does_not_fall_back_to_first_signature(self) -> None:
        message = b"DKIM-Signature: v=1; d=provider.net; s=test\r\nFrom: user@example.org\r\n\r\n"
        with patch("subprocess.run"), patch("dkim.dnsplug.get_txt") as lookup:
            result = scan_dkim(message, message_from_bytes(message), dkim_domain="example.org")
        self.assertFalse(result.valid)
        self.assertEqual(result.errors, ["No DKIM signature found for the selected domain"])
        lookup.assert_not_called()
