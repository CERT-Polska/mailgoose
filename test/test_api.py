from base import BaseTestCase
from config import TEST_DOMAIN


class APITestCase(BaseTestCase):
    def test_dmarc_starts_with_whitespace(self) -> None:
        result = self.check_domain_api_v1("starts-with-whitespace.dmarc." + TEST_DOMAIN)
        del result["result"]["timestamp"]
        self.maxDiff = None
        self.assertEqual(
            result,
            {
                "result": {
                    "domain": {
                        "domain_does_not_exist": False,
                        "spf": {
                            "valid": False,
                            "errors": [
                                "Valid SPF record not found. We recommend using all three mechanisms: SPF, DKIM and DMARC "
                                "to decrease the possibility of successful e-mail message spoofing.",
                            ],
                            "warnings": [],
                            "record_not_found": True,
                            "record_could_not_be_fully_validated": False,
                        },
                        "dmarc": {
                            "record_candidates": [" v=DMARC1; p=none"],
                            "valid": False,
                            "tags": {},
                            "errors": [
                                "Found a DMARC record that starts with whitespace. Please remove the whitespace, as some "
                                "implementations may not process it correctly.",
                            ],
                            "warnings": [],
                            "additional_info": [],
                            "record_not_found": False,
                        },
                        "spf_not_required_because_of_correct_dmarc": False,
                        "base_domain": "cert.pl",
                        "warnings": [],
                        "ssl": {
                            "results": [
                                {
                                    "error": "DNS resolution error",
                                    "mx": "starts-with-whitespace.dmarc.test.mailgoose.cert.pl",
                                }
                            ],
                            "warnings": False,
                            "valid": False,
                        },
                        "mta_sts": {
                            "valid": True,
                            "errors": [],
                            "warnings": [],
                            "additional_info": [
                                "MTA-STS (RFC 8461) lets a domain tell sending mail servers to deliver its mail only "
                                "over an encrypted connection to a server with a valid certificate. Without it, an "
                                "attacker who can intercept the traffic can make the sending server fall back to an "
                                "unencrypted connection."
                            ],
                            "record_not_found": True,
                            "could_not_be_tested": False,
                        },
                    },
                },
            },
        )
