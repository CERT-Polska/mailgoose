"""MTA-STS (RFC 8461) check.

The DNS record and the policy are parsed with checkdmarc. The policy is downloaded
here and not with checkdmarc.mta_sts.download_mta_sts_policy(), so that we connect
only to an IP address that passed the private address check (the same SSRF protection
the SSL/TLS check uses) and so that the response size is limited.
"""

import dataclasses
import ipaddress
import socket
import ssl
from typing import List, Optional, Tuple

import checkdmarc.mta_sts
import dns.exception
import dns.resolver
import urllib3

from . import ssl_check

POLICY_PATH = "/.well-known/mta-sts.txt"
# RFC 8461 section 3.3 lets senders limit the policy size; 64 KiB is the limit suggested there.
MAX_POLICY_SIZE = 64 * 1024
# RFC 8461 section 3.2 recommends max_age values in the range of weeks or more.
MIN_RECOMMENDED_MAX_AGE = 86400
USER_AGENT = "mailgoose (https://github.com/CERT-Polska/mailgoose)"

MTA_STS_DESCRIPTION = (
    "MTA-STS (RFC 8461) lets a domain tell sending mail servers to deliver its mail only over "
    "an encrypted connection to a server with a valid certificate. Without it, an attacker who "
    "can intercept the traffic can make the sending server fall back to an unencrypted connection."
)


@dataclasses.dataclass
class MTASTSScanResult:
    record: Optional[str]
    policy: Optional[str]
    mode: Optional[str]
    valid: bool
    errors: List[str]
    warnings: List[str]
    additional_info: List[str]
    # As these states are interpreted in a special way by downstream tools and the UI,
    # let's have flags (not only string messages) whether they happened.
    record_not_found: bool = False
    could_not_be_tested: bool = False


class PolicyDownloadError(Exception):
    pass


def _resolve_policy_host(
    policy_host: str, nameservers: Optional[List[str]], timeout: float
) -> Optional[Tuple[str, int]]:
    """Returns the first address of the policy host and its address family, or None if it doesn't resolve."""
    resolver = dns.resolver.Resolver()
    if nameservers:
        resolver.nameservers = nameservers
    resolver.lifetime = timeout

    for record_type, family in (("A", socket.AF_INET), ("AAAA", socket.AF_INET6)):
        try:
            answers = resolver.resolve(policy_host, record_type)
        except dns.exception.DNSException:
            continue
        for answer in answers:
            return answer.to_text(), family
    return None


def download_policy(
    policy_host: str,
    ip: str,
    timeout: float,
) -> Tuple[str, List[str]]:
    """Downloads the policy from https://<policy_host>/.well-known/mta-sts.txt, connecting to the given IP.

    Returns the policy text and a list of warnings.
    """
    warnings = []
    pool = urllib3.HTTPSConnectionPool(
        host=ip,
        port=443,
        timeout=urllib3.Timeout(total=timeout),
        retries=False,
        ssl_context=ssl.create_default_context(),
        server_hostname=policy_host,
        assert_hostname=policy_host,
    )
    try:
        response = pool.request(
            "GET",
            POLICY_PATH,
            headers={"Host": policy_host, "User-Agent": USER_AGENT},
            redirect=False,
            preload_content=False,
        )
    except urllib3.exceptions.SSLError as e:
        reason = e.args[0] if e.args else e
        if isinstance(reason, ssl.SSLCertVerificationError):
            raise PolicyDownloadError(
                f"The HTTPS certificate of {policy_host} is not valid, so sending servers will not "
                f"accept the MTA-STS policy: {reason.verify_message}"
            )
        raise PolicyDownloadError(f"Could not establish an HTTPS connection to {policy_host}: {reason}")
    except urllib3.exceptions.HTTPError:
        raise PolicyDownloadError(f"Could not connect to {policy_host} on port 443 to download the MTA-STS policy.")
    finally:
        pool.close()

    try:
        if response.status != 200:
            raise PolicyDownloadError(
                f"Downloading the MTA-STS policy from https://{policy_host}{POLICY_PATH} returned HTTP status "
                f"{response.status}. Sending servers accept the policy only with HTTP status 200 and don't "
                "follow redirects."
            )

        content_type = (response.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if content_type != "text/plain":
            warnings.append(
                f"The MTA-STS policy is served with Content-Type '{content_type or 'none'}'. "
                "RFC 8461 requires 'text/plain', and some sending servers reject other types."
            )

        body = response.read(MAX_POLICY_SIZE + 1, decode_content=True)
        if len(body) > MAX_POLICY_SIZE:
            raise PolicyDownloadError(
                "The MTA-STS policy is larger than 64 KiB, so sending servers may refuse to process it."
            )
    except urllib3.exceptions.HTTPError:
        raise PolicyDownloadError(f"Could not connect to {policy_host} on port 443 to download the MTA-STS policy.")
    finally:
        response.release_conn()

    return body.decode("utf-8", errors="replace"), warnings


def check_mta_sts(
    domain: str,
    mx_hosts: List[str],
    ssl_result: Optional[ssl_check.SSLScanResult],
    nameservers: Optional[List[str]],
    timeout: float,
    exempt_cidrs: List[ipaddress.IPv4Network] = [],
) -> MTASTSScanResult:
    result = MTASTSScanResult(
        record=None,
        policy=None,
        mode=None,
        valid=True,
        errors=[],
        warnings=[],
        additional_info=[],
    )

    try:
        query_result = checkdmarc.mta_sts.query_mta_sts_record(domain, nameservers=nameservers, timeout=timeout)
    except checkdmarc.mta_sts.SPFRecordFoundWhereMTASTSRecordShouldBe:
        result.errors.append(
            f"An SPF record was found at _mta-sts.{domain} instead of an MTA-STS record. This usually means that "
            "a wildcard record or a CNAME answers for the _mta-sts subdomain."
        )
        result.valid = False
        return result
    except checkdmarc.mta_sts.MTASTSRecordNotFound as e:
        if e.args and isinstance(e.args[0], dns.exception.DNSException):
            result.could_not_be_tested = True
            result.additional_info.append("The MTA-STS DNS record couldn't be checked because of a DNS error.")
        else:
            result.record_not_found = True
            result.additional_info.append(MTA_STS_DESCRIPTION)
        return result
    except checkdmarc.mta_sts.MTASTSRecordInWrongLocation:
        result.errors.append(f"The MTA-STS record was found at {domain}, but it must be located at _mta-sts.{domain}.")
        result.valid = False
        return result
    except checkdmarc.mta_sts.MultipleMTASTSRecords:
        result.errors.append(
            f"There are multiple MTA-STS records at _mta-sts.{domain}. Sending servers ignore the policy in "
            "such a case, so please leave only one."
        )
        result.valid = False
        return result
    except checkdmarc.mta_sts.MTASTSError as e:
        result.errors.append(f"The MTA-STS DNS record couldn't be retrieved: {e}")
        result.valid = False
        return result

    result.record = query_result["record"]
    result.warnings.extend(query_result["warnings"])

    try:
        parsed_record = checkdmarc.mta_sts.parse_mta_sts_record(query_result["record"])
        result.warnings.extend(parsed_record["warnings"])
    except checkdmarc.mta_sts.MTASTSError as e:
        result.errors.append(f"The MTA-STS DNS record is invalid: {e}")
        result.valid = False
        return result

    policy_host = f"mta-sts.{domain}"
    resolved = _resolve_policy_host(policy_host, nameservers=nameservers, timeout=timeout)
    if not resolved:
        result.errors.append(
            f"The MTA-STS DNS record exists, but {policy_host} doesn't resolve, so sending servers can't "
            "download the MTA-STS policy."
        )
        result.valid = False
        return result

    ip, _ = resolved
    if ssl_check.is_private_ip(ip, exempt_cidrs):
        result.errors.append("IP is private, cannot scan")
        result.valid = False
        return result

    try:
        policy_text, download_warnings = download_policy(policy_host, ip, timeout=timeout)
    except PolicyDownloadError as e:
        result.errors.append(str(e))
        result.valid = False
        return result

    result.policy = policy_text
    result.warnings.extend(download_warnings)

    try:
        parsed_policy = checkdmarc.mta_sts.parse_mta_sts_policy(policy_text)
    except checkdmarc.mta_sts.MTASTSError as e:
        result.errors.append(f"The MTA-STS policy is invalid: {e}")
        result.valid = False
        return result

    result.warnings.extend(parsed_policy["warnings"])
    policy = parsed_policy["policy"]
    result.mode = policy["mode"]

    if policy["mode"] == "none":
        result.warnings.append(
            "The MTA-STS policy mode is 'none', which tells sending servers to stop applying the policy, "
            "so MTA-STS doesn't protect your incoming mail."
        )
        result.valid = len(result.errors) == 0
        return result

    if policy["mode"] == "testing":
        result.warnings.append(
            "The MTA-STS policy is in 'testing' mode: sending servers still deliver mail when the connection "
            "isn't secure, so MTA-STS doesn't protect your incoming mail yet. Switch the mode to 'enforce' "
            "once you have verified that all your MX servers are listed in the policy and have valid certificates."
        )

    if policy["max_age"] < MIN_RECOMMENDED_MAX_AGE:
        result.warnings.append(
            f"The MTA-STS policy max_age is {policy['max_age']} seconds. RFC 8461 recommends a value in the range "
            "of weeks or more, because sending servers protect your mail only while they keep the policy cached."
        )

    # In 'enforce' mode the problems below make sending servers refuse to deliver mail. In 'testing'
    # mode the mail is still delivered, so we report them as warnings.
    problems = result.errors if policy["mode"] == "enforce" else result.warnings

    for mx in mx_hosts:
        if not checkdmarc.mta_sts.mx_in_mta_sts_patterns(mx, policy["mx"]):
            problems.append(
                f"The MX server {mx} is not listed in the MTA-STS policy, so sending servers that support "
                "MTA-STS will refuse to deliver mail to it."
            )

    if ssl_result:
        for item in ssl_result.results:
            # Mail between servers is delivered on port 25, so this is the port that matters for MTA-STS.
            if item.port == 25 and item.warning and item.mx in mx_hosts:
                problems.append(
                    f"The certificate of the MX server {item.mx} is not valid, so sending servers that support "
                    "MTA-STS will refuse to deliver mail to it."
                )

    result.valid = len(result.errors) == 0
    return result
