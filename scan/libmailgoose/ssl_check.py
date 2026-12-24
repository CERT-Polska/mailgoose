import dataclasses
import datetime
import enum
import ipaddress
import os
import smtplib
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import closing
from typing import Any, Dict, List, Optional, Tuple

import dns.exception
import dns.resolver


class PrivateIPError(Exception):
    pass


def is_private_ip(ip_str: str, exempt_cidrs: list[ipaddress.IPv4Network] = []) -> bool:
    if os.environ.get("MAILGOOSE_SKIP_PRIVATE_IP_ADDRESS_CHECK", "").strip().lower() == "true":
        return False

    try:
        addr = ipaddress.ip_address(ip_str)
        return (
            not addr.is_global
            or addr.is_loopback
            or addr.is_unspecified
            or addr.is_link_local
            or addr.is_reserved
            or addr.is_multicast
            or any(addr in cidr for cidr in exempt_cidrs if addr.version == cidr.version)
        )
    except ValueError:
        return True


class SSLEnum(enum.Enum):
    IMPLICIT = "Implicit TLS"
    STARTTLS = "STARTTLS"


@dataclasses.dataclass
class SSLMXScanResult:
    preference: Optional[int]
    mx: str
    port: Optional[int]
    error: Optional[str] = None
    warning: Optional[str] = None
    additional_info: Optional[str] = None


@dataclasses.dataclass
class SSLScanResult:
    valid: bool
    warnings: bool
    results: List[SSLMXScanResult]


class SSLInternalError(Exception):
    pass


class SSLCertificateError(Exception):
    pass


ssl_certificate_description = (
    "An SSL/TLS certificate encrypts communication between servers while verifying the server's identity. "
    "A website loading successfully in a browser does not guarantee that the mail server certificate is valid,  "
    "as web and mail services typically use separate certificates that are configured independently. "
    "Although a valid SSL/TLS certificate is not necessarily required for email delivery, "
    "it is considered a best practice for ensuring secure email communication."
)


def retrieve_MX_records(domain: str, nameservers: Optional[List[str]] = None) -> List[Tuple[Optional[int], str]]:
    resolver = dns.resolver.Resolver()
    if nameservers:
        resolver.nameservers = nameservers

    try:
        answers = resolver.resolve(domain, "MX")
        mx_records = sorted([(int(r.preference), r.exchange.to_text()) for r in answers])
        return [(r[0], r[1].rstrip(".")) for r in mx_records]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return []


def check_cert_name(cn: str, hostname: str) -> bool:
    if cn.startswith("*."):
        return hostname.endswith(cn[1:])
    return cn.lower() == hostname.lower()


def check_cert_hostnames(cert: Dict[str, Any], hostname: str) -> bool:
    main_CN = dict(x[0] for x in cert["subject"]).get("commonName", "")
    if check_cert_name(main_CN, hostname):
        return True

    alt_names = [x[1] for x in cert.get("subjectAltName", [])]
    for alt_name in alt_names:
        if check_cert_name(alt_name, hostname):
            return True
    raise SSLCertificateError(
        f"Certificate hostname mismatch: {hostname} doesn't match certificate names: {', '.join(sorted(set([main_CN] + alt_names)))}"
    )


def validate_tls_info(tls_sock: ssl.SSLSocket) -> None:
    cert = tls_sock.getpeercert()
    if cert and tls_sock.server_hostname:
        check_cert_hostnames(cert, tls_sock.server_hostname)
        expiry = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")  # type: ignore
        if expiry < datetime.datetime.now():
            raise SSLCertificateError("SSL certificate expired")


def test_ssl_tls(
    hostname: str,
    ip: str,
    port: int,
    ssl_type: SSLEnum,
    nameservers: Optional[List[str]],
    timeout: float,
    parked: bool,
    exempt_cidrs: list[ipaddress.IPv4Network],
    local_hostname: Optional[str] = None,
) -> Dict[str, Any]:
    # important - some servers rejects EHLO if reverse hostname is invalid (eg. poczta.onet.pl)
    result: Dict[str, Any] = {
        "port": port,
        "error": None,
        "warning": None,
    }

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_REQUIRED

    try:
        if is_private_ip(ip, exempt_cidrs):
            raise PrivateIPError()

        if ssl_type == SSLEnum.IMPLICIT:
            # Implicit TLS — wrap socket immediately
            with socket.create_connection((ip, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                    result["connected"] = True
                    result["tls"] = True
                    validate_tls_info(tls_sock)
                    with closing(
                        smtplib.SMTP(local_hostname=local_hostname or socket.getfqdn(), timeout=timeout)
                    ) as smtp:
                        smtp.sock = tls_sock
                        welcome_code, _ = smtp.getreply()
                        if welcome_code != 220:
                            raise SSLInternalError("No welcome banner received on implicit TLS connection")
                        ehlo_code, _ = smtp.ehlo()
                        if ehlo_code != 250:
                            raise SSLInternalError("No EHLO response received on implicit TLS connection")

                        starttls_code, _ = smtp.docmd("STARTTLS")
                        if starttls_code == 220:
                            raise SSLInternalError(
                                "Unexpected response to STARTTLS on implicit TLS connection (on implicit TLS connection, "
                                "the STARTTLS command should fail, as the connection is already encrypted, so the server "
                                "should respond with an error message)"
                            )
        else:
            # STARTTLS — connect plain, then upgrade
            with smtplib.SMTP(ip, port, timeout=timeout, local_hostname=local_hostname) as smtp:
                if smtp.sock is None:
                    raise ConnectionRefusedError
                smtp_ip = smtp.sock.getpeername()[0]
                if is_private_ip(smtp_ip, exempt_cidrs):
                    raise PrivateIPError()

                result["connected"] = True
                smtp.ehlo()
                ehlo_response = smtp.ehlo_resp.decode() if smtp.ehlo_resp else None
                if not ehlo_response:
                    raise SSLInternalError("No EHLO response received before STARTTLS")

                if smtp.has_extn("STARTTLS"):
                    smtp._host = hostname  # type: ignore
                    smtp.starttls(context=context)

                    smtp.ehlo()
                    ehlo_response = smtp.ehlo_resp.decode() if smtp.ehlo_resp else None
                    if not ehlo_response:
                        raise SSLInternalError("No EHLO response received after STARTTLS")

                    result["tls"] = True
                    tls_sock = smtp.sock  # type: ignore
                    validate_tls_info(tls_sock)
                else:
                    raise SSLInternalError(f"STARTTLS not supported on {hostname} MX server")

    except ssl.SSLCertVerificationError as e:
        result["connected"] = True
        verify_message = e.verify_message
        if "unable to get local issuer certificate" in verify_message:
            # this error needs to be more descriptive, as it doesn't tell the user what is wrong with the certificate
            verify_message = "unable to get local issuer certificate, possibly due to missing intermediate certificates or untrusted root CA in the certificate chain"
        result["warning"] = f"Certificate error: {verify_message}"
        result["additional_info"] = ssl_certificate_description
    except SSLCertificateError as e:
        result["warning"] = str(e)
        result["additional_info"] = ssl_certificate_description
    except ConnectionRefusedError:
        if not parked:
            # ECONNREFUSED is OK for parked domains
            result["error"] = "Connection refused"
    except PrivateIPError:
        result["error"] = "IP is private, cannot scan"
    except SSLInternalError as e:
        result["error"] = str(e)
    except TimeoutError:
        result["error"] = "Connection timed out"
    except smtplib.SMTPConnectError:
        # we ignore these as they are usually caused by the server not supporting SMTP or blocking scanner's IP address
        pass
    except Exception as e:
        result["error"] = str(e)

    return result


def validate_ssl(
    host: str,
    nameservers: Optional[List[str]],
    timeout: float,
    parked: bool,
    fallback_to_hostname: bool,
    exempt_cidrs: list[ipaddress.IPv4Network] = [],
    local_hostname: Optional[str] = None,
) -> Optional[SSLScanResult]:
    ports = {
        25: SSLEnum.STARTTLS,
        465: SSLEnum.IMPLICIT,
        587: SSLEnum.STARTTLS,
    }

    try:
        mx_records = retrieve_MX_records(host, nameservers=nameservers)
    except dns.exception.DNSException:
        return SSLScanResult(
            valid=False,
            warnings=False,
            results=[SSLMXScanResult(preference=None, mx=host, port=None, error="DNS resolution error")],
        )

    # RFC 7505 null MX set for preference 0, exchange ".", should not check SSL as there are no MX to check
    if len(mx_records) == 1 and mx_records[0][0] == 0 and mx_records[0][1] in [".", ""]:
        return None

    if not mx_records and fallback_to_hostname:
        mx_records = [(None, host)]

    if not mx_records:
        return SSLScanResult(
            valid=True,
            warnings=False,
            results=[],
        )

    results: List[SSLMXScanResult] = []

    def scan_mx(preference: Optional[int], port: int, ssl_type: SSLEnum, mx: str, ip: str) -> SSLMXScanResult:
        result_mx = test_ssl_tls(
            mx,
            ip,
            port,
            ssl_type,
            nameservers=nameservers,
            timeout=timeout,
            parked=parked,
            exempt_cidrs=exempt_cidrs,
            local_hostname=local_hostname,
        )
        return SSLMXScanResult(
            preference=preference,
            mx=mx,
            port=result_mx["port"],
            error=result_mx["error"],
            warning=result_mx["warning"],
            additional_info=result_mx.get("additional_info"),
        )

    results = []

    with ThreadPoolExecutor(max_workers=min(20, len(mx_records) * len(ports))) as executor:
        futures = []
        for preference, mx in mx_records:
            ip = None
            resolver = dns.resolver.Resolver()
            if nameservers:
                resolver.nameservers = nameservers
            try:
                answers = resolver.resolve(mx, "A")
                ip = answers[0].to_text()
            except Exception:
                try:
                    ip = socket.gethostbyname(mx)  # fallback
                except socket.gaierror:
                    results.append(
                        SSLMXScanResult(preference=preference, mx=mx, port=None, error="DNS resolution error")
                    )
                    continue

            if is_private_ip(ip, exempt_cidrs):
                results.append(
                    SSLMXScanResult(
                        preference=preference,
                        mx=mx,
                        port=None,
                        error="IP is private, cannot scan",
                    )
                )
                continue

            for port, ssl_type in ports.items():
                future = executor.submit(scan_mx, preference, port, ssl_type, mx, ip)
                futures.append(future)

        mx_has_working_port: set[str] = set()
        for result in sorted(
            [item.result() for item in as_completed(futures)],
            key=lambda item: (item.preference, item.mx, item.port),
        ):
            if result.mx in mx_has_working_port:
                # Most important port has SSL/TLS accepted
                # Issue happens with google/outlook - Port 25 is working normally, but for 465, 587 raises network unreachable OSError
                continue

            if result.error is None:
                mx_has_working_port.add(result.mx)

            results.append(result)

    return SSLScanResult(
        valid=all(item.error is None for item in results),
        warnings=not all(item.warning is None for item in results),
        results=results,
    )
