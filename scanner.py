import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests


class ScanError(ValueError):
    pass


def normalise_url(value):
    value = (value or "").strip()
    if not value:
        raise ScanError("Enter a website URL.")
    if "://" not in value:
        value = "https://" + value
    parts = urlsplit(value)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ScanError("Only valid HTTP or HTTPS website URLs are accepted.")
    if parts.username or parts.password:
        raise ScanError("URLs containing usernames or passwords are not allowed.")
    try:
        port = parts.port
    except ValueError as exc:
        raise ScanError("The URL contains an invalid port.") from exc
    host = parts.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    netloc = f"[{host}]" if ":" in host else host
    if port and port not in (80 if parts.scheme == "http" else 443,):
        netloc += f":{port}"
    return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, ""))


def validate_target_url(url, expected_host=None, allow_private=False):
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    if expected_host and host != expected_host.lower().rstrip("."):
        raise ScanError("A redirect left the permitted target hostname and was stopped.")
    if not host or host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        if not allow_private:
            raise ScanError("Local and internal network targets are blocked by default. For your own local test site, enable ALLOW_PRIVATE_TARGETS in .env.")
    try:
        records = socket.getaddrinfo(host, parts.port or (443 if parts.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScanError("The target hostname could not be resolved.") from exc
    if not records:
        raise ScanError("The target hostname did not resolve to an address.")
    for record in records:
        ip = ipaddress.ip_address(record[4][0].split("%", 1)[0])
        if not allow_private and (not ip.is_global or ip.is_multicast):
            raise ScanError("The target resolves to a private or reserved network address and was blocked.")
    return host


def _tls_info(response):
    info = {"tls_version": None, "certificate_subject": None, "certificate_expiry": None, "https_available": False}
    if not response.url.lower().startswith("https://"):
        return info
    info["https_available"] = True
    try:
        raw = response.raw
        connection = getattr(raw, "_connection", None)
        sock = getattr(connection, "sock", None)
        if sock is None:
            # urllib3 may detach the socket from _connection while the streamed
            # response still owns it through the underlying buffered file.
            response_file = getattr(raw, "_fp", None)
            buffered_file = getattr(response_file, "fp", None)
            raw_socket = getattr(buffered_file, "raw", None)
            sock = getattr(raw_socket, "_sock", None)
        if sock:
            info["tls_version"] = sock.version()
            cert = sock.getpeercert()
            subject = cert.get("subject", ())
            info["certificate_subject"] = ", ".join("=".join(pair) for group in subject for pair in group)
            info["certificate_expiry"] = cert.get("notAfter")
    except (AttributeError, OSError, ValueError):
        pass
    return info


def assess_url(url, expected_host, max_redirects=5, timeout=8, allow_private=False, local_ca_cert=None):
    current = normalise_url(url)
    chain, request_count = [], 0
    initial_scheme = urlsplit(current).scheme
    final = None
    session = requests.Session()
    session.trust_env = False
    session.headers.update({"User-Agent": "FYP2-Passive-Configuration-Assessment/1.0 (educational project)"})
    tls = {}
    try:
        while request_count < max_redirects + 1:
            host = validate_target_url(current, expected_host=expected_host, allow_private=allow_private)
            request_count += 1
            verify = True
            if local_ca_cert and host in {"127.0.0.1", "::1", "localhost"}:
                ca_path = Path(local_ca_cert)
                if not ca_path.is_file():
                    raise ScanError("The local demo CA certificate was not found. Check LOCAL_DEMO_CA_CERT in .env.")
                verify = str(ca_path)
            response = session.get(current, allow_redirects=False, stream=True, timeout=timeout,
                                  headers={"Accept": "*/*"}, verify=verify)
            if urlsplit(current).scheme == "https":
                tls = _tls_info(response)
            chain.append(f"{response.status_code} {response.url}")
            final = response
            location = response.headers.get("Location")
            if response.is_redirect and location:
                response.close()
                if request_count > max_redirects:
                    raise ScanError("The target exceeded the five-redirect limit.")
                current = normalise_url(urljoin(current, location))
                continue
            break
        headers = {key.lower(): value for key, value in final.headers.items()}
        initial_was_http = initial_scheme == "http"
        https_enforced = bool(initial_was_http and urlsplit(final.url).scheme == "https") if initial_was_http else None
        findings = _header_findings(headers)
        if tls.get("https_available"):
            findings.append({"key": "https_available", "title": "HTTPS availability", "passed": True, "observed": tls.get("tls_version") or "HTTPS connection established"})
        if initial_was_http:
            findings.append({"key": "https_redirect", "title": "HTTP to HTTPS redirect", "passed": https_enforced, "observed": final.url})
        if initial_scheme == "https":
            downgraded = urlsplit(final.url).scheme == "http"
            findings.append({"key": "https_downgrade", "title": "HTTPS redirect security",
                             "passed": not downgraded, "observed": final.url,
                             "explanation": "The observed redirect path ended at an unencrypted HTTP URL." if downgraded else "The HTTPS request did not redirect to an unencrypted HTTP URL."})
        if tls.get("https_available"):
            expiry = tls.get("certificate_expiry")
            valid_date = False
            if expiry:
                try:
                    valid_date = datetime.strptime(expiry, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc) > datetime.now(timezone.utc)
                except ValueError:
                    pass
            findings.append({"key": "certificate_expiry", "title": "TLS certificate expiry", "passed": valid_date, "observed": expiry or "Certificate details unavailable"})
        result = {"url": normalise_url(url), "status_code": final.status_code, "https_enforced": https_enforced,
                  "request_count": request_count, "redirect_chain": chain, "findings": findings,
                  "https_available": tls.get("https_available"), "tls_version": tls.get("tls_version"),
                  "certificate_subject": tls.get("certificate_subject"), "certificate_expiry": tls.get("certificate_expiry")}
        return result
    except requests.exceptions.SSLError as exc:
        https_was_attempted = urlsplit(current).scheme == "https" or initial_scheme == "https"
        if not https_was_attempted:
            raise ScanError("The HTTPS connection or certificate validation failed. The system does not bypass certificate checks.") from exc
        if final is not None:
            final.close()
        failure_findings = [
            {"key": "https_available", "title": "HTTPS availability", "passed": False, "observed": "HTTPS connection or certificate validation failed"},
            {"key": "certificate_expiry", "title": "TLS certificate expiry", "passed": False, "observed": "Certificate validation failed; expiry details unavailable"},
        ]
        if initial_scheme == "http":
            failure_findings.append({"key": "https_redirect", "title": "HTTP to HTTPS redirect", "passed": urlsplit(current).scheme == "https", "observed": current})
        if initial_scheme == "https" and final is not None and urlsplit(final.url).scheme == "http":
            failure_findings.append({"key": "https_downgrade", "title": "HTTPS redirect downgrade", "passed": False, "observed": final.url})
        return {"url": normalise_url(url), "status_code": final.status_code if final is not None else None,
                "https_enforced": (urlsplit(current).scheme == "https") if initial_scheme == "http" else None,
                "request_count": request_count, "redirect_chain": chain, "findings": failure_findings,
                "https_available": False, "tls_version": None, "certificate_subject": None, "certificate_expiry": None}
    except requests.exceptions.Timeout as exc:
        raise ScanError("The target did not respond within the 8-second request timeout.") from exc
    except requests.exceptions.RequestException as exc:
        raise ScanError("The target could not be reached with a standard HTTP request.") from exc
    finally:
        if final is not None:
            final.close()
        session.close()


def _header_findings(headers):
    rules = [
        ("strict-transport-security", "HSTS", "HSTS tells browsers to use HTTPS for future visits.", "Configure Strict-Transport-Security after confirming the site and all relevant subdomains work over HTTPS."),
        ("content-security-policy", "Content Security Policy", "CSP limits the sources from which a browser may load content.", "Define a Content-Security-Policy that fits the site, then test it in report-only mode before enforcement."),
        ("x-frame-options", "Clickjacking protection", "X-Frame-Options helps prevent the page from being embedded in frames.", "Set X-Frame-Options to DENY or SAMEORIGIN, or use the frame-ancestors directive in CSP."),
        ("x-content-type-options", "MIME type protection", "This header prevents browsers from guessing a response content type.", "Set X-Content-Type-Options: nosniff."),
        ("referrer-policy", "Referrer policy", "This header controls how much referrer information is sent to other sites.", "Set a policy such as strict-origin-when-cross-origin, based on the site's needs."),
        ("permissions-policy", "Permissions policy", "This header lets a site restrict selected browser capabilities.", "Set a Permissions-Policy that disables browser features the site does not use."),
    ]
    return [{"key": key, "title": title, "passed": key in headers and bool(headers[key].strip()), "observed": headers.get(key, "").strip() or "Not present", "explanation": explanation, "recommendation": recommendation}
            for key, title, explanation, recommendation in rules]
