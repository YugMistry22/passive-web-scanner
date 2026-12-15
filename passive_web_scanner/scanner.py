"""Bounded GET requests with explicit redirect scope and verified TLS."""

import http.client
import ipaddress
import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

from .checks import analyze
from .models import Report, Response

REDIRECTS = {301, 302, 303, 307, 308}
USER_AGENT = "PassiveWebScanner/0.1 (+educational-response-review)"


def normalize_host(host: str) -> str:
    host = host.rstrip(".").lower()
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        host = host.encode("idna").decode("ascii")
        if not host or len(host) > 253 or not re.fullmatch(r"[a-z0-9.-]+", host):
            raise ValueError("Invalid hostname.")
        if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
               for label in host.split(".")):
            raise ValueError("Invalid hostname.")
        return host


def normalize_url(url: str) -> str:
    if any(ord(char) < 32 or ord(char) == 127 for char in url) or "\\" in url:
        raise ValueError("URLs cannot contain control characters or backslashes.")
    parts = urlsplit(url.strip())
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        raise ValueError("Use a full http:// or https:// URL.")
    if parts.username is not None or parts.password is not None:
        raise ValueError("Credentials in URLs are not supported.")
    host = normalize_host(parts.hostname)
    port = parts.port  # Access validates nonnumeric/out-of-range ports.
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")
    authority = f"[{host}]" if ":" in host else host
    if port is not None:
        authority += f":{port}"
    path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
    query = quote(parts.query, safe="/%?:@!$&'()*+,;=-._~")
    return urlunsplit((parts.scheme.lower(), authority, path, query, ""))


def fetch_response(url: str, timeout: float, context: ssl.SSLContext) -> Response:
    parts = urlsplit(url)
    if parts.scheme == "https":
        connection = http.client.HTTPSConnection(parts.hostname, parts.port,
                                                  timeout=timeout, context=context)
    else:
        connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=timeout)
    try:
        path = parts.path + (f"?{parts.query}" if parts.query else "")
        connection.request("GET", path, headers={
            "User-Agent": USER_AGENT, "Accept": "text/html, */*;q=0.5",
            "Connection": "close",
        })
        # Capture TLS metadata before a Connection: close response closes the socket.
        tls_version = connection.sock.version() if parts.scheme == "https" else None
        response = connection.getresponse()
        return Response(url, response.status, response.getheaders(), tls_version,
                        certificate_verified=parts.scheme == "https")
    finally:
        # Do not download the body, execute scripts, or carry cookies to another hop.
        connection.close()


def scan(url: str, *, timeout: float = 5.0, max_redirects: int = 5,
         allow_hosts: tuple[str, ...] = (), ca_file: str | None = None) -> Report:
    if not 0 < timeout <= 60:
        raise ValueError("Timeout must be greater than 0 and at most 60 seconds.")
    if not 0 <= max_redirects <= 10:
        raise ValueError("Redirect limit must be between 0 and 10.")
    url = normalize_url(url)
    allowed = {urlsplit(url).hostname, *(normalize_host(h) for h in allow_hosts)}
    context = ssl.create_default_context(cafile=ca_file)
    report = Report(url, datetime.now(timezone.utc).isoformat(timespec="seconds"))
    seen: set[str] = set()
    current = url
    for hop in range(max_redirects + 1):
        if current in seen:
            report.error = "Redirect loop detected."
            break
        seen.add(current)
        try:
            response = fetch_response(current, timeout, context)
        except ssl.SSLCertVerificationError:
            report.error = "TLS certificate verification failed; the connection was stopped."
            break
        except (OSError, http.client.HTTPException, ssl.SSLError, socket.timeout) as exc:
            report.error = f"Request failed ({type(exc).__name__}). Check the URL and connectivity."
            break
        report.responses.append(response)
        if response.status not in REDIRECTS:
            report.completed = True
            break
        location = response.value("Location")
        if not location:
            report.error = "Redirect response did not include a Location header."
            break
        try:
            destination = normalize_url(urljoin(current, location))
        except ValueError as exc:
            report.error = f"Invalid redirect: {exc}"
            break
        if urlsplit(destination).hostname not in allowed:
            report.error = ("Stopped before an out-of-scope redirect to "
                            f"{urlsplit(destination).hostname}. Add --allow-host only if authorized.")
            break
        if urlsplit(current).scheme == "https" and urlsplit(destination).scheme == "http":
            report.error = "Stopped before an HTTPS-to-HTTP downgrade redirect."
            break
        if hop == max_redirects:
            report.error = "Redirect limit reached."
            break
        current = destination
    report.findings = analyze(report.responses, report.completed)
    return report
