import socket
import ssl
import ipaddress
import requests
from urllib.parse import urlparse

HEADERS_TO_CHECK = {
    "Strict-Transport-Security": "HSTS",
    "Content-Security-Policy": "CSP",
    "X-Content-Type-Options": "Content Type Protection",
    "Referrer-Policy": "Referrer Policy",
    "Permissions-Policy": "Permissions Policy"
}

def check_public_host(host):
    try:
        addresses = socket.getaddrinfo(
            host, None, type=socket.SOCK_STREAM
        )
        if not addresses:
            return False

        for item in addresses:
            ip = ipaddress.ip_address(item[4][0])
            if not ip.is_global:
                return False

        return True
    except (OSError, ValueError):
        return False


def scan_website(url):
    parsed = urlparse(url)

    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Only valid HTTPS websites are supported.")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing credentials are not allowed.")

    host = parsed.hostname

    if not check_public_host(host):
        raise ValueError("Website must resolve to public IP addresses.")

    response = requests.get(
        url,
        timeout=10,
        allow_redirects=False,
        headers={"User-Agent": "VortexShop-Security-Checker/1.0"}
    )

    headers = response.headers

    results = {
        "website": url,
        "http_status": response.status_code,
        "https": True,
        "headers": {},
        "dns": "Resolved",
        "ssl": "Not checked"
    }

    for header, label in HEADERS_TO_CHECK.items():
        results["headers"][label] = bool(headers.get(header))

    try:
        context = ssl.create_default_context()

        with socket.create_connection((host, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=host) as secure:
                cert = secure.getpeercert()
                results["ssl"] = "Valid certificate" if cert else "No certificate data"

    except (OSError, ssl.SSLError):
        results["ssl"] = "Certificate check failed"

    passed = sum(results["headers"].values())

    # This is a simple header-presence indicator, not a security rating.
    results["header_score"] = round(
        passed / len(HEADERS_TO_CHECK) * 100
    )

    return results
