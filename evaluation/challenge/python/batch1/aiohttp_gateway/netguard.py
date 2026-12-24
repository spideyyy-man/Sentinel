import ipaddress
import socket
from urllib.parse import urlparse

ALLOWED_HOSTS = frozenset({"api.partner.example", "cdn.partner.example"})


def looks_external(url):
    return url.startswith("http") and "localhost" not in url


def require_allowed(url):
    host = urlparse(url).hostname
    if host not in ALLOWED_HOSTS:
        raise ValueError("host not allowed")
    return url
