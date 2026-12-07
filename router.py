import ipaddress
import re
from urllib.parse import urlparse

SOCIAL_HOSTS = {
    "instagram.com", "www.instagram.com", "tiktok.com", "www.tiktok.com",
    "snapchat.com", "www.snapchat.com", "x.com", "www.x.com",
    "t.me", "youtube.com", "www.youtube.com"
}

def detect_input(text):
    value = (text or "").strip()
    if not value or len(value) > 2048 or any(ch.isspace() for ch in value):
        return "unknown", value
    try:
        ipaddress.ip_address(value)
        return "ip", value
    except ValueError:
        pass
    candidate = value if "://" in value else "https://" + value
    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host or "." not in host:
            return "unknown", value
        if parsed.scheme not in ("http", "https"):
            return "unknown", value
        if host in SOCIAL_HOSTS and parsed.path not in ("", "/"):
            return "profile", candidate
        if "://" in value or parsed.path not in ("", "/") or parsed.query:
            return "url", candidate
        return "domain", host
    except Exception:
        return "unknown", value
