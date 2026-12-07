"""Lightweight client fingerprinting from header order + User-Agent.

Real browsers send headers in a characteristic order. A script that fakes a Chrome
User-Agent but sends headers in Python's order is spoofing. (In production you would
use TLS fingerprints such as JA3/JA4 - same idea, stronger signal.)
"""
import hashlib

CORE = ["host", "connection", "user-agent", "accept", "accept-encoding", "accept-language"]
CORE_SET = set(CORE)
EXPECTED = {
    "chrome":  ["host", "connection", "user-agent", "accept", "accept-encoding", "accept-language"],
    "firefox": ["host", "user-agent", "accept", "accept-language", "accept-encoding", "connection"],
    "safari":  ["host", "accept", "user-agent", "accept-language", "accept-encoding", "connection"],
}
SCRIPT_MARKERS = ("python", "curl", "go-http", "okhttp", "java/", "wget", "httpclient", "aiohttp", "bot", "scrapy")


def family(ua: str) -> str:
    u = (ua or "").lower()
    if not u or any(m in u for m in SCRIPT_MARKERS):
        return "script"
    if "firefox" in u:
        return "firefox"
    if "chrome" in u:
        return "chrome"
    if "safari" in u:
        return "safari"
    return "other"


def analyze(header_names, ua):
    """-> (fingerprint, ua_family, header_order_spoofed, automation_ua)"""
    core = [h for h in header_names if h in CORE_SET]
    fp = hashlib.sha1(",".join(core).encode()).hexdigest()[:8]
    fam = family(ua)
    spoof = fam in EXPECTED and core != EXPECTED[fam]
    return fp, fam, spoof, fam == "script"
