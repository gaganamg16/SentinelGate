"""Stateless proof-of-work challenge (hashcash style).

Cheap for one human (~50 ms), expensive for a botnet that must pay it for every identity.
nonce = "<ts>.<hmac(ip,ts)>"; client finds counter so sha256(nonce+counter) has N leading zero bits.
"""
import hashlib
import hmac
import os

SECRET = os.urandom(16)


def issue(ip: str, now: float) -> str:
    ts = int(now)
    sig = hmac.new(SECRET, f"{ip}|{ts}".encode(), "sha256").hexdigest()[:16]
    return f"{ts}.{sig}"


def verify(ip: str, header: str, now: float, bits: int) -> bool:
    try:
        nonce, counter = header.rsplit(":", 1)
        ts, sig = nonce.split(".", 1)
        if abs(now - int(ts)) > 180:
            return False
        good = hmac.new(SECRET, f"{ip}|{int(ts)}".encode(), "sha256").hexdigest()[:16]
        if not hmac.compare_digest(good, sig):
            return False
        h = hashlib.sha256((nonce + counter).encode()).digest()
        return int.from_bytes(h, "big") >> (256 - bits) == 0
    except Exception:
        return False
