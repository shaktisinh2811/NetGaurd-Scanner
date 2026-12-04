"""Pure-Python RFC 6238 TOTP two-factor authentication helpers."""

import base64
import hashlib
import hmac
import os
import struct
import time
from urllib.parse import quote


def generate_totp_secret(num_bytes: int = 20) -> str:
    """Return a clean Base32-encoded TOTP secret key (without padding)."""
    return base64.b32encode(os.urandom(num_bytes)).decode("ascii").rstrip("=")


def totp_code(secret: str, for_time: int | None = None, interval: int = 30, digits: int = 6) -> str:
    """Compute a 6-digit TOTP code for the given Base32 secret and Unix timestamp."""
    clean = (secret or "").strip().replace(" ", "").upper()
    pad_len = (-len(clean)) % 8
    key = base64.b32decode(clean + ("=" * pad_len), casefold=True)
    ts = int(time.time()) if for_time is None else int(for_time)
    counter = ts // interval
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code_int).zfill(digits)


def verify_totp(secret: str, candidate: str, window: int = 1, interval: int = 30) -> bool:
    """Verify a 6-digit TOTP code within +/- window intervals using constant-time comparison."""
    code = "".join(ch for ch in str(candidate or "") if ch.isdigit())
    if len(code) != 6 or not secret:
        return False
    now_ts = int(time.time())
    try:
        for step in range(-window, window + 1):
            expected = totp_code(secret, for_time=now_ts + (step * interval), interval=interval)
            if hmac.compare_digest(code, expected):
                return True
    except (ValueError, TypeError):
        return False
    return False


def build_otpauth_uri(account_name: str, secret: str, issuer: str = "NetGuard") -> str:
    """Build standard otpauth:// URI compatible with Google/Microsoft Authenticator."""
    label = f"{quote(issuer)}:{quote(account_name)}"
    return f"otpauth://totp/{label}?secret={quote(secret)}&issuer={quote(issuer)}&digits=6&period=30"
