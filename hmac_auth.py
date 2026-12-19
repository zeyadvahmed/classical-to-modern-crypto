"""HMAC-SHA-256 with Python's hmac module: integrity and authentication.

HMAC(K, m) = H( (K' XOR opad) || H( (K' XOR ipad) || m ) )
K' = key padded to 64 bytes, H = SHA-256, || = join
"""
import hashlib
import hmac
import secrets


def generate_key():
    """Random 256-bit key as hex text."""
    return secrets.token_hex(32)                       # 32 bytes = 256 bits


def create(message, key):
    """Make the tag for a message."""
    if not key:
        raise ValueError("HMAC key cannot be empty")
    return hmac.new(key.encode(), message.encode(), hashlib.sha256).hexdigest()   # tag = HMAC(K, m)


def verify(message, key, tag):
    """Recalculate the tag and compare in constant time."""
    expected = create(message, key)
    return hmac.compare_digest(expected.encode(), tag.strip().lower().encode())   # valid if tag' == tag
