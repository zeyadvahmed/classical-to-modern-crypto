"""HOTP with the pyotp library: a one-time password from a secret and a counter.

HOTP(K, C) = Truncate( HMAC-SHA-1(K, C) ) mod 10^6
"""
import pyotp


def generate_secret():
    """New shared secret in Base32 text."""
    return pyotp.random_base32()                       # K = random secret


def make_hotp(secret):
    """Check the secret and create the pyotp object."""
    if not secret.strip():
        raise ValueError("Generate a secret first")
    try:
        otp = pyotp.HOTP(secret.strip())
        otp.at(0)                                      # fails if not valid Base32
        return otp
    except (ValueError, TypeError):
        raise ValueError("Secret must be valid Base32 text")


def read_counter(counter):
    """Check the typed counter."""
    text = str(counter).strip()
    if not text.isdecimal() or int(text) >= 2 ** 63:   # 0 <= C < 2^63
        raise ValueError("Counter must be a whole number, 0 or more")
    return int(text)


def generate(secret, counter):
    """The 6-digit code for this counter."""
    return make_hotp(secret).at(read_counter(counter))     # code = HOTP(K, C)


def verify(secret, code, counter):
    """Return (ok, next_counter). The counter moves on success, so no reuse."""
    otp, counter = make_hotp(secret), read_counter(counter)
    code = code.strip()
    ok = code.isascii() and code.isdigit() and otp.verify(code, counter=counter)   # code == HOTP(K, C)
    return ok, counter + 1 if ok else counter          # C = C + 1 after success
