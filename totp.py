"""TOTP with the pyotp library: a one-time password that changes with time.

T = floor(unix_time / 30)          TOTP(K) = HOTP(K, T)
Both sides need the same secret and synchronised clocks.
"""
import time

import pyotp

STEP = 30  # seconds


def generate_secret():
    """New shared secret in Base32 text."""
    return pyotp.random_base32()                       # K = random secret


def make_totp(secret):
    """Check the secret and create the pyotp object."""
    if not secret.strip():
        raise ValueError("Generate a secret first")
    try:
        otp = pyotp.TOTP(secret.strip(), interval=STEP)
        otp.now()                                      # fails if not valid Base32
        return otp
    except (ValueError, TypeError):
        raise ValueError("Secret must be valid Base32 text")


def generate(secret, at_time=None):
    """The code for now (or for a given time)."""
    now = int(time.time() if at_time is None else at_time)
    return make_totp(secret).at(now)                   # code = HOTP(K, floor(now / 30))


def verify(secret, code, at_time=None):
    """Accept the previous, current or next time step (small clock drift)."""
    otp = make_totp(secret)
    code = code.strip()
    now = int(time.time() if at_time is None else at_time)
    return code.isascii() and code.isdigit() and otp.verify(code, for_time=now, valid_window=1)   # T-1, T, T+1


def seconds_left():
    """Time until the code changes."""
    return STEP - int(time.time()) % STEP              # 30 - (time mod 30)
