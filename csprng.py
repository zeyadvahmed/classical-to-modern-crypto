"""Cryptographically Secure Pseudo-Random Number Generator (CSPRNG).

THE IDEA
  Keys, nonces, IVs and one-time-password secrets must be impossible to guess.
  If an attacker can guess the random numbers, even a strong cipher is broken.

RANDOM vs PSEUDO-RANDOM
  A computer program is deterministic: the same input gives the same output.
  A pseudo-random generator starts from a secret "seed" and stretches it into
  a long stream of numbers:      output = G(seed)

WHAT MAKES IT "CRYPTOGRAPHICALLY SECURE"
  1. Unpredictable: seeing earlier outputs does not help you guess the next one.
  2. Protected history: learning the state now should not reveal old outputs.
  3. Good seed: the seed comes from "entropy", unpredictable events that the
     operating system collects (for example hardware and timing noise).

WHAT WE USE
  Python's `secrets` module. It asks the operating system for secure random
  bytes, so we do not build or seed the generator ourselves.

WHY NOT THE `random` MODULE
  It uses the Mersenne Twister. It is good for games and simulations, but its
  future output can be calculated after observing enough earlier output.

HOW STRONG
  n random bytes have 2^(8n) possible values: 16 bytes = 2^128.
"""
import secrets
import string

CHARACTERS = string.ascii_letters + string.digits + "!@#$%^&*"


def whole_number(value, name):
    """Turn typed text into an integer."""
    try:
        return int(str(value).strip())
    except ValueError:
        raise ValueError(f"{name} must be a whole number")


def check_length(value):
    """Allow 1 to 1024 bytes or characters."""
    n = whole_number(value, "Length")
    if not 1 <= n <= 1024:                             # 1 <= n <= 1024
        raise ValueError("Length must be from 1 to 1024")
    return n


def random_bytes(n):
    """n secure random bytes. Used for the DES and AES keys, IVs and nonces."""
    return secrets.token_bytes(n)                      # 256^n = 2^(8n) possible results


def random_hex(length):
    """Random bytes shown as hex text."""
    return random_bytes(check_length(length)).hex()    # text length = 2n characters


def random_number(low, high):
    """Random whole number from low to high, every value equally likely.

    secrets.randbelow avoids "modulo bias" (taking random % range would make
    some numbers slightly more likely than others).
    """
    low, high = whole_number(low, "Minimum"), whole_number(high, "Maximum")
    if low > high:
        raise ValueError("Minimum must not be larger than maximum")
    return low + secrets.randbelow(high - low + 1)     # x = low + R, 0 <= R < (high - low + 1)


def random_password(length):
    """Pick each character independently and at random."""
    n = check_length(length)
    return "".join(secrets.choice(CHARACTERS) for _ in range(n))   # strength = n * log2(70) bits
