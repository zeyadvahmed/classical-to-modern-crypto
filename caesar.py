"""Caesar cipher, written from scratch.

Every letter moves k places in the alphabet (A=0, B=1, ... Z=25).
Spaces, digits and punctuation stay the same.
"""


def parse_key(key):
    """Turn the typed key into a shift from 0 to 25."""
    try:
        return int(str(key).strip()) % 26              # k = key mod 26
    except ValueError:
        raise ValueError("Caesar key must be a whole number, e.g. 3")


def shift(text, k):
    """Move every English letter k places, wrapping from Z back to A."""
    result = ""
    for ch in text:
        if "A" <= ch <= "Z":
            first = ord("A")
        elif "a" <= ch <= "z":
            first = ord("a")
        else:
            result += ch                               # not a letter: keep it
            continue
        result += chr((ord(ch) - first + k) % 26 + first)   # new = (old + k) mod 26
    return result


def encrypt(plaintext, key):
    """Encrypt by shifting forward."""
    return shift(plaintext, parse_key(key))            # C = (P + k) mod 26


def decrypt(ciphertext, key):
    """Decrypt by shifting backward."""
    return shift(ciphertext, -parse_key(key))          # P = (C - k) mod 26
