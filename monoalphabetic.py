"""Monoalphabetic substitution, written from scratch.

The key is the alphabet in a mixed order. Example: if the key starts with
"QWE...", then A becomes Q, B becomes W and C becomes E.
Number of possible keys = 26!
"""
import secrets

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def generate_key():
    """Make a random key by shuffling the alphabet."""
    letters = list(ALPHABET)
    secrets.SystemRandom().shuffle(letters)            # key = random permutation of A..Z
    return "".join(letters)


def check_key(key):
    """A valid key has each of the 26 letters exactly once."""
    key = key.strip().upper()
    if sorted(key) != list(ALPHABET):                  # sorted(key) must equal A..Z
        raise ValueError("Key must contain each of the 26 letters exactly once")
    return key


def substitute(text, source, target):
    """Replace each letter of `source` with the letter at the same position in `target`."""
    result = ""
    for ch in text:
        if ch.upper() in source and ch.isascii():
            new = target[source.index(ch.upper())]     # new = target[position of old in source]
            result += new if ch.isupper() else new.lower()
        else:
            result += ch
    return result


def encrypt(plaintext, key):
    """Replace normal letters with key letters."""
    return substitute(plaintext, ALPHABET, check_key(key))     # C = key[P]


def decrypt(ciphertext, key):
    """Replace key letters with normal letters."""
    return substitute(ciphertext, check_key(key), ALPHABET)    # P = key^-1[C]
