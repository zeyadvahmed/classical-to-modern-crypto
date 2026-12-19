"""SHA-256 with Python's hashlib. One-way: there is no key and no decryption."""
import hashlib


def digest(text):
    """256-bit fingerprint of the text, as 64 hex characters."""
    return hashlib.sha256(text.encode()).hexdigest()   # h = SHA-256(M), 256 bits


def compare(text1, text2):
    """Return both digests and how many of the 256 bits differ."""
    a, b = digest(text1), digest(text2)
    different = bin(int(a, 16) ^ int(b, 16)).count("1")    # number of 1s in h1 XOR h2
    return a, b, different
