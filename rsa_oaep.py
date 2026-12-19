"""RSA-OAEP with the PyCryptodome library, plus a small example.

Keys:     n = p * q          phi(n) = (p - 1)(q - 1)
          gcd(e, phi) = 1    d = e^-1 mod phi
Encrypt:  C = M^e mod n      Decrypt:  M = C^d mod n
OAEP adds randomness to the message before the RSA operation.
"""
from math import gcd

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA

from utils import from_hex


def generate_keys(bits=2048):
    """Return (public_pem, private_pem)."""
    key = RSA.generate(bits)                           # n = p*q, e = 65537, d = e^-1
    return key.publickey().export_key().decode(), key.export_key().decode()


def load_key(pem, private):
    """Read a key from text and check it is the right kind."""
    name = "private" if private else "public"
    try:
        key = RSA.import_key(pem.strip())
    except (ValueError, IndexError, TypeError):
        raise ValueError(f"Invalid {name} key. Generate keys first.")
    if key.has_private() != private:
        raise ValueError(f"A {name} key is required here")
    return key


def encrypt_bytes(data, public_pem):
    """Encrypt a short byte string with the public key."""
    key = load_key(public_pem, private=False)
    limit = key.size_in_bytes() - 2 * SHA256.digest_size - 2    # max = k - 2*hLen - 2 = 190
    if len(data) > limit:
        raise ValueError(f"Too long for RSA-OAEP: {len(data)} bytes, limit is {limit}. "
                         "Use hybrid encryption.")
    return PKCS1_OAEP.new(key, hashAlgo=SHA256).encrypt(data)   # C = OAEP(M)^e mod n


def decrypt_bytes(data, private_pem):
    """Decrypt with the private key."""
    key = load_key(private_pem, private=True)
    try:
        return PKCS1_OAEP.new(key, hashAlgo=SHA256).decrypt(data)   # M = unOAEP(C^d mod n)
    except ValueError:
        raise ValueError("Decryption FAILED: wrong private key or damaged data")


def encrypt(plaintext, public_pem):
    """Encrypt text and return hex."""
    return encrypt_bytes(plaintext.encode(), public_pem).hex()  # C = E(public key, M)


def decrypt(ciphertext_hex, private_pem):
    """Decrypt hex and return text."""
    data = from_hex(ciphertext_hex, "Ciphertext")
    return decrypt_bytes(data, private_pem).decode()            # M = D(private key, C)


def is_prime(x):
    """Trial division, enough for small numbers."""
    return x > 1 and all(x % i for i in range(2, int(x ** 0.5) + 1))   # no divisor up to sqrt(x)


def small_example(p="61", q="53", e="17", m="65"):
    """RSA with tiny numbers, showing every step (not secure)."""
    try:
        p, q, e, m = (int(v) for v in (p, q, e, m))
    except ValueError:
        raise ValueError("p, q, e and m must be whole numbers")
    if max(p, q) > 100000 or not (is_prime(p) and is_prime(q)) or p == q:
        raise ValueError("p and q must be two different primes up to 100000")
    n = p * q                                          # n = p * q
    phi = (p - 1) * (q - 1)                            # Euler's totient
    if not (1 < e < phi) or gcd(e, phi) != 1:
        raise ValueError(f"e must satisfy 1 < e < {phi} and gcd(e, {phi}) = 1")
    if not 0 <= m < n:
        raise ValueError(f"Message number m must be between 0 and {n - 1}")
    d = pow(e, -1, phi)                                # e * d = 1 (mod phi)
    c = pow(m, e, n)                                   # c = m^e mod n
    back = pow(c, d, n)                                # m = c^d mod n
    return (f"n = p*q = {p}*{q} = {n}\n"
            f"phi(n) = (p-1)(q-1) = {phi}\n"
            f"public key (e, n) = ({e}, {n})\n"
            f"d = e^-1 mod phi = {d}   check: {e}*{d} mod {phi} = {e * d % phi}\n"
            f"encrypt: c = m^e mod n = {m}^{e} mod {n} = {c}\n"
            f"decrypt: m = c^d mod n = {c}^{d} mod {n} = {back}")
