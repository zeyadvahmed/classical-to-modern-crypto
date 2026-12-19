"""Hybrid encryption with the PyCryptodome library.

AES-GCM (fast) encrypts the data. RSA-OAEP protects the small AES key.
Send:    C = AES_GCM(K, data)      W = RSA_OAEP(public key, K)
Receive: K = RSA_OAEP^-1(private key, W)      data = AES_GCM^-1(K, C)
"""
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

import rsa_oaep
from utils import from_hex


def encrypt(plaintext, public_pem):
    """Encrypt any length of text for the owner of the public key."""
    session_key = get_random_bytes(32)                 # K = 256 random bits
    cipher = AES.new(session_key, AES.MODE_GCM, nonce=get_random_bytes(12))
    ct, tag = cipher.encrypt_and_digest(plaintext.encode())      # (C, T) = AES_GCM(K, nonce, P)
    wrapped = rsa_oaep.encrypt_bytes(session_key, public_pem)    # W = RSA_OAEP(public, K)
    return {"wrapped_key": wrapped.hex(), "nonce": cipher.nonce.hex(),
            "ciphertext": ct.hex(), "tag": tag.hex()}


def decrypt(package, private_pem):
    """Recover the AES key with the private key, then decrypt the data."""
    wrapped = from_hex(package["wrapped_key"], "Wrapped key")
    nonce = from_hex(package["nonce"], "Nonce")
    ct = from_hex(package["ciphertext"], "Ciphertext")
    tag = from_hex(package["tag"], "Tag")
    if len(nonce) != 12 or len(tag) != 16:
        raise ValueError("Nonce must be 12 bytes and tag 16 bytes")
    session_key = rsa_oaep.decrypt_bytes(wrapped, private_pem)   # K = RSA_OAEP^-1(private, W)
    try:
        cipher = AES.new(session_key, AES.MODE_GCM, nonce=nonce)
        return cipher.decrypt_and_verify(ct, tag).decode()       # P, only if the tag matches
    except ValueError:
        raise ValueError("Decryption FAILED: data was modified")
