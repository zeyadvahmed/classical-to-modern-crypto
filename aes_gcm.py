"""AES-GCM, written from scratch.

AES: 128-bit block; key 128/192/256 bits -> 10/12/14 rounds.
The 16 bytes form a 4x4 "state", stored column by column.
GCM: counter mode for secrecy  +  a tag that detects any change.
"""
import secrets

from csprng import random_bytes
from utils import from_hex, xor

# AES substitution box (FIPS 197): S(x) = affine(x^-1 in GF(2^8))
SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76"
    "ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115"
    "04c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f84"
    "53d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa8"
    "51a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d1973"
    "60814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479"
    "e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a"
    "703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df"
    "8ca1890dbfe6426841992d0fb054bb16"
)


def xtime(a):
    """Multiply a byte by 2 in GF(2^8)."""
    return ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF     # 2a mod (x^8 + x^4 + x^3 + x + 1)


def expand_key(key):
    """Make one 16-byte round key for every round (plus the first one)."""
    nk = len(key) // 4                                       # Nk = 4, 6 or 8 words
    rounds = nk + 6                                          # Nr = Nk + 6
    words = [list(key[i:i + 4]) for i in range(0, len(key), 4)]
    rcon = 1
    for i in range(nk, 4 * (rounds + 1)):
        t = list(words[i - 1])
        if i % nk == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]             # t = SubWord(RotWord(t))
            t[0] ^= rcon                                     # t = t XOR Rcon
            rcon = xtime(rcon)                               # Rcon = 2 * Rcon
        elif nk == 8 and i % nk == 4:
            t = [SBOX[b] for b in t]                         # t = SubWord(t)
        words.append([a ^ b for a, b in zip(words[i - nk], t)])   # W[i] = W[i-Nk] XOR t
    return [sum(words[i:i + 4], []) for i in range(0, len(words), 4)]


def sub_bytes(state):
    """Replace every byte using the S-box."""
    return [SBOX[b] for b in state]                          # s' = S[s]


def shift_rows(state):
    """Rotate row r to the left by r positions."""
    return [state[(i + 4 * (i % 4)) % 16] for i in range(16)]   # s'[r][c] = s[r][(c + r) mod 4]


def mix_columns(state):
    """Mix the 4 bytes of every column together."""
    out = []
    for c in range(0, 16, 4):
        a0, a1, a2, a3 = state[c:c + 4]
        out += [xtime(a0) ^ xtime(a1) ^ a1 ^ a2 ^ a3,        # b0 = 2a0 + 3a1 +  a2 +  a3
                a0 ^ xtime(a1) ^ xtime(a2) ^ a2 ^ a3,        # b1 =  a0 + 2a1 + 3a2 +  a3
                a0 ^ a1 ^ xtime(a2) ^ xtime(a3) ^ a3,        # b2 =  a0 +  a1 + 2a2 + 3a3
                xtime(a0) ^ a0 ^ a1 ^ a2 ^ xtime(a3)]        # b3 = 3a0 +  a1 +  a2 + 2a3
    return out


def add_round_key(state, key):
    """XOR the state with the round key."""
    return [s ^ k for s, k in zip(state, key)]               # s' = s XOR K


def encrypt_block(block, keys):
    """Encrypt one 16-byte block with AES."""
    state = add_round_key(block, keys[0])
    for key in keys[1:-1]:                                   # main rounds
        state = add_round_key(mix_columns(shift_rows(sub_bytes(state))), key)
    return bytes(add_round_key(shift_rows(sub_bytes(state)), keys[-1]))   # last round: no MixColumns


def multiply(x, y):
    """Multiplication in GF(2^128), used by GCM."""
    z = 0
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= y                                           # z = z + y
        y = (y >> 1) ^ (0xE1 << 120 if y & 1 else 0)         # y = y * alpha (reduce if needed)
    return z                                                 # z = x * y


def ghash(h, data):
    """GCM's hash of the ciphertext."""
    y = 0
    for i in range(0, len(data), 16):
        block = data[i:i + 16].ljust(16, b"\0")
        y = multiply(y ^ int.from_bytes(block, "big"), h)    # Y_i = (Y_(i-1) XOR X_i) * H
    return y


def counter_mode(keys, nonce, data):
    """Encrypt and decrypt are the same operation."""
    out = b""
    for i in range(0, len(data), 16):
        counter = nonce + (i // 16 + 2).to_bytes(4, "big")   # CTR_i = nonce || (i + 2)
        out += xor(data[i:i + 16], encrypt_block(counter, keys))   # C_i = P_i XOR E(K, CTR_i)
    return out


def make_tag(keys, nonce, ct):
    """Authentication tag over the ciphertext."""
    h = int.from_bytes(encrypt_block(bytes(16), keys), "big")        # H = E(K, 0)
    data = ct + bytes(-len(ct) % 16) + bytes(8) + (len(ct) * 8).to_bytes(8, "big")
    mask = encrypt_block(nonce + b"\0\0\0\1", keys)                  # E(K, nonce || 1)
    return xor(ghash(h, data).to_bytes(16, "big"), mask)             # T = GHASH(H, C) XOR mask


def generate_key(bits=256):
    """Random AES key as hex text."""
    return random_bytes(bits // 8).hex()                     # bytes = bits / 8


def read_key(key_hex):
    """Check the typed key."""
    key = from_hex(key_hex, "AES key")
    if len(key) not in (16, 24, 32):                         # 128, 192 or 256 bits
        raise ValueError("AES key must be 16, 24 or 32 bytes (32, 48 or 64 hex characters)")
    return key


def encrypt(plaintext, key_hex):
    """Return (nonce_hex, ciphertext_hex, tag_hex)."""
    keys = expand_key(read_key(key_hex))
    nonce = random_bytes(12)                                 # new 96-bit nonce every time
    ct = counter_mode(keys, nonce, plaintext.encode())       # C = P XOR keystream
    return nonce.hex(), ct.hex(), make_tag(keys, nonce, ct).hex()


def decrypt(nonce_hex, ciphertext_hex, tag_hex, key_hex):
    """Check the tag first, then decrypt."""
    keys = expand_key(read_key(key_hex))
    nonce = from_hex(nonce_hex, "Nonce")
    ct = from_hex(ciphertext_hex, "Ciphertext")
    tag = from_hex(tag_hex, "Tag")
    if len(nonce) != 12 or len(tag) != 16:
        raise ValueError("Nonce must be 12 bytes and tag 16 bytes")
    if not secrets.compare_digest(tag, make_tag(keys, nonce, ct)):   # accept only if T == T'
        raise ValueError("Decryption FAILED: wrong key or data was modified")
    return counter_mode(keys, nonce, ct).decode()            # P = C XOR keystream
