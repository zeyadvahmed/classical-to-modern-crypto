"""DES, written from scratch (CBC mode). For education only: DES is broken.

Block = 64 bits, key = 56 bits (+8 parity bits), 16 Feistel rounds.
Round i:   L_i = R_(i-1)        R_i = L_(i-1) XOR f(R_(i-1), K_i)
Function:  f(R, K) = P( S( E(R) XOR K ) )
"""
from csprng import random_bytes
from utils import from_hex, pad, unpad, xor

# Initial permutation (64 bits)
IP = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
]
# Final permutation = inverse of IP
FP = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
]
# Expansion: 32 bits -> 48 bits
E = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
]
# Permutation after the S-boxes (32 bits)
P = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
]
# Key: 64 bits -> 56 bits
PC1 = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
]
# Key: 56 bits -> 48-bit round key
PC2 = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
]
# Left shifts of the key halves in each of the 16 rounds
SHIFTS = [
    1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1,
]
# 8 S-boxes: 4 rows x 16 columns, each value written as one hex digit
SBOXES = [
    ["e4d12fb83a6c5907", "0f74e2d1a6cb9538", "41e8d62bfc973a50", "fc8249175b3ea06d"],
    ["f18e6b34972dc05a", "3d47f28ec01a69b5", "0e7ba4d158c6932f", "d8a13f42b67c05e9"],
    ["a09e63f51dc7b428", "d709346a285ecbf1", "d6498f30b12c5ae7", "1ad069874fe3b52c"],
    ["7de3069a1285bc4f", "d8b56f03472c1ae9", "a690cb7df13e5284", "3f06a1d8945bc72e"],
    ["2c417ab6853fd0e9", "eb2c47d150fa3986", "421bad78f9c5630e", "b8c71e2d6f09a453"],
    ["c1af92680d34e75b", "af427c9561de0b38", "9ef528c3704a1db6", "432c95fabe17608d"],
    ["4b2ef08d3c975a61", "d0b7491ae35c2f86", "14bdc37eaf680592", "6bd814a7950fe23c"],
    ["d2846fb1a93e50c7", "1fd8a374c56b0e92", "7b419ce206adf358", "21e74a8dfc90356b"],
]


def permute(value, table, width):
    """Build a new number by picking bits of `value` (bit 1 is the leftmost)."""
    result = 0
    for position in table:
        result = (result << 1) | ((value >> (width - position)) & 1)   # out bit i = in bit table[i]
    return result


def round_keys(key):
    """Make the 16 round keys from the 8-byte key."""
    k = permute(int.from_bytes(key, "big"), PC1, 64)     # 56 bits = PC1(key)
    c, d = k >> 28, k & 0xFFFFFFF                        # C0 | D0, 28 bits each
    keys = []
    for s in SHIFTS:
        c = ((c << s) | (c >> (28 - s))) & 0xFFFFFFF     # C_i = C_(i-1) rotated left by s
        d = ((d << s) | (d >> (28 - s))) & 0xFFFFFFF     # D_i = D_(i-1) rotated left by s
        keys.append(permute((c << 28) | d, PC2, 56))     # K_i = PC2(C_i D_i)
    return keys


def substitute(x):
    """S-boxes: each group of 6 bits becomes 4 bits."""
    out = 0
    for i in range(8):
        six = (x >> (42 - 6 * i)) & 0x3F
        row = ((six >> 4) & 2) | (six & 1)               # row = first and last bit
        col = (six >> 1) & 0xF                           # column = middle 4 bits
        out = (out << 4) | int(SBOXES[i][row][col], 16)  # output = S_i[row][column]
    return out


def feistel(right, key):
    """The round function: expansion, XOR, substitution, permutation."""
    return permute(substitute(permute(right, E, 32) ^ key), P, 32)   # f = P(S(E(R) XOR K))


def process_block(block, keys):
    """Encrypt one 8-byte block (decrypts if the keys are reversed)."""
    x = permute(int.from_bytes(block, "big"), IP, 64)    # L0 R0 = IP(block)
    left, right = x >> 32, x & 0xFFFFFFFF
    for k in keys:
        left, right = right, left ^ feistel(right, k)    # L_i = R_(i-1), R_i = L_(i-1) XOR f
    return permute((right << 32) | left, FP, 64).to_bytes(8, "big")   # out = FP(R16 L16)


def generate_key():
    """Random 8-byte key as hex text."""
    return random_bytes(8).hex()                         # 8 bytes = 64 bits


def read_key(key_hex):
    """Check the typed key."""
    key = from_hex(key_hex, "DES key")
    if len(key) != 8:                                    # length must be 8 bytes
        raise ValueError("DES key must be 8 bytes (16 hex characters)")
    return key


def encrypt(plaintext, key_hex):
    """Return (iv_hex, ciphertext_hex)."""
    keys = round_keys(read_key(key_hex))
    data = pad(plaintext.encode(), 8)
    iv = previous = random_bytes(8)
    out = b""
    for i in range(0, len(data), 8):
        previous = process_block(xor(data[i:i + 8], previous), keys)   # C_i = E(P_i XOR C_(i-1)), C_0 = IV
        out += previous
    return iv.hex(), out.hex()


def decrypt(iv_hex, ciphertext_hex, key_hex):
    """Undo CBC mode using the round keys in reverse order."""
    keys = round_keys(read_key(key_hex))[::-1]           # K16, K15, ... K1
    previous = from_hex(iv_hex, "IV")
    data = from_hex(ciphertext_hex, "Ciphertext")
    if len(previous) != 8 or not data or len(data) % 8:
        raise ValueError("IV must be 8 bytes and ciphertext a multiple of 8 bytes")
    out = b""
    for i in range(0, len(data), 8):
        out += xor(process_block(data[i:i + 8], keys), previous)       # P_i = D(C_i) XOR C_(i-1)
        previous = data[i:i + 8]
    try:
        return unpad(out, 8).decode()
    except ValueError:
        raise ValueError("Decryption failed: wrong key or damaged data")
