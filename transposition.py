"""Columnar transposition, written from scratch. Letters move, they do not change.

Write the message in rows under the key word, then read the columns in the
alphabetical order of the key letters. No padding is used.
"""


def column_order(key):
    """Order in which the columns are read."""
    key = key.strip().upper()
    if len(key) < 2:
        raise ValueError("Key must be a word of at least 2 characters")
    return sorted(range(len(key)), key=lambda i: (key[i], i))   # sort columns by (letter, position)


def encrypt(plaintext, key):
    """Read the columns one after another."""
    order = column_order(key)
    n = len(order)                                     # n = number of columns
    result = ""
    for col in order:
        result += plaintext[col::n]                    # column = P[col], P[col+n], P[col+2n], ...
    return result                                      # C = columns joined in key order


def decrypt(ciphertext, key):
    """Put every column back in its place."""
    order = column_order(key)
    n = len(order)
    result = [""] * len(ciphertext)
    start = 0
    for col in order:
        length = len(range(col, len(ciphertext), n))   # length of this column
        result[col::n] = ciphertext[start:start + length]      # P[col + i*n] = C[start + i]
        start += length
    return "".join(result)
