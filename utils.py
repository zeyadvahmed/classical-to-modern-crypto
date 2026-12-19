"""Small helpers used by the other files."""


def from_hex(text, name):
    """Turn hex text into bytes, with a clear error message."""
    try:
        return bytes.fromhex(text.strip())             # 2 hex characters = 1 byte
    except ValueError:
        raise ValueError(f"{name} must be hexadecimal (0-9, a-f)")


def xor(a, b):
    """XOR two byte strings."""
    return bytes(x ^ y for x, y in zip(a, b))          # c_i = a_i XOR b_i


def pad(data, block):
    """PKCS#7 padding: fill the last block."""
    n = block - len(data) % block                      # n = block - (length mod block)
    return data + bytes([n] * n)                       # add n bytes of value n


def unpad(data, block):
    """Remove PKCS#7 padding and check that it is valid."""
    n = data[-1] if data else 0                        # n = last byte
    if len(data) % block or not 1 <= n <= block or data[-n:] != bytes([n] * n):
        raise ValueError("Bad padding")
    return data[:-n]                                   # data without the last n bytes
