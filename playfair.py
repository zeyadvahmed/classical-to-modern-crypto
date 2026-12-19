"""Playfair cipher, written from scratch. It encrypts two letters at a time.

Rules for text: only A-Z is kept, everything is upper case, J is written as I.
Padding: X goes between a double letter (Q if the letter is X), and at the end
if one letter is left over. These extra letters remain after decryption.
"""


def normalize(text):
    """Keep only English letters, upper case, with J replaced by I."""
    letters = ""
    for ch in text.upper():
        if "A" <= ch <= "Z":
            letters += "I" if ch == "J" else ch        # J -> I, so 25 letters fit in 5x5
    return letters


def build_square(key):
    """Fill a 5x5 square with the key letters first, then the rest of the alphabet."""
    key = normalize(key)
    if not key:
        raise ValueError("Playfair key must contain at least one letter")
    letters = ""
    for ch in key + "ABCDEFGHIKLMNOPQRSTUVWXYZ":
        if ch not in letters:                          # square = unique(key + alphabet)
            letters += ch
    return letters                                     # position p is row p//5, column p%5


def make_pairs(text):
    """Split the message into pairs, adding filler letters where needed."""
    text = normalize(text)
    if not text:
        raise ValueError("Message must contain at least one letter")
    pairs = []
    i = 0
    while i < len(text):
        a = text[i]
        if i + 1 < len(text) and text[i + 1] != a:
            pairs.append(a + text[i + 1])              # pair = two different letters
            i += 2
        else:
            pairs.append(a + ("Q" if a == "X" else "X"))   # pair = letter + filler
            i += 1
    return pairs


def process_pair(a, b, square, step):
    """Change one pair. step = +1 to encrypt, -1 to decrypt."""
    row_a, col_a = divmod(square.index(a), 5)          # row = position // 5
    row_b, col_b = divmod(square.index(b), 5)          # col = position % 5
    if row_a == row_b:                                 # same row:    col' = (col + step) mod 5
        col_a, col_b = (col_a + step) % 5, (col_b + step) % 5
    elif col_a == col_b:                               # same column: row' = (row + step) mod 5
        row_a, row_b = (row_a + step) % 5, (row_b + step) % 5
    else:                                              # rectangle:   swap the two columns
        col_a, col_b = col_b, col_a
    return square[5 * row_a + col_a] + square[5 * row_b + col_b]   # position = 5*row + col


def encrypt(plaintext, key):
    """Encrypt the message pair by pair."""
    square = build_square(key)
    return "".join(process_pair(a, b, square, +1) for a, b in make_pairs(plaintext))   # C = E(pair)


def decrypt(ciphertext, key):
    """Decrypt the message pair by pair."""
    text = normalize(ciphertext)
    if not text or len(text) % 2:
        raise ValueError("Playfair ciphertext must have an even number of letters")
    square = build_square(key)
    result = ""
    for i in range(0, len(text), 2):
        if text[i] == text[i + 1]:
            raise ValueError("Invalid Playfair ciphertext: a pair has two equal letters")
        result += process_pair(text[i], text[i + 1], square, -1)       # P = D(pair)
    return result
