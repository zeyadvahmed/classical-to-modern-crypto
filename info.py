"""Short explanations shown on each screen of the web app."""

GROUPS = {
    "Classical ciphers": ["Caesar", "Monoalphabetic", "Playfair", "Transposition"],
    "Modern encryption": ["DES", "AES-GCM", "RSA-OAEP", "RSA small example", "Hybrid"],
    "Integrity and OTP": ["SHA-256", "HMAC", "HOTP", "TOTP"],
    "Extras": ["CSPRNG"],
}

# screen: (how it works, how to demonstrate it)
INFO = {
    "Caesar": ("Each letter moves k places in the alphabet. Decryption moves it back. "
               "There are only 25 useful keys, so trying them all is easy.",
               "Press Encrypt, then Decrypt."),
    "Monoalphabetic": ("The key is a shuffled alphabet. Each letter is always replaced by the same "
                       "letter, so letter frequencies still show through.",
                       "Press Random key, Encrypt, then Decrypt."),
    "Playfair": ("The keyword fills a 5 x 5 square (I and J share a cell). Letters are handled in "
                 "pairs: same row takes the letters to the right, same column takes the letters "
                 "below, otherwise the pair swaps columns.",
                 "Press Encrypt, then Decrypt. Spaces are removed and filler letters may remain."),
    "Transposition": ("The message is written in rows under a keyword. Columns are read in the "
                      "alphabetical order of the key letters.",
                      "Press Encrypt, then Decrypt."),
    "DES": ("64-bit blocks, a 56-bit key and 16 Feistel rounds. Each round expands half the block, "
            "XORs it with a round key, substitutes through S-boxes and permutes. CBC mode chains "
            "the blocks using a random IV.",
            "Press Random key, Encrypt, then Decrypt."),
    "AES-GCM": ("128-bit blocks with 128, 192 or 256-bit keys (10, 12 or 14 rounds). Rounds use "
                "SubBytes, ShiftRows, MixColumns and AddRoundKey. GCM adds a tag that detects changes.",
                "Press Random key, Encrypt, Decrypt. Then try the failure tests and Decrypt again."),
    "RSA-OAEP": ("The public key encrypts and the private key decrypts. OAEP adds randomness. With a "
                 "2048-bit key and SHA-256, one message can be at most 190 bytes.",
                 "Press Generate keys, Encrypt, Decrypt, then Try wrong key."),
    "RSA small example": ("n = p x q and phi = (p-1)(q-1). Choose e with gcd(e, phi) = 1, then "
                          "d = e^-1 mod phi. Encrypt with m^e mod n, decrypt with c^d mod n.",
                          "Press Calculate, then repeat the steps by hand."),
    "Hybrid": ("A new AES key encrypts the data with AES-GCM. RSA-OAEP encrypts only that AES key. "
               "This combines AES speed with RSA key exchange.",
               "Press Generate keys, Encrypt, Decrypt, then Try wrong key."),
    "SHA-256": ("Turns any input into a 256-bit digest. There is no key and no way to decrypt it, "
                "so hashing is not encryption.",
                "Change one letter in Text 2 and press Hash and compare."),
    "HMAC": ("A hash combined with a shared secret key. The receiver recalculates it to check that "
             "the message is unchanged and came from someone who has the key.",
             "Press Random key, Create HMAC, Verify. Then change the message and Verify again."),
    "HOTP": ("HMAC-SHA-1 of a counter, shortened to 6 digits. A successful login moves the counter "
             "forward, so a code cannot be reused.",
             "Press New secret, Generate, Verify, then Verify again."),
    "TOTP": ("Like HOTP, but the counter is the current time in 30-second steps. Both sides need the "
             "same secret and synchronized clocks. One step of drift is accepted.",
             "Press New secret, Generate, Verify. Then try the failure tests and Verify."),
    "CSPRNG": ("Keys and nonces must be unpredictable. Python's secrets module takes secure "
               "random bytes from the operating system. The comments in csprng.py explain the idea.",
               "Choose a length or a range, then press a button."),
}
