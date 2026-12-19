"""Screens shared by main.py (desktop) and app.py (web): calls every algorithm."""
import aes_gcm
import caesar
import csprng
import des_cipher
import hmac_auth
import hotp
import hybrid
import monoalphabetic
import playfair
import rsa_oaep
import sha256_hash
import totp
import transposition



# Each action reads the fields (dict v), may update them, and returns output text.

def classical(module, warning):
    """Make the Encrypt and Decrypt buttons for one classical cipher.

    Purpose: Caesar, Monoalphabetic, Playfair and Transposition all have the same
             screen, so one function builds the buttons for any of them.
    Input:   module  - the cipher file (it must have encrypt() and decrypt())
             warning - one sentence about the cipher's weakness, shown after encrypting
    Output:  a list of (button label, action function) pairs
    """
    def enc(v):
        """Encrypt button of a classical cipher.

        Input:  v - dict of screen fields (plain, key, cipher, recovered)
        Output: text for the result box (ciphertext plus the weakness note)
        Effect: stores the ciphertext in v["cipher"] and clears v["recovered"]
        """
        v["cipher"] = module.encrypt(v["plain"], v["key"])  # call the cipher file
        v["recovered"] = ""
        return f"Ciphertext:\n{v['cipher']}\n\nWeakness: {warning}"

    def dec(v):
        """Decrypt button of a classical cipher.

        Input:  v - dict of screen fields
        Output: text for the result box (the recovered plaintext)
        Effect: stores the plaintext in v["recovered"]
        """
        v["recovered"] = module.decrypt(v["cipher"], v["key"])  # call the cipher file
        return f"Recovered plaintext:\n{v['recovered']}"

    return [("Encrypt", enc), ("Decrypt", dec)]         # (button label, function) pairs
def mono_key(v):
    """Random key button (Monoalphabetic).

    Purpose: make a new shuffled alphabet with the CSPRNG.
    Input:   v - dict of screen fields
    Effect:  v["key"] = a random permutation of A-Z
    """
    v["key"] = monoalphabetic.generate_key()
    return "New random key generated."


def flip_bit(hex_text):
    """Simulate an attacker who modifies the ciphertext.

    Equation: first byte = first byte XOR 00000001 (one bit flipped)
    Input:    hex_text - ciphertext in hexadecimal
    Output:   the same ciphertext with one bit changed (hexadecimal)
    Errors:   ValueError if the box is empty or is not hexadecimal
    """
    hex_text = hex_text.strip()                         # remove spaces and line breaks
    if not hex_text:
        raise ValueError("Encrypt something first")
    try:
        data = bytearray.fromhex(hex_text)              # hex text -> bytes (can be changed)
    except ValueError:
        raise ValueError("Ciphertext must be hexadecimal")
    data[0] ^= 1                                        # flip the lowest bit of the first byte
    return data.hex()


def des_key(v):
    """Random key button (DES).

    Input:  v - dict of screen fields
    Effect: v["key"] = a new random 8-byte DES key in hexadecimal
    """
    v["key"] = des_cipher.generate_key()
    return "New random DES key (test data only)."


def des_enc(v):
    """Encrypt button (DES, CBC mode).

    Input:  v - dict of screen fields (plain, key)
    Output: ciphertext, IV and a warning that DES is insecure
    Effect: stores the IV and the ciphertext in v
    """
    v["iv"], v["cipher"] = des_cipher.encrypt(v["plain"], v["key"])  # the library-free DES in des_cipher.py
    return (f"Ciphertext: {v['cipher']}\nIV: {v['iv']}\n\n"
            "DES is insecure: a 56-bit key can be brute-forced.")


def des_dec(v):
    """Decrypt button (DES, CBC mode).

    Input:  v - dict of screen fields (iv, cipher, key)
    Output: the recovered plaintext
    """
    return "Recovered plaintext:\n" + des_cipher.decrypt(v["iv"], v["cipher"], v["key"])


def aes_key(v):
    """Random key button (AES-GCM).

    Input:  v - dict of screen fields
    Effect: v["key"] = a new random 256-bit AES key
    """
    v["key"] = aes_gcm.generate_key(256)
    return "New random 256-bit AES key."


def aes_enc(v):
    """Encrypt button (AES-GCM).

    Input:  v - dict of screen fields (plain, key)
    Output: ciphertext, nonce and tag
    Effect: stores nonce, ciphertext and tag in v. A fresh nonce is made every time.
    """
    v["nonce"], v["cipher"], v["tag"] = aes_gcm.encrypt(v["plain"], v["key"])  # fresh random nonce inside
    return f"Ciphertext: {v['cipher']}\nNonce: {v['nonce']}\nTag: {v['tag']}"


def aes_dec(v):
    """Decrypt button (AES-GCM).

    Purpose: the tag is checked first. A wrong key or a changed ciphertext raises
             ValueError, which the screen shows as "Error: ...".
    Input:   v - dict of screen fields (nonce, cipher, tag, key)
    Output:  the recovered plaintext
    """
    return "Recovered plaintext:\n" + aes_gcm.decrypt(v["nonce"], v["cipher"], v["tag"], v["key"])


def aes_wrong_key(v):
    """Failure test: decrypt with a different random key.

    Expected result: an error (the tag does not match). If decryption works, the
    program prints "Unexpected" so the problem is visible.
    """
    aes_gcm.decrypt(v["nonce"], v["cipher"], v["tag"], aes_gcm.generate_key(256))  # a different key must fail
    return "Unexpected: wrong key accepted"


def aes_tamper(v):
    """Failure test: change one bit of the ciphertext.

    Effect: v["cipher"] is modified. Press Decrypt afterwards to see the tag check fail.
    """
    v["cipher"] = flip_bit(v["cipher"])                 # attacker modifies the data
    return "One bit of the ciphertext was changed. Now press Decrypt."


def rsa_keys(v):
    """Generate keys button (RSA, 2048 bits).

    Effect: v["public"] and v["private"] get a new key pair (kept in memory only).
    """
    v["public"], v["private"] = rsa_oaep.generate_keys()  # (public key, private key)
    return "2048-bit RSA key pair generated (kept in memory only)."


def rsa_enc(v):
    """Encrypt button (RSA-OAEP with SHA-256).

    Equation: C = OAEP(M)^e mod n  (done by the library)
    Input:    v - dict of screen fields (plain, public)
    Output:   the ciphertext in hexadecimal
    """
    v["cipher"] = rsa_oaep.encrypt(v["plain"], v["public"])
    return "Ciphertext:\n" + v["cipher"]


def rsa_dec(v):
    """Decrypt button (RSA-OAEP with SHA-256).

    Equation: M = unpad(C^d mod n)  (done by the library)
    Input:    v - dict of screen fields (cipher, private)
    Output:   the recovered plaintext
    """
    return "Recovered plaintext:\n" + rsa_oaep.decrypt(v["cipher"], v["private"])


def rsa_wrong(v):
    """Failure test: decrypt with the private key of a different pair.

    Expected result: an error, because only the matching private key can decrypt.
    """
    rsa_oaep.decrypt(v["cipher"], rsa_oaep.generate_keys()[1])  # [1] = the private key of a new pair
    return "Unexpected: wrong key accepted"


def rsa_small(v):
    """Small numeric RSA example done step by step.

    Input:  v - dict with p, q, e and m (small numbers)
    Output: n, phi, d, the ciphertext and the recovered message
    """
    return rsa_oaep.small_example(v["p"], v["q"], v["e"], v["m"])


def hybrid_enc(v):
    """Encrypt button (hybrid AES + RSA).

    Steps: 1) make a random AES key  2) encrypt the data with AES-GCM
           3) encrypt the AES key with the RSA public key (RSA-OAEP)
    Output: explanation of the steps, the wrapped key and the ciphertext
    """
    package = hybrid.encrypt(v["plain"], v["public"])   # wrapped key + nonce + ciphertext + tag
    v.update({"wrapped": package["wrapped_key"], "nonce": package["nonce"],
              "cipher": package["ciphertext"], "tag": package["tag"]})
    return ("1. Made a random AES-256 key\n2. Encrypted the data with AES-GCM\n"
            "3. Protected the AES key with RSA-OAEP\n\n"
            f"Wrapped key: {v['wrapped']}\n\nCiphertext: {v['cipher']}")


def _package(v):
    """Collect the four screen boxes into the dict that hybrid.decrypt() expects.

    Output: {"wrapped_key", "nonce", "ciphertext", "tag"}
    """
    return {"wrapped_key": v["wrapped"], "nonce": v["nonce"],
            "ciphertext": v["cipher"], "tag": v["tag"]}


def hybrid_dec(v):
    """Decrypt button (hybrid AES + RSA).

    Steps: the private key unwraps the AES key, then AES-GCM checks the tag and decrypts.
    Output: the recovered plaintext
    """
    return "Recovered plaintext:\n" + hybrid.decrypt(_package(v), v["private"])


def hybrid_wrong(v):
    """Failure test: unwrap the AES key with the wrong private key.

    Expected result: an error, because the AES key cannot be recovered.
    """
    hybrid.decrypt(_package(v), rsa_oaep.generate_keys()[1])  # wrong private key must fail
    return "Unexpected: wrong key accepted"


def sha_run(v):
    """Hash both texts and compare them (avalanche effect).

    Equation: digest = SHA-256(text), 256 bits
    Output:   both digests and how many of the 256 bits are different
    """
    a, b, bits = sha256_hash.compare(v["text1"], v["text2"])  # two digests and the number of different bits
    return f"SHA-256 (text 1):\n{a}\n\nSHA-256 (text 2):\n{b}\n\nDifferent bits: {bits} of 256"


def hmac_key(v):
    """Random key button (HMAC).

    Effect: v["key"] = a new random secret key from the CSPRNG.
    """
    v["key"] = hmac_auth.generate_key()
    return "New random HMAC key."


def hmac_create(v):
    """Create HMAC button.

    Equation: HMAC = H((K XOR opad) || H((K XOR ipad) || message))
    Effect:   stores the tag in v["tag"]
    """
    v["tag"] = hmac_auth.create(v["message"], v["key"])
    return "HMAC:\n" + v["tag"]


def hmac_verify(v):
    """Verify button (HMAC).

    Purpose: recompute the HMAC and compare it with the tag in constant time.
    Output:  VALID, or INVALID if the message, key or tag was changed
    """
    if hmac_auth.verify(v["message"], v["key"], v["tag"]):  # constant-time comparison
        return "VALID: message is authentic and unchanged."
    return "INVALID: the message, key or HMAC was changed."


def hotp_secret(v):
    """New secret button (HOTP).

    Effect: new random shared secret, counter back to 0, code cleared.
    """
    v["secret"], v["counter"], v["code"] = hotp.generate_secret(), "0", ""  # secret, counter 0, empty code
    return "New shared secret. Counter reset to 0."


def hotp_gen(v):
    """Generate button (HOTP).

    Equation: HOTP = Truncate(HMAC-SHA1(secret, counter)) mod 10^6
    Effect:   stores the 6-digit code in v["code"]
    """
    v["code"] = hotp.generate(v["secret"], v["counter"])
    return f"Code for counter {v['counter']}: {v['code']}"


def hotp_verify(v):
    """Verify button (HOTP).

    Purpose: a correct code is accepted once, then the counter moves forward,
             so the same code is rejected if it is used again (replay protection).
    """
    ok, next_counter = hotp.verify(v["secret"], v["code"], v["counter"])  # (accepted?, new counter)
    v["counter"] = str(next_counter)                    # remember the new counter
    return (f"VALID. Counter moved to {next_counter}." if ok
            else "INVALID code (wrong, or already used).")


def wrong_code(v):
    """Failure test (HOTP and TOTP): change the last digit of the code.

    Equation: last digit = (last digit + 1) mod 10
    Errors:   ValueError if there is no numeric code yet
    """
    code = v["code"].strip()
    if not (code.isascii() and code.isdigit()):         # only digits can be changed
        raise ValueError("Generate a code first")
    v["code"] = code[:-1] + str((int(code[-1]) + 1) % 10)  # last digit + 1 (mod 10)
    return "Last digit changed. Now press Verify."


def totp_secret(v):
    """New secret button (TOTP).

    Effect: new random shared secret, code cleared.
    """
    v["secret"], v["code"] = totp.generate_secret(), ""
    return "New shared secret (the server and the user both keep it)."


def totp_gen(v):
    """Generate button (TOTP).

    Equation: TOTP = HOTP(secret, floor(time / 30))
    Output:   the current code and the seconds left before it changes
    """
    v["code"] = totp.generate(v["secret"])
    return f"Current code: {v['code']}  (changes in {totp.seconds_left()} s)"


def totp_old(v):
    """Failure test: load the code from 90 seconds ago (expired).

    Expected result: Verify rejects it, because only the current 30-second step
    (plus one step of clock drift) is accepted.
    """
    import time
    v["code"] = totp.generate(v["secret"], time.time() - 90)  # pretend it is 90 s earlier
    return "Loaded the code from 90 seconds ago. Now press Verify."


def totp_verify(v):
    """Verify button (TOTP).

    Output: VALID for the current code, REJECTED for a wrong or expired one.
    """
    return ("VALID code." if totp.verify(v["secret"], v["code"])
            else "REJECTED: wrong or expired code.")


def rng_bytes(v):
    """Random bytes button (CSPRNG).

    Input:  v["length"] - number of bytes
    Output: the bytes in hexadecimal
    """
    return "Random bytes (hex):\n" + csprng.random_hex(v["length"])


def rng_number(v):
    """Random number button (CSPRNG).

    Equation: result is uniform in [low, high], with no modulo bias
    Output:   one random whole number
    """
    return f"Random number: {csprng.random_number(v['low'], v['high'])}"


def rng_password(v):
    """Random password button (CSPRNG).

    Input:  v["length"] - number of characters
    Output: a random password from letters, digits and symbols
    """
    return "Random password:\n" + csprng.random_password(v["length"])


# title -> (fields, buttons, default values). Fields ending in * are multi-line.
MESSAGE = "Attack at dawn"                              # default test message (not secret)
PAGES = {
    "Caesar": (["plain*", "key", "cipher*", "recovered*"],
               classical(caesar, "only 25 useful keys, so brute force is trivial."),
               {"plain": MESSAGE, "key": "3"}),
    "Monoalphabetic": (["plain*", "key", "cipher*", "recovered*"],
                       [("Random key", mono_key)] + classical(
                           monoalphabetic, "letter frequencies survive (frequency analysis)."),
                       {"plain": MESSAGE, "key": "QWERTYUIOPASDFGHJKLZXCVBNM"}),
    "Playfair": (["plain*", "key", "cipher*", "recovered*"],
                 classical(playfair, "letter-pair frequencies still leak information."),
                 {"plain": MESSAGE, "key": "MONARCHY"}),
    "Transposition": (["plain*", "key", "cipher*", "recovered*"],
                      classical(transposition, "letters are only moved, so anagramming can recover text."),
                      {"plain": MESSAGE, "key": "ZEBRA"}),
    "DES": (["plain*", "key", "iv", "cipher*"],
            [("Random key", des_key), ("Encrypt", des_enc), ("Decrypt", des_dec)],
            {"plain": MESSAGE}),
    "AES-GCM": (["plain*", "key", "nonce", "cipher*", "tag"],
                [("Random key", aes_key), ("Encrypt", aes_enc), ("Decrypt", aes_dec),
                 ("Try wrong key", aes_wrong_key), ("Tamper", aes_tamper)],
                {"plain": MESSAGE}),
    "RSA-OAEP": (["plain*", "public*", "private*", "cipher*"],
                 [("Generate keys", rsa_keys), ("Encrypt", rsa_enc), ("Decrypt", rsa_dec),
                  ("Try wrong key", rsa_wrong)],
                 {"plain": MESSAGE}),
    "RSA small example": (["p", "q", "e", "m"], [("Calculate", rsa_small)],
                          {"p": "61", "q": "53", "e": "17", "m": "65"}),
    "Hybrid": (["plain*", "public*", "private*", "wrapped*", "nonce", "cipher*", "tag"],
               [("Generate keys", rsa_keys), ("Encrypt", hybrid_enc), ("Decrypt", hybrid_dec),
                ("Try wrong key", hybrid_wrong)],
               {"plain": "A long message. " * 30}),
    "SHA-256": (["text1*", "text2*"], [("Hash and compare", sha_run)],
                {"text1": "Attack at dawn", "text2": "Attack at dawm"}),
    "HMAC": (["message*", "key", "tag"],
             [("Random key", hmac_key), ("Create HMAC", hmac_create), ("Verify", hmac_verify)],
             {"message": "Pay 100 EGP to Ali"}),
    "HOTP": (["secret", "counter", "code"],
             [("New secret", hotp_secret), ("Generate", hotp_gen), ("Verify", hotp_verify),
              ("Make invalid", wrong_code)],
             {"counter": "0"}),
    "TOTP": (["secret", "code"],
             [("New secret", totp_secret), ("Generate", totp_gen), ("Verify", totp_verify),
              ("Make invalid", wrong_code), ("Expired code", totp_old)],
             {}),
    "CSPRNG": (["length", "low", "high"],
               [("Random bytes", rng_bytes), ("Random number", rng_number),
                ("Random password", rng_password)],
               {"length": "16", "low": "1", "high": "100"}),
}

LABELS = {"plain": "Plaintext", "cipher": "Ciphertext", "recovered": "Recovered plaintext",
          "key": "Key", "iv": "IV (hex)", "nonce": "Nonce (hex)", "tag": "Tag / HMAC",
          "public": "Public key", "private": "Private key", "wrapped": "Wrapped AES key",
          "text1": "Text 1", "text2": "Text 2", "message": "Message", "secret": "Secret",
          "counter": "Counter", "code": "OTP code",
          "length": "Length", "low": "Minimum", "high": "Maximum"}
