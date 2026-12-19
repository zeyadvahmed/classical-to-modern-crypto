"""Run: python -m unittest tests -v   (success and required failure cases)"""
import unittest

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


class Classical(unittest.TestCase):
    """Tests for the four classical ciphers (written from scratch)."""
    def test_caesar(self):
        """Caesar: two known examples, each encrypted and decrypted.

        Check: C = (P + k) mod 26, e.g. "Hello, World!" with k = 3 -> "Khoor, Zruog!".
        """
        for text, key, out in [("Hello, World!", 3, "Khoor, Zruog!"), ("xyz", 4, "bcd")]:
            self.assertEqual(caesar.encrypt(text, key), out)
            self.assertEqual(caesar.decrypt(out, key), text)

    def test_monoalphabetic(self):
        """Monoalphabetic: a random key must decrypt what it encrypted (two texts)."""
        key = monoalphabetic.generate_key()
        for text in ["Attack at dawn", "Meet me at 5!"]:
            self.assertEqual(monoalphabetic.decrypt(monoalphabetic.encrypt(text, key), key), text)

    def test_playfair(self):
        """Playfair: textbook example (key MONARCHY / SECRET), pair splitting and round trips.

        Check: filler letters (X) are added for double letters and odd length, and they
               stay after decryption, so the expected plaintext includes them.
        """
        self.assertEqual(playfair.encrypt("instruments", "monarchy"), "GATLMZCLRQXA")
        self.assertEqual(playfair.decrypt("GATLMZCLRQXA", "monarchy"), "INSTRUMENTSX")
        self.assertEqual(playfair.make_pairs("balloon"), ["BA", "LX", "LO", "ON"])
        for text in ["XX", "jazz"]:
            out = playfair.encrypt(text, "secret")
            self.assertEqual(playfair.decrypt(out, "secret"), "".join(playfair.make_pairs(text)))

    def test_transposition(self):
        """Transposition: round trips (including empty text) and one hand-checked result.

        Check: "HELLOWORLD" with key CAB gives "EORLWLHLOD" (columns read in key order).
        """
        for text, key in [("WE ARE DISCOVERED", "ZEBRA"), ("hi", "LONGKEY"), ("", "ab")]:
            self.assertEqual(transposition.decrypt(transposition.encrypt(text, key), key), text)
        self.assertEqual(transposition.encrypt("HELLOWORLD", "CAB"), "EORLWLHLOD")

    def test_bad_keys(self):
        """Bad keys must raise ValueError for every classical cipher (no crash)."""
        for func, key in [(caesar.encrypt, "abc"), (monoalphabetic.encrypt, "AAA"),
                          (playfair.encrypt, "123"), (transposition.encrypt, "a")]:
            with self.assertRaises(ValueError):
                func("test", key)


class Modern(unittest.TestCase):
    """Tests for DES, AES-GCM, RSA, hybrid, SHA-256, HMAC, HOTP, TOTP and the CSPRNG."""
    def test_des(self):
        """DES: encrypt then decrypt with a random key returns the original text."""
        key = des_cipher.generate_key()
        iv, ct = des_cipher.encrypt("secret data", key)
        self.assertEqual(des_cipher.decrypt(iv, ct, key), "secret data")

    def test_aes_and_failures(self):
        """AES-GCM: success case plus the two required failure cases.

        Failure 1: a different key -> the tag does not match -> ValueError.
        Failure 2: one bit of the ciphertext changed -> the tag does not match -> ValueError.
        """
        key = aes_gcm.generate_key()
        nonce, ct, tag = aes_gcm.encrypt("secret data", key)
        self.assertEqual(aes_gcm.decrypt(nonce, ct, tag, key), "secret data")
        changed = f"{int(ct[:2], 16) ^ 1:02x}" + ct[2:]
        for args in [(nonce, ct, tag, aes_gcm.generate_key()), (nonce, changed, tag, key)]:
            with self.assertRaises(ValueError):
                aes_gcm.decrypt(*args)

    def test_rsa_and_hybrid(self):
        """RSA-OAEP and hybrid: success cases and failure cases.

        Checks: wrong private key fails; a message over 190 bytes is refused by RSA
                (so hybrid is needed); hybrid handles 4000 bytes; hybrid fails with the wrong key.
        """
        public, private = rsa_oaep.generate_keys()
        other = rsa_oaep.generate_keys()[1]
        ct = rsa_oaep.encrypt("hello", public)
        self.assertEqual(rsa_oaep.decrypt(ct, private), "hello")
        with self.assertRaises(ValueError):
            rsa_oaep.decrypt(ct, other)
        with self.assertRaises(ValueError):
            rsa_oaep.encrypt("a" * 191, public)
        package = hybrid.encrypt("big " * 1000, public)
        self.assertEqual(hybrid.decrypt(package, private), "big " * 1000)
        with self.assertRaises(ValueError):
            hybrid.decrypt(package, other)

    def test_small_rsa(self):
        """The hand-solvable RSA example (p=61, q=53, e=17, m=65) must give c = 2790."""
        self.assertIn("= 2790", rsa_oaep.small_example())

    def test_sha_and_hmac(self):
        """SHA-256 known answer for "abc"; HMAC accepts the right tag and rejects
        a changed message or a changed key.
        """
        self.assertEqual(sha256_hash.digest("abc"),
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertGreater(sha256_hash.compare("abc", "abd")[2], 0)
        tag = hmac_auth.create("msg", "key")
        self.assertTrue(hmac_auth.verify("msg", "key", tag))
        self.assertFalse(hmac_auth.verify("msg!", "key", tag))
        self.assertFalse(hmac_auth.verify("msg", "key2", tag))

    def test_hotp(self):
        """HOTP: RFC 4226 test value 755224 at counter 0.

        Failure case: the same code used again at the next counter is rejected (replay).
        """
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # public RFC 4226 test secret
        self.assertEqual(hotp.generate(secret, 0), "755224")
        self.assertEqual(hotp.verify(secret, "755224", 0), (True, 1))
        self.assertEqual(hotp.verify(secret, "755224", 1), (False, 1))

    def test_totp(self):
        """TOTP: a code is accepted at its own time and rejected 90 seconds later or if malformed."""
        secret, now = totp.generate_secret(), 1_700_000_000
        code = totp.generate(secret, now)
        self.assertTrue(totp.verify(secret, code, now))
        self.assertFalse(totp.verify(secret, code, now + 90))
        self.assertFalse(totp.verify(secret, "abc", now))

    def test_csprng(self):
        """CSPRNG: correct lengths, two outputs differ, all values of a small range appear,
        and bad lengths (0, text, too large) raise ValueError.
        """
        self.assertEqual(len(csprng.random_hex(16)), 32)
        self.assertNotEqual(csprng.random_hex(16), csprng.random_hex(16))
        self.assertEqual({csprng.random_number(1, 3) for _ in range(200)}, {1, 2, 3})
        self.assertEqual(len(csprng.random_password(20)), 20)
        for bad in (0, "abc", 5000):
            with self.assertRaises(ValueError):
                csprng.random_hex(bad)


if __name__ == "__main__":
    unittest.main()
