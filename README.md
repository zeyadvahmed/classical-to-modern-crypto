# Cryptography Toolkit (final version)

Security of Information Systems course project. Educational only.

| File | Content | How it is built |
|---|---|---|
| caesar.py, monoalphabetic.py, playfair.py, transposition.py | Classical ciphers | from scratch |
| des_cipher.py, aes_gcm.py | DES-CBC and AES-GCM | from scratch |
| rsa_oaep.py, hybrid.py | RSA-OAEP, AES-GCM + RSA-OAEP | PyCryptodome |
| sha256_hash.py, hmac_auth.py | SHA-256, HMAC | Python hashlib / hmac |
| hotp.py, totp.py | One-time passwords | pyotp |
| csprng.py | Secure random numbers | Python secrets |
| app.py, themes.py, info.py | Web page | Streamlit |
| main.py | Starts the web app (same as streamlit run app.py) | Streamlit |
| pages.py | Connects every algorithm to the screens | |
| tests.py | Success and failure tests | |

## Run
```
python3 -m venv .venv
source .venv/bin/activate          # fish: source .venv/bin/activate.fish
pip install -r requirements.txt
streamlit run app.py
```
Or start it with `python main.py`. Tests: `python -m unittest tests -v`.
