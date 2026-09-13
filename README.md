# AegisLink

A small Flask application for signed, encrypted messages between local accounts.

It exists to practise **composing** standard cryptographic primitives correctly.
It invents none of them: every primitive comes from the `cryptography` package.

## What it does

| Step | Choices |
| --- | --- |
| Sign | Ed25519, ECDSA P-256, RSA-PSS 3072 |
| Key transport | X25519 or ECDH P-256 with an ephemeral sender key and an HKDF-derived message key; RSA-OAEP 3072 wrapping a random 256-bit key |
| Encrypt | AES-GCM, ChaCha20-Poly1305 |
| Keys at rest | Private keys encrypted with AES-GCM under a Scrypt-derived key |

The sender signs and then encrypts. The reader verifies the signature before the
message is shown, so a message that decrypts but does not verify is never
displayed.

## Run it

```bash
git clone https://github.com/roshan-amble/AegisLink
cd AegisLink/aegislink
pip install -r requirements.txt
python app.py
```

Then open `http://127.0.0.1:8000`.

## What this is NOT

- **Not production software.** It serves plain HTTP, keeps everything in one
  SQLite file, and has no key rotation, no account recovery and no rate limits.
- **Not new cryptography.** The point is the composition, not the primitives.
- **ML-DSA is shown but disabled** unless a post-quantum signature library is
  installed. The interface says so rather than pretending.

## Data

The database lives at `aegislink/data/aegislink.db` and is not committed. It is
created on first run.

## License

MIT
