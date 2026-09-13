from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "aegislink.db"
TEMPLATES_DIR = BASE_DIR / "templates"

DATA_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="AegisLink")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


# Headings

LOG_LOCK = threading.Lock()
EVENT_LOGS: list[str] = []


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("utf-8")


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("utf-8"))


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def log_event(message: str) -> None:
    entry = f"[{datetime.now().strftime('%H:%M:%S')}] {message}"
    with LOG_LOCK:
        EVENT_LOGS.append(entry)
        del EVENT_LOGS[:-250]
    print(entry, flush=True)


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_db()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            password_hash TEXT NOT NULL,
            password_tag TEXT NOT NULL,
            signing_algo TEXT NOT NULL,
            exchange_algo TEXT NOT NULL,
            signing_public_key TEXT NOT NULL,
            encrypted_signing_private_key TEXT NOT NULL,
            signing_private_key_salt TEXT NOT NULL,
            signing_private_key_nonce TEXT NOT NULL,
            exchange_public_key TEXT NOT NULL,
            encrypted_exchange_private_key TEXT NOT NULL,
            exchange_private_key_salt TEXT NOT NULL,
            exchange_private_key_nonce TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender TEXT NOT NULL,
            recipient TEXT NOT NULL,
            cipher_algo TEXT NOT NULL,
            signature_algo TEXT NOT NULL,
            exchange_algo TEXT NOT NULL,
            envelope_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()
    log_event("Database initialized")


def password_hash(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def derive_storage_key(password: str, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
    return kdf.derive(password.encode("utf-8"))


def encrypt_private_blob(password: str, raw: bytes) -> tuple[str, str, str]:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = derive_storage_key(password, salt)
    ciphertext = AESGCM(key).encrypt(nonce, raw, None)
    return b64e(ciphertext), b64e(salt), b64e(nonce)


def decrypt_private_blob(password: str, ciphertext_b64: str, salt_b64: str, nonce_b64: str) -> bytes:
    key = derive_storage_key(password, b64d(salt_b64))
    return AESGCM(key).decrypt(b64d(nonce_b64), b64d(ciphertext_b64), None)


@dataclass
class UserRecord:
    username: str
    password_hash: str
    password_tag: str
    signing_algo: str
    exchange_algo: str
    signing_public_key: str
    encrypted_signing_private_key: str
    signing_private_key_salt: str
    signing_private_key_nonce: str
    exchange_public_key: str
    encrypted_exchange_private_key: str
    exchange_private_key_salt: str
    exchange_private_key_nonce: str
    created_at: str


def signing_algorithms() -> dict[str, str]:
    return {
        "ED25519": "Ed25519",
        "ECDSA_P256": "ECDSA P-256",
        "RSA_PSS": "RSA-PSS 3072",
        "ML_DSA_65": "ML-DSA-65 (requires PQ library)",
    }


def exchange_algorithms() -> dict[str, str]:
    return {
        "X25519": "X25519",
        "ECDH_P256": "ECDH P-256",
        "RSA_OAEP": "RSA-OAEP 3072",
    }


def cipher_algorithms() -> dict[str, str]:
    return {
        "AES_GCM": "AES-GCM",
        "CHACHA20_POLY1305": "ChaCha20-Poly1305",
    }


def ml_dsa_available() -> bool:
    return False


def generate_signing_keypair(algorithm: str) -> tuple[bytes, bytes]:
    if algorithm == "ED25519":
        private_key = ed25519.Ed25519PrivateKey.generate()
        return (
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ),
            private_key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            ),
        )
    if algorithm == "ECDSA_P256":
        private_key = ec.generate_private_key(ec.SECP256R1())
        return (
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ),
            private_key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            ),
        )
    if algorithm == "RSA_PSS":
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        return (
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ),
            private_key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            ),
        )
    if algorithm == "ML_DSA_65":
        raise ValueError("ML-DSA is not available in this environment")
    raise ValueError("Unsupported signing algorithm")


def generate_exchange_keypair(algorithm: str) -> tuple[bytes, bytes]:
    if algorithm == "X25519":
        private_key = x25519.X25519PrivateKey.generate()
        return (
            private_key.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            ),
            private_key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ),
        )
    if algorithm == "ECDH_P256":
        private_key = ec.generate_private_key(ec.SECP256R1())
        return (
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ),
            private_key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            ),
        )
    if algorithm == "RSA_OAEP":
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        return (
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ),
            private_key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            ),
        )
    raise ValueError("Unsupported exchange algorithm")


def load_signing_private_key(algorithm: str, raw: bytes):
    if algorithm == "ED25519":
        return serialization.load_pem_private_key(raw, password=None)
    if algorithm == "ECDSA_P256":
        return serialization.load_pem_private_key(raw, password=None)
    if algorithm == "RSA_PSS":
        return serialization.load_pem_private_key(raw, password=None)
    raise ValueError("Unsupported signing algorithm")


def load_signing_public_key(algorithm: str, raw: bytes):
    if algorithm in {"ED25519", "ECDSA_P256", "RSA_PSS"}:
        return serialization.load_pem_public_key(raw)
    raise ValueError("Unsupported signing algorithm")


def load_exchange_private_key(algorithm: str, raw: bytes):
    if algorithm == "X25519":
        return x25519.X25519PrivateKey.from_private_bytes(raw)
    if algorithm in {"ECDH_P256", "RSA_OAEP"}:
        return serialization.load_pem_private_key(raw, password=None)
    raise ValueError("Unsupported exchange algorithm")


def load_exchange_public_key(algorithm: str, raw: bytes):
    if algorithm == "X25519":
        return x25519.X25519PublicKey.from_public_bytes(raw)
    if algorithm in {"ECDH_P256", "RSA_OAEP"}:
        return serialization.load_pem_public_key(raw)
    raise ValueError("Unsupported exchange algorithm")


def sign_message(algorithm: str, private_key, payload: bytes) -> bytes:
    if algorithm == "ED25519":
        return private_key.sign(payload)
    if algorithm == "ECDSA_P256":
        return private_key.sign(payload, ec.ECDSA(hashes.SHA256()))
    if algorithm == "RSA_PSS":
        return private_key.sign(
            payload,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
    raise ValueError("Unsupported signing algorithm")


def verify_signature(algorithm: str, public_key, signature: bytes, payload: bytes) -> bool:
    try:
        if algorithm == "ED25519":
            public_key.verify(signature, payload)
        elif algorithm == "ECDSA_P256":
            public_key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
        elif algorithm == "RSA_PSS":
            public_key.verify(
                signature,
                payload,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256(),
            )
        else:
            raise ValueError("Unsupported signing algorithm")
        return True
    except InvalidSignature:
        return False


def get_aead(cipher_algo: str, key: bytes):
    if cipher_algo == "AES_GCM":
        return AESGCM(key)
    if cipher_algo == "CHACHA20_POLY1305":
        return ChaCha20Poly1305(key)
    raise ValueError("Unsupported cipher")


def derive_message_key(shared_secret: bytes, context: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=context).derive(shared_secret)


def encrypt_for_recipient(recipient_exchange_algo: str, recipient_exchange_public_key: bytes, cipher_algo: str, plaintext: bytes) -> dict[str, Any]:
    nonce = os.urandom(12)
    context = b"AegisLink Message Key"
    if recipient_exchange_algo == "X25519":
        recipient_key = load_exchange_public_key(recipient_exchange_algo, recipient_exchange_public_key)
        ephemeral_private = x25519.X25519PrivateKey.generate()
        shared_secret = ephemeral_private.exchange(recipient_key)
        key = derive_message_key(shared_secret, context)
        ciphertext = get_aead(cipher_algo, key).encrypt(nonce, plaintext, None)
        return {
            "mode": "KEM-DEM",
            "ephemeral_public_key": b64e(
                ephemeral_private.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
            ),
            "wrapped_key": None,
            "nonce": b64e(nonce),
            "ciphertext": b64e(ciphertext),
        }
    if recipient_exchange_algo == "ECDH_P256":
        recipient_key = load_exchange_public_key(recipient_exchange_algo, recipient_exchange_public_key)
        ephemeral_private = ec.generate_private_key(ec.SECP256R1())
        shared_secret = ephemeral_private.exchange(ec.ECDH(), recipient_key)
        key = derive_message_key(shared_secret, context)
        ciphertext = get_aead(cipher_algo, key).encrypt(nonce, plaintext, None)
        return {
            "mode": "KEM-DEM",
            "ephemeral_public_key": b64e(
                ephemeral_private.public_key().public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            ),
            "wrapped_key": None,
            "nonce": b64e(nonce),
            "ciphertext": b64e(ciphertext),
        }
    if recipient_exchange_algo == "RSA_OAEP":
        recipient_key = load_exchange_public_key(recipient_exchange_algo, recipient_exchange_public_key)
        symmetric_key = os.urandom(32)
        wrapped_key = recipient_key.encrypt(
            symmetric_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
        ciphertext = get_aead(cipher_algo, symmetric_key).encrypt(nonce, plaintext, None)
        return {
            "mode": "RSA-DEM",
            "ephemeral_public_key": None,
            "wrapped_key": b64e(wrapped_key),
            "nonce": b64e(nonce),
            "ciphertext": b64e(ciphertext),
        }
    raise ValueError("Unsupported exchange algorithm")


def decrypt_for_recipient(recipient_exchange_algo: str, recipient_private_key_raw: bytes, cipher_algo: str, envelope: dict[str, Any]) -> bytes:
    nonce = b64d(envelope["nonce"])
    ciphertext = b64d(envelope["ciphertext"])
    context = b"AegisLink Message Key"
    if recipient_exchange_algo == "X25519":
        recipient_private = load_exchange_private_key(recipient_exchange_algo, recipient_private_key_raw)
        sender_ephemeral = x25519.X25519PublicKey.from_public_bytes(b64d(envelope["ephemeral_public_key"]))
        shared_secret = recipient_private.exchange(sender_ephemeral)
        key = derive_message_key(shared_secret, context)
        return get_aead(cipher_algo, key).decrypt(nonce, ciphertext, None)
    if recipient_exchange_algo == "ECDH_P256":
        recipient_private = load_exchange_private_key(recipient_exchange_algo, recipient_private_key_raw)
        sender_ephemeral = serialization.load_pem_public_key(b64d(envelope["ephemeral_public_key"]))
        shared_secret = recipient_private.exchange(ec.ECDH(), sender_ephemeral)
        key = derive_message_key(shared_secret, context)
        return get_aead(cipher_algo, key).decrypt(nonce, ciphertext, None)
    if recipient_exchange_algo == "RSA_OAEP":
        recipient_private = load_exchange_private_key(recipient_exchange_algo, recipient_private_key_raw)
        symmetric_key = recipient_private.decrypt(
            b64d(envelope["wrapped_key"]),
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
        return get_aead(cipher_algo, symmetric_key).decrypt(nonce, ciphertext, None)
    raise ValueError("Unsupported exchange algorithm")


def get_user(username: str) -> UserRecord | None:
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()
    if not row:
        return None
    return UserRecord(**dict(row))


def list_users() -> list[dict[str, str]]:
    conn = get_db()
    rows = conn.execute(
        "SELECT username, signing_algo, exchange_algo, created_at FROM users ORDER BY username ASC"
    ).fetchall()
    conn.close()
    return [dict(row) for row in rows]


def list_logs() -> list[str]:
    with LOG_LOCK:
        return list(EVENT_LOGS)[::-1]


def list_messages_for(recipient: str) -> list[sqlite3.Row]:
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM messages WHERE recipient = ? ORDER BY id DESC", (recipient,)
    ).fetchall()
    conn.close()
    return rows



init_db()

@app.on_event("startup")
def on_startup() -> None:
    init_db()
    log_event("AegisLink started")


@app.get("/", response_class=HTMLResponse)
def home(request: Request, viewer: str = ""):
    users = list_users()
    inbox = []
    if viewer:
        inbox = [dict(row) for row in list_messages_for(viewer)]
    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "users": users,
            "inbox": inbox,
            "viewer": viewer,
            "logs": list_logs(),
            "signing_algorithms": signing_algorithms(),
            "exchange_algorithms": exchange_algorithms(),
            "cipher_algorithms": cipher_algorithms(),
            "ml_dsa_available": ml_dsa_available(),
            "flash": "",
            "decrypted_messages": [],
        },
    )


@app.post("/users/create", response_class=HTMLResponse)
def create_user(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    signing_algo: str = Form(...),
    exchange_algo: str = Form(...),
):
    username = username.strip()
    flash = ""
    try:
        if not username:
            raise ValueError("Username is required")
        if get_user(username):
            raise ValueError("Username already exists")
        if signing_algo == "ML_DSA_65" and not ml_dsa_available():
            raise ValueError("ML-DSA is not available in this environment")
        log_event(f"Starting user creation for {username}")
        signing_private_raw, signing_public_raw = generate_signing_keypair(signing_algo)
        exchange_private_raw, exchange_public_raw = generate_exchange_keypair(exchange_algo)
        enc_signing_key, signing_salt, signing_nonce = encrypt_private_blob(password, signing_private_raw)
        enc_exchange_key, exchange_salt, exchange_nonce = encrypt_private_blob(password, exchange_private_raw)
        conn = get_db()
        conn.execute(

            
            """
            INSERT INTO users (
                username, password_hash, password_tag, signing_algo, exchange_algo,
                signing_public_key, encrypted_signing_private_key, signing_private_key_salt,
                signing_private_key_nonce, exchange_public_key, encrypted_exchange_private_key,
                exchange_private_key_salt, exchange_private_key_nonce, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                username,
                password_hash(password),
                password_hash(password + username),
                signing_algo,
                exchange_algo,
                b64e(signing_public_raw),
                enc_signing_key,
                signing_salt,
                signing_nonce,
                b64e(exchange_public_raw),
                enc_exchange_key,
                exchange_salt,
                exchange_nonce,
                now_iso(),
            ),
        )
        conn.commit()
        conn.close()
        log_event(f"Created signing keypair for {username} using {signing_algo}")
        log_event(f"Created exchange keypair for {username} using {exchange_algo}")
        log_event(f"Stored encrypted private material for {username}")
        flash = f"Created user {username}"
    except Exception as exc:
        flash = str(exc)
        log_event(f"User creation failed for {username or 'unknown'}: {exc}")
    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "users": list_users(),
            "inbox": [],
            "viewer": "",
            "logs": list_logs(),
            "signing_algorithms": signing_algorithms(),
            "exchange_algorithms": exchange_algorithms(),
            "cipher_algorithms": cipher_algorithms(),
            "ml_dsa_available": ml_dsa_available(),
            "flash": flash,
            "decrypted_messages": [],
        },
    )

@app.post("/messages/send", response_class=HTMLResponse)
def send_message(
    request: Request,
    sender: str = Form(...),
    sender_password: str = Form(...),
    recipient: str = Form(...),
    cipher_algo: str = Form(...),
    message: str = Form(...),
):
    flash = ""
    try:
        sender_record = get_user(sender)
        recipient_record = get_user(recipient)
        if not sender_record or not recipient_record:
            raise ValueError("Sender or recipient not found")
        if sender_record.password_hash != password_hash(sender_password):
            raise ValueError("Invalid sender password")
        log_event(f"Preparing message from {sender} to {recipient}")
        sender_signing_private_raw = decrypt_private_blob(
            sender_password,
            sender_record.encrypted_signing_private_key,
            sender_record.signing_private_key_salt,
            sender_record.signing_private_key_nonce,
        )
        sender_signing_private = load_signing_private_key(sender_record.signing_algo, sender_signing_private_raw)
        recipient_exchange_public_key = b64d(recipient_record.exchange_public_key)
        message_bytes = message.encode("utf-8")
        envelope = encrypt_for_recipient(recipient_record.exchange_algo, recipient_exchange_public_key, cipher_algo, message_bytes)
        signed_payload = json.dumps(
            {
                "sender": sender,
                "recipient": recipient,
                "cipher_algo": cipher_algo,
                "signature_algo": sender_record.signing_algo,
                "exchange_algo": recipient_record.exchange_algo,
                "encryption": envelope,
            },
            sort_keys=True,
        ).encode("utf-8")
        signature = sign_message(sender_record.signing_algo, sender_signing_private, signed_payload)
        final_envelope = {
            "sender": sender,
            "recipient": recipient,
            "cipher_algo": cipher_algo,
            "signature_algo": sender_record.signing_algo,
            "exchange_algo": recipient_record.exchange_algo,
            "encryption": envelope,
            "signature": b64e(signature),
        }
        conn = get_db()
        conn.execute(
            """
            INSERT INTO messages (sender, recipient, cipher_algo, signature_algo, exchange_algo, envelope_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sender,
                recipient,
                cipher_algo,
                sender_record.signing_algo,
                recipient_record.exchange_algo,
                json.dumps(final_envelope),
                now_iso(),
            ),
        )
        conn.commit()
        conn.close()
        log_event(f"Derived transport and encrypted payload using {recipient_record.exchange_algo} and {cipher_algo}")
        log_event(f"Signed message using {sender_record.signing_algo}")
        log_event(f"Stored message from {sender} to {recipient}")
        flash = f"Sent message from {sender} to {recipient}"
    except Exception as exc:
        flash = str(exc)
        log_event(f"Message send failed from {sender} to {recipient}: {exc}")
    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "users": list_users(),
            "inbox": [dict(row) for row in list_messages_for(recipient)] if recipient else [],
            "viewer": recipient,
            "logs": list_logs(),
            "signing_algorithms": signing_algorithms(),
            "exchange_algorithms": exchange_algorithms(),
            "cipher_algorithms": cipher_algorithms(),
            "ml_dsa_available": ml_dsa_available(),
            "flash": flash,
            "decrypted_messages": [],
        },
    )
@app.post("/inbox/open", response_class=HTMLResponse)
def open_inbox(
    request: Request,
    viewer: str = Form(...),
    viewer_password: str = Form(...),
):
    flash = ""
    decrypted_messages = []
    inbox = []
    try:
        record = get_user(viewer)
        if not record:
            raise ValueError("User not found")
        if record.password_hash != password_hash(viewer_password):
            raise ValueError("Invalid password")
        log_event(f"Opening inbox for {viewer}")
        recipient_exchange_private_raw = decrypt_private_blob(
            viewer_password,
            record.encrypted_exchange_private_key,
            record.exchange_private_key_salt,
            record.exchange_private_key_nonce,
        )
        inbox_rows = list_messages_for(viewer)
        inbox = [dict(row) for row in inbox_rows]
        for row in inbox_rows:
            envelope = json.loads(row["envelope_json"])
            sender_record = get_user(envelope["sender"])
            signed_payload = json.dumps(
                {
                    "sender": envelope["sender"],
                    "recipient": envelope["recipient"],
                    "cipher_algo": envelope["cipher_algo"],
                    "signature_algo": envelope["signature_algo"],
                    "exchange_algo": envelope["exchange_algo"],
                    "encryption": envelope["encryption"],
                },
                sort_keys=True,
            ).encode("utf-8")
            sender_public = load_signing_public_key(sender_record.signing_algo, b64d(sender_record.signing_public_key))
            verified = verify_signature(
                envelope["signature_algo"],
                sender_public,
                b64d(envelope["signature"]),
                signed_payload,
            )
            plaintext = decrypt_for_recipient(
                record.exchange_algo,
                recipient_exchange_private_raw,
                envelope["cipher_algo"],
                envelope["encryption"],
            ).decode("utf-8")
            decrypted_messages.append(
                {
                    "id": row["id"],
                    "sender": envelope["sender"],
                    "recipient": envelope["recipient"],
                    "cipher_algo": envelope["cipher_algo"],
                    "signature_algo": envelope["signature_algo"],
                    "exchange_algo": envelope["exchange_algo"],
                    "verified": verified,
                    "plaintext": plaintext,
                    "created_at": row["created_at"],
                }
            )
        log_event(f"Decrypted {len(decrypted_messages)} messages for {viewer}")
        flash = f"Opened inbox for {viewer}"
    except Exception as exc:
        flash = str(exc)
        log_event(f"Inbox open failed for {viewer}: {exc}")
    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "users": list_users(),
            "inbox": inbox,
            "viewer": viewer,
            "logs": list_logs(),
            "signing_algorithms": signing_algorithms(),
            "exchange_algorithms": exchange_algorithms(),
            "cipher_algorithms": cipher_algorithms(),
            "ml_dsa_available": ml_dsa_available(),
            "flash": flash,
            "decrypted_messages": decrypted_messages,
        },
    )
@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)
