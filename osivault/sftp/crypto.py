import os
import hashlib
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DEFAULT_KEY = b"osivault_sftp_secret_key_32bytes"


def get_sftp_encryption_key(override_key: bytes | None = None) -> bytes:
    """Resolves a 32-byte AES-256-GCM key from override, OSIVAULT_SFTP_KEY env var, or dev default."""
    if override_key is not None:
        return override_key[:32].ljust(32, b"\0")

    env_val = os.environ.get("OSIVAULT_SFTP_KEY", "").strip()
    if env_val:
        try:
            decoded = base64.b64decode(env_val)
            if len(decoded) == 32:
                return decoded
        except Exception:
            pass
        return env_val.encode("utf-8").ljust(32, b"\0")[:32]

    return DEFAULT_KEY


def compute_sha256(data: bytes) -> str:
    """Returns SHA-256 hexdigest of input bytes."""
    return hashlib.sha256(data).hexdigest()


class EncryptionResult(bytes):
    """
    Bytes subclass that can also be unpacked as a 3-tuple:
    encrypted_payload, key_used, sha256_enc_hash = encrypt_file_payload(...)
    """
    def __new__(cls, payload: bytes, key_used: bytes, sha256_enc_hash: str):
        obj = super().__new__(cls, payload)
        obj.payload = payload
        obj.key_used = key_used
        obj.sha256_enc_hash = sha256_enc_hash
        return obj

    def __iter__(self):
        yield self.payload
        yield self.key_used
        yield self.sha256_enc_hash


def encrypt_file_payload(data: bytes, key: bytes = None) -> EncryptionResult:
    """Encrypt file bytes using AES-256-GCM format with OSIV1$ header."""
    k = get_sftp_encryption_key(key)
    aesgcm = AESGCM(k)
    nonce = os.urandom(12)
    aad = b"osivault.sftp.v1"
    ciphertext = aesgcm.encrypt(nonce, data, aad)
    payload = b"OSIV1$" + nonce + ciphertext
    enc_hash = compute_sha256(payload)
    return EncryptionResult(payload, k, enc_hash)


def decrypt_file_payload(data: bytes, key: bytes = None) -> bytes:
    """Decrypt file bytes using AES-256-GCM format (supports OSIV1$ and legacy OSIV headers)."""
    k = get_sftp_encryption_key(key)
    if data.startswith(b"OSIV1$"):
        data = data[6:]
    elif data.startswith(b"OSIV"):
        data = data[4:]
    nonce = data[:12]
    ciphertext = data[12:]
    aesgcm = AESGCM(k)
    return aesgcm.decrypt(nonce, ciphertext, b"osivault.sftp.v1")
