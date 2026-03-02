import base64
import os
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


_fernet: Fernet | None = None


def _get_fernet() -> Fernet:
    global _fernet
    if _fernet is None:
        from app.config import settings
        if settings.encryption_key:
            key = settings.encryption_key.encode()
            # Ensure it's a valid Fernet key (32 bytes, base64-encoded)
            try:
                _fernet = Fernet(key)
            except Exception:
                # Derive a key from the provided string
                _fernet = Fernet(_derive_key(settings.encryption_key))
        else:
            # Generate a key from secret_key
            _fernet = Fernet(_derive_key(settings.secret_key))
    return _fernet


def _derive_key(password: str) -> bytes:
    salt = b"vault-py-salt-v1"  # fixed salt for deterministic key derivation
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


def encrypt(plaintext: str) -> str:
    f = _get_fernet()
    return f.encrypt(plaintext.encode()).decode()


def decrypt(ciphertext: str) -> str:
    f = _get_fernet()
    return f.decrypt(ciphertext.encode()).decode()


def generate_api_key() -> str:
    return "vk_" + base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
