import base64
import os
from pathlib import Path
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

_SALT_FILE = Path("vault.key")
_fernet: Fernet | None = None


def _load_salt() -> bytes:
    """Load salt from vault.key, creating it on first run."""
    if _SALT_FILE.exists():
        return _SALT_FILE.read_bytes()
    salt = os.urandom(32)
    _SALT_FILE.write_bytes(salt)
    _SALT_FILE.chmod(0o600)  # owner read/write only
    print("[vault-py] Generated new encryption salt → vault.key (keep this file safe!)")
    return salt


def _derive_key(password: str) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_load_salt(),
        iterations=600_000,  # OWASP 2023 recommendation
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


def _get_fernet() -> Fernet:
    global _fernet
    if _fernet is None:
        from app.config import settings
        if settings.encryption_key:
            try:
                _fernet = Fernet(settings.encryption_key.encode())
            except ValueError:
                _fernet = Fernet(_derive_key(settings.encryption_key))
        else:
            _fernet = Fernet(_derive_key(settings.secret_key))
    return _fernet


def encrypt(plaintext: str) -> str:
    return _get_fernet().encrypt(plaintext.encode()).decode()


def decrypt(ciphertext: str) -> str:
    return _get_fernet().decrypt(ciphertext.encode()).decode()


def generate_api_key() -> str:
    return "vk_" + base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
