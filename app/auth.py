import hashlib
import hmac
import secrets
from datetime import datetime

from fastapi import Depends, HTTPException, Security, status
from fastapi.security import APIKeyHeader, HTTPBasic, HTTPBasicCredentials
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import ApiKey
from app.config import settings

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
http_basic = HTTPBasic(auto_error=False)


def hash_key(key: str) -> str:
    """SHA-256 hash of an API key (API keys are already high-entropy random strings)."""
    return hashlib.sha256(key.encode()).hexdigest()


def verify_key(key: str, stored_hash: str) -> bool:
    return hmac.compare_digest(hash_key(key), stored_hash)


def verify_admin(credentials: HTTPBasicCredentials = Depends(http_basic)) -> bool:
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Admin credentials required",
            headers={"WWW-Authenticate": "Basic"},
        )
    correct = secrets.compare_digest(credentials.password, settings.admin_password)
    if not correct:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid admin password",
            headers={"WWW-Authenticate": "Basic"},
        )
    return True


def get_api_key(
    api_key: str = Security(api_key_header),
    db: Session = Depends(get_db),
) -> ApiKey:
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="API key required. Provide via X-API-Key header.",
        )

    expected_hash = hash_key(api_key)
    key_obj = (
        db.query(ApiKey)
        .filter(ApiKey.key_hash == expected_hash, ApiKey.is_active == True)
        .first()
    )
    if not key_obj:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or inactive API key",
        )

    key_obj.last_used_at = datetime.utcnow()
    db.commit()
    return key_obj
