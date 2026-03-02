import re
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, UploadFile, File, Form, status
from sqlalchemy.orm import Session
from pydantic import BaseModel, field_validator

from app.database import get_db
from app.models import Vault, ApiKey
from app.crypto import encrypt, decrypt, generate_api_key
from app.auth import hash_key, verify_admin, get_api_key
from app.limiter import limiter

router = APIRouter()

_VAULT_NAME_RE = re.compile(r'^[a-zA-Z0-9_-]+$')


# ── Schemas ──────────────────────────────────────────────────────────────────

class VaultCreate(BaseModel):
    name: str
    description: str = ""

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        v = v.strip()
        if not v or len(v) > 100:
            raise ValueError("Vault name must be 1–100 characters")
        if not _VAULT_NAME_RE.match(v):
            raise ValueError("Vault name may only contain letters, numbers, hyphens, and underscores")
        return v.lower()

    @field_validator("description")
    @classmethod
    def validate_description(cls, v: str) -> str:
        if len(v) > 500:
            raise ValueError("Description must be 500 characters or fewer")
        return v


class VaultResponse(BaseModel):
    id: int
    name: str
    description: str
    has_content: bool
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class ApiKeyCreate(BaseModel):
    name: str
    vault_name: Optional[str] = None

    @field_validator("name")
    @classmethod
    def validate_key_name(cls, v: str) -> str:
        v = v.strip()
        if not v or len(v) > 100:
            raise ValueError("Key name must be 1–100 characters")
        return v


class ApiKeyResponse(BaseModel):
    id: int
    name: str
    key_prefix: str
    vault_name: Optional[str]
    is_active: bool
    created_at: datetime
    last_used_at: Optional[datetime]

    model_config = {"from_attributes": True}


class ApiKeyCreated(BaseModel):
    id: int
    name: str
    key: str
    key_prefix: str
    vault_name: Optional[str]


# ── Vault CRUD ────────────────────────────────────────────────────────────────

@router.get("/vaults", response_model=list[VaultResponse])
@limiter.limit("60/minute")
def list_vaults(request: Request, db: Session = Depends(get_db), _: bool = Depends(verify_admin)):
    vaults = db.query(Vault).order_by(Vault.created_at.desc()).all()
    return [
        VaultResponse(
            id=v.id,
            name=v.name,
            description=v.description,
            has_content=bool(v.encrypted_content),
            created_at=v.created_at,
            updated_at=v.updated_at,
        )
        for v in vaults
    ]


@router.post("/vaults", response_model=VaultResponse, status_code=status.HTTP_201_CREATED)
@limiter.limit("30/minute")
def create_vault(request: Request, data: VaultCreate, db: Session = Depends(get_db), _: bool = Depends(verify_admin)):
    existing = db.query(Vault).filter(Vault.name == data.name).first()
    if existing:
        raise HTTPException(status_code=409, detail=f"Vault '{data.name}' already exists")
    vault = Vault(name=data.name, description=data.description, encrypted_content="")
    db.add(vault)
    db.commit()
    db.refresh(vault)
    return VaultResponse(
        id=vault.id,
        name=vault.name,
        description=vault.description,
        has_content=False,
        created_at=vault.created_at,
        updated_at=vault.updated_at,
    )


@router.put("/vaults/{name}/content")
@limiter.limit("30/minute")
def upload_env_content(
    request: Request,
    name: str,
    content: str = Form(...),
    db: Session = Depends(get_db),
    _: bool = Depends(verify_admin),
):
    if len(content) > 1_000_000:  # 1 MB limit
        raise HTTPException(status_code=413, detail="Content exceeds 1 MB limit")
    vault = db.query(Vault).filter(Vault.name == name).first()
    if not vault:
        raise HTTPException(status_code=404, detail=f"Vault '{name}' not found")
    vault.encrypted_content = encrypt(content)
    vault.updated_at = datetime.utcnow()
    db.commit()
    return {"message": f"Vault '{name}' updated successfully"}


@router.post("/vaults/{name}/upload")
@limiter.limit("30/minute")
async def upload_env_file(
    request: Request,
    name: str,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    _: bool = Depends(verify_admin),
):
    content = await file.read(1_000_001)
    if len(content) > 1_000_000:
        raise HTTPException(status_code=413, detail="File exceeds 1 MB limit")
    vault = db.query(Vault).filter(Vault.name == name).first()
    if not vault:
        raise HTTPException(status_code=404, detail=f"Vault '{name}' not found")
    vault.encrypted_content = encrypt(content.decode("utf-8", errors="replace"))
    vault.updated_at = datetime.utcnow()
    db.commit()
    return {"message": f"File uploaded to vault '{name}' successfully"}


@router.delete("/vaults/{name}", status_code=status.HTTP_204_NO_CONTENT)
@limiter.limit("30/minute")
def delete_vault(request: Request, name: str, db: Session = Depends(get_db), _: bool = Depends(verify_admin)):
    vault = db.query(Vault).filter(Vault.name == name).first()
    if not vault:
        raise HTTPException(status_code=404, detail=f"Vault '{name}' not found")
    db.delete(vault)
    db.commit()


# ── API Key management ────────────────────────────────────────────────────────

@router.get("/keys", response_model=list[ApiKeyResponse])
@limiter.limit("60/minute")
def list_keys(request: Request, db: Session = Depends(get_db), _: bool = Depends(verify_admin)):
    keys = db.query(ApiKey).order_by(ApiKey.created_at.desc()).all()
    return [
        ApiKeyResponse(
            id=k.id,
            name=k.name,
            key_prefix=k.key_prefix,
            vault_name=k.vault.name if k.vault else None,
            is_active=k.is_active,
            created_at=k.created_at,
            last_used_at=k.last_used_at,
        )
        for k in keys
    ]


@router.post("/keys", response_model=ApiKeyCreated, status_code=status.HTTP_201_CREATED)
@limiter.limit("20/minute")
def create_api_key(request: Request, data: ApiKeyCreate, db: Session = Depends(get_db), _: bool = Depends(verify_admin)):
    vault_id = None
    vault_name = None
    if data.vault_name:
        vault = db.query(Vault).filter(Vault.name == data.vault_name).first()
        if not vault:
            raise HTTPException(status_code=404, detail=f"Vault '{data.vault_name}' not found")
        vault_id = vault.id
        vault_name = vault.name

    raw_key = generate_api_key()
    key_obj = ApiKey(
        name=data.name,
        key_hash=hash_key(raw_key),
        key_prefix=raw_key[:10],
        vault_id=vault_id,
        is_active=True,
    )
    db.add(key_obj)
    db.commit()
    db.refresh(key_obj)

    return ApiKeyCreated(
        id=key_obj.id,
        name=key_obj.name,
        key=raw_key,
        key_prefix=key_obj.key_prefix,
        vault_name=vault_name,
    )


@router.delete("/keys/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
@limiter.limit("30/minute")
def delete_api_key(request: Request, key_id: int, db: Session = Depends(get_db), _: bool = Depends(verify_admin)):
    key = db.query(ApiKey).filter(ApiKey.id == key_id).first()
    if not key:
        raise HTTPException(status_code=404, detail="API key not found")
    db.delete(key)
    db.commit()


@router.patch("/keys/{key_id}/toggle")
@limiter.limit("30/minute")
def toggle_api_key(request: Request, key_id: int, db: Session = Depends(get_db), _: bool = Depends(verify_admin)):
    key = db.query(ApiKey).filter(ApiKey.id == key_id).first()
    if not key:
        raise HTTPException(status_code=404, detail="API key not found")
    key.is_active = not key.is_active
    db.commit()
    return {"id": key.id, "is_active": key.is_active}


# ── Fetch env (requires API key) ──────────────────────────────────────────────

@router.get("/env/{vault_name}")
@limiter.limit("120/minute")
def get_env(
    request: Request,
    vault_name: str,
    db: Session = Depends(get_db),
    api_key: ApiKey = Depends(get_api_key),
):
    vault = db.query(Vault).filter(Vault.name == vault_name).first()
    if not vault:
        raise HTTPException(status_code=404, detail=f"Vault '{vault_name}' not found")

    if api_key.vault_id is not None and api_key.vault_id != vault.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This API key does not have access to this vault",
        )

    if not vault.encrypted_content:
        raise HTTPException(status_code=404, detail="Vault is empty")

    return {"vault": vault_name, "content": decrypt(vault.encrypted_content)}
