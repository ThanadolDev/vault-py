import os
import secrets
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    secret_key: str = secrets.token_hex(32)
    encryption_key: str = ""
    admin_password: str = "changeme"
    database_url: str = "sqlite:///./vault.db"
    app_title: str = "Vault-Py"
    app_description: str = "Secure environment variable storage"

    model_config = {"env_file": ".env", "extra": "ignore"}


settings = Settings()
