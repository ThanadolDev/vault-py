import sys
from pydantic_settings import BaseSettings
from pydantic import field_validator


class Settings(BaseSettings):
    secret_key: str = ""
    encryption_key: str = ""
    admin_password: str = ""
    database_url: str = "sqlite:///./vault.db"
    app_title: str = "Vault-Py"
    app_description: str = "Secure environment variable storage"

    model_config = {"env_file": ".env", "extra": "ignore"}

    @field_validator("secret_key")
    @classmethod
    def require_secret_key(cls, v: str) -> str:
        if not v:
            print(
                "\n[vault-py] FATAL: SECRET_KEY is not set. "
                "Generate one with: python3 -c \"import secrets; print(secrets.token_hex(32))\"\n",
                file=sys.stderr,
            )
            sys.exit(1)
        return v

    @field_validator("admin_password")
    @classmethod
    def require_admin_password(cls, v: str) -> str:
        if not v:
            print(
                "\n[vault-py] FATAL: ADMIN_PASSWORD is not set. "
                "Set it in your .env file.\n",
                file=sys.stderr,
            )
            sys.exit(1)
        if v == "changeme":
            print(
                "\n[vault-py] WARNING: ADMIN_PASSWORD is set to the default 'changeme'. "
                "Change it before deploying to production!\n",
                file=sys.stderr,
            )
        return v


settings = Settings()
