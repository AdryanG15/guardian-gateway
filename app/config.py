"""Typed, environment-driven configuration.

All settings can be supplied through environment variables or a local ``.env``
file.  Secrets never appear in source control; see ``.env.example``.
"""

from pathlib import Path
from typing import Optional

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ALLOWED_FAILURE_MODES = {"never", "always", "every_other", "next_n"}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # --- Runtime -----------------------------------------------------------
    app_name: str = "Guardian Integration Gateway"
    app_env: str = "development"
    host: str = "0.0.0.0"
    port: int = Field(default=8000, ge=1, le=65535)
    log_level: str = "INFO"

    # --- Persistence -------------------------------------------------------
    data_dir: Path = Path("data")
    audit_log_filename: str = "audit_log.json"
    audit_key_filename: str = "audit.key"
    audit_encryption_key: Optional[str] = None

    # --- Admin -------------------------------------------------------------
    admin_token: str = "dev-admin-token-change-me"

    # --- Circuit breaker ---------------------------------------------------
    circuit_failure_threshold: int = Field(default=3, ge=1, le=50)
    circuit_recovery_timeout_seconds: float = Field(default=15.0, gt=0, le=3600)

    # --- Mock upstream AI --------------------------------------------------
    mock_ai_delay_seconds: float = Field(default=2.0, ge=0, le=60)
    mock_ai_failure_mode: str = "never"
    allow_mock_failure_injection: bool = True

    # --- Request limits ----------------------------------------------------
    max_message_length: int = Field(default=4000, ge=1, le=100_000)
    max_body_bytes: int = Field(default=16_384, ge=128)
    rate_limit_per_minute: int = Field(default=120, ge=0, le=100_000)

    @field_validator("mock_ai_failure_mode")
    @classmethod
    def _validate_failure_mode(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in ALLOWED_FAILURE_MODES:
            raise ValueError(
                "mock_ai_failure_mode must be one of: "
                + ", ".join(sorted(ALLOWED_FAILURE_MODES))
            )
        return normalized

    @property
    def is_production(self) -> bool:
        return self.app_env.strip().lower() == "production"

    @property
    def audit_log_path(self) -> Path:
        return self.data_dir / self.audit_log_filename

    @property
    def audit_key_path(self) -> Path:
        return self.data_dir / self.audit_key_filename

    def validate_for_startup(self) -> None:
        """Fail fast on insecure production configuration."""
        problems = []
        if self.is_production:
            if self.admin_token == "dev-admin-token-change-me":
                problems.append("ADMIN_TOKEN must be changed in production")
            if len(self.admin_token) < 24:
                problems.append("ADMIN_TOKEN must be at least 24 characters in production")
            if self.allow_mock_failure_injection:
                problems.append("ALLOW_MOCK_FAILURE_INJECTION must be false in production")
            if not self.audit_encryption_key and not self.audit_key_path.exists():
                problems.append(
                    "AUDIT_ENCRYPTION_KEY must be provided in production "
                    "(no generated key file allowed)"
                )
        if problems:
            raise RuntimeError(
                "Insecure production configuration: " + "; ".join(problems)
            )
