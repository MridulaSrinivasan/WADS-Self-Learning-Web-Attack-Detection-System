"""Application configuration."""

from typing import Optional
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env", case_sensitive=False, protected_namespaces=("settings_",)
    )

    # App metadata
    app_name: str = Field(default="Web Attack Detection System")
    app_debug: bool = Field(default=False)
    app_version: str = "1.0.0"
    api_version: str = Field(default="v1")

    # Database
    database_url: str = Field(default="postgresql+asyncpg://user:password@localhost/db")
    database_echo: bool = Field(default=False)

    # Redis
    redis_url: str = Field(default="redis://localhost:6379/0")

    # Security
    secret_key: str = Field(default="change-me-in-production-secret")
    cors_origins: str = Field(default="http://localhost:5173,http://localhost:3000")
    admin_username: Optional[str] = Field(default=None)
    admin_password_hash: Optional[str] = Field(default=None)
    access_token_expire_minutes: int = Field(default=30)

    # Proxy
    proxy_upstream_url: str = Field(default="http://juice-shop:3000")
    proxy_timeout_seconds: int = Field(default=30)
    proxy_max_forward_body_bytes: int = Field(default=10485760)
    proxy_capture_max_size: int = Field(default=1048576)
    proxy_persistence_fail_open: bool = Field(default=True)
    proxy_response_capture_max_size: int = Field(default=1048576)
    fingerprint_secret: str = Field(default="change-me-in-production-fingerprint-secret")

    @property
    def protected_target_url(self) -> str:
        """Legacy name for backward compatibility."""
        return self.proxy_upstream_url

    @property
    def proxy_timeout(self) -> int:
        """Legacy name for backward compatibility."""
        return self.proxy_timeout_seconds

    @property
    def proxy_max_body_size(self) -> int:
        """Legacy name for backward compatibility."""
        return self.proxy_max_forward_body_bytes

    # Logging
    log_level: str = Field(default="INFO")
    log_format: str = Field(default="json")
    log_file: Optional[str] = Field(default=None)

    # Feature flags
    enable_ml: bool = Field(default=True)
    enable_behavioral_detection: bool = Field(default=True)
    enable_correlation: bool = Field(default=True)

    # Risk thresholds
    risk_low_threshold: int = Field(default=29)
    risk_medium_threshold: int = Field(default=59)
    risk_high_threshold: int = Field(default=79)

    # Behavioral detection thresholds
    behavior_request_rate_threshold: int = Field(default=100)
    behavior_failed_auth_threshold: int = Field(default=5)
    behavior_unique_endpoints_threshold: int = Field(default=20)
    behavior_window_seconds: int = Field(default=300)

    # ML
    ml_model_check_interval: int = Field(default=300)
    ml_fallback_to_rules: bool = Field(default=True)
    ml_enabled: bool = Field(default=True)
    active_model_version: Optional[str] = Field(default=None)
    ml_model_name: str = Field(default="http_request_random_forest")
    models_dir: str = Field(
        default_factory=lambda: str(Path(__file__).resolve().parents[3] / "models")
    )
    ml_attack_probability_threshold: float = Field(default=0.75)
    anomaly_threshold: float = Field(default=0.65)
    ml_weight: float = Field(default=0.25)
    rule_weight: float = Field(default=0.55)
    behavior_weight: float = Field(default=0.20)
    normal_request_risk_cap: float = Field(default=5.0)
    minimum_model_macro_f1: float = Field(default=0.70)
    maximum_model_false_positive_rate: float = Field(default=0.10)
    model_fail_open: bool = Field(default=True)
    auto_retrain_enabled: bool = Field(default=False)
    retrain_min_feedback_samples: int = Field(default=100)
    trusted_internal_hosts: str = Field(default="demo-shop,juice-shop")

    @property
    def database_async_url(self) -> str:
        """Return async database URL."""
        if "postgresql" in self.database_url and "asyncpg" not in self.database_url:
            return self.database_url.replace("postgresql://", "postgresql+asyncpg://")
        return self.database_url


@lru_cache()
def get_settings() -> Settings:
    """Get cached settings instance."""
    return Settings()
