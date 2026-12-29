"""Runtime settings, read from environment variables (12-factor)."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ZTA_", extra="ignore")

    database_url: str | None = None          # None: in-memory store (tests, local demo)
    model_provider: str = "offline"          # "offline" or "bedrock"
    bedrock_model_id: str = "anthropic.claude-3-5-haiku-20241022-v1:0"
    aws_region: str = "us-east-1"
    # Local stand-in for the IdP and STS signing key. A demo value, not a secret.
    signing_key: str = "local-demo-signing-key-not-a-secret"
    assertion_ttl_seconds: int = 900         # identity assertion from the IdP stub (per session)
    scoped_token_ttl_seconds: int = 120      # per-call token, one tool and one resource
    device_max_age_seconds: int = 300        # posture older than this counts as no posture
    min_posture_score: int = 80


@lru_cache
def get_settings() -> Settings:
    return Settings()
