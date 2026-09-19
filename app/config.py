from pydantic_settings import BaseSettings
from functools import lru_cache
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)


class Settings(BaseSettings):
    host: str = "0.0.0.0"
    port: int = 8000
    secret_key: str = "dev-secret-key-change-me-please-32chars"
    database_url: str = f"sqlite+aiosqlite:///{DATA_DIR / 'autopentest.db'}"
    encryption_key: str = ""
    openai_api_key: str = ""
    anthropic_api_key: str = ""
    google_api_key: str = ""
    max_concurrent_scans: int = 3

    class Config:
        env_file = ".env"
        extra = "ignore"


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()