# config.py
from pydantic_settings import BaseSettings
from pydantic import Field
from typing import Optional
import secrets

class Settings(BaseSettings):
    # Database
    database_url: str = Field(default="sqlite:///./passkey_auth.db")
    
    # Redis
    redis_url: str = Field(default="redis://localhost:6379")
    
    # JWT
    secret_key: str = Field(default_factory=lambda: secrets.token_urlsafe(32))
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 30
    refresh_token_expire_minutes: int = 60 * 24 * 7  # 7 days
    
    # WebAuthn
    rp_id: str = Field(default="localhost")
    rp_name: str = Field(default="Passkey Auth Demo")
    rp_origin: str = Field(default="http://localhost:8000")
    
    # Security
    rate_limit_per_minute: int = 60
    max_login_attempts: int = 5
    lockout_duration_minutes: int = 15
    
    # Email (optional)
    smtp_host: Optional[str] = None
    smtp_port: Optional[int] = None
    smtp_username: Optional[str] = None
    smtp_password: Optional[str] = None
    
    # Environment
    environment: str = Field(default="development")
    debug: bool = Field(default=True)
    
    class Config:
        env_file = ".env"

settings = Settings()