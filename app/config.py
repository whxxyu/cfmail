"""Configuration loader for CFMail."""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _load_dotenv(env_path: Path) -> None:
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv(BASE_DIR / ".env")


@dataclass(frozen=True)
class Settings:
    api_token: str
    webhook_secret: str
    encryption_key: bytes
    domains: tuple[str, ...]
    retention_hours: int
    db_path: str
    host: str
    port: int
    max_payload_bytes: int
    recipient_rpm: int


def get_settings() -> Settings:
    domains_raw = os.getenv("CFMAIL_DOMAINS", "example.com")
    domains = tuple(d.strip().lower() for d in domains_raw.split(",") if d.strip())
    enc_raw = os.getenv("CFMAIL_ENCRYPTION_KEY", "").strip()
    enc_key = base64.urlsafe_b64decode(enc_raw) if enc_raw else b""
    return Settings(
        api_token=os.getenv("CFMAIL_API_TOKEN", ""),
        webhook_secret=os.getenv("CFMAIL_WEBHOOK_SECRET", ""),
        encryption_key=enc_key,
        domains=domains,
        retention_hours=int(os.getenv("CFMAIL_RETENTION_HOURS", "24")),
        db_path=os.getenv("CFMAIL_DB_PATH", str(BASE_DIR / "cfmail.db")),
        host=os.getenv("CFMAIL_HOST", "127.0.0.1"),
        port=int(os.getenv("CFMAIL_PORT", "8095")),
        max_payload_bytes=int(os.getenv("CFMAIL_MAX_PAYLOAD_BYTES", str(10 * 1024 * 1024))),
        recipient_rpm=int(os.getenv("CFMAIL_RECIPIENT_RPM", "30")),
    )
