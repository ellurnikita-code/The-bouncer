import os
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)
load_dotenv(BASE_DIR / ".env")

GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "").strip()
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "").strip()
TOKEN_PATH = DATA_DIR / "token.json"
DB_PATH = DATA_DIR / "bouncer.db"

LLM_PROVIDER = os.getenv("LLM_PROVIDER", "none").strip().lower()
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "").strip()
OPENAI_BASE_URL = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o-mini").strip()
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.1").strip()

POLL_MINUTES = int(os.getenv("POLL_MINUTES", "15"))
DIGEST_HOUR = int(os.getenv("DIGEST_HOUR", "6"))
TIMEZONE = os.getenv("TIMEZONE", "UTC").strip()
OWNER_NAME = os.getenv("OWNER_NAME", "there").strip() or "there"
AUTO_ARCHIVE_THREATS = os.getenv("AUTO_ARCHIVE_THREATS", "false").strip().lower() == "true"
EMAIL_REPLY_TRIGGER = os.getenv("EMAIL_REPLY_TRIGGER", "").strip()
GAME_UNLOCK_TRIGGER = os.getenv("GAME_UNLOCK_TRIGGER", "GAME-ON-42").strip()
HOST = os.getenv("HOST", "127.0.0.1").strip()
PORT = int(os.getenv("PORT", "8000"))

if LLM_PROVIDER not in {"none", "openai", "ollama"}:
    raise ValueError("LLM_PROVIDER must be one of: none, openai, ollama")
if POLL_MINUTES < 1:
    raise ValueError("POLL_MINUTES must be at least 1")
if not 0 <= DIGEST_HOUR <= 23:
    raise ValueError("DIGEST_HOUR must be between 0 and 23")
if not 1 <= PORT <= 65535:
    raise ValueError("PORT must be between 1 and 65535")
try:
    ZoneInfo(TIMEZONE)
except ZoneInfoNotFoundError as exc:
    raise ValueError(f"Unknown TIMEZONE: {TIMEZONE}") from exc
if LLM_PROVIDER == "openai" and not OPENAI_API_KEY:
    raise ValueError("OPENAI_API_KEY is required when LLM_PROVIDER=openai")
