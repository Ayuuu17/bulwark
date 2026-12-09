"""Settings, read from environment variables so nothing secret lives in the code."""

import os
import re
import secrets
from pathlib import Path

APP_NAME = os.getenv("APP_NAME", "Bulwark")
APP_SLUG = re.sub(r"[^a-z0-9]", "", APP_NAME.lower()) or "bulwark"

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"
DATA_DIR = Path(os.getenv("DATA_DIR", BASE_DIR / "data"))
DB_PATH = DATA_DIR / "app.db"  # fixed name, so renaming the product doesn't orphan the data

# Postgres connection string. When set, it replaces the SQLite file. Required on serverless hosts;
# Neon (Vercel Marketplace) injects DATABASE_URL, some older integrations use POSTGRES_URL.
DATABASE_URL = os.getenv("DATABASE_URL") or os.getenv("POSTGRES_URL") or ""

# Serverless platforms (Vercel, Lambda...) run code from a read-only directory, freeze the process
# once a response is sent, and give each instance its own throwaway disk. On them, scans run inside
# the request and nothing is written next to the code. VERCEL=1 is set by Vercel itself.
ON_VERCEL = bool(os.getenv("VERCEL"))
SERVERLESS = ON_VERCEL or os.getenv("SCAN_MODE") == "inline" or not os.access(BASE_DIR, os.W_OK)

# Lets you scan localhost / private IPs while developing. Never enable in production:
# it would let anyone use your server to reach your internal network.
ALLOW_PRIVATE_TARGETS = os.getenv("ALLOW_PRIVATE_TARGETS", "0") == "1"

SCANS_PER_HOUR = int(os.getenv("SCANS_PER_HOUR", "20"))
VERIFICATION_TTL_DAYS = int(os.getenv("VERIFICATION_TTL_DAYS", "30"))

# Vercel refuses request bodies over 4.5 MB before they reach the app, so say so up front there.
MAX_CODE_UPLOAD_BYTES = int(os.getenv("MAX_CODE_UPLOAD_MB", "4" if SERVERLESS else "100")) * 1_000_000

# AI deep code review. Works with any OpenAI-compatible chat API, e.g.
#   OpenAI      AI_BASE_URL=https://api.openai.com/v1
#   Gemini      AI_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai
#   OpenRouter  AI_BASE_URL=https://openrouter.ai/api/v1
#   Ollama      AI_BASE_URL=http://localhost:11434/v1   (no key; code never leaves your server)
# Leave AI_MODEL empty to turn AI review off.
AI_BASE_URL = os.getenv("AI_BASE_URL", "").rstrip("/")
AI_API_KEY = os.getenv("AI_API_KEY", "")
AI_MODEL = os.getenv("AI_MODEL", "")
AI_ENABLED = bool(AI_BASE_URL and AI_MODEL)
# Serverless scans must finish inside one request (vercel.json allows 60s), so review fewer files,
# more of them at once, with a shorter timeout.
AI_MAX_FILES = int(os.getenv("AI_MAX_FILES", "8" if SERVERLESS else "20"))  # files per scan (cost control)
AI_BATCH_CHARS = int(os.getenv("AI_BATCH_CHARS", "24000"))  # code per request; lower it for small local models
AI_CONCURRENCY = int(os.getenv("AI_CONCURRENCY", "4" if SERVERLESS else "2"))
AI_TIMEOUT = float(os.getenv("AI_TIMEOUT", "40" if SERVERLESS else "300"))

AI_PROVIDER_NAME = os.getenv("AI_PROVIDER_NAME", "")  # shown in the Privacy Policy, e.g. "OpenAI"

# Public address of the site (used in password-reset emails and security.txt). On Vercel it defaults
# to the project's production domain, which Vercel provides.
_VERCEL_PRODUCTION_HOST = os.getenv("VERCEL_PROJECT_PRODUCTION_URL", "")
PUBLIC_URL = (os.getenv("PUBLIC_URL")
              or (f"https://{_VERCEL_PRODUCTION_HOST}" if _VERCEL_PRODUCTION_HOST else "http://127.0.0.1:8000")
              ).rstrip("/")

# Vercel sends this as "Authorization: Bearer <secret>" when it runs the daily cleanup job.
CRON_SECRET = os.getenv("CRON_SECRET", "")

# Business details shown in the Terms, Privacy Policy and security.txt. Fill these in before launch.
LEGAL_ENTITY = os.getenv("LEGAL_ENTITY", "[Your company name]")
CONTACT_EMAIL = os.getenv("CONTACT_EMAIL", "[contact email]")
SECURITY_EMAIL = os.getenv("SECURITY_EMAIL", CONTACT_EMAIL)
PRIVACY_EMAIL = os.getenv("PRIVACY_EMAIL", CONTACT_EMAIL)
GOVERNING_LAW = os.getenv("GOVERNING_LAW", "[your state / country]")
LEGAL_EFFECTIVE_DATE = os.getenv("LEGAL_EFFECTIVE_DATE", "[effective date]")
HOSTING_PROVIDER = os.getenv("HOSTING_PROVIDER", "[hosting provider]")
EMAIL_PROVIDER = os.getenv("EMAIL_PROVIDER", "[email provider]")
TERMS_VERSION = os.getenv("TERMS_VERSION", "2026-10-20")  # bump when the Terms change; stored per user

# Reports older than this are deleted automatically (0 keeps them until the user deletes them).
RETENTION_DAYS = int(os.getenv("RETENTION_DAYS", "90"))

# Outgoing email for password resets (any SMTP provider: Postmark, Resend, SES, Mailgun...).
SMTP_HOST = os.getenv("SMTP_HOST", "")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
MAIL_FROM = os.getenv("MAIL_FROM", "")

USER_AGENT = f"{APP_NAME}-Scanner/1.0 (security configuration check)"
HTTP_TIMEOUT = float(os.getenv("HTTP_TIMEOUT", "10"))
MAX_BODY_BYTES = 2_000_000
MAX_UPLOAD_BYTES = 5_000_000


def _load_secret() -> str:
    env = os.getenv("SECRET_KEY")
    if env:
        return env
    if SERVERLESS:
        # Nowhere persistent to keep a generated key, and a new one per instance would break every
        # verification token. The app serves a setup page until SECRET_KEY is set (see setup_blockers).
        return ""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    key_file = DATA_DIR / "secret.key"
    if not key_file.exists():
        key_file.write_text(secrets.token_hex(32))
        key_file.chmod(0o600)
    return key_file.read_text().strip()


SECRET_KEY = _load_secret()

# Production = anything not served from localhost. Set PUBLIC_URL and the app checks itself on boot.
IS_PRODUCTION = not any(host in PUBLIC_URL for host in ("localhost", "127.0.0.1", "[::1]"))


def setup_blockers() -> list[str]:
    """Settings the app can't run without on this host. While any are missing it serves a setup page
    instead of crashing, so the cause is visible in the browser, not only in the logs."""
    if not SERVERLESS:
        return []
    missing = []
    if not DATABASE_URL:
        missing.append("DATABASE_URL")
    if not os.getenv("SECRET_KEY"):
        missing.append("SECRET_KEY")
    return missing


def startup_problems() -> list[str]:
    """Settings that are unsafe or incomplete for a public deployment."""
    problems = []
    if not IS_PRODUCTION:
        return problems
    if SERVERLESS and not CRON_SECRET:
        problems.append("CRON_SECRET isn't set, so the daily cleanup job can't authenticate. Old reports are "
                        "still deleted whenever a new instance starts, but less predictably.")
    if ALLOW_PRIVATE_TARGETS:
        problems.append("ALLOW_PRIVATE_TARGETS is on. Anyone could use your scanner to reach your internal "
                        "network. Remove it before going live.")
    if not os.getenv("SECRET_KEY") and not SERVERLESS:
        problems.append("SECRET_KEY isn't set, so it was generated into DATA_DIR. That's fine for one server "
                        "with a persistent disk, but set it explicitly before scaling to several.")
    if not PUBLIC_URL.startswith("https://"):
        problems.append("PUBLIC_URL isn't https://. Login cookies need HTTPS to be marked Secure.")
    for name, value in (("LEGAL_ENTITY", LEGAL_ENTITY), ("CONTACT_EMAIL", CONTACT_EMAIL),
                        ("GOVERNING_LAW", GOVERNING_LAW), ("LEGAL_EFFECTIVE_DATE", LEGAL_EFFECTIVE_DATE)):
        if value.startswith("["):
            problems.append(f"{name} is still a placeholder; it appears in your public legal pages.")
    if not (SMTP_HOST and MAIL_FROM):
        problems.append("Email isn't configured (SMTP_HOST, MAIL_FROM), so password resets can't be sent.")
    if AI_ENABLED and not AI_PROVIDER_NAME:
        problems.append("AI review is on but AI_PROVIDER_NAME is empty; your Privacy Policy should name the "
                        "provider that receives customer code.")
    return problems
