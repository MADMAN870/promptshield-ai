import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]

# Try loading .env if present
try:
    from dotenv import load_dotenv
    env_file = BASE_DIR / ".env"
    if env_file.exists():
        load_dotenv(env_file)
except ImportError:
    pass

def _load_admin_key() -> tuple[str, bool]:
    configured = os.getenv("ADMIN_API_KEY")
    if configured and configured.strip():
        return configured, False
    return secrets.token_urlsafe(32), True


class Settings:
    APP_NAME: str = "PromptShield AI"
    APP_VERSION: str = "0.7.0"

    RISK_BLOCK_THRESHOLD: float = float(os.getenv("RISK_BLOCK_THRESHOLD", "0.70"))
    RISK_FLAG_THRESHOLD: float = float(os.getenv("RISK_FLAG_THRESHOLD", "0.50"))

    MODEL_PATH: Path = BASE_DIR / os.getenv(
        "MODEL_PATH",
        "models/frozen/promptshield_svm_v7.joblib"
    )
    MODEL_VERSION: str = os.getenv("MODEL_VERSION", "promptshield-v7")

    ADMIN_API_KEY, ADMIN_KEY_IS_EPHEMERAL = _load_admin_key()

    RATE_LIMIT_ENABLED: bool = os.getenv("RATE_LIMIT_ENABLED", "true").lower() == "true"
    RATE_LIMIT_PER_MINUTE: int = int(os.getenv("RATE_LIMIT_PER_MINUTE", "60"))
    RATE_LIMIT_DB: Path = BASE_DIR / os.getenv("RATE_LIMIT_DB", "logs/rate_limits.sqlite3")

    MAX_REQUEST_SIZE_BYTES: int = int(os.getenv("MAX_REQUEST_SIZE_BYTES", str(1024 * 1024)))
    MAX_TEXT_LENGTH: int = int(os.getenv("MAX_TEXT_LENGTH", "20000"))

    OLLAMA_URL: str = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434/api/chat")
    OLLAMA_MODEL: str = os.getenv("OLLAMA_MODEL", "qwen3.5:4b")
    OLLAMA_TIMEOUT: int = int(os.getenv("OLLAMA_TIMEOUT", "180"))

    LOG_DIR: Path = BASE_DIR / os.getenv("LOG_DIR", "logs")
    AUDIT_LOG_FILE: Path = LOG_DIR / "security_audit.jsonl"

    OSV_API_URL: str = os.getenv("OSV_API_URL", "https://api.osv.dev/v1/querybatch")
    DEPENDENCY_SCAN_TIMEOUT: float = float(os.getenv("DEPENDENCY_SCAN_TIMEOUT", "15"))


settings = Settings()

if settings.ADMIN_KEY_IS_EPHEMERAL:
    import warnings
    warnings.warn(
        "ADMIN_API_KEY is not set; generated an ephemeral key for this process. "
        "Set ADMIN_API_KEY in the environment before exposing administrative endpoints.",
        RuntimeWarning,
        stacklevel=1,
    )
