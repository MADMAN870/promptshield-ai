import os
import re
import json
import hashlib
import logging
import uuid
from pathlib import Path
from datetime import datetime, timezone
from typing import List, Optional, Any

from app.core.config import settings

LOG_DIR = settings.LOG_DIR
LOG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
try:
    os.chmod(LOG_DIR, 0o700)
except Exception:
    pass

LOG_FILE = settings.AUDIT_LOG_FILE
LOG_FILE.touch(mode=0o600, exist_ok=True)
try:
    os.chmod(LOG_FILE, 0o600)
except Exception:
    pass

logger = logging.getLogger("promptshield.audit")
logger.setLevel(logging.INFO)
logger.propagate = False

if not logger.handlers:
    handler = logging.FileHandler(LOG_FILE)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)


def hash_text(text: str) -> str:
    """Compute SHA-256 hash of text for audit traceability without storing sensitive data."""
    if not text:
        return ""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sanitize_preview(text: str, max_chars: int = 50) -> str:
    """
    Produce a non-sensitive preview snippet:
    - Redacts potential passwords, tokens, keys
    - Truncates to max_chars to prevent sensitive prompt leakage
    """
    if not text:
        return ""

    # Redact common secrets patterns
    sanitized = re.sub(
        r"(bearer\s+)[A-Za-z0-9\-._~+/]+=*",
        r"\1[REDACTED]",
        text,
        flags=re.IGNORECASE
    )
    sanitized = re.sub(
        r"(key|token|secret|password|passwd|pwd)\s*[:=]\s*\S+",
        r"\1=[REDACTED]",
        sanitized,
        flags=re.IGNORECASE
    )

    sanitized = re.sub(
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
        "[REDACTED]",
        sanitized
    )
    sanitized = re.sub(r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED]", sanitized)
    sanitized = re.sub(r"-----BEGIN [^-]+-----.*?-----END [^-]+-----", "[REDACTED]", sanitized, flags=re.DOTALL)

    compact = " ".join(sanitized.split())
    if len(compact) > max_chars:
        return compact[:max_chars - 3] + "..."
    if len(compact) > 20:
        return compact[:17] + "..."
    return compact[:12] + ("..." if compact else "")


def log_security_audit(
    source: str,
    final_decision: str,
    detection_method: str,
    matched_rule_identifiers: List[str],
    risk_score: float,
    processing_time_ms: float,
    model_version: str = settings.MODEL_VERSION,
    request_id: Optional[str] = None,
    prompt_text: Optional[str] = None,
    extra: Optional[dict] = None
) -> dict:
    """
    Enhanced security audit logging fulfilling Priority 6:
    - Records detection method, rule identifiers, risk score, final decision,
      processing time, model version, request ID.
    - Uses SHA-256 hash and sanitized preview instead of storing complete sensitive prompts.
    """
    if request_id is None:
        request_id = str(uuid.uuid4())

    event = {
        "schema_version": "v7",
        "request_id": request_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": source,
        "final_decision": final_decision,
        "detection_method": detection_method,
        "matched_rule_identifiers": matched_rule_identifiers,
        "risk_score": round(risk_score, 4),
        "processing_time_ms": round(processing_time_ms, 2),
        "model_version": model_version,
        "prompt_hash": hash_text(prompt_text or ""),
        "prompt_preview": sanitize_preview(prompt_text or "")
    }

    if extra:
        event["metadata"] = extra

    logger.info(json.dumps(event))
    return event


def log_event(
    source: str,
    decision: str,
    reason: str,
    ml_detected: bool,
    rule_matches: list,
    request_id: Optional[str] = None,
    risk_score: float = 0.0,
    processing_time_ms: float = 0.0,
    matched_rule_identifiers: Optional[list] = None,
    prompt_text: Optional[str] = None
):
    """
    Backward-compatible wrapper for existing callers and tests.
    Also logs the improved structured audit event.
    """
    if matched_rule_identifiers is None:
        matched_rule_identifiers = rule_matches

    has_rules = len(rule_matches) > 0
    if has_rules and ml_detected:
        method = "both"
    elif has_rules:
        method = "rules"
    elif ml_detected:
        method = "ml"
    else:
        method = "none"

    return log_security_audit(
        source=source,
        final_decision=decision,
        detection_method=method,
        matched_rule_identifiers=matched_rule_identifiers,
        risk_score=risk_score,
        processing_time_ms=processing_time_ms,
        request_id=request_id,
        prompt_text=prompt_text if prompt_text is not None else reason
    )
