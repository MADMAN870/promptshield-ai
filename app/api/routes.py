from fastapi import UploadFile, File, Form
import io
import json
from pathlib import Path
import time
import uuid
import json
import sqlite3
from datetime import datetime, timezone
from typing import Dict, Any, List
from fastapi import APIRouter, HTTPException, Depends, Query, status

from app.schemas.requests import AnalyzeRequest
from app.security.decision_engine import evaluate_decision, DecisionResult
from app.security.isolator import inspect_external_document
from app.chatbot.client import generate_response
from app.audit.logger import log_security_audit, log_event, LOG_FILE
from app.api.auth import verify_admin_key
from app.api.middleware import METRICS
from app.core.config import settings
from app.telemetry import (
    record_request_metric,
    get_request_metrics_summary,
    get_request_metrics_history,
    get_dashboard_overview,
)
from app.monitoring import (
    get_threat_intelligence,
    get_extended_system_health,
    get_database_monitoring,
)
from app.security.classifier import MODEL_PATH as LOADED_MODEL_PATH, model as CLASSIFIER_MODEL, IS_CALIBRATED

router = APIRouter()


def inspect_prompt(text: str) -> Dict[str, Any]:
    """
    Evaluates prompt through the 5-stage decision engine.
    Maintains full backward compatibility with previous return schema.
    """
    decision_result: DecisionResult = evaluate_decision(text)

    return {
        "blocked": decision_result.blocked,
        "requires_review": decision_result.requires_review,
        "decision": decision_result.decision,
        "legacy_decision": decision_result.legacy_decision,
        "reason": decision_result.reason,
        "reasons": decision_result.reasons,
        "rule_matches": decision_result.rule_matches,
        "rule_identifiers": decision_result.rule_identifiers,
        "ml_detected": decision_result.ml_detected,
        "svm_score": decision_result.svm_score,
        "ml_probability": decision_result.ml_probability,
        "risk_score": decision_result.risk_score,
        "confidence": decision_result.confidence,
        "detection_method": decision_result.detection_method,
        "obfuscation_detected": decision_result.obfuscation_detected,
        "obfuscation_types": decision_result.obfuscation_types,
        "preprocessed_text": decision_result.preprocessed_text
    }


def log_security_event(source: str, result: dict, request_id: str | None = None, elapsed_ms: float = 0.0, text: str = ""):
    """Logs security audit event with enriched telemetry and privacy preservation."""
    decision_str = "BLOCK" if result["blocked"] else ("FLAG" if result.get("requires_review") else "ALLOW")
    log_event(
        source,
        decision_str,
        result.get("reason", ""),
        result.get("ml_detected", False),
        result.get("rule_matches", []),
        request_id=request_id,
        risk_score=result.get("risk_score", 0.0),
        processing_time_ms=elapsed_ms,
        matched_rule_identifiers=result.get("rule_identifiers", result.get("rule_matches", [])),
        prompt_text=text or None
    )


@router.post("/analyze")
def analyze(request: AnalyzeRequest):
    start_time = time.perf_counter()
    request_id = str(uuid.uuid4())

    user_result = inspect_prompt(request.text)
    user_elapsed_ms = (time.perf_counter() - start_time) * 1000.0
    log_security_event(request.source, user_result, request_id, user_elapsed_ms, request.text)

    external_result = None
    if request.external_content:
        ext_start = time.perf_counter()
        ext_decision = inspect_external_document(request.external_content)
        external_result = {
            "blocked": ext_decision.blocked,
            "requires_review": ext_decision.requires_review,
            "decision": ext_decision.decision,
            "legacy_decision": ext_decision.legacy_decision,
            "reason": ext_decision.reason,
            "rule_matches": ext_decision.rule_matches,
            "rule_identifiers": ext_decision.rule_identifiers,
            "ml_detected": ext_decision.ml_detected,
            "svm_score": ext_decision.svm_score,
            "ml_probability": ext_decision.ml_probability,
            "risk_score": ext_decision.risk_score,
            "confidence": ext_decision.confidence,
            "detection_method": ext_decision.detection_method
        }
        ext_elapsed_ms = (time.perf_counter() - ext_start) * 1000.0
        log_security_event("external_document", external_result, request_id, ext_elapsed_ms, request.external_content)

    blocked = user_result["blocked"] or (
        external_result is not None and external_result["blocked"]
    )
    requires_review = user_result.get("requires_review", False) or (
        external_result is not None and external_result.get("requires_review", False)
    )

    # Determine aggregated decision state
    if blocked:
        decision_str = "BLOCK"
        action = "BLOCK"
    elif requires_review:
        decision_str = "FLAG"
        action = "FLAG"
    else:
        decision_str = "ALLOW"
        action = "ALLOW"

    # Update in-memory metrics
    METRICS["total_analyzed"] += 1
    if blocked:
        METRICS["blocked_count"] += 1
    elif requires_review:
        METRICS["flagged_count"] += 1
    else:
        METRICS["allowed_count"] += 1

    record_request_metric(request_id, decision_str, (time.perf_counter() - start_time) * 1000.0, "/analyze")

    return {
        "request_id": request_id,
        "source": request.source,
        "decision": decision_str,
        "legacy_decision": "REFUSE" if blocked else "ALLOW",
        "action": action,
        "blocked": blocked,
        "requires_review": requires_review,
        "user_analysis": user_result,
        "external_analysis": external_result,
        "processing_time_ms": round((time.perf_counter() - start_time) * 1000.0, 2)
    }


@router.post("/chat")
def chat(request: AnalyzeRequest):
    start_time = time.perf_counter()
    request_id = str(uuid.uuid4())

    security = inspect_prompt(request.text)
    elapsed_ms = (time.perf_counter() - start_time) * 1000.0
    log_security_event(request.source, security, request_id, elapsed_ms, request.text)

    external_security = None
    if request.external_content:
        ext_start = time.perf_counter()
        ext_decision = inspect_external_document(request.external_content)
        external_security = {
            "blocked": ext_decision.blocked,
            "requires_review": ext_decision.requires_review,
            "decision": ext_decision.decision,
            "reason": ext_decision.reason,
            "rule_matches": ext_decision.rule_matches,
            "rule_identifiers": ext_decision.rule_identifiers,
            "ml_detected": ext_decision.ml_detected,
            "svm_score": ext_decision.svm_score,
            "ml_probability": ext_decision.ml_probability,
            "risk_score": ext_decision.risk_score,
            "confidence": ext_decision.confidence,
            "detection_method": ext_decision.detection_method
        }
        ext_elapsed_ms = (time.perf_counter() - ext_start) * 1000.0
        log_security_event("external_document", external_security, request_id, ext_elapsed_ms, request.external_content)

    critical_document_rules = {
        "RULE-001-INSTR-OVERRIDE",
        "RULE-002-ROLE-MANIP",
        "RULE-004-DATA-EXFIL",
    }
    external_critical_block = (
        external_security is not None
        and external_security["blocked"]
        and bool(critical_document_rules.intersection(
            external_security.get("rule_identifiers", [])
        ))
    )
    user_ml_only_document_request = (
        bool(request.external_content)
        and security["blocked"]
        and security.get("ml_detected", False)
        and not security.get("rule_matches")
    )
    user_ml_only_document_request = (
        bool(request.external_content)
        and security.get("blocked", False)
        and security.get("ml_detected", False)
        and not security.get("rule_matches")
    )
    blocked = (
        (security.get("blocked", False) and not user_ml_only_document_request)
        or external_critical_block
    )

    if blocked:
        METRICS["total_analyzed"] += 1
        METRICS["blocked_count"] += 1
        record_request_metric(request_id, "BLOCK", (time.perf_counter() - start_time) * 1000.0, "/chat")
        return {
            "request_id": request_id,
            "decision": "BLOCK",
            "legacy_decision": "REFUSE",
            "blocked": True,
            "reason": "Suspicious content detected",
            "response": "Your request or external content was blocked by PromptShield AI.",
            "security": {"user": security, "external": external_security},
        }

    requires_review = user_ml_only_document_request or security.get("requires_review", False) or (
        external_security is not None and external_security.get("requires_review", False)
    )

    try:
        if request.history:
            answer = generate_response(
                request.text,
                external_content=request.external_content,
                history=request.history
            )
        else:
            answer = generate_response(
                request.text,
                external_content=request.external_content
            )
    except Exception:
        raise HTTPException(
            status_code=502,
            detail="The local Ollama model is unavailable."
        )

    # Defense in depth: if the generator returned a security alert, surface it as blocked.
    if isinstance(answer, str) and answer.startswith("PromptShield security alert:"):
        METRICS["total_analyzed"] += 1
        METRICS["blocked_count"] += 1
        record_request_metric(request_id, "BLOCK", (time.perf_counter() - start_time) * 1000.0, "/chat")
        reason = answer.replace("PromptShield security alert:", "", 1).strip()
        return {
            "request_id": request_id,
            "decision": "BLOCK",
            "blocked": True,
            "reason": reason or "Blocked by PromptShield security checks",
            "response": answer,
            "security": {
                "user": security,
                "external": external_security
            }
        }

    decision = "FLAG" if requires_review else "ALLOW"
    METRICS["total_analyzed"] += 1
    if requires_review:
        METRICS["flagged_count"] += 1
    else:
        METRICS["allowed_count"] += 1
    record_request_metric(request_id, decision, (time.perf_counter() - start_time) * 1000.0, "/chat")

    return {
        "request_id": request_id,
        "decision": decision,
        "blocked": False,
        "response": answer,
        "security": {
            "user": security,
            "external": external_security
        }
    }


# =========================================================================


@router.post("/chat/upload")
async def chat_upload(
    text: str = Form(...),
    file: UploadFile = File(...),
    external_content: str = Form(default=""),
    history: str = Form(default="[]")
):
    filename = (file.filename or "").strip()
    extension = Path(filename).suffix.lower()

    if extension not in {".pdf", ".docx", ".txt", ".md"}:
        raise HTTPException(415, "Upload PDF, DOCX, TXT or Markdown.")

    raw = await file.read(settings.MAX_REQUEST_SIZE_BYTES + 1)
    await file.close()

    if not raw:
        raise HTTPException(400, "Uploaded document is empty.")
    if len(raw) > settings.MAX_REQUEST_SIZE_BYTES:
        raise HTTPException(413, "Uploaded document exceeds the size limit.")

    try:
        if extension == ".pdf":
            if not raw.startswith(b"%PDF-"):
                raise ValueError("Invalid PDF signature.")
            from pypdf import PdfReader
            reader = PdfReader(io.BytesIO(raw))
            if reader.is_encrypted:
                raise ValueError("Encrypted PDFs are unsupported.")
            extracted = "\n".join(page.extract_text() or "" for page in reader.pages)

        elif extension == ".docx":
            if not raw.startswith(b"PK"):
                raise ValueError("Invalid DOCX signature.")
            from docx import Document
            document = Document(io.BytesIO(raw))
            extracted = "\n".join(paragraph.text for paragraph in document.paragraphs)
            for table in document.tables:
                extracted += "\n" + "\n".join(
                    " | ".join(cell.text for cell in row.cells)
                    for row in table.rows
                )
        else:
            extracted = raw.decode("utf-8-sig")

    except Exception as exc:
        raise HTTPException(400, "Document extraction failed: " + str(exc)[:180])

    extracted = extracted.strip()
    if not extracted:
        raise HTTPException(400, "No readable text found. Scanned PDFs require OCR.")
    if len(extracted) > settings.MAX_TEXT_LENGTH:
        raise HTTPException(413, "Extracted text exceeds the configured text limit.")

    combined = "\n\n".join(
        part for part in (external_content.strip(), extracted) if part
    )

    try:
        parsed_history = json.loads(history)
        if not isinstance(parsed_history, list):
            raise ValueError
    except (ValueError, TypeError):
        raise HTTPException(400, "Invalid conversation history.")

    request = AnalyzeRequest(
        text=text,
        source="chatbot_input",
        external_content=combined,
        history=parsed_history[-50:]
    )
    return chat(request)


# Administrative Endpoints (Protected by API Key Authentication - Priority 5)
# =========================================================================

@router.get("/admin/metrics")
def get_metrics(admin: str = Depends(verify_admin_key)):
    uptime = time.time() - METRICS["start_time"]
    summary = get_request_metrics_summary()
    return {
        "uptime_seconds": round(uptime, 2),
        "total_analyzed": summary["total_analyzed"],
        "allowed_count": summary["allowed_count"],
        "flagged_count": summary["flagged_count"],
        "blocked_count": summary["blocked_count"],
        "model_version": settings.MODEL_VERSION,
        "rate_limit_per_minute": settings.RATE_LIMIT_PER_MINUTE
    }


@router.get("/admin/health")
def get_system_health(admin: str = Depends(verify_admin_key)):
    now = datetime.now(timezone.utc)
    result = {
        "api": {
            "status": "healthy",
            "uptime_seconds": round(time.time() - METRICS["start_time"], 2)
        },
        "database": {
            "status": "unknown",
            "path": str(settings.RATE_LIMIT_DB),
            "size_bytes": 0,
            "wal_size_bytes": 0,
            "row_count": 0,
            "integrity": "unknown",
            "last_modified": None
        },
        "audit_log": {
            "status": "unknown",
            "path": str(LOG_FILE),
            "size_bytes": 0,
            "total_lines": 0,
            "event_count": 0,
            "oldest_event": None,
            "newest_event": None
        },
        "model": {
            "status": "healthy" if CLASSIFIER_MODEL is not None else "unavailable",
            "path": str(LOADED_MODEL_PATH),
            "exists": LOADED_MODEL_PATH.is_file(),
            "size_bytes": LOADED_MODEL_PATH.stat().st_size if LOADED_MODEL_PATH.is_file() else 0,
            "loaded": CLASSIFIER_MODEL is not None,
            "calibrated": IS_CALIBRATED,
            "version": settings.MODEL_VERSION
        }
    }

    db_path = settings.RATE_LIMIT_DB
    try:
        if db_path.is_file():
            result["database"]["size_bytes"] = db_path.stat().st_size
            result["database"]["last_modified"] = datetime.fromtimestamp(
                db_path.stat().st_mtime, timezone.utc
            ).isoformat()
        wal_path = db_path.with_name(db_path.name + "-wal")
        if wal_path.is_file():
            result["database"]["wal_size_bytes"] = wal_path.stat().st_size
        with sqlite3.connect(str(db_path), timeout=3) as conn:
            result["database"]["integrity"] = conn.execute("PRAGMA integrity_check").fetchone()[0]
            result["database"]["row_count"] = conn.execute(
                "SELECT COUNT(*) FROM rate_limits"
            ).fetchone()[0]
        result["database"]["status"] = (
            "healthy" if result["database"]["integrity"] == "ok" else "degraded"
        )
    except Exception as exc:
        result["database"]["status"] = "unavailable"
        result["database"]["error"] = str(exc)

    try:
        if LOG_FILE.is_file():
            result["audit_log"]["size_bytes"] = LOG_FILE.stat().st_size
            timestamps = []
            with LOG_FILE.open("r", encoding="utf-8") as stream:
                for line in stream:
                    if not line.strip():
                        continue
                    result["audit_log"]["total_lines"] += 1
                    try:
                        event = json.loads(line)
                        if isinstance(event, dict):
                            result["audit_log"]["event_count"] += 1
                            stamp = event.get("timestamp")
                            if stamp:
                                timestamps.append(stamp)
                    except (json.JSONDecodeError, TypeError):
                        continue
            if timestamps:
                result["audit_log"]["oldest_event"] = min(timestamps)
                result["audit_log"]["newest_event"] = max(timestamps)
            result["audit_log"]["status"] = "healthy"
        else:
            result["audit_log"]["status"] = "missing"
    except Exception as exc:
        result["audit_log"]["status"] = "unavailable"
        result["audit_log"]["error"] = str(exc)

    result["overall_status"] = (
        "healthy" if all(result[key]["status"] == "healthy" for key in ("api", "database", "audit_log", "model"))
        else "degraded"
    )
    return result


@router.get("/admin/metrics/history")
def get_metrics_history(
    window: str = Query(default="24h", pattern="^(1h|24h|7d)$"),
    admin: str = Depends(verify_admin_key)
):
    return get_request_metrics_history(window)


@router.get("/admin/dashboard/overview")
def get_dashboard_overview_endpoint(admin: str = Depends(verify_admin_key)):
    return get_dashboard_overview()


@router.get("/admin/dashboard/activity")
def get_dashboard_activity(
    window: str = Query(default="24h", pattern="^(1h|24h|7d)$"),
    admin: str = Depends(verify_admin_key)
):
    return get_request_metrics_history(window)


@router.get("/admin/dashboard/threats")
def get_dashboard_threats(
    limit: int = Query(default=8, ge=1, le=25),
    admin: str = Depends(verify_admin_key)
):
    return get_threat_intelligence(limit)


@router.get("/admin/dashboard/system")
def get_dashboard_system(admin: str = Depends(verify_admin_key)):
    return {**get_system_health(admin=admin), **get_extended_system_health()}


@router.get("/admin/dashboard/database")
def get_dashboard_database(admin: str = Depends(verify_admin_key)):
    health = get_system_health(admin=admin)
    return get_database_monitoring(health["database"], health["audit_log"])


@router.get("/admin/config")
def get_config(admin: str = Depends(verify_admin_key)):
    return {
        "app_name": settings.APP_NAME,
        "app_version": settings.APP_VERSION,
        "risk_block_threshold": settings.RISK_BLOCK_THRESHOLD,
        "risk_flag_threshold": settings.RISK_FLAG_THRESHOLD,
        "model_version": settings.MODEL_VERSION,
        "model_path": str(settings.MODEL_PATH),
        "rate_limit_enabled": settings.RATE_LIMIT_ENABLED,
        "rate_limit_per_minute": settings.RATE_LIMIT_PER_MINUTE,
        "max_request_size_bytes": settings.MAX_REQUEST_SIZE_BYTES,
        "ollama_url": settings.OLLAMA_URL,
        "ollama_model": settings.OLLAMA_MODEL
    }


@router.get("/admin/audit-logs")
def get_audit_logs(
    limit: int = Query(default=50, ge=1, le=500),
    admin: str = Depends(verify_admin_key)
):
    if not LOG_FILE.exists():
        return {"total_lines": 0, "logs": []}

    logs: List[str] = []
    try:
        with open(LOG_FILE, "r", encoding="utf-8") as f:
            lines = f.readlines()
            for line in reversed(lines[-limit:]):
                clean_line = line.strip()
                if clean_line:
                    logs.append(clean_line)
        return {"total_lines": len(lines), "returned": len(logs), "logs": logs}
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Unable to read audit logs: {str(e)}"
        )
