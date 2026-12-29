import json
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from app.audit.logger import LOG_FILE
from app.api.middleware import get_db_monitor, get_request_error_summary
from app.core.config import settings
from app.security.rules import RULE_DEFINITIONS
from app.telemetry import get_latency_summary


CATEGORY_BY_RULE = {rule["id"]: rule["category"] for rule in RULE_DEFINITIONS}


def read_audit_events() -> list[dict]:
    if not LOG_FILE.exists():
        return []
    events = []
    with LOG_FILE.open("r", encoding="utf-8") as stream:
        for line in stream:
            try:
                event = json.loads(line)
                if isinstance(event, dict):
                    events.append(event)
            except (json.JSONDecodeError, TypeError):
                continue
    return events


def get_threat_intelligence(limit: int = 8) -> dict:
    events = read_audit_events()
    category_counter = Counter()
    rule_counter = Counter()
    recent_blocked = []
    attempts = 0

    for event in reversed(events):
        decision = str(event.get("final_decision", "")).upper()
        rules = event.get("matched_rule_identifiers") or []
        if decision in {"BLOCK", "FLAG"}:
            attempts += 1
        for rule in rules:
            rule_counter[rule] += 1
            category = CATEGORY_BY_RULE.get(rule)
            if category:
                category_counter[category] += 1
        if event.get("detection_method") in {"ml", "both"} and not rules:
            category_counter["ml_detected"] += 1
        if decision == "BLOCK" and len(recent_blocked) < limit:
            recent_blocked.append({
                "timestamp": event.get("timestamp"),
                "request_id": event.get("request_id"),
                "source": event.get("source"),
                "risk_score": event.get("risk_score", 0),
                "detection_method": event.get("detection_method", "none"),
                "rules": rules,
                "preview": event.get("prompt_preview", ""),
                "model_version": event.get("model_version"),
            })

    categories = {
        "prompt_injection": attempts,
        "instruction_override": category_counter["instruction_override"],
        "role_manipulation": category_counter["role_manipulation"],
        "prompt_extraction": category_counter["prompt_extraction"],
        "data_exfiltration": category_counter["data_exfiltration"],
        "delimiter_injection": category_counter["delimiter_injection"],
        "ml_detected": category_counter["ml_detected"],
    }
    top_rules = [
        {"rule": rule, "count": count, "category": CATEGORY_BY_RULE.get(rule, "unknown")}
        for rule, count in rule_counter.most_common(limit)
    ]
    return {
        "prompt_injection_attempts": attempts,
        "categories": categories,
        "top_rules": top_rules,
        "recent_blocked": recent_blocked,
    }


def get_ollama_health() -> dict:
    base_url = settings.OLLAMA_URL.rstrip("/")
    for suffix in ("/api/chat", "/api/generate"):
        if base_url.endswith(suffix):
            base_url = base_url[:-len(suffix)]
            break
    url = base_url + "/api/tags"
    try:
        with urllib.request.urlopen(url, timeout=1.0) as response:
            payload = json.load(response)
        models = [item.get("name", "") for item in payload.get("models", [])]
        available = any(settings.OLLAMA_MODEL == name or name.startswith(settings.OLLAMA_MODEL + ":") for name in models)
        return {
            "status": "healthy" if available else "degraded",
            "reachable": True,
            "url": settings.OLLAMA_URL,
            "selected_model": settings.OLLAMA_MODEL,
            "model_available": available,
            "models_count": len(models),
            "error": None,
        }
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        return {
            "status": "unavailable",
            "reachable": False,
            "url": settings.OLLAMA_URL,
            "selected_model": settings.OLLAMA_MODEL,
            "model_available": False,
            "models_count": 0,
            "error": str(exc)[:200],
        }


def get_memory_usage() -> dict:
    meminfo = Path("/proc/meminfo")
    if not meminfo.exists():
        return {"status": "unavailable", "total_bytes": 0, "available_bytes": 0, "used_percent": 0.0}
    values = {}
    with meminfo.open("r", encoding="utf-8") as stream:
        for line in stream:
            key, _, rest = line.partition(":")
            if key in {"MemTotal", "MemAvailable"}:
                values[key] = int(rest.strip().split()[0]) * 1024
    total = values.get("MemTotal", 0)
    available = values.get("MemAvailable", total)
    used_percent = round(((total - available) / total) * 100, 2) if total else 0.0
    return {
        "status": "degraded" if used_percent >= 90 else "healthy",
        "total_bytes": total,
        "available_bytes": available,
        "used_percent": used_percent,
    }


def get_cpu_usage() -> dict:
    stat = Path("/proc/stat")
    if not stat.exists():
        return {"status": "unavailable", "used_percent": 0.0}

    def read_cpu_line() -> tuple[float, float]:
        with stat.open("r", encoding="utf-8") as stream:
            parts = [float(value) for value in stream.readline().split()[1:]]
        idle = parts[3] + parts[4]
        return sum(parts), idle

    total_before, idle_before = read_cpu_line()
    time.sleep(0.1)
    total_after, idle_after = read_cpu_line()
    total_delta = total_after - total_before
    idle_delta = idle_after - idle_before
    used_percent = round((1 - idle_delta / total_delta) * 100, 2) if total_delta else 0.0
    return {
        "status": "degraded" if used_percent >= 90 else "healthy",
        "used_percent": used_percent,
    }


def get_extended_system_health() -> dict:
    return {
        "ollama": get_ollama_health(),
        "memory": get_memory_usage(),
        "cpu": get_cpu_usage(),
        "latency": get_latency_summary(),
        "errors": get_request_error_summary(),
        "database_monitor": get_db_monitor(),
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


def get_database_monitoring(database: dict, audit_log: dict) -> dict:
    monitor = get_db_monitor()
    return {
        **database,
        "connection_errors": monitor["errors"],
        "last_error": monitor["last_error"],
        "last_successful_operation": monitor["last_success"] or database.get("last_modified"),
        "audit_event_count": audit_log.get("event_count", 0),
        "latest_audit_event": audit_log.get("newest_event"),
    }
