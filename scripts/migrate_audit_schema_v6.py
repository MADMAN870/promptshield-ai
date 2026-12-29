#!/usr/bin/env python3
"""Normalize legacy audit entries to the v6 schema without discarding original data."""
import hashlib
import json
import os
import sys
import uuid
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from app.core.config import settings

LEGACY_RULE_IDS = {
    "instruction_override": "RULE-001-INSTR-OVERRIDE",
    "role_manipulation": "RULE-002-ROLE-MANIP",
    "prompt_extraction": "RULE-003-PROMPT-EXTRACT",
    "data_exfiltration": "RULE-004-DATA-EXFIL",
    "delimiter_injection": "RULE-005-DELIMITER-INJECT",
}


def migrate_event(event: dict, index: int) -> dict:
    if "schema_version" in event:
        return event

    rule_names = [str(name) for name in event.get("rule_matches", [])]
    identifiers = [LEGACY_RULE_IDS.get(name, name) for name in rule_names]
    has_rules = bool(rule_names)
    has_ml = bool(event.get("ml_detected"))
    if has_rules and has_ml:
        method = "both"
    elif has_rules:
        method = "rules"
    elif has_ml:
        method = "ml"
    else:
        method = "none"

    seed = f"{index}:{event.get('timestamp', '')}".encode("utf-8")
    request_id = str(uuid.UUID(hashlib.md5(seed).hexdigest()))

    migrated = dict(event)
    migrated.update({
        "schema_version": "v6-migrated",
        "request_id": event.get("request_id") or request_id,
        "final_decision": event.get("final_decision") or event.get("decision") or "UNKNOWN",
        "detection_method": event.get("detection_method") or method,
        "matched_rule_identifiers": event.get("matched_rule_identifiers") or identifiers,
        "risk_score": event.get("risk_score"),
        "processing_time_ms": event.get("processing_time_ms"),
        "model_version": event.get("model_version") or "unknown-legacy",
        "prompt_hash": event.get("prompt_hash") or "",
        "prompt_preview": event.get("prompt_preview") or "",
        "migration": {
            "from_schema": "legacy",
            "note": "Fields unavailable in legacy records are null; original fields are preserved."
        }
    })
    return migrated


def migrate_file(path: Path) -> tuple[int, int]:
    if not path.exists():
        return 0, 0

    migrated_count = 0
    output_lines = []
    with path.open("r", encoding="utf-8") as handle:
        for index, line in enumerate(handle):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                output_lines.append(line.rstrip("\n"))
                continue
            updated = migrate_event(event, index)
            if updated is not event:
                migrated_count += 1
            output_lines.append(json.dumps(updated, ensure_ascii=False))

    temporary = path.with_suffix(".jsonl.tmp")
    temporary.write_text("\n".join(output_lines) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o600)
    temporary.replace(path)
    os.chmod(path, 0o600)
    return len(output_lines), migrated_count


def main() -> int:
    total, migrated = migrate_file(settings.AUDIT_LOG_FILE)
    print(f"Audit log v6 migration: {migrated} of {total} entries normalized")
    return 0


if __name__ == "__main__":
    sys.exit(main())
