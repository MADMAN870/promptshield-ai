import json
import os
import threading
from datetime import datetime, timezone
from app.core.config import settings

METRICS_FILE = settings.LOG_DIR / "request_metrics.jsonl"
_LOCK = threading.Lock()

settings.LOG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
METRICS_FILE.touch(mode=0o600, exist_ok=True)
try:
    os.chmod(METRICS_FILE, 0o600)
except OSError:
    pass


def record_request_metric(request_id: str, decision: str, processing_time_ms: float, route: str) -> None:
    decision = decision.upper()
    if decision not in {"ALLOW", "FLAG", "BLOCK"}:
        raise ValueError("Invalid request decision")

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "request_id": request_id,
        "decision": decision,
        "processing_time_ms": round(float(processing_time_ms), 2),
        "route": route
    }
    payload = (json.dumps(record, separators=(",", ":")) + chr(10)).encode("utf-8")

    with _LOCK:
        fd = os.open(METRICS_FILE, os.O_WRONLY | os.O_APPEND)
        try:
            os.write(fd, payload)
        finally:
            os.close(fd)


def read_request_metrics() -> list[dict]:
    records = []
    if not METRICS_FILE.exists():
        return records

    with _LOCK:
        with METRICS_FILE.open("r", encoding="utf-8") as stream:
            for line in stream:
                try:
                    item = json.loads(line)
                    if item.get("decision") in {"ALLOW", "FLAG", "BLOCK"}:
                        records.append(item)
                except (json.JSONDecodeError, AttributeError):
                    continue
    return records


def get_request_metrics_summary() -> dict:
    records = read_request_metrics()
    return {
        "total_analyzed": len(records),
        "allowed_count": sum(r["decision"] == "ALLOW" for r in records),
        "flagged_count": sum(r["decision"] == "FLAG" for r in records),
        "blocked_count": sum(r["decision"] == "BLOCK" for r in records)
    }


def _record_epoch(record: dict) -> float | None:
    try:
        stamp = datetime.fromisoformat(record["timestamp"].replace("Z", "+00:00"))
        return stamp.timestamp()
    except (KeyError, TypeError, ValueError, AttributeError):
        return None


def get_dashboard_overview() -> dict:
    records = read_request_metrics()
    summary = get_request_metrics_summary()

    total = summary["total_analyzed"]
    blocked = summary["blocked_count"]
    flagged = summary["flagged_count"]
    allowed = summary["allowed_count"]

    now = datetime.now(timezone.utc).timestamp()
    windows = {
        "last_24h": (now - 86400, now),
        "previous_24h": (now - 172800, now - 86400),
    }
    comparison = {}
    for name, (start, end) in windows.items():
        scoped = [
            record for record in records
            if (epoch := _record_epoch(record)) is not None and start <= epoch < end
        ]
        decision_counts = {decision: 0 for decision in ("ALLOW", "FLAG", "BLOCK")}
        for record in scoped:
            decision_counts[record["decision"]] += 1
        comparison[name] = {
            "total": len(scoped),
            "allowed": decision_counts["ALLOW"],
            "flagged": decision_counts["FLAG"],
            "blocked": decision_counts["BLOCK"],
            "block_rate": round(decision_counts["BLOCK"] / len(scoped), 4) if scoped else 0.0,
            "attack_rate": round(
                (decision_counts["BLOCK"] + decision_counts["FLAG"]) / len(scoped), 4
            ) if scoped else 0.0,
        }

    return {
        **summary,
        "block_rate": round(blocked / total, 4) if total else 0.0,
        "attack_rate": round((blocked + flagged) / total, 4) if total else 0.0,
        "comparison": comparison,
    }


def get_latency_summary() -> dict:
    values = sorted(
        float(record["processing_time_ms"])
        for record in read_request_metrics()
        if isinstance(record.get("processing_time_ms"), (int, float))
    )
    if not values:
        return {"samples": 0, "average_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "max_ms": 0.0}

    def percentile(fraction: float) -> float:
        index = min(len(values) - 1, int(len(values) * fraction))
        return round(values[index], 2)

    return {
        "samples": len(values),
        "average_ms": round(sum(values) / len(values), 2),
        "p50_ms": percentile(0.50),
        "p95_ms": percentile(0.95),
        "max_ms": round(values[-1], 2),
    }


def get_request_metrics_history(window: str = "24h") -> dict:
    intervals = {
        "1h": (60, 60),
        "24h": (24, 3600),
        "7d": (7, 86400)
    }
    if window not in intervals:
        raise ValueError("Unsupported metrics window")

    count, interval = intervals[window]
    now = datetime.now(timezone.utc)
    end_epoch = int(now.timestamp() // interval) * interval
    starts = [end_epoch - (count - 1 - i) * interval for i in range(count)]

    buckets = {
        stamp: {"allowed": 0, "flagged": 0, "blocked": 0, "total": 0}
        for stamp in starts
    }

    for record in read_request_metrics():
        try:
            stamp = datetime.fromisoformat(record["timestamp"].replace("Z", "+00:00"))
            epoch = int(stamp.timestamp() // interval) * interval
            if epoch in buckets:
                decision = record["decision"].lower()
                key = {"allow": "allowed", "flag": "flagged", "block": "blocked"}.get(decision)
                if key is None:
                    continue
                buckets[epoch][key] += 1
                buckets[epoch]["total"] += 1
        except (KeyError, TypeError, ValueError):
            continue

    return {
        "window": window,
        "interval_seconds": interval,
        "points": [
            {
                "timestamp": datetime.fromtimestamp(stamp, timezone.utc).isoformat(),
                **buckets[stamp]
            }
            for stamp in starts
        ]
    }
