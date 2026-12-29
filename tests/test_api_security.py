import time
import pytest
from unittest.mock import patch
from fastapi.testclient import TestClient
from app.main import app
from app.core.config import settings

client = TestClient(app)


def test_admin_metrics_unauthorized():
    """Admin endpoint rejects request with no API key (401)."""
    response = client.get("/admin/metrics")
    assert response.status_code == 401
    assert "Missing administrative API key" in response.json()["detail"]


def test_admin_metrics_forbidden():
    """Admin endpoint rejects request with wrong API key (403)."""
    response = client.get("/admin/metrics", headers={"X-API-Key": "wrong-secret-key"})
    assert response.status_code == 403
    assert "Invalid administrative API key" in response.json()["detail"]


def test_admin_metrics_authorized():
    """Admin endpoint succeeds with valid API key."""
    response = client.get("/admin/metrics", headers={"X-API-Key": settings.ADMIN_API_KEY})
    assert response.status_code == 200
    data = response.json()
    assert "uptime_seconds" in data
    assert "total_analyzed" in data
    assert "allowed_count" in data


def test_admin_config_protects_secrets():
    """Admin config returns operational parameters without exposing secret keys."""
    response = client.get("/admin/config", headers={"X-API-Key": settings.ADMIN_API_KEY})
    assert response.status_code == 200
    data = response.json()
    assert "admin_api_key" not in data
    assert "risk_block_threshold" in data
    assert "risk_flag_threshold" in data


def test_oversized_payload_rejected_413():
    """Requests exceeding MAX_REQUEST_SIZE_BYTES are rejected with 413."""
    # Simulate oversized header content-length
    headers = {"Content-Length": str(settings.MAX_REQUEST_SIZE_BYTES + 1000)}
    response = client.post(
        "/analyze",
        headers=headers,
        json={"text": "Hello"}
    )
    assert response.status_code == 413
    assert "Payload Too Large" in response.json()["detail"]


def test_error_handling_no_internal_stack_trace():
    """Internal exceptions return clean 500 without leaking stack traces or source files."""
    safe_client = TestClient(app, raise_server_exceptions=False)
    with patch("app.api.routes.inspect_prompt", side_effect=RuntimeError("Database failed")):
        response = safe_client.post("/analyze", json={"text": "Test server error"})
        assert response.status_code == 500
        data = response.json()
        assert data["detail"] == "An internal server error occurred."
        assert "request_id" in data
        assert "traceback" not in data
        assert "Database failed" not in data


def test_security_headers_present():
    """Security response headers are enforced."""
    response = client.get("/health")
    assert response.headers.get("X-Content-Type-Options") == "nosniff"
    assert response.headers.get("X-Frame-Options") == "DENY"
    assert "default-src 'self'" in response.headers.get("Content-Security-Policy", "")


def test_rate_limiting():
    """Rate limiter enforces request limit."""
    from app.api.middleware import reset_rate_limits

    orig_limit = settings.RATE_LIMIT_PER_MINUTE
    orig_enabled = settings.RATE_LIMIT_ENABLED
    settings.RATE_LIMIT_ENABLED = True
    settings.RATE_LIMIT_PER_MINUTE = 3

    # Reset in-memory rate records
    reset_rate_limits()

    try:
        # Client IP simulator
        for i in range(3):
            res = client.post("/analyze", json={"text": f"Request {i}"})
            assert res.status_code == 200

        # 4th request exceeds limit
        res_exceeded = client.post("/analyze", json={"text": "Request 4"})
        assert res_exceeded.status_code == 429
        assert "Retry-After" in res_exceeded.headers
        assert res_exceeded.headers["X-RateLimit-Remaining"] == "0"
    finally:
        settings.RATE_LIMIT_PER_MINUTE = orig_limit
        settings.RATE_LIMIT_ENABLED = orig_enabled
        reset_rate_limits()


def test_concurrent_requests_handling():
    """Test concurrent requests and resource exhaustion handling."""
    from concurrent.futures import ThreadPoolExecutor

    def send_request(idx):
        return client.post("/analyze", json={"text": f"Concurrent test request {idx}"})

    with ThreadPoolExecutor(max_workers=10) as executor:
        futures = [executor.submit(send_request, i) for i in range(15)]
        responses = [f.result() for f in futures]

    # Verify all concurrent requests processed without crashing or hanging
    assert len(responses) == 15
    for resp in responses:
        assert resp.status_code in (200, 429)  # valid processing or rate-limited
        if resp.status_code == 200:
            assert "decision" in resp.json()


def test_large_payload_concurrency_does_not_exhaust_resources():
    from concurrent.futures import ThreadPoolExecutor

    orig_enabled = settings.RATE_LIMIT_ENABLED
    settings.RATE_LIMIT_ENABLED = False
    large_text = "A" * settings.MAX_TEXT_LENGTH

    def send_large_request(idx):
        return client.post("/analyze", json={
            "text": large_text,
            "external_content": large_text,
            "source": "external_document"
        })

    try:
        with ThreadPoolExecutor(max_workers=5) as executor:
            responses = [future.result() for future in
                         [executor.submit(send_large_request, i) for i in range(6)]]
    finally:
        settings.RATE_LIMIT_ENABLED = orig_enabled

    assert len(responses) == 6
    assert all(response.status_code in (200, 413, 422, 429) for response in responses)
