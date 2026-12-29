from unittest.mock import Mock, patch

from scripts import security_audit


def test_osv_advisory_is_reported():
    count = len(security_audit._installed_versions())
    vulnerable = {
        "results": [{"vulns": [{"id": "GHSA-TEST-XXXX"}]}]
        + [{"vulns": []} for _ in range(max(0, count - 1))]
    }
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = vulnerable
    with patch.object(security_audit.requests, "post", return_value=response):
        assert security_audit.check_dependencies() is False


def test_clean_osv_response_passes():
    count = len(security_audit._installed_versions())
    clean = {"results": [{"vulns": []} for _ in range(count)]}
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = clean
    with patch.object(security_audit.requests, "post", return_value=response):
        assert security_audit.check_dependencies() is True


def test_osv_outage_fails_closed():
    with patch.object(security_audit.requests, "post", side_effect=RuntimeError("offline")):
        assert security_audit.check_dependencies() is False


def test_offline_mode_skips_lookup():
    with patch.object(security_audit.requests, "post") as post:
        assert security_audit.check_dependencies(offline=True) is True
    post.assert_not_called()


def test_hardcoded_secrets_check_passes_on_repository():
    assert security_audit.check_hardcoded_secrets() is True
