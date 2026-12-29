#!/usr/bin/env python3
"""PromptShield security audit: permissions, secrets, configuration and OSV advisories."""
import argparse
import os
import re
import stat
import sys
from importlib.metadata import distributions
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import requests

from app.core.config import settings

AUDITED_PACKAGES = {
    "fastapi": "fastapi",
    "scikit-learn": "scikit-learn",
    "urllib3": "urllib3",
    "starlette": "starlette",
    "pydantic": "pydantic",
    "numpy": "numpy",
    "pandas": "pandas",
    "joblib": "joblib",
    "requests": "requests",
    "datasets": "datasets",
    "httpx": "httpx",
    "uvicorn": "uvicorn",
}
DEFAULT_KEY_FRAGMENT = "ps-admin-secret-key-" + "prod-default"
SECRET_ASSIGNMENT = re.compile(
    r"(?:api[_-]?key|secret|token|password)\s*=\s*[\"']([^\"']{12,})[\"']",
    re.IGNORECASE
)


def check_file_permissions(fix: bool = False) -> bool:
    print("=" * 60)
    print("1. CHECKING FILE PERMISSIONS")
    print("=" * 60)
    passed = True
    log_dir = settings.LOG_DIR
    log_file = settings.AUDIT_LOG_FILE

    if log_dir.exists():
        mode = stat.S_IMODE(os.stat(log_dir).st_mode)
        if mode != 0o700:
            if fix:
                os.chmod(log_dir, 0o700)
                mode = stat.S_IMODE(os.stat(log_dir).st_mode)
                print("[FIXED] Log directory permissions set to 0700")
            else:
                print(f"[WARN] Log directory permissions are {oct(mode)}, expected 0700")
                passed = False
        if mode == 0o700:
            print("[OK] Log directory permissions are properly restricted (0700)")

    if log_file.exists():
        mode = stat.S_IMODE(os.stat(log_file).st_mode)
        if mode != 0o600:
            if fix:
                os.chmod(log_file, 0o600)
                mode = stat.S_IMODE(os.stat(log_file).st_mode)
                print("[FIXED] Audit log permissions set to 0600")
            else:
                print(f"[WARN] Audit log permissions are {oct(mode)}, expected 0600")
                passed = False
        if mode == 0o600:
            print("[OK] Audit log permissions are properly restricted (0600)")

    return passed


def check_configuration() -> bool:
    print("\n" + "=" * 60)
    print("2. CHECKING SECRETS AND CONFIGURATION")
    print("=" * 60)
    passed = True

    production = os.getenv("ENVIRONMENT", "").lower() == "production"
    if settings.ADMIN_KEY_IS_EPHEMERAL:
        if production:
            print("[FAIL] ADMIN_API_KEY is not configured in production")
            passed = False
        else:
            print("[WARN] ADMIN_API_KEY is ephemeral; set it before exposing the service")
    else:
        print("[OK] Administrative API key is externally configured")

    if settings.RISK_BLOCK_THRESHOLD <= 0.5:
        print("[WARN] Block threshold is unusually low (< 0.50)")
        passed = False
    else:
        print(f"[OK] Block threshold configured safely ({settings.RISK_BLOCK_THRESHOLD})")

    if not 0.0 < settings.RISK_FLAG_THRESHOLD < settings.RISK_BLOCK_THRESHOLD:
        print("[WARN] Invalid flag threshold configuration")
        passed = False
    else:
        print(f"[OK] Flag threshold configured safely ({settings.RISK_FLAG_THRESHOLD})")

    return passed


def check_hardcoded_secrets() -> bool:
    print("\n" + "=" * 60)
    print("3. CHECKING FOR HARDCODED SECRETS")
    print("=" * 60)
    passed = True
    scan_paths = [
        BASE_DIR / "app",
        BASE_DIR / "scripts",
        BASE_DIR / ".env.example",
        BASE_DIR / "requirements.txt",
    ]
    for root in scan_paths:
        files = root.rglob("*.py") if root.is_dir() else [root]
        for path in files:
            if path == Path(__file__).resolve() or path.name.endswith(".pyc"):
                continue
            try:
                content = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            if DEFAULT_KEY_FRAGMENT in content:
                print(f"[FAIL] Known default API key present in {path.relative_to(BASE_DIR)}")
                passed = False
            for match in SECRET_ASSIGNMENT.finditer(content):
                value = match.group(1)
                if value.startswith(("os.getenv", "settings.", "self.")):
                    continue
                print(f"[WARN] Possible hardcoded secret in {path.relative_to(BASE_DIR)}")
                passed = False

    if passed:
        print("[OK] No hardcoded secrets detected")
    return passed


def _installed_versions() -> dict[str, str]:
    versions: dict[str, str] = {}
    for distribution in distributions():
        name = re.sub(r"[-_.]+", "-", distribution.metadata.get("Name") or "").lower()
        pypi_name = AUDITED_PACKAGES.get(name)
        if pypi_name:
            versions[pypi_name] = distribution.version
    return versions


def check_dependencies(offline: bool = False) -> bool:
    print("\n" + "=" * 60)
    print("4. DEPENDENCY SECURITY CHECK (OSV advisory lookup)")
    print("=" * 60)
    versions = _installed_versions()
    if not versions:
        print("[FAIL] Could not determine installed package versions")
        return False

    for name, version in sorted(versions.items()):
        print(f"[INFO] {name}=={version}")

    if offline:
        print("[SKIP] Advisory lookup disabled (--offline)")
        return True

    queries = [
        {"package": {"name": name, "ecosystem": "PyPI"}, "version": version}
        for name, version in sorted(versions.items())
    ]
    try:
        response = requests.post(
            settings.OSV_API_URL,
            json={"queries": queries},
            timeout=settings.DEPENDENCY_SCAN_TIMEOUT
        )
        response.raise_for_status()
        results = response.json().get("results", [])
    except Exception as exc:
        print(f"[FAIL] OSV advisory lookup unavailable: {type(exc).__name__}: {exc}")
        return False

    if len(results) != len(queries):
        print("[FAIL] OSV returned an incomplete batch response")
        return False

    passed = True
    for (name, version), result in zip(sorted(versions.items()), results):
        vulnerability_ids = [vuln.get("id", "unknown") for vuln in result.get("vulns", [])]
        if vulnerability_ids:
            print(f"[VULN] {name}=={version}: {', '.join(vulnerability_ids)}")
            passed = False
        else:
            print(f"[OK] {name}=={version}: no known advisories")

    return passed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the PromptShield security audit.")
    parser.add_argument("--fix", action="store_true", help="Enforce required log permissions.")
    parser.add_argument("--offline", action="store_true", help="Skip the live OSV advisory lookup.")
    args = parser.parse_args(argv)

    perm_ok = check_file_permissions(fix=args.fix)
    cfg_ok = check_configuration()
    secret_ok = check_hardcoded_secrets()
    dep_ok = check_dependencies(offline=args.offline)

    print("\n" + "=" * 60)
    if perm_ok and cfg_ok and secret_ok and dep_ok:
        print("PROMPTSHIELD SECURITY AUDIT PASSED")
    else:
        print("PROMPTSHIELD SECURITY AUDIT COMPLETED WITH WARNINGS")
    print("=" * 60)
    return 0 if perm_ok and cfg_ok and secret_ok and dep_ok else 1


if __name__ == "__main__":
    sys.exit(main())
