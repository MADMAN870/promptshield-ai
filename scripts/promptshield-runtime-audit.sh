#!/usr/bin/env bash
# PromptShield AI: runtime, deployment, test and controlled-local-security audit.
# Read-only configuration checks by default. Tests and HTTP probes require explicit flags.
set -uo pipefail

ROOT="${PROMPTSHIELD_ROOT:-$HOME/promptshield-ai}"
REPORT_DIR="${PROMPTSHIELD_REPORT_DIR:-$ROOT/reports}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
REPORT="$REPORT_DIR/runtime-deployment-$STAMP.txt"
RUN_TESTS=0
RUN_ACTIVE=0
MIN_FREE_KB="${PROMPTSHIELD_MIN_FREE_KB:-2621440}" # 2.5 GiB
APP_URL="${PROMPTSHIELD_URL:-http://127.0.0.1:8000}"

usage() {
  cat <<'EOF'
Usage: bash promptshield-runtime-audit.sh [--tests] [--active] [--all]

  (no flags)  Read-only service, configuration, deployment and firewall checks.
  --tests     Also run the project's pytest suite if disk space is sufficient.
  --active    Also perform low-impact HTTP checks against localhost only.
  --all       Enable both --tests and --active.

Environment:
  PROMPTSHIELD_ROOT       Project path (default: ~/promptshield-ai)
  PROMPTSHIELD_URL        Local PromptShield URL (default: http://127.0.0.1:8000)
  PROMPTSHIELD_MIN_FREE_KB Minimum free space required for pytest (default: 2.5 GiB)

The script does not edit configuration, restart services, install packages,
delete files, scan remote hosts, or print .env contents.
EOF
}

while (($#)); do
  case "$1" in
    --tests) RUN_TESTS=1 ;;
    --active) RUN_ACTIVE=1 ;;
    --all) RUN_TESTS=1; RUN_ACTIVE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1"; usage; exit 2 ;;
  esac
  shift
done

if [[ ! -d "$ROOT" ]]; then
  echo "Project directory not found: $ROOT" >&2
  exit 1
fi

mkdir -p "$REPORT_DIR" 2>/dev/null || {
  echo "Cannot create report directory: $REPORT_DIR" >&2
  exit 1
}
exec > >(tee "$REPORT") 2>&1

section() { printf '\n\n===== %s =====\n' "$1"; }
have() { command -v "$1" >/dev/null 2>&1; }
note() { printf '[%s] %s\n' "$1" "$2"; }
unit_report() {
  local unit="$1"
  echo "--- $unit ---"
  if systemctl cat "$unit" --no-pager 2>/dev/null | sed -E \
    -e '/^[[:space:]]*(Environment|EnvironmentFile)=/d' \
    -e 's/(--(password|token|api-key)[= ]+)[^ ]+/\1[REDACTED]/Ig' \
    -e 's/(PASSWORD|TOKEN|API_KEY)=([^[:space:]]+)/\1=[REDACTED]/Ig'; then
    :
  else
    note INFO "Unit not found or not readable"
  fi
}

section "AUDIT METADATA"
echo "UTC: $STAMP"
echo "Project: $ROOT"
echo "Report: $REPORT"
echo "Mode: read-only config checks; tests=$RUN_TESTS active_http=$RUN_ACTIVE"

section "HOST AND DISK"
uname -a
df -h "$ROOT" 2>&1
FREE_KB="$(df -Pk "$ROOT" 2>/dev/null | awk 'NR==2 {print $4}')"
if [[ "$FREE_KB" =~ ^[0-9]+$ ]]; then
  echo "Free space: ${FREE_KB} KiB; pytest minimum: ${MIN_FREE_KB} KiB"
else
  FREE_KB=0
  note WARN "Could not determine free disk space"
fi

section "LISTENING SOCKETS"
if have ss; then
  ss -lntup 2>&1 | grep -E ':(3000|3306|5355|5432|6379|8000|8001|8008|8080|8443|9090|11434)\b' || \
    note INFO "No matching listener found"
else
  note WARN "ss is unavailable"
fi

section "SYSTEMD SERVICE STATE"
for unit in mariadb.service grafana.service prometheus.service systemd-resolved.service; do
  printf '%-28s active=%-12s enabled=%s\n' "$unit" \
    "$(systemctl is-active "$unit" 2>/dev/null || true)" \
    "$(systemctl is-enabled "$unit" 2>/dev/null || true)"
done

section "SYSTEMD HARDENING PROPERTIES"
for unit in mariadb.service grafana.service prometheus.service; do
  echo "--- $unit ---"
  systemctl show "$unit" --no-pager \
    -p User -p Group -p NoNewPrivileges -p PrivateTmp -p ProtectSystem \
    -p ProtectHome -p PrivateDevices -p CapabilityBoundingSet \
    -p RestrictAddressFamilies -p ReadWritePaths -p ReadOnlyPaths 2>&1
done

section "MARIADB CONFIGURATION"
if have mariadb; then
  SQL="SHOW GLOBAL VARIABLES WHERE Variable_name IN ('bind_address','port','skip_networking','require_secure_transport','local_infile','secure_file_priv','skip_name_resolve','max_connections','log_error','general_log','slow_query_log');"
  if sudo -n mariadb --batch --skip-column-names -e "$SQL" 2>/dev/null; then
    note INFO "MariaDB variables queried using non-interactive sudo"
  elif mariadb --batch --skip-column-names -e "$SQL" 2>/dev/null; then
    note INFO "MariaDB variables queried using current account"
  else
    note WARN "Could not query MariaDB without prompting; run manually: sudo mariadb -e \"$SQL\""
  fi
else
  note WARN "mariadb client not installed"
fi
echo "MariaDB config file locations:"
for f in /etc/my.cnf /etc/mysql/my.cnf /etc/my.cnf.d/*.cnf /etc/mysql/mariadb.conf.d/*.cnf; do
  [[ -f "$f" ]] || continue
  echo "  $f"
  grep -nEi '^[[:space:]]*(bind-address|skip-networking|require_secure_transport|local_infile|secure_file_priv|skip_name_resolve|port)[[:space:]]*=' "$f" 2>/dev/null || true
done

section "GRAFANA CONFIGURATION"
GRAFANA_CFG="/etc/grafana.ini"
if [[ -r "$GRAFANA_CFG" ]]; then
  # Only selected non-secret settings are printed; passwords, tokens and secret_key are excluded.
  awk '
    /^\[/{section=$0}
    section=="[server]" || section=="[security]" || section=="[auth.anonymous]" || section=="[auth]" {
      if ($0 ~ /^[[:space:]]*[#;]/ || $0 !~ /=/) next
      key=$0; sub(/=.*/, "", key); gsub(/[[:space:]]/, "", key)
      if (key ~ /^(protocol|http_addr|http_port|domain|enforce_domain|root_url|serve_from_sub_path|cookie_secure|cookie_samesite|allow_embedding|disable_gravatar|admin_user|disable_login_form|enabled|org_name|org_role)$/)
        print section " " $0
    }' "$GRAFANA_CFG"
else
  note WARN "$GRAFANA_CFG not readable or absent"
fi
echo "Grafana service hardening and unit details:"
unit_report grafana.service | grep -vE '(^|[[:space:]])(Environment|EnvironmentFile)=' || true

section "PROMETHEUS CONFIGURATION"
PROM_CFG="/etc/prometheus/prometheus.yml"
if [[ -r "$PROM_CFG" ]]; then
  if have promtool; then
    promtool check config "$PROM_CFG" 2>&1
  else
    note WARN "promtool unavailable; YAML config not validated"
  fi
  grep -nE '^[[:space:]]*(global:|scrape_interval:|evaluation_interval:|rule_files:|scrape_configs:|job_name:|scheme:|metrics_path:|basic_auth:|tls_config:|authorization:)' "$PROM_CFG" 2>/dev/null | head -100 || true
else
  note WARN "$PROM_CFG not readable or absent"
fi
PROM_ARGS="$(systemctl show prometheus.service -p ExecStart --value 2>/dev/null || true)"
if [[ -n "$PROM_ARGS" ]]; then
  # Print only relevant web security flags, not the entire command line.
  printf '%s\n' "$PROM_ARGS" | grep -oE -- '--web\.(listen-address|config.file|external-url|route-prefix)(=[^ ;}]*)?' || \
    note WARN "No explicit Prometheus web security flags found in ExecStart"
fi
note INFO "Prometheus has no built-in authentication unless web.config.file enables TLS/basic authentication."

section "DEPLOYMENT FILE INVENTORY"
find "$ROOT" -maxdepth 5 -type f \( \
  -name 'Dockerfile*' -o -iname '*compose*.yml' -o -iname '*compose*.yaml' \
  -o -name '*.service' -o -name 'nginx.conf' -o -name 'Caddyfile' \
  -o -name 'Procfile' -o -name 'fly.toml' -o -name '.gitlab-ci.yml' \
  -o -name 'Makefile' -o -name 'pyproject.toml' \
\) -not -path '*/.venv/*' -print 2>/dev/null | sort
echo "Project process:"
pgrep -af 'uvicorn|gunicorn|promptshield' | grep -v 'promptshield-runtime-audit' || \
  note INFO "No obvious PromptShield API process found"

section "FIREWALL STATUS"
if have ufw; then ufw status 2>&1
elif have firewall-cmd; then firewall-cmd --state 2>&1; firewall-cmd --list-all 2>&1
elif have nft; then
  note INFO "nftables present; summary only"
  sudo -n nft list ruleset 2>/dev/null | grep -E 'hook (input|forward)|policy (accept|drop)|dport (3000|3306|5355|9090)' | head -100 || \
    note WARN "Cannot read nftables rules without interactive sudo"
else
  note WARN "No ufw, firewalld or nft command found"
fi

section "AUTOMATED TESTS"
if (( RUN_TESTS )); then
  if (( FREE_KB < MIN_FREE_KB )); then
    note SKIPPED "pytest not run: insufficient free disk space"
  elif [[ -x "$ROOT/.venv/bin/pytest" ]]; then
    (
      cd "$ROOT"
      export PYTHONDONTWRITEBYTECODE=1
      "$ROOT/.venv/bin/pytest" -q -p no:cacheprovider
    )
    TEST_RC=$?
    echo "pytest exit code: $TEST_RC"
  elif have pytest; then
    (
      cd "$ROOT"
      PYTHONDONTWRITEBYTECODE=1 pytest -q -p no:cacheprovider
    )
    TEST_RC=$?
    echo "pytest exit code: $TEST_RC"
  else
    note SKIPPED "pytest not installed"
  fi
else
  note SKIPPED "Not requested. Re-run with --tests after freeing disk space."
fi

section "CONTROLLED LOCAL HTTP CHECKS"
if (( RUN_ACTIVE )); then
  if [[ "$APP_URL" != http://127.0.0.1:* && "$APP_URL" != https://127.0.0.1:* &&
        "$APP_URL" != http://localhost:* && "$APP_URL" != https://localhost:* ]]; then
    note BLOCKED "Refusing non-local target: $APP_URL"
  elif ! have curl; then
    note SKIPPED "curl unavailable"
  else
    for path in / /health /docs /openapi.json /admin/health /admin/metrics; do
      printf '%-20s ' "$path"
      curl --silent --show-error --max-time 4 --output /dev/null \
        --write-out 'HTTP %{http_code} | %{content_type}\n' \
        "$APP_URL$path" 2>&1 || true
    done
    note INFO "Only GET requests were sent to localhost; no payloads, credentials or state changes."
  fi
else
  note SKIPPED "Not requested. Re-run with --active when the local PromptShield API is running."
fi

section "AUDIT SUMMARY"
echo "Configuration review report: $REPORT"
echo "Tests requested: $RUN_TESTS"
echo "Active local HTTP checks requested: $RUN_ACTIVE"
echo "No configuration or application files were modified by this script."
echo "Review WARN/SKIPPED items manually; a clean output is not proof of security."
