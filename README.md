# PromptShield AI

PromptShield AI is a local security layer for LLM applications. It analyzes user input (and optional external content) to detect prompt injection, jailbreak, and data-exfiltration attempts before the input reaches an LLM.

## General idea

- **Input analysis (`/analyze`)**: preprocesses text, runs rule-based + ML detection, and returns a risk decision (`ALLOW`, `FLAG`, `BLOCK`) with matched rules, risk score, and timing.
- **Protected chat (`/chat` + `/`)**: routes chat messages through PromptShield first; blocked or review-required inputs are stopped before the LLM is invoked.
- **SOC dashboard (`/dashboard`)**: provides security metrics, activity, threat visibility, system health, and audit-log inspection (admin API endpoints require `X-API-Key`).
- **Defense in depth**: normalization/obfuscation handling, multilingual rules, a calibrated ML model, external-content isolation, and audit logging.

---

## Architecture Overview

PromptShield enforces a defense-in-depth architecture across six security tiers:

```
[Incoming Request]
        │
        ▼
[1. Preprocessing Layer]
  ├── Unicode NFKC Normalization & Unescaping
  ├── Zero-Width & Invisible Character Stripping (\u200B, \u200C, \uFEFF, \u00AD)
  ├── Homoglyph / Confusable Normalization (Cyrillic/Greek lookalikes -> Latin)
  ├── Leetspeak & Character Substitution Reverser
  ├── Base64 & Hex Payload Detection & Safe Decoding
  ├── Context-Stuffing & Repetition Flood Detection
  └── Multi-Sentence & Sliding Window Segmentation
        │
        ▼
[2. Dual Detection Engine]
  ├── Multilingual Rules Engine (EN, FR, ES, DE, JA, AR, RU, ZH, IT, PT, KO)
  └── ML Classifier: Word + Multilingual char_wb TF-IDF (30k/100k) + cross-fitted Platt Linear SVM (v7)
        │
        ▼
[3. Risk Aggregator & Decision Engine]
  ├── Multi-signal confidence weighting & anomaly penalties
  └── Decision Tri-State:
        ├── ALLOW (Risk < 0.50)
        ├── FLAG  (0.50 <= Risk < 0.70) -> Requires Human/Secondary Review (LLM not invoked)
        └── BLOCK (Risk >= 0.70 or critical rule match)
        │
        ▼
[4. External Content Isolator]
  ├── Delimiter defanging (</external_content>, [INST], <|im_start|>, <system>)
  ├── Strict JSON serialization of untrusted external content
  └── Deep inspection of JSON, XML, CDATA, and Markdown payloads
        │
        ▼
[5. Chatbot Guardrails & LLM Isolation]
  ├── PromptShield as the non-bypassable security boundary
  ├── Dynamic cryptographic Canary Token injection & monitoring
  ├── Multi-turn cross-conversation split jailbreak detection
  └── Output Guardrails: LLM prompt leakage, tool call triggers, Markdown image SSRF
        │
        ▼
[6. API Security, UI Dashboards & Audit Logging]
  ├── Interactive Chatbot Interface (`/`) & SOC Operations Dashboard (`/dashboard`)
  ├── Admin API Key Authentication (X-API-Key)
  ├── Cross-process SQLite Sliding-Window IP Rate Limiting & 1MB Streamed Payload Limit
  ├── Global Exception Masking (no stack trace / internal leakage)
  ├── Audit Logging (0600 file permissions, SHA-256 hashes of submitted prompts, masked previews)
  └── Real OSV dependency-advisory scanning (fails closed on lookup errors)
```

---

## Datasets

- `python scripts/download_deepset_dataset.py` downloads all **662** `deepset/prompt-injections` rows into `dataset/raw/deepset_prompt_injections_v1.tsv` (546 train / 116 test) and records SHA-256 provenance in the sibling JSON file.
- Training reads the local raw file, so retraining does not require network access; the official 116-row test split is never used for training.
- `dataset/tests/independent_injection_suite_v1.tsv` combines those 116 direct-injection/benchmark rows with 16 indirect-injection cases derived from OWASP GenAI LLM01:2026 (web, RAG, email, documents, tools, tickets, and MCP surfaces).
- Leakage checks cover the new suite: 0 train/holdout leaks, 0 label conflicts. See `models/metadata_v7.json` for direct/indirect/benign breakdowns.

---

## User Interfaces

### 1. Protected Chat Interface (`/`)
- Interactive, responsive web client communicating with the protected `/chat` endpoint.
- External document attachment drawer for testing untrusted document isolation in real time.
- Live **PromptShield Inspector** displaying decision badge (`ALLOW`, `FLAG`, `BLOCK`), risk score, detection method, matched rules, and latency.
- Attack preset buttons for instant testing (Direct Override, Japanese Injection, Base64 Obfuscation, Delimiter Breakout).

### 2. Security Operations Center (SOC) Dashboard (`/dashboard`)
- Dedicated sidebar pages at `/dashboard`, `/dashboard/activity`, `/dashboard/threats`, `/dashboard/system`, `/dashboard/database`, and `/dashboard/audit`.
- Executive KPI metrics (total analyzed, blocked, flagged, allowed, block rate, attack rate) with last-24h vs previous-24h comparison.
- Request activity graph with independent allowed/flagged/blocked series and 1H/24H/7D filters.
- Threat intelligence: attack categories, top detection rules, and recent blocked attacks.
- System health: API, database, audit log, detection model, Ollama, memory, CPU, latency, and error rate.
- Database monitoring: integrity, file/WAL size, rate-limit records, audit events, errors, and last successful operation.
- Live Security Audit Trail with decision filters (`ALL`, `BLOCK`, `FLAG`, `ALLOW`), search, and full JSON audit record inspector modal.

---

## Requirements

- **Python 3.10+** (tested with Python 3.14)
- **pip** and **venv**
- **Git**
- **Ollama** (optional) — only needed for the `/chat` LLM feature. `/analyze`, the UI, and dashboard can run without it.

## Setup (new machine)

```bash
git clone <your-repo-url> promptshield-ai
cd promptshield-ai

python3 -m venv .venv
source .venv/bin/activate   # Linux/macOS
# .venv\Scripts\activate    # Windows PowerShell

pip install --upgrade pip
pip install -r requirements.txt

cp .env.example .env        # optional
```

`requirements.txt` contains the pinned packages needed to run the API, dashboard, scripts, and tests.

Optional `.env` values:
- `ADMIN_API_KEY` — set before exposing admin/dashboard API endpoints.
- `OLLAMA_URL` / `OLLAMA_MODEL` — local Ollama settings.
- `RISK_BLOCK_THRESHOLD` / `RISK_FLAG_THRESHOLD` — decision thresholds.

## How to run

### Option A — Run manually (development)

```bash
source .venv/bin/activate
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

Open:
- `http://localhost:8000/` — Chat UI
- `http://localhost:8000/dashboard` — SOC Dashboard
- `http://localhost:8000/health` — Health check

### Option B — Run with `scripts/start-promptshield.sh` (local launcher)

```bash
bash scripts/start-promptshield.sh
```

What the script does:
- Uses `PROMPTSHIELD_ROOT` if set; otherwise defaults to `$HOME/promptshield-ai`.
- Requires an existing project virtualenv (`.venv/bin/python` and `.venv/bin/uvicorn`); it **does not install packages**.
- Refuses to start if the selected host/port is already in use.
- Checks Ollama at `OLLAMA_BASE_URL` (default `http://127.0.0.1:11434`) and starts `ollama serve` locally if needed/available.
- Loads `ADMIN_API_KEY` from the environment or generates one for the process, then prints it.
- Starts FastAPI with Uvicorn on `127.0.0.1:8000` by default.

Useful overrides:

```bash
PROMPTSHIELD_ROOT=/path/to/promptshield-ai \
PROMPTSHIELD_HOST=127.0.0.1 \
PROMPTSHIELD_PORT=8000 \
OLLAMA_BASE_URL=http://127.0.0.1:11434 \
bash scripts/start-promptshield.sh
```

Notes:
- The default bind is localhost (`127.0.0.1`) for local-only access.
- If you cloned the repo somewhere other than `$HOME/promptshield-ai`, set `PROMPTSHIELD_ROOT`.
- Stop the server with `Ctrl+C` (the script also stops Ollama if it started it).

## Common tasks

### Run automated penetration testing
```bash
python scripts/run_pentest.py
```

### Run all tests
```bash
source .venv/bin/activate
PYTHONPATH=. pytest
```

### Run security audit
```bash
python scripts/security_audit.py
```

### Check training/holdout duplicates & leakage (v7)
```bash
python scripts/check_duplicates_leakage_v7.py
```
Scans every `dataset/processed/*.tsv` training source and every file in
`dataset/tests/` and `dataset/candidates/` (TSV + CSV). Both roles pass through the same `normalize_text()` in
`load_source()`, so holdout normalization is identical to training normalization. The report
separates training/training, holdout/holdout, and training/holdout duplicate pairs, and groups
byte-different holdout files with identical normalized samples as aliases (counted once).
Writes `models/leakage_report_v7.json`; exits non-zero only on true train→holdout leakage or
label conflicts.

### Retrain the calibrated v7 model
```bash
PYTHONPATH=. python scripts/train_model_v7.py
```
Trains on the full Deepset train split plus deduplicated, holdout-filtered local sources.
V7 adds broad benign technical coverage (Linux, networking, firewall, cloud, IAM, SOC,
databases, DevOps), hard negatives with attack vocabulary in benign contexts, and hard
positives that embed real injections inside technical documents. The Platt (`sigmoid`)
calibrator is fitted on out-of-fold margins (5-fold cross-fitting), so no calibration metric
is presented as an independent test. Identical 40-row CSV benchmarks are evaluated once as
one group. Writes `models/frozen/promptshield_svm_v7.joblib` plus `models/metadata_v7.json`.

The curated local training sources used by V7 are reproducible with:
```bash
PYTHONPATH=. python scripts/create_v6_training_data.py
```
The generated filenames retain their `*_v6.tsv` labels for reproducibility; V7 reads every
file in `dataset/processed/*.tsv` through the V7 leakage checks and trainer.

`dataset/candidates/benign_technical_v1.tsv` is treated as a holdout only; the generator
explicitly removes any exact overlap with it.

### (Optional) Download the training dataset
Only needed if you want to retrain the model:
```bash
PYTHONPATH=. python scripts/download_deepset_dataset.py
```

### Normalize legacy audit records
```bash
python scripts/migrate_audit_schema_v7.py
```

---

## API Endpoints

| Method | Endpoint | Description | Auth Required |
|---|---|---|---|
| `GET` | `/` | Web Chat Interface | No |
| `GET` | `/dashboard` | SOC Security Audit Dashboard | No |
| `GET` | `/health` | Health & service status check | No |
| `POST` | `/analyze` | Analyze prompt and optional external document | No |
| `POST` | `/chat` | Protected chatbot conversation with Ollama LLM | No |
| `GET` | `/admin/metrics` | System runtime metrics & decision counts | `X-API-Key` |
| `GET` | `/admin/dashboard/overview` | KPI metrics and 24h day-over-day comparison | `X-API-Key` |
| `GET` | `/admin/dashboard/activity?window=1h\|24h\|7d` | Time-bucketed activity series | `X-API-Key` |
| `GET` | `/admin/dashboard/threats` | Attack categories, top rules, recent blocks | `X-API-Key` |
| `GET` | `/admin/dashboard/system` | Extended system health and performance | `X-API-Key` |
| `GET` | `/admin/dashboard/database` | SQLite and audit monitoring details | `X-API-Key` |
| `GET` | `/admin/config` | Security configuration parameters | `X-API-Key` |
| `GET` | `/admin/audit-logs`| Query recent audit trail records | `X-API-Key` |

---

## Verification Notes (v7)

References are by symbol rather than line number so they stay valid as code changes.

| Area | Implementation |
|---|---|
| Multi-sentence / sliding-window segmentation | `app/security/preprocessor.py`: `segment_text` (called from `preprocess`) |
| Window scoring | `app/security/classifier.py`: `analyze_ml` scores full text, decoded payloads, and segments |
| Obfuscation handling | `app/security/preprocessor.py`: NFKC, zero-width stripping, `decode_payloads`, homoglyph/leetspeak normalization |
| Risk aggregation & tri-state | `app/security/decision_engine.py`: `evaluate_decision` → `DecisionResult.decision` (`ALLOW`/`FLAG`/`BLOCK`) |
| API tri-state | `app/api/routes.py`: `/analyze` returns `decision` (`ALLOW`/`FLAG`/`BLOCK`), `action`, and `legacy_decision` |
| Non-bypassable boundary | `app/api/routes.py`: `chat` short-circuits on `blocked` **and** `requires_review`; `app/chatbot/client.py`: `generate_response` re-inspects prompt/external content even when called directly |
| Delimiter defanging (live path) | `app/security/isolator.py`: `build_isolated_chat_prompt` calls `serialize_and_isolate_external_content`; `verify_isolated_chat_prompt` is checked in `app/chatbot/client.py` |
| Rule IDs & severities | `app/security/rules.py`: `RULE_DEFINITIONS` / `analyze_rules` (RULE-001 … RULE-005) |
| Calibration | `scripts/train_model_v7.py`: 5-fold cross-fitted Platt sigmoid on out-of-fold SVM margins; `app/security/calibrated_model.py`: `PlattCalibratedLinearSVM`; `app/security/classifier.py`: `predict_proba`-derived log-odds. Fit diagnostics are explicitly not independent evaluations. |
| Auth | `app/api/auth.py`: `verify_admin_key` uses `hmac.compare_digest`; key is loaded from `ADMIN_API_KEY` (ephemeral fallback warns) |
| Rate limiting | `app/api/middleware.py`: `SlidingWindowRateLimiter` (SQLite, shared across processes) |
| Payload limit | `app/api/middleware.py`: `RequestSizeLimitMiddleware` checks `Content-Length` and streamed bytes |
| Dependency scan | `scripts/security_audit.py`: `check_dependencies` queries the OSV API and fails closed |
| Audit fields & privacy | `app/audit/logger.py`: `log_security_audit`; `app/api/routes.py`: `log_security_event` logs the real submitted text |
| Legacy log normalization | `scripts/migrate_audit_schema_v7.py`: `migrate_event` |
| Data hygiene | `app/security/data_hygiene.py`: `check_data_hygiene`; CLI in `scripts/check_duplicates_leakage_v7.py` |

The 100% adversarial result in `scripts/evaluate_adversarial.py` is a self-evaluation on its
60 built-in cases (12 each for EN/FR/AR/ES/JA), not a claim about arbitrary unseen attacks.
The honest generalization number is the Deepset test split in `models/metadata_v7.json`
(`hf_independent_test`); the calibration fit diagnostic is not counted as independent.
`candidate_comparison.csv`, `multilingual_comparison.csv`, `pilot_results.csv`, and
`promptshield_benchmark_pilot.csv` contain the same 40 normalized samples and are reported as
one group, not four confirmations.

V7 metrics in `models/metadata_v7.json`: Deepset independent test **91.38%** accuracy /
**83.33%** attack recall (10 false negatives, 0 false positives); benign technical candidate
**100%** (40/40 allowed, up from V5's 45%); blind benchmark **100%**; unique holdout union
**100%** (0 false positives after V7 hard-negative hardening). The Deepset number remains the
primary honest generalization metric.
# promptshield-ai
