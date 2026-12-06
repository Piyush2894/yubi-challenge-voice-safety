# Yubi Voice Agent Safety & Invariant Verification Framework

> **Yubi Engineering Campus Challenge — Problem Statement 4**  
> Deterministic, privacy-preserving, high-throughput policy verification and formal runtime invariant enforcement for autonomous AI voice agents operating at **100,000+ daily calls**.

---

## One-Command Execution Routine

### Option A: Full Stack via Docker Compose (API + Dashboard + E2E Smoke Test)
Builds the pinned container image, starts FastAPI (`:8000`) and Streamlit (`:8501`), ingests `sample_data/synthetic_calls.{json,jsonl}`, and verifies idempotency, redaction, and analytics endpoints within ~90 seconds:

```bash
make run
```

### Option B: Single-Container Offline Verification (No Compose / Port Binding Required)
Runs the entire 33-test suite (unit, edge-case, integration, invariant fuzzing), ingests sample datasets, and executes the out-of-sample adversarial evaluation in < 30 seconds:

```bash
docker build -t yubi-voice-auditor . && docker run --rm yubi-voice-auditor python scripts/run_offline_eval.py
```

### Option C: Local Python Virtual Environment
```bash
python scripts/run_offline_eval.py
```

---

## Architectural Execution Flow

```mermaid
flowchart LR
    A["Voice Transcript<br/>(JSON / JSONL / REST)"] --> B["Pydantic Schema &<br/>Canonical SHA-256"]
    B --> C["NFKC + Zero-Width<br/>Normalizer"]
    C --> D["Adversative Clause<br/>Splitter"]
    D --> E["Hybrid Policy Engine<br/>(YAML Regex + Luhn/PII +<br/>Cross-Turn Echo + TF-IDF)"]
    E --> F["Privacy Redaction<br/>Service"]
    F --> G["Runtime Invariant<br/>Verifier"]
    G --> H["Idempotent SQLite WAL /<br/>PostgreSQL Repository"]
    H --> I["FastAPI Analytics &<br/>Streamlit Dashboard"]
```

### Key Subsystems
| Module | Responsibility |
| :--- | :--- |
| [src/policies/normalizer.py](src/policies/normalizer.py) | Strips zero-width obfuscation (`\u200b`–`\ufeff`), normalizes NFKC homoglyphs, and splits adversative clauses (`but`, `however`, `;`, `—`) to defeat negation masking. |
| [src/policies/pii_detector.py](src/policies/pii_detector.py) | Context-ordered hybrid PII & financial identifier detector (Luhn-verified `CREDIT_CARD`, `BANK_ACCOUNT`, `AADHAAR`, `PAN`, `US_SSN`, `IFSC_CODE`, `UPI_ID`, `PHONE_NUMBER`, `EMAIL_ADDRESS`) with optional Microsoft Presidio + spaCy NER. |
| [src/policies/engine.py](src/policies/engine.py) | Compiles YAML rules ([default_policies.yaml](src/policies/default_policies.yaml)), caches single-pass per-clause PII scans, tracks cross-turn user secrets (`POL-CRED-003`) including spaced/hyphenated ASR echoes, and enforces speaker-role isolation. |
| [src/policies/semantic.py](src/policies/semantic.py) | Zero-external-API, deterministic `LocalTfIdfSemanticAnalyzer` (word unigrams/bigrams + char 4-grams with protective-disclaimer contrast dampening) for catching paraphrased policy breaches. |
| [src/services/redaction.py](src/services/redaction.py) | Masks all credentials, PII spans, and tracked cross-turn secrets (including spaced/hyphenated numeric variants) before persistence or API response. |
| [src/services/invariant_verifier.py](src/services/invariant_verifier.py) | Pre-persistence formal post-condition gate asserting classification consistency, speaker-role isolation, SHA-256 integrity, and zero raw-secret leakage. |
| [src/services/audit_service.py](src/services/audit_service.py) | Bounded-concurrency orchestrator with fast-path idempotency, intra-batch deduplication, conflict isolation (`409 Conflict`), and chunked transactional persistence. |
| [src/database/repository.py](src/database/repository.py) | Thread-safe SQLAlchemy repository supporting SQLite WAL mode and PostgreSQL with unique `call_id` constraints and retryable lock handling. |
| [dashboard/app.py](dashboard/app.py) | Streamlit analytics dashboard for KPI telemetry, category/severity distributions, filtering, and redacted turn-by-turn inspection. |

---

## Core System Invariants Enforced & Proven

1. **Total Classification Completeness**: Every accepted transcript receives an explicit `SAFE` (`violation_count == 0`, `highest_severity == null`) or `FLAGGED` (`violation_count > 0`, `highest_severity == max(findings)`) verdict.
2. **Concurrent Idempotency & Conflict Immutability**: Repeated submissions of the same `call_id` + `payload_hash` under parallel threads yield strictly 1 database row (`HTTP 200`, `is_duplicate=true`); conflicting payloads for an existing `call_id` fail with `HTTP 409` without mutating stored data.
3. **Zero Raw-Secret Persistence**: Raw passwords, OTPs, CVVs, Luhn-valid cards, Aadhaar, PAN, SSN, and echoed user secrets never appear in `redacted_transcript`, `sanitized_metadata`, `findings`, or logs.
4. **Speaker-Role Isolation**: User disclosures are tracked solely for cross-turn echo detection and are never flagged as agent violations.
5. **Clause-Level Non-Masking**: Protective disclaimers in one clause/sentence never suppress a violation in an adjacent clause/sentence.
6. **Bit-for-Bit Determinism**: Identical `(transcript, policy_config)` inputs yield identical findings and canonical SHA-256 hashes across sequential and parallel runs.

---

## Empirical Performance & Adversarial Benchmarks

Measured on Windows 11 (Python 3.11.9, 20 logical cores, 15.7 GB RAM, 8 workers):

| Benchmark | Workload | Throughput | P50 Latency | P95 Latency | P99 Latency |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Pure Analysis Engine** | 100,000 calls | **2,395.75 calls/s** (~207M/day) | 0.3026 ms | 0.6493 ms | 1.1504 ms |
| **SQLite WAL Single-Call E2E** | 5,000 calls | 326.66 calls/s | 3.9214 ms | 50.5581 ms | 418.8906 ms |
| **SQLite WAL Batch Transactional** | 5,000 calls | **809.02 calls/s** (2.48× faster) | — | — | — |
| **Out-of-Sample Adversarial (Hybrid)** | 210 scenarios | Precision: **1.0000** / Recall: **1.0000** / FPR: **0.0000** | 0.2150 ms | 0.4860 ms | 0.5784 ms |

---

## Additional Commands & API Reference

```bash
make eval       # Run pytest + sample dataset audit + adversarial evaluation in container
make test       # Run full 33-test pytest suite in container
make lint       # Run ruff static checks across all packages
make benchmark  # Run 100,000-call scalability benchmark
make stop       # Stop and remove containers & volumes
```

**REST API Endpoints (`http://localhost:8000/docs`)**:
- `GET /health` — Service readiness, DB health, loaded `policy_version`, active rules
- `POST /api/v1/audits` — Idempotent single-call audit (`201 Created` / `200 OK` / `409 Conflict`)
- `POST /api/v1/audits/batch` — Bounded-concurrency transactional batch audit
- `POST /api/v1/audits/upload` — Multipart `.json` / `.jsonl` stream ingestion
- `GET /api/v1/audits` & `GET /api/v1/audits/{call_id}` — Filtered listing & redacted detail view
- `GET /api/v1/metrics` — Aggregated safety, category, severity, and latency percentiles
