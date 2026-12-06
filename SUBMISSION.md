**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification  
**Candidate Name:** Piyush Kumar  
**Institution & Roll Identifier:** Vellore Institute of Technology | 23BSA10080  
**GitHub Repository Link:** https://github.com/Piyush2894/yubi-challenge-voice-safety  
**Target Commit Hash:** 6fb0dfd7249bff387bd492d8faf944207305b14a  

## 1. Problem Definition
Autonomous financial voice agents handling 100,000+ daily calls risk credential leakage (OTPs, PINs, CVVs, cards), PII exposure (Aadhaar, PAN, SSN, bank accounts), abusive/coercive language, and unauthorized commitments (risk-free guarantees, verbal waivers). Production auditing demands deterministic verification, zero raw-secret persistence, adversarial resilience, and provable concurrency invariants.

## 2. Solution Approach with Use Case
**User Flow:**
1. Voice pipelines submit JSON/JSONL transcripts to `POST /api/v1/audits`, `/batch`, or `/upload`.
2. Payloads undergo canonical SHA-256 hashing, NFKC/zero-width normalization, and adversative clause splitting.
3. The hybrid engine evaluates YAML regexes, Luhn/PII detectors, cross-turn secret echoes, and optional local TF-IDF semantic scoring.
4. `RedactionService` masks secrets; `RuntimeInvariantVerifier` checks post-conditions before atomic DB persistence.
5. Operators inspect KPIs, category/severity charts, and redacted turn-by-turn evidence in Streamlit.

**Decision Trade-Off:** We chose a deterministic YAML, Luhn/regex, and local TF-IDF core (`< 0.5 ms/call`) over LLM-as-a-judge APIs, eliminating external latency, non-determinism, and third-party PII egress while keeping `SemanticAnalyzerBase` pluggable.

## 3. User Interface Design
The Streamlit dashboard (`dashboard/app.py`) surfaces KPIs (total audited, safe rate, avg/P95 latency, policy version), category/severity bar charts, sidebar filters (`call_id`, status, severity, category, UTC dates), and a redacted conversation inspector displaying masked turns and structured `PolicyFinding` evidence without exposing raw secrets.

## 4. System Architecture & Technical Approach
**Mathematical Formulation:**
- **Canonical Identity:** Transcripts map to SHA-256 $H(T)$ over normalized metadata and turns, defining idempotency equivalence.
- **Anti-Evasion Normalization:** Zero-width stripping and Unicode NFKC normalization precede sentence and adversative-clause splitting (`;`, `—`, `but`, `however`, `although`) so negation in clause $c_1$ never masks a breach in $c_2$.
- **Luhn & Context-Ordered PII:** Cards satisfy $\sum d'_i \equiv 0 \pmod{10}$. Contextual bank-account rules precede unprefixed 12-digit Aadhaar regexes to prevent span-stealing.
- **Local Semantic Scoring:** `LocalTfIdfSemanticAnalyzer` embeds clauses into L2-normalized word unigram/bigram + char 4-gram TF-IDF vectors $\mathbf{v}(c)$, flagging when $\cos(\mathbf{v}(c), \boldsymbol{\mu}_k) \ge 0.24$ and safe-contrast margin $\ge 0.05$.

**Runtime Primitives:** Pre-compiled `re.Pattern` tuples, per-clause PII caching, `ThreadPoolExecutor` evaluation, and SQLite WAL / PostgreSQL chunked transactions.

## 5. Invariants, Concurrency & Edge Conditions
**Enforced Invariants (runtime-verified and proven in `tests/invariants/`):**
1. **Total Classification:** Valid calls map strictly to `SAFE` (0 findings, null severity) or `FLAGGED` (max finding severity).
2. **Concurrent Idempotency & Immutability:** 24 parallel identical submissions yield 1 DB row; conflicting payloads raise `409 Conflict` without mutating existing rows.
3. **Zero Raw-Secret Persistence:** Tracked secrets and high-risk PII never persist in transcripts, metadata, findings, or scrubbed logs.
4. **Speaker Isolation:** User disclosures populate cross-turn echo tracking (`POL-CRED-003`) and are never flagged as agent breaches.
5. **Determinism:** Sequential and parallel runs yield identical findings.

**Edge & Adversarial Coverage:** Empty turns, malformed JSONL, inverted timestamps (`422`), zero-width obfuscation (`O\u200bT\u200bP`), fullwidth digits, spaced echoes (`739-104`), masked cards (`ending in 1111`), and 80-transcript property fuzzing.

## 6. Empirical Benchmarks & Performance Metrics
**Environment:** Windows 11, Python 3.11.9, 20 logical cores, 15.7 GB RAM, 8 workers, `ENABLE_PRESIDIO_NER=false`, 20% violation mix.
- **100k Analysis Engine:** `41.741 s` (**2,395.75 calls/sec**, >207M/day), `avg=0.4214 ms`, `P50=0.3026 ms`, `P95=0.6493 ms`, `P99=1.1504 ms`, RSS `311.37->403.75 MB`.
- **5k SQLite WAL E2E:** Single-call concurrent `15.306 s` (`326.66 calls/s`, `P95=50.56 ms`); transactional `audit_batch` **`6.18 s` (`809.02 calls/s`, 2.48× speedup)**.
- **Adversarial Suite (`N=210`):** Deterministic `Precision=1.0`, `Recall=0.7143`, `F1=0.8333`; Hybrid **`Precision=1.0`, `Recall=1.0`, `F1=1.0`, `FPR=0.0`, `P99=0.5784 ms`**.

## 7. Trade-Off Analysis & Scalability Limits
- **Space vs. Speed:** Storing redacted transcripts aids auditability (`store_redacted_transcripts=false` disables it). Compiled rules and per-clause PII caching trade minimal RAM for 4× fewer scans.
- **10× Bottlenecks (1M+ calls/day) & Remediation:**
  1. SQLite single-writer lock (`P99=418.89 ms`) -> partitioned PostgreSQL with Kafka/Redis Streams workers.
  2. `AnalyticsService.get_metrics()` sorts all durations in Python ($O(N \log N)$) -> t-digest streaming quantiles or pre-aggregated rollups.

## 8. AI Assistance Audit Log (Mandatory)
- **Tools Used:** Gemini-class AI assistant for scaffolding, refactoring, tests, and benchmarks.
- **Diagnosed Flaw & Fix:** When refactoring `PolicyEngine` to single-pass per-clause PII caching, `PiiDetector` ran unprefixed `_AADHAAR_RE` before contextual `_BANK_ACCT_RE`, marking `"account number is 987654321012"` as `AADHAAR` and suppressing `POL-PII-002` (`test_pii_detection_categories_and_severities` failed). Also `[ -\s]` caused `re.error: bad character range`. Fixed by ordering `_BANK_ACCT_RE` before `_AADHAAR_RE` and using `[\s-]`.
