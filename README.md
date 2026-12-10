# Domain Name System (DNS) Filtering Service using Threat Intelligence Feeds and AI/ML Techniques

**B.Tech Computer Science & Engineering (Artificial Intelligence) — Major Project**  
**Group:** G-15 &middot; **Institute:** Shri Vaishnav Institute of Information Technology, SVVV Indore &middot; **Academic Year:** 2026–27  
**Team Members:**  
- **Abhishek Kumrawat (23100BTCSAII14259)** — AI/ML & Detection Lead  
- **Saksham Pathak (23100BTCSAII14315)** — DNS Backend & Integration Lead  
- **Gayatri Patil (23100BTCSAII14302)** — Threat Intelligence & Dashboard Lead  
**Project Guide:** Mr. Amit Dangi  

---

## 1. Project Overview

Modern malware, botnets, and phishing campaigns rely heavily on the Domain Name System (DNS) for Command-and-Control (C2) communications, payload delivery, and credential theft. Attackers employ Domain Generation Algorithms (DGA) to rapidly generate pseudo-random domain names and DNS tunneling to exfiltrate data, bypassing traditional static blocklists.

This project delivers a **production-grade, multi-tier DNS Filtering Service** that integrates:
1. **Real-Time UDP DNS Resolver:** Fast, RFC-compliant UDP DNS server with TTL-aware caching, policy filtering, upstream forwarding, and sinkholing (`0.0.0.0` / `::` / `NXDOMAIN`).
2. **RFC 8484 DNS-over-HTTPS (DoH):** Standards-compliant `GET` and `POST /dns-query` endpoint accepting and returning DNS wire-format messages (`application/dns-message`), providing encrypted DNS capabilities to modern browsers and mobile endpoints.
3. **Resilient Threat Intelligence Subsystem:** Ingestion of multi-source threat intelligence feeds (`domain_list`, `hosts`, `csv`, and STIX 2.1 JSON bundles), provenance attribution, prefix matching via reversed-domain indexing, and bounded exponential backoff retries with HTTP `Retry-After` adherence.
4. **FEED-07 Allowlist Precedence:** Strict guarantee that authorized domain patterns (exact or suffix) bypass threat feeds, ML models, and tunnel heuristics, eliminating business disruption from false-positive blocks.
5. **AI/ML Lexical DGA Detection Engine:** Pre-trained machine learning classifier (`RandomForestClassifier`) extracting 12 pure lexical domain features with sub-10ms inference, detecting pseudo-random algorithmic domains in real time.
6. **Rolling-Window DNS Tunneling Detection:** State-aware heuristic detection tracking per-client and per-registered-domain telemetry (query rates, label Shannon entropy, and distinct subdomains) to identify exfiltration channels without false positives on CDNs.
7. **Configurable 30-Day Query Log Retention:** Automated bounded-batch purging of historical queries older than 30 days (`RETENTION_DAYS`), preventing database bloat and respecting user privacy.
8. **DASH-04 Source-IP Attribution & Telemetry:** Automated tracking of internal client IP addresses responsible for generating malicious queries, enabling incident response teams to locate compromised network hosts.
9. **Web Monitoring Dashboard & REST API:** Responsive administrative UI displaying real-time query logs, feed health, source-IP attribution, model evaluation metrics, and interactive query testing.
10. **Containerized & Service Deployment Assets:** Ready-to-deploy `Dockerfile`, `docker-compose.yml`, Linux `systemd` service unit, and Caddy/Nginx reverse proxy configurations.

---

## 2. System Architecture & Decision Flow

```mermaid
flowchart TD
    Q_UDP["Client UDP Query (:5354)"] --> N["1. Domain Normalization (RFC 1034/1035/1123)"]
    Q_DOH["Client DoH Query (POST/GET /dns-query)"] --> N
    N -->|Invalid Syntax| R_ERR["Refused / FormErr (reason: policy)"]
    N -->|Valid FQDN| C{"2. In-Memory Cache Check"}
    C -->|Cache Hit & Valid TTL| R_CACHE["Return Cached Answer (reason: cache_hit)"]
    C -->|Cache Miss| AL{"3. Allowlist Evaluation (FEED-07)"}
    AL -->|Allowlist Match| FWD_AL["Forward to Upstream DNS (reason: allowlist)"]
    AL -->|No Match| TI{"4. Threat Feed Indicator Scan (FEED-11)"}
    TI -->|Known Threat Match| BLK_TI["Sinkhole 0.0.0.0 (reason: feed_match)"]
    TI -->|Clean / No Match| ML{"5. AI/ML DGA Model Prediction (IF-3)"}
    ML -->|Malicious DGA Detected| BLK_ML["Sinkhole 0.0.0.0 (reason: dga_model)"]
    ML -->|Benign / Timeout / Fallback| TUN{"6. DNS Tunneling Detector"}
    TUN -->|Tunneling Signature Detected| BLK_TUN["Sinkhole NXDOMAIN (reason: tunnel_model)"]
    TUN -->|Clean / Skipped| FWD["7. Forward to Upstream Resolver (reason: upstream)"]
    FWD_AL --> LOG["8. Query Logging to SQLite (IF-2, transport=udp|doh)"]
    BLK_TI --> LOG
    BLK_ML --> LOG
    BLK_TUN --> LOG
    FWD --> LOG
    R_CACHE --> LOG
```

---

## 3. Subsystem Breakdown

### 3.1 Common Typed Contracts (`common/`)
- `common/domain.py`: RFC-compliant domain canonicalization, case folding, trailing dot removal, Punycode/IDNA encoding, public suffix-aware registered domain extraction (`extract_registered_domain`), and domain label reversal for indexed suffix lookups.
- `common/models.py`:
  - `ThreatLookupResult`: In-process threat intelligence result (actions: `ALLOWED`, `BLOCKED`).
  - `DetectionResult`: AI/ML model inference contract with strict safety invariants: timeouts, runtime errors, or skipped evaluations **never equate to a benign prediction**.
  - `QueryLogRecord`: Direct mapping to SQLite `query_log` schema, enforcing the 7 canonical reason codes: `cache_hit`, `allowlist`, `feed_match`, `dga_model`, `tunnel_model`, `policy`, `upstream`, and recording `transport` (`udp`, `tcp`, `doh`).

### 3.2 AI/ML DGA Detection (`detection/`)
- **Benchmark Dataset:** 10,000 domains (5,019 legitimate from Alexa Top 1M, 4,981 malicious across 25 real-world malware families from 360 Netlab). Provenance: Cucchiarelli et al. (2021).
- **Leakage Prevention:** 80/20 train/test split with strictly **0% domain overlap**.
- **Model Artifact:** `detection/models/dga_baseline_rf.joblib` (1.48 MB) and `dga_baseline_rf_metadata.json`.
- **Lexical Features (12):** `consonant_ratio`, `digit_ratio`, `entropy_full`, `entropy_leftmost`, `hyphen_count`, `leftmost_length`, `max_char_run`, `num_labels`, `tld_length`, `total_length`, `unique_char_ratio`, `vowel_ratio`.
- **Measured Evaluation (Held-out Test Set):**
  - Accuracy: **79.25%**
  - Precision: **85.21%**
  - Recall: **70.58%**
  - F1-Score: **77.21%**
  - False Positive Rate: **12.15%**
  - Mean Inference Latency: **9.36 ms** (comfortably under the 40.0 ms budget).

### 3.3 DNS Tunneling Detection (`detection/tunnel.py`)
- State-aware rolling-window heuristic detector tracking telemetry per client IP and registered domain:
  - Rolling window: configurable (default 60 seconds).
  - Metrics tracked: query count, distinct subdomain count, mean subdomain length, and mean Shannon label entropy.
  - Suffix awareness: Uses two-part public suffix table (`co.uk`, `com.au`, etc.) to prevent false grouping under shared TLDs.
  - Safety invariant: Returns `SKIPPED` on insufficient query history; never flags missing telemetry as benign or confirmed threat.

### 3.4 Database Storage & Log Retention (`storage/`)
- SQLite storage engine configured with WAL mode for concurrent, non-blocking readers.
- **30-Day Retention Policy:**
  - `purge_query_log(retention_days=30)` cleans historical records in bounded transactions (`batch_size=1000`).
  - Supports dry-run estimation: `python service.py --purge-logs --retention-days 30 --dry-run`.
  - Daily background worker automatically prunes expired logs during service runtime.
  - Table isolation: Strictly modifies `query_log`; allowlists and threat indicators remain untouched.

### 3.5 Threat Intelligence & STIX 2.1 Ingestion (`threat_intel/`)
- Ingestion parsers for `domain_list`, `hosts`, `csv`, and **STIX 2.1 JSON Bundles** (`[domain-name:value = '...']` and `[url:value = '...']`).
- **Resilient Feed Synchronization:**
  - Bounded exponential backoff retries (`max_retries=3`, `base_delay_s=1.0`, `max_delay_s=30.0`).
  - Classifies retryable (HTTP 429, 5xx, timeouts) vs non-retryable errors (HTTP 4xx, 404).
  - Respects HTTP `Retry-After` header.
  - **Last-Known-Good Preservation:** Complete payload is parsed and validated before touching database; failed synchronizations log an error without wiping existing indicators.
  - Concurrency guard prevents duplicate sync runs for the same feed source.

### 3.6 Core Resolver & RFC 8484 DoH (`resolver/`, `dashboard/`)
- **UDP Resolver:** RFC-compliant UDP server with in-memory TTL caching and upstream forwarding.
- **DoH Endpoint:** `GET` and `POST /dns-query` accepting and emitting binary wire format (`application/dns-message`).
- Full parity with UDP resolution pipeline: DoH queries undergo identical allowlist, threat intelligence, DGA, and tunnel checks, recording `transport='doh'`.

---

## 4. Measured Performance Benchmarks

Measured on the actual implementation under controlled testing (1,000 ML samples, 500 queries per case):

| Pipeline Stage | Mean Latency | 95th Percentile ($p_{95}$) | Budget / SLA | Status |
|---|:---:|:---:|:---:|:---:|
| Feature Extraction | 0.05 ms | 0.08 ms | $< 2.0\text{ ms}$ | PASS |
| ML DGA Inference | 9.36 ms | 10.84 ms | $< 40.0\text{ ms}$ | PASS |
| Cache Hit Resolution | 0.11 ms | 0.15 ms | $< 5.0\text{ ms}$ | PASS |
| Threat Feed Block Resolution | 0.20 ms | 0.26 ms | $< 1.0\text{ ms}$ (NFR-01) | PASS |
| End-to-End DGA Block Resolution | 9.62 ms | 11.44 ms | $< 50.0\text{ ms}$ (NFR-01) | PASS |
| Total Project Resolution SLA | **$< 15\text{ ms}$** | **$< 20\text{ ms}$** | $< 100.0\text{ ms}$ (Brief Req #7) | PASS |

---

## 5. Verification and Test Suite

All 209 unit and integration tests pass with 0 failures and 0 errors:

```bash
python -m pytest tests -v
```

```text
=================== 209 passed, 19 subtests passed in 9.74s ===================
```

### Breakdown of Test Suites
- `tests/test_common/`: 28 tests verifying normalization, RFC rules, IDNA/Punycode, and models.
- `tests/test_detection/`: 93 tests verifying feature extraction, DGA classifier, registry isolation, and rolling-window DNS-tunnel detection.
- `tests/test_storage/`: 12 tests verifying schema initialization, logging, allowlist matching, and 30-day retention purging.
- `tests/test_threat_intel/`: 23 tests verifying feed parsers, STIX 2.1 bundle parsing, exponential backoff, Retry-After adherence, last-known-good preservation, and scheduler concurrency.
- `tests/test_resolver/`: 24 tests verifying cache, sinkholes, live UDP sockets, and RFC 8484 DoH endpoints (GET/POST base64url, content types, error codes).
- `tests/test_dashboard/`: 6 tests verifying REST API endpoints, HTML rendering, allowlist creation, and DASH-04 source-IP attribution.
- `tests/test_integration/`: 2 comprehensive end-to-end tests verifying multi-tier resolution across live sockets.

---

## 6. How to Run and Demonstrate

### 6.1 Prerequisites
```bash
pip install -r requirements.txt
```

### 6.2 Starting the Service
Run the integrated DNS server (UDP port 5354) and Web Dashboard / DoH service (HTTP port 8080) with automatic demonstration data seeding:

```bash
python service.py --dns-port 5354 --web-port 8080
```

### 6.3 Querying the Service

1. **UDP Query (Legitimate Domain):**
   ```bash
   python -c "import dns.message, dns.query; q = dns.message.make_query('google.com', 'A'); r = dns.query.udp(q, '127.0.0.1', port=5354); print(r)"
   ```
2. **UDP Query (Threat Feed Malicious Domain -> Sinkhole 0.0.0.0):**
   ```bash
   python -c "import dns.message, dns.query; q = dns.message.make_query('phishing-bank-login.xyz', 'A'); r = dns.query.udp(q, '127.0.0.1', port=5354); print(r)"
   ```
3. **UDP Query (Algorithmic DGA Domain -> Sinkhole 0.0.0.0):**
   ```bash
   python -c "import dns.message, dns.query; q = dns.message.make_query('cvyh1po636avyrsxebwbkn7.ddns.net', 'A'); r = dns.query.udp(q, '127.0.0.1', port=5354); print(r)"
   ```
4. **RFC 8484 DoH Query (POST wire format):**
   ```bash
   python -c "import dns.message, urllib.request; q = dns.message.make_query('google.com', 'A'); req = urllib.request.Request('http://127.0.0.1:8080/dns-query', data=q.to_wire(), headers={'Content-Type': 'application/dns-message'}); resp = urllib.request.urlopen(req); r = dns.message.from_wire(resp.read()); print(r)"
   ```

### 6.4 Accessing the Monitoring Dashboard
Navigate to:
```text
http://127.0.0.1:8080
```
- Real-time query logs with action and reason-code badges.
- DASH-04 Source-IP Attribution table displaying compromised hosts.
- Interactive domain resolution testing console.

---

## 7. Deployment Options

Detailed production deployment guides (Docker containerization, Linux `systemd` service, and Caddy/Nginx reverse proxy for HTTPS DoH) are available in:
- [`docs/deployment.md`](docs/deployment.md)
- [`docs/ACADEMIC_PROJECT_REPORT.md`](docs/ACADEMIC_PROJECT_REPORT.md)
