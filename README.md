![SIEM](https://img.shields.io/badge/SIEM-Microsoft_Sentinel-0078D4)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-T1562.008-critical)
![Detections](https://img.shields.io/badge/Detections-KQL-blue)
![Ledger](https://img.shields.io/badge/Audit_Ledger-Python_%7C_SHA--256-informational)
![Anchor](https://img.shields.io/badge/Anchor-RFC_3161_%7C_DigiCert_TSA-blueviolet)
![License](https://img.shields.io/badge/License-MIT-green)


# Defending the Defenders: Microsoft Sentinel Tamper Detection & Tamper-Evident Audit Ledger

End-to-end Cloud DFIR and Detection Engineering project addressing **MITRE ATT&CK T1562.008 (Impair Defenses: Disable or Modify Cloud Logs)**.

## Problem Statement
Adversaries with cloud control-plane access routinely blind SOC teams by deleting diagnostic settings, filtering out endpoint telemetry, disabling analytics rules, or shortening log retention. Once logs are exported for an investigation, responders also lack cryptographic proof that the incident record was not modified post-hoc.

## Architecture
1. **Live Telemetry & Anti-Forensics Simulation (Azure / Microsoft Sentinel):** Executed 4 controlled log-tampering techniques against an isolated lab workspace (`AzureActivity`, `SentinelAudit`, `SentinelHealth`, and `SecurityAlert`).
2. **Real-Time KQL Detection & Latency Monitoring:** Built scheduled analytics rules with entity mapping (`Account`, `IP`, `Azure Resource`) and a timestamp-skew/ingestion-delay anomaly check (`TimeGenerated` vs. `ingestion_time()`).
3. **Offline Cryptographic Audit Ledger (Python):** Chained exported records into a SHA-256 hash chain with a Merkle root manifest (`src/ledger.py`), anchored externally via **RFC 3161 Trusted Timestamping (DigiCert TSA)** (`src/anchor_tsa.py`).
4. **Adversarial Verification (`src/simulate_tamper.py`):** Evaluated the verifier against 5 distinct post-compromise record-tampering attacks.

## Key Results

| Simulated Attack / Control | Telemetry Table | Observed Ingestion Latency | Detection Outcome |
| :--- | :--- | :--- | :--- |
| Delete Diagnostic Setting (`diag-kv-audit`) | `AzureActivity` | ~451s (write baseline) / Live Alert | **High-Severity Incident (T1562.008)** |
| Modify Data Collection Rule Filter | `AzureActivity` | 115s | Detected via KQL |
| Disable Sentinel Analytics Rule | `SentinelAudit` | 81s – 256s | Detected via KQL |
| Shorten Workspace Retention (90d -> 30d) | `AzureActivity` | 497s – 528s | Detected via KQL |

### Cryptographic Integrity Evaluation
* **Chained Records:** 40 telemetry events across 4 Sentinel tables (`SHA-256` hash chain + Merkle Root).
* **External Anchor:** Verified 5,995-byte RFC 3161 `.tsr` token issued by DigiCert TSA.
* **Tamper Evaluation:** **5 / 5 (100%)** simulated attacks caught:
  * Silent Field Edit (`PAYLOAD TAMPERED`)
  * Timestamp Backdating (`PAYLOAD TAMPERED`)
  * Selective Record Deletion (`SEQUENCE BREAK`)
  * Fake Record Insertion (`PAYLOAD TAMPERED`)
  * Full Downstream Chain Rewrite (`ANCHOR / CHAIN TIP MISMATCH`)

## Repository Structure
```text
siem-tamper-detection-ledger/
├── docs/screenshots/          # Sentinel incidents, KQL output, TSA & tamper-eval proofs
├── kql/                       # Scheduled KQL detection & latency-anomaly queries
├── ledger/                    # Anchor manifest, DigiCert RFC 3161 .tsr token & eval report
├── src/                       # Zero-dependency Python ledger, TSA client & tamper test suite
└── README.md
```

## Evidence & Screenshots

### 1. Live Sentinel Incident Overview (MITRE T1562.008)
![Sentinel Incident Overview](docs/screenshots/01_sentinel_incident_overview.png)

### 2. Sentinel Investigation Graph (Entity Mapping)
![Sentinel Investigation Graph](docs/screenshots/02_sentinel_investigation_graph.png)

### 3. KQL Timestamp & Ingestion-Delay Anomaly Check
![KQL Latency Check](docs/screenshots/03_kql_latency_check.png)

### 4. RFC 3161 External Timestamp Anchor (DigiCert TSA)
![RFC 3161 TSA Proof](docs/screenshots/04_tsa_anchor_proof.png)

### 5. Adversarial Tamper-Detection Evaluation (5/5 Caught)
![Tamper Evaluation 5/5](docs/screenshots/05_tamper_eval_5of5.png)

## Quick Start (Offline Ledger & Verifier)
```bash
# 1. Chain exported Sentinel CSV logs into a hash-chained ledger + Merkle manifest
python src/ledger.py build

# 2. Verify ledger integrity against the anchor manifest
python src/ledger.py verify

# 3. Anchor the manifest hash with a public RFC 3161 Trusted Timestamping Authority
python src/anchor_tsa.py

# 4. Run the 5-attack adversarial tamper-detection test suite
python src/simulate_tamper.py


```

## Limitations & Future Work
* Control-plane logs (`AzureActivity`) exhibited 81s–528s ingestion latency; production deployments should stream `AzureActivity` to an immutable Azure Storage Account (WORM policy) in parallel to prevent workspace deletion before ingestion.
* Future work includes automated daily TSA anchoring via Azure Functions and offline X.509 certificate chain verification using OpenSSL.
* 


## 👤 Author
**Jerick Andrew S**  
