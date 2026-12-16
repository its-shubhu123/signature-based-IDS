# 🛡️ Hybrid Network Intrusion Detection System (IDS)

![Python](https://img.shields.io/badge/Python-3.9%2B-blue?style=flat-square&logo=python)
![Scikit-Learn](https://img.shields.io/badge/Scikit--Learn-Random%20Forest-orange?style=flat-square&logo=scikit-learn)
![Scapy](https://img.shields.io/badge/Scapy-PCAP%20Analysis-green?style=flat-square)
![Cybersecurity](https://img.shields.io/badge/Domain-Network%20Security-red?style=flat-square)

A two-tier cascade **Hybrid Network Intrusion Detection System** built in Python. It combines fast, deterministic **Snort-compatible signature matching (Tier 1)** with a **Random Forest Machine Learning classifier (Tier 2)** to detect both known network exploits and disguised/zero-day payloads in offline PCAP traffic captures.

---

## 🎯 Problem Statement & Solution

Traditional Network IDSs face an architectural trade-off:
* **Signature-Based IDS (e.g., Snort):** Blazing fast for known exploits, but **100% blind to zero-day attacks and disguised payloads** (e.g., inline SQL comments like `UN/**/ION SEL/**/ECT`).
* **Pure Machine Learning IDS:** Capable of catching unseen anomalies, but introduces high computational overhead and excessive false positives if run on every single packet.

**Our Solution:** A **Two-Tier Cascade Pipeline**. Tier 1 filters out known threats at native memory speeds using Snort-style rules. Only packets that bypass Tier 1 are escalated to Tier 2, where a Random Forest model evaluates statistical payload features to catch disguised threats.

---

## 🏗️ System Architecture

```text
[ Offline PCAP Capture ] ──► [ Scapy Packet Decoder (5-Tuple + Payload) ]
                                            │
                                            ▼
                         ┌─────────────────────────────────────┐
                         │ TIER 1: Signature Engine (In-Memory)│
                         └──────────────────┬──────────────────┘
                                            │
                                  [ Signature Match? ]
                                 ┌──────────┴──────────┐
                               (YES)                  (NO)
                                 │                     │
                                 ▼                     ▼
                       [CRITICAL ALERT]    ┌──────────────────────────────────┐
                        (Fast-Path Exit)   │ TIER 2: Feature Extractor        │
                                           │ (Length, Entropy, Special Chars) │
                                           └────────────────┬─────────────────┘
                                                            │
                                                            ▼
                                           ┌──────────────────────────────────┐
                                           │ Random Forest Classifier         │
                                           └────────────────┬─────────────────┘
                                                            │
                                                 [ Probability >= 0.75? ]
                                                 ┌──────────┴──────────┐
                                               (YES)                  (NO)
                                                 │                     │
                                                 ▼                     ▼
                                         [ANOMALY ALERT]           [BENIGN]
                                                │
                                                ▼
                                    [ logs/ids_alerts.log ]
```

---

## ⚙️ Technical Implementation

### 1. Tier 1: Fast-Path Signature Engine 
* Compiles external Snort-compatible rules (`config/signatures.rules`) into in-memory `Signature` objects using Regular Expressions.
* Inspects 5-tuple network headers (`Src IP`, `Src Port`, `Dst IP`, `Dst Port`, `Protocol`) and application payloads.
* Example Rule:
  ```text
  alert tcp any any -> any 80 (msg:"SQL Injection: UNION SELECT"; content:"UNION SELECT"; sid:1000001; rev:1;)
  ```

### 2. Tier 2: Machine Learning Anomaly Engine 
When an obfuscated packet bypasses Tier 1, `FeatureExtractor` converts the raw payload into a **6-dimensional numerical vector**:

| # | Feature | Security Purpose |
| :-: | :--- | :--- |
| **1** | **Payload Length** | Detects oversized buffer overflows or abnormally short probes. |
| **2** | **Shannon Entropy** | Measures byte randomness (0–8 scale) to flag encoded shellcode or encrypted exploits. |
| **3** | **Special Character Count** | Counts suspicious syntax (`'`, `"`, `<`, `>`, `/`, `*`, `=`, `;`, `%`). |
| **4** | **Special Character Ratio** | Normalizes symbol density relative to payload size to catch SQL/XSS obfuscation. |
| **5** | **Digit-to-Letter Ratio** | Flags hex-encoded payloads and numeric parameter tampering. |
| **6** | **Destination Port** | Provides Layer 4 application service context (e.g., `80`, `21`, `22`). |

* **Algorithm:** **Random Forest Classifier** (`n_estimators=100`, `max_depth=10`) chosen for microsecond tree-traversal inference and feature explainability.
* **Dataset & Tuning:** Modeled on **CIC-IDS2017** traffic distributions; applied **downsampling** strictly to the training split (preventing data leakage) and tuned the probability threshold to **`0.75`**—achieving **over 92% detection recall** while keeping **false alarms under 5%**.

## 📊 Sample Output

```text
[+] Hybrid IDS Initialized | Tier 1 Rules: 6 | Tier 2: Random Forest (Threshold: 0.75)

[*] Analyzing PCAP trace: tests/sample_traffic.pcap
---------------------------------------------------------------------------
🚨 [2026-03-31 14:30:10] [TIER 1 - SIGNATURE] SQL Injection: UNION SELECT | 203.0.113.5 -> 10.0.0.5:80 | SID:1000001
🚨 [2026-03-31 14:30:10] [TIER 1 - SIGNATURE] Cross-Site Scripting (XSS) | 203.0.113.8 -> 10.0.0.5:80 | SID:1000003
🚨 [2026-03-31 14:30:10] [TIER 1 - SIGNATURE] ICMP Echo Reconnaissance | 203.0.113.9 -> 10.0.0.5:0 | SID:1000006
🚨 [2026-03-31 14:30:10] [TIER 2 - ML ANOMALY] Obfuscated / Zero-Day Payload Detected | 198.51.100.44 -> 10.0.0.5:80 | Confidence:96.0%
---------------------------------------------------------------------------
[+] PCAP analysis complete. Logs saved to 'logs/ids_alerts.log'.
```

*Benign traffic (`192.168.1.10`, `192.168.1.12`) passes silently, known exploits are caught immediately by **Tier 1**, and the masked SQL injection (`198.51.100.44`) bypasses Tier 1 but is caught by **Tier 2 ML**.*

---

## 🔍 Limitations & Future Scope
* **Encrypted Payloads (HTTPS/TLS):** Wire-level payload inspection cannot read TLS-encrypted bodies without SSL termination proxies. Future iterations can incorporate unencrypted TLS handshake metadata and flow-timing features.
* **Throughput Scaling:** Built in Python as a research prototype; production deployment on 10Gbps+ links would require porting the packet ingestion loop to C/C++ with kernel-bypass frameworks (e.g., eBPF or DPDK).
* **Active Prevention (IPS):** Integrating dynamic `iptables` firewall blocking or `TCP RST` packet injection to transition from passive detection to active prevention.
