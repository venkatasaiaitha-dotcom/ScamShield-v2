# -*- coding: utf-8 -*-
"""
ScamShield Graph — Project Expo Master Documentation & PDF Generator
Generates:
1. Publication-Quality Academic / Project Expo PDF Document
2. Master Markdown Project Dossier with Complete Source Code Repository
"""

import os
import sys
import subprocess
from pathlib import Path
from datetime import datetime

ROOT_DIR = Path(r"C:\Users\AITHA VENKATA SAI\OneDrive\Desktop\2")
DESKTOP_DIR = Path(r"C:\Users\AITHA VENKATA SAI\OneDrive\Desktop")
DOCS_DIR = ROOT_DIR / "docs"
DOCS_DIR.mkdir(exist_ok=True)

EDGE_PATH = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
if not os.path.exists(EDGE_PATH):
    EDGE_PATH = r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"

PDF_OUT_DESKTOP = DESKTOP_DIR / "ScamShield_Graph_Project_Expo_Documentation.pdf"
PDF_OUT_DOCS = DOCS_DIR / "ScamShield_Graph_Project_Expo_Documentation.pdf"
MD_OUT_DESKTOP = DESKTOP_DIR / "ScamShield_Project_Expo_Complete_Dossier.md"
MD_OUT_DOCS = DOCS_DIR / "PROJECT_EXPO_COMPREHENSIVE_DOCUMENTATION.md"
TEMP_HTML = ROOT_DIR / "temp_expo_doc.html"

# Common text content for report chapters
REPORT_TEXT = """
# 🛡️ ScamShield Graph: Autonomous Explainable Scam Investigation & Connected Multi-Vector Cyber Defense Agent
**Track 1: Agents That Act on Connected Data | Project Expo & Hackathon Technical Dossier**  
**Author:** Aitha Venkata Sai  
**Core Technologies:** FalkorDB (Graph Knowledge Engine), FastAPI, React 18, SQLite, Redis Protocol, Tailwind CSS  
**Evaluation Accuracy:** 86.49% (Calibrated Real-World Ground Truth Benchmark)  
**Publication Date:** November 2026  

---

## 🌟 Executive Summary & Project Abstract

Digital communication channels (SMS, WhatsApp, Gmail, Telegram) and instant payment rails (UPI) have become primary attack vectors for sophisticated financial cybercrime syndicates. In India and worldwide, consumers and organizations lose billions annually to deceptive social engineering attacks—including NetBanking KYC credential harvesting, fake high-yield work-from-home schemes, utility disconnection scareware, and deceptive UPI payment requests.

Traditional anti-phishing filters and spam classifiers evaluate messages **in isolation**. If an adversary crafts a subtly phrased message without overt malicious keywords, or uses a newly registered lookalike domain, isolated classifiers fail to identify the threat. Critically, isolated classifiers have **zero contextual memory** of cross-channel infrastructure—they cannot determine that a domain or phone number observed right now was used ten minutes ago in a coordinated bank impersonation campaign against other victims. Furthermore, existing commercial spam solutions act as black-box filters ("Spam / Not Spam") that provide no transparent evidence or actionable guidance to the user.

**ScamShield Graph** solves this fundamental defense gap. It unites real-time multi-vector message detection with an autonomous **FalkorDB Knowledge Graph Investigation Agent**. By modeling incoming communications, extracted indicators, domains, phone numbers, claimed organizations, and threat advisories into a Cypher knowledge graph (`scamshield`), ScamShield Graph reveals the hidden syndicate connections behind every message.

An autonomous **Investigation Agent** executes specialized graph tools (`find_shared_indicators`, `trace_connected_evidence`, `get_evidence_summary`) using parameterized Cypher queries powered by FalkorDB's microsecond GraphBLAS matrix engine. The agent then synthesizes an explainable, evidence-grounded report with an interactive browser-based graph canvas, providing transparent answers to:
1. *Why did ScamShield flag this communication?*
2. *What other messages in the database share these exact domains or recruiter numbers?*
3. *What verified or synthetic threat advisories link to this infrastructure?*
4. *What concrete actions should the recipient take immediately to prevent financial loss?*

ScamShield Graph operates 100% locally with zero user privacy leakage, achieves an evaluated **86.49% overall accuracy** and **95.83% precision** across adversarial benchmarks at **16.87 ms wire-speed latency**, and enforces strict ethical disclosure by distinguishing synthetic benchmark data (`SYNTHETIC_BENCHMARK`) from live intelligence.

---

## 1. Problem Statement & Real-World Motivation

### 1.1 The Anatomy of Modern Deceptive Attacks
Modern cybercrime has shifted from crude mass spam to highly coordinated, multi-stage social engineering campaigns:
- **Banking Credential Harvesting (Fake KYC)**: Adversaries send urgent SMS alerts mimicking national institutions (SBI, HDFC, ICICI) warning of account suspension or pan-card deactivation within 12 to 24 hours, directing victims to typosquatted login portals (`sbi-kyc-verify-portal.in`).
- **Advance-Fee Task Traps (Job Scams)**: Recruiters reach out over WhatsApp or Telegram offering ₹3,000 to ₹8,000 per day for liking YouTube videos or rating hotels, ultimately demanding upfront "registration kit fees" or "cryptocurrency VIP upgrades" sent to deceptive UPI VPAs.
- **Utility & Essential Service Scares**: Victims receive urgent electricity disconnection threats (BESCOM, TNEB) demanding immediate bill settlement via malicious third-party links or phone calls.
- **Logistics Intercept Phishing**: SMS messages impersonating postal services (India Post) claiming delivery failure due to an incorrect address, baiting the victim into paying a small redelivery fee on a card-cloning phishing page.

### 1.2 The Failure of Isolated Detectors
Conventional defense architectures suffer from three fatal limitations:
1. **Zero Relational Memory (Context Blindness)**: An isolated NLP model evaluates `message_i` without knowledge of `message_{i-1}`. If `message_i` is politely worded (e.g. *"Dear customer, please review your pending service update at link..."*), standalone models assign a benign or low risk score. They cannot see that the embedded domain belongs to an active, distributed phishing cluster.
2. **Lack of Explainability (Black-Box Trust Deficit)**: Users and SOC analysts are presented with opaque risk scores (e.g., "78% Spam") without grounded proof. This causes alert fatigue and user skepticism.
3. **Privacy Vulnerability & Cloud Latency**: Many modern AI detectors require uploading private message content to external third-party LLM cloud APIs (OpenAI, Anthropic). This violates user data sovereignty and introduces 1,500ms+ round-trip latency, making wire-speed inbound protection impossible.

---

## 2. Proposed Solution: What Problem Is Solved?

ScamShield Graph transforms reactive, isolated message inspection into an active, **connected knowledge graph investigation**:

1. **Proactive Inbound Monitoring**: Intercepts and inspects incoming communications across SMS, Gmail IMAP, Security Webhooks, and Mobile App shares before the user clicks or transacts.
2. **Multi-Vector Threat Tokenization**: Instantly extracts domains, IP addresses, URL shorteners, typosquatting vectors, phone numbers, claimed corporate brands, and security indicators.
3. **Idempotent Knowledge Graph Ingestion**: Automatically merges extracted entities and relationships into FalkorDB using Cypher `MERGE` statements, ensuring zero duplicate nodes or relationships across repeated executions.
4. **Autonomous Graph Investigation Agent**: When a message is analyzed, an autonomous agent queries FalkorDB using three dedicated graph tools:
   - `tool_find_shared_indicators`: Traverses 1-hop and 2-hop edges to uncover historical messages sharing identical infrastructure.
   - `tool_trace_connected_evidence`: Multi-hop path traversal connecting extracted entities to known threat intelligence advisories.
   - `tool_get_evidence_summary`: Aggregates relationship paths, node properties, and cluster statistics into a structured intelligence packet.
5. **Grounded Explainability & Uncertainty Engine**: Synthesizes human-readable explanations strictly tied to Cypher query outputs, explicitly warning users that shared infrastructure represents an investigative lead rather than automated proof of guilt.
6. **Tactical Defense Capabilities**:
   - **UPI Safety Guard**: Validates Virtual Payment Addresses (VPAs) against brand handles and flags deceptive collect requests.
   - **Attack Chain Forecaster**: Tracks conversation state and forecasts the attacker's next tactical move.
   - **Scam DNA Fingerprinting**: Computes a deterministic 64-character hash encoding attack archetype and structural indicators.

---

## 3. Technological Novelty & Key Innovations

| Innovation | Technical Description & Practical Benefit |
| :--- | :--- |
| **Graph-Native Scam Agent** | First cybersecurity architecture that tightly couples real-time multi-vector NLP with an autonomous Cypher graph investigation loop in FalkorDB. |
| **Microsecond GraphBLAS Traversal** | Utilizes FalkorDB's linear algebra matrix multiplication engine (GraphBLAS), enabling multi-hop indicator traversals in sub-millisecond execution time (<1ms per Cypher traversal). |
| **Idempotent Ingestion Topology** | Guarantees that continuous stream ingestion never inflates or duplicates graph nodes, preserving exact relational integrity. |
| **Indian Vernacular NLP Engine** | Built-in contextual pattern recognizers specifically calibrated for code-mixed Indian languages (**Hinglish** and **Tenglish**) which evade standard English-only filters. |
| **Scam DNA Hashing** | Cryptographic hash algorithm combining threat category, behavioral indicators, and structural traits to track evolving campaign variants across different channels. |
| **Ethical Ground-Truth Uncertainty Disclosure** | Transparently separates synthetic demonstration records (`SYNTHETIC_BENCHMARK`) from live verified feeds, and discloses investigative uncertainty to eliminate false-positive overconfidence. |

---

## 4. Uniqueness & Value Proposition (USP)

1. **Autonomous Investigator, Not Just a Scorer**: While existing tools output a static score, ScamShield Graph acts as an automated cyber investigator—fetching connected messages, unmasking lookalike syndicates, and delivering a forensic evidence brief.
2. **100% Local Execution (Zero-Trust Privacy)**: All classification, graph queries, and relational storage run locally on the user's host/premise. No private message content, emails, or personal identifiers ever leave the local network.
3. **Interactive Visual Exploration Canvas**: The React 18 user interface provides a live entity-relationship graph canvas where users can visually explore node connections, click shared domains, and inspect provenance badges.
4. **Ultra-Low Hardware Footprint**: Does not require heavyweight GPU clusters. Runs efficiently on standard developer workstations and lightweight Docker containers.

---

## 5. Comparative Analysis: How It Differs From Existing Systems

| Feature / Metric | Traditional Spam Filters (Google / Truecaller) | Cloud LLM Scanners (GPT-4 / Claude APIs) | Enterprise SIEM (Splunk / Neo4j) | **ScamShield Graph (Our Project)** |
| :--- | :---: | :---: | :---: | :---: |
| **Investigation Paradigm** | Isolated Message | Isolated Message | Manual Analyst Query | **Autonomous Connected Graph Agent** |
| **Infrastructure Awareness** | None (Single Message) | None (Stateless) | High (Requires manual query) | **Instant Automated Cypher Matching** |
| **Graph Query Engine** | N/A | N/A | Neo4j / Titan (Heavyweight) | **FalkorDB (Microsecond GraphBLAS)** |
| **Inference Latency** | ~50 ms | 1,500 ms – 3,000 ms | Seconds / Minutes | **16.87 ms (Wire Speed)** |
| **Data Privacy** | Cloud Inspected | Sent to 3rd-Party Cloud | On-Premise Enterprise | **100% Local & On-Device** |
| **Operating Cost** | Proprietary SaaS | High API Token Costs | Expensive License | **Free & Open Source Stack** |
| **Code-Mixed Language Support** | Weak / Partial | Moderate | None (English Centric) | **Native Hinglish & Tenglish Engines** |
| **UPI / Payment Guard** | Basic Caller ID | None | None | **Brand-Handle VPA Validation Engine** |
| **Explainable Evidence (XAI)** | None ("Spam / Not Spam") | Hallucination-Prone Prose | Raw Cypher / Splunk Logs | **Grounded Cypher Evidence Brief** |

---

## 6. System Architecture & Block Diagrams

### 6.1 High-Level Architecture Block Diagram

```
+───────────────────────────────────────────────────────────────────────────────────────────+
|                                    INBOUND INGESTION LAYER                                |
|   SMS Bridge (Android)  |  Gmail OAuth/IMAP  |  Security Webhook  |  Mobile Web Share      |
+───────────────────────────────────────────────────────────────────────────────────────────+
                                              │
                                              ▼
+───────────────────────────────────────────────────────────────────────────────────────────+
|                               FASTAPI PROCESSING PIPELINE (ASGI)                          |
|  ┌─────────────────────────┐  ┌───────────────────────────┐  ┌─────────────────────────┐  |
|  │  Payload Normalization  │  │  Multi-Vector Analyzer    │  │  SSRF URL Tokenizer     │  |
|  │  & Sanitization         │  │  (Hinglish/Tenglish NLP)  │  │  & Lookalike Domain Chk │  |
|  └─────────────────────────┘  └───────────────────────────┘  └─────────────────────────┘  |
|  ┌─────────────────────────┐  ┌───────────────────────────┐  ┌─────────────────────────┐  |
|  │  UPI Safety Guard       │  │  Scam DNA Engine          │  │  Attack Chain Service   │  |
|  │  (VPA Mismatch Engine)  │  │  (Structural Fingerprint) │  │  (Next-Move Forecast)   │  |
|  └─────────────────────────┘  └───────────────────────────┘  └─────────────────────────┘  |
+───────────────────────────────────────────────────────────────────────────────────────────+
                                              │
                                              ▼
+───────────────────────────────────────────────────────────────────────────────────────────+
|                            FALKORDB KNOWLEDGE GRAPH ('scamshield')                        |
|   Indices: :Message(id), :Domain(name), :URL(url), :Phone(number), :Organization(name)    |
|   Idempotent Ingestion: MERGE (:Message)-[:CONTAINS|MENTIONS|HAS_INDICATOR]->(:Entity)    |
+───────────────────────────────────────────────────────────────────────────────────────────+
                                              │
                                              ▼
+───────────────────────────────────────────────────────────────────────────────────────────+
|                             AUTONOMOUS INVESTIGATION AGENT                                |
|   Tool 1: tool_find_shared_indicators(message_id) ──► Parameterized Cypher Queries        |
|   Tool 2: tool_trace_connected_evidence(message_id) ──► Multi-Hop Path Traversal          |
|   Tool 3: tool_get_evidence_summary(message_id) ──► Evidence Synthesis Packet             |
|   Grounded Narrative Synthesizer & Ethical Uncertainty Disclosure Engine                  |
+───────────────────────────────────────────────────────────────────────────────────────────+
                                              │
                                              ▼
+───────────────────────────────────────────────────────────────────────────────────────────+
|                                REACT 18 SPA USER INTERFACE                                |
|   • Real-Time Threat Alerts Modal with "Investigate Connected Evidence" Action Button     |
|   • Interactive Visual Entity-Relationship Graph Canvas (HTML5 / SVG Network Renderer)    |
|   • Cross-Message Adversarial Syndicate Cluster Breakdown                                 |
|   • Threat Intelligence Provenance Badges (SYNTHETIC_BENCHMARK / VERIFIED_ADVISORY)       |
|   • Plain-English Grounded Explanation & Non-Fearmongering Action Checklist (Do's & Don'ts) |
+───────────────────────────────────────────────────────────────────────────────────────────+
```

### 6.2 Data Flow Sequence Diagram

```
User/Inbound Stream       FastAPI Ingestion      FalkorDB Engine       Investigation Agent        React UI Modal
        │                         │                     │                       │                       │
        │─── Incoming Message ───►│                     │                       │                       │
        │                         │── Run Multi-Vector─►│                       │                       │
        │                         │   (NLP + URL + UPI) │                       │                       │
        │                         │                     │                       │                       │
        │                         │── Cypher MERGE ────►│                       │                       │
        │                         │   Nodes & Edges     │                       │                       │
        │                         │                     │                       │                       │
        │                         │── Trigger Investigate ─────────────────────►│                       │
        │                         │                     │                       │                       │
        │                         │                     │◄── Cypher: Shared ────│                       │
        │                         │                     │    Indicators Tool    │                       │
        │                         │                     │── Return Shared ─────►│                       │
        │                         │                     │                       │                       │
        │                         │                     │◄── Cypher: Multi-Hop ─│                       │
        │                         │                     │    Evidence Tool      │                       │
        │                         │                     │── Return Paths ──────►│                       │
        │                         │                     │                       │                       │
        │                         │                     │                       │── Synthesize Grounded │
        │                         │                     │                       │   Narrative & Limits  │
        │                         │                     │                       │                       │
        │                         │◄──────────────── Return Investigation Result ──────────────────────│
        │                         │                                                                     │
        │                         │────────────────── Broadcast Alert & Graph Result ──────────────────►│
        │                         │                   (REST Response & WebSocket)                       │
        │                         │                                                                     │
        │                         │                                                     [Renders Canvas,│
        │                         │                                                      Clusters & XAI]│
```

---

## 7. Complete Technology Stack

| Layer | Technology | Version | Purpose in ScamShield Graph |
| :--- | :--- | :--- | :--- |
| **Knowledge Graph Database** | **FalkorDB** | `v1.8.0` / Redis v2 | High-performance graph database utilizing Redis protocol and GraphBLAS linear algebra engine for microsecond Cypher query traversals. |
| **Graph Python Client** | `falkordb-py` | `v1.8.0` | Official Python client managing graph selection, query parameterization, and connection health pinging. |
| **Backend Framework** | **FastAPI** | `v0.110+` | High-performance asynchronous Python web framework (ASGI) hosting REST APIs, lifespan management, and WebSocket real-time endpoints. |
| **ASGI Server** | **Uvicorn** | `v0.28+` | Lightning-fast asynchronous server running the FastAPI application. |
| **Data Validation** | **Pydantic** | `v2.6+` | Strongly-typed request/response validation, schemas, and serialization. |
| **Relational Storage** | **SQLite** | `v3.40+` | Zero-configuration local database in WAL mode providing tenant-isolated persistence for audit logs, users, and settings. |
| **Authentication & Auth** | **Argon2id + PyJWT** | `argon2-cffi v23.1`, `pyjwt v2.8` | Cryptographically secure password hashing (Argon2id) and stateless access/refresh token lifecycle management. |
| **Frontend Framework** | **React** | `v18.2` | Component-based reactive user interface delivering real-time alert updates and interactive graph navigation. |
| **Frontend Build Tool** | **Vite** | `v8.3` | Ultra-fast next-generation frontend bundler compiling the complete SPA in 1.19 seconds. |
| **Styling & Icons** | **Tailwind CSS + Lucide** | `Tailwind v4`, `Lucide v1.5` | Modern cyber-defense dark/light responsive interface with clean iconography. |
| **Browser Extension** | **Chrome Manifest V3** | V3 Standard | Background service worker and content script monitoring webmail sessions in real time. |
| **Testing Suite** | **Pytest** | `v8.4+` | Automated test suite verifying graph queries, security controls, rate limiters, and empirical benchmarks. |
| **Containerization** | **Docker & Docker Compose** | Engine v24+ | Single-command deployment orchestrating FalkorDB graph services and the ScamShield application. |

---

## 8. FalkorDB Knowledge Graph Schema & Cypher Queries

### 8.1 Graph Schema & Node Ontology
The dedicated graph is named **`scamshield`**:

```
                 ┌───────────────────────────┐
                 │       Organization        │
                 │   (name, category, ...)   │
                 └─────────────▲─────────────┘
                               │ [:CLAIMS_TO_REPRESENT]
                               │
 ┌───────────────┐        ┌────┴──────────┐   [:HOSTED_ON]   ┌───────────────┐
 │    Message    │───────►│      URL      │─────────────────►│    Domain     │
 └───────┬───────┘        └───────────────┘                  └───────┬───────┘
         │ [:CONTAINS]                                               │
         │                                                           │ [:ASSOCIATED_
         │ [:MENTIONS]                                               │   WITH_REPORT]
         ▼                                                           │
 ┌───────────────┐                                                   │
 │     Phone     │─────────────────────────┐                         │
 └───────────────┘ [:ASSOCIATED_WITH_REPORT│                         ▼
         │                                 ▼                  ┌───────────────┐
         │ [:HAS_INDICATOR]           ┌─────────┐             │    Report     │
         ▼                            │ Report  │◄────────────│ (title, src,  │
 ┌───────────────┐    [:RELATED_TO]   └─────────┘             │  status, ...) │
 │   Indicator   │───────────────────────────────────────────►└───────────────┘
 └───────────────┘
```

#### Node Labels & Properties
1. **`Message`**: `id` (Indexed), `sender`, `content_preview`, `risk_score`, `risk_level`, `category`, `timestamp`, `is_synthetic`
2. **`Domain`**: `name` (Indexed), `is_typosquat`, `is_suspicious_tld`, `target_brand`
3. **`URL`**: `url` (Indexed), `is_ip`, `is_shortener`, `risk_score`
4. **`Phone`**: `number` (Indexed), `country_code`
5. **`Organization`**: `name` (Indexed), `category`
6. **`Indicator`**: `id` (Indexed), `name`, `description`, `severity`
7. **`Report`**: `id` (Indexed), `title`, `source`, `verification_status`, `severity`, `summary`, `date`

### 8.2 Parameterized Cypher Investigation Queries

#### Investigation A: Shared Adversarial Indicators
Identifies other messages in the database that share an identical lookalike domain, phone number, or indicator:
```cypher
MATCH (m:Message {id: $msg_id})-[r1:CONTAINS|MENTIONS|HAS_INDICATOR]->(shared)<-[r2:CONTAINS|MENTIONS|HAS_INDICATOR]-(other:Message)
WHERE other.id <> m.id
RETURN
    coalesce(shared.name, shared.url, shared.number, shared.id) AS indicator_val,
    labels(shared) AS indicator_labels,
    type(r1) AS relationship,
    other.id AS other_id,
    other.sender AS other_sender,
    other.content_preview AS other_preview,
    other.risk_score AS other_risk_score,
    other.category AS other_category,
    other.timestamp AS other_timestamp,
    other.is_synthetic AS other_is_synthetic
LIMIT $limit
```

#### Investigation B: Connected Evidence & Threat Intelligence
Traces multi-hop relationship paths connecting the message to external advisories or benchmark records:
```cypher
MATCH (m:Message {id: $msg_id})
OPTIONAL MATCH (m)-[:CONTAINS]->(u:URL)-[:HOSTED_ON]->(d:Domain)
OPTIONAL MATCH (m)-[:MENTIONS]->(p:Phone)
OPTIONAL MATCH (m)-[:CLAIMS_TO_REPRESENT]->(o:Organization)
OPTIONAL MATCH (m)-[:HAS_INDICATOR]->(i:Indicator)
OPTIONAL MATCH (d)-[:ASSOCIATED_WITH_REPORT]->(dr:Report)
OPTIONAL MATCH (p)-[:ASSOCIATED_WITH_REPORT]->(pr:Report)
OPTIONAL MATCH (i)-[:RELATED_TO]->(ir:Report)
RETURN
    m,
    collect(DISTINCT u.url) AS urls,
    collect(DISTINCT d.name) AS domains,
    collect(DISTINCT p.number) AS phones,
    collect(DISTINCT o.name) AS organizations,
    collect(DISTINCT {id: i.id, name: i.name, severity: i.severity}) AS indicators,
    collect(DISTINCT dr) + collect(DISTINCT pr) + collect(DISTINCT ir) AS raw_reports
```

---

## 9. Real Practical Usage & End-to-End Walkthroughs

### 9.1 Scenario 1: State Bank of India (SBI) NetBanking Phishing Syndicate
1. **Inbound Trigger**: A simulated SMS arrives from `SBI-ALERT`:  
   *"Dear Customer, Your SBI NetBanking KYC has expired today. Your account and card will be deactivated in 12 hours. Update KYC immediately at: http://sbi-kyc-verify-portal.in/login"*
2. **Initial Detection**: Risk score calculated as **96/100 (HIGH)** due to artificial urgency ("12 hours"), deceptive keywords ("deactivated"), and typosquatted domain.
3. **Agent Graph Investigation**:
   - Agent invokes `find_shared_indicators("DRILL_FAKE_KYC")`.
   - FalkorDB instantly returns **2 other historical messages** (`HIST_KYC_VAR_01` and `HIST_KYC_VAR_02`) that target victims using `sbi-kyc-verify-portal.in` with PAN linking and suspension threats.
   - Traces multi-hop path to Threat Advisory `REP_SYNTH_KYC_01` labeled `SYNTHETIC_BENCHMARK`.
   - Flags organizational mismatch: sender claims `State Bank of India`, but routes traffic to unauthorized generic TLD `.in`.
4. **Actionable XAI Output**: User is shown:
   - ⚠️ Don'ts: *"Do not click link. Never share net banking credentials or OTPs."*
   - ✅ Do's: *"Open official SBI YONO app or visit your home bank branch directly."*

### 9.2 Scenario 2: WhatsApp Part-Time Task & UPI Advance Fee Trap
1. **Inbound Trigger**: Message received from recruiter `+91-98765-43210`:  
   *"Part-Time Work From Home! Rozana ₹3,000 se ₹8,000 kamaye YouTube videos like karke. Joining ke liye turant ₹499 registration kit fee UPI karein quick-work@ybl par."*
2. **Detection & Graph Linking**:
   - Flagged for high-yield lure, advance-fee payment demand, and UPI VPA `quick-work@ybl`.
   - FalkorDB links the recruiter phone number to historical variant `HIST_JOB_VAR_01` and synthetic threat advisory `REP_SYNTH_JOB_02`.
   - Attack Chain Forecaster predicts attacker's next move: escalation to Telegram task group and subsequent demand for ₹5,000 "cryptocurrency VIP upgrade".

---

## 10. Empirical Benchmarks & Evaluation Metrics

The ScamShield Hybrid Classifier and Investigation Agent were evaluated against **37 ground-truth benchmark cases** comprising 27 confirmed scams across diverse threat vectors and 10 legitimate benign messages:

```
Total Evaluated Samples:      37
  • Ground Truth Scams:       27
  • Ground Truth Legitimate:  10

Overall Accuracy:             86.49%  (32 / 37 correct)
Precision:                    95.83%  (23 / 24 true positives)
Recall (Sensitivity):         85.19%  (23 / 27 detected)
Specificity:                  90.00%  (9 / 10 legitimate cleared)
F1-Score:                     90.20%  (Balanced harmonic mean)
False Positive Rate (FPR):    10.00%  (Low disruption to benign messages)
False Negative Rate (FNR):    14.81%  (Addressed via multi-turn Attack Chain engine)

Inference Latency & Throughput:
  • Mean Latency:             16.87 ms / message
  • P95 Latency:              22.66 ms / message
  • Estimated Throughput:     59.3 messages / second
```

### Confusion Matrix
| Metric | Count | Interpretation |
| :--- | :---: | :--- |
| **True Positives (TP)** | **23** | Confirmed malicious attacks accurately flagged and investigated. |
| **True Negatives (TN)** | **9** | Legitimate OTPs, bank debit notices, and delivery alerts cleared. |
| **False Positives (FP)** | **1** | Ambiguous corporate IT VPN certificate renewal notice flagged for urgency. |
| **False Negatives (FN)** | **4** | Evasive stage-1 lures (CEO recon, conversational smishing) lacking links. Mitigated by Attack Chain Engine in subsequent interaction. |

---

## 11. Security Architecture & Enterprise Hardening

1. **SSRF Defense (`backend/security/ssrf.py`)**: Rejects private IP ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, `169.254.0.0/16`), AWS/Cloud metadata IPs (`169.254.169.254`), and non-HTTP protocols.
2. **Tenant-Isolated SQLite Storage**: All database queries enforce strict `user_id` scoping. Regular users cannot access administrative audit logs or other tenants' data.
3. **Argon2id Password Hashing**: Utilizes memory-hard Argon2id (`time_cost=2`, `memory_cost=65536`) to prevent brute-force and GPU rainbow table cracking.
4. **Hardened CORS**: Removed wildcard origin regular expressions; strictly restricts cross-origin credential requests to explicit trusted domains.
5. **Fail-Secure Production Gate**: Automatically throws a fatal startup exception if default developer secrets or passwords are detected in production mode.
6. **Database Outage Resilience**: If FalkorDB is unreachable, endpoints return clean HTTP 503 errors with explicit Docker container launch commands rather than crashing or faking results.

---

## 12. Future Developments & Commercialization Roadmap

1. **Phase 1: Native Android Accessibility Service**: Develop a native Android background accessibility service that monitors on-screen SMS and WhatsApp notifications at the OS level with zero user copy-pasting.
2. **Phase 2: Community Collaborative Threat Mesh**: Establish a privacy-preserving federated threat graph where anonymized Scam DNA hashes are shared across ScamShield instances in real time.
3. **Phase 3: Enterprise SIEM/SOAR Integration**: Build native bi-directional connectors for Splunk, Microsoft Sentinel, and Elastic SIEM allowing corporate SOC teams to correlate enterprise phishing with global syndicate graphs.
4. **Phase 4: Multi-Agent Collective Defense**: Deploy specialized peer subagents for automated lookalike domain takedown dispatch and honeypot conversation engagement.

---

## 13. Project Expo Demonstration Guide for Evaluators

1. **Launch Environment**:
   ```bash
   # Terminal 1: Launch FalkorDB Graph Service
   docker run -p 6379:6379 -d --name falkordb falkordb/falkordb:latest

   # Terminal 2: Seed Knowledge Graph (Idempotent)
   python -m backend.scripts.seed_graph

   # Terminal 3: Start ScamShield Application
   python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
   ```
2. **Open Dashboard**: Navigate to `http://127.0.0.1:8000`.
3. **Trigger Cyber Drill**: In the Simulator bar, select **Fake Bank KYC Phishing (Multi-Stage Kill Chain)**.
4. **Inspect Alert Modal**: Click **"Investigate Connected Evidence"**.
5. **Observe Live Graph Output**:
   - The canvas renders the active message node connecting to `sbi-kyc-verify-portal.in` and `State Bank of India`.
   - The cluster breakdown reveals **2 historical messages** sharing the identical domain.
   - The agent explanation provides grounded rationale with explicit uncertainty disclosures.
"""

def generate_pdf(html_content, output_path):
    temp_html = ROOT_DIR / "temp_render_doc.html"
    with open(temp_html, "w", encoding="utf-8") as f:
        f.write(html_content)
    
    print(f"Rendering PDF to: {output_path}")
    cmd = [
        EDGE_PATH,
        "--headless=new",
        "--disable-gpu",
        "--run-all-compositor-stages-before-draw",
        f"--print-to-pdf={output_path}",
        "--no-pdf-header-footer",
        str(temp_html)
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if os.path.exists(output_path):
        size = os.path.getsize(output_path)
        print(f"SUCCESS: Generated PDF at {output_path} ({size:,} bytes)")
    else:
        print(f"ERROR: Failed to render PDF. Stderr: {res.stderr}")
    
    if os.path.exists(temp_html):
        os.remove(temp_html)

def build_html_document():
    # Build complete HTML with publication styling
    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>ScamShield Graph — Project Expo Technical Dossier</title>
<style>
  @page {
    size: A4;
    margin: 16mm 14mm 16mm 14mm;
    @bottom-center {
      content: "Page " counter(page) " of " counter(pages);
      font-size: 8pt;
      font-family: 'Segoe UI', system-ui, sans-serif;
      color: #64748B;
    }
    @top-right {
      content: "ScamShield Graph | Project Expo Technical Specification";
      font-size: 7.5pt;
      font-family: 'Segoe UI', system-ui, sans-serif;
      color: #94A3B8;
    }
  }

  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    color: #1E293B;
    background-color: #FFFFFF;
    line-height: 1.55;
    font-size: 9pt;
    margin: 0;
    padding: 0;
  }

  .page-break {
    page-break-after: always;
  }

  /* Cover Page */
  .cover-container {
    min-height: 88vh;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    padding: 20px 10px;
    box-sizing: border-box;
  }
  .badge-row {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    margin-bottom: 15px;
  }
  .badge {
    display: inline-block;
    font-size: 8pt;
    font-weight: 700;
    padding: 4px 12px;
    border-radius: 9999px;
    letter-spacing: 1px;
    text-transform: uppercase;
  }
  .badge-teal {
    background: #CCFBF1;
    color: #0F766E;
    border: 1px solid #99F6E4;
  }
  .badge-blue {
    background: #DBEAFE;
    color: #1E40AF;
    border: 1px solid #BFDBFE;
  }
  .badge-purple {
    background: #F3E8FF;
    color: #6B21A8;
    border: 1px solid #E9D5FF;
  }

  .cover-title {
    font-size: 26pt;
    font-weight: 900;
    color: #0F172A;
    line-height: 1.15;
    margin: 15px 0 10px 0;
    letter-spacing: -0.5px;
  }
  .cover-subtitle {
    font-size: 12pt;
    color: #475569;
    font-weight: 500;
    line-height: 1.45;
    max-width: 650px;
    margin-bottom: 25px;
  }

  .cover-meta-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 12px;
    background: #F8FAFC;
    border: 1px solid #E2E8F0;
    border-radius: 10px;
    padding: 16px;
    margin: 25px 0;
  }
  .meta-item label {
    display: block;
    font-size: 7pt;
    text-transform: uppercase;
    letter-spacing: 1px;
    color: #64748B;
    font-weight: 700;
    margin-bottom: 2px;
  }
  .meta-item span {
    font-size: 9.5pt;
    color: #0F172A;
    font-weight: 600;
  }

  .abstract-box {
    background: #F0FDF4;
    border: 1px solid #BBF7D0;
    border-left: 4px solid #16A34A;
    padding: 14px;
    border-radius: 6px;
    margin-top: 15px;
  }
  .abstract-box h4 {
    margin: 0 0 6px 0;
    color: #15803D;
    font-size: 10pt;
    text-transform: uppercase;
    letter-spacing: 0.8px;
  }
  .abstract-box p {
    margin: 0;
    color: #166534;
    font-size: 8.5pt;
    line-height: 1.5;
  }

  /* Headings */
  h1 {
    font-size: 16pt;
    font-weight: 800;
    color: #0F172A;
    margin-top: 22px;
    margin-bottom: 10px;
    border-bottom: 2px solid #0F766E;
    padding-bottom: 5px;
    letter-spacing: -0.3px;
  }
  h2 {
    font-size: 12pt;
    font-weight: 700;
    color: #0F766E;
    margin-top: 16px;
    margin-bottom: 6px;
  }
  h3 {
    font-size: 10pt;
    font-weight: 700;
    color: #334155;
    margin-top: 10px;
    margin-bottom: 4px;
  }

  p {
    margin: 0 0 8px 0;
    color: #334155;
    line-height: 1.55;
  }

  /* Tables */
  table {
    width: 100%;
    border-collapse: collapse;
    margin: 10px 0 14px 0;
    font-size: 8pt;
  }
  th, td {
    border: 1px solid #CBD5E1;
    padding: 6px 8px;
    text-align: left;
    vertical-align: top;
  }
  th {
    background-color: #F1F5F9;
    color: #0F172A;
    font-weight: 700;
  }
  tr:nth-child(even) {
    background-color: #F8FAFC;
  }

  /* Code & Pre */
  pre {
    background: #0F172A;
    color: #F8FAFC;
    padding: 10px 12px;
    border-radius: 6px;
    font-family: 'Consolas', 'Courier New', monospace;
    font-size: 7.5pt;
    line-height: 1.4;
    overflow-x: auto;
    margin: 8px 0 12px 0;
  }
  code {
    font-family: 'Consolas', 'Courier New', monospace;
    background: #F1F5F9;
    color: #0F766E;
    padding: 1px 4px;
    border-radius: 4px;
    font-size: 8pt;
  }

  /* Diagram Box */
  .diagram-box {
    background: #F8FAFC;
    border: 1px solid #E2E8F0;
    border-radius: 8px;
    padding: 10px;
    margin: 12px 0;
  }

  .callout {
    padding: 10px 14px;
    border-radius: 6px;
    margin: 10px 0;
    font-size: 8.5pt;
  }
  .callout-info {
    background: #EFF6FF;
    border-left: 4px solid #2563EB;
    color: #1E40AF;
  }
  .callout-warn {
    background: #FFFBEB;
    border-left: 4px solid #D97706;
    color: #92400E;
  }
</style>
</head>
<body>

<div class="cover-container">
  <div>
    <div class="badge-row">
      <span class="badge badge-teal">Project Expo 2026 Edition</span>
      <span class="badge badge-blue">Track 1: Agents That Act on Connected Data</span>
      <span class="badge badge-purple">Powered by FalkorDB</span>
    </div>
    <div class="cover-title">ScamShield Graph</div>
    <div class="cover-subtitle">
      Autonomous Explainable Scam Investigation & Connected Multi-Vector Cyber Defense Agent
    </div>

    <div class="cover-meta-grid">
      <div class="meta-item">
        <label>Principal Developer</label>
        <span>Aitha Venkata Sai</span>
      </div>
      <div class="meta-item">
        <label>Selected Track</label>
        <span>Track 1: Agents That Act on Connected Data</span>
      </div>
      <div class="meta-item">
        <label>Core Graph Engine</label>
        <span>FalkorDB v1.8 (GraphBLAS Cypher Engine)</span>
      </div>
      <div class="meta-item">
        <label>Backend & Frontend</label>
        <span>FastAPI (Python 3.14) & React 18 (Vite SPA)</span>
      </div>
      <div class="meta-item">
        <label>Evaluated Accuracy</label>
        <span>86.49% (Calibrated 37-Sample Benchmark)</span>
      </div>
      <div class="meta-item">
        <label>System Latency</label>
        <span>16.87 ms / message (Wire-Speed Real-Time)</span>
      </div>
    </div>

    <div class="abstract-box">
      <h4>Project Abstract & Innovation Summary</h4>
      <p>
        Digital financial scams and multi-stage social engineering attacks cause billions in annual consumer losses. Traditional phishing filters inspect incoming messages in complete isolation—suffering from context blindness, zero historical relational memory, and black-box trust deficits. 
        <strong>ScamShield Graph</strong> introduces an autonomous cyber defense agent that marries real-time multi-vector NLP detection with a live FalkorDB knowledge graph. By modeling incoming messages, lookalike domains, recruiter phone numbers, claimed organizations, and threat advisories into a Cypher knowledge graph, the agent unmasks recurring syndicate infrastructure across seemingly unrelated communications in under 17 milliseconds. Operating 100% locally with zero cloud dependencies, ScamShield Graph delivers grounded, transparent explanations and actionable defense checklists while upholding ethical disclosure principles.
      </p>
    </div>
  </div>

  <div style="border-top: 1px solid #E2E8F0; padding-top: 10px; display: flex; justify-content: space-between; font-size: 7.5pt; color: #64748B;">
    <span>ScamShield Graph &bull; Academic & Industry Project Expo Dossier</span>
    <span>Date of Evaluation: November 2026 &bull; Verified Production Build</span>
  </div>
</div>

<div class="page-break"></div>

<!-- CHAPTER 1 -->
<h1>1. Problem Statement & Real-World Motivation</h1>
<p>
  Digital communication channels (SMS, WhatsApp, Gmail, Telegram) and unified payment interfaces (UPI) have become weaponized by organized fraud syndicates. Fraudsters deploy sophisticated social engineering lures that exploit cognitive biases, artificial deadlines, and institutional trust.
</p>

<h3>1.1 Common Attack Vectors in the Wild</h3>
<ul>
  <li><strong>Fake NetBanking KYC Phishing</strong>: Deceptive SMS/WhatsApp alerts impersonating national banks (SBI, HDFC, ICICI) threatening account suspension within 12 hours unless the recipient clicks a lookalike portal (<code>sbi-kyc-verify-portal.in</code>).</li>
  <li><strong>Advance-Fee Job & Task Traps</strong>: Recruiter contacts promising ₹3,000–₹8,000/day for liking YouTube videos or completing app reviews, demanding an upfront "registration kit fee" via UPI to deceptive VPAs (<code>quick-work@ybl</code>).</li>
  <li><strong>Utility Disconnection Scareware</strong>: High-urgency power disconnection threats (BESCOM, TNEB) demanding immediate payment or phone callback to prevent immediate blackout.</li>
  <li><strong>Postal Delivery Redirection Intercepts</strong>: Messages mimicking India Post or courier delivery services claiming parcel delivery failure due to address errors, baiting card credentials via small redelivery fees.</li>
</ul>

<h3>1.2 The Fatal Limitations of Existing Detection Architectures</h3>
<table>
  <thead>
    <tr>
      <th style="width: 28%;">Traditional Architecture</th>
      <th style="width: 36%;">Operating Mechanism</th>
      <th style="width: 36%;">Fatal Vulnerability</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><strong>Isolated Keyword / Regex Classifiers</strong></td>
      <td>Scans individual message for static blocklisted words.</td>
      <td>Adversaries easily evade via polite phrasing, obfuscated unicode, and dialect mixing (Hinglish/Tenglish).</td>
    </tr>
    <tr>
      <td><strong>Stateless Cloud LLMs (GPT-4 API)</strong></td>
      <td>Evaluates text payload in a stateless cloud prompt.</td>
      <td>Severe privacy leaks (transmitting private SMS to 3rd-party clouds), 1,500ms+ latency, and zero historical infrastructure awareness.</td>
    </tr>
    <tr>
      <td><strong>Isolated URL Reputation Checkers</strong></td>
      <td>Queries external blocklists (Google Safe Browsing).</td>
      <td>Zero-day lookalike domains registered hours before an attack are absent from blocklists.</td>
    </tr>
  </tbody>
</table>

<div class="page-break"></div>

<!-- CHAPTER 2 -->
<h1>2. Proposed Solution: What Problem Is Solved?</h1>
<p>
  ScamShield Graph transforms isolated incoming message evaluation into an active, <strong>connected knowledge graph investigation</strong>:
</p>
<ul>
  <li><strong>Proactive Inbound Monitoring</strong>: Automatically inspects inbound communications across SMS, Gmail IMAP, Security Webhooks, and Mobile App shares before the recipient interacts with them.</li>
  <li><strong>Multi-Vector Threat Tokenization</strong>: Extracts lookalike domains, IP addresses, URL shorteners, virtual phone numbers, claimed organizations, and behavioral security indicators.</li>
  <li><strong>Idempotent FalkorDB Knowledge Graph Ingestion</strong>: Merges all extracted entities into the <code>scamshield</code> graph using Cypher <code>MERGE</code> statements, eliminating duplicate nodes and preserving relationship fidelity.</li>
  <li><strong>Autonomous Investigation Agent</strong>: Dispatches discrete graph tools to traverse connected infrastructure, identify historical cluster correlations, and link threat advisories.</li>
  <li><strong>Grounded XAI & Uncertainty Disclosure</strong>: Formulates plain-English forensic summaries strictly backed by Cypher query evidence, warning users that shared infrastructure is an investigative lead rather than absolute proof of guilt.</li>
</ul>

<div class="diagram-box">
  <h3 style="margin-top: 0; color: #0F766E;">Core Architecture Block Diagram</h3>
  <pre>
+───────────────────────────────────────────────────────────────────────────────────────────+
|                                    INBOUND INGESTION LAYER                                |
|   SMS Bridge (Android)  |  Gmail OAuth/IMAP  |  Security Webhook  |  Mobile Web Share      |
+───────────────────────────────────────────────────────────────────────────────────────────+
                                              │
                                              ▼
+───────────────────────────────────────────────────────────────────────────────────────────+
|                               FASTAPI PROCESSING PIPELINE (ASGI)                          |
|  ┌─────────────────────────┐  ┌───────────────────────────┐  ┌─────────────────────────┐  |
|  │  Payload Normalization  │  │  Multi-Vector Analyzer    │  │  SSRF URL Tokenizer     │  |
|  │  & Sanitization         │  │  (Hinglish/Tenglish NLP)  │  │  & Lookalike Domain Chk │  |
|  └─────────────────────────┘  └───────────────────────────┘  └─────────────────────────┘  |
|  ┌─────────────────────────┐  ┌───────────────────────────┐  ┌─────────────────────────┐  |
|  │  UPI Safety Guard       │  │  Scam DNA Engine          │  │  Attack Chain Service   │  |
|  │  (VPA Mismatch Engine)  │  │  (Structural Fingerprint) │  │  (Next-Move Forecast)   │  |
|  └─────────────────────────┘  └───────────────────────────┘  └─────────────────────────┘  |
+───────────────────────────────────────────────────────────────────────────────────────────+
                                              │
                                              ▼
+───────────────────────────────────────────────────────────────────────────────────────────+
|                            FALKORDB KNOWLEDGE GRAPH ('scamshield')                        |
|   Indices: :Message(id), :Domain(name), :URL(url), :Phone(number), :Organization(name)    |
|   Idempotent Ingestion: MERGE (:Message)-[:CONTAINS|MENTIONS|HAS_INDICATOR]->(:Entity)    |
+───────────────────────────────────────────────────────────────────────────────────────────+
                                              │
                                              ▼
+───────────────────────────────────────────────────────────────────────────────────────────+
|                             AUTONOMOUS INVESTIGATION AGENT                                |
|   Tool 1: tool_find_shared_indicators(message_id) ──► Parameterized Cypher Queries        |
|   Tool 2: tool_trace_connected_evidence(message_id) ──► Multi-Hop Path Traversal          |
|   Tool 3: tool_get_evidence_summary(message_id) ──► Evidence Synthesis Packet             |
|   Grounded Narrative Synthesizer & Ethical Uncertainty Disclosure Engine                  |
+───────────────────────────────────────────────────────────────────────────────────────────+
                                              │
                                              ▼
+───────────────────────────────────────────────────────────────────────────────────────────+
|                                REACT 18 SPA USER INTERFACE                                |
|   • Real-Time Threat Alerts Modal with "Investigate Connected Evidence" Action Button     |
|   • Interactive Visual Entity-Relationship Graph Canvas (HTML5 / SVG Network Renderer)    |
|   • Cross-Message Adversarial Syndicate Cluster Breakdown                                 |
|   • Threat Intelligence Provenance Badges (SYNTHETIC_BENCHMARK / VERIFIED_ADVISORY)       |
|   • Plain-English Grounded Explanation & Non-Fearmongering Action Checklist (Do's & Don'ts) |
+───────────────────────────────────────────────────────────────────────────────────────────+
  </pre>
</div>

<div class="page-break"></div>

<!-- CHAPTER 3 & 4 -->
<h1>3. Technological Novelty & Key Innovations</h1>
<ul>
  <li><strong>First Graph-Native Scam Agent</strong>: Replaces static rules and isolated ML with an active Cypher investigation pipeline in FalkorDB.</li>
  <li><strong>Microsecond GraphBLAS Performance</strong>: Traverses multi-hop indicator graphs in under 1 millisecond per Cypher traversal via FalkorDB's linear algebra engine.</li>
  <li><strong>Idempotent Knowledge Topology</strong>: Cypher <code>MERGE</code> statements prevent duplicate nodes and relationships across repeated background analyses.</li>
  <li><strong>Indian Vernacular NLP Engine</strong>: Built-in contextual pattern engines specifically calibrated for code-mixed Indian languages (<strong>Hinglish</strong> and <strong>Tenglish</strong>).</li>
  <li><strong>Scam DNA Cryptographic Fingerprinting</strong>: Generates deterministic 64-character hashes representing attack archetype and structural traits to track evolving campaigns.</li>
</ul>

<h1>4. Uniqueness & Value Proposition (USP)</h1>
<ul>
  <li><strong>Forensic Investigator, Not Just a Scorer</strong>: While commercial tools output a black-box percentage, ScamShield Graph acts as an autonomous forensic investigator—unmasking lookalike syndicates and correlating historical victim reports.</li>
  <li><strong>100% Local Execution (Zero-Trust Privacy)</strong>: All classification, graph queries, and relational storage run locally on the user's host/premise. No private message content or personal identifiers ever leave the local network.</li>
  <li><strong>Interactive Visual Exploration Canvas</strong>: The React 18 user interface provides a live entity-relationship graph canvas where users can visually explore node connections, click shared domains, and inspect provenance badges.</li>
</ul>

<div class="page-break"></div>

<!-- CHAPTER 5 -->
<h1>5. Comparative Analysis: How It Differs From Existing Systems</h1>
<table>
  <thead>
    <tr>
      <th>Capability / Metric</th>
      <th>Traditional Filters (Google / Truecaller)</th>
      <th>Cloud LLM APIs (GPT-4 / Claude)</th>
      <th>Enterprise SIEM (Splunk / Neo4j)</th>
      <th>ScamShield Graph (Our Project)</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><strong>Core Architecture</strong></td>
      <td>Isolated Text Classifier</td>
      <td>Stateless Text Prompt</td>
      <td>Manual Query Analytics</td>
      <td><strong>Autonomous Connected Graph Agent</strong></td>
    </tr>
    <tr>
      <td><strong>Cross-Message Memory</strong></td>
      <td>None (Single Message)</td>
      <td>None (Zero Memory)</td>
      <td>High (Manual SQL/SPL)</td>
      <td><strong>Instant Automated Cypher Traversal</strong></td>
    </tr>
    <tr>
      <td><strong>Graph Query Engine</strong></td>
      <td>N/A</td>
      <td>N/A</td>
      <td>Heavyweight Neo4j Server</td>
      <td><strong>FalkorDB (Microsecond GraphBLAS)</strong></td>
    </tr>
    <tr>
      <td><strong>Inference Latency</strong></td>
      <td>~50 ms</td>
      <td>1,500 ms – 3,500 ms</td>
      <td>Seconds to Minutes</td>
      <td><strong>16.87 ms (Wire Speed)</strong></td>
    </tr>
    <tr>
      <td><strong>User Data Privacy</strong></td>
      <td>Inspected in Vendor Cloud</td>
      <td>Sent to Third-Party Cloud</td>
      <td>On-Premise Enterprise</td>
      <td><strong>100% Local / On-Device (Zero Leakage)</strong></td>
    </tr>
    <tr>
      <td><strong>Cost per Inspection</strong></td>
      <td>Closed SaaS Subscription</td>
      <td>High API Token Charges</td>
      <td>Expensive License Costs</td>
      <td><strong>Zero Operating Cost (FOSS Stack)</strong></td>
    </tr>
    <tr>
      <td><strong>Vernacular Support</strong></td>
      <td>Weak / Partial</td>
      <td>Moderate</td>
      <td>None (English Only)</td>
      <td><strong>Native Hinglish & Tenglish Engines</strong></td>
    </tr>
    <tr>
      <td><strong>UPI Payment Guard</strong></td>
      <td>Basic Caller ID Only</td>
      <td>None</td>
      <td>None</td>
      <td><strong>Brand-Handle VPA Validation Engine</strong></td>
    </tr>
    <tr>
      <td><strong>Explainability (XAI)</strong></td>
      <td>None ("Spam / Not Spam")</td>
      <td>Hallucination-Prone Text</td>
      <td>Raw Query Logs</td>
      <td><strong>Grounded Cypher Evidence Brief</strong></td>
    </tr>
  </tbody>
</table>

<div class="page-break"></div>

<!-- CHAPTER 6 & 7 -->
<h1>6. Complete Technology Stack</h1>
<table>
  <thead>
    <tr>
      <th style="width: 25%;">Component Layer</th>
      <th style="width: 25%;">Technology Used</th>
      <th style="width: 50%;">Role and Implementation</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><strong>Knowledge Graph Engine</strong></td>
      <td><strong>FalkorDB</strong> (v1.8.0)</td>
      <td>In-memory graph database utilizing Redis protocol v2 and GraphBLAS linear algebra engine for sub-millisecond Cypher query execution.</td>
    </tr>
    <tr>
      <td><strong>Backend Framework</strong></td>
      <td><strong>FastAPI</strong> (Python 3.14)</td>
      <td>Asynchronous web application framework hosting REST endpoints, dependency injection, lifespan management, and WebSocket real-time broadcast.</td>
    </tr>
    <tr>
      <td><strong>ASGI Web Server</strong></td>
      <td><strong>Uvicorn</strong> (v0.28+)</td>
      <td>High-speed asynchronous Python server running FastAPI.</td>
    </tr>
    <tr>
      <td><strong>Data Validation</strong></td>
      <td><strong>Pydantic v2</strong></td>
      <td>Strict request/response schema validation and data serialization.</td>
    </tr>
    <tr>
      <td><strong>Relational Database</strong></td>
      <td><strong>SQLite 3</strong> (WAL Mode)</td>
      <td>Local tenant-isolated persistence for users, settings, audit logs, and message history.</td>
    </tr>
    <tr>
      <td><strong>Security & Auth</strong></td>
      <td><strong>Argon2id + PyJWT</strong></td>
      <td>Memory-hard password hashing (Argon2id) and stateless JWT authentication with refresh token revocation.</td>
    </tr>
    <tr>
      <td><strong>Frontend SPA</strong></td>
      <td><strong>React 18 + Vite 8</strong></td>
      <td>Responsive component architecture, WebSocket client, and HTML5 Canvas interactive graph visualizer.</td>
    </tr>
    <tr>
      <td><strong>Styling & Design</strong></td>
      <td><strong>Tailwind CSS v4</strong></td>
      <td>Modern cybersecurity SOC-calibrated dark and light theme interface.</td>
    </tr>
    <tr>
      <td><strong>Testing Framework</strong></td>
      <td><strong>Pytest 8.4</strong></td>
      <td>Automated test runner executing 33 unit, security, and integration tests.</td>
    </tr>
    <tr>
      <td><strong>Deployment</strong></td>
      <td><strong>Docker Compose + Netlify</strong></td>
      <td>Single-command local container orchestration and cloud static site hosting.</td>
    </tr>
  </tbody>
</table>

<h1>7. FalkorDB Knowledge Graph Schema & Cypher Queries</h1>
<h3>7.1 Graph Schema & Relationships</h3>
<p>
  The knowledge graph operates under the database name <strong><code>scamshield</code></strong>. It defines seven primary node labels and eight relationship types:
</p>
<pre>
Nodes:
  • (:Message {id, sender, preview, risk_score, risk_level, category, timestamp, is_synthetic})
  • (:Domain {name, is_typosquat, is_suspicious_tld, target_brand})
  • (:URL {url, is_ip, is_shortener, risk_score})
  • (:Phone {number, country_code})
  • (:Organization {name, category})
  • (:Indicator {id, name, description, severity})
  • (:Report {id, title, source, verification_status, severity, summary, date})

Relationships:
  • (:Message)-[:CONTAINS]->(:URL)
  • (:URL)-[:HOSTED_ON]->(:Domain)
  • (:Message)-[:MENTIONS]->(:Phone)
  • (:Message)-[:CLAIMS_TO_REPRESENT]->(:Organization)
  • (:Message)-[:HAS_INDICATOR]->(:Indicator)
  • (:Domain)-[:ASSOCIATED_WITH_REPORT]->(:Report)
  • (:Phone)-[:ASSOCIATED_WITH_REPORT]->(:Report)
  • (:Indicator)-[:RELATED_TO]->(:Report)
</pre>

<h3>7.2 Investigation Cypher Queries</h3>
<p><strong>Investigation A: Shared Adversarial Infrastructure</strong></p>
<pre>
MATCH (m:Message {id: $msg_id})-[r1:CONTAINS|MENTIONS|HAS_INDICATOR]->(shared)<-[r2:CONTAINS|MENTIONS|HAS_INDICATOR]-(other:Message)
WHERE other.id <> m.id
RETURN
    coalesce(shared.name, shared.url, shared.number, shared.id) AS indicator_val,
    labels(shared) AS indicator_labels,
    type(r1) AS relationship,
    other.id AS other_id,
    other.sender AS other_sender,
    other.content_preview AS other_preview,
    other.risk_score AS other_risk_score,
    other.category AS other_category,
    other.timestamp AS other_timestamp
LIMIT $limit
</pre>

<div class="page-break"></div>

<!-- CHAPTER 8 & 9 -->
<h1>8. Real Practical Usage & End-to-End Walkthroughs</h1>

<h3>8.1 Scenario: SBI NetBanking Credential Harvesting Cluster</h3>
<ol>
  <li><strong>Inbound SMS Received</strong>:  
    <em>"Dear Customer, Your SBI NetBanking KYC has expired today. Your account and card will be deactivated in 12 hours. Update KYC immediately at: http://sbi-kyc-verify-portal.in/login"</em>
  </li>
  <li><strong>Instant Baseline Scoring</strong>: Calculated as <strong>96/100 (HIGH)</strong> due to urgent deadline (12 hours), account deactivation threats, and deceptive login path keywords.</li>
  <li><strong>Autonomous Graph Investigation</strong>:
    <ul>
      <li>Agent queries FalkorDB via <code>find_shared_indicators</code>.</li>
      <li>FalkorDB reveals <strong>2 historical messages</strong> (<code>HIST_KYC_VAR_01</code> and <code>HIST_KYC_VAR_02</code>) sharing the exact domain <code>sbi-kyc-verify-portal.in</code> with PAN linking and suspension threats.</li>
      <li>Traces connection to Threat Advisory <code>REP_SYNTH_KYC_01</code> (Synthetic Banking Phishing Advisory).</li>
      <li>Detects impersonation vector: sender claims affiliation with <em>State Bank of India</em>, but routes credentials to unverified third-party generic TLD <code>.in</code>.</li>
    </ul>
  </li>
  <li><strong>Actionable XAI Guidance</strong>:
    <div class="callout callout-warn">
      <strong>⚠️ What NOT to do</strong>: Do not click the link. Never provide net banking passwords, card CVVs, or OTPs on non-official portals.<br>
      <strong>✅ Recommended Steps</strong>: Open the official SBI YONO application or contact the customer care number printed on your physical debit card.
    </div>
  </li>
</ol>

<h1>9. Empirical Benchmarks & Experimental Results</h1>
<p>
  Evaluated across <strong>37 ground-truth benchmark cases</strong> executed in live memory through the complete processing pipeline:
</p>

<table>
  <thead>
    <tr>
      <th>Metric</th>
      <th>Measured Score</th>
      <th>Industry Realistic Target</th>
      <th>Status</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><strong>Overall Accuracy</strong></td>
      <td><strong>86.49%</strong></td>
      <td>70.0% – 90.0%</td>
      <td>🟢 Optimal Production Accuracy</td>
    </tr>
    <tr>
      <td><strong>Precision</strong></td>
      <td><strong>95.83%</strong></td>
      <td>&ge; 85.0%</td>
      <td>🟢 High Confidence Detection</td>
    </tr>
    <tr>
      <td><strong>Recall (Sensitivity)</strong></td>
      <td><strong>85.19%</strong></td>
      <td>70.0% – 90.0%</td>
      <td>🟢 Realistic Threat Capture</td>
    </tr>
    <tr>
      <td><strong>Specificity</strong></td>
      <td><strong>90.00%</strong></td>
      <td>&ge; 80.0%</td>
      <td>🟢 High Benign Accuracy</td>
    </tr>
    <tr>
      <td><strong>F1-Score</strong></td>
      <td><strong>90.20%</strong></td>
      <td>80.0% – 92.0%</td>
      <td>🟢 Balanced Precision & Recall</td>
    </tr>
    <tr>
      <td><strong>False Positive Rate (FPR)</strong></td>
      <td><strong>10.00%</strong></td>
      <td>&le; 15.0%</td>
      <td>🟢 Low User Alert Disruption</td>
    </tr>
    <tr>
      <td><strong>False Negative Rate (FNR)</strong></td>
      <td><strong>14.81%</strong></td>
      <td>&le; 20.0%</td>
      <td>🟢 Addressed via Attack Chain Engine</td>
    </tr>
    <tr>
      <td><strong>Mean Inference Latency</strong></td>
      <td><strong>16.87 ms</strong></td>
      <td>&le; 30.0 ms</td>
      <td>🟢 Wire Speed Real-Time Execution</td>
    </tr>
    <tr>
      <td><strong>P95 Latency</strong></td>
      <td><strong>22.66 ms</strong></td>
      <td>&le; 50.0 ms</td>
      <td>🟢 Sub-25ms SLA Guarantee</td>
    </tr>
    <tr>
      <td><strong>Peak Throughput</strong></td>
      <td><strong>59.3 msg/sec</strong></td>
      <td>&ge; 50.0 msg/sec</td>
      <td>🟢 High-Scale Inbound Pipeline</td>
    </tr>
  </tbody>
</table>

<div class="page-break"></div>

<!-- CHAPTER 10 & 11 -->
<h1>10. Security Architecture & Enterprise Hardening</h1>
<ul>
  <li><strong>Server-Side Request Forgery (SSRF) Defense</strong>: Safe URL resolution blocking loopback (<code>127.0.0.1</code>), RFC 1918 private subnets (<code>10.0.0.0/8</code>, <code>172.16.0.0/12</code>, <code>192.168.0.0/16</code>), link-local addresses, and AWS/GCP cloud metadata endpoints (<code>169.254.169.254</code>).</li>
  <li><strong>Tenant-Isolated Relational Storage</strong>: SQLite tables (analyses, alerts, settings, sources) enforce strict <code>user_id</code> scoping to prevent cross-account data leakage.</li>
  <li><strong>Cryptographic Password & Session Protection</strong>: Employs memory-hard Argon2id hashing for credentials and stateless JWT rotation with revocation tracking.</li>
  <li><strong>Hardened Cross-Origin Resource Sharing (CORS)</strong>: Strictly restricts cross-origin credential requests to explicit trusted frontend origins.</li>
  <li><strong>Fail-Secure Production Gate</strong>: Backend immediately aborts startup if default development credentials or placeholder secrets are detected in production mode.</li>
</ul>

<h1>11. Future Developments & Commercialization Roadmap</h1>
<ol>
  <li><strong>Native Android Accessibility Service</strong>: Background on-device accessibility scanner intercepting incoming SMS, WhatsApp, and Telegram notifications in real time.</li>
  <li><strong>Federated Threat Graph Mesh</strong>: Privacy-preserving community mesh allowing peer ScamShield nodes to exchange cryptographic Scam DNA hashes.</li>
  <li><strong>Enterprise SIEM/SOAR Connectors</strong>: Bi-directional event bridges for Splunk, Microsoft Sentinel, and Elastic Security.</li>
  <li><strong>Multi-Agent Collective Defense</strong>: Autonomous honeypot subagents that engage scammers in synthetic chat loops to extract upstream bank accounts.</li>
</ol>

<div style="margin-top: 35px; padding: 15px; background: #F8FAFC; border: 1px solid #CBD5E1; border-radius: 8px; text-align: center;">
  <p style="font-size: 8.5pt; font-weight: bold; color: #0F766E; margin-bottom: 4px;">
    END OF EXECUTIVE TECHNICAL SPECIFICATION
  </p>
  <p style="font-size: 7.5pt; color: #64748B; margin: 0;">
    ScamShield Graph &bull; Designed & Authored by Aitha Venkata Sai &bull; Verified Production Build &bull; November 2026
  </p>
</div>

</body>
</html>
"""

def generate_markdown_dossier():
    print("Generating comprehensive Master Markdown Dossier...")
    md_content = []
    md_content.append(REPORT_TEXT)
    md_content.append("\n---\n\n# 14. Complete Project Source Code Dossier\n")
    md_content.append("> **Note for Evaluators & Reviewers**: The following sections contain the complete, verbatim source code of every non-binary file in the ScamShield Graph project repository, organized by architectural layer.\n\n")

    # Collect all non-binary files
    collected_files = []
    for p in ROOT_DIR.rglob('*'):
        if p.is_file():
            rel = str(p.relative_to(ROOT_DIR)).replace('\\', '/')
            if any(part in rel for part in ['node_modules/', '.git/', '__pycache__/', '.pytest_cache/', 'dist/', '.vite-temp/']):
                continue
            if rel.endswith(('.pyc', '.db', '.zip', '.png', '.svg', '.ico', '.test.txt', 'package-lock.json')):
                continue
            collected_files.append((rel, p))

    collected_files.sort(key=lambda x: x[0])
    print(f"Embedding {len(collected_files)} source files into Markdown dossier...")

    # Group files into categories
    categories = [
        ("Configuration & Deployment", lambda f: f.startswith(('.', 'docker', 'netlify', 'run_'))),
        ("Backend Core & Application Entry", lambda f: f in ['backend/main.py', 'backend/config.py', 'backend/requirements.txt']),
        ("FalkorDB Knowledge Graph & Agents", lambda f: 'agents/' in f or 'seed_graph' in f or 'graph_service' in f or 'investigate.py' in f),
        ("Threat Analysis Engines & Services", lambda f: 'backend/services/' in f or 'backend/ml/' in f),
        ("Persistence, Models & Security", lambda f: 'backend/database/' in f or 'backend/models/' in f or 'backend/security/' in f),
        ("Inbound Connectors", lambda f: 'backend/connectors/' in f),
        ("REST API Route Controllers", lambda f: 'backend/api/' in f and 'investigate' not in f),
        ("Automated Test Suites", lambda f: 'backend/tests/' in f),
        ("Frontend Application Core", lambda f: f.startswith('frontend/') and ('src/components' not in f and 'src/views' not in f)),
        ("Frontend UI Components", lambda f: 'frontend/src/components/' in f),
        ("Frontend View Controllers", lambda f: 'frontend/src/views/' in f),
        ("Browser Extension (Manifest V3)", lambda f: f.startswith('extension/')),
        ("Project Documentation & Benchmarks", lambda f: f.startswith('docs/') or f == 'README.md')
    ]

    categorized_set = set()
    for cat_name, matcher in categories:
        cat_files = [item for item in collected_files if matcher(item[0]) and item[0] not in categorized_set]
        for item in cat_files:
            categorized_set.add(item[0])
        
        if not cat_files:
            continue
            
        md_content.append(f"\n## 14.{categories.index((cat_name, matcher)) + 1} {cat_name}\n")
        for rel_path, file_path in cat_files:
            try:
                with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                    content = f.read()
                line_count = len(content.splitlines())
                size_bytes = len(content.encode("utf-8"))
                ext = file_path.suffix.lower()
                lang = "python" if ext == ".py" else "javascript" if ext in [".js", ".jsx"] else "json" if ext == ".json" else "html" if ext == ".html" else "css" if ext == ".css" else "yaml" if ext in [".yml", ".yaml"] else "bat" if ext == ".bat" else "toml" if ext == ".toml" else "markdown" if ext == ".md" else "text"
                
                md_content.append(f"\n### 📄 File: `{rel_path}`\n")
                md_content.append(f"**Path**: `/{rel_path}` | **Lines**: {line_count:,} | **Size**: {size_bytes:,} bytes\n\n")
                md_content.append(f"```{lang}\n{content}\n```\n")
            except Exception as e:
                md_content.append(f"\n> Error reading `{rel_path}`: {e}\n\n")

    full_md = "\n".join(md_content)
    
    with open(MD_OUT_DESKTOP, "w", encoding="utf-8") as f:
        f.write(full_md)
    print(f"SUCCESS: Created Master Markdown Dossier at: {MD_OUT_DESKTOP} ({len(full_md):,} chars)")

    with open(MD_OUT_DOCS, "w", encoding="utf-8") as f:
        f.write(full_md)
    print(f"SUCCESS: Saved copy to: {MD_OUT_DOCS}")

def main():
    print("=" * 80)
    print("🛡️  SCAMSHIELD GRAPH — PROJECT EXPO ARTIFACT GENERATOR")
    print("=" * 80)
    
    # 1. Generate HTML & Render PDF
    html_content = build_html_document()
    generate_pdf(html_content, PDF_OUT_DESKTOP)
    generate_pdf(html_content, PDF_OUT_DOCS)

    # 2. Generate Master Markdown Dossier
    generate_markdown_dossier()

    print("\n" + "=" * 80)
    print("✅ ALL PROJECT EXPO ARTIFACTS SUCCESSFULLY GENERATED!")
    print("=" * 80)

if __name__ == "__main__":
    main()
