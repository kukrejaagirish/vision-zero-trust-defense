# VISION v1.0.0 — Enterprise Zero-Trust Microsegmentation & Lateral Movement Defense Engine

**Author:** Mr. Girish Ramesh Kukreja — Cybersecurity Researcher  
**Repository:** `kukrejaagirish/vision-zero-trust-defense`  
**Standards:** NIST SP 800-207 (Zero Trust Architecture) · MITRE ATT&CK T1021 (Remote Services) · SPIFFE/SPIRE mTLS

VISION is a deterministic, zero-dependency Python security engine that audits cloud/Kubernetes microsegmentation policies, maps multi-hop lateral movement blast radii toward crown-jewel assets, hunts East-West credential pivot telemetry, and enforces continuous NIST SP 800-207 Zero-Trust maturity gates.

---

## Core Architecture

| Engine | Control Domain | Key Capabilities |
| :--- | :--- | :--- |
| **`SegmentationAuditor`** | Perimeter & East-West Mesh | Detects `0.0.0.0/0` ingress on sensitive ports (`22, 445, 3389, 5432, 6379, 27017`), flat `allow-all` East-West trust, and missing SPIFFE/SPIRE mTLS enforcement. |
| **`LateralMovementHunter`** | Graph Blast Radius & Telemetry | Runs BFS shortest-path reachability from compromised entry nodes to crown-jewel databases/HSMs and flags `MITRE-T1021` SMB/WinRM/RDP/SSH `NTLM_HASH` or `UNVERIFIED_KEY` pivots. |
| **`ZeroTrustPolicyVerifier`** | Continuous Identity & Device Posture | Enforces phishing-resistant FIDO2/WebAuthn MFA on Tier-0/privileged policies, EDR/MDM device posture checks, and 480-minute session TTL ceilings. |
| **`VisionScorecard`** | Executive Maturity & CI/CD Gate | Computes a 0–100 Zero-Trust Maturity Score, assigns Stage 1–4 grades (`D` to `AAA`), and outputs `PASS` / `BLOCKED` deployment gates. |

---

## Live Operational Terminal Captures

### 1. CLI Overview & Executive Summary
<a href="docs/images/01_vision_cli_overview.svg"><img src="docs/images/01_vision_cli_overview.svg" width="900" alt="VISION CLI Overview" /></a>

### 2. Microsegmentation & SPIFFE mTLS Policy Audit
<a href="docs/images/02_segmentation_mtls_audit.svg"><img src="docs/images/02_segmentation_mtls_audit.svg" width="900" alt="Segmentation & mTLS Audit" /></a>

### 3. Lateral Movement Graph & MITRE T1021 Telemetry Hunter
<a href="docs/images/03_lateral_movement_blast_radius.svg"><img src="docs/images/03_lateral_movement_blast_radius.svg" width="900" alt="Lateral Movement Blast Radius" /></a>

### 4. NIST SP 800-207 Policy Verifier & Unit Test Suite
<a href="docs/images/04_zero_trust_scorecard.svg"><img src="docs/images/04_zero_trust_scorecard.svg" width="900" alt="Zero-Trust Scorecard" /></a>

---

## Quick Start

```bash
git clone https://github.com/kukrejaagirish/vision-zero-trust-defense.git
cd vision-zero-trust-defense

# Run the full Zero-Trust & Lateral Movement audit
python3 -m vision.cli --scenario scenarios/enterprise_network.json

# Output machine-readable JSON for CI/CD policy gates
python3 -m vision.cli --scenario scenarios/enterprise_network.json --json

# Run the automated unit test suite (6/6 tests)
PYTHONPATH=. python3 -m unittest discover -s tests -v
```
