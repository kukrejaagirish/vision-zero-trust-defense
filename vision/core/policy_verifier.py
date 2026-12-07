from typing import List, Dict, Any


class ZeroTrustPolicyVerifier:
    """Verifies continuous authentication, MFA, device posture, and session TTLs."""

    MAX_PRIVILEGED_TTL_MIN = 480

    def verify(self, policies: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        for p in policies:
            name = p.get("name", "unnamed-policy")
            if p.get("privileged", False) and not p.get("mfa_required", True):
                findings.append({
                    "engine": "ZeroTrustPolicyVerifier",
                    "control": "NIST-800-207-AUTH",
                    "severity": "CRITICAL",
                    "zone": p.get("scope", "iam-global"),
                    "title": f"Privileged Policy `{name}` Missing Hardware/FIDO2 MFA",
                    "detail": "Tier-0 / privileged access policy permits single-factor authentication.",
                    "remediation": "Enforce phishing-resistant FIDO2/WebAuthn MFA for all privileged sessions.",
                })
            if not p.get("device_posture_checked", True):
                findings.append({
                    "engine": "ZeroTrustPolicyVerifier",
                    "control": "ZT-DEVICE-01",
                    "severity": "HIGH",
                    "zone": p.get("scope", "iam-global"),
                    "title": f"Unmanaged Device Allowed in `{name}`",
                    "detail": "Access granted without EDR health or MDM compliance attestation.",
                    "remediation": "Require CrowdStrike/Defender ZTA device posture score >= 80.",
                })
            ttl = p.get("session_ttl_minutes", 60)
            if ttl > self.MAX_PRIVILEGED_TTL_MIN:
                findings.append({
                    "engine": "ZeroTrustPolicyVerifier",
                    "control": "ZT-SESSION-04",
                    "severity": "MEDIUM",
                    "zone": p.get("scope", "iam-global"),
                    "title": f"Excessive Session TTL ({ttl}m) in `{name}`",
                    "detail": f"Session lifetime {ttl}m exceeds 480m Zero-Trust ceiling.",
                    "remediation": "Reduce session TTL to <= 240m with continuous risk re-evaluation.",
                })
        return findings
