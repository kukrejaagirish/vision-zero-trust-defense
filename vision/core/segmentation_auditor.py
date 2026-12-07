from typing import List, Dict, Any


class SegmentationAuditor:
    """Audits firewall, VPC Security Group, and K8s NetworkPolicy rules for Zero-Trust violations."""

    SENSITIVE_PORTS = {22: "SSH", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB", 445: "SMB"}

    def audit(self, rules: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        for rule in rules:
            cidr = rule.get("source_cidr", "")
            port = rule.get("port")
            zone = rule.get("target_zone", "unknown")
            mtls = rule.get("mtls_enforced", True)
            action = rule.get("action", "ALLOW").upper()

            if action != "ALLOW":
                continue

            if cidr == "0.0.0.0/0" and port in self.SENSITIVE_PORTS:
                findings.append({
                    "engine": "SegmentationAuditor",
                    "control": "NIST-800-207-PE",
                    "severity": "CRITICAL",
                    "zone": zone,
                    "title": f"Public Exposure of {self.SENSITIVE_PORTS[port]} (Port {port}) in {zone}",
                    "detail": f"Rule `{rule.get('id', 'N/A')}` allows `0.0.0.0/0` ingress to port {port}.",
                    "remediation": "Restrict ingress to Zero-Trust Identity-Aware Proxy (IAP) and mTLS-authenticated peers.",
                })
            elif rule.get("east_west_wildcard", False):
                findings.append({
                    "engine": "SegmentationAuditor",
                    "control": "ZT-MICROSEG-02",
                    "severity": "HIGH",
                    "zone": zone,
                    "title": f"Flat East-West Trust (`allow-all`) in {zone}",
                    "detail": f"Rule `{rule.get('id', 'N/A')}` permits unrestricted lateral traffic across subnets.",
                    "remediation": "Enforce L7 workload-identity microsegmentation policies.",
                })
            elif not mtls:
                findings.append({
                    "engine": "SegmentationAuditor",
                    "control": "ZT-MTLS-03",
                    "severity": "MEDIUM",
                    "zone": zone,
                    "title": f"Unencrypted East-West Service Mesh in {zone}",
                    "detail": f"Rule `{rule.get('id', 'N/A')}` lacks strict mTLS enforcement.",
                    "remediation": "Enable strict SPIFFE/SPIRE mTLS across all service-to-service traffic.",
                })
        return findings
