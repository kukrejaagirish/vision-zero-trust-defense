from typing import List, Dict, Any


class VisionScorecard:
    """Computes Zero-Trust Maturity Score (0-100) and NIST SP 800-207 compliance grade."""

    PENALTIES = {"CRITICAL": 22, "HIGH": 12, "MEDIUM": 6, "LOW": 2}

    def evaluate(self, findings: List[Dict[str, Any]], blast_radius: Dict[str, Any] | None = None) -> Dict[str, Any]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        penalty = 0
        for f in findings:
            sev = f.get("severity", "LOW").upper()
            counts[sev] = counts.get(sev, 0) + 1
            penalty += self.PENALTIES.get(sev, 2)

        if blast_radius and blast_radius.get("crown_jewel_paths"):
            penalty += 10

        score = max(0, 100 - penalty)
        if score >= 90:
            grade = "STAGE 4 — OPTIMAL ZERO TRUST (AAA)"
        elif score >= 75:
            grade = "STAGE 3 — ADVANCED MICROSEGMENTATION (AA)"
        elif score >= 55:
            grade = "STAGE 2 — INITIAL ZERO TRUST (BBB)"
        else:
            grade = "STAGE 1 — TRADITIONAL PERIMETER / CRITICAL EXPOSURE (D)"

        return {
            "score": score,
            "maturity_grade": grade,
            "total_findings": len(findings),
            "severity_counts": counts,
            "crown_jewel_exposure": len(blast_radius.get("crown_jewel_paths", [])) if blast_radius else 0,
            "deployment_gate": "PASS" if counts["CRITICAL"] == 0 and score >= 75 else "BLOCKED",
        }
