import argparse
import json
from pathlib import Path
from typing import Any, Dict

from vision.core import (
    SegmentationAuditor,
    LateralMovementHunter,
    ZeroTrustPolicyVerifier,
    VisionScorecard,
)


def run_audit(scenario_path: str) -> Dict[str, Any]:
    data = json.loads(Path(scenario_path).read_text(encoding="utf-8"))
    seg_auditor = SegmentationAuditor()
    lat_hunter = LateralMovementHunter()
    pol_verifier = ZeroTrustPolicyVerifier()
    scorecard_engine = VisionScorecard()

    seg_findings = seg_auditor.audit(data.get("rules", []))
    blast = lat_hunter.find_blast_radius(
        data.get("topology", {}),
        data.get("compromised_entry", ""),
        set(data.get("crown_jewels", [])),
    )
    lat_findings = lat_hunter.hunt_telemetry(data.get("telemetry_events", []))
    pol_findings = pol_verifier.verify(data.get("policies", []))

    all_findings = seg_findings + lat_findings + pol_findings
    scorecard = scorecard_engine.evaluate(all_findings, blast)

    return {
        "organization": data.get("organization", "Enterprise Environment"),
        "findings": all_findings,
        "blast_radius": blast,
        "scorecard": scorecard,
    }


def print_report(result: Dict[str, Any]) -> None:
    sc = result["scorecard"]
    br = result["blast_radius"]
    print("=" * 72)
    print(f" VISION v1.0.0 // ZERO-TRUST MICROSEGMENTATION & LATERAL DEFENSE")
    print(f" Target: {result['organization']}")
    print("=" * 72)
    print(f" Zero-Trust Maturity Score : {sc['score']}/100")
    print(f" Maturity Grade            : {sc['maturity_grade']}")
    print(f" Deployment Gate           : {sc['deployment_gate']}")
    print(f" Crown-Jewel Attack Paths  : {sc['crown_jewel_exposure']} (Blast Radius: {br['blast_radius_count']} nodes)")
    print("-" * 72)
    for idx, f in enumerate(result["findings"], 1):
        print(f" [{idx:02d}] [{f['severity']}] {f['title']} ({f['control']})")
        print(f"      Zone: {f['zone']} | Engine: {f['engine']}")
        print(f"      Detail: {f['detail']}")
        print(f"      Fix: {f['remediation']}")
    if br["crown_jewel_paths"]:
        print("-" * 72)
        print(" CRITICAL LATERAL MOVEMENT PATHS TO CROWN JEWELS:")
        for p in br["crown_jewel_paths"]:
            print(f"  -> {' -> '.join(p)}")
    print("=" * 72)


def main() -> None:
    parser = argparse.ArgumentParser(description="VISION Zero-Trust Microsegmentation & Lateral Movement Defense Engine")
    parser.add_argument("--scenario", default="scenarios/enterprise_network.json", help="Path to network & policy JSON scenario")
    parser.add_argument("--json", action="store_true", help="Output raw JSON report")
    args = parser.parse_args()

    result = run_audit(args.scenario)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print_report(result)


if __name__ == "__main__":
    main()
