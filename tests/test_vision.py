import unittest
from vision.core import (
    SegmentationAuditor,
    LateralMovementHunter,
    ZeroTrustPolicyVerifier,
    VisionScorecard,
)
from vision.cli import run_audit


class TestVisionEngine(unittest.TestCase):
    def test_segmentation_auditor_detects_public_ssh_and_wildcard(self):
        auditor = SegmentationAuditor()
        rules = [
            {"id": "R1", "source_cidr": "0.0.0.0/0", "port": 22, "target_zone": "dmz", "mtls_enforced": False, "action": "ALLOW"},
            {"id": "R2", "source_cidr": "10.0.0.0/8", "port": 5432, "target_zone": "db", "east_west_wildcard": True, "mtls_enforced": True, "action": "ALLOW"},
            {"id": "R3", "source_cidr": "10.1.0.0/24", "port": 8443, "target_zone": "mesh", "east_west_wildcard": False, "mtls_enforced": False, "action": "ALLOW"},
        ]
        findings = auditor.audit(rules)
        self.assertEqual(len(findings), 3)
        severities = [f["severity"] for f in findings]
        self.assertEqual(severities, ["CRITICAL", "HIGH", "MEDIUM"])

    def test_lateral_movement_blast_radius_finds_crown_jewels(self):
        hunter = LateralMovementHunter()
        graph = {
            "dmz": ["app"],
            "app": ["db-crown"],
        }
        res = hunter.find_blast_radius(graph, "dmz", {"db-crown"})
        self.assertEqual(res["blast_radius_count"], 3)
        self.assertEqual(res["crown_jewel_paths"], [["dmz", "app", "db-crown"]])

    def test_lateral_movement_telemetry_ntlm_and_ssh(self):
        hunter = LateralMovementHunter()
        events = [
            {"src_host": "host-a", "dst_host": "host-b", "protocol": "SMB", "auth_type": "NTLM_HASH"},
            {"src_host": "host-c", "dst_host": "host-d", "protocol": "HTTPS", "auth_type": "SPIFFE_MTLS"},
        ]
        findings = hunter.hunt_telemetry(events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["control"], "MITRE-T1021")

    def test_policy_verifier_mfa_device_and_ttl(self):
        verifier = ZeroTrustPolicyVerifier()
        policies = [
            {"name": "Breakglass", "privileged": True, "mfa_required": False, "device_posture_checked": False, "session_ttl_minutes": 600}
        ]
        findings = verifier.verify(policies)
        self.assertEqual(len(findings), 3)
        self.assertEqual({f["severity"] for f in findings}, {"CRITICAL", "HIGH", "MEDIUM"})

    def test_scorecard_pass_and_blocked_gates(self):
        sc = VisionScorecard()
        clean = sc.evaluate([], {"crown_jewel_paths": []})
        self.assertEqual(clean["score"], 100)
        self.assertEqual(clean["deployment_gate"], "PASS")

        blocked = sc.evaluate([{"severity": "CRITICAL"}], {"crown_jewel_paths": [["a", "b"]]})
        self.assertEqual(blocked["deployment_gate"], "BLOCKED")
        self.assertEqual(blocked["score"], 68)

    def test_cli_scenario_end_to_end(self):
        report = run_audit("scenarios/enterprise_network.json")
        self.assertEqual(report["scorecard"]["deployment_gate"], "BLOCKED")
        self.assertGreaterEqual(report["scorecard"]["total_findings"], 7)
        self.assertGreaterEqual(report["scorecard"]["crown_jewel_exposure"], 1)


if __name__ == "__main__":
    unittest.main()
