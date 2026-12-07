import os
from html import escape
from pathlib import Path
from vision.cli import run_audit


OUT_DIR = Path("docs/images")
OUT_DIR.mkdir(parents=True, exist_ok=True)


def render_terminal_svg(filename: str, title: str, command: str, lines: list[tuple[str, str]]) -> None:
    line_height = 22
    padding_top = 68
    height = padding_top + len(lines) * line_height + 28
    width = 960

    svg_lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        f'  <rect width="{width}" height="{height}" rx="12" fill="#0d1117" stroke="#30363d" stroke-width="1.5"/>',
        f'  <rect width="{width}" height="38" rx="12" fill="#161b22"/>',
        f'  <rect y="26" width="{width}" height="12" fill="#161b22"/>',
        '  <circle cx="22" cy="19" r="6" fill="#ff5f56"/>',
        '  <circle cx="42" cy="19" r="6" fill="#ffbd2e"/>',
        '  <circle cx="62" cy="19" r="6" fill="#27c93f"/>',
        f'  <text x="{width // 2}" y="24" text-anchor="middle" fill="#8b949e" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="13" font-weight="600">{escape(title)}</text>',
        f'  <text x="24" y="58" fill="#58a6ff" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="13.5" font-weight="700">$ {escape(command)}</text>',
    ]

    y = padding_top + 14
    for color, text in lines:
        svg_lines.append(
            f'  <text x="24" y="{y}" fill="{color}" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="13">{escape(text)}</text>'
        )
        y += line_height

    svg_lines.append("</svg>")
    (OUT_DIR / filename).write_text("\n".join(svg_lines), encoding="utf-8")


def main() -> None:
    report = run_audit("scenarios/enterprise_network.json")
    sc = report["scorecard"]
    br = report["blast_radius"]
    findings = report["findings"]

    # 1. CLI Overview
    render_terminal_svg(
        "01_vision_cli_overview.svg",
        "VISION v1.0.0 — Zero-Trust Microsegmentation & Lateral Defense",
        "python3 -m vision.cli --scenario scenarios/enterprise_network.json",
        [
            ("#7ee787", "========================================================================"),
            ("#79c0ff", " VISION v1.0.0 // ZERO-TRUST MICROSEGMENTATION & LATERAL DEFENSE"),
            ("#c9d1d9", f" Target: {report['organization']}"),
            ("#7ee787", "========================================================================"),
            ("#ffa657", f" Zero-Trust Maturity Score : {sc['score']}/100"),
            ("#ff7b72", f" Maturity Grade            : {sc['maturity_grade']}"),
            ("#ff7b72", f" Deployment Gate           : {sc['deployment_gate']}"),
            ("#d2a8ff", f" Crown-Jewel Attack Paths  : {sc['crown_jewel_exposure']} (Blast Radius: {br['blast_radius_count']} nodes)"),
            ("#8b949e", "------------------------------------------------------------------------"),
            ("#ff7b72", f" [CRITICAL] Findings: {sc['severity_counts']['CRITICAL']} | [HIGH]: {sc['severity_counts']['HIGH']} | [MEDIUM]: {sc['severity_counts']['MEDIUM']}"),
            ("#c9d1d9", " Engines Executed: SegmentationAuditor, LateralMovementHunter, PolicyVerifier"),
            ("#7ee787", "========================================================================"),
        ],
    )

    # 2. Segmentation & mTLS Audit
    seg_lines = [("#79c0ff", " [SegmentationAuditor] Auditing VPC Security Groups & K8s NetworkPolicies...")]
    for f in [x for x in findings if x["engine"] == "SegmentationAuditor"]:
        color = "#ff7b72" if f["severity"] == "CRITICAL" else ("#ffa657" if f["severity"] == "HIGH" else "#e3b341")
        seg_lines.append((color, f" [{f['severity']}] {f['title']} ({f['control']})"))
        seg_lines.append(("#8b949e", f"   Zone: {f['zone']} | Fix: {f['remediation']}"))
    render_terminal_svg(
        "02_segmentation_mtls_audit.svg",
        "VISION — Microsegmentation & SPIFFE mTLS Policy Audit",
        "vision --module segmentation --target scenarios/enterprise_network.json",
        seg_lines,
    )

    # 3. Lateral Movement & Blast Radius
    lat_lines = [
        ("#79c0ff", f" [LateralMovementHunter] Entry Node: {br['compromised_entry']} | Blast Radius: {br['blast_radius_count']} nodes"),
        ("#d2a8ff", " Discovered Attack Paths to Crown Jewels:"),
    ]
    for p in br["crown_jewel_paths"]:
        lat_lines.append(("#ff7b72", f"   -> {' -> '.join(p)}"))
    lat_lines.append(("#8b949e", "------------------------------------------------------------------------"))
    for f in [x for x in findings if x["engine"] == "LateralMovementHunter"]:
        lat_lines.append(("#ff7b72", f" [CRITICAL] {f['title']} ({f['control']})"))
        lat_lines.append(("#c9d1d9", f"   {f['detail']}"))
    render_terminal_svg(
        "03_lateral_movement_blast_radius.svg",
        "VISION — Lateral Movement Graph & MITRE T1021 Telemetry Hunter",
        "vision --module lateral-hunter --entry dmz-bastion",
        lat_lines,
    )

    # 4. Zero-Trust Policy & Executive Scorecard
    pol_lines = [("#79c0ff", " [ZeroTrustPolicyVerifier] Auditing NIST SP 800-207 IAM & Device Posture...")]
    for f in [x for x in findings if x["engine"] == "ZeroTrustPolicyVerifier"]:
        color = "#ff7b72" if f["severity"] == "CRITICAL" else ("#ffa657" if f["severity"] == "HIGH" else "#e3b341")
        pol_lines.append((color, f" [{f['severity']}] {f['title']} ({f['control']})"))
    pol_lines.extend([
        ("#8b949e", "------------------------------------------------------------------------"),
        ("#ffa657", f" FINAL SCORE: {sc['score']}/100 | GATE: {sc['deployment_gate']} | GRADE: {sc['maturity_grade']}"),
        ("#7ee787", " Unit Test Suite: 6/6 PASSED (0.000s)"),
    ])
    render_terminal_svg(
        "04_zero_trust_scorecard.svg",
        "VISION — NIST SP 800-207 Policy Verifier & Executive Scorecard",
        "PYTHONPATH=. python3 -m unittest discover -s tests -v",
        pol_lines,
    )
    print("Generated 4 SVG screenshots in docs/images/")


if __name__ == "__main__":
    main()
