from collections import deque
from typing import List, Dict, Any, Set


class LateralMovementHunter:
    """Detects multi-hop lateral movement paths and suspicious East-West pivot telemetry."""

    def find_blast_radius(self, graph: Dict[str, List[str]], compromised_node: str, crown_jewels: Set[str]) -> Dict[str, Any]:
        visited = {compromised_node}
        queue = deque([(compromised_node, [compromised_node])])
        paths_to_crown_jewels: List[List[str]] = []

        while queue:
            node, path = queue.popleft()
            if node in crown_jewels and len(path) > 1:
                paths_to_crown_jewels.append(path)
            for neighbor in graph.get(node, []):
                if neighbor not in visited:
                    visited.add(neighbor)
                    queue.append((neighbor, path + [neighbor]))

        return {
            "compromised_entry": compromised_node,
            "reachable_nodes": sorted(visited),
            "crown_jewel_paths": paths_to_crown_jewels,
            "blast_radius_count": len(visited),
        }

    def hunt_telemetry(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        for ev in events:
            proto = ev.get("protocol", "").upper()
            auth_type = ev.get("auth_type", "").upper()
            if proto in {"SMB", "WINRM", "RDP", "SSH"} and auth_type in {"NTLM_HASH", "UNVERIFIED_KEY"}:
                findings.append({
                    "engine": "LateralMovementHunter",
                    "control": "MITRE-T1021",
                    "severity": "CRITICAL",
                    "zone": ev.get("dst_zone", "corp-internal"),
                    "title": f"Lateral Pivot Attempt via {proto} ({auth_type})",
                    "detail": f"Source `{ev.get('src_host')}` pivoted to `{ev.get('dst_host')}` using `{auth_type}`.",
                    "remediation": "Isolate source host, revoke session tokens, and block NTLM/unverified SSH keys.",
                })
        return findings
