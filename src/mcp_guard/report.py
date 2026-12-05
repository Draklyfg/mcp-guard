"""Report rendering: terminal text and JSON."""

from __future__ import annotations

import json

from .models import SEVERITY_ORDER, Finding, ScanData


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_ORDER[f.severity], f.check_id, f.tool or ""),
    )


def render_json(data: ScanData, findings: list[Finding]) -> str:
    payload = data.to_dict()
    payload["findings"] = [f.to_dict() for f in sort_findings(findings)]
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    payload["summary"] = {
        "tools": len(data.tools),
        "prompts": len(data.prompts),
        "resources": len(data.resources),
        "findings": len(findings),
        "by_severity": counts,
        "notes": len(data.notes),
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_text(data: ScanData, findings: list[Finding]) -> str:
    lines: list[str] = []
    lines.append("mcp-guard scan report")
    lines.append("=" * 60)
    server_label = data.server_name or "(unknown)"
    if data.server_version:
        server_label += f" {data.server_version}"
    lines.append(f"Server:    {server_label}")
    lines.append(f"Protocol:  {data.protocol_version or '(unknown)'}")
    lines.append(
        f"Inventory: {len(data.tools)} tools, {len(data.prompts)} prompts, "
        f"{len(data.resources)} resources"
    )
    if data.tools_second is not None:
        lines.append("Repeat:    second listing collected for change comparison")
    for note in data.notes:
        lines.append(f"Note:      {note}")
    lines.append("")
    lines.append("Tools:")
    if data.tools:
        for tool in data.tools:
            desc = (tool.get("description") or "").strip().splitlines()
            first = desc[0] if desc else "(no description)"
            lines.append(f"  - {tool['name']}: {first[:100]}")
    else:
        lines.append("  (none)")
    lines.append("")
    ordered = sort_findings(findings)
    if not ordered:
        lines.append("Findings: none")
        return "\n".join(lines)
    lines.append(f"Findings: {len(ordered)}")
    for f in ordered:
        target = f" [{f.tool}]" if f.tool else ""
        lines.append(f"  [{f.severity.upper():8}] {f.check_id}{target} {f.message}")
        if f.evidence:
            lines.append(f"             evidence: {f.evidence}")
    return "\n".join(lines)


def worst_severity(findings: list[Finding]) -> int:
    if not findings:
        return -1
    return max(SEVERITY_ORDER[f.severity] for f in findings)
