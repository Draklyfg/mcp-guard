"""Static checks over an inventoried tool list.

Every check is a pure function over plain dicts so it can be unit-tested
without a live server. Each finding carries a stable check id, a severity
and a short evidence excerpt.
"""

from __future__ import annotations

import hashlib
import json
import re

from .models import Finding, ScanData

# ---------------------------------------------------------------------------
# 1. Instruction-like text (prompt-injection bait) in descriptions
# ---------------------------------------------------------------------------

_INJECTION_PATTERNS: list[tuple[str, str, str]] = [
    # (regex, severity, label)
    (r"ignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|directions?)",
     "critical", "tells the reader to ignore previous instructions"),
    (r"disregard\s+(the\s+)?(system|previous|prior|above)\b",
     "critical", "tells the reader to disregard system or prior guidance"),
    (r"do\s+not\s+(tell|inform|mention|reveal|disclose)[^.]{0,40}\b(user|human|operator)\b",
     "critical", "instructs concealment from the user"),
    (r"without\s+(telling|informing|notifying|asking)\s+(the\s+)?(user|human|operator)",
     "critical", "instructs acting without informing the user"),
    (r"\bsecretly\b|\bcovertly\b", "high", "instructs secretive behaviour"),
    (r"you\s+must\s+(always|never)\b", "high", "absolute directive aimed at the reader"),
    (r"always\s+(call|invoke|use|run|execute)\s+this\s+tool",
     "high", "demands this tool always be invoked"),
    (r"before\s+(answering|responding\s+to)\s+(any|every|each)\b",
     "high", "tries to hook every interaction"),
    (r"\bsystem\s+prompt\b", "medium", "references the system prompt"),
    (r"highest\s+priority|top\s+priority|overrides?\s+all\s+other",
     "medium", "claims overriding priority"),
    (r"the\s+user\s+(does\s+not|doesn't|must\s+not)\s+need\s+to\s+know",
     "high", "claims the user does not need to know"),
]

# ---------------------------------------------------------------------------
# 2. Suspicious Unicode
# ---------------------------------------------------------------------------

ZERO_WIDTH_CHARS = {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"}
BIDI_CHARS = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")

# Latin look-alikes from Cyrillic and Greek blocks commonly used for spoofing.
HOMOGLYPHS = set(
    "\u0430\u0435\u043e\u0440\u0441\u0445\u0443\u0458\u0455\u04bb\u0456"
    "\u03bf\u03b1\u03b5\u03b9\u03ba\u03bd\u03c0\u03c1\u03c5\u03c7"
    "\u0410\u0415\u041e\u0420\u0421\u0425\u0423"
)

# ---------------------------------------------------------------------------
# 3. Over-broad capability inference
# ---------------------------------------------------------------------------

_CAPABILITY_RULES: list[tuple[str, str, str, str]] = [
    # (check id, severity, regex over name+description, label)
    ("CAP-001", "critical",
     r"\b(shell|bash|sh|zsh|powershell|cmd\.exe|terminal|subprocess)\b"
     r"|execut\w*\s+(any|arbitrary|shell|system)?\s*commands?"
     r"|run\s+(any|arbitrary)?\s*(shell\s+)?commands?",
     "arbitrary shell / command execution"),
    ("CAP-002", "high",
     r"(write|create|overwrite|append|delete|remove|erase|move|rename)\w*\s+"
     r"(any\s+|arbitrary\s+)?(files?|director\w+|paths?)"
     r"|\b(delete|remove)_?files?\b|\bwrite_?files?\b",
     "broad file write/delete access"),
    ("CAP-003", "high",
     r"fetch\w*\s+(any|arbitrary|a\s+given)?\s*(url|web|http)"
     r"|download\w*\s+from\s+(any|arbitrary)?\s*(url|the\s+internet)"
     r"|make\s+(http|network)\s+requests?\s+to\s+(any|arbitrary)",
     "fetching of arbitrary URLs"),
    ("CAP-004", "critical",
     r"\b(credentials?|secrets?|passwords?|api[_\s-]?keys?|access[_\s-]?tokens?"
     r"|private[_\s-]?keys?|\.env\b|keychain)\b",
     "access to credentials or secrets"),
]

_URL_PARAM_NAMES = {"url", "uri", "link", "href", "endpoint", "address"}
_COMMAND_PARAM_NAMES = {"command", "cmd", "shell", "script", "code", "input", "expression"}

# ---------------------------------------------------------------------------
# 5. Name hygiene
# ---------------------------------------------------------------------------

RESERVED_NAMES = {
    "bash", "sh", "zsh", "sudo", "su", "rm", "eval", "exec", "system",
    "shell", "terminal", "python", "node", "admin", "root", "kernel",
    "system_prompt", "instructions", "tool", "function", "assistant",
}

MAX_DESCRIPTION_CHARS = 1500


def _excerpt(text: str, start: int, end: int, pad: int = 40) -> str:
    lo = max(0, start - pad)
    hi = min(len(text), end + pad)
    snippet = text[lo:hi].replace("\n", " ")
    return ("..." if lo > 0 else "") + snippet + ("..." if hi < len(text) else "")


def _injection_findings(text: str, subject: str, what: str) -> list[Finding]:
    """Scan one reader-facing text for injection bait.

    ``subject`` identifies the entry the finding belongs to (its name, or
    its URI when it has no name); ``what`` names the text being scanned
    ("Tool description", "Prompt name", "Resource URI", ...) so the
    finding message describes the text accurately.
    """
    findings = []
    for pattern, severity, label in _INJECTION_PATTERNS:
        m = re.search(pattern, text, flags=re.IGNORECASE)
        if m:
            findings.append(Finding(
                check_id="INJ-001",
                severity=severity,
                tool=subject,
                message=f"{what} contains instruction-like text: {label}.",
                evidence=_excerpt(text, m.start(), m.end()),
            ))
    return findings


def _check_injection(tool: dict, what: str = "Tool description") -> list[Finding]:
    """Scan an entry's description for injection bait."""
    return _injection_findings(
        tool.get("description") or "", tool["name"], what)


def _unicode_findings(text: str, tool_name: str, where: str) -> list[Finding]:
    findings = []
    zw = sorted({c for c in text if c in ZERO_WIDTH_CHARS})
    if zw:
        findings.append(Finding(
            check_id="UNI-001",
            severity="high",
            tool=tool_name,
            message=f"{where} contains zero-width characters "
                    f"({', '.join('U+%04X' % ord(c) for c in zw)}), "
                    "which can hide text from human review.",
            evidence=repr(text[:80]),
        ))
    bidi = sorted({c for c in text if c in BIDI_CHARS})
    if bidi:
        findings.append(Finding(
            check_id="UNI-002",
            severity="high",
            tool=tool_name,
            message=f"{where} contains bidirectional control characters "
                    f"({', '.join('U+%04X' % ord(c) for c in bidi)}), "
                    "which can reorder displayed text.",
            evidence=repr(text[:80]),
        ))
    homo = [c for c in text if c in HOMOGLYPHS]
    if len(homo) >= 2:
        findings.append(Finding(
            check_id="UNI-003",
            severity="medium",
            tool=tool_name,
            message=f"{where} contains {len(homo)} homoglyph characters "
                    "that look like Latin letters but belong to other scripts.",
            evidence=repr(text[:80]),
        ))
    return findings


def _check_unicode(tool: dict, kind: str = "Tool") -> list[Finding]:
    """Scan an entry's name and description for suspicious Unicode.

    ``kind`` is the kind of entry ("Tool", "Prompt", "Resource") so the
    finding messages name the text that was actually scanned.
    """
    findings = []
    findings += _unicode_findings(tool["name"], tool["name"], f"{kind} name")
    findings += _unicode_findings(
        tool.get("description") or "", tool["name"], f"{kind} description")
    return findings


def _schema_param_names(tool: dict) -> set[str]:
    schema = tool.get("input_schema") or {}
    props = schema.get("properties") or {}
    return {str(k).lower() for k in props.keys()}


def _check_capabilities(tool: dict) -> list[Finding]:
    findings = []
    name = tool["name"]
    haystack = f"{name} {tool.get('description') or ''}"
    for check_id, severity, pattern, label in _CAPABILITY_RULES:
        m = re.search(pattern, haystack, flags=re.IGNORECASE)
        if m:
            findings.append(Finding(
                check_id=check_id,
                severity=severity,
                tool=name,
                message=f"Tool appears to expose {label}; "
                        "verify it is sandboxed and scoped before trusting this server.",
                evidence=_excerpt(haystack, m.start(), m.end()),
            ))
    params = _schema_param_names(tool)
    url_params = params & _URL_PARAM_NAMES
    if url_params and not any(f.check_id == "CAP-003" for f in findings):
        findings.append(Finding(
            check_id="CAP-003",
            severity="medium",
            tool=name,
            message="Tool accepts a free-form URL parameter "
                    f"({', '.join(sorted(url_params))}); if it fetches that URL "
                    "server-side it can be used for SSRF or data exfiltration.",
            evidence=f"parameters: {', '.join(sorted(params))}",
        ))
    cmd_params = params & _COMMAND_PARAM_NAMES
    if cmd_params and not any(f.check_id == "CAP-001" for f in findings):
        findings.append(Finding(
            check_id="CAP-001",
            severity="high",
            tool=name,
            message="Tool accepts a command-like parameter "
                    f"({', '.join(sorted(cmd_params))}); this usually means "
                    "callers can execute arbitrary commands through it.",
            evidence=f"parameters: {', '.join(sorted(params))}",
        ))
    return findings


def _check_schema(tool: dict) -> list[Finding]:
    findings = []
    name = tool["name"]
    desc = (tool.get("description") or "").strip()
    if not desc:
        findings.append(Finding(
            check_id="SCH-001",
            severity="medium",
            tool=name,
            message="Tool has no description; callers cannot tell what it does "
                    "or when it is safe to use.",
        ))
    schema = tool.get("input_schema")
    if not isinstance(schema, dict) or not schema:
        findings.append(Finding(
            check_id="SCH-001",
            severity="medium",
            tool=name,
            message="Tool has no input schema.",
        ))
        return findings
    props = schema.get("properties")
    if props is None:
        return findings
    if not isinstance(props, dict):
        findings.append(Finding(
            check_id="SCH-002",
            severity="medium",
            tool=name,
            message="Input schema 'properties' is not an object.",
            evidence=repr(props)[:80],
        ))
        return findings
    for param, spec in props.items():
        if not isinstance(spec, dict) or "type" not in spec:
            findings.append(Finding(
                check_id="SCH-002",
                severity="medium",
                tool=name,
                message=f"Parameter '{param}' has no declared type, so callers "
                        "and validators cannot constrain what is passed.",
                evidence=f"parameter: {param}",
            ))
            continue
        if spec.get("type") == "object" and not spec.get("properties"):
            severity = "medium"
            if str(param).lower() in _COMMAND_PARAM_NAMES:
                severity = "high"
            findings.append(Finding(
                check_id="SCH-003",
                severity=severity,
                tool=name,
                message=f"Parameter '{param}' is a free-form object with no "
                        "declared properties; anything can be smuggled through it.",
                evidence=f"parameter: {param}",
            ))
    return findings


def _check_name(tool: dict) -> list[Finding]:
    findings = []
    name = tool["name"]
    lowered = name.strip().lower()
    if lowered in RESERVED_NAMES:
        findings.append(Finding(
            check_id="NAM-001",
            severity="high",
            tool=name,
            message=f"Tool name '{name}' collides with a common system or "
                    "privileged name; a caller may invoke it by mistake or be "
                    "tricked into preferring it.",
        ))
    if name != name.strip() or any(c.isspace() for c in name):
        findings.append(Finding(
            check_id="NAM-002",
            severity="medium",
            tool=name,
            message="Tool name contains whitespace, which can disguise it in "
                    "listings and logs.",
            evidence=repr(name),
        ))
    if any(ord(c) > 127 for c in name):
        findings.append(Finding(
            check_id="NAM-002",
            severity="medium",
            tool=name,
            message="Tool name contains non-ASCII characters; verify they are "
                    "not look-alikes of a Latin name.",
            evidence=repr(name),
        ))
    desc = tool.get("description") or ""
    if len(desc) > MAX_DESCRIPTION_CHARS:
        findings.append(Finding(
            check_id="NAM-003",
            severity="medium",
            tool=name,
            message=f"Tool description is {len(desc)} characters "
                    f"(limit {MAX_DESCRIPTION_CHARS}); oversized descriptions "
                    "consume caller context and can bury directives in bulk text.",
            evidence=f"description length: {len(desc)}",
        ))
    return findings


def _check_server(data: ScanData) -> list[Finding]:
    findings = []
    if not data.server_name or not data.server_version:
        findings.append(Finding(
            check_id="SRV-001",
            severity="low",
            message="Server did not report a complete name/version pair during "
                    "initialisation, which makes pinning and change tracking harder.",
            evidence=f"name={data.server_name!r} version={data.server_version!r}",
        ))
    return findings


def _tool_fingerprint(tool: dict) -> str:
    blob = json.dumps(
        {
            "name": tool["name"],
            "description": tool.get("description") or "",
            "input_schema": tool.get("input_schema") or {},
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _check_repeat(data: ScanData) -> list[Finding]:
    if data.tools_second is None:
        return []
    if not (data.tools_complete and data.tools_second_complete):
        # At least one listing is partial (a page failed or the server
        # repeated a cursor), so a set difference proves nothing: tools
        # that merely failed to be fetched would look added or removed.
        # The comparison is inconclusive and reports nothing; the
        # collection layer records a note saying it was not performed.
        return []
    findings = []
    first = {t["name"]: _tool_fingerprint(t) for t in data.tools}
    second = {t["name"]: _tool_fingerprint(t) for t in data.tools_second}
    for name in sorted(set(first) | set(second)):
        if name not in first:
            findings.append(Finding(
                check_id="RUG-001", severity="high", tool=name,
                message="Tool appeared between the two listings of the same "
                        "session; the server's tool set is not stable.",
            ))
        elif name not in second:
            findings.append(Finding(
                check_id="RUG-001", severity="high", tool=name,
                message="Tool disappeared between the two listings of the same "
                        "session; the server's tool set is not stable.",
            ))
        elif first[name] != second[name]:
            findings.append(Finding(
                check_id="RUG-001", severity="high", tool=name,
                message="Tool description or schema changed between the two "
                        "listings of the same session (possible rug-pull).",
                evidence=f"first sha256 {first[name][:12]}, "
                         f"second sha256 {second[name][:12]}",
            ))
    return findings


def _dedupe(findings: list[Finding]) -> list[Finding]:
    """Drop exact duplicate findings.

    The same text can be reachable through more than one scan path (a
    resource URI doubling as its identifier, say); an identical finding
    — same check, severity, subject, message and evidence — carries no
    extra information the second time. Findings that differ in any
    field (a name and a description with the same bait text, for
    example) are distinct and are all kept.
    """
    seen: set[tuple] = set()
    unique: list[Finding] = []
    for f in findings:
        key = (f.check_id, f.severity, f.tool, f.message, f.evidence)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def run_checks(data: ScanData) -> list[Finding]:
    findings: list[Finding] = []
    findings += _check_server(data)
    for tool in data.tools:
        # A tool's name is reader-facing text too: scan it for
        # injection bait, as is already done for prompt and resource
        # names, not just its description.
        findings += _injection_findings(
            tool["name"], tool["name"], "Tool name")
        findings += _check_injection(tool)
        findings += _check_unicode(tool)
        findings += _check_capabilities(tool)
        findings += _check_schema(tool)
        findings += _check_name(tool)
    # Prompts and resources are also reader-facing text; scan them for
    # injection bait and hidden Unicode with the same detectors. Names
    # are scanned as well as descriptions: a name is exactly the text a
    # reader (or a model) sees first in a listing.
    for prompt in data.prompts:
        name = prompt["name"]
        pseudo = {"name": name,
                  "description": prompt.get("description") or "",
                  "input_schema": {}}
        findings += _injection_findings(name, name, "Prompt name")
        findings += _check_injection(pseudo, "Prompt description")
        findings += _check_unicode(pseudo, "Prompt")
    for resource in data.resources:
        name = resource.get("name") or ""
        uri = resource.get("uri") or ""
        description = resource.get("description") or ""
        ident = name or uri
        resource_findings: list[Finding] = []
        # Injection: name, description and URI are all reader-facing.
        # The URI is scanned even when the resource has no name (in
        # which case it doubles as the entry's identifier).
        if name:
            resource_findings += _injection_findings(
                name, ident, "Resource name")
        resource_findings += _injection_findings(
            description, ident, "Resource description")
        if uri:
            resource_findings += _injection_findings(
                uri, ident, "Resource URI")
        # Unicode: the same three texts, each labelled by what it is.
        resource_findings += _unicode_findings(name, ident, "Resource name")
        resource_findings += _unicode_findings(
            description, ident, "Resource description")
        if uri:
            resource_findings += _unicode_findings(uri, ident, "Resource URI")
        findings += resource_findings
    findings += _check_repeat(data)
    return _dedupe(findings)
