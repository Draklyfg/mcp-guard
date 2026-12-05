"""Data model for scan results."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Finding:
    check_id: str
    severity: str
    message: str
    tool: str | None = None
    evidence: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanData:
    """Everything collected from one target server."""

    server_name: str | None = None
    server_version: str | None = None
    protocol_version: str | None = None
    tools: list[dict] = field(default_factory=list)
    prompts: list[dict] = field(default_factory=list)
    resources: list[dict] = field(default_factory=list)
    # Second tools/list snapshot, only when repeat comparison is requested.
    tools_second: list[dict] | None = None
    # Whether each tools listing was fetched to its last page. A listing
    # cut short (a later page failed, or the server repeated a cursor) is
    # partial, and a partial listing cannot be compared with another
    # one: tools that merely failed to be fetched would look added or
    # removed. The repeat check therefore only runs when both listings
    # are complete.
    tools_complete: bool = True
    tools_second_complete: bool = True
    # Non-fatal collection problems (e.g. a listing page that failed after
    # earlier pages succeeded); surfaced in both report formats.
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "server": {
                "name": self.server_name,
                "version": self.server_version,
                "protocol_version": self.protocol_version,
            },
            "tools": self.tools,
            "prompts": self.prompts,
            "resources": self.resources,
            "notes": self.notes,
        }
