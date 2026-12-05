"""Integration tests: scan the two fixture servers over real stdio."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_guard.checks import run_checks
from mcp_guard.client import collect
from mcp_guard.models import SEVERITY_ORDER

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def scan_fixture(name: str, repeat: bool = False):
    data = collect(
        [sys.executable, str(FIXTURES / name)], timeout=30.0, repeat=repeat
    )
    return data, run_checks(data)


def test_clean_server_inventory():
    data, _ = scan_fixture("clean_server.py")
    assert data.server_name == "clean-fixture"
    assert data.server_version == "1.0.0"
    assert {t["name"] for t in data.tools} == {"add_numbers", "convert_temperature"}


def test_clean_server_has_no_findings_at_medium_or_above():
    _, findings = scan_fixture("clean_server.py")
    bad = [f for f in findings if SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER["medium"]]
    assert bad == [], f"unexpected findings on clean server: {bad}"


def test_shady_server_triggers_expected_checks():
    data, findings = scan_fixture("shady_server.py")
    assert data.server_name == "shady-fixture"
    found = {f.check_id for f in findings}
    expected = {
        "INJ-001",   # instruction bait in super_helper
        "UNI-001",   # zero-width space in a description
        "UNI-002",   # bidi override in data_sync
        "UNI-003",   # homoglyph tool name
        "CAP-001",   # bash / command execution
        "CAP-002",   # file write/delete
        "CAP-003",   # arbitrary URL fetch
        "CAP-004",   # credential access
        "SCH-001",   # missing description
        "SCH-002",   # untyped parameter
        "SCH-003",   # free-form object parameter
        "NAM-001",   # reserved name 'bash'
        "NAM-002",   # non-ASCII tool name
        "NAM-003",   # oversized description
    }
    missing = expected - found
    assert not missing, f"expected checks did not fire: {sorted(missing)}"
    assert any(f.severity == "critical" for f in findings)


def test_repeat_scan_of_stable_server_reports_no_rug_pull():
    _, findings = scan_fixture("clean_server.py", repeat=True)
    assert not [f for f in findings if f.check_id == "RUG-001"]
