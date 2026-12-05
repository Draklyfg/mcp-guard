"""End-to-end CLI tests, run in a subprocess exactly as a user would."""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"


def run_cli(*argv: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "mcp_guard.cli", *argv],
        cwd=ROOT,
        env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(ROOT / "src")},
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_cli_clean_server_exits_zero():
    proc = run_cli("scan", "--", sys.executable, str(FIXTURES / "clean_server.py"))
    assert proc.returncode == 0, proc.stderr
    assert "clean-fixture" in proc.stdout
    assert "Findings: none" in proc.stdout


def test_cli_shady_server_exits_one_and_reports():
    proc = run_cli("scan", "--", sys.executable, str(FIXTURES / "shady_server.py"))
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "INJ-001" in proc.stdout
    assert "CAP-004" in proc.stdout


def test_cli_json_output_parses():
    proc = run_cli("scan", "--json", "--",
                   sys.executable, str(FIXTURES / "shady_server.py"))
    assert proc.returncode == 1
    payload = json.loads(proc.stdout)
    assert payload["server"]["name"] == "shady-fixture"
    check_ids = {f["check_id"] for f in payload["findings"]}
    assert {"INJ-001", "UNI-001", "CAP-001"} <= check_ids
    assert payload["summary"]["tools"] == 7


def test_cli_fail_on_threshold_can_be_relaxed():
    proc = run_cli("scan", "--fail-on", "critical", "--",
                   sys.executable, str(FIXTURES / "clean_server.py"))
    assert proc.returncode == 0


def test_cli_missing_command_is_clean_error():
    proc = run_cli("scan", "--", "/nonexistent/definitely-not-a-server")
    assert proc.returncode == 2
    assert "error:" in proc.stderr
    assert "Traceback" not in proc.stderr


def test_cli_crashing_server_is_clean_error():
    proc = run_cli("scan", "--timeout", "10", "--",
                   sys.executable, "-c", "raise SystemExit(3)")
    assert proc.returncode == 2
    assert "error:" in proc.stderr
    assert "Traceback" not in proc.stderr


def test_cli_no_command_is_clean_error():
    proc = run_cli("scan")
    assert proc.returncode == 2
    assert "Traceback" not in proc.stderr
