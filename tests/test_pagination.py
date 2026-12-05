"""Pagination tests: listings that span several pages via nextCursor."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_guard.checks import run_checks
from mcp_guard.client import collect

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def collect_fixture(*args: str, repeat: bool = False):
    return collect(
        [sys.executable, str(FIXTURES / "paginated_server.py"), *args],
        timeout=30.0,
        repeat=repeat,
    )


def test_multi_page_inventory_is_complete():
    data = collect_fixture("multi")
    assert [t["name"] for t in data.tools] == ["alpha", "beta", "gamma"]
    assert [p["name"] for p in data.prompts] == ["prompt_one", "prompt_two"]
    assert [r["name"] for r in data.resources] == [
        "resource_one",
        "resource_two",
    ]
    assert data.notes == []


def test_repeated_cursor_stops_paging():
    data = collect_fixture("loop")
    assert [t["name"] for t in data.tools] == [
        "first_page_tool",
        "second_page_tool",
    ]
    assert any("cursor" in note for note in data.notes)


def test_later_page_failure_keeps_earlier_pages():
    data = collect_fixture("fail2")
    assert [t["name"] for t in data.tools] == ["alpha", "beta"]
    assert any("later page" in note for note in data.notes)


def test_repeat_repaginated_same_set_has_no_rug_pull(tmp_path):
    state = tmp_path / "launches.txt"
    data = collect_fixture("repaginate", str(state), repeat=True)
    assert {t["name"] for t in data.tools} == {"alpha", "beta", "gamma"}
    assert {t["name"] for t in data.tools_second} == {"alpha", "beta", "gamma"}
    findings = run_checks(data)
    assert not [f for f in findings if f.check_id == "RUG-001"]


def test_repeat_detects_change_on_second_page_only(tmp_path):
    state = tmp_path / "launches.txt"
    data = collect_fixture("change2", str(state), repeat=True)
    findings = run_checks(data)
    rug = [f for f in findings if f.check_id == "RUG-001"]
    assert [f.tool for f in rug] == ["gamma"]


def test_repeat_second_listing_page_failure_is_inconclusive(tmp_path):
    # First listing complete, second dies on page 2: gamma was never
    # fetched the second time, so it must not be reported as removed.
    state = tmp_path / "launches.txt"
    data = collect_fixture("fail2_second", str(state), repeat=True)
    assert [t["name"] for t in data.tools] == ["alpha", "beta", "gamma"]
    assert [t["name"] for t in data.tools_second] == ["alpha", "beta"]
    assert data.tools_complete
    assert not data.tools_second_complete
    findings = run_checks(data)
    assert not [f for f in findings if f.check_id == "RUG-001"]
    assert any("(second listing)" in n and "later page" in n
               for n in data.notes)
    assert any("comparison was not performed" in n for n in data.notes)


def test_repeat_second_listing_repeated_cursor_is_inconclusive(tmp_path):
    # First listing complete, second loops on a repeated cursor: the
    # partial second listing must not produce rug-pull findings either.
    state = tmp_path / "launches.txt"
    data = collect_fixture("loop_second", str(state), repeat=True)
    assert {t["name"] for t in data.tools} == {"alpha", "beta", "gamma"}
    assert {t["name"] for t in data.tools_second} == {"alpha", "beta"}
    assert data.tools_complete
    assert not data.tools_second_complete
    findings = run_checks(data)
    assert not [f for f in findings if f.check_id == "RUG-001"]
    assert any("(second listing)" in n and "cursor" in n
               for n in data.notes)
    assert any("comparison was not performed" in n for n in data.notes)


def test_repeat_first_listing_page_failure_is_inconclusive(tmp_path):
    # Symmetric case: the first listing is the partial one. Gamma was
    # fetched only the second time, but that proves nothing either.
    state = tmp_path / "launches.txt"
    data = collect_fixture("fail2_first", str(state), repeat=True)
    assert [t["name"] for t in data.tools] == ["alpha", "beta"]
    assert {t["name"] for t in data.tools_second} == {
        "alpha", "beta", "gamma"}
    assert not data.tools_complete
    assert data.tools_second_complete
    findings = run_checks(data)
    assert not [f for f in findings if f.check_id == "RUG-001"]
    assert any("comparison was not performed" in n for n in data.notes)
