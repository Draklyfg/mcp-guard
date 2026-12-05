# Contributing

**English** | [简体中文](CONTRIBUTING.zh-CN.md)

Bug reports, new checks and fixes are all welcome. The bar for a new
check is higher than the bar for a bug fix, for a simple reason: a check
that cries wolf on normal servers teaches people to ignore the tool.

## Dev setup

Python 3.11+ is all you need.

```sh
python3 -m venv .venv
.venv/bin/pip install -e ".[test]"
```

## Running the tests

```sh
.venv/bin/python -m pytest
```

All 37 tests should pass. The suite is built around two fixture servers
in `tests/fixtures/`:

- `clean_server.py` — minimal and well-behaved. It must produce **no
  findings at medium severity or above**. If your change makes the clean
  fixture light up, the change is wrong, or the fixture needs a very
  good explanation.
- `shady_server.py` — deliberately hostile, embedding every pattern the
  checks look for. New checks are expected to fire here.

## What a good PR looks like

- One check or one fix per PR, with the tests that prove it.
- For a new check: unit tests in `tests/test_detectors.py` for the
  pattern itself, a matching pattern added to the shady fixture, and a
  row in the checks table in the README with the check ID and severity.
  Also say what legitimate servers your check might flag — every check
  in this codebase has false positives, and naming them up front is
  part of the design.
- For a false-positive report or fix: include the tool name, description
  and schema that triggered the finding (redact anything private). A
  finding nobody can reproduce is hard to act on.
- Keep the report formats stable. The JSON output is consumed by other
  tools; renaming fields is a breaking change and needs a changelog
  entry and a discussion first.

## Code style

- The detectors in `checks.py` are pure functions over plain dicts —
  they take the collected inventory and return findings, with no I/O
  and no client code. Keep them that way; anything that needs to talk
  to a server belongs in `client.py`.
- Standard library plus the `mcp` SDK only. New runtime dependencies
  need a justification in the PR.
- Severities are a judgement call, and the existing checks are the
  calibration: credential access is critical, a missing parameter type
  is medium. If you think a severity should change, argue it against
  the neighbouring checks, not in isolation.
- Error paths print one clean line to stderr and exit 2. No tracebacks
  for expected failures (missing binary, crashed server, timeout).
