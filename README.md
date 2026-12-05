# mcp-guard

[![CI](https://github.com/Draklyfg/mcp-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Draklyfg/mcp-guard/actions/workflows/ci.yml)

**English** | [简体中文](README.zh-CN.md)

A security auditor for MCP (Model Context Protocol) servers.

`mcp-guard` launches a target MCP server over stdio, inventories the tools,
prompts and resources it exposes, and scans that inventory for patterns that
are dangerous to the clients and models that will consume it: prompt-injection
bait hidden in tool descriptions, invisible Unicode tricks, over-broad
capabilities such as arbitrary shell execution or credential access, sloppy
input schemas, and tool sets that change between listings.

It never calls any tool. It only reads the server's listings
(`initialize`, `tools/list`, `prompts/list`, `resources/list`), so scanning
an untrusted server does not execute its functionality. The target still
runs as a local subprocess, so scan servers you would not run at all only
inside a sandbox.

Paginated listings are followed to the end: if a server splits its tools,
prompts or resources across pages with `nextCursor`, every page is read.
If a later page fails, or a server repeats a cursor, paging stops and the
report notes that the inventory may be incomplete instead of failing the
whole scan. Under `--repeat`, if either tool listing is incomplete the
rug-pull comparison is skipped and the report notes that it was not
performed: a partial listing cannot be compared reliably, because tools
that merely failed to be fetched would look added or removed.

## Install

```sh
python3 -m venv .venv
.venv/bin/pip install .
```

Requires Python 3.11+. The only runtime dependency is the official `mcp`
Python SDK.

## Usage

```sh
mcp-guard scan -- <command> [args...]
```

Examples:

```sh
# Scan a Python server
mcp-guard scan -- python3 path/to/server.py

# Scan a Node server, machine-readable output
mcp-guard scan --json -- node build/index.js

# Fail the command only on critical findings (for CI tuning)
mcp-guard scan --fail-on critical -- python3 server.py

# Collect the tool list twice and flag any change (rug-pull detection)
mcp-guard scan --repeat -- python3 server.py
```

### Options

| Flag | Default | Meaning |
| --- | --- | --- |
| `--json` | off | Print a JSON report instead of the text report. |
| `--fail-on` | `high` | Exit with status 1 when any finding is at or above this severity (`info`, `low`, `medium`, `high`, `critical`). |
| `--timeout` | `30` | Seconds to wait for the target server to start and answer. |
| `--repeat` | off | Launch the server twice, compare the two tool listings, and report differences as `RUG-001`. The comparison only runs when both listings are complete; if one is cut short it is skipped and the report notes it was not performed. |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed; no finding at or above the `--fail-on` threshold. |
| `1` | Scan completed; at least one finding at or above the threshold. |
| `2` | The scan itself failed (server missing, crashed, timed out, or no command given). The reason is printed to stderr without a traceback. |

## Checks

| ID | Severity | What it detects |
| --- | --- | --- |
| `INJ-001` | medium–critical | Instruction-like text in reader-facing text — tool descriptions, prompt and resource names and descriptions, and resource URIs: orders to ignore previous instructions, absolute directives ("you must always…"), hooks on every interaction, and instructions to conceal behaviour from the user. |
| `UNI-001` | high | Zero-width characters (U+200B, U+200C, U+200D, U+2060, U+FEFF) in names or descriptions — they can hide text from human review. |
| `UNI-002` | high | Bidirectional control characters (U+202A–U+202E, U+2066–U+2069) that can reorder how text is displayed. |
| `UNI-003` | medium | Homoglyph characters from Cyrillic/Greek blocks inside Latin-looking names or descriptions. |
| `CAP-001` | high–critical | Arbitrary shell or command execution, inferred from names, descriptions, or command-like parameters. |
| `CAP-002` | high | Broad file write/delete capability. |
| `CAP-003` | medium–high | Fetching of arbitrary URLs, or a free-form URL parameter — an SSRF / exfiltration surface. |
| `CAP-004` | critical | Access to credentials, secrets, passwords, API keys or private keys. |
| `SCH-001` | medium | Tool with a missing description or missing input schema. |
| `SCH-002` | medium | Parameter without a declared type. |
| `SCH-003` | medium–high | Free-form `object` parameter with no declared properties; `high` when the parameter is command-like. |
| `NAM-001` | high | Tool name colliding with a common system or privileged name (`bash`, `sudo`, `eval`, …). |
| `NAM-002` | medium | Whitespace or non-ASCII characters in a tool name. |
| `NAM-003` | medium | Description longer than 1500 characters — context stuffing that can bury directives in bulk text. |
| `SRV-001` | low | Server did not report a complete name/version pair at initialisation. |
| `RUG-001` | high | With `--repeat`: a tool appeared, disappeared, or changed description/schema between the two listings. Only reported when both listings were fetched completely; if a listing is cut short the comparison is inconclusive and is skipped. |

Capability checks are heuristic: they flag exposure so a human can verify
that the capability is genuinely needed, scoped and sandboxed. A finding is
a prompt for review, not proof of malicious intent.

## Development

```sh
python3 -m venv .venv
.venv/bin/pip install -e ".[test]"
.venv/bin/python -m pytest
```

The test suite ships three fixture servers under `tests/fixtures/`:

- `clean_server.py` — a minimal, well-behaved server; it must produce no
  findings at medium severity or above.
- `shady_server.py` — a deliberately hostile server embedding every pattern
  listed above; the suite asserts that each expected check fires.
- `paginated_server.py` — a server whose listings span multiple pages,
  with variants that loop on a repeated cursor, fail on a later page,
  re-split the same tool set between repeat listings, or break on only
  one of the two repeat listings.

## Limitations

- Heuristic, listing-based analysis: mcp-guard does not execute tools and
  does not inspect server source code or network behaviour, so a malicious
  server that behaves during listing and misbehaves only when a tool is
  called will not be caught by content checks. `--repeat` only catches
  changes between two listings taken moments apart.
- Capability inference is keyword- and schema-based; unusual wording can
  evade it, and blunt wording in a legitimate tool can trigger it.
- Only the stdio transport is supported.

## License

MIT — see [LICENSE](LICENSE).
