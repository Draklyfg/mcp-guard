# Changelog

**English** | [简体中文](CHANGELOG.zh-CN.md)

All notable changes to this project are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project follows [Semantic Versioning](https://semver.org/).

## [0.1.1] - 2026-12-05

### Fixed

- Paginated listings are now followed to the end. Tools, prompts and
  resources split across pages with `nextCursor` were previously scanned
  only up to the first page. A cursor the server repeats stops paging
  instead of looping forever, and a failure on a later page keeps the
  items already collected; both cases are recorded as notes in the text
  and JSON reports rather than failing the whole scan.
- Resources are now scanned by the `INJ-001` and `UNI-001`–`UNI-003`
  checks, like tools and prompts already were. A resource's name,
  description and URI are covered, and findings identify the resource.
- The `--repeat` rug-pull comparison (`RUG-001`) now snapshots the full
  tool list across all pages, so a change that only occurs on a later
  page is detected. The comparison remains keyed by tool name, so the
  same tool set arriving in a different order or page split is not
  flagged.
- Finding messages from the injection and Unicode checks now name the
  text that was actually scanned — "Prompt description", "Resource
  description", "Resource URI" and so on — instead of always saying
  "Tool description" with the real kind prefixed onto the message.
- The `--repeat` comparison no longer runs when a tool listing is
  incomplete. Previously, if the second listing stopped early (a later
  page failed, or the server repeated a cursor), tools that were
  simply never fetched were reported as removed (`RUG-001`); the same
  applied in reverse when the first listing was the partial one. The
  pagination layer now records whether each listing was fetched to
  the last page, the comparison only runs when both are complete, and
  the report notes when it was not performed.
- `INJ-001` now also scans prompt and resource names, and the URI of
  resources that have no name. Previously only descriptions (and the
  URIs of named resources) were scanned, so instruction-like text in
  a name, or in an unnamed resource's URI, was missed. Identical
  findings produced through more than one scan path are now reported
  once.
- `INJ-001` now also scans tool names. Previously a tool whose name
  itself was instruction-like text was only flagged when its
  description was; tool, prompt and resource names are now all
  covered the same way.

## [0.1.0] - 2026-12-05

Initial release.

### Added

- `mcp-guard scan -- <command> [args...]` launches a target MCP server
  over stdio using the official `mcp` Python SDK, inventories its tools,
  prompts and resources, and scans the inventory. The target's tools are
  never called; only the listings are read.
- Sixteen checks:
  - `INJ-001` — instruction-like text in descriptions (orders to ignore
    previous instructions, absolute directives, concealment from the
    user), rated medium to critical depending on the pattern.
  - `UNI-001` / `UNI-002` / `UNI-003` — zero-width characters, bidi
    controls, and Cyrillic/Greek homoglyphs in names and descriptions.
  - `CAP-001` to `CAP-004` — over-broad capabilities inferred from
    names, descriptions and schemas: arbitrary shell execution, broad
    file write/delete, arbitrary-URL fetching, and credential access.
  - `SCH-001` to `SCH-003` — missing descriptions or schemas,
    parameters without types, and free-form object parameters.
  - `NAM-001` to `NAM-003` — tool names colliding with system names,
    whitespace or non-ASCII in names, and oversized descriptions.
  - `SRV-001` — incomplete server name/version at initialisation.
  - `RUG-001` — with `--repeat`, the server is listed twice and any
    tool that appears, disappears or changes between the listings is
    flagged (rug-pull detection).
- Human-readable text report and a `--json` machine-readable report.
- `--fail-on` severity threshold (default `high`) driving the exit
  code: 0 when clean, 1 when a finding is at or above the threshold,
  2 when the scan itself fails.
- Clean failure handling: a missing binary, a crashing server, or a
  server that never answers produces a one-line error on stderr and
  exit code 2, never a traceback. `--timeout` bounds how long a scan
  waits (default 30 s).
- Test suite (37 tests) built around two fixture servers: a clean one
  that must produce no findings at medium severity or above, and a
  deliberately shady one that must trigger every expected check.
