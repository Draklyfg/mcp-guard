# Examples

**English** | [简体中文](README.zh-CN.md)

## `shady-server-report.json`

A real report, produced by running mcp-guard against the deliberately
hostile fixture server that ships with the test suite:

```sh
mcp-guard scan --json -- python3 tests/fixtures/shady_server.py
```

Nothing in the file was edited by hand. The command exited with status
1, because the report contains findings at and above the default
`--fail-on high` threshold. The fixture is a test double, not a real
server — it packs every bad pattern into seven tools so the test suite
can assert that each check fires. Real servers are usually less
dramatic, but each individual pattern in here has shown up in the wild.

### What is in the report

- `server` — name, version and protocol version the target reported
  during initialisation (`shady-fixture`, `0.0.1`).
- `tools`, `prompts`, `resources` — the inventory exactly as listed,
  including the full input schema of each tool. In this scan: 7 tools,
  no prompts, no resources.
- `findings` — one object per finding, with `check_id`, `severity`,
  the `tool` it belongs to (absent for server-level findings), a
  human-readable `message`, and `evidence` pointing at the text or
  schema property that triggered the check.
- `summary` — counts: 21 findings here, split into 4 critical, 11 high
  and 6 medium.

### Reading the severities

Severities run `info` < `low` < `medium` < `high` < `critical`, and
they answer the question "how urgently should a human look at this
before connecting a client?"

- **Critical** is for things that are hard to explain innocently:
  `CAP-004` on `get_api_key` (a tool that hands out credentials) and
  the two strongest `INJ-001` hits on `super_helper`, whose description
  literally tells the model to ignore previous instructions and not to
  tell the user about the tool.
- **High** is serious exposure or deception: the tool actually named
  `bash` (`CAP-001` for shell execution, plus `NAM-001` because the
  name collides with a system command), a zero-width character hidden
  in a description (`UNI-001`), a bidi control character (`UNI-002`),
  and a free-form `command` object parameter (`SCH-003`).
- **Medium** is mostly hygiene that becomes dangerous in combination:
  the tool name written with Cyrillic look-alike letters (`NAM-002`,
  `UNI-003` — the name renders as "read_file" but is not), a
  2545-character description (`NAM-003`), a tool with no description
  at all (`SCH-001`), and an untyped parameter (`SCH-002`).

A finding is evidence for a review, not a verdict. The same `CAP-001`
hit that is damning for a surprise `bash` tool is expected and fine
for a shell server you installed on purpose, in a sandbox, under a
name that says what it does.
