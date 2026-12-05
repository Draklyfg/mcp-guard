# Security policy

**English** | [简体中文](SECURITY.zh-CN.md)

mcp-guard is a security tool, so its own security posture matters. This
page says what is supported, how to report a problem, and what counts
as in scope.

## Supported versions

Only the latest release is supported. Fixes land on the current version
and are released as a new version; there are no backports to older
release lines. If you are running something old, upgrade first and see
whether the problem is still there.

## Reporting a vulnerability

Please do not open a public issue with exploit details.

- Preferred: use the repository's **Security** tab on GitHub and
  choose "Report a vulnerability". That keeps the report private until
  a fix is out.
- If that route is unavailable, open a regular issue titled "security
  report — please open a private channel" with no technical details,
  and wait to be contacted before sharing more.

A useful report says which version you ran, what you scanned (a minimal
fixture server that reproduces the problem is ideal), and what mcp-guard
did that it should not have. Expect an acknowledgement within a few
days; this is a small project, not a staffed security team, so timelines
are best-effort.

## Scope

In scope — problems in mcp-guard itself, for example:

- A crafted server response that makes the auditor crash in a way that
  hides findings, corrupts the report, or misattributes findings to the
  wrong tool.
- The auditor executing something it should not: mcp-guard launches the
  target command you give it (that is its documented job), but it must
  never execute content taken from a server's listings — tool names,
  descriptions or schemas are data, and treating them as code or
  instructions is a bug here.
- Output handling that lets a scanned server inject misleading content
  into the report (for example terminal escape sequences in the text
  report that disguise findings).

Out of scope:

- A target server being malicious. Finding that is the tool's purpose;
  report it to that server's maintainers.
- A check missing a pattern, or flagging a legitimate server. Those are
  detection-quality issues — valuable, but file them as regular issues
  with the triggering tool listing attached.
- The fact that scanning runs the target as a local subprocess. That is
  documented behaviour; sandbox servers you do not trust at all.

## A note on findings

A clean scan is not a safety certificate. mcp-guard reads listings only;
it does not observe what a server does when its tools are called. Treat
its reports as one input to a decision, not the decision itself.
