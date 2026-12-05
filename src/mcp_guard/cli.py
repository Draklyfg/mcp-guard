"""Command line interface.

Usage:
    mcp-guard scan [--json] [--fail-on SEVERITY] [--timeout SECONDS]
                   [--repeat] -- <command> [args...]
"""

from __future__ import annotations

import argparse
import sys

from .checks import run_checks
from .client import ScanError, collect
from .models import SEVERITY_ORDER
from .report import render_json, render_text, worst_severity


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-guard",
        description="Security auditor for MCP (Model Context Protocol) servers.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)
    scan = sub.add_parser(
        "scan",
        help="Launch a server over stdio, inventory it and scan its tools.",
    )
    scan.add_argument("--json", action="store_true",
                      help="Emit a machine-readable JSON report.")
    scan.add_argument("--fail-on", default="high",
                      choices=list(SEVERITY_ORDER.keys()),
                      help="Exit non-zero when a finding at or above this "
                           "severity exists (default: high).")
    scan.add_argument("--timeout", type=float, default=30.0,
                      help="Seconds to wait for the target server "
                           "(default: 30).")
    scan.add_argument("--repeat", action="store_true",
                      help="Collect the tool list twice and flag any "
                           "differences (rug-pull detection).")
    scan.add_argument("command", nargs=argparse.REMAINDER,
                      help="Target server command, given after '--'.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.subcommand == "scan":
        command = list(args.command)
        if command and command[0] == "--":
            command = command[1:]
        if not command:
            print("error: no target command given; "
                  "use: mcp-guard scan -- <command> [args...]", file=sys.stderr)
            return 2
        try:
            data = collect(command, timeout=args.timeout, repeat=args.repeat)
        except ScanError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        findings = run_checks(data)
        if args.json:
            print(render_json(data, findings))
        else:
            print(render_text(data, findings))
        threshold = SEVERITY_ORDER[args.fail_on]
        return 1 if worst_severity(findings) >= threshold else 0

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
