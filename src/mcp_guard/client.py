"""Stdio client: launch a target MCP server and inventory what it exposes."""

from __future__ import annotations

import asyncio

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.shared.exceptions import McpError

from .models import ScanData


class ScanError(Exception):
    """A clean, user-facing failure while talking to the target server."""


def _tool_to_dict(tool) -> dict:
    schema = getattr(tool, "inputSchema", None) or {}
    return {
        "name": tool.name,
        "description": tool.description or "",
        "input_schema": schema,
    }


async def _fetch_pages(fetch, kind: str, notes: list[str]) -> list:
    """Follow a paginated list endpoint to the end.

    ``fetch`` is an async callable taking a cursor (``None`` for the first
    page) and returning a result with an item list under the attribute
    named ``kind`` plus a ``nextCursor``. A failure on the first page
    propagates to the caller; a failure on a later page keeps the items
    already collected and records a note instead. A cursor the server
    repeats also stops paging (with a note) so a buggy or hostile server
    cannot keep the scanner paging forever.
    """
    items: list = []
    seen_cursors: set[str] = set()
    cursor: str | None = None
    first_page = True
    while True:
        try:
            result = await fetch(cursor)
        except Exception:
            if first_page:
                raise
            notes.append(
                f"{kind} listing failed on a later page; keeping the "
                f"{len(items)} item(s) from earlier pages, so this part "
                "of the inventory may be incomplete."
            )
            break
        items.extend(getattr(result, kind))
        first_page = False
        next_cursor = getattr(result, "nextCursor", None)
        if not next_cursor:
            break
        if next_cursor in seen_cursors or next_cursor == cursor:
            notes.append(
                f"{kind} listing returned the pagination cursor "
                f"{next_cursor!r} more than once; stopped paging to "
                "avoid an endless loop, so this part of the inventory "
                "may be incomplete."
            )
            break
        seen_cursors.add(next_cursor)
        cursor = next_cursor
    return items


async def _collect_once(params: StdioServerParameters) -> ScanData:
    data = ScanData()
    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            init = await session.initialize()
            info = getattr(init, "serverInfo", None)
            if info is not None:
                data.server_name = getattr(info, "name", None)
                data.server_version = getattr(info, "version", None)
            data.protocol_version = getattr(init, "protocolVersion", None)

            tools = await _fetch_pages(
                lambda cursor: session.list_tools(cursor=cursor),
                "tools",
                data.notes,
            )
            data.tools = [_tool_to_dict(t) for t in tools]

            try:
                prompts = await _fetch_pages(
                    lambda cursor: session.list_prompts(cursor=cursor),
                    "prompts",
                    data.notes,
                )
                data.prompts = [
                    {"name": p.name, "description": p.description or ""}
                    for p in prompts
                ]
            except McpError:
                data.prompts = []

            try:
                resources = await _fetch_pages(
                    lambda cursor: session.list_resources(cursor=cursor),
                    "resources",
                    data.notes,
                )
                data.resources = [
                    {
                        "uri": str(r.uri),
                        "name": r.name or "",
                        "description": r.description or "",
                    }
                    for r in resources
                ]
            except McpError:
                data.resources = []
    return data


async def _collect(command: list[str], repeat: bool) -> ScanData:
    params = StdioServerParameters(command=command[0], args=command[1:])
    data = await _collect_once(params)
    if repeat:
        second = await _collect_once(params)
        data.tools_second = second.tools
        data.notes.extend(
            f"(second listing) {note}" for note in second.notes
        )
    return data


def collect(command: list[str], timeout: float = 30.0, repeat: bool = False) -> ScanData:
    """Run the async collection with a hard timeout and clean error mapping."""
    try:
        return asyncio.run(asyncio.wait_for(_collect(command, repeat), timeout=timeout))
    except asyncio.TimeoutError as exc:
        raise ScanError(
            f"target server did not respond within {timeout:.0f} seconds"
        ) from exc
    except FileNotFoundError as exc:
        raise ScanError(f"command not found: {command[0]}") from exc
    except PermissionError as exc:
        raise ScanError(f"command is not executable: {command[0]}") from exc
    except ScanError:
        raise
    except Exception as exc:  # server crashed, protocol error, bad handshake...
        raise ScanError(f"failed to inventory target server: {exc}") from exc
