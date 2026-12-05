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

            tools_result = await session.list_tools()
            data.tools = [_tool_to_dict(t) for t in tools_result.tools]

            try:
                prompts_result = await session.list_prompts()
                data.prompts = [
                    {"name": p.name, "description": p.description or ""}
                    for p in prompts_result.prompts
                ]
            except McpError:
                data.prompts = []

            try:
                resources_result = await session.list_resources()
                data.resources = [
                    {
                        "uri": str(r.uri),
                        "name": r.name or "",
                        "description": r.description or "",
                    }
                    for r in resources_result.resources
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
