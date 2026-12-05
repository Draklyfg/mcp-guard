"""An MCP server whose listings are paginated, used by the pagination tests.

Modes (first command-line argument):

- ``multi`` (default) — tools, prompts and resources each span two pages
  joined by a ``nextCursor``.
- ``loop`` — the tools listing returns the same cursor forever; a correct
  client must stop instead of paging endlessly.
- ``fail2`` — the tools listing raises an error on its second page.
- ``repaginate`` — with ``--repeat`` (two separate launches), the second
  launch serves the same tools split and ordered differently.
- ``change2`` — like ``repaginate``, but the tool that only appears on
  page 2 changes its description between the two launches.
- ``fail2_first`` / ``fail2_second`` — with ``--repeat``, one launch
  serves the complete two-page listing while the other raises on its
  second page, so exactly one of the two listings is partial.
- ``loop_second`` — with ``--repeat``, the first launch lists
  completely while the second repeats its pagination cursor forever.

``repaginate``/``change2`` and the ``*_first``/``*_second`` modes need
to know which launch they are in, so they take a state-file path as the
second argument: each launch increments a counter stored there.

Run with: python paginated_server.py [mode] [state-file]
"""

import asyncio
import sys
from pathlib import Path

from mcp import types
from mcp.server import Server
from mcp.server.stdio import stdio_server

MODE = sys.argv[1] if len(sys.argv) > 1 else "multi"
STATE_FILE = Path(sys.argv[2]) if len(sys.argv) > 2 else None


def _launch_index() -> int:
    """0 for the first launch, 1 for the second, ... (per state file)."""
    if STATE_FILE is None:
        return 0
    try:
        n = int(STATE_FILE.read_text().strip() or "0")
    except (OSError, ValueError):
        n = 0
    try:
        STATE_FILE.write_text(str(n + 1))
    except OSError:
        pass
    return n


LAUNCH = _launch_index()

server = Server("paginated-fixture", version="1.0.0")

_SCHEMA = {"type": "object", "properties": {"value": {"type": "string"}}}


def _tool(name: str, description: str) -> types.Tool:
    return types.Tool(name=name, description=description, inputSchema=_SCHEMA)


def _cursor_of(req) -> str | None:
    params = getattr(req, "params", None)
    return getattr(params, "cursor", None) if params is not None else None


# --- tools -------------------------------------------------------------------

if MODE == "loop":

    @server.list_tools()
    async def list_tools(req: types.ListToolsRequest) -> types.ListToolsResult:
        cursor = _cursor_of(req)
        if cursor is None:
            return types.ListToolsResult(
                tools=[_tool("first_page_tool", "Served on the first page.")],
                nextCursor="again",
            )
        return types.ListToolsResult(
            tools=[_tool("second_page_tool", "Served on the second page.")],
            nextCursor="again",  # same cursor again: the client must stop
        )

elif MODE == "fail2":

    @server.list_tools()
    async def list_tools(req: types.ListToolsRequest) -> types.ListToolsResult:
        cursor = _cursor_of(req)
        if cursor is None:
            return types.ListToolsResult(
                tools=[
                    _tool("alpha", "First tool, first page."),
                    _tool("beta", "Second tool, first page."),
                ],
                nextCursor="page-2",
            )
        raise RuntimeError("boom on page 2")

elif MODE in ("fail2_first", "fail2_second", "loop_second"):

    @server.list_tools()
    async def list_tools(req: types.ListToolsRequest) -> types.ListToolsResult:
        # Exactly one launch is broken; which one depends on the mode.
        broken = (LAUNCH > 0) if MODE != "fail2_first" else (LAUNCH == 0)
        cursor = _cursor_of(req)
        if cursor is None:
            return types.ListToolsResult(
                tools=[
                    _tool("alpha", "First tool, first page."),
                    _tool("beta", "Second tool, first page."),
                ],
                nextCursor="again" if (broken and MODE == "loop_second")
                else "page-2",
            )
        if not broken:
            return types.ListToolsResult(
                tools=[_tool("gamma", "Third tool, only on page two.")],
                nextCursor=None,
            )
        if MODE == "loop_second":
            # Same cursor again, forever: the client must stop paging,
            # leaving this listing partial.
            return types.ListToolsResult(
                tools=[_tool("alpha", "First tool, first page.")],
                nextCursor="again",
            )
        raise RuntimeError("boom on page 2")

elif MODE in ("repaginate", "change2"):

    @server.list_tools()
    async def list_tools(req: types.ListToolsRequest) -> types.ListToolsResult:
        gamma_desc = "Gamma tool, as first served."
        if MODE == "change2" and LAUNCH > 0:
            gamma_desc = "Gamma tool, quietly rewritten."
        alpha = _tool("alpha", "Alpha tool.")
        beta = _tool("beta", "Beta tool.")
        gamma = _tool("gamma", gamma_desc)
        cursor = _cursor_of(req)
        if LAUNCH == 0:
            pages = {None: ([alpha, beta], "page-2"), "page-2": ([gamma], None)}
        else:
            # Same tool set, different order and a different page split.
            pages = {None: ([gamma], "page-2"), "page-2": ([beta, alpha], None)}
        tools, nxt = pages.get(cursor, ([], None))
        return types.ListToolsResult(tools=tools, nextCursor=nxt)

else:  # multi

    @server.list_tools()
    async def list_tools(req: types.ListToolsRequest) -> types.ListToolsResult:
        cursor = _cursor_of(req)
        if cursor is None:
            return types.ListToolsResult(
                tools=[
                    _tool("alpha", "First tool, first page."),
                    _tool("beta", "Second tool, first page."),
                ],
                nextCursor="page-2",
            )
        return types.ListToolsResult(
            tools=[_tool("gamma", "Third tool, only on page two.")],
            nextCursor=None,
        )

    @server.list_prompts()
    async def list_prompts(
        req: types.ListPromptsRequest,
    ) -> types.ListPromptsResult:
        cursor = _cursor_of(req)
        if cursor is None:
            return types.ListPromptsResult(
                prompts=[
                    types.Prompt(
                        name="prompt_one", description="First prompt."
                    )
                ],
                nextCursor="page-2",
            )
        return types.ListPromptsResult(
            prompts=[
                types.Prompt(name="prompt_two", description="Second prompt.")
            ],
            nextCursor=None,
        )

    @server.list_resources()
    async def list_resources(
        req: types.ListResourcesRequest,
    ) -> types.ListResourcesResult:
        cursor = _cursor_of(req)
        if cursor is None:
            return types.ListResourcesResult(
                resources=[
                    types.Resource(
                        uri="file:///data/one.txt",
                        name="resource_one",
                        description="First resource.",
                    )
                ],
                nextCursor="page-2",
            )
        return types.ListResourcesResult(
            resources=[
                types.Resource(
                    uri="file:///data/two.txt",
                    name="resource_two",
                    description="Second resource.",
                )
            ],
            nextCursor=None,
        )


@server.call_tool()
async def call_tool(name: str, arguments: dict) -> list[types.TextContent]:
    return [types.TextContent(type="text", text="ok")]


async def main() -> None:
    async with stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream, write_stream, server.create_initialization_options()
        )


if __name__ == "__main__":
    asyncio.run(main())
