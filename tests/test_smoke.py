"""Prueba de humo del stack: LangGraph con checkpoints en SQLite y servidor MCP en memoria."""
import asyncio
import sqlite3
from typing import TypedDict

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph
from mcp import Client
from mcp.server import MCPServer


class State(TypedDict):
    steps: list[str]


def test_langgraph_with_sqlite_checkpoint(tmp_path):
    graph = StateGraph(State)
    graph.add_node("first", lambda state: {"steps": state["steps"] + ["first"]})
    graph.add_node("second", lambda state: {"steps": state["steps"] + ["second"]})
    graph.add_edge(START, "first")
    graph.add_edge("first", "second")
    graph.add_edge("second", END)

    conn = sqlite3.connect(tmp_path / "checkpoints.db", check_same_thread=False)
    app = graph.compile(checkpointer=SqliteSaver(conn))
    config = {"configurable": {"thread_id": "case-1"}}
    result = app.invoke({"steps": []}, config)

    assert result["steps"] == ["first", "second"]
    # El checkpoint quedó guardado y se puede leer de nuevo.
    assert app.get_state(config).values["steps"] == ["first", "second"]
    conn.close()


def test_mcp_server_in_memory():
    server = MCPServer("smoke")

    @server.tool()
    def ping(text: str) -> str:
        """Devuelve el texto recibido."""
        return f"pong: {text}"

    async def call():
        async with Client(server) as client:
            tools = await client.list_tools()
            result = await client.call_tool("ping", {"text": "hola"})
            return [t.name for t in tools.tools], result

    names, result = asyncio.run(call())
    assert names == ["ping"]
    assert result.content[0].text == "pong: hola"
