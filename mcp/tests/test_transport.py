import asyncio
import os
import re
import socket
import subprocess
import sys
import time

import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client

from vedas_mcp.transport import MAX_BODY

COMMAND = [sys.executable, "-c", "from vedas_mcp.cli import main; main()"]
TEST_SECRET = "test-token-" + "x" * 44
TOOL_NAMES = {
    "health_status",
    "source_list",
    "source_sync",
    "signature_search",
    "signature_get",
    "signature_compare",
    "signature_coverage",
    "signature_quality",
    "cve_lookup",
    "cve_search",
    "template_generate",
    "template_edit",
    "template_explain",
    "template_lint",
    "template_validate",
    "template_safety_audit",
    "template_test_fixture",
    "template_status",
    "template_export",
}


async def exchange(session: ClientSession):
    welcome = await session.initialize()
    assert welcome.serverInfo.name == "vedas-mcp"
    assert re.fullmatch(r"20[0-9]{2}-[0-9]{2}-[0-9]{2}", welcome.protocolVersion)
    listed = await session.list_tools()
    assert {tool.name for tool in listed.tools} == TOOL_NAMES
    assert all(tool.inputSchema.get("additionalProperties") is False for tool in listed.tools)
    result = await session.call_tool("health_status", {})
    assert not result.isError and result.structuredContent["result"]["storage"] == "ready"
    searched = await session.call_tool("signature_search", {"limit": 1})
    assert not searched.isError and searched.structuredContent["result"]["items"] == []
    authored = await session.call_tool(
        "template_generate",
        {
            "spec": {
                "title": "Synthetic Product",
                "author": "Fixture author",
                "explanation": "Identify a synthetic product response.",
                "path": "/version",
                "literal": "Synthetic Product 1.2",
                "positive_fixtures": ["product-present"],
                "negative_fixtures": ["product-absent"],
            }
        },
    )
    assert not authored.isError
    draft_id = authored.structuredContent["result"]["draft_id"]
    linted = await session.call_tool("template_lint", {"draft_id": draft_id})
    assert linted.structuredContent["result"]["outcome"] == "passed"
    unapproved = await session.call_tool("template_export", {"draft_id": draft_id, "version": 1})
    assert unapproved.isError and unapproved.structuredContent["error"]["code"] == "export_denied"
    denied = await session.call_tool("source_sync", {"source": "vedas", "revision": "a" * 40})
    assert denied.isError and denied.structuredContent["error"]["code"] == "sync_denied"
    invalid = await session.call_tool("health_status", {"unexpected": "sensitive synthetic input"})
    assert invalid.isError and invalid.structuredContent["error"]["code"] == "invalid_input"
    assert "sensitive synthetic input" not in invalid.model_dump_json()
    invalid = await session.call_tool("signature_search", {"limit": "1"})
    assert invalid.isError and invalid.structuredContent["error"]["code"] == "invalid_input"


def test_stdio(tmp_path):
    async def run():
        parameters = StdioServerParameters(
            command=COMMAND[0],
            args=[*COMMAND[1:], "stdio"],
            env={"VEDAS_DATA": str(tmp_path)},
        )
        async with stdio_client(parameters) as (read, send), ClientSession(read, send) as session:
            await exchange(session)

    asyncio.run(run())


def test_streamable_http(tmp_path):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    environment = {
        "PATH": os.environ["PATH"],
        "VEDAS_DATA": str(tmp_path),
        "VEDAS_TOKEN": TEST_SECRET,
        "VEDAS_PORT": str(port),
    }
    url = f"http://127.0.0.1:{port}/mcp"
    authorization = {"Authorization": f"Bearer {TEST_SECRET}"}
    with subprocess.Popen(
        [*COMMAND, "http"],
        env=environment,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    ) as proc:
        try:
            with httpx.Client(timeout=2, trust_env=False) as client:
                for _ in range(100):
                    try:
                        assert client.post(url, json={}).status_code == 401
                        break
                    except httpx.ConnectError:
                        if proc.poll() is not None:
                            raise AssertionError("MCP process exited before serving")
                        time.sleep(0.05)
                else:
                    raise AssertionError("MCP process was not ready")
                assert (
                    client.post(
                        url, json={}, headers={"Authorization": "Bearer " + "z" * 48}
                    ).status_code
                    == 401
                )
                bad_origin = authorization | {"Origin": "https://unexpected.example"}
                assert client.post(url, json={}, headers=bad_origin).status_code == 403
                bad_host = authorization | {"Host": "unexpected.example"}
                assert client.post(url, json={}, headers=bad_host).status_code == 421
                body_headers = authorization | {"Content-Type": "application/json"}
                assert (
                    client.post(
                        url, content=b"x" * (MAX_BODY + 1), headers=body_headers
                    ).status_code
                    == 413
                )
                assert (
                    client.post(
                        url, content=iter((b"x" * MAX_BODY, b"y")), headers=body_headers
                    ).status_code
                    == 413
                )

            async def run():
                async with (
                    httpx.AsyncClient(headers=authorization, trust_env=False) as client,
                    streamable_http_client(url, http_client=client) as (read, send, _),
                    ClientSession(read, send) as session,
                ):
                    await exchange(session)

            asyncio.run(run())
        finally:
            proc.terminate()
            _, stderr = proc.communicate(timeout=5)
            assert TEST_SECRET.encode() not in stderr
