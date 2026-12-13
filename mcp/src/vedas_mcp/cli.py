import argparse
import asyncio
import ipaddress
import json
import logging
import os
import pwd
import sys
from pathlib import Path

import uvicorn
from mcp.server.stdio import stdio_server
from pydantic import TypeAdapter, ValidationError

from .catalog import Catalog
from .config import Digest, DraftID, Revision, Settings, Source, Version
from .drafts import Drafts
from .errors import DomainError
from .policy import Fixture
from .server import build_server
from .snapshots import read_file
from .storage import Database
from .transport import http_app


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="vedas-mcp")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("http", help="Run authenticated Streamable HTTP")
    commands.add_parser("stdio", help="Run as a local MCP child process")
    sync = commands.add_parser("sync", help="Index an operator-authorized staged revision")
    sync.add_argument("source", choices=["vedas", "official"])
    sync.add_argument("revision")
    fixture = commands.add_parser("add-fixture", help="Register a local synthetic response fixture")
    fixture.add_argument("file", type=Path)
    for name in ("inspect", "approve", "cancel"):
        action = commands.add_parser(name)
        action.add_argument("draft_id")
        if name == "approve":
            action.add_argument("version", type=int)
            action.add_argument("sha256")
    return parser.parse_args()


def run() -> None:
    os.umask(0o077)
    # The SDK can log malformed request bodies or header values. Keep those
    # out of deployment logs while preserving sanitized service diagnostics.
    for component in (
        "mcp.server.lowlevel.server",
        "mcp.server.transport_security",
        "mcp.server.streamable_http",
    ):
        logging.getLogger(component).disabled = True
    args = parse_args()
    settings = Settings.load()
    if args.action == "http":
        bind = os.environ.get("VEDAS_BIND", "127.0.0.1")
        address = ipaddress.IPv4Address(bind)
        if not (address.is_loopback or address.is_private) or address.is_multicast:
            raise ValueError("VEDAS_BIND must be an IPv4 loopback or private address")
        port = int(os.environ.get("VEDAS_PORT", "8765"))
        if not 1 <= port <= 65535:
            raise ValueError("VEDAS_PORT is outside the valid range")
        hosts = os.environ.get("VEDAS_ALLOWED_HOSTS")
        if bind != "127.0.0.1" and (os.environ.get("VEDAS_PRIVATE_TRANSPORT") != "1" or not hosts):
            raise ValueError(
                "Non-loopback bind requires VEDAS_PRIVATE_TRANSPORT=1 and explicit VEDAS_ALLOWED_HOSTS"
            )
        app = http_app(
            build_server(settings),
            os.environ.get("VEDAS_TOKEN", ""),
            hosts.split(",") if hosts else [f"127.0.0.1:{port}", f"localhost:{port}"],
        )
        uvicorn.run(
            app,
            host=bind,
            port=port,
            proxy_headers=False,
            access_log=False,
            timeout_keep_alive=5,
            limit_concurrency=32,
        )
        return
    if args.action == "stdio":
        server = build_server(settings)

        async def stdio() -> None:
            async with stdio_server() as (read, write):
                await server.run(read, write, server.create_initialization_options())

        asyncio.run(stdio())
        return
    database = Database(settings.data)
    operator = f"os:{os.getuid()}:{pwd.getpwuid(os.getuid()).pw_name}"
    if args.action == "sync":
        result = Catalog(database, settings).source_sync(
            TypeAdapter(Source).validate_python(args.source),
            TypeAdapter(Revision).validate_python(args.revision),
            actor=operator,
        )
    elif args.action == "add-fixture":
        fixture_path = args.file.absolute()
        raw = read_file(fixture_path.parent, fixture_path.name, 16 * 1024)
        result = Drafts(database).add_fixture(Fixture.model_validate_json(raw), operator)
    else:
        draft_id = TypeAdapter(DraftID).validate_python(args.draft_id)
        drafts = Drafts(database)
        if args.action == "inspect":
            sys.stdout.buffer.write(drafts.inspect(draft_id))
            return
        if args.action == "approve":
            result = drafts.approve(
                draft_id,
                TypeAdapter(Version).validate_python(args.version),
                TypeAdapter(Digest).validate_python(args.sha256),
                operator,
            )
        else:
            result = drafts.cancel(draft_id, operator)
    print(json.dumps(result, indent=2))


def main() -> None:
    try:
        run()
    except DomainError as exc:
        print(json.dumps({"error": {"code": exc.code, "message": str(exc)}}), file=sys.stderr)
        sys.exit(1)
    except (ValidationError, ValueError, OSError):
        print("Invalid local configuration, argument or required file", file=sys.stderr)
        sys.exit(1)
