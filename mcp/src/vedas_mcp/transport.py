import hmac
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from mcp.server.auth.middleware.bearer_auth import BearerAuthBackend, RequireAuthMiddleware
from mcp.server.auth.provider import AccessToken
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.authentication import AuthenticationMiddleware
from starlette.routing import Route
from starlette.types import Receive, Scope, Send

MAX_BODY = 32 * 1024
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43,256}")
HOST_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,251}(:[0-9]{1,5})?")


class PrivateBearer:
    def __init__(self, token: str) -> None:
        if not TOKEN_PATTERN.fullmatch(token):
            raise ValueError("VEDAS_TOKEN must be a 43–256 character URL-safe token")
        self.token = token.encode("ascii")

    async def verify_token(self, token: str) -> AccessToken | None:
        if TOKEN_PATTERN.fullmatch(token) and hmac.compare_digest(
            token.encode("ascii"), self.token
        ):
            return AccessToken(token=token, client_id="private-client", scopes=["mcp"])
        return None


def http_app(server: Server[Any, Any], secret: str, hosts: list[str]) -> Starlette:
    if not hosts or any(not HOST_PATTERN.fullmatch(host) for host in hosts):
        raise ValueError("Specify exact allowed Host headers without wildcards")
    verifier = PrivateBearer(secret)
    manager = StreamableHTTPSessionManager(
        app=server,
        json_response=True,
        stateless=True,
        max_request_body_size=MAX_BODY,
        security_settings=TransportSecuritySettings(allowed_hosts=hosts, allowed_origins=[]),
    )

    @asynccontextmanager
    async def lifespan(_: Starlette) -> AsyncIterator[None]:
        async with manager.run():
            yield

    async def endpoint(scope: Scope, receive: Receive, send: Send) -> None:
        await manager.handle_request(scope, receive, send)

    return Starlette(
        routes=[
            Route(
                "/mcp", RequireAuthMiddleware(endpoint, ["mcp"]), methods=["POST", "GET", "DELETE"]
            )
        ],
        middleware=[Middleware(AuthenticationMiddleware, backend=BearerAuthBackend(verifier))],
        lifespan=lifespan,
    )
