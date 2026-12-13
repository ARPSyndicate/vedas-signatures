# Compatibility

| Surface | Evidence |
| --- | --- |
| Python and SDK | CPython 3.12.13, official MCP Python SDK 1.30.0. Verified real authenticated Streamable HTTP and local stdio initialization, tool schemas, list and call. |
| ARTEX | Go 1.26.11 and ARTEX commit `b84e6695e1f28c69d6a23b1c80b7c6139680734a`. Its unmodified `mcphttp` client initialized over loopback, discovered all 19 tools and called `health_status`. Full panel, PostgreSQL and isolated worker integration remain unverified. |
| Catalog | Real pinned VEDAS snapshot, 33,283 indexed files. Real pinned official Nuclei v10.5.1 snapshot, 14,105 indexed files. The supported official paths cover protocol and workflow metadata and exclude repository configuration, profiles and helper files. Local tests cover FTS5 and the slower substring fallback. |
| Validation | The installed Linux Nuclei v3.11.1 engine validated a generated synthetic template under seccomp and the test completed approval and exact-byte export. The release installer independently downloaded and checked the pinned amd64 asset. |
| Deployment | The amd64 image built and a private Compose deployment ran as UID/GID 10001 with a read-only root and snapshot mount, internal network and no published ports. Authenticated MCP initialization, anonymous rejection, offline Nuclei validation, token absence from logs and fixture persistence across restart passed locally on 2026-12-12. Full ARTEX panel/worker deployment and image arm64 execution remain unverified. |

## Configure the existing ARTEX client

In the ARTEX System MCP page, add a server with transport `http` and the exact private `/mcp` URL. Set the `Authorization` header in the environment/headers map to `Bearer <token>` using the UI's secret handling. Keep the normal task, approval and worker configuration. The client is hosted on the panel side. The endpoint must be reachable there and accepted by the service's Host allowlist.

For a disposable same-host smoke test, invoke the pinned ARTEX HTTP client with its existing loopback opt-in. That opt-in affects all MCP connections for that process. An RFC 1918 private service endpoint can use the normal address policy. Link-local and metadata protections still apply. Join only the approved client to the private service network through the operator's deployment configuration.

With standalone HTTP already running on loopback, run from a separate checkout of
the pinned ARTEX revision using the same private token. Set `VEDAS_MCP_DIR` to
the absolute path of this repository's `mcp/` directory.

```sh
export VEDAS_SMOKE_URL=http://127.0.0.1:8765/mcp
ARTEX_MCP_ALLOW_LOCAL=1 GOTOOLCHAIN=go1.26.11 go run "$VEDAS_MCP_DIR/tests/artex-smoke.go"
```

A deployed ARTEX panel is not required by the standalone service. ARTEX's native VEDAS catalog is independently usable from its operator CLI.
