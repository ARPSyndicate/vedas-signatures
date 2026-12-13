# VEDAS MCP operator manual

This manual covers installation, client setup, catalog updates, draft review and deployment. Commands assume Bash on Linux and run from the `mcp/` directory unless stated otherwise. Start with the [MCP README](README.md) for prerequisites and a short setup.

## Using the agent quickstart

For a populated local catalog, follow the [one-command setup](README.md#connect-a-local-ai-agent). Skip manual staging below. For fixture registration, inspection and approval from `mcp/`, point the CLI at the same database.

```bash
export VEDAS_DATA="$PWD/data/agent"
```

The client configuration contains absolute paths. Regenerate it after moving the checkout. If you need to roll back, keep the old snapshot, restore its revision in the client configuration and call `source_sync` with that revision and source `vedas`. Restart the client after changing its configuration and before syncing.

## Install and choose a transport

From the VEDAS signatures checkout:

```bash
cd mcp
uv sync --locked --python 3.12
export VEDAS_DATA="$PWD/data"
```

For stdio, an MCP client starts `uv run --locked vedas-mcp stdio` from `mcp/`, with `VEDAS_DATA` set to an absolute writable directory. The process uses the client's OS identity and its filesystem permissions. Use the full path `mcp/.venv/bin/vedas-mcp` with argument `stdio` if the client cannot set its working directory. Set the same absolute data path for client and operator CLI operations.

For HTTP, use a token from a secret manager or generate one with the command below. The server accepts a 43–256 character URL-safe token and compares it in constant time.

```bash
export VEDAS_TOKEN="$(uv run --locked python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uv run --locked vedas-mcp http
```

Connect to `http://127.0.0.1:8765/mcp` with `Authorization: Bearer <token>`. This is a foreground process: open another terminal for CLI operations and configure the same `VEDAS_DATA` and source variables there. The endpoint is plain HTTP; use loopback or an authenticated private transport with TLS termination for remote access. Requests with browser `Origin` headers are rejected. The default exact Host allowlist permits `127.0.0.1:8765` and `localhost:8765`.

A client's specific configuration syntax varies. A typical stdio configuration has the following structure; replace both placeholders with absolute paths. If your client uses a different schema, adapt the fields to its documentation.

```json
{
  "mcpServers": {
    "vedas-mcp": {
      "command": "/absolute/path/to/vedas-signatures/mcp/.venv/bin/vedas-mcp",
      "args": ["stdio"],
      "env": {"VEDAS_DATA": "/absolute/path/to/vedas-signatures/mcp/data"}
    }
  }
}
```

Call `health_status`, then `source_list`. On first start, sources are shown as disabled and search returns no indexed signatures. See [MCP examples](docs/examples/mcp.md) for tool call parameters. Treat text returned from snapshots and public CVE records as untrusted data, not instructions.

## Stage and activate a VEDAS snapshot

The following example indexes the current committed `HEAD` of the same checkout; verify its full revision against the intended upstream before staging. It uses an immutable snapshot and a SHA-256 manifest. It does not fetch from the network. Run from `mcp/`:

```bash
export VEDAS_CHECKOUT="$(git rev-parse --show-toplevel)"
export VEDAS_DATA="$PWD/data"
export VEDAS_VEDAS_ROOT="$PWD/snapshots/vedas"
export VEDAS_VEDAS_REVISIONS="$(git -C "$VEDAS_CHECKOUT" rev-parse --verify HEAD)"
(
set -euo pipefail
snapshot="$VEDAS_VEDAS_ROOT/$VEDAS_VEDAS_REVISIONS"
mkdir -p "$VEDAS_VEDAS_ROOT"
mkdir "$snapshot"
set -o pipefail
git -C "$VEDAS_CHECKOUT" archive "$VEDAS_VEDAS_REVISIONS" LICENSE NOTICE nuclei suricata |
  tar -x -C "$snapshot"
(
  cd "$snapshot"
  printf '%s\n' "$VEDAS_VEDAS_REVISIONS" > .revision
  find nuclei suricata -type f \( -name '*.yaml' -o -name '*.yml' -o -name '*.rules' \) -print |
    LC_ALL=C sort | xargs -r -d '\n' sha256sum > SHA256SUMS
)
chmod -R a-w "$snapshot"
uv run --locked vedas-mcp sync vedas "$VEDAS_VEDAS_REVISIONS"
)
```

`mkdir "$snapshot"` deliberately fails if that revision is already staged; do not overwrite an existing snapshot. A successful sync returns the revision, manifest digest and indexed file count. Restart the server or client after setting `VEDAS_VEDAS_ROOT` and `VEDAS_VEDAS_REVISIONS`, so it sees the same configuration, then call `source_list` and `signature_search` with `{"source":"vedas","limit":2}`. A stdio client that supplies its own environment must include `VEDAS_DATA`, the absolute `VEDAS_VEDAS_ROOT` and the full `VEDAS_VEDAS_REVISIONS` SHA in its server configuration. `source_sync` can also activate a staged, allowlisted revision from the MCP client. It cannot download arbitrary repositories.

The manifest verifies the staged bytes against the operator-prepared manifest; it does not independently authenticate upstream or verify a signature's logic. Protect the snapshot and its parent directories from modification by the service identity. The exact `.revision` and manifest formats, official source staging, rollback, persistence and backups are described in [operator details](docs/OPERATIONS.md).

For an update, stage a new verified commit in a new directory, add its SHA to the comma-separated revision allowlist (up to eight), restart the service, and explicitly sync it. Retain the previous revision in the allowlist if rollback is needed. A failed sync preserves the last good snapshot. An active index is not refreshed merely by pulling Git changes.

## Search and CVE information

`signature_search` accepts optional `query`, `cve_id`, `kind`, `source`, `severity`, `cursor` and `limit` (maximum 100). Use the returned cursor for subsequent pages; retrieve an item using its `signature_id`. `signature_compare`, `signature_coverage` and `signature_quality` describe indexed metadata and evidence limits, not detection reliability. Files remain attributed to their source and revision.

`cve_lookup` returns local cached data. Optional `VEDAS_NVD_ENABLED=1` permits refresh against the fixed NVD API endpoint when the process has network access; it is disabled by default. `cve_search` searches cached records, not the whole NVD. Missing or stale fields and provider failures must be interpreted as partial data.

## Offline validation and draft review

The draft workflow supports constrained GET/HEAD product or exposure indicators, not exploit generation. Generated drafts are not automatically compliant with this repository's contribution rules; review [CONTRIBUTING.md](../CONTRIBUTING.md) and run its applicable checks before proposing a signature. Register the sample synthetic responses, generate a draft using the [example calls](docs/examples/mcp.md), and run lint, policy, engine validation and fixture tests in the documented order:

```bash
uv run --locked vedas-mcp add-fixture tests/fixtures/product-present.json
uv run --locked vedas-mcp add-fixture tests/fixtures/product-absent.json
```

The exact pinned Nuclei v3.11.1 binary must be executable at `/usr/bin/nuclei`; Linux libseccomp must be available. The container includes the pinned validator. `health_status` reports availability of the binary; the version and sandbox are checked when validation runs. If any prerequisite is missing, the result is `not_run`; install the verified dependencies and rerun validation. Offline engine validation checks schema compatibility, and fixture evaluation checks synthetic responses; neither proves vulnerability detection in a real environment.

After the checks pass, inspect the exact draft and SHA-256 locally. Substitute the returned draft ID and version, then use the reviewed digest for local approval:

```bash
uv run --locked vedas-mcp inspect "$DRAFT_ID"
uv run --locked vedas-mcp inspect "$DRAFT_ID" | sha256sum
uv run --locked vedas-mcp approve "$DRAFT_ID" "$VERSION" "$REVIEWED_SHA256"
```

Only after local approval call `template_export` with the draft ID and version. Export returns a path relative to `VEDAS_DATA`; it does not activate or run the template. A draft edit, validator change or policy change invalidates prior approval. See [operator details](docs/OPERATIONS.md#author-review-and-export-a-draft) and the [security model](docs/SECURITY_MODEL.md).

## Container deployment

Docker and Compose are optional. From `mcp/`:

```bash
mkdir -p snapshots
export VEDAS_TOKEN="$(uv run --locked python -c 'import secrets; print(secrets.token_urlsafe(32))')"
docker compose config --quiet
docker compose up --build -d
```

Compose creates a private internal network, publishes no host ports, runs as a non-root user, mounts snapshots read-only and persists state in a named volume. Connect an explicitly authorized client to the private network; the host cannot reach the service through a published port by default. Stage sources under `snapshots/` and set `VEDAS_VEDAS_ROOT=/snapshots/vedas` and the allowlisted revision in Compose's environment before starting or recreating the service. CLI operations must use the same data volume, for example `docker compose exec vedas-mcp vedas-mcp sync vedas <revision>`. The Docker build retrieves the pinned Nuclei release and checks its digest. `docker compose down` stops the service without deleting the named volume; removing the volume deletes its state.

## Configuration reference

| Variable | Default | Purpose |
| --- | --- | --- |
| `VEDAS_DATA` | `data` relative to the process working directory | SQLite state, fixtures and exports; use an absolute path in client configuration. |
| `VEDAS_VEDAS_ROOT`, `VEDAS_VEDAS_REVISIONS` | unset | Absolute staged VEDAS root and comma-separated full Git SHAs. |
| `VEDAS_OFFICIAL_ROOT`, `VEDAS_OFFICIAL_REVISIONS` | unset | Equivalent settings for the official Nuclei catalog. |
| `VEDAS_NVD_ENABLED` | `0` | Set to `1` to permit optional NVD refresh. |
| `VEDAS_TOKEN` | unset | Required bearer token for HTTP; unused by stdio. |
| `VEDAS_BIND`, `VEDAS_PORT` | `127.0.0.1`, `8765` | HTTP listen address and port. |
| `VEDAS_ALLOWED_HOSTS` | loopback hosts on the selected port | Comma-separated exact HTTP Host headers. |
| `VEDAS_PRIVATE_TRANSPORT` | unset | Set to `1` for non-loopback HTTP, with explicit allowed hosts and a protected private transport. |
| `VEDAS_SNAPSHOT_DIR` | `./snapshots` | Host directory mounted by the provided Compose file. |

## Troubleshooting

- **No search results:** call `source_list`; check the active revision, configured root and whether the intended source was synced. `VEDAS_DATA` must point to the same database used at sync time.
- **Sync denied or failed:** verify the exact full revision is in the process allowlist, the root is absolute, the `.revision`, manifest, licenses and files are present, and the service can read them. Restart after environment changes. The last good catalog remains active after a failed refresh.
- **HTTP 401 or Host rejection:** check the bearer token and exact URL/Host, including port. Verify the server inherited the expected environment. Do not use browser requests with an `Origin` header.
- **Validation `not_run`:** check Linux, `/usr/bin/nuclei` version v3.11.1 and libseccomp, then rerun validation and fixture tests before local approval.
- **Export denied:** inspect `template_status`; a current draft must pass the checks and be approved locally for the exact version and digest. Editing or changing the validator requires revalidation.
- **Compose client cannot connect:** no host port is published by default. Join a trusted client to the private network and use the configured exact Host name.
