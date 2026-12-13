# VEDAS MCP service

An optional MCP server for searching pinned VEDAS and ProjectDiscovery signature metadata, looking up cached NVD CVE information, and preparing non-invasive Nuclei detection drafts for local review. It is an independent contribution; inclusion here does not imply endorsement by the upstream projects. It does not scan targets, execute signatures, or activate exported templates.

The service uses a local SQLite database and supports local stdio and authenticated Streamable HTTP. Its catalog starts empty: an operator stages and activates a specific Git revision. Updating a Git checkout does not update the active index. Signature metadata and synthetic fixture tests do not establish detection accuracy.

## Requirements

- Linux, Git, Python 3.12, and [uv](https://docs.astral.sh/uv/getting-started/installation/). The locked setup below can install Python 3.12 if uv is configured to do so.
- GNU `tar`, `find`, `sort`, `xargs`, and `sha256sum` for the snapshot example.
- A local MCP client that supports stdio or Streamable HTTP. No LLM subscription or ARTEX installation is required.
- For offline engine validation and draft approval: Linux libseccomp and Nuclei **v3.11.1 at `/usr/bin/nuclei`**. Without them catalog and draft tools still work, but validation is reported as `not_run` and export approval is unavailable. See the [manual](MANUAL.md#offline-validation-and-draft-review).

## Install and start

Run these commands from the root of a trusted VEDAS signatures checkout:

```bash
cd mcp
uv sync --locked --python 3.12
export VEDAS_DATA="$PWD/data"
```

Choose one transport:

**Local stdio:** configure your client to start `uv run --locked vedas-mcp stdio` with the `mcp/` directory as its working directory and `VEDAS_DATA` set to the absolute data directory. The client's local OS permissions protect this transport. For clients without a working-directory setting, use the absolute path to `mcp/.venv/bin/vedas-mcp` as the command and `stdio` as its argument; explicitly configure `VEDAS_DATA`.

**Authenticated HTTP:** run the following in the same shell. Store the generated token securely if you need to reconnect after restarting; a newly generated token invalidates the previous one.

```bash
export VEDAS_TOKEN="$(uv run --locked python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uv run --locked vedas-mcp http
```

Connect a Streamable HTTP client to `http://127.0.0.1:8765/mcp` using the header `Authorization: Bearer <token>`. The listener defaults to loopback and the token is required. Keep the token in your client's secret store. Press Ctrl+C to stop the foreground server. For private remote deployment, Docker, client examples, and token and host settings, see the [manual](MANUAL.md).

Call `health_status` to confirm the server is ready, then call `source_list` to inspect catalog status. On a new installation, no signatures are indexed until you [stage and activate a snapshot](MANUAL.md#stage-and-activate-a-vedas-snapshot).

## Tools

Successful calls return `{"ok": true, "result": {...}}`; errors return `{"ok": false, "error": {"code": "...", "message": "..."}}` and set the MCP error flag. Validation outcomes appear separately in `result.outcome`. Tool schemas are available via `tools/list`.

| Tool | Purpose |
| --- | --- |
| `health_status` | Report storage, search, validator and NVD readiness. |
| `source_list`, `source_sync` | Inspect sources or activate an operator-allowlisted staged revision. |
| `signature_search`, `signature_get` | Search bounded metadata pages and inspect one signature's provenance. |
| `signature_compare`, `signature_coverage`, `signature_quality` | Compare metadata, count inventory or explain evidence limitations. |
| `cve_lookup`, `cve_search` | Inspect cached NVD data or search cached records; optional refresh is disabled by default. |
| `template_generate`, `template_edit`, `template_explain` | Create, revise and explain a constrained detection draft. |
| `template_lint`, `template_safety_audit`, `template_validate` | Check draft metadata, safety policy and offline engine schema. |
| `template_test_fixture`, `template_status`, `template_export` | Test synthetic responses, inspect lifecycle status and export locally approved bytes. |

See the [complete operator manual](MANUAL.md), [example calls](docs/examples/mcp.md), [security model](docs/SECURITY_MODEL.md), and [compatibility evidence](docs/COMPATIBILITY.md). Human approval is a separate local CLI action; the MCP tools cannot approve their own drafts.

## Development checks

From `mcp/`:

```bash
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked mypy src
uv run --locked pytest -q
```

The `engine` test requires the pinned Linux Nuclei binary and sandbox dependencies; pytest reports a skip if unavailable. CI runs the other tests separately.

## License

The service's [MIT license](LICENSE) and [NOTICE](NOTICE) accompany its code. Staged source snapshots retain their respective licenses and notices.
