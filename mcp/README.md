# VEDAS MCP service

Use an AI agent to search Suricata and Nuclei metadata, compare coverage and review detection drafts offline. The server exposes 19 Model Context Protocol (MCP) tools. It runs locally without an LLM subscription, Docker or ARTEX. It never scans targets.

[Operator manual](MANUAL.md) · [Example calls](docs/examples/mcp.md) · [Security model](docs/SECURITY_MODEL.md)

## Connect a local AI agent

Use Linux with Bash, Git, GNU tar, findutils, coreutils and [uv](https://docs.astral.sh/uv/getting-started/installation/). Allow network access for the initial Python 3.12 and dependency install. You can search the catalog without installing Nuclei.

1. From the root of a trusted checkout, review the commit and run the [setup script](setup-agent.sh).

   ```bash
   git log -1 --oneline
   bash mcp/setup-agent.sh
   ```

2. Wait for the indexed count and JSON settings. Merge the printed `vedas-mcp` entry into your client's `mcpServers` object. If your client has a form, choose **stdio** and copy the command, arguments and all environment variables. Keep existing servers. The script leaves client settings untouched.
3. Restart the client and enable `vedas-mcp`. The client launches the server automatically. Try this prompt.

   > Use vedas-mcp to call health_status and source_list. Report the active VEDAS revision and file count. Search for two VEDAS entries and show their paths.

Expect ready storage, an active VEDAS source and two paths. If search is empty, check that the client received all the printed environment variables. See [troubleshooting](MANUAL.md#troubleshooting).

The script installs locked dependencies in `mcp/.venv`, stages committed signatures under `mcp/snapshots/agent` and indexes them in `mcp/data/agent`. It uses a separate database from the manual setup. Rerun after changing revisions and replace the client entry with the new output. Existing snapshots are rechecked on sync. Git pulls alone do not refresh the catalog.

## Instructions to give an AI coding agent

> From the trusted repository root, run bash mcp/setup-agent.sh. Stop if installation or sync fails. Merge the generated settings into my local MCP client, preserving other entries. If you cannot access the client, show me the generated settings. After reconnection, check that 19 tools are listed, storage is ready and the active VEDAS revision matches the indexed commit. Report any step you could not verify.

## Other installation options

See the [manual setup](MANUAL.md#install-and-choose-a-transport) for an empty database, authenticated HTTP or custom storage, and [Docker Compose](MANUAL.md#container-deployment) for private deployment. Optional draft validation requires Linux libseccomp and Nuclei v3.11.1 at `/usr/bin/nuclei`. [Review and approval](MANUAL.md#offline-validation-and-draft-review) are separate from catalog search.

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

The `engine` tests cover the pinned Linux Nuclei binary and sandbox dependencies; pytest reports a skip if unavailable. CI runs the other tests separately.

## License

The service's [MIT license](LICENSE) and [NOTICE](NOTICE) accompany its code. Staged source snapshots retain their respective licenses and notices.
