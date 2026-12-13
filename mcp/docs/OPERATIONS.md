# Operator workflow

## Stage and activate a catalog

Start from a trusted local Git checkout of the chosen public repository, verify the full commit against upstream, and stage it under a new directory. The examples use GNU userland and Bash.

Set `VEDAS_CHECKOUT` to the absolute path of the VEDAS signatures Git checkout.
The revision below is an example; verify and substitute the revision you intend to index.

```sh
export VEDAS_VEDAS_ROOT="$PWD/snapshots/vedas"
export VEDAS_VEDAS_REVISIONS=3a39c1dc807a3330fb3f2748fe734d0527304bc1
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
```

Keep the service identity able to read the staged files and unable to modify the snapshot or its binding. Set `VEDAS_VEDAS_ROOT=/snapshots/vedas` and the same revision allowlist for Compose. Run local operations against the same SQLite state as the running service. With Compose, use `docker compose exec vedas-mcp vedas-mcp sync vedas <revision>`.

For the official catalog, use `VEDAS_OFFICIAL_ROOT`, `VEDAS_OFFICIAL_REVISIONS=79fb682760ab3d5b0e22afbb44709353cbebf023`, and the same steps with the `official` source. Archive `LICENSE.md cloud code dast dns file headless http javascript network ssl workflows` from the verified ProjectDiscovery checkout. Run `find` on those protocol and workflow directories with the YAML extensions only. The index reads bounded metadata and discards the source body. It keeps the SHA-256 for large documents even when the YAML exceeds the inspection budget.

Each `.revision` contains the SHA and newline. `SHA256SUMS` contains lowercase SHA-256, two spaces, and the exact relative path in bytewise sort order. There are no upstream downloads during sync. Preserve the original notices in each staged tree. Unknown paths, symlinks and checksum mismatches prevent activation. Verified files with malformed or unsupported YAML are indexed with an inspection status.

For updates, stage a new tree and add the new SHA to the comma-separated allowlist. Keep the prior SHA there to allow rollback. Restart the service after changing its environment. Sync the new revision explicitly and review `source_list`. To roll back, sync the prior approved revision. Removing a source or its revision from configuration suppresses that inventory in MCP after restarting. Prior index data stays in SQLite. Back up SQLite using its backup API or stop the service before taking a cold copy. Keep a copy of the staged manifest for reproducibility.

## Author, review and export a draft

1. Register the synthetic positive and negative response fixtures with the local CLI from the `mcp/` directory. Fixture files must be regular files of at most 16 KiB, with no symlinks in their paths.
   ```sh
   uv run --locked vedas-mcp add-fixture tests/fixtures/product-present.json
   uv run --locked vedas-mcp add-fixture tests/fixtures/product-absent.json
   ```
2. Generate a draft with the [example specification](examples/mcp.md). Call `template_lint`, `template_safety_audit`, `template_validate` and `template_test_fixture` in that order for the draft ID. Use `template_status` to see exact stage outcomes. Fixture tests are offline response evaluations. They do not execute the Nuclei engine against a target.
3. From the local operator account, inspect the bytes and digest. Compare the result against the intended response checks and the recorded tests. Use the version and SHA-256 you reviewed to approve.
   ```sh
   uv run --locked vedas-mcp inspect "$DRAFT_ID"
   uv run --locked vedas-mcp inspect "$DRAFT_ID" | sha256sum
   uv run --locked vedas-mcp approve "$DRAFT_ID" "$VERSION" "$REVIEWED_SHA256"
   ```
4. Call `template_export` with that draft and version. The returned artifact is relative to `VEDAS_DATA`. Edits, changes to the validation policy, and a changed or unavailable validator require fresh checks and approval. When the validator changes, `template_status` reports the draft as `policy_passed` and explains that engine validation is stale. A local operator can cancel a draft with `vedas-mcp cancel <draft-id>`. Exported copies already on disk remain historical artifacts and should be handled as such.

For Docker, run the same operator commands using `docker compose exec vedas-mcp vedas-mcp`. Send a synthetic fixture via a trusted read-only mount or stage it as a private local file in the persistent volume. Docker operator access is privileged and shares the service's data authority.

## Runtime controls

Supply `VEDAS_TOKEN` as a 43–256 character URL-safe value from a secret manager or generate it with `secrets.token_urlsafe(32)`. For non-loopback listeners set `VEDAS_PRIVATE_TRANSPORT=1` and comma-separated exact `VEDAS_ALLOWED_HOSTS`. Attach clients through an authenticated private network or TLS-terminating private reverse proxy with the expected Host header. The application listener is plain HTTP, and the Compose configuration keeps it inside the private network. All browser Origin headers are rejected.

`VEDAS_NVD_ENABLED=1` enables only the fixed NVD API lookup, with no inbound endpoint changes. The default Compose network is internal and disables this option. Use the MCP `health_status` tool for application readiness. Compose's health probe checks TCP liveness.
