#!/usr/bin/env bash
# Run from a trusted checkout. Reserve stdout for the client configuration.
set -euo pipefail
cd -- "$(dirname -- "$0")"
command -v uv >/dev/null || { echo 'Install uv first (see mcp/README.md).' >&2; exit 1; }
uv sync --locked --python 3.12 >&2
export VEDAS_DATA="$PWD/data/agent"
export VEDAS_VEDAS_ROOT="$PWD/snapshots/agent"
revision=$(git -C .. rev-parse --verify 'HEAD^{commit}')
export VEDAS_VEDAS_REVISIONS="$revision"
unset VEDAS_OFFICIAL_ROOT VEDAS_OFFICIAL_REVISIONS
snapshot="$VEDAS_VEDAS_ROOT/$revision"
echo "Preparing VEDAS catalog at $revision" >&2
mkdir -p "$VEDAS_VEDAS_ROOT"
if [[ ! -e "$snapshot" ]]; then
  stage=$(mktemp -d "$VEDAS_VEDAS_ROOT/.stage.XXXXXXXX")
  git -C .. archive "$revision" LICENSE NOTICE nuclei suricata | tar -x -C "$stage"
  (
    cd "$stage"
    printf '%s\n' "$revision" > .revision
    find nuclei suricata -type f \( -name '*.yaml' -o -name '*.yml' -o -name '*.rules' \) -print0 |
      LC_ALL=C sort -z | xargs -0 -r sha256sum > SHA256SUMS
  )
  chmod -R a-w "$stage"
  mv -T "$stage" "$snapshot"
fi
.venv/bin/vedas-mcp sync vedas "$revision" >&2
.venv/bin/python - <<'PY'
import json
import os
from pathlib import Path

keys = ("VEDAS_DATA", "VEDAS_VEDAS_ROOT", "VEDAS_VEDAS_REVISIONS")
server = {
    "command": str(Path.cwd() / ".venv/bin/vedas-mcp"),
    "args": ["stdio"],
    "env": {key: os.environ[key] for key in keys} | {"VEDAS_NVD_ENABLED": "0"},
}
print(json.dumps({"mcpServers": {"vedas-mcp": server}}, indent=2))
PY
