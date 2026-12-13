import os
import subprocess
import sys
from pathlib import Path

FIXTURE = Path(__file__).parent / "fixtures" / "product-present.json"


def test_fixture_cli_accepts_regular_file_and_rejects_links_and_pipe(tmp_path):
    data = tmp_path / "data"
    fixture = tmp_path / "fixture.json"
    fixture.write_bytes(FIXTURE.read_bytes())
    linked_file = tmp_path / "link.json"
    linked_file.symlink_to(fixture)
    linked_dir = tmp_path / "directory-link"
    linked_dir.symlink_to(tmp_path, target_is_directory=True)
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    oversized = tmp_path / "oversized.json"
    oversized.write_bytes(b"x" * (16 * 1024 + 1))

    def register(path):
        return subprocess.run(
            [
                sys.executable,
                "-c",
                "from vedas_mcp.cli import main; main()",
                "add-fixture",
                str(path),
            ],
            env=os.environ | {"VEDAS_DATA": str(data)},
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )

    accepted = register(fixture)
    assert accepted.returncode == 0 and '"fixture_id": "product-present"' in accepted.stdout
    for rejected in (linked_file, linked_dir / fixture.name, pipe, oversized):
        result = register(rejected)
        assert result.returncode != 0 and "Invalid local configuration" in result.stderr
