"""Stage the pinned Nuclei binary from verified ProjectDiscovery release assets."""

import hashlib
import shutil
import sys
import urllib.request
from pathlib import Path
from tempfile import TemporaryFile
from zipfile import ZipFile

RELEASE = "3.11.1"
CHECKSUMS = {
    "amd64": "ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6",
    "arm64": "8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07",
}


def main(arch: str, output: Path) -> None:
    expected = CHECKSUMS[arch]
    url = (
        f"https://github.com/projectdiscovery/nuclei/releases/download/v{RELEASE}/"
        f"nuclei_{RELEASE}_linux_{arch}.zip"
    )
    output.mkdir(parents=True, exist_ok=True)
    with TemporaryFile() as downloaded:
        digest = hashlib.sha256()
        with urllib.request.urlopen(url, timeout=25) as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                if downloaded.tell() + len(chunk) > 128 * 1024 * 1024:
                    raise ValueError("release asset exceeds download limit")
                digest.update(chunk)
                downloaded.write(chunk)
        if digest.hexdigest() != expected:
            raise ValueError("release asset checksum mismatch")
        with ZipFile(downloaded) as archive:
            for source_name, local_name, limit in (
                ("nuclei", "nuclei", 256 * 1024 * 1024),
                ("LICENSE.md", "LICENSE.md", 128 * 1024),
            ):
                item = archive.getinfo(source_name)
                if item.file_size > limit:
                    raise ValueError("release asset entry exceeds size limit")
                with archive.open(item) as source, (output / local_name).open("xb") as target:
                    shutil.copyfileobj(source, target)
    (output / "nuclei").chmod(0o755)


if __name__ == "__main__":
    main(sys.argv[1], Path(sys.argv[2]))
