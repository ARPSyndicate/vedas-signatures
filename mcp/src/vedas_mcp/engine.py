import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from .engine_sandbox import ENGINE_BINARY, ENGINE_VERSION

VERSION_LINE = re.compile(rb"Nuclei Engine Version:\s*(v[0-9.]+)\b")
SUCCESS = b"All templates validated successfully"


def available() -> bool:
    path = Path(ENGINE_BINARY)
    return sys.platform == "linux" and path.is_file() and os.access(path, os.X_OK)


def fingerprint() -> str | None:
    if not available():
        return None
    try:
        with Path(ENGINE_BINARY).open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()
    except OSError:
        return None


def validate(content: bytes) -> dict[str, Any]:
    missing = {"outcome": "not_run", "engine": "nuclei", "required_version": ENGINE_VERSION}
    binary = fingerprint()
    if binary is None:
        return {**missing, "reason": "Pinned Linux Nuclei engine unavailable"}
    with TemporaryDirectory(prefix="vedas-validator-") as root:
        work = Path(root)
        (work / "draft.yaml").write_bytes(content)
        environment = {
            "HOME": root,
            "XDG_CONFIG_HOME": root,
            "XDG_CACHE_HOME": root,
            "TMPDIR": root,
            "PATH": "/usr/bin:/bin",
            "GOMAXPROCS": "2",
        }
        with (work / "engine.log").open("w+b") as log:

            def invoke(action: str) -> tuple[int, bytes]:
                log.seek(0)
                log.truncate()
                result = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        str(Path(__file__).with_name("engine_sandbox.py").absolute()),
                        action,
                    ],
                    cwd=work,
                    env=environment,
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    timeout=12,
                    check=False,
                )
                log.seek(0)
                return result.returncode, log.read(64 * 1024)

            try:
                result, output = invoke("version")
                version = VERSION_LINE.search(output)
                if result != 0 or version is None or version[1] != ENGINE_VERSION.encode():
                    return {
                        **missing,
                        "reason": "Engine version or sandbox prerequisite unavailable",
                    }
                result, output = invoke("validate")
            except subprocess.TimeoutExpired:
                return {**missing, "reason": "Engine validation timed out"}
            except OSError:
                return {**missing, "reason": "Engine could not be started"}
    if result == 125:
        return {**missing, "reason": "Network sandbox unavailable"}
    return {
        "outcome": "passed"
        if result == 0 and SUCCESS in output and binary == fingerprint()
        else "failed",
        "engine": "nuclei",
        "engine_version": ENGINE_VERSION,
        "engine_sha256": binary,
        "validation": "offline_schema",
    }
