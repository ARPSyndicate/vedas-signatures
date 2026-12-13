import hashlib
import os
import re
import stat
from pathlib import Path
from typing import Any

import yaml
from yaml.events import AliasEvent
from yaml.nodes import MappingNode, Node

from .config import SOURCE_INFO, LocalSource, Source
from .errors import DomainError

MAX_BLOB = 256 * 1024
MAX_ARTIFACT = 16 * 1024 * 1024
MAX_MANIFEST = 16 * 1024 * 1024
MAX_ENTRIES = 60_000
MAX_SNAPSHOT_BYTES = 256 * 1024 * 1024
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,10}", re.IGNORECASE)
SAFE_PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]{0,127}")
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
PROTOCOLS = (
    "http",
    "dns",
    "file",
    "network",
    "tcp",
    "ssl",
    "headless",
    "code",
    "javascript",
    "websocket",
    "whois",
    "workflow",
    "workflows",
    "requests",
)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_file(root: Path, rel: str, maximum: int) -> bytes:
    """Open components relative to held descriptors, refusing all symlinks."""
    parts = rel.split("/")
    if not root.is_absolute() or any(part in {"", ".", ".."} for part in parts):
        raise ValueError("invalid relative path")
    current = os.open("/", DIR_FLAGS)
    try:
        for part in (*root.parts[1:], *parts[:-1]):
            if part == "..":
                raise ValueError("parent component in configured path")
            next_dir = os.open(part, DIR_FLAGS, dir_fd=current)
            os.close(current)
            current = next_dir
        fd = os.open(parts[-1], FILE_FLAGS, dir_fd=current)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
                raise ValueError("file type or size exceeds policy")
            result = stream.read(maximum + 1)
            if len(result) > maximum:
                raise ValueError("file exceeds policy")
            return result
    finally:
        os.close(current)


class MetadataLoader(yaml.SafeLoader):
    def __init__(self, stream: bytes) -> None:
        super().__init__(stream)
        self.depth = 0
        self.nodes = 0

    def compose_node(self, parent: Node | None, index: Any) -> Node | None:
        self.nodes += 1
        if self.depth >= 32 or self.nodes > 8192 or self.check_event(AliasEvent):
            raise yaml.YAMLError("YAML bounds exceeded or alias present")
        if getattr(self.peek_event(), "anchor", None) is not None:
            raise yaml.YAMLError("anchor present")
        self.depth += 1
        try:
            return super().compose_node(parent, index)
        finally:
            self.depth -= 1

    def construct_mapping(self, node: MappingNode, deep: bool = False) -> dict[Any, Any]:
        keys: set[str] = set()
        for key, _ in node.value:
            if key.tag != "tag:yaml.org,2002:str" or key.value in keys:
                raise yaml.YAMLError("unsupported or duplicate key")
            keys.add(key.value)
        return super().construct_mapping(node, deep)


def yaml_document(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_BLOB:
        raise yaml.YAMLError("YAML too large")
    data = yaml.load(raw, Loader=MetadataLoader)
    if not isinstance(data, dict):
        raise yaml.YAMLError("YAML root must be a mapping")
    return data


def label(value: Any, maximum: int = 160) -> str | None:
    if isinstance(value, str) and 0 < len(value) <= maximum and value.isprintable():
        return value
    return None


def inspect_metadata(path: str, kind: str, raw: bytes) -> dict[str, Any]:
    metadata: dict[str, Any] = {
        "validation": "digest_verified",
        "template_id": None,
        "title": None,
        "severity": None,
        "tags": [],
        "product": None,
        "protocols": [],
        "cves": [],
        "cve_association": None,
    }
    stem = Path(path).stem
    if CVE.fullmatch(stem):
        metadata.update(cves=[stem.upper()], cve_association="inferred_from_exact_filename")
    if kind == "suricata":
        return metadata
    if len(raw) > MAX_BLOB:
        metadata["validation"] = "yaml_size_exceeds_inspection"
        return metadata
    try:
        content = yaml_document(raw)
    except (yaml.YAMLError, ValueError, OverflowError, TypeError, RecursionError):
        metadata["validation"] = "malformed_yaml"
        return metadata
    info = content.get("info")
    if not isinstance(info, dict):
        info = {}
    template_id = label(content.get("id"), 128)
    classification = info.get("classification")
    explicit = classification.get("cve-id") if isinstance(classification, dict) else None
    identifiers = explicit if isinstance(explicit, list) else [explicit]
    claims = sorted(
        {
            part.upper()
            for item in identifiers
            if isinstance(item, str)
            for part in map(str.strip, item.split(","))
            if CVE.fullmatch(part)
        }
    )[:10]
    if claims:
        inferred = metadata["cves"]
        metadata.update(
            cves=claims,
            cve_association="source_classification",
            cve_conflict=bool(inferred and inferred[0] not in claims),
            filename_cve=inferred[0] if inferred else None,
        )
    severity = info.get("severity")
    known = {"info", "low", "medium", "high", "critical", "unknown"}
    tags = info.get("tags")
    if isinstance(tags, str):
        tags = tags.split(",")
    extra = info.get("metadata")
    metadata.update(
        validation="metadata_parsed" if template_id else "incomplete_metadata",
        template_id=template_id,
        title=label(info.get("name")),
        severity=severity if isinstance(severity, str) and severity in known else None,
        protocols=[protocol for protocol in PROTOCOLS if protocol in content],
        tags=[
            tag
            for value in tags[:16]
            if isinstance(value, str)
            if (tag := label(value.strip(), 40))
        ]
        if isinstance(tags, list)
        else [],
        product=label(extra.get("product"), 80) if isinstance(extra, dict) else None,
    )
    return metadata


def source_kind(source: Source, path: str) -> str:
    parts = path.split("/")
    if (
        len(path) > 300
        or not 2 <= len(parts) <= 16
        or any(not SAFE_PART.fullmatch(part) for part in parts)
    ):
        raise ValueError("invalid manifest path")
    if source == "vedas":
        if len(parts) != 3 or not re.fullmatch(r"[0-9]{4}", parts[1]):
            raise ValueError("invalid VEDAS year directory")
        if parts[0] == "suricata" and path.endswith(".rules"):
            return "suricata"
        allowed = parts[0] == "nuclei"
    else:
        allowed = parts[0] in {
            "http",
            "dns",
            "file",
            "network",
            "ssl",
            "headless",
            "code",
            "javascript",
            "cloud",
            "dast",
            "workflows",
        }
    if allowed and path.endswith((".yml", ".yaml")):
        return "nuclei"
    raise ValueError("unsupported signature path")


def stage(config: LocalSource, source: Source, revision: str) -> tuple[str, list[dict[str, Any]]]:
    root = config.root / revision
    try:
        if read_file(root, ".revision", 64) != (revision + "\n").encode():
            raise ValueError("revision marker mismatch")
        for notice in SOURCE_INFO[source][2]:
            if not read_file(root, notice, 128 * 1024):
                raise ValueError("license notice unavailable")
        manifest = read_file(root, "SHA256SUMS", MAX_MANIFEST)
        lines = manifest.decode("ascii").splitlines()
        if not 1 <= len(lines) <= MAX_ENTRIES:
            raise ValueError("invalid manifest count")
        records = []
        total_bytes = 0
        previous = ""
        for line in lines:
            checksum, sep, path = line.partition("  ")
            if not sep or not re.fullmatch("[0-9a-f]{64}", checksum) or path <= previous:
                raise ValueError("invalid or unordered manifest")
            previous = path
            kind = source_kind(source, path)
            raw = read_file(root, path, MAX_ARTIFACT)
            total_bytes += len(raw)
            if total_bytes > MAX_SNAPSHOT_BYTES:
                raise ValueError("snapshot size exceeds policy")
            if sha(raw) != checksum:
                raise DomainError("checksum_mismatch", "Snapshot checksum verification failed")
            identifier = sha(f"{source}\0{revision}\0{path}\0{checksum}".encode())
            records.append(
                {
                    "signature_id": identifier,
                    "source": source,
                    "revision": revision,
                    "path": path,
                    "sha256": checksum,
                    "kind": kind,
                    "license": SOURCE_INFO[source][1],
                    "upstream": SOURCE_INFO[source][0],
                    **inspect_metadata(path, kind, raw),
                }
            )
    except (UnicodeError, ValueError, OSError) as exc:
        raise DomainError(
            "snapshot_invalid", "Snapshot files, layout or manifest are invalid"
        ) from exc
    return sha(manifest), records
