from pathlib import Path

import pytest
import yaml

from vedas_mcp.catalog import Catalog, Filters
from vedas_mcp.config import LocalSource, Settings
from vedas_mcp.errors import DomainError
from vedas_mcp.snapshots import sha, yaml_document
from vedas_mcp.storage import Database

FIXTURE = (Path(__file__).parent / "fixtures" / "product.yaml").read_bytes()
PIN = "a" * 40
NEW = "b" * 40
NUCLEI = "nuclei/2099/CVE-2099-1000.yaml"
SURICATA = "suricata/2099/CVE-2099-1000.rules"


def stage(root: Path, revision: str, records: dict[str, bytes]) -> Path:
    snapshot = root / revision
    snapshot.mkdir(parents=True)
    for name in (".revision", "LICENSE", "NOTICE", "LICENSE.md"):
        (snapshot / name).write_text(revision + "\n" if name == ".revision" else "Fixture notice\n")
    lines = []
    for path, raw in sorted(records.items()):
        file = snapshot / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(raw)
        lines.append(f"{sha(raw)}  {path}\n")
    (snapshot / "SHA256SUMS").write_text("".join(lines))
    return snapshot


def test_atomic_sources_reopen_and_pagination(tmp_path):
    vedas, official = tmp_path / "vedas", tmp_path / "official"
    stage(vedas, PIN, {NUCLEI: FIXTURE, SURICATA: b"# synthetic offline inventory\n"})
    stage(official, PIN, {"http/cves/2099/synthetic.yaml": FIXTURE})
    bad = stage(vedas, NEW, {NUCLEI: FIXTURE})
    settings = Settings(
        tmp_path / "data",
        {
            "vedas": LocalSource(vedas, frozenset({PIN, NEW})),
            "official": LocalSource(official, frozenset({PIN})),
        },
    )
    db = Database(settings.data)
    catalog = Catalog(db, settings)
    assert catalog.source_list()["sources"][0]["status"] == "awaiting_sync"
    catalog.source_sync("vedas", PIN)
    catalog.source_sync("official", PIN)
    catalog = Catalog(Database(settings.data), settings)

    filters = Filters(query="synthetic product", cve_id="cve-2099-1000", kind="nuclei")
    page = catalog.search(filters, None, 1)
    left = page["items"][0]
    right = catalog.search(filters, page["next_cursor"], 1)["items"][0]
    comparison = catalog.compare(left["signature_id"], right["signature_id"])
    assert comparison["same_bytes"] and comparison["same_template_id"]
    assert left["signature_id"] != right["signature_id"]
    assert catalog.coverage(Filters())["cves"] == {"both": 1, "nuclei_only": 0, "suricata_only": 0}
    assert (
        catalog.quality(right["signature_id"])["dimensions"]["fixture_evidence"] == "none_recorded"
    )
    with pytest.raises(DomainError, match="Cursor"):
        catalog.search(Filters(source="vedas"), page["next_cursor"], 1)

    (bad / NUCLEI).write_bytes(b"changed")
    with pytest.raises(DomainError, match="checksum"):
        catalog.source_sync("vedas", NEW)
    assert catalog.source_list()["sources"][0]["snapshot"]["revision"] == PIN
    (bad / NUCLEI).unlink()
    (bad / NUCLEI).symlink_to(vedas / PIN / NUCLEI)
    with pytest.raises(DomainError, match="invalid"):
        catalog.source_sync("vedas", NEW)
    with pytest.raises(DomainError, match="authorization"):
        catalog.source_sync("vedas", "f" * 40)

    restricted = Catalog(
        db, Settings(settings.data, {"vedas": LocalSource(vedas, frozenset({NEW}))})
    )
    assert restricted.search(Filters(), None, 10)["items"] == []
    assert restricted.source_list()["sources"][0]["snapshot"] is None


@pytest.mark.parametrize(
    "raw",
    [
        b"id: x\nid: y\n",
        b"a: &a [1]\nb: *a\n",
        b"a: " + b"[" * 65 + b"x" + b"]" * 65,
        b"a: !!python/object:example {}",
        b"a: 1\n---\nb: 2\n",
        b"a: " + b"x" * 262145,
    ],
)
def test_unsafe_or_invalid_yaml(raw):
    with pytest.raises(yaml.YAMLError):
        yaml_document(raw)


def test_fts_fallback_and_provenance(tmp_path):
    vedas = tmp_path / "vedas"
    stage(vedas, PIN, {NUCLEI: FIXTURE.replace(b"CVE-2099-1000", b"CVE-2099-2000")})
    settings = Settings(tmp_path / "db", {"vedas": LocalSource(vedas, frozenset({PIN}))})
    db = Database(settings.data)
    db.fts = False
    catalog = Catalog(db, settings)
    catalog.source_sync("vedas", PIN)
    [item] = catalog.search(Filters(query="synthetic"), None, 2)["items"]
    assert item["cve_conflict"]
    assert item["cves"] == ["CVE-2099-2000"]
    assert item["filename_cve"] == "CVE-2099-1000"
    assert item["cve_association"] == "source_classification"
    assert catalog.search(Filters(query="invented"), None, 2)["items"] == []
