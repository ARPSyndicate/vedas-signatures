import subprocess
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from vedas_mcp import engine, policy
from vedas_mcp.drafts import Drafts
from vedas_mcp.errors import DomainError
from vedas_mcp.policy import DetectionChanges, DetectionSpec, Fixture
from vedas_mcp.storage import Database

FIXTURES = Path(__file__).parent / "fixtures"
SPEC = {
    "title": "Synthetic Product Identification",
    "author": "fixture",
    "explanation": "Identify a synthetic product response.",
    "path": "/version",
    "literal": "Synthetic Product 1.2",
    "positive_fixtures": ["product-present"],
    "negative_fixtures": ["product-absent"],
}
FIXTURE_IDS = ["product-present", "product-absent"]


@pytest.mark.parametrize(
    "changes",
    [
        {"path": "/../hidden"},
        {"path": "https://example.invalid"},
        {"method": "POST"},
        {"method": "HEAD"},
        {"literal": "{{value}}"},
        {"literal": "https://example.invalid"},
        {"raw": ["ignored"]},
        {"expected_status": "200"},
        {"negative_fixtures": ["product-present"]},
        {"title": "## replacement"},
    ],
)
def test_spec_rejects_unsupported_data(changes):
    with pytest.raises(ValidationError):
        DetectionSpec.model_validate(SPEC | changes)


def prepare(drafts: Drafts):
    for fixture_id in FIXTURE_IDS:
        drafts.add_fixture(
            Fixture.model_validate_json((FIXTURES / f"{fixture_id}.json").read_bytes()), "os:test"
        )
    spec = DetectionSpec.model_validate(SPEC)
    start = drafts.generate(spec)
    draft_id = start["draft_id"]
    assert drafts.inspect(draft_id) == policy.render(spec)
    assert policy.safety(policy.render(spec) + b"\n", spec)["outcome"] == "denied"
    assert drafts.run("lint", draft_id)["outcome"] == "passed"
    assert drafts.run("policy", draft_id)["outcome"] == "passed"
    return start


def test_approval_lifecycle_rejects_stale_and_cancelled(tmp_path, monkeypatch):
    db = Database(tmp_path)
    drafts = Drafts(db)
    start = prepare(drafts)
    draft_id = start["draft_id"]
    digest = start["sha256"]
    raw = drafts.inspect(draft_id)
    monkeypatch.setattr(engine, "fingerprint", lambda: "7" * 64)
    monkeypatch.setattr(
        engine, "validate", lambda _: {"outcome": "passed", "engine_sha256": "7" * 64}
    )
    with pytest.raises(DomainError, match="checks"):
        drafts.approve(draft_id, 1, digest, "os:test")
    assert drafts.run("engine", draft_id)["outcome"] == "passed"
    with pytest.raises(DomainError, match="exactly"):
        drafts.run("fixtures", draft_id, ["product-present"])
    checks = drafts.run("fixtures", draft_id, FIXTURE_IDS)
    assert checks["outcome"] == "passed" and checks["has_matching_status_negative_fixture"]
    with pytest.raises(DomainError, match="approved"):
        drafts.export(draft_id, 1)
    with pytest.raises(DomainError, match="reviewed"):
        drafts.approve(draft_id, 1, "0" * 64, "os:test")
    assert drafts.approve(draft_id, 1, digest, "os:test")["lifecycle"] == "approved"
    export = drafts.export(draft_id, 1)
    assert (tmp_path / export["artifact"]).read_bytes() == raw
    assert drafts.export(draft_id, 1) == export
    monkeypatch.setattr(engine, "fingerprint", lambda: "8" * 64)
    stale = drafts.status(draft_id)
    assert stale["lifecycle"] == "policy_passed"
    assert stale["validation_note"] is not None
    with pytest.raises(DomainError, match="engine"):
        drafts.run("fixtures", draft_id, FIXTURE_IDS)
    with pytest.raises(DomainError, match="approved"):
        drafts.export(draft_id, 1)
    edited = drafts.edit(draft_id, 1, DetectionChanges(literal="Synthetic Product 1.3"))
    assert edited["version"] == 2
    with pytest.raises(DomainError, match="changed"):
        drafts.edit(draft_id, 1, DetectionChanges(title="Irrelevant draft"))
    assert drafts.status(draft_id)["lifecycle"] == "draft"
    with pytest.raises(DomainError, match="approved"):
        drafts.export(draft_id, 1)
    assert drafts.cancel(draft_id, "os:test")["lifecycle"] == "cancelled"


def test_engine_unavailable_timeout_and_fixtures(tmp_path, monkeypatch):
    drafts = Drafts(Database(tmp_path))
    draft_id = prepare(drafts)["draft_id"]
    monkeypatch.setattr(engine, "fingerprint", lambda: None)
    assert drafts.run("engine", draft_id)["outcome"] == "not_run"
    with pytest.raises(DomainError, match="first"):
        drafts.run("fixtures", draft_id, FIXTURE_IDS)
    monkeypatch.setattr(engine, "fingerprint", lambda: "a" * 64)

    def timeout(*args, **kwargs):
        raise engine.subprocess.TimeoutExpired("synthetic", 12)

    monkeypatch.setattr(engine.subprocess, "run", timeout)
    assert "timed out" in drafts.run("engine", draft_id)["reason"]
    wrong_status_negative = Fixture(fixture_id="product-absent", path="/version", status=404)
    positive = Fixture(
        fixture_id="product-present", path="/version", status=200, body="Synthetic Product 1.2"
    )
    result = policy.run_fixtures(
        DetectionSpec.model_validate(SPEC), [(positive, "a"), (wrong_status_negative, "b")]
    )
    assert result["outcome"] == "failed"
    assert not result["has_matching_status_negative_fixture"]


@pytest.mark.engine
def test_real_engine_and_export(tmp_path):
    drafts = Drafts(Database(tmp_path))
    start = prepare(drafts)
    draft_id = start["draft_id"]
    result = drafts.run("engine", draft_id)
    if result["outcome"] == "not_run":
        pytest.skip(result["reason"])
    assert result["outcome"] == "passed"
    assert result["engine_version"] == "v3.11.1"
    assert drafts.run("fixtures", draft_id, FIXTURE_IDS)["outcome"] == "passed"
    drafts.approve(draft_id, 1, start["sha256"], "os:test")
    artifact = tmp_path / drafts.export(draft_id, 1)["artifact"]
    assert artifact.read_bytes() == drafts.inspect(draft_id)
    assert policy.lint(artifact.read_bytes())["outcome"] == "passed"


@pytest.mark.engine
def test_validator_blocks_network_system_calls():
    program = (
        "import errno, socket, sys\n"
        "from vedas_mcp.engine_sandbox import deny_network\n"
        "try: deny_network()\n"
        "except OSError: sys.exit(125)\n"
        "try: socket.socket()\n"
        "except OSError as exc: sys.exit(73 if exc.errno == errno.EPERM else 74)\n"
    )
    result = subprocess.run([sys.executable, "-c", program], check=False, timeout=5)
    if result.returncode == 125:
        pytest.skip("libseccomp sandbox unavailable")
    assert result.returncode == 73
