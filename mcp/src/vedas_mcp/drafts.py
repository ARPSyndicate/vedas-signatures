import json
import os
import sqlite3
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any
from uuid import uuid4

from pydantic import VERSION, ValidationError
from yaml import __version__ as YAML_VERSION

from . import __version__, engine, policy
from .errors import DomainError
from .policy import DetectionChanges, DetectionSpec, Fixture
from .snapshots import read_file, sha
from .storage import Database, audit, dump, now

STAGES = ("lint", "policy", "engine", "fixtures")
LIFECYCLE = ("draft", "lint_passed", "policy_passed", "engine_validated", "fixture_tested")
POLICY = sha(
    f"pydantic={VERSION};pyyaml={YAML_VERSION}".encode()
    + b"".join(
        Path(__file__).with_name(name).read_bytes()
        for name in (
            "policy.py",
            "snapshots.py",
            "config.py",
            "engine.py",
            "engine_sandbox.py",
            "drafts.py",
        )
    )
)


class Drafts:
    def __init__(self, db: Database) -> None:
        self.db = db

    def generate(self, spec: DetectionSpec) -> dict[str, Any]:
        identifier = uuid4().hex
        with self.db.connect(write=True) as conn:
            conn.execute("INSERT INTO drafts(id,created_at) VALUES (?,?)", (identifier, now()))
            return self._insert_version(conn, identifier, 1, spec)

    def edit(
        self, draft_id: str, expected_version: int, changes: DetectionChanges
    ) -> dict[str, Any]:
        with self.db.connect(write=True) as conn:
            row = self._current(conn, draft_id)
            if row["version"] != expected_version:
                raise DomainError("version_conflict", "Draft version changed")
            delta = changes.model_dump(exclude_unset=True)
            if not delta or row["version"] >= 1000:
                raise DomainError("invalid_edit", "Edit requires changes and an available version")
            try:
                merged = DetectionSpec.model_validate(json.loads(row["spec"]) | delta)
            except ValidationError:
                raise DomainError(
                    "invalid_edit", "Merged changes violate the detection specification"
                ) from None
            return self._insert_version(conn, draft_id, expected_version + 1, merged)

    @staticmethod
    def _insert_version(
        conn: sqlite3.Connection,
        draft_id: str,
        version: int,
        spec: DetectionSpec,
    ) -> dict[str, Any]:
        raw = policy.render(spec)
        digest = sha(raw)
        conn.execute(
            "INSERT INTO versions VALUES (?,?,?,?,?,?)",
            (draft_id, version, dump(spec.model_dump()), raw, digest, now()),
        )
        return {"draft_id": draft_id, "version": version, "sha256": digest, "lifecycle": "draft"}

    @staticmethod
    def _current(
        conn: sqlite3.Connection, draft_id: str, *, allow_cancelled: bool = False
    ) -> sqlite3.Row:
        row = conn.execute(
            """SELECT v.*,d.cancelled_at FROM versions v JOIN drafts d ON d.id=v.draft_id
               WHERE v.draft_id=? ORDER BY version DESC LIMIT 1""",
            (draft_id,),
        ).fetchone()
        if row is None:
            raise DomainError("not_found", "Draft does not exist")
        if row["cancelled_at"] is not None and not allow_cancelled:
            raise DomainError("cancelled", "Draft has been cancelled")
        return row

    @staticmethod
    def _known_validations(conn: sqlite3.Connection, row: sqlite3.Row) -> dict[str, sqlite3.Row]:
        return {
            item["stage"]: item
            for item in conn.execute(
                """SELECT * FROM validations WHERE draft_id=? AND version=? AND policy=?
               AND id IN (SELECT max(id) FROM validations WHERE draft_id=? AND version=? AND policy=?
                          GROUP BY stage) ORDER BY id""",
                (row["draft_id"], row["version"], POLICY, row["draft_id"], row["version"], POLICY),
            )
        }

    @staticmethod
    def _passed(records: dict[str, sqlite3.Row]) -> list[int]:
        ids: list[int] = []
        for stage in STAGES:
            run = records.get(stage)
            if run is None or run["outcome"] != "passed" or (ids and run["id"] <= ids[-1]):
                break
            if stage == "engine":
                current_engine = engine.fingerprint()
                if current_engine is None or (
                    json.loads(run["details"]).get("engine_sha256") != current_engine
                ):
                    break
            ids.append(run["id"])
        return ids

    def explain(self, draft_id: str) -> dict[str, Any]:
        with self.db.connect() as conn:
            row = self._current(conn, draft_id)
        return {
            "draft_id": draft_id,
            "version": row["version"],
            "sha256": row["digest"],
            "spec": json.loads(row["spec"]),
            "interpretation": "Potential exposure or product identification",
            "limitation": "Response matching alone cannot confirm a vulnerability.",
        }

    def inspect(self, draft_id: str) -> bytes:
        with self.db.connect() as conn:
            row = self._current(conn, draft_id)
        return bytes(row["content"])

    def run(self, stage: str, draft_id: str, selection: list[str] | None = None) -> dict[str, Any]:
        index = STAGES.index(stage)
        with self.db.connect() as conn:
            conn.execute("BEGIN")
            row = self._current(conn, draft_id)
            prior = self._passed(self._known_validations(conn, row))[:index]
            if len(prior) < index:
                raise DomainError(
                    "prerequisite_required", f"Complete the {STAGES[index - 1]} stage first"
                )
            spec = DetectionSpec.model_validate_json(row["spec"])
            content = bytes(row["content"])
            fixtures = self._fixtures(conn, spec, selection or []) if stage == "fixtures" else []
        if stage == "lint":
            details = policy.lint(content)
        elif stage == "policy":
            details = policy.safety(content, spec)
        elif stage == "engine":
            if policy.safety(content, spec)["outcome"] != "passed":
                raise DomainError("policy_denied", "Artifact failed the safety policy")
            details = engine.validate(content)
        else:
            details = policy.run_fixtures(spec, fixtures)
        details["validator_policy_sha256"] = POLICY
        details["tool_version"] = __version__
        if stage == "lint":
            details["yaml_library_version"] = YAML_VERSION
        with self.db.connect(write=True) as conn:
            current = self._current(conn, draft_id)
            fresh = self._passed(self._known_validations(conn, current))[:index]
            if (row["version"], prior) != (current["version"], fresh):
                raise DomainError(
                    "version_conflict", "Draft or prerequisite changed during validation"
                )
            conn.execute(
                """INSERT INTO validations(draft_id,version,policy,stage,outcome,details,recorded_at)
                   VALUES (?,?,?,?,?,?,?)""",
                (draft_id, row["version"], POLICY, stage, details["outcome"], dump(details), now()),
            )
        return {"draft_id": draft_id, "version": row["version"], "stage": stage, **details}

    @staticmethod
    def _fixtures(
        conn: sqlite3.Connection,
        spec: DetectionSpec,
        selection: list[str],
    ) -> list[tuple[Fixture, str]]:
        expected = spec.positive_fixtures + spec.negative_fixtures
        if sorted(selection) != sorted(expected):
            raise DomainError(
                "fixture_selection",
                "Use exactly the positive and negative fixture IDs in the specification",
            )
        result = []
        for fixture_id in sorted(selection):
            row = conn.execute("SELECT * FROM fixtures WHERE id=?", (fixture_id,)).fetchone()
            if row is None:
                raise DomainError(
                    "fixture_missing", "A synthetic fixture has not been registered locally"
                )
            result.append((Fixture.model_validate_json(row["spec"]), row["digest"]))
        return result

    def add_fixture(self, fixture: Fixture, operator: str) -> dict[str, Any]:
        content = dump(fixture.model_dump())
        digest = sha(content.encode())
        with self.db.connect(write=True) as conn:
            old = conn.execute(
                "SELECT digest FROM fixtures WHERE id=?", (fixture.fixture_id,)
            ).fetchone()
            if old and old["digest"] != digest:
                raise DomainError("fixture_conflict", "Register changed fixtures with a new ID")
            if not old:
                conn.execute(
                    "INSERT INTO fixtures VALUES (?,?,?,?)",
                    (fixture.fixture_id, digest, content, now()),
                )
                audit(
                    conn, "fixture_registered", operator, fixture=fixture.fixture_id, digest=digest
                )
        return {"fixture_id": fixture.fixture_id, "sha256": digest}

    @staticmethod
    def _approval(
        conn: sqlite3.Connection,
        row: sqlite3.Row,
        ids: list[int],
        engine_digest: str | None,
    ) -> sqlite3.Row | None:
        if len(ids) != len(STAGES) or engine_digest is None:
            return None
        return conn.execute(
            """SELECT * FROM approvals WHERE draft_id=? AND version=? AND digest=?
               AND policy=? AND engine=? AND validations=? ORDER BY id DESC LIMIT 1""",
            (row["draft_id"], row["version"], row["digest"], POLICY, engine_digest, dump(ids)),
        ).fetchone()

    def status(self, draft_id: str) -> dict[str, Any]:
        with self.db.connect() as conn:
            conn.execute("BEGIN")
            row = self._current(conn, draft_id, allow_cancelled=True)
            records = self._known_validations(conn, row)
            ids = self._passed(records)
            binary = engine.fingerprint() if records.get("engine") else None
            approval = self._approval(conn, row, ids, binary)
        lifecycle = LIFECYCLE[len(ids)]
        if row["cancelled_at"]:
            lifecycle = "cancelled"
        elif approval is not None:
            lifecycle = "approved"
        return {
            "draft_id": draft_id,
            "version": row["version"],
            "sha256": row["digest"],
            "created_at": row["created_at"],
            "lifecycle": lifecycle,
            "policy_sha256": POLICY,
            "validation_note": (
                "Engine validation is stale or the validator is unavailable; revalidate the draft."
                if records.get("engine") is not None
                and records["engine"]["outcome"] == "passed"
                and (
                    binary is None
                    or json.loads(records["engine"]["details"]).get("engine_sha256") != binary
                )
                else None
            ),
            "approval": (
                {"operator": approval["operator"], "approved_at": approval["approved_at"]}
                if lifecycle == "approved" and approval
                else None
            ),
            "validations": {
                stage: {"recorded_at": item["recorded_at"], **json.loads(item["details"])}
                for stage, item in records.items()
            },
        }

    def approve(self, draft_id: str, version: int, digest: str, operator: str) -> dict[str, Any]:
        binary = engine.fingerprint()
        with self.db.connect(write=True) as conn:
            row = self._current(conn, draft_id)
            if (row["version"], row["digest"], sha(row["content"])) != (version, digest, digest):
                raise DomainError(
                    "version_conflict", "Approval requires the current reviewed version and SHA-256"
                )
            records = self._known_validations(conn, row)
            ids = self._passed(records)
            if (
                len(ids) != len(STAGES)
                or binary is None
                or json.loads(records["engine"]["details"]).get("engine_sha256") != binary
            ):
                raise DomainError(
                    "approval_denied", "Current policy, engine and fixture checks are required"
                )
            previous = self._approval(conn, row, ids, binary)
            if previous is None:
                fixture_hashes = [
                    [value["fixture_id"], value["sha256"]]
                    for value in json.loads(records["fixtures"]["details"])["fixtures"]
                ]
                conn.execute(
                    """INSERT INTO approvals(draft_id,version,digest,policy,engine,fixtures,validations,operator,approved_at)
                       VALUES (?,?,?,?,?,?,?,?,?)""",
                    (
                        draft_id,
                        version,
                        digest,
                        POLICY,
                        binary,
                        dump(fixture_hashes),
                        dump(ids),
                        operator,
                        now(),
                    ),
                )
                audit(
                    conn, "draft_approved", operator, draft=draft_id, version=version, digest=digest
                )
        return self.status(draft_id)

    def cancel(self, draft_id: str, operator: str) -> dict[str, Any]:
        with self.db.connect(write=True) as conn:
            self._current(conn, draft_id)
            conn.execute("UPDATE drafts SET cancelled_at=? WHERE id=?", (now(), draft_id))
            audit(conn, "draft_cancelled", operator, draft=draft_id)
        return self.status(draft_id)

    def export(self, draft_id: str, version: int) -> dict[str, Any]:
        binary = engine.fingerprint()
        with self.db.connect(write=True) as conn:
            row = self._current(conn, draft_id)
            ids = self._passed(self._known_validations(conn, row))
            approval = self._approval(conn, row, ids, binary)
            content = bytes(row["content"])
            digest = sha(content)
            if row["version"] != version or approval is None or digest != approval["digest"]:
                raise DomainError(
                    "export_denied", "Export requires the current exact approved version"
                )
            root = self.db.path.parent / "exports"
            name = f"{draft_id}.{version}.{digest}.yaml"
            root.mkdir(mode=0o700, exist_ok=True)
            if root.is_symlink() or not root.is_dir():
                raise DomainError("export_unavailable", "Local artifact directory is unavailable")
            self._publish(root, name, content)
            audit(
                conn, "draft_exported", "mcp-client", draft=draft_id, version=version, digest=digest
            )
        return {
            "draft_id": draft_id,
            "version": version,
            "sha256": digest,
            "artifact": f"exports/{name}",
        }

    @staticmethod
    def _publish(root: Path, name: str, content: bytes) -> None:
        with NamedTemporaryFile(dir=root, prefix=".export-") as stream:
            stream.write(content)
            stream.flush()
            os.fchmod(stream.fileno(), 0o400)
            os.fsync(stream.fileno())
            try:
                os.link(stream.name, root / name)
            except FileExistsError:
                try:
                    if read_file(root, name, len(content)) == content:
                        return
                except (OSError, ValueError):
                    pass
                raise DomainError(
                    "export_conflict", "Existing artifact does not match the approved bytes"
                ) from None
