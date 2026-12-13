import json
import os
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE snapshots(
 source TEXT NOT NULL, revision TEXT NOT NULL, manifest_digest TEXT NOT NULL,
 indexed_at TEXT NOT NULL, PRIMARY KEY(source, revision)
);
CREATE TABLE active(
 source TEXT PRIMARY KEY, revision TEXT NOT NULL,
 FOREIGN KEY(source, revision) REFERENCES snapshots(source, revision)
);
CREATE TABLE signatures(
 id TEXT PRIMARY KEY, source TEXT NOT NULL, revision TEXT NOT NULL, path TEXT NOT NULL,
 digest TEXT NOT NULL, kind TEXT NOT NULL, severity TEXT, search_text TEXT NOT NULL,
 metadata TEXT NOT NULL, UNIQUE(source, revision, path),
 FOREIGN KEY(source, revision) REFERENCES snapshots(source, revision)
);
CREATE TABLE signature_cves(
 signature_id TEXT NOT NULL REFERENCES signatures(id), cve TEXT NOT NULL,
 PRIMARY KEY(signature_id, cve)
);
CREATE INDEX signature_cves_lookup ON signature_cves(cve, signature_id);
CREATE TABLE cves(
 id TEXT PRIMARY KEY, fetched_at TEXT NOT NULL, result TEXT NOT NULL
);
CREATE TABLE drafts(id TEXT PRIMARY KEY, created_at TEXT NOT NULL, cancelled_at TEXT);
CREATE TABLE versions(
 draft_id TEXT NOT NULL REFERENCES drafts(id), version INTEGER NOT NULL,
 spec TEXT NOT NULL, content BLOB NOT NULL, digest TEXT NOT NULL, created_at TEXT NOT NULL,
 PRIMARY KEY(draft_id, version)
);
CREATE TABLE validations(
 id INTEGER PRIMARY KEY, draft_id TEXT NOT NULL, version INTEGER NOT NULL,
 policy TEXT NOT NULL, stage TEXT NOT NULL, outcome TEXT NOT NULL, details TEXT NOT NULL,
 recorded_at TEXT NOT NULL,
 FOREIGN KEY(draft_id, version) REFERENCES versions(draft_id, version)
);
CREATE INDEX validation_lookup ON validations(draft_id, version, policy, stage, id);
CREATE TABLE approvals(
 id INTEGER PRIMARY KEY, draft_id TEXT NOT NULL, version INTEGER NOT NULL,
 digest TEXT NOT NULL, policy TEXT NOT NULL, engine TEXT NOT NULL, fixtures TEXT NOT NULL,
 validations TEXT NOT NULL, operator TEXT NOT NULL, approved_at TEXT NOT NULL,
 FOREIGN KEY(draft_id, version) REFERENCES versions(draft_id, version)
);
CREATE TABLE fixtures(
 id TEXT PRIMARY KEY, digest TEXT NOT NULL, spec TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE findings(id TEXT PRIMARY KEY, summary TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE audit(
 id INTEGER PRIMARY KEY, event TEXT NOT NULL, actor TEXT NOT NULL,
 details TEXT NOT NULL, recorded_at TEXT NOT NULL
);
"""


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def dump(data: Any) -> str:
    return json.dumps(data, separators=(",", ":"), sort_keys=True, ensure_ascii=True)


class Database:
    def __init__(self, data: Path) -> None:
        data.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = data.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError(
                "Storage directory must be operator-owned and protected against other writers"
            )
        self.path = data / "vedas.sqlite3"
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError("Storage database must be a private operator-owned regular file")
        finally:
            os.close(fd)
        with self.connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("BEGIN IMMEDIATE")
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:
                for statement in SCHEMA.split(";"):
                    if statement.strip():
                        conn.execute(statement)
                try:
                    conn.execute(
                        "CREATE VIRTUAL TABLE signature_fts USING fts5(id UNINDEXED, search_text)"
                    )
                except sqlite3.OperationalError as exc:
                    if "no such module: fts5" not in str(exc):
                        raise
                conn.execute("PRAGMA user_version = 1")
            elif version != 1:
                raise RuntimeError("unsupported storage schema")
            self.fts = (
                conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'signature_fts'").fetchone()
                is not None
            )

    @contextmanager
    def connect(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=8)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            if write:
                conn.execute("BEGIN IMMEDIATE")
            with conn:
                yield conn
        finally:
            conn.close()


def audit(conn: sqlite3.Connection, event: str, actor: str, **details: Any) -> None:
    conn.execute(
        "INSERT INTO audit(event,actor,details,recorded_at) VALUES (?,?,?,?)",
        (event, actor, dump(details), now()),
    )
