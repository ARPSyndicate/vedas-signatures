import json
import re
import sqlite3
from typing import Any

from pydantic import BaseModel, ConfigDict

from .config import CVEID, SOURCE_INFO, Kind, Query, Settings, Severity, Source
from .errors import DomainError
from .snapshots import sha, stage
from .storage import Database, audit, dump, now


class Filters(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: Query | None = None
    cve_id: CVEID | None = None
    kind: Kind | None = None
    source: Source | None = None
    severity: Severity | None = None


def page_offset(cursor: str | None, scope: Any) -> tuple[str, int]:
    prefix = sha(dump(scope).encode())[:24]
    if cursor is None:
        return prefix, 0
    token, _, offset = cursor.partition(".")
    if token != prefix or not offset.isdigit() or int(offset) > 250_000:
        raise DomainError("invalid_cursor", "Cursor cannot be used with this query and snapshot")
    return prefix, int(offset)


class Catalog:
    def __init__(self, db: Database, settings: Settings) -> None:
        self.db, self.settings = db, settings

    def source_list(self) -> dict[str, Any]:
        with self.db.connect() as conn:
            rows = conn.execute(
                """SELECT a.source, a.revision, s.indexed_at, s.manifest_digest,
                         (SELECT count(*) FROM signatures t
                          WHERE t.source=a.source AND t.revision=a.revision) AS count
                   FROM active a JOIN snapshots s USING (source,revision)"""
            )
            active = {row["source"]: dict(row) for row in rows}
        items = []
        for name, (url, license_name, _) in SOURCE_INFO.items():
            configured = name in self.settings.sources
            snapshot = active.get(name)
            if snapshot and (
                not configured or snapshot["revision"] not in self.settings.sources[name].revisions
            ):
                snapshot = None
            items.append(
                {
                    "source": name,
                    "upstream": url,
                    "license": license_name,
                    "status": ("active" if snapshot else "awaiting_sync")
                    if configured
                    else "disabled",
                    "snapshot": snapshot,
                    "upstream_freshness": "not_checked",
                }
            )
        return {"sources": items}

    def source_sync(
        self, source: Source, revision: str, *, actor: str = "mcp-client"
    ) -> dict[str, Any]:
        try:
            selected = self.settings.sources.get(source)
            if selected is None or revision not in selected.revisions:
                raise DomainError(
                    "sync_denied", "Source and revision require local operator authorization"
                )
            manifest, records = stage(selected, source, revision)
            with self.db.connect(write=True) as conn:
                old = conn.execute(
                    "SELECT manifest_digest FROM snapshots WHERE source=? AND revision=?",
                    (source, revision),
                ).fetchone()
                if old is not None and old["manifest_digest"] != manifest:
                    raise DomainError(
                        "snapshot_changed", "Manifest changed for an indexed revision"
                    )
                if old is None:
                    self._insert_snapshot(conn, source, revision, manifest, records)
                conn.execute(
                    """INSERT INTO active(source,revision) VALUES(?,?)
                       ON CONFLICT(source) DO UPDATE SET revision=excluded.revision""",
                    (source, revision),
                )
                audit(
                    conn,
                    "snapshot_activated",
                    actor,
                    source=source,
                    revision=revision,
                    manifest=manifest,
                )
        except DomainError as exc:
            with self.db.connect(write=True) as conn:
                audit(
                    conn,
                    "source_sync_failed",
                    actor,
                    source=source,
                    revision=revision,
                    reason=exc.code,
                )
            raise
        return {
            "source": source,
            "revision": revision,
            "manifest_sha256": manifest,
            "count": len(records),
        }

    def _insert_snapshot(
        self,
        conn: sqlite3.Connection,
        source: Source,
        revision: str,
        manifest: str,
        records: list[dict[str, Any]],
    ) -> None:
        conn.execute("INSERT INTO snapshots VALUES (?,?,?,?)", (source, revision, manifest, now()))
        for record in records:
            identifier = record["signature_id"]
            search_text = " ".join(
                str(value)
                for value in (
                    record["path"],
                    record["title"],
                    record["template_id"],
                    record["product"],
                    *record["tags"],
                    *record["cves"],
                )
                if value
            )
            conn.execute(
                "INSERT INTO signatures VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    identifier,
                    source,
                    revision,
                    record["path"],
                    record["sha256"],
                    record["kind"],
                    record["severity"],
                    search_text,
                    dump(record),
                ),
            )
            conn.executemany(
                "INSERT INTO signature_cves VALUES (?,?)",
                ((identifier, cve) for cve in record["cves"]),
            )
            if self.db.fts:
                conn.execute("INSERT INTO signature_fts VALUES (?,?)", (identifier, search_text))

    def _filter(self, filters: Filters) -> tuple[str, list[str]]:
        approved = [
            (source, pin)
            for source, config in sorted(self.settings.sources.items())
            for pin in sorted(config.revisions)
        ]
        where = (
            ["(" + " OR ".join("t.source=? AND t.revision=?" for _ in approved) + ")"]
            if approved
            else ["0"]
        )
        args = [value for pair in approved for value in pair]
        for column in ("kind", "source", "severity"):
            value = getattr(filters, column)
            if value is not None:
                where.append(f"t.{column}=?")
                args.append(value)
        if filters.cve_id:
            where.append(
                "EXISTS (SELECT 1 FROM signature_cves c WHERE c.signature_id=t.id AND c.cve=?)"
            )
            args.append(filters.cve_id)
        if filters.query:
            terms = re.findall(r"[^\W_]+", filters.query.lower(), flags=re.UNICODE)[:16]
            if not terms:
                raise DomainError("invalid_query", "Query requires at least one letter or digit")
            if self.db.fts:
                where.append("t.id IN (SELECT id FROM signature_fts WHERE signature_fts MATCH ?)")
                args.append(" AND ".join('"' + term + '"' for term in terms))
            else:
                where.extend("instr(lower(t.search_text),?) > 0" for _ in terms)
                args.extend(terms)
        return " FROM signatures t JOIN active a USING(source,revision) WHERE " + " AND ".join(
            where
        ), args

    def search(self, filters: Filters, cursor: str | None, limit: int) -> dict[str, Any]:
        clause, args = self._filter(filters)
        with self.db.connect() as conn:
            conn.execute("BEGIN")
            pins = [tuple(row) for row in conn.execute("SELECT * FROM active ORDER BY source")]
            token, offset = page_offset(
                cursor,
                [
                    filters.model_dump(),
                    pins,
                    sorted(
                        (source, sorted(config.revisions))
                        for source, config in self.settings.sources.items()
                    ),
                ],
            )
            rows = conn.execute(
                "SELECT t.metadata" + clause + " ORDER BY t.source,t.path,t.id LIMIT ? OFFSET ?",
                (*args, limit + 1, offset),
            ).fetchall()
        return {
            "items": [json.loads(row[0]) for row in rows[:limit]],
            "next_cursor": f"{token}.{offset + limit}" if len(rows) > limit else None,
        }

    def get(self, signature_id: str) -> dict[str, Any]:
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT metadata,source,revision FROM signatures WHERE id=?", (signature_id,)
            ).fetchone()
        if (
            row is None
            or row["source"] not in self.settings.sources
            or row["revision"] not in self.settings.sources[row["source"]].revisions
        ):
            raise DomainError("not_found", "Signature does not exist in a configured source")
        return json.loads(row["metadata"])

    def compare(self, left_id: str, right_id: str) -> dict[str, Any]:
        left, right = self.get(left_id), self.get(right_id)
        return {
            "left": left_id,
            "right": right_id,
            "same_bytes": left["sha256"] == right["sha256"],
            "same_template_id": bool(
                left["template_id"] and left["template_id"] == right["template_id"]
            ),
            "differences": {
                key: [left.get(key), right.get(key)]
                for key in (
                    "source",
                    "revision",
                    "kind",
                    "template_id",
                    "title",
                    "severity",
                    "protocols",
                    "product",
                    "tags",
                    "cves",
                    "validation",
                )
                if left.get(key) != right.get(key)
            },
        }

    def coverage(self, filters: Filters) -> dict[str, Any]:
        clause, args = self._filter(filters)
        with self.db.connect() as conn:
            conn.execute("BEGIN")
            counts = {
                row["kind"]: row["n"]
                for row in conn.execute(
                    "SELECT t.kind, count(*) AS n" + clause + " GROUP BY t.kind", args
                )
            }
            by_cve = conn.execute(
                """WITH matched AS (SELECT t.id, t.kind"""
                + clause
                + """),
                counts AS (
                  SELECT c.cve, sum(m.kind='nuclei') nuclei, sum(m.kind='suricata') suricata
                  FROM matched m JOIN signature_cves c ON c.signature_id=m.id GROUP BY c.cve
                )
                SELECT count(*) FILTER (WHERE nuclei>0 AND suricata=0) AS nuclei_only,
                       count(*) FILTER (WHERE nuclei=0 AND suricata>0) AS suricata_only,
                       count(*) FILTER (WHERE nuclei>0 AND suricata>0) AS both FROM counts""",
                args,
            ).fetchone()
        return {
            "signatures": counts,
            "cves": dict(by_cve),
            "scope": "Configured active inventory, including explicitly labeled filename inferences",
            "missing_kinds": sorted({"nuclei", "suricata"} - counts.keys()),
        }

    def quality(self, signature_id: str) -> dict[str, Any]:
        item = self.get(signature_id)
        return {
            "signature_id": signature_id,
            "dimensions": {
                "integrity": "digest_verified_at_index",
                "metadata": item["validation"],
                "association": item["cve_association"] or "unknown",
                "association_conflict": item.get("cve_conflict", False),
                "engine_validation": "not_run",
                "fixture_evidence": "none_recorded",
            },
            "rationale": "Inventory integrity and source claims describe metadata. Detection reliability is unmeasured.",
        }
