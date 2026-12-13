import ipaddress
import json
import socket
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from threading import Lock
from time import monotonic
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from .catalog import page_offset
from .errors import DomainError
from .snapshots import label
from .storage import Database, dump, now

NVD_HOST = "services.nvd.nist.gov"
NVD_PATH = "/rest/json/cves/2.0"
TTL = timedelta(hours=24)


def resolve_public(host: str) -> str:
    answers = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    addresses = {ipaddress.ip_address(answer[4][0]) for answer in answers}
    if not addresses or any(
        not address.is_global or address.is_multicast or address.is_reserved
        for address in addresses
    ):
        raise DomainError("provider_address", "NVD DNS returned a non-public address")
    # Prefer IPv4 when available, as some private deployments lack IPv6 routing.
    selected = min(addresses, key=lambda address: (address.version, int(address)))
    return str(selected) if selected.version == 4 else f"[{selected}]"


def reference(value: Any) -> str | None:
    if not isinstance(value, str) or len(value) > 512 or not value.isprintable():
        return None
    try:
        parts = urlsplit(value)
        if (
            parts.scheme in {"https", "http"}
            and parts.hostname
            and not parts.username
            and not parts.password
        ):
            return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    except ValueError:
        pass
    return None


class NVD:
    def __init__(
        self,
        resolver: Callable[[str], str] = resolve_public,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.resolver, self.transport = resolver, transport
        self.lock = Lock()
        self.next_request = 0.0

    def fetch(self, cve_id: str) -> dict[str, Any]:
        with self.lock:
            if monotonic() < self.next_request:
                raise DomainError("provider_rate_limited", "NVD refresh is cooling down")
            self.next_request = monotonic() + 6.5
        code = "provider_unavailable"
        try:
            address = self.resolver(NVD_HOST)
            with (
                httpx.Client(
                    transport=self.transport,
                    timeout=httpx.Timeout(6, connect=3),
                    follow_redirects=False,
                    trust_env=False,
                ) as client,
                client.stream(
                    "GET",
                    f"https://{address}{NVD_PATH}",
                    params={"cveId": cve_id},
                    headers={"Host": NVD_HOST, "Accept-Encoding": "identity"},
                    extensions={"sni_hostname": NVD_HOST},
                ) as response,
            ):
                if response.status_code == 429:
                    with self.lock:
                        wait = response.headers.get("Retry-After", "")
                        seconds = (
                            min(int(wait), 300)
                            if wait.isascii() and wait.isdecimal() and len(wait) < 5
                            else 30
                        )
                        self.next_request = max(self.next_request, monotonic() + max(30, seconds))
                    raise DomainError("provider_rate_limited", "NVD returned HTTP 429")
                if response.status_code in {400, 404}:
                    raise DomainError("provider_no_record", "NVD did not return the requested CVE")
                response.raise_for_status()
                code = "provider_invalid"
                if response.headers.get("Content-Encoding", "identity") != "identity":
                    raise ValueError("unexpected content encoding")
                body = bytearray()
                deadline = monotonic() + 10
                # Check each chunk as it arrives. Supplying a chunk_size makes
                # HTTPX buffer small reads, delaying this deadline indefinitely
                # if a peer keeps sending bytes before each read timeout.
                for chunk in response.iter_raw():
                    body.extend(chunk)
                    if len(body) > 512 * 1024 or monotonic() > deadline:
                        raise ValueError("response exceeds provider bounds")
            return self.normalize(cve_id, json.loads(body))
        except (
            OSError,
            httpx.HTTPError,
            ValueError,
            RecursionError,
            AttributeError,
            TypeError,
        ) as exc:
            raise DomainError(code, "NVD refresh produced no usable metadata") from exc

    @staticmethod
    def normalize(cve_id: str, payload: Any) -> dict[str, Any]:
        records = payload.get("vulnerabilities")
        if records == []:
            raise DomainError("provider_no_record", "NVD has no record for this CVE")
        if not isinstance(records, list) or len(records) != 1:
            raise ValueError("unexpected record count")
        record = records[0].get("cve")
        if not isinstance(record, dict) or record.get("id") != cve_id:
            raise ValueError("provider record does not match the requested CVE")
        descriptions = [
            " ".join(item["value"].split())[:1000]
            for item in record.get("descriptions", [])
            if isinstance(item, dict)
            and item.get("lang") == "en"
            and isinstance(item.get("value"), str)
        ]
        refs = [
            {
                "url": url,
                "vendor_advisory": "Vendor Advisory" in item.get("tags", []),
                "source": label(item.get("source")) or "NVD",
            }
            for item in record.get("references", [])
            if isinstance(item, dict)
            if (url := reference(item.get("url"))) is not None
            and isinstance(item.get("tags", []), list)
            and (
                "Vendor Advisory" in item.get("tags", [])
                or urlsplit(url).hostname
                in {
                    "nvd.nist.gov",
                    "www.cve.org",
                    "www.cisa.gov",
                }
            )
        ][:12]
        fields = {
            "description": descriptions[0] if descriptions else None,
            "published": label(record.get("published"), 32),
            "modified": label(record.get("lastModified"), 32),
            "status": label(record.get("vulnStatus"), 32),
            "references": refs,
        }
        return {
            "cve_id": cve_id,
            "provider_record": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            **fields,
            "provenance": {field: "NVD CVE API 2.0" for field, value in fields.items() if value},
            "description_conflict": len(set(descriptions)) > 1,
            "missing_fields": [field for field, value in fields.items() if not value],
        }


class Intelligence:
    def __init__(self, db: Database, provider: NVD | None) -> None:
        self.db, self.provider = db, provider

    def lookup(self, cve_id: str) -> dict[str, Any]:
        cve_id = cve_id.upper()
        with self.db.connect() as conn:
            row = conn.execute("SELECT * FROM cves WHERE id=?", (cve_id,)).fetchone()
        if row and datetime.now(UTC) - datetime.fromisoformat(row["fetched_at"]) <= TTL:
            record = json.loads(row["result"])
            return {
                "status": "partial" if record["missing_fields"] else "fresh",
                "freshness": "fresh",
                "fetched_at": row["fetched_at"],
                "record": record,
            }
        try:
            if self.provider is None:
                raise DomainError("provider_disabled", "Optional NVD refresh is disabled")
            record = self.provider.fetch(cve_id)
        except DomainError as exc:
            return {
                "status": "partial",
                "freshness": "stale" if row else "unknown",
                "cve_id": cve_id,
                "reason": exc.code,
                "fetched_at": row["fetched_at"] if row else None,
                "record": json.loads(row["result"]) if row else None,
            }
        timestamp = now()
        with self.db.connect(write=True) as conn:
            conn.execute(
                """INSERT INTO cves VALUES (?,?,?) ON CONFLICT(id) DO UPDATE SET
                   fetched_at=excluded.fetched_at,result=excluded.result""",
                (cve_id, timestamp, dump(record)),
            )
        return {
            "status": "partial" if record["missing_fields"] else "fresh",
            "freshness": "fresh",
            "fetched_at": timestamp,
            "record": record,
        }

    def search(self, query: str, cursor: str | None, limit: int) -> dict[str, Any]:
        query = query.lower()
        with self.db.connect() as conn:
            conn.execute("BEGIN")
            marker = tuple(conn.execute("SELECT count(*),max(fetched_at) FROM cves").fetchone())
            prefix, offset = page_offset(cursor, ["cve_cache", query, marker])
            rows = conn.execute(
                """SELECT id,fetched_at,result FROM cves WHERE instr(lower(id),?)>0
                   OR instr(lower(json_extract(result,'$.description')),?)>0 ORDER BY id LIMIT ? OFFSET ?""",
                (query, query, limit + 1, offset),
            ).fetchall()
        return {
            "scope": "local_nvd_cache",
            "items": [
                {
                    "fetched_at": row["fetched_at"],
                    "freshness": "stale"
                    if datetime.now(UTC) - datetime.fromisoformat(row["fetched_at"]) > TTL
                    else "fresh",
                    "record": json.loads(row["result"]),
                }
                for row in rows[:limit]
            ],
            "next_cursor": f"{prefix}.{offset + limit}" if len(rows) > limit else None,
        }
