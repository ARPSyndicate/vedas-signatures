import inspect
import logging
import sqlite3
from collections.abc import Callable
from functools import partial
from typing import Any, get_type_hints

import anyio
from mcp import types
from mcp.server.lowlevel import Server
from pydantic import ConfigDict, ValidationError, create_model

from . import __version__, engine
from .catalog import Catalog, Filters
from .config import (
    CVEID,
    Cursor,
    Digest,
    DraftID,
    Kind,
    Limit,
    Query,
    Revision,
    Settings,
    Severity,
    Source,
    Version,
)
from .drafts import Drafts
from .errors import DomainError
from .intelligence import NVD, Intelligence
from .policy import DetectionChanges, DetectionSpec, FixtureSelection
from .storage import Database, dump

logger = logging.getLogger(__name__)


def build_server(settings: Settings) -> Server[Any, Any]:
    db = Database(settings.data)
    catalog = Catalog(db, settings)
    intelligence = Intelligence(db, NVD() if settings.nvd_enabled else None)
    drafts = Drafts(db)
    server: Server[Any, Any] = Server("vedas-mcp", version=__version__)
    registry = {}
    sync_slots = anyio.CapacityLimiter(1)
    work_slots = anyio.CapacityLimiter(6)

    def tool(func: Callable[..., dict[str, Any]]) -> Callable[..., dict[str, Any]]:
        annotations = get_type_hints(func, include_extras=True)
        params = inspect.signature(func).parameters
        fields: dict[str, Any] = {
            name: (
                annotations[name],
                ... if param.default is inspect.Parameter.empty else param.default,
            )
            for name, param in params.items()
        }
        model = create_model(
            func.__name__, __config__=ConfigDict(extra="forbid", strict=True), **fields
        )
        definition = types.Tool(
            name=func.__name__, description=func.__doc__, inputSchema=model.model_json_schema()
        )
        registry[func.__name__] = (definition, model, func)
        return func

    @tool
    def health_status() -> dict[str, Any]:
        """Report local storage, search and validator dependency readiness."""
        with db.connect() as conn:
            conn.execute("SELECT 1").fetchone()
        return {
            "service": "ready",
            "storage": "ready",
            "search": "fts5" if db.fts else "substring_fallback",
            "validator": "version_checked_at_validation" if engine.available() else "unavailable",
            "nvd_refresh": "enabled" if settings.nvd_enabled else "disabled",
        }

    @tool
    def source_list() -> dict[str, Any]:
        """List configured providers and the active verified snapshots."""
        return catalog.source_list()

    @tool
    def source_sync(source: Source, revision: Revision) -> dict[str, Any]:
        """Index and activate a locally staged, operator-authorized revision."""
        return catalog.source_sync(source, revision)

    @tool
    def signature_search(
        query: Query | None = None,
        cve_id: CVEID | None = None,
        kind: Kind | None = None,
        source: Source | None = None,
        severity: Severity | None = None,
        cursor: Cursor | None = None,
        limit: Limit = 25,
    ) -> dict[str, Any]:
        """Search active signature metadata with bounded pagination."""
        return catalog.search(
            Filters(query=query, cve_id=cve_id, kind=kind, source=source, severity=severity),
            cursor,
            limit,
        )

    @tool
    def signature_get(signature_id: Digest) -> dict[str, Any]:
        """Retrieve one signature's provenance and bounded metadata."""
        return catalog.get(signature_id)

    @tool
    def signature_compare(left_id: Digest, right_id: Digest) -> dict[str, Any]:
        """Compare normalized metadata, template ID and content digests."""
        return catalog.compare(left_id, right_id)

    @tool
    def signature_coverage(filters: Filters | None = None) -> dict[str, Any]:
        """Count inventory by signature kind and associated CVE coverage."""
        return catalog.coverage(filters or Filters())

    @tool
    def signature_quality(signature_id: Digest) -> dict[str, Any]:
        """Describe integrity, parsing, CVE association and evidence limits."""
        return catalog.quality(signature_id)

    @tool
    def cve_lookup(cve_id: CVEID) -> dict[str, Any]:
        """Read CVE provenance, references and freshness; refresh through NVD when enabled."""
        return intelligence.lookup(cve_id)

    @tool
    def cve_search(query: Query, limit: Limit = 25, cursor: Cursor | None = None) -> dict[str, Any]:
        """Search the local cache of CVE records."""
        return intelligence.search(query, cursor, limit)

    @tool
    def template_generate(spec: DetectionSpec) -> dict[str, Any]:
        """Create an immutable first draft from a constrained detection specification."""
        return drafts.generate(spec)

    @tool
    def template_edit(
        draft_id: DraftID, expected_version: Version, changes: DetectionChanges
    ) -> dict[str, Any]:
        """Create an immutable new draft version if the expected version is current."""
        return drafts.edit(draft_id, expected_version, changes)

    @tool
    def template_explain(draft_id: DraftID) -> dict[str, Any]:
        """Explain the detection specification and its limitations."""
        return drafts.explain(draft_id)

    @tool
    def template_lint(draft_id: DraftID) -> dict[str, Any]:
        """Lint the current draft's bounded YAML and metadata."""
        return drafts.run("lint", draft_id)

    @tool
    def template_safety_audit(draft_id: DraftID) -> dict[str, Any]:
        """Check the linted draft against the constrained authoring policy."""
        return drafts.run("policy", draft_id)

    @tool
    def template_validate(draft_id: DraftID) -> dict[str, Any]:
        """Validate the policy-cleared draft offline with the pinned Nuclei engine."""
        return drafts.run("engine", draft_id)

    @tool
    def template_test_fixture(draft_id: DraftID, fixture_ids: FixtureSelection) -> dict[str, Any]:
        """Evaluate required locally registered positive and negative response fixtures."""
        return drafts.run("fixtures", draft_id, fixture_ids)

    @tool
    def template_status(draft_id: DraftID) -> dict[str, Any]:
        """Report current lifecycle, digest, provenance and validation records."""
        return drafts.status(draft_id)

    @tool
    def template_export(draft_id: DraftID, version: Version) -> dict[str, Any]:
        """Export exact locally approved bytes and return the local artifact reference."""
        return drafts.export(draft_id, version)

    @server.list_tools()
    async def list_tools() -> list[types.Tool]:
        return [entry[0] for entry in registry.values()]

    @server.call_tool(validate_input=False)
    async def call_tool(name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        try:
            if name not in registry:
                raise DomainError("unknown_tool", "Tool does not exist")
            _, schema, handler = registry[name]
            model = schema.model_validate(arguments)
            data = {key: getattr(model, key) for key in type(model).model_fields}
            limiter = sync_slots if name == "source_sync" else work_slots
            result = await anyio.to_thread.run_sync(partial(handler, **data), limiter=limiter)
            payload = {"ok": True, "result": result}
        except ValidationError:
            payload = {
                "ok": False,
                "error": {"code": "invalid_input", "message": "Arguments violate the tool schema"},
            }
        except DomainError as exc:
            payload = {"ok": False, "error": {"code": exc.code, "message": str(exc)}}
        except (OSError, sqlite3.Error):
            logger.warning("Local dependency unavailable during %s", name)
            payload = {
                "ok": False,
                "error": {"code": "local_unavailable", "message": "Local dependency unavailable"},
            }
        except Exception:  # noqa: BLE001 - sanitize failures at the protocol boundary
            logger.error("Unexpected tool failure")
            payload = {
                "ok": False,
                "error": {"code": "internal_error", "message": "Unexpected tool failure"},
            }
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=dump(payload))],
            structuredContent=payload,
            isError=not payload["ok"],
        )

    return server
