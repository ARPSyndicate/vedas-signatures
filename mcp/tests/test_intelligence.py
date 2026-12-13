import httpx
import pytest

from vedas_mcp.errors import DomainError
from vedas_mcp.intelligence import NVD, Intelligence, resolve_public
from vedas_mcp.storage import Database

CVE = "CVE-2099-1000"


def provider(handler):
    return NVD(lambda _: "8.8.8.8", httpx.MockTransport(handler))


def test_fixed_provider_cache_and_partial(tmp_path):
    def handler(request):
        assert request.url.host == "8.8.8.8"
        assert request.headers["host"] == "services.nvd.nist.gov"
        assert request.url.params["cveId"] == CVE
        assert request.extensions["sni_hostname"] == "services.nvd.nist.gov"
        return httpx.Response(
            200,
            stream=httpx.ByteStream(b"""
        {"vulnerabilities":[{"cve":{
          "id":"CVE-2099-1000",
          "descriptions":[{"lang":"en","value":"Synthetic product metadata."}],
          "references":[{"url":"https://vendor.example/advisory?discard=value","tags":["Vendor Advisory"]}],
          "vulnStatus":"Analyzed"
        }}]}
        """),
        )

    db = Database(tmp_path)
    reader = Intelligence(db, provider(handler))
    result = reader.lookup(CVE.lower())
    assert result["status"] == "partial"
    assert result["record"]["references"][0]["url"] == "https://vendor.example/advisory"
    assert result["record"]["references"][0]["vendor_advisory"]
    assert result["record"]["provenance"]["status"] == "NVD CVE API 2.0"
    assert set(result["record"]["missing_fields"]) == {"published", "modified"}
    assert Intelligence(db, None).lookup(CVE)["freshness"] == "fresh"
    assert reader.search("synthetic", None, 1)["items"][0]["record"]["cve_id"] == CVE
    with db.connect(write=True) as conn:
        conn.execute("UPDATE cves SET fetched_at='2000-01-01T00:00:00+00:00'")
    partial = Intelligence(db, None).lookup(CVE)
    assert partial["reason"] == "provider_disabled"
    assert partial["freshness"] == "stale"


def test_provider_error_paths_and_dns(tmp_path, monkeypatch):
    def timeout(request):
        raise httpx.ReadTimeout("synthetic timeout", request=request)

    db = Database(tmp_path)
    cases = [
        (timeout, "provider_unavailable"),
        (lambda _: httpx.Response(429, headers={"Retry-After": "60"}), "provider_rate_limited"),
        (lambda _: httpx.Response(200, stream=httpx.ByteStream(b"{")), "provider_invalid"),
        (
            lambda _: httpx.Response(307, headers={"Location": "https://vendor.example/"}),
            "provider_unavailable",
        ),
    ]
    for handler, reason in cases:
        result = Intelligence(db, provider(handler)).lookup(CVE)
        assert result["record"] is None and result["reason"] == reason
    throttled = provider(cases[1][0])
    with pytest.raises(DomainError, match="429"):
        throttled.fetch(CVE)
    with pytest.raises(DomainError, match="cooling down"):
        throttled.fetch(CVE)
    monkeypatch.setattr("socket.getaddrinfo", lambda *_, **__: [(2, 1, 6, "", ("127.0.0.1", 443))])
    with pytest.raises(DomainError, match="non-public"):
        resolve_public("services.nvd.nist.gov")


def test_provider_stops_slow_stream_before_buffering(tmp_path, monkeypatch):
    clock = [0.0]
    chunks_read = []

    class SlowStream(httpx.SyncByteStream):
        def __iter__(self):
            for _ in range(30):
                clock[0] += 1
                chunks_read.append(1)
                yield b"x"

    monkeypatch.setattr("vedas_mcp.intelligence.monotonic", lambda: clock[0])
    reader = Intelligence(
        Database(tmp_path), provider(lambda _: httpx.Response(200, stream=SlowStream()))
    )
    result = reader.lookup(CVE)
    assert result["status"] == "partial" and result["reason"] == "provider_invalid"
    assert len(chunks_read) == 11
