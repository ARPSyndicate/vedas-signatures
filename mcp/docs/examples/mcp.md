# Synthetic MCP calls

After initialization, call `tools/call` with JSON-RPC parameters like these. The client supplies authentication independently. Tool schemas are available via `tools/list`.

```json
{"name":"signature_search","arguments":{"source":"vedas","kind":"nuclei","query":"CVE","limit":2}}
```

```json
{
  "name": "template_generate",
  "arguments": {
    "spec": {
      "title": "Synthetic Product Identification",
      "author": "fixture",
      "explanation": "Identify a synthetic product response.",
      "path": "/version",
      "literal": "Synthetic Product 1.2",
      "positive_fixtures": ["product-present"],
      "negative_fixtures": ["product-absent"]
    }
  }
}
```

Substitute the returned draft ID in these subsequent calls.

```jsonl
{"name":"template_lint","arguments":{"draft_id":"<draft-id>"}}
{"name":"template_safety_audit","arguments":{"draft_id":"<draft-id>"}}
{"name":"template_validate","arguments":{"draft_id":"<draft-id>"}}
{"name":"template_test_fixture","arguments":{"draft_id":"<draft-id>","fixture_ids":["product-present","product-absent"]}}
{"name":"template_status","arguments":{"draft_id":"<draft-id>"}}
```

After the local approval command, export the approved version.

```json
{"name":"template_export","arguments":{"draft_id":"<draft-id>","version":1}}
```
