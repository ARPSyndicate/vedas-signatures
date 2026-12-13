# 0001 Use local snapshots and a separate operator approval action

**Status** Accepted

The service indexes operator-prepared snapshot manifests. A fixed source and a full allowlisted commit identify each staged snapshot, and content digests are verified before SQLite activation. SQLite keeps immutable records keyed by source, revision, path and digest, while the active revision is a separate pointer. FTS5 is used when present. Older indexed revisions are eligible for explicit rollback while still allowlisted.

A separate OS-authorized CLI records approval after local byte inspection. MCP exposes draft management, validation and approved-artifact export. An exact rendered template, the validation sequence, the Nuclei binary fingerprint and synthetic fixture digests are bound to approval. The service's engine invocation is confined to offline schema validation, and fixture assertions run in a synthetic response evaluator.

The deployment therefore requires trusted local storage and a private client. It scales to a single operator with bounded synchronous tools and does not add a network control plane for approval.
