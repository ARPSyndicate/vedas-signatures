# Security model

| Boundary | Control |
| --- | --- |
| MCP client → service | The SDK authenticates a single static bearer token with constant-time comparison. Streamable HTTP caps bodies at 32 KiB, enforces exact Host headers and rejects browser origins. Tools enforce strict input schemas. |
| Operator → state and approval | The local OS identity controls the private data directory and database. Approval records bind the operator, draft version, byte digest, policy fingerprint, engine fingerprint and fixture proofs. The approval and cancellation commands are local CLI operations. |
| Snapshot → catalog | Operator-allowlisted revisions, descriptor-relative opens without following symlinks, regular files, path/type allowlists, operator-verified source provenance and an operator-prepared digest manifest. The index transaction retains the last good snapshot on failure. |
| Public NVD → CVE cache | Optional fixed HTTPS endpoint with TLS verification, public DNS addresses, a pinned connection IP and the original TLS name, bounded responses and cooldown. Redirects and environment proxies are disabled. The service never requests reference URLs. |
| Draft → engine | Re-rendered canonical bytes must satisfy the constrained policy before validation. The local fixed Nuclei executable runs in a private temporary directory with a minimal environment, time and resource limits, disabled network socket creation via libseccomp, and no runtime target. |
| Review → export | Export checks the current version, policy, proof sequence, engine fingerprint and exact approved bytes. Publication is atomic and refuses to replace a different artifact. The tool returns a local relative reference. |

Catalog fields are untrusted source data. A digest proves agreement with the staged manifest. Source severity, CVE associations and parsed structure are evidence of upstream claims or file contents. Treat URLs and free-text metadata as untrusted, including when another application passes tool results to a model.

The constrained template authoring surface uses an explicit short allowlist of relative paths, GET or HEAD, one HTTP response, one status predicate and one bounded literal predicate. Lint, authoring policy, Nuclei schema validation and synthetic fixtures are distinct checks. The fixture evaluator models the two approved predicates. It measures neither live Nuclei behavior nor vulnerability presence. Generated artifacts describe potential exposure or product identification.

The service shares one trust domain and one database. Every token holder may use the published tools. The operator must control the runtime filesystem, ancestors of the configured roots, its engine installation, the manifest staging procedure, and access to the database, Docker interface and fixture files. Keep sources separate from worker or task mounts. Use only synthetic response fixtures and omit credentials, cookies and captured traffic. Exported copies can be retained outside the control of the draft lifecycle.

The validator requires Linux and libseccomp, plus the pinned Nuclei version. The seccomp filter denies creation of network sockets. The Nuclei executable and standard runtime remain trusted, including their local filesystem access within the service container. Missing dependencies, a version mismatch and sandbox setup failures prevent approval. Keep browser access, public listeners and arbitrary shared filesystem writes outside the deployment.
