# VEDAS-Driven Autonomous Generation + Community Contributions of Suricata & Nuclei Rules for CVEs

[![Suricata](https://github.com/ARPSyndicate/vedas-signatures/actions/workflows/suricata.yml/badge.svg)](https://github.com/ARPSyndicate/vedas-signatures/actions/workflows/suricata.yml)
[![Nuclei](https://github.com/ARPSyndicate/vedas-signatures/actions/workflows/nuclei.yml/badge.svg)](https://github.com/ARPSyndicate/vedas-signatures/actions/workflows/nuclei.yml)

This repository is an open, collaborative validation space for CVE detection content:

- **Suricata rules**: network detection of exploitation attempts.
- **Nuclei templates**: active, non-destructive checks for exposure to a CVE.

Most signatures are generated autonomously by **ARPSyndicate's Vulnerability & Exploit Data Aggregation System ([VEDAS](https://kenzer.arpsyndicate.io/vedas))**. AI lets us create detection content quickly and at scale from vulnerability and exploit intelligence. Reliable detection still needs **transparency, human review and real-world testing**, so the content is published here for the community to **review, validate, fix and extend** through issues and pull requests.

Using an AI agent? [Connect it to the local VEDAS MCP server](#connect-an-ai-agent-with-mcp) to explore this repository’s signatures.

## Coverage

<!-- STATS:START -->
**20,028 unique CVEs covered.** 13,820 carry both a Suricata rule and a Nuclei template; 4,685 are network-detection-only (a Suricata rule with no Nuclei template, listed in [SURICATA_ONLY.txt](SURICATA_ONLY.txt)) and 1,523 are active-check-only (a Nuclei template with no Suricata rule, listed in [NUCLEI_ONLY.txt](NUCLEI_ONLY.txt)).

| CVE year | Suricata Signatures | Nuclei Signatures |
| --- | ---: | ---: |
| 1999 | 56 | 28 |
| 2000 | 82 | 43 |
| 2001 | 80 | 49 |
| 2002 | 165 | 125 |
| 2003 | 126 | 96 |
| 2004 | 292 | 240 |
| 2005 | 727 | 598 |
| 2006 | 1,735 | 1,531 |
| 2007 | 1,421 | 1,267 |
| 2008 | 2,131 | 1,894 |
| 2009 | 1,049 | 891 |
| 2010 | 709 | 724 |
| 2011 | 255 | 209 |
| 2012 | 422 | 341 |
| 2013 | 324 | 219 |
| 2014 | 438 | 313 |
| 2015 | 315 | 236 |
| 2016 | 174 | 151 |
| 2017 | 538 | 441 |
| 2018 | 736 | 543 |
| 2019 | 580 | 412 |
| 2020 | 642 | 498 |
| 2021 | 740 | 673 |
| 2022 | 651 | 698 |
| 2023 | 784 | 736 |
| 2024 | 836 | 762 |
| 2025 | 790 | 595 |
| 2026 | 2,071 | 1,030 |
| **Total** | **18,869** | **15,343** |
<!-- STATS:END -->

## Layout

```
suricata/<YYYY>/CVE-YYYY-NNNNN.rules   # one file per CVE, one rule per line
nuclei/<YYYY>/CVE-YYYY-NNNNN.yaml      # one template per CVE
payloads/                              # self-hosted PoC payloads (SVG/DTD/CSV/…) so checks need no external host
scripts/                               # validation tooling used by CI (run it locally too)
mcp/                                   # optional MCP service for signature metadata and offline authoring
.github/                               # CI workflows, issue forms, PR template
```

`<YYYY>` is the CVE year, not the year the signature was written.

## Using the signatures

**Suricata** (tested on Suricata 8.x):

```bash
cat suricata/*/*.rules > vedas.rules
suricata -T -c /etc/suricata/suricata.yaml -S vedas.rules   # test-load first
```

Or add the directory to `rule-files:` in `suricata.yaml`. SIDs `1000000-1999999` come from VEDAS and `3000000-3999999` from the community. Neither range overlaps ET Open.

**Nuclei** (tested on Nuclei v3):

```bash
nuclei -t nuclei/ -u https://target.example
```

Only scan systems you are authorised to test.

## Connect an AI agent with MCP

The optional [VEDAS Model Context Protocol (MCP) server](mcp/README.md) gives
AI agents 19 tools to search signature metadata, compare Suricata and Nuclei
coverage, and test detection drafts against synthetic responses. It runs locally
without scanning targets. Exporting a draft requires local operator approval.

On Linux with Bash, Git, GNU command-line tools and [uv](https://docs.astral.sh/uv/getting-started/installation/), run this from the repository root.

```bash
bash mcp/setup-agent.sh
```

The script installs the locked dependencies, indexes signatures from the current
Git commit and prints JSON settings. Merge the `vedas-mcp` entry into your
client’s `mcpServers` configuration, then restart the client. Try asking your agent

> Which VEDAS revision is active? How many CVEs have both a Suricata rule and a Nuclei template in that revision?

The catalog stays on the indexed revision after a Git pull. To refresh it, rerun
setup and replace the client entry with the new settings. See the
[agent quickstart](mcp/README.md#connect-a-local-ai-agent) for client setup or
the [operator manual](mcp/MANUAL.md) for authenticated HTTP, Docker and troubleshooting.

## Contributing

Contributions of every kind are welcome:

| You want to... | Do this |
| --- | --- |
| Report a rule that fires on benign traffic | [False positive issue](../../issues/new?template=false-positive.yml) |
| Report a rule that misses real exploitation | [False negative issue](../../issues/new?template=false-negative.yml) |
| Report a rule that fails to load or is slow | [Broken signature issue](../../issues/new?template=broken-signature.yml) |
| Ask for coverage of a CVE | [Signature request](../../issues/new?template=signature-request.yml) |
| Fix or add a signature | Open a pull request: see **[CONTRIBUTING.md](CONTRIBUTING.md)** |

Every pull request is checked automatically. It must load in real Suricata/Nuclei engines and pass the repository lint, and the target CVE must exist on cve.org. You can run the same checks locally before pushing (see [CONTRIBUTING.md](CONTRIBUTING.md#validate-locally)).

## Disclaimer

Signatures generated by VEDAS are **syntactically validated only**. Logical testing has not been performed in most cases. **Validate every signature in your own environment before deploying it.** Community-reviewed signatures are marked as such in their pull request history. This content is provided as-is, without warranty of any kind (see [LICENSE](LICENSE)).

Signatures are **self-contained and on-prem friendly**: every PoC payload a check needs is stored in [`payloads/`](payloads/) and served from this repository, with no dependency on any third-party host.

## Acknowledgements

VEDAS aggregates openly available intelligence (OSINT) from across the internet — vulnerability databases, advisories, exploit and PoC publications, detection rulesets, and research shared by vendors, CERTs, independent researchers, and the wider cybersecurity community. This feed is built on that collective knowledge, and we're grateful to everyone who contributes to it. Where specific detection logic was adapted from an openly licensed project — notably [projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) (MIT) — it is credited in [NOTICE](NOTICE). Community contributors are credited in each template's `info.author` and in the pull-request history.

Please report security issues in this repository's tooling privately. See [SECURITY.md](SECURITY.md).
