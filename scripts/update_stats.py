#!/usr/bin/env python3
"""Regenerate the coverage table in README.md between the STATS markers.

Usage:
  scripts/update_stats.py          # rewrite README.md in place
  scripts/update_stats.py --check  # exit 1 if README.md is stale
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vedas_common import NUCLEI_DIR, REPO_ROOT, SURICATA_DIR  # noqa: E402

README = REPO_ROOT / "README.md"
START, END = "<!-- STATS:START -->", "<!-- STATS:END -->"


def count_rules(path: Path) -> int:
    return sum(1 for line in path.read_text(errors="replace").splitlines()
               if line.strip() and not line.lstrip().startswith("#"))


def render() -> str:
    sur_files, sur_rules, nuc_files = Counter(), Counter(), Counter()
    for f in SURICATA_DIR.glob("[0-9][0-9][0-9][0-9]/CVE-*.rules"):
        sur_files[f.parent.name] += 1
        sur_rules[f.parent.name] += count_rules(f)
    for f in NUCLEI_DIR.glob("[0-9][0-9][0-9][0-9]/CVE-*.yaml"):
        nuc_files[f.parent.name] += 1

    years = sorted(set(sur_files) | set(nuc_files))
    sur_stems = {f.stem for f in SURICATA_DIR.glob("*/CVE-*.rules")}
    nuc_stems = {f.stem for f in NUCLEI_DIR.glob("*/CVE-*.yaml")}
    total = len(sur_stems | nuc_stems)
    both = len(sur_stems & nuc_stems)
    network_only = len(sur_stems - nuc_stems)
    host_only = len(nuc_stems - sur_stems)
    header = (f"**{total:,} unique CVEs covered.** {both:,} carry both a Suricata rule and a "
              f"Nuclei template")
    parts = []
    if network_only:
        parts.append(f"{network_only:,} are network-detection-only (a Suricata rule with no Nuclei "
                     f"template, listed in [SURICATA_ONLY.txt](SURICATA_ONLY.txt))")
    if host_only:
        parts.append(f"{host_only:,} are active-check-only (a Nuclei template with no Suricata rule, "
                     f"listed in [NUCLEI_ONLY.txt](NUCLEI_ONLY.txt))")
    header += ("; " + " and ".join(parts) + ".") if parts else "."
    lines = [
        START,
        header,
        "",
        "| CVE year | Suricata Signatures | Nuclei Signatures |",
        "| --- | ---: | ---: |",
    ]
    for y in years:
        lines.append(f"| {y} | {sur_rules[y]:,} | {nuc_files[y]:,} |")
    lines.append(f"| **Total** | **{sum(sur_rules.values()):,}** | **{sum(nuc_files.values()):,}** |")
    lines.append(END)
    return "\n".join(lines)


def registry_problems() -> list[str]:
    """The _ONLY registries must list exactly the one-sided CVEs, or the README text lies."""
    sur = {f.stem for f in SURICATA_DIR.glob("*/CVE-*.rules")}
    nuc = {f.stem for f in NUCLEI_DIR.glob("*/CVE-*.yaml")}
    problems = []
    for name, want in (("SURICATA_ONLY.txt", sur - nuc), ("NUCLEI_ONLY.txt", nuc - sur)):
        path = REPO_ROOT / name
        have = {l.strip() for l in path.read_text().splitlines() if l.strip() and not l.startswith("#")} if path.exists() else set()
        if have != want:
            problems.append(f"{name} out of sync: {len(want - have)} missing, {len(have - want)} extra")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    problems = registry_problems()
    for p in problems:
        print(f"WARNING: {p}")
    if problems and args.check:
        return 1

    text = README.read_text()
    pattern = re.compile(re.escape(START) + r".*?" + re.escape(END), re.S)
    if not pattern.search(text):
        sys.exit(f"README.md has no {START} ... {END} block")
    updated = pattern.sub(lambda _: render(), text)
    if updated == text:
        print("README.md stats are up to date")
        return 0
    if args.check:
        print("README.md stats are stale; run scripts/update_stats.py")
        return 1
    README.write_text(updated)
    print("README.md stats updated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
