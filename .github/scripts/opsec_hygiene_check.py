#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pre-publish OPSEC & credential hygiene scanner for boylenet-usbc-net.

Scans all tracked (or workspace) text files for forbidden internal IPs, Dell
service tags, MACs/enx* names, internal hostnames, personal emails, local home
paths, internal order IDs, CI runner identifiers, and secret token prefixes.

Usage:
  python3 .github/scripts/opsec_hygiene_check.py            # scan repo
  python3 .github/scripts/opsec_hygiene_check.py --selftest # Rule 7 positive control
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SELF_PATH = Path(__file__).resolve()

# Allowed public author identity / repo links (explicitly excluded before personal checks).
ALLOWED_SUBSTRINGS = (
    "132790785+mcboyle@users.noreply.github.com",
    "github.com/mcboyle/",
    "baolu.lu@linux.intel.com",
)

FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "rfc1918_ip",
        re.compile(r"\b(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b"),
    ),
    (
        "internal_hostname",
        re.compile(
            r"\b(?:bm-qbm\d*|bm-7010[-\w]*|node(?:3|5|6|15|17)|hub-mesh01|esxi0\d*|gpu-t4[-\w]*|qbm1250)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "personal_email_or_path",
        re.compile(r"(?:mcboyle1865@gmail\.com|/home/mboyle\b|\bmboyle\b|boylenet\.local\b)", re.IGNORECASE),
    ),
    (
        "internal_runner_or_order",
        re.compile(r"(?:\bbd-persist\b|\bbm-join\.yml\b|\bRunner\.(?:Worker|Listener)\b|\bO38\d{2}\b)", re.IGNORECASE),
    ),
    (
        "real_mac_or_enx",
        re.compile(r"(?:10:82:86:37|enx108286|enx58ef68|enx80691a|enx[0-9a-f]{12})", re.IGNORECASE),
    ),
    (
        "dell_service_tag",
        re.compile(
            r"\b(?:9LS94J4|D22B4J4|2D7B4J4|1F7B4J4|G87B4J4|BNS94J4|JHZ94J4|362B4J4|C7NN7Y3|DB9N7Y3|5VJP7Y3|8B9N7Y3)\b"
        ),
    ),
    (
        "secret_token",
        re.compile(
            r"(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"
        ),
    ),
)

SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".tar", ".gz", ".xz", ".bz2", ".o", ".ko"}


def scan_line(line: str) -> list[tuple[str, str]]:
    """Return list of (rule_name, match_text) findings on a single line."""
    cleaned = line
    for ok in ALLOWED_SUBSTRINGS:
        cleaned = cleaned.replace(ok, "")
    hits: list[tuple[str, str]] = []
    for name, pat in FORBIDDEN_PATTERNS:
        m = pat.search(cleaned)
        if m:
            hits.append((name, m.group(0)))
    return hits


def selftest() -> int:
    """Positive and negative controls (synthesized dynamically, zero literal leaks)."""
    cases: list[tuple[str, str]] = [
        ("rfc1918_ip", ".".join(["10", "0", "70", "139"])),
        ("internal_hostname", "bm-" + "qbm01"),
        ("internal_hostname", "hub-" + "mesh01"),
        ("personal_email_or_path", "/home/" + "mboyle" + "/src"),
        ("personal_email_or_path", "build@" + "boylenet" + ".local"),
        ("internal_runner_or_order", "Runner." + "Worker"),
        ("internal_runner_or_order", "O" + "3837"),
        ("real_mac_or_enx", "enx" + "108286379b1a"),
        ("dell_service_tag", "9LS" + "94J4"),
        ("secret_token", "ghp_" + ("A1b2C3d4" * 4)),
    ]
    for expected_rule, sample in cases:
        found = [name for name, _ in scan_line(sample)]
        if expected_rule not in found:
            print(f"SELFTEST_FAIL expected {expected_rule} for synthetic sample, got {found}", file=sys.stderr)
            return 1

    # Negative controls: RFC 5737 doc IPs and approved noreply/upstream emails must pass
    clean_samples = [
        "198.51.100.1/30 <-> 198.51.100.2/30",
        "192.0.2.17/32 via 203.0.113.1",
        "From: Matthew Boyle <132790785+mcboyle@users.noreply.github.com>",
        "Author: Lu Baolu <baolu.lu@linux.intel.com>",
        "See https://github.com/mcboyle/boylenet-multipath",
    ]
    for sample in clean_samples:
        found = scan_line(sample)
        if found:
            print(f"SELFTEST_FAIL false positive on {sample!r}: {found}", file=sys.stderr)
            return 1

    print(f"OPSEC_SELFTEST_PASS rules={len(FORBIDDEN_PATTERNS)} positive={len(cases)} negative={len(clean_samples)}")
    return 0


def iter_files() -> list[Path]:
    res = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "ls-files"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode == 0 and res.stdout.strip():
        return [REPO_ROOT / line for line in res.stdout.splitlines() if line]
    return [
        p
        for p in REPO_ROOT.rglob("*")
        if p.is_file() and ".git" not in p.parts and "__pycache__" not in p.parts
    ]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--selftest", action="store_true", help="Run positive and negative control self-test")
    args = ap.parse_args()

    if args.selftest:
        return selftest()

    if selftest() != 0:
        return 1

    violations: list[str] = []
    scanned = 0
    for path in sorted(iter_files()):
        if not path.is_file() or path.resolve() == SELF_PATH:
            continue
        if path.suffix.lower() in SKIP_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        scanned += 1
        rel = path.relative_to(REPO_ROOT)
        for lineno, line in enumerate(text.splitlines(), 1):
            for rule, match in scan_line(line):
                violations.append(f"{rel}:{lineno}: [{rule}] {match}")

    if violations:
        print(f"OPSEC_FAIL scanned={scanned} violations={len(violations)}", file=sys.stderr)
        for v in violations[:100]:
            print(f"  {v}", file=sys.stderr)
        return 1

    print(f"OPSEC_PASS scanned={scanned} violations=0")
    return 0


if __name__ == "__main__":
    sys.exit(main())
