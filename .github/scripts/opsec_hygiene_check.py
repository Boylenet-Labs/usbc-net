#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pre-publish OPSEC & credential hygiene scanner for Boylenet USB-C Net.

Scans tracked (or workspace) text files using generic regex detectors plus
optional environment-injected site deny lists (BOYLENET_OPSEC_*), avoiding
hardcoded personal identifiers, internal hostnames, paths, service tags, or
order IDs in source control.

Usage:
  python3 .github/scripts/opsec_hygiene_check.py              # selftest + scan repo
  python3 .github/scripts/opsec_hygiene_check.py --self-test  # positive/negative controls
  python3 .github/scripts/opsec_hygiene_check.py --selftest   # alias for --self-test

Optional environment variables (comma-separated):
  BOYLENET_OPSEC_DENY_USERNAMES       Extra internal usernames to flag
  BOYLENET_OPSEC_DENY_HOSTNAMES       Extra internal hostnames to flag
  BOYLENET_OPSEC_DENY_OCTETS          Extra partial LAN octets (e.g. 42,.99)
  BOYLENET_OPSEC_DENY_PATTERNS        Extra regex patterns (e.g. tags, order IDs)
  BOYLENET_OPSEC_ALLOW_EMAIL_DOMAINS  Extra permitted email domains
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

DEFAULT_ALLOWED_EMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "users.noreply.github.com",
        "users.noreply.gitlab.com",
        "linux.intel.com",
        "vger.kernel.org",
    }
)

_PRIVATE_IPV4_RE = re.compile(
    r"(?<![\d.])(?:"
    r"10\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"|172\.(?:1[6-9]|2\d|3[01])\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"|192\.168\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"|169\.254\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r")(?![\d.])"
)

_PARTIAL_LAN_MASKED_RE = re.compile(
    r"(?<![\w.])(?:"
    r"(?:10|172|192)\.(?:(?:\d{1,3}|[xX*])\.){2}(?:\d{1,3}|[xX*])"
    r"|(?:[xX*]{1,3}\.){2,3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r")(?![\w.])"
)
_PARTIAL_LAN_CUE_RE = re.compile(
    r"(?i)\b(?:host|node|box|server|vm|machine|endpoint|worker|rack|cluster|lan|subnet|"
    r"gateway|router|nas|switch|on|at|to|from|via|ssh)\s+`?\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b(?![\w.])"
)
_PARTIAL_LAN_TICK_RE = re.compile(r"`\.(?:25[0-4]|2[0-4]\d|1\d\d|[1-9]\d?)`")

_INTERNAL_HOST_RE = re.compile(
    r"(?<![A-Za-z0-9_@/-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:lan|home\.arpa|internal|corp|localdomain|intranet|ts\.net)\b"
    r"|(?<![A-Za-z0-9_@/-])(?!(?:threading|self|cls)\.)"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+local\b(?!\s*\()",
    re.IGNORECASE,
)

_INTERNAL_USER_SSH_RE = re.compile(
    r"(?i)\b(?:ssh|scp|rsync|sftp)\s+(?:-[A-Za-z]\s+\S+\s+)*[a-z_][a-z0-9_-]*@[A-Za-z0-9._-]+"
)
_INTERNAL_USER_KNOWN_RE = re.compile(
    r"\b(?:root|ubuntu|ec2-user|debian|centos|admin|vagrant|pi|labuser)@[A-Za-z0-9._-]+"
)
_INTERNAL_USER_SVC_RE = re.compile(r"\bsvc_[a-z0-9_]{2,}\b")
_INTERNAL_USER_ASSIGN_RE = re.compile(
    r"(?i)\b(?:username|ssh_user|host_user)\s*[:=]\s*[\"']"
    r"(?!(?:example|your_user|user|none)[\"'])"
    r"[a-z_][a-z0-9_.-]{2,}[\"']"
)

_POSIX_HOME_PREFIX = "/" + "(?:" + "ho" + "me|" + "Us" + "ers|" + "ro" + "ot)"
_WIN_USERS_PREFIX = r"[A-Za-z]:\\" + "Us" + "ers\\"
_MNT_USERS_PREFIX = r"/mnt/[A-Za-z]/" + "Us" + "ers/"
_LOCAL_ABS_PATH_RE = re.compile(
    rf"(?<![A-Za-z0-9_./]){_POSIX_HOME_PREFIX}/[A-Za-z0-9._-]+(?:/|\b)"
    rf"|(?<![A-Za-z0-9_]){_WIN_USERS_PREFIX}[A-Za-z0-9._-]+"
    rf"|(?<![A-Za-z0-9_./]){_MNT_USERS_PREFIX}[A-Za-z0-9._-]+"
)

_MAC_OR_ENX_RE = re.compile(
    r"(?<![0-9A-Fa-f:-])(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])"
    r"|(?<![0-9A-Fa-f:-])(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])"
    r"|\benx[0-9a-f]{12}\b",
    re.IGNORECASE,
)

_GPU_UUID_RE = re.compile(
    r"\b(?:GP" + r"U|MI" + r"G)-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)

_SECRET_TOKEN_RE = re.compile(
    "|".join(
        (
            r"\bgh" + r"[pousr]_[A-Za-z0-9]{20,}",
            r"\bgithub_" + r"pat_[A-Za-z0-9_]{22,}",
            r"\bs" + r"k-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}",
            r"\b(?:" + r"AK" + r"IA|" + r"AS" + r"IA)[0-9A-Z]{16}\b",
            r"\bxo" + r"x[baprs]-[A-Za-z0-9-]{10,}",
            r"\bAI" + r"za[0-9A-Za-z_-]{30,}",
            r"\bh" + r"f_[A-Za-z0-9]{20,}",
            r"\bgl" + r"pat-[A-Za-z0-9_-]{20,}",
            r"-----BEG" + r"IN (?:[A-Z0-9 ]+ )?PRIV" + r"ATE KE" + r"Y-----",
        )
    )
)

_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?![A-Za-z0-9.-])"
)
_WIN_ABS_TARGET_RE = re.compile(r"^[A-Za-z]:[\\/]")

SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".tar", ".gz", ".xz", ".bz2", ".o", ".ko"}
IGNORE_DIRS = {".git", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".venv", "venv"}


@dataclass(frozen=True)
class OpsecConfig:
    """Optional environment-injected deny/allow extensions."""

    deny_usernames: tuple[str, ...] = ()
    deny_hostnames: tuple[str, ...] = ()
    deny_octets: tuple[str, ...] = ()
    deny_patterns: tuple[str, ...] = ()
    allowed_email_domains: tuple[str, ...] = ()

    @classmethod
    def from_env(cls) -> OpsecConfig:
        def _split_env(name: str) -> tuple[str, ...]:
            raw = os.environ.get(name, "").strip()
            if not raw:
                return ()
            return tuple(item.strip() for item in raw.split(",") if item.strip())

        return cls(
            deny_usernames=_split_env("BOYLENET_OPSEC_DENY_USERNAMES"),
            deny_hostnames=_split_env("BOYLENET_OPSEC_DENY_HOSTNAMES"),
            deny_octets=_split_env("BOYLENET_OPSEC_DENY_OCTETS"),
            deny_patterns=_split_env("BOYLENET_OPSEC_DENY_PATTERNS"),
            allowed_email_domains=_split_env("BOYLENET_OPSEC_ALLOW_EMAIL_DOMAINS"),
        )


def _redact_match(text: str, start: int, end: int) -> str:
    return f"<REDACTED_SECRET len={end - start}>"


def _match_partial_lan(line: str, deny_octets: tuple[str, ...]) -> str | None:
    for pattern in (_PARTIAL_LAN_MASKED_RE, _PARTIAL_LAN_CUE_RE, _PARTIAL_LAN_TICK_RE):
        hit = pattern.search(line)
        if hit:
            if pattern is _PARTIAL_LAN_MASKED_RE and not any(ch in hit.group(0) for ch in "xX*"):
                continue
            return hit.group(0)
    for octet in deny_octets:
        cleaned = octet.lstrip(".")
        if cleaned:
            hit = re.search(rf"(?<![\dA-Za-z_])\.{re.escape(cleaned)}\b(?![\d.])", line)
            if hit:
                return hit.group(0)
    return None


def scan_line(line: str, *, config: OpsecConfig | None = None) -> list[tuple[str, str]]:
    """Return list of (rule_name, match_text) findings on a single line."""
    cfg = OpsecConfig() if config is None else config
    allowed_domains = DEFAULT_ALLOWED_EMAIL_DOMAINS | {d.lower() for d in cfg.allowed_email_domains}

    hits: list[tuple[str, str]] = []

    m = _PRIVATE_IPV4_RE.search(line)
    if m:
        hits.append(("private_ipv4", m.group(0)))

    partial = _match_partial_lan(line, cfg.deny_octets)
    if partial is not None:
        hits.append(("partial_lan_octet", partial))

    m = _INTERNAL_HOST_RE.search(line)
    if m:
        hits.append(("internal_hostname", m.group(0)))
    else:
        for host in cfg.deny_hostnames:
            if host and (hm := re.search(rf"(?i)(?<![A-Za-z0-9_.-]){re.escape(host)}(?![A-Za-z0-9_.-])", line)):
                hits.append(("internal_hostname", hm.group(0)))
                break

    user_hit = (
        _INTERNAL_USER_SSH_RE.search(line)
        or _INTERNAL_USER_KNOWN_RE.search(line)
        or _INTERNAL_USER_SVC_RE.search(line)
        or _INTERNAL_USER_ASSIGN_RE.search(line)
    )
    if user_hit:
        hits.append(("internal_username", user_hit.group(0)))
    else:
        for name in cfg.deny_usernames:
            if name and (um := re.search(rf"(?i)(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", line)):
                hits.append(("internal_username", um.group(0)))
                break

    m = _LOCAL_ABS_PATH_RE.search(line)
    if m:
        hits.append(("local_abs_path", m.group(0)))

    m = _MAC_OR_ENX_RE.search(line)
    if m:
        hits.append(("mac_or_enx_name", m.group(0)))

    m = _GPU_UUID_RE.search(line)
    if m:
        hits.append(("gpu_uuid", m.group(0)))

    m = _SECRET_TOKEN_RE.search(line)
    if m:
        hits.append(("secret_token", _redact_match(line, m.start(), m.end())))

    for email_hit in _EMAIL_RE.finditer(line):
        domain = email_hit.group(1).lower()
        if domain not in allowed_domains:
            hits.append(("non_noreply_email", f"<EMAIL @{domain}>"))
            break

    for pat_str in cfg.deny_patterns:
        if pat_str:
            pm = re.search(pat_str, line)
            if pm:
                hits.append(("custom_deny_pattern", pm.group(0)))
                break

    return hits


def _check_symlink(link_path: Path, root_resolved: Path, rel_display: str) -> str | None:
    try:
        raw_target = os.readlink(link_path)
    except OSError as exc:
        return f"{rel_display}:0: [symlink_check] unreadable symlink: {exc}"
    if os.path.isabs(raw_target) or _WIN_ABS_TARGET_RE.match(raw_target):
        return f"{rel_display}:0: [symlink_check] absolute symlink target: {raw_target}"
    try:
        resolved = link_path.resolve(strict=False)
    except OSError as exc:
        return f"{rel_display}:0: [symlink_check] unresolvable symlink: {exc}"
    if not link_path.exists():
        return f"{rel_display}:0: [symlink_check] dangling symlink target: {raw_target}"
    if not resolved.is_relative_to(root_resolved):
        return f"{rel_display}:0: [symlink_check] symlink escapes repo root: {raw_target}"
    return None


def selftest() -> int:
    """Positive and negative controls (synthesized dynamically, zero literal leaks)."""
    cases: list[tuple[str, str, OpsecConfig | None]] = [
        ("private_ipv4", ".".join(("10", "0", "42", "17")), None),
        ("private_ipv4", ".".join(("192", "168", "50", "17")), None),
        ("partial_lan_octet", "node " + "." + "42 responded", None),
        ("partial_lan_octet", "mask=" + ".".join(("10", "0", "x", "9")), None),
        ("internal_hostname", "buildbox" + "." + "home.arpa", None),
        ("internal_hostname", "build" + "." + "example" + ".local", None),
        ("internal_username", "s" + "sh " + "lab" + "user" + "@" + "target.example", None),
        ("local_abs_path", "/" + "ho" + "me/" + "sampleacct" + "/src", None),
        ("mac_or_enx_name", ":".join(("aa", "bb", "cc", "dd", "ee", "ff")), None),
        ("mac_or_enx_name", "enx" + "020000112233", None),
        ("gpu_uuid", "GP" + "U-" + "12345678-1234-1234-1234-123456789abc", None),
        ("secret_token", "gh" + "p_" + ("A1b2C3d4" * 4), None),
        ("non_noreply_email", "dev" + "@" + "example.org", None),
        (
            "internal_hostname",
            "lab-box-99",
            OpsecConfig(deny_hostnames=("lab-box-99",)),
        ),
        (
            "internal_username",
            "acct_synth_01",
            OpsecConfig(deny_usernames=("acct_synth_01",)),
        ),
        (
            "partial_lan_octet",
            "peer .217",
            OpsecConfig(deny_octets=("217",)),
        ),
        (
            "custom_deny_pattern",
            "TAG-SYNTH-0001",
            OpsecConfig(deny_patterns=(r"\bTAG-SYNTH-\d{4}\b",)),
        ),
    ]
    for expected_rule, sample, cfg in cases:
        found = [name for name, _ in scan_line(sample, config=cfg)]
        if expected_rule not in found:
            print(
                f"SELFTEST_FAIL expected {expected_rule} for synthetic sample, got {found}",
                file=sys.stderr,
            )
            return 1

    # Symlink positive and negative controls in an isolated temporary directory
    with tempfile.TemporaryDirectory(prefix="usbc-net-opsec-selftest-") as tmp:
        root = Path(tmp).resolve()
        clean_file = root / "clean.txt"
        clean_file.write_text("ok\n", encoding="utf-8")
        safe_link = root / "safe_rel.txt"
        os.symlink("clean.txt", safe_link)
        if _check_symlink(safe_link, root, "safe_rel.txt") is not None:
            print("SELFTEST_FAIL false positive on relative symlink", file=sys.stderr)
            return 1
        bad_link = root / "bad_abs.txt"
        os.symlink(str(clean_file), bad_link)
        if _check_symlink(bad_link, root, "bad_abs.txt") is None:
            print("SELFTEST_FAIL expected symlink_check for absolute symlink", file=sys.stderr)
            return 1

    # Negative controls: RFC 5737 doc IPs, approved noreply/upstream emails, canonical org URLs
    clean_samples = [
        "198.51.100.1/30 <-> 198.51.100.2/30",
        "192.0.2.17/32 via 203.0.113.1",
        "From: Matthew Boyle <132790785+mcboyle@users.noreply.github.com>",
        "Author: Lu Baolu <baolu.lu@linux.intel.com>",
        "Submit RFC patches to linux-usb@vger.kernel.org and netdev@vger.kernel.org",
        "See https://github.com/Boylenet-Labs/multipath",
        "Local thread state: threading.local()",
    ]
    for sample in clean_samples:
        found = scan_line(sample)
        if found:
            print(f"SELFTEST_FAIL false positive on {sample!r}: {found}", file=sys.stderr)
            return 1

    print(f"OPSEC_SELFTEST_PASS rules=11 positive={len(cases) + 1} negative={len(clean_samples) + 1}")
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
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(REPO_ROOT, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS)
        cur = Path(dirpath)
        for fname in sorted(filenames):
            out.append(cur / fname)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument(
        "--self-test",
        "--selftest",
        dest="selftest",
        action="store_true",
        help="Run positive and negative control self-test",
    )
    args = ap.parse_args()

    if args.selftest:
        return selftest()

    if selftest() != 0:
        return 1

    cfg = OpsecConfig.from_env()
    root_resolved = REPO_ROOT.resolve()
    violations: list[str] = []
    scanned = 0
    for path in sorted(iter_files()):
        rel = path.relative_to(REPO_ROOT).as_posix()
        if path.is_symlink():
            sym_err = _check_symlink(path, root_resolved, rel)
            if sym_err is not None:
                violations.append(sym_err)
            continue
        if not path.is_file():
            continue
        if path.suffix.lower() in SKIP_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        scanned += 1
        for lineno, line in enumerate(text.splitlines(), 1):
            for rule, match in scan_line(line, config=cfg):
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
