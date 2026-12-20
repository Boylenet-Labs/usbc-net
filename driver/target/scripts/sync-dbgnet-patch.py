#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Keep patch 0002's new-file hunks byte-identical to driver/target/xhci-dbgnet.{c,h}.

0002 creates drivers/usb/host/xhci-dbgnet.{c,h} as whole new files. This tool
rewrites exactly those two hunks from driver/target/, their `index 0000000..<blob>` ids,
and the format-patch diffstat header (git's scale_linear, 72-column mail
width). Every other byte of the patch is left alone.

  sync-dbgnet-patch.py --check         exit 1 if the patch is out of sync
  sync-dbgnet-patch.py --write         rewrite the patch in place
  sync-dbgnet-patch.py --apply-check   --check, then git-apply 0001 + 0002 onto
                                       upstream/linux-7.0.0-48 (the dbgcap
                                       files + xhci-dbgnet.*; Kconfig/Makefile
                                       are not vendored) and require the applied
                                       xhci-dbgnet.{c,h} == driver/target/ byte for byte
"""

from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
PATCH = HERE / "patches" / "0002-xhci-dbc-wire-xhci-dbgnet-and-dbc-mode-sysfs.patch"
PATCH_1 = (
    HERE / "patches" / "0001-xhci-dbc-fix-dequeue-pointer-and-multi-segment-rings.patch"
)
UPSTREAM = HERE / "upstream" / "linux-7.0.0-48"
DBGCAP = ("drivers/usb/host/xhci-dbgcap.c", "drivers/usb/host/xhci-dbgcap.h")
SRC = {
    "drivers/usb/host/xhci-dbgnet.c": HERE / "xhci-dbgnet.c",
    "drivers/usb/host/xhci-dbgnet.h": HERE / "xhci-dbgnet.h",
}
MAIL_WIDTH = 72


def _blob7(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()[:7]


def _new_file_section(path: str, data: bytes) -> str:
    text = data.decode("utf-8")
    assert text.endswith("\n"), f"{path} must end with a newline"
    lines = text.splitlines()
    body = "".join(f"+{ln}\n" for ln in lines)
    return (
        f"diff --git a/{path} b/{path}\n"
        "new file mode 100644\n"
        f"index 0000000..{_blob7(data)}\n"
        "--- /dev/null\n"
        f"+++ b/{path}\n"
        f"@@ -0,0 +1,{len(lines)} @@\n"
        f"{body}"
    )


def _sections(patch: str) -> tuple[str, list[str], str]:
    head, sep, rest = patch.partition("\ndiff --git ")
    assert sep, "no diff sections"
    trailer_at = rest.rfind("\n-- \n")
    assert trailer_at != -1, "no format-patch signature"
    body, trailer = rest[: trailer_at + 1], rest[trailer_at + 1 :]
    parts = ("diff --git " + body).split("\ndiff --git ")
    secs = [parts[0] + "\n"] + ["diff --git " + p + "\n" for p in parts[1:]]
    secs[-1] = secs[-1][:-1]
    return head + "\n", secs, trailer


def _counts(section: str) -> tuple[int, int]:
    add = dele = 0
    in_hunk = False
    for ln in section.splitlines():
        if ln.startswith("@@"):
            in_hunk = True
            continue
        if not in_hunk:
            continue
        if ln.startswith("+"):
            add += 1
        elif ln.startswith("-"):
            dele += 1
    return add, dele


def _scale(it: int, width: int, max_change: int) -> int:
    return 0 if not it else 1 + (it * (width - 1) // max_change)


def _diffstat(stats: list[tuple[str, int, int]]) -> list[str]:
    name_w = max(len(n) for n, _, _ in stats)
    max_change = max(a + d for _, a, d in stats)
    num_w = len(str(max_change))
    graph_w = MAIL_WIDTH - (name_w + num_w + 6)
    out = []
    for name, add, dele in stats:
        if graph_w <= max_change:
            total = _scale(add + dele, graph_w, max_change)
            if total < 2 and add and dele:
                total = 2
            if add < dele:
                a = _scale(add, graph_w, max_change)
                d = total - a
            else:
                d = _scale(dele, graph_w, max_change)
                a = total - d
        else:
            a, d = add, dele
        out.append(
            f" {name.ljust(name_w)} | {str(add + dele).rjust(num_w)} {'+' * a}{'-' * d}"
        )
    tot_a = sum(a for _, a, _ in stats)
    tot_d = sum(d for _, _, d in stats)
    out.append(
        f" {len(stats)} files changed, {tot_a} insertions(+), {tot_d} deletions(-)"
    )
    return out


def render(patch: str) -> str:
    head, secs, trailer = _sections(patch)
    stats = []
    new_secs = []
    for sec in secs:
        path = re.match(r"diff --git a/(\S+) b/", sec).group(1)  # type: ignore[union-attr]
        if path in SRC:
            sec = _new_file_section(path, SRC[path].read_bytes())
        new_secs.append(sec)
        add, dele = _counts(sec)
        stats.append((path, add, dele))
    head_lines = head.splitlines()
    start = head_lines.index("---") + 1
    end = start
    while (
        end < len(head_lines)
        and head_lines[end].startswith(" ")
        and "|" in head_lines[end]
    ):
        end += 1
    assert head_lines[end].lstrip().split(" ", 1)[1].startswith("files changed"), (
        head_lines[end]
    )
    head_lines[start : end + 1] = _diffstat(stats)
    return "\n".join(head_lines) + "\n" + "".join(new_secs) + trailer


def apply_check() -> int:
    """git apply 0001 then 0002 (--check first) on a scratch upstream copy."""
    git = shutil.which("git")
    if not git:
        print("COULD-NOT-LOOK git not found", file=sys.stderr)
        return 2
    includes = [f"--include={p}" for p in DBGCAP]
    includes.append("--include=drivers/usb/host/xhci-dbgnet.*")
    with tempfile.TemporaryDirectory(prefix="dbgnet-apply-") as tmp:
        tree = Path(tmp)
        for rel in DBGCAP:
            (tree / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(UPSTREAM / rel, tree / rel)
        for patch in (PATCH_1, PATCH):
            for extra in (["--check"], []):
                res = subprocess.run(
                    [git, "-C", str(tree), "apply", *extra, *includes, str(patch)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if res.returncode:
                    print(f"APPLY-FAILED {patch.name}\n{res.stderr}", file=sys.stderr)
                    return 1
        for path, src in SRC.items():
            if (tree / path).read_bytes() != src.read_bytes():
                print(f"APPLIED-DIFFERS {path}", file=sys.stderr)
                return 1
    print(f"APPLIES {PATCH_1.name} + {PATCH.name} -> xhci-dbgnet.{{c,h}} == driver/target/")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", action="store_true")
    g.add_argument("--write", action="store_true")
    g.add_argument("--apply-check", action="store_true")
    args = ap.parse_args()
    cur = PATCH.read_text(encoding="utf-8")
    new = render(cur)
    if args.apply_check:
        if new != cur:
            print(f"OUT-OF-SYNC {PATCH.name}", file=sys.stderr)
            return 1
        return apply_check()
    if args.check:
        if new != cur:
            print(f"OUT-OF-SYNC {PATCH.name}", file=sys.stderr)
            return 1
        print(f"IN-SYNC {PATCH.name}")
        return 0
    if new != cur:
        PATCH.write_text(new, encoding="utf-8")
        print(f"WROTE {PATCH.name}")
    else:
        print(f"IN-SYNC {PATCH.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
