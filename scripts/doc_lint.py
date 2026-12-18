#!/usr/bin/env python3
"""doc_lint.py - require doc comments on every public declaration.

Walks `src/**/*.zig` (skipping `src/test/`, `src/bench*`) and reports public
declarations (`pub fn`, `pub const`, `pub var`) that are not immediately
preceded by a `///` doc comment line.

Usage: python3 scripts/doc_lint.py [repo-root] [--list]
Exit code: 0 if every public declaration is documented, 1 otherwise.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

PUB_DECL = re.compile(r"^\s*pub\s+(?:inline\s+|extern\s+|export\s+|threadlocal\s+)*"
                      r"(?:fn|const|var)\s+([A-Za-z_][A-Za-z0-9_]*)")

# Declarations that are allowed to be undocumented: the test aggregator and
# the module-level re-exports of other modules' aliases are covered by the
# modules themselves.
SKIP_FILES = {"src/root.zig"}  # root.zig is checked, but see ALLOW below

ALLOW = {
    # `pub const x = @import(...)` re-exports are documented at the source.
}


def is_documented(lines: list[str], index: int) -> bool:
    """True if the declaration at `index` has a `///` doc comment above it."""
    j = index - 1
    while j >= 0:
        stripped = lines[j].strip()
        if stripped.startswith("///"):
            return True
        if stripped == "" or stripped.startswith("//!"):
            # Allow a blank line or a module doc between, but not code.
            j -= 1
            continue
        return False
    return False


def check_file(path: Path, root: Path) -> list[tuple[int, str]]:
    lines = path.read_text(encoding="utf-8").splitlines()
    missing: list[tuple[int, str]] = []
    for i, line in enumerate(lines):
        m = PUB_DECL.match(line)
        if not m:
            continue
        name = m.group(1)
        if name in ALLOW:
            continue
        if not is_documented(lines, i):
            missing.append((i + 1, name))
    return missing


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    list_only = "--list" in sys.argv
    root = Path(args[0]).resolve() if args else Path(__file__).resolve().parent.parent
    src = root / "src"
    if not src.is_dir():
        print(f"doc_lint: {src} is not a directory", file=sys.stderr)
        return 1

    files = sorted(
        p for p in src.rglob("*.zig")
        if not p.name.endswith("_test.zig")
        and "test" not in p.relative_to(src).parts
        and "bench" not in p.name
    )

    total_pub = 0
    total_missing = 0
    for path in files:
        rel = path.relative_to(root).as_posix()
        missing = check_file(path, root)
        lines = path.read_text(encoding="utf-8").splitlines()
        total_pub += sum(1 for line in lines if PUB_DECL.match(line))
        total_missing += len(missing)
        if missing:
            print(f"{rel}: {len(missing)} undocumented public declaration(s)")
            for lineno, name in missing:
                if list_only:
                    print(f"  line {lineno}: {name}")
            else:
                print(f"  line {lineno}: {name}")

    documented = total_pub - total_missing
    pct = 100.0 * documented / total_pub if total_pub else 100.0
    print(f"doc_lint: {documented}/{total_pub} public declarations documented ({pct:.1f}%)")
    if total_missing:
        print(f"doc_lint: {total_missing} undocumented declaration(s)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
