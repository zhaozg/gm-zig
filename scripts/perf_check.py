#!/usr/bin/env python3
"""perf_check.py - detect performance regressions against a stored baseline.

Reads the JSON emitted by `bench --json` (see `src/bench.zig` `runJson`) and
compares each benchmark's mean per-run time with a baseline document captured
on the same machine (CI keeps the baseline in the Actions cache).

Usage:
  python3 scripts/perf_check.py --current current.json --baseline baseline.json
  python3 scripts/perf_check.py --bench zig-out/bin/bench --filter SM4 --baseline baseline.json
  python3 scripts/perf_check.py --current current.json --update bench-baseline.json

Exit code: 0 if no benchmark regressed beyond the threshold, 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

# Metrics tracked: the mean is stable enough with zBench's 2s budget, but the
# median-ish p75 is less sensitive to a single scheduling hiccup, so both are
# checked and the worse ratio wins.
METRICS = ("mean", "p75")


def load(path: Path) -> dict:
    doc = json.loads(path.read_text(encoding="utf-8"))
    benchmarks = doc.get("benchmarks")
    if not isinstance(benchmarks, list):
        raise SystemExit(f"perf_check: {path} has no 'benchmarks' array")
    return {entry["name"].strip(): entry for entry in benchmarks}


def run_bench(binary: str, filter_pattern: str | None) -> dict:
    cmd = [binary, "--json"]
    if filter_pattern:
        cmd += ["--filter", filter_pattern]
    print(f"perf_check: running {' '.join(cmd)}", file=sys.stderr)
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    doc = json.loads(proc.stdout)
    return {entry["name"].strip(): entry for entry in doc["benchmarks"]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--current", type=Path, help="JSON captured from `bench --json`")
    ap.add_argument("--bench", help="run this bench binary instead of reading --current")
    ap.add_argument("--filter", help="pattern passed to the bench binary")
    ap.add_argument("--baseline", type=Path, help="baseline JSON to compare against")
    ap.add_argument("--threshold", type=float, default=1.5,
                    help="fail when current/baseline exceeds this ratio (default 1.5)")
    ap.add_argument("--update", type=Path, help="write the current results to this file as the new baseline")
    args = ap.parse_args()

    if args.current:
        current = load(args.current)
    elif args.bench:
        current = run_bench(args.bench, args.filter)
    else:
        ap.error("either --current or --bench is required")

    if args.update:
        args.update.write_text(json.dumps({
            "tool": "gm-zig bench",
            "source": "perf_check.py --update",
            "benchmarks": list(current.values()),
        }, indent=2) + "\n", encoding="utf-8")
        print(f"perf_check: wrote baseline with {len(current)} benchmarks to {args.update}")

    if not args.baseline or not args.baseline.exists():
        print("perf_check: no baseline yet - nothing to compare (this run becomes the baseline)")
        return 0

    baseline = load(args.baseline)
    regressions: list[str] = []
    improvements: list[str] = []
    missing = sorted(set(baseline) - set(current))
    compared = 0

    print(f"{'benchmark':<26} {'baseline':>12} {'current':>12} {'ratio':>7}")
    print("-" * 62)
    for name in sorted(set(baseline) & set(current)):
        base = baseline[name]
        cur = current[name]
        ratios = []
        for metric in METRICS:
            b = base.get(metric) or 0
            c = cur.get(metric) or 0
            if b > 0 and c > 0:
                ratios.append(c / b)
        if not ratios:
            continue
        compared += 1
        ratio = max(ratios)
        base_val = base.get("mean", 0)
        cur_val = cur.get("mean", 0)
        flag = ""
        if ratio > args.threshold:
            flag = "  <-- REGRESSION"
            regressions.append(f"{name}: {ratio:.2f}x (baseline {base_val} ns, current {cur_val} ns)")
        elif ratio < 1 / args.threshold:
            flag = "  (faster)"
            improvements.append(f"{name}: {1 / ratio:.2f}x faster")
        print(f"{name:<26} {base_val:>12} {cur_val:>12} {ratio:>6.2f}x{flag}")

    print("-" * 62)
    print(f"perf_check: compared {compared} benchmark(s), {len(missing)} in baseline but not in this run"
          + (f" ({', '.join(missing)})" if missing else ""))
    for note in improvements:
        print(f"perf_check: faster: {note}")

    if regressions:
        print(f"perf_check: {len(regressions)} regression(s) over {args.threshold}x:", file=sys.stderr)
        for r in regressions:
            print(f"  {r}", file=sys.stderr)
        return 1

    print(f"perf_check: OK (no regression over {args.threshold}x)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
