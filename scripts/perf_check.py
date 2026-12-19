#!/usr/bin/env python3
"""perf_check.py - detect performance regressions against a stored baseline.

Reads the JSON emitted by `bench --json` (see `src/bench.zig` `runJson`) and
compares each benchmark's mean per-run time with a baseline document captured
on the same machine (CI keeps the baseline in the Actions cache).

Two things the comparison has to be told about, both learned from CI:

* zBench times every single iteration with two `Timestamp.now` calls, so a row
  whose mean is below roughly 100 ns is measuring the clock, not the code. A
  one-block SM4 row was gated at 17 ns and "regressed" to 24 ns when the CI
  runner changed CPU. Rows below `--min-ns` are printed but never gated.
* CI's `ubuntu-latest` is a pool of different CPUs. A run on another model
  moves every row by 20-30%, which is not a regression; the `cpu` field in the
  document makes that visible.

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

# Below this the measurement is the benchmark harness, not the benchmark: each
# iteration is wrapped in two `Timestamp.now` calls that cost ~17-30 ns on the
# machines CI uses, and the work under test is either comparable to that or
# (as with a dead-store-eliminated 16-byte SM4 block) shorter than it.
DEFAULT_MIN_NS = 100.0


def load(path: Path) -> tuple[dict, str | None]:
    """Return the benchmarks keyed by name, and the document's `cpu` field."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    benchmarks = doc.get("benchmarks")
    if not isinstance(benchmarks, list):
        raise SystemExit(f"perf_check: {path} has no 'benchmarks' array")
    return ({entry["name"].strip(): entry for entry in benchmarks}, doc.get("cpu"))


def run_bench(binary: str, filter_pattern: str | None) -> tuple[dict, str | None]:
    cmd = [binary, "--json"]
    if filter_pattern:
        cmd += ["--filter", filter_pattern]
    print(f"perf_check: running {' '.join(cmd)}", file=sys.stderr)
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    doc = json.loads(proc.stdout)
    return ({entry["name"].strip(): entry for entry in doc["benchmarks"]}, doc.get("cpu"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--current", type=Path, help="JSON captured from `bench --json`")
    ap.add_argument("--bench", help="run this bench binary instead of reading --current")
    ap.add_argument("--filter", help="pattern passed to the bench binary")
    ap.add_argument("--baseline", type=Path, help="baseline JSON to compare against")
    ap.add_argument("--threshold", type=float, default=1.5,
                    help="fail when current/baseline exceeds this ratio (default 1.5)")
    ap.add_argument("--min-ns", type=float, default=DEFAULT_MIN_NS,
                    help="never gate a benchmark whose mean is below this many "
                         "nanoseconds: at that scale zBench times its own two "
                         f"clock reads (default {DEFAULT_MIN_NS:g})")
    ap.add_argument("--cpu-strict", action="store_true",
                    help="also fail when the baseline and the current run were "
                         "captured on different CPUs (default: warn)")
    ap.add_argument("--update", type=Path, help="write the current results to this file as the new baseline")
    args = ap.parse_args()

    if args.current:
        current, cur_cpu = load(args.current)
    elif args.bench:
        current, cur_cpu = run_bench(args.bench, args.filter)
    else:
        ap.error("either --current or --bench is required")

    if args.update:
        args.update.write_text(json.dumps({
            "tool": "gm-zig bench",
            "source": "perf_check.py --update",
            **({"cpu": cur_cpu} if cur_cpu else {}),
            "benchmarks": list(current.values()),
        }, indent=2) + "\n", encoding="utf-8")
        print(f"perf_check: wrote baseline with {len(current)} benchmarks to {args.update}")

    if not args.baseline or not args.baseline.exists():
        print("perf_check: no baseline yet - nothing to compare (this run becomes the baseline)")
        return 0

    baseline, base_cpu = load(args.baseline)
    if base_cpu and cur_cpu and base_cpu != cur_cpu:
        msg = (f"baseline was captured on '{base_cpu}', this run on '{cur_cpu}': "
               "every ratio below includes the machine difference")
        if args.cpu_strict:
            print(f"perf_check: ERROR: {msg}", file=sys.stderr)
            return 1
        print(f"perf_check: warning: {msg}", file=sys.stderr)

    regressions: list[str] = []
    improvements: list[str] = []
    missing = sorted(set(baseline) - set(current))
    compared = 0
    too_small = 0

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
        if min(base_val, cur_val) < args.min_ns:
            # Timed region is shorter than the harness's own timer overhead.
            too_small += 1
            flag = "  (n/a: below the timer floor)"
        elif ratio > args.threshold:
            flag = "  <-- REGRESSION"
            regressions.append(f"{name}: {ratio:.2f}x (baseline {base_val} ns, current {cur_val} ns)")
        elif ratio < 1 / args.threshold:
            flag = "  (faster)"
            improvements.append(f"{name}: {1 / ratio:.2f}x faster")
        print(f"{name:<26} {base_val:>12} {cur_val:>12} {ratio:>6.2f}x{flag}")

    print("-" * 62)
    print(f"perf_check: compared {compared} benchmark(s), {len(missing)} in baseline but not in this run"
          + (f" ({', '.join(missing)})" if missing else ""))
    if too_small:
        print(f"perf_check: {too_small} benchmark(s) below the {args.min_ns:g} ns timer floor, not gated "
              "(their mean is zBench's own clock reads, not the code under test)")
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
