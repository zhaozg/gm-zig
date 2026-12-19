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
  document makes that visible, and the median ratio across all rows tells the
  runner drift ("everything 1.12x") apart from a single row that moved.

The baseline is only as good as its freshness, so `--update` stamps the cpu and
the commit (`$GITHUB_SHA`) it was captured on and the comparison prints them.

Usage:
  python3 scripts/perf_check.py --current current.json --baseline baseline.json
  python3 scripts/perf_check.py --bench zig-out/bin/bench --filter SM4 --baseline baseline.json
  python3 scripts/perf_check.py --current current.json --update bench-baseline.json

Exit code: 0 if no benchmark regressed beyond the threshold, 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import os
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


def _split(doc: dict, path: Path | str) -> tuple[dict, dict]:
    benchmarks = doc.get("benchmarks")
    if not isinstance(benchmarks, list):
        raise SystemExit(f"perf_check: {path} has no 'benchmarks' array")
    meta = {"cpu": doc.get("cpu"), "commit": doc.get("commit")}
    return ({entry["name"].strip(): entry for entry in benchmarks}, meta)


def load(path: Path) -> tuple[dict, dict]:
    """Return the benchmarks keyed by name, and the document's metadata."""
    return _split(json.loads(path.read_text(encoding="utf-8")), path)


def run_bench(binary: str, filter_pattern: str | None) -> tuple[dict, dict]:
    cmd = [binary, "--json"]
    if filter_pattern:
        cmd += ["--filter", filter_pattern]
    print(f"perf_check: running {' '.join(cmd)}", file=sys.stderr)
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return _split(json.loads(proc.stdout), binary)


def describe(meta: dict) -> str:
    parts = []
    if meta.get("commit"):
        parts.append(f"commit {str(meta['commit'])[:7]}")
    if meta.get("cpu"):
        parts.append(f"cpu '{meta['cpu']}'")
    return ", ".join(parts)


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
        current, cur_meta = load(args.current)
    elif args.bench:
        current, cur_meta = run_bench(args.bench, args.filter)
    else:
        ap.error("either --current or --bench is required")

    if args.update:
        args.update.write_text(json.dumps({
            "tool": "gm-zig bench",
            "source": "perf_check.py --update",
            **({"cpu": cur_meta["cpu"]} if cur_meta.get("cpu") else {}),
            # Which commit the numbers belong to: without it a stale baseline is
            # indistinguishable from a fresh one, and a row that "regressed" may
            # simply predate an intentional change.
            **({"commit": os.environ["GITHUB_SHA"]} if os.environ.get("GITHUB_SHA") else {}),
            "benchmarks": list(current.values()),
        }, indent=2) + "\n", encoding="utf-8")
        print(f"perf_check: wrote baseline with {len(current)} benchmarks to {args.update}")

    if not args.baseline or not args.baseline.exists():
        print("perf_check: no baseline yet - nothing to compare (this run becomes the baseline)")
        return 0

    baseline, base_meta = load(args.baseline)
    if base_meta.get("cpu") and cur_meta.get("cpu") and base_meta["cpu"] != cur_meta["cpu"]:
        msg = (f"baseline was captured on '{base_meta['cpu']}', this run on "
               f"'{cur_meta['cpu']}': every ratio below includes the machine "
               "difference, so read the median at the bottom before calling "
               "one row a regression")
        if args.cpu_strict:
            print(f"perf_check: ERROR: {msg}", file=sys.stderr)
            return 1
        print(f"perf_check: warning: {msg}", file=sys.stderr)
    if describe(base_meta):
        print(f"perf_check: baseline from {describe(base_meta)}")

    regressions: list[str] = []
    improvements: list[str] = []
    missing = sorted(set(baseline) - set(current))
    # Rows that exist only in this run: a benchmark added after the baseline was
    # last written is ungated until someone refreshes it. Silent would mean a
    # new row could regress freely, so it is reported.
    untracked = sorted(set(current) - set(baseline))
    compared = 0
    too_small = 0
    gated: list[float] = []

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
        else:
            gated.append(ratio)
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
    if untracked:
        print(f"perf_check: {len(untracked)} row(s) not in the baseline, not gated "
              f"({', '.join(untracked)}) - re-baseline to cover them")
    if too_small:
        print(f"perf_check: {too_small} benchmark(s) below the {args.min_ns:g} ns timer floor, not gated "
              "(their mean is zBench's own clock reads, not the code under test)")
    if len(gated) >= 3:
        # A different runner moves the whole suite; a change in the code moves
        # one or two rows. The median separates the two at a glance.
        gated.sort()
        median = gated[len(gated) // 2]
        print(f"perf_check: median ratio {median:.2f}x over the {len(gated)} gated rows"
              + (" (a uniform shift is the machine, not the code)" if abs(median - 1) > 0.05 else ""))
    for note in improvements:
        print(f"perf_check: faster: {note}")

    if regressions:
        print(f"perf_check: {len(regressions)} regression(s) over {args.threshold}x:", file=sys.stderr)
        for r in regressions:
            print(f"  {r}", file=sys.stderr)
        print("perf_check: if a shift is intended (an optimisation that trades one "
              "row for another, or a change of CI hardware), re-baseline it in the "
              f"same commit: perf_check.py --current <bench-current.json> "
              f"--update {args.baseline}", file=sys.stderr)
        return 1

    print(f"perf_check: OK (no regression over {args.threshold}x)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
