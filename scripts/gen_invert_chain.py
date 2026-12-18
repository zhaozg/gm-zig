#!/usr/bin/env python3
"""gen_invert_chain.py - Fermat addition chains for modular inversion.

For a prime modulus `m`, `a^-1 = a^(m-2) mod m`.  Evaluating that exponent with
a fixed addition chain is constant time (the exponent is public, the sequence
of field operations does not depend on `a`) and, in the portable field code
this library uses, about twice as fast as the generic `divstep` binary GCD
that `common.Field.invert` falls back to: a square costs 27 ns and a multiply
38 ns, so a 256-bit exponent is ~255 squares plus a couple of dozen
multiplications.

The chain is a list of steps.  Chain value `v[0]` is the input `a`; step `i`
produces

    v[i + 1] = v[step.base]^(2^step.squarings) * (v[step.multiply_by] or 1)

and the last chain value is the inverse.  `squarings` may be 0 (a plain
multiply), `multiply_by` may be None (a plain squaring sequence).

Two decomposition families are tried and the cheaper one is emitted:

  * `ones` - windows of the form 2^j - 1 (runs of one bits), with the table
    `a^(2^j - 1)` built by repeated squaring and multiplication by `a`.  This
    suits moduli whose `m - 2` is dense in one bits, like the SM2 base field
    prime 2^256 - 2^224 - 2^96 + 2^64 - 1.
  * `odd`  - the classic sliding window over odd windows of width `w`, with
    the odd-multiple table built sequentially.  This suits pseudo-random
    exponents, like the SM2 group order.

Usage: scripts/gen_invert_chain.py [--sq-ns N] [--mul-ns N] [MODULUS ...]

`MODULUS` is a Python integer literal (hex accepted).  With no arguments the
SM2 base field prime and the SM2 group order are generated.  The output is a
Zig table; paste it where the module wants it.
"""

from __future__ import annotations

import argparse
import sys

# SM2 base field prime and SM2 group order.
SM2_P = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
SM2_N = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123


class Chain:
    """An addition chain: `v[0] = a`, one step per produced value."""

    def __init__(self) -> None:
        self.exps = [1]
        self.steps: list[tuple[int, int, int | None]] = []

    def sq(self, base: int, squarings: int) -> int:
        assert squarings >= 1
        self.exps.append(self.exps[base] << squarings)
        self.steps.append((base, squarings, None))
        return len(self.exps) - 1

    def mul(self, base: int, squarings: int, by: int) -> int:
        self.exps.append((self.exps[base] << squarings) + self.exps[by])
        self.steps.append((base, squarings, by))
        return len(self.exps) - 1

    def cost(self, sq_ns: float, mul_ns: float) -> float:
        sq, mul = self.counts()
        return sq * sq_ns + mul * mul_ns

    def counts(self) -> tuple[int, int]:
        sq = sum(s for _, s, _ in self.steps)
        mul = sum(1 for _, _, m in self.steps if m is not None)
        return sq, mul


def bits_of(e: int) -> str:
    return bin(e)[2:]


def decompose(bits: str, table_widths: list[int] | None, odd_width: int | None,
              mul_weight: float = 1.0) -> list[tuple[int, int, int]]:
    """Split `bits` into `(start, width, value)` windows, most significant first.

    `table_widths` allows the all-ones windows `2^j - 1` for `j` in that list,
    `odd_width` allows any odd window of that width or narrower.  A single one
    bit is always allowed.  Each window is charged `mul_weight` and credited
    the squarings it saves, so with `mul_weight = mul_ns / sq_ns` the split
    minimises the wall-clock cost of the exponentiation (the squaring count is
    `len(bits) - width_of_the_first_window`).
    """
    n = len(bits)
    inf = float("inf")
    # best[i] = (score, next position) for the best split of bits[i:]
    best: list[tuple[float, int]] = [(inf, n)] * (n + 1)
    best[n] = (0.0, n)
    pick: list[tuple[int, int] | None] = [None] * (n + 1)

    for i in range(n - 1, -1, -1):
        if bits[i] == "0":
            best[i] = best[i + 1]
            continue
        scored: list[tuple[float, int, tuple[int, int]]] = []
        for width in range(1, n - i + 1):
            chunk = bits[i : i + width]
            if chunk[-1] != "1":
                continue
            value = int(chunk, 2)
            allowed = width == 1
            if table_widths is not None and width in table_widths and value == (1 << width) - 1:
                allowed = True
            if odd_width is not None and width <= odd_width:
                allowed = True
            if not allowed:
                continue
            score = best[i + width][0] + mul_weight - width
            scored.append((score, width, (width, value)))
        if not scored:
            continue  # unreachable: width 1 is always allowed
        score, width, win = min(scored, key=lambda t: (t[0], -t[1]))
        best[i] = (score, i + width)
        pick[i] = win

    out: list[tuple[int, int, int]] = []
    i = 0
    while i < n:
        if bits[i] == "0":
            i += 1
            continue
        win = pick[i]
        assert win is not None, "no decomposition"
        out.append((i, win[0], win[1]))
        i += win[0]
    return out


def chain_ones(e: int, max_width: int, mul_weight: float = 1.0) -> Chain:
    bits = bits_of(e)
    wins = decompose(bits, list(range(1, max_width + 1)), None, mul_weight)

    # Table: t[j] = a^(2^j - 1), one multiply each.
    chain = Chain()
    table = {1: 0}
    widest = max(value for _, _, value in wins)
    if widest > 1:
        prev = 0
        for j in range(2, widest.bit_length() + 1):
            prev = chain.mul(prev, 1, 0)
            table[2**j - 1] = prev

    acc = table[wins[0][2]]
    end = wins[0][0] + wins[0][1]
    for start, width, value in wins[1:]:
        acc = chain.mul(acc, start + width - end, table[value])
        end = start + width
    assert chain.exps[acc] == e, "chain does not compute the exponent"
    return chain


def chain_odd(e: int, width: int, mul_weight: float = 1.0) -> Chain:
    bits = bits_of(e)
    wins = decompose(bits, None, width, mul_weight)

    chain = Chain()
    needed = sorted({value for _, _, value in wins if value != 1})
    table = {1: 0}
    if needed:
        a2 = chain.sq(0, 1)
        prev = 0  # a^1
        for u in range(3, needed[-1] + 1, 2):
            prev = chain.mul(prev, 0, a2)
            table[u] = prev

    acc = table[wins[0][2]]
    end = wins[0][0] + wins[0][1]
    for start, width, value in wins[1:]:
        acc = chain.mul(acc, start + width - end, table[value])
        end = start + width
    assert chain.exps[acc] == e, "chain does not compute the exponent"
    return chain


def best_chain(m: int, sq_ns: float, mul_ns: float) -> tuple[str, Chain]:
    e = m - 2
    candidates: list[tuple[str, Chain]] = []
    mul_weight = mul_ns / sq_ns
    for max_width in range(2, 17):
        candidates.append((f"ones K={max_width}", chain_ones(e, max_width, mul_weight)))
    for width in range(2, 7):
        candidates.append((f"odd w={width}", chain_odd(e, width, mul_weight)))
    return min(candidates, key=lambda c: c[1].cost(sq_ns, mul_ns))


def emit(m: int, name: str, chain: Chain, sq_ns: float, mul_ns: float) -> str:
    """The Zig table only; `main` reports the summary on stderr."""
    lines = ["const inversion_chain = [_]common.ChainStep{"]
    for base, squarings, by in chain.steps:
        by_s = "null" if by is None else str(by)
        lines.append(f"    .{{ .base = {base}, .squarings = {squarings}, .multiply_by = {by_s} }},")
    lines.append("};")
    return "\n".join(lines)


def self_test() -> None:
    """The generated chains multiply out to `m - 2` in exact arithmetic."""
    p256 = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
    for m in (SM2_P, SM2_N, p256):
        for sq_ns, mul_ns in ((26.8, 37.6), (30.0, 38.0)):
            name, chain = best_chain(m, sq_ns, mul_ns)
            assert chain.exps[-1] == m - 2, f"{name} chain for 0x{m:x} is wrong"
            # Every step may only refer to values produced before it.
            for i, (base, _squarings, by) in enumerate(chain.steps):
                assert base <= i and (by is None or by <= i), "forward reference"
    print("self-test: chains reproduce m - 2", file=sys.stderr)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--sq-ns", type=float, default=26.8, help="cost of one field squaring")
    ap.add_argument("--mul-ns", type=float, default=37.6, help="cost of one field multiply")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("moduli", nargs="*", type=lambda s: int(s, 0))
    args = ap.parse_args()

    if args.self_test:
        self_test()
    if not args.moduli:
        args.moduli = [SM2_P, SM2_N]
    for m in args.moduli:
        name, chain = best_chain(m, args.sq_ns, args.mul_ns)
        sq, mul = chain.counts()
        print(
            f"modulus 0x{m:064x}: {name}, {sq} squarings + {mul} multiplies, "
            f"{len(chain.steps)} steps, {chain.cost(args.sq_ns, args.mul_ns) / 1000:.2f} us",
            file=sys.stderr,
        )
        print(emit(m, name, chain, args.sq_ns, args.mul_ns))
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
