"""Z3 SMT formal invariant verification for moonbt protocol laws."""

from __future__ import annotations

import z3


def prove(name: str, formula) -> None:
    s = z3.Solver()
    s.add(z3.Not(formula))
    res = s.check()
    if res != z3.unsat:
        raise AssertionError(f"Z3 proof FAILED for {name}: {res} model={s.model()}")
    print(f"  {name}: PROVED (UNSAT)")


def main() -> int:
    # 1. BEP-3 v1 piece digest slice stays strictly within `pieces` array
    idx, count, plen = z3.Ints("idx count plen")
    prove(
        "piece_digest_slice_bounds",
        z3.Implies(
            z3.And(count >= 0, idx >= 0, idx < count, plen == count * 20),
            z3.And(idx * 20 >= 0, idx * 20 + 20 <= plen),
        ),
    )

    # 2. Kademlia XOR distance metric axioms on 160-bit NodeIds
    a, b, c = z3.BitVecs("a b c", 160)
    prove("kademlia_xor_identity", (a ^ a) == 0)
    prove("kademlia_xor_symmetry", (a ^ b) == (b ^ a))
    prove("kademlia_xor_triangle", z3.ULE(a ^ c, (a ^ b) | (b ^ c)))

    # 3. BEP-42 CRC32C 21-bit prefix mask invariance under arbitrary low 3 rand bits
    crc, r1, r2 = z3.BitVecs("crc r1 r2", 32)
    b2_1 = (z3.LShR(crc, 8) & 0xF8) | (r1 & 0x07)
    b2_2 = (z3.LShR(crc, 8) & 0xF8) | (r2 & 0x07)
    prove("bep42_21bit_prefix_invariant", (b2_1 & 0xF8) == (b2_2 & 0xF8))

    # 4. uTP LEDBAT cwnd clamping law
    raw_next, min_c, max_c = z3.Ints("raw_next min_c max_c")
    clamped = z3.If(raw_next < min_c, min_c, z3.If(raw_next > max_c, max_c, raw_next))
    prove(
        "ledbat_cwnd_clamped_bounds",
        z3.Implies(
            z3.And(min_c > 0, min_c <= max_c),
            z3.And(clamped >= min_c, clamped <= max_c),
        ),
    )

    # 5. Peer wire frame payload length conservation
    total, payload = z3.Ints("total payload")
    prove(
        "peer_wire_frame_len_conservation",
        z3.Implies(
            z3.And(payload >= 0, total == payload + 4),
            z3.And(total >= 4, total - 4 == payload),
        ),
    )

    print("Z3 FORMAL OK: 7/7 theorems PROVED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
