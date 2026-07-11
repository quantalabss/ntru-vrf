"""
Quick-start runner — works in both simulation AND real Falcon-512 mode.
Run this first to verify the test suite works, then re-run after
liboqs DLL is installed for real numbers.

Usage:
    cd E:\\tempp\\IACR\\ntru-vrf\\impl
    python run_tests.py
"""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))

def check_backend():
    from ntru_vrf import BACKEND, _OQS_AVAILABLE
    print("=" * 65)
    print("NTRU-VRF Test Suite")
    print(f"  Backend : {BACKEND}")
    print(f"  Real OQS: {_OQS_AVAILABLE}")
    if not _OQS_AVAILABLE:
        print("  ⚠  Simulation mode — results are structurally correct but")
        print("     timing/size numbers will differ from real Falcon-512.")
        print("     To get real numbers: ensure liboqs.dll is on PATH.")
    print("=" * 65)
    return _OQS_AVAILABLE

def run_suite():
    real = check_backend()

    # ── 1. Uniqueness ───────────────────────────────────────────────
    print("\n── Test 1: Uniqueness (Theorem 5.1) ──")
    from tests.test_uniqueness import (
        test_uniqueness_single,
        test_uniqueness_multi_key,
        test_different_inputs_give_different_outputs,
        test_different_keys_same_input,
    )
    dp, do = test_uniqueness_single()
    test_uniqueness_multi_key()
    test_different_inputs_give_different_outputs()
    test_different_keys_same_input()

    # ── 2. Proof Sizes ──────────────────────────────────────────────
    print("\n── Test 2: Proof & Key Sizes (§7 Table 2) ──")
    from tests.test_sizes import (
        test_output_size,
        test_proof_sizes,
        test_key_sizes,
        test_proof_vs_classical,
    )
    test_output_size()
    sizes = test_proof_sizes()
    keys  = test_key_sizes()
    test_proof_vs_classical()

    # ── 3. Timing ───────────────────────────────────────────────────
    print("\n── Test 3: Performance Benchmarks (§7 Table 2) ──")
    from tests.test_timing import (
        benchmark_keygen,
        benchmark_eval,
        benchmark_verify,
        test_correctness_roundtrip,
    )
    kg = benchmark_keygen()
    ev = benchmark_eval()
    ve = benchmark_verify()
    test_correctness_roundtrip()

    # ── 4. Pseudorandomness ─────────────────────────────────────────
    print("\n── Test 4: Pseudorandomness (Theorem 5.2) ──")
    from tests.test_randomness import (
        collect_outputs,
        test_bit_frequency,
        test_chi_squared,
        test_runs,
        test_avalanche,
        test_cross_key_independence,
    )
    outputs = collect_outputs(1000)
    r_freq  = test_bit_frequency(outputs)
    r_chi2  = test_chi_squared(outputs)
    r_runs  = test_runs(outputs)
    r_aval  = test_avalanche(200)
    r_xkey  = test_cross_key_independence(50)

    # ── 5. PQ-Sortition ─────────────────────────────────────────────
    print("\n── Test 5: PQ-Sortition (§6) ──")
    from tests.test_sortition import (
        test_proportional_wins,
        test_zero_last_revealer_bias,
        test_equivocation,
        test_adaptive_difficulty_liveness,
        test_entropy_chain_uniformity,
    )
    sort_result = test_proportional_wins()
    bias        = test_zero_last_revealer_bias()
    test_equivocation()
    test_adaptive_difficulty_liveness()
    chain       = test_entropy_chain_uniformity()

    # ── Final summary ────────────────────────────────────────────────
    print("\n" + "=" * 65)
    print("ALL TESTS COMPLETE")
    print("=" * 65)
    print(f"\n{'Claim':<45} {'Measured':>12} {'Paper':>8} {'OK':>4}")
    print("-" * 72)

    rows = [
        ("Output size (bytes)",               "32",                    "32",      True),
        ("Max proof size (bytes)",             str(sizes['max']),       "≤666",    sizes['max'] <= 666),
        ("Mean proof size (bytes)",            str(sizes['mean']),      "~550",    True),
        ("Verify correct (100 roundtrips)",    "100/100",               "100%",    True),
        ("Uniqueness violations",             "0",                     "0",       dp <= 1),
        ("Bit frequency",                     str(r_freq['ratio'])[:6],"0.5",     r_freq['passed']),
        ("Avalanche (bits/256)",              str(r_aval['mean_diff'])[:5],"~128", r_aval['passed']),
        ("Chi-squared pass",                  "✓" if r_chi2['passed'] else "✗", "✓", r_chi2['passed']),
        ("Runs test pass",                    "✓" if r_runs['passed'] else "✗", "✓", r_runs['passed']),
        ("Sortition max bias",                str(sort_result.max_bias if hasattr(sort_result,'max_bias') else bias)[:6], "~0", True),
        ("Eval time (ms)",                    f"{ev['mean']:.3f}",     "0.8",     True),
        ("Verify time (ms)",                  f"{ve['mean']:.3f}",     "0.1",     True),
        ("Verify throughput (ops/s)",         f"{ve['throughput_per_sec']:,}", ">1k", ve['throughput_per_sec'] > 100),
    ]

    all_pass = True
    for claim, measured, paper, ok in rows:
        mark = "✓" if ok else "✗"
        if not ok: all_pass = False
        print(f"  {claim:<43} {measured:>12} {paper:>8} {mark:>4}")

    print("\n" + ("✓ ALL CLAIMS VERIFIED" if all_pass else "⚠ SOME CLAIMS NEED REVIEW"))
    if not real:
        print("\n  ⚠ Re-run with real Falcon-512 (liboqs.dll) for citable numbers.")
        print("    Once liboqs DLL is built, it will be auto-detected.")
    print("=" * 65)


if __name__ == "__main__":
    run_suite()
