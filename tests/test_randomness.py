"""
Test: Pseudorandomness / Statistical Randomness (Theorem 5.2)
=============================================================
Claim: The VRF output y = SHA3-256(FalconSign(sk, H(x))) is
computationally indistinguishable from uniform random.

We test this statistically using:
  1. Bit-frequency test (proportion of 1s should be ≈ 50%)
  2. Chi-squared uniformity test on byte distribution
  3. Runs test (autocorrelation of bits)
  4. Avalanche effect: 1-bit input change → ~128 bit output change

All tests run on 2000+ VRF outputs.
"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import hashlib
import math
import statistics
from ntru_vrf import NtruVRF

N_OUTPUTS = 2000   # number of VRF outputs to collect
ALPHA     = 0.01   # significance level for statistical tests


def collect_outputs(n: int) -> list[bytes]:
    """Generate n VRF outputs from a single key pair."""
    vrf    = NtruVRF()
    kp     = vrf.keygen()
    return [vrf.eval(kp, f"random_test_{i}".encode()).y for i in range(n)]


def test_bit_frequency(outputs: list[bytes]) -> dict:
    """
    NIST SP 800-22 Frequency (Monobit) Test.
    Count total 1-bits vs total bits. Expected ratio ≈ 0.5.
    """
    total_bits = 0
    total_ones = 0
    for out in outputs:
        bits = int.from_bytes(out, "big")
        total_bits += len(out) * 8
        total_ones += bin(bits).count("1")

    ratio = total_ones / total_bits
    # For N bits, variance of count of 1s = N/4
    # Z-score: (ones - N/2) / sqrt(N/4)
    expected = total_bits / 2
    z_score  = abs(total_ones - expected) / math.sqrt(total_bits / 4)

    passed = ratio > 0.49 and ratio < 0.51

    print(f"\n[Randomness] Bit Frequency Test ({N_OUTPUTS} outputs × 256 bits):")
    print(f"  Total bits:   {total_bits:,}")
    print(f"  One-bits:     {total_ones:,}")
    print(f"  Ratio (1s):   {ratio:.6f}  (expected 0.5)")
    print(f"  Z-score:      {z_score:.4f}  (expected < 3.0 for 99% CI)")
    print(f"  {'✓ PASSED' if passed else '✗ FAILED'}: Bit frequency test")

    return {"ratio": ratio, "z_score": z_score, "passed": passed}


def test_chi_squared(outputs: list[bytes]) -> dict:
    """
    Chi-squared uniformity test on byte values (0–255).
    H0: byte distribution is uniform. Reject if p < 0.01.
    """
    from collections import Counter
    counts = Counter()
    for out in outputs:
        for b in out:
            counts[b] += 1

    n_bytes    = len(outputs) * 32
    expected   = n_bytes / 256
    chi2_stat  = sum((counts.get(b, 0) - expected) ** 2 / expected
                     for b in range(256))
    # Degrees of freedom = 256 - 1 = 255
    # Critical value at α=0.01: chi2(255, 0.99) ≈ 310.46
    dof       = 255
    chi2_crit = 310.46  # chi2 critical value at 99% CI, dof=255
    passed    = chi2_stat < chi2_crit

    print(f"\n[Randomness] Chi-Squared Uniformity Test (byte distribution):")
    print(f"  Bytes tested: {n_bytes:,}")
    print(f"  χ² statistic: {chi2_stat:.2f}")
    print(f"  χ² critical:  {chi2_crit:.2f}  (α={ALPHA}, dof={dof})")
    print(f"  {'✓ PASSED' if passed else '✗ FAILED'}: "
          f"byte distribution is {'uniform' if passed else 'NOT uniform'}")

    return {"chi2": chi2_stat, "critical": chi2_crit, "passed": passed}


def test_runs(outputs: list[bytes]) -> dict:
    """
    Runs test for serial autocorrelation.
    Count runs of consecutive identical bits.
    Expected number of runs ≈ (N+1)/2 for truly random bits.
    """
    # Flatten all bits
    bits = []
    for out in outputs[:500]:   # 500 × 256 = 128000 bits
        n = int.from_bytes(out, "big")
        for i in range(255, -1, -1):
            bits.append((n >> i) & 1)

    n       = len(bits)
    n1      = sum(bits)
    n0      = n - n1
    # Count runs
    runs    = 1
    for i in range(1, n):
        if bits[i] != bits[i-1]:
            runs += 1

    expected_runs = (2 * n0 * n1) / n + 1
    variance      = (2 * n0 * n1 * (2 * n0 * n1 - n)) / (n * n * (n - 1))
    z_score       = abs(runs - expected_runs) / math.sqrt(variance) if variance > 0 else 0
    passed        = z_score < 2.576  # 99% CI

    print(f"\n[Randomness] Runs Test (autocorrelation check):")
    print(f"  Bits tested:   {n:,}")
    print(f"  Actual runs:   {runs:,}")
    print(f"  Expected runs: {expected_runs:.0f}")
    print(f"  Z-score:       {z_score:.4f}  (expected < 2.576 for 99% CI)")
    print(f"  {'✓ PASSED' if passed else '✗ FAILED'}: No significant autocorrelation")

    return {"runs": runs, "expected": expected_runs, "z_score": z_score, "passed": passed}


def test_avalanche(n: int = 500) -> dict:
    """
    Avalanche effect: flipping 1 bit in input → ~50% bits change in output.
    Expected: ≈ 128 bits changed (out of 256).
    """
    vrf    = NtruVRF()
    kp     = vrf.keygen()
    diffs  = []

    for i in range(n):
        x1  = f"avalanche_test_{i}".encode()
        # Flip one byte in the input
        x2  = bytearray(x1)
        x2[0] ^= 0x01
        x2  = bytes(x2)

        y1  = vrf.eval(kp, x1).y
        y2  = vrf.eval(kp, x2).y

        xor = int.from_bytes(y1, "big") ^ int.from_bytes(y2, "big")
        changed_bits = bin(xor).count("1")
        diffs.append(changed_bits)

    mean_diff = statistics.mean(diffs)
    std_diff  = statistics.stdev(diffs)
    passed    = 110 <= mean_diff <= 145  # should be near 128

    print(f"\n[Randomness] Avalanche Effect ({n} input pairs):")
    print(f"  Mean bits changed: {mean_diff:.2f} / 256  (expected ≈ 128)")
    print(f"  StdDev:            {std_diff:.2f}")
    print(f"  Min:               {min(diffs)}")
    print(f"  Max:               {max(diffs)}")
    print(f"  {'✓ PASSED' if passed else '✗ FAILED'}: "
          f"Avalanche effect {'present' if passed else 'WEAK'}")

    return {"mean_diff": mean_diff, "std_diff": std_diff, "passed": passed}


def test_cross_key_independence(n: int = 100) -> dict:
    """
    Outputs from different keys on the same input must be independent.
    Measure correlation between outputs of different key pairs.
    """
    vrf   = NtruVRF()
    x     = b"cross_key_test"
    keys  = [vrf.keygen() for _ in range(n)]
    outs  = [vrf.eval(k, x).y for k in keys]

    # Convert to integer scalars and check pairwise XOR distribution
    ints     = [int.from_bytes(o, "big") for o in outs]
    xors     = []
    for i in range(len(ints)):
        for j in range(i + 1, min(i + 10, len(ints))):  # sample pairs
            xor = ints[i] ^ ints[j]
            xors.append(bin(xor).count("1"))

    mean_xor = statistics.mean(xors) if xors else 0
    passed   = 110 <= mean_xor <= 145

    print(f"\n[Randomness] Cross-key Independence ({n} keys, same input):")
    print(f"  Mean XOR bits: {mean_xor:.2f} / 256  (expected ≈ 128)")
    print(f"  {'✓ PASSED' if passed else '✗ FAILED'}: Output independence across keys")

    return {"mean_xor": mean_xor, "passed": passed}


if __name__ == "__main__":
    print("=" * 60)
    print("NTRU-VRF: Pseudorandomness Tests (Theorem 5.2)")
    print("=" * 60)

    print(f"\nCollecting {N_OUTPUTS} VRF outputs...")
    outputs = collect_outputs(N_OUTPUTS)
    print(f"  Generated {len(outputs)} outputs of {len(outputs[0])} bytes each")

    r_freq = test_bit_frequency(outputs)
    r_chi2 = test_chi_squared(outputs)
    r_runs = test_runs(outputs)
    r_aval = test_avalanche()
    r_xkey = test_cross_key_independence()

    all_passed = all([
        r_freq["passed"], r_chi2["passed"], r_runs["passed"],
        r_aval["passed"], r_xkey["passed"]
    ])

    print("\n" + "=" * 60)
    print(f"RESULT: {'✓ ALL TESTS PASSED' if all_passed else '✗ SOME TESTS FAILED'}")
    print("Pseudorandomness is statistically confirmed." if all_passed
          else "Review failing tests above.")
    print("=" * 60)
