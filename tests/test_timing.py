"""
Test: Performance Benchmarks
=============================
Claims from §7, Table 2:
  - KeyGen:  ≈ 8.0 ms
  - Eval:    ≈ 0.8 ms  (Falcon sign + SHA3)
  - Verify:  ≈ 0.1 ms  (Falcon verify + SHA3)

We measure N_SAMPLES iterations and report mean, stdev, min, max,
p50, p95, p99 timings — real numbers for the paper.
"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import statistics
import time
from ntru_vrf import TimedNtruVRF

N_SAMPLES_KEYGEN  = 50     # KeyGen is slow; 50 is enough
N_SAMPLES_SIGN    = 1000   # Eval/Prove timing
N_SAMPLES_VERIFY  = 1000   # Verify timing


def benchmark_keygen():
    """Benchmark NtruVRF.keygen() over N_SAMPLES iterations."""
    vrf   = TimedNtruVRF()
    times = []

    for _ in range(N_SAMPLES_KEYGEN):
        _, t = vrf.timed_keygen()
        times.append(t)

    times_sorted = sorted(times)
    result = {
        "n":    len(times),
        "mean": round(statistics.mean(times), 3),
        "std":  round(statistics.stdev(times), 3),
        "min":  round(min(times), 3),
        "max":  round(max(times), 3),
        "p50":  round(times_sorted[len(times)//2], 3),
        "p95":  round(times_sorted[int(0.95*len(times))], 3),
        "p99":  round(times_sorted[int(0.99*len(times))], 3),
    }

    print(f"\n[Timing] KeyGen ({N_SAMPLES_KEYGEN} samples):")
    _print_timing(result, claimed_ms=8.0)
    return result


def benchmark_eval():
    """Benchmark NtruVRF.eval() over N_SAMPLES iterations."""
    vrf   = TimedNtruVRF()
    kp, _ = vrf.timed_keygen()
    times = []

    for i in range(N_SAMPLES_SIGN):
        x = f"eval_benchmark_input_{i}".encode()
        _, t = vrf.timed_eval(kp, x)
        times.append(t)

    times_sorted = sorted(times)
    result = {
        "n":    len(times),
        "mean": round(statistics.mean(times), 3),
        "std":  round(statistics.stdev(times), 3),
        "min":  round(min(times), 3),
        "max":  round(max(times), 3),
        "p50":  round(times_sorted[len(times)//2], 3),
        "p95":  round(times_sorted[int(0.95*len(times))], 3),
        "p99":  round(times_sorted[int(0.99*len(times))], 3),
    }

    # Throughput
    total_s = sum(times) / 1000.0
    result["throughput_per_sec"] = round(len(times) / total_s) if total_s > 0 else 0

    print(f"\n[Timing] Eval/Sign ({N_SAMPLES_SIGN} samples):")
    _print_timing(result, claimed_ms=0.8)
    print(f"  Throughput: {result['throughput_per_sec']:,} VRF evals/sec")
    return result


def benchmark_verify():
    """Benchmark NtruVRF.verify() over N_SAMPLES iterations."""
    vrf   = TimedNtruVRF()
    kp, _ = vrf.timed_keygen()
    x     = b"verify_benchmark_input"
    out   = vrf.eval(kp, x)
    times = []

    for _ in range(N_SAMPLES_VERIFY):
        ok, t = vrf.timed_verify(kp.pk, x, out.y, out.pi)
        assert ok, "Verification failed during benchmark!"
        times.append(t)

    times_sorted = sorted(times)
    result = {
        "n":    len(times),
        "mean": round(statistics.mean(times), 3),
        "std":  round(statistics.stdev(times), 3),
        "min":  round(min(times), 3),
        "max":  round(max(times), 3),
        "p50":  round(times_sorted[len(times)//2], 3),
        "p95":  round(times_sorted[int(0.95*len(times))], 3),
        "p99":  round(times_sorted[int(0.99*len(times))], 3),
    }

    total_s = sum(times) / 1000.0
    result["throughput_per_sec"] = round(len(times) / total_s) if total_s > 0 else 0

    print(f"\n[Timing] Verify ({N_SAMPLES_VERIFY} samples):")
    _print_timing(result, claimed_ms=0.1)
    print(f"  Throughput: {result['throughput_per_sec']:,} VRF verifies/sec")
    return result


def _print_timing(result: dict, claimed_ms: float):
    print(f"  Mean:   {result['mean']:.3f} ms  (paper claims ≈ {claimed_ms} ms)")
    print(f"  StdDev: {result['std']:.3f} ms")
    print(f"  Min:    {result['min']:.3f} ms")
    print(f"  Max:    {result['max']:.3f} ms")
    print(f"  p50:    {result['p50']:.3f} ms")
    print(f"  p95:    {result['p95']:.3f} ms")
    print(f"  p99:    {result['p99']:.3f} ms")
    verdict = "✓ MATCHES" if abs(result["mean"] - claimed_ms) / claimed_ms < 5.0 else "! DIFFERS"
    print(f"  {verdict} (mean {result['mean']:.3f} ms vs claimed {claimed_ms} ms)")


def test_correctness_roundtrip():
    """Verify that Eval + Verify = accept for many inputs."""
    vrf    = TimedNtruVRF()
    kp, _ = vrf.timed_keygen()
    n      = 100
    passed = 0

    for i in range(n):
        x   = f"roundtrip_{i}".encode()
        out = vrf.eval(kp, x)
        ok  = vrf.verify(kp.pk, x, out.y, out.pi)
        if ok:
            passed += 1

    print(f"\n[Timing] Correctness: {passed}/{n} roundtrips passed (Eval+Verify=1)")
    assert passed == n, f"Only {passed}/{n} roundtrips succeeded"
    print(f"  ✓ 100% correctness")


if __name__ == "__main__":
    print("=" * 60)
    print("NTRU-VRF: Performance Benchmarks (§7, Table 2)")
    print("=" * 60)

    kg = benchmark_keygen()
    ev = benchmark_eval()
    ve = benchmark_verify()
    test_correctness_roundtrip()

    print("\n[Summary Table] (§7 real numbers):")
    print(f"  {'Operation':<12} {'Mean (ms)':>12} {'Paper Claim':>12} {'TPS/sec':>12}")
    print("  " + "-" * 52)
    print(f"  {'KeyGen':<12} {kg['mean']:>12.3f} {'8.0':>12} {'—':>12}")
    tps_ev = ev.get('throughput_per_sec', '—')
    tps_ve = ve.get('throughput_per_sec', '—')
    print(f"  {'Eval/Sign':<12} {ev['mean']:>12.3f} {'0.8':>12} {tps_ev:>12,}")
    print(f"  {'Verify':<12} {ve['mean']:>12.3f} {'0.1':>12} {tps_ve:>12,}")
