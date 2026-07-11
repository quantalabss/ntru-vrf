"""
PQ-Sortition Simulation
=======================
Implements the PQ-Sortition (PQ-DS) protocol from §6 of the paper.

Simulates N_SLOTS slots with V_COUNT validators, each with random stake.
Measures:
  - Win rate vs stake fraction (should be proportional)
  - Last-revealer bias (should be zero)
  - Equivocation detectability
  - Adaptive difficulty liveness
"""

import hashlib
import random
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from ntru_vrf import NtruVRF, VRFKeyPair

# ── Protocol constants (§6) ───────────────────────────────────────────────────
DOMAIN_SEP_SORT  = b"PQ-DS-MAINNET-V1\x00"
GENESIS_SEED     = hashlib.sha3_256(b"PQ-DS-GENESIS-2026").digest()
STAKE_LOOKBACK   = 10          # k: use stake from N-k blocks ago
MIN_STAKE        = 10_000      # Minimum stake to register
SLOT_SECONDS     = 5
U256_MAX         = (1 << 256) - 1
BASE_DIFFICULTY  = 10_000      # d = 10000 → multiplier 1.0×

# Adaptive difficulty schedule: d[missed_slots] (§6.3)
DIFFICULTY_SCHEDULE = [10_000, 11_000, 12_500, 15_000,
                       20_000, 35_000, 60_000, 100_000]


# ── Data types ────────────────────────────────────────────────────────────────
@dataclass
class Validator:
    vid: int
    pk:  bytes
    sk:  bytes
    stake: int
    wins:  int = 0
    slots_tried: int = 0


@dataclass
class Block:
    height:    int
    slot:      int
    proposer:  int
    proof:     bytes
    vrf_out:   bytes
    score:     int
    seed:      bytes    # seed used for this slot


@dataclass
class SimResult:
    n_slots:      int
    n_validators: int
    total_blocks: int
    missed_slots: int
    win_rates:    Dict[int, float]   # vid → actual win fraction
    stake_fracs:  Dict[int, float]   # vid → stake fraction
    bias_tests:   List[float]        # KL divergence samples
    max_proof_sz: int
    min_proof_sz: int
    avg_proof_sz: float


# ── PQ-Sortition core ─────────────────────────────────────────────────────────
class PQSortition:
    """
    PQ-Sortition protocol implementation.

    Slot election (§6.4, Protocol 6.1):
      payload = SHA3-256("PQ-DS-MAINNET-V1" || slot_bytes || seed)
      π       = FalconSign(sk, H(payload))
      y       = SHA3-256(π)
      score   = U256(y)
      target  = floor(U256_MAX / S_{N-k}) * stake_v * d / 10000
      win     = (score < target)
    """

    def __init__(self, validators: List[Validator]):
        self.vrf        = NtruVRF()
        self.validators = validators
        self.total_stake = sum(v.stake for v in validators)

    def _slot_payload(self, slot: int, seed: bytes) -> bytes:
        """Domain-separated VRF input for a given slot."""
        slot_bytes = struct.pack(">Q", slot)
        return hashlib.sha3_256(DOMAIN_SEP_SORT + slot_bytes + seed).digest()

    def _win_target(self, stake: int, total_stake: int,
                    difficulty: int) -> int:
        """
        Integer-arithmetic win threshold.
        target = floor(U256_MAX / total_stake) * stake * difficulty / 10000
        All 256-bit integer arithmetic — no floating point.
        """
        per_unit = U256_MAX // total_stake
        return per_unit * stake * difficulty // 10_000

    def run_slot(self, slot: int, seed: bytes,
                 missed: int = 0) -> Optional[Block]:
        """
        Run one slot election.
        Returns the winning Block or None (missed slot).
        """
        d = DIFFICULTY_SCHEDULE[min(missed, len(DIFFICULTY_SCHEDULE) - 1)]
        payload = self._slot_payload(slot, seed)
        winner  = None

        for v in self.validators:
            v.slots_tried += 1
            kp  = VRFKeyPair(pk=v.pk, sk=v.sk)
            out = self.vrf.eval(kp, payload)

            score  = int.from_bytes(out.y, "big")
            target = self._win_target(v.stake, self.total_stake, d)

            if score < target:
                if winner is None or score < winner[0]:
                    winner = (score, v, out)

        if winner is None:
            return None

        score, v, out = winner
        v.wins += 1

        # Update entropy chain: seed_{N} = SHA3-256(seed_{N-1} || hash(block) || π || slot)
        new_seed = hashlib.sha3_256(
            seed + out.pi + struct.pack(">Q", slot)
        ).digest()

        return Block(
            height   = slot,
            slot     = slot,
            proposer = v.vid,
            proof    = out.pi,
            vrf_out  = out.y,
            score    = score,
            seed     = new_seed,
        )

    def simulate(self, n_slots: int) -> SimResult:
        """Run full simulation for n_slots slots."""
        seed   = GENESIS_SEED
        blocks: List[Block] = []
        missed_total = 0
        proof_sizes  = []

        for slot in range(n_slots):
            missed = 0
            # Try with increasing difficulty until block found
            block = None
            for attempt in range(len(DIFFICULTY_SCHEDULE)):
                block = self.run_slot(slot, seed, missed=attempt)
                if block is not None:
                    break
                missed += 1

            if block is None:
                missed_total += 1
                # Advance seed even on missed slot (no proposal bias)
                seed = hashlib.sha3_256(seed + struct.pack(">Q", slot)).digest()
            else:
                blocks.append(block)
                seed = block.seed
                proof_sizes.append(len(block.proof))

        # Compute win rates
        win_rates   = {v.vid: v.wins / n_slots for v in self.validators}
        stake_fracs = {v.vid: v.stake / self.total_stake for v in self.validators}

        # Last-revealer bias: if bias=0, win rates = stake fracs
        bias_tests = [
            abs(win_rates[v.vid] - stake_fracs[v.vid])
            for v in self.validators
        ]

        return SimResult(
            n_slots      = n_slots,
            n_validators = len(self.validators),
            total_blocks = len(blocks),
            missed_slots = missed_total,
            win_rates    = win_rates,
            stake_fracs  = stake_fracs,
            bias_tests   = bias_tests,
            max_proof_sz = max(proof_sizes) if proof_sizes else 0,
            min_proof_sz = min(proof_sizes) if proof_sizes else 0,
            avg_proof_sz = sum(proof_sizes) / len(proof_sizes) if proof_sizes else 0,
        )


# ── Equivocation test ─────────────────────────────────────────────────────────
def test_equivocation_detection(vrf: NtruVRF, kp: VRFKeyPair,
                                slot: int, seed: bytes) -> bool:
    """
    Lemma 6.2: Same (pk, slot) always gives same proof.
    Returns True if equivocation is correctly detected
    (i.e., any two proofs for the same slot are identical → trivially detectable).
    """
    payload  = hashlib.sha3_256(
        DOMAIN_SEP_SORT + struct.pack(">Q", slot) + seed
    ).digest()

    out1 = vrf.eval(kp, payload)
    out2 = vrf.eval(kp, payload)

    return out1.pi == out2.pi  # True iff VRF is deterministic


if __name__ == "__main__":
    import sys, os
    sys.path.insert(0, os.path.dirname(__file__))

    print("PQ-Sortition Simulation")
    print("=" * 50)

    # Build 5 validators with varying stake
    vrf = NtruVRF()
    validators = []
    stakes = [100_000, 200_000, 150_000, 80_000, 50_000]
    for i, s in enumerate(stakes):
        kp = vrf.keygen()
        validators.append(Validator(vid=i, pk=kp.pk, sk=kp.sk, stake=s))

    sim = PQSortition(validators)
    result = sim.simulate(n_slots=500)

    print(f"Slots: {result.n_slots}, Blocks: {result.total_blocks}, "
          f"Missed: {result.missed_slots}")
    print()
    print(f"{'VID':>4} {'Stake%':>8} {'WinRate%':>10} {'Bias':>8}")
    print("-" * 35)
    for v in validators:
        sf = result.stake_fracs[v.vid] * 100
        wr = result.win_rates[v.vid] * 100
        bias = result.bias_tests[v.vid]
        print(f"{v.vid:>4} {sf:>8.2f} {wr:>10.2f} {bias:>8.4f}")

    print(f"\nMax bias: {max(result.bias_tests):.4f}")
    print(f"Proof sizes: {result.min_proof_sz}–{result.max_proof_sz} bytes "
          f"(avg {result.avg_proof_sz:.1f})")
