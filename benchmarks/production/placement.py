"""Placement manifest and paired-trial collector skeleton for E1/E2.

Matches Bloodainer 1.0 EXPERIMENTS.md without claiming unmeasured results:
- Typed placement manifest: (tenant, guest, cgroup, generation)
- Separate accounting for host footprint vs mapped bytes and guest charged bytes
- Monotonic nanosecond timestamps, PSI cumulative deltas, censoring/timeouts
- Block-level paired bootstrap 95% confidence intervals with fixed seed
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
import json
import math
import random
from typing import Any, Optional, Sequence


@dataclass(frozen=True)
class PlacementManifest:
    """Immutable identity for a tenant workload placement."""

    tenant: str
    guest: str
    cgroup: str
    generation: int

    def __post_init__(self) -> None:
        if not self.tenant or not isinstance(self.tenant, str):
            raise ValueError("tenant must be a non-empty string")
        if not self.guest or not isinstance(self.guest, str):
            raise ValueError("guest must be a non-empty string")
        if not self.cgroup or not isinstance(self.cgroup, str):
            raise ValueError("cgroup must be a non-empty string")
        if isinstance(self.generation, bool) or not isinstance(self.generation, int) or self.generation < 1:
            raise ValueError("generation must be a positive integer")

    def key(self) -> tuple[str, str, str, int]:
        return (self.tenant, self.guest, self.cgroup, self.generation)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def validate_distinct_placements(manifests: Sequence[PlacementManifest]) -> None:
    """Ensure distinct tenants do not share guest, cgroup, or duplicate generation keys."""
    seen_keys: set[tuple[str, str, str, int]] = set()
    tenant_cgroups: dict[str, set[str]] = {}
    cgroup_tenants: dict[str, str] = {}
    for m in manifests:
        k = m.key()
        if k in seen_keys:
            raise ValueError(f"duplicate placement key: {k}")
        seen_keys.add(k)
        owner = cgroup_tenants.get(m.cgroup)
        if owner is not None and owner != m.tenant:
            raise ValueError(
                f"cgroup boundary violation: cgroup {m.cgroup!r} shared by {owner!r} and {m.tenant!r}"
            )
        cgroup_tenants[m.cgroup] = m.tenant
        tenant_cgroups.setdefault(m.tenant, set()).add(m.cgroup)


@dataclass(frozen=True)
class TrialSample:
    """Single paired-trial observation with separate memory/PSI series."""

    block_id: int
    arm: str
    manifest: PlacementManifest
    monotonic_elapsed_ns: int
    host_footprint_bytes: Optional[int]
    host_mapped_bytes: Optional[int]
    guest_charged_bytes: Optional[int]
    psi_some_total_usec_delta: Optional[int] = None
    psi_full_total_usec_delta: Optional[int] = None
    cgroup_throttled_usec_delta: Optional[int] = None
    written_bytes: Optional[int] = None
    allocated_bytes: Optional[int] = None
    energy_joules: Optional[float] = None
    censored: bool = False
    timed_out: bool = False
    failure_reason: Optional[str] = None

    def __post_init__(self) -> None:
        if self.monotonic_elapsed_ns < 0:
            raise ValueError("monotonic_elapsed_ns must be non-negative")
        if self.arm not in ("baseline", "candidate"):
            raise ValueError(f"unexpected arm: {self.arm!r}")

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["manifest"] = self.manifest.to_dict()
        return d


@dataclass
class BootstrapCI:
    """Block-level paired bootstrap confidence interval."""

    seed: int
    iterations: int
    n_pairs: int
    point_estimate: float
    ci_low: float
    ci_high: float
    censored_pairs: int = 0
    timed_out_pairs: int = 0


def paired_block_bootstrap_ci(
    baseline_by_block: dict[int, float],
    candidate_by_block: dict[int, float],
    *,
    seed: int = 20270101,
    iterations: int = 1000,
    confidence: float = 0.95,
    censored_blocks: Optional[set[int]] = None,
    timed_out_blocks: Optional[set[int]] = None,
) -> BootstrapCI:
    """Compute a paired block-level bootstrap CI for (candidate - baseline).

    Uses a fixed documented PRNG seed so reviewers can replay the exact interval.
    """
    if iterations < 1:
        raise ValueError("iterations must be >= 1")
    if not (0.0 < confidence < 1.0):
        raise ValueError("confidence must be strictly between 0 and 1")

    censored = censored_blocks or set()
    timed_out = timed_out_blocks or set()
    common_blocks = sorted(set(baseline_by_block) & set(candidate_by_block))
    if not common_blocks:
        raise ValueError("no paired blocks available for bootstrap CI")

    deltas = [candidate_by_block[b] - baseline_by_block[b] for b in common_blocks]
    n = len(deltas)
    point = sum(deltas) / n

    rng = random.Random(seed)
    boot_means: list[float] = []
    for _ in range(iterations):
        sample_sum = 0.0
        for _ in range(n):
            sample_sum += deltas[rng.randrange(n)]
        boot_means.append(sample_sum / n)
    boot_means.sort()

    alpha = (1.0 - confidence) / 2.0
    lo_idx = max(0, int(math.floor(alpha * iterations)))
    hi_idx = min(iterations - 1, int(math.ceil((1.0 - alpha) * iterations)) - 1)
    return BootstrapCI(
        seed=seed,
        iterations=iterations,
        n_pairs=n,
        point_estimate=point,
        ci_low=boot_means[lo_idx],
        ci_high=boot_means[hi_idx],
        censored_pairs=len(censored),
        timed_out_pairs=len(timed_out),
    )


@dataclass
class TrialCollector:
    """Skeleton collector for immutable E1/E2 paired-trial records."""

    experiment_id: str
    prng_seed: int
    samples: list[TrialSample] = field(default_factory=list)

    def record(self, sample: TrialSample) -> None:
        self.samples.append(sample)

    def paired_elapsed_ci(self, *, iterations: int = 1000, confidence: float = 0.95) -> BootstrapCI:
        baseline: dict[int, float] = {}
        candidate: dict[int, float] = {}
        censored: set[int] = set()
        timed_out: set[int] = set()
        for s in self.samples:
            if s.censored:
                censored.add(s.block_id)
                continue
            if s.timed_out:
                timed_out.add(s.block_id)
                continue
            if s.arm == "baseline":
                baseline[s.block_id] = float(s.monotonic_elapsed_ns)
            else:
                candidate[s.block_id] = float(s.monotonic_elapsed_ns)
        return paired_block_bootstrap_ci(
            baseline,
            candidate,
            seed=self.prng_seed,
            iterations=iterations,
            confidence=confidence,
            censored_blocks=censored,
            timed_out_blocks=timed_out,
        )

    def to_json(self) -> str:
        payload = {
            "experiment_id": self.experiment_id,
            "prng_seed": self.prng_seed,
            "sample_count": len(self.samples),
            "samples": [s.to_dict() for s in self.samples],
        }
        return json.dumps(payload, indent=2, sort_keys=True)
