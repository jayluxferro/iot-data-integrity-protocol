from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from statistics import mean, median
from time import perf_counter_ns
from typing import Any

from .integrity import replay_verification_fixture


def _percentile_ns(samples: list[int], percentile: float) -> int:
    if not samples:
        raise ValueError("samples must not be empty")
    ordered = sorted(samples)
    rank = max(0, math.ceil(percentile * len(ordered)) - 1)
    return ordered[rank]


def benchmark_verification_fixture(
    fixture: dict[str, Any],
    *,
    iterations: int = 100,
    warmup_iterations: int = 5,
) -> dict[str, Any]:
    if iterations <= 0:
        raise ValueError("iterations must be greater than zero")
    if warmup_iterations < 0:
        raise ValueError("warmup_iterations must be zero or greater")

    for _ in range(warmup_iterations):
        replay_verification_fixture(fixture)

    latencies_ns: list[int] = []
    last_replay: dict[str, Any] | None = None
    matches_expected_report_count = 0
    verified_ok_count = 0
    total_start = perf_counter_ns()
    for _ in range(iterations):
        start = perf_counter_ns()
        replay = replay_verification_fixture(fixture)
        end = perf_counter_ns()
        latency_ns = end - start
        latencies_ns.append(latency_ns)
        last_replay = replay
        if replay.get("matches_expected_report") is True:
            matches_expected_report_count += 1
        report = replay.get("report") or {}
        if report.get("ok") is True:
            verified_ok_count += 1
    total_duration_ns = perf_counter_ns() - total_start

    assert last_replay is not None
    fixture_id = fixture.get("fixture_id")
    records = fixture.get("records")
    verification_policy = fixture.get("verification_policy")

    return {
        "schema": "iot-verification-benchmark/v1",
        "fixture_id": fixture_id,
        "iterations": iterations,
        "warmup_iterations": warmup_iterations,
        "records_per_iteration": len(records) if isinstance(records, list) else None,
        "verification_policy": verification_policy if isinstance(verification_policy, dict) else None,
        "matches_expected_report_count": matches_expected_report_count,
        "verified_ok_count": verified_ok_count,
        "total_duration_ns": total_duration_ns,
        "throughput_iterations_per_second": round(iterations / (total_duration_ns / 1_000_000_000), 3),
        "latency_ns": {
            "min": min(latencies_ns),
            "max": max(latencies_ns),
            "mean": round(mean(latencies_ns), 3),
            "median": median(latencies_ns),
            "p95": _percentile_ns(latencies_ns, 0.95),
        },
        "last_replay": last_replay,
    }


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Benchmark deterministic replay of IoT verification fixtures")
    parser.add_argument("fixture", help="Path to a verification fixture JSON file")
    parser.add_argument("--iterations", type=int, default=100, help="Measured replay iterations (default: 100)")
    parser.add_argument(
        "--warmup-iterations",
        type=int,
        default=5,
        help="Warmup replay iterations before timing begins (default: 5)",
    )
    parser.add_argument("--output", help="Optional output path for benchmark JSON")
    return parser.parse_args()


def main() -> None:
    args = _parse_args()
    fixture_path = Path(args.fixture)
    fixture = json.loads(fixture_path.read_text())
    benchmark = benchmark_verification_fixture(
        fixture,
        iterations=args.iterations,
        warmup_iterations=args.warmup_iterations,
    )
    payload = json.dumps(benchmark, sort_keys=True, indent=2)
    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(payload + "\n")
    print(payload)


if __name__ == "__main__":
    main()
