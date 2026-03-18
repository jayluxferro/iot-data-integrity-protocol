from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from statistics import mean, median
from time import perf_counter_ns
from typing import Any

from .integrity import replay_verification_fixture


_CORPUS_BENCHMARK_SCHEMA = "iot-verification-benchmark-corpus/v1"


def _load_fixture_path(path: str | Path) -> tuple[Path, dict[str, Any]]:
    fixture_path = Path(path)
    fixture = json.loads(fixture_path.read_text())
    return fixture_path, fixture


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


def benchmark_verification_fixture_corpus(
    fixtures: list[dict[str, Any] | tuple[str | Path, dict[str, Any]]],
    *,
    iterations: int = 100,
    warmup_iterations: int = 5,
) -> dict[str, Any]:
    if not fixtures:
        raise ValueError("fixtures must not be empty")

    per_fixture: list[dict[str, Any]] = []
    for index, entry in enumerate(fixtures):
        fixture_path: str | None = None
        fixture: dict[str, Any]
        if isinstance(entry, tuple):
            raw_path, fixture = entry
            fixture_path = str(Path(raw_path))
        else:
            fixture = entry
        summary = benchmark_verification_fixture(
            fixture,
            iterations=iterations,
            warmup_iterations=warmup_iterations,
        )
        summary["fixture_path"] = fixture_path
        summary["fixture_index"] = index
        per_fixture.append(summary)

    throughputs = [float(item["throughput_iterations_per_second"]) for item in per_fixture]
    mean_latencies = [float(item["latency_ns"]["mean"]) for item in per_fixture]
    p95_latencies = [int(item["latency_ns"]["p95"]) for item in per_fixture]
    matching_fixtures = sum(1 for item in per_fixture if item["matches_expected_report_count"] == item["iterations"])
    verified_ok_fixtures = sum(1 for item in per_fixture if item["verified_ok_count"] == item["iterations"])

    return {
        "schema": _CORPUS_BENCHMARK_SCHEMA,
        "fixture_count": len(per_fixture),
        "iterations": iterations,
        "warmup_iterations": warmup_iterations,
        "fixtures": per_fixture,
        "aggregate": {
            "matching_fixtures": matching_fixtures,
            "verified_ok_fixtures": verified_ok_fixtures,
            "total_records_per_iteration": sum(item["records_per_iteration"] or 0 for item in per_fixture),
            "throughput_iterations_per_second": {
                "min": round(min(throughputs), 3),
                "max": round(max(throughputs), 3),
                "mean": round(mean(throughputs), 3),
            },
            "latency_ns": {
                "mean_of_means": round(mean(mean_latencies), 3),
                "max_p95": max(p95_latencies),
                "min_p95": min(p95_latencies),
            },
        },
    }


def render_benchmark_corpus_markdown(summary: dict[str, Any]) -> str:
    if summary.get("schema") != _CORPUS_BENCHMARK_SCHEMA:
        raise ValueError(f"unsupported corpus benchmark schema: {summary.get('schema')!r}")

    lines = [
        "# IoT verification benchmark corpus",
        "",
        f"- fixtures: {summary['fixture_count']}",
        f"- iterations per fixture: {summary['iterations']}",
        f"- warmup iterations: {summary['warmup_iterations']}",
        (
            "- aggregate throughput (iter/s): "
            f"min {summary['aggregate']['throughput_iterations_per_second']['min']}, "
            f"mean {summary['aggregate']['throughput_iterations_per_second']['mean']}, "
            f"max {summary['aggregate']['throughput_iterations_per_second']['max']}"
        ),
        (
            "- aggregate latency: "
            f"mean-of-means {summary['aggregate']['latency_ns']['mean_of_means']} ns, "
            f"p95 range {summary['aggregate']['latency_ns']['min_p95']}..{summary['aggregate']['latency_ns']['max_p95']} ns"
        ),
        (
            "- fixtures matching expected reports: "
            f"{summary['aggregate']['matching_fixtures']}/{summary['fixture_count']}"
        ),
        "",
        "| fixture | records/iter | ok iters | match iters | throughput iter/s | latency mean ns | latency p95 ns |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for fixture in summary["fixtures"]:
        fixture_label = fixture.get("fixture_id") or f"fixture-{fixture['fixture_index']}"
        if fixture.get("fixture_path"):
            fixture_label = f"{fixture_label} (`{fixture['fixture_path']}`)"
        lines.append(
            "| {fixture} | {records} | {ok_iters} | {match_iters} | {throughput} | {mean_latency} | {p95_latency} |".format(
                fixture=fixture_label,
                records=fixture.get("records_per_iteration") or 0,
                ok_iters=fixture.get("verified_ok_count") or 0,
                match_iters=fixture.get("matches_expected_report_count") or 0,
                throughput=fixture.get("throughput_iterations_per_second"),
                mean_latency=fixture["latency_ns"]["mean"],
                p95_latency=fixture["latency_ns"]["p95"],
            )
        )
    return "\n".join(lines)


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Benchmark deterministic replay of an IoT verification fixture")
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


def _parse_corpus_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Benchmark a corpus of IoT verification fixtures and render a summary table")
    parser.add_argument("fixtures", nargs="+", help="One or more verification fixture JSON files")
    parser.add_argument("--iterations", type=int, default=100, help="Measured replay iterations per fixture (default: 100)")
    parser.add_argument(
        "--warmup-iterations",
        type=int,
        default=5,
        help="Warmup replay iterations before timing begins (default: 5)",
    )
    parser.add_argument("--output", help="Optional output path for corpus benchmark JSON")
    parser.add_argument("--markdown-output", help="Optional output path for rendered markdown summary")
    return parser.parse_args()


def _write_output(path: str | None, payload: str) -> None:
    if not path:
        return
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(payload + "\n")


def main() -> None:
    args = _parse_args()
    _, fixture = _load_fixture_path(args.fixture)
    benchmark = benchmark_verification_fixture(
        fixture,
        iterations=args.iterations,
        warmup_iterations=args.warmup_iterations,
    )
    payload = json.dumps(benchmark, sort_keys=True, indent=2)
    _write_output(args.output, payload)
    print(payload)


def main_corpus() -> None:
    args = _parse_corpus_args()
    fixtures = [_load_fixture_path(path) for path in args.fixtures]
    benchmark = benchmark_verification_fixture_corpus(
        fixtures,
        iterations=args.iterations,
        warmup_iterations=args.warmup_iterations,
    )
    payload = json.dumps(benchmark, sort_keys=True, indent=2)
    markdown = render_benchmark_corpus_markdown(benchmark)
    _write_output(args.output, payload)
    _write_output(args.markdown_output, markdown)
    print(payload)
    print()
    print(markdown)


if __name__ == "__main__":
    main()
