from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from statistics import mean, median
from time import perf_counter_ns
from typing import Any

from .integrity import replay_verification_fixture


def _canonical_json_bytes(payload: dict[str, Any]) -> int:
    return len(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def _fixture_transport_summary(fixture: dict[str, Any]) -> dict[str, Any] | None:
    profile = fixture.get("transport_profile")
    if not isinstance(profile, dict) or not profile:
        return None

    records = fixture.get("records")
    if not isinstance(records, list):
        return {"profile": dict(profile)}

    record_sizes = [
        _canonical_json_bytes(record)
        for record in records
        if isinstance(record, dict)
    ]
    if not record_sizes:
        return {"profile": dict(profile)}

    max_payload_bytes = profile.get("max_payload_bytes")
    overhead_bytes = profile.get("estimated_overhead_bytes", 0)
    try:
        normalized_max_payload_bytes = int(max_payload_bytes) if max_payload_bytes is not None else None
    except (TypeError, ValueError):
        normalized_max_payload_bytes = None
    try:
        normalized_overhead_bytes = max(0, int(overhead_bytes))
    except (TypeError, ValueError):
        normalized_overhead_bytes = 0

    return {
        "profile": dict(profile),
        "records": len(record_sizes),
        "record_bytes": {
            "min": min(record_sizes),
            "max": max(record_sizes),
            "mean": round(mean(record_sizes), 3),
            "total": sum(record_sizes),
        },
        "estimated_wire_bytes_per_iteration": sum(size + normalized_overhead_bytes for size in record_sizes),
        "fits_max_payload": (
            None
            if normalized_max_payload_bytes is None
            else all(size <= normalized_max_payload_bytes for size in record_sizes)
        ),
    }


_CORPUS_BENCHMARK_SCHEMA = "iot-verification-benchmark-corpus/v1"
_SVG_WIDTH = 760
_SVG_HEIGHT = 420
_PLOT_LEFT = 120
_PLOT_RIGHT = 36
_PLOT_TOP = 52
_PLOT_BOTTOM = 84
_BAR_COLORS = {
    "throughput": "#2563eb",
    "latency_mean": "#0f766e",
    "latency_p95": "#7c3aed",
    "ok": "#1d4ed8",
    "expected_mismatch": "#b91c1c",
}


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
    transport_summary = _fixture_transport_summary(fixture)

    return {
        "schema": "iot-verification-benchmark/v1",
        "fixture_id": fixture_id,
        "iterations": iterations,
        "warmup_iterations": warmup_iterations,
        "records_per_iteration": len(records) if isinstance(records, list) else None,
        "verification_policy": verification_policy if isinstance(verification_policy, dict) else None,
        "transport_summary": transport_summary,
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
    transport_fixtures = [item["transport_summary"] for item in per_fixture if isinstance(item.get("transport_summary"), dict)]
    wire_bytes = [int(item["estimated_wire_bytes_per_iteration"]) for item in transport_fixtures if "estimated_wire_bytes_per_iteration" in item]
    fitting_fixtures = sum(1 for item in transport_fixtures if item.get("fits_max_payload") is True)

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
            "transport_profiles": {
                "profile_count": len(transport_fixtures),
                "payload_fitting_fixtures": fitting_fixtures,
                "wire_bytes_per_iteration": None if not wire_bytes else {
                    "min": min(wire_bytes),
                    "max": max(wire_bytes),
                    "mean": round(mean(wire_bytes), 3),
                },
                "names": sorted({
                    str(item.get("profile", {}).get("name"))
                    for item in transport_fixtures
                    if item.get("profile", {}).get("name")
                }),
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
        "| fixture | transport | records/iter | ok iters | match iters | throughput iter/s | latency mean ns | latency p95 ns | est. wire bytes | payload fit |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for fixture in summary["fixtures"]:
        fixture_label = fixture.get("fixture_id") or f"fixture-{fixture['fixture_index']}"
        if fixture.get("fixture_path"):
            fixture_label = f"{fixture_label} (`{fixture['fixture_path']}`)"
        transport_summary = fixture.get("transport_summary") or {}
        profile = transport_summary.get("profile") or {}
        lines.append(
            "| {fixture} | {transport} | {records} | {ok_iters} | {match_iters} | {throughput} | {mean_latency} | {p95_latency} | {wire_bytes} | {payload_fit} |".format(
                fixture=fixture_label,
                transport=profile.get("name", "n/a"),
                records=fixture.get("records_per_iteration") or 0,
                ok_iters=fixture.get("verified_ok_count") or 0,
                match_iters=fixture.get("matches_expected_report_count") or 0,
                throughput=fixture.get("throughput_iterations_per_second"),
                mean_latency=fixture["latency_ns"]["mean"],
                p95_latency=fixture["latency_ns"]["p95"],
                wire_bytes=transport_summary.get("estimated_wire_bytes_per_iteration", "n/a"),
                payload_fit=(
                    "yes" if transport_summary.get("fits_max_payload") is True
                    else "no" if transport_summary.get("fits_max_payload") is False
                    else "n/a"
                ),
            )
        )
    return "\n".join(lines)


def _escape(value: object) -> str:
    text = str(value)
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def _figure_plot_dimensions() -> tuple[float, float]:
    return (_SVG_WIDTH - _PLOT_LEFT - _PLOT_RIGHT, _SVG_HEIGHT - _PLOT_TOP - _PLOT_BOTTOM)


def _bar_x(index: int, total: int, *, bar_width: float, cluster_width: float) -> float:
    plot_width, _ = _figure_plot_dimensions()
    if total <= 0:
        raise ValueError("total must be positive")
    slot_width = plot_width / total
    cluster_offset = max(0.0, (slot_width - cluster_width) / 2)
    return _PLOT_LEFT + index * slot_width + cluster_offset


def _bar_height(value: float, maximum: float) -> float:
    if maximum <= 0:
        return 0.0
    _, plot_height = _figure_plot_dimensions()
    return (value / maximum) * plot_height


def _svg_header(*, title: str, subtitle: str) -> list[str]:
    plot_width, plot_height = _figure_plot_dimensions()
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{_SVG_WIDTH}" height="{_SVG_HEIGHT}" viewBox="0 0 {_SVG_WIDTH} {_SVG_HEIGHT}" role="img" aria-labelledby="title desc">',
        f"<title>{_escape(title)}</title>",
        f"<desc>{_escape(subtitle)}</desc>",
        '<rect width="100%" height="100%" fill="#ffffff" />',
        f'<text x="{_SVG_WIDTH / 2:.1f}" y="24" text-anchor="middle" font-size="20" font-family="Arial, sans-serif" fill="#0f172a">{_escape(title)}</text>',
        f'<text x="{_SVG_WIDTH / 2:.1f}" y="45" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#475569">{_escape(subtitle)}</text>',
        f'<line x1="{_PLOT_LEFT}" y1="{_PLOT_TOP}" x2="{_PLOT_LEFT}" y2="{_PLOT_TOP + plot_height}" stroke="#0f172a" stroke-width="2" />',
        f'<line x1="{_PLOT_LEFT}" y1="{_PLOT_TOP + plot_height}" x2="{_PLOT_LEFT + plot_width}" y2="{_PLOT_TOP + plot_height}" stroke="#0f172a" stroke-width="2" />',
    ]


def _svg_footer() -> str:
    return "</svg>\n"


def render_benchmark_latency_svg(summary: dict[str, Any]) -> str:
    if summary.get("schema") != _CORPUS_BENCHMARK_SCHEMA:
        raise ValueError(f"unsupported corpus benchmark schema: {summary.get('schema')!r}")
    fixtures = summary["fixtures"]
    max_latency = max(
        max(float(fixture["latency_ns"]["mean"]), float(fixture["latency_ns"]["p95"])) for fixture in fixtures
    )
    plot_width, plot_height = _figure_plot_dimensions()
    pieces = _svg_header(
        title="IoT verifier latency by benchmark fixture",
        subtitle=(
            f"Mean and p95 replay latency across {summary['fixture_count']} fixtures; "
            f"{summary['iterations']} measured iterations per fixture."
        ),
    )
    for grid_index in range(5):
        fraction = grid_index / 4
        y = _PLOT_TOP + plot_height - plot_height * fraction
        tick_value = max_latency * fraction
        pieces.append(
            f'<line x1="{_PLOT_LEFT}" y1="{y:.2f}" x2="{_PLOT_LEFT + plot_width}" y2="{y:.2f}" stroke="#cbd5e1" stroke-width="1" stroke-dasharray="4 4" />'
        )
        pieces.append(
            f'<text x="{_PLOT_LEFT - 10}" y="{y + 4:.2f}" text-anchor="end" font-size="12" font-family="Arial, sans-serif" fill="#334155">{tick_value:.0f}</text>'
        )
    bar_width = 32.0
    cluster_width = bar_width * 2 + 16.0
    for index, fixture in enumerate(fixtures):
        x = _bar_x(index, len(fixtures), bar_width=bar_width, cluster_width=cluster_width)
        fixture_label = fixture.get("fixture_id") or f"fixture-{fixture['fixture_index']}"
        mean_latency = float(fixture["latency_ns"]["mean"])
        p95_latency = float(fixture["latency_ns"]["p95"])
        for offset, value, color, label in [
            (0.0, mean_latency, _BAR_COLORS["latency_mean"], "mean"),
            (bar_width + 16.0, p95_latency, _BAR_COLORS["latency_p95"], "p95"),
        ]:
            height = _bar_height(value, max_latency)
            y = _PLOT_TOP + plot_height - height
            pieces.append(
                f'<rect x="{x + offset:.2f}" y="{y:.2f}" width="{bar_width:.2f}" height="{height:.2f}" fill="{color}" rx="6" ry="6" />'
            )
            pieces.append(
                f'<text x="{x + offset + bar_width / 2:.2f}" y="{y - 8:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#0f172a">{label} {value:.0f}</text>'
            )
        pieces.append(
            f'<text x="{x + cluster_width / 2:.2f}" y="{_PLOT_TOP + plot_height + 20:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#334155">{index + 1}</text>'
        )
        pieces.append(
            f'<text x="{x + cluster_width / 2:.2f}" y="{_PLOT_TOP + plot_height + 36:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#64748b">{_escape(fixture_label[:24])}</text>'
        )
    legend_y = _SVG_HEIGHT - 32
    pieces.extend(
        [
            f'<rect x="{_PLOT_LEFT:.2f}" y="{legend_y - 10:.2f}" width="12" height="12" fill="{_BAR_COLORS["latency_mean"]}" rx="2" ry="2" />',
            f'<text x="{_PLOT_LEFT + 18:.2f}" y="{legend_y:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">mean latency (ns)</text>',
            f'<rect x="{_PLOT_LEFT + 170:.2f}" y="{legend_y - 10:.2f}" width="12" height="12" fill="{_BAR_COLORS["latency_p95"]}" rx="2" ry="2" />',
            f'<text x="{_PLOT_LEFT + 188:.2f}" y="{legend_y:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">p95 latency (ns)</text>',
            f'<text x="{_SVG_WIDTH / 2:.1f}" y="{_SVG_HEIGHT - 12:.2f}" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#0f172a">Fixture index / label</text>',
            f'<text x="26" y="{_SVG_HEIGHT / 2:.1f}" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#0f172a" transform="rotate(-90 26 {_SVG_HEIGHT / 2:.1f})">Latency (ns)</text>',
        ]
    )
    pieces.append(_svg_footer())
    return "\n".join(pieces)


def render_benchmark_throughput_svg(summary: dict[str, Any]) -> str:
    if summary.get("schema") != _CORPUS_BENCHMARK_SCHEMA:
        raise ValueError(f"unsupported corpus benchmark schema: {summary.get('schema')!r}")
    fixtures = summary["fixtures"]
    max_throughput = max(float(fixture["throughput_iterations_per_second"]) for fixture in fixtures)
    plot_width, plot_height = _figure_plot_dimensions()
    pieces = _svg_header(
        title="IoT verifier throughput and expected-report stability",
        subtitle=(
            f"Per-fixture replay throughput with expected-report agreement markers; "
            f"{summary['aggregate']['matching_fixtures']}/{summary['fixture_count']} fixtures matched on every iteration."
        ),
    )
    for grid_index in range(5):
        fraction = grid_index / 4
        y = _PLOT_TOP + plot_height - plot_height * fraction
        tick_value = max_throughput * fraction
        pieces.append(
            f'<line x1="{_PLOT_LEFT}" y1="{y:.2f}" x2="{_PLOT_LEFT + plot_width}" y2="{y:.2f}" stroke="#cbd5e1" stroke-width="1" stroke-dasharray="4 4" />'
        )
        pieces.append(
            f'<text x="{_PLOT_LEFT - 10}" y="{y + 4:.2f}" text-anchor="end" font-size="12" font-family="Arial, sans-serif" fill="#334155">{tick_value:.0f}</text>'
        )
    bar_width = 58.0
    cluster_width = bar_width
    marker_base_y = _PLOT_TOP + 14
    for index, fixture in enumerate(fixtures):
        x = _bar_x(index, len(fixtures), bar_width=bar_width, cluster_width=cluster_width)
        fixture_label = fixture.get("fixture_id") or f"fixture-{fixture['fixture_index']}"
        throughput = float(fixture["throughput_iterations_per_second"])
        height = _bar_height(throughput, max_throughput)
        y = _PLOT_TOP + plot_height - height
        pieces.append(
            f'<rect x="{x:.2f}" y="{y:.2f}" width="{bar_width:.2f}" height="{height:.2f}" fill="{_BAR_COLORS["throughput"]}" rx="6" ry="6" />'
        )
        pieces.append(
            f'<text x="{x + bar_width / 2:.2f}" y="{y - 8:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#0f172a">{throughput:.1f}</text>'
        )
        pieces.append(
            f'<text x="{x + bar_width / 2:.2f}" y="{_PLOT_TOP + plot_height + 20:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#334155">{index + 1}</text>'
        )
        pieces.append(
            f'<text x="{x + bar_width / 2:.2f}" y="{_PLOT_TOP + plot_height + 36:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#64748b">{_escape(fixture_label[:24])}</text>'
        )
        marker_color = (
            _BAR_COLORS["ok"]
            if fixture.get("matches_expected_report_count") == fixture.get("iterations")
            else _BAR_COLORS["expected_mismatch"]
        )
        pieces.append(
            f'<circle cx="{x + bar_width / 2:.2f}" cy="{marker_base_y:.2f}" r="6" fill="{marker_color}" stroke="#0f172a" stroke-width="1" />'
        )
    notes_y = _SVG_HEIGHT - 32
    pieces.extend(
        [
            f'<rect x="{_PLOT_LEFT:.2f}" y="{notes_y - 10:.2f}" width="12" height="12" fill="{_BAR_COLORS["throughput"]}" rx="2" ry="2" />',
            f'<text x="{_PLOT_LEFT + 18:.2f}" y="{notes_y:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">throughput (iterations/s)</text>',
            f'<circle cx="{_PLOT_LEFT + 222:.2f}" cy="{notes_y - 4:.2f}" r="6" fill="{_BAR_COLORS["ok"]}" stroke="#0f172a" stroke-width="1" />',
            f'<text x="{_PLOT_LEFT + 236:.2f}" y="{notes_y:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">all iterations matched expected report</text>',
            f'<circle cx="{_PLOT_LEFT + 486:.2f}" cy="{notes_y - 4:.2f}" r="6" fill="{_BAR_COLORS["expected_mismatch"]}" stroke="#0f172a" stroke-width="1" />',
            f'<text x="{_PLOT_LEFT + 500:.2f}" y="{notes_y:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">expected-report mismatch observed</text>',
            f'<text x="{_SVG_WIDTH / 2:.1f}" y="{_SVG_HEIGHT - 12:.2f}" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#0f172a">Fixture index / label</text>',
            f'<text x="26" y="{_SVG_HEIGHT / 2:.1f}" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#0f172a" transform="rotate(-90 26 {_SVG_HEIGHT / 2:.1f})">Throughput (iter/s)</text>',
        ]
    )
    pieces.append(_svg_footer())
    return "\n".join(pieces)


def render_benchmark_figure_notes(summary: dict[str, Any]) -> str:
    if summary.get("schema") != _CORPUS_BENCHMARK_SCHEMA:
        raise ValueError(f"unsupported corpus benchmark schema: {summary.get('schema')!r}")
    fixture_labels = [fixture.get("fixture_id") or f"fixture-{fixture['fixture_index']}" for fixture in summary["fixtures"]]
    transport_profiles = summary["aggregate"].get("transport_profiles") or {}
    wire_bytes = transport_profiles.get("wire_bytes_per_iteration")
    return "\n".join(
        [
            "# Figure notes",
            "",
            f"- Corpus size: {summary['fixture_count']} fixtures, {summary['iterations']} measured iterations per fixture, {summary['warmup_iterations']} warmup iterations.",
            (
                "- Aggregate throughput spans "
                f"{summary['aggregate']['throughput_iterations_per_second']['min']}..{summary['aggregate']['throughput_iterations_per_second']['max']} iterations/s."
            ),
            (
                "- Aggregate p95 replay latency spans "
                f"{summary['aggregate']['latency_ns']['min_p95']}..{summary['aggregate']['latency_ns']['max_p95']} ns."
            ),
            f"- Fixtures in this figure pack: {', '.join(fixture_labels)}.",
            (
                "- Included transport profiles: "
                f"{', '.join(transport_profiles.get('names') or ['none declared'])}."
            ),
            (
                "- Estimated wire cost per iteration spans "
                f"{wire_bytes['min']}..{wire_bytes['max']} bytes."
                if wire_bytes
                else "- Estimated wire cost per iteration is unavailable because no transport profiles were declared."
            ),
            (
                "- Payload-fit coverage: "
                f"{transport_profiles.get('payload_fitting_fixtures', 0)}/{transport_profiles.get('profile_count', 0)} transport-profiled fixtures fit within their declared per-record payload ceilings."
            ),
            (
                "- Evidence depth remains simulator-grade: these figures come from deterministic replay fixtures and benchmark loops, "
                "not from hardware-in-the-loop device runs or field telemetry."
            ),
            (
                "- Expected-report agreement is strong only for the included fixtures; broader claims still need more fixture diversity "
                "(transport profiles, asymmetric enrollment distribution, and longer chains)."
            ),
            "",
        ]
    )


def build_benchmark_figure_pack(summary: dict[str, Any]) -> dict[str, str]:
    return {
        "latency-by-fixture.svg": render_benchmark_latency_svg(summary),
        "throughput-by-fixture.svg": render_benchmark_throughput_svg(summary),
        "figure-notes.md": render_benchmark_figure_notes(summary),
    }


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


def _parse_figure_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Render manuscript-ready SVG figures from a corpus benchmark summary")
    parser.add_argument("summary", help="Path to a corpus benchmark JSON file")
    parser.add_argument("--output-dir", required=True, help="Directory where SVGs and notes should be written")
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


def main_figures() -> None:
    args = _parse_figure_args()
    summary_path = Path(args.summary)
    summary = json.loads(summary_path.read_text())
    outputs = build_benchmark_figure_pack(summary)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, str] = {}
    for name, content in outputs.items():
        target_path = output_dir / name
        target_path.write_text(content)
        manifest[name] = str(target_path)
    print(json.dumps({"summary": str(summary_path), "outputs": manifest}, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
