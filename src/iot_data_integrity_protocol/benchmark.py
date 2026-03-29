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
    return len(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )


def _fixture_transport_summary(fixture: dict[str, Any]) -> dict[str, Any] | None:
    profile = fixture.get("transport_profile")
    if not isinstance(profile, dict) or not profile:
        return None

    records = fixture.get("records")
    if not isinstance(records, list):
        return {"profile": dict(profile)}

    record_sizes = [
        _canonical_json_bytes(record) for record in records if isinstance(record, dict)
    ]
    if not record_sizes:
        return {"profile": dict(profile)}

    max_payload_bytes = profile.get("max_payload_bytes")
    overhead_bytes = profile.get("estimated_overhead_bytes", 0)
    try:
        normalized_max_payload_bytes = (
            int(max_payload_bytes) if max_payload_bytes is not None else None
        )
    except (TypeError, ValueError):
        normalized_max_payload_bytes = None
    try:
        normalized_overhead_bytes = max(0, int(overhead_bytes))
    except (TypeError, ValueError):
        normalized_overhead_bytes = 0

    payload_utilization = None
    max_payload_margin_bytes = None
    payload_overrun = None
    fragmentation = None
    if normalized_max_payload_bytes is not None and normalized_max_payload_bytes > 0:
        utilization_samples = [
            size / normalized_max_payload_bytes * 100 for size in record_sizes
        ]
        payload_utilization = {
            "min_percent": round(min(utilization_samples), 3),
            "max_percent": round(max(utilization_samples), 3),
            "mean_percent": round(mean(utilization_samples), 3),
        }
        max_payload_margin_bytes = normalized_max_payload_bytes - max(record_sizes)
        over_budget_samples = [
            max(0, size - normalized_max_payload_bytes) for size in record_sizes
        ]
        over_budget_records = [sample for sample in over_budget_samples if sample > 0]
        payload_overrun = {
            "records_over_budget": len(over_budget_records),
            "max_excess_bytes": max(over_budget_samples),
            "total_excess_bytes": sum(over_budget_samples),
            "mean_excess_bytes": round(mean(over_budget_records), 3)
            if over_budget_records
            else 0.0,
        }
        fragment_counts = [
            math.ceil(size / normalized_max_payload_bytes) for size in record_sizes
        ]
        fragmented_records = [count for count in fragment_counts if count > 1]
        fragmentation = {
            "records_requiring_fragmentation": len(fragmented_records),
            "max_fragments_per_record": max(fragment_counts),
            "mean_fragments_per_record": round(mean(fragment_counts), 3),
            "estimated_fragments_per_iteration": sum(fragment_counts),
        }

    return {
        "profile": dict(profile),
        "records": len(record_sizes),
        "record_bytes": {
            "min": min(record_sizes),
            "max": max(record_sizes),
            "mean": round(mean(record_sizes), 3),
            "total": sum(record_sizes),
        },
        "estimated_wire_bytes_per_iteration": sum(
            size + normalized_overhead_bytes for size in record_sizes
        ),
        "fits_max_payload": (
            None
            if normalized_max_payload_bytes is None
            else all(size <= normalized_max_payload_bytes for size in record_sizes)
        ),
        "payload_utilization": payload_utilization,
        "max_payload_margin_bytes": max_payload_margin_bytes,
        "payload_overrun": payload_overrun,
        "fragmentation": fragmentation,
    }


def _fixture_policy_summary(fixture: dict[str, Any]) -> dict[str, Any]:
    policy = fixture.get("verification_policy")
    if not isinstance(policy, dict):
        policy = {}
    trusted_anchors = policy.get("trusted_anchors")
    has_reference_time = policy.get("reference_time") is not None
    has_trusted_anchor_policy = isinstance(trusted_anchors, list)
    has_max_record_age = (
        has_reference_time and policy.get("max_record_age_seconds") is not None
    )
    has_max_future_skew = (
        has_reference_time and policy.get("max_future_skew_seconds") is not None
    )
    active_controls: list[str] = []
    if bool(policy.get("require_signatures", False)):
        active_controls.append("signatures")
    if bool(policy.get("require_registered_devices", False)):
        active_controls.append("registry")
    if has_trusted_anchor_policy:
        active_controls.append("anchors")
    if bool(policy.get("require_monotonic_timestamps", False)):
        active_controls.append("monotonic")
    if has_max_record_age:
        active_controls.append("freshness")
    if has_max_future_skew:
        active_controls.append("future-skew")
    return {
        "require_signatures": bool(policy.get("require_signatures", False)),
        "require_registered_devices": bool(
            policy.get("require_registered_devices", False)
        ),
        "has_trusted_anchor_policy": has_trusted_anchor_policy,
        "trusted_anchor_count": len(trusted_anchors)
        if isinstance(trusted_anchors, list)
        else 0,
        "require_monotonic_timestamps": bool(
            policy.get("require_monotonic_timestamps", False)
        ),
        "has_reference_time": has_reference_time,
        "has_max_record_age": has_max_record_age,
        "has_max_future_skew": has_max_future_skew,
        "active_control_count": len(active_controls),
        "active_controls": active_controls,
    }


def _aggregate_policy_coverage(per_fixture: list[dict[str, Any]]) -> dict[str, Any]:
    control_keys = [
        ("require_signatures", "signature_enforcement"),
        ("require_registered_devices", "registry_enforcement"),
        ("has_trusted_anchor_policy", "trusted_anchor_gating"),
        ("require_monotonic_timestamps", "monotonic_timestamps"),
        ("has_max_record_age", "freshness_window"),
        ("has_max_future_skew", "future_skew_guard"),
    ]
    counts: dict[str, int] = {}
    for field_name, label in control_keys:
        counts[label] = sum(
            1
            for item in per_fixture
            if bool((item.get("policy_summary") or {}).get(field_name, False))
        )
    active_control_counts = [
        int((item.get("policy_summary") or {}).get("active_control_count", 0))
        for item in per_fixture
    ]
    return {
        "counts": counts,
        "active_controls_per_fixture": {
            "min": min(active_control_counts),
            "max": max(active_control_counts),
            "mean": round(mean(active_control_counts), 3),
        },
    }


def _fixture_enrollment_summary(fixture: dict[str, Any]) -> dict[str, Any]:
    registry_entries = fixture.get("device_registry")
    if not isinstance(registry_entries, list):
        registry_entries = []
    records = fixture.get("records")
    used_device_ids = {
        str(record.get("device_id"))
        for record in records
        if isinstance(records, list)
        and isinstance(record, dict)
        and record.get("device_id") is not None
    }
    status_counts: dict[str, int] = {}
    trust_anchors: set[str] = set()
    devices_with_not_before = 0
    devices_with_not_after = 0
    for entry in registry_entries:
        if not isinstance(entry, dict):
            continue
        status = str(entry.get("status", "active"))
        status_counts[status] = status_counts.get(status, 0) + 1
        if entry.get("not_before") is not None:
            devices_with_not_before += 1
        if entry.get("not_after") is not None:
            devices_with_not_after += 1
        trust_anchor = entry.get("trust_anchor")
        if trust_anchor:
            trust_anchors.add(str(trust_anchor))
    device_count = sum(status_counts.values())
    return {
        "device_count": device_count,
        "used_device_count": len(used_device_ids),
        "unused_device_count": max(0, device_count - len(used_device_ids)),
        "status_counts": status_counts,
        "status_diversity": len(status_counts),
        "devices_with_not_before": devices_with_not_before,
        "devices_with_not_after": devices_with_not_after,
        "windowed_device_count": sum(
            1
            for entry in registry_entries
            if isinstance(entry, dict)
            and (
                entry.get("not_before") is not None
                or entry.get("not_after") is not None
            )
        ),
        "trust_anchor_count": len(trust_anchors),
    }


def _aggregate_enrollment_coverage(per_fixture: list[dict[str, Any]]) -> dict[str, Any]:
    device_counts = [
        int((item.get("enrollment_summary") or {}).get("device_count", 0))
        for item in per_fixture
    ]
    used_device_counts = [
        int((item.get("enrollment_summary") or {}).get("used_device_count", 0))
        for item in per_fixture
    ]
    unused_device_counts = [
        int((item.get("enrollment_summary") or {}).get("unused_device_count", 0))
        for item in per_fixture
    ]
    status_diversities = [
        int((item.get("enrollment_summary") or {}).get("status_diversity", 0))
        for item in per_fixture
    ]
    windowed_device_counts = [
        int((item.get("enrollment_summary") or {}).get("windowed_device_count", 0))
        for item in per_fixture
    ]
    not_before_counts = [
        int((item.get("enrollment_summary") or {}).get("devices_with_not_before", 0))
        for item in per_fixture
    ]
    not_after_counts = [
        int((item.get("enrollment_summary") or {}).get("devices_with_not_after", 0))
        for item in per_fixture
    ]
    trust_anchor_counts = [
        int((item.get("enrollment_summary") or {}).get("trust_anchor_count", 0))
        for item in per_fixture
    ]
    aggregate_status_counts: dict[str, int] = {}
    for item in per_fixture:
        for status, count in (
            (item.get("enrollment_summary") or {}).get("status_counts") or {}
        ).items():
            aggregate_status_counts[str(status)] = aggregate_status_counts.get(
                str(status), 0
            ) + int(count)
    return {
        "devices_per_fixture": {
            "min": min(device_counts),
            "max": max(device_counts),
            "mean": round(mean(device_counts), 3),
        },
        "used_devices_per_fixture": {
            "min": min(used_device_counts),
            "max": max(used_device_counts),
            "mean": round(mean(used_device_counts), 3),
        },
        "unused_devices_per_fixture": {
            "min": min(unused_device_counts),
            "max": max(unused_device_counts),
            "mean": round(mean(unused_device_counts), 3),
        },
        "status_diversity_per_fixture": {
            "min": min(status_diversities),
            "max": max(status_diversities),
            "mean": round(mean(status_diversities), 3),
        },
        "fixtures_with_mixed_statuses": sum(
            1 for value in status_diversities if value > 1
        ),
        "fixtures_with_windowed_enrollments": sum(
            1 for value in windowed_device_counts if value > 0
        ),
        "fixtures_with_unused_registry_entries": sum(
            1 for value in unused_device_counts if value > 0
        ),
        "windowed_devices_per_fixture": {
            "min": min(windowed_device_counts),
            "max": max(windowed_device_counts),
            "mean": round(mean(windowed_device_counts), 3),
        },
        "devices_with_not_before_per_fixture": {
            "min": min(not_before_counts),
            "max": max(not_before_counts),
            "mean": round(mean(not_before_counts), 3),
        },
        "devices_with_not_after_per_fixture": {
            "min": min(not_after_counts),
            "max": max(not_after_counts),
            "mean": round(mean(not_after_counts), 3),
        },
        "trust_anchors_per_fixture": {
            "min": min(trust_anchor_counts),
            "max": max(trust_anchor_counts),
            "mean": round(mean(trust_anchor_counts), 3),
        },
        "status_counts": dict(sorted(aggregate_status_counts.items())),
    }


def _aggregate_issue_coverage(per_fixture: list[dict[str, Any]]) -> dict[str, Any]:
    issue_code_sets = [
        sorted(set(str(code) for code in item.get("issue_codes", [])))
        for item in per_fixture
    ]
    issue_code_counts: dict[str, int] = {}
    for codes in issue_code_sets:
        for code in codes:
            issue_code_counts[code] = issue_code_counts.get(code, 0) + 1
    issue_codes_per_fixture = [len(codes) for codes in issue_code_sets]
    fixtures_with_issues = sum(1 for codes in issue_code_sets if codes)
    return {
        "fixtures_with_issues": fixtures_with_issues,
        "fixtures_without_issues": len(issue_code_sets) - fixtures_with_issues,
        "issue_codes_per_fixture": {
            "min": min(issue_codes_per_fixture),
            "max": max(issue_codes_per_fixture),
            "mean": round(mean(issue_codes_per_fixture), 3),
        },
        "fixture_counts": dict(sorted(issue_code_counts.items())),
    }


def _aggregate_control_issue_coverage(
    per_fixture: list[dict[str, Any]],
) -> dict[str, Any]:
    issue_codes = sorted(
        {str(code) for item in per_fixture for code in item.get("issue_codes", [])}
    )
    coverage: dict[str, dict[str, Any]] = {}
    for control in _CONTROL_ORDER:
        fixtures_with_control = 0
        fixtures_with_issues = 0
        issue_counts = {code: 0 for code in issue_codes}
        for item in per_fixture:
            active_controls = [
                str(entry)
                for entry in (
                    (item.get("policy_summary") or {}).get("active_controls") or []
                )
            ]
            if control not in active_controls:
                continue
            fixtures_with_control += 1
            observed_issue_codes = sorted(
                {str(code) for code in item.get("issue_codes", [])}
            )
            if observed_issue_codes:
                fixtures_with_issues += 1
            for code in observed_issue_codes:
                issue_counts[code] = issue_counts.get(code, 0) + 1
        coverage[control] = {
            "fixtures_with_control": fixtures_with_control,
            "fixtures_with_issues": fixtures_with_issues,
            "issue_counts": dict(sorted(issue_counts.items())),
        }
    return {
        "issue_codes": issue_codes,
        "controls": coverage,
    }


_CORPUS_BENCHMARK_SCHEMA = "iot-verification-benchmark-corpus/v1"
_CONTROL_ORDER = [
    "signatures",
    "registry",
    "anchors",
    "monotonic",
    "freshness",
    "future-skew",
]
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
    "verified_ok_rate": "#0f766e",
    "expected_match_rate": "#7c3aed",
    "corpus_depth": "#0f766e",
    "wire_cost": "#ea580c",
    "enrollment_used": "#0f766e",
    "enrollment_unused": "#b45309",
    "enrollment_windowed": "#7c3aed",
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
        "verification_policy": verification_policy
        if isinstance(verification_policy, dict)
        else None,
        "transport_summary": transport_summary,
        "matches_expected_report_count": matches_expected_report_count,
        "matches_expected_report_rate": round(
            matches_expected_report_count / iterations * 100, 3
        ),
        "verified_ok_count": verified_ok_count,
        "verified_ok_rate": round(verified_ok_count / iterations * 100, 3),
        "issue_codes": sorted(set(_issue_codes(last_replay))),
        "total_duration_ns": total_duration_ns,
        "throughput_iterations_per_second": round(
            iterations / (total_duration_ns / 1_000_000_000), 3
        ),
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
        summary["policy_summary"] = _fixture_policy_summary(fixture)
        summary["enrollment_summary"] = _fixture_enrollment_summary(fixture)
        per_fixture.append(summary)

    throughputs = [
        float(item["throughput_iterations_per_second"]) for item in per_fixture
    ]
    mean_latencies = [float(item["latency_ns"]["mean"]) for item in per_fixture]
    p95_latencies = [int(item["latency_ns"]["p95"]) for item in per_fixture]
    records_per_iteration = [
        int(item["records_per_iteration"] or 0) for item in per_fixture
    ]
    matching_fixtures = sum(
        1
        for item in per_fixture
        if item["matches_expected_report_count"] == item["iterations"]
    )
    verified_ok_fixtures = sum(
        1 for item in per_fixture if item["verified_ok_count"] == item["iterations"]
    )
    transport_fixtures = [
        item["transport_summary"]
        for item in per_fixture
        if isinstance(item.get("transport_summary"), dict)
    ]
    policy_coverage = _aggregate_policy_coverage(per_fixture)
    enrollment_coverage = _aggregate_enrollment_coverage(per_fixture)
    issue_coverage = _aggregate_issue_coverage(per_fixture)
    control_issue_coverage = _aggregate_control_issue_coverage(per_fixture)
    wire_bytes = [
        int(item["estimated_wire_bytes_per_iteration"])
        for item in transport_fixtures
        if "estimated_wire_bytes_per_iteration" in item
    ]
    fitting_fixtures = sum(
        1 for item in transport_fixtures if item.get("fits_max_payload") is True
    )
    payload_utilization_maxima = [
        float(item["payload_utilization"]["max_percent"])
        for item in transport_fixtures
        if isinstance(item.get("payload_utilization"), dict)
        and "max_percent" in item["payload_utilization"]
    ]
    payload_margins = [
        int(item["max_payload_margin_bytes"])
        for item in transport_fixtures
        if item.get("max_payload_margin_bytes") is not None
    ]
    over_budget_record_counts = [
        int(item["payload_overrun"]["records_over_budget"])
        for item in transport_fixtures
        if isinstance(item.get("payload_overrun"), dict)
        and item["payload_overrun"].get("records_over_budget") is not None
    ]
    payload_excess_maxima = [
        int(item["payload_overrun"]["max_excess_bytes"])
        for item in transport_fixtures
        if isinstance(item.get("payload_overrun"), dict)
        and item["payload_overrun"].get("max_excess_bytes") is not None
    ]
    payload_excess_totals = [
        int(item["payload_overrun"]["total_excess_bytes"])
        for item in transport_fixtures
        if isinstance(item.get("payload_overrun"), dict)
        and item["payload_overrun"].get("total_excess_bytes") is not None
    ]
    fragment_maxima = [
        int(item["fragmentation"]["max_fragments_per_record"])
        for item in transport_fixtures
        if isinstance(item.get("fragmentation"), dict)
        and item["fragmentation"].get("max_fragments_per_record") is not None
    ]
    fragmented_record_counts = [
        int(item["fragmentation"]["records_requiring_fragmentation"])
        for item in transport_fixtures
        if isinstance(item.get("fragmentation"), dict)
        and item["fragmentation"].get("records_requiring_fragmentation") is not None
    ]
    fragment_iteration_totals = [
        int(item["fragmentation"]["estimated_fragments_per_iteration"])
        for item in transport_fixtures
        if isinstance(item.get("fragmentation"), dict)
        and item["fragmentation"].get("estimated_fragments_per_iteration") is not None
    ]

    all_issue_codes = sorted(
        {code for item in per_fixture for code in item.get("issue_codes", [])}
    )

    return {
        "schema": _CORPUS_BENCHMARK_SCHEMA,
        "fixture_count": len(per_fixture),
        "iterations": iterations,
        "warmup_iterations": warmup_iterations,
        "fixtures": per_fixture,
        "aggregate": {
            "matching_fixtures": matching_fixtures,
            "matching_fixture_rate": round(
                matching_fixtures / len(per_fixture) * 100, 3
            ),
            "verified_ok_fixtures": verified_ok_fixtures,
            "verified_ok_fixture_rate": round(
                verified_ok_fixtures / len(per_fixture) * 100, 3
            ),
            "issue_codes": all_issue_codes,
            "issue_coverage": issue_coverage,
            "control_issue_coverage": control_issue_coverage,
            "total_records_per_iteration": sum(
                item["records_per_iteration"] or 0 for item in per_fixture
            ),
            "records_per_iteration": {
                "min": min(records_per_iteration),
                "max": max(records_per_iteration),
                "mean": round(mean(records_per_iteration), 3),
            },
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
            "policy_coverage": policy_coverage,
            "enrollment_coverage": enrollment_coverage,
            "transport_profiles": {
                "profile_count": len(transport_fixtures),
                "payload_fitting_fixtures": fitting_fixtures,
                "wire_bytes_per_iteration": None
                if not wire_bytes
                else {
                    "min": min(wire_bytes),
                    "max": max(wire_bytes),
                    "mean": round(mean(wire_bytes), 3),
                },
                "payload_utilization_max_percent": None
                if not payload_utilization_maxima
                else {
                    "min": round(min(payload_utilization_maxima), 3),
                    "max": round(max(payload_utilization_maxima), 3),
                    "mean": round(mean(payload_utilization_maxima), 3),
                },
                "max_payload_margin_bytes": None
                if not payload_margins
                else {
                    "min": min(payload_margins),
                    "max": max(payload_margins),
                    "mean": round(mean(payload_margins), 3),
                },
                "payload_overrun": None
                if not payload_excess_maxima
                else {
                    "records_over_budget": {
                        "min": min(over_budget_record_counts),
                        "max": max(over_budget_record_counts),
                        "mean": round(mean(over_budget_record_counts), 3),
                    },
                    "max_excess_bytes": {
                        "min": min(payload_excess_maxima),
                        "max": max(payload_excess_maxima),
                        "mean": round(mean(payload_excess_maxima), 3),
                    },
                    "total_excess_bytes": {
                        "min": min(payload_excess_totals),
                        "max": max(payload_excess_totals),
                        "mean": round(mean(payload_excess_totals), 3),
                    },
                },
                "fragmentation": None
                if not fragment_maxima
                else {
                    "max_fragments_per_record": {
                        "min": min(fragment_maxima),
                        "max": max(fragment_maxima),
                        "mean": round(mean(fragment_maxima), 3),
                    },
                    "records_requiring_fragmentation": {
                        "min": min(fragmented_record_counts),
                        "max": max(fragmented_record_counts),
                        "mean": round(mean(fragmented_record_counts), 3),
                    },
                    "estimated_fragments_per_iteration": {
                        "min": min(fragment_iteration_totals),
                        "max": max(fragment_iteration_totals),
                        "mean": round(mean(fragment_iteration_totals), 3),
                    },
                },
                "names": sorted(
                    {
                        str(item.get("profile", {}).get("name"))
                        for item in transport_fixtures
                        if item.get("profile", {}).get("name")
                    }
                ),
            },
        },
    }


def render_benchmark_corpus_markdown(summary: dict[str, Any]) -> str:
    if summary.get("schema") != _CORPUS_BENCHMARK_SCHEMA:
        raise ValueError(
            f"unsupported corpus benchmark schema: {summary.get('schema')!r}"
        )

    lines = [
        "# IoT verification benchmark corpus",
        "",
        f"- fixtures: {summary['fixture_count']}",
        f"- iterations per fixture: {summary['iterations']}",
        f"- warmup iterations: {summary['warmup_iterations']}",
        (
            "- per-fixture record depth: "
            f"min {summary['aggregate']['records_per_iteration']['min']}, "
            f"mean {summary['aggregate']['records_per_iteration']['mean']}, "
            f"max {summary['aggregate']['records_per_iteration']['max']} records/iteration"
        ),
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
            f"{summary['aggregate']['matching_fixtures']}/{summary['fixture_count']} "
            f"({summary['aggregate']['matching_fixture_rate']}%)"
        ),
        (
            "- fixtures with verifier-ok outcomes on every iteration: "
            f"{summary['aggregate']['verified_ok_fixtures']}/{summary['fixture_count']} "
            f"({summary['aggregate']['verified_ok_fixture_rate']}%)"
        ),
        (
            "- issue codes observed in corpus: "
            f"{', '.join(summary['aggregate'].get('issue_codes') or ['none'])}"
        ),
        (
            "- issue coverage: "
            f"fixtures with issues {summary['aggregate']['issue_coverage']['fixtures_with_issues']}/{summary['fixture_count']}, "
            f"issue codes/fixture {summary['aggregate']['issue_coverage']['issue_codes_per_fixture']['min']}.."
            f"{summary['aggregate']['issue_coverage']['issue_codes_per_fixture']['max']}, "
            f"fixture counts {', '.join(f'{code}={count}' for code, count in summary['aggregate']['issue_coverage']['fixture_counts'].items()) or 'none'}"
        ),
        (
            "- policy coverage: "
            f"signatures {summary['aggregate']['policy_coverage']['counts']['signature_enforcement']}/{summary['fixture_count']}, "
            f"registry {summary['aggregate']['policy_coverage']['counts']['registry_enforcement']}/{summary['fixture_count']}, "
            f"anchors {summary['aggregate']['policy_coverage']['counts']['trusted_anchor_gating']}/{summary['fixture_count']}, "
            f"monotonic {summary['aggregate']['policy_coverage']['counts']['monotonic_timestamps']}/{summary['fixture_count']}, "
            f"freshness {summary['aggregate']['policy_coverage']['counts']['freshness_window']}/{summary['fixture_count']}, "
            f"future-skew {summary['aggregate']['policy_coverage']['counts']['future_skew_guard']}/{summary['fixture_count']}"
        ),
        (
            "- enrollment coverage: "
            f"devices/fixture {summary['aggregate']['enrollment_coverage']['devices_per_fixture']['min']}.."
            f"{summary['aggregate']['enrollment_coverage']['devices_per_fixture']['max']}, "
            f"windowed fixtures {summary['aggregate']['enrollment_coverage']['fixtures_with_windowed_enrollments']}/{summary['fixture_count']}, "
            f"mixed-status fixtures {summary['aggregate']['enrollment_coverage']['fixtures_with_mixed_statuses']}/{summary['fixture_count']}, "
            f"unused registry entries {summary['aggregate']['enrollment_coverage']['fixtures_with_unused_registry_entries']}/{summary['fixture_count']}, "
            f"status totals {', '.join(f'{status}={count}' for status, count in summary['aggregate']['enrollment_coverage']['status_counts'].items()) or 'none'}"
        ),
        "",
        "| fixture | transport | active controls | records/iter | ok iters | ok rate % | match iters | match rate % | issue codes | throughput iter/s | latency mean ns | latency p95 ns | est. wire bytes | payload util. max % | payload margin bytes | records over budget | max payload excess bytes | total payload excess bytes | max frags/record | payload fit |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for fixture in summary["fixtures"]:
        fixture_label = (
            fixture.get("fixture_id") or f"fixture-{fixture['fixture_index']}"
        )
        if fixture.get("fixture_path"):
            fixture_label = f"{fixture_label} (`{fixture['fixture_path']}`)"
        transport_summary = fixture.get("transport_summary") or {}
        profile = transport_summary.get("profile") or {}
        fragmentation = transport_summary.get("fragmentation") or {}
        payload_overrun = transport_summary.get("payload_overrun") or {}
        policy_summary = fixture.get("policy_summary") or {}
        active_controls = ", ".join(policy_summary.get("active_controls") or ["none"])
        lines.append(
            "| {fixture} | {transport} | {active_controls} | {records} | {ok_iters} | {ok_rate} | {match_iters} | {match_rate} | {issue_codes} | {throughput} | {mean_latency} | {p95_latency} | {wire_bytes} | {payload_utilization} | {payload_margin} | {records_over_budget} | {payload_excess} | {total_payload_excess} | {max_fragments} | {payload_fit} |".format(
                fixture=fixture_label,
                transport=profile.get("name", "n/a"),
                active_controls=active_controls,
                records=fixture.get("records_per_iteration") or 0,
                ok_iters=fixture.get("verified_ok_count") or 0,
                ok_rate=fixture.get("verified_ok_rate", "n/a"),
                match_iters=fixture.get("matches_expected_report_count") or 0,
                match_rate=fixture.get("matches_expected_report_rate", "n/a"),
                issue_codes=", ".join(fixture.get("issue_codes") or ["none"]),
                throughput=fixture.get("throughput_iterations_per_second"),
                mean_latency=fixture["latency_ns"]["mean"],
                p95_latency=fixture["latency_ns"]["p95"],
                wire_bytes=transport_summary.get(
                    "estimated_wire_bytes_per_iteration", "n/a"
                ),
                payload_utilization=(
                    transport_summary.get("payload_utilization", {}).get(
                        "max_percent", "n/a"
                    )
                    if isinstance(transport_summary.get("payload_utilization"), dict)
                    else "n/a"
                ),
                payload_margin=transport_summary.get("max_payload_margin_bytes", "n/a"),
                records_over_budget=(
                    payload_overrun.get("records_over_budget", "n/a")
                    if isinstance(payload_overrun, dict)
                    else "n/a"
                ),
                payload_excess=(
                    payload_overrun.get("max_excess_bytes", "n/a")
                    if isinstance(payload_overrun, dict)
                    else "n/a"
                ),
                total_payload_excess=(
                    payload_overrun.get("total_excess_bytes", "n/a")
                    if isinstance(payload_overrun, dict)
                    else "n/a"
                ),
                max_fragments=(
                    fragmentation.get("max_fragments_per_record", "n/a")
                    if isinstance(fragmentation, dict)
                    else "n/a"
                ),
                payload_fit=(
                    "yes"
                    if transport_summary.get("fits_max_payload") is True
                    else "no"
                    if transport_summary.get("fits_max_payload") is False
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
    return (
        _SVG_WIDTH - _PLOT_LEFT - _PLOT_RIGHT,
        _SVG_HEIGHT - _PLOT_TOP - _PLOT_BOTTOM,
    )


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


def _issue_codes(entry: dict[str, Any] | None) -> list[str]:
    payload = entry or {}
    report = payload.get("report") if isinstance(payload, dict) else None
    if not isinstance(report, dict) and isinstance(payload, dict):
        report = payload
    issues = report.get("issues") or [] if isinstance(report, dict) else []
    codes = []
    for issue in issues:
        if isinstance(issue, dict) and issue.get("code"):
            codes.append(str(issue["code"]))
    return codes


def _issue_code_label(fixture: dict[str, Any]) -> str:
    codes = _issue_codes(
        (fixture.get("last_replay") or fixture) if isinstance(fixture, dict) else None
    )
    if not codes:
        return "none"
    unique_codes = sorted(set(codes))
    if len(unique_codes) == 1:
        return unique_codes[0]
    return ",".join(unique_codes[:2]) + ("+" if len(unique_codes) > 2 else "")


def _resolved_control_issue_coverage(summary: dict[str, Any]) -> dict[str, Any]:
    aggregate = summary.get("aggregate") if isinstance(summary, dict) else None
    coverage = (
        aggregate.get("control_issue_coverage") if isinstance(aggregate, dict) else None
    )
    if isinstance(coverage, dict) and isinstance(coverage.get("controls"), dict):
        return coverage
    fixtures = summary.get("fixtures") if isinstance(summary, dict) else None
    if isinstance(fixtures, list):
        return _aggregate_control_issue_coverage(
            [fixture for fixture in fixtures if isinstance(fixture, dict)]
        )
    return {
        "issue_codes": [],
        "controls": {
            control: {
                "fixtures_with_control": 0,
                "fixtures_with_issues": 0,
                "issue_counts": {},
            }
            for control in _CONTROL_ORDER
        },
    }


def render_benchmark_latency_svg(summary: dict[str, Any]) -> str:
    if summary.get("schema") != _CORPUS_BENCHMARK_SCHEMA:
        raise ValueError(
            f"unsupported corpus benchmark schema: {summary.get('schema')!r}"
        )
    fixtures = summary["fixtures"]
    max_latency = max(
        max(float(fixture["latency_ns"]["mean"]), float(fixture["latency_ns"]["p95"]))
        for fixture in fixtures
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
        x = _bar_x(
            index, len(fixtures), bar_width=bar_width, cluster_width=cluster_width
        )
        fixture_label = (
            fixture.get("fixture_id") or f"fixture-{fixture['fixture_index']}"
        )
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
        raise ValueError(
            f"unsupported corpus benchmark schema: {summary.get('schema')!r}"
        )
    fixtures = summary["fixtures"]
    max_throughput = max(
        float(fixture["throughput_iterations_per_second"]) for fixture in fixtures
    )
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
        x = _bar_x(
            index, len(fixtures), bar_width=bar_width, cluster_width=cluster_width
        )
        fixture_label = (
            fixture.get("fixture_id") or f"fixture-{fixture['fixture_index']}"
        )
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


def render_benchmark_transport_svg(summary: dict[str, Any]) -> str:
    if summary.get("schema") != _CORPUS_BENCHMARK_SCHEMA:
        raise ValueError(
            f"unsupported corpus benchmark schema: {summary.get('schema')!r}"
        )
    fixtures = summary["fixtures"]
    utilization_values = []
    for fixture in fixtures:
        transport_summary = fixture.get("transport_summary") or {}
        payload_utilization = transport_summary.get("payload_utilization") or {}
        max_percent = payload_utilization.get("max_percent")
        if max_percent is not None:
            utilization_values.append(float(max_percent))
    max_utilization = max(utilization_values) if utilization_values else 100.0
    max_utilization = max(max_utilization, 100.0)
    plot_width, plot_height = _figure_plot_dimensions()
    pieces = _svg_header(
        title="IoT transport payload budget utilization",
        subtitle=(
            "Maximum per-record payload utilization against declared transport ceilings; "
            "bars above 100% exceed the stated budget."
        ),
    )
    for grid_index in range(5):
        fraction = grid_index / 4
        y = _PLOT_TOP + plot_height - plot_height * fraction
        tick_value = max_utilization * fraction
        pieces.append(
            f'<line x1="{_PLOT_LEFT}" y1="{y:.2f}" x2="{_PLOT_LEFT + plot_width}" y2="{y:.2f}" stroke="#cbd5e1" stroke-width="1" stroke-dasharray="4 4" />'
        )
        pieces.append(
            f'<text x="{_PLOT_LEFT - 10}" y="{y + 4:.2f}" text-anchor="end" font-size="12" font-family="Arial, sans-serif" fill="#334155">{tick_value:.0f}%</text>'
        )
    budget_y = _PLOT_TOP + plot_height - _bar_height(100.0, max_utilization)
    pieces.append(
        f'<line x1="{_PLOT_LEFT}" y1="{budget_y:.2f}" x2="{_PLOT_LEFT + plot_width}" y2="{budget_y:.2f}" stroke="#b91c1c" stroke-width="2" stroke-dasharray="6 4" />'
    )
    bar_width = 58.0
    cluster_width = bar_width
    for index, fixture in enumerate(fixtures):
        x = _bar_x(
            index, len(fixtures), bar_width=bar_width, cluster_width=cluster_width
        )
        fixture_label = (
            fixture.get("fixture_id") or f"fixture-{fixture['fixture_index']}"
        )
        transport_summary = fixture.get("transport_summary") or {}
        payload_utilization = transport_summary.get("payload_utilization") or {}
        utilization = float(payload_utilization.get("max_percent", 0.0))
        height = _bar_height(utilization, max_utilization)
        y = _PLOT_TOP + plot_height - height
        fill = (
            _BAR_COLORS["ok"]
            if transport_summary.get("fits_max_payload") is True
            else _BAR_COLORS["expected_mismatch"]
        )
        pieces.append(
            f'<rect x="{x:.2f}" y="{y:.2f}" width="{bar_width:.2f}" height="{height:.2f}" fill="{fill}" rx="6" ry="6" />'
        )
        pieces.append(
            f'<text x="{x + bar_width / 2:.2f}" y="{y - 8:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#0f172a">{utilization:.1f}%</text>'
        )
        pieces.append(
            f'<text x="{x + bar_width / 2:.2f}" y="{_PLOT_TOP + plot_height + 20:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#334155">{index + 1}</text>'
        )
        pieces.append(
            f'<text x="{x + bar_width / 2:.2f}" y="{_PLOT_TOP + plot_height + 36:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#64748b">{_escape(fixture_label[:24])}</text>'
        )
        margin = transport_summary.get("max_payload_margin_bytes")
        payload_overrun = transport_summary.get("payload_overrun") or {}
        fragmentation = transport_summary.get("fragmentation") or {}
        max_fragments = (
            fragmentation.get("max_fragments_per_record")
            if isinstance(fragmentation, dict)
            else None
        )
        if margin is not None:
            margin_label = f"margin {margin} B"
            detail_label = (
                f"max frags {max_fragments}" if max_fragments is not None else None
            )
            if isinstance(payload_overrun, dict) and payload_overrun.get(
                "max_excess_bytes", 0
            ):
                margin_label = f"excess {payload_overrun['max_excess_bytes']} B"
                records_over_budget = payload_overrun.get("records_over_budget", 0)
                total_excess_bytes = payload_overrun.get(
                    "total_excess_bytes", payload_overrun["max_excess_bytes"]
                )
                detail_label = f"over {records_over_budget} rec / {total_excess_bytes} B · frags {max_fragments}"
            pieces.append(
                f'<text x="{x + bar_width / 2:.2f}" y="{_PLOT_TOP + plot_height + 52:.2f}" text-anchor="middle" font-size="10" font-family="Arial, sans-serif" fill="#475569">{_escape(margin_label)}</text>'
            )
            if detail_label:
                pieces.append(
                    f'<text x="{x + bar_width / 2:.2f}" y="{_PLOT_TOP + plot_height + 66:.2f}" text-anchor="middle" font-size="10" font-family="Arial, sans-serif" fill="#475569">{_escape(detail_label)}</text>'
                )
    notes_y = _SVG_HEIGHT - 32
    pieces.extend(
        [
            f'<rect x="{_PLOT_LEFT:.2f}" y="{notes_y - 10:.2f}" width="12" height="12" fill="{_BAR_COLORS["ok"]}" rx="2" ry="2" />',
            f'<text x="{_PLOT_LEFT + 18:.2f}" y="{notes_y:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">fits declared payload ceiling</text>',
            f'<rect x="{_PLOT_LEFT + 212:.2f}" y="{notes_y - 10:.2f}" width="12" height="12" fill="{_BAR_COLORS["expected_mismatch"]}" rx="2" ry="2" />',
            f'<text x="{_PLOT_LEFT + 230:.2f}" y="{notes_y:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">exceeds declared payload ceiling</text>',
            f'<line x1="{_PLOT_LEFT + 482:.2f}" y1="{notes_y - 4:.2f}" x2="{_PLOT_LEFT + 514:.2f}" y2="{notes_y - 4:.2f}" stroke="#b91c1c" stroke-width="2" stroke-dasharray="6 4" />',
            f'<text x="{_PLOT_LEFT + 522:.2f}" y="{notes_y:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">100% budget line</text>',
            f'<text x="{_SVG_WIDTH / 2:.1f}" y="{_SVG_HEIGHT - 12:.2f}" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#0f172a">Fixture index / label</text>',
            f'<text x="26" y="{_SVG_HEIGHT / 2:.1f}" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#0f172a" transform="rotate(-90 26 {_SVG_HEIGHT / 2:.1f})">Max payload utilization (%)</text>',
        ]
    )
    pieces.append(_svg_footer())
    return "\n".join(pieces)


def render_benchmark_outcomes_svg(summary: dict[str, Any]) -> str:
    if summary.get("schema") != _CORPUS_BENCHMARK_SCHEMA:
        raise ValueError(
            f"unsupported corpus benchmark schema: {summary.get('schema')!r}"
        )
    fixtures = summary["fixtures"]
    plot_width, plot_height = _figure_plot_dimensions()
    pieces = _svg_header(
        title="IoT verification outcome stability by fixture",
        subtitle=(
            f"Verifier-ok and expected-report agreement rates across {summary['fixture_count']} fixtures; "
            f"issue labels reflect the last replay report."
        ),
    )
    for grid_index in range(5):
        fraction = grid_index / 4
        y = _PLOT_TOP + plot_height - plot_height * fraction
        tick_value = 100 * fraction
        pieces.append(
            f'<line x1="{_PLOT_LEFT}" y1="{y:.2f}" x2="{_PLOT_LEFT + plot_width}" y2="{y:.2f}" stroke="#cbd5e1" stroke-width="1" stroke-dasharray="4 4" />'
        )
        pieces.append(
            f'<text x="{_PLOT_LEFT - 10}" y="{y + 4:.2f}" text-anchor="end" font-size="12" font-family="Arial, sans-serif" fill="#334155">{tick_value:.0f}%</text>'
        )
    bar_width = 24.0
    cluster_width = 64.0
    for index, fixture in enumerate(fixtures):
        x = _bar_x(
            index, len(fixtures), bar_width=bar_width, cluster_width=cluster_width
        )
        fixture_label = (
            fixture.get("fixture_id") or f"fixture-{fixture['fixture_index']}"
        )
        verified_ok_rate = float(fixture.get("verified_ok_rate", 0.0))
        match_rate = float(fixture.get("matches_expected_report_rate", 0.0))
        ok_height = _bar_height(verified_ok_rate, 100.0)
        match_height = _bar_height(match_rate, 100.0)
        ok_y = _PLOT_TOP + plot_height - ok_height
        match_x = x + bar_width + 12.0
        match_y = _PLOT_TOP + plot_height - match_height
        pieces.append(
            f'<rect x="{x:.2f}" y="{ok_y:.2f}" width="{bar_width:.2f}" height="{ok_height:.2f}" fill="{_BAR_COLORS["verified_ok_rate"]}" rx="6" ry="6" />'
        )
        pieces.append(
            f'<rect x="{match_x:.2f}" y="{match_y:.2f}" width="{bar_width:.2f}" height="{match_height:.2f}" fill="{_BAR_COLORS["expected_match_rate"]}" rx="6" ry="6" />'
        )
        pieces.append(
            f'<text x="{x + bar_width / 2:.2f}" y="{ok_y - 8:.2f}" text-anchor="middle" font-size="10" font-family="Arial, sans-serif" fill="#0f172a">{verified_ok_rate:.1f}</text>'
        )
        pieces.append(
            f'<text x="{match_x + bar_width / 2:.2f}" y="{match_y - 8:.2f}" text-anchor="middle" font-size="10" font-family="Arial, sans-serif" fill="#0f172a">{match_rate:.1f}</text>'
        )
        center_x = x + cluster_width / 2
        pieces.append(
            f'<text x="{center_x:.2f}" y="{_PLOT_TOP + plot_height + 20:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#334155">{index + 1}</text>'
        )
        pieces.append(
            f'<text x="{center_x:.2f}" y="{_PLOT_TOP + plot_height + 36:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#64748b">{_escape(fixture_label[:24])}</text>'
        )
        pieces.append(
            f'<text x="{center_x:.2f}" y="{_PLOT_TOP + plot_height + 52:.2f}" text-anchor="middle" font-size="10" font-family="Arial, sans-serif" fill="#475569">issue {_escape(_issue_code_label(fixture))}</text>'
        )
    notes_y = _SVG_HEIGHT - 32
    pieces.extend(
        [
            f'<rect x="{_PLOT_LEFT:.2f}" y="{notes_y - 10:.2f}" width="12" height="12" fill="{_BAR_COLORS["verified_ok_rate"]}" rx="2" ry="2" />',
            f'<text x="{_PLOT_LEFT + 18:.2f}" y="{notes_y:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">verifier-ok iteration rate</text>',
            f'<rect x="{_PLOT_LEFT + 220:.2f}" y="{notes_y - 10:.2f}" width="12" height="12" fill="{_BAR_COLORS["expected_match_rate"]}" rx="2" ry="2" />',
            f'<text x="{_PLOT_LEFT + 238:.2f}" y="{notes_y:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">expected-report match rate</text>',
            f'<text x="{_SVG_WIDTH / 2:.1f}" y="{_SVG_HEIGHT - 12:.2f}" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#0f172a">Fixture index / label</text>',
            f'<text x="26" y="{_SVG_HEIGHT / 2:.1f}" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#0f172a" transform="rotate(-90 26 {_SVG_HEIGHT / 2:.1f})">Outcome rate (%)</text>',
        ]
    )
    pieces.append(_svg_footer())
    return "\n".join(pieces)


def render_benchmark_policy_svg(summary: dict[str, Any]) -> str:
    if summary.get("schema") != _CORPUS_BENCHMARK_SCHEMA:
        raise ValueError(
            f"unsupported corpus benchmark schema: {summary.get('schema')!r}"
        )
    fixtures = summary["fixtures"]
    rows = [
        ("signature_enforcement", "signatures"),
        ("registry_enforcement", "registry"),
        ("trusted_anchor_gating", "anchors"),
        ("monotonic_timestamps", "monotonic"),
        ("freshness_window", "freshness"),
        ("future_skew_guard", "future-skew"),
    ]
    counts = summary["aggregate"]["policy_coverage"]["counts"]
    plot_width, plot_height = _figure_plot_dimensions()
    cell_width = plot_width / max(len(fixtures), 1)
    cell_height = plot_height / len(rows)
    pieces = _svg_header(
        title="IoT verifier policy coverage by fixture",
        subtitle=(
            "Heatmap of which verifier controls are active in each replay fixture; "
            f"active control count spans {summary['aggregate']['policy_coverage']['active_controls_per_fixture']['min']}.."
            f"{summary['aggregate']['policy_coverage']['active_controls_per_fixture']['max']} per fixture."
        ),
    )
    for row_index, (count_key, label) in enumerate(rows):
        y = _PLOT_TOP + row_index * cell_height
        pieces.append(
            f'<text x="{_PLOT_LEFT - 10:.2f}" y="{y + cell_height / 2 + 4:.2f}" text-anchor="end" font-size="12" font-family="Arial, sans-serif" fill="#334155">{_escape(label)}</text>'
        )
        pieces.append(
            f'<text x="{_PLOT_LEFT + plot_width + 10:.2f}" y="{y + cell_height / 2 + 4:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#475569">{counts[count_key]}/{summary["fixture_count"]}</text>'
        )
        for col_index, fixture in enumerate(fixtures):
            x = _PLOT_LEFT + col_index * cell_width
            policy_summary = fixture.get("policy_summary") or {}
            active = False
            if count_key == "signature_enforcement":
                active = bool(policy_summary.get("require_signatures", False))
            elif count_key == "registry_enforcement":
                active = bool(policy_summary.get("require_registered_devices", False))
            elif count_key == "trusted_anchor_gating":
                active = bool(policy_summary.get("has_trusted_anchor_policy", False))
            elif count_key == "monotonic_timestamps":
                active = bool(policy_summary.get("require_monotonic_timestamps", False))
            elif count_key == "freshness_window":
                active = bool(policy_summary.get("has_max_record_age", False))
            elif count_key == "future_skew_guard":
                active = bool(policy_summary.get("has_max_future_skew", False))
            fill = "#1d4ed8" if active else "#e2e8f0"
            stroke = "#0f172a" if active else "#94a3b8"
            pieces.append(
                f'<rect x="{x + 4:.2f}" y="{y + 4:.2f}" width="{max(cell_width - 8, 12):.2f}" height="{max(cell_height - 8, 12):.2f}" fill="{fill}" stroke="{stroke}" stroke-width="1" rx="6" ry="6" />'
            )
    for index, fixture in enumerate(fixtures):
        x = _PLOT_LEFT + index * cell_width + cell_width / 2
        fixture_label = (
            fixture.get("fixture_id") or f"fixture-{fixture['fixture_index']}"
        )
        pieces.append(
            f'<text x="{x:.2f}" y="{_PLOT_TOP + plot_height + 20:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#334155">{index + 1}</text>'
        )
        pieces.append(
            f'<text x="{x:.2f}" y="{_PLOT_TOP + plot_height + 36:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#64748b">{_escape(fixture_label[:20])}</text>'
        )
        pieces.append(
            f'<text x="{x:.2f}" y="{_PLOT_TOP + plot_height + 52:.2f}" text-anchor="middle" font-size="10" font-family="Arial, sans-serif" fill="#475569">{int((fixture.get("policy_summary") or {}).get("active_control_count", 0))} ctrls</text>'
        )
    notes_y = _SVG_HEIGHT - 32
    pieces.extend(
        [
            f'<rect x="{_PLOT_LEFT:.2f}" y="{notes_y - 10:.2f}" width="12" height="12" fill="#1d4ed8" rx="2" ry="2" />',
            f'<text x="{_PLOT_LEFT + 18:.2f}" y="{notes_y:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">control active in fixture policy</text>',
            f'<rect x="{_PLOT_LEFT + 236:.2f}" y="{notes_y - 10:.2f}" width="12" height="12" fill="#e2e8f0" stroke="#94a3b8" stroke-width="1" rx="2" ry="2" />',
            f'<text x="{_PLOT_LEFT + 254:.2f}" y="{notes_y:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">control absent from fixture policy</text>',
            f'<text x="{_SVG_WIDTH / 2:.1f}" y="{_SVG_HEIGHT - 12:.2f}" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#0f172a">Fixture index / label</text>',
        ]
    )
    pieces.append(_svg_footer())
    return "\n".join(pieces)


def render_benchmark_control_issue_svg(summary: dict[str, Any]) -> str:
    if summary.get("schema") != _CORPUS_BENCHMARK_SCHEMA:
        raise ValueError(
            f"unsupported corpus benchmark schema: {summary.get('schema')!r}"
        )
    coverage = _resolved_control_issue_coverage(summary)
    issue_codes = [str(code) for code in coverage.get("issue_codes") or []]
    controls = [
        (
            control,
            (coverage.get("controls") or {}).get(control)
            or {
                "fixtures_with_control": 0,
                "fixtures_with_issues": 0,
                "issue_counts": {},
            },
        )
        for control in _CONTROL_ORDER
    ]
    plot_width, plot_height = _figure_plot_dimensions()
    pieces = _svg_header(
        title="IoT verifier control / issue co-coverage",
        subtitle=(
            "Fixture-level co-coverage of active verifier controls and observed issue codes; "
            "coverage only, not causal attribution."
        ),
    )
    if not issue_codes:
        pieces.extend(
            [
                f'<text x="{_SVG_WIDTH / 2:.1f}" y="{_SVG_HEIGHT / 2 - 10:.2f}" text-anchor="middle" font-size="18" font-family="Arial, sans-serif" fill="#0f172a">No issue-bearing fixtures in current corpus.</text>',
                f'<text x="{_SVG_WIDTH / 2:.1f}" y="{_SVG_HEIGHT / 2 + 16:.2f}" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#475569">Add more negative fixtures to populate the control / issue mapping.</text>',
            ]
        )
        pieces.append(_svg_footer())
        return "\n".join(pieces)

    cell_width = plot_width / max(len(issue_codes), 1)
    cell_height = plot_height / max(len(controls), 1)
    max_count = max(
        1,
        max(
            int(((data.get("issue_counts") or {}).get(issue_code, 0) or 0))
            for _, data in controls
            for issue_code in issue_codes
        ),
    )
    for row_index, (control, data) in enumerate(controls):
        y = _PLOT_TOP + row_index * cell_height
        fixtures_with_control = int(data.get("fixtures_with_control", 0) or 0)
        fixtures_with_issues = int(data.get("fixtures_with_issues", 0) or 0)
        pieces.append(
            f'<text x="{_PLOT_LEFT - 10:.2f}" y="{y + cell_height / 2 - 4:.2f}" text-anchor="end" font-size="12" font-family="Arial, sans-serif" fill="#334155">{_escape(control)}</text>'
        )
        pieces.append(
            f'<text x="{_PLOT_LEFT - 10:.2f}" y="{y + cell_height / 2 + 11:.2f}" text-anchor="end" font-size="10" font-family="Arial, sans-serif" fill="#64748b">{fixtures_with_issues}/{fixtures_with_control} neg</text>'
        )
        for col_index, issue_code in enumerate(issue_codes):
            x = _PLOT_LEFT + col_index * cell_width
            count = int(((data.get("issue_counts") or {}).get(issue_code, 0) or 0))
            if count > 0:
                fill = "#1d4ed8"
                fill_opacity = 0.3 + (0.55 * (count / max_count))
                stroke = "#1d4ed8"
            else:
                fill = "#e2e8f0"
                fill_opacity = 1.0
                stroke = "#94a3b8"
            pieces.append(
                f'<rect x="{x + 4:.2f}" y="{y + 4:.2f}" width="{max(cell_width - 8, 18):.2f}" height="{max(cell_height - 8, 18):.2f}" fill="{fill}" fill-opacity="{fill_opacity:.3f}" stroke="{stroke}" stroke-width="1" rx="6" ry="6" />'
            )
            pieces.append(
                f'<text x="{x + cell_width / 2:.2f}" y="{y + cell_height / 2 + 4:.2f}" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#0f172a">{count}</text>'
            )
    for index, issue_code in enumerate(issue_codes):
        x = _PLOT_LEFT + index * cell_width + cell_width / 2
        pieces.append(
            f'<text x="{x:.2f}" y="{_PLOT_TOP + plot_height + 20:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#334155">{index + 1}</text>'
        )
        pieces.append(
            f'<text x="{x:.2f}" y="{_PLOT_TOP + plot_height + 38:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#64748b">{_escape(issue_code[:24])}</text>'
        )
    notes_y = _SVG_HEIGHT - 32
    pieces.extend(
        [
            f'<rect x="{_PLOT_LEFT:.2f}" y="{notes_y - 10:.2f}" width="12" height="12" fill="#1d4ed8" fill-opacity="0.780" rx="2" ry="2" />',
            f'<text x="{_PLOT_LEFT + 18:.2f}" y="{notes_y:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">control active + issue observed in fixture</text>',
            f'<rect x="{_PLOT_LEFT + 280:.2f}" y="{notes_y - 10:.2f}" width="12" height="12" fill="#e2e8f0" stroke="#94a3b8" stroke-width="1" rx="2" ry="2" />',
            f'<text x="{_PLOT_LEFT + 298:.2f}" y="{notes_y:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">no fixture-level overlap</text>',
            f'<text x="{_SVG_WIDTH / 2:.1f}" y="{_SVG_HEIGHT - 12:.2f}" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#0f172a">Issue-code index / label</text>',
        ]
    )
    pieces.append(_svg_footer())
    return "\n".join(pieces)


def render_benchmark_enrollment_svg(summary: dict[str, Any]) -> str:
    if summary.get("schema") != _CORPUS_BENCHMARK_SCHEMA:
        raise ValueError(
            f"unsupported corpus benchmark schema: {summary.get('schema')!r}"
        )
    fixtures = summary["fixtures"]
    enrollment_values = [
        max(
            float(
                (fixture.get("enrollment_summary") or {}).get("used_device_count", 0.0)
                or 0.0
            ),
            float(
                (fixture.get("enrollment_summary") or {}).get(
                    "unused_device_count", 0.0
                )
                or 0.0
            ),
            float(
                (fixture.get("enrollment_summary") or {}).get(
                    "windowed_device_count", 0.0
                )
                or 0.0
            ),
        )
        for fixture in fixtures
    ]
    max_devices = max(enrollment_values) if enrollment_values else 1.0
    max_devices = max(max_devices, 1.0)
    plot_width, plot_height = _figure_plot_dimensions()
    pieces = _svg_header(
        title="IoT enrollment coverage by fixture",
        subtitle=(
            "Used vs unused registry entries plus windowed enrollments per fixture; "
            "this keeps enrollment diversity claims explicit instead of implied."
        ),
    )
    for grid_index in range(5):
        fraction = grid_index / 4
        y = _PLOT_TOP + plot_height - plot_height * fraction
        tick_value = max_devices * fraction
        pieces.append(
            f'<line x1="{_PLOT_LEFT}" y1="{y:.2f}" x2="{_PLOT_LEFT + plot_width}" y2="{y:.2f}" stroke="#cbd5e1" stroke-width="1" stroke-dasharray="4 4" />'
        )
        pieces.append(
            f'<text x="{_PLOT_LEFT - 10}" y="{y + 4:.2f}" text-anchor="end" font-size="12" font-family="Arial, sans-serif" fill="#334155">{tick_value:.1f}</text>'
        )
    bar_width = 22.0
    cluster_width = bar_width * 3 + 20.0
    for index, fixture in enumerate(fixtures):
        x = _bar_x(
            index, len(fixtures), bar_width=bar_width, cluster_width=cluster_width
        )
        fixture_label = (
            fixture.get("fixture_id") or f"fixture-{fixture['fixture_index']}"
        )
        enrollment_summary = fixture.get("enrollment_summary") or {}
        values = [
            (
                0.0,
                float(enrollment_summary.get("used_device_count", 0.0) or 0.0),
                _BAR_COLORS["enrollment_used"],
                "used",
            ),
            (
                bar_width + 10.0,
                float(enrollment_summary.get("unused_device_count", 0.0) or 0.0),
                _BAR_COLORS["enrollment_unused"],
                "unused",
            ),
            (
                (bar_width + 10.0) * 2,
                float(enrollment_summary.get("windowed_device_count", 0.0) or 0.0),
                _BAR_COLORS["enrollment_windowed"],
                "windowed",
            ),
        ]
        for offset, value, color, label in values:
            bar_height = _bar_height(value, max_devices)
            bar_y = _PLOT_TOP + plot_height - bar_height
            bar_x = x + offset
            pieces.append(
                f'<rect x="{bar_x:.2f}" y="{bar_y:.2f}" width="{bar_width:.2f}" height="{bar_height:.2f}" fill="{color}" rx="5" ry="5" />'
            )
            pieces.append(
                f'<text x="{bar_x + bar_width / 2:.2f}" y="{bar_y - 8:.2f}" text-anchor="middle" font-size="10" font-family="Arial, sans-serif" fill="#0f172a">{label} {value:.0f}</text>'
            )
        status_diversity = int(enrollment_summary.get("status_diversity", 0) or 0)
        trust_anchor_count = int(enrollment_summary.get("trust_anchor_count", 0) or 0)
        pieces.append(
            f'<text x="{x + cluster_width / 2:.2f}" y="{_PLOT_TOP + plot_height + 18:.2f}" text-anchor="middle" font-size="10" font-family="Arial, sans-serif" fill="#334155">status mix {status_diversity}</text>'
        )
        pieces.append(
            f'<text x="{x + cluster_width / 2:.2f}" y="{_PLOT_TOP + plot_height + 32:.2f}" text-anchor="middle" font-size="10" font-family="Arial, sans-serif" fill="#475569">anchors {trust_anchor_count}</text>'
        )
        pieces.append(
            f'<text x="{x + cluster_width / 2:.2f}" y="{_PLOT_TOP + plot_height + 46:.2f}" text-anchor="middle" font-size="10" font-family="Arial, sans-serif" fill="#64748b">{_escape(fixture_label[:20])}</text>'
        )

    legend_y = _SVG_HEIGHT - 32
    pieces.extend(
        [
            f'<rect x="{_PLOT_LEFT:.2f}" y="{legend_y - 10:.2f}" width="12" height="12" fill="{_BAR_COLORS["enrollment_used"]}" rx="2" ry="2" />',
            f'<text x="{_PLOT_LEFT + 18:.2f}" y="{legend_y:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">devices used in replay chain</text>',
            f'<rect x="{_PLOT_LEFT + 210:.2f}" y="{legend_y - 10:.2f}" width="12" height="12" fill="{_BAR_COLORS["enrollment_unused"]}" rx="2" ry="2" />',
            f'<text x="{_PLOT_LEFT + 228:.2f}" y="{legend_y:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">unused registry entries</text>',
            f'<rect x="{_PLOT_LEFT + 390:.2f}" y="{legend_y - 10:.2f}" width="12" height="12" fill="{_BAR_COLORS["enrollment_windowed"]}" rx="2" ry="2" />',
            f'<text x="{_PLOT_LEFT + 408:.2f}" y="{legend_y:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">devices with validity windows</text>',
            f'<text x="{_SVG_WIDTH / 2:.1f}" y="{_SVG_HEIGHT - 12:.2f}" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#0f172a">Fixture label (status-mix and trust-anchor counts annotated)</text>',
            f'<text x="26" y="{_SVG_HEIGHT / 2:.1f}" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#0f172a" transform="rotate(-90 26 {_SVG_HEIGHT / 2:.1f})">Enrollment counts per fixture</text>',
        ]
    )
    pieces.append(_svg_footer())
    return "\n".join(pieces)


def render_benchmark_corpus_shape_svg(summary: dict[str, Any]) -> str:
    if summary.get("schema") != _CORPUS_BENCHMARK_SCHEMA:
        raise ValueError(
            f"unsupported corpus benchmark schema: {summary.get('schema')!r}"
        )
    fixtures = summary["fixtures"]
    wire_values = [
        float(
            (fixture.get("transport_summary") or {}).get(
                "estimated_wire_bytes_per_iteration", 0.0
            )
            or 0.0
        )
        for fixture in fixtures
    ]
    max_wire_value = max(wire_values) if wire_values else 1.0
    max_records = max(
        float(fixture.get("records_per_iteration") or 0.0) for fixture in fixtures
    )
    max_records = max(max_records, 1.0)
    plot_width, plot_height = _figure_plot_dimensions()
    pieces = _svg_header(
        title="IoT corpus depth and wire cost by fixture",
        subtitle=(
            "Fixture-level chain depth plus estimated wire bytes per replay iteration; "
            "this shows how narrow or diverse the current corpus actually is."
        ),
    )
    for grid_index in range(5):
        fraction = grid_index / 4
        y = _PLOT_TOP + plot_height - plot_height * fraction
        tick_value = max_records * fraction
        pieces.append(
            f'<line x1="{_PLOT_LEFT}" y1="{y:.2f}" x2="{_PLOT_LEFT + plot_width}" y2="{y:.2f}" stroke="#cbd5e1" stroke-width="1" stroke-dasharray="4 4" />'
        )
        pieces.append(
            f'<text x="{_PLOT_LEFT - 10}" y="{y + 4:.2f}" text-anchor="end" font-size="12" font-family="Arial, sans-serif" fill="#334155">{tick_value:.1f}</text>'
        )
    bar_width = 32.0
    cluster_width = bar_width * 2 + 16.0
    for index, fixture in enumerate(fixtures):
        x = _bar_x(
            index, len(fixtures), bar_width=bar_width, cluster_width=cluster_width
        )
        fixture_label = (
            fixture.get("fixture_id") or f"fixture-{fixture['fixture_index']}"
        )
        record_depth = float(fixture.get("records_per_iteration") or 0.0)
        wire_value = float(
            (fixture.get("transport_summary") or {}).get(
                "estimated_wire_bytes_per_iteration", 0.0
            )
            or 0.0
        )
        record_height = _bar_height(record_depth, max_records)
        record_y = _PLOT_TOP + plot_height - record_height
        pieces.append(
            f'<rect x="{x:.2f}" y="{record_y:.2f}" width="{bar_width:.2f}" height="{record_height:.2f}" fill="{_BAR_COLORS["corpus_depth"]}" rx="6" ry="6" />'
        )
        pieces.append(
            f'<text x="{x + bar_width / 2:.2f}" y="{record_y - 8:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#0f172a">{record_depth:.0f} rec</text>'
        )
        wire_height = _bar_height(wire_value, max_wire_value)
        wire_y = _PLOT_TOP + plot_height - wire_height
        wire_x = x + bar_width + 16.0
        pieces.append(
            f'<rect x="{wire_x:.2f}" y="{wire_y:.2f}" width="{bar_width:.2f}" height="{wire_height:.2f}" fill="{_BAR_COLORS["wire_cost"]}" rx="6" ry="6" fill-opacity="0.28" stroke="{_BAR_COLORS["wire_cost"]}" stroke-width="2" />'
        )
        pieces.append(
            f'<text x="{wire_x + bar_width / 2:.2f}" y="{wire_y - 8:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#7c2d12">{wire_value:.0f} B</text>'
        )
        pieces.append(
            f'<text x="{x + cluster_width / 2:.2f}" y="{_PLOT_TOP + plot_height + 20:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#334155">{index + 1}</text>'
        )
        pieces.append(
            f'<text x="{x + cluster_width / 2:.2f}" y="{_PLOT_TOP + plot_height + 36:.2f}" text-anchor="middle" font-size="11" font-family="Arial, sans-serif" fill="#64748b">{_escape(fixture_label[:24])}</text>'
        )

    notes_y = _SVG_HEIGHT - 32
    pieces.extend(
        [
            f'<rect x="{_PLOT_LEFT:.2f}" y="{notes_y - 10:.2f}" width="12" height="12" fill="{_BAR_COLORS["corpus_depth"]}" rx="2" ry="2" />',
            f'<text x="{_PLOT_LEFT + 18:.2f}" y="{notes_y:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">records per replay iteration</text>',
            f'<rect x="{_PLOT_LEFT + 220:.2f}" y="{notes_y - 10:.2f}" width="12" height="12" fill="{_BAR_COLORS["wire_cost"]}" fill-opacity="0.28" stroke="{_BAR_COLORS["wire_cost"]}" stroke-width="2" rx="2" ry="2" />',
            f'<text x="{_PLOT_LEFT + 238:.2f}" y="{notes_y:.2f}" font-size="11" font-family="Arial, sans-serif" fill="#334155">estimated wire bytes / iteration</text>',
            f'<text x="{_SVG_WIDTH / 2:.1f}" y="{_SVG_HEIGHT - 12:.2f}" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#0f172a">Fixture index / label</text>',
            f'<text x="26" y="{_SVG_HEIGHT / 2:.1f}" text-anchor="middle" font-size="12" font-family="Arial, sans-serif" fill="#0f172a" transform="rotate(-90 26 {_SVG_HEIGHT / 2:.1f})">Records / iteration (wire bytes annotated)</text>',
        ]
    )
    pieces.append(_svg_footer())
    return "\n".join(pieces)


def render_benchmark_figure_notes(summary: dict[str, Any]) -> str:
    if summary.get("schema") != _CORPUS_BENCHMARK_SCHEMA:
        raise ValueError(
            f"unsupported corpus benchmark schema: {summary.get('schema')!r}"
        )
    fixture_labels = [
        fixture.get("fixture_id") or f"fixture-{fixture['fixture_index']}"
        for fixture in summary["fixtures"]
    ]
    transport_profiles = summary["aggregate"].get("transport_profiles") or {}
    policy_coverage = summary["aggregate"].get("policy_coverage") or {}
    enrollment_coverage = summary["aggregate"].get("enrollment_coverage") or {}
    wire_bytes = transport_profiles.get("wire_bytes_per_iteration")
    payload_utilization = transport_profiles.get("payload_utilization_max_percent")
    payload_margins = transport_profiles.get("max_payload_margin_bytes")
    payload_overrun = transport_profiles.get("payload_overrun")
    fragmentation = transport_profiles.get("fragmentation")
    return "\n".join(
        [
            "# Figure notes",
            "",
            f"- Corpus size: {summary['fixture_count']} fixtures, {summary['iterations']} measured iterations per fixture, {summary['warmup_iterations']} warmup iterations.",
            (
                "- Per-fixture chain depth spans "
                f"{summary['aggregate']['records_per_iteration']['min']}..{summary['aggregate']['records_per_iteration']['max']} records per iteration, "
                "so the current corpus is still shallow rather than a long-chain stress sweep."
            ),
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
                "- Policy coverage across the current corpus: "
                f"signature enforcement {policy_coverage.get('counts', {}).get('signature_enforcement', 0)}/{summary['fixture_count']}, "
                f"registry enforcement {policy_coverage.get('counts', {}).get('registry_enforcement', 0)}/{summary['fixture_count']}, "
                f"trusted-anchor gating {policy_coverage.get('counts', {}).get('trusted_anchor_gating', 0)}/{summary['fixture_count']}, "
                f"monotonic timestamps {policy_coverage.get('counts', {}).get('monotonic_timestamps', 0)}/{summary['fixture_count']}, "
                f"freshness windows {policy_coverage.get('counts', {}).get('freshness_window', 0)}/{summary['fixture_count']}, "
                f"future-skew guards {policy_coverage.get('counts', {}).get('future_skew_guard', 0)}/{summary['fixture_count']}."
            ),
            (
                "- Active verifier controls per fixture span "
                f"{policy_coverage.get('active_controls_per_fixture', {}).get('min', 0)}..{policy_coverage.get('active_controls_per_fixture', {}).get('max', 0)} "
                "controls, which is still a narrow simulator-only policy matrix rather than a field-validated coverage sweep."
            ),
            (
                "- Enrollment coverage per fixture spans "
                f"{enrollment_coverage.get('devices_per_fixture', {}).get('min', 0)}..{enrollment_coverage.get('devices_per_fixture', {}).get('max', 0)} registry devices, with "
                f"{enrollment_coverage.get('fixtures_with_windowed_enrollments', 0)}/{summary['fixture_count']} fixtures carrying validity windows and "
                f"{enrollment_coverage.get('fixtures_with_mixed_statuses', 0)}/{summary['fixture_count']} fixtures mixing enrollment statuses."
            ),
            (
                "- Used devices per replay span "
                f"{enrollment_coverage.get('used_devices_per_fixture', {}).get('min', 0)}..{enrollment_coverage.get('used_devices_per_fixture', {}).get('max', 0)}, "
                f"while unused registry entries span {enrollment_coverage.get('unused_devices_per_fixture', {}).get('min', 0)}..{enrollment_coverage.get('unused_devices_per_fixture', {}).get('max', 0)} per fixture."
            ),
            (
                "- Aggregate enrollment status totals: "
                f"{', '.join(f'{status}={count}' for status, count in enrollment_coverage.get('status_counts', {}).items()) or 'none'}; "
                f"devices with not_before windows span {enrollment_coverage.get('devices_with_not_before_per_fixture', {}).get('min', 0)}..{enrollment_coverage.get('devices_with_not_before_per_fixture', {}).get('max', 0)} per fixture, "
                f"and not_after windows span {enrollment_coverage.get('devices_with_not_after_per_fixture', {}).get('min', 0)}..{enrollment_coverage.get('devices_with_not_after_per_fixture', {}).get('max', 0)}."
            ),
            (
                "- The enrollment coverage figure makes the asymmetry explicit: it plots used devices, unused registry entries, and windowed enrollments per fixture, "
                "so a larger registry no longer reads like broader exercised evidence unless the replay chain actually touches it."
            ),
            (
                "- Estimated wire cost per iteration spans "
                f"{wire_bytes['min']}..{wire_bytes['max']} bytes."
                if wire_bytes
                else "- Estimated wire cost per iteration is unavailable because no transport profiles were declared."
            ),
            (
                "- Maximum per-record payload utilization spans "
                f"{payload_utilization['min']}..{payload_utilization['max']}% of the declared transport ceiling."
                if payload_utilization
                else "- Maximum per-record payload utilization is unavailable because no payload ceilings were declared."
            ),
            (
                "- Worst-case payload margin spans "
                f"{payload_margins['min']}..{payload_margins['max']} bytes relative to declared per-record ceilings."
                if payload_margins
                else "- Payload margin evidence is unavailable because no payload ceilings were declared."
            ),
            (
                "- Payload-fit coverage: "
                f"{transport_profiles.get('payload_fitting_fixtures', 0)}/{transport_profiles.get('profile_count', 0)} transport-profiled fixtures fit within their declared per-record payload ceilings."
            ),
            (
                "- Over-budget payload pressure spans "
                f"{payload_overrun['max_excess_bytes']['min']}..{payload_overrun['max_excess_bytes']['max']} excess bytes on the worst record per fixture, "
                f"{payload_overrun['total_excess_bytes']['min']}..{payload_overrun['total_excess_bytes']['max']} cumulative excess bytes per fixture, "
                f"with {payload_overrun['records_over_budget']['min']}..{payload_overrun['records_over_budget']['max']} records per fixture exceeding the declared ceiling."
                if payload_overrun
                else "- Over-budget payload pressure is unavailable because no payload ceilings were declared."
            ),
            (
                "- Worst-case fragmentation pressure spans "
                f"{fragmentation['max_fragments_per_record']['min']}..{fragmentation['max_fragments_per_record']['max']} fragments per record, "
                f"with {fragmentation['records_requiring_fragmentation']['min']}..{fragmentation['records_requiring_fragmentation']['max']} records per fixture requiring fragmentation."
                if fragmentation
                else "- Fragmentation evidence is unavailable because no payload ceilings were declared."
            ),
            (
                "- Evidence depth remains simulator-grade: these figures come from deterministic replay fixtures and benchmark loops, "
                "not from hardware-in-the-loop device runs or field telemetry."
            ),
            (
                "- Corpus-level outcome stability: "
                f"{summary['aggregate']['verified_ok_fixtures']}/{summary['fixture_count']} fixtures ({summary['aggregate']['verified_ok_fixture_rate']}%) stayed verifier-ok across all iterations, "
                f"while {summary['aggregate']['matching_fixtures']}/{summary['fixture_count']} fixtures ({summary['aggregate']['matching_fixture_rate']}%) matched their expected report on every iteration."
            ),
            (
                "- Observed issue codes in the current corpus: "
                f"{', '.join(summary['aggregate'].get('issue_codes') or ['none'])}."
            ),
            (
                "- Issue-bearing fixtures cover "
                f"{summary['aggregate']['issue_coverage']['fixtures_with_issues']}/{summary['fixture_count']} corpus entries, with issue codes/fixture spanning "
                f"{summary['aggregate']['issue_coverage']['issue_codes_per_fixture']['min']}..{summary['aggregate']['issue_coverage']['issue_codes_per_fixture']['max']} and fixture-level counts "
                f"{', '.join(f'{code}={count}' for code, count in summary['aggregate']['issue_coverage']['fixture_counts'].items()) or 'none'}."
            ),
            (
                "- Control / issue co-coverage is still fixture-level only: a filled cell means the control was active in a fixture where the issue appeared, "
                "not that the control alone caused or detected that outcome."
            ),
            (
                "- Expected-report agreement is strong only for the included fixtures; broader claims still need more fixture diversity "
                "(especially hardware-backed traces and longer chains beyond this still simulator-heavy asymmetric-enrollment sample)."
            ),
            "",
        ]
    )


def build_benchmark_figure_pack(summary: dict[str, Any]) -> dict[str, str]:
    return {
        "corpus-shape-by-fixture.svg": render_benchmark_corpus_shape_svg(summary),
        "latency-by-fixture.svg": render_benchmark_latency_svg(summary),
        "throughput-by-fixture.svg": render_benchmark_throughput_svg(summary),
        "transport-budget-by-fixture.svg": render_benchmark_transport_svg(summary),
        "verification-outcomes-by-fixture.svg": render_benchmark_outcomes_svg(summary),
        "policy-coverage-by-fixture.svg": render_benchmark_policy_svg(summary),
        "control-issue-coverage.svg": render_benchmark_control_issue_svg(summary),
        "enrollment-coverage-by-fixture.svg": render_benchmark_enrollment_svg(summary),
        "figure-notes.md": render_benchmark_figure_notes(summary),
    }


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Benchmark deterministic replay of an IoT verification fixture"
    )
    parser.add_argument("fixture", help="Path to a verification fixture JSON file")
    parser.add_argument(
        "--iterations",
        type=int,
        default=100,
        help="Measured replay iterations (default: 100)",
    )
    parser.add_argument(
        "--warmup-iterations",
        type=int,
        default=5,
        help="Warmup replay iterations before timing begins (default: 5)",
    )
    parser.add_argument("--output", help="Optional output path for benchmark JSON")
    return parser.parse_args()


def _parse_corpus_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Benchmark a corpus of IoT verification fixtures and render a summary table"
    )
    parser.add_argument(
        "fixtures", nargs="+", help="One or more verification fixture JSON files"
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=100,
        help="Measured replay iterations per fixture (default: 100)",
    )
    parser.add_argument(
        "--warmup-iterations",
        type=int,
        default=5,
        help="Warmup replay iterations before timing begins (default: 5)",
    )
    parser.add_argument(
        "--output", help="Optional output path for corpus benchmark JSON"
    )
    parser.add_argument(
        "--markdown-output", help="Optional output path for rendered markdown summary"
    )
    return parser.parse_args()


def _parse_figure_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Render manuscript-ready SVG figures from a corpus benchmark summary"
    )
    parser.add_argument("summary", help="Path to a corpus benchmark JSON file")
    parser.add_argument(
        "--output-dir",
        required=True,
        help="Directory where SVGs and notes should be written",
    )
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
    print(
        json.dumps(
            {"summary": str(summary_path), "outputs": manifest},
            sort_keys=True,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
