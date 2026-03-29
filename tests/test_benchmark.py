from __future__ import annotations

import json
from pathlib import Path

import pytest

from iot_data_integrity_protocol import (
    benchmark_verification_fixture,
    benchmark_verification_fixture_corpus,
    build_benchmark_figure_pack,
    build_record,
    enroll_device,
    export_verification_fixture,
    render_benchmark_corpus_markdown,
    render_benchmark_control_issue_svg,
    render_benchmark_corpus_shape_svg,
    render_benchmark_enrollment_svg,
    render_benchmark_figure_notes,
    render_benchmark_latency_svg,
    render_benchmark_outcomes_svg,
    render_benchmark_policy_svg,
    render_benchmark_throughput_svg,
    render_benchmark_transport_svg,
)
from iot_data_integrity_protocol.benchmark import main, main_corpus, main_figures


def _fixture(
    *,
    fixture_id: str = "benchmark-smoke",
    temperature: float = 24.2,
    humidity: int | None = None,
    transport_profile: dict | None = None,
) -> dict:
    registry = {
        "sensor-01": enroll_device(
            "sensor-01",
            key_id="device-root-v1",
            signing_key="lab-secret-01",
            trust_anchor="lab-ca-2026",
        )
    }
    payload = {"temperature": temperature}
    if humidity is not None:
        payload["humidity"] = humidity
    record = build_record(
        "sensor-01",
        "2026-03-12T19:00:00Z",
        payload,
        signing_key="lab-secret-01",
        key_id="device-root-v1",
    )
    return export_verification_fixture(
        [record],
        fixture_id=fixture_id,
        generated_at="2026-03-12T19:01:00Z",
        device_registry=registry,
        require_signatures=True,
        require_registered_devices=True,
        trusted_anchors={"lab-ca-2026"},
        metadata={"temperature": temperature},
        transport_profile=transport_profile,
    )


def test_benchmark_verification_fixture_reports_latency_stats() -> None:
    summary = benchmark_verification_fixture(
        _fixture(
            transport_profile={
                "name": "mqtt-qos1",
                "max_payload_bytes": 512,
                "estimated_overhead_bytes": 18,
            }
        ),
        iterations=5,
        warmup_iterations=1,
    )

    assert summary["schema"] == "iot-verification-benchmark/v1"
    assert summary["fixture_id"] == "benchmark-smoke"
    assert summary["iterations"] == 5
    assert summary["warmup_iterations"] == 1
    assert summary["records_per_iteration"] == 1
    assert summary["matches_expected_report_count"] == 5
    assert summary["matches_expected_report_rate"] == 100.0
    assert summary["verified_ok_count"] == 5
    assert summary["verified_ok_rate"] == 100.0
    assert summary["issue_codes"] == []
    assert summary["throughput_iterations_per_second"] > 0
    assert summary["last_replay"]["matches_expected_report"] is True
    assert summary["transport_summary"]["profile"]["name"] == "mqtt-qos1"
    assert summary["transport_summary"]["fits_max_payload"] is True
    assert summary["transport_summary"]["payload_utilization"]["max_percent"] > 0
    assert summary["transport_summary"]["max_payload_margin_bytes"] >= 0
    assert summary["transport_summary"]["payload_overrun"]["records_over_budget"] == 0
    assert summary["transport_summary"]["payload_overrun"]["max_excess_bytes"] == 0
    assert (
        summary["transport_summary"]["fragmentation"]["records_requiring_fragmentation"]
        == 0
    )
    assert (
        summary["transport_summary"]["fragmentation"]["max_fragments_per_record"] == 1
    )
    assert (
        summary["transport_summary"]["fragmentation"][
            "estimated_fragments_per_iteration"
        ]
        == 1
    )
    assert summary["latency_ns"]["min"] > 0
    assert (
        summary["latency_ns"]["min"]
        <= summary["latency_ns"]["median"]
        <= summary["latency_ns"]["max"]
    )
    assert summary["latency_ns"]["p95"] >= summary["latency_ns"]["median"]


def test_benchmark_verification_fixture_tracks_expected_report_mismatches() -> None:
    fixture = _fixture()
    fixture["expected_report"] = {"ok": False, "verified_records": 999, "issues": []}

    summary = benchmark_verification_fixture(fixture, iterations=3, warmup_iterations=0)

    assert summary["matches_expected_report_count"] == 0
    assert summary["matches_expected_report_rate"] == 0.0
    assert summary["verified_ok_count"] == 3
    assert summary["verified_ok_rate"] == 100.0
    assert summary["issue_codes"] == []
    assert summary["last_replay"]["matches_expected_report"] is False


def test_benchmark_verification_fixture_surfaces_issue_codes_for_non_ok_replays() -> (
    None
):
    fixture = _fixture()
    fixture["verification_policy"]["reference_time"] = "2026-03-12T19:10:00Z"
    fixture["verification_policy"]["max_record_age_seconds"] = 120

    summary = benchmark_verification_fixture(fixture, iterations=2, warmup_iterations=0)

    assert summary["verified_ok_count"] == 0
    assert summary["verified_ok_rate"] == 0.0
    assert summary["matches_expected_report_count"] == 0
    assert summary["issue_codes"] == ["stale_timestamp"]
    assert summary["last_replay"]["ok"] is False
    assert summary["last_replay"]["report"]["issues"][0]["code"] == "stale_timestamp"


def test_benchmark_verification_fixture_rejects_invalid_iteration_counts() -> None:
    fixture = _fixture()

    with pytest.raises(ValueError, match="iterations"):
        benchmark_verification_fixture(fixture, iterations=0)
    with pytest.raises(ValueError, match="warmup_iterations"):
        benchmark_verification_fixture(fixture, warmup_iterations=-1)


def test_benchmark_verification_fixture_corpus_summarizes_multiple_fixtures() -> None:
    fixtures = [
        _fixture(
            fixture_id="benchmark-smoke-a",
            temperature=24.2,
            transport_profile={
                "name": "mqtt-qos1",
                "max_payload_bytes": 512,
                "estimated_overhead_bytes": 18,
            },
        ),
        _fixture(
            fixture_id="benchmark-smoke-b",
            temperature=25.1,
            humidity=47,
            transport_profile={
                "name": "lorawan-uplink",
                "max_payload_bytes": 64,
                "estimated_overhead_bytes": 13,
            },
        ),
    ]
    fixtures[1]["device_registry"].append(
        {
            "device_id": "sensor-02",
            "key_id": "device-root-v2",
            "signing_key": "lab-secret-02",
            "trust_anchor": "lab-ca-2026",
            "status": "revoked",
            "not_before": "2026-03-12T19:05:00Z",
            "not_after": None,
            "metadata": {"profile": "revoked-spare"},
        }
    )
    fixtures[1]["verification_policy"]["require_monotonic_timestamps"] = True
    fixtures[1]["verification_policy"]["reference_time"] = "2026-03-12T19:10:00Z"
    fixtures[1]["verification_policy"]["max_record_age_seconds"] = 120
    fixtures[1]["verification_policy"]["max_future_skew_seconds"] = 30
    fixtures[1]["expected_report"] = {
        "ok": False,
        "verified_records": 0,
        "issues": [
            {
                "code": "stale_timestamp",
                "record_index": 0,
                "device_id": "sensor-01",
                "message": "Record timestamp falls outside the allowed freshness window.",
                "details": {
                    "reference_time": "2026-03-12T19:10:00Z",
                    "observed_timestamp": "2026-03-12T19:00:00Z",
                    "max_record_age_seconds": 120,
                    "age_seconds": 600.0,
                },
            }
        ],
    }

    summary = benchmark_verification_fixture_corpus(
        fixtures, iterations=4, warmup_iterations=1
    )

    assert summary["schema"] == "iot-verification-benchmark-corpus/v1"
    assert summary["fixture_count"] == 2
    assert summary["aggregate"]["matching_fixtures"] == 2
    assert summary["aggregate"]["matching_fixture_rate"] == 100.0
    assert summary["aggregate"]["verified_ok_fixtures"] == 1
    assert summary["aggregate"]["verified_ok_fixture_rate"] == 50.0
    assert summary["aggregate"]["issue_codes"] == ["stale_timestamp"]
    assert summary["aggregate"]["issue_coverage"] == {
        "fixtures_with_issues": 1,
        "fixtures_without_issues": 1,
        "issue_codes_per_fixture": {"min": 0, "max": 1, "mean": 0.5},
        "fixture_counts": {"stale_timestamp": 1},
    }
    assert summary["aggregate"]["control_issue_coverage"] == {
        "issue_codes": ["stale_timestamp"],
        "controls": {
            "signatures": {
                "fixtures_with_control": 2,
                "fixtures_with_issues": 1,
                "issue_counts": {"stale_timestamp": 1},
            },
            "registry": {
                "fixtures_with_control": 2,
                "fixtures_with_issues": 1,
                "issue_counts": {"stale_timestamp": 1},
            },
            "anchors": {
                "fixtures_with_control": 2,
                "fixtures_with_issues": 1,
                "issue_counts": {"stale_timestamp": 1},
            },
            "monotonic": {
                "fixtures_with_control": 1,
                "fixtures_with_issues": 1,
                "issue_counts": {"stale_timestamp": 1},
            },
            "freshness": {
                "fixtures_with_control": 1,
                "fixtures_with_issues": 1,
                "issue_counts": {"stale_timestamp": 1},
            },
            "future-skew": {
                "fixtures_with_control": 1,
                "fixtures_with_issues": 1,
                "issue_counts": {"stale_timestamp": 1},
            },
        },
    }
    assert summary["aggregate"]["records_per_iteration"] == {
        "min": 1,
        "max": 1,
        "mean": 1,
    }
    assert summary["aggregate"]["policy_coverage"]["counts"] == {
        "signature_enforcement": 2,
        "registry_enforcement": 2,
        "trusted_anchor_gating": 2,
        "monotonic_timestamps": 1,
        "freshness_window": 1,
        "future_skew_guard": 1,
    }
    assert (
        summary["aggregate"]["policy_coverage"]["active_controls_per_fixture"]["min"]
        == 3
    )
    assert (
        summary["aggregate"]["policy_coverage"]["active_controls_per_fixture"]["max"]
        == 6
    )
    assert summary["aggregate"]["enrollment_coverage"]["devices_per_fixture"] == {
        "min": 1,
        "max": 2,
        "mean": 1.5,
    }
    assert summary["aggregate"]["enrollment_coverage"]["used_devices_per_fixture"] == {
        "min": 1,
        "max": 1,
        "mean": 1,
    }
    assert summary["aggregate"]["enrollment_coverage"][
        "unused_devices_per_fixture"
    ] == {"min": 0, "max": 1, "mean": 0.5}
    assert (
        summary["aggregate"]["enrollment_coverage"][
            "fixtures_with_windowed_enrollments"
        ]
        == 1
    )
    assert (
        summary["aggregate"]["enrollment_coverage"]["fixtures_with_mixed_statuses"] == 1
    )
    assert (
        summary["aggregate"]["enrollment_coverage"][
            "fixtures_with_unused_registry_entries"
        ]
        == 1
    )
    assert summary["aggregate"]["enrollment_coverage"]["status_counts"] == {
        "active": 2,
        "revoked": 1,
    }
    assert summary["aggregate"]["total_records_per_iteration"] == 2
    assert summary["aggregate"]["throughput_iterations_per_second"]["min"] > 0
    assert (
        summary["aggregate"]["latency_ns"]["max_p95"]
        >= summary["aggregate"]["latency_ns"]["min_p95"]
    )
    assert summary["aggregate"]["transport_profiles"]["profile_count"] == 2
    assert summary["aggregate"]["transport_profiles"]["payload_fitting_fixtures"] == 1
    assert (
        summary["aggregate"]["transport_profiles"]["payload_utilization_max_percent"][
            "max"
        ]
        > 100
    )
    assert (
        summary["aggregate"]["transport_profiles"]["max_payload_margin_bytes"]["min"]
        < 0
    )
    assert (
        summary["aggregate"]["transport_profiles"]["payload_overrun"][
            "records_over_budget"
        ]["max"]
        == 1
    )
    assert (
        summary["aggregate"]["transport_profiles"]["payload_overrun"][
            "max_excess_bytes"
        ]["max"]
        > 0
    )
    assert (
        summary["aggregate"]["transport_profiles"]["fragmentation"][
            "max_fragments_per_record"
        ]["max"]
        > 1
    )
    assert (
        summary["aggregate"]["transport_profiles"]["fragmentation"][
            "records_requiring_fragmentation"
        ]["max"]
        == 1
    )
    assert [fixture["fixture_id"] for fixture in summary["fixtures"]] == [
        "benchmark-smoke-a",
        "benchmark-smoke-b",
    ]

    markdown = render_benchmark_corpus_markdown(summary)
    assert "# IoT verification benchmark corpus" in markdown
    assert "benchmark-smoke-a" in markdown
    assert "mqtt-qos1" in markdown
    assert (
        "per-fixture record depth: min 1, mean 1, max 1 records/iteration" in markdown
    )
    assert "benchmark-smoke-b" in markdown
    assert "fixtures with verifier-ok outcomes on every iteration" in markdown
    assert "issue codes observed in corpus: stale_timestamp" in markdown
    assert (
        "issue coverage: fixtures with issues 1/2, issue codes/fixture 0..1, fixture counts stale_timestamp=1"
        in markdown
    )
    assert (
        "policy coverage: signatures 2/2, registry 2/2, anchors 2/2, monotonic 1/2, freshness 1/2, future-skew 1/2"
        in markdown
    )
    assert (
        "enrollment coverage: devices/fixture 1..2, windowed fixtures 1/2, mixed-status fixtures 1/2, unused registry entries 1/2, status totals active=2, revoked=1"
        in markdown
    )
    assert "signatures, registry, anchors" in markdown
    assert (
        "signatures, registry, anchors, monotonic, freshness, future-skew" in markdown
    )
    assert "records over budget" in markdown
    assert "max payload excess bytes" in markdown
    assert "total payload excess bytes" in markdown
    assert "max frags/record" in markdown
    assert "stale_timestamp" in markdown
    assert "| no |" in markdown


def test_benchmark_policy_coverage_matches_verifier_semantics() -> None:
    registry = {
        "sensor-01": enroll_device(
            "sensor-01",
            key_id="device-root-v1",
            signing_key="lab-secret-01",
            trust_anchor="lab-ca-2026",
        )
    }
    record = build_record(
        "sensor-01",
        "2026-03-12T19:00:00Z",
        {"temperature": 24.2},
        signing_key="lab-secret-01",
        key_id="device-root-v1",
    )
    empty_anchor_fixture = export_verification_fixture(
        [record],
        fixture_id="empty-anchor-policy",
        generated_at="2026-03-12T19:00:30Z",
        device_registry=registry,
        require_signatures=True,
        require_registered_devices=True,
        trusted_anchors=set(),
    )
    detached_window_fixture = export_verification_fixture(
        [record],
        fixture_id="detached-window-policy",
        generated_at="2026-03-12T19:00:30Z",
        device_registry=registry,
        require_signatures=True,
        require_registered_devices=True,
        max_record_age_seconds=120,
        max_future_skew_seconds=30,
    )

    summary = benchmark_verification_fixture_corpus(
        [empty_anchor_fixture, detached_window_fixture],
        iterations=2,
        warmup_iterations=0,
    )

    assert summary["aggregate"]["policy_coverage"]["counts"] == {
        "signature_enforcement": 2,
        "registry_enforcement": 2,
        "trusted_anchor_gating": 1,
        "monotonic_timestamps": 0,
        "freshness_window": 0,
        "future_skew_guard": 0,
    }
    assert summary["fixtures"][0]["policy_summary"]["has_trusted_anchor_policy"] is True
    assert summary["fixtures"][0]["policy_summary"]["trusted_anchor_count"] == 0
    assert summary["fixtures"][0]["policy_summary"]["active_controls"] == [
        "signatures",
        "registry",
        "anchors",
    ]
    assert summary["fixtures"][1]["policy_summary"]["has_reference_time"] is False
    assert summary["fixtures"][1]["policy_summary"]["has_max_record_age"] is False
    assert summary["fixtures"][1]["policy_summary"]["has_max_future_skew"] is False
    assert summary["fixtures"][1]["policy_summary"]["active_controls"] == [
        "signatures",
        "registry",
    ]

    policy_svg = render_benchmark_policy_svg(summary)
    assert policy_svg.count('fill="#1d4ed8"') == 6  # 5 active cells + 1 legend swatch


def test_benchmark_verification_fixture_corpus_rejects_empty_input() -> None:
    with pytest.raises(ValueError, match="fixtures"):
        benchmark_verification_fixture_corpus([], iterations=2, warmup_iterations=0)


def test_benchmark_figure_pack_renders_svg_artifacts() -> None:
    fixtures = [
        _fixture(
            fixture_id="benchmark-smoke-a",
            temperature=24.2,
            transport_profile={
                "name": "mqtt-qos1",
                "max_payload_bytes": 512,
                "estimated_overhead_bytes": 18,
            },
        ),
        _fixture(
            fixture_id="benchmark-smoke-b",
            temperature=25.1,
            humidity=47,
            transport_profile={
                "name": "lorawan-uplink",
                "max_payload_bytes": 64,
                "estimated_overhead_bytes": 13,
            },
        ),
    ]
    fixtures[1]["device_registry"].append(
        {
            "device_id": "sensor-02",
            "key_id": "device-root-v2",
            "signing_key": "lab-secret-02",
            "trust_anchor": "lab-ca-2026",
            "status": "revoked",
            "not_before": "2026-03-12T19:05:00Z",
            "not_after": None,
            "metadata": {"profile": "revoked-spare"},
        }
    )
    fixtures[1]["verification_policy"]["require_monotonic_timestamps"] = True
    fixtures[1]["verification_policy"]["reference_time"] = "2026-03-12T19:10:00Z"
    fixtures[1]["verification_policy"]["max_record_age_seconds"] = 120
    fixtures[1]["verification_policy"]["max_future_skew_seconds"] = 30
    fixtures[1]["expected_report"] = {
        "ok": False,
        "verified_records": 0,
        "issues": [
            {
                "code": "stale_timestamp",
                "record_index": 0,
                "device_id": "sensor-01",
                "message": "Record timestamp falls outside the allowed freshness window.",
                "details": {
                    "reference_time": "2026-03-12T19:10:00Z",
                    "observed_timestamp": "2026-03-12T19:00:00Z",
                    "max_record_age_seconds": 120,
                    "age_seconds": 600.0,
                },
            }
        ],
    }
    summary = benchmark_verification_fixture_corpus(
        fixtures,
        iterations=4,
        warmup_iterations=1,
    )

    shape_svg = render_benchmark_corpus_shape_svg(summary)
    latency_svg = render_benchmark_latency_svg(summary)
    throughput_svg = render_benchmark_throughput_svg(summary)
    transport_svg = render_benchmark_transport_svg(summary)
    outcomes_svg = render_benchmark_outcomes_svg(summary)
    policy_svg = render_benchmark_policy_svg(summary)
    control_issue_svg = render_benchmark_control_issue_svg(summary)
    enrollment_svg = render_benchmark_enrollment_svg(summary)
    notes = render_benchmark_figure_notes(summary)
    figure_pack = build_benchmark_figure_pack(summary)

    assert "<svg" in shape_svg
    assert "IoT corpus depth and wire cost by fixture" in shape_svg
    assert "records per replay iteration" in shape_svg
    assert "estimated wire bytes / iteration" in shape_svg
    assert "<svg" in latency_svg
    assert "IoT verifier latency by benchmark fixture" in latency_svg
    assert "benchmark-smoke-a" in latency_svg
    assert "<svg" in throughput_svg
    assert "IoT verifier throughput and expected-report stability" in throughput_svg
    assert "all iterations matched expected report" in throughput_svg
    assert "<svg" in transport_svg
    assert "IoT transport payload budget utilization" in transport_svg
    assert "100% budget line" in transport_svg
    assert "over 1 rec /" in transport_svg
    assert "frags" in transport_svg
    assert "<svg" in outcomes_svg
    assert "IoT verification outcome stability by fixture" in outcomes_svg
    assert "verifier-ok iteration rate" in outcomes_svg
    assert "expected-report match rate" in outcomes_svg
    assert "issue stale_timestamp" in outcomes_svg
    assert "<svg" in policy_svg
    assert "IoT verifier policy coverage by fixture" in policy_svg
    assert "control active in fixture policy" in policy_svg
    assert "future-skew" in policy_svg
    assert "6 ctrls" in policy_svg
    assert "<svg" in control_issue_svg
    assert "IoT verifier control / issue co-coverage" in control_issue_svg
    assert "coverage only, not causal attribution" in control_issue_svg
    assert "stale_timestamp" in control_issue_svg
    assert "1/1 neg" in control_issue_svg
    assert "<svg" in enrollment_svg
    assert "IoT enrollment coverage by fixture" in enrollment_svg
    assert "devices used in replay chain" in enrollment_svg
    assert "unused registry entries" in enrollment_svg
    assert "status mix 2" in enrollment_svg
    assert "anchors 1" in enrollment_svg
    assert "# Figure notes" in notes
    assert "Per-fixture chain depth spans 1..1 records per iteration" in notes
    assert "lorawan-uplink" in notes
    assert (
        "Policy coverage across the current corpus: signature enforcement 2/2, registry enforcement 2/2, trusted-anchor gating 2/2, monotonic timestamps 1/2, freshness windows 1/2, future-skew guards 1/2."
        in notes
    )
    assert "Active verifier controls per fixture span 3..6 controls" in notes
    assert (
        "Enrollment coverage per fixture spans 1..2 registry devices, with 1/2 fixtures carrying validity windows and 1/2 fixtures mixing enrollment statuses."
        in notes
    )
    assert (
        "Used devices per replay span 1..1, while unused registry entries span 0..1 per fixture."
        in notes
    )
    assert (
        "Aggregate enrollment status totals: active=2, revoked=1; devices with not_before windows span 0..1 per fixture, and not_after windows span 0..0."
        in notes
    )
    assert "The enrollment coverage figure makes the asymmetry explicit" in notes
    assert "Payload-fit coverage" in notes
    assert "Over-budget payload pressure spans" in notes
    assert "cumulative excess bytes per fixture" in notes
    assert "Worst-case fragmentation pressure spans" in notes
    assert "Maximum per-record payload utilization spans" in notes
    assert "Corpus-level outcome stability" in notes
    assert "Observed issue codes in the current corpus: stale_timestamp" in notes
    assert (
        "Issue-bearing fixtures cover 1/2 corpus entries, with issue codes/fixture spanning 0..1 and fixture-level counts stale_timestamp=1."
        in notes
    )
    assert "Control / issue co-coverage is still fixture-level only" in notes
    assert "simulator-grade" in notes
    assert set(figure_pack) == {
        "corpus-shape-by-fixture.svg",
        "latency-by-fixture.svg",
        "throughput-by-fixture.svg",
        "transport-budget-by-fixture.svg",
        "verification-outcomes-by-fixture.svg",
        "policy-coverage-by-fixture.svg",
        "control-issue-coverage.svg",
        "enrollment-coverage-by-fixture.svg",
        "figure-notes.md",
    }


def test_benchmark_cli_writes_output_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fixture_path = tmp_path / "fixture.json"
    output_path = tmp_path / "benchmark.json"
    fixture_path.write_text(json.dumps(_fixture(), sort_keys=True, indent=2))

    monkeypatch.setattr(
        "sys.argv",
        [
            "iot-integrity-benchmark",
            str(fixture_path),
            "--iterations",
            "4",
            "--warmup-iterations",
            "1",
            "--output",
            str(output_path),
        ],
    )

    main()
    stdout = capsys.readouterr().out
    rendered = json.loads(stdout)
    written = json.loads(output_path.read_text())

    assert rendered["iterations"] == 4
    assert written["iterations"] == 4
    assert written["matches_expected_report_count"] == 4


def test_benchmark_corpus_cli_writes_json_and_markdown_outputs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fixture_a = tmp_path / "fixture-a.json"
    fixture_b = tmp_path / "fixture-b.json"
    output_path = tmp_path / "corpus.json"
    markdown_path = tmp_path / "corpus.md"
    fixture_a.write_text(
        json.dumps(_fixture(fixture_id="benchmark-smoke-a"), sort_keys=True, indent=2)
    )
    fixture_b.write_text(
        json.dumps(
            _fixture(fixture_id="benchmark-smoke-b", temperature=25.7),
            sort_keys=True,
            indent=2,
        )
    )

    monkeypatch.setattr(
        "sys.argv",
        [
            "iot-integrity-benchmark-corpus",
            str(fixture_a),
            str(fixture_b),
            "--iterations",
            "3",
            "--warmup-iterations",
            "1",
            "--output",
            str(output_path),
            "--markdown-output",
            str(markdown_path),
        ],
    )

    main_corpus()
    stdout = capsys.readouterr().out
    json_block, markdown_block = stdout.strip().split("\n\n", maxsplit=1)
    rendered = json.loads(json_block)
    written = json.loads(output_path.read_text())
    markdown = markdown_path.read_text()

    assert rendered["fixture_count"] == 2
    assert written["aggregate"]["matching_fixtures"] == 2
    assert "# IoT verification benchmark corpus" in markdown
    assert "benchmark-smoke-a" in markdown_block


def test_benchmark_figure_cli_writes_svg_outputs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    summary = benchmark_verification_fixture_corpus(
        [
            _fixture(fixture_id="benchmark-smoke-a", temperature=24.2),
            _fixture(fixture_id="benchmark-smoke-b", temperature=25.7),
        ],
        iterations=3,
        warmup_iterations=1,
    )
    summary_path = tmp_path / "corpus.json"
    output_dir = tmp_path / "figures"
    summary_path.write_text(json.dumps(summary, sort_keys=True, indent=2))

    monkeypatch.setattr(
        "sys.argv",
        [
            "iot-integrity-manuscript",
            str(summary_path),
            "--output-dir",
            str(output_dir),
        ],
    )

    main_figures()
    stdout = json.loads(capsys.readouterr().out)

    shape_svg = (output_dir / "corpus-shape-by-fixture.svg").read_text()
    latency_svg = (output_dir / "latency-by-fixture.svg").read_text()
    throughput_svg = (output_dir / "throughput-by-fixture.svg").read_text()
    transport_svg = (output_dir / "transport-budget-by-fixture.svg").read_text()
    outcomes_svg = (output_dir / "verification-outcomes-by-fixture.svg").read_text()
    policy_svg = (output_dir / "policy-coverage-by-fixture.svg").read_text()
    control_issue_svg = (output_dir / "control-issue-coverage.svg").read_text()
    enrollment_svg = (output_dir / "enrollment-coverage-by-fixture.svg").read_text()
    notes = (output_dir / "figure-notes.md").read_text()

    assert stdout["summary"] == str(summary_path)
    assert "corpus-shape-by-fixture.svg" in stdout["outputs"]
    assert "latency-by-fixture.svg" in stdout["outputs"]
    assert "transport-budget-by-fixture.svg" in stdout["outputs"]
    assert "verification-outcomes-by-fixture.svg" in stdout["outputs"]
    assert "policy-coverage-by-fixture.svg" in stdout["outputs"]
    assert "control-issue-coverage.svg" in stdout["outputs"]
    assert "enrollment-coverage-by-fixture.svg" in stdout["outputs"]
    assert "IoT corpus depth and wire cost by fixture" in shape_svg
    assert "IoT verifier latency by benchmark fixture" in latency_svg
    assert "IoT verifier throughput and expected-report stability" in throughput_svg
    assert "IoT transport payload budget utilization" in transport_svg
    assert "IoT verification outcome stability by fixture" in outcomes_svg
    assert "IoT verifier policy coverage by fixture" in policy_svg
    assert "IoT verifier control / issue co-coverage" in control_issue_svg
    assert "IoT enrollment coverage by fixture" in enrollment_svg
    assert "# Figure notes" in notes
