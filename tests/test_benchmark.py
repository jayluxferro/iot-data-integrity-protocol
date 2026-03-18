from __future__ import annotations

import json
from pathlib import Path

import pytest

from iot_data_integrity_protocol import benchmark_verification_fixture, build_record, enroll_device, export_verification_fixture
from iot_data_integrity_protocol.benchmark import main


def _fixture() -> dict:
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
    return export_verification_fixture(
        [record],
        fixture_id="benchmark-smoke",
        generated_at="2026-03-12T19:01:00Z",
        device_registry=registry,
        require_signatures=True,
        require_registered_devices=True,
        trusted_anchors={"lab-ca-2026"},
    )


def test_benchmark_verification_fixture_reports_latency_stats() -> None:
    summary = benchmark_verification_fixture(_fixture(), iterations=5, warmup_iterations=1)

    assert summary["schema"] == "iot-verification-benchmark/v1"
    assert summary["fixture_id"] == "benchmark-smoke"
    assert summary["iterations"] == 5
    assert summary["warmup_iterations"] == 1
    assert summary["records_per_iteration"] == 1
    assert summary["matches_expected_report_count"] == 5
    assert summary["verified_ok_count"] == 5
    assert summary["throughput_iterations_per_second"] > 0
    assert summary["last_replay"]["matches_expected_report"] is True
    assert summary["latency_ns"]["min"] > 0
    assert summary["latency_ns"]["min"] <= summary["latency_ns"]["median"] <= summary["latency_ns"]["max"]
    assert summary["latency_ns"]["p95"] >= summary["latency_ns"]["median"]


def test_benchmark_verification_fixture_tracks_expected_report_mismatches() -> None:
    fixture = _fixture()
    fixture["expected_report"] = {"ok": False, "verified_records": 999, "issues": []}

    summary = benchmark_verification_fixture(fixture, iterations=3, warmup_iterations=0)

    assert summary["matches_expected_report_count"] == 0
    assert summary["verified_ok_count"] == 3
    assert summary["last_replay"]["matches_expected_report"] is False


def test_benchmark_verification_fixture_rejects_invalid_iteration_counts() -> None:
    fixture = _fixture()

    with pytest.raises(ValueError, match="iterations"):
        benchmark_verification_fixture(fixture, iterations=0)
    with pytest.raises(ValueError, match="warmup_iterations"):
        benchmark_verification_fixture(fixture, warmup_iterations=-1)


def test_benchmark_cli_writes_output_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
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
