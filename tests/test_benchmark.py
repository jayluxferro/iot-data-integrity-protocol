from __future__ import annotations

import json
from pathlib import Path

import pytest

from iot_data_integrity_protocol import (
    benchmark_verification_fixture,
    benchmark_verification_fixture_corpus,
    build_record,
    enroll_device,
    export_verification_fixture,
    render_benchmark_corpus_markdown,
)
from iot_data_integrity_protocol.benchmark import main, main_corpus


def _fixture(*, fixture_id: str = "benchmark-smoke", temperature: float = 24.2, humidity: int | None = None) -> dict:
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


def test_benchmark_verification_fixture_corpus_summarizes_multiple_fixtures() -> None:
    fixtures = [
        _fixture(fixture_id="benchmark-smoke-a", temperature=24.2),
        _fixture(fixture_id="benchmark-smoke-b", temperature=25.1, humidity=47),
    ]

    summary = benchmark_verification_fixture_corpus(fixtures, iterations=4, warmup_iterations=1)

    assert summary["schema"] == "iot-verification-benchmark-corpus/v1"
    assert summary["fixture_count"] == 2
    assert summary["aggregate"]["matching_fixtures"] == 2
    assert summary["aggregate"]["verified_ok_fixtures"] == 2
    assert summary["aggregate"]["total_records_per_iteration"] == 2
    assert summary["aggregate"]["throughput_iterations_per_second"]["min"] > 0
    assert summary["aggregate"]["latency_ns"]["max_p95"] >= summary["aggregate"]["latency_ns"]["min_p95"]
    assert [fixture["fixture_id"] for fixture in summary["fixtures"]] == ["benchmark-smoke-a", "benchmark-smoke-b"]

    markdown = render_benchmark_corpus_markdown(summary)
    assert "# IoT verification benchmark corpus" in markdown
    assert "benchmark-smoke-a" in markdown
    assert "benchmark-smoke-b" in markdown


def test_benchmark_verification_fixture_corpus_rejects_empty_input() -> None:
    with pytest.raises(ValueError, match="fixtures"):
        benchmark_verification_fixture_corpus([], iterations=2, warmup_iterations=0)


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


def test_benchmark_corpus_cli_writes_json_and_markdown_outputs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fixture_a = tmp_path / "fixture-a.json"
    fixture_b = tmp_path / "fixture-b.json"
    output_path = tmp_path / "corpus.json"
    markdown_path = tmp_path / "corpus.md"
    fixture_a.write_text(json.dumps(_fixture(fixture_id="benchmark-smoke-a"), sort_keys=True, indent=2))
    fixture_b.write_text(json.dumps(_fixture(fixture_id="benchmark-smoke-b", temperature=25.7), sort_keys=True, indent=2))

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
