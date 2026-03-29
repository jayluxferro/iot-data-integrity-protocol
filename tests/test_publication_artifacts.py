from __future__ import annotations

import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
README_PATH = PROJECT_ROOT / "README.md"
BENCHMARK_PATH = PROJECT_ROOT / "results" / "latest-corpus-benchmark.json"
KEY_ID_FIXTURE_PATH = PROJECT_ROOT / "results" / "key-id-mismatch-fixture.json"
MISSING_SIGNATURE_FIXTURE_PATH = (
    PROJECT_ROOT / "results" / "missing-signature-fixture.json"
)


def _load_benchmark() -> dict:
    return json.loads(BENCHMARK_PATH.read_text(encoding="utf-8"))


def _load_readme() -> str:
    return README_PATH.read_text(encoding="utf-8")


def _fixture(summary: dict, fixture_id: str) -> dict:
    return next(
        item for item in summary["fixtures"] if item["fixture_id"] == fixture_id
    )


def test_publication_corpus_binds_key_id_mismatch_fixture() -> None:
    summary = _load_benchmark()

    assert summary["fixture_count"] == 10
    assert "key_id_mismatch" in summary["aggregate"]["issue_codes"]
    assert KEY_ID_FIXTURE_PATH.exists()

    fixture = _fixture(summary, "lab-key-id-mismatch-rejected")

    assert fixture["fixture_path"] == "results/key-id-mismatch-fixture.json"
    assert fixture["issue_codes"] == ["key_id_mismatch"]
    assert fixture["transport_summary"]["profile"]["name"] == "coap-udp-uplink"
    assert fixture["verified_ok_rate"] == 0.0
    assert fixture["matches_expected_report_rate"] == 100.0


def test_publication_corpus_binds_missing_signature_fixture() -> None:
    summary = _load_benchmark()

    assert summary["fixture_count"] == 10
    assert "missing_signature" in summary["aggregate"]["issue_codes"]
    assert MISSING_SIGNATURE_FIXTURE_PATH.exists()

    fixture = _fixture(summary, "lab-missing-signature-rejected")

    assert fixture["fixture_path"] == "results/missing-signature-fixture.json"
    assert fixture["issue_codes"] == ["missing_signature"]
    assert fixture["transport_summary"]["profile"]["name"] == "ble-gatt-uplink"
    assert fixture["verified_ok_rate"] == 0.0
    assert fixture["matches_expected_report_rate"] == 100.0


def test_readme_documents_missing_signature_corpus_lane() -> None:
    readme = _load_readme()

    assert "results/key-id-mismatch-fixture.json" in readme
    assert "results/missing-signature-fixture.json" in readme
    assert "ten deterministic fixtures" in readme
    assert "missing-signature" in readme
    assert "ble-gatt-uplink" in readme
    assert "key-ID-mismatch" in readme
    assert "coap-udp-uplink" in readme
