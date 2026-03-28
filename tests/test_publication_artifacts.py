from __future__ import annotations

import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
README_PATH = PROJECT_ROOT / "README.md"
BENCHMARK_PATH = PROJECT_ROOT / "results" / "latest-corpus-benchmark.json"
KEY_ID_FIXTURE_PATH = PROJECT_ROOT / "results" / "key-id-mismatch-fixture.json"


def _load_benchmark() -> dict:
    return json.loads(BENCHMARK_PATH.read_text(encoding="utf-8"))


def _load_readme() -> str:
    return README_PATH.read_text(encoding="utf-8")


def _fixture(summary: dict, fixture_id: str) -> dict:
    return next(item for item in summary["fixtures"] if item["fixture_id"] == fixture_id)


def test_publication_corpus_binds_key_id_mismatch_fixture() -> None:
    summary = _load_benchmark()

    assert summary["fixture_count"] == 9
    assert "key_id_mismatch" in summary["aggregate"]["issue_codes"]
    assert KEY_ID_FIXTURE_PATH.exists()

    fixture = _fixture(summary, "lab-key-id-mismatch-rejected")

    assert fixture["fixture_path"] == "results/key-id-mismatch-fixture.json"
    assert fixture["issue_codes"] == ["key_id_mismatch"]
    assert fixture["transport_summary"]["profile"]["name"] == "coap-udp-uplink"
    assert fixture["verified_ok_rate"] == 0.0
    assert fixture["matches_expected_report_rate"] == 100.0


def test_readme_documents_key_id_mismatch_corpus_lane() -> None:
    readme = _load_readme()

    assert "results/key-id-mismatch-fixture.json" in readme
    assert "nine deterministic fixtures" in readme
    assert "key-ID-mismatch" in readme
    assert "coap-udp-uplink" in readme
