from __future__ import annotations

import json
from pathlib import Path

from iot_data_integrity_protocol import (
    build_enrollment_delta_lineage_artifact,
    render_enrollment_delta_lineage_markdown,
)


RESULTS_DIR = Path(__file__).resolve().parents[1] / "results"


def test_enrollment_delta_lineage_artifact_captures_ordering_and_lineage_controls() -> (
    None
):
    artifact = build_enrollment_delta_lineage_artifact()

    assert artifact["schema"] == "iot-enrollment-delta-lineage-evidence/v1"
    assert artifact["scope"]["evidence_class"] == "verifier-side-lab-artifact"
    assert artifact["ordered_lineage"]["ok"] is True
    assert artifact["ordered_lineage"]["applied_sequence_numbers"] == [1, 2]
    assert (
        artifact["ordered_lineage"]["expected_final_registry_hash"]
        == artifact["ordered_lineage"]["observed_final_registry_hash"]
    )
    assert artifact["ordered_lineage"]["applied_delta_hashes"] == [
        artifact["deltas"]["delta_one"]["delta_hash"],
        artifact["deltas"]["delta_two"]["delta_hash"],
    ]

    assert artifact["swapped_sequence_rejection"]["ok"] is False
    assert (
        artifact["swapped_sequence_rejection"]["error_code"]
        == "sequence_number_mismatch"
    )
    assert artifact["swapped_sequence_rejection"]["expected_sequence_number"] == 1
    assert artifact["swapped_sequence_rejection"]["observed_sequence_number"] == 2
    assert "sequence number" in artifact["swapped_sequence_rejection"]["message"]

    assert artifact["detached_lineage_rejection"]["ok"] is False
    assert (
        artifact["detached_lineage_rejection"]["error_code"]
        == "previous_delta_hash_mismatch"
    )
    assert (
        artifact["detached_lineage_rejection"]["expected_previous_delta_hash"]
        == artifact["deltas"]["delta_one"]["delta_hash"]
    )
    assert (
        artifact["detached_lineage_rejection"]["observed_previous_delta_hash"]
        == artifact["deltas"]["detached_delta_two"]["previous_delta_hash"]
    )
    assert "previous hash" in artifact["detached_lineage_rejection"]["message"]
    assert (
        artifact["deltas"]["delta_two"]["previous_delta_hash"]
        == artifact["deltas"]["delta_one"]["delta_hash"]
    )


def test_checked_in_enrollment_delta_lineage_artifacts_match_generator() -> None:
    artifact = build_enrollment_delta_lineage_artifact()
    json_path = RESULTS_DIR / "enrollment-delta-lineage-security.json"
    markdown_path = RESULTS_DIR / "enrollment-delta-lineage-security.md"

    assert json.loads(json_path.read_text()) == artifact
    assert (
        markdown_path.read_text()
        == render_enrollment_delta_lineage_markdown(artifact) + "\n"
    )
