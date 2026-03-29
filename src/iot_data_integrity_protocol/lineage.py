from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from .integrity import (
    DeviceEnrollment,
    _registry_payload,
    _registry_state_hash,
    _sha256_hex,
    apply_enrollment_delta_chain,
    enrollment_delta_hash,
    enroll_device,
    export_enrollment_delta,
)

_ARTIFACT_SCHEMA = "iot-enrollment-delta-lineage-evidence/v1"
_ARTIFACT_ID = "lab-enrollment-delta-lineage-security"
_ARTIFACT_GENERATED_AT = "2026-03-12T22:10:00Z"
_DELTA_SIGNING_KEY = "delta-root-secret"
_DELTA_KEY_ID = "delta-root-v1"


def _lineage_registries() -> tuple[
    dict[str, DeviceEnrollment],
    dict[str, DeviceEnrollment],
    dict[str, DeviceEnrollment],
]:
    base_registry = {
        "sensor-01": enroll_device(
            "sensor-01",
            key_id="device-root-v1",
            signing_key="lab-secret-01",
            trust_anchor="lab-ca-2026",
            metadata={"site": "rack-a3", "firmware": "1.0.0"},
        )
    }
    first_registry = {
        "sensor-01": enroll_device(
            "sensor-01",
            key_id="device-root-v1",
            signing_key="lab-secret-01",
            trust_anchor="lab-ca-2026",
            status="revoked",
            metadata={"site": "rack-a3", "reason": "suspected-cloning"},
        )
    }
    second_registry = {
        **first_registry,
        "sensor-02": enroll_device(
            "sensor-02",
            key_id="device-root-v2",
            signing_key="lab-secret-02",
            trust_anchor="lab-ca-2026",
            metadata={"site": "rack-b1", "firmware": "1.0.0"},
        ),
    }
    return base_registry, first_registry, second_registry


def _lineage_deltas(
    base_registry: dict[str, DeviceEnrollment],
    first_registry: dict[str, DeviceEnrollment],
    second_registry: dict[str, DeviceEnrollment],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    delta_one = export_enrollment_delta(
        base_registry,
        first_registry,
        delta_signing_key=_DELTA_SIGNING_KEY,
        delta_key_id=_DELTA_KEY_ID,
        generated_at="2026-03-12T21:00:00Z",
        sequence_number=1,
        metadata={"lab": "sperix", "change": "revoke-sensor-01"},
    )
    delta_two = export_enrollment_delta(
        first_registry,
        second_registry,
        delta_signing_key=_DELTA_SIGNING_KEY,
        delta_key_id=_DELTA_KEY_ID,
        generated_at="2026-03-12T21:05:00Z",
        sequence_number=2,
        previous_delta_hash=enrollment_delta_hash(delta_one),
        metadata={"lab": "sperix", "change": "add-sensor-02"},
    )
    detached_delta_two = export_enrollment_delta(
        first_registry,
        second_registry,
        delta_signing_key=_DELTA_SIGNING_KEY,
        delta_key_id=_DELTA_KEY_ID,
        generated_at="2026-03-12T21:05:00Z",
        sequence_number=2,
        previous_delta_hash=_sha256_hex("detached-previous-delta"),
        metadata={"lab": "sperix", "change": "add-sensor-02"},
    )
    return delta_one, delta_two, detached_delta_two


def _classify_error(message: str) -> str:
    normalized = message.lower()
    if "sequence number" in normalized:
        return "sequence_number_mismatch"
    if "previous hash" in normalized:
        return "previous_delta_hash_mismatch"
    if "base registry hash" in normalized:
        return "base_registry_hash_mismatch"
    return "unexpected_error"


def _apply_scenario(
    device_registry: dict[str, DeviceEnrollment],
    deltas: list[dict[str, Any]],
) -> dict[str, Any]:
    try:
        updated_registry = apply_enrollment_delta_chain(
            device_registry,
            deltas,
            delta_signing_key=_DELTA_SIGNING_KEY,
        )
    except ValueError as exc:
        message = str(exc)
        return {
            "ok": False,
            "error_code": _classify_error(message),
            "message": message,
        }
    return {
        "ok": True,
        "message": "ordered enrollment delta lineage applied successfully",
        "observed_final_registry_hash": _registry_state_hash(updated_registry),
        "final_device_ids": sorted(updated_registry),
        "final_registry": _registry_payload(updated_registry),
    }


def build_enrollment_delta_lineage_artifact() -> dict[str, Any]:
    base_registry, first_registry, second_registry = _lineage_registries()
    delta_one, delta_two, detached_delta_two = _lineage_deltas(
        base_registry, first_registry, second_registry
    )

    ordered_lineage = {
        "applied_sequence_numbers": [1, 2],
        "applied_delta_hashes": [delta_one["delta_hash"], delta_two["delta_hash"]],
        "expected_final_registry_hash": _registry_state_hash(second_registry),
        **_apply_scenario(base_registry, [delta_one, delta_two]),
    }
    swapped_sequence_rejection = {
        "attempted_sequence_numbers": [2, 1],
        "attempted_delta_hashes": [delta_two["delta_hash"], delta_one["delta_hash"]],
        "expected_sequence_number": 1,
        "observed_sequence_number": int(delta_two["sequence_number"]),
        **_apply_scenario(base_registry, [delta_two, delta_one]),
    }
    detached_lineage_rejection = {
        "attempted_sequence_numbers": [1, 2],
        "attempted_delta_hashes": [
            delta_one["delta_hash"],
            detached_delta_two["delta_hash"],
        ],
        "expected_previous_delta_hash": delta_one["delta_hash"],
        "observed_previous_delta_hash": str(detached_delta_two["previous_delta_hash"]),
        **_apply_scenario(base_registry, [delta_one, detached_delta_two]),
    }

    return {
        "schema": _ARTIFACT_SCHEMA,
        "artifact_id": _ARTIFACT_ID,
        "generated_at": _ARTIFACT_GENERATED_AT,
        "scope": {
            "evidence_class": "verifier-side-lab-artifact",
            "signature_model": "deterministic HMAC-SHA256 shared-secret enrollment-delta authentication tags",
            "limitations": [
                "Verifier-side lab evidence only; no live enrollment service or deployment telemetry is claimed.",
                "Enrollment deltas are authenticated with shared HMAC secrets rather than a production PKI.",
                "The embedded registries and deltas carry shared enrollment secrets, so the JSON and markdown outputs are lab-side secret-bearing evidence.",
                "The artifact records deterministic acceptance and rejection behavior only and makes no timing claims.",
            ],
        },
        "registries": {
            "base_registry_hash": _registry_state_hash(base_registry),
            "base_registry": _registry_payload(base_registry),
            "after_delta_one_hash": _registry_state_hash(first_registry),
            "after_delta_one": _registry_payload(first_registry),
            "after_delta_two_hash": _registry_state_hash(second_registry),
            "after_delta_two": _registry_payload(second_registry),
        },
        "deltas": {
            "delta_one": delta_one,
            "delta_two": delta_two,
            "detached_delta_two": detached_delta_two,
        },
        "ordered_lineage": ordered_lineage,
        "swapped_sequence_rejection": swapped_sequence_rejection,
        "detached_lineage_rejection": detached_lineage_rejection,
    }


def render_enrollment_delta_lineage_markdown(artifact: dict[str, Any]) -> str:
    ordered = artifact["ordered_lineage"]
    swapped = artifact["swapped_sequence_rejection"]
    detached = artifact["detached_lineage_rejection"]
    lines = [
        "# IoT enrollment-delta lineage security artifact",
        "",
        f"- Artifact ID: `{artifact['artifact_id']}`",
        f"- Scope: {artifact['scope']['evidence_class']} using {artifact['scope']['signature_model']}.",
    ]
    lines.extend(
        f"- Limitation: {limitation}" for limitation in artifact["scope"]["limitations"]
    )
    lines.extend(
        [
            "",
            "## Scenario summary",
            "",
            "| Scenario | Outcome | Evidence |",
            "| --- | --- | --- |",
            (
                "| ordered two-delta lineage | pass | "
                f"sequence numbers {ordered['applied_sequence_numbers'][0]}→{ordered['applied_sequence_numbers'][1]} "
                f"applied; final registry hash `{ordered['observed_final_registry_hash']}` |"
            ),
            (
                "| swapped delivery order | reject | "
                f"`{swapped['error_code']}`: expected sequence {swapped['expected_sequence_number']}, "
                f"observed {swapped['observed_sequence_number']} |"
            ),
            (
                "| detached previous-delta hash | reject | "
                f"`{detached['error_code']}`: expected previous hash `{detached['expected_previous_delta_hash']}`, "
                f"observed `{detached['observed_previous_delta_hash']}` |"
            ),
            "",
            "## Recorded delta hashes",
            "",
            "These hashes are recomputed from the canonical delta payload during verification and application.",
            "",
            f"- `delta_one`: `{artifact['deltas']['delta_one']['delta_hash']}`",
            f"- `delta_two`: `{artifact['deltas']['delta_two']['delta_hash']}`",
            f"- `detached_delta_two`: `{artifact['deltas']['detached_delta_two']['delta_hash']}`",
        ]
    )
    return "\n".join(lines)


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build a deterministic IoT enrollment-delta lineage security artifact"
    )
    parser.add_argument("--output", help="Optional output path for the JSON artifact")
    parser.add_argument(
        "--markdown-output", help="Optional output path for the markdown summary"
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
    artifact = build_enrollment_delta_lineage_artifact()
    json_payload = json.dumps(artifact, sort_keys=True, indent=2)
    markdown_payload = render_enrollment_delta_lineage_markdown(artifact)
    _write_output(args.output, json_payload)
    _write_output(args.markdown_output, markdown_payload)
    print(json_payload)
    if args.markdown_output:
        print()
        print(markdown_payload)


if __name__ == "__main__":
    main()
