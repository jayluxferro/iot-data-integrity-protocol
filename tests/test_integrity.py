from __future__ import annotations

import json
from pathlib import Path

import pytest

from iot_data_integrity_protocol import (
    apply_enrollment_delta,
    apply_enrollment_delta_chain,
    build_record,
    enrollment_delta_hash,
    enroll_device,
    export_enrollment_bundle,
    export_enrollment_delta,
    export_verification_fixture,
    load_enrollment_bundle,
    replay_verification_fixture,
    verify_chain,
    verify_chain_report,
    verify_enrollment_bundle,
    verify_enrollment_delta,
)


SIGNING_KEYS = {"sensor-01": "lab-secret-01"}
DEVICE_REGISTRY = {
    "sensor-01": enroll_device(
        "sensor-01",
        key_id="device-root-v1",
        signing_key=SIGNING_KEYS["sensor-01"],
        trust_anchor="lab-ca-2026",
        metadata={"site": "rack-a3"},
    )
}


def test_record_verification_round_trip() -> None:
    record = build_record(
        device_id="sensor-01",
        timestamp="2026-03-12T19:00:00Z",
        payload={"temperature": 24.2, "humidity": 48},
    )
    assert record.verify() is True
    assert record.to_dict()["record_hash"] == record.record_hash


def test_chain_verification_accepts_valid_sequence() -> None:
    first = build_record("sensor-01", "2026-03-12T19:00:00Z", {"temperature": 24.2})
    second = build_record(
        "sensor-01",
        "2026-03-12T19:01:00Z",
        {"temperature": 24.4},
        prev_record_hash=first.record_hash,
    )
    assert verify_chain([first, second]) is True


def test_chain_verification_rejects_tampering() -> None:
    first = build_record("sensor-01", "2026-03-12T19:00:00Z", {"temperature": 24.2})
    second = build_record(
        "sensor-01",
        "2026-03-12T19:01:00Z",
        {"temperature": 24.4},
        prev_record_hash=first.record_hash,
    )
    second.payload["temperature"] = 99.9
    assert verify_chain([first, second]) is False


def test_chain_verification_rejects_broken_linkage() -> None:
    first = build_record("sensor-01", "2026-03-12T19:00:00Z", {"temperature": 24.2})
    second = build_record(
        "sensor-01",
        "2026-03-12T19:01:00Z",
        {"temperature": 24.4},
        prev_record_hash="wrong-hash",
    )
    assert verify_chain([first, second]) is False


def test_chain_verification_accepts_monotonic_fresh_timestamps() -> None:
    first = build_record(
        "sensor-01",
        "2026-03-12T19:00:00Z",
        {"temperature": 24.2},
        signing_key=DEVICE_REGISTRY["sensor-01"].signing_key,
        key_id=DEVICE_REGISTRY["sensor-01"].key_id,
    )
    second = build_record(
        "sensor-01",
        "2026-03-12T19:00:30Z",
        {"temperature": 24.4},
        prev_record_hash=first.record_hash,
        signing_key=DEVICE_REGISTRY["sensor-01"].signing_key,
        key_id=DEVICE_REGISTRY["sensor-01"].key_id,
    )

    assert (
        verify_chain(
            [first, second],
            device_registry=DEVICE_REGISTRY,
            require_signatures=True,
            require_registered_devices=True,
            require_monotonic_timestamps=True,
            reference_time="2026-03-12T19:01:00Z",
            max_record_age_seconds=120,
            max_future_skew_seconds=5,
        )
        is True
    )


def test_chain_verification_rejects_non_monotonic_timestamps() -> None:
    first = build_record(
        "sensor-01",
        "2026-03-12T19:01:00Z",
        {"temperature": 24.2},
        signing_key=DEVICE_REGISTRY["sensor-01"].signing_key,
        key_id=DEVICE_REGISTRY["sensor-01"].key_id,
    )
    second = build_record(
        "sensor-01",
        "2026-03-12T19:00:30Z",
        {"temperature": 24.4},
        prev_record_hash=first.record_hash,
        signing_key=DEVICE_REGISTRY["sensor-01"].signing_key,
        key_id=DEVICE_REGISTRY["sensor-01"].key_id,
    )

    report = verify_chain_report(
        [first, second],
        device_registry=DEVICE_REGISTRY,
        require_signatures=True,
        require_registered_devices=True,
        require_monotonic_timestamps=True,
    )

    assert report.ok is False
    assert report.issues[0].code == "non_monotonic_timestamp"


def test_chain_verification_rejects_stale_record_against_freshness_window() -> None:
    record = build_record(
        "sensor-01",
        "2026-03-12T19:00:00Z",
        {"temperature": 24.2},
        signing_key=DEVICE_REGISTRY["sensor-01"].signing_key,
        key_id=DEVICE_REGISTRY["sensor-01"].key_id,
    )

    report = verify_chain_report(
        [record],
        device_registry=DEVICE_REGISTRY,
        require_signatures=True,
        require_registered_devices=True,
        reference_time="2026-03-12T19:10:00Z",
        max_record_age_seconds=60,
    )

    assert report.ok is False
    assert report.issues[0].code == "stale_timestamp"
    assert report.issues[0].details["max_record_age_seconds"] == 60


def test_chain_verification_rejects_future_timestamp_beyond_clock_skew() -> None:
    record = build_record(
        "sensor-01",
        "2026-03-12T19:02:00Z",
        {"temperature": 24.2},
        signing_key=DEVICE_REGISTRY["sensor-01"].signing_key,
        key_id=DEVICE_REGISTRY["sensor-01"].key_id,
    )

    report = verify_chain_report(
        [record],
        device_registry=DEVICE_REGISTRY,
        require_signatures=True,
        require_registered_devices=True,
        reference_time="2026-03-12T19:01:00Z",
        max_future_skew_seconds=10,
    )

    assert report.ok is False
    assert report.issues[0].code == "future_timestamp"
    assert report.issues[0].details["max_future_skew_seconds"] == 10


def test_chain_verification_rejects_records_before_enrollment_validity_window() -> None:
    windowed_registry = {
        "sensor-01": enroll_device(
            "sensor-01",
            key_id="device-root-v1",
            signing_key=SIGNING_KEYS["sensor-01"],
            trust_anchor="lab-ca-2026",
            not_before="2026-03-12T19:05:00Z",
        )
    }
    record = build_record(
        "sensor-01",
        "2026-03-12T19:04:59Z",
        {"temperature": 24.2},
        signing_key=SIGNING_KEYS["sensor-01"],
        key_id="device-root-v1",
    )

    report = verify_chain_report(
        [record],
        device_registry=windowed_registry,
        require_signatures=True,
        require_registered_devices=True,
        trusted_anchors={"lab-ca-2026"},
    )

    assert report.ok is False
    assert report.issues[0].code == "device_enrollment_not_yet_valid"
    assert report.issues[0].details["not_before"] == "2026-03-12T19:05:00Z"


def test_chain_verification_rejects_records_after_enrollment_expiry() -> None:
    windowed_registry = {
        "sensor-01": enroll_device(
            "sensor-01",
            key_id="device-root-v1",
            signing_key=SIGNING_KEYS["sensor-01"],
            trust_anchor="lab-ca-2026",
            not_after="2026-03-12T19:05:00Z",
        )
    }
    record = build_record(
        "sensor-01",
        "2026-03-12T19:05:01Z",
        {"temperature": 24.2},
        signing_key=SIGNING_KEYS["sensor-01"],
        key_id="device-root-v1",
    )

    report = verify_chain_report(
        [record],
        device_registry=windowed_registry,
        require_signatures=True,
        require_registered_devices=True,
        trusted_anchors={"lab-ca-2026"},
    )

    assert report.ok is False
    assert report.issues[0].code == "device_enrollment_expired"
    assert report.issues[0].details["not_after"] == "2026-03-12T19:05:00Z"


def test_chain_verification_accepts_signed_records_with_known_keys() -> None:
    first = build_record(
        "sensor-01",
        "2026-03-12T19:00:00Z",
        {"temperature": 24.2},
        signing_key=SIGNING_KEYS["sensor-01"],
        key_id="device-root-v1",
    )
    second = build_record(
        "sensor-01",
        "2026-03-12T19:01:00Z",
        {"temperature": 24.4},
        prev_record_hash=first.record_hash,
        signing_key=SIGNING_KEYS["sensor-01"],
        key_id="device-root-v1",
    )
    assert (
        verify_chain(
            [first, second], signing_keys=SIGNING_KEYS, require_signatures=True
        )
        is True
    )


def test_chain_verification_rejects_signed_record_tampering() -> None:
    record = build_record(
        "sensor-01",
        "2026-03-12T19:00:00Z",
        {"temperature": 24.2},
        signing_key=SIGNING_KEYS["sensor-01"],
    )
    record.payload["temperature"] = 99.9
    assert (
        verify_chain([record], signing_keys=SIGNING_KEYS, require_signatures=True)
        is False
    )


def test_chain_verification_rejects_missing_signature_when_required() -> None:
    record = build_record("sensor-01", "2026-03-12T19:00:00Z", {"temperature": 24.2})
    assert (
        verify_chain([record], signing_keys=SIGNING_KEYS, require_signatures=True)
        is False
    )


def test_chain_verification_accepts_registry_backed_enrollment() -> None:
    record = build_record(
        "sensor-01",
        "2026-03-12T19:00:00Z",
        {"temperature": 24.2},
        signing_key=DEVICE_REGISTRY["sensor-01"].signing_key,
        key_id=DEVICE_REGISTRY["sensor-01"].key_id,
    )

    assert (
        verify_chain(
            [record],
            device_registry=DEVICE_REGISTRY,
            require_signatures=True,
            require_registered_devices=True,
            trusted_anchors={"lab-ca-2026"},
        )
        is True
    )


def test_enrollment_bundle_round_trip_preserves_registry_state() -> None:
    bundle = export_enrollment_bundle(
        DEVICE_REGISTRY,
        bundle_signing_key="bundle-root-secret",
        bundle_key_id="bundle-root-v1",
        generated_at="2026-03-12T20:00:00Z",
        metadata={"lab": "sperix"},
    )

    assert (
        verify_enrollment_bundle(bundle, bundle_signing_key="bundle-root-secret")
        is True
    )

    reloaded_registry = load_enrollment_bundle(
        bundle, bundle_signing_key="bundle-root-secret"
    )

    assert (
        reloaded_registry["sensor-01"].to_dict()
        == DEVICE_REGISTRY["sensor-01"].to_dict()
    )
    assert (
        reloaded_registry["sensor-01"].signing_key
        == DEVICE_REGISTRY["sensor-01"].signing_key
    )


def test_enrollment_bundle_detects_tampering() -> None:
    bundle = export_enrollment_bundle(
        DEVICE_REGISTRY,
        bundle_signing_key="bundle-root-secret",
        bundle_key_id="bundle-root-v1",
        generated_at="2026-03-12T20:00:00Z",
    )
    bundle["devices"][0]["trust_anchor"] = "evil-ca"

    assert (
        verify_enrollment_bundle(bundle, bundle_signing_key="bundle-root-secret")
        is False
    )
    with pytest.raises(ValueError, match="signature verification failed"):
        load_enrollment_bundle(bundle, bundle_signing_key="bundle-root-secret")


def test_enrollment_bundle_preserves_revoked_status() -> None:
    revoked_registry = {
        "sensor-01": enroll_device(
            "sensor-01",
            key_id="device-root-v1",
            signing_key=SIGNING_KEYS["sensor-01"],
            trust_anchor="lab-ca-2026",
            status="revoked",
            metadata={"reason": "compromised"},
        )
    }
    bundle = export_enrollment_bundle(
        revoked_registry,
        bundle_signing_key="bundle-root-secret",
        bundle_key_id="bundle-root-v1",
    )

    reloaded_registry = load_enrollment_bundle(
        bundle, bundle_signing_key="bundle-root-secret"
    )

    assert reloaded_registry["sensor-01"].status == "revoked"
    assert reloaded_registry["sensor-01"].metadata["reason"] == "compromised"


def test_enrollment_delta_round_trip_updates_and_removes_devices() -> None:
    base_registry = {
        "sensor-01": DEVICE_REGISTRY["sensor-01"],
        "sensor-02": enroll_device(
            "sensor-02",
            key_id="device-root-v2",
            signing_key="lab-secret-02",
            trust_anchor="lab-ca-2026",
            metadata={"site": "rack-a4"},
        ),
    }
    updated_registry = {
        "sensor-01": enroll_device(
            "sensor-01",
            key_id="device-root-v1",
            signing_key=SIGNING_KEYS["sensor-01"],
            trust_anchor="lab-ca-2026",
            status="revoked",
            metadata={"site": "rack-a3", "reason": "suspected cloning"},
        ),
        "sensor-03": enroll_device(
            "sensor-03",
            key_id="device-root-v3",
            signing_key="lab-secret-03",
            trust_anchor="lab-ca-2026",
            metadata={"site": "rack-b1"},
        ),
    }
    delta = export_enrollment_delta(
        base_registry,
        updated_registry,
        delta_signing_key="delta-root-secret",
        delta_key_id="delta-root-v1",
        generated_at="2026-03-12T21:00:00Z",
        metadata={"lab": "sperix", "reason": "revocation-sync"},
    )

    assert verify_enrollment_delta(delta, delta_signing_key="delta-root-secret") is True

    applied_registry = apply_enrollment_delta(
        base_registry,
        delta,
        delta_signing_key="delta-root-secret",
    )

    assert sorted(applied_registry) == ["sensor-01", "sensor-03"]
    assert applied_registry["sensor-01"].status == "revoked"
    assert applied_registry["sensor-01"].metadata["reason"] == "suspected cloning"
    assert applied_registry["sensor-03"].trust_anchor == "lab-ca-2026"
    assert applied_registry["sensor-03"].metadata["site"] == "rack-b1"


def test_enrollment_delta_detects_tampering() -> None:
    updated_registry = {
        "sensor-01": enroll_device(
            "sensor-01",
            key_id="device-root-v1",
            signing_key=SIGNING_KEYS["sensor-01"],
            trust_anchor="lab-ca-2026",
            status="revoked",
        )
    }
    delta = export_enrollment_delta(
        DEVICE_REGISTRY,
        updated_registry,
        delta_signing_key="delta-root-secret",
        delta_key_id="delta-root-v1",
        generated_at="2026-03-12T21:00:00Z",
    )
    delta["changes"][0]["device"]["trust_anchor"] = "evil-ca"

    assert (
        verify_enrollment_delta(delta, delta_signing_key="delta-root-secret") is False
    )
    with pytest.raises(
        ValueError, match="stored delta hash|signature verification failed"
    ):
        apply_enrollment_delta(
            DEVICE_REGISTRY,
            delta,
            delta_signing_key="delta-root-secret",
        )


def test_enrollment_delta_rejects_base_registry_mismatch() -> None:
    updated_registry = {
        "sensor-01": enroll_device(
            "sensor-01",
            key_id="device-root-v1",
            signing_key=SIGNING_KEYS["sensor-01"],
            trust_anchor="lab-ca-2026",
            status="revoked",
        )
    }
    delta = export_enrollment_delta(
        DEVICE_REGISTRY,
        updated_registry,
        delta_signing_key="delta-root-secret",
        delta_key_id="delta-root-v1",
    )
    wrong_base_registry = {
        "sensor-99": enroll_device(
            "sensor-99",
            key_id="device-root-v9",
            signing_key="lab-secret-99",
            trust_anchor="lab-ca-2026",
        )
    }

    with pytest.raises(ValueError, match="base registry hash"):
        apply_enrollment_delta(
            wrong_base_registry,
            delta,
            delta_signing_key="delta-root-secret",
        )


def test_enrollment_delta_chain_applies_ordered_lineage() -> None:
    first_registry = {
        "sensor-01": enroll_device(
            "sensor-01",
            key_id="device-root-v1",
            signing_key=SIGNING_KEYS["sensor-01"],
            trust_anchor="lab-ca-2026",
            status="revoked",
            metadata={"reason": "suspected cloning"},
        )
    }
    delta_one = export_enrollment_delta(
        DEVICE_REGISTRY,
        first_registry,
        delta_signing_key="delta-root-secret",
        delta_key_id="delta-root-v1",
        generated_at="2026-03-12T21:00:00Z",
        sequence_number=1,
    )
    second_registry = {
        **first_registry,
        "sensor-02": enroll_device(
            "sensor-02",
            key_id="device-root-v2",
            signing_key="lab-secret-02",
            trust_anchor="lab-ca-2026",
            metadata={"site": "rack-b1"},
        ),
    }
    delta_two = export_enrollment_delta(
        first_registry,
        second_registry,
        delta_signing_key="delta-root-secret",
        delta_key_id="delta-root-v1",
        generated_at="2026-03-12T21:05:00Z",
        sequence_number=2,
        previous_delta_hash=enrollment_delta_hash(delta_one),
    )

    applied_registry = apply_enrollment_delta_chain(
        DEVICE_REGISTRY,
        [delta_one, delta_two],
        delta_signing_key="delta-root-secret",
    )

    assert sorted(applied_registry) == ["sensor-01", "sensor-02"]
    assert applied_registry["sensor-01"].status == "revoked"
    assert applied_registry["sensor-02"].metadata["site"] == "rack-b1"
    assert delta_two["previous_delta_hash"] == enrollment_delta_hash(delta_one)
    assert delta_two["delta_hash"] == enrollment_delta_hash(delta_two)


def test_enrollment_delta_rejects_unexpected_previous_hash() -> None:
    updated_registry = {
        "sensor-01": enroll_device(
            "sensor-01",
            key_id="device-root-v1",
            signing_key=SIGNING_KEYS["sensor-01"],
            trust_anchor="lab-ca-2026",
            status="revoked",
        )
    }
    delta = export_enrollment_delta(
        DEVICE_REGISTRY,
        updated_registry,
        delta_signing_key="delta-root-secret",
        delta_key_id="delta-root-v1",
        sequence_number=2,
        previous_delta_hash="wrong-previous-delta",
    )

    with pytest.raises(ValueError, match="previous hash"):
        apply_enrollment_delta(
            DEVICE_REGISTRY,
            delta,
            delta_signing_key="delta-root-secret",
            expected_previous_delta_hash="expected-previous-delta",
            expected_sequence_number=2,
        )


def test_enrollment_delta_verification_rejects_tampered_delta_hash() -> None:
    updated_registry = {
        "sensor-01": enroll_device(
            "sensor-01",
            key_id="device-root-v1",
            signing_key=SIGNING_KEYS["sensor-01"],
            trust_anchor="lab-ca-2026",
            status="revoked",
        )
    }
    delta = export_enrollment_delta(
        DEVICE_REGISTRY,
        updated_registry,
        delta_signing_key="delta-root-secret",
        delta_key_id="delta-root-v1",
    )
    delta["delta_hash"] = "0" * 64

    assert (
        verify_enrollment_delta(delta, delta_signing_key="delta-root-secret") is False
    )
    with pytest.raises(ValueError, match="delta hash"):
        apply_enrollment_delta(
            DEVICE_REGISTRY,
            delta,
            delta_signing_key="delta-root-secret",
        )


def test_apply_enrollment_delta_skips_previous_hash_validation_when_no_expectation_is_supplied() -> (
    None
):
    first_registry = {
        "sensor-01": enroll_device(
            "sensor-01",
            key_id="device-root-v1",
            signing_key=SIGNING_KEYS["sensor-01"],
            trust_anchor="lab-ca-2026",
            status="revoked",
        )
    }
    delta_one = export_enrollment_delta(
        DEVICE_REGISTRY,
        first_registry,
        delta_signing_key="delta-root-secret",
        delta_key_id="delta-root-v1",
        sequence_number=1,
    )
    second_registry = {
        **first_registry,
        "sensor-02": enroll_device(
            "sensor-02",
            key_id="device-root-v2",
            signing_key="lab-secret-02",
            trust_anchor="lab-ca-2026",
            metadata={"site": "rack-b1"},
        ),
    }
    delta_two = export_enrollment_delta(
        first_registry,
        second_registry,
        delta_signing_key="delta-root-secret",
        delta_key_id="delta-root-v1",
        sequence_number=2,
        previous_delta_hash=enrollment_delta_hash(delta_one),
    )

    applied_registry = apply_enrollment_delta(
        first_registry,
        delta_two,
        delta_signing_key="delta-root-secret",
        expected_sequence_number=2,
    )

    assert sorted(applied_registry) == ["sensor-01", "sensor-02"]
    assert applied_registry["sensor-02"].metadata["site"] == "rack-b1"


def test_enrollment_delta_chain_rejects_sequence_gaps() -> None:
    updated_registry = {
        "sensor-01": enroll_device(
            "sensor-01",
            key_id="device-root-v1",
            signing_key=SIGNING_KEYS["sensor-01"],
            trust_anchor="lab-ca-2026",
            status="revoked",
        )
    }
    delta = export_enrollment_delta(
        DEVICE_REGISTRY,
        updated_registry,
        delta_signing_key="delta-root-secret",
        delta_key_id="delta-root-v1",
        sequence_number=3,
    )

    with pytest.raises(ValueError, match="sequence number"):
        apply_enrollment_delta_chain(
            DEVICE_REGISTRY,
            [delta],
            delta_signing_key="delta-root-secret",
        )


def test_chain_verification_rejects_unknown_device_when_registry_required() -> None:
    record = build_record(
        "sensor-99",
        "2026-03-12T19:00:00Z",
        {"temperature": 24.2},
        signing_key="lab-secret-99",
        key_id="device-root-v9",
    )

    assert (
        verify_chain(
            [record],
            require_signatures=True,
            device_registry=DEVICE_REGISTRY,
            require_registered_devices=True,
        )
        is False
    )


def test_chain_verification_rejects_key_rotation_mismatch() -> None:
    record = build_record(
        "sensor-01",
        "2026-03-12T19:00:00Z",
        {"temperature": 24.2},
        signing_key=DEVICE_REGISTRY["sensor-01"].signing_key,
        key_id="device-root-v2",
    )

    assert (
        verify_chain(
            [record],
            device_registry=DEVICE_REGISTRY,
            require_signatures=True,
            require_registered_devices=True,
        )
        is False
    )


def test_chain_verification_rejects_revoked_device() -> None:
    revoked_registry = {
        "sensor-01": enroll_device(
            "sensor-01",
            key_id="device-root-v1",
            signing_key=SIGNING_KEYS["sensor-01"],
            trust_anchor="lab-ca-2026",
            status="revoked",
        )
    }
    record = build_record(
        "sensor-01",
        "2026-03-12T19:00:00Z",
        {"temperature": 24.2},
        signing_key=SIGNING_KEYS["sensor-01"],
        key_id="device-root-v1",
    )

    assert (
        verify_chain(
            [record],
            device_registry=revoked_registry,
            require_signatures=True,
            require_registered_devices=True,
        )
        is False
    )


def test_chain_verification_rejects_untrusted_anchor() -> None:
    record = build_record(
        "sensor-01",
        "2026-03-12T19:00:00Z",
        {"temperature": 24.2},
        signing_key=DEVICE_REGISTRY["sensor-01"].signing_key,
        key_id=DEVICE_REGISTRY["sensor-01"].key_id,
    )

    assert (
        verify_chain(
            [record],
            device_registry=DEVICE_REGISTRY,
            require_signatures=True,
            require_registered_devices=True,
            trusted_anchors={"other-ca"},
        )
        is False
    )


def test_chain_verification_report_explains_registry_failure() -> None:
    record = build_record(
        "sensor-99",
        "2026-03-12T19:00:00Z",
        {"temperature": 24.2},
        signing_key="lab-secret-99",
        key_id="device-root-v9",
    )

    report = verify_chain_report(
        [record],
        require_signatures=True,
        device_registry=DEVICE_REGISTRY,
        require_registered_devices=True,
    )

    assert report.ok is False
    assert report.verified_records == 0
    assert report.issues[0].code == "unknown_device"
    assert "device registry" in report.issues[0].message.lower()


def test_chain_verification_report_explains_broken_linkage() -> None:
    first = build_record(
        "sensor-01",
        "2026-03-12T19:00:00Z",
        {"temperature": 24.2},
        signing_key=SIGNING_KEYS["sensor-01"],
        key_id="device-root-v1",
    )
    second = build_record(
        "sensor-01",
        "2026-03-12T19:01:00Z",
        {"temperature": 24.4},
        prev_record_hash="wrong-hash",
        signing_key=SIGNING_KEYS["sensor-01"],
        key_id="device-root-v1",
    )

    report = verify_chain_report(
        [first, second],
        signing_keys=SIGNING_KEYS,
        require_signatures=True,
    )

    assert report.ok is False
    assert report.verified_records == 1
    assert report.issues[0].code == "broken_linkage"
    assert report.issues[0].details["expected_prev_record_hash"] == first.record_hash
    assert report.issues[0].details["observed_prev_record_hash"] == "wrong-hash"


def test_chain_verification_report_succeeds_with_verified_record_count() -> None:
    first = build_record(
        "sensor-01",
        "2026-03-12T19:00:00Z",
        {"temperature": 24.2},
        signing_key=DEVICE_REGISTRY["sensor-01"].signing_key,
        key_id=DEVICE_REGISTRY["sensor-01"].key_id,
    )
    second = build_record(
        "sensor-01",
        "2026-03-12T19:01:00Z",
        {"temperature": 24.4},
        prev_record_hash=first.record_hash,
        signing_key=DEVICE_REGISTRY["sensor-01"].signing_key,
        key_id=DEVICE_REGISTRY["sensor-01"].key_id,
    )

    report = verify_chain_report(
        [first, second],
        device_registry=DEVICE_REGISTRY,
        require_signatures=True,
        require_registered_devices=True,
        trusted_anchors={"lab-ca-2026"},
    )

    assert report.ok is True
    assert report.verified_records == 2
    assert report.issues == ()
    assert report.to_dict() == {"ok": True, "verified_records": 2, "issues": []}


def test_export_verification_fixture_round_trip_replays_expected_report() -> None:
    first = build_record(
        "sensor-01",
        "2026-03-12T19:00:00Z",
        {"temperature": 24.2},
        signing_key=DEVICE_REGISTRY["sensor-01"].signing_key,
        key_id=DEVICE_REGISTRY["sensor-01"].key_id,
    )
    second = build_record(
        "sensor-01",
        "2026-03-12T19:00:30Z",
        {"temperature": 24.4},
        prev_record_hash=first.record_hash,
        signing_key=DEVICE_REGISTRY["sensor-01"].signing_key,
        key_id=DEVICE_REGISTRY["sensor-01"].key_id,
    )

    fixture = export_verification_fixture(
        [first, second],
        device_registry=DEVICE_REGISTRY,
        fixture_id="fresh-chain-fixture",
        generated_at="2026-03-12T19:02:00Z",
        require_signatures=True,
        require_registered_devices=True,
        trusted_anchors={"lab-ca-2026"},
        require_monotonic_timestamps=True,
        reference_time="2026-03-12T19:01:00Z",
        max_record_age_seconds=120,
        max_future_skew_seconds=5,
        metadata={"scenario": "fresh-chain"},
    )

    replay = replay_verification_fixture(fixture)

    assert fixture["schema"] == "iot-verification-fixture/v1"
    assert fixture["fixture_id"] == "fresh-chain-fixture"
    assert fixture["metadata"] == {"scenario": "fresh-chain"}
    assert fixture["transport_profile"] == {}
    assert replay["ok"] is True
    assert replay["matches_expected_report"] is True
    assert replay["report"] == fixture["expected_report"]
    assert replay["verification_policy"]["trusted_anchors"] == ["lab-ca-2026"]


def test_replay_verification_fixture_surfaces_expected_report_drift() -> None:
    record = build_record(
        "sensor-01",
        "2026-03-12T19:10:00Z",
        {"temperature": 24.2},
        signing_key=DEVICE_REGISTRY["sensor-01"].signing_key,
        key_id=DEVICE_REGISTRY["sensor-01"].key_id,
    )

    fixture = export_verification_fixture(
        [record],
        device_registry=DEVICE_REGISTRY,
        fixture_id="stale-record-fixture",
        generated_at="2026-03-12T19:11:00Z",
        require_signatures=True,
        require_registered_devices=True,
        reference_time="2026-03-12T19:11:00Z",
        max_record_age_seconds=120,
    )
    fixture["expected_report"] = {"ok": False, "verified_records": 0, "issues": []}

    replay = replay_verification_fixture(fixture)

    assert replay["ok"] is True
    assert replay["matches_expected_report"] is False
    assert replay["report"] != fixture["expected_report"]
    assert replay["expected_report"] == fixture["expected_report"]


def test_replay_verification_fixture_ok_tracks_actual_report_status() -> None:
    record = build_record(
        "sensor-01",
        "2026-03-12T19:00:00Z",
        {"temperature": 24.2},
        signing_key=DEVICE_REGISTRY["sensor-01"].signing_key,
        key_id=DEVICE_REGISTRY["sensor-01"].key_id,
    )

    fixture = export_verification_fixture(
        [record],
        device_registry=DEVICE_REGISTRY,
        fixture_id="stale-record-non-ok-fixture",
        generated_at="2026-03-12T19:11:00Z",
        require_signatures=True,
        require_registered_devices=True,
        reference_time="2026-03-12T19:11:00Z",
        max_record_age_seconds=120,
    )

    replay = replay_verification_fixture(fixture)

    assert replay["ok"] is False
    assert replay["matches_expected_report"] is True
    assert replay["report"]["ok"] is False
    assert replay["report"]["issues"][0]["code"] == "stale_timestamp"


def test_checked_in_asymmetric_enrollment_fixture_replays_expected_report() -> None:
    fixture_path = (
        Path(__file__).resolve().parents[1]
        / "results"
        / "asymmetric-enrollment-fixture.json"
    )
    fixture = json.loads(fixture_path.read_text())

    replay = replay_verification_fixture(fixture)

    assert fixture["fixture_id"] == "lab-asymmetric-enrollment-window"
    assert replay["ok"] is False
    assert replay["matches_expected_report"] is True
    assert replay["report"] == fixture["expected_report"]
    assert replay["report"]["verified_records"] == 2
    assert replay["report"]["issues"][0]["code"] == "device_enrollment_not_yet_valid"
    assert replay["report"]["issues"][0]["device_id"] == "sensor-11"


def test_checked_in_deep_fragmented_fixture_replays_expected_report() -> None:
    fixture_path = (
        Path(__file__).resolve().parents[1] / "results" / "deep-fragmented-fixture.json"
    )
    fixture = json.loads(fixture_path.read_text())

    replay = replay_verification_fixture(fixture)

    assert fixture["fixture_id"] == "lab-deep-fragmented-ok-chain"
    assert replay["ok"] is True
    assert replay["matches_expected_report"] is True
    assert replay["report"] == fixture["expected_report"]
    assert replay["report"]["verified_records"] == 5
    assert replay["report"]["issues"] == []


def test_checked_in_non_monotonic_fixture_replays_expected_report() -> None:
    fixture_path = (
        Path(__file__).resolve().parents[1] / "results" / "non-monotonic-fixture.json"
    )
    fixture = json.loads(fixture_path.read_text())

    replay = replay_verification_fixture(fixture)

    assert fixture["fixture_id"] == "lab-non-monotonic-tail"
    assert replay["ok"] is False
    assert replay["matches_expected_report"] is True
    assert replay["report"] == fixture["expected_report"]
    assert replay["report"]["verified_records"] == 2
    assert replay["report"]["issues"][0]["code"] == "non_monotonic_timestamp"
    assert replay["report"]["issues"][0]["record_index"] == 2
    assert (
        replay["report"]["issues"][0]["details"]["previous_timestamp"]
        == "2026-03-12T19:05:20Z"
    )


def test_checked_in_missing_signature_fixture_replays_expected_report() -> None:
    fixture_path = (
        Path(__file__).resolve().parents[1]
        / "results"
        / "missing-signature-fixture.json"
    )
    fixture = json.loads(fixture_path.read_text())

    replay = replay_verification_fixture(fixture)

    assert fixture["fixture_id"] == "lab-missing-signature-rejected"
    assert replay["ok"] is False
    assert replay["matches_expected_report"] is True
    assert replay["report"] == fixture["expected_report"]
    assert replay["report"]["verified_records"] == 0
    assert replay["report"]["issues"][0]["code"] == "missing_signature"
    assert replay["report"]["issues"][0]["record_index"] == 0
    assert replay["report"]["issues"][0]["device_id"] == "sensor-01"
    assert replay["report"]["issues"][0]["details"] == {}


def test_checked_in_untrusted_anchor_fixture_replays_expected_report() -> None:
    fixture_path = (
        Path(__file__).resolve().parents[1]
        / "results"
        / "untrusted-anchor-fixture.json"
    )
    fixture = json.loads(fixture_path.read_text())

    replay = replay_verification_fixture(fixture)

    assert fixture["fixture_id"] == "lab-untrusted-anchor-rejected"
    assert replay["ok"] is False
    assert replay["matches_expected_report"] is True
    assert replay["report"] == fixture["expected_report"]
    assert replay["report"]["verified_records"] == 0
    assert replay["report"]["issues"][0]["code"] == "untrusted_anchor"
    assert replay["report"]["issues"][0]["details"]["trust_anchor"] == "lab-ca-2027"
