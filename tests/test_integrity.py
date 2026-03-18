from __future__ import annotations

import pytest

from iot_data_integrity_protocol import (
    build_record,
    enroll_device,
    export_enrollment_bundle,
    load_enrollment_bundle,
    verify_chain,
    verify_chain_report,
    verify_enrollment_bundle,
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

    assert verify_chain(
        [first, second],
        device_registry=DEVICE_REGISTRY,
        require_signatures=True,
        require_registered_devices=True,
        require_monotonic_timestamps=True,
        reference_time="2026-03-12T19:01:00Z",
        max_record_age_seconds=120,
        max_future_skew_seconds=5,
    ) is True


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
    assert verify_chain([first, second], signing_keys=SIGNING_KEYS, require_signatures=True) is True


def test_chain_verification_rejects_signed_record_tampering() -> None:
    record = build_record(
        "sensor-01",
        "2026-03-12T19:00:00Z",
        {"temperature": 24.2},
        signing_key=SIGNING_KEYS["sensor-01"],
    )
    record.payload["temperature"] = 99.9
    assert verify_chain([record], signing_keys=SIGNING_KEYS, require_signatures=True) is False


def test_chain_verification_rejects_missing_signature_when_required() -> None:
    record = build_record("sensor-01", "2026-03-12T19:00:00Z", {"temperature": 24.2})
    assert verify_chain([record], signing_keys=SIGNING_KEYS, require_signatures=True) is False


def test_chain_verification_accepts_registry_backed_enrollment() -> None:
    record = build_record(
        "sensor-01",
        "2026-03-12T19:00:00Z",
        {"temperature": 24.2},
        signing_key=DEVICE_REGISTRY["sensor-01"].signing_key,
        key_id=DEVICE_REGISTRY["sensor-01"].key_id,
    )

    assert verify_chain(
        [record],
        device_registry=DEVICE_REGISTRY,
        require_signatures=True,
        require_registered_devices=True,
        trusted_anchors={"lab-ca-2026"},
    ) is True


def test_enrollment_bundle_round_trip_preserves_registry_state() -> None:
    bundle = export_enrollment_bundle(
        DEVICE_REGISTRY,
        bundle_signing_key="bundle-root-secret",
        bundle_key_id="bundle-root-v1",
        generated_at="2026-03-12T20:00:00Z",
        metadata={"lab": "sperix"},
    )

    assert verify_enrollment_bundle(bundle, bundle_signing_key="bundle-root-secret") is True

    reloaded_registry = load_enrollment_bundle(bundle, bundle_signing_key="bundle-root-secret")

    assert reloaded_registry["sensor-01"].to_dict() == DEVICE_REGISTRY["sensor-01"].to_dict()
    assert reloaded_registry["sensor-01"].signing_key == DEVICE_REGISTRY["sensor-01"].signing_key


def test_enrollment_bundle_detects_tampering() -> None:
    bundle = export_enrollment_bundle(
        DEVICE_REGISTRY,
        bundle_signing_key="bundle-root-secret",
        bundle_key_id="bundle-root-v1",
        generated_at="2026-03-12T20:00:00Z",
    )
    bundle["devices"][0]["trust_anchor"] = "evil-ca"

    assert verify_enrollment_bundle(bundle, bundle_signing_key="bundle-root-secret") is False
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

    reloaded_registry = load_enrollment_bundle(bundle, bundle_signing_key="bundle-root-secret")

    assert reloaded_registry["sensor-01"].status == "revoked"
    assert reloaded_registry["sensor-01"].metadata["reason"] == "compromised"


def test_chain_verification_rejects_unknown_device_when_registry_required() -> None:
    record = build_record(
        "sensor-99",
        "2026-03-12T19:00:00Z",
        {"temperature": 24.2},
        signing_key="lab-secret-99",
        key_id="device-root-v9",
    )

    assert verify_chain(
        [record],
        require_signatures=True,
        device_registry=DEVICE_REGISTRY,
        require_registered_devices=True,
    ) is False


def test_chain_verification_rejects_key_rotation_mismatch() -> None:
    record = build_record(
        "sensor-01",
        "2026-03-12T19:00:00Z",
        {"temperature": 24.2},
        signing_key=DEVICE_REGISTRY["sensor-01"].signing_key,
        key_id="device-root-v2",
    )

    assert verify_chain(
        [record],
        device_registry=DEVICE_REGISTRY,
        require_signatures=True,
        require_registered_devices=True,
    ) is False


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

    assert verify_chain(
        [record],
        device_registry=revoked_registry,
        require_signatures=True,
        require_registered_devices=True,
    ) is False


def test_chain_verification_rejects_untrusted_anchor() -> None:
    record = build_record(
        "sensor-01",
        "2026-03-12T19:00:00Z",
        {"temperature": 24.2},
        signing_key=DEVICE_REGISTRY["sensor-01"].signing_key,
        key_id=DEVICE_REGISTRY["sensor-01"].key_id,
    )

    assert verify_chain(
        [record],
        device_registry=DEVICE_REGISTRY,
        require_signatures=True,
        require_registered_devices=True,
        trusted_anchors={"other-ca"},
    ) is False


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
