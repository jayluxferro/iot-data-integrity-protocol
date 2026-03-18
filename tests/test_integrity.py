from __future__ import annotations

from iot_data_integrity_protocol import build_record, enroll_device, verify_chain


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
