from __future__ import annotations

from iot_data_integrity_protocol import build_record, verify_chain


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
