from __future__ import annotations

import json

from .integrity import build_record, enroll_device, verify_chain, verify_chain_report


DEVICE_REGISTRY = {
    "sensor-01": enroll_device(
        "sensor-01",
        key_id="device-root-v1",
        signing_key="lab-secret-01",
        trust_anchor="lab-ca-2026",
        metadata={"site": "rack-a3", "firmware": "1.0.0"},
    )
}


def main() -> None:
    enrollment = DEVICE_REGISTRY["sensor-01"]
    first = build_record(
        device_id="sensor-01",
        timestamp="2026-03-12T19:00:00Z",
        payload={"temperature": 24.2, "humidity": 48},
        signing_key=enrollment.signing_key,
        key_id=enrollment.key_id,
    )
    second = build_record(
        device_id="sensor-01",
        timestamp="2026-03-12T19:01:00Z",
        payload={"temperature": 24.4, "humidity": 47},
        prev_record_hash=first.record_hash,
        signing_key=enrollment.signing_key,
        key_id=enrollment.key_id,
    )
    chain = [first, second]
    report = verify_chain_report(
        chain,
        device_registry=DEVICE_REGISTRY,
        require_signatures=True,
        require_registered_devices=True,
        trusted_anchors={"lab-ca-2026"},
    )

    print(json.dumps({"device_enrollment": enrollment.to_dict()}, sort_keys=True))
    for record in chain:
        print(json.dumps(record.to_dict(), sort_keys=True))
    print(
        f"chain_valid={verify_chain(chain, device_registry=DEVICE_REGISTRY, require_signatures=True, trusted_anchors={'lab-ca-2026'})}"
    )
    print(json.dumps({"verification_report": report.to_dict()}, sort_keys=True))


if __name__ == "__main__":
    main()
