# iot-data-integrity-protocol

Runnable scaffold for the *IoT Data Integrity* paper lane.

## Current implementation
- deterministic record hashing for telemetry payloads
- chained integrity metadata via `prev_record_hash`
- optional HMAC-SHA256 authenticity layer with `key_id` + detached `signature`
- device enrollment records with trust-anchor metadata and activation status
- validation helper for record chains, including signature enforcement plus registry-based checks for active enrollment, key rotation mismatches, and trusted anchors
- demo entrypoint showing signed chained telemetry records backed by a device registry
- pytest coverage for valid chains, signature enforcement, tampering, broken linkage, enrollment mismatch, revoked devices, and trust-anchor gating

## Layout
- `src/iot_data_integrity_protocol/` integrity primitives
- `tests/` chain verification checks

## Quick start
```bash
uv sync --group dev
uv run pytest -q
uv run iot-integrity-demo
```

## Registry-backed usage
```python
from iot_data_integrity_protocol import build_record, enroll_device, verify_chain

registry = {
    "sensor-01": enroll_device(
        "sensor-01",
        key_id="device-root-v1",
        signing_key="lab-secret-01",
        trust_anchor="lab-ca-2026",
        metadata={"site": "rack-a3"},
    )
}

record = build_record(
    "sensor-01",
    "2026-03-12T19:00:00Z",
    {"temperature": 24.2},
    signing_key=registry["sensor-01"].signing_key,
    key_id=registry["sensor-01"].key_id,
)

assert verify_chain(
    [record],
    device_registry=registry,
    require_signatures=True,
    require_registered_devices=True,
    trusted_anchors={"lab-ca-2026"},
)
```

## Next build targets
- transport profiles for constrained devices
- reproducible benchmark and replay fixtures
- enrollment bundle signing / revocation-list distribution
- verifier reports that explain exactly which chain or enrollment check failed
