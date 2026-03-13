# iot-data-integrity-protocol

Runnable scaffold for the *IoT Data Integrity* paper lane.

## Current implementation
- deterministic record hashing for telemetry payloads
- chained integrity metadata via `prev_record_hash`
- validation helper for record chains
- demo entrypoint showing chained telemetry records
- pytest coverage for valid chains, tampering, and broken linkage

## Layout
- `src/iot_data_integrity_protocol/` integrity primitives
- `tests/` chain verification checks

## Quick start
```bash
uv sync --group dev
uv run pytest -q
uv run iot-integrity-demo
```

## Next build targets
- detached signatures / keyed authenticity layers
- device enrollment and trust-anchor metadata
- transport profiles for constrained devices
- reproducible benchmark and replay fixtures
