# iot-data-integrity-protocol

Runnable scaffold for the *IoT Data Integrity* paper lane.

## Current implementation
- deterministic record hashing for telemetry payloads
- chained integrity metadata via `prev_record_hash`
- optional HMAC-SHA256 authenticity layer with `key_id` + detached `signature` field used as a shared-secret authentication tag
- device enrollment records with trust-anchor metadata, activation status, and optional validity windows (`not_before` / `not_after`)
- HMAC-authenticated enrollment-bundle export/load helpers so verifier-side device registries can be distributed as deterministic lab artifacts
- HMAC-authenticated enrollment-delta export/apply helpers so revocation, key rotation, and device add/remove changes can be distributed incrementally instead of resending the full registry each time
- optional enrollment-delta sequence numbers plus previous-delta hashes so lab sync jobs can enforce ordered lineage instead of applying detached updates blindly
- deterministic enrollment-delta lineage artifact generation so the repo can publish one checked-in verifier-side JSON/markdown evidence bundle covering ordered application, swapped-sequence rejection, and detached-previous-hash rejection
- reproducible verification-fixture export/replay helpers so manuscript examples and replay-oriented benchmarks can pin an expected verifier report alongside the exact record chain, transport assumptions, and policy inputs
- validation helper for record chains, including HMAC-tag enforcement via `require_signatures` plus registry-based checks for active enrollment, key-ID mismatches, trusted anchors, enrollment validity windows, and optional timestamp freshness / monotonicity enforcement
- structured verifier reports via `verify_chain_report(...)` so failures explain exactly which record/check failed
- demo entrypoint showing HMAC-authenticated chained telemetry records backed by a device registry
- pytest coverage for valid chains, authenticity enforcement, tampering, broken linkage, enrollment mismatch, revoked devices, trust-anchor gating, and verifier-report output

## Layout
- `src/iot_data_integrity_protocol/` integrity primitives
- `tests/` chain verification checks

## Quick start
```bash
uv sync --group dev
uv run pytest -q
uv run iot-integrity-demo
uv run iot-integrity-enrollment-lineage \
  --output results/enrollment-delta-lineage-security.json \
  --markdown-output results/enrollment-delta-lineage-security.md
uv run iot-integrity-benchmark results/latest-verification-fixture.json --output results/latest-verification-benchmark.json
uv run iot-integrity-manuscript results/latest-corpus-benchmark.json --output-dir results/latest-corpus-figures
```

## Registry-backed usage
```python
from iot_data_integrity_protocol import build_record, enroll_device, verify_chain, verify_chain_report

registry = {
    "sensor-01": enroll_device(
        "sensor-01",
        key_id="device-root-v1",
        signing_key="lab-secret-01",
        trust_anchor="lab-ca-2026",
        not_before="2026-03-12T18:55:00Z",
        not_after="2026-03-12T20:00:00Z",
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

report = verify_chain_report(
    [record],
    device_registry=registry,
    require_signatures=True,
    require_registered_devices=True,
    trusted_anchors={"lab-ca-2026"},
)
assert report.to_dict() == {"ok": True, "verified_records": 1, "issues": []}
```

## Freshness / replay guard options
`verify_chain(...)` and `verify_chain_report(...)` now support optional timestamp policy checks for replay-oriented deployments:
- `require_monotonic_timestamps=True` enforces strictly increasing record timestamps across the chain
- `reference_time=...` + `max_record_age_seconds=...` rejects stale telemetry outside the accepted freshness window
- `reference_time=...` + `max_future_skew_seconds=...` rejects records that are too far ahead of verifier time
- registry enrollments can also pin `not_before` / `not_after` windows so HMAC-authenticated records are rejected if their timestamps fall outside the device credential validity interval

These checks are off by default so existing integrations remain compatible.

## Why the verifier report matters
`verify_chain(...)` remains the boolean gate for constrained integrations, while `verify_chain_report(...)` gives the manuscript/demo lane a reproducible artifact for debugging and audit trails. Each issue includes:
- `code` — machine-friendly failure identifier like `unknown_device` or `broken_linkage`
- `record_index` — which record in the chain failed
- `device_id` — impacted device identity
- `message` + `details` — human-readable explanation and structured fields for logs/UI

## HMAC-authenticated enrollment bundles
> Honest limitation: this scaffold still uses shared-secret HMAC authentication, so exported bundle payloads are lab-side secret-bearing evidence: registry entries include verifier-side enrollment secrets. That is acceptable for a lab artifact, but not a device-facing production PKI design.

```python
from iot_data_integrity_protocol import export_enrollment_bundle, load_enrollment_bundle

bundle = export_enrollment_bundle(
    registry,
    bundle_signing_key="bundle-root-secret",
    bundle_key_id="bundle-root-v1",
)

reloaded_registry = load_enrollment_bundle(bundle, bundle_signing_key="bundle-root-secret")
assert reloaded_registry["sensor-01"].trust_anchor == registry["sensor-01"].trust_anchor
```

The exported bundle is deterministic, HMAC-authenticated, and preserves enrollment status (including revoked devices) plus optional validity windows.

## HMAC-authenticated enrollment deltas
```python
from iot_data_integrity_protocol import apply_enrollment_delta, enrollment_delta_hash, export_enrollment_delta

next_registry = dict(registry)
next_registry["sensor-01"] = enroll_device(
    "sensor-01",
    key_id="device-root-v1",
    signing_key="lab-secret-01",
    trust_anchor="lab-ca-2026",
    status="revoked",
    metadata={"reason": "key compromise"},
)

# `base_registry_hash` binds the delta to the source registry snapshot.
delta = export_enrollment_delta(
    registry,
    next_registry,
    delta_signing_key="delta-root-secret",
    delta_key_id="delta-root-v1",
    sequence_number=1,
)

updated_registry = apply_enrollment_delta(
    registry,
    delta,
    delta_signing_key="delta-root-secret",
    expected_sequence_number=1,
)
assert updated_registry["sensor-01"].status == "revoked"
assert delta["delta_hash"] == enrollment_delta_hash(delta)
```

This incremental path is useful for revocation waves, staged key rotation, and lab sync jobs where resending the entire registry each time would be wasteful. `delta_hash` is a recorded canonical hash, so verification/application now reject deltas whose stored hash no longer matches the payload. Direct single-delta application skips previous-hash validation unless you pass `expected_previous_delta_hash=...`; ordered lineage enforcement still happens automatically in `apply_enrollment_delta_chain(...)`.

## Enrollment-delta lineage artifact

> Honest limitation: this checked-in artifact is verifier-side lab evidence for ordered HMAC-authenticated delta handling under shared secrets. The published JSON/markdown outputs are secret-bearing because the embedded registries and deltas still carry shared HMAC enrollment keys. It is not a production PKI design, and it does not claim a live enrollment service or field deployment.

```bash
uv run iot-integrity-enrollment-lineage \
  --output results/enrollment-delta-lineage-security.json \
  --markdown-output results/enrollment-delta-lineage-security.md
```

The generator writes:
- `results/enrollment-delta-lineage-security.json` — machine-readable HMAC-authenticated delta-lineage evidence with the exact base registry, two ordered deltas, and a detached negative-control delta
- `results/enrollment-delta-lineage-security.md` — concise manuscript-facing note summarizing the ordered two-delta success case, swapped-sequence rejection, detached-previous-hash rejection, and the secret-bearing evidence boundary

The checked-in artifact is deterministic and bounded to three verifier-side cases:
- an ordered two-delta lineage applies successfully
- a swapped delivery order is rejected with a sequence-number error
- a detached `previous_delta_hash` is rejected with a lineage error

## Reproducible verification fixtures
```python
from iot_data_integrity_protocol import export_verification_fixture, replay_verification_fixture

fixture = export_verification_fixture(
    [record],
    fixture_id="freshness-check-01",
    device_registry=registry,
    require_signatures=True,
    require_registered_devices=True,
    reference_time="2026-03-12T19:01:00Z",
    max_record_age_seconds=120,
    transport_profile={
        "name": "mqtt-qos1",
        "max_payload_bytes": 512,
        "estimated_overhead_bytes": 18,
    },
)

replay = replay_verification_fixture(fixture)
assert replay["matches_expected_report"] is True
```

These fixtures are deterministic JSON artifacts meant for manuscript appendices, regression tests, and replay-oriented benchmark inputs. They can also carry declared transport ceilings/overheads so corpus summaries can report whether a record chain fits a constrained link budget. Honest limitation: they currently preserve verifier-side signing material when you include `signing_keys` or registry entries with shared HMAC secrets, so they are lab artifacts rather than production-safe evidence bundles.

## Benchmark corpus summaries
When you have more than one fixture, the corpus runner emits both machine-readable JSON and a markdown table that can drop directly into paper notes:

```bash
uv run iot-integrity-benchmark-corpus \
  results/latest-verification-fixture.json \
  results/replay-window-fixture.json \
  results/future-skew-fixture.json \
  results/enrollment-expired-fixture.json \
  results/asymmetric-enrollment-fixture.json \
  results/deep-fragmented-fixture.json \
  results/non-monotonic-fixture.json \
  results/untrusted-anchor-fixture.json \
  results/key-id-mismatch-fixture.json \
  results/missing-signature-fixture.json \
  --iterations 250 \
  --warmup-iterations 20 \
  --output results/latest-corpus-benchmark.json \
  --markdown-output results/latest-corpus-benchmark.md
```

This is useful for showing how different verifier policies, record-chain shapes, or declared transport envelopes affect replay latency without manually stitching together per-fixture runs. The current checked-in corpus now spans ten deterministic fixtures: two verifier-ok paths (the original baseline plus the five-record fragmented success case) alongside explicit stale-timestamp, future-timestamp, key-ID-mismatch, missing-signature, enrollment-expiry, asymmetric-enrollment not-yet-valid, non-monotonic timestamp regression, and untrusted-anchor rejection cases. The `lab-deep-fragmented-ok-chain` fixture still pushes corpus depth to five records while intentionally overrunning a 180-byte BLE-mesh payload ceiling, so the manuscript can show that verification can still succeed even when transport fragmentation pressure is severe; the evidence is still simulator-grade and says nothing about actual radio reliability. The `lab-untrusted-anchor-rejected` fixture adds the first negative trusted-anchor outcome to the checked-in corpus, exercising anchor gating with a single-record NB-IoT profile that still fits its declared payload ceiling. The `lab-key-id-mismatch-rejected` fixture adds a single-record `coap-udp-uplink` negative control for an enrolled key-ID mismatch while still fitting its declared payload budget. The new `lab-missing-signature-rejected` fixture adds an unsigned-record authenticity failure under a single-record `ble-gatt-uplink` profile, making the corpus carry an explicit missing-HMAC negative control instead of inferring signature enforcement only from policy metadata. The new `lab-non-monotonic-tail` fixture adds the first checked-in monotonicity failure, exercising a late-chain timestamp regression on a three-record private-5G replay that still fits its declared payload ceiling. The asymmetric fixture still carries a three-device registry (including an unused revoked spare and a future-activation enrollment window), replays a three-record chain with partial verification success (`verified_records=2`), and keeps the corpus honest about how little mixed-status enrollment evidence exists today: exactly one mixed-status fixture. The corpus summary now also reports verifier-ok coverage, expected-report match rates, observed issue codes, issue coverage (`fixtures with issues`, `issue codes/fixture`, and per-code fixture counts), and enrollment coverage (`devices/fixture`, `windowed fixtures`, `mixed-status fixtures`, `unused registry entries`, and aggregate status totals) alongside per-fixture record depth, fragmentation pressure (`max frags/record`), and explicit payload overrun evidence (`records over budget`, `max payload excess bytes`, and `total payload excess bytes`) so constrained-link failures are visible as positive over-budget counts and cumulative pressure, not only as a negative margin.

## Manuscript-ready figure pack
`iot-integrity-manuscript` converts a corpus benchmark JSON artifact into deterministic SVGs plus figure notes:

```bash
uv run iot-integrity-manuscript \
  results/latest-corpus-benchmark.json \
  --output-dir results/latest-corpus-figures
```

The current figure pack writes:
- `corpus-shape-by-fixture.svg` — per-fixture record depth with annotated estimated wire bytes so the manuscript can show how shallow or diverse the corpus actually is
- `latency-by-fixture.svg` — mean and p95 replay latency bars for each fixture
- `throughput-by-fixture.svg` — throughput bars with expected-report agreement markers
- `transport-budget-by-fixture.svg` — maximum per-record payload utilization against each declared transport ceiling, with per-fixture margin/excess labels for explicit over-budget cases
- `verification-outcomes-by-fixture.svg` — verifier-ok vs expected-report match rates, with per-fixture issue-code labels from the last replay report
- `policy-coverage-by-fixture.svg` — verifier-policy heatmap showing which fixtures actually exercise HMAC-tag checks, registry checks, anchors, monotonicity, freshness, and future-skew guards
- `control-issue-coverage.svg` — fixture-level control/issue co-coverage matrix showing where active verifier controls overlap with observed negative issue codes; honest limitation: this is coverage evidence, not causal attribution
- `enrollment-coverage-by-fixture.svg` — per-fixture used devices vs unused registry entries vs validity-windowed enrollments, so asymmetric enrollment evidence is visible instead of implied by registry size alone
- `figure-notes.md` — honest manuscript notes on corpus size, declared transport envelopes, verifier-policy coverage, control/issue co-coverage limits, explicit over-budget pressure, verifier outcome coverage, simulator-only evidence depth, and remaining gaps

Honest limitation: these visuals summarize deterministic replay fixtures, not hardware-in-the-loop or field telemetry evidence.

## Next build targets
- transport profiles for constrained devices
- asymmetric / PKI-backed enrollment distribution so verifier artifacts do not need to carry shared HMAC secrets
- broader corpus diversity (longer chains, transport variants, and hardware-timed validation) to strengthen manuscript claims beyond simulator-grade replay data
