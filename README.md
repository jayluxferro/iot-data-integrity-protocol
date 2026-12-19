# IoT Data Integrity Protocol (Layer 2 PQC over Levis v2)

Post-quantum crypto-agile data integrity, amortized chain-tip checkpointing, and secret-free public-key enrollment governance layered cleanly atop the converged **Levis v2** content-centric peer-to-peer IoT protocol.

Companion Layer 1 Levis v2 repositories:
- Python reference: [jayluxferro/p2p-icn-protocol](https://github.com/jayluxferro/p2p-icn-protocol)
- Go v2 implementation: [jayluxferro/levis](https://github.com/jayluxferro/levis)
- TypeScript/Node client: [jayluxferro/levis-ts-client](https://github.com/jayluxferro/levis-ts-client)

---

## Architecture Overview

This protocol separates Layer 1 content-centric transport from Layer 2 end-to-end integrity and enrollment governance without modifying Levis v2's frozen 39-byte binary wire header:

| Layer | Component | Responsibilities |
|---|---|---|
| **Layer 2 (This Repo)** | **IoT Data Integrity & Enrollment Plane** | Deterministic SHA-256 record chaining (`record_hash`, `prev_record_hash`), crypto-agile signing (`hmac-sha256`, `ed25519`, `ml-dsa-44/65/87`, domain-separated hybrid `ed25519+ml-dsa-44`, `slh-dsa-sha2-128s`), amortized chain-tip PQC checkpointing ($K \ge 1$), secret-free public-key enrollment bundles (`v2`) with monotonic `bundle_epoch`/expiry, ordered delta lineage (`previous_delta_hash`), and structured fail-closed verification (`verify_chain_report`). |
| **Layer 1 (Levis v2)** | **Content-Centric P2P Transport** | 28-byte BLAKE2b-224 content addressing, 39-byte binary header with RFC 1071 checksum, strict $\le 1{,}200$ B MTU fragmentation, 33-byte-overhead `BinarySecureChannel` (ChaCha20-Poly1305 AEAD + 64-bit RFC 6479 sliding replay window + pinned peer salt), `PoolGateway` FIB & bounded LRU Content Store (CS), and 18-rule `FlowState` tracking. |

### Why Amortized Chain-Tip PQC Checkpointing?
Naive per-record NIST FIPS 204 ML-DSA-44 signatures (2,420 raw bytes; 3,228 bytes Base64) trigger a severe **PQC Fragmentation Cliff** over constrained IoT MTUs—expanding a single telemetry record from 1 to 4 Levis fragments at 1,200 B MTU and to 43 fragments at 128 B MTU. Chaining consecutive records with quantum-resistant SHA-256 (`prev_record_hash`) and attaching a PQC signature every $K$ records (and obligatorily on the chain tail) reduces 50-record ML-DSA-44 fragments by **80.4%** (158 to 31) and wire bytes per record by **80.5%** (3,769.6 to 736.6 B) at $K=10$, while preserving full end-to-end post-quantum unforgeability and structured tamper/truncation detection.

---

## Cryptographic Profiles & Security Hardening

All signed payloads serialize under a deterministic ASCII + integer/fixed-point canonical UTF-8 JSON profile (`sort_keys=True, separators=(",", ":"), allow_nan=False`, with HTML escaping disabled in Go; full RFC 8785 JCS normalization is required if signing arbitrary non-ASCII strings or IEEE-754 floats).

| `signature_alg` | Standard | Raw Sig (B) | SPKI Pub (B) | Publicly Verifiable | Post-Quantum | Recommended Role |
|---|---|---:|---:|---|---|---|
| `hmac-sha256` | RFC 2104 | 32 | N/A | No | Yes (128-bit preimage) | Legacy `v1` / symmetric baseline |
| `ed25519` | RFC 8032 | 64 | 44 | Yes | No | Classical asymmetric baseline |
| `ml-dsa-44` | NIST FIPS 204 (Cat. 2) | 2,420 | 1,334 | Yes | Yes | Active telemetry signing ($K$-checkpointed) |
| `ml-dsa-65` | NIST FIPS 204 (Cat. 3) | 3,309 | 1,974 | Yes | Yes | Long-lived CA / enrollment root |
| `ml-dsa-87` | NIST FIPS 204 (Cat. 5) | 4,627 | 2,614 | Yes | Yes | High-assurance offline CA root |
| `ed25519+ml-dsa-44` | Composite Hybrid | 2,484 | 1,378 (44 + 1,334) | Yes | Yes | Transition hedge (classical + PQC) |
| `slh-dsa-sha2-128s` | NIST FIPS 205 | 7,856 | 50 | Yes | Yes | Conservative hash-based reference |

### Fail-Closed Security Invariants
- **Key-confusion prevention:** Strict separation between asymmetric `public_key`/`private_key` and symmetric `signing_key` across signing (`finalize`) and verification blocks RS256→HS256 forgeries on records, enrollment bundles, and deltas.
- **Exact ASN.1 SPKI validation:** Public keys are checked against exact algorithm OIDs and byte lengths at both enrollment and verification (`EVP_PKEY_is_a` in Python/OpenSSL 3.5+, `keyObj.asymmetricKeyType` in Node.js 24, exact RFC 8410 / FIPS 204 DER prefixes in pure-Go `cloudflare/circl`), and nested `v2` schemas reject injected `signing_key` or unknown keys.
- **Domain-separated hybrid combiner:** `ed25519+ml-dsa-44` signs `"iot-integrity-hybrid-v2|ed25519+ml-dsa-44|" || SHA-256(pk_canon) || SHA-256(msg)` with strict canonical key-set enforcement, defending against cross-protocol stripping and key-substitution (DSKS/CEO) attacks.
- **Chain structural guards:** Rejects empty chains (`empty_chain`), intra-window unanchored tails (`unanchored_chain_tail`), checkpoint interval violations (`checkpoint_gap_exceeded`), cross-device checkpoint hijacking (`cross_device_checkpoint_attribution`), device substitution (`unexpected_device_id`), optional signed cross-batch replay (`batch_id_mismatch`), algorithm downgrades (`disallowed_signature_algorithm`), and cross-batch drops (`expected_prev_record_hash`).
- **Strict-MTU AEAD framing & DoS isolation:** Under `HOP_SECURITY_AEAD`, inner Levis fragments cap at `MTU - 33` (1,167 B) so every wire frame stays $\le 1{,}200$ B; peer salts are pinned on both client and server connections (static-PSK links must rotate hop keys well before $2^{16}$ sessions or use ephemeral ML-KEM + HKDF session derivation); pre-authentication batch/frame sizes are bounded (`512` frames / `16,384` B); malformed frames close only the offending connection.

---

## Quick Start & Reproduction

### Required Prerequisites
- Python 3.12+ and [`uv`](https://docs.astral.sh/uv/)
- OpenSSL 3.5+ `libcrypto` (for native FIPS 204 ML-DSA and FIPS 205 SLH-DSA in Python)
- Sibling Python Levis v2 reference repository checked out at `../p2p-icn-protocol` (required for `levis_bridge`, `pqc_eval`, and the full `pytest` suite):
  ```bash
  git clone https://github.com/jayluxferro/p2p-icn-protocol ../p2p-icn-protocol
  ```

### Optional Prerequisites (3-Language Interop & Physical Hardware Benchmarks)
- Go 1.25+ (`CGO_ENABLED=0`, pure-Go `cloudflare/circl`) and Node.js 24+ (native `node:crypto` `ml-dsa-44`)
- Sibling Go and TypeScript Levis v2 repositories checked out alongside this directory:
  ```bash
  git clone https://github.com/jayluxferro/levis ../levis-go
  git clone https://github.com/jayluxferro/levis-ts-client ../levis-ts-client
  (cd ../levis-ts-client && npm ci && npm run build)
  ```

### Install & Run Test Suite
```bash
uv sync --group dev
uv run pytest -q
```
Runs all **74** automated unit, PQC, Levis v2 transport, `PoolGateway`, and adversarial security regression tests.

### Run Evaluation Suites & Interoperability Matrix
```bash
# 1. Host PQC microbenchmarks, fragmentation cliff, K-amortization (R=30),
#    interleaved 100-iter live TCP, real-socket Zipf PoolGateway, & 16 adversarial scenarios
uv run python -m iot_data_integrity_protocol.pqc_eval --output results/pqc-levis-evaluation.json

# 2. Complete 18/18 (6 x 3) Python / pure-Go (circl) / TypeScript (Node 24) wire & AEAD interop
uv run python scripts/run_three_language_interop.py

# 3. Physical NVIDIA Jetson Nano B01 (ARM Cortex-A57) + Linux VM tc netem (0-10% UDP loss)
#    Cross-compiles a static 3.13 MiB linux/arm64 binary (CGO_ENABLED=0) and deploys via SSH
uv run python scripts/eval_physical_jetson_pqc.py \
  --jetson jetson@192.168.55.1 \
  --vm root@10.211.55.18 \
  --output results/physical-jetson-pqc-evaluation.json

# 4. Legacy v1 demo, enrollment-delta lineage evidence, and 10-fixture corpus benchmark
uv run iot-integrity-demo
uv run iot-integrity-enrollment-lineage \
  --output results/enrollment-delta-lineage-security.json \
  --markdown-output results/enrollment-delta-lineage-security.md
uv run iot-integrity-benchmark results/latest-verification-fixture.json \
  --output results/latest-verification-benchmark.json
uv run iot-integrity-manuscript results/latest-corpus-benchmark.json \
  --output-dir results/latest-corpus-figures
```

---

## Python API Examples

### 1. Post-Quantum Checkpointed Chain & Secret-Free Enrollment Bundle (`v2`)
```python
from iot_data_integrity_protocol import (
    ALGORITHM_ML_DSA_44,
    build_checkpointed_chain,
    enroll_device,
    export_enrollment_bundle,
    generate_keypair,
    load_enrollment_bundle,
    verify_chain_report,
)

# Authority and device generate native FIPS 204 ML-DSA-44 key pairs
ca_kp = generate_keypair(ALGORITHM_ML_DSA_44)
dev_kp = generate_keypair(ALGORITHM_ML_DSA_44)

registry = {
    "sensor-01": enroll_device(
        "sensor-01",
        key_id="s1-mldsa-v1",
        public_key=dev_kp.public_key,
        algorithm=ALGORITHM_ML_DSA_44,
        trust_anchor="pqc-ca-2026",
    )
}

# Distribute registry without any secret material (ASN.1 SPKI DER public keys only)
bundle = export_enrollment_bundle(
    registry,
    bundle_private_key=ca_kp.private_key,
    bundle_key_id="ca-mldsa-2026",
    signature_alg=ALGORITHM_ML_DSA_44,
    bundle_epoch=1,
)
assert bundle["contains_secret_material"] is False
verified_registry = load_enrollment_bundle(
    bundle,
    bundle_public_key=ca_kp.public_key,
    expected_algorithm=ALGORITHM_ML_DSA_44,
    min_bundle_epoch=1,
)

# Build a 10-record SHA-256 chain anchored by an ML-DSA-44 checkpoint every K=5 records
samples = [
    (f"2026-12-19T08:00:{i * 5:02d}Z", {"temperature_c": 22.5 + i * 0.1})
    for i in range(10)
]
chain = build_checkpointed_chain(
    "sensor-01",
    samples,
    checkpoint_interval=5,
    key_id="s1-mldsa-v1",
    private_key=dev_kp.private_key,
    signature_alg=ALGORITHM_ML_DSA_44,
)

report = verify_chain_report(
    chain,
    require_signatures=True,
    device_registry=verified_registry,
    require_registered_devices=True,
    trusted_anchors={"pqc-ca-2026"},
    require_monotonic_timestamps=True,
    max_checkpoint_interval=5,
    allowed_algorithms={ALGORITHM_ML_DSA_44},
    expected_device_id="sensor-01",
)
assert report.ok and report.verified_records == 10
```

### 2. Live Levis v2 Exchange over Strict-MTU `BinarySecureChannel` AEAD
```python
from iot_data_integrity_protocol import (
    ALGORITHM_ML_DSA_44,
    HOP_SECURITY_AEAD,
    LevisIntegrityServer,
    fetch_and_verify_over_levis,
)

with LevisIntegrityServer(
    mtu=1200,
    channel_secret="levis-hop-aead-secret",
    hop_security=HOP_SECURITY_AEAD,
) as server:
    server.register_chain(
        "sensor-01",
        chain,
        batch_id="batch-1",
        checkpoint_interval=5,
        signature_alg=ALGORITHM_ML_DSA_44,
    )
    exchange, report = fetch_and_verify_over_levis(
        server.host,
        server.port,
        device_id="sensor-01",
        batch_id="batch-1",
        device_registry=verified_registry,
        trusted_anchors={"pqc-ca-2026"},
        max_checkpoint_interval=5,
        allowed_algorithms={ALGORITHM_ML_DSA_44},
        channel_secret="levis-hop-aead-secret",
        hop_security=HOP_SECURITY_AEAD,
    )
    assert exchange.ok and report.ok
    assert exchange.max_wire_frame_bytes <= 1200
```

---

## Checked-In Evaluation Artifacts & Regression Corpus

| Artifact | Scope & Key Results |
|---|---|
| [`results/pqc-levis-evaluation.json`](results/pqc-levis-evaluation.json) | Host ARM64 OpenSSL 3.5.10 microbenchmarks (7 profiles, preloaded & cold DER), single-record MTU cliff (128–1,200 B), $N=50$ $K$-amortization ($R=30$, header-inclusive CBOR `1.42×–2.53×`), secret-free enrollment bundles/deltas (1–25 devices), 100-iter interleaved live TCP (`<= 1,200 B` AEAD), two-hop real AEAD TCP 32-batch Zipf `PoolGateway` CS sweep (`-38.7%` ML-DSA-44 latency, `84.5%` upstream offload) + live adaptive re-hashed poisoning (`signature_mismatch`), and 16/16 adversarial scenarios. |
| [`results/physical-jetson-pqc-evaluation.json`](results/physical-jetson-pqc-evaluation.json) | Physical NVIDIA Jetson Nano B01 (4× ARM Cortex-A57 @ 1.479 GHz, 3.13 MiB static pure-Go binary, 11.4 MiB `VmHWM`): hedged FIPS 204 `ml-dsa-44` verifies in `230.8 µs` (`1.85×` faster than `ed25519`'s `427.6 µs`), cross-host TCP RTT drops `3.37×` at $K=10$ (`114.85 → 34.10 ms` plain, `37.61 ms` AEAD), and 100-trial real Linux kernel `tc netem` UDP loss (`0%–10%`, strict `<= 1,200 B` payloads) confirms `0.0%` $K=1$ collapse vs. `21.0%` $K=10$ single-shot and `100.0%` selective-ARQ verified completion (`14.38` vs. `70.98` TX, `61.2 ms` mean / `42.0 ms` p50 at 10% loss). |
| [`results/three-language-pqc-interop.json`](results/three-language-pqc-interop.json) | Complete **18/18 ($6 \times 3$)** bidirectional verification matrix across Python (OpenSSL 3.5.10), pure-Go (`cloudflare/circl v1.6.5`, `CGO_ENABLED=0`), and TypeScript/Node 24 (`node:crypto`), including 5-fragment strict `<= 1,200 B` `BinarySecureChannel` AEAD frames and exact `5,398 B` Go/TS wire parity. |
| [`results/latest-corpus-benchmark.json`](results/latest-corpus-benchmark.json) | Deterministic backward-compatibility corpus spanning **ten deterministic fixtures** (2 positive controls and 8 negative controls across 2,500 replays, 100% expected-report agreement), including the **key-ID-mismatch** control (`results/key-id-mismatch-fixture.json`, `coap-udp-uplink`) and the **missing-signature** control (`results/missing-signature-fixture.json`, `ble-gatt-uplink`). |
| [`results/enrollment-delta-lineage-security.json`](results/enrollment-delta-lineage-security.json) | Ordered enrollment-delta lineage artifact verifying sequential application, swapped-sequence rejection, and detached-`previous_delta_hash` rejection (human-readable summary in [`results/enrollment-delta-lineage-security.md`](results/enrollment-delta-lineage-security.md)). |

---

## Repository Layout

```text
.
├── docs/
│   └── SPEC-integrity-over-levis.md      # Two-layer Integrity-over-Levis v2 specification
├── interop/
│   ├── go/
│   │   ├── cmd/jetson-pqc-bench/main.go  # Static ARM64 Jetson Nano + tc netem benchmark
│   │   ├── go.mod / go.sum               # Pure-Go cloudflare/circl + levis-go/v2
│   │   └── main.go                       # Go interop producer & verifier (CGO_ENABLED=0)
│   └── ts/
│       └── verify_and_sign.mjs           # Node.js 24 native ML-DSA-44 + levis-ts-client
├── results/                              # Checked-in JSON/MD benchmarks & deterministic fixtures
├── scripts/
│   ├── eval_physical_jetson_pqc.py       # Jetson Nano B01 + Parallels VM tc netem runner
│   ├── generate_pqc_figures.py           # Publication vector chart generator
│   └── run_three_language_interop.py     # 18/18 Python / Go / TypeScript interop runner
├── src/iot_data_integrity_protocol/
│   ├── crypto.py                         # OpenSSL 3.5+ PQC engine & PreloadedKeyContext
│   ├── integrity.py                      # Record chaining, K-checkpointing, v2 bundles/deltas
│   ├── levis_bridge.py                   # Levis v2 wire bridge, AEAD MTU framing, PoolGateway
│   ├── pqc_eval.py                       # Host 6-experiment evaluation suite CLI
│   ├── benchmark.py                      # Legacy 10-fixture corpus benchmark & SVG figures
│   ├── lineage.py                        # Enrollment-delta lineage artifact generator
│   └── demo.py                           # Registry-backed demo CLI
├── tests/                                # 74 pytest unit, PQC, Levis v2, & security tests
├── pyproject.toml
└── uv.lock
```

---

## Citation & Contact

If you build on this protocol or benchmark suite, please cite the accompanying manuscript and software repository. Correspondence: `justice.agyemang@knust.edu.gh` (ORCID: [0000-0002-9949-3823](https://orcid.org/0000-0002-9949-3823)).
