# Specification: Post-Quantum Crypto-Agile IoT Data Integrity over Levis v2

**Status:** Active Reference Specification (v2.1)  
**Companion Transport Protocol:** Levis v2 (`p2p-icn-protocol`, `levis-go/v2`, `levis-ts-client`)  
**Standard Alignment:** NIST FIPS 204 (ML-DSA-44/65/87), NIST FIPS 205 (SLH-DSA-SHA2-128s), NIST FIPS 180-4 (SHA-256), RFC 8032 (Ed25519), RFC 2104 (HMAC-SHA256), RFC 8439 (ChaCha20-Poly1305), RFC 6479 (64-bit Anti-Replay), RFC 7693 (BLAKE2b), RFC 8785 (JCS), RFC 7228 (Constrained IoT Nodes)

---

## 1. Architectural Separation (Two-Layer Stack)

This specification defines a Layer 2 application-plane data-integrity and device-enrollment protocol running directly on top of the converged **Levis v2** content-centric P2P protocol without modifying Levis's frozen 39-byte binary wire header:

| Layer | Protocol | Security & Functional Boundary |
|---|---|---|
| **Layer 2** | **IoT Data Integrity & Enrollment Plane** | End-to-end SHA-256 record chaining (`record_hash`, `prev_record_hash`), crypto-agile signatures (`hmac-sha256`, `ed25519`, `ml-dsa-44/65/87`, domain-separated hybrid `ed25519+ml-dsa-44`, `slh-dsa-sha2-128s`), amortized chain-tip PQC checkpointing ($K \ge 1$), secret-free public-key enrollment bundles (`v2`) with `bundle_epoch`/expiry, ordered delta lineage (`previous_delta_hash`), and fail-closed verifier reports (`verify_chain_report`). |
| **Layer 1** | **Levis v2 P2P-ICN Transport** | 39-byte binary header (`28 B BLAKE2b-224 ndnPayloadHash + 1 B msgType + 4 B seqNum + 4 B seqLen + 2 B RFC 1071 checksum`), 5 message types, 18-rule `FlowState`, `PoolGateway` (`FIBTable` + bounded LRU `ContentStore`), strict $\le 1{,}200$ B MTU fragmentation, and hop-level `BinarySecureChannel` (+33 B ChaCha20-Poly1305 AEAD, 64-bit RFC 6479 replay window, pinned peer salt) or legacy JSON `AuthenticatedChannel`. |

### Threat Model Distinction
- **Layer 1 `BinarySecureChannel` AEAD** protects individual hops against wire tampering, eavesdropping, and packet replay using a shared hop secret, but **cannot** stop a compromised intermediate `PoolGateway` from mutating cached telemetry (including adaptively recomputing SHA-256 chain hashes) and forwarding it over a valid Layer 1 AEAD link.
- **Layer 2 (IoT Data Integrity)** provides persistent, publicly verifiable, post-quantum unforgeable origin authenticity from sensor creation through untrusted in-network caches to archival verifiers, enforcing device enrollment status, trust-anchor membership, algorithm allowlists, and replay/freshness bounds.
- **Hash Security Roles:** SHA-256 (FIPS 180-4, 128-bit quantum preimage/second-preimage resistance) secures Layer 2 record chaining; BLAKE2b-224 (28-byte digest) is used strictly for Layer 1 content addressing and cache lookup.

---

## 2. Crypto-Agile Algorithm Profiles (`signature_alg`)

All signatures operate over the UTF-8 encoding of a deterministic ASCII + integer/fixed-point canonical JSON profile (`sort_keys=True, separators=(",", ":"), allow_nan=False`, with HTML escaping disabled in Go; full RFC 8785 JCS normalization is required if signing arbitrary non-ASCII strings or IEEE-754 floats).

| `signature_alg` | Primitive | Sig Size (raw / encoded) | SPKI Pub Key (DER / raw) | Publicly Verifiable | Post-Quantum |
|---|---|---:|---:|---|---|
| `hmac-sha256` | RFC 2104 HMAC-SHA256 | 32 B / 64 hex | N/A (shared secret) | No | Yes (128-bit preimage) |
| `ed25519` | RFC 8032 Ed25519 | 64 B / 88 b64 | 44 B / 32 B | Yes | No |
| `ml-dsa-44` | NIST FIPS 204 (Cat. 2) | 2,420 B / 3,228 b64 | 1,334 B / 1,312 B | Yes | Yes |
| `ml-dsa-65` | NIST FIPS 204 (Cat. 3) | 3,309 B / 4,412 b64 | 1,974 B / 1,952 B | Yes | Yes |
| `ml-dsa-87` | NIST FIPS 204 (Cat. 5) | 4,627 B / 6,172 b64 | 2,614 B / 2,592 B | Yes | Yes |
| `ed25519+ml-dsa-44` | Domain-Separated Hybrid | 2,484 B / 3,345 JSON | 1,378 B (summed SPKI DER: 44 + 1,334 B) | Yes | Yes |
| `slh-dsa-sha2-128s` | NIST FIPS 205 | 7,856 B / 10,476 b64 | 50 B / 32 B | Yes | Yes |

### Cross-Language Key, Signature, and Hybrid Encoding
- Asymmetric public keys are serialized as standard **ASN.1 SubjectPublicKeyInfo (SPKI) DER**, Base64-encoded (`public_key`), and strictly type-checked against exact algorithm OIDs and byte lengths at both enrollment and verification across Python (OpenSSL 3.5+ `EVP_PKEY_is_a`), pure-Go (`cloudflare/circl v1.6.5` exact RFC 8410 / FIPS 204 DER prefixes), and TypeScript (Node.js 24 `keyObj.asymmetricKeyType`).
- Composite hybrid `ed25519+ml-dsa-44` uses exact canonical JSON key sets `{"ed25519":"...","ml-dsa-44":"..."}`. Both component signatures sign the domain-separated, public-key-bound message combiner:
  `m_hyb = "iot-integrity-hybrid-v2|ed25519+ml-dsa-44|" || SHA-256(pk_canon) || SHA-256(msg)`
  preventing cross-protocol signature stripping (Strong Non-Separability) and DSKS/CEO key-substitution attacks. (Upgrade the pre-hash to SHA-384 or SHAKE256 if extending this combiner to NIST Category 3/5.)
- Signing (`finalize`) and verification APIs strictly forbid verifying an HMAC signature against an asymmetric `public_key` or passing asymmetric keys through symmetric `signing_key` parameters.

---

## 3. Amortized Chain-Tip PQC Checkpointing

1. A producer builds a SHA-256 hash chain over 0-based records $i \in \{0, \dots, N-1\}$:
   `h_i = SHA-256(canon(device_id, timestamp_i, payload_i, h_{i-1}[, batch_id][, batch_length_i]))`, with `h_{-1} = prev_batch_hash` (or `null`), where optional `batch_id` (present on every record when in-record batch binding is enabled) and optional terminal `batch_length_i = N` (present only on the final record `i == N - 1` when batch-completeness commitment is enabled) are committed into both `core_fields()` and `signature_fields()` uniformly across Python, Go, and TypeScript.
2. With checkpoint interval $K \ge 1$:
   - Intermediate records omit `signature` (`null`) and bind their payload into `h_i`.
   - Checkpoint records (`(i + 1) % K == 0` or `i == N - 1`) attach `signature` and `signature_alg` over `signature_fields()`.
3. **Fail-Closed Verifier Invariants (`verify_chain_report`):**
   - Rejects empty chains by default (`empty_chain`, unless `allow_empty=True`).
   - Enforces optional `expected_device_id` (`unexpected_device_id`), optional signed `expected_batch_id` (`batch_id_mismatch`, stopping compromised-`PoolGateway` cross-batch replay), optional cross-batch `expected_prev_record_hash` (`broken_linkage`), and optional `require_batch_completeness` (`incomplete_batch_truncation`, `batch_length_mismatch`, `unexpected_batch_length`, closing checkpoint-boundary truncation).
   - Blocks mixed-device checkpoint hijacking (`cross_device_checkpoint_attribution`).
   - Executes cheap enrollment, hash, linkage, and timestamp/freshness checks *before* invoking expensive PQC signature verification.
   - Tracks `verified_records` strictly as cryptographically anchored records (updated only after a checkpoint signature passes verification), so failed chains never count unanchored trailing records.
   - Enforces contiguous unsigned run $< K$ (`checkpoint_gap_exceeded`), mandatory signed terminal record (`unanchored_chain_tail`), exact enrolled algorithm match (`signature_algorithm_mismatch`), and `allowed_algorithms` downgrade defense (`disallowed_signature_algorithm`, failing closed even on an empty allowlist).

---

## 4. Secret-Free Public-Key Enrollment & Delta Lineage (`v2`)

- `iot-enrollment-bundle/v2` and `iot-enrollment-delta/v2` carry validated ASN.1 SPKI DER `public_key` entries with `contains_secret_material = false` (strictly rejecting any embedded or injected `signing_key`, duplicate `device_id`, or unknown top-level/nested keys; verifiers may additionally enforce `require_secret_free=True`).
- Bundles support monotonic `bundle_epoch` (`min_bundle_epoch` rollback defense) and optional `expires_at` (`reference_time` expiry defense), enforced in both `load_enrollment_bundle` and `apply_enrollment_delta` independently of `require_signature`.
- Incremental deltas bind `base_registry_hash`, monotonic `sequence_number`, `previous_delta_hash`, and `delta_hash`; out-of-order delivery, detached lineage, or invalid authority signatures fail closed prior to state mutation.

---

## 5. Content Naming & Strict-MTU Levis v2 Wire Mapping

| Resource | Levis Content Name Convention | Wire Flow |
|---|---|---|
| Telemetry chain batch | `iot/integrity/<device_id>/chain/<batch_id>` | `Request` (2) → fragmented `Response` (3) → verified `Acknowledgment` (4) |
| Full enrollment bundle | `iot/integrity/registry/bundle/<bundle_key_id>` | `Request` (2) → fragmented `Response` (3) → `Acknowledgment` (4) |
| Ordered enrollment delta | `iot/integrity/registry/delta/<sequence_number>` | `Request` (2) → fragmented `Response` (3) → `Acknowledgment` (4) |

- Under plain Levis (`DEFAULT_MTU = 1,200 B`), `fragment_packet()` caps each fragment at `1,200 B` (`1,161 B` `optionalData` + `39 B` header).
- Under `HOP_SECURITY_AEAD`, `fragment_packet()` uses `effective_mtu = MTU - 33` (`1,167 B`), so every emitted `BinarySecureChannel` ChaCha20-Poly1305 frame satisfies `len(frame) <= 1,200 B` strictly. Peer salts are pinned on both client and server connections; static-PSK links must rotate hop keys well before $2^{16}$ sessions (due to the 32-bit random session salt birthday bound) or adopt ephemeral per-session key derivation (e.g., ML-KEM + HKDF with directional keys).
- Receivers validate `resp_pkt.name == content_hash(name)`, `envelope["device_id"] == device_id`, and `envelope["batch_id"] == batch_id`, enforce `expected_device_id` (plus optional `expected_prev_record_hash` and `require_signed_batch_id`), and transmit the terminal Levis `Acknowledgment` **only** when `report.ok == True`.
