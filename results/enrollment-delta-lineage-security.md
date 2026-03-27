# IoT enrollment-delta lineage security artifact

- Artifact ID: `lab-enrollment-delta-lineage-security`
- Scope: verifier-side-lab-artifact using deterministic HMAC-SHA256 shared-secret enrollment-delta authentication tags.
- Limitation: Verifier-side lab evidence only; no live enrollment service or deployment telemetry is claimed.
- Limitation: Enrollment deltas are authenticated with shared HMAC secrets rather than a production PKI.
- Limitation: The embedded registries and deltas carry shared enrollment secrets, so the JSON and markdown outputs are lab-side secret-bearing evidence.
- Limitation: The artifact records deterministic acceptance and rejection behavior only and makes no timing claims.

## Scenario summary

| Scenario | Outcome | Evidence |
| --- | --- | --- |
| ordered two-delta lineage | pass | sequence numbers 1→2 applied; final registry hash `c256c40dc807854cc2c943b31ee47e32e824f96403ee026e05dbdc6f7fd9b0f4` |
| swapped delivery order | reject | `sequence_number_mismatch`: expected sequence 1, observed 2 |
| detached previous-delta hash | reject | `previous_delta_hash_mismatch`: expected previous hash `8ec542190a1650c90a23a41fa359b77be89d38b2f80f3879de624565ee8bdb7e`, observed `67c294f4b096104a733909fee98808b4ac40a6f5001f558fa28000a469285251` |

## Recorded delta hashes

These hashes are recomputed from the canonical delta payload during verification and application.

- `delta_one`: `8ec542190a1650c90a23a41fa359b77be89d38b2f80f3879de624565ee8bdb7e`
- `delta_two`: `cde0e4d568ba99e038ec309fdcf2711ea27633d15b0460e4d1979e0f1f122cc0`
- `detached_delta_two`: `75d1a1685b508b9507416852b6d547a71f6488dc8686be7b918932ac557daba0`
