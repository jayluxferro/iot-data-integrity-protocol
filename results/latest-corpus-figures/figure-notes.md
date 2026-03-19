# Figure notes

- Corpus size: 4 fixtures, 250 measured iterations per fixture, 20 warmup iterations.
- Per-fixture chain depth spans 1..3 records per iteration, so the current corpus is still shallow rather than a long-chain stress sweep.
- Aggregate throughput spans 19501.235..48024.023 iterations/s.
- Aggregate p95 replay latency spans 21364..52367 ns.
- Fixtures in this figure pack: lab-baseline-freshness-chain, lab-replay-window-expired, lab-future-skew-rejected, lab-enrollment-expired-tail.
- Included transport profiles: ble-gateway-fragmented, lorawan-uplink, mqtt-qos1, zigbee-mesh-uplink.
- Policy coverage across the current corpus: signature enforcement 4/4, registry enforcement 4/4, trusted-anchor gating 4/4, freshness windows 4/4, future-skew guards 3/4.
- Active verifier controls per fixture span 5..6 controls, which is still a narrow simulator-only policy matrix rather than a field-validated coverage sweep.
- Estimated wire cost per iteration spans 339..1204 bytes.
- Maximum per-record payload utilization spans 73.633..512.5% of the declared transport ceiling.
- Worst-case payload margin spans -264..135 bytes relative to declared per-record ceilings.
- Payload-fit coverage: 1/4 transport-profiled fixtures fit within their declared per-record payload ceilings.
- Over-budget payload pressure spans 0..264 excess bytes on the worst record per fixture, 0..391 cumulative excess bytes per fixture, with 0..3 records per fixture exceeding the declared ceiling.
- Worst-case fragmentation pressure spans 1..6 fragments per record, with 0..3 records per fixture requiring fragmentation.
- Evidence depth remains simulator-grade: these figures come from deterministic replay fixtures and benchmark loops, not from hardware-in-the-loop device runs or field telemetry.
- Corpus-level outcome stability: 1/4 fixtures (25.0%) stayed verifier-ok across all iterations, while 4/4 fixtures (100.0%) matched their expected report on every iteration.
- Observed issue codes in the current corpus: device_enrollment_expired, future_timestamp, stale_timestamp.
- Expected-report agreement is strong only for the included fixtures; broader claims still need more fixture diversity (transport profiles, asymmetric enrollment distribution, and longer chains).
