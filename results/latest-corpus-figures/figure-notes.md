# Figure notes

- Corpus size: 3 fixtures, 250 measured iterations per fixture, 20 warmup iterations.
- Per-fixture chain depth spans 1..2 records per iteration, so the current corpus is still shallow rather than a long-chain stress sweep.
- Aggregate throughput spans 34749.554..46352.752 iterations/s.
- Aggregate p95 replay latency spans 22176..29622 ns.
- Fixtures in this figure pack: lab-baseline-freshness-chain, lab-replay-window-expired, lab-future-skew-rejected.
- Included transport profiles: ble-gateway-fragmented, lorawan-uplink, mqtt-qos1.
- Policy coverage across the current corpus: signature enforcement 3/3, registry enforcement 3/3, trusted-anchor gating 3/3, freshness windows 3/3, future-skew guards 2/3.
- Active verifier controls per fixture span 5..6 controls, which is still a narrow simulator-only policy matrix rather than a field-validated coverage sweep.
- Estimated wire cost per iteration spans 339..728 bytes.
- Maximum per-record payload utilization spans 73.633..512.5% of the declared transport ceiling.
- Worst-case payload margin spans -264..135 bytes relative to declared per-record ceilings.
- Payload-fit coverage: 1/3 transport-profiled fixtures fit within their declared per-record payload ceilings.
- Over-budget payload pressure spans 0..264 excess bytes on the worst record per fixture, 0..264 cumulative excess bytes per fixture, with 0..1 records per fixture exceeding the declared ceiling.
- Worst-case fragmentation pressure spans 1..6 fragments per record, with 0..1 records per fixture requiring fragmentation.
- Evidence depth remains simulator-grade: these figures come from deterministic replay fixtures and benchmark loops, not from hardware-in-the-loop device runs or field telemetry.
- Corpus-level outcome stability: 1/3 fixtures (33.333%) stayed verifier-ok across all iterations, while 3/3 fixtures (100.0%) matched their expected report on every iteration.
- Observed issue codes in the current corpus: future_timestamp, stale_timestamp.
- Expected-report agreement is strong only for the included fixtures; broader claims still need more fixture diversity (transport profiles, asymmetric enrollment distribution, and longer chains).
