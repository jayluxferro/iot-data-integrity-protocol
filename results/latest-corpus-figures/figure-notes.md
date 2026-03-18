# Figure notes

- Corpus size: 2 fixtures, 250 measured iterations per fixture, 20 warmup iterations.
- Aggregate throughput spans 36137.711..47767.81 iterations/s.
- Aggregate p95 replay latency spans 21314..28412 ns.
- Fixtures in this figure pack: lab-baseline-freshness-chain, lab-replay-window-expired.
- Included transport profiles: lorawan-uplink, mqtt-qos1.
- Estimated wire cost per iteration spans 341..728 bytes.
- Maximum per-record payload utilization spans 73.633..512.5% of the declared transport ceiling.
- Worst-case payload margin spans -264..135 bytes relative to declared per-record ceilings.
- Payload-fit coverage: 1/2 transport-profiled fixtures fit within their declared per-record payload ceilings.
- Worst-case fragmentation pressure spans 1..6 fragments per record, with 0..1 records per fixture requiring fragmentation.
- Evidence depth remains simulator-grade: these figures come from deterministic replay fixtures and benchmark loops, not from hardware-in-the-loop device runs or field telemetry.
- Expected-report agreement is strong only for the included fixtures; broader claims still need more fixture diversity (transport profiles, asymmetric enrollment distribution, and longer chains).
