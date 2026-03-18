# IoT verification benchmark corpus

- fixtures: 2
- iterations per fixture: 250
- warmup iterations: 20
- aggregate throughput (iter/s): min 34869.585, mean 40374.921, max 45880.256
- aggregate latency: mean-of-means 24824.81 ns, p95 range 22331..29669 ns
- fixtures matching expected reports: 2/2 (100.0%)
- fixtures with verifier-ok outcomes on every iteration: 1/2 (50.0%)
- issue codes observed in corpus: stale_timestamp
- policy coverage: signatures 2/2, registry 2/2, anchors 2/2, freshness 2/2, future-skew 1/2

| fixture | transport | active controls | records/iter | ok iters | ok rate % | match iters | match rate % | issue codes | throughput iter/s | latency mean ns | latency p95 ns | est. wire bytes | payload util. max % | payload margin bytes | records over budget | max payload excess bytes | total payload excess bytes | max frags/record | payload fit |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| lab-baseline-freshness-chain (`results/latest-verification-fixture.json`) | mqtt-qos1 | signatures, registry, anchors, monotonic, freshness, future-skew | 2 | 250 | 100.0 | 250 | 100.0 | none | 34869.585 | 28329.388 | 29669 | 728 | 73.633 | 135 | 0 | 0 | 0 | 1 | yes |
| lab-replay-window-expired (`results/replay-window-fixture.json`) | lorawan-uplink | signatures, registry, anchors, monotonic, freshness | 1 | 0 | 0.0 | 250 | 100.0 | stale_timestamp | 45880.256 | 21320.232 | 22331 | 341 | 512.5 | -264 | 1 | 264 | 264 | 6 | no |
