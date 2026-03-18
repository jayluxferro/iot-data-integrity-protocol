# IoT verification benchmark corpus

- fixtures: 3
- iterations per fixture: 250
- warmup iterations: 20
- aggregate throughput (iter/s): min 35982.67, mean 42985.865, max 47349.749
- aggregate latency: mean-of-means 23178.621 ns, p95 range 21722..28372 ns
- fixtures matching expected reports: 3/3 (100.0%)
- fixtures with verifier-ok outcomes on every iteration: 1/3 (33.333%)
- issue codes observed in corpus: future_timestamp, stale_timestamp
- policy coverage: signatures 3/3, registry 3/3, anchors 3/3, freshness 3/3, future-skew 2/3

| fixture | transport | active controls | records/iter | ok iters | ok rate % | match iters | match rate % | issue codes | throughput iter/s | latency mean ns | latency p95 ns | est. wire bytes | payload util. max % | payload margin bytes | records over budget | max payload excess bytes | total payload excess bytes | max frags/record | payload fit |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| lab-baseline-freshness-chain (`results/latest-verification-fixture.json`) | mqtt-qos1 | signatures, registry, anchors, monotonic, freshness, future-skew | 2 | 250 | 100.0 | 250 | 100.0 | none | 35982.67 | 27416.136 | 28372 | 728 | 73.633 | 135 | 0 | 0 | 0 | 1 | yes |
| lab-replay-window-expired (`results/replay-window-fixture.json`) | lorawan-uplink | signatures, registry, anchors, monotonic, freshness | 1 | 0 | 0.0 | 250 | 100.0 | stale_timestamp | 47349.749 | 20677.116 | 21722 | 341 | 512.5 | -264 | 1 | 264 | 264 | 6 | no |
| lab-future-skew-rejected (`results/future-skew-fixture.json`) | ble-gateway-fragmented | signatures, registry, anchors, monotonic, freshness, future-skew | 1 | 0 | 0.0 | 250 | 100.0 | future_timestamp | 45625.175 | 21442.612 | 22321 | 339 | 256.25 | -200 | 1 | 200 | 200 | 3 | no |
