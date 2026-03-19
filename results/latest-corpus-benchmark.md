# IoT verification benchmark corpus

- fixtures: 4
- iterations per fixture: 250
- warmup iterations: 20
- per-fixture record depth: min 1, mean 1.75, max 3 records/iteration
- aggregate throughput (iter/s): min 19501.235, mean 37267.166, max 48024.023
- aggregate latency: mean-of-means 30068.737 ns, p95 range 21364..52367 ns
- fixtures matching expected reports: 4/4 (100.0%)
- fixtures with verifier-ok outcomes on every iteration: 1/4 (25.0%)
- issue codes observed in corpus: device_enrollment_expired, future_timestamp, stale_timestamp
- policy coverage: signatures 4/4, registry 4/4, anchors 4/4, freshness 4/4, future-skew 3/4

| fixture | transport | active controls | records/iter | ok iters | ok rate % | match iters | match rate % | issue codes | throughput iter/s | latency mean ns | latency p95 ns | est. wire bytes | payload util. max % | payload margin bytes | records over budget | max payload excess bytes | total payload excess bytes | max frags/record | payload fit |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| lab-baseline-freshness-chain (`results/latest-verification-fixture.json`) | mqtt-qos1 | signatures, registry, anchors, monotonic, freshness, future-skew | 2 | 250 | 100.0 | 250 | 100.0 | none | 35441.598 | 27848.308 | 29231 | 728 | 73.633 | 135 | 0 | 0 | 0 | 1 | yes |
| lab-replay-window-expired (`results/replay-window-fixture.json`) | lorawan-uplink | signatures, registry, anchors, monotonic, freshness | 1 | 0 | 0.0 | 250 | 100.0 | stale_timestamp | 48024.023 | 20406.24 | 21364 | 341 | 512.5 | -264 | 1 | 264 | 264 | 6 | no |
| lab-future-skew-rejected (`results/future-skew-fixture.json`) | ble-gateway-fragmented | signatures, registry, anchors, monotonic, freshness, future-skew | 1 | 0 | 0.0 | 250 | 100.0 | future_timestamp | 46101.806 | 21239.088 | 22185 | 339 | 256.25 | -200 | 1 | 200 | 200 | 3 | no |
| lab-enrollment-expired-tail (`results/enrollment-expired-fixture.json`) | zigbee-mesh-uplink | signatures, registry, anchors, monotonic, freshness, future-skew | 3 | 0 | 0.0 | 250 | 100.0 | device_enrollment_expired | 19501.235 | 50781.312 | 52367 | 1204 | 158.984 | -151 | 3 | 151 | 391 | 2 | no |
