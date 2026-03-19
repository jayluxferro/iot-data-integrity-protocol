# IoT verification benchmark corpus

- fixtures: 5
- iterations per fixture: 250
- warmup iterations: 20
- per-fixture record depth: min 1, mean 2, max 3 records/iteration
- aggregate throughput (iter/s): min 19210.439, mean 33711.247, max 47203.78
- aggregate latency: mean-of-means 34375.31 ns, p95 range 21989..53236 ns
- fixtures matching expected reports: 5/5 (100.0%)
- fixtures with verifier-ok outcomes on every iteration: 1/5 (20.0%)
- issue codes observed in corpus: device_enrollment_expired, device_enrollment_not_yet_valid, future_timestamp, stale_timestamp
- policy coverage: signatures 5/5, registry 5/5, anchors 5/5, freshness 5/5, future-skew 4/5
- enrollment coverage: devices/fixture 1..3, windowed fixtures 2/5, mixed-status fixtures 1/5, unused registry entries 1/5, status totals active=6, revoked=1

| fixture | transport | active controls | records/iter | ok iters | ok rate % | match iters | match rate % | issue codes | throughput iter/s | latency mean ns | latency p95 ns | est. wire bytes | payload util. max % | payload margin bytes | records over budget | max payload excess bytes | total payload excess bytes | max frags/record | payload fit |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| lab-baseline-freshness-chain (`results/latest-verification-fixture.json`) | mqtt-qos1 | signatures, registry, anchors, monotonic, freshness, future-skew | 2 | 250 | 100.0 | 250 | 100.0 | none | 36123.211 | 27327.376 | 28627 | 728 | 73.633 | 135 | 0 | 0 | 0 | 1 | yes |
| lab-replay-window-expired (`results/replay-window-fixture.json`) | lorawan-uplink | signatures, registry, anchors, monotonic, freshness | 1 | 0 | 0.0 | 250 | 100.0 | stale_timestamp | 47203.78 | 20764.548 | 21989 | 341 | 512.5 | -264 | 1 | 264 | 264 | 6 | no |
| lab-future-skew-rejected (`results/future-skew-fixture.json`) | ble-gateway-fragmented | signatures, registry, anchors, monotonic, freshness, future-skew | 1 | 0 | 0.0 | 250 | 100.0 | future_timestamp | 46710.314 | 20963.148 | 22119 | 339 | 256.25 | -200 | 1 | 200 | 200 | 3 | no |
| lab-enrollment-expired-tail (`results/enrollment-expired-fixture.json`) | zigbee-mesh-uplink | signatures, registry, anchors, monotonic, freshness, future-skew | 3 | 0 | 0.0 | 250 | 100.0 | device_enrollment_expired | 19308.49 | 51282.16 | 53101 | 1204 | 158.984 | -151 | 3 | 151 | 391 | 2 | no |
| lab-asymmetric-enrollment-window (`results/asymmetric-enrollment-fixture.json`) | thread-border-router | signatures, registry, anchors, monotonic, freshness, future-skew | 3 | 0 | 0.0 | 250 | 100.0 | device_enrollment_not_yet_valid | 19210.439 | 51539.316 | 53236 | 1166 | 210.417 | -212 | 3 | 212 | 548 | 3 | no |
