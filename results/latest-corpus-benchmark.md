# IoT verification benchmark corpus

- fixtures: 6
- iterations per fixture: 250
- warmup iterations: 20
- per-fixture record depth: min 1, mean 2.5, max 5 records/iteration
- aggregate throughput (iter/s): min 10673.318, mean 28144.57, max 44780.991
- aggregate latency: mean-of-means 46302.185 ns, p95 range 22767..97585 ns
- fixtures matching expected reports: 6/6 (100.0%)
- fixtures with verifier-ok outcomes on every iteration: 2/6 (33.333%)
- issue codes observed in corpus: device_enrollment_expired, device_enrollment_not_yet_valid, future_timestamp, stale_timestamp
- policy coverage: signatures 6/6, registry 6/6, anchors 6/6, freshness 6/6, future-skew 5/6
- enrollment coverage: devices/fixture 1..3, windowed fixtures 2/6, mixed-status fixtures 1/6, unused registry entries 1/6, status totals active=7, revoked=1

| fixture | transport | active controls | records/iter | ok iters | ok rate % | match iters | match rate % | issue codes | throughput iter/s | latency mean ns | latency p95 ns | est. wire bytes | payload util. max % | payload margin bytes | records over budget | max payload excess bytes | total payload excess bytes | max frags/record | payload fit |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| lab-baseline-freshness-chain (`results/latest-verification-fixture.json`) | mqtt-qos1 | signatures, registry, anchors, monotonic, freshness, future-skew | 2 | 250 | 100.0 | 250 | 100.0 | none | 34222.174 | 28848.916 | 29888 | 728 | 73.633 | 135 | 0 | 0 | 0 | 1 | yes |
| lab-replay-window-expired (`results/replay-window-fixture.json`) | lorawan-uplink | signatures, registry, anchors, monotonic, freshness | 1 | 0 | 0.0 | 250 | 100.0 | stale_timestamp | 44780.991 | 21856.904 | 22767 | 341 | 512.5 | -264 | 1 | 264 | 264 | 6 | no |
| lab-future-skew-rejected (`results/future-skew-fixture.json`) | ble-gateway-fragmented | signatures, registry, anchors, monotonic, freshness, future-skew | 1 | 0 | 0.0 | 250 | 100.0 | future_timestamp | 43621.202 | 22442.516 | 23245 | 339 | 256.25 | -200 | 1 | 200 | 200 | 3 | no |
| lab-enrollment-expired-tail (`results/enrollment-expired-fixture.json`) | zigbee-mesh-uplink | signatures, registry, anchors, monotonic, freshness, future-skew | 3 | 0 | 0.0 | 250 | 100.0 | device_enrollment_expired | 17283.917 | 57247.96 | 70732 | 1204 | 158.984 | -151 | 3 | 151 | 391 | 2 | no |
| lab-asymmetric-enrollment-window (`results/asymmetric-enrollment-fixture.json`) | thread-border-router | signatures, registry, anchors, monotonic, freshness, future-skew | 3 | 0 | 0.0 | 250 | 100.0 | device_enrollment_not_yet_valid | 18285.819 | 54143.64 | 56762 | 1166 | 210.417 | -212 | 3 | 212 | 548 | 3 | no |
| lab-deep-fragmented-ok-chain (`results/deep-fragmented-fixture.json`) | ble-mesh-fragmented | signatures, registry, anchors, monotonic, freshness, future-skew | 5 | 250 | 100.0 | 250 | 100.0 | none | 10673.318 | 93273.172 | 97585 | 2796 | 314.444 | -386 | 5 | 386 | 1816 | 4 | no |
