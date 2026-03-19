# IoT verification benchmark corpus

- fixtures: 7
- iterations per fixture: 250
- warmup iterations: 20
- per-fixture record depth: min 1, mean 2.286, max 5 records/iteration
- aggregate throughput (iter/s): min 10911.056, mean 45071.789, max 140741.358
- aggregate latency: mean-of-means 39217.21 ns, p95 range 6960..93213 ns
- fixtures matching expected reports: 7/7 (100.0%)
- fixtures with verifier-ok outcomes on every iteration: 2/7 (28.571%)
- issue codes observed in corpus: device_enrollment_expired, device_enrollment_not_yet_valid, future_timestamp, stale_timestamp, untrusted_anchor
- issue coverage: fixtures with issues 5/7, issue codes/fixture 0..1, fixture counts device_enrollment_expired=1, device_enrollment_not_yet_valid=1, future_timestamp=1, stale_timestamp=1, untrusted_anchor=1
- policy coverage: signatures 7/7, registry 7/7, anchors 7/7, monotonic 7/7, freshness 7/7, future-skew 6/7
- enrollment coverage: devices/fixture 1..3, windowed fixtures 2/7, mixed-status fixtures 1/7, unused registry entries 1/7, status totals active=8, revoked=1

| fixture | transport | active controls | records/iter | ok iters | ok rate % | match iters | match rate % | issue codes | throughput iter/s | latency mean ns | latency p95 ns | est. wire bytes | payload util. max % | payload margin bytes | records over budget | max payload excess bytes | total payload excess bytes | max frags/record | payload fit |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| lab-baseline-freshness-chain (`results/latest-verification-fixture.json`) | mqtt-qos1 | signatures, registry, anchors, monotonic, freshness, future-skew | 2 | 250 | 100.0 | 250 | 100.0 | none | 35130.65 | 28087.788 | 29138 | 728 | 73.633 | 135 | 0 | 0 | 0 | 1 | yes |
| lab-replay-window-expired (`results/replay-window-fixture.json`) | lorawan-uplink | signatures, registry, anchors, monotonic, freshness | 1 | 0 | 0.0 | 250 | 100.0 | stale_timestamp | 46175.752 | 21184.856 | 22034 | 341 | 512.5 | -264 | 1 | 264 | 264 | 6 | no |
| lab-future-skew-rejected (`results/future-skew-fixture.json`) | ble-gateway-fragmented | signatures, registry, anchors, monotonic, freshness, future-skew | 1 | 0 | 0.0 | 250 | 100.0 | future_timestamp | 45026.669 | 21724.64 | 22757 | 339 | 256.25 | -200 | 1 | 200 | 200 | 3 | no |
| lab-enrollment-expired-tail (`results/enrollment-expired-fixture.json`) | zigbee-mesh-uplink | signatures, registry, anchors, monotonic, freshness, future-skew | 3 | 0 | 0.0 | 250 | 100.0 | device_enrollment_expired | 18889.683 | 52394.76 | 54053 | 1204 | 158.984 | -151 | 3 | 151 | 391 | 2 | no |
| lab-asymmetric-enrollment-window (`results/asymmetric-enrollment-fixture.json`) | thread-border-router | signatures, registry, anchors, monotonic, freshness, future-skew | 3 | 0 | 0.0 | 250 | 100.0 | device_enrollment_not_yet_valid | 18627.353 | 53109.876 | 54609 | 1166 | 210.417 | -212 | 3 | 212 | 548 | 3 | no |
| lab-deep-fragmented-ok-chain (`results/deep-fragmented-fixture.json`) | ble-mesh-fragmented | signatures, registry, anchors, monotonic, freshness, future-skew | 5 | 250 | 100.0 | 250 | 100.0 | none | 10911.056 | 91219.068 | 93213 | 2796 | 314.444 | -386 | 5 | 386 | 1816 | 4 | no |
| lab-untrusted-anchor-rejected (`results/untrusted-anchor-fixture.json`) | nb-iot-uplink | signatures, registry, anchors, monotonic, freshness, future-skew | 1 | 0 | 0.0 | 250 | 100.0 | untrusted_anchor | 140741.358 | 6799.484 | 6960 | 363 | 89.062 | 42 | 0 | 0 | 0 | 1 | yes |
