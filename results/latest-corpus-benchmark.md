# IoT verification benchmark corpus

- fixtures: 10
- iterations per fixture: 250
- warmup iterations: 20
- per-fixture record depth: min 1, mean 2.1, max 5 records/iteration
- aggregate throughput (iter/s): min 4721.902, mean 26171.321, max 69074.207
- aggregate latency: mean-of-means 79322.624 ns, p95 range 14058..220915 ns
- fixtures matching expected reports: 10/10 (100.0%)
- fixtures with verifier-ok outcomes on every iteration: 2/10 (20.0%)
- issue codes observed in corpus: device_enrollment_expired, device_enrollment_not_yet_valid, future_timestamp, key_id_mismatch, missing_signature, non_monotonic_timestamp, stale_timestamp, untrusted_anchor
- issue coverage: fixtures with issues 8/10, issue codes/fixture 0..1, fixture counts device_enrollment_expired=1, device_enrollment_not_yet_valid=1, future_timestamp=1, key_id_mismatch=1, missing_signature=1, non_monotonic_timestamp=1, stale_timestamp=1, untrusted_anchor=1
- policy coverage: signatures 10/10, registry 10/10, anchors 10/10, monotonic 9/10, freshness 9/10, future-skew 8/10
- enrollment coverage: devices/fixture 1..3, windowed fixtures 2/10, mixed-status fixtures 1/10, unused registry entries 1/10, status totals active=11, revoked=1

| fixture | transport | active controls | records/iter | ok iters | ok rate % | match iters | match rate % | issue codes | throughput iter/s | latency mean ns | latency p95 ns | est. wire bytes | payload util. max % | payload margin bytes | records over budget | max payload excess bytes | total payload excess bytes | max frags/record | payload fit |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| lab-baseline-freshness-chain (`results/latest-verification-fixture.json`) | mqtt-qos1 | signatures, registry, anchors, monotonic, freshness, future-skew | 2 | 250 | 100.0 | 250 | 100.0 | none | 14234.392 | 69345.02 | 79150 | 728 | 73.633 | 135 | 0 | 0 | 0 | 1 | yes |
| lab-replay-window-expired (`results/replay-window-fixture.json`) | lorawan-uplink | signatures, registry, anchors, monotonic, freshness | 1 | 0 | 0.0 | 250 | 100.0 | stale_timestamp | 19499.244 | 50194.852 | 59100 | 341 | 512.5 | -264 | 1 | 264 | 264 | 6 | no |
| lab-future-skew-rejected (`results/future-skew-fixture.json`) | ble-gateway-fragmented | signatures, registry, anchors, monotonic, freshness, future-skew | 1 | 0 | 0.0 | 250 | 100.0 | future_timestamp | 19191.023 | 50989.312 | 59284 | 339 | 256.25 | -200 | 1 | 200 | 200 | 3 | no |
| lab-enrollment-expired-tail (`results/enrollment-expired-fixture.json`) | zigbee-mesh-uplink | signatures, registry, anchors, monotonic, freshness, future-skew | 3 | 0 | 0.0 | 250 | 100.0 | device_enrollment_expired | 8058.098 | 122991.108 | 133515 | 1204 | 158.984 | -151 | 3 | 151 | 391 | 2 | no |
| lab-asymmetric-enrollment-window (`results/asymmetric-enrollment-fixture.json`) | thread-border-router | signatures, registry, anchors, monotonic, freshness, future-skew | 3 | 0 | 0.0 | 250 | 100.0 | device_enrollment_not_yet_valid | 7938.489 | 124838.828 | 134614 | 1166 | 210.417 | -212 | 3 | 212 | 548 | 3 | no |
| lab-deep-fragmented-ok-chain (`results/deep-fragmented-fixture.json`) | ble-mesh-fragmented | signatures, registry, anchors, monotonic, freshness, future-skew | 5 | 250 | 100.0 | 250 | 100.0 | none | 4721.902 | 210799.012 | 220915 | 2796 | 314.444 | -386 | 5 | 386 | 1816 | 4 | no |
| lab-non-monotonic-tail (`results/non-monotonic-fixture.json`) | private-5g-uplink | signatures, registry, anchors, monotonic, freshness, future-skew | 3 | 0 | 0.0 | 250 | 100.0 | non_monotonic_timestamp | 8557.136 | 115720.756 | 126335 | 1300 | 55.469 | 342 | 0 | 0 | 0 | 1 | yes |
| lab-untrusted-anchor-rejected (`results/untrusted-anchor-fixture.json`) | nb-iot-uplink | signatures, registry, anchors, monotonic, freshness, future-skew | 1 | 0 | 0.0 | 250 | 100.0 | untrusted_anchor | 53973.776 | 17714.46 | 17959 | 363 | 89.062 | 42 | 0 | 0 | 0 | 1 | yes |
| lab-key-id-mismatch-rejected (`results/key-id-mismatch-fixture.json`) | coap-udp-uplink | signatures, registry, anchors, monotonic, freshness, future-skew | 1 | 0 | 0.0 | 250 | 100.0 | key_id_mismatch | 56464.942 | 16890.556 | 17422 | 327 | 82.031 | 69 | 0 | 0 | 0 | 1 | yes |
| lab-missing-signature-rejected (`results/missing-signature-fixture.json`) | ble-gatt-uplink | signatures, registry, anchors | 1 | 0 | 0.0 | 250 | 100.0 | missing_signature | 69074.207 | 13742.332 | 14058 | 265 | 158.125 | -93 | 1 | 93 | 93 | 2 | no |
