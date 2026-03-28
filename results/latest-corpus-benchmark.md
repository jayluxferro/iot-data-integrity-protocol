# IoT verification benchmark corpus

- fixtures: 9
- iterations per fixture: 250
- warmup iterations: 20
- per-fixture record depth: min 1, mean 2.222, max 5 records/iteration
- aggregate throughput (iter/s): min 11944.695, mean 57318.741, max 155866.18
- aggregate latency: mean-of-means 33932.134 ns, p95 range 6320..84951 ns
- fixtures matching expected reports: 9/9 (100.0%)
- fixtures with verifier-ok outcomes on every iteration: 2/9 (22.222%)
- issue codes observed in corpus: device_enrollment_expired, device_enrollment_not_yet_valid, future_timestamp, key_id_mismatch, non_monotonic_timestamp, stale_timestamp, untrusted_anchor
- issue coverage: fixtures with issues 7/9, issue codes/fixture 0..1, fixture counts device_enrollment_expired=1, device_enrollment_not_yet_valid=1, future_timestamp=1, key_id_mismatch=1, non_monotonic_timestamp=1, stale_timestamp=1, untrusted_anchor=1
- policy coverage: signatures 9/9, registry 9/9, anchors 9/9, monotonic 9/9, freshness 9/9, future-skew 8/9
- enrollment coverage: devices/fixture 1..3, windowed fixtures 2/9, mixed-status fixtures 1/9, unused registry entries 1/9, status totals active=10, revoked=1

| fixture | transport | active controls | records/iter | ok iters | ok rate % | match iters | match rate % | issue codes | throughput iter/s | latency mean ns | latency p95 ns | est. wire bytes | payload util. max % | payload margin bytes | records over budget | max payload excess bytes | total payload excess bytes | max frags/record | payload fit |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| lab-baseline-freshness-chain (`results/latest-verification-fixture.json`) | mqtt-qos1 | signatures, registry, anchors, monotonic, freshness, future-skew | 2 | 250 | 100.0 | 250 | 100.0 | none | 36343.77 | 27156.28 | 28683 | 728 | 73.633 | 135 | 0 | 0 | 0 | 1 | yes |
| lab-replay-window-expired (`results/replay-window-fixture.json`) | lorawan-uplink | signatures, registry, anchors, monotonic, freshness | 1 | 0 | 0.0 | 250 | 100.0 | stale_timestamp | 49658.351 | 19713.1 | 20857 | 341 | 512.5 | -264 | 1 | 264 | 264 | 6 | no |
| lab-future-skew-rejected (`results/future-skew-fixture.json`) | ble-gateway-fragmented | signatures, registry, anchors, monotonic, freshness, future-skew | 1 | 0 | 0.0 | 250 | 100.0 | future_timestamp | 48406.244 | 20228.92 | 21286 | 339 | 256.25 | -200 | 1 | 200 | 200 | 3 | no |
| lab-enrollment-expired-tail (`results/enrollment-expired-fixture.json`) | zigbee-mesh-uplink | signatures, registry, anchors, monotonic, freshness, future-skew | 3 | 0 | 0.0 | 250 | 100.0 | device_enrollment_expired | 20433.591 | 48477.896 | 49920 | 1204 | 158.984 | -151 | 3 | 151 | 391 | 2 | no |
| lab-asymmetric-enrollment-window (`results/asymmetric-enrollment-fixture.json`) | thread-border-router | signatures, registry, anchors, monotonic, freshness, future-skew | 3 | 0 | 0.0 | 250 | 100.0 | device_enrollment_not_yet_valid | 20161.646 | 49106.232 | 50822 | 1166 | 210.417 | -212 | 3 | 212 | 548 | 3 | no |
| lab-deep-fragmented-ok-chain (`results/deep-fragmented-fixture.json`) | ble-mesh-fragmented | signatures, registry, anchors, monotonic, freshness, future-skew | 5 | 250 | 100.0 | 250 | 100.0 | none | 11944.695 | 83351.176 | 84951 | 2796 | 314.444 | -386 | 5 | 386 | 1816 | 4 | no |
| lab-non-monotonic-tail (`results/non-monotonic-fixture.json`) | private-5g-uplink | signatures, registry, anchors, monotonic, freshness, future-skew | 3 | 0 | 0.0 | 250 | 100.0 | non_monotonic_timestamp | 22071.777 | 44853.632 | 46959 | 1300 | 55.469 | 342 | 0 | 0 | 0 | 1 | yes |
| lab-untrusted-anchor-rejected (`results/untrusted-anchor-fixture.json`) | nb-iot-uplink | signatures, registry, anchors, monotonic, freshness, future-skew | 1 | 0 | 0.0 | 250 | 100.0 | untrusted_anchor | 150982.412 | 6343.028 | 6536 | 363 | 89.062 | 42 | 0 | 0 | 0 | 1 | yes |
| lab-key-id-mismatch-rejected (`results/key-id-mismatch-fixture.json`) | coap-udp-uplink | signatures, registry, anchors, monotonic, freshness, future-skew | 1 | 0 | 0.0 | 250 | 100.0 | key_id_mismatch | 155866.18 | 6158.944 | 6320 | 327 | 82.031 | 69 | 0 | 0 | 0 | 1 | yes |
