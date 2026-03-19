# IoT verification benchmark corpus

- fixtures: 8
- iterations per fixture: 250
- warmup iterations: 20
- per-fixture record depth: min 1, mean 2.375, max 5 records/iteration
- aggregate throughput (iter/s): min 10904.271, mean 41564.197, max 136639.723
- aggregate latency: mean-of-means 40262.304 ns, p95 range 7140..93474 ns
- fixtures matching expected reports: 8/8 (100.0%)
- fixtures with verifier-ok outcomes on every iteration: 2/8 (25.0%)
- issue codes observed in corpus: device_enrollment_expired, device_enrollment_not_yet_valid, future_timestamp, non_monotonic_timestamp, stale_timestamp, untrusted_anchor
- issue coverage: fixtures with issues 6/8, issue codes/fixture 0..1, fixture counts device_enrollment_expired=1, device_enrollment_not_yet_valid=1, future_timestamp=1, non_monotonic_timestamp=1, stale_timestamp=1, untrusted_anchor=1
- policy coverage: signatures 8/8, registry 8/8, anchors 8/8, monotonic 8/8, freshness 8/8, future-skew 7/8
- enrollment coverage: devices/fixture 1..3, windowed fixtures 2/8, mixed-status fixtures 1/8, unused registry entries 1/8, status totals active=9, revoked=1

| fixture | transport | active controls | records/iter | ok iters | ok rate % | match iters | match rate % | issue codes | throughput iter/s | latency mean ns | latency p95 ns | est. wire bytes | payload util. max % | payload margin bytes | records over budget | max payload excess bytes | total payload excess bytes | max frags/record | payload fit |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| lab-baseline-freshness-chain (`results/latest-verification-fixture.json`) | mqtt-qos1 | signatures, registry, anchors, monotonic, freshness, future-skew | 2 | 250 | 100.0 | 250 | 100.0 | none | 35207.826 | 28029.96 | 29110 | 728 | 73.633 | 135 | 0 | 0 | 0 | 1 | yes |
| lab-replay-window-expired (`results/replay-window-fixture.json`) | lorawan-uplink | signatures, registry, anchors, monotonic, freshness | 1 | 0 | 0.0 | 250 | 100.0 | stale_timestamp | 46519.686 | 21028.664 | 21881 | 341 | 512.5 | -264 | 1 | 264 | 264 | 6 | no |
| lab-future-skew-rejected (`results/future-skew-fixture.json`) | ble-gateway-fragmented | signatures, registry, anchors, monotonic, freshness, future-skew | 1 | 0 | 0.0 | 250 | 100.0 | future_timestamp | 44905.2 | 21806.86 | 22476 | 339 | 256.25 | -200 | 1 | 200 | 200 | 3 | no |
| lab-enrollment-expired-tail (`results/enrollment-expired-fixture.json`) | zigbee-mesh-uplink | signatures, registry, anchors, monotonic, freshness, future-skew | 3 | 0 | 0.0 | 250 | 100.0 | device_enrollment_expired | 19208.957 | 51551.856 | 53336 | 1204 | 158.984 | -151 | 3 | 151 | 391 | 2 | no |
| lab-asymmetric-enrollment-window (`results/asymmetric-enrollment-fixture.json`) | thread-border-router | signatures, registry, anchors, monotonic, freshness, future-skew | 3 | 0 | 0.0 | 250 | 100.0 | device_enrollment_not_yet_valid | 18744.619 | 52824.648 | 54517 | 1166 | 210.417 | -212 | 3 | 212 | 548 | 3 | no |
| lab-deep-fragmented-ok-chain (`results/deep-fragmented-fixture.json`) | ble-mesh-fragmented | signatures, registry, anchors, monotonic, freshness, future-skew | 5 | 250 | 100.0 | 250 | 100.0 | none | 10904.271 | 91291.764 | 93474 | 2796 | 314.444 | -386 | 5 | 386 | 1816 | 4 | no |
| lab-non-monotonic-tail (`results/non-monotonic-fixture.json`) | private-5g-uplink | signatures, registry, anchors, monotonic, freshness, future-skew | 3 | 0 | 0.0 | 250 | 100.0 | non_monotonic_timestamp | 20383.292 | 48566.168 | 49871 | 1300 | 55.469 | 342 | 0 | 0 | 0 | 1 | yes |
| lab-untrusted-anchor-rejected (`results/untrusted-anchor-fixture.json`) | nb-iot-uplink | signatures, registry, anchors, monotonic, freshness, future-skew | 1 | 0 | 0.0 | 250 | 100.0 | untrusted_anchor | 136639.723 | 6998.512 | 7140 | 363 | 89.062 | 42 | 0 | 0 | 0 | 1 | yes |
