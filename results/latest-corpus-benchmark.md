# IoT verification benchmark corpus

- fixtures: 2
- iterations per fixture: 250
- warmup iterations: 20
- aggregate throughput (iter/s): min 36137.711, mean 41952.761, max 47767.81
- aggregate latency: mean-of-means 23899.756 ns, p95 range 21314..28412 ns
- fixtures matching expected reports: 2/2

| fixture | transport | records/iter | ok iters | match iters | throughput iter/s | latency mean ns | latency p95 ns | est. wire bytes | payload util. max % | payload margin bytes | max frags/record | payload fit |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| lab-baseline-freshness-chain (`results/latest-verification-fixture.json`) | mqtt-qos1 | 2 | 250 | 250 | 36137.711 | 27311.704 | 28412 | 728 | 73.633 | 135 | 1 | yes |
| lab-replay-window-expired (`results/replay-window-fixture.json`) | lorawan-uplink | 1 | 0 | 250 | 47767.81 | 20487.808 | 21314 | 341 | 512.5 | -264 | 6 | no |
