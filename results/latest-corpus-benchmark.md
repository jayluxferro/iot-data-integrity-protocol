# IoT verification benchmark corpus

- fixtures: 2
- iterations per fixture: 250
- warmup iterations: 20
- aggregate throughput (iter/s): min 35530.795, mean 41321.085, max 47111.375
- aggregate latency: mean-of-means 24270.612 ns, p95 range 21886..29165 ns
- fixtures matching expected reports: 2/2

| fixture | transport | records/iter | ok iters | match iters | throughput iter/s | latency mean ns | latency p95 ns | est. wire bytes | payload util. max % | payload margin bytes | payload fit |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| lab-baseline-freshness-chain (`results/latest-verification-fixture.json`) | mqtt-qos1 | 2 | 250 | 250 | 35530.795 | 27762.564 | 29165 | 728 | 73.633 | 135 | yes |
| lab-replay-window-expired (`results/replay-window-fixture.json`) | lorawan-uplink | 1 | 0 | 250 | 47111.375 | 20778.66 | 21886 | 341 | 512.5 | -264 | no |
