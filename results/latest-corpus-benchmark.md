# IoT verification benchmark corpus

- fixtures: 2
- iterations per fixture: 250
- warmup iterations: 20
- aggregate throughput (iter/s): min 36725.145, mean 42360.1, max 47995.055
- aggregate latency: mean-of-means 23628.36 ns, p95 range 21264..28081 ns
- fixtures matching expected reports: 2/2

| fixture | transport | records/iter | ok iters | match iters | throughput iter/s | latency mean ns | latency p95 ns | est. wire bytes | payload fit |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| lab-baseline-freshness-chain (`results/latest-verification-fixture.json`) | mqtt-qos1 | 2 | 250 | 250 | 36725.145 | 26874.7 | 28081 | 728 | yes |
| lab-replay-window-expired (`results/replay-window-fixture.json`) | lorawan-uplink | 1 | 0 | 250 | 47995.055 | 20382.02 | 21264 | 341 | no |
