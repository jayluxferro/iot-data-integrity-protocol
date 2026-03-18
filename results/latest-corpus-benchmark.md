# IoT verification benchmark corpus

- fixtures: 2
- iterations per fixture: 250
- warmup iterations: 20
- aggregate throughput (iter/s): min 35716.357, mean 41957.054, max 48197.751
- aggregate latency: mean-of-means 23975.802 ns, p95 range 21081..28788 ns
- fixtures matching expected reports: 2/2

| fixture | transport | records/iter | ok iters | match iters | throughput iter/s | latency mean ns | latency p95 ns | est. wire bytes | payload util. max % | payload margin bytes | max payload excess bytes | max frags/record | payload fit |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| lab-baseline-freshness-chain (`results/latest-verification-fixture.json`) | mqtt-qos1 | 2 | 250 | 250 | 35716.357 | 27640.964 | 28788 | 728 | 73.633 | 135 | 0 | 1 | yes |
| lab-replay-window-expired (`results/replay-window-fixture.json`) | lorawan-uplink | 1 | 0 | 250 | 48197.751 | 20310.64 | 21081 | 341 | 512.5 | -264 | 264 | 6 | no |
