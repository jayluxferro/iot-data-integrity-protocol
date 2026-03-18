# IoT verification benchmark corpus

- fixtures: 2
- iterations per fixture: 250
- warmup iterations: 20
- aggregate throughput (iter/s): min 35980.107, mean 41765.228, max 47550.349
- aggregate latency: mean-of-means 24027.426 ns, p95 range 21425..28587 ns
- fixtures matching expected reports: 2/2

| fixture | transport | records/iter | ok iters | match iters | throughput iter/s | latency mean ns | latency p95 ns | est. wire bytes | payload util. max % | payload margin bytes | records over budget | max payload excess bytes | total payload excess bytes | max frags/record | payload fit |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| lab-baseline-freshness-chain (`results/latest-verification-fixture.json`) | mqtt-qos1 | 2 | 250 | 250 | 35980.107 | 27450.16 | 28587 | 728 | 73.633 | 135 | 0 | 0 | 0 | 1 | yes |
| lab-replay-window-expired (`results/replay-window-fixture.json`) | lorawan-uplink | 1 | 0 | 250 | 47550.349 | 20604.692 | 21425 | 341 | 512.5 | -264 | 1 | 264 | 264 | 6 | no |
