# IoT verification benchmark corpus

- fixtures: 2
- iterations per fixture: 250
- warmup iterations: 20
- aggregate throughput (iter/s): min 35029.573, mean 40554.397, max 46079.221
- aggregate latency: mean-of-means 24707.578 ns, p95 range 22046..29478 ns
- fixtures matching expected reports: 2/2

| fixture | records/iter | ok iters | match iters | throughput iter/s | latency mean ns | latency p95 ns |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| lab-baseline-freshness-chain (`results/latest-verification-fixture.json`) | 2 | 250 | 250 | 35029.573 | 28175.32 | 29478 |
| lab-replay-window-expired (`results/replay-window-fixture.json`) | 1 | 0 | 250 | 46079.221 | 21239.836 | 22046 |
