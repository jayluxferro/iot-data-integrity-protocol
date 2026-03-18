# IoT verification benchmark corpus

- fixtures: 2
- iterations per fixture: 250
- warmup iterations: 20
- aggregate throughput (iter/s): min 34783.233, mean 40131.889, max 45480.544
- aggregate latency: mean-of-means 24935.302 ns, p95 range 22469..30338 ns
- fixtures matching expected reports: 2/2 (100.0%)
- fixtures with verifier-ok outcomes on every iteration: 1/2 (50.0%)
- issue codes observed in corpus: stale_timestamp

| fixture | transport | records/iter | ok iters | ok rate % | match iters | match rate % | issue codes | throughput iter/s | latency mean ns | latency p95 ns | est. wire bytes | payload util. max % | payload margin bytes | records over budget | max payload excess bytes | total payload excess bytes | max frags/record | payload fit |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| lab-baseline-freshness-chain (`results/latest-verification-fixture.json`) | mqtt-qos1 | 2 | 250 | 100.0 | 250 | 100.0 | none | 34783.233 | 28364.852 | 30338 | 728 | 73.633 | 135 | 0 | 0 | 0 | 1 | yes |
| lab-replay-window-expired (`results/replay-window-fixture.json`) | lorawan-uplink | 1 | 0 | 0.0 | 250 | 100.0 | stale_timestamp | 45480.544 | 21505.752 | 22469 | 341 | 512.5 | -264 | 1 | 264 | 264 | 6 | no |
