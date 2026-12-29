#ifndef BENCH_TYPES_H
#define BENCH_TYPES_H
typedef struct {
    double mean_us;
    double stdev_us;
    double min_us;
    double max_us;
    double p50_us;
    double p95_us;
} Stats;
#endif
