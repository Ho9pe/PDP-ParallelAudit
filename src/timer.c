/*
 * timer.c - benchmark table + ASCII speedup graph printing
 */

#include "timer.h"
#include <stdio.h>
#include <stdlib.h>

#define BENCHMARK_REPEATS 5

static int compare_doubles(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

void print_comparison(const char *stage_name,
                       attack_result_t serial,
                       attack_result_t parallel,
                       int threads_used) {
    double speedup = (parallel.elapsed_seconds > 0.0)
                      ? serial.elapsed_seconds / parallel.elapsed_seconds
                      : 0.0;
    double efficiency = (threads_used > 0) ? speedup / threads_used : 0.0;

    printf("\n----- %s -----\n", stage_name);
    printf("%-12s %-10s %-14s %-10s\n", "Version", "Time(s)", "WordsTried", "Result");
    printf("%-12s %-10.6f %-14ld %-10s\n", "Serial", serial.elapsed_seconds,
           serial.words_tried, serial.found ? serial.password : "not found");
    printf("%-12s %-10.6f %-14ld %-10s\n", "Parallel", parallel.elapsed_seconds,
           parallel.words_tried, parallel.found ? parallel.password : "not found");
    printf("Serial rate  : %.0f hashes/s\n",
           serial.elapsed_seconds > 0.0 ? serial.words_tried / serial.elapsed_seconds : 0.0);
    printf("Parallel rate: %.0f hashes/s\n",
           parallel.elapsed_seconds > 0.0 ? parallel.words_tried / parallel.elapsed_seconds : 0.0);
    printf("Threads used : %d\n", threads_used);
    printf("Speedup      : %.3fx\n", speedup);
    printf("Efficiency   : %.3f (speedup / threads)\n", efficiency);
}

void run_benchmark_sweep(const char *stage_name,
                          double serial_seconds,
                          parallel_attack_fn fn,
                          void *ctx) {
    int thread_counts[] = {1, 2, 4, 8};
    int n = (int)(sizeof(thread_counts) / sizeof(thread_counts[0]));

    double speedups[4];
    printf("\n===== Benchmark sweep: %s =====\n", stage_name);
    printf("Each result is the median of %d measured runs after one warm-up.\n", BENCHMARK_REPEATS);
    printf("%-10s %-12s %-10s %-12s %-14s\n",
           "Threads", "Median(s)", "Speedup", "Efficiency", "Hashes/s");

    for (int i = 0; i < n; i++) {
        double samples[BENCHMARK_REPEATS];
        long work[BENCHMARK_REPEATS];
        (void)fn(thread_counts[i], ctx);
        for (int r = 0; r < BENCHMARK_REPEATS; r++) {
            attack_result_t result = fn(thread_counts[i], ctx);
            samples[r] = result.elapsed_seconds;
            work[r] = result.words_tried;
        }
        double sorted[BENCHMARK_REPEATS];
        for (int r = 0; r < BENCHMARK_REPEATS; r++) sorted[r] = samples[r];
        qsort(sorted, BENCHMARK_REPEATS, sizeof(sorted[0]), compare_doubles);
        double median = sorted[BENCHMARK_REPEATS / 2];
        int median_index = 0;
        for (int r = 1; r < BENCHMARK_REPEATS; r++) {
            double current_delta = samples[r] > median ? samples[r] - median : median - samples[r];
            double best_delta = samples[median_index] > median
                              ? samples[median_index] - median : median - samples[median_index];
            if (current_delta < best_delta) median_index = r;
        }
        double speedup = (median > 0.0) ? serial_seconds / median : 0.0;
        double efficiency = speedup / thread_counts[i];
        double rate = median > 0.0 ? work[median_index] / median : 0.0;
        speedups[i] = speedup;
        printf("%-10d %-12.6f %-10.3f %-12.3f %-14.0f\n",
               thread_counts[i], median, speedup, efficiency, rate);
    }

    /* simple ASCII bar graph of speedup, scaled to a max width of 50 chars */
    double max_speedup = 0.0;
    for (int i = 0; i < n; i++) if (speedups[i] > max_speedup) max_speedup = speedups[i];
    if (max_speedup <= 0.0) max_speedup = 1.0;

    printf("\nSpeedup graph (scaled, max=%.2fx):\n", max_speedup);
    for (int i = 0; i < n; i++) {
        int bar_len = (int)((speedups[i] / max_speedup) * 50.0);
        printf("%2d thread(s) | ", thread_counts[i]);
        for (int b = 0; b < bar_len; b++) putchar('#');
        printf(" %.3fx\n", speedups[i]);
    }
}
