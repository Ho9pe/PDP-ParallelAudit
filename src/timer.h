/*
 * timer.h - small helpers for printing the benchmark table used in the
 *           Performance Evaluation section of the report.
 */

#ifndef TIMER_H
#define TIMER_H

#include "dictionary.h"  /* for attack_result_t */

/* Prints a side-by-side serial vs parallel comparison row, with speedup. */
void print_comparison(const char *stage_name,
                       attack_result_t serial,
                       attack_result_t parallel,
                       int threads_used);

/* Runs and prints a 1/2/4/8-thread parallel benchmark sweep for a stage,
 * given a function pointer that runs the parallel attack with N threads.
 * Speedup is computed against the provided serial baseline time. */
typedef attack_result_t (*parallel_attack_fn)(int num_threads, void *ctx);

void run_benchmark_sweep(const char *stage_name,
                          double serial_seconds,
                          parallel_attack_fn fn,
                          void *ctx);

#endif
