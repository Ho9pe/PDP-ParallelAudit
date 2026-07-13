/*
 * bruteforce.c - Stage 2: brute-force attack
 *
 * Parallelization strategy:
 *   For a fixed candidate length L over a charset of size B, every
 *   candidate string corresponds 1:1 to a base-B number in [0, B^L).
 *   index_to_candidate() does that base conversion, which means the
 *   whole search space for length L can be flattened into a single
 *   integer range and handed to an OpenMP `parallel for` exactly like
 *   an array - no recursion, no shared mutable state between candidates,
 *   which is what makes brute force "embarrassingly parallel".
 *
 *   As in dictionary.c, threads read a shared found flag atomically and use
 *   a critical section only to publish a successful result.
 */

#include "bruteforce.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <limits.h>
#ifdef _OPENMP
#include <omp.h>
#endif

const char *charset_chars(charset_t cs) {
    switch (cs) {
        case CHARSET_ALPHA:   return "abcdefghijklmnopqrstuvwxyz";
        case CHARSET_DIGIT:   return "0123456789";
        case CHARSET_ALNUM:   return "abcdefghijklmnopqrstuvwxyz0123456789";
        case CHARSET_SPECIAL: return "!@#$%^&*()-_=+";
        case CHARSET_ALL:     return "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+";
        default:              return "abcdefghijklmnopqrstuvwxyz";
    }
}

/* Converts a base-B index into a length-L string over `chars` (B = strlen(chars)).
 * out must have space for at least L+1 bytes. */
static void index_to_candidate(unsigned long long index, int length,
                                const char *chars, int base, char *out) {
    for (int pos = length - 1; pos >= 0; pos--) {
        out[pos] = chars[index % (unsigned long long)base];
        index /= (unsigned long long)base;
    }
    out[length] = '\0';
}

static int search_space_size(int base, int length, long long *out) {
    unsigned long long space = 1;
    for (int i = 0; i < length; i++) {
        if (space > (unsigned long long)LLONG_MAX / (unsigned long long)base) return 0;
        space *= (unsigned long long)base;
    }
    *out = (long long)space;
    return 1;
}

attack_result_t bruteforce_attack_serial(charset_t cs, int min_len, int max_len,
                                          hash_type_t type, const char *target_hex) {
    attack_result_t result = {0, "", 0, 0.0};
    const char *chars = charset_chars(cs);
    int base = (int)strlen(chars);

#ifdef _OPENMP
    double start = omp_get_wtime();
#else
    clock_t start = clock();
#endif

    if (min_len < 1 || max_len < min_len || max_len >= 64) return result;

    for (int L = min_len; L <= max_len && !result.found; L++) {
        long long space;
        if (L >= 64 || !search_space_size(base, L, &space)) break;

        char candidate[64];
        for (long long idx = 0; idx < space; idx++) {
            index_to_candidate((unsigned long long)idx, L, chars, base, candidate);
            result.words_tried++;
            if (hash_matches(candidate, type, target_hex)) {
                result.found = 1;
                strncpy(result.password, candidate, sizeof(result.password) - 1);
                break;
            }
        }
    }

#ifdef _OPENMP
    result.elapsed_seconds = omp_get_wtime() - start;
#else
    result.elapsed_seconds = (double)(clock() - start) / CLOCKS_PER_SEC;
#endif
    return result;
}

attack_result_t bruteforce_attack_parallel(charset_t cs, int min_len, int max_len,
                                            hash_type_t type, const char *target_hex,
                                            int num_threads) {
    attack_result_t result = {0, "", 0, 0.0};
    const char *chars = charset_chars(cs);
    int base = (int)strlen(chars);

    int found_flag = 0;
    char found_password[255] = "";
    long long tried_total = 0;

#ifdef _OPENMP
    if (num_threads < 1) num_threads = 1;
    double t0 = omp_get_wtime();
#else
    clock_t t0c = clock();
#endif

    if (min_len < 1 || max_len < min_len || max_len >= 64) return result;

    for (int L = min_len; L <= max_len && !found_flag; L++) {
        long long space_signed;
        if (L >= 64 || !search_space_size(base, L, &space_signed)) break;

        #pragma omp parallel for schedule(static) reduction(+:tried_total) num_threads(num_threads)
        for (long long idx = 0; idx < space_signed; idx++) {
            int already_found;
            #pragma omp atomic read
            already_found = found_flag;
            if (already_found) continue;

            char candidate[64];
            index_to_candidate((unsigned long long)idx, L, chars, base, candidate);
            tried_total++;

            if (hash_matches(candidate, type, target_hex)) {
                #pragma omp critical(bf_found_flag_lock)
                {
                    if (!found_flag) {
                        found_flag = 1;
                        strncpy(found_password, candidate, sizeof(found_password) - 1);
                    }
                }
            }
        }
    }

#ifdef _OPENMP
    double t1 = omp_get_wtime();
    result.elapsed_seconds = t1 - t0;
#else
    clock_t t1c = clock();
    result.elapsed_seconds = (double)(t1c - t0c) / CLOCKS_PER_SEC;
#endif

    result.found = found_flag;
    result.words_tried = tried_total;
    if (found_flag) {
        strncpy(result.password, found_password, sizeof(result.password) - 1);
        result.password[sizeof(result.password) - 1] = '\0';
    }

    return result;
}
