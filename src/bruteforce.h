/*
 * bruteforce.h - Stage 2: brute-force attack over a charset, up to max_len
 */

#ifndef BRUTEFORCE_H
#define BRUTEFORCE_H

#include "common.h"
#include "dictionary.h"  /* reuse attack_result_t */

typedef enum { CHARSET_ALPHA, CHARSET_DIGIT, CHARSET_ALNUM, CHARSET_SPECIAL, CHARSET_ALL } charset_t;

/* Returns the literal character set string for a charset_t (lazy: alpha is
 * lowercase a-z only, to keep the search space tractable for a class demo). */
const char *charset_chars(charset_t cs);

/* Serial brute force: enumerates strings in the inclusive min_len..max_len
 * range over the charset, in lexicographic order, stops at first match. */
attack_result_t bruteforce_attack_serial(charset_t cs, int min_len, int max_len,
                                          hash_type_t type, const char *target_hex);

/* Parallel brute force: for each length L in the requested inclusive range,
 * the total search space (|charset|^L)
 * is indexed 0..N-1. An OpenMP `parallel for` distributes these indices across
 * threads; each thread converts its index to a candidate string independently
 * (no dependency between candidates), checks the hash, and reports via a
 * atomically-read found flag, same pattern as the dictionary attack. */
attack_result_t bruteforce_attack_parallel(charset_t cs, int min_len, int max_len,
                                            hash_type_t type, const char *target_hex,
                                            int num_threads);

#endif
