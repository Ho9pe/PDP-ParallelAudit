/*
 * dictionary.h - Stage 1: dictionary attack against a wordlist file
 */
#ifndef DICTIONARY_H
#define DICTIONARY_H

#include "common.h"
#include <stddef.h>

typedef struct {
    int   found;            /* 1 if a match was found */
    char  password[256];    /* the cracked password, if found */
    long  words_tried;      /* number of words tested (approx for parallel) */
    double elapsed_seconds;
} attack_result_t;

/* Serial dictionary attack: scans wordlist top-to-bottom, stops at first match. */
attack_result_t dictionary_attack_serial(const char *wordlist_path,
                                          hash_type_t type,
                                          const char *target_hex);

/* Parallel dictionary attack: OpenMP parallel for over the loaded word array,
 * with an atomically-read found flag and a critical result-publication step. */
attack_result_t dictionary_attack_parallel(const char *wordlist_path,
                                            hash_type_t type,
                                            const char *target_hex,
                                            int num_threads);

#endif
