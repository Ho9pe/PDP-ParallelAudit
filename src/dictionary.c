/*
 * dictionary.c - Stage 1: dictionary attack
 *
 * Parallelization strategy:
 *   The wordlist is loaded fully into memory first (I/O is sequential,
 *   not part of the parallel region - that would be a false win).
 *   Then an OpenMP `parallel for` distributes word indices across threads.
 *   Each thread hashes its assigned words independently. Threads read a
 *   shared found flag atomically and use a critical section only to publish
 *   the discovered password. Other threads skip
 *   work once it's set, which approximates early termination since
 *   OpenMP's static `for` does not support a true early `break`.
 */

#include "dictionary.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _OPENMP
#include <omp.h>
#else
#include <time.h>
#endif

#define MAX_WORD_LEN 255

static void free_wordlist(char **words, long count);

/* Loads every line of the wordlist into a heap array of strings.
 * Returns the count, or -1 on file error. Caller must free each
 * string and the array itself. */
static long load_wordlist(const char *path, char ***out_words) {
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;

    long capacity = 1024;
    long count = 0;
    char **words = malloc(sizeof(char *) * (size_t)capacity);
    char line[MAX_WORD_LEN + 2];

    while (fgets(line, sizeof(line), fp)) {
        /* strip trailing newline/carriage return */
        size_t len = strlen(line);
        while (len > 0 && (line[len-1] == '\n' || line[len-1] == '\r')) {
            line[--len] = '\0';
        }
        if (len == 0) continue; /* skip blank lines */

        if (count >= capacity) {
            capacity *= 2;
            char **grown = realloc(words, sizeof(char *) * (size_t)capacity);
            if (!grown) {
                free_wordlist(words, count);
                fclose(fp);
                return -1;
            }
            words = grown;
        }
        words[count] = malloc(len + 1);
        if (!words[count]) {
            free_wordlist(words, count);
            fclose(fp);
            return -1;
        }
        memcpy(words[count], line, len + 1);
        count++;
    }
    fclose(fp);
    *out_words = words;
    return count;
}

static void free_wordlist(char **words, long count) {
    for (long i = 0; i < count; i++) free(words[i]);
    free(words);
}

attack_result_t dictionary_attack_serial(const char *wordlist_path,
                                          hash_type_t type,
                                          const char *target_hex) {
    attack_result_t result = {0, "", 0, 0.0};

    char **words;
    long count = load_wordlist(wordlist_path, &words);
    if (count < 0) {
        fprintf(stderr, "[dictionary_attack_serial] could not open wordlist: %s\n", wordlist_path);
        return result;
    }

#ifdef _OPENMP
    double start = omp_get_wtime();
#else
    clock_t start = clock();
#endif
    for (long i = 0; i < count; i++) {
        result.words_tried++;
        if (hash_matches(words[i], type, target_hex)) {
            result.found = 1;
            strncpy(result.password, words[i], sizeof(result.password) - 1);
            break;
        }
    }
#ifdef _OPENMP
    result.elapsed_seconds = omp_get_wtime() - start;
#else
    result.elapsed_seconds = (double)(clock() - start) / CLOCKS_PER_SEC;
#endif

    free_wordlist(words, count);
    return result;
}

attack_result_t dictionary_attack_parallel(const char *wordlist_path,
                                            hash_type_t type,
                                            const char *target_hex,
                                            int num_threads) {
    attack_result_t result = {0, "", 0, 0.0};

    char **words;
    long count = load_wordlist(wordlist_path, &words);
    if (count < 0) {
        fprintf(stderr, "[dictionary_attack_parallel] could not open wordlist: %s\n", wordlist_path);
        return result;
    }

    int found_flag = 0;
    char found_password[255] = "";
    long tried_total = 0;        /* shared counter via reduction */

#ifdef _OPENMP
    if (num_threads < 1) num_threads = 1;
    double t0 = omp_get_wtime();
#else
    clock_t t0c = clock();
#endif

    #pragma omp parallel for schedule(static) reduction(+:tried_total) num_threads(num_threads)
    for (long i = 0; i < count; i++) {
        /* cheap shared-state check first; skip remaining work once
         * some thread has already found the password */
        int already_found;
        #pragma omp atomic read
        already_found = found_flag;
        if (already_found) continue;

        tried_total++;

        if (hash_matches(words[i], type, target_hex)) {
            #pragma omp critical(found_flag_lock)
            {
                if (!found_flag) {
                    found_flag = 1;
                    strncpy(found_password, words[i], sizeof(found_password) - 1);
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

    free_wordlist(words, count);
    return result;
}
