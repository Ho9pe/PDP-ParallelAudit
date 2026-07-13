/*
 * main.c
 *
 * Flow:
 *   1. Get/generate a target hash.
 *   2. Run Stage 1 (dictionary attack): serial, then parallel, print comparison.
 *   3. If not found, run Stage 2 (brute force): serial, then parallel, print comparison.
 *   4. Optionally run a 1/2/4/8-thread benchmark sweep on whichever stage cracked it.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#ifdef _OPENMP
#include <omp.h>
#endif

#include "common.h"
#include "dictionary.h"
#include "bruteforce.h"
#include "timer.h"
#include "crypto/md5.h"
#include "crypto/sha1.h"

#define WORDLIST_PATH "data/wordlist.txt"

static void print_banner(void) {
    printf("===========================================\n");
    printf("   ParallelAudit (core) - OpenMP Password Auditor\n");
    printf("   CSE 4211 - Parallel & Distributed Processing\n");
    printf("===========================================\n");
#ifdef _OPENMP
    printf("OpenMP enabled. Max available threads: %d\n", omp_get_max_threads());
#else
    printf("OpenMP NOT enabled (compiled without -fopenmp). Parallel sections will run serially.\n");
#endif
}

static int read_line(char *buf, size_t bufsize) {
    if (!fgets(buf, (int)bufsize, stdin)) return 0;
    size_t len = strlen(buf);
    while (len > 0 && (buf[len-1] == '\n' || buf[len-1] == '\r')) buf[--len] = '\0';
    return 1;
}

static int read_positive_int(const char *text, int fallback, int maximum) {
    char *end;
    long value;
    if (!text[0]) return fallback;
    value = strtol(text, &end, 10);
    if (*end != '\0' || value < 1 || value > maximum) return fallback;
    return (int)value;
}

static charset_t choose_charset(void) {
    printf("Choose charset for brute force:\n");
    printf("  1) alpha (a-z)\n  2) digit (0-9)\n  3) alnum (a-z, 0-9)\n  4) special\n  5) all\n");
    printf("Choice [1-5, default 1]: ");
    char line[16];
    if (!read_line(line, sizeof(line)) || strlen(line) == 0) return CHARSET_ALPHA;
    int c = atoi(line);
    switch (c) {
        case 2: return CHARSET_DIGIT;
        case 3: return CHARSET_ALNUM;
        case 4: return CHARSET_SPECIAL;
        case 5: return CHARSET_ALL;
        default: return CHARSET_ALPHA;
    }
}

/* small wrapper struct + function so brute force fits the benchmark sweep's
 * function-pointer signature (threads, ctx) -> attack_result_t */
typedef struct {
    charset_t cs;
    int min_len;
    int max_len;
    hash_type_t type;
    const char *target_hex;
} bf_ctx_t;

static attack_result_t bf_sweep_fn(int threads, void *ctx_void) {
    bf_ctx_t *ctx = (bf_ctx_t *)ctx_void;
    return bruteforce_attack_parallel(ctx->cs, ctx->min_len, ctx->max_len,
                                      ctx->type, ctx->target_hex, threads);
}

typedef struct {
    const char *wordlist_path;
    hash_type_t type;
    const char *target_hex;
} dict_ctx_t;

static attack_result_t dict_sweep_fn(int threads, void *ctx_void) {
    dict_ctx_t *ctx = (dict_ctx_t *)ctx_void;
    return dictionary_attack_parallel(ctx->wordlist_path, ctx->type, ctx->target_hex, threads);
}

int main(void) {
    print_banner();

    char target_hex[256];
    char hash_choice[8];
    hash_type_t type;

    printf("\n--- Step 1: Target hash ---\n");
    printf("1) Enter a hash directly\n2) Generate a hash from plaintext (Hash Generator)\n");
    printf("Choice [1-2]: ");
    read_line(hash_choice, sizeof(hash_choice));

    printf("Hash type - 1) MD5  2) SHA1 [1-2]: ");
    char type_choice[8];
    read_line(type_choice, sizeof(type_choice));
    type = (atoi(type_choice) == 2) ? HASH_SHA1 : HASH_MD5;

    if (atoi(hash_choice) == 2) {
        char plaintext[256];
        printf("Enter plaintext to hash: ");
        read_line(plaintext, sizeof(plaintext));
        if (type == HASH_MD5) {
            char out[33];
            md5_hash_string(plaintext, out);
            strncpy(target_hex, out, sizeof(target_hex) - 1);
        } else {
            char out[41];
            sha1_hash_string(plaintext, out);
            strncpy(target_hex, out, sizeof(target_hex) - 1);
        }
        printf("Generated %s hash: %s\n", type == HASH_MD5 ? "MD5" : "SHA1", target_hex);
    } else {
        printf("Enter target hash (hex): ");
        if (!read_line(target_hex, sizeof(target_hex))) return 1;
        lowercase_str(target_hex);
        if (!valid_hash_hex(target_hex, type)) {
            fprintf(stderr, "Invalid %s hash: expected exactly %d hexadecimal characters.\n",
                    type == HASH_MD5 ? "MD5" : "SHA1",
                    type == HASH_MD5 ? 32 : 40);
            return 1;
        }
    }

    int num_threads = 4;
    printf("\nThread count to use for parallel runs [default 4]: ");
    char thread_line[16];
    if (read_line(thread_line, sizeof(thread_line)) && strlen(thread_line) > 0) {
        num_threads = read_positive_int(thread_line, 4, 1024);
    }

    /* ---------------- Stage 1: Dictionary attack ---------------- */
    printf("\n--- Stage 1: Dictionary Attack (%s) ---\n", WORDLIST_PATH);
    attack_result_t dict_serial = dictionary_attack_serial(WORDLIST_PATH, type, target_hex);
    attack_result_t dict_parallel = dictionary_attack_parallel(WORDLIST_PATH, type, target_hex, num_threads);
    print_comparison("Stage 1: Dictionary Attack", dict_serial, dict_parallel, num_threads);

    int cracked = dict_serial.found || dict_parallel.found;
    const char *cracked_password = dict_serial.found ? dict_serial.password : dict_parallel.password;
    const char *cracked_stage = cracked ? "Dictionary" : NULL;

    /* ---------------- Stage 2: Brute force (only if dictionary failed) ---------------- */
    attack_result_t bf_serial = {0,"",0,0.0};
    attack_result_t bf_parallel = {0,"",0,0.0};
    charset_t cs = CHARSET_ALPHA;
    int min_len = 1;
    int max_len = 4;

    if (!cracked) {
        printf("\nDictionary attack did not find the password.\n");
        cs = choose_charset();
        printf("Minimum brute-force length [default 1]: ");
        char min_len_line[16];
        if (read_line(min_len_line, sizeof(min_len_line))) {
            min_len = read_positive_int(min_len_line, 1, 63);
        }
        printf("Maximum brute-force length [default 4]: ");
        char max_len_line[16];
        if (read_line(max_len_line, sizeof(max_len_line))) {
            max_len = read_positive_int(max_len_line, 4, 63);
        }
        if (max_len < min_len) {
            fprintf(stderr, "Invalid length range: maximum (%d) must be at least minimum (%d).\n",
                    max_len, min_len);
            return 1;
        }

        printf("\n--- Stage 2: Brute Force Attack (charset size=%zu, lengths=%d..%d) ---\n",
               strlen(charset_chars(cs)), min_len, max_len);
        printf("Warning: brute force search space grows as base^length; large charsets/lengths will be slow.\n");

        bf_serial = bruteforce_attack_serial(cs, min_len, max_len, type, target_hex);
        bf_parallel = bruteforce_attack_parallel(cs, min_len, max_len,
                                                 type, target_hex, num_threads);
        print_comparison("Stage 2: Brute Force Attack", bf_serial, bf_parallel, num_threads);

        cracked = bf_serial.found || bf_parallel.found;
        cracked_password = bf_serial.found ? bf_serial.password : bf_parallel.password;
        cracked_stage = "Brute Force";
    }

    /* ---------------- Summary ---------------- */
    printf("\n=========== SUMMARY ===========\n");
    if (cracked) {
        printf("Password CRACKED: \"%s\"  (found by: %s stage)\n", cracked_password, cracked_stage);
    } else {
        printf("Password NOT found within the configured search space.\n");
        printf("Try a larger max length, a different charset, or a larger wordlist.\n");
    }

    /* ---------------- Optional benchmark sweep ---------------- */
    printf("\nRun 1/2/4/8-thread benchmark sweep on the stage that succeeded? (y/n): ");
    char sweep_choice[8];
    read_line(sweep_choice, sizeof(sweep_choice));
    if ((sweep_choice[0] == 'y' || sweep_choice[0] == 'Y') && cracked) {
        if (strcmp(cracked_stage, "Dictionary") == 0) {
            dict_ctx_t ctx = { WORDLIST_PATH, type, target_hex };
            run_benchmark_sweep("Dictionary Attack", dict_serial.elapsed_seconds, dict_sweep_fn, &ctx);
        } else if (strcmp(cracked_stage, "Brute Force") == 0) {
            bf_ctx_t ctx = { cs, min_len, max_len, type, target_hex };
            run_benchmark_sweep("Brute Force Attack", bf_serial.elapsed_seconds, bf_sweep_fn, &ctx);
        }
    } else if ((sweep_choice[0] == 'y' || sweep_choice[0] == 'Y') && !cracked) {
        printf("Nothing was cracked, so there is no successful stage to benchmark.\n");
    }

    printf("\nDone.\n");
    return 0;
}
