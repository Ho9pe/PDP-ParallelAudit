/*
 * common.h - shared types/utilities for ParallelAudit
 */

#ifndef COMMON_H
#define COMMON_H

#include <stdint.h>

typedef enum { HASH_MD5, HASH_SHA1 } hash_type_t;

/* Computes the hash of `candidate` using `type` and compares (case-insensitive)
 * against `target_hex`. Returns 1 on match, 0 otherwise. */
int hash_matches(const char *candidate, hash_type_t type, const char *target_hex);

/* Lowercases a hex string in place (so user input like uppercase hashes still match) */
void lowercase_str(char *s);

/* Validates exact-length hexadecimal hash input for the selected algorithm. */
int valid_hash_hex(const char *hex, hash_type_t type);

#endif
