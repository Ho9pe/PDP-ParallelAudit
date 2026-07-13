#include "common.h"
#include "crypto/md5.h"
#include "crypto/sha1.h"
#include <string.h>
#include <ctype.h>

void lowercase_str(char *s) {
    for (; *s; s++) *s = (char)tolower((unsigned char)*s);
}

int valid_hash_hex(const char *hex, hash_type_t type) {
    size_t expected = (type == HASH_MD5) ? 32u : 40u;
    if (strlen(hex) != expected) return 0;
    for (const unsigned char *p = (const unsigned char *)hex; *p; p++) {
        if (!isxdigit(*p)) return 0;
    }
    return 1;
}

int hash_matches(const char *candidate, hash_type_t type, const char *target_hex) {
    if (type == HASH_MD5) {
        char out[33];
        md5_hash_string(candidate, out);
        return strcmp(out, target_hex) == 0;
    } else {
        char out[41];
        sha1_hash_string(candidate, out);
        return strcmp(out, target_hex) == 0;
    }
}
