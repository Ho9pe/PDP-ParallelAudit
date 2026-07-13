#include <stdio.h>
#include <string.h>
#include "crypto/sha1.h"

int main(void) {
    struct { const char *in; const char *expect; } cases[] = {
        {"", "da39a3ee5e6b4b0d3255bfef95601890afd80709"},
        {"abc", "a9993e364706816aba3e25717850c26c9cd0d89d"},
        {"The quick brown fox jumps over the lazy dog", "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"},
        {"password", "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"},
    };
    int n = sizeof(cases)/sizeof(cases[0]);
    int fail = 0;
    for (int i = 0; i < n; i++) {
        char out[41];
        sha1_hash_string(cases[i].in, out);
        int ok = strcmp(out, cases[i].expect) == 0;
        if (!ok) fail++;
        printf("[%s] input=\"%s\"\n   got:      %s\n   expected: %s\n",
               ok ? "PASS" : "FAIL", cases[i].in, out, cases[i].expect);
    }
    printf("\n%d/%d passed\n", n - fail, n);
    return fail ? 1 : 0;
}
