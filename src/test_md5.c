#include <stdio.h>
#include <string.h>
#include "crypto/md5.h"

int main(void) {
    struct { const char *in; const char *expect; } cases[] = {
        {"", "d41d8cd98f00b204e9800998ecf8427e"},
        {"a", "0cc175b9c0f1b6a831c399e269772661"},
        {"abc", "900150983cd24fb0d6963f7d28e17f72"},
        {"message digest", "f96b697d7cb7938d525a2f31aaf161d0"},
        {"abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b"},
        {"The quick brown fox jumps over the lazy dog", "9e107d9d372bb6826bd81d3542a419d6"},
    };
    int n = sizeof(cases)/sizeof(cases[0]);
    int fail = 0;
    for (int i = 0; i < n; i++) {
        char out[33];
        md5_hash_string(cases[i].in, out);
        int ok = strcmp(out, cases[i].expect) == 0;
        if (!ok) fail++;
        printf("[%s] input=\"%s\"\n   got:      %s\n   expected: %s\n",
               ok ? "PASS" : "FAIL", cases[i].in, out, cases[i].expect);
    }
    printf("\n%d/%d passed\n", n - fail, n);
    return fail ? 1 : 0;
}
