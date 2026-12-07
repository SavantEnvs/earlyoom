// libFuzzer harness: parse_term_kill_tuple() (msg.h), the parser for the -m/-s/-M/-S option values
// ("term[,kill]" percentages or KiB sizes).
//
// Input: first 8 bytes (little-endian) are the upper limit main.c would pass (100 for percentages,
// MemTotal/SwapTotal KiB for sizes); the rest is the option string, NUL-terminated.
// Checks the function's documented contract: on success 0 <= kill <= term <= upper_limit.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "msg.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    long long limit = 100;
    if (size >= 8) {
        uint64_t v = 0;
        for (int i = 7; i >= 0; i--)
            v = (v << 8) | data[i];
        limit = (long long)v;
        data += 8;
        size -= 8;
    }
    char* s = malloc(size + 1);
    if (!s)
        return 0;
    memcpy(s, data, size);
    s[size] = 0;
    term_kill_tuple_t t = parse_term_kill_tuple(s, limit);
    if (strlen(t.err) == 0 && limit >= 0) {
        if (!(t.kill >= 0 && t.kill <= t.term && t.term <= (double)limit)) {
            fprintf(stderr, "contract violated: in='%s' limit=%lld term=%f kill=%f\n", s, limit, t.term, t.kill);
            abort();
        }
    }
    free(s);
    return 0;
}
