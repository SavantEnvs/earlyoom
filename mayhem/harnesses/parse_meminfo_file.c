// File-input (AFL) target: parse_meminfo() + print_mem_stats() (meminfo.h) on a mock /proc/meminfo.
//
// /proc/meminfo is not always the kernel's: inside containers lxcfs serves it (earlyoom carries
// workarounds for bogus lxcfs values). parse_meminfo() calls fatal() -> exit() when a required entry
// is missing, as upstream intends, so this is a plain run-once program fuzzed by AFL rather than an
// in-process libFuzzer harness (an exit() would end the libFuzzer process).
//
// Usage: parse_meminfo_file <input>. The input is copied to <tmpdir>/meminfo and procdir_path (the
// upstream test hook in globals.h) points at <tmpdir>.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "globals.h"
#include "meminfo.h"
#include "msg.h"

static char dir[4096];
static char path[4200];

static void cleanup(void)
{
    unlink(path);
    rmdir(dir);
}

int main(int argc, char** argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <meminfo-file>\n", argv[0]);
        return 2;
    }
    FILE* in = fopen(argv[1], "rb");
    if (!in) {
        perror("open input");
        return 2;
    }
    const char* t = getenv("TMPDIR");
    if (!t || !*t)
        t = "/tmp";
    snprintf(dir, sizeof dir, "%s/earlyoom-meminfo.XXXXXX", t);
    if (!mkdtemp(dir)) {
        perror("mkdtemp");
        return 2;
    }
    snprintf(path, sizeof path, "%s/meminfo", dir);
    atexit(cleanup);
    FILE* out = fopen(path, "wb");
    if (!out) {
        perror("open meminfo");
        return 2;
    }
    char buf[65536];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, in)) > 0)
        fwrite(buf, 1, n, out);
    fclose(in);
    fclose(out);

    procdir_path = dir;
    meminfo_t m = parse_meminfo();
    print_mem_stats(info, m);
    return 0;
}
