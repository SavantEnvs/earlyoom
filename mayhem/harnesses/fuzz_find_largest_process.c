// libFuzzer harness: earlyoom's victim selection over a mock /proc.
//
// earlyoom (a root daemon) reads /proc/[pid]/{stat,oom_score,oom_score_adj,comm,cmdline} of every
// process on the host; other local users control those contents (process name, argv, the "(comm)"
// field of stat). This harness builds one mock process directory from the fuzz input and runs the
// public find_largest_process() (kill.h) against it, through upstream's own test hook
// `procdir_path` (globals.h: "so the tests can point it to a mockup proc dir").
//
// Input format:
//   byte 0        flags: bit0 sort_by_rss, bit1 ignore_root_user, bit2 prefer regex,
//                 bit3 avoid regex, bit4 ignore regex, bit5 a second (fixed) competitor process
//   then 5 chunks, each a 2-byte little-endian length followed by that many bytes, written to
//   <tmp>/1000/{stat,oom_score,oom_score_adj,comm,cmdline}. A zero-length chunk (or an input that
//   ends early) gives an EMPTY file, so the empty-cmdline case of get_cmdline is reachable.
//
// State kept across inputs, on purpose: the mock directory itself (every file is rewritten for each
// input; the competitor directory is created or removed per input), the compiled fixed regexes
// (read-only) and enable_debug=1 (constant). stdout (earlyoom's debug/info log) goes to /dev/null;
// stderr (warnings and sanitizer reports) is kept.
#include <fcntl.h>
#include <regex.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "globals.h"
#include "kill.h"
#include "meminfo.h"

static char dir[4096];
static regex_t prefer_re, avoid_re, ignore_re;
static const char* names[5] = { "stat", "oom_score", "oom_score_adj", "comm", "cmdline" };

static void put(const char* sub, const char* name, const uint8_t* d, size_t n)
{
    char p[4200];
    snprintf(p, sizeof p, "%s/%s/%s", dir, sub, name);
    FILE* f = fopen(p, "w");
    if (!f)
        abort();
    if (n)
        fwrite(d, 1, n, f);
    fclose(f);
}

static void rm_competitor(void)
{
    char p[4200];
    for (int i = 0; i < 5; i++) {
        snprintf(p, sizeof p, "%s/2000/%s", dir, names[i]);
        unlink(p);
    }
    snprintf(p, sizeof p, "%s/2000", dir);
    rmdir(p);
}

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    (void)argc;
    (void)argv;
    const char* t = getenv("TMPDIR");
    if (!t || !*t)
        t = "/tmp";
    snprintf(dir, sizeof dir, "%s/earlyoom-fuzz.XXXXXX", t);
    if (!mkdtemp(dir))
        abort();
    char p[4200];
    snprintf(p, sizeof p, "%s/1000", dir);
    if (mkdir(p, 0700) != 0)
        abort();
    procdir_path = dir;
    enable_debug = 1;
    if (regcomp(&prefer_re, "^(fire|chrom|java)", REG_EXTENDED | REG_NOSUB) != 0
        || regcomp(&avoid_re, "^(sshd|Xorg|init)$", REG_EXTENDED | REG_NOSUB) != 0
        || regcomp(&ignore_re, "^(bash|sh)$", REG_EXTENDED | REG_NOSUB) != 0)
        abort();
    int fd = open("/dev/null", O_WRONLY);
    if (fd >= 0) {
        dup2(fd, STDOUT_FILENO);
        close(fd);
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    uint8_t flags = 0;
    if (size) {
        flags = data[0];
        data++;
        size--;
    }
    for (int i = 0; i < 5; i++) {
        size_t n = 0;
        if (size >= 2) {
            n = (size_t)data[0] | ((size_t)data[1] << 8);
            data += 2;
            size -= 2;
        } else {
            size = 0;
        }
        if (n > size)
            n = size;
        put("1000", names[i], data, n);
        data += n;
        size -= n;
    }
    rm_competitor();
    if (flags & 0x20) {
        char p[4200];
        snprintf(p, sizeof p, "%s/2000", dir);
        mkdir(p, 0700);
        static const char st[] = "2000 (competitor) S 1 2000 2000 0 -1 4194560 100 0 0 0 1 1 0 0 20 0 1 0 100 10000000 500 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n";
        put("2000", "stat", (const uint8_t*)st, sizeof st - 1);
        put("2000", "oom_score", (const uint8_t*)"500\n", 4);
        put("2000", "oom_score_adj", (const uint8_t*)"0\n", 2);
        put("2000", "comm", (const uint8_t*)"competitor\n", 11);
        put("2000", "cmdline", (const uint8_t*)"competitor\0--flag\0", 18);
    }

    poll_loop_args_t args = { 0 };
    args.sort_by_rss = flags & 0x01;
    args.ignore_root_user = flags & 0x02;
    args.prefer_regex = (flags & 0x04) ? &prefer_re : NULL;
    args.avoid_regex = (flags & 0x08) ? &avoid_re : NULL;
    args.ignore_regex = (flags & 0x10) ? &ignore_re : NULL;
    args.dryrun = true;

    meminfo_t m = { 0 };
    m.MemTotalKiB = 16 * 1024 * 1024;
    m.MemAvailableKiB = 1024 * 1024;
    m.SwapTotalKiB = 0;
    m.AnonPagesKiB = 8 * 1024 * 1024;
    m.UserMemTotalKiB = m.MemAvailableKiB + m.AnonPagesKiB;
    m.MemAvailablePercent = 11.0;

    procinfo_t victim = find_largest_process(&args, &m);
    // Touch the strings the way main.c's kill path prints them.
    volatile size_t sink = strlen(victim.name) + strlen(victim.cmdline);
    (void)sink;
    return 0;
}
