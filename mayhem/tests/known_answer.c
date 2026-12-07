// Known-answer tests for earlyoom's parsers, ported from the cases in upstream's cgo suite
// (testsuite_unit_test.go), which needs a Go toolchain the commit image does not carry.
// Prints "PASS <name>" / "FAIL <name>: ..." per case; mayhem/test.sh counts them.
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "globals.h"
#include "kill.h"
#include "meminfo.h"
#include "msg.h"
#include "proc_pid.h"

static int failed;
#define CHECK(name, cond, ...)                         \
    do {                                               \
        if (cond) {                                    \
            printf("PASS %s\n", name);                 \
        } else {                                       \
            printf("FAIL %s: ", name);                 \
            printf(__VA_ARGS__);                       \
            printf("\n");                              \
            failed++;                                  \
        }                                              \
    } while (0)

static char dir[512];

static void put(const char* rel, const char* content, size_t n)
{
    char p[1024];
    snprintf(p, sizeof p, "%s/%s", dir, rel);
    FILE* f = fopen(p, "w");
    if (!f) {
        perror(p);
        exit(2);
    }
    fwrite(content, 1, n, f);
    fclose(f);
}
#define PUTS(rel, s) put(rel, s, sizeof(s) - 1)

static void mkd(const char* rel)
{
    char p[1024];
    snprintf(p, sizeof p, "%s/%s", dir, rel);
    mkdir(p, 0700);
}

static void test_tuple(void)
{
    term_kill_tuple_t t = parse_term_kill_tuple("10,5", 100);
    CHECK("tuple_term_kill", t.err[0] == 0 && t.term == 10 && t.kill == 5, "err='%s' term=%f kill=%f", t.err, t.term, t.kill);
    t = parse_term_kill_tuple("10", 100);
    CHECK("tuple_term_only_halves", t.err[0] == 0 && t.term == 10 && t.kill == 5, "err='%s' term=%f kill=%f", t.err, t.term, t.kill);
    t = parse_term_kill_tuple("2.5,1.25", 100);
    CHECK("tuple_fractions", t.err[0] == 0 && t.term == 2.5 && t.kill == 1.25, "err='%s' term=%f kill=%f", t.err, t.term, t.kill);
    t = parse_term_kill_tuple("5,10", 100);
    CHECK("tuple_term_below_kill_raised", t.err[0] == 0 && t.term == 10 && t.kill == 10, "err='%s' term=%f kill=%f", t.err, t.term, t.kill);
    t = parse_term_kill_tuple("200", 100);
    CHECK("tuple_exceeds_limit", strstr(t.err, "exceeds limit") != NULL, "err='%s'", t.err);
    t = parse_term_kill_tuple("-1", 100);
    CHECK("tuple_below_zero", strstr(t.err, "below zero") != NULL, "err='%s'", t.err);
    t = parse_term_kill_tuple("10x", 100);
    CHECK("tuple_trailing_garbage", strstr(t.err, "trailing garbage 'x'") != NULL, "err='%s'", t.err);
    t = parse_term_kill_tuple("0,0", 100);
    CHECK("tuple_both_zero", strstr(t.err, "both SIGTERM and SIGKILL values are zero") != NULL, "err='%s'", t.err);
    t = parse_term_kill_tuple("nan", 100);
    CHECK("tuple_nan", strstr(t.err, "not a number") != NULL, "err='%s'", t.err);
    char longarg[400];
    memset(longarg, '1', sizeof longarg - 1);
    longarg[sizeof longarg - 1] = 0;
    t = parse_term_kill_tuple(longarg, 100);
    CHECK("tuple_too_long", strstr(t.err, "argument too long (399 bytes)") != NULL, "err='%s'", t.err);
}

static void test_utf8(void)
{
    char a[] = "abc\xe2\x82"; // truncated 3-byte sequence
    fix_truncated_utf8(a);
    CHECK("utf8_truncated_3byte", strcmp(a, "abc") == 0, "got '%s'", a);
    char b[] = "abcdef";
    fix_truncated_utf8(b);
    CHECK("utf8_ascii_untouched", strcmp(b, "abcdef") == 0, "got '%s'", b);
    char c[] = "ab\xc3\xa4"; // complete 2-byte sequence
    fix_truncated_utf8(c);
    CHECK("utf8_complete_untouched", strcmp(c, "ab\xc3\xa4") == 0, "got '%s'", c);
}

static void test_stat(void)
{
    char buf[] = "1234 (my (weird) name) S 77 1234 1234 0 -1 4194560 100 0 0 0 1 1 0 0 20 0 3 0 100 10000000 4242 18446744073709551615";
    pid_stat_t st = { 0 };
    bool ok = parse_proc_pid_stat_buf(&st, buf);
    CHECK("stat_parse", ok && st.state == 'S' && st.ppid == 77 && st.num_threads == 3 && st.rss == 4242,
        "ok=%d state=%c ppid=%d threads=%ld rss=%ld", ok, st.state, st.ppid, st.num_threads, st.rss);
    char bad[] = "1234 noparens S 1";
    CHECK("stat_reject_garbage", !parse_proc_pid_stat_buf(&st, bad), "accepted garbage");
}

static void test_meminfo(void)
{
    PUTS("meminfo", "MemTotal:       16000000 kB\n"
                    "MemFree:         1000000 kB\n"
                    "MemAvailable:    4000000 kB\n"
                    "Buffers:          100000 kB\n"
                    "Cached:          2000000 kB\n"
                    "SwapTotal:       2000000 kB\n"
                    "SwapFree:        1000000 kB\n"
                    "AnonPages:       6000000 kB\n"
                    "Shmem:            50000 kB\n");
    meminfo_t m = parse_meminfo();
    CHECK("meminfo_values", m.MemTotalKiB == 16000000 && m.MemAvailableKiB == 4000000 && m.SwapTotalKiB == 2000000
            && m.SwapFreeKiB == 1000000 && m.AnonPagesKiB == 6000000 && m.UserMemTotalKiB == 10000000,
        "total=%lld avail=%lld swaptotal=%lld swapfree=%lld anon=%lld user=%lld", m.MemTotalKiB, m.MemAvailableKiB,
        m.SwapTotalKiB, m.SwapFreeKiB, m.AnonPagesKiB, m.UserMemTotalKiB);
    CHECK("meminfo_percent", fabs(m.MemAvailablePercent - 40.0) < 1e-9 && fabs(m.SwapFreePercent - 50.0) < 1e-9,
        "mem%%=%f swap%%=%f", m.MemAvailablePercent, m.SwapFreePercent);

    // No MemAvailable (pre-3.14 kernel): guesstimate = MemFree + Cached + Buffers - Shmem
    PUTS("meminfo", "MemTotal: 16000000 kB\nMemFree: 1000000 kB\nBuffers: 100000 kB\nCached: 2000000 kB\n"
                    "SwapTotal: 0 kB\nSwapFree: 0 kB\nAnonPages: 6000000 kB\nShmem: 50000 kB\n");
    m = parse_meminfo();
    CHECK("meminfo_guesstimate", m.MemAvailableKiB == 3050000 && m.SwapFreePercent == 0,
        "avail=%lld swap%%=%f", m.MemAvailableKiB, m.SwapFreePercent);
}

static void write_proc(const char* pid, const char* comm, const char* stat, const char* oom, const char* cmdline, size_t cmdlen)
{
    char p[64];
    mkd(pid);
    snprintf(p, sizeof p, "%s/stat", pid);
    put(p, stat, strlen(stat));
    snprintf(p, sizeof p, "%s/oom_score", pid);
    put(p, oom, strlen(oom));
    snprintf(p, sizeof p, "%s/oom_score_adj", pid);
    put(p, "0\n", 2);
    snprintf(p, sizeof p, "%s/comm", pid);
    put(p, comm, strlen(comm));
    snprintf(p, sizeof p, "%s/cmdline", pid);
    put(p, cmdline, cmdlen);
}

static void test_victim(void)
{
    write_proc("1000", "small\n", "1000 (small) S 1 1000 1000 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 1000 100 0", "100\n",
        "small\0-a\0", 9);
    write_proc("2000", "big\n", "2000 (big) S 1 2000 2000 0 -1 0 0 0 0 0 0 0 0 0 20 0 4 0 100 1000 50 0", "900\n",
        "/usr/bin/big\0--x\0y\0", 19);
    write_proc("3000", "kthread\n", "3000 (kthread) S 2 0 0 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0 0", "999\n", "", 0);
    mkd("self");

    poll_loop_args_t args = { 0 };
    meminfo_t m = { .MemTotalKiB = 16000000, .MemAvailableKiB = 1000000 };
    procinfo_t v = find_largest_process(&args, &m);
    CHECK("victim_oom_score", v.pid == 2000 && v.oom_score == 900, "pid=%d oom=%d", v.pid, v.oom_score);
    CHECK("victim_name", strcmp(v.name, "big") == 0, "name='%s'", v.name);
    CHECK("victim_cmdline", strcmp(v.cmdline, "/usr/bin/big --x y") == 0, "cmdline='%s'", v.cmdline);
    CHECK("victim_threads", v.stat.num_threads == 4, "threads=%ld", v.stat.num_threads);

    args.sort_by_rss = true;
    v = find_largest_process(&args, &m);
    CHECK("victim_sort_by_rss", v.pid == 1000 && strcmp(v.name, "small") == 0, "pid=%d name='%s'", v.pid, v.name);

    regex_t avoid;
    regcomp(&avoid, "^small$", REG_EXTENDED | REG_NOSUB);
    args.avoid_regex = &avoid;
    v = find_largest_process(&args, &m);
    CHECK("victim_avoid_regex", v.pid == 2000, "pid=%d", v.pid);
    regfree(&avoid);

    // empty cmdline (zombie / kernel thread) must give an empty string (upstream c8a1e239)
    char out[PATH_LEN];
    memset(out, 'Z', sizeof out);
    int r = get_cmdline(3000, out, sizeof out);
    CHECK("cmdline_empty", r == 0 && out[0] == 0, "r=%d out[0]=%d", r, out[0]);
    char comm[PATH_LEN];
    r = get_comm(1000, comm, sizeof comm);
    CHECK("comm_strip_newline", r == 0 && strcmp(comm, "small") == 0, "r=%d comm='%s'", r, comm);
    int adj = 42;
    r = get_oom_score_adj(1000, &adj);
    CHECK("oom_score_adj", r == 0 && adj == 0, "r=%d adj=%d", r, adj);
}

int main(void)
{
    const char* t = getenv("TMPDIR");
    if (!t || !*t)
        t = "/tmp";
    snprintf(dir, sizeof dir, "%s/earlyoom-kat.XXXXXX", t);
    if (!mkdtemp(dir)) {
        perror("mkdtemp");
        return 2;
    }
    procdir_path = dir;
    test_tuple();
    test_utf8();
    test_stat();
    test_meminfo();
    test_victim();
    char cmd[600];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
    if (system(cmd) != 0)
        fprintf(stderr, "cleanup of %s failed\n", dir);
    printf("DONE failed=%d\n", failed);
    return failed ? 1 : 0;
}
