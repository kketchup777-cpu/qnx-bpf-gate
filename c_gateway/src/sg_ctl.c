/* sg_ctl.c — operator control client for /dev/can-gate/ctl.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration plan C4 (defect D7): before this, nothing on the target could load
 * a policy or read the gate's state over devctl, so the demo could not run on
 * QNX at all.
 *
 * Usage:
 *   sgctl load  FILE.sealed     load a signed policy (devctl POLICY_LOAD)
 *   sgctl info                  show policy identity (devctl POLICY_INFO)
 *   sgctl stats                 show counters        (devctl STATS)
 *   sgctl latch [REASON]        fail-safe latch      (devctl PANIC_LATCH)
 *   sgctl clear                 clear the latch      (devctl LATCH_CLEAR)
 *
 * The devctl commands come from c_gateway/include/sg_devctl.h, which is the one
 * place where the direction bits are attached. Using a bare SG_DCMD_* number
 * here would reproduce defect D2 from the client side: the kernel would report
 * DEVDIR_NONE and never copy the policy body across.
 *
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/devctl.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/get_device_direction.html
 */
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "sg_abi.h"
#include "sg_sign.h"   /* SG_SEAL_MAX_BYTES: the policy size cap */
#include "sg_devctl.h"

/* Control node. Writes to the ingress ports are unrelated; this is the only
 * path that accepts devctl. */
#define SG_CTL_PATH "/dev/can-gate/ctl"

#define SG_EXIT_OK 0
#define SG_EXIT_FAIL 1
#define SG_EXIT_USAGE 2

static void usage(void)
{
    (void)fprintf(stderr,
                  "usage: sgctl <command> [argument]\n"
                  "\n"
                  "  load  FILE.sealed   verify + activate a sealed policy\n"
                  "  info                policy identity and latch state\n"
                  "  stats               decision counters\n"
                  "  latch [REASON]      fail-safe latch (default reason 6=operator)\n"
                  "  clear               clear the latch with the operator token\n"
                  "\n"
                  "device: %s\n"
                  "Doc:    https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/devctl.html\n",
                  SG_CTL_PATH);
}

static int open_ctl(void)
{
    int fd = open(SG_CTL_PATH, O_RDWR);

    if (fd == -1)
    {
        (void)fprintf(stderr, "sgctl: cannot open %s: %s\n", SG_CTL_PATH,
                      strerror(errno));
    }
    return fd;
}

static void print_info(const sg_policy_info_t *info)
{
    (void)printf("abi=%" PRIu32 " generation=%" PRIu32 " insn=%" PRIu32
                 " budget=%" PRIu32 " rules=%" PRIu32 " policy=0x%08" PRIx32
                 " latched=%" PRIu32 " panic_reason=%" PRIu32 "\n",
                 info->abi_version, info->generation, info->insn_count,
                 info->budget, info->rules, info->policy_hash, info->latched,
                 info->panic_reason);
}

static void print_stats(const sg_stats_t *s)
{
    (void)printf("accepted=%" PRIu64 " blocked=%" PRIu64 " dropped=%" PRIu64
                 " faults=%" PRIu64 " tamper=%" PRIu64 " runs=%" PRIu64
                 " panics=%" PRIu64 " nonce=%" PRIu64 "\n",
                 s->accepted, s->blocked, s->dropped, s->faults, s->tamper,
                 s->runs, s->panics, s->nonce);
}

/* Read a whole file into a malloc'd buffer. The policy cap is enforced so a
 * hostile path cannot make the tool allocate without bound. */
static uint8_t *slurp(const char *path, size_t *out_len)
{
    FILE    *f;
    long     size;
    uint8_t *buf;

    f = fopen(path, "rb");
    if (f == NULL)
    {
        (void)fprintf(stderr, "sgctl: cannot open %s: %s\n", path,
                      strerror(errno));
        return NULL;
    }
    if (fseek(f, 0L, SEEK_END) != 0)
    {
        (void)fclose(f);
        return NULL;
    }
    size = ftell(f);
    if (size <= 0 || (size_t)size > (size_t)SG_SEAL_MAX_BYTES)
    {
        (void)fprintf(stderr, "sgctl: %s is %ld bytes; a sealed policy is 1..%u\n",
                      path, size, (unsigned)SG_SEAL_MAX_BYTES);
        (void)fclose(f);
        return NULL;
    }
    rewind(f);
    buf = (uint8_t *)malloc((size_t)size);
    if (buf == NULL)
    {
        (void)fclose(f);
        return NULL;
    }
    if (fread(buf, 1u, (size_t)size, f) != (size_t)size)
    {
        (void)fprintf(stderr, "sgctl: short read on %s\n", path);
        free(buf);
        (void)fclose(f);
        return NULL;
    }
    (void)fclose(f);
    *out_len = (size_t)size;
    return buf;
}

static int cmd_load(const char *path)
{
    uint8_t         *blob;
    size_t           len = 0u;
    int              fd;
    int              rc;
    int              info_out = 0;
    sg_policy_info_t info;

    blob = slurp(path, &len);
    if (blob == NULL)
    {
        return SG_EXIT_FAIL;
    }
    fd = open_ctl();
    if (fd == -1)
    {
        free(blob);
        return SG_EXIT_FAIL;
    }

    (void)memset(&info, 0, sizeof info);
    errno = 0;
    rc = devctl(fd, (int)SG_QNX_DCMD_POLICY_LOAD, blob, len, &info_out);
    if (rc != EOK)
    {
        /* rc is the errno the resource manager chose. A rejected load is not a
         * transport failure: the server answered. Say which. */
        (void)fprintf(stderr, "sgctl: load rejected: %s (rc=%d)\n",
                      strerror(rc), rc);
        (void)close(fd);
        free(blob);
        return SG_EXIT_FAIL;
    }
    if (info_out != EOK)
    {
        (void)fprintf(stderr, "sgctl: load rejected by the gate: %s (info=%d)\n",
                      strerror(info_out), info_out);
        (void)close(fd);
        free(blob);
        return SG_EXIT_FAIL;
    }

    if (devctl(fd, (int)SG_QNX_DCMD_POLICY_INFO, &info, sizeof info,
               &info_out) != EOK)
    {
        (void)fprintf(stderr, "sgctl: loaded, but POLICY_INFO failed: %s\n",
                      strerror(errno));
        (void)close(fd);
        free(blob);
        return SG_EXIT_FAIL;
    }
    (void)printf("LOADED %s\n", path);
    print_info(&info);

    (void)close(fd);
    free(blob);
    return SG_EXIT_OK;
}

static int cmd_info(void)
{
    int              fd;
    int              info_out = 0;
    sg_policy_info_t info;

    fd = open_ctl();
    if (fd == -1)
    {
        return SG_EXIT_FAIL;
    }
    (void)memset(&info, 0, sizeof info);
    if (devctl(fd, (int)SG_QNX_DCMD_POLICY_INFO, &info, sizeof info,
               &info_out) != EOK)
    {
        (void)fprintf(stderr, "sgctl: POLICY_INFO failed: %s\n", strerror(errno));
        (void)close(fd);
        return SG_EXIT_FAIL;
    }
    print_info(&info);
    (void)close(fd);
    return SG_EXIT_OK;
}

static int cmd_stats(void)
{
    int         fd;
    int         info_out = 0;
    sg_stats_t  stats;

    fd = open_ctl();
    if (fd == -1)
    {
        return SG_EXIT_FAIL;
    }
    (void)memset(&stats, 0, sizeof stats);
    if (devctl(fd, (int)SG_QNX_DCMD_STATS, &stats, sizeof stats,
               &info_out) != EOK)
    {
        (void)fprintf(stderr, "sgctl: STATS failed: %s\n", strerror(errno));
        (void)close(fd);
        return SG_EXIT_FAIL;
    }
    print_stats(&stats);
    (void)close(fd);
    return SG_EXIT_OK;
}

static int cmd_latch(const char *reason_arg)
{
    int      fd;
    int      info_out = 0;
    uint64_t reason = (uint64_t)SG_PANIC_OPERATOR;

    if (reason_arg != NULL)
    {
        char *end = NULL;

        errno = 0;
        reason = (uint64_t)strtoull(reason_arg, &end, 10);
        if (errno != 0 || end == reason_arg || *end != '\0')
        {
            (void)fprintf(stderr, "sgctl: REASON must be a decimal integer\n");
            return SG_EXIT_USAGE;
        }
    }
    fd = open_ctl();
    if (fd == -1)
    {
        return SG_EXIT_FAIL;
    }
    if (devctl(fd, (int)SG_QNX_DCMD_PANIC_LATCH, &reason, sizeof reason,
               &info_out) != EOK)
    {
        (void)fprintf(stderr, "sgctl: PANIC_LATCH failed: %s\n", strerror(errno));
        (void)close(fd);
        return SG_EXIT_FAIL;
    }
    (void)printf("LATCHED reason=%" PRIu64 "\n", reason);
    (void)close(fd);
    return SG_EXIT_OK;
}

static int cmd_clear(void)
{
    int      fd;
    int      info_out = 0;
    uint64_t token = (uint64_t)SG_LATCH_CLEAR_TOKEN;

    fd = open_ctl();
    if (fd == -1)
    {
        return SG_EXIT_FAIL;
    }
    if (devctl(fd, (int)SG_QNX_DCMD_LATCH_CLEAR, &token, sizeof token,
               &info_out) != EOK)
    {
        (void)fprintf(stderr, "sgctl: LATCH_CLEAR failed: %s\n", strerror(errno));
        (void)close(fd);
        return SG_EXIT_FAIL;
    }
    (void)printf("CLEARED\n");
    (void)close(fd);
    return SG_EXIT_OK;
}

int main(int argc, char **argv)
{
    if (argc < 2)
    {
        usage();
        return SG_EXIT_USAGE;
    }
    if (strcmp(argv[1], "load") == 0)
    {
        if (argc != 3)
        {
            usage();
            return SG_EXIT_USAGE;
        }
        return cmd_load(argv[2]);
    }
    if (strcmp(argv[1], "info") == 0)
    {
        return cmd_info();
    }
    if (strcmp(argv[1], "stats") == 0)
    {
        return cmd_stats();
    }
    if (strcmp(argv[1], "latch") == 0)
    {
        return cmd_latch(argc >= 3 ? argv[2] : NULL);
    }
    if (strcmp(argv[1], "clear") == 0)
    {
        return cmd_clear();
    }
    usage();
    return SG_EXIT_USAGE;
}
