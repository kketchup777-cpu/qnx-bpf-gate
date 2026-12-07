/* cg-ctl.c - inspect and reload the gate: cg-ctl info | counters | stage FILE | commit */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "cangate.h"

static const char *names[] = { "CG_OK", "CG_E_MAGIC", "CG_E_ABI", "CG_E_LEN", "CG_E_DIGEST", "CG_E_KEY",
    "CG_E_SIG", "CG_E_ROLLBACK", "CG_E_HELPER", "CG_E_LOAD", "CG_E_VECTOR_MISMATCH", "CG_E_VECTOR_FAULT",
    "CG_E_VECTOR_ONESIDED", "CG_E_STALE_EPOCH", "CG_E_NOT_STAGED", "CG_E_NO_FILTER", "CG_E_UNSIGNED" };

static const char *reason_name(int r)
{
    return (r >= 0 && r < (int)(sizeof names / sizeof names[0])) ? names[r] : "unknown";
}

static void print_id(const char *label, const struct cg_filter_id *id)
{
    printf("%s %.24s v%llu  sha256 %02x%02x%02x%02x  %u insns (limit %u)\n", label, id->name,
           (unsigned long long)id->version, id->code_sha256[0], id->code_sha256[1], id->code_sha256[2],
           id->code_sha256[3], id->insn_count, id->insn_limit);
}

static int get_info(int fd, struct cg_info *i)
{
    int err = devctl(fd, CG_DCMD_GET_INFO, i, sizeof *i, NULL);
    if (err != EOK) fprintf(stderr, "info: %s\n", strerror(err));
    return err;
}

int main(int argc, char **argv)
{
    static uint8_t buf[CG_MAX_BUNDLE];
    struct cg_info info;
    int fd, err, reason = 0;

    if (argc < 2) {
        fprintf(stderr, "usage: cg-ctl info | counters | stage FILE | commit\n");
        return 2;
    }
    if ((fd = open("/dev/can-gate/ctl", O_RDONLY)) == -1) { perror("/dev/can-gate/ctl"); return 1; }

    if (strcmp(argv[1], "info") == 0) {
        if (get_info(fd, &info) != EOK) return 1;
        printf("gate pid %u  commit epoch %llu  state %s\n", info.gate_pid,
               (unsigned long long)info.commit_epoch, info.state == CG_S_ACTIVE ? "ACTIVE" : "EMPTY (drops all)");
        if (info.active.version) print_id("active:", &info.active);
        if (info.staged.version) print_id("staged:", &info.staged);
    } else if (strcmp(argv[1], "counters") == 0) {
        struct cg_counters k;
        if ((err = devctl(fd, CG_DCMD_GET_COUNTERS, &k, sizeof k, NULL)) != EOK) {
            fprintf(stderr, "counters: %s\n", strerror(err));
            return 1;
        }
        printf("chassis       rx %llu  pass %llu  drop %llu\n", (unsigned long long)k.port[1][0],
               (unsigned long long)k.port[1][1], (unsigned long long)k.port[1][2]);
        printf("infotainment  rx %llu  pass %llu  drop %llu\n", (unsigned long long)k.port[2][0],
               (unsigned long long)k.port[2][1], (unsigned long long)k.port[2][2]);
        printf("stage ok %llu  rejected %llu  commits %llu  refused (secpol) %llu\n",
               (unsigned long long)k.g[CG_C_STAGE_OK], (unsigned long long)k.g[CG_C_STAGE_REJECT],
               (unsigned long long)k.g[CG_C_COMMIT], (unsigned long long)k.g[CG_C_EPERM]);
    } else if (strcmp(argv[1], "stage") == 0 && argc == 3) {
        FILE *f = fopen(argv[2], "rb");
        if (f == NULL) { perror(argv[2]); return 1; }
        size_t n = fread(buf, 1, sizeof buf, f);
        fclose(f);
        /* STAGE is __DIOTF: the bundle goes in, the stage result comes back over the start of buf */
        if ((err = devctl(fd, CG_DCMD_STAGE, buf, n, &reason)) != EOK) {
            fprintf(stderr, "stage: %s\n", strerror(err));
            return 1;
        }
        if (reason != CG_OK) {
            struct cg_stage_result r;
            memcpy(&r, buf, sizeof r);
            printf("REJECTED %s", reason_name(reason));
            if (reason == CG_E_VECTOR_MISMATCH || reason == CG_E_VECTOR_FAULT)
                printf(" at vector %u (got %#llx, expected %#llx)", r.vec_index,
                       (unsigned long long)r.got, (unsigned long long)r.expect);
            printf("\n");
            return 3;
        }
        printf("staged %s\n", argv[2]);
    } else if (strcmp(argv[1], "commit") == 0) {
        union { struct cg_commit in; uint64_t new_epoch; } u;
        if (get_info(fd, &info) != EOK) return 1;
        u.in.expect_commit_epoch   = info.commit_epoch;
        u.in.expect_staged_version = info.staged.version;
        if ((err = devctl(fd, CG_DCMD_COMMIT, &u, sizeof u, &reason)) != EOK) {
            fprintf(stderr, "commit: %s\n", strerror(err));
            return 1;
        }
        if (reason != CG_OK) { printf("REJECTED %s\n", reason_name(reason)); return 3; }
        printf("committed: commit epoch %llu, gate pid %u unchanged\n", (unsigned long long)u.new_epoch, info.gate_pid);
    } else {
        fprintf(stderr, "unknown command\n");
        return 2;
    }
    close(fd);
    return 0;
}
