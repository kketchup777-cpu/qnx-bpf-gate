/* try.c - stage and commit bundles in order on the host, and show what happens to a spoofed frame. */
#include <stdio.h>
#include <stdlib.h>
#include "gate_core.h"

static const char *names[] = { "CG_OK", "CG_E_MAGIC", "CG_E_ABI", "CG_E_LEN", "CG_E_DIGEST", "CG_E_KEY",
    "CG_E_SIG", "CG_E_ROLLBACK", "CG_E_HELPER", "CG_E_LOAD", "CG_E_VECTOR_MISMATCH", "CG_E_VECTOR_FAULT",
    "CG_E_VECTOR_ONESIDED", "CG_E_STALE_EPOCH", "CG_E_NOT_STAGED", "CG_E_NO_FILTER", "CG_E_UNSIGNED" };

static void spoof(void)
{
    struct cg_frame f = { .can_id = 0x120, .dlc = 2, .data = { 0x84, 0x03 } };   /* +9.00 Nm */
    uint8_t rule, v = cg_core_decide(CG_PORT_INFOTAINMENT, &f, &rule);
    printf("    spoofed 0x120 from infotainment -> %s (rule %u)\n", v == CG_PASS ? "PASS" : "DROP", rule);
}

int main(int argc, char **argv)
{
    static uint8_t buf[CG_MAX_BUNDLE];
    setenv("CG_LKG_PATH", "build/can-gate.lkg", 1);
    remove("build/can-gate.lkg");
    cg_core_init();
    printf("no filter:\n");
    spoof();
    for (int a = 1; a < argc; a++) {
        FILE *f = fopen(argv[a], "rb");
        if (f == NULL) { perror(argv[a]); return 1; }
        size_t n = fread(buf, 1, sizeof buf, f);
        fclose(f);
        struct cg_stage_result r;
        struct cg_info i;
        uint64_t epoch;
        int rc = cg_core_stage(buf, n, &r);
        printf("%s: stage %s", argv[a], names[rc]);
        if (rc == CG_OK) {
            cg_core_info(&i);
            struct cg_commit c = { i.commit_epoch, i.staged.version };
            printf(", commit %s", names[cg_core_commit(&c, &epoch)]);
        }
        printf("\n");
        spoof();
    }
    return 0;
}
