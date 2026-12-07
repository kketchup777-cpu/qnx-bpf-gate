/* test_gate.c - run the codelab gate core on the host: stage, commit, decide, reject.
 * Run from the build directory (test.sh does): bundles are read from ./, the LKG goes to ./can-gate.lkg. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "gate_core.h"

static int fails;
static const char *R[] = {"CG_OK","CG_E_MAGIC","CG_E_ABI","CG_E_LEN","CG_E_DIGEST","CG_E_KEY","CG_E_SIG",
  "CG_E_ROLLBACK","CG_E_HELPER","CG_E_LOAD","CG_E_VECTOR_MISMATCH","CG_E_VECTOR_FAULT","CG_E_VECTOR_ONESIDED",
  "CG_E_STALE_EPOCH","CG_E_NOT_STAGED","CG_E_NO_FILTER","CG_E_UNSIGNED"};

static uint8_t *slurp(const char *p, size_t *n)
{
    FILE *f = fopen(p, "rb");
    if (!f) { perror(p); exit(2); }
    uint8_t *b = malloc(CG_MAX_BUNDLE);
    *n = fread(b, 1, CG_MAX_BUNDLE, f);
    fclose(f);
    return b;
}

static void expect(const char *what, int got, int want)
{
    printf("  [%s] %-44s %s\n", got == want ? "ok" : "FAIL", what, R[got]);
    fails += got != want;
}

static int stage(const char *path, int flip_at)
{
    size_t n; uint8_t *b = slurp(path, &n);
    struct cg_stage_result r;
    if (flip_at >= 0) b[flip_at] ^= 0x01;
    if (flip_at == -2) b[n - 1] ^= 0x01;
    int rc = cg_core_stage(b, n, &r);
    free(b);
    return rc;
}

static int commit(void)
{
    struct cg_info i; uint64_t e;
    cg_core_info(&i);
    struct cg_commit c = { i.commit_epoch, i.staged.version };
    return cg_core_commit(&c, &e);
}

static const char *spoof(void)
{
    struct cg_frame f = { .can_id = 0x120, .dlc = 2, .data = { 0x84, 0x03 } };   /* +9.00 Nm */
    uint8_t rule, v = cg_core_decide(CG_PORT_INFOTAINMENT, &f, &rule);
    static char s[32];
    snprintf(s, sizeof s, "%s rule %u", v == CG_PASS ? "PASS" : "DROP", rule);
    return s;
}

int main(void)
{
    setenv("CG_LKG_PATH", "can-gate.lkg", 1);
    remove("can-gate.lkg");
    cg_core_init();
    printf("no filter yet:      spoof -> %s\n", spoof());
    expect("stage shape_only v1", stage("shape_only.cgb", -1), CG_OK);
    expect("commit v1", commit(), CG_OK);
    printf("v1 active:          spoof -> %s\n", spoof());
    expect("stage steer_guard v2", stage("steer_guard.cgb", -1), CG_OK);
    printf("v2 staged only:     spoof -> %s\n", spoof());
    expect("commit v2", commit(), CG_OK);
    printf("v2 active:          spoof -> %s\n", spoof());
    expect("tampered code byte (offset 224+8)", stage("steer_guard_v3.cgb", 224 + 8), CG_E_DIGEST);
    expect("tampered vector byte (last byte)", stage("steer_guard_v3.cgb", -2), CG_E_DIGEST);
    expect("replay v1 (older version)", stage("shape_only.cgb", -1), CG_E_ROLLBACK);
    expect("spin: infinite loop", stage("spin.cgb", -1), CG_E_VECTOR_FAULT);
    expect("steer_guard with an inverted vector", stage("steer_guard_lie.cgb", -1), CG_E_VECTOR_MISMATCH);
    expect("one-sided vectors (PASS only)", stage("steer_guard_onesided.cgb", -1), CG_E_VECTOR_ONESIDED);
    expect("bad magic", stage("steer_guard_v3.cgb", 0), CG_E_MAGIC);
    expect("stage v3 then commit with a stale epoch", stage("steer_guard_v3.cgb", -1), CG_OK);
    { struct cg_commit c = { 0, 3 }; uint64_t e; expect("  ...commit expecting epoch 0", cg_core_commit(&c, &e), CG_E_STALE_EPOCH); }
    /* restart: a fresh core instance is simulated by re-running init in a child process */
    fflush(stdout);
    if (system("./restart_probe") != 0) fails++;
    struct cg_counters k; cg_core_counters(&k);
    printf("counters: decisions=%llu pass=%llu drop_filter=%llu stage_ok=%llu stage_reject=%llu commit=%llu\n",
           (unsigned long long)k.g[CG_C_DECISIONS], (unsigned long long)k.g[CG_C_PASS],
           (unsigned long long)k.g[CG_C_DROP_FILTER], (unsigned long long)k.g[CG_C_STAGE_OK],
           (unsigned long long)k.g[CG_C_STAGE_REJECT], (unsigned long long)k.g[CG_C_COMMIT]);
    printf("RESULT: %s (%d failures)\n", fails ? "FAIL" : "PASS", fails);
    return fails != 0;
}
