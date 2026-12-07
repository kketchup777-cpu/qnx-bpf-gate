/* gate_core.c - the gate's decisions and its stage/commit protocol. No QNX headers: it builds on the host too. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <ubpf.h>
#include "gate_core.h"

struct filter {
    struct ubpf_vm *vm;
    struct cg_filter_id id;
    uint8_t *bundle;                /* kept so a commit can save it as the last good bundle */
    size_t   bundle_len;
};

static struct filter active, staged;
static uint64_t commit_epoch, boot_epoch;
static struct cg_counters ctr;

static int quiet(FILE *f, const char *fmt, ...) { (void)f; (void)fmt; return 0; }

static const char *lkg_path(void)
{
    const char *p = getenv("CG_LKG_PATH");
    return p ? p : "/dev/shmem/can-gate.lkg";
}

static void filter_free(struct filter *f)
{
    if (f->vm) ubpf_destroy(f->vm);
    free(f->bundle);
    memset(f, 0, sizeof *f);
}

/* 0 = clean verdict in *out, -1 = VM fault (instruction limit, bounds), -2 = malformed verdict in *out */
static int run(struct ubpf_vm *vm, const struct cg_ctx *c, uint64_t *out)
{
    struct cg_ctx copy = *c;        /* the filter gets a private copy */
    uint64_t r = 0;
    if (ubpf_exec(vm, &copy, sizeof copy, &r) != 0) return -1;
    *out = r;
    if ((r >> 16) != 0 || (r & 0xff) > CG_PASS) return -2;
    return 0;
}

static int name_ok(const char n[24])
{
    if (n[0] == '\0') return 0;
    for (int i = 0; i < 24; i++) {
        if (n[i] == '\0') { for (; i < 24; i++) if (n[i] != '\0') return 0; return 1; }
        if (!((n[i] >= 'a' && n[i] <= 'z') || (n[i] >= '0' && n[i] <= '9') || n[i] == '_')) return 0;
    }
    return 0;                       /* 24 characters and no terminator */
}

static int reject(struct cg_stage_result *res, int code)
{
    res->reason = (uint32_t)code;
    ctr.g[CG_C_STAGE_REJECT]++;
    ctr.stage_reject_by_reason[code & 31]++;
    return code;
}

int cg_core_stage(const uint8_t *buf, size_t len, struct cg_stage_result *res)
{
    const struct cg_bundle_hdr *h = (const struct cg_bundle_hdr *)buf;
    memset(res, 0, sizeof *res);

    /* 1-2: shape. Cheap checks first; nothing runs before the digests match. */
    if (len < sizeof *h)                                    return reject(res, CG_E_LEN);
    if (memcmp(h->magic, "CGB1", 4) != 0)                   return reject(res, CG_E_MAGIC);
    if (h->abi_version != CG_ABI_VERSION)                   return reject(res, CG_E_ABI);
    if (h->hdr_len != 128 || h->vec_len != sizeof(struct cg_vector) || !name_ok(h->name))
                                                            return reject(res, CG_E_LEN);
    if (h->code_len == 0 || h->code_len % 8 || h->code_len > CG_MAX_CODE) return reject(res, CG_E_LEN);
    if (h->vec_count < 2 || h->vec_count > CG_MAX_VECTORS)  return reject(res, CG_E_LEN);
    if (h->insn_limit == 0 || h->insn_limit > CG_MAX_INSN_LIMIT) return reject(res, CG_E_LEN);
    if (len != sizeof *h + h->code_len + (size_t)h->vec_count * sizeof(struct cg_vector))
                                                            return reject(res, CG_E_LEN);

    const uint8_t *code = buf + sizeof *h;
    const struct cg_vector *vec = (const struct cg_vector *)(code + h->code_len);
    uint8_t d[32];

    /* 4: integrity of code and tests */
    if (cg_sha256(code, h->code_len, d) != 0 || memcmp(d, h->code_sha256, 32) != 0) return reject(res, CG_E_DIGEST);
    if (cg_sha256(vec, h->vec_count * sizeof *vec, d) != 0 || memcmp(d, h->vec_sha256, 32) != 0)
                                                            return reject(res, CG_E_DIGEST);
    /* 5: this codelab accepts development bundles only; signatures are in "Going further" */
    if (h->sig_alg != 0)                                    return reject(res, CG_E_SIG);
    /* 6-7: policy */
    if (h->filter_version <= active.id.version)             return reject(res, CG_E_ROLLBACK);
    if (h->helper_mask != 0)                                return reject(res, CG_E_HELPER);

    /* 8: the tests must be able to fail in both directions (checked before a VM is even created) */
    int pass = 0, drop = 0;
    for (unsigned i = 0; i < h->vec_count; i++) {
        if ((vec[i].expect & 0xff) == CG_PASS) pass++; else drop++;
    }
    if (!pass || !drop)                                     return reject(res, CG_E_VECTOR_ONESIDED);

    /* 9: load into a fresh VM, interpreter only */
    struct ubpf_vm *vm = ubpf_create();
    char *err = NULL;
    if (!vm)                                                return reject(res, CG_E_LOAD);
    ubpf_set_error_print(vm, quiet);
    ubpf_set_instruction_limit(vm, h->insn_limit, NULL);
    if (ubpf_load(vm, code, h->code_len, &err) != 0) {
        free(err);
        ubpf_destroy(vm);
        return reject(res, CG_E_LOAD);
    }

    /* 10: every golden vector must give exactly the expected verdict */
    for (unsigned i = 0; i < h->vec_count; i++) {
        struct cg_ctx c = vec[i].ctx;
        uint64_t got = 0;
        c.filter_version = h->filter_version;
        int rc = run(vm, &c, &got);
        if (rc != 0 || got != vec[i].expect) {
            res->vec_index = i;
            res->got = got;
            res->expect = vec[i].expect;
            ubpf_destroy(vm);
            return reject(res, rc == -1 ? CG_E_VECTOR_FAULT : CG_E_VECTOR_MISMATCH);
        }
    }

    /* 11: replace whatever was staged before */
    uint8_t *copy = malloc(len);
    if (!copy) { ubpf_destroy(vm); return reject(res, CG_E_LOAD); }
    memcpy(copy, buf, len);
    filter_free(&staged);
    staged.vm = vm;
    staged.bundle = copy;
    staged.bundle_len = len;
    staged.id.version = h->filter_version;
    memcpy(staged.id.code_sha256, h->code_sha256, 32);
    memcpy(staged.id.key_id, h->key_id, 8);
    memcpy(staged.id.name, h->name, 24);
    staged.id.insn_count = h->code_len / 8;
    staged.id.insn_limit = h->insn_limit;
    ctr.g[CG_C_STAGE_OK]++;
    return CG_OK;
}

static void save_lkg(const struct filter *f)
{
    /* Written in place. A gate killed halfway leaves a torn file, and cg_core_init() rejects it,
       because a saved bundle goes through every stage check again. */
    FILE *fp = fopen(lkg_path(), "wb");
    if (!fp) return;
    if (fwrite(f->bundle, 1, f->bundle_len, fp) != f->bundle_len) {
        fclose(fp);
        remove(lkg_path());
        return;
    }
    fclose(fp);
}

int cg_core_commit(const struct cg_commit *c, uint64_t *new_epoch)
{
    if (!staged.vm) return CG_E_NOT_STAGED;
    if (c->expect_commit_epoch != commit_epoch || c->expect_staged_version != staged.id.version)
        return CG_E_STALE_EPOCH;
    filter_free(&active);
    active = staged;                    /* the swap: one assignment, between two messages */
    memset(&staged, 0, sizeof staged);
    *new_epoch = ++commit_epoch;
    ctr.g[CG_C_COMMIT]++;
    save_lkg(&active);
    return CG_OK;
}

uint8_t cg_core_decide(uint8_t ingress, const struct cg_frame *f, uint8_t *rule)
{
    *rule = 0;
    ctr.g[CG_C_DECISIONS]++;
    ctr.port[ingress & 3][0]++;
    uint8_t v = CG_DROP;
    if (f->dlc > 8 || (f->flags & ~CG_FF_RTR) != 0) {
        ctr.g[CG_C_DROP_MALFORMED]++;
    } else if (!active.vm) {
        ctr.g[CG_C_DROP_LATCHED]++;     /* no filter yet: fail closed */
    } else {
        struct cg_ctx c;
        uint64_t r = 0;
        memset(&c, 0, sizeof c);
        c.can_id = f->can_id;
        c.dlc = f->dlc;
        c.flags = f->flags;
        c.ingress = ingress;
        memcpy(c.data, f->data, 8);
        c.seq = f->seq;
        c.filter_version = active.id.version;
        int rc = run(active.vm, &c, &r);
        if (rc == -1) {
            ctr.g[CG_C_DROP_VMFAULT]++;
        } else if (rc == -2) {
            ctr.g[CG_C_DROP_BADVERDICT]++;
        } else {
            *rule = (uint8_t)(r >> 8);
            v = (uint8_t)(r & 0xff);
            ctr.g[v == CG_PASS ? CG_C_PASS : CG_C_DROP_FILTER]++;
        }
    }
    ctr.port[ingress & 3][v == CG_PASS ? 1 : 2]++;
    return v;
}

void cg_core_init(void)
{
    boot_epoch++;
    FILE *fp = fopen(lkg_path(), "rb");
    if (!fp) return;
    uint8_t *b = malloc(CG_MAX_BUNDLE);
    size_t n = b ? fread(b, 1, CG_MAX_BUNDLE, fp) : 0;
    fclose(fp);
    struct cg_stage_result res;
    struct cg_commit c = { .expect_commit_epoch = commit_epoch };
    uint64_t e;
    /* the saved bundle goes through the same checks as a new one: shared memory is not trusted */
    if (b && cg_core_stage(b, n, &res) == CG_OK) {
        c.expect_staged_version = staged.id.version;
        cg_core_commit(&c, &e);
    }
    free(b);
}

void cg_core_info(struct cg_info *o)
{
    memset(o, 0, sizeof *o);
    o->abi_version = CG_ABI_VERSION;
    o->state = active.vm ? CG_S_ACTIVE : CG_S_EMPTY;
    o->boot_epoch = boot_epoch;
    o->commit_epoch = commit_epoch;
    o->active = active.id;
    o->staged = staged.id;
    o->gate_pid = (uint32_t)getpid();
}

void cg_core_counters(struct cg_counters *o)
{
    *o = ctr;
    o->abi_version = CG_ABI_VERSION;
    o->n_global = CG_C_EPERM + 1;
    o->boot_epoch = boot_epoch;
}

void cg_core_count_eperm(void) { ctr.g[CG_C_EPERM]++; }
