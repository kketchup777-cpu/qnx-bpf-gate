/* can-gate.c - a resource manager that decides every CAN frame with a uBPF filter. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/resmgr.h>
#include <secpol/secpol.h>
#include "gate_core.h"

/* One attribute per path. iofunc_attr_t must be the first member: the library hands us a pointer to it. */
struct gate_attr {
    iofunc_attr_t attr;
    uint8_t       port;             /* CG_PORT_* for ingress paths, 0 for ctl */
};

static struct gate_attr a_chassis  = { .port = CG_PORT_CHASSIS };
static struct gate_attr a_infotain = { .port = CG_PORT_INFOTAINMENT };
static struct gate_attr a_ctl      = { .port = 0 };

static secpol_permission_t *p_send_chassis, *p_send_infotain, *p_observe, *p_stage, *p_commit;

static int allowed(resmgr_context_t *ctp, const secpol_permission_t *perm)
{
    /* a NULL handle (lookup failed) is a refusal, never a pass */
    if (perm != NULL && secpol_check_permission(&ctp->info, secpol_type_id(), perm) == 0)
        return 1;
    cg_core_count_eperm();
    return 0;
}

static int io_open(resmgr_context_t *ctp, io_open_t *msg, RESMGR_HANDLE_T *handle, void *extra)
{
    struct gate_attr *ga = (struct gate_attr *)handle;
    int rd = (msg->connect.ioflag & _IO_FLAG_RD) != 0;
    int wr = (msg->connect.ioflag & _IO_FLAG_WR) != 0;

    if (ga->port != 0) {            /* ingress: write-only, and only for the right sender */
        if (rd || !wr) return EACCES;
        if (!allowed(ctp, ga->port == CG_PORT_CHASSIS ? p_send_chassis : p_send_infotain)) return EPERM;
    } else {                        /* ctl: read-only; what you may change is checked per devctl */
        if (wr) return EACCES;
        if (!allowed(ctp, p_observe)) return EPERM;
    }
    return iofunc_open_default(ctp, msg, &ga->attr, extra);
}

static int io_write(resmgr_context_t *ctp, io_write_t *msg, RESMGR_OCB_T *ocb)
{
    struct cg_frame frames[CG_MAX_FRAMES_PER_WRITE];
    int status = iofunc_write_verify(ctp, msg, ocb, NULL);
    if (status != EOK) return status;
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) return ENOSYS;

    size_t nbytes = _IO_WRITE_GET_NBYTES(msg);
    if (nbytes == 0 || nbytes % sizeof frames[0] != 0 || nbytes > sizeof frames) return EINVAL;
    if (resmgr_msgget(ctp, frames, nbytes, sizeof msg->i) != (ssize_t)nbytes) return EIO;

    uint8_t port = ((struct gate_attr *)ocb->attr)->port;
    for (size_t i = 0; i < nbytes / sizeof frames[0]; i++) {
        uint8_t rule;
        cg_core_decide(port, &frames[i], &rule);   /* dropping a frame is a decision, not an error */
    }
    _IO_SET_WRITE_NBYTES(ctp, nbytes);
    return EOK;
}

static int io_devctl(resmgr_context_t *ctp, io_devctl_t *msg, RESMGR_OCB_T *ocb)
{
    int status = iofunc_devctl_default(ctp, msg, ocb);
    if (status != _RESMGR_DEFAULT) return status;
    if (((struct gate_attr *)ocb->attr)->port != 0) return ENOSYS;

    void  *data  = _IO_INPUT_PAYLOAD(msg);
    size_t in    = msg->i.nbytes;
    size_t out   = 0;
    int    reason = CG_OK;

    switch (msg->i.dcmd) {
    case CG_DCMD_GET_INFO:
        cg_core_info(data);
        out = sizeof(struct cg_info);
        break;
    case CG_DCMD_GET_COUNTERS:
        cg_core_counters(data);
        out = sizeof(struct cg_counters);
        break;
    case CG_DCMD_STAGE: {
        if (!allowed(ctp, p_stage)) return EPERM;          /* checked on every message, not at open */
        if (in > CG_MAX_BUNDLE) return E2BIG;
        if (in < sizeof(struct cg_bundle_hdr)) return EINVAL;
        uint8_t *bundle = malloc(in);                      /* bigger than the receive buffer: fetch it */
        if (bundle == NULL) return ENOMEM;
        if (resmgr_msgget(ctp, bundle, in, sizeof msg->i) != (ssize_t)in) { free(bundle); return EIO; }
        struct cg_stage_result res;
        reason = cg_core_stage(bundle, in, &res);
        free(bundle);
        memcpy(_IO_OUTPUT_PAYLOAD(msg), &res, sizeof res);
        out = sizeof res;
        break;
    }
    case CG_DCMD_COMMIT: {
        if (!allowed(ctp, p_commit)) return EPERM;
        if (in < sizeof(struct cg_commit)) return EINVAL;
        struct cg_commit c;
        uint64_t epoch = 0;
        memcpy(&c, data, sizeof c);
        reason = cg_core_commit(&c, &epoch);
        memcpy(_IO_OUTPUT_PAYLOAD(msg), &epoch, sizeof epoch);
        out = sizeof epoch;
        break;
    }
    default:
        return ENOSYS;
    }

    memset(&msg->o, 0, sizeof msg->o);   /* the payload sits after msg->o, so this keeps it */
    msg->o.ret_val = reason;             /* the gate's verdict reaches the client as dev_info */
    return _RESMGR_PTR(ctp, &msg->o, sizeof msg->o + out);
}

static dispatch_t *dpp;
static resmgr_attr_t rattr;
static resmgr_connect_funcs_t cfuncs;
static resmgr_io_funcs_t iofuncs;

static void attach(const char *path, struct gate_attr *ga, mode_t mode)
{
    iofunc_attr_init(&ga->attr, mode, NULL, NULL);
    if (secpol_resmgr_attach(NULL, dpp, &rattr, path, _FTYPE_ANY, 0, &cfuncs, &iofuncs, &ga->attr, NULL) == -1) {
        perror(path);
        exit(EXIT_FAILURE);
    }
}

int main(void)
{
    p_send_chassis  = secpol_get_permission(NULL, "can_gate", "send_chassis", 0);
    p_send_infotain = secpol_get_permission(NULL, "can_gate", "send_infotain", 0);
    p_observe       = secpol_get_permission(NULL, "can_gate", "observe", 0);
    p_stage         = secpol_get_permission(NULL, "can_gate", "stage", 0);
    p_commit        = secpol_get_permission(NULL, "can_gate", "commit", 0);

    cg_core_init();                      /* last good filter first, then open for business */

    if ((dpp = dispatch_create()) == NULL) { perror("dispatch_create"); return EXIT_FAILURE; }
    rattr.nparts_max = 1;
    rattr.msg_max_size = 2048;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &cfuncs, _RESMGR_IO_NFUNCS, &iofuncs);
    cfuncs.open    = io_open;
    iofuncs.write  = io_write;
    iofuncs.devctl = io_devctl;

    attach("/dev/can-gate/in/chassis",      &a_chassis,  S_IFCHR | 0222);
    attach("/dev/can-gate/in/infotainment", &a_infotain, S_IFCHR | 0222);
    attach("/dev/can-gate/ctl",             &a_ctl,      S_IFCHR | 0444);

    /* One thread: a write and a commit never run at the same time, so a commit is a plain swap. */
    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    for (;;) {
        if ((ctp = dispatch_block(ctp)) == NULL) { perror("dispatch_block"); return EXIT_FAILURE; }
        dispatch_handler(ctp);
    }
}
