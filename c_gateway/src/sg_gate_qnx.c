/* sg_gate_qnx.c — QNX 8.0 Neutrino resource manager for /dev/can-gate.
 * SPDX-License-Identifier: Apache-2.0
 *
 * This is the ONLY file in the project that touches the QNX API surface. All
 * product logic (policy acceptance, frame evaluation, fail-safe latching,
 * telemetry accounting) lives in sg_gate.c / sg_vm.c and is byte-identical on
 * the host — see docs/CONTRACTS.md §1 (slice D) and sg_sys.h.
 *
 * Two mutually exclusive compile modes:
 *
 *   __QNX__                the real target build. Every declaration comes from
 *                          the QNX SDP 8.0 headers (Makefile.qnx adds
 *                          ${QNX_TARGET}/usr/include, never qnx_stub/).
 *
 *   SG_QNX_STATIC_CHECK    host-only syntax check with no SDP installed. The
 *                          QNX headers are replaced by c_gateway/qnx_stub/,
 *                          reached through *relative* includes ("../qnx_stub/
 *                          …") so a stub can never shadow a real SDP header,
 *                          and the stub is guaranteed never to be on the
 *                          target include path. The shims are self-contained:
 *                          this file declares no library function itself, so
 *                          the two modes differ only in the header path.
 *
 * Design decisions recorded here because they are reviewable on the target
 * only (there is no QNX SDP on this machine — see qnx_build.sh, which prints
 * SKIPPED and exits 0 when Docker is absent, and secpol/README.md):
 *
 *  D1. One dispatch context, one thread, SCHED_FIFO at SG_SCHED_PRIO (63).
 *      The safety loop must never be pre-empted by ordinary infotainment work,
 *      so SchedSet() puts the single dispatch thread in the realtime class
 *      before it starts blocking. A thread pool was removed deliberately
 *      (integration plan C2): with one handler thread there is no second
 *      reader that could observe a half-swapped policy, which is what makes the
 *      verify-then-swap in sg_gate.c sufficient without a lock.
 *  D2. OCB state is extended (RESMGR_OCB_T == struct sg_ocb) so devctl can put
 *      one connection into single-shot "policy bytes" mode. That keeps the
 *      io_write() frame path allocation-free and lock-free.
 *  D3. io_write() replies with the LAST frame's telemetry line plus the
 *      client's byte count (rationale at the handler). Every line — not only
 *      the last — also goes to the JSONL sink.
 *  D4. Every failure after sg_gate_init() latches SG_PANIC_INTERNAL: a gateway
 *      that cannot prove it is protecting the bus must not look healthy.
 *  D5. The initial sealed policy comes from the fixed path SG_INITIAL_POLICY
 *      ("/etc/sealed-sdv/active.sealed"), NOT from a sibling of
 *      rt->device_path and not from rt->log_path. It is a boot-time,
 *      root-owned, read-only image; hot updates arrive only over
 *      devctl(POLICY_LOAD).
 */

/* No OCB extension. The previous code defined RESMGR_OCB_T == struct sg_ocb to
 * give one connection a single-shot "policy bytes" mode, so a policy could be
 * pushed with write() as well as devctl(). Integration plan C2 removes that mode
 * (policy loads are devctl-only), and with it the reason to extend the OCB. We
 * now use the library's default OCB, which is also what the real QNX headers
 * expect: RESMGR_OCB_T is IOFUNC_OCB_T.
 *
 * This mattered: the hand-written stub let us redefine RESMGR_OCB_T, but in the
 * real sys/iofunc.h any driver-supplied value must be *complete before*
 * <sys/iofunc.h> is read, because RESMGR_OCB_T is pasted into
 * iofunc_ocb_calloc()'s prototype. Defining it after the include is a type
 * conflict (T1 caught this and 6 further errors). */

#if defined(__QNX__)

/* Real QNX 8.0 headers, in the order a resource manager needs them.
 *
 * <sys/types.h> FIRST: under -D__EXT_QNX it is what defines iov_t (from
 * __IOVEC_T) and msg_t. Including it later in the file left iov_t undefined and
 * turned SETIOV into an implicit declaration -- a T1 finding, not a guess. */
#  include <sys/types.h>
#  include <sys/sched.h>
#  include <sys/neutrino.h>
#  include <sys/process.h>
#  include <sys/dispatch.h>
#  include <sys/resmgr.h>
#  include <sys/iofunc.h>
#  include <devctl.h>
#  include <ha/ham.h>
#  include <secpol/secpol.h>

#  define SG_QNX_SHIM 0

#elif defined(SG_QNX_STATIC_CHECK)

/* Host-only shims. Note the *relative* includes: they resolve to
 * c_gateway/qnx_stub/... relative to this file, so they work with or without
 * -I c_gateway/qnx_stub and can never be picked up by the target build. */
#  include "../qnx_stub/sys/sched.h"
#  include "../qnx_stub/sys/neutrino.h"
#  include "../qnx_stub/sys/dispatch.h"
#  include "../qnx_stub/sys/resmgr.h"
#  include "../qnx_stub/sys/iofunc.h"
#  include "../qnx_stub/devctl.h"
#  include "../qnx_stub/ha/ham.h"
#  include "../qnx_stub/secpol/secpol.h"

#  define SG_QNX_SHIM 1

#else

/* Neither mode: keep the file parseable (it defines nothing) so a stray `make`
 * on a host can never build the QNX driver into libsgate. */
#  define SG_QNX_SHIM 0

#endif /* __QNX__ / SG_QNX_STATIC_CHECK */

#if defined(__QNX__) || defined(SG_QNX_STATIC_CHECK)

/* Plain libc, identical in both modes (the shims deliberately cover only the
 * QNX API, never libc, so no declaration can disagree with the host). */
#  include <errno.h>
#  include <stdint.h>
#  include <stdio.h>
#  include <stdlib.h>
#  include <string.h>
#  include <sys/types.h>
#  include <unistd.h>
#  include <sys/neutrino.h>
#  include <sys/process.h>

#  include "sg_sys.h"
#  include "sg_devctl.h"

/* ------------------------------------------------------------------------- */
/* Prototypes                                                                 */
/* sg_sys.h declares these only in its __QNX__ branch, and this file must also */
/* satisfy -Wmissing-prototypes in the SG_QNX_STATIC_CHECK mode.              */
/* ------------------------------------------------------------------------- */
int sg_qnx_run(const sg_runtime_t *rt);
static void sg_qnx_ham_armed_externally(void);

/* ------------------------------------------------------------------------- */
/* Tuning constants                                                           */
/* ------------------------------------------------------------------------- */

/* D5: boot-time sealed policy. A fixed, root-owned, read-only path: an attacker
 * who can write here can already replace the binary, so a path relative to the
 * device node would only add ambiguity. */
#  define SG_INITIAL_POLICY "/etc/sealed-sdv/active.sealed"



/* Bytes of QNX message framing (io_devctl_t / io_write_t headers) the
 * top-level message buffer must carry in addition to the payload. */
#  define SG_QNX_MSG_OVERHEAD 256u

/* Received-message parts: header + inline payload + the segmented remainder of
 * a large devctl(POLICY_LOAD) or a multi-frame write(). */
#  define SG_QNX_NPARTS_MAX 8u

/* HAM entity name; also the string that shows up in `pidin`/HAM output. It is
 * referenced by sg-ham-arm, which does the attaching out of process. */
#  define SG_QNX_HAM_ENTITY "sealed-sdv-gate"

/* Largest inbound policy payload: one sealed- or raw-image blob, capped by the
 * frozen ABI. */
#  define SG_QNX_MAX_LOAD_BYTES SG_MAX_POLICY_BYTES

/* OCB kinds. A connection is in FRAME mode unless devctl armed it for a single
 * policy write (D2). */

/* ------------------------------------------------------------------------- */
/* Module state                                                               */
/* ------------------------------------------------------------------------- */

static sg_gate_t   sg_gate_storage;  /* the one gate this process owns    */
static sg_gate_t  *sg_gate;          /* NULL until sg_qnx_run() starts    */
static const char *sg_device_path = SG_DEVICE_PATH;

/* C7 ingress ports. These constants are mirrored in sg_abi.h for the host
 * build and in the Rust CLI; the QNX driver is where they become real paths. */
#define SG_NODE_CTL          SG_DEVICE_PATH "/ctl"
#define SG_NODE_CHASSIS      SG_DEVICE_PATH "/in/chassis"
#define SG_NODE_INFOTAINMENT  SG_DEVICE_PATH "/in/infotainment"
/* Ingress ports live in sg_abi.h (C7) so the VM, the gate and the policy all
 * agree on the numbering. */
static FILE       *sg_telemetry;     /* rt->log_path, or stderr           */

static dispatch_t             *sg_dpp;
static dispatch_context_t     *sg_ctp;   /* single-threaded loop (C2) */
static resmgr_connect_funcs_t  sg_connect_funcs;
static resmgr_io_funcs_t       sg_io_funcs;
static iofunc_attr_t           sg_attr;      /* ctl: devctl only           */

/* C7: one attribute per ingress node, so io_write() can recover WHICH path a
 * frame arrived on. The port is stored in the attribute's inode number, which is
 * ours to define for a device node and survives the trip through the default
 * iofunc OCB (the OCB points at its attr, and we never resize it). Deriving the
 * port from `ctp->info.pid` or from frame bytes would both be forgeable; the
 * attribute cannot be chosen by the writer, it is the path it opened. */
static iofunc_attr_t           sg_attr_in[2];
#define SG_ATTR_INODE_CHASSIS      ((ino_t)SG_INGRESS_CHASSIS)
#define SG_ATTR_INODE_INFOTAINMENT ((ino_t)SG_INGRESS_INFOTAINMENT)

/* Map an OCB back to the ingress port it was opened on. Returns
 * SG_INGRESS_UNBOUND for the ctl node (which rejects write) and for any OCB we
 * did not create, so an unknown path can never be treated as chassis. */
static uint32_t sg_qnx_ocb_ingress(const RESMGR_OCB_T *ocb)
{
    const iofunc_ocb_t  *o = (const iofunc_ocb_t *)(const void *)ocb;
    const iofunc_attr_t *a;

    /* RESMGR_OCB_T is `void` when <sys/resmgr.h> was pulled in before the driver
     * declared IOFUNC_OCB_T, and `struct _iofunc_ocb` otherwise. Casting through
     * the concrete `iofunc_ocb_t` typedef is correct in both cases and keeps the
     * OCB extension removed (C1). */
    if (o == NULL || o->attr == NULL) {
        return SG_INGRESS_UNBOUND;
    }
    a = o->attr;
    if (a == &sg_attr_in[0]) {
        return SG_INGRESS_CHASSIS;
    }
    if (a == &sg_attr_in[1]) {
        return SG_INGRESS_INFOTAINMENT;
    }
    return SG_INGRESS_UNBOUND;
}
static iofunc_mount_t          sg_mount;
static resmgr_attr_t           sg_resmgr_attr;

/* Static scratch buffer: the gateway must not allocate on the safety path, and
 * this is only touched from the dispatch thread (D1). */
static uint8_t sg_load_buf[SG_QNX_MAX_LOAD_BYTES];

/* ------------------------------------------------------------------------- */
/* Fail-safe reporting (D4)                                                   */
/* ------------------------------------------------------------------------- */

static void sg_qnx_fail(sg_gate_t *g, const char *what, int err);

/* Latch the gate and report on stderr. Every bail-out in this file goes through
 * here: the driver never returns to a caller while silently unprotected. Safe
 * to call before, during or after attach. */
static void sg_qnx_fail(sg_gate_t *g, const char *what, int err)
{
    if (g != NULL)
    {
        sg_gate_latch(g, SG_PANIC_INTERNAL);
    }
    if (err != 0)
    {
        (void)fprintf(stderr, "can-gate: %s: %s\n", what, strerror(err));
    }
    else
    {
        (void)fprintf(stderr, "can-gate: %s\n", what);
    }
    (void)fprintf(stderr,
                  "can-gate: fail-safe latch = SG_PANIC_INTERNAL, all traffic "
                  "blocked until an operator reloads a sealed policy\n");
    (void)fflush(stderr);
}

/* ------------------------------------------------------------------------- */
/* Telemetry sink                                                             */
/* ------------------------------------------------------------------------- */

static void sg_qnx_telemetry_open(const sg_runtime_t *rt);
static void sg_qnx_telemetry_line(const char *buf, size_t len);
static void sg_qnx_telemetry_close(void);

static void sg_qnx_telemetry_open(const sg_runtime_t *rt)
{
    sg_telemetry = stderr;
    if ((rt != NULL) && (rt->log_path != NULL) && (rt->log_path[0] != '\0'))
    {
        FILE *f = fopen(rt->log_path, "a");

        if (f != NULL)
        {
            sg_telemetry = f;
        }
        else
        {
            /* Non-fatal: telemetry must never be the reason traffic stops.
             * Fall back to stderr and keep the counters authoritative. */
            (void)fprintf(stderr,
                          "can-gate: cannot open telemetry sink %s: %s "
                          "(falling back to stderr)\n",
                          rt->log_path, strerror(errno));
        }
    }
}

static void sg_qnx_telemetry_line(const char *buf, size_t len)
{
    FILE *f = (sg_telemetry != NULL) ? sg_telemetry : stderr;

    if ((buf == NULL) || (len == 0u))
    {
        return;
    }
    (void)fwrite(buf, (size_t)1, len, f);
    (void)fputc('\n', f);
    (void)fflush(f);
}

static void sg_qnx_telemetry_close(void)
{
    if ((sg_telemetry != NULL) && (sg_telemetry != stderr))
    {
        (void)fclose(sg_telemetry);
    }
    sg_telemetry = NULL;
}

/* ------------------------------------------------------------------------- */
/* HAM registration                                                           */
/* ------------------------------------------------------------------------- */

/* HAM is armed OUT OF PROCESS by the `sg-ham-arm` tool (integration plan C5).
 *
 * Why the split: the QNX 8.0 HAM API attaches an entity to a *pid* and adds a
 * restart action that carries a command line.
 *
 *   ham_entity_t *ham_attach(const char *ename, int reserved, pid_t pid,
 *                            const char *line, unsigned flags);
 *   ham_condition_t *ham_condition(ham_entity_t *ehdl, int type,
 *                                  const char *cname, unsigned flags);
 *   ham_action_t *ham_action_restart(ham_condition_t *chdl, const char *aname,
 *                                    const char *path, unsigned flags);
 *
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.ham/topic/hamapi/ham_attach.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.ham/topic/hamapi/ham_condition.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.ham/topic/hamapi/ham_action_restart.html
 *
 * Self-attachment from inside the gate would mean the process registers its own
 * restart command line, which is a policy decision (which binary, which -T
 * type, which priority) that belongs to the launch configuration, not to the
 * binary. Arming from a separate tool also keeps the security policy simple:
 * only sg-ham-arm needs the HAM entity, so the gate itself never has to be
 * granted that ability.
 *
 * The gate therefore does NOT call any ham_* function any more. The previous
 * code used a six-argument ham_attach(), a ham_action() function and the
 * HAM_COND_x / HAM_ACTION_x flag constants, none of which exist in QNX 8.0
 * (defect D5).
 */

/* No-op kept so sg_qnx_run()'s sequence reads the same as the plan's
 * architecture, and so a future in-process need has an obvious place to live.
 * It deliberately does nothing rather than an invented HAM call. */
static void sg_qnx_ham_armed_externally(void)
{
    (void)fprintf(stderr,
                  "can-gate: HAM arming is out of process; run "
                  "`sg-ham-arm %ld \"<full restart command>\"`\n",
                  (long)getpid());
}

/* ------------------------------------------------------------------------- */
/* C11: secpol                                                               */
/* ------------------------------------------------------------------------- */
/* The five capability names. They are string literals in one place so
 * tests/host/check_secpol_class.py can compare the set this driver actually
 * enforces against the `class can_gate { ... }` list in secpol/gate.pol. If the
 * two ever drift, the policy grants a permission nothing checks (a silent hole)
 * or the gate demands one the policy never grants (a dead gate) -- which is why
 * this is a real comparison in eval, not a SKIP.
 *
 * They are process-level capabilities, not per-object ones, so every check
 * passes otype 0. */
#define SG_PERM_SEND    "send"     /* may write frames to an ingress node     */
#define SG_PERM_OBSERVE "observe"  /* may read stats / policy info            */
#define SG_PERM_LOAD    "load"     /* may devctl(POLICY_LOAD)                 */
#define SG_PERM_LATCH   "latch"    /* may devctl(LATCH)                       */
#define SG_PERM_CLEAR   "clear"    /* may devctl(LATCH_CLEAR)                 */

static secpol_file_t *sg_secpol;                 /* NULL: default policy file */
static secpol_permission_t *sg_perm_send;
static secpol_permission_t *sg_perm_observe;
static secpol_permission_t *sg_perm_load;
static secpol_permission_t *sg_perm_latch;
static secpol_permission_t *sg_perm_clear;

/* Resolve one capability. A NULL result is a REFUSAL, never "allow": the docs
 * say secpol_get_permission() returns NULL on failure, and with a policy in
 * force an unknown class or permission is always denied. Treating NULL as
 * "no policy, so permit" would turn a typo in gate.pol into an open gate. */
static secpol_permission_t *sg_qnx_perm(const char *name)
{
    secpol_permission_t *p = secpol_get_permission(sg_secpol, "can_gate", name,
                                                   0u);

    if (p == NULL)
    {
        (void)fprintf(stderr,
                      "can-gate: secpol has no can_gate/%s permission; every "
                      "request needing it will be REFUSED\n", name);
    }
    return p;
}

/* Check a capability for a client. Returns 1 when permitted, 0 when denied, and
 * deliberately does not distinguish errno: the QNX docs say all errors should be
 * treated identically, and "denied" is the only safe reading of an error. */
static int sg_qnx_permitted(const resmgr_context_t *ctp,
                            const secpol_permission_t *perm)
{
    if (ctp == NULL || perm == NULL)
    {
        return 0;
    }
    return (secpol_check_permission(&ctp->info, 0u, perm) == 0) ? 1 : 0;
}

/* ------------------------------------------------------------------------- */
/* C9: the LKG filesystem                                                    */
/* ------------------------------------------------------------------------- */
/* Last known good policy. /dev/shmem is a tmpfs, so it survives a restart of the
 * process (and HAM's restart action) but not a node reboot -- which is the right
 * scope: within one boot, an operator's approved policy should outlive a crash;
 * across a reboot, the firmware's boot policy should win. */
#  define SG_LKG_POLICY "/dev/shmem/sealed-sdv.lkg"
/* The gate core is OS-free (eval check c:gate-core-os-free), so the three file
 * operations live here and the boot DECISION stays in sg_gate.c. /dev/shmem is a
 * tmpfs: it survives a process or HAM restart, not a node reboot, which is the
 * right scope -- within one boot an operator's approved policy should outlive a
 * crash; across a reboot the firmware's boot image should win. */

static int sg_qnx_lkg_path(char *out, size_t cap, const char *suffix)
{
    size_t a = strlen(SG_LKG_POLICY);
    size_t b = strlen(suffix);

    if (a + b + 1u > cap)
    {
        return -1;
    }
    memcpy(out, SG_LKG_POLICY, a);
    memcpy(out + a, suffix, b);
    out[a + b] = '\0';
    return 0;
}

#define SG_QNX_LKG_PATH_MAX 256u

static int sg_qnx_lkg_read_epoch(void *ctx)
{
    char  path[SG_QNX_LKG_PATH_MAX];
    FILE *f;
    int   v = 0;

    (void)ctx;
    if (sg_qnx_lkg_path(path, sizeof path, ".epoch") != 0)
    {
        return -1;
    }
    f = fopen(path, "rb");
    if (f == NULL)
    {
        return 0;   /* no epoch: first boot */
    }
    if (fscanf(f, "%d", &v) != 1)
    {
        v = 0;
    }
    (void)fclose(f);
    return (v < 0) ? 0 : v;
}

static int sg_qnx_lkg_write_epoch(void *ctx, int value)
{
    char  path[SG_QNX_LKG_PATH_MAX];
    FILE *f;

    (void)ctx;
    if (sg_qnx_lkg_path(path, sizeof path, ".epoch") != 0)
    {
        return -1;
    }
    f = fopen(path, "wb");
    if (f == NULL)
    {
        return -1;
    }
    if (fprintf(f, "%d\n", value) < 0)
    {
        (void)fclose(f);
        return -1;
    }
    return (fclose(f) == 0) ? 0 : -1;
}

static int sg_qnx_lkg_read_bytes(void *ctx, uint8_t *buf, size_t cap,
                                 size_t *out_len)
{
    FILE  *f;
    size_t n;

    (void)ctx;
    f = fopen(SG_LKG_POLICY, "rb");
    if (f == NULL)
    {
        return -1;
    }
    n = fread(buf, 1u, cap, f);
    (void)fclose(f);
    *out_len = n;
    return (n > 0u) ? 0 : -1;
}

static void sg_qnx_lkg_io(sg_lkg_io_t *io)
{
    io->ctx = NULL;
    io->read_epoch = sg_qnx_lkg_read_epoch;
    io->write_epoch = sg_qnx_lkg_write_epoch;
    io->read_bytes = sg_qnx_lkg_read_bytes;
}

/* Mirror an accepted envelope, then set the epoch to 1 ("stored, not yet booted
 * from"). The NEXT start bumps it to 2, which is what selects the LKG path. */
static int sg_qnx_lkg_store(const uint8_t *bytes, size_t len)
{
    FILE *f;

    if (bytes == NULL || len == 0u)
    {
        return -1;
    }
    f = fopen(SG_LKG_POLICY, "wb");
    if (f == NULL)
    {
        return -1;
    }
    if (fwrite(bytes, 1u, len, f) != len)
    {
        (void)fclose(f);
        return -1;
    }
    if (fclose(f) != 0)
    {
        return -1;
    }
    return sg_qnx_lkg_write_epoch(NULL, 1);
}

/* ------------------------------------------------------------------------- */
/* Connect functions                                                          */
/* ------------------------------------------------------------------------- */

/* open: kept as the iofunc default (mode/permission checks, OCB allocation,
 * standard reply headers). Documented limitation: this gateway does not
 * distinguish an "operator" at open() time. Credential separation is enforced
 * by secpol (secpol/gate.pol: only the `operator` type may issue
 * devctl(POLICY_LOAD)), not by open(O_RDWR). Write mode alone grants only frame
 * ingest, which is exactly what an infotainment producer needs, and it cannot
 * change the policy. */

/* open: establish the two data-path capabilities up front so a client without
 * can_gate/send cannot even hold a write descriptor. iofunc_open_default() does
 * the mode/permission/OCB work; the secpol checks are ours (C11).
 *
 * `send` is required to open an ingress node for writing, `observe` to open it
 * for reading. The ctl node needs neither: its capabilities are checked per
 * devctl, where the policy decision actually lives. */
static int sg_qnx_connect_open(resmgr_context_t *ctp, io_open_t *msg,
                               RESMGR_HANDLE_T *handle, void *extra);

static int sg_qnx_connect_open(resmgr_context_t *ctp, io_open_t *msg,
                               RESMGR_HANDLE_T *handle, void *extra)
{
    int rc = iofunc_open_default(ctp, msg, handle, extra);

    if (rc != EOK)
    {
        return rc;
    }
    /* The access mode the client asked for. <sys/iomsg.h> gives io_open_t as a
     * union whose _io_connect member carries the O_* flags: `mode` holds
     * _IO_FLAG_*, `access` holds S_I*. The old `msg->io.mode` spelling does not
     * exist (T1/T2 verified against the real header). */
    if ((msg->connect.mode & _IO_FLAG_WR) != 0u)
    {
        if (!sg_qnx_permitted(ctp, sg_perm_send))
        {
            (void)fprintf(stderr,
                          "can-gate: REFUSED open(O_WRONLY): the client is not "
                          "permitted can_gate/send\n");
            return EPERM;
        }
    }
    else if ((msg->connect.mode & _IO_FLAG_RD) != 0u)
    {
        if (!sg_qnx_permitted(ctp, sg_perm_observe))
        {
            return EPERM;
        }
    }
    return EOK;
}

/* unlink of /dev/can-gate: refused. If the safety node can be removed, the
 * producer's writes start failing with ENOENT and the platform loses its single
 * enforcement point. */
static int sg_qnx_connect_unlink(resmgr_context_t *ctp, io_unlink_t *msg,
                                 RESMGR_HANDLE_T *handle, void *reserved);

static int sg_qnx_connect_unlink(resmgr_context_t *ctp, io_unlink_t *msg,
                                 RESMGR_HANDLE_T *handle, void *reserved)
{
    (void)ctp;
    (void)msg;
    (void)handle;
    (void)reserved;
    return EACCES;
}

/* rename of /dev/can-gate: refused for the same reason. EACCES rather than
 * ENOSYS keeps `mv`/`rm` failing loudly instead of suggesting "not supported
 * here, try elsewhere". */
static int sg_qnx_connect_rename(resmgr_context_t *ctp, io_rename_t *msg,
                                 RESMGR_HANDLE_T *handle,
                                 io_rename_extra_t *extra);

static int sg_qnx_connect_rename(resmgr_context_t *ctp, io_rename_t *msg,
                                 RESMGR_HANDLE_T *handle,
                                 io_rename_extra_t *extra)
{
    (void)ctp;
    (void)msg;
    (void)handle;
    (void)extra;
    return EACCES;
}

/* ------------------------------------------------------------------------- */
/* io_write: CAN frame ingest + single-shot policy bytes (D3)                 */
/* ------------------------------------------------------------------------- */

static int sg_qnx_io_write(resmgr_context_t *ctp, io_write_t *msg,
                           RESMGR_OCB_T *ocb);

static int sg_qnx_io_write(resmgr_context_t *ctp, io_write_t *msg,
                           RESMGR_OCB_T *ocb)
{
    sg_gate_t *g = sg_gate;
    uint32_t   nbytes = msg->i.nbytes;
    uint32_t   frame_sz = (uint32_t)sizeof(sg_can_frame_t);

    if (g == NULL)
    {
        return ENODEV;
    }
    /* C7: the writer's identity is the path it opened, recovered from the
     * default iofunc OCB's attribute. Policy loads are devctl-only (C2), so the
     * OCB carries no policy state. */
    uint32_t   port = sg_qnx_ocb_ingress(ocb);

    /* ---- path B: frame stream -------------------------------------------- */
    if ((nbytes == 0u) || ((nbytes % frame_sz) != 0u))
    {
        /* Not a whole number of packed frames: count every byte-group as
         * dropped and never hand a partial frame to the VM (CONTRACTS §7). */
        uint64_t groups = (uint64_t)(nbytes / frame_sz);

        if ((nbytes % frame_sz) != 0u)
        {
            groups += 1ull;
        }
        if (groups == 0ull)
        {
            groups = 1ull;
        }
        g->stats.dropped += groups;
        sg_qnx_fail(g, "io_write: payload is not a multiple of "
                       "sizeof(sg_can_frame_t)", 0);
        return EINVAL;
    }

    {
        uint32_t count = nbytes / frame_sz;
        uint32_t i;
        char     line[SG_TELEMETRY_JSON_MAX];
        size_t   line_len = 0u;

        for (i = 0u; i < count; i++)
        {
            sg_can_frame_t frame;
            sg_vm_result_t res;
            size_t         off = sizeof(io_write_t) + ((size_t)i * frame_sz);

            if (resmgr_msgread(ctp, &frame, sizeof(frame), off)
                != (int)sizeof(frame))
            {
                g->stats.dropped += 1ull;
                sg_qnx_fail(g, "io_write: frame unreadable", EIO);
                return EIO;
            }

            /* Strict validation before the VM: a malformed frame is dropped,
             * never evaluated (CONTRACTS §7). */
            if (sg_frame_validate(&frame) == 0)
            {
                g->stats.dropped += 1ull;
                continue;
            }

            sg_gate_eval_from(g, &frame, port, &res);
            line_len = sg_gate_format_telemetry_from(g, &frame, &res, port,
                                                     line, sizeof(line));
            if (line_len > 0u)
            {
                sg_qnx_telemetry_line(line, line_len);
            }
        }

        /* write() must return the number of bytes CONSUMED, via the documented
         * helper: iofunc_write_reply() sets ctp->status and returns the value
         * the dispatch layer needs.
         *
         * Two bugs lived here and T2 found both at once as a hung sgctl:
         *
         *  1. the handler returned _RESMGR_NOREPLY after merely setting the byte
         *     count, i.e. it claimed to have replied without replying. The
         *     client stayed REPLY-blocked forever, and on QNX Neutrino a
         *     REPLY-blocked client cannot even be killed until the server
         *     replies.
         *  2. it also called resmgr_msgwrite(ctp, line, ...) and then replied,
         *     which is a double-reply hazard. The per-frame decision is already
         *     durable in the JSONL sink, so nothing needs echoing here; a
         *     producer that wants verdicts reads the sink or calls
         *     devctl(STATS).
         *
         * There is no iofunc_write_reply() in QNX 8.0 (the stub invented it):
         * the documented idiom is _IO_SET_WRITE_NBYTES + _RESMGR_NPARTS(0).
         *
         * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/i/iofunc_write_default.html */
        (void)line_len;
        _IO_SET_WRITE_NBYTES(ctp, nbytes);
        return _RESMGR_NPARTS(0);
    }
}

/* ------------------------------------------------------------------------- */
/* io_devctl                                                                  */
/* ------------------------------------------------------------------------- */

static int sg_qnx_io_devctl(resmgr_context_t *ctp, io_devctl_t *msg,
                            RESMGR_OCB_T *ocb);

/* Reply helper. The QNX 8.0 idiom for a devctl reply is: fill msg->o, point
 * ctp->iov[0] at header+payload, and return _RESMGR_NPARTS(1) so the dispatch
 * layer sends it. `ret_val` carries the device-specific status (0 = ok,
 * otherwise the sg_gate_* reason code).
 *
 * NOTE: returning _RESMGR_NOREPLY here is WRONG unless this function itself
 * calls MsgReply. It does not, so the client would block forever. */
static int sg_qnx_devctl_reply(resmgr_context_t *ctp, io_devctl_t *msg,
                               int ret_val, const void *out, size_t out_len);

static int sg_qnx_devctl_reply(resmgr_context_t *ctp, io_devctl_t *msg,
                               int ret_val, const void *out, size_t out_len)
{
    /* The device-data area of a devctl reply sits immediately after the
     * io_devctl header, inside the same reply message buffer. It is written as
     * explicit pointer arithmetic rather than through _DEVCTL_DATA() because
     * that macro's parameter form has differed between SDP releases; the layout
     * is identical and this spelling is unambiguous. */
    unsigned char *dst = (unsigned char *)(void *)&msg->o + sizeof(msg->o);

    if (out_len > (size_t)SG_MAX_POLICY_BYTES)
    {
        return ENOSPC;
    }

    (void)memset(&msg->o, 0, sizeof(msg->o));
    if ((out != NULL) && (out_len > 0u))
    {
        (void)memcpy(dst, out, out_len);
    }
    msg->o.ret_val = ret_val;
    /* o.nbytes is _Uint32t (unsigned) in the QNX 8.0 iomsg header, and out_len
     * is at most one fixed struct (~64 B), so this never truncates. Clamp and
     * convert once, explicitly. */
    msg->o.nbytes = (out_len > 0xFFFFFFFFu) ? 0xFFFFFFFFu : (uint32_t)out_len;

    /* _RESMGR_PTR() sets ctp->iov[0] to {&msg->o, n} and returns
     * _RESMGR_NPARTS(1), which is the value the dispatch layer must return so it
     * can send the reply itself.
     *
     * Returning _RESMGR_NOREPLY here was the T2 hang: it tells the dispatch
     * layer "I have already replied", but nothing had replied, so sgctl stayed
     * REPLY-blocked indefinitely and could not be killed.
     *
     * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/r/resmgr_attach.html
     *      (the _RESMGR_NPARTS/_RESMGR_PTR contract in <sys/resmgr.h>) */
    SETIOV(ctp->iov + 0, &msg->o, sizeof(msg->o) + out_len);
    return _RESMGR_NPARTS(1);
}

/* Reads the devctl input payload into `dst` (resmgr_msgread handles the
 * inline/multipart split). Returns the byte count, or -1 with errno set. */
static int sg_qnx_devctl_payload(resmgr_context_t *ctp, io_devctl_t *msg,
                                 void *dst, size_t cap);

static int sg_qnx_devctl_payload(resmgr_context_t *ctp, io_devctl_t *msg,
                                 void *dst, size_t cap)
{
    uint32_t nbytes = (uint32_t)msg->i.nbytes;

    if ((size_t)nbytes > cap)
    {
        errno = EINVAL;
        return -1;
    }
    if (nbytes == 0)
    {
        return 0;
    }
    if (resmgr_msgread(ctp, dst, (size_t)nbytes, sizeof(io_devctl_t))
        != (int)nbytes)
    {
        errno = EIO;
        return -1;
    }
    return (int)nbytes;
}

static int sg_qnx_io_devctl(resmgr_context_t *ctp, io_devctl_t *msg,
                            RESMGR_OCB_T *ocb)
{
    sg_gate_t *g = sg_gate;
    int        status;

    if (g == NULL)
    {
        return ENODEV;
    }

    /* Canonical QNX 8.0 devctl prelude: let iofunc answer the generic dcmds.
     * Anything else comes back as _RESMGR_DEFAULT and is ours. */
    status = iofunc_devctl_default(ctp, msg, ocb);
    if (status != _RESMGR_DEFAULT)
    {
        return status;
    }

    /* The dcmd carries direction/size bits, so the command number is recovered
     * with get_device_command() and the cases are the encoded constants from
     * sg_devctl.h (integration plan C3, defect D2). Switching on msg->i.dcmd
     * directly would silently never match once the direction bits are set.
     *
     * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/get_device_command.html */
    switch (get_device_command((uint32_t)msg->i.dcmd))
    {
    case SG_DEV_CMD(SG_QNX_DCMD_POLICY_LOAD):
    {
        /* C11: only an operator type may replace the enforcement policy. A NULL
         * permission handle (no policy file, or a typo in gate.pol) denies here
         * rather than defaulting open. */
        if (!sg_qnx_permitted(ctp, sg_perm_load))
        {
            (void)fprintf(stderr,
                          "can-gate: REFUSED device_command(0x%08x): the client "
                          "is not permitted can_gate/load\n",
                          (unsigned)msg->i.dcmd);
            return EPERM;
        }
        int              got;
        int              rc;
        sg_policy_info_t info;

        (void)ocb;

        /* One-step load only (integration plan C3: "one-step load with
         * verify-then-swap, no CAS"). The old two-step arming form -- a
         * zero-length POLICY_LOAD putting the OCB into write() mode, then
         * streaming bytes -- is gone with the OCB extension, so a zero-length
         * request is simply a malformed policy. */
        if (msg->i.nbytes == 0)
        {
            sg_qnx_fail(g, "devctl(POLICY_LOAD): empty policy", 0);
            return EINVAL;
        }

        got = sg_qnx_devctl_payload(ctp, msg, sg_load_buf,
                                    sizeof(sg_load_buf));
        if (got < 0)
        {
            sg_qnx_fail(g, "devctl(POLICY_LOAD): payload unreadable", errno);
            return errno;
        }

        rc = sg_gate_load_policy(g, sg_load_buf, (size_t)got);
        (void)fprintf(stderr,
                      "can-gate: POLICY_LOAD %zu bytes rc=%d "
                      "(generation=%u program_valid=%d)\n",
                      (size_t)got, rc, g->generation, g->program_valid);
        if (rc == 0)
        {
            /* C9: mirror the accepted image so a restart can come back on it.
             * Persistence is best-effort by design: an unwritable LKG costs the
             * restart convenience, never the safety function, so a failure is
             * reported and the load still succeeds. A REJECTED load persists
             * nothing, so a corrupt image can never become "last known good". */
            size_t sealed_n = 0u;
            const uint8_t *sealed_bytes = sg_gate_sealed_bytes(g, &sealed_n);

            if (sg_qnx_lkg_store(sealed_bytes, sealed_n) != 0)
            {
                (void)fprintf(stderr,
                              "can-gate: could not persist the LKG policy to "
                              "%s (restart will use the boot policy)\n",
                              SG_LKG_POLICY);
            }
        }

        /* Reply with the identity of whatever policy is now advertised: on
         * success the new one, on failure the previous generation plus
         * latched != 0. `ret_val` is the exact reason code. */
        sg_gate_policy_info(g, &info);
        return sg_qnx_devctl_reply(ctp, msg, rc, &info, sizeof(info));
    }

    case SG_DEV_CMD(SG_QNX_DCMD_POLICY_INFO):
    {
        sg_policy_info_t info;

        if (!sg_qnx_permitted(ctp, sg_perm_observe))
        {
            return EPERM;
        }

        sg_gate_policy_info(g, &info);
        return sg_qnx_devctl_reply(ctp, msg, 0, &info, sizeof(info));
    }

    case SG_DEV_CMD(SG_QNX_DCMD_PANIC_LATCH):
    {
        uint64_t         reason = 0ull;
        sg_policy_info_t info;
        int              got;

        if (!sg_qnx_permitted(ctp, sg_perm_latch))
        {
            return EPERM;
        }

        got = sg_qnx_devctl_payload(ctp, msg, &reason, sizeof(reason));
        if (got < 0)
        {
            sg_qnx_fail(g, "devctl(PANIC_LATCH): payload unreadable", errno);
            return errno;
        }
        if ((size_t)got != sizeof(reason))
        {
            sg_qnx_fail(g, "devctl(PANIC_LATCH): reason must be a u64", 0);
            return EINVAL;
        }

        /* Clamp to the frozen enum: an out-of-range reason is itself
         * suspicious, so it latches as SG_PANIC_OPERATOR rather than being
         * silently widened. A zero reason is also "operator". */
        if ((reason > (uint64_t)SG_PANIC_OPERATOR) || (reason == 0ull))
        {
            reason = (uint64_t)SG_PANIC_OPERATOR;
        }

        sg_gate_latch(g, (uint32_t)reason); /* idempotent by contract */
        sg_gate_policy_info(g, &info);
        return sg_qnx_devctl_reply(ctp, msg, 0, &info, sizeof(info));
    }

    case SG_DEV_CMD(SG_QNX_DCMD_LATCH_CLEAR):
    {
        uint64_t         token = 0ull;
        sg_policy_info_t info;
        int              got;
        int              rc;

        if (!sg_qnx_permitted(ctp, sg_perm_clear))
        {
            return EPERM;
        }
        got = sg_qnx_devctl_payload(ctp, msg, &token, sizeof(token));
        if (got < 0)
        {
            return errno;
        }
        if ((size_t)got != sizeof(token))
        {
            return EINVAL;
        }

        rc = sg_gate_latch_clear(g, token);
        if (rc != 0)
        {
            /* Wrong token: a failed operator authentication is not a safety
             * event by itself, so the latch is left untouched and the client
             * sees EPERM. */
            return EPERM;
        }
        sg_gate_policy_info(g, &info);
        return sg_qnx_devctl_reply(ctp, msg, 0, &info, sizeof(info));
    }

    case SG_DEV_CMD(SG_QNX_DCMD_STATS):
    {
        sg_stats_t stats;

        sg_gate_stats(g, &stats);
        return sg_qnx_devctl_reply(ctp, msg, 0, &stats, sizeof(stats));
    }

    default:
        /* Unknown dcmd: ENOTTY, which is what QNX drivers return and is
         * distinguishable from a rejected-but-known dcmd (EINVAL). */
        return ENOTTY;
    }
}

/* ------------------------------------------------------------------------- */
/* Initial policy load (D5)                                                   */
/* ------------------------------------------------------------------------- */

static int sg_qnx_load_initial_policy(sg_gate_t *g, const char *path);

/* Read SG_INITIAL_POLICY and hand it to the gate. A missing or invalid boot
 * policy is NOT fatal to the resource manager: the gate is already in its
 * built-in "block everything" fail-safe, the latch is raised so the condition is
 * visible over devctl, and the device still exists — which is the only way an
 * operator can load a replacement image. */
static int sg_qnx_load_initial_policy(sg_gate_t *g, const char *path)
{
    FILE  *f;
    size_t got;
    int    rc;

    f = fopen(path, "rb");
    if (f == NULL)
    {
        sg_qnx_fail(g, "initial sealed policy missing (gate stays fail-safe)", 0);
        return -1;
    }
    got = fread(sg_load_buf, (size_t)1, sizeof(sg_load_buf), f);
    (void)fclose(f);

    if (got == 0u)
    {
        sg_qnx_fail(g, "initial sealed policy is empty (gate stays fail-safe)",
                    0);
        return -1;
    }

    rc = sg_gate_load_policy(g, sg_load_buf, got);
    if (rc != 0)
    {
        sg_qnx_fail(g, "initial sealed policy rejected (gate stays fail-safe)",
                    0);
        return -1;
    }

    (void)fprintf(stderr, "can-gate: initial sealed policy %s accepted\n",
                  path);
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Setup helpers                                                              */
/* ------------------------------------------------------------------------- */

static int sg_qnx_set_realtime(struct sched_param *param);

/* SCHED_FIFO for the dispatch thread (D1).
 *
 * QNX 8.0 signature: int SchedSet(pid_t pid, int tid, int policy,
 *                                const struct sched_param *param);
 * pid 0 = this process, tid 0 = the calling thread, and the priority belongs in
 * sched_param (passing NULL means "keep the current priority", which would leave
 * us at the default 10 — not what a safety loop wants). `param` is filled here
 * and reused as the dispatch priority recorded in the attribute. */
static int sg_qnx_set_realtime(struct sched_param *param)
{
    (void)memset(param, 0, sizeof(*param));
    param->sched_priority = SG_SCHED_PRIO;

    if (SchedSet(0, 0, SCHED_FIFO, param) == -1)
    {
        return -1;
    }
    return 0;
}

static void sg_qnx_setup_funcs(void);

/* Build the attach attributes and both function tables.
 *
 * msg_max_size has to hold the top-level message buffer: the devctl header plus
 * one full policy blob (a policy load is the largest thing any client can
 * send). nparts_max covers header + inline payload + segmented remainder. */
static void sg_qnx_setup_funcs(void)
{
    (void)memset(&sg_connect_funcs, 0, sizeof(sg_connect_funcs));
    (void)memset(&sg_io_funcs, 0, sizeof(sg_io_funcs));
    (void)memset(&sg_resmgr_attr, 0, sizeof(sg_resmgr_attr));

    /* Fill both tables with the documented iofunc defaults, then override
     * exactly the entries this gateway owns. */
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &sg_connect_funcs,
                     _RESMGR_IO_NFUNCS, &sg_io_funcs);

    /* open/mknod/mount stay iofunc defaults (see the connect-function note
     * above); only unlink/rename are refused. */
    sg_connect_funcs.open = sg_qnx_connect_open;
    sg_connect_funcs.unlink = sg_qnx_connect_unlink;
    sg_connect_funcs.rename = sg_qnx_connect_rename;

    /* No read(): the device is write-only by design, so the iofunc read default
     * keeps behaving as it does for a zero-length device. */
    sg_io_funcs.write = sg_qnx_io_write;
    sg_io_funcs.devctl = sg_qnx_io_devctl;

    sg_resmgr_attr.flags = 0u;
    sg_resmgr_attr.nparts_max = SG_QNX_NPARTS_MAX;
    sg_resmgr_attr.msg_max_size =
        (unsigned)(sizeof(io_devctl_t) + SG_MAX_POLICY_BYTES)
        + SG_QNX_MSG_OVERHEAD;
    /* The real resmgr_attr_t is { flags, nparts_max, msg_max_size,
     * other_func, reserved[4] } -- there is no msg_condition member (T1 caught
     * this). Leaving other_func NULL means unhandled I/O messages go to the
     * library default. */
    sg_resmgr_attr.other_func = NULL;
}

static void sg_qnx_setup_attr(void);

/* Attribute for /dev/can-gate: a character-style control node owned by root,
 * group-writable, never world-accessible. secpol is the real boundary; the mode
 * bits are defence in depth for a policy-less boot.
 *
 * The real QNX 8.0 signature (verified against the SDP header, T1):
 *   void iofunc_attr_init(iofunc_attr_t *attr, mode_t mode,
 *                         iofunc_attr_t *dattr, struct _client_info *info);
 * NOT (mode, struct stat *dir, struct sched_param *): that was the stub's
 * invention. Passing dattr == NULL means the attribute is not derived from a
 * directory, which is the correct case for a driver-created node, and info ==
 * NULL skips the client-derived permission adjustment.
 *
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/i/iofunc_attr_init.html */
static void sg_qnx_setup_attr(void)
{
    (void)memset(&sg_attr, 0, sizeof(sg_attr));
    (void)memset(&sg_mount, 0, sizeof(sg_mount));

    /* The real iofunc_mount_t has { flags, conf, dev, blocksize, funcs, power,
     * size, ext_flags, timeres, reserved[4] } -- no `pathconf` member, and
     * `dev` is a dev_t (an integer), not a pointer (both T1 findings). */
    sg_mount.flags = 0u;
    sg_mount.conf = 0u;
    sg_mount.dev = 0;
    sg_mount.blocksize = 0;

    /* S_IFCHR | owner rw | group rw | no world access. */
    iofunc_attr_init(&sg_attr,
                     (mode_t)(S_IFCHR | S_IRUSR | S_IWUSR
                              | S_IRGRP | S_IWGRP),
                     NULL /* dattr: not derived from a directory */,
                     NULL /* info: no client-derived adjustment */);
    sg_attr.mount = &sg_mount;
    sg_attr.nbytes = 0ull; /* control device: no seekable content */

    /* C7 ingress nodes. Same ownership and mode as ctl, but each carries its
     * own identity, and that identity is the port. inode numbers are ours to
     * assign on a device node, and sg_qnx_ocb_ingress() compares attribute
     * POINTERS rather than trusting the number, so a stale ino cannot spoof a
     * port. Both are non-seekable stream nodes: nbytes stays 0 so a write is
     * never mistaken for a seekable-file append. */
    {
        size_t k;

        for (k = 0u; k < 2u; k++)
        {
            (void)memset(&sg_attr_in[k], 0, sizeof(sg_attr_in[k]));
            iofunc_attr_init(&sg_attr_in[k],
                             (mode_t)(S_IFCHR | S_IRUSR | S_IWUSR
                                      | S_IRGRP | S_IWGRP),
                             NULL, NULL);
            sg_attr_in[k].mount = &sg_mount;
            sg_attr_in[k].nbytes = 0ull;
            sg_attr_in[k].inode = (k == 0u) ? SG_ATTR_INODE_CHASSIS
                                            : SG_ATTR_INODE_INFOTAINMENT;
        }
    }
}

/* Release everything sg_qnx_run() built, innermost first. Idempotent. */
static void sg_qnx_teardown(void);

static void sg_qnx_teardown(void)
{
    if (sg_dpp != NULL)
    {
        (void)resmgr_detach(sg_dpp, 0, 0u);
        (void)dispatch_destroy(sg_dpp);
        sg_dpp = NULL;
    }
    sg_qnx_telemetry_close();
}

/* ------------------------------------------------------------------------- */
/* Entry point                                                                */
/* ------------------------------------------------------------------------- */

/* sg_qnx_run() — the QNX driver's main. Returns non-zero only after an
 * unrecoverable setup failure; on success it blocks in dispatch_block() forever
 * (HAM restarts the process if the loop ever stops heartbeating).
 *
 * Order matters:
 *   1. bind the pinned signer (nothing may be accepted before this)
 *   2. load the boot-time sealed policy (fail-safe latch on any problem)
 *   3. dispatch channel
 *   4. attach /dev/can-gate
 *   5. SCHED_FIFO, then the thread pool (workers inherit the FIFO class)
 *   6. HAM last: HAM must never re-spawn a process that cannot finish init
 *   7. block in dispatch
 */
int sg_qnx_run(const sg_runtime_t *rt)
{
    uint8_t           pinned[32];
    struct sched_param param;

    sg_gate = &sg_gate_storage;
    sg_gate_init(sg_gate);

    if (rt == NULL)
    {
        sg_qnx_fail(sg_gate, "sg_qnx_run: NULL runtime", EINVAL);
        return -1;
    }
    if (rt->pubkey_path == NULL)
    {
        sg_qnx_fail(sg_gate, "sg_qnx_run: no pinned public key path", EINVAL);
        return -1;
    }
    if ((rt->device_path != NULL) && (rt->device_path[0] != '\0'))
    {
        sg_device_path = rt->device_path;
    }

    sg_qnx_telemetry_open(rt);

    /* 1. Pinned signer. Without it every load would be rejected anyway; doing
     *    it first turns the failure into one clear diagnostic. */
    if (sg_read_pubkey_hex(rt->pubkey_path, pinned) != 0)
    {
        sg_qnx_fail(sg_gate, "cannot read pinned public key", 0);
        sg_qnx_teardown();
        return -1;
    }
    if (sg_gate_bind_signer(sg_gate, pinned) != 0)
    {
        sg_qnx_fail(sg_gate, "cannot bind pinned signer", 0);
        sg_qnx_teardown();
        return -1;
    }

    /* 2. Policy: on a RESTART, re-verify the last known good image and come up
     *    LATCHED with SG_PANIC_RESTART, so a restart can never silently resume
     *    traffic (C9). On a first boot, use the firmware's boot policy (D5).
     *
     *    A failure either way leaves the gate latched but the device available,
     *    so an operator can still devctl a good image in. */
    {
        sg_lkg_io_t lkg_io;
        int restored;

        sg_qnx_lkg_io(&lkg_io);
        restored = sg_gate_boot_from_lkg(sg_gate, &lkg_io);

        if (restored == 1)
        {
            /* Latched regardless of whether the LKG re-verified: a restart is an
             * event an operator must acknowledge. If verification failed the gate
             * additionally has no program, so traffic stays blocked. */
            sg_gate_latch(sg_gate, (uint32_t)SG_PANIC_RESTART);
            (void)fprintf(stderr,
                          "can-gate: restarted on the last known good policy "
                          "(generation=%u program_valid=%d); latched "
                          "SG_PANIC_RESTART until an operator clears it\n",
                          (unsigned)sg_gate->generation,
                          sg_gate->program_valid);
        }
        else
        {
            (void)sg_qnx_load_initial_policy(sg_gate, SG_INITIAL_POLICY);
        }
    }

    /* 2b. secpol capabilities (C11). Resolved BEFORE attaching because
     *     secpol_resmgr_attach() wants the policy in place. A NULL handle is a
     *     refusal, so a policy without a can_gate class yields a gate that
     *     accepts connections and then denies every operation: fail-safe, and
     *     the reason is printed once at startup. */
    sg_secpol = secpol_open(NULL, SECPOL_USE_AS_DEFAULT);
    sg_perm_send = sg_qnx_perm(SG_PERM_SEND);
    sg_perm_observe = sg_qnx_perm(SG_PERM_OBSERVE);
    sg_perm_load = sg_qnx_perm(SG_PERM_LOAD);
    sg_perm_latch = sg_qnx_perm(SG_PERM_LATCH);
    sg_perm_clear = sg_qnx_perm(SG_PERM_CLEAR);

    /* 3. Dispatch channel. dispatch_create_channel() is the QNX 8.0 call that
     *    also gives the resmgr its channel id up front. */
    sg_dpp = dispatch_create_channel(-1, 0u);
    if (sg_dpp == NULL)
    {
        sg_qnx_fail(sg_gate, "dispatch_create_channel failed", errno);
        sg_qnx_teardown();
        return -1;
    }

    /* 4. Attach the node. */
    sg_qnx_setup_funcs();
    sg_qnx_setup_attr();

    /* Three nodes, not one (integration plan C7): the PATH a frame arrives on
     * is the sender identity, so each ingress port gets its own node and its own
     * descriptor. sgctl talks only to /ctl, which accepts devctl and rejects
     * write().
     *
     *   /dev/can-gate/in/chassis         frames, ingress port 1
     *   /dev/can-gate/in/infotainment    frames, ingress port 2
     *   /dev/can-gate/ctl                devctl only
     *
     * All three share one attribute and one set of handler tables: single-threaded
     * dispatch means there is no per-node locking to get wrong. */
    {
        /* Each ingress node gets its OWN attribute (see sg_qnx_ocb_ingress):
         * that is what makes the sender identity unforgeable. */
        static const struct {
            const char    *path;
            iofunc_attr_t *attr;
        } sg_nodes[] = {
            { SG_NODE_CTL,          &sg_attr },
            { SG_NODE_CHASSIS,      &sg_attr_in[0] },
            { SG_NODE_INFOTAINMENT, &sg_attr_in[1] }
        };
        size_t ni;

        for (ni = 0u; ni < (sizeof sg_nodes / sizeof sg_nodes[0]); ni++)
        {
            int id = resmgr_attach(sg_dpp, &sg_resmgr_attr, sg_nodes[ni].path,
                                   _FTYPE_ANY, 0u, &sg_connect_funcs,
                                   &sg_io_funcs, sg_nodes[ni].attr);

            if (id == -1)
            {
                (void)fprintf(stderr, "can-gate: resmgr_attach(%s): %s\n",
                              sg_nodes[ni].path, strerror(errno));
                sg_qnx_fail(sg_gate, "resmgr_attach failed", errno);
                sg_qnx_teardown();
                return -1;
            }
        }
    }

    /* 5. Realtime dispatch. SchedSet() applies to the calling thread, and with a
     *    single-threaded loop (integration plan C2) that thread is the one that
     *    runs every io_write/devctl handler, so it is the only one that needs
     *    the realtime class. See docs/ARCHITECTURE.md: the one-thread design is
     *    what removes the policy-swap race, because there is no second handler
     *    that could observe a half-swapped policy.
     *
     *    Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/s/sched_setscheduler.html
     */
    if (sg_qnx_set_realtime(&param) != 0)
    {
        sg_qnx_fail(sg_gate, "SchedSet(SCHED_FIFO) failed", errno);
        sg_qnx_teardown();
        return -1;
    }

    /* 6. Allocate the dispatch context for the single-threaded loop.
     *    Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/dispatch_context_alloc.html */
    sg_ctp = dispatch_context_alloc(sg_dpp);
    if (sg_ctp == NULL)
    {
        sg_qnx_fail(sg_gate, "dispatch_context_alloc failed", errno);
        sg_qnx_teardown();
        return -1;
    }

    sg_qnx_ham_armed_externally();

    /* 7. HAM is armed out-of-process by sg-ham-arm (integration plan C5); this
     *    process only needs to exist and keep serving for the arm tool to
     *    attach to, which is why nothing below is a HAM call. */
    (void)fprintf(stderr,
                  "can-gate: attached %s, SCHED_FIFO prio %d, single-threaded "
                  "dispatch\n",
                  sg_device_path, SG_SCHED_PRIO);

    /* 8. The single-threaded dispatch loop, exactly as documented:
     *      ctp = dispatch_context_alloc(dpp);
     *      for (;;) { ctp = dispatch_block(ctp); dispatch_handler(ctp); }
     *
     *    dispatch_block() RETURNS the context to use (it may switch buffers in
     *    the resmgr combine path), and dispatch_handler() consumes that same
     *    context. The previous code passed a dispatch_t* here and never called
     *    dispatch_handler() at all (integration plan defect D4).
     *
     *    Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/dispatch_block.html
     *         https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/dispatch_handler.html
     */
    for (;;)
    {
        sg_ctp = dispatch_block(sg_ctp);
        if (sg_ctp == NULL)
        {
            sg_qnx_fail(sg_gate, "dispatch_block failed", errno);
            sg_qnx_teardown();
            return -1;
        }
        if (dispatch_handler(sg_ctp) == -1)
        {
            sg_qnx_fail(sg_gate, "dispatch_handler failed", errno);
            sg_qnx_teardown();
            return -1;
        }
    }
}

#endif /* __QNX__ || SG_QNX_STATIC_CHECK */

/* ------------------------------------------------------------------------- */
/* Target entry point                                                        */
/* ------------------------------------------------------------------------- */

/* The gateway binary needs a main() on the target. The host CLI's main lives in
 * sg_main.c (slice C) and drives the POSIX/`sgate sim` paths; it is not the QNX
 * boot-time entry point, and it may legitimately not be linked into a *target*
 * build. This definition therefore:
 *
 *   - is compiled only when SG_QNX_PROVIDE_MAIN is defined (Makefile.qnx adds
 *     it when no other main object is available, and check-qnx-static always
 *     adds it so the entry point is host syntax-checked too);
 *   - lives in this file rather than a new one, so there is exactly one QNX
 *     binding to review;
 *   - parses argv by hand (no getopt), so it is deterministic and free of the
 *     environment reads docs/CONTRACTS.md §11 forbids in decision paths;
 *   - hands everything to sg_qnx_run(), which owns the fail-safe latch. A
 *     failure here therefore still leaves the gate latched.
 *
 * Usage: can-gate -k <pinned-pubkey> [-l <telemetry.jsonl>] [-d <device>]
 */
#if defined(SG_QNX_PROVIDE_MAIN)

static void sg_qnx_usage(const char *argv0)
{
    (void)fprintf(stderr,
                  "usage: %s -k <pinned-pubkey> [-l <telemetry.jsonl>] "
                  "[-d <device>]\n"
                  "  -k  pinned Ed25519 signer key (lowercase hex text)\n"
                  "  -l  telemetry JSONL sink (default: stderr)\n"
                  "  -d  device path (default: %s)\n"
                  "  -h  this message\n"
                  "The initial sealed policy is read from %s.\n",
                  argv0, SG_DEVICE_PATH, SG_INITIAL_POLICY);
}

int main(int argc, char *argv[])
{
    sg_runtime_t rt;
    const char  *pubkey = NULL;
    const char  *log    = NULL;
    const char  *device = SG_DEVICE_PATH;
    int          i;
    int          rc;

    for (i = 1; i < argc; i++)
    {
        const char *arg = argv[i];

        if ((arg[0] != '-') || (arg[1] == '\0'))
        {
            (void)fprintf(stderr, "can-gate: unexpected argument '%s'\n", arg);
            sg_qnx_usage(argv[0]);
            return 2;
        }
        switch (arg[1])
        {
        case 'k':
            if (argv[i + 1] == NULL)
            {
                sg_qnx_usage(argv[0]);
                return 2;
            }
            pubkey = argv[++i];
            break;
        case 'l':
            if (argv[i + 1] == NULL)
            {
                sg_qnx_usage(argv[0]);
                return 2;
            }
            log = argv[++i];
            break;
        case 'd':
            if (argv[i + 1] == NULL)
            {
                sg_qnx_usage(argv[0]);
                return 2;
            }
            device = argv[++i];
            break;
        case 'h':
            sg_qnx_usage(argv[0]);
            return 0;
        default:
            (void)fprintf(stderr, "can-gate: unknown option '%s'\n", arg);
            sg_qnx_usage(argv[0]);
            return 2;
        }
    }

    if (pubkey == NULL)
    {
        (void)fprintf(stderr, "can-gate: -k <pinned-pubkey> is required\n");
        sg_qnx_usage(argv[0]);
        return 2;
    }

    rt.device_path = device;
    rt.pubkey_path = pubkey;
    rt.log_path    = log;
    rt.foreground  = 1;  /* QNX resource managers never daemonise: HAM drives
                          * the lifecycle and needs the pid it spawned. */
    rt.max_polls   = -1; /* run forever */

    rc = sg_qnx_run(&rt);

    /* sg_qnx_run() only returns on failure, and every failure path there
     * latches SG_PANIC_INTERNAL before returning. Report and exit non-zero so
     * init respawns us; never exit 0 on a failed safety start. */
    (void)fprintf(stderr, "can-gate: exiting with status %d (gate latched)\n",
                  rc);
    (void)fflush(stderr);
    return (rc == 0) ? 1 : 1;
}

#endif /* SG_QNX_PROVIDE_MAIN */
