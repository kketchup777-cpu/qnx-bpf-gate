/* c_gateway/qnx_stub/sys/iofunc.h — host-only syntax shim.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/i/iofunc_func_init.html
 *
 * iofunc_* helpers used by c_gateway/src/sg_gate_qnx.c. Read the header comment
 * in sys/neutrino.h first: names/arities/field names match QNX 8.0, layout does
 * not, and this file is never used on a target.
 */
#ifndef SG_QNX_STUB_SYS_IOFUNC_H
#define SG_QNX_STUB_SYS_IOFUNC_H

#include "resmgr.h"
#include "sched.h" /* struct sched_param, for iofunc_attr_init() */

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* Real QNX 8.0 declares iofunc_attr_init() with a struct stat * (the mounted
 * directory) and a struct sched_param * (the dispatch priority recorded in the
 * attribute). Only the pointer types are needed, so a file-scope forward
 * declaration is enough and keeps this shim clear of the host's <sys/stat.h>. */
struct stat;

/* ------------------------------------------------------------------------- */
/* Attribute structures                                                       */
/* ------------------------------------------------------------------------- */

typedef struct _sg_stub_timespec {
    int64_t tv_sec;
    int64_t tv_nsec;
} sg_stub_timespec_t;

/* VERIFIED at T1 against the real <sys/iofunc.h>:
 * { flags, conf, dev, blocksize, funcs, power, size, ext_flags, timeres,
 *   reserved[4] }. There is no `pathconf` member, and `dev` is a dev_t (an
 * integer), not a void*. */
typedef struct _iofunc_mount {
    uint32_t        flags;
    uint32_t        conf;
    dev_t           dev;
    int32_t         blocksize;
    void           *funcs;
    void           *power;
    size_t          size;
    uint32_t        ext_flags;
    uint32_t        timeres;
    uint64_t        reserved[4];
} iofunc_mount_t;

/* iofunc_attr_t. The gate sets/reads: mode, nbytes, mount. Field NAMES are
 * real; offsets are not, and never matter on the host. */
/* The tag + typedef are declared in <sys/resmgr.h> because RESMGR_HANDLE_T is
 * this type and the connect prototypes there name it before this header. */
struct _iofunc_attr {
    uint32_t            flags;
    int32_t             mount_flags;
    iofunc_mount_t     *mount;
    uint64_t            nbytes;   /* device "size": 0 for a control device */
    sg_stub_timespec_t  mtime;
    sg_stub_timespec_t  atime;
    sg_stub_timespec_t  ctime;
    mode_t              mode;
    uid_t               uid;
    gid_t               gid;
    uint32_t            rdev;
    uint32_t            inode;
    int32_t             notify;
    iov_t               count;
};

/* The library's own OCB. A driver that extends the OCB sets RESMGR_OCB_T to its
 * own struct, embeds this as the first member, and supplies
 * iofunc_ocb_calloc/iofunc_ocb_free. The gate does NOT extend it (C1 removed the
 * extension when the write()-based arming path went away); it uses this one
 * as-is and reads ->attr to identify the node a frame arrived on (C7). */
typedef struct _iofunc_ocb {
    iofunc_attr_t *attr;
    uint32_t       flags;
    uint32_t       key;
    int64_t        offset;
    uint32_t       reserved[4];
} iofunc_ocb_t;

/* Real QNX: mode bits come from <sys/stat.h>. The gate needs only these.
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/s/stat.html
 * These are POSIX permission constants, not measurements of anything. */
#ifndef S_IFCHR
#  define S_IFCHR 0x020000u
#endif
#ifndef S_IPERM
#  define S_IPERM 0x0FFFu
#endif
#ifndef S_ISUID
#  define S_ISUID 0x0800u
#endif
#ifndef S_ISGID
#  define S_ISGID 0x0400u
#endif
#ifndef S_IRUSR
#  define S_IRUSR 0x0100u
#endif
#ifndef S_IWUSR
#  define S_IWUSR 0x0080u
#endif
#ifndef S_IRGRP
#  define S_IRGRP 0x0020u
#endif
#ifndef S_IWGRP
#  define S_IWGRP 0x0010u
#endif
/* Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/s/stat.html */
#ifndef S_IROTH
#  define S_IROTH 0x0004u
#endif
#ifndef S_IWOTH
#  define S_IWOTH 0x0002u
#endif
/* Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/s/stat.html */

/* ------------------------------------------------------------------------- */
/* Attribute bookkeeping                                                      */
/* ------------------------------------------------------------------------- */

/* Real QNX 8.0 signature.
 * https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/i/iofunc_attr_init.html
 * int iofunc_attr_init(iofunc_attr_t *attr, mode_t mode, struct stat *dir,
 *                      struct sched_param *sched_param);
 * `dir` is the directory the attribute belongs to (NULL for a driver's own
 * control node); `sched_param` supplies the dispatch priority recorded in the
 * attribute. Layout of iofunc_attr_t is host-only, the signature is real. */
int iofunc_attr_init(iofunc_attr_t *attr, mode_t mode, struct stat *dir,
                     struct sched_param *sched_param);
/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/i/iofunc_attr_lock.html */
int iofunc_attr_lock(iofunc_attr_t *attr);
int iofunc_attr_unlock(iofunc_attr_t *attr);
int iofunc_mount_track(resmgr_context_t *ctp, iofunc_mount_t *mountp);

/* OCB allocation hooks. A driver that extends the OCB (sets RESMGR_OCB_T to
 * its own struct) provides these two: the library calls them once per open()
 * and per close() instead of using the built-in default OCB. */
RESMGR_OCB_T *iofunc_ocb_calloc(resmgr_context_t *ctp, iofunc_attr_t *attr);
void iofunc_ocb_free(RESMGR_OCB_T *ocb);

/* ------------------------------------------------------------------------- */
/* Connect-table defaults (the iofunc "default connect" handlers)             */
/* ------------------------------------------------------------------------- */

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/i/iofunc_open_default.html
 * The *_default family all return _RESMGR_DEFAULT for messages that are not
 * theirs, which is what lets a custom open() fall through to the library. */
int iofunc_open_default(resmgr_context_t *ctp, io_open_t *msg,
                        iofunc_attr_t *attr, void *extra);
int iofunc_unlink_default(resmgr_context_t *ctp, io_unlink_t *msg,
                          iofunc_attr_t *attr);
int iofunc_rename_default(resmgr_context_t *ctp, io_rename_t *msg,
                          iofunc_attr_t *attr);
int iofunc_mknod_default(resmgr_context_t *ctp, io_open_t *msg,
                         iofunc_attr_t *attr);
int iofunc_readlink_default(resmgr_context_t *ctp, io_read_t *msg,
                            iofunc_attr_t *attr);
int iofunc_link_default(resmgr_context_t *ctp, io_unlink_t *msg,
                        iofunc_attr_t *attr);
int iofunc_mount_default(resmgr_context_t *ctp, io_open_t *msg,
                         iofunc_attr_t *attr);
int iofunc_umount_default(resmgr_context_t *ctp, io_unlink_t *msg,
                          iofunc_attr_t *attr);

/* ------------------------------------------------------------------------- */
/* I/O-table helpers                                                          */
/* ------------------------------------------------------------------------- */

/* Cheap write pre-flight: rejects non-writable handles and exposes nbytes.
 * Returns 0 to continue, or a negative errno the caller returns directly.
 *
 * Note the OCB parameter type: QNX 8.0 declares these with RESMGR_OCB_T, the
 * driver-overridable type, NOT with iofunc_ocb_t (which is only the struct a
 * driver embeds as its first member). Using iofunc_ocb_t here would make the
 * real headers' prototypes incompatible with ours. */
/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/i/iofunc_write_verify.html */
int iofunc_write_verify(resmgr_context_t *ctp, io_write_t *msg,
                        RESMGR_OCB_T *ocb);

/* iofunc's own reply for a completed write (not used for the gate's frame
 * path, which replies with telemetry JSON instead). */
int iofunc_write_default(resmgr_context_t *ctp, io_write_t *msg,
                         RESMGR_OCB_T *ocb);

/* The _RESMGR_DEFAULT fallthrough every custom devctl handler must end with. */
/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/i/iofunc_devctl_default.html */
int iofunc_devctl_default(resmgr_context_t *ctp, io_devctl_t *msg,
                          RESMGR_OCB_T *ocb);

/* ------------------------------------------------------------------------- */
/* Reply helpers                                                              */
/* ------------------------------------------------------------------------- */

/* There is NO iofunc_write_reply() in QNX 8.0. Verified at T2 against the real
 * <sys/iofunc.h>: the stub had invented it, and using it failed the target
 * build. The documented write() reply idiom is
 *     _IO_SET_WRITE_NBYTES(ctp, nbytes); return _RESMGR_NPARTS(0);
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/i/iofunc_write_default.html */
int iofunc_write_short(resmgr_context_t *ctp);

/* Generic reply over an explicit iovec, used by the devctl handlers. */
int iofunc_rep(resmgr_context_t *ctp, int status, unsigned flags,
               iov_t *iov, int parts);

#endif /* SG_QNX_STUB_SYS_IOFUNC_H */
