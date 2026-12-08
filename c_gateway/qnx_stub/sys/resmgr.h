/* c_gateway/qnx_stub/sys/resmgr.h — host-only syntax shim.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * HOST-ONLY SHIM. The real declarations come from QNX SDP 8.0 <sys/resmgr.h>.
 * Never included in a QNX build. Read the header comment in sys/neutrino.h
 * first: names/arities/field names match QNX 8.0, layout does not.
 *
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/r/resmgr_attach.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/i/iofunc_func_init.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/r/resmgr_msgread.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/r/resmgr_msgwrite.html
 */
#ifndef SG_QNX_STUB_SYS_RESMGR_H
#define SG_QNX_STUB_SYS_RESMGR_H

#include "neutrino.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* C7: RESMGR_OCB_T points at the library OCB (see neutrino.h) so io_write() can
 * read ocb->attr to learn which node the write came from. Declare the tag here
 * so the prototypes below do not introduce it at function scope. On the target
 * the real <sys/iofunc.h> provides the full definition. */
struct _iofunc_ocb;

/* RESMGR_HANDLE_T is `iofunc_attr_t` (see neutrino.h), which <sys/iofunc.h>
 * defines AFTER this header. Declare the tag so the connect prototypes can name
 * it without re-ordering the includes the real SDP uses. */
typedef struct _iofunc_attr iofunc_attr_t;

/* ------------------------------------------------------------------------- */
/* Constants                                                                  */
/* ------------------------------------------------------------------------- */

/* <sys/resmgr.h>: attach any file type at this path. */
#define _FTYPE_ANY 0

/* Sizes of the default function tables filled in by iofunc_func_init(). */
#define _RESMGR_CONNECT_NFUNCS 8
#define _RESMGR_IO_NFUNCS 22

/* Returned by iofunc_*_default() when the dcmd/iofunc message is not theirs. */

/* Returned by an io handler that already replied (MsgReply + this return). */
/* VERIFIED against the real <sys/resmgr.h> at T2. The stub previously defined
 * _RESMGR_NOREPLY as 0 (i.e. "success"), which is why a handler that returned it
 * without replying still looked correct on the host and hung the client on the
 * target. These are the real values: the dispatch layer interprets a negative
 * count as "reply with N iovec parts", and NOREPLY means the handler itself
 * already called MsgReply. */
#define _RESMGR_NOREPLY ((int)(-2147483647 - 1))       /* INT_MIN: no reply   */
#define _RESMGR_DEFAULT ((int)(-2147483647 - 1 + 1))   /* INT_MIN + 1         */
#define _RESMGR_NPARTS(_num) (-(_num))
#define _RESMGR_ERRNO(_err) (_err)
#define _RESMGR_STATUS(_c, _s) ((_c)->status = (_s))
#define _RESMGR_PTR(_h, _p, _n) (SETIOV((_h)->iov + 0, (_p), (_n)), _RESMGR_NPARTS(1))

/* Attach flags (unused values kept out; the gate attaches with flags = 0). */
#define _RESMGR_FLAG_ATTACH_LOCAL 0x0001u

/* Real QNX: the reply byte count for read/write lives in ctp->status. */
#define _IO_SET_WRITE_NBYTES(ctp, nbytes) ((ctp)->status = (int)(nbytes))
#define _IO_SET_READ_NBYTES(ctp, nbytes)  ((ctp)->status = (int)(nbytes))
#define _IO_WRITE_GET_NBYTES(msg)         ((msg)->i.nbytes)
#define _IO_READ_GET_NBYTES(msg)          ((msg)->i.nbytes)

/* Real QNX: the devctl payload starts right after the io_devctl_t header in
 * the received message. The gate reads it with resmgr_msgread() instead of
 * dereferencing this macro (multi-part safe), but the macro is part of the
 * documented server-side API and the shim mirrors it. */
#define _DEVCTL_DATA(msg_i) ((char *)(void *)&(msg_i) + sizeof(io_devctl_t))

/* ------------------------------------------------------------------------- */
/* Message structures (QNX 8.0 <sys/iofunc.h>/<sys/resmgr.h>)                  */
/* ------------------------------------------------------------------------- */

/* Server-side per-message context. The gate touches rcvid, iov, offset and
 * status only; every access is by field name so the shim layout is harmless. */
typedef struct _resmgr_context {
    int       rcvid;
    pid_t     info;
    iov_t    *iov;
    int       parts;
    int       offset;
    int       status;
    unsigned  flags;
    unsigned  reserved[2];
} resmgr_context_t;

/* The O_* access bits the driver tests. Real <fcntl.h> defines them; these are
 * the same values and are only used by the host shim. */
#ifndef _IO_FLAG_RD
#  define _IO_FLAG_RD 0x0001u
#endif
#ifndef _IO_FLAG_WR
#  define _IO_FLAG_WR 0x0002u
#endif

typedef union {
    struct _io_open {
        uint16_t type;
        uint16_t combine_len;
        uint32_t mode;
        uint32_t extralen;
    } i;
    /* VERIFIED against real <sys/iomsg.h>: io_open_t is a union whose
     * _io_connect member carries the open request, with `ioflag` holding
     * _IO_FLAG_* and `mode` holding S_IF*. The stub used to put `mode` in the
     * `.i` member, so the host build could not see the access flags the target
     * build can (C11 needs them in io_open). */
    struct _io_connect {
        uint16_t type;
        uint16_t subtype;
        uint32_t file_type;
        uint16_t reply_max;
        uint16_t entry_max;
        uint32_t reserved;
        uint32_t handle;
        uint32_t ioflag;
        uint32_t mode;
        uint16_t sflag;
        uint16_t access;
        uint16_t dirfd;
        uint16_t reserved2;
    } connect;
    struct _io_open_reply {
        uint32_t zero;
        uint32_t otid; /* SHIM-ONLY placeholder for the open reply header */
        uint32_t olen;
        uint32_t zero2;
    } o;
} io_open_t;

typedef union {
    struct _io_unlink {
        uint16_t type;
        uint16_t combine_len;
    } i;
} io_unlink_t;

typedef union {
    struct _io_rename {
        uint16_t type;
        uint16_t combine_len;
    } i;
} io_rename_t;

typedef union {
    struct _io_read {
        uint16_t type;
        uint16_t combine_len;
        uint32_t nbytes;
        uint32_t zero;
    } i;
} io_read_t;

typedef union {
    struct _io_write {
        uint16_t type;
        uint16_t combine_len;
        uint32_t nbytes;
        uint32_t zero;
    } i;
} io_write_t;

typedef union {
    struct _io_devctl {
        uint16_t type;
        uint16_t combine_len;
        uint32_t dcmd;
        uint32_t nbytes;
        uint32_t zero;
    } i;
    /* VERIFIED at T1 against <sys/iomsg.h>: the reply nbytes is _Uint32t. */
    struct _io_devctl_reply {
        uint32_t zero;
        int32_t  ret_val;
        uint32_t nbytes;
        uint32_t zero2;
    } o;
} io_devctl_t;

/* ------------------------------------------------------------------------- */
/* Attach attributes and function tables                                       */
/* ------------------------------------------------------------------------- */

/* VERIFIED at T1: the real resmgr_attr_t is
 * { flags, nparts_max, msg_max_size, other_func, reserved[4] }.
 * There is no msg_condition member (the driver used one; it did not compile). */
typedef struct _resmgr_attr {
    unsigned flags;
    unsigned nparts_max;
    size_t   msg_max_size;
    /* VERIFIED at T1: the real member is other_func, called for unhandled I/O
     * messages. `msg_condition` does not exist -- the driver used it and did
     * not compile on the real headers. */
    int    (*other_func)(resmgr_context_t *, void *msg);
    unsigned reserved[4];
} resmgr_attr_t;

/* VERIFIED against the real SDP: rename's 4th parameter is
 * io_rename_extra_t*, not void*. The real header defines it as a union.
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/r/resmgr_attach.html */
typedef union _io_rename_extra {
    struct {
        int     type;
        int     flags;
    } i;
    char        reserved[64];
} io_rename_extra_t;

typedef struct _resmgr_connect_funcs {
    unsigned nfuncs;
    /* VERIFIED against real <sys/resmgr.h>: the connect `open` slot takes
     * RESMGR_HANDLE_T (the iofunc_attr_t), NOT the OCB. The stub had OCB here,
     * which is why the host build disagreed with the target about the handler
     * signature. */
    int (*open)(resmgr_context_t *, io_open_t *, RESMGR_HANDLE_T *, void *);
    int (*unlink)(resmgr_context_t *, io_unlink_t *, RESMGR_HANDLE_T *, void *);
    int (*rename)(resmgr_context_t *, io_rename_t *, RESMGR_HANDLE_T *,
                  io_rename_extra_t *);
    int (*mknod)(resmgr_context_t *, io_open_t *, RESMGR_OCB_T *);
    int (*readlink)(resmgr_context_t *, io_read_t *, RESMGR_OCB_T *);
    int (*link)(resmgr_context_t *, io_unlink_t *, RESMGR_OCB_T *);
    int (*mount)(resmgr_context_t *, io_open_t *, RESMGR_OCB_T *);
    int (*umount)(resmgr_context_t *, io_unlink_t *, RESMGR_OCB_T *);
} resmgr_connect_funcs_t;

typedef struct _resmgr_io_funcs {
    unsigned nfuncs;
    int (*read)(resmgr_context_t *, io_read_t *, RESMGR_OCB_T *);
    int (*write)(resmgr_context_t *, io_write_t *, RESMGR_OCB_T *);
    int (*close_dup)(resmgr_context_t *, void *, RESMGR_OCB_T *);
    int (*unblock)(resmgr_context_t *, void *, RESMGR_OCB_T *);
    int (*devctl)(resmgr_context_t *, io_devctl_t *, RESMGR_OCB_T *);
    int (*devctl_dup)(resmgr_context_t *, io_devctl_t *, RESMGR_OCB_T *);
    int (*lock)(resmgr_context_t *, void *, RESMGR_OCB_T *);
    int (*space)(resmgr_context_t *, void *, RESMGR_OCB_T *);
    int (*chmod)(resmgr_context_t *, void *, RESMGR_OCB_T *);
    int (*chown)(resmgr_context_t *, void *, RESMGR_OCB_T *);
    int (*utime)(resmgr_context_t *, void *, RESMGR_OCB_T *);
    int (*openfd)(resmgr_context_t *, void *, RESMGR_OCB_T *);
    int (*fdinfo)(resmgr_context_t *, void *, RESMGR_OCB_T *);
    int (*pathconf)(resmgr_context_t *, void *, RESMGR_OCB_T *);
    int (*lseek)(resmgr_context_t *, void *, RESMGR_OCB_T *);
    int (*mmap)(resmgr_context_t *, void *, RESMGR_OCB_T *);
    int (*truncate)(resmgr_context_t *, void *, RESMGR_OCB_T *);
    int (*sync)(resmgr_context_t *, void *, RESMGR_OCB_T *);
    int (*power)(resmgr_context_t *, void *, RESMGR_OCB_T *);
    int (*stat)(resmgr_context_t *, void *, RESMGR_OCB_T *);
    int (*unmount)(resmgr_context_t *, void *, RESMGR_OCB_T *);
    int (*reserved1)(resmgr_context_t *, void *, RESMGR_OCB_T *);
} resmgr_io_funcs_t;

/* ------------------------------------------------------------------------- */
/* Functions                                                                  */
/* ------------------------------------------------------------------------- */

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/r/resmgr_attach.html
 * int resmgr_attach(dispatch_t *dpp, resmgr_attr_t *attr, const char *path,
 *                   enum _file_type file_type, unsigned flags,
 *                   const resmgr_connect_funcs_t *connect_funcs,
 *                   const resmgr_io_funcs_t *io_funcs, RESMGR_HANDLE_T *handle);
 * Returns a link ID (>0) or -1 with errno set. */
int resmgr_attach(dispatch_t *dpp, resmgr_attr_t *attr, const char *path,
                  unsigned file_type, unsigned flags,
                  const resmgr_connect_funcs_t *connect_funcs,
                  const resmgr_io_funcs_t *io_funcs, void *handle);

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/r/resmgr_detach.html */
int resmgr_detach(dispatch_t *dpp, int id, unsigned flags);

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/i/iofunc_func_init.html
 * void iofunc_func_init(unsigned nconnect, resmgr_connect_funcs_t *connect,
 *                       unsigned nio, resmgr_io_funcs_t *io);
 * Fills both tables with the iofunc_* defaults and stamps nfuncs. */
void iofunc_func_init(unsigned nconnect, resmgr_connect_funcs_t *connect,
                      unsigned nio, resmgr_io_funcs_t *io);

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/r/resmgr_msgread.html
 * int resmgr_msgread(resmgr_context_t *ctp, void *msg, size_t nbytes,
 *                    size_t offset);
 * Reads from the client's message at `offset`. */
int resmgr_msgread(resmgr_context_t *ctp, void *msg, size_t nbytes,
                   size_t offset);

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/r/resmgr_msgwrite.html */
int resmgr_msgwrite(resmgr_context_t *ctp, const void *msg, size_t nbytes,
                    size_t offset);

#endif /* SG_QNX_STUB_SYS_RESMGR_H */
