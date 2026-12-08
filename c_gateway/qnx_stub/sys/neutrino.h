/* c_gateway/qnx_stub/sys/neutrino.h — host-only syntax shim.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/n/neutrino.html
 *
 * This file exists for ONE purpose: let a host C compiler parse
 * c_gateway/src/sg_gate_qnx.c with no QNX SDP installed, so the QNX binding is
 * provably well-formed C99 and uses only declarations that a resource manager
 * really has. It is NEVER used in the QNX build:
 *
 *   __QNX__               -> <sys/neutrino.h> from the SDP (this file is not on
 *                            the include path; Makefile.qnx never adds
 *                            c_gateway/qnx_stub)
 *   SG_QNX_STATIC_CHECK   -> this file, reached through a *relative* include
 *                            ("../qnx_stub/sys/neutrino.h") so that the stub
 *                            can never shadow a real SDP header by accident.
 *
 * Deliberate approximation rules:
 *   - Names, arities and struct FIELD NAMES match QNX 8.0, because the source
 *     only ever touches members by name.
 *   - Struct field ORDER/LAYOUT is *not* guaranteed to match the SDP; nothing
 *     in the host check depends on layout, and the target build always uses
 *     the SDP header. Never copy this file onto a target.
 *   - Anything marked SHIM-ONLY below is a host convenience with no QNX
 *     counterpart.
 */
#ifndef SG_QNX_STUB_SYS_NEUTRINO_H
#define SG_QNX_STUB_SYS_NEUTRINO_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h> /* host: pid_t, uid_t, gid_t, mode_t, off_t, ssize_t */

/* QNX lets a resource manager override the OCB/handle types it wants the
 * library to hand back (that is how a driver extends the OCB).
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.getting_started/topic/s1_msg_combining_resmgr_w_pulses.html
 * The real <sys/iofunc.h> defines RESMGR_OCB_T to `struct _iofunc_ocb` when the
 * driver has not set IOFUNC_OCB_T, and <sys/resmgr.h> falls back to `void` only
 * if nothing defined it first. The gate keeps no extra per-OCB fields, so it
 * wants the LIBRARY OCB -- the one whose ->attr tells io_write() which node it
 * was called on (C7). The stub previously forced `void`, which is why the host
 * build could not read ocb->attr even though the target build can. Keep the
 * #ifndef guard: if the SDP already defined it, its definition wins. */
#ifndef IOFUNC_OCB_T
#  define IOFUNC_OCB_T struct _iofunc_ocb
#endif
#ifndef RESMGR_OCB_T
#  define RESMGR_OCB_T IOFUNC_OCB_T
#endif
/* Real <sys/iofunc.h> sets RESMGR_HANDLE_T to IOFUNC_ATTR_T (the iofunc_attr_t),
 * with <sys/resmgr.h> falling back to `void` only when nothing defined it. The
 * connect `open` slot takes this, so a `void` fallback makes the host build
 * disagree with the target about the handler signature (C11 hit exactly that). */
#ifndef RESMGR_HANDLE_T
#  define RESMGR_HANDLE_T iofunc_attr_t
#endif

/* iov_t and SETIOV live in sys/iov.h, which mirrors the QNX 8.0 header split:
 * <sys/iov.h> declares iov_t, <sys/neutrino.h> declares the macros.
 * https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/s/setiov.html */
#include <sys/iov.h>

/* Real QNX macros. SETIOV() may be used on the stack or on an array element. */
#ifndef SETIOV
#  define SETIOV(iov, addr, len)            \
      do {                                  \
          (iov)->iov_base = (void *)(addr); \
          (iov)->iov_len = (size_t)(len);   \
      } while (0)
#endif

#ifndef GETIOV
#  define GETIOV(iov) (void *)((iov)->iov_base)
#endif

/* SHIM-ONLY: the parts of <sys/neutrino.h> the gate's include chain expects to
 * exist. Nothing below is used by sg_gate_qnx.c. */
#define ND_LOCAL_NODE 0
#define _NTO_SIDE_CHANNEL 0x40000000u

#endif /* SG_QNX_STUB_SYS_NEUTRINO_H */
