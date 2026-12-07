/* c_gateway/qnx_stub/errno.h — host-only syntax shim.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/e/errno.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.getting_started/topic/s1_errno.html
 *
 * <errno.h> for the host syntax check only. The QNX build includes the SDP's
 * own <errno.h>; this shim exists so that a *host* compile of the QNX binding
 * gets QNX's failure codes (EINVAL, ENOSPC, ENOSYS…) from one predictable
 * place, spelled the way <sys/neutrino.h> users expect.
 *
 * It is reached only through the relative include in src/sg_gate_qnx.c's
 * SG_QNX_STATIC_CHECK branch, never installed into a target include path.
 */
#ifndef SG_QNX_STUB_ERRNO_H
#define SG_QNX_STUB_ERRNO_H

/* Take the host values where they exist: the gate only compares against
 * symbolic names, never against numeric literals, so "the same number as
 * QNX" is not a requirement for the syntax check. */
#include_next <errno.h>

/* QNX 8.0 reserves its own error-number space above 0x8000 for Neutrino
 * extensions, but every code the gate uses (EINVAL/ENOMEM/ENOSPC/ENOSYS/
 * EOVERFLOW/EPERM/EIO/ENODEV) is a standard POSIX value, so the host's
 * <errno.h> supplies all of them. These aliases document the intent and make a
 * typo fail loudly at compile time even on a minimal libc. */
/* EOK is QNX's name for "success" (0), used both as a devctl() return value and
 * as the documented convention for a server's *info out-parameter.
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/e/errno.html */
#ifndef EOK
#  define EOK 0
#endif
#ifndef ENODEV
#  define ENODEV 19
#endif
/* Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/e/errno.html */
#ifndef EOVERFLOW
#  define EOVERFLOW 75
#endif

#endif /* SG_QNX_STUB_ERRNO_H */
