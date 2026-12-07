/* qnx_stub/shim.c — host-only implementations of the QNX API functions that
 * the static check must actually *evaluate*, not merely declare.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * HOST-ONLY. This file is compiled only by `make -f Makefile.qnx
 * check-qnx-static`; it is never part of a QNX build and never linked into
 * anything that ships.
 *
 * Why it exists: c_gateway/include/sg_devctl.h asserts
 *
 *     get_device_direction(SG_QNX_DCMD_POLICY_LOAD) == DEVDIR_TOFROM
 *
 * at compile time. A _Static_assert needs a constant expression, so the stub
 * has to give these functions a definition the compiler can fold. Implementing
 * them the same way the kernel documents them is what makes the assertion mean
 * something on the host: if the encoding in devctl.h and the decoder here
 * disagree, the build fails rather than the target misbehaving later.
 *
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/get_device_command.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/get_device_direction.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/get_device_size.html
 */
#include "devctl.h"

/* The direction is the top SG_STUB_IOC_DIRBITS bits; the command number is the
 * low SG_STUB_IOC_NRBITS bits; the type sits between them. */
/* The bodies below copy the real QNX 8.0 macro definitions verbatim (verified
 * against the SDP <devctl.h> at T1), so an assertion that passes on the host
 * means the same thing on the target. */
uint32_t get_device_direction(uint32_t dcmd)
{
    return dcmd & DEVDIR_TOFROM;
}

uint32_t get_device_command(uint32_t dcmd)
{
    return dcmd & DEVDIR_CMD_MASK;
}

/* The class byte sits between the command byte and the size field. */
uint32_t get_device_type(uint32_t dcmd)
{
    return (dcmd >> 8) & 0xFFu;
}

size_t get_device_size(uint32_t dcmd)
{
    return (size_t)((dcmd & ~DEVDIR_TOFROM) >> 16);
}

uint32_t get_device_combine(uint32_t dcmd, int dir)
{
    return (dcmd & ~DEVDIR_TOFROM) | ((uint32_t)dir & DEVDIR_TOFROM);
}
