/* sg_devctl.h — QNX-side devctl command encoding.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration plan C3, fixing defect D2.
 *
 * Why this file exists
 * --------------------
 * A QNX dcmd is not a bare integer: the kernel packs a direction and a payload
 * size into the top bits, and get_device_direction() reads them to decide
 * whether to transfer the client's buffer into the resource manager and the
 * reply back out. sg_abi.h's SG_DCMD_CANGATE_* values (0xD001..0xD005) are
 * *numbers only*, and they are kept exactly as they are because the host test
 * suites and the Rust CLI pin those values. With no direction bits set,
 * get_device_direction() reports DEVDIR_NONE, so a POLICY_LOAD would arrive
 * with no body and an INFO reply would be discarded.
 *
 * So the host-facing numbers stay, and the QNX binding translates them into
 * properly encoded commands here. On the host this header is not compiled at
 * all; it exists for the target build and for the stub syntax check.
 *
 * Encoding, per the QNX 8.0 C Library Reference:
 *   https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/devctl.html
 *   https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/get_device_command.html
 *   https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/get_device_direction.html
 *
 *   __DIOT(type, nr, data)   client -> server   (a write-shaped command)
 *   __DIOF(type, nr, data)   server -> client   (a read-shaped command)
 *   __DIOTF(type, nr, data)  both directions
 *
 * Every command below lives in the _DCMD_MISC generator, which is the
 * documented bucket for driver-private commands.
 */
#ifndef SG_DEVCTL_H
#define SG_DEVCTL_H

#include "sg_abi.h"

#if defined(__QNX__) || defined(SG_QNX_STATIC_CHECK)

/* Self-sufficient on purpose: this header is included from sg_gate_qnx.c and
 * from the on-target tools, and sgctl.c is NOT a resource manager, so it never
 * pulls in <sys/resmgr.h>. It must therefore get the encoding macros and the
 * get_device_* prototypes directly.
 *   QNX build     : <devctl.h> from the SDP
 *   static check  : c_gateway/qnx_stub/devctl.h (via the include path)  */
#if defined(__QNX__)
#  include <devctl.h>
#else
#  include "../qnx_stub/devctl.h"
#endif

/* POLICY_LOAD carries a sealed envelope *to* the resource manager, which
 * answers with a sg_policy_info_t. That is bidirectional, so it is __DIOTF:
 * the request body is the seal (an opaque byte string, sized here by its fixed
 * prefix plus the largest payload), and the reply is the info struct.
 *
 * The dcmd's declared size only needs to be an upper bound for the copy-in of
 * the header; the real length travels in the io_devctl_t nbytes field and the
 * driver reads it with resmgr_msgread(). Using the maximum keeps one command
 * number for every policy size. */
#define SG_QNX_DCMD_POLICY_LOAD \
    __DIOTF(_DCMD_MISC, 0x01, sg_policy_info_t)

/* POLICY_INFO answers with a sg_policy_info_t and takes no body. */
#define SG_QNX_DCMD_POLICY_INFO \
    __DIOF(_DCMD_MISC, 0x02, sg_policy_info_t)

/* PANIC_LATCH takes the reason code (a u64) and has no reply body. */
#define SG_QNX_DCMD_PANIC_LATCH \
    __DIOT(_DCMD_MISC, 0x03, uint64_t)

/* LATCH_CLEAR takes the operator token (a u64). */
#define SG_QNX_DCMD_LATCH_CLEAR \
    __DIOT(_DCMD_MISC, 0x04, uint64_t)

/* STATS answers with a sg_stats_t. */
#define SG_QNX_DCMD_STATS \
    __DIOF(_DCMD_MISC, 0x05, sg_stats_t)

/* ------------------------------------------------------------------------- */
/* Compile-time proof that the direction bits really are set.                 */
/* ------------------------------------------------------------------------- */
/* These are the assertions that would have caught D2. They run in the host
 * stub build (make -f Makefile.qnx check-qnx-static) and on the target, and
 * they fail the build if anyone "simplifies" a command back to a bare integer.
 *
 * get_device_direction() is declared in <devctl.h>; the stub implements it with
 * the same bit layout the kernel uses, so the assertion is meaningful on the
 * host too. */
/* SG_DEV_DIR()/SG_DEV_CMD() are the compile-time decoders. QNX's own devctl.h
 * supplies constant macros for this; in the static-check build they come from
 * qnx_stub/devctl.h. Using them (rather than the runtime functions) is what
 * lets these assertions be evaluated by the compiler at all. */
/* The real <devctl.h> provides get_device_direction()/get_device_command() as
 * MACROS over the direction bits, and no _DCMD_DIR/_DCMD_CMD at all, so both
 * build modes can use the same spelling. */
#if defined(__QNX__)
#  define SG_DEV_DIR(d) get_device_direction((unsigned)(d))
#  define SG_DEV_CMD(d) get_device_command((unsigned)(d))
#else
#  define SG_DEV_DIR(d) SG_STUB_DEV_DIR(d)
#  define SG_DEV_CMD(d) SG_STUB_DEV_CMD(d)
#endif

_Static_assert(SG_DEV_DIR(SG_QNX_DCMD_POLICY_LOAD) == DEVDIR_TOFROM,
               "POLICY_LOAD must transfer data in both directions");
_Static_assert(SG_DEV_DIR(SG_QNX_DCMD_POLICY_INFO) == DEVDIR_FROM,
               "POLICY_INFO must return data to the client");
_Static_assert(SG_DEV_DIR(SG_QNX_DCMD_PANIC_LATCH) == DEVDIR_TO,
               "PANIC_LATCH must carry the reason code in");
_Static_assert(SG_DEV_DIR(SG_QNX_DCMD_LATCH_CLEAR) == DEVDIR_TO,
               "LATCH_CLEAR must carry the operator token in");
_Static_assert(SG_DEV_DIR(SG_QNX_DCMD_STATS) == DEVDIR_FROM,
               "STATS must return data to the client");

/* get_device_command() returns the low 16 bits, which pack the CLASS byte and
 * the command byte together -- not just the command. Verified against the real
 * SDP header: get_device_command(__DIOF(_DCMD_MISC,0x02,int)) ==
 * ((_DCMD_MISC << 8) | 0x02). The driver therefore switches on
 * SG_DEV_CMD(SG_QNX_DCMD_x) consistently on both sides rather than on a bare
 * command byte, and this assertion pins that packing. */
_Static_assert(SG_DEV_CMD(SG_QNX_DCMD_STATS) == ((_DCMD_MISC << 8) | 0x05u),
               "command number must pack class and command");
_Static_assert(SG_DEV_CMD(SG_QNX_DCMD_POLICY_LOAD) == ((_DCMD_MISC << 8) | 0x01u),
               "command number must pack class and command");
/* Distinct commands must not collide once the class is packed in. */
_Static_assert(SG_DEV_CMD(SG_QNX_DCMD_STATS) !=
               SG_DEV_CMD(SG_QNX_DCMD_POLICY_INFO),
               "commands must remain distinguishable");

/* A load must not be mistakable for a read: this is the specific inversion
 * that D2 would have produced. */
_Static_assert(SG_DEV_DIR(SG_QNX_DCMD_POLICY_LOAD) != DEVDIR_NONE,
               "POLICY_LOAD must not be directionless");

#else

/* Host build that is not doing the QNX syntax check: the QNX driver is not
 * compiled, so there is nothing to encode. Define the names so a stray include
 * cannot silently produce an undefined-identifier error in a file that was
 * meant to be QNX-only. */
#define SG_QNX_DCMD_POLICY_LOAD 0u
#define SG_QNX_DCMD_POLICY_INFO 0u
#define SG_QNX_DCMD_PANIC_LATCH 0u
#define SG_QNX_DCMD_LATCH_CLEAR 0u
#define SG_QNX_DCMD_STATS 0u

#endif /* __QNX__ || SG_QNX_STATIC_CHECK */

#endif /* SG_DEVCTL_H */
