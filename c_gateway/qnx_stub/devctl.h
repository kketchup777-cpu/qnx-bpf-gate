/* c_gateway/qnx_stub/devctl.h — host-only syntax shim.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * HOST-ONLY SHIM. The real declarations come from QNX SDP 8.0 <devctl.h>.
 * Never included in a QNX build.
 *
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/devctl.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/get_device_command.html
 *
 * Why the direction bits matter (integration plan defect D2): a dcmd is not a
 * plain integer. The top bits encode how many bytes travel in each direction,
 * and the kernel's get_device_direction() reads those bits to decide whether to
 * copy the client's payload into the server and the reply back out. A bare
 * 0xD001 has no direction bits, so get_device_direction() reports DEVDIR_NONE
 * and the policy blob would never reach the resource manager. The __DIO*
 * macros below are what attach the direction and size.
 */
#ifndef SG_QNX_STUB_DEVCTL_H
#define SG_QNX_STUB_DEVCTL_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/iov.h>

/* Direction encodings, matching the QNX 8.0 headers.
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/get_device_direction.html
 *   DEVDIR_NONE  0  no data either way
 *   DEVDIR_TO    1  client -> server only
 *   DEVDIR_FROM  2  server -> client only
 *   DEVDIR_TOFROM 3 both
 */
#define DEVDIR_NONE 0u
#define DEVDIR_TO 1u
#define DEVDIR_FROM 2u
#define DEVDIR_TOFROM 3u

/* The low 8 bits hold the direction, the next 8 the "size" log2 bucket, and the
 * generator number sits above. The exact bit layout is QNX internal; these
 * shims replicate the *observable* contract: _IOC(dir, type, nr, size) packs
 * direction and size so that get_device_direction()/_DCMD_SIZE() decode them.
 * That is the property the host static assertions in sg_devctl.h check.
 */
#define SG_STUB_IOC_NRBITS 8
#define SG_STUB_IOC_TYPEBITS 8
#define SG_STUB_IOC_SIZEBITS 14
#define SG_STUB_IOC_DIRBITS 2

#define SG_STUB_IOC_NRSHIFT 0
#define SG_STUB_IOC_TYPESHIFT (SG_STUB_IOC_NRSHIFT + SG_STUB_IOC_NRBITS)
#define SG_STUB_IOC_SIZESHIFT (SG_STUB_IOC_TYPESHIFT + SG_STUB_IOC_TYPEBITS)
#define SG_STUB_IOC_DIRSHIFT (SG_STUB_IOC_SIZESHIFT + SG_STUB_IOC_SIZEBITS)

#define SG_STUB_IOC_NONE DEVDIR_NONE
#define SG_STUB_IOC_WRITE DEVDIR_TO
#define SG_STUB_IOC_READ DEVDIR_FROM

#define SG_STUB_IOC(dir, type, nr, size)                                   \
    (((uint32_t)(dir) << SG_STUB_IOC_DIRSHIFT) |                           \
     ((uint32_t)(type) << SG_STUB_IOC_TYPESHIFT) |                         \
     ((uint32_t)(nr) << SG_STUB_IOC_NRSHIFT) |                             \
     ((uint32_t)(size) << SG_STUB_IOC_SIZESHIFT))

/* __DIOT: data flows TO the server (a write-like dcmd). */
#define __DIOT(type, nr, data) \
    SG_STUB_IOC(SG_STUB_IOC_WRITE, (type), (nr), sizeof(data))
/* __DIOF: data comes FROM the server (a read-like dcmd). */
#define __DIOF(type, nr, data) \
    SG_STUB_IOC(SG_STUB_IOC_READ, (type), (nr), sizeof(data))
/* __DIOTF: both directions. */
#define __DIOTF(type, nr, data) \
    SG_STUB_IOC(DEVDIR_TOFROM, (type), (nr), sizeof(data))
/* __DION: no payload. */
#define __DION(type, nr) SG_STUB_IOC(SG_STUB_IOC_NONE, (type), (nr), 0)

/* The documented generator numbers (<sys/dcmd_*.h>): _DCMD_MISC is the bucket
 * for driver-private commands, which is where both sgctl and the resmgr expect
 * the can_gate commands to live.
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/devctl.html */
#ifndef _DCMD_MISC
#  define _DCMD_MISC 15
#endif
#ifndef _DCMD_FSYS
#  define _DCMD_FSYS 0
#endif

#define SG_STUB_IOC_DIRMASK ((1u << SG_STUB_IOC_DIRBITS) - 1u)
#define SG_STUB_IOC_TYPEMASK ((1u << SG_STUB_IOC_TYPEBITS) - 1u)

/* Real function declarations, per the QNX 8.0 C Library Reference. */
uint32_t get_device_command(uint32_t dcmd);
uint32_t get_device_direction(uint32_t dcmd);
uint32_t get_device_type(uint32_t dcmd);
uint32_t get_device_combine(uint32_t dcmd, int dir);
size_t get_device_size(uint32_t dcmd);

/* SHIM-ONLY compile-time decoders.
 *
 * _Static_assert needs an integral constant expression, and a call to a real
 * function is not one even when its body is trivially foldable. These macros
 * expose the same bit arithmetic so sg_devctl.h can assert the encoding at
 * compile time in BOTH build modes. On the target, QNX's own devctl.h provides
 * the equivalent _DCMD_DIR* macros; the static-check build gets these. Nothing
 * at run time calls a macro, so the real functions above remain the single
 * implementation. */
#define SG_STUB_DEV_DIR(d) \
    (((uint32_t)(d) >> SG_STUB_IOC_DIRSHIFT) & SG_STUB_IOC_DIRMASK)
#define SG_STUB_DEV_CMD(d) \
    (((uint32_t)(d) >> SG_STUB_IOC_NRSHIFT) & ((1u << SG_STUB_IOC_NRBITS) - 1u))
#define SG_STUB_DEV_TYPE(d) \
    (((uint32_t)(d) >> SG_STUB_IOC_TYPESHIFT) & SG_STUB_IOC_TYPEMASK)

/* int devctl(int fd, int dcmd, void *data, size_t nbytes, int *info);
 * Doc: see the devctl() link above. Returns 0, or -1 with errno set; a server
 * may also return an errno value directly in *info. */
int devctl(int fd, int dcmd, void *data, size_t nbytes, int *info);

/* SETIOV is a macro, not a function; it lives in sys/neutrino.h with the other
 * message primitives, matching the QNX header split. Including it here keeps
 * a file that only wants the devctl surface able to reply with an iovec.
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/s/setiov.html */
#include "sys/neutrino.h"

#endif /* SG_QNX_STUB_DEVCTL_H */
