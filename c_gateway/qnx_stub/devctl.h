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
 * The top bits of a dcmd encode direction and size. Direction determines
 * whether the kernel copies data to the server, to the client, or both. A bare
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


/* ------------------------------------------------------------------------- */
/* Direction + command encoding — VERIFIED against the real SDP <devctl.h>    */
/* ------------------------------------------------------------------------- */
/* QNX SDP 8.0 <devctl.h> packs a dcmd as follows:
 *
 *   bit 31,30        direction (_POSIX_DEVDIR_TO / _FROM)
 *   bits 29..16      sizeof(data)
 *   bits 15..8       class
 *   bits 7..0        command
 *
 * and decodes with get_device_command() (& 0xFFFF), get_device_size()
 * ((cmd & ~DEVDIR_TOFROM) >> 16) and get_device_direction() (& DEVDIR_TOFROM).
 *
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/get_device_direction.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/get_device_command.html
 */
#define DEVDIR_NONE 0x00000000u
#define DEVDIR_TO 0x80000000u
#define DEVDIR_FROM 0x40000000u
#define DEVDIR_TOFROM (DEVDIR_TO | DEVDIR_FROM)
#define DEVDIR_CMD_MASK 0x0000FFFFu

/* The documented generator buckets. _DCMD_MISC really is 0x05. */
#ifndef _DCMD_MISC
#  define _DCMD_MISC 0x05
#endif
#ifndef _DCMD_FSYS
#  define _DCMD_FSYS 0x00
#endif

/* The real encoders, transcribed from the header. */
#define __DIOT(class, cmd, data)                                            \
    (int)(((unsigned)(sizeof(data)) << 16) + ((unsigned)(class) << 8) +     \
          (unsigned)(cmd) + (unsigned)DEVDIR_TO)
#define __DIOF(class, cmd, data)                                            \
    (int)(((unsigned)(sizeof(data)) << 16) + ((unsigned)(class) << 8) +     \
          (unsigned)(cmd) + (unsigned)DEVDIR_FROM)
#define __DIOTF(class, cmd, data)                                           \
    (int)(((unsigned)(sizeof(data)) << 16) + ((unsigned)(class) << 8) +     \
          (unsigned)(cmd) + (unsigned)DEVDIR_TOFROM)
#define __DION(class, cmd)                                                  \
    (int)(((unsigned)(class) << 8) + (unsigned)(cmd))

/* Function declarations, per the real header (these are macros there; the
 * declarations keep the shim usable from code that takes their address). */
uint32_t get_device_command(uint32_t dcmd);
uint32_t get_device_direction(uint32_t dcmd);
uint32_t get_device_type(uint32_t dcmd);
size_t get_device_size(uint32_t dcmd);
uint32_t get_device_combine(uint32_t dcmd, int dir);

/* Compile-time decoders, mirroring the real macros exactly so a
 * _Static_assert here means the same thing on the target. */
#define SG_STUB_DEV_DIR(d) ((uint32_t)(d) & DEVDIR_TOFROM)
#define SG_STUB_DEV_CMD(d) ((uint32_t)(d) & DEVDIR_CMD_MASK)

/* int devctl(int fd, int dcmd, void *data, size_t nbytes, int *info);
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/devctl.html */
int devctl(int fd, int dcmd, void *data, size_t nbytes, int *info);

/* SETIOV is a macro in <unistd.h>/<sys/neutrino.h>; the shim provides it in
 * sys/neutrino.h and this include keeps a devctl-only consumer working.
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/s/setiov.html */
#include "sys/neutrino.h"

#endif /* SG_QNX_STUB_DEVCTL_H */
