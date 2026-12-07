/* host-only syntax shim; the real declaration comes from QNX SDP 8.0
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * <devctl.h> — the *client* side of the devctl interface:
 *
 *     devctl(fd, dcmd, &data, sizeof data, &flags)
 *
 * The gateway itself is the server (it implements the dcmds in io_devctl()),
 * but the pinned test/CLI helper on the target uses the client call, and the
 * sepol demo script (secpol/README.md) uses it to show confinement. Names and
 * arity match QNX 8.0; layout is host-only. Never used on a target.
 */
#ifndef SG_QNX_STUB_DEVCTL_H
#define SG_QNX_STUB_DEVCTL_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "sys/neutrino.h" /* iov_t for devctlv() */

/* Reply-size hints for devctl(). */
#define DEVDIR_TO 0x01 /* output direction (server -> client) */
#define DEVDIR_FROM 0x02 /* input direction (client -> server) */

int devctl(int fd, int dcmd, void *dev_data_ptr, size_t nbytes,
           int *dev_info_ptr);

/* QNX 8.0 also has the type-safe wrappers; the gate only needs devctl() and
 * names them so a future edit cannot silently use a QNX 6 spelling. */
int devctlv(int fd, int dcmd, int sparts, int rparts, const iov_t *sv,
            iov_t *rv, int *dev_info_ptr);

#endif /* SG_QNX_STUB_DEVCTL_H */
