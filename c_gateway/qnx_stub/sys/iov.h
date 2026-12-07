/* c_gateway/qnx_stub/sys/iov.h — host-only syntax shim.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * HOST-ONLY SHIM for the QNX 8.0 scatter/gather vector type. Never included in
 * a QNX build.
 *
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/i/iov_t.html
 */
#ifndef SG_QNX_STUB_SYS_IOV_H
#define SG_QNX_STUB_SYS_IOV_H

#include <stddef.h>
#include <stdint.h>

/* QNX's iov_t mirrors struct iovec but is named iov_t and carries the count
 * separately in the message primitives, not in the struct. */
typedef struct iov_t {
    void *iov_base;
    size_t iov_len;
} iov_t;

typedef iov_t iov_vector_t;

#endif /* SG_QNX_STUB_SYS_IOV_H */
