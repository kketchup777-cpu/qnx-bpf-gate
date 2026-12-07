/* host-only syntax shim; the real declaration comes from QNX SDP 8.0
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Dispatch layer + thread pool used by c_gateway/src/sg_gate_qnx.c. Read the
 * header comment in sys/neutrino.h first: names/arities/field names match
 * QNX 8.0, layout does not, and this file is never used on a target.
 */
#ifndef SG_QNX_STUB_SYS_DISPATCH_H
#define SG_QNX_STUB_SYS_DISPATCH_H

#include "resmgr.h"

#include <stddef.h>
#include <stdint.h>

/* ------------------------------------------------------------------------- */
/* Dispatch                                                                   */
/* ------------------------------------------------------------------------- */

/* Real QNX: dispatch_t is opaque-ish (the SDP header exposes it as a struct
 * with private members). Declaring it as a distinct incomplete type here keeps
 * the source honest: it may only pass dispatch_t * around. */
typedef struct _dispatch sg_stub_dispatch_t;
typedef struct _dispatch dispatch_t;

/* dispatch_create_channel() == dispatch_create() + channel creation bound to a
 * caller-chosen channel id, which is why QNX 8.0 resource managers use it: it
 * makes the channel id available before resmgr_attach() so the HAM and secpol
 * information lines agree with the attached path. */
dispatch_t *dispatch_create(void);
dispatch_t *dispatch_create_channel(int channel, unsigned flags);

int dispatch_destroy(dispatch_t *dpp);

int dispatch_block(dispatch_t *dpp);
int dispatch_unblock(dispatch_t *dpp);

/* The generic block function. The resmgr library hands us a `resmgr_handler`
 * function pointer (an int(void) function); the SDP prototypes the parameter
 * as a string, so the gate passes it through a small `sg_dispatch_func_t`
 * adapter typedef instead of casting a function pointer to a string. */
int dispatch_handler(dispatch_t *dpp, const char *func);
typedef int sg_dispatch_func_t(void);

/* ------------------------------------------------------------------------- */
/* Thread pool                                                                */
/* ------------------------------------------------------------------------- */

typedef struct _thread_pool_attr {
    unsigned short nthreads_min;
    unsigned short nthreads_max;
    unsigned short low_water;
    unsigned short high_water;
    unsigned short maximum;
    unsigned short reserved;
    /* Real QNX: the *offset* of the thread attributes struct inside the
     * caller's control structure, not a pointer, because each worker gets its
     * own copy built from the same template. */
    unsigned short handler_adjust;
    void    *handle;
    unsigned  reserved2[2];
} thread_pool_attr_t;

typedef struct _thread_pool thread_pool_t;

/* spin == 0 means "block in the kernel when idle". */
thread_pool_t *thread_pool_create(dispatch_t *dpp, thread_pool_attr_t *attr,
                                  unsigned flags);
int thread_pool_destroy(thread_pool_t *pool);
int thread_pool_control(thread_pool_t *pool, thread_pool_attr_t *attr,
                        uint16_t lower, uint16_t upper, unsigned flags);

#endif /* SG_QNX_STUB_SYS_DISPATCH_H */
