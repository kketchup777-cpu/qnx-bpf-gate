/* c_gateway/qnx_stub/sys/dispatch.h — host-only syntax shim.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * HOST-ONLY SHIM. The real declarations come from QNX SDP 8.0
 * <sys/dispatch.h>. Never included in a QNX build.
 *
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/dispatch_create.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/dispatch_context_alloc.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/dispatch_block.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/dispatch_handler.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.getting_started/topic/s1_msg_combining_resmgr_w_pulses.html
 *
 * Integration plan C2: the single-threaded loop is
 *     ctp = dispatch_context_alloc(dpp);
 *     for (;;) { ctp = dispatch_block(ctp); dispatch_handler(ctp); }
 * dispatch_block() RETURNS a dispatch_context_t* (it may switch buffers under
 * the resmgr combine code), and dispatch_handler() consumes that same context.
 * The previous code passed a dispatch_t* to dispatch_block() and never called
 * dispatch_handler(); see defect D4.
 */
#ifndef SG_QNX_STUB_SYS_DISPATCH_H
#define SG_QNX_STUB_SYS_DISPATCH_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

typedef struct sg_stub_dispatch dispatch_t;
typedef struct sg_stub_dispatch_context dispatch_context_t;

/* Event types dispatch_* can be told to handle. Only the ones this project
 * actually references are declared.
 * https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/dispatch_create.html
 * The gate registers for dispatch only; it never selects an event mask, so this
 * constant documents intent rather than being passed anywhere. */
#define DISPATCH_ALL 0u

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/dispatch_create.html
 * dispatch_t *dispatch_create(void);   (also dispatch_create_channel) */
dispatch_t *dispatch_create(void);
dispatch_t *dispatch_create_channel(int chid, unsigned flags);

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/dispatch_destroy.html */
int dispatch_destroy(dispatch_t *dpp);

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/dispatch_context_alloc.html
 * dispatch_context_t *dispatch_context_alloc(dispatch_t *dpp); */
dispatch_context_t *dispatch_context_alloc(dispatch_t *dpp);

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/dispatch_context_free.html */
void dispatch_context_free(dispatch_context_t *ctp);

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/dispatch_block.html
 * dispatch_context_t *dispatch_block(dispatch_context_t *ctp);
 * Blocks until a message arrives. Returns NULL on a blocking error. */
dispatch_context_t *dispatch_block(dispatch_context_t *ctp);

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/dispatch_handler.html
 * int dispatch_handler(dispatch_context_t *ctp); */
int dispatch_handler(dispatch_context_t *ctp);

/* The resmgr_*_default handlers are described as returning the reply through
 * the dispatch context, which is why the loop must pass the *returned* ctp. */
int dispatch_timeout(dispatch_t *dpp, uint64_t nsec);

#endif /* SG_QNX_STUB_SYS_DISPATCH_H */
