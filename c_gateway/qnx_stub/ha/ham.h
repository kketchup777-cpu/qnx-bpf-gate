/* c_gateway/qnx_stub/ha/ham.h — host-only syntax shim.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * HOST-ONLY SHIM for the QNX 8.0 High Availability Manager client API.
 * Never included in a QNX build.
 *
 * Every prototype below is transcribed from the QNX SDP 8.0 High Availability
 * Framework Developer's Guide (integration plan C1). The previous version of
 * this stub invented a six-argument ham_attach(), a ham_action() function and
 * HAM_COND_x / HAM_ACTION_x flag constants that do not exist (defect D5).
 *
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.ham/topic/hamapi/ham_attach.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.ham/topic/hamapi/ham_condition.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.ham/topic/hamapi/ham_action_restart.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.ham/topic/hamapi/ham_connect.html
 *
 * Note the include path: the documented header is <ha/ham.h>, not <ham.h>.
 */
#ifndef SG_QNX_STUB_HA_HAM_H
#define SG_QNX_STUB_HA_HAM_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

typedef struct sg_stub_ham_entity ham_entity_t;
typedef struct sg_stub_ham_condition ham_condition_t;
typedef struct sg_stub_ham_action ham_action_t;

/* --- connection lifecycle ------------------------------------------------- */

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.ham/topic/hamapi/ham_connect.html
 * int ham_connect(unsigned flags);   flags currently unused; returns 0 or -1. */
int ham_connect(unsigned flags);

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.ham/topic/hamapi/ham_disconnect.html
 * int ham_disconnect(unsigned flags); */
int ham_disconnect(unsigned flags);

/* --- entity --------------------------------------------------------------- */

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.ham/topic/hamapi/ham_attach.html
 * ham_entity_t *ham_attach(const char *ename, int reserved, pid_t pid,
 *                          const char *line, unsigned flags);
 *   ename    unique across the HAM; `reserved` must be 0.
 *   pid      > 0: attach to a running process and monitor it.
 *   line     FULL command line, used ONLY when pid <= 0 (HAM spawns it).
 *   flags    HENTITYKEEPONDEATH (the only one defined today).
 * Returns a valid handle, or NULL with errno set. */
ham_entity_t *ham_attach(const char *ename, int reserved, pid_t pid,
                         const char *line, unsigned flags);

#define HENTITYKEEPONDEATH 0x0001u

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.ham/topic/hamapi/ham_detach.html */
int ham_detach(ham_entity_t *ehdl, unsigned flags);

/* --- conditions ----------------------------------------------------------- */

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.ham/topic/hamapi/ham_condition.html
 * ham_condition_t *ham_condition(ham_entity_t *ehdl, int type,
 *                                const char *cname, unsigned flags);
 * `type` is one of COND*; `cname` must be unique within the entity.
 * ham_connect() must have been called before the first ham_condition() in a
 * process (ham_attach() makes its own temporary connection, so a program that
 * only calls ham_attach/ham_condition still needs ham_connect for the
 * condition). */
ham_condition_t *ham_condition(ham_entity_t *ehdl, int type,
                               const char *cname, unsigned flags);

/* Condition types, verbatim from the ham_condition() page. */
#define CONDDEATH 1
#define CONDABNORMALDEATH 2
#define CONDRESTART 3
#define CONDATTACH 4
#define CONDDETACH 5
#define CONDANY 6
#define CONDHBEATMISSEDLOW 7
#define CONDHBEATMISSEDHIGH 8

/* Condition flags, verbatim from the ham_condition() page. */
#define HCONDINDEPENDENT 0x0001u
#define HCONDNOWAIT 0x0002u
#define HREARMAFTERRESTART 0x0004u

/* --- actions -------------------------------------------------------------- */

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.ham/topic/hamapi/ham_action_restart.html
 * ham_action_t *ham_action_restart(ham_condition_t *chdl, const char *aname,
 *                                  const char *path, unsigned flags);
 * Restart actions attach only to death conditions (CONDDEATH,
 * CONDABNORMALDEATH), and there may be only ONE restart action across all the
 * death conditions of an entity. `path` is the command line to execute. */
ham_action_t *ham_action_restart(ham_condition_t *chdl, const char *aname,
                                 const char *path, unsigned flags);

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.ham/topic/hamapi/ham_action_notify.html
 * (declared for completeness; the gate uses restart only) */
ham_action_t *ham_action_notify_pulse(ham_condition_t *chdl, const char *aname,
                                      unsigned flags, pid_t topid,
                                      int chid, int pulsecode, int value,
                                      unsigned timeout);

#endif /* SG_QNX_STUB_HA_HAM_H */
