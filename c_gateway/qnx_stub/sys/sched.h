/* c_gateway/qnx_stub/sys/sched.h — host-only syntax shim.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * HOST-ONLY SHIM. The real declarations come from QNX SDP 8.0. This file exists
 * only so a compiler with no SDP present can parse c_gateway/src/sg_gate_qnx.c
 * and reject type errors. It is never included in a QNX build: sg_gate_qnx.c
 * includes <sys/sched.h> under __QNX__ and this stub under SG_QNX_STATIC_CHECK.
 *
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/s/sched_setscheduler.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/s/sched_setscheduling_policy.html
 *
 * Reference (POSIX, not QNX-specific): IEEE Std 1003.1-2017, <sched.h> —
 * SCHED_FIFO, SCHED_RR, SCHED_OTHER and struct sched_param { int
 * sched_priority; ... }. QNX keeps the POSIX names and adds SCHED_NOCHANGE.
 */
#ifndef SG_QNX_STUB_SYS_SCHED_H
#define SG_QNX_STUB_SYS_SCHED_H

#include <sys/types.h>

/* inclusive priority range for SCHED_FIFO/SCHED_RR: QNX 8.0 is 1..255, with the
 * highest priority numerically greatest. */
#define SG_STUB_SCHED_MIN_PRIO 1
#define SG_STUB_SCHED_MAX_PRIO 255

#ifndef SCHED_OTHER
#  define SCHED_OTHER 0
#endif
#ifndef SCHED_RR
#  define SCHED_RR 1
#endif
#ifndef SCHED_FIFO
#  define SCHED_FIFO 2
#endif
#ifndef SCHED_NOCHANGE
#  define SCHED_NOCHANGE 3
#endif
#ifndef SCHED_SPORADIC
#  define SCHED_SPORADIC 4
#endif

/* QNX's struct sched_param carries extra bookkeeping fields; only
 * sched_priority is portable and only sched_priority is ever set here without
 * sched_get_priority_min/max to clamp it. */
struct sched_param {
    int sched_priority;
    int sched_curpriority;
    unsigned reserved[6];
};

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/s/sched_setscheduler.html
 * int SchedSet(pid_t pid, int tid, int policy, const struct sched_param *param);
 * pid/tid == 0 selects the calling thread. Returns 0 or -1 with errno set. */
int SchedSet(pid_t pid, int tid, int policy, const struct sched_param *param);

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/s/sched_getscheduler.html */
int SchedGet(pid_t pid, int tid, struct sched_param *param);

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/s/sched_get_priority_max.html */
int sched_get_priority_max(int policy);
/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/s/sched_get_priority_min.html */
int sched_get_priority_min(int policy);

#endif /* SG_QNX_STUB_SYS_SCHED_H */
