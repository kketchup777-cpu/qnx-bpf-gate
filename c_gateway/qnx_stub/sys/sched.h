/* host-only syntax shim; the real declaration comes from QNX SDP 8.0
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * <sys/sched.h> — SchedSet()/SchedGet() and the policy constants.
 *
 * The gate needs exactly one thing from this header: SchedSet() choosing
 * SCHED_FIFO at SG_SCHED_PRIO for the dispatch thread. Names, arities and
 * constants match QNX 8.0; this file is never used on a target.
 */
#ifndef SG_QNX_STUB_SYS_SCHED_H
#define SG_QNX_STUB_SYS_SCHED_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* Scheduling policies. SCHED_FIFO/RR are POSIX values on QNX too; the
 * additional QNX policies are listed so the numbers are not invented. */
#define SCHED_RR       2
#define SCHED_FIFO     3
#define SCHED_SPORADIC 4
#define SCHED_OTHER    5

/* QNX 8.0: priorities are 1..255 for SCHED_FIFO (higher number wins). */
#define SG_STUB_SCHED_PRIO_MIN 1
#define SG_STUB_SCHED_PRIO_MAX 255

/* struct sched_param MUST be a complete type at file scope: QNX 8.0's
 * <sys/sched.h> defines it (sched_priority plus QNX's own bookkeeping fields),
 * and sg_gate_qnx.c stores a real instance to pass to SchedSet() as well as to
 * iofunc_attr_init(). Declaring it only through a prototype keeps the tag
 * invisible to the rest of the translation unit, which -Wvisibility rejects. */
struct sched_param {
    int sched_priority;   /* the field a driver sets                     */
    int sched_curpriority;/* read-only, filled in by SchedGet()          */
    int reserved[6];      /* QNX 8.0 padding/extension space            */
};

/* Real signature:
 *   int SchedSet(pid_t pid, int tid, int policy, const struct sched_param *p);
 * pid == 0 means "this process"; tid == 0 means "this thread". */
int SchedSet(pid_t pid, int tid, int policy, const struct sched_param *param);
int SchedGet(pid_t pid, int tid, struct sched_param *param);

#endif /* SG_QNX_STUB_SYS_SCHED_H */
