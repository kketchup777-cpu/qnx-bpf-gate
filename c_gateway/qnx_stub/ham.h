/* host-only syntax shim; the real declaration comes from QNX SDP 8.0
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * <ham.h> — the High Availability Manager client API.
 *
 * The gateway registers as a HAM entity so that the system re-spawns it if the
 * safety loop ever stops heartbeating. Names, arities and the documented
 * meanings of the arguments match QNX 8.0 (<sys/ham.h> on newer SDPs);
 * layout is host-only and this file is never used on a target.
 */
#ifndef SG_QNX_STUB_HAM_H
#define SG_QNX_STUB_HAM_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* What HAM should do when the entity's condition is met. */
#define HAM_ACTION_NONE     0x00
#define HAM_ACTION_RESTART  0x01
#define HAM_ACTION_NOTIFY   0x02
#define HAM_ACTION_REBOOT   0x04
#define HAM_ACTION_NORETRY  0x08
#define HAM_ACTION_TERMINATE 0x10

/* Condition flags (bitmask, ORed together). */
#define HAM_COND_PULSE_HEARTBEAT 0x01
#define HAM_COND_THREAD_HEARTBEAT 0x02
#define HAM_COND_ENTITY_DEATH    0x04

/* QNX 8.0 ham_attach() signature:
 *   pid_t ham_attach(const char *name, pid_t pid, const char *line,
 *                    unsigned flags, unsigned condition, unsigned action);
 * `line` is the HAM "information line" that shows up in `hamctrl`/`pidin`
 * output, which is why secpol/README.md can verify the entity is registered.
 */
pid_t ham_attach(const char *name, pid_t pid, const char *line,
                 unsigned flags, unsigned condition, unsigned action);

int ham_action(const char *entity, const char *action_name,
               const char *info_line, void *action, int do_on_failure);

int ham_heartbeat(const char *entity);

/* Detach our entity (used on clean shutdown only). */
int ham_detach(const char *name, int flags);
#define HAM_DETACH_NOWAIT 0x01

#endif /* SG_QNX_STUB_HAM_H */
