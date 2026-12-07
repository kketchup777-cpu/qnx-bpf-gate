/* sg_sys.h — the ONLY OS seam in the C gateway.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Everything above sg_gate.h is pure C99 and identical on both platforms.
 * This header isolates the three OS-specific things:
 *
 *   __QNX__             real QNX 8.0 Neutrino bindings
 *   SG_HOST_POSIX        POSIX shim used on macOS/Linux for host testing
 *
 * Deliberate boundary discipline: the QNX build uses resmgr_attach(),
 * iofunc_* defaults, a SCHED_FIFO dispatch context, secpol-confined types and
 * a ham heartbeat. None of that leaks into src/sg_gate.c, which is why the
 * 20+ sabotage cases in tests can run unmodified on the MacBook today.
 */
#ifndef SG_SYS_H
#define SG_SYS_H

#include "sg_abi.h"
#include "sg_gate.h"

#if defined(__QNX__)
#  define SG_PLATFORM_QNX 1
#else
#  define SG_PLATFORM_QNX 0
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Path the gateway is attached at. /dev/can-gate on QNX. */
#define SG_DEVICE_PATH "/dev/can-gate"

/* Dispatch priority for the safety loop. Kept as a named constant because the
 * secpol policy in secpol/gate.pol refers to it. */
#define SG_SCHED_PRIO 63

/* Gateway runtime configuration. Filled by the platform driver and passed to
 * sg_gate_main(), so tests can drive the loop synchronously without a device. */
typedef struct sg_runtime {
    const char *device_path;   /* SG_DEVICE_PATH by default                    */
    const char *pubkey_path;   /* pinned Ed25519 public key, hex text          */
    const char *log_path;      /* telemetry JSONL sink (NULL = stderr)         */
    int         foreground;    /* 1 = do not daemonise                        */
    int         max_polls;     /* <0 = run forever (tests pass a bound)       */
} sg_runtime_t;

/* Platform entry points. Both implementations live in src/sg_gate_{qnx,posix}.c
 * and must behave identically as seen by the test harness. */
#if SG_PLATFORM_QNX
int sg_qnx_run(const sg_runtime_t *rt);   /* never returns on success */
int sg_qnx_ham_attach(void);              /* ham_attach() wrapper             */
#else
int sg_posix_run(const sg_runtime_t *rt);
#endif

/* Common helpers that are safe on both platforms (no OS calls inside). */
int  sg_read_pubkey_hex(const char *path, uint8_t out[32]);
int  sg_write_all_fd(int fd, const void *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* SG_SYS_H */
