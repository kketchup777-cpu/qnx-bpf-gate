/* sg_sys.h — the ONLY OS seam in the C gateway.
 * SPDX-License-Identifier: Apache-2.0
 *
 * The QNX 8.0 resource manager and the POSIX host driver call the same C99
 * gate core. Dispatch, filesystem I/O and security policy checks stay in
 * the platform drivers. The separate sg-ham-arm tool configures HAM.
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

/* Runtime configuration passed to the platform entry point. */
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
int sg_qnx_ham_attach(void);              /* Not implemented; use sg-ham-arm. */
#else
int sg_posix_run(const sg_runtime_t *rt);
#endif

/* File I/O: both drivers read keys; the POSIX driver also writes by fd. */
int  sg_read_pubkey_hex(const char *path, uint8_t out[32]);
int  sg_write_all_fd(int fd, const void *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* SG_SYS_H */
