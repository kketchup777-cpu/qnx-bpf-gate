/* c_gateway/qnx_stub/sys/process.h — host-only syntax shim.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * HOST-ONLY SHIM. The real QNX 8.0 <sys/process.h> declares the process-control
 * helpers. Verified at T1: on this SDP, getpid() lives here and NOT in
 * <process.h> or <unistd.h>, which is why the driver's include was wrong.
 *
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/g/getpid.html
 */
#ifndef SG_QNX_STUB_SYS_PROCESS_H
#define SG_QNX_STUB_SYS_PROCESS_H

#include <sys/types.h>

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/g/getpid.html
 * pid_t getpid(void); */
pid_t getpid(void);

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/g/getppid.html */
pid_t getppid(void);

#endif /* SG_QNX_STUB_SYS_PROCESS_H */
