/* sg_ham_arm.c — attach the running can-gate process to the QNX HAM.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration plan C5 (defect D5).
 *
 * Usage:  sg-ham-arm PID "FULL RESTART COMMAND LINE"
 *
 * What it does, in exactly the documented order:
 *
 *   1. ham_connect(0)
 *        Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.ham/topic/hamapi/ham_connect.html
 *   2. ham_attach(ename, 0, pid, line, 0) -> ham_entity_t*
 *        `pid > 0` attaches to an already-running process and monitors it.
 *        `line` is only used when pid <= 0, so it is passed as the restart
 *        command here and the *entity* line is informational.
 *        Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.ham/topic/hamapi/ham_attach.html
 *   3. ham_condition(e, CONDDEATH, "death", HREARMAFTERRESTART) -> ham_condition_t*
 *        CONDDEATH is the entity-died condition. HREARMAFTERRESTART is needed
 *        because death conditions are auto-removed across restarts by default,
 *        so without it a single restart would disarm the supervision.
 *        Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.ham/topic/hamapi/ham_condition.html
 *   4. ham_action_restart(c, "restart", line, HREARMAFTERRESTART)
 *        The docs note there may be only ONE restart action across all the death
 *        conditions of an entity, which is why this tool does not add a second.
 *        Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.ham/topic/hamapi/ham_action_restart.html
 *
 * Why a separate process instead of self-attachment inside the gate: the restart
 * command line is a launch/security decision (which binary, which -T secpol
 * type, which privilege flags). Keeping it out of the gate means the gate itself
 * never needs the HAM ability under secpol, and the operator can re-arm with a
 * different type without rebuilding.
 *
 * Build: `make -f Makefile.qnx` (target). There is no host build: without libham
 * and a running HAM there is nothing meaningful to link against, so the host
 * verification for this file is the syntax check in `check-qnx-static`.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__QNX__)
#  include <ha/ham.h>
#elif defined(SG_QNX_STATIC_CHECK)
#  include "../qnx_stub/ha/ham.h"
#else
/* Host build with neither mode: emit nothing so the file still compiles as an
 * empty translation unit, which keeps -Wmissing-prototypes quiet. */
#  define SG_HAM_ARM_INERT 1
#endif

#if defined(SG_HAM_ARM_INERT)

int main(void)
{
    (void)fprintf(stderr,
                  "sg-ham-arm: this is a QNX 8.0-only tool (libham). Build it "
                  "with make -f Makefile.qnx on a target.\n");
    return 2;
}

#else

/* Entity name must match the string the gate and the launch scripts expect. */
#define SG_HAM_ENTITY "sealed-sdv-gate"
#define SG_HAM_COND_NAME "death"
#define SG_HAM_ACTION_NAME "restart"

static void usage(void)
{
    (void)fprintf(stderr,
                  "usage: sg-ham-arm PID \"FULL RESTART COMMAND LINE\"\n"
                  "\n"
                  "Attaches the running /dev/can-gate process PID to the HAM so it\n"
                  "is restarted (with that exact command line) if it dies.\n"
                  "\n"
                  "Example:\n"
                  "  sg-ham-arm $(pidin -p can-gate -F '%%p') \\\n"
                  "      \"on -T sg_gate_t -p 63f /system/bin/can-gate -k /etc/sealed-sdv/dev.pub\"\n"
                  "\n"
                  "Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.ham/\n");
}

int main(int argc, char **argv)
{
    long        parsed;
    char       *end = NULL;
    pid_t       pid;
    const char *cmdline;
    ham_entity_t    *entity;
    ham_condition_t *condition;
    ham_action_t    *action;

    if (argc != 3)
    {
        usage();
        return 2;
    }

    errno = 0;
    parsed = strtol(argv[1], &end, 10);
    if (errno != 0 || end == argv[1] || *end != '\0' || parsed <= 0)
    {
        (void)fprintf(stderr, "sg-ham-arm: PID must be a positive integer\n");
        return 2;
    }
    pid = (pid_t)parsed;
    cmdline = argv[2];
    if (cmdline[0] == '\0')
    {
        (void)fprintf(stderr, "sg-ham-arm: the restart command line is empty\n");
        return 2;
    }

    /* 1. Connection. Required before ham_condition(); ham_attach() makes its own
     *    temporary connection, so connecting explicitly covers the condition
     *    call that follows. */
    if (ham_connect(0u) == -1)
    {
        (void)fprintf(stderr, "sg-ham-arm: ham_connect failed: %s\n",
                      strerror(errno));
        return 1;
    }

    /* 2. Entity. reserved must be 0; pid > 0 attaches to a running process. */
    entity = ham_attach(SG_HAM_ENTITY, 0, pid, cmdline, 0u);
    if (entity == NULL)
    {
        (void)fprintf(stderr,
                      "sg-ham-arm: ham_attach(pid=%ld) failed: %s\n"
                      "  is the HAM running, and does PID exist?\n",
                      (long)pid, strerror(errno));
        (void)ham_disconnect(0u);
        return 1;
    }

    /* 3. Death condition, re-armed after each restart. */
    condition = ham_condition(entity, CONDDEATH, SG_HAM_COND_NAME,
                              (unsigned)HREARMAFTERRESTART);
    if (condition == NULL)
    {
        (void)fprintf(stderr, "sg-ham-arm: ham_condition(CONDDEATH) failed: %s\n",
                      strerror(errno));
        (void)ham_disconnect(0u);
        return 1;
    }

    /* 4. Restart action carrying the launch command line. */
    action = ham_action_restart(condition, SG_HAM_ACTION_NAME, cmdline,
                                (unsigned)HREARMAFTERRESTART);
    if (action == NULL)
    {
        (void)fprintf(stderr, "sg-ham-arm: ham_action_restart failed: %s\n",
                      strerror(errno));
        (void)ham_disconnect(0u);
        return 1;
    }

    (void)fprintf(stdout,
                  "sg-ham-arm: armed entity=%s pid=%ld\n"
                  "  condition=%s(CONDDEATH) action=%s\n"
                  "  restart: %s\n"
                  "  verify:  pidin | grep ham ; hamctrl -i 2>/dev/null\n",
                  SG_HAM_ENTITY, (long)pid, SG_HAM_COND_NAME, SG_HAM_ACTION_NAME,
                  cmdline);

    /* The HAM keeps the entity, so the connection is no longer needed. */
    (void)ham_disconnect(0u);
    return 0;
}

#endif /* SG_HAM_ARM_INERT */
