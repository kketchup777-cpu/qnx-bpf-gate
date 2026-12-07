/* cg-ham-arm.c - ask HAM to restart can-gate whenever it dies: cg-ham-arm PID [COMMAND] */
#include <stdio.h>
#include <stdlib.h>
#include <sys/netmgr.h>
#include <ha/ham.h>

int main(int argc, char **argv)
{
    if (argc < 2 || argc > 3) { fprintf(stderr, "usage: cg-ham-arm PID [COMMAND]\n"); return 2; }
    pid_t pid = (pid_t)atoi(argv[1]);
    /* the full command HAM spawns on restart: a path plus arguments */
    const char *cmd = argc == 3 ? argv[2] : "/system/bin/can-gate";

    if (ham_connect(0) == -1) { perror("ham_connect"); return 1; }
    ham_entity_t *e = ham_attach("can-gate", ND_LOCAL_NODE, pid, cmd, 0);
    if (e == NULL) { perror("ham_attach"); return 1; }
    ham_condition_t *c = ham_condition(e, CONDDEATH, "death", HREARMAFTERRESTART);
    if (c == NULL) { perror("ham_condition"); return 1; }
    if (ham_action_restart(c, "restart", cmd, HREARMAFTERRESTART) == NULL) {
        perror("ham_action_restart");
        return 1;
    }
    printf("HAM will restart can-gate (pid %d) with: %s\n", (int)pid, cmd);
    ham_disconnect(0);
    return 0;
}
