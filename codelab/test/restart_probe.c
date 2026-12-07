/* A new process: does the gate come back with the last committed filter, re-verified? */
#include <stdio.h>
#include <stdlib.h>
#include "gate_core.h"
int main(void)
{
    setenv("CG_LKG_PATH", "can-gate.lkg", 1);
    cg_core_init();
    struct cg_info i; cg_core_info(&i);
    struct cg_frame f = { .can_id = 0x120, .dlc = 2, .data = { 0x84, 0x03 } };
    uint8_t rule, v = cg_core_decide(CG_PORT_INFOTAINMENT, &f, &rule);
    int ok = i.state == CG_S_ACTIVE && i.active.version == 2 && v == CG_DROP && rule == 1;
    printf("  [%s] restart: active=%.24s v%llu, spoof -> %s rule %u\n", ok ? "ok" : "FAIL", i.active.name,
           (unsigned long long)i.active.version, v == CG_PASS ? "PASS" : "DROP", rule);
    return !ok;
}
