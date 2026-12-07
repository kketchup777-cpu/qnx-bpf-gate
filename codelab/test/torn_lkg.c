/* torn_lkg.c - a truncated last-good bundle must bring the gate back EMPTY, never with a half filter. */
#include <stdio.h>
#include <stdlib.h>
#include "gate_core.h"
int main(void)
{
    FILE *in = fopen("steer_guard.cgb", "rb"), *out = fopen("torn.lkg", "wb");
    unsigned char b[100];
    if (!in || !out || fread(b, 1, sizeof b, in) != sizeof b) return 2;
    fwrite(b, 1, sizeof b, out);
    fclose(in);
    fclose(out);
    setenv("CG_LKG_PATH", "torn.lkg", 1);
    cg_core_init();
    struct cg_info i;
    cg_core_info(&i);
    printf("  [%s] torn LKG (first 100 bytes) -> state %s\n", i.state == CG_S_EMPTY ? "ok" : "FAIL",
           i.state == CG_S_EMPTY ? "EMPTY" : "ACTIVE");
    return i.state != CG_S_EMPTY;
}
