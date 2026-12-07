/* A broken filter for the fail-closed test: it never returns on its own. */
#include "cangate.h"
uint64_t spin(const struct cg_ctx *c)
{
    volatile uint32_t i = 0;
    while (c->dlc != 0xff) i++;
    return CG_VERDICT(CG_PASS, 0);
}
