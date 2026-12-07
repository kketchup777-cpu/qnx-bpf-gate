/* v1, the "legacy" filter: it only checks that a steering frame is long enough. */
#include "cangate.h"
#define STEER_TORQUE_ID 0x120u
uint64_t shape_only(const struct cg_ctx *c)
{
    if (c->can_id == STEER_TORQUE_ID && c->dlc < 2)
        return CG_VERDICT(CG_DROP, 3);
    return CG_VERDICT(CG_PASS, 0);
}
