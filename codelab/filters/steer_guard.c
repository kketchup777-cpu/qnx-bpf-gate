#include "cangate.h"
#define STEER_TORQUE_ID   0x120u
#define TORQUE_LIMIT_CNM  300   /* +/-3.00 Nm, centi-newton-metres */
uint64_t steer_guard(const struct cg_ctx *c)
{
    if (c->can_id != STEER_TORQUE_ID)
        return CG_VERDICT(CG_PASS, 0);
    if (c->ingress != CG_PORT_CHASSIS)          /* rule 1: steering torque only from chassis */
        return CG_VERDICT(CG_DROP, 1);
    if (c->dlc < 2)                              /* rule 3: short frame */
        return CG_VERDICT(CG_DROP, 3);
    int16_t t = (int16_t)(c->data[0] | (c->data[1] << 8));
    if (t > TORQUE_LIMIT_CNM || t < -TORQUE_LIMIT_CNM)  /* rule 2: envelope */
        return CG_VERDICT(CG_DROP, 2);
    return CG_VERDICT(CG_PASS, 0);
}
