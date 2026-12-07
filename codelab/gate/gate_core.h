#ifndef GATE_CORE_H
#define GATE_CORE_H
#include <stddef.h>
#include "cangate.h"
int  cg_sha256(const void *p, size_t n, uint8_t out[32]);          /* qcrypto on QNX */
void cg_core_init(void);                                            /* loads the last good bundle, if any */
int  cg_core_stage(const uint8_t *bundle, size_t len, struct cg_stage_result *res);
int  cg_core_commit(const struct cg_commit *c, uint64_t *new_epoch);
uint8_t cg_core_decide(uint8_t ingress, const struct cg_frame *f, uint8_t *rule);
void cg_core_info(struct cg_info *out);
void cg_core_counters(struct cg_counters *out);
void cg_core_count_eperm(void);
#endif
