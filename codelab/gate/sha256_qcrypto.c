/* sha256_qcrypto.c - SHA-256 with the QNX cryptography library. */
#include <qcrypto/qcrypto.h>
#include "gate_core.h"

int cg_sha256(const void *p, size_t n, uint8_t out[32])
{
    static qcrypto_ctx_t *ctx;
    size_t len = 32;

    if (ctx == NULL) {
        if (qcrypto_init(QCRYPTO_INIT_LAZY, NULL) != QCRYPTO_R_EOK) return -1;
        if (qcrypto_digest_request("sha256", NULL, 0, &ctx) != QCRYPTO_R_EOK) return -1;
    }
    /* qcrypto_digest() initializes, updates and finalizes in one call */
    if (qcrypto_digest(ctx, p, n, out, &len) != QCRYPTO_R_EOK || len != 32) return -1;
    return 0;
}
