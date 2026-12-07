/* Host stand-in for gate/sha256_qcrypto.c */
#include <stdint.h>
#include <stddef.h>
#ifdef __APPLE__
#include <CommonCrypto/CommonDigest.h>
int cg_sha256(const void *p, size_t n, uint8_t out[32]) { CC_SHA256(p, (CC_LONG)n, out); return 0; }
#else
#include <openssl/sha.h>
int cg_sha256(const void *p, size_t n, uint8_t out[32]) { SHA256(p, n, out); return 0; }
#endif
