/* cangate.h - shared by the gate, the tools and the filters (ABI v1). */
#ifndef CANGATE_H
#define CANGATE_H
#include <stdint.h>

#define CG_ABI_VERSION          1u
#define CG_MAX_FRAMES_PER_WRITE 64u
#define CG_MAX_INSN_LIMIT       4096u
#define CG_MAX_CODE             32768u
#define CG_MAX_VECTORS          64u
#define CG_MAX_BUNDLE           65536u

enum { CG_PORT_CHASSIS = 1, CG_PORT_INFOTAINMENT = 2 };
#define CG_FF_RTR 0x01u

struct cg_frame {               /* 16 bytes: what a client write()s */
    uint32_t can_id;
    uint8_t  dlc;
    uint8_t  flags;
    uint16_t seq;
    uint8_t  data[8];
};

struct cg_ctx {                 /* 32 bytes: the only memory a filter can read */
    uint32_t can_id;
    uint8_t  dlc;
    uint8_t  flags;
    uint8_t  ingress;           /* from the path the client opened, never from the frame */
    uint8_t  latched;
    uint8_t  data[8];
    uint32_t seq;
    uint32_t window_count;
    uint64_t filter_version;
};

#define CG_DROP 0u
#define CG_PASS 1u
#define CG_VERDICT(v, rule) ((uint64_t)(v) | ((uint64_t)(rule) << 8))

#ifndef __bpf__                 /* everything below is for the gate and the tools, not for filters */
struct cg_vector { struct cg_ctx ctx; uint64_t expect; };          /* 40 bytes */

struct cg_bundle_hdr {          /* 224 bytes; the first 128 are what a signature covers */
    char     magic[4];          /* "CGB1" */
    uint16_t abi_version;
    uint16_t hdr_len;           /* 128 */
    uint32_t code_len;
    uint16_t vec_count;
    uint16_t vec_len;           /* 40 */
    uint32_t insn_limit;
    uint32_t helper_mask;       /* must be 0 */
    uint64_t filter_version;
    uint8_t  code_sha256[32];
    uint8_t  vec_sha256[32];
    uint8_t  key_id[8];
    char     name[24];
    uint8_t  sig_alg;           /* 0 = unsigned development bundle */
    uint8_t  sig_reserved;
    uint16_t sig_len;
    uint8_t  sig[92];
};

enum cg_reason {
    CG_OK = 0, CG_E_MAGIC, CG_E_ABI, CG_E_LEN, CG_E_DIGEST, CG_E_KEY, CG_E_SIG, CG_E_ROLLBACK,
    CG_E_HELPER, CG_E_LOAD, CG_E_VECTOR_MISMATCH, CG_E_VECTOR_FAULT, CG_E_VECTOR_ONESIDED,
    CG_E_STALE_EPOCH, CG_E_NOT_STAGED, CG_E_NO_FILTER, CG_E_UNSIGNED
};

struct cg_stage_result { uint32_t reason; uint32_t vec_index; uint64_t got; uint64_t expect; };
struct cg_commit       { uint64_t expect_commit_epoch; uint64_t expect_staged_version; };

struct cg_filter_id { uint64_t version; uint8_t code_sha256[32]; uint8_t key_id[8]; char name[24];
                      uint32_t insn_count; uint32_t insn_limit; };
struct cg_info {
    uint32_t abi_version; uint8_t state; uint8_t latch_cause; uint8_t lkg_source; uint8_t build_flags;
    uint64_t boot_epoch; uint64_t commit_epoch;
    struct cg_filter_id active, staged;
    uint32_t gate_pid; uint32_t reserved;
};
enum { CG_S_EMPTY = 0, CG_S_ACTIVE = 1, CG_S_LATCHED = 2 };

enum { CG_C_DECISIONS, CG_C_PASS, CG_C_DROP_FILTER, CG_C_DROP_MALFORMED, CG_C_DROP_RATE, CG_C_DROP_LATCHED,
       CG_C_DROP_VMFAULT, CG_C_DROP_BADVERDICT, CG_C_STAGE_OK, CG_C_STAGE_REJECT, CG_C_COMMIT, CG_C_ROLLBACK,
       CG_C_LATCH, CG_C_UNLATCH, CG_C_EPERM };
struct cg_counters {
    uint32_t abi_version; uint32_t n_global; uint64_t boot_epoch;
    uint64_t g[32];
    uint64_t port[4][4];            /* [ingress][0 rx, 1 pass, 2 drop, 3 reserved] */
    uint64_t stage_reject_by_reason[32];
};

_Static_assert(sizeof(struct cg_frame) == 16, "cg_frame");
_Static_assert(sizeof(struct cg_ctx) == 32, "cg_ctx");
_Static_assert(sizeof(struct cg_vector) == 40, "cg_vector");
_Static_assert(sizeof(struct cg_bundle_hdr) == 224, "cg_bundle_hdr");
_Static_assert(sizeof(struct cg_info) == 192, "cg_info");
_Static_assert(sizeof(struct cg_counters) == 656, "cg_counters");

#ifdef __QNXNTO__
#include <devctl.h>
#define CG_DCMD_GET_INFO     __DIOF (_DCMD_MISC, 0x40, struct cg_info)
#define CG_DCMD_GET_COUNTERS __DIOF (_DCMD_MISC, 0x41, struct cg_counters)
#define CG_DCMD_STAGE        __DIOTF(_DCMD_MISC, 0x43, struct cg_bundle_hdr)
#define CG_DCMD_COMMIT       __DIOTF(_DCMD_MISC, 0x44, struct cg_commit)
#endif
#endif /* !__bpf__ */
#endif
