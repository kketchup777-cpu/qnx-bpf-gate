/* sg_main.c — the `sgate` host CLI (docs/CONTRACTS.md §10, addendum A).
 * SPDX-License-Identifier: Apache-2.0
 *
 *   sgate selftest
 *   sgate sim   --sealed <f> --pub <f> --frames <jsonl> [--telemetry <jsonl>]
 *               [--repeat <n>] [--summary]
 *   sgate serve --sealed <f> --pub <f> --device <fifo> [--lkg <f>] [--telemetry <jsonl>]
 *               [--polls <n>]
 *   sgate probe --blob <f> [--frame <json-line>] [--budget <n>]
 *
 * `main()` is a thin dispatcher: every subcommand parses its own flags, and the
 * only mutable state at file scope is the one gate instance (`SG_MAX_POLICY_BYTES`
 * is 96 KiB, so the gate lives in static storage rather than on the stack).
 *
 * This file also owns the strict frame-JSONL parser (CONTRACTS §7) and the
 * telemetry writer. Both the `sim` path here and the POSIX driver in
 * sg_gate_posix.c call `sg_parse_frame_line()`, so there is exactly one
 * interpretation of a frame line in the whole product.
 */
#include "sg_sys.h"

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sg_abi.h"
#include "sg_crypto.h"
#include "sg_gate.h"
#include "sg_sign.h"
#include "sg_vm.h"

#if !defined(__QNX__)
/* sg_gate_posix.c: hand the driver the caller's already-initialised gate.
 * sg_sys.h is frozen and sg_posix_run() only takes the runtime config, so the
 * gate travels through this extra exported setter instead of a header edit. */
void sg_posix_bind_gate(sg_gate_t *g);
void sg_posix_lkg_io(sg_lkg_io_t *io, const char *lkg_path);
#endif

#define SG_EXIT_OK 0
#define SG_EXIT_IO 1
#define SG_EXIT_USAGE 2

/* The one frame parser in the product. Defined below; also called by the POSIX
 * driver in sg_gate_posix.c, which is why it has external linkage and a
 * documentation prototype here rather than a header edit (sg_sys.h is frozen). */
int sg_parse_frame_line(const char *line, size_t len, sg_can_frame_t *out);

/* C7: also yields the optional "port" key (absent = SG_INGRESS_UNBOUND). */
int sg_parse_frame_line_port(const char *line, size_t len, sg_can_frame_t *out,
                             uint32_t *port);

/* Hard cap on any file we slurp into memory. `SG_MAX_POLICY_BYTES` is 96 KiB and
 * `SG_SEAL_MAX_BYTES` a little more, so a megabyte is four orders of magnitude
 * of slack and still refuses to buffer something absurd. */
#define SG_INPUT_CAP (1024u * 1024u)

/* Frame streams can legitimately be thousands of lines (the sabotage flood case
 * writes 5000), so they get their own, larger, still finite cap. */
#define SG_FRAMES_CAP (64u * 1024u * 1024u)

/* The frame `sgate probe` executes when `--frame` is absent (addendum A):
 * steering id 0x120, dlc 8, torque 2000. */
static const char sg_golden_frame[] =
    "{\"cid\":288,\"dlc\":8,\"flags\":0,\"seq\":1,\"data\":\"d007000000000000\"}";

/* The single mutable object in this program. */
static sg_gate_t sg_gate_instance;

/* ------------------------------------------------------------------------- */
/* Small utilities                                                            */
/* ------------------------------------------------------------------------- */

static void sg_cli_usage(void)
{
    fputs("usage:\n"
          "  sgate selftest\n"
          "  sgate sim   --sealed <f> --pub <f> --frames <jsonl>"
          " [--telemetry <jsonl>] [--repeat <n>] [--summary]\n"
          "  sgate serve --sealed <f> --pub <f> --device <fifo> [--lkg <f>]"
          " [--telemetry <jsonl>] [--polls <n>]\n"
          "  sgate probe --blob <f> [--frame <json-line>] [--budget <n>]\n"
          "\n"
          "Exit codes: 0 ok, 1 I/O error, 2 usage error.\n",
          stderr);
}

/* Decimal digits only, no sign, no whitespace, no base prefixes. Rejects
 * anything strtoul() would silently accept with trailing junk. */
static int sg_parse_uint(const char *s, unsigned long *out)
{
    unsigned long v = 0ul;
    size_t i;

    if (s == NULL || *s == '\0') {
        return -1;
    }
    for (i = 0u; s[i] != '\0'; i++) {
        unsigned int d;

        if (s[i] < '0' || s[i] > '9') {
            return -1;
        }
        d = (unsigned int)(s[i] - '0');
        if (v > (0xFFFFFFFFul - d) / 10ul) {
            return -1;
        }
        v = v * 10ul + d;
    }
    *out = v;
    return 0;
}

typedef enum sg_file_status {
    SG_FILE_OK = 0,
    SG_FILE_ERR_IO = 1,
    SG_FILE_ERR_BIG = 2,
    SG_FILE_ERR_NOMEM = 3
} sg_file_status;

/* Read up to `cap` bytes. *out_len is only meaningful on SG_FILE_OK. */
static sg_file_status sg_slurp(const char *path, size_t cap, uint8_t **out,
                               size_t *out_len)
{
    FILE *f;
    uint8_t *buf;
    size_t used = 0u;

    *out = NULL;
    *out_len = 0u;
    if (path == NULL) {
        return SG_FILE_ERR_IO;
    }

    f = fopen(path, "rb");
    if (f == NULL) {
        return SG_FILE_ERR_IO;
    }
    buf = (uint8_t *)malloc(cap + 1u);
    if (buf == NULL) {
        (void)fclose(f);
        return SG_FILE_ERR_NOMEM;
    }

    for (;;) {
        size_t got;

        if (used >= cap) {
            /* Anything past the cap means the file is not what we expect. One
             * extra read distinguishes "exactly cap" from "too big". */
            got = fread(buf, 1u, 1u, f);
            if (got > 0u) {
                free(buf);
                (void)fclose(f);
                return SG_FILE_ERR_BIG;
            }
            break;
        }
        got = fread(buf + used, 1u, cap - used, f);
        if (got == 0u) {
            break;
        }
        used += got;
    }
    if (ferror(f)) {
        free(buf);
        (void)fclose(f);
        return SG_FILE_ERR_IO;
    }
    if (fclose(f) != 0) {
        free(buf);
        return SG_FILE_ERR_IO;
    }

    buf[used] = 0u; /* convenient for text callers, harmless for binary ones */
    *out = buf;
    *out_len = used;
    return SG_FILE_OK;
}

/* ------------------------------------------------------------------------- */
/* Frame JSONL parser (CONTRACTS §7)                                          */
/* ------------------------------------------------------------------------- */

typedef struct sg_scan {
    const char *p;
    size_t      n;
    int         ok;
} sg_scan;

static void sc_fail(sg_scan *s)
{
    s->ok = 0;
}

static void sc_ws(sg_scan *s)
{
    while (s->n > 0u) {
        char c = *s->p;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' ||
            c == '\v') {
            s->p += 1;
            s->n -= 1u;
        } else {
            break;
        }
    }
}

static int sc_take(sg_scan *s, char want)
{
    if (s->n == 0u || *s->p != want) {
        sc_fail(s);
        return 0;
    }
    s->p += 1;
    s->n -= 1u;
    return 1;
}

/* Object key: a bare lowercase identifier inside double quotes. Kept short and
 * strict so a hostile line cannot make us allocate or scan unbounded. */
static int sc_key(sg_scan *s, char *out, size_t cap, size_t *out_len)
{
    size_t n = 0u;

    *out_len = 0u;
    if (!sc_take(s, '"')) {
        return 0;
    }
    while (s->n > 0u && *s->p != '"') {
        char c = *s->p;
        if (c < 'a' || c > 'z') {
            sc_fail(s);
            return 0;
        }
        if (n + 1u >= cap) {
            sc_fail(s);
            return 0;
        }
        out[n] = c;
        n += 1u;
        s->p += 1;
        s->n -= 1u;
    }
    out[n] = '\0';
    *out_len = n;
    if (!sc_take(s, '"') || n == 0u) {
        return 0;
    }
    return 1;
}

/* Unsigned decimal integer. `max` bounds the value so callers do not have to
 * reason about overflow. */
static int sc_uint(sg_scan *s, uint64_t max, uint64_t *out)
{
    uint64_t v = 0u;
    size_t digits = 0u;

    while (s->n > 0u && *s->p >= '0' && *s->p <= '9') {
        unsigned int d = (unsigned int)(*s->p - '0');
        if (v > (max - d) / 10u) {
            sc_fail(s); /* would exceed max: reject instead of clamping */
            return 0;
        }
        v = v * 10u + d;
        digits += 1u;
        s->p += 1;
        s->n -= 1u;
    }
    if (digits == 0u) {
        sc_fail(s);
        return 0;
    }
    *out = v;
    return 1;
}

static int sg_hexval(char c)
{
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return (int)(c - 'a') + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return (int)(c - 'A') + 10;
    }
    return -1;
}

/* Hex byte string: even length, at most `SG_CAN_MAX_DLC` bytes, no separators.
 * Both cases are accepted on input; the CLI's generator emits lowercase. */
static int sc_hexbytes(sg_scan *s, uint8_t out[SG_CAN_MAX_DLC], size_t *nbytes)
{
    size_t n = 0u;

    *nbytes = 0u;
    if (!sc_take(s, '"')) {
        return 0;
    }
    while (s->n > 0u && *s->p != '"') {
        int hi = sg_hexval(*s->p);
        int lo;

        if (hi < 0 || s->n < 2u) {
            sc_fail(s);
            return 0;
        }
        lo = sg_hexval(s->p[1]);
        if (lo < 0) {
            sc_fail(s);
            return 0;
        }
        if (n >= SG_CAN_MAX_DLC) {
            sc_fail(s); /* longer than a classic CAN frame can carry */
            return 0;
        }
        out[n] = (uint8_t)(((unsigned int)hi << 4) | (unsigned int)lo);
        n += 1u;
        s->p += 2;
        s->n -= 2u;
    }
    *nbytes = n;
    return sc_take(s, '"');
}

/* Shared with sg_gate_posix.c. Returns 0 on success, -1 on any deviation from
 * CONTRACTS §7: unknown or duplicate keys, non-numeric numbers, a data string
 * that is not exactly dlc hex bytes, or a frame that fails sg_frame_validate().
 * A rejected line must be counted as `dropped` by the caller and never PASSed. */
/* C7: the same parser, also returning the optional `"port"` key. Frames from
 * the target's resmgr carry no port in the stream (the node the writer opened is
 * the port, recorded separately), so this exists for the POSIX sim and the
 * sabotage pair that proves identical bytes decide differently by port.
 * Absent port = SG_INGRESS_UNBOUND, which is what a path-less producer has. */
int sg_parse_frame_line(const char *line, size_t len, sg_can_frame_t *out)
{
    return sg_parse_frame_line_port(line, len, out, NULL);
}

int sg_parse_frame_line_port(const char *line, size_t len, sg_can_frame_t *out,
                             uint32_t *port)
{
    sg_scan s;
    uint64_t cid = 0u;
    uint64_t dlc = 0u;
    uint64_t flags = 0u;
    uint64_t seq = 0u;
    uint8_t data[SG_CAN_MAX_DLC];
    size_t nbytes = 0u;
    uint64_t seen = 0u; /* bitmask of the five required keys */
    uint64_t port_v = 0u;
    char key[16];
    size_t keylen = 0u;

    if (line == NULL || out == NULL) {
        return -1;
    }

    memset(data, 0, sizeof data);
    s.p = line;
    s.n = len;
    s.ok = 1;

    sc_ws(&s);
    if (!sc_take(&s, '{')) {
        return -1;
    }

#define SG_SEEN_CID 0x01u
#define SG_SEEN_DLC 0x02u
#define SG_SEEN_FLAGS 0x04u
#define SG_SEEN_SEQ 0x08u
#define SG_SEEN_DATA 0x10u
#define SG_SEEN_PORT 0x20u
#define SG_SEEN_ALL                                                           \
    (SG_SEEN_CID | SG_SEEN_DLC | SG_SEEN_FLAGS | SG_SEEN_SEQ | SG_SEEN_DATA)

    for (;;) {
        uint64_t bit = 0u;

        sc_ws(&s);
        if (!s.ok) {
            return -1;
        }
        if (s.n > 0u && *s.p == '}') {
            s.p += 1;
            s.n -= 1u;
            break;
        }
        if (!sc_key(&s, key, sizeof key, &keylen)) {
            return -1;
        }
        sc_ws(&s);
        if (!sc_take(&s, ':')) {
            return -1;
        }
        sc_ws(&s);
        if (!s.ok) {
            return -1;
        }

        if (strcmp(key, "cid") == 0) {
            bit = SG_SEEN_CID;
            if (!sc_uint(&s, 0xFFFFFFFFu, &cid)) {
                return -1;
            }
        } else if (strcmp(key, "dlc") == 0) {
            bit = SG_SEEN_DLC;
            if (!sc_uint(&s, 0xFFu, &dlc)) {
                return -1;
            }
        } else if (strcmp(key, "flags") == 0) {
            bit = SG_SEEN_FLAGS;
            if (!sc_uint(&s, 0xFFu, &flags)) {
                return -1;
            }
        } else if (strcmp(key, "seq") == 0) {
            bit = SG_SEEN_SEQ;
            if (!sc_uint(&s, 0xFFFFu, &seq)) {
                return -1;
            }
        } else if (strcmp(key, "port") == 0) {
            /* Optional and NOT part of SG_SEEN_ALL: a target record has none. */
            bit = SG_SEEN_PORT;
            if (!sc_uint(&s, 0xFFFFu, &port_v)) {
                return -1;
            }
        } else if (strcmp(key, "data") == 0) {
            bit = SG_SEEN_DATA;
            if (!sc_hexbytes(&s, data, &nbytes)) {
                return -1;
            }
        } else {
            return -1; /* unknown key: rejected, per CONTRACTS §7 */
        }
        if ((seen & bit) != 0u) {
            return -1; /* duplicate key */
        }
        seen |= bit;

        sc_ws(&s);
        if (!s.ok) {
            return -1;
        }
        if (s.n > 0u && *s.p == ',') {
            s.p += 1;
            s.n -= 1u;
            continue;
        }
        if (s.n > 0u && *s.p == '}') {
            s.p += 1;
            s.n -= 1u;
            break;
        }
        return -1;
    }

    sc_ws(&s);
    if (!s.ok || s.n != 0u) {
        return -1; /* trailing junk after the object */
    }

    if ((seen & SG_SEEN_ALL) != SG_SEEN_ALL) {
        return -1; /* every one of the five keys is required */
    }

    memset(out, 0, sizeof *out);
    out->can_id = (uint32_t)cid;
    out->dlc = (uint8_t)dlc;
    out->flags = (uint8_t)flags;
    out->seq = (uint16_t)seq;
    if (nbytes != (size_t)out->dlc) {
        return -1; /* `data` must be exactly dlc bytes */
    }
    memcpy(out->data, data, nbytes);
    if (port != NULL) {
        *port = (uint32_t)port_v;
    }

    /* Final authority on frame sanity is the gate's own validator, so the CLI
     * and the target driver cannot disagree about what a legal frame is. */
    if (!sg_frame_validate(out)) {
        return -1;
    }
    return 0;
}

#undef SG_SEEN_CID
#undef SG_SEEN_DLC
#undef SG_SEEN_FLAGS
#undef SG_SEEN_SEQ
#undef SG_SEEN_DATA
#undef SG_SEEN_PORT
#undef SG_SEEN_ALL

/* ------------------------------------------------------------------------- */
/* Telemetry writer                                                           */
/* ------------------------------------------------------------------------- */

typedef struct sg_sink {
    FILE *f;
    int   failed;
} sg_sink;

/* One telemetry line per ingested record. Returns 0 on success. */
static int sg_sink_line_port(sg_sink *sink, const sg_gate_t *g,
                             const sg_can_frame_t *frame,
                             const sg_vm_result_t *res, int port)
{
    char line[SG_TELEMETRY_JSON_MAX];
    size_t n;

    n = (port < 0)
            ? sg_gate_format_telemetry(g, frame, res, line, sizeof line)
            : sg_gate_format_telemetry_from(g, frame, res, (uint32_t)port, line,
                                            sizeof line);
    if (n == 0u) {
        sink->failed = 1;
        return -1;
    }
    if (fwrite(line, 1u, n, sink->f) != n || fputc('\n', sink->f) == EOF) {
        sink->failed = 1;
        return -1;
    }
    return 0;
}

static int sg_sink_line(sg_sink *sink, const sg_gate_t *g,
                        const sg_can_frame_t *frame, const sg_vm_result_t *res)
{
    return sg_sink_line_port(sink, g, frame, res, -1);
}

static void sg_sink_open_ok(sg_sink *sink, FILE *f)
{
    sink->f = f;
    sink->failed = 0;
}

/* ------------------------------------------------------------------------- */
/* selftest                                                                   */
/* ------------------------------------------------------------------------- */

static int sg_st_pass;
static int sg_st_total;
static int sg_st_failed;

static void sg_st_check(int cond, const char *what, int line)
{
    sg_st_total += 1;
    if (cond) {
        sg_st_pass += 1;
        return;
    }
    sg_st_failed = 1;
    printf("SELFTEST FAIL line %d: %s\n", line, what);
}

#define SG_ST(cond) sg_st_check((cond) ? 1 : 0, #cond, __LINE__)

static void sg_st_make_frame(sg_can_frame_t *f)
{
    memset(f, 0, sizeof *f);
    f->can_id = SG_CAN_ID_STEERING;
    f->dlc = 8u;
    f->flags = 0u;
    f->seq = 1u;
    f->data[0] = 0xD0u;
    f->data[1] = 0x07u;
}

/* The whole fail-safe story: a fresh gate blocks, stays un-latched, has no
 * active policy, and can still be probed for a resident fail-safe program. */
static void sg_st_fresher_gate(void)
{
    sg_gate_t *g = &sg_gate_instance;
    sg_policy_info_t info;
    sg_stats_t stats;
    sg_can_frame_t frame;
    sg_vm_result_t res;

    sg_gate_init(g);
    sg_st_make_frame(&frame);

    SG_ST(g->latched == 0);
    SG_ST(g->program_valid == 0);
    SG_ST(g->signer_bound == 0);
    SG_ST(g->generation == 0u);
    SG_ST(g->policy_len == 0u);
    SG_ST(sg_gate_failsafe_program() != NULL);

    memset(&res, 0xAA, sizeof res);
    sg_gate_eval(g, &frame, &res);
    SG_ST(res.verdict == SG_VERDICT_BLOCK);
    SG_ST(res.rule == 0u);
    SG_ST(res.insn_used == 0u);
    SG_ST(res.fault_code == SG_VM_FAULT_NONE);
    SG_ST(g->stats.blocked == 1u);
    SG_ST(g->stats.accepted == 0u);
    SG_ST(g->stats.dropped == 0u);
    SG_ST(g->stats.faults == 0u);

    sg_gate_stats(g, &stats);
    SG_ST(stats.blocked == 1u && stats.accepted == 0u);
    SG_ST(stats.runs == 0u && stats.tamper == 0u && stats.panics == 0u);

    sg_gate_policy_info(g, &info);
    SG_ST(info.abi_version == SG_ABI_VERSION);
    SG_ST(info.generation == 0u);
    SG_ST(info.latched == 0u);
    SG_ST(info.panic_reason == (uint32_t)SG_PANIC_NONE);
    SG_ST(info.policy_hash == 0u); /* no active policy => no identity */
    SG_ST(info.insn_count == 0u);
}

/* The history ring is what a live strip renders from, so pin its ordering:
 * history_pos is the OLDEST live slot and entries read chronologically whether
 * or not the ring has wrapped. Exactly one counter moves per evaluated frame. */
static void sg_st_history(void)
{
    sg_gate_t *g = &sg_gate_instance;
    sg_can_frame_t frame;
    sg_vm_result_t res;
    uint32_t i;
    uint64_t before;

    sg_gate_init(g);
    SG_ST(g->history_len == 0u);
    SG_ST(g->history_pos == 0u);

    /* Fill exactly to capacity: the oldest entry must still be index 0. */
    for (i = 0u; i < SG_GATE_MAX_FRAME_HISTORY; i++) {
        sg_st_make_frame(&frame);
        frame.seq = (uint16_t)i;
        sg_gate_eval(g, &frame, &res);
    }
    SG_ST(g->history_len == SG_GATE_MAX_FRAME_HISTORY);
    SG_ST(g->history_pos == 0u);
    for (i = 0u; i < SG_GATE_MAX_FRAME_HISTORY; i++) {
        uint32_t slot = (g->history_pos + i) % SG_GATE_MAX_FRAME_HISTORY;

        SG_ST(g->history_ids[slot] == SG_CAN_ID_STEERING);
    }

    /* Overwrite all of them once more: length saturates, pos keeps advancing. */
    for (i = 0u; i < SG_GATE_MAX_FRAME_HISTORY; i++) {
        sg_st_make_frame(&frame);
        frame.seq = (uint16_t)(100u + i);
        sg_gate_eval(g, &frame, &res);
    }
    SG_ST(g->history_len == SG_GATE_MAX_FRAME_HISTORY);
    SG_ST(g->history_pos == 0u); /* advanced by exactly one full lap */

    /* One frame, one counter: accepted/blocked/dropped/faults always sums to
     * the number of frames the gate actually decided. */
    before = g->stats.accepted + g->stats.blocked + g->stats.dropped +
             g->stats.faults;
    SG_ST(before == (uint64_t)(2u * SG_GATE_MAX_FRAME_HISTORY));

    sg_gate_init(g);
    sg_st_make_frame(&frame);
    sg_gate_eval(g, &frame, &res);
    SG_ST(g->stats.accepted + g->stats.blocked + g->stats.dropped +
              g->stats.faults ==
          1u);
}

/* The built-in fail-safe image must itself load, verify and return BLOCK. */
static void sg_st_failsafe_program(void)
{
    const sg_program_t *p = sg_gate_failsafe_program();
    sg_can_frame_t frame;
    sg_vm_result_t res;

    sg_st_make_frame(&frame);
    SG_ST(p != NULL);
    if (p == NULL) {
        return;
    }
    SG_ST(p->hdr.ctx_policy == 1u);  /* default block */
    SG_ST(p->hdr.rule_count == 0u);  /* no rule attribution available */
    SG_ST(p->hdr.insn_count == 3u);
    SG_ST(sg_program_verify(p) == (int)SG_VERIFY_OK);

    memset(&res, 0, sizeof res);
    SG_ST(sg_vm_exec(p, &frame, &res) == 0);
    SG_ST(res.verdict == SG_VERDICT_BLOCK);
    SG_ST(res.fault_code == SG_VM_FAULT_NONE);
}

static void sg_st_validate(void)
{
    sg_can_frame_t f;

    sg_st_make_frame(&f);
    SG_ST(sg_frame_validate(&f) == 1);

    f.dlc = 0u;
    SG_ST(sg_frame_validate(&f) == 1); /* zero-length payload is legal */

    sg_st_make_frame(&f);
    f.can_id = 0x1FFFFFFFu;
    SG_ST(sg_frame_validate(&f) == 1);

    sg_st_make_frame(&f);
    f.can_id = 0x20000000u;
    SG_ST(sg_frame_validate(&f) == 0); /* id wider than 29 bits */

    sg_st_make_frame(&f);
    f.dlc = 9u;
    SG_ST(sg_frame_validate(&f) == 0); /* CAN FD is out of scope */

    sg_st_make_frame(&f);
    f.flags = 0x03u;
    f.dlc = 0u;
    SG_ST(sg_frame_validate(&f) == 1); /* extended + RTR, no payload */

    sg_st_make_frame(&f);
    f.flags = 0x02u;
    SG_ST(sg_frame_validate(&f) == 0); /* RTR must not carry a payload */

    sg_st_make_frame(&f);
    f.flags = 0x04u;
    SG_ST(sg_frame_validate(&f) == 0); /* only bits 0..1 exist */

    SG_ST(sg_frame_validate(NULL) == 0);
}

/* Byte-identical telemetry is a frozen contract: pin the exact string. */
static void sg_st_telemetry(void)
{
    sg_gate_t *g = &sg_gate_instance;
    sg_can_frame_t frame;
    sg_vm_result_t res;
    char buf[SG_TELEMETRY_JSON_MAX];
    static const char want[] =
        "{\"v\":1,\"cid\":288,\"dlc\":8,\"verdict\":1,\"rule\":0,\"insn\":0,"
        "\"policy\":0,\"gen\":0,\"accepted\":0,\"blocked\":1,\"dropped\":0,"
        "\"faults\":0,\"tamper\":0,\"latched\":0,\"runs\":0,\"panics\":0}";
    size_t n;

    sg_gate_init(g);
    sg_st_make_frame(&frame);
    memset(&res, 0, sizeof res);
    sg_gate_eval(g, &frame, &res);

    memset(buf, 0, sizeof buf);
    n = sg_gate_format_telemetry(g, &frame, &res, buf, sizeof buf);
    SG_ST(n == strlen(want));
    SG_ST(strcmp(buf, want) == 0);

    /* A short buffer must yield 0, never a silently truncated record. */
    SG_ST(sg_gate_format_telemetry(g, &frame, &res, buf, 16u) == 0u);
    SG_ST(sg_gate_format_telemetry(g, &frame, &res, buf, n) == 0u);
    SG_ST(sg_gate_format_telemetry(g, &frame, &res, buf, n + 1u) == n);
    SG_ST(sg_gate_format_telemetry(NULL, &frame, &res, buf, sizeof buf) == 0u);
    SG_ST(sg_gate_format_telemetry(g, NULL, &res, buf, sizeof buf) == 0u);
    SG_ST(sg_gate_format_telemetry(g, &frame, NULL, buf, sizeof buf) == 0u);
    SG_ST(sg_gate_format_telemetry(g, &frame, &res, NULL, sizeof buf) == 0u);
}

/* Latch is one-shot, requires the exact token, and never restores traffic. */
static void sg_st_latch(void)
{
    sg_gate_t *g = &sg_gate_instance;
    sg_can_frame_t frame;
    sg_vm_result_t res;

    sg_gate_init(g);
    sg_st_make_frame(&frame);

    sg_gate_latch(g, (uint32_t)SG_PANIC_OPERATOR);
    SG_ST(g->latched == 1);
    SG_ST(g->panic_reason == (uint32_t)SG_PANIC_OPERATOR);
    SG_ST(g->stats.panics == 1u);
    SG_ST(g->stats.faults == 0u); /* latching is a state change, not a fault */

    sg_gate_latch(g, (uint32_t)SG_PANIC_OPERATOR); /* idempotent */
    SG_ST(g->stats.panics == 1u);
    SG_ST(g->latched == 1);

    memset(&res, 0, sizeof res);
    sg_gate_eval(g, &frame, &res);
    SG_ST(res.verdict == SG_VERDICT_BLOCK);
    SG_ST(g->stats.blocked == 1u);

    /* Every off-by-one and near-miss of the token must be refused with no
     * state change at all. */
    SG_ST(sg_gate_latch_clear(g, 0ull) == -1);
    SG_ST(sg_gate_latch_clear(g, SG_LATCH_CLEAR_TOKEN ^ 1ull) == -1);
    SG_ST(sg_gate_latch_clear(g, SG_LATCH_CLEAR_TOKEN - 1ull) == -1);
    SG_ST(g->latched == 1);
    SG_ST(g->panic_reason == (uint32_t)SG_PANIC_OPERATOR);
    SG_ST(g->stats.panics == 1u);

    SG_ST(sg_gate_latch_clear(g, SG_LATCH_CLEAR_TOKEN) == 0);
    SG_ST(g->latched == 0);
    SG_ST(g->panic_reason == (uint32_t)SG_PANIC_NONE);
    SG_ST(g->program_valid == 0); /* still blocking until a policy loads */

    memset(&res, 0, sizeof res);
    sg_gate_eval(g, &frame, &res);
    SG_ST(res.verdict == SG_VERDICT_BLOCK);
    SG_ST(g->stats.blocked == 2u);
    SG_ST(g->stats.panics == 1u); /* clearing does not un-count the panic */

    SG_ST(sg_gate_latch_clear(NULL, SG_LATCH_CLEAR_TOKEN) == -1);
}

/* Rejected loads must latch, count tamper, and never leave a policy live. */
static void sg_st_load_rejects(void)
{
    sg_gate_t *g = &sg_gate_instance;
    sg_can_frame_t frame;
    sg_vm_result_t res;
    uint8_t junk[64];
    uint8_t zero_key[32];

    sg_gate_init(g);
    sg_st_make_frame(&frame);
    memset(junk, 0, sizeof junk);
    memset(zero_key, 0, sizeof zero_key);

    /* An all-zero key can never be the trusted signer. */
    SG_ST(sg_gate_bind_signer(g, zero_key) == -1);
    SG_ST(g->signer_bound == 0);

    /* Loading before a signer is bound is a tamper event: counted and
     * attributed, but NOT a latch (integration plan C6 -- a rejected update
     * must not stop the traffic the previous policy was deciding). */
    SG_ST(sg_gate_load_policy(g, junk, sizeof junk) == -1);
    SG_ST(g->latched == 0);
    SG_ST(g->panic_reason == (uint32_t)SG_PANIC_NONE);
    SG_ST(g->stats.tamper == 1u);
    SG_ST(g->stats.runs == 0u);
    SG_ST(g->program_valid == 0);
    SG_ST(g->last_reject.count == 1u);

    /* An empty or oversized envelope is refused without touching the gate. */
    sg_gate_init(g);
    zero_key[0] = 1u;
    SG_ST(sg_gate_bind_signer(g, zero_key) == 0);
    SG_ST(g->signer_bound == 1);
    SG_ST(sg_gate_load_policy(g, NULL, 0u) == -1);
    SG_ST(g->program_valid == 0 && g->latched == 0);
    SG_ST(sg_gate_load_policy(g, junk, (size_t)SG_MAX_POLICY_BYTES + 1u) == -1);
    SG_ST(g->stats.tamper == 2u);
    SG_ST(g->stats.panics == 0u); /* rejections never latch (C6) */
    SG_ST(g->last_reject.count == 2u);

    memset(&res, 0, sizeof res);
    sg_gate_eval(g, &frame, &res);
    SG_ST(res.verdict == SG_VERDICT_BLOCK);
}

/* The parser is the CLI's only untrusted-input surface; pin its edges. Every
 * call passes strlen() rather than a hand-counted constant: an over-long `len`
 * would read past the literal, so a miscount here must not be able to hide a
 * parser bug (or invent one). */
static void sg_st_parser(void)
{
    sg_can_frame_t f;
    static const char good[] =
        "{\"cid\":288,\"dlc\":8,\"flags\":0,\"seq\":1,"
        "\"data\":\"d007000000000000\"}";
    static const char upper[] =
        "{\"cid\":288,\"dlc\":2,\"flags\":0,\"seq\":0,"
        "\"data\":\"DEAD\"}";
    static const char short_data[] =
        "{\"cid\":288,\"dlc\":8,\"flags\":0,\"seq\":1,\"data\":\"00\"}";
    static const char odd_hex[] =
        "{\"cid\":288,\"dlc\":1,\"flags\":0,\"seq\":1,\"data\":\"abc\"}";
    static const char str_dlc[] =
        "{\"cid\":288,\"dlc\":\"8\",\"flags\":0,\"seq\":1,"
        "\"data\":\"0000000000000000\"}";
    static const char no_data[] =
        "{\"cid\":288,\"dlc\":8,\"flags\":0,\"seq\":6}";
    static const char unknown_key[] =
        "{\"cid\":288,\"dlc\":0,\"flags\":0,\"seq\":1,"
        "\"data\":\"\",\"x\":1}";
    static const char dlc_nine[] =
        "{\"cid\":288,\"dlc\":9,\"flags\":0,\"seq\":1,"
        "\"data\":\"000000000000000000\"}";
    static const char id_wide[] =
        "{\"cid\":536870912,\"dlc\":0,\"flags\":0,\"seq\":1,\"data\":\"\"}";
    static const char trailing[] =
        "{\"cid\":288,\"dlc\":0,\"flags\":0,\"seq\":1,\"data\":\"\"} junk";
    static const char rtr_payload[] =
        "{\"cid\":288,\"dlc\":4,\"flags\":2,\"seq\":1,\"data\":\"00000000\"}";
    static const char not_json[] = "not json at all";
    static const char spaced[] =
        "  { \"cid\" : 288 , \"dlc\" : 0 , \"flags\" : 0 ,"
        " \"seq\" : 0 , \"data\" : \"\" }  ";

    memset(&f, 0, sizeof f);
    SG_ST(sg_parse_frame_line(good, strlen(good), &f) == 0);
    SG_ST(f.can_id == SG_CAN_ID_STEERING);
    SG_ST(f.dlc == 8u);
    SG_ST(f.data[0] == 0xD0u && f.data[1] == 0x07u);

    /* Upper-case hex is accepted on input. */
    SG_ST(sg_parse_frame_line(upper, strlen(upper), &f) == 0);
    SG_ST(f.data[0] == 0xDEu && f.data[1] == 0xADu);

    /* A frame with whitespace around the object and between tokens parses. */
    SG_ST(sg_parse_frame_line(spaced, strlen(spaced), &f) == 0);

    /* Every one of these must be refused and counted `dropped` upstream. */
    SG_ST(sg_parse_frame_line("", 0u, &f) == -1);
    SG_ST(sg_parse_frame_line(not_json, strlen(not_json), &f) == -1);
    SG_ST(sg_parse_frame_line(short_data, strlen(short_data), &f) == -1);
    SG_ST(sg_parse_frame_line(odd_hex, strlen(odd_hex), &f) == -1);
    SG_ST(sg_parse_frame_line(str_dlc, strlen(str_dlc), &f) == -1);
    SG_ST(sg_parse_frame_line(no_data, strlen(no_data), &f) == -1);
    SG_ST(sg_parse_frame_line(unknown_key, strlen(unknown_key), &f) == -1);
    SG_ST(sg_parse_frame_line(dlc_nine, strlen(dlc_nine), &f) == -1);
    SG_ST(sg_parse_frame_line(id_wide, strlen(id_wide), &f) == -1);
    SG_ST(sg_parse_frame_line(trailing, strlen(trailing), &f) == -1);
    /* RTR must carry no payload: the gate validator rejects it, so the parser
     * must too, or the CLI and the target would disagree. */
    SG_ST(sg_parse_frame_line(rtr_payload, strlen(rtr_payload), &f) == -1);

    /* A truncated length (prefix of a good line) is refused, not misread. */
    SG_ST(sg_parse_frame_line(good, strlen(good) - 1u, &f) == -1);
    SG_ST(sg_parse_frame_line(NULL, 0u, &f) == -1);
    SG_ST(sg_parse_frame_line(good, strlen(good), NULL) == -1);
}

static int sg_cmd_selftest(void)
{
    sg_st_pass = 0;
    sg_st_total = 0;
    sg_st_failed = 0;

    /* A zero-length read from a fixed literal keeps the compiler honest about
     * the parser's declared (len-bounded) contract. */
    sg_st_fresher_gate();
    sg_st_failsafe_program();
    sg_st_history();
    sg_st_validate();
    sg_st_telemetry();
    sg_st_latch();
    sg_st_load_rejects();
    sg_st_parser();

    if (sg_st_failed) {
        printf("SELFTEST FAIL %d/%d assertions\n", sg_st_pass, sg_st_total);
        return SG_EXIT_IO;
    }
    printf("SELFTEST PASS %d/%d\n", sg_st_pass, sg_st_total);
    return SG_EXIT_OK;
}

/* ------------------------------------------------------------------------- */
/* sim                                                                        */
/* ------------------------------------------------------------------------- */

typedef struct sg_sim_opts {
    const char *sealed;
    const char *pub;
    const char *frames;
    const char *telemetry;
    unsigned long repeat;
} sg_sim_opts;

/* Load the sealed envelope into `g` and return the sg_gate_load_policy() code.
 * An unreadable envelope is not silently skipped: it is handed to the gate as
 * an empty policy, which is a tamper rejection and fires the latch, so a
 * missing safety file can never leave the previous policy running. */
static int sg_load_sealed(sg_gate_t *g, const char *path)
{
    uint8_t *blob = NULL;
    size_t len = 0u;
    sg_file_status st;
    int rc;

    st = sg_slurp(path, SG_INPUT_CAP, &blob, &len);
    if (st == SG_FILE_OK) {
        rc = sg_gate_load_policy(g, blob, len);
        free(blob);
        return rc;
    }
    if (st == SG_FILE_ERR_NOMEM) {
        return -(int)SG_PANIC_INTERNAL;
    }
    /* Unreadable or absurdly large: an absent/garbage policy. */
    return sg_gate_load_policy(g, NULL, 0u);
}

static int sg_sim_bind_signer(sg_gate_t *g, const char *pub_path)
{
    uint8_t key[32];

    memset(key, 0, sizeof key);
    if (sg_read_pubkey_hex(pub_path, key) != 0) {
        return -1;
    }
    return sg_gate_bind_signer(g, key);
}

/* Feed one line through the gate and emit its telemetry record. A line that
 * cannot be parsed is accounted as `dropped` and still gets a record, so the
 * output stream stays 1:1 with the input stream. */
static void sg_sim_line(sg_gate_t *g, sg_sink *sink, const char *line,
                        size_t len, uint64_t *frames)
{
    sg_can_frame_t frame;
    sg_vm_result_t res;

    *frames += 1u;
    memset(&frame, 0, sizeof frame);
    memset(&res, 0, sizeof res);
    res.verdict = SG_VERDICT_BLOCK;
    res.rule = 0u;
    res.insn_used = 0u;
    res.fault_code = SG_VM_FAULT_NONE;

    {
        /* C7: a JSONL line may carry an optional "port". When it does, the
         * frame is evaluated as arriving on that ingress port and the telemetry
         * record says so; when it does not, this is the unbound path every
         * existing fixture and target record uses, and the bytes are unchanged. */
        uint32_t port = SG_INGRESS_UNBOUND;
        int      have_port;

        have_port = (sg_parse_frame_line_port(line, len, &frame, &port) == 0);
        if (!have_port) {
            g->stats.dropped += 1u;
            (void)sg_sink_line(sink, g, &frame, &res);
            return;
        }
        if (port == SG_INGRESS_UNBOUND) {
            sg_gate_eval(g, &frame, &res);
            (void)sg_sink_line(sink, g, &frame, &res);
        } else {
            sg_gate_eval_from(g, &frame, port, &res);
            (void)sg_sink_line_port(sink, g, &frame, &res, (int)port);
        }
    }
}

static void sg_print_summary(const sg_gate_t *g, uint64_t frames, int load_rc)
{
    sg_policy_info_t info;

    memset(&info, 0, sizeof info);
    sg_gate_policy_info(g, &info);
    printf("SUMMARY {\"frames\":%llu,\"accepted\":%llu,\"blocked\":%llu,"
           "\"dropped\":%llu,\"faults\":%llu,\"tamper\":%llu,\"runs\":%llu,"
           "\"panics\":%llu,\"latched\":%llu,\"policy\":%llu,\"gen\":%llu,"
           "\"maxpath\":%u,\"budget\":%u,\"load_rc\":%d}\n",
           (unsigned long long)frames,
           (unsigned long long)g->stats.accepted,
           (unsigned long long)g->stats.blocked,
           (unsigned long long)g->stats.dropped,
           (unsigned long long)g->stats.faults,
           (unsigned long long)g->stats.tamper,
           (unsigned long long)g->stats.runs,
           (unsigned long long)g->stats.panics,
           (unsigned long long)(g->latched ? 1u : 0u),
           (unsigned long long)info.policy_hash,
           (unsigned long long)info.generation,
           (unsigned)sg_program_max_path(&g->prog),
           (unsigned)info.budget, load_rc);
}

static int sg_cmd_sim(int argc, char **argv)
{
    sg_sim_opts o;
    sg_sink sink;
    uint8_t *buf = NULL;
    size_t len = 0u;
    uint64_t frames = 0u;
    unsigned long r;
    int load_rc;
    int rc = SG_EXIT_OK;

    memset(&o, 0, sizeof o);
    o.repeat = 1ul;

    for (int i = 0; i < argc; i++) {
        const char *a = argv[i];

        if (strcmp(a, "--summary") == 0) {
            continue; /* the SUMMARY line is always printed (CONTRACTS §10) */
        }
        if (i + 1 >= argc) {
            fputs("sgate: missing value for option\n", stderr);
            return SG_EXIT_USAGE;
        }
        if (strcmp(a, "--sealed") == 0) {
            o.sealed = argv[++i];
        } else if (strcmp(a, "--pub") == 0) {
            o.pub = argv[++i];
        } else if (strcmp(a, "--frames") == 0) {
            o.frames = argv[++i];
        } else if (strcmp(a, "--telemetry") == 0) {
            o.telemetry = argv[++i];
        } else if (strcmp(a, "--repeat") == 0) {
            if (sg_parse_uint(argv[++i], &o.repeat) != 0) {
                fputs("sgate: --repeat needs a decimal count\n", stderr);
                return SG_EXIT_USAGE;
            }
        } else {
            fprintf(stderr, "sgate: unknown option %s\n", a);
            return SG_EXIT_USAGE;
        }
    }
    if (o.sealed == NULL || o.pub == NULL || o.frames == NULL) {
        fputs("sgate sim: --sealed, --pub and --frames are required\n", stderr);
        return SG_EXIT_USAGE;
    }

    sg_gate_init(&sg_gate_instance);
    if (sg_sim_bind_signer(&sg_gate_instance, o.pub) != 0) {
        /* Without a pinned key nothing can be verified: refuse before the gate
         * ever sees a policy, but still emit the record the harness reads. */
        fputs("sgate sim: cannot read the pinned public key\n", stderr);
        sg_print_summary(&sg_gate_instance, 0u, -(int)SG_PANIC_TAMPER);
        return SG_EXIT_IO;
    }

    load_rc = sg_load_sealed(&sg_gate_instance, o.sealed);
    if (load_rc != 0) {
        fprintf(stderr, "sgate sim: sealed policy rejected (rc=%d, reason=%d)\n",
                load_rc, (int)sg_gate_instance.panic_reason);
    }

    if (sg_slurp(o.frames, SG_FRAMES_CAP, &buf, &len) != SG_FILE_OK) {
        fputs("sgate sim: cannot read the frame file\n", stderr);
        sg_print_summary(&sg_gate_instance, 0u, load_rc);
        return SG_EXIT_IO;
    }

    if (o.telemetry == NULL) {
        sg_sink_open_ok(&sink, stdout);
    } else {
        FILE *f = fopen(o.telemetry, "wb");
        if (f == NULL) {
            free(buf);
            fputs("sgate sim: cannot open the telemetry sink\n", stderr);
            sg_print_summary(&sg_gate_instance, 0u, load_rc);
            return SG_EXIT_IO;
        }
        sg_sink_open_ok(&sink, f);
    }

    for (r = 0ul; r < o.repeat; r++) {
        size_t pos = 0u;

        if (sink.failed) {
            break;
        }
        while (pos < len) {
            const char *start = (const char *)buf + pos;
            const char *nl = memchr(start, '\n', len - pos);
            size_t linelen = (nl != NULL) ? (size_t)(nl - start) : (len - pos);

            sg_sim_line(&sg_gate_instance, &sink, start, linelen, &frames);
            if (nl == NULL) {
                break; /* last line without a trailing newline */
            }
            pos += linelen + 1u;
            if (sink.failed) {
                break;
            }
        }
    }

    if (sink.f != stdout) {
        if (fclose(sink.f) != 0) {
            sink.failed = 1;
        }
    } else if (fflush(stdout) != 0) {
        sink.failed = 1;
    }
    if (sink.failed) {
        rc = SG_EXIT_IO;
    }

    free(buf);
    sg_print_summary(&sg_gate_instance, frames, load_rc);
    if (fflush(stdout) != 0) {
        rc = SG_EXIT_IO;
    }
    return rc;
}

/* ------------------------------------------------------------------------- */
/* serve                                                                      */
/* ------------------------------------------------------------------------- */

static int sg_cmd_serve(int argc, char **argv)
{
    sg_runtime_t rt;
    const char *sealed = NULL;
    const char *pub = NULL;
#if !defined(__QNX__)
    const char *lkg = NULL;
#endif
    unsigned long polls = 0ul;
    int have_polls = 0;
#if !defined(__QNX__)
    int load_rc;
#endif

    memset(&rt, 0, sizeof rt);
    rt.foreground = 1;
    rt.max_polls = -1;

    for (int i = 0; i < argc; i++) {
        const char *a = argv[i];

        if (i + 1 >= argc) {
            fputs("sgate: missing value for option\n", stderr);
            return SG_EXIT_USAGE;
        }
        if (strcmp(a, "--sealed") == 0) {
            sealed = argv[++i];
        } else if (strcmp(a, "--pub") == 0) {
            pub = argv[++i];
        } else if (strcmp(a, "--device") == 0) {
            rt.device_path = argv[++i];
        } else if (strcmp(a, "--telemetry") == 0) {
            rt.log_path = argv[++i];
        } else if (strcmp(a, "--lkg") == 0) {
#if !defined(__QNX__)
            lkg = argv[++i];
#else
            /* On the target the QNX driver owns the LKG path (/dev/shmem), and it
             * is not configurable at run time: a writable LKG location would be a
             * way to point the restart at attacker-chosen bytes. */
            (void)argv[++i];
#endif
        } else if (strcmp(a, "--polls") == 0) {
            if (sg_parse_uint(argv[++i], &polls) != 0 ||
                polls > 0x7FFFFFFFul) {
                fputs("sgate: --polls needs a bounded decimal count\n", stderr);
                return SG_EXIT_USAGE;
            }
            have_polls = 1;
        } else {
            fprintf(stderr, "sgate: unknown option %s\n", a);
            return SG_EXIT_USAGE;
        }
    }
    if (sealed == NULL || pub == NULL || rt.device_path == NULL) {
        fputs("sgate serve: --sealed, --pub and --device are required\n", stderr);
        return SG_EXIT_USAGE;
    }
    if (have_polls) {
        rt.max_polls = (int)polls;
    }

    rt.pubkey_path = pub;
    sg_gate_init(&sg_gate_instance);
    if (sg_sim_bind_signer(&sg_gate_instance, pub) != 0) {
        fputs("sgate serve: cannot read the pinned public key\n", stderr);
        return SG_EXIT_IO;
    }

#if defined(__QNX__)
    /* On the target the QNX binding owns both the pinned key and the boot-time
     * sealed policy (sg_gate_qnx.c steps 1 and 2), and it deliberately keeps
     * /dev/can-gate attached when that policy is rejected so an operator can
     * still devctl a good image in. Binding the signer and pre-loading the
     * policy here first would duplicate that sequence and, worse, fight the D5
     * rule by refusing to start on a rejected boot policy. So the
     * host CLI hands the QNX driver the runtime config untouched. */
    return sg_qnx_run(&rt) == 0 ? SG_EXIT_OK : SG_EXIT_IO;
#else
    /* Host driver path: nothing else loads a policy for us, so the sealed file
     * handed to `serve` is the one this process runs. A rejection latches and
     * leaves program_valid == 0, which is why starting anyway still blocks. */
    /* C9: --lkg opts into the restart path. With it, this process behaves like
     * the target: the LKG is re-verified on every start and the gate comes up
     * LATCHED with SG_PANIC_RESTART, and every accepted load mirrors itself to
     * that file. Without it, nothing about the host path changes. */
    if (lkg != NULL) {
        sg_lkg_io_t io;
        int restored;

        /* The platform owns the files; the gate core owns the decision. */
        sg_posix_lkg_io(&io, lkg);
        restored = sg_gate_boot_from_lkg(&sg_gate_instance, &io);

        if (restored == 1) {
            sg_gate_latch(&sg_gate_instance, (uint32_t)SG_PANIC_RESTART);
            fprintf(stderr,
                    "sgate serve: restarted on the last known good policy "
                    "(generation=%u program_valid=%d); latched SG_PANIC_RESTART\n",
                    (unsigned)sg_gate_instance.generation,
                    sg_gate_instance.program_valid);
        } else {
            load_rc = sg_load_sealed(&sg_gate_instance, sealed);
            if (load_rc != 0) {
                fprintf(stderr, "sgate serve: sealed policy rejected (rc=%d)\n",
                        load_rc);
            }
        }
    } else {
        load_rc = sg_load_sealed(&sg_gate_instance, sealed);
        if (load_rc != 0) {
            fprintf(stderr, "sgate serve: sealed policy rejected (rc=%d)\n",
                    load_rc);
        }
    }
    sg_posix_bind_gate(&sg_gate_instance);
    return sg_posix_run(&rt) == 0 ? SG_EXIT_OK : SG_EXIT_IO;
#endif
}

/* ------------------------------------------------------------------------- */
/* probe (docs/CONTRACTS-ADDENDUM-A.md)                                       */
/* ------------------------------------------------------------------------- */

static void sg_probe_patch_budget(uint8_t *blob, size_t len, uint32_t budget)
{
    if (blob == NULL || len < SG_HEADER_BYTES) {
        return; /* not even a header: let the loader report `short` */
    }
    /* hdr.budget is at offset 8 (after magic[4], abi u16, insn_count u16). */
    blob[8] = (uint8_t)(budget & 0xFFu);
    blob[9] = (uint8_t)((budget >> 8) & 0xFFu);
    blob[10] = (uint8_t)((budget >> 16) & 0xFFu);
    blob[11] = (uint8_t)((budget >> 24) & 0xFFu);

    if (len < SG_SIGBLOCK_BYTES) {
        return;
    }
    /* Re-CRC so the patched image still passes stage 1: the probe is meant to
     * test the verifier and the VM, not the transport checksum. */
    {
        uint32_t crc = sg_crc32(blob, len - 4u);

        blob[len - 4u] = (uint8_t)(crc & 0xFFu);
        blob[len - 3u] = (uint8_t)((crc >> 8) & 0xFFu);
        blob[len - 2u] = (uint8_t)((crc >> 16) & 0xFFu);
        blob[len - 1u] = (uint8_t)((crc >> 24) & 0xFFu);
    }
}

/* Lowercase, no spaces. `detail` must stay a single token for the harness. */
static void sg_probe_detail(char *out, size_t cap, const char *name)
{
    size_t i = 0u;

    if (name == NULL) {
        name = "unknown";
    }
    if (strncmp(name, "SG_LOAD_", 8u) == 0) {
        name += 8;
    } else if (strncmp(name, "SG_VERIFY_", 10u) == 0) {
        name += 10;
    } else if (strncmp(name, "SG_VM_FAULT_", 12u) == 0) {
        name += 12;
    } else if (strncmp(name, "SG_", 3u) == 0) {
        name += 3;
    }
    if (strcmp(name, "SHORT") == 0) {
        name = "short"; /* the token the addendum names explicitly */
    }
    for (; *name != '\0' && i + 1u < cap; name++) {
        char c = *name;

        if (c >= 'A' && c <= 'Z') {
            c = (char)(c - 'A' + 'a');
        }
        if (c == ' ') {
            c = '_';
        }
        out[i] = c;
        i += 1u;
    }
    out[i] = '\0';
}

static int sg_cmd_probe(int argc, char **argv)
{
    const char *blob_path = NULL;
    const char *frame_line = NULL;
    unsigned long budget = 0ul;
    int have_budget = 0;
    uint8_t *blob = NULL;
    size_t len = 0u;
    sg_program_t prog;
    sg_can_frame_t frame;
    sg_vm_result_t res;
    sg_file_status st;
    char detail[64];
    int load_st;
    int verify_st = (int)SG_VERIFY_OK;
    int ran = 0;
    int i;

    for (i = 0; i < argc; i++) {
        const char *a = argv[i];

        if (i + 1 >= argc) {
            fputs("sgate: missing value for option\n", stderr);
            return SG_EXIT_USAGE;
        }
        if (strcmp(a, "--blob") == 0) {
            blob_path = argv[++i];
        } else if (strcmp(a, "--frame") == 0) {
            frame_line = argv[++i];
        } else if (strcmp(a, "--budget") == 0) {
            if (sg_parse_uint(argv[++i], &budget) != 0 ||
                budget > 0xFFFFFFFFul) {
                fputs("sgate: --budget needs a 32-bit decimal value\n", stderr);
                return SG_EXIT_USAGE;
            }
            have_budget = 1;
        } else {
            fprintf(stderr, "sgate: unknown option %s\n", a);
            return SG_EXIT_USAGE;
        }
    }
    if (blob_path == NULL) {
        fputs("sgate probe: --blob is required\n", stderr);
        return SG_EXIT_USAGE;
    }

    if (frame_line == NULL) {
        frame_line = sg_golden_frame;
    }
    memset(&frame, 0, sizeof frame);
    if (sg_parse_frame_line(frame_line, strlen(frame_line), &frame) != 0) {
        /* A malformed --frame is a probe of the CLI, not of the blob: report a
         * line so the harness never has to deal with a bare exit code. */
        printf("PROBE load=%d verify=%d verdict=%d rule=%d insn=%d fault=%d "
               "detail=badframe\n",
               (int)SG_LOAD_ERR_SHORT, 0, -1, 0, 0, 0);
        return SG_EXIT_OK;
    }

    memset(&prog, 0, sizeof prog);
    memset(&res, 0, sizeof res);

    st = sg_slurp(blob_path, SG_INPUT_CAP, &blob, &len);
    if (st != SG_FILE_OK) {
        fputs("sgate probe: cannot read the blob\n", stderr);
        return SG_EXIT_IO;
    }
    if (have_budget) {
        sg_probe_patch_budget(blob, len, (uint32_t)budget);
    }

    /* Stage 1 then stage 2 then stage 3, exactly the documented order. Every
     * stage is total over hostile input: it returns a status, never aborts. */
    load_st = sg_program_load(blob, len, &prog);
    if (load_st == (int)SG_LOAD_OK) {
        verify_st = sg_program_verify(&prog);
        if (verify_st == (int)SG_VERIFY_OK) {
            (void)sg_vm_exec(&prog, &frame, &res);
            ran = 1;
        }
    }

    if (load_st != (int)SG_LOAD_OK) {
        sg_probe_detail(detail, sizeof detail, sg_load_status_name(load_st));
        printf("PROBE load=%d verify=%d verdict=%d rule=%d insn=%d fault=%d "
               "detail=%s\n",
               load_st, verify_st, -1, 0, 0, 0, detail);
    } else if (!ran) {
        sg_probe_detail(detail, sizeof detail, sg_verify_status_name(verify_st));
        printf("PROBE load=%d verify=%d verdict=%d rule=%d insn=%d fault=%d "
               "detail=%s\n",
               load_st, verify_st, -1, 0, 0, 0, detail);
    } else {
        const char *name = (res.verdict == SG_VERDICT_FAULT)
                               ? sg_vm_fault_name(res.fault_code)
                               : sg_verdict_name(res.verdict);

        sg_probe_detail(detail, sizeof detail, name);
        if (res.verdict != SG_VERDICT_FAULT) {
            /* Tag a clean verdict so `detail` is unambiguous at a glance.
             *
             * Build into a buffer big enough for the prefix PLUS the longest
             * status name, then copy at most sizeof detail. The previous form
             * wrote "verdict_%s" into a 64-byte temporary and copied back into
             * a 64-byte buffer, which gcc 12 correctly flagged as a possible
             * truncation under -Werror on the QNX target. */
            char tagged[96];
            int  n;

            n = snprintf(tagged, sizeof tagged, "verdict_%s", detail);
            if (n > 0) {
                size_t take = (size_t)n < sizeof detail ? (size_t)n
                                                        : sizeof detail - 1u;
                memcpy(detail, tagged, take);
                detail[take] = '\0';
            }
        }
        printf("PROBE load=%d verify=%d verdict=%d rule=%d insn=%d fault=%d "
               "detail=%s\n",
               load_st, verify_st, (int)res.verdict, (int)res.rule,
               (int)res.insn_used, (int)res.fault_code, detail);
    }

    free(blob);
    if (fflush(stdout) != 0) {
        return SG_EXIT_IO;
    }
    return SG_EXIT_OK;
}

/* ------------------------------------------------------------------------- */
/* Dispatcher                                                                 */
/* ------------------------------------------------------------------------- */

/* SG_NO_MAIN: sg_send.c reuses sg_parse_frame_line() and provides its own
 * main(), so the host build of sgsend compiles this file with SG_NO_MAIN to
 * avoid two entry points. Exactly one parser implementation either way. */
#ifndef SG_NO_MAIN

int main(int argc, char **argv);

int main(int argc, char **argv)
{
    const char *cmd;

    if (argc < 2) {
        sg_cli_usage();
        return SG_EXIT_USAGE;
    }
    cmd = argv[1];

    if (strcmp(cmd, "selftest") == 0) {
        if (argc != 2) {
            fputs("sgate selftest: takes no arguments\n", stderr);
            return SG_EXIT_USAGE;
        }
        return sg_cmd_selftest();
    }
    if (strcmp(cmd, "sim") == 0) {
        return sg_cmd_sim(argc - 2, argv + 2);
    }
    if (strcmp(cmd, "serve") == 0) {
        return sg_cmd_serve(argc - 2, argv + 2);
    }
    if (strcmp(cmd, "probe") == 0) {
        return sg_cmd_probe(argc - 2, argv + 2);
    }

    if (strcmp(cmd, "-h") == 0 || strcmp(cmd, "--help") == 0 ||
        strcmp(cmd, "help") == 0) {
        sg_cli_usage();
        return SG_EXIT_USAGE;
    }

    fprintf(stderr, "sgate: unknown subcommand %s\n", cmd);
    sg_cli_usage();
    return SG_EXIT_USAGE;
}

#endif /* SG_NO_MAIN */
