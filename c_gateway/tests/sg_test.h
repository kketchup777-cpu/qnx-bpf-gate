/* sg_test.h — tiny self-contained assertions + fixture reader for the
 * Sealed-SDV conformance suites.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Deliberately not a framework: a CHECK macro family, two counters, one
 * summary line, and a minimal JSON scanner for fixtures/golden_crypto.json.
 * Every suite is a single main() so `make tests` needs no linker tricks.
 *
 *   RESULT <suite> pass=<n> fail=<m>
 *
 * Exit status is 0 only when fail == 0, so eval.sh can count suite-level
 * failures as well as individual checks.
 *
 * Nothing here inspects the implementation: the suites are written strictly
 * against the frozen headers and docs/CONTRACTS.md, so a green run is evidence
 * about the contract rather than about the code that happens to exist.
 */
#ifndef SG_TEST_H
#define SG_TEST_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__GNUC__) || defined(__clang__)
#  define SG_T_UNUSED __attribute__((unused))
#else
#  define SG_T_UNUSED
#endif

static SG_T_UNUSED int sg_t_pass;
static SG_T_UNUSED int sg_t_fail;

/* Print the failure with file/line, the expression text and a detail string. */
#define SG_T_FAIL_(expr, detail)                                              \
    do {                                                                      \
        sg_t_fail++;                                                          \
        printf("FAIL %s:%d %s \xe2\x80\x94 %s\n", __FILE__, __LINE__,         \
               (expr), (detail));                                             \
    } while (0)

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (cond) {                                                           \
            sg_t_pass++;                                                      \
        } else {                                                              \
            SG_T_FAIL_(#cond, "unexpected");                                  \
        }                                                                     \
    } while (0)

#define CHECK_MSG(cond, msg)                                                  \
    do {                                                                      \
        if (cond) {                                                           \
            sg_t_pass++;                                                      \
        } else {                                                              \
            SG_T_FAIL_(#cond, (msg));                                         \
        }                                                                     \
    } while (0)

#define CHECK_EQ_INT(got, want)                                               \
    do {                                                                      \
        long sg_t_got_ = (long)(got);                                         \
        long sg_t_want_ = (long)(want);                                       \
        if (sg_t_got_ == sg_t_want_) {                                        \
            sg_t_pass++;                                                      \
        } else {                                                              \
            char sg_t_buf_[192];                                              \
            snprintf(sg_t_buf_, sizeof sg_t_buf_, "got %ld want %ld",         \
                     sg_t_got_, sg_t_want_);                                  \
            SG_T_FAIL_(#got " == " #want, sg_t_buf_);                         \
        }                                                                     \
    } while (0)

/* memcmp-based byte comparison that names the first differing byte. */
#define CHECK_BYTES(got, want, n)                                             \
    do {                                                                      \
        const unsigned char *sg_t_g_ = (const unsigned char *)(got);          \
        const unsigned char *sg_t_w_ = (const unsigned char *)(want);         \
        size_t sg_t_n_ = (size_t)(n);                                         \
        size_t sg_t_i_;                                                       \
        long sg_t_bad_ = -1;                                                  \
        for (sg_t_i_ = 0; sg_t_i_ < sg_t_n_; sg_t_i_++) {                     \
            if (sg_t_g_[sg_t_i_] != sg_t_w_[sg_t_i_]) {                       \
                sg_t_bad_ = (long)sg_t_i_;                                    \
                break;                                                        \
            }                                                                 \
        }                                                                     \
        if (sg_t_bad_ < 0) {                                                  \
            sg_t_pass++;                                                      \
        } else {                                                              \
            char sg_t_buf_[192];                                              \
            snprintf(sg_t_buf_, sizeof sg_t_buf_,                             \
                     "byte %ld differs: got %02x want %02x", sg_t_bad_,       \
                     (unsigned)sg_t_g_[sg_t_bad_],                            \
                     (unsigned)sg_t_w_[sg_t_bad_]);                           \
            SG_T_FAIL_(#got " == " #want, sg_t_buf_);                         \
        }                                                                     \
    } while (0)

#define CHECK_STR(got, want)                                                  \
    do {                                                                      \
        const char *sg_t_g_ = (got);                                          \
        const char *sg_t_w_ = (want);                                         \
        if (sg_t_g_ != NULL && strcmp(sg_t_g_, sg_t_w_) == 0) {               \
            sg_t_pass++;                                                      \
        } else {                                                              \
            char sg_t_buf_[256];                                              \
            snprintf(sg_t_buf_, sizeof sg_t_buf_, "got \"%.160s\" want \"%.80s\"", \
                     sg_t_g_ ? sg_t_g_ : "(null)", sg_t_w_);                  \
            SG_T_FAIL_(#got " strcmp " #want, sg_t_buf_);                     \
        }                                                                     \
    } while (0)

/* --- hex helpers the suites share (independent of sg_hex_decode) --------- */

static SG_T_UNUSED int sg_t_hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decode hex text into out; returns the number of bytes or (size_t)-1.
 * Used to embed contract fixtures as readable hex string literals. */
static SG_T_UNUSED size_t sg_t_unhex(const char *hex, unsigned char *out,
                                     size_t cap)
{
    size_t n = 0;
    size_t i = 0;
    if (hex == NULL) return (size_t)-1;
    while (hex[i] != '\0') {
        int hi;
        int lo;
        if (hex[i] == ' ' || hex[i] == '\n' || hex[i] == '\t' ||
            hex[i] == '\r') {
            i++;
            continue;
        }
        hi = sg_t_hexval(hex[i]);
        if (hi < 0) return (size_t)-1;
        lo = sg_t_hexval(hex[i + 1u]);
        if (lo < 0) return (size_t)-1;
        if (n >= cap) return (size_t)-1;
        out[n++] = (unsigned char)((hi << 4) | lo);
        i += 2u;
    }
    return n;
}

static SG_T_UNUSED void sg_t_tohex(const unsigned char *in, size_t n, char *out)
{
    static const char DIG[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) {
        out[i * 2u] = DIG[in[i] >> 4];
        out[i * 2u + 1u] = DIG[in[i] & 0x0fu];
    }
    out[n * 2u] = '\0';
}

/* Flip one bit of a hex string in place (bit 0 = LSB of byte 0).
 * Writes exactly two characters, never a terminator, so a longer string
 * survives intact. */
static SG_T_UNUSED void sg_t_flip_hex_bit(char *hex, unsigned bit)
{
    static const char DIG[] = "0123456789abcdef";
    size_t byte = (size_t)bit / 8u;
    int hi = sg_t_hexval(hex[byte * 2u]);
    int lo = sg_t_hexval(hex[byte * 2u + 1u]);
    unsigned v;

    if (hi < 0 || lo < 0) return;
    v = ((unsigned)hi << 4) | (unsigned)lo;
    v ^= 1u << (bit % 8u);
    hex[byte * 2u] = DIG[(v >> 4) & 0x0fu];
    hex[byte * 2u + 1u] = DIG[v & 0x0fu];
}

/* Count occurrences of a byte in a NUL-terminated string. */
static SG_T_UNUSED size_t sg_t_count_char(const char *s, int c)
{
    size_t n = 0;
    while (*s != '\0') {
        if ((unsigned char)*s == (unsigned char)c) n++;
        s++;
    }
    return n;
}

static SG_T_UNUSED size_t sg_t_hexlen(const char *hex)
{
    return strlen(hex) / 2u;
}

/* Decode a hex string literal into a fixed-size buffer. */
#define SG_T_DECODE(buf, hex)                                                 \
    sg_t_unhex((hex), (unsigned char *)(buf), sizeof(buf))

static SG_T_UNUSED int sg_t_finish(const char *suite)
{
    printf("RESULT %s pass=%d fail=%d\n", suite, sg_t_pass, sg_t_fail);
    return sg_t_fail == 0 ? 0 : 1;
}

/* ------------------------------------------------------------------------- */
/* Minimal JSON reader for fixtures/golden_crypto.json                        */
/* ------------------------------------------------------------------------- */
/* Not a general parser: it walks one document, hands out slice pointers into  */
/* it, and understands exactly what the frozen truth table contains (strings,  */
/* integers, booleans, objects, arrays). No allocation, no mutation.          */

typedef struct sg_t_json_member {
    const char *key;      /* points into the document, NOT NUL terminated      */
    size_t      key_len;
    const char *val;      /* value start                                      */
    const char *val_end;  /* one past the value                               */
} sg_t_json_member_t;

static SG_T_UNUSED const char *sg_t_json_ws(const char *p)
{
    while (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t') p++;
    return p;
}

/* One past the end of the value starting at p. */
static SG_T_UNUSED const char *sg_t_json_skip(const char *p)
{
    p = sg_t_json_ws(p);
    if (*p == '"') {
        p++;
        while (*p != '\0' && *p != '"') {
            if (*p == '\\' && p[1] != '\0') p++;
            p++;
        }
        if (*p == '"') p++;
        return p;
    }
    if (*p == '{' || *p == '[') {
        int depth = 0;
        while (*p != '\0') {
            if (*p == '"') {
                p = sg_t_json_skip(p);
                continue;
            }
            if (*p == '{' || *p == '[') {
                depth++;
            } else if (*p == '}' || *p == ']') {
                depth--;
                p++;
                if (depth == 0) return p;
                continue;
            }
            p++;
        }
        return p;
    }
    while (*p != '\0' && *p != ',' && *p != '}' && *p != ']' &&
           *p != ' ' && *p != '\n' && *p != '\r' && *p != '\t') {
        p++;
    }
    return p;
}

/* Iterate members of the object starting at `obj`. Set *it to NULL to start.
 * Returns 1 while a member was produced. */
static SG_T_UNUSED int sg_t_json_next_member(const char *obj,
                                             const char **it,
                                             sg_t_json_member_t *out)
{
    const char *p = (*it == NULL) ? sg_t_json_ws(obj) : *it;
    const char *kb;
    const char *ke;

    if (*p == '{' && *it == NULL) p = sg_t_json_ws(p + 1);
    else if (*p == ',') p = sg_t_json_ws(p + 1);
    else return 0;
    if (*p == '}' || *p == '\0') return 0;
    if (*p != '"') return 0;

    kb = p + 1;
    ke = kb;
    while (*ke != '\0' && *ke != '"') {
        if (*ke == '\\' && ke[1] != '\0') ke++;
        ke++;
    }
    if (*ke != '"') return 0;
    p = sg_t_json_ws(ke + 1);
    if (*p != ':') return 0;
    p = sg_t_json_ws(p + 1);
    out->key = kb;
    out->key_len = (size_t)(ke - kb);
    out->val = p;
    out->val_end = sg_t_json_skip(p);
    *it = out->val_end;
    return 1;
}

static SG_T_UNUSED int sg_t_json_key_is(const sg_t_json_member_t *m,
                                        const char *key)
{
    size_t n = strlen(key);
    return m->key_len == n && memcmp(m->key, key, n) == 0;
}

/* Copy a string value (unquoted, unescaped for the ASCII the fixtures use). */
static SG_T_UNUSED int sg_t_json_str(const sg_t_json_member_t *m, char *out,
                                     size_t cap)
{
    const char *p = sg_t_json_ws(m->val);
    size_t n = 0;
    if (*p != '"') return 0;
    p++;
    while (*p != '\0' && *p != '"') {
        if (n + 1u >= cap) return 0;
        if (*p == '\\' && p[1] != '\0') {
            p++;
            switch (*p) {
            case 'n': out[n++] = '\n'; break;
            case 't': out[n++] = '\t'; break;
            default:  out[n++] = *p;   break;
            }
        } else {
            out[n++] = *p;
        }
        p++;
    }
    out[n] = '\0';
    return *p == '"';
}

static SG_T_UNUSED int sg_t_json_int(const sg_t_json_member_t *m, long *out)
{
    const char *p = sg_t_json_ws(m->val);
    long v = 0;
    int neg = 0;
    if (*p == '-') { neg = 1; p++; }
    if (*p < '0' || *p > '9') return 0;
    while (*p >= '0' && *p <= '9') {
        v = v * 10 + (long)(*p - '0');
        p++;
    }
    *out = neg ? -v : v;
    return 1;
}

static SG_T_UNUSED int sg_t_json_bool(const sg_t_json_member_t *m, int *out)
{
    const char *p = sg_t_json_ws(m->val);
    if (memcmp(p, "true", 4) == 0) { *out = 1; return 1; }
    if (memcmp(p, "false", 5) == 0) { *out = 0; return 1; }
    return 0;
}

/* Iterate array elements. Set *it to NULL, then pass the array's '{'/'[' ptr.
 * Returns 1 while an element was produced (start/end slices into the doc). */
static SG_T_UNUSED int sg_t_json_next_element(const char *arr,
                                              const char **it,
                                              const char **elem_begin,
                                              const char **elem_end)
{
    const char *p = (*it == NULL) ? sg_t_json_ws(arr) : *it;

    if (*it == NULL) {
        if (*p != '[') return 0;
        p = sg_t_json_ws(p + 1);
    } else if (*p == ',') {
        p = sg_t_json_ws(p + 1);
    } else {
        return 0;
    }
    if (*p == ']' || *p == '\0') return 0;
    *elem_begin = p;
    *elem_end = sg_t_json_skip(p);
    *it = *elem_end;
    return 1;
}

/* Look up a member inside a sub-object slice [begin, end). */
static SG_T_UNUSED int sg_t_json_find(const char *begin, const char *end,
                                      const char *key,
                                      sg_t_json_member_t *out)
{
    const char *it = NULL;
    (void)end;
    while (sg_t_json_next_member(begin, &it, out)) {
        if (sg_t_json_key_is(out, key)) return 1;
    }
    return 0;
}

/* Convenience: string member, returns 0 when absent or not a string. */
static SG_T_UNUSED int sg_t_json_str_of(const char *begin, const char *end,
                                        const char *key, char *out, size_t cap)
{
    sg_t_json_member_t m;
    if (!sg_t_json_find(begin, end, key, &m)) return 0;
    return sg_t_json_str(&m, out, cap);
}

static SG_T_UNUSED int sg_t_json_int_of(const char *begin, const char *end,
                                        const char *key, long *out)
{
    sg_t_json_member_t m;
    if (!sg_t_json_find(begin, end, key, &m)) return 0;
    return sg_t_json_int(&m, out);
}

/* Top-level lookup helper: find the value slice for a root key. */
static SG_T_UNUSED int sg_t_json_root(const char *doc, const char *key,
                                      const char **val_begin,
                                      const char **val_end)
{
    const char *it = NULL;
    sg_t_json_member_t m;
    const char *p = sg_t_json_ws(doc);
    if (*p != '{') {
        it = NULL;
    }
    while (sg_t_json_next_member(doc, &it, &m)) {
        if (sg_t_json_key_is(&m, key)) {
            *val_begin = m.val;
            *val_end = m.val_end;
            return 1;
        }
    }
    return 0;
}

static SG_T_UNUSED char *sg_t_read_file(const char *path, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    long n;
    char *buf;

    if (f == NULL) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    n = ftell(f);
    if (n <= 0) { fclose(f); return NULL; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    buf = (char *)malloc((size_t)n + 1u);
    if (buf == NULL) { fclose(f); return NULL; }
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf);
        fclose(f);
        return NULL;
    }
    buf[n] = '\0';
    fclose(f);
    if (out_len != NULL) *out_len = (size_t)n;
    return buf;
}

#endif /* SG_TEST_H */
