/* sg_gate_posix.c — host driver for the Sealed-SDV gate.
 * SPDX-License-Identifier: Apache-2.0
 *
 * The POSIX half of the OS seam declared in sg_sys.h. It is compiled only for
 * the host build (macOS arm64 / Linux x86_64/aarch64); on QNX the equivalent
 * duties belong to src/sg_gate_qnx.c (resmgr_attach + io_write + devctl).
 *
 * Everything safety-relevant lives in sg_gate.c. This file only moves bytes:
 * it reads newline-delimited frame JSONL, hands each line to the shared parser
 * from sg_main.c, lets the gate decide, and writes one telemetry line per
 * ingested line. It makes no policy decision of its own, so the behaviour
 * under test on the host is the behaviour that ships on the target.
 */
#if !defined(__QNX__)

#include "sg_sys.h"

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "sg_abi.h"
#include "sg_crypto.h"
#include "sg_gate.h"
#include "sg_vm.h"

/* Largest public-key file we are willing to read: 64 hex chars + whitespace.
 * Anything bigger is not a key file, and refusing early keeps the read loop a
 * single call with a fixed bound. */
#define SG_PUBKEY_TEXT_MAX 512u

/* Line buffer for the FIFO/file reader. A JSONL frame line is well under 128
 * bytes; 64 KiB means a hostile writer cannot grow our memory, and an overlong
 * line is flushed as one malformed line (counted `dropped`) instead of
 * overrunning. */
#define SG_FRAME_LINE_MAX 65536u

/* The gate instance is owned by the caller (sg_main.c). This driver never
 * allocates or initialises a gate of its own: policy loading, signer binding
 * and the lives-vs-latched decision stay in the caller's hands. */
static sg_gate_t *sg_posix_gate;

/* Exported so the CLI can hand its already-initialised gate to sg_posix_run(),
 * whose frozen prototype in sg_sys.h takes only the runtime config. Declared
 * in sg_main.c with this prototype. */
void sg_posix_bind_gate(sg_gate_t *g);

/* Frame JSONL parser owned by sg_main.c (CONTRACTS §7). Bound weakly so that
 * this object also links into test binaries that deliberately do not pull in
 * sg_main.o (the Makefile's test_% rule links HOST_OBJS only). When the real
 * parser is absent, every line is rejected -> counted `dropped` -> never
 * PASSed, which is the fail-safe direction. */
int sg_parse_frame_line(const char *line, size_t len, sg_can_frame_t *out);

__attribute__((weak)) int sg_parse_frame_line(const char *line, size_t len,
                                             sg_can_frame_t *out)
{
    (void)line;
    (void)len;
    (void)out;
    return -1;
}

void sg_posix_bind_gate(sg_gate_t *g)
{
    sg_posix_gate = g;
}

/* ------------------------------------------------------------------------- */
/* Common helpers declared in sg_sys.h                                        */
/* ------------------------------------------------------------------------- */

int sg_write_all_fd(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;

    if (fd < 0 || (buf == NULL && len != 0u)) {
        return -1;
    }

    while (len > 0u) {
        ssize_t n = write(fd, p, len);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1; /* no progress on a regular fd: treat as a hard error */
        }
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

int sg_read_pubkey_hex(const char *path, uint8_t out[32])
{
    char text[SG_PUBKEY_TEXT_MAX];
    char hex[65];
    size_t hexlen = 0u;
    size_t total = 0u;
    size_t i;
    ssize_t got;
    int fd;

    if (path == NULL || out == NULL) {
        return -1;
    }

    fd = open(path, O_RDONLY);
    if (fd < 0) {
        return -1;
    }

    /* A key file is ASCII hex, so one read is enough; read to EOF in a loop
     * only to detect "file is longer than we accept". */
    for (;;) {
        if (total >= sizeof text) {
            (void)close(fd);
            return -1; /* too long to be a 32-byte key */
        }
        got = read(fd, text + total, sizeof text - total);
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            (void)close(fd);
            return -1;
        }
        if (got == 0) {
            break;
        }
        total += (size_t)got;
    }
    if (close(fd) != 0) {
        return -1;
    }

    /* Accept surrounding/trailing whitespace (newline at end of file) and
     * reject an empty file; sg_hex_decode() rejects anything non-hex. */
    for (i = 0u; i < total; i++) {
        char c = text[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' ||
            c == '\v') {
            continue;
        }
        if (hexlen >= 64u) {
            return -1; /* more than 32 bytes of key material */
        }
        hex[hexlen] = c;
        hexlen += 1u;
    }
    if (hexlen != 64u) {
        return -1;
    }
    hex[hexlen] = '\0';

    if (sg_hex_decode(hex, out, 32u) != 32u) {
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Line ingestion                                                             */
/* ------------------------------------------------------------------------- */

typedef struct sg_posix_sink {
    sg_gate_t *gate;
    int        fd;      /* telemetry sink: file or STDERR_FILENO */
    uint64_t   lines;   /* telemetry lines written */
    int        failed;  /* sticky write error */
} sg_posix_sink;

static void sg_posix_emit(sg_posix_sink *sink, const sg_can_frame_t *frame,
                          const sg_vm_result_t *res)
{
    char line[SG_TELEMETRY_JSON_MAX];
    size_t n;

    n = sg_gate_format_telemetry(sink->gate, frame, res, line, sizeof line);
    if (n == 0u) {
        sink->failed = 1; /* a record we cannot render is a bug, not a drop */
        return;
    }
    if (sg_write_all_fd(sink->fd, line, n) != 0 ||
        sg_write_all_fd(sink->fd, "\n", 1u) != 0) {
        sink->failed = 1;
        return;
    }
    sink->lines += 1u;
}

/* Consume one input line. Always returns 1: one input line is one ingested
 * record, matching `sgate sim` exactly, so a blank or whitespace-only line is
 * counted `dropped` in both drivers rather than being silently skipped. The
 * only difference the caller cares about is that it still spends one poll. */
static int sg_posix_handle_line(sg_posix_sink *sink, const char *line,
                               size_t len)
{
    sg_can_frame_t frame;
    sg_vm_result_t res;
    size_t end = len;

    while (end > 0u && (line[end - 1u] == '\r')) {
        end -= 1u; /* tolerate CRLF writers without treating '\r' as data */
    }

    memset(&frame, 0, sizeof frame);
    if (sg_parse_frame_line(line, end, &frame) != 0) {
        /* Malformed input (including a blank line) is accounted as `dropped`
         * and never evaluated, so it cannot become a PASS. The record still
         * carries the line so the output stream stays 1:1 with the input. */
        memset(&res, 0, sizeof res);
        res.verdict = SG_VERDICT_BLOCK;
        res.rule = 0u;
        res.insn_used = 0u;
        res.fault_code = SG_VM_FAULT_NONE;
        sink->gate->stats.dropped += 1u;
        sg_posix_emit(sink, &frame, &res);
        return 1;
    }

    memset(&res, 0, sizeof res);
    sg_gate_eval(sink->gate, &frame, &res);
    sg_posix_emit(sink, &frame, &res);
    return 1;
}

/* Drain every complete line currently in buf[0..used). Leaves a partial tail
 * in place, compacted to the front, so the caller can read more into it.
 * Returns the new `used`, or (size_t)-1 when the poll bound was reached. */
static size_t sg_posix_drain(sg_posix_sink *sink, char *buf, size_t used,
                             int64_t max_polls, uint64_t *consumed)
{
    for (;;) {
        char *nl = memchr(buf, '\n', used);
        size_t linelen;
        size_t rest;

        if (nl == NULL) {
            return used;
        }
        linelen = (size_t)(nl - buf);
        (void)sg_posix_handle_line(sink, buf, linelen);
        *consumed += 1u;
        rest = used - linelen - 1u;
        if (rest > 0u) {
            memmove(buf, nl + 1, rest);
        }
        used = rest;
        if (max_polls >= 0 && *consumed >= (uint64_t)max_polls) {
            return (size_t)-1;
        }
    }
}

int sg_posix_run(const sg_runtime_t *rt)
{
    sg_posix_sink sink;
    struct stat st;
    uint8_t pubkey[32];
    char *buf = NULL;
    size_t used = 0u;
    uint64_t consumed = 0u;
    int64_t max_polls;
    int fd;
    int rc = 0;

    if (rt == NULL || rt->device_path == NULL) {
        return -1;
    }
    if (sg_posix_gate == NULL) {
        return -1; /* no gate: refuse to invent one */
    }

    memset(&sink, 0, sizeof sink);
    sink.gate = sg_posix_gate;

    /* Re-bind the pinned key when the caller supplies one. Loading a policy is
     * the caller's job (it happens before this call); rebinding here is
     * idempotent in that case and it keeps `serve` usable stand-alone. */
    if (rt->pubkey_path != NULL) {
        memset(pubkey, 0, sizeof pubkey);
        if (sg_read_pubkey_hex(rt->pubkey_path, pubkey) != 0) {
            return -1;
        }
        if (sg_gate_bind_signer(sink.gate, pubkey) != 0) {
            return -1;
        }
    }

    /* Telemetry sink: NULL means stderr, matching the QNX driver's default. */
    if (rt->log_path == NULL) {
        sink.fd = STDERR_FILENO;
    } else {
        sink.fd = open(rt->log_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (sink.fd < 0) {
            return -1;
        }
    }

    /* Only a regular file or a FIFO is a frame source. A character device or a
     * directory would either block forever or be meaningless here. */
    fd = open(rt->device_path, O_RDONLY);
    if (fd < 0) {
        if (sink.fd != STDERR_FILENO) {
            (void)close(sink.fd);
        }
        return -1;
    }
    if (fstat(fd, &st) != 0 ||
        !(S_ISREG(st.st_mode) || S_ISFIFO(st.st_mode))) {
        (void)close(fd);
        if (sink.fd != STDERR_FILENO) {
            (void)close(sink.fd);
        }
        return -1;
    }

    buf = (char *)malloc(SG_FRAME_LINE_MAX);
    if (buf == NULL) {
        (void)close(fd);
        if (sink.fd != STDERR_FILENO) {
            (void)close(sink.fd);
        }
        return -1;
    }

    max_polls = (int64_t)rt->max_polls; /* <0 (or a negative int) = no bound */

    for (;;) {
        ssize_t got;
        size_t drained;

        if (max_polls >= 0 && consumed >= (uint64_t)max_polls) {
            break;
        }
        if (used == SG_FRAME_LINE_MAX) {
            /* Overlong line: flush what we have as one malformed record and
             * resynchronise on the next newline. Bounded, never grows. */
            (void)sg_posix_handle_line(&sink, buf, used);
            consumed += 1u;
            used = 0u;
            if (sink.failed) {
                rc = -1;
                break;
            }
            continue;
        }

        got = read(fd, buf + used, SG_FRAME_LINE_MAX - used);
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            rc = -1;
            break;
        }
        if (got == 0) {
            /* EOF: a final line without a trailing newline is still a line. */
            if (used > 0u) {
                (void)sg_posix_handle_line(&sink, buf, used);
                consumed += 1u;
                used = 0u;
            }
            break;
        }
        used += (size_t)got;

        drained = sg_posix_drain(&sink, buf, used, max_polls, &consumed);
        if (drained == (size_t)-1) {
            used = 0u;
            break; /* poll bound reached mid-buffer */
        }
        used = drained;

        if (sink.failed) {
            rc = -1;
            break;
        }
    }

    free(buf);
    (void)close(fd);
    if (sink.fd != STDERR_FILENO) {
        if (close(sink.fd) != 0 && rc == 0) {
            rc = -1;
        }
    }
    if (sink.failed) {
        rc = -1;
    }
    return rc;
}

#endif /* !__QNX__ */
