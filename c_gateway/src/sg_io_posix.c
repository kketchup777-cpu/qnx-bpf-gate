/* sg_io_posix.c — the small POSIX I/O helper that BOTH drivers need.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * sg_read_pubkey_hex() lived in sg_gate_posix.c, which the QNX build excludes,
 * so the QNX driver linked against a symbol that did not exist. T1 caught it as
 * "undefined reference to sg_read_pubkey_hex".
 *
 * QNX is POSIX, so the implementation is identical on both platforms; only the
 * file it lived in was wrong. Nothing QNX-specific here.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

#include "sg_sys.h"

/* A 32-byte key is 64 hex characters; allow surrounding whitespace only. */
#define SG_PUBKEY_TEXT_MAX 512u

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
