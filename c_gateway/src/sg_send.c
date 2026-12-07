/* sg_send.c — inject CAN frames from a JSONL file into an ingress port.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration plan C4 (defect D7).
 *
 * Usage:  sgsend PORT FRAMES.jsonl [--dry-run] [--limit N]
 *
 *   PORT is `chassis` or `infotainment`, which map to
 *   /dev/can-gate/in/chassis and /dev/can-gate/in/infotainment. The *path* the
 *   frames are written to is what gives them their sender identity: the resource
 *   manager stamps the port into the evaluation context, so a policy can tell a
 *   chassis frame from an infotainment frame that carries identical bytes
 *   (integration plan C7).
 *
 *   --dry-run parses and encodes but writes nothing, printing one line per frame
 *   as `<port> <can_id_hex> <dlc> <data_hex>`. That mode is what the host parity
 *   test uses to prove this tool and `sgate sim` interpret a frame line
 *   identically.
 *
 * Frames go out in batches of SG_SEND_BATCH to amortise the write syscall; each
 * element is one packed sg_can_frame_t, which is the format io_write() expects.
 *
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/w/write.html
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "sg_abi.h"

/* One interpretation of a frame line for the whole product: this is defined in
 * sg_main.c (the host CLI) and shared with the POSIX driver. Declaring it here
 * rather than reimplementing the parser is the point of the plan's acceptance
 * criterion -- if the encoders ever diverged, the host parity test would fail. */
int sg_parse_frame_line(const char *line, size_t len, sg_can_frame_t *out);

#define SG_IN_ROOT "/dev/can-gate/in/"
#define SG_SEND_BATCH 16u
#define SG_LINE_MAX 1024u

#define SG_EXIT_OK 0
#define SG_EXIT_FAIL 1
#define SG_EXIT_USAGE 2

static void usage(void)
{
    (void)fprintf(stderr,
                  "usage: sgsend PORT FRAMES.jsonl [--dry-run] [--limit N]\n"
                  "\n"
                  "  PORT        chassis | infotainment\n"
                  "  --dry-run   parse and encode only; print what would be sent\n"
                  "  --limit N   stop after N frames\n"
                  "\n"
                  "The port is the sender identity a policy sees through the\n"
                  "ingress() helper: identical bytes from a different port can and\n"
                  "should be judged differently.\n");
}

static const char *port_node(const char *port)
{
    if (strcmp(port, "chassis") == 0)
    {
        return SG_IN_ROOT "chassis";
    }
    if (strcmp(port, "infotainment") == 0)
    {
        return SG_IN_ROOT "infotainment";
    }
    return NULL;
}

int main(int argc, char **argv)
{
    const char  *port;
    const char  *node;
    const char  *frames_path = NULL;
    int          dry_run = 0;
    long         limit = -1;
    FILE        *f;
    int          fd = -1;
    sg_can_frame_t batch[SG_SEND_BATCH];
    unsigned     in_batch = 0u;
    unsigned long sent = 0ul;
    unsigned long bad = 0ul;
    char         line[SG_LINE_MAX];
    int          i;

    if (argc < 3)
    {
        usage();
        return SG_EXIT_USAGE;
    }
    port = argv[1];
    frames_path = argv[2];

    for (i = 3; i < argc; i++)
    {
        if (strcmp(argv[i], "--dry-run") == 0)
        {
            dry_run = 1;
        }
        else if (strcmp(argv[i], "--limit") == 0)
        {
            char *end = NULL;

            if (i + 1 >= argc)
            {
                usage();
                return SG_EXIT_USAGE;
            }
            errno = 0;
            limit = strtol(argv[++i], &end, 10);
            if (errno != 0 || end == argv[i] || *end != '\0' || limit < 0)
            {
                (void)fprintf(stderr, "sgsend: --limit needs a non-negative integer\n");
                return SG_EXIT_USAGE;
            }
        }
        else
        {
            (void)fprintf(stderr, "sgsend: unknown option %s\n", argv[i]);
            return SG_EXIT_USAGE;
        }
    }

    node = port_node(port);
    if (node == NULL)
    {
        (void)fprintf(stderr,
                      "sgsend: PORT must be chassis or infotainment (got %s)\n",
                      port);
        return SG_EXIT_USAGE;
    }

    f = fopen(frames_path, "r");
    if (f == NULL)
    {
        (void)fprintf(stderr, "sgsend: cannot open %s: %s\n", frames_path,
                      strerror(errno));
        return SG_EXIT_FAIL;
    }

    if (!dry_run)
    {
        fd = open(node, O_WRONLY);
        if (fd == -1)
        {
            (void)fprintf(stderr,
                          "sgsend: cannot open %s: %s\n"
                          "  is can-gate running, and does your secpol type have\n"
                          "  send_chassis/send_infotain on class can_gate?\n",
                          node, strerror(errno));
            (void)fclose(f);
            return SG_EXIT_FAIL;
        }
    }

    while (fgets(line, (int)sizeof line, f) != NULL)
    {
        size_t          len = strlen(line);
        sg_can_frame_t  frame;

        while (len > 0u && (line[len - 1u] == '\n' || line[len - 1u] == '\r'))
        {
            line[--len] = '\0';
        }
        if (len == 0u)
        {
            continue;
        }
        if (limit >= 0 && (long)sent >= limit)
        {
            break;
        }

        (void)memset(&frame, 0, sizeof frame);
        if (sg_parse_frame_line(line, len, &frame) != 0)
        {
            /* A malformed line is counted, never sent: the tool must not invent
             * a frame the gateway did not ask for. */
            bad++;
            continue;
        }

        if (dry_run)
        {
            (void)printf("%s %03x %u ", port, (unsigned)frame.can_id,
                         (unsigned)frame.dlc);
            {
                unsigned k;

                for (k = 0u; k < (unsigned)frame.dlc; k++)
                {
                    (void)printf("%02x", (unsigned)frame.data[k]);
                }
            }
            (void)printf("\n");
            sent++;
            continue;
        }

        batch[in_batch++] = frame;
        if (in_batch == SG_SEND_BATCH)
        {
            ssize_t wrote = write(fd, batch,
                                  (size_t)in_batch * sizeof(sg_can_frame_t));

            if (wrote != (ssize_t)((size_t)in_batch * sizeof(sg_can_frame_t)))
            {
                (void)fprintf(stderr, "sgsend: short write: %s\n",
                              strerror(errno));
                (void)close(fd);
                (void)fclose(f);
                return SG_EXIT_FAIL;
            }
            sent += in_batch;
            in_batch = 0u;
        }
    }

    if (!dry_run && in_batch > 0u)
    {
        ssize_t wrote = write(fd, batch,
                              (size_t)in_batch * sizeof(sg_can_frame_t));

        if (wrote != (ssize_t)((size_t)in_batch * sizeof(sg_can_frame_t)))
        {
            (void)fprintf(stderr, "sgsend: short write: %s\n", strerror(errno));
            (void)close(fd);
            (void)fclose(f);
            return SG_EXIT_FAIL;
        }
        sent += in_batch;
    }

    if (fd != -1)
    {
        (void)close(fd);
    }
    (void)fclose(f);

    (void)printf("%s: port=%s frames=%lu malformed=%lu\n",
                 dry_run ? "DRYRUN" : "SENT", port, sent, bad);

    /* A malformed line is *counted and skipped*, which is a successful run: the
     * gateway -- not this tool -- is the thing that decides frames, and refusing
     * the whole file because one line was bad would hide the good frames from
     * the very telemetry the demo is meant to produce. The count is reported so
     * a caller can still notice. Exit 1 is reserved for I/O failure. */
    return SG_EXIT_OK;
}
