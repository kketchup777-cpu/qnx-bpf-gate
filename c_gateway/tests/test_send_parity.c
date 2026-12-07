/* test_send_parity.c — sgsend must encode frames exactly as sgate sim does.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration plan C4 acceptance: "on host `sgsend --dry-run` encodes fixtures/
 * frames byte-identically to `sgate sim`'s parser (new C unit test)".
 *
 * Why this test exists rather than a comment saying the two agree: the target
 * sends frames through sgsend and the host demo sends the same file through
 * sgate sim. If the two parsers ever drifted, every host measurement would stop
 * describing what the target actually does, and nothing else in the suite would
 * notice -- both sides would still be self-consistent.
 *
 * Strategy: call the shared parser (sg_parse_frame_line) directly for the
 * reference result, then run the real `sgsend --dry-run` binary over the same
 * file and compare its printed encoding field by field. The binary is the
 * artifact, so this catches a divergence in sgsend itself, not just in the
 * parser function it happens to call.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sg_abi.h"
#include "sg_test.h"

/* The one shared parser, from sg_main.c. */
int sg_parse_frame_line(const char *line, size_t len, sg_can_frame_t *out);

/* A deterministic corpus that deliberately mixes the shapes the attack
 * generator emits: benign steering/throttle, an over-limit spoof, a telemetry
 * frame, an unknown id, and three malformed lines that must be refused. */
static const char *const CORPUS[] = {
    "{\"cid\":288,\"dlc\":8,\"flags\":0,\"seq\":0,\"data\":\"0807000000000000\"}",
    "{\"cid\":288,\"dlc\":8,\"flags\":0,\"seq\":1,\"data\":\"7017000000000000\"}",
    "{\"cid\":304,\"dlc\":8,\"flags\":0,\"seq\":2,\"data\":\"05cff10960119407\"}",
    "{\"cid\":416,\"dlc\":8,\"flags\":0,\"seq\":3,\"data\":\"0000000000000000\"}",
    "{\"cid\":2047,\"dlc\":8,\"flags\":0,\"seq\":4,\"data\":\"deadbeefdeadbeef\"}",
    "{\"cid\":1,\"dlc\":2,\"flags\":0,\"seq\":5,\"data\":\"0102\"}",
    /* malformed: dlc past CAN 2.0B */
    "{\"cid\":288,\"dlc\":9,\"flags\":0,\"seq\":6,\"data\":\"000000000000000000\"}",
    /* malformed: id above the 29-bit mask */
    "{\"cid\":536870912,\"dlc\":8,\"flags\":0,\"seq\":7,\"data\":\"0000000000000000\"}",
    /* malformed: data shorter than dlc */
    "{\"cid\":288,\"dlc\":8,\"flags\":0,\"seq\":8,\"data\":\"0011\"}",
    /* malformed: not JSON */
    "not json at all",
};

#define CORPUS_N (sizeof CORPUS / sizeof CORPUS[0])

static void write_corpus(const char *path)
{
    FILE *f = fopen(path, "w");
    size_t i;

    CHECK_MSG(f != NULL, "cannot create the fixture frame file");
    if (f == NULL)
    {
        return;
    }
    for (i = 0; i < CORPUS_N; i++)
    {
        (void)fprintf(f, "%s\n", CORPUS[i]);
    }
    (void)fclose(f);
}

/* Run `sgsend --dry-run` and capture its stdout. Returns 1 on success. */
static int run_sgsend(const char *binary, const char *frames, const char *out)
{
    char cmd[1024];
    int  rc;

    (void)snprintf(cmd, sizeof cmd, "%s chassis %s --dry-run > %s 2>&1",
                   binary, frames, out);
    rc = system(cmd);
    return rc == 0 ? 1 : 0;
}

int main(int argc, char **argv)
{
    const char *sgsend_bin = (argc > 1) ? argv[1] : "build/sgsend";
    const char *fixtures = (argc > 2) ? argv[2] : "build/parity";
    char        frames[512];
    char        out[512];
    FILE       *f;
    char        line[1024];
    size_t      i;
    unsigned    compared = 0u;
    unsigned    refused = 0u;

    (void)snprintf(frames, sizeof frames, "%s/corpus.jsonl", fixtures);
    (void)snprintf(out, sizeof out, "%s/sgsend.out", fixtures);

    write_corpus(frames);

    CHECK_MSG(run_sgsend(sgsend_bin, frames, out),
              "sgsend --dry-run must exit 0 on a well-formed corpus");

    f = fopen(out, "r");
    CHECK_MSG(f != NULL, "sgsend produced no output file");
    if (f == NULL)
    {
        return sg_t_finish("send-parity");
    }

    /* sgsend prints one line per ACCEPTED frame: "<port> <id_hex> <dlc> <hex>".
     * Malformed input lines are counted in its summary and never printed, which
     * is the behaviour being verified: the tool must not invent a frame. */
    for (i = 0; i < CORPUS_N; i++)
    {
        sg_can_frame_t reference;
        char           want[128];
        int            parsed;

        (void)memset(&reference, 0, sizeof reference);
        parsed = sg_parse_frame_line(CORPUS[i], strlen(CORPUS[i]), &reference);

        if (parsed != 0)
        {
            /* Must not appear in sgsend's output at all. */
            refused++;
            continue;
        }

        {
            unsigned k = 0u;
            int      n;

            n = snprintf(want, sizeof want, "chassis %03x %u ",
                         (unsigned)reference.can_id, (unsigned)reference.dlc);
            for (k = 0u; k < (unsigned)reference.dlc; k++)
            {
                n += snprintf(want + n, sizeof want - (size_t)n, "%02x",
                              (unsigned)reference.data[k]);
            }
        }

        if (fgets(line, (int)sizeof line, f) == NULL)
        {
            CHECK_MSG(0, "sgsend printed fewer frames than the reference parser accepted");
            break;
        }
        line[strcspn(line, "\r\n")] = '\0';
        CHECK_STR(line, want);
        compared++;
    }
    (void)fclose(f);

    /* Positive controls: the corpus really did contain both outcomes, so a
     * "compared == 0" pass cannot masquerade as success. */
    CHECK_MSG(compared >= 5u, "expected at least 5 encodable frames in the corpus");
    CHECK_MSG(refused >= 3u, "expected at least 3 malformed frames to be refused");

    /* The summary line reports the same split. */
    {
        FILE *sum = fopen(out, "r");
        char  last[256] = {0};
        char  cur[256];

        if (sum != NULL)
        {
            while (fgets(cur, (int)sizeof cur, sum) != NULL)
            {
                (void)snprintf(last, sizeof last, "%s", cur);
            }
            (void)fclose(sum);
        }
        CHECK_MSG(strstr(last, "malformed=") != NULL,
                  "sgsend must report a malformed count");
        CHECK_MSG(strstr(last, "DRYRUN") != NULL,
                  "dry run must label itself DRYRUN, not SENT");
    }

    printf("  compared=%u refused=%u\n", compared, refused);
    return sg_t_finish("send-parity");
}
