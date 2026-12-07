/* cg-send.c - write steering-torque frames (ID 0x120): cg-send PATH TORQUE_CNM [COUNT] */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "cangate.h"

int main(int argc, char **argv)
{
    struct cg_frame f[CG_MAX_FRAMES_PER_WRITE];
    if (argc < 3) {
        fprintf(stderr, "usage: cg-send PATH TORQUE_CNM [COUNT]\n");
        return 2;
    }
    int fd = open(argv[1], O_WRONLY);
    if (fd == -1) { perror(argv[1]); return 1; }
    int16_t torque = (int16_t)strtol(argv[2], NULL, 0);
    int count = argc > 3 ? atoi(argv[3]) : 1;

    for (int sent = 0; sent < count;) {
        int n = count - sent;
        if (n > (int)CG_MAX_FRAMES_PER_WRITE) n = CG_MAX_FRAMES_PER_WRITE;
        memset(f, 0, sizeof f);
        for (int i = 0; i < n; i++) {
            f[i].can_id  = 0x120;                       /* DemoEV.SteerTorqueReq */
            f[i].dlc     = 2;
            f[i].seq     = (uint16_t)(sent + i);
            f[i].data[0] = (uint8_t)((uint16_t)torque & 0xff);
            f[i].data[1] = (uint8_t)((uint16_t)torque >> 8);
        }
        if (write(fd, f, n * sizeof f[0]) != (ssize_t)(n * sizeof f[0])) { perror("write"); return 1; }
        sent += n;
    }
    printf("sent %d frame(s), torque %d cNm, to %s\n", count, torque, argv[1]);
    close(fd);
    return 0;
}
