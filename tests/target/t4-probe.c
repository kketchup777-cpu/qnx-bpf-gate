/* Guest-only instrumentation. The trusted launcher sets the type; the probe
 * independently reads it before open(). It never requests a different type. */
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <secpol/secpol.h>
#include "sg_abi.h"

int main(int argc, char **argv)
{
    if (argc != 4 || (strcmp(argv[3], "allow") && strcmp(argv[3], "deny"))) {
        fprintf(stderr, "usage: t4-probe EXPECTED_TYPE DEVICE allow|deny\n");
        return 2;
    }
    const char *path = argv[2];
    int ctl = strcmp(path, "/dev/can-gate/ctl") == 0;
    if (!ctl && strcmp(path, "/dev/can-gate/in/chassis") &&
                strcmp(path, "/dev/can-gate/in/infotainment")) return 2;
    secpol_file_t *p = secpol_open(NULL, 0);
    const char *type = p ? secpol_get_type_name(p, secpol_type_id()) : NULL;
    if (!type || strcmp(type, argv[1])) {
        fprintf(stderr, "expected type %s; observed %s\n", argv[1], type ? type : "(unknown)");
        return 2;
    }
    gid_t groups[128];
    int n = getgroups(128, groups);
    printf("type=%s euid=%lu egid=%lu supplementary_count=%d ", type,
           (unsigned long)geteuid(), (unsigned long)getegid(), n);
    if (geteuid() != 777 || getegid() != 0 || n != 0) {
        puts("unexpected DAC credentials");
        return 2;
    }
    int deny = strcmp(argv[3], "deny") == 0;
    int fd = open(path, ctl ? O_RDWR : O_WRONLY);
    int err = errno;
    printf("open(%s,%s)=%d", path, ctl ? "O_RDWR" : "O_WRONLY", fd);
    if (fd < 0) {
        printf(" errno=%d (%s)\n", err, strerror(err));
        return (deny && err == EPERM) ? 0 : 1;
    }
    if (deny) {
        puts(" unexpectedly allowed");
        return 1;
    }
    struct stat st;
    if (fstat(fd, &st) < 0) { perror("fstat"); return 2; }
    printf(" mode=%04o owner=%lu:%lu", (unsigned)(st.st_mode & 07777),
           (unsigned long)st.st_uid, (unsigned long)st.st_gid);
    if ((st.st_mode & 07777) != 0660 || st.st_uid != 0 || st.st_gid != 0) {
        puts(" unexpected DAC metadata");
        return 2;
    }
    if (!ctl) {
        sg_can_frame_t frame = {.can_id=0x120, .dlc=8, .seq=1, .data={100,0}};
        ssize_t wr = write(fd, &frame, sizeof(frame));
        printf(" write(steer_0x120,%zu)=%ld", sizeof(frame), (long)wr);
        if (wr != (ssize_t)sizeof(frame)) { puts(" short or failed write"); return 1; }
    }
    puts("");
    return close(fd) == 0 ? 0 : 1;
}
