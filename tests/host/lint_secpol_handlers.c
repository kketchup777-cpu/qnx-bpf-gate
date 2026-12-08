/* Exercise the production request handlers without a QNX kernel. The stand-ins
 * below model message identity and OCB access, not target confinement. */
#include <assert.h>
#include "../../c_gateway/src/sg_gate_qnx.c"

enum { CHASSIS = 1, HEAD = 2, OBSERVE = 4, LOAD = 8, LATCH = 16, CLEAR = 32,
       GATE_TYPE = 97, DEFAULT_OPEN_REPLY = -17 };
struct sg_stub_secpol_permission { int bit; };
static secpol_permission_t permissions[] = {{CHASSIS}, {HEAD}, {OBSERVE}, {LOAD}, {LATCH}, {CLEAR}};
static unsigned opens, payload_reads;
static int default_open_result = DEFAULT_OPEN_REPLY;
static uint64_t argument;
static iov_t reply;
static resmgr_context_t sender;

int secpol_check_permission(const void *info, uint32_t type, const secpol_permission_t *p)
{
    assert(info == &sender.info && type == GATE_TYPE && p != NULL);
    return (sender.info & p->bit) ? 0 : -1;
}

int iofunc_open_default(resmgr_context_t *c, io_open_t *m, iofunc_attr_t *a, void *extra)
{
    (void)c; (void)m; (void)a; (void)extra;
    ++opens;
    return default_open_result;
}

int iofunc_write_verify(resmgr_context_t *c, io_write_t *m, iofunc_ocb_t *o, int *nonblock)
{
    (void)c; (void)m; (void)nonblock;
    return (o->ioflag & _IO_FLAG_WR) ? EOK : EBADF;
}

int iofunc_devctl_default(resmgr_context_t *c, io_devctl_t *m, RESMGR_OCB_T *o)
{
    (void)c; (void)m; (void)o;
    return _RESMGR_DEFAULT;
}

int resmgr_msgread(resmgr_context_t *c, void *dst, size_t len, size_t off)
{
    (void)c; (void)off;
    ++payload_reads;
    if (len == sizeof(argument)) memcpy(dst, &argument, len);
    else memset(dst, 0, len);
    return (int)len;
}

static void check_open(iofunc_attr_t *attr, unsigned access, int grants, int authorized)
{
    io_open_t request = {0};
    unsigned before = opens;
    request.connect.mode = 0; /* existing device; not the requested access */
    request.connect.ioflag = access;
    sender.info = grants;
    int rc = sg_qnx_connect_open(&sender, &request, attr, NULL);
    if (authorized) {
        assert(rc == default_open_result && opens == before + 1);
    } else {
        assert((rc == EPERM || rc == EACCES) && opens == before);
    }
}

static int command(iofunc_ocb_t *o, uint32_t cmd, int grants, unsigned nbytes)
{
    struct { io_devctl_t header; unsigned char data[256]; } request = {0};
    request.header.i.dcmd = cmd;
    request.header.i.nbytes = nbytes;
    sender.info = grants;
    return sg_qnx_io_devctl(&sender, &request.header, o);
}

int main(void)
{
    iofunc_attr_t unknown = {0};
    iofunc_ocb_t chassis = {.attr = &sg_attr_in[0], .ioflag = _IO_FLAG_WR};
    iofunc_ocb_t head = {.attr = &sg_attr_in[1], .ioflag = _IO_FLAG_WR};
    iofunc_ocb_t ctl = {.attr = &sg_attr, .ioflag = _IO_FLAG_RD | _IO_FLAG_WR};
    io_write_t write_msg = {0};
    unsigned rw = _IO_FLAG_RD | _IO_FLAG_WR;
    sender.iov = &reply;
    sg_gate = &sg_gate_storage;
    sg_gate_init(sg_gate);
    sg_gate_type = GATE_TYPE;
    sg_perm_send_chassis = &permissions[0]; sg_perm_send_infotainment = &permissions[1];
    sg_perm_observe = &permissions[2]; sg_perm_load = &permissions[3];
    sg_perm_latch = &permissions[4]; sg_perm_clear = &permissions[5];

    check_open(chassis.attr, _IO_FLAG_WR, CHASSIS, 1);
    check_open(head.attr, _IO_FLAG_WR, HEAD, 1);
    check_open(chassis.attr, _IO_FLAG_WR, HEAD, 0);
    check_open(head.attr, _IO_FLAG_WR, CHASSIS, 0);
    check_open(chassis.attr, rw, CHASSIS, 0);
    check_open(head.attr, _IO_FLAG_RD, OBSERVE, 0);
    check_open(ctl.attr, rw, OBSERVE, 1);
    check_open(ctl.attr, _IO_FLAG_RD, OBSERVE, 1);
    check_open(ctl.attr, rw, HEAD, 0);
    check_open(ctl.attr, _IO_FLAG_WR, HEAD, 0);
    check_open(ctl.attr, 0, OBSERVE, 0);
    check_open(&unknown, _IO_FLAG_WR, HEAD, 0);
    check_open(NULL, _IO_FLAG_WR, HEAD, 0);
    default_open_result = EACCES; /* DAC still decides */
    check_open(head.attr, _IO_FLAG_WR, HEAD, 1);
    sg_perm_send_infotainment = NULL;
    check_open(head.attr, _IO_FLAG_WR, HEAD, 0);
    sg_perm_send_infotainment = &permissions[1];
    sg_gate_type = 0;
    check_open(chassis.attr, _IO_FLAG_WR, CHASSIS, 0);
    sg_gate_type = SECPOL_INVALID_TYPE;
    check_open(chassis.attr, _IO_FLAG_WR, CHASSIS, 0);
    sg_gate_type = GATE_TYPE;

    /* Denials must precede payload inspection and malformed-frame accounting. */
    sg_gate_t before = *sg_gate;
    sender.info = HEAD;
    assert(sg_qnx_io_write(&sender, &write_msg, &chassis) == EPERM);
    sender.info = CHASSIS;
    assert(sg_qnx_io_write(&sender, &write_msg, &head) == EPERM);
    assert(sg_qnx_io_write(&sender, &write_msg, &ctl) == EACCES);
    chassis.ioflag = _IO_FLAG_RD;
    assert(sg_qnx_io_write(&sender, &write_msg, &chassis) == EBADF);
    assert(memcmp(sg_gate, &before, sizeof before) == 0 && payload_reads == 0);
    chassis.ioflag = _IO_FLAG_WR;
    write_msg.i.nbytes = sizeof(sg_can_frame_t);
    assert(sg_qnx_io_write(&sender, &write_msg, &chassis) == EOK);
    assert(payload_reads == 1 && sender.status == (int)sizeof(sg_can_frame_t));
    sender.info = HEAD;
    assert(sg_qnx_io_write(&sender, &write_msg, &head) == EOK && payload_reads == 2);

    before = *sg_gate;
    static const uint32_t commands[] = {(uint32_t)SG_QNX_DCMD_POLICY_LOAD, SG_QNX_DCMD_POLICY_INFO,
        (uint32_t)SG_QNX_DCMD_PANIC_LATCH, (uint32_t)SG_QNX_DCMD_LATCH_CLEAR, SG_QNX_DCMD_STATS};
    for (size_t i = 0; i < sizeof(commands)/sizeof(commands[0]); ++i) {
        assert(command(&head, commands[i], OBSERVE|LOAD|LATCH|CLEAR, 8) == ENOTTY);
        assert(command(&ctl, commands[i], HEAD, 8) == EPERM);
    }
    assert(command(&ctl, commands[0], OBSERVE|LATCH|CLEAR, 8) == EPERM);
    assert(command(&ctl, commands[2], OBSERVE|LOAD|CLEAR, 8) == EPERM);
    assert(command(&ctl, commands[3], OBSERVE|LOAD|LATCH, 8) == EPERM);
    ctl.ioflag = _IO_FLAG_RD;
    assert(command(&ctl, commands[0], OBSERVE|LOAD, 8) == EBADF);
    assert(command(&ctl, commands[2], OBSERVE|LATCH, 8) == EBADF);
    assert(command(&ctl, commands[3], OBSERVE|CLEAR, 8) == EBADF);
    assert(command(&ctl, SG_QNX_DCMD_POLICY_INFO, OBSERVE, 0) == _RESMGR_NPARTS(1));
    assert(command(&ctl, SG_QNX_DCMD_STATS, OBSERVE, 0) == _RESMGR_NPARTS(1));
    assert(memcmp(sg_gate, &before, sizeof before) == 0 && payload_reads == 2);
    ctl.ioflag = _IO_FLAG_RD | _IO_FLAG_WR;
    assert(command(&ctl, commands[2], OBSERVE|LATCH, 8) == _RESMGR_NPARTS(1) && sg_gate->latched);
    argument = SG_LATCH_CLEAR_TOKEN;
    assert(command(&ctl, commands[3], OBSERVE|CLEAR, 8) == _RESMGR_NPARTS(1) && !sg_gate->latched);
    puts("ok QNX handler authorization: pre-open checks, DAC results, per-sender writes and control operations");
    return 0;
}
