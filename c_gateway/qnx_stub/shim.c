/* qnx_stub/shim.c — host-only runtime decoders for QNX devctl commands.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * HOST-ONLY. This file is compiled only by `make -f Makefile.qnx
 * check-qnx-static`; it is never part of a QNX build and never linked into
 * anything that ships.
 *
 * The functions mirror the SDP macros. Compile-time assertions in sg_devctl.h
 * use the constant-expression macros in qnx_stub/devctl.h, not these functions.
 *
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/get_device_command.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/get_device_direction.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/get_device_size.html
 */
#include "devctl.h"

/* The top two bits hold direction; the low 16 hold class and command. */
uint32_t get_device_direction(uint32_t dcmd)
{
    return dcmd & DEVDIR_TOFROM;
}

uint32_t get_device_command(uint32_t dcmd)
{
    return dcmd & DEVDIR_CMD_MASK;
}

/* The class byte sits between the command byte and the size field. */
uint32_t get_device_type(uint32_t dcmd)
{
    return (dcmd >> 8) & 0xFFu;
}

size_t get_device_size(uint32_t dcmd)
{
    return (size_t)((dcmd & ~DEVDIR_TOFROM) >> 16);
}

uint32_t get_device_combine(uint32_t dcmd, int dir)
{
    return (dcmd & ~DEVDIR_TOFROM) | ((uint32_t)dir & DEVDIR_TOFROM);
}
