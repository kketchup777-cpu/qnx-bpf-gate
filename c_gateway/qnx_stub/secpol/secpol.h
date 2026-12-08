/* c_gateway/qnx_stub/secpol/secpol.h — host-only syntax shim.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * HOST-ONLY SHIM for the QNX 8.0 security-policy client library (libsecpol),
 * used by the gate to check can_gate permissions. Never included in a QNX build.
 *
 * Doc: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/secpol_resmgr_attach.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/secpol_get_permission.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/secpol_check_permission.html
 *      https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/secpol_type_id.html
 *
 * Documented behaviour the binding relies on:
 *
 *  - secpol_resmgr_attach() is resmgr_attach() plus policy-derived
 *    permissions/ownership/ACLs, and "if there is no security policy file,
 *    secpol_resmgr_attach() behaves the same as resmgr_attach()". The gate
 *    uses ordinary resmgr_attach() and requires a policy.
 *  - secpol_get_permission() "returns a permission object that
 *    secpol_check_permission() uses", and by default succeeds even with no
 *    policy in use; with a policy in force an unknown class/permission is
 *    always denied. It returns NULL on failure (ENOTSUP/ENOSYS/EINVAL/...).
 *    A NULL permission handle therefore MUST be treated as a refusal, which is
 *    exactly what sg_gate_qnx.c does.
 *  - secpol_check_permission() returns 0 when permitted and -1 with errno
 *    EPERM/EINVAL on failure. The gate treats every non-zero result as denied
 *    and never distinguishes the errno, because the docs say "in most cases,
 *    all errors should be treated identically".
 *  - otype is the object type the permission acts on: sg_gate_t for all nodes.
 */
#ifndef SG_QNX_STUB_SECPOL_SECPOL_H
#define SG_QNX_STUB_SECPOL_SECPOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* Opaque handles. The real headers also keep these opaque. */
typedef struct sg_stub_secpol_file secpol_file_t;
typedef struct sg_stub_secpol_permission secpol_permission_t;

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/secpol_get_permission.html */
enum secpol_get_permission_flags_e {
    SECPOL_PERM_STRICT = 1
};
/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/secpol_get_type_id.html */
#define SECPOL_INVALID_TYPE UINT32_MAX
uint32_t secpol_get_type_id(secpol_file_t *handle, const char *name);

/* Flags for secpol_open(), VERIFIED against the real <secpol/secpol.h>:
 *   secpol_open(const char *path__, uint32_t flags__)
 * SECPOL_USE_AS_DEFAULT sets the process default. */
enum secpol_open_flags_e {
    SECPOL_OPEN_NONE = 0,
    SECPOL_USE_AS_DEFAULT = 1
};

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/secpol_resmgr_attach.html
 * int secpol_resmgr_attach(secpol_file_t *handle, struct _dispatch *dpp,
 *                          struct _resmgr_attr *attr, const char *path,
 *                          enum _file_type file_type, unsigned flags,
 *                          const struct _resmgr_connect_funcs *connect_funcs,
 *                          const struct _resmgr_io_funcs *io_funcs,
 *                          iofunc_attr_t *iofunc_attr, bool *perms_set);
 * Returns a link ID (>0) or -1 with errno set.
 *
 * Declared with the concrete project types below rather than the SDP's
 * `struct _dispatch`/`enum _file_type` spellings, which are the same objects;
 * a QNX build gets the SDP declaration and never sees this file. */
int secpol_resmgr_attach(secpol_file_t *handle, dispatch_t *dpp,
                         resmgr_attr_t *attr, const char *path,
                         unsigned file_type, unsigned flags,
                         const resmgr_connect_funcs_t *connect_funcs,
                         const resmgr_io_funcs_t *io_funcs,
                         iofunc_attr_t *iofunc_attr, bool *perms_set);

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/secpol_get_permission.html
 * secpol_permission_t *secpol_get_permission(secpol_file_t *handle,
 *                                            const char *class,
 *                                            const char *permission,
 *                                            unsigned flags);
 * NULL means "use the default policy file". Returns NULL on failure. */
secpol_permission_t *secpol_get_permission(secpol_file_t *handle,
                                           const char *class,
                                           const char *permission,
                                           unsigned flags);

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/secpol_check_permission.html
 * int secpol_check_permission(const struct _msg_info *info, uint32_t otype,
 *                             const secpol_permission_t *permission);
 * 0 = permitted, -1 = denied (errno). A NULL permission is always a denial. */
int secpol_check_permission(const void *info, uint32_t otype,
                            const secpol_permission_t *permission);

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/secpol_type_id.html
 * uint32_t secpol_type_id(void); */
uint32_t secpol_type_id(void);

/* https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/secpol_open.html
 * secpol_file_t *secpol_open(const char *path, uint32_t flags); — NULL for the default file. */
secpol_file_t *secpol_open(const char *path, uint32_t flags);
void secpol_close(secpol_file_t *handle);

#endif /* SG_QNX_STUB_SECPOL_SECPOL_H */
