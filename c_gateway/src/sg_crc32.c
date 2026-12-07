/* sg_crc32.c — reflected CRC-32 (IEEE 802.3 / zlib) plus the small byte-level
 * helpers declared in sg_crypto.h. SPDX-License-Identifier: Apache-2.0
 *
 * CRC-32 here is a framing/transport damage detector, never a security
 * primitive: a single-bit flip in the policy blob changes it, but an attacker
 * who controls the bytes can recompute it. Authorisation lives in Ed25519
 * (sg_ed25519.c) — see docs/ARCHITECTURE.md.
 *
 * No allocation, no globals, no libc beyond <string.h>.
 */
#include "sg_crypto.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* CRC-32                                                                    */
/* ------------------------------------------------------------------------- */

/* Reflected polynomial 0xEDB88320 = reverse(0x04C11DB7). Table is const, so it
 * lives in .rodata: the module stays free of mutable global state. Generated
 * from the polynomial itself, verified by CRC32("123456789") == 0xcbf43926. */
static const uint32_t sg_crc32_tab[256] = {
    0x00000000u, 0x77073096u, 0xee0e612cu, 0x990951bau,
    0x076dc419u, 0x706af48fu, 0xe963a535u, 0x9e6495a3u,
    0x0edb8832u, 0x79dcb8a4u, 0xe0d5e91eu, 0x97d2d988u,
    0x09b64c2bu, 0x7eb17cbdu, 0xe7b82d07u, 0x90bf1d91u,
    0x1db71064u, 0x6ab020f2u, 0xf3b97148u, 0x84be41deu,
    0x1adad47du, 0x6ddde4ebu, 0xf4d4b551u, 0x83d385c7u,
    0x136c9856u, 0x646ba8c0u, 0xfd62f97au, 0x8a65c9ecu,
    0x14015c4fu, 0x63066cd9u, 0xfa0f3d63u, 0x8d080df5u,
    0x3b6e20c8u, 0x4c69105eu, 0xd56041e4u, 0xa2677172u,
    0x3c03e4d1u, 0x4b04d447u, 0xd20d85fdu, 0xa50ab56bu,
    0x35b5a8fau, 0x42b2986cu, 0xdbbbc9d6u, 0xacbcf940u,
    0x32d86ce3u, 0x45df5c75u, 0xdcd60dcfu, 0xabd13d59u,
    0x26d930acu, 0x51de003au, 0xc8d75180u, 0xbfd06116u,
    0x21b4f4b5u, 0x56b3c423u, 0xcfba9599u, 0xb8bda50fu,
    0x2802b89eu, 0x5f058808u, 0xc60cd9b2u, 0xb10be924u,
    0x2f6f7c87u, 0x58684c11u, 0xc1611dabu, 0xb6662d3du,
    0x76dc4190u, 0x01db7106u, 0x98d220bcu, 0xefd5102au,
    0x71b18589u, 0x06b6b51fu, 0x9fbfe4a5u, 0xe8b8d433u,
    0x7807c9a2u, 0x0f00f934u, 0x9609a88eu, 0xe10e9818u,
    0x7f6a0dbbu, 0x086d3d2du, 0x91646c97u, 0xe6635c01u,
    0x6b6b51f4u, 0x1c6c6162u, 0x856530d8u, 0xf262004eu,
    0x6c0695edu, 0x1b01a57bu, 0x8208f4c1u, 0xf50fc457u,
    0x65b0d9c6u, 0x12b7e950u, 0x8bbeb8eau, 0xfcb9887cu,
    0x62dd1ddfu, 0x15da2d49u, 0x8cd37cf3u, 0xfbd44c65u,
    0x4db26158u, 0x3ab551ceu, 0xa3bc0074u, 0xd4bb30e2u,
    0x4adfa541u, 0x3dd895d7u, 0xa4d1c46du, 0xd3d6f4fbu,
    0x4369e96au, 0x346ed9fcu, 0xad678846u, 0xda60b8d0u,
    0x44042d73u, 0x33031de5u, 0xaa0a4c5fu, 0xdd0d7cc9u,
    0x5005713cu, 0x270241aau, 0xbe0b1010u, 0xc90c2086u,
    0x5768b525u, 0x206f85b3u, 0xb966d409u, 0xce61e49fu,
    0x5edef90eu, 0x29d9c998u, 0xb0d09822u, 0xc7d7a8b4u,
    0x59b33d17u, 0x2eb40d81u, 0xb7bd5c3bu, 0xc0ba6cadu,
    0xedb88320u, 0x9abfb3b6u, 0x03b6e20cu, 0x74b1d29au,
    0xead54739u, 0x9dd277afu, 0x04db2615u, 0x73dc1683u,
    0xe3630b12u, 0x94643b84u, 0x0d6d6a3eu, 0x7a6a5aa8u,
    0xe40ecf0bu, 0x9309ff9du, 0x0a00ae27u, 0x7d079eb1u,
    0xf00f9344u, 0x8708a3d2u, 0x1e01f268u, 0x6906c2feu,
    0xf762575du, 0x806567cbu, 0x196c3671u, 0x6e6b06e7u,
    0xfed41b76u, 0x89d32be0u, 0x10da7a5au, 0x67dd4accu,
    0xf9b9df6fu, 0x8ebeeff9u, 0x17b7be43u, 0x60b08ed5u,
    0xd6d6a3e8u, 0xa1d1937eu, 0x38d8c2c4u, 0x4fdff252u,
    0xd1bb67f1u, 0xa6bc5767u, 0x3fb506ddu, 0x48b2364bu,
    0xd80d2bdau, 0xaf0a1b4cu, 0x36034af6u, 0x41047a60u,
    0xdf60efc3u, 0xa867df55u, 0x316e8eefu, 0x4669be79u,
    0xcb61b38cu, 0xbc66831au, 0x256fd2a0u, 0x5268e236u,
    0xcc0c7795u, 0xbb0b4703u, 0x220216b9u, 0x5505262fu,
    0xc5ba3bbeu, 0xb2bd0b28u, 0x2bb45a92u, 0x5cb36a04u,
    0xc2d7ffa7u, 0xb5d0cf31u, 0x2cd99e8bu, 0x5bdeae1du,
    0x9b64c2b0u, 0xec63f226u, 0x756aa39cu, 0x026d930au,
    0x9c0906a9u, 0xeb0e363fu, 0x72076785u, 0x05005713u,
    0x95bf4a82u, 0xe2b87a14u, 0x7bb12baeu, 0x0cb61b38u,
    0x92d28e9bu, 0xe5d5be0du, 0x7cdcefb7u, 0x0bdbdf21u,
    0x86d3d2d4u, 0xf1d4e242u, 0x68ddb3f8u, 0x1fda836eu,
    0x81be16cdu, 0xf6b9265bu, 0x6fb077e1u, 0x18b74777u,
    0x88085ae6u, 0xff0f6a70u, 0x66063bcau, 0x11010b5cu,
    0x8f659effu, 0xf862ae69u, 0x616bffd3u, 0x166ccf45u,
    0xa00ae278u, 0xd70dd2eeu, 0x4e048354u, 0x3903b3c2u,
    0xa7672661u, 0xd06016f7u, 0x4969474du, 0x3e6e77dbu,
    0xaed16a4au, 0xd9d65adcu, 0x40df0b66u, 0x37d83bf0u,
    0xa9bcae53u, 0xdebb9ec5u, 0x47b2cf7fu, 0x30b5ffe9u,
    0xbdbdf21cu, 0xcabac28au, 0x53b39330u, 0x24b4a3a6u,
    0xbad03605u, 0xcdd70693u, 0x54de5729u, 0x23d967bfu,
    0xb3667a2eu, 0xc4614ab8u, 0x5d681b02u, 0x2a6f2b94u,
    0xb40bbe37u, 0xc30c8ea1u, 0x5a05df1bu, 0x2d02ef8du
};

/* Folds one buffer into a running (!0-init) CRC state. Kept private so the
 * span variant can chain two buffers without allocating a concatenation. */
static uint32_t sg_crc32_fold(uint32_t state, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    size_t i;

    if (p == NULL) {
        return state;
    }
    for (i = 0u; i < len; i++) {
        uint32_t idx = (state ^ (uint32_t)p[i]) & 0xffu;
        state = (state >> 8) ^ sg_crc32_tab[idx];
    }
    return state;
}

uint32_t sg_crc32(const void *data, size_t len)
{
    uint32_t state = sg_crc32_fold(0xffffffffu, data, len);
    return state ^ 0xffffffffu;
}

/* CRC-32 of the concatenation a[0..alen) || b[0..blen), with a single init and
 * a single final xor, i.e. byte-identical to sg_crc32() over the joined bytes.
 * Used by the loader to fold "blob[0..len-4)" out of the file buffer and the
 * trailer prefix without copying either. */
uint32_t sg_crc32_span(const void *a, size_t alen, const void *b, size_t blen)
{
    uint32_t state = 0xffffffffu;
    state = sg_crc32_fold(state, a, alen);
    state = sg_crc32_fold(state, b, blen);
    return state ^ 0xffffffffu;
}

/* ------------------------------------------------------------------------- */
/* Constant-time helpers                                                      */
/* ------------------------------------------------------------------------- */

/* Compares two 32-byte digests without leaking *where* they differ: the
 * accumulator is only ever ORed, so the branch is taken on the whole value.
 * Returns 1 on equality, 0 otherwise — never a non-boolean. */
int sg_ct_eq32(const uint8_t a[32], const uint8_t b[32])
{
    uint8_t diff = 0u;
    size_t i;

    if ((a == NULL) || (b == NULL)) {
        return 0;
    }
    for (i = 0u; i < 32u; i++) {
        diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    }
    /* diff == 0  ->  (diff - 1) wraps to 0xff -> 1 after the shift */
    return (int)((uint32_t)(diff - 1u) >> 31);
}

/* ------------------------------------------------------------------------- */
/* Hex helpers                                                                */
/* ------------------------------------------------------------------------- */

void sg_hex_encode(const uint8_t *in, size_t n, char *out)
{
    static const char lower[16] = {
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'
    };
    size_t i;

    if ((in == NULL) || (out == NULL)) {
        return;
    }
    for (i = 0u; i < n; i++) {
        out[2u * i] = lower[(in[i] >> 4) & 0x0fu];
        out[(2u * i) + 1u] = lower[in[i] & 0x0fu];
    }
    out[2u * n] = '\0';
}

/* Nibble value or -1. Accepts both cases so a hand-edited key file with
 * uppercase hex still loads; output is always lowercase. */
static int sg_hex_nibble(char c)
{
    if ((c >= '0') && (c <= '9')) {
        return (int)(c - '0');
    }
    if ((c >= 'a') && (c <= 'f')) {
        return (int)(c - 'a') + 10;
    }
    if ((c >= 'A') && (c <= 'F')) {
        return (int)(c - 'A') + 10;
    }
    return -1;
}

/* Decodes hex into out[0..cap). Returns the number of bytes written, or
 * (size_t)-1 when the input is malformed (odd length, stray character by way of
 * a non-NUL-free length, or it does not fit in cap). Never writes past cap. */
size_t sg_hex_decode(const char *in, uint8_t *out, size_t cap)
{
    size_t n = 0u;
    size_t i = 0u;

    if (in == NULL) {
        return (size_t)-1;
    }
    while (in[2u * i] != '\0') {
        int hi;
        int lo;

        if (n >= cap) {
            return (size_t)-1;
        }
        if (in[(2u * i) + 1u] == '\0') {
            return (size_t)-1; /* odd number of digits */
        }
        hi = sg_hex_nibble(in[2u * i]);
        lo = sg_hex_nibble(in[(2u * i) + 1u]);
        if ((hi < 0) || (lo < 0)) {
            return (size_t)-1;
        }
        if (out != NULL) {
            out[n] = (uint8_t)(((uint32_t)hi << 4) | (uint32_t)lo);
        }
        n++;
        i++;
    }
    return n;
}
