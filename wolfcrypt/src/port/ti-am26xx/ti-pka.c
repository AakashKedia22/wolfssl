/* port/ti-am26xx/ti-pka.c
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfSSL.
 *
 * wolfSSL is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfSSL is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */


#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/types.h>
#include "ti-am26xx.h"

#if defined(WOLFSSL_TI_PKA)

#ifdef __cplusplus
    extern "C" {
#endif

#include <stdint.h>

#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/wolfmath.h>
#include <wolfssl/wolfcrypt/cryptocb.h>

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#include <security_common/drivers/crypto/asym_crypt.h>

/* Largest bigint handled by the helpers: RSA_MAX_LENGTH words. */
#define TI_PKA_MAX_BYTES  (4U * RSA_MAX_LENGTH)

/* ---- mp_int <-> TI bigint helpers ---- */
/* A TI bigint is {word count, w0 (least significant), w1, ...}. */

word32 wolfSSL_TI_PkaWords(word32 byteLen)
{
    return (byteLen + 3U) / 4U;
}

void wolfSSL_TI_PkaBytesToBigInt(const byte* in, word32 inLen, word32 words,
                                 uint32_t* out)
{
    word32 i, b;

    out[0] = words;
    for (i = 0; i < words; i++) {
        uint32_t w = 0;
        for (b = 0; b < 4U; b++) {
            word32 pos = 4U * i + b;            /* byte index from the LSB */
            if (pos < inLen)
                w |= (uint32_t)in[inLen - 1U - pos] << (8U * b);
        }
        out[1U + i] = w;
    }
}

int wolfSSL_TI_PkaBigIntToBytes(const uint32_t* in, byte* out, word32 outLen)
{
    word32 i, b;

    XMEMSET(out, 0, outLen);
    for (i = 0; i < in[0]; i++) {
        for (b = 0; b < 4U; b++) {
            word32 pos = 4U * i + b;
            byte v = (byte)(in[1U + i] >> (8U * b));
            if (pos < outLen)
                out[outLen - 1U - pos] = v;
            else if (v != 0)
                return BUFFER_E;
        }
    }
    return 0;
}

int wolfSSL_TI_PkaMpToBigInt(mp_int* a, word32 words, uint32_t* out,
                             word32 outCap)
{
    byte buf[TI_PKA_MAX_BYTES];
    int ret;

    if (a == NULL || out == NULL || words == 0 || words + 1U > outCap ||
            4U * words > sizeof(buf))
        return BAD_FUNC_ARG;

    /* Fails if `a` does not fit in 4 * words bytes. */
    ret = mp_to_unsigned_bin_len(a, buf, (int)(4U * words));
    if (ret == MP_OKAY)
        wolfSSL_TI_PkaBytesToBigInt(buf, 4U * words, words, out);
    ForceZero(buf, 4U * words);
    return ret;
}

int wolfSSL_TI_PkaBigIntToMp(const uint32_t* in, mp_int* a)
{
    byte buf[TI_PKA_MAX_BYTES];
    word32 len;
    int ret;

    if (in == NULL || a == NULL || 4U * in[0] > sizeof(buf))
        return BAD_FUNC_ARG;

    len = 4U * in[0];
    ret = wolfSSL_TI_PkaBigIntToBytes(in, buf, len);
    if (ret == 0)
        ret = mp_read_unsigned_bin(a, buf, len);
    ForceZero(buf, len);
    return ret;
}

int wolfSSL_TI_PkaBigIntCmp(const uint32_t* a, const uint32_t* b)
{
    word32 n = (a[0] > b[0]) ? a[0] : b[0];
    word32 i;

    for (i = n; i > 0; i--) {
        uint32_t wa = (i <= a[0]) ? a[i] : 0;
        uint32_t wb = (i <= b[0]) ? b[i] : 0;
        if (wa != wb)
            return (wa > wb) ? 1 : -1;
    }
    return 0;
}

int wolfSSL_TI_PkaBigIntIsZero(const uint32_t* a)
{
    word32 i;

    for (i = 1; i <= a[0]; i++) {
        if (a[i] != 0)
            return 0;
    }
    return 1;
}

/* ---- WOLF_CRYPTO_CB dispatcher ---- */

static int wolfSSL_TI_PkaCryptoCb(int devId, struct wc_CryptoInfo* info,
                                  void* ctx)
{
    int ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    (void)devId;
    (void)ctx;

    if (info == NULL || info->algo_type != WC_ALGO_TYPE_PK)
        return ret;

    /* Each handler returns CRYPTOCB_UNAVAILABLE for pk types it does not
     * own, so the order below is irrelevant. */
#ifdef WOLFSSL_TI_RSA
    ret = wolfSSL_TI_PkaRsaCb(info);
    if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
        return ret;
#endif
#ifdef WOLFSSL_TI_ECC
    ret = wolfSSL_TI_PkaEccCb(info);
    if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
        return ret;
#endif
#ifdef WOLFSSL_TI_ED25519
    ret = wolfSSL_TI_PkaEd25519Cb(info);
#endif
    return ret;
}

int wolfSSL_TI_PkaRegister(int devId)
{
    if (devId == INVALID_DEVID)
        return BAD_FUNC_ARG;
    /* Opens the shared TI mutex now, before any multithreaded use. */
    if (wolfSSL_TI_CommonInit() != 0)
        return BAD_MUTEX_E;
    return wc_CryptoCb_RegisterDevice(devId, wolfSSL_TI_PkaCryptoCb, NULL);
}

#ifdef __cplusplus
    } /* extern "C" */
#endif

#endif /* WOLFSSL_TI_PKA */
