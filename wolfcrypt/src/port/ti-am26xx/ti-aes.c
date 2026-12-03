/* port/ti/ti-aes.c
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

#if !defined(NO_AES) && defined(WOLFSSL_TI_CRYPT)

#include <stdbool.h>
#include <stdint.h>

#include <wolfssl/wolfcrypt/port/ti/ti-ccm.h>

#include <security_common/drivers/crypto/dthe/dthe.h>
#include <security_common/drivers/crypto/dthe/dthe_aes.h>
#include <drivers/soc.h>

#include <wolfssl/wolfcrypt/aes.h>
#ifdef WOLFSSL_CMAC
#include <wolfssl/wolfcrypt/cmac.h>
#endif
#include <wolfssl/wolfcrypt/error-crypt.h>

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

/* ------------------------------------------------------------------------ */
/* Helpers                                                                  */
/* ------------------------------------------------------------------------ */

/* Driver limits and tuning (TIFS 26.01 dthe_aes.c).
 *
 * The driver rejects any one-shot dataLenBytes / aadLength above
 * DTHE_AES_MAX_DATA_LEN_BYTES (0xFFFFF) because the block count is kept in a
 * uint16_t. ECB/CBC/CTR/CFB inputs are split into chunks of at most
 * WOLFSSL_TI_AES_MAX_CHUNK bytes (a multiple of 16), carrying the IV or
 * counter from chunk to chunk. GCM/CCM cannot be split (single tag), so
 * ti-gcm.c / ti-ccm.c return BAD_FUNC_ARG above 0xFFFFF.
 *
 * Alignment: the driver reads and writes caller data through uint32_t*
 * (word loops, and EDMA transfers with a 4-byte A-count), and every TI AES
 * example aligns its buffers (32 bytes). A misaligned uint32_t access is
 * undefined behaviour and the Cortex-M4 faults on unaligned LDM/STM/LDRD, so
 * buffers that are not 4-byte aligned are bounced through a 32-byte aligned
 * static buffer of WOLFSSL_TI_AES_BOUNCE_SZ bytes (used under the TI lock).
 * The HSM M4 build uses CacheP_null, so 4-byte alignment is sufficient. */
#define TI_AES_DRV_MAX_BYTES      0xFFFFFU

#ifndef WOLFSSL_TI_AES_MAX_CHUNK
    #define WOLFSSL_TI_AES_MAX_CHUNK 0xFFFF0U
#endif
#if (WOLFSSL_TI_AES_MAX_CHUNK == 0U) || \
    ((WOLFSSL_TI_AES_MAX_CHUNK % 16U) != 0U) || \
    (WOLFSSL_TI_AES_MAX_CHUNK > TI_AES_DRV_MAX_BYTES)
    #error "WOLFSSL_TI_AES_MAX_CHUNK must be a non-zero multiple of 16 <= 0xFFFFF"
#endif

#ifndef WOLFSSL_TI_AES_BOUNCE_SZ
    #define WOLFSSL_TI_AES_BOUNCE_SZ 256U
#endif
#if (WOLFSSL_TI_AES_BOUNCE_SZ == 0U) || ((WOLFSSL_TI_AES_BOUNCE_SZ % 16U) != 0U)
    #error "WOLFSSL_TI_AES_BOUNCE_SZ must be a non-zero multiple of 16"
#endif

#define TI_AES_IS_ALIGNED4(p)  ((((uintptr_t)(p)) & 3U) == 0U)

static ALIGN32 byte gTiAesBounce[WOLFSSL_TI_AES_BOUNCE_SZ];

static uint8_t AesKeyLenToDthe(word32 keylen)
{
    switch (keylen) {
        case 16: return DTHE_AES_KEY_128_SIZE;
        case 24: return DTHE_AES_KEY_192_SIZE;
        case 32: return DTHE_AES_KEY_256_SIZE;
        default: return 0;
    }
}

/* Soft-reset the AES core and the driver-global stream state. Must be called
 * with the TI lock held. Needed after any failed DTHE_AES_execute (the driver
 * can be left with gStreamState == IN_PROGRESS, after which every later
 * execute fails), see review B3. */
static void AesResetLocked(DTHE_Handle h)
{
    (void)DTHE_AES_open(h);
}

/* Add `blocks` to the 128-bit big-endian counter (wraps like wolfSSL CTR). */
static void AesCtrAdd(byte* ctr, word32 blocks)
{
    word32 carry = blocks;
    int i;
    for (i = WC_AES_BLOCK_SIZE - 1; (i >= 0) && (carry != 0U); i--) {
        word32 s = (word32)ctr[i] + (carry & 0xFFU);
        ctr[i] = (byte)s;
        carry = (carry >> 8) + (s >> 8);
    }
}

int wc_AesSetIV(Aes* aes, const byte* iv)
{
    if (aes == NULL)
        return BAD_FUNC_ARG;
    if (iv)
        XMEMCPY(aes->reg, iv, WC_AES_BLOCK_SIZE);
    else
        XMEMSET(aes->reg, 0, WC_AES_BLOCK_SIZE);
    return 0;
}

/* ------------------------------------------------------------------------ */
/* Key management                                                           */
/* ------------------------------------------------------------------------ */

int wc_AesSetKey(Aes* aes, const byte* key, word32 len, const byte* iv, int dir)
{
    if (!wolfSSL_TI_CCMInit())
        return WC_HW_E;
    if ((aes == NULL) || (key == NULL))
        return BAD_FUNC_ARG;
    if (!((dir == AES_ENCRYPTION) || (dir == AES_DECRYPTION)))
        return BAD_FUNC_ARG;

    switch (len) {
    #ifdef WOLFSSL_AES_128
        case 16: break;
    #endif
    #ifdef WOLFSSL_AES_192
        case 24: break;
    #endif
    #ifdef WOLFSSL_AES_256
        case 32: break;
    #endif
        default: return BAD_FUNC_ARG;
    }
    aes->keylen = len;
    aes->rounds = len / 4 + 6;
    XMEMCPY(aes->key, key, len);

#if defined(WOLFSSL_AES_COUNTER) || defined(WOLFSSL_AES_CFB) || \
    defined(WOLFSSL_AES_OFB) || defined(WOLFSSL_AES_XTS)
    aes->left = 0;
#endif
    return wc_AesSetIV(aes, iv);
}

int wc_AesGetKeySize(Aes* aes, word32* keySize)
{
    int ret = 0;
    if (aes == NULL || keySize == NULL)
        return BAD_FUNC_ARG;
    switch (aes->rounds) {
#ifdef WOLFSSL_AES_128
    case 10: *keySize = 16; break;
#endif
#ifdef WOLFSSL_AES_192
    case 12: *keySize = 24; break;
#endif
#ifdef WOLFSSL_AES_256
    case 14: *keySize = 32; break;
#endif
    default: *keySize = 0; ret = BAD_FUNC_ARG;
    }
    return ret;
}

/* ------------------------------------------------------------------------ */
/* Core AES helper                                                          */
/* ------------------------------------------------------------------------ */

/* One driver call. TI lock must be held; in/out must be 4-byte aligned and
 * n a multiple of 16 no larger than TI_AES_DRV_MAX_BYTES. The IV/counter is
 * taken from aes->reg. Resets the driver on failure (B3). */
static int AesExecLocked(Aes* aes, DTHE_Handle h, byte* out, const byte* in,
                         word32 n, uint32_t opType, uint32_t algoType)
{
    DTHE_AES_Params params;

    XMEMSET(&params, 0, sizeof(params));
    params.algoType     = algoType;
    params.opType       = opType;
    params.ptrKey       = (uint32_t*)aes->key;
    params.keyLen       = AesKeyLenToDthe((word32)aes->keylen);
    params.ptrIV        = (uint32_t*)aes->reg;
    params.ptrPlainTextData  = (uint32_t*)(uintptr_t)SOC_virtToPhy((void*)((opType == DTHE_AES_ENCRYPT) ? (byte*)in : out));
    params.ptrEncryptedData  = (uint32_t*)(uintptr_t)SOC_virtToPhy((void*)((opType == DTHE_AES_ENCRYPT) ? out : (byte*)in));
    params.dataLenBytes = n;
    params.streamState  = DTHE_AES_ONE_SHOT_SUPPORT;
    params.modeSelect   = DTHE_AES_NO_MODE;
    if (algoType == DTHE_AES_CTR_MODE)
        params.counterWidth = DTHE_AES_CTR_WIDTH_128;

    if (DTHE_AES_execute(h, &params) != DTHE_AES_RETURN_SUCCESS) {
        AesResetLocked(h);
        return WC_HW_E;
    }
    return 0;
}

/* Runs ECB/CBC/CTR/CFB over sz bytes (sz must be a multiple of 16).
 * - splits into <= WOLFSSL_TI_AES_MAX_CHUNK pieces (or bounce-buffer sized
 *   pieces for misaligned buffers),
 * - advances aes->reg (CBC/CFB: last ciphertext block, CTR: counter) after
 *   every piece, so a failure leaves the IV at the last completed piece,
 * - sz == 0 returns 0 before any pointer arithmetic (B2). */
static int AesRun(Aes* aes, byte* out, const byte* in, word32 sz,
                  uint32_t opType, uint32_t algoType)
{
    DTHE_Handle h = (DTHE_Handle)wolfSSL_TI_getDtheHandle();
    word32 lastCt[WC_AES_BLOCK_SIZE / sizeof(word32)];
    int ret = 0;
    int chained = ((algoType == DTHE_AES_CBC_MODE) ||
                   (algoType == DTHE_AES_CFB_MODE));

    if ((aes == NULL) || (in == NULL) || (out == NULL))
        return BAD_FUNC_ARG;
    if (sz == 0)
        return 0;
    if ((sz % WC_AES_BLOCK_SIZE) != 0)
        return BAD_LENGTH_E;
    if (AesKeyLenToDthe((word32)aes->keylen) == 0)
        return BAD_FUNC_ARG;
    if (h == NULL)
        return WC_HW_E;

    while ((ret == 0) && (sz > 0)) {
        int bounce = !(TI_AES_IS_ALIGNED4(in) && TI_AES_IS_ALIGNED4(out));
        word32 n = bounce ? (word32)WOLFSSL_TI_AES_BOUNCE_SZ
                          : (word32)WOLFSSL_TI_AES_MAX_CHUNK;
        if (n > sz)
            n = sz;

        /* Chaining value for decrypt is the last ciphertext block; save it
         * before the call because in may alias out. */
        if (chained && (opType == DTHE_AES_DECRYPT))
            XMEMCPY(lastCt, in + n - WC_AES_BLOCK_SIZE, WC_AES_BLOCK_SIZE);

        wolfSSL_TI_lockCCM();
        if (bounce) {
            XMEMCPY(gTiAesBounce, in, n);
            ret = AesExecLocked(aes, h, gTiAesBounce, gTiAesBounce, n,
                                opType, algoType);
            if (ret == 0)
                XMEMCPY(out, gTiAesBounce, n);
            ForceZero(gTiAesBounce, n);
        }
        else {
            ret = AesExecLocked(aes, h, out, in, n, opType, algoType);
        }
        wolfSSL_TI_unlockCCM();
        if (ret != 0)
            break;

        if (chained) {
            if (opType == DTHE_AES_ENCRYPT)
                XMEMCPY(aes->reg, out + n - WC_AES_BLOCK_SIZE,
                        WC_AES_BLOCK_SIZE);
            else
                XMEMCPY(aes->reg, lastCt, WC_AES_BLOCK_SIZE);
        }
        else if (algoType == DTHE_AES_CTR_MODE) {
            AesCtrAdd((byte*)aes->reg, n / WC_AES_BLOCK_SIZE);
        }

        in  += n;
        out += n;
        sz  -= n;
    }
    return ret;
}

/* ======================================================================== */
/* CBC                                                                      */
/* ======================================================================== */

/* Matches software aes.c: length is rounded down to whole blocks unless
 * WOLFSSL_AES_CBC_LENGTH_CHECKS is defined (then BAD_LENGTH_E). */
static int AesCbcCommon(Aes* aes, byte* out, const byte* in, word32 sz,
                        uint32_t opType)
{
    if ((aes == NULL) || (out == NULL) || (in == NULL))
        return BAD_FUNC_ARG;
    if (sz == 0)
        return 0;
#ifdef WOLFSSL_AES_CBC_LENGTH_CHECKS
    if ((sz % WC_AES_BLOCK_SIZE) != 0)
        return BAD_LENGTH_E;
#else
    sz -= sz % WC_AES_BLOCK_SIZE;
#endif
    return AesRun(aes, out, in, sz, opType, DTHE_AES_CBC_MODE);
}

int wc_AesCbcEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    return AesCbcCommon(aes, out, in, sz, DTHE_AES_ENCRYPT);
}

int wc_AesCbcDecrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    return AesCbcCommon(aes, out, in, sz, DTHE_AES_DECRYPT);
}

/* ======================================================================== */
/* ECB                                                                      */
/* ======================================================================== */

#ifdef HAVE_AES_ECB
/* B1: a length that is not a multiple of 16 is rejected (the driver copies a
 * whole 16-byte block for a partial tail and would overflow out). */
int wc_AesEcbEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    if ((in == NULL) || (out == NULL) || (aes == NULL))
        return BAD_FUNC_ARG;
    if ((sz % WC_AES_BLOCK_SIZE) != 0)
        return BAD_LENGTH_E;
    return AesRun(aes, out, in, sz, DTHE_AES_ENCRYPT, DTHE_AES_ECB_MODE);
}

int wc_AesEcbDecrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    if ((in == NULL) || (out == NULL) || (aes == NULL))
        return BAD_FUNC_ARG;
    if ((sz % WC_AES_BLOCK_SIZE) != 0)
        return BAD_LENGTH_E;
    return AesRun(aes, out, in, sz, DTHE_AES_DECRYPT, DTHE_AES_ECB_MODE);
}
#endif

/* ======================================================================== */
/* CTR                                                                      */
/* ======================================================================== */

#ifdef WOLFSSL_AES_COUNTER
int wc_AesCtrEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    byte* keystream;
    word32 processed;
    word32 even;
    int ret;

    if ((aes == NULL) || (out == NULL) || (in == NULL))
        return BAD_FUNC_ARG;

    /* aes->tmp caches the raw keystream block for the current counter
     * value; aes->left counts how many of its trailing bytes are still
     * unused. Consume those first, byte-for-byte, without touching the
     * hardware or the counter - this block's keystream was already
     * generated (and the counter already advanced past it) by whichever
     * earlier call produced it. */
    if (aes->left > WC_AES_BLOCK_SIZE)
        return BAD_STATE_E;
    keystream = (byte*)aes->tmp + WC_AES_BLOCK_SIZE - aes->left;
    processed = (aes->left < sz) ? aes->left : sz;
    while (processed > 0) {
        *(out++) = *(in++) ^ *(keystream++);
        aes->left--;
        sz--;
        processed--;
    }

    even = sz - (sz % WC_AES_BLOCK_SIZE);
    if (even > 0) {
        ret = AesRun(aes, out, in, even, DTHE_AES_ENCRYPT, DTHE_AES_CTR_MODE);
        if (ret != 0) return ret;
        out += even;
        in  += even;
        sz  -= even;
    }

    if (sz > 0) {
        word32 zero[WC_AES_BLOCK_SIZE / sizeof(word32)];
        XMEMSET(zero, 0, sizeof(zero));
        /* CTR-encrypt a zero block to pull out the raw keystream for the
         * current counter value; this also advances the counter by the
         * one block consumed here. */
        ret = AesRun(aes, (byte*)aes->tmp, (const byte*)zero,
                     WC_AES_BLOCK_SIZE, DTHE_AES_ENCRYPT, DTHE_AES_CTR_MODE);
        if (ret != 0) return ret;
        aes->left = WC_AES_BLOCK_SIZE;
        keystream = (byte*)aes->tmp;
        while (sz > 0) {
            *(out++) = *(in++) ^ *(keystream++);
            aes->left--;
            sz--;
        }
    }

    return 0;
}

int wc_AesCtrSetKey(Aes* aes, const byte* key, word32 len, const byte* iv, int dir)
{
    return wc_AesSetKey(aes, key, len, iv, dir);
}
#endif

/* ======================================================================== */
/* CFB (128-bit feedback)                                                   */
/* ======================================================================== */

/* State, as in software aes.c: aes->reg is the feedback register, aes->tmp
 * the keystream block E(reg) of a partially used block and aes->left the
 * number of unused keystream bytes in aes->tmp. The hardware CFB mode is
 * used for whole blocks only (it does not hand back its feedback register);
 * AesRun() sets aes->reg to the last ciphertext block afterwards. A trailing
 * partial block, and the bytes left over from a previous partial block, are
 * handled like software (B4). */
#ifdef WOLFSSL_AES_CFB
int wc_AesCfbEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    word32 n;
    int ret;

    if ((aes == NULL) || (out == NULL) || (in == NULL))
        return BAD_FUNC_ARG;
    if (sz == 0)
        return 0;
    if (aes->left > WC_AES_BLOCK_SIZE)
        return BAD_STATE_E;

    if (aes->left > 0) {
        n = (aes->left < sz) ? aes->left : sz;
        xorbufout(out, in, (byte*)aes->tmp + WC_AES_BLOCK_SIZE - aes->left, n);
        XMEMCPY((byte*)aes->reg + WC_AES_BLOCK_SIZE - aes->left, out, n);
        aes->left -= n;
        out += n;
        in  += n;
        sz  -= n;
    }

    n = sz - (sz % WC_AES_BLOCK_SIZE);
    if (n > 0) {
        ret = AesRun(aes, out, in, n, DTHE_AES_ENCRYPT, DTHE_AES_CFB_MODE);
        if (ret != 0) return ret;
        out += n;
        in  += n;
        sz  -= n;
    }

    if (sz > 0) {
        /* keystream = E(feedback register) */
        ret = AesRun(aes, (byte*)aes->tmp, (const byte*)aes->reg,
                     WC_AES_BLOCK_SIZE, DTHE_AES_ENCRYPT, DTHE_AES_ECB_MODE);
        if (ret != 0) return ret;
        xorbufout(out, in, aes->tmp, sz);
        XMEMCPY(aes->reg, out, sz);
        aes->left = WC_AES_BLOCK_SIZE - sz;
    }
    return 0;
}

int wc_AesCfbDecrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    word32 n;
    int ret;

    if ((aes == NULL) || (out == NULL) || (in == NULL))
        return BAD_FUNC_ARG;
    if (sz == 0)
        return 0;
    if (aes->left > WC_AES_BLOCK_SIZE)
        return BAD_STATE_E;

    if (aes->left > 0) {
        n = (aes->left < sz) ? aes->left : sz;
        /* feedback is the ciphertext: copy it before out (maybe == in) is
         * written */
        XMEMCPY((byte*)aes->reg + WC_AES_BLOCK_SIZE - aes->left, in, n);
        xorbufout(out, in, (byte*)aes->tmp + WC_AES_BLOCK_SIZE - aes->left, n);
        aes->left -= n;
        out += n;
        in  += n;
        sz  -= n;
    }

    n = sz - (sz % WC_AES_BLOCK_SIZE);
    if (n > 0) {
        ret = AesRun(aes, out, in, n, DTHE_AES_DECRYPT, DTHE_AES_CFB_MODE);
        if (ret != 0) return ret;
        out += n;
        in  += n;
        sz  -= n;
    }

    if (sz > 0) {
        ret = AesRun(aes, (byte*)aes->tmp, (const byte*)aes->reg,
                     WC_AES_BLOCK_SIZE, DTHE_AES_ENCRYPT, DTHE_AES_ECB_MODE);
        if (ret != 0) return ret;
        XMEMCPY(aes->reg, in, sz);
        xorbufout(out, in, aes->tmp, sz);
        aes->left = WC_AES_BLOCK_SIZE - sz;
    }
    return 0;
}
#endif

/* ======================================================================== */
/* AES-DIRECT                                                               */
/* ======================================================================== */

#if defined(WOLFSSL_AES_DIRECT)
int wc_AesEncryptDirect(Aes* aes, byte* out, const byte* in)
{
    return AesRun(aes, out, in, WC_AES_BLOCK_SIZE,
                  DTHE_AES_ENCRYPT, DTHE_AES_ECB_MODE);
}

int wc_AesDecryptDirect(Aes* aes, byte* out, const byte* in)
{
    return AesRun(aes, out, in, WC_AES_BLOCK_SIZE,
                  DTHE_AES_DECRYPT, DTHE_AES_ECB_MODE);
}

int wc_AesSetKeyDirect(Aes* aes, const byte* key, word32 len, const byte* iv, int dir)
{
    return wc_AesSetKey(aes, key, len, iv, dir);
}
#endif

/* ======================================================================== */
/* XTS                                                                      */
/* ======================================================================== */

#ifdef WOLFSSL_AES_XTS

int wc_AesXtsInit(XtsAes* aes, void* heap, int devId)
{
    if (aes == NULL) return BAD_FUNC_ARG;
    aes->heap = heap;
    (void)devId;
    return 0;
}

int wc_AesXtsSetKeyNoInit(XtsAes* aes, const byte* key, word32 len, int dir)
{
    word32 keyHalf = len / 2;
    if (aes == NULL || key == NULL) return BAD_FUNC_ARG;
    return wc_AesSetKey(&aes->tweak, key, keyHalf, NULL, dir) |
           wc_AesSetKey(&aes->aes,   key + keyHalf, keyHalf, NULL, dir);
}

int wc_AesXtsSetKey(XtsAes* aes, const byte* key, word32 len, int dir,
                    void* heap, int devId)
{
    if (aes == NULL) return BAD_FUNC_ARG;
    aes->heap = heap;
    (void)devId;
    return wc_AesXtsSetKeyNoInit(aes, key, len, dir);
}

int wc_AesXtsEncryptSector(XtsAes* aes, byte* out, const byte* in, word32 sz,
                           word64 sector)
{
    byte i[WC_AES_BLOCK_SIZE];
    XMEMSET(i, 0, sizeof(i));
    int j;
    for (j = 0; j < 8; j++) {
        i[j] = (byte)(sector >> (j * 8));
    }
    return wc_AesXtsEncrypt(aes, out, in, sz, i, sizeof(i));
}

int wc_AesXtsDecryptSector(XtsAes* aes, byte* out, const byte* in, word32 sz,
                           word64 sector)
{
    byte i[WC_AES_BLOCK_SIZE];
    XMEMSET(i, 0, sizeof(i));
    int j;
    for (j = 0; j < 8; j++) {
        i[j] = (byte)(sector >> (j * 8));
    }
    return wc_AesXtsDecrypt(aes, out, in, sz, i, sizeof(i));
}

static int XtsProcess(XtsAes* xts, byte* out, const byte* in,
                      word32 sz, const byte* i, word32 iSz, uint32_t opType)
{
    Aes* aesTweak = &xts->tweak;
    Aes* aesData  = &xts->aes;
    DTHE_AES_Params params;
    DTHE_AES_Params tweakParams;
    DTHE_Handle h = (DTHE_Handle)wolfSSL_TI_getDtheHandle();
    word32 tweakIn[WC_AES_BLOCK_SIZE / sizeof(word32)];
    word32 tweak[WC_AES_BLOCK_SIZE / sizeof(word32)];
    byte* bb = NULL;
    const byte* inUse = in;
    byte* outUse = out;
    int ret = 0;

    if ((xts == NULL) || (out == NULL) || (in == NULL) || (i == NULL))
        return BAD_FUNC_ARG;
    if ((sz < WC_AES_BLOCK_SIZE) || (iSz < WC_AES_BLOCK_SIZE) ||
        (sz > TI_AES_DRV_MAX_BYTES))
        return BAD_FUNC_ARG;
    if ((AesKeyLenToDthe((word32)aesTweak->keylen) == 0) ||
        (AesKeyLenToDthe((word32)aesData->keylen) == 0))
        return BAD_FUNC_ARG;
    if (h == NULL) return WC_HW_E;

    XMEMCPY(tweakIn, i, WC_AES_BLOCK_SIZE);

    /* Misaligned data: separate aligned in/out bounce copies (XTS cannot be
     * chunked without driving the tweak chain ourselves, and the driver's
     * ciphertext-stealing tail is not guaranteed in-place safe). */
    if (!(TI_AES_IS_ALIGNED4(in) && TI_AES_IS_ALIGNED4(out))) {
        word32 off = (sz + 3U) & ~3U;
        bb = (byte*)XMALLOC(2U * off, xts->heap, DYNAMIC_TYPE_TMP_BUFFER);
        if (bb == NULL)
            return MEMORY_E;
        XMEMCPY(bb, in, sz);
        inUse  = bb;
        outUse = bb + off;
    }

    XMEMSET(&tweakParams, 0, sizeof(tweakParams));
    tweakParams.algoType     = DTHE_AES_ECB_MODE;
    tweakParams.opType       = DTHE_AES_ENCRYPT;
    tweakParams.ptrKey       = (uint32_t*)aesTweak->key;
    tweakParams.keyLen       = AesKeyLenToDthe((word32)aesTweak->keylen);
    tweakParams.ptrPlainTextData  = (uint32_t*)(uintptr_t)SOC_virtToPhy((void*)tweakIn);
    tweakParams.ptrEncryptedData  = (uint32_t*)(uintptr_t)SOC_virtToPhy((void*)tweak);
    tweakParams.dataLenBytes = WC_AES_BLOCK_SIZE;
    tweakParams.streamState  = DTHE_AES_ONE_SHOT_SUPPORT;

    XMEMSET(&params, 0, sizeof(params));
    params.algoType     = DTHE_AES_XTS_MODE;
    params.opType       = opType;
    params.ptrKey       = (uint32_t*)aesData->key;
    params.keyLen       = AesKeyLenToDthe((word32)aesData->keylen);
    params.ptrIV        = (uint32_t*)tweak;
    params.ptrPlainTextData  = (uint32_t*)(uintptr_t)SOC_virtToPhy((void*)((opType == DTHE_AES_ENCRYPT) ? (byte*)inUse : outUse));
    params.ptrEncryptedData  = (uint32_t*)(uintptr_t)SOC_virtToPhy((void*)((opType == DTHE_AES_ENCRYPT) ? outUse : (byte*)inUse));
    params.dataLenBytes = sz;
    params.streamState  = DTHE_AES_ONE_SHOT_SUPPORT;
    params.modeSelect   = DTHE_AES_XTS_MODE_1;
    params.counterWidth = DTHE_AES_CTR_WIDTH_128;

    wolfSSL_TI_lockCCM();
    if (DTHE_AES_execute(h, &tweakParams) != DTHE_AES_RETURN_SUCCESS) {
        AesResetLocked(h);
        ret = WC_HW_E;
    }
    else if (DTHE_AES_execute(h, &params) != DTHE_AES_RETURN_SUCCESS) {
        AesResetLocked(h);
        ret = WC_HW_E;
    }
    wolfSSL_TI_unlockCCM();

    if (bb != NULL) {
        word32 off = (sz + 3U) & ~3U;
        if (ret == 0)
            XMEMCPY(out, bb + off, sz);
        ForceZero(bb, 2U * off);
        XFREE(bb, xts->heap, DYNAMIC_TYPE_TMP_BUFFER);
    }
    return ret;
}

int wc_AesXtsEncrypt(XtsAes* aes, byte* out, const byte* in, word32 sz,
                     const byte* i, word32 iSz)
{
    if (aes == NULL) return BAD_FUNC_ARG;
    return XtsProcess(aes, out, in, sz, i, iSz, DTHE_AES_ENCRYPT);
}

int wc_AesXtsDecrypt(XtsAes* aes, byte* out, const byte* in, word32 sz,
                     const byte* i, word32 iSz)
{
    if (aes == NULL) return BAD_FUNC_ARG;
    return XtsProcess(aes, out, in, sz, i, iSz, DTHE_AES_DECRYPT);
}

int wc_AesXtsFree(XtsAes* aes)
{
    (void)aes;
    return 0;
}

#endif /* WOLFSSL_AES_XTS */

/* ======================================================================== */
/* Init / Free                                                              */
/* ======================================================================== */

/* wc_AesInit()/wc_AesFree() deliberately still soft-reset the AES core
 * (DTHE_AES_open). The driver's plain ECB/CBC/CTR/CFB setup does not clear the
 * GCM/CCM mode bits or SAVE_CONTEXT left behind by an earlier AEAD/CMAC
 * operation; those paths reset the core themselves after every call, and the
 * reset here is a second safety net plus it wipes key material from the
 * hardware key registers. Do not turn these into no-ops without auditing
 * dthe_aes.c DTHE_AES_controlMode(). All operations are atomic under the TI
 * lock, so the reset cannot interrupt an operation in progress. */
int wc_AesInit(Aes* aes, void* heap, int devId)
{
    DTHE_Handle h;

    if (aes == NULL) return BAD_FUNC_ARG;
    if (!wolfSSL_TI_CCMInit())
        return WC_HW_E;

    /* same as software wc_AesInit(): start from a zeroed object so
     * left/nonceSz/invokeCtr are never read uninitialised */
    XMEMSET(aes, 0, sizeof(*aes));
    aes->heap = heap;
#ifdef WOLF_CRYPTO_CB
    aes->devId = devId;
    aes->devCtx = NULL;
#else
    (void)devId;
#endif

    h = (DTHE_Handle)wolfSSL_TI_getDtheHandle();
    if (h == NULL) return WC_HW_E;

    wolfSSL_TI_lockCCM();
    if (DTHE_AES_open(h) != DTHE_AES_RETURN_SUCCESS) {
        wolfSSL_TI_unlockCCM();
        return WC_HW_E;
    }
    wolfSSL_TI_unlockCCM();

    return 0;
}

void wc_AesFree(Aes* aes)
{
    DTHE_Handle h = (DTHE_Handle)wolfSSL_TI_getDtheHandle();

    if (h != NULL) {
        wolfSSL_TI_lockCCM();
        (void)DTHE_AES_close(h);
        wolfSSL_TI_unlockCCM();
    }
    if (aes != NULL)
        ForceZero(aes, sizeof(*aes));
}

#ifdef WOLF_PRIVATE_KEY_ID
/* Same as aes.c: wc_AesInit() plus a key id / label for a crypto callback
 * device. The key itself is not in the object, so it is never used here. */
int wc_AesInit_Id(Aes* aes, unsigned char* id, int len, void* heap, int devId)
{
    int ret = 0;

    if (aes == NULL || (id == NULL && len > 0))
        ret = BAD_FUNC_ARG;
    if (ret == 0 && (len < 0 || len > AES_MAX_ID_LEN))
        ret = BUFFER_E;

    if (ret == 0)
        ret = wc_AesInit(aes, heap, devId);
    if (ret == 0 && id != NULL && len != 0) {
        XMEMCPY(aes->id, id, (size_t)len);
        aes->idLen = len;
        aes->labelLen = 0;
    }
    return ret;
}

int wc_AesInit_Label(Aes* aes, const char* label, void* heap, int devId)
{
    int ret = 0;
    size_t labelLen = 0;

    if (aes == NULL || label == NULL)
        ret = BAD_FUNC_ARG;
    if (ret == 0) {
        labelLen = XSTRLEN(label);
        if (labelLen == 0 || labelLen > AES_MAX_LABEL_LEN)
            ret = BUFFER_E;
    }

    if (ret == 0)
        ret = wc_AesInit(aes, heap, devId);
    if (ret == 0) {
        XMEMCPY(aes->label, label, labelLen);
        aes->labelLen = (int)labelLen;
        aes->idLen = 0;
    }
    return ret;
}
#endif /* WOLF_PRIVATE_KEY_ID */

#if defined(WOLFSSL_CMAC) && defined(WOLFSSL_AES_DIRECT)
/* CMAC block update for wolfcrypt/src/cmac.c (aes.c has the software
 * version): CBC-MAC over full blocks, keeping the last block buffered for
 * wc_CmacFinal(). One DTHE call per block. */
int wc_local_CmacUpdateAes(struct Cmac *cmac, const byte* in, word32 inSz)
{
    int ret = 0;

    while ((ret == 0) && (inSz != 0)) {
        word32 add = min(inSz, WC_AES_BLOCK_SIZE - cmac->bufferSz);
        XMEMCPY(&cmac->buffer[cmac->bufferSz], in, add);

        cmac->bufferSz += add;
        inSz -= add;
        in += add;

        if (cmac->bufferSz == WC_AES_BLOCK_SIZE && inSz != 0) {
            xorbuf(cmac->buffer, cmac->digest, WC_AES_BLOCK_SIZE);
            ret = wc_AesEncryptDirect(&cmac->aes, cmac->digest,
                                      cmac->buffer);
            if (ret == 0) {
                cmac->totalSz += WC_AES_BLOCK_SIZE;
                cmac->bufferSz = 0;
            }
        }
    }
    return ret;
}
#endif /* WOLFSSL_CMAC && WOLFSSL_AES_DIRECT */

#endif /* !NO_AES && WOLFSSL_TI_CRYPT */
