/* port/ti/ti-hash.c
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

#if defined(WOLFSSL_TI_HASH)

#ifdef __cplusplus
    extern "C" {
#endif

#include <limits.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>

#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/md5.h>
#include <wolfssl/wolfcrypt/sha.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/sha512.h>

#include <wolfssl/wolfcrypt/port/ti/ti-hash.h>
#include <wolfssl/wolfcrypt/port/ti/ti-ccm.h>
#include "ti-am26xx.h"
#include <wolfssl/wolfcrypt/logging.h>

#include <security_common/drivers/crypto/dthe/dthe.h>
#include <security_common/drivers/crypto/dthe/dthe_sha.h>
#include <drivers/soc.h>

/* ======================================================================== */
/* Design: buffer, then stream full blocks with a saved context             */
/*                                                                          */
/* The DTHE driver keeps ONE global hash context (gDTHESHAInProgress) and   */
/* has no API to save or restore the intermediate digest. Each hash object  */
/* therefore keeps its own context:                                         */
/*   - Update buffers input (up to WOLFSSL_TI_HASH_MAX_BUF bytes, default   */
/*     4096). When the buffer is full and more data arrives, the whole      */
/*     blocks in it (all but the last 1..blockSz bytes) are hashed by DTHE  */
/*     as a non-final chunk, and the intermediate digest and digest count   */
/*     the engine reports are saved in the object;                          */
/*   - before the next chunk of that object, the saved digest and count are */
/*     written back to the engine (IDIGEST/DIGEST_COUNT, or the HASH512_*   */
/*     registers for the 512 engine) and the chunk continues from there;    */
/*   - after every chunk gDTHESHAInProgress is cleared, so one-shot hashes, */
/*     HMAC and other objects always start from a clean engine.             */
/* Consequences:                                                            */
/*   - any number of hash objects can be live and interleaved;              */
/*   - wc_ShaXXXGetHash() and wc_ShaXXXCopy() work at any point;            */
/*   - the message length is limited only by the 32-bit digest count;       */
/*   - each object holds at most WOLFSSL_TI_HASH_MAX_BUF bytes of heap.     */
/*   - the one-shot helpers wc_Md5Hash(), wc_ShaHash(), wc_Sha224Hash(),    */
/*     wc_Sha256Hash() and the *_ex variants do NOT buffer and are only     */
/*     limited by the DTHE per-call limit.                                  */
/* ======================================================================== */

#ifndef WOLFSSL_TI_HASH_MAX_BUF
    #define WOLFSSL_TI_HASH_MAX_BUF 4096
#endif

/* DTHE_SHA_compute() rejects larger inputs (dthe_sha.c, dataLenBytes check). */
#define TI_SHA256_MAX_LEN   4194303U
#define TI_SHA512_MAX_LEN   8388607U   /* MD5, SHA-1, SHA-224, SHA-384, 512 */

/* For MD5, SHA-1, SHA-224, SHA-256: cast of wolfssl_TI_Hash (its first six
 * members have the same layout as TiHashBuf).
 * For SHA-384, SHA-512: a TiHashBuf is overlaid on wc_Sha512::buffer (128
 * bytes, unused by this port), so ::heap keeps the caller's heap hint. */
typedef struct {
    byte   *msg;
    word32 used;
    word32 len;
    word32 streamed;                         /* state[]/count are valid */
    word32 count;                            /* DTHE digest count */
    byte   state[DTHE_SHA_MAX_DIGEST_SIZE_BYTES];  /* intermediate digest */
} TiHashBuf;

typedef char ti_hashbuf_layout_check[
    ((offsetof(wolfssl_TI_Hash, msg)      == offsetof(TiHashBuf, msg))      &&
     (offsetof(wolfssl_TI_Hash, used)     == offsetof(TiHashBuf, used))     &&
     (offsetof(wolfssl_TI_Hash, len)      == offsetof(TiHashBuf, len))      &&
     (offsetof(wolfssl_TI_Hash, streamed) == offsetof(TiHashBuf, streamed)) &&
     (offsetof(wolfssl_TI_Hash, count)    == offsetof(TiHashBuf, count))    &&
     (offsetof(wolfssl_TI_Hash, hash)     == offsetof(TiHashBuf, state))    &&
     (sizeof(((wolfssl_TI_Hash*)0)->hash) >= sizeof(((TiHashBuf*)0)->state)))
    ? 1 : -1];

#if defined(WOLFSSL_SHA384) || defined(WOLFSSL_SHA512)
typedef char ti_hashbuf_fits_sha512_buffer[
    (sizeof(TiHashBuf) <= sizeof(((struct wc_Sha512*)0)->buffer)) ? 1 : -1];
#define TI_SHA512_BUF(s)   ((TiHashBuf*)(void*)(s)->buffer)
#endif

/* DTHE driver globals (dthe_sha.c): the "stream in progress" flag and the
 * digest count read back after every DTHE_SHA_compute(). */
extern Bool     gDTHESHAInProgress;
extern uint32_t gDTHESHAdigestCount;

static int shaCompute(TiHashBuf* ctx, const byte* data, word32 dataSz,
                      Bool isLastBlock, byte* digest, word32 digestSz,
                      uint32_t algoType);

/* Granularity of a non-final DTHE_SHA_compute() chunk: the driver requires
 * 64-byte multiples for SHA-256 and 128-byte multiples for everything on the
 * 512 engine, MD5/SHA-1/SHA-224 included (DTHE_SHA_validateBlockAlignment). */
static word32 shaChunkSize(uint32_t algoType)
{
    return (algoType == DTHE_SHA_ALGO_SHA256) ? 64U : 128U;
}

static void hashInitBuf(TiHashBuf *b)
{
    b->msg      = NULL;
    b->used     = 0;
    b->len      = 0;
    b->streamed = 0;
    b->count    = 0;
}

static int hashUpdateBuf(TiHashBuf *b, const byte* data, word32 dataSz)
{
    byte  *p;
    word32 newSz, cap;

    if (b == NULL) return BAD_FUNC_ARG;
    if (dataSz == 0) return 0;
    if (data == NULL || !WC_SAFE_SUM_WORD32(b->used, dataSz, newSz))
        return BAD_FUNC_ARG;
    if (newSz > (word32)WOLFSSL_TI_HASH_MAX_BUF)
        return BUFFER_E;

    if (b->len < newSz) {
        /* grow geometrically (never beyond the cap) to limit realloc churn */
        cap = (b->len > (word32)WOLFSSL_TI_HASH_MAX_BUF / 2U) ?
              (word32)WOLFSSL_TI_HASH_MAX_BUF : b->len * 2U;
        if (cap < newSz) cap = newSz;
        if (cap < 64U && newSz <= 64U) cap = 64U;

        if (b->msg == NULL)
            p = (byte*)XMALLOC(cap, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        else
            p = (byte*)XREALLOC(b->msg, cap, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (p == NULL) return MEMORY_E;
        b->msg = p;
        b->len = cap;
    }
    XMEMCPY(b->msg + b->used, data, dataSz);
    b->used += dataSz;
    return 0;
}

static void hashFreeBuf(TiHashBuf *b)
{
    if (b == NULL) return;
    if (b->msg != NULL) {
        wc_ForceZero(b->msg, b->len);
        XFREE(b->msg, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    if (b->streamed) wc_ForceZero(b->state, sizeof(b->state));
    b->msg      = NULL;
    b->used     = 0;
    b->len      = 0;
    b->streamed = 0;
    b->count    = 0;
}

/* Hash the whole chunks of a full buffer on DTHE, keeping the last 1..chunk
 * bytes buffered so Final always has data for the closing chunk. */
static int hashFlushBuf(TiHashBuf *b, uint32_t algoType)
{
    word32 chunkSz = shaChunkSize(algoType);
    word32 n = ((b->used - 1U) / chunkSz) * chunkSz;
    int ret;

    if (n == 0) return 0;
    ret = shaCompute(b, b->msg, n, FALSE, NULL, 0, algoType);
    if (ret != 0) return ret;
    XMEMMOVE(b->msg, b->msg + n, b->used - n);
    b->used -= n;
    return 0;
}

/* Update: buffer, streaming full buffers to DTHE as more data arrives. */
static int hashUpdate(TiHashBuf *b, const byte* data, word32 dataSz,
                      uint32_t algoType)
{
    word32 room, n;
    int ret;

    if (b == NULL || (data == NULL && dataSz != 0)) return BAD_FUNC_ARG;
    while (dataSz > 0) {
        if (b->used == (word32)WOLFSSL_TI_HASH_MAX_BUF) {
            ret = hashFlushBuf(b, algoType);
            if (ret != 0) return ret;
        }
        room = (word32)WOLFSSL_TI_HASH_MAX_BUF - b->used;
        n = (dataSz < room) ? dataSz : room;
        ret = hashUpdateBuf(b, data, n);
        if (ret != 0) return ret;
        data   += n;
        dataSz -= n;
    }
    return 0;
}

/* ======================================================================== */
/* One-shot SHA compute (used by all Final/GetHash/Hash paths)              */
/* ======================================================================== */

/* Load an object's saved intermediate digest and count into the engine. */
static void shaLoadContext(DTHE_Handle h, const TiHashBuf* ctx,
                           uint32_t algoType)
{
    CSL_EIP57T_SHARegs* regs = (CSL_EIP57T_SHARegs*)(uintptr_t)
        ((DTHE_Config*)h)->attrs->shaBaseAddr;
    uint32_t d[DTHE_SHA_MAX_DIGEST_SIZE_BYTES / 4U];
    word32 i;

    XMEMCPY(d, ctx->state, sizeof(d));
    if (algoType == DTHE_SHA_ALGO_SHA256) {
        for (i = 0; i < 8U; i++) regs->IDIGEST[i] = d[i];
        regs->DIGEST_COUNT = ctx->count;
    }
    else {
        for (i = 0; i < 16U; i++) regs->HASH512_IDIGEST[i] = d[i];
        regs->HASH512_DIGEST_COUNT = ctx->count;
    }
    wc_ForceZero(d, sizeof(d));
}

/* Run one DTHE_SHA_compute().
 *   ctx == NULL: one-shot hash of data (isLastBlock must be TRUE).
 *   ctx != NULL: continue ctx's stream (from its saved context if it has
 *                one). A non-final chunk saves the new context in ctx; a
 *                final chunk leaves ctx untouched (GetHash semantics). */
static int shaCompute(TiHashBuf* ctx, const byte* data, word32 dataSz,
                      Bool isLastBlock, byte* digest, word32 digestSz,
                      uint32_t algoType)
{
    DTHE_SHA_Params p;
    DTHE_Handle h;
    byte*    tmp   = NULL;
    uint32_t dummy = 0;
    uint32_t rc;

    if ((isLastBlock && digest == NULL) || (data == NULL && dataSz != 0))
        return BAD_FUNC_ARG;
    if (dataSz > ((algoType == DTHE_SHA_ALGO_SHA256) ? TI_SHA256_MAX_LEN
                                                     : TI_SHA512_MAX_LEN))
        return BUFFER_E;
    if (!wolfSSL_TI_CCMInit()) return WC_HW_E;

    h = (DTHE_Handle)wolfSSL_TI_getDtheHandle();
    if (h == NULL) return WC_HW_E;

    /* The driver (and EDMA) read the input as 32-bit words: bounce
     * unaligned caller buffers. Buffered data is heap data (aligned). */
    if (dataSz > 0 && (((uintptr_t)data & 3U) != 0U)) {
        tmp = (byte*)XMALLOC(dataSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (tmp == NULL) return MEMORY_E;
        XMEMCPY(tmp, data, dataSz);
        data = tmp;
    }
    if (dataSz == 0)
        data = (const byte*)&dummy;   /* never read: length is 0 */

    XMEMSET(&p, 0, sizeof(p));
    p.algoType      = algoType;
    p.ptrDataBuffer = (uint32_t*)(uintptr_t)SOC_virtToPhy((void*)data);
    p.dataLenBytes  = dataSz;

    wolfSSL_TI_lockCCM();
    if (ctx != NULL && ctx->streamed) {
        shaLoadContext(h, ctx, algoType);
        gDTHESHAInProgress = TRUE;    /* continue: no algorithm constants */
    }
    else {
        gDTHESHAInProgress = FALSE;   /* start a fresh hash */
    }
    rc = DTHE_SHA_compute(h, &p, isLastBlock);
    if (rc == DTHE_SHA_RETURN_SUCCESS && !isLastBlock) {
        XMEMCPY(ctx->state, p.digest, sizeof(ctx->state));
        ctx->count    = gDTHESHAdigestCount;
        ctx->streamed = 1;
    }
    /* B16: never leave the driver-global flag set; the next user (another
     * object, a one-shot, HMAC) must not continue this stream. */
    if (rc != DTHE_SHA_RETURN_SUCCESS)
        (void)DTHE_SHA_open(h);
    gDTHESHAInProgress = FALSE;
    wolfSSL_TI_unlockCCM();

    if (tmp != NULL) {
        wc_ForceZero(tmp, dataSz);
        XFREE(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    if (rc != DTHE_SHA_RETURN_SUCCESS) return WC_HW_E;

    if (isLastBlock)
        XMEMCPY(digest, p.digest, digestSz);
    wc_ForceZero(p.digest, sizeof(p.digest));
    return 0;
}

static int shaOneShot(const byte* data, word32 dataSz,
                      byte* digest, word32 digestSz,
                      uint32_t algoType)
{
    if (digest == NULL) return BAD_FUNC_ARG;
    return shaCompute(NULL, data, dataSz, TRUE, digest, digestSz, algoType);
}

/* ======================================================================== */
/* Shared buffered-hash helpers                                             */
/* ======================================================================== */

static int tiHashFinal(TiHashBuf* b, byte* hash, word32 digestSz,
                       uint32_t algoType)
{
    int ret;
    if (b == NULL || hash == NULL) return BAD_FUNC_ARG;
    ret = shaCompute(b, b->msg, b->used, TRUE, hash, digestSz, algoType);
    hashFreeBuf(b);        /* object is back in its freshly-initialised state */
    return ret;
}

static int tiHashGetHash(TiHashBuf* b, byte* hash, word32 digestSz,
                         uint32_t algoType)
{
    if (b == NULL || hash == NULL) return BAD_FUNC_ARG;
    return shaCompute(b, b->msg, b->used, TRUE, hash, digestSz, algoType);
}



static int tiHashCopyBuf(const TiHashBuf* s, TiHashBuf* d)
{
    hashInitBuf(d);
    d->streamed = s->streamed;
    d->count    = s->count;
    XMEMCPY(d->state, s->state, sizeof(d->state));
    if (s->used > 0) return hashUpdateBuf(d, s->msg, s->used);
    return 0;
}

static int tiHashInit(wolfssl_TI_Hash* h, int devId)
{
    if (h == NULL) return BAD_FUNC_ARG;
    if (!wolfSSL_TI_CCMInit()) return WC_HW_E;
    hashInitBuf((TiHashBuf*)h);
#ifdef WOLF_CRYPTO_CB
    h->devId = devId;
#else
    (void)devId;
#endif
    return 0;
}

/* devId to re-init with in the Reset functions */
#ifdef WOLF_CRYPTO_CB
    #define TI_HASH_DEVID(h)    ((h)->devId)
#else
    #define TI_HASH_DEVID(h)    INVALID_DEVID
#endif

static int tiHashCopy(wolfssl_TI_Hash* src, wolfssl_TI_Hash* dst)
{
    if (src == NULL || dst == NULL) return BAD_FUNC_ARG;
#ifdef WOLF_CRYPTO_CB
    dst->devId = src->devId;
#endif
    return tiHashCopyBuf((TiHashBuf*)src, (TiHashBuf*)dst);
}

/* ======================================================================== */
/* MD5                                                                      */
/* ======================================================================== */

#if !defined(NO_MD5)

int wc_InitMd5_ex(Md5* md5, void* heap, int devId)
{
    (void)heap;
    return tiHashInit((wolfssl_TI_Hash*)md5, devId);
}

int wc_InitMd5(Md5* md5) { return wc_InitMd5_ex(md5, NULL, INVALID_DEVID); }

int wc_Md5Update(Md5* md5, const byte* data, word32 len)
{
    return hashUpdate((TiHashBuf*)md5, data, len, DTHE_SHA_ALGO_MD5);
}

int wc_Md5Final(Md5* md5, byte* hash)
{
    return tiHashFinal((TiHashBuf*)md5, hash, MD5_DIGEST_SIZE,
                       DTHE_SHA_ALGO_MD5);
}

int wc_Md5GetHash(Md5* md5, byte* hash)
{
    return tiHashGetHash((TiHashBuf*)md5, hash, MD5_DIGEST_SIZE,
                         DTHE_SHA_ALGO_MD5);
}

int wc_Md5Copy(Md5* src, Md5* dst)
{
    return tiHashCopy((wolfssl_TI_Hash*)src, (wolfssl_TI_Hash*)dst);
}

int wc_Md5Hash(const byte* data, word32 len, byte* hash)
{
    return shaOneShot(data, len, hash, MD5_DIGEST_SIZE, DTHE_SHA_ALGO_MD5);
}

void wc_Md5Free(Md5* md5) { hashFreeBuf((TiHashBuf*)md5); }

#endif /* !NO_MD5 */

/* ======================================================================== */
/* SHA-1                                                                    */
/* ======================================================================== */

#if !defined(NO_SHA)

int wc_InitSha_ex(Sha* sha, void* heap, int devId)
{
    (void)heap;
    return tiHashInit((wolfssl_TI_Hash*)sha, devId);
}

int wc_InitSha(Sha* sha) { return wc_InitSha_ex(sha, NULL, INVALID_DEVID); }

int wc_ShaUpdate(Sha* sha, const byte* data, word32 len)
{
    return hashUpdate((TiHashBuf*)sha, data, len, DTHE_SHA_ALGO_SHA1);
}

int wc_ShaFinal(Sha* sha, byte* hash)
{
    return tiHashFinal((TiHashBuf*)sha, hash, SHA_DIGEST_SIZE,
                       DTHE_SHA_ALGO_SHA1);
}

int wc_ShaGetHash(Sha* sha, byte* hash)
{
    return tiHashGetHash((TiHashBuf*)sha, hash, SHA_DIGEST_SIZE,
                         DTHE_SHA_ALGO_SHA1);
}

int wc_ShaCopy(Sha* src, Sha* dst)
{
    return tiHashCopy((wolfssl_TI_Hash*)src, (wolfssl_TI_Hash*)dst);
}

int wc_ShaHash(const byte* data, word32 len, byte* hash)
{
    return shaOneShot(data, len, hash, SHA_DIGEST_SIZE, DTHE_SHA_ALGO_SHA1);
}

void wc_ShaFree(Sha* sha) { hashFreeBuf((TiHashBuf*)sha); }

#endif /* !NO_SHA */

/* ======================================================================== */
/* SHA-224                                                                  */
/* ======================================================================== */

#if defined(WOLFSSL_SHA224)

int wc_InitSha224_ex(Sha224* sha224, void* heap, int devId)
{
    (void)heap;
    return tiHashInit((wolfssl_TI_Hash*)sha224, devId);
}

int wc_InitSha224(Sha224* sha224)
{
    return wc_InitSha224_ex(sha224, NULL, INVALID_DEVID);
}

int wc_Sha224Update(Sha224* sha224, const byte* data, word32 len)
{
    return hashUpdate((TiHashBuf*)sha224, data, len,
                      DTHE_SHA_ALGO_SHA224);
}

int wc_Sha224Final(Sha224* sha224, byte* hash)
{
    return tiHashFinal((TiHashBuf*)sha224, hash, SHA224_DIGEST_SIZE,
                       DTHE_SHA_ALGO_SHA224);
}

int wc_Sha224GetHash(Sha224* sha224, byte* hash)
{
    return tiHashGetHash((TiHashBuf*)sha224, hash, SHA224_DIGEST_SIZE,
                         DTHE_SHA_ALGO_SHA224);
}

int wc_Sha224Copy(Sha224* src, Sha224* dst)
{
    return tiHashCopy((wolfssl_TI_Hash*)src, (wolfssl_TI_Hash*)dst);
}

int wc_Sha224Hash(const byte* data, word32 len, byte* hash)
{
    return shaOneShot(data, len, hash, SHA224_DIGEST_SIZE,
                      DTHE_SHA_ALGO_SHA224);
}

void wc_Sha224Free(Sha224* sha224) { hashFreeBuf((TiHashBuf*)sha224); }

int wc_Sha224Reset(Sha224* sha224)
{
    if (sha224 == NULL) return BAD_FUNC_ARG;
    wc_Sha224Free(sha224);
    return wc_InitSha224_ex(sha224, NULL, TI_HASH_DEVID(sha224));
}

#endif /* WOLFSSL_SHA224 */

/* ======================================================================== */
/* SHA-256                                                                  */
/* ======================================================================== */

#if !defined(NO_SHA256)

int wc_InitSha256_ex(Sha256* sha256, void* heap, int devId)
{
    (void)heap;
    return tiHashInit((wolfssl_TI_Hash*)sha256, devId);
}

int wc_InitSha256(Sha256* sha256)
{
    return wc_InitSha256_ex(sha256, NULL, INVALID_DEVID);
}

int wc_Sha256Update(Sha256* sha256, const byte* data, word32 len)
{
    return hashUpdate((TiHashBuf*)sha256, data, len,
                      DTHE_SHA_ALGO_SHA256);
}

int wc_Sha256Final(Sha256* sha256, byte* hash)
{
    return tiHashFinal((TiHashBuf*)sha256, hash, SHA256_DIGEST_SIZE,
                       DTHE_SHA_ALGO_SHA256);
}

int wc_Sha256GetHash(Sha256* sha256, byte* hash)
{
    return tiHashGetHash((TiHashBuf*)sha256, hash, SHA256_DIGEST_SIZE,
                         DTHE_SHA_ALGO_SHA256);
}

int wc_Sha256Copy(Sha256* src, Sha256* dst)
{
    return tiHashCopy((wolfssl_TI_Hash*)src, (wolfssl_TI_Hash*)dst);
}

int wc_Sha256Hash(const byte* data, word32 len, byte* hash)
{
    return shaOneShot(data, len, hash, SHA256_DIGEST_SIZE,
                      DTHE_SHA_ALGO_SHA256);
}

void wc_Sha256Free(Sha256* sha256) { hashFreeBuf((TiHashBuf*)sha256); }

/* Reset: back to the freshly initialized state, keeping the devId (as the
 * sha256.c/sha512.c fallback: Free, then Init_ex). */
int wc_Sha256Reset(Sha256* sha256)
{
    if (sha256 == NULL) return BAD_FUNC_ARG;
    wc_Sha256Free(sha256);
    return wc_InitSha256_ex(sha256, NULL, TI_HASH_DEVID(sha256));
}

#endif /* !NO_SHA256 */

/* ======================================================================== */
/* SHA-384 / SHA-512  (struct wc_Sha512 from sha512.h)                      */
/* ======================================================================== */

#if defined(WOLFSSL_SHA384)

int wc_InitSha384_ex(wc_Sha384* sha, void* heap, int devId)
{
    if (sha == NULL) return BAD_FUNC_ARG;
    if (!wolfSSL_TI_CCMInit()) return WC_HW_E;
    sha->heap = heap;
#ifdef WOLF_CRYPTO_CB
    sha->devId  = devId;
    sha->devCtx = NULL;
#else
    (void)devId;
#endif
    hashInitBuf(TI_SHA512_BUF(sha));
    return 0;
}

int wc_InitSha384(wc_Sha384* sha)
{
    return wc_InitSha384_ex(sha, NULL, INVALID_DEVID);
}

int wc_Sha384Update(wc_Sha384* sha, const byte* data, word32 len)
{
    if (sha == NULL) return BAD_FUNC_ARG;
    return hashUpdate(TI_SHA512_BUF(sha), data, len, DTHE_SHA_ALGO_SHA384);
}

int wc_Sha384Final(wc_Sha384* sha, byte* hash)
{
    if (sha == NULL) return BAD_FUNC_ARG;
    return tiHashFinal(TI_SHA512_BUF(sha), hash, WC_SHA384_DIGEST_SIZE,
                       DTHE_SHA_ALGO_SHA384);
}

int wc_Sha384GetHash(wc_Sha384* sha, byte* hash)
{
    if (sha == NULL) return BAD_FUNC_ARG;
    return tiHashGetHash(TI_SHA512_BUF(sha), hash, WC_SHA384_DIGEST_SIZE,
                         DTHE_SHA_ALGO_SHA384);
}

int wc_Sha384Copy(wc_Sha384* src, wc_Sha384* dst)
{
    if (src == NULL || dst == NULL) return BAD_FUNC_ARG;
    dst->heap = src->heap;
#ifdef WOLF_CRYPTO_CB
    dst->devId  = src->devId;
    dst->devCtx = src->devCtx;
#endif
    return tiHashCopyBuf(TI_SHA512_BUF(src), TI_SHA512_BUF(dst));
}

void wc_Sha384Free(wc_Sha384* sha)
{
    if (sha == NULL) return;
    hashFreeBuf(TI_SHA512_BUF(sha));
}

int wc_Sha384Reset(wc_Sha384* sha)
{
    if (sha == NULL) return BAD_FUNC_ARG;
    wc_Sha384Free(sha);
    return wc_InitSha384_ex(sha, sha->heap, TI_HASH_DEVID(sha));
}

#endif /* WOLFSSL_SHA384 */

#if defined(WOLFSSL_SHA512)

int wc_InitSha512_ex(wc_Sha512* sha, void* heap, int devId)
{
    if (sha == NULL) return BAD_FUNC_ARG;
    if (!wolfSSL_TI_CCMInit()) return WC_HW_E;
    sha->heap = heap;
#ifdef WOLF_CRYPTO_CB
    sha->devId  = devId;
    sha->devCtx = NULL;
#else
    (void)devId;
#endif
    hashInitBuf(TI_SHA512_BUF(sha));
    return 0;
}

int wc_InitSha512(wc_Sha512* sha)
{
    return wc_InitSha512_ex(sha, NULL, INVALID_DEVID);
}

int wc_Sha512Update(wc_Sha512* sha, const byte* data, word32 len)
{
    if (sha == NULL) return BAD_FUNC_ARG;
    return hashUpdate(TI_SHA512_BUF(sha), data, len, DTHE_SHA_ALGO_SHA512);
}

int wc_Sha512Final(wc_Sha512* sha, byte* hash)
{
    if (sha == NULL) return BAD_FUNC_ARG;
    return tiHashFinal(TI_SHA512_BUF(sha), hash, WC_SHA512_DIGEST_SIZE,
                       DTHE_SHA_ALGO_SHA512);
}

int wc_Sha512GetHash(wc_Sha512* sha, byte* hash)
{
    if (sha == NULL) return BAD_FUNC_ARG;
    return tiHashGetHash(TI_SHA512_BUF(sha), hash, WC_SHA512_DIGEST_SIZE,
                         DTHE_SHA_ALGO_SHA512);
}

int wc_Sha512Copy(wc_Sha512* src, wc_Sha512* dst)
{
    if (src == NULL || dst == NULL) return BAD_FUNC_ARG;
    dst->heap = src->heap;
#ifdef WOLF_CRYPTO_CB
    dst->devId  = src->devId;
    dst->devCtx = src->devCtx;
#endif
    return tiHashCopyBuf(TI_SHA512_BUF(src), TI_SHA512_BUF(dst));
}

void wc_Sha512Free(wc_Sha512* sha)
{
    if (sha == NULL) return;
    hashFreeBuf(TI_SHA512_BUF(sha));
}

int wc_Sha512Reset(wc_Sha512* sha)
{
    if (sha == NULL) return BAD_FUNC_ARG;
    wc_Sha512Free(sha);
    return wc_InitSha512_ex(sha, sha->heap, TI_HASH_DEVID(sha));
}

#endif /* WOLFSSL_SHA512 */

/* ------------------------------------------------------------------------ */
/* One-shot hash convenience wrappers                                       */
/* wolfcrypt/src/hash.c omits its own copies of wc_Md5Hash_ex/wc_ShaHash_ex/ */
/* wc_Sha256Hash_ex when WOLFSSL_TI_HASH is defined, expecting the TI port  */
/* to provide them. They go straight to the engine (no buffering, so the    */
/* WOLFSSL_TI_HASH_MAX_BUF limit does not apply).                           */
/* ------------------------------------------------------------------------ */
#if !defined(NO_MD5)
int wc_Md5Hash_ex(const byte* data, word32 len, byte* hash,
    void* heap, int devId)
{
    (void)heap; (void)devId;
    return wc_Md5Hash(data, len, hash);
}
#endif /* !NO_MD5 */

#if !defined(NO_SHA)
int wc_ShaHash_ex(const byte* data, word32 len, byte* hash,
    void* heap, int devId)
{
    (void)heap; (void)devId;
    return wc_ShaHash(data, len, hash);
}
#endif /* !NO_SHA */

#if !defined(NO_SHA256)
int wc_Sha256Hash_ex(const byte* data, word32 len, byte* hash,
    void* heap, int devId)
{
    (void)heap; (void)devId;
    return wc_Sha256Hash(data, len, hash);
}
#endif /* !NO_SHA256 */

#ifdef __cplusplus
    } /* extern "C" */
#endif

#endif /* WOLFSSL_TI_HASH */
