/* port/ti/ti-hmac.c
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

#if defined(WOLFSSL_TI_HASH) && !defined(NO_HMAC)

#ifdef __cplusplus
    extern "C" {
#endif

#include <limits.h>
#include <stdint.h>

#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/md5.h>
#include <wolfssl/wolfcrypt/sha.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/sha512.h>
#include <wolfssl/wolfcrypt/port/ti/ti-ccm.h>
#include "ti-am26xx.h"
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/logging.h>
#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/cryptocb.h>
#endif
#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#include <security_common/drivers/crypto/dthe/dthe.h>
#include <security_common/drivers/crypto/dthe/dthe_sha.h>
#include <drivers/soc.h>

/* ------------------------------------------------------------------------ */
/* Design (decision 5 / B19)                                                */
/*                                                                          */
/* Hardware HMAC (DTHE_HMACSHA_compute) is only validated by TI for         */
/* SHA-256 and SHA-512, so it is used for those two. MD5, SHA-1, SHA-224    */
/* and SHA-384 are composed per RFC 2104 from the DTHE one-shot hash:       */
/*     H((K ^ opad) || H((K ^ ipad) || msg))                                */
/* The message is buffered until Final in both cases (the DTHE driver has a */
/* single global hash context and cannot interleave streams). For the       */
/* generic path the first block of the buffer is reserved for the ipad.     */
/* The buffered message is limited by the DTHE per-call limit (4194303      */
/* bytes for SHA-256, 8388607 for the others, including the ipad block on   */
/* the generic path); Update beyond that returns BUFFER_E. Unlike plain     */
/* hashing, WOLFSSL_TI_HASH_MAX_BUF does not apply here (TLS record MACs    */
/* are larger than 4 KB); the heap size is the practical limit.             */
/* ------------------------------------------------------------------------ */

/* DTHE_SHA_compute()/DTHE_HMACSHA_compute() input limits (dthe_sha.c) */
#define TI_SHA256_MAX_LEN   4194303U
#define TI_SHA512_MAX_LEN   8388607U

#define TI_HMAC_MAX_BLOCK   128U     /* SHA-384/512 block size */
#define TI_HMAC_MAX_DIGEST  64U

typedef struct {
    byte   *msg;
    word32 used;
    word32 len;
} TiHmacBuf;

static void hmacBufInit(TiHmacBuf *b)
{
    b->msg  = NULL;
    b->used = 0;
    b->len  = 0;
}

static int hmacBufUpdate(TiHmacBuf *b, const byte* data, word32 dataSz,
                         word32 maxSz)
{
    byte  *p;
    word32 newSz, cap;

    if (b == NULL) return BAD_FUNC_ARG;
    if (dataSz == 0) return 0;
    if (data == NULL || !WC_SAFE_SUM_WORD32(b->used, dataSz, newSz))
        return BAD_FUNC_ARG;
    if (newSz > maxSz) return BUFFER_E;

    if (b->len < newSz) {
        cap = b->len * 2U;
        if (cap < b->len || cap > maxSz) cap = maxSz;   /* overflow / cap */
        if (cap < 128U) cap = 128U;
        if (cap < newSz) cap = newSz;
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

static void hmacBufFree(TiHmacBuf *b)
{
    if (b == NULL) return;
    if (b->msg != NULL) {
        /* the generic path keeps K ^ ipad in the first block */
        wc_ForceZero(b->msg, b->len);
        XFREE(b->msg, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    b->msg  = NULL;
    b->used = 0;
    b->len  = 0;
}

/* ------------------------------------------------------------------------ */
/* HMAC context stored in Hmac::heap                                        */
/* ------------------------------------------------------------------------ */
typedef struct {
    TiHmacBuf msg;
    byte      rawKey[TI_HMAC_MAX_BLOCK];  /* key, hashed if > block, zero-padded
                                           * logically to blockSize */
    word32    rawKeySz;
    word32    maxMsg;                     /* DTHE limit for the buffer */
    uint32_t  algoType;
    byte      blockSize;
    byte      useHwHmac;                  /* 1: SHA-256/512, 0: generic */
} TiHmacCtx;

/* ------------------------------------------------------------------------ */
/* Helper: map wolfSSL HMAC type to DTHE SHA algorithm                      */
/* ------------------------------------------------------------------------ */
static int HmacTypeToAlgo(int macType, uint32_t *algo, byte *blockSz)
{
    switch (macType) {
    #if !defined(NO_MD5)
        case WC_MD5:     *algo = DTHE_SHA_ALGO_MD5;    *blockSz = 64;  return 0;
    #endif
    #if !defined(NO_SHA)
        case WC_SHA:     *algo = DTHE_SHA_ALGO_SHA1;    *blockSz = 64;  return 0;
    #endif
    #if defined(WOLFSSL_SHA224)
        case WC_SHA224:  *algo = DTHE_SHA_ALGO_SHA224;  *blockSz = 64;  return 0;
    #endif
    #if !defined(NO_SHA256)
        case WC_SHA256:  *algo = DTHE_SHA_ALGO_SHA256;  *blockSz = 64;  return 0;
    #endif
    #if defined(WOLFSSL_SHA384)
        case WC_SHA384:  *algo = DTHE_SHA_ALGO_SHA384;  *blockSz = 128; return 0;
    #endif
    #if defined(WOLFSSL_SHA512)
        case WC_SHA512:  *algo = DTHE_SHA_ALGO_SHA512;  *blockSz = 128; return 0;
    #endif
        default:         return BAD_FUNC_ARG;
    }
}

/* ------------------------------------------------------------------------ */
/* Helper: digest size for a DTHE SHA algorithm                             */
/* ------------------------------------------------------------------------ */
static word32 algoDigestSz(uint32_t algoType)
{
    switch (algoType) {
        case DTHE_SHA_ALGO_MD5:    return 16;
        case DTHE_SHA_ALGO_SHA1:   return 20;
        case DTHE_SHA_ALGO_SHA224: return 28;
        case DTHE_SHA_ALGO_SHA256: return 32;
        case DTHE_SHA_ALGO_SHA384: return 48;
        case DTHE_SHA_ALGO_SHA512: return 64;
        default:                   return 0;
    }
}

static word32 algoMaxLen(uint32_t algoType)
{
    return (algoType == DTHE_SHA_ALGO_SHA256) ? TI_SHA256_MAX_LEN
                                              : TI_SHA512_MAX_LEN;
}

/* ------------------------------------------------------------------------ */
/* Helper: DTHE one-shot hash (plain SHA). Resets the driver on failure.    */
/* ------------------------------------------------------------------------ */
static int hmacHashOneShot(uint32_t algo, const byte* data, word32 dataSz,
                           byte* digest)
{
    DTHE_SHA_Params p;
    DTHE_Handle h;
    byte*    tmp   = NULL;
    uint32_t dummy = 0;
    uint32_t rc;

    if (dataSz > algoMaxLen(algo)) return BUFFER_E;
    if (!wolfSSL_TI_CCMInit()) return WC_HW_E;
    h = (DTHE_Handle)wolfSSL_TI_getDtheHandle();
    if (h == NULL) return WC_HW_E;

    if (dataSz > 0 && (((uintptr_t)data & 3U) != 0U)) {
        tmp = (byte*)XMALLOC(dataSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (tmp == NULL) return MEMORY_E;
        XMEMCPY(tmp, data, dataSz);
        data = tmp;
    }
    if (dataSz == 0)
        data = (const byte*)&dummy;

    XMEMSET(&p, 0, sizeof(p));
    p.algoType      = algo;
    p.ptrDataBuffer = (uint32_t*)(uintptr_t)SOC_virtToPhy((void*)data);
    p.dataLenBytes  = dataSz;

    wolfSSL_TI_lockCCM();
    rc = DTHE_SHA_compute(h, &p, TRUE);
    if (rc != DTHE_SHA_RETURN_SUCCESS)
        (void)DTHE_SHA_open(h);          /* B16: clear "in progress" flag */
    wolfSSL_TI_unlockCCM();

    if (tmp != NULL) {
        wc_ForceZero(tmp, dataSz);
        XFREE(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    if (rc != DTHE_SHA_RETURN_SUCCESS) return WC_HW_E;

    XMEMCPY(digest, p.digest, algoDigestSz(algo));
    return 0;
}

/* ------------------------------------------------------------------------ */
/* Generic path: reserve the ipad block at the start of the buffer          */
/* ------------------------------------------------------------------------ */
static int hmacEnsurePrefix(TiHmacCtx* ctx)
{
    byte zero[TI_HMAC_MAX_BLOCK];
    int ret = 0;

    if (!ctx->useHwHmac && ctx->msg.used == 0) {
        XMEMSET(zero, 0, sizeof(zero));
        ret = hmacBufUpdate(&ctx->msg, zero, ctx->blockSize, ctx->maxMsg);
    }
    return ret;
}

/* ------------------------------------------------------------------------ */
/* wc_HmacSetKey                                                            */
/* ------------------------------------------------------------------------ */
int wc_HmacSetKey(Hmac* hmac, int type, const byte* key, word32 length)
{
    TiHmacCtx *ctx;
    uint32_t algo;
    byte blk;
    int ret;

    if (hmac == NULL) return BAD_FUNC_ARG;
    if (key == NULL && length != 0) return BAD_FUNC_ARG;
    if (HmacTypeToAlgo(type, &algo, &blk) != 0) return BAD_FUNC_ARG;
    if (!wolfSSL_TI_CCMInit()) return WC_HW_E;

    if (hmac->heap != NULL) {
        wc_HmacFree(hmac);          /* frees the previous TiHmacCtx */
    }

    ctx = (TiHmacCtx*)XMALLOC(sizeof(TiHmacCtx), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (ctx == NULL) return MEMORY_E;
    XMEMSET(ctx, 0, sizeof(*ctx));
    hmacBufInit(&ctx->msg);

    ctx->algoType  = algo;
    ctx->blockSize = blk;
    ctx->maxMsg    = algoMaxLen(algo);
    ctx->useHwHmac = (algo == DTHE_SHA_ALGO_SHA256 ||
                      algo == DTHE_SHA_ALGO_SHA512) ? 1 : 0;

    if (length > blk) {
        /* RFC 2104: keys longer than the block size are hashed first */
        ret = hmacHashOneShot(algo, key, length, ctx->rawKey);
        if (ret != 0) {
            wc_ForceZero(ctx, sizeof(*ctx));
            XFREE(ctx, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            return ret;
        }
        ctx->rawKeySz = algoDigestSz(algo);
    }
    else {
        ctx->rawKeySz = length;
        if (length > 0)
            XMEMCPY(ctx->rawKey, key, length);
    }

    hmac->heap      = ctx;
    hmac->macType   = (byte)type;
    hmac->innerHashKeyed = WC_HMAC_INNER_HASH_KEYED_DEV;
    return 0;
}

/* ------------------------------------------------------------------------ */
/* wc_HmacUpdate                                                            */
/* ------------------------------------------------------------------------ */
int wc_HmacUpdate(Hmac* hmac, const byte* msg, word32 length)
{
    TiHmacCtx *ctx;
    int ret;

    if (hmac == NULL || hmac->heap == NULL) return BAD_FUNC_ARG;
    ctx = (TiHmacCtx*)hmac->heap;
    if (length == 0) return 0;
    ret = hmacEnsurePrefix(ctx);
    if (ret != 0) return ret;
    return hmacBufUpdate(&ctx->msg, msg, length, ctx->maxMsg);
}

/* ------------------------------------------------------------------------ */
/* wc_HmacFinal                                                             */
/* ------------------------------------------------------------------------ */
static int hmacFinalHw(TiHmacCtx* ctx, byte* hash)
{
    DTHE_SHA_Params p;
    DTHE_Handle h;
    uint32_t dummy = 0;
    uint32_t rc;
    byte*    tmp = NULL;
    const byte* data = ctx->msg.msg;

    if (!wolfSSL_TI_CCMInit()) return WC_HW_E;
    h = (DTHE_Handle)wolfSSL_TI_getDtheHandle();
    if (h == NULL) return WC_HW_E;

    if (ctx->msg.used == 0)
        data = (const byte*)&dummy;
    else if (((uintptr_t)data & 3U) != 0U) {   /* heap data: not expected */
        tmp = (byte*)XMALLOC(ctx->msg.used, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (tmp == NULL) return MEMORY_E;
        XMEMCPY(tmp, data, ctx->msg.used);
        data = tmp;
    }

    XMEMSET(&p, 0, sizeof(p));
    p.algoType      = ctx->algoType;
    p.ptrDataBuffer = (uint32_t*)(uintptr_t)SOC_virtToPhy((void*)data);
    p.dataLenBytes  = ctx->msg.used;
    p.ptrKey        = (uint32_t*)ctx->rawKey;
    p.keySize       = ctx->rawKeySz;

    wolfSSL_TI_lockCCM();
    rc = DTHE_HMACSHA_compute(h, &p);
    if (rc != DTHE_SHA_RETURN_SUCCESS)
        (void)DTHE_SHA_open(h);          /* B16 */
    wolfSSL_TI_unlockCCM();

    if (tmp != NULL) {
        wc_ForceZero(tmp, ctx->msg.used);
        XFREE(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    if (rc != DTHE_SHA_RETURN_SUCCESS) {
        wc_ForceZero(&p, sizeof(p));
        return WC_HW_E;
    }
    XMEMCPY(hash, p.digest, algoDigestSz(ctx->algoType));
    wc_ForceZero(&p, sizeof(p));
    return 0;
}

static int hmacFinalGeneric(TiHmacCtx* ctx, byte* hash)
{
    byte   outer[TI_HMAC_MAX_BLOCK + TI_HMAC_MAX_DIGEST];
    byte   inner[TI_HMAC_MAX_DIGEST];
    word32 blk = ctx->blockSize;
    word32 dsz = algoDigestSz(ctx->algoType);
    word32 i;
    int ret;

    ret = hmacEnsurePrefix(ctx);          /* empty message: ipad block only */
    if (ret != 0) return ret;

    /* inner = H((K ^ ipad) || msg) */
    for (i = 0; i < blk; i++)
        ctx->msg.msg[i] = (byte)((i < ctx->rawKeySz ? ctx->rawKey[i] : 0) ^ 0x36);
    ret = hmacHashOneShot(ctx->algoType, ctx->msg.msg, ctx->msg.used, inner);
    if (ret == 0) {
        /* out = H((K ^ opad) || inner) */
        for (i = 0; i < blk; i++)
            outer[i] = (byte)((i < ctx->rawKeySz ? ctx->rawKey[i] : 0) ^ 0x5c);
        XMEMCPY(outer + blk, inner, dsz);
        ret = hmacHashOneShot(ctx->algoType, outer, blk + dsz, inner);
        if (ret == 0)
            XMEMCPY(hash, inner, dsz);
    }
    wc_ForceZero(outer, sizeof(outer));
    wc_ForceZero(inner, sizeof(inner));
    return ret;
}

int wc_HmacFinal(Hmac* hmac, byte* hash)
{
    TiHmacCtx *ctx;
    int ret;

    if (hmac == NULL || hmac->heap == NULL || hash == NULL)
        return BAD_FUNC_ARG;
    ctx = (TiHmacCtx*)hmac->heap;

    if (ctx->useHwHmac)
        ret = hmacFinalHw(ctx, hash);
    else
        ret = hmacFinalGeneric(ctx, hash);

    /* The key stays set (wolfSSL allows a new Update/Final cycle). */
    hmacBufFree(&ctx->msg);
    return ret;
}

/* ------------------------------------------------------------------------ */
/* wc_HmacInit                                                              */
/* ------------------------------------------------------------------------ */
int wc_HmacInit(Hmac* hmac, void* heap, int devId)
{
    if (hmac == NULL) return BAD_FUNC_ARG;
    XMEMSET(hmac, 0, sizeof(*hmac));
    hmac->heap = NULL;
    (void)heap;
#ifdef WOLF_CRYPTO_CB
    hmac->devId = devId;
#else
    (void)devId;
#endif
    return 0;
}

/* ------------------------------------------------------------------------ */
/* wc_HmacCopy                                                              */
/* ------------------------------------------------------------------------ */
int wc_HmacCopy(Hmac* src, Hmac* dst)
{
    TiHmacCtx *sc, *dc;
    int ret;

    if (src == NULL || dst == NULL) return BAD_FUNC_ARG;
    if (src->heap == NULL) { XMEMSET(dst, 0, sizeof(*dst)); return 0; }

    sc = (TiHmacCtx*)src->heap;
    dc = (TiHmacCtx*)XMALLOC(sizeof(TiHmacCtx), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (dc == NULL) return MEMORY_E;
    XMEMCPY(dc, sc, sizeof(TiHmacCtx));

    hmacBufInit(&dc->msg);
    if (sc->msg.msg != NULL && sc->msg.used > 0) {
        ret = hmacBufUpdate(&dc->msg, sc->msg.msg, sc->msg.used, sc->maxMsg);
        if (ret != 0) {
            hmacBufFree(&dc->msg);
            wc_ForceZero(dc, sizeof(*dc));
            XFREE(dc, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            return ret;
        }
    }

    XMEMCPY(dst, src, sizeof(*dst));
    dst->heap = dc;
    return 0;
}

/* ------------------------------------------------------------------------ */
/* wc_HmacFree                                                              */
/* ------------------------------------------------------------------------ */
void wc_HmacFree(Hmac* hmac)
{
    if (hmac) {
        TiHmacCtx *ctx = (TiHmacCtx*)hmac->heap;
        if (ctx) {
            hmacBufFree(&ctx->msg);
            wc_ForceZero(ctx, sizeof(*ctx));       /* contains the HMAC key */
            XFREE(ctx, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
        hmac->heap = NULL;
    }
}

/* ------------------------------------------------------------------------ */
/* wc_HmacSizeByType                                                        */
/* ------------------------------------------------------------------------ */
int wc_HmacSizeByType(int type)
{
    switch (type) {
    #if !defined(NO_MD5)
        case WC_MD5:     return WC_MD5_DIGEST_SIZE;
    #endif
    #if !defined(NO_SHA)
        case WC_SHA:     return WC_SHA_DIGEST_SIZE;
    #endif
    #if defined(WOLFSSL_SHA224)
        case WC_SHA224:  return WC_SHA224_DIGEST_SIZE;
    #endif
    #if !defined(NO_SHA256)
        case WC_SHA256:  return WC_SHA256_DIGEST_SIZE;
    #endif
    #if defined(WOLFSSL_SHA384)
        case WC_SHA384:  return WC_SHA384_DIGEST_SIZE;
    #endif
    #if defined(WOLFSSL_SHA512)
        case WC_SHA512:  return WC_SHA512_DIGEST_SIZE;
    #endif
        default:         return BAD_FUNC_ARG;   /* as hmac.c */
    }
}

/* ------------------------------------------------------------------------ */
/* _InitHmac                                                                */
/* ------------------------------------------------------------------------ */
int _InitHmac(Hmac* hmac, int type, void* heap)
{
    (void)hmac; (void)type; (void)heap;
    return 0;
}

/* ------------------------------------------------------------------------ */
/* _HmacInitIOHashes                                                        */
/* ------------------------------------------------------------------------ */
int _HmacInitIOHashes(Hmac* hmac)
{
    (void)hmac;
    return 0;
}

/* ------------------------------------------------------------------------ */
/* wc_HmacSetKey_ex                                                         */
/* ------------------------------------------------------------------------ */
int wc_HmacSetKey_ex(Hmac* hmac, int type, const byte* key,
                     word32 length, int allowFlag)
{
    (void)allowFlag;
    return wc_HmacSetKey(hmac, type, key, length);
}

/* ------------------------------------------------------------------------ */
/* wolfSSL_GetHmacMaxSize                                                   */
/* ------------------------------------------------------------------------ */
int wolfSSL_GetHmacMaxSize(void)
{
    return WC_MAX_DIGEST_SIZE;
}

/* ------------------------------------------------------------------------ */
/* One-shot HMAC: wc_HmacGenerate(_ex), wc_HmacVerify(_ex)                  */
/* Same behaviour as wolfcrypt/src/hmac.c (which is not built with          */
/* WOLFSSL_TI_HASH): a crypto callback device is offered the whole          */
/* operation first; otherwise Init/SetKey/Update/Final on the DTHE path.    */
/* With a NULL key the caller initialized hmac (key on the device); if no   */
/* device computes the tag, MISSING_KEY.                                    */
/* ------------------------------------------------------------------------ */
int wc_HmacGenerate_ex(Hmac* hmac, int type, byte* out, word32* outSz,
                       const byte* in, word32 inSz,
                       const byte* key, word32 keySz,
                       void* heap, int devId)
{
    int    ret;
    word32 digestSz;
    int    callerCtx = (key == NULL);
#ifdef WOLF_CRYPTO_CB
    const byte noInput = 0;
#endif

    if (hmac == NULL || out == NULL || outSz == NULL ||
            (in == NULL && inSz != 0) || (key == NULL && keySz != 0)) {
        return BAD_FUNC_ARG;
    }

    ret = wc_HmacSizeByType(type);
    if (ret < 0)
        return ret;
    digestSz = (word32)ret;
    if (*outSz < digestSz)
        return BUFFER_E;

#ifdef WOLF_CRYPTO_CB
    hmac->devId = devId;
    #ifndef WOLF_CRYPTO_CB_FIND
    if (devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_Hmac(hmac, type, key, keySz,
                               (in != NULL) ? in : &noInput, inSz, out);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
            if (ret == 0)
                *outSz = digestSz;
            return ret;
        }
    }
#endif

    if (callerCtx) {
    #if defined(WOLF_CRYPTO_CB) && defined(WOLF_PRIVATE_KEY_ID)
        if ((hmac->idLen <= 0) && (hmac->labelLen <= 0))
    #endif
        {
            return MISSING_KEY;
        }
    }

    ret = 0;
    if (!callerCtx)
        ret = wc_HmacInit(hmac, heap, devId);
    if (ret == 0) {
        ret = wc_HmacSetKey(hmac, type, key, keySz);
        if (ret == 0)
            ret = wc_HmacUpdate(hmac, in, inSz);
        if (ret == 0)
            ret = wc_HmacFinal(hmac, out);
        if (!callerCtx)
            wc_HmacFree(hmac);
    }
    if (ret == 0)
        *outSz = digestSz;

    return ret;
}

int wc_HmacGenerate(int type, byte* out, word32* outSz,
                    const byte* in, word32 inSz,
                    const byte* key, word32 keySz)
{
    int ret;
    const byte emptyKey = 0;
    WC_DECLARE_VAR(hmac, Hmac, 1, 0);

    /* No caller context: a NULL key is a key of zero length. */
    if (key == NULL && keySz == 0)
        key = &emptyKey;

    WC_ALLOC_VAR_EX(hmac, Hmac, 1, NULL, DYNAMIC_TYPE_HMAC,
        return MEMORY_E);

    ret = wc_HmacGenerate_ex(hmac, type, out, outSz, in, inSz, key, keySz,
                             NULL, INVALID_DEVID);

    WC_FREE_VAR_EX(hmac, NULL, DYNAMIC_TYPE_HMAC);

    return ret;
}

/* checkSz must be the digest size of type. 0 when the tag matches,
 * MAC_CMP_FAILED_E when it does not. */
int wc_HmacVerify_ex(Hmac* hmac, int type, const byte* check, word32 checkSz,
                     const byte* in, word32 inSz,
                     const byte* key, word32 keySz,
                     void* heap, int devId)
{
    int    ret;
    byte   tag[WC_MAX_DIGEST_SIZE];
    word32 tagSz = sizeof(tag);

    if (check == NULL)
        return BAD_FUNC_ARG;

    ret = wc_HmacSizeByType(type);
    if (ret < 0)
        return ret;
    if (checkSz != (word32)ret)
        return BAD_FUNC_ARG;

    XMEMSET(tag, 0, sizeof(tag));
    ret = wc_HmacGenerate_ex(hmac, type, tag, &tagSz, in, inSz, key, keySz,
                             heap, devId);
    if (ret == 0 && ConstantCompare(check, tag, (int)checkSz) != 0)
        ret = MAC_CMP_FAILED_E;

    ForceZero(tag, sizeof(tag));

    return ret;
}

int wc_HmacVerify(int type, const byte* check, word32 checkSz,
                  const byte* in, word32 inSz,
                  const byte* key, word32 keySz)
{
    int ret;
    const byte emptyKey = 0;
    WC_DECLARE_VAR(hmac, Hmac, 1, 0);

    if (key == NULL && keySz == 0)
        key = &emptyKey;

    WC_ALLOC_VAR_EX(hmac, Hmac, 1, NULL, DYNAMIC_TYPE_HMAC,
        return MEMORY_E);

    ret = wc_HmacVerify_ex(hmac, type, check, checkSz, in, inSz, key, keySz,
                           NULL, INVALID_DEVID);

    WC_FREE_VAR_EX(hmac, NULL, DYNAMIC_TYPE_HMAC);

    return ret;
}

#ifdef __cplusplus
    } /* extern "C" */
#endif

#endif /* WOLFSSL_TI_HASH && !NO_HMAC */