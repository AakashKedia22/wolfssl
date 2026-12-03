/* port/ti-am26xx/ti-ecc.c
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

#if defined(WOLFSSL_TI_ECC) && defined(HAVE_ECC)

#ifdef __cplusplus
    extern "C" {
#endif

#include <stdint.h>

#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/wolfmath.h>
#include <wolfssl/wolfcrypt/cryptocb.h>
#include <wolfssl/wolfcrypt/asn.h>

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#include <security_common/drivers/crypto/asym_crypt.h>
#include <modules/ecdsa/ecdsa.h>

/* PKA ECC through WOLF_CRYPTO_CB:
 *  - ECDSA sign / verify (the DER APIs wc_ecc_sign_hash / wc_ecc_verify_hash
 *    and everything layered on them),
 *  - ECDH shared secret (wc_ecc_shared_secret),
 *  - key generation (d from wolfSSL's DRBG via wc_ecc_gen_k, Q = d*G on the
 *    PKA) and public key derivation (wc_ecc_make_pub).
 * Key checks (EC_CHECK_PUB_KEY): range and point-on-curve in mp_int
 * arithmetic here, d*G == Q on the PKA.
 * Not offloaded (software): the mp_int r,s *_ex APIs, RSA keygen (not implemented in TIFS), and the TIFS
 * hardware private key generation / driver-chosen nonce (raw TRNG, bypasses
 * the DRBG). The callback runs BEFORE wolfSSL's own argument checks for ECDH
 * and keygen, so the relevant checks are replicated here; anything unusual
 * returns CRYPTOCB_UNAVAILABLE so software handles (and reports) it. */

#ifndef WOLFSSL_TI_ECC_SIGN_RETRIES
    #define WOLFSSL_TI_ECC_SIGN_RETRIES 8
#endif

#define TI_ECC_MAX_BYTES  EC_PARAM_MAXLEN       /* 68, independent of wolfSSL */
#define TI_ECC_BN_WORDS   ECDSA_MAX_LENGTH      /* 18 incl. length word */

/* ---- curve table ---- */

static const struct {
    int      wcId;
    uint32_t tiId;
} tiEccCurves[] = {
    { ECC_SECP256R1,        8U },
    { ECC_SECP384R1,       10U },
    { ECC_SECP521R1,       11U },
    { ECC_BRAINPOOLP512R1,  6U }   /* only if wolfSSL enables the curve */
};

typedef struct {
    struct AsymCrypt_ECPrimeCurveP cp;
    word32   words;        /* cp.prime[0] */
    word32   orderBits;    /* ECDSA_primeCurve.orderBitlen */
    word32   bytes;        /* key->dp->size */
    uint32_t curveType;    /* passed through, ignored by the driver */
} TiEccCurve;

/* Copy one TIFS curve parameter by its own length (the TIFS arrays are not
 * all prime[0]+1 words long) into a zero-filled driver array. */
static int tiEccCopyBn(uint32_t* dst, const uint32_t* src)
{
    if (src == NULL || src[0] == 0U || src[0] > TI_ECC_BN_WORDS - 1U)
        return BAD_FUNC_ARG;

    XMEMSET(dst, 0, TI_ECC_BN_WORDS * sizeof(uint32_t));
    XMEMCPY(dst, src, (src[0] + 1U) * sizeof(uint32_t));
    return 0;
}

/* Ecdsa_getPrimeCurve() now goes through FIH (fault injection hardening)
 * with TRNG reads on every call, so the resolved curve is cached per table
 * entry. The data is constant; a concurrent first fill writes identical
 * bytes and `valid` is set last. */
static struct {
    TiEccCurve c;
    int        valid;
} tiEccCache[sizeof(tiEccCurves) / sizeof(tiEccCurves[0])];

static int tiEccLoadCurve(const ecc_key* key, TiEccCurve* c)
{
    ECDSA_primeCurve raw;
    size_t i;
    int ret;

    if (key->dp == NULL)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    for (i = 0; i < sizeof(tiEccCurves) / sizeof(tiEccCurves[0]); i++) {
        if (tiEccCurves[i].wcId == key->dp->id)
            break;
    }
    if (i == sizeof(tiEccCurves) / sizeof(tiEccCurves[0]))
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    if (tiEccCache[i].valid) {
        XMEMCPY(c, &tiEccCache[i].c, sizeof(*c));
        return 0;
    }

    if (Ecdsa_getPrimeCurve(tiEccCurves[i].tiId, &raw) !=
            ECDSA_RETURN_SUCCESS)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    XMEMSET(&c->cp, 0, sizeof(c->cp));
    ret = tiEccCopyBn(c->cp.prime, raw.prime);
    if (ret == 0) ret = tiEccCopyBn(c->cp.order, raw.order);
    if (ret == 0) ret = tiEccCopyBn(c->cp.a, raw.A);
    if (ret == 0) ret = tiEccCopyBn(c->cp.b, raw.B);
    if (ret == 0) ret = tiEccCopyBn(c->cp.g.x, raw.gX);
    if (ret == 0) ret = tiEccCopyBn(c->cp.g.y, raw.gY);
    if (ret != 0)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    c->words     = c->cp.prime[0];
    c->orderBits = raw.orderBitlen;
    c->bytes     = (word32)key->dp->size;
    c->curveType = (uint32_t)raw.curveType;

    /* Driver preconditions (size, order[0] == size) and consistency with the
     * wolfSSL curve. */
    if (c->words <= 2U || c->words > TI_ECC_BN_WORDS - 1U ||
            c->cp.order[0] != c->words ||
            c->bytes == 0U || c->bytes > TI_ECC_MAX_BYTES ||
            wolfSSL_TI_PkaWords(c->bytes) != c->words ||
            (c->orderBits + 7U) / 8U != c->bytes)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    XMEMCPY(&tiEccCache[i].c, c, sizeof(*c));
    tiEccCache[i].valid = 1;
    return 0;
}

/* ---- helpers ---- */

/* Digest -> bigint per FIPS 186-4 6.4: leftmost orderBits bits (right shift
 * for a non byte-aligned order, never masking). */
static void tiEccHashToBigInt(const byte* hash, word32 hashLen,
                              const TiEccCurve* c, uint32_t* out)
{
    byte e[TI_ECC_MAX_BYTES];
    word32 len = (hashLen < c->bytes) ? hashLen : c->bytes;

    XMEMCPY(e, hash, len);
    if (8U * hashLen > c->orderBits) {
        /* 0..7; non-zero only for P-521 with digests of 66+ bytes */
        word32 shift = 8U * len - c->orderBits;
        if (shift != 0U && shift < 8U && len > 0U) {
            word32 i;
            for (i = len - 1U; i > 0U; i--)
                e[i] = (byte)((e[i] >> shift) | (e[i - 1U] << (8U - shift)));
            e[0] = (byte)(e[0] >> shift);
        }
    }
    wolfSSL_TI_PkaBytesToBigInt(e, len, c->words, out);
    ForceZero(e, sizeof(e));
}

/* Strip leading zero bytes of in, then left-pad into out[outLen].
 * Returns BUFFER_E if the value does not fit. */
static int tiEccNormalize(const byte* in, word32 inLen, byte* out,
                          word32 outLen)
{
    while (inLen > 0U && in[0] == 0U) {
        in++;
        inLen--;
    }
    if (inLen > outLen)
        return BUFFER_E;
    XMEMSET(out, 0, outLen);
    XMEMCPY(out + (outLen - inLen), in, inLen);
    return 0;
}

static int tiEccIsZero(const byte* buf, word32 len)
{
    word32 i;
    byte acc = 0;

    for (i = 0; i < len; i++)
        acc |= buf[i];
    return acc == 0;
}

/* ---- sign ---- */

#ifdef HAVE_ECC_SIGN
static int tiEccSign(const byte* in, word32 inLen, byte* out, word32* outLen,
                     WC_RNG* rng, ecc_key* key)
{
    TiEccCurve c;
    uint32_t privBn[TI_ECC_BN_WORDS];
    uint32_t kBn[TI_ECC_BN_WORDS];
    uint32_t hBn[TI_ECC_BN_WORDS];
    struct AsymCrypt_ECDSASig sig;
    byte rB[TI_ECC_MAX_BYTES];
    byte sB[TI_ECC_MAX_BYTES];
    mp_int kMp;                 /* full size: wc_ecc_gen_k reads size+8 bytes */
    mp_int orderMp;
    mp_int* priv;
    AsymCrypt_Handle h = NULL;
    int ret;
    int i;
    int mpInit = 0;
    int sigOk = 0;

    if (in == NULL || out == NULL || outLen == NULL || key == NULL ||
            rng == NULL)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    if (key->type != ECC_PRIVATEKEY && key->type != ECC_PRIVATEKEY_ONLY)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    /* Deterministic and preset-k signing stay in software. */
#if defined(WOLFSSL_ECDSA_DETERMINISTIC_K) || \
    defined(WOLFSSL_ECDSA_DETERMINISTIC_K_VARIANT)
    if (key->deterministic)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
#endif
#if defined(WOLFSSL_ECDSA_SET_K) || defined(WOLFSSL_ECDSA_SET_K_ONE_LOOP) || \
    defined(WOLFSSL_ECDSA_DETERMINISTIC_K) || \
    defined(WOLFSSL_ECDSA_DETERMINISTIC_K_VARIANT)
    #ifndef WOLFSSL_NO_MALLOC
    if (key->sign_k != NULL)
    #else
    if (key->sign_k_set)
    #endif
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
#endif
#ifndef WC_ALLOW_ECC_ZERO_HASH
    /* software rejects an all-zero digest; let it produce the error */
    if (tiEccIsZero(in, inLen))
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
#endif

    if (tiEccLoadCurve(key, &c) != 0)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    priv = wc_ecc_key_get_priv(key);
    if (priv == NULL || mp_iszero(priv) == MP_YES)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    XMEMSET(&sig, 0, sizeof(sig));
    XMEMSET(privBn, 0, sizeof(privBn));
    XMEMSET(kBn, 0, sizeof(kBn));

    /* All mp / RNG work happens outside the TI lock (D6). */
    ret = mp_init_multi(&kMp, &orderMp, NULL, NULL, NULL, NULL);
    if (ret != MP_OKAY)
        return ret;
    mpInit = 1;

    ret = wolfSSL_TI_PkaBigIntToMp(c.cp.order, &orderMp);
    if (ret == 0 &&
            wolfSSL_TI_PkaMpToBigInt(priv, c.words, privBn,
                                     TI_ECC_BN_WORDS) != 0)
        ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE); /* priv larger than field */
    if (ret == 0)
        tiEccHashToBigInt(in, inLen, &c, hBn);
    if (ret == 0) {
        h = (AsymCrypt_Handle)wolfSSL_TI_getAsymCryptHandle();
        if (h == NULL)
            ret = WC_HW_E;
    }

    for (i = 0; ret == 0 && i < WOLFSSL_TI_ECC_SIGN_RETRIES; i++) {
        AsymCrypt_Return_t st;

        /* k in [1, n-1], outside the lock */
        ret = wc_ecc_gen_k(rng, (int)c.bytes, &kMp, &orderMp);
        if (ret == 0)
            ret = wolfSSL_TI_PkaMpToBigInt(&kMp, c.words, kBn,
                                           TI_ECC_BN_WORDS);
        if (ret != 0)
            break;                      /* RNG / mp error: no retry */

        wolfSSL_TI_lockCCM();
        st = AsymCrypt_ECDSASign(h, &c.cp, privBn, kBn, hBn, &sig,
                                 c.curveType);
        wolfSSL_TI_unlockCCM();
        ForceZero(kBn, sizeof(kBn));

        if (st == ASYM_CRYPT_RETURN_SUCCESS &&
                !wolfSSL_TI_PkaBigIntIsZero(sig.r) &&
                !wolfSSL_TI_PkaBigIntIsZero(sig.s)) {
            sigOk = 1;
            break;
        }
        ret = WC_HW_E;
        if (i + 1 < WOLFSSL_TI_ECC_SIGN_RETRIES)
            ret = 0;                    /* retry with a fresh k */
    }
    if (ret == 0 && !sigOk)
        ret = WC_HW_E;                  /* no attempt succeeded */

    ForceZero(privBn, sizeof(privBn));
    ForceZero(kBn, sizeof(kBn));
    if (mpInit) {
        mp_forcezero(&kMp);
        mp_clear(&kMp);
        mp_clear(&orderMp);
    }

    if (ret == 0)
        ret = wolfSSL_TI_PkaBigIntToBytes(sig.r, rB, c.bytes);
    if (ret == 0)
        ret = wolfSSL_TI_PkaBigIntToBytes(sig.s, sB, c.bytes);
    if (ret == BUFFER_E)
        ret = WC_HW_E;                  /* result wider than the curve */
    if (ret == 0) {
        /* DER; BUFFER_E if *outLen is too small, like software */
        ret = wc_ecc_rs_raw_to_sig(rB, c.bytes, sB, c.bytes, out, outLen);
    }

    ForceZero(&sig, sizeof(sig));
    ForceZero(hBn, sizeof(hBn));
    ForceZero(rB, sizeof(rB));
    ForceZero(sB, sizeof(sB));
    return ret;
}
#endif /* HAVE_ECC_SIGN */

/* ---- verify ---- */

#ifdef HAVE_ECC_VERIFY
static int tiEccVerify(const byte* sigDer, word32 sigLen, const byte* hash,
                       word32 hashLen, int* res, ecc_key* key)
{
    TiEccCurve c;
    byte rB[TI_ECC_MAX_BYTES + 1U];
    byte sB[TI_ECC_MAX_BYTES + 1U];
    byte ordB[TI_ECC_MAX_BYTES];
    byte rP[TI_ECC_MAX_BYTES];
    byte sP[TI_ECC_MAX_BYTES];
    word32 rLen = (word32)sizeof(rB);
    word32 sLen = (word32)sizeof(sB);
    struct AsymCrypt_ECPoint pub;
    struct AsymCrypt_ECDSASig dsig;
    uint32_t hBn[TI_ECC_BN_WORDS];
    AsymCrypt_Handle h;
    AsymCrypt_Return_t st;

    if (sigDer == NULL || hash == NULL || res == NULL || key == NULL)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    /* Private-only key: derive Q = d*G and cache it in the key, as software
     * verify does (the key becomes ECC_PRIVATEKEY and can then be exported).
     * wc_ecc_make_pub_ex() comes back to the PKA through EC_MAKE_PUB; called
     * before taking the TI lock. */
    if (key->type == ECC_PRIVATEKEY_ONLY) {
        int err = wc_ecc_make_pub_ex(key, NULL, NULL);
        if (err != 0)
            return err;
    }
    if (mp_iszero(key->pubkey.x) == MP_YES ||
            mp_iszero(key->pubkey.y) == MP_YES ||
            mp_isone(key->pubkey.z) != MP_YES)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);   /* need affine pub */
    if (tiEccLoadCurve(key, &c) != 0)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    if (wc_ecc_sig_to_rs(sigDer, sigLen, rB, &rLen, sB, &sLen) != 0)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);   /* bad DER: SW errors */
    if (tiEccNormalize(rB, rLen, rP, c.bytes) != 0 ||
            tiEccNormalize(sB, sLen, sP, c.bytes) != 0)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    if (wolfSSL_TI_PkaBigIntToBytes(c.cp.order, ordB, c.bytes) != 0)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    /* The driver now rejects r == 0 or s == 0 itself, but r,s >= n is still
     * not checked: range-check 1 <= r,s < n here and let software decide the
     * out-of-range cases. */
    if (tiEccIsZero(rP, c.bytes) || tiEccIsZero(sP, c.bytes) ||
            XMEMCMP(rP, ordB, c.bytes) >= 0 ||
            XMEMCMP(sP, ordB, c.bytes) >= 0)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    XMEMSET(&pub, 0, sizeof(pub));
    XMEMSET(&dsig, 0, sizeof(dsig));
    if (wolfSSL_TI_PkaMpToBigInt(key->pubkey.x, c.words, pub.x,
                                 TI_ECC_BN_WORDS) != 0 ||
            wolfSSL_TI_PkaMpToBigInt(key->pubkey.y, c.words, pub.y,
                                     TI_ECC_BN_WORDS) != 0)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);   /* wider than field */
    /* coordinates must be reduced mod p */
    if (wolfSSL_TI_PkaBigIntCmp(pub.x, c.cp.prime) >= 0 ||
            wolfSSL_TI_PkaBigIntCmp(pub.y, c.cp.prime) >= 0)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    wolfSSL_TI_PkaBytesToBigInt(rP, c.bytes, c.words, dsig.r);
    wolfSSL_TI_PkaBytesToBigInt(sP, c.bytes, c.words, dsig.s);
    tiEccHashToBigInt(hash, hashLen, &c, hBn);

    h = (AsymCrypt_Handle)wolfSSL_TI_getAsymCryptHandle();
    if (h == NULL)
        return WC_HW_E;

    *res = 0;
    wolfSSL_TI_lockCCM();
    st = AsymCrypt_ECDSAVerify(h, &c.cp, &pub, &dsig, hBn, c.curveType);
    wolfSSL_TI_unlockCCM();
    /* All driver preconditions were checked above, so FAILURE means the
     * signature is invalid. */
    *res = (st == ASYM_CRYPT_RETURN_SUCCESS) ? 1 : 0;
    return 0;
}
#endif /* HAVE_ECC_VERIFY */

/* ---- point multiply helpers (ECDH / keygen / make-pub) ---- */

/* Scalar must satisfy 1 < d < n (the PKA needs 1 < k and TIFS checks neither
 * bound). `d` is a TI bigint of c->words words. 1 = ok. */
static int tiEccScalarOk(const uint32_t* dBn, const TiEccCurve* c)
{
    static const uint32_t one[2] = { 1U, 1U };

    if (wolfSSL_TI_PkaBigIntIsZero(dBn))
        return 0;
    if (wolfSSL_TI_PkaBigIntCmp(dBn, one) == 0)
        return 0;
    return wolfSSL_TI_PkaBigIntCmp(dBn, c->cp.order) < 0;
}

#ifdef HAVE_ECC_DHE
/* ---- ECDH ---- */

static int tiEccEcdh(ecc_key* privKey, ecc_key* pubKey, byte* out,
                     word32* outLen)
{
    TiEccCurve c;
    uint32_t privBn[TI_ECC_BN_WORDS];
    struct AsymCrypt_ECPoint pub;
    struct AsymCrypt_ECPoint sec;
    byte buf[TI_ECC_MAX_BYTES];
    mp_int* d;
    AsymCrypt_Handle h;
    AsymCrypt_Return_t st;
    int ret;

    if (privKey == NULL || pubKey == NULL || out == NULL || outLen == NULL)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    /* what wc_ecc_shared_secret() checks after the callback */
    if (privKey->type != ECC_PRIVATEKEY &&
            privKey->type != ECC_PRIVATEKEY_ONLY)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    if (wc_ecc_is_valid_idx(privKey->idx) == 0 || privKey->dp == NULL ||
            wc_ecc_is_valid_idx(pubKey->idx) == 0 || pubKey->dp == NULL ||
            privKey->dp->id != pubKey->dp->id)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    /* cofactor multiplication stays in software */
    if (privKey->flags & WC_ECC_FLAG_COFACTOR)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    if (tiEccLoadCurve(privKey, &c) != 0)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    if (*outLen < c.bytes)
        return BUFFER_E;                /* same as software */

    /* peer point: affine, coordinates reduced mod p, and ON THE CURVE (the
     * driver does not check; invalid-curve attacks) */
    if (mp_isone(pubKey->pubkey.z) != MP_YES)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    XMEMSET(&pub, 0, sizeof(pub));
    XMEMSET(&sec, 0, sizeof(sec));
    XMEMSET(privBn, 0, sizeof(privBn));
    if (wolfSSL_TI_PkaMpToBigInt(pubKey->pubkey.x, c.words, pub.x,
                                 TI_ECC_BN_WORDS) != 0 ||
            wolfSSL_TI_PkaMpToBigInt(pubKey->pubkey.y, c.words, pub.y,
                                     TI_ECC_BN_WORDS) != 0 ||
            wolfSSL_TI_PkaBigIntCmp(pub.x, c.cp.prime) >= 0 ||
            wolfSSL_TI_PkaBigIntCmp(pub.y, c.cp.prime) >= 0)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    if (wc_ecc_point_is_on_curve(&pubKey->pubkey,
            wc_ecc_get_curve_idx(privKey->dp->id)) != MP_OKAY)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);   /* SW reports it */

    /* private scalar (honours WOLFSSL_ECC_BLIND_K), 1 < d < n */
    d = wc_ecc_key_get_priv(privKey);
    if (d == NULL || mp_iszero(d) == MP_YES || mp_isneg(d) == MP_YES)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    if (wolfSSL_TI_PkaMpToBigInt(d, c.words, privBn, TI_ECC_BN_WORDS) != 0 ||
            !tiEccScalarOk(privBn, &c)) {
        ForceZero(privBn, sizeof(privBn));
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    h = (AsymCrypt_Handle)wolfSSL_TI_getAsymCryptHandle();
    if (h == NULL) {
        ForceZero(privBn, sizeof(privBn));
        return WC_HW_E;
    }

    wolfSSL_TI_lockCCM();
    st = AsymCrypt_EcdhGenSharedSecret(h, &c.cp, privBn, &pub, &sec,
                                       c.curveType);
    wolfSSL_TI_unlockCCM();

    ret = WC_HW_E;
    if (st == ASYM_CRYPT_RETURN_SUCCESS)
        ret = wolfSSL_TI_PkaBigIntToBytes(sec.x, buf, c.bytes);
    if (ret == BUFFER_E)
        ret = WC_HW_E;                  /* wider than the curve */
    if (ret == 0 && tiEccIsZero(buf, c.bytes))
        ret = WC_HW_E;                  /* x == 0: not a valid result */
    if (ret == 0) {
        XMEMCPY(out, buf, c.bytes);
        *outLen = c.bytes;
    }

    ForceZero(privBn, sizeof(privBn));
    ForceZero(&sec, sizeof(sec));
    ForceZero(buf, sizeof(buf));
    return ret;
}

/* ---- key generation ---- */

static int tiEccMakeKey(WC_RNG* rng, ecc_key* key)
{
    TiEccCurve c;
    uint32_t dBn[TI_ECC_BN_WORDS];
    struct AsymCrypt_ECPoint pub;
    mp_int dMp;                 /* full size: wc_ecc_gen_k reads size+8 bytes */
    mp_int orderMp;
    AsymCrypt_Handle h = NULL;
    AsymCrypt_Return_t st = ASYM_CRYPT_RETURN_FAILURE;
    int ret;
    int i;
    int ok = 0;

    if (key == NULL || rng == NULL)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    /* key->dp is valid (wc_ecc_set_curve ran); eckg.size / curveId may be 0 /
     * ECC_CURVE_DEF, so never use them. */
    if (tiEccLoadCurve(key, &c) != 0)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    XMEMSET(&pub, 0, sizeof(pub));
    XMEMSET(dBn, 0, sizeof(dBn));

    ret = mp_init_multi(&dMp, &orderMp, NULL, NULL, NULL, NULL);
    if (ret != MP_OKAY)
        return ret;

    ret = wolfSSL_TI_PkaBigIntToMp(c.cp.order, &orderMp);
    if (ret == 0) {
        h = (AsymCrypt_Handle)wolfSSL_TI_getAsymCryptHandle();
        if (h == NULL)
            ret = WC_HW_E;
    }

    /* d in [1, n-1] from wolfSSL's RNG, outside the lock. d == 1 is
     * redrawn (the PKA needs 1 < k). */
    for (i = 0; ret == 0 && i < 4; i++) {
        ret = wc_ecc_gen_k(rng, (int)c.bytes, &dMp, &orderMp);
        if (ret == 0)
            ret = wolfSSL_TI_PkaMpToBigInt(&dMp, c.words, dBn,
                                           TI_ECC_BN_WORDS);
        if (ret == 0 && tiEccScalarOk(dBn, &c)) {
            ok = 1;
            break;
        }
    }
    if (ret == 0 && !ok)
        ret = WC_HW_E;

    if (ret == 0) {
        wolfSSL_TI_lockCCM();
        st = AsymCrypt_ECDSAKeyGenPublic(h, &c.cp, &pub, dBn, c.curveType);
        wolfSSL_TI_unlockCCM();
        if (st != ASYM_CRYPT_RETURN_SUCCESS ||
                (wolfSSL_TI_PkaBigIntIsZero(pub.x) &&
                 wolfSSL_TI_PkaBigIntIsZero(pub.y)))
            ret = WC_HW_E;
    }

    /* Fill the key exactly like the software path (no import APIs: they run
     * a software wc_ecc_check_key). */
    if (ret == 0)
        ret = mp_copy(&dMp, key->k);
    if (ret == 0)
        ret = wolfSSL_TI_PkaBigIntToMp(pub.x, key->pubkey.x);
    if (ret == 0)
        ret = wolfSSL_TI_PkaBigIntToMp(pub.y, key->pubkey.y);
    if (ret == 0)
        ret = mp_set(key->pubkey.z, 1);
    /* Sanity check against a faulty result: Q must be on the curve. */
    if (ret == 0 && wc_ecc_point_is_on_curve(&key->pubkey,
            wc_ecc_get_curve_idx(key->dp->id)) != MP_OKAY)
        ret = WC_HW_E;
#ifdef HAVE_WOLF_BIGINT
    /* the callback returns before _ecc_make_key_ex()'s own post steps */
    if (ret == 0)
        ret = wc_mp_to_bigint(key->k, &key->k->raw);
    if (ret == 0)
        ret = wc_mp_to_bigint(key->pubkey.x, &key->pubkey.x->raw);
    if (ret == 0)
        ret = wc_mp_to_bigint(key->pubkey.y, &key->pubkey.y->raw);
    if (ret == 0)
        ret = wc_mp_to_bigint(key->pubkey.z, &key->pubkey.z->raw);
#endif
#ifdef WOLFSSL_ECC_BLIND_K
    /* store k xor kb (macro 0 without WOLFSSL_ECC_BLIND_K) */
    if (ret == 0)
        ret = ecc_blind_k_rng(key, rng);
#endif

    if (ret == 0) {
        key->type = ECC_PRIVATEKEY;
    }
    else {
        mp_forcezero(key->k);
    }

    ForceZero(dBn, sizeof(dBn));
    mp_forcezero(&dMp);
    mp_clear(&dMp);
    mp_clear(&orderMp);
    return ret;
}
#endif /* HAVE_ECC_DHE */

/* ---- public key derivation ---- */

static int tiEccMakePub(ecc_key* key, byte* pubOut, word32* pubOutSz)
{
    TiEccCurve c;
    uint32_t dBn[TI_ECC_BN_WORDS];
    struct AsymCrypt_ECPoint pub;
    mp_int* d;
    AsymCrypt_Handle h;
    AsymCrypt_Return_t st;
    word32 ptSz;
    int ret;

    if (key == NULL || pubOut == NULL || pubOutSz == NULL)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    if (tiEccLoadCurve(key, &c) != 0)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    ptSz = 1U + 2U * c.bytes;
    if (*pubOutSz < ptSz)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    /* 1 < d < n; software reports d == 0 / d >= n (ECC_PRIV_KEY_E) and
     * handles d == 1 */
    d = wc_ecc_key_get_priv(key);
    if (d == NULL || mp_iszero(d) == MP_YES || mp_isneg(d) == MP_YES)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    XMEMSET(&pub, 0, sizeof(pub));
    XMEMSET(dBn, 0, sizeof(dBn));
    if (wolfSSL_TI_PkaMpToBigInt(d, c.words, dBn, TI_ECC_BN_WORDS) != 0 ||
            !tiEccScalarOk(dBn, &c)) {
        ForceZero(dBn, sizeof(dBn));
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    h = (AsymCrypt_Handle)wolfSSL_TI_getAsymCryptHandle();
    if (h == NULL) {
        ForceZero(dBn, sizeof(dBn));
        return WC_HW_E;
    }

    wolfSSL_TI_lockCCM();
    st = AsymCrypt_ECDSAKeyGenPublic(h, &c.cp, &pub, dBn, c.curveType);
    wolfSSL_TI_unlockCCM();
    ForceZero(dBn, sizeof(dBn));

    ret = WC_HW_E;
    if (st == ASYM_CRYPT_RETURN_SUCCESS &&
            !(wolfSSL_TI_PkaBigIntIsZero(pub.x) &&
              wolfSSL_TI_PkaBigIntIsZero(pub.y))) {
        pubOut[0] = ECC_POINT_UNCOMP;
        ret = wolfSSL_TI_PkaBigIntToBytes(pub.x, pubOut + 1, c.bytes);
        if (ret == 0)
            ret = wolfSSL_TI_PkaBigIntToBytes(pub.y, pubOut + 1 + c.bytes,
                                              c.bytes);
        if (ret == BUFFER_E)
            ret = WC_HW_E;
    }
    if (ret == 0)
        *pubOutSz = ptSz;               /* exactly 1 + 2 * dp->size */

    ForceZero(&pub, sizeof(pub));
    return ret;
}

#ifdef HAVE_ECC_CHECK_KEY
/* ---- public key validation (wc_ecc_check_key) ---- */

/* Same checks, in the same order and with the same errors, as software
 * _ecc_validate_public_key() (SP 800-56Ar3 5.6.2.3.3/5.6.2.3.4), so the
 * result does not depend on whether software ECC is compiled in
 * (WOLF_CRYPTO_CB_ONLY_ECC). The point-on-curve test is plain mp_int
 * arithmetic: the PKA driver has no point validation operation.
 *   pub      X9.63 0x04||X||Y of key->pubkey, NULL for a private-only key
 *   checkOrder  point * n == infinity: implied by being on the curve, as
 *               every curve in tiEccCurves has cofactor 1
 *   checkPriv   d in [1, n-1] and, on the PKA, d*G == Q */
static int tiEccCheckPub(ecc_key* key, const byte* pub, word32 pubSz,
                         int checkOrder, int checkPriv)
{
    TiEccCurve c;
    mp_int* t = NULL;              /* p, a, b, x, y, scratch */
    mp_int *p, *a, *b, *x, *y, *u;
    word32 n;
    int ret;

    (void)checkOrder;

    if (key == NULL)
        return BAD_FUNC_ARG;
    if (tiEccLoadCurve(key, &c) != 0)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    /* software: no point (private-only key) is the point at infinity */
    if (pub == NULL || pubSz == 0U)
        return ECC_INF_E;
    n = c.bytes;
    if (pubSz != 1U + 2U * n || pub[0] != ECC_POINT_UNCOMP)
        return ECC_BAD_ARG_E;
    if (tiEccIsZero(pub + 1, 2U * n))
        return ECC_INF_E;

    t = (mp_int*)XMALLOC(6 * sizeof(mp_int), key->heap, DYNAMIC_TYPE_ECC);
    if (t == NULL)
        return MEMORY_E;
    p = &t[0]; a = &t[1]; b = &t[2]; x = &t[3]; y = &t[4]; u = &t[5];

    ret = mp_init_multi(p, a, b, x, y, u);
    if (ret == MP_OKAY) ret = wolfSSL_TI_PkaBigIntToMp(c.cp.prime, p);
    if (ret == MP_OKAY) ret = wolfSSL_TI_PkaBigIntToMp(c.cp.a, a);
    if (ret == MP_OKAY) ret = wolfSSL_TI_PkaBigIntToMp(c.cp.b, b);
    if (ret == MP_OKAY) ret = mp_read_unsigned_bin(x, pub + 1, n);
    if (ret == MP_OKAY) ret = mp_read_unsigned_bin(y, pub + 1 + n, n);

    /* Qx, Qy in [0, p-1] */
    if (ret == MP_OKAY &&
            (mp_cmp(x, p) != MP_LT || mp_cmp(y, p) != MP_LT))
        ret = ECC_OUT_OF_RANGE_E;

    /* on the curve: y^2 == x^3 + a*x + b (mod p). u = x^2 + a, so
     * x^3 + a*x = u * x. */
    if (ret == MP_OKAY) ret = mp_sqrmod(x, p, u);
    if (ret == MP_OKAY) ret = mp_addmod(u, a, p, u);
    if (ret == MP_OKAY) ret = mp_mulmod(u, x, p, u);
    if (ret == MP_OKAY) ret = mp_addmod(u, b, p, u);
    if (ret == MP_OKAY) ret = mp_sqrmod(y, p, a);    /* a no longer needed */
    if (ret == MP_OKAY && mp_cmp(u, a) != MP_EQ)
        ret = IS_POINT_E;

    mp_clear(p); mp_clear(a); mp_clear(b);
    mp_clear(x); mp_clear(y); mp_clear(u);
    XFREE(t, key->heap, DYNAMIC_TYPE_ECC);

    if (ret == MP_OKAY && checkPriv && key->type == ECC_PRIVATEKEY) {
        uint32_t dBn[TI_ECC_BN_WORDS];
        byte q[1 + 2 * TI_ECC_MAX_BYTES];
        word32 qSz = sizeof(q);
        mp_int* d = wc_ecc_key_get_priv(key);

        /* d in [1, n-1] */
        XMEMSET(dBn, 0, sizeof(dBn));
        if (d == NULL || mp_iszero(d) == MP_YES || mp_isneg(d) == MP_YES ||
                wolfSSL_TI_PkaMpToBigInt(d, c.words, dBn,
                                         TI_ECC_BN_WORDS) != 0 ||
                wolfSSL_TI_PkaBigIntCmp(dBn, c.cp.order) >= 0)
            ret = ECC_PRIV_KEY_E;
        ForceZero(dBn, sizeof(dBn));

        /* d * G == Q, as software ecc_check_privkey_gen() */
        if (ret == MP_OKAY) {
            ret = tiEccMakePub(key, q, &qSz);
            if (ret == 0 && (qSz != pubSz || XMEMCMP(q, pub, qSz) != 0))
                ret = ECC_PRIV_KEY_E;
        }
        ForceZero(q, sizeof(q));
    }
    return ret;
}
#endif /* HAVE_ECC_CHECK_KEY */

/* ---- crypto callback entry (called by the dispatcher in ti-pka.c) ---- */

int wolfSSL_TI_PkaEccCb(struct wc_CryptoInfo* info)
{
    switch (info->pk.type) {
    #ifdef HAVE_ECC_SIGN
        case WC_PK_TYPE_ECDSA_SIGN:
            return tiEccSign(info->pk.eccsign.in, info->pk.eccsign.inlen,
                info->pk.eccsign.out, info->pk.eccsign.outlen,
                info->pk.eccsign.rng, info->pk.eccsign.key);
    #endif
    #ifdef HAVE_ECC_VERIFY
        case WC_PK_TYPE_ECDSA_VERIFY:
            return tiEccVerify(info->pk.eccverify.sig,
                info->pk.eccverify.siglen, info->pk.eccverify.hash,
                info->pk.eccverify.hashlen, info->pk.eccverify.res,
                info->pk.eccverify.key);
    #endif
    #ifdef HAVE_ECC_DHE
        case WC_PK_TYPE_ECDH:
            return tiEccEcdh(info->pk.ecdh.private_key,
                info->pk.ecdh.public_key, info->pk.ecdh.out,
                info->pk.ecdh.outlen);
        case WC_PK_TYPE_EC_KEYGEN:
            return tiEccMakeKey(info->pk.eckg.rng, info->pk.eckg.key);
    #endif
        case WC_PK_TYPE_EC_MAKE_PUB:
            return tiEccMakePub(info->pk.ecc_make_pub.key,
                info->pk.ecc_make_pub.pubOut, info->pk.ecc_make_pub.pubOutSz);
    #ifdef HAVE_ECC_CHECK_KEY
        case WC_PK_TYPE_EC_CHECK_PUB_KEY:
            return tiEccCheckPub(info->pk.ecc_check_pub.key,
                info->pk.ecc_check_pub.pubKey, info->pk.ecc_check_pub.pubKeySz,
                info->pk.ecc_check_pub.checkOrder,
                info->pk.ecc_check_pub.checkPriv);
    #endif
        default:
            /* get-size, ...: software */
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
}

#ifdef __cplusplus
    } /* extern "C" */
#endif

#endif /* WOLFSSL_TI_ECC && HAVE_ECC */
