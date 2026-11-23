/* port/ti-am26xx/ti-rsa.c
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

/* Hardware RSA (raw modular exponentiation) on the TIFS PKA (AsymCrypt),
 * plugged into wolfCrypt through WOLF_CRYPTO_CB. rsa.c keeps doing padding,
 * ASN.1, key import/export and key generation; this file only replaces the
 * RSA_PUBLIC_* / RSA_PRIVATE_* modular exponentiation of wc_RsaFunction_ex().
 *
 * Anything the PKA cannot do, or that software would reject or treat
 * specially, returns CRYPTOCB_UNAVAILABLE so software produces the canonical
 * result or error. Only genuine engine failures return WC_HW_E.
 *
 * TIFS 26.01.00 notes (re-verified against the driver): AsymCrypt_RSAPrivate
 * still only accepts q < p (the p/q swap below is required), there is no
 * TIFS blinding or fault check (hence the options below), and
 * AsymCrypt_RSAKeyGen* are declared but not implemented, so RSA key
 * generation always stays in software. AsymCrypt_open() needs the shared
 * TRNG handle; wolfSSL_TI_getAsymCryptHandle() takes care of it.
 *
 * Options:
 *   WOLFSSL_TI_RSA_NO_PRIV_CHECK  do not re-verify private results with a
 *                                 hardware public operation (fault check)
 *   WOLFSSL_TI_RSA_BLINDING       software message blinding around the PKA
 *                                 private operation (needs mp_exptmod_nct and
 *                                 mp_mulmod, i.e. not plain WOLFSSL_SP_MATH)
 */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/types.h>
#include "ti-am26xx.h"

#if defined(WOLFSSL_TI_RSA) && !defined(NO_RSA)

#ifdef __cplusplus
    extern "C" {
#endif

#include <stdint.h>

#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/rsa.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/wolfmath.h>
#include <wolfssl/wolfcrypt/cryptocb.h>

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#include <security_common/drivers/crypto/asym_crypt.h>

#if defined(WOLFSSL_TI_RSA_BLINDING) && defined(WOLFSSL_SP_MATH) && \
    !defined(WOLFSSL_SP_MATH_ALL) && !defined(WOLFSSL_HAVE_SP_DH)
    #error "WOLFSSL_TI_RSA_BLINDING needs mp_exptmod_nct/mp_mulmod"
#endif

#define TI_RSA_UNAVAILABLE   WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)

/* Largest modulus the PKA RAM can hold: 4096 bit. */
#define TI_RSA_MAX_N_WORDS   128U
/* Largest CRT prime (driver limit): 64 words = 2048 bit. */
#define TI_RSA_MAX_P_WORDS   ((RSA_MAX_LENGTH - 1U) >> 1)
/* The public key struct holds a 64 bit exponent only. */
#define TI_RSA_MAX_E_WORDS   (ASYM_CRYPT_LEN(RSA_KEY_E_MAXLEN) - 1U)

/* One shared workspace, protected by the TI lock and zeroed after each use. */
static struct {
    struct AsymCrypt_RSAPrivkey priv;   /* only p,q,dp,dq,coefficient used */
    struct AsymCrypt_RSAPubkey  pub;
    uint32_t m  [RSA_MAX_LENGTH + 1U];
    uint32_t res[RSA_MAX_LENGTH + 1U];
    uint32_t chk[RSA_MAX_LENGTH + 1U];
} gTiRsa;

/* ---- helpers ---- */

static void tiRsaWipe(void)
{
    ForceZero(&gTiRsa, sizeof(gTiRsa));
}

/* Number of 32-bit words of e; CRYPTOCB_UNAVAILABLE if e is zero or does not
 * fit the 64 bit exponent of struct AsymCrypt_RSAPubkey. */
static int tiRsaExpWords(RsaKey* key, word32* eWords)
{
    int eBytes;

    if (mp_iszero(&key->e))
        return TI_RSA_UNAVAILABLE;
    eBytes = mp_unsigned_bin_size(&key->e);
    if (eBytes <= 0)
        return TI_RSA_UNAVAILABLE;
    *eWords = wolfSSL_TI_PkaWords((word32)eBytes);
    if (*eWords > TI_RSA_MAX_E_WORDS)
        return TI_RSA_UNAVAILABLE;
    return 0;
}

/* Compare m to n - 1 (n is odd, so n - 1 is n with bit 0 cleared). Both
 * bigints have the same word count. */
static int tiRsaCmpNm1(const uint32_t* m, const uint32_t* n)
{
    word32 i;

    for (i = n[0]; i > 0; i--) {
        uint32_t wn = (i == 1U) ? (n[1] & ~1U) : n[i];
        if (m[i] != wn)
            return (m[i] > wn) ? 1 : -1;
    }
    return 0;
}

/* Range check of the input, run under the lock on gTiRsa.m / gTiRsa.pub.n.
 * Returns 0 if the hardware may process it, CRYPTOCB_UNAVAILABLE otherwise.
 * m has exactly n[0] words (left zero padded), as the public op requires. */
static int tiRsaCheckIn(const uint32_t* m, const uint32_t* n, int type)
{
    if (type == RSA_PUBLIC_DECRYPT || type == RSA_PRIVATE_DECRYPT) {
        /* Mirror RsaFunctionCheckIn: 1 < c < n - 1. Leave other values to
         * software so checkSmallCt (OAEP) and RSA_OUT_OF_RANGE_E match. */
        word32 i;
        int big = 0;

        if (tiRsaCmpNm1(m, n) >= 0)
            return TI_RSA_UNAVAILABLE;
        for (i = 2U; i <= m[0]; i++) {
            if (m[i] != 0U)
                big = 1;
        }
        if (!big && m[1] <= 1U)
            return TI_RSA_UNAVAILABLE;
    }
    else if (wolfSSL_TI_PkaBigIntCmp(m, n) >= 0) {
        /* encrypt types: m < n */
        return TI_RSA_UNAVAILABLE;
    }
    return 0;
}

/* ---- public operation ---- */

static int tiRsaPublic(const byte* in, word32 inLen, byte* out,
    word32* outLen, int type, RsaKey* key, word32 keyLen, word32 nWords)
{
    word32 eWords = 0;
    int ret;
    AsymCrypt_Handle h;

    ret = tiRsaExpWords(key, &eWords);
    if (ret != 0)
        return ret;

    h = (AsymCrypt_Handle)wolfSSL_TI_getAsymCryptHandle();
    if (h == NULL)
        return WC_HW_E;

    wolfSSL_TI_lockCCM();
    ret = wolfSSL_TI_PkaMpToBigInt(&key->n, nWords, gTiRsa.pub.n,
              ASYM_CRYPT_LEN(RSA_KEY_N_MAXLEN));
    if (ret == 0)
        ret = wolfSSL_TI_PkaMpToBigInt(&key->e, eWords, gTiRsa.pub.e,
                  ASYM_CRYPT_LEN(RSA_KEY_E_MAXLEN));
    if (ret != 0) {
        ret = TI_RSA_UNAVAILABLE;            /* key does not fit the PKA */
    }
    else {
        wolfSSL_TI_PkaBytesToBigInt(in, inLen, nWords, gTiRsa.m);
        ret = tiRsaCheckIn(gTiRsa.m, gTiRsa.pub.n, type);
    }
    if (ret == 0 && AsymCrypt_RSAPublic(h, gTiRsa.m, &gTiRsa.pub, gTiRsa.res)
            != ASYM_CRYPT_RETURN_SUCCESS)
        ret = WC_HW_E;
    if (ret == 0 && gTiRsa.res[0] != nWords)
        ret = WC_HW_E;
    if (ret == 0)
        ret = wolfSSL_TI_PkaBigIntToBytes(gTiRsa.res, out, keyLen);
    tiRsaWipe();
    wolfSSL_TI_unlockCCM();

    if (ret == BUFFER_E)
        ret = WC_HW_E;                       /* result >= 2^keyLen: fault */
    if (ret == 0)
        *outLen = keyLen;
    else if (ret != TI_RSA_UNAVAILABLE)
        ForceZero(out, keyLen);
    return ret;
}

/* ---- private operation ---- */

#ifndef WOLFSSL_RSA_PUBLIC_ONLY

/* Select P > Q and the matching DP, DQ, U = Q^-1 mod P (the PKA only accepts
 * q < p). tDP/tDQ/tU are used only when values must be computed (p < q, or
 * RSA_LOW_MEM without stored CRT fields). Runs before the lock.
 * Returns 0, CRYPTOCB_UNAVAILABLE or an mp error. */
static int tiRsaGetCrt(RsaKey* key, mp_int* tDP, mp_int* tDQ, mp_int* tU,
    mp_int** P, mp_int** Q, mp_int** DP, mp_int** DQ, mp_int** U)
{
    int swap, ret;

    if (mp_iszero(&key->p) || mp_iszero(&key->q))
        return TI_RSA_UNAVAILABLE;
    switch (mp_cmp(&key->p, &key->q)) {
        case MP_GT: swap = 0; break;
        case MP_LT: swap = 1; break;
        default:    return TI_RSA_UNAVAILABLE;   /* p == q: broken key */
    }
    *P = swap ? &key->q : &key->p;
    *Q = swap ? &key->p : &key->q;

#if defined(WOLFSSL_KEY_GEN) || defined(OPENSSL_EXTRA) || \
    !defined(RSA_LOW_MEM)
    if (!mp_iszero(&key->dP) && !mp_iszero(&key->dQ) &&
            !mp_iszero(&key->u)) {
        *DP = swap ? &key->dQ : &key->dP;        /* d mod (P - 1) */
        *DQ = swap ? &key->dP : &key->dQ;        /* d mod (Q - 1) */
        if (!swap) {
            *U = &key->u;                        /* u = q^-1 mod p */
            return 0;
        }
        ret = mp_invmod(*Q, *P, tU);             /* p^-1 mod q */
        *U = tU;
        return ret;
    }
#endif

    /* RSA_LOW_MEM (or CRT fields absent): derive all three. tU is scratch. */
    if (mp_iszero(&key->d))
        return TI_RSA_UNAVAILABLE;
    ret = mp_sub_d(*P, 1, tU);
    if (ret == MP_OKAY)
        ret = mp_mod(&key->d, tU, tDP);
    if (ret == MP_OKAY)
        ret = mp_sub_d(*Q, 1, tU);
    if (ret == MP_OKAY)
        ret = mp_mod(&key->d, tU, tDQ);
    if (ret == MP_OKAY)
        ret = mp_invmod(*Q, *P, tU);
    *DP = tDP;
    *DQ = tDQ;
    *U  = tU;
    return ret;
}

static int tiRsaPrivate(const byte* in, word32 inLen, byte* out,
    word32* outLen, int type, RsaKey* key, WC_RNG* rng, word32 keyLen,
    word32 nWords)
{
    mp_int tDP, tDQ, tU;
    mp_int *P = NULL, *Q = NULL, *DP = NULL, *DQ = NULL, *U = NULL;
    word32 pWords = 0, i;
    int ret;
    AsymCrypt_Handle h = NULL;
#ifndef WOLFSSL_TI_RSA_NO_PRIV_CHECK
    word32 eWords = 0;
#endif
#ifdef WOLFSSL_TI_RSA_BLINDING
    mp_int bR, bInv, bM;
    byte   rbuf[4U * TI_RSA_MAX_N_WORDS];
    int    blindInit = 0;
#else
    (void)rng;      /* The PKA path is unblinded; no RNG is needed. */
#endif

    if (mp_init_multi(&tDP, &tDQ, &tU, NULL, NULL, NULL) != MP_OKAY)
        return MP_INIT_E;

    ret = tiRsaGetCrt(key, &tDP, &tDQ, &tU, &P, &Q, &DP, &DQ, &U);
    if (ret != 0 && ret != TI_RSA_UNAVAILABLE)
        ret = TI_RSA_UNAVAILABLE;               /* let software decide */
    if (ret == 0) {
        pWords = wolfSSL_TI_PkaWords((word32)mp_unsigned_bin_size(P));
        if (pWords < 2U || pWords > TI_RSA_MAX_P_WORDS ||
                nWords > 2U * pWords)
            ret = TI_RSA_UNAVAILABLE;           /* unbalanced/oversized key */
    }
#ifndef WOLFSSL_TI_RSA_NO_PRIV_CHECK
    /* The fault check needs e in the PKA public key struct (<= 64 bit). */
    if (ret == 0)
        ret = tiRsaExpWords(key, &eWords);
#endif

#ifdef WOLFSSL_TI_RSA_BLINDING
    /* m' = m * r^e mod n; the result is multiplied by r^-1 after unlock. */
    if (ret == 0) {
        if (rng == NULL) {
            ret = MISSING_RNG_E;
        }
        else if (mp_init_multi(&bR, &bInv, &bM, NULL, NULL, NULL) != MP_OKAY) {
            ret = MP_INIT_E;
        }
        else {
            int tries = 0;
            blindInit = 1;
            do {
                ret = wc_RNG_GenerateBlock(rng, rbuf, keyLen);
                if (ret == 0)
                    ret = mp_read_unsigned_bin(&bR, rbuf, keyLen);
                if (ret == 0)
                    ret = mp_mod(&bR, &key->n, &bR);
            } while (ret == 0 && mp_cmp_d(&bR, 1) != MP_GT && ++tries < 8);
            if (ret == 0 && mp_cmp_d(&bR, 1) != MP_GT)
                ret = RNG_FAILURE_E;
            if (ret == 0)
                ret = mp_invmod(&bR, &key->n, &bInv);
            if (ret == 0)
                ret = mp_exptmod_nct(&bR, &key->e, &key->n, &bR);
            if (ret == 0)
                ret = mp_read_unsigned_bin(&bM, in, inLen);
            if (ret == 0)
                ret = mp_mulmod(&bM, &bR, &key->n, &bM);
            ForceZero(rbuf, sizeof(rbuf));
        }
    }
#endif /* WOLFSSL_TI_RSA_BLINDING */

    if (ret == 0) {
        h = (AsymCrypt_Handle)wolfSSL_TI_getAsymCryptHandle();
        if (h == NULL)
            ret = WC_HW_E;
    }

    if (ret == 0) {
        wolfSSL_TI_lockCCM();

        /* The driver reads only p, q, dp, dq, coefficient and m: n, e and d
         * of the private struct stay zero and d is never copied. */
        ret = wolfSSL_TI_PkaMpToBigInt(&key->n, nWords, gTiRsa.pub.n,
                  ASYM_CRYPT_LEN(RSA_KEY_N_MAXLEN));
        if (ret == 0)
            ret = wolfSSL_TI_PkaMpToBigInt(P, pWords, gTiRsa.priv.p,
                      ASYM_CRYPT_LEN(RSA_KEY_PQ_MAXLEN));
        if (ret == 0)
            ret = wolfSSL_TI_PkaMpToBigInt(Q, pWords, gTiRsa.priv.q,
                      ASYM_CRYPT_LEN(RSA_KEY_PQ_MAXLEN));
        if (ret == 0)
            ret = wolfSSL_TI_PkaMpToBigInt(DP, pWords, gTiRsa.priv.dp,
                      ASYM_CRYPT_LEN(RSA_KEY_PQ_MAXLEN));
        if (ret == 0)
            ret = wolfSSL_TI_PkaMpToBigInt(DQ, pWords, gTiRsa.priv.dq,
                      ASYM_CRYPT_LEN(RSA_KEY_PQ_MAXLEN));
        if (ret == 0)
            ret = wolfSSL_TI_PkaMpToBigInt(U, pWords,
                      gTiRsa.priv.coefficient,
                      ASYM_CRYPT_LEN(RSA_KEY_PQ_MAXLEN));
        if (ret != 0) {
            ret = TI_RSA_UNAVAILABLE;           /* key does not fit the PKA */
        }
        else {
            wolfSSL_TI_PkaBytesToBigInt(in, inLen, nWords, gTiRsa.m);
            ret = tiRsaCheckIn(gTiRsa.m, gTiRsa.pub.n, type);
        }
#ifdef WOLFSSL_TI_RSA_BLINDING
        /* Range check ran on the unblinded value; process the blinded one. */
        if (ret == 0)
            ret = wolfSSL_TI_PkaMpToBigInt(&bM, nWords, gTiRsa.m,
                      RSA_MAX_LENGTH + 1U);
        if (ret != 0 && ret != TI_RSA_UNAVAILABLE)
            ret = WC_HW_E;
#endif

        if (ret == 0 && AsymCrypt_RSAPrivate(h, gTiRsa.m, &gTiRsa.priv,
                gTiRsa.res) != ASYM_CRYPT_RETURN_SUCCESS)
            ret = WC_HW_E;
        if (ret == 0 && (gTiRsa.res[0] < nWords ||
                gTiRsa.res[0] > RSA_MAX_LENGTH))
            ret = WC_HW_E;
        /* Normalise the 2 * pWords word result to nWords words. */
        if (ret == 0) {
            for (i = nWords + 1U; i <= gTiRsa.res[0]; i++) {
                if (gTiRsa.res[i] != 0U)
                    ret = WC_HW_E;
            }
            gTiRsa.res[0] = nWords;
        }
#ifndef WOLFSSL_TI_RSA_NO_PRIV_CHECK
        /* Fault (Bellcore) check: res^e mod n must give back m. The public
         * operation also fails if res >= n. */
        if (ret == 0 && wolfSSL_TI_PkaMpToBigInt(&key->e, eWords,
                gTiRsa.pub.e, ASYM_CRYPT_LEN(RSA_KEY_E_MAXLEN)) != 0)
            ret = WC_HW_E;
        if (ret == 0 && AsymCrypt_RSAPublic(h, gTiRsa.res, &gTiRsa.pub,
                gTiRsa.chk) != ASYM_CRYPT_RETURN_SUCCESS)
            ret = WC_HW_E;
        if (ret == 0 && (gTiRsa.chk[0] != nWords ||
                wolfSSL_TI_PkaBigIntCmp(gTiRsa.chk, gTiRsa.m) != 0))
            ret = WC_HW_E;
#endif
        if (ret == 0)
            ret = wolfSSL_TI_PkaBigIntToBytes(gTiRsa.res, out, keyLen);
        tiRsaWipe();
        wolfSSL_TI_unlockCCM();
        if (ret == BUFFER_E)
            ret = WC_HW_E;                      /* result >= 2^keyLen */
    }

#ifdef WOLFSSL_TI_RSA_BLINDING
    if (blindInit) {
        if (ret == 0) {
            ret = mp_read_unsigned_bin(&bM, out, keyLen);
            if (ret == 0)
                ret = mp_mulmod(&bM, &bInv, &key->n, &bM);
            if (ret == 0)
                ret = mp_to_unsigned_bin_len(&bM, out, (int)keyLen);
            if (ret != 0)
                ret = WC_HW_E;
        }
        mp_forcezero(&bR);
        mp_forcezero(&bInv);
        mp_forcezero(&bM);
    }
#endif

    mp_forcezero(&tDP);
    mp_forcezero(&tDQ);
    mp_forcezero(&tU);

    if (ret == 0)
        *outLen = keyLen;
    else if (ret != TI_RSA_UNAVAILABLE)
        ForceZero(out, keyLen);
    return ret;
}

#endif /* !WOLFSSL_RSA_PUBLIC_ONLY */

/* ---- common checks ---- */

static int tiRsaFunction(const byte* in, word32 inLen, byte* out,
    word32* outLen, int type, RsaKey* key, WC_RNG* rng)
{
    int keyLen;
    word32 nWords;

    (void)rng;

    if (in == NULL || out == NULL || outLen == NULL || key == NULL)
        return TI_RSA_UNAVAILABLE;          /* software returns BAD_FUNC_ARG */

    keyLen = wc_RsaEncryptSize(key);
    if (keyLen <= 0 || mp_iseven(&key->n))
        return TI_RSA_UNAVAILABLE;
    /* Same errors and order as wc_RsaFunctionSync(). */
    if (inLen > (word32)keyLen)
        return BAD_FUNC_ARG;
    if (*outLen < (word32)keyLen)
        return RSA_BUFFER_E;

    nWords = wolfSSL_TI_PkaWords((word32)keyLen);
    if (nWords < 2U || nWords > TI_RSA_MAX_N_WORDS)
        return TI_RSA_UNAVAILABLE;

    switch (type) {
        case RSA_PUBLIC_ENCRYPT:
        case RSA_PUBLIC_DECRYPT:
            return tiRsaPublic(in, inLen, out, outLen, type, key,
                       (word32)keyLen, nWords);
        case RSA_PRIVATE_ENCRYPT:
        case RSA_PRIVATE_DECRYPT:
        #ifdef WOLFSSL_RSA_PUBLIC_ONLY
            return TI_RSA_UNAVAILABLE;
        #else
            if (key->type != RSA_PRIVATE)
                return TI_RSA_UNAVAILABLE;
            return tiRsaPrivate(in, inLen, out, outLen, type, key, rng,
                       (word32)keyLen, nWords);
        #endif
        default:
            return TI_RSA_UNAVAILABLE;
    }
}

/* ---- WOLF_CRYPTO_CB handler (called by the dispatcher in ti-pka.c) ---- */

int wolfSSL_TI_PkaRsaCb(struct wc_CryptoInfo* info)
{
    if (info == NULL || info->algo_type != WC_ALGO_TYPE_PK ||
            info->pk.type != WC_PK_TYPE_RSA)
        return TI_RSA_UNAVAILABLE;      /* keygen, check, get-size, padding */

    return tiRsaFunction(info->pk.rsa.in, info->pk.rsa.inLen,
        info->pk.rsa.out, info->pk.rsa.outLen, info->pk.rsa.type,
        info->pk.rsa.key, info->pk.rsa.rng);
}

#ifdef __cplusplus
    } /* extern "C" */
#endif

#endif /* WOLFSSL_TI_RSA && !NO_RSA */
