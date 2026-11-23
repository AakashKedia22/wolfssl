/* port/ti/ti-hash.h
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


#ifndef WOLF_CRYPT_TI_HASH_H
#define WOLF_CRYPT_TI_HASH_H

#include <wolfssl/wolfcrypt/types.h>

#ifndef WOLFSSL_TI_INITBUFF
    #define WOLFSSL_TI_INITBUFF    64
#endif

#ifndef WOLFSSL_MAX_HASH_SIZE
    #define WOLFSSL_MAX_HASH_SIZE  64
#endif

#define WOLFSSL_NO_HASH_RAW

typedef struct {
    byte   *msg;
    word32 used;
    word32 len;
    word32 streamed;  /* 1: blocks already hashed by DTHE, state saved below */
    word32 count;     /* saved DTHE digest count (bytes hashed so far) */
    byte hash[WOLFSSL_MAX_HASH_SIZE];  /* saved DTHE intermediate digest */
#ifdef WOLF_CRYPTO_CB
    int devId;  /* read by wolfcrypt/src/cryptocb.c (wc_CryptoCb_ShaHash etc.) */
#endif
} wolfssl_TI_Hash;


#ifndef TI_HASH_TEST

#if !defined(NO_MD5)
    typedef wolfssl_TI_Hash wc_Md5;
#endif
#if !defined(NO_SHA)
    typedef wolfssl_TI_Hash wc_Sha;
#endif
#if !defined(NO_SHA256)
    typedef wolfssl_TI_Hash wc_Sha256;
#endif
#if defined(WOLFSSL_SHA224)
    typedef wolfssl_TI_Hash wc_Sha224;
    #ifndef WC_SHA224_TYPE_DEFINED
        /* keep sha256.h from typedef'ing wc_Sha224 as struct wc_Sha256 */
        #define WC_SHA224_TYPE_DEFINED
    #endif
#endif

#endif /* !TI_HASH_TEST */

/* Internal interface between ti-hash.c and ti-hmac.c (am26xx port). */
#ifdef WOLFSSL_TI_HASH
/* One-shot DTHE hash. BAD_STATE_E while a hash object owns the HW stream. */
WOLFSSL_LOCAL int wolfSSL_TI_ShaOneShot(const byte* data, word32 dataSz,
                                        byte* digest, word32 digestSz,
                                        word32 algoType);
/* One-shot DTHE HMAC (SHA-256/SHA-512 only). BAD_STATE_E while owned. */
WOLFSSL_LOCAL int wolfSSL_TI_ShaHmac(word32 algoType,
                                     const byte* key, word32 keySz,
                                     const byte* data, word32 dataSz,
                                     byte* digest);
/* Buffered (not yet streamed) data of a hash object of wc_HashType 'type'.
 * Returns BAD_STATE_E if the object has streamed to hardware. */
WOLFSSL_LOCAL int wolfSSL_TI_HashPeek(int type, void* hashObj,
                                      const byte** data, word32* len);
#endif

#endif /* WOLF_CRYPT_TI_HASH_H  */
