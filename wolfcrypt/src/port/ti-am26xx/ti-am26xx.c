/* port/ti-am26xx/ti-am26xx.c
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

#ifdef WOLFSSL_TI_AM26XX_COMMON

#include <stdbool.h>
#include <stdint.h>

#include <wolfssl/wolfcrypt/error-crypt.h>
#ifndef SINGLE_THREADED
#include <wolfssl/wolfcrypt/wc_port.h>
#endif

#include <security_common/drivers/crypto/dthe/dthe.h>
#include <security_common/drivers/crypto/dthe/dthe_aes.h>
#include <security_common/drivers/crypto/dthe/dthe_sha.h>
#if defined(WOLFSSL_TI_PKA) && !defined(TI_DUMMY_BUILD)
#include <security_common/drivers/crypto/asym_crypt.h>
#endif
#if (defined(WOLFSSL_TI_PKA) || defined(WOLFSSL_TI_RNG)) && \
    !defined(TI_DUMMY_BUILD)
#include <security_common/drivers/crypto/rng/rng.h>
#endif

/* ------------------------------------------------------------------------ */
/* Common DTHE / PKA handles and the shared TI mutex                         */
/* (used by ti-aes.c, ti-hash.c, ti-hmac.c, ti-pka.c, ti-rsa.c, ti-ecc.c,    */
/* ti-ed25519.c and ti-rng.c)                                                */
/* ------------------------------------------------------------------------ */
#ifndef TI_DUMMY_BUILD

static DTHE_Handle gDtheHandle = NULL;
static bool        gDtheInit   = false;

#ifndef SINGLE_THREADED
    static wolfSSL_Mutex gTiMutex;
    static int           gTiMutexInit = 0;
#endif

int wolfSSL_TI_CommonInit(void)
{
#ifndef SINGLE_THREADED
    /* The first call must not race with another thread. */
    if (!gTiMutexInit) {
        if (wc_InitMutex(&gTiMutex) != 0)
            return BAD_MUTEX_E;
        gTiMutexInit = 1;
    }
#endif
    return 0;
}

#ifdef WOLFSSL_TI_EXTERN_HANDLES
/* Opened by the application (TIFS HSMRt main_nortos.c) */
extern DTHE_Handle gShaHandle;
#endif

int wolfSSL_TI_CCMInit(void)
{
    if (gDtheInit)
        return true;
    if (wolfSSL_TI_CommonInit() != 0)
        return false;
    gDtheInit = true;

#ifdef WOLFSSL_TI_EXTERN_HANDLES
    /* DTHE instance 0 is already open: DTHE_open() would fail */
    gDtheHandle = gShaHandle;
#else
    DTHE_init();
    gDtheHandle = DTHE_open(0);
#endif
    if (gDtheHandle == NULL) {
        gDtheInit = false;
        return false;
    }

    if (DTHE_AES_open(gDtheHandle) != DTHE_AES_RETURN_SUCCESS) {
#ifndef WOLFSSL_TI_EXTERN_HANDLES
        DTHE_close(gDtheHandle);
#endif
        gDtheHandle = NULL;
        gDtheInit = false;
        return false;
    }

    if (DTHE_SHA_open(gDtheHandle) != DTHE_SHA_RETURN_SUCCESS) {
        DTHE_AES_close(gDtheHandle);
#ifndef WOLFSSL_TI_EXTERN_HANDLES
        DTHE_close(gDtheHandle);
#endif
        gDtheHandle = NULL;
        gDtheInit = false;
        return false;
    }

    return true;
}

void* wolfSSL_TI_getDtheHandle(void)
{
    return (void*)gDtheHandle;
}

#if defined(WOLFSSL_TI_PKA) || defined(WOLFSSL_TI_RNG)
/* TIFS pka.c (AsymCrypt_open) and crypto_rng_interface.c use this handle. */
#ifdef WOLFSSL_TI_EXTERN_RNG_HANDLE
    extern RNG_Handle gRngHandle;           /* defined by the application */
#else
    RNG_Handle gRngHandle = NULL;
#endif
static int gTiRngReady = 0;                 /* RNG_setup() done */

/* RNG_open() on an already-open instance CLOSES it and returns NULL, so the
 * handle is opened exactly once and kept for the life of the program. */
void* wolfSSL_TI_getRngHandle(void)
{
    if (gTiRngReady && gRngHandle != NULL)
        return (void*)gRngHandle;

    if (wolfSSL_TI_CommonInit() != 0)
        return NULL;

    wolfSSL_TI_lockCCM();
    if (!gTiRngReady) {
#ifndef WOLFSSL_TI_EXTERN_RNG_HANDLE
        if (gRngHandle == NULL)
            gRngHandle = RNG_open(0U);
#endif
        if (gRngHandle != NULL) {
            if (RNG_setup(gRngHandle) == RNG_RETURN_SUCCESS) {
                gTiRngReady = 1;
            }
#ifndef WOLFSSL_TI_EXTERN_RNG_HANDLE
            else {
                /* allow a later retry with a fresh RNG_open() */
                (void)RNG_close(gRngHandle);
                gRngHandle = NULL;
            }
#endif
        }
    }
    wolfSSL_TI_unlockCCM();

    return gTiRngReady ? (void*)gRngHandle : NULL;
}
#endif /* WOLFSSL_TI_PKA || WOLFSSL_TI_RNG */

#ifdef WOLFSSL_TI_PKA
#ifdef WOLFSSL_TI_EXTERN_HANDLES
/* Opened by the application after gRngHandle (TIFS HSMRt main_nortos.c) */
extern AsymCrypt_Handle gAsymCryptHandle;

void* wolfSSL_TI_getAsymCryptHandle(void)
{
    if (wolfSSL_TI_CommonInit() != 0)
        return NULL;
    /* RNG_setup() once on the shared TRNG, as for the port-owned handle */
    if (wolfSSL_TI_getRngHandle() == NULL)
        return NULL;
    return (void*)gAsymCryptHandle;
}
#else
void* wolfSSL_TI_getAsymCryptHandle(void)
{
    static AsymCrypt_Handle gAsymHandle = NULL;

    if (gAsymHandle == NULL) {
        if (wolfSSL_TI_CommonInit() != 0)
            return NULL;
        /* AsymCrypt_open() needs gRngHandle opened first (otherwise it fails
         * and leaves the PKA marked open for the rest of the boot). Never
         * call it without the TRNG handle. Not under the TI lock. */
        if (wolfSSL_TI_getRngHandle() == NULL)
            return NULL;
        wolfSSL_TI_lockCCM();
        if (gAsymHandle == NULL)
            gAsymHandle = AsymCrypt_open(0);
        wolfSSL_TI_unlockCCM();
    }

    return (void*)gAsymHandle;
}
#endif /* WOLFSSL_TI_EXTERN_HANDLES */
#endif /* WOLFSSL_TI_PKA */

#ifndef SINGLE_THREADED
void wolfSSL_TI_lockCCM(void)
{
    wc_LockMutex(&gTiMutex);
}

void wolfSSL_TI_unlockCCM(void)
{
    wc_UnLockMutex(&gTiMutex);
}
#endif

#endif /* !TI_DUMMY_BUILD */

#endif /* WOLFSSL_TI_AM26XX_COMMON */
