/* port/ti-am26xx/ti-rng.c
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

#if defined(WOLFSSL_TI_RNG) && !defined(WC_NO_RNG)

#ifdef __cplusplus
    extern "C" {
#endif

#include <stdint.h>

#include <wolfssl/wolfcrypt/error-crypt.h>

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#include <crypto/rng/rng.h>

/* ---- Seed source ---- */

/* Fill output with sz bytes from the TRNG. Returns 0 on success.
 * Used as CUSTOM_RAND_GENERATE_SEED (seeds Hash_DRBG) or, without SHA-256,
 * as CUSTOM_RAND_GENERATE_BLOCK. */
int wolfSSL_TI_GenerateSeed(unsigned char* output, unsigned int sz)
{
    int ret = 0;
    RNG_Handle h;

    if (output == NULL)
        return BAD_FUNC_ARG;
    if (sz == 0)
        return 0;

    /* Shared with the PKA (gRngHandle); opened once, takes the TI lock
     * itself, so it must be called before we lock. */
    h = (RNG_Handle)wolfSSL_TI_getRngHandle();
    if (h == NULL)
        return WC_HW_E;

    wolfSSL_TI_lockCCM();

    while (ret == 0 && sz > 0) {
        uint32_t w[4];
        unsigned int n = (sz > (unsigned int)sizeof(w)) ?
                         (unsigned int)sizeof(w) : sz;

        if (RNG_read(h, w) != RNG_RETURN_SUCCESS) {
            ret = WC_HW_E;
        }
        else {
            XMEMCPY(output, w, n);
            output += n;
            sz     -= n;
        }
        ForceZero(w, sizeof(w));
    }

    wolfSSL_TI_unlockCCM();
    return ret;
}

#ifdef __cplusplus
    } /* extern "C" */
#endif

#endif /* WOLFSSL_TI_RNG && !WC_NO_RNG */
