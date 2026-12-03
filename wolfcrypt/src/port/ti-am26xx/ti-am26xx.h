/* port/ti-am26xx/ti-am26xx.h
 *
 * Customer port header for the TI AM26XX crypto offload. All customer-specific
 * API for this port lives here; nothing is added to the wolfSSL-distributed
 * headers (wolfssl/wolfcrypt/port/ti/ti-ccm.h stays pristine).
 *
 * Guards (set by the build, see EX/Makefile):
 *   WOLFSSL_TI_CRYPT    DTHE AES/GCM/CCM/CMAC
 *   WOLFSSL_TI_HASH     DTHE SHA/MD5/HMAC
 *   WOLFSSL_TI_RSA      PKA RSA via WOLF_CRYPTO_CB
 *   WOLFSSL_TI_ECC      PKA ECDSA via WOLF_CRYPTO_CB
 *   WOLFSSL_TI_ED25519  PKA Ed25519 via WOLF_CRYPTO_CB
 *   WOLFSSL_TI_RNG      TRNG seed source
 * Derived here:
 *   WOLFSSL_TI_PKA            any of RSA / ECC / ED25519
 *   WOLFSSL_TI_AM26XX_COMMON  any of CRYPT / HASH / PKA / RNG
 *
 * Every port .c file must include this header right after settings.h and
 * types.h and BEFORE its outermost #if, because the derived guards live here.
 *
 * Shared TRNG handle: TIFS pka.c (26.01.00+) needs an application-defined,
 * opened RNG_Handle gRngHandle BEFORE AsymCrypt_open(); with a NULL handle
 * AsymCrypt_open() fails and leaves the PKA marked open for the rest of the
 * boot. ti-am26xx.c therefore defines `RNG_Handle gRngHandle` whenever
 * WOLFSSL_TI_PKA or WOLFSSL_TI_RNG is set, opens it once through
 * wolfSSL_TI_getRngHandle(), and both ti-rng.c and the PKA use that one
 * handle (RNG_open() on an open instance CLOSES it). Define
 * WOLFSSL_TI_EXTERN_RNG_HANDLE if the application owns gRngHandle: the port
 * then only references it (the application must have RNG_open()ed it before
 * the first TI operation). The port never calls AsymCrypt_close() or
 * RNG_close() on the shared handle (AsymCrypt_close() closes the RNG).
 *
 * WOLFSSL_TI_EXTERN_HANDLES: the application has already opened DTHE
 * instance 0 (`DTHE_Handle gShaHandle`), the TRNG (`gRngHandle`) and
 * AsymCrypt instance 0 (`AsymCrypt_Handle gAsymCryptHandle`), as the TIFS
 * HSM runtime does in main_nortos.c. The port then uses those handles and
 * never opens or closes them (implies WOLFSSL_TI_EXTERN_RNG_HANDLE). The
 * application must serialize its own DTHE/PKA use with wolfCrypt's.
 *
 * Locking rule: the TI mutex (wolfSSL_TI_lockCCM / wolfSSL_TI_unlockCCM) is
 * NOT recursive. Never call wolfSSL_TI_getAsymCryptHandle(),
 * wolfSSL_TI_CCMInit(), wc_RNG_GenerateBlock(), wc_ecc_gen_k() or any other
 * wolfCrypt API while holding it. Order in every operation:
 *   (1) validate + all mp/RNG work, (2) get handle, (3) lock,
 *   (4) fill driver buffers, call driver, extract, zero, (5) unlock,
 *   (6) post-process (DER, mp).
 */

#ifndef WOLF_CRYPT_TI_AM26XX_H
#define WOLF_CRYPT_TI_AM26XX_H

#include <wolfssl/wolfcrypt/types.h>

/* ---- derived guards ---- */
#if defined(WOLFSSL_TI_RSA) || defined(WOLFSSL_TI_ECC) || \
    defined(WOLFSSL_TI_ED25519)
    #undef  WOLFSSL_TI_PKA
    #define WOLFSSL_TI_PKA
#endif
#if defined(WOLFSSL_TI_CRYPT) || defined(WOLFSSL_TI_HASH) || \
    defined(WOLFSSL_TI_PKA)   || defined(WOLFSSL_TI_RNG)
    #undef  WOLFSSL_TI_AM26XX_COMMON
    #define WOLFSSL_TI_AM26XX_COMMON
#endif

#if defined(WOLFSSL_TI_EXTERN_HANDLES) && !defined(WOLFSSL_TI_EXTERN_RNG_HANDLE)
    #define WOLFSSL_TI_EXTERN_RNG_HANDLE
#endif

/* ---- configuration sanity ---- */
#if defined(WOLFSSL_TI_PKA) && !defined(WOLF_CRYPTO_CB)
    #error "WOLFSSL_TI_RSA/ECC/ED25519 require WOLF_CRYPTO_CB"
#endif
#if defined(WOLFSSL_TI_RSA) && defined(NO_RSA)
    #error "WOLFSSL_TI_RSA requires RSA"
#endif
#if defined(WOLFSSL_TI_ECC) && (!defined(HAVE_ECC) || defined(NO_ASN))
    #error "WOLFSSL_TI_ECC requires HAVE_ECC and ASN"
#endif
#if defined(WOLFSSL_TI_ED25519) && !defined(HAVE_ED25519)
    #error "WOLFSSL_TI_ED25519 requires HAVE_ED25519"
#endif

#ifdef WOLFSSL_TI_AM26XX_COMMON

#include <wolfssl/wolfcrypt/port/ti/ti-ccm.h>   /* lock macros when CRYPT/HASH */

#ifdef __cplusplus
    extern "C" {
#endif

/* The stock ti-ccm.h only declares these for WOLFSSL_TI_CRYPT/HASH; provide
 * identical declarations for PKA/RNG-only builds. Never both. */
#if !defined(WOLFSSL_TI_CRYPT) && !defined(WOLFSSL_TI_HASH)
int wolfSSL_TI_CCMInit(void);
#ifndef SINGLE_THREADED
void wolfSSL_TI_lockCCM(void);
void wolfSSL_TI_unlockCCM(void);
#else
#define wolfSSL_TI_lockCCM()   WC_DO_NOTHING
#define wolfSSL_TI_unlockCCM() WC_DO_NOTHING
#endif
#endif

/* One-time init of the shared TI mutex (idempotent). 0 on success.
 * Every lock user must call this (directly or via a handle getter) first.
 * The first call must not race with another thread (call once from init
 * code, e.g. wolfSSL_TI_PkaRegister()). See the locking rule above. */
int wolfSSL_TI_CommonInit(void);

/* DTHE (AES/SHA) handle opened by wolfSSL_TI_CCMInit(); NULL if not open. */
void* wolfSSL_TI_getDtheHandle(void);

#ifdef WOLFSSL_TI_PKA
#include <stdint.h>
#include <wolfssl/wolfcrypt/wolfmath.h>

/* Default device id used by wolfSSL_TI_PkaRegister() callers. Applications
 * may pass any non-INVALID_DEVID value they prefer. */
#ifndef WOLFSSL_TI_PKA_DEV_ID
    #define WOLFSSL_TI_PKA_DEV_ID 0x2D
#endif
#ifndef WOLFSSL_TI_ED25519_DEV_ID
    #define WOLFSSL_TI_ED25519_DEV_ID WOLFSSL_TI_PKA_DEV_ID   /* compat */
#endif

/* Lazily opens the shared TRNG handle (wolfSSL_TI_getRngHandle()) and then
 * AsymCrypt instance 0 (once, never closed). AsymCrypt_open() is NOT called
 * if the TRNG handle cannot be obtained. NULL on failure. AsymCrypt_open()
 * also (re)starts the TRNG through RNG_setup(); on AM263Px it needs the
 * TRNG, not just the PKA clock. Must NOT be called with the TI lock held. */
void* wolfSSL_TI_getAsymCryptHandle(void);

/* Registers the TI PKA as WOLF_CRYPTO_CB device devId (RSA / ECDSA /
 * Ed25519 as compiled in). Keys must be created with *_init_ex(..., devId)
 * or wc_InitRsaKey_ex(..., devId). Returns 0, BAD_FUNC_ARG, ALREADY_E... */
WOLFSSL_API int wolfSSL_TI_PkaRegister(int devId);

/* The crypto callback wolfSSL_TI_PkaRegister() registers. An application
 * that registers its own callback for the device (for example to add
 * WC_ALGO_TYPE_KEYSTORE requests) passes the rest on to this one; it must call
 * wolfSSL_TI_CommonInit() first, as wolfSSL_TI_PkaRegister() does. */
struct wc_CryptoInfo;
WOLFSSL_API int wolfSSL_TI_PkaCryptoCb(int devId, struct wc_CryptoInfo* info,
                                       void* ctx);

#ifdef WOLFSSL_TI_ED25519
/* Deprecated: same as wolfSSL_TI_PkaRegister(). Call only one of them. */
WOLFSSL_API int wolfSSL_TI_Ed25519Register(int devId);
#endif

/* ---- internal (port-only) ---- */
struct wc_CryptoInfo;

/* Number of 32-bit words needed for byteLen bytes. */
WOLFSSL_LOCAL word32 wolfSSL_TI_PkaWords(word32 byteLen);
/* Big-endian bytes -> TI bigint {words, w0(LS), w1, ...}, zero-extended to
 * `words`. Precondition: inLen <= 4 * words. out needs words + 1 entries. */
WOLFSSL_LOCAL void   wolfSSL_TI_PkaBytesToBigInt(const byte* in, word32 inLen,
                                                 word32 words, uint32_t* out);
/* TI bigint -> big-endian, left zero padded to exactly outLen bytes.
 * BUFFER_E if a non-zero byte does not fit. */
WOLFSSL_LOCAL int    wolfSSL_TI_PkaBigIntToBytes(const uint32_t* in, byte* out,
                                                 word32 outLen);
/* mp_int -> TI bigint of exactly `words` words; outCap in words including
 * the length word. Fails (mp error) if `a` does not fit. */
WOLFSSL_LOCAL int    wolfSSL_TI_PkaMpToBigInt(mp_int* a, word32 words,
                                              uint32_t* out, word32 outCap);
/* TI bigint -> mp_int. */
WOLFSSL_LOCAL int    wolfSSL_TI_PkaBigIntToMp(const uint32_t* in, mp_int* a);
/* Numeric compare (lengths may differ): -1, 0, 1. */
WOLFSSL_LOCAL int    wolfSSL_TI_PkaBigIntCmp(const uint32_t* a,
                                             const uint32_t* b);
/* 1 if all words are zero, else 0. */
WOLFSSL_LOCAL int    wolfSSL_TI_PkaBigIntIsZero(const uint32_t* a);

/* Per-algorithm handlers called by the dispatcher in ti-pka.c. Each returns
 * CRYPTOCB_UNAVAILABLE for pk types it does not own. */
#ifdef WOLFSSL_TI_RSA
WOLFSSL_LOCAL int wolfSSL_TI_PkaRsaCb(struct wc_CryptoInfo* info);
#endif
#ifdef WOLFSSL_TI_ECC
WOLFSSL_LOCAL int wolfSSL_TI_PkaEccCb(struct wc_CryptoInfo* info);
#endif
#ifdef WOLFSSL_TI_ED25519
WOLFSSL_LOCAL int wolfSSL_TI_PkaEd25519Cb(struct wc_CryptoInfo* info);
#endif
#endif /* WOLFSSL_TI_PKA */

#if defined(WOLFSSL_TI_PKA) || defined(WOLFSSL_TI_RNG)
/* Shared TRNG handle (RNG_Handle, also exported as `gRngHandle` for TIFS
 * pka.c). Opens RNG instance 0 and runs RNG_setup() once on first use, never
 * reopens it, and closes it again if RNG_setup() fails. With
 * WOLFSSL_TI_EXTERN_RNG_HANDLE it only runs RNG_setup() once on the
 * application's handle. NULL on failure. Takes the TI lock itself: the
 * caller must NOT hold it. */
WOLFSSL_LOCAL void* wolfSSL_TI_getRngHandle(void);
#endif

#ifdef WOLFSSL_TI_RNG
/* TRNG -> bytes. Used as CUSTOM_RAND_GENERATE_SEED (or _BLOCK without
 * SHA-256). Types match the prototype in EX/user_settings.h exactly. */
int wolfSSL_TI_GenerateSeed(unsigned char* output, unsigned int sz);
#endif

#ifdef __cplusplus
    } /* extern "C" */
#endif

#endif /* WOLFSSL_TI_AM26XX_COMMON */

#endif /* WOLF_CRYPT_TI_AM26XX_H */
