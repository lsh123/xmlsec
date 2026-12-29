/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_XMLSEC_H
#define XMLSEC_XMLSEC_H

/**
 * @defgroup xmlsec_core XML Security Core Library
 * @brief API reference for the xmlsec core library.
 */

#include <libxml/tree.h>
#include <libxml/parser.h>
#include <stdint.h>
#include <stddef.h>

#include <xmlsec/platforms.h>
#include <xmlsec/version.h>
#include <xmlsec/strings.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * @defgroup xmlsec_core_helpers XML Security core library
 * @ingroup xmlsec_core
 * @brief Core types, library initialization, shutdown, configuration, and
 * other helper functions and macros.
 * @{
 */

/******************************************************************************
 *
 * Basic types to make ports to exotic platforms easier
 *
 *****************************************************************************/
/**
 * @brief Void pointer.
 */
typedef void*                                   xmlSecPtr;


/**
 * @brief The printf format specifier for size_t.
 * @details The only reason we need this is that MinGW doesn't recognize "%zu"
 * despite the fact that MSVC runtime supports it for 10+ years.
 */
#if defined(__MINGW64__)
#define XMLSEC_SIZE_T_FMT                      "%llu"
#elif defined(__MINGW32__)
#define XMLSEC_SIZE_T_FMT                      "%lu"
#else /* !defined(__MINGW64__) && !defined(__MINGW32__) */
#define XMLSEC_SIZE_T_FMT                      "%zu"
#endif /* defined(__MINGW64__) */

/**
 * @brief Size of something.
 */
typedef size_t                                  xmlSecSize;

/**
 * @brief The minimum value of #xmlSecSize (0).
 */
#define XMLSEC_SIZE_MIN                         ((xmlSecSize)0)
/**
 * @brief The maximum value of #xmlSecSize.
 */
#define XMLSEC_SIZE_MAX                         SIZE_MAX
/**
 * @brief The printf format specifier for #xmlSecSize.
 */
#define XMLSEC_SIZE_FMT                         XMLSEC_SIZE_T_FMT

/**
 * @brief One byte.
 */
typedef unsigned char                           xmlSecByte;

/******************************************************************************
 *
 * Forward declarations
 *
 *****************************************************************************/
/**
 * @brief Pointer to a binary buffer.
 */
typedef struct _xmlSecBuffer            *xmlSecBufferPtr;

/**
 * @brief Pointer to key data.
 */
typedef struct _xmlSecKeyData           *xmlSecKeyDataPtr;

/**
 * @brief Pointer to the X.509 key data value.
 */
typedef struct _xmlSecKeyX509DataValue  *xmlSecKeyX509DataValuePtr;

/**
 * @brief The pointer to key requirements information.
 */
typedef struct _xmlSecKeyReq            *xmlSecKeyReqPtr;

/**
 * @brief The pointer to key.
 */
typedef struct _xmlSecKey               *xmlSecKeyPtr;

/**
 * @brief Pointer to dsig:KeyInfo node processing context.
 */
typedef struct _xmlSecKeyInfoCtx        *xmlSecKeyInfoCtxPtr;

/**
 * Pointer to dsig:Transform node processor.
 */
typedef struct _xmlSecTransform         *xmlSecTransformPtr;

/**
 * @brief Pointer to dsig:Transforms node processing context.
 */
typedef struct _xmlSecTransformCtx      *xmlSecTransformCtxPtr;

/**
 * @brief Pointer to keys data store (e.g. for X509 certificates lookups).
 */
typedef struct _xmlSecKeyDataStore      *xmlSecKeyDataStorePtr;

/**
 * @brief Pointer to keys store (for keys lookups).
 */
typedef struct _xmlSecKeyStore          *xmlSecKeyStorePtr;

/**
 * @brief Pointer to keys manager (collection of a key store and key data stores).
 */
typedef struct _xmlSecKeysMngr          *xmlSecKeysMngrPtr;


#ifndef XMLSEC_NO_XMLDSIG
/**
 * @brief Pointer to dsig:Reference node processing context.
 */
typedef struct _xmlSecDSigReferenceCtx  *xmlSecDSigReferenceCtxPtr;
/**
 * @brief Pointer to dsig:Signature node processing context.
 */
typedef struct _xmlSecDSigCtx           *xmlSecDSigCtxPtr;
#endif /* XMLSEC_NO_XMLDSIG */

#ifndef XMLSEC_NO_XMLENC
/**
 * @brief Pointer to enc:EncryptedData or enc:EncryptedKey node processing context.
 */
typedef struct _xmlSecEncCtx            *xmlSecEncCtxPtr;
#endif /* XMLSEC_NO_XMLENC */


/******************************************************************************
 *
 * Allocation mode: buffers, lists, ... memory growth strategy
 *
 *****************************************************************************/

/**
 * @brief The memory allocation mode.
 * @details The memory allocation mode (used by buffers, lists, hash sets,
 * and hash maps).
 */
typedef enum {
    xmlSecAllocModeInvalid = 0, /**< the invalid memory allocation mode; the allocation mode getters return it when their object is NULL. */
    xmlSecAllocModeExact,       /**< the memory allocation mode that minimizes total allocated memory size. */
    xmlSecAllocModeDouble,      /**< the memory allocation mode that tries to minimize the number of malloc calls. */
    xmlSecAllocModeOneAndHalf   /**< the memory allocation mode that grows the allocation by 1.5x, a trade-off between #xmlSecAllocModeExact and #xmlSecAllocModeDouble. */
} xmlSecAllocMode;

XMLSEC_EXPORT xmlSecAllocMode                   xmlSecAllocModeGetDefault   (void);
XMLSEC_EXPORT void                              xmlSecAllocModeSetDefault   (xmlSecAllocMode allocMode);
XMLSEC_EXPORT xmlSecSize                        xmlSecAllocModeGrowSize     (xmlSecAllocMode allocMode,
                                                                             xmlSecSize size,
                                                                             xmlSecSize minDelta,
                                                                             xmlSecSize maxDelta);



/******************************************************************************
 *
 * Init/ shutdown / config
 *
 *****************************************************************************/
XMLSEC_EXPORT int                               xmlSecInit                  (void);
XMLSEC_EXPORT int                               xmlSecShutdown              (void);
XMLSEC_EXPORT const xmlChar *                   xmlSecGetDefaultCrypto      (void);

#ifndef XMLSEC_NO_CRYPTO_DYNAMIC_LOADING
XMLSEC_EXPORT int                               xmlSecCryptoDLLoadLibrary   (const xmlChar* crypto);
#endif /* XMLSEC_NO_CRYPTO_DYNAMIC_LOADING */

/******************************************************************************
 *
 * Version checking
 *
 *****************************************************************************/
/**
 * @brief Checks if the loaded library version exactly matches.
 * @details Macro. Returns 1 if the loaded xmlsec library version exactly matches
 * the one used to compile the caller, 0 if it does not.
 */
#define xmlSecCheckVersionExact()       \
    xmlSecCheckVersionExt(XMLSEC_VERSION_MAJOR, XMLSEC_VERSION_MINOR, XMLSEC_VERSION_SUBMINOR, xmlSecCheckVersionExactMatch)

/**
 * @brief Checks if the loaded library version is ABI compatible.
 * @details Macro. Returns 1 if the loaded xmlsec library version is ABI compatible with
 * the one used to compile the caller, 0 if it does not.
 */
#define xmlSecCheckVersion()    \
    xmlSecCheckVersionExt(XMLSEC_VERSION_MAJOR, XMLSEC_VERSION_MINOR, XMLSEC_VERSION_SUBMINOR, xmlSecCheckVersionABICompatible)

/**
 * @brief The xmlsec library version mode.
 */
typedef enum {
    xmlSecCheckVersionExactMatch = 0,  /**< the version should match exactly. */
    xmlSecCheckVersionABICompatible    /**< the major and minor versions should match exactly and the
                                        *   library subminor version should be greater than or equal
                                        *   to the required one. */
} xmlSecCheckVersionMode;

XMLSEC_EXPORT int                               xmlSecCheckVersionExt   (int major,
                                                                         int minor,
                                                                         int subminor,
                                                                         xmlSecCheckVersionMode mode);

/** @} */ /* xmlsec_core_helpers */

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_XMLSEC_H */
