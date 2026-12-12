/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief Internal global header for NSS used during compilation.
 */
#ifndef XMLSEC_NSS_GLOBALS_H
#define XMLSEC_NSS_GLOBALS_H

/**
 * Use autoconf defines if present.
 */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif /* HAVE_CONFIG_H */

#include <nspr.h>

#ifndef IN_XMLSEC_CRYPTO
#define IN_XMLSEC_CRYPTO
#endif /* IN_XMLSEC_CRYPTO */

#ifndef XMLSEC_PRIVATE
#define XMLSEC_PRIVATE
#endif /* XMLSEC_PRIVATE */

#include <xmlsec/errors.h>

/* Include common error helper macros. */
#include "../errors_helpers.h"

/**
 * @brief Macro. Reports NSS crypto errors.
 * @details Macro. The XMLSec library macro for reporting NSS crypto errors.
 * The reported error is the calling thread's most recent NSPR error
 * (PR_GetError()); if the failing call did not set a new error (e.g. on
 * out-of-memory), the reported code may come from an earlier, unrelated
 * call in the same thread.
 * @param errorFunction the failed function name.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecNssError(errorFunction, errorObject) \
    do {                                                      \
        PRInt32 _nss_error_code = PR_GetError();              \
        xmlSecError(XMLSEC_ERRORS_HERE,                       \
                    (const char*)(errorObject),               \
                    (errorFunction),                          \
                    XMLSEC_ERRORS_R_CRYPTO_FAILED,            \
                    "nss error: %ld",                         \
                    (long)(_nss_error_code)                   \
        );                                                    \
    } while(0)

/**
 * @brief Macro. Reports NSS crypto errors.
 * @details Macro. The XMLSec library macro for reporting NSS crypto errors.
 * The reported error is the calling thread's most recent NSPR error
 * (PR_GetError()); if the failing call did not set a new error (e.g. on
 * out-of-memory), the reported code may come from an earlier, unrelated
 * call in the same thread.
 * @param errorFunction the failed function name.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 * @param msg the extra message (must be a string literal, it is concatenated with the backend error suffix at compile time).
 * @param param the extra message param.
 */
#define xmlSecNssError2(errorFunction, errorObject, msg, param) \
    do {                                                          \
        PRInt32 _nss_error_code = PR_GetError();                  \
        xmlSecError(XMLSEC_ERRORS_HERE,                           \
                    (const char*)(errorObject),                   \
                    (errorFunction),                              \
                    XMLSEC_ERRORS_R_CRYPTO_FAILED,                \
                    msg "; nss error: %ld",                       \
                    (param),                                      \
                    (long)(_nss_error_code)                       \
        );                                                        \
    } while(0)

/**
 * @brief Macro. Reports NSS crypto errors.
 * @details Macro. The XMLSec library macro for reporting NSS crypto errors.
 * The reported error is the calling thread's most recent NSPR error
 * (PR_GetError()); if the failing call did not set a new error (e.g. on
 * out-of-memory), the reported code may come from an earlier, unrelated
 * call in the same thread.
 * @param errorFunction the failed function name.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 * @param msg the extra message (must be a string literal, it is concatenated with the backend error suffix at compile time).
 * @param param1 the extra message param1.
 * @param param2 the extra message param2.
 */
#define xmlSecNssError3(errorFunction, errorObject, msg, param1, param2) \
    do {                                                                   \
        PRInt32 _nss_error_code = PR_GetError();                           \
        xmlSecError(XMLSEC_ERRORS_HERE,                                    \
                    (const char*)(errorObject),                            \
                    (errorFunction),                                       \
                    XMLSEC_ERRORS_R_CRYPTO_FAILED,                         \
                    msg "; nss error: %ld",                                \
                    (param1),                                              \
                    (param2),                                              \
                    (long)(_nss_error_code)                                \
        );                                                                 \
    } while(0)

#endif /* XMLSEC_NSS_GLOBALS_H */
