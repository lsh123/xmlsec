/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_PRIVATE_ERRORS_H
#define XMLSEC_PRIVATE_ERRORS_H

/* Private file warning */
#ifndef XMLSEC_ALLOW_PRIVATE_HEADERS
#ifndef XMLSEC_PRIVATE
#pragma message("This file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries. The API in this file is unstable and subject to change without notice.")
#endif /* XMLSEC_PRIVATE */
#endif /* XMLSEC_ALLOW_PRIVATE_HEADERS */

#include <xmlsec/errors.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

#if !defined(XMLSEC_FUNCTION)

/* __FUNCTION__ is supported by MSVC; the version guard is conservative. */
#if defined(_MSC_VER) && (_MSC_VER >= 1300)
#define XMLSEC_FUNCTION __FUNCTION__

/* and for GCC too */
#elif defined(__GNUC__)
/** @brief The current function name (compiler-specific).
 * @details This macro expands to the name of the current function as a string.
 */
#define XMLSEC_FUNCTION __func__

/* fallback: empty string for other compilers */
#else
#define XMLSEC_FUNCTION  ""
#endif

#endif /*!defined(XMLSEC_FUNCTION) */

/**
 * @brief The current function name (compiler-specific).
 * DEPRECATED. Use #XMLSEC_FUNCTION instead.
 */
#define __XMLSEC_FUNCTION__                     XMLSEC_FUNCTION

/**
 * @brief The macro specifying the error location (file, line, function) for xmlSecError().
 * @details The macro that specifies the location (file, line and function) for the xmlSecError() function.
 */
#define XMLSEC_ERRORS_HERE                      __FILE__,__LINE__,XMLSEC_FUNCTION


XMLSEC_EXPORT void              xmlSecErrorsInit                (void);
XMLSEC_EXPORT void              xmlSecErrorsShutdown            (void);
XMLSEC_EXPORT void              xmlSecErrorsSetSystemCallback   (xmlSecErrorsCallback callback);


/**
 * @brief Macro. Returns @p str if it is not NULL or a pointer to "NULL" otherwise.
 * @param str the string.
 */
#define xmlSecErrorsSafeString(str) \
        (((str) != NULL) ? ((const char*)(str)) : (const char*)"NULL")

/**
 * @brief Placeholder/blank error message " ".
 */
#define XMLSEC_ERRORS_NO_MESSAGE                " "

/******************************************************************************
 *
 * Assertions
 *
 *****************************************************************************/
/**
 * @brief Macro. Verifies that @p is true and calls return() otherwise.
 * @param p the expression.
 */
#define xmlSecAssert( p ) \
        do { \
            if(!( p ) ) { \
                xmlSecError(XMLSEC_ERRORS_HERE, \
                            NULL, \
                            #p, \
                            XMLSEC_ERRORS_R_ASSERTION, \
                            XMLSEC_ERRORS_NO_MESSAGE); \
                return; \
            } \
        } while(0)

/**
 * @brief Macro. Verifies that @p is true and calls return(@p ret) otherwise.
 * @param p the expression.
 * @param ret the return value.
 */
#define xmlSecAssert2( p, ret ) \
        do { \
            if(!( p ) ) { \
                xmlSecError(XMLSEC_ERRORS_HERE, \
                            NULL, \
                            #p, \
                            XMLSEC_ERRORS_R_ASSERTION, \
                            XMLSEC_ERRORS_NO_MESSAGE); \
                return(ret); \
            } \
        } while(0)


#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_PRIVATE_ERRORS_H */
