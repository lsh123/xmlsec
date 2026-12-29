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
