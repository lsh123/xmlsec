/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_PRIVATE_BN_H
#define XMLSEC_PRIVATE_BN_H

/* Private file warning */
#ifndef XMLSEC_ALLOW_PRIVATE_HEADERS
#ifndef XMLSEC_PRIVATE
#pragma message("This file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries. The API in this file is unstable and subject to change without notice.")
#endif /* XMLSEC_PRIVATE */
#endif /* XMLSEC_ALLOW_PRIVATE_HEADERS */

#include <libxml/tree.h>

#include <xmlsec/platforms.h>
#include <xmlsec/xmlsec.h>
#include <xmlsec/private/buffer.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * @brief Big Number (arbitrary-precision integer).
 */
typedef xmlSecBuffer                                            xmlSecBn;
/**
 * @brief Pointer to a big number.
 */
typedef xmlSecBn                                                *xmlSecBnPtr;

/**
 * @brief The big number formats.
 */
typedef enum {
    xmlSecBnBase64,  /**< the base64 encoded node content. */
    xmlSecBnHex,  /**< the hex number. */
    xmlSecBnDec  /**< the decimal number. */
} xmlSecBnFormat;

XMLSEC_EXPORT xmlSecBnPtr       xmlSecBnCreate                  (xmlSecSize size);
XMLSEC_EXPORT void              xmlSecBnDestroy                 (xmlSecBnPtr bn);
XMLSEC_EXPORT int               xmlSecBnInitialize              (xmlSecBnPtr bn,
                                                                 xmlSecSize size);
XMLSEC_EXPORT void              xmlSecBnFinalize                (xmlSecBnPtr bn);
XMLSEC_EXPORT xmlSecByte*       xmlSecBnGetData                 (xmlSecBnPtr bn);
XMLSEC_EXPORT int               xmlSecBnSetData                 (xmlSecBnPtr bn,
                                                                 const xmlSecByte* data,
                                                                 xmlSecSize size);
XMLSEC_EXPORT xmlSecSize        xmlSecBnGetSize                 (xmlSecBnPtr bn);
XMLSEC_EXPORT void              xmlSecBnZero                    (xmlSecBnPtr bn);

XMLSEC_EXPORT int               xmlSecBnFromString              (xmlSecBnPtr bn,
                                                                 const xmlChar* str,
                                                                 xmlSecSize base);
XMLSEC_EXPORT xmlChar*          xmlSecBnToString                (xmlSecBnPtr bn,
                                                                 xmlSecSize base);
XMLSEC_EXPORT int               xmlSecBnFromHexString           (xmlSecBnPtr bn,
                                                                 const xmlChar* str);
XMLSEC_EXPORT xmlChar*          xmlSecBnToHexString             (xmlSecBnPtr bn);

XMLSEC_EXPORT int               xmlSecBnFromDecString           (xmlSecBnPtr bn,
                                                                 const xmlChar* str);
XMLSEC_EXPORT xmlChar*          xmlSecBnToDecString             (xmlSecBnPtr bn);

XMLSEC_EXPORT int               xmlSecBnMul                     (xmlSecBnPtr bn,
                                                                 int multiplier);
XMLSEC_EXPORT int               xmlSecBnDiv                     (xmlSecBnPtr bn,
                                                                 int divider,
                                                                 int* mod);
XMLSEC_EXPORT int               xmlSecBnAdd                     (xmlSecBnPtr bn,
                                                                 int delta);
XMLSEC_EXPORT int               xmlSecBnReverse                 (xmlSecBnPtr bn);
XMLSEC_EXPORT int               xmlSecBnPrependZeroIfMsbSet     (xmlSecBnPtr bn);
XMLSEC_EXPORT int               xmlSecBnCompare                 (xmlSecBnPtr bn,
                                                                 const xmlSecByte* data,
                                                                 xmlSecSize dataSize);
XMLSEC_EXPORT int               xmlSecBnCompareReverse          (xmlSecBnPtr bn,
                                                                 const xmlSecByte* data,
                                                                 xmlSecSize dataSize);
XMLSEC_EXPORT int               xmlSecBnGetNodeValue            (xmlSecBnPtr bn,
                                                                 xmlNodePtr cur,
                                                                 xmlSecBnFormat format,
                                                                 int reverse);
XMLSEC_EXPORT int               xmlSecBnSetNodeValue            (xmlSecBnPtr bn,
                                                                 xmlNodePtr cur,
                                                                 xmlSecBnFormat format,
                                                                 int reverse,
                                                                 int addLineBreaks);
XMLSEC_EXPORT int               xmlSecBnBlobSetNodeValue        (const xmlSecByte* data,
                                                                 xmlSecSize dataSize,
                                                                 xmlNodePtr cur,
                                                                 xmlSecBnFormat format,
                                                                 int reverse,
                                                                 int addLineBreaks);


/******************************************************************************
 *
 * xmlSecBn defaults
 *
 *****************************************************************************/

/**
 * @brief The maximum size (in bytes) of a BN value converted to a string
 * for the xmlSecBnToString function.
 * @details The BN string conversion routines process the input byte by byte
 * and the total cost grows with the square of the BN size. The actual usage
 * in the XMLSec library is limited to writing X509 serial numbers, whose
 * length is limited to 20 octets (160 bits) by RFC 5280.
 */
#ifndef XMLSEC_BN_TO_STRING_MAX_SIZE
#define XMLSEC_BN_TO_STRING_MAX_SIZE                            256
#endif /* XMLSEC_BN_TO_STRING_MAX_SIZE */

/**
 * @brief The maximum length of the input string for the xmlSecBnFromString function.
 * @details The BN string parsing routines process the input digit by digit and
 * the total cost grows with the square of the string length. The actual
 * usage in the XMLSec library is limited to parsing X509 serial numbers,
 * whose length is limited to 20 octets (160 bits) by RFC 5280.
 *
 * The default value is the number of characters of the longest string
 * xmlSecBnToString produces for a BN of #XMLSEC_BN_TO_STRING_MAX_SIZE bytes
 * (the smallest supported base, 2, needs 8 characters per byte), so that every
 * string the library writes can be read back in any supported base. Note that
 * the reverse is not true: a string of this length in a base greater than 2 can
 * describe a value that needs more than #XMLSEC_BN_TO_STRING_MAX_SIZE bytes and
 * xmlSecBnToString will reject such a value.
 */
#ifndef XMLSEC_BN_FROM_STRING_MAX_LEN
#define XMLSEC_BN_FROM_STRING_MAX_LEN                            (XMLSEC_BN_TO_STRING_MAX_SIZE * 8)
#endif /* XMLSEC_BN_FROM_STRING_MAX_LEN */

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_PRIVATE_BN_H */
