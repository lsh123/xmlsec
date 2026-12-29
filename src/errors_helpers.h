/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief Internal helper macros and functions for error reporting.
 */

#ifndef XMLSEC_ERRORS_HELPERS_H
#define XMLSEC_ERRORS_HELPERS_H

#ifndef XMLSEC_PRIVATE
#error "errors_helpers.h file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries"
#endif /* XMLSEC_PRIVATE */

#include <errno.h>
#include <string.h>

#include <libxml/parser.h>

#include <xmlsec/platforms.h>
#include <xmlsec/errors.h>
#include <xmlsec/private/errors.h>
#include <xmlsec/xmlsec.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/transforms.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * Helpers for printing out enum values (mostly debugging).
 */
#define XMLSEC_ENUM_CAST(val)                ((int)(val))
#define XMLSEC_ENUM_FMT                      "%d"

/******************************************************************************
 *
 * Error handling macros.
 *
 *****************************************************************************/

/**
 * @brief Macro. Reports internal XMLSec errors.
 * @details Macro. The XMLSec library macro for reporting internal XMLSec errors.
 * @param errorFunction the failed function name.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecInternalError(errorFunction, errorObject)     \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    (errorFunction),                        \
                    XMLSEC_ERRORS_R_XMLSEC_FAILED,          \
                    XMLSEC_ERRORS_NO_MESSAGE                \
        )

/**
 * @brief Macro. Reports internal XMLSec errors.
 * @details Macro. The XMLSec library macro for reporting internal XMLSec errors.
 * @param errorFunction the failed function name.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 * @param msg the extra message.
 * @param param the extra message param.
 */
#define xmlSecInternalError2(errorFunction, errorObject, msg, param) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    (errorFunction),                        \
                    XMLSEC_ERRORS_R_XMLSEC_FAILED,          \
                    (msg), (param)                          \
        )

/**
 * @brief Macro. Reports internal XMLSec errors.
 * @details Macro. The XMLSec library macro for reporting internal XMLSec errors.
 * @param errorFunction the failed function name.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 * @param msg the extra message.
 * @param param1 the extra message param1.
 * @param param2 the extra message param2.
 */
#define xmlSecInternalError3(errorFunction, errorObject, msg, param1, param2) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    (errorFunction),                        \
                    XMLSEC_ERRORS_R_XMLSEC_FAILED,          \
                    (msg), (param1), (param2)               \
        )

/**
 * @brief Macro. Reports internal XMLSec errors.
 * @details Macro. The XMLSec library macro for reporting internal XMLSec errors.
 * @param errorFunction the failed function name.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 * @param msg the extra message.
 * @param param1 the extra message param1.
 * @param param2 the extra message param2.
 * @param param3 the extra message param3.
 */
#define xmlSecInternalError4(errorFunction, errorObject, msg, param1, param2, param3) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    (errorFunction),                        \
                    XMLSEC_ERRORS_R_XMLSEC_FAILED,          \
                    (msg), (param1), (param2), (param3)     \
        )

/**
 * @brief Macro. Reports xmlMalloc() errors.
 * @details Macro. The XMLSec library macro for reporting xmlMalloc() errors.
 * @param allocSize the failed allocation size.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecMallocError(allocSize, errorObject)           \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    "xmlMalloc",                            \
                    XMLSEC_ERRORS_R_MALLOC_FAILED,          \
                    "size=" XMLSEC_SIZE_T_FMT, (size_t)(allocSize) \
        )

/**
 * @brief Macro. Reports xmlStrdup() errors.
 * @details Macro. The XMLSec library macro for reporting xmlStrdup() errors.
 * The @p str argument is evaluated exactly once.
 * @param str the failed string.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecStrdupError(str, errorObject)                 \
    do {                                                    \
        const xmlChar* _xmlsec_str = (str);                 \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    "xmlStrdup",                            \
                    XMLSEC_ERRORS_R_STRDUP_FAILED,          \
                    "size=" XMLSEC_SIZE_T_FMT,              \
                    ((_xmlsec_str != NULL) ? strlen((const char*)_xmlsec_str) : 0) \
        );                                                  \
    } while(0)

/**
 * @brief Macro. Reports generic XML errors.
 * @details Macro. The XMLSec library macro for reporting generic XML errors.
 * @param errorFunction the failed function.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 * @note The reported error is the thread-local last libxml2 error
 * (xmlGetLastError()); if the failing call did not set a new error
 * (e.g. on out-of-memory), the reported code/message may come from
 * an earlier, unrelated call in the same thread.
 */
#define xmlSecXmlError(errorFunction, errorObject)          \
    do {                                                    \
        const xmlError * _xmlsec_error = xmlGetLastError(); \
        int _xmlsec_code = (_xmlsec_error != NULL) ? _xmlsec_error->code : 0; \
        const char* _xmlsec_message = (_xmlsec_error != NULL) ? _xmlsec_error->message : NULL; \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                   (const char*)(errorObject),              \
                   (errorFunction),                         \
                   XMLSEC_ERRORS_R_XML_FAILED,              \
                   "xml error: %d: %s",                     \
                   _xmlsec_code,                            \
                   xmlSecErrorsSafeString(_xmlsec_message)  \
        );                                                  \
    } while(0)

/**
 * @brief Macro. Reports generic XML errors.
 * @details Macro. The XMLSec library macro for reporting generic XML errors.
 * @param errorFunction the failed function.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 * @param msg the extra message (must be a string literal prepended to the error
 * format; % sequences in it are interpreted as conversions).
 * @param param the extra message param.
 * @note The reported error is the thread-local last libxml2 error
 * (xmlGetLastError()); if the failing call did not set a new error
 * (e.g. on out-of-memory), the reported code/message may come from
 * an earlier, unrelated call in the same thread.
 */
#define xmlSecXmlError2(errorFunction, errorObject, msg, param) \
    do {                                                    \
        const xmlError * _xmlsec_error = xmlGetLastError(); \
        int _xmlsec_code = (_xmlsec_error != NULL) ? _xmlsec_error->code : 0; \
        const char* _xmlsec_message = (_xmlsec_error != NULL) ? _xmlsec_error->message : NULL; \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                   (const char*)(errorObject),              \
                   (errorFunction),                         \
                   XMLSEC_ERRORS_R_XML_FAILED,              \
                   msg "; xml error: %d: %s",               \
                   (param),                                 \
                   _xmlsec_code,                            \
                   xmlSecErrorsSafeString(_xmlsec_message)  \
        );                                                  \
    } while(0)

/**
 * @brief Macro. Reports XML parser errors.
 * @details Macro. The XMLSec library macro for reporting XML parser errors.
 * @param errorFunction the failed function.
 * @param ctxt the parser context.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 * @note The reported error is the last libxml2 error in the given
 * parser context (xmlCtxtGetLastError(ctxt)); if the failing call
 * did not set a new error (e.g. on out-of-memory), the reported
 * code/message may come from an earlier, unrelated call in the
 * same parser context.
 */
#define xmlSecXmlParserError(errorFunction, ctxt, errorObject) \
    do {                                                    \
        const xmlError * _xmlsec_error = xmlCtxtGetLastError(ctxt);\
        int _xmlsec_code = (_xmlsec_error != NULL) ? _xmlsec_error->code : 0; \
        const char* _xmlsec_message = (_xmlsec_error != NULL) ? _xmlsec_error->message : NULL; \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                   (const char*)(errorObject),              \
                   (errorFunction),                         \
                   XMLSEC_ERRORS_R_XML_FAILED,              \
                   "xml error: %d: %s",                     \
                   _xmlsec_code,                            \
                   xmlSecErrorsSafeString(_xmlsec_message)  \
        );                                                  \
    } while(0)

/**
 * @brief Macro. Reports XML parser errors.
 * @details Macro. The XMLSec library macro for reporting XML parser errors.
 * @param errorFunction the failed function.
 * @param ctxt the parser context.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 * @param msg the extra message (must be a string literal prepended to the error
 * format; % sequences in it are interpreted as conversions).
 * @param param the extra message param.
 * @note The reported error is the last libxml2 error in the given
 * parser context (xmlCtxtGetLastError(ctxt)); if the failing call
 * did not set a new error (e.g. on out-of-memory), the reported
 * code/message may come from an earlier, unrelated call in the
 * same parser context.
 */
#define xmlSecXmlParserError2(errorFunction, ctxt, errorObject, msg, param) \
    do {                                                    \
        const xmlError * _xmlsec_error = xmlCtxtGetLastError(ctxt);\
        int _xmlsec_code = (_xmlsec_error != NULL) ? _xmlsec_error->code : 0; \
        const char* _xmlsec_message = (_xmlsec_error != NULL) ? _xmlsec_error->message : NULL; \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                   (const char*)(errorObject),              \
                   (errorFunction),                         \
                   XMLSEC_ERRORS_R_XML_FAILED,              \
                   msg "; xml error: %d: %s",               \
                   (param),                                 \
                   _xmlsec_code,                            \
                   xmlSecErrorsSafeString(_xmlsec_message)  \
        );                                                  \
    } while(0)

/**
 * @brief Macro. Reports XSLT errors.
 * @details Macro. The XMLSec library macro for reporting XSLT errors.
 * @param errorFunction the failed function.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 * @note The reported error is the thread-local last libxml2 error
 * (xmlGetLastError()); if the failing call did not set a new error
 * (e.g. on out-of-memory, or because libxslt reports errors through
 * its own handler and does not set it), the reported code/message
 * may come from an earlier, unrelated call in the same thread.
 */
#define xmlSecXsltError(errorFunction, errorObject)         \
    do {                                                    \
        const xmlError * _xmlsec_error = xmlGetLastError(); \
        int _xmlsec_code = (_xmlsec_error != NULL) ? _xmlsec_error->code : 0; \
        const char* _xmlsec_message = (_xmlsec_error != NULL) ? _xmlsec_error->message : NULL; \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                   (const char*)(errorObject),              \
                   (errorFunction),                         \
                   XMLSEC_ERRORS_R_XSLT_FAILED,             \
                   "xslt error: %d: %s",                    \
                   _xmlsec_code,                            \
                   xmlSecErrorsSafeString(_xmlsec_message)  \
        );                                                  \
    } while(0)

/**
 * @brief Macro. Reports IO errors.
 * @details Macro. The XMLSec library macro for reporting IO errors.
 * @param errorFunction the failed function.
 * @param name the filename, function name, uri, etc.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecIOError(errorFunction, name, errorObject)     \
    do {                                                    \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                   (const char*)(errorObject),              \
                   (errorFunction),                         \
                   XMLSEC_ERRORS_R_IO_FAILED,               \
                   "name=\"%s\"; errno=%d",                 \
                   xmlSecErrorsSafeString(name),            \
                   errno                                    \
        );                                                  \
    } while(0)

/**
 * @brief Macro. Reports "not implemented" errors.
 * @details Macro. The XMLSec library macro for reporting "not implemented" errors.
 * @param msg the extra message.
 */
#define xmlSecNotImplementedError(msg) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    NULL,                                   \
                    NULL,                                   \
                    XMLSEC_ERRORS_R_NOT_IMPLEMENTED,        \
                    "details=%s",                           \
                    xmlSecErrorsSafeString(msg)             \
        )

/**
 * @brief Macro. Reports "not implemented" errors.
 * @details Macro. The XMLSec library macro for reporting "not implemented" errors.
 * @param msg the extra message.
 * @param param the extra message param.
 */
#define xmlSecNotImplementedError2(msg, param) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    NULL,                                   \
                    NULL,                                   \
                    XMLSEC_ERRORS_R_NOT_IMPLEMENTED,        \
                    (msg), (param)                          \
        )

/**
 * @brief Macro. Reports "invalid size" errors expecting exact match.
 * @details Macro. The XMLSec library macro for reporting "invalid size" errors when we expect an exact match.
 * @param name the name of the variable, parameter, etc.
 * @param actual the actual value.
 * @param expected the expected value.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecInvalidSizeError(name, actual, expected, errorObject) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    XMLSEC_ERRORS_R_INVALID_SIZE,           \
                    "invalid size for '%s': actual=" XMLSEC_SIZE_FMT " is not equal to expected=" XMLSEC_SIZE_FMT, \
                    xmlSecErrorsSafeString(name),           \
                    (actual),                               \
                    (expected)                              \
        )

/**
 * @brief Macro. Reports "invalid size" errors expecting minimum size.
 * @details Macro. The XMLSec library macro for reporting "invalid size" errors when we expect at least the expected size.
 * @param name the name of the variable, parameter, etc.
 * @param actual the actual value.
 * @param expected the expected value.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecInvalidSizeLessThanError(name, actual, expected, errorObject) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    XMLSEC_ERRORS_R_INVALID_SIZE,           \
                    "invalid size for '%s': actual=" XMLSEC_SIZE_FMT " is less than expected=" XMLSEC_SIZE_FMT, \
                    xmlSecErrorsSafeString(name),           \
                    (actual),                               \
                    (expected)                              \
        )

/**
 * @brief Macro. Reports "invalid size" errors expecting maximum size.
 * @details Macro. The XMLSec library macro for reporting "invalid size" errors when we expect at most the expected size.
 * @param name the name of the variable, parameter, etc.
 * @param actual the actual value.
 * @param expected the expected value.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecInvalidSizeMoreThanError(name, actual, expected, errorObject) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    XMLSEC_ERRORS_R_INVALID_SIZE,           \
                    "invalid size for '%s': actual=" XMLSEC_SIZE_FMT " is greater than expected=" XMLSEC_SIZE_FMT, \
                    xmlSecErrorsSafeString(name),           \
                    (actual),                               \
                    (expected)                              \
        )

/**
 * @brief Macro. Reports "invalid size" errors expecting a multiple of a divisor.
 * @details Macro. The XMLSec library macro for reporting "invalid size" errors when we expect the size to be a multiple of the divisor.
 * @param name the name of the variable, parameter, etc.
 * @param actual the actual value.
 * @param divisor the expected divisor.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecInvalidSizeNotMultipleOfError(name, actual, divisor, errorObject) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    XMLSEC_ERRORS_R_INVALID_SIZE,           \
                    "invalid size for '%s': actual=" XMLSEC_SIZE_FMT " is not a multiple of " XMLSEC_SIZE_FMT, \
                    xmlSecErrorsSafeString(name),           \
                    (actual),                               \
                    (divisor)                               \
        )

/**
 * @brief Macro. Reports "invalid size" errors (other).
 * @details Macro. The XMLSec library macro for reporting "invalid size" errors with a free-form message.
 * @param msg the message about the error.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecInvalidSizeOtherError(msg, errorObject) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    XMLSEC_ERRORS_R_INVALID_SIZE,           \
                    "invalid size: %s",                     \
                    xmlSecErrorsSafeString(msg)             \
        )

/**
 * @brief Macro. Reports "invalid data" errors.
 * @details Macro. The XMLSec library macro for reporting "invalid data" errors.
 * @param msg the message with explanation.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecInvalidDataError(msg, errorObject) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    XMLSEC_ERRORS_R_INVALID_DATA,           \
                    "%s",                                   \
                    xmlSecErrorsSafeString(msg)             \
        )


/**
 * @brief Macro. Reports "invalid data" errors for string values.
 * @details Macro. The XMLSec library macro for reporting "invalid data" errors for strings.
 * @param name the name of the variable, parameter, etc.
 * @param actual the actual string value.
 * @param expected the expected value(s) as a string.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecInvalidStringDataError(name, actual, expected, errorObject) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    XMLSEC_ERRORS_R_INVALID_DATA,           \
                    "invalid data for '%s': actual='%s' and expected %s", \
                    xmlSecErrorsSafeString(name),           \
                    xmlSecErrorsSafeString(actual),         \
                    xmlSecErrorsSafeString(expected)        \
        )

/**
 * @brief Macro. Reports "invalid data" errors for integer values.
 * @details Macro. The XMLSec library macro for reporting "invalid data" errors for integers.
 * @param name the name of the variable, parameter, etc.
 * @param actual the actual integer value.
 * @param expected the expected value(s) as a string.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecInvalidIntegerDataError(name, actual, expected, errorObject) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    XMLSEC_ERRORS_R_INVALID_DATA,           \
                    "invalid data for '%s': actual=%d and expected %s", \
                    xmlSecErrorsSafeString(name),           \
                    (actual),                               \
                    xmlSecErrorsSafeString(expected)        \
        )

/**
 * @brief Macro. Reports "invalid data" errors for integer values.
 * @details Macro. The XMLSec library macro for reporting "invalid data" errors for integers.
 * @param name1 the name of the first variable, parameter, etc.
 * @param actual1 the actual first integer value.
 * @param name2 the name of the second variable, parameter, etc.
 * @param actual2 the actual second integer value.
 * @param expected the expected value(s) as a string.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecInvalidIntegerDataError2(name1, actual1, name2, actual2, expected, errorObject) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    XMLSEC_ERRORS_R_INVALID_DATA,           \
                    "invalid data: actual value '%s'=%d, actual value '%s'=%d and expected %s", \
                    xmlSecErrorsSafeString(name1),          \
                    (actual1),                              \
                    xmlSecErrorsSafeString(name2),          \
                    (actual2),                              \
                    xmlSecErrorsSafeString(expected)        \
        )

/**
 * @brief Macro. Reports "invalid data" errors for xmlSecSize values.
 * @details Macro. The XMLSec library macro for reporting "invalid data" errors for xmlSecSize.
 * @param name the name of the variable, parameter, etc.
 * @param actual the actual xmlSecSize value.
 * @param expected the expected value(s) as a string.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecInvalidSizeDataError(name, actual, expected, errorObject) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    XMLSEC_ERRORS_R_INVALID_DATA,           \
                    "invalid data for '%s': actual=" XMLSEC_SIZE_FMT " and expected %s", \
                    xmlSecErrorsSafeString(name),           \
                    (actual),                               \
                    xmlSecErrorsSafeString(expected)        \
        )

/**
 * @brief Macro. Reports "invalid data" errors for xmlSecSize values.
 * @details Macro. The XMLSec library macro for reporting "invalid data" errors for xmlSecSize.
 * @param name1 the name of the first variable, parameter, etc.
 * @param actual1 the actual first xmlSecSize value.
 * @param name2 the name of the second variable, parameter, etc.
 * @param actual2 the actual second xmlSecSize value.
 * @param expected the expected value(s) as a string.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecInvalidSizeDataError2(name1, actual1, name2, actual2, expected, errorObject) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    XMLSEC_ERRORS_R_INVALID_DATA,           \
                    "invalid data: actual value '%s'=" XMLSEC_SIZE_FMT ", actual value '%s'=" XMLSEC_SIZE_FMT " and expected %s", \
                    xmlSecErrorsSafeString(name1),          \
                    (actual1),                              \
                    xmlSecErrorsSafeString(name2),          \
                    (actual2),                              \
                    xmlSecErrorsSafeString(expected)        \
        )

/**
 * @brief Macro. Reports "invalid type" errors.
 * @details Macro. The XMLSec library macro for reporting "invalid type" errors.
 * @param msg the message with explanation.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecInvalidTypeError(msg, errorObject)            \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    XMLSEC_ERRORS_R_INVALID_TYPE,           \
                    "%s",                                   \
                    xmlSecErrorsSafeString(msg)             \
        )

/**
 * @brief Macro. Reports "invalid type" errors for string values.
 * @details Macro. The XMLSec library macro for reporting "invalid type" errors for strings.
 * @param name the name of the variable, parameter, etc.
 * @param actual the actual value as a string.
 * @param expected the expected value(s) as a string.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecInvalidStringTypeError(name, actual, expected, errorObject) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    XMLSEC_ERRORS_R_INVALID_TYPE,           \
                    "invalid type for '%s': actual='%s' and expected %s", \
                    xmlSecErrorsSafeString(name),           \
                    xmlSecErrorsSafeString(actual),         \
                    xmlSecErrorsSafeString(expected)        \
        )

/**
 * @brief Macro. Reports "invalid type" errors for integer values.
 * @details Macro. The XMLSec library macro for reporting "invalid type" errors for integers.
 * @param name the name of the variable, parameter, etc.
 * @param actual the actual integer value.
 * @param expected the expected value(s) as a string.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecInvalidIntegerTypeError(name, actual, expected, errorObject) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    XMLSEC_ERRORS_R_INVALID_TYPE,           \
                    "invalid type for '%s': actual=%d and expected %s", \
                    xmlSecErrorsSafeString(name),           \
                    (actual),                               \
                    xmlSecErrorsSafeString(expected)        \
        )

/**
 * @brief Macro. Reports "invalid type" errors for integer values.
 * @details Macro. The XMLSec library macro for reporting "invalid type" errors for integers.
 * @param name1 the name of the first variable, parameter, etc.
 * @param actual1 the actual first integer value.
 * @param name2 the name of the second variable, parameter, etc.
 * @param actual2 the actual second integer value.
 * @param expected the expected value(s) as a string.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecInvalidIntegerTypeError2(name1, actual1, name2, actual2, expected, errorObject) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    XMLSEC_ERRORS_R_INVALID_TYPE,           \
                    "invalid type: actual value '%s'=%d, actual value '%s'=%d and expected %s", \
                    xmlSecErrorsSafeString(name1),          \
                    (actual1),                              \
                    xmlSecErrorsSafeString(name2),          \
                    (actual2),                              \
                    xmlSecErrorsSafeString(expected)        \
        )


/**
 * @brief Macro. Reports "unsupported enum value" errors.
 * @details Macro. The XMLSec library macro for reporting "unsupported enum value" errors.
 * @param name the name of the variable, parameter, etc.
 * @param actual the actual value.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecUnsupportedEnumValueError(name, actual, errorObject) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    XMLSEC_ERRORS_R_INVALID_TYPE,           \
                    "unsupported value for '%s': " XMLSEC_ENUM_FMT, \
                    xmlSecErrorsSafeString(name),           \
                    XMLSEC_ENUM_CAST(actual)                \
        )


/**
 * @brief Macro. Reports invalid node errors.
 * @details Macro. The XMLSec library macro for reporting invalid node errors.
 * @param actualNode the actual node.
 * @param expectedNodeName the expected node name.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecInvalidNodeError(actualNode, expectedNodeName, errorObject) \
    do {                                                    \
        const char* _xmlsec_actualNodeName = xmlSecNodeGetName(actualNode); \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                   (const char*)(errorObject),              \
                   NULL,                                    \
                   XMLSEC_ERRORS_R_INVALID_NODE,            \
                   "actual=%s; expected=%s",                \
                   xmlSecErrorsSafeString(_xmlsec_actualNodeName), \
                   xmlSecErrorsSafeString(expectedNodeName) \
        );                                                  \
    } while(0)

/**
 * @brief Macro. Reports invalid node content errors.
 * @details Macro. The XMLSec library macro for reporting invalid node content errors.
 * @param node the node.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 * @param reason the reason why node content is invalid.
 */
#define xmlSecInvalidNodeContentError(node, errorObject, reason) \
    do {                                                    \
        const char* _xmlsec_nName = xmlSecNodeGetName(node); \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                   (const char*)(errorObject),              \
                   NULL,                                    \
                   XMLSEC_ERRORS_R_INVALID_NODE_CONTENT,    \
                   "node=%s; reason=%s",                    \
                   xmlSecErrorsSafeString(_xmlsec_nName),   \
                   xmlSecErrorsSafeString(reason)           \
        );                                                  \
    } while(0)

/**
 * @brief Macro. Reports invalid node content errors.
 * @details Macro. The XMLSec library macro for reporting invalid node content errors.
 * @param node the node.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 * @param msg the extra message (must be a string literal prepended to the error
 * format; % sequences in it are interpreted as conversions).
 * @param param the extra message param.
 */
#define xmlSecInvalidNodeContentError2(node, errorObject, msg, param) \
    do {                                                    \
        const char* _xmlsec_nName = xmlSecNodeGetName(node); \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                   (const char*)(errorObject),              \
                   NULL,                                    \
                   XMLSEC_ERRORS_R_INVALID_NODE_CONTENT,    \
                   msg "; node=%s",                         \
                   (param),                                 \
                   xmlSecErrorsSafeString(_xmlsec_nName)    \
        );                                                  \
    } while(0)

/**
 * @brief Macro. Reports invalid node content errors.
 * @details Macro. The XMLSec library macro for reporting invalid node content errors.
 * @param node the node.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 * @param msg the extra message (must be a string literal prepended to the error
 * format; % sequences in it are interpreted as conversions).
 * @param param1 the extra message param1.
 * @param param2 the extra message param2.
 */
#define xmlSecInvalidNodeContentError3(node, errorObject, msg, param1, param2) \
    do {                                                    \
        const char* _xmlsec_nName = xmlSecNodeGetName(node); \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                   (const char*)(errorObject),              \
                   NULL,                                    \
                   XMLSEC_ERRORS_R_INVALID_NODE_CONTENT,    \
                   msg "; node=%s",                         \
                   (param1),                                \
                   (param2),                                \
                   xmlSecErrorsSafeString(_xmlsec_nName)    \
        );                                                  \
    } while(0)


/**
 * @brief Macro. Reports invalid node attribute errors.
 * @details Macro. The XMLSec library macro for reporting invalid node attribute errors.
 * @param node the node.
 * @param attrName the attribute name.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 * @param reason the reason why the node attribute is invalid.
 */
#define xmlSecInvalidNodeAttributeError(node, attrName, errorObject, reason) \
    do {                                                    \
        const char* _xmlsec_nName = xmlSecNodeGetName(node); \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                   (const char*)(errorObject),              \
                   NULL,                                    \
                   XMLSEC_ERRORS_R_INVALID_NODE_ATTRIBUTE,  \
                   "node=%s; attribute=%s; reason=%s",      \
                   xmlSecErrorsSafeString(_xmlsec_nName),   \
                   xmlSecErrorsSafeString(attrName),        \
                   xmlSecErrorsSafeString(reason)           \
        );                                                  \
    } while(0)

/**
 * @brief Macro. Reports node already present errors.
 * @details Macro. The XMLSec library macro for reporting node already present errors.
 * @param parent the parent node.
 * @param nodeName the node name.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecNodeAlreadyPresentError(parent, nodeName, errorObject) \
    do {                                                    \
        const char* _xmlsec_pName = xmlSecNodeGetName(parent); \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                   (const char*)(errorObject),              \
                   NULL,                                    \
                   XMLSEC_ERRORS_R_NODE_ALREADY_PRESENT,    \
                   "parent=%s; node=%s",                    \
                   xmlSecErrorsSafeString(_xmlsec_pName),   \
                   xmlSecErrorsSafeString(nodeName)         \
        );                                                  \
    } while(0)

/**
 * @brief Macro. Reports unexpected node errors.
 * @details Macro. The XMLSec library macro for reporting unexpected node errors.
 * @param node the node.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecUnexpectedNodeError(node, errorObject)        \
    do {                                                    \
        const char* _xmlsec_nName = xmlSecNodeGetName(node); \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                   (const char*)(errorObject),              \
                   NULL,                                    \
                   XMLSEC_ERRORS_R_UNEXPECTED_NODE,         \
                   "node=%s",                               \
                   xmlSecErrorsSafeString(_xmlsec_nName)    \
        );                                                  \
    } while(0)

/**
 * @brief Macro. Reports node not found errors.
 * @details Macro. The XMLSec library macro for reporting node not found errors.
 * @param errorFunction the failed function.
 * @param startNode the search start node.
 * @param targetNodeName the expected child node name.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecNodeNotFoundError(errorFunction, startNode, targetNodeName, errorObject) \
    do {                                                    \
        const char* _xmlsec_startNodeName = xmlSecNodeGetName(startNode); \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                   (const char*)(errorObject),              \
                   (errorFunction),                         \
                   XMLSEC_ERRORS_R_NODE_NOT_FOUND,          \
                   "startNode=%s; target=%s",               \
                   xmlSecErrorsSafeString(_xmlsec_startNodeName), \
                   xmlSecErrorsSafeString(targetNodeName)   \
        );                                                  \
    } while(0)

/**
 * @brief Macro. Reports invalid transform errors.
 * @details Macro. The XMLSec library macro for reporting invalid transform errors.
 * @param transform the transform.
 */
#define xmlSecInvalidTransformError(transform)              \
    do {                                                    \
        const xmlSecTransformPtr _xmlsec_transform = (transform); \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                   (const char*)xmlSecTransformGetName(_xmlsec_transform), \
                   NULL,                                    \
                   XMLSEC_ERRORS_R_INVALID_TRANSFORM,       \
                   XMLSEC_ERRORS_NO_MESSAGE                 \
        );                                                  \
    } while(0)

/**
 * @brief Macro. Reports invalid transform errors.
 * @details Macro. The XMLSec library macro for reporting invalid transform errors.
 * @param transform the transform.
 * @param msg the extra message.
 * @param param the extra message param.
 */
#define xmlSecInvalidTransformError2(transform, msg, param) \
    do {                                                    \
        const xmlSecTransformPtr _xmlsec_transform = (transform); \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                   (const char*)xmlSecTransformGetName(_xmlsec_transform), \
                   NULL,                                    \
                   XMLSEC_ERRORS_R_INVALID_TRANSFORM,       \
                   (msg), (param)                           \
        );                                                  \
    } while(0)

/**
 * @brief Macro. Reports invalid transform errors.
 * @details Macro. The XMLSec library macro for reporting invalid transform errors.
 * @param transform the transform.
 * @param msg the extra message.
 * @param param1 the extra message param1.
 * @param param2 the extra message param2.
 */
#define xmlSecInvalidTransformError3(transform, msg, param1, param2) \
    do {                                                    \
        const xmlSecTransformPtr _xmlsec_transform = (transform); \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                   (const char*)xmlSecTransformGetName(_xmlsec_transform), \
                   NULL,                                    \
                   XMLSEC_ERRORS_R_INVALID_TRANSFORM,       \
                   (msg), (param1), (param2)                \
        );                                                  \
    } while(0)

/**
 * @brief Macro. Reports invalid transform status errors.
 * @details Macro. The XMLSec library macro for reporting invalid transform status errors.
 * @param transform the transform.
 */
#define xmlSecInvalidTransformStatusError(transform)    \
    do {                                                \
        const xmlSecTransformPtr _xmlsec_transform = (transform); \
        xmlSecError(XMLSEC_ERRORS_HERE,                 \
                   (const char*)xmlSecTransformGetName(_xmlsec_transform), \
                   NULL,                                \
                   XMLSEC_ERRORS_R_INVALID_STATUS,      \
                   "transformStatus=" XMLSEC_ENUM_FMT,  \
                   XMLSEC_ENUM_CAST((_xmlsec_transform) != NULL ? (_xmlsec_transform)->status : xmlSecTransformStatusNone) \
        );                                              \
    } while(0)

/**
 * @brief Macro. Reports invalid transform status errors.
 * @details Macro. The XMLSec library macro for reporting invalid transform status errors.
 * @param transform the transform.
 * @param msg the extra message (a string literal appended to the error format).
 */
#define xmlSecInvalidTransformStatusError2(transform, msg) \
    do {                                                    \
        const xmlSecTransformPtr _xmlsec_transform = (transform); \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                   (const char*)xmlSecTransformGetName(_xmlsec_transform), \
                   NULL,                                    \
                   XMLSEC_ERRORS_R_INVALID_STATUS,          \
                   "transformStatus=" XMLSEC_ENUM_FMT "; msg=" msg, \
                   XMLSEC_ENUM_CAST((_xmlsec_transform) != NULL ? (_xmlsec_transform)->status : xmlSecTransformStatusNone) \
        );                                                  \
    } while(0)

/**
 * @brief Macro. Reports invalid key data size errors.
 * @details Macro. The XMLSec library macro for reporting "invalid key data size" errors.
 * @param actual the actual value.
 * @param expected the expected value(s).
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecInvalidKeyDataSizeError(actual, expected, errorObject) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    XMLSEC_ERRORS_R_INVALID_KEY_DATA_SIZE,  \
                    "invalid key data size: actual=" XMLSEC_SIZE_FMT " and expected=" XMLSEC_SIZE_FMT, \
                    (actual),                               \
                    (expected)                              \
        )

/**
 * @brief Macro. Reports invalid (zero) key data size errors.
 * @details Macro. The XMLSec library macro for reporting "invalid (zero) key data size" errors.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecInvalidZeroKeyDataSizeError(errorObject)      \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    XMLSEC_ERRORS_R_INVALID_KEY_DATA_SIZE,  \
                    "invalid zero key data size"            \
        )

/**
 * @brief Macro. Reports impossible cast errors.
 * @details Macro. The XMLSec library macro for reporting impossible cast errors.
 * @param srcType the source value type.
 * @param srcVal the source value.
 * @param srcFmt the source type printf format (e.g. "%d").
 * @param dstType the destination cast type.
 * @param dstMinVal the destination type min value.
 * @param dstMaxVal the destination type max value.
 * @param dstFmt the destination type printf format (e.g. "%lu").
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 */
#define xmlSecImpossibleCastError(srcType, srcVal, srcFmt, dstType, dstMinVal, dstMaxVal, dstFmt, errorObject) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    XMLSEC_ERRORS_R_CAST_IMPOSSIBLE,        \
                    "src-type=" #srcType "; src-val=" srcFmt  \
                    "; dst-type=" #dstType "; dst-min=" dstFmt \
                    "; dst-max=" dstFmt,                    \
                    (srcVal), (dstMinVal), (dstMaxVal)      \
        )

/**
 * @brief Macro. Reports other XMLSec errors.
 * @details Macro. The XMLSec library macro for reporting other XMLSec errors.
 * @param code the error code.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 * @param details the error message.
 */
#define xmlSecOtherError(code, errorObject, details)        \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    (code),                                 \
                    "details=%s",                           \
                    xmlSecErrorsSafeString(details)         \
        )

/**
 * @brief Macro. Reports other XMLSec errors.
 * @details Macro. The XMLSec library macro for reporting other XMLSec errors.
 * @param code the error code.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 * @param msg the extra message.
 * @param param the extra message param.
 */
#define xmlSecOtherError2(code, errorObject, msg, param)    \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    (code),                                 \
                    (msg), (param)                          \
        )

/**
 * @brief Macro. Reports other XMLSec errors.
 * @details Macro. The XMLSec library macro for reporting other XMLSec errors.
 * @param code the error code.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 * @param msg the extra message.
 * @param param1 the extra message param1.
 * @param param2 the extra message param2.
 */
#define xmlSecOtherError3(code, errorObject, msg, param1, param2) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    (code),                                 \
                    (msg), (param1), (param2)               \
        )

/**
 * @brief Macro. Reports other XMLSec errors.
 * @details Macro. The XMLSec library macro for reporting other XMLSec errors.
 * @param code the error code.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 * @param msg the extra message.
 * @param param1 the extra message param1.
 * @param param2 the extra message param2.
 * @param param3 the extra message param3.
 */
#define xmlSecOtherError4(code, errorObject, msg, param1, param2, param3) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    (code),                                 \
                    (msg), (param1), (param2), (param3)     \
        )

/**
 * @brief Macro. Reports other XMLSec errors.
 * @details Macro. The XMLSec library macro for reporting other XMLSec errors.
 * @param code the error code.
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 * @param msg the extra message.
 * @param param1 the extra message param1.
 * @param param2 the extra message param2.
 * @param param3 the extra message param3.
 * @param param4 the extra message param4.
 */
#define xmlSecOtherError5(code, errorObject, msg, param1, param2, param3, param4) \
        xmlSecError(XMLSEC_ERRORS_HERE,                     \
                    (const char*)(errorObject),             \
                    NULL,                                   \
                    (code),                                 \
                    (msg), (param1), (param2), (param3), (param4) \
        )


/**
 * @brief Returns 1 if the crypto library error log dump on exit is enabled.
 * @details Returns 1 if the crypto library error log dump on exit is enabled or 0 otherwise (only supported by OpenSSL).
 */
XMLSEC_EXPORT int   xmlSecErrorsPrintCryptoLibraryLogOnExitIsEnabled    (void);


#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_ERRORS_HELPERS_H */
