/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_ERRORS_H
#define XMLSEC_ERRORS_H

/**
 * @defgroup xmlsec_core_errors Error Reporting
 * @ingroup xmlsec_core
 * @brief Error codes and error-reporting functions.
 * @{
 */

#include <xmlsec/exports.h>
#include <xmlsec/xmlsec.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/******************************************************************************
 *
 * Error codes
 *
******************************************************************************/
/**
 * @brief An XMLSec function failed.
 */
#define XMLSEC_ERRORS_R_XMLSEC_FAILED                   1

/**
 * @brief Failed to allocate memory error.
 */
#define XMLSEC_ERRORS_R_MALLOC_FAILED                   2

/**
 * @brief Failed to duplicate string error.
 */
#define XMLSEC_ERRORS_R_STRDUP_FAILED                   3

/**
 * @brief Crypto (e.g. OpenSSL) function failed.
 */
#define XMLSEC_ERRORS_R_CRYPTO_FAILED                   4

/**
 * @brief LibXML function failed.
 */
#define XMLSEC_ERRORS_R_XML_FAILED                      5

/**
 * @brief LibXSLT function failed.
 */
#define XMLSEC_ERRORS_R_XSLT_FAILED                     6

/**
 * @brief IO operation failed.
 */
#define XMLSEC_ERRORS_R_IO_FAILED                       7

/**
 * @brief The feature is disabled during compilation.
 * @details Check './configure --help' for the options that enable this feature.
 */
#define XMLSEC_ERRORS_R_DISABLED                        8

/**
 * @brief Feature is not implemented.
 */
#define XMLSEC_ERRORS_R_NOT_IMPLEMENTED                 9

/**
 * @brief The configuration is invalid.
 */
#define XMLSEC_ERRORS_R_INVALID_CONFIG                  10

/**
 * @brief Invalid size.
 */
#define XMLSEC_ERRORS_R_INVALID_SIZE                    11

/**
 * @brief Invalid data.
 */
#define XMLSEC_ERRORS_R_INVALID_DATA                    12

/**
 * @brief Invalid result.
 */
#define XMLSEC_ERRORS_R_INVALID_RESULT                  13

/**
 * @brief Invalid type.
 */
#define XMLSEC_ERRORS_R_INVALID_TYPE                    14

/**
 * @brief Invalid operation.
 */
#define XMLSEC_ERRORS_R_INVALID_OPERATION               15

/**
 * @brief Invalid status.
 */
#define XMLSEC_ERRORS_R_INVALID_STATUS                  16

/**
 * @brief Invalid format.
 */
#define XMLSEC_ERRORS_R_INVALID_FORMAT                  17

/**
 * @brief The data does not match our expectation.
 */
#define XMLSEC_ERRORS_R_DATA_NOT_MATCH                  18

/**
 * @brief Version mismatch.
 */
#define XMLSEC_ERRORS_R_INVALID_VERSION                 19

/**
 * @brief Invalid node.
 */
#define XMLSEC_ERRORS_R_INVALID_NODE                    21

/**
 * @brief Invalid node content.
 */
#define XMLSEC_ERRORS_R_INVALID_NODE_CONTENT            22

/**
 * @brief Invalid node attribute.
 */
#define XMLSEC_ERRORS_R_INVALID_NODE_ATTRIBUTE          23

/**
 * @brief Missing node attribute.
 */
#define XMLSEC_ERRORS_R_MISSING_NODE_ATTRIBUTE          25

/**
 * @brief Node already present.
 */
#define XMLSEC_ERRORS_R_NODE_ALREADY_PRESENT            26

/**
 * @brief Unexpected node.
 */
#define XMLSEC_ERRORS_R_UNEXPECTED_NODE                 27

/**
 * @brief Node not found.
 */
#define XMLSEC_ERRORS_R_NODE_NOT_FOUND                  28

/**
 * @brief This transform is invalid.
 */
#define XMLSEC_ERRORS_R_INVALID_TRANSFORM               31

/**
 * @brief Key is invalid for this transform.
 */
#define XMLSEC_ERRORS_R_INVALID_TRANSFORM_KEY           32

/**
 * @brief Invalid URI type.
 */
#define XMLSEC_ERRORS_R_INVALID_URI_TYPE                33

/**
 * @brief The transform requires the same document as context.
 * @details The transform requires the input document to be the same as the context.
 */
#define XMLSEC_ERRORS_R_TRANSFORM_SAME_DOCUMENT_REQUIRED        34

/**
 * @brief The transform is disabled.
 */
#define XMLSEC_ERRORS_R_TRANSFORM_DISABLED              35

/**
 * @brief Invalid or unsupported algorithm.
 */
#define XMLSEC_ERRORS_R_INVALID_ALGORITHM               36

/**
 * @brief Key data is invalid.
 */
#define XMLSEC_ERRORS_R_INVALID_KEY_DATA                41

/**
 * @brief Key data is not found.
 */
#define XMLSEC_ERRORS_R_KEY_DATA_NOT_FOUND              42

/**
 * @brief The key data already exists.
 */
#define XMLSEC_ERRORS_R_KEY_DATA_ALREADY_EXIST          43

/**
 * @brief Invalid key data size.
 */
#define XMLSEC_ERRORS_R_INVALID_KEY_DATA_SIZE           44

/**
 * @brief Key not found.
 */
#define XMLSEC_ERRORS_R_KEY_NOT_FOUND                   45

/**
 * @brief The key data type is disabled.
 */
#define XMLSEC_ERRORS_R_KEYDATA_DISABLED                46

/**
 * @brief Maximum retrieval level reached.
 */
#define XMLSEC_ERRORS_R_MAX_RETRIEVALS_LEVEL            51

/**
 * @brief Key data type mismatch in dsig:RetrievalMethod node.
 * @details The retrieved key data type does not match the one specified in the &lt;dsig:RetrievalMethod/&gt; node.
 */
#define XMLSEC_ERRORS_R_RETRIEVAL_TYPE_MISMATCH         52

/**
 * @brief Key data type mismatch in dsig:RetrievalMethod node.
 * DEPRECATED. Use #XMLSEC_ERRORS_R_RETRIEVAL_TYPE_MISMATCH instead.
 */
#define XMLSEC_ERRORS_R_MAX_RETRIEVAL_TYPE_MISMATCH     XMLSEC_ERRORS_R_RETRIEVAL_TYPE_MISMATCH

/**
 * @brief Max allowed KeyInfoReference level reached.
 */
#define XMLSEC_ERRORS_R_MAX_KEYINFOREFERENCE_LEVEL      53

/**
 * @brief Max allowed number of <dsig:KeyInfo /> child elements reached.
 */
#define XMLSEC_ERRORS_R_MAX_KEYINFO_CHILDREN            54

/**
 * @brief Max allowed number of <dsig:X509Data /> child elements reached.
 */
#define XMLSEC_ERRORS_R_MAX_X509DATA_CHILDREN           55

/**
 * @brief Max allowed number of <dsig:Transforms /> child elements reached.
 */
#define XMLSEC_ERRORS_R_MAX_TRANSFORMS_CHILDREN         56

/**
 * @brief Max allowed number of <dsig:Reference /> elements reached.
 */
#define XMLSEC_ERRORS_R_MAX_REFERENCES                  57

/**
 * @brief Max EncryptedKey level reached.
 */
#define XMLSEC_ERRORS_R_MAX_ENCKEY_LEVEL                61

/**
 * @brief Certificate verification failed.
 */
#define XMLSEC_ERRORS_R_CERT_VERIFY_FAILED              71

/**
 * @brief Requested certificate is not found.
 */
#define XMLSEC_ERRORS_R_CERT_NOT_FOUND                  72

/**
 * @brief The certificate is revoked.
 */
#define XMLSEC_ERRORS_R_CERT_REVOKED                    73

/**
 * @brief Failed to get certificate issuer.
 */
#define XMLSEC_ERRORS_R_CERT_ISSUER_FAILED              74

/**
 * @brief "Not valid before" verification failed.
 */
#define XMLSEC_ERRORS_R_CERT_NOT_YET_VALID              75

/**
 * @brief "Not valid after" verification failed.
 */
#define XMLSEC_ERRORS_R_CERT_HAS_EXPIRED                76

/**
 * @brief CRL verification failed.
 */
#define XMLSEC_ERRORS_R_CRL_VERIFY_FAILED               77

/**
 * @brief "Last update" CRL verification failed.
 */
#define XMLSEC_ERRORS_R_CRL_NOT_YET_VALID               78

/**
 * @brief "Next update" CRL verification failed.
 */
#define XMLSEC_ERRORS_R_CRL_HAS_EXPIRED                 79

/**
 * @brief The &lt;dsig:Reference/&gt; nodes were not found.
 */
#define XMLSEC_ERRORS_R_DSIG_NO_REFERENCES              81

/**
 * @brief The &lt;dsig:Reference/&gt; validation failed.
 */
#define XMLSEC_ERRORS_R_DSIG_INVALID_REFERENCE          82

/**
 * @brief Invalid assertion.
 */
#define XMLSEC_ERRORS_R_ASSERTION                       100

/**
 * @brief Impossible to cast from one type to another.
 */
#define XMLSEC_ERRORS_R_CAST_IMPOSSIBLE                 101

/**
 * @brief Dynamic loading of a crypto library failed.
 */
#define XMLSEC_ERRORS_R_DL_FAILED                       102

/**
 * @brief Impossible to cast from one type to another.
 * DEPRECATED. Use #XMLSEC_ERRORS_R_CAST_IMPOSSIBLE instead.
 */
#define XMLSEC_ERROR_R_CAST_IMPOSSIBLE                  XMLSEC_ERRORS_R_CAST_IMPOSSIBLE

/**
 * @brief The legacy upper bound of the xmlsec error code space.
 * DEPRECATED. No longer used by the library; provided for source compatibility with xmlsec 1.3.12 and earlier.
 */
#define XMLSEC_ERRORS_MAX_NUMBER                        256


/******************************************************************************
 *
 * Error functions
 *
******************************************************************************/
/**
 * @brief The errors reporting callback function.
 * @details The error message is formatted into a fixed size internal buffer
 * before the callback is invoked, so a message longer than that buffer is
 * silently truncated.
 * @param file the error location file name (__FILE__ macro).
 * @param line the error location line number (__LINE__ macro).
 * @param func the error location function name (XMLSEC_FUNCTION macro).
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 * @param errorSubject the specific error subject.
 * @param reason the error code.
 * @param msg the additional error message (an empty string when the reported
 *        error has no message).
 */
typedef void (*xmlSecErrorsCallback)                            (const char* file,
                                                                 int line,
                                                                 const char* func,
                                                                 const char* errorObject,
                                                                 const char* errorSubject,
                                                                 int reason,
                                                                 const char* msg);



XMLSEC_EXPORT void              xmlSecErrorsInit                (void);
XMLSEC_EXPORT void              xmlSecErrorsShutdown            (void);
XMLSEC_EXPORT void              xmlSecErrorsSetCallback         (xmlSecErrorsCallback callback);
XMLSEC_EXPORT void              xmlSecErrorsClearCallback       (void);
XMLSEC_EXPORT void              xmlSecErrorsDefaultCallback     (const char* file,
                                                                 int line,
                                                                 const char* func,
                                                                 const char* errorObject,
                                                                 const char* errorSubject,
                                                                 int reason,
                                                                 const char* msg);
XMLSEC_EXPORT void              xmlSecErrorsDefaultCallbackEnableOutput
                                                                (int enabled);

XMLSEC_EXPORT int               xmlSecErrorsGetCode             (xmlSecSize pos);
XMLSEC_EXPORT const char*       xmlSecErrorsGetMsg              (xmlSecSize pos);


XMLSEC_EXPORT void              xmlSecErrorsPrintCryptoLibraryLogOnExitSet      (int enabled);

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
#ifdef __GNUC__
/**
 * @brief Printf-style format-string attribute for xmlSecError() (GCC/Clang only).
 * @details Printf-style format-string attribute for the xmlSecError() function (GCC/Clang only; empty on other compilers).
 */
#define XMLSEC_ERRORS_PRINTF_ATTRIBUTE          __attribute__ ((format (printf, 7, 8)))
#else /* __GNUC__ */
#define XMLSEC_ERRORS_PRINTF_ATTRIBUTE
#endif /* __GNUC__ */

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


XMLSEC_EXPORT void xmlSecError                          (const char* file,
                                                         int line,
                                                         const char* func,
                                                         const char* errorObject,
                                                         const char* errorSubject,
                                                         int reason,
                                                         const char* msg, ...) XMLSEC_ERRORS_PRINTF_ATTRIBUTE;

/******************************************************************************
 *
 * Assertions
 *
******************************************************************************/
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

/** @} */ /* xmlsec_core_errors */

#endif /* XMLSEC_ERRORS_H */
