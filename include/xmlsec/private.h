/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_PRIVATE_H
#define XMLSEC_PRIVATE_H
/**
 * @brief Internal declarations — do not use outside of xmlsec.
 */

#ifndef XMLSEC_PRIVATE
#error "this file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries"
#endif /* XMLSEC_PRIVATE */

#include <xmlsec/xmlsec.h>
#include <xmlsec/keysdata.h>
#include <xmlsec/keys.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/transforms.h>
#include <xmlsec/errors.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/******************************************************************************
 *
 * Errors
 *
 *****************************************************************************/
XMLSEC_EXPORT void              xmlSecErrorsSetSystemCallback         (xmlSecErrorsCallback callback);

/**
 * @brief Macro used to signal unused function parameters
 */
#ifndef XMLSEC_ATTRIBUTE_UNUSED
#if defined(__GNUC__) || defined(__clang__)
#define XMLSEC_ATTRIBUTE_UNUSED __attribute__((unused))
#else  /*  defined(__GNUC__) || defined(__clang__) */
#define XMLSEC_ATTRIBUTE_UNUSED
#endif /*  defined(__GNUC__) || defined(__clang__) */
#endif  /* XMLSEC_ATTRIBUTE_UNUSED */

/**
 * @brief Macro used to signal unused function parameters or unused variables.
 * @param param the parameter or variable without references.
 */
#ifndef XMLSEC_UNREFERENCED
#define XMLSEC_UNREFERENCED(param)   ((void)(param))
#endif /* XMLSEC_UNREFERENCED */

/******************************************************************************
 *
 * Various constants used throughout the XMLSec library. All these constants
 * are defined with reasonable default values but can be overridden at compile
 * time using -D&lt;CONSTANT_NAME&gt;=&lt;value&gt; CFLAGS or similar mechanisms.
 *
 *****************************************************************************/

/**
 * @brief The maximum size (in bytes) of a BN value converted to a string
 * for the #xmlSecBnToString function.
 * @details The BN string conversion routines process the input byte by byte
 * and the total cost grows with the square of the BN size. The actual usage
 * in the XMLSec library is limited to writing X509 serial numbers, whose
 * length is limited to 20 octets (160 bits) by RFC 5280.
 */
#ifndef XMLSEC_BN_TO_STRING_MAX_SIZE
#define XMLSEC_BN_TO_STRING_MAX_SIZE                            ((xmlSecSize)256)
#endif /* XMLSEC_BN_TO_STRING_MAX_SIZE */

/**
 * @brief The maximum length of the input string for the #xmlSecBnFromString function.
 * @details The BN string parsing routines process the input digit by digit and
 * the total cost grows with the square of the string length. The actual
 * usage in the XMLSec library is limited to parsing X509 serial numbers,
 * whose length is limited to 20 octets (160 bits) by RFC 5280.
 *
 * The default value is the number of characters of the longest string
 * #xmlSecBnToString produces for a BN of #XMLSEC_BN_TO_STRING_MAX_SIZE bytes
 * (the smallest supported base, 2, needs 8 characters per byte), so that every
 * string the library writes can be read back in any supported base. Note that
 * the reverse is not true: a string of this length in a base greater than 2 can
 * describe a value that needs more than #XMLSEC_BN_TO_STRING_MAX_SIZE bytes and
 * #xmlSecBnToString will reject such a value.
 */
#ifndef XMLSEC_BN_FROM_STRING_MAX_LEN
#define XMLSEC_BN_FROM_STRING_MAX_LEN                            (XMLSEC_BN_TO_STRING_MAX_SIZE * 8)
#endif /* XMLSEC_BN_FROM_STRING_MAX_LEN */

/**
 * @brief The default max number of &lt;dsig:KeyInfo/&gt; child elements.
 * @details This limit is applied when reading &lt;dsig:KeyInfo/&gt; elements to prevent
 * excessive processing of child elements. The default max number of &lt;dsig:KeyInfo/&gt; child
 * elements processed when reading is 10 but it can be changed at compile time or
 * at runtime by setting the maxKeyInfoChildren field of the xmlSecKeyInfoCtx struct.
 * Note: 0 disables the limit.
 */
#if !defined(XMLSEC_KEYINFO_DEFAULT_MAX_KEYINFO_CHILDREN)
#define XMLSEC_KEYINFO_DEFAULT_MAX_KEYINFO_CHILDREN             10
#endif /* !defined(XMLSEC_KEYINFO_DEFAULT_MAX_KEYINFO_CHILDREN) */

/**
 * @brief The default max number of &lt;dsig:X509Data/&gt; child elements.
 * @details This limit is applied when reading &lt;dsig:X509Data/&gt; elements to prevent
 * excessive processing of child elements. The default max number of &lt;dsig:X509Data/&gt; child
 * elements processed when reading is 10 but it can be changed at compile time or
 * at runtime by setting the maxX509DataChildren field of the xmlSecKeyInfoCtx struct.
 * Note: 0 disables the limit.
 */
#if !defined(XMLSEC_KEYINFO_DEFAULT_MAX_X509DATA_CHILDREN)
#define XMLSEC_KEYINFO_DEFAULT_MAX_X509DATA_CHILDREN            10
#endif /* !defined(XMLSEC_KEYINFO_DEFAULT_MAX_X509DATA_CHILDREN) */

/**
 * @brief The default max recursion level for &lt;dsig11:KeyInfoReference/&gt; elements.
 * @details The default max recursion level when processing &lt;dsig11:KeyInfoReference/&gt; element
 * is 1 but it can be changed at compile time or at runtime by
 * setting the maxKeyInfoReferenceLevel field of the xmlSecKeyInfoCtx struct.
 */
#if !defined(XMLSEC_KEYINFO_DEFAULT_MAX_KEYINFO_REFERENCE_LEVEL)
#define XMLSEC_KEYINFO_DEFAULT_MAX_KEYINFO_REFERENCE_LEVEL      1
#endif /* !defined(XMLSEC_KEYINFO_DEFAULT_MAX_KEYINFO_REFERENCE_LEVEL) */

/**
 * @brief The default max recursion level for &lt;dsig:RetrievalMethod/&gt; elements.
 * @details The default max recursion level when processing &lt;dsig:RetrievalMethod/&gt; element
 * is 1 but it can be changed at compile or at runtime by  setting the maxRetrievalMethodLevel
 * field of the xmlSecKeyInfoCtx struct.
 */
#if !defined(XMLSEC_KEYINFO_DEFAULT_MAX_RETRIEVAL_METHOD_LEVEL)
#define XMLSEC_KEYINFO_DEFAULT_MAX_RETRIEVAL_METHOD_LEVEL       1
#endif /* !defined(XMLSEC_KEYINFO_DEFAULT_MAX_RETRIEVAL_METHOD_LEVEL) */

#ifndef XMLSEC_NO_XMLENC
/**
 * @brief The default max recursion level for &lt;enc:EncryptedKey/&gt;, &lt;enc11:DerivedKey/&gt;
 * or &lt;enc:AgreementMethod/&gt; elements.
 * @details The default max recursion level when processing &lt;enc:EncryptedKey/&gt;,
 * &lt;enc11:DerivedKey/&gt; or &lt;enc:AgreementMethod/&gt; elements is 1 but it can be
 * changed at compile or at runtime by setting the maxEncryptedKeyLevel field of
 * the xmlSecKeyInfoCtx struct.
 */
#if !defined(XMLSEC_KEYINFO_DEFAULT_MAX_ENCRYPTED_KEY_LEVEL)
#define XMLSEC_KEYINFO_DEFAULT_MAX_ENCRYPTED_KEY_LEVEL          1
#endif /* !defined(XMLSEC_KEYINFO_DEFAULT_MAX_ENCRYPTED_KEY_LEVEL) */
#endif /* XMLSEC_NO_XMLENC */

/**
 * @brief The max number of distinct SourceId values collected from the
 * &lt;mdssi:RelationshipReference/&gt; elements of a relationship transform.
 * @details SourceId values are stored in a hash table, so this limit caps the
 * number of distinct SourceId values (and thus the size of the hash table);
 * duplicate values map to an existing entry and are not counted against the
 * limit. Real-world signed packages reference only a handful of
 * relationships, so the default limit of 100 is generous.
 */
#ifndef XMLSEC_RELATIONSHIP_MAX_SOURCE_IDS
#define XMLSEC_RELATIONSHIP_MAX_SOURCE_IDS                      ((xmlSecSize)100)
#endif /* XMLSEC_RELATIONSHIP_MAX_SOURCE_IDS */

#ifndef XMLSEC_NO_X509
/**
 * @brief The default max certificate chain length.
 * @details The default max certificate chain length is 9 but it can be changed at compile
 * or at runtime by setting the certsVerificationDepth field of the xmlSecKeyInfoCtx struct.
 */
#if !defined(XMLSEC_KEYINFO_DEFAULT_MAX_CERT_VERIFICATION_DEPTH)
#define XMLSEC_KEYINFO_DEFAULT_MAX_CERT_VERIFICATION_DEPTH      9
#endif /* !defined(XMLSEC_KEYINFO_DEFAULT_MAX_CERT_VERIFICATION_DEPTH) */
#endif /* XMLSEC_NO_X509 */

/**
 * @brief The default max total number of &lt;dsig:Reference/&gt; elements per signature.
 * @details This limit is applied when processing &lt;dsig:Signature/&gt; elements to prevent
 * excessive processing of references: it covers both the &lt;dsig:SignedInfo/&gt; and the
 * &lt;dsig:Manifest/&gt; references. The default max total number of references processed
 * per signature is 10 but it can be changed at compile time or at runtime by setting
 * the maxReferences field of the xmlSecDSigCtx struct.
 * Note: 0 disables the limit.
 */
#if !defined(XMLSEC_DSIG_CTX_DEFAULT_MAX_REFERENCES)
#define XMLSEC_DSIG_CTX_DEFAULT_MAX_REFERENCES                  10
#endif /* !defined(XMLSEC_DSIG_CTX_DEFAULT_MAX_REFERENCES) */

/**
 * @brief The default binary chunk size for transform contexts.
 * @details The default binary chunk size is 64 KB but it can be changed at compile
 * time or at runtime using the #xmlSecTransformCtxSetDefaultBinaryChunkSize function.
 */
#if !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_BINARY_CHUNK_SIZE)
#define XMLSEC_TRANSFORM_CTX_DEFAULT_BINARY_CHUNK_SIZE          ((xmlSecSize)64*1024)
#endif /* !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_BINARY_CHUNK_SIZE) */

/**
 * @brief The default maximum depth for transform contexts.
 * @details The default max depth is 16 levels but it can be changed at compile
 * time or at runtime using the #xmlSecTransformCtxSetDefaultMaxDepth function.
 */
#if !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_DEPTH)
#define XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_DEPTH                  16u
#endif /* !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_DEPTH) */

/**
 * @brief The default limit on the total number of bytes read from a uri for transform contexts.
 * @details By default the limit is disabled (0) because many applications read large documents
 * from a uri. It can be changed at compile time or at runtime using the
 * #xmlSecTransformCtxSetDefaultUriReadBytesLimit function.
 * Note: 0 means unlimited.
 */
#if !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_URI_READ_BYTES_LIMIT)
#define XMLSEC_TRANSFORM_CTX_DEFAULT_URI_READ_BYTES_LIMIT       ((xmlSecSize)0)
#endif /* !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_URI_READ_BYTES_LIMIT) */

/**
 * @brief The default XPath operations limit for transform contexts.
 * @details The default XPath operations limit is 1000000 but it can be changed at compile
 * time or at runtime using the #xmlSecTransformCtxSetDefaultXpathOpsLimit function.
 * Note: 0 means unlimited.
 */
#if !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_XPATH_OPS_LIMIT)
#define XMLSEC_TRANSFORM_CTX_DEFAULT_XPATH_OPS_LIMIT            ((xmlSecSize)1000000)
#endif /* !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_XPATH_OPS_LIMIT) */

/**
 * @brief The default max number of &lt;dsig:Transforms/&gt; child elements for transform contexts.
 * @details The default max number of Transforms child elements (ie &lt;dsig:Transform/&gt; elements)
 * is 10 but it can be changed at compile time or at runtime using the
 * #xmlSecTransformCtxSetDefaultMaxTransforms function.
 * Note: 0 disables the limit.
 */
#if !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_TRANSFORMS_CHILDREN)
#define XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_TRANSFORMS_CHILDREN    ((xmlSecSize)10)
#endif /* !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_TRANSFORMS_CHILDREN) */

XMLSEC_EXPORT xmlSecSize                        xmlSecStrlen            (const xmlChar * str);
XMLSEC_EXPORT xmlChar *                         xmlSecPrintfOneString   (const xmlChar* tmpl,
                                                                         const xmlChar* str);

/******************************************************************************
 *
 * Helpers to convert from void* to function pointer, this silences
 * the gcc warning
 *
 *     warning: ISO C forbids conversion of object pointer to function
 *     pointer type
 *
 * The workaround is to declare a union that does the conversion. Note that
 * the C standard does not guarantee that object pointers and function
 * pointers have the same representation, so this is technically undefined
 * behavior; in practice it works on all supported platforms.
 *
 *****************************************************************************/

/**
 * @brief Declares helper functions to convert void* to function pointer.
 * @details Macro declares helper functions to convert from "void *" pointer to
 * function pointer.
 * @param func_type the function type.
 */
#define XMLSEC_PTR_TO_FUNC_IMPL(func_type) \
    union xmlSecPtrToFuncUnion_ ##func_type { \
        void *ptr; \
        func_type * func; \
    } ; \
    static func_type * xmlSecPtrToFunc_ ##func_type(void * ptr) { \
         union xmlSecPtrToFuncUnion_ ##func_type x; \
         x.ptr = ptr; \
         return (x.func); \
    }

/**
 * @brief Converts a void* pointer to a function pointer.
 * @details Macro converts from "void*" pointer to "func_type" function pointer.
 * @param func_type the function type.
 * @param ptr the "void*" pointer to be converted.
 */
#define XMLSEC_PTR_TO_FUNC(func_type, ptr) \
    xmlSecPtrToFunc_ ##func_type((ptr))

/**
 * @brief Declares helper functions to convert function pointer to void*.
 * @details Macro declares helper functions to convert from function pointer to
 * "void *" pointer.
 * @param func_type the function type.
 */
#define XMLSEC_FUNC_TO_PTR_IMPL(func_type) \
    union xmlSecFuncToPtrUnion_ ##func_type { \
        void *ptr; \
        func_type * func; \
    } ; \
    static void * xmlSecFuncToPtr_ ##func_type(func_type * func) { \
         union xmlSecFuncToPtrUnion_ ##func_type x; \
         x.func = func; \
         return (x.ptr); \
    }

/**
 * @brief Converts a function pointer to a void* pointer.
 * @details Macro converts from "func_type" function pointer to "void*" pointer.
 * @param func_type the function type.
 * @param func the "func_type" function pointer to be converted.
 */
#define XMLSEC_FUNC_TO_PTR(func_type, func) \
    xmlSecFuncToPtr_ ##func_type((func))


/**
 * @brief Flag: dsig:X509Certificate node found or written back.
 * @details &lt;dsig:X509Certificate/&gt; node found or would be written back.
 */
#define XMLSEC_X509DATA_CERTIFICATE_NODE                        0x00000001
/**
 * @brief Flag: dsig:X509SubjectName node found or written back.
 * @details &lt;dsig:X509SubjectName/&gt; node found or would be written back.
 */
#define XMLSEC_X509DATA_SUBJECTNAME_NODE                        0x00000002
/**
 * @brief Flag: dsig:X509IssuerSerial node found or written back.
 * @details &lt;dsig:X509IssuerSerial/&gt; node found or would be written back.
 */
#define XMLSEC_X509DATA_ISSUERSERIAL_NODE                       0x00000004
/**
 * @brief Flag: dsig:X509SKI node found or written back.
 * @details &lt;dsig:X509SKI/&gt; node found or would be written back.
 */
#define XMLSEC_X509DATA_SKI_NODE                                0x00000008
/**
 * @brief Flag: dsig:X509CRL node found or written back.
 * @details &lt;dsig:X509CRL/&gt; node found or would be written back.
 */
#define XMLSEC_X509DATA_CRL_NODE                                0x00000010
/**
 * @brief Flag: dsig:X509Digest node found or written back.
 * @details &lt;dsig:X509Digest/&gt; node found or would be written back.
 */
#define XMLSEC_X509DATA_DIGEST_NODE                             0x00000020

/**
 * @brief Default set of nodes to write for an empty X509Data template.
 * @details Default set of nodes to write in case of empty
 * &lt;dsig:X509Data/&gt; node template.
 */
#define XMLSEC_X509DATA_DEFAULT \
        (XMLSEC_X509DATA_CERTIFICATE_NODE | XMLSEC_X509DATA_CRL_NODE)



/**
 * @brief The bit shift used to derive the "node present and not empty" flag bits from the node flags.
 */
#define XMLSEC_X509DATA_SHIFT_IF_NOT_EMPTY                      16


/* helper macros */
#define XMLSEC_X509DATA_HAS_EMPTY_NODE(content, flag)       ( ((content) & (flag)) != 0 )
#define XMLSEC_X509DATA_HAS_NON_EMPTY_NODE(content, flag)   ( ((content) & ((flag) << XMLSEC_X509DATA_SHIFT_IF_NOT_EMPTY)) != 0 )
#define XMLSEC_X509DATA_HAS_NODE(content, flag)             ( XMLSEC_X509DATA_HAS_EMPTY_NODE(content, flag) || XMLSEC_X509DATA_HAS_NON_EMPTY_NODE(content, flag))

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_PRIVATE_H */
