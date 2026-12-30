/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_PRIVATE_KEYINFO_H
#define XMLSEC_PRIVATE_KEYINFO_H

/* Private file warning */
#ifndef XMLSEC_ALLOW_PRIVATE_HEADERS
#ifndef XMLSEC_PRIVATE
#pragma message("This file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries. The API in this file is unstable and subject to change without notice.")
#endif /* XMLSEC_PRIVATE */
#endif /* XMLSEC_ALLOW_PRIVATE_HEADERS */

#ifndef XMLSEC_NO_X509
#include <time.h>
#endif /* XMLSEC_NO_X509 */

#include <xmlsec/keyinfo.h>
#include <xmlsec/private/hashset.h>
#include <xmlsec/private/keydata.h>
#include <xmlsec/private/keys.h>
#include <xmlsec/private/transforms_ctx.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/******************************************************************************
 *
 * xmlSecKeyInfoCtx
 *
 *****************************************************************************/

/**
 * @brief The <dsig:KeyInfo /> reading or writing context.
 */
typedef struct _xmlSecKeyInfoCtx {
    void*                               userData;  /**< the pointer to user data (xmlsec and xmlsec-crypto never touch this). */
    unsigned int                        flags;  /**< the bit mask for flags that control processing. */
    xmlSecKeysMngrPtr                   keysMngr;  /**< the pointer to current keys manager. */
    xmlSecKeyInfoMode                   mode;  /**< do we read or write <dsig:KeyInfo /> element. */
    xmlSecPtrHashSetPtr                 enabledKeyData;  /**< the local set of enabled #xmlSecKeyDataId klasses (keyed by the klass pointer); NULL until created on demand by the first addition. If NULL or empty then the global enabled collection is used. The lookup is always performed against globally registered klasses, so all klasses in this set must be registered with #xmlSecKeyDataIdsRegister() or #xmlSecKeyDataIdsRegisterDisabled(). */
    int                                 base64LineSize;  /**< the maximum column size for base64 encoding. */
    xmlSecSize                          maxKeyInfoChildren;  /**< the max number of child elements of the <dsig:KeyInfo /> element processed when reading; the remaining child elements are ignored and the #XMLSEC_ERRORS_R_MAX_KEYINFO_CHILDREN error is reported when the limit is reached; the default value is 10; 0 disables the limit. */

    /* RetrievalMethod */
    xmlSecTransformCtxPtr               retrievalMethodCtx;  /**< the transforms context for <dsig:RetrievalMethod /> element processing; NULL until created on demand by xmlSecKeyInfoCtxEnsureRetrievalMethodCtx() or by <dsig:RetrievalMethod /> processing. */
    int                                 maxRetrievalMethodLevel;  /**< the max recursion level when processing &lt;dsig:RetrievalMethod/&gt; element; default level is 1 (see also #curRetrievalMethodLevel). */

    /* KeyInfoReference */
    xmlSecTransformCtxPtr               keyInfoReferenceCtx;  /**< the transforms context for &lt;dsig11:KeyInfoReference/&gt; element processing; NULL until created on demand by xmlSecKeyInfoCtxEnsureKeyInfoReferenceCtx() or by &lt;dsig11:KeyInfoReference/&gt; processing. */
    int                                 maxKeyInfoReferenceLevel;  /**< the max recursion level when processing &lt;dsig11:KeyInfoReference/&gt; element; default level is 1 (see also #curKeyInfoReferenceLevel). */

#ifndef XMLSEC_NO_XMLENC
    /* EncryptedKey, DerivedKey or AgreementMethod */
    xmlSecEncCtxPtr                     encCtx;  /**< the encryption context for <enc:EncryptedKey />, <enc11:DerivedKey /> or <enc:AgreementMethod /> element processing. */
    unsigned int                        encCtxTransformCtxFlags;  /**< the flags to apply to #encCtx's transform context when the (lazily created) encryption context is set up by xmlSecKeyInfoCtxCreateEncCtx(); 0 by default. */
    xmlSecPtrHashSetPtr                 encCtxEnabledTransforms;  /**< the local set of explicitly enabled transforms for #encCtx's transform context (used for &lt;enc:EncryptionMethod&gt;, &lt;enc:AgreementMethod&gt; and &lt;enc11:KeyDerivationMethod&gt; transforms inside &lt;dsig:KeyInfo/&gt;); NULL until created on demand by xmlSecKeyInfoCtxAddEncCtxEnabledTransform(). If NULL or empty then the global enabled transforms collection is used. */
    int                                 maxEncryptedKeyLevel;  /**< the max recursion level when processing &lt;enc:EncryptedKey/&gt;, &lt;enc11:DerivedKey/&gt; or &lt;enc:AgreementMethod/&gt; elements; default level is 1 (see also #curEncryptedKeyLevel). */
#endif /* XMLSEC_NO_XMLENC */

#ifndef XMLSEC_NO_X509
    /* x509 certificates */
    time_t                              certsVerificationTime;  /**< the time to use for X509 certificates verification ("not valid before" and "not valid after" checks); if not positive (0 by default) then we verify certificates against the system's clock "now". */
    int                                 certsVerificationDepth;  /**< the max certificate chain length (default is 9). */
    xmlSecSize                          maxX509DataChildren;  /**< the max number of child elements of the <dsig:X509Data /> element processed when reading; processing is aborted and the #XMLSEC_ERRORS_R_MAX_X509DATA_CHILDREN error is reported when the limit is reached; the default value is 10; 0 disables the limit. */
#endif /* XMLSEC_NO_X509 */

    /* internal data */
    int                                 curRetrievalMethodLevel;  /**< the current &lt;dsig:RetrievalMethod/&gt; element processing level (see #maxRetrievalMethodLevel). */
    int                                 curKeyInfoReferenceLevel;  /**< the current &lt;dsig11:KeyInfoReference/&gt; element processing level (see #maxKeyInfoReferenceLevel). */
#ifndef XMLSEC_NO_XMLENC
    int                                 curEncryptedKeyLevel;  /**< the current &lt;enc:EncryptedKey/&gt;, &lt;enc11:DerivedKey/&gt; or &lt;enc:AgreementMethod/&gt; element processing level (see #maxEncryptedKeyLevel). */
#endif /* XMLSEC_NO_XMLENC */
    xmlSecTransformOperation            operation;  /**< the transform operation for this key info. */
    xmlSecKeyReq                        keyReq;  /**< the current key requirements. */

    /* for the future */
    void*                               reserved0;  /**< reserved for the future. */
    void*                               reserved1;  /**< reserved for the future. */
} xmlSecKeyInfoCtx;

XMLSEC_EXPORT int                       xmlSecKeyInfoCtxInitialize      (xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                         xmlSecKeysMngrPtr keysMngr);
XMLSEC_EXPORT void                      xmlSecKeyInfoCtxFinalize        (xmlSecKeyInfoCtxPtr keyInfoCtx);

XMLSEC_EXPORT int                       xmlSecKeyInfoNodeRead           (xmlNodePtr keyInfoNode,
                                                                         xmlSecKeyPtr key,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int                       xmlSecKeyInfoNodeWrite          (xmlNodePtr keyInfoNode,
                                                                         xmlSecKeyPtr key,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxCreateEncCtx    (xmlSecKeyInfoCtxPtr keyInfoCtx);

/******************************************************************************
 *
 * xmlSecKeyInfoCtx defaults
 *
 *****************************************************************************/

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

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_PRIVATE_KEYINFO_H */
