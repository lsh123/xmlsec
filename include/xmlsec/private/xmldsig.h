/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_PRIVATE_XMLDSIG_H
#define XMLSEC_PRIVATE_XMLDSIG_H

/* Private file warning */
#ifndef XMLSEC_ALLOW_PRIVATE_HEADERS
#ifndef XMLSEC_PRIVATE
#pragma message("This file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries. The API in this file is unstable and subject to change without notice.")
#endif /* XMLSEC_PRIVATE */
#endif /* XMLSEC_ALLOW_PRIVATE_HEADERS */

#ifndef XMLSEC_NO_XMLDSIG

#include <xmlsec/xmldsig.h>
#include <xmlsec/buffer.h>
#include <xmlsec/private/list.h>
#include <xmlsec/private/keyinfo.h>
#include <xmlsec/private/transforms_ctx.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */


/******************************************************************************
 *
 * xmlSecDSigReferenceCtx
 *
 *****************************************************************************/

/**
 * @brief The dsig:Reference processing context.
 */
typedef struct _xmlSecDSigReferenceCtx {
    void*                       userData;  /**< the pointer to user data (xmlsec and xmlsec-crypto libraries never touch this). */
    xmlSecDSigCtxPtr            dsigCtx;  /**< the pointer to "parent" &lt;dsig:Signature/&gt; processing context (the pointer is cleared when this context is finalized, see xmlSecDSigReferenceCtxFinalize). */
    xmlSecDSigReferenceOrigin   origin;  /**< the reference origin (&lt;dsig:SignedInfo/&gt; or &lt;dsig:Manifest/&gt;). */
    xmlSecTransformCtx          transformCtx;  /**< the reference processing transforms context. */
    xmlSecTransformPtr          digestMethod;  /**< the pointer to digest transform. */

    xmlSecBufferPtr             result;  /**< the pointer to digest result. */
    xmlSecDSigStatus            status;  /**< the reference processing status. */
    xmlSecTransformPtr          preDigestMemBufMethod;  /**< the pointer to binary buffer right before digest (valid only if the #XMLSEC_DSIG_FLAGS_STORE_SIGNEDINFO_REFERENCES flag is set for SignedInfo References or the #XMLSEC_DSIG_FLAGS_STORE_MANIFEST_REFERENCES flag is set for Manifest References). The buffer is owned by the context and freed when the context is finalized or destroyed, so the pointer becomes invalid after xmlSecDSigReferenceCtxFinalize or #xmlSecDSigReferenceCtxDestroy. */
    xmlChar*                    id;  /**< the &lt;dsig:Reference/&gt; node ID attribute. */
    xmlChar*                    uri;  /**< the &lt;dsig:Reference/&gt; node URI attribute. */
    xmlChar*                    type;  /**< the &lt;dsig:Reference/&gt; node Type attribute. */

    /* reserved for future */
    void*                       reserved0;  /**< reserved for the future. */
    void*                       reserved1;  /**< reserved for the future. */
} xmlSecDSigReferenceCtx;

XMLSEC_EXPORT int               xmlSecDSigReferenceCtxInitialize    (xmlSecDSigReferenceCtxPtr dsigRefCtx,
                                                                     xmlSecDSigCtxPtr dsigCtx,
                                                                     xmlSecDSigReferenceOrigin origin);
XMLSEC_EXPORT void              xmlSecDSigReferenceCtxFinalize      (xmlSecDSigReferenceCtxPtr dsigRefCtx);

XMLSEC_EXPORT int               xmlSecDSigReferenceCtxProcessNode   (xmlSecDSigReferenceCtxPtr dsigRefCtx,
                                                                     xmlNodePtr node);

/******************************************************************************
 *
 * xmlSecDSigReferenceCtxListKlass
 *
 *****************************************************************************/
/**
 * @brief The references list klass.
 */
#define xmlSecDSigReferenceCtxListId \
        xmlSecDSigReferenceCtxListGetKlass()
XMLSEC_EXPORT xmlSecPtrListId   xmlSecDSigReferenceCtxListGetKlass(void);

/******************************************************************************
 *
 * xmlSecDSigCtx
 *
 *****************************************************************************/

/**
 * @brief XML DSig processing context.
 */
typedef struct _xmlSecDSigCtx {
    /* these data the user can set before performing the operation */
    void*                       userData;  /**< the pointer to user data (the library does not modify the pointed-to data; the pointer value is copied into each &lt;dsig:Reference/&gt; processing context and this field is zeroed when the context is finalized). */
    unsigned int                flags;  /**< the XML Digital Signature processing flags. */
    xmlSecKeyInfoCtx            keyInfoReadCtx;  /**< the reading key context. */
    xmlSecKeyInfoCtx            keyInfoWriteCtx;  /**< the writing key context (not used for signature verification). */
    xmlSecTransformCtx          transformCtx;  /**< the &lt;dsig:SignedInfo/&gt; node processing context. */
    xmlSecTransformUriType      enabledReferenceUris;  /**< the URI types allowed for &lt;dsig:Reference/&gt; node. */
    xmlSecPtrHashSetPtr         enabledReferenceTransforms;  /**< the local set of explicitly enabled transforms for &lt;dsig:Reference/&gt; node (keyed by the transform klass pointer); NULL until the first transform is enabled (if NULL or empty (e.g. after #xmlSecDSigCtxEnabledReferenceTransformsClear()) then the default/global enabled transforms apply; signature-level enabled transforms do not apply to &lt;dsig:Reference/&gt;). */
    xmlSecTransformCtxPreExecuteCallback referencePreExecuteCallback;  /**< the callback for &lt;dsig:Reference/&gt; node processing. */
    xmlSecTransformId           defSignMethodId;  /**< the default signing method klass. */
    xmlSecTransformId           defC14NMethodId;  /**< the default c14n method klass. */
    xmlSecTransformId           defDigestMethodId;  /**< the default digest method klass. */

    /* these data are returned */
    xmlSecKeyPtr                signKey;  /**< the signature key; application may set #signKey before calling #xmlSecDSigCtxSign or #xmlSecDSigCtxVerify functions. The library takes ownership of the key and destroys it when the context is finalized/destroyed (see xmlSecDSigCtxFinalize and #xmlSecDSigCtxDestroy). */
    xmlSecTransformOperation    operation;  /**< the operation: sign or verify. */
    xmlSecBufferPtr             result;  /**< the pointer to signature (not valid for signature verification). The buffer is owned by the context and freed when the context is finalized or destroyed, so the pointer becomes invalid after xmlSecDSigCtxFinalize or #xmlSecDSigCtxDestroy. */
    xmlSecDSigStatus            status;  /**< the &lt;dsig:Signature/&gt; processing status. */
    xmlSecDSigFailureReason     failureReason;  /**< the detailed failure reason (if known); the application should check #status first. */
    xmlSecTransformPtr          signMethod;  /**< the pointer to signature transform. */
    xmlSecTransformPtr          c14nMethod;  /**< the pointer to c14n transform. */
    xmlSecTransformPtr          preSignMemBufMethod;  /**< the pointer to binary buffer right before signature (valid only if #XMLSEC_DSIG_FLAGS_STORE_SIGNATURE flag is set). The buffer is owned by the context and freed when the context is finalized or destroyed, so the pointer becomes invalid after xmlSecDSigCtxFinalize or #xmlSecDSigCtxDestroy. */
    xmlNodePtr                  signValueNode;  /**< the pointer to &lt;dsig:SignatureValue/&gt; node. */
    xmlChar*                    id;  /**< the pointer to Id attribute of &lt;dsig:Signature/&gt; node. */
    xmlSecPtrList               signedInfoReferences;  /**< the list of references in &lt;dsig:SignedInfo/&gt; node. */
    xmlSecPtrList               manifestReferences;  /**< the list of references in &lt;dsig:Manifest/&gt; nodes. */

    /* limits and counters */
    xmlSecSize                  maxReferences;  /**< the max total number of &lt;dsig:Reference/&gt; elements processed for this signature (both the &lt;dsig:SignedInfo/&gt; and the &lt;dsig:Manifest/&gt; references); the processing is aborted and the #XMLSEC_ERRORS_R_MAX_REFERENCES error is reported when the limit is reached; the default value is 10; 0 disables the limit. */
    xmlSecSize                  curReferences;  /**< the current total number of &lt;dsig:Reference/&gt; elements processed for this signature (both the &lt;dsig:SignedInfo/&gt; and the &lt;dsig:Manifest/&gt; references); the field is incremented during the signature processing and is used to enforce the maxReferences limit; the initial value is 0. */
} xmlSecDSigCtx;

XMLSEC_EXPORT int               xmlSecDSigCtxInitialize         (xmlSecDSigCtxPtr dsigCtx,
                                                                 xmlSecKeysMngrPtr keysMngr);
XMLSEC_EXPORT void              xmlSecDSigCtxFinalize           (xmlSecDSigCtxPtr dsigCtx);


/******************************************************************************
 *
 * xmlSecDSigCtx defaults
 *
 *****************************************************************************/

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

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_NO_XMLDSIG */

#endif /* XMLSEC_PRIVATE_XMLDSIG_H */
