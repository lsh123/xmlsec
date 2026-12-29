/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_XMLDSIG_H
#define XMLSEC_XMLDSIG_H

/**
 * @defgroup xmlsec_core_xmldsig XML Digital Signatures
 * @ingroup xmlsec_core
 * @brief XML Digital Signature (XMLDSig) implementation.
 * @{
 */

#ifndef XMLSEC_NO_XMLDSIG

#include <stdio.h>

#include <libxml/tree.h>
#include <libxml/parser.h>

#include <xmlsec/exports.h>
#include <xmlsec/xmlsec.h>
#include <xmlsec/private/list.h>
#include <xmlsec/buffer.h>
#include <xmlsec/keys.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/private/keyinfo.h>
#include <xmlsec/private/transforms_ctx.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

typedef struct _xmlSecDSigReferenceCtx          xmlSecDSigReferenceCtx,
                                                *xmlSecDSigReferenceCtxPtr;

/**
 * @brief XML Digital Signature processing status.
 */
typedef enum {
    xmlSecDSigStatusUnknown = 0,  /**< the status is unknown. */
    xmlSecDSigStatusSucceeded,  /**< the processing succeeded. */
    xmlSecDSigStatusInvalid  /**< the processing failed. */
} xmlSecDSigStatus;

/**
 * @brief XML Digital Signature processing failure reason.
 * @details XML Digital Signature processing failure reason. The application should use
 * #xmlSecDSigStatus to find out the operation status first.
 */
typedef enum {
    xmlSecDSigFailureReasonUnknown = 0,  /**< the failure reason is unknown. */
    xmlSecDSigFailureReasonReference,  /**< the reference processing failure (e.g. digest doesn't match). */
    xmlSecDSigFailureReasonSignature,  /**< the signature processing failure (e.g. signature doesn't match). */
    xmlSecDSigFailureReasonKeyNotFound,  /**< the key is not found. */
} xmlSecDSigFailureReason;


/******************************************************************************
 *
 * xmlSecDSigCtx
 *
 *****************************************************************************/

/**
 * @brief If set, dsig:Manifest nodes will not be processed.
 * @details If this flag is set then &lt;dsig:Manifest/&gt; nodes will not be processed.
 */
#define XMLSEC_DSIG_FLAGS_IGNORE_MANIFESTS                      0x00000001

/**
 * @brief If set, the pre-digest buffer for SignedInfo References is stored per-Reference.
 * @details If this flag is set then the pre-digest buffer for &lt;dsig:Reference/&gt; child
 * of &lt;dsig:SignedInfo/&gt; element will be stored in the &lt;dsig:Reference/&gt; processing
 * context (see the preDigestMemBufMethod field of #_xmlSecDSigReferenceCtx) and can be
 * retrieved via #xmlSecDSigReferenceCtxGetPreDigestBuffer.
 */
#define XMLSEC_DSIG_FLAGS_STORE_SIGNEDINFO_REFERENCES           0x00000002

/**
 * @brief If set, the pre-digest buffer for Manifest References is stored per-Reference.
 * @details If this flag is set then the pre-digest buffer for &lt;dsig:Reference/&gt; child
 * of &lt;dsig:Manifest/&gt; element will be stored in the &lt;dsig:Reference/&gt; processing
 * context (see the preDigestMemBufMethod field of #_xmlSecDSigReferenceCtx) and can be
 * retrieved via #xmlSecDSigReferenceCtxGetPreDigestBuffer.
 */
#define XMLSEC_DSIG_FLAGS_STORE_MANIFEST_REFERENCES             0x00000004

/**
 * @brief If set, the pre-signature buffer for SignedInfo is stored in xmlSecDSigCtx.
 * @details If this flag is set then the pre-signature buffer for &lt;dsig:SignedInfo/&gt;
 * element processing will be stored in xmlSecDSigCtx.
 */
#define XMLSEC_DSIG_FLAGS_STORE_SIGNATURE                       0x00000008

/**
 * @brief Deprecated. If set, resolve URI ID references without XPointers (Visa3D hack).
 * @details If this flag is set then URI ID references are resolved directly
 * without using XPointers. This allows one to sign/verify Visa3D
 * documents that don't follow XML, XPointer and XML DSig specifications.
 */
#define XMLSEC_DSIG_FLAGS_USE_VISA3D_HACK                       0x00000010


/**
 * @brief If set, use ASN1 encoded DSA/ECDSA signature values.
 * @details If this flag is set then ASN1 encoded DSA/ECDSA signature values will be
 * used (see https://github.com/lsh123/xmlsec/issues/995).
 */
#define XMLSEC_DSIG_FLAGS_USE_ASN1_SIGNATURE_VALUES             0x00000020

/**
 * @brief If set, use the legacy Relationship transform behaviour.
 * @details If this flag is set then the Relationship transform restores its historical
 * behaviour for foreign namespace declarations and text/comment node removal (see
 * #XMLSEC_TRANSFORMCTX_FLAGS_RELATIONSHIP_LEGACY). This is propagated to the transform
 * context of every Reference. It exists purely for backward compatibility with documents
 * signed by older xmlsec versions and is off by default.
 */
#define XMLSEC_DSIG_FLAGS_RELATIONSHIP_LEGACY                   0x00000040

/**
 * @brief If set, allow empty (0-length) input for digest and signature transforms.
 * @details By default digest and signature transforms reject empty (0-length) input
 * with an error. If this flag is set then empty (0-length) input is allowed (see
 * #XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT). This is propagated to the transform
 * context of every Reference and to the <dsig:SignedInfo/> processing context.
 */
#define XMLSEC_DSIG_FLAGS_ALLOW_EMPTY_INPUT                     0x00000080

/**
 * @brief If set, accept RSA PKCS#1 v1.5 signatures with absent DigestInfo parameters.
 * @details By default RSA PKCS#1 v1.5 signature verification requires the digest
 * algorithm parameters in the signature's DigestInfo to be encoded as ASN.1 NULL.
 * If this flag is set then signatures where the parameters are absent are also
 * accepted (see #XMLSEC_TRANSFORMCTX_FLAGS_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS).
 * This is propagated to the <dsig:SignedInfo/> processing context. It exists purely
 * for backward compatibility with signatures created by some older implementations
 * and is off by default.
 */
#define XMLSEC_DSIG_FLAGS_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS  0x00000100

/**
 * @brief XML DSig processing context.
 */
struct _xmlSecDSigCtx {
    /* these data the user can set before performing the operation */
    void*                       userData;  /**< the pointer to user data (the library does not modify the pointed-to data; the pointer value is copied into each &lt;dsig:Reference/&gt; processing context and this field is zeroed when the context is finalized). */
    unsigned int                flags;  /**< the XML Digital Signature processing flags. */
    unsigned int                flags2;  /**< reserved for future. */
    xmlSecKeyInfoCtx            keyInfoReadCtx;  /**< the reading key context. */
    xmlSecKeyInfoCtx            keyInfoWriteCtx;  /**< the writing key context (not used for signature verification). */
    xmlSecTransformCtx          transformCtx;  /**< the &lt;dsig:SignedInfo/&gt; node processing context. */
    xmlSecTransformUriType      enabledReferenceUris;  /**< the URI types allowed for &lt;dsig:Reference/&gt; node. */
    xmlSecPtrHashSetPtr         enabledReferenceTransforms;  /**< the set of transforms allowed in &lt;dsig:Reference/&gt; node; NULL until the first transform is enabled. */
    xmlSecTransformCtxPreExecuteCallback referencePreExecuteCallback;  /**< the callback for &lt;dsig:Reference/&gt; node processing. */
    xmlSecTransformId           defSignMethodId;  /**< the default signing method klass. */
    xmlSecTransformId           defC14NMethodId;  /**< the default c14n method klass. */
    xmlSecTransformId           defDigestMethodId;  /**< the default digest method klass. */

    /* these data are returned */
    xmlSecKeyPtr                signKey;  /**< the signature key; application may set #signKey before calling #xmlSecDSigCtxSign or #xmlSecDSigCtxVerify functions. The library takes ownership of the key and destroys it when the context is finalized/destroyed (see #xmlSecDSigCtxFinalize and #xmlSecDSigCtxDestroy). */
    xmlSecTransformOperation    operation;  /**< the operation: sign or verify. */
    xmlSecBufferPtr             result;  /**< the pointer to signature (not valid for signature verification). The buffer is owned by the context and freed when the context is finalized or destroyed, so the pointer becomes invalid after #xmlSecDSigCtxFinalize or #xmlSecDSigCtxDestroy. */
    xmlSecDSigStatus            status;  /**< the &lt;dsig:Signature/&gt; processing status. */
    xmlSecDSigFailureReason     failureReason;  /**< the detailed failure reason (if known); the application should check #status first. */
    xmlSecTransformPtr          signMethod;  /**< the pointer to signature transform. */
    xmlSecTransformPtr          c14nMethod;  /**< the pointer to c14n transform. */
    xmlSecTransformPtr          preSignMemBufMethod;  /**< the pointer to binary buffer right before signature (valid only if #XMLSEC_DSIG_FLAGS_STORE_SIGNATURE flag is set). The buffer is owned by the context and freed when the context is finalized or destroyed, so the pointer becomes invalid after #xmlSecDSigCtxFinalize or #xmlSecDSigCtxDestroy. */
    xmlNodePtr                  signValueNode;  /**< the pointer to &lt;dsig:SignatureValue/&gt; node. */
    xmlChar*                    id;  /**< the pointer to Id attribute of &lt;dsig:Signature/&gt; node. */
    xmlSecPtrList               signedInfoReferences;  /**< the list of references in &lt;dsig:SignedInfo/&gt; node. */
    xmlSecPtrList               manifestReferences;  /**< the list of references in &lt;dsig:Manifest/&gt; nodes. */
    xmlSecSize                  maxReferences;  /**< the max total number of &lt;dsig:Reference/&gt; elements processed for this signature (both the &lt;dsig:SignedInfo/&gt; and the &lt;dsig:Manifest/&gt; references); the processing is aborted and the #XMLSEC_ERRORS_R_MAX_REFERENCES error is reported when the limit is reached; the default value is 10; 0 disables the limit. */
    xmlSecSize                  curReferences;  /**< the current total number of &lt;dsig:Reference/&gt; elements processed for this signature (both the &lt;dsig:SignedInfo/&gt; and the &lt;dsig:Manifest/&gt; references); the field is incremented during the signature processing and is used to enforce the maxReferences limit; the initial value is 0. */
};

/* constructor/destructor */
XMLSEC_EXPORT xmlSecDSigCtxPtr  xmlSecDSigCtxCreate             (xmlSecKeysMngrPtr keysMngr);
XMLSEC_EXPORT void              xmlSecDSigCtxDestroy            (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT int               xmlSecDSigCtxInitialize         (xmlSecDSigCtxPtr dsigCtx,
                                                                 xmlSecKeysMngrPtr keysMngr);
XMLSEC_EXPORT void              xmlSecDSigCtxFinalize           (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT int               xmlSecDSigCtxSign               (xmlSecDSigCtxPtr dsigCtx,
                                                                 xmlNodePtr tmpl);
XMLSEC_EXPORT int               xmlSecDSigCtxVerify             (xmlSecDSigCtxPtr dsigCtx,
                                                                 xmlNodePtr node);
XMLSEC_EXPORT int               xmlSecDSigCtxEnableReferenceTransform
                                                                (xmlSecDSigCtxPtr dsigCtx,
                                                                 xmlSecTransformId transformId);
XMLSEC_EXPORT int               xmlSecDSigCtxEnableSignatureTransform
                                                                (xmlSecDSigCtxPtr dsigCtx,
                                                                 xmlSecTransformId transformId);
XMLSEC_EXPORT xmlSecBufferPtr   xmlSecDSigCtxGetPreSignBuffer   (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT void              xmlSecDSigCtxDebugDump          (xmlSecDSigCtxPtr dsigCtx,
                                                                 FILE* output);
XMLSEC_EXPORT void              xmlSecDSigCtxDebugXmlDump       (xmlSecDSigCtxPtr dsigCtx,
                                                                 FILE* output);


XMLSEC_EXPORT const char*       xmlSecDSigCtxGetStatusString    (xmlSecDSigStatus status);
XMLSEC_EXPORT const char*       xmlSecDSigCtxGetFailureReasonString(xmlSecDSigFailureReason failureReason);


/******************************************************************************
 *
 * xmlSecDSigReferenceCtx
 *
 *****************************************************************************/
/**
 * @brief The possible dsig:Reference node locations (SignedInfo or Manifest).
 * @details The possible &lt;dsig:Reference/&gt; node locations: in the &lt;dsig:SignedInfo/&gt;
 * node or in the &lt;dsig:Manifest/&gt; node.
 */
typedef enum {
    xmlSecDSigReferenceOriginSignedInfo,  /**< reference in &lt;dsig:SignedInfo/&gt; node. */
    xmlSecDSigReferenceOriginManifest  /**< reference in &lt;dsig:Manifest/&gt; node. */
} xmlSecDSigReferenceOrigin;

/**
 * @brief The dsig:Reference processing context.
 */
struct _xmlSecDSigReferenceCtx {
    void*                       userData;  /**< the pointer to user data (xmlsec and xmlsec-crypto libraries never touch this). */
    xmlSecDSigCtxPtr            dsigCtx;  /**< the pointer to "parent" &lt;dsig:Signature/&gt; processing context (the pointer is cleared when this context is finalized, see #xmlSecDSigReferenceCtxFinalize). */
    xmlSecDSigReferenceOrigin   origin;  /**< the reference origin (&lt;dsig:SignedInfo/&gt; or &lt;dsig:Manifest/&gt;). */
    xmlSecTransformCtx          transformCtx;  /**< the reference processing transforms context. */
    xmlSecTransformPtr          digestMethod;  /**< the pointer to digest transform. */

    xmlSecBufferPtr             result;  /**< the pointer to digest result. */
    xmlSecDSigStatus            status;  /**< the reference processing status. */
    xmlSecTransformPtr          preDigestMemBufMethod;  /**< the pointer to binary buffer right before digest (valid only if the #XMLSEC_DSIG_FLAGS_STORE_SIGNEDINFO_REFERENCES flag is set for SignedInfo References or the #XMLSEC_DSIG_FLAGS_STORE_MANIFEST_REFERENCES flag is set for Manifest References). The buffer is owned by the context and freed when the context is finalized or destroyed, so the pointer becomes invalid after #xmlSecDSigReferenceCtxFinalize or #xmlSecDSigReferenceCtxDestroy. */
    xmlChar*                    id;  /**< the &lt;dsig:Reference/&gt; node ID attribute. */
    xmlChar*                    uri;  /**< the &lt;dsig:Reference/&gt; node URI attribute. */
    xmlChar*                    type;  /**< the &lt;dsig:Reference/&gt; node Type attribute. */

    /* reserved for future */
    void*                       reserved0;  /**< reserved for the future. */
    void*                       reserved1;  /**< reserved for the future. */
};

XMLSEC_EXPORT xmlSecDSigReferenceCtxPtr xmlSecDSigReferenceCtxCreate(xmlSecDSigCtxPtr dsigCtx,
                                                                xmlSecDSigReferenceOrigin origin);
XMLSEC_EXPORT void              xmlSecDSigReferenceCtxDestroy   (xmlSecDSigReferenceCtxPtr dsigRefCtx);
XMLSEC_EXPORT int               xmlSecDSigReferenceCtxInitialize(xmlSecDSigReferenceCtxPtr dsigRefCtx,
                                                                xmlSecDSigCtxPtr dsigCtx,
                                                                xmlSecDSigReferenceOrigin origin);
XMLSEC_EXPORT void              xmlSecDSigReferenceCtxFinalize  (xmlSecDSigReferenceCtxPtr dsigRefCtx);
XMLSEC_EXPORT int               xmlSecDSigReferenceCtxProcessNode(xmlSecDSigReferenceCtxPtr dsigRefCtx,
                                                                  xmlNodePtr node);
XMLSEC_EXPORT xmlSecBufferPtr   xmlSecDSigReferenceCtxGetPreDigestBuffer
                                                                (xmlSecDSigReferenceCtxPtr dsigRefCtx);
XMLSEC_EXPORT void              xmlSecDSigReferenceCtxDebugDump (xmlSecDSigReferenceCtxPtr dsigRefCtx,
                                                                 FILE* output);
XMLSEC_EXPORT void              xmlSecDSigReferenceCtxDebugXmlDump(xmlSecDSigReferenceCtxPtr dsigRefCtx,
                                                                 FILE* output);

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

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_NO_XMLDSIG */

/** @} */ /* xmlsec_core_xmldsig */

#endif /* XMLSEC_XMLDSIG_H */
