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
#include <xmlsec/buffer.h>
#include <xmlsec/keys.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/transforms.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */


/******************************************************************************
 *
 * xmlSecDSigCtx enums
 *
 *****************************************************************************/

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
 * XMLSEC_DSIG_FLAGS_*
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
 * context (see the preDigestMemBufMethod field of xmlSecDSigReferenceCtx) and can be
 * retrieved via #xmlSecDSigReferenceCtxGetPreDigestBuffer.
 */
#define XMLSEC_DSIG_FLAGS_STORE_SIGNEDINFO_REFERENCES           0x00000002

/**
 * @brief If set, the pre-digest buffer for Manifest References is stored per-Reference.
 * @details If this flag is set then the pre-digest buffer for &lt;dsig:Reference/&gt; child
 * of &lt;dsig:Manifest/&gt; element will be stored in the &lt;dsig:Reference/&gt; processing
 * context (see the preDigestMemBufMethod field of xmlSecDSigReferenceCtx) and can be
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

/******************************************************************************
 *
 * xmlSecDSigCtx
 *
 *****************************************************************************/

/* create / destroy */
XMLSEC_EXPORT xmlSecDSigCtxPtr  xmlSecDSigCtxCreate                     (xmlSecKeysMngrPtr keysMngr);
XMLSEC_EXPORT void              xmlSecDSigCtxDestroy                    (xmlSecDSigCtxPtr dsigCtx);

/* main operations */
XMLSEC_EXPORT int               xmlSecDSigCtxSign                       (xmlSecDSigCtxPtr dsigCtx,
                                                                         xmlNodePtr tmpl);
XMLSEC_EXPORT int               xmlSecDSigCtxVerify                     (xmlSecDSigCtxPtr dsigCtx,
                                                                         xmlNodePtr node);

/* field accessors (the xmlSecDSigCtx struct itself is defined in the private header) */
XMLSEC_EXPORT void*             xmlSecDSigCtxGetUserData                (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT int               xmlSecDSigCtxSetUserData                (xmlSecDSigCtxPtr dsigCtx,
                                                                         void* userData);
XMLSEC_EXPORT unsigned int      xmlSecDSigCtxGetFlags                   (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT int               xmlSecDSigCtxSetFlags                   (xmlSecDSigCtxPtr dsigCtx,
                                                                         unsigned int flags);
XMLSEC_EXPORT xmlSecKeyInfoCtxPtr xmlSecDSigCtxGetKeyInfoReadCtx        (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT int               xmlSecDSigCtxSetKeyInfoReadCtx          (xmlSecDSigCtxPtr dsigCtx,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT xmlSecKeyInfoCtxPtr xmlSecDSigCtxGetKeyInfoWriteCtx       (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT int               xmlSecDSigCtxSetKeyInfoWriteCtx         (xmlSecDSigCtxPtr dsigCtx,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT xmlSecTransformCtxPtr xmlSecDSigCtxGetTransformCtx        (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT int               xmlSecDSigCtxSetTransformCtx            (xmlSecDSigCtxPtr dsigCtx,
                                                                         xmlSecTransformCtxPtr transformCtx);
XMLSEC_EXPORT xmlSecTransformUriType xmlSecDSigCtxGetEnabledReferenceUris
                                                                        (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT int               xmlSecDSigCtxSetEnabledReferenceUris    (xmlSecDSigCtxPtr dsigCtx,
                                                                         xmlSecTransformUriType enabledReferenceUris);
XMLSEC_EXPORT xmlSecTransformCtxPreExecuteCallback
                                 xmlSecDSigCtxGetReferencePreExecuteCallback
                                                                        (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT int               xmlSecDSigCtxSetReferencePreExecuteCallback
                                                                        (xmlSecDSigCtxPtr dsigCtx,
                                                                         xmlSecTransformCtxPreExecuteCallback referencePreExecuteCallback);
XMLSEC_EXPORT xmlSecTransformId xmlSecDSigCtxGetDefSignMethodId         (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT int               xmlSecDSigCtxSetDefSignMethodId         (xmlSecDSigCtxPtr dsigCtx,
                                                                         xmlSecTransformId defSignMethodId);
XMLSEC_EXPORT xmlSecTransformId xmlSecDSigCtxGetDefC14NMethodId         (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT int               xmlSecDSigCtxSetDefC14NMethodId         (xmlSecDSigCtxPtr dsigCtx,
                                                                         xmlSecTransformId defC14NMethodId);
XMLSEC_EXPORT xmlSecTransformId xmlSecDSigCtxGetDefDigestMethodId       (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT int               xmlSecDSigCtxSetDefDigestMethodId       (xmlSecDSigCtxPtr dsigCtx,
                                                                         xmlSecTransformId defDigestMethodId);
XMLSEC_EXPORT xmlSecKeyPtr      xmlSecDSigCtxGetSignKey                 (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT int               xmlSecDSigCtxSetSignKey                 (xmlSecDSigCtxPtr dsigCtx,
                                                                         xmlSecKeyPtr signKey);

/* enabled reference / manifest transforms */
XMLSEC_EXPORT int               xmlSecDSigCtxEnabledReferenceTransformsAdd
                                                                        (xmlSecDSigCtxPtr dsigCtx,
                                                                        xmlSecTransformId transformId);
XMLSEC_EXPORT int               xmlSecDSigCtxEnabledReferenceTransformsContains
                                                                        (xmlSecDSigCtxPtr dsigCtx,
                                                                         xmlSecTransformId transformId);
XMLSEC_EXPORT void              xmlSecDSigCtxEnabledReferenceTransformsClear
                                                                        (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT xmlSecTransformId* xmlSecDSigCtxEnabledReferenceTransformsGetAll
                                                                        (xmlSecDSigCtxPtr dsigCtx);

/* enabled signature transforms */
XMLSEC_EXPORT int               xmlSecDSigCtxEnabledSignatureTransformsAdd
                                                                        (xmlSecDSigCtxPtr dsigCtx,
                                                                         xmlSecTransformId transformId);
XMLSEC_EXPORT int               xmlSecDSigCtxEnabledSignatureTransformsContains
                                                                        (xmlSecDSigCtxPtr dsigCtx,
                                                                         xmlSecTransformId transformId);
XMLSEC_EXPORT void              xmlSecDSigCtxEnabledSignatureTransformsClear
                                                                        (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT xmlSecTransformId* xmlSecDSigCtxEnabledSignatureTransformsGetAll
                                                                        (xmlSecDSigCtxPtr dsigCtx);
/* returned data (read-only)*/
XMLSEC_EXPORT xmlSecTransformOperation xmlSecDSigCtxGetOperation        (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT xmlSecTransformPtr xmlSecDSigCtxGetSignMethod             (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT xmlSecTransformPtr xmlSecDSigCtxGetC14NMethod             (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT xmlNodePtr        xmlSecDSigCtxGetSignValueNode           (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT const xmlChar*    xmlSecDSigCtxGetId                      (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT xmlSecSize        xmlSecDSigCtxGetMaxReferences           (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT int               xmlSecDSigCtxSetMaxReferences           (xmlSecDSigCtxPtr dsigCtx,
                                                                         xmlSecSize maxReferences);
XMLSEC_EXPORT xmlSecSize        xmlSecDSigCtxGetCurReferences           (xmlSecDSigCtxPtr dsigCtx);


/* references (read-only: populated during Sign/Verify) */
XMLSEC_EXPORT xmlSecSize        xmlSecDSigCtxSignedInfoReferencesGetSize(xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT xmlSecDSigReferenceCtxPtr xmlSecDSigCtxSignedInfoReferencesGetAt
                                                                        (xmlSecDSigCtxPtr dsigCtx,
                                                                         xmlSecSize pos);

/* manifests (read-only: populated during Sign/Verify) */
XMLSEC_EXPORT xmlSecSize        xmlSecDSigCtxManifestReferencesGetSize  (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT xmlSecDSigReferenceCtxPtr xmlSecDSigCtxManifestReferencesGetAt
                                                                        (xmlSecDSigCtxPtr dsigCtx,
                                                                         xmlSecSize pos);

/* status / error (read-only)*/
XMLSEC_EXPORT xmlSecBufferPtr   xmlSecDSigCtxGetResult                  (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT xmlSecDSigStatus  xmlSecDSigCtxGetStatus                  (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT const char*       xmlSecDSigCtxGetStatusString            (xmlSecDSigStatus status);
XMLSEC_EXPORT xmlSecDSigFailureReason xmlSecDSigCtxGetFailureReason     (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT const char*       xmlSecDSigCtxGetFailureReasonString     (xmlSecDSigFailureReason failureReason);

/* debugging */
XMLSEC_EXPORT xmlSecBufferPtr   xmlSecDSigCtxGetPreSignBuffer           (xmlSecDSigCtxPtr dsigCtx);
XMLSEC_EXPORT void              xmlSecDSigCtxDebugDump                  (xmlSecDSigCtxPtr dsigCtx,
                                                                         FILE* output);
XMLSEC_EXPORT void              xmlSecDSigCtxDebugXmlDump               (xmlSecDSigCtxPtr dsigCtx,
                                                                         FILE* output);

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

XMLSEC_EXPORT xmlSecDSigReferenceCtxPtr xmlSecDSigReferenceCtxCreate(xmlSecDSigCtxPtr dsigCtx,
                                                                     xmlSecDSigReferenceOrigin origin);
XMLSEC_EXPORT void              xmlSecDSigReferenceCtxDestroy       (xmlSecDSigReferenceCtxPtr dsigRefCtx);

/* field accessors (the xmlSecDSigReferenceCtx struct itself is defined in the private header) */
XMLSEC_EXPORT void*             xmlSecDSigReferenceCtxGetUserData   (xmlSecDSigReferenceCtxPtr dsigRefCtx);
XMLSEC_EXPORT int               xmlSecDSigReferenceCtxSetUserData   (xmlSecDSigReferenceCtxPtr dsigRefCtx,
                                                                     void* userData);
XMLSEC_EXPORT xmlSecDSigReferenceOrigin xmlSecDSigReferenceCtxGetOrigin
                                                                    (xmlSecDSigReferenceCtxPtr dsigRefCtx);
XMLSEC_EXPORT int               xmlSecDSigReferenceCtxSetOrigin     (xmlSecDSigReferenceCtxPtr dsigRefCtx,
                                                                     xmlSecDSigReferenceOrigin origin);
XMLSEC_EXPORT xmlSecTransformCtxPtr xmlSecDSigReferenceCtxGetTransformCtx
                                                                    (xmlSecDSigReferenceCtxPtr dsigRefCtx);
XMLSEC_EXPORT int               xmlSecDSigReferenceCtxSetTransformCtx
                                                                    (xmlSecDSigReferenceCtxPtr dsigRefCtx,
                                                                     xmlSecTransformCtxPtr transformCtx);
XMLSEC_EXPORT xmlSecTransformPtr xmlSecDSigReferenceCtxGetDigestMethod
                                                                    (xmlSecDSigReferenceCtxPtr dsigRefCtx);
XMLSEC_EXPORT xmlSecBufferPtr   xmlSecDSigReferenceCtxGetResult     (xmlSecDSigReferenceCtxPtr dsigRefCtx);
XMLSEC_EXPORT xmlSecDSigStatus  xmlSecDSigReferenceCtxGetStatus     (xmlSecDSigReferenceCtxPtr dsigRefCtx);
XMLSEC_EXPORT const xmlChar*    xmlSecDSigReferenceCtxGetId         (xmlSecDSigReferenceCtxPtr dsigRefCtx);
XMLSEC_EXPORT const xmlChar*    xmlSecDSigReferenceCtxGetUri        (xmlSecDSigReferenceCtxPtr dsigRefCtx);
XMLSEC_EXPORT const xmlChar*    xmlSecDSigReferenceCtxGetType       (xmlSecDSigReferenceCtxPtr dsigRefCtx);

XMLSEC_EXPORT xmlSecBufferPtr   xmlSecDSigReferenceCtxGetPreDigestBuffer
                                                                    (xmlSecDSigReferenceCtxPtr dsigRefCtx);
XMLSEC_EXPORT void              xmlSecDSigReferenceCtxDebugDump     (xmlSecDSigReferenceCtxPtr dsigRefCtx,
                                                                     FILE* output);
XMLSEC_EXPORT void              xmlSecDSigReferenceCtxDebugXmlDump(xmlSecDSigReferenceCtxPtr dsigRefCtx,
                                                                     FILE* output);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_NO_XMLDSIG */

/** @} */ /* xmlsec_core_xmldsig */

#endif /* XMLSEC_XMLDSIG_H */
