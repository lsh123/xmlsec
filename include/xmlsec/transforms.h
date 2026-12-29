/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_TRANSFORMS_H
#define XMLSEC_TRANSFORMS_H

/**
 * @defgroup xmlsec_core_transforms Transforms Engine
 * @ingroup xmlsec_core
 * @brief Transforms engine — chaining, execution, and built-in transforms.
 * @{
 */

#include <stdint.h>
#include <stdio.h>

#include <libxml/tree.h>
#include <libxml/xpath.h>

#include <xmlsec/platforms.h>
#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>

#ifndef XMLSEC_NO_XSLT
#include <libxslt/security.h>
#endif /* XMLSEC_NO_XSLT */

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */


/******************************************************************************
 *
 * xmlSecTransform enums
 *
 *****************************************************************************/

/**
 * @brief The transform execution status.
 */
typedef enum  {
    xmlSecTransformStatusNone = 0,  /**< the status is unknown. */
    xmlSecTransformStatusWorking,  /**< the transform is being executed. */
    xmlSecTransformStatusFinished,  /**< the transform finished. */
    xmlSecTransformStatusOk,  /**< the transform succeeded. */
    xmlSecTransformStatusFail  /**< the transform failed (an error occurred). */
} xmlSecTransformStatus;

/**
 * @brief The transform operation mode.
 */
typedef enum  {
    xmlSecTransformModeNone = 0,  /**< the mode is unknown. */
    xmlSecTransformModePush,  /**< pushing data through the transform. */
    xmlSecTransformModePop  /**< popping data from transform. */
} xmlSecTransformMode;

/**
 * @brief The transform operation.
 */
typedef enum  {
    xmlSecTransformOperationNone = 0,  /**< the operation is unknown. */
    xmlSecTransformOperationEncode,  /**< the encode operation (for base64 transform). */
    xmlSecTransformOperationDecode,  /**< the decode operation (for base64 transform). */
    xmlSecTransformOperationSign,  /**< the sign or digest operation. */
    xmlSecTransformOperationVerify,  /**< the verification of signature or digest operation. */
    xmlSecTransformOperationEncrypt,  /**< the encryption operation. */
    xmlSecTransformOperationDecrypt  /**< the decryption operation. */
} xmlSecTransformOperation;

/******************************************************************************
 *
 * xmlSecTransformUriType
 *
 *****************************************************************************/
/**
 * @brief URI transform type bit mask.
 */
typedef unsigned int                            xmlSecTransformUriType;

/**
 * @brief The URI type is unknown or not set.
 */
#define xmlSecTransformUriTypeNone              0x0000

/**
 * @brief The empty URI ("") type.
 */
#define xmlSecTransformUriTypeEmpty             0x0001

/**
 * @brief The same-document ("#...") non-empty URI type.
 */
#define xmlSecTransformUriTypeSameDocument      0x0002

/**
 * @brief The local URI type: a local "file:" URI (RFC 8089: no authority or
 * the "localhost" authority) or a URI without a scheme (a relative
 * reference or a plain path), both of which dereference to a local file.
 */
#define xmlSecTransformUriTypeLocal             0x0004

/**
 * @brief The remote URI type.
 */
#define xmlSecTransformUriTypeRemote            0x0008

/**
 * @brief Any URI type.
 */
#define xmlSecTransformUriTypeAny               0xFFFF

/******************************************************************************
 *
 * xmlSecTransformDataType
 *
 *****************************************************************************/
/**
 * @brief Transform data type bit mask.
 */
typedef xmlSecByte                              xmlSecTransformDataType;

/**
 * @brief The transform data type is unknown.
 * @details The transform data type is unknown or no data expected.
 */
#define xmlSecTransformDataTypeUnknown          0x0000

/**
 * @brief The binary transform data.
 */
#define xmlSecTransformDataTypeBin              0x0001

/**
 * @brief The XML transform data.
 */
#define xmlSecTransformDataTypeXml              0x0002

/******************************************************************************
 *
 * xmlSecTransformUsage
 *
 *****************************************************************************/
/**
 * @brief The transform usage bit mask.
 */
typedef unsigned int  xmlSecTransformUsage;

/**
 * @brief Transforms usage is unknown or undefined.
 */
#define xmlSecTransformUsageUnknown                     0x0000

/**
 * @brief Transform usable in dsig:Transform.
 * @details Transform could be used in &lt;dsig:Transform/&gt;.
 */
#define xmlSecTransformUsageDSigTransform               0x0001

/**
 * @brief Transform usable in dsig:CanonicalizationMethod.
 * @details Transform could be used in &lt;dsig:CanonicalizationMethod/&gt;.
 */
#define xmlSecTransformUsageC14NMethod                  0x0002

/**
 * @brief Transform usable in dsig:DigestMethod.
 * @details Transform could be used in &lt;dsig:DigestMethod/&gt;.
 */
#define xmlSecTransformUsageDigestMethod                0x0004

/**
 * @brief Transform usable in dsig:SignatureMethod.
 * @details Transform could be used in &lt;dsig:SignatureMethod/&gt;.
 */
#define xmlSecTransformUsageSignatureMethod             0x0008

/**
 * @brief Transform usable in enc:EncryptionMethod.
 * @details Transform could be used in &lt;enc:EncryptionMethod/&gt;.
 */
#define xmlSecTransformUsageEncryptionMethod            0x0010

/**
 * @brief Transform usable in enc11:KeyDerivationMethod.
 * @details Transform could be used in &lt;enc11:KeyDerivationMethod/&gt;.
 */
#define xmlSecTransformUsageKeyDerivationMethod         0x0020

/**
 * @brief Transform usable in enc11:AgreementMethod.
 * @details Transform could be used in &lt;enc11:AgreementMethod/&gt;.
 */
#define xmlSecTransformUsageAgreementMethod             0x0040

/**
 * @brief Transform usable in any operation.
 */
#define xmlSecTransformUsageAny                         0xFFFF

/******************************************************************************
 *
 * XMLSEC_TRANSFORMCTX_FLAGS_*
 *
 *****************************************************************************/

/**
 * @brief Deprecated. Resolve URI ID references without XPointers (Visa3D hack).
 * @details If this flag is set then URI ID references are resolved directly
 * without using XPointers. This allows one to sign/verify Visa3D
 * documents that don't follow XML, XPointer and XML DSig specifications.
 */
#define XMLSEC_TRANSFORMCTX_FLAGS_USE_VISA3D_HACK                       0x00000001

/**
 * @brief Support ASN1 encoded DSA/ECDSA signature values.
 * @details If this flag is set then ASN1 encoded DSA/ECDSA signature values will be
 * used (see https://github.com/lsh123/xmlsec/issues/995).
 */
#define XMLSEC_TRANSFORMCTX_FLAGS_SUPPORT_ASN1_SIGNATURE_VALUES         0x00000002

/**
 * @brief Use the legacy (pre-spec-conformance) Relationship transform behaviour.
 * @details If this flag is set then the Relationship transform restores its historical
 * behaviour for two aspects that were changed to conform to ECMA-376 Part 2 (ISO/IEC
 * 29500-2) section 10.6:
 *   - foreign namespace declarations are written as a single unprefixed xmlns="..."
 *     (the first declared namespace) instead of being filtered down to the Relationships
 *     namespace only;
 *   - text/comment/PI nodes are serialized (as spurious elements) instead of being removed.
 * This flag exists purely for backward compatibility with documents signed by older xmlsec
 * versions and is off by default.
 */
#define XMLSEC_TRANSFORMCTX_FLAGS_RELATIONSHIP_LEGACY                   0x00000004

/**
 * @brief Allow empty (0-length) input for digest and signature transforms.
 * @details By default digest and signature transforms reject empty (0-length) input
 * with an error. If this flag is set then empty (0-length) input is allowed and
 * digests of the empty string and signatures over the empty string are produced
 * or verified as usual.
 */
#define XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT                     0x00000008

/**
 * @brief Accept RSA PKCS#1 v1.5 signatures with absent DigestInfo parameters.
 * @details By default RSA PKCS#1 v1.5 signature verification requires the digest
 * algorithm parameters in the signature's DigestInfo to be encoded as ASN.1 NULL.
 * If this flag is set then signatures where the parameters are absent are also
 * accepted. Currently only the OpenSSL backend supports this flag.
 */
#define XMLSEC_TRANSFORMCTX_FLAGS_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS  0x00000010

/**
 * @brief Optimize for memory instead of speed when processing node sets.
 * @details By default canonicalization pre-computes hash sets for node-set
 * membership tests. This uses additional memory (proportional to the number
 * of nodes in the node set) but turns the linear node-list scans (and, for
 * tree node sets, the per-node ancestor walks) into O(1) hash lookups.
 * If this flag is set then the pre-computation is skipped to reduce memory
 * usage at the expense of slower node-set membership tests (the original
 * linear scans are used instead). This flag is off by default.
 */
#define XMLSEC_TRANSFORMCTX_FLAGS_OPTIMIZE_FOR_MEMORY                   0x00000020

/**
 * @brief Default flags for the transform context.
 */
#define XMLSEC_TRANSFORMCTX_FLAGS_DEFAULT                               0x00000000



/******************************************************************************
 *
 * xmlSecTransformKlass
 *
 *****************************************************************************/
 /**
 * @brief Pointer to a transform definition.
 */
typedef const struct _xmlSecTransformKlass * xmlSecTransformId;

/**
 * @brief The "unknown" transform id (NULL).
 */
#define xmlSecTransformIdUnknown                                        ((xmlSecTransformId)NULL)

/* field accessors (the xmlSecTransformKlass struct itself is defined in the private header) */
XMLSEC_EXPORT const xmlChar*    xmlSecTransformIdGetName                (xmlSecTransformId klass);
XMLSEC_EXPORT const xmlChar*    xmlSecTransformIdGetHref                (xmlSecTransformId klass);


/******************************************************************************
 *
 * Global transforms ids list
 *
 *****************************************************************************/
XMLSEC_EXPORT xmlSecTransformId* xmlSecTransformIdsGetRegistered        (void);
XMLSEC_EXPORT xmlSecTransformId  xmlSecTransformIdsFindByHref           (const xmlChar* href,
                                                                         xmlSecTransformUsage usage);
XMLSEC_EXPORT xmlSecTransformId  xmlSecTransformIdsFindByName           (const xmlChar* name,
                                                                         xmlSecTransformUsage usage);


/******************************************************************************
 *
 * xmlSecTransformCtx
 *
 *****************************************************************************/
/**
 * @brief Callback called before data processing to verify/modify transforms.
 * @details The callback called after creating the transforms chain but before
 * starting data processing. Application can use this callback to
 * do additional verification or modification of the transforms chain and
 * abort transforms execution (if necessary).
 * @param transformCtx the pointer to the transforms context.
 * @return 0 on success and a negative value otherwise (in this case,
 * the transforms chain will not be executed and xmlsec processing stops).
 */
typedef int (*xmlSecTransformCtxPreExecuteCallback)                             (xmlSecTransformCtxPtr transformCtx);


XMLSEC_EXPORT xmlSecTransformCtxPtr     xmlSecTransformCtxCreate                (void);
XMLSEC_EXPORT void                      xmlSecTransformCtxDestroy               (xmlSecTransformCtxPtr ctx);
XMLSEC_EXPORT void                      xmlSecTransformCtxReset                 (xmlSecTransformCtxPtr ctx);
XMLSEC_EXPORT int                       xmlSecTransformCtxCopyUserPref          (xmlSecTransformCtxPtr dst,
                                                                                 xmlSecTransformCtxPtr src);

/* field accessors (the xmlSecTransformCtx struct itself is defined in the private header) */
XMLSEC_EXPORT void*                     xmlSecTransformCtxGetUserData           (xmlSecTransformCtxPtr ctx);
XMLSEC_EXPORT int                       xmlSecTransformCtxSetUserData           (xmlSecTransformCtxPtr ctx,
                                                                                 void* userData);
XMLSEC_EXPORT unsigned int              xmlSecTransformCtxGetFlags              (xmlSecTransformCtxPtr ctx);
XMLSEC_EXPORT int                       xmlSecTransformCtxSetFlags              (xmlSecTransformCtxPtr ctx,
                                                                                 unsigned int flags);
XMLSEC_EXPORT unsigned int              xmlSecTransformCtxGetMaxDepth           (xmlSecTransformCtxPtr ctx);
XMLSEC_EXPORT int                       xmlSecTransformCtxSetMaxDepth           (xmlSecTransformCtxPtr ctx,
                                                                                 unsigned int maxDepth);
XMLSEC_EXPORT xmlSecSize                xmlSecTransformCtxGetBinaryChunkSize    (xmlSecTransformCtxPtr ctx);
XMLSEC_EXPORT int                       xmlSecTransformCtxSetBinaryChunkSize    (xmlSecTransformCtxPtr ctx,
                                                                                 xmlSecSize binaryChunkSize);
XMLSEC_EXPORT xmlSecSize                xmlSecTransformCtxGetUriReadBytesLimit  (xmlSecTransformCtxPtr ctx);
XMLSEC_EXPORT int                       xmlSecTransformCtxSetUriReadBytesLimit  (xmlSecTransformCtxPtr ctx,
                                                                                 xmlSecSize uriReadBytesLimit);
XMLSEC_EXPORT xmlSecSize                xmlSecTransformCtxGetXpathOpsLimit      (xmlSecTransformCtxPtr ctx);
XMLSEC_EXPORT int                       xmlSecTransformCtxSetXpathOpsLimit      (xmlSecTransformCtxPtr ctx,
                                                                                 xmlSecSize xpathOpsLimit);
XMLSEC_EXPORT xmlSecSize                xmlSecTransformCtxGetMaxTransforms      (xmlSecTransformCtxPtr ctx);
XMLSEC_EXPORT int                       xmlSecTransformCtxSetMaxTransforms      (xmlSecTransformCtxPtr ctx,
                                                                                 xmlSecSize maxTransforms);
XMLSEC_EXPORT xmlSecTransformUriType    xmlSecTransformCtxGetEnabledUris        (xmlSecTransformCtxPtr ctx);
XMLSEC_EXPORT int                       xmlSecTransformCtxSetEnabledUris        (xmlSecTransformCtxPtr ctx,
                                                                                 xmlSecTransformUriType enabledUris);
XMLSEC_EXPORT xmlSecTransformCtxPreExecuteCallback
                                        xmlSecTransformCtxGetPreExecCallback    (xmlSecTransformCtxPtr ctx);
XMLSEC_EXPORT int                       xmlSecTransformCtxSetPreExecCallback    (xmlSecTransformCtxPtr ctx,
                                                                                 xmlSecTransformCtxPreExecuteCallback preExecCallback);
XMLSEC_EXPORT xmlSecBufferPtr           xmlSecTransformCtxGetResult             (xmlSecTransformCtxPtr ctx);
XMLSEC_EXPORT xmlSecTransformStatus     xmlSecTransformCtxGetStatus             (xmlSecTransformCtxPtr ctx);
XMLSEC_EXPORT const xmlChar*            xmlSecTransformCtxGetUri                (xmlSecTransformCtxPtr ctx);
XMLSEC_EXPORT const xmlChar*            xmlSecTransformCtxGetXptrExpr           (xmlSecTransformCtxPtr ctx);
XMLSEC_EXPORT xmlSecTransformPtr        xmlSecTransformCtxGetFirst              (xmlSecTransformCtxPtr ctx);
XMLSEC_EXPORT xmlSecTransformPtr        xmlSecTransformCtxGetLast               (xmlSecTransformCtxPtr ctx);

/* Enabled transforms */
XMLSEC_EXPORT int                       xmlSecTransformCtxEnabledTransformsAdd  (xmlSecTransformCtxPtr ctx,
                                                                                 xmlSecTransformId transformId);
XMLSEC_EXPORT int                       xmlSecTransformCtxEnabledTransformsContains(xmlSecTransformCtxPtr ctx,
                                                                                    xmlSecTransformId transformId);
XMLSEC_EXPORT void                      xmlSecTransformCtxEnabledTransformsClear(xmlSecTransformCtxPtr ctx);
XMLSEC_EXPORT xmlSecTransformId*        xmlSecTransformCtxEnabledTransformsGetAll(xmlSecTransformCtxPtr ctx);

/* Extra key data */
XMLSEC_EXPORT xmlSecSize                xmlSecTransformCtxExtraKeyDataGetSize   (xmlSecTransformCtxPtr ctx);
XMLSEC_EXPORT xmlSecKeyDataPtr          xmlSecTransformCtxExtraKeyDataGetAt     (xmlSecTransformCtxPtr ctx,
                                                                                 xmlSecSize pos);
XMLSEC_EXPORT xmlSecKeyDataPtr          xmlSecTransformCtxExtraKeyDataGet       (xmlSecTransformCtxPtr ctx,
                                                                                 xmlSecKeyDataId dataId);
XMLSEC_EXPORT xmlSecKeyDataPtr          xmlSecTransformCtxExtraKeyDataEnsure    (xmlSecTransformCtxPtr ctx,
                                                                                 xmlSecKeyDataId dataId);
XMLSEC_EXPORT int                       xmlSecTransformCtxExtraKeyDataAdopt     (xmlSecTransformCtxPtr ctx,
                                                                                 xmlSecKeyDataPtr data);
XMLSEC_EXPORT void                      xmlSecTransformCtxExtraKeyDataClear     (xmlSecTransformCtxPtr ctx);

/* debugging */
XMLSEC_EXPORT void                      xmlSecTransformCtxDebugDump             (xmlSecTransformCtxPtr ctx,
                                                                                 FILE* output);
XMLSEC_EXPORT void                      xmlSecTransformCtxDebugXmlDump          (xmlSecTransformCtxPtr ctx,
                                                                                 FILE* output);

/******************************************************************************
 *
 * xmlSecTransformCtx defaults
 *
 *****************************************************************************/

XMLSEC_EXPORT xmlSecSize                xmlSecTransformCtxGetDefaultBinaryChunkSize
                                                                        (void);
XMLSEC_EXPORT void                      xmlSecTransformCtxSetDefaultBinaryChunkSize
                                                                        (xmlSecSize binaryChunkSize);

XMLSEC_EXPORT unsigned int              xmlSecTransformCtxGetDefaultMaxDepth
                                                                        (void);
XMLSEC_EXPORT void                      xmlSecTransformCtxSetDefaultMaxDepth
                                                                        (unsigned int maxDepth);

XMLSEC_EXPORT xmlSecSize                xmlSecTransformCtxGetDefaultUriReadBytesLimit
                                                                        (void);
XMLSEC_EXPORT void                      xmlSecTransformCtxSetDefaultUriReadBytesLimit
                                                                        (xmlSecSize uriReadBytesLimit);

XMLSEC_EXPORT xmlSecSize                xmlSecTransformCtxGetDefaultXpathOpsLimit
                                                                        (void);
XMLSEC_EXPORT void                      xmlSecTransformCtxSetDefaultXpathOpsLimit
                                                                        (xmlSecSize xpathOpsLimit);

XMLSEC_EXPORT xmlSecSize                xmlSecTransformCtxGetDefaultMaxTransforms
                                                                        (void);
XMLSEC_EXPORT void                      xmlSecTransformCtxSetDefaultMaxTransforms
                                                                        (xmlSecSize maxTransforms);

/******************************************************************************
 *
 * xmlSecTransform
 *
 *****************************************************************************/

/**
 * @brief Transform was specified in the XML file.
 * @details If this flag is set then this transform was specified in the XML file
 * (vs a transform added by the XMLSec library).
 */
#define XMLSEC_TRANSFORM_FLAGS_USER_SPECIFIED               0x00000001




/* field accessors (the xmlSecTransform struct itself is defined in the private header) */
XMLSEC_EXPORT xmlSecTransformId         xmlSecTransformGetId            (xmlSecTransformPtr transform);
XMLSEC_EXPORT xmlSecTransformOperation  xmlSecTransformGetOperation     (xmlSecTransformPtr transform);
XMLSEC_EXPORT xmlSecTransformStatus     xmlSecTransformGetStatus        (xmlSecTransformPtr transform);
XMLSEC_EXPORT unsigned int              xmlSecTransformGetFlags         (xmlSecTransformPtr transform);
XMLSEC_EXPORT int                       xmlSecTransformSetFlags         (xmlSecTransformPtr transform,
                                                                         unsigned int flags);
XMLSEC_EXPORT xmlSecTransformPtr        xmlSecTransformGetNext          (xmlSecTransformPtr transform);
XMLSEC_EXPORT xmlSecTransformPtr        xmlSecTransformGetPrev          (xmlSecTransformPtr transform);

XMLSEC_EXPORT void                      xmlSecTransformDebugDump        (xmlSecTransformPtr transform,
                                                                         FILE* output);
XMLSEC_EXPORT void                      xmlSecTransformDebugXmlDump     (xmlSecTransformPtr transform,
                                                                         FILE* output);


/******************************************************************************
 *
 * XMLSec Library Transform Ids
 *
 *****************************************************************************/
/**
 * @brief The Input URI transform id.
 */
#define xmlSecTransformInputURIId       xmlSecTransformInputURIGetKlass()
XMLSEC_EXPORT xmlSecTransformId         xmlSecTransformInputURIGetKlass         (void);

/**
 * @brief The XML Parser transform klass.
 */
#define xmlSecTransformXmlParserId      xmlSecTransformXmlParserGetKlass()
XMLSEC_EXPORT xmlSecTransformId         xmlSecTransformXmlParserGetKlass(void);

/**
 * @brief The base64 encode transform klass.
 */
#define xmlSecTransformBase64Id         xmlSecTransformBase64GetKlass()
XMLSEC_EXPORT xmlSecTransformId         xmlSecTransformBase64GetKlass           (void);

XMLSEC_EXPORT int                       xmlSecBase64GetDefaultLineSize          (void);
XMLSEC_EXPORT void                      xmlSecBase64SetDefaultLineSize          (int columns);

/**
 * @brief The Memory Buffer transform klass.
 */
#define xmlSecTransformMemBufId         xmlSecTransformMemBufGetKlass()
XMLSEC_EXPORT xmlSecTransformId         xmlSecTransformMemBufGetKlass           (void);

/**
 * @brief The inclusive C14N without comments transform klass.
 */
#define xmlSecTransformInclC14NId       xmlSecTransformInclC14NGetKlass()
XMLSEC_EXPORT xmlSecTransformId         xmlSecTransformInclC14NGetKlass         (void);

/**
 * @brief The inclusive C14N with comments transform klass.
 */
#define xmlSecTransformInclC14NWithCommentsId xmlSecTransformInclC14NWithCommentsGetKlass()
XMLSEC_EXPORT xmlSecTransformId         xmlSecTransformInclC14NWithCommentsGetKlass(void);

/**
 * @brief The inclusive C14N 1.1 without comments transform klass.
 */
#define xmlSecTransformInclC14N11Id     xmlSecTransformInclC14N11GetKlass()
XMLSEC_EXPORT xmlSecTransformId         xmlSecTransformInclC14N11GetKlass       (void);

/**
 * @brief The inclusive C14N 1.1 with comments transform klass.
 */
#define xmlSecTransformInclC14N11WithCommentsId xmlSecTransformInclC14N11WithCommentsGetKlass()
XMLSEC_EXPORT xmlSecTransformId         xmlSecTransformInclC14N11WithCommentsGetKlass(void);

/**
 * @brief The exclusive C14N without comments transform klass.
 */
#define xmlSecTransformExclC14NId       xmlSecTransformExclC14NGetKlass()
XMLSEC_EXPORT xmlSecTransformId         xmlSecTransformExclC14NGetKlass         (void);

/**
 * @brief The exclusive C14N with comments transform klass.
 */
#define xmlSecTransformExclC14NWithCommentsId xmlSecTransformExclC14NWithCommentsGetKlass()
XMLSEC_EXPORT xmlSecTransformId         xmlSecTransformExclC14NWithCommentsGetKlass(void);

/**
 * @brief The "enveloped" transform klass.
 */
#define xmlSecTransformEnvelopedId      xmlSecTransformEnvelopedGetKlass()
XMLSEC_EXPORT xmlSecTransformId         xmlSecTransformEnvelopedGetKlass        (void);

/**
 * @brief The XPath transform klass.
 */
#define xmlSecTransformXPathId          xmlSecTransformXPathGetKlass()
XMLSEC_EXPORT xmlSecTransformId         xmlSecTransformXPathGetKlass            (void);

/**
 * @brief The XPath2 transform klass.
 */
#define xmlSecTransformXPath2Id         xmlSecTransformXPath2GetKlass()
XMLSEC_EXPORT xmlSecTransformId         xmlSecTransformXPath2GetKlass           (void);

/**
 * @brief The XPointer transform klass.
 */
#define xmlSecTransformXPointerId       xmlSecTransformXPointerGetKlass()
XMLSEC_EXPORT xmlSecTransformId         xmlSecTransformXPointerGetKlass         (void);

/**
 * @brief Deprecated. The legacy (RFC 4051) XPointer transform klass.
 * @details Deprecated. The legacy XPointer transform klass registered under the identifier
 * <http://www.w3.org/2001/04/xmldsig-more/xptr>. It behaves identically to the
 * XPointer transform (xmlSecTransformXPointerId) and exists for backward
 * compatibility with documents that use the legacy identifier.
 */
#define xmlSecTransformXPointerLegacyId xmlSecTransformXPointerLegacyGetKlass()
XMLSEC_EXPORT XMLSEC_DEPRECATED xmlSecTransformId xmlSecTransformXPointerLegacyGetKlass   (void);
/**
 * @brief The Relationship transform klass.
 */
#define xmlSecTransformRelationshipId   xmlSecTransformRelationshipGetKlass()
XMLSEC_EXPORT xmlSecTransformId         xmlSecTransformRelationshipGetKlass     (void);

#ifndef XMLSEC_NO_XSLT

/**
 * @brief The XSLT transform klass.
 */
#define xmlSecTransformXsltId           xmlSecTransformXsltGetKlass()
XMLSEC_EXPORT xmlSecTransformId         xmlSecTransformXsltGetKlass             (void);
XMLSEC_EXPORT void                      xmlSecTransformXsltSetDefaultSecurityPrefs(xsltSecurityPrefsPtr sec);
#endif /* XMLSEC_NO_XSLT */

/**
 * @brief The 'remove all xml tags' transform klass.
 * @details The "remove all xml tags" transform klass (used before base64 transforms).
 */
#define xmlSecTransformRemoveXmlTagsC14NId xmlSecTransformRemoveXmlTagsC14NGetKlass()
XMLSEC_EXPORT xmlSecTransformId         xmlSecTransformRemoveXmlTagsC14NGetKlass(void);

/**
 * @brief Deprecated. Selects node subtree by node id string (Visa3D hack).
 * @details Selects node subtree by given node id string. The only reason why we need this
 * is Visa3D protocol. It doesn't follow XML/XPointer/XMLDSig specs and allows
 * invalid XPointer expressions in the URI attribute. Since we couldn't evaluate
 * such expressions through the XPath/XPointer engine, we need to have this hack here.
 */
#define xmlSecTransformVisa3DHackId     xmlSecTransformVisa3DHackGetKlass()
XMLSEC_EXPORT XMLSEC_DEPRECATED xmlSecTransformId xmlSecTransformVisa3DHackGetKlass(void);



/******************************************************************************
 *
 * Helper transform functions
 *
 *****************************************************************************/

#ifndef XMLSEC_NO_HMAC
XMLSEC_EXPORT xmlSecSize        xmlSecTransformHmacGetMinOutputBitsSize         (void);
XMLSEC_EXPORT void              xmlSecTransformHmacSetMinOutputBitsSize         (xmlSecSize val);
#endif /* XMLSEC_NO_HMAC */

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** @} */ /* xmlsec_core_transforms */

#endif /* XMLSEC_TRANSFORMS_H */
