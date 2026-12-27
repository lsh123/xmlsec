/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_PRIVATE_TRANSFORMS_CTX_H
#define XMLSEC_PRIVATE_TRANSFORMS_CTX_H

/* Private file warning */
#ifndef XMLSEC_ALLOW_PRIVATE_HEADERS
#ifndef XMLSEC_PRIVATE
#pragma message("This file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries. The API in this file is unstable and subject to change without notice.")
#endif /* XMLSEC_PRIVATE */
#endif /* XMLSEC_ALLOW_PRIVATE_HEADERS */

#include <xmlsec/transforms.h>
#include <xmlsec/private/hashset.h>
#include <xmlsec/private/list.h>
#include <xmlsec/private/nodeset.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/******************************************************************************
 *
 * xmlSecTransformCtx
 *
 *****************************************************************************/

/**
 * @brief The transform execution context.
 */
typedef struct _xmlSecTransformCtx {
    /* user settings */
    void*                                       userData;  /**< the pointer to user data (xmlsec and xmlsec-crypto never touch this). */
    unsigned int                                flags;  /**< the bit mask flags to control transforms execution. */
    unsigned int                                maxDepth;  /**< the maximum depth for transforms (eg Relationship Transform) execution (if 0 then depth check is disabled). */
    xmlSecSize                                  binaryChunkSize;  /**< the chunk size for binary transforms processing. */
    xmlSecSize                                  uriReadBytesLimit;  /**< the limit on the total number of bytes read from a data source uri (if 0 then the limit is disabled). */
    xmlSecSize                                  xpathOpsLimit;  /**< the limit on the number of XPath operations per XPath expression performed by XPath, XPath2 and XPointer transforms; also bounds the size of the node set materialized by the XPath2 union clip (if 0 then the limits are disabled). */
    xmlSecSize                                  maxTransforms;  /**< the limit on the number of <dsig:Transforms /> child elements (ie <dsig:Transform /> elements) processed when reading (if 0 then the limit check is disabled). */
    xmlSecTransformUriType                      enabledUris;  /**< the allowed transform data source uri types. By default only the Empty and SameDocument URI types are enabled; dereferencing local or remote URIs requires explicit opt-in. */
    xmlSecPtrHashSetPtr                         enabledTransforms;  /**< the local set of explicitly enabled transforms; NULL until the first transform is enabled (see #xmlSecTransformCtxEnabledTransformsAdd); if NULL or empty (default) then all registered transforms are enabled during processing (see #xmlSecTransformCtxEnabledTransformsIsEnabled), but the public #xmlSecTransformCtxEnabledTransformsContains and #xmlSecTransformCtxEnabledTransformsGetAll only report the explicitly added transforms. */
    xmlSecTransformCtxPreExecuteCallback        preExecCallback;  /**< the callback called after preparing the transform chain and right before actual data processing; application can use this callback to change transforms parameters, insert additional transforms in the chain or do additional validation (and abort transform execution if needed). */

    /* used by Key Agreement transforms */
    xmlSecKeyInfoCtxPtr                         parentKeyInfoCtx;  /**< the parent's key info ctx for key agreement, key encapsulation, etc. */

    /* results */
    xmlSecBufferPtr                             result;  /**< the pointer to transforms result buffer. */
    xmlSecTransformStatus                       status;  /**< the transforms chain processing status. */
    xmlChar*                                    uri;  /**< the data source URI without xpointer expression. */
    xmlChar*                                    xptrExpr;  /**< the xpointer expression from data source URI (if any). */
    xmlSecTransformPtr                          first;  /**< the first transform in the chain. */
    xmlSecTransformPtr                          last;  /**< the last transform in the chain. */
    xmlSecPtrListPtr                            extraKeyData;  /**< the pointer to extra key data list (NULL by default; owned by this context). */

    /* for the future */
    void*                                       reserved0;  /**< reserved for the future. */
} xmlSecTransformCtx;

XMLSEC_EXPORT int                       xmlSecTransformCtxInitialize    (xmlSecTransformCtxPtr ctx);
XMLSEC_EXPORT void                      xmlSecTransformCtxFinalize      (xmlSecTransformCtxPtr ctx);
XMLSEC_EXPORT int                       xmlSecTransformCtxAppend        (xmlSecTransformCtxPtr ctx,
                                                                         xmlSecTransformPtr transform);
XMLSEC_EXPORT int                       xmlSecTransformCtxPrepend       (xmlSecTransformCtxPtr ctx,
                                                                         xmlSecTransformPtr transform);
XMLSEC_EXPORT xmlSecTransformPtr        xmlSecTransformCtxCreateAndAppend
                                                                        (xmlSecTransformCtxPtr ctx,
                                                                         xmlSecTransformId id);
XMLSEC_EXPORT xmlSecTransformPtr        xmlSecTransformCtxCreateAndPrepend
                                                                        (xmlSecTransformCtxPtr ctx,
                                                                         xmlSecTransformId id);
XMLSEC_EXPORT xmlSecTransformPtr        xmlSecTransformCtxNodeRead      (xmlSecTransformCtxPtr ctx,
                                                                         xmlNodePtr node,
                                                                         xmlSecTransformUsage usage);
XMLSEC_EXPORT int                       xmlSecTransformCtxNodesListRead (xmlSecTransformCtxPtr ctx,
                                                                         xmlNodePtr node,
                                                                         xmlSecTransformUsage usage);
XMLSEC_EXPORT int                       xmlSecTransformCtxSetUri        (xmlSecTransformCtxPtr ctx,
                                                                         const xmlChar* uri,
                                                                         xmlNodePtr hereNode);
XMLSEC_EXPORT int                       xmlSecTransformCtxPrepare       (xmlSecTransformCtxPtr ctx,
                                                                         xmlSecTransformDataType inputDataType);
XMLSEC_EXPORT int                       xmlSecTransformCtxBinaryExecute (xmlSecTransformCtxPtr ctx,
                                                                         const xmlSecByte* data,
                                                                         xmlSecSize dataSize);
XMLSEC_EXPORT int                       xmlSecTransformCtxUriExecute    (xmlSecTransformCtxPtr ctx,
                                                                         const xmlChar* uri);
XMLSEC_EXPORT int                       xmlSecTransformCtxXmlExecute    (xmlSecTransformCtxPtr ctx,
                                                                         xmlSecNodeSetPtr nodes);
XMLSEC_EXPORT int                       xmlSecTransformCtxExecute       (xmlSecTransformCtxPtr ctx,
                                                                         xmlDocPtr doc);

/**
 * @brief Checks whether a transform is effectively enabled for processing.
 * @details Unlike #xmlSecTransformCtxEnabledTransformsContains, which only
 * reports membership in the local explicitly enabled set, this function
 * applies the default rule: when no transforms have been explicitly enabled
 * (the local set is NULL or empty), all registered transforms are enabled.
 * Internal processing code (transform node reading and URI handling) must
 * use this function, not the local-only Contains.
 * @param ctx the pointer to transforms chain processing context.
 * @param transformId the transform klass to check.
 * @return 1 if the transform is effectively enabled, 0 if it is disabled, or
 * a negative value if an error occurs.
 */
XMLSEC_EXPORT int                       xmlSecTransformCtxEnabledTransformsIsEnabled
                                                                        (xmlSecTransformCtxPtr ctx,
                                                                         xmlSecTransformId transformId);


/******************************************************************************
 *
 * xmlSecTransformCtx defaults
 *
 *****************************************************************************/

/**
 * @brief The default binary chunk size for transform contexts.
 * @details The default binary chunk size is 64 KB but it can be changed at compile
 * time or at runtime using the #xmlSecTransformCtxSetDefaultBinaryChunkSize function.
 */
#if !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_BINARY_CHUNK_SIZE)
#define XMLSEC_TRANSFORM_CTX_DEFAULT_BINARY_CHUNK_SIZE          (64*1024)
#endif /* !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_BINARY_CHUNK_SIZE) */

/**
 * @brief The default maximum depth for transform contexts.
 * @details The default max depth is 16 levels but it can be changed at compile
 * time or at runtime using the #xmlSecTransformCtxSetDefaultMaxDepth function.
 */
#if !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_DEPTH)
#define XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_DEPTH                  16
#endif /* !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_DEPTH) */

/**
 * @brief The default limit on the total number of bytes read from a uri for transform contexts.
 * @details By default the limit is disabled (0) because many applications read large documents
 * from a uri. It can be changed at compile time or at runtime using the
 * #xmlSecTransformCtxSetDefaultUriReadBytesLimit function.
 * Note: 0 means unlimited.
 */
#if !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_URI_READ_BYTES_LIMIT)
#define XMLSEC_TRANSFORM_CTX_DEFAULT_URI_READ_BYTES_LIMIT       0
#endif /* !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_URI_READ_BYTES_LIMIT) */

/**
 * @brief The default XPath operations limit for transform contexts.
 * @details The default XPath operations limit is 1000000 but it can be changed at compile
 * time or at runtime using the #xmlSecTransformCtxSetDefaultXpathOpsLimit function.
 * Note: 0 means unlimited.
 */
#if !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_XPATH_OPS_LIMIT)
#define XMLSEC_TRANSFORM_CTX_DEFAULT_XPATH_OPS_LIMIT            1000000
#endif /* !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_XPATH_OPS_LIMIT) */

/**
 * @brief The default max number of &lt;dsig:Transforms/&gt; child elements for transform contexts.
 * @details The default max number of Transforms child elements (ie &lt;dsig:Transform/&gt; elements)
 * is 10 but it can be changed at compile time or at runtime using the
 * #xmlSecTransformCtxSetDefaultMaxTransforms function.
 * Note: 0 disables the limit.
 */
#if !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_TRANSFORMS_CHILDREN)
#define XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_TRANSFORMS_CHILDREN    10
#endif /* !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_TRANSFORMS_CHILDREN) */

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_PRIVATE_TRANSFORMS_CTX_H */
