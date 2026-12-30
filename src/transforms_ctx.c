/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_transforms
 * @brief Transforms chain processing context.
 */
#include "globals.h"
#include <stdio.h>
#include <string.h>

#include <libxml/tree.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/keysdata.h>
#include <xmlsec/io.h>
#include <xmlsec/parser.h>
#include <xmlsec/errors.h>

#include <xmlsec/private/buffer.h>
#include <xmlsec/private/hashset.h>
#include <xmlsec/private/io.h>
#include <xmlsec/private/keydata.h>
#include <xmlsec/private/transforms.h>
#include <xmlsec/private/transforms_ctx.h>
#include <xmlsec/private/xmltree.h>


#include "cast_helpers.h"
#include "transform_helpers.h"

#define XMLSEC_TRANSFORM_XPOINTER_TMPL "xpointer(id(\'%s\'))"

/******************************************************************************
 *
 * xmlSecTransformCtx
 *
 *****************************************************************************/


static xmlSecSize g_xmlSecTransformCtxDefaultBinaryChunkSize = XMLSEC_TRANSFORM_CTX_DEFAULT_BINARY_CHUNK_SIZE;
static unsigned int g_xmlSecTransformCtxDefaultMaxDepth = XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_DEPTH;
static xmlSecSize g_xmlSecTransformCtxDefaultUriReadBytesLimit = XMLSEC_TRANSFORM_CTX_DEFAULT_URI_READ_BYTES_LIMIT; /* 0 means unlimited */
static xmlSecSize g_xmlSecTransformCtxDefaultXpathOpsLimit = XMLSEC_TRANSFORM_CTX_DEFAULT_XPATH_OPS_LIMIT; /* 0 means unlimited */
static xmlSecSize g_xmlSecTransformCtxDefaultMaxTransformsChildren = XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_TRANSFORMS_CHILDREN; /* 0 means unlimited */


static int      xmlSecTransformCtxCheckFinished         (xmlSecTransformCtxPtr ctx);

/**
 * @brief Gets the default binary chunk size.
 * @details Gets the binary chunk size. Increasing the chunk size improves
 * XMLSec library performance at the expense of increased memory usage.
 *
 * @return the current binary processing chunk size.
 */
xmlSecSize
xmlSecTransformCtxGetDefaultBinaryChunkSize(void) {
    return(g_xmlSecTransformCtxDefaultBinaryChunkSize);
}


/**
 * @brief Sets the default binary chunk size.
 * @details Sets the default binary chunk size. Increasing the chunk size improves
 * XMLSec library performance at the expense of increased memory usage.
 * This function is not thread safe and should only be called during initialization.
 * @param binaryChunkSize the new binary chunk size (must be greater than zero).
 */
void
xmlSecTransformCtxSetDefaultBinaryChunkSize(xmlSecSize binaryChunkSize) {
    xmlSecAssert(binaryChunkSize > 0);
    if(binaryChunkSize > 0) {
        g_xmlSecTransformCtxDefaultBinaryChunkSize = binaryChunkSize;
    }
}


/**
 * @brief Gets the default max depth.
 * @details Gets the max depth for transform context execution.
 *
 * @return the current max depth value.
 */
unsigned int
xmlSecTransformCtxGetDefaultMaxDepth(void) {
    return(g_xmlSecTransformCtxDefaultMaxDepth);
}


/**
 * @brief Sets the default max depth.
 * @details Sets the max depth for transform context execution. If set to 0,
 * max depth check is disabled.
 * This function is not thread safe and should only be called during initialization.
 * @param maxDepth the new max depth value.
 */
void
xmlSecTransformCtxSetDefaultMaxDepth(unsigned int maxDepth) {
    g_xmlSecTransformCtxDefaultMaxDepth = maxDepth;
}

/**
 * @brief Gets the default limit on the total number of bytes read from a uri.
 * @details Gets the default limit on the total number of bytes read from a data source uri
 * while the data is processed.
 *
 * @return the current default uri read bytes limit value (0 means unlimited).
 */
xmlSecSize
xmlSecTransformCtxGetDefaultUriReadBytesLimit(void) {
    return(g_xmlSecTransformCtxDefaultUriReadBytesLimit);
}


/**
 * @brief Sets the default limit on the total number of bytes read from a uri.
 * @details Sets the default limit on the total number of bytes read from a data source uri
 * while the data is processed. The limit allows an application to protect itself from the
 * data sources that are too large or that never end (for example, "/dev/zero" or a
 * never-ending HTTP response). If set to 0, the limit is disabled.
 * This function is not thread safe and should only be called during initialization.
 * @param uriReadBytesLimit the new default uri read bytes limit value.
 */
void
xmlSecTransformCtxSetDefaultUriReadBytesLimit(xmlSecSize uriReadBytesLimit) {
    g_xmlSecTransformCtxDefaultUriReadBytesLimit = uriReadBytesLimit;
}

/**
 * @brief Gets the default XPath operations limit.
 * @details Gets the default limit on the number of XPath operations performed by
 * XPath, XPath2 and XPointer transforms.
 *
 * @return the current default XPath operations limit value (0 means unlimited).
 */
xmlSecSize
xmlSecTransformCtxGetDefaultXpathOpsLimit(void) {
    return(g_xmlSecTransformCtxDefaultXpathOpsLimit);
}


/**
 * @brief Sets the default XPath operations limit.
 * @details Sets the default limit on the number of XPath operations per XPath expression
 * performed by XPath, XPath2 and XPointer transforms. An XPath2 transform with multiple
 * filter elements gets a separate budget of this many operations for each expression.
 * If set to 0, the limit is disabled.
 * This function is not thread safe and should only be called during initialization.
 * @param xpathOpsLimit the new default XPath operations limit value.
 */
void
xmlSecTransformCtxSetDefaultXpathOpsLimit(xmlSecSize xpathOpsLimit) {
    g_xmlSecTransformCtxDefaultXpathOpsLimit = xpathOpsLimit;
}

/**
 * @brief Gets the default max number of Transforms child elements.
 * @details Gets the default limit on the number of &lt;dsig:Transforms/&gt; child elements
 * (ie &lt;dsig:Transform/&gt; elements) processed when reading.
 *
 * @return the current default max Transforms children value (0 means unlimited).
 */
xmlSecSize
xmlSecTransformCtxGetDefaultMaxTransforms(void) {
    return(g_xmlSecTransformCtxDefaultMaxTransformsChildren);
}


/**
 * @brief Sets the default max number of Transforms child elements.
 * @details Sets the default limit on the number of &lt;dsig:Transforms/&gt; child elements
 * (ie &lt;dsig:Transform/&gt; elements) processed when reading. The limit allows an application
 * to protect itself from the documents with an excessive number of transforms.
 * If set to 0, the limit check is disabled.
 * This function is not thread safe and should only be called during initialization.
 * @param maxTransforms the new default max Transforms children value.
 */
void
xmlSecTransformCtxSetDefaultMaxTransforms(xmlSecSize maxTransforms) {
    g_xmlSecTransformCtxDefaultMaxTransformsChildren = maxTransforms;
}

/**
 * @brief Gets extra key data with a given @p dataId from the transforms context.
 * @details Returns the existing key data object with klass @p dataId in the
 * extra key data of @p ctx, or NULL if no extra key data has been added yet
 * or no matching entry is found.
 * @param ctx the pointer to transforms chain processing context.
 * @param dataId the requested key data klass.
 *
 * @return pointer to key data or NULL if not found. The returned object is
 * owned by @p ctx; do not destroy it.
 */
xmlSecKeyDataPtr
xmlSecTransformCtxExtraKeyDataGet(xmlSecTransformCtxPtr ctx, xmlSecKeyDataId dataId) {
    xmlSecKeyDataPtr data;
    xmlSecSize pos, size;

    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(dataId != xmlSecKeyDataIdUnknown, NULL);

    if(ctx->extraKeyData == NULL) {
        return(NULL);
    }

    size = xmlSecPtrListGetSize(ctx->extraKeyData);
    for(pos = 0; pos < size; ++pos) {
        data = (xmlSecKeyDataPtr)xmlSecPtrListGetItem(ctx->extraKeyData, pos);
        if((data != NULL) && (data->id == dataId)) {
            return(data);
        }
    }
    return(NULL);
}

/**
 * @brief Ensures extra key data with a given @p dataId exists in the transforms context.
 * @details Returns the existing key data object with klass @p dataId in the
 * extra key data of @p ctx, or creates and adds a new one if not present.
 * The @p ctx takes ownership of any newly created key data.
 * @param ctx the pointer to transforms chain processing context.
 * @param dataId the requested key data klass.
 *
 * @return pointer to key data or NULL if an error occurs.
 */
xmlSecKeyDataPtr
xmlSecTransformCtxExtraKeyDataEnsure(xmlSecTransformCtxPtr ctx, xmlSecKeyDataId dataId) {
    xmlSecKeyDataPtr data;
    int ret;

    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(dataId != xmlSecKeyDataIdUnknown, NULL);

    /* check if the key data already exists */
    data = xmlSecTransformCtxExtraKeyDataGet(ctx, dataId);
    if(data != NULL) {
        return(data);
    }

    /* create list if needed */
    if(ctx->extraKeyData == NULL) {
        ctx->extraKeyData = xmlSecPtrListCreate(xmlSecKeyDataListId);
        if(ctx->extraKeyData == NULL) {
            xmlSecInternalError("xmlSecPtrListCreate(xmlSecKeyDataListId)", NULL);
            return(NULL);
        }
    }

    /* create key data */
    data = xmlSecKeyDataCreate(dataId);
    if(data == NULL) {
        xmlSecInternalError2("xmlSecKeyDataCreate", NULL, "dataId=%s", xmlSecErrorsSafeString(xmlSecKeyDataIdGetName(dataId)));
        return(NULL);
    }

    /* and add it to the list */
    ret = xmlSecPtrListAdd(ctx->extraKeyData, data);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListAdd", NULL);
        xmlSecKeyDataDestroy(data);
        return(NULL);
    }

    /* done */
    return(data);
}


/**
 * @brief Adopts key data into the transforms context extra key data.
 * @details Adds @p data to the extra key data of @p ctx. On success, the
 * context takes ownership of @p data. Returns an error if key data of the
 * same type already exists in the extra key data.
 * @param ctx the pointer to transforms chain processing context.
 * @param data the key data to adopt (must not be NULL).
 *
 * @return 0 on success or a negative value if an error occurs (including
 * when key data of the same type is already present).
 */
int
xmlSecTransformCtxExtraKeyDataAdopt(xmlSecTransformCtxPtr ctx, xmlSecKeyDataPtr data) {
    xmlSecKeyDataPtr existingData;
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(data->id != xmlSecKeyDataIdUnknown, -1);

    /* return an error if key data of this type already exists */
    existingData = xmlSecTransformCtxExtraKeyDataGet(ctx, data->id);
    if(existingData != NULL) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_DATA, NULL,
            "extra key data of type '%s' already exists",
            xmlSecErrorsSafeString(xmlSecKeyDataIdGetName(data->id)));
        return(-1);
    }

    /* create list if needed */
    if(ctx->extraKeyData == NULL) {
        ctx->extraKeyData = xmlSecPtrListCreate(xmlSecKeyDataListId);
        if(ctx->extraKeyData == NULL) {
            xmlSecInternalError("xmlSecPtrListCreate(xmlSecKeyDataListId)", NULL);
            return(-1);
        }
    }

    /* add to list (list takes ownership) */
    ret = xmlSecPtrListAdd(ctx->extraKeyData, data);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListAdd", NULL);
        return(-1);
    }

    return(0);
}

/**
 * @brief Clears the extra key data of a transforms context.
 * @details Removes all key data objects from the extra key data of @p ctx
 * and destroys them (the context owns them; see
 * #xmlSecTransformCtxExtraKeyDataEnsure() and #xmlSecTransformCtxExtraKeyDataAdopt());
 * the key data objects must not be used after this call. If no extra key
 * data has been added yet, this function does nothing.
 * @param ctx the pointer to transforms chain processing context.
 */
void
xmlSecTransformCtxExtraKeyDataClear(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert(ctx != NULL);

    if(ctx->extraKeyData != NULL) {
        xmlSecPtrListClear(ctx->extraKeyData);
    }
}

/**
 * @brief Gets the number of key data objects in the extra key data of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @return the number of key data objects in the extra key data of @p ctx
 * (0 if no extra key data has been added yet).
 */
xmlSecSize
xmlSecTransformCtxExtraKeyDataGetSize(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert2(ctx != NULL, 0);

    if(ctx->extraKeyData == NULL) {
        return(0);
    }
    return(xmlSecPtrListGetSize(ctx->extraKeyData));
}

/**
 * @brief Gets a key data object from the extra key data of a transforms context by position.
 * @details The returned object is owned by the ctx; do not destroy it.
 * @param ctx the pointer to transforms chain processing context.
 * @param pos the 0-based position of the key data object in the extra key
 * data of @p ctx (see #xmlSecTransformCtxExtraKeyDataGetSize).
 * @return the pointer to the key data object at @p pos or NULL if no extra
 * key data has been added yet or @p pos is out of range.
 */
xmlSecKeyDataPtr
xmlSecTransformCtxExtraKeyDataGetAt(xmlSecTransformCtxPtr ctx, xmlSecSize pos) {
    xmlSecAssert2(ctx != NULL, NULL);

    if(ctx->extraKeyData == NULL) {
        return(NULL);
    }
    return((xmlSecKeyDataPtr)xmlSecPtrListGetItem(ctx->extraKeyData, pos));
}


/**
 * @brief Creates a transforms chain processing context.
 * @details Creates transforms chain processing context.
 * The caller is responsible for destroying returned object by calling
 * #xmlSecTransformCtxDestroy function.
 *
 * @return pointer to newly allocated context object or NULL if an error
 * occurs.
 */
xmlSecTransformCtxPtr
xmlSecTransformCtxCreate(void) {
    xmlSecTransformCtxPtr ctx;
    int ret;

    /* Allocate a new xmlSecTransformCtx and fill the fields. */
    ctx = (xmlSecTransformCtxPtr)xmlMalloc(sizeof(xmlSecTransformCtx));
    if(ctx == NULL) {
        xmlSecMallocError(sizeof(xmlSecTransformCtx), NULL);
        return(NULL);
    }

    ret = xmlSecTransformCtxInitialize(ctx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxInitialize", NULL);
        xmlSecTransformCtxDestroy(ctx);
        return(NULL);
    }

    return(ctx);
}

/**
 * @brief Destroys a transforms chain processing context.
 * @details Destroy context object created with #xmlSecTransformCtxCreate function.
 * @param ctx the pointer to transforms chain processing context.
 */
void
xmlSecTransformCtxDestroy(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert(ctx != NULL);

    xmlSecTransformCtxFinalize(ctx);
    xmlFree(ctx);
}

/**
 * @brief Initializes a transforms chain processing context.
 * @details Initializes transforms chain processing context.
 * If this function fails, the caller is responsible for cleaning up the
 * object by calling xmlSecTransformCtxFinalize (or #xmlSecTransformCtxDestroy
 * if the object was allocated by #xmlSecTransformCtxCreate).
 * @param ctx the pointer to transforms chain processing context.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformCtxInitialize(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert2(ctx != NULL, -1);

    memset(ctx, 0, sizeof(xmlSecTransformCtx));

    /* Allow only empty and same-document URIs. Applications needing remote/local dereference
    can explicitly opt in. */
    ctx->enabledUris = xmlSecTransformUriTypeEmpty | xmlSecTransformUriTypeSameDocument;
    ctx->binaryChunkSize = xmlSecTransformCtxGetDefaultBinaryChunkSize();
    ctx->maxDepth = xmlSecTransformCtxGetDefaultMaxDepth();
    ctx->uriReadBytesLimit = xmlSecTransformCtxGetDefaultUriReadBytesLimit();
    ctx->xpathOpsLimit = xmlSecTransformCtxGetDefaultXpathOpsLimit();
    ctx->maxTransforms = xmlSecTransformCtxGetDefaultMaxTransforms();
    ctx->flags = XMLSEC_TRANSFORMCTX_FLAGS_DEFAULT;

    /* done */
    return(0);
}

/**
 * @brief Cleans up a transforms chain processing context.
 * @details Cleans up @p ctx object initialized with xmlSecTransformCtxInitialize function.
 * @param ctx the pointer to transforms chain processing context.
 */
void
xmlSecTransformCtxFinalize(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert(ctx != NULL);

    xmlSecTransformCtxReset(ctx);
    if(ctx->enabledTransforms != NULL) {
        xmlSecPtrHashSetDestroy(ctx->enabledTransforms);
        ctx->enabledTransforms = NULL;
    }
    memset(ctx, 0, sizeof(xmlSecTransformCtx));
}

/**
 * @brief Gets the user data pointer of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @return the user data pointer set with #xmlSecTransformCtxSetUserData, or NULL.
 */
void*
xmlSecTransformCtxGetUserData(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert2(ctx != NULL, NULL);

    return(ctx->userData);
}

/**
 * @brief Sets the user data pointer of a transforms context.
 * @details The library does not modify the pointed-to data and does not take
 * ownership of the pointer.
 * @param ctx the pointer to transforms chain processing context.
 * @param userData the pointer to user data.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformCtxSetUserData(xmlSecTransformCtxPtr ctx, void* userData) {
    xmlSecAssert2(ctx != NULL, -1);

    ctx->userData = userData;
    return(0);
}

/**
 * @brief Gets the flags of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @return the flags set with #xmlSecTransformCtxSetFlags, or 0 if @p ctx is NULL.
 */
unsigned int
xmlSecTransformCtxGetFlags(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert2(ctx != NULL, 0);

    return(ctx->flags);
}

/**
 * @brief Sets the flags of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @param flags the transforms execution flags.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformCtxSetFlags(xmlSecTransformCtxPtr ctx, unsigned int flags) {
    xmlSecAssert2(ctx != NULL, -1);

    ctx->flags = flags;
    return(0);
}

/**
 * @brief Gets the maximum depth of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @return the maximum depth, or 0 if @p ctx is NULL or the depth check is disabled.
 */
unsigned int
xmlSecTransformCtxGetMaxDepth(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert2(ctx != NULL, 0);

    return(ctx->maxDepth);
}

/**
 * @brief Sets the maximum depth of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @param maxDepth the maximum depth; 0 disables the depth check.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformCtxSetMaxDepth(xmlSecTransformCtxPtr ctx, unsigned int maxDepth) {
    xmlSecAssert2(ctx != NULL, -1);

    ctx->maxDepth = maxDepth;
    return(0);
}

/**
 * @brief Gets the binary chunk size of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @return the binary chunk size, or 0 if @p ctx is NULL.
 */
xmlSecSize
xmlSecTransformCtxGetBinaryChunkSize(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert2(ctx != NULL, 0);

    return(ctx->binaryChunkSize);
}

/**
 * @brief Sets the binary chunk size of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @param binaryChunkSize the binary chunk size (must be greater than zero, low values
 * might severely affect performance).
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformCtxSetBinaryChunkSize(xmlSecTransformCtxPtr ctx, xmlSecSize binaryChunkSize) {
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(binaryChunkSize > 0, -1);

    ctx->binaryChunkSize = binaryChunkSize;
    return(0);
}

/**
 * @brief Gets the URI read bytes limit of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @return the URI read bytes limit, or 0 if @p ctx is NULL or the limit is disabled.
 */
xmlSecSize
xmlSecTransformCtxGetUriReadBytesLimit(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert2(ctx != NULL, 0);

    return(ctx->uriReadBytesLimit);
}

/**
 * @brief Sets the URI read bytes limit of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @param uriReadBytesLimit the URI read bytes limit; 0 disables the limit.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformCtxSetUriReadBytesLimit(xmlSecTransformCtxPtr ctx, xmlSecSize uriReadBytesLimit) {
    xmlSecAssert2(ctx != NULL, -1);

    ctx->uriReadBytesLimit = uriReadBytesLimit;
    return(0);
}

/**
 * @brief Gets the XPath operations limit of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @return the XPath operations limit, or 0 if @p ctx is NULL or the limit is disabled.
 */
xmlSecSize
xmlSecTransformCtxGetXpathOpsLimit(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert2(ctx != NULL, 0);

    return(ctx->xpathOpsLimit);
}

/**
 * @brief Sets the XPath operations limit of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @param xpathOpsLimit the XPath operations limit; 0 disables the limit.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformCtxSetXpathOpsLimit(xmlSecTransformCtxPtr ctx, xmlSecSize xpathOpsLimit) {
    xmlSecAssert2(ctx != NULL, -1);

    ctx->xpathOpsLimit = xpathOpsLimit;
    return(0);
}

/**
 * @brief Gets the maximum number of transforms of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @return the maximum number of transforms, or 0 if @p ctx is NULL or the
 * limit check is disabled.
 */
xmlSecSize
xmlSecTransformCtxGetMaxTransforms(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert2(ctx != NULL, 0);

    return(ctx->maxTransforms);
}

/**
 * @brief Sets the maximum number of transforms of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @param maxTransforms the maximum number of transforms; 0 disables the limit check.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformCtxSetMaxTransforms(xmlSecTransformCtxPtr ctx, xmlSecSize maxTransforms) {
    xmlSecAssert2(ctx != NULL, -1);

    ctx->maxTransforms = maxTransforms;
    return(0);
}

/**
 * @brief Gets the allowed URI types of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @return the enabled URI types, or #xmlSecTransformUriTypeNone if @p ctx is NULL.
 */
xmlSecTransformUriType
xmlSecTransformCtxGetEnabledUris(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert2(ctx != NULL, xmlSecTransformUriTypeNone);

    return(ctx->enabledUris);
}

/**
 * @brief Sets the allowed URI types of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @param enabledUris the allowed URI types (bit mask).
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformCtxSetEnabledUris(xmlSecTransformCtxPtr ctx, xmlSecTransformUriType enabledUris) {
    xmlSecAssert2(ctx != NULL, -1);

    ctx->enabledUris = enabledUris;
    return(0);
}

/**
 * @brief Gets the pre-execute callback of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @return the callback set with #xmlSecTransformCtxSetPreExecCallback, or NULL
 * if @p ctx is NULL or no callback is set.
 */
xmlSecTransformCtxPreExecuteCallback
xmlSecTransformCtxGetPreExecCallback(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert2(ctx != NULL, NULL);

    return(ctx->preExecCallback);
}

/**
 * @brief Sets the pre-execute callback of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @param preExecCallback the callback, or NULL to clear it.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformCtxSetPreExecCallback(xmlSecTransformCtxPtr ctx,
                                     xmlSecTransformCtxPreExecuteCallback preExecCallback) {
    xmlSecAssert2(ctx != NULL, -1);

    ctx->preExecCallback = preExecCallback;
    return(0);
}

/**
 * @brief Gets the result buffer of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @return the pointer to the result buffer owned by @p ctx, or NULL if @p ctx
 * is NULL or there is no result. Do not destroy the returned buffer.
 */
xmlSecBufferPtr
xmlSecTransformCtxGetResult(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert2(ctx != NULL, NULL);

    return(ctx->result);
}

/**
 * @brief Gets the status of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @return the transforms chain processing status, or #xmlSecTransformStatusNone
 * if @p ctx is NULL.
 */
xmlSecTransformStatus
xmlSecTransformCtxGetStatus(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert2(ctx != NULL, xmlSecTransformStatusNone);

    return(ctx->status);
}

/**
 * @brief Gets the data source URI of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @return the data source URI without the XPointer expression, or NULL if @p ctx
 * is NULL or no URI is set. The returned string is owned by @p ctx and must
 * not be modified or freed.
 */
const xmlChar*
xmlSecTransformCtxGetUri(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert2(ctx != NULL, NULL);

    return(ctx->uri);
}

/**
 * @brief Gets the XPointer expression of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @return the XPointer expression from the data source URI, or NULL if @p ctx
 * is NULL or the URI has no XPointer expression. The returned string is owned
 * by @p ctx and must not be modified or freed.
 */
const xmlChar*
xmlSecTransformCtxGetXptrExpr(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert2(ctx != NULL, NULL);

    return(ctx->xptrExpr);
}

/**
 * @brief Gets the first transform in the chain of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @return the first transform, or NULL if @p ctx is NULL or the chain is empty.
 * The returned transform is owned by @p ctx; do not destroy it.
 */
xmlSecTransformPtr
xmlSecTransformCtxGetFirst(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert2(ctx != NULL, NULL);

    return(ctx->first);
}

/**
 * @brief Gets the last transform in the chain of a transforms context.
 * @param ctx the pointer to transforms chain processing context.
 * @return the last transform, or NULL if @p ctx is NULL or the chain is empty.
 * The returned transform is owned by @p ctx; do not destroy it.
 */
xmlSecTransformPtr
xmlSecTransformCtxGetLast(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert2(ctx != NULL, NULL);

    return(ctx->last);
}

/**
 * @brief Adds a transform to the enabled transforms of a transforms context.
 * @details Adds @p transformId to the local enabled transforms set of
 * @p ctx. Adding the same transform twice is a no-op.
 *
 * @param ctx the pointer to transforms chain processing context.
 * @param transformId the transform klass to enable.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformCtxEnabledTransformsAdd(xmlSecTransformCtxPtr ctx, xmlSecTransformId transformId) {
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(transformId != xmlSecTransformIdUnknown, -1);

    if(ctx->enabledTransforms == NULL) {
        ctx->enabledTransforms = xmlSecPtrHashSetCreate();
        if(ctx->enabledTransforms == NULL) {
            xmlSecInternalError("xmlSecPtrHashSetCreate", NULL);
            return(-1);
        }
    }

    ret = xmlSecPtrHashSetAdd(ctx->enabledTransforms, (xmlSecPtr)transformId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrHashSetAdd", xmlSecTransformIdGetName(transformId));
        return(-1);
    }
    return(0);
}

/**
 * @brief Checks whether a transform is in the local enabled transforms set of a transforms context.
 * @details Returns 1 only if @p transformId was explicitly added to the
 * local enabled transforms set of @p ctx with
 * #xmlSecTransformCtxEnabledTransformsAdd(), 0 otherwise (including when
 * no transforms have been explicitly enabled). This function only operates
 * on the local set of @p ctx: it does not apply the default rule that an
 * empty set defers to the global enabled collection during processing and
 * does not consult any other context's set.
 *
 * @param ctx the pointer to transforms chain processing context.
 * @param transformId the transform klass to check.
 *
 * @return 1 if the transform is present in the local set, 0 if it is not
 * present, or a negative value if an error occurs.
 */
int
xmlSecTransformCtxEnabledTransformsContains(xmlSecTransformCtxPtr ctx, xmlSecTransformId transformId) {
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(transformId != xmlSecTransformIdUnknown, -1);

    if(ctx->enabledTransforms == NULL) {
        return(0);
    }
    ret = xmlSecPtrHashSetContains(ctx->enabledTransforms, (xmlSecPtr)transformId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrHashSetContains", xmlSecTransformIdGetName(transformId));
        return(-1);
    }
    return(ret);
}

/**
 * @brief Checks whether a transform is effectively enabled for processing in a transforms context.
 * @details Returns 1 if @p transformId should be accepted during processing
 * of @p ctx: when no transforms have been explicitly enabled in the local
 * enabled transforms set of @p ctx (the set is NULL or empty), the global
 * enabled collection is consulted via #xmlSecTransformIdsIsEnabled() (so
 * klasses registered with #xmlSecTransformIdsRegisterDisabled() are rejected
 * unless the application explicitly enables them); otherwise only the
 * transforms added with #xmlSecTransformCtxEnabledTransformsAdd() are
 * accepted. This is the effective check used by processing code;
 * #xmlSecTransformCtxEnabledTransformsContains reports only local membership.
 * @param ctx the pointer to transforms chain processing context.
 * @param transformId the transform klass to check.
 * @return 1 if the transform is effectively enabled, 0 if it is disabled, or
 * a negative value if an error occurs.
 */
int
xmlSecTransformCtxIsTransformEnabled(xmlSecTransformCtxPtr ctx, xmlSecTransformId transformId) {
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(transformId != xmlSecTransformIdUnknown, -1);

    /* no local enabled transforms have been added yet: fall back to the
     * global enabled collection (registered klasses are enabled unless they
     * were registered disabled; klasses that are not registered at all are
     * reported as disabled) */
    if(xmlSecPtrHashSetIsEmpty(ctx->enabledTransforms)) {
        ret = xmlSecTransformIdsIsEnabled(transformId);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformIdsIsEnabled", NULL);
            return(-1);
        }
    } else {
        ret = xmlSecTransformCtxEnabledTransformsContains(ctx, transformId);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformCtxEnabledTransformsContains", NULL);
            return(-1);
        }
    }
    return(ret);
}

/**
 * @brief Clears the enabled transforms set.
 * @details Removes all explicitly enabled transforms from the local enabled
 * transforms set of @p ctx (see #xmlSecTransformCtxEnabledTransformsAdd()).
 * @param ctx the pointer to transforms chain processing context.
 */
void
xmlSecTransformCtxEnabledTransformsClear(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert(ctx != NULL);

    if(ctx->enabledTransforms != NULL) {
        xmlSecPtrHashSetClear(ctx->enabledTransforms);
    }
}

/**
 * @brief Gets the NULL terminated array of all explicitly enabled transforms.
 * @details Returns the NULL terminated array of the transform klasses
 * explicitly added with #xmlSecTransformCtxEnabledTransformsAdd() in
 * unspecified order; an empty array (only the NULL terminator) is returned
 * when no transforms were explicitly enabled (an empty array does not by
 * itself say which transforms are enabled during processing). Only the
 * local enabled transforms set of @p ctx is returned. The transform
 * klasses are static objects and must not be freed; the caller
 * is responsible for deallocating the returned array with xmlFree() function.
 * @param ctx the pointer to transforms chain processing context.
 * @return the pointer to the NULL terminated array of all explicitly enabled
 * transform klasses, or NULL if an error occurs.
 */
xmlSecTransformId*
xmlSecTransformCtxEnabledTransformsGetAll(xmlSecTransformCtxPtr ctx) {
    xmlSecPtr* items;

    xmlSecAssert2(ctx != NULL, NULL);

    if(ctx->enabledTransforms == NULL) {
        items = (xmlSecPtr*)xmlMalloc(sizeof(xmlSecPtr));
        if(items == NULL) {
            xmlSecMallocError(sizeof(xmlSecPtr), NULL);
            return(NULL);
        }
        items[0] = NULL;
        return((xmlSecTransformId*)items);
    }

    items = xmlSecPtrHashSetGetAll(ctx->enabledTransforms);
    if(items == NULL) {
        xmlSecInternalError("xmlSecPtrHashSetGetAll", NULL);
        return(NULL);
    }
    return((xmlSecTransformId*)items);
}

/**
 * @brief Resets transforms context for new processing.
 * @param ctx the pointer to transforms chain processing context.
 */
void
xmlSecTransformCtxReset(xmlSecTransformCtxPtr ctx) {
    xmlSecTransformPtr transform, tmp;

    xmlSecAssert(ctx != NULL);

    ctx->result = NULL;
    ctx->status = xmlSecTransformStatusNone;

    /* destroy extra key data */
    if(ctx->extraKeyData != NULL) {
        xmlSecPtrListDestroy(ctx->extraKeyData);
        ctx->extraKeyData = NULL;
    }

    /* destroy uri */
    if(ctx->uri != NULL) {
        xmlFree(ctx->uri);
        ctx->uri = NULL;
    }
    if(ctx->xptrExpr != NULL) {
        xmlFree(ctx->xptrExpr);
        ctx->xptrExpr = NULL;
    }

    /* destroy transforms chain */
    for(transform = ctx->first; transform != NULL; transform = tmp) {
        tmp = transform->next;
        xmlSecTransformDestroy(transform);
    }
    ctx->first = ctx->last = NULL;

    /* the parent key info context belongs to the caller and must not survive a reset */
    ctx->parentKeyInfoCtx = NULL;
}

/**
 * @brief Copies user settings from @p src context to @p dst.
 * @details Copies user settings from @p src context to @p dst.
 * @param dst the pointer to destination transforms chain processing context.
 * @param src the pointer to source transforms chain processing context.
 *
 * @return 0 on success or a negative value otherwise (on failure the transform context
 * state is undefined and it should be destroyed or finalized).
 */
int
xmlSecTransformCtxCopyUserPref(xmlSecTransformCtxPtr dst, xmlSecTransformCtxPtr src) {
    xmlSecPtrHashSetPtr enabledTransforms = NULL;
    xmlSecAssert2(dst != NULL, -1);
    xmlSecAssert2(src != NULL, -1);

    /* create copies first (these can fail) */
    if(src->enabledTransforms != NULL) {
        enabledTransforms = xmlSecPtrHashSetDuplicate(src->enabledTransforms);
        if(enabledTransforms == NULL) {
            xmlSecInternalError("xmlSecPtrHashSetDuplicate(enabledTransforms)", NULL);
            return(-1);
        }
    }

    /* destroy dst data (these can not fail) */
    if(dst->enabledTransforms != NULL) {
        xmlSecPtrHashSetDestroy(dst->enabledTransforms);
        dst->enabledTransforms = NULL;
    }

    /* copy user data (these can not fail) */
    dst->userData               = src->userData;
    dst->flags                  = src->flags;
    dst->maxDepth               = src->maxDepth;
    dst->binaryChunkSize        = src->binaryChunkSize;
    dst->uriReadBytesLimit      = src->uriReadBytesLimit;
    dst->xpathOpsLimit          = src->xpathOpsLimit;
    dst->maxTransforms          = src->maxTransforms;
    dst->enabledUris            = src->enabledUris;
    dst->preExecCallback        = src->preExecCallback;
    dst->enabledTransforms       = enabledTransforms;

    return(0);
}
/**
 * @brief Checks that @p transform can be added to the transforms chain in @p ctx.
 * @details A transform can be a part of one transforms chain only: connecting a
 * transform that is already linked would drop an existing link or create a loop
 * and corrupt the transforms teardown.
 * @param ctx the pointer to transforms chain context.
 * @param transform the pointer to transform to check.
 * @return 0 if the transform can be added to the chain, or a negative value if
 * an error occurs.
 */
static int
xmlSecTransformCtxCheckFreeTransform(xmlSecTransformCtxPtr ctx, xmlSecTransformPtr transform) {
    xmlSecTransformPtr cur;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);

    if((transform->next != NULL) || (transform->prev != NULL)) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_OPERATION, xmlSecTransformGetName(transform),
            "transform is already connected to a transforms chain");
        return(-1);
    }
    for(cur = ctx->first; cur != NULL; cur = cur->next) {
        if(cur == transform) {
            xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_OPERATION, xmlSecTransformGetName(transform),
                "transform is already connected to this transforms chain");
            return(-1);
        }
    }
    return(0);
}

/**
 * @brief Connects a transform to the end of the chain in @p ctx.
 * @details Connects the @p transform to the end of the chain of transforms in the @p ctx
 * (see xmlSecTransformConnect function for details).
 * @param ctx the pointer to transforms chain processing context.
 * @param transform the pointer to new transform.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformCtxAppend(xmlSecTransformCtxPtr ctx, xmlSecTransformPtr transform) {
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, -1);
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);

    /* a transform can be a part of one chain only */
    ret = xmlSecTransformCtxCheckFreeTransform(ctx, transform);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxCheckFreeTransform", xmlSecTransformGetName(transform));
        return(-1);
    }

    if(ctx->last != NULL) {
        ret = xmlSecTransformConnect(ctx->last, transform, ctx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformConnect",
                                xmlSecTransformGetName(transform));
            return(-1);
        }
    } else {
        xmlSecAssert2(ctx->first == NULL, -1);
        ctx->first = transform;
    }
    ctx->last = transform;

    return(0);
}

/**
 * @brief Connects a transform to the beginning of the chain in @p ctx.
 * @details Connects the @p transform to the beginning of the chain of transforms in the @p ctx
 * (see xmlSecTransformConnect function for details).
 * @param ctx the pointer to transforms chain processing context.
 * @param transform the pointer to new transform.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformCtxPrepend(xmlSecTransformCtxPtr ctx, xmlSecTransformPtr transform) {
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, -1);
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);

    /* a transform can be a part of one chain only */
    ret = xmlSecTransformCtxCheckFreeTransform(ctx, transform);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxCheckFreeTransform", xmlSecTransformGetName(transform));
        return(-1);
    }

    if(ctx->first != NULL) {
        ret = xmlSecTransformConnect(transform, ctx->first, ctx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformConnect",
                                xmlSecTransformGetName(transform));
            return(-1);
        }
    } else {
        xmlSecAssert2(ctx->last == NULL, -1);
        ctx->last = transform;
    }
    ctx->first = transform;

    return(0);
}

/**
 * @brief Creates a transform and appends it to the chain in @p ctx.
 * @details Creates new transform and connects it to the end of the chain of
 * transforms in the @p ctx (see xmlSecTransformConnect function for details).
 * @param ctx the pointer to transforms chain processing context.
 * @param id the new transform klass.
 *
 * @return pointer to newly created transform or NULL if an error occurs.
 */
xmlSecTransformPtr
xmlSecTransformCtxCreateAndAppend(xmlSecTransformCtxPtr ctx, xmlSecTransformId id) {
    xmlSecTransformPtr transform;
    int ret;

    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, NULL);
    xmlSecAssert2(id != xmlSecTransformIdUnknown, NULL);

    transform = xmlSecTransformCreate(id);
    if(!xmlSecTransformIsValid(transform)) {
        xmlSecInternalError("xmlSecTransformCreate", xmlSecTransformIdGetName(id));
        return(NULL);
    }

    ret = xmlSecTransformCtxAppend(ctx, transform);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxAppend", xmlSecTransformIdGetName(id));
        xmlSecTransformDestroy(transform);
        return(NULL);
    }

    return(transform);
}

/**
 * @brief Creates a transform and prepends it to the chain in @p ctx.
 * @details Creates new transform and connects it to the beginning of the chain of
 * transforms in the @p ctx (see xmlSecTransformConnect function for details).
 * @param ctx the pointer to transforms chain processing context.
 * @param id the new transform klass.
 *
 * @return pointer to newly created transform or NULL if an error occurs.
 */
xmlSecTransformPtr
xmlSecTransformCtxCreateAndPrepend(xmlSecTransformCtxPtr ctx, xmlSecTransformId id) {
    xmlSecTransformPtr transform;
    int ret;

    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, NULL);
    xmlSecAssert2(id != xmlSecTransformIdUnknown, NULL);

    transform = xmlSecTransformCreate(id);
    if(!xmlSecTransformIsValid(transform)) {
        xmlSecInternalError("xmlSecTransformCreate", xmlSecTransformIdGetName(id));
        return(NULL);
    }

    ret = xmlSecTransformCtxPrepend(ctx, transform);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxPrepend", xmlSecTransformGetName(transform));
        xmlSecTransformDestroy(transform);
        return(NULL);
    }

    return(transform);
}

/**
 * @brief Reads a transform from a node and appends it to the chain.
 * @details Reads the transform from the @p node and appends it to the current chain
 * of transforms in @p ctx.
 * @param ctx the pointer to transforms chain processing context.
 * @param node the pointer to transform's node.
 * @param usage the transform's usage (signature, encryption, etc.).
 *
 * @return pointer to newly created transform or NULL if an error occurs.
 */
xmlSecTransformPtr
xmlSecTransformCtxNodeRead(xmlSecTransformCtxPtr ctx, xmlNodePtr node,
                           xmlSecTransformUsage usage) {
    xmlSecTransformPtr transform;
    int ret;

    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, NULL);
    xmlSecAssert2(node != NULL, NULL);

    transform = xmlSecTransformNodeRead(node, usage, ctx);
    if(transform == NULL) {
        xmlSecInternalError("xmlSecTransformNodeRead",
                            xmlSecNodeGetName(node));
        return(NULL);
    }

    ret = xmlSecTransformCtxAppend(ctx, transform);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxAppend",
                            xmlSecTransformGetName(transform));
        xmlSecTransformDestroy(transform);
        return(NULL);
    }

    return(transform);
}

/**
 * @brief Reads transforms from &lt;dsig:Transform/&gt; children and appends to chain.
 * @details Reads transforms from the &lt;dsig:Transform/&gt; children of the @p node and
 * appends them to the current transforms chain in @p ctx object.
 * The number of children processed is limited by ctx-&gt;maxTransforms
 * (0 disables the limit): processing is aborted with the
 * #XMLSEC_ERRORS_R_MAX_TRANSFORMS_CHILDREN error when the limit is reached.
 * @param ctx the pointer to transforms chain processing context.
 * @param node the pointer to &lt;dsig:Transform/&gt; nodes parent node.
 * @param usage the transform's usage (signature, encryption, etc.).
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformCtxNodesListRead(xmlSecTransformCtxPtr ctx, xmlNodePtr node, xmlSecTransformUsage usage) {
    xmlSecTransformPtr transform;
    xmlNodePtr cur;
    xmlSecSize childrenCount = 0;
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, -1);
    xmlSecAssert2(node != NULL, -1);

    cur = xmlSecGetNextElementNode(node->children);
    while((cur != NULL) && xmlSecCheckNodeName(cur, xmlSecNodeTransform, xmlSecDSigNs)) {
        /* stop processing when the max number of <dsig:Transforms /> child elements is reached */
        ++childrenCount;
        if((ctx->maxTransforms != 0) && (childrenCount > ctx->maxTransforms)) {
            xmlSecOtherError3(XMLSEC_ERRORS_R_MAX_TRANSFORMS_CHILDREN, "Transforms",
                "cur=" XMLSEC_SIZE_FMT ";max=" XMLSEC_SIZE_FMT, childrenCount, ctx->maxTransforms);
            return(-1);
        }

        transform = xmlSecTransformNodeRead(cur, usage, ctx);
        if(transform == NULL) {
            xmlSecInternalError("xmlSecTransformNodeRead",
                                xmlSecNodeGetName(cur));
            return(-1);
        }
        /* the flag is exposed for the application (e.g. to tell user-specified
         * transforms from library-inserted ones in the pre-exec callback, see the
         * examples); nothing in the library internals inspects it */
        transform->flags |= XMLSEC_TRANSFORM_FLAGS_USER_SPECIFIED;

        ret = xmlSecTransformCtxAppend(ctx, transform);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformCtxAppend",
                                xmlSecTransformGetName(transform));
            xmlSecTransformDestroy(transform);
            return(-1);
        }
        cur = xmlSecGetNextElementNode(cur->next);
    }

    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }
    return(0);
}

/* returns 1 if str starts with prefix, 0 otherwise */
static inline int
xmlSecStartsWith(const xmlChar* str, const xmlChar* prefix) {
    xmlSecAssert2(prefix != NULL, 0);
    return((xmlStrncmp(str, prefix, xmlStrlen(prefix)) == 0) ? 1 : 0);
}

/**
 * @brief Parses URI and adds xpointer transforms if required.
 * @details Parses uri and adds xpointer transforms if required.
 *
 * Explicit `#xpointer(...)` and `#xmlns(...)` fragments are checked against the
 * enabled transforms of @p ctx. Barename fragments (e.g. `#chapter1`) are
 * expanded by the library into an XPointer transform that is auto-inserted
 * without this check (similar to auto-inserted canonicalization transforms).
 *
 * The following examples demonstrate what the URI attribute identifies and
 * how it is dereferenced
 * (http://www.w3.org/TR/xmldsig-core/#sec-ReferenceProcessingModel):
 *
 * - `URI="http://example.com/bar.xml"`
 * identifies the octets that represent the external resource
 * `http://example.com/bar.xml`, that is probably an XML document given
 * its file extension.
 *
 * - `URI="http://example.com/bar.xml#chapter1"`
 * identifies the element with ID attribute value 'chapter1' of the
 * external XML resource `http://example.com/bar.xml`, provided as an
 * octet stream. Again, for the sake of interoperability, the element
 * identified as 'chapter1' should be obtained using an XPath transform
 * rather than a URI fragment (barename XPointer resolution in external
 * resources is not REQUIRED in this specification).
 *
 * - `URI=""`
 * identifies the node-set (minus any comment nodes) of the XML resource
 * containing the signature
 *
 * - `URI="#chapter1"`
 * identifies a node-set containing the element with ID attribute value
 * 'chapter1' of the XML resource containing the signature. XML Signature
 * (and its applications) modify this node-set to include the element plus
 * all descendants including namespaces and attributes -- but not comments.
 *
 * Note: in case of failure, the transform context state is undefined until
 * one of the #xmlSecTransformCtxDestroy or xmlSecTransformCtxFinalize functions is called.
 *
 * @param ctx the pointer to transforms chain processing context.
 * @param uri the URI.
 * @param hereNode the pointer to "here" node required by some XML transforms (must not be NULL).
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformCtxSetUri(xmlSecTransformCtxPtr ctx, const xmlChar* uri, xmlNodePtr hereNode) {
    xmlSecNodeSetType nodeSetType = xmlSecNodeSetTree;
    const xmlChar* xptr;
    xmlChar* buf = NULL;
    int uriLen;
    int useVisa3DHack = 0;
    int checkXPointerEnabled = 1;
    int ret;
    int res = -1;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->uri == NULL, -1);
    xmlSecAssert2(ctx->xptrExpr == NULL, -1);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, -1);
    xmlSecAssert2(hereNode != NULL, -1);

    /* check uri */
    ret = xmlSecTransformUriTypeCheck(ctx->enabledUris, uri);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformUriTypeCheck", xmlSecErrorsSafeString(uri));
        goto done;
    }
    if(ret != 1) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_URI_TYPE, NULL, "uri=%s", xmlSecErrorsSafeString(uri));
        goto done;
    }

    /* is it an empty uri? */
    if((uri == NULL) || (xmlSecStrlen(uri) == 0)) {
        res = 0;
        goto done;
    }

    /* do we have barename or full xpointer? */
    xptr = xmlStrchr(uri, '#');
    if(xptr == NULL) {
        ctx->uri = xmlStrdup(uri);
        if(ctx->uri == NULL) {
            xmlSecStrdupError(uri, NULL);
            goto done;
        }
        /* nothing else to do */
        res = 0;
        goto done;
    } else if(xmlStrcmp(uri, BAD_CAST "#xpointer(/)") == 0) {
        /* keep the fragment (including the leading '#'); no xpointer transform is
         * prepended for this case since "/" means whole tree */
        ctx->xptrExpr = xmlStrdup(uri);
        if(ctx->xptrExpr == NULL) {
            xmlSecStrdupError(uri, NULL);
            goto done;
        }
        /* nothing else to do */
        res = 0;
        goto done;
    } else if(xptr[1] == '\0') {
        /* a trailing empty fragment ("#" or "uri#") identifies the whole
         * document, so treat it as a URI with no fragment at all
         * (RFC 3986 4.1/5); ctx->xptrExpr stays NULL */
        XMLSEC_SAFE_CAST_PTRDIFF_TO_INT((xptr - uri), uriLen, goto done, NULL);
        ctx->uri = xmlStrndup(uri, uriLen);
        if(ctx->uri == NULL) {
            xmlSecStrdupError(uri, NULL);
            goto done;
        }
        /* nothing else to do */
        res = 0;
        goto done;
    }
    /* defensive check: xptr should not be NULL here */
    xmlSecAssert2(xptr != NULL, -1);

    XMLSEC_SAFE_CAST_PTRDIFF_TO_INT((xptr - uri), uriLen, goto done, NULL);
    ctx->uri = xmlStrndup(uri, uriLen);
    if(ctx->uri == NULL) {
        xmlSecStrdupError(uri, NULL);
        goto done;
    }

    /* the raw uri fragment (including the leading '#') is stored here for
     * diagnostics and for xmlSecTransformCtxExecute()'s fragment check; the
     * expression actually handed to the XPointer transform below is the text
     * after '#' (or an "xpointer(id('...'))" expansion for barename fragments) */
    ctx->xptrExpr = xmlStrdup(xptr);
    if(ctx->xptrExpr == NULL) {
        xmlSecStrdupError(xptr, NULL);
        goto done;
    }

    if((xmlSecStartsWith(xptr, BAD_CAST "#xpointer(") == 1) || (xmlSecStartsWith(xptr, BAD_CAST "#xmlns(") == 1)) {
        ++xptr;
        nodeSetType = xmlSecNodeSetTree;
    } else if((ctx->flags & XMLSEC_TRANSFORMCTX_FLAGS_USE_VISA3D_HACK) != 0) {
        ++xptr;
        nodeSetType = xmlSecNodeSetTreeWithoutComments;
        useVisa3DHack = 1;
        checkXPointerEnabled = 0;
    } else {
        const xmlChar* p;

        /* the remaining fragment forms are treated as a "barename" (shortname)
         * XPointer, i.e. an element ID value (XML-DSIG sec. 4.3.3.1). Reject
         * fragments containing characters that would escape the id('...') string
         * literal or the function call in the template below and smuggle an
         * arbitrary XPath expression into it; also reject '%' so that a future
         * percent-decoding step cannot turn "%XX" escapes into such
         * characters (XML IDs per the Name production never contain '%', so no
         * legitimate document is affected; full "#xpointer(...)"/"#xmlns(...)"
         * expressions are accepted verbatim above, so this closes no capability
         * gap -- it just keeps templating strictly fail-closed) */
        for(p = xptr + 1; *p != '\0'; ++p) {
            if((*p == '\'') || (*p == '(') || (*p == ')') || (*p == '%')) {
                xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_FORMAT, NULL,
                    "invalid character in barename xpointer fragment: uri=%s",
                    xmlSecErrorsSafeString(uri));
                goto done;
            }
        }

        /* we need to add "xpointer(id('..'))" because otherwise we have
         * problems with numeric ("111" and so on) and other "strange" ids */
        buf = xmlSecPrintfOneString(BAD_CAST XMLSEC_TRANSFORM_XPOINTER_TMPL, xptr + 1);
        if(buf == NULL) {
            xmlSecInternalError("xmlSecPrintfOneString", xmlSecErrorsSafeString(uri));
            goto done;
        }
        xptr = buf;
        nodeSetType = xmlSecNodeSetTreeWithoutComments;
        checkXPointerEnabled = 0;
    }

    if(useVisa3DHack == 0) {
        xmlSecTransformPtr transform;

        /* Explicit "#xpointer(...)"/"#xmlns(...)" expressions come from the
         * document and are checked against the enabled transforms list.
         * Barename fragments (e.g. "#chapter1") are expanded by the library
         * itself into an XPointer transform mandated by XMLDSig sec. 4.3.3.1:
         * like the auto-inserted C14N transforms in xmlSecTransformCtxPrepare(),
         * it is intentionally not checked with
         * xmlSecTransformCtxIsTransformEnabled() (and thus not with
         * xmlSecTransformIdsIsEnabled()) against ctx->enabledTransforms, and
         * xmlSecTransformCtxCreateAndPrepend() bypasses the checks. */
        if(checkXPointerEnabled != 0) {
            ret = xmlSecTransformCtxIsTransformEnabled(ctx, xmlSecTransformXPointerId);
            if(ret < 0) {
                xmlSecInternalError("xmlSecTransformCtxIsTransformEnabled",
                    xmlSecTransformIdGetName(xmlSecTransformXPointerId));
                goto done;
            } else if(ret == 0) {
                xmlSecOtherError2(XMLSEC_ERRORS_R_TRANSFORM_DISABLED,
                    xmlSecTransformIdGetName(xmlSecTransformXPointerId),
                    "uri=%s", xmlSecErrorsSafeString(uri));
                goto done;
            }
        }

        /* we need to create XPointer transform to execute expr */
        transform = xmlSecTransformCtxCreateAndPrepend(ctx, xmlSecTransformXPointerId);
        if(!xmlSecTransformIsValid(transform)) {
            xmlSecInternalError("xmlSecTransformCtxCreateAndPrepend",
                xmlSecTransformIdGetName(xmlSecTransformXPointerId));
            goto done;
        }

        ret = xmlSecTransformXPointerSetExpr(transform, xptr, nodeSetType, hereNode);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformXPointerSetExpr", xmlSecTransformGetName(transform));
            goto done;
        }
    } else {
        /* Visa3D protocol doesn't follow XML/XPointer/XMLDSig specs
         * and allows invalid XPointer expressions (e.g. "#12345") in
         * the URI attribute.
         * Since we couldn't evaluate such expressions through the
         * XPath/XPointer engine, we need to have this hack here
         */
        xmlSecTransformPtr transform;

        /* check with enabled transforms list */
        ret = xmlSecTransformCtxIsTransformEnabled(ctx, xmlSecTransformVisa3DHackId);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformCtxIsTransformEnabled",
                xmlSecTransformIdGetName(xmlSecTransformVisa3DHackId));
            goto done;
        } else if(ret == 0) {
            xmlSecOtherError2(XMLSEC_ERRORS_R_TRANSFORM_DISABLED,
                xmlSecTransformIdGetName(xmlSecTransformVisa3DHackId),
                "uri=%s", xmlSecErrorsSafeString(uri));
            goto done;
        }

        transform = xmlSecTransformCtxCreateAndPrepend(ctx, xmlSecTransformVisa3DHackId);
        if(!xmlSecTransformIsValid(transform)) {
            xmlSecInternalError("xmlSecTransformCtxCreateAndPrepend",
                xmlSecTransformIdGetName(xmlSecTransformVisa3DHackId));
            goto done;
        }

        ret = xmlSecTransformVisa3DHackSetID(transform, xptr);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformVisa3DHackSetID",
                xmlSecTransformGetName(transform));
            goto done;
        }
    }

    /* success */
    res = 0;

done:
    if(buf != NULL) {
        xmlFree(buf);
    }
    return(res);
}

/**
 * @brief Prepares the transform context for processing data.
 * @details Prepares the transform context for processing data of @p inputDataType.
 * @param ctx the pointer to transforms chain processing context.
 * @param inputDataType the expected input type.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformCtxPrepare(xmlSecTransformCtxPtr ctx, xmlSecTransformDataType inputDataType) {
    xmlSecTransformDataType firstType;
    xmlSecTransformPtr transform;
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->result == NULL, -1);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, -1);


    /* Add binary buffer to store result. The transforms auto-inserted
     * (the xmlSecTransformMemBufId result sink and the XML<->binary conversions
     * xmlSecTransformXmlParserId and xmlSecTransformInclC14NId) are engine-internal
     * or defined by the XMLDSig / XMLEnc specifications. They are intentionally
     * not checked with xmlSecTransformCtxIsTransformEnabled() (and thus not with
     * xmlSecTransformIdsIsEnabled()) against ctx->enabledTransforms; they are
     * created through xmlSecTransformCtxCreateAndAppend() /
     * xmlSecTransformCtxCreateAndPrepend(), which bypass the checks. */
    transform = xmlSecTransformCtxCreateAndAppend(ctx, xmlSecTransformMemBufId);
    if(!xmlSecTransformIsValid(transform)) {
        xmlSecInternalError("xmlSecTransformCtxCreateAndAppend(xmlSecTransformMemBufId)", NULL);
        return(-1);
    }
    ctx->result = xmlSecTransformMemBufGetBuffer(transform);
    if(ctx->result == NULL) {
        xmlSecInternalError("xmlSecTransformMemBufGetBuffer(xmlSecTransformMemBufId)",
            xmlSecTransformGetName(transform));
        /* roll back the appended transform so that a retry of this function
         * starts from the same chain state (without the membuf transform) */
        if(transform->prev != NULL) {
            ctx->last = transform->prev;
        } else {
            ctx->first = NULL;
            ctx->last = NULL;
        }
        xmlSecTransformRemove(transform);
        xmlSecTransformDestroy(transform);
        return(-1);
    }

    firstType = xmlSecTransformGetDataType(ctx->first, xmlSecTransformModePush, ctx);
    if(((firstType & xmlSecTransformDataTypeBin) == 0) &&
       ((inputDataType & xmlSecTransformDataTypeBin) != 0)) {

        /* need to add parser transform */
        transform = xmlSecTransformCtxCreateAndPrepend(ctx, xmlSecTransformXmlParserId);
        if(!xmlSecTransformIsValid(transform)) {
            xmlSecInternalError("xmlSecTransformCtxCreateAndPrepend(xmlSecTransformXmlParserId)", NULL);
            return(-1);
        }
    } else if(((firstType & xmlSecTransformDataTypeXml) == 0) &&
       ((inputDataType & xmlSecTransformDataTypeXml) != 0)) {
        xmlSecTransformId c14nId;

        /* need to add c14n or special pre-base64 transform (mirrors
         * xmlSecTransformConnect); the engine-internal transform is
         * created through xmlSecTransformCtxCreateAndPrepend(), which bypasses
         * the xmlSecTransformCtxIsTransformEnabled() / xmlSecTransformIdsIsEnabled()
         * checks (unlike xmlSecTransformCtxNodeRead() for document transforms) */
        if(xmlSecTransformCheckId(ctx->first, xmlSecTransformBase64Id)) {
            c14nId = xmlSecTransformRemoveXmlTagsC14NId;
        } else {
            c14nId = xmlSecTransformInclC14NId;
        }
        transform = xmlSecTransformCtxCreateAndPrepend(ctx, c14nId);
        if(!xmlSecTransformIsValid(transform)) {
            xmlSecInternalError("xmlSecTransformCtxCreateAndPrepend",
                xmlSecTransformIdGetName(c14nId));
            return(-1);
        }
    }
    /*
     * Note that "firstType" may legitimately have neither the Bin nor the Xml bit
     * set: a source transform that is only ever "popped from" (e.g. the InputURI
     * transform prepended by xmlSecTransformCtxUriExecute) has no push methods at
     * all. In that case no conversion transform is required and we simply fall
     * through; if the chain really cannot be connected, xmlSecTransformPump() reports
     * the mismatch.
     */

    /* finally give the application a chance to verify that it is ok to
     * execute this transforms chain */
    if(ctx->preExecCallback != NULL) {
        ret = (ctx->preExecCallback)(ctx);
        if(ret < 0) {
            xmlSecInternalError("ctx->preExecCallback", NULL);
            return(-1);
        }
    }

    ctx->status = xmlSecTransformStatusWorking;
    return(0);
}

/**
 * @brief Processes binary data using transforms chain in @p ctx.
 * @details Processes binary data using transforms chain in the @p ctx.
 * @param ctx the pointer to transforms chain processing context.
 * @param data the input binary data buffer.
 * @param dataSize the input data size.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformCtxBinaryExecute(
    xmlSecTransformCtxPtr ctx,
    const xmlSecByte* data,
    xmlSecSize dataSize
) {
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->result == NULL, -1);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, -1);

    /* we should not have uri stored in ctx */
    xmlSecAssert2(ctx->uri == NULL, -1);

    ret = xmlSecTransformCtxPrepare(ctx, xmlSecTransformDataTypeBin);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxPrepare(TypeBin)", NULL);
        return(-1);
    }

    ret = xmlSecTransformPushBin(ctx->first, data, dataSize, 1, ctx);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecTransformPushBin", NULL,
            "dataSize=" XMLSEC_SIZE_FMT, dataSize);
        return(-1);
    }

    /* make sure the whole data stream was processed through the chain */
    ret = xmlSecTransformCtxCheckFinished(ctx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxCheckFinished", NULL);
        return(-1);
    }

    ctx->status = xmlSecTransformStatusFinished;
    return(0);
}

/**
 * @brief Processes binary data from URI using transforms chain in @p ctx.
 * @details Processes binary data from the URI using the transforms chain in @p ctx.
 * @param ctx the pointer to transforms chain processing context.
 * @param uri the URI.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformCtxUriExecute(xmlSecTransformCtxPtr ctx, const xmlChar* uri) {
    xmlSecTransformPtr uriTransform;
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, -1);
    xmlSecAssert2(uri != NULL, -1);

    /* we should not execute transform for a different uri */
    xmlSecAssert2((ctx->uri == NULL) || (uri == ctx->uri) || xmlStrEqual(uri, ctx->uri), -1);

    /* The xmlSecTransformInputURIId source transform is engine-internal and
     * not checked with xmlSecTransformCtxIsTransformEnabled() (and thus not
     * with xmlSecTransformIdsIsEnabled()) against ctx->enabledTransforms; it
     * is created through xmlSecTransformCtxCreateAndPrepend(), which bypasses
     * the checks. */
    uriTransform = xmlSecTransformCtxCreateAndPrepend(ctx, xmlSecTransformInputURIId);
    if(!xmlSecTransformIsValid(uriTransform)) {
        xmlSecInternalError("xmlSecTransformCtxCreateAndPrepend(xmlSecTransformInputURIId)", NULL);
        return(-1);
    }

    ret = xmlSecTransformInputURIOpen(uriTransform, uri);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecTransformInputURIOpen", xmlSecTransformGetName(uriTransform),
            "uri=%s", xmlSecErrorsSafeString(uri));
        return(-1);
    }

    /* we do not need to do something special for this transform */
    ret = xmlSecTransformCtxPrepare(ctx, xmlSecTransformDataTypeUnknown);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxPrepare(TypeUnknown)", xmlSecTransformGetName(uriTransform));

        /* close the stream to release the file handle / network connection */
        ret = xmlSecTransformInputURIClose(uriTransform);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformInputURIClose", xmlSecTransformGetName(uriTransform));
            /* ignore error */
        }
        return(-1);
    }

    /* Now we have a choice: we either can push from first transform or pop
     * from last. Our C14N transforms prefer push, so push data!
     */
    ret = xmlSecTransformPump(uriTransform, uriTransform->next, ctx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformPump", xmlSecTransformGetName(uriTransform));

        /* close the stream to release the file handle / network connection */
        ret = xmlSecTransformInputURIClose(uriTransform);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformInputURIClose", xmlSecTransformGetName(uriTransform));
            /* ignore error */
        }
        return(-1);
    }

    /* Close to free up file handle */
    ret = xmlSecTransformInputURIClose(uriTransform);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformInputURIClose", xmlSecTransformGetName(uriTransform));
        return(-1);
    }

    /* make sure the whole data stream was processed through the chain */
    ret = xmlSecTransformCtxCheckFinished(ctx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxCheckFinished", xmlSecTransformGetName(uriTransform));
        return(-1);
    }

    /* Done */
    ctx->status = xmlSecTransformStatusFinished;
    return(0);
}

/**
 * @brief Processes nodes using transforms chain in @p ctx.
 * @details Processes @p nodes using the transforms chain in @p ctx.
 * @param ctx the pointer to transforms chain processing context.
 * @param nodes the input node set.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformCtxXmlExecute(xmlSecTransformCtxPtr ctx, xmlSecNodeSetPtr nodes) {
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->result == NULL, -1);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, -1);
    xmlSecAssert2(nodes != NULL, -1);

    xmlSecAssert2((ctx->uri == NULL) || (xmlStrlen(ctx->uri) == 0), -1);

    ret = xmlSecTransformCtxPrepare(ctx, xmlSecTransformDataTypeXml);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxPrepare(TypeXml)", NULL);
        return(-1);
    }

    /* it's better to do push than pop because all XML transforms
     * just don't care and c14n likes push more than pop */
    ret = xmlSecTransformPushXml(ctx->first, nodes, ctx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformPushXml", xmlSecTransformGetName(ctx->first));
        return(-1);
    }

    /* make sure the whole data stream was processed through the chain */
    ret = xmlSecTransformCtxCheckFinished(ctx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxCheckFinished", xmlSecTransformGetName(ctx->first));
        return(-1);
    }

    ctx->status = xmlSecTransformStatusFinished;
    return(0);
}

/**
 * @brief Clears references to @p nodes in the transforms chain in @p ctx.
 * @details Clears input and output node set references pointing to @p nodes in
 * all transforms of the chain in @p ctx.
 * @param ctx the pointer to transforms chain processing context.
 * @param nodes the node set to clear references to.
 */
void
xmlSecTransformCtxClearNodeRefs(xmlSecTransformCtxPtr ctx, xmlSecNodeSetPtr nodes) {
    xmlSecTransformPtr transform;

    xmlSecAssert(ctx != NULL);
    xmlSecAssert(nodes != NULL);

    for(transform = ctx->first; transform != NULL; transform = transform->next) {
        if(transform->inNodes == nodes) {
            transform->inNodes = NULL;
        }
        if(transform->outNodes == nodes) {
            transform->outNodes = NULL;
        }
    }
}

/**
 * @brief Executes transforms chain in @p ctx.
 * @param ctx the pointer to transforms chain processing context.
 * @param doc the pointer to input document.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformCtxExecute(xmlSecTransformCtxPtr ctx, xmlDocPtr doc) {
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->result == NULL, -1);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, -1);
    xmlSecAssert2(doc != NULL, -1);

    if((ctx->uri == NULL) || (xmlSecStrlen(ctx->uri) == 0)) {
        xmlSecNodeSetPtr nodes;

        if((ctx->xptrExpr != NULL) && (xmlSecStrlen(ctx->xptrExpr) > 0)) {
            /* we create the whole-tree node set here; in the general case the
             * xpointer transform prepended to the chain takes care of providing
             * the correct node set (intersecting it with this full-document
             * input is a no-op), while in the "#xpointer(/)" case no xpointer
             * transform is created since the whole tree is selected */
            nodes = xmlSecNodeSetCreate(doc, NULL, xmlSecNodeSetNormal);
            if(nodes == NULL) {
                xmlSecInternalError("xmlSecNodeSetCreate", NULL);
                return(-1);
            }

        } else {
            /* we do not want to have comments for empty URI see
             * https://www.w3.org/TR/xmldsig-core1/#sec-ReferenceProcessingModel
             * URI="" Identifies the node-set (minus any comment nodes) of the XML
             * resource containing the signature.
             * Use a NULL node list (the whole document) with the
             * TreeWithoutComments type, like the XmlParser transform does
             * for external URIs: xmlSecNodeSetContainsNode() drops comment nodes
             * for this type and xmlSecNodeSetCheckNodeOrParent() returns
             * 1 immediately for a NULL node list, so no ancestor walk is needed. */
            nodes = xmlSecNodeSetCreate(doc, NULL, xmlSecNodeSetTreeWithoutComments);
            if(nodes == NULL) {
                xmlSecInternalError("xmlSecNodeSetCreate", NULL);
                return(-1);
            }
        }
        ret = xmlSecTransformCtxXmlExecute(ctx, nodes);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformCtxXmlExecute", NULL);
            xmlSecTransformCtxClearNodeRefs(ctx, nodes);
            xmlSecNodeSetDestroy(nodes);
            return(-1);
        }

        xmlSecTransformCtxClearNodeRefs(ctx, nodes);
        xmlSecNodeSetDestroy(nodes);
    } else {
        ret = xmlSecTransformCtxUriExecute(ctx, ctx->uri);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformCtxUriExecute", NULL);
            return(-1);
        }
    }

    return(0);
}

/**
 * @brief Verifies that the transforms chain in @p ctx processed the whole data stream.
 * @details Verifies the end-of-stream invariant of every transform in the chain
 * in @p ctx (see xmlSecTransformCheckFinished()): all input data is processed,
 * all output data is pushed to the next transform and every transform that tracks
 * its status reports a final state. Without this check a transform klass that does
 * not drain its input or does not flush its output on the last data chunk would
 * silently truncate the digested, signed, encrypted or decrypted data, exactly like
 * the empty (0-length) input rejected by xmlSecTransformExecute.
 * This is an internal function called by the transforms chain execution functions
 * (#xmlSecTransformCtxBinaryExecute(), #xmlSecTransformCtxXmlExecute() and
 * #xmlSecTransformCtxUriExecute()) before the chain is declared successful.
 * @param ctx the pointer to transforms chain processing context.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
static int
xmlSecTransformCtxCheckFinished(xmlSecTransformCtxPtr ctx) {
    xmlSecTransformPtr transform;

    xmlSecAssert2(ctx != NULL, -1);

    for(transform = ctx->first; transform != NULL; transform = transform->next) {
        if(xmlSecTransformCheckFinished(transform) != 1) {
            xmlSecInternalError("xmlSecTransformCheckFinished", xmlSecTransformGetName(transform));
            return(-1);
        }
    }
    return(0);
}

/* Prints the enabled transforms in @p set (in hash-table slot order,
 * which is not insertion order). The caller prints the prefix and the
 * trailing newline. */
static void
xmlSecTransformCtxDebugDumpEnabledTransforms(xmlSecPtrHashSetPtr set, FILE* output) {
    xmlSecSize ii;
    int first = 1;

    xmlSecAssert(set != NULL);
    xmlSecAssert(output != NULL);

    for(ii = 0; ii < set->size; ++ii) {
        if(set->data[ii] == NULL) {
            continue;
        }
        if(!first) {
            fputs(",", output);
        }
        fprintf(output, "\"%s\"", (const char*)xmlSecTransformIdGetName((xmlSecTransformId)set->data[ii]));
        first = 0;
    }
    fputc('\n', output);
}

static void
xmlSecTransformCtxDebugXmlDumpEnabledTransforms(xmlSecPtrHashSetPtr set, FILE* output) {
    xmlSecSize ii;

    xmlSecAssert(set != NULL);
    xmlSecAssert(output != NULL);

    for(ii = 0; ii < set->size; ++ii) {
        if(set->data[ii] == NULL) {
            continue;
        }
        fprintf(output, "<TransformId name=\"");
        xmlSecPrintXmlString(output, xmlSecTransformIdGetName((xmlSecTransformId)set->data[ii]));
        fprintf(output, "\"/>\n");
    }
}

/**
 * @brief Prints transforms context debug information to @p output.
 * @details Prints transforms context debug information to @p output.
 * @param ctx the pointer to transforms chain processing context.
 * @param output the pointer to output FILE.
 */
void
xmlSecTransformCtxDebugDump(xmlSecTransformCtxPtr ctx, FILE* output) {
    xmlSecTransformPtr transform;

    xmlSecAssert(ctx != NULL);
    xmlSecAssert(output != NULL);

    fprintf(output, "== TRANSFORMS CTX (status=" XMLSEC_ENUM_FMT ")\n",
        XMLSEC_ENUM_CAST(ctx->status));

    fprintf(output, "== flags: 0x%08x\n", ctx->flags);
    fprintf(output, "== maxDepth: %u\n", ctx->maxDepth);
    fprintf(output, "== maxTransforms: " XMLSEC_SIZE_FMT "\n", ctx->maxTransforms);
    fprintf(output, "== uriReadBytesLimit: " XMLSEC_SIZE_FMT "\n", ctx->uriReadBytesLimit);
    fprintf(output, "== xpathOpsLimit: " XMLSEC_SIZE_FMT "\n", ctx->xpathOpsLimit);
    fprintf(output, "== enabled uris: 0x%08x\n", (unsigned int)ctx->enabledUris);
    if(xmlSecPtrHashSetIsEmpty(ctx->enabledTransforms) == 0) {
        fprintf(output, "== enabled transforms: ");
        xmlSecTransformCtxDebugDumpEnabledTransforms(ctx->enabledTransforms, output);
    }

    fprintf(output, "=== uri: %s\n",
            (ctx->uri != NULL) ? ctx->uri : BAD_CAST "NULL");
    fprintf(output, "=== uri xpointer expr: %s\n",
            (ctx->xptrExpr != NULL) ? ctx->xptrExpr : BAD_CAST "NULL");
    for(transform = ctx->first; transform != NULL; transform = transform->next) {
        xmlSecTransformDebugDump(transform, output);
    }
}

/**
 * @brief Prints transforms context debug information to @p output in XML format.
 * @details Prints transforms context debug information to @p output in XML format.
 * @param ctx the pointer to transforms chain processing context.
 * @param output the pointer to output FILE.
 */
void
xmlSecTransformCtxDebugXmlDump(xmlSecTransformCtxPtr ctx, FILE* output) {
    xmlSecTransformPtr transform;

    xmlSecAssert(ctx != NULL);
    xmlSecAssert(output != NULL);

    fprintf(output, "<TransformCtx status=\"" XMLSEC_ENUM_FMT "\">\n",
        XMLSEC_ENUM_CAST(ctx->status));

    fprintf(output, "<Flags>%08x</Flags>\n", ctx->flags);
    fprintf(output, "<MaxDepth>%u</MaxDepth>\n", ctx->maxDepth);
    fprintf(output, "<MaxTransforms>" XMLSEC_SIZE_FMT "</MaxTransforms>\n", ctx->maxTransforms);
    fprintf(output, "<UriReadBytesLimit>" XMLSEC_SIZE_FMT "</UriReadBytesLimit>\n", ctx->uriReadBytesLimit);
    fprintf(output, "<XPathOpsLimit>" XMLSEC_SIZE_FMT "</XPathOpsLimit>\n", ctx->xpathOpsLimit);
    fprintf(output, "<EnabledUris>0x%08x</EnabledUris>\n", (unsigned int)ctx->enabledUris);
    if(xmlSecPtrHashSetIsEmpty(ctx->enabledTransforms) == 0) {
        fprintf(output, "<EnabledTransforms>\n");
        xmlSecTransformCtxDebugXmlDumpEnabledTransforms(ctx->enabledTransforms, output);
        fprintf(output, "</EnabledTransforms>\n");
    }


    fprintf(output, "<Uri>");
    xmlSecPrintXmlString(output, ctx->uri);
    fprintf(output, "</Uri>\n");

    fprintf(output, "<UriXPointer>");
    xmlSecPrintXmlString(output, ctx->xptrExpr);
    fprintf(output, "</UriXPointer>\n");

    for(transform = ctx->first; transform != NULL; transform = transform->next) {
        xmlSecTransformDebugXmlDump(transform, output);
    }
    fprintf(output, "</TransformCtx>\n");
}
