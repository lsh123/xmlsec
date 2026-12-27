/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_xmldsig
 * @brief XML Digital Signature functions.
 * [XML Digital Signature](http://www.w3.org/TR/xmldsig-core/) implementation.
 */
#include "globals.h"

#ifndef XMLSEC_NO_XMLDSIG

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <libxml/tree.h>
#include <libxml/parser.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/buffer.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/keys.h>
#include <xmlsec/private/keys.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/private/keymngr.h>
#include <xmlsec/private/transforms.h>
#include <xmlsec/private/transforms_ctx.h>
#include <xmlsec/private/keyinfo.h>
#include <xmlsec/membuf.h>
#include <xmlsec/xmldsig.h>
#include <xmlsec/private/xmldsig.h>
#include <xmlsec/errors.h>
#include <xmlsec/private.h>
#include <xmlsec/private/hashset.h>

#include "cast_helpers.h"
#include "transform_helpers.h"

/******************************************************************************
 *
 * xmlSecDSigCtx
 *
 *****************************************************************************/
static int      xmlSecDSigCtxProcessSignatureNode       (xmlSecDSigCtxPtr dsigCtx,
                                                         xmlNodePtr node);
static int      xmlSecDSigCtxProcessSignedInfoNode      (xmlSecDSigCtxPtr dsigCtx,
                                                         xmlNodePtr node,
                                                         xmlNodePtr * firstReferenceNode);
static int      xmlSecDSigCtxProcessKeyInfoNode         (xmlSecDSigCtxPtr dsigCtx,
                                                         xmlNodePtr node);
static int      xmlSecDSigCtxProcessObjectNode          (xmlSecDSigCtxPtr dsigCtx,
                                                         xmlNodePtr node);
static int      xmlSecDSigCtxProcessManifestNode        (xmlSecDSigCtxPtr dsigCtx,
                                                         xmlNodePtr node);

static int      xmlSecDSigCtxProcessReferences          (xmlSecDSigCtxPtr dsigCtx,
                                                         xmlNodePtr firstReferenceNode);

static int      xmlSecDSigCtxCheckMaxReferences         (xmlSecDSigCtxPtr dsigCtx);


static void     xmlSecDSigCtxMarkAsSucceeded            (xmlSecDSigCtxPtr dsigCtx);
static void     xmlSecDSigCtxMarkAsFailed               (xmlSecDSigCtxPtr dsigCtx,
                                                         xmlSecDSigFailureReason failureReason);

/* The ID attribute in XMLDSig is 'Id' */
static const xmlChar*           xmlSecDSigIds[] = { xmlSecAttrId, NULL };

/**
 * @brief Creates a dsig:Signature processing context.
 * @details Creates &lt;dsig:Signature/&gt; element processing context.
 * The caller is responsible for destroying returned object by calling
 * #xmlSecDSigCtxDestroy function.
 *
 * @param keysMngr the pointer to keys manager.
 * @return pointer to newly allocated context object or NULL if an error
 * occurs.
 */
xmlSecDSigCtxPtr
xmlSecDSigCtxCreate(xmlSecKeysMngrPtr keysMngr) {
    xmlSecDSigCtxPtr dsigCtx;
    int ret;

    dsigCtx = (xmlSecDSigCtxPtr) xmlMalloc(sizeof(xmlSecDSigCtx));
    if(dsigCtx == NULL) {
        xmlSecMallocError(sizeof(xmlSecDSigCtx), NULL);
        return(NULL);
    }

    ret = xmlSecDSigCtxInitialize(dsigCtx, keysMngr);
    if(ret < 0) {
        xmlSecInternalError("xmlSecDSigCtxInitialize", NULL);
        xmlSecDSigCtxDestroy(dsigCtx);
        return(NULL);
    }
    return(dsigCtx);
}

/**
 * @brief Destroys a dsig:Signature processing context.
 * @details Destroy context object created with #xmlSecDSigCtxCreate function.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 */
void
xmlSecDSigCtxDestroy(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert(dsigCtx != NULL);

    xmlSecDSigCtxFinalize(dsigCtx);
    xmlFree(dsigCtx);
}

/**
 * @brief Initializes a dsig:Signature processing context.
 * @details Initializes &lt;dsig:Signature/&gt; element processing context.
 * The caller is responsible for cleaning up returned object by calling
 * #xmlSecDSigCtxFinalize function.
 *
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param keysMngr the pointer to keys manager.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecDSigCtxInitialize(xmlSecDSigCtxPtr dsigCtx, xmlSecKeysMngrPtr keysMngr) {
    int ret;

    xmlSecAssert2(dsigCtx != NULL, -1);

    /* On failure we return without unwinding: #xmlSecDSigCtxCreate() funnels a
     * failed initialization through #xmlSecDSigCtxDestroy() ->
     * #xmlSecDSigCtxFinalize(), and every finalizer used here (including
     * #xmlSecPtrListFinalize() and #xmlSecKeyInfoCtxFinalize()) tolerates
     * objects that were never initialized because of the memset() below.
     * Keep this invariant in mind when adding sub-objects or failure paths. */
    memset(dsigCtx, 0, sizeof(xmlSecDSigCtx));

    /* initialize key info */
    ret = xmlSecKeyInfoCtxInitialize(&(dsigCtx->keyInfoReadCtx), keysMngr);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoCtxInitialize", NULL);
        return(-1);
    }
    dsigCtx->keyInfoReadCtx.mode = xmlSecKeyInfoModeRead;

    ret = xmlSecKeyInfoCtxInitialize(&(dsigCtx->keyInfoWriteCtx), keysMngr);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoCtxInitialize", NULL);
        return(-1);
    }
    dsigCtx->keyInfoWriteCtx.mode = xmlSecKeyInfoModeWrite;
    /* it's not wise to write a private key :) */
    dsigCtx->keyInfoWriteCtx.keyReq.keyType = xmlSecKeyDataTypePublic;

    /* initialize the signature transform context */
    ret = xmlSecTransformCtxInitialize(&(dsigCtx->transformCtx));
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxInitialize", NULL);
        return(-1);
    }

    /* references lists from SignedInfo and Manifest elements */
    ret = xmlSecPtrListInitialize(&(dsigCtx->signedInfoReferences),
                                  xmlSecDSigReferenceCtxListId);
    if(ret != 0) {
        xmlSecInternalError("xmlSecPtrListInitialize", NULL);
        return(-1);
    }
    ret = xmlSecPtrListInitialize(&(dsigCtx->manifestReferences),
                                  xmlSecDSigReferenceCtxListId);
    if(ret != 0) {
        xmlSecInternalError("xmlSecPtrListInitialize", NULL);
        return(-1);
    }

    dsigCtx->enabledReferenceUris = xmlSecTransformUriTypeEmpty | xmlSecTransformUriTypeSameDocument;
    dsigCtx->maxReferences = XMLSEC_DSIG_CTX_DEFAULT_MAX_REFERENCES;
    return(0);
}

/**
 * @brief Cleans up a dsig:Signature processing context.
 * @details Cleans up @p dsigCtx object initialized with #xmlSecDSigCtxInitialize function.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 */
void
xmlSecDSigCtxFinalize(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert(dsigCtx != NULL);

    xmlSecTransformCtxFinalize(&(dsigCtx->transformCtx));
    xmlSecKeyInfoCtxFinalize(&(dsigCtx->keyInfoReadCtx));
    xmlSecKeyInfoCtxFinalize(&(dsigCtx->keyInfoWriteCtx));
    xmlSecPtrListFinalize(&(dsigCtx->signedInfoReferences));
    xmlSecPtrListFinalize(&(dsigCtx->manifestReferences));

    if(dsigCtx->enabledReferenceTransforms != NULL) {
        xmlSecPtrHashSetDestroy(dsigCtx->enabledReferenceTransforms);
    }
    if(dsigCtx->signKey != NULL) {
        xmlSecKeyDestroy(dsigCtx->signKey);
    }
    if(dsigCtx->id != NULL) {
        xmlFree(dsigCtx->id);
    }
    memset(dsigCtx, 0, sizeof(xmlSecDSigCtx));
}

/**
 * @brief Gets the user data pointer of a dsig:Signature processing context.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the user data pointer set with #xmlSecDSigCtxSetUserData, or NULL.
 */
void*
xmlSecDSigCtxGetUserData(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, NULL);

    return(dsigCtx->userData);
}

/**
 * @brief Sets the user data pointer of a dsig:Signature processing context.
 * @details The library does not modify the pointed-to data and does not take
 * ownership of the pointer.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param userData the pointer to user data.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecDSigCtxSetUserData(xmlSecDSigCtxPtr dsigCtx, void* userData) {
    xmlSecAssert2(dsigCtx != NULL, -1);

    dsigCtx->userData = userData;
    return(0);
}

/**
 * @brief Gets the XML Digital Signature processing flags of a context.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the flags set with #xmlSecDSigCtxSetFlags.
 */
unsigned int
xmlSecDSigCtxGetFlags(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, 0);

    return(dsigCtx->flags);
}

/**
 * @brief Sets the XML Digital Signature processing flags of a context.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param flags the XML Digital Signature processing flags.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecDSigCtxSetFlags(xmlSecDSigCtxPtr dsigCtx, unsigned int flags) {
    xmlSecAssert2(dsigCtx != NULL, -1);

    dsigCtx->flags = flags;
    return(0);
}

/**
 * @brief Gets the reading key info context of a dsig:Signature processing context.
 * @details The returned context is embedded in @p dsigCtx and owned by it: do
 * not destroy or finalize it. Its address is stable until @p dsigCtx is
 * finalized or destroyed, and its subfields can be modified directly (see
 * #xmlSecDSigCtxSetKeyInfoReadCtx() for copying user preferences from another
 * context instead).
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the pointer to the reading key info context, or NULL if an error occurs.
 */
xmlSecKeyInfoCtxPtr
xmlSecDSigCtxGetKeyInfoReadCtx(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, NULL);

    return(&(dsigCtx->keyInfoReadCtx));
}

/**
 * @brief Copies user preferences from another key info context into the reading
 * key info context of a dsig:Signature processing context.
 * @details The user preferences are copied with
 * #xmlSecKeyInfoCtxCopyUserPref(): ownership of @p keyInfoCtx is not
 * transferred, the embedded reading key info context keeps its address, and
 * its mode, operation and key requirements are preserved.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param keyInfoCtx the source key info context.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecDSigCtxSetKeyInfoReadCtx(xmlSecDSigCtxPtr dsigCtx, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(dsigCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    return(xmlSecKeyInfoCtxCopyUserPref(&(dsigCtx->keyInfoReadCtx), keyInfoCtx));
}

/**
 * @brief Gets the writing key info context of a dsig:Signature processing context.
 * @details The returned context is embedded in @p dsigCtx and owned by it: do
 * not destroy or finalize it. Its address is stable until @p dsigCtx is
 * finalized or destroyed, and its subfields can be modified directly (see
 * #xmlSecDSigCtxSetKeyInfoWriteCtx() for copying user preferences from another
 * context instead).
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the pointer to the writing key info context, or NULL if an error occurs.
 */
xmlSecKeyInfoCtxPtr
xmlSecDSigCtxGetKeyInfoWriteCtx(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, NULL);

    return(&(dsigCtx->keyInfoWriteCtx));
}

/**
 * @brief Copies user preferences from another key info context into the writing
 * key info context of a dsig:Signature processing context.
 * @details The user preferences are copied with
 * #xmlSecKeyInfoCtxCopyUserPref(): ownership of @p keyInfoCtx is not
 * transferred, the embedded writing key info context keeps its address, and
 * its mode, operation and key requirements are preserved.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param keyInfoCtx the source key info context.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecDSigCtxSetKeyInfoWriteCtx(xmlSecDSigCtxPtr dsigCtx, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(dsigCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    return(xmlSecKeyInfoCtxCopyUserPref(&(dsigCtx->keyInfoWriteCtx), keyInfoCtx));
}

/**
 * @brief Gets the &lt;dsig:SignedInfo/&gt; processing context of a dsig:Signature
 * processing context.
 * @details The returned context is embedded in @p dsigCtx and owned by it: do
 * not destroy or finalize it. Its address is stable until @p dsigCtx is
 * finalized or destroyed, and its subfields can be modified directly (see
 * #xmlSecDSigCtxSetTransformCtx() for copying user settings from another
 * context instead).
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the pointer to the transform context, or NULL if an error occurs.
 */
xmlSecTransformCtxPtr
xmlSecDSigCtxGetTransformCtx(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, NULL);

    return(&(dsigCtx->transformCtx));
}

/**
 * @brief Copies user settings from another transform context into the
 * &lt;dsig:SignedInfo/&gt; processing context of a dsig:Signature processing context.
 * @details The user settings are copied with
 * #xmlSecTransformCtxCopyUserPref(): ownership of @p transformCtx is not
 * transferred, the embedded transform context keeps its address, and its
 * transform chain and result are not copied.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param transformCtx the source transform context.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecDSigCtxSetTransformCtx(xmlSecDSigCtxPtr dsigCtx, xmlSecTransformCtxPtr transformCtx) {
    xmlSecAssert2(dsigCtx != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    return(xmlSecTransformCtxCopyUserPref(&(dsigCtx->transformCtx), transformCtx));
}

/**
 * @brief Gets the URI types allowed for &lt;dsig:Reference/&gt; nodes.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the enabled reference URI types set with
 * #xmlSecDSigCtxSetEnabledReferenceUris.
 */
xmlSecTransformUriType
xmlSecDSigCtxGetEnabledReferenceUris(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, xmlSecTransformUriTypeNone);

    return(dsigCtx->enabledReferenceUris);
}

/**
 * @brief Sets the URI types allowed for &lt;dsig:Reference/&gt; nodes.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param enabledReferenceUris the allowed reference URI types.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecDSigCtxSetEnabledReferenceUris(xmlSecDSigCtxPtr dsigCtx,
                                     xmlSecTransformUriType enabledReferenceUris) {
    xmlSecAssert2(dsigCtx != NULL, -1);

    dsigCtx->enabledReferenceUris = enabledReferenceUris;
    return(0);
}

/**
 * @brief Gets the &lt;dsig:Reference/&gt; pre-execute callback of a context.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the callback set with #xmlSecDSigCtxSetReferencePreExecuteCallback,
 * or NULL if none is set.
 */
xmlSecTransformCtxPreExecuteCallback
xmlSecDSigCtxGetReferencePreExecuteCallback(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, NULL);

    return(dsigCtx->referencePreExecuteCallback);
}

/**
 * @brief Sets the &lt;dsig:Reference/&gt; pre-execute callback of a context.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param referencePreExecuteCallback the callback, or NULL to clear it.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecDSigCtxSetReferencePreExecuteCallback(xmlSecDSigCtxPtr dsigCtx,
                                            xmlSecTransformCtxPreExecuteCallback referencePreExecuteCallback) {
    xmlSecAssert2(dsigCtx != NULL, -1);

    dsigCtx->referencePreExecuteCallback = referencePreExecuteCallback;
    return(0);
}

/**
 * @brief Gets the default signing method klass of a context.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the default signing method klass set with
 * #xmlSecDSigCtxSetDefSignMethodId.
 */
xmlSecTransformId
xmlSecDSigCtxGetDefSignMethodId(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, xmlSecTransformIdUnknown);

    return(dsigCtx->defSignMethodId);
}

/**
 * @brief Sets the default signing method klass of a context.
 * @details The default is used when the &lt;dsig:Signature/&gt; node does not
 * specify a &lt;dsig:SignatureMethod/&gt; element.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param defSignMethodId the default signing method klass.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecDSigCtxSetDefSignMethodId(xmlSecDSigCtxPtr dsigCtx, xmlSecTransformId defSignMethodId) {
    xmlSecAssert2(dsigCtx != NULL, -1);

    dsigCtx->defSignMethodId = defSignMethodId;
    return(0);
}

/**
 * @brief Gets the default c14n method klass of a context.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the default c14n method klass set with
 * #xmlSecDSigCtxSetDefC14NMethodId.
 */
xmlSecTransformId
xmlSecDSigCtxGetDefC14NMethodId(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, xmlSecTransformIdUnknown);

    return(dsigCtx->defC14NMethodId);
}

/**
 * @brief Sets the default c14n method klass of a context.
 * @details The default is used when the &lt;dsig:Signature/&gt; node does not
 * specify a &lt;dsig:CanonicalizationMethod/&gt; element.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param defC14NMethodId the default c14n method klass.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecDSigCtxSetDefC14NMethodId(xmlSecDSigCtxPtr dsigCtx, xmlSecTransformId defC14NMethodId) {
    xmlSecAssert2(dsigCtx != NULL, -1);

    dsigCtx->defC14NMethodId = defC14NMethodId;
    return(0);
}

/**
 * @brief Gets the default digest method klass of a context.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the default digest method klass set with
 * #xmlSecDSigCtxSetDefDigestMethodId.
 */
xmlSecTransformId
xmlSecDSigCtxGetDefDigestMethodId(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, xmlSecTransformIdUnknown);

    return(dsigCtx->defDigestMethodId);
}

/**
 * @brief Sets the default digest method klass of a context.
 * @details The default is used when a &lt;dsig:Reference/&gt; node does not
 * specify a &lt;dsig:DigestMethod/&gt; element.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param defDigestMethodId the default digest method klass.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecDSigCtxSetDefDigestMethodId(xmlSecDSigCtxPtr dsigCtx, xmlSecTransformId defDigestMethodId) {
    xmlSecAssert2(dsigCtx != NULL, -1);

    dsigCtx->defDigestMethodId = defDigestMethodId;
    return(0);
}

/**
 * @brief Gets the signature key of a dsig:Signature processing context.
 * @details The returned key is owned by @p dsigCtx; do not destroy it. It is
 * set with #xmlSecDSigCtxSetSignKey or obtained from the keys manager during
 * #xmlSecDSigCtxSign or #xmlSecDSigCtxVerify.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the signature key, or NULL if no key is set.
 */
xmlSecKeyPtr
xmlSecDSigCtxGetSignKey(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, NULL);

    return(dsigCtx->signKey);
}

/**
 * @brief Sets the signature key of a dsig:Signature processing context.
 * @details The context takes ownership of @p signKey and destroys it when the
 * context is finalized or destroyed (see #xmlSecDSigCtxFinalize and
 * #xmlSecDSigCtxDestroy); a previously set key is destroyed. Set @p signKey
 * to NULL to clear the key.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param signKey the signature key.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecDSigCtxSetSignKey(xmlSecDSigCtxPtr dsigCtx, xmlSecKeyPtr signKey) {
    xmlSecAssert2(dsigCtx != NULL, -1);

    if(dsigCtx->signKey != signKey) {
        if(dsigCtx->signKey != NULL) {
            xmlSecKeyDestroy(dsigCtx->signKey);
        }
        dsigCtx->signKey = signKey;
    }
    return(0);
}

/**
 * @brief Gets the operation (sign or verify) of a dsig:Signature processing context.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the operation set by #xmlSecDSigCtxSign or #xmlSecDSigCtxVerify,
 * or #xmlSecTransformOperationNone before either is called.
 */
xmlSecTransformOperation
xmlSecDSigCtxGetOperation(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, xmlSecTransformOperationNone);

    return(dsigCtx->operation);
}

/**
 * @brief Gets the signature result buffer of a dsig:Signature processing context.
 * @details The returned buffer is owned by @p dsigCtx and is only populated
 * by signing (not by verification); do not destroy it. It becomes invalid
 * when the context is finalized or destroyed.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the pointer to the signature result buffer, or NULL if there is none.
 */
xmlSecBufferPtr
xmlSecDSigCtxGetResult(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, NULL);

    return(dsigCtx->result);
}

/**
 * @brief Gets the &lt;dsig:Signature/&gt; processing status of a context.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the processing status.
 */
xmlSecDSigStatus
xmlSecDSigCtxGetStatus(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, xmlSecDSigStatusUnknown);

    return(dsigCtx->status);
}

/**
 * @brief Gets the detailed failure reason of a dsig:Signature processing context.
 * @details Check the status with #xmlSecDSigCtxGetStatus first.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the failure reason.
 */
xmlSecDSigFailureReason
xmlSecDSigCtxGetFailureReason(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, xmlSecDSigFailureReasonUnknown);

    return(dsigCtx->failureReason);
}

/**
 * @brief Gets the signature transform of a dsig:Signature processing context.
 * @details The returned transform is owned by the transform context of @p
 * dsigCtx; do not destroy it. It is populated by #xmlSecDSigCtxSign or
 * #xmlSecDSigCtxVerify.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the pointer to the signature transform, or NULL if none is set.
 */
xmlSecTransformPtr
xmlSecDSigCtxGetSignMethod(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, NULL);

    return(dsigCtx->signMethod);
}

/**
 * @brief Gets the c14n transform of a dsig:Signature processing context.
 * @details The returned transform is owned by the transform context of @p
 * dsigCtx; do not destroy it. It is populated by #xmlSecDSigCtxSign or
 * #xmlSecDSigCtxVerify.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the pointer to the c14n transform, or NULL if none is set.
 */
xmlSecTransformPtr
xmlSecDSigCtxGetC14NMethod(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, NULL);

    return(dsigCtx->c14nMethod);
}

/**
 * @brief Gets the &lt;dsig:SignatureValue/&gt; node of a dsig:Signature processing context.
 * @details The returned node belongs to the document being signed or
 * verified; do not free it. It is populated by #xmlSecDSigCtxSign or
 * #xmlSecDSigCtxVerify.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the pointer to the &lt;dsig:SignatureValue/&gt; node, or NULL if none is set.
 */
xmlNodePtr
xmlSecDSigCtxGetSignValueNode(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, NULL);

    return(dsigCtx->signValueNode);
}

/**
 * @brief Gets the Id attribute of the &lt;dsig:Signature/&gt; node of a context.
 * @details The returned string is owned by @p dsigCtx and becomes invalid
 * when the context is finalized or destroyed.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the Id attribute value, or NULL if there is none.
 */
const xmlChar*
xmlSecDSigCtxGetId(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, NULL);

    return(dsigCtx->id);
}

/**
 * @brief Gets the max total number of &lt;dsig:Reference/&gt; elements per signature.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the limit set with #xmlSecDSigCtxSetMaxReferences; 0 disables the limit.
 */
xmlSecSize
xmlSecDSigCtxGetMaxReferences(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, 0);

    return(dsigCtx->maxReferences);
}

/**
 * @brief Sets the max total number of &lt;dsig:Reference/&gt; elements per signature.
 * @details The limit covers both &lt;dsig:SignedInfo/&gt; and &lt;dsig:Manifest/&gt;
 * references. Processing is aborted when the limit is reached. Set
 * @p maxReferences to 0 to disable the limit.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param maxReferences the max total number of references.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecDSigCtxSetMaxReferences(xmlSecDSigCtxPtr dsigCtx, xmlSecSize maxReferences) {
    xmlSecAssert2(dsigCtx != NULL, -1);

    dsigCtx->maxReferences = maxReferences;
    return(0);
}

/**
 * @brief Gets the current total number of &lt;dsig:Reference/&gt; elements processed
 * for a signature.
 * @details The counter is incremented during #xmlSecDSigCtxSign or
 * #xmlSecDSigCtxVerify and is used to enforce the limit set with
 * #xmlSecDSigCtxSetMaxReferences; the initial value is 0.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the current total number of processed references.
 */
xmlSecSize
xmlSecDSigCtxGetCurReferences(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, 0);

    return(dsigCtx->curReferences);
}

/**
 * @brief Gets the number of &lt;dsig:Reference/&gt; processing contexts in the SignedInfo references list.
 * @details Read-only: the list is populated during #xmlSecDSigCtxSign or #xmlSecDSigCtxVerify.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the number of &lt;dsig:Reference/&gt; processing contexts in the
 * dsigCtx-&gt;signedInfoReferences list.
 */
xmlSecSize
xmlSecDSigCtxSignedInfoReferencesGetSize(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, 0);

    return(xmlSecPtrListGetSize(&(dsigCtx->signedInfoReferences)));
}

/**
 * @brief Gets a &lt;dsig:Reference/&gt; processing context from the SignedInfo references list by position.
 * @details The returned context is owned by the dsigCtx; do not destroy it.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param pos the 0-based position of the &lt;dsig:Reference/&gt; processing
 * context in the dsigCtx-&gt;signedInfoReferences list.
 * @return the pointer to the &lt;dsig:Reference/&gt; processing context at @p pos
 * or NULL if @p pos is out of range.
 */
xmlSecDSigReferenceCtxPtr
xmlSecDSigCtxSignedInfoReferencesGetAt(xmlSecDSigCtxPtr dsigCtx, xmlSecSize pos) {
    xmlSecAssert2(dsigCtx != NULL, NULL);

    return((xmlSecDSigReferenceCtxPtr)xmlSecPtrListGetItem(&(dsigCtx->signedInfoReferences), pos));
}

/**
 * @brief Gets the number of &lt;dsig:Reference/&gt; processing contexts in the Manifest references list.
 * @details Read-only: the list is populated during #xmlSecDSigCtxSign or #xmlSecDSigCtxVerify.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the number of &lt;dsig:Reference/&gt; processing contexts in the
 * dsigCtx-&gt;manifestReferences list.
 */
xmlSecSize
xmlSecDSigCtxManifestReferencesGetSize(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, 0);

    return(xmlSecPtrListGetSize(&(dsigCtx->manifestReferences)));
}

/**
 * @brief Gets a &lt;dsig:Reference/&gt; processing context from the Manifest references list by position.
 * @details The returned context is owned by the dsigCtx; do not destroy it.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param pos the 0-based position of the &lt;dsig:Reference/&gt; processing
 * context in the dsigCtx-&gt;manifestReferences list.
 * @return the pointer to the &lt;dsig:Reference/&gt; processing context at @p pos
 * or NULL if @p pos is out of range.
 */
xmlSecDSigReferenceCtxPtr
xmlSecDSigCtxManifestReferencesGetAt(xmlSecDSigCtxPtr dsigCtx, xmlSecSize pos) {
    xmlSecAssert2(dsigCtx != NULL, NULL);

    return((xmlSecDSigReferenceCtxPtr)xmlSecPtrListGetItem(&(dsigCtx->manifestReferences), pos));
}

/**
 * @brief Adds a transform to the enabled reference transforms of a Signature context.
 * @details Adds @p transformId to the per-reference enabled transforms set of
 * @p dsigCtx (see #xmlSecDSigCtxEnabledReferenceTransformsContains() for the
 * membership check). Adding the same transform twice is a no-op.
 * Must be called before #xmlSecDSigCtxSign or #xmlSecDSigCtxVerify.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param transformId the transform klass.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecDSigCtxEnabledReferenceTransformsAdd(xmlSecDSigCtxPtr dsigCtx, xmlSecTransformId transformId) {
    int ret;

    xmlSecAssert2(dsigCtx != NULL, -1);
    xmlSecAssert2(dsigCtx->status == xmlSecDSigStatusUnknown, -1);
    xmlSecAssert2(transformId != xmlSecTransformIdUnknown, -1);

    if(dsigCtx->enabledReferenceTransforms == NULL) {
        dsigCtx->enabledReferenceTransforms = xmlSecPtrHashSetCreate();
        if(dsigCtx->enabledReferenceTransforms == NULL) {
            xmlSecInternalError("xmlSecPtrHashSetCreate", NULL);
            return(-1);
        }
    }

    ret = xmlSecPtrHashSetAdd(dsigCtx->enabledReferenceTransforms, (void*)transformId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrHashSetAdd", NULL);
        return(-1);
    }
    return(0);
}

/**
 * @brief Adds a transform to the enabled signature transforms of a Signature context.
 * @details Adds @p transformId to the signature-level enabled transforms set of
 * @p dsigCtx (the local #xmlSecTransformCtx.enabledTransforms set of its
 * #xmlSecDSigCtx.transformCtx). Adding the same transform twice is a no-op.
 * These transforms also apply to &lt;dsig:Reference/&gt; processing unless a
 * per-reference enabled transforms set is configured (see
 * #xmlSecDSigCtxEnabledReferenceTransformsAdd()).
 * Must be called before #xmlSecDSigCtxSign or #xmlSecDSigCtxVerify.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param transformId the transform klass.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecDSigCtxEnabledSignatureTransformsAdd(xmlSecDSigCtxPtr dsigCtx, xmlSecTransformId transformId) {
    xmlSecAssert2(dsigCtx != NULL, -1);
    xmlSecAssert2(dsigCtx->status == xmlSecDSigStatusUnknown, -1);
    xmlSecAssert2(transformId != xmlSecTransformIdUnknown, -1);

    return(xmlSecTransformCtxEnabledTransformsAdd(&(dsigCtx->transformCtx), transformId));
}

/**
 * @brief Checks whether a transform is in the enabled signature transforms set.
 * @details Returns 1 only if @p transformId was explicitly added to the
 * signature-level enabled transforms set of @p dsigCtx (see
 * #xmlSecDSigCtxEnabledSignatureTransformsAdd()), 0 otherwise (including
 * when no signature-level transforms were enabled). This function only
 * operates on the local signature-level set of @p dsigCtx (the
 * #xmlSecTransformCtx.enabledTransforms set of its #xmlSecDSigCtx.transformCtx):
 * it does not check the per-reference enabled transforms set (see
 * #xmlSecDSigCtxEnabledReferenceTransformsContains()) and does not apply
 * the default rule that an empty set enables all transforms during
 * processing.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param transformId the transform klass to check.
 * @return 1 if the transform is present, 0 if it is not present, or a
 * negative value if an error occurs.
 */
int
xmlSecDSigCtxEnabledSignatureTransformsContains(xmlSecDSigCtxPtr dsigCtx, xmlSecTransformId transformId) {
    xmlSecAssert2(dsigCtx != NULL, -1);
    xmlSecAssert2(transformId != xmlSecTransformIdUnknown, -1);

    return(xmlSecTransformCtxEnabledTransformsContains(&(dsigCtx->transformCtx), transformId));
}

/**
 * @brief Clears the enabled signature transforms set.
 * @details Removes all explicitly enabled signature-level transforms from
 * @p dsigCtx (see #xmlSecDSigCtxEnabledSignatureTransformsAdd()); afterwards
 * #xmlSecDSigCtxEnabledSignatureTransformsContains() returns 0 and
 * #xmlSecDSigCtxEnabledSignatureTransformsGetAll() returns an empty array
 * for @p dsigCtx. Only the local signature-level set is cleared: the
 * per-reference enabled transforms set (see
 * #xmlSecDSigCtxEnabledReferenceTransformsAdd()) is not affected. The
 * transform klasses are static objects and are not destroyed (the set does
 * not own them). Must be called before #xmlSecDSigCtxSign or
 * #xmlSecDSigCtxVerify.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 */
void
xmlSecDSigCtxEnabledSignatureTransformsClear(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert(dsigCtx != NULL);
    xmlSecAssert(dsigCtx->status == xmlSecDSigStatusUnknown);

    xmlSecTransformCtxEnabledTransformsClear(&(dsigCtx->transformCtx));
}

/**
 * @brief Gets the NULL terminated array of all explicitly enabled signature transforms.
 * @details Returns the NULL terminated array of the transform klasses
 * explicitly added with #xmlSecDSigCtxEnabledSignatureTransformsAdd() in
 * unspecified order; an empty array (only the NULL terminator) is returned
 * when no signature-level transforms were explicitly enabled. Only the
 * local signature-level set is returned: per-reference enabled transforms
 * (see #xmlSecDSigCtxEnabledReferenceTransformsAdd()) are not included.
 * The transform klasses are static objects and must not be freed; the
 * caller is responsible for deallocating the returned array with
 * xmlFree() function.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the pointer to the NULL terminated array of all explicitly enabled
 * signature transform klasses, or NULL if an error occurs.
 */
xmlSecTransformId*
xmlSecDSigCtxEnabledSignatureTransformsGetAll(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, NULL);

    return(xmlSecTransformCtxEnabledTransformsGetAll(&(dsigCtx->transformCtx)));
}

/**
 * @brief Checks whether a transform is in the enabled reference transforms set.
 * @details Returns 1 if @p transformId is present in the per-reference enabled
 * transforms set of @p dsigCtx (see
 * #xmlSecDSigCtxEnabledReferenceTransformsAdd()), 0 otherwise. Only the local
 * per-reference set is checked: this function returns 0 when no per-reference
 * transforms were enabled and does not check the signature-level enabled
 * transforms (see #xmlSecDSigCtxEnabledSignatureTransformsAdd()).
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param transformId the transform klass to check.
 * @return 1 if the transform is present, 0 if it is not present or no
 * per-reference transforms were enabled, or a negative value if an error occurs.
 */
int
xmlSecDSigCtxEnabledReferenceTransformsContains(xmlSecDSigCtxPtr dsigCtx, xmlSecTransformId transformId) {
    int ret;

    xmlSecAssert2(dsigCtx != NULL, -1);
    xmlSecAssert2(transformId != xmlSecTransformIdUnknown, -1);

    if(dsigCtx->enabledReferenceTransforms == NULL) {
        return(0);
    }
    ret = xmlSecPtrHashSetContains(dsigCtx->enabledReferenceTransforms, (xmlSecPtr)transformId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrHashSetContains", xmlSecTransformKlassGetName(transformId));
        return(-1);
    }
    return(ret);
}

/**
 * @brief Clears the enabled reference transforms set.
 * @details Removes all explicitly enabled per-reference transforms from
 * @p dsigCtx (see #xmlSecDSigCtxEnabledReferenceTransformsAdd()); after this
 * call no per-reference transforms are explicitly enabled (see
 * #xmlSecDSigCtxEnabledReferenceTransformsContains()). Reference processing
 * then falls back to the signature-level enabled transforms, if any (see
 * #xmlSecDSigCtxEnabledSignatureTransformsAdd()). The set itself is kept
 * (only its contents are cleared with #xmlSecPtrHashSetClear()), and the
 * transform klasses are static objects and are not destroyed (the set does
 * not own them). Must be called before #xmlSecDSigCtxSign or
 * #xmlSecDSigCtxVerify.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 */
void
xmlSecDSigCtxEnabledReferenceTransformsClear(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert(dsigCtx != NULL);
    xmlSecAssert(dsigCtx->status == xmlSecDSigStatusUnknown);

    if(dsigCtx->enabledReferenceTransforms != NULL) {
        xmlSecPtrHashSetClear(dsigCtx->enabledReferenceTransforms);
    }
}

/**
 * @brief Gets the NULL terminated array of all explicitly enabled reference transforms.
 * @details Returns the NULL terminated array of the transform klasses
 * explicitly added with #xmlSecDSigCtxEnabledReferenceTransformsAdd() in
 * unspecified order; an empty array (only the NULL terminator) is returned
 * when no per-reference transforms were explicitly enabled (an empty array
 * does not mean all transforms are allowed). Only the local per-reference set
 * is returned: signature-level enabled transforms (see
 * #xmlSecDSigCtxEnabledSignatureTransformsAdd()) are not included. The
 * transform klasses are static objects and must not be freed; the caller is
 * responsible for deallocating the returned array with xmlFree() function.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the pointer to the NULL terminated array of all explicitly enabled
 * reference transform klasses, or NULL if an error occurs.
 */
xmlSecTransformId*
xmlSecDSigCtxEnabledReferenceTransformsGetAll(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecPtr* items;

    xmlSecAssert2(dsigCtx != NULL, NULL);

    if(dsigCtx->enabledReferenceTransforms == NULL) {
        items = (xmlSecPtr*)xmlMalloc(sizeof(xmlSecPtr));
        if(items == NULL) {
            xmlSecMallocError(sizeof(xmlSecPtr), NULL);
            return(NULL);
        }
        items[0] = NULL;
        return((xmlSecTransformId*)items);
    }

    items = xmlSecPtrHashSetGetAll(dsigCtx->enabledReferenceTransforms);
    if(items == NULL) {
        xmlSecInternalError("xmlSecPtrHashSetGetAll", NULL);
        return(NULL);
    }
    return((xmlSecTransformId*)items);
}

/**
 * @brief Gets the pre-signature buffer for the SignedInfo element.
 * @details Gets pointer to the buffer with serialized &lt;dsig:SignedInfo/&gt; element
 * just before signature calculation (valid if and only if
 * #XMLSEC_DSIG_FLAGS_STORE_SIGNATURE context flag is set). The returned
 * buffer is owned by @p dsigCtx; do not destroy it, and treat it as
 * read-only: modifying it changes the stored SignedInfo snapshot.
 *
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @return the pointer to the pre-signature buffer or NULL if an error occurs.
 */
xmlSecBufferPtr
xmlSecDSigCtxGetPreSignBuffer(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, NULL);

    return((dsigCtx->preSignMemBufMethod != NULL) ?
            xmlSecTransformMemBufGetBuffer(dsigCtx->preSignMemBufMethod) : NULL);
}

/**
 * @brief Signs the data as described in @p tmpl node.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param tmpl the pointer to &lt;dsig:Signature/&gt; node with signature template.
 * @return 0 on success or a negative value if an error occurs (on failure,
 * the XML tree may be left in an inconsistent state with partial content added
 * to the tree).
 */
int
xmlSecDSigCtxSign(xmlSecDSigCtxPtr dsigCtx, xmlNodePtr tmpl) {
    xmlSecByte* outBuf;
    xmlSecSize outSize;
    int outLen;
    int ret;

    xmlSecAssert2(dsigCtx != NULL, -1);
    xmlSecAssert2(dsigCtx->result == NULL, -1);
    xmlSecAssert2(tmpl != NULL, -1);
    xmlSecAssert2(tmpl->doc != NULL, -1);

    /* add ids for Signature nodes */
    ret = xmlSecAddIDsWithNs(tmpl->doc, tmpl, xmlSecDSigIds, NULL);
    if(ret < 0) {
        xmlSecInternalError("xmlSecAddIDsWithNs", NULL);
        return(-1);
    }

    /* setup context */
    dsigCtx->operation  = xmlSecTransformOperationSign;
    dsigCtx->status     = xmlSecDSigStatusUnknown;
    dsigCtx->failureReason = xmlSecDSigFailureReasonUnknown;
    dsigCtx->keyInfoReadCtx.operation  = xmlSecTransformOperationSign;
    dsigCtx->keyInfoWriteCtx.operation = xmlSecTransformOperationSign;

    /* read signature template */
    ret = xmlSecDSigCtxProcessSignatureNode(dsigCtx, tmpl);
    if(ret < 0) {
        xmlSecInternalError("xmlSecDSigCtxProcessSignatureNode", NULL);
        return(-1);
    }
    xmlSecAssert2(dsigCtx->signMethod != NULL, -1);
    xmlSecAssert2(dsigCtx->signValueNode != NULL, -1);

    /* the status cannot change in Sign mode: reference processing either
     * succeeds for all references or fails with a hard error that aborts
     * above (see xmlSecDSigCtxProcessReferences()), so unlike
     * xmlSecDSigCtxVerify() there is no early return on status here: the
     * success path below must always run in Sign mode */

    /* check what we've got */
    dsigCtx->result = dsigCtx->transformCtx.result;
    if((dsigCtx->result == NULL) || (xmlSecBufferGetData(dsigCtx->result) == NULL)) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_RESULT, NULL, NULL);
        return(-1);
    }

    /* write signed data to xml */
    outBuf = xmlSecBufferGetData(dsigCtx->result);
    outSize = xmlSecBufferGetSize(dsigCtx->result);
    XMLSEC_SAFE_CAST_SIZE_TO_INT(outSize, outLen, return(-1), NULL);
    ret = xmlSecNodeSetContentLen(dsigCtx->signValueNode, outBuf, outLen);
    if(ret < 0) {
        return(-1);
    }

    /* set success status and we are done */
    xmlSecDSigCtxMarkAsSucceeded(dsigCtx);
    return(0);
}

/**
 * @brief Validates the dsig:Signature in the node.
 * @details Validates signature in the @p node. The verification result is returned
 * in @p status and @p failureReason members of the @p dsigCtx object.
 *
 * Note: some verification failures are reported both by returning a negative value
 * and by setting @p status to #xmlSecDSigStatusInvalid with a meaningful @p failureReason
 * (for example, when the key is not found: #xmlSecDSigFailureReasonKeyNotFound). In this
 * case @p status and @p failureReason remain meaningful even though the return value is
 * negative. This is intentionally different from a reference digest failure
 * (#xmlSecDSigFailureReasonReference), where the function returns 0 and the failure is
 * reported only in @p status.
 *
 * Note: the digest mismatches for references listed in &lt;dsig:Manifest/&gt; elements
 * are not reflected in @p status or @p failureReason at all: the per-reference statuses
 * in the manifestReferences list must be inspected instead, because the digests within
 * a Manifest are checked at the application's discretion (XML Signature 1.1 REC
 * section 5.1).
 *
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param node the pointer to the &lt;dsig:Signature/&gt; node.
 * @return 0 on success (check @p status member of @p dsigCtx to get
 * the actual signature verification result) or a negative value if an error occurs
 * (note that @p status and @p failureReason may still hold a meaningful value for
 * verification failures reported as errors, e.g. #xmlSecDSigFailureReasonKeyNotFound).
 */
int
xmlSecDSigCtxVerify(xmlSecDSigCtxPtr dsigCtx, xmlNodePtr node) {
    int ret;

    xmlSecAssert2(dsigCtx != NULL, -1);
    xmlSecAssert2(dsigCtx->result == NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(node->doc != NULL, -1);

    /* add ids for Signature nodes */
    ret = xmlSecAddIDsWithNs(node->doc, node, xmlSecDSigIds, NULL);
    if(ret < 0) {
        xmlSecInternalError("xmlSecAddIDsWithNs", NULL);
        return(-1);
    }

    /* setup context */
    dsigCtx->operation  = xmlSecTransformOperationVerify;
    dsigCtx->status     = xmlSecDSigStatusUnknown;
    dsigCtx->failureReason = xmlSecDSigFailureReasonUnknown;
    dsigCtx->keyInfoReadCtx.operation  = xmlSecTransformOperationVerify;
    dsigCtx->keyInfoWriteCtx.operation = xmlSecTransformOperationVerify;

    /* read signature info */
    ret = xmlSecDSigCtxProcessSignatureNode(dsigCtx, node);
    if(ret < 0) {
        xmlSecInternalError("xmlSecDSigCtxProcessSignatureNode", NULL);
        return(-1);
    }
    xmlSecAssert2(dsigCtx->signMethod != NULL, -1);
    xmlSecAssert2(dsigCtx->signValueNode != NULL, -1);

    /* references processing might change the status */
    if(dsigCtx->status != xmlSecDSigStatusUnknown) {
        return(0);
    }

    /* verify SignatureValue node content */
    ret = xmlSecTransformVerifyNodeContent(dsigCtx->signMethod, dsigCtx->signValueNode,
                                           &(dsigCtx->transformCtx));
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformVerifyNodeContent", NULL);
        return(-1);
    }

    /* set status and we are done */
    if(dsigCtx->signMethod->status == xmlSecTransformStatusOk) {
        xmlSecDSigCtxMarkAsSucceeded(dsigCtx);
    } else {
        xmlSecDSigCtxMarkAsFailed(dsigCtx, xmlSecDSigFailureReasonSignature);
    }
    return(0);
}

static void
xmlSecDSigCtxMarkAsSucceeded(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert(dsigCtx != NULL);

    dsigCtx->status = xmlSecDSigStatusSucceeded;
}

static void
xmlSecDSigCtxMarkAsFailed(xmlSecDSigCtxPtr dsigCtx, xmlSecDSigFailureReason failureReason) {
    xmlSecAssert(dsigCtx != NULL);

    dsigCtx->status = xmlSecDSigStatusInvalid;
    if(dsigCtx->failureReason == xmlSecDSigFailureReasonUnknown) {
        dsigCtx->failureReason = failureReason;
    }
}


/*
 * xmlSecDSigCtxProcessSignatureNode:
 *
 * The Signature element (http://www.w3.org/TR/xmldsig-core/#sec-Signature)
 *
 * The Signature element is the root element of an XML Signature.
 * Implementation MUST generate laxly schema valid [XML-schema] Signature
 * elements as specified by the following schema:
 * The way in which the SignedInfo element is presented to the
 * canonicalization method is dependent on that method. The following
 * applies to algorithms which process XML as nodes or characters:
 *
 *  - XML based canonicalization implementations MUST be provided with
 *  a [XPath] node-set originally formed from the document containing
 *  the SignedInfo and currently indicating the SignedInfo, its descendants,
 *  and the attribute and namespace nodes of SignedInfo and its descendant
 *  elements.
 *
 *  - Text based canonicalization algorithms (such as CRLF and charset
 *  normalization) should be provided with the UTF-8 octets that represent
 *  the well-formed SignedInfo element, from the first character to the
 *  last character of the XML representation, inclusive. This includes
 *  the entire text of the start and end tags of the SignedInfo element
 *  as well as all descendant markup and character data (i.e., the text)
 *  between those tags. Use of text based canonicalization of SignedInfo
 *  is NOT RECOMMENDED.
 *
 *  =================================
 *  we do not support any non XML based C14N
 *
 * Schema Definition:
 *
 *  <element name="Signature" type="ds:SignatureType"/>
 *  <complexType name="SignatureType">
 *  <sequence>
 *     <element ref="ds:SignedInfo"/>
 *     <element ref="ds:SignatureValue"/>
 *     <element ref="ds:KeyInfo" minOccurs="0"/>
 *     <element ref="ds:Object" minOccurs="0" maxOccurs="unbounded"/>
 *     </sequence> <attribute name="Id" type="ID" use="optional"/>
 *  </complexType>
 *
 * DTD:
 *
 *  <!ELEMENT Signature (SignedInfo, SignatureValue, KeyInfo?, Object*)  >
 *  <!ATTLIST Signature
 *      xmlns   CDATA   #FIXED 'http://www.w3.org/2000/09/xmldsig#'
 *      Id      ID  #IMPLIED >
 *
 */
static int
xmlSecDSigCtxProcessSignatureNode(xmlSecDSigCtxPtr dsigCtx, xmlNodePtr node) {
    xmlSecTransformDataType firstType;
    xmlNodePtr signedInfoNode = NULL;
    xmlNodePtr keyInfoNode = NULL;
    xmlNodePtr firstReferenceNode = NULL;
    xmlNodePtr cur;
    xmlAttrPtr attr;
    int ret;

    xmlSecAssert2(dsigCtx != NULL, -1);
    xmlSecAssert2((dsigCtx->operation == xmlSecTransformOperationSign) || (dsigCtx->operation == xmlSecTransformOperationVerify), -1);
    xmlSecAssert2(dsigCtx->status == xmlSecDSigStatusUnknown, -1);
    xmlSecAssert2(dsigCtx->signValueNode == NULL, -1);
    xmlSecAssert2(dsigCtx->signMethod == NULL, -1);
    xmlSecAssert2(dsigCtx->c14nMethod == NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    if(!xmlSecCheckNodeName(node, xmlSecNodeSignature, xmlSecDSigNs)) {
        xmlSecInvalidNodeError(node, xmlSecNodeSignature, NULL);
        return(-1);
    }


    /* setup transforms */
    if((dsigCtx->flags & XMLSEC_DSIG_FLAGS_USE_ASN1_SIGNATURE_VALUES) != 0) {
        dsigCtx->transformCtx.flags |= XMLSEC_TRANSFORMCTX_FLAGS_SUPPORT_ASN1_SIGNATURE_VALUES;
    }
    if((dsigCtx->flags & XMLSEC_DSIG_FLAGS_ALLOW_EMPTY_INPUT) != 0) {
        dsigCtx->transformCtx.flags |= XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT;
    }
    if((dsigCtx->flags & XMLSEC_DSIG_FLAGS_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS) != 0) {
        dsigCtx->transformCtx.flags |= XMLSEC_TRANSFORMCTX_FLAGS_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS;
    }

    /* read node data */

    /* the unqualified Id attribute is optional per the XML Signature schema */
    xmlSecAssert2(dsigCtx->id == NULL, -1);
    attr = xmlHasNsProp(node, xmlSecAttrId, NULL);
    if((attr != NULL) && (attr->type == XML_ATTRIBUTE_NODE) && (attr->children != NULL)) {
        dsigCtx->id = xmlNodeListGetString(attr->doc, attr->children, 1);
        if(dsigCtx->id == NULL) {
            xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(node));
            return(-1);
        }
    }

    /* first node is required SignedInfo */
    cur = xmlSecGetNextElementNode(node->children);
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeSignedInfo, xmlSecDSigNs))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeSignedInfo, NULL);
        return(-1);
    }
    signedInfoNode = cur;
    cur = xmlSecGetNextElementNode(cur->next);

    /* next node is required SignatureValue */
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeSignatureValue, xmlSecDSigNs))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeSignatureValue, NULL);
        return(-1);
    }
    dsigCtx->signValueNode = cur;
    cur = xmlSecGetNextElementNode(cur->next);

    /* next node is optional KeyInfo */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeKeyInfo, xmlSecDSigNs))) {
        keyInfoNode = cur;
        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* next nodes are optional Object nodes
     *
     * Note: Manifest nodes found in Object elements are intentionally processed here,
     * before the key is located and before the signature over SignedInfo is verified,
     * so unauthenticated content can drive reference processing (URI resolution,
     * document/resource reads, and transform and digest computation for an unbounded
     * number of references) and the Manifest digests are not enforced. The mitigations
     * are the XMLSEC_DSIG_FLAGS_IGNORE_MANIFESTS flag (checked below) and the default
     * enabledReferenceUris restriction (Empty | SameDocument) set in
     * xmlSecDSigCtxInitialize(). Applications processing untrusted documents should
     * keep the default URI restrictions or set XMLSEC_DSIG_FLAGS_IGNORE_MANIFESTS.
     * This ordering and the non-enforced Manifest digests are allowed by XML Signature 1.1
     * section 5.1 ("the digests within such a Manifest are checked at the application's
     * discretion"). */
    while((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeObject, xmlSecDSigNs))) {
        /* read manifests from objects */
        if((dsigCtx->flags & XMLSEC_DSIG_FLAGS_IGNORE_MANIFESTS) == 0) {
            ret = xmlSecDSigCtxProcessObjectNode(dsigCtx, cur);
            if(ret < 0) {
                xmlSecInternalError("xmlSecDSigCtxProcessObjectNode", NULL);
                return(-1);
            }
        }
        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* if there is something left, then it's an error */
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }

    /* process SignedInfo node and prepare transform */
    ret = xmlSecDSigCtxProcessSignedInfoNode(dsigCtx, signedInfoNode, &firstReferenceNode);
    if(ret < 0) {
        xmlSecInternalError("xmlSecDSigCtxProcessSignedInfoNode", NULL);
        return(-1);
    }

    /* as the result, we should have sign and c14n methods set */
    xmlSecAssert2(dsigCtx->signMethod != NULL, -1);
    xmlSecAssert2(dsigCtx->c14nMethod != NULL, -1);

    /* now read key info node
     * Note: if the key cannot be located then this returns a negative value while also
     * recording xmlSecDSigStatusInvalid and xmlSecDSigFailureReasonKeyNotFound in
     * dsigCtx; unlike the reference-digest failure path in xmlSecDSigCtxProcessReferences
     * (which returns 0), this failure is propagated as a hard error on purpose, yet the
     * recorded status and failure reason remain meaningful (see xmlSecDSigCtxVerify()). */
    ret = xmlSecDSigCtxProcessKeyInfoNode(dsigCtx, keyInfoNode);
    if(ret < 0) {
        xmlSecInternalError("xmlSecDSigCtxProcessKeyInfoNode", NULL);
        return(-1);
    }
    /* as the result, we should have a key */
    xmlSecAssert2(dsigCtx->signKey != NULL, -1);

    /* now actually process references and calculate digests */
    ret = xmlSecDSigCtxProcessReferences(dsigCtx, firstReferenceNode);
    if(ret < 0) {
        xmlSecInternalError("xmlSecDSigCtxProcessReferences", NULL);
        return(-1);
    }
    /* references processing might change the status */
    if(dsigCtx->status != xmlSecDSigStatusUnknown) {
        return(0);
    }

    /* if we need to write result to xml node then we need base64 encode result */
    if(dsigCtx->operation == xmlSecTransformOperationSign) {
        xmlSecTransformPtr base64Encode;

        /* we need to add base64 encode transform */
        base64Encode = xmlSecTransformCtxCreateAndAppend(&(dsigCtx->transformCtx),
                                                         xmlSecTransformBase64Id);
        if(base64Encode == NULL) {
            xmlSecInternalError("xmlSecTransformCtxCreateAndAppend", NULL);
            return(-1);
        }
        base64Encode->operation = xmlSecTransformOperationEncode;
    }

    firstType = xmlSecTransformGetDataType(dsigCtx->transformCtx.first,
                                           xmlSecTransformModePush,
                                           &(dsigCtx->transformCtx));
    if((firstType & xmlSecTransformDataTypeXml) != 0) {
        xmlSecNodeSetPtr nodeset = NULL;

        xmlSecAssert2(signedInfoNode != NULL, -1);
        nodeset = xmlSecNodeSetGetChildren(signedInfoNode->doc, signedInfoNode, 1, 0);
        if(nodeset == NULL) {
            xmlSecInternalError("xmlSecNodeSetGetChildren(signedInfoNode)", NULL);
            return(-1);
        }

        /* calculate the signature */
        ret = xmlSecTransformCtxXmlExecute(&(dsigCtx->transformCtx), nodeset);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformCtxXmlExecute", NULL);
            xmlSecTransformCtxClearNodeRefs(&(dsigCtx->transformCtx), nodeset);
            xmlSecNodeSetDestroy(nodeset);
            return(-1);
        }

        xmlSecTransformCtxClearNodeRefs(&(dsigCtx->transformCtx), nodeset);
        xmlSecNodeSetDestroy(nodeset);
    } else {
        xmlSecNotImplementedError("The first transform in the SignedInfo canonicalization chain does not accept an XML node-set input");
        return(-1);
    }
    return(0);
}

/**
 * @brief Processes the dsig:SignedInfo element.
 * @details The SignedInfo Element (http://www.w3.org/TR/xmldsig-core/#sec-SignedInfo)
 *
 * The structure of SignedInfo includes the canonicalization algorithm,
 * a signature algorithm, and one or more references. The SignedInfo element
 * may contain an optional ID attribute that will allow it to be referenced by
 * other signatures and objects.
 *
 * SignedInfo does not include explicit signature or digest properties (such as
 * calculation time, cryptographic device serial number, etc.). If an
 * application needs to associate properties with the signature or digest,
 * it may include such information in a SignatureProperties element within
 * an Object element.
 *
 * Schema Definition:
 * @code{.xml}
 *  <element name="SignedInfo" type="ds:SignedInfoType"/>
 *  <complexType name="SignedInfoType">
 *    <sequence>
 *      <element ref="ds:CanonicalizationMethod"/>
 *      <element ref="ds:SignatureMethod"/>
 *      <element ref="ds:Reference" maxOccurs="unbounded"/>
 *    </sequence>
 *    <attribute name="Id" type="ID" use="optional"/>
 *  </complexType>
 *
 * DTD:
 *
 *  <!ELEMENT SignedInfo (CanonicalizationMethod, SignatureMethod,  Reference+) >
 *  <!ATTLIST SignedInfo  Id   ID      #IMPLIED>
 * @endcode
 */
static int
xmlSecDSigCtxProcessSignedInfoNode(xmlSecDSigCtxPtr dsigCtx, xmlNodePtr node, xmlNodePtr * firstReferenceNode) {
    xmlSecSize refNodesCount = 0;
    xmlNodePtr cur;

    xmlSecAssert2(dsigCtx != NULL, -1);
    xmlSecAssert2(dsigCtx->status == xmlSecDSigStatusUnknown, -1);
    xmlSecAssert2(dsigCtx->signMethod == NULL, -1);
    xmlSecAssert2(dsigCtx->c14nMethod == NULL, -1);
    xmlSecAssert2((dsigCtx->operation == xmlSecTransformOperationSign) || (dsigCtx->operation == xmlSecTransformOperationVerify), -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(firstReferenceNode != NULL, -1);
    xmlSecAssert2((*firstReferenceNode) == NULL, -1);

    /* first node is required CanonicalizationMethod. */
    cur = xmlSecGetNextElementNode(node->children);
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeCanonicalizationMethod, xmlSecDSigNs))) {
        dsigCtx->c14nMethod = xmlSecTransformCtxNodeRead(&(dsigCtx->transformCtx),
                                        cur, xmlSecTransformUsageC14NMethod);
        if(dsigCtx->c14nMethod == NULL) {
            xmlSecInternalError2("xmlSecTransformCtxNodeRead", NULL,
                                "node=%s", xmlSecErrorsSafeString(xmlSecNodeGetName(cur)));
            return(-1);
        }
        /* the C14N node was consumed; move to the next element */
        cur = xmlSecGetNextElementNode(cur->next);
    } else if(dsigCtx->defC14NMethodId != xmlSecTransformIdUnknown) {
        /* the dsig spec does require the CanonicalizationMethod node
         * to be present but in some cases the application might decide to
         * minimize traffic */
        dsigCtx->c14nMethod = xmlSecTransformCtxCreateAndAppend(&(dsigCtx->transformCtx),
                                                              dsigCtx->defC14NMethodId);
        if(dsigCtx->c14nMethod == NULL) {
            xmlSecInternalError("xmlSecTransformCtxCreateAndAppend", NULL);
            return(-1);
        }
    } else {
        /* if c14n method is not specified in the template and not specified in
         * the dsig context then it's an error.
         */
        xmlSecInvalidNodeError(cur, xmlSecNodeCanonicalizationMethod, NULL);
        return(-1);
    }

    /* insert membuf if requested */
    if((dsigCtx->flags & XMLSEC_DSIG_FLAGS_STORE_SIGNATURE) != 0) {
        xmlSecAssert2(dsigCtx->preSignMemBufMethod == NULL, -1);
        dsigCtx->preSignMemBufMethod = xmlSecTransformCtxCreateAndAppend(&(dsigCtx->transformCtx),
                                                xmlSecTransformMemBufId);
        if(dsigCtx->preSignMemBufMethod == NULL) {
            xmlSecInternalError("xmlSecTransformCtxCreateAndAppend",
                                xmlSecTransformKlassGetName(xmlSecTransformMemBufId));
            return(-1);
        }
    }

    /* next node is required SignatureMethod.
     * Note: 'cur' already points to the element after the CanonicalizationMethod
     * (or to the first element child if a default C14N method was used), so no advancement here. */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeSignatureMethod, xmlSecDSigNs))) {
        dsigCtx->signMethod = xmlSecTransformCtxNodeRead(&(dsigCtx->transformCtx),
                                        cur, xmlSecTransformUsageSignatureMethod);
        if(dsigCtx->signMethod == NULL) {
            xmlSecInternalError("xmlSecTransformCtxNodeRead",
                                xmlSecNodeGetName(cur));
            return(-1);
        }
        cur = xmlSecGetNextElementNode(cur->next);
    } else if(dsigCtx->defSignMethodId != xmlSecTransformIdUnknown) {
        /* the dsig spec does require the SignatureMethod node
         * to be present but in some cases the application might decide to
         * minimize traffic */
        dsigCtx->signMethod = xmlSecTransformCtxCreateAndAppend(&(dsigCtx->transformCtx), dsigCtx->defSignMethodId);
        if(dsigCtx->signMethod == NULL) {
            xmlSecInternalError("xmlSecTransformCtxCreateAndAppend", NULL);
            return(-1);
        }
    } else {
        /* if sign method is not specified in the template and not specified in
         * the dsig context then it's an error.
         */
        xmlSecInvalidNodeError(cur, xmlSecNodeSignatureMethod, NULL);
        return(-1);
    }
    dsigCtx->c14nMethod->operation = dsigCtx->operation;
    dsigCtx->signMethod->operation = dsigCtx->operation;

    /* read references */
    while((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeReference, xmlSecDSigNs))) {
        /* record first reference node */
        if((*firstReferenceNode) == NULL) {
            (*firstReferenceNode) = cur;
        }
        ++refNodesCount;

        /* go to next */
        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* check that we have at least one Reference */
    if(refNodesCount == 0) {
        xmlSecOtherError(XMLSEC_ERRORS_R_DSIG_NO_REFERENCES, NULL, NULL);
        return(-1);
    }

    /* if there is something left, then it's an error */
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }

    /* done */
    return(0);
}


/**
 * @brief Checks that the max total number of references per signature is not reached.
 * @details Checks that the total number of references processed for the current signature
 * (ie both the &lt;dsig:SignedInfo/&gt; and the &lt;dsig:Manifest/&gt; references, see the
 * dsigCtx-&gt;curReferences field) hasn't reached the dsigCtx-&gt;maxReferences limit
 * (0 disables the limit); reports the #XMLSEC_ERRORS_R_MAX_REFERENCES error and returns
 * a negative value otherwise.
 * @param dsigCtx the pointer to dsig context.
 * @return 0 on success or a negative value otherwise.
 */
static int
xmlSecDSigCtxCheckMaxReferences(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecAssert2(dsigCtx != NULL, -1);

    if((dsigCtx->maxReferences != 0) && (dsigCtx->curReferences >= dsigCtx->maxReferences)) {
        xmlSecOtherError3(XMLSEC_ERRORS_R_MAX_REFERENCES, "Reference",
            "cur=" XMLSEC_SIZE_FMT ";max=" XMLSEC_SIZE_FMT, dsigCtx->curReferences + 1, dsigCtx->maxReferences);
        return(-1);
    }

    /* update the total number of references processed */
    ++dsigCtx->curReferences;

    /* done */
    return(0);
}


static int
xmlSecDSigCtxProcessReferences(xmlSecDSigCtxPtr dsigCtx, xmlNodePtr firstReferenceNode) {
    xmlSecDSigReferenceCtxPtr dsigRefCtx;
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(dsigCtx != NULL, -1);
    xmlSecAssert2(dsigCtx->status == xmlSecDSigStatusUnknown, -1);
    xmlSecAssert2((dsigCtx->operation == xmlSecTransformOperationSign) || (dsigCtx->operation == xmlSecTransformOperationVerify), -1);
    xmlSecAssert2(xmlSecPtrListGetSize(&(dsigCtx->signedInfoReferences)) == 0, -1);
    xmlSecAssert2(firstReferenceNode != NULL, -1);

    /* process references */
    for(cur = firstReferenceNode; (cur != NULL); cur = xmlSecGetNextElementNode(cur->next)) {
        /* already checked but we trust none */
        if(!xmlSecCheckNodeName(cur, xmlSecNodeReference, xmlSecDSigNs)) {
            xmlSecInvalidNodeError(cur, xmlSecNodeReference, NULL);
            return(-1);
        }

        /* stop processing when the max total number of references is reached */
        if(xmlSecDSigCtxCheckMaxReferences(dsigCtx) < 0) {
            return(-1);
        }

        /* create reference */
        dsigRefCtx = xmlSecDSigReferenceCtxCreate(dsigCtx, xmlSecDSigReferenceOriginSignedInfo);
        if(dsigRefCtx == NULL) {
            xmlSecInternalError("xmlSecDSigReferenceCtxCreate", NULL);
            return(-1);
        }

        /* add to the list */
        ret = xmlSecPtrListAdd(&(dsigCtx->signedInfoReferences), dsigRefCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecPtrListAdd", NULL);
            xmlSecDSigReferenceCtxDestroy(dsigRefCtx);
            return(-1);
        }

        /* process */
        ret = xmlSecDSigReferenceCtxProcessNode(dsigRefCtx, cur);
        if(ret < 0) {
            xmlSecInternalError("xmlSecDSigReferenceCtxProcessNode",
                                xmlSecNodeGetName(cur));
            return(-1);
        }

        /* bail out if the current Reference processing failed */
        if(dsigRefCtx->status != xmlSecDSigStatusSucceeded) {
            xmlSecDSigCtxMarkAsFailed(dsigCtx, xmlSecDSigFailureReasonReference);
            return(0);
        }
    }

    /* done */
    return(0);
}


static int
xmlSecDSigCtxProcessKeyInfoNode(xmlSecDSigCtxPtr dsigCtx, xmlNodePtr node) {
    int ret;

    xmlSecAssert2(dsigCtx != NULL, -1);
    xmlSecAssert2(dsigCtx->signMethod != NULL, -1);

    /* set key requirements */
    ret = xmlSecTransformSetKeyReq(dsigCtx->signMethod, &(dsigCtx->keyInfoReadCtx.keyReq));
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformSetKeyReq", xmlSecTransformGetName(dsigCtx->signMethod));
        return(-1);
    }

    /* ignore <dsig:KeyInfo /> if the key is already set */
    if((dsigCtx->signKey == NULL) && (dsigCtx->keyInfoReadCtx.keysMngr != NULL) && (dsigCtx->keyInfoReadCtx.keysMngr->getKey != NULL)) {
        dsigCtx->signKey = (dsigCtx->keyInfoReadCtx.keysMngr->getKey)(node, &(dsigCtx->keyInfoReadCtx));
    }

    /* check that we have exactly what we want; xmlSecKeyMatch() is tri-state
     * (1 = match, 0 = no match, negative = error), so only 1 counts as a match */
    if((dsigCtx->signKey == NULL) || (xmlSecKeyMatch(dsigCtx->signKey, NULL, &(dsigCtx->keyInfoReadCtx.keyReq)) != 1)) {
        xmlSecOtherError(XMLSEC_ERRORS_R_KEY_NOT_FOUND, NULL, NULL);
        /* record the failure reason before propagating this as a hard error: status and
         * failureReason remain meaningful to the application even though a negative value
         * is returned (see xmlSecDSigCtxVerify()) */
        xmlSecDSigCtxMarkAsFailed(dsigCtx, xmlSecDSigFailureReasonKeyNotFound);
        return(-1);
    }

    /* set the key to the transform */
    ret = xmlSecTransformSetKey(dsigCtx->signMethod, dsigCtx->signKey);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformSetKey", xmlSecTransformGetName(dsigCtx->signMethod));
        return(-1);
    }

    /* if we are signing a document, update &lt;dsig:KeyInfo/&gt; node */
    if((node != NULL) && (dsigCtx->operation == xmlSecTransformOperationSign)) {
        ret = xmlSecKeyInfoNodeWrite(node, dsigCtx->signKey, &(dsigCtx->keyInfoWriteCtx));
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeyInfoNodeWrite", NULL);
            return(-1);
        }
    }

    return(0);
}

/**
 * @brief Processes a dsig:Object element.
 * @details The Object Element (http://www.w3.org/TR/xmldsig-core/#sec-Object)
 *
 * Object is an optional element that may occur one or more times. When
 * present, this element may contain any data. The Object element may include
 * optional MIME type, ID, and encoding attributes.
 *
 * Schema Definition:
 * @code{.xml}
 * <element name="Object" type="ds:ObjectType"/>
 * <complexType name="ObjectType" mixed="true">
 *   <sequence minOccurs="0" maxOccurs="unbounded">
 *     <any namespace="##any" processContents="lax"/>
 *   </sequence>
 *   <attribute name="Id" type="ID" use="optional"/>
 *   <attribute name="MimeType" type="string" use="optional"/>
 *   <attribute name="Encoding" type="anyURI" use="optional"/>
 * </complexType>
 *
 * DTD:
 *
 * <!ELEMENT Object (#PCDATA|Signature|SignatureProperties|Manifest %Object.ANY;)* >
 * <!ATTLIST Object  Id  ID  #IMPLIED
 *                   MimeType    CDATA   #IMPLIED
 *                   Encoding    CDATA   #IMPLIED >
 * @endcode
 */
static int
xmlSecDSigCtxProcessObjectNode(xmlSecDSigCtxPtr dsigCtx, xmlNodePtr node) {
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(dsigCtx != NULL, -1);
    xmlSecAssert2(dsigCtx->status == xmlSecDSigStatusUnknown, -1);
    xmlSecAssert2(node != NULL, -1);

    /* We care about Manifest nodes only; ignore everything else. Per the XMLDSig DTD
     * the Manifest node is a direct child of the Object node, so only direct children are scanned. */
    cur = xmlSecGetNextElementNode(node->children);
    while(cur != NULL) {
        if(xmlSecCheckNodeName(cur, xmlSecNodeManifest, xmlSecDSigNs)) {
            ret = xmlSecDSigCtxProcessManifestNode(dsigCtx, cur);
            if(ret < 0) {
                xmlSecInternalError("xmlSecDSigCtxProcessManifestNode", NULL);
                return(-1);
            }
        }
        cur = xmlSecGetNextElementNode(cur->next);
    }
    return(0);
}

/**
 * @brief Processes a dsig:Manifest element.
 * @details The Manifest Element (http://www.w3.org/TR/xmldsig-core/#sec-Manifest)
 *
 * The Manifest element provides a list of References. The difference from
 * the list in SignedInfo is that it is application defined which, if any, of
 * the digests are actually checked against the objects referenced and what to
 * do if the object is inaccessible or the digest compare fails. If a Manifest
 * is pointed to from SignedInfo, the digest over the Manifest itself will be
 * checked by the core signature validation behavior. The digests within such
 * a Manifest are checked at the application's discretion. If a Manifest is
 * referenced from another Manifest, even the overall digest of this two-level-deep
 * Manifest might not be checked.
 *
 * Schema Definition:
 * @code{.xml}
 * <element name="Manifest" type="ds:ManifestType"/>
 * <complexType name="ManifestType">
 *   <sequence>
 *     <element ref="ds:Reference" maxOccurs="unbounded"/>
 *   </sequence>
 *   <attribute name="Id" type="ID" use="optional"/>
 *  </complexType>
 *
 * DTD:
 *
 * <!ELEMENT Manifest (Reference+)  >
 * <!ATTLIST Manifest Id ID  #IMPLIED >
 * @endcode
 */
static int
xmlSecDSigCtxProcessManifestNode(xmlSecDSigCtxPtr dsigCtx, xmlNodePtr node) {
    xmlSecDSigReferenceCtxPtr dsigRefCtx;
    xmlSecSize refNodesCount = 0;
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(dsigCtx != NULL, -1);
    xmlSecAssert2(dsigCtx->status == xmlSecDSigStatusUnknown, -1);
    xmlSecAssert2(node != NULL, -1);

    /* process references */
    cur = xmlSecGetNextElementNode(node->children);
    while((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeReference, xmlSecDSigNs))) {
        /* stop processing when the max total number of references is reached */
        if(xmlSecDSigCtxCheckMaxReferences(dsigCtx) < 0) {
            return(-1);
        }

        /* create reference context */
        dsigRefCtx = xmlSecDSigReferenceCtxCreate(dsigCtx, xmlSecDSigReferenceOriginManifest);
        if(dsigRefCtx == NULL) {
            xmlSecInternalError("xmlSecDSigReferenceCtxCreate", NULL);
            return(-1);
        }

        /* add to the list */
        ret = xmlSecPtrListAdd(&(dsigCtx->manifestReferences), dsigRefCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecPtrListAdd", NULL);
            xmlSecDSigReferenceCtxDestroy(dsigRefCtx);
            return(-1);
        }

        /* note that a digest mismatch only sets dsigRefCtx->status to xmlSecDSigStatusInvalid
         * (the call below still returns 0), and that status is intentionally not used to fail
         * the whole signature here; unlike the SignedInfo references (see
         * xmlSecDSigCtxProcessReferences), the digests within a Manifest are
         * checked at the application's discretion (see the function docs and
         * XML Signature 1.1 REC section 5.1). The application can inspect
         * the per-reference statuses via dsigCtx->manifestReferences. */
        ret = xmlSecDSigReferenceCtxProcessNode(dsigRefCtx, cur);
        if(ret < 0) {
            xmlSecInternalError("xmlSecDSigReferenceCtxProcessNode", NULL);
            return(-1);
        }

        ++refNodesCount;

        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* check that we have at least one Reference */
    if(refNodesCount == 0) {
        xmlSecOtherError(XMLSEC_ERRORS_R_DSIG_NO_REFERENCES, NULL, NULL);
        return(-1);
    }

    /* we should have nothing else here */
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }
    return(0);
}

/**
 * @brief Gets status as a string.
 * @param status the status.
 * @return status as a string.
 */
const char*
xmlSecDSigCtxGetStatusString(xmlSecDSigStatus status) {
    switch(status) {
    case xmlSecDSigStatusSucceeded:
        return "OK";

    case xmlSecDSigStatusInvalid:
        return "FAILED";

    /* unknown status can only be caused by an error in the operation */
    case xmlSecDSigStatusUnknown:
    default:
        return "ERROR";
    }
}

/**
 * @brief Gets failure reason as a string.
 * @param failureReason the failure reason.
 * @return failure reason as a string.
 */
const char*
xmlSecDSigCtxGetFailureReasonString(xmlSecDSigFailureReason failureReason) {
    switch(failureReason) {
    case xmlSecDSigFailureReasonReference:
        return "REFERENCE";

    case xmlSecDSigFailureReasonSignature:
        return "SIGNATURE";

    case xmlSecDSigFailureReasonKeyNotFound:
        return "KEY-NOT-FOUND";

    case xmlSecDSigFailureReasonUnknown:
    default:
        return "UNKNOWN";
    }
}

/**
 * @brief Prints debug information about the context.
 * @details Prints the debug information about @p dsigCtx to @p output.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param output the pointer to output FILE.
 */
void
xmlSecDSigCtxDebugDump(xmlSecDSigCtxPtr dsigCtx, FILE* output) {
    xmlSecAssert(dsigCtx != NULL);
    xmlSecAssert(output != NULL);

    if(dsigCtx->operation == xmlSecTransformOperationSign) {
        fprintf(output, "= SIGNATURE CONTEXT\n");
    } else if(dsigCtx->operation == xmlSecTransformOperationVerify) {
        fprintf(output, "= VERIFICATION CONTEXT\n");
    } else {
        fprintf(output, "= UNKNOWN CONTEXT\n");
    }
    fprintf(output, "== Status: %s\n", xmlSecDSigCtxGetStatusString(dsigCtx->status));
    fprintf(output, "== Failure reason: %s\n", xmlSecDSigCtxGetFailureReasonString(dsigCtx->failureReason));

    fprintf(output, "== flags: 0x%08x\n", dsigCtx->flags);
    fprintf(output, "== flags2: 0x%08x\n", dsigCtx->flags2);
    fprintf(output, "== enabled reference uris: 0x%08x\n", (unsigned int)dsigCtx->enabledReferenceUris);

    if(dsigCtx->id != NULL) {
        fprintf(output, "== Id: \"%s\"\n", (const char*)dsigCtx->id);
    }

    fprintf(output, "== Key Info Read Ctx:\n");
    xmlSecKeyInfoCtxDebugDump(&(dsigCtx->keyInfoReadCtx), output);
    fprintf(output, "== Key Info Write Ctx:\n");
    xmlSecKeyInfoCtxDebugDump(&(dsigCtx->keyInfoWriteCtx), output);

    fprintf(output, "== Signature Transform Ctx:\n");
    xmlSecTransformCtxDebugDump(&(dsigCtx->transformCtx), output);

    if(dsigCtx->signMethod != NULL) {
        fprintf(output, "== Signature Method:\n");
        xmlSecTransformDebugDump(dsigCtx->signMethod, output);
    }

    if(dsigCtx->signKey != NULL) {
        fprintf(output, "== Signature Key:\n");
        xmlSecKeyDebugDump(dsigCtx->signKey, output);
    }

    fprintf(output, "== References (cur/max): " XMLSEC_SIZE_FMT "/" XMLSEC_SIZE_FMT "\n",
            dsigCtx->curReferences, dsigCtx->maxReferences);
    fprintf(output, "== SignedInfo References List:\n");
    xmlSecPtrListDebugDump(&(dsigCtx->signedInfoReferences), output);

    fprintf(output, "== Manifest References List:\n");
    xmlSecPtrListDebugDump(&(dsigCtx->manifestReferences), output);

    if((dsigCtx->result != NULL) &&
       (xmlSecBufferGetData(dsigCtx->result) != NULL)) {

        fprintf(output, "== Result - start buffer:\n");
        xmlSecBufferDebugHexDump(dsigCtx->result, output);
        fprintf(output, "\n== Result - end buffer:\n");
    }
    if(((dsigCtx->flags & XMLSEC_DSIG_FLAGS_STORE_SIGNATURE) != 0) &&
       (xmlSecDSigCtxGetPreSignBuffer(dsigCtx) != NULL) &&
       (xmlSecBufferGetData(xmlSecDSigCtxGetPreSignBuffer(dsigCtx)) != NULL)) {

        fprintf(output, "== PreSign data - start buffer:\n");
        xmlSecBufferDebugHexDump(xmlSecDSigCtxGetPreSignBuffer(dsigCtx), output);
        fprintf(output, "\n== PreSign data - end buffer:\n");
    }
}

/**
 * @brief Prints debug information about the context in XML format.
 * @details Prints the debug information about @p dsigCtx to @p output in XML format.
 * @param dsigCtx the pointer to &lt;dsig:Signature/&gt; processing context.
 * @param output the pointer to output FILE.
 */
void
xmlSecDSigCtxDebugXmlDump(xmlSecDSigCtxPtr dsigCtx, FILE* output) {
    xmlSecAssert(dsigCtx != NULL);
    xmlSecAssert(output != NULL);

    if(dsigCtx->operation == xmlSecTransformOperationSign) {
        fprintf(output, "<SignatureContext");
    } else if(dsigCtx->operation == xmlSecTransformOperationVerify) {
        fprintf(output, "<VerificationContext");
    } else {
        fprintf(output, "<UnknownContext");
    }
    fprintf(output, " status=\"%s\"", xmlSecDSigCtxGetStatusString(dsigCtx->status));
    fprintf(output, " failureReason=\"%s\"", xmlSecDSigCtxGetFailureReasonString(dsigCtx->failureReason));
    fprintf(output, ">\n");

    fprintf(output, "<Flags>%08x</Flags>\n", dsigCtx->flags);
    fprintf(output, "<Flags2>%08x</Flags2>\n", dsigCtx->flags2);
    fprintf(output, "<EnabledReferenceUris>0x%08x</EnabledReferenceUris>\n", (unsigned int)dsigCtx->enabledReferenceUris);

    fprintf(output, "<Id>");
    xmlSecPrintXmlString(output, dsigCtx->id);
    fprintf(output, "</Id>\n");

    fprintf(output, "<KeyInfoReadCtx>\n");
    xmlSecKeyInfoCtxDebugXmlDump(&(dsigCtx->keyInfoReadCtx), output);
    fprintf(output, "</KeyInfoReadCtx>\n");

    fprintf(output, "<KeyInfoWriteCtx>\n");
    xmlSecKeyInfoCtxDebugXmlDump(&(dsigCtx->keyInfoWriteCtx), output);
    fprintf(output, "</KeyInfoWriteCtx>\n");

    fprintf(output, "<SignatureTransformCtx>\n");
    xmlSecTransformCtxDebugXmlDump(&(dsigCtx->transformCtx), output);
    fprintf(output, "</SignatureTransformCtx>\n");

    if(dsigCtx->signMethod != NULL) {
        fprintf(output, "<SignatureMethod>\n");
        xmlSecTransformDebugXmlDump(dsigCtx->signMethod, output);
        fprintf(output, "</SignatureMethod>\n");
    }

    if(dsigCtx->signKey != NULL) {
        fprintf(output, "<SignatureKey>\n");
        xmlSecKeyDebugXmlDump(dsigCtx->signKey, output);
        fprintf(output, "</SignatureKey>\n");
    }

    fprintf(output, "<References cur=\"" XMLSEC_SIZE_FMT "\" max=\"" XMLSEC_SIZE_FMT "\" />\n",
        dsigCtx->curReferences, dsigCtx->maxReferences);
    fprintf(output, "<SignedInfoReferences>\n");
    xmlSecPtrListDebugXmlDump(&(dsigCtx->signedInfoReferences), output);
    fprintf(output, "</SignedInfoReferences>\n");

    fprintf(output, "<ManifestReferences>\n");
    xmlSecPtrListDebugXmlDump(&(dsigCtx->manifestReferences), output);
    fprintf(output, "</ManifestReferences>\n");

    if((dsigCtx->result != NULL) && (xmlSecBufferGetData(dsigCtx->result) != NULL)) {
        fprintf(output, "<Result>\n");
        xmlSecBufferDebugHexDump(dsigCtx->result, output);
        fprintf(output, "\n</Result>\n");
    }
    if(((dsigCtx->flags & XMLSEC_DSIG_FLAGS_STORE_SIGNATURE) != 0) &&
       (xmlSecDSigCtxGetPreSignBuffer(dsigCtx) != NULL) &&
       (xmlSecBufferGetData(xmlSecDSigCtxGetPreSignBuffer(dsigCtx)) != NULL)) {

        fprintf(output, "<PreSignData>\n");
        xmlSecBufferDebugHexDump(xmlSecDSigCtxGetPreSignBuffer(dsigCtx), output);
        fprintf(output, "\n</PreSignData>\n");
    }

    if(dsigCtx->operation == xmlSecTransformOperationSign) {
        fprintf(output, "</SignatureContext>\n");
    } else if(dsigCtx->operation == xmlSecTransformOperationVerify) {
        fprintf(output, "</VerificationContext>\n");
    } else {
        fprintf(output, "</UnknownContext>\n");
    }
}

/******************************************************************************
 *
 * xmlSecDSigReferenceCtx
 *
 *****************************************************************************/
/**
 * @brief Creates a dsig:Reference processing context.
 * @details Creates new &lt;dsig:Reference/&gt; element processing context. Caller is responsible
 * for destroying the returned context by calling #xmlSecDSigReferenceCtxDestroy
 * function.
 *
 * @param dsigCtx the pointer to parent &lt;dsig:Signature/&gt; node processing context.
 * @param origin the reference origin (&lt;dsig:SignedInfo/&gt; or &lt;dsig:Manifest/&gt; node).
 * @return pointer to newly created context or NULL if an error occurs.
 */
xmlSecDSigReferenceCtxPtr
xmlSecDSigReferenceCtxCreate(xmlSecDSigCtxPtr dsigCtx, xmlSecDSigReferenceOrigin origin) {
    xmlSecDSigReferenceCtxPtr dsigRefCtx;
    int ret;

    xmlSecAssert2(dsigCtx != NULL, NULL);

    dsigRefCtx = (xmlSecDSigReferenceCtxPtr) xmlMalloc(sizeof(xmlSecDSigReferenceCtx));
    if(dsigRefCtx == NULL) {
        xmlSecMallocError(sizeof(xmlSecDSigReferenceCtx), NULL);
        return(NULL);
    }

    ret = xmlSecDSigReferenceCtxInitialize(dsigRefCtx, dsigCtx, origin);
    if(ret < 0) {
        xmlSecInternalError("xmlSecDSigReferenceCtxInitialize", NULL);
        xmlSecDSigReferenceCtxDestroy(dsigRefCtx);
        return(NULL);
    }
    return(dsigRefCtx);
}

/**
 * @brief Destroys a dsig:Reference processing context.
 * @details Destroy context object created with #xmlSecDSigReferenceCtxCreate function.
 * @param dsigRefCtx the pointer to &lt;dsig:Reference/&gt; element processing context.
 */
void
xmlSecDSigReferenceCtxDestroy(xmlSecDSigReferenceCtxPtr dsigRefCtx) {
    xmlSecAssert(dsigRefCtx != NULL);

    xmlSecDSigReferenceCtxFinalize(dsigRefCtx);
    xmlFree(dsigRefCtx);
}

/**
 * @brief Initializes a dsig:Reference processing context.
 * @details Initializes new &lt;dsig:Reference/&gt; element processing context. Caller is responsible
 * for cleaning up the returned context by calling #xmlSecDSigReferenceCtxFinalize
 * function.
 *
 * @param dsigRefCtx the pointer to &lt;dsig:Reference/&gt; element processing context.
 * @param dsigCtx the pointer to parent &lt;dsig:Signature/&gt; node processing context.
 * @param origin the reference origin (&lt;dsig:SignedInfo/&gt; or &lt;dsig:Manifest/&gt; node).
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecDSigReferenceCtxInitialize(
    xmlSecDSigReferenceCtxPtr dsigRefCtx,
    xmlSecDSigCtxPtr dsigCtx,
    xmlSecDSigReferenceOrigin origin
) {
    int ret;

    xmlSecAssert2(dsigCtx != NULL, -1);
    xmlSecAssert2(dsigRefCtx != NULL, -1);

    /* Same unwinding convention as #xmlSecDSigCtxInitialize(): failures return
     * here and are cleaned up by the caller through Destroy -> Finalize, which
     * tolerates the partially initialized state produced by the memset() below. */
    memset(dsigRefCtx, 0, sizeof(xmlSecDSigReferenceCtx));

    dsigRefCtx->dsigCtx = dsigCtx;
    dsigRefCtx->origin = origin;
    dsigRefCtx->userData = dsigCtx->userData;

    /* initialize the reference transform context */
    ret = xmlSecTransformCtxInitialize(&(dsigRefCtx->transformCtx));
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxInitialize", NULL);
        return(-1);
    }

    /* inherit the application's transform context settings */
    ret = xmlSecTransformCtxCopyUserPref(&(dsigRefCtx->transformCtx), &(dsigCtx->transformCtx));
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxCopyUserPref", NULL);
        return(-1);
    }

    /* re-apply the per-reference settings: replace the enabled transforms
     * copied from the signature context with the per-reference ones */
    if(dsigRefCtx->transformCtx.enabledTransforms != NULL) {
        xmlSecPtrHashSetDestroy(dsigRefCtx->transformCtx.enabledTransforms);
        dsigRefCtx->transformCtx.enabledTransforms = NULL;
    }
    if(dsigCtx->enabledReferenceTransforms != NULL) {
        dsigRefCtx->transformCtx.enabledTransforms =
            xmlSecPtrHashSetDuplicate(dsigCtx->enabledReferenceTransforms);
        if(dsigRefCtx->transformCtx.enabledTransforms == NULL) {
            xmlSecInternalError("xmlSecPtrHashSetDuplicate(enabledReferenceTransforms)", NULL);
            return(-1);
        }
    }
    dsigRefCtx->transformCtx.preExecCallback = dsigCtx->referencePreExecuteCallback;
    dsigRefCtx->transformCtx.enabledUris = dsigCtx->enabledReferenceUris;
    dsigRefCtx->transformCtx.userData = dsigCtx->userData;

    if((dsigCtx->flags & XMLSEC_DSIG_FLAGS_USE_VISA3D_HACK) != 0) {
        dsigRefCtx->transformCtx.flags |= XMLSEC_TRANSFORMCTX_FLAGS_USE_VISA3D_HACK;
    }
    if((dsigCtx->flags & XMLSEC_DSIG_FLAGS_USE_ASN1_SIGNATURE_VALUES) != 0) {
        dsigRefCtx->transformCtx.flags |= XMLSEC_TRANSFORMCTX_FLAGS_SUPPORT_ASN1_SIGNATURE_VALUES;
    }
    if((dsigCtx->flags & XMLSEC_DSIG_FLAGS_RELATIONSHIP_LEGACY) != 0) {
        dsigRefCtx->transformCtx.flags |= XMLSEC_TRANSFORMCTX_FLAGS_RELATIONSHIP_LEGACY;
    }
    if((dsigCtx->flags & XMLSEC_DSIG_FLAGS_ALLOW_EMPTY_INPUT) != 0) {
        dsigRefCtx->transformCtx.flags |= XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT;
    }
    return(0);
}

/**
 * @brief Cleans up a dsig:Reference processing context.
 * @details Cleans up context object initialized with #xmlSecDSigReferenceCtxInitialize function.
 * @param dsigRefCtx the pointer to &lt;dsig:Reference/&gt; element processing context.
 */
void
xmlSecDSigReferenceCtxFinalize(xmlSecDSigReferenceCtxPtr dsigRefCtx) {
    xmlSecAssert(dsigRefCtx != NULL);

    xmlSecTransformCtxFinalize(&(dsigRefCtx->transformCtx));
    if(dsigRefCtx->id != NULL) {
        xmlFree(dsigRefCtx->id);
    }
    if(dsigRefCtx->uri != NULL) {
        xmlFree(dsigRefCtx->uri);
    }
    if(dsigRefCtx->type != NULL) {
        xmlFree(dsigRefCtx->type);
    }
    memset(dsigRefCtx, 0, sizeof(xmlSecDSigReferenceCtx));
}

/**
 * @brief Gets the user data pointer of a dsig:Reference processing context.
 * @param dsigRefCtx the pointer to &lt;dsig:Reference/&gt; element processing context.
 * @return the user data pointer set with #xmlSecDSigReferenceCtxSetUserData,
 * or NULL.
 */
void*
xmlSecDSigReferenceCtxGetUserData(xmlSecDSigReferenceCtxPtr dsigRefCtx) {
    xmlSecAssert2(dsigRefCtx != NULL, NULL);

    return(dsigRefCtx->userData);
}

/**
 * @brief Sets the user data pointer of a dsig:Reference processing context.
 * @details The library does not modify the pointed-to data and does not take
 * ownership of the pointer. A fresh context inherits the user data pointer
 * of its parent &lt;dsig:Signature/&gt; processing context.
 * @param dsigRefCtx the pointer to &lt;dsig:Reference/&gt; element processing context.
 * @param userData the pointer to user data.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecDSigReferenceCtxSetUserData(xmlSecDSigReferenceCtxPtr dsigRefCtx, void* userData) {
    xmlSecAssert2(dsigRefCtx != NULL, -1);

    dsigRefCtx->userData = userData;
    return(0);
}

/**
 * @brief Gets the reference origin of a dsig:Reference processing context.
 * @param dsigRefCtx the pointer to &lt;dsig:Reference/&gt; element processing context.
 * @return the reference origin set with #xmlSecDSigReferenceCtxSetOrigin or
 * passed to #xmlSecDSigReferenceCtxCreate.
 */
xmlSecDSigReferenceOrigin
xmlSecDSigReferenceCtxGetOrigin(xmlSecDSigReferenceCtxPtr dsigRefCtx) {
    xmlSecAssert2(dsigRefCtx != NULL, xmlSecDSigReferenceOriginSignedInfo);

    return(dsigRefCtx->origin);
}

/**
 * @brief Sets the reference origin of a dsig:Reference processing context.
 * @details Set before #xmlSecDSigReferenceCtxProcessNode: the origin selects
 * which pre-digest store flag (see #XMLSEC_DSIG_FLAGS_STORE_SIGNEDINFO_REFERENCES
 * and #XMLSEC_DSIG_FLAGS_STORE_MANIFEST_REFERENCES) applies to this reference.
 * @param dsigRefCtx the pointer to &lt;dsig:Reference/&gt; element processing context.
 * @param origin the reference origin (&lt;dsig:SignedInfo/&gt; or &lt;dsig:Manifest/&gt;).
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecDSigReferenceCtxSetOrigin(xmlSecDSigReferenceCtxPtr dsigRefCtx,
                                xmlSecDSigReferenceOrigin origin) {
    xmlSecAssert2(dsigRefCtx != NULL, -1);

    dsigRefCtx->origin = origin;
    return(0);
}

/**
 * @brief Gets the transforms processing context of a dsig:Reference processing
 * context.
 * @details The returned context is embedded in @p dsigRefCtx and owned by it:
 * do not destroy or finalize it. Its address is stable until @p dsigRefCtx is
 * finalized or destroyed, and its subfields can be modified directly (see
 * #xmlSecDSigReferenceCtxSetTransformCtx() for copying user settings from
 * another context instead).
 * @param dsigRefCtx the pointer to &lt;dsig:Reference/&gt; element processing context.
 * @return the pointer to the transform context, or NULL if an error occurs.
 */
xmlSecTransformCtxPtr
xmlSecDSigReferenceCtxGetTransformCtx(xmlSecDSigReferenceCtxPtr dsigRefCtx) {
    xmlSecAssert2(dsigRefCtx != NULL, NULL);

    return(&(dsigRefCtx->transformCtx));
}

/**
 * @brief Copies user settings from another transform context into the
 * transforms processing context of a dsig:Reference processing context.
 * @details The user settings are copied with
 * #xmlSecTransformCtxCopyUserPref(): ownership of @p transformCtx is not
 * transferred, the embedded transform context keeps its address, and its
 * transform chain and result are not copied.
 * @param dsigRefCtx the pointer to &lt;dsig:Reference/&gt; element processing context.
 * @param transformCtx the source transform context.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecDSigReferenceCtxSetTransformCtx(xmlSecDSigReferenceCtxPtr dsigRefCtx,
                                      xmlSecTransformCtxPtr transformCtx) {
    xmlSecAssert2(dsigRefCtx != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    return(xmlSecTransformCtxCopyUserPref(&(dsigRefCtx->transformCtx), transformCtx));
}

/**
 * @brief Gets the digest transform of a dsig:Reference processing context.
 * @details The returned transform is owned by the transform context of @p
 * dsigRefCtx; do not destroy it. It is populated by
 * #xmlSecDSigReferenceCtxProcessNode.
 * @param dsigRefCtx the pointer to &lt;dsig:Reference/&gt; element processing context.
 * @return the pointer to the digest transform, or NULL if none is set.
 */
xmlSecTransformPtr
xmlSecDSigReferenceCtxGetDigestMethod(xmlSecDSigReferenceCtxPtr dsigRefCtx) {
    xmlSecAssert2(dsigRefCtx != NULL, NULL);

    return(dsigRefCtx->digestMethod);
}

/**
 * @brief Gets the digest result buffer of a dsig:Reference processing context.
 * @details The returned buffer is owned by @p dsigRefCtx and becomes invalid
 * when the context is finalized or destroyed.
 * @param dsigRefCtx the pointer to &lt;dsig:Reference/&gt; element processing context.
 * @return the pointer to the digest result buffer, or NULL if there is none.
 */
xmlSecBufferPtr
xmlSecDSigReferenceCtxGetResult(xmlSecDSigReferenceCtxPtr dsigRefCtx) {
    xmlSecAssert2(dsigRefCtx != NULL, NULL);

    return(dsigRefCtx->result);
}

/**
 * @brief Gets the &lt;dsig:Reference/&gt; processing status of a context.
 * @param dsigRefCtx the pointer to &lt;dsig:Reference/&gt; element processing context.
 * @return the processing status.
 */
xmlSecDSigStatus
xmlSecDSigReferenceCtxGetStatus(xmlSecDSigReferenceCtxPtr dsigRefCtx) {
    xmlSecAssert2(dsigRefCtx != NULL, xmlSecDSigStatusUnknown);

    return(dsigRefCtx->status);
}

/**
 * @brief Gets the Id attribute of the &lt;dsig:Reference/&gt; node of a context.
 * @details The returned string is owned by @p dsigRefCtx and becomes invalid
 * when the context is finalized or destroyed.
 * @param dsigRefCtx the pointer to &lt;dsig:Reference/&gt; element processing context.
 * @return the Id attribute value, or NULL if there is none.
 */
const xmlChar*
xmlSecDSigReferenceCtxGetId(xmlSecDSigReferenceCtxPtr dsigRefCtx) {
    xmlSecAssert2(dsigRefCtx != NULL, NULL);

    return(dsigRefCtx->id);
}

/**
 * @brief Gets the URI attribute of the &lt;dsig:Reference/&gt; node of a context.
 * @details The returned string is owned by @p dsigRefCtx and becomes invalid
 * when the context is finalized or destroyed.
 * @param dsigRefCtx the pointer to &lt;dsig:Reference/&gt; element processing context.
 * @return the URI attribute value, or NULL if there is none.
 */
const xmlChar*
xmlSecDSigReferenceCtxGetUri(xmlSecDSigReferenceCtxPtr dsigRefCtx) {
    xmlSecAssert2(dsigRefCtx != NULL, NULL);

    return(dsigRefCtx->uri);
}

/**
 * @brief Gets the Type attribute of the &lt;dsig:Reference/&gt; node of a context.
 * @details The returned string is owned by @p dsigRefCtx and becomes invalid
 * when the context is finalized or destroyed.
 * @param dsigRefCtx the pointer to &lt;dsig:Reference/&gt; element processing context.
 * @return the Type attribute value, or NULL if there is none.
 */
const xmlChar*
xmlSecDSigReferenceCtxGetType(xmlSecDSigReferenceCtxPtr dsigRefCtx) {
    xmlSecAssert2(dsigRefCtx != NULL, NULL);

    return(dsigRefCtx->type);
}

/**
 * @brief Gets the pre-digest buffer for the Reference element.
 * @details Gets the results of &lt;dsig:Reference/&gt; node processing just before digesting
 * (valid only if #XMLSEC_DSIG_FLAGS_STORE_SIGNEDINFO_REFERENCES or
 * #XMLSEC_DSIG_FLAGS_STORE_MANIFEST_REFERENCES flags of signature context
 * are set). The returned buffer is owned by @p dsigRefCtx; do not destroy
 * it, and treat it as read-only: modifying it changes the stored digest
 * input snapshot.
 *
 * @param dsigRefCtx the pointer to &lt;dsig:Reference/&gt; element processing context.
 * @return pointer to the buffer or NULL if an error occurs.
 */
xmlSecBufferPtr
xmlSecDSigReferenceCtxGetPreDigestBuffer(xmlSecDSigReferenceCtxPtr dsigRefCtx) {
    xmlSecAssert2(dsigRefCtx != NULL, NULL);

    return((dsigRefCtx->preDigestMemBufMethod != NULL) ?
            xmlSecTransformMemBufGetBuffer(dsigRefCtx->preDigestMemBufMethod) : NULL);
}

/**
 * @brief Processes a dsig:Reference element.
 * @details The Reference Element (http://www.w3.org/TR/xmldsig-core/#sec-Reference)
 *
 * Reference is an element that may occur one or more times. It specifies
 * a digest algorithm and digest value, and optionally an identifier of the
 * object being signed, the type of the object, and/or a list of transforms
 * to be applied prior to digesting. The identification (URI) and transforms
 * describe how the digested content (i.e., the input to the digest method)
 * was created. The Type attribute facilitates the processing of referenced
 * data. For example, while this specification makes no requirements over
 * external data, an application may wish to signal that the referent is a
 * Manifest. An optional ID attribute permits a Reference to be referenced
 * from elsewhere.
 *
 * @param dsigRefCtx the pointer to &lt;dsig:Reference/&gt; element processing context.
 * @param node the pointer to &lt;dsig:Reference/&gt; node.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecDSigReferenceCtxProcessNode(xmlSecDSigReferenceCtxPtr dsigRefCtx, xmlNodePtr node) {
    xmlSecTransformCtxPtr transformCtx;
    xmlNodePtr digestValueNode = NULL;
    xmlNodePtr cur;
    xmlAttrPtr attr;
    int ret;

    xmlSecAssert2(dsigRefCtx != NULL, -1);
    xmlSecAssert2(dsigRefCtx->dsigCtx != NULL, -1);
    xmlSecAssert2(dsigRefCtx->digestMethod == NULL, -1);
    xmlSecAssert2(dsigRefCtx->preDigestMemBufMethod == NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(node->doc != NULL, -1);

    transformCtx = &(dsigRefCtx->transformCtx);

    /* Read attributes first. All three are optional and unqualified per the
     * XML Signature schema */
    attr = xmlHasNsProp(node, xmlSecAttrURI, NULL);
    if((attr != NULL) && (attr->type == XML_ATTRIBUTE_NODE) && (attr->children != NULL)) {
        dsigRefCtx->uri = xmlNodeListGetString(attr->doc, attr->children, 1);
        if(dsigRefCtx->uri == NULL) {
            xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(node));
            return(-1);
        }
    }

    attr = xmlHasNsProp(node, xmlSecAttrId, NULL);
    if((attr != NULL) && (attr->type == XML_ATTRIBUTE_NODE) && (attr->children != NULL)) {
        dsigRefCtx->id = xmlNodeListGetString(attr->doc, attr->children, 1);
        if(dsigRefCtx->id == NULL) {
            xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(node));
            return(-1);
        }
    }

    attr = xmlHasNsProp(node, xmlSecAttrType, NULL);
    if((attr != NULL) && (attr->type == XML_ATTRIBUTE_NODE) && (attr->children != NULL)) {
        dsigRefCtx->type = xmlNodeListGetString(attr->doc, attr->children, 1);
        if(dsigRefCtx->type == NULL) {
            xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(node));
            return(-1);
        }
    }

    /* set start URI (and check that it is enabled!) */
    ret = xmlSecTransformCtxSetUri(transformCtx, dsigRefCtx->uri, node);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecTransformCtxSetUri", NULL,
            "uri=%s", xmlSecErrorsSafeString(dsigRefCtx->uri));
        return(-1);
    }

    /* first is optional Transforms node */
    cur  = xmlSecGetNextElementNode(node->children);
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeTransforms, xmlSecDSigNs))) {
        ret = xmlSecTransformCtxNodesListRead(transformCtx,
                                        cur, xmlSecTransformUsageDSigTransform);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecTransformCtxNodesListRead", NULL,
                "node=%s", xmlSecErrorsSafeString(xmlSecNodeGetName(cur)));
            return(-1);
        }

        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* insert membuf if requested */
    if(((dsigRefCtx->origin == xmlSecDSigReferenceOriginSignedInfo) &&
        ((dsigRefCtx->dsigCtx->flags & XMLSEC_DSIG_FLAGS_STORE_SIGNEDINFO_REFERENCES) != 0)) ||
       ((dsigRefCtx->origin == xmlSecDSigReferenceOriginManifest) &&
        ((dsigRefCtx->dsigCtx->flags & XMLSEC_DSIG_FLAGS_STORE_MANIFEST_REFERENCES) != 0))) {

        /* preDigestMemBufMethod is known to be NULL: checked at the function entry */
        dsigRefCtx->preDigestMemBufMethod = xmlSecTransformCtxCreateAndAppend(
            transformCtx,
            xmlSecTransformMemBufId
        );
        if(dsigRefCtx->preDigestMemBufMethod == NULL) {
            xmlSecInternalError("xmlSecTransformCtxCreateAndAppend(xmlSecTransformMemBufId)", NULL);
            return(-1);
        }
    }

    /* next node is required DigestMethod. */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeDigestMethod, xmlSecDSigNs))) {
        dsigRefCtx->digestMethod = xmlSecTransformCtxNodeRead(&(dsigRefCtx->transformCtx),
                                        cur, xmlSecTransformUsageDigestMethod);
        if(dsigRefCtx->digestMethod == NULL) {
            xmlSecInternalError("xmlSecTransformCtxNodeRead", xmlSecNodeGetName(cur));
            return(-1);
        }

        cur = xmlSecGetNextElementNode(cur->next);
    } else if(dsigRefCtx->dsigCtx->defDigestMethodId != xmlSecTransformIdUnknown) {
        /* the dsig spec does require the DigestMethod node
         * to be present but in some cases the application might decide to
         * minimize traffic */
        dsigRefCtx->digestMethod = xmlSecTransformCtxCreateAndAppend(&(dsigRefCtx->transformCtx), dsigRefCtx->dsigCtx->defDigestMethodId);
        if(dsigRefCtx->digestMethod == NULL) {
            xmlSecInternalError("xmlSecTransformCtxCreateAndAppend", NULL);
            return(-1);
        }
    } else {
        /* if digest method is not specified in the template and not specified in
         * the dsig context then it's an error.
         */
        xmlSecInvalidNodeError(cur, xmlSecNodeDigestMethod, NULL);
        return(-1);
    }
    dsigRefCtx->digestMethod->operation = dsigRefCtx->dsigCtx->operation;

    /* last node is required DigestValue */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeDigestValue, xmlSecDSigNs))) {
        digestValueNode = cur;
        cur = xmlSecGetNextElementNode(cur->next);
    } else {
        xmlSecInvalidNodeError(cur, xmlSecNodeDigestValue, NULL);
        return(-1);
    }

    /* if we have something else then it's an error */
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }

    /* if we need to write result to xml node then we need base64 encode result */
    if(dsigRefCtx->dsigCtx->operation == xmlSecTransformOperationSign) {
        xmlSecTransformPtr base64Encode;

        /* we need to add base64 encode transform */
        base64Encode = xmlSecTransformCtxCreateAndAppend(transformCtx, xmlSecTransformBase64Id);
        if(base64Encode == NULL) {
            xmlSecInternalError("xmlSecTransformCtxCreateAndAppend", NULL);
            return(-1);
        }
        base64Encode->operation = xmlSecTransformOperationEncode;
    }

    /* finally get transform results */
    ret = xmlSecTransformCtxExecute(transformCtx, node->doc);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxExecute", NULL);
        return(-1);
    }
    dsigRefCtx->result = transformCtx->result;

    if(dsigRefCtx->dsigCtx->operation == xmlSecTransformOperationSign) {
        xmlSecByte* outBuf;
        xmlSecSize outSize;
        int outLen;

        if((dsigRefCtx->result == NULL) || (xmlSecBufferIsEmpty(dsigRefCtx->result) == 1)) {
            xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_RESULT, NULL, NULL);
            return(-1);
        }

        /* write the digest result to xml */
        outBuf = xmlSecBufferGetData(dsigRefCtx->result);
        outSize = xmlSecBufferGetSize(dsigRefCtx->result);
        XMLSEC_SAFE_CAST_SIZE_TO_INT(outSize, outLen, return(-1), NULL);
        ret = xmlSecNodeSetContentLen(digestValueNode, outBuf, outLen);
        if(ret < 0) {
            return(-1);
        }

        /* set success status and we are done */
        dsigRefCtx->status = xmlSecDSigStatusSucceeded;
    } else {
        /* verify DigestValue node content */
        ret = xmlSecTransformVerifyNodeContent(dsigRefCtx->digestMethod,
                            digestValueNode, transformCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformVerifyNodeContent", NULL);
            return(-1);
        }

        /* set status and we are done */
        if(dsigRefCtx->digestMethod->status == xmlSecTransformStatusOk) {
            dsigRefCtx->status = xmlSecDSigStatusSucceeded;
        } else {
            dsigRefCtx->status = xmlSecDSigStatusInvalid;
        }
    }

    return(0);
}

/**
 * @brief Prints debug information about the reference context.
 * @details Prints debug information about @p dsigRefCtx to @p output.
 * @param dsigRefCtx the pointer to &lt;dsig:Reference/&gt; element processing context.
 * @param output the pointer to output FILE.
 */
void
xmlSecDSigReferenceCtxDebugDump(xmlSecDSigReferenceCtxPtr dsigRefCtx, FILE* output) {
    xmlSecAssert(dsigRefCtx != NULL);
    xmlSecAssert(dsigRefCtx->dsigCtx != NULL);
    xmlSecAssert(output != NULL);

    if(dsigRefCtx->dsigCtx->operation == xmlSecTransformOperationSign) {
        fprintf(output, "= REFERENCE CALCULATION CONTEXT\n");
    } else if(dsigRefCtx->dsigCtx->operation == xmlSecTransformOperationVerify) {
        fprintf(output, "= REFERENCE VERIFICATION CONTEXT\n");
    } else {
        fprintf(output, "= UNKNOWN CONTEXT\n");
    }
    fprintf(output, "== Status: %s\n", xmlSecDSigCtxGetStatusString(dsigRefCtx->status));

    if(dsigRefCtx->id != NULL) {
        fprintf(output, "== Id: \"%s\"\n", (const char*)dsigRefCtx->id);
    }
    if(dsigRefCtx->uri != NULL) {
        fprintf(output, "== URI: \"%s\"\n", (const char*)dsigRefCtx->uri);
    }
    if(dsigRefCtx->type != NULL) {
        fprintf(output, "== Type: \"%s\"\n", (const char*)dsigRefCtx->type);
    }

    fprintf(output, "== Reference Transform Ctx:\n");
    xmlSecTransformCtxDebugDump(&(dsigRefCtx->transformCtx), output);

    if(dsigRefCtx->digestMethod != NULL) {
        fprintf(output, "== Digest Method:\n");
        xmlSecTransformDebugDump(dsigRefCtx->digestMethod, output);
    }

    if((dsigRefCtx->result != NULL) &&
       (xmlSecBufferGetData(dsigRefCtx->result) != NULL)) {

        fprintf(output, "== Result - start buffer:\n");
        xmlSecBufferDebugHexDump(dsigRefCtx->result, output);
        fprintf(output, "\n== Result - end buffer:\n");
    }

    if((xmlSecDSigReferenceCtxGetPreDigestBuffer(dsigRefCtx) != NULL) &&
       (xmlSecBufferGetData(xmlSecDSigReferenceCtxGetPreDigestBuffer(dsigRefCtx)) != NULL)) {

        fprintf(output, "== PreDigest data - start buffer:\n");
        xmlSecBufferDebugHexDump(xmlSecDSigReferenceCtxGetPreDigestBuffer(dsigRefCtx), output);
        fprintf(output, "\n== PreDigest data - end buffer:\n");
    }
}

/**
 * @brief Prints debug information about the reference context in XML format.
 * @details Prints debug information about @p dsigRefCtx to @p output in XML format.
 * @param dsigRefCtx the pointer to &lt;dsig:Reference/&gt; element processing context.
 * @param output the pointer to output FILE.
 */
void
xmlSecDSigReferenceCtxDebugXmlDump(xmlSecDSigReferenceCtxPtr dsigRefCtx, FILE* output) {
    xmlSecAssert(dsigRefCtx != NULL);
    xmlSecAssert(dsigRefCtx->dsigCtx != NULL);
    xmlSecAssert(output != NULL);

    if(dsigRefCtx->dsigCtx->operation == xmlSecTransformOperationSign) {
        fprintf(output, "<ReferenceCalculationContext");
    } else if(dsigRefCtx->dsigCtx->operation == xmlSecTransformOperationVerify) {
        fprintf(output, "<ReferenceVerificationContext");
    } else {
        fprintf(output, "<UnknownContext");
    }
    fprintf(output, " status=\"%s\"", xmlSecDSigCtxGetStatusString(dsigRefCtx->status));
    fprintf(output, ">\n");

    fprintf(output, "<Id>");
    xmlSecPrintXmlString(output, dsigRefCtx->id);
    fprintf(output, "</Id>\n");

    fprintf(output, "<URI>");
    xmlSecPrintXmlString(output, dsigRefCtx->uri);
    fprintf(output, "</URI>\n");

    fprintf(output, "<Type>");
    xmlSecPrintXmlString(output, dsigRefCtx->type);
    fprintf(output, "</Type>\n");

    fprintf(output, "<ReferenceTransformCtx>\n");
    xmlSecTransformCtxDebugXmlDump(&(dsigRefCtx->transformCtx), output);
    fprintf(output, "</ReferenceTransformCtx>\n");

    if(dsigRefCtx->digestMethod != NULL) {
        fprintf(output, "<DigestMethod>\n");
        xmlSecTransformDebugXmlDump(dsigRefCtx->digestMethod, output);
        fprintf(output, "</DigestMethod>\n");
    }

    if((dsigRefCtx->result != NULL) && (xmlSecBufferGetData(dsigRefCtx->result) != NULL)) {
        fprintf(output, "<Result>");
        xmlSecBufferDebugHexDump(dsigRefCtx->result, output);
        fprintf(output, "</Result>\n");
    }

    if((xmlSecDSigReferenceCtxGetPreDigestBuffer(dsigRefCtx) != NULL) &&
       (xmlSecBufferGetData(xmlSecDSigReferenceCtxGetPreDigestBuffer(dsigRefCtx)) != NULL)) {

        fprintf(output, "<PreDigestData>");
        xmlSecBufferDebugHexDump(xmlSecDSigReferenceCtxGetPreDigestBuffer(dsigRefCtx), output);
        fprintf(output, "</PreDigestData>\n");
    }
    if(dsigRefCtx->dsigCtx->operation == xmlSecTransformOperationSign) {
        fprintf(output, "</ReferenceCalculationContext>\n");
    } else if(dsigRefCtx->dsigCtx->operation == xmlSecTransformOperationVerify) {
        fprintf(output, "</ReferenceVerificationContext>\n");
    } else {
        fprintf(output, "</UnknownContext>\n");
    }
}


/******************************************************************************
 *
 * xmlSecDSigReferenceCtxListKlass
 *
 *****************************************************************************/
/* the list calls these through the xmlSecPtr*ItemMethod types, see xmlSecDSigReferenceCtxListDestroyItem() below */
static void
xmlSecDSigReferenceCtxListDestroyItem(xmlSecPtr ptr) {
    xmlSecDSigReferenceCtxDestroy((xmlSecDSigReferenceCtxPtr)ptr);
}

static void
xmlSecDSigReferenceCtxListDebugDumpItem(xmlSecPtr ptr, FILE* output) {
    xmlSecDSigReferenceCtxDebugDump((xmlSecDSigReferenceCtxPtr)ptr, output);
}

static void
xmlSecDSigReferenceCtxListDebugXmlDumpItem(xmlSecPtr ptr, FILE* output) {
    xmlSecDSigReferenceCtxDebugXmlDump((xmlSecDSigReferenceCtxPtr)ptr, output);
}

static xmlSecPtrListKlass xmlSecDSigReferenceCtxListKlass = {
    BAD_CAST "dsig-reference-list",
    NULL,                                                               /* xmlSecPtrDuplicateItemMethod duplicateItem; */
    xmlSecDSigReferenceCtxListDestroyItem,                              /* xmlSecPtrDestroyItemMethod destroyItem; */
    xmlSecDSigReferenceCtxListDebugDumpItem,                            /* xmlSecPtrDebugDumpItemMethod debugDumpItem; */
    xmlSecDSigReferenceCtxListDebugXmlDumpItem,                         /* xmlSecPtrDebugDumpItemMethod debugXmlDumpItem; */
};

/**
 * @brief Gets the dsig:Reference processing contexts list klass.
 * @details The &lt;dsig:Reference/&gt; element processing contexts list klass.
 *
 * @return &lt;dsig:Reference/&gt; element processing context list klass.
 */
xmlSecPtrListId
xmlSecDSigReferenceCtxListGetKlass(void) {
    return(&xmlSecDSigReferenceCtxListKlass);
}

#else /* XMLSEC_NO_XMLDSIG */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* XMLSEC_NO_XMLDSIG */
