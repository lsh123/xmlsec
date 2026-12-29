/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_xmlenc
 * @brief XML Encryption support.
 * [XML Encryption](http://www.w3.org/TR/xmlenc-core) implementation.
 */
#include "globals.h"

#ifndef XMLSEC_NO_XMLENC

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <libxml/tree.h>
#include <libxml/parser.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/private.h>
#include <xmlsec/private/base64.h>
#include <xmlsec/buffer.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/keys.h>
#include <xmlsec/private/keys.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/private/keymngr.h>
#include <xmlsec/private/transforms.h>
#include <xmlsec/private/transforms_ctx.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/private/keyinfo.h>
#include <xmlsec/xmlenc.h>
#include <xmlsec/private/xmlenc.h>
#include <xmlsec/errors.h>
#include <xmlsec/private/keydata.h>

#include "cast_helpers.h"
#include "keysdata_helpers.h"
#include "xmlenc_helpers.h"

static int      xmlSecEncCtxEncDataNodeRead             (xmlSecEncCtxPtr encCtx,
                                                         xmlNodePtr node,
                                                         int addBase64IfNeeded);
static int      xmlSecEncCtxEncDataNodeWrite            (xmlSecEncCtxPtr encCtx);
static int      xmlSecEncCtxCipherDataNodeRead          (xmlSecEncCtxPtr encCtx,
                                                         xmlNodePtr node);
static int      xmlSecEncCtxCipherReferenceNodeRead     (xmlSecEncCtxPtr encCtx,
                                                         xmlNodePtr node);

static void     xmlSecEncCtxMarkAsFailed                (xmlSecEncCtxPtr encCtx,
                                                         xmlSecEncFailureReason failureReason);

static xmlSecBufferPtr xmlSecEncCtxEncryptOrDecryptToBuffer     (xmlSecEncCtxPtr encCtx,
                                                                 xmlNodePtr node);

/* The ID attribute in XMLEnc is 'Id' */
static const xmlChar*           xmlSecEncIds[] = { BAD_CAST "Id", NULL };


/**
 * @brief Creates an enc:EncryptedData processing context.
 * @details Creates &lt;enc:EncryptedData/&gt; element processing context.
 * The caller is responsible for destroying returned object by calling
 * #xmlSecEncCtxDestroy function.
 *
 * @param keysMngr the pointer to keys manager.
 * @return pointer to newly allocated context object or NULL if an error
 * occurs.
 */
xmlSecEncCtxPtr
xmlSecEncCtxCreate(xmlSecKeysMngrPtr keysMngr) {
    xmlSecEncCtxPtr encCtx;
    int ret;

    encCtx = (xmlSecEncCtxPtr) xmlMalloc(sizeof(xmlSecEncCtx));
    if(encCtx == NULL) {
        xmlSecMallocError(sizeof(xmlSecEncCtx), NULL);
        return(NULL);
    }

    ret = xmlSecEncCtxInitialize(encCtx, keysMngr);
    if(ret < 0) {
        xmlSecInternalError("xmlSecEncCtxInitialize", NULL);
        xmlSecEncCtxDestroy(encCtx);
        return(NULL);
    }
    return(encCtx);
}

/**
 * @brief Destroys an enc:EncryptedData processing context.
 * @details Destroys context object created with #xmlSecEncCtxCreate function.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 */
void
xmlSecEncCtxDestroy(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert(encCtx != NULL);

    xmlSecEncCtxFinalize(encCtx);
    xmlFree(encCtx);
}

static void
xmlSecEncCtxSetDefaults(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert(encCtx != NULL);

    encCtx->keyInfoReadCtx.mode = xmlSecKeyInfoModeRead;

    /* it's not wise to write a private key :) */
    encCtx->keyInfoWriteCtx.mode = xmlSecKeyInfoModeWrite;
    encCtx->keyInfoWriteCtx.keyReq.keyType = xmlSecKeyDataTypePublic;
}

/**
 * @brief Initializes an enc:EncryptedData processing context.
 * @details Initializes &lt;enc:EncryptedData/&gt; element processing context.
 * The caller is responsible for cleaning it up by calling
 * #xmlSecEncCtxFinalize function. If an error occurs then everything initialized
 * before the error is cleaned up and the caller does not need to call
 * #xmlSecEncCtxFinalize function.
 *
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @param keysMngr the pointer to keys manager.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecEncCtxInitialize(xmlSecEncCtxPtr encCtx, xmlSecKeysMngrPtr keysMngr) {
    int ret;

    xmlSecAssert2(encCtx != NULL, -1);

    memset(encCtx, 0, sizeof(xmlSecEncCtx));

    /* initialize key info */
    ret = xmlSecKeyInfoCtxInitialize(&(encCtx->keyInfoReadCtx), keysMngr);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoCtxInitialize", NULL);
        return(-1);
    }

    ret = xmlSecKeyInfoCtxInitialize(&(encCtx->keyInfoWriteCtx), keysMngr);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoCtxInitialize", NULL);
        xmlSecKeyInfoCtxFinalize(&(encCtx->keyInfoReadCtx));
        return(-1);
    }

    /* initialize transforms encCtx */
    ret = xmlSecTransformCtxInitialize(&(encCtx->transformCtx));
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxInitialize", NULL);
        xmlSecKeyInfoCtxFinalize(&(encCtx->keyInfoWriteCtx));
        xmlSecKeyInfoCtxFinalize(&(encCtx->keyInfoReadCtx));
        return(-1);
    }

    xmlSecEncCtxSetDefaults(encCtx);
    return(0);
}

/**
 * @brief Cleans up @p encCtx object.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 */
void
xmlSecEncCtxFinalize(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert(encCtx != NULL);

    xmlSecEncCtxReset(encCtx);

    xmlSecTransformCtxFinalize(&(encCtx->transformCtx));
    xmlSecKeyInfoCtxFinalize(&(encCtx->keyInfoReadCtx));
    xmlSecKeyInfoCtxFinalize(&(encCtx->keyInfoWriteCtx));

    memset(encCtx, 0, sizeof(xmlSecEncCtx));
}

/**
 * @brief Resets the context, keeping user settings.
 * @details Resets @p encCtx object, user settings are not touched.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 */
void
xmlSecEncCtxReset(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert(encCtx != NULL);

    xmlSecTransformCtxReset(&(encCtx->transformCtx));
    xmlSecKeyInfoCtxReset(&(encCtx->keyInfoReadCtx));
    xmlSecKeyInfoCtxReset(&(encCtx->keyInfoWriteCtx));

    encCtx->operation           = xmlSecTransformOperationNone;
    encCtx->result              = NULL;
    encCtx->resultBase64Encoded = 0;
    encCtx->resultReplaced      = 0;
    encCtx->encMethod           = NULL;
    encCtx->failureReason       = xmlSecEncFailureReasonUnknown;

    /* when XMLSEC_ENC_FLAGS_RETURN_REPLACED_NODE is set, the replaced nodes are left
     * in the context for the application to inspect; the context owns them and this is
     * the only place releasing them */
    if (encCtx->replacedNodeList != NULL) {
        xmlFreeNodeList(encCtx->replacedNodeList);
        encCtx->replacedNodeList = NULL;
    }

    if(encCtx->encKey != NULL) {
        xmlSecKeyDestroy(encCtx->encKey);
        encCtx->encKey = NULL;
    }

    if(encCtx->id != NULL) {
        xmlFree(encCtx->id);
        encCtx->id = NULL;
    }

    if(encCtx->type != NULL) {
        xmlFree(encCtx->type);
        encCtx->type = NULL;
    }

    if(encCtx->mimeType != NULL) {
        xmlFree(encCtx->mimeType);
        encCtx->mimeType = NULL;
    }

    if(encCtx->encoding != NULL) {
        xmlFree(encCtx->encoding);
        encCtx->encoding = NULL;
    }

    if(encCtx->recipient != NULL) {
        xmlFree(encCtx->recipient);
        encCtx->recipient = NULL;
    }

    if(encCtx->carriedKeyName != NULL) {
        xmlFree(encCtx->carriedKeyName);
        encCtx->carriedKeyName = NULL;
    }

    encCtx->encDataNode = encCtx->encMethodNode =
    encCtx->keyInfoNode = encCtx->cipherValueNode = NULL;

    xmlSecEncCtxSetDefaults(encCtx);
}

/**
 * @brief Copies user preferences from src to dst context.
 * @details Copies user preferences from @p src context to @p dst context.
 * @param dst the pointer to destination context.
 * @param src the pointer to source context.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecEncCtxCopyUserPref(xmlSecEncCtxPtr dst, xmlSecEncCtxPtr src) {
    int ret;

    xmlSecAssert2(dst != NULL, -1);
    xmlSecAssert2(src != NULL, -1);

    dst->userData       = src->userData;
    dst->flags          = src->flags;
    dst->flags2         = src->flags2;
    dst->defEncMethodId = src->defEncMethodId;
    dst->mode           = src->mode;

    ret = xmlSecTransformCtxCopyUserPref(&(dst->transformCtx), &(src->transformCtx));
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxCopyUserPref", NULL);
        return(-1);
    }

    ret = xmlSecKeyInfoCtxCopyUserPref(&(dst->keyInfoReadCtx), &(src->keyInfoReadCtx));
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoCtxCopyUserPref", NULL);
        return(-1);
    }

    ret = xmlSecKeyInfoCtxCopyUserPref(&(dst->keyInfoWriteCtx), &(src->keyInfoWriteCtx));
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoCtxCopyUserPref", NULL);
        return(-1);
    }

    return(0);
}

/**
 * @brief Gets the user data pointer of an enc:EncryptedData processing context.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the user data pointer set with #xmlSecEncCtxSetUserData, or NULL.
 */
void*
xmlSecEncCtxGetUserData(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, NULL);

    return(encCtx->userData);
}

/**
 * @brief Sets the user data pointer of an enc:EncryptedData processing context.
 * @details The library does not modify the pointed-to data and does not take
 * ownership of the pointer.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @param userData the pointer to user data.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecEncCtxSetUserData(xmlSecEncCtxPtr encCtx, void* userData) {
    xmlSecAssert2(encCtx != NULL, -1);

    encCtx->userData = userData;
    return(0);
}

/**
 * @brief Gets the XML Encryption processing flags of a context.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the flags set with #xmlSecEncCtxSetFlags.
 */
unsigned int
xmlSecEncCtxGetFlags(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, 0);

    return(encCtx->flags);
}

/**
 * @brief Sets the XML Encryption processing flags of a context.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @param flags the XML Encryption processing flags.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecEncCtxSetFlags(xmlSecEncCtxPtr encCtx, unsigned int flags) {
    xmlSecAssert2(encCtx != NULL, -1);

    encCtx->flags = flags;
    return(0);
}

/**
 * @brief Gets the mode of an enc:EncryptedData processing context.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the mode set with #xmlSecEncCtxSetMode.
 */
xmlSecEncCtxMode
xmlSecEncCtxGetMode(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, xmlSecEncCtxModeEncryptedData);

    return(encCtx->mode);
}

/**
 * @brief Sets the mode of an enc:EncryptedData processing context.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @param mode the mode.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecEncCtxSetMode(xmlSecEncCtxPtr encCtx, xmlSecEncCtxMode mode) {
    xmlSecAssert2(encCtx != NULL, -1);

    encCtx->mode = mode;
    return(0);
}

/**
 * @brief Gets the reading key info context of an enc:EncryptedData processing context.
 * @details The returned context is embedded in @p encCtx and owned by it: do
 * not destroy or finalize it. Its address is stable until @p encCtx is
 * finalized or destroyed, and its subfields can be modified directly (see
 * #xmlSecEncCtxSetKeyInfoReadCtx() for copying user preferences from another
 * context instead).
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the pointer to the reading key info context, or NULL if an error occurs.
 */
xmlSecKeyInfoCtxPtr
xmlSecEncCtxGetKeyInfoReadCtx(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, NULL);

    return(&(encCtx->keyInfoReadCtx));
}

/**
 * @brief Copies user preferences from another key info context into the reading
 * key info context of an enc:EncryptedData processing context.
 * @details The user preferences are copied with
 * #xmlSecKeyInfoCtxCopyUserPref(): ownership of @p keyInfoCtx is not
 * transferred, the embedded reading key info context keeps its address, and
 * its mode, operation and key requirements are preserved.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @param keyInfoCtx the source key info context.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecEncCtxSetKeyInfoReadCtx(xmlSecEncCtxPtr encCtx, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(encCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    return(xmlSecKeyInfoCtxCopyUserPref(&(encCtx->keyInfoReadCtx), keyInfoCtx));
}

/**
 * @brief Gets the writing key info context of an enc:EncryptedData processing context.
 * @details The returned context is embedded in @p encCtx and owned by it: do
 * not destroy or finalize it. Its address is stable until @p encCtx is
 * finalized or destroyed, and its subfields can be modified directly (see
 * #xmlSecEncCtxSetKeyInfoWriteCtx() for copying user preferences from another
 * context instead).
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the pointer to the writing key info context, or NULL if an error occurs.
 */
xmlSecKeyInfoCtxPtr
xmlSecEncCtxGetKeyInfoWriteCtx(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, NULL);

    return(&(encCtx->keyInfoWriteCtx));
}

/**
 * @brief Copies user preferences from another key info context into the writing
 * key info context of an enc:EncryptedData processing context.
 * @details The user preferences are copied with
 * #xmlSecKeyInfoCtxCopyUserPref(): ownership of @p keyInfoCtx is not
 * transferred, the embedded writing key info context keeps its address, and
 * its mode, operation and key requirements are preserved.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @param keyInfoCtx the source key info context.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecEncCtxSetKeyInfoWriteCtx(xmlSecEncCtxPtr encCtx, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(encCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    return(xmlSecKeyInfoCtxCopyUserPref(&(encCtx->keyInfoWriteCtx), keyInfoCtx));
}

/**
 * @brief Gets the transforms processing context of an enc:EncryptedData processing context.
 * @details The returned context is embedded in @p encCtx and owned by it: do
 * not destroy or finalize it. Its address is stable until @p encCtx is
 * finalized or destroyed, and its subfields can be modified directly (see
 * #xmlSecEncCtxSetTransformCtx() for copying user settings from another
 * context instead).
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the pointer to the transform context, or NULL if an error occurs.
 */
xmlSecTransformCtxPtr
xmlSecEncCtxGetTransformCtx(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, NULL);

    return(&(encCtx->transformCtx));
}

/**
 * @brief Copies user settings from another transform context into the
 * transforms processing context of an enc:EncryptedData processing context.
 * @details The user settings are copied with
 * #xmlSecTransformCtxCopyUserPref(): ownership of @p transformCtx is not
 * transferred, the embedded transform context keeps its address, and its
 * transform chain and result are not copied.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @param transformCtx the source transform context.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecEncCtxSetTransformCtx(xmlSecEncCtxPtr encCtx, xmlSecTransformCtxPtr transformCtx) {
    xmlSecAssert2(encCtx != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    return(xmlSecTransformCtxCopyUserPref(&(encCtx->transformCtx), transformCtx));
}

/**
 * @brief Gets the default encryption method klass of a context.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the default encryption method klass set with
 * #xmlSecEncCtxSetDefEncMethodId.
 */
xmlSecTransformId
xmlSecEncCtxGetDefEncMethodId(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, xmlSecTransformIdUnknown);

    return(encCtx->defEncMethodId);
}

/**
 * @brief Sets the default encryption method klass of a context.
 * @details The default is used when the &lt;enc:EncryptedData/&gt; node does not
 * specify an &lt;enc:EncryptionMethod/&gt; element.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @param defEncMethodId the default encryption method klass.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecEncCtxSetDefEncMethodId(xmlSecEncCtxPtr encCtx, xmlSecTransformId defEncMethodId) {
    xmlSecAssert2(encCtx != NULL, -1);

    encCtx->defEncMethodId = defEncMethodId;
    return(0);
}

/**
 * @brief Gets the encryption key of an enc:EncryptedData processing context.
 * @details The returned key is owned by @p encCtx; do not destroy it. It is
 * set with #xmlSecEncCtxSetEncKey or obtained from the keys manager during
 * encryption or decryption.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the encryption key, or NULL if no key is set.
 */
xmlSecKeyPtr
xmlSecEncCtxGetEncKey(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, NULL);

    return(encCtx->encKey);
}

/**
 * @brief Sets the encryption key of an enc:EncryptedData processing context.
 * @details The context takes ownership of @p encKey and destroys it when the
 * context is reset, finalized or destroyed (see #xmlSecEncCtxReset,
 * #xmlSecEncCtxFinalize and #xmlSecEncCtxDestroy); a previously set key is
 * destroyed. Set @p encKey to NULL to clear the key.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @param encKey the encryption key.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecEncCtxSetEncKey(xmlSecEncCtxPtr encCtx, xmlSecKeyPtr encKey) {
    xmlSecAssert2(encCtx != NULL, -1);

    if(encCtx->encKey != encKey) {
        if(encCtx->encKey != NULL) {
            xmlSecKeyDestroy(encCtx->encKey);
        }
        encCtx->encKey = encKey;
    }
    return(0);
}

/**
 * @brief Gets the operation (encrypt or decrypt) of an enc:EncryptedData processing context.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the operation set by an encryption or decryption function, or
 * #xmlSecTransformOperationNone before either is called.
 */
xmlSecTransformOperation
xmlSecEncCtxGetOperation(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, xmlSecTransformOperationNone);

    return(encCtx->operation);
}

/**
 * @brief Gets the encrypted/decrypted data buffer of an enc:EncryptedData processing context.
 * @details The returned buffer is owned by @p encCtx; do not destroy it. It
 * becomes invalid when the context is reset, finalized or destroyed.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the pointer to the result buffer, or NULL if there is none.
 */
xmlSecBufferPtr
xmlSecEncCtxGetResult(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, NULL);

    return(encCtx->result);
}

/**
 * @brief Gets whether the result buffer is base64 encoded.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return 1 if the result in #xmlSecEncCtxGetResult is base64 encoded, 0 otherwise.
 */
int
xmlSecEncCtxGetResultBase64Encoded(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, 0);

    return(encCtx->resultBase64Encoded);
}

/**
 * @brief Gets whether the original node was replaced.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return 1 if the original &lt;enc:EncryptedData/&gt; or &lt;enc:EncryptedKey/&gt;
 * node was replaced, 0 otherwise.
 */
int
xmlSecEncCtxGetResultReplaced(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, 0);

    return(encCtx->resultReplaced);
}

/**
 * @brief Gets the first node of the list of replaced nodes.
 * @details The list is populated when the #XMLSEC_ENC_FLAGS_RETURN_REPLACED_NODE
 * flag is set. Every node in the list is owned by @p encCtx; do not free them.
 * The list is freed when the context is reset, finalized or destroyed.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the first node of the list, or NULL if there are no replaced nodes.
 */
xmlNodePtr
xmlSecEncCtxGetReplacedNodeList(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, NULL);

    return(encCtx->replacedNodeList);
}

/**
 * @brief Gets the encryption transform of an enc:EncryptedData processing context.
 * @details The returned transform is owned by the transform context of @p
 * encCtx; do not destroy it. It is populated by an encryption or decryption
 * function.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the pointer to the encryption transform, or NULL if none is set.
 */
xmlSecTransformPtr
xmlSecEncCtxGetEncMethod(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, NULL);

    return(encCtx->encMethod);
}

/**
 * @brief Gets the detailed failure reason of an enc:EncryptedData processing context.
 * @details Check the return value of the encryption or decryption function
 * first.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the failure reason.
 */
xmlSecEncFailureReason
xmlSecEncCtxGetFailureReason(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, xmlSecEncFailureReasonUnknown);

    return(encCtx->failureReason);
}

/**
 * @brief Gets the Id attribute of the &lt;enc:EncryptedData/&gt; or
 * &lt;enc:EncryptedKey/&gt; node of a context.
 * @details The returned string is owned by @p encCtx and becomes invalid
 * when the context is reset, finalized or destroyed.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the Id attribute value, or NULL if there is none.
 */
const xmlChar*
xmlSecEncCtxGetId(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, NULL);

    return(encCtx->id);
}

/**
 * @brief Gets the Type attribute of the &lt;enc:EncryptedData/&gt; or
 * &lt;enc:EncryptedKey/&gt; node of a context.
 * @details The returned string is owned by @p encCtx and becomes invalid
 * when the context is reset, finalized or destroyed.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the Type attribute value, or NULL if there is none.
 */
const xmlChar*
xmlSecEncCtxGetType(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, NULL);

    return(encCtx->type);
}

/**
 * @brief Gets the MimeType attribute of the &lt;enc:EncryptedData/&gt; or
 * &lt;enc:EncryptedKey/&gt; node of a context.
 * @details The returned string is owned by @p encCtx and becomes invalid
 * when the context is reset, finalized or destroyed.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the MimeType attribute value, or NULL if there is none.
 */
const xmlChar*
xmlSecEncCtxGetMimeType(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, NULL);

    return(encCtx->mimeType);
}

/**
 * @brief Gets the Encoding attribute of the &lt;enc:EncryptedData/&gt; or
 * &lt;enc:EncryptedKey/&gt; node of a context.
 * @details The returned string is owned by @p encCtx and becomes invalid
 * when the context is reset, finalized or destroyed.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the Encoding attribute value, or NULL if there is none.
 */
const xmlChar*
xmlSecEncCtxGetEncoding(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, NULL);

    return(encCtx->encoding);
}

/**
 * @brief Gets the Recipient attribute of the &lt;enc:EncryptedKey/&gt; node of a context.
 * @details The returned string is owned by @p encCtx and becomes invalid
 * when the context is reset, finalized or destroyed.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the Recipient attribute value, or NULL if there is none.
 */
const xmlChar*
xmlSecEncCtxGetRecipient(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, NULL);

    return(encCtx->recipient);
}

/**
 * @brief Gets the CarriedKeyName element of the &lt;enc:EncryptedKey/&gt; node of a context.
 * @details The returned string is owned by @p encCtx and becomes invalid
 * when the context is reset, finalized or destroyed.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the CarriedKeyName value, or NULL if there is none.
 */
const xmlChar*
xmlSecEncCtxGetCarriedKeyName(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, NULL);

    return(encCtx->carriedKeyName);
}

/**
 * @brief Gets the &lt;enc:EncryptedData/&gt; or &lt;enc:EncryptedKey/&gt; node of a context.
 * @details The returned node belongs to the document being processed; do not
 * free it. It is populated by an encryption or decryption function.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the pointer to the node, or NULL if none is set.
 */
xmlNodePtr
xmlSecEncCtxGetEncDataNode(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, NULL);

    return(encCtx->encDataNode);
}

/**
 * @brief Gets the &lt;enc:EncryptionMethod/&gt; node of a context.
 * @details The returned node belongs to the document being processed; do not
 * free it. It is populated by an encryption or decryption function.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the pointer to the node, or NULL if none is set.
 */
xmlNodePtr
xmlSecEncCtxGetEncMethodNode(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, NULL);

    return(encCtx->encMethodNode);
}

/**
 * @brief Gets the &lt;dsig:KeyInfo/&gt; node of a context.
 * @details The returned node belongs to the document being processed; do not
 * free it. It is populated by an encryption or decryption function.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the pointer to the node, or NULL if none is set.
 */
xmlNodePtr
xmlSecEncCtxGetKeyInfoNode(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, NULL);

    return(encCtx->keyInfoNode);
}

/**
 * @brief Gets the &lt;enc:CipherValue/&gt; node of a context.
 * @details The returned node belongs to the document being processed; do not
 * free it. It is populated by an encryption or decryption function.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @return the pointer to the node, or NULL if none is set.
 */
xmlNodePtr
xmlSecEncCtxGetCipherValueNode(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, NULL);

    return(encCtx->cipherValueNode);
}

/**
 * @brief Encrypts @p data according to template @p tmpl.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @param tmpl the pointer to &lt;enc:EncryptedData/&gt; template node; it normally contains
 * an &lt;enc:CipherValue/&gt; node which receives the ciphertext. If the template
 * contains an &lt;enc:CipherReference/&gt; node instead then the library does not write
 * to the referenced URI: the encryption still succeeds, the ciphertext is only available
 * in the @p encCtx result buffer (owned by the context and freed when the context is
 * reset, finalized or destroyed) and it is the caller's responsibility to store it at
 * the URI location before the produced document is used by anybody else.
 * @param data the pointer to the binary buffer.
 * @param dataSize the @p data buffer size.
 * @return 0 on success or a negative value if an error occurs (on failure, the XML tree may
 * be left in an inconsistent state with partial content added to the tree).
 */
int
xmlSecEncCtxBinaryEncrypt(
    xmlSecEncCtxPtr encCtx,
    xmlNodePtr tmpl,
    const xmlSecByte* data,
    xmlSecSize dataSize
) {
    int ret;

    xmlSecAssert2(encCtx != NULL, -1);
    xmlSecAssert2(encCtx->result == NULL, -1);
    xmlSecAssert2(tmpl != NULL, -1);
    xmlSecAssert2(tmpl->doc != NULL, -1);
    xmlSecAssert2((data != NULL) || (dataSize == 0), -1);

    /* initialize context and add ID attributes to the list of known ids */
    encCtx->operation = xmlSecTransformOperationEncrypt;
    ret = xmlSecAddIDsWithNs(tmpl->doc, tmpl, xmlSecEncIds, NULL);
    if(ret < 0) {
        xmlSecInternalError("xmlSecAddIDsWithNs", NULL);
        return(-1);
    }

    /* read the template and set encryption method, key, etc. */
    ret = xmlSecEncCtxEncDataNodeRead(encCtx, tmpl, 1); /* add Base64 if needed */
    if(ret < 0) {
        xmlSecInternalError("xmlSecEncCtxEncDataNodeRead", NULL);
        return(-1);
    }

    ret = xmlSecTransformCtxBinaryExecute(&(encCtx->transformCtx), data, dataSize);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecTransformCtxBinaryExecute", NULL, "dataSize=" XMLSEC_SIZE_FMT, dataSize);
        return(-1);
    }

    encCtx->result = encCtx->transformCtx.result;
    xmlSecAssert2(encCtx->result != NULL, -1);

    ret = xmlSecEncCtxEncDataNodeWrite(encCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecEncCtxEncDataNodeWrite", NULL);
        return(-1);
    }
    return(0);
}

/**
 * @brief Encrypts a node according to the template.
 * @details Encrypts @p node according to template @p tmpl. If requested, @p node is replaced
 * with result &lt;enc:EncryptedData/&gt; node.
 *
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @param tmpl the pointer to &lt;enc:EncryptedData/&gt; template node; it normally contains
 * an &lt;enc:CipherValue/&gt; node which receives the ciphertext. If the template
 * contains an &lt;enc:CipherReference/&gt; node instead then the library does not write
 * to the referenced URI: the encryption still succeeds, the ciphertext is only available
 * in the @p encCtx result buffer (owned by the context and freed when the context is
 * reset, finalized or destroyed) and it is the caller's responsibility to store it at
 * the URI location before the produced document is used by anybody else.
 * @param node the pointer to node for encryption.
 * @return 0 on success or a negative value if an error occurs. On error, the state of
 * the @p tmpl is undefined and the caller should not make any assumptions about it.
 * The recommended way is to release it with xmlUnlinkNode(tmpl); xmlFreeNode(tmpl); immediately.
 */
int
xmlSecEncCtxXmlEncrypt(xmlSecEncCtxPtr encCtx, xmlNodePtr tmpl, xmlNodePtr node) {
    xmlOutputBufferPtr output;
    int encTypeElement;
    int ret;

    xmlSecAssert2(encCtx != NULL, -1);
    xmlSecAssert2(encCtx->result == NULL, -1);
    xmlSecAssert2(tmpl != NULL, -1);
    xmlSecAssert2(tmpl->doc != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(node->doc != NULL, -1);

    /* initialize context and add ID attributes to the list of known ids */
    encCtx->operation = xmlSecTransformOperationEncrypt;
    ret = xmlSecAddIDsWithNs(tmpl->doc, tmpl, xmlSecEncIds, NULL);
    if(ret < 0) {
        xmlSecInternalError("xmlSecAddIDsWithNs", NULL);
        return(-1);
    }

    /* read the template and set encryption method, key, etc. */
    ret = xmlSecEncCtxEncDataNodeRead(encCtx, tmpl, 1); /* add Base64 if needed */
    if(ret < 0) {
        xmlSecInternalError("xmlSecEncCtxEncDataNodeRead", NULL);
        return(-1);
    }

    ret = xmlSecTransformCtxPrepare(&(encCtx->transformCtx), xmlSecTransformDataTypeBin);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxPrepare(TypeBin)", NULL);
        return(-1);
    }

    xmlSecAssert2(encCtx->transformCtx.first != NULL, -1);
    output = xmlSecTransformCreateOutputBuffer(encCtx->transformCtx.first, &(encCtx->transformCtx));
    if(output == NULL) {
        xmlSecInternalError("xmlSecTransformCreateOutputBuffer", xmlSecTransformGetName(encCtx->transformCtx.first));
        return(-1);
    }

    /* Push data through; note that xmlNodeDumpOutput() returns void in libxml2, so there is no
     * return value to check here; a serialization failure is recorded in the output buffer
     * and reported by xmlOutputBufferClose() below.
     * The XMLEnc specification (https://www.w3.org/TR/xmlenc-core1/#sec-EncryptedType)
     * declares Type as optional, and notes that "the decryptor will be unable to automatically
     * restore the XML document to its original cleartext form". Hence the XMLSec library
     * requires the Type attribute to be present. */
    if((encCtx->type != NULL) && xmlStrEqual(encCtx->type, xmlSecTypeEncElement)) {
        encTypeElement = 1;

        /* get the content of the node */
        xmlNodeDumpOutput(output, node->doc, node, 0, 0, NULL);
    } else if((encCtx->type != NULL) && xmlStrEqual(encCtx->type, xmlSecTypeEncContent)) {
        xmlNodePtr cur;

        encTypeElement = 0;

        /* get the content of the node's children */
        for(cur = node->children; cur != NULL; cur = cur->next) {
            xmlNodeDumpOutput(output, node->doc, cur, 0, 0, NULL);
        }
    } else {
        xmlSecInvalidStringTypeError("encryption type", encCtx->type,
            "supported encryption type", NULL);
        (void)xmlOutputBufferClose(output);
        return(-1);
    }

    /* close the buffer and flush everything */
    ret = xmlOutputBufferClose(output);
    if(ret < 0) {
        xmlSecXmlError("xmlOutputBufferClose", NULL);
        return(-1);
    }

    encCtx->result = encCtx->transformCtx.result;
    xmlSecAssert2(encCtx->result != NULL, -1);

    ret = xmlSecEncCtxEncDataNodeWrite(encCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecEncCtxEncDataNodeWrite", NULL);
        return(-1);
    }

    /* now we need to update our original document */
    if(encTypeElement == 1) {
        /* check if we need to return the replaced node */
        if((encCtx->flags & XMLSEC_ENC_FLAGS_RETURN_REPLACED_NODE) != 0) {
            ret = xmlSecReplaceNodeAndReturn(node, tmpl, &(encCtx->replacedNodeList));
            if(ret < 0) {
                xmlSecInternalError("xmlSecReplaceNodeAndReturn", xmlSecNodeGetName(node));
                return(-1);
            }
        } else {
            ret = xmlSecReplaceNode(node, tmpl);
            if(ret < 0) {
                xmlSecInternalError("xmlSecReplaceNode", xmlSecNodeGetName(node));
                return(-1);
            }
        }
        encCtx->resultReplaced = 1;
    } else {
        /* check if we need to return the replaced node */
        if((encCtx->flags & XMLSEC_ENC_FLAGS_RETURN_REPLACED_NODE) != 0) {
            ret = xmlSecReplaceContentAndReturn(node, tmpl, &(encCtx->replacedNodeList));
            if(ret < 0) {
                xmlSecInternalError("xmlSecReplaceContentAndReturn", xmlSecNodeGetName(node));
                return(-1);
            }
        } else {
            ret = xmlSecReplaceContent(node, tmpl);
            if(ret < 0) {
                xmlSecInternalError("xmlSecReplaceContent", xmlSecNodeGetName(node));
                return(-1);
            }
        }
        encCtx->resultReplaced = 1;
    }

    /* done */
    return(0);
}

/**
 * @brief Encrypts data from a URI according to the template.
 * @details Encrypts data from @p uri according to template @p tmpl.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @param tmpl the pointer to &lt;enc:EncryptedData/&gt; template node; it normally contains
 * an &lt;enc:CipherValue/&gt; node which receives the ciphertext. If the template
 * contains an &lt;enc:CipherReference/&gt; node instead then the library does not write
 * to the referenced URI: the encryption still succeeds, the ciphertext is only available
 * in the @p encCtx result buffer (owned by the context and freed when the context is
 * reset, finalized or destroyed) and it is the caller's responsibility to store it at
 * the URI location before the produced document is used by anybody else.
 * @param uri the URI.
 * @return 0 on success or a negative value if an error occurs (on failure, the XML tree
 * may be left in an inconsistent state with partial content added to the tree).
 */
int
xmlSecEncCtxUriEncrypt(xmlSecEncCtxPtr encCtx, xmlNodePtr tmpl, const xmlChar* uri) {
    xmlSecTransformUriType saved;
    int ret;

    xmlSecAssert2(encCtx != NULL, -1);
    xmlSecAssert2(encCtx->result == NULL, -1);
    xmlSecAssert2(tmpl != NULL, -1);
    xmlSecAssert2(tmpl->doc != NULL, -1);
    xmlSecAssert2(uri != NULL, -1);

    /* initialize context and add ID attributes to the list of known ids */
    encCtx->operation = xmlSecTransformOperationEncrypt;
    ret = xmlSecAddIDsWithNs(tmpl->doc, tmpl, xmlSecEncIds, NULL);
    if(ret < 0) {
        xmlSecInternalError("xmlSecAddIDsWithNs", NULL);
        return(-1);
    }

    /* we need to add input uri transform first, make sure to enable local and remote URIs */
    saved = encCtx->transformCtx.enabledUris;
    encCtx->transformCtx.enabledUris |= xmlSecTransformUriTypeLocal | xmlSecTransformUriTypeRemote;
    ret = xmlSecTransformCtxSetUri(&(encCtx->transformCtx), uri, tmpl);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecTransformCtxSetUri", NULL, "uri=%s", xmlSecErrorsSafeString(uri));
        encCtx->transformCtx.enabledUris = saved;
        return(-1);
    }
    encCtx->transformCtx.enabledUris = saved;

    /* read the template and set encryption method, key, etc. */
    ret = xmlSecEncCtxEncDataNodeRead(encCtx, tmpl, 1); /* add Base64 if needed */
    if(ret < 0) {
        xmlSecInternalError("xmlSecEncCtxEncDataNodeRead", NULL);
        return(-1);
    }

    /* encrypt the data */
    ret = xmlSecTransformCtxExecute(&(encCtx->transformCtx), tmpl->doc);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxExecute", NULL);
        return(-1);
    }

    encCtx->result = encCtx->transformCtx.result;
    xmlSecAssert2(encCtx->result != NULL, -1);

    ret = xmlSecEncCtxEncDataNodeWrite(encCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecEncCtxEncDataNodeWrite", NULL);
        return(-1);
    }

    return(0);
}


static inline int
xmlSecEncShouldReplaceOriginalNode(xmlSecEncCtxPtr encCtx) {
    xmlSecAssert2(encCtx != NULL, 0);

    if(encCtx->type == NULL) {
        return(0);
    }
    if(xmlStrEqual(encCtx->type, xmlSecTypeEncElement)) {
        return(1);
    }
    if(xmlStrEqual(encCtx->type, xmlSecTypeEncContent)) {
        return(1);
    }
    return(0);
}

/**
 * @brief Decrypts a node, replacing it if necessary.
 * @details Decrypts @p node and if necessary replaces @p node with decrypted data.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @param node the pointer to &lt;enc:EncryptedData/&gt; node.
 * @return 0 on success or a negative value if an error occurs. In case of an error,
 * the XML tree state is undefined and might include partially replaced nodes.
 */
int
xmlSecEncCtxDecrypt(xmlSecEncCtxPtr encCtx, xmlNodePtr node) {
    static const xmlSecByte empty[] = {0};
    xmlSecBufferPtr buffer;
    const xmlSecByte * bufferData;
    xmlSecSize bufferSize;
    int ret;

    xmlSecAssert2(encCtx != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(node->doc != NULL, -1);

    /* initialize context */
    encCtx->operation = xmlSecTransformOperationDecrypt;

    /* decrypt */
    buffer = xmlSecEncCtxDecryptToBuffer(encCtx, node);
    if(buffer == NULL) {
        xmlSecInternalError("xmlSecEncCtxDecryptToBuffer", NULL);
        return(-1);
    }

    /* Note: xmlSecBufferGetData() returns NULL for an empty buffer and the
     * xmlSecReplaceNodeBuffer*() helpers reject a NULL buffer via an assert */
    bufferData = xmlSecBufferGetData(buffer);
    bufferSize = xmlSecBufferGetSize(buffer);
    if(bufferData == NULL) {
        bufferData = empty;
        bufferSize = 0;
    }

    /* Replace original node if requested. A NULL type (no Type attribute) and any
     * type not recognized below are intentionally left unreplaced so the caller can treat
     * the decrypted result as a raw buffer (e.g. binary data) as required by XML-ENC 1.1 section 4.4.
     * The caller should use the 'resultReplaced' flag to detect this.
     *
     * The 'element' and 'content' cases intentionally share the same replacement
     * call: both encryption forms place <enc:EncryptedData/> exactly where the plaintext
     * was (xmlSecReplaceNode() for 'element', xmlSecReplaceContent() for 'content'), so
     * replacing this node with the parsed plaintext restores the document in both cases.
     * The plaintext is not checked against the declared Type: XML-ENC 1.1 section 4.4
     * does not require the decryptor to validate the serialized XML nor the result of
     * the replacement. */
    if((encCtx->type != NULL) && (xmlSecEncShouldReplaceOriginalNode(encCtx) == 1)) {
        /* check if we need to return the replaced node (the context owns the returned
         * list, see the lifetime note in xmlSecEncCtxXmlEncrypt()) */
        if((encCtx->flags & XMLSEC_ENC_FLAGS_RETURN_REPLACED_NODE) != 0) {
            ret = xmlSecReplaceNodeBufferAndReturn(node, bufferData, bufferSize, &(encCtx->replacedNodeList));
            if(ret < 0) {
                xmlSecInternalError("xmlSecReplaceNodeBufferAndReturn", xmlSecNodeGetName(node));
                return(-1);
            }
        } else {
            ret = xmlSecReplaceNodeBuffer(node, bufferData, bufferSize);
            if(ret < 0) {
                xmlSecInternalError("xmlSecReplaceNodeBuffer", xmlSecNodeGetName(node));
                return(-1);
            }
        }
        encCtx->resultReplaced = 1;
    }

    return(0);
}

/**
 * @brief Decrypts @p node data to the result.
 * @param encCtx the pointer to encryption processing context.
 * @param node the pointer to &lt;enc:EncryptedData/&gt; node.
 * @return a buffer with the decrypted data on success or NULL if an error occurs.
 */
xmlSecBufferPtr
xmlSecEncCtxDecryptToBuffer(xmlSecEncCtxPtr encCtx, xmlNodePtr node) {
    xmlSecAssert2(encCtx != NULL, NULL);

    /* force decrypt operation */
    encCtx->operation = xmlSecTransformOperationDecrypt;
    return xmlSecEncCtxEncryptOrDecryptToBuffer(encCtx, node);
}

static xmlSecBufferPtr
xmlSecEncCtxEncryptOrDecryptToBuffer(xmlSecEncCtxPtr encCtx, xmlNodePtr node) {
    xmlSecBufferPtr res = NULL;
    xmlChar* data = NULL;
    int ret;

    xmlSecAssert2(encCtx != NULL, NULL);
    xmlSecAssert2(encCtx->result == NULL, NULL);
    xmlSecAssert2(node != NULL, NULL);
    xmlSecAssert2(node->doc != NULL, NULL);

    /* initialize context and add ID attributes to the list of known ids */
    ret = xmlSecAddIDsWithNs(node->doc, node, xmlSecEncIds, NULL);
    if(ret < 0) {
        xmlSecInternalError("xmlSecAddIDsWithNs", NULL);
        goto done;
    }

    ret = xmlSecEncCtxEncDataNodeRead(encCtx, node, 0); /* do not add base64 */
    if(ret < 0) {
        xmlSecInternalError("xmlSecEncCtxEncDataNodeRead", NULL);
        goto done;
    }

    /* decrypt the data */
    if(encCtx->cipherValueNode != NULL) {
        data = xmlSecGetNodeContentAndTrim(encCtx->cipherValueNode);
        if(data == NULL) {
            xmlSecInternalError("xmlSecGetNodeContentAndTrim", xmlSecNodeGetName(encCtx->cipherValueNode));
            goto done;
        }

        ret = xmlSecTransformCtxBinaryExecute(&(encCtx->transformCtx), data, xmlSecStrlen(data));
        if((ret < 0) || (encCtx->transformCtx.result == NULL)) {
            xmlSecInternalError("xmlSecTransformCtxBinaryExecute", NULL);
            goto done;
        }
    } else {
        ret = xmlSecTransformCtxExecute(&(encCtx->transformCtx), node->doc);
        if((ret < 0) || (encCtx->transformCtx.result == NULL)) {
            xmlSecInternalError("xmlSecTransformCtxExecute", NULL);
            goto done;
        }
    }

    /* success */
    res = encCtx->result = encCtx->transformCtx.result;

    /* in the decryption operation mark the buffer as secure so it is wiped
     * securely */
    if((res != NULL) && (encCtx->operation == xmlSecTransformOperationDecrypt)) {
        xmlSecBufferMakeSecure(res);
    }

done:
    if(data != NULL) {
        xmlFree(data);
    }
    return(res);
}

static int
xmlSecEncCtxEncDataNodeRead(xmlSecEncCtxPtr encCtx, xmlNodePtr node, int addBase64IfNeeded) {
    xmlNodePtr cur;
    xmlAttrPtr attr;
    int ret;

    xmlSecAssert2(encCtx != NULL, -1);
    xmlSecAssert2((encCtx->operation == xmlSecTransformOperationEncrypt) || (encCtx->operation == xmlSecTransformOperationDecrypt), -1);
    xmlSecAssert2(node != NULL, -1);

    /* the context must be reset before a new operation */
    xmlSecAssert2(encCtx->encMethod == NULL, -1);
    xmlSecAssert2(encCtx->encDataNode == NULL, -1);

    /* track the EncryptedData/EncryptedKey node being processed */
    encCtx->encDataNode = node;

    switch(encCtx->mode) {
        case xmlSecEncCtxModeEncryptedData:
            if(!xmlSecCheckNodeName(node, xmlSecNodeEncryptedData, xmlSecEncNs)) {
                xmlSecInvalidNodeError(node, xmlSecNodeEncryptedData, NULL);
                return(-1);
            }
            break;
        case xmlSecEncCtxModeEncryptedKey:
            if(!xmlSecCheckNodeName(node, xmlSecNodeEncryptedKey, xmlSecEncNs)) {
                xmlSecInvalidNodeError(node, xmlSecNodeEncryptedKey, NULL);
                return(-1);
            }
            break;
        default:
            /* fail-closed: an unknown mode must not skip the node name check */
            xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_DATA, NULL,
                "invalid encryption context mode=" XMLSEC_ENUM_FMT, XMLSEC_ENUM_CAST(encCtx->mode));
            return(-1);
    }

    /* first read node data */
    xmlSecAssert2(encCtx->id == NULL, -1);
    xmlSecAssert2(encCtx->type == NULL, -1);
    xmlSecAssert2(encCtx->mimeType == NULL, -1);
    xmlSecAssert2(encCtx->encoding == NULL, -1);
    xmlSecAssert2(encCtx->recipient == NULL, -1);
    xmlSecAssert2(encCtx->carriedKeyName == NULL, -1);

    /* the Id, Type, MimeType and Encoding attributes are optional and
     * unqualified per the XML Encryption schema */
    attr = xmlHasNsProp(node, xmlSecAttrId, NULL);
    if((attr != NULL) && (attr->type == XML_ATTRIBUTE_NODE) && (attr->children != NULL)) {
        encCtx->id = xmlNodeListGetString(attr->doc, attr->children, 1);
        if(encCtx->id == NULL) {
            xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(node));
            return(-1);
        }
    }
    attr = xmlHasNsProp(node, xmlSecAttrType, NULL);
    if((attr != NULL) && (attr->type == XML_ATTRIBUTE_NODE) && (attr->children != NULL)) {
        encCtx->type = xmlNodeListGetString(attr->doc, attr->children, 1);
        if(encCtx->type == NULL) {
            xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(node));
            return(-1);
        }
    }
    attr = xmlHasNsProp(node, xmlSecAttrMimeType, NULL);
    if((attr != NULL) && (attr->type == XML_ATTRIBUTE_NODE) && (attr->children != NULL)) {
        encCtx->mimeType = xmlNodeListGetString(attr->doc, attr->children, 1);
        if(encCtx->mimeType == NULL) {
            xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(node));
            return(-1);
        }
    }
    attr = xmlHasNsProp(node, xmlSecAttrEncoding, NULL);
    if((attr != NULL) && (attr->type == XML_ATTRIBUTE_NODE) && (attr->children != NULL)) {
        encCtx->encoding = xmlNodeListGetString(attr->doc, attr->children, 1);
        if(encCtx->encoding == NULL) {
            xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(node));
            return(-1);
        }
    }
    if(encCtx->mode == xmlSecEncCtxModeEncryptedKey) {
        /* the Recipient attribute identifies the intended recipient; the
         * identifier is application-specific, so it is stored for the
         * application to check and is not validated here; it is optional
         * and unqualified per the XML Encryption schema */
        attr = xmlHasNsProp(node, xmlSecAttrRecipient, NULL);
        if((attr != NULL) && (attr->type == XML_ATTRIBUTE_NODE) && (attr->children != NULL)) {
            encCtx->recipient = xmlNodeListGetString(attr->doc, attr->children, 1);
            if(encCtx->recipient == NULL) {
                xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(node));
                return(-1);
            }
        }
    }
    cur = xmlSecGetNextElementNode(node->children);

    /* first node is optional EncryptionMethod, we'll read it later */
    xmlSecAssert2(encCtx->encMethodNode == NULL, -1);
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeEncryptionMethod, xmlSecEncNs))) {
        encCtx->encMethodNode = cur;
        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* next node is optional KeyInfo, we'll process it later */
    xmlSecAssert2(encCtx->keyInfoNode == NULL, -1);
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeKeyInfo, xmlSecDSigNs))) {
        encCtx->keyInfoNode = cur;
        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* next is required CipherData node */
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeCipherData, xmlSecEncNs))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeCipherData, NULL);
        return(-1);
    }

    ret = xmlSecEncCtxCipherDataNodeRead(encCtx, cur);
    if(ret < 0) {
        xmlSecInternalError("xmlSecEncCtxCipherDataNodeRead", NULL);
        return(-1);
    }
    cur = xmlSecGetNextElementNode(cur->next);

    /* next is optional EncryptionProperties node (we simply ignore it) */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeEncryptionProperties, xmlSecEncNs))) {
        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* there are more possible nodes for the <EncryptedKey> node */
    if(encCtx->mode == xmlSecEncCtxModeEncryptedKey) {
        /* next is optional ReferenceList node (we simply ignore it) */
        if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeReferenceList, xmlSecEncNs))) {
            cur = xmlSecGetNextElementNode(cur->next);
        }

        /* next is optional CarriedKeyName node (we store its value in the context) */
        if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeCarriedKeyName, xmlSecEncNs))) {
            encCtx->carriedKeyName = xmlSecGetNodeContentAndTrim(cur);
            if(encCtx->carriedKeyName == NULL) {
                xmlSecInternalError("xmlSecGetNodeContentAndTrim", NULL);
                return(-1);
            }
            /* TODO: decode the name? */
            cur = xmlSecGetNextElementNode(cur->next);
        }
    }

    /* if there is something left, then it's an error */
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }

    /* now read the encryption method node */
    if(encCtx->encMethodNode != NULL) {
        encCtx->encMethod = xmlSecTransformCtxNodeRead(&(encCtx->transformCtx), encCtx->encMethodNode,
                                                xmlSecTransformUsageEncryptionMethod);
        if(encCtx->encMethod == NULL) {
            xmlSecInternalError("xmlSecTransformCtxNodeRead",
                                xmlSecNodeGetName(encCtx->encMethodNode));
            return(-1);
        }
    } else if(encCtx->defEncMethodId != xmlSecTransformIdUnknown) {
        encCtx->encMethod = xmlSecTransformCtxCreateAndAppend(&(encCtx->transformCtx),
                                                              encCtx->defEncMethodId);
        if(encCtx->encMethod == NULL) {
            xmlSecInternalError("xmlSecTransformCtxCreateAndAppend", xmlSecTransformKlassGetName(encCtx->defEncMethodId));
            return(-1);
        }
    } else {
        xmlSecInvalidDataError("encryption method not specified", NULL);
        return(-1);
    }
    encCtx->encMethod->operation = encCtx->operation;
    encCtx->keyInfoReadCtx.operation = encCtx->operation;
    encCtx->keyInfoWriteCtx.operation = encCtx->operation;

    /* we have encryption method, find key */
    ret = xmlSecTransformSetKeyReq(encCtx->encMethod, &(encCtx->keyInfoReadCtx.keyReq));
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformSetKeyReq", xmlSecTransformGetName(encCtx->encMethod));
        return(-1);
    }

    /* if the uplevel key info context is available, the expected key size is
     * determined by the requirements from the uplevel key info for both
     * encryption and decryption; key transport transforms (e.g. ML-KEM) use
     * it to trim the shared secret to the CEK size */
    if(encCtx->transformCtx.parentKeyInfoCtx != NULL) {
        /* round up: a key bit size that is not a multiple of 8 must still leave
         * enough space for the full key (all supported algorithms use byte
         * aligned key sizes today); 0 (no size requirement) leaves the
         * transform output untouched */
        encCtx->encMethod->expectedOutputSize = XMLSEC_BITS_TO_BYTES(encCtx->transformCtx.parentKeyInfoCtx->keyReq.keyBitsSize);
    }

    if((encCtx->encKey == NULL) && (encCtx->keyInfoReadCtx.keysMngr != NULL) && (encCtx->keyInfoReadCtx.keysMngr->getKey != NULL)) {
        encCtx->encKey = (encCtx->keyInfoReadCtx.keysMngr->getKey)(encCtx->keyInfoNode, &(encCtx->keyInfoReadCtx));
    }

    /* check that we have exactly what we want; xmlSecKeyMatch() is tri-state
     * (1 = match, 0 = no match, negative = error), so only 1 counts as a match */
    if((encCtx->encKey == NULL) || (xmlSecKeyMatch(encCtx->encKey, NULL, &(encCtx->keyInfoReadCtx.keyReq)) != 1)) {

        xmlSecOtherError2(XMLSEC_ERRORS_R_KEY_NOT_FOUND, NULL, "encMethod=%s",
            xmlSecErrorsSafeString(xmlSecTransformGetName(encCtx->encMethod)));
        xmlSecEncCtxMarkAsFailed(encCtx, xmlSecEncFailureReasonKeyNotFound);
        return(-1);
    }

    /* set the key to the transform */
    ret = xmlSecTransformSetKey(encCtx->encMethod, encCtx->encKey);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformSetKey",
                            xmlSecTransformGetName(encCtx->encMethod));
        return(-1);
    }

    /* if we need to write the result to an xml node then we need to base64 encode it */
    if((addBase64IfNeeded == 1) && (encCtx->operation == xmlSecTransformOperationEncrypt) && (encCtx->cipherValueNode != NULL)) {
        xmlSecTransformPtr base64Encode;

        /* we need to add base64 encode transform */
        base64Encode = xmlSecTransformCtxCreateAndAppend(&(encCtx->transformCtx), xmlSecTransformBase64Id);
        if(base64Encode == NULL) {
            xmlSecInternalError("xmlSecTransformCtxCreateAndAppend", NULL);
            return(-1);
        }
        base64Encode->operation         = xmlSecTransformOperationEncode;
        encCtx->resultBase64Encoded     = 1;
    }

    return(0);
}

/* On failure, the XML tree may be left in an inconsistent state with partial content added to the tree. */
static int
xmlSecEncCtxEncDataNodeWrite(xmlSecEncCtxPtr encCtx) {
    int ret;

    xmlSecAssert2(encCtx != NULL, -1);
    xmlSecAssert2(encCtx->result != NULL, -1);
    xmlSecAssert2(encCtx->encKey != NULL, -1);

    /* if the template did not have an <enc:EncryptionMethod/> node and encCtx->defEncMethodId
     * was used then we assume that the application is responsible for providing the correct
     * algorithm ID to the decryptor as well. */
    if((encCtx->encMethodNode != NULL) && (encCtx->encMethod != NULL) && (encCtx->encMethod->id->writeNode != NULL)) {
        ret = encCtx->encMethod->id->writeNode(encCtx->encMethod, encCtx->encMethodNode, &(encCtx->transformCtx));
        if(ret < 0) {
            xmlSecInternalError("writeNode", xmlSecNodeGetName(encCtx->encMethodNode));
            return(-1);
        }
    }

    /* update <enc:KeyInfo/> node */
    if(encCtx->keyInfoNode != NULL) {
        ret = xmlSecKeyInfoNodeWrite(encCtx->keyInfoNode, encCtx->encKey, &(encCtx->keyInfoWriteCtx));
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeyInfoNodeWrite", NULL);
            return(-1);
        }
    }

    /* write encrypted data to xml (if requested) */
    if(encCtx->cipherValueNode != NULL) {
        static const xmlSecByte empty[] = {0};
        const xmlSecByte* inBuf;
        xmlSecSize inSize;
        int inLen;

        inBuf = xmlSecBufferGetData(encCtx->result);
        inSize = xmlSecBufferGetSize(encCtx->result);
        /* Note: xmlSecBufferGetData() returns NULL for an empty buffer, which is
         * a valid result for unpadded ciphers when encrypting zero bytes of data;
         * in that case write an empty <enc:CipherValue/> */
        if(inBuf == NULL) {
            inBuf = empty;
            inSize = 0;
        }
        XMLSEC_SAFE_CAST_SIZE_TO_INT(inSize, inLen, return(-1), NULL);

        ret = xmlSecNodeSetContentLen(encCtx->cipherValueNode, inBuf, inLen);
        if(ret < 0) {
            return(-1);
        }
        encCtx->resultReplaced = 1;
    }
    /* done */
    return(0);
}

static int
xmlSecEncCtxCipherDataNodeRead(xmlSecEncCtxPtr encCtx, xmlNodePtr node) {
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(encCtx != NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    cur = xmlSecGetNextElementNode(node->children);

    /* we either have CipherValue or CipherReference node */
    xmlSecAssert2(encCtx->cipherValueNode == NULL, -1);
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeCipherValue, xmlSecEncNs))) {
        /* don't need data from CipherValue node when we are encrypting */
        if(encCtx->operation == xmlSecTransformOperationDecrypt) {
            xmlSecTransformPtr base64Decode;

            /* we need to add base64 decode transform */
            base64Decode = xmlSecTransformCtxCreateAndPrepend(&(encCtx->transformCtx), xmlSecTransformBase64Id);
            if(base64Decode == NULL) {
                xmlSecInternalError("xmlSecTransformCtxCreateAndPrepend", NULL);
                return(-1);
            }
        }
        encCtx->cipherValueNode = cur;
        cur = xmlSecGetNextElementNode(cur->next);
    } else if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeCipherReference, xmlSecEncNs))) {
        if(encCtx->operation == xmlSecTransformOperationDecrypt) {
            ret = xmlSecEncCtxCipherReferenceNodeRead(encCtx, cur);
            if(ret < 0) {
                xmlSecInternalError("xmlSecEncCtxCipherReferenceNodeRead",
                                    xmlSecNodeGetName(cur));
                return(-1);
            }
        } else {
            /* don't need data from CipherReference node when we are encrypting: the
             * library never writes to the referenced URI, the produced ciphertext is
             * left in encCtx->result only and the caller is responsible for storing
             * it at the URI location (see the @p tmpl docs of the encryption entry
             * points above) */
        }
        cur = xmlSecGetNextElementNode(cur->next);
    } else if(cur == NULL) {
        /* the XML-Enc schema requires CipherData to contain either a CipherValue
         * or a CipherReference child; an empty CipherData is invalid */
        xmlSecInvalidDataError("CipherData node must contain either a CipherValue or a CipherReference node", NULL);
        return(-1);
    }

    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }
    return(0);
}

static int
xmlSecEncCtxCipherReferenceNodeRead(xmlSecEncCtxPtr encCtx, xmlNodePtr node) {
    xmlNodePtr cur;
    xmlAttrPtr attr;
    xmlChar* uri;
    int ret;

    xmlSecAssert2(encCtx != NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    /* first read the required uri attr and check that we can process it; the
     * XML-Enc schema marks the unqualified URI attribute as required, so a missing
     * attribute is rejected (a present but empty value is allowed, it means
     * "the whole document") */
    attr = xmlHasNsProp(node, xmlSecAttrURI, NULL);
    if((attr == NULL) || (attr->type != XML_ATTRIBUTE_NODE) || (attr->children == NULL)) {
        xmlSecInvalidDataError("CipherReference node must have a URI attribute", NULL);
        return(-1);
    }
    uri = xmlNodeListGetString(attr->doc, attr->children, 1);
    if(uri == NULL) {
        xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(node));
        return(-1);
    }
    ret = xmlSecTransformCtxSetUri(&(encCtx->transformCtx), uri, node);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecTransformCtxSetUri", NULL,
                             "uri=%s", xmlSecErrorsSafeString(uri));
        xmlFree(uri);
        return(-1);
    }
    xmlFree(uri);

    cur = xmlSecGetNextElementNode(node->children);

    /* the only node is the optional Transforms node */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeTransforms, xmlSecEncNs))) {
        ret = xmlSecTransformCtxNodesListRead(&(encCtx->transformCtx), cur,
                                    xmlSecTransformUsageDSigTransform);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformCtxNodesListRead", xmlSecNodeGetName(cur));
            return(-1);
        }
        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* if there is something left, then it's an error */
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }
    return(0);
}

static void
xmlSecEncCtxMarkAsFailed(xmlSecEncCtxPtr encCtx, xmlSecEncFailureReason failureReason) {
    xmlSecAssert(encCtx != NULL);

    if(encCtx->failureReason == xmlSecEncFailureReasonUnknown) {
        encCtx->failureReason = failureReason;
    }
}

/**
 * @brief Prints debug information about the context.
 * @details Prints the debug information about @p encCtx to @p output.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @param output the pointer to output FILE.
 */
void
xmlSecEncCtxDebugDump(xmlSecEncCtxPtr encCtx, FILE* output) {
    xmlSecAssert(encCtx != NULL);
    xmlSecAssert(output != NULL);

    switch(encCtx->mode) {
        case xmlSecEncCtxModeEncryptedData:
            if(encCtx->operation == xmlSecTransformOperationEncrypt) {
                fprintf(output, "= DATA ENCRYPTION CONTEXT\n");
            } else if(encCtx->operation == xmlSecTransformOperationDecrypt) {
                fprintf(output, "= DATA DECRYPTION CONTEXT\n");
            } else {
                fprintf(output, "= DATA UNKNOWN CONTEXT\n");
            }
            break;
        case xmlSecEncCtxModeEncryptedKey:
            if(encCtx->operation == xmlSecTransformOperationEncrypt) {
                fprintf(output, "= KEY ENCRYPTION CONTEXT\n");
            } else if(encCtx->operation == xmlSecTransformOperationDecrypt) {
                fprintf(output, "= KEY DECRYPTION CONTEXT\n");
            } else {
                fprintf(output, "= KEY UNKNOWN CONTEXT\n");
            }
            break;
        default:
            /* xmlSecEncCtxMode only has the EncryptedData and EncryptedKey values */
            fprintf(output, "= UNKNOWN ENCRYPTION CONTEXT\n");
            break;
    }
    fprintf(output, "== Failure reason: %s\n", xmlSecEncCtxGetFailureReasonString(encCtx->failureReason));

    fprintf(output, "== Status: %s\n",
            (encCtx->resultReplaced) ? "replaced" : "not-replaced" );

    fprintf(output, "== flags: 0x%08x\n", encCtx->flags);
    fprintf(output, "== flags2: 0x%08x\n", encCtx->flags2);

    if(encCtx->id != NULL) {
        fprintf(output, "== Id: \"%s\"\n", encCtx->id);
    }
    if(encCtx->type != NULL) {
        fprintf(output, "== Type: \"%s\"\n", encCtx->type);
    }
    if(encCtx->mimeType != NULL) {
        fprintf(output, "== MimeType: \"%s\"\n", encCtx->mimeType);
    }
    if(encCtx->encoding != NULL) {
        fprintf(output, "== Encoding: \"%s\"\n", encCtx->encoding);
    }
    if(encCtx->recipient != NULL) {
        fprintf(output, "== Recipient: \"%s\"\n", encCtx->recipient);
    }
    if(encCtx->carriedKeyName != NULL) {
        fprintf(output, "== CarriedKeyName: \"%s\"\n", encCtx->carriedKeyName);
    }

    fprintf(output, "== Key Info Read Ctx:\n");
    xmlSecKeyInfoCtxDebugDump(&(encCtx->keyInfoReadCtx), output);

    fprintf(output, "== Key Info Write Ctx:\n");
    xmlSecKeyInfoCtxDebugDump(&(encCtx->keyInfoWriteCtx), output);

    fprintf(output, "== Encryption Transform Ctx:\n");
    xmlSecTransformCtxDebugDump(&(encCtx->transformCtx), output);

    if(encCtx->encMethod != NULL) {
        fprintf(output, "== Encryption Method:\n");
        xmlSecTransformDebugDump(encCtx->encMethod, output);
    }

    if(encCtx->encKey != NULL) {
        fprintf(output, "== Encryption Key:\n");
        xmlSecKeyDebugDump(encCtx->encKey, output);
    }

    if(encCtx->result != NULL) {
        const xmlSecByte * result = xmlSecBufferGetData(encCtx->result);
        xmlSecSize size = xmlSecBufferGetSize(encCtx->result);

        if((result == NULL) || (size == 0)) {
            fprintf(output, "== Result - start buffer (empty):\n");
            fprintf(output, "\n== Result - end buffer\n");
        } else if(encCtx->resultBase64Encoded != 0) {
            int sizeInt = (size > INT_MAX) ? INT_MAX : (int)size;

            fprintf(output, "== Result - start buffer (base64):\n");
            fprintf(output, "%.*s\n", sizeInt, (const char*)result);
            fprintf(output, "\n== Result - end buffer\n");
        } else {
            fprintf(output, "== Result - start buffer (hex):\n");
            xmlSecBufferDebugHexDump(encCtx->result, output);
            fprintf(output, "\n== Result - end buffer\n");
        }
    }
}

/**
 * @brief Prints debug information about the context in XML format.
 * @details Prints the debug information about @p encCtx to @p output in XML format.
 * @param encCtx the pointer to &lt;enc:EncryptedData/&gt; processing context.
 * @param output the pointer to output FILE.
 */
void
xmlSecEncCtxDebugXmlDump(xmlSecEncCtxPtr encCtx, FILE* output) {
    xmlSecAssert(encCtx != NULL);
    xmlSecAssert(output != NULL);

    switch(encCtx->mode) {
        case xmlSecEncCtxModeEncryptedData:
            if(encCtx->operation == xmlSecTransformOperationEncrypt) {
                fprintf(output, "<DataEncryptionContext");
            } else if(encCtx->operation == xmlSecTransformOperationDecrypt) {
                fprintf(output, "<DataDecryptionContext");
            } else {
                fprintf(output, "<DataUnknownContext");
            }
            break;
        case xmlSecEncCtxModeEncryptedKey:
            if(encCtx->operation == xmlSecTransformOperationEncrypt) {
                fprintf(output, "<KeyEncryptionContext");
            } else if(encCtx->operation == xmlSecTransformOperationDecrypt) {
                fprintf(output, "<KeyDecryptionContext");
            } else {
                fprintf(output, "<KeyUnknownContext");
            }
            break;
        default:
            /* xmlSecEncCtxMode only has the EncryptedData and EncryptedKey values */
            fprintf(output, "<UnknownEncryptionContext");
            break;
    }
    fprintf(output, " status=\"%s\"", (encCtx->resultReplaced) ? "replaced" : "not-replaced" );
    fprintf(output, " failureReason=\"%s\"", xmlSecEncCtxGetFailureReasonString(encCtx->failureReason));
    fprintf(output, ">\n");

    fprintf(output, "<Flags>%08x</Flags>\n", encCtx->flags);
    fprintf(output, "<Flags2>%08x</Flags2>\n", encCtx->flags2);

    fprintf(output, "<Id>");
    xmlSecPrintXmlString(output, encCtx->id);
    fprintf(output, "</Id>");

    fprintf(output, "<Type>");
    xmlSecPrintXmlString(output, encCtx->type);
    fprintf(output, "</Type>");

    fprintf(output, "<MimeType>");
    xmlSecPrintXmlString(output, encCtx->mimeType);
    fprintf(output, "</MimeType>");

    fprintf(output, "<Encoding>");
    xmlSecPrintXmlString(output, encCtx->encoding);
    fprintf(output, "</Encoding>");

    fprintf(output, "<Recipient>");
    xmlSecPrintXmlString(output, encCtx->recipient);
    fprintf(output, "</Recipient>");

    fprintf(output, "<CarriedKeyName>");
    xmlSecPrintXmlString(output, encCtx->carriedKeyName);
    fprintf(output, "</CarriedKeyName>");

    fprintf(output, "<KeyInfoReadCtx>\n");
    xmlSecKeyInfoCtxDebugXmlDump(&(encCtx->keyInfoReadCtx), output);
    fprintf(output, "</KeyInfoReadCtx>\n");

    fprintf(output, "<KeyInfoWriteCtx>\n");
    xmlSecKeyInfoCtxDebugXmlDump(&(encCtx->keyInfoWriteCtx), output);
    fprintf(output, "</KeyInfoWriteCtx>\n");

    fprintf(output, "<EncryptionTransformCtx>\n");
    xmlSecTransformCtxDebugXmlDump(&(encCtx->transformCtx), output);
    fprintf(output, "</EncryptionTransformCtx>\n");

    if(encCtx->encMethod != NULL) {
        fprintf(output, "<EncryptionMethod>\n");
        xmlSecTransformDebugXmlDump(encCtx->encMethod, output);
        fprintf(output, "</EncryptionMethod>\n");
    }

    if(encCtx->encKey != NULL) {
        fprintf(output, "<EncryptionKey>\n");
        xmlSecKeyDebugXmlDump(encCtx->encKey, output);
        fprintf(output, "</EncryptionKey>\n");
    }

    if(encCtx->result != NULL) {
        const xmlSecByte * result = xmlSecBufferGetData(encCtx->result);
        xmlSecSize size = xmlSecBufferGetSize(encCtx->result);

        if((result == NULL) || (size == 0)) {
            fprintf(output, "<Result format=\"empty\"></Result>\n");
        } else if(encCtx->resultBase64Encoded != 0) {
            int sizeInt = (size > INT_MAX) ? INT_MAX : (int)size;

            fprintf(output, "<Result format=\"base64\">");
            fprintf(output, "%.*s\n", sizeInt, (const char*)result);
            fprintf(output, "</Result>\n");
        } else {
            fprintf(output, "<Result format=\"hex\">");
            xmlSecBufferDebugHexDump(encCtx->result, output);
            fprintf(output, "</Result>\n");
        }
    }

    switch(encCtx->mode) {
        case xmlSecEncCtxModeEncryptedData:
            if(encCtx->operation == xmlSecTransformOperationEncrypt) {
                fprintf(output, "</DataEncryptionContext>\n");
            } else if(encCtx->operation == xmlSecTransformOperationDecrypt) {
                fprintf(output, "</DataDecryptionContext>\n");
            } else {
                fprintf(output, "</DataUnknownContext>\n");
            }
            break;
        case xmlSecEncCtxModeEncryptedKey:
            if(encCtx->operation == xmlSecTransformOperationEncrypt) {
                fprintf(output, "</KeyEncryptionContext>\n");
            } else if(encCtx->operation == xmlSecTransformOperationDecrypt) {
                fprintf(output, "</KeyDecryptionContext>\n");
            } else {
                fprintf(output, "</KeyUnknownContext>\n");
            }
            break;
        default:
            /* xmlSecEncCtxMode only has the EncryptedData and EncryptedKey values */
            fprintf(output, "</UnknownEncryptionContext>\n");
            break;
    }
}

/******************************************************************************
 *
 * Generate key (used in DerivedKey and AgreementMethod nodes processing)
 *
 *****************************************************************************/

static xmlSecKeyPtr
xmlSecEncCtxGenerateKey(xmlSecEncCtxPtr encCtx, xmlSecKeyDataId keyId, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecKeyPtr key;
    xmlSecByte * keyData;
    xmlSecSize keySize;
    int ret;

    xmlSecAssert2(encCtx != NULL, NULL);
    xmlSecAssert2(encCtx->encMethod != NULL, NULL);
    xmlSecAssert2(encCtx->result == NULL, NULL);

    /* we only support binary keys for now */
    ret = xmlSecTransformCtxBinaryExecute(&(encCtx->transformCtx), NULL, 0);
    if((ret < 0) || (encCtx->transformCtx.result == NULL)) {
        xmlSecInternalError("xmlSecTransformCtxBinaryExecute", xmlSecTransformGetName(encCtx->encMethod));
        return(NULL);
    }
    encCtx->result = encCtx->transformCtx.result;

    /* the buffer holds the derived/agreed secret: mark it as secure so it is wiped
     * with xmlSecMemCleanse() when the transform chain owning it is destroyed */
    xmlSecBufferMakeSecure(encCtx->result);

    keyData = xmlSecBufferGetData(encCtx->result);
    keySize = xmlSecBufferGetSize(encCtx->result);
    if((keyData == NULL) || (keySize == 0)) {
        xmlSecInternalError("xmlSecTransformCtxBinaryExecute(no data)", xmlSecTransformGetName(encCtx->encMethod));
        return(NULL);
    }

    key = xmlSecKeyCreate();
    if(key == NULL) {
        xmlSecInternalError("xmlSecKeyCreate", xmlSecTransformGetName(encCtx->encMethod));
        return(NULL);
    }

    ret = xmlSecKeyDataBinRead(keyId, key, keyData, keySize, keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyDataBinRead", xmlSecKeyDataKlassGetName(keyId));
        xmlSecKeyDestroy(key);
        return(NULL);
    }

    /* success */
    return(key);
}

/**
 * @brief Maps a general transform operation to an XML Encryption specific operation.
 * @details Maps @p operation to the corresponding XML Encryption operation.
 * @param operation the general transform operation.
 * @return the corresponding XML Encryption operation.
 */
xmlSecTransformOperation
xmlSecEncCtxMapOperation(xmlSecTransformOperation operation) {
    switch(operation) {
        case xmlSecTransformOperationSign:
        case xmlSecTransformOperationEncrypt:
            return(xmlSecTransformOperationEncrypt);
        case xmlSecTransformOperationVerify:
        case xmlSecTransformOperationDecrypt:
            return(xmlSecTransformOperationDecrypt);
        default:
            return(xmlSecTransformOperationNone);
    }
}

/**
 * @brief Generates (derives) a key from the DerivedKey node.
 * @details Generates (derives) a key from @p node (https://www.w3.org/TR/xmlenc-core1/#sec-DerivedKey):
 * @code{.xml}
 *  <element name="DerivedKey" type="xenc11:DerivedKeyType"/>
 *  <complexType name="DerivedKeyType">
 *      <sequence>
 *          <element ref="xenc11:KeyDerivationMethod" minOccurs="0"/>
 *          <element ref="xenc:ReferenceList" minOccurs="0"/>
 *          <element name="DerivedKeyName" type="string" minOccurs="0"/>
 *          <element name="MasterKeyName" type="string" minOccurs="0"/>
 *      </sequence>
 *      <attribute name="Recipient" type="string" use="optional"/>
 *      <attribute name=&quot;Id&quot; type="ID" use="optional"/>
 *      <attribute name="Type" type="anyURI" use="optional"/>
 *  </complexType>
 *
 *  <element name="KeyDerivationMethod" type="xenc:KeyDerivationMethodType"/>
 *  <complexType name="KeyDerivationMethodType">
 *      <sequence>
 *          <any namespace="##any" minOccurs="0" maxOccurs="unbounded"/>
 *      </sequence>
 *      <attribute name="Algorithm" type="anyURI" use="required"/>
 *  </complexType>
 * @endcode
 *
 * @param encCtx the pointer to encryption processing context.
 * @param keyId the expected key id, the actual derived key might have a different id.
 * @param node the pointer to &lt;enc11:DerivedKey/&gt; node.
 * @param keyInfoCtx the pointer to the "parent" key info context.
 * @return the derived key on success or NULL if an error occurs.
 */
xmlSecKeyPtr
xmlSecEncCtxDerivedKeyGenerate(xmlSecEncCtxPtr encCtx, xmlSecKeyDataId keyId, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlNodePtr cur;
    xmlChar* masterKeyName = NULL;
    xmlChar* derivedKeyName = NULL;
    xmlSecKeyPtr key = NULL;
    xmlSecKeyPtr res = NULL;
    int ret;

    xmlSecAssert2(encCtx != NULL, NULL);
    xmlSecAssert2(encCtx->encMethod == NULL, NULL);
    xmlSecAssert2(node != NULL, NULL);
    xmlSecAssert2(node->doc != NULL, NULL);
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    /* initialize context and add ID attributes to the list of known ids */
    encCtx->operation = xmlSecEncCtxMapOperation(keyInfoCtx->operation);
    if(encCtx->operation == xmlSecTransformOperationNone) {
        xmlSecInternalError2("invalid operation", NULL, "operation=" XMLSEC_ENUM_FMT, XMLSEC_ENUM_CAST(keyInfoCtx->operation));
        goto done;
    }
    ret = xmlSecAddIDsWithNs(node->doc, node, xmlSecEncIds, NULL);
    if(ret < 0) {
        xmlSecInternalError("xmlSecAddIDsWithNs", NULL);
        goto done;
    }

    /* first read the children */
    cur = xmlSecGetNextElementNode(node->children);

    /* TODO: read the Type attribute as a hint for the desired key type / size
     * (https://github.com/lsh123/xmlsec/issues/515) */

    /* KeyDerivationMethod is an optional element that describes the key derivation algorithm applied to the master (underlying)
     * key material. If the element is absent, the key derivation algorithm must be known by the recipient or the recipient's key
     * derivation will fail.
     *
     * We don't have a pre-defined kd algorithm, so if KDM node is missing, we fail.
     * Algorithm IS REQUIRED.
     */
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeKeyDerivationMethod, xmlSecEnc11Ns))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeKeyDerivationMethod, NULL);
        goto done;
    }

    encCtx->encMethod = xmlSecTransformCtxNodeRead(&(encCtx->transformCtx), cur, xmlSecTransformUsageKeyDerivationMethod);
    if(encCtx->encMethod == NULL) {
        xmlSecInternalError("xmlSecTransformCtxNodeRead", xmlSecNodeGetName(cur));
        goto done;
    }
    /* expected key size is determined by the requirements from the uplevel key info;
     * round up so that a key bit size that is not a multiple of 8 still leaves enough
     * space for the full key (all supported algorithms use byte aligned key sizes today) */
    encCtx->encMethod->expectedOutputSize = XMLSEC_BITS_TO_BYTES(keyInfoCtx->keyReq.keyBitsSize);
    encCtx->encMethod->operation = encCtx->operation;
    encCtx->keyInfoReadCtx.operation = encCtx->operation;
    encCtx->keyInfoWriteCtx.operation = encCtx->operation;

    /* next node */
    cur = xmlSecGetNextElementNode(cur->next);

    /* second node is optional ReferenceList, simply skip it for now */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeReferenceList, xmlSecEncNs))) {
        /* next node */
        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* third node is optional DerivedKeyName */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeDerivedKeyName, xmlSecEnc11Ns))) {
        derivedKeyName = xmlSecGetNodeContentAndTrim(cur);
        if(derivedKeyName == NULL) {
            xmlSecInternalError("xmlSecGetNodeContentAndTrim", NULL);
            goto done;
        }

        /* next node */
        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* fourth node is optional MasterKeyName */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeMasterKeyName, xmlSecEnc11Ns))) {
        masterKeyName = xmlSecGetNodeContentAndTrim(cur);
        if(masterKeyName == NULL) {
            xmlSecInternalError("xmlSecGetNodeContentAndTrim", NULL);
            goto done;
        }
        /* next node */
        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* if there is something left, then it's an error */
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        goto done;
    }

    /* get master key */
    ret = xmlSecTransformSetKeyReq(encCtx->encMethod, &(encCtx->keyInfoReadCtx.keyReq));
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformSetKeyReq", xmlSecTransformGetName(encCtx->encMethod));
        goto done;
    }
    if((encCtx->encKey == NULL) && (encCtx->keyInfoReadCtx.keysMngr != NULL)) {
        encCtx->encKey = xmlSecKeysMngrFindKey(encCtx->keyInfoReadCtx.keysMngr, masterKeyName, &(encCtx->keyInfoReadCtx));
    }
    /* xmlSecKeyMatch() is tri-state (1 = match, 0 = no match, negative =
     * error), so only 1 counts as a match */
    if((encCtx->encKey == NULL) || (xmlSecKeyMatch(encCtx->encKey, NULL, &(encCtx->keyInfoReadCtx.keyReq)) != 1)) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_KEY_NOT_FOUND, NULL,
            "encMethod=%s", xmlSecErrorsSafeString(xmlSecTransformGetName(encCtx->encMethod)));
        xmlSecEncCtxMarkAsFailed(encCtx, xmlSecEncFailureReasonKeyNotFound);
        goto done;
    }
    ret = xmlSecTransformSetKey(encCtx->encMethod, encCtx->encKey);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformSetKey", xmlSecTransformGetName(encCtx->encMethod));
        goto done;
    }

    /* let's get the derived key! */
    key = xmlSecEncCtxGenerateKey(encCtx, keyId, keyInfoCtx);
    if(key == NULL) {
        xmlSecInternalError("xmlSecEncCtxGenerateKey", NULL);
        goto done;
    }

    /* set the key name if we have one */
    if(derivedKeyName != NULL) {
        ret = xmlSecKeySetName(key, derivedKeyName);
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeySetName", NULL);
            goto done;
        }
    }

    /* success */
    res = key;
    key = NULL;

done:
    if(masterKeyName != NULL) {
        xmlFree(masterKeyName);
    }
    if(derivedKeyName != NULL) {
        xmlFree(derivedKeyName);
    }
    if(key != NULL) {
        xmlSecKeyDestroy(key);
    }
    return(res);
}

/**
 * @brief Generates a key from the AgreementMethod node.
 * @details Generates a key from @p node (https://www.w3.org/TR/xmlenc-core1/#sec-AgreementMethod):
 *
 * @param encCtx the pointer to encryption processing context.
 * @param keyId the expected key id, the actual derived key might have a different id.
 * @param node the pointer to &lt;enc:AgreementMethod/&gt; node.
 * @param keyInfoCtx the pointer to the "parent" key info context.
 * @return the generated key on success or NULL if an error occurs.
 */
xmlSecKeyPtr
xmlSecEncCtxAgreementMethodGenerate(xmlSecEncCtxPtr encCtx, xmlSecKeyDataId keyId, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecKeyPtr key;
    int ret;

    xmlSecAssert2(encCtx != NULL, NULL);
    xmlSecAssert2(encCtx->encMethod == NULL, NULL);
    xmlSecAssert2(node != NULL, NULL);
    xmlSecAssert2(node->doc != NULL, NULL);
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    /* initialize context and add ID attributes to the list of known ids */
    encCtx->operation = xmlSecEncCtxMapOperation(keyInfoCtx->operation);
    if(encCtx->operation == xmlSecTransformOperationNone) {
        xmlSecInternalError2("invalid operation", NULL, "operation=" XMLSEC_ENUM_FMT, XMLSEC_ENUM_CAST(keyInfoCtx->operation));
        return(NULL);
    }
    ret = xmlSecAddIDsWithNs(node->doc, node, xmlSecEncIds, NULL);
    if(ret < 0) {
        xmlSecInternalError("xmlSecAddIDsWithNs", NULL);
        return(NULL);
    }

    /* the AgreementMethod node is the transform node itself */
    encCtx->transformCtx.parentKeyInfoCtx = keyInfoCtx;
    encCtx->encMethod = xmlSecTransformCtxNodeRead(&(encCtx->transformCtx), node, xmlSecTransformUsageAgreementMethod);
    if(encCtx->encMethod == NULL) {
        xmlSecInternalError("xmlSecTransformCtxNodeRead", xmlSecNodeGetName(node));
        return(NULL);
    }

    /* expected key size is determined by the requirements from the uplevel key info;
     * if the uplevel key info does not specify a size (e.g. a KAM used directly in an
     * enveloping signature over encrypted content, with no EncryptedKey or cipher
     * method above it), the KAM falls back to the KDF digest output size when the
     * KDF is ConcatKDF (see xmlSecTransformKAMExecuteKdf() in src/transform_helpers.c);
     * the division rounds up so that a key bit size that is not a multiple of 8 still
     * leaves enough space for the full key (all supported algorithms use byte aligned
     * key sizes today) */
    encCtx->encMethod->expectedOutputSize = XMLSEC_BITS_TO_BYTES(keyInfoCtx->keyReq.keyBitsSize);
    encCtx->encMethod->operation = encCtx->operation;
    encCtx->keyInfoReadCtx.operation = encCtx->operation;
    encCtx->keyInfoWriteCtx.operation = encCtx->operation;

    /* ecdh transform doesn't require a key, skip SetKeyReq(), FindKey(), and SetKey() */

    /* let's generate the key! */
    key = xmlSecEncCtxGenerateKey(encCtx, keyId, keyInfoCtx);
    if(key == NULL) {
        xmlSecInternalError("xmlSecEncCtxGenerateKey", NULL);
        return(NULL);
    }

    /* success */
    return(key);
}

/**
 * @brief Writes the AgreementMethod XML content into the node.
 * @details Writes the AgreementMethod XML content for the given @p encCtx into @p node.
 * @param encCtx the pointer to encryption context.
 * @param node the pointer to the AgreementMethod XML node.
 * @param keyInfoCtx the pointer to key info context.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecEncCtxAgreementMethodXmlWrite(xmlSecEncCtxPtr encCtx, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    int ret;

    xmlSecAssert2(encCtx != NULL, -1);
    xmlSecAssert2(encCtx->encMethod == NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(node->doc != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* initialize context and add ID attributes to the list of known ids */
    encCtx->operation = xmlSecEncCtxMapOperation(keyInfoCtx->operation);
    if(encCtx->operation == xmlSecTransformOperationNone) {
        xmlSecInternalError2("invalid operation", NULL, "operation=" XMLSEC_ENUM_FMT, XMLSEC_ENUM_CAST(keyInfoCtx->operation));
        return(-1);
    }
    ret = xmlSecAddIDsWithNs(node->doc, node, xmlSecEncIds, NULL);
    if(ret < 0) {
        xmlSecInternalError("xmlSecAddIDsWithNs", NULL);
        return(-1);
    }

    /* the AgreementMethod node is the transform node itself */
    encCtx->transformCtx.parentKeyInfoCtx = keyInfoCtx;
    encCtx->encMethod = xmlSecTransformCtxNodeRead(&(encCtx->transformCtx), node, xmlSecTransformUsageAgreementMethod);
    if(encCtx->encMethod == NULL) {
        xmlSecInternalError("xmlSecTransformCtxNodeRead", xmlSecNodeGetName(node));
        return(-1);
    }
    encCtx->encMethod->operation = encCtx->operation;
    encCtx->keyInfoReadCtx.operation = encCtx->operation;
    encCtx->keyInfoWriteCtx.operation = encCtx->operation;

    /* write */
    if(encCtx->encMethod->id->writeNode != NULL) {
        ret = encCtx->encMethod->id->writeNode(encCtx->encMethod, node, &(encCtx->transformCtx));
        if(ret < 0) {
            xmlSecInternalError("writeNode", xmlSecNodeGetName(node));
            return(-1);
        }
    }

    return(0);
}


#ifndef XMLSEC_NO_MLKEM
/* Append a duplicate of the KEM key data (with the ciphertext) produced by the
 * encapsulation to the key so that it can be serialized in the write phase;
 * the data also stays in the transform context.
 * Note that the KEM ciphertext is stored on the (shared) CEK key rather than
 * per <enc:EncryptedKey> node: the write phase copies it from the key into
 * every <enc:EncryptedKey> node under the KeyInfo. As a result, a KeyInfo
 * with multiple recipients is not supported for KEM methods: every node
 * would be serialized with the first recipient's ciphertext */
static int
xmlSecEncCtxEncryptedKeyAppendKemDataIfPresentToKey(xmlSecKeyPtr key, xmlSecEncCtxPtr encCtx) {
    xmlSecKeyDataPtr kemKeyData;
    xmlSecKeyDataPtr kemKeyDataDup;
    int ret;

    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(encCtx != NULL, -1);

    /* do we have any KEM key data in the transform context? */
    kemKeyData = xmlSecTransformCtxExtraKeyDataGet(&(encCtx->transformCtx), xmlSecKeyDataKEMId);
    if(kemKeyData == NULL) {
        return(0);
    }

    kemKeyDataDup = xmlSecKeyDataDuplicate(kemKeyData);
    if(kemKeyDataDup == NULL) {
        xmlSecInternalError("xmlSecKeyDataDuplicate(kemKeyData)", NULL);
        return(-1);
    }

    ret = xmlSecKeyDataListAdopt(key, kemKeyDataDup);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyDataListAdopt", NULL);
        xmlSecKeyDataDestroy(kemKeyDataDup);
        return(-1);
    }
    /* kemKeyDataDup is now owned by the key */

    /* success */
    return(0);
}

/* Copy a duplicate of the KEM key data from the key to the transform context if present */
static int
xmlSecEncCtxEncryptedKeyAppendKemDataIfPresentToTransformCtx(xmlSecKeyPtr key, xmlSecEncCtxPtr encCtx) {
    xmlSecKeyDataPtr kemKeyData;
    xmlSecKeyDataPtr kemKeyDataDup;
    int ret;

    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(encCtx != NULL, -1);

    /* do we have any KEM key data in the key? */
    kemKeyData = xmlSecKeyDataListGet(key, xmlSecKeyDataKEMId);
    if(kemKeyData == NULL) {
        return(0);
    }

    kemKeyDataDup = xmlSecKeyDataDuplicate(kemKeyData);
    if(kemKeyDataDup == NULL) {
        xmlSecInternalError("xmlSecKeyDataDuplicate(kemKeyData)", NULL);
        return(-1);
    }

    ret = xmlSecTransformCtxExtraKeyDataAdopt(&(encCtx->transformCtx), kemKeyDataDup);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxExtraKeyDataAdopt", NULL);
        xmlSecKeyDataDestroy(kemKeyDataDup);
        return(-1);
    }
    /* kemKeyDataDup is now owned by the transform context */

    /* success */
    return(0);
}

#endif /* XMLSEC_NO_MLKEM */


/**
 * @brief Reads the EncryptedKey XML content from the node.
 * @details Reads the EncryptedKey XML content for the given @p encCtx from @p node. For a key encapsulation
 * mechanism (KEM) the ciphertext is produced and stored in the @p key.
 *
 * @param encCtx the pointer to encryption context.
 * @param node the pointer to the EncryptedKey XML node.
 * @param key the pointer to the key to store the decrypted value.
 * @param keyInfoCtx the pointer to key info context.
 * @return 0 on success or a negative value if an error occurs. Note: when
 * XMLSEC_KEYINFO_FLAGS_ENCKEY_STOP_ON_FAILED_DECRYPTION is not set, a
 * failed or empty decryption also returns 0 with @p key->value left
 * unset, so that the caller can try the next (multi-recipient)
 * EncryptedKey element; callers must therefore check @p key->value, not
 * only the return value.
 */
int
xmlSecEncCtxEncryptedKeyXmlRead(
    xmlSecEncCtxPtr encCtx,
    xmlNodePtr node,
    xmlSecKeyPtr key,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlSecBufferPtr result;
    int ret;

    xmlSecAssert2(encCtx != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(key->value == NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* initialize the operation from the key info context, as the
     * sibling entry points do: without this a fresh (or reset) context
     * keeps operation == xmlSecTransformOperationNone and
     * xmlSecEncCtxEncDataNodeRead() fails, or a stale operation from a
     * previous use encrypts instead of decrypting */
    encCtx->operation = xmlSecEncCtxMapOperation(keyInfoCtx->operation);
    if(encCtx->operation == xmlSecTransformOperationNone) {
        xmlSecInternalError2("invalid operation", NULL, "operation=" XMLSEC_ENUM_FMT, XMLSEC_ENUM_CAST(keyInfoCtx->operation));
        return(-1);
    }

    /* encrypt or decrypt */
    result = xmlSecEncCtxEncryptOrDecryptToBuffer(encCtx, node);
    if((result == NULL) || (xmlSecBufferGetData(result) == NULL)) {
        /* We might have multiple EncryptedKey elements, encrypted
         * for different recipients, but the application can enforce
         * the correct enc key. */
        if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_ENCKEY_STOP_ON_FAILED_DECRYPTION) != 0) {
            if(result == NULL) {
                xmlSecInternalError("xmlSecEncCtxEncryptOrDecryptToBuffer", NULL);
            } else {
                xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_DATA, NULL,
                    "decrypted <enc:EncryptedKey/> data is empty");
            }
            return(-1);
        }
        return(0);
    }

    /* check that the key id is set */
    if(keyInfoCtx->keyReq.keyId == NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_KEY_DATA, NULL, "key id is not set");
        return(-1);
    }

    ret = xmlSecKeyDataBinRead(
        keyInfoCtx->keyReq.keyId, key,
        xmlSecBufferGetData(result),
        xmlSecBufferGetSize(result),
        keyInfoCtx
    );
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyDataBinRead", NULL);
        return(-1);
    }

#ifndef XMLSEC_NO_MLKEM
    ret = xmlSecEncCtxEncryptedKeyAppendKemDataIfPresentToKey(key, encCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecEncCtxEncryptedKeyAppendKemDataIfPresentToKey", NULL);
        return(-1);
    }
#endif /* XMLSEC_NO_MLKEM */

    /* success */
    return(0);
}

static int
xmlSecEncCtxEncryptedKeyWriteKeyToBinary(
    xmlSecKeyPtr key,
    xmlSecByte **buf,
    xmlSecSize *bufSize,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlSecKeyInfoCtx keyInfoCtx2;
    int ret;

    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(key->value != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(bufSize != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    ret = xmlSecKeyInfoCtxInitialize(&keyInfoCtx2, NULL);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoCtxInitialize", NULL);
        return(-1);
    }

    ret = xmlSecKeyInfoCtxCopyUserPref(&keyInfoCtx2, keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoCtxCopyUserPref", NULL);
        xmlSecKeyInfoCtxFinalize(&keyInfoCtx2);
        return(-1);
    }

    keyInfoCtx2.keyReq.keyType = xmlSecKeyDataTypeAny;
    ret = xmlSecKeyDataBinWrite(key->value->id, key, buf, bufSize, &keyInfoCtx2);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyDataBinWrite", NULL);
        xmlSecKeyInfoCtxFinalize(&keyInfoCtx2);
        return(-1);
    }

    /* done */
    xmlSecKeyInfoCtxFinalize(&keyInfoCtx2);
    return(0);
}

/**
 * @brief Writes the EncryptedKey XML content into the node.
 * @details Writes the EncryptedKey XML content for the given @p encCtx into @p node. For a key encapsulation
 * mechanism (KEM) the ciphertext produced during the read phase (stored in the KEM key data of the key) is
 * serialized, otherwise the key is encrypted with the encryption method (the KEM-ness is detected from the
 * presence of the KEM key data in the key)
 *
 * @param encCtx the pointer to encryption context.
 * @param node the pointer to the EncryptedKey XML node.
 * @param key the pointer to the key to be written (for a KEM method it must carry the KEM key data with
 * the ciphertext).
 * @param keyInfoCtx the pointer to key info context.
 * @return 0 on success or a negative value if an error occurs (on failure, the XML tree may be left in
 * an inconsistent state with partial content added to the tree).
 */
int
xmlSecEncCtxEncryptedKeyXmlWrite(
    xmlSecEncCtxPtr encCtx,
    xmlNodePtr node,
    xmlSecKeyPtr key,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlSecByte* keyBuf = NULL;
    xmlSecSize keySize = 0;
    int res = -1;
    int ret;

    xmlSecAssert2(encCtx != NULL, -1);
    xmlSecAssert2(encCtx->encMethod == NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(node->doc != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* initialize context and add ID attributes to the list of known ids */
    encCtx->operation = xmlSecEncCtxMapOperation(keyInfoCtx->operation);
    if(encCtx->operation == xmlSecTransformOperationNone) {
        xmlSecInternalError2("invalid operation", NULL, "operation=" XMLSEC_ENUM_FMT, XMLSEC_ENUM_CAST(keyInfoCtx->operation));
        goto done;
    }
    ret = xmlSecAddIDsWithNs(node->doc, node, xmlSecEncIds, NULL);
    if(ret < 0) {
        xmlSecInternalError("xmlSecAddIDsWithNs", NULL);
        goto done;
    }

    /* read the EncryptedKey node: the EncryptionMethod and the KeyInfo (the recipient's public key);
     * this builds the transform and finds the recipient key */
    ret = xmlSecEncCtxEncDataNodeRead(encCtx, node, 1); /* add Base64 if needed */
    if(ret < 0) {
        xmlSecInternalError("xmlSecEncCtxEncDataNodeRead", NULL);
        goto done;
    }

#ifndef XMLSEC_NO_MLKEM
    ret = xmlSecEncCtxEncryptedKeyAppendKemDataIfPresentToTransformCtx(key, encCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecEncCtxEncryptedKeyAppendKemDataIfPresentToTransformCtx", NULL);
        goto done;
    }
#endif /* XMLSEC_NO_MLKEM */

    /* dump the key to a binary buffer */
    ret = xmlSecEncCtxEncryptedKeyWriteKeyToBinary(key, &keyBuf, &keySize, keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecEncCtxEncryptedKeyWriteKeyToBinary", NULL);
        goto done;
    }

    /* encrypt the key */
    ret = xmlSecTransformCtxBinaryExecute(&(encCtx->transformCtx), keyBuf, keySize);
    if((ret < 0) || (encCtx->transformCtx.result == NULL)) {
        xmlSecInternalError("xmlSecTransformCtxBinaryExecute", NULL);
        goto done;
    }
    encCtx->result = encCtx->transformCtx.result;

    /* write the EncryptedKey node */
    ret = xmlSecEncCtxEncDataNodeWrite(encCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecEncCtxEncDataNodeWrite", NULL);
        goto done;
    }

    /* success */
    res = 0;

done:
    if(keyBuf != NULL) {
        xmlSecMemCleanse(keyBuf, keySize);
        xmlFree(keyBuf);
    }
    encCtx->result = NULL;

    return(res);
}

/**
 * @brief Gets failure reason as a string.
 * @param failureReason the failure reason.
 * @return failure reason as a string.
 */
const char*
xmlSecEncCtxGetFailureReasonString(xmlSecEncFailureReason failureReason) {
    switch(failureReason) {
    case xmlSecEncFailureReasonKeyNotFound:
        return "KEY-NOT-FOUND";

    case xmlSecEncFailureReasonUnknown:
    default:
        return "UNKNOWN";
    }
}

#else /* XMLSEC_NO_XMLENC */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* XMLSEC_NO_XMLENC */
