/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library XML Encryption unit tests.
 */
#include <libxml/tree.h>

/* must be included before any other xmlsec header */
#include "unit_tests.h"
#include <xmlsec/private.h>
#include <xmlsec/buffer.h>
#include <xmlsec/keys.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/transforms.h>
#include <xmlsec/xmlenc.h>
#include <xmlsec/private/keyinfo.h>
#include <xmlsec/private/transforms.h>
#include <xmlsec/private/transforms_ctx.h>
#include <xmlsec/private/xmlenc.h>

#ifndef XMLSEC_NO_XMLENC

/******************************************************************************
 *
 * xmlSecEncCtxGet*() / xmlSecEncCtxSet*()
 *
 *****************************************************************************/
static void
test_xmlSecEncCtxAccessors(void) {
    xmlSecEncCtxPtr encCtx;
    xmlSecKeyInfoCtxPtr keyInfoCtx;
    xmlSecKeyInfoCtxPtr keyInfoReadCtx;
    xmlSecKeyInfoCtxPtr keyInfoWriteCtx;
    xmlSecTransformCtxPtr transformCtx;
    xmlSecTransformCtxPtr srcTransformCtx;
    xmlSecKeyPtr key;
    int sentinel = 42;

    testStart("xmlSecEncCtxGet*/Set* field accessors");

    encCtx = xmlSecEncCtxCreate(NULL);
    if(encCtx == NULL) {
        testLog("Error: xmlSecEncCtxCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* defaults of a fresh context */
    if((xmlSecEncCtxGetUserData(encCtx) != NULL) ||
       (xmlSecEncCtxGetFlags(encCtx) != 0) ||
       (xmlSecEncCtxGetMode(encCtx) != xmlSecEncCtxModeEncryptedData) ||
       (xmlSecEncCtxGetDefEncMethodId(encCtx) != xmlSecTransformIdUnknown) ||
       (xmlSecEncCtxGetEncKey(encCtx) != NULL)) {
        testLog("Error: a fresh context does not have the expected defaults\n");
        xmlSecEncCtxDestroy(encCtx);
        testFinishedFailure();
        return;
    }

    /* embedded contexts are present and their address is stable */
    keyInfoReadCtx = xmlSecEncCtxGetKeyInfoReadCtx(encCtx);
    keyInfoWriteCtx = xmlSecEncCtxGetKeyInfoWriteCtx(encCtx);
    transformCtx = xmlSecEncCtxGetTransformCtx(encCtx);
    if((keyInfoReadCtx == NULL) || (keyInfoWriteCtx == NULL) || (transformCtx == NULL) ||
       (keyInfoReadCtx == keyInfoWriteCtx) ||
       (xmlSecEncCtxGetKeyInfoReadCtx(encCtx) != keyInfoReadCtx) ||
       (xmlSecEncCtxGetKeyInfoWriteCtx(encCtx) != keyInfoWriteCtx) ||
       (xmlSecEncCtxGetTransformCtx(encCtx) != transformCtx)) {
        testLog("Error: embedded context getters returned unexpected pointers\n");
        xmlSecEncCtxDestroy(encCtx);
        testFinishedFailure();
        return;
    }

    /* scalar setters */
    if((xmlSecEncCtxSetUserData(encCtx, &sentinel) < 0) ||
       (xmlSecEncCtxSetFlags(encCtx, XMLSEC_ENC_FLAGS_RETURN_REPLACED_NODE) < 0) ||
       (xmlSecEncCtxSetMode(encCtx, xmlSecEncCtxModeEncryptedKey) < 0) ||
       (xmlSecEncCtxSetDefEncMethodId(encCtx, xmlSecTransformBase64Id) < 0)) {
        testLog("Error: a scalar setter failed\n");
        xmlSecEncCtxDestroy(encCtx);
        testFinishedFailure();
        return;
    }
    if((xmlSecEncCtxGetUserData(encCtx) != &sentinel) ||
       (xmlSecEncCtxGetFlags(encCtx) != XMLSEC_ENC_FLAGS_RETURN_REPLACED_NODE) ||
       (xmlSecEncCtxGetMode(encCtx) != xmlSecEncCtxModeEncryptedKey) ||
       (xmlSecEncCtxGetDefEncMethodId(encCtx) != xmlSecTransformBase64Id)) {
        testLog("Error: a scalar getter did not return the value set by its setter\n");
        xmlSecEncCtxDestroy(encCtx);
        testFinishedFailure();
        return;
    }

    /* enc key: the context takes ownership and replaces the previous key */
    key = xmlSecKeyCreate();
    if(key == NULL) {
        testLog("Error: xmlSecKeyCreate failed\n");
        xmlSecEncCtxDestroy(encCtx);
        testFinishedFailure();
        return;
    }
    if(xmlSecEncCtxSetEncKey(encCtx, key) < 0 ||
       (xmlSecEncCtxGetEncKey(encCtx) != key)) {
        testLog("Error: xmlSecEncCtxSetEncKey/GetEncKey round trip failed\n");
        xmlSecEncCtxDestroy(encCtx);
        testFinishedFailure();
        return;
    }
    if(xmlSecEncCtxSetEncKey(encCtx, NULL) < 0 ||
       (xmlSecEncCtxGetEncKey(encCtx) != NULL)) {
        testLog("Error: xmlSecEncCtxSetEncKey(NULL) did not clear the key\n");
        xmlSecEncCtxDestroy(encCtx);
        testFinishedFailure();
        return;
    }

    /* embedded context setters copy user preferences, not ownership */
    keyInfoCtx = xmlSecKeyInfoCtxCreate(NULL);
    srcTransformCtx = xmlSecTransformCtxCreate();
    if((keyInfoCtx == NULL) || (srcTransformCtx == NULL)) {
        testLog("Error: failed to create source contexts\n");
        if(keyInfoCtx != NULL) {
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        }
        if(srcTransformCtx != NULL) {
            xmlSecTransformCtxDestroy(srcTransformCtx);
        }
        xmlSecEncCtxDestroy(encCtx);
        testFinishedFailure();
        return;
    }
    keyInfoCtx->flags = XMLSEC_KEYINFO_FLAGS_STOP_ON_UNKNOWN_CHILD;
    keyInfoCtx->userData = &sentinel;
    srcTransformCtx->flags = XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT;
    srcTransformCtx->enabledUris = xmlSecTransformUriTypeLocal;
    srcTransformCtx->maxDepth = 7;
    if((xmlSecEncCtxSetKeyInfoReadCtx(encCtx, keyInfoCtx) < 0) ||
       (xmlSecEncCtxSetKeyInfoWriteCtx(encCtx, keyInfoCtx) < 0) ||
       (xmlSecEncCtxSetTransformCtx(encCtx, srcTransformCtx) < 0)) {
        testLog("Error: an embedded context setter failed\n");
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecTransformCtxDestroy(srcTransformCtx);
        xmlSecEncCtxDestroy(encCtx);
        testFinishedFailure();
        return;
    }
    if((xmlSecEncCtxGetKeyInfoReadCtx(encCtx) != keyInfoReadCtx) ||
       (xmlSecEncCtxGetKeyInfoWriteCtx(encCtx) != keyInfoWriteCtx) ||
       (xmlSecEncCtxGetTransformCtx(encCtx) != transformCtx) ||
       (keyInfoReadCtx->flags != XMLSEC_KEYINFO_FLAGS_STOP_ON_UNKNOWN_CHILD) ||
       (keyInfoWriteCtx->flags != XMLSEC_KEYINFO_FLAGS_STOP_ON_UNKNOWN_CHILD) ||
       (keyInfoReadCtx->userData != &sentinel) ||
       (keyInfoReadCtx->mode != xmlSecKeyInfoModeRead) ||
       (keyInfoWriteCtx->mode != xmlSecKeyInfoModeWrite) ||
       (transformCtx->flags != XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT) ||
       (transformCtx->enabledUris != xmlSecTransformUriTypeLocal) ||
       (transformCtx->maxDepth != 7)) {
        testLog("Error: embedded context setter did not copy user preferences\n");
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecTransformCtxDestroy(srcTransformCtx);
        xmlSecEncCtxDestroy(encCtx);
        testFinishedFailure();
        return;
    }

    xmlSecKeyInfoCtxDestroy(keyInfoCtx);
    xmlSecTransformCtxDestroy(srcTransformCtx);
    xmlSecEncCtxDestroy(encCtx);
    testFinishedSuccess();
}

/******************************************************************************
 *
 * xmlSecEncCtxGet*() for read-only fields
 *
 *****************************************************************************/
static void
test_xmlSecEncCtxGetOnlyAccessors(void) {
    xmlSecEncCtxPtr encCtx;
    xmlSecBufferPtr result;
    xmlSecTransformPtr encMethod;
    xmlNodePtr encDataNode;
    xmlNodePtr encMethodNode;
    xmlNodePtr keyInfoNode;
    xmlNodePtr cipherValueNode;
    xmlNodePtr replacedNodeList;
    int success = 1;

    testStart("xmlSecEncCtxGet* read-only field accessors");

    encCtx = xmlSecEncCtxCreate(NULL);
    if(encCtx == NULL) {
        testLog("Error: xmlSecEncCtxCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* defaults of a fresh context */
    if((xmlSecEncCtxGetOperation(encCtx) != xmlSecTransformOperationNone) ||
       (xmlSecEncCtxGetResult(encCtx) != NULL) ||
       (xmlSecEncCtxGetResultBase64Encoded(encCtx) != 0) ||
       (xmlSecEncCtxGetResultReplaced(encCtx) != 0) ||
       (xmlSecEncCtxGetReplacedNodeList(encCtx) != NULL) ||
       (xmlSecEncCtxGetEncMethod(encCtx) != NULL) ||
       (xmlSecEncCtxGetFailureReason(encCtx) != xmlSecEncFailureReasonUnknown) ||
       (xmlSecEncCtxGetId(encCtx) != NULL) ||
       (xmlSecEncCtxGetType(encCtx) != NULL) ||
       (xmlSecEncCtxGetMimeType(encCtx) != NULL) ||
       (xmlSecEncCtxGetEncoding(encCtx) != NULL) ||
       (xmlSecEncCtxGetRecipient(encCtx) != NULL) ||
       (xmlSecEncCtxGetCarriedKeyName(encCtx) != NULL) ||
       (xmlSecEncCtxGetEncDataNode(encCtx) != NULL) ||
       (xmlSecEncCtxGetEncMethodNode(encCtx) != NULL) ||
       (xmlSecEncCtxGetKeyInfoNode(encCtx) != NULL) ||
       (xmlSecEncCtxGetCipherValueNode(encCtx) != NULL)) {
        testLog("Error: a fresh context does not have the expected defaults\n");
        xmlSecEncCtxDestroy(encCtx);
        testFinishedFailure();
        return;
    }

    /* read-only fields are normally populated by encrypt/decrypt operations;
     * assign them directly (the unit tests include the private header) and
     * check that the getters return exactly what was stored */
    result = xmlSecBufferCreate(4);
    encMethod = (result != NULL) ? xmlSecTransformCreate(xmlSecTransformBase64Id) : NULL;
    encDataNode = (encMethod != NULL) ? xmlNewNode(NULL, BAD_CAST "EncryptedData") : NULL;
    encMethodNode = (encDataNode != NULL) ? xmlNewNode(NULL, BAD_CAST "EncryptionMethod") : NULL;
    keyInfoNode = (encMethodNode != NULL) ? xmlNewNode(NULL, BAD_CAST "KeyInfo") : NULL;
    cipherValueNode = (keyInfoNode != NULL) ? xmlNewNode(NULL, BAD_CAST "CipherValue") : NULL;
    replacedNodeList = (cipherValueNode != NULL) ? xmlNewNode(NULL, BAD_CAST "Replaced") : NULL;
    if((result == NULL) || (encMethod == NULL) || (encDataNode == NULL) ||
       (encMethodNode == NULL) || (keyInfoNode == NULL) ||
       (cipherValueNode == NULL) || (replacedNodeList == NULL)) {
        testLog("Error: failed to allocate values for the read-only fields\n");
        success = 0;
        goto done;
    }

    encCtx->operation = xmlSecTransformOperationEncrypt;
    encCtx->result = result;
    encCtx->resultBase64Encoded = 1;
    encCtx->resultReplaced = 1;
    encCtx->replacedNodeList = replacedNodeList;
    encCtx->encMethod = encMethod;
    encCtx->failureReason = xmlSecEncFailureReasonKeyNotFound;
    encCtx->id = xmlStrdup(BAD_CAST "enc-id");
    encCtx->type = xmlStrdup(BAD_CAST "http://www.w3.org/2001/04/xmlenc#Element");
    encCtx->mimeType = xmlStrdup(BAD_CAST "text/plain");
    encCtx->encoding = xmlStrdup(BAD_CAST "http://www.w3.org/2001/04/xmlenc#Base64");
    encCtx->recipient = xmlStrdup(BAD_CAST "recipient@example.com");
    encCtx->carriedKeyName = xmlStrdup(BAD_CAST "carried-key");
    encCtx->encDataNode = encDataNode;
    encCtx->encMethodNode = encMethodNode;
    encCtx->keyInfoNode = keyInfoNode;
    encCtx->cipherValueNode = cipherValueNode;

    if((xmlSecEncCtxGetOperation(encCtx) != xmlSecTransformOperationEncrypt) ||
       (xmlSecEncCtxGetResult(encCtx) != result) ||
       (xmlSecEncCtxGetResultBase64Encoded(encCtx) != 1) ||
       (xmlSecEncCtxGetResultReplaced(encCtx) != 1) ||
       (xmlSecEncCtxGetReplacedNodeList(encCtx) != replacedNodeList) ||
       (xmlSecEncCtxGetEncMethod(encCtx) != encMethod) ||
       (xmlSecEncCtxGetFailureReason(encCtx) != xmlSecEncFailureReasonKeyNotFound) ||
       (xmlSecEncCtxGetId(encCtx) == NULL) ||
       (!xmlStrEqual(xmlSecEncCtxGetId(encCtx), BAD_CAST "enc-id")) ||
       (xmlSecEncCtxGetType(encCtx) == NULL) ||
       (!xmlStrEqual(xmlSecEncCtxGetType(encCtx),
                     BAD_CAST "http://www.w3.org/2001/04/xmlenc#Element")) ||
       (xmlSecEncCtxGetMimeType(encCtx) == NULL) ||
       (!xmlStrEqual(xmlSecEncCtxGetMimeType(encCtx), BAD_CAST "text/plain")) ||
       (xmlSecEncCtxGetEncoding(encCtx) == NULL) ||
       (!xmlStrEqual(xmlSecEncCtxGetEncoding(encCtx),
                     BAD_CAST "http://www.w3.org/2001/04/xmlenc#Base64")) ||
       (xmlSecEncCtxGetRecipient(encCtx) == NULL) ||
       (!xmlStrEqual(xmlSecEncCtxGetRecipient(encCtx), BAD_CAST "recipient@example.com")) ||
       (xmlSecEncCtxGetCarriedKeyName(encCtx) == NULL) ||
       (!xmlStrEqual(xmlSecEncCtxGetCarriedKeyName(encCtx), BAD_CAST "carried-key")) ||
       (xmlSecEncCtxGetEncDataNode(encCtx) != encDataNode) ||
       (xmlSecEncCtxGetEncMethodNode(encCtx) != encMethodNode) ||
       (xmlSecEncCtxGetKeyInfoNode(encCtx) != keyInfoNode) ||
       (xmlSecEncCtxGetCipherValueNode(encCtx) != cipherValueNode)) {
        testLog("Error: a read-only getter did not return the stored field value\n");
        success = 0;
    }

done:
    /* the context does not take ownership of directly assigned result,
     * encMethod or node pointers; the attribute strings are freed by
     * xmlSecEncCtxDestroy */
    if(result != NULL) {
        xmlSecBufferDestroy(result);
        encCtx->result = NULL;
    }
    if(encMethod != NULL) {
        xmlSecTransformDestroy(encMethod);
        encCtx->encMethod = NULL;
    }
    if(encDataNode != NULL) {
        xmlFreeNode(encDataNode);
        encCtx->encDataNode = NULL;
    }
    if(encMethodNode != NULL) {
        xmlFreeNode(encMethodNode);
        encCtx->encMethodNode = NULL;
    }
    if(keyInfoNode != NULL) {
        xmlFreeNode(keyInfoNode);
        encCtx->keyInfoNode = NULL;
    }
    if(cipherValueNode != NULL) {
        xmlFreeNode(cipherValueNode);
        encCtx->cipherValueNode = NULL;
    }
    if(replacedNodeList != NULL) {
        xmlFreeNode(replacedNodeList);
        encCtx->replacedNodeList = NULL;
    }
    xmlSecEncCtxDestroy(encCtx);

    if(success != 0) {
        testFinishedSuccess();
    } else {
        testFinishedFailure();
    }
}

/******************************************************************************
 *
 * exported entry point
 *
 *****************************************************************************/
int
test_xmlenc(void) {
    int success = 1;

    testGroupStart("xmlSecEncCtxGet*/Set*");
    test_xmlSecEncCtxAccessors();
    test_xmlSecEncCtxGetOnlyAccessors();
    if(testGroupFinished() != 1) { success = 0; }

    return(success);
}

#endif /* XMLSEC_NO_XMLENC */
