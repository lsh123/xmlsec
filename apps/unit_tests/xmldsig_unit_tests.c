/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library XMLDSig unit tests.
 */
#include <libxml/tree.h>

/* must be included before any other xmlsec header */
#include "unit_tests.h"
#include <xmlsec/private.h>
#include <xmlsec/keys.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/transforms.h>
#include <xmlsec/xmldsig.h>
#include <xmlsec/private/keyinfo.h>
#include <xmlsec/private/transforms_ctx.h>
#include <xmlsec/private/xmldsig.h>

#ifndef XMLSEC_NO_XMLDSIG

/******************************************************************************
 *
 * xmlSecDSigCtxEnabledSignatureTransforms*() /
 * xmlSecDSigCtxEnabledReferenceTransforms*()
 *
 *****************************************************************************/
static void
test_xmlSecDSigCtxEnabledTransforms_local_only(void) {
    xmlSecDSigCtxPtr dsigCtx;
    xmlSecTransformId* all;

    testStart("xmlSecDSigCtxEnabledSignature/ReferenceTransforms: local sets only");

    dsigCtx = xmlSecDSigCtxCreate(NULL);
    if(dsigCtx == NULL) {
        testLog("Error: xmlSecDSigCtxCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* both local sets start empty: Contains reports only local membership */
    if((xmlSecDSigCtxEnabledSignatureTransformsContains(dsigCtx, xmlSecTransformBase64Id) != 0) ||
       (xmlSecDSigCtxEnabledReferenceTransformsContains(dsigCtx, xmlSecTransformBase64Id) != 0)) {
        testLog("Error: a fresh context should have no explicitly enabled transforms\n");
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }

    if(xmlSecDSigCtxEnabledSignatureTransformsAdd(dsigCtx, xmlSecTransformBase64Id) < 0) {
        testLog("Error: failed to add a signature transform\n");
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }
    if(xmlSecDSigCtxEnabledReferenceTransformsAdd(dsigCtx, xmlSecTransformXPointerId) < 0) {
        testLog("Error: failed to add a reference transform\n");
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }

    /* each Contains only sees its own local set */
    if((xmlSecDSigCtxEnabledSignatureTransformsContains(dsigCtx, xmlSecTransformBase64Id) != 1) ||
       (xmlSecDSigCtxEnabledSignatureTransformsContains(dsigCtx, xmlSecTransformXPointerId) != 0) ||
       (xmlSecDSigCtxEnabledReferenceTransformsContains(dsigCtx, xmlSecTransformXPointerId) != 1) ||
       (xmlSecDSigCtxEnabledReferenceTransformsContains(dsigCtx, xmlSecTransformBase64Id) != 0)) {
        testLog("Error: signature and reference enabled sets are not independent\n");
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }

    all = xmlSecDSigCtxEnabledSignatureTransformsGetAll(dsigCtx);
    if((all == NULL) || (all[0] != xmlSecTransformBase64Id) ||
       (all[1] != xmlSecTransformIdUnknown)) {
        testLog("Error: signature GetAll should return only the signature transform\n");
        xmlFree(all);
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }
    xmlFree(all);
    all = xmlSecDSigCtxEnabledReferenceTransformsGetAll(dsigCtx);
    if((all == NULL) || (all[0] != xmlSecTransformXPointerId) ||
       (all[1] != xmlSecTransformIdUnknown)) {
        testLog("Error: reference GetAll should return only the reference transform\n");
        xmlFree(all);
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }
    xmlFree(all);

    /* clearing one local set leaves the other untouched */
    xmlSecDSigCtxEnabledSignatureTransformsClear(dsigCtx);
    if((xmlSecDSigCtxEnabledSignatureTransformsContains(dsigCtx, xmlSecTransformBase64Id) != 0) ||
       (xmlSecDSigCtxEnabledReferenceTransformsContains(dsigCtx, xmlSecTransformXPointerId) != 1)) {
        testLog("Error: clearing the signature set affected the reference set\n");
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }
    all = xmlSecDSigCtxEnabledSignatureTransformsGetAll(dsigCtx);
    if((all == NULL) || (all[0] != xmlSecTransformIdUnknown)) {
        testLog("Error: signature GetAll after Clear should return only the NULL terminator\n");
        xmlFree(all);
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }
    xmlFree(all);

    xmlSecDSigCtxEnabledReferenceTransformsClear(dsigCtx);
    if(xmlSecDSigCtxEnabledReferenceTransformsContains(dsigCtx, xmlSecTransformXPointerId) != 0) {
        testLog("Error: clearing the reference set did not empty it\n");
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }

    xmlSecDSigCtxDestroy(dsigCtx);
    testFinishedSuccess();
}

/******************************************************************************
 *
 * xmlSecDSigCtxGet*() / xmlSecDSigCtxSet*()
 *
 *****************************************************************************/
static int
test_xmlSecDSigCtxAccessors_preExecuteCallback(xmlSecTransformCtxPtr transformCtx) {
    (void)transformCtx;
    return(0);
}

static void
test_xmlSecDSigCtxAccessors(void) {
    xmlSecDSigCtxPtr dsigCtx;
    xmlSecKeyInfoCtxPtr keyInfoCtx;
    xmlSecKeyInfoCtxPtr keyInfoReadCtx;
    xmlSecKeyInfoCtxPtr keyInfoWriteCtx;
    xmlSecTransformCtxPtr transformCtx;
    xmlSecTransformCtxPtr srcTransformCtx;
    xmlSecKeyPtr key;
    int sentinel = 42;

    testStart("xmlSecDSigCtxGet*/Set* field accessors");

    dsigCtx = xmlSecDSigCtxCreate(NULL);
    if(dsigCtx == NULL) {
        testLog("Error: xmlSecDSigCtxCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* defaults of a fresh context */
    if((xmlSecDSigCtxGetUserData(dsigCtx) != NULL) ||
       (xmlSecDSigCtxGetFlags(dsigCtx) != 0) ||
       (xmlSecDSigCtxGetEnabledReferenceUris(dsigCtx) !=
        (xmlSecTransformUriTypeEmpty | xmlSecTransformUriTypeSameDocument)) ||
       (xmlSecDSigCtxGetReferencePreExecuteCallback(dsigCtx) != NULL) ||
       (xmlSecDSigCtxGetDefSignMethodId(dsigCtx) != xmlSecTransformIdUnknown) ||
       (xmlSecDSigCtxGetDefC14NMethodId(dsigCtx) != xmlSecTransformIdUnknown) ||
       (xmlSecDSigCtxGetDefDigestMethodId(dsigCtx) != xmlSecTransformIdUnknown) ||
       (xmlSecDSigCtxGetSignKey(dsigCtx) != NULL) ||
       (xmlSecDSigCtxGetOperation(dsigCtx) != xmlSecTransformOperationNone) ||
       (xmlSecDSigCtxGetResult(dsigCtx) != NULL) ||
       (xmlSecDSigCtxGetStatus(dsigCtx) != xmlSecDSigStatusUnknown) ||
       (xmlSecDSigCtxGetFailureReason(dsigCtx) != xmlSecDSigFailureReasonUnknown) ||
       (xmlSecDSigCtxGetSignMethod(dsigCtx) != NULL) ||
       (xmlSecDSigCtxGetC14NMethod(dsigCtx) != NULL) ||
       (xmlSecDSigCtxGetSignValueNode(dsigCtx) != NULL) ||
       (xmlSecDSigCtxGetId(dsigCtx) != NULL) ||
       (xmlSecDSigCtxGetMaxReferences(dsigCtx) != XMLSEC_DSIG_CTX_DEFAULT_MAX_REFERENCES) ||
       (xmlSecDSigCtxGetCurReferences(dsigCtx) != 0)) {
        testLog("Error: a fresh context does not have the expected defaults\n");
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }

    /* embedded contexts are present and their address is stable */
    keyInfoReadCtx = xmlSecDSigCtxGetKeyInfoReadCtx(dsigCtx);
    keyInfoWriteCtx = xmlSecDSigCtxGetKeyInfoWriteCtx(dsigCtx);
    transformCtx = xmlSecDSigCtxGetTransformCtx(dsigCtx);
    if((keyInfoReadCtx == NULL) || (keyInfoWriteCtx == NULL) || (transformCtx == NULL) ||
       (keyInfoReadCtx == keyInfoWriteCtx) ||
       (xmlSecDSigCtxGetKeyInfoReadCtx(dsigCtx) != keyInfoReadCtx) ||
       (xmlSecDSigCtxGetTransformCtx(dsigCtx) != transformCtx)) {
        testLog("Error: embedded context getters returned unexpected pointers\n");
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }

    /* scalar setters */
    if((xmlSecDSigCtxSetUserData(dsigCtx, &sentinel) < 0) ||
       (xmlSecDSigCtxSetFlags(dsigCtx, XMLSEC_DSIG_FLAGS_IGNORE_MANIFESTS) < 0) ||
       (xmlSecDSigCtxSetEnabledReferenceUris(dsigCtx, xmlSecTransformUriTypeEmpty) < 0) ||
       (xmlSecDSigCtxSetReferencePreExecuteCallback(dsigCtx,
                                                    test_xmlSecDSigCtxAccessors_preExecuteCallback) < 0) ||
       (xmlSecDSigCtxSetDefSignMethodId(dsigCtx, xmlSecTransformBase64Id) < 0) ||
       (xmlSecDSigCtxSetDefC14NMethodId(dsigCtx, xmlSecTransformInclC14NId) < 0) ||
       (xmlSecDSigCtxSetDefDigestMethodId(dsigCtx, xmlSecTransformEnvelopedId) < 0) ||
       (xmlSecDSigCtxSetMaxReferences(dsigCtx, 3) < 0)) {
        testLog("Error: a scalar setter failed\n");
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }
    if((xmlSecDSigCtxGetUserData(dsigCtx) != &sentinel) ||
       (xmlSecDSigCtxGetFlags(dsigCtx) != XMLSEC_DSIG_FLAGS_IGNORE_MANIFESTS) ||
       (xmlSecDSigCtxGetEnabledReferenceUris(dsigCtx) != xmlSecTransformUriTypeEmpty) ||
       (xmlSecDSigCtxGetReferencePreExecuteCallback(dsigCtx) !=
        test_xmlSecDSigCtxAccessors_preExecuteCallback) ||
       (xmlSecDSigCtxGetDefSignMethodId(dsigCtx) != xmlSecTransformBase64Id) ||
       (xmlSecDSigCtxGetDefC14NMethodId(dsigCtx) != xmlSecTransformInclC14NId) ||
       (xmlSecDSigCtxGetDefDigestMethodId(dsigCtx) != xmlSecTransformEnvelopedId) ||
       (xmlSecDSigCtxGetMaxReferences(dsigCtx) != 3)) {
        testLog("Error: a scalar getter did not return the value set by its setter\n");
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }

    /* sign key: the context takes ownership and replaces the previous key */
    key = xmlSecKeyCreate();
    if(key == NULL) {
        testLog("Error: xmlSecKeyCreate failed\n");
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }
    if(xmlSecDSigCtxSetSignKey(dsigCtx, key) < 0 ||
       (xmlSecDSigCtxGetSignKey(dsigCtx) != key)) {
        testLog("Error: xmlSecDSigCtxSetSignKey/GetSignKey round trip failed\n");
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }
    if(xmlSecDSigCtxSetSignKey(dsigCtx, NULL) < 0 ||
       (xmlSecDSigCtxGetSignKey(dsigCtx) != NULL)) {
        testLog("Error: xmlSecDSigCtxSetSignKey(NULL) did not clear the key\n");
        xmlSecDSigCtxDestroy(dsigCtx);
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
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }
    keyInfoCtx->flags = XMLSEC_KEYINFO_FLAGS_STOP_ON_UNKNOWN_CHILD;
    keyInfoCtx->userData = &sentinel;
    srcTransformCtx->flags = XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT;
    srcTransformCtx->enabledUris = xmlSecTransformUriTypeLocal;
    srcTransformCtx->maxDepth = 7;
    if((xmlSecDSigCtxSetKeyInfoReadCtx(dsigCtx, keyInfoCtx) < 0) ||
       (xmlSecDSigCtxSetKeyInfoWriteCtx(dsigCtx, keyInfoCtx) < 0) ||
       (xmlSecDSigCtxSetTransformCtx(dsigCtx, srcTransformCtx) < 0)) {
        testLog("Error: an embedded context setter failed\n");
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecTransformCtxDestroy(srcTransformCtx);
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }
    if((xmlSecDSigCtxGetKeyInfoReadCtx(dsigCtx) != keyInfoReadCtx) ||
       (xmlSecDSigCtxGetTransformCtx(dsigCtx) != transformCtx) ||
       (keyInfoReadCtx->flags != XMLSEC_KEYINFO_FLAGS_STOP_ON_UNKNOWN_CHILD) ||
       (keyInfoWriteCtx->flags != XMLSEC_KEYINFO_FLAGS_STOP_ON_UNKNOWN_CHILD) ||
       (keyInfoReadCtx->userData != &sentinel) ||
       (transformCtx->flags != XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT) ||
       (transformCtx->enabledUris != xmlSecTransformUriTypeLocal) ||
       (transformCtx->maxDepth != 7)) {
        testLog("Error: embedded context setter did not copy user preferences\n");
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecTransformCtxDestroy(srcTransformCtx);
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }

    xmlSecKeyInfoCtxDestroy(keyInfoCtx);
    xmlSecTransformCtxDestroy(srcTransformCtx);
    xmlSecDSigCtxDestroy(dsigCtx);
    testFinishedSuccess();
}

/******************************************************************************
 *
 * xmlSecDSigReferenceCtxGet*() / xmlSecDSigReferenceCtxSet*()
 *
 *****************************************************************************/
static void
test_xmlSecDSigReferenceCtxAccessors(void) {
    xmlSecDSigCtxPtr dsigCtx;
    xmlSecDSigReferenceCtxPtr dsigRefCtx;
    xmlSecTransformCtxPtr transformCtx;
    xmlSecTransformCtxPtr srcTransformCtx;
    int sentinel = 42;
    int otherSentinel = 7;

    testStart("xmlSecDSigReferenceCtxGet*/Set* field accessors");

    dsigCtx = xmlSecDSigCtxCreate(NULL);
    if(dsigCtx == NULL) {
        testLog("Error: xmlSecDSigCtxCreate failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecDSigCtxSetUserData(dsigCtx, &sentinel) < 0) {
        testLog("Error: xmlSecDSigCtxSetUserData failed\n");
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }

    dsigRefCtx = xmlSecDSigReferenceCtxCreate(dsigCtx, xmlSecDSigReferenceOriginSignedInfo);
    if(dsigRefCtx == NULL) {
        testLog("Error: xmlSecDSigReferenceCtxCreate failed\n");
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }

    /* defaults of a fresh context: userData is inherited from the parent,
     * origin is the one passed to Create, results are empty */
    transformCtx = xmlSecDSigReferenceCtxGetTransformCtx(dsigRefCtx);
    if((xmlSecDSigReferenceCtxGetUserData(dsigRefCtx) != &sentinel) ||
       (xmlSecDSigReferenceCtxGetOrigin(dsigRefCtx) != xmlSecDSigReferenceOriginSignedInfo) ||
       (transformCtx == NULL) ||
       (xmlSecDSigReferenceCtxGetTransformCtx(dsigRefCtx) != transformCtx) ||
       (xmlSecDSigReferenceCtxGetDigestMethod(dsigRefCtx) != NULL) ||
       (xmlSecDSigReferenceCtxGetResult(dsigRefCtx) != NULL) ||
       (xmlSecDSigReferenceCtxGetStatus(dsigRefCtx) != xmlSecDSigStatusUnknown) ||
       (xmlSecDSigReferenceCtxGetId(dsigRefCtx) != NULL) ||
       (xmlSecDSigReferenceCtxGetUri(dsigRefCtx) != NULL) ||
       (xmlSecDSigReferenceCtxGetType(dsigRefCtx) != NULL)) {
        testLog("Error: a fresh reference context does not have the expected defaults\n");
        xmlSecDSigReferenceCtxDestroy(dsigRefCtx);
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }

    /* userData and origin setters */
    if((xmlSecDSigReferenceCtxSetUserData(dsigRefCtx, &otherSentinel) < 0) ||
       (xmlSecDSigReferenceCtxSetOrigin(dsigRefCtx, xmlSecDSigReferenceOriginManifest) < 0)) {
        testLog("Error: a userData/origin setter failed\n");
        xmlSecDSigReferenceCtxDestroy(dsigRefCtx);
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }
    if((xmlSecDSigReferenceCtxGetUserData(dsigRefCtx) != &otherSentinel) ||
       (xmlSecDSigReferenceCtxGetOrigin(dsigRefCtx) != xmlSecDSigReferenceOriginManifest)) {
        testLog("Error: a userData/origin getter did not return the value set by its setter\n");
        xmlSecDSigReferenceCtxDestroy(dsigRefCtx);
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }

    /* transformCtx setter copies user settings, not ownership */
    srcTransformCtx = xmlSecTransformCtxCreate();
    if(srcTransformCtx == NULL) {
        testLog("Error: xmlSecTransformCtxCreate failed\n");
        xmlSecDSigReferenceCtxDestroy(dsigRefCtx);
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }
    srcTransformCtx->flags = XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT;
    srcTransformCtx->enabledUris = xmlSecTransformUriTypeLocal;
    srcTransformCtx->maxDepth = 7;
    if(xmlSecDSigReferenceCtxSetTransformCtx(dsigRefCtx, srcTransformCtx) < 0) {
        testLog("Error: xmlSecDSigReferenceCtxSetTransformCtx failed\n");
        xmlSecTransformCtxDestroy(srcTransformCtx);
        xmlSecDSigReferenceCtxDestroy(dsigRefCtx);
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }
    if((xmlSecDSigReferenceCtxGetTransformCtx(dsigRefCtx) != transformCtx) ||
       (transformCtx->flags != XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT) ||
       (transformCtx->enabledUris != xmlSecTransformUriTypeLocal) ||
       (transformCtx->maxDepth != 7)) {
        testLog("Error: transformCtx setter did not copy user settings\n");
        xmlSecTransformCtxDestroy(srcTransformCtx);
        xmlSecDSigReferenceCtxDestroy(dsigRefCtx);
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }

    xmlSecTransformCtxDestroy(srcTransformCtx);
    xmlSecDSigReferenceCtxDestroy(dsigRefCtx);
    xmlSecDSigCtxDestroy(dsigCtx);
    testFinishedSuccess();
}

/******************************************************************************
 *
 * exported entry point
 *
 *****************************************************************************/
int
test_xmldsig(void) {
    int success = 1;

    testGroupStart("xmlSecDSigCtxEnabledTransforms");
    test_xmlSecDSigCtxEnabledTransforms_local_only();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecDSigCtxGet*/Set*");
    test_xmlSecDSigCtxAccessors();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecDSigReferenceCtxGet*/Set*");
    test_xmlSecDSigReferenceCtxAccessors();
    if(testGroupFinished() != 1) { success = 0; }

    return(success);
}

#endif /* XMLSEC_NO_XMLDSIG */
