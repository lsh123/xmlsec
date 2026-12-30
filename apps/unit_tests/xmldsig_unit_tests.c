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
#include <assert.h>
#include <libxml/tree.h>

/* must be included before any other xmlsec header */
#include "unit_tests.h"

#include <xmlsec/keys.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/transforms.h>
#include <xmlsec/xmldsig.h>
#include <xmlsec/private/transforms.h>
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
    xmlSecKeyInfoCtxPtr keyInfoReadCtx;
    xmlSecKeyInfoCtxPtr keyInfoWriteCtx;
    xmlSecTransformCtxPtr transformCtx;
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
    assert(keyInfoReadCtx);
    keyInfoWriteCtx = xmlSecDSigCtxGetKeyInfoWriteCtx(dsigCtx);
    assert(keyInfoWriteCtx);
    transformCtx = xmlSecDSigCtxGetTransformCtx(dsigCtx);
    assert(transformCtx);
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

    /* invalid values are rejected and the previous values are kept */
    {
        xmlSecTransformKlass badKlass = {0};

        if((xmlSecDSigCtxSetDefSignMethodId(dsigCtx, (xmlSecTransformId)&badKlass) >= 0) ||
           (xmlSecDSigCtxGetDefSignMethodId(dsigCtx) != xmlSecTransformBase64Id) ||
           (xmlSecDSigCtxSetDefC14NMethodId(dsigCtx, (xmlSecTransformId)&badKlass) >= 0) ||
           (xmlSecDSigCtxGetDefC14NMethodId(dsigCtx) != xmlSecTransformInclC14NId) ||
           (xmlSecDSigCtxSetDefDigestMethodId(dsigCtx, (xmlSecTransformId)&badKlass) >= 0) ||
           (xmlSecDSigCtxGetDefDigestMethodId(dsigCtx) != xmlSecTransformEnvelopedId)) {
            testLog("Error: the dsig setters should reject invalid values and keep the previous values\n");
            xmlSecDSigCtxDestroy(dsigCtx);
            testFinishedFailure();
            return;
        }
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

    /* embedded contexts are modified through their accessors */
    if((xmlSecKeyInfoCtxSetFlags(keyInfoReadCtx, XMLSEC_KEYINFO_FLAGS_STOP_ON_UNKNOWN_CHILD) < 0) ||
       (xmlSecKeyInfoCtxSetFlags(keyInfoWriteCtx, XMLSEC_KEYINFO_FLAGS_STOP_ON_UNKNOWN_CHILD) < 0)) {
        testLog("Error: setting the embedded KeyInfo flags failed\n");
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }
    (void)xmlSecTransformCtxSetFlags(transformCtx, XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT);
    (void)xmlSecTransformCtxSetEnabledUris(transformCtx, xmlSecTransformUriTypeLocal);
    (void)xmlSecTransformCtxSetMaxDepth(transformCtx, 7);
    if((xmlSecDSigCtxGetKeyInfoReadCtx(dsigCtx) != keyInfoReadCtx) ||
       (xmlSecDSigCtxGetTransformCtx(dsigCtx) != transformCtx) ||
       (xmlSecKeyInfoCtxGetFlags(keyInfoReadCtx) != XMLSEC_KEYINFO_FLAGS_STOP_ON_UNKNOWN_CHILD) ||
       (xmlSecKeyInfoCtxGetFlags(keyInfoWriteCtx) != XMLSEC_KEYINFO_FLAGS_STOP_ON_UNKNOWN_CHILD) ||
       (xmlSecTransformCtxGetFlags(transformCtx) != XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT) ||
       (xmlSecTransformCtxGetEnabledUris(transformCtx) != xmlSecTransformUriTypeLocal) ||
       (xmlSecTransformCtxGetMaxDepth(transformCtx) != 7)) {
        testLog("Error: direct modification of an embedded context did not stick\n");
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }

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
    assert(transformCtx);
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

    /* userData setter */
    if((xmlSecDSigReferenceCtxSetUserData(dsigRefCtx, &otherSentinel) < 0)) {
        testLog("Error: a userData setter failed\n");
        xmlSecDSigReferenceCtxDestroy(dsigRefCtx);
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }
    if((xmlSecDSigReferenceCtxGetUserData(dsigRefCtx) != &otherSentinel)) {
        testLog("Error: a userData getter did not return the value set by its setter\n");
        xmlSecDSigReferenceCtxDestroy(dsigRefCtx);
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }

    /* the transform context is modified directly through its getter */
    (void)xmlSecTransformCtxSetMaxDepth(transformCtx, 7);
    if((xmlSecDSigReferenceCtxGetTransformCtx(dsigRefCtx) != transformCtx) ||
       (xmlSecTransformCtxGetMaxDepth(transformCtx) != 7)) {
        testLog("Error: direct modification of the transform context did not stick\n");
        xmlSecDSigReferenceCtxDestroy(dsigRefCtx);
        xmlSecDSigCtxDestroy(dsigCtx);
        testFinishedFailure();
        return;
    }

    xmlSecDSigReferenceCtxDestroy(dsigRefCtx);
    xmlSecDSigCtxDestroy(dsigCtx);
    testFinishedSuccess();
}

/******************************************************************************
 *
 * xmlSecDSigReferenceCtxInitialize()
 *
 *****************************************************************************/
static void
test_xmlSecDSigReferenceCtxInitialize_enabled_transforms(void) {
    xmlSecDSigCtxPtr dsigCtx = NULL;
    xmlSecDSigReferenceCtxPtr dsigRefCtx = NULL;
    xmlSecTransformCtxPtr refTransformCtx;
    int ok = 0;

    testStart("xmlSecDSigReferenceCtxInitialize: enabled transforms");

    dsigCtx = xmlSecDSigCtxCreate(NULL);
    if(dsigCtx == NULL) {
        testLog("Error: xmlSecDSigCtxCreate failed\n");
        goto done;
    }

    /* signature-level enabled transforms must not apply to references */
    if(xmlSecDSigCtxEnabledSignatureTransformsAdd(dsigCtx, xmlSecTransformBase64Id) < 0) {
        testLog("Error: failed to add a signature-level enabled transform\n");
        goto done;
    }
    dsigRefCtx = xmlSecDSigReferenceCtxCreate(dsigCtx, xmlSecDSigReferenceOriginSignedInfo);
    if(dsigRefCtx == NULL) {
        testLog("Error: xmlSecDSigReferenceCtxCreate failed\n");
        goto done;
    }
    refTransformCtx = xmlSecDSigReferenceCtxGetTransformCtx(dsigRefCtx);
    if((refTransformCtx == NULL) ||
       (xmlSecTransformCtxEnabledTransformsContains(refTransformCtx, xmlSecTransformBase64Id) != 0)) {
        testLog("Error: signature-level enabled transforms should not apply to the reference context\n");
        goto done;
    }
    xmlSecDSigReferenceCtxDestroy(dsigRefCtx);
    dsigRefCtx = NULL;

    /* per-reference enabled transforms replace the inherited set */
    if(xmlSecDSigCtxEnabledReferenceTransformsAdd(dsigCtx, xmlSecTransformXPointerId) < 0) {
        testLog("Error: failed to add a per-reference enabled transform\n");
        goto done;
    }
    dsigRefCtx = xmlSecDSigReferenceCtxCreate(dsigCtx, xmlSecDSigReferenceOriginSignedInfo);
    if(dsigRefCtx == NULL) {
        testLog("Error: xmlSecDSigReferenceCtxCreate for per-reference transforms failed\n");
        goto done;
    }
    refTransformCtx = xmlSecDSigReferenceCtxGetTransformCtx(dsigRefCtx);
    if((refTransformCtx == NULL) ||
       (xmlSecTransformCtxEnabledTransformsContains(refTransformCtx, xmlSecTransformXPointerId) != 1) ||
       (xmlSecTransformCtxEnabledTransformsContains(refTransformCtx, xmlSecTransformBase64Id) != 0)) {
        testLog("Error: the reference context should contain only the per-reference enabled transforms\n");
        goto done;
    }
    xmlSecDSigReferenceCtxDestroy(dsigRefCtx);
    dsigRefCtx = NULL;

    /* clearing the per-reference set removes the restriction; the
     * signature-level set still does not apply */
    xmlSecDSigCtxEnabledReferenceTransformsClear(dsigCtx);
    dsigRefCtx = xmlSecDSigReferenceCtxCreate(dsigCtx, xmlSecDSigReferenceOriginSignedInfo);
    if(dsigRefCtx == NULL) {
        testLog("Error: xmlSecDSigReferenceCtxCreate after clearing reference transforms failed\n");
        goto done;
    }
    refTransformCtx = xmlSecDSigReferenceCtxGetTransformCtx(dsigRefCtx);
    if((refTransformCtx == NULL) ||
       (xmlSecTransformCtxEnabledTransformsContains(refTransformCtx, xmlSecTransformXPointerId) != 0) ||
       (xmlSecTransformCtxEnabledTransformsContains(refTransformCtx, xmlSecTransformBase64Id) != 0)) {
        testLog("Error: the reference context should have no local transforms after clearing\n");
        goto done;
    }

    ok = 1;
done:
    if(dsigRefCtx != NULL) {
        xmlSecDSigReferenceCtxDestroy(dsigRefCtx);
    }
    if(dsigCtx != NULL) {
        xmlSecDSigCtxDestroy(dsigCtx);
    }
    if(ok != 0) {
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

    testGroupStart("xmlSecDSigReferenceCtxInitialize");
    test_xmlSecDSigReferenceCtxInitialize_enabled_transforms();
    if(testGroupFinished() != 1) { success = 0; }

    return(success);
}

#endif /* XMLSEC_NO_XMLDSIG */
