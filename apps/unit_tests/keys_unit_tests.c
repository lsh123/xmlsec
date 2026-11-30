/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library keys and keys data unit tests.
 */
#include <stdlib.h>
#include <string.h>

#include <libxml/tree.h>

/* must be included before any other xmlsec header */
#include "xmlsec_unit_tests.h"
#include <xmlsec/keys.h>
#include <xmlsec/keysdata.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/app.h>

/******************************************************************************
 *
 * src/keys.c: xmlSecKeyCreate / xmlSecKeyEmpty usage handling
 *
 *****************************************************************************/
static void
test_xmlSecKeyCreate_usageIsAny(void) {
    xmlSecKeyPtr key;

    testStart("xmlSecKeyCreate: usage is xmlSecKeyUsageAny");

    key = xmlSecKeyCreate();
    if(key == NULL) {
        testLog("Error: xmlSecKeyCreate returned NULL\n");
        testFinishedFailure();
        return;
    }

    if(key->usage != xmlSecKeyUsageAny) {
        testLog("Error: expected usage=xmlSecKeyUsageAny (0x%x), got usage=0x%x\n",
            (unsigned int)xmlSecKeyUsageAny, (unsigned int)key->usage);
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }

    xmlSecKeyDestroy(key);
    testFinishedSuccess();
}

static void
test_xmlSecKeyEmpty_resetsUsageToAny(void) {
    xmlSecKeyPtr key;
    int ret;

    testStart("xmlSecKeyEmpty: usage is reset to xmlSecKeyUsageAny");

    key = xmlSecKeyCreate();
    if(key == NULL) {
        testLog("Error: xmlSecKeyCreate returned NULL\n");
        testFinishedFailure();
        return;
    }

    key->usage = xmlSecKeyUsageEncrypt;
    ret = xmlSecKeySetName(key, BAD_CAST "test-key");
    if(ret < 0) {
        testLog("Error: xmlSecKeySetName failed\n");
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }

    xmlSecKeyEmpty(key);

    /* a zeroed key with "unknown" usage would not match any key request that
     * asks for xmlSecKeyUsageAny, so the usage must go back to Any */
    if(key->usage != xmlSecKeyUsageAny) {
        testLog("Error: expected usage=xmlSecKeyUsageAny (0x%x) after xmlSecKeyEmpty(), got usage=0x%x\n",
            (unsigned int)xmlSecKeyUsageAny, (unsigned int)key->usage);
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }
    if(key->name != NULL) {
        testLog("Error: expected the key name to be cleared by xmlSecKeyEmpty()\n");
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }

    xmlSecKeyDestroy(key);
    testFinishedSuccess();
}

/******************************************************************************
 *
 * src/keysdata.c: xmlSecKeyDataXmlRead/XmlWrite/BinRead/BinWrite wrappers
 * require a non-NULL &lt;dsig:KeyInfo/&gt; processing context
 *
 *****************************************************************************/
static void
test_xmlSecKeyDataXmlRead_nullKeyInfoCtx_rejected(void) {
    xmlSecKeyPtr key;
    xmlNodePtr node;
    int ret;

    testStart("xmlSecKeyDataXmlRead: NULL key info ctx is rejected");

    key = xmlSecKeyCreate();
    if(key == NULL) {
        testLog("Error: xmlSecKeyCreate returned NULL\n");
        testFinishedFailure();
        return;
    }
    node = xmlNewNode(NULL, xmlSecNodeKeyName);
    if(node == NULL) {
        testLog("Error: failed to create a KeyName node\n");
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }

    /* the key info ctx (the last argument) is required */
    ret = xmlSecKeyDataXmlRead(xmlSecKeyDataNameId, key, node, NULL);
    if(ret >= 0) {
        testLog("Error: xmlSecKeyDataXmlRead accepted a NULL key info ctx\n");
        xmlFreeNode(node);
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }

    xmlFreeNode(node);
    xmlSecKeyDestroy(key);
    testFinishedSuccess();
}

static void
test_xmlSecKeyDataXmlWrite_nullKeyInfoCtx_rejected(void) {
    xmlSecKeyPtr key;
    xmlNodePtr node;
    int ret;

    testStart("xmlSecKeyDataXmlWrite: NULL key info ctx is rejected");

    key = xmlSecKeyCreate();
    if(key == NULL) {
        testLog("Error: xmlSecKeyCreate returned NULL\n");
        testFinishedFailure();
        return;
    }
    node = xmlNewNode(NULL, xmlSecNodeKeyName);
    if(node == NULL) {
        testLog("Error: failed to create a KeyName node\n");
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }

    /* the key info ctx (the last argument) is required */
    ret = xmlSecKeyDataXmlWrite(xmlSecKeyDataNameId, key, node, NULL);
    if(ret >= 0) {
        testLog("Error: xmlSecKeyDataXmlWrite accepted a NULL key info ctx\n");
        xmlFreeNode(node);
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }

    xmlFreeNode(node);
    xmlSecKeyDestroy(key);
    testFinishedSuccess();
}

/******************************************************************************
 * exported entry points
 *****************************************************************************/
int
test_keys(void) {
    int success = 1;

    testGroupStart("keys");
    test_xmlSecKeyCreate_usageIsAny();
    test_xmlSecKeyEmpty_resetsUsageToAny();
    if(testGroupFinished() != 1) { success = 0; }

    return(success);
}

int
test_keysdata(void) {
    int success = 1;

    testGroupStart("keys data wrappers");
    test_xmlSecKeyDataXmlRead_nullKeyInfoCtx_rejected();
    test_xmlSecKeyDataXmlWrite_nullKeyInfoCtx_rejected();

    if(testGroupFinished() != 1) { success = 0; }

    return(success);
}
