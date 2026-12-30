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
#include <assert.h>
#include <stdlib.h>

#include <libxml/tree.h>

/* must be included before any other xmlsec header */
#include "unit_tests.h"

#include <xmlsec/keys.h>
#include <xmlsec/keysdata.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/xmlenc.h>
#include <xmlsec/app.h>
#include <xmlsec/transforms.h>
#include <xmlsec/private/keyinfo.h>
#include <xmlsec/private/transforms_ctx.h>

/******************************************************************************
 *
 * src/keys.c: xmlSecKeyCreate / xmlSecKeyClear usage handling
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

    if(xmlSecKeyGetUsage(key) != xmlSecKeyUsageAny) {
        testLog("Error: expected usage=xmlSecKeyUsageAny (0x%x), got usage=0x%x\n",
            (unsigned int)xmlSecKeyUsageAny, (unsigned int)xmlSecKeyGetUsage(key));
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }

    xmlSecKeyDestroy(key);
    testFinishedSuccess();
}

static void
test_xmlSecKeyClear_resetsUsageToAny(void) {
    xmlSecKeyPtr key;
    int ret;

    testStart("xmlSecKeyClear: usage is reset to xmlSecKeyUsageAny");

    key = xmlSecKeyCreate();
    if(key == NULL) {
        testLog("Error: xmlSecKeyCreate returned NULL\n");
        testFinishedFailure();
        return;
    }

    (void)xmlSecKeySetUsage(key, xmlSecKeyUsageEncrypt);
    ret = xmlSecKeySetName(key, BAD_CAST "test-key");
    if(ret < 0) {
        testLog("Error: xmlSecKeySetName failed\n");
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }

    xmlSecKeyClear(key);

    /* a zeroed key with "unknown" usage would not match any key request that
     * asks for xmlSecKeyUsageAny, so the usage must go back to Any */
    if(xmlSecKeyGetUsage(key) != xmlSecKeyUsageAny) {
        testLog("Error: expected usage=xmlSecKeyUsageAny (0x%x) after xmlSecKeyClear(), got usage=0x%x\n",
            (unsigned int)xmlSecKeyUsageAny, (unsigned int)xmlSecKeyGetUsage(key));
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }
    if(xmlSecKeyGetName(key) != NULL) {
        testLog("Error: expected the key name to be cleared by xmlSecKeyClear()\n");
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }

    xmlSecKeyDestroy(key);
    testFinishedSuccess();
}

/******************************************************************************
 *
 * src/keys.c: xmlSecKeyAdoptData() must not attach the key's own value to the
 * data list: key->value is owned and destroyed separately by xmlSecKeyClear(),
 * so attaching the same object to key->dataList as well double-frees it on
 * key destroy
 *
 *****************************************************************************/
static void
test_xmlSecKeyDataListAdopt_ownValueNotAddedToDataList(void) {
    xmlSecKeyPtr key;
    xmlSecKeyDataPtr data;
    xmlSecKeyDataPtr data2;
    int ret;

    testStart("xmlSecKeyAdoptData: the key's own value is not added to the data list");

    key = xmlSecKeyCreate();
    if(key == NULL) {
        testLog("Error: xmlSecKeyCreate returned NULL\n");
        testFinishedFailure();
        return;
    }

    data = xmlSecKeyDataCreate(xmlSecKeyDataNameId);
    if(data == NULL) {
        testLog("Error: xmlSecKeyDataCreate failed\n");
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }

    ret = xmlSecKeySetValue(key, data);
    if(ret < 0) {
        testLog("Error: xmlSecKeySetValue failed\n");
        xmlSecKeyDataDestroy(data);
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }

    /* adopting the key's own value must be a no-op */
    ret = xmlSecKeyAdoptData(key, data);
    if(ret < 0) {
        testLog("Error: xmlSecKeyAdoptData failed on the key's own value\n");
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }
    if(key->dataList != NULL) {
        testLog("Error: the key's own value was added to the data list\n");
        /* the data list holds the key value: drop the separately owned value
         * pointer so the destroy below frees it exactly once instead of
         * double-freeing it */
        key->value = NULL;
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }

    /* a different data object of the same klass is still adopted normally */
    data2 = xmlSecKeyDataCreate(xmlSecKeyDataNameId);
    if(data2 == NULL) {
        testLog("Error: xmlSecKeyDataCreate failed\n");
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }
    ret = xmlSecKeyAdoptData(key, data2);
    if((ret < 0) || (key->dataList == NULL) ||
       (xmlSecPtrListGetSize(key->dataList) != 1) ||
       (xmlSecPtrListGetItem(key->dataList, 0) != data2)) {
        testLog("Error: adopting a different data object of the same klass failed\n");
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }

    xmlSecKeyDestroy(key);
    testFinishedSuccess();
}

/******************************************************************************
 *
 * src/keys.c: xmlSecKeyReadBuffer() must reject an empty buffer with a clean
 * error instead of firing an assertion inside the key data klass
 *
 *****************************************************************************/
static void
test_xmlSecKeyReadBuffer_empty_rejected(void) {
    xmlSecBufferPtr buffer;
    xmlSecKeyPtr key;

    testStart("xmlSecKeyReadBuffer: an empty buffer is rejected");

    buffer = xmlSecBufferCreate(0);
    if(buffer == NULL) {
        testLog("Error: xmlSecBufferCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* an empty key buffer is a legitimate runtime condition (e.g. an empty key
     * file read through xmlSecKeyReadBinaryFile()), not a programming error:
     * it must be reported as a clean invalid-data error instead of reaching
     * the key data klass (which asserts on a NULL/zero-size buffer) */
    key = xmlSecKeyReadBuffer(xmlSecKeyDataNameId, buffer);
    if(key != NULL) {
        testLog("Error: an empty buffer was accepted\n");
        xmlSecKeyDestroy(key);
        xmlSecBufferDestroy(buffer);
        testFinishedFailure();
        return;
    }

    xmlSecBufferDestroy(buffer);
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
 *
 * src/keysdata.c: xmlSecKeyDataIdsFindByNode() / xmlSecKeyDataIdsFindByHref()
 * use the hash indexes built by xmlSecKeyDataIdsRegister() and
 * xmlSecKeyDataIdsRegisterDisabled() over the global collection of all
 * registered klasses, and xmlSecKeyDataIdsIsEnabled() tells the registered
 * klasses apart by their enabled state
 *
 *****************************************************************************/
/* Test-only klasses with distinct href / (node name, namespace) keys.
 * The klasses need no serialization methods: the indexed lookups only
 * inspect name, usage, href, dataNodeName and dataNodeNs. */
#define XMLSEC_TEST_ENABLED_KEY_DATA_KLASS(var, name, usage, href, nodeName, nodeNs) \
    static xmlSecKeyDataKlass var = { \
        sizeof(xmlSecKeyDataKlass), \
        sizeof(xmlSecKeyData), \
        name,                                   /* const xmlChar* name; */ \
        usage,                                  /* xmlSecKeyDataUsage usage; */ \
        href,                                   /* const xmlChar* href; */ \
        nodeName,                               /* const xmlChar* dataNodeName; */ \
        nodeNs,                                 /* const xmlChar* dataNodeNs; */ \
        NULL,                                   /* xmlSecKeyDataInitMethod initialize; */ \
        NULL,                                   /* xmlSecKeyDataDuplicateMethod duplicate; */ \
        NULL,                                   /* xmlSecKeyDataFinalizeMethod finalize; */ \
        NULL,                                   /* xmlSecKeyDataGenerateMethod generate; */ \
        NULL,                                   /* xmlSecKeyDataGetTypeMethod getType; */ \
        NULL,                                   /* xmlSecKeyDataGetSizeMethod getSize; */ \
        NULL,                                   /* DEPRECATED getIdentifier; */ \
        NULL,                                   /* xmlSecKeyDataXmlReadMethod xmlRead; */ \
        NULL,                                   /* xmlSecKeyDataXmlWriteMethod xmlWrite; */ \
        NULL,                                   /* xmlSecKeyDataBinReadMethod binRead; */ \
        NULL,                                   /* xmlSecKeyDataBinWriteMethod binWrite; */ \
        NULL,                                   /* xmlSecKeyDataDebugDumpMethod debugDump; */ \
        NULL,                                   /* xmlSecKeyDataDebugDumpMethod debugXmlDump; */ \
        NULL,                                   /* void* reserved0; */ \
        NULL,                                   /* void* reserved1; */ \
    };

XMLSEC_TEST_ENABLED_KEY_DATA_KLASS(xmlSecTestEnabledByNodeKlass,
    BAD_CAST "test-enabled-by-node", xmlSecKeyDataUsageKeyInfoNode,
    NULL, BAD_CAST "TestEnabledNode", BAD_CAST "urn:xmlsec:test")
XMLSEC_TEST_ENABLED_KEY_DATA_KLASS(xmlSecTestEnabledByNodeNoNsKlass,
    BAD_CAST "test-enabled-by-node-no-ns", xmlSecKeyDataUsageKeyInfoNodeRead,
    NULL, BAD_CAST "TestEnabledNoNsNode", NULL)
XMLSEC_TEST_ENABLED_KEY_DATA_KLASS(xmlSecTestEnabledByHrefKlass,
    BAD_CAST "test-enabled-by-href", xmlSecKeyDataUsageRetrievalMethodNode,
    BAD_CAST "urn:xmlsec:test:href", NULL, NULL)
XMLSEC_TEST_ENABLED_KEY_DATA_KLASS(xmlSecTestDisabledByNodeKlass,
    BAD_CAST "test-disabled-by-node", xmlSecKeyDataUsageKeyInfoNodeRead,
    NULL, BAD_CAST "TestDisabledNode", BAD_CAST "urn:xmlsec:test")
XMLSEC_TEST_ENABLED_KEY_DATA_KLASS(xmlSecTestEnabledByNodeWriteOnlyKlass,
    BAD_CAST "test-enabled-by-node-write-only", xmlSecKeyDataUsageKeyInfoNodeWrite,
    NULL, BAD_CAST "TestEnabledNode", BAD_CAST "urn:xmlsec:test")
XMLSEC_TEST_ENABLED_KEY_DATA_KLASS(xmlSecTestDuplicateNameKlass,
    BAD_CAST "test-enabled-by-node", xmlSecKeyDataUsageKeyInfoNodeRead,
    BAD_CAST "urn:xmlsec:test:dup-name-href", BAD_CAST "TestDuplicateNameNode", BAD_CAST "urn:xmlsec:test")
#define XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(var) ((xmlSecKeyDataId)&var)

static void
test_xmlSecKeyDataIdsFind_indexed_lookups(void) {
    testStart("xmlSecKeyDataIdsFindByNode/ByHref/IsEnabled: indexed lookups and enabled checks");


    /* cleanup state */
    xmlSecKeyDataIdsShutdown();
    if(xmlSecKeyDataIdsInit() < 0) {
        testLog("Error: xmlSecKeyDataIdsInit failed\n");
        testFinishedFailure();
        return;
    }

#define TEST_ENABLED_CHECK(cond, msg) do { \
        if(!(cond)) { \
            xmlSecKeyDataIdsShutdown(); \
            (void)xmlSecKeyDataIdsInit(); \
            testLog("Error: %s\n", msg); \
            testFinishedFailure(); \
            return; \
        } \
    } while(0)

    /* built-in klasses registered by xmlSecKeyDataIdsInit(): the lookups
     * report klasses regardless of the enabled state */
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByNode(xmlSecNodeKeyName, xmlSecDSigNs,
            xmlSecKeyDataUsageKeyInfoNodeRead) == xmlSecKeyDataNameId,
        "KeyName should be found by node name and namespace");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByNode(xmlSecNodeKeyName, xmlSecDSigNs,
            xmlSecKeyDataUsageKeyInfoNodeWrite) == xmlSecKeyDataNameId,
        "KeyName should be found for write usage too");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByNode(xmlSecNodeKeyName, BAD_CAST "urn:other",
            xmlSecKeyDataUsageKeyInfoNodeRead) == xmlSecKeyDataIdUnknown,
        "KeyName should not be found with a different namespace");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByNode(xmlSecNodeKeyValue, xmlSecDSigNs,
            xmlSecKeyDataUsageKeyInfoNodeRead) == xmlSecKeyDataValueId,
        "KeyValue should be found by node name even though it is registered disabled");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsIsEnabled(xmlSecKeyDataNameId) == 1,
        "KeyName should be globally enabled");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsIsEnabled(xmlSecKeyDataValueId) == 0,
        "KeyValue is registered disabled by default and should be reported as disabled");
#ifndef XMLSEC_NO_XMLENC
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByHref(xmlSecHrefEncryptedKey,
            xmlSecKeyDataUsageRetrievalMethodNode) == xmlSecKeyDataEncryptedKeyId,
        "EncryptedKey should be found by href");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByHref(xmlSecHrefEncryptedKey,
            xmlSecKeyDataUsageKeyValueNodeRead) == xmlSecKeyDataIdUnknown,
        "EncryptedKey should not be found for an unsupported usage");
#endif /* XMLSEC_NO_XMLENC */

    /* custom klasses: the lookups report registered klasses regardless of the
     * enabled state and IsEnabled() tells them apart */
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsRegister(XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeKlass)) == 0,
        "failed to register the enabled by-node klass");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsRegister(XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeNoNsKlass)) == 0,
        "failed to register the enabled no-namespace klass");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsRegister(XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByHrefKlass)) == 0,
        "failed to register the enabled by-href klass");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsRegisterDisabled(XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestDisabledByNodeKlass)) == 0,
        "failed to register the disabled by-node klass");
    /* a different klass for an already registered node key is rejected */
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsRegisterDisabled(
            XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeWriteOnlyKlass)) < 0,
        "registering a different klass with the same node key should fail");
    /* a different klass with an already registered name is rejected */
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsRegisterDisabled(
            XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestDuplicateNameKlass)) < 0,
        "registering a different klass with the same name should fail");
    TEST_ENABLED_CHECK(xmlSecPtrHashSetContains(xmlSecKeyDataIdsGet(),
            (xmlSecPtr)XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestDuplicateNameKlass)) == 0,
        "the rejected duplicate name klass should not be registered");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByHref(BAD_CAST "urn:xmlsec:test:dup-name-href",
            xmlSecKeyDataUsageKeyInfoNodeRead) == xmlSecKeyDataIdUnknown,
        "the rejected duplicate name klass should not leave an href index entry");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByNode(BAD_CAST "TestDuplicateNameNode", BAD_CAST "urn:xmlsec:test",
            xmlSecKeyDataUsageKeyInfoNodeRead) == xmlSecKeyDataIdUnknown,
        "the rejected duplicate name klass should not leave a node index entry");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsRegister(
            XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByHrefKlass)) == 0,
        "re-registering the same klass should be a no-op");

    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByNode(BAD_CAST "TestEnabledNode", BAD_CAST "urn:xmlsec:test",
            xmlSecKeyDataUsageKeyInfoNodeRead) == XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeKlass),
        "enabled by-node klass should be found by node name and namespace");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByNode(BAD_CAST "TestEnabledNode", BAD_CAST "urn:xmlsec:test",
            xmlSecKeyDataUsageKeyInfoNodeWrite) == XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeKlass),
        "enabled by-node klass should be found for write usage too");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByNode(BAD_CAST "TestEnabledNode", BAD_CAST "urn:xmlsec:test",
            xmlSecKeyDataUsageRetrievalMethodNodeXml) == xmlSecKeyDataIdUnknown,
        "enabled by-node klass should not be found for an unsupported usage");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByNode(BAD_CAST "TestEnabledNode", NULL,
            xmlSecKeyDataUsageKeyInfoNodeRead) == xmlSecKeyDataIdUnknown,
        "a namespaced klass should not be found with a NULL namespace");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByNode(BAD_CAST "TestEnabledNoNsNode", NULL,
            xmlSecKeyDataUsageKeyInfoNodeRead) == XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeNoNsKlass),
        "no-namespace klass should be found with a NULL namespace");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByNode(BAD_CAST "TestEnabledNoNsNode", BAD_CAST "urn:xmlsec:test",
            xmlSecKeyDataUsageKeyInfoNodeRead) == xmlSecKeyDataIdUnknown,
        "no-namespace klass should not be found with a namespace");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByNode(BAD_CAST "TestDisabledNode", BAD_CAST "urn:xmlsec:test",
            xmlSecKeyDataUsageKeyInfoNodeRead) == XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestDisabledByNodeKlass),
        "disabled klass should be found in the all-registered index");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByNode(BAD_CAST "UnknownNode", BAD_CAST "urn:xmlsec:test",
            xmlSecKeyDataUsageKeyInfoNodeRead) == xmlSecKeyDataIdUnknown,
        "unknown node should not be found");

    TEST_ENABLED_CHECK(xmlSecKeyDataIdsIsEnabled(XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeKlass)) == 1,
        "enabled klass should be reported as enabled");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsIsEnabled(XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestDisabledByNodeKlass)) == 0,
        "disabled klass should be reported as disabled");

    TEST_ENABLED_CHECK(xmlSecKeyDataIdsIsEnabled(XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeWriteOnlyKlass)) == 0,
        "an unregistered klass should be reported as disabled");

    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByHref(BAD_CAST "urn:xmlsec:test:href",
            xmlSecKeyDataUsageRetrievalMethodNode) == XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByHrefKlass),
        "enabled by-href klass should be found by href");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByHref(BAD_CAST "urn:xmlsec:test:href",
            xmlSecKeyDataUsageRetrievalMethodNodeXml) == XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByHrefKlass),
        "enabled by-href klass should be found for XML retrieval usage");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByHref(BAD_CAST "urn:xmlsec:test:href",
            xmlSecKeyDataUsageKeyInfoNodeRead) == xmlSecKeyDataIdUnknown,
        "enabled by-href klass should not be found for an unsupported usage");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByHref(BAD_CAST "urn:xmlsec:test:unknown",
            xmlSecKeyDataUsageRetrievalMethodNode) == xmlSecKeyDataIdUnknown,
        "unknown href should not be found");

    /* the by-name lookup searches all registered klasses, enabled or not */
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByName(BAD_CAST "test-enabled-by-node", xmlSecKeyDataUsageAny)
            == XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeKlass),
        "custom klass should be found by name");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByName(BAD_CAST "test-disabled-by-node", xmlSecKeyDataUsageAny)
            == XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestDisabledByNodeKlass),
        "disabled klass should be found by name in the all-registered list");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByName(BAD_CAST "test-enabled-by-node", xmlSecKeyDataUsageReadFromFile)
            == xmlSecKeyDataIdUnknown,
        "klass should not be found by name for an unsupported usage");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByName(xmlSecNameKeyName, xmlSecKeyDataUsageAny) == xmlSecKeyDataNameId,
        "KeyName should be found by name");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindByName(BAD_CAST "unknown-key-data", xmlSecKeyDataUsageAny)
            == xmlSecKeyDataIdUnknown,
        "unknown name should not be found");

#undef TEST_ENABLED_CHECK

    /* cleanup state */
    xmlSecKeyDataIdsShutdown();
    if(xmlSecKeyDataIdsInit() < 0) {
        testLog("Error: xmlSecKeyDataIdsInit failed\n");
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

/******************************************************************************
 *
 * src/keyinfo.c: the xmlSecKeyInfoCtxAddEnabledKeyData() /
 * xmlSecKeyInfoCtxGetEnabledKeyData() / xmlSecKeyInfoCtxCopyUserPref()
 * helpers keep the context's enabled key data set in sync
 *
 *****************************************************************************/
static void
test_xmlSecKeyInfoCtx_enabled_key_data(void) {
    xmlSecKeyInfoCtxPtr ctx;
    xmlSecKeyInfoCtxPtr ctxCopy;
    xmlSecKeyDataId* enabledKeyDataIds;

    testStart("xmlSecKeyInfoCtx: enabled key data helpers");

    ctx = xmlSecKeyInfoCtxCreate(NULL);
    if(ctx == NULL) {
        testLog("Error: xmlSecKeyInfoCtxCreate failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecKeyInfoCtxAddEnabledKeyData(ctx, XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeKlass)) < 0) {
        testLog("Error: xmlSecKeyInfoCtxAddEnabledKeyData failed\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }
    enabledKeyDataIds = xmlSecKeyInfoCtxGetEnabledKeyData(ctx);
    if(enabledKeyDataIds == NULL) {
        testLog("Error: xmlSecKeyInfoCtxGetEnabledKeyData returned NULL\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }
    if((enabledKeyDataIds[0] != XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeKlass)) ||
       (enabledKeyDataIds[1] != xmlSecKeyDataIdUnknown)) {
        testLog("Error: xmlSecKeyInfoCtxGetEnabledKeyData returned unexpected ids\n");
        xmlFree(enabledKeyDataIds);
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }
    xmlFree(enabledKeyDataIds);
    if(xmlSecKeyInfoCtxGetEnabledKeyData(NULL) != NULL) {
        testLog("Error: xmlSecKeyInfoCtxGetEnabledKeyData(NULL) should return NULL\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }

    /* copying user preferences copies the enabled key data */
    ctxCopy = xmlSecKeyInfoCtxCreate(NULL);
    if(ctxCopy == NULL) {
        testLog("Error: xmlSecKeyInfoCtxCreate for the copy failed\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }
    if(xmlSecKeyInfoCtxCopyUserPref(ctxCopy, ctx) < 0) {
        testLog("Error: xmlSecKeyInfoCtxCopyUserPref failed\n");
        xmlSecKeyInfoCtxDestroy(ctxCopy);
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }
    enabledKeyDataIds = xmlSecKeyInfoCtxGetEnabledKeyData(ctxCopy);
    if(enabledKeyDataIds == NULL) {
        testLog("Error: xmlSecKeyInfoCtxGetEnabledKeyData returned NULL for the copied context\n");
        xmlSecKeyInfoCtxDestroy(ctxCopy);
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }
    if((enabledKeyDataIds[0] != XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeKlass)) ||
       (enabledKeyDataIds[1] != xmlSecKeyDataIdUnknown)) {
        testLog("Error: xmlSecKeyInfoCtxCopyUserPref did not copy enabled key data\n");
        xmlFree(enabledKeyDataIds);
        xmlSecKeyInfoCtxDestroy(ctxCopy);
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }
    xmlFree(enabledKeyDataIds);
    xmlSecKeyInfoCtxDestroy(ctxCopy);
    xmlSecKeyInfoCtxDestroy(ctx);

    testFinishedSuccess();
}

#ifndef XMLSEC_NO_XMLENC
static void
test_xmlSecKeyInfoCtx_encCtxTransformCtxFlags(void) {
    xmlSecKeyInfoCtxPtr ctx;
    xmlSecKeyInfoCtxPtr ctxCopy;
    xmlSecEncCtxPtr encCtx;
    xmlSecTransformCtxPtr transformCtx;
    unsigned int transformCtxFlags;

    testStart("xmlSecKeyInfoCtx: encCtxTransformCtxFlags is copied and applied to encCtx");

    ctx = xmlSecKeyInfoCtxCreate(NULL);
    ctxCopy = xmlSecKeyInfoCtxCreate(NULL);
    if((ctx == NULL) || (ctxCopy == NULL)) {
        testLog("Error: xmlSecKeyInfoCtxCreate failed\n");
        if(ctx != NULL) { xmlSecKeyInfoCtxDestroy(ctx); }
        if(ctxCopy != NULL) { xmlSecKeyInfoCtxDestroy(ctxCopy); }
        testFinishedFailure();
        return;
    }
    if(xmlSecKeyInfoCtxGetEncCtxTransformCtxFlags(ctx) != 0) {
        testLog("Error: a new context should have encCtxTransformCtxFlags 0\n");
        xmlSecKeyInfoCtxDestroy(ctxCopy);
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }

    if(xmlSecKeyInfoCtxSetEncCtxTransformCtxFlags(ctx, XMLSEC_TRANSFORMCTX_FLAGS_OPTIMIZE_FOR_MEMORY) < 0) {
        testLog("Error: setting encCtxTransformCtxFlags failed\n");
        xmlSecKeyInfoCtxDestroy(ctxCopy);
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }
    if(xmlSecKeyInfoCtxCopyUserPref(ctxCopy, ctx) < 0 ||
       (xmlSecKeyInfoCtxGetEncCtxTransformCtxFlags(ctxCopy) != XMLSEC_TRANSFORMCTX_FLAGS_OPTIMIZE_FOR_MEMORY)) {
        testLog("Error: CopyUserPref did not copy encCtxTransformCtxFlags\n");
        xmlSecKeyInfoCtxDestroy(ctxCopy);
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }

    if(xmlSecKeyInfoCtxCreateEncCtx(ctxCopy) < 0 || (xmlSecKeyInfoCtxGetEncCtx(ctxCopy) == NULL)) {
        testLog("Error: CreateEncCtx did not apply encCtxTransformCtxFlags\n");
        xmlSecKeyInfoCtxDestroy(ctxCopy);
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }
    encCtx = xmlSecKeyInfoCtxGetEncCtx(ctxCopy);
    transformCtx = xmlSecEncCtxGetTransformCtx(encCtx);
    assert(transformCtx);
    transformCtxFlags = xmlSecTransformCtxGetFlags(transformCtx);
    if((transformCtxFlags & XMLSEC_TRANSFORMCTX_FLAGS_OPTIMIZE_FOR_MEMORY) == 0) {
        testLog("Error: CreateEncCtx did not apply encCtxTransformCtxFlags\n");
        xmlSecKeyInfoCtxDestroy(ctxCopy);
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }

    /* only creation applies the stored flags: clearing the stored flags
     * and re-creating an existing encCtx must not clear the flags already
     * applied to it, since the user could have changed them directly */
    if(xmlSecKeyInfoCtxSetEncCtxTransformCtxFlags(ctxCopy, 0) < 0) {
        testLog("Error: clearing encCtxTransformCtxFlags failed\n");
        xmlSecKeyInfoCtxDestroy(ctxCopy);
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }
    if(xmlSecKeyInfoCtxCreateEncCtx(ctxCopy) < 0) {
        testLog("Error: CreateEncCtx overwrote encCtx transform flags on re-creation\n");
        xmlSecKeyInfoCtxDestroy(ctxCopy);
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }
    encCtx = xmlSecKeyInfoCtxGetEncCtx(ctxCopy);
    transformCtx = xmlSecEncCtxGetTransformCtx(encCtx);
    assert(transformCtx);
    transformCtxFlags = xmlSecTransformCtxGetFlags(transformCtx);
    if((transformCtxFlags & XMLSEC_TRANSFORMCTX_FLAGS_OPTIMIZE_FOR_MEMORY) != 0) {
        testLog("Error: CreateEncCtx overwrote encCtx transform flags on re-creation\n");
        xmlSecKeyInfoCtxDestroy(ctxCopy);
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }

    /* a direct change to the encCtx transform context flags is likewise kept on
     * re-creation instead of being replaced by the stored flags */
    encCtx = xmlSecKeyInfoCtxGetEncCtx(ctxCopy);
    transformCtx = xmlSecEncCtxGetTransformCtx(encCtx);
    assert(transformCtx);
    (void)xmlSecTransformCtxSetFlags(transformCtx, XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT);
    if(xmlSecKeyInfoCtxCreateEncCtx(ctxCopy) < 0) {
        testLog("Error: CreateEncCtx did not keep the directly changed encCtx transform flags\n");
        xmlSecKeyInfoCtxDestroy(ctxCopy);
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }
    encCtx = xmlSecKeyInfoCtxGetEncCtx(ctxCopy);
    transformCtx = xmlSecEncCtxGetTransformCtx(encCtx);
    assert(transformCtx);
    transformCtxFlags = xmlSecTransformCtxGetFlags(transformCtx);
    if(transformCtxFlags != XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT) {
        testLog("Error: CreateEncCtx did not keep the directly changed encCtx transform flags\n");
        xmlSecKeyInfoCtxDestroy(ctxCopy);
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }

    xmlSecKeyInfoCtxDestroy(ctxCopy);
    xmlSecKeyInfoCtxDestroy(ctx);
    testFinishedSuccess();
}

static void
test_xmlSecKeyInfoCtx_encCtxEnabledTransforms(void) {
    xmlSecKeyInfoCtxPtr ctx = NULL;
    xmlSecKeyInfoCtxPtr ctxCopy = NULL;
    xmlSecEncCtxPtr encCtx = NULL;
    xmlSecEncCtxPtr innerEncCtx = NULL;
    xmlSecTransformCtxPtr transformCtx = NULL;
    xmlSecTransformCtxPtr innerTransformCtx = NULL;
    xmlSecTransformId* ids = NULL;
    int ok = 0;

    testStart("xmlSecKeyInfoCtx: encCtxEnabledTransforms helpers and propagation");

    ctx = xmlSecKeyInfoCtxCreate(NULL);
    ctxCopy = xmlSecKeyInfoCtxCreate(NULL);
    if((ctx == NULL) || (ctxCopy == NULL)) {
        testLog("Error: xmlSecKeyInfoCtxCreate failed\n");
        goto done;
    }

    /* default state: empty local set, NULL accessors handled cleanly */
    ids = xmlSecKeyInfoCtxGetEncCtxEnabledTransforms(ctx);
    if((ids == NULL) || (ids[0] != NULL)) {
        testLog("Error: a new context should return an empty encCtxEnabledTransforms array\n");
        if(ids != NULL) { xmlFree(ids); }
        goto done;
    }
    xmlFree(ids);
    if((xmlSecKeyInfoCtxAddEncCtxEnabledTransform(NULL, xmlSecTransformBase64Id) >= 0) ||
       (xmlSecKeyInfoCtxClearEncCtxEnabledTransforms(NULL) >= 0) ||
       (xmlSecKeyInfoCtxGetEncCtxEnabledTransforms(NULL) != NULL)) {
        testLog("Error: NULL keyInfoCtx should be rejected by encCtxEnabledTransforms helpers\n");
        goto done;
    }

    /* while the set is empty, CreateEncCtx leaves a local empty set so
     * processing defers to the global enabled collection */
    if(xmlSecKeyInfoCtxCreateEncCtx(ctx) < 0) {
        testLog("Error: CreateEncCtx with empty encCtxEnabledTransforms failed\n");
        goto done;
    }
    encCtx = xmlSecKeyInfoCtxGetEncCtx(ctx);
    transformCtx = xmlSecEncCtxGetTransformCtx(encCtx);
    if((transformCtx == NULL) ||
       (xmlSecTransformCtxEnabledTransformsContains(transformCtx, xmlSecTransformBase64Id) != 0) ||
       (xmlSecTransformCtxIsTransformEnabled(transformCtx, xmlSecTransformBase64Id) != 1)) {
        testLog("Error: an empty encCtxEnabledTransforms should defer to the global enabled collection\n");
        goto done;
    }

    /* a non-empty set restricts encCtx->transformCtx to the listed transforms */
    if((xmlSecKeyInfoCtxAddEncCtxEnabledTransform(ctx, xmlSecTransformBase64Id) < 0) ||
       (xmlSecKeyInfoCtxAddEncCtxEnabledTransform(ctx, xmlSecTransformBase64Id) < 0)) {
        testLog("Error: AddEncCtxEnabledTransform failed\n");
        goto done;
    }
    ids = xmlSecKeyInfoCtxGetEncCtxEnabledTransforms(ctx);
    if((ids == NULL) || (ids[0] != xmlSecTransformBase64Id) || (ids[1] != NULL)) {
        testLog("Error: GetEncCtxEnabledTransforms did not return the added transform\n");
        if(ids != NULL) { xmlFree(ids); }
        goto done;
    }
    xmlFree(ids);
    /* ctx->encCtx already exists: the addition is applied immediately */
    transformCtx = xmlSecEncCtxGetTransformCtx(encCtx);
    if((xmlSecTransformCtxIsTransformEnabled(transformCtx, xmlSecTransformBase64Id) != 1) ||
       (xmlSecTransformCtxIsTransformEnabled(transformCtx, xmlSecTransformExclC14NId) != 0)) {
        testLog("Error: adding to encCtxEnabledTransforms did not update existing encCtx\n");
        goto done;
    }

    /* CreateEncCtx also copies encCtxEnabledTransforms to the inner KeyInfo
     * contexts of encCtx (keyInfoReadCtx / keyInfoWriteCtx) */
    if(xmlSecKeyInfoCtxCreateEncCtx(ctx) < 0) {
        testLog("Error: second CreateEncCtx failed\n");
        goto done;
    }
    encCtx = xmlSecKeyInfoCtxGetEncCtx(ctx);
    if(xmlSecTransformCtxIsTransformEnabled(
            xmlSecEncCtxGetTransformCtx(encCtx), xmlSecTransformExclC14NId) != 0) {
        testLog("Error: CreateEncCtx lost encCtxEnabledTransforms on reset\n");
        goto done;
    }

    /* nested hierarchy: a child <dsig:KeyInfo/> inside the encryption context's
     * read context inherits encCtxEnabledTransforms via CopyUserPref and passes
     * it to its own lazily created encCtx */
    if(xmlSecEncCtxGetKeyInfoReadCtx(encCtx) == NULL ||
       xmlSecKeyInfoCtxCreateEncCtx(xmlSecEncCtxGetKeyInfoReadCtx(encCtx)) < 0) {
        testLog("Error: CreateEncCtx for nested keyInfoReadCtx failed\n");
        goto done;
    }
    innerEncCtx = xmlSecKeyInfoCtxGetEncCtx(xmlSecEncCtxGetKeyInfoReadCtx(encCtx));
    innerTransformCtx = (innerEncCtx != NULL) ? xmlSecEncCtxGetTransformCtx(innerEncCtx) : NULL;
    if((innerTransformCtx == NULL) ||
       (xmlSecTransformCtxIsTransformEnabled(innerTransformCtx, xmlSecTransformBase64Id) != 1) ||
       (xmlSecTransformCtxIsTransformEnabled(innerTransformCtx, xmlSecTransformExclC14NId) != 0)) {
        testLog("Error: nested encCtx did not inherit encCtxEnabledTransforms\n");
        goto done;
    }

    /* CopyUserPref copies (and then clears) the set on dst, updating dst->encCtx */
    if(xmlSecKeyInfoCtxCopyUserPref(ctxCopy, ctx) < 0) {
        testLog("Error: CopyUserPref failed to copy encCtxEnabledTransforms\n");
        goto done;
    }
    if(xmlSecKeyInfoCtxCreateEncCtx(ctxCopy) < 0) {
        testLog("Error: CreateEncCtx on ctxCopy failed\n");
        goto done;
    }
    transformCtx = xmlSecEncCtxGetTransformCtx(xmlSecKeyInfoCtxGetEncCtx(ctxCopy));
    if(xmlSecTransformCtxIsTransformEnabled(transformCtx, xmlSecTransformExclC14NId) != 0) {
        testLog("Error: CopyUserPref did not propagate encCtxEnabledTransforms to ctxCopy->encCtx\n");
        goto done;
    }

    if(xmlSecKeyInfoCtxClearEncCtxEnabledTransforms(ctxCopy) < 0) {
        testLog("Error: ClearEncCtxEnabledTransforms failed\n");
        goto done;
    }
    ids = xmlSecKeyInfoCtxGetEncCtxEnabledTransforms(ctxCopy);
    if((ids == NULL) || (ids[0] != NULL)) {
        testLog("Error: cleared encCtxEnabledTransforms should be empty\n");
        if(ids != NULL) { xmlFree(ids); }
        goto done;
    }
    xmlFree(ids);
    transformCtx = xmlSecEncCtxGetTransformCtx(xmlSecKeyInfoCtxGetEncCtx(ctxCopy));
    if(xmlSecTransformCtxIsTransformEnabled(transformCtx, xmlSecTransformExclC14NId) != 1) {
        testLog("Error: ClearEncCtxEnabledTransforms did not reset existing encCtx to global defaults\n");
        goto done;
    }

    /* copying an empty source set also clears a previously non-empty dst set */
    if(xmlSecKeyInfoCtxAddEncCtxEnabledTransform(ctxCopy, xmlSecTransformInclC14NId) < 0 ||
       xmlSecKeyInfoCtxClearEncCtxEnabledTransforms(ctxCopy) < 0) {
        testLog("Error: preparing non-NULL empty source set for ctxCopy failed\n");
        goto done;
    }
    if(xmlSecKeyInfoCtxCopyUserPref(ctx, ctxCopy) < 0) {
        testLog("Error: CopyUserPref of empty encCtxEnabledTransforms failed\n");
        goto done;
    }
    transformCtx = xmlSecEncCtxGetTransformCtx(xmlSecKeyInfoCtxGetEncCtx(ctx));
    if((transformCtx == NULL) ||
       (xmlSecTransformCtxIsTransformEnabled(transformCtx, xmlSecTransformBase64Id) != 1) ||
       (xmlSecTransformCtxIsTransformEnabled(transformCtx, xmlSecTransformExclC14NId) != 1)) {
        testLog("Error: CopyUserPref of empty set did not clear ctx's encCtx local set\n");
        goto done;
    }

    ok = 1;

done:
    if(ctx != NULL) { xmlSecKeyInfoCtxDestroy(ctx); }
    if(ctxCopy != NULL) { xmlSecKeyInfoCtxDestroy(ctxCopy); }
    if(ok != 0) {
        testFinishedSuccess();
    } else {
        testFinishedFailure();
    }
}
#endif /* XMLSEC_NO_XMLENC */

static xmlSecKeyDataKlass xmlSecTestKeyDataKlass = {
    sizeof(xmlSecKeyDataKlass),              /* klassSize */
    sizeof(xmlSecKeyData),                   /* objSize */
    BAD_CAST "test-key-data",                /* name */
    xmlSecKeyDataUsageAny,                   /* usage */
    BAD_CAST "urn:xmlsec:test:key-data",     /* href */
    NULL,                                    /* dataNodeName */
    NULL,                                    /* dataNodeNs */
    NULL, NULL, NULL, NULL,                  /* initialize, duplicate, finalize, generate */
    NULL, NULL, NULL,                        /* getType, getSize, getIdentifier */
    NULL, NULL, NULL, NULL,                  /* xmlRead, xmlWrite, binRead, binWrite */
    NULL, NULL,                              /* debugDump, debugXmlDump */
    NULL, NULL                               /* reserved0, reserved1 */
};

static void
test_xmlSecKeyData_get_id_and_klass_accessors(void) {
    xmlSecKeyDataPtr data;

    testStart("xmlSecKeyDataGetId/xmlSecKeyDataIdGetName/GetHref: accessors");

    if(xmlStrcmp(xmlSecKeyDataIdGetName((xmlSecKeyDataId)&xmlSecTestKeyDataKlass),
            BAD_CAST "test-key-data") != 0 ||
       xmlStrcmp(xmlSecKeyDataIdGetHref((xmlSecKeyDataId)&xmlSecTestKeyDataKlass),
            BAD_CAST "urn:xmlsec:test:key-data") != 0) {
        testLog("Error: the test klass should report its name and href\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecKeyDataIdGetName(xmlSecKeyDataIdUnknown) != NULL ||
       xmlSecKeyDataIdGetHref(xmlSecKeyDataIdUnknown) != NULL) {
        testLog("Error: an unknown klass should report NULL name and href\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecKeyDataIdGetHref(xmlSecKeyDataNameId) != NULL) {
        testLog("Error: the key-name klass has no href and should report NULL\n");
        testFinishedFailure();
        return;
    }

    data = xmlSecKeyDataCreate((xmlSecKeyDataId)&xmlSecTestKeyDataKlass);
    if(data == NULL) {
        testLog("Error: xmlSecKeyDataCreate failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecKeyDataGetId(data) != (xmlSecKeyDataId)&xmlSecTestKeyDataKlass ||
       xmlSecKeyDataGetId(NULL) != xmlSecKeyDataIdUnknown) {
        testLog("Error: xmlSecKeyDataGetId should report the klass used to create the data\n");
        xmlSecKeyDataDestroy(data);
        testFinishedFailure();
        return;
    }
    xmlSecKeyDataDestroy(data);
    testFinishedSuccess();
}

static void
test_xmlSecKeyReq_accessors(void) {
    xmlSecKeyReqPtr keyReq;

    testStart("xmlSecKeyReqGet*/Set*: field accessors");

    keyReq = xmlSecKeyReqCreate();
    if(keyReq == NULL) {
        testLog("Error: xmlSecKeyReqCreate returned NULL\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecKeyReqGetKeyId(keyReq) != xmlSecKeyDataIdUnknown ||
       xmlSecKeyReqGetKeyType(keyReq) != xmlSecKeyDataTypeUnknown ||
       xmlSecKeyReqGetKeyUsage(keyReq) != xmlSecKeyUsageAny ||
       xmlSecKeyReqGetKeyBitsSize(keyReq) != 0) {
        testLog("Error: unexpected defaults of a new key requirements object\n");
        xmlSecKeyReqDestroy(keyReq);
        testFinishedFailure();
        return;
    }
    if(xmlSecKeyReqSetKeyId(keyReq, xmlSecKeyDataNameId) < 0 ||
       xmlSecKeyReqSetKeyType(keyReq, xmlSecKeyDataTypePublic) < 0 ||
       xmlSecKeyReqSetKeyUsage(keyReq, xmlSecKeyUsageSign | xmlSecKeyUsageVerify) < 0 ||
       xmlSecKeyReqSetKeyBitsSize(keyReq, 2048) < 0 ||
       xmlSecKeyReqGetKeyId(keyReq) != xmlSecKeyDataNameId ||
       xmlSecKeyReqGetKeyType(keyReq) != xmlSecKeyDataTypePublic ||
       xmlSecKeyReqGetKeyUsage(keyReq) != (xmlSecKeyUsageSign | xmlSecKeyUsageVerify) ||
       xmlSecKeyReqGetKeyBitsSize(keyReq) != 2048) {
        testLog("Error: the key requirements accessors should round-trip their values\n");
        xmlSecKeyReqDestroy(keyReq);
        testFinishedFailure();
        return;
    }
    if(xmlSecKeyReqSetKeyId(NULL, xmlSecKeyDataNameId) >= 0 ||
       xmlSecKeyReqGetKeyId(NULL) != xmlSecKeyDataIdUnknown ||
       xmlSecKeyReqGetKeyType(NULL) != xmlSecKeyDataTypeUnknown ||
       xmlSecKeyReqGetKeyUsage(NULL) != xmlSecKeyUsageUnknown ||
       xmlSecKeyReqGetKeyBitsSize(NULL) != 0) {
        testLog("Error: the key requirements accessors should reject NULL\n");
        xmlSecKeyReqDestroy(keyReq);
        testFinishedFailure();
        return;
    }
    xmlSecKeyReqDestroy(keyReq);
    testFinishedSuccess();
}

static void
test_xmlSecKey_accessors(void) {
    xmlSecKeyPtr key;

    testStart("xmlSecKeyGet*/Set*: usage and validity accessors");

    key = xmlSecKeyCreate();
    if(key == NULL) {
        testLog("Error: xmlSecKeyCreate returned NULL\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecKeyGetUsage(key) != xmlSecKeyUsageAny ||
       xmlSecKeyGetNotValidBefore(key) != (time_t)0 ||
       xmlSecKeyGetNotValidAfter(key) != (time_t)0) {
        testLog("Error: unexpected defaults of a new key\n");
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }
    if(xmlSecKeySetUsage(key, xmlSecKeyUsageSign | xmlSecKeyUsageVerify) < 0 ||
       xmlSecKeySetNotValidBeforeAfter(key, (time_t)1000, (time_t)2000) < 0 ||
       xmlSecKeyGetUsage(key) != (xmlSecKeyUsageSign | xmlSecKeyUsageVerify) ||
       xmlSecKeyGetNotValidBefore(key) != (time_t)1000 ||
       xmlSecKeyGetNotValidAfter(key) != (time_t)2000) {
        testLog("Error: the key accessors should round-trip their values\n");
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }
    /* an inverted validity interval is rejected and both previous values
     * are kept; a 0 bound clears that bound */
    if(xmlSecKeySetNotValidBeforeAfter(key, (time_t)1000, (time_t)500) >= 0 ||
       xmlSecKeyGetNotValidBefore(key) != (time_t)1000 ||
       xmlSecKeyGetNotValidAfter(key) != (time_t)2000 ||
       xmlSecKeySetNotValidBeforeAfter(key, (time_t)3000, (time_t)2000) >= 0 ||
       xmlSecKeyGetNotValidBefore(key) != (time_t)1000 ||
       xmlSecKeyGetNotValidAfter(key) != (time_t)2000 ||
       xmlSecKeySetNotValidBeforeAfter(key, 0, (time_t)2000) < 0 ||
       xmlSecKeyGetNotValidBefore(key) != (time_t)0 ||
       xmlSecKeyGetNotValidAfter(key) != (time_t)2000 ||
       xmlSecKeySetNotValidBeforeAfter(key, (time_t)1000, 0) < 0 ||
       xmlSecKeyGetNotValidBefore(key) != (time_t)1000 ||
       xmlSecKeyGetNotValidAfter(key) != (time_t)0 ||
       xmlSecKeySetNotValidBeforeAfter(key, 0, 0) < 0 ||
       xmlSecKeyGetNotValidBefore(key) != (time_t)0 ||
       xmlSecKeyGetNotValidAfter(key) != (time_t)0) {
        testLog("Error: the key setters should reject invalid values and keep the previous values\n");
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }
    if(xmlSecKeySetNotValidBeforeAfter(NULL, (time_t)1000, (time_t)2000) >= 0 ||
       xmlSecKeySetUsage(NULL, xmlSecKeyUsageAny) >= 0 ||
       xmlSecKeyGetUsage(NULL) != xmlSecKeyUsageUnknown ||
       xmlSecKeyGetNotValidBefore(NULL) != (time_t)0 ||
       xmlSecKeyGetNotValidAfter(NULL) != (time_t)0) {
        testLog("Error: the key accessors should reject NULL\n");
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }
    xmlSecKeyDestroy(key);
    testFinishedSuccess();
}

static void
test_xmlSecKeyInfoCtx_accessors(void) {
    xmlSecKeyInfoCtxPtr ctx;
    xmlSecKeysMngrPtr mngr;
    xmlSecKeyDataId* enabledKeyDataIds;
    int sentinel = 42;

    testStart("xmlSecKeyInfoCtxGet*/Set* field accessors");

    mngr = xmlSecKeysMngrCreate();
    if(mngr == NULL) {
        testLog("Error: xmlSecKeysMngrCreate failed\n");
        testFinishedFailure();
        return;
    }
    ctx = xmlSecKeyInfoCtxCreate(mngr);
    if(ctx == NULL) {
        testLog("Error: xmlSecKeyInfoCtxCreate failed\n");
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }

    /* defaults of a fresh context */
    if((xmlSecKeyInfoCtxGetUserData(ctx) != NULL) ||
       (xmlSecKeyInfoCtxGetFlags(ctx) != XMLSEC_KEYINFO_FLAGS_DEFAULT) ||
       (xmlSecKeyInfoCtxGetKeysMngr(ctx) != mngr) ||
       (xmlSecKeyInfoCtxGetMode(ctx) != xmlSecKeyInfoModeRead) ||
       (xmlSecKeyInfoCtxGetBase64LineSize(ctx) != xmlSecBase64GetDefaultLineSize()) ||
       (xmlSecKeyInfoCtxGetMaxKeyInfoChildren(ctx) != XMLSEC_KEYINFO_DEFAULT_MAX_KEYINFO_CHILDREN) ||
       (xmlSecKeyInfoCtxGetRetrievalMethodCtx(ctx) != NULL) ||
       (xmlSecKeyInfoCtxGetMaxRetrievalMethodLevel(ctx) != XMLSEC_KEYINFO_DEFAULT_MAX_RETRIEVAL_METHOD_LEVEL) ||
       (xmlSecKeyInfoCtxGetKeyInfoReferenceCtx(ctx) != NULL) ||
       (xmlSecKeyInfoCtxGetMaxKeyInfoReferenceLevel(ctx) != XMLSEC_KEYINFO_DEFAULT_MAX_KEYINFO_REFERENCE_LEVEL) ||
       (xmlSecKeyInfoCtxGetOperation(ctx) != xmlSecTransformOperationNone) ||
       (xmlSecKeyInfoCtxGetKeyReq(ctx) != &(ctx->keyReq))) {
        testLog("Error: a fresh context does not have the expected defaults\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }

    /* the RetrievalMethod transforms context is created on demand: Get
     * returns NULL for a fresh context, Ensure creates it once and returns
     * the same pointer on every subsequent call */
    if((xmlSecKeyInfoCtxEnsureRetrievalMethodCtx(ctx) == NULL) ||
       (xmlSecKeyInfoCtxGetRetrievalMethodCtx(ctx) != ctx->retrievalMethodCtx) ||
       (xmlSecKeyInfoCtxEnsureRetrievalMethodCtx(ctx) != ctx->retrievalMethodCtx) ||
       (xmlSecKeyInfoCtxEnsureRetrievalMethodCtx(NULL) != NULL)) {
        testLog("Error: xmlSecKeyInfoCtxEnsureRetrievalMethodCtx should create the context on demand\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }

    /* the KeyInfoReference transforms context is created on demand too: Get
     * returns NULL for a fresh context, Ensure creates it once and returns
     * the same pointer on every subsequent call */
    if((xmlSecKeyInfoCtxEnsureKeyInfoReferenceCtx(ctx) == NULL) ||
       (xmlSecKeyInfoCtxGetKeyInfoReferenceCtx(ctx) != ctx->keyInfoReferenceCtx) ||
       (xmlSecKeyInfoCtxEnsureKeyInfoReferenceCtx(ctx) != ctx->keyInfoReferenceCtx) ||
       (xmlSecKeyInfoCtxEnsureKeyInfoReferenceCtx(NULL) != NULL)) {
        testLog("Error: xmlSecKeyInfoCtxEnsureKeyInfoReferenceCtx should create the context on demand\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
#ifndef XMLSEC_NO_XMLENC
    if((xmlSecKeyInfoCtxGetEncCtx(ctx) != NULL) ||
       (xmlSecKeyInfoCtxGetEncCtxTransformCtxFlags(ctx) != XMLSEC_TRANSFORMCTX_FLAGS_DEFAULT) ||
       (xmlSecKeyInfoCtxGetMaxEncryptedKeyLevel(ctx) != XMLSEC_KEYINFO_DEFAULT_MAX_ENCRYPTED_KEY_LEVEL)) {
        testLog("Error: a fresh context does not have the expected XML Encryption defaults\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
#endif /* XMLSEC_NO_XMLENC */
#ifndef XMLSEC_NO_X509
    if((xmlSecKeyInfoCtxGetCertsVerificationTime(ctx) != (time_t)0) ||
       (xmlSecKeyInfoCtxGetCertsVerificationDepth(ctx) != XMLSEC_KEYINFO_DEFAULT_MAX_CERT_VERIFICATION_DEPTH) ||
       (xmlSecKeyInfoCtxGetMaxX509DataChildren(ctx) != XMLSEC_KEYINFO_DEFAULT_MAX_X509DATA_CHILDREN)) {
        testLog("Error: a fresh context does not have the expected X.509 defaults\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
#endif /* XMLSEC_NO_X509 */

    /* scalar setters */
    if((xmlSecKeyInfoCtxSetUserData(ctx, &sentinel) < 0) ||
       (xmlSecKeyInfoCtxSetFlags(ctx, XMLSEC_KEYINFO_FLAGS_DONT_STOP_ON_KEY_FOUND) < 0) ||
       (xmlSecKeyInfoCtxSetKeysMngr(ctx, NULL) < 0) ||
       (xmlSecKeyInfoCtxSetMode(ctx, xmlSecKeyInfoModeWrite) < 0) ||
       (xmlSecKeyInfoCtxSetBase64LineSize(ctx, 0) < 0) ||
       (xmlSecKeyInfoCtxSetMaxKeyInfoChildren(ctx, 0) < 0) ||
       (xmlSecKeyInfoCtxSetMaxRetrievalMethodLevel(ctx, 2) < 0) ||
       (xmlSecKeyInfoCtxSetMaxKeyInfoReferenceLevel(ctx, 3) < 0)) {
        testLog("Error: a scalar setter failed\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
#ifndef XMLSEC_NO_XMLENC
    if((xmlSecKeyInfoCtxSetEncCtxTransformCtxFlags(ctx, 0x00000001u) < 0) ||
       (xmlSecKeyInfoCtxSetMaxEncryptedKeyLevel(ctx, 2) < 0)) {
        testLog("Error: an XML Encryption setter failed\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
#endif /* XMLSEC_NO_XMLENC */
#ifndef XMLSEC_NO_X509
    if((xmlSecKeyInfoCtxSetCertsVerificationTime(ctx, (time_t)1234567890) < 0) ||
       (xmlSecKeyInfoCtxSetCertsVerificationDepth(ctx, 5) < 0) ||
       (xmlSecKeyInfoCtxSetMaxX509DataChildren(ctx, 0) < 0)) {
        testLog("Error: an X.509 setter failed\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
#endif /* XMLSEC_NO_X509 */
    if((xmlSecKeyInfoCtxGetUserData(ctx) != &sentinel) ||
       (xmlSecKeyInfoCtxGetFlags(ctx) != XMLSEC_KEYINFO_FLAGS_DONT_STOP_ON_KEY_FOUND) ||
       (xmlSecKeyInfoCtxGetKeysMngr(ctx) != NULL) ||
       (xmlSecKeyInfoCtxGetMode(ctx) != xmlSecKeyInfoModeWrite) ||
       (xmlSecKeyInfoCtxGetBase64LineSize(ctx) != 0) ||
       (xmlSecKeyInfoCtxGetMaxKeyInfoChildren(ctx) != 0) ||
       (xmlSecKeyInfoCtxGetMaxRetrievalMethodLevel(ctx) != 2) ||
       (xmlSecKeyInfoCtxGetMaxKeyInfoReferenceLevel(ctx) != 3)) {
        testLog("Error: a scalar getter did not return the value set by its setter\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
#ifndef XMLSEC_NO_XMLENC
    if((xmlSecKeyInfoCtxGetEncCtxTransformCtxFlags(ctx) != 0x00000001u) ||
       (xmlSecKeyInfoCtxGetMaxEncryptedKeyLevel(ctx) != 2)) {
        testLog("Error: an XML Encryption getter did not return the value set by its setter\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
#endif /* XMLSEC_NO_XMLENC */
#ifndef XMLSEC_NO_X509
    if((xmlSecKeyInfoCtxGetCertsVerificationTime(ctx) != (time_t)1234567890) ||
       (xmlSecKeyInfoCtxGetCertsVerificationDepth(ctx) != 5) ||
       (xmlSecKeyInfoCtxGetMaxX509DataChildren(ctx) != 0)) {
        testLog("Error: an X.509 getter did not return the value set by its setter\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
#endif /* XMLSEC_NO_X509 */

    /* invalid values are rejected and the previous values are kept */
    if((xmlSecKeyInfoCtxSetMode(ctx, (xmlSecKeyInfoMode)2) >= 0) ||
       (xmlSecKeyInfoCtxGetMode(ctx) != xmlSecKeyInfoModeWrite) ||
       (xmlSecKeyInfoCtxSetBase64LineSize(ctx, 1) >= 0) ||
       (xmlSecKeyInfoCtxGetBase64LineSize(ctx) != 0) ||
       (xmlSecKeyInfoCtxSetBase64LineSize(ctx, -1) >= 0) ||
       (xmlSecKeyInfoCtxGetBase64LineSize(ctx) != 0) ||
       (xmlSecKeyInfoCtxSetMaxRetrievalMethodLevel(ctx, -1) >= 0) ||
       (xmlSecKeyInfoCtxGetMaxRetrievalMethodLevel(ctx) != 2) ||
       (xmlSecKeyInfoCtxSetMaxKeyInfoReferenceLevel(ctx, -1) >= 0) ||
       (xmlSecKeyInfoCtxGetMaxKeyInfoReferenceLevel(ctx) != 3)) {
        testLog("Error: the KeyInfo setters should reject invalid values and keep the previous values\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
#ifndef XMLSEC_NO_XMLENC
    if((xmlSecKeyInfoCtxSetMaxEncryptedKeyLevel(ctx, -1) >= 0) ||
       (xmlSecKeyInfoCtxGetMaxEncryptedKeyLevel(ctx) != 2)) {
        testLog("Error: the EncryptedKey level setter should reject invalid values\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
#endif /* XMLSEC_NO_XMLENC */
#ifndef XMLSEC_NO_X509
    if((xmlSecKeyInfoCtxSetCertsVerificationDepth(ctx, -1) >= 0) ||
       (xmlSecKeyInfoCtxGetCertsVerificationDepth(ctx) != 5)) {
        testLog("Error: the certificate depth setter should reject invalid values\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
#endif /* XMLSEC_NO_X509 */

    /* enabled key data: clearing restores the "all enabled" empty state and
     * the context stays usable afterwards */
    if((xmlSecKeyInfoCtxSetKeysMngr(ctx, mngr) < 0) ||
       (xmlSecKeyInfoCtxSetMode(ctx, xmlSecKeyInfoModeRead) < 0) ||
       (xmlSecKeyInfoCtxAddEnabledKeyData(ctx, xmlSecKeyDataNameId) < 0) ||
       (xmlSecKeyInfoCtxClearEnabledKeyData(ctx) < 0)) {
        testLog("Error: clearing the enabled key data failed\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
    enabledKeyDataIds = xmlSecKeyInfoCtxGetEnabledKeyData(ctx);
    if((enabledKeyDataIds == NULL) || (enabledKeyDataIds[0] != xmlSecKeyDataIdUnknown)) {
        testLog("Error: the enabled key data should be empty after clearing\n");
        if(enabledKeyDataIds != NULL) { xmlFree(enabledKeyDataIds); }
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
    xmlFree(enabledKeyDataIds);
    if(xmlSecKeyInfoCtxAddEnabledKeyData(ctx, xmlSecKeyDataNameId) < 0) {
        testLog("Error: adding enabled key data after clearing failed\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
    if(xmlSecKeyInfoCtxClearEnabledKeyData(NULL) >= 0) {
        testLog("Error: clearing the enabled key data of NULL should fail\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }

    /* NULL accessors */
    if((xmlSecKeyInfoCtxGetUserData(NULL) != NULL) ||
       (xmlSecKeyInfoCtxGetFlags(NULL) != 0) ||
       (xmlSecKeyInfoCtxGetKeysMngr(NULL) != NULL) ||
       (xmlSecKeyInfoCtxGetMode(NULL) != xmlSecKeyInfoModeRead) ||
       (xmlSecKeyInfoCtxGetBase64LineSize(NULL) != -1) ||
       (xmlSecKeyInfoCtxGetMaxKeyInfoChildren(NULL) != 0) ||
       (xmlSecKeyInfoCtxGetRetrievalMethodCtx(NULL) != NULL) ||
       (xmlSecKeyInfoCtxGetMaxRetrievalMethodLevel(NULL) != -1) ||
       (xmlSecKeyInfoCtxGetKeyInfoReferenceCtx(NULL) != NULL) ||
       (xmlSecKeyInfoCtxGetMaxKeyInfoReferenceLevel(NULL) != -1) ||
       (xmlSecKeyInfoCtxGetOperation(NULL) != xmlSecTransformOperationNone) ||
       (xmlSecKeyInfoCtxGetKeyReq(NULL) != NULL) ||
       (xmlSecKeyInfoCtxSetUserData(NULL, NULL) >= 0) ||
       (xmlSecKeyInfoCtxSetFlags(NULL, 0) >= 0) ||
       (xmlSecKeyInfoCtxSetKeysMngr(NULL, NULL) >= 0) ||
       (xmlSecKeyInfoCtxSetMode(NULL, xmlSecKeyInfoModeRead) >= 0) ||
       (xmlSecKeyInfoCtxSetBase64LineSize(NULL, 0) >= 0) ||
       (xmlSecKeyInfoCtxSetMaxKeyInfoChildren(NULL, 0) >= 0) ||
       (xmlSecKeyInfoCtxSetMaxRetrievalMethodLevel(NULL, 1) >= 0) ||
       (xmlSecKeyInfoCtxSetMaxKeyInfoReferenceLevel(NULL, 1) >= 0)) {
        testLog("Error: the KeyInfo accessors should handle NULL\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
#ifndef XMLSEC_NO_XMLENC
    if((xmlSecKeyInfoCtxGetEncCtx(NULL) != NULL) ||
       (xmlSecKeyInfoCtxGetEncCtxTransformCtxFlags(NULL) != 0) ||
       (xmlSecKeyInfoCtxGetMaxEncryptedKeyLevel(NULL) != -1) ||
       (xmlSecKeyInfoCtxSetEncCtxTransformCtxFlags(NULL, 0) >= 0) ||
       (xmlSecKeyInfoCtxSetMaxEncryptedKeyLevel(NULL, 1) >= 0)) {
        testLog("Error: the XML Encryption KeyInfo accessors should handle NULL\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
#endif /* XMLSEC_NO_XMLENC */
#ifndef XMLSEC_NO_X509
    if((xmlSecKeyInfoCtxGetCertsVerificationTime(NULL) != (time_t)0) ||
       (xmlSecKeyInfoCtxGetCertsVerificationDepth(NULL) != -1) ||
       (xmlSecKeyInfoCtxGetMaxX509DataChildren(NULL) != 0) ||
       (xmlSecKeyInfoCtxSetCertsVerificationTime(NULL, (time_t)0) >= 0) ||
       (xmlSecKeyInfoCtxSetCertsVerificationDepth(NULL, 1) >= 0) ||
       (xmlSecKeyInfoCtxSetMaxX509DataChildren(NULL, 0) >= 0)) {
        testLog("Error: the X.509 KeyInfo accessors should handle NULL\n");
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
#endif /* XMLSEC_NO_X509 */

    xmlSecKeyInfoCtxDestroy(ctx);
    xmlSecKeysMngrDestroy(mngr);
    testFinishedSuccess();
}

int
test_keys(void) {
    int success = 1;

    testGroupStart("keys");
#ifndef XMLSEC_NO_XMLENC
    test_xmlSecKeyInfoCtx_encCtxTransformCtxFlags();
    test_xmlSecKeyInfoCtx_encCtxEnabledTransforms();
#endif /* XMLSEC_NO_XMLENC */
    test_xmlSecKeyInfoCtx_accessors();
    test_xmlSecKeyCreate_usageIsAny();
    test_xmlSecKeyClear_resetsUsageToAny();
    test_xmlSecKeyData_get_id_and_klass_accessors();
    test_xmlSecKeyReq_accessors();
    test_xmlSecKey_accessors();
    test_xmlSecKeyDataListAdopt_ownValueNotAddedToDataList();
    test_xmlSecKeyReadBuffer_empty_rejected();
    if(testGroupFinished() != 1) { success = 0; }

    return(success);
}

int
test_keysdata(void) {
    int success = 1;

    testGroupStart("keys data wrappers");
    test_xmlSecKeyDataXmlRead_nullKeyInfoCtx_rejected();
    test_xmlSecKeyDataXmlWrite_nullKeyInfoCtx_rejected();
    test_xmlSecKeyDataIdsFind_indexed_lookups();
    test_xmlSecKeyInfoCtx_enabled_key_data();

    if(testGroupFinished() != 1) { success = 0; }

    return(success);
}
