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
#include "unit_tests.h"
#include <xmlsec/keys.h>
#include <xmlsec/keysdata.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/private/keyinfo.h>
#include <xmlsec/xmlenc.h>
#include <xmlsec/app.h>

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
 * src/keys.c: xmlSecKeyDataListAdopt() must not attach the key's own value to the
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

    testStart("xmlSecKeyDataListAdopt: the key's own value is not added to the data list");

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
    ret = xmlSecKeyDataListAdopt(key, data);
    if(ret < 0) {
        testLog("Error: xmlSecKeyDataListAdopt failed on the key's own value\n");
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
    ret = xmlSecKeyDataListAdopt(key, data2);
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
 * src/keysdata.c: xmlSecKeyDataIdsFindEnabledByNode() /
 * xmlSecKeyDataIdsFindEnabledByHref() use the hash indexes built by
 * xmlSecKeyDataIdsRegister() over the global enabled list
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
#define XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(var) ((xmlSecKeyDataId)&var)

static void
test_xmlSecKeyDataIdsFindEnabled_indexed_lookups(void) {
    testStart("xmlSecKeyDataIdsFindEnabledByNode/ByHref: indexed enabled lookups");

    /* before xmlSecKeyDataIdsInit() there are no indexes yet */
    if(xmlSecKeyDataIdsFindEnabledByNode(BAD_CAST "TestEnabledNode", BAD_CAST "urn:xmlsec:test",
            xmlSecKeyDataUsageKeyInfoNodeRead) != xmlSecKeyDataIdUnknown) {
        testLog("Error: a lookup before initialization should return xmlSecKeyDataIdUnknown\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecKeyDataIdsFindEnabledByHref(BAD_CAST "urn:xmlsec:test:href",
            xmlSecKeyDataUsageRetrievalMethodNode) != xmlSecKeyDataIdUnknown) {
        testLog("Error: a href lookup before initialization should return xmlSecKeyDataIdUnknown\n");
        testFinishedFailure();
        return;
    }

    if(xmlSecKeyDataIdsInit() < 0) {
        testLog("Error: xmlSecKeyDataIdsInit failed\n");
        testFinishedFailure();
        return;
    }

#define TEST_ENABLED_CHECK(cond, msg) do { \
        if(!(cond)) { \
            xmlSecKeyDataIdsShutdown(); \
            testLog("Error: %s\n", msg); \
            testFinishedFailure(); \
            return; \
        } \
    } while(0)

    /* built-in klasses registered by xmlSecKeyDataIdsInit() */
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindEnabledByNode(xmlSecNodeKeyName, xmlSecDSigNs,
            xmlSecKeyDataUsageKeyInfoNodeRead) == xmlSecKeyDataNameId,
        "KeyName should be found by node name and namespace");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindEnabledByNode(xmlSecNodeKeyName, xmlSecDSigNs,
            xmlSecKeyDataUsageKeyInfoNodeWrite) == xmlSecKeyDataNameId,
        "KeyName should be found for write usage too");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindEnabledByNode(xmlSecNodeKeyName, BAD_CAST "urn:other",
            xmlSecKeyDataUsageKeyInfoNodeRead) == xmlSecKeyDataIdUnknown,
        "KeyName should not be found with a different namespace");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindEnabledByNode(xmlSecNodeKeyValue, xmlSecDSigNs,
            xmlSecKeyDataUsageKeyInfoNodeRead) == xmlSecKeyDataIdUnknown,
        "KeyValue is registered disabled by default and should not be found");
#ifndef XMLSEC_NO_XMLENC
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindEnabledByHref(xmlSecHrefEncryptedKey,
            xmlSecKeyDataUsageRetrievalMethodNode) == xmlSecKeyDataEncryptedKeyId,
        "EncryptedKey should be found by href");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindEnabledByHref(xmlSecHrefEncryptedKey,
            xmlSecKeyDataUsageKeyValueNodeRead) == xmlSecKeyDataIdUnknown,
        "EncryptedKey should not be found for an unsupported usage");
#endif /* XMLSEC_NO_XMLENC */

    /* custom klasses: enabled ones are indexed, the disabled one is not */
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsRegister(XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeKlass)) == 0,
        "failed to register the enabled by-node klass");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsRegister(XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeNoNsKlass)) == 0,
        "failed to register the enabled no-namespace klass");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsRegister(XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByHrefKlass)) == 0,
        "failed to register the enabled by-href klass");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsRegisterDisabled(XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestDisabledByNodeKlass)) == 0,
        "failed to register the disabled by-node klass");

    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindEnabledByNode(BAD_CAST "TestEnabledNode", BAD_CAST "urn:xmlsec:test",
            xmlSecKeyDataUsageKeyInfoNodeRead) == XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeKlass),
        "enabled by-node klass should be found by node name and namespace");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindEnabledByNode(BAD_CAST "TestEnabledNode", BAD_CAST "urn:xmlsec:test",
            xmlSecKeyDataUsageKeyInfoNodeWrite) == XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeKlass),
        "enabled by-node klass should be found for write usage too");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindEnabledByNode(BAD_CAST "TestEnabledNode", BAD_CAST "urn:xmlsec:test",
            xmlSecKeyDataUsageRetrievalMethodNodeXml) == xmlSecKeyDataIdUnknown,
        "enabled by-node klass should not be found for an unsupported usage");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindEnabledByNode(BAD_CAST "TestEnabledNode", NULL,
            xmlSecKeyDataUsageKeyInfoNodeRead) == xmlSecKeyDataIdUnknown,
        "a namespaced klass should not be found with a NULL namespace");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindEnabledByNode(BAD_CAST "TestEnabledNoNsNode", NULL,
            xmlSecKeyDataUsageKeyInfoNodeRead) == XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeNoNsKlass),
        "no-namespace klass should be found with a NULL namespace");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindEnabledByNode(BAD_CAST "TestEnabledNoNsNode", BAD_CAST "urn:xmlsec:test",
            xmlSecKeyDataUsageKeyInfoNodeRead) == xmlSecKeyDataIdUnknown,
        "no-namespace klass should not be found with a namespace");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindEnabledByNode(BAD_CAST "TestDisabledNode", BAD_CAST "urn:xmlsec:test",
            xmlSecKeyDataUsageKeyInfoNodeRead) == xmlSecKeyDataIdUnknown,
        "disabled klass should not be found in the enabled index");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindEnabledByNode(BAD_CAST "UnknownNode", BAD_CAST "urn:xmlsec:test",
            xmlSecKeyDataUsageKeyInfoNodeRead) == xmlSecKeyDataIdUnknown,
        "unknown node should not be found");

    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindEnabledByHref(BAD_CAST "urn:xmlsec:test:href",
            xmlSecKeyDataUsageRetrievalMethodNode) == XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByHrefKlass),
        "enabled by-href klass should be found by href");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindEnabledByHref(BAD_CAST "urn:xmlsec:test:href",
            xmlSecKeyDataUsageRetrievalMethodNodeXml) == XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByHrefKlass),
        "enabled by-href klass should be found for XML retrieval usage");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindEnabledByHref(BAD_CAST "urn:xmlsec:test:href",
            xmlSecKeyDataUsageKeyInfoNodeRead) == xmlSecKeyDataIdUnknown,
        "enabled by-href klass should not be found for an unsupported usage");
    TEST_ENABLED_CHECK(xmlSecKeyDataIdsFindEnabledByHref(BAD_CAST "urn:xmlsec:test:unknown",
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

    xmlSecKeyDataIdsShutdown();

    /* after shutdown the indexes are gone again */
    if(xmlSecKeyDataIdsFindEnabledByNode(BAD_CAST "TestEnabledNode", BAD_CAST "urn:xmlsec:test",
            xmlSecKeyDataUsageKeyInfoNodeRead) != xmlSecKeyDataIdUnknown) {
        testLog("Error: a lookup after shutdown should return xmlSecKeyDataIdUnknown\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

/******************************************************************************
 *
 * src/keysdata.c / src/keyinfo.c: xmlSecEnabledKeyData and the
 * xmlSecKeyInfoCtxAddEnabledKeyData() / xmlSecKeyInfoCtxGetEnabledKeyData()
 * helpers keep the list and both indexes in sync
 *
 *****************************************************************************/
static void
test_xmlSecEnabledKeyData_indexed_lookups(void) {
    xmlSecEnabledKeyDataPtr list;
    xmlSecEnabledKeyDataPtr copy;
    xmlSecKeyInfoCtxPtr ctx;
    xmlSecKeyInfoCtxPtr ctxCopy;
    xmlSecKeyDataId found;
    xmlSecKeyDataId* enabledKeyDataIds;
    xmlSecEnabledKeyData uninitialized;

    testStart("xmlSecEnabledKeyData: list and indexes stay in sync");

    memset(&uninitialized, 0, sizeof(uninitialized));
    if(xmlSecEnabledKeyDataFindByNode(&uninitialized, BAD_CAST "TestEnabledNode", BAD_CAST "urn:xmlsec:test",
            xmlSecKeyDataUsageKeyInfoNodeRead) != xmlSecKeyDataIdUnknown) {
        testLog("Error: a lookup on an uninitialized list should return xmlSecKeyDataIdUnknown\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecEnabledKeyDataFindByHref(&uninitialized, BAD_CAST "urn:xmlsec:test:href",
            xmlSecKeyDataUsageRetrievalMethodNode) != xmlSecKeyDataIdUnknown) {
        testLog("Error: a href lookup on an uninitialized list should return xmlSecKeyDataIdUnknown\n");
        testFinishedFailure();
        return;
    }

    list = xmlSecEnabledKeyDataCreate();
    if(list == NULL) {
        testLog("Error: xmlSecEnabledKeyDataCreate failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecEnabledKeyDataFindByNode(list, BAD_CAST "TestEnabledNode", BAD_CAST "urn:xmlsec:test",
            xmlSecKeyDataUsageKeyInfoNodeRead) != xmlSecKeyDataIdUnknown) {
        testLog("Error: a lookup on an empty list should return xmlSecKeyDataIdUnknown\n");
        xmlSecEnabledKeyDataDestroy(list);
        testFinishedFailure();
        return;
    }
    if(xmlSecEnabledKeyDataFindByHref(list, BAD_CAST "urn:xmlsec:test:href",
            xmlSecKeyDataUsageRetrievalMethodNode) != xmlSecKeyDataIdUnknown) {
        testLog("Error: a href lookup on an empty list should return xmlSecKeyDataIdUnknown\n");
        xmlSecEnabledKeyDataDestroy(list);
        testFinishedFailure();
        return;
    }

#define TEST_LIST_CHECK(cond, msg) do { \
        if(!(cond)) { \
            xmlSecEnabledKeyDataDestroy(list); \
            testLog("Error: %s\n", msg); \
            testFinishedFailure(); \
            return; \
        } \
    } while(0)

    TEST_LIST_CHECK(xmlSecPtrListGetSize(xmlSecEnabledKeyDataGetList(list)) == 0,
        "a new list should be empty");
    TEST_LIST_CHECK(xmlSecEnabledKeyDataAdd(list, XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeKlass)) == 0,
        "failed to add the by-node klass");
    TEST_LIST_CHECK(xmlSecEnabledKeyDataAdd(list, XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeNoNsKlass)) == 0,
        "failed to add the no-namespace klass");
    TEST_LIST_CHECK(xmlSecEnabledKeyDataAdd(list, XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByHrefKlass)) == 0,
        "failed to add the by-href klass");
    /* a second klass for the same node key: the first added keeps the index entry */
    TEST_LIST_CHECK(xmlSecEnabledKeyDataAdd(list, XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeWriteOnlyKlass)) == 0,
        "failed to add the second klass for the same node key");
    TEST_LIST_CHECK(xmlSecPtrListGetSize(xmlSecEnabledKeyDataGetList(list)) == 4,
        "all four klasses should be in the list");
    TEST_LIST_CHECK(xmlSecEnabledKeyDataFindByNode(list, BAD_CAST "TestEnabledNode", BAD_CAST "urn:xmlsec:test",
            xmlSecKeyDataUsageKeyInfoNodeRead) == XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeKlass),
        "by-node klass should be found by node name and namespace");
    TEST_LIST_CHECK(xmlSecEnabledKeyDataFindByNode(list, BAD_CAST "TestEnabledNode", BAD_CAST "urn:xmlsec:test",
            xmlSecKeyDataUsageKeyInfoNodeWrite) == XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeKlass),
        "the first klass for a node key should keep the entry");
    TEST_LIST_CHECK(xmlSecEnabledKeyDataFindByNode(list, BAD_CAST "TestEnabledNode", NULL,
            xmlSecKeyDataUsageKeyInfoNodeRead) == xmlSecKeyDataIdUnknown,
        "a namespaced klass should not be found with a NULL namespace");
    TEST_LIST_CHECK(xmlSecEnabledKeyDataFindByNode(list, BAD_CAST "TestEnabledNoNsNode", NULL,
            xmlSecKeyDataUsageKeyInfoNodeRead) == XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByNodeNoNsKlass),
        "no-namespace klass should be found with a NULL namespace");
    TEST_LIST_CHECK(xmlSecEnabledKeyDataFindByNode(list, BAD_CAST "TestEnabledNoNsNode", BAD_CAST "urn:xmlsec:test",
            xmlSecKeyDataUsageKeyInfoNodeRead) == xmlSecKeyDataIdUnknown,
        "no-namespace klass should not be found with a namespace");
    TEST_LIST_CHECK(xmlSecEnabledKeyDataFindByHref(list, BAD_CAST "urn:xmlsec:test:href",
            xmlSecKeyDataUsageRetrievalMethodNode) == XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByHrefKlass),
        "by-href klass should be found by href");
    TEST_LIST_CHECK(xmlSecEnabledKeyDataFindByHref(list, BAD_CAST "urn:xmlsec:test:href",
            xmlSecKeyDataUsageKeyInfoNodeRead) == xmlSecKeyDataIdUnknown,
        "by-href klass should not be found for an unsupported usage");

    /* copying rebuilds the indexes in the destination */
    copy = xmlSecEnabledKeyDataCreate();
    if(copy == NULL) {
        xmlSecEnabledKeyDataDestroy(list);
        testLog("Error: xmlSecEnabledKeyDataCreate for the copy failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecEnabledKeyDataCopy(copy, list) < 0) {
        xmlSecEnabledKeyDataDestroy(copy);
        xmlSecEnabledKeyDataDestroy(list);
        testLog("Error: xmlSecEnabledKeyDataCopy failed\n");
        testFinishedFailure();
        return;
    }
    if((xmlSecPtrListGetSize(xmlSecEnabledKeyDataGetList(copy)) != 4) ||
       (xmlSecEnabledKeyDataFindByHref(copy, BAD_CAST "urn:xmlsec:test:href",
            xmlSecKeyDataUsageRetrievalMethodNode) != XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByHrefKlass))) {
        testLog("Error: the copied list should hold all klasses and find them by href\n");
        xmlSecEnabledKeyDataDestroy(copy);
        xmlSecEnabledKeyDataDestroy(list);
        testFinishedFailure();
        return;
    }
    xmlSecEnabledKeyDataDestroy(copy);

    /* emptying clears the list and the indexes, but the list stays usable */
    if(xmlSecEnabledKeyDataClear(list) < 0) {
        xmlSecEnabledKeyDataDestroy(list);
        testLog("Error: xmlSecEnabledKeyDataClear failed\n");
        testFinishedFailure();
        return;
    }
    if((xmlSecPtrListGetSize(xmlSecEnabledKeyDataGetList(list)) != 0) ||
       (xmlSecEnabledKeyDataFindByNode(list, BAD_CAST "TestEnabledNode", BAD_CAST "urn:xmlsec:test",
            xmlSecKeyDataUsageKeyInfoNodeRead) != xmlSecKeyDataIdUnknown)) {
        testLog("Error: an emptied list should hold no klasses and find none\n");
        xmlSecEnabledKeyDataDestroy(list);
        testFinishedFailure();
        return;
    }
    if(xmlSecEnabledKeyDataAdd(list, XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByHrefKlass)) < 0) {
        xmlSecEnabledKeyDataDestroy(list);
        testLog("Error: failed to re-add a klass after emptying\n");
        testFinishedFailure();
        return;
    }
    found = xmlSecEnabledKeyDataFindByHref(list, BAD_CAST "urn:xmlsec:test:href",
        xmlSecKeyDataUsageRetrievalMethodNode);
    xmlSecEnabledKeyDataDestroy(list);
    if(found != XMLSEC_TEST_ENABLED_KEY_DATA_KLASS_ID(xmlSecTestEnabledByHrefKlass)) {
        testLog("Error: a klass re-added after emptying should be found by href\n");
        testFinishedFailure();
        return;
    }
#undef TEST_LIST_CHECK

    /* the KeyInfo context helpers use the same structure */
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
    if(ctx->encCtxTransformCtxFlags != 0) {
        testLog("Error: a new context should have encCtxTransformCtxFlags 0\n");
        xmlSecKeyInfoCtxDestroy(ctxCopy);
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }

    ctx->encCtxTransformCtxFlags = XMLSEC_TRANSFORMCTX_FLAGS_OPTIMIZE_FOR_MEMORY;
    if(xmlSecKeyInfoCtxCopyUserPref(ctxCopy, ctx) < 0 ||
       (ctxCopy->encCtxTransformCtxFlags != XMLSEC_TRANSFORMCTX_FLAGS_OPTIMIZE_FOR_MEMORY)) {
        testLog("Error: CopyUserPref did not copy encCtxTransformCtxFlags\n");
        xmlSecKeyInfoCtxDestroy(ctxCopy);
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }

    if(xmlSecKeyInfoCtxCreateEncCtx(ctxCopy) < 0 || (ctxCopy->encCtx == NULL)) {
        testLog("Error: CreateEncCtx did not apply encCtxTransformCtxFlags\n");
        xmlSecKeyInfoCtxDestroy(ctxCopy);
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }
    transformCtx = xmlSecEncCtxGetTransformCtx(ctxCopy->encCtx);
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
    ctxCopy->encCtxTransformCtxFlags = 0;
    if(xmlSecKeyInfoCtxCreateEncCtx(ctxCopy) < 0) {
        testLog("Error: CreateEncCtx overwrote encCtx transform flags on re-creation\n");
        xmlSecKeyInfoCtxDestroy(ctxCopy);
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }
    transformCtx = xmlSecEncCtxGetTransformCtx(ctxCopy->encCtx);
    transformCtxFlags = xmlSecTransformCtxGetFlags(transformCtx);
    if((transformCtxFlags & XMLSEC_TRANSFORMCTX_FLAGS_OPTIMIZE_FOR_MEMORY) == 0) {
        testLog("Error: CreateEncCtx overwrote encCtx transform flags on re-creation\n");
        xmlSecKeyInfoCtxDestroy(ctxCopy);
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }

    /* a direct change to the encCtx transform context flags is likewise kept on
     * re-creation instead of being replaced by the stored flags */
    transformCtx = xmlSecEncCtxGetTransformCtx(ctxCopy->encCtx);
    (void)xmlSecTransformCtxSetFlags(transformCtx, XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT);
    if(xmlSecKeyInfoCtxCreateEncCtx(ctxCopy) < 0) {
        testLog("Error: CreateEncCtx did not keep the directly changed encCtx transform flags\n");
        xmlSecKeyInfoCtxDestroy(ctxCopy);
        xmlSecKeyInfoCtxDestroy(ctx);
        testFinishedFailure();
        return;
    }
    transformCtx = xmlSecEncCtxGetTransformCtx(ctxCopy->encCtx);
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

    testStart("xmlSecKeyDataGetId/xmlSecKeyDataKlassGetName/GetHref: accessors");

    if(xmlStrcmp(xmlSecKeyDataKlassGetName((xmlSecKeyDataId)&xmlSecTestKeyDataKlass),
            BAD_CAST "test-key-data") != 0 ||
       xmlStrcmp(xmlSecKeyDataKlassGetHref((xmlSecKeyDataId)&xmlSecTestKeyDataKlass),
            BAD_CAST "urn:xmlsec:test:key-data") != 0) {
        testLog("Error: the test klass should report its name and href\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecKeyDataKlassGetName(xmlSecKeyDataIdUnknown) != NULL ||
       xmlSecKeyDataKlassGetHref(xmlSecKeyDataIdUnknown) != NULL) {
        testLog("Error: an unknown klass should report NULL name and href\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecKeyDataKlassGetHref(xmlSecKeyDataNameId) != NULL) {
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
       xmlSecKeySetNotValidBefore(key, (time_t)1000) < 0 ||
       xmlSecKeySetNotValidAfter(key, (time_t)2000) < 0 ||
       xmlSecKeyGetUsage(key) != (xmlSecKeyUsageSign | xmlSecKeyUsageVerify) ||
       xmlSecKeyGetNotValidBefore(key) != (time_t)1000 ||
       xmlSecKeyGetNotValidAfter(key) != (time_t)2000) {
        testLog("Error: the key accessors should round-trip their values\n");
        xmlSecKeyDestroy(key);
        testFinishedFailure();
        return;
    }
    if(xmlSecKeySetUsage(NULL, xmlSecKeyUsageAny) >= 0 ||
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

int
test_keys(void) {
    int success = 1;

    testGroupStart("keys");
#ifndef XMLSEC_NO_XMLENC
    test_xmlSecKeyInfoCtx_encCtxTransformCtxFlags();
#endif /* XMLSEC_NO_XMLENC */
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
    test_xmlSecKeyDataIdsFindEnabled_indexed_lookups();
    test_xmlSecEnabledKeyData_indexed_lookups();

    if(testGroupFinished() != 1) { success = 0; }

    return(success);
}
