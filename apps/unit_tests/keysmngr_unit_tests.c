/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library simple keys store and keys manager unit tests.
 */
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* must be included before any other xmlsec header */
#include "unit_tests.h"
#include <xmlsec/keys.h>
#include <xmlsec/keysdata.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/keysmngr.h>

#include <xmlsec/private/keydata.h>
#include <xmlsec/private/keymngr.h>
#include <xmlsec/private/x509.h>

/******************************************************************************
 *
 * A minimal test-only key data klass: duplicatable, reports
 * #xmlSecKeyDataTypeSymmetric, and carries an integer marker so that tests
 * can tell which adopted key a lookup returned. It needs no crypto backend
 * and no XML/binary serialization, which the simple keys store tests do
 * not exercise.
 *
 *****************************************************************************/
typedef struct _xmlSecTestKeyData {
    xmlSecKeyData   base;
    int             marker;
} xmlSecTestKeyData;

static int
xmlSecTestKeyDataDuplicate(xmlSecKeyDataPtr dst, xmlSecKeyDataPtr src) {
    xmlSecAssert2(dst != NULL, -1);
    xmlSecAssert2(src != NULL, -1);

    ((xmlSecTestKeyData*)dst)->marker = ((xmlSecTestKeyData*)src)->marker;
    return(0);
}

static xmlSecKeyDataType
xmlSecTestKeyDataGetType(xmlSecKeyDataPtr data) {
    xmlSecAssert2(data != NULL, xmlSecKeyDataTypeUnknown);
    return(xmlSecKeyDataTypeSymmetric);
}

static xmlSecKeyDataKlass xmlSecTestKeyDataKlass = {
    sizeof(xmlSecKeyDataKlass),
    sizeof(xmlSecTestKeyData),

    /* data */
    BAD_CAST "test-key-data",               /* const xmlChar* name; */
    xmlSecKeyDataUsageUnknown,              /* xmlSecKeyDataUsage usage; */
    NULL,                                   /* const xmlChar* href; */
    NULL,                                   /* const xmlChar* dataNodeName; */
    NULL,                                   /* const xmlChar* dataNodeNs; */

    /* constructors/destructor */
    NULL,                                   /* xmlSecKeyDataInitMethod initialize; */
    xmlSecTestKeyDataDuplicate,             /* xmlSecKeyDataDuplicateMethod duplicate; */
    NULL,                                   /* xmlSecKeyDataFinalizeMethod finalize; */
    NULL,                                   /* xmlSecKeyDataGenerateMethod generate; */

    /* get info */
    xmlSecTestKeyDataGetType,               /* xmlSecKeyDataGetTypeMethod getType; */
    NULL,                                   /* xmlSecKeyDataGetSizeMethod getSize; */
    NULL,                                   /* DEPRECATED getIdentifier; */

    /* read/write */
    NULL,                                   /* xmlSecKeyDataXmlReadMethod xmlRead; */
    NULL,                                   /* xmlSecKeyDataXmlWriteMethod xmlWrite; */
    NULL,                                   /* xmlSecKeyDataBinReadMethod binRead; */
    NULL,                                   /* xmlSecKeyDataBinWriteMethod binWrite; */

    /* debug */
    NULL,                                   /* xmlSecKeyDataDebugDumpMethod debugDump; */
    NULL,                                   /* xmlSecKeyDataDebugDumpMethod debugXmlDump; */

    /* reserved for the future */
    NULL,                                   /* void* reserved0; */
    NULL,                                   /* void* reserved1; */
};
#define xmlSecTestKeyDataId  (&xmlSecTestKeyDataKlass)

static int
xmlSecTestKeyDataGetMarker(xmlSecKeyPtr key) {
    xmlSecKeyDataPtr data;

    if((key == NULL) || (xmlSecKeyGetValue(key) == NULL)) {
        return(-1);
    }
    data = xmlSecKeyGetValue(key);
    if(xmlSecKeyDataGetId(data) != xmlSecTestKeyDataId) {
        return(-1);
    }
    return(((xmlSecTestKeyData*)data)->marker);
}

/* Creates a key with a test key data value carrying @p marker, optionally
 * named @p name (NULL for an unnamed key). Returns NULL on error. */
static xmlSecKeyPtr
testMakeKey(const char* name, int marker) {
    xmlSecKeyPtr key;
    xmlSecKeyDataPtr data;
    int ret;

    key = xmlSecKeyCreate();
    if(key == NULL) {
        return(NULL);
    }

    data = xmlSecKeyDataCreate(xmlSecTestKeyDataId);
    if(data == NULL) {
        xmlSecKeyDestroy(key);
        return(NULL);
    }
    ((xmlSecTestKeyData*)data)->marker = marker;

    ret = xmlSecKeySetValue(key, data);
    if(ret < 0) {
        xmlSecKeyDataDestroy(data);
        xmlSecKeyDestroy(key);
        return(NULL);
    }

    if(name != NULL) {
        ret = xmlSecKeySetName(key, BAD_CAST name);
        if(ret < 0) {
            xmlSecKeyDestroy(key);
            return(NULL);
        }
    }

    return(key);
}

/* Creates a key info ctx with permissive key requirements (any key type,
 * any key data klass, any usage). Returns the new context or NULL on failure. */
static xmlSecKeyInfoCtxPtr
testInitKeyInfoCtx(xmlSecKeysMngrPtr keysMngr) {
    xmlSecKeyInfoCtxPtr keyInfoCtx;
    xmlSecKeyReqPtr keyReq;

    keyInfoCtx = xmlSecKeyInfoCtxCreate(keysMngr);
    if(keyInfoCtx == NULL) {
        return(NULL);
    }
    keyReq = xmlSecKeyInfoCtxGetKeyReq(keyInfoCtx);
    assert(keyReq);
    (void)xmlSecKeyReqSetKeyId(keyReq, xmlSecKeyDataIdUnknown);
    (void)xmlSecKeyReqSetKeyType(keyReq, xmlSecKeyDataTypeUnknown);
    (void)xmlSecKeyReqSetKeyUsage(keyReq, xmlSecKeyUsageAny);
    (void)xmlSecKeyReqSetKeyBitsSize(keyReq, 0);
    return(keyInfoCtx);
}

static xmlSecKeyStorePtr
testCreateSimpleKeysStore(void) {
    return(xmlSecKeyStoreCreate(xmlSecSimpleKeysStoreId));
}

/* A minimal test-only key data store klass, so the store accessors can be
 * exercised without a crypto backend. */
static xmlSecKeyDataStoreKlass xmlSecTestKeyDataStoreKlass = {
    sizeof(xmlSecKeyDataStoreKlass),
    sizeof(xmlSecKeyDataStore),

    /* data */
    BAD_CAST "test-key-data-store",       /* const xmlChar* name; */

    /* constructors/destructor */
    NULL,                                 /* xmlSecKeyDataStoreInitializeMethod initialize; */
    NULL,                                 /* xmlSecKeyDataStoreFinalizeMethod finalize; */

    /* reserved for the future */
    NULL,                                 /* void* reserved0; */
    NULL,                                 /* void* reserved1; */
};
#define xmlSecTestKeyDataStoreId  (&xmlSecTestKeyDataStoreKlass)

static void
test_Stores_accessors(void) {
    xmlSecKeyStorePtr keyStore;
    xmlSecKeyDataStorePtr dataStore;

    testStart("xmlSecKeyStore/xmlSecKeyDataStore GetId/IdGetName accessors");

    keyStore = testCreateSimpleKeysStore();
    dataStore = xmlSecKeyDataStoreCreate(xmlSecTestKeyDataStoreId);
    if((keyStore == NULL) || (dataStore == NULL)) {
        testLog("Error: failed to create a test store\n");
        if(keyStore != NULL) { xmlSecKeyStoreDestroy(keyStore); }
        if(dataStore != NULL) { xmlSecKeyDataStoreDestroy(dataStore); }
        testFinishedFailure();
        return;
    }

    if((xmlSecKeyStoreGetId(keyStore) != xmlSecSimpleKeysStoreId) ||
       (xmlStrcmp(xmlSecKeyStoreIdGetName(xmlSecKeyStoreGetId(keyStore)), BAD_CAST "simple-keys-store") != 0) ||
       (xmlStrcmp(xmlSecKeyStoreIdGetName(xmlSecSimpleKeysStoreId), BAD_CAST "simple-keys-store") != 0) ||
       (xmlSecKeyDataStoreGetId(dataStore) != xmlSecTestKeyDataStoreId) ||
       (xmlStrcmp(xmlSecKeyDataStoreIdGetName(xmlSecKeyDataStoreGetId(dataStore)), BAD_CAST "test-key-data-store") != 0) ||
       (xmlStrcmp(xmlSecKeyDataStoreIdGetName(xmlSecTestKeyDataStoreId), BAD_CAST "test-key-data-store") != 0)) {
        testLog("Error: a store GetId/IdGetName accessor did not return the store klass\n");
        xmlSecKeyStoreDestroy(keyStore);
        xmlSecKeyDataStoreDestroy(dataStore);
        testFinishedFailure();
        return;
    }

    if((xmlSecKeyStoreGetId(NULL) != xmlSecKeyStoreIdUnknown) ||
       (xmlSecKeyStoreIdGetName(xmlSecKeyStoreIdUnknown) != NULL) ||
       (xmlSecKeyDataStoreGetId(NULL) != xmlSecKeyDataStoreIdUnknown) ||
       (xmlSecKeyDataStoreIdGetName(xmlSecKeyDataStoreIdUnknown) != NULL)) {
        testLog("Error: the store accessors should handle NULL / unknown klasses\n");
        xmlSecKeyStoreDestroy(keyStore);
        xmlSecKeyDataStoreDestroy(dataStore);
        testFinishedFailure();
        return;
    }

    xmlSecKeyStoreDestroy(keyStore);
    xmlSecKeyDataStoreDestroy(dataStore);
    testFinishedSuccess();
}

static xmlSecSize
testStoreSize(xmlSecKeyStorePtr store) {
    xmlSecPtrListPtr keys;

    keys = xmlSecSimpleKeysStoreGetKeys(store);
    assert(keys);
    if(keys == NULL) {
        return((xmlSecSize)-1);
    }
    return(xmlSecPtrListGetSize(keys));
}

/******************************************************************************
 *
 * xmlSecSimpleKeysStoreAdoptKey / xmlSecSimpleKeysStoreGetKeys
 *
 *****************************************************************************/
static void
test_SimpleKeysStoreAdoptKey_namedKey(void) {
    xmlSecKeyStorePtr store;
    xmlSecKeyPtr key;
    xmlSecPtrListPtr keys;

    testStart("SimpleKeysStoreAdoptKey: a named key is adopted and listed");

    store = testCreateSimpleKeysStore();
    if(store == NULL) {
        testLog("Error: xmlSecKeyStoreCreate returned NULL\n");
        testFinishedFailure();
        return;
    }

    key = testMakeKey("alpha", 1);
    if(key == NULL) {
        testLog("Error: failed to create a named key\n");
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    if(xmlSecSimpleKeysStoreAdoptKey(store, key) != 0) {
        testLog("Error: adopting a named key failed\n");
        xmlSecKeyDestroy(key);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    keys = xmlSecSimpleKeysStoreGetKeys(store);
    assert(keys);
    if((keys == NULL) || (xmlSecPtrListGetSize(keys) != 1) ||
       (xmlSecPtrListGetItem(keys, 0) != (xmlSecPtr)key)) {
        testLog("Error: the adopted key is not the only item in the store\n");
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    /* the store owns the key now */
    xmlSecKeyStoreDestroy(store);
    testFinishedSuccess();
}

static void
test_SimpleKeysStoreAdoptKey_duplicateNameRejected(void) {
    xmlSecKeyStorePtr store;
    xmlSecKeyPtr key;
    xmlSecKeyPtr duplicate;
    xmlSecKeyPtr found;
    xmlSecKeyInfoCtxPtr keyInfoCtx;

    testStart("SimpleKeysStoreAdoptKey: a duplicate key name is rejected");

    store = testCreateSimpleKeysStore();
    if(store == NULL) {
        testLog("Error: xmlSecKeyStoreCreate returned NULL\n");
        testFinishedFailure();
        return;
    }

    key = testMakeKey("alpha", 1);
    if(key == NULL) {
        testLog("Error: failed to create a named key\n");
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    if(xmlSecSimpleKeysStoreAdoptKey(store, key) != 0) {
        testLog("Error: adopting the first key failed\n");
        xmlSecKeyDestroy(key);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    duplicate = testMakeKey("alpha", 2);
    if(duplicate == NULL) {
        testLog("Error: failed to create a duplicate-named key\n");
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    if(xmlSecSimpleKeysStoreAdoptKey(store, duplicate) == 0) {
        testLog("Error: a second key with the same name was adopted\n");
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    /* ownership was not transferred, so the caller still owns the duplicate */
    xmlSecKeyDestroy(duplicate);

    if(testStoreSize(store) != 1) {
        testLog("Error: the rejected duplicate changed the store size\n");
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    /* the original entry must still be the indexed one */
    keyInfoCtx = testInitKeyInfoCtx(NULL);
    if(keyInfoCtx == NULL) {
        testLog("Error: failed to initialize the key info ctx\n");
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    found = xmlSecKeyStoreFindKey(store, BAD_CAST "alpha", keyInfoCtx);
    if((found == NULL) || (xmlSecTestKeyDataGetMarker(found) != 1)) {
        testLog("Error: lookup by name did not return the first adopted key\n");
        if(found != NULL) {
            xmlSecKeyDestroy(found);
        }
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    xmlSecKeyDestroy(found);
    xmlSecKeyInfoCtxDestroy(keyInfoCtx);

    /* a different name is still accepted afterwards */
    key = testMakeKey("beta", 3);
    if(key == NULL) {
        testLog("Error: failed to create another named key\n");
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    if(xmlSecSimpleKeysStoreAdoptKey(store, key) != 0) {
        testLog("Error: adopting a different name after a duplicate failed\n");
        xmlSecKeyDestroy(key);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    if(testStoreSize(store) != 2) {
        testLog("Error: expected 2 keys in the store\n");
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    xmlSecKeyStoreDestroy(store);
    testFinishedSuccess();
}

static void
test_SimpleKeysStoreAdoptKey_unnamedKeysMayRepeat(void) {
    xmlSecKeyStorePtr store;
    xmlSecKeyPtr key;

    testStart("SimpleKeysStoreAdoptKey: unnamed keys are not indexed and may repeat");

    store = testCreateSimpleKeysStore();
    if(store == NULL) {
        testLog("Error: xmlSecKeyStoreCreate returned NULL\n");
        testFinishedFailure();
        return;
    }

    key = testMakeKey(NULL, 1);
    if((key == NULL) || (xmlSecSimpleKeysStoreAdoptKey(store, key) != 0)) {
        testLog("Error: adopting the first unnamed key failed\n");
        if(key != NULL) {
            xmlSecKeyDestroy(key);
        }
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    key = testMakeKey(NULL, 2);
    if((key == NULL) || (xmlSecSimpleKeysStoreAdoptKey(store, key) != 0)) {
        testLog("Error: adopting a second unnamed key failed\n");
        if(key != NULL) {
            xmlSecKeyDestroy(key);
        }
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    if(testStoreSize(store) != 2) {
        testLog("Error: expected 2 unnamed keys in the store\n");
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    xmlSecKeyStoreDestroy(store);
    testFinishedSuccess();
}

static void
test_SimpleKeysStoreAdoptKey_rejectsInvalidKey(void) {
    xmlSecKeyStorePtr store;
    xmlSecKeyPtr key;

    testStart("SimpleKeysStoreAdoptKey: NULL and value-less keys are rejected");

    store = testCreateSimpleKeysStore();
    if(store == NULL) {
        testLog("Error: xmlSecKeyStoreCreate returned NULL\n");
        testFinishedFailure();
        return;
    }

    if(xmlSecSimpleKeysStoreAdoptKey(store, NULL) == 0) {
        testLog("Error: adopting a NULL key succeeded\n");
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    key = xmlSecKeyCreate();
    if(key == NULL) {
        testLog("Error: xmlSecKeyCreate returned NULL\n");
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    if(xmlSecSimpleKeysStoreAdoptKey(store, key) == 0) {
        testLog("Error: adopting a key without a value succeeded\n");
        xmlSecKeyDestroy(key);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    xmlSecKeyDestroy(key);

    if(testStoreSize(store) != 0) {
        testLog("Error: rejected keys changed the store size\n");
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    xmlSecKeyStoreDestroy(store);
    testFinishedSuccess();
}

static void
test_SimpleKeysStoreGetKeys_preservesAdoptionOrder(void) {
    xmlSecKeyStorePtr store;
    xmlSecKeyPtr first;
    xmlSecKeyPtr second;
    xmlSecPtrListPtr keys;

    testStart("SimpleKeysStoreGetKeys: keys are listed in adoption order");

    store = testCreateSimpleKeysStore();
    if(store == NULL) {
        testLog("Error: xmlSecKeyStoreCreate returned NULL\n");
        testFinishedFailure();
        return;
    }

    first = testMakeKey("first", 1);
    second = testMakeKey("second", 2);
    if((first == NULL) || (second == NULL)) {
        testLog("Error: failed to create keys\n");
        if(first != NULL) {
            xmlSecKeyDestroy(first);
        }
        if(second != NULL) {
            xmlSecKeyDestroy(second);
        }
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    if(xmlSecSimpleKeysStoreAdoptKey(store, first) != 0) {
        testLog("Error: adopting the first key failed\n");
        xmlSecKeyDestroy(first);
        xmlSecKeyDestroy(second);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    if(xmlSecSimpleKeysStoreAdoptKey(store, second) != 0) {
        testLog("Error: adopting the second key failed\n");
        xmlSecKeyDestroy(second);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    keys = xmlSecSimpleKeysStoreGetKeys(store);
    assert(keys);
    if((keys == NULL) || (xmlSecPtrListGetSize(keys) != 2) ||
       (xmlSecPtrListGetItem(keys, 0) != (xmlSecPtr)first) ||
       (xmlSecPtrListGetItem(keys, 1) != (xmlSecPtr)second)) {
        testLog("Error: GetKeys did not return the adopted keys in adoption order\n");
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    xmlSecKeyStoreDestroy(store);
    testFinishedSuccess();
}

/******************************************************************************
 *
 * xmlSecSimpleKeysStoreFindKey (via xmlSecKeyStoreFindKey)
 *
 *****************************************************************************/
static void
test_SimpleKeysStoreFindKey_emptyStore(void) {
    xmlSecKeyStorePtr store;
    xmlSecKeyInfoCtxPtr keyInfoCtx;

    testStart("SimpleKeysStoreFindKey: an empty store yields no key");

    store = testCreateSimpleKeysStore();
    if(store == NULL) {
        testLog("Error: xmlSecKeyStoreCreate returned NULL\n");
        testFinishedFailure();
        return;
    }
    keyInfoCtx = testInitKeyInfoCtx(NULL);
    if(keyInfoCtx == NULL) {
        testLog("Error: failed to initialize the key info ctx\n");
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    if(xmlSecKeyStoreFindKey(store, BAD_CAST "alpha", keyInfoCtx) != NULL) {
        testLog("Error: a named lookup in an empty store found a key\n");
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    if(xmlSecKeyStoreFindKey(store, NULL, keyInfoCtx) != NULL) {
        testLog("Error: a NULL-name lookup in an empty store found a key\n");
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    xmlSecKeyInfoCtxDestroy(keyInfoCtx);
    xmlSecKeyStoreDestroy(store);
    testFinishedSuccess();
}

static void
test_SimpleKeysStoreFindKey_byName(void) {
    xmlSecKeyStorePtr store;
    xmlSecKeyPtr key;
    xmlSecKeyPtr found;
    xmlSecKeyInfoCtxPtr keyInfoCtx;

    testStart("SimpleKeysStoreFindKey: named lookup returns a duplicate of the right key");

    store = testCreateSimpleKeysStore();
    if(store == NULL) {
        testLog("Error: xmlSecKeyStoreCreate returned NULL\n");
        testFinishedFailure();
        return;
    }

    /* adopt in reverse alphabetical order so the lookup cannot rely on
     * returning the first stored key */
    key = testMakeKey("beta", 7);
    if((key == NULL) || (xmlSecSimpleKeysStoreAdoptKey(store, key) != 0)) {
        testLog("Error: adopting beta failed\n");
        if(key != NULL) {
            xmlSecKeyDestroy(key);
        }
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    key = testMakeKey("alpha", 3);
    if((key == NULL) || (xmlSecSimpleKeysStoreAdoptKey(store, key) != 0)) {
        testLog("Error: adopting alpha failed\n");
        if(key != NULL) {
            xmlSecKeyDestroy(key);
        }
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    keyInfoCtx = testInitKeyInfoCtx(NULL);
    if(keyInfoCtx == NULL) {
        testLog("Error: failed to initialize the key info ctx\n");
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    found = xmlSecKeyStoreFindKey(store, BAD_CAST "alpha", keyInfoCtx);
    if((found == NULL) || (xmlSecTestKeyDataGetMarker(found) != 3) ||
       (xmlSecKeyGetName(found) == NULL) ||
       (xmlStrcmp(xmlSecKeyGetName(found), BAD_CAST "alpha") != 0)) {
        testLog("Error: lookup by name 'alpha' did not return the alpha key\n");
        if(found != NULL) {
            xmlSecKeyDestroy(found);
        }
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    /* the caller owns a duplicate, not the stored key itself */
    assert(xmlSecSimpleKeysStoreGetKeys(store) != NULL);
    if(xmlSecPtrListGetItem(xmlSecSimpleKeysStoreGetKeys(store), 1) == (xmlSecPtr)found) {
        testLog("Error: lookup by name returned the stored key instead of a duplicate\n");
        xmlSecKeyDestroy(found);
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    xmlSecKeyDestroy(found);

    found = xmlSecKeyStoreFindKey(store, BAD_CAST "beta", keyInfoCtx);
    if((found == NULL) || (xmlSecTestKeyDataGetMarker(found) != 7)) {
        testLog("Error: lookup by name 'beta' did not return the beta key\n");
        if(found != NULL) {
            xmlSecKeyDestroy(found);
        }
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    xmlSecKeyDestroy(found);

    if(xmlSecKeyStoreFindKey(store, BAD_CAST "missing", keyInfoCtx) != NULL) {
        testLog("Error: lookup of a missing name found a key\n");
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    xmlSecKeyInfoCtxDestroy(keyInfoCtx);
    xmlSecKeyStoreDestroy(store);
    testFinishedSuccess();
}

static void
test_SimpleKeysStoreFindKey_byName_isCaseSensitive(void) {
    xmlSecKeyStorePtr store;
    xmlSecKeyPtr key;
    xmlSecKeyPtr found;
    xmlSecKeyInfoCtxPtr keyInfoCtx;

    testStart("SimpleKeysStoreFindKey: name lookup is case-sensitive");

    store = testCreateSimpleKeysStore();
    if(store == NULL) {
        testLog("Error: xmlSecKeyStoreCreate returned NULL\n");
        testFinishedFailure();
        return;
    }

    key = testMakeKey("Key", 1);
    if((key == NULL) || (xmlSecSimpleKeysStoreAdoptKey(store, key) != 0)) {
        testLog("Error: adopting a named key failed\n");
        if(key != NULL) {
            xmlSecKeyDestroy(key);
        }
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    keyInfoCtx = testInitKeyInfoCtx(NULL);
    if(keyInfoCtx == NULL) {
        testLog("Error: failed to initialize the key info ctx\n");
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    if(xmlSecKeyStoreFindKey(store, BAD_CAST "key", keyInfoCtx) != NULL) {
        testLog("Error: lookup with a different case found the key\n");
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    found = xmlSecKeyStoreFindKey(store, BAD_CAST "Key", keyInfoCtx);
    if((found == NULL) || (xmlSecTestKeyDataGetMarker(found) != 1)) {
        testLog("Error: lookup with the exact name did not find the key\n");
        if(found != NULL) {
            xmlSecKeyDestroy(found);
        }
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    xmlSecKeyDestroy(found);

    xmlSecKeyInfoCtxDestroy(keyInfoCtx);
    xmlSecKeyStoreDestroy(store);
    testFinishedSuccess();
}

static void
test_SimpleKeysStoreFindKey_byName_respectsKeyRequirements(void) {
    xmlSecKeyStorePtr store;
    xmlSecKeyPtr key;
    xmlSecKeyPtr found;
    xmlSecKeyInfoCtxPtr keyInfoCtx;
    xmlSecKeyReqPtr keyReq;

    testStart("SimpleKeysStoreFindKey: a named hit is still filtered by key requirements");

    store = testCreateSimpleKeysStore();
    if(store == NULL) {
        testLog("Error: xmlSecKeyStoreCreate returned NULL\n");
        testFinishedFailure();
        return;
    }

    key = testMakeKey("sym", 5);
    if((key == NULL) || (xmlSecSimpleKeysStoreAdoptKey(store, key) != 0)) {
        testLog("Error: adopting a named key failed\n");
        if(key != NULL) {
            xmlSecKeyDestroy(key);
        }
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    keyInfoCtx = testInitKeyInfoCtx(NULL);
    if(keyInfoCtx == NULL) {
        testLog("Error: failed to initialize the key info ctx\n");
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    keyReq = xmlSecKeyInfoCtxGetKeyReq(keyInfoCtx);
    assert(keyReq);

    /* the test key data is symmetric, so a public-key request must miss */
    (void)xmlSecKeyReqSetKeyType(keyReq, xmlSecKeyDataTypePublic);
    if(xmlSecKeyStoreFindKey(store, BAD_CAST "sym", keyInfoCtx) != NULL) {
        testLog("Error: a public-key request matched a symmetric key\n");
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    /* a request for a different key data klass must miss as well */
    (void)xmlSecKeyReqSetKeyType(keyReq, xmlSecKeyDataTypeUnknown);
    (void)xmlSecKeyReqSetKeyId(keyReq, xmlSecKeyDataNameId);
    if(xmlSecKeyStoreFindKey(store, BAD_CAST "sym", keyInfoCtx) != NULL) {
        testLog("Error: a KeyName request matched a test key\n");
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    (void)xmlSecKeyReqSetKeyId(keyReq, xmlSecTestKeyDataId);
    found = xmlSecKeyStoreFindKey(store, BAD_CAST "sym", keyInfoCtx);
    if((found == NULL) || (xmlSecTestKeyDataGetMarker(found) != 5)) {
        testLog("Error: a matching request did not find the key\n");
        if(found != NULL) {
            xmlSecKeyDestroy(found);
        }
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    xmlSecKeyDestroy(found);

    xmlSecKeyInfoCtxDestroy(keyInfoCtx);
    xmlSecKeyStoreDestroy(store);
    testFinishedSuccess();
}

static void
test_SimpleKeysStoreFindKey_nullName_returnsFirstMatch(void) {
    xmlSecKeyStorePtr store;
    xmlSecKeyPtr key;
    xmlSecKeyPtr found;
    xmlSecKeyInfoCtxPtr keyInfoCtx;

    testStart("SimpleKeysStoreFindKey: a NULL name returns the first matching key");

    store = testCreateSimpleKeysStore();
    if(store == NULL) {
        testLog("Error: xmlSecKeyStoreCreate returned NULL\n");
        testFinishedFailure();
        return;
    }

    key = testMakeKey(NULL, 11);
    if((key == NULL) || (xmlSecSimpleKeysStoreAdoptKey(store, key) != 0)) {
        testLog("Error: adopting an unnamed key failed\n");
        if(key != NULL) {
            xmlSecKeyDestroy(key);
        }
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    key = testMakeKey("named", 22);
    if((key == NULL) || (xmlSecSimpleKeysStoreAdoptKey(store, key) != 0)) {
        testLog("Error: adopting a named key failed\n");
        if(key != NULL) {
            xmlSecKeyDestroy(key);
        }
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    keyInfoCtx = testInitKeyInfoCtx(NULL);
    if(keyInfoCtx == NULL) {
        testLog("Error: failed to initialize the key info ctx\n");
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    found = xmlSecKeyStoreFindKey(store, NULL, keyInfoCtx);
    if((found == NULL) || (xmlSecTestKeyDataGetMarker(found) != 11) ||
       (xmlSecKeyGetName(found) != NULL)) {
        testLog("Error: a NULL-name lookup did not return the first adopted key\n");
        if(found != NULL) {
            xmlSecKeyDestroy(found);
        }
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    xmlSecKeyDestroy(found);

    xmlSecKeyInfoCtxDestroy(keyInfoCtx);
    xmlSecKeyStoreDestroy(store);
    testFinishedSuccess();
}

static void
test_SimpleKeysStoreFindKey_manyKeys(void) {
    xmlSecKeyStorePtr store;
    xmlSecKeyPtr found;
    xmlSecKeyInfoCtxPtr keyInfoCtx;
    char name[32];
    int ii;
    int ret;

    testStart("SimpleKeysStoreFindKey: many keys stay findable after hash growth");

    store = testCreateSimpleKeysStore();
    if(store == NULL) {
        testLog("Error: xmlSecKeyStoreCreate returned NULL\n");
        testFinishedFailure();
        return;
    }

    for(ii = 0; ii < 100; ++ii) {
        xmlSecKeyPtr key;

        ret = snprintf(name, sizeof(name), "key-%03d", ii);
        if((ret < 0) || ((size_t)ret >= sizeof(name))) {
            testLog("Error: failed to build a key name\n");
            xmlSecKeyStoreDestroy(store);
            testFinishedFailure();
            return;
        }
        key = testMakeKey(name, ii);
        if((key == NULL) || (xmlSecSimpleKeysStoreAdoptKey(store, key) != 0)) {
            testLog("Error: adopting key %s failed\n", name);
            if(key != NULL) {
                xmlSecKeyDestroy(key);
            }
            xmlSecKeyStoreDestroy(store);
            testFinishedFailure();
            return;
        }
    }
    if(testStoreSize(store) != 100) {
        testLog("Error: expected 100 keys in the store\n");
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    keyInfoCtx = testInitKeyInfoCtx(NULL);
    if(keyInfoCtx == NULL) {
        testLog("Error: failed to initialize the key info ctx\n");
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    /* first, middle, and last entries */
    if(snprintf(name, sizeof(name), "key-%03d", 0) < 0) {
        testLog("Error: failed to build a key name\n");
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    found = xmlSecKeyStoreFindKey(store, BAD_CAST name, keyInfoCtx);
    if((found == NULL) || (xmlSecTestKeyDataGetMarker(found) != 0)) {
        testLog("Error: lookup of the first key failed\n");
        if(found != NULL) {
            xmlSecKeyDestroy(found);
        }
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    xmlSecKeyDestroy(found);

    if(snprintf(name, sizeof(name), "key-%03d", 50) < 0) {
        testLog("Error: failed to build a key name\n");
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    found = xmlSecKeyStoreFindKey(store, BAD_CAST name, keyInfoCtx);
    if((found == NULL) || (xmlSecTestKeyDataGetMarker(found) != 50)) {
        testLog("Error: lookup of the middle key failed\n");
        if(found != NULL) {
            xmlSecKeyDestroy(found);
        }
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    xmlSecKeyDestroy(found);

    if(snprintf(name, sizeof(name), "key-%03d", 99) < 0) {
        testLog("Error: failed to build a key name\n");
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    found = xmlSecKeyStoreFindKey(store, BAD_CAST name, keyInfoCtx);
    if((found == NULL) || (xmlSecTestKeyDataGetMarker(found) != 99)) {
        testLog("Error: lookup of the last key failed\n");
        if(found != NULL) {
            xmlSecKeyDestroy(found);
        }
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    xmlSecKeyDestroy(found);

    xmlSecKeyInfoCtxDestroy(keyInfoCtx);
    xmlSecKeyStoreDestroy(store);
    testFinishedSuccess();
}

static void
test_SimpleKeysStoreFindKeyFromX509Data_notSupported(void) {
    xmlSecKeyStorePtr store;
    xmlSecKeyX509DataValuePtr x509Data;
    xmlSecKeyInfoCtxPtr keyInfoCtx;

    testStart("SimpleKeysStoreFindKeyFromX509Data: the simple store has no X.509 lookup");

    store = testCreateSimpleKeysStore();
    if(store == NULL) {
        testLog("Error: xmlSecKeyStoreCreate returned NULL\n");
        testFinishedFailure();
        return;
    }

    /* only the non-NULL check matters: the store has no X.509 lookup, so
     * the dispatcher reports "not supported" before touching the value */
    x509Data = (xmlSecKeyX509DataValuePtr)xmlMalloc(sizeof(xmlSecKeyX509DataValue));
    if(x509Data == NULL) {
        testLog("Error: failed to allocate a placeholder X.509 value\n");
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }
    memset(x509Data, 0, sizeof(xmlSecKeyX509DataValue));
    keyInfoCtx = testInitKeyInfoCtx(NULL);
    if(keyInfoCtx == NULL) {
        testLog("Error: failed to initialize the key info ctx\n");
        xmlFree(x509Data);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    if(xmlSecKeyStoreFindKeyFromX509Data(store, x509Data, keyInfoCtx) != NULL) {
        testLog("Error: the simple store returned a key for X.509 data\n");
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlFree(x509Data);
        xmlSecKeyStoreDestroy(store);
        testFinishedFailure();
        return;
    }

    xmlSecKeyInfoCtxDestroy(keyInfoCtx);
    xmlFree(x509Data);
    xmlSecKeyStoreDestroy(store);
    testFinishedSuccess();
}

/******************************************************************************
 *
 * xmlSecKeysMngr with a simple keys store
 *
 *****************************************************************************/
static void
test_KeysMngr_simpleStore_findKey(void) {
    xmlSecKeysMngrPtr mngr;
    xmlSecKeyStorePtr store;
    xmlSecKeyPtr key;
    xmlSecKeyPtr found;
    xmlSecKeyInfoCtxPtr keyInfoCtx;

    testStart("KeysMngr: a simple store adopted in the manager finds keys by name");

    mngr = xmlSecKeysMngrCreate();
    if(mngr == NULL) {
        testLog("Error: xmlSecKeysMngrCreate returned NULL\n");
        testFinishedFailure();
        return;
    }

    keyInfoCtx = testInitKeyInfoCtx(mngr);
    if(keyInfoCtx == NULL) {
        testLog("Error: failed to initialize the key info ctx\n");
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }

    /* no store adopted yet: not an error, just no key */
    if(xmlSecKeysMngrFindKey(mngr, BAD_CAST "alpha", keyInfoCtx) != NULL) {
        testLog("Error: lookup without a store found a key\n");
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
    if(xmlSecKeysMngrGetKeysStore(mngr) != NULL) {
        testLog("Error: a manager without a store reported one\n");
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }

    store = testCreateSimpleKeysStore();
    if(store == NULL) {
        testLog("Error: xmlSecKeyStoreCreate returned NULL\n");
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
    if(xmlSecKeysMngrAdoptKeysStore(mngr, store) != 0) {
        testLog("Error: adopting the store in the manager failed\n");
        xmlSecKeyStoreDestroy(store);
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
    if(xmlSecKeysMngrGetKeysStore(mngr) != store) {
        testLog("Error: the manager does not return the adopted store\n");
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }

    key = testMakeKey("alpha", 42);
    if((key == NULL) || (xmlSecSimpleKeysStoreAdoptKey(store, key) != 0)) {
        testLog("Error: adopting a key into the manager store failed\n");
        if(key != NULL) {
            xmlSecKeyDestroy(key);
        }
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }

    found = xmlSecKeysMngrFindKey(mngr, BAD_CAST "alpha", keyInfoCtx);
    if((found == NULL) || (xmlSecTestKeyDataGetMarker(found) != 42)) {
        testLog("Error: the manager did not find the adopted key by name\n");
        if(found != NULL) {
            xmlSecKeyDestroy(found);
        }
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
    xmlSecKeyDestroy(found);

    xmlSecKeyInfoCtxDestroy(keyInfoCtx);
    /* the manager owns the store now */
    xmlSecKeysMngrDestroy(mngr);
    testFinishedSuccess();
}

static void
test_KeysMngr_simpleStore_replacesPreviousStore(void) {
    xmlSecKeysMngrPtr mngr;
    xmlSecKeyStorePtr firstStore;
    xmlSecKeyStorePtr secondStore;
    xmlSecKeyPtr key;

    testStart("KeysMngr: adopting a second store destroys the first one");

    mngr = xmlSecKeysMngrCreate();
    if(mngr == NULL) {
        testLog("Error: xmlSecKeysMngrCreate returned NULL\n");
        testFinishedFailure();
        return;
    }

    firstStore = testCreateSimpleKeysStore();
    secondStore = testCreateSimpleKeysStore();
    if((firstStore == NULL) || (secondStore == NULL)) {
        testLog("Error: failed to create stores\n");
        if(firstStore != NULL) {
            xmlSecKeyStoreDestroy(firstStore);
        }
        if(secondStore != NULL) {
            xmlSecKeyStoreDestroy(secondStore);
        }
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }

    key = testMakeKey("alpha", 1);
    if((key == NULL) || (xmlSecSimpleKeysStoreAdoptKey(firstStore, key) != 0)) {
        testLog("Error: adopting a key into the first store failed\n");
        if(key != NULL) {
            xmlSecKeyDestroy(key);
        }
        xmlSecKeyStoreDestroy(firstStore);
        xmlSecKeyStoreDestroy(secondStore);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }

    if(xmlSecKeysMngrAdoptKeysStore(mngr, firstStore) != 0) {
        testLog("Error: adopting the first store failed\n");
        xmlSecKeyStoreDestroy(firstStore);
        xmlSecKeyStoreDestroy(secondStore);
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
    if(xmlSecKeysMngrAdoptKeysStore(mngr, secondStore) != 0) {
        testLog("Error: adopting the second store failed\n");
        /* the manager now owns whichever store was adopted last */
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
    if(xmlSecKeysMngrGetKeysStore(mngr) != secondStore) {
        testLog("Error: the manager does not return the second store\n");
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }
    if(testStoreSize(secondStore) != 0) {
        testLog("Error: the second store unexpectedly contains keys\n");
        xmlSecKeysMngrDestroy(mngr);
        testFinishedFailure();
        return;
    }

    /* the first store (and its key) was destroyed by the replacement */
    xmlSecKeysMngrDestroy(mngr);
    testFinishedSuccess();
}

/******************************************************************************
 * exported entry points
 *****************************************************************************/
int
test_keysmngr(void) {
    int success = 1;

    testGroupStart("simple keys store");

    test_Stores_accessors();
    test_SimpleKeysStoreAdoptKey_namedKey();
    test_SimpleKeysStoreAdoptKey_duplicateNameRejected();
    test_SimpleKeysStoreAdoptKey_unnamedKeysMayRepeat();
    test_SimpleKeysStoreAdoptKey_rejectsInvalidKey();
    test_SimpleKeysStoreGetKeys_preservesAdoptionOrder();
    test_SimpleKeysStoreFindKey_emptyStore();
    test_SimpleKeysStoreFindKey_byName();
    test_SimpleKeysStoreFindKey_byName_isCaseSensitive();
    test_SimpleKeysStoreFindKey_byName_respectsKeyRequirements();
    test_SimpleKeysStoreFindKey_nullName_returnsFirstMatch();
    test_SimpleKeysStoreFindKey_manyKeys();
    test_SimpleKeysStoreFindKeyFromX509Data_notSupported();
    test_KeysMngr_simpleStore_findKey();
    test_KeysMngr_simpleStore_replacesPreviousStore();

    if(testGroupFinished() != 1) { success = 0; }

    return(success);
}
