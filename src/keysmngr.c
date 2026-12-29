/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_keysmngr
 * @brief Keys manager object functions.
 */
#include "globals.h"

#include <stdlib.h>
#include <string.h>

#include <libxml/chvalid.h>
#include <libxml/tree.h>
#include <libxml/parser.h>
#include <libxml/hash.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/keys.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/errors.h>
#include <xmlsec/parser.h>
#include <xmlsec/private/list.h>
#include <xmlsec/private/keys.h>
#include <xmlsec/private/keymngr.h>
#include <xmlsec/private/keyinfo.h>
#include <xmlsec/private.h>
#include <xmlsec/private/keydata.h>

#include "cast_helpers.h"

#ifndef XMLSEC_SIMPLE_KEYS_STORE_DEFAULT_HASH_SIZE
#define XMLSEC_SIMPLE_KEYS_STORE_DEFAULT_HASH_SIZE 32
#endif /* XMLSEC_SIMPLE_KEYS_STORE_DEFAULT_HASH_SIZE */

/******************************************************************************
 *
 * Keys Manager
 *
 *****************************************************************************/
/**
 * @brief Creates a new keys manager.
 * @details Creates new keys manager. Caller is responsible for freeing it with
 * #xmlSecKeysMngrDestroy function.
 *
 * @return the pointer to newly allocated keys manager or NULL if
 * an error occurs.
 */
xmlSecKeysMngrPtr
xmlSecKeysMngrCreate(void) {
    xmlSecKeysMngrPtr mngr;
    int ret;

    /* Allocate a new xmlSecKeysMngr and fill the fields. */
    mngr = (xmlSecKeysMngrPtr)xmlMalloc(sizeof(xmlSecKeysMngr));
    if(mngr == NULL) {
        xmlSecMallocError(sizeof(xmlSecKeysMngr), NULL);
        return(NULL);
    }
    memset(mngr, 0, sizeof(xmlSecKeysMngr));

    ret = xmlSecPtrListInitialize(&(mngr->storesList), xmlSecKeyDataStorePtrListId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListInitialize(xmlSecKeyDataStorePtrListId)", NULL);
        xmlFree(mngr);
        return(NULL);
    }

    return(mngr);
}

/**
 * @brief Destroys a keys manager.
 * @details Destroys keys manager created with #xmlSecKeysMngrCreate function.
 * @param mngr the pointer to keys manager.
 */
void
xmlSecKeysMngrDestroy(xmlSecKeysMngrPtr mngr) {
    xmlSecAssert(mngr != NULL);

    /* destroy keys store */
    if(mngr->keysStore != NULL) {
        xmlSecKeyStoreDestroy(mngr->keysStore);
    }

    /* destroy other data stores */
    xmlSecPtrListFinalize(&(mngr->storesList));

    memset(mngr, 0, sizeof(xmlSecKeysMngr));
    xmlFree(mngr);
}

/**
 * @brief Looks up a key in the keys manager keys store.
 * @details Looks up key in the keys manager keys store. The caller is responsible
 * for destroying the returned key using #xmlSecKeyDestroy method.
 * @param mngr the pointer to keys manager.
 * @param name the desired key name.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; node processing context.
 *
 * @return the pointer to a key or NULL if key is not found or an error occurs.
 */
xmlSecKeyPtr
xmlSecKeysMngrFindKey(xmlSecKeysMngrPtr mngr, const xmlChar* name, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecKeyStorePtr store;

    xmlSecAssert2(mngr != NULL, NULL);
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    store = xmlSecKeysMngrGetKeysStore(mngr);
    if(store == NULL) {
        /* there is no keys store, so the key cannot be found; this is not treated as an error */
        return(NULL);
    }

    return(xmlSecKeyStoreFindKey(store, name, keyInfoCtx));
}

/**
 * @brief Looks up a key by X.509 data in the keys manager keys store.
 * @details Looks up key in the keys manager keys store. The caller is responsible
 * for destroying the returned key using #xmlSecKeyDestroy method.
 * @param mngr the pointer to keys manager.
 * @param x509Data the X509 data to use for searching the keys.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; node processing context.
 *
 * @return the pointer to a key or NULL if key is not found or an error occurs.
 */
xmlSecKeyPtr
xmlSecKeysMngrFindKeyFromX509Data(xmlSecKeysMngrPtr mngr, xmlSecKeyX509DataValuePtr x509Data, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecKeyStorePtr store;

    xmlSecAssert2(mngr != NULL, NULL);
    xmlSecAssert2(x509Data != NULL, NULL);
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    store = xmlSecKeysMngrGetKeysStore(mngr);
    if(store == NULL) {
        /* there is no keys store, so the key cannot be found; this is not treated as an error */
        return(NULL);
    }

    return(xmlSecKeyStoreFindKeyFromX509Data(store, x509Data, keyInfoCtx));
}


/**
 * @brief Adopts keys store in the keys manager @p mngr.
 * @details Adopts keys store @p store in the keys manager @p mngr. If the keys
 * manager already has a keys store, the previously adopted store is destroyed.
 * @param mngr the pointer to keys manager.
 * @param store the pointer to keys store.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeysMngrAdoptKeysStore(xmlSecKeysMngrPtr mngr, xmlSecKeyStorePtr store) {
    xmlSecAssert2(mngr != NULL, -1);
    xmlSecAssert2(xmlSecKeyStoreIsValid(store), -1);

    if(mngr->keysStore == store) {
        /* already adopted, nothing to do */
        return(0);
    }
    if(mngr->keysStore != NULL) {
        xmlSecKeyStoreDestroy(mngr->keysStore);
    }
    mngr->keysStore = store;

    return(0);
}

/**
 * @brief Gets the keys store.
 * @details The returned store is owned by @p mngr; do not destroy it.
 * @param mngr the pointer to keys manager.
 *
 * @return the keys store in the keys manager @p mngr or NULL if
 * there is no store or an error occurs.
 */
xmlSecKeyStorePtr
xmlSecKeysMngrGetKeysStore(xmlSecKeysMngrPtr mngr) {
    xmlSecAssert2(mngr != NULL, NULL);

    return(mngr->keysStore);
}

/**
 * @brief Adopts data store in the keys manager.
 * @details Adopts data store @p store in the keys manager. If a data store of
 * the same klass is already adopted, the new store replaces it: the replacement
 * is done with #xmlSecPtrListSet() which destroys the previously stored item
 * (if any).
 * @param mngr the pointer to keys manager.
 * @param store the pointer to data store.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeysMngrDataStoresAdopt(xmlSecKeysMngrPtr mngr, xmlSecKeyDataStorePtr store) {
    xmlSecKeyDataStorePtr tmp;
    xmlSecSize pos, size;

    xmlSecAssert2(mngr != NULL, -1);
    xmlSecAssert2(xmlSecKeyDataStoreIsValid(store), -1);

    size = xmlSecPtrListGetSize(&(mngr->storesList));
    for(pos = 0; pos < size; ++pos) {
        tmp = (xmlSecKeyDataStorePtr)xmlSecPtrListGetItem(&(mngr->storesList), pos);
        if((tmp != NULL) && (tmp->id == store->id)) {
            if(tmp == store) {
                /* already adopted, nothing to do */
                return(0);
            }
            return(xmlSecPtrListSet(&(mngr->storesList), store, pos));
        }
    }

    return(xmlSecPtrListAdd(&(mngr->storesList), store));
}


/**
 * @brief Looks up a data store by klass in the keys manager.
 * @details Looks up the data store of given klass @p id in the keys manager.
 * The returned store is owned by @p mngr; do not destroy it.
 * @param mngr the pointer to keys manager.
 * @param id the desired data store klass.
 *
 * @return pointer to data store or NULL if it is not found or an error
 * occurs.
 */
xmlSecKeyDataStorePtr
xmlSecKeysMngrDataStoresGet(xmlSecKeysMngrPtr mngr, xmlSecKeyDataStoreId id) {
    xmlSecKeyDataStorePtr tmp;
    xmlSecSize pos, size;

    xmlSecAssert2(mngr != NULL, NULL);
    xmlSecAssert2(id != xmlSecKeyDataStoreIdUnknown, NULL);

    size = xmlSecPtrListGetSize(&(mngr->storesList));
    for(pos = 0; pos < size; ++pos) {
        tmp = (xmlSecKeyDataStorePtr)xmlSecPtrListGetItem(&(mngr->storesList), pos);
        if((tmp != NULL) && (tmp->id == id)) {
            return(tmp);
        }
    }

    return(NULL);
}

/**
 * @brief Clears the data stores list of the keys manager.
 * @details Removes all key data stores from the mngr-&gt;storesList list and
 * destroys them (the manager owns the adopted stores; see
 * #xmlSecKeysMngrDataStoresAdopt()); the stores must not be used after this
 * call. The list itself remains initialized and usable.
 * @param mngr the pointer to keys manager.
 */
void
xmlSecKeysMngrDataStoresClear(xmlSecKeysMngrPtr mngr) {
    xmlSecAssert(mngr != NULL);

    xmlSecPtrListClear(&(mngr->storesList));
}

/**
 * @brief Gets the number of data stores in the keys manager.
 * @param mngr the pointer to keys manager.
 * @return the number of key data stores adopted into @p mngr (see
 * #xmlSecKeysMngrDataStoresAdopt()).
 */
xmlSecSize
xmlSecKeysMngrDataStoresGetSize(xmlSecKeysMngrPtr mngr) {
    xmlSecAssert2(mngr != NULL, 0);

    return(xmlSecPtrListGetSize(&(mngr->storesList)));
}

/**
 * @brief Gets a data store from the keys manager by position.
 * @details The returned store is owned by the manager; do not destroy it.
 * @param mngr the pointer to keys manager.
 * @param pos the 0-based position of the store in the mngr-&gt;storesList list.
 * @return the pointer to the key data store at @p pos or NULL if @p pos is
 * out of range.
 */
xmlSecKeyDataStorePtr
xmlSecKeysMngrDataStoresGetAt(xmlSecKeysMngrPtr mngr, xmlSecSize pos) {
    xmlSecAssert2(mngr != NULL, NULL);

    return((xmlSecKeyDataStorePtr)xmlSecPtrListGetItem(&(mngr->storesList), pos));
}

/******************************************************************************
 *
 * xmlSecKeyStore functions
 *
 *****************************************************************************/
/**
 * @brief Creates a new keys store of the specified klass.
 * @details Creates new store of the specified klass @p id. Caller is responsible
 * for freeing the returned store by calling #xmlSecKeyStoreDestroy function.
 * @param id the key store klass.
 *
 * @return the pointer to newly allocated keys store or NULL if an error occurs.
 */
xmlSecKeyStorePtr
xmlSecKeyStoreCreate(xmlSecKeyStoreId id) {
    xmlSecKeyStorePtr store;
    int ret;

    xmlSecAssert2(id != NULL, NULL);
    xmlSecAssert2(id->klassSize >= sizeof(xmlSecKeyStoreKlass), NULL);
    xmlSecAssert2(id->objSize >= sizeof(xmlSecKeyStore), NULL);
    xmlSecAssert2(id->name != NULL, NULL);

    /* Allocate a new xmlSecKeyStore and fill the fields. */
    store = (xmlSecKeyStorePtr)xmlMalloc(id->objSize);
    if(store == NULL) {
        xmlSecMallocError(id->objSize,
                          xmlSecKeyStoreIdGetName(id));
        return(NULL);
    }
    memset(store, 0, id->objSize);
    store->id = id;

    if(id->initialize != NULL) {
        ret = (id->initialize)(store);
        if(ret < 0) {
            xmlSecInternalError("id->initialize",
                                xmlSecKeyStoreIdGetName(id));
            xmlSecKeyStoreDestroy(store);
            return(NULL);
        }
    }

    return(store);
}

/**
 * @brief Destroys a keys store.
 * @details Destroys the store created with #xmlSecKeyStoreCreate function.
 * @param store the pointer to keys store.
 */
void
xmlSecKeyStoreDestroy(xmlSecKeyStorePtr store) {
    xmlSecSize objSize;

    xmlSecAssert(xmlSecKeyStoreIsValid(store));
    xmlSecAssert(store->id->objSize > 0);

    /* cache the size before finalize() runs: a finalize() that clears or frees
     * anything reachable through store->id would otherwise turn the zeroization
     * below into a NULL dereference or a cleanse with a bogus size */
    objSize = store->id->objSize;
    if(store->id->finalize != NULL) {
        (store->id->finalize)(store);
    }
    xmlSecMemCleanse(store, objSize);
    xmlFree(store);
}

/**
 * @brief Gets the id (klass) of a keys store.
 * @param store the pointer to keys store.
 * @return the keys store id, or #xmlSecKeyStoreIdUnknown if @p store is NULL.
 */
xmlSecKeyStoreId
xmlSecKeyStoreGetId(xmlSecKeyStorePtr store) {
    xmlSecAssert2(store != NULL, xmlSecKeyStoreIdUnknown);

    return(store->id);
}

/**
 * @brief Gets the name of a keys store klass.
 * @param klass the keys store klass.
 * @return the keys store klass name, or NULL if @p klass is
 * #xmlSecKeyStoreIdUnknown. The returned string is owned by the klass
 * and must not be modified or freed.
 */
const xmlChar*
xmlSecKeyStoreIdGetName(xmlSecKeyStoreId klass) {
    return((klass != NULL) ? klass->name : NULL);
}

/**
 * @brief Looks up a key in the store by name.
 * @details Looks up key in the store. The caller is responsible for destroying
 * the returned key using #xmlSecKeyDestroy method.
 * A NULL @p name makes the lookup degenerate to the context key requirements
 * match, so a permissive requirements object can return the first key in
 * the store.
 * @param store the pointer to keys store.
 * @param name the desired key name.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; node processing context.
 *
 * @return the pointer to a key or NULL if key is not found or an error occurs.
 */
xmlSecKeyPtr
xmlSecKeyStoreFindKey(xmlSecKeyStorePtr store, const xmlChar* name, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(xmlSecKeyStoreIsValid(store), NULL);
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    if(store->id->findKey == NULL) {
        /* make "this store type cannot do name-based lookup" distinguishable
         * from "no key matched" */
        xmlSecNotImplementedError2("keys store \"%s\" does not support name-based key lookup",
            xmlSecErrorsSafeString(xmlSecKeyStoreGetName(store)));
        return(NULL);
    }
    return(store->id->findKey(store, name, keyInfoCtx));
}

/**
 * @brief Looks up a key by X.509 data in the store.
 * @details Looks up key in the store. The caller is responsible for destroying
 * the returned key using #xmlSecKeyDestroy method.
 * @param store the pointer to keys store.
 * @param x509Data the X509 data to use for search.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; node processing context.
 *
 * @return the pointer to a key or NULL if key is not found or an error occurs.
 */
xmlSecKeyPtr
xmlSecKeyStoreFindKeyFromX509Data(xmlSecKeyStorePtr store, xmlSecKeyX509DataValuePtr x509Data, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(xmlSecKeyStoreIsValid(store), NULL);
    xmlSecAssert2(x509Data != NULL, NULL);
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    if(store->id->findKeyFromX509Data == NULL) {
        /* make "this store type cannot do X.509 data-based lookup" (e.g. the
         * simple keys store, which only matches by name) distinguishable from
         * "no key matched" */
        xmlSecNotImplementedError2("keys store \"%s\" does not support X.509 data-based key lookup",
            xmlSecErrorsSafeString(xmlSecKeyStoreGetName(store)));
        return(NULL);
    }
    return(store->id->findKeyFromX509Data(store, x509Data, keyInfoCtx));
}

/******************************************************************************
 *
 * Simple Keys Store
 *
 * xmlSecKeyStore + xmlSecPtrList (keys list, in adoption order) and an
 * xmlHashTable indexing the named keys by their key name. The list remains
 * the authoritative collection of the keys owned by the store (it is used
 * by #xmlSecSimpleKeysStoreSave and #xmlSecSimpleKeysStoreGetKeys); the
 * hash is only a lookup index into the same key objects, so its payloads
 * are not freed separately.
 *
 *****************************************************************************/
typedef struct _xmlSecSimpleKeysStoreCtx {
    xmlSecPtrList    keys;       /**< the keys owned by the store, in adoption order. */
    xmlHashTablePtr  keysByName; /**< named keys indexed by key name; NULL until initialized. */
} xmlSecSimpleKeysStoreCtx;

XMLSEC_KEY_STORE_DECLARE(SimpleKeysStore, xmlSecSimpleKeysStoreCtx)
#define xmlSecSimpleKeysStoreSize XMLSEC_KEY_STORE_SIZE(SimpleKeysStore)

static int                      xmlSecSimpleKeysStoreInitialize (xmlSecKeyStorePtr store);
static void                     xmlSecSimpleKeysStoreFinalize   (xmlSecKeyStorePtr store);
static int                      xmlSecSimpleKeysStoreIndexKey   (xmlHashTablePtr keysByName,
                                                                 const xmlChar* name,
                                                                 xmlSecKeyPtr key);
static xmlSecKeyPtr             xmlSecSimpleKeysStoreFindKey    (xmlSecKeyStorePtr store,
                                                                 const xmlChar* name,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);

static xmlSecKeyStoreKlass xmlSecSimpleKeysStoreKlass = {
    sizeof(xmlSecKeyStoreKlass),
    xmlSecSimpleKeysStoreSize,

    /* data */
    BAD_CAST "simple-keys-store",               /* const xmlChar* name; */

    /* constructors/destructor */
    xmlSecSimpleKeysStoreInitialize,            /* xmlSecKeyStoreInitializeMethod initialize; */
    xmlSecSimpleKeysStoreFinalize,              /* xmlSecKeyStoreFinalizeMethod finalize; */
    xmlSecSimpleKeysStoreFindKey,               /* xmlSecKeyStoreFindKeyMethod findKey; */
    NULL,                                       /* xmlSecKeyStoreFindKeyFromX509DataMethod findKeyFromX509Data; */

    /* reserved for the future */
    NULL,                                       /* void* reserved0; */
};

/**
 * @brief The simple list based keys store klass.
 *
 * @return simple list based keys store klass.
 */
xmlSecKeyStoreId
xmlSecSimpleKeysStoreGetKlass(void) {
    return(&xmlSecSimpleKeysStoreKlass);
}

/* Indexes @p key in @p keysByName under @p name (which must be non-NULL).
 * Returns 1 on success, 0 if a key with the same name is already indexed
 * (the existing entry is left untouched) and a negative value on error. */
static int
xmlSecSimpleKeysStoreIndexKey(xmlHashTablePtr keysByName, const xmlChar* name, xmlSecKeyPtr key) {
    int ret;

    xmlSecAssert2(keysByName != NULL, -1);
    xmlSecAssert2(name != NULL, -1);
    xmlSecAssert2(key != NULL, -1);

#if LIBXML_VERSION >= 21300
    /* xmlHashAdd() (new in libxml2 2.13.0) returns 1 on success, 0 if an
     * entry with the same name already exists and -1 in case of error. */
    ret = xmlHashAdd(keysByName, name, key);
    if(ret < 0){
        xmlSecXmlError("xmlHashAdd", NULL);
        return(-1);
    }
    return((ret == 1) ? 1 : 0);
#else /* LIBXML_VERSION >= 21300 */
    /* xmlHashAddEntry() returns -1 both for a duplicate name and for an
     * allocation failure, so check for a duplicate first to tell them apart. */
    if(xmlHashLookup(keysByName, name) != NULL) {
        return(0);
    }
    ret = xmlHashAddEntry(keysByName, name, key);
    if(ret < 0){
        xmlSecXmlError("xmlHashAddEntry", NULL);
        return(-1);
    }
    /* key added successfully */
    return(1);
#endif /* LIBXML_VERSION >= 21300 */
}

/**
 * @brief Adds @p key to the @p store.
 * @details The function adopts the given key into the simple keys store.
 * The key becomes owned by the store and should not be freed by the caller.
 * If an error occurs, the ownership of the @p key object is not transferred
 * and the caller must destroy it. Do not add to the store the same key twice
 * since the store will take ownership of the key and destroy it on finalize.
 *
 * A key with a name is indexed by that name, so adopting a second key with
 * a name that is already present in the store fails with an error and does
 * not change the store. Keys without a name (see #xmlSecKeyGetName) are not
 * indexed and any number of them may be adopted. The key name must not be
 * changed after adoption (e.g. with #xmlSecKeySetName), as the index is
 * built from the name at adoption time.
 *
 * @param store the pointer to simple keys store.
 * @param key the pointer to key.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecSimpleKeysStoreAdoptKey(xmlSecKeyStorePtr store, xmlSecKeyPtr key) {
    xmlSecSimpleKeysStoreCtx* ctx;
    xmlSecPtrListPtr list;
    const xmlChar* name;
    int ret;

    xmlSecAssert2(xmlSecKeyStoreCheckId(store, xmlSecSimpleKeysStoreId), -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(xmlSecKeyIsValid(key), -1);

    ctx = xmlSecSimpleKeysStoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);
    list = &(ctx->keys);
    xmlSecAssert2(xmlSecPtrListCheckId(list, xmlSecKeyPtrListId), -1);
    xmlSecAssert2(ctx->keysByName != NULL, -1);

    /* add to the list */
    ret = xmlSecPtrListAdd(list, key);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListAdd", xmlSecKeyStoreGetName(store));
        return(-1);
    }

    /* try to add to the index by name */
    name = xmlSecKeyGetName(key);
    if(name != NULL) {
        ret = xmlSecSimpleKeysStoreIndexKey(ctx->keysByName, name, key);
        if(ret == 0) {
            xmlSecKeyPtr tmp;

            xmlSecInvalidDataError("a key with the same name already exists in the keys store",
                xmlSecKeyStoreGetName(store));

            /* remove from the list */
            tmp = xmlSecPtrListPopLast(list);
            xmlSecAssert2(tmp == key, -1);

            return(-1);
        }
        if(ret < 0) {
            xmlSecKeyPtr tmp;

            xmlSecInternalError("xmlSecSimpleKeysStoreIndexKey", xmlSecKeyStoreGetName(store));
            /* remove from the list */
            tmp = xmlSecPtrListPopLast(list);
            xmlSecAssert2(tmp == key, -1);

            return(-1);
        }
    }

    /* done */
    return(0);
}

/**
 * @brief Deprecated. Reads keys from an XML file.
 * @details Deprecated. Reads keys from an XML file. On failure, the keys that were successfully
 * parsed and adopted before the failing element stay in the store (there is no
 * rollback); see #xmlSecSimpleKeysStoreLoad_ex for the full semantics.
 * @param store the pointer to simple keys store.
 * @param uri the filename.
 * @param keysMngr the pointer to associated keys manager; currently not used,
 * kept for backward compatibility only.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecSimpleKeysStoreLoad(xmlSecKeyStorePtr store, const char *uri,
                          xmlSecKeysMngrPtr keysMngr) {
    xmlSecAssert2(xmlSecKeyStoreCheckId(store, xmlSecSimpleKeysStoreId), -1);

    return(xmlSecSimpleKeysStoreLoad_ex(store, uri, keysMngr,
        xmlSecSimpleKeysStoreAdoptKey));
}

/* Adds all registered key data klasses to the enabled list of @p keyInfoCtx. Note that
 * this deliberately includes the klasses that are registered as disabled by default
 * (e.g. <dsig:KeyValue/>: see xmlSecKeyDataIdsRegisterDisabled() and the security note
 * in keysdata.c): the keys file is a trusted, application-owned input, and everything
 * the store can hold must round-trip through Save()/Load(), including the placeholder
 * nodes written by xmlSecSimpleKeysStoreSave(). The registered-disabled state only
 * governs the processing of untrusted <dsig:KeyInfo/> nodes from other applications'
 * documents (the global enabled list used when the context has no non-empty
 * local enabled key data). */
static int
xmlSecSimpleKeysStoreEnableAllKeyData(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecPtrListPtr list;
    xmlSecSize ii, size;
    xmlSecKeyDataId dataId;
    int ret;

    xmlSecAssert2(keyInfoCtx != NULL, -1);

    list = xmlSecKeyDataIdsGet();
    xmlSecAssert2(list != NULL, -1);

    size = xmlSecPtrListGetSize(list);
    for(ii = 0; ii < size; ++ii) {
        dataId = (xmlSecKeyDataId)xmlSecPtrListGetItem(list, ii);
        if(dataId == xmlSecKeyDataIdUnknown) {
            xmlSecInvalidDataError("unknown key data klass in the keys data ids list", NULL);
            return(-1);
        }

        ret = xmlSecKeyInfoCtxAddEnabledKeyData(keyInfoCtx, dataId);
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeyInfoCtxAddEnabledKeyData", NULL);
            return(-1);
        }
    }

    /* done */
    return(0);
}

/**
 * @brief Deprecated. Reads keys from an XML file using a custom adopt callback.
 * @details Deprecated. Reads keys from an XML file. The X509 certificates and other key information are
 * extracted and added to the keys store using the provided adopt callback. The certificates
 * are not verified.
 *
 * On failure, the keys that were successfully parsed and adopted before the failing
 * element stay adopted in the store (there is no rollback). Also, a &lt;dsig:KeyInfo/&gt;
 * element whose key data is not recognized or not currently compiled in does not
 * abort the load, so that the same keys file can be shared between builds with
 * different features enabled; note however that the &lt;dsig:KeyInfo/&gt; reader
 * silently skips each unrecognized child (no unexpected-node error is logged,
 * since the loader does not set XMLSEC_KEYINFO_FLAGS_STOP_ON_UNKNOWN_CHILD), so
 * applications cannot rely on logged errors to notice key data that the current
 * build does not support.
 *
 * The klass of @p store is deliberately not checked by this function (it may be a
 * store of any klass reusing this loader): the check is left to @p adoptKeyFunc,
 * which typically verifies the store ID. As a consequence, a store of the wrong
 * klass is detected only when the keys file yields at least one valid key to adopt;
 * loading a file with no valid keys succeeds without touching @p store. Callers
 * that need the klass verified unconditionally must check the store ID themselves
 * before calling this function.
 * @param store the pointer to the keys store.
 * @param uri the filename.
 * @param keysMngr the pointer to associated keys manager; currently not used
 * by the default implementation, kept for backward compatibility only.
 * @param adoptKeyFunc the callback to add the key to the keys store; the callback
 * runs only for valid keys and should check the store ID itself (see above).
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecSimpleKeysStoreLoad_ex(
    xmlSecKeyStorePtr store,
    const char *uri,
    xmlSecKeysMngrPtr keysMngr XMLSEC_ATTRIBUTE_UNUSED,
    xmlSecSimpleKeysStoreAdoptKeyFunc adoptKeyFunc
) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr cur;
    xmlSecKeyPtr key;
    xmlSecKeyInfoCtx keyInfoCtx;
    int ret;

    /* don't check store ID here because it might not be simple store ID;
     * we will check for the correct store ID in the adoptKeyFunc instead
     * (which only runs for valid keys, so a wrong klass with a file that
     * yields no valid keys goes unnoticed - see the function docs) */
    xmlSecAssert2(store != NULL, -1);
    xmlSecAssert2(uri != NULL, -1);
    xmlSecAssert2(adoptKeyFunc != NULL, -1);
    XMLSEC_UNREFERENCED(keysMngr);

    doc = xmlReadFile(uri, NULL, xmlSecParserGetDefaultOptions());
    if(doc == NULL) {
        xmlSecXmlError2("xmlReadFile", xmlSecKeyStoreGetName(store), "uri=%s", xmlSecErrorsSafeString(uri));
        return(-1);
    }

    root = xmlDocGetRootElement(doc);
    if((root == NULL) || (!xmlSecCheckNodeName(root, BAD_CAST "Keys", xmlSecNs))) {
        xmlSecInvalidNodeError(root, BAD_CAST "Keys", xmlSecKeyStoreGetName(store));
        xmlFreeDoc(doc);
        return(-1);
    }

    cur = xmlSecGetNextElementNode(root->children);
    while((cur != NULL) && xmlSecCheckNodeName(cur, xmlSecNodeKeyInfo, xmlSecDSigNs)) {
        key = xmlSecKeyCreate();
        if(key == NULL) {
            xmlSecInternalError("xmlSecKeyCreate", xmlSecKeyStoreGetName(store));
            xmlFreeDoc(doc);
            return(-1);
        }

        /* do NOT pass keysMngr to key info context, as the keys should be read from URI directly
         * and not be searched for in the keys manager */
        ret = xmlSecKeyInfoCtxInitialize(&keyInfoCtx, NULL);
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeyInfoCtxInitialize", xmlSecKeyStoreGetName(store));
            xmlSecKeyDestroy(key);
            xmlFreeDoc(doc);
            return(-1);
        }

        keyInfoCtx.mode             = xmlSecKeyInfoModeRead;
        keyInfoCtx.operation        = xmlSecTransformOperationDecrypt; /* in case we have any encrypted keys */
        /* the application trusts its own key file; X.509 certificates
         * are not verified at load time.
         * extend (rather than replace) the flags set by
         * xmlSecKeyInfoCtxInitialize() so that the XMLSEC_KEYINFO_FLAGS_DEFAULT
         * bits (e.g. the RetrievalMethod type mismatch guard) are preserved */
        keyInfoCtx.flags            |= XMLSEC_KEYINFO_FLAGS_DONT_STOP_ON_KEY_FOUND |
                                     XMLSEC_KEYINFO_FLAGS_X509DATA_DONT_VERIFY_CERTS;
        keyInfoCtx.keyReq.keyId     = xmlSecKeyDataIdUnknown;
        keyInfoCtx.keyReq.keyType   = xmlSecKeyDataTypeAny;
        keyInfoCtx.keyReq.keyUsage  = xmlSecKeyUsageAny;


        /* enable all keydata for store */
        ret = xmlSecSimpleKeysStoreEnableAllKeyData(&keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecSimpleKeysStoreEnableAllKeyData", xmlSecKeyStoreGetName(store));
            xmlSecKeyInfoCtxFinalize(&keyInfoCtx);
            xmlSecKeyDestroy(key);
            xmlFreeDoc(doc);
            return(-1);
        }

        ret = xmlSecKeyInfoNodeRead(cur, key, &keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeyInfoNodeRead", xmlSecKeyStoreGetName(store));
            xmlSecKeyInfoCtxFinalize(&keyInfoCtx);
            xmlSecKeyDestroy(key);
            xmlFreeDoc(doc);
            return(-1);
        }
        xmlSecKeyInfoCtxFinalize(&keyInfoCtx);

        if(xmlSecKeyIsValid(key)) {
            ret = adoptKeyFunc(store, key);
            if(ret < 0) {
                xmlSecInternalError("adoptKeyFunc", xmlSecKeyStoreGetName(store));
                xmlSecKeyDestroy(key);
                xmlFreeDoc(doc);
                return(-1);
            }
        } else {
            /* we have an unknown key in our file, just ignore it and don't print an error */
            xmlSecKeyDestroy(key);
        }
        cur = xmlSecGetNextElementNode(cur->next);
    }

    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, xmlSecKeyStoreGetName(store));
        xmlFreeDoc(doc);
        return(-1);
    }

    xmlFreeDoc(doc);
    return(0);
}

/* Checks whether @p name is NULL or contains only whitespace: such a name cannot be
 * reloaded because the <dsig:KeyName/> reader (xmlSecKeyDataNameXmlRead() in keyinfo.c)
 * trims the node content and rejects content that is empty after trimming. */
static int
xmlSecSimpleKeysStoreNameIsBlank(const xmlChar* name) {
    if(name == NULL) {
        return(1);
    }
    while(*name != '\0') {
        if(xmlIsBlank_ch((*name)) == 0) {
            return(0);
        }
        ++name;
    }
    return(1);
}

/**
 * @brief Deprecated. Writes keys from @p store to an XML file.
 * @details Deprecated. Writes the keys from the store to an XML file. Note that when @p type
 * includes #xmlSecKeyDataTypePrivate, the backends may write unprotected private
 * key material to the output file; the file is created with the default process
 * permissions and the private key material is not protected in any way, so the
 * caller is responsible for securing the resulting file.
 * @param store the pointer to simple keys store.
 * @param filename the filename.
 * @param type the type of the keys to save (a bitmask of xmlSecKeyDataType values):
 * a key data klass emits its content only when its own key type is selected by
 * @p type; an asymmetric klass writes only when @p type includes
 * #xmlSecKeyDataTypePublic or #xmlSecKeyDataTypePrivate (and private key material
 * only when @p type includes #xmlSecKeyDataTypePrivate), while a symmetric klass
 * (e.g. the HMAC or AES key data) writes only when @p type includes
 * #xmlSecKeyDataTypeSymmetric.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecSimpleKeysStoreSave(xmlSecKeyStorePtr store, const char *filename, xmlSecKeyDataType type) {
    xmlSecKeyInfoCtx keyInfoCtx;
    xmlSecSimpleKeysStoreCtx* ctx;
    xmlSecKeyPtr key;
    const xmlChar* name;
    xmlSecSize ii, keysSize;
    xmlDocPtr doc;
    xmlNodePtr cur;
    xmlNodePtr child, next;
    xmlSecKeyDataPtr data;
    xmlSecPtrListPtr idsList;
    xmlSecKeyDataId dataId;
    xmlSecSize idsSize, jj;
    int ret;

    xmlSecAssert2(xmlSecKeyStoreCheckId(store, xmlSecSimpleKeysStoreId), -1);
    xmlSecAssert2(filename != NULL, -1);

    ctx = xmlSecSimpleKeysStoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(xmlSecPtrListCheckId(&(ctx->keys), xmlSecKeyPtrListId), -1);

    idsList = xmlSecKeyDataIdsGet();
    xmlSecAssert2(idsList != NULL, -1);

    /* create doc */
    doc = xmlSecCreateTree(BAD_CAST "Keys", xmlSecNs);
    if(doc == NULL) {
        xmlSecInternalError("xmlSecCreateTree", xmlSecKeyStoreGetName(store));
        return(-1);
    }

    keysSize = xmlSecPtrListGetSize(&(ctx->keys));
    idsSize = xmlSecPtrListGetSize(idsList);
    for(ii = 0; ii < keysSize; ++ii) {
        key = (xmlSecKeyPtr)xmlSecPtrListGetItem(&(ctx->keys), ii);
        if(key == NULL) {
            xmlSecInvalidDataError("NULL key in the keys store", xmlSecKeyStoreGetName(store));
            xmlFreeDoc(doc);
            return(-1);
        }

        cur = xmlSecAddChild(xmlDocGetRootElement(doc), xmlSecNodeKeyInfo, xmlSecDSigNs);
        if(cur == NULL) {
            xmlSecInternalError2("xmlSecAddChild", xmlSecKeyStoreGetName(store),
                "node=%s", xmlSecErrorsSafeString(xmlSecNodeKeyInfo));
            xmlFreeDoc(doc);
            return(-1);
        }

        /* special data key name: emit <dsig:KeyName/> only for a non-blank name; an empty
         * or whitespace-only name would be rejected when the keys file is loaded back
         * (see xmlSecSimpleKeysStoreNameIsBlank()), making the whole file unloadable */
        name = xmlSecKeyGetName(key);
        if(!xmlSecSimpleKeysStoreNameIsBlank(name)) {
            if(xmlSecAddChild(cur, xmlSecNodeKeyName, xmlSecDSigNs) == NULL) {
                xmlSecInternalError2("xmlSecAddChild", xmlSecKeyStoreGetName(store),
                    "node=%s", xmlSecErrorsSafeString(xmlSecNodeKeyName));
                xmlFreeDoc(doc);
                return(-1);
            }
        }

        /* create nodes for other keys data */
        for(jj = 0; jj < idsSize; ++jj) {
            dataId = (xmlSecKeyDataId)xmlSecPtrListGetItem(idsList, jj);
            if(dataId == xmlSecKeyDataIdUnknown) {
                xmlSecInvalidDataError("unknown key data klass in the keys data ids list",
                    xmlSecKeyStoreGetName(store));
                xmlFreeDoc(doc);
                return(-1);
            }

            /* skip the klasses that cannot fill a <dsig:KeyInfo/> child: the
             * writer matches nodes by name, namespace and the
             * xmlSecKeyDataUsageKeyInfoNodeWrite usage (see
             * xmlSecKeyInfoNodeWrite() in keyinfo.c), so emitting a placeholder
             * for a klass without that usage would leave an empty element that
             * is silently skipped or accepted (without any error) when the keys
             * file is loaded back */
            if((dataId->dataNodeName == NULL) || (dataId->xmlWrite == NULL) ||
               ((dataId->usage & xmlSecKeyDataUsageKeyInfoNodeWrite) == 0)) {
                continue;
            }

            data = xmlSecKeyDataListGet(key, dataId);
            if(data == NULL) {
                continue;
            }

            if(xmlSecAddChild(cur, dataId->dataNodeName, dataId->dataNodeNs) == NULL) {
                xmlSecInternalError2("xmlSecAddChild", xmlSecKeyStoreGetName(store),
                    "node=%s", xmlSecErrorsSafeString(dataId->dataNodeName));
                xmlFreeDoc(doc);
                return(-1);
            }
        }

        ret = xmlSecKeyInfoCtxInitialize(&keyInfoCtx, NULL);
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeyInfoCtxInitialize", xmlSecKeyStoreGetName(store));
            xmlFreeDoc(doc);
            return(-1);
        }

        keyInfoCtx.mode                 = xmlSecKeyInfoModeWrite;
        keyInfoCtx.keyReq.keyId         = xmlSecKeyDataIdUnknown;
        keyInfoCtx.keyReq.keyType       = type;
        keyInfoCtx.keyReq.keyUsage      = xmlSecKeyUsageAny;

        /* enable all keydata for store */
        ret = xmlSecSimpleKeysStoreEnableAllKeyData(&keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecSimpleKeysStoreEnableAllKeyData", xmlSecKeyStoreGetName(store));
            xmlSecKeyInfoCtxFinalize(&keyInfoCtx);
            xmlFreeDoc(doc);
            return(-1);
        }

        /* finally write key in the node */
        ret = xmlSecKeyInfoNodeWrite(cur, key, &keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeyInfoNodeWrite", xmlSecKeyStoreGetName(store));
            xmlSecKeyInfoCtxFinalize(&keyInfoCtx);
            xmlFreeDoc(doc);
            return(-1);
        }

        /* remove the placeholder nodes that the writer has left empty: a writer
         * fills a placeholder only when it is allowed to write out the key (e.g.
         * the <dsig:KeyValue/> writer skips keys whose type does not match
         * keyInfoCtx.keyReq or whose value's klass lacks the
         * xmlSecKeyDataUsageKeyValueNodeWrite support; see
         * xmlSecKeyDataValueXmlWrite() in keyinfo.c). An empty placeholder would
         * be silently accepted (without any error) when the keys file is loaded
         * back, producing a value-less key that fails xmlSecKeyIsValid() and is
         * silently discarded; an empty <dsig:KeyValue/> is also not
         * schema-valid per xmldsig-core. Written nodes always have content or
         * children (e.g. the <dsig:KeyName/> content), so only the skipped
         * placeholders are removed */
        child = cur->children;
        while(child != NULL) {
            next = child->next;
            if((child->type == XML_ELEMENT_NODE) &&
               (child->children == NULL) &&
               (child->content == NULL) &&
               (child->properties == NULL)
            ) {
                xmlUnlinkNode(child);
                xmlFreeNode(child);
            }
            child = next;
        }

        xmlSecKeyInfoCtxFinalize(&keyInfoCtx);
    }

    /* now write result */
    ret = xmlSaveFormatFile(filename, doc, 1);
    if(ret < 0) {
        xmlSecXmlError2("xmlSaveFormatFile", xmlSecKeyStoreGetName(store),
            "filename=%s", xmlSecErrorsSafeString(filename));
        xmlFreeDoc(doc);
        return(-1);
    }

    xmlFreeDoc(doc);
    return(0);
}

/**
 * @brief Gets list of keys from simple keys store.
 * @details The returned list is owned by the store and is intended for
 * read-only access; adding, replacing or removing items (or destroying the
 * list) corrupts the store because the keys in it are freed when the store
 * is destroyed and the name index (#keysByName) would be left out of sync.
 * Use #xmlSecSimpleKeysStoreAdoptKey() to add keys.
 * @param store the pointer to simple keys store.
 *
 * @return pointer to the list of keys stored in the keys store or NULL
 * if an error occurs.
 */
xmlSecPtrListPtr
xmlSecSimpleKeysStoreGetKeys(xmlSecKeyStorePtr store) {
    xmlSecSimpleKeysStoreCtx* ctx;

    xmlSecAssert2(xmlSecKeyStoreCheckId(store, xmlSecSimpleKeysStoreId), NULL);

    ctx = xmlSecSimpleKeysStoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(xmlSecPtrListCheckId(&(ctx->keys), xmlSecKeyPtrListId), NULL);

    return(&(ctx->keys));
}

static int
xmlSecSimpleKeysStoreInitialize(xmlSecKeyStorePtr store) {
    xmlSecSimpleKeysStoreCtx* ctx;
    int ret;

    xmlSecAssert2(xmlSecKeyStoreCheckId(store, xmlSecSimpleKeysStoreId), -1);

    ctx = xmlSecSimpleKeysStoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);

    ret = xmlSecPtrListInitialize(&(ctx->keys), xmlSecKeyPtrListId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListInitialize(xmlSecKeyPtrListId)", xmlSecKeyStoreGetName(store));
        return(-1);
    }

    /* the hash table grows as keys are adopted; the payloads are the keys
     * owned by the list, so no deallocator is needed when it is freed */
    ctx->keysByName = xmlHashCreate(XMLSEC_SIMPLE_KEYS_STORE_DEFAULT_HASH_SIZE);
    if(ctx->keysByName == NULL) {
        xmlSecInternalError("xmlHashCreate", xmlSecKeyStoreGetName(store));
        return(-1);
    }

    return(0);
}

static void
xmlSecSimpleKeysStoreFinalize(xmlSecKeyStorePtr store) {
    xmlSecSimpleKeysStoreCtx* ctx;

    xmlSecAssert(xmlSecKeyStoreCheckId(store, xmlSecSimpleKeysStoreId));

    ctx = xmlSecSimpleKeysStoreGetCtx(store);
    xmlSecAssert(ctx != NULL);

    /* free the index first, before the keys it points to are destroyed;
     * a NULL deallocator keeps the payloads (the keys) owned by the list */
    if(ctx->keysByName != NULL) {
        xmlHashFree(ctx->keysByName, NULL);
        ctx->keysByName = NULL;
    }

    xmlSecPtrListFinalize(&(ctx->keys));
}

/* Checks the key for match and duplicates it if it matches.
 * Returns 1 if a duplicate was stored in @p result, 0 if @p key does not match and
 * a negative value on error */
static int
xmlSecSimpleKeysStoreCheckKeyAndDuplicateKey(
    xmlSecKeyPtr key,
    const xmlChar* name,
    xmlSecKeyInfoCtxPtr keyInfoCtx,
    xmlSecKeyPtr* result
) {
    int match;

    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(result != NULL, -1);

    match = xmlSecKeyMatch(key, name, &(keyInfoCtx->keyReq));
    if(match < 0) {
        xmlSecInternalError("xmlSecKeyMatch", NULL);
        return(-1);
    }
    if(match != 1) {
        return(0);
    }

    (*result) = xmlSecKeyDuplicate(key);
    if((*result) == NULL) {
        xmlSecInternalError("xmlSecKeyDuplicate", NULL);
        return(-1);
    }

    /* done */
    return(1);
}

static xmlSecKeyPtr
xmlSecSimpleKeysStoreFindKey(xmlSecKeyStorePtr store, const xmlChar* name, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecSimpleKeysStoreCtx* ctx;
    xmlSecKeyPtr key;
    xmlSecKeyPtr found = NULL;
    xmlSecSize pos, size;
    int ret;

    xmlSecAssert2(xmlSecKeyStoreCheckId(store, xmlSecSimpleKeysStoreId), NULL);
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    ctx = xmlSecSimpleKeysStoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(xmlSecPtrListCheckId(&(ctx->keys), xmlSecKeyPtrListId), NULL);
    xmlSecAssert2(ctx->keysByName != NULL, NULL);

    /* if name is specified, look it up in the index */
    if(name != NULL) {
        /* at most one key can be indexed under a given name, so a hash
         * lookup finds the only candidate; unnamed keys are not indexed */
        key = (xmlSecKeyPtr)xmlHashLookup(ctx->keysByName, name);
        if(key == NULL) {
            return(NULL);
        }
        ret = xmlSecSimpleKeysStoreCheckKeyAndDuplicateKey(key, name, keyInfoCtx, &found);
        if(ret < 0) {
            xmlSecInternalError("xmlSecSimpleKeysStoreCheckKeyAndDuplicateKey", xmlSecKeyStoreGetName(store));
            return(NULL);
        }
        if(ret != 1) {
            xmlSecAssert2(found == NULL, NULL);
            return(NULL);
        }
        /* success */
        return(found);
    }

    /* a NULL name matches on key requirements only, so scan the keys in
     * adoption order (as before the name index was added) */
    size = xmlSecPtrListGetSize(&(ctx->keys));
    for(pos = 0; pos < size; ++pos) {
        key = (xmlSecKeyPtr)xmlSecPtrListGetItem(&(ctx->keys), pos);
        if(key == NULL) {
            continue;
        }

        ret = xmlSecSimpleKeysStoreCheckKeyAndDuplicateKey(key, NULL, keyInfoCtx, &found);
        if(ret < 0) {
            xmlSecInternalError("xmlSecSimpleKeysStoreCheckKeyAndDuplicateKey", xmlSecKeyStoreGetName(store));
            return(NULL);
        }
        if(ret != 1) {
            xmlSecAssert2(found == NULL, NULL);
            continue;
        }
        /* success */
        return(found);
    }

    /* no luck */
    return(NULL);
}
