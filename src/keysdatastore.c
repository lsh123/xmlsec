/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_keysmngr
 * @brief Key data store functions.
 */
#include "globals.h"

#include <string.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/errors.h>
#include <xmlsec/private/keymngr.h>


/******************************************************************************
 *
 * xmlSecKeyDataStore functions
 *
 *****************************************************************************/
/**
 * @brief Creates a new key data store of the specified klass.
 * @details Creates new key data store of the specified klass @p id. Caller is responsible
 * for freeing returned object with #xmlSecKeyDataStoreDestroy function.
 * @param id the store id.
 *
 * @return the pointer to newly allocated key data store structure
 * or NULL if an error occurs.
 */
xmlSecKeyDataStorePtr
xmlSecKeyDataStoreCreate(xmlSecKeyDataStoreId id) {
    xmlSecKeyDataStorePtr store;
    int ret;

    xmlSecAssert2(id != NULL, NULL);
    xmlSecAssert2(id->name != NULL, NULL);
    xmlSecAssert2(id->klassSize >= sizeof(xmlSecKeyDataStoreKlass), NULL);
    xmlSecAssert2(id->objSize >= sizeof(xmlSecKeyDataStore), NULL);

    /* Allocate a new xmlSecKeyDataStore and fill the fields. */
    store = (xmlSecKeyDataStorePtr)xmlMalloc(id->objSize);
    if(store == NULL) {
        xmlSecMallocError(id->objSize, xmlSecKeyDataStoreIdGetName(id));
        return(NULL);
    }
    memset(store, 0, id->objSize);
    store->id = id;

    if(id->initialize != NULL) {
        ret = (id->initialize)(store);
        if(ret < 0) {
            xmlSecInternalError("id->initialize", xmlSecKeyDataStoreIdGetName(id));
            xmlSecKeyDataStoreDestroy(store);
            return(NULL);
        }
    }

    return(store);
}

/**
 * @brief Destroys a key data store.
 * @details Destroys the key data store created with #xmlSecKeyDataStoreCreate
 * function.
 * @param store the pointer to the key data store.
 */
void
xmlSecKeyDataStoreDestroy(xmlSecKeyDataStorePtr store) {
    xmlSecSize objSize;

    xmlSecAssert(xmlSecKeyDataStoreIsValid(store));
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
 * @brief Gets the id (klass) of a key data store.
 * @param store the pointer to key data store.
 * @return the key data store id, or #xmlSecKeyDataStoreIdUnknown if @p store is NULL.
 */
xmlSecKeyDataStoreId
xmlSecKeyDataStoreGetId(xmlSecKeyDataStorePtr store) {
    xmlSecAssert2(store != NULL, xmlSecKeyDataStoreIdUnknown);

    return(store->id);
}

/**
 * @brief Gets the name of a key data store klass.
 * @param klass the key data store klass.
 * @return the key data store klass name, or NULL if @p klass is
 * #xmlSecKeyDataStoreIdUnknown. The returned string is owned by the klass
 * and must not be modified or freed.
 */
const xmlChar*
xmlSecKeyDataStoreIdGetName(xmlSecKeyDataStoreId klass) {
    return((klass != NULL) ? klass->name : NULL);
}

/******************************************************************************
 *
 * Keys Data Store list
 *
 *****************************************************************************/
static void             xmlSecKeyDataStorePtrListDestroyItem    (xmlSecPtr ptr);

static xmlSecPtrListKlass xmlSecKeyDataStorePtrListKlass = {
    BAD_CAST "key-data-store-list",
    NULL,                                                       /* xmlSecPtrDuplicateItemMethod duplicateItem; */
    xmlSecKeyDataStorePtrListDestroyItem,                       /* xmlSecPtrDestroyItemMethod destroyItem; */
    NULL,                                                       /* xmlSecPtrDebugDumpItemMethod debugDumpItem; */
    NULL,                                                       /* xmlSecPtrDebugDumpItemMethod debugXmlDumpItem; */
};

/**
 * @brief Key data stores list.
 *
 * @return key data stores list klass.
 */
xmlSecPtrListId
xmlSecKeyDataStorePtrListGetKlass(void) {
    return(&xmlSecKeyDataStorePtrListKlass);
}

/* the list calls destroyItem as xmlSecPtrDestroyItemMethod, see xmlSecKeyDataStorePtrListDestroyItem() */
static void
xmlSecKeyDataStorePtrListDestroyItem(xmlSecPtr ptr) {
    xmlSecKeyDataStoreDestroy((xmlSecKeyDataStorePtr)ptr);
}
