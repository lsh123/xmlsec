/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_keysdata
 * @brief Crypto key data object functions.
 */
#include "globals.h"

#include <stdlib.h>
#include <string.h>

#include <libxml/tree.h>
#include <libxml/hash.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/keys.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/errors.h>

#include <xmlsec/private/keydata.h>
#include <xmlsec/private/xmltree.h>

/******************************************************************************
 *
 * xmlSecIndexedKeyDataIds
 *
 *****************************************************************************/
/* The enabled key data klasses set with href, node and name lookup indexes.
 * Combines the set of key data klasses (keyed by the klass pointer) with
 * three xmlHashTable indexes into the same klasses: one by href, one by the
 * (dataNodeName, dataNodeNs) pair and one by the klass name. The set is
 * authoritative; the indexes only speed up lookups and must be kept in sync
 * with it, so entries should be added through the
 * xmlSecIndexedKeyDataIdsAdd() function below instead of touching the set
 * directly. */
typedef struct _xmlSecIndexedKeyDataIds {
    xmlSecPtrHashSet       set;  /**< the enabled key data klasses, keyed by the klass pointer. */
    xmlHashTablePtr        byHref;  /**< klasses indexed by href; NULL until initialized. */
    xmlHashTablePtr        byNode;  /**< klasses indexed by (dataNodeName, dataNodeNs); NULL until initialized. */
    xmlHashTablePtr        byName;  /**< klasses indexed by name; NULL until initialized. */
} xmlSecIndexedKeyDataIds;
typedef struct _xmlSecIndexedKeyDataIds    *xmlSecIndexedKeyDataIdsPtr;

/******************************************************************************
 *
 * Global xmlSecKeyDataIds collections functions
 *
 *****************************************************************************/
/* These sets hold raw pointers to key data klass structs owned by xmlsec
 * itself and by dynamically loaded crypto backends. When a backend module is unloaded,
 * the pointers become dangling: there is no unregister API (no
 * xmlSecKeyDataIdsUnregister() exists) that could purge a backend's klasses, so
 * xmlSecCryptoDLUnloadLibrary() cannot clean up after itself and any later key
 * data lookup (by name, href or node) would dereference unmapped memory. A
 * backend that has registered klasses must therefore not be unloaded; a proper
 * fix (an unregister entry point or owner/generation tags that invalidate the
 * entries) would require a new public API and is deferred.
 *
 * The sets below (and the hash indexes built from them) are plain
 * mutable state that is read and written without any synchronization, so
 * xmlSecKeyDataIdsRegister(), xmlSecKeyDataIdsRegisterDisabled(),
 * xmlSecKeyDataIdsGet(), xmlSecKeyDataIdsGetEnabled(),
 * xmlSecKeyDataIdsFindByNode(), xmlSecKeyDataIdsFindByHref() and
 * xmlSecKeyDataIdsIsEnabled() are NOT thread-safe: adding an item grows the
 * set (realloc) and a concurrent reader may walk a freed array or see an
 * inconsistent item count. Registration is not confined to xmlSecInit(): crypto backend
 * loading (xmlSecCryptoDLLoadLibrary()) registers klasses at run time. Applications must
 * serialize these calls and complete all registrations before starting threads that use
 * key data. The xmlSecImportPersistKey flag below is likewise unsynchronized
 * process-wide state: set it before any key import begins and do not change it
 * concurrently with imports (see xmlSecImportSetPersistKey()). */
#ifndef XMLSEC_ENABLED_KEY_DATA_IDS_HASH_SIZE
#define XMLSEC_ENABLED_KEY_DATA_IDS_HASH_SIZE 32
#endif /* XMLSEC_ENABLED_KEY_DATA_IDS_HASH_SIZE */

static xmlSecIndexedKeyDataIds xmlSecAllKeyDataIds;
static xmlSecIndexedKeyDataIds xmlSecEnabledKeyDataIds;
static int xmlSecImportPersistKey = 0;

/**
 * @brief Gets the set of all globally registered key data klasses.
 *
 * Note: the returned set is owned by the library and is intended for read-only
 * access; adding, replacing or removing items through it directly leaves the
 * href, node and name indexes out of sync and can corrupt the key data registry.
 *
 * Limitation: there is no way to unregister a klass from this set; unloading a
 * crypto backend leaves dangling pointers in it (see the notes for the global
 * key data collections).
 *
 * The set is not synchronized with #xmlSecKeyDataIdsRegister() or
 * #xmlSecKeyDataIdsRegisterDisabled(): walking it while another thread registers
 * a key data klass (e.g. while loading a crypto backend) is a data race
 * (see the notes for the global key data collections).
 *
 * @return the pointer to the set of all registered key data klasses.
 */
xmlSecPtrHashSetPtr
xmlSecKeyDataIdsGet(void) {
    return(&(xmlSecAllKeyDataIds.set));
}

/**
 * @brief Gets the set of all globally enabled key data klasses.
 *
 * Note: the returned set is owned by the library and is intended for read-only
 * access; adding, replacing or removing items can corrupt the key data registry.
 *
 * Limitation: there is no way to unregister a klass from this set; unloading a
 * crypto backend leaves dangling pointers in it (see the notes for the global
 * key data collections).
 *
 * The set is not synchronized with #xmlSecKeyDataIdsRegister() or
 * #xmlSecKeyDataIdsRegisterDisabled(): walking it while another thread registers
 * a key data klass (e.g. while loading a crypto backend) is a data race
 * (see the notes for the global key data collections).
 *
 * @return the pointer to the set of all enabled key data klasses.
 */
xmlSecPtrHashSetPtr
xmlSecKeyDataIdsGetEnabled(void) {
    return(&(xmlSecEnabledKeyDataIds.set));
}

/* compares two key data klasses by name for sorting; the klasses held by an
 * indexed set always have a name (xmlSecIndexedKeyDataIdsAdd() asserts it), but
 * the comparator stays NULL-safe: a NULL name sorts first and two NULL names
 * compare as equal */
static int
xmlSecKeyDataIdCompareByName(const void* vpId1, const void* vpId2) {
    xmlSecKeyDataId id1;
    xmlSecKeyDataId id2;
    const xmlChar* name1;
    const xmlChar* name2;

    id1 = *(xmlSecKeyDataId*)vpId1;
    id2 = *(xmlSecKeyDataId*)vpId2;
    name1 = (id1 != NULL) ? id1->name : NULL;
    name2 = (id2 != NULL) ? id2->name : NULL;

    if(name1 == name2) {
        return(0);
    }
    if(name1 == NULL) {
        return(-1);
    }
    if(name2 == NULL) {
        return(1);
    }
    return(xmlStrcmp(name1, name2));
}

/* sorts the NULL terminated array @p res of key data klasses alphabetically by
 * klass name; the array is owned by the caller and must not be NULL. qsort()
 * is not stable, so klasses with the same name may be returned in an
 * unspecified order (klass names are expected to be unique) */
static void
xmlSecKeyDataIdsSortByName(xmlSecKeyDataId* res) {
    xmlSecKeyDataId* cur;
    xmlSecSize count = 0;

    if(res == NULL) {
        return;
    }
    for(cur = res; *cur != NULL; ++cur) {
        ++count;
    }
    qsort(res, count, sizeof(xmlSecKeyDataId*), xmlSecKeyDataIdCompareByName);
}

/**
 * @brief Gets all globally registered key data klasses.
 *
 * @details Returns the NULL terminated array of all globally registered klasses
 * sorted alphabetically by klass name. The caller is responsible for
 * deallocating the returned array with xmlFree() function.
 *
 * Limitation: there is no way to unregister a klass from this set; unloading a
 * crypto backend leaves dangling pointers in it (see the notes for the global
 * key data collections).
 *
 * @return the pointer to the NULL terminated array of registered key data ids,
 * or NULL if an error occurs.
 */
xmlSecKeyDataId*
xmlSecKeyDataIdsGetAllRegistered(void) {
    xmlSecPtr* res;

    res = xmlSecPtrHashSetGetAll(&(xmlSecAllKeyDataIds.set));
    if(res == NULL) {
        xmlSecInternalError("xmlSecPtrHashSetGetAll", NULL);
        return(NULL);
    }
    xmlSecKeyDataIdsSortByName((xmlSecKeyDataId*)res);
    return((xmlSecKeyDataId*)res);
}

/**
 * @brief Gets all globally enabled key data klasses.
 *
 * @details Returns the NULL terminated array of all globally enabled klasses
 * sorted alphabetically by klass name. The caller is responsible for
 * deallocating the returned array with xmlFree() function.
 *
 * Limitation: there is no way to unregister a klass from this set; unloading a
 * crypto backend leaves dangling pointers in it (see the notes for the global
 * key data collections).
 *
 * @return the pointer to the NULL terminated array of all enabled key data ids,
 * or NULL if an error occurs.
 */
xmlSecKeyDataId*
xmlSecKeyDataIdsGetAllEnabled(void) {
    xmlSecPtr* res;

    res = xmlSecPtrHashSetGetAll(&(xmlSecEnabledKeyDataIds.set));
    if(res == NULL) {
        xmlSecInternalError("xmlSecPtrHashSetGetAll", NULL);
        return(NULL);
    }
    xmlSecKeyDataIdsSortByName((xmlSecKeyDataId*)res);
    return((xmlSecKeyDataId*)res);
}


/******************************************************************************
 *
 * xmlSecIndexedKeyDataIds functions
 *
 *****************************************************************************/
/* The href, the (dataNodeName, dataNodeNs) pair and the klass name must be
 * unique among the klasses in an indexed collection, so each hash entry holds
 * a single klass and adding a different klass for an already indexed key fails.
 * The klass set holds the pointers themselves (keyed by pointer identity), the
 * href, node and name hashes only speed up the lookups; all four hold borrowed
 * pointers owned by the klasses themselves and none of them frees the pointers
 * separately. Klasses with no href or no dataNodeName are not present in the
 * corresponding index; every klass has a name, so the name index holds an
 * entry for every klass. */
static int
xmlSecIndexedKeyDataIdsCreateIndexes(xmlSecIndexedKeyDataIdsPtr list) {
    xmlSecAssert2(list != NULL, -1);
    xmlSecAssert2(list->byHref == NULL, -1);
    xmlSecAssert2(list->byNode == NULL, -1);
    xmlSecAssert2(list->byName == NULL, -1);

    list->byHref = xmlHashCreate(XMLSEC_ENABLED_KEY_DATA_IDS_HASH_SIZE);
    if(list->byHref == NULL) {
        xmlSecInternalError("xmlHashCreate(byHref)", NULL);
        return(-1);
    }
    list->byNode = xmlHashCreate(XMLSEC_ENABLED_KEY_DATA_IDS_HASH_SIZE);
    if(list->byNode == NULL) {
        xmlSecInternalError("xmlHashCreate(byNode)", NULL);
        xmlHashFree(list->byHref, NULL);
        list->byHref = NULL;
        return(-1);
    }
    list->byName = xmlHashCreate(XMLSEC_ENABLED_KEY_DATA_IDS_HASH_SIZE);
    if(list->byName == NULL) {
        xmlSecInternalError("xmlHashCreate(byName)", NULL);
        xmlHashFree(list->byNode, NULL);
        list->byNode = NULL;
        xmlHashFree(list->byHref, NULL);
        list->byHref = NULL;
        return(-1);
    }
    return(0);
}

static void
xmlSecIndexedKeyDataIdsFreeIndexes(xmlSecIndexedKeyDataIdsPtr list) {
    if(list->byHref != NULL) {
        xmlHashFree(list->byHref, NULL);
        list->byHref = NULL;
    }
    if(list->byNode != NULL) {
        xmlHashFree(list->byNode, NULL);
        list->byNode = NULL;
    }
    if(list->byName != NULL) {
        xmlHashFree(list->byName, NULL);
        list->byName = NULL;
    }
}

/* returns 1 if the id was added to the index, 0 if the same id was already
 * present, and a negative value if an error occurs (including a different klass
 * already using the same href) */
static int
xmlSecIndexedKeyDataIdsIndexByHref(xmlSecIndexedKeyDataIdsPtr list, xmlSecKeyDataId id) {
    xmlSecKeyDataId existing;
    int ret;

    xmlSecAssert2(list != NULL, -1);
    xmlSecAssert2(id != xmlSecKeyDataIdUnknown, -1);
    xmlSecAssert2(id->href != NULL, -1);
    xmlSecAssert2(list->byHref != NULL, -1);

    existing = (xmlSecKeyDataId)xmlHashLookup(list->byHref, id->href);
    if(existing != NULL) {
        if(existing == id) {
            /* the same klass is already present */
            return(0);
        }
        xmlSecOtherError2(XMLSEC_ERRORS_R_KEY_DATA_ALREADY_EXIST,
            xmlSecKeyDataIdGetName(id), "duplicate key data href: %s",
            xmlSecErrorsSafeString(id->href));
        return(-1);
    }
    ret = xmlHashAddEntry(list->byHref, id->href, (void*)id);
    if(ret < 0) {
        xmlSecXmlError("xmlHashAddEntry", xmlSecKeyDataIdGetName(id));
        return(-1);
    }
    return(1);
}

/* returns 1 if the id was added to the index, 0 if the same id was already
 * present, and a negative value if an error occurs (including a different klass
 * already using the same node name and namespace) */
static int
xmlSecIndexedKeyDataIdsIndexByNode(xmlSecIndexedKeyDataIdsPtr list, xmlSecKeyDataId id) {
    xmlSecKeyDataId existing;
    int ret;

    xmlSecAssert2(list != NULL, -1);
    xmlSecAssert2(id != xmlSecKeyDataIdUnknown, -1);
    xmlSecAssert2(id->dataNodeName != NULL, -1);
    xmlSecAssert2(list->byNode != NULL, -1);

    existing = (xmlSecKeyDataId)xmlHashLookup2(list->byNode, id->dataNodeName, id->dataNodeNs);
    if(existing != NULL) {
        if(existing == id) {
            /* the same klass is already present */
            return(0);
        }
        xmlSecOtherError3(XMLSEC_ERRORS_R_KEY_DATA_ALREADY_EXIST,
            xmlSecKeyDataIdGetName(id), "duplicate key data node: %s (ns=%s)",
            xmlSecErrorsSafeString(id->dataNodeName), xmlSecErrorsSafeString(id->dataNodeNs));
        return(-1);
    }
    ret = xmlHashAddEntry2(list->byNode, id->dataNodeName, id->dataNodeNs, (void*)id);
    if(ret < 0) {
        xmlSecXmlError("xmlHashAddEntry2", xmlSecKeyDataIdGetName(id));
        return(-1);
    }
    return(1);
}

/* returns 1 if the id was added to the index, 0 if the same id was already
 * present, and a negative value if an error occurs (including a different klass
 * already using the same name) */
static int
xmlSecIndexedKeyDataIdsIndexByName(xmlSecIndexedKeyDataIdsPtr list, xmlSecKeyDataId id) {
    xmlSecKeyDataId existing;
    int ret;

    xmlSecAssert2(list != NULL, -1);
    xmlSecAssert2(id != xmlSecKeyDataIdUnknown, -1);
    xmlSecAssert2(id->name != NULL, -1);
    xmlSecAssert2(list->byName != NULL, -1);

    existing = (xmlSecKeyDataId)xmlHashLookup(list->byName, id->name);
    if(existing != NULL) {
        if(existing == id) {
            /* the same klass is already present */
            return(0);
        }
        xmlSecOtherError2(XMLSEC_ERRORS_R_KEY_DATA_ALREADY_EXIST,
            xmlSecKeyDataIdGetName(id), "duplicate key data name: %s",
            xmlSecErrorsSafeString(id->name));
        return(-1);
    }
    ret = xmlHashAddEntry(list->byName, id->name, (void*)id);
    if(ret < 0) {
        xmlSecXmlError("xmlHashAddEntry", xmlSecKeyDataIdGetName(id));
        return(-1);
    }
    return(1);
}

/* removes the index entries added for @p dataId on a failed add; only the
 * entries that were actually added (per @p hrefAdded, @p nodeAdded and
 * @p nameAdded) are dropped so the indexes stay in sync with the set */
static void
xmlSecIndexedKeyDataIdsUndoIndexes(xmlSecIndexedKeyDataIdsPtr list, xmlSecKeyDataId dataId,
                                int hrefAdded, int nodeAdded, int nameAdded) {
    if(hrefAdded == 1) {
        (void)xmlHashRemoveEntry(list->byHref, dataId->href, NULL);
    }
    if(nodeAdded == 1) {
        (void)xmlHashRemoveEntry2(list->byNode, dataId->dataNodeName, dataId->dataNodeNs, NULL);
    }
    if(nameAdded == 1) {
        (void)xmlHashRemoveEntry(list->byName, dataId->name, NULL);
    }
}

/**
 * @brief Initializes an enabled key data klasses set.
 * @details Initializes @p list (its underlying set and all lookup indexes).
 * On failure everything initialized before the error is cleaned up and the
 * caller does not need to call #xmlSecIndexedKeyDataIdsFinalize().
 *
 * @param list the pointer to the enabled key data klasses set.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
static int
xmlSecIndexedKeyDataIdsInitialize(xmlSecIndexedKeyDataIdsPtr list) {
    int ret;

    xmlSecAssert2(list != NULL, -1);
    xmlSecAssert2(list->byHref == NULL, -1);
    xmlSecAssert2(list->byNode == NULL, -1);
    xmlSecAssert2(list->byName == NULL, -1);

    memset(list, 0, sizeof(xmlSecIndexedKeyDataIds));

    ret = xmlSecPtrHashSetInitialize(&(list->set));
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrHashSetInitialize", NULL);
        return(-1);
    }
    ret = xmlSecIndexedKeyDataIdsCreateIndexes(list);
    if(ret < 0) {
        xmlSecInternalError("xmlSecIndexedKeyDataIdsCreateIndexes", NULL);
        xmlSecPtrHashSetFinalize(&(list->set));
        return(-1);
    }
    return(0);
}

/**
 * @brief Finalizes an enabled key data klasses set.
 * @details Frees all lookup indexes and the underlying set. The set must
 * have been initialized with #xmlSecIndexedKeyDataIdsInitialize().
 *
 * @param list the pointer to the enabled key data klasses set.
 */
static void
xmlSecIndexedKeyDataIdsFinalize(xmlSecIndexedKeyDataIdsPtr list) {
    xmlSecAssert(list != NULL);

    xmlSecIndexedKeyDataIdsFreeIndexes(list);
    xmlSecPtrHashSetFinalize(&(list->set));
}

/**
 * @brief Adds a key data klass to an enabled key data klasses set.
 * @details Adds @p dataId to the underlying set and indexes it by href, by
 * (dataNodeName, dataNodeNs) and by name. Adding a different klass with an
 * already indexed href, node key or name is an error. The set is keyed by the
 * klass pointer, so adding the same klass more than once is a no-op.
 *
 * @param list the pointer to the enabled key data klasses set.
 * @param dataId the key data klass.
 *
 * @return 0 on success or a negative value if an error occurs (on failure
 * the set and its indexes are unchanged).
 */
static int
xmlSecIndexedKeyDataIdsAdd(xmlSecIndexedKeyDataIdsPtr list, xmlSecKeyDataId dataId) {
    int ret;
    int hrefAdded = 0;
    int nodeAdded = 0;
    int nameAdded = 0;

    xmlSecAssert2(list != NULL, -1);
    xmlSecAssert2(list->byHref != NULL, -1);
    xmlSecAssert2(list->byNode != NULL, -1);
    xmlSecAssert2(list->byName != NULL, -1);
    xmlSecAssert2(dataId != xmlSecKeyDataIdUnknown, -1);
    xmlSecAssert2(dataId->klassSize >= sizeof(xmlSecKeyDataKlass), -1);
    xmlSecAssert2(dataId->objSize >= sizeof(xmlSecKeyData), -1);
    xmlSecAssert2(dataId->name != NULL, -1);

    if(dataId->href != NULL) {
        ret = xmlSecIndexedKeyDataIdsIndexByHref(list, dataId);
        if(ret < 0) {
            xmlSecInternalError("xmlSecIndexedKeyDataIdsIndexByHref", xmlSecKeyDataIdGetName(dataId));
            return(-1);
        }
        hrefAdded = (ret == 1) ? 1 : 0;
    }
    if(dataId->dataNodeName != NULL) {
        ret = xmlSecIndexedKeyDataIdsIndexByNode(list, dataId);
        if(ret < 0) {
            xmlSecInternalError("xmlSecIndexedKeyDataIdsIndexByNode", xmlSecKeyDataIdGetName(dataId));
            /* drop the entries just added so the indexes stay in sync
             * with the set */
            xmlSecIndexedKeyDataIdsUndoIndexes(list, dataId, hrefAdded, 0, 0);
            return(-1);
        }
        nodeAdded = (ret == 1) ? 1 : 0;
    }
    ret = xmlSecIndexedKeyDataIdsIndexByName(list, dataId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecIndexedKeyDataIdsIndexByName", xmlSecKeyDataIdGetName(dataId));
        xmlSecIndexedKeyDataIdsUndoIndexes(list, dataId, hrefAdded, nodeAdded, 0);
        return(-1);
    }
    nameAdded = (ret == 1) ? 1 : 0;

    ret = xmlSecPtrHashSetAdd(&(list->set), (xmlSecPtr)dataId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrHashSetAdd", xmlSecKeyDataIdGetName(dataId));
        xmlSecIndexedKeyDataIdsUndoIndexes(list, dataId, hrefAdded, nodeAdded, nameAdded);
        return(-1);
    }
    /* ret == 0: the klass is already in the set; its href, node and name
     * entries were added (or were already present) with the first add, so
     * there is nothing to undo */
    return(0);
}

/**
 * @brief Looks up a key data klass in an enabled list by XML node name, namespace, and usage.
 * @details Uses the (dataNodeName, dataNodeNs) hash index instead of scanning
 * the list. A @p nodeNs of NULL only matches klasses with no XML node namespace.
 * A list whose index has not been created (for example a zeroed, never
 * initialized list) has no entries and reports no match.
 *
 * @param list the pointer to the enabled key data list.
 * @param nodeName the desired key data klass XML node name.
 * @param nodeNs the desired key data klass XML node namespace; if NULL, only
 * klasses with no XML node namespace are matched.
 * @param usage the desired key data usage.
 *
 * @return the key data klass if found and xmlSecKeyDataIdUnknown otherwise.
 */
static xmlSecKeyDataId
xmlSecIndexedKeyDataIdsFindByNode(
    xmlSecIndexedKeyDataIdsPtr list,
    const xmlChar* nodeName,
    const xmlChar* nodeNs,
    xmlSecKeyDataUsage usage
) {
    xmlSecKeyDataId dataId;

    xmlSecAssert2(list != NULL, xmlSecKeyDataIdUnknown);
    xmlSecAssert2(nodeName != NULL, xmlSecKeyDataIdUnknown);

    if(list->byNode == NULL) {
        return(xmlSecKeyDataIdUnknown);
    }

    dataId = (xmlSecKeyDataId)xmlHashLookup2(list->byNode, nodeName, nodeNs);
    if(dataId == xmlSecKeyDataIdUnknown) {
        return(xmlSecKeyDataIdUnknown);
    }
    if((usage & dataId->usage) == 0) {
        return(xmlSecKeyDataIdUnknown);
    }
    return(dataId);
}

/**
 * @brief Looks up a key data klass in an enabled list by href and usage.
 * @details Uses the href hash index instead of scanning the list.
 * A list whose index has not been created (for example a zeroed, never
 * initialized list) has no entries and reports no match.
 *
 * @param list the pointer to the enabled key data list.
 * @param href the desired key data klass href.
 * @param usage the desired key data usage.
 *
 * @return the key data klass if found and xmlSecKeyDataIdUnknown otherwise.
 */
static xmlSecKeyDataId
xmlSecIndexedKeyDataIdsFindByHref(
    xmlSecIndexedKeyDataIdsPtr list,
    const xmlChar* href,
    xmlSecKeyDataUsage usage
) {
    xmlSecKeyDataId dataId;

    xmlSecAssert2(list != NULL, xmlSecKeyDataIdUnknown);
    xmlSecAssert2(href != NULL, xmlSecKeyDataIdUnknown);

    if(list->byHref == NULL) {
        return(xmlSecKeyDataIdUnknown);
    }

    dataId = (xmlSecKeyDataId)xmlHashLookup(list->byHref, href);
    if(dataId == xmlSecKeyDataIdUnknown) {
        return(xmlSecKeyDataIdUnknown);
    }
    if((usage & dataId->usage) == 0) {
        return(xmlSecKeyDataIdUnknown);
    }
    return(dataId);
}

/**
 * @brief Looks up a key data klass in an indexed list by name and usage.
 * @details Uses the name hash index instead of scanning the list.
 * A list whose index has not been created (for example a zeroed, never
 * initialized list) has no entries and reports no match.
 *
 * @param list the pointer to the key data list.
 * @param name the desired key data klass name.
 * @param usage the desired key data usage.
 *
 * @return the key data klass if found and xmlSecKeyDataIdUnknown otherwise.
 */
static xmlSecKeyDataId
xmlSecIndexedKeyDataIdsFindByName(
    xmlSecIndexedKeyDataIdsPtr list,
    const xmlChar* name,
    xmlSecKeyDataUsage usage
) {
    xmlSecKeyDataId dataId;

    xmlSecAssert2(list != NULL, xmlSecKeyDataIdUnknown);
    xmlSecAssert2(name != NULL, xmlSecKeyDataIdUnknown);

    if(list->byName == NULL) {
        return(xmlSecKeyDataIdUnknown);
    }

    dataId = (xmlSecKeyDataId)xmlHashLookup(list->byName, name);
    if(dataId == xmlSecKeyDataIdUnknown) {
        return(xmlSecKeyDataIdUnknown);
    }
    if((usage & dataId->usage) == 0) {
        return(xmlSecKeyDataIdUnknown);
    }
    return(dataId);
}


/**
 * @brief Initializes the key data klasses.
 * @details Initializes the key data klasses. This function is called from the
 * #xmlSecInit function and the application should not call it directly.
 *
 * Note: in case of failure the key data registry is left uninitialized: the
 * lists allocated up to that point are finalized, so this state is recoverable
 * by calling this function again.
 *
 * This function is not thread safe: it initializes the global key data collections
 * without any synchronization and must not run concurrently with any other
 * use of key data (see the notes for the global key data collections).
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyDataIdsInit(void) {
    int ret;

    ret = xmlSecIndexedKeyDataIdsInitialize(&xmlSecAllKeyDataIds);
    if(ret < 0) {
        xmlSecInternalError("xmlSecIndexedKeyDataIdsInitialize(&xmlSecAllKeyDataIds)", NULL);
        return(-1);
    }

    ret = xmlSecIndexedKeyDataIdsInitialize(&xmlSecEnabledKeyDataIds);
    if(ret < 0) {
        xmlSecInternalError("xmlSecIndexedKeyDataIdsInitialize(&xmlSecEnabledKeyDataIds)", NULL);
        xmlSecIndexedKeyDataIdsFinalize(&xmlSecAllKeyDataIds);
        return(-1);
    }

    ret = xmlSecKeyDataIdsRegisterDefault();
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyDataIdsRegisterDefault", NULL);

        /* undo the sets and indexes initialization: xmlSecShutdown() does not run
         * when xmlSecInit() fails, so the set data arrays and the hash tables
         * would leak otherwise */
        xmlSecIndexedKeyDataIdsFinalize(&xmlSecEnabledKeyDataIds);
        xmlSecIndexedKeyDataIdsFinalize(&xmlSecAllKeyDataIds);
        return(-1);
    }

    return(0);
}

/**
 * @brief Shuts down the key data klasses.
 * @details Shuts down the key data klasses. This function is called from the
 * #xmlSecShutdown function and the application should not call it directly.
 *
 * This function is not thread safe: it frees the global key data collections and
 * must not be called while another thread uses key data (see the notes for the
 * global key data collections).
 */
void
xmlSecKeyDataIdsShutdown(void) {
    xmlSecIndexedKeyDataIdsFinalize(&xmlSecEnabledKeyDataIds);
    xmlSecIndexedKeyDataIdsFinalize(&xmlSecAllKeyDataIds);
}

/**
 * @brief Registers a key data klass in the global collection (enabled).
 * @details Registers @p id in the global collection of key data klasses and
 * enables this key data; the klass is added to the global "all" collection
 * and to the enabled collection, each indexed by href, by
 * (dataNodeName, dataNodeNs) and by name for lookups by href, by node or by
 * name. Both collections are keyed by the klass pointer, so registering the
 * same klass more than once is a no-op: the registry is shared by the whole
 * process and is never trimmed (there is no unregistration API), so an
 * application that registers its custom klasses every time it sets up a keys
 * manager must not grow the registry forever. The href, node name/namespace
 * and name must be unique among the registered klasses: registering a
 * different klass with an already registered href, node key or name fails
 * (regardless of usage) and leaves the registry unchanged.
 *
 * This function is not thread safe: it grows the global key data collections
 * without any synchronization and must not run concurrently with another
 * registration or with a thread reading the global collections (see the
 * notes for the global key data collections).
 *
 * @param id the key data klass.
 *
 * @return 0 on success or a negative value if an error occurs. If the add to
 * the enabled collection fails, the klass stays in the "all" collection only
 * — the same state #xmlSecKeyDataIdsRegisterDisabled() produces, so it is
 * not globally enabled — and the registration must be considered failed;
 * retrying it completes normally.
 */
int
xmlSecKeyDataIdsRegister(xmlSecKeyDataId id) {
    int ret;

    xmlSecAssert2(id != xmlSecKeyDataIdUnknown, -1);
    xmlSecAssert2(id->klassSize >= sizeof(xmlSecKeyDataKlass), -1);
    xmlSecAssert2(id->objSize >= sizeof(xmlSecKeyData), -1);
    xmlSecAssert2(id->name != NULL, -1);

    ret = xmlSecIndexedKeyDataIdsAdd(&xmlSecAllKeyDataIds, id);
    if(ret < 0) {
        xmlSecInternalError("xmlSecIndexedKeyDataIdsAdd(&xmlSecAllKeyDataIds)", xmlSecKeyDataIdGetName(id));
        return(-1);
    }

    /* the hash set has no removal: if this add fails, the klass stays in the
     * "all" collection only (the state #xmlSecKeyDataIdsRegisterDisabled()
     * produces); it is not globally enabled and the registration is reported
     * as failed (see the note above) */
    ret = xmlSecIndexedKeyDataIdsAdd(&xmlSecEnabledKeyDataIds, id);
    if(ret < 0) {
        xmlSecInternalError("xmlSecIndexedKeyDataIdsAdd(&xmlSecEnabledKeyDataIds)", xmlSecKeyDataIdGetName(id));
        return(-1);
    }

    return(0);
}

/**
 * @brief Registers a key data klass in the global collection (disabled).
 * @details Registers @p id in the global collection of key data klasses but
 * does NOT enable this key data: the klass is added to the global "all"
 * collection only (indexed by href, by (dataNodeName, dataNodeNs) and by name
 * for lookups by href, by node or by name), so the lookups report it but the
 * klass is not globally enabled: processing rejects it unless the application
 * explicitly enables it in the enabled key data of a KeyInfo processing
 * context (see #xmlSecKeyInfoCtxAddEnabledKeyData()). The collection is keyed
 * by the klass pointer, so registering the same klass more than once is a
 * no-op. Like #xmlSecKeyDataIdsRegister(), registering a different klass with
 * an already registered href, node key or name fails (regardless of usage).
 * This function registers a klass as disabled at registration time: it does
 * not remove a klass that is already registered (for example, by
 * #xmlSecKeyDataIdsRegister()) from the enabled collection.
 *
 * This function is not thread safe: it grows the global key data collections
 * without any synchronization and must not run concurrently with another
 * registration or with a thread reading the global collections (see the
 * notes for the global key data collections).
 *
 * @param id the key data klass.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyDataIdsRegisterDisabled(xmlSecKeyDataId id) {
    int ret;

    xmlSecAssert2(id != xmlSecKeyDataIdUnknown, -1);
    xmlSecAssert2(id->klassSize >= sizeof(xmlSecKeyDataKlass), -1);
    xmlSecAssert2(id->objSize >= sizeof(xmlSecKeyData), -1);
    xmlSecAssert2(id->name != NULL, -1);

    ret = xmlSecIndexedKeyDataIdsAdd(&xmlSecAllKeyDataIds, id);
    if(ret < 0) {
        xmlSecInternalError("xmlSecIndexedKeyDataIdsAdd(&xmlSecAllKeyDataIds)", xmlSecKeyDataIdGetName(id));
        return(-1);
    }

    return(0);
}

/**
 * @brief Looks up a global key data klass by XML node name, namespace, and usage.
 * @details Looks up a klass in the global collection of all registered klasses
 * (including klasses registered disabled) with the given @p nodeName, @p
 * nodeNs and @p usage, using the (dataNodeName, dataNodeNs) hash index built
 * by #xmlSecKeyDataIdsRegister() and #xmlSecKeyDataIdsRegisterDisabled()
 * instead of scanning the collection.
 *
 * This function is not thread safe (see the notes for the global key data
 * lists).
 *
 * @param nodeName the desired key data klass XML node name.
 * @param nodeNs the desired key data klass XML node namespace; if NULL, only
 * klasses with no XML node namespace are matched.
 * @param usage the desired key data usage.
 *
 * @return the key data klass if found and xmlSecKeyDataIdUnknown otherwise.
 */
xmlSecKeyDataId
xmlSecKeyDataIdsFindByNode(
    const xmlChar* nodeName,
    const xmlChar* nodeNs,
    xmlSecKeyDataUsage usage
) {
    return(xmlSecIndexedKeyDataIdsFindByNode(&xmlSecAllKeyDataIds, nodeName, nodeNs, usage));
}

/**
 * @brief Looks up a global key data klass by href and usage.
 * @details Looks up a klass in the global collection of all registered klasses
 * (including klasses registered disabled) with the given @p href and @p
 * usage, using the href hash index built by #xmlSecKeyDataIdsRegister() and
 * #xmlSecKeyDataIdsRegisterDisabled() instead of scanning the collection.
 * The enabled state is not part of this lookup: processing code checks it
 * separately via xmlSecKeyInfoCtxIsKeyDataEnabled() (which defers to
 * #xmlSecKeyDataIdsIsEnabled() when no local enabled key data set is
 * specified).
 * This function is not thread safe (see the notes for the global key data
 * lists).
 *
 * @param href the desired key data klass href.
 * @param usage the desired key data usage.
 *
 * @return the key data klass if found and xmlSecKeyDataIdUnknown otherwise.
 */
xmlSecKeyDataId
xmlSecKeyDataIdsFindByHref(
    const xmlChar* href,
    xmlSecKeyDataUsage usage
) {
    return(xmlSecIndexedKeyDataIdsFindByHref(&xmlSecAllKeyDataIds, href, usage));
}

/**
 * @brief Looks up a global key data klass by name and usage.
 * @details Looks up a klass in the global collection of all registered klasses
 * (including klasses registered disabled) with the given @p name and @p usage,
 * using the name hash index built by #xmlSecKeyDataIdsRegister() and
 * #xmlSecKeyDataIdsRegisterDisabled() instead of scanning the collection.
 * The enabled state is not part of this lookup (see #xmlSecKeyDataIdsIsEnabled()).
 *
 * Klass names are unique across the registered key data klasses (duplicate
 * registrations are rejected), and @p usage is checked against the klass found
 * by name (#xmlSecKeyDataIdUnknown is returned when the klass does not support
 * @p usage).
 *
 * This function is not thread safe (see the notes for the global key data
 * collections).
 *
 * @param name the desired key data klass name.
 * @param usage the desired key data usage.
 *
 * @return the key data klass if found and xmlSecKeyDataIdUnknown otherwise.
 */
xmlSecKeyDataId
xmlSecKeyDataIdsFindByName(
    const xmlChar* name,
    xmlSecKeyDataUsage usage
) {
    return(xmlSecIndexedKeyDataIdsFindByName(&xmlSecAllKeyDataIds, name, usage));
}

/**
 * @brief Checks whether a key data klass is globally enabled.
 * @details Returns 1 if @p id is enabled by default during the processing of
 * untrusted documents: registered klasses are enabled unless they were
 * registered with #xmlSecKeyDataIdsRegisterDisabled().
 *
 * Note: this function is not thread safe: it reads the process-wide registry
 * without synchronization (see the notes for the global key data collections).
 *
 * @param id the key data klass to check.
 *
 * @return 1 if the klass is globally enabled, 0 if it is not registered or disabled,
 * or a negative value if an error occurs.
 */
int
xmlSecKeyDataIdsIsEnabled(xmlSecKeyDataId id) {
    xmlSecAssert2(id != xmlSecKeyDataIdUnknown, -1);
    return(xmlSecPtrHashSetContains(&(xmlSecEnabledKeyDataIds.set), (xmlSecPtr)id));
}

/**
 * @brief Registers default key data klasses.
 * @details Registers default (implemented by XML Security Library)
 * key data klasses: &lt;dsig:KeyName/&gt; element processing klass,
 * &lt;dsig:KeyValue/&gt; element processing klass, ...
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyDataIdsRegisterDefault(void) {
    if(xmlSecKeyDataIdsRegister(xmlSecKeyDataNameId) < 0) {
        xmlSecInternalError("xmlSecKeyDataIdsRegister(xmlSecKeyDataNameId)", NULL);
        return(-1);
    }

    if(xmlSecKeyDataIdsRegister(xmlSecKeyDataRetrievalMethodId) < 0) {
        xmlSecInternalError("xmlSecKeyDataIdsRegister(xmlSecKeyDataRetrievalMethodId)", NULL);
        return(-1);
    }

    if(xmlSecKeyDataIdsRegister(xmlSecKeyDataKeyInfoReferenceId) < 0) {
        xmlSecInternalError("xmlSecKeyDataIdsRegister(xmlSecKeyDataKeyInfoReferenceId)", NULL);
        return(-1);
    }

#ifndef XMLSEC_NO_XMLENC
    if(xmlSecKeyDataIdsRegister(xmlSecKeyDataEncryptedKeyId) < 0) {
        xmlSecInternalError("xmlSecKeyDataIdsRegister(xmlSecKeyDataEncryptedKeyId)", NULL);
        return(-1);
    }
    if(xmlSecKeyDataIdsRegister(xmlSecKeyDataAgreementMethodId) < 0) {
        xmlSecInternalError("xmlSecKeyDataIdsRegister(xmlSecKeyDataAgreementMethodId)", NULL);
        return(-1);
    }
    if(xmlSecKeyDataIdsRegister(xmlSecKeyDataDerivedKeyId) < 0) {
        xmlSecInternalError("xmlSecKeyDataIdsRegister(xmlSecKeyDataDerivedKeyId)", NULL);
        return(-1);
    }

#endif /* XMLSEC_NO_XMLENC */

    /* KeyValue key data should not be used in production without understanding of the security risks */
    if(xmlSecKeyDataIdsRegisterDisabled(xmlSecKeyDataValueId) < 0) {
        xmlSecInternalError("xmlSecKeyDataIdsRegisterDisabled(xmlSecKeyDataValueId)", NULL);
        return(-1);
    }

    return(0);
}

/******************************************************************************
 *
 * xmlSecKeyDataKlass accessors
 *
 *****************************************************************************/

/**
 * @brief Gets the name of a key data klass.
 * @param klass the key data klass.
 * @return the key data klass name, or NULL if @p klass is
 * #xmlSecKeyDataIdUnknown. The returned string is owned by the klass
 * and must not be modified or freed.
 */
const xmlChar*
xmlSecKeyDataIdGetName(xmlSecKeyDataId klass) {
    return((klass != NULL) ? klass->name : NULL);
}

/**
 * @brief Gets the href of a key data klass.
 * @param klass the key data klass.
 * @return the key data klass href, or NULL if @p klass is
 * #xmlSecKeyDataIdUnknown or the klass has no href. The returned string
 * is owned by the klass and must not be modified or freed.
 */
const xmlChar*
xmlSecKeyDataIdGetHref(xmlSecKeyDataId klass) {
    return((klass != NULL) ? klass->href : NULL);
}

/******************************************************************************
 *
 * xmlSecKeyData functions
 *
 *****************************************************************************/
/**
 * @brief Gets the id (klass) of a key data object.
 * @param data the pointer to key data.
 * @return the key data id, or #xmlSecKeyDataIdUnknown if @p data is NULL.
 */
xmlSecKeyDataId
xmlSecKeyDataGetId(xmlSecKeyDataPtr data) {
    xmlSecAssert2(data != NULL, xmlSecKeyDataIdUnknown);

    return(data->id);
}

/**
 * @brief Allocates and initializes new key data of the specified type.
 * @details Allocates and initializes new key data of the specified type @p id.
 * Caller is responsible for destroying returned object with
 * #xmlSecKeyDataDestroy function.
 * @param id the data id.
 *
 * @return the pointer to newly allocated key data structure
 * or NULL if an error occurs.
 */
xmlSecKeyDataPtr
xmlSecKeyDataCreate(xmlSecKeyDataId id) {
    xmlSecKeyDataPtr data;
    int ret;

    xmlSecAssert2(id != NULL, NULL);
    xmlSecAssert2(id->klassSize >= sizeof(xmlSecKeyDataKlass), NULL);
    xmlSecAssert2(id->objSize >= sizeof(xmlSecKeyData), NULL);
    xmlSecAssert2(id->name != NULL, NULL);

    /* Allocate a new xmlSecKeyData and fill the fields. */
    data = (xmlSecKeyDataPtr)xmlMalloc(id->objSize);
    if(data == NULL) {
        xmlSecMallocError(id->objSize,
                          xmlSecKeyDataIdGetName(id));
        return(NULL);
    }
    memset(data, 0, id->objSize);
    data->id = id;

    if(id->initialize != NULL) {
        ret = (id->initialize)(data);
        if(ret < 0) {
            xmlSecInternalError("id->initialize",
                                xmlSecKeyDataIdGetName(id));
            xmlSecKeyDataDestroy(data);
            return(NULL);
        }
    }

    return(data);
}

/**
 * @brief Creates a duplicate of the given key data.
 * @details Creates a duplicate of the given @p data. Caller is responsible for
 * destroying returned object with #xmlSecKeyDataDestroy function.
 * @param data the pointer to the key data.
 *
 * @return the pointer to newly allocated key data structure
 * or NULL if an error occurs.
 */
xmlSecKeyDataPtr
xmlSecKeyDataDuplicate(xmlSecKeyDataPtr data) {
    xmlSecKeyDataPtr newData;
    int ret;

    xmlSecAssert2(xmlSecKeyDataIsValid(data), NULL);
    xmlSecAssert2(data->id->duplicate != NULL, NULL);

    newData = xmlSecKeyDataCreate(data->id);
    if(newData == NULL) {
        xmlSecInternalError("xmlSecKeyDataCreate",
                            xmlSecKeyDataGetName(data));
        return(NULL);
    }

    ret = (data->id->duplicate)(newData, data);
    if(ret < 0) {
        xmlSecInternalError("id->duplicate",
                            xmlSecKeyDataGetName(data));
        xmlSecKeyDataDestroy(newData);
        return(NULL);
    }

    return(newData);
}

/**
 * @brief Destroys the data and frees all allocated memory.
 * @param data the pointer to the key data.
 */
void
xmlSecKeyDataDestroy(xmlSecKeyDataPtr data) {
    xmlSecSize objSize;

    xmlSecAssert(xmlSecKeyDataIsValid(data));
    xmlSecAssert(data->id->objSize > 0);

    /* cache the size before finalize() runs: a finalize() that clears or frees
     * anything reachable through data->id would otherwise turn the zeroization
     * below into a NULL dereference or a cleanse with a bogus size */
    objSize = data->id->objSize;
    if(data->id->finalize != NULL) {
        (data->id->finalize)(data);
    }
    xmlSecMemCleanse(data, objSize);
    xmlFree(data);
}


/**
 * @brief Reads key data from an XML node into a key.
 * @details Reads the key data of klass @p id from XML @p node and adds it to @p key.
 * @param id the data klass.
 * @param key the destination key.
 * @param node the pointer to an XML node.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecKeyDataXmlRead(
    xmlSecKeyDataId id,
    xmlSecKeyPtr key,
    xmlNodePtr node,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlSecAssert2(id != NULL, -1);
    xmlSecAssert2(id->klassSize >= sizeof(xmlSecKeyDataKlass), -1);
    xmlSecAssert2(id->objSize >= sizeof(xmlSecKeyData), -1);
    xmlSecAssert2(id->name != NULL, -1);
    xmlSecAssert2(id->xmlRead != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    return((id->xmlRead)(id, key, node, keyInfoCtx));
}

/**
 * @brief Writes key data from a key into an XML node.
 * @details Writes the key data of klass @p id from @p key to an XML @p node.
 * @param id the data klass.
 * @param key the source key.
 * @param node the pointer to an XML node.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecKeyDataXmlWrite(
    xmlSecKeyDataId id,
    xmlSecKeyPtr key,
    xmlNodePtr node,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlSecAssert2(id != NULL, -1);
    xmlSecAssert2(id->klassSize >= sizeof(xmlSecKeyDataKlass), -1);
    xmlSecAssert2(id->objSize >= sizeof(xmlSecKeyData), -1);
    xmlSecAssert2(id->name != NULL, -1);
    xmlSecAssert2(id->xmlWrite != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    return((id->xmlWrite)(id, key, node, keyInfoCtx));
}

/**
 * @brief Reads key data from a binary buffer into a key.
 * @details Reads the key data of klass @p id from binary buffer @p buf to @p key.
 * @param id the data klass.
 * @param key the destination key.
 * @param buf the input binary buffer.
 * @param bufSize the input buffer size.
 * @param keyInfoCtx the &lt;dsig:KeyInfo/&gt; node processing context.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyDataBinRead(
    xmlSecKeyDataId id,
    xmlSecKeyPtr key,
    const xmlSecByte* buf,
    xmlSecSize bufSize,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlSecAssert2(id != NULL, -1);
    xmlSecAssert2(id->klassSize >= sizeof(xmlSecKeyDataKlass), -1);
    xmlSecAssert2(id->objSize >= sizeof(xmlSecKeyData), -1);
    xmlSecAssert2(id->name != NULL, -1);
    xmlSecAssert2(id->binRead != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    return((id->binRead)(id, key, buf, bufSize, keyInfoCtx));
}

/**
 * @brief Writes key data from a key into a binary buffer.
 * @details Writes the key data of klass @p id from the @p key to a binary buffer.
 * On success, the library allocates the output buffer @p buf and the caller
 * is responsible for freeing it.
 * @param id the data klass.
 * @param key the source key.
 * @param buf the output binary buffer (allocated by the library; the caller must free it).
 * @param bufSize the output buffer size.
 * @param keyInfoCtx the &lt;dsig:KeyInfo/&gt; node processing context.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyDataBinWrite(
    xmlSecKeyDataId id,
    xmlSecKeyPtr key,
    xmlSecByte** buf,
    xmlSecSize* bufSize,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlSecAssert2(id != NULL, -1);
    xmlSecAssert2(id->klassSize >= sizeof(xmlSecKeyDataKlass), -1);
    xmlSecAssert2(id->objSize >= sizeof(xmlSecKeyData), -1);
    xmlSecAssert2(id->name != NULL, -1);
    xmlSecAssert2(id->binWrite != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(bufSize != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    return((id->binWrite)(id, key, buf, bufSize, keyInfoCtx));
}

/**
 * @brief Generates new key data of given size and type.
 * @param data the pointer to key data.
 * @param sizeBits the desired key data size (in bits).
 * @param type the desired key data type.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecKeyDataGenerate(
    xmlSecKeyDataPtr data,
    xmlSecSize sizeBits,
    xmlSecKeyDataType type
) {
    int ret;

    xmlSecAssert2(xmlSecKeyDataIsValid(data), -1);
    xmlSecAssert2(data->id->generate != NULL, -1);

    /* generate data */
    ret = data->id->generate(data, sizeBits, type);
    if(ret < 0) {
        xmlSecInternalError2("id->generate", xmlSecKeyDataGetName(data),
            "sizeBits=" XMLSEC_SIZE_FMT, sizeBits);
        return(-1);
    }
    return(0);
}

/**
 * @brief Gets key data type.
 * @param data the pointer to key data.
 *
 * @return key data type.
 */
xmlSecKeyDataType
xmlSecKeyDataGetType(xmlSecKeyDataPtr data) {
    xmlSecAssert2(xmlSecKeyDataIsValid(data), xmlSecKeyDataTypeUnknown);
    return(data->id->getType != NULL ? data->id->getType(data) : xmlSecKeyDataTypeUnknown);
}

/**
 * @brief Gets key data size (in bits).
 * @param data the pointer to key data.
 *
 * @return key data size (in bits).
 */
xmlSecSize
xmlSecKeyDataGetSize(xmlSecKeyDataPtr data) {
    xmlSecAssert2(xmlSecKeyDataIsValid(data), 0);
    return(data->id->getSize != NULL ? data->id->getSize(data) : 0);
}

/**
 * @brief DEPRECATED. Gets key data identifier string.
 * @details The key data identifier method is deprecated and never called: this
 * function always logs a "feature is not implemented" error and returns NULL.
 * @param data the pointer to key data.
 *
 * @return NULL always.
 */
const xmlChar*
xmlSecKeyDataGetIdentifier(xmlSecKeyDataPtr data) {
    xmlSecAssert2(xmlSecKeyDataIsValid(data), NULL);
    xmlSecNotImplementedError("Key data identifier method is deprecated");
    return(NULL);
}

/**
 * @brief Prints key data debug info.
 * @details The klass debugDump method is optional: if the klass does not provide
 * one, a placeholder message is printed instead of aborting.
 * @param data the pointer to key data.
 * @param output the pointer to output FILE.
 */
void
xmlSecKeyDataDebugDump(xmlSecKeyDataPtr data, FILE *output) {
    xmlSecAssert(xmlSecKeyDataIsValid(data));
    xmlSecAssert(output != NULL);

    if(data->id->debugDump != NULL) {
        data->id->debugDump(data, output);
    } else {
        fprintf(output, "=== key data \"%s\": debug dump is not available\n",
            (const char*)((data->id->name != NULL) ? data->id->name : BAD_CAST "unknown"));
    }
}

/**
 * @brief Prints key data debug info in XML format.
 * @details The klass debugXmlDump method is optional: if the klass does not provide
 * one, a placeholder message is printed instead of aborting.
 * @param data the pointer to key data.
 * @param output the pointer to output FILE.
 */
void
xmlSecKeyDataDebugXmlDump(xmlSecKeyDataPtr data, FILE *output) {
    xmlSecAssert(xmlSecKeyDataIsValid(data));
    xmlSecAssert(output != NULL);

    if(data->id->debugXmlDump != NULL) {
        data->id->debugXmlDump(data, output);
    } else {
        /* keep the placeholder well-formed XML: escape the klass name the same way
         * the rest of the XML debug output does (see xmlSecKeyDataIdListDebugXmlDump);
         * xmlSecPrintXmlString() reports any failure itself */
        fputs("<!-- key data \"", output);
        xmlSecPrintXmlString(output, (data->id->name != NULL) ? data->id->name : BAD_CAST "unknown");
        fputs("\": debug xml dump is not available -->\n", output);
    }
}

/******************************************************************************
 *
 * Keys Data list
 *
 *****************************************************************************/
/* the list calls these through the xmlSecPtr*ItemMethod types, see xmlSecKeyDataListDuplicateItem()
 * and xmlSecKeyDataListDestroyItem() */
static xmlSecPtr
xmlSecKeyDataListDuplicateItem(xmlSecPtr ptr) {
    return(xmlSecKeyDataDuplicate((xmlSecKeyDataPtr)ptr));
}

static void
xmlSecKeyDataListDestroyItem(xmlSecPtr ptr) {
    xmlSecKeyDataDestroy((xmlSecKeyDataPtr)ptr);
}

static void
xmlSecKeyDataListDebugDumpItem(xmlSecPtr ptr, FILE* output) {
    xmlSecKeyDataDebugDump((xmlSecKeyDataPtr)ptr, output);
}

static void
xmlSecKeyDataListDebugXmlDumpItem(xmlSecPtr ptr, FILE* output) {
    xmlSecKeyDataDebugXmlDump((xmlSecKeyDataPtr)ptr, output);
}

static xmlSecPtrListKlass xmlSecKeyDataListKlass = {
    BAD_CAST "key-data-list",
    xmlSecKeyDataListDuplicateItem,                             /* xmlSecPtrDuplicateItemMethod duplicateItem; */
    xmlSecKeyDataListDestroyItem,                               /* xmlSecPtrDestroyItemMethod destroyItem; */
    xmlSecKeyDataListDebugDumpItem,                             /* xmlSecPtrDebugDumpItemMethod debugDumpItem; */
    xmlSecKeyDataListDebugXmlDumpItem,                          /* xmlSecPtrDebugDumpItemMethod debugXmlDumpItem; */
};

/**
 * @brief The key data list klass.
 *
 * @return pointer to the key data list klass.
 */
xmlSecPtrListId
xmlSecKeyDataListGetKlass(void) {
    return(&xmlSecKeyDataListKlass);
}


/******************************************************************************
 *
 * Keys Data Ids list
 *
 *****************************************************************************/
static xmlSecPtrListKlass xmlSecKeyDataIdListKlass = {
    BAD_CAST "key-data-ids-list",
    NULL,                                                       /* xmlSecPtrDuplicateItemMethod duplicateItem; */
    NULL,                                                       /* xmlSecPtrDestroyItemMethod destroyItem; */
    NULL,                                                       /* xmlSecPtrDebugDumpItemMethod debugDumpItem; */
    NULL,                                                       /* xmlSecPtrDebugDumpItemMethod debugXmlDumpItem; */
};

/**
 * @brief The key data id list klass.
 *
 * @return pointer to the key data id list klass.
 */
xmlSecPtrListId
xmlSecKeyDataIdListGetKlass(void) {
    return(&xmlSecKeyDataIdListKlass);
}

/**
 * @brief Deprecated. Looks up @p dataId in @p list.
 * @param list the pointer to key data ids list.
 * @param dataId the key data klass.
 *
 * @return 1 if @p dataId is found in the @p list, 0 if not and a negative
 * value if an error occurs.
 */
int
xmlSecKeyDataIdListFind(xmlSecPtrListPtr list, xmlSecKeyDataId dataId) {
    xmlSecSize i, size;

    xmlSecAssert2(xmlSecPtrListCheckId(list, xmlSecKeyDataIdListId), -1);
    xmlSecAssert2(dataId != NULL, -1);

    size = xmlSecPtrListGetSize(list);
    for(i = 0; i < size; ++i) {
        if((xmlSecKeyDataId)xmlSecPtrListGetItem(list, i) == dataId) {
            return(1);
        }
    }
    return(0);
}

/**
 * @brief Deprecated. Looks up a key data klass by XML node name, namespace, and usage.
 * @details Deprecated. Looks up data klass in the list with given @p nodeName, @p nodeNs and
 * @p usage in the @p list.
 * @param list the pointer to key data ids list.
 * @param nodeName the desired key data klass XML node name.
 * @param nodeNs the desired key data klass XML node namespace; if NULL, only
 * klasses with no XML node namespace are matched.
 * @param usage the desired key data usage.
 *
 * @return the key data klass if found and xmlSecKeyDataIdUnknown otherwise.
 */
xmlSecKeyDataId
xmlSecKeyDataIdListFindByNode(
    xmlSecPtrListPtr list,
    const xmlChar* nodeName,
    const xmlChar* nodeNs,
    xmlSecKeyDataUsage usage
) {
    xmlSecKeyDataId dataId;
    xmlSecSize ii, size;

    xmlSecAssert2(xmlSecPtrListCheckId(list, xmlSecKeyDataIdListId), xmlSecKeyDataIdUnknown);
    xmlSecAssert2(nodeName != NULL, xmlSecKeyDataIdUnknown);

    size = xmlSecPtrListGetSize(list);
    for(ii = 0; ii < size; ++ii) {
        dataId = (xmlSecKeyDataId)xmlSecPtrListGetItem(list, ii);
        /* a NULL entry means the ids list is corrupted */
        xmlSecAssert2(dataId != xmlSecKeyDataIdUnknown, xmlSecKeyDataIdUnknown);

        /* klasses without an XML node name can never match a document node */
        if(dataId->dataNodeName == NULL) {
            continue;
        }

        if(((usage & dataId->usage) != 0) &&
           xmlStrEqual(nodeName, dataId->dataNodeName) &&
           ((nodeNs == NULL && dataId->dataNodeNs == NULL) ||
            xmlStrEqual(nodeNs, dataId->dataNodeNs))) {

            return(dataId);
        }
    }
    return(xmlSecKeyDataIdUnknown);
}

/**
 * @brief Deprecated. Looks up a key data klass by href and usage.
 * @details Deprecated. Looks up data klass in the list with given @p href and @p usage in @p list.
 * @param list the pointer to key data ids list.
 * @param href the desired key data klass href.
 * @param usage the desired key data usage.
 *
 * @return the key data klass if found and xmlSecKeyDataIdUnknown otherwise.
 */
xmlSecKeyDataId
xmlSecKeyDataIdListFindByHref(
    xmlSecPtrListPtr list,
    const xmlChar* href,
    xmlSecKeyDataUsage usage
) {
    xmlSecKeyDataId dataId;
    xmlSecSize ii, size;

    xmlSecAssert2(xmlSecPtrListCheckId(list, xmlSecKeyDataIdListId), xmlSecKeyDataIdUnknown);
    xmlSecAssert2(href != NULL, xmlSecKeyDataIdUnknown);

    size = xmlSecPtrListGetSize(list);
    for(ii = 0; ii < size; ++ii) {
        dataId = (xmlSecKeyDataId)xmlSecPtrListGetItem(list, ii);
        xmlSecAssert2(dataId != xmlSecKeyDataIdUnknown, xmlSecKeyDataIdUnknown);

        if(((usage & dataId->usage) != 0) && (dataId->href != NULL) &&
           xmlStrEqual(href, dataId->href)) {

            return(dataId);
        }
    }
    return(xmlSecKeyDataIdUnknown);
}

/**
 * @brief Looks up a key data klass by name and usage.
 * @details Looks up data klass in the list with given @p name and @p usage in @p list.
 * @param list the pointer to key data ids list.
 * @param name the desired key data klass name.
 * @param usage the desired key data usage.
 *
 * @return the key data klass if found and xmlSecKeyDataIdUnknown otherwise.
 */
xmlSecKeyDataId
xmlSecKeyDataIdListFindByName(
    xmlSecPtrListPtr list,
    const xmlChar* name,
    xmlSecKeyDataUsage usage
) {
    xmlSecKeyDataId dataId;
    xmlSecSize ii, size;

    xmlSecAssert2(xmlSecPtrListCheckId(list, xmlSecKeyDataIdListId), xmlSecKeyDataIdUnknown);
    xmlSecAssert2(name != NULL, xmlSecKeyDataIdUnknown);

    size = xmlSecPtrListGetSize(list);
    for(ii = 0; ii < size; ++ii) {
        dataId = (xmlSecKeyDataId)xmlSecPtrListGetItem(list, ii);
        xmlSecAssert2(dataId != xmlSecKeyDataIdUnknown, xmlSecKeyDataIdUnknown);

        /* check usage */
        if((usage & dataId->usage) == 0) {
            continue;
        }

        /* check name */
        if(dataId->name == NULL) {
            continue;
        }
        if(!xmlStrEqual(name, dataId->name)) {
            continue;
        }

        /* found it! */
        return(dataId);
    }

    /* no luck */
    return(xmlSecKeyDataIdUnknown);
}

/**
 * @brief Prints key data ID list debug information.
 * @details Prints key data ID list debug information to @p output.
 * @param list the pointer to key data ids list.
 * @param output the pointer to output FILE.
 */
void
xmlSecKeyDataIdListDebugDump(xmlSecPtrListPtr list, FILE* output) {
    xmlSecKeyDataId dataId;
    xmlSecSize ii, size;

    xmlSecAssert(xmlSecPtrListCheckId(list, xmlSecKeyDataIdListId));
    xmlSecAssert(output != NULL);

    size = xmlSecPtrListGetSize(list);
    for(ii = 0; ii < size; ++ii) {
        dataId = (xmlSecKeyDataId)xmlSecPtrListGetItem(list, ii);
        xmlSecAssert(dataId != NULL);
        xmlSecAssert(dataId->name != NULL);

        if(ii > 0) {
            fprintf(output, ",\"%s\"", (const char*)dataId->name);
        } else {
            fprintf(output, "\"%s\"", (const char*)dataId->name);
        }
    }
    fprintf(output, "\n");
}

/**
 * @brief Prints key data ID list debug information in XML format.
 * @details Prints key data ID list debug information to @p output in XML format.
 * @param list the pointer to key data ids list.
 * @param output the pointer to output FILE.
 */
void
xmlSecKeyDataIdListDebugXmlDump(xmlSecPtrListPtr list, FILE* output) {
    xmlSecKeyDataId dataId;
    xmlSecSize ii, size;

    xmlSecAssert(xmlSecPtrListCheckId(list, xmlSecKeyDataIdListId));
    xmlSecAssert(output != NULL);

    fprintf(output, "<KeyDataIdsList>\n");
    size = xmlSecPtrListGetSize(list);
    for(ii = 0; ii < size; ++ii) {
        dataId = (xmlSecKeyDataId)xmlSecPtrListGetItem(list, ii);
        xmlSecAssert(dataId != NULL);
        xmlSecAssert(dataId->name != NULL);

        fprintf(output, "<DataId name=\"");
        xmlSecPrintXmlString(output, dataId->name);
        fprintf(output, "\"/>");
    }
    fprintf(output, "</KeyDataIdsList>\n");
}

/**
 * @brief Sets global flag to import keys to persistent storage.
 * @details Sets global flag to import keys to persistent storage (MSCrypto and MSCNG).
 * Also see PKCS12_NO_PERSIST_KEY.
 *
 * Note that this flag is process-wide mutable state shared by all threads and is
 * not protected by any synchronization; it should only be set before any key
 * import operations begin. Once set, the flag can only ever be 1: there is no
 * function to clear it back to 0.
 *
 */
void
xmlSecImportSetPersistKey(void) {
    xmlSecImportPersistKey = 1;
}

/**
 * @brief Gets global flag for importing keys to persistent storage.
 * @details Gets global flag to import keys to persistent storage (MSCrypto and MSCNG).
 * Also see PKCS12_NO_PERSIST_KEY.
 *
 * The value is process-wide mutable state (see #xmlSecImportSetPersistKey) and is
 * not protected by any synchronization.
 *
 * @return 1 if keys should be imported into persistent storage and 0 otherwise.
 */
int
xmlSecImportGetPersistKey(void) {
    return(xmlSecImportPersistKey);
}
