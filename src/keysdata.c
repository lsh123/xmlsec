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

#include <string.h>

#include <libxml/tree.h>
#include <libxml/hash.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/keys.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/errors.h>
#include <xmlsec/private/keydata.h>

/******************************************************************************
 *
 * Global xmlSecKeyDataIds list functions
 *
 *****************************************************************************/
/* These lists hold raw pointers to key data klass structs owned by xmlsec
 * itself and by dynamically loaded crypto backends. When a backend module is unloaded,
 * the pointers become dangling: there is no unregister API (no
 * xmlSecKeyDataIdsUnregister() exists) that could purge a backend's klasses, so
 * xmlSecCryptoDLUnloadLibrary() cannot clean up after itself and any later key
 * data lookup (by name, href or node) would dereference unmapped memory. A
 * backend that has registered klasses must therefore not be unloaded; a proper
 * fix (an unregister entry point or owner/generation tags that invalidate the
 * entries) would require a new public API and is deferred.
 *
 * The lists below (and the enabled-list hash indexes built from them) are plain
 * mutable state that is read and written without any synchronization, so
 * xmlSecKeyDataIdsRegister(), xmlSecKeyDataIdsRegisterDisabled(),
 * xmlSecKeyDataIdsGet(), xmlSecKeyDataIdsGetEnabled(),
 * xmlSecKeyDataIdsFindEnabledByNode() and xmlSecKeyDataIdsFindEnabledByHref()
 * are NOT thread-safe: adding an item grows the list (realloc) and a concurrent
 * reader may walk a freed array or see an inconsistent item count. Registration is not confined to xmlSecInit(): crypto backend
 * loading (xmlSecCryptoDLLoadLibrary()) registers klasses at run time. Applications must
 * serialize these calls and complete all registrations before starting threads that use
 * key data. The xmlSecImportPersistKey flag below is likewise unsynchronized
 * process-wide state: set it before any key import begins and do not change it
 * concurrently with imports (see xmlSecImportSetPersistKey()). */
#ifndef XMLSEC_ENABLED_KEY_DATA_IDS_HASH_SIZE
#define XMLSEC_ENABLED_KEY_DATA_IDS_HASH_SIZE 32
#endif /* XMLSEC_ENABLED_KEY_DATA_IDS_HASH_SIZE */

static xmlSecPtrList xmlSecAllKeyDataIds;
static xmlSecEnabledKeyDataList xmlSecEnabledKeyDataIds;
static int xmlSecImportPersistKey = 0;

/**
 * @brief Gets global registered key data klasses list.
 *
 * Note: the returned list is owned by the library and is intended for read-only
 * access; adding, replacing or removing items can corrupt the key data registry.
 *
 * Limitation: there is no way to unregister a klass from this list; unloading a
 * crypto backend leaves dangling pointers in it (see the notes for the global
 * key data lists).
 *
 * The list is not synchronized with #xmlSecKeyDataIdsRegister() or
 * #xmlSecKeyDataIdsRegisterDisabled(): walking it while another thread registers
 * a key data klass (e.g. while loading a crypto backend) is a data race
 * (see the notes for the global key data lists).
 *
 * @return the pointer to list of all registered key data klasses.
 */
xmlSecPtrListPtr
xmlSecKeyDataIdsGet(void) {
    return(&xmlSecAllKeyDataIds);
}

/**
 * @brief Gets global enabled key data klasses.
 *
 * @details Returns the NULL terminated list of enabled klasses in addition order.
 * The caller is responsible for deallocating the returned array with xmlFree()
 * function.
 *
 * Limitation: there is no way to unregister a klass from this list; unloading a
 * crypto backend leaves dangling pointers in it (see the notes for the global
 * key data lists).
 *
 * @return the pointer to the NULL terminated array of enabled key data ids,
 * or NULL if an error occurs.
 */
xmlSecKeyDataId*
xmlSecKeyDataIdsGetEnabled(void) {
    return(xmlSecEnabledKeyDataListGetIds(&(xmlSecEnabledKeyDataIds)));
}

/******************************************************************************
 *
 * xmlSecEnabledKeyDataList functions
 *
 *****************************************************************************/
/* Both href and the (dataNodeName, dataNodeNs) pair are unique among the
 * klasses in an enabled list, so each hash entry holds a single klass and
 * the first klass added for a key keeps the entry, matching the first-match
 * order of a linear scan of the list. The hash payloads are borrowed
 * pointers owned by the klasses themselves and are not freed separately.
 * Klasses with no href or no dataNodeName are not present in the
 * corresponding index. */
static int
xmlSecEnabledKeyDataListCreateIndexes(xmlSecEnabledKeyDataListPtr list) {
    xmlSecAssert2(list != NULL, -1);
    xmlSecAssert2(list->byHref == NULL, -1);
    xmlSecAssert2(list->byNode == NULL, -1);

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
    return(0);
}

static void
xmlSecEnabledKeyDataListFreeIndexes(xmlSecEnabledKeyDataListPtr list) {
    if(list->byHref != NULL) {
        xmlHashFree(list->byHref, NULL);
        list->byHref = NULL;
    }
    if(list->byNode != NULL) {
        xmlHashFree(list->byNode, NULL);
        list->byNode = NULL;
    }
}

/* returns 1 if the id was added to the index, 0 if the id was already present,
 * and a negative value if an error occurs */
static int
xmlSecEnabledKeyDataListIndexByHref(xmlSecEnabledKeyDataListPtr list, xmlSecKeyDataId id) {
    int ret;

    xmlSecAssert2(list != NULL, -1);
    xmlSecAssert2(id != xmlSecKeyDataIdUnknown, -1);
    xmlSecAssert2(id->href != NULL, -1);
    xmlSecAssert2(list->byHref != NULL, -1);

    if(xmlHashLookup(list->byHref, id->href) != NULL) {
        /* already present, do not overwrite */
        return(0);
    }
    ret = xmlHashAddEntry(list->byHref, id->href, (void*)id);
    if(ret < 0) {
        xmlSecXmlError("xmlHashAddEntry", xmlSecKeyDataKlassGetName(id));
        return(-1);
    }
    return(1);
}

/* returns 1 if the id was added to the index, 0 if the id was already present,
 * and a negative value if an error occurs */
static int
xmlSecEnabledKeyDataListIndexByNode(xmlSecEnabledKeyDataListPtr list, xmlSecKeyDataId id) {
    int ret;

    xmlSecAssert2(list != NULL, -1);
    xmlSecAssert2(id != xmlSecKeyDataIdUnknown, -1);
    xmlSecAssert2(id->dataNodeName != NULL, -1);
    xmlSecAssert2(list->byNode != NULL, -1);

    if(xmlHashLookup2(list->byNode, id->dataNodeName, id->dataNodeNs) != NULL) {
        /* already present, do not overwrite */
        return(0);
    }
    ret = xmlHashAddEntry2(list->byNode, id->dataNodeName, id->dataNodeNs, (void*)id);
    if(ret < 0) {
        xmlSecXmlError("xmlHashAddEntry2", xmlSecKeyDataKlassGetName(id));
        return(-1);
    }
    return(1);
}

/**
 * @brief Initializes an enabled key data list.
 * @details Initializes @p list (its underlying list and both lookup indexes).
 * On failure everything initialized before the error is cleaned up and the
 * caller does not need to call #xmlSecEnabledKeyDataListFinalize().
 *
 * @param list the pointer to the enabled key data list.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecEnabledKeyDataListInitialize(xmlSecEnabledKeyDataListPtr list) {
    int ret;

    xmlSecAssert2(list != NULL, -1);
    xmlSecAssert2(list->byHref == NULL, -1);
    xmlSecAssert2(list->byNode == NULL, -1);

    memset(list, 0, sizeof(xmlSecEnabledKeyDataList));

    ret = xmlSecPtrListInitialize(&(list->list), xmlSecKeyDataIdListId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListInitialize", NULL);
        return(-1);
    }
    ret = xmlSecEnabledKeyDataListCreateIndexes(list);
    if(ret < 0) {
        xmlSecInternalError("xmlSecEnabledKeyDataListCreateIndexes", NULL);
        xmlSecPtrListFinalize(&(list->list));
        return(-1);
    }
    return(0);
}

/**
 * @brief Finalizes an enabled key data list.
 * @details Frees both lookup indexes and the underlying list. The list must
 * have been initialized with #xmlSecEnabledKeyDataListInitialize().
 *
 * @param list the pointer to the enabled key data list.
 */
void
xmlSecEnabledKeyDataListFinalize(xmlSecEnabledKeyDataListPtr list) {
    xmlSecAssert(list != NULL);

    xmlSecEnabledKeyDataListFreeIndexes(list);
    xmlSecPtrListFinalize(&(list->list));
}

/**
 * @brief Adds a key data klass to an enabled key data list.
 * @details Adds @p dataId to the underlying list and indexes it by href and
 * by (dataNodeName, dataNodeNs). The first klass added for a key keeps the
 * index entry, matching the first-match order of a linear scan.
 *
 * @param list the pointer to the enabled key data list.
 * @param dataId the key data klass.
 *
 * @return 0 on success or a negative value if an error occurs (on failure
 * the list and its indexes are unchanged).
 */
int
xmlSecEnabledKeyDataListAdd(xmlSecEnabledKeyDataListPtr list, xmlSecKeyDataId dataId) {
    int ret;
    int hrefAdded = 0;
    int nodeAdded = 0;

    xmlSecAssert2(list != NULL, -1);
    xmlSecAssert2(xmlSecPtrListCheckId(&(list->list), xmlSecKeyDataIdListId), -1);
    xmlSecAssert2(list->byHref != NULL, -1);
    xmlSecAssert2(list->byNode != NULL, -1);
    xmlSecAssert2(dataId != xmlSecKeyDataIdUnknown, -1);
    xmlSecAssert2(dataId->klassSize >= sizeof(xmlSecKeyDataKlass), -1);
    xmlSecAssert2(dataId->objSize >= sizeof(xmlSecKeyData), -1);
    xmlSecAssert2(dataId->name != NULL, -1);

    if(dataId->href != NULL) {
        ret = xmlSecEnabledKeyDataListIndexByHref(list, dataId);
        if(ret < 0) {
            xmlSecInternalError("xmlSecEnabledKeyDataListIndexByHref", xmlSecKeyDataKlassGetName(dataId));
            return(-1);
        }
        hrefAdded = (ret == 1) ? 1 : 0;
    }
    if(dataId->dataNodeName != NULL) {
        ret = xmlSecEnabledKeyDataListIndexByNode(list, dataId);
        if(ret < 0) {
            xmlSecInternalError("xmlSecEnabledKeyDataListIndexByNode", xmlSecKeyDataKlassGetName(dataId));
            if(hrefAdded == 1) {
                /* drop the href entry just added so the indexes stay in
                 * sync with the list */
                (void)xmlHashRemoveEntry(list->byHref, dataId->href, NULL);
            }
            return(-1);
        }
        nodeAdded = (ret == 1) ? 1 : 0;
    }

    ret = xmlSecPtrListAdd(&(list->list), (xmlSecPtr)dataId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListAdd", xmlSecKeyDataKlassGetName(dataId));
        if(hrefAdded == 1) {
            (void)xmlHashRemoveEntry(list->byHref, dataId->href, NULL);
        }
        if(nodeAdded == 1) {
            (void)xmlHashRemoveEntry2(list->byNode, dataId->dataNodeName, dataId->dataNodeNs, NULL);
        }
        return(-1);
    }
    return(0);
}

/**
 * @brief Empties an enabled key data list.
 * @details Removes all klasses from the underlying list and clears both
 * lookup indexes; the list stays initialized and ready for new entries.
 *
 * @param list the pointer to the enabled key data list.
 *
 * @return 0 on success or a negative value if an error occurs (on failure the
 * state of the list is undefined and the list should not be used).
 */
int
xmlSecEnabledKeyDataListClear(xmlSecEnabledKeyDataListPtr list) {
    int ret;

    xmlSecAssert2(list != NULL, -1);
    xmlSecAssert2(xmlSecPtrListCheckId(&(list->list), xmlSecKeyDataIdListId), -1);
    xmlSecAssert2(list->byHref != NULL, -1);
    xmlSecAssert2(list->byNode != NULL, -1);

    xmlSecPtrListEmpty(&(list->list));
    xmlSecEnabledKeyDataListFreeIndexes(list);

    ret = xmlSecEnabledKeyDataListCreateIndexes(list);
    if(ret < 0) {
        xmlSecInternalError("xmlSecEnabledKeyDataListCreateIndexes", NULL);
        return(-1);
    }
    return(0);
}

/**
 * @brief Checks if the @p list is empty or not.
 *
 * @param list the pointer to the enabled key data list.
 *
 * @returns 1 if list is empty, 1 otherwise, or a negative value if an error occurs.
 */
int
xmlSecEnabledKeyDataListIsEmpty(xmlSecEnabledKeyDataListPtr list) {
    xmlSecAssert2(list != NULL, -1);
    return(xmlSecPtrListGetSize(&(list->list)) == 0);
}

/**
 * @brief Copies an enabled key data list.
 * @details Empties @p dst and adds the klasses from @p src in order,
 * rebuilding its indexes. On failure @p dst may hold a prefix of @p src.
 *
 * @param dst the pointer to the destination enabled key data list.
 * @param src the pointer to the source enabled key data list.
 *
 * @return 0 on success or a negative value if an error occurs (on failure the state
 * of the @p dst is undefined and the list should not be used).
 */
int
xmlSecEnabledKeyDataListCopy(xmlSecEnabledKeyDataListPtr dst, xmlSecEnabledKeyDataListPtr src) {
    xmlSecSize ii, size;
    int ret;

    xmlSecAssert2(dst != NULL, -1);
    xmlSecAssert2(src != NULL, -1);
    xmlSecAssert2(xmlSecPtrListCheckId(&(dst->list), xmlSecKeyDataIdListId), -1);
    xmlSecAssert2(xmlSecPtrListCheckId(&(src->list), xmlSecKeyDataIdListId), -1);

    if(dst == src) {
        return(0);
    }

    ret = xmlSecEnabledKeyDataListClear(dst);
    if(ret < 0) {
        xmlSecInternalError("xmlSecEnabledKeyDataListClear", NULL);
        return(-1);
    }

    size = xmlSecPtrListGetSize(&(src->list));
    for(ii = 0; ii < size; ++ii) {
        xmlSecKeyDataId dataId = (xmlSecKeyDataId)xmlSecPtrListGetItem(&(src->list), ii);
        xmlSecAssert2(dataId != xmlSecKeyDataIdUnknown, -1);

        ret = xmlSecEnabledKeyDataListAdd(dst, dataId);
        if(ret < 0) {
            xmlSecInternalError("xmlSecEnabledKeyDataListAdd", NULL);
            return(-1);
        }
    }
    return(0);
}

/**
 * @brief Gets the underlying list of an enabled key data ids.
 * @details Returns the list of enabled klasses in addition order. The list
 * is owned by @p list; adding, replacing or removing items through it
 * directly leaves the href and node indexes out of sync, so use
 * #xmlSecEnabledKeyDataListAdd() to add klasses.
 *
 * @param list the pointer to the enabled key data list.
 *
 * @return the pointer to the underlying list, or NULL if @p list is NULL.
 */
xmlSecPtrListPtr
xmlSecEnabledKeyDataListGetList(xmlSecEnabledKeyDataListPtr list) {
    xmlSecAssert2(list != NULL, NULL);
    return(&(list->list));
}

/**
 * @brief Gets the list of enabled key data ids.
 * @details Returns the NULL terminated list of enabled klasses in addition order.
 * The caller is responsible for deallocating the returned array with xmlFree()
 * function.
 * @param list the pointer to the enabled key data list.
 *
 * @return the pointer to the NULL terminated array of enabled key data ids,
 * or NULL if an error occurs.
 */
xmlSecKeyDataId*
xmlSecEnabledKeyDataListGetIds(xmlSecEnabledKeyDataListPtr list) {
    xmlSecSize ii, size;
    xmlSecKeyDataId* res;

    xmlSecAssert2(list != NULL, NULL);

    size = xmlSecPtrListGetSize(&(list->list));
    res = (xmlSecKeyDataId*)xmlMalloc(sizeof(xmlSecKeyDataId) * (size + 1));
    if(res == NULL) {
        xmlSecMallocError(sizeof(xmlSecKeyDataId) * (size + 1), NULL);
        return(NULL);
    }
    for(ii = 0; ii < size; ++ii) {
        res[ii] = xmlSecPtrListGetItem(&(list->list), ii);
        if(res[ii] == NULL) {
            xmlSecInternalError("xmlSecPtrListGetItem", NULL);
            xmlFree(res);
            return(NULL);
        }
    }
    res[size] = NULL; /* NULL terminated */
    return(res);
}

/**
 * @brief Looks up a key data klass in an enabled list by XML node name, namespace, and usage.
 * @details Uses the (dataNodeName, dataNodeNs) hash index instead of scanning
 * the list. A @p nodeNs of NULL only matches klasses with no XML node namespace.
 *
 * @param list the pointer to the enabled key data list.
 * @param nodeName the desired key data klass XML node name.
 * @param nodeNs the desired key data klass XML node namespace; if NULL, only
 * klasses with no XML node namespace are matched.
 * @param usage the desired key data usage.
 *
 * @return the key data klass if found and xmlSecKeyDataIdUnknown otherwise.
 */
xmlSecKeyDataId
xmlSecEnabledKeyDataListFindByNode(
    xmlSecEnabledKeyDataListPtr list,
    const xmlChar* nodeName,
    const xmlChar* nodeNs,
    xmlSecKeyDataUsage usage
) {
    xmlSecKeyDataId dataId;

    xmlSecAssert2(list != NULL, xmlSecKeyDataIdUnknown);
    xmlSecAssert2(nodeName != NULL, xmlSecKeyDataIdUnknown);
    xmlSecAssert2(list->byNode != NULL, xmlSecKeyDataIdUnknown);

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
 *
 * @param list the pointer to the enabled key data list.
 * @param href the desired key data klass href.
 * @param usage the desired key data usage.
 *
 * @return the key data klass if found and xmlSecKeyDataIdUnknown otherwise.
 */
xmlSecKeyDataId
xmlSecEnabledKeyDataListFindByHref(
    xmlSecEnabledKeyDataListPtr list,
    const xmlChar* href,
    xmlSecKeyDataUsage usage
) {
    xmlSecKeyDataId dataId;

    xmlSecAssert2(list != NULL, xmlSecKeyDataIdUnknown);
    xmlSecAssert2(href != NULL, xmlSecKeyDataIdUnknown);
    xmlSecAssert2(list->byHref != NULL, xmlSecKeyDataIdUnknown);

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
 * @brief Initializes the key data klasses.
 * @details Initializes the key data klasses. This function is called from the
 * #xmlSecInit function and the application should not call it directly.
 *
 * Note: in case of failure the key data registry is left uninitialized: the
 * lists allocated up to that point are finalized, so this state is recoverable
 * by calling this function again.
 *
 * This function is not thread safe: it initializes the global key data lists
 * without any synchronization and must not run concurrently with any other
 * use of key data (see the notes for the global key data lists).
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyDataIdsInit(void) {
    int ret;

    ret = xmlSecPtrListInitialize(&xmlSecAllKeyDataIds, xmlSecKeyDataIdListId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListInitialize(&xmlSecAllKeyDataIds)", NULL);
        return(-1);
    }

    ret = xmlSecEnabledKeyDataListInitialize(&xmlSecEnabledKeyDataIds);
    if(ret < 0) {
        xmlSecInternalError("xmlSecEnabledKeyDataListInitialize(&xmlSecEnabledKeyDataIds)", NULL);
        xmlSecPtrListFinalize(&xmlSecAllKeyDataIds);
        return(-1);
    }

    ret = xmlSecKeyDataIdsRegisterDefault();
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyDataIdsRegisterDefault", NULL);

        /* undo the list and index initialization: xmlSecShutdown() does not run
         * when xmlSecInit() fails, so the list arrays and the hash tables
         * would leak otherwise */
        xmlSecEnabledKeyDataListFinalize(&xmlSecEnabledKeyDataIds);
        xmlSecPtrListFinalize(&xmlSecAllKeyDataIds);
        return(-1);
    }

    return(0);
}

/**
 * @brief Shuts down the key data klasses.
 * @details Shuts down the key data klasses. This function is called from the
 * #xmlSecShutdown function and the application should not call it directly.
 *
 * This function is not thread safe: it frees the global key data lists and
 * must not be called while another thread uses key data (see the notes for the
 * global key data lists).
 */
void
xmlSecKeyDataIdsShutdown(void) {
    xmlSecEnabledKeyDataListFinalize(&xmlSecEnabledKeyDataIds);
    xmlSecPtrListFinalize(&xmlSecAllKeyDataIds);
}

/**
 * @brief Registers a key data klass in the global list (enabled).
 * @details Registers @p id in the global list of key data klasses and enables
 * this key data, and indexes it by href and by (dataNodeName, dataNodeNs)
 * for #xmlSecKeyDataIdsFindEnabledByHref() and
 * #xmlSecKeyDataIdsFindEnabledByNode(). The registration doesn't check for
 * duplicates in the "all" list; it is the caller's responsibility to avoid
 * registering the same klass multiple times.
 *
 * This function is not thread safe: it grows the global key data lists without
 * any synchronization and must not run concurrently with another registration or with
 * a thread reading the lists via #xmlSecKeyDataIdsGet() or #xmlSecKeyDataIdsGetEnabled()
 * (see the notes for the global key data lists).
 *
 * @param id the key data klass.
 *
 * @return 0 on success or a negative value if an error occurs (on failure
 * the state of the global key data lists is undefined and the application
 * should not use them).
 */
int
xmlSecKeyDataIdsRegister(xmlSecKeyDataId id) {
    int ret;

    xmlSecAssert2(id != xmlSecKeyDataIdUnknown, -1);
    xmlSecAssert2(id->klassSize >= sizeof(xmlSecKeyDataKlass), -1);
    xmlSecAssert2(id->objSize >= sizeof(xmlSecKeyData), -1);
    xmlSecAssert2(id->name != NULL, -1);

    ret = xmlSecPtrListAdd(&xmlSecAllKeyDataIds, (xmlSecPtr)id);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListAdd(&xmlSecAllKeyDataIds)", xmlSecKeyDataKlassGetName(id));
        return(-1);
    }

    ret = xmlSecEnabledKeyDataListAdd(&xmlSecEnabledKeyDataIds, id);
    if(ret < 0) {
        xmlSecInternalError("xmlSecEnabledKeyDataListAdd(&xmlSecEnabledKeyDataIds)", xmlSecKeyDataKlassGetName(id));

        /* roll back the add to the "all" list: the klass was just appended,
         * so it is the last item in the list (callers must serialize
         * registrations, see the notes for the global key data lists) */
        if(xmlSecPtrListPopLast(&xmlSecAllKeyDataIds) == NULL) {
            xmlSecInternalError("xmlSecPtrListPopLast(&xmlSecAllKeyDataIds)", xmlSecKeyDataKlassGetName(id));
        }
        return(-1);
    }

    return(0);
}

/**
 * @brief Registers a key data klass in the global list (disabled).
 * @details Registers @p id in the global list of key data klasses but does NOT enable this key data.
 * The registration doesn't check for duplicates in the "all" list; it is the caller's responsibility
 * to avoid registering the same klass multiple times.
 *
 * This function is not thread safe: it grows the global key data lists without
 * any synchronization and must not run concurrently with another registration or with
 * a thread reading the lists via #xmlSecKeyDataIdsGet() (see the notes for the global
 * key data lists).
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

    ret = xmlSecPtrListAdd(&xmlSecAllKeyDataIds, (xmlSecPtr)id);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListAdd(&xmlSecAllKeyDataIds)", xmlSecKeyDataKlassGetName(id));
        return(-1);
    }

    return(0);
}

/**
 * @brief Looks up an enabled global key data klass by XML node name, namespace, and usage.
 * @details Looks up a klass in the global enabled list (see
 * #xmlSecKeyDataIdsGetEnabled()) with the given @p nodeName, @p nodeNs and
 * @p usage, using the (dataNodeName, dataNodeNs) hash index built by
 * #xmlSecKeyDataIdsRegister() instead of scanning the list. A @p nodeNs of
 * NULL only matches klasses with no XML node namespace.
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
xmlSecKeyDataIdsFindEnabledByNode(
    const xmlChar* nodeName,
    const xmlChar* nodeNs,
    xmlSecKeyDataUsage usage
) {
    return(xmlSecEnabledKeyDataListFindByNode(&xmlSecEnabledKeyDataIds, nodeName, nodeNs, usage));
}

/**
 * @brief Looks up an enabled global key data klass by href and usage.
 * @details Looks up a klass in the global enabled list (see
 * #xmlSecKeyDataIdsGetEnabled()) with the given @p href and @p usage,
 * using the href hash index built by #xmlSecKeyDataIdsRegister()
 * instead of scanning the list.
 * This function is not thread safe (see the notes for the global key data
 * lists).
 *
 * @param href the desired key data klass href.
 * @param usage the desired key data usage.
 *
 * @return the key data klass if found and xmlSecKeyDataIdUnknown otherwise.
 */
xmlSecKeyDataId
xmlSecKeyDataIdsFindEnabledByHref(
    const xmlChar* href,
    xmlSecKeyDataUsage usage
) {
    return(xmlSecEnabledKeyDataListFindByHref(&xmlSecEnabledKeyDataIds, href, usage));
}

/**
 * @brief Looks up a global key data klass by name and usage.
 * @details Looks up a klass in the global list of all registered klasses
 * (see #xmlSecKeyDataIdsGet(), including klasses registered disabled)
 * with the given @p name and @p usage.
 * This function is not thread safe (see the notes for the global key data
 * lists).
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
    return(xmlSecKeyDataIdListFindByName(xmlSecKeyDataIdsGet(), name, usage));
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
 * xmlSecKeyData functions
 *
 *****************************************************************************/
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
                          xmlSecKeyDataKlassGetName(id));
        return(NULL);
    }
    memset(data, 0, id->objSize);
    data->id = id;

    if(id->initialize != NULL) {
        ret = (id->initialize)(data);
        if(ret < 0) {
            xmlSecInternalError("id->initialize",
                                xmlSecKeyDataKlassGetName(id));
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
        xmlSecMallocError(id->objSize, xmlSecKeyDataStoreKlassGetName(id));
        return(NULL);
    }
    memset(store, 0, id->objSize);
    store->id = id;

    if(id->initialize != NULL) {
        ret = (id->initialize)(store);
        if(ret < 0) {
            xmlSecInternalError("id->initialize", xmlSecKeyDataStoreKlassGetName(id));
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
