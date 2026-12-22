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

#include <xmlsec/xmlsec.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/keys.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/errors.h>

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
 * The lists below are plain mutable state that is read and written without any
 * synchronization, so xmlSecKeyDataIdsRegister(), xmlSecKeyDataIdsRegisterDisabled(),
 * xmlSecKeyDataIdsGet() and xmlSecKeyDataIdsGetEnabled() are NOT thread-safe: adding an
 * item grows the list (realloc) and a concurrent reader may walk a freed array or see an
 * inconsistent item count. Registration is not confined to xmlSecInit(): crypto backend
 * loading (xmlSecCryptoDLLoadLibrary()) registers klasses at run time. Applications must
 * serialize these calls and complete all registrations before starting threads that use
 * key data. The xmlSecImportPersistKey flag below is likewise unsynchronized
 * process-wide state: set it before any key import begins and do not change it
 * concurrently with imports (see xmlSecImportSetPersistKey()). */
static xmlSecPtrList xmlSecAllKeyDataIds;
static xmlSecPtrList xmlSecEnabledKeyDataIds;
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
 * @brief Gets global enabled key data klasses list.
 *
 * Note: the returned list is owned by the library and is intended for read-only
 * access; adding, replacing or removing items can corrupt the key data registry.
 *
 * Limitation: there is no way to unregister a klass from this list; unloading a
 * crypto backend leaves dangling pointers in it (see the notes for the global
 * key data lists).
 *
 * Note: the list is not synchronized with #xmlSecKeyDataIdsRegister(): walking it
 * while another thread registers a key data klass (e.g. while loading a crypto
 * backend) is a data race (see the notes for the global key data lists).
 *
 * @return the pointer to list of all enabled key data klasses.
 */
xmlSecPtrListPtr
xmlSecKeyDataIdsGetEnabled(void) {
    return(&xmlSecEnabledKeyDataIds);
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

    ret = xmlSecPtrListInitialize(&xmlSecEnabledKeyDataIds, xmlSecKeyDataIdListId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListInitialize(&xmlSecEnabledKeyDataIds)", NULL);
        xmlSecPtrListFinalize(&xmlSecAllKeyDataIds);
        return(-1);
    }

    ret = xmlSecKeyDataIdsRegisterDefault();
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyDataIdsRegisterDefault", NULL);

        /* undo the list initialization: xmlSecShutdown() does not run when
         * xmlSecInit() fails, so the two list arrays would leak otherwise */
        xmlSecPtrListFinalize(&xmlSecAllKeyDataIds);
        xmlSecPtrListFinalize(&xmlSecEnabledKeyDataIds);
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
    xmlSecPtrListFinalize(&xmlSecAllKeyDataIds);
    xmlSecPtrListFinalize(&xmlSecEnabledKeyDataIds);
}

/**
 * @brief Registers a key data klass in the global list (enabled).
 * @details Registers @p id in the global list of key data klasses and enables
 * this key data. The registration doesn't check for duplicates in the "all"
 * list; it is the caller's responsibility to avoid registering the same klass
 * multiple times.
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

    ret = xmlSecPtrListAdd(&xmlSecEnabledKeyDataIds, (xmlSecPtr)id);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListAdd(&xmlSecEnabledKeyDataIds)", xmlSecKeyDataKlassGetName(id));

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
 * @brief Looks up @p dataId in @p list.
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
 * @brief Looks up a key data klass by XML node name, namespace, and usage.
 * @details Looks up data klass in the list with given @p nodeName, @p nodeNs and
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
 * @brief Looks up a key data klass by href and usage.
 * @details Looks up data klass in the list with given @p href and @p usage in @p list.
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
