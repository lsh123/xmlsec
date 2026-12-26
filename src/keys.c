/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_keys
 * @brief Crypto key object functions.
 */
#include "globals.h"

#include <stdlib.h>
#include <string.h>

#include <libxml/tree.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/private/list.h>
#include <xmlsec/keys.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/transforms.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/private/keyinfo.h>
#include <xmlsec/errors.h>
#include <xmlsec/private/keydata.h>

#include "cast_helpers.h"

/******************************************************************************
 *
 * xmlSecKeyUseWith
 *
 *****************************************************************************/
/**
 * @brief Initializes the @p keyUseWith object.
 * @param keyUseWith the pointer to information about key application/user.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyUseWithInitialize(xmlSecKeyUseWithPtr keyUseWith) {
    xmlSecAssert2(keyUseWith != NULL, -1);

    memset(keyUseWith, 0, sizeof(xmlSecKeyUseWith));
    return(0);
}

/**
 * @brief Finalizes @p keyUseWith object.
 * @param keyUseWith the pointer to information about key application/user.
 */
void
xmlSecKeyUseWithFinalize(xmlSecKeyUseWithPtr keyUseWith) {
    xmlSecAssert(keyUseWith != NULL);

    xmlSecKeyUseWithReset(keyUseWith);
    memset(keyUseWith, 0, sizeof(xmlSecKeyUseWith));
}

/**
 * @brief Resets a keyUseWith to its initial state.
 * @details Resets the @p keyUseWith to its state after initialization.
 * @param keyUseWith the pointer to information about key application/user.
 */
void
xmlSecKeyUseWithReset(xmlSecKeyUseWithPtr keyUseWith) {
    xmlSecAssert(keyUseWith != NULL);

    xmlSecKeyUseWithSet(keyUseWith, NULL, NULL);
}

/**
 * @brief Copies information from @p src to @p dst.
 * @param dst the pointer to destination object.
 * @param src the pointer to source object.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyUseWithCopy(xmlSecKeyUseWithPtr dst, xmlSecKeyUseWithPtr src) {
    xmlSecAssert2(dst != NULL, -1);
    xmlSecAssert2(src != NULL, -1);

    if(dst == src) {
        return(0);
    }

    return(xmlSecKeyUseWithSet(dst, src->application, src->identifier));
}

/**
 * @brief Creates a new xmlSecKeyUseWith object.
 * @details Creates new xmlSecKeyUseWith object. The caller is responsible for destroying
 * returned object with #xmlSecKeyUseWithDestroy function.
 * @param application the application value.
 * @param identifier the identifier value.
 *
 * @return pointer to newly created object or NULL if an error occurs.
 */
xmlSecKeyUseWithPtr
xmlSecKeyUseWithCreate(const xmlChar* application, const xmlChar* identifier) {
    xmlSecKeyUseWithPtr keyUseWith;
    int ret;

    /* Allocate a new xmlSecKeyUseWith and fill the fields. */
    keyUseWith = (xmlSecKeyUseWithPtr)xmlMalloc(sizeof(xmlSecKeyUseWith));
    if(keyUseWith == NULL) {
        xmlSecMallocError(sizeof(xmlSecKeyUseWith), NULL);
        return(NULL);
    }
    ret = xmlSecKeyUseWithInitialize(keyUseWith);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyUseWithInitialize", NULL);
        xmlSecKeyUseWithDestroy(keyUseWith);
        return(NULL);
    }

    ret = xmlSecKeyUseWithSet(keyUseWith, application, identifier);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyUseWithSet", NULL);
        xmlSecKeyUseWithDestroy(keyUseWith);
        return(NULL);
    }

    return(keyUseWith);
}

/**
 * @brief Duplicates a keyUseWith object.
 * @details Duplicates @p keyUseWith object. The caller is responsible for destroying
 * returned object with #xmlSecKeyUseWithDestroy function.
 * @param keyUseWith the pointer to information about key application/user.
 *
 * @return pointer to newly created object or NULL if an error occurs.
 */
xmlSecKeyUseWithPtr
xmlSecKeyUseWithDuplicate(xmlSecKeyUseWithPtr keyUseWith) {
    int ret;

    xmlSecKeyUseWithPtr newKeyUseWith;

    xmlSecAssert2(keyUseWith != NULL, NULL);

    newKeyUseWith = xmlSecKeyUseWithCreate(NULL, NULL);
    if(newKeyUseWith == NULL) {
        xmlSecInternalError("xmlSecKeyUseWithCreate", NULL);
        return(NULL);
    }

    ret = xmlSecKeyUseWithCopy(newKeyUseWith, keyUseWith);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyUseWithCopy", NULL);
        xmlSecKeyUseWithDestroy(newKeyUseWith);
        return(NULL);
    }

    return(newKeyUseWith);
}

/**
 * @brief Destroys a keyUseWith object.
 * @details Destroys @p keyUseWith created with #xmlSecKeyUseWithCreate or #xmlSecKeyUseWithDuplicate
 * functions.
 * @param keyUseWith the pointer to information about key application/user.
 */
void
xmlSecKeyUseWithDestroy(xmlSecKeyUseWithPtr keyUseWith) {
    xmlSecAssert(keyUseWith != NULL);

    xmlSecKeyUseWithFinalize(keyUseWith);
    xmlFree(keyUseWith);
}

/**
 * @brief Sets application and identifier in a keyUseWith object.
 * @details Sets @p application and @p identifier in the @p keyUseWith.
 * @param keyUseWith the pointer to information about key application/user.
 * @param application the new application value.
 * @param identifier the new identifier value.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyUseWithSet(xmlSecKeyUseWithPtr keyUseWith, const xmlChar* application, const xmlChar* identifier) {
    xmlChar* newApplication = NULL;
    xmlChar* newIdentifier = NULL;

    xmlSecAssert2(keyUseWith != NULL, -1);

    /* duplicate the new values first so that a failure leaves the old values intact */
    if(application != NULL) {
        newApplication = xmlStrdup(application);
        if(newApplication == NULL) {
            xmlSecStrdupError(application, NULL);
            return(-1);
        }
    }
    if(identifier != NULL) {
        newIdentifier = xmlStrdup(identifier);
        if(newIdentifier == NULL) {
            xmlSecStrdupError(identifier, NULL);
            xmlFree(newApplication);
            return(-1);
        }
    }

    /* all can-fail steps have succeeded, commit the new values now */
    if(keyUseWith->application != NULL) {
        xmlFree(keyUseWith->application);
    }
    keyUseWith->application = newApplication;

    if(keyUseWith->identifier != NULL) {
        xmlFree(keyUseWith->identifier);
    }
    keyUseWith->identifier = newIdentifier;

    return(0);
}

/**
 * @brief Prints keyUseWith debug information to a file.
 * @details Prints xmlSecKeyUseWith debug information to a file @p output.
 * @param keyUseWith the pointer to information about key application/user.
 * @param output the pointer to output FILE.
 */
void
xmlSecKeyUseWithDebugDump(xmlSecKeyUseWithPtr keyUseWith, FILE* output) {
    xmlSecAssert(keyUseWith != NULL);
    xmlSecAssert(output != NULL);

    fprintf(output, "=== KeyUseWith: application=\"%s\", identifier=\"%s\"\n",
                (keyUseWith->application) ? (const char*)keyUseWith->application : "",
                (keyUseWith->identifier) ? (const char*)keyUseWith->identifier : "");
}

/**
 * @brief Prints keyUseWith debug information in XML format.
 * @details Prints xmlSecKeyUseWith debug information to a file @p output in XML format.
 * @param keyUseWith the pointer to information about key application/user.
 * @param output the pointer to output FILE.
 */
void
xmlSecKeyUseWithDebugXmlDump(xmlSecKeyUseWithPtr keyUseWith, FILE* output) {
    xmlSecAssert(keyUseWith != NULL);
    xmlSecAssert(output != NULL);

    fprintf(output, "<KeyUseWith>\n");

    fprintf(output, "<Application>");
    xmlSecPrintXmlString(output, keyUseWith->application);
    fprintf(output, "</Application>\n");

    fprintf(output, "<Identifier>");
    xmlSecPrintXmlString(output, keyUseWith->identifier);
    fprintf(output, "</Identifier>\n");

    fprintf(output, "</KeyUseWith>\n");
}

/******************************************************************************
 *
 * KeyUseWith list
 *
 *****************************************************************************/
/* the list calls these through the xmlSecPtr*ItemMethod types, see xmlSecKeyUseWithPtrListDestroyItem() */
static xmlSecPtr
xmlSecKeyUseWithPtrListDuplicateItem(xmlSecPtr ptr) {
    return(xmlSecKeyUseWithDuplicate((xmlSecKeyUseWithPtr)ptr));
}

static void
xmlSecKeyUseWithPtrListDestroyItem(xmlSecPtr ptr) {
    xmlSecKeyUseWithDestroy((xmlSecKeyUseWithPtr)ptr);
}

static void
xmlSecKeyUseWithPtrListDebugDumpItem(xmlSecPtr ptr, FILE* output) {
    xmlSecKeyUseWithDebugDump((xmlSecKeyUseWithPtr)ptr, output);
}

static void
xmlSecKeyUseWithPtrListDebugXmlDumpItem(xmlSecPtr ptr, FILE* output) {
    xmlSecKeyUseWithDebugXmlDump((xmlSecKeyUseWithPtr)ptr, output);
}

static xmlSecPtrListKlass xmlSecKeyUseWithPtrListKlass = {
    BAD_CAST "key-use-with-list",
    xmlSecKeyUseWithPtrListDuplicateItem,                       /* xmlSecPtrDuplicateItemMethod duplicateItem; */
    xmlSecKeyUseWithPtrListDestroyItem,                         /* xmlSecPtrDestroyItemMethod destroyItem; */
    xmlSecKeyUseWithPtrListDebugDumpItem,                       /* xmlSecPtrDebugDumpItemMethod debugDumpItem; */
    xmlSecKeyUseWithPtrListDebugXmlDumpItem,                    /* xmlSecPtrDebugDumpItemMethod debugXmlDumpItem; */
};

/**
 * @brief The key use with list klass.
 *
 * @return pointer to the key use with list klass.
 */
xmlSecPtrListId
xmlSecKeyUseWithPtrListGetKlass(void) {
    return(&xmlSecKeyUseWithPtrListKlass);
}

/******************************************************************************
 *
 * xmlSecKeyReq - what key are we looking for?
 *
 *****************************************************************************/
/**
 * @brief Initializes a key requirements object.
 * @details Initializes key requirements object. Caller is responsible for
 * cleaning it with #xmlSecKeyReqFinalize function.
 * @param keyReq the pointer to key requirements object.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyReqInitialize(xmlSecKeyReqPtr keyReq) {
    int ret;

    xmlSecAssert2(keyReq != NULL, -1);

    memset(keyReq, 0, sizeof(xmlSecKeyReq));
    keyReq->keyUsage = xmlSecKeyUsageAny;    /* by default you can do whatever you want with the key */

    /* although the keyUseWithList field is deprecated, we still initialize it
     * to keep the behavior of applications that use it */
    ret = xmlSecPtrListInitialize(&keyReq->keyUseWithList, xmlSecKeyUseWithPtrListId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListInitialize", NULL);
        return(-1);
    }

    return(0);
}

/**
 * @brief Cleans up a key requirements object.
 * @details Cleans the key requirements object initialized with #xmlSecKeyReqInitialize
 * function.
 * @param keyReq the pointer to key requirements object.
 */
void
xmlSecKeyReqFinalize(xmlSecKeyReqPtr keyReq) {
    xmlSecAssert(keyReq != NULL);

    xmlSecPtrListFinalize(&keyReq->keyUseWithList);
    memset(keyReq, 0, sizeof(xmlSecKeyReq));
}

/**
 * @brief Resets key requirements for a new key search.
 * @details Resets key requirements object for new key search.
 * @param keyReq the pointer to key requirements object.
 */
void
xmlSecKeyReqReset(xmlSecKeyReqPtr keyReq) {
    xmlSecAssert(keyReq != NULL);

    keyReq->keyId       = NULL;
    keyReq->keyType     = xmlSecKeyDataTypeUnknown;
    keyReq->keyUsage    = xmlSecKeyUsageAny;
    keyReq->keyBitsSize = 0;
    xmlSecPtrListEmpty(&keyReq->keyUseWithList);
}

/**
 * @brief Copies key requirements between objects.
 * @details Copies key requirements from @p src object to @p dst object.
 * @param dst the pointer to destination object.
 * @param src the pointer to source object.
 *
 * @return 0 on success or a negative value if an error occurs (on failure,
 * the state of the destination object is undefined).
 */
int
xmlSecKeyReqCopy(xmlSecKeyReqPtr dst, xmlSecKeyReqPtr src) {
    int ret;

    xmlSecAssert2(dst != NULL, -1);
    xmlSecAssert2(src != NULL, -1);

    if(dst == src) {
        return(0);
    }

    dst->keyId          = src->keyId;
    dst->keyType        = src->keyType;
    dst->keyUsage       = src->keyUsage;
    dst->keyBitsSize    = src->keyBitsSize;

    ret = xmlSecPtrListCopyAndReplace(&dst->keyUseWithList, &src->keyUseWithList);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListCopyAndReplace", NULL);
        return(-1);
    }

    return(0);
}

/**
 * @brief Checks whether a key matches the given requirements.
 * @details Checks whether @p key matches key requirements @p keyReq.
 * @param keyReq the pointer to key requirements object.
 * @param key the pointer to key.
 *
 * @return 1 if key matches requirements, 0 if not and a negative value
 * if an error occurs.
 */
int
xmlSecKeyReqMatchKey(xmlSecKeyReqPtr keyReq, xmlSecKeyPtr key) {
    xmlSecKeyDataPtr value;

    xmlSecAssert2(keyReq != NULL, -1);
    xmlSecAssert2(key != NULL, -1);

    if((keyReq->keyType != xmlSecKeyDataTypeUnknown) && ((xmlSecKeyGetType(key) & keyReq->keyType) == 0)) {
        return(0);
    }
    /* the usage gate rejects the key only if its usage mask has none of the
     * bits requested by keyReq. Note that the gate is inert for the keys this
     * library produces: every key starts as xmlSecKeyUsageAny (see
     * xmlSecKeyCreate()) and nothing in the core restricts the usage
     * afterwards (no backend derives it from the certificate's X.509 KeyUsage
     * extension), so enforcing usage core-side would flip accept to reject for
     * keys and documents that verify today; applications that need a usage
     * policy must set key->usage themselves. Also note that a zero-initialized
     * keyReq (keyUsage == xmlSecKeyUsageUnknown) skips the check altogether */
    if((keyReq->keyUsage != xmlSecKeyUsageUnknown) && ((keyReq->keyUsage & key->usage) == 0)) {
        return(0);
    }

    value = xmlSecKeyGetValue(key);
    if(value == NULL) {
        /* a key without a value can never match the requirements; report it
         * as a non-match (0) rather than an error (-1) so that key store
         * searches can skip such keys instead of aborting */
        return(0);
    }
    xmlSecAssert2(xmlSecKeyDataIsValid(value), -1);

    return(xmlSecKeyReqMatchKeyValue(keyReq, value));
}

/**
 * @brief Checks whether a key value matches the given requirements.
 * @details Checks whether @p value matches key requirements @p keyReq.
 * @param keyReq the pointer to key requirements.
 * @param value the pointer to key value.
 *
 * @return 1 if key value matches requirements, 0 if not and a negative value
 * if an error occurs.
 */
int
xmlSecKeyReqMatchKeyValue(xmlSecKeyReqPtr keyReq, xmlSecKeyDataPtr value) {
    xmlSecAssert2(keyReq != NULL, -1);
    xmlSecAssert2(value != NULL, -1);

    if((keyReq->keyId != xmlSecKeyDataIdUnknown) &&
       (!xmlSecKeyDataCheckId(value, keyReq->keyId))) {
        return(0);
    }
    if(keyReq->keyBitsSize > 0) {
        xmlSecSize valueSize;

        /* not all key data klasses implement the getSize method (crypto library dependent),
         * check only if we actually have the size; note that keyBitsSize acts as a minimum
         * size: oversized values match as well and the consumer is expected to use or trim
         * to the leading bytes (rejecting them could break documents that rely on this
         * tolerance) */
        valueSize = xmlSecKeyDataGetSize(value);
        if((valueSize > 0) && (valueSize < keyReq->keyBitsSize)) {
            return(0);
        }
    }
    return(1);
}

/**
 * @brief Prints key requirements debug information.
 * @details Prints debug information about @p keyReq into @p output.
 * @param keyReq the pointer to key requirements object.
 * @param output the pointer to output FILE.
 */
void
xmlSecKeyReqDebugDump(xmlSecKeyReqPtr keyReq, FILE* output) {
    xmlSecAssert(keyReq != NULL);
    xmlSecAssert(output != NULL);

    fprintf(output, "=== KeyReq:\n");
    fprintf(output, "==== keyId: %s\n",
            (xmlSecKeyDataKlassGetName(keyReq->keyId)) ?
                xmlSecKeyDataKlassGetName(keyReq->keyId) :
                BAD_CAST "NULL");
    fprintf(output, "==== keyType: 0x%08x\n", keyReq->keyType);
    fprintf(output, "==== keyUsage: 0x%08x\n", keyReq->keyUsage);
    fprintf(output, "==== keyBitsSize: " XMLSEC_SIZE_FMT "\n", keyReq->keyBitsSize);
    if(xmlSecPtrListIsValid(&(keyReq->keyUseWithList))) {
        fprintf(output, "==== keyUseWithList:\n");
        xmlSecPtrListDebugDump(&(keyReq->keyUseWithList), output);
    }
}

/**
 * @brief Prints key requirements debug information in XML format.
 * @details Prints debug information about @p keyReq into @p output in XML format.
 * @param keyReq the pointer to key requirements object.
 * @param output the pointer to output FILE.
 */
void
xmlSecKeyReqDebugXmlDump(xmlSecKeyReqPtr keyReq, FILE* output) {
    xmlSecAssert(keyReq != NULL);
    xmlSecAssert(output != NULL);

    fprintf(output, "<KeyReq>\n");

    fprintf(output, "<KeyId>");
    xmlSecPrintXmlString(output, xmlSecKeyDataKlassGetName(keyReq->keyId));
    fprintf(output, "</KeyId>\n");

    fprintf(output, "<KeyType>0x%08x</KeyType>\n", keyReq->keyType);
    fprintf(output, "<KeyUsage>0x%08x</KeyUsage>\n", keyReq->keyUsage);
    fprintf(output, "<KeyBitsSize>" XMLSEC_SIZE_FMT "</KeyBitsSize>\n", keyReq->keyBitsSize);
    if(xmlSecPtrListIsValid(&(keyReq->keyUseWithList))) {
        xmlSecPtrListDebugXmlDump(&(keyReq->keyUseWithList), output);
    }
    fprintf(output, "</KeyReq>\n");
}


/******************************************************************************
 *
 * xmlSecKey
 *
 *****************************************************************************/
/**
 * @brief Allocates and initializes a new key object.
 * @details Allocates and initializes new key. Caller is responsible for
 * freeing returned object with #xmlSecKeyDestroy function.
 *
 * @return the pointer to newly allocated xmlSecKey structure
 * or NULL if an error occurs.
 */
xmlSecKeyPtr
xmlSecKeyCreate(void) {
    xmlSecKeyPtr key;

    /* Allocate a new xmlSecKey and fill the fields. */
    key = (xmlSecKeyPtr)xmlMalloc(sizeof(xmlSecKey));
    if(key == NULL) {
        xmlSecMallocError(sizeof(xmlSecKey), NULL);
        return(NULL);
    }
    memset(key, 0, sizeof(xmlSecKey));
    /* by default a new key can be used for any operation; the library never
     * restricts the usage afterwards, so applications that need usage
     * restrictions must set key->usage explicitly (see xmlSecKeyReqMatchKey()) */
    key->usage = xmlSecKeyUsageAny;
    return(key);
}

/**
 * @brief Clears the @p key data.
 * @param key the pointer to key.
 */
void
xmlSecKeyEmpty(xmlSecKeyPtr key) {
    xmlSecAssert(key != NULL);

    if(key->value != NULL) {
        xmlSecKeyDataDestroy(key->value);
    }
    if(key->name != NULL) {
        xmlFree(key->name);
    }
    if(key->dataList != NULL) {
        xmlSecPtrListDestroy(key->dataList);
    }

    memset(key, 0, sizeof(xmlSecKey));
    /* restore the default usage (see xmlSecKeyCreate()) */
    key->usage = xmlSecKeyUsageAny;
}

/**
 * @brief Destroys a key object.
 * @details Destroys the key created using #xmlSecKeyCreate function.
 * @param key the pointer to key.
 */
void
xmlSecKeyDestroy(xmlSecKeyPtr key) {
    xmlSecAssert(key != NULL);

    xmlSecKeyEmpty(key);
    xmlFree(key);
}

/**
 * @brief Copies key data from @p keySrc to @p keyDst.
 * @param keyDst the destination key.
 * @param keySrc the source key.
 *
 * @return 0 on success or a negative value if an error occurs (on failure
 * @p keyDst is left partially populated but in a consistent state: it can be
 * safely destroyed with #xmlSecKeyDestroy or reused as a destination).
 */
int
xmlSecKeyCopy(xmlSecKeyPtr keyDst, xmlSecKeyPtr keySrc) {
    xmlSecAssert2(keyDst != NULL, -1);
    xmlSecAssert2(keySrc != NULL, -1);

    if(keyDst == keySrc) {
        return(0);
    }

    /* empty destination */
    xmlSecKeyEmpty(keyDst);

    /* copy everything */
    if(keySrc->name != NULL) {
        keyDst->name = xmlStrdup(keySrc->name);
        if(keyDst->name == NULL) {
            xmlSecStrdupError(keySrc->name, NULL);
            return(-1);
        }
    }

    if(keySrc->value != NULL) {
        keyDst->value = xmlSecKeyDataDuplicate(keySrc->value);
        if(keyDst->value == NULL) {
            xmlSecInternalError("xmlSecKeyDataDuplicate", NULL);
            return(-1);
        }
    }

    if(keySrc->dataList != NULL) {
        keyDst->dataList = xmlSecPtrListDuplicate(keySrc->dataList);
        if(keyDst->dataList == NULL) {
            xmlSecInternalError("xmlSecPtrListDuplicate", NULL);
            return(-1);
        }
    }

    keyDst->usage          = keySrc->usage;
    keyDst->notValidBefore = keySrc->notValidBefore;
    keyDst->notValidAfter  = keySrc->notValidAfter;
    return(0);
}

#define XMLSEC_SWAP(val1, val2, TYPE)   \
    {                                   \
        TYPE _tmp = (val1);             \
        (val1) = (val2);                \
        (val2) = _tmp;                  \
    }

/**
 * @brief Swaps key data for @p key1 and @p key2.
 * @param key1 the first key.
 * @param key2 the second key.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeySwap(xmlSecKeyPtr key1, xmlSecKeyPtr key2) {
    xmlSecAssert2(key1 != NULL, -1);
    xmlSecAssert2(key2 != NULL, -1);

    XMLSEC_SWAP(key1->name,             key2->name,             xmlChar*);
    XMLSEC_SWAP(key1->value,            key2->value,            xmlSecKeyDataPtr);
    XMLSEC_SWAP(key1->dataList,         key2->dataList,         xmlSecPtrListPtr);
    XMLSEC_SWAP(key1->usage,            key2->usage,            xmlSecKeyUsage);
    XMLSEC_SWAP(key1->notValidBefore,   key2->notValidBefore,   time_t);
    XMLSEC_SWAP(key1->notValidAfter,    key2->notValidAfter,    time_t);

    return(0);
}

/**
 * @brief Creates a duplicate of the given @p key.
 * @param key the pointer to the xmlSecKey structure.
 *
 * @return the pointer to newly allocated xmlSecKey structure
 * or NULL if an error occurs.
 */
xmlSecKeyPtr
xmlSecKeyDuplicate(xmlSecKeyPtr key) {
    xmlSecKeyPtr newKey;
    int ret;

    xmlSecAssert2(key != NULL, NULL);

    newKey = xmlSecKeyCreate();
    if(newKey == NULL) {
        xmlSecInternalError("xmlSecKeyCreate", NULL);
        return(NULL);
    }

    ret = xmlSecKeyCopy(newKey, key);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyCopy", NULL);
        xmlSecKeyDestroy(newKey);
        return(NULL);
    }

    return(newKey);
}

/**
 * @brief Checks whether a key matches the given criteria.
 * @details Checks whether the @p key matches the given criteria. The result
 * is tri-state: only 1 means the key matches; callers must test the result
 * against 1 instead of using it as a boolean, otherwise an error (a negative
 * value) would be treated as a match.
 * @param key the pointer to key.
 * @param name the pointer to key name (may be NULL).
 * @param keyReq the pointer to key requirements.
 *
 * @return 1 if the key satisfies the given criteria, 0 if not and a negative
 * value if an error occurs.
 */
int
xmlSecKeyMatch(xmlSecKeyPtr key, const xmlChar *name, xmlSecKeyReqPtr keyReq) {
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(keyReq != NULL, -1);

    if((name != NULL) && (!xmlStrEqual(xmlSecKeyGetName(key), name))) {
        return(0);
    }
    return(xmlSecKeyReqMatchKey(keyReq, key));
}

/**
 * @brief Gets @p key type.
 * @param key the pointer to key.
 *
 * @return key type.
 */
xmlSecKeyDataType
xmlSecKeyGetType(xmlSecKeyPtr key) {
    xmlSecKeyDataPtr data;

    xmlSecAssert2(key != NULL, xmlSecKeyDataTypeUnknown);

    data = xmlSecKeyGetValue(key);
    if(data == NULL) {
        return(xmlSecKeyDataTypeUnknown);
    }
    return(xmlSecKeyDataGetType(data));
}

/**
 * @brief Gets the key name.
 * @details Gets key name (see also #xmlSecKeySetName function).
 * @param key the pointer to key.
 *
 * @return key name.
 */
const xmlChar*
xmlSecKeyGetName(xmlSecKeyPtr key) {
    xmlSecAssert2(key != NULL, NULL);

    return(key->name);
}

/**
 * @brief Sets the key name.
 * @details Sets key name (see also #xmlSecKeyGetName function).
 * @param key the pointer to key.
 * @param name the new key name.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeySetName(xmlSecKeyPtr key, const xmlChar* name) {
    xmlChar* newName = NULL;

    xmlSecAssert2(key != NULL, -1);

    /* duplicate the new name first so that a failure leaves the old name intact */
    if(name != NULL) {
        newName = xmlStrdup(name);
        if(newName == NULL) {
            xmlSecStrdupError(name, NULL);
            return(-1);
        }
    }

    /* all can-fail steps have succeeded, commit the new name now */
    if(key->name != NULL) {
        xmlFree(key->name);
    }
    key->name = newName;

    return(0);
}

/**
 * @brief Sets the key name with a specific length.
 * @details Sets key name (see also #xmlSecKeyGetName function). Names with
 * embedded NUL bytes are rejected because the key name is used as an identity
 * for store lookups that compare NUL-terminated strings.
 * @param key the pointer to key.
 * @param name the new key name (NULL clears the name; a non-NULL name with
 * nameSize == 0 sets an empty name).
 * @param nameSize the size of @p name.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeySetNameEx(xmlSecKeyPtr key, const xmlChar* name, xmlSecSize nameSize) {
    xmlChar* newName = NULL;
    int nameLen;

    xmlSecAssert2(key != NULL, -1);

    /* prepare the new name first so that a failure leaves the old name intact;
     * a non-NULL @p name with nameSize == 0 sets an empty name (consistent
     * with a one-byte "\0" name); only a NULL @p name clears the name */
    if(name != NULL) {
        if(nameSize > 0) {
            /* nameSize might include the terminating NUL byte, ignore it */
            if(name[nameSize - 1] == '\0') {
                --nameSize;
            }
            XMLSEC_SAFE_CAST_SIZE_TO_INT(nameSize, nameLen, return(-1), NULL);

            /* the key name is an identity used for store lookups that compare
             * NUL-terminated strings (see xmlSecKeyMatch()), so reject names with
             * embedded NUL bytes instead of storing a name that would ambiguously
             * match a shorter requested name */
            if(memchr(name, 0, nameSize) != NULL) {
                xmlSecInvalidDataError("the key name contains an embedded NUL byte", NULL);
                return(-1);
            }
        } else {
            nameLen = 0;
        }

        newName = xmlStrndup(name, nameLen);
        if(newName == NULL) {
            /* do not call xmlSecStrdupError() here: it computes strlen(name),
             * but name may not be NUL-terminated (only nameSize bytes are valid) */
            xmlSecMallocError(nameLen, NULL);
            return(-1);
        }
    }

    /* all can-fail steps have succeeded, commit the new name now */
    if(key->name != NULL) {
        xmlFree(key->name);
    }
    key->name = newName;

    return(0);
}

/**
 * @brief Gets the key value (crypto material).
 * @details Gets key value (see also #xmlSecKeySetValue function).
 * @param key the pointer to key.
 *
 * @return key value (crypto material).
 */
xmlSecKeyDataPtr
xmlSecKeyGetValue(xmlSecKeyPtr key) {
    xmlSecAssert2(key != NULL, NULL);

    return(key->value);
}

/**
 * @brief Sets the key value (crypto material).
 * @details Sets key value (see also #xmlSecKeyGetValue function). The @p value
 * object will be destroyed by @p key. Note: the caller must not pass a value
 * that is already attached to the key's data list (e.g. via #xmlSecKeyAdoptData),
 * because @p key would then destroy it twice.
 * @param key the pointer to key.
 * @param value the new value.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeySetValue(xmlSecKeyPtr key, xmlSecKeyDataPtr value) {
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2((value == NULL) || xmlSecKeyDataIsValid(value), -1);

    /* do nothing if the same value is set again */
    if(value == key->value) {
        return(0);
    }

    if(key->value != NULL) {
        xmlSecKeyDataDestroy(key->value);
        key->value = NULL;
    }
    key->value = value;

    return(0);
}

/**
 * @brief Sets the key value if the key doesn't have a value yet.
 * @details If @p value is already the key's value, nothing happens and @p key
 * keeps its value. Otherwise if @p key already has a value, @p value is
 * destroyed and @p key is left untouched (the first value wins) and the
 * function returns success. Otherwise @p value is matched against @p keyReq.
 * Only a matching value is set as the key value (see also #xmlSecKeySetValue()).
 *
 * @param key the pointer to key.
 * @param value the pointer to the new value.
 * @param keyReq the pointer to the key requirements.
 *
 * @return 0 on success (if @p value is already the key's value, nothing is
 * destroyed and nothing is adopted; if the key already has a value, @p value
 * is destroyed; otherwise ownership of @p value is taken)
 * or a negative value if an error occurs (caller is responsible for destroying @p value).
 */
int
xmlSecKeyCheckAndSetValue(xmlSecKeyPtr key, xmlSecKeyDataPtr value, xmlSecKeyReqPtr keyReq) {
    int ret;

    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(value != NULL, -1);
    xmlSecAssert2(xmlSecKeyDataIsValid(value), -1);
    xmlSecAssert2(keyReq != NULL, -1);

    /* do nothing if the same value is set again */
    if(value == key->value) {
        return(0);
    }

    /* the key already has a value: keep it and drop the new value */
    if(key->value != NULL) {
        xmlSecKeyDataDestroy(value);
        return(0);
    }

    /* the key has no value: set the new value only if it matches the requirements */
    if(xmlSecKeyReqMatchKeyValue(keyReq, value) != 1) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_KEY_DATA, xmlSecKeyDataKlassGetName(value->id),
            "key data does not match the key requirements");
        return(-1);
    }

    /* key value matches the requirements, set it */
    ret = xmlSecKeySetValue(key, value);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeySetValue", xmlSecKeyDataKlassGetName(value->id));
        return(-1);
    }

    /* success */
    return(0);
}

/**
 * @brief Gets the key size in bits.
 * @details Gets key size (in bits). Also see #xmlSecKeyDataGetSize function.
 * @param key the pointer to key.
 *
 * @return key size (in bits).
 */
xmlSecSize
xmlSecKeyGetSize(xmlSecKeyPtr key) {
    xmlSecAssert2(key != NULL, 0);

    if(key->value == NULL) {
        return(0);
    }
    return(xmlSecKeyDataGetSize(key->value));
}

/**
 * @brief Gets key's data.
 * @details Looks up the additional data of klass @p dataId in @p key;
 * the data is not created if it is missing, see #xmlSecKeyEnsureData()
 * for the create-and-attach behavior.
 * @param key the pointer to key.
 * @param dataId the requested data klass.
 *
 * @return additional data associated with the @p key or NULL if the key
 * has no data of klass @p dataId (see also #xmlSecKeyAdoptData function).
 */
xmlSecKeyDataPtr
xmlSecKeyGetData(xmlSecKeyPtr key, xmlSecKeyDataId dataId) {

    xmlSecAssert2(key != NULL, NULL);
    xmlSecAssert2(dataId != xmlSecKeyDataIdUnknown, NULL);

    /* special cases */
    if(dataId == xmlSecKeyDataValueId) {
        return(key->value);
    } else if(key->dataList != NULL) {
        xmlSecKeyDataPtr tmp;
        xmlSecSize pos, size;

        size = xmlSecPtrListGetSize(key->dataList);
        for(pos = 0; pos < size; ++pos) {
            tmp = (xmlSecKeyDataPtr)xmlSecPtrListGetItem(key->dataList, pos);
            if((tmp != NULL) && (tmp->id == dataId)) {
                return(tmp);
            }
        }
    }
    return(NULL);
}

/**
 * @brief Ensures key data of the requested klass exists.
 * @details If necessary, creates key data of @p dataId klass and adds to @p key.
 * @param key the pointer to key.
 * @param dataId the requested data klass.
 *
 * @return pointer to key data or NULL if an error occurs.
 */
xmlSecKeyDataPtr
xmlSecKeyEnsureData(xmlSecKeyPtr key, xmlSecKeyDataId dataId) {
    xmlSecKeyDataPtr data;
    int ret;

    xmlSecAssert2(key != NULL, NULL);
    xmlSecAssert2(dataId != xmlSecKeyDataIdUnknown, NULL);

    data = xmlSecKeyGetData(key, dataId);
    if(data != NULL) {
        return(data);
    }

    data = xmlSecKeyDataCreate(dataId);
    if(data == NULL) {
        xmlSecInternalError2("xmlSecKeyDataCreate", NULL,
                             "dataId=%s",
                             xmlSecErrorsSafeString(xmlSecKeyDataKlassGetName(dataId)));
        return(NULL);
    }

    ret = xmlSecKeyAdoptData(key, data);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecKeyAdoptData", NULL,
                             "dataId=%s",
                             xmlSecErrorsSafeString(xmlSecKeyDataKlassGetName(dataId)));
        xmlSecKeyDataDestroy(data);
        return(NULL);
    }

    return(data);
}

/**
 * @brief Adds key data to a key object (takes ownership on success).
 * @details Adds @p data to the @p key. On success the @p data object will be
 * destroyed by @p key. If the key already holds another object of the same
 * klass, the previously attached object is replaced and destroyed, so any
 * pointer the caller kept to it becomes dangling; adopting the key's current
 * value or an object that is already attached to the key is a no-op that
 * returns success and leaves the key unchanged. If an error occurs, the
 * ownership of the @p data object is not transferred and the caller must
 * destroy it with xmlSecKeyDataDestroy().
 * @param key the pointer to key.
 * @param data the pointer to key data.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecKeyAdoptData(xmlSecKeyPtr key, xmlSecKeyDataPtr data) {
    xmlSecKeyDataPtr tmp;
    xmlSecSize pos, size;

    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(xmlSecKeyDataIsValid(data), -1);

    /* special cases */
    if(data->id == xmlSecKeyDataValueId) {
        /* do nothing if the same value is adopted again */
        if(data == key->value) {
            return(0);
        }
        if(key->value != NULL) {
            xmlSecKeyDataDestroy(key->value);
        }
        key->value = data;
        return(0);
    }

    /* do not adopt the key's own value through the data list: key->value is
     * owned separately and is destroyed by xmlSecKeyEmpty(), so attaching the
     * same object to key->dataList as well would double-free it. The
     * xmlSecKeyDataValueId case above already covers the value klass; this
     * guard covers a plain (non-ValueId) key value. */
    if(data == key->value) {
        return(0);
    }

    if(key->dataList == NULL) {
        key->dataList = xmlSecPtrListCreate(xmlSecKeyDataListId);
        if(key->dataList == NULL) {
            xmlSecInternalError("xmlSecPtrListCreate", NULL);
            return(-1);
        }
    }

    size = xmlSecPtrListGetSize(key->dataList);
    for(pos = 0; pos < size; ++pos) {
        tmp = (xmlSecKeyDataPtr)xmlSecPtrListGetItem(key->dataList, pos);
        if((tmp != NULL) && (tmp->id == data->id)) {
            /* do nothing if the same data is already present */
            if(tmp == data) {
                return(0);
            }
            return(xmlSecPtrListSet(key->dataList, data, pos));
        }
    }

    return(xmlSecPtrListAdd(key->dataList, data));
}

/**
 * @brief Prints key information for debugging.
 * @details Prints the information about the @p key to the @p output.
 * @param key the pointer to key.
 * @param output the pointer to output FILE.
 */
void
xmlSecKeyDebugDump(xmlSecKeyPtr key, FILE *output) {
    xmlSecAssert(key != NULL);
    xmlSecAssert(output != NULL);

    fprintf(output, "=== KEY\n");
    if(key->value != NULL) {
        fprintf(output, "=== method: %s\n",
                (key->value->id->dataNodeName != NULL) ?
                (const char*)(key->value->id->dataNodeName) : "NULL");
    }

    fprintf(output, "=== key type: ");
    if((xmlSecKeyGetType(key) & xmlSecKeyDataTypeSymmetric) != 0) {
        fprintf(output, "Symmetric\n");
    } else if((xmlSecKeyGetType(key) & xmlSecKeyDataTypePrivate) != 0) {
        fprintf(output, "Private\n");
    } else if((xmlSecKeyGetType(key) & xmlSecKeyDataTypePublic) != 0) {
        fprintf(output, "Public\n");
    } else {
        fprintf(output, "Unknown\n");
    }

    if(key->name != NULL) {
        fprintf(output, "=== key name: %s\n", (const char*)key->name);
    }
    fprintf(output, "=== key usage: %u\n", key->usage);
    fprintf(output, "=== key not valid before: %.6f\n",
        difftime(key->notValidBefore, (time_t)0));
    fprintf(output, "=== key not valid after: %.6f\n",
        difftime(key->notValidAfter, (time_t)0));
    if(key->value != NULL) {
        xmlSecKeyDataDebugDump(key->value, output);
    }
    if(key->dataList != NULL) {
        xmlSecPtrListDebugDump(key->dataList, output);
    }
}

/**
 * @brief Prints key information in XML format for debugging.
 * @details Prints the information about the @p key to the @p output in XML format.
 * @param key the pointer to key.
 * @param output the pointer to output FILE.
 */
void
xmlSecKeyDebugXmlDump(xmlSecKeyPtr key, FILE *output) {
    xmlSecAssert(key != NULL);
    xmlSecAssert(output != NULL);

    fprintf(output, "<KeyInfo>\n");

    if(key->value != NULL) {
        fprintf(output, "<KeyMethod>");
        xmlSecPrintXmlString(output, key->value->id->dataNodeName);
        fprintf(output, "</KeyMethod>\n");
    }

    fprintf(output, "<KeyType>");
    if((xmlSecKeyGetType(key) & xmlSecKeyDataTypeSymmetric) != 0) {
        fprintf(output, "Symmetric\n");
    } else if((xmlSecKeyGetType(key) & xmlSecKeyDataTypePrivate) != 0) {
        fprintf(output, "Private\n");
    } else if((xmlSecKeyGetType(key) & xmlSecKeyDataTypePublic) != 0) {
        fprintf(output, "Public\n");
    } else {
        fprintf(output, "Unknown\n");
    }
    fprintf(output, "</KeyType>\n");

    fprintf(output, "<KeyName>");
    xmlSecPrintXmlString(output, key->name);
    fprintf(output, "</KeyName>\n");

    fprintf(output, "<KeyValidity notValidBefore=\"%.6f\" notValidAfter=\"%.6f\"/>\n",
        difftime(key->notValidBefore, (time_t)0),
        difftime(key->notValidAfter, (time_t)0));

    if(key->value != NULL) {
        xmlSecKeyDataDebugXmlDump(key->value, output);
    }
    if(key->dataList != NULL) {
        xmlSecPtrListDebugXmlDump(key->dataList, output);
    }

    fprintf(output, "</KeyInfo>\n");
}

/**
 * @brief Generates a new key of the requested klass and type.
 * @details Generates new key of requested klass @p dataId and @p type.
 * @param dataId the requested key klass (rsa, dsa, aes, ...).
 * @param sizeBits the new key size (in bits!).
 * @param type the new key type (session, permanent, ...).
 *
 * @return pointer to newly created key or NULL if an error occurs.
 */
xmlSecKeyPtr
xmlSecKeyGenerate(xmlSecKeyDataId dataId, xmlSecSize sizeBits, xmlSecKeyDataType type) {
    xmlSecKeyPtr key;
    xmlSecKeyDataPtr data;
    int ret;

    xmlSecAssert2(dataId != xmlSecKeyDataIdUnknown, NULL);

    data = xmlSecKeyDataCreate(dataId);
    if(data == NULL) {
        xmlSecInternalError("xmlSecKeyDataCreate", xmlSecKeyDataKlassGetName(dataId));
        return(NULL);
    }

    ret = xmlSecKeyDataGenerate(data, sizeBits, type);
    if(ret < 0) {
        xmlSecInternalError3("xmlSecKeyDataGenerate", xmlSecKeyDataKlassGetName(dataId),
            "sizeBits=" XMLSEC_SIZE_FMT "; type=%u", sizeBits, type);
        xmlSecKeyDataDestroy(data);
        return(NULL);
    }

    key = xmlSecKeyCreate();
    if(key == NULL) {
        xmlSecInternalError("xmlSecKeyCreate", xmlSecKeyDataKlassGetName(dataId));
        xmlSecKeyDataDestroy(data);
        return(NULL);
    }

    ret = xmlSecKeySetValue(key, data);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeySetValue", xmlSecKeyDataKlassGetName(dataId));
        xmlSecKeyDataDestroy(data);
        xmlSecKeyDestroy(key);
        return(NULL);
    }

    return(key);
}

/**
 * @brief Generates a new key by klass name and type.
 * @details Generates new key of requested @p name and @p type.
 * @param name the requested key klass name (rsa, dsa, aes, ...).
 * @param sizeBits the new key size (in bits!).
 * @param type the new key type (session, permanent, ...).
 *
 * @return pointer to newly created key or NULL if an error occurs.
 */
xmlSecKeyPtr
xmlSecKeyGenerateByName(const xmlChar* name, xmlSecSize sizeBits, xmlSecKeyDataType type) {
    xmlSecKeyDataId dataId;

    xmlSecAssert2(name != NULL, NULL);

    dataId = xmlSecKeyDataIdsFindByName(name, xmlSecKeyDataUsageAny);
    if(dataId == xmlSecKeyDataIdUnknown) {
        xmlSecOtherError(XMLSEC_ERRORS_R_KEY_DATA_NOT_FOUND, name, NULL);
        return(NULL);
    }

    return(xmlSecKeyGenerate(dataId, sizeBits, type));
}

/**
 * @brief Reads a key value from a buffer.
 * @details Reads the key value of klass @p dataId from a buffer.
 * @param dataId the key value data klass.
 * @param buffer the buffer that contains the binary data.
 *
 * @return pointer to newly created key or NULL if an error occurs.
 */
xmlSecKeyPtr
xmlSecKeyReadBuffer(xmlSecKeyDataId dataId, xmlSecBuffer* buffer) {
    xmlSecKeyInfoCtx keyInfoCtx;
    xmlSecKeyPtr key;
    int ret;

    xmlSecAssert2(dataId != xmlSecKeyDataIdUnknown, NULL);
    xmlSecAssert2(buffer != NULL, NULL);

    /* an empty key buffer is a legitimate runtime condition (e.g. an empty key
     * file read through xmlSecKeyReadBinaryFile()), not a programming error:
     * report a clean invalid-data error instead of firing an assertion. */
    if(xmlSecBufferIsEmpty(buffer)) {
        xmlSecInvalidDataError("key buffer is empty", xmlSecKeyDataKlassGetName(dataId));
        return(NULL);
    }

    /* create key */
    key = xmlSecKeyCreate();
    if(key == NULL) {
        xmlSecInternalError("xmlSecKeyCreate",
                            xmlSecKeyDataKlassGetName(dataId));
        return(NULL);
    }

    ret = xmlSecKeyInfoCtxInitialize(&keyInfoCtx, NULL);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoCtxInitialize",
                            xmlSecKeyDataKlassGetName(dataId));
        xmlSecKeyDestroy(key);
        return(NULL);
    }

    keyInfoCtx.keyReq.keyType = xmlSecKeyDataTypeAny;
    ret = xmlSecKeyDataBinRead(dataId, key,
                        xmlSecBufferGetData(buffer),
                        xmlSecBufferGetSize(buffer),
                        &keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyDataBinRead",
                            xmlSecKeyDataKlassGetName(dataId));
        xmlSecKeyInfoCtxFinalize(&keyInfoCtx);
        xmlSecKeyDestroy(key);
        return(NULL);
    }
    xmlSecKeyInfoCtxFinalize(&keyInfoCtx);

    return(key);
}

/**
 * @brief Reads a key value from a binary file.
 * @details Reads the key value of klass @p dataId from a binary file @p filename.
 * @param dataId the key value data klass.
 * @param filename the key binary filename.
 *
 * @return pointer to newly created key or NULL if an error occurs.
 */
xmlSecKeyPtr
xmlSecKeyReadBinaryFile(xmlSecKeyDataId dataId, const char* filename) {
    xmlSecKeyPtr key;
    xmlSecBuffer buffer;
    int ret;

    xmlSecAssert2(dataId != xmlSecKeyDataIdUnknown, NULL);
    xmlSecAssert2(filename != NULL, NULL);

    /* read file to buffer */
    ret = xmlSecBufferInitialize(&buffer, 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize", xmlSecKeyDataKlassGetName(dataId));
        return(NULL);
    }
    xmlSecBufferMakeSecure(&buffer); /* mark buffer as sensitive */

    ret = xmlSecBufferReadFile(&buffer, filename);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferReadFile", xmlSecKeyDataKlassGetName(dataId),
            "filename=%s", xmlSecErrorsSafeString(filename));
        xmlSecBufferFinalize(&buffer);
        return(NULL);
    }

    key = xmlSecKeyReadBuffer(dataId, &buffer);
    if(key == NULL) {
        xmlSecInternalError2("xmlSecKeyReadBuffer", xmlSecKeyDataKlassGetName(dataId),
            "filename=%s", xmlSecErrorsSafeString(filename));
        xmlSecBufferFinalize(&buffer);
        return(NULL);
    }

    xmlSecBufferFinalize(&buffer);
    return(key);
}

/**
 * @brief Reads a key value from a memory block.
 * @details Reads the key value of klass @p dataId from a memory block @p data.
 * @param dataId the key value data klass.
 * @param data the memory containing the key
 * @param dataSize the size of the memory block
 *
 * @return pointer to newly created key or NULL if an error occurs.
 */
xmlSecKeyPtr
xmlSecKeyReadMemory(xmlSecKeyDataId dataId, const xmlSecByte* data, xmlSecSize dataSize) {
    xmlSecBuffer buffer;
    xmlSecKeyPtr key;
    int ret;

    xmlSecAssert2(dataId != xmlSecKeyDataIdUnknown, NULL);
    xmlSecAssert2(data != NULL, NULL);
    xmlSecAssert2(dataSize > 0, NULL);

    /* append memory to buffer */
    ret = xmlSecBufferInitialize(&buffer, 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize", xmlSecKeyDataKlassGetName(dataId));
        return(NULL);
    }
    xmlSecBufferMakeSecure(&buffer); /* mark buffer as sensitive */

    if(xmlSecBufferAppend(&buffer, data, dataSize) < 0) {
        xmlSecInternalError("xmlSecBufferAppend", xmlSecKeyDataKlassGetName(dataId));
        xmlSecBufferFinalize(&buffer);
        return(NULL);
    }

    key = xmlSecKeyReadBuffer(dataId, &buffer);
    if(key == NULL) {
        xmlSecInternalError("xmlSecKeyReadBuffer", xmlSecKeyDataKlassGetName(dataId));
        xmlSecBufferFinalize(&buffer);
        return(NULL);
    }

    xmlSecBufferFinalize(&buffer);
    return(key);
}

/**
 * @brief Reads the &lt;dsig:KeyInfo/&gt; node and extracts the key.
 * @details Reads the &lt;dsig:KeyInfo/&gt; node @p keyInfoNode and extracts the key.
 * The caller is responsible for destroying the returned key using
 * #xmlSecKeyDestroy method.
 * @param keyInfoNode the pointer to &lt;dsig:KeyInfo/&gt; node or NULL.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; node processing context.
 * @return the pointer to a key or NULL if the key is not found or an error occurs.
 */
xmlSecKeyPtr
xmlSecKeysMngrGetKey(xmlNodePtr keyInfoNode, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecKeyPtr key;
    int ret;

    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    /* first try to read data from &lt;dsig:KeyInfo/&gt; node */
    key = xmlSecKeyCreate();
    if(key == NULL) {
        xmlSecInternalError("xmlSecKeyCreate", NULL);
        return(NULL);
    }

    if(keyInfoNode != NULL) {
        ret = xmlSecKeyInfoNodeRead(keyInfoNode, key, keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecKeyInfoNodeRead",
                                 NULL,
                                 "node=%s",
                                 xmlSecErrorsSafeString(xmlSecNodeGetName(keyInfoNode)));
            xmlSecKeyDestroy(key);
            return(NULL);
        }

        if(xmlSecKeyGetValue(key) != NULL) {
            ret = xmlSecKeyMatch(key, NULL, &(keyInfoCtx->keyReq));
            if(ret < 0) {
                /* matching failed with an error: propagate the failure
                 * (the error is already on the errors stack, just add our
                 * context) instead of reporting it as "key not found" */
                xmlSecInternalError("xmlSecKeyMatch", NULL);
                xmlSecKeyDestroy(key);
                return(NULL);
            }
            if(ret == 1) {
                return(key);
            }
        }
    }
    xmlSecKeyDestroy(key);

    /* if we have a keys manager, try to find any key that matches the required key (if lax key search is allowed) */
    if(((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_LAX_KEY_SEARCH) != 0) && (keyInfoCtx->keysMngr != NULL)) {
        key = xmlSecKeysMngrFindKey(keyInfoCtx->keysMngr, NULL, keyInfoCtx);
        if((key != NULL) && (xmlSecKeyGetValue(key) != NULL)) {
            return(key);
        }
        if(key != NULL) {
            xmlSecKeyDestroy(key);
        }
    }

    xmlSecOtherError(XMLSEC_ERRORS_R_KEY_NOT_FOUND, NULL, NULL);
    return(NULL);
}

/******************************************************************************
 *
 * Keys list
 *
 *****************************************************************************/
static xmlSecPtr        xmlSecKeyPtrListDuplicateItem           (xmlSecPtr ptr);
static void             xmlSecKeyPtrListDestroyItem             (xmlSecPtr ptr);
static void             xmlSecKeyPtrListDebugDumpItem           (xmlSecPtr ptr,
                                                                 FILE* output);
static void             xmlSecKeyPtrListDebugXmlDumpItem        (xmlSecPtr ptr,
                                                                 FILE* output);

static xmlSecPtrListKlass xmlSecKeyPtrListKlass = {
    BAD_CAST "keys-list",
    xmlSecKeyPtrListDuplicateItem,              /* xmlSecPtrDuplicateItemMethod duplicateItem; */
    xmlSecKeyPtrListDestroyItem,                /* xmlSecPtrDestroyItemMethod destroyItem; */
    xmlSecKeyPtrListDebugDumpItem,              /* xmlSecPtrDebugDumpItemMethod debugDumpItem; */
    xmlSecKeyPtrListDebugXmlDumpItem,           /* xmlSecPtrDebugDumpItemMethod debugXmlDumpItem; */
};

/**
 * @brief The keys list klass.
 *
 * @return keys list id.
 */
xmlSecPtrListId
xmlSecKeyPtrListGetKlass(void) {
    return(&xmlSecKeyPtrListKlass);
}

/*
 * The list calls its item methods through the xmlSecPtr*ItemMethod types:
 * calling xmlSecKeyDestroy() and the other key functions through a pointer
 * of a different function type is undefined behavior.
 */
static xmlSecPtr
xmlSecKeyPtrListDuplicateItem(xmlSecPtr ptr) {
    return(xmlSecKeyDuplicate((xmlSecKeyPtr)ptr));
}

static void
xmlSecKeyPtrListDestroyItem(xmlSecPtr ptr) {
    xmlSecKeyDestroy((xmlSecKeyPtr)ptr);
}

static void
xmlSecKeyPtrListDebugDumpItem(xmlSecPtr ptr, FILE* output) {
    xmlSecKeyDebugDump((xmlSecKeyPtr)ptr, output);
}

static void
xmlSecKeyPtrListDebugXmlDumpItem(xmlSecPtr ptr, FILE* output) {
    xmlSecKeyDebugXmlDump((xmlSecKeyPtr)ptr, output);
}
