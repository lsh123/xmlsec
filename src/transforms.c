/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_transforms
 * @brief XMLDsig and XMLEnc transforms.
 * @details The [Transforms Element](http://www.w3.org/TR/xmldsig-core/#sec-Transforms)
 * contains an ordered list of Transform elements; these describe how the signer
 * obtained the data object that was digested.
 * Schema Definition:
 * @code{.xml}
 *  <element name="Transforms" type="ds:TransformsType"/>
 *  <complexType name="TransformsType">
 *    <sequence>
 *      <element ref="ds:Transform" maxOccurs="unbounded"/>
 *    </sequence>
 *   </complexType>
 *  <element name="Transform" type="ds:TransformType"/>
 *  <complexType name="TransformType" mixed="true">
 *    <choice minOccurs="0" maxOccurs="unbounded">
 *      <any namespace="##other" processContents="lax"/>
 *      <!-- (1,1) elements from (0,unbounded) namespaces -->
 *      <element name="XPath" type="string"/>
 *    </choice>
 *    <attribute name="Algorithm" type="anyURI" use="required"/>
 *  </complexType>
 * @endcode
 * DTD:
 * @code{.xml}
 *  <!ELEMENT Transforms (Transform+)>
 *  <!ELEMENT Transform (#PCDATA|XPath %Transform.ANY;)* >
 *  <!ATTLIST Transform Algorithm    CDATA    #REQUIRED >
 *  <!ELEMENT XPath (#PCDATA) >
 * @endcode
 */
#include "globals.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stddef.h>

#include <libxml/tree.h>
#include <libxml/hash.h>
#include <libxml/xpath.h>
#include <libxml/xpointer.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/keysdata.h>
#include <xmlsec/keys.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/io.h>
#include <xmlsec/parser.h>
#include <xmlsec/errors.h>

#include <xmlsec/private/base64.h>
#include <xmlsec/private/buffer.h>
#include <xmlsec/private/keys.h>
#include <xmlsec/private/transforms.h>
#include <xmlsec/private/transforms_ctx.h>
#include <xmlsec/private/xmltree.h>

#include "cast_helpers.h"
#include "io_helpers.h"
#include "transform_helpers.h"
#include "xslt_helpers.h"

/******************************************************************************
 *
 * xmlSecTransformKlass accessors
 *
 *****************************************************************************/

/**
 * @brief Gets the name of a transform klass.
 * @param klass the transform klass.
 * @return the transform klass name, or NULL if @p klass is
 * #xmlSecTransformIdUnknown. The returned string is owned by the klass
 * and must not be modified or freed.
 */
const xmlChar*
xmlSecTransformIdGetName(xmlSecTransformId klass) {
    return((klass != NULL) ? klass->name : NULL);
}

/**
 * @brief Gets the href of a transform klass.
 * @param klass the transform klass.
 * @return the transform klass href, or NULL if @p klass is
 * #xmlSecTransformIdUnknown or the klass has no href. The returned string
 * is owned by the klass and must not be modified or freed.
 */
const xmlChar*
xmlSecTransformIdGetHref(xmlSecTransformId klass) {
    return((klass != NULL) ? klass->href : NULL);
}

/******************************************************************************
 *
 * Global xmlSecTransformIds list functions
 *
 *****************************************************************************/
/* These indexed collections hold raw pointers to transform klass structs owned by
 * xmlsec itself and by dynamically loaded crypto backends. When a backend
 * module is unloaded these pointers become dangling: there is no unregister
 * API that could purge a backend's klasses, so xmlSecCryptoDLUnloadLibrary()
 * cannot clean up after itself and any later transform lookup (by href or by
 * name) would dereference unmapped memory. A backend that has registered
 * klasses must therefore not be unloaded. The klass set remains the
 * authoritative collection of the registered klasses; the href and name hash
 * indexes inside it only speed up the lookups and must be kept in sync with
 * it (see the notes for the xmlSecIndexedTransformIds functions).
 *
 * xmlSecAllTransformIds is the "all" collection holding every registered
 * klass (enabled and disabled); xmlSecEnabledTransformIds is a subset holding
 * the klasses that are enabled by default during the processing of untrusted
 * documents (see #xmlSecTransformIdsRegister() and
 * #xmlSecTransformIdsRegisterDisabled()). The lookups are served by the "all"
 * collection; the enabled state is checked separately via
 * #xmlSecTransformIdsIsEnabled().
 *
 * The collections below (and the hash indexes built from them) are plain
 * mutable state that is read and written without any synchronization, so
 * xmlSecTransformIdsRegister(), xmlSecTransformIdsRegisterDisabled(),
 * xmlSecTransformIdsGet(), xmlSecTransformIdsFindByHref(),
 * xmlSecTransformIdsFindByName() and xmlSecTransformIdsIsEnabled() are NOT
 * thread-safe: adding an item grows the set (realloc) and a concurrent reader
 * may walk a freed array or see an inconsistent item count. Registration is
 * not confined to xmlSecInit(): crypto backend loading
 * (xmlSecCryptoDLLoadLibrary()) registers klasses at run time. Applications
 * must serialize these calls and complete all registrations before starting
 * threads that use transforms. */

/**
 * @brief The registered transform klasses set with href and name lookup indexes.
 * @details Combines the set of registered #xmlSecTransformId klasses (keyed by
 * the klass pointer) with two xmlHashTable indexes into the same klasses:
 * one by href and one by the klass name. The set is
 * authoritative; the indexes only speed up lookups and must be kept in
 * sync with it, so entries should be added through the
 * xmlSecIndexedTransformIdsAdd() function below instead of touching the
 * set directly.
 */
typedef struct _xmlSecIndexedTransformIds {
    xmlSecPtrHashSet       set;  /**< the registered transform klasses, keyed by the klass pointer. */
    xmlHashTablePtr        byHref;  /**< klasses indexed by href; NULL until initialized. */
    xmlHashTablePtr        byName;  /**< klasses indexed by name; NULL until initialized. */
} xmlSecIndexedTransformIds;
typedef struct _xmlSecIndexedTransformIds    *xmlSecIndexedTransformIdsPtr;

static xmlSecIndexedTransformIds xmlSecAllTransformIds;
static xmlSecIndexedTransformIds xmlSecEnabledTransformIds;

#ifndef XMLSEC_TRANSFORM_IDS_HASH_SIZE
#define XMLSEC_TRANSFORM_IDS_HASH_SIZE 32
#endif /* XMLSEC_TRANSFORM_IDS_HASH_SIZE */


/**
 * @brief Gets global registered transform klasses set.
 *
 * @return the pointer to the set of all registered transform klasses.
 */
xmlSecPtrHashSetPtr
xmlSecTransformIdsGet(void) {
    return(&(xmlSecAllTransformIds.set));
}

/* compares two transform klasses by name for sorting; the klasses held by an
 * indexed list always have a name (xmlSecIndexedTransformIdsAdd() asserts it),
 * but the comparator stays NULL-safe: a NULL name sorts first and two NULL
 * names compare as equal */
static int
xmlSecTransformIdsCompareByName(const void* vpId1, const void* vpId2) {
    xmlSecTransformId id1;
    xmlSecTransformId id2;
    const xmlChar* name1;
    const xmlChar* name2;

    id1 = *(xmlSecTransformId*)vpId1;
    id2 = *(xmlSecTransformId*)vpId2;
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

/* sorts the NULL terminated array @p res of transform klasses alphabetically by
 * klass name; the array is owned by the caller and must not be NULL. qsort()
 * is not stable, so klasses with the same name may be returned in an
 * unspecified order (klass names are expected to be unique) */
static void
xmlSecTransformIdsSortByName(xmlSecTransformId* res) {
    xmlSecTransformId* cur;
    xmlSecSize count = 0;

    if(res == NULL) {
        return;
    }
    for(cur = res; *cur != NULL; ++cur) {
        ++count;
    }
    qsort(res, count, sizeof(xmlSecTransformId*), xmlSecTransformIdsCompareByName);
}

/**
 * @brief Gets all globally registered transform klasses.
 *
 * @details Returns the NULL terminated array of all globally registered klasses
 * sorted alphabetically by klass name. The caller is responsible for
 * deallocating the returned array with xmlFree() function.
 *
 * Limitation: there is no way to unregister a klass from this list; unloading a
 * crypto backend leaves dangling pointers in it (see the notes for the global
 * transform klasses list).
 *
 * @return the pointer to the NULL terminated array of registered transform ids,
 * or NULL if an error occurs.
 */
xmlSecTransformId*
xmlSecTransformIdsGetRegistered(void) {
    xmlSecPtr* res;

    res = xmlSecPtrHashSetGetAll(&(xmlSecAllTransformIds.set));
    if(res == NULL) {
        xmlSecInternalError("xmlSecPtrHashSetGetAll", NULL);
        return(NULL);
    }
    xmlSecTransformIdsSortByName((xmlSecTransformId*)res);
    return((xmlSecTransformId*)res);
}

/**
 * @brief Gets all globally enabled transform klasses.
 *
 * @details Returns the NULL terminated array of all globally enabled klasses
 * sorted alphabetically by klass name; the klasses registered with
 * #xmlSecTransformIdsRegisterDisabled() are not reported. The caller is
 * responsible for deallocating the returned array with xmlFree() function.
 *
 * Limitation: there is no way to unregister a klass from this list; unloading a
 * crypto backend leaves dangling pointers in it (see the notes for the global
 * transform klasses collections).
 *
 * @return the pointer to the NULL terminated array of enabled transform ids,
 * or NULL if an error occurs.
 */
xmlSecTransformId*
xmlSecTransformIdsGetEnabled(void) {
    xmlSecPtr* res;

    res = xmlSecPtrHashSetGetAll(&(xmlSecEnabledTransformIds.set));
    if(res == NULL) {
        xmlSecInternalError("xmlSecPtrHashSetGetAll", NULL);
        return(NULL);
    }
    xmlSecTransformIdsSortByName((xmlSecTransformId*)res);
    return((xmlSecTransformId*)res);
}

/******************************************************************************
 *
 * xmlSecIndexedTransformIds functions
 *
 *****************************************************************************/
/* The href and the klass name must be unique among the klasses in an indexed
 * collection, so each hash entry holds a single klass and adding a different
 * klass for an already indexed key fails. The klass set holds the pointers
 * themselves (keyed by pointer identity), the href and name hashes only speed
 * up the lookups; all three hold borrowed pointers owned by the klasses
 * themselves and none of them frees the pointers separately. Klasses with no
 * href are not present in the href index; every klass has a name, so the name
 * index holds an entry for every klass. */
static int
xmlSecIndexedTransformIdsCreateIndexes(xmlSecIndexedTransformIdsPtr list) {
    xmlSecAssert2(list != NULL, -1);
    xmlSecAssert2(list->byHref == NULL, -1);
    xmlSecAssert2(list->byName == NULL, -1);

    list->byHref = xmlHashCreate(XMLSEC_TRANSFORM_IDS_HASH_SIZE);
    if(list->byHref == NULL) {
        xmlSecInternalError("xmlHashCreate(byHref)", NULL);
        return(-1);
    }
    list->byName = xmlHashCreate(XMLSEC_TRANSFORM_IDS_HASH_SIZE);
    if(list->byName == NULL) {
        xmlSecInternalError("xmlHashCreate(byName)", NULL);
        xmlHashFree(list->byHref, NULL);
        list->byHref = NULL;
        return(-1);
    }
    return(0);
}

static void
xmlSecIndexedTransformIdsFreeIndexes(xmlSecIndexedTransformIdsPtr list) {
    if(list->byHref != NULL) {
        xmlHashFree(list->byHref, NULL);
        list->byHref = NULL;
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
xmlSecIndexedTransformIdsIndexByHref(xmlSecIndexedTransformIdsPtr list, xmlSecTransformId id) {
    xmlSecTransformId existing;
    int ret;

    xmlSecAssert2(list != NULL, -1);
    xmlSecAssert2(id != xmlSecTransformIdUnknown, -1);
    xmlSecAssert2(id->href != NULL, -1);
    xmlSecAssert2(list->byHref != NULL, -1);

    existing = (xmlSecTransformId)xmlHashLookup(list->byHref, id->href);
    if(existing != NULL) {
        if(existing == id) {
            /* the same klass is already present */
            return(0);
        }
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_DATA,
            xmlSecTransformIdGetName(id), "duplicate transform href: %s",
            xmlSecErrorsSafeString(id->href));
        return(-1);
    }
    ret = xmlHashAddEntry(list->byHref, id->href, (void*)id);
    if(ret < 0) {
        xmlSecXmlError("xmlHashAddEntry", xmlSecTransformIdGetName(id));
        return(-1);
    }
    return(1);
}

/* returns 1 if the id was added to the index, 0 if the same id was already
 * present, and a negative value if an error occurs (including a different klass
 * already using the same name) */
static int
xmlSecIndexedTransformIdsIndexByName(xmlSecIndexedTransformIdsPtr list, xmlSecTransformId id) {
    xmlSecTransformId existing;
    int ret;

    xmlSecAssert2(list != NULL, -1);
    xmlSecAssert2(id != xmlSecTransformIdUnknown, -1);
    xmlSecAssert2(id->name != NULL, -1);
    xmlSecAssert2(list->byName != NULL, -1);

    existing = (xmlSecTransformId)xmlHashLookup(list->byName, id->name);
    if(existing != NULL) {
        if(existing == id) {
            /* the same klass is already present */
            return(0);
        }
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_DATA,
            xmlSecTransformIdGetName(id), "duplicate transform name: %s",
            xmlSecErrorsSafeString(id->name));
        return(-1);
    }
    ret = xmlHashAddEntry(list->byName, id->name, (void*)id);
    if(ret < 0) {
        xmlSecXmlError("xmlHashAddEntry", xmlSecTransformIdGetName(id));
        return(-1);
    }
    return(1);
}

/* removes the index entries added for @p id on a failed add; only the entries
 * that were actually added (per @p hrefAdded and @p nameAdded) are dropped so
 * the indexes stay in sync with the set */
static void
xmlSecIndexedTransformIdsUndoIndexes(xmlSecIndexedTransformIdsPtr list, xmlSecTransformId id,
                                int hrefAdded, int nameAdded) {
    if(hrefAdded == 1) {
        (void)xmlHashRemoveEntry(list->byHref, id->href, NULL);
    }
    if(nameAdded == 1) {
        (void)xmlHashRemoveEntry(list->byName, id->name, NULL);
    }
}

/**
 * @brief Initializes a registered transform klasses set.
 * @details Initializes @p list (its underlying set and all lookup indexes).
 * On failure everything initialized before the error is cleaned up and the
 * caller does not need to call #xmlSecIndexedTransformIdsFinalize().
 *
 * @param list the pointer to the registered transform klasses set.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
static int
xmlSecIndexedTransformIdsInitialize(xmlSecIndexedTransformIdsPtr list) {
    int ret;

    xmlSecAssert2(list != NULL, -1);
    xmlSecAssert2(list->byHref == NULL, -1);
    xmlSecAssert2(list->byName == NULL, -1);

    memset(list, 0, sizeof(xmlSecIndexedTransformIds));

    ret = xmlSecPtrHashSetInitialize(&(list->set));
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrHashSetInitialize", NULL);
        return(-1);
    }
    ret = xmlSecIndexedTransformIdsCreateIndexes(list);
    if(ret < 0) {
        xmlSecInternalError("xmlSecIndexedTransformIdsCreateIndexes", NULL);
        xmlSecPtrHashSetFinalize(&(list->set));
        return(-1);
    }
    return(0);
}

/**
 * @brief Finalizes a registered transform klasses set.
 * @details Frees all lookup indexes and the underlying set. The set must
 * have been initialized with #xmlSecIndexedTransformIdsInitialize().
 *
 * @param list the pointer to the registered transform klasses set.
 */
static void
xmlSecIndexedTransformIdsFinalize(xmlSecIndexedTransformIdsPtr list) {
    xmlSecAssert(list != NULL);

    xmlSecIndexedTransformIdsFreeIndexes(list);
    xmlSecPtrHashSetFinalize(&(list->set));
}

/**
 * @brief Adds a transform klass to a registered transform klasses set.
 * @details Adds @p id to the underlying set and indexes it by href and by
 * name. Adding a different klass with an already indexed href or name is an
 * error. The set is keyed by the klass pointer, so adding the same klass more
 * than once is a no-op.
 *
 * @param list the pointer to the registered transform klasses set.
 * @param id the transform klass.
 *
 * @return 0 on success or a negative value if an error occurs (on failure
 * the set and its indexes are unchanged).
 */
static int
xmlSecIndexedTransformIdsAdd(xmlSecIndexedTransformIdsPtr list, xmlSecTransformId id) {
    int ret;
    int hrefAdded = 0;
    int nameAdded = 0;

    xmlSecAssert2(list != NULL, -1);
    xmlSecAssert2(list->byHref != NULL, -1);
    xmlSecAssert2(list->byName != NULL, -1);
    xmlSecAssert2(id != xmlSecTransformIdUnknown, -1);
    xmlSecAssert2(id->klassSize >= sizeof(xmlSecTransformKlass), -1);
    xmlSecAssert2(id->objSize >= sizeof(xmlSecTransform), -1);
    xmlSecAssert2(id->name != NULL, -1);

    if(id->href != NULL) {
        ret = xmlSecIndexedTransformIdsIndexByHref(list, id);
        if(ret < 0) {
            xmlSecInternalError("xmlSecIndexedTransformIdsIndexByHref", xmlSecTransformIdGetName(id));
            return(-1);
        }
        hrefAdded = (ret == 1) ? 1 : 0;
    }
    ret = xmlSecIndexedTransformIdsIndexByName(list, id);
    if(ret < 0) {
        xmlSecInternalError("xmlSecIndexedTransformIdsIndexByName", xmlSecTransformIdGetName(id));
        /* drop the entries just added so the indexes stay in sync
         * with the set */
        xmlSecIndexedTransformIdsUndoIndexes(list, id, hrefAdded, 0);
        return(-1);
    }
    nameAdded = (ret == 1) ? 1 : 0;

    ret = xmlSecPtrHashSetAdd(&(list->set), (xmlSecPtr)id);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrHashSetAdd", xmlSecTransformIdGetName(id));
        xmlSecIndexedTransformIdsUndoIndexes(list, id, hrefAdded, nameAdded);
        return(-1);
    }
    /* ret == 0: the klass is already in the set; its href and name entries
     * were added (or were already present) with the first add, so there is
     * nothing to undo */
    return(0);
}

/**
 * @brief Looks up a transform klass in an indexed list by href and usage.
 * @details Uses the href hash index instead of scanning the list.
 * A list whose index has not been created (for example a zeroed, never
 * initialized list) has no entries and reports no match.
 *
 * @param list the pointer to the registered transform klasses list.
 * @param href the desired transform klass href.
 * @param usage the desired transform usage.
 *
 * @return the transform klass if found and xmlSecTransformIdUnknown otherwise.
 */
static xmlSecTransformId
xmlSecIndexedTransformIdsFindByHref(
    xmlSecIndexedTransformIdsPtr list,
    const xmlChar* href,
    xmlSecTransformUsage usage
) {
    xmlSecTransformId transformId;

    xmlSecAssert2(list != NULL, xmlSecTransformIdUnknown);
    xmlSecAssert2(href != NULL, xmlSecTransformIdUnknown);

    if(list->byHref == NULL) {
        return(xmlSecTransformIdUnknown);
    }

    transformId = (xmlSecTransformId)xmlHashLookup(list->byHref, href);
    if(transformId == xmlSecTransformIdUnknown) {
        return(xmlSecTransformIdUnknown);
    }
    if((usage & transformId->usage) == 0) {
        return(xmlSecTransformIdUnknown);
    }
    return(transformId);
}

/**
 * @brief Looks up a transform klass in an indexed list by name and usage.
 * @details Uses the name hash index instead of scanning the list.
 * A list whose index has not been created (for example a zeroed, never
 * initialized list) has no entries and reports no match.
 *
 * @param list the pointer to the registered transform klasses list.
 * @param name the desired transform klass name.
 * @param usage the desired transform usage.
 *
 * @return the transform klass if found and xmlSecTransformIdUnknown otherwise.
 */
static xmlSecTransformId
xmlSecIndexedTransformIdsFindByName(
    xmlSecIndexedTransformIdsPtr list,
    const xmlChar* name,
    xmlSecTransformUsage usage
) {
    xmlSecTransformId transformId;

    xmlSecAssert2(list != NULL, xmlSecTransformIdUnknown);
    xmlSecAssert2(name != NULL, xmlSecTransformIdUnknown);

    if(list->byName == NULL) {
        return(xmlSecTransformIdUnknown);
    }

    transformId = (xmlSecTransformId)xmlHashLookup(list->byName, name);
    if(transformId == xmlSecTransformIdUnknown) {
        return(xmlSecTransformIdUnknown);
    }
    if((usage & transformId->usage) == 0) {
        return(xmlSecTransformIdUnknown);
    }
    return(transformId);
}

/**
 * @brief Initializes the transform klasses.
 * @details Initializes the global transform klasses collections (all and
 * enabled) with their href and name lookup indexes and registers the default
 * transform klasses. This function is called from the #xmlSecInit function
 * and the application should not call it directly.
 *
 * @return 0 on success or a negative value if an error occurs (on failure the
 * state is undefined and application should abort).
 */
int
xmlSecTransformIdsInit(void) {
    int ret;

    ret = xmlSecIndexedTransformIdsInitialize(&xmlSecAllTransformIds);
    if(ret < 0) {
        xmlSecInternalError("xmlSecIndexedTransformIdsInitialize(&xmlSecAllTransformIds)", NULL);
        return(-1);
    }

    ret = xmlSecIndexedTransformIdsInitialize(&xmlSecEnabledTransformIds);
    if(ret < 0) {
        xmlSecInternalError("xmlSecIndexedTransformIdsInitialize(&xmlSecEnabledTransformIds)", NULL);
        xmlSecIndexedTransformIdsFinalize(&xmlSecAllTransformIds);
        return(-1);
    }

    ret = xmlSecTransformIdsRegisterDefault();
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegisterDefault", NULL);

        /* undo the collections and indexes initialization: xmlSecShutdown()
         * does not run when xmlSecInit() fails, so the sets and the hash
         * tables would leak otherwise */
        xmlSecIndexedTransformIdsFinalize(&xmlSecEnabledTransformIds);
        xmlSecIndexedTransformIdsFinalize(&xmlSecAllTransformIds);
        return(-1);
    }

#ifndef XMLSEC_NO_XSLT
    ret = xmlSecTransformXsltInitialize();
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformXsltInitialize", NULL);
        return(-1);
    }
#endif /* XMLSEC_NO_XSLT */

    return(0);
}

/**
 * @brief Shuts down the transform klasses.
 * @details Shuts down the transform klasses. This function is called from the
 * #xmlSecShutdown function and the application should not call it directly.
 */
void
xmlSecTransformIdsShutdown(void) {
#ifndef XMLSEC_NO_XSLT
    xmlSecTransformXsltShutdown();
#endif /* XMLSEC_NO_XSLT */

    /* free the indexes first, before the sets they point into are torn down;
     * a NULL deallocator keeps the payloads (the klasses) owned by the
     * klasses themselves */
    xmlSecIndexedTransformIdsFinalize(&xmlSecEnabledTransformIds);
    xmlSecIndexedTransformIdsFinalize(&xmlSecAllTransformIds);
}

/**
 * @brief Registers a transform klass in the global collection (enabled).
 * @details Registers @p id in the global collection of transform klasses and
 * enables this transform; the klass is added to the global "all" collection
 * and to the enabled collection, each indexed by href and by name for
 * #xmlSecTransformIdsFindByHref() and #xmlSecTransformIdsFindByName()
 * lookups. Both collections are keyed by the klass pointer, so registering
 * the same klass more than once is a no-op: the registry is shared by the
 * whole process and is never trimmed (there is no unregistration API), so an
 * application that registers its custom klasses every time it sets up a keys
 * manager must not grow the registry forever. The href and name must be unique
 * among the registered klasses: registering a different klass with an already
 * registered href or name fails (regardless of usage) and leaves the registry
 * unchanged.
 *
 * Note: this function is not thread safe: it modifies a process-wide registry
 * and must not be called while another thread is using the library (register
 * the custom klasses during the application initialization, between
 * #xmlSecInit and #xmlSecShutdown).
 *
 * @param id the transform klass.
 *
 * @return 0 on success or a negative value if an error occurs. If the add to
 * the enabled collection fails, the klass stays in the "all" collection only
 * — the same state #xmlSecTransformIdsRegisterDisabled() produces, so it is
 * not globally enabled (see #xmlSecTransformIdsIsEnabled()) — and the
 * registration must be considered failed; retrying it completes normally.
 */
int
xmlSecTransformIdsRegister(xmlSecTransformId id) {
    int ret;

    xmlSecAssert2(id != xmlSecTransformIdUnknown, -1);
    xmlSecAssert2(id->klassSize >= sizeof(xmlSecTransformKlass), -1);
    xmlSecAssert2(id->objSize >= sizeof(xmlSecTransform), -1);
    xmlSecAssert2(id->name != NULL, -1);

    ret = xmlSecIndexedTransformIdsAdd(&xmlSecAllTransformIds, id);
    if(ret < 0) {
        xmlSecInternalError("xmlSecIndexedTransformIdsAdd(&xmlSecAllTransformIds)", xmlSecTransformIdGetName(id));
        return(-1);
    }

    /* the hash set has no removal: if this add fails, the klass stays in the
     * "all" collection only (the state #xmlSecTransformIdsRegisterDisabled()
     * produces); it is not globally enabled and the registration is reported
     * as failed (see the note above) */
    ret = xmlSecIndexedTransformIdsAdd(&xmlSecEnabledTransformIds, id);
    if(ret < 0) {
        xmlSecInternalError("xmlSecIndexedTransformIdsAdd(&xmlSecEnabledTransformIds)", xmlSecTransformIdGetName(id));
        return(-1);
    }

    return(0);
}

/**
 * @brief Registers a transform klass in the global collection (disabled).
 * @details Registers @p id in the global collection of transform klasses but
 * does NOT enable this transform: the klass is added to the global "all"
 * collection only (indexed by href and by name for
 * #xmlSecTransformIdsFindByHref() and #xmlSecTransformIdsFindByName()
 * lookups), so the lookups report it but the klass is not globally enabled:
 * processing rejects it (see #xmlSecTransformIdsIsEnabled()) unless the
 * application explicitly enables it in the enabled transforms set of a
 * processing context with #xmlSecTransformCtxEnabledTransformsAdd().
 * The collection is keyed by the klass pointer, so registering the same klass
 * more than once is a no-op. Like #xmlSecTransformIdsRegister(), registering a
 * different klass with an already registered href or name fails (regardless of
 * usage). This function registers a klass as disabled at registration time: it
 * does not remove a klass that is already registered (for example, by
 * #xmlSecTransformIdsRegister()) from the enabled collection.
 *
 * Note: this function is not thread safe: it modifies a process-wide registry
 * and must not be called while another thread is using the library (register
 * the custom klasses during the application initialization, between
 * #xmlSecInit and #xmlSecShutdown).
 *
 * @param id the transform klass.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformIdsRegisterDisabled(xmlSecTransformId id) {
    int ret;

    xmlSecAssert2(id != xmlSecTransformIdUnknown, -1);
    xmlSecAssert2(id->klassSize >= sizeof(xmlSecTransformKlass), -1);
    xmlSecAssert2(id->objSize >= sizeof(xmlSecTransform), -1);
    xmlSecAssert2(id->name != NULL, -1);

    ret = xmlSecIndexedTransformIdsAdd(&xmlSecAllTransformIds, id);
    if(ret < 0) {
        xmlSecInternalError("xmlSecIndexedTransformIdsAdd(&xmlSecAllTransformIds)", xmlSecTransformIdGetName(id));
        return(-1);
    }

    return(0);
}

/**
 * @brief Looks up a global transform klass by href and usage.
 * @details Looks up a klass in the global collection of all registered klasses
 * (including klasses registered disabled) with the given @p href and @p
 * usage, using the href hash index built by #xmlSecTransformIdsRegister()
 * and #xmlSecTransformIdsRegisterDisabled() instead of scanning the
 * collection. The enabled state is not part of this lookup: processing code
 * checks it separately via #xmlSecTransformCtxIsTransformEnabled()
 * (which defers to #xmlSecTransformIdsIsEnabled() when no local enabled
 * transforms set is specified).
 *
 * @param href the desired transform klass href.
 * @param usage the desired transform usage.
 *
 * @return the transform klass if found or xmlSecTransformIdUnknown otherwise.
 */
xmlSecTransformId
xmlSecTransformIdsFindByHref(const xmlChar* href, xmlSecTransformUsage usage) {
    return(xmlSecIndexedTransformIdsFindByHref(&xmlSecAllTransformIds, href, usage));
}

/**
 * @brief Looks up a global transform klass by name and usage.
 * @details Looks up a klass in the global collection of all registered klasses
 * (including klasses registered disabled) with the given @p name and @p
 * usage, using the name hash index built by #xmlSecTransformIdsRegister()
 * and #xmlSecTransformIdsRegisterDisabled() instead of scanning the
 * collection. The enabled state is not part of this lookup: processing code
 * checks it separately via #xmlSecTransformCtxIsTransformEnabled()
 * (which defers to #xmlSecTransformIdsIsEnabled() when no local enabled
 * transforms set is specified).
 *
 * Klass names are unique across the registered transform klasses (duplicate
 * registrations are rejected), and @p usage is checked against the klass found
 * by name (#xmlSecTransformIdUnknown is returned when the klass does not
 * support @p usage).
 *
 * @param name the desired transform klass name.
 * @param usage the desired transform usage.
 *
 * @return the transform klass if found or xmlSecTransformIdUnknown otherwise.
 */
xmlSecTransformId
xmlSecTransformIdsFindByName(
    const xmlChar* name,
    xmlSecTransformUsage usage
) {
    return(xmlSecIndexedTransformIdsFindByName(&xmlSecAllTransformIds, name, usage));
}

/**
 * @brief Checks whether a transform klass is globally enabled.
 * @details Returns 1 if @p id is enabled by default during the processing of
 * untrusted documents: registered klasses are enabled unless they were
 * registered with #xmlSecTransformIdsRegisterDisabled().
 *
 * Note: this function is not thread safe: it reads the process-wide registry
 * without synchronization (see the notes for the global transform klasses
 * collections).
 *
 * @param id the transform klass to check.
 * @return 1 if the klass is globally enabled, 0 if it is not registered or disabled,
 * or a negative value if an error occurs.
 */
int
xmlSecTransformIdsIsEnabled(xmlSecTransformId id) {
    xmlSecAssert2(id != xmlSecTransformIdUnknown, -1);
    return(xmlSecPtrHashSetContains(&(xmlSecEnabledTransformIds.set), (xmlSecPtr)id));
}

/**
 * @brief Registers default XML Security Library transform klasses.
 * @details Registers default (implemented by XML Security Library)
 * transform klasses: XPath transform, Base64 transform, ...
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformIdsRegisterDefault(void) {
    if(xmlSecTransformIdsRegister(xmlSecTransformBase64Id) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformBase64Id)", NULL);
        return(-1);
    }

    if(xmlSecTransformIdsRegister(xmlSecTransformEnvelopedId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformEnvelopedId)", NULL);
        return(-1);
    }

    /* c14n methods */
    if(xmlSecTransformIdsRegister(xmlSecTransformInclC14NId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformInclC14NId)", NULL);
        return(-1);
    }
    if(xmlSecTransformIdsRegister(xmlSecTransformInclC14NWithCommentsId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformInclC14NWithCommentsId)", NULL);
        return(-1);
    }
    if(xmlSecTransformIdsRegister(xmlSecTransformInclC14N11Id) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformInclC14N11Id)", NULL);
        return(-1);
    }
    if(xmlSecTransformIdsRegister(xmlSecTransformInclC14N11WithCommentsId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformInclC14N11WithCommentsId)", NULL);
        return(-1);
    }
    if(xmlSecTransformIdsRegister(xmlSecTransformExclC14NId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformExclC14NId)", NULL);
        return(-1);
    }
    if(xmlSecTransformIdsRegister(xmlSecTransformExclC14NWithCommentsId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformExclC14NWithCommentsId)", NULL);
        return(-1);
    }

    if(xmlSecTransformIdsRegister(xmlSecTransformXPathId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformXPathId)", NULL);
        return(-1);
    }

    if(xmlSecTransformIdsRegister(xmlSecTransformXPath2Id) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformXPath2Id)", NULL);
        return(-1);
    }

    if(xmlSecTransformIdsRegister(xmlSecTransformXPointerId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformXPointerId)", NULL);
        return(-1);
    }
    if(xmlSecTransformIdsRegister(xmlSecTransformXPointerLegacyId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformXPointerLegacyId)", NULL);
        return(-1);
    }

    /* the Visa3D hack klass has no href: it is never selected from a document,
     * it is inserted programmatically by #xmlSecTransformCtxSetUri() when the
     * Visa3D hack flag is enabled */
    if(xmlSecTransformIdsRegister(xmlSecTransformVisa3DHackId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformVisa3DHackId)", NULL);
        return(-1);
    }

    if(xmlSecTransformIdsRegister(xmlSecTransformRelationshipId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformRelationshipId)", NULL);
        return(-1);
    }

#ifndef XMLSEC_NO_XSLT
    if(xmlSecTransformIdsRegister(xmlSecTransformXsltId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformXsltId)", NULL);
        return(-1);
    }
#endif /* XMLSEC_NO_XSLT */

    return(0);
}

/******************************************************************************
 *
 * utils
 *
 *****************************************************************************/

/**
 * @brief Checks if @p uri matches expected type @p type.
 * @param type the expected URI type.
 * @param uri the uri for checking.
 *
 * @return 1 if @p uri matches @p type, 0 if not, or a negative value if an error occurs.
 */
int
xmlSecTransformUriTypeCheck(xmlSecTransformUriType type, const xmlChar* uri) {
    xmlSecTransformUriType uriType;
    int ret;

    if((uri == NULL) || (xmlSecStrlen(uri) == 0)) {
        uriType = xmlSecTransformUriTypeEmpty;
    } else if(uri[0] == '#') {
        uriType = xmlSecTransformUriTypeSameDocument;
    } else {
        ret = xmlSecIOFileIsLocalUri(uri, NULL);
        if(ret < 0) {
            xmlSecInternalError("xmlSecIOFileIsLocalUri", NULL);
            return(-1);
        }
        if(ret != 0) {
            uriType = xmlSecTransformUriTypeLocal;
        } else {
            uriType = xmlSecTransformUriTypeRemote;
        }
    }
    return(((uriType & type) != 0) ? 1 : 0);
}

/******************************************************************************
 *
 * xmlSecTransform
 *
 *****************************************************************************/
/**
 * @brief Creates a new transform of the specified klass.
 * @details Creates new transform of the @p id klass. The caller is responsible for
 * destroying returned transform using xmlSecTransformDestroy function.
 * @param id the transform id to create.
 *
 * @return pointer to newly created transform or NULL if an error occurs.
 */
xmlSecTransformPtr
xmlSecTransformCreate(xmlSecTransformId id) {
    xmlSecTransformPtr transform;
    int ret;

    xmlSecAssert2(id != NULL, NULL);
    xmlSecAssert2(id->klassSize >= sizeof(xmlSecTransformKlass), NULL);
    xmlSecAssert2(id->objSize >= sizeof(xmlSecTransform), NULL);
    xmlSecAssert2(id->name != NULL, NULL);

    /* Allocate a new xmlSecTransform and fill the fields. */
    transform = (xmlSecTransformPtr)xmlMalloc(id->objSize);
    if(transform == NULL) {
        xmlSecMallocError(id->objSize, NULL);
        return(NULL);
    }
    memset(transform, 0, id->objSize);
    transform->id = id;

    if(id->initialize != NULL) {
        ret = (id->initialize)(transform);
        if(ret < 0) {
            xmlSecInternalError("id->initialize", xmlSecTransformGetName(transform));
            xmlSecTransformDestroy(transform);
            return(NULL);
        }
    }

    ret = xmlSecBufferInitialize(&(transform->inBuf), 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize", xmlSecTransformGetName(transform));
        xmlSecTransformDestroy(transform);
        return(NULL);
    }

    ret = xmlSecBufferInitialize(&(transform->outBuf), 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize", xmlSecTransformGetName(transform));
        xmlSecTransformDestroy(transform);
        return(NULL);
    }

    if(((transform->id->usage & xmlSecTransformUsageKeyDerivationMethod) != 0) ||
       ((transform->id->usage & xmlSecTransformUsageAgreementMethod) != 0)
    ) {
        /* the input (eg the shared secret fed into a KDF) and the output
         * (the derived key) are both sensitive */
        xmlSecBufferMakeSecure(&(transform->inBuf));
        xmlSecBufferMakeSecure(&(transform->outBuf));
    }

    return(transform);
}

/**
 * @brief Destroys a transform object.
 * @details Destroys transform created with xmlSecTransformCreate function.
 * If the transform is part of a transforms chain context, then
 * the caller is responsible for updating context pointers.
 * @param transform the pointer to transform.
 */
void
xmlSecTransformDestroy(xmlSecTransformPtr transform) {
    xmlSecAssert(xmlSecTransformIsValid(transform));
    xmlSecAssert(transform->id->objSize > 0);

    /* first need to remove ourselves from chain */
    xmlSecTransformRemove(transform);

    xmlSecBufferFinalize(&(transform->inBuf));
    xmlSecBufferFinalize(&(transform->outBuf));

    /* we never destroy input nodes, output nodes
     * are destroyed if and only if they are different
     * from input nodes
     */
    if((transform->outNodes != NULL) && (transform->outNodes != transform->inNodes)) {
        xmlSecNodeSetDestroy(transform->outNodes);
    }
    if(transform->id->finalize != NULL) {
        (transform->id->finalize)(transform);
    }
    memset(transform, 0, transform->id->objSize);
    xmlFree(transform);
}

/**
 * @brief Gets the id (klass) of a transform.
 * @param transform the pointer to transform.
 * @return the transform id, or #xmlSecTransformIdUnknown if @p transform is NULL.
 */
xmlSecTransformId
xmlSecTransformGetId(xmlSecTransformPtr transform) {
    xmlSecAssert2(transform != NULL, xmlSecTransformIdUnknown);

    return(transform->id);
}

/**
 * @brief Gets the operation of a transform.
 * @param transform the pointer to transform.
 * @return the transform operation, or #xmlSecTransformOperationNone if @p transform is NULL.
 */
xmlSecTransformOperation
xmlSecTransformGetOperation(xmlSecTransformPtr transform) {
    xmlSecAssert2(transform != NULL, xmlSecTransformOperationNone);

    return(transform->operation);
}

/**
 * @brief Gets the status of a transform.
 * @param transform the pointer to transform.
 * @return the transform status, or #xmlSecTransformStatusNone if @p transform is NULL.
 */
xmlSecTransformStatus
xmlSecTransformGetStatus(xmlSecTransformPtr transform) {
    xmlSecAssert2(transform != NULL, xmlSecTransformStatusNone);

    return(transform->status);
}

/**
 * @brief Gets the flags of a transform.
 * @param transform the pointer to transform.
 * @return the transform flags, or 0 if @p transform is NULL.
 */
unsigned int
xmlSecTransformGetFlags(xmlSecTransformPtr transform) {
    xmlSecAssert2(transform != NULL, 0);

    return(transform->flags);
}

/**
 * @brief Sets the flags of a transform.
 * @param transform the pointer to transform.
 * @param flags the transform flags.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformSetFlags(xmlSecTransformPtr transform, unsigned int flags) {
    xmlSecAssert2(transform != NULL, -1);

    transform->flags = flags;
    return(0);
}

/**
 * @brief Gets the next transform in the chain.
 * @param transform the pointer to transform.
 * @return the next transform, or NULL if @p transform is NULL or has no next transform.
 * The returned transform is owned by the transforms chain; do not destroy it.
 */
xmlSecTransformPtr
xmlSecTransformGetNext(xmlSecTransformPtr transform) {
    xmlSecAssert2(transform != NULL, NULL);

    return(transform->next);
}

/**
 * @brief Gets the previous transform in the chain.
 * @param transform the pointer to transform.
 * @return the previous transform, or NULL if @p transform is NULL or has no
 * previous transform. The returned transform is owned by the transforms chain;
 * do not destroy it.
 */
xmlSecTransformPtr
xmlSecTransformGetPrev(xmlSecTransformPtr transform) {
    xmlSecAssert2(transform != NULL, NULL);

    return(transform->prev);
}

/**
 * @brief Reads a transform from a node.
 * @details Reads transform from the @p node as follows:
 *
 *    1) reads "Algorithm" attribute;
 *
 *    2) checks the lists of known and allowed transforms;
 *
 *    3) calls transform's create method;
 *
 *    4) calls transform's read transform node method;
 *
 *    5) checks that the transform's extra algorithms are enabled.
 * @param node the pointer to the transform's node.
 * @param usage the transform usage (signature, encryption, ...).
 * @param transformCtx the transform's chain processing context.
 *
 * @return pointer to newly created transform or NULL if an error occurs.
 */
xmlSecTransformPtr
xmlSecTransformNodeRead(xmlNodePtr node, xmlSecTransformUsage usage, xmlSecTransformCtxPtr transformCtx) {
    xmlSecTransformPtr transform;
    xmlSecTransformId id;
    xmlChar *href;
    xmlAttrPtr attr;
    const xmlSecTransformId* extraAlgorithms;
    int ret;

    xmlSecAssert2(node != NULL, NULL);
    xmlSecAssert2(transformCtx != NULL, NULL);

    /* the unqualified Algorithm attribute is required and must not be empty
     * per the XML Signature schema */
    attr = xmlHasNsProp(node, xmlSecAttrAlgorithm, NULL);
    if((attr == NULL) || (attr->type != XML_ATTRIBUTE_NODE) || (attr->children == NULL)) {
        xmlSecInvalidNodeAttributeError(node, xmlSecAttrAlgorithm, NULL,
            "empty or missing");
        return(NULL);
    }
    href = xmlNodeListGetString(attr->doc, attr->children, 1);
    if(href == NULL) {
        xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(node));
        return(NULL);
    }
    if((*href) == '\0') {
        xmlSecInvalidNodeAttributeError(node, xmlSecAttrAlgorithm, NULL, "empty");
        xmlFree(href);
        return(NULL);
    }

    id = xmlSecTransformIdsFindByHref(href, usage);
    if(id == xmlSecTransformIdUnknown) {
        xmlSecInternalError2("xmlSecTransformIdsFindByHref", NULL, "href=%s",
            xmlSecErrorsSafeString(href));
        xmlFree(href);
        return(NULL);
    }

    /* check with enabled transforms list */
    ret = xmlSecTransformCtxIsTransformEnabled(transformCtx, id);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxIsTransformEnabled", xmlSecTransformIdGetName(id));
        xmlFree(href);
        return(NULL);
    } else if(ret == 0) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_TRANSFORM_DISABLED, xmlSecTransformIdGetName(id),
            "href=%s", xmlSecErrorsSafeString(href));
        xmlFree(href);
        return(NULL);
    }

    transform = xmlSecTransformCreate(id);
    if(!xmlSecTransformIsValid(transform)) {
        xmlSecInternalError("xmlSecTransformCreate(id)", xmlSecTransformIdGetName(id));
        xmlFree(href);
        return(NULL);
    }

    if(transform->id->readNode != NULL) {
        ret = transform->id->readNode(transform, node, transformCtx);
        if(ret < 0) {
            xmlSecInternalError("readNode", xmlSecTransformGetName(transform));
            xmlSecTransformDestroy(transform);
            xmlFree(href);
            return(NULL);
        }
    }

    /* check that the transform's extra algorithms are enabled */
    extraAlgorithms = xmlSecTransformGetExtraAlgorithms(transform);
    if(extraAlgorithms != NULL) {
        int ii;

        for(ii = 0; extraAlgorithms[ii] != xmlSecTransformIdUnknown; ++ii) {
            ret = xmlSecTransformCtxIsTransformEnabled(transformCtx, extraAlgorithms[ii]);
            if(ret < 0) {
                xmlSecInternalError("xmlSecTransformCtxIsTransformEnabled",
                    xmlSecTransformIdGetName(extraAlgorithms[ii]));
                xmlSecTransformDestroy(transform);
                xmlFree(href);
                return(NULL);
            } else if(ret == 0) {
                xmlSecOtherError2(XMLSEC_ERRORS_R_TRANSFORM_DISABLED,
                    xmlSecTransformIdGetName(extraAlgorithms[ii]),
                    "href=%s", xmlSecErrorsSafeString(xmlSecTransformIdGetHref(extraAlgorithms[ii])));
                xmlSecTransformDestroy(transform);
                xmlFree(href);
                return(NULL);
            }
        }
    }

    /* finally remember the transform node */
    transform->hereNode = node;
    xmlFree(href);
    return(transform);
}

/**
 * @brief Pops data from left transform and pushes to right transform.
 * @details Pops data from @p left transform and pushes it to @p right transform.
 * For binary data the pop/push cycle is repeated until @p left reports the end of
 * the data stream by returning no data; the 0-length result is only accepted when
 * @p left itself finished the data stream (see xmlSecTransformCheckFinished()),
 * so that a source transform that stops producing data early fails instead of
 * silently truncating the data.
 * For XML data exactly one pop/push cycle is performed.
 * @param left the source pumping transform.
 * @param right the destination pumping transform.
 * @param transformCtx the transform's chain processing context.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformPump(
    xmlSecTransformPtr left,
    xmlSecTransformPtr right,
    xmlSecTransformCtxPtr transformCtx
) {
    xmlSecTransformDataType leftType;
    xmlSecTransformDataType rightType;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(left), -1);
    xmlSecAssert2(xmlSecTransformIsValid(right), -1);
    xmlSecAssert2(transformCtx != NULL, -1);
    xmlSecAssert2(transformCtx->binaryChunkSize > 0, -1);

    leftType = xmlSecTransformGetDataType(left, xmlSecTransformModePop, transformCtx);
    rightType = xmlSecTransformGetDataType(right, xmlSecTransformModePush, transformCtx);

    if(((leftType & xmlSecTransformDataTypeXml) != 0) && ((rightType & xmlSecTransformDataTypeXml) != 0)) {
       xmlSecNodeSetPtr nodes = NULL;

        /* the node set may either still be referenced by left->outNodes
         * (the default popXml keeps ownership with left) or the popXml
         * method may transfer its ownership to us (e.g. the xmlParser
         * transform); in the latter case we must release the nodes on
         * error */
        ret = xmlSecTransformPopXml(left, &nodes, transformCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformPopXml", xmlSecTransformGetName(left));
            return(-1);
        }
        if(nodes == NULL) {
            xmlSecInternalError2("xmlSecTransformPopXml", NULL,
                "left transform \"%s\" returned no nodes",
                xmlSecErrorsSafeString(xmlSecTransformGetName(left)));
            return(-1);
        }

        ret = xmlSecTransformPushXml(right, nodes, transformCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformPushXml", xmlSecTransformGetName(right));
            /* if left still owns the nodes (the default popXml keeps
             * left->outNodes set), we must not destroy them; otherwise the
             * ownership was transferred to us (e.g. by the xmlParser transform),
             * so clear all references to the nodes and destroy them */
            if(nodes != left->outNodes) {
                xmlSecTransformCtxClearNodeRefs(transformCtx, nodes);
                xmlSecNodeSetDestroy(nodes);
            }
            return(-1);
        }
        /* if left still owns the nodes (the default popXml keeps
         * left->outNodes set), we must not destroy them; otherwise the
         * ownership was transferred to us (e.g. by the xmlParser transform),
         * so clear all references to the nodes and destroy them */
        if(nodes != left->outNodes) {
            xmlSecTransformCtxClearNodeRefs(transformCtx, nodes);
            xmlSecNodeSetDestroy(nodes);
        }
    }  else if(((leftType & xmlSecTransformDataTypeBin) != 0) && ((rightType & xmlSecTransformDataTypeBin) != 0)) {
        xmlSecByte* buf;
        int final = 0;

        buf = xmlMalloc(transformCtx->binaryChunkSize);
        if(buf == NULL) {
            xmlSecMallocError(transformCtx->binaryChunkSize, NULL);
            return(-1);
        }

        do {
            xmlSecSize bufSize = 0;
            ret = xmlSecTransformPopBin(left, buf, transformCtx->binaryChunkSize, &bufSize, transformCtx);
            if(ret < 0) {
                xmlSecInternalError("xmlSecTransformPopBin", xmlSecTransformGetName(left));
                xmlFree(buf);
                return(-1);
            }
            if(bufSize == 0) {
                /* The source transform returned no data. Accept this as the end of the data
                 * stream only if the source itself is done with it: otherwise a klass that
                 * simply stops producing data (while keeping unprocessed input or unreturned
                 * output, or while reporting a non final status) would silently truncate
                 * the data pushed through the chain (see xmlSecTransformCheckFinished()). */
                if(xmlSecTransformCheckFinished(left) != 1) {
                    xmlSecInternalError("xmlSecTransformCheckFinished", xmlSecTransformGetName(left));
                    xmlFree(buf);
                    return(-1);
                }
                final = 1;
            } else {
                final = 0;
            }
            ret = xmlSecTransformPushBin(right, buf, bufSize, final, transformCtx);
            if(ret < 0) {
                xmlSecInternalError("xmlSecTransformPushBin", xmlSecTransformGetName(right));
                xmlFree(buf);
                return(-1);
            }
        } while(final == 0);

        xmlFree(buf);
    } else {
        xmlSecInvalidTransformError2(left,
            "transforms input/output data formats do not match, right transform=\"%s\"",
            xmlSecErrorsSafeString(xmlSecTransformGetName(right)));
        return(-1);
    }
    return(0);
}


/**
 * @brief Sets the transform's key.
 * @param transform the pointer to transform.
 * @param key the pointer to key.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformSetKey(xmlSecTransformPtr transform, xmlSecKeyPtr key) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(key != NULL, -1);

    if(transform->id->setKey != NULL) {
        return((transform->id->setKey)(transform, key));
    }
    return(0);
}

/**
 * @brief Sets the key requirements for @p transform in @p keyReq.
 * @details Sets the key requirements for @p transform in the @p keyReq.
 * @param transform the pointer to transform.
 * @param keyReq the pointer to keys requirements object.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformSetKeyReq(xmlSecTransformPtr transform, xmlSecKeyReqPtr keyReq) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(keyReq != NULL, -1);

    keyReq->keyId       = xmlSecKeyDataIdUnknown;
    keyReq->keyType     = xmlSecKeyDataTypeUnknown;
    keyReq->keyUsage    = xmlSecKeyUsageAny;
    keyReq->keyBitsSize = 0;

    if(transform->id->setKeyReq != NULL) {
        return((transform->id->setKeyReq)(transform, keyReq));
    }
    return(0);
}

/**
 * @brief Verifies data against the transform's processing results.
 * @details Verifies the data with transform's processing results
 * (for digest, HMAC and signature transforms). The verification
 * result is stored in the status of @p transform (see #xmlSecTransformGetStatus).
 * @param transform the pointer to transform.
 * @param data the binary data for verification.
 * @param dataSize the data size.
 * @param transformCtx the transform's chain processing context.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformVerify(xmlSecTransformPtr transform, const xmlSecByte* data,
                    xmlSecSize dataSize, xmlSecTransformCtxPtr transformCtx) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(transform->id->verify != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    return((transform->id->verify)(transform, data, dataSize, transformCtx));
}

/**
 * @brief Verifies binary results from base64-decoded node content.
 * @details Gets the @p node content, base64 decodes it and calls xmlSecTransformVerify
 * function to verify binary results.
 * @param transform the pointer to transform.
 * @param node the pointer to node.
 * @param transformCtx the transform's chain processing context.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformVerifyNodeContent(
    xmlSecTransformPtr transform,
    xmlNodePtr node,
    xmlSecTransformCtxPtr transformCtx
) {
    xmlSecBuffer buffer;
    const xmlSecByte* data;
    xmlSecSize dataSize;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ret = xmlSecBufferInitialize(&buffer, 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize", xmlSecTransformGetName(transform));
        return(-1);
    }

    ret = xmlSecBufferBase64NodeContentRead(&buffer, node);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferBase64NodeContentRead", xmlSecTransformGetName(transform));
        xmlSecBufferFinalize(&buffer);
        return(-1);
    }

    data = xmlSecBufferGetData(&buffer);
    dataSize = xmlSecBufferGetSize(&buffer);
    if((data == NULL) || (dataSize == 0)) {
        xmlSecInvalidNodeContentError(node, xmlSecTransformGetName(transform),
            "empty content: the base64 data produced no binary data");
        xmlSecBufferFinalize(&buffer);
        return(-1);
    }

    ret = xmlSecTransformVerify(transform, data, dataSize, transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformVerify", xmlSecTransformGetName(transform));
        xmlSecBufferFinalize(&buffer);
        return(-1);
    }

    xmlSecBufferFinalize(&buffer);
    return(0);
}

/**
 * @brief Gets transform input or output data type (binary or XML).
 * @details Gets transform input (@p mode is "push") or output (@p mode is "pop") data
 * type (binary or XML).
 * @param transform the pointer to transform.
 * @param mode the data mode (push or pop).
 * @param transformCtx the transform's chain processing context.
 *
 * @return the transform's data type for the @p mode operation.
 */
xmlSecTransformDataType
xmlSecTransformGetDataType(xmlSecTransformPtr transform, xmlSecTransformMode mode,
                    xmlSecTransformCtxPtr transformCtx) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), xmlSecTransformDataTypeUnknown);
    xmlSecAssert2(transform->id->getDataType != NULL, xmlSecTransformDataTypeUnknown);

    return((transform->id->getDataType)(transform, mode, transformCtx));
}

/**
 * @brief Gets the list of the extra algorithms for the transform.
 * @details Gets the list of the extra algorithms (transform ids) associated
 * with the @p transform. The list is NULL terminated or NULL if there are no
 * extra algorithms. The returned list is owned by the transform and shouldn't
 * be modified or freed by the caller.
 * @param transform the pointer to transform.
 *
 * @return NULL terminated list of transform ids or NULL if there are no extra algorithms.
 */
const xmlSecTransformId*
xmlSecTransformGetExtraAlgorithms(xmlSecTransformPtr transform) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), NULL);

    if(transform->id->getExtraAlgorithms == NULL) {
        return(NULL);
    }
    return((transform->id->getExtraAlgorithms)(transform));
}

/**
 * @brief Processes binary data and pushes results to next transform.
 * @details Processes binary @p data and pushes results to next transform.
 * @param transform the pointer to transform object.
 * @param data the input binary data.
 * @param dataSize the input data size.
 * @param final the flag: if set to 1 then it's the last
 *                      data chunk.
 * @param transformCtx the pointer to transform context object.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformPushBin(xmlSecTransformPtr transform, const xmlSecByte* data,
                    xmlSecSize dataSize, int final, xmlSecTransformCtxPtr transformCtx) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(transform->id->pushBin != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    return((transform->id->pushBin)(transform, data, dataSize, final, transformCtx));
}

/**
 * @brief Pops data from previous transform, processes it, and returns result.
 * @details Pops data from previous transform in the chain, processes data and
 * returns result in the @p data buffer. The size of returned data is
 * placed in the @p dataSize.
 * @param transform the pointer to transform object.
 * @param data the buffer to store result data.
 * @param maxDataSize the size of the buffer @p data.
 * @param dataSize the pointer to returned data size.
 * @param transformCtx the pointer to transform context object.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformPopBin(xmlSecTransformPtr transform, xmlSecByte* data,
                    xmlSecSize maxDataSize, xmlSecSize* dataSize, xmlSecTransformCtxPtr transformCtx) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(transform->id->popBin != NULL, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(dataSize != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    return((transform->id->popBin)(transform, data, maxDataSize, dataSize, transformCtx));
}

/**
 * @brief Processes nodes and pushes result to the next transform.
 * @details Processes @p nodes and pushes result to the next transform in the chain.
 * @param transform the pointer to transform object.
 * @param nodes the input nodes.
 * @param transformCtx the pointer to transform context object.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformPushXml(xmlSecTransformPtr transform, xmlSecNodeSetPtr nodes,
                    xmlSecTransformCtxPtr transformCtx) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(transform->id->pushXml != NULL, -1);
    xmlSecAssert2(nodes != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    return((transform->id->pushXml)(transform, nodes, transformCtx));
}

/**
 * @brief Pops data from previous transform, processes it, and returns nodes.
 * @details Pops data from previous transform in the chain, processes the data and
 * returns result in @p nodes.
 * @param transform the pointer to transform object.
 * @param nodes the pointer to store pointer to result nodes.
 * @param transformCtx the pointer to transform context object.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformPopXml(xmlSecTransformPtr transform, xmlSecNodeSetPtr* nodes,
                    xmlSecTransformCtxPtr transformCtx) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(transform->id->popXml != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    return((transform->id->popXml)(transform, nodes, transformCtx));
}

/* returns 1 if the transform is a digest or signature method, 0 otherwise */
static int
xmlSecTransformIsDigestOrSignature(xmlSecTransformPtr transform) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), 0);

    if((transform->id->usage & xmlSecTransformUsageDigestMethod) != 0) {
        return(1);
    }
    if((transform->id->usage & xmlSecTransformUsageSignatureMethod) != 0) {
        return(1);
    }
    return(0);
}

/*
 * Returns 1 if the input data is ok, 0 if the input is empty and not allowed,
 * or a negative value if an error occurs.
 *
 * Note: this check relies on "transform->inTotalSize", which is maintained by the
 * default implementations of the binary data methods
 * (xmlSecTransformDefaultPushBin() and xmlSecTransformDefaultPopBin()). A transform
 * klass that overrides pushBin or popBin must keep "inTotalSize" up to date for all
 * the input data it receives, otherwise valid non empty input is rejected as empty
 * at the final execute (the check fails closed).
 */
static int
xmlSecTransformCheckNonEmptyInput(xmlSecTransformPtr transform, xmlSecTransformCtxPtr transformCtx) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    /* only digest and signature transforms are affected */
    if(xmlSecTransformIsDigestOrSignature(transform) != 1) {
        return(1);
    }

    /* empty input is allowed if the flag is set */
    if((transformCtx->flags & XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT) != 0) {
        return(1);
    }

    /* if the input is non empty we are good */
    if(transform->inTotalSize > 0) {
        return(1);
    }

    return(0);
}

/*
 * Returns 1 if the transform finished the data stream, 0 if it did not,
 * or a negative value if an error occurs.
 *
 * This is the end-of-stream part of the transform klass contract (see
 * xmlSecTransformCtxCheckFinished()): when the end of the data stream is reached
 * the transform must have consumed everything pushed to (or popped into) it and
 * must have returned everything it produced, otherwise the produced data is
 * silently truncated.
 *
 * Note: only the data pushed through the default binary methods is tracked in
 * "inBuf"/"outBuf" so a klass with custom binary methods is checked for the
 * data types it actually uses (both buffers are simply empty for the klasses
 * that don't use them, e.g. the XML parser transform). A klass that does not
 * track its "status" at all (e.g. the InputURI source transform or the XML only
 * transforms like Enveloped or XPath) is left with xmlSecTransformStatusNone and
 * is accepted: there is nothing to verify for such a klass.
 */
/* the declaration is in transform_helpers.h: this function is shared with
 * the transforms chain context code in transforms_ctx.c */
int
xmlSecTransformCheckFinished(xmlSecTransformPtr transform) {
    xmlSecSize size;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);

    /* everything pushed to (or popped into) the transform must be processed */
    size = xmlSecBufferGetSize(&(transform->inBuf));
    if(size != 0) {
        xmlSecInvalidTransformError2(transform,
            "end of data stream reached with unprocessed input data of size=" XMLSEC_SIZE_FMT, size);
        return(0);
    }

    /* everything the transform produced must be pushed to the next transform;
     * for the last transform in the chain the default push method consumes the
     * output itself (see xmlSecTransformDefaultPushBin()) */
    size = xmlSecBufferGetSize(&(transform->outBuf));
    if(size != 0) {
        xmlSecInvalidTransformError2(transform,
            "end of data stream reached with unpushed output data of size=" XMLSEC_SIZE_FMT, size);
        return(0);
    }

    /* a klass that tracks its status must reach a final state; "Ok" is set by
     * the verify method (see xmlSecTransformVerifyMethod) and is final too,
     * "Working" or "Fail" mean the stream was not processed to the end */
    switch(transform->status) {
        case xmlSecTransformStatusNone:
        case xmlSecTransformStatusOk:
        case xmlSecTransformStatusFinished:
            break;
        default:
            xmlSecInvalidTransformStatusError2(transform,
                "end of data stream reached and the transform is not finished");
            return(0);
    }
    return(1);
}

/**
 * @brief Executes a transform (used by default push/pop methods).
 * @details Executes transform (used by default popBin/pushBin/popXml/pushXml methods).
 * Empty (0-length) input for digest and signature transforms is rejected with
 * an error unless the XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT flag is set
 * in the transform context.
 * @param transform the pointer to transform.
 * @param last the flag: if set to 1 then it's the last data chunk.
 * @param transformCtx the transform's chain processing context.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformExecute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr transformCtx) {
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(transform->id->execute != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    /* reject empty (0-length) input for digest and signature transforms
     * (unless explicitly allowed via the transform context flags) */
    if(last != 0) {
        ret = xmlSecTransformCheckNonEmptyInput(transform, transformCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformCheckNonEmptyInput", xmlSecTransformGetName(transform));
            return(-1);
        } else if(ret == 0) {
            xmlSecInvalidDataError("empty (0-length) input is not allowed for digest and signature transforms", xmlSecTransformGetName(transform));
            return(-1);
        }
    }

    return((transform->id->execute)(transform, last, transformCtx));
}

/**
 * @brief Prints transform's debug information to @p output.
 * @param transform the pointer to transform.
 * @param output the pointer to output FILE.
 */
void
xmlSecTransformDebugDump(xmlSecTransformPtr transform, FILE* output) {
    xmlSecAssert(xmlSecTransformIsValid(transform));
    xmlSecAssert(output != NULL);

    fprintf(output, "=== Transform: %s (href=%s)\n",
                xmlSecErrorsSafeString(transform->id->name),
                xmlSecErrorsSafeString(transform->id->href));
}

/**
 * @brief Prints transform's debug information to @p output in XML format.
 * @details Prints transform's debug information to @p output in XML format.
 * @param transform the pointer to transform.
 * @param output the pointer to output FILE.
 */
void
xmlSecTransformDebugXmlDump(xmlSecTransformPtr transform, FILE* output) {
    xmlSecAssert(xmlSecTransformIsValid(transform));
    xmlSecAssert(output != NULL);

    fprintf(output, "<Transform name=\"");
    xmlSecPrintXmlString(output, transform->id->name);
    fprintf(output, "\" href=\"");
    xmlSecPrintXmlString(output, transform->id->href);
    fprintf(output, "\" />\n");
}

/******************************************************************************
 *
 * Operations on transforms chain
 *
 *****************************************************************************/
/**
 * @brief Connects two transforms in the chain, inserting a conversion if needed.
 * @details If the data object is a node-set and the next transform requires octets,
 * the signature application MUST attempt to convert the node-set to an octet
 * stream using Canonical XML [XML-C14N].
 *
 * The story is different if the right transform is base64 decode
 * (http://www.w3.org/TR/xmldsig-core/#sec-Base-64):
 *
 * This transform requires an octet stream for input. If an XPath node-set
 * (or sufficiently functional alternative) is given as input, then it is
 * converted to an octet stream by performing operations logically equivalent
 * to 1) applying an XPath transform with expression self::text(), then 2)
 * taking the string-value of the node-set. Thus, if an XML element is
 * identified by a barename XPointer in the Reference URI, and its content
 * consists solely of base64 encoded character data, then this transform
 * automatically strips away the start and end tags of the identified element
 * and any of its descendant elements as well as any descendant comments and
 * processing instructions. The output of this transform is an octet stream.
 * @param left the pointer to left (prev) transform.
 * @param right the pointer to right (next) transform.
 * @param transformCtx the transform's chain processing context.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformConnect(
    xmlSecTransformPtr left,
    xmlSecTransformPtr right,
    xmlSecTransformCtxPtr transformCtx
) {
    xmlSecTransformDataType leftType;
    xmlSecTransformDataType rightType;
    xmlSecTransformId middleId;
    xmlSecTransformPtr middle;

    xmlSecAssert2(xmlSecTransformIsValid(left), -1);
    xmlSecAssert2(xmlSecTransformIsValid(right), -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    /* both transforms must be free: connecting a transform that already has a
     * neighbor would drop that link and corrupt the chains, and connecting a
     * transform to itself creates a loop the teardown cannot walk out of */
    if(left == right) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_OPERATION, xmlSecTransformGetName(left),
            "transform cannot be connected to itself");
        return(-1);
    }
    if((left->next != NULL) || (right->prev != NULL)) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_OPERATION, xmlSecTransformGetName(right),
            "transform already has a neighbor, left=\"%s\"",
            xmlSecErrorsSafeString(xmlSecTransformGetName(left)));
        return(-1);
    }
    /* @p left and @p right must not already belong to the same chain:
     * connecting the tail of a chain to its head would close a cycle
     * that teardown and traversal loops cannot walk out of. Walk the
     * chain starting at @p right (its ->next links are intact, as
     * @p left->next == NULL was checked above) and reject if @p left
     * is found. */
    if((left->prev != NULL) && (right->next != NULL)) {
        xmlSecTransformPtr cur;

        for(cur = right; cur != NULL; cur = cur->next) {
            if(cur == left) {
                xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_OPERATION, xmlSecTransformGetName(left),
                    "transforms already belong to the same chain");
                return(-1);
            }
        }
    }

    leftType = xmlSecTransformGetDataType(left, xmlSecTransformModePop, transformCtx);
    rightType = xmlSecTransformGetDataType(right, xmlSecTransformModePush, transformCtx);

    /* happy case first: nothing needs to be done */
    if(
        (((leftType & xmlSecTransformDataTypeBin) != 0) && ((rightType & xmlSecTransformDataTypeBin) != 0)) ||
        (((leftType & xmlSecTransformDataTypeXml) != 0) && ((rightType & xmlSecTransformDataTypeXml) != 0))
    ) {

        left->next = right;
        right->prev = left;
        return(0);
    }

    if(((leftType & xmlSecTransformDataTypeBin) != 0) &&
        ((rightType & xmlSecTransformDataTypeXml) != 0)) {

        /* need to insert parser */
        middleId = xmlSecTransformXmlParserId;
    } else if(((leftType & xmlSecTransformDataTypeXml) != 0) &&
        ((rightType & xmlSecTransformDataTypeBin) != 0)) {

        /* need to insert c14n or special pre-base64 transform */
        if(xmlSecTransformCheckId(right, xmlSecTransformBase64Id)) {
            middleId = xmlSecTransformRemoveXmlTagsC14NId;
        } else {
            middleId = xmlSecTransformInclC14NId;
        }
    } else {
        xmlSecInvalidTransformError2(left,
            "transforms types do not match, right transform=\"%s\"",
            xmlSecErrorsSafeString(xmlSecTransformGetName(right)));
        return(-1);
    }

    /* Insert transform: the conversions chosen above (xmlSecTransformXmlParserId,
     * xmlSecTransformInclC14NId, or the special pre-Base64
     * xmlSecTransformRemoveXmlTagsC14NId) are mandated by the XML-DSIG
     * reference processing model (sec. 4.3.3.2) and are selected by the engine
     * from the chain data types. They are deliberately exempt from the
     * xmlSecTransformCtxIsTransformEnabled() checks (and thus from
     * xmlSecTransformIdsIsEnabled()) against ctx->enabledTransforms; they are
     * created through xmlSecTransformCreate(), which bypasses the checks. */
    middle = xmlSecTransformCreate(middleId);
    if(middle == NULL) {
        xmlSecInternalError("xmlSecTransformCreate", xmlSecTransformIdGetName(middleId));
        return(-1);
    }
    left->next = middle;
    middle->prev = left;
    middle->next = right;
    right->prev = middle;
    return(0);
}

/**
 * @brief Removes @p transform from the chain.
 * @details If the transform is part of a transforms chain context, then
 * the caller is responsible for updating context pointers.
 * @param transform the pointer to xmlSecTransform structure.
 */
void
xmlSecTransformRemove(xmlSecTransformPtr transform) {
    xmlSecAssert(xmlSecTransformIsValid(transform));

    if(transform->next != NULL) {
        transform->next->prev = transform->prev;
    }
    if(transform->prev != NULL) {
        transform->prev->next = transform->next;
    }
    transform->next = transform->prev = NULL;
}


/******************************************************************************
 *
 * Default callbacks, most of the transforms can use them
 *
 *****************************************************************************/
/**
 * @brief Gets transform data type by analyzing available push/pop methods.
 * @details Gets transform input (@p mode is "push") or output (@p mode is "pop") data
 * type (binary or XML) by analyzing available pushBin/popBin/pushXml/popXml
 * methods.
 * @param transform the pointer to transform.
 * @param mode the data mode (push or pop).
 * @param transformCtx the transform's chain processing context.
 *
 * @return the transform's data type for the @p mode operation.
 */
xmlSecTransformDataType
xmlSecTransformDefaultGetDataType(xmlSecTransformPtr transform, xmlSecTransformMode mode,
                                  xmlSecTransformCtxPtr transformCtx) {
    xmlSecTransformDataType type = xmlSecTransformDataTypeUnknown;

    xmlSecAssert2(xmlSecTransformIsValid(transform), xmlSecTransformDataTypeUnknown);
    xmlSecAssert2(transformCtx != NULL, xmlSecTransformDataTypeUnknown);

    /* we'll try to guess the data type based on the handlers we have */
    switch(mode) {
        case xmlSecTransformModePush:
            if(transform->id->pushBin != NULL) {
                type |= xmlSecTransformDataTypeBin;
            }
            if(transform->id->pushXml != NULL) {
                type |= xmlSecTransformDataTypeXml;
            }
            break;
        case xmlSecTransformModePop:
            if(transform->id->popBin != NULL) {
                type |= xmlSecTransformDataTypeBin;
            }
            if(transform->id->popXml != NULL) {
                type |= xmlSecTransformDataTypeXml;
            }
            break;
        default:
            xmlSecUnsupportedEnumValueError("mode", mode, xmlSecTransformGetName(transform));
            return(xmlSecTransformDataTypeUnknown);
    }

    return(type);
}

/**
 * @brief Processes binary data via execute method and pushes results.
 * @details Processes binary @p data by calling transform's execute method and pushes
 * results to next transform. When @p transform is the last in the chain (i.e. its
 * next transform is NULL), the produced output is consumed (removed from the
 * transform's output buffer) instead of being pushed; this is required for the
 * processing loop to terminate. A transform that uses this method as the last one
 * in a chain must therefore store its results elsewhere (e.g. in a dedicated
 * buffer, as the membuf transform does).
 * The loop keeps calling the execute method until all input data is processed
 * (@p transform's input buffer is empty) and all produced output is pushed to the
 * next transform; the execute method is called with @p last set to 1 only once all
 * the input data is received. The transform klass must produce its final output and
 * consume its input in that call: a klass that leaves data in its input or output
 * buffer is rejected by xmlSecTransformCtxCheckFinished() when the chain finishes
 * (otherwise the data would be silently truncated).
 * @param transform the pointer to transform object.
 * @param data the input binary data.
 * @param dataSize the input data size.
 * @param final the flag: if set to 1 then it's the last
 *                      data chunk.
 * @param transformCtx the pointer to transform context object.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformDefaultPushBin(
    xmlSecTransformPtr transform,
    const xmlSecByte* data,
    xmlSecSize dataSize,
    int final,
    xmlSecTransformCtxPtr transformCtx
) {
    xmlSecSize inSize = 0;
    xmlSecSize outSize = 0;
    int finalData = 0;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(transformCtx != NULL, -1);
    xmlSecAssert2(transformCtx->binaryChunkSize > 0, -1);

    do {
        /* append data to input buffer */
        if(dataSize > 0) {
            xmlSecSize chunkSize;

            xmlSecAssert2(data != NULL, -1);

            chunkSize = dataSize;
            if(chunkSize > transformCtx->binaryChunkSize) {
                chunkSize = transformCtx->binaryChunkSize;
            }

            ret = xmlSecBufferAppend(&(transform->inBuf), data, chunkSize);
            if(ret < 0) {
                xmlSecInternalError2("xmlSecBufferAppend", xmlSecTransformGetName(transform),
                    "size=" XMLSEC_SIZE_FMT, chunkSize);
                return(-1);
            }

            /* keep track of the total input size received (saturated) */
            if(transform->inTotalSize <= (XMLSEC_SIZE_MAX - chunkSize)) {
                transform->inTotalSize += chunkSize;
            } else {
                transform->inTotalSize = XMLSEC_SIZE_MAX;
            }

            dataSize -= chunkSize;
            data += chunkSize;
        }

        /* process data */
        finalData = (((dataSize == 0) && (final != 0)) ? 1 : 0);
        ret = xmlSecTransformExecute(transform, finalData, transformCtx);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecTransformExecute", xmlSecTransformGetName(transform),
                "finalData=%d", finalData);
            return(-1);
        }

        /* push data to the next transform */
        inSize = xmlSecBufferGetSize(&(transform->inBuf));
        outSize = xmlSecBufferGetSize(&(transform->outBuf));
        if(inSize > 0) {
            finalData = 0;
        }

        /* we don't want to push too much */
        if(outSize > transformCtx->binaryChunkSize) {
            outSize = transformCtx->binaryChunkSize;
            finalData = 0;
        }
        if((transform->next != NULL) && ((outSize > 0) || (finalData != 0))) {
            ret = xmlSecTransformPushBin(transform->next,
                            xmlSecBufferGetData(&(transform->outBuf)),
                            outSize,
                            finalData,
                            transformCtx);
            if(ret < 0) {
                xmlSecInternalError3("xmlSecTransformPushBin", xmlSecTransformGetName(transform->next),
                    "final=%d;outSize=" XMLSEC_SIZE_FMT, finalData, outSize);
                return(-1);
            }
        }

        /* remove data anyway */
        if(outSize > 0) {
            ret = xmlSecBufferRemoveHead(&(transform->outBuf), outSize);
            if(ret < 0) {
                xmlSecInternalError2("xmlSecBufferRemoveHead", xmlSecTransformGetName(transform),
                    "size=" XMLSEC_SIZE_FMT, outSize);
                return(-1);
            }
        }
    } while((dataSize > 0) || (outSize > 0));

    return(0);
}

/**
 * @brief Pops and processes data via execute method, returns result.
 * @details Pops data from previous transform in the chain, processes data by calling
 * transform's execute method and returns result in the @p data buffer. The
 * size of returned data is placed in the @p dataSize.
 * The data from the previous transform is pulled until the previous transform
 * reports the end of the data stream (returns no data); the execute method is
 * called with @p last set to 1 in the iteration that received no more data.
 * The transform klass must produce its final output and consume its input in
 * that call: a klass that leaves data in its input or output buffer or that does
 * not report a final status is rejected by xmlSecTransformCtxCheckFinished()
 * (for push driven chains) or by xmlSecTransformPump() (for pull driven chains),
 * otherwise the data would be silently truncated.
 * @param transform the pointer to transform object.
 * @param data the buffer to store result data.
 * @param maxDataSize the size of the buffer @p data.
 * @param dataSize the pointer to returned data size.
 * @param transformCtx the pointer to transform context object.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformDefaultPopBin(
    xmlSecTransformPtr transform,
    xmlSecByte* data,
    xmlSecSize maxDataSize,
    xmlSecSize* dataSize,
    xmlSecTransformCtxPtr transformCtx
) {
    xmlSecSize outSize;
    int final = 0;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(dataSize != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);
    xmlSecAssert2(transformCtx->binaryChunkSize > 0, -1);

    while((xmlSecBufferGetSize(&(transform->outBuf)) == 0) && (final == 0)) {
        /* read data from previous transform if exist */
        if(transform->prev != NULL) {
            xmlSecSize inSize, chunkSize;

            inSize = xmlSecBufferGetSize(&(transform->inBuf));
            chunkSize = transformCtx->binaryChunkSize;

            /* make sure (inSize + chunkSize) does not overflow */
            if(inSize > (XMLSEC_SIZE_MAX - chunkSize)) {
                xmlSecInvalidSizeMoreThanError("inSize", inSize, (XMLSEC_SIZE_MAX - chunkSize), NULL);
                return(-1);
            }

            /* ensure that we have space for at least one data chunk */
            ret = xmlSecBufferSetMaxSize(&(transform->inBuf), inSize + chunkSize);
            if(ret < 0) {
                xmlSecInternalError2("xmlSecBufferSetMaxSize", xmlSecTransformGetName(transform),
                    "size=" XMLSEC_SIZE_FMT, (inSize + chunkSize));
                return(-1);
            }

            /* get data from previous transform */
            ret = xmlSecTransformPopBin(
                transform->prev,
                xmlSecBufferGetData(&(transform->inBuf)) + inSize,
                chunkSize,
                &chunkSize,
                transformCtx
            );
            if(ret < 0) {
                xmlSecInternalError("xmlSecTransformPopBin", xmlSecTransformGetName(transform->prev));
                return(-1);
            }

            /* adjust our size if needed */
            if(chunkSize > 0) {
                ret = xmlSecBufferSetSize(&(transform->inBuf), inSize + chunkSize);
                if(ret < 0) {
                    xmlSecInternalError2("xmlSecBufferSetSize", xmlSecTransformGetName(transform),
                        "size=" XMLSEC_SIZE_FMT, (inSize + chunkSize));
                    return(-1);
                }

                /* keep track of the total input size received (saturated) */
                if(transform->inTotalSize <= (XMLSEC_SIZE_MAX - chunkSize)) {
                    transform->inTotalSize += chunkSize;
                } else {
                    transform->inTotalSize = XMLSEC_SIZE_MAX;
                }

                /* the previous transform returned some data so we are not final:
                 * the loop condition guarantees that "final" is still 0 here */
            } else {
                /* the previous transform returned no data: accept this as the end of
                 * the data stream only if the previous transform itself is done with
                 * it, otherwise a klass that simply stops producing data (while
                 * keeping unprocessed input or unreturned output) would silently
                 * truncate the data (see xmlSecTransformPump()) */
                if(xmlSecTransformCheckFinished(transform->prev) != 1) {
                    xmlSecInternalError("xmlSecTransformCheckFinished",
                        xmlSecTransformGetName(transform->prev));
                    return(-1);
                }
                final = 1; /* the previous transform is done, we are done too */
            }
        } else {
            final = 1; /* no previous transform, we are "permanently final" */
        }

        /* execute our transform */
        ret = xmlSecTransformExecute(transform, final, transformCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformExecute", xmlSecTransformGetName(transform));
            return(-1);
        }
    }

    /* copy result (if any) */
    outSize = xmlSecBufferGetSize(&(transform->outBuf));
    if(outSize > maxDataSize) {
        outSize = maxDataSize;
    }

    /* we don't want to put too much */
    if(outSize > transformCtx->binaryChunkSize) {
        outSize = transformCtx->binaryChunkSize;
    }
    if(outSize > 0) {
        xmlSecAssert2(xmlSecBufferGetData(&(transform->outBuf)), -1);

        memcpy(data, xmlSecBufferGetData(&(transform->outBuf)), outSize);

        ret = xmlSecBufferRemoveHead(&(transform->outBuf), outSize);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBufferRemoveHead", xmlSecTransformGetName(transform),
                "size=" XMLSEC_SIZE_FMT, outSize);
            return(-1);
        }
    }

    /* set the result size */
    (*dataSize) = outSize;
    return(0);
}

/**
 * @brief Processes nodes via execute method and pushes result.
 * @details Processes @p nodes by calling transform's execute method and pushes
 * result to the next transform in the chain.
 * @param transform the pointer to transform object.
 * @param nodes the input nodes.
 * @param transformCtx the pointer to transform context object.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformDefaultPushXml(
    xmlSecTransformPtr transform,
    xmlSecNodeSetPtr nodes,
    xmlSecTransformCtxPtr transformCtx
) {
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(transform->inNodes == NULL, -1);
    xmlSecAssert2(transform->outNodes == NULL, -1);
    xmlSecAssert2(nodes != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    /* execute our transform */
    transform->inNodes = nodes;
    ret = xmlSecTransformExecute(transform, 1, transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformExecute", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* push result to the next transform (if exists) */
    if(transform->next != NULL) {
        if(transform->outNodes == NULL) {
            xmlSecInvalidTransformError2(transform,
                "transform \"%s\" produced no output nodes",
                xmlSecErrorsSafeString(xmlSecTransformGetName(transform)));
            return(-1);
        }
        ret = xmlSecTransformPushXml(transform->next, transform->outNodes, transformCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformPushXml", xmlSecTransformGetName(transform->next));
            return(-1);
        }
    }
    return(0);
}

/**
 * @brief Pops data, processes via execute method, and returns result nodes.
 * @details Pops data from previous transform in the chain, processes the data
 * by calling transform's execute method and returns result in @p nodes.
 * @param transform the pointer to transform object.
 * @param nodes the pointer to store pointer to result nodes.
 * @param transformCtx the pointer to transform context object.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformDefaultPopXml(
    xmlSecTransformPtr transform,
    xmlSecNodeSetPtr* nodes,
    xmlSecTransformCtxPtr transformCtx
) {
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(transform->inNodes == NULL, -1);
    xmlSecAssert2(transform->outNodes == NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    /* pop result from the prev transform (if exists) */
    if(transform->prev != NULL) {
        ret = xmlSecTransformPopXml(transform->prev, &(transform->inNodes), transformCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformPopXml", xmlSecTransformGetName(transform->prev));
            return(-1);
        }
    }

    /* execute our transform */
    ret = xmlSecTransformExecute(transform, 1, transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformExecute", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* return result if requested */
    if(nodes != NULL) {
        (*nodes) = transform->outNodes;
    }

    return(0);
}

/******************************************************************************
 *
 * Transform Ids list
 *
 *****************************************************************************/
static xmlSecPtrListKlass xmlSecTransformIdListKlass = {
    BAD_CAST "transform-ids-list",
    NULL,                                                       /* xmlSecPtrDuplicateItemMethod duplicateItem; */
    NULL,                                                       /* xmlSecPtrDestroyItemMethod destroyItem; */
    NULL,                                                       /* xmlSecPtrDebugDumpItemMethod debugDumpItem; */
    NULL,                                                       /* xmlSecPtrDebugDumpItemMethod debugXmlDumpItem; */
};

/**
 * @brief Gets the transform id list klass.
 *
 * @return pointer to the transform id list klass.
 */
xmlSecPtrListId
xmlSecTransformIdListGetKlass(void) {
    return(&xmlSecTransformIdListKlass);
}

/**
 * @brief Looks up @p transformId in @p list.
 * @param list the pointer to transform ids list.
 * @param transformId the transform klass.
 *
 * @return 1 if @p transformId is found in the @p list, 0 if not and a negative
 * value if an error occurs.
 */
int
xmlSecTransformIdListFind(xmlSecPtrListPtr list, xmlSecTransformId transformId) {
    xmlSecSize i, size;

    xmlSecAssert2(xmlSecPtrListCheckId(list, xmlSecTransformIdListId), -1);
    xmlSecAssert2(transformId != NULL, -1);

    size = xmlSecPtrListGetSize(list);
    for(i = 0; i < size; ++i) {
        if((xmlSecTransformId)xmlSecPtrListGetItem(list, i) == transformId) {
            return(1);
        }
    }
    return(0);
}

/**
 * @brief Looks up a transform klass by href and usage in the list.
 * @details Looks up a transform klass in the list with given @p href and @p usage in @p list.
 * @param list the pointer to transform ids list.
 * @param href the desired transform klass href.
 * @param usage the desired transform usage.
 *
 * @return the transform klass if found or xmlSecTransformIdUnknown otherwise.
 */
xmlSecTransformId
xmlSecTransformIdListFindByHref(xmlSecPtrListPtr list, const xmlChar* href,
                            xmlSecTransformUsage usage) {
    xmlSecTransformId transformId;
    xmlSecSize i, size;

    xmlSecAssert2(xmlSecPtrListCheckId(list, xmlSecTransformIdListId), xmlSecTransformIdUnknown);
    xmlSecAssert2(href != NULL, xmlSecTransformIdUnknown);

    size = xmlSecPtrListGetSize(list);
    for(i = 0; i < size; ++i) {
        transformId = (xmlSecTransformId)xmlSecPtrListGetItem(list, i);
        xmlSecAssert2(transformId != xmlSecTransformIdUnknown, xmlSecTransformIdUnknown);

        if(((usage & transformId->usage) != 0) && (transformId->href != NULL) &&
           xmlStrEqual(href, transformId->href)) {
           return(transformId);
        }
    }
    return(xmlSecTransformIdUnknown);
}

/**
 * @brief Looks up a transform klass by name and usage in the list.
 * @details Looks up a transform klass in the list with given @p name and @p usage in @p list.
 * @param list the pointer to transform ids list.
 * @param name the desired transform klass name.
 * @param usage the desired transform usage.
 *
 * @return the transform klass if found or xmlSecTransformIdUnknown otherwise.
 */
xmlSecTransformId
xmlSecTransformIdListFindByName(
    xmlSecPtrListPtr list,
    const xmlChar* name,
    xmlSecTransformUsage usage
) {
    xmlSecTransformId transformId;
    xmlSecSize i, size;

    xmlSecAssert2(xmlSecPtrListCheckId(list, xmlSecTransformIdListId), xmlSecTransformIdUnknown);
    xmlSecAssert2(name != NULL, xmlSecTransformIdUnknown);

    size = xmlSecPtrListGetSize(list);
    for(i = 0; i < size; ++i) {
        transformId = (xmlSecTransformId)xmlSecPtrListGetItem(list, i);
        xmlSecAssert2(transformId != xmlSecTransformIdUnknown, xmlSecTransformIdUnknown);

        if(
            ((usage & transformId->usage) != 0) &&
            (transformId->name != NULL) &&
            xmlStrEqual(name, transformId->name)
        ) {

           return(transformId);
        }
    }
    return(xmlSecTransformIdUnknown);
}

/**
 * @brief Prints transform ids list debug information to @p output.
 * @details Prints transform ids list debug information to @p output.
 * @param list the pointer to transform ids list.
 * @param output the pointer to output FILE.
 */
void
xmlSecTransformIdListDebugDump(xmlSecPtrListPtr list, FILE* output) {
    xmlSecTransformId transformId;
    xmlSecSize i, size;

    xmlSecAssert(xmlSecPtrListCheckId(list, xmlSecTransformIdListId));
    xmlSecAssert(output != NULL);

    size = xmlSecPtrListGetSize(list);
    for(i = 0; i < size; ++i) {
        transformId = (xmlSecTransformId)xmlSecPtrListGetItem(list, i);
        xmlSecAssert(transformId != NULL);
        xmlSecAssert(transformId->name != NULL);

        if(i > 0) {
            fprintf(output, ",\"%s\"", (const char*)transformId->name);
        } else {
            fprintf(output, "\"%s\"", (const char*)transformId->name);
        }
    }
    fprintf(output, "\n");
}

/**
 * @brief Prints transform ids list debug information to @p output in XML format.
 * @details Prints transform ids list debug information to @p output in XML format.
 * @param list the pointer to transform ids list.
 * @param output the pointer to output FILE.
 */
void
xmlSecTransformIdListDebugXmlDump(xmlSecPtrListPtr list, FILE* output) {
    xmlSecTransformId transformId;
    xmlSecSize i, size;

    xmlSecAssert(xmlSecPtrListCheckId(list, xmlSecTransformIdListId));
    xmlSecAssert(output != NULL);

    fprintf(output, "<TransformIdsList>\n");
    size = xmlSecPtrListGetSize(list);
    for(i = 0; i < size; ++i) {
        transformId = (xmlSecTransformId)xmlSecPtrListGetItem(list, i);
        xmlSecAssert(transformId != NULL);
        xmlSecAssert(transformId->name != NULL);

        fprintf(output, "<TransformId name=\"");
        xmlSecPrintXmlString(output, transformId->name);
        fprintf(output, "\" />\n");
    }
    fprintf(output, "</TransformIdsList>\n");
}

/******************************************************************************
 *
 * IO buffers for transforms
 *
 *****************************************************************************/
typedef struct _xmlSecTransformIOBuffer                 xmlSecTransformIOBuffer,
                                                        *xmlSecTransformIOBufferPtr;
typedef enum {
    xmlSecTransformIOBufferModeRead,
    xmlSecTransformIOBufferModeWrite
} xmlSecTransformIOBufferMode;

struct _xmlSecTransformIOBuffer {
    xmlSecTransformIOBufferMode         mode;
    xmlSecTransformPtr                  transform;
    xmlSecTransformCtxPtr               transformCtx;
};

static xmlSecTransformIOBufferPtr xmlSecTransformIOBufferCreate (xmlSecTransformIOBufferMode mode,
                                                                 xmlSecTransformPtr transform,
                                                                 xmlSecTransformCtxPtr transformCtx);
static void     xmlSecTransformIOBufferDestroy                  (xmlSecTransformIOBufferPtr buffer);
static int      xmlSecTransformIOBufferRead                     (xmlSecTransformIOBufferPtr buffer,
                                                                 xmlSecByte *buf,
                                                                 int len);
static int      xmlSecTransformIOBufferWrite                    (xmlSecTransformIOBufferPtr buffer,
                                                                 const xmlSecByte *buf,
                                                                 int len);
static int      xmlSecTransformIOBufferClose                    (xmlSecTransformIOBufferPtr buffer);


/**
 * @brief Creates an output buffer to write data to @p transform.
 * @details Creates output buffer to write data to @p transform.
 * @param transform the pointer to transform.
 * @param transformCtx the pointer to transform context object.
 *
 * @return pointer to new output buffer or NULL if an error occurs.
 */
xmlOutputBufferPtr
xmlSecTransformCreateOutputBuffer(xmlSecTransformPtr transform, xmlSecTransformCtxPtr transformCtx) {
    xmlSecTransformIOBufferPtr buffer;
    xmlSecTransformDataType type;
    xmlOutputBufferPtr output;

    xmlSecAssert2(xmlSecTransformIsValid(transform), NULL);
    xmlSecAssert2(transformCtx != NULL, NULL);

    /* check that we have binary push method for this transform */
    type = xmlSecTransformGetDataType(transform, xmlSecTransformModePush, transformCtx);
    if((type & xmlSecTransformDataTypeBin) == 0) {
        xmlSecInvalidTransformError2(transform,
            "push binary data not supported, type=\"" XMLSEC_ENUM_FMT "\"",
            XMLSEC_ENUM_CAST(type));
        return(NULL);
    }

    buffer = xmlSecTransformIOBufferCreate(xmlSecTransformIOBufferModeWrite, transform, transformCtx);
    if(buffer == NULL) {
        xmlSecInternalError("xmlSecTransformIOBufferCreate",
                            xmlSecTransformGetName(transform));
        return(NULL);
    }

    output = xmlOutputBufferCreateIO((xmlOutputWriteCallback)xmlSecTransformIOBufferWrite,
                                     (xmlOutputCloseCallback)xmlSecTransformIOBufferClose,
                                     buffer,
                                     NULL);
    if(output == NULL) {
        xmlSecXmlError("xmlOutputBufferCreateIO", xmlSecTransformGetName(transform));
        xmlSecTransformIOBufferDestroy(buffer);
        return(NULL);
    }

    return(output);
}

/**
 * @brief Creates an input buffer to read data from @p transform.
 * @details Creates input buffer to read data from @p transform.
 * @param transform the pointer to transform.
 * @param transformCtx the pointer to transform context object.
 *
 * @return pointer to new input buffer or NULL if an error occurs.
 */
xmlParserInputBufferPtr
xmlSecTransformCreateInputBuffer(xmlSecTransformPtr transform, xmlSecTransformCtxPtr transformCtx) {
    xmlSecTransformIOBufferPtr buffer;
    xmlSecTransformDataType type;
    xmlParserInputBufferPtr input;

    xmlSecAssert2(xmlSecTransformIsValid(transform), NULL);
    xmlSecAssert2(transformCtx != NULL, NULL);

    /* check that we have binary pop method for this transform */
    type = xmlSecTransformGetDataType(transform, xmlSecTransformModePop, transformCtx);
    if((type & xmlSecTransformDataTypeBin) == 0) {
        xmlSecInvalidTransformError2(transform,
            "pop binary data not supported, type=\"" XMLSEC_ENUM_FMT "\"",
            XMLSEC_ENUM_CAST(type));
        return(NULL);
    }

    buffer = xmlSecTransformIOBufferCreate(xmlSecTransformIOBufferModeRead, transform, transformCtx);
    if(buffer == NULL) {
        xmlSecInternalError("xmlSecTransformIOBufferCreate",
                            xmlSecTransformGetName(transform));
        return(NULL);
    }

    input = xmlParserInputBufferCreateIO((xmlInputReadCallback)xmlSecTransformIOBufferRead,
                                     (xmlInputCloseCallback)xmlSecTransformIOBufferClose,
                                     buffer,
                                     XML_CHAR_ENCODING_NONE);
    if(input == NULL) {
        xmlSecXmlError("xmlParserInputBufferCreateIO", xmlSecTransformGetName(transform));
        xmlSecTransformIOBufferDestroy(buffer);
        return(NULL);
    }

    return(input);
}

static xmlSecTransformIOBufferPtr
xmlSecTransformIOBufferCreate(xmlSecTransformIOBufferMode mode, xmlSecTransformPtr transform,
                              xmlSecTransformCtxPtr transformCtx) {
    xmlSecTransformIOBufferPtr buffer;

    xmlSecAssert2(xmlSecTransformIsValid(transform), NULL);
    xmlSecAssert2(transformCtx != NULL, NULL);

    buffer = (xmlSecTransformIOBufferPtr)xmlMalloc(sizeof(xmlSecTransformIOBuffer));
    if(buffer == NULL) {
        xmlSecMallocError(sizeof(xmlSecTransformIOBuffer), NULL);
        return(NULL);
    }
    memset(buffer, 0, sizeof(xmlSecTransformIOBuffer));

    buffer->mode = mode;
    buffer->transform = transform;
    buffer->transformCtx = transformCtx;

    return(buffer);
}

static void
xmlSecTransformIOBufferDestroy(xmlSecTransformIOBufferPtr buffer) {
    xmlSecAssert(buffer != NULL);

    memset(buffer, 0, sizeof(xmlSecTransformIOBuffer));
    xmlFree(buffer);
}

static int
xmlSecTransformIOBufferRead(xmlSecTransformIOBufferPtr buffer, xmlSecByte *buf, int len) {
    xmlSecSize size;
    int ret;
    int res;

    xmlSecAssert2(buffer != NULL, -1);
    xmlSecAssert2(buffer->mode == xmlSecTransformIOBufferModeRead, -1);
    xmlSecAssert2(xmlSecTransformIsValid(buffer->transform), -1);
    xmlSecAssert2(buffer->transformCtx != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);

    XMLSEC_SAFE_CAST_INT_TO_SIZE(len, size, return(-1), xmlSecTransformGetName(buffer->transform));
    ret = xmlSecTransformPopBin(buffer->transform, buf, size, &size, buffer->transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformPopBin", xmlSecTransformGetName(buffer->transform));
        return(-1);
    }

    /* IO transform may return less data than requested or even no data at all (eg waiting for more input) */
    XMLSEC_SAFE_CAST_SIZE_TO_INT(size, res, return(-1), NULL);
    return(res);
}

static int
xmlSecTransformIOBufferWrite(xmlSecTransformIOBufferPtr buffer,
                            const xmlSecByte *buf, int len) {
    xmlSecSize size;
    int ret;
    int res;

    xmlSecAssert2(buffer != NULL, -1);
    xmlSecAssert2(buffer->mode == xmlSecTransformIOBufferModeWrite, -1);
    xmlSecAssert2(xmlSecTransformIsValid(buffer->transform), -1);
    xmlSecAssert2(buffer->transformCtx != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);

    XMLSEC_SAFE_CAST_INT_TO_SIZE(len, size, return(-1), xmlSecTransformGetName(buffer->transform));
    ret = xmlSecTransformPushBin(buffer->transform, buf, size, 0, buffer->transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformPushBin",
                            xmlSecTransformGetName(buffer->transform));
        return(-1);
    }
    XMLSEC_SAFE_CAST_SIZE_TO_INT(size, res, return(-1), NULL);
    return(res);
}

static int
xmlSecTransformIOBufferClose(xmlSecTransformIOBufferPtr buffer) {
    int ret;

    xmlSecAssert2(buffer != NULL, -1);
    xmlSecAssert2(xmlSecTransformIsValid(buffer->transform), -1);
    xmlSecAssert2(buffer->transformCtx != NULL, -1);

    /* need to flush write buffer before destroying */
    if(buffer->mode == xmlSecTransformIOBufferModeWrite) {
        ret = xmlSecTransformPushBin(buffer->transform, NULL, 0, 1, buffer->transformCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformPushBin", xmlSecTransformGetName(buffer->transform));
            xmlSecTransformIOBufferDestroy(buffer);
            return(-1);
        }
    }

    xmlSecTransformIOBufferDestroy(buffer);
    return(0);
}
