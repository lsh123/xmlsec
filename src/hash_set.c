/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief Pointer hash set implementation.
 */
#include "globals.h"

#include <stdint.h>
#include <string.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/errors.h>
#include <xmlsec/hash_set.h>


/**
 * @brief Hashes a pointer for the hash set.
 * @param ptr the pointer to hash.
 * @return the hash value for @p ptr.
 */
static inline xmlSecSize
xmlSecPtrHashSetHash(xmlSecPtr ptr) {
    uintptr_t value;

    xmlSecAssert2(ptr != NULL, 0);

    value = (uintptr_t)ptr;

    /* mix the pointer bits: pointers are aligned, so the low bits alone
     * do not distinguish entries well */
    value ^= value >> 16;
    value *= (uintptr_t)0x7feb352dU;
    value ^= value >> 15;
    return((xmlSecSize)value);
}

/**
 * @brief Probes @p set for @p ptr.
 * @details Requires a non-empty table (@p set->size > 0). On return, @p *pos
 * holds the slot of @p ptr if present, or the first empty slot on the probe
 * chain if absent.
 * @param data the pointer to the hash set data.
 * @param size the number of slots in @p data.
 * @param ptr the pointer to probe for.
 * @param pos the pointer to the output slot index.
 * @return 1 if @p ptr is present, 0 if it is absent.
 */
static inline int
xmlSecPtrHashSetProbe(xmlSecPtr* data, xmlSecSize size, xmlSecPtr ptr, xmlSecSize* pos) {
    xmlSecSize mask;
    xmlSecSize hash;
    xmlSecSize cur, start;

    xmlSecAssert2(data != NULL, 0);
    xmlSecAssert2(ptr != NULL, 0);
    xmlSecAssert2(pos != NULL, 0);
    xmlSecAssert2(size > 0, 0);

    hash = xmlSecPtrHashSetHash(ptr);
    mask = size - 1;
    cur = start = hash & mask;
    while(data[cur] != NULL) {
        if(data[cur] == ptr) {
            (*pos) = cur;
            return(1);
        }
        cur = (cur + 1) & mask;
        if(cur == start) {
            xmlSecInternalError("pointer hash set probe looped around", NULL);
            return(-1);
        }
    }

    /* not found; return the first empty slot */
    (*pos) = cur;
    return(0);
}
/**
 * @brief Grows the hash set to at least one more entry.
 * @details Doubles the table (starting from
 * #XMLSEC_PTR_HASH_SET_INITIAL_SIZE for an empty hash set) and reinserts
 * the existing entries. On failure the hash set is left unchanged.
 * @param set the pointer to the hash set.
 * @return 0 on success or a negative value if an error occurs.
 */
static int
xmlSecPtrHashSetGrow(xmlSecPtrHashSetPtr set) {
    xmlSecPtr* oldData;
    xmlSecSize oldSize;
    xmlSecPtr* newData;
    xmlSecSize newSize;
    xmlSecSize newPos, ii;
    int ret;

    xmlSecAssert2(set != NULL, -1);

    oldData = set->data;
    oldSize = set->size;
    if(set->size == 0) {
        newSize = XMLSEC_PTR_HASH_SET_INITIAL_SIZE;
    } else {
        if(oldSize > (XMLSEC_SIZE_MAX / 2)) {
            xmlSecInvalidSizeMoreThanError("pointer hash set size", oldSize, XMLSEC_SIZE_MAX / 2, NULL);
            return(-1);
        }
        newSize = oldSize * 2;
    }
    if(newSize > (XMLSEC_SIZE_MAX / sizeof(xmlSecPtr))) {
        xmlSecInvalidSizeMoreThanError("pointer hash set size", newSize,
            XMLSEC_SIZE_MAX / sizeof(xmlSecPtr), NULL);
        return(-1);
    }

    newData = (xmlSecPtr*)xmlMalloc(newSize * sizeof(xmlSecPtr));
    if(newData == NULL) {
        xmlSecMallocError(newSize * sizeof(xmlSecPtr), NULL);
        return(-1);
    }
    memset(newData, 0, newSize * sizeof(xmlSecPtr));

    /* reinsert the old entries into the new table */
    for(ii = 0; ii < oldSize; ++ii) {
        xmlSecPtr oldPtr = (oldData != NULL) ? oldData[ii] : NULL;
        if(oldPtr == NULL) {
            continue;
        }

        ret = xmlSecPtrHashSetProbe(newData, newSize, oldPtr, &newPos);
        if(ret < 0) {
            xmlSecInternalError("xmlSecPtrHashSetProbe", NULL);
            xmlFree(newData);
            return(-1);
        }
        if(ret == 1) {
            /* found duplicate (defensive check, should not happen) */
            xmlSecInternalError("xmlSecPtrHashSetProbe found duplicate after checking already", NULL);
            xmlFree(newData);
            return(-1);
        }
        newData[newPos] = oldPtr;
    }

    /* swap and free */
    set->data = newData;
    set->size = newSize;
    if(oldData != NULL) {
        xmlFree(oldData);
    }

    /* done */
    return(0);
}

/**
 * @brief Initializes a hash set object.
 * @details Initializes the hash set embedded in @p set. The caller is
 * responsible for cleaning up by calling #xmlSecPtrHashSetFinalize.
 * @param set the pointer to the hash set to initialize.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecPtrHashSetInitialize(xmlSecPtrHashSetPtr set) {
    xmlSecAssert2(set != NULL, -1);

    memset(set, 0, sizeof(xmlSecPtrHashSet));

    return(0);
}

/**
 * @brief Cleans up a hash set object.
 * @details Cleans up the hash set initialized with
 * #xmlSecPtrHashSetInitialize. Calling this function on a zeroed (never
 * initialized or already finalized) hash set is a no-op. The stored
 * pointers are not freed.
 * @param set the pointer to the hash set.
 */
void
xmlSecPtrHashSetFinalize(xmlSecPtrHashSetPtr set) {
    xmlSecAssert(set != NULL);

    if(set->data != NULL) {
        xmlFree(set->data);
    }
    memset(set, 0, sizeof(xmlSecPtrHashSet));
}

/**
 * @brief Creates a new hash set object.
 * @details Creates a new hash set object. The caller is responsible for
 * freeing the returned hash set by calling #xmlSecPtrHashSetDestroy.
 * @return pointer to the newly allocated hash set or NULL if an error occurs.
 */
xmlSecPtrHashSetPtr
xmlSecPtrHashSetCreate(void) {
    xmlSecPtrHashSetPtr set;
    int ret;

    set = (xmlSecPtrHashSetPtr)xmlMalloc(sizeof(xmlSecPtrHashSet));
    if(set == NULL) {
        xmlSecMallocError(sizeof(xmlSecPtrHashSet), NULL);
        return(NULL);
    }

    ret = xmlSecPtrHashSetInitialize(set);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrHashSetInitialize", NULL);
        xmlFree(set);
        return(NULL);
    }

    return(set);
}

/**
 * @brief Destroys a hash set object.
 * @details Destroys @p set created with #xmlSecPtrHashSetCreate. The stored
 * pointers are not freed.
 * @param set the pointer to the hash set.
 */
void
xmlSecPtrHashSetDestroy(xmlSecPtrHashSetPtr set) {
    xmlSecAssert(set != NULL);

    xmlSecPtrHashSetFinalize(set);
    xmlFree(set);
}

/**
 * @brief Creates a new copy of @p set.
 * @details Creates a new hash set holding the same pointers as @p set
 * (the pointers themselves are shared, not duplicated). An empty @p set
 * produces a new empty hash set.
 * @param set the pointer to the hash set to duplicate.
 * @return pointer to the newly allocated hash set or NULL if an error occurs.
 */
xmlSecPtrHashSetPtr
xmlSecPtrHashSetDuplicate(xmlSecPtrHashSetPtr set) {
    xmlSecPtrHashSetPtr newSet;
    xmlSecSize ii;
    int ret;

    xmlSecAssert2(set != NULL, NULL);

    newSet = xmlSecPtrHashSetCreate();
    if(newSet == NULL) {
        xmlSecInternalError("xmlSecPtrHashSetCreate", NULL);
        return(NULL);
    }
    for(ii = 0; ii < set->size; ++ii) {
        if(set->data[ii] == NULL) {
            continue;
        }
        ret = xmlSecPtrHashSetAdd(newSet, set->data[ii]);
        if(ret < 0) {
            xmlSecInternalError("xmlSecPtrHashSetAdd", NULL);
            xmlSecPtrHashSetDestroy(newSet);
            return(NULL);
        }
    }
    return(newSet);
}

/**
 * @brief Adds @p ptr to the hash set.
 * @details Adds @p ptr to @p set if it is not already present. The hash set
 * does not take ownership of @p ptr.
 * @param set the pointer to the hash set.
 * @param ptr the pointer to add.
 * @return 1 if @p ptr was added, 0 if it was already present, or a negative
 * value if an error occurs.
 */
int
xmlSecPtrHashSetAdd(xmlSecPtrHashSetPtr set, xmlSecPtr ptr) {
    xmlSecSize pos;
    int ret;

    xmlSecAssert2(set != NULL, -1);
    xmlSecAssert2(ptr != NULL, -1);

    if(set->size == 0) {
        if(xmlSecPtrHashSetGrow(set) < 0) {
            return(-1);
        }
        /* empty table: probe for the first free slot */
        ret = xmlSecPtrHashSetProbe(set->data, set->size, ptr, &pos);
        if(ret < 0) {
            xmlSecInternalError("xmlSecPtrHashSetProbe", NULL);
            return(-1);
        }
        if(ret == 1) {
            /* found duplicate */
            return(0);
        }
    } else {
        /* check for a duplicate before growing, so re-adding an existing
         * pointer at the load threshold does not double the table */
        ret = xmlSecPtrHashSetProbe(set->data, set->size, ptr, &pos);
        if(ret < 0) {
            xmlSecInternalError("xmlSecPtrHashSetProbe", NULL);
            return(-1);
        }
        if(ret == 1) {
            /* found duplicate */
            return(0);
        }
        /* keep the load factor at or below 50% */
        if(set->count >= (set->size / 2)) {
            if(xmlSecPtrHashSetGrow(set) < 0) {
                return(-1);
            }
            /* the table was replaced; re-probe for the free slot */
            ret = xmlSecPtrHashSetProbe(set->data, set->size, ptr, &pos);
            if(ret < 0) {
                xmlSecInternalError("xmlSecPtrHashSetProbe", NULL);
                return(-1);
            }
            if(ret == 1) {
                /* found duplicate (defensive check, should not happen) */
                xmlSecInternalError("xmlSecPtrHashSetProbe found duplicate after checking already", NULL);
                return(-1);
            }
        }
    }

    /* success: insert new element */
    set->data[pos] = ptr;
    ++set->count;
    return(1);
}

/**
 * @brief Checks whether @p ptr is in the hash set.
 * @param set the pointer to the hash set.
 * @param ptr the pointer to look up.
 * @return 1 if @p ptr is present in @p set, 0 otherwise, or a negative value
 * if an error occurs.
 */
int
xmlSecPtrHashSetContains(xmlSecPtrHashSetPtr set, xmlSecPtr ptr) {
    xmlSecSize pos;
    int ret;

    xmlSecAssert2(set != NULL, 0);
    xmlSecAssert2(ptr != NULL, 0);

    if(set->size == 0) {
        return(0);
    }
    ret = xmlSecPtrHashSetProbe(set->data, set->size, ptr, &pos);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrHashSetProbe", NULL);
        return(-1);
    }
    return((ret == 1) ? 1 : 0);
}

/**
 * @brief Gets the number of pointers in the hash set.
 * @param set the pointer to the hash set.
 * @return the number of pointers in @p set.
 */
xmlSecSize
xmlSecPtrHashSetGetSize(xmlSecPtrHashSetPtr set) {
    xmlSecAssert2(set != NULL, 0);

    return(set->count);
}

/**
 * @brief Checks whether a hash set is empty.
 * @param set the pointer to the hash set (might be NULL).
 * @return 1 if @p set holds no pointers (or is NULL), 0 otherwise.
 */
int
xmlSecPtrHashSetIsEmpty(xmlSecPtrHashSetPtr set) {
    return(((set == NULL) || (set->count == 0)) ? 1 : 0);
}
