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
#include <xmlsec/private/hashset.h>


/**
 * @brief Hashes a pointer for the hash set.
 * @param ptr the pointer to hash.
 * @return the hash value for @p ptr.
 */
static xmlSecSize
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
 * @brief The default hash set equality check: pointer identity.
 * @param ptr1 the first pointer to compare.
 * @param ptr2 the second pointer to compare.
 * @return 1 if @p ptr1 and @p ptr2 are the same pointer, 0 otherwise.
 */
static int
xmlSecPtrHashSetEqual(xmlSecPtr ptr1, xmlSecPtr ptr2) {
    return((ptr1 == ptr2) ? 1 : 0);
}

/**
 * @brief Probes @p data for @p ptr.
 * @details Requires a non-empty table (@p size > 0). On return, @p *pos
 * holds the slot of @p ptr if present, or the first empty slot on the
 * probe chain if absent.
 * @param data the pointer to the hash set data.
 * @param size the number of slots in @p data.
 * @param ptr the pointer to probe for.
 * @param pos the pointer to the output slot index.
 * @param hashFunc the hash callback to use.
 * @param equalFunc the equality callback to use.
 * @return 1 if @p ptr is present, 0 if it is absent.
 */
static inline int
xmlSecPtrHashSetProbe(
    xmlSecPtr* data,
    xmlSecSize size,
    xmlSecPtr ptr,
    xmlSecSize* pos,
    xmlSecPtrHashSetHashFunc hashFunc,
    xmlSecPtrHashSetEqualFunc equalFunc
) {
    xmlSecSize hash;
    xmlSecSize cur, start;

    xmlSecAssert2(data != NULL, 0);
    xmlSecAssert2(ptr != NULL, 0);
    xmlSecAssert2(pos != NULL, 0);
    xmlSecAssert2(size > 0, 0);
    xmlSecAssert2(hashFunc != NULL, 0);
    xmlSecAssert2(equalFunc != NULL, 0);

    hash = hashFunc(ptr);
    cur = start = hash % size;
    while(data[cur] != NULL) {
        if(equalFunc(data[cur], ptr) != 0) {
            (*pos) = cur;
            return(1);
        }
        ++cur;
        if(cur >= size) {
            cur %= size;
        }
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
 * @details Grows the table by the factor selected by the set allocation
 * mode via xmlSecAllocModeGrowSize(); an empty hash set grows
 * to XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA. The existing entries are
 * reinserted into the new table. On failure the hash set is left unchanged.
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

    newSize = xmlSecAllocModeGrowSize(
        set->allocMode,
        oldSize,
        XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA,
        XMLSEC_PTR_HASH_SET_GROW_MAX_SIZE_DELTA
    );
    if(newSize == 0) {
        xmlSecInternalError("xmlSecAllocModeGrowSize", NULL);

        return(-1);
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

        ret = xmlSecPtrHashSetProbe(newData, newSize, oldPtr, &newPos, set->hashFunc, set->equalFunc);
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
 * @brief Initializes a hash set object with the default callbacks and flags.
 * @details Initializes the hash set embedded in @p set with the
 * default pointer hash, pointer identity check, and no flags. The caller is
 * responsible for cleaning up by calling xmlSecPtrHashSetFinalize. Use
 * xmlSecPtrHashSetInitializeEx to select custom callbacks or flags.
 * @param set the pointer to the hash set to initialize.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecPtrHashSetInitialize(xmlSecPtrHashSetPtr set) {
    return(xmlSecPtrHashSetInitializeEx(set, NULL, NULL, XMLSEC_PTR_HASH_SET_FLAGS_DEFAULT));
}

/**
 * @brief Initializes a hash set object with custom callbacks and flags.
 * @details Initializes the hash set embedded in @p set. The caller is
 * responsible for cleaning up by calling xmlSecPtrHashSetFinalize.
 * The callbacks and @p flags are saved in @p set and used by all
 * subsequent operations on it; a NULL @p hashFunc or @p equalFunc
 * selects the default pointer hash / pointer identity check. The table
 * growth factor is set to the project-wide default allocation mode (see
 * #xmlSecAllocModeSetDefault); call xmlSecPtrHashSetSetAllocMode on @p set
 * to select a different allocation mode.
 * @param set the pointer to the hash set to initialize.
 * @param hashFunc the hash callback to save, or NULL for the default.
 * @param equalFunc the equality callback to save, or NULL for the default.
 * @param flags the hash set flags.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecPtrHashSetInitializeEx(
    xmlSecPtrHashSetPtr set,
    xmlSecPtrHashSetHashFunc hashFunc,
    xmlSecPtrHashSetEqualFunc equalFunc,
    unsigned int flags
) {
    xmlSecAssert2(set != NULL, -1);

    memset(set, 0, sizeof(xmlSecPtrHashSet));
    set->hashFunc  = (hashFunc != NULL) ? hashFunc : xmlSecPtrHashSetHash;
    set->equalFunc = (equalFunc != NULL) ? equalFunc : xmlSecPtrHashSetEqual;
    set->flags     = flags;
    set->allocMode = xmlSecAllocModeGetDefault();
    return(0);
}

/**
 * @brief Cleans up a hash set object.
 * @details Cleans up the hash set initialized with
 * xmlSecPtrHashSetInitialize. Calling this function on a zeroed
 * (never initialized or already finalized) hash set is a no-op. The
 * stored pointers are not freed.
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
 * @brief Creates a new hash set object with the default callbacks and flags.
 * @details Creates a new hash set object with the default pointer hash,
 * pointer identity check, and no flags. The caller is responsible
 * for freeing the returned hash set by calling xmlSecPtrHashSetDestroy.
 * Use xmlSecPtrHashSetCreateEx to select custom callbacks or flags.
 * @return pointer to the newly allocated hash set or NULL if an error occurs.
 */
xmlSecPtrHashSetPtr
xmlSecPtrHashSetCreate(void) {
    return(xmlSecPtrHashSetCreateEx(NULL, NULL, XMLSEC_PTR_HASH_SET_FLAGS_DEFAULT));
}

/**
 * @brief Creates a new hash set object with custom callbacks and flags.
 * @details Creates a new hash set object. The caller is responsible for
 * freeing the returned hash set by calling xmlSecPtrHashSetDestroy.
 * The callbacks and @p flags are saved in the returned hash set and
 * used by all subsequent operations on it; a NULL @p hashFunc or
 * @p equalFunc selects the default pointer hash / pointer identity
 * check. The table growth factor is set to the project-wide default
 * allocation mode (see xmlSecPtrHashSetInitializeEx).
 * @param hashFunc the hash callback to save, or NULL for the default.
 * @param equalFunc the equality callback to save, or NULL for the default.
 * @param flags the hash set flags.
 * @return pointer to the newly allocated hash set or NULL if an error occurs.
 */
xmlSecPtrHashSetPtr
xmlSecPtrHashSetCreateEx(
    xmlSecPtrHashSetHashFunc hashFunc,
    xmlSecPtrHashSetEqualFunc equalFunc,
    unsigned int flags
) {
    xmlSecPtrHashSetPtr set;
    int ret;

    set = (xmlSecPtrHashSetPtr)xmlMalloc(sizeof(xmlSecPtrHashSet));
    if(set == NULL) {
        xmlSecMallocError(sizeof(xmlSecPtrHashSet), NULL);
        return(NULL);
    }

    ret = xmlSecPtrHashSetInitializeEx(set, hashFunc, equalFunc, flags);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrHashSetInitializeEx", NULL);
        xmlFree(set);
        return(NULL);
    }

    return(set);
}

/**
 * @brief Destroys a hash set object.
 * @details Destroys @p set created with xmlSecPtrHashSetCreate. The stored
 * pointers are not freed. Destroying a NULL @p set is a no-op.
 * @param set the pointer to the hash set (might be NULL).
 */
void
xmlSecPtrHashSetDestroy(xmlSecPtrHashSetPtr set) {

    if(set == NULL) {
        return;
    }

    xmlSecPtrHashSetFinalize(set);
    xmlFree(set);
}

/**
 * @brief Creates a new copy of @p set.
 * @details Creates a new hash set holding the same pointers as @p set
 * (the pointers themselves are shared, not duplicated), with the same
 * callbacks, flags, and allocation mode. An empty @p set produces a new
 * empty hash set.
 * @param set the pointer to the hash set to duplicate.
 * @return pointer to the newly allocated hash set or NULL if an error occurs.
 */
xmlSecPtrHashSetPtr
xmlSecPtrHashSetDuplicate(xmlSecPtrHashSetPtr set) {
    xmlSecPtrHashSetPtr newSet;
    xmlSecSize ii;
    int ret;

    xmlSecAssert2(set != NULL, NULL);

    /* preserve the source callbacks, flags, and allocation mode
     * (NULL means the default, as stored) */
    newSet = xmlSecPtrHashSetCreateEx(set->hashFunc, set->equalFunc, set->flags);
    if(newSet == NULL) {
        xmlSecInternalError("xmlSecPtrHashSetCreateEx", NULL);
        return(NULL);
    }
    newSet->allocMode = set->allocMode;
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
 * @brief Appends pointers from one hash set to another.
 * @details Adds all pointers stored in @p src to @p dst using
 * #xmlSecPtrHashSetAdd(); duplicates (as defined by the @p dst equality
 * callback) are skipped. The pointers are shared, not copied or duplicated.
 * Appending a set to itself is a no-op. If @p dst and @p src use different
 * hash or equality callbacks then @p dst callbacks determine the membership
 * of the appended pointers.
 * @param dst the pointer to the destination hash set.
 * @param src the pointer to the source hash set.
 * @return 0 on success or a negative value if an error occurs. On error
 * @p dst may contain some of the pointers appended before the error.
 */
int
xmlSecPtrHashSetAppend(xmlSecPtrHashSetPtr dst, xmlSecPtrHashSetPtr src) {
    xmlSecSize ii;
    int ret;

    xmlSecAssert2(dst != NULL, -1);
    xmlSecAssert2(dst->hashFunc != NULL, -1);
    xmlSecAssert2(dst->equalFunc != NULL, -1);
    xmlSecAssert2(src != NULL, -1);

    if(dst == src) {
        return(0);
    }

    for(ii = 0; ii < src->size; ++ii) {
        if(src->data[ii] == NULL) {
            continue;
        }
        ret = xmlSecPtrHashSetAdd(dst, src->data[ii]);
        if(ret < 0) {
            xmlSecInternalError("xmlSecPtrHashSetAdd", NULL);
            return(-1);
        }
    }
    return(0);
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
    xmlSecAssert2(set->hashFunc != NULL, -1);
    xmlSecAssert2(set->equalFunc != NULL, -1);
    xmlSecAssert2(ptr != NULL, -1);

    if(set->size == 0) {
        if(xmlSecPtrHashSetGrow(set) < 0) {
            return(-1);
        }
    }

    ret = xmlSecPtrHashSetProbe(set->data, set->size, ptr, &pos, set->hashFunc, set->equalFunc);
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
        ret = xmlSecPtrHashSetProbe(set->data, set->size, ptr, &pos, set->hashFunc, set->equalFunc);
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

    /* success: insert new element */
    set->data[pos] = ptr;
    ++set->count;
    return(1);
}

/**
 * @brief Clears the hash set.
 * @details Removes all pointers from @p set and releases the hash table: the
 * capacity grown by earlier xmlSecPtrHashSetAdd() calls is discarded and the
 * stored pointers are erased along with it, which is deliberate for a security
 * library. The set does not own the pointers and does not free them. The set
 * remains initialized and usable (the callbacks, flags and allocation mode
 * are preserved).
 * @param set the pointer to the hash set.
 */
void
xmlSecPtrHashSetClear(xmlSecPtrHashSetPtr set) {
    xmlSecAssert(set != NULL);

    if(set->data != NULL) {
        xmlFree(set->data);
        set->data = NULL;
    }
    set->size = 0;
    set->count = 0;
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
    xmlSecAssert2(set->hashFunc != NULL, 0);
    xmlSecAssert2(set->equalFunc != NULL, 0);
    xmlSecAssert2(ptr != NULL, 0);

    if(set->size == 0) {
        return(0);
    }
    ret = xmlSecPtrHashSetProbe(set->data, set->size, ptr, &pos, set->hashFunc, set->equalFunc);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrHashSetProbe", NULL);
        return(-1);
    }
    return((ret == 1) ? 1 : 0);
}

/**
 * @brief Gets the number of pointers in the hash set.
 * @param set the pointer to the hash set (might be NULL).
 * @return the number of pointers in @p set, or 0 if @p set is NULL.
 */
xmlSecSize
xmlSecPtrHashSetGetSize(xmlSecPtrHashSetPtr set) {

    if(set == NULL) {
        return(0);
    }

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

/**
 * @brief Gets the NULL terminated array of all pointers in the @p set.
 * @details Returns the NULL terminated array of all pointers stored in @p set
 * in unspecified order (the hash table slots order); the pointers themselves
 * are not copied or duplicated. The caller is responsible for deallocating
 * the returned array with xmlFree() function.
 * @param set the pointer to the hash set.
 * @return the pointer to the NULL terminated array of all pointers in @p set
 * (an array with only the NULL terminator if @p set is empty), or NULL if an
 * error occurs.
 */
xmlSecPtr*
xmlSecPtrHashSetGetAll(xmlSecPtrHashSetPtr set) {
    xmlSecSize ii, jj;
    xmlSecPtr* res;

    xmlSecAssert2(set != NULL, NULL);
    xmlSecAssert2((set->size == 0) || (set->data != NULL), NULL);

    /* the result needs count + 1 slots: guard both the + 1 and the
     * sizeof(xmlSecPtr) multiplication against overflow */
    if(set->count >= (XMLSEC_SIZE_MAX / sizeof(xmlSecPtr))) {
        xmlSecInvalidSizeMoreThanError("hash set size", set->count,
            (XMLSEC_SIZE_MAX / sizeof(xmlSecPtr)) - 1, NULL);
        return(NULL);
    }
    res = (xmlSecPtr*)xmlMalloc(sizeof(xmlSecPtr) * (set->count + 1));
    if(res == NULL) {
        xmlSecMallocError(sizeof(xmlSecPtr) * (set->count + 1), NULL);
        return(NULL);
    }
    for(ii = jj = 0; ii < set->size; ++ii) {
        if(set->data[ii] == NULL) {
            continue;
        }
        res[jj++] = set->data[ii];
    }
    res[jj] = NULL; /* NULL terminated */

    /* done */
    return(res);
}

/**
 * @brief Gets the hash set memory allocation mode.
 * @details Returns the allocation mode that controls how the table of @p set
 * grows (see #xmlSecAllocModeGrowSize); it is the project-wide default captured
 * when @p set was initialized (see #xmlSecAllocModeSetDefault) unless it was
 * changed afterwards with xmlSecPtrHashSetSetAllocMode.
 * @param set the pointer to the hash set.
 * @return the hash set memory allocation mode or #xmlSecAllocModeInvalid if
 * @p set is NULL.
 */
xmlSecAllocMode
xmlSecPtrHashSetGetAllocMode(xmlSecPtrHashSetPtr set) {
    xmlSecAssert2(set != NULL, xmlSecAllocModeInvalid);

    return(set->allocMode);
}

/**
 * @brief Sets the hash set memory allocation mode.
 * @details Sets the allocation mode that controls how the table of @p set grows
 * (see #xmlSecAllocModeGrowSize); it affects only subsequent growth, the table is
 * not resized here. Note: @p allocMode is not validated, an invalid value is
 * rejected with an error when the hash set actually grows (the allocation mode
 * is validated at use time, as with #xmlSecAllocModeSetDefault).
 * @param set the pointer to the hash set.
 * @param allocMode the new memory allocation mode.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecPtrHashSetSetAllocMode(xmlSecPtrHashSetPtr set, xmlSecAllocMode allocMode) {
    xmlSecAssert2(set != NULL, -1);

    set->allocMode = allocMode;
    return(0);
}
