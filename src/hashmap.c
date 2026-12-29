/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief Pointer hash map implementation.
 */
#include "globals.h"

#include <stdint.h>
#include <string.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/errors.h>
#include <xmlsec/private/hashmap.h>

/**
 * @brief One key/value pair stored in a hash map slot.
 * @details A slot with @p key set to NULL is empty. The map does not
 * own the key or the value and never frees them.
 */
typedef struct _xmlSecPtrHashMapEntry {
    xmlSecPtr                  key;  /**< the key, or NULL for an empty slot. */
    xmlSecPtr                  value;  /**< the value associated with @p key. */
} xmlSecPtrHashMapEntry;


/**
 * @brief Hashes a pointer for the hash map.
 * @param key the key to hash.
 * @return the hash value for @p key.
 */
static xmlSecSize
xmlSecPtrHashMapHash(xmlSecPtr key) {
    uintptr_t value;

    xmlSecAssert2(key != NULL, 0);

    value = (uintptr_t)key;

    /* mix the pointer bits: pointers are aligned, so the low bits alone
     * do not distinguish entries well */
    value ^= value >> 16;
    value *= (uintptr_t)0x7feb352dU;
    value ^= value >> 15;
    return((xmlSecSize)value);
}

/**
 * @brief The default hash map equality check: pointer identity.
 * @param key1 the first key to compare.
 * @param key2 the second key to compare.
 * @return 1 if @p key1 and @p key2 are the same pointer, 0 otherwise.
 */
static int
xmlSecPtrHashMapEqual(xmlSecPtr key1, xmlSecPtr key2) {
    return((key1 == key2) ? 1 : 0);
}

/**
 * @brief Probes @p entries for the first pair with @p key.
 * @details Requires a non-empty table (@p size > 0). On return, @p *pos
 * holds the slot of the first pair with @p key if present, or the
 * first empty slot on the probe chain if absent.
 * @param entries the pointer to the hash map table.
 * @param size the number of slots in @p entries.
 * @param key the key to probe for.
 * @param pos the pointer to the output slot index.
 * @param hashFunc the hash callback to use.
 * @param equalFunc the equality callback to use.
 * @return 1 if @p key is present, 0 if it is absent.
 */
static inline int
xmlSecPtrHashMapProbe(
    xmlSecPtrHashMapEntry* entries,
    xmlSecSize size,
    xmlSecPtr key,
    xmlSecSize* pos,
    xmlSecPtrHashMapHashFunc hashFunc,
    xmlSecPtrHashMapEqualFunc equalFunc
) {
    xmlSecSize hash;
    xmlSecSize cur, start;

    xmlSecAssert2(entries != NULL, 0);
    xmlSecAssert2(key != NULL, 0);
    xmlSecAssert2(pos != NULL, 0);
    xmlSecAssert2(size > 0, 0);
    xmlSecAssert2(hashFunc != NULL, 0);
    xmlSecAssert2(equalFunc != NULL, 0);

    hash = hashFunc(key);
    cur = start = hash % size;
    while(entries[cur].key != NULL) {
        if(equalFunc(entries[cur].key, key) != 0) {
            (*pos) = cur;
            return(1);
        }
        ++cur;
        if(cur >= size) {
            cur %= size;
        }
        if(cur == start) {
            xmlSecInternalError("pointer hash map probe looped around", NULL);
            return(-1);
        }
    }

    /* not found; return the first empty slot */
    (*pos) = cur;
    return(0);
}

/**
 * @brief Finds the first empty slot on @p key's probe chain.
 * @details Requires a non-empty table (@p size > 0) with at least one
 * empty slot. Unlike xmlSecPtrHashMapProbe this scans past pairs
 * with @p key, so it can be used to insert another pair for a key
 * that is already present.
 * @param entries the pointer to the hash map table.
 * @param size the number of slots in @p entries.
 * @param key the key whose probe chain to scan.
 * @param pos the pointer to the output slot index.
 * @param hashFunc the hash callback to use.
 * @return 0 on success or a negative value if an error occurs.
 */
static inline int
xmlSecPtrHashMapProbeEmpty(
    xmlSecPtrHashMapEntry* entries,
    xmlSecSize size,
    xmlSecPtr key,
    xmlSecSize* pos,
    xmlSecPtrHashMapHashFunc hashFunc
) {
    xmlSecSize hash;
    xmlSecSize cur, start;

    xmlSecAssert2(entries != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(pos != NULL, -1);
    xmlSecAssert2(size > 0, -1);
    xmlSecAssert2(hashFunc != NULL, -1);

    hash = hashFunc(key);
    cur = start = hash % size;
    while(entries[cur].key != NULL) {
        cur = (cur + 1) % size;
        if(cur == start) {
            xmlSecInternalError("pointer hash map probe looped around", NULL);
            return(-1);
        }
    }

    (*pos) = cur;
    return(0);
}

/**
 * @brief Checks whether the pair (@p key, @p value) is in @p entries.
 * @details Scans the whole probe chain for @p key, so pairs for @p key
 * stored behind other pairs are found as well.
 * @param entries the pointer to the hash map table.
 * @param size the number of slots in @p entries.
 * @param key the key to look up.
 * @param value the value to look up.
 * @param hashFunc the hash callback to use.
 * @param equalFunc the equality callback to use.
 * @return 1 if the pair is present, 0 if it is absent, or a negative
 * value if an error occurs.
 */
static inline int
xmlSecPtrHashMapFindValue(
    xmlSecPtrHashMapEntry* entries,
    xmlSecSize size,
    xmlSecPtr key,
    xmlSecPtr value,
    xmlSecPtrHashMapHashFunc hashFunc,
    xmlSecPtrHashMapEqualFunc equalFunc
) {
    xmlSecSize hash;
    xmlSecSize cur, start;

    xmlSecAssert2(entries != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(value != NULL, -1);
    xmlSecAssert2(size > 0, -1);
    xmlSecAssert2(hashFunc != NULL, -1);
    xmlSecAssert2(equalFunc != NULL, -1);

    hash = hashFunc(key);
    cur = start = hash % size;
    while(entries[cur].key != NULL) {
        if((equalFunc(entries[cur].key, key) != 0) && (entries[cur].value == value)) {
            return(1);
        }
        cur = (cur + 1) % size;
        if(cur == start) {
            xmlSecInternalError("pointer hash map probe looped around", NULL);
            return(-1);
        }
    }
    return(0);
}

/**
 * @brief Grows the hash map to at least one more pair.
 * @details Grows the table by the factor selected by the map allocation
 * mode via xmlSecAllocModeGrowSize(); an empty hash map grows
 * to #XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA. The existing pairs are moved into
 * the new table. On failure the hash map is left unchanged.
 * @param map the pointer to the hash map.
 * @return 0 on success or a negative value if an error occurs.
 */
static int
xmlSecPtrHashMapGrow(xmlSecPtrHashMapPtr map) {
    xmlSecPtrHashMapEntry* oldEntries;
    xmlSecSize oldSize;
    xmlSecPtrHashMapEntry* newEntries;
    xmlSecSize newSize;
    xmlSecSize newPos, ii;
    int ret;

    xmlSecAssert2(map != NULL, -1);

    oldEntries = map->entries;
    oldSize = map->size;

    newSize = xmlSecAllocModeGrowSize(
        map->allocMode,
        oldSize,
        XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA,
        XMLSEC_PTR_HASH_MAP_GROW_MAX_SIZE_DELTA
    );
    if(newSize == 0) {
        xmlSecInternalError("xmlSecAllocModeGrowSize", NULL);

        return(-1);
    }

    if(newSize > (XMLSEC_SIZE_MAX / sizeof(xmlSecPtrHashMapEntry))) {
        xmlSecInvalidSizeMoreThanError("pointer hash map size", newSize,
            XMLSEC_SIZE_MAX / sizeof(xmlSecPtrHashMapEntry), NULL);
        return(-1);
    }

    newEntries = (xmlSecPtrHashMapEntry*)xmlMalloc(newSize * sizeof(xmlSecPtrHashMapEntry));
    if(newEntries == NULL) {
        xmlSecMallocError(newSize * sizeof(xmlSecPtrHashMapEntry), NULL);
        return(-1);
    }
    memset(newEntries, 0, newSize * sizeof(xmlSecPtrHashMapEntry));

    /* reinsert the old pairs into the new table, moving (not copying)
     * the entries */
    for(ii = 0; ii < oldSize; ++ii) {
        if(oldEntries == NULL || oldEntries[ii].key == NULL) {
            continue;
        }

        ret = xmlSecPtrHashMapProbeEmpty(newEntries, newSize, oldEntries[ii].key, &newPos,
            map->hashFunc);
        if(ret < 0) {
            xmlSecInternalError("xmlSecPtrHashMapProbeEmpty", NULL);
            xmlFree(newEntries);
            return(-1);
        }
        newEntries[newPos] = oldEntries[ii];
    }

    /* swap and free */
    map->entries = newEntries;
    map->size = newSize;
    if(oldEntries != NULL) {
        xmlFree(oldEntries);
    }

    /* done */
    return(0);
}

/**
 * @brief Initializes a hash map object with the default callbacks and flags.
 * @details Initializes the hash map embedded in @p map with the
 * default pointer hash, pointer identity check, and no flags. The caller is
 * responsible for cleaning up by calling #xmlSecPtrHashMapFinalize. Use
 * #xmlSecPtrHashMapInitializeEx to select custom callbacks or flags.
 * @param map the pointer to the hash map to initialize.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecPtrHashMapInitialize(xmlSecPtrHashMapPtr map) {
    return(xmlSecPtrHashMapInitializeEx(map, NULL, NULL, 0));
}

/**
 * @brief Initializes a hash map object with custom callbacks and flags.
 * @details Initializes the hash map embedded in @p map. The caller is
 * responsible for cleaning up by calling #xmlSecPtrHashMapFinalize.
 * The callbacks and @p flags are saved in @p map and used by all
 * subsequent operations on it; a NULL @p hashFunc or @p equalFunc
 * selects the default pointer hash / pointer identity check. The table
 * growth factor is set to the project-wide default allocation mode (see
 * #xmlSecAllocModeSetDefault); call #xmlSecPtrHashMapSetAllocMode on @p map
 * to select a different allocation mode.
 * @param map the pointer to the hash map to initialize.
 * @param hashFunc the hash callback to save, or NULL for the default.
 * @param equalFunc the equality callback to save, or NULL for the default.
 * @param flags the hash map flags, e.g. #XMLSEC_PTR_HASH_MAP_FLAGS_MULTI.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecPtrHashMapInitializeEx(
    xmlSecPtrHashMapPtr map,
    xmlSecPtrHashMapHashFunc hashFunc,
    xmlSecPtrHashMapEqualFunc equalFunc,
    unsigned int flags
) {
    xmlSecAssert2(map != NULL, -1);

    memset(map, 0, sizeof(xmlSecPtrHashMap));
    map->hashFunc  = (hashFunc != NULL) ? hashFunc : xmlSecPtrHashMapHash;
    map->equalFunc = (equalFunc != NULL) ? equalFunc : xmlSecPtrHashMapEqual;
    map->flags     = flags;
    map->allocMode = xmlSecAllocModeGetDefault();

    return(0);
}

/**
 * @brief Cleans up a hash map object.
 * @details Cleans up the hash map initialized with
 * #xmlSecPtrHashMapInitialize. Calling this function on a zeroed
 * (never initialized or already finalized) hash map is a no-op. The
 * stored keys and values are not freed.
 * @param map the pointer to the hash map.
 */
void
xmlSecPtrHashMapFinalize(xmlSecPtrHashMapPtr map) {
    xmlSecAssert(map != NULL);

    if(map->entries != NULL) {
        xmlFree(map->entries);
    }
    memset(map, 0, sizeof(xmlSecPtrHashMap));
}

/**
 * @brief Creates a new hash map object with the default callbacks and flags.
 * @details Creates a new hash map object with the default pointer
 * hash, pointer identity check, and no flags. The caller is responsible
 * for freeing the returned hash map by calling #xmlSecPtrHashMapDestroy.
 * Use #xmlSecPtrHashMapCreateEx to select custom callbacks or flags.
 * @return pointer to the newly allocated hash map or NULL if an error occurs.
 */
xmlSecPtrHashMapPtr
xmlSecPtrHashMapCreate(void) {
    return(xmlSecPtrHashMapCreateEx(NULL, NULL, 0));
}

/**
 * @brief Creates a new hash map object with custom callbacks and flags.
 * @details Creates a new hash map object. The caller is responsible for
 * freeing the returned hash map by calling #xmlSecPtrHashMapDestroy.
 * The callbacks and @p flags are saved in the returned hash map and
 * used by all subsequent operations on it; a NULL @p hashFunc or
 * @p equalFunc selects the default pointer hash / pointer identity
 * check. The table growth factor is set to the project-wide default
 * allocation mode (see #xmlSecPtrHashMapInitializeEx).
 * @param hashFunc the hash callback to save, or NULL for the default.
 * @param equalFunc the equality callback to save, or NULL for the default.
 * @param flags the hash map flags, e.g. #XMLSEC_PTR_HASH_MAP_FLAGS_MULTI.
 * @return pointer to the newly allocated hash map or NULL if an error occurs.
 */
xmlSecPtrHashMapPtr
xmlSecPtrHashMapCreateEx(
    xmlSecPtrHashMapHashFunc hashFunc,
    xmlSecPtrHashMapEqualFunc equalFunc,
    unsigned int flags
) {
    xmlSecPtrHashMapPtr map;
    int ret;

    map = (xmlSecPtrHashMapPtr)xmlMalloc(sizeof(xmlSecPtrHashMap));
    if(map == NULL) {
        xmlSecMallocError(sizeof(xmlSecPtrHashMap), NULL);
        return(NULL);
    }

    ret = xmlSecPtrHashMapInitializeEx(map, hashFunc, equalFunc, flags);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrHashMapInitializeEx", NULL);
        xmlFree(map);
        return(NULL);
    }

    return(map);
}

/**
 * @brief Destroys a hash map object.
 * @details Destroys @p map created with #xmlSecPtrHashMapCreate. The
 * stored keys and values are not freed. Destroying a NULL @p map is a no-op.
 * @param map the pointer to the hash map (might be NULL).
 */
void
xmlSecPtrHashMapDestroy(xmlSecPtrHashMapPtr map) {

    if(map == NULL) {
        return;
    }

    xmlSecPtrHashMapFinalize(map);
    xmlFree(map);
}

/**
 * @brief Creates a new copy of @p map.
 * @details Creates a new hash map holding the same key/value pairs as
 * @p map (the pointers themselves are shared, not duplicated), with
 * the same callbacks, flags, and allocation mode. An empty @p map
 * produces a new empty hash map.
 * @param map the pointer to the hash map to duplicate.
 * @return pointer to the newly allocated hash map or NULL if an error occurs.
 */
xmlSecPtrHashMapPtr
xmlSecPtrHashMapDuplicate(xmlSecPtrHashMapPtr map) {
    xmlSecPtrHashMapPtr newMap;
    xmlSecSize ii;
    int ret;

    xmlSecAssert2(map != NULL, NULL);

    /* preserve the source callbacks, flags, and allocation mode
     * (NULL means the default, as stored) */
    newMap = xmlSecPtrHashMapCreateEx(map->hashFunc, map->equalFunc, map->flags);
    if(newMap == NULL) {
        xmlSecInternalError("xmlSecPtrHashMapCreateEx", NULL);
        return(NULL);
    }
    newMap->allocMode = map->allocMode;
    for(ii = 0; ii < map->size; ++ii) {
        if(map->entries[ii].key == NULL) {
            continue;
        }
        ret = xmlSecPtrHashMapSet(newMap, map->entries[ii].key, map->entries[ii].value);
        if(ret < 0) {
            xmlSecInternalError("xmlSecPtrHashMapSet", NULL);
            xmlSecPtrHashMapDestroy(newMap);
            return(NULL);
        }
    }
    return(newMap);
}

/**
 * @brief Associates @p value with @p key in the hash map.
 * @details Without #XMLSEC_PTR_HASH_MAP_FLAGS_MULTI, setting a key
 * that is already present replaces its value. With that flag, @p value
 * is stored as an additional pair for @p key instead, so a key may
 * hold several values; a pair that is already stored for @p key (by
 * pointer identity) is not added again. The hash map does not take
 * ownership of @p key or @p value.
 * @param map the pointer to the hash map.
 * @param key the key to associate with @p value.
 * @param value the value to associate with @p key.
 * @return 1 if the pair was added, 0 if the key was already present
 * and its value was replaced (single-value map) or the pair was
 * already stored (multi-value map), or a negative value if an error
 * occurs.
 */
int
xmlSecPtrHashMapSet(xmlSecPtrHashMapPtr map, xmlSecPtr key, xmlSecPtr value) {
    xmlSecSize pos;
    int ret;

    xmlSecAssert2(map != NULL, -1);
    xmlSecAssert2(map->hashFunc != NULL, -1);
    xmlSecAssert2(map->equalFunc != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(value != NULL, -1);

    if(map->size == 0) {
        if(xmlSecPtrHashMapGrow(map) < 0) {
            return(-1);
        }
    }

    if((map->flags & XMLSEC_PTR_HASH_MAP_FLAGS_MULTI) != 0) {
        /* multi-value map: add a new pair for the key unless the
         * pair is already stored */
        ret = xmlSecPtrHashMapFindValue(map->entries, map->size, key, value,
            map->hashFunc, map->equalFunc);
        if(ret < 0) {
            xmlSecInternalError("xmlSecPtrHashMapFindValue", NULL);
            return(-1);
        }
        if(ret == 1) {
            return(0);
        }
        /* keep the load factor at or below 50% */
        if(map->count >= (map->size / 2)) {
            if(xmlSecPtrHashMapGrow(map) < 0) {
                return(-1);
            }
        }
        ret = xmlSecPtrHashMapProbeEmpty(map->entries, map->size, key, &pos, map->hashFunc);
        if(ret < 0) {
            xmlSecInternalError("xmlSecPtrHashMapProbeEmpty", NULL);
            return(-1);
        }
        map->entries[pos].key = key;
        map->entries[pos].value = value;
        ++map->count;
        return(1);
    }

    /* single-value map: replace the value of the first pair for the key */
    ret = xmlSecPtrHashMapProbe(map->entries, map->size, key, &pos, map->hashFunc, map->equalFunc);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrHashMapProbe", NULL);
        return(-1);
    }
    if(ret == 1) {
        map->entries[pos].value = value;
        return(0);
    }
    /* keep the load factor at or below 50% */
    if(map->count >= (map->size / 2)) {
        if(xmlSecPtrHashMapGrow(map) < 0) {
            return(-1);
        }
        /* the table was replaced; re-probe for the free slot */
        ret = xmlSecPtrHashMapProbe(map->entries, map->size, key, &pos,
            map->hashFunc, map->equalFunc);
        if(ret < 0) {
            xmlSecInternalError("xmlSecPtrHashMapProbe", NULL);
            return(-1);
        }
        if(ret == 1) {
            /* found duplicate (defensive check, should not happen) */
            map->entries[pos].value = value;
            return(0);
        }
    }

    /* success: insert a new pair */
    map->entries[pos].key = key;
    map->entries[pos].value = value;
    ++map->count;
    return(1);
}

/**
 * @brief Gets a value associated with @p key in the hash map.
 * @details For a single-value map returns the value associated with @p key.
 * Calling this function on a map created with #XMLSEC_PTR_HASH_MAP_FLAGS_MULTI
 * returns one of the elements with the key (no ordering guarantees).
 * @param map the pointer to the hash map.
 * @param key the key to look up.
 * @return a value associated with @p key, or NULL if @p key
 * is not present in @p map or an error occurs.
 */
xmlSecPtr
xmlSecPtrHashMapGet(xmlSecPtrHashMapPtr map, xmlSecPtr key) {
    xmlSecSize pos;
    int ret;

    xmlSecAssert2(map != NULL, NULL);
    xmlSecAssert2(map->hashFunc != NULL, NULL);
    xmlSecAssert2(map->equalFunc != NULL, NULL);
    xmlSecAssert2(key != NULL, NULL);

    if(map->size == 0) {
        return(NULL);
    }
    ret = xmlSecPtrHashMapProbe(map->entries, map->size, key, &pos, map->hashFunc, map->equalFunc);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrHashMapProbe", NULL);
        return(NULL);
    }
    return((ret == 1) ? map->entries[pos].value : NULL);
}

/**
 * @brief Iterates over all values associated with @p key in the hash map.
 * @details Invokes @p callback once per value stored for @p key, in probe
 * chain order, passing @p ctx through unchanged. This works for both
 * single-value and multi-value maps and does not modify the map; the
 * callback must not modify the map either. Iteration stops early when
 * the callback returns #XMLSEC_PTR_HASH_MAP_GET_MULTI_STOP, a negative
 * value, or an invalid value.
 * @param map the pointer to the hash map.
 * @param key the key to look up.
 * @param callback the callback invoked for each value of @p key.
 * @param callbackCtx user data passed to @p callback.
 * @return 1 if @p key is present, 0 if @p key is not present, or a
 * negative value if an error occurs (including an invalid or negative
 * value returned by @p callback).
 */
int
xmlSecPtrHashMapGetMulti(
    xmlSecPtrHashMapPtr map,
    xmlSecPtr key,
    xmlSecPtrHashMapGetMultiCallback callback,
    void* callbackCtx
) {
    xmlSecSize hash, cur, start;
    int found = 0;
    int ret;

    xmlSecAssert2(map != NULL, -1);
    xmlSecAssert2(map->hashFunc != NULL, -1);
    xmlSecAssert2(map->equalFunc != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(callback != NULL, -1);

    if(map->size == 0) {
        return(0);
    }

    hash = map->hashFunc(key);
    cur = start = hash % map->size;
    while(map->entries[cur].key != NULL) {
        if(map->equalFunc(map->entries[cur].key, key) != 0) {
            found = 1;
            ret = callback(map->entries[cur].value, callbackCtx);
            if(ret < 0) {
                return(-1);
            }
            if(ret == XMLSEC_PTR_HASH_MAP_GET_MULTI_STOP) {
                return(1);
            }
            if(ret != XMLSEC_PTR_HASH_MAP_GET_MULTI_CONTINUE) {
                xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_OPERATION, NULL,
                    "xmlSecPtrHashMapGetMulti callback returned an invalid value");
                return(-1);
            }
        }
        ++cur;
        if(cur >= map->size) {
            cur %= map->size;
        }
        if(cur == start) {
            xmlSecInternalError("pointer hash map getAll looped around", NULL);
            return(-1);
        }
    }
    return((found != 0) ? 1 : 0);
}

/**
 * @brief Clears the hash map.
 * @details Removes all key/value pairs from @p map and releases the hash
 * table: the capacity grown by earlier #xmlSecPtrHashMapSet() calls is
 * discarded and the stored keys and values are erased along with it, which is
 * deliberate for a security library. The map does not own the keys and values
 * and does not free them. The map remains initialized and usable (the
 * callbacks, flags and allocation mode are preserved).
 * @param map the pointer to the hash map.
 */
void
xmlSecPtrHashMapClear(xmlSecPtrHashMapPtr map) {
    xmlSecAssert(map != NULL);

    if(map->entries != NULL) {
        xmlFree(map->entries);
        map->entries = NULL;
    }
    map->size = 0;
    map->count = 0;
}

/**
 * @brief Checks whether @p key is in the hash map.
 * @param map the pointer to the hash map.
 * @param key the key to look up.
 * @return 1 if @p key is present in @p map, 0 otherwise, or a negative
 * value if an error occurs.
 */
int
xmlSecPtrHashMapContains(xmlSecPtrHashMapPtr map, xmlSecPtr key) {
    xmlSecSize pos;
    int ret;

    xmlSecAssert2(map != NULL, -1);
    xmlSecAssert2(map->hashFunc != NULL, -1);
    xmlSecAssert2(map->equalFunc != NULL, -1);
    xmlSecAssert2(key != NULL, -1);

    if(map->size == 0) {
        return(0);
    }
    ret = xmlSecPtrHashMapProbe(map->entries, map->size, key, &pos, map->hashFunc, map->equalFunc);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrHashMapProbe", NULL);
        return(-1);
    }
    return((ret == 1) ? 1 : 0);
}

/**
 * @brief Gets the number of key/value pairs in the hash map.
 * @param map the pointer to the hash map (might be NULL).
 * @return the number of key/value pairs in @p map, or 0 if @p map is NULL.
 */
xmlSecSize
xmlSecPtrHashMapGetSize(xmlSecPtrHashMapPtr map) {

    if(map == NULL) {
        return(0);
    }

    return(map->count);
}

/**
 * @brief Checks whether a hash map is empty.
 * @param map the pointer to the hash map (might be NULL).
 * @return 1 if @p map holds no key/value pairs (or is NULL), 0 otherwise.
 */
int
xmlSecPtrHashMapIsEmpty(xmlSecPtrHashMapPtr map) {
    return(((map == NULL) || (map->count == 0)) ? 1 : 0);
}

/**
 * @brief Gets the hash map memory allocation mode.
 * @details Returns the allocation mode that controls how the table of @p map
 * grows (see #xmlSecAllocModeGrowSize); it is the project-wide default captured
 * when @p map was initialized (see #xmlSecAllocModeSetDefault) unless it was
 * changed afterwards with #xmlSecPtrHashMapSetAllocMode.
 * @param map the pointer to the hash map.
 * @return the hash map memory allocation mode or #xmlSecAllocModeInvalid if
 * @p map is NULL.
 */
xmlSecAllocMode
xmlSecPtrHashMapGetAllocMode(xmlSecPtrHashMapPtr map) {
    xmlSecAssert2(map != NULL, xmlSecAllocModeInvalid);

    return(map->allocMode);
}

/**
 * @brief Sets the hash map memory allocation mode.
 * @details Sets the allocation mode that controls how the table of @p map grows
 * (see #xmlSecAllocModeGrowSize); it affects only subsequent growth, the table is
 * not resized here. Note: @p allocMode is not validated, an invalid value is
 * rejected with an error when the hash map actually grows (the allocation mode
 * is validated at use time, as with #xmlSecAllocModeSetDefault).
 * @param map the pointer to the hash map.
 * @param allocMode the new memory allocation mode.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecPtrHashMapSetAllocMode(xmlSecPtrHashMapPtr map, xmlSecAllocMode allocMode) {
    xmlSecAssert2(map != NULL, -1);

    map->allocMode = allocMode;
    return(0);
}
