/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_PRIVATE_HASH_MAP_H
#define XMLSEC_PRIVATE_HASH_MAP_H

/* Private file warning */
#ifndef XMLSEC_ALLOW_PRIVATE_HEADERS
#ifndef XMLSEC_PRIVATE
#pragma message("This file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries. The API in this file is unstable and subject to change without notice.")
#endif /* XMLSEC_PRIVATE */
#endif /* XMLSEC_ALLOW_PRIVATE_HEADERS */

#include <xmlsec/xmlsec.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */


/**
 * @brief Allows multiple values for the same key.
 * @details When this flag is set, #xmlSecPtrHashMapSet appends @p value
 * to the values already stored for @p key instead of replacing them.
 * Without this flag, setting an existing key replaces its (single)
 * value. #xmlSecPtrHashMapGet returns the value of a single-value key;
 * on a multi-value map it returns one of the values stored for the
 * key (no ordering guarantees), so #xmlSecPtrHashMapGetMulti must be
 * used to retrieve all values for a key.
 */
#define XMLSEC_PTR_HASH_MAP_FLAGS_MULTI                             0x00000001

/**
 * @brief Hashes a key for the hash map.
 * @param key the key to hash.
 * @return the hash value for @p key.
 */
typedef xmlSecSize                  (*xmlSecPtrHashMapHashFunc)       (xmlSecPtr key);

/**
 * @brief Compares two keys for the hash map.
 * @param key1 the first key to compare.
 * @param key2 the second key to compare.
 * @return non-zero if @p key1 and @p key2 are equal, 0 otherwise.
 */
typedef int                         (*xmlSecPtrHashMapEqualFunc)      (xmlSecPtr key1,
                                                                       xmlSecPtr key2);

/**
 * @brief Continue the iteration over the values of a key.
 * @details Return value for #xmlSecPtrHashMapGetMultiCallback: visit the
 * remaining values.
 */
#define XMLSEC_PTR_HASH_MAP_GET_MULTI_CONTINUE                    0

/**
 * @brief Stop the iteration over the values of a key.
 * @details Return value for #xmlSecPtrHashMapGetMultiCallback: stop the
 * iteration successfully.
 */
#define XMLSEC_PTR_HASH_MAP_GET_MULTI_STOP                        1

/**
 * @brief Callback invoked for each value associated with a key.
 * @details Invoked once per value stored for the key, in probe chain
 * order. Returning #XMLSEC_PTR_HASH_MAP_GET_MULTI_CONTINUE visits the
 * remaining values; returning #XMLSEC_PTR_HASH_MAP_GET_MULTI_STOP stops
 * the iteration successfully; returning a negative value stops the
 * iteration with an error; any other value is invalid and also stops
 * the iteration with an error. The callback must not modify the hash
 * map being iterated.
 * @param value the value associated with the key.
 * @param callbackCtx the user data passed to #xmlSecPtrHashMapGetMulti.
 * @return #XMLSEC_PTR_HASH_MAP_GET_MULTI_CONTINUE to visit the remaining
 * values, #XMLSEC_PTR_HASH_MAP_GET_MULTI_STOP to stop successfully, a
 * negative value to stop with an error, or any other value as an
 * invalid return that stops with an error.
 */
typedef int                         (*xmlSecPtrHashMapGetMultiCallback) (xmlSecPtr value,
                                                                       void *callbackCtx);
/**
 * @brief Pointer to xmlSecPtrHashMap.
 */
typedef struct _xmlSecPtrHashMap    *xmlSecPtrHashMapPtr;

XMLSEC_EXPORT xmlSecPtrHashMapPtr   xmlSecPtrHashMapCreate            (void);
XMLSEC_EXPORT void                  xmlSecPtrHashMapDestroy           (xmlSecPtrHashMapPtr map);
XMLSEC_EXPORT xmlSecPtrHashMapPtr   xmlSecPtrHashMapCreateEx          (xmlSecPtrHashMapHashFunc hashFunc,
                                                                       xmlSecPtrHashMapEqualFunc equalFunc,
                                                                       unsigned int flags);
XMLSEC_EXPORT xmlSecPtrHashMapPtr   xmlSecPtrHashMapDuplicate         (xmlSecPtrHashMapPtr map);
XMLSEC_EXPORT int                   xmlSecPtrHashMapSet               (xmlSecPtrHashMapPtr map,
                                                                       xmlSecPtr key,
                                                                       xmlSecPtr value);
XMLSEC_EXPORT void                  xmlSecPtrHashMapClear             (xmlSecPtrHashMapPtr map);
XMLSEC_EXPORT xmlSecPtr             xmlSecPtrHashMapGet               (xmlSecPtrHashMapPtr map,
                                                                       xmlSecPtr key);
XMLSEC_EXPORT int                   xmlSecPtrHashMapGetMulti          (xmlSecPtrHashMapPtr map,
                                                                       xmlSecPtr key,
                                                                       xmlSecPtrHashMapGetMultiCallback callback,
                                                                       void * callbackCtx);
XMLSEC_EXPORT int                   xmlSecPtrHashMapContains          (xmlSecPtrHashMapPtr map,
                                                                       xmlSecPtr key);
XMLSEC_EXPORT xmlSecSize            xmlSecPtrHashMapGetSize           (xmlSecPtrHashMapPtr map);
XMLSEC_EXPORT int                   xmlSecPtrHashMapIsEmpty           (xmlSecPtrHashMapPtr map);
XMLSEC_EXPORT xmlSecAllocMode       xmlSecPtrHashMapGetAllocMode      (xmlSecPtrHashMapPtr map);
XMLSEC_EXPORT int                   xmlSecPtrHashMapSetAllocMode      (xmlSecPtrHashMapPtr map,
                                                                       xmlSecAllocMode allocMode);

#ifndef XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA
/**
 * @brief The min delta used to grow the hash map size, must be greater than 0
 * and, when #XMLSEC_PTR_HASH_MAP_GROW_MAX_SIZE_DELTA is non-zero, must not exceed it (can
 * be changed at compile time).
 */
#define XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA           256
#endif /* XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA */

#ifndef XMLSEC_PTR_HASH_MAP_GROW_MAX_SIZE_DELTA
/**
 * @brief The max delta used to grow the hash map size, must be 0 (unlimited) or
 * at least #XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA (can be changed at compile time).
 * @details When non-zero, the delta is capped at this value: once the
 * multiplicative growth (1.5x or 2x) would produce a larger delta, growth
 * flattens to a fixed increment of this value.
 */
#define XMLSEC_PTR_HASH_MAP_GROW_MAX_SIZE_DELTA           (1*1024*1024)
#endif /* XMLSEC_PTR_HASH_MAP_GROW_MAX_SIZE_DELTA */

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
 * @brief The pointer hash map.
 */
typedef struct _xmlSecPtrHashMap {
    xmlSecPtrHashMapEntry*     entries;  /**< the hash table slots; entries[pos].key == NULL marks an empty slot. */
    xmlSecSize                 size;  /**< the number of slots in @p entries (or 0). */
    xmlSecSize                 count; /**< the number of occupied slots (key/value pairs) in @p entries. */
    xmlSecAllocMode            allocMode;  /**< the memory allocation mode (the table growth factor), the project-wide default (see xmlSecAllocModeSetDefault()). */
    unsigned int               flags;  /**< the hash map flags, e.g. #XMLSEC_PTR_HASH_MAP_FLAGS_MULTI. */
    xmlSecPtrHashMapHashFunc   hashFunc; /**< the hash callback, or NULL for the default pointer hash. */
    xmlSecPtrHashMapEqualFunc  equalFunc; /**< the equality callback, or NULL for the default pointer identity check. */
} xmlSecPtrHashMap;

XMLSEC_EXPORT int                   xmlSecPtrHashMapInitialize        (xmlSecPtrHashMapPtr map);
XMLSEC_EXPORT int                   xmlSecPtrHashMapInitializeEx      (xmlSecPtrHashMapPtr map,
                                                                       xmlSecPtrHashMapHashFunc hashFunc,
                                                                       xmlSecPtrHashMapEqualFunc equalFunc,
                                                                       unsigned int flags);
XMLSEC_EXPORT void                  xmlSecPtrHashMapFinalize          (xmlSecPtrHashMapPtr map);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_PRIVATE_HASH_MAP_H */
