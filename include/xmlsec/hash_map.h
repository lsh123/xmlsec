/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_HASH_MAP_H
#define XMLSEC_HASH_MAP_H

/**
 * @defgroup xmlsec_core_hash_map Pointer Hash Map
 * @ingroup xmlsec_core
 * @brief Pointer-to-pointer hash map.
 * @{
 */

#include <xmlsec/xmlsec.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/* initial hash map size */
#ifndef XMLSEC_PTR_HASH_MAP_INITIAL_SIZE
/**
 * @brief The initial hash map size (can be changed at compile time).
 */
#define XMLSEC_PTR_HASH_MAP_INITIAL_SIZE                            ((xmlSecSize)32)
#endif /* XMLSEC_PTR_HASH_MAP_INITIAL_SIZE */

/**
 * @brief Allows multiple values for the same key.
 * @details When this flag is set, #xmlSecPtrHashMapSet appends @p value
 * to the values already stored for @p key instead of replacing them.
 * Without this flag, setting an existing key replaces its (single)
 * value. #xmlSecPtrHashMapGet returns the value of a single-value key;
 * on a multi-value map it returns one of the values stored for the
 * key (no ordering guarantees), so #xmlSecPtrHashMapGetAll must be
 * used to retrieve all values for a key.
 */
#define XMLSEC_PTR_HASH_MAP_FLAGS_MULTI                             0x00000001

/**
 * @brief Grow the hash map table by a factor of 2.
 * @details Takes precedence over #XMLSEC_PTR_HASH_MAP_FLAGS_GROW_1_5_X
 * when both are set.
 */
#define XMLSEC_PTR_HASH_MAP_FLAGS_GROW_2_X                          0x00010000

/**
 * @brief Grow the hash map table by a factor of 1.5 (the default).
 */
#define XMLSEC_PTR_HASH_MAP_FLAGS_GROW_1_5_X                        0x00020000

#ifndef XMLSEC_PTR_HASH_MAP_FLAGS_DEFAULT
/**
 * @brief The default hash map flags: one value per key, grow by 1.5x.
 */
#define XMLSEC_PTR_HASH_MAP_FLAGS_DEFAULT                           XMLSEC_PTR_HASH_MAP_FLAGS_GROW_1_5_X
#endif /* XMLSEC_PTR_HASH_MAP_FLAGS_DEFAULT */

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
 * @details Return value for #xmlSecPtrHashMapGetAllCallback: visit the
 * remaining values.
 */
#define XMLSEC_PTR_HASH_MAP_GET_ALL_CONTINUE                    0

/**
 * @brief Stop the iteration over the values of a key.
 * @details Return value for #xmlSecPtrHashMapGetAllCallback: stop the
 * iteration successfully.
 */
#define XMLSEC_PTR_HASH_MAP_GET_ALL_STOP                        1

/**
 * @brief Callback invoked for each value associated with a key.
 * @details Invoked once per value stored for the key, in probe chain
 * order. Returning #XMLSEC_PTR_HASH_MAP_GET_ALL_CONTINUE visits the
 * remaining values; returning #XMLSEC_PTR_HASH_MAP_GET_ALL_STOP stops
 * the iteration successfully; returning a negative value stops the
 * iteration with an error; any other value is invalid and also stops
 * the iteration with an error. The callback must not modify the hash
 * map being iterated.
 * @param value the value associated with the key.
 * @param callbackCtx the user data passed to #xmlSecPtrHashMapGetAll.
 * @return #XMLSEC_PTR_HASH_MAP_GET_ALL_CONTINUE to visit the remaining
 * values, #XMLSEC_PTR_HASH_MAP_GET_ALL_STOP to stop successfully, a
 * negative value to stop with an error, or any other value as an
 * invalid return that stops with an error.
 */
typedef int                         (*xmlSecPtrHashMapGetAllCallback) (xmlSecPtr value,
                                                                       void *callbackCtx);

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
 * @brief A map from pointers to pointers, keyed by the hash/equality
 * callbacks stored in the map.
 *
 * The map stores raw pointers only: it does not own the pointed-to
 * objects and never frees them. The table is open-addressed with linear
 * probing and it grows (by the factor selected by the
 * #XMLSEC_PTR_HASH_MAP_FLAGS_GROW_2_X / #XMLSEC_PTR_HASH_MAP_FLAGS_GROW_1_5_X
 * flags) to keep the load factor at or below 50%. A NULL key slot marks an
 * empty slot, so NULL is not a valid key; NULL values are not allowed
 * either. A NULL @p hashFunc or @p equalFunc passed to
 * #xmlSecPtrHashMapInitializeEx or #xmlSecPtrHashMapCreateEx selects
 * the default callback, which hashes the pointer value itself and
 * compares pointers by identity (keys are matched by pointer
 * identity, not by the value pointed to).
 *
 * By default each key holds a single value and
 * #xmlSecPtrHashMapSet replaces it; #xmlSecPtrHashMapGet returns that
 * value. With the #XMLSEC_PTR_HASH_MAP_FLAGS_MULTI flag,
 * #xmlSecPtrHashMapSet appends values to a key instead, so a key may
 * hold several values (each value at most once, compared by pointer
 * identity). For multi-value maps #xmlSecPtrHashMapGet returns one of
 * the values stored for the key (no ordering guarantees); use
 * #xmlSecPtrHashMapGetAll to retrieve all values of a key.
 */
typedef struct _xmlSecPtrHashMap                xmlSecPtrHashMap,
                                                *xmlSecPtrHashMapPtr;

struct _xmlSecPtrHashMap {
    xmlSecPtrHashMapEntry*     entries;  /**< the hash table slots; entries[pos].key == NULL marks an empty slot. */
    xmlSecSize                 size;  /**< the number of slots in @p entries (or 0). */
    xmlSecSize                 count; /**< the number of occupied slots (key/value pairs) in @p entries. */
    unsigned int               flags;  /**< the hash map flags, e.g. #XMLSEC_PTR_HASH_MAP_FLAGS_MULTI. */
    xmlSecPtrHashMapHashFunc   hashFunc; /**< the hash callback, or NULL for the default pointer hash. */
    xmlSecPtrHashMapEqualFunc  equalFunc; /**< the equality callback, or NULL for the default pointer identity check. */
};

XMLSEC_EXPORT int                   xmlSecPtrHashMapInitialize        (xmlSecPtrHashMapPtr map);
XMLSEC_EXPORT int                   xmlSecPtrHashMapInitializeEx      (xmlSecPtrHashMapPtr map,
                                                                       xmlSecPtrHashMapHashFunc hashFunc,
                                                                       xmlSecPtrHashMapEqualFunc equalFunc,
                                                                       unsigned int flags);
XMLSEC_EXPORT void                  xmlSecPtrHashMapFinalize          (xmlSecPtrHashMapPtr map);
XMLSEC_EXPORT xmlSecPtrHashMapPtr   xmlSecPtrHashMapCreate            (void);
XMLSEC_EXPORT xmlSecPtrHashMapPtr   xmlSecPtrHashMapCreateEx          (xmlSecPtrHashMapHashFunc hashFunc,
                                                                       xmlSecPtrHashMapEqualFunc equalFunc,
                                                                       unsigned int flags);
XMLSEC_EXPORT void                  xmlSecPtrHashMapDestroy           (xmlSecPtrHashMapPtr map);
XMLSEC_EXPORT xmlSecPtrHashMapPtr   xmlSecPtrHashMapDuplicate         (xmlSecPtrHashMapPtr map);
XMLSEC_EXPORT int                   xmlSecPtrHashMapSet               (xmlSecPtrHashMapPtr map,
                                                                       xmlSecPtr key,
                                                                       xmlSecPtr value);
XMLSEC_EXPORT xmlSecPtr             xmlSecPtrHashMapGet               (xmlSecPtrHashMapPtr map,
                                                                       xmlSecPtr key);
XMLSEC_EXPORT int                   xmlSecPtrHashMapGetAll            (xmlSecPtrHashMapPtr map,
                                                                       xmlSecPtr key,
                                                                       xmlSecPtrHashMapGetAllCallback callback,
                                                                       void * callbackCtx);
XMLSEC_EXPORT int                   xmlSecPtrHashMapContains          (xmlSecPtrHashMapPtr map,
                                                                       xmlSecPtr key);
XMLSEC_EXPORT xmlSecSize            xmlSecPtrHashMapGetSize           (xmlSecPtrHashMapPtr map);
XMLSEC_EXPORT int                   xmlSecPtrHashMapIsEmpty           (xmlSecPtrHashMapPtr map);

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** @} */ /* xmlsec_core_hash_map */

#endif /* XMLSEC_HASH_MAP_H */
