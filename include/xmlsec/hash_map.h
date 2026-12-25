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
 * @brief The default hash map flags, can be changed at compile time.
 */
#define XMLSEC_PTR_HASH_MAP_FLAGS_DEFAULT                           (XMLSEC_PTR_HASH_MAP_FLAGS_GROW_1_5_X)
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
