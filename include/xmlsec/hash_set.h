/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_HASH_SET_H
#define XMLSEC_HASH_SET_H

/**
 * @defgroup xmlsec_core_hash_set Pointer Hash Set
 * @ingroup xmlsec_core
 * @brief Pointer hash set.
 * @{
 */

#include <xmlsec/xmlsec.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/* initial hash set size */
#ifndef XMLSEC_PTR_HASH_SET_INITIAL_SIZE
/**
 * @brief The initial hash set size (can be changed at compile time).
 */
#define XMLSEC_PTR_HASH_SET_INITIAL_SIZE                        ((xmlSecSize)32)
#endif /* XMLSEC_PTR_HASH_SET_INITIAL_SIZE */

/**
 * @brief Grow the hash set table by a factor of 2.
 * @details Takes precedence over #XMLSEC_PTR_HASH_SET_FLAGS_GROW_1_5_X
 * when both are set.
 */
#define XMLSEC_PTR_HASH_SET_FLAGS_GROW_2_X                      0x00010000

/**
 * @brief Grow the hash set table by a factor of 1.5 (the default).
 */
#define XMLSEC_PTR_HASH_SET_FLAGS_GROW_1_5_X                    0x00020000

#ifndef XMLSEC_PTR_HASH_SET_FLAGS_DEFAULT
/**
 * @brief The default hash set flags.
 */
#define XMLSEC_PTR_HASH_SET_FLAGS_DEFAULT                       XMLSEC_PTR_HASH_SET_FLAGS_GROW_1_5_X
#endif /* XMLSEC_PTR_HASH_SET_FLAGS_DEFAULT */

/**
 * @brief Hashes a pointer for the hash set.
 * @param ptr the pointer to hash.
 * @return the hash value for @p ptr.
 */
typedef xmlSecSize                  (*xmlSecPtrHashSetHashFunc)       (xmlSecPtr ptr);

/**
 * @brief Compares two pointers for the hash set.
 * @param ptr1 the first pointer to compare.
 * @param ptr2 the second pointer to compare.
 * @return non-zero if @p ptr1 and @p ptr2 are equal, 0 otherwise.
 */
typedef int                         (*xmlSecPtrHashSetEqualFunc)      (xmlSecPtr ptr1,
                                                                       xmlSecPtr ptr2);

/**
 * @brief A set of pointers, keyed by the hash/equality callbacks stored in
 * the set.
 *
 * The set stores raw pointers only: it does not own the pointed-to objects
 * and never frees them. The table is open-addressed with linear probing
 * and grows by the factor selected by the
 * #XMLSEC_PTR_HASH_SET_FLAGS_GROW_2_X / #XMLSEC_PTR_HASH_SET_FLAGS_GROW_1_5_X
 * flags to keep the load factor at or below 50%. NULL is the empty-slot
 * marker, so NULL is not a valid member. A NULL @p hashFunc or
 * @p equalFunc passed to #xmlSecPtrHashSetInitializeEx or
 * #xmlSecPtrHashSetCreateEx selects the default callback, which hashes the
 * pointer value itself and compares pointers by identity (membership by
 * pointer identity, not by the value pointed to).
 */
typedef struct _xmlSecPtrHashSet                xmlSecPtrHashSet,
                                                *xmlSecPtrHashSetPtr;

struct _xmlSecPtrHashSet {
    xmlSecPtr*                  data;  /**< the hash table slots; NULL marks an empty slot. */
    xmlSecSize                  size;  /**< the number of slots in @p data (or 0). */
    xmlSecSize                  count; /**< the number of occupied slots in @p data. */
    unsigned int                flags;  /**< the hash set flags. */
    xmlSecPtrHashSetHashFunc    hashFunc; /**< the hash callback, or NULL for the default pointer hash. */
    xmlSecPtrHashSetEqualFunc   equalFunc; /**< the equality callback, or NULL for the default pointer identity check. */
};

XMLSEC_EXPORT int                   xmlSecPtrHashSetInitialize        (xmlSecPtrHashSetPtr set);
XMLSEC_EXPORT int                   xmlSecPtrHashSetInitializeEx      (xmlSecPtrHashSetPtr set,
                                                                       xmlSecPtrHashSetHashFunc hashFunc,
                                                                       xmlSecPtrHashSetEqualFunc equalFunc,
                                                                       unsigned int flags);
XMLSEC_EXPORT void                  xmlSecPtrHashSetFinalize          (xmlSecPtrHashSetPtr set);
XMLSEC_EXPORT xmlSecPtrHashSetPtr   xmlSecPtrHashSetCreate            (void);
XMLSEC_EXPORT xmlSecPtrHashSetPtr   xmlSecPtrHashSetCreateEx          (xmlSecPtrHashSetHashFunc hashFunc,
                                                                       xmlSecPtrHashSetEqualFunc equalFunc,
                                                                       unsigned int flags);
XMLSEC_EXPORT void                  xmlSecPtrHashSetDestroy           (xmlSecPtrHashSetPtr set);
XMLSEC_EXPORT xmlSecPtrHashSetPtr   xmlSecPtrHashSetDuplicate         (xmlSecPtrHashSetPtr set);
XMLSEC_EXPORT int                   xmlSecPtrHashSetAdd               (xmlSecPtrHashSetPtr set,
                                                                       xmlSecPtr ptr);
XMLSEC_EXPORT int                   xmlSecPtrHashSetContains          (xmlSecPtrHashSetPtr set,
                                                                       xmlSecPtr ptr);
XMLSEC_EXPORT xmlSecSize            xmlSecPtrHashSetGetSize           (xmlSecPtrHashSetPtr set);
XMLSEC_EXPORT int                   xmlSecPtrHashSetIsEmpty           (xmlSecPtrHashSetPtr set);

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** @} */ /* xmlsec_core_hash_set */

#endif /* XMLSEC_HASH_SET_H */
