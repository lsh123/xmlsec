/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_PRIVATE_HASHSET_H
#define XMLSEC_PRIVATE_HASHSET_H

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

#ifndef XMLSEC_PTR_HASH_SET_FLAGS_DEFAULT
/**
 * @brief The default hash set flags (can be changed at compile time).
 * @details The table growth factor is selected by the #xmlSecAllocMode
 * allocation mode of the hash set (the project-wide default, see
 * #xmlSecAllocModeSetDefault()), not by the flags; no hash set flags are
 * defined yet, so the default is 0.
 */
#define XMLSEC_PTR_HASH_SET_FLAGS_DEFAULT                       ((unsigned int)0x00000000)
#endif /* XMLSEC_PTR_HASH_SET_FLAGS_DEFAULT */

/**
 * @brief Pointer to xmlSecPtrHashSet.
 */
typedef struct _xmlSecPtrHashSet    *xmlSecPtrHashSetPtr;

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

XMLSEC_EXPORT xmlSecPtrHashSetPtr   xmlSecPtrHashSetCreate            (void);
XMLSEC_EXPORT xmlSecPtrHashSetPtr   xmlSecPtrHashSetCreateEx          (xmlSecPtrHashSetHashFunc hashFunc,
                                                                       xmlSecPtrHashSetEqualFunc equalFunc,
                                                                       unsigned int flags);
XMLSEC_EXPORT xmlSecPtrHashSetPtr   xmlSecPtrHashSetDuplicate         (xmlSecPtrHashSetPtr set);
XMLSEC_EXPORT int                   xmlSecPtrHashSetAppend            (xmlSecPtrHashSetPtr dst,
                                                                       xmlSecPtrHashSetPtr src);
XMLSEC_EXPORT int                   xmlSecPtrHashSetAdd               (xmlSecPtrHashSetPtr set,
                                                                       xmlSecPtr ptr);
XMLSEC_EXPORT void                  xmlSecPtrHashSetClear             (xmlSecPtrHashSetPtr set);
XMLSEC_EXPORT int                   xmlSecPtrHashSetContains          (xmlSecPtrHashSetPtr set,
                                                                       xmlSecPtr ptr);
XMLSEC_EXPORT xmlSecSize            xmlSecPtrHashSetGetSize           (xmlSecPtrHashSetPtr set);
XMLSEC_EXPORT int                   xmlSecPtrHashSetIsEmpty           (xmlSecPtrHashSetPtr set);
XMLSEC_EXPORT xmlSecPtr*            xmlSecPtrHashSetGetAll            (xmlSecPtrHashSetPtr set);
XMLSEC_EXPORT xmlSecAllocMode       xmlSecPtrHashSetGetAllocMode      (xmlSecPtrHashSetPtr set);
XMLSEC_EXPORT int                   xmlSecPtrHashSetSetAllocMode      (xmlSecPtrHashSetPtr set,
                                                                       xmlSecAllocMode allocMode);
XMLSEC_EXPORT void                  xmlSecPtrHashSetDestroy           (xmlSecPtrHashSetPtr set);

#ifndef XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA
/**
 * @brief The min delta used to grow the hash set size, must be greater than 0
 * and, when #XMLSEC_PTR_HASH_SET_GROW_MAX_SIZE_DELTA is non-zero, must not exceed it (can
 * be changed at compile time).
 */
#define XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA           256
#endif /* XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA */

#ifndef XMLSEC_PTR_HASH_SET_GROW_MAX_SIZE_DELTA
/**
 * @brief The max delta used to grow the hash set size, must be 0 (unlimited) or
 * at least XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA (can be changed at compile time).
 * @details When non-zero, the delta is capped at this value: once the
 * multiplicative growth (1.5x or 2x) would produce a larger delta, growth
 * flattens to a fixed increment of this value.
 */
#define XMLSEC_PTR_HASH_SET_GROW_MAX_SIZE_DELTA           (1*1024*1024)
#endif /* XMLSEC_PTR_HASH_SET_GROW_MAX_SIZE_DELTA */

/**
 * @brief The pointer hash set.
 */
typedef struct _xmlSecPtrHashSet    xmlSecPtrHashSet;

/**
 * @brief The pointer hash set.
 */
struct _xmlSecPtrHashSet {
    xmlSecPtr*                  data;  /**< the hash table slots; NULL marks an empty slot. */
    xmlSecSize                  size;  /**< the number of slots in @p data (or 0). */
    xmlSecSize                  count; /**< the number of occupied slots in @p data. */
    xmlSecAllocMode             allocMode;  /**< the memory allocation mode (the table growth factor), the project-wide default (see xmlSecAllocModeSetDefault()). */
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

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_PRIVATE_HASHSET_H */
