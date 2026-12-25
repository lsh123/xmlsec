/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_PRIVATE_HASH_SET_H
#define XMLSEC_PRIVATE_HASH_SET_H

/* Private file warning */
#ifndef XMLSEC_ALLOW_PRIVATE_HEADERS
#ifndef XMLSEC_PRIVATE
#pragma message("This file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries. The API in this file is unstable and subject to change without notice.")
#endif /* XMLSEC_PRIVATE */
#endif /* XMLSEC_ALLOW_PRIVATE_HEADERS */

#include <xmlsec/xmlsec.h>
#include <xmlsec/hash_set.h>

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

#endif /* XMLSEC_PRIVATE_HASH_SET_H */
