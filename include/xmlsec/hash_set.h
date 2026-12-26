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
XMLSEC_EXPORT int                   xmlSecPtrHashSetAdd               (xmlSecPtrHashSetPtr set,
                                                                       xmlSecPtr ptr);
XMLSEC_EXPORT int                   xmlSecPtrHashSetContains          (xmlSecPtrHashSetPtr set,
                                                                       xmlSecPtr ptr);
XMLSEC_EXPORT xmlSecSize            xmlSecPtrHashSetGetSize           (xmlSecPtrHashSetPtr set);
XMLSEC_EXPORT int                   xmlSecPtrHashSetIsEmpty           (xmlSecPtrHashSetPtr set);
XMLSEC_EXPORT xmlSecAllocMode       xmlSecPtrHashSetGetAllocMode      (xmlSecPtrHashSetPtr set);
XMLSEC_EXPORT int                   xmlSecPtrHashSetSetAllocMode      (xmlSecPtrHashSetPtr set,
                                                                       xmlSecAllocMode allocMode);
XMLSEC_EXPORT void                  xmlSecPtrHashSetDestroy           (xmlSecPtrHashSetPtr set);

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** @} */ /* xmlsec_core_hash_set */

#endif /* XMLSEC_HASH_SET_H */
