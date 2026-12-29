/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief Internal pointer hash set.
 */
#ifndef XMLSEC_HASH_SET_H
#define XMLSEC_HASH_SET_H

#ifndef XMLSEC_PRIVATE
#error "hash_set.h file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries"
#endif /* XMLSEC_PRIVATE */

#include <xmlsec/xmlsec.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/* initial hash set size, must be a power of two */
#ifndef XMLSEC_PTR_HASH_SET_INITIAL_SIZE
#define XMLSEC_PTR_HASH_SET_INITIAL_SIZE                        ((xmlSecSize)32)
#endif /* XMLSEC_PTR_HASH_SET_INITIAL_SIZE */

/**
 * @brief A set of pointers, keyed by pointer identity.
 *
 * The set stores raw pointers only: it does not own the pointed-to objects
 * and never frees them. The table is open-addressed with linear probing,
 * its capacity is a power of two and it grows (doubling) to keep the load
 * factor at or below 50%. NULL is the empty-slot marker, so NULL is not a
 * valid member. Membership tests are by pointer identity, not by the value
 * pointed to.
 */
typedef struct _xmlSecPtrHashSet                xmlSecPtrHashSet,
                                                *xmlSecPtrHashSetPtr;

struct _xmlSecPtrHashSet {
    xmlSecPtr*                  data;  /**< the hash table slots; NULL marks an empty slot. */
    xmlSecSize                  size;  /**< the number of slots in @p data (a power of two, or 0). */
    xmlSecSize                  count; /**< the number of occupied slots in @p data. */
};

XMLSEC_EXPORT int                   xmlSecPtrHashSetInitialize        (xmlSecPtrHashSetPtr set);
XMLSEC_EXPORT void                  xmlSecPtrHashSetFinalize          (xmlSecPtrHashSetPtr set);
XMLSEC_EXPORT xmlSecPtrHashSetPtr   xmlSecPtrHashSetCreate            (void);
XMLSEC_EXPORT void                  xmlSecPtrHashSetDestroy           (xmlSecPtrHashSetPtr set);
XMLSEC_EXPORT int                   xmlSecPtrHashSetAdd               (xmlSecPtrHashSetPtr set,
                                                                       xmlSecPtr ptr);
XMLSEC_EXPORT int                   xmlSecPtrHashSetContains          (xmlSecPtrHashSetPtr set,
                                                                       xmlSecPtr ptr);
XMLSEC_EXPORT xmlSecSize            xmlSecPtrHashSetGetSize           (xmlSecPtrHashSetPtr set);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_HASH_SET_H */