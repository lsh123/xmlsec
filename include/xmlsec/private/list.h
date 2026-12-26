/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_PRIVATE_LIST_H
#define XMLSEC_PRIVATE_LIST_H

/* Private file warning */
#ifndef XMLSEC_ALLOW_PRIVATE_HEADERS
#ifndef XMLSEC_PRIVATE
#pragma message("This file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries. The API in this file is unstable and subject to change without notice.")
#endif /* XMLSEC_PRIVATE */
#endif /* XMLSEC_ALLOW_PRIVATE_HEADERS */

#include <xmlsec/xmlsec.h>
#include <xmlsec/exports.h>
#include <xmlsec/buffer.h>
#include <xmlsec/list.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

#ifndef XMLSEC_PTR_LIST_GROW_MIN_SIZE_DELTA
/**
 * @brief The min delta used to grow the list size, must be greater than 0 and,
 * when #XMLSEC_PTR_LIST_GROW_MAX_SIZE_DELTA is non-zero, must not exceed it (can be
 * changed at compile time).
 */
#define XMLSEC_PTR_LIST_GROW_MIN_SIZE_DELTA               256
#endif /* XMLSEC_PTR_LIST_GROW_MIN_SIZE_DELTA */

#ifndef XMLSEC_PTR_LIST_GROW_MAX_SIZE_DELTA
/**
 * @brief The max delta used to grow the list size, must be 0 (unlimited) or
 * at least #XMLSEC_PTR_LIST_GROW_MIN_SIZE_DELTA (can be changed at compile time).
 * @details When non-zero, the delta is capped at this value: once the
 * multiplicative growth (1.5x or 2x) would produce a larger delta, growth
 * flattens to a fixed increment of this value.
 */
#define XMLSEC_PTR_LIST_GROW_MAX_SIZE_DELTA               (1*1024*1024)
#endif /* XMLSEC_PTR_LIST_GROW_MAX_SIZE_DELTA */

/**
 * @brief The pointer list.
 */
typedef struct _xmlSecPtrList {
    xmlSecPtrListId             id;  /**< the list klass. */

    xmlSecPtr*                  data;  /**< the list data. */
    xmlSecSize                  dataCapacity;  /**< the max (allocated) list size. */
    xmlSecSize                  dataCount;  /**< the current (used) list size. */
    xmlSecAllocMode             allocMode;  /**< the memory allocation mode. */
} xmlSecPtrList;

XMLSEC_EXPORT int               xmlSecPtrListInitialize         (xmlSecPtrListPtr list,
                                                                 xmlSecPtrListId id);
XMLSEC_EXPORT void              xmlSecPtrListFinalize           (xmlSecPtrListPtr list);

/**
 * @brief Macro. Returns list's name.
 * @param list the pointer to list.
 */
#define xmlSecPtrListGetName(list) \
        (((list) != NULL) ? xmlSecPtrListKlassGetName((list)->id) : NULL)

/**
 * @brief Macro. Returns 1 if @p list is valid.
 * @details Macro. Returns 1 if @p list is not NULL and @p list->id is not NULL,
 * or 0 otherwise.
 * @param list the pointer to list.
 */
#define xmlSecPtrListIsValid(list) \
        ((( list ) != NULL) && ((( list )->id) != NULL))
/**
 * @brief Macro. Returns 1 if @p list's id equals @p listId.
 * @details Macro. Returns 1 if @p list is valid and @p list's id is equal to @p listId.
 * @param list the pointer to list.
 * @param listId the list Id.
 */
#define xmlSecPtrListCheckId(list, listId) \
        (xmlSecPtrListIsValid(( list )) && \
        ((( list )->id) == ( listId )))


/******************************************************************************
 *
 * List klass
 *
 *****************************************************************************/
/**
 * @brief The "unknown" id.
 */
#define xmlSecPtrListIdUnknown                  ((xmlSecPtrListId)NULL)

/**
 * @brief Duplicates item @p ptr.
 * @details If this method is not NULL then the list klass must also provide
 * #xmlSecPtrDestroyItemMethod to release items duplicated by this method,
 * including partial copies rolled back after an error.
 * @param ptr the pointer to list item.
 * @return pointer to new item copy or NULL if an error occurs.
 */
typedef xmlSecPtr               (*xmlSecPtrDuplicateItemMethod) (xmlSecPtr ptr);

/**
 * @brief Destroys list item @p ptr.
 * @param ptr the pointer to list item.
 */
typedef void                    (*xmlSecPtrDestroyItemMethod)   (xmlSecPtr ptr);

/**
 * @brief Prints debug information about @p ptr to @p output.
 * @param ptr the pointer to list item.
 * @param output the output FILE.
 */
typedef void                    (*xmlSecPtrDebugDumpItemMethod) (xmlSecPtr ptr,
                                                                 FILE* output);

/**
 * @brief List klass.
 * @details If #duplicateItem is NULL then #xmlSecPtrListCopyAndReplace and
 * #xmlSecPtrListCopy share the raw item pointers between the source and
 * the destination lists. In that case, if #destroyItem is not NULL,
 * finalizing both lists will free each shared item twice, so
 * #xmlSecPtrListCopyAndReplace and #xmlSecPtrListCopy reject such list klasses.
 */
typedef struct _xmlSecPtrListKlass {
    const xmlChar*                      name;  /**< the list klass name. */
    xmlSecPtrDuplicateItemMethod        duplicateItem;  /**< the duplicate item method; requires destroyItem when not NULL. */
    xmlSecPtrDestroyItemMethod          destroyItem;  /**< the destroy item method for list-owned items, including duplicated items. */
    xmlSecPtrDebugDumpItemMethod        debugDumpItem;  /**< the debug dump item method. */
    xmlSecPtrDebugDumpItemMethod        debugXmlDumpItem;  /**< the method for printing debug item information in XML format. */
} xmlSecPtrListKlass;

/**
 * @brief Macro. Returns the list klass name.
 * @param klass the list klass.
 */
#define xmlSecPtrListKlassGetName(klass) \
        (((klass) != NULL) ? ((klass)->name) : NULL)



#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_PRIVATE_LIST_H */
