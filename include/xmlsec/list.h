/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_LIST_H
#define XMLSEC_LIST_H

/**
 * @defgroup xmlsec_core_list Generic List
 * @ingroup xmlsec_core
 * @brief Generic dynamic array (vector) of pointers.
 * @{
 */

#include <stdio.h>

#include <xmlsec/exports.h>
#include <xmlsec/xmlsec.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * @brief Compares two list items.
 * @details A comparison function used by #xmlSecPtrListSort.
 * @param item1 the first list item.
 * @param item2 the second list item.
 * @return a value less than zero, zero, or greater than zero depending on
 * whether @p item1 should sort before, is equal to, or should sort after
 * @p item2, respectively.
 */
typedef int                     (*xmlSecPtrListCompareMethod) (xmlSecPtr item1,
                                                               xmlSecPtr item2);

/**
 * @brief Pointer to xmlSecPtrListKlass.
 */
typedef const struct _xmlSecPtrListKlass    *xmlSecPtrListId;

/**
 * @brief Pointer to xmlSecPtrList.
 */
typedef struct _xmlSecPtrList               *xmlSecPtrListPtr;


XMLSEC_EXPORT xmlSecPtrListPtr  xmlSecPtrListCreate             (xmlSecPtrListId id);
XMLSEC_EXPORT void              xmlSecPtrListDestroy            (xmlSecPtrListPtr list);
XMLSEC_EXPORT void              xmlSecPtrListEmpty              (xmlSecPtrListPtr list);
XMLSEC_EXPORT int               xmlSecPtrListCopy               (xmlSecPtrListPtr dst,
                                                                 xmlSecPtrListPtr src);
XMLSEC_EXPORT int               xmlSecPtrListCopyAndReplace     (xmlSecPtrListPtr dst,
                                                                 xmlSecPtrListPtr src);
XMLSEC_EXPORT xmlSecPtrListPtr  xmlSecPtrListDuplicate          (xmlSecPtrListPtr list);

XMLSEC_EXPORT xmlSecSize        xmlSecPtrListGetSize            (xmlSecPtrListPtr list);
XMLSEC_EXPORT xmlSecPtr         xmlSecPtrListGetItem            (xmlSecPtrListPtr list,
                                                                 xmlSecSize pos);
XMLSEC_EXPORT xmlSecAllocMode   xmlSecPtrListGetAllocMode       (xmlSecPtrListPtr list);
XMLSEC_EXPORT int               xmlSecPtrListSetAllocMode       (xmlSecPtrListPtr list,
                                                                 xmlSecAllocMode allocMode);
XMLSEC_EXPORT int               xmlSecPtrListAdd                (xmlSecPtrListPtr list,
                                                                 xmlSecPtr item);
XMLSEC_EXPORT int               xmlSecPtrListInsert             (xmlSecPtrListPtr list,
                                                                 xmlSecPtr item,
                                                                 xmlSecSize pos);
XMLSEC_EXPORT int               xmlSecPtrListSet                (xmlSecPtrListPtr list,
                                                                 xmlSecPtr item,
                                                                 xmlSecSize pos);
XMLSEC_EXPORT int               xmlSecPtrListRemove             (xmlSecPtrListPtr list,
                                                                 xmlSecSize pos);
XMLSEC_EXPORT xmlSecPtr         xmlSecPtrListRemoveAndReturn    (xmlSecPtrListPtr list,
                                                                 xmlSecSize pos);
XMLSEC_EXPORT xmlSecPtr         xmlSecPtrListPopLast            (xmlSecPtrListPtr list);
XMLSEC_EXPORT int               xmlSecPtrListSort               (xmlSecPtrListPtr list,
                                                                 xmlSecPtrListCompareMethod compare);
XMLSEC_EXPORT void              xmlSecPtrListDebugDump          (xmlSecPtrListPtr list,
                                                                 FILE* output);
XMLSEC_EXPORT void              xmlSecPtrListDebugXmlDump       (xmlSecPtrListPtr list,
                                                                 FILE* output);


/******************************************************************************
 *
 * xmlSecStringListKlass
 *
 *****************************************************************************/
/**
 * @brief Strings list klass.
 */
#define xmlSecStringListId      xmlSecStringListGetKlass()
XMLSEC_EXPORT xmlSecPtrListId   xmlSecStringListGetKlass        (void);

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** @} */ /* xmlsec_core_list */

#endif /* XMLSEC_LIST_H */
