/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief Generic list implementation.
 */
#include "globals.h"

#include <stdlib.h>
#include <string.h>

#include <libxml/tree.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/private/list.h>
#include <xmlsec/errors.h>

static int              xmlSecPtrListEnsureSize                 (xmlSecPtrListPtr list,
                                                                 xmlSecSize size);

/**
 * @brief Creates a new list object.
 * @details Creates new list object. Caller is responsible for freeing returned list
 * by calling #xmlSecPtrListDestroy function.
 * @param id the list klass.
 * @return pointer to newly allocated list or NULL if an error occurs.
 */
xmlSecPtrListPtr
xmlSecPtrListCreate(xmlSecPtrListId id) {
    xmlSecPtrListPtr list;
    int ret;

    xmlSecAssert2(id != xmlSecPtrListIdUnknown, NULL);

    /* Allocate a new xmlSecPtrList and fill the fields. */
    list = (xmlSecPtrListPtr)xmlMalloc(sizeof(xmlSecPtrList));
    if(list == NULL) {
        xmlSecMallocError(sizeof(xmlSecPtrList),
                          xmlSecPtrListKlassGetName(id));
        return(NULL);
    }

    ret = xmlSecPtrListInitialize(list, id);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListInitialize",
                            xmlSecPtrListKlassGetName(id));
        xmlFree(list);
        return(NULL);
    }

    return(list);
}

/**
 * @brief Destroys a list object.
 * @details Destroys @p list created with #xmlSecPtrListCreate function.
 * @param list the pointer to list.
 */
void
xmlSecPtrListDestroy(xmlSecPtrListPtr list) {
    xmlSecAssert(xmlSecPtrListIsValid(list));
    xmlSecPtrListFinalize(list);
    xmlFree(list);
}

/**
 * @brief Initializes a list object.
 * @details Initializes the list of given klass. Caller is responsible
 * for cleaning up by calling #xmlSecPtrListFinalize function.
 * @param list the pointer to list.
 * @param id the list klass.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecPtrListInitialize(xmlSecPtrListPtr list, xmlSecPtrListId id) {
    xmlSecAssert2(id != xmlSecPtrListIdUnknown, -1);
    xmlSecAssert2(list != NULL, -1);

    memset(list, 0, sizeof(xmlSecPtrList));
    list->id = id;
    list->allocMode = xmlSecAllocModeGetDefault();

    return(0);
}

/**
 * @brief Cleans up a list object.
 * @details Cleans up the list initialized with #xmlSecPtrListInitialize function. Calling
 * this function on a zeroed (never initialized or already finalized) list is a no-op, so
 * unlike the other functions of this API it does not require a valid list: this makes the
 * "finalize" functions of the objects that embed a list idempotent, which is needed because
 * many init functions clean up after themselves on failure and the caller may still call
 * the matching finalize function (see #xmlSecKeyInfoCtxInitialize).
 * @param list the pointer to list.
 */
void
xmlSecPtrListFinalize(xmlSecPtrListPtr list) {
    xmlSecAssert(list != NULL);

    if(!xmlSecPtrListIsValid(list)) {
        return;
    }

    xmlSecPtrListClear(list);
    memset(list, 0, sizeof(xmlSecPtrList));
}

/**
 * @brief Removes all items from @p list (if any).
 * @details Destroys the items and then releases the backing array: the capacity
 * grown by earlier inserts is discarded (refilling the list pays a fresh
 * allocation plus the usual regrowth cycle) and the item pointers are erased
 * along with it, which is deliberate for a security library.
 * @param list the pointer to list.
 */
void
xmlSecPtrListClear(xmlSecPtrListPtr list) {
    xmlSecAssert(xmlSecPtrListIsValid(list));
    xmlSecAssert(xmlSecPtrListDataIsValid(list));

    if(list->id->destroyItem != NULL) {
        xmlSecSize pos;

        for(pos = 0; pos < list->dataCount; ++pos) {
            if(list->data[pos] != NULL) {
                list->id->destroyItem(list->data[pos]);
            }
        }
    }
    if(list->data != NULL) {
        xmlFree(list->data);
    }
    list->dataCapacity = list->dataCount = 0;
    list->data = NULL;
}

/**
 * @brief Checks that the @p dst list klass can be used to copy or append items.
 * @details The copy and append functions duplicate the source items when the
 * list klass provides the duplicateItem method; the duplicateItem and
 * destroyItem methods must be provided together (see the #xmlSecPtrListKlass
 * documentation) so the duplicated items can be released on errors and on
 * finalize.
 * @param dst the pointer to destination list.
 * @param funcName the name of the calling function used in error messages.
 * @return 0 if the klass can be used or a negative value otherwise.
 */
static int
xmlSecPtrListCheckKlass(xmlSecPtrListPtr dst, const char* funcName) {
    /*
     * A list klass that shares raw item pointers (duplicateItem is NULL)
     * and destroys items on finalize/empty (destroyItem is not NULL) would
     * double free each shared item if both lists were finalized, so such
     * klasses are not copyable.
     */
    if((dst->id->duplicateItem == NULL) && (dst->id->destroyItem != NULL)) {
        xmlSecError(XMLSEC_ERRORS_HERE,
            (const char*)xmlSecPtrListGetName(dst),
            funcName,
            XMLSEC_ERRORS_R_XMLSEC_FAILED,
            "list klass is not copyable (destroyItem set without duplicateItem)");
        return(-1);
    }
    /*
     * A list klass that provides duplicateItem without destroyItem cannot
     * release the already-duplicated items if duplicateItem fails mid-copy,
     * so such klasses are not copyable (the klass documentation requires
     * destroyItem when duplicateItem is set).
     */
    if((dst->id->duplicateItem != NULL) && (dst->id->destroyItem == NULL)) {
        xmlSecError(XMLSEC_ERRORS_HERE,
            (const char*)xmlSecPtrListGetName(dst),
            funcName,
            XMLSEC_ERRORS_R_XMLSEC_FAILED,
            "list klass is not copyable (duplicateItem set without destroyItem)");
        return(-1);
    }

    return(0);
}

/**
 * @brief Copies items from one list to another.
 * @details Makes the @p dst list a copy of the @p src list: the @p dst list
 * is emptied first and then the @p src list items are copied into it using
 * the duplicateItem method of the list klass (see #xmlSecPtrListCopy for
 * the copying rules and the error handling details). Copying a list to
 * itself is a no-op. A list klass that cannot safely duplicate items (see
 * the #xmlSecPtrListKlass documentation) is rejected before @p dst is
 * touched.
 * @param dst the pointer to destination list.
 * @param src the pointer to source list.
 * @return 0 on success or a negative value if an error occurs. If an error
 * occurs during the copy itself, @p dst is left empty: the destination is
 * reset before the copy starts and the partially copied items are released.
 */
int
xmlSecPtrListCopyAndReplace(xmlSecPtrListPtr dst, xmlSecPtrListPtr src) {
    int ret;

    xmlSecAssert2(xmlSecPtrListIsValid(dst), -1);
    xmlSecAssert2(xmlSecPtrListIsValid(src), -1);
    xmlSecAssert2(dst->id == src->id, -1);

    if(dst == src) {
        /* copying a list to itself is a no-op */
        return(0);
    }
    if(xmlSecPtrListCheckKlass(dst, "xmlSecPtrListCopyAndReplace") < 0) {
        return(-1);
    }

    /* replace the destination list contents */
    xmlSecPtrListClear(dst);

    /* copy the source list items */
    ret = xmlSecPtrListCopy(dst, src);
    if(ret < 0) {
        return(ret);
    }

    return(0);
}

/**
 * @brief Appends items from one list to another.
 * @details Appends the @p src list items to the end of the @p dst list (after
 * the items @p dst already holds) using the duplicateItem method of the list
 * klass. If duplicateItem is provided then the list klass must also provide
 * destroyItem so partially appended items can be released on errors. If
 * duplicateItem method is NULL then we just copy pointers to items, unless
 * destroyItem is also provided, in which case the append is rejected because
 * finalizing both lists would free each shared item twice. Appending a list
 * to itself is a no-op.
 * @param dst the pointer to destination list.
 * @param src the pointer to source list.
 * @return 0 on success or a negative value if an error occurs (the @p dst
 * list is left unchanged: the items appended before the error are released
 * and the list size is restored).
 */
int
xmlSecPtrListCopy(xmlSecPtrListPtr dst, xmlSecPtrListPtr src) {
    xmlSecSize ii;
    xmlSecSize initialCount;
    int ret;

    xmlSecAssert2(xmlSecPtrListIsValid(dst), -1);
    xmlSecAssert2(xmlSecPtrListDataIsValid(dst), -1);
    xmlSecAssert2(xmlSecPtrListIsValid(src), -1);
    xmlSecAssert2(xmlSecPtrListDataIsValid(src), -1);
    xmlSecAssert2(dst->id == src->id, -1);

    if(dst == src) {
        /* appending a list to itself is a no-op */
        return(0);
    }
    if(xmlSecPtrListCheckKlass(dst, "xmlSecPtrListCopy") < 0) {
        return(-1);
    }
    if(dst->dataCount > (XMLSEC_SIZE_MAX - src->dataCount)) {
        xmlSecInternalError3("xmlSecPtrListCopy", xmlSecPtrListGetName(dst),
            "dst->dataCount=" XMLSEC_SIZE_FMT "; src->dataCount=" XMLSEC_SIZE_FMT, dst->dataCount, src->dataCount);
        return(-1);
    }

    /* allocate memory */
    initialCount = dst->dataCount;
    ret = xmlSecPtrListEnsureSize(dst, dst->dataCount + src->dataCount);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecPtrListCopy", xmlSecPtrListGetName(dst),
            "size=" XMLSEC_SIZE_FMT, dst->dataCount + src->dataCount);
        return(-1);
    }

    /* append one item after another */
    for(ii = 0; ii < src->dataCount; ++ii, ++dst->dataCount) {
        xmlSecAssert2(src->data != NULL, -1);
        xmlSecAssert2(dst->data != NULL, -1);

        if((dst->id->duplicateItem != NULL) && (src->data[ii] != NULL)) {
            dst->data[dst->dataCount] = dst->id->duplicateItem(src->data[ii]);
            if(dst->data[dst->dataCount] == NULL) {
                xmlSecSize pos;

                if(dst->id->destroyItem != NULL) {
                    for(pos = initialCount; pos < dst->dataCount; ++pos) {
                        xmlSecAssert2(dst->data != NULL, -1);
                        if(dst->data[pos] != NULL) {
                            dst->id->destroyItem(dst->data[pos]);
                            dst->data[pos] = NULL;
                        }
                    }
                }
                dst->dataCount = initialCount;
                xmlSecInternalError("duplicateItem", xmlSecPtrListGetName(dst));
                return(-1);
            }
        } else {
            dst->data[dst->dataCount] = src->data[ii];
        }
    }

    return(0);
}

/**
 * @brief Creates a new copy of @p list.
 * @details Creates a new copy of @p list and copies its items using the
 * #xmlSecPtrListCopyAndReplace function. The items are duplicated only when the list
 * klass provides a duplicateItem method; otherwise the new list shares the
 * raw item pointers with @p list.
 * @param list the pointer to list.
 * @return pointer to newly allocated list or NULL if an error occurs.
 */
xmlSecPtrListPtr
xmlSecPtrListDuplicate(xmlSecPtrListPtr list) {
    xmlSecPtrListPtr newList;
    int ret;

    xmlSecAssert2(xmlSecPtrListIsValid(list), NULL);

    newList = xmlSecPtrListCreate(list->id);
    if(newList == NULL) {
        xmlSecInternalError("xmlSecPtrListCreate", xmlSecPtrListGetName(list));
        return(NULL);
    }

    /* Preserve the source list allocation mode: xmlSecPtrListCreate picked
     * up the current global default allocation mode, so overwrite it with
     * the source list's mode */
    newList->allocMode = list->allocMode;

    ret = xmlSecPtrListCopyAndReplace(newList, list);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListCopyAndReplace", xmlSecPtrListGetName(list));
        xmlSecPtrListDestroy(newList);
        return(NULL);
    }
    return(newList);
}

/**
 * @brief Gets list size.
 * @param list the pointer to list.
 * @return the number of items in @p list.
 */
xmlSecSize
xmlSecPtrListGetSize(xmlSecPtrListPtr list) {
    xmlSecAssert2(xmlSecPtrListIsValid(list), 0);
    xmlSecAssert2(xmlSecPtrListDataIsValid(list), 0);

    return(list->dataCount);
}

/**
 * @brief Gets item from the list.
 * @details Note that a NULL return value does not distinguish "out of range"
 * or error from a legitimate NULL item stored at @p pos (the list functions
 * accept NULL items): callers that dereference the result must either know
 * that their list never contains NULL items or check @p pos against
 * #xmlSecPtrListGetSize() first.
 * @param list the pointer to list.
 * @param pos the item position.
 * @return the list item at position @p pos or NULL if @p pos is greater
 * than or equal to the number of items in the list or an error occurs.
 */
xmlSecPtr
xmlSecPtrListGetItem(xmlSecPtrListPtr list, xmlSecSize pos) {
    xmlSecAssert2(xmlSecPtrListIsValid(list), NULL);
    xmlSecAssert2(xmlSecPtrListDataIsValid(list), NULL);

    if(pos >= list->dataCount) {
        return(NULL);
    }
    xmlSecAssert2(list->data != NULL, NULL);

    return(list->data[pos]);
}


/**
 * @brief Gets the NULL terminated array of all non-NULL pointers in the @p list.
 * @details Returns the NULL terminated array of all non-NULL pointers in the
 * @p list; any NULL items in the list are skipped.
 * The caller is responsible for deallocating the returned array with xmlFree()
 * function.
 * @param list the pointer to the list.
 *
 * @return the pointer to the NULL terminated array of all non-NULL pointers,
 * or NULL if an error occurs.
 */
xmlSecPtr*
xmlSecPtrListGetAll(xmlSecPtrListPtr list) {
    xmlSecSize ii, jj;
    xmlSecPtr* res;

    xmlSecAssert2(xmlSecPtrListIsValid(list), NULL);
    xmlSecAssert2(xmlSecPtrListDataIsValid(list), NULL);

    /* the result needs dataCount + 1 slots: guard both the + 1 and the
     * sizeof(xmlSecPtr) multiplication against overflow */
    if(list->dataCount >= (XMLSEC_SIZE_MAX / sizeof(xmlSecPtr))) {
        xmlSecInvalidSizeMoreThanError("list size", list->dataCount,
            (XMLSEC_SIZE_MAX / sizeof(xmlSecPtr)) - 1, NULL);
        return(NULL);
    }
    res = (xmlSecPtr*)xmlMalloc(sizeof(xmlSecPtr) * (list->dataCount + 1));
    if(res == NULL) {
        xmlSecMallocError(sizeof(xmlSecPtr) * (list->dataCount + 1), NULL);
        return(NULL);
    }
    for(ii = jj = 0; ii < list->dataCount; ++ii) {
        if(list->data[ii] == NULL) {
            continue;
        }
        res[jj++] = list->data[ii];
    }
    res[jj] = NULL; /* NULL terminated */

    /* done */
    return(res);
}


/**
 * @brief Gets the list memory allocation mode.
 * @details Returns the allocation mode that controls how @p list grows (see
 * #xmlSecAllocModeGrowSize); it is the project-wide default captured when @p list
 * was initialized (see #xmlSecAllocModeSetDefault) unless it was changed
 * afterwards with #xmlSecPtrListSetAllocMode.
 * @param list the pointer to list.
 * @return the list memory allocation mode or #xmlSecAllocModeInvalid if
 * @p list is not valid.
 */
xmlSecAllocMode
xmlSecPtrListGetAllocMode(xmlSecPtrListPtr list) {
    xmlSecAssert2(xmlSecPtrListIsValid(list), xmlSecAllocModeInvalid);

    return(list->allocMode);
}

/**
 * @brief Sets the list memory allocation mode.
 * @details Sets the allocation mode that controls how @p list grows (see
 * #xmlSecAllocModeGrowSize); it affects only subsequent growth, the list is not
 * resized here. Note: @p allocMode is not validated, an invalid value is
 * rejected with an error when the list actually grows (the allocation mode is
 * validated at use time, as with #xmlSecAllocModeSetDefault).
 * @param list the pointer to list.
 * @param allocMode the new memory allocation mode.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecPtrListSetAllocMode(xmlSecPtrListPtr list, xmlSecAllocMode allocMode) {
    xmlSecAssert2(xmlSecPtrListIsValid(list), -1);

    list->allocMode = allocMode;
    return(0);
}

/**
 * @brief Adds @p item to the end of the @p list.
 * @details Note that a list whose klass provides a destroyItem method owns its
 * items: on success the list takes ownership of @p item and destroys it when
 * the list is emptied, finalized or the item is removed. On failure the caller
 * still owns @p item and must destroy it.
 * @param list the pointer to list.
 * @param item the item.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecPtrListAdd(xmlSecPtrListPtr list, xmlSecPtr item) {
    int ret;

    xmlSecAssert2(xmlSecPtrListIsValid(list), -1);
    xmlSecAssert2(xmlSecPtrListDataIsValid(list), -1);
    xmlSecAssert2(list->dataCount < XMLSEC_SIZE_MAX, -1);

    ret = xmlSecPtrListEnsureSize(list, list->dataCount + 1);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecPtrListEnsureSize", xmlSecPtrListGetName(list),
            "size=" XMLSEC_SIZE_FMT, list->dataCount + 1);
        return(-1);
    }

    list->data[list->dataCount++] = item;
    return(0);
}

/**
 * @brief Inserts an item at the given position.
 * @details Inserts @p item at the position @p pos in the @p list. If @p pos
 * is greater than or equal to the number of items in the @p list, the item
 * is appended at the end of the list.
 * Note that a list whose klass provides a destroyItem method owns its items:
 * on success the list takes ownership of @p item; on failure the caller still
 * owns @p item and must destroy it.
 * @param list the pointer to list.
 * @param item the item.
 * @param pos the position to insert at.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecPtrListInsert(xmlSecPtrListPtr list, xmlSecPtr item, xmlSecSize pos) {
    int ret;

    xmlSecAssert2(xmlSecPtrListIsValid(list), -1);
    xmlSecAssert2(xmlSecPtrListDataIsValid(list), -1);
    xmlSecAssert2(list->dataCount < XMLSEC_SIZE_MAX, -1);

    ret = xmlSecPtrListEnsureSize(list, list->dataCount + 1);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecPtrListEnsureSize", xmlSecPtrListGetName(list),
            "size=" XMLSEC_SIZE_FMT, list->dataCount + 1);
        return(-1);
    }

    if(pos < list->dataCount) {
        /* move items [pos, use) to [pos + 1, use + 1) and insert new item at pos */
        memmove(&(list->data[pos + 1]), &(list->data[pos]), sizeof(xmlSecPtr) * (list->dataCount - pos));
        list->data[pos] = item;
        ++list->dataCount;
    } else {
        /* insert at the end of the list if pos >= size */
        list->data[list->dataCount++] = item;
    }

    /* done */
    return(0);
}

/**
 * @brief Sets a list item at the given position.
 * @details Sets the value of list item at position @p pos. The old value
 * is destroyed if the list klass provides a destroyItem method and the
 * current value is not NULL.
 * Note that a list whose klass provides a destroyItem method owns its items:
 * on success the list takes ownership of @p item; on failure the caller still
 * owns @p item and must destroy it.
 * @param list the pointer to list.
 * @param item the item.
 * @param pos the position.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecPtrListSet(xmlSecPtrListPtr list, xmlSecPtr item, xmlSecSize pos) {
    xmlSecAssert2(xmlSecPtrListIsValid(list), -1);
    xmlSecAssert2(xmlSecPtrListDataIsValid(list), -1);
    xmlSecAssert2(list->data != NULL, -1);
    xmlSecAssert2(pos < list->dataCount, -1);

    if(item == list->data[pos]) {
        /* setting an item to the value it already holds is a no-op */
        return(0);
    }

    if((list->id->destroyItem != NULL) && (list->data[pos] != NULL)) {
        list->id->destroyItem(list->data[pos]);
    }
    list->data[pos] = item;
    return(0);
}

/**
 * @brief Destroys a list item at the given position.
 * @details Destroys the list item at the position @p pos if the list klass
 * provides a destroyItem method and the item is not NULL, and shifts all
 * following items towards the beginning of the list.
 * @param list the pointer to list.
 * @param pos the position.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecPtrListRemove(xmlSecPtrListPtr list, xmlSecSize pos) {
    xmlSecAssert2(xmlSecPtrListIsValid(list), -1);
    xmlSecAssert2(xmlSecPtrListDataIsValid(list), -1);
    xmlSecAssert2(list->data != NULL, -1);
    xmlSecAssert2(pos < list->dataCount, -1);

    if((list->id->destroyItem != NULL) && (list->data[pos] != NULL)) {
        list->id->destroyItem(list->data[pos]);
    }
    if(pos < (list->dataCount - 1)) {
        memmove(&(list->data[pos]), &(list->data[pos + 1]), sizeof(xmlSecPtr) * (list->dataCount - pos - 1));
    }
    --list->dataCount;
    list->data[list->dataCount] = NULL;
    return(0);
}

/**
 * @brief Removes and returns a list item.
 * @details Removes the list item at the position @p pos, shifts all following
 * items towards the beginning of the list, and returns the removed item.
 * @param list the pointer to list.
 * @param pos the position.
 * @return the pointer to the list item. The caller is responsible for destroying the returned item.
 */
xmlSecPtr
xmlSecPtrListRemoveAndReturn(xmlSecPtrListPtr list, xmlSecSize pos) {
    xmlSecPtr res;

    xmlSecAssert2(xmlSecPtrListIsValid(list), NULL);
    xmlSecAssert2(xmlSecPtrListDataIsValid(list), NULL);
    xmlSecAssert2(list->data != NULL, NULL);
    xmlSecAssert2(pos < list->dataCount, NULL);

    res = list->data[pos];
    if(pos < (list->dataCount - 1)) {
        memmove(&(list->data[pos]), &(list->data[pos + 1]), sizeof(xmlSecPtr) * (list->dataCount - pos - 1));
    }
    --list->dataCount;
    list->data[list->dataCount] = NULL;
    return(res);
}

/**
 * @brief Removes and returns the last item from the list.
 * @details Note that a NULL return value does not distinguish "empty list"
 * or error from a legitimate NULL item stored as the last item (the list
 * functions accept NULL items): callers that dereference the result must
 * know that their list never contains NULL items or check
 * #xmlSecPtrListGetSize() first.
 * @param list the pointer to list.
 * @return the pointer to the last list item, or NULL if the list is empty or an error occurs. The caller is
 * responsible for destroying the returned item.
 */
xmlSecPtr
xmlSecPtrListPopLast(xmlSecPtrListPtr list) {
    xmlSecAssert2(xmlSecPtrListIsValid(list), NULL);
    xmlSecAssert2(xmlSecPtrListDataIsValid(list), NULL);

    if(list->dataCount == 0) {
        return(NULL);
    }
    return(xmlSecPtrListRemoveAndReturn(list, list->dataCount - 1));
}

static inline void
xmlSecPtrListSwapItems(xmlSecPtr* item1, xmlSecPtr* item2) {
    xmlSecPtr tmp;

    tmp = (*item1);
    (*item1) = (*item2);
    (*item2) = tmp;
}

/*
 * Sifts the item at position @p root down the heap data[0..size) until the
 * max-heap property is restored.
 */
static inline void
xmlSecPtrListHeapSiftDown(xmlSecPtr* data, xmlSecSize size, xmlSecSize root, xmlSecPtrListCompareMethod compare) {
    xmlSecSize left;
    xmlSecSize right;
    xmlSecSize largest;

    xmlSecAssert(size > 0);
    xmlSecAssert(root < size);

    for(;;) {

        /* a node without children is already in place; for size >= 2 the check
         * also keeps 2 * root + 2 from overflowing xmlSecSize (for size == 1 the
         * subtraction wraps, but then the asserted root must be 0 and both child
         * indexes are rejected by the bounds checks below) */
        if(root > (size - 2) / 2) {
            return;
        }

        largest = root;
        left = (2 * root) + 1;
        right = (2 * root) + 2;
        if((left < size) && (compare(data[left], data[largest]) > 0)) {
            largest = left;
        }
        if((right < size) && (compare(data[right], data[largest]) > 0)) {
            largest = right;
        }
        if(largest == root) {
            return;
        }

        xmlSecPtrListSwapItems(&(data[root]), &(data[largest]));
        root = largest;
    }
}

/**
 * @brief Sorts the items of a list in place.
 * @details Sorts the items of @p list in place using the heapsort algorithm.
 * The items are compared with the @p compare function, which must return a
 * value less than zero, zero, or greater than zero depending on whether the
 * first item should sort before, is equal to, or should sort after the second
 * item, respectively. Note that @p list must not contain NULL items: they are
 * passed to @p compare as-is, so a comparator that dereferences its arguments
 * (as most do) would crash on them.
 * @param list the pointer to list.
 * @param compare the comparison function (see #xmlSecPtrListCompareMethod).
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecPtrListSort(xmlSecPtrListPtr list, xmlSecPtrListCompareMethod compare) {
    xmlSecSize pos;

    xmlSecAssert2(xmlSecPtrListIsValid(list), -1);
    xmlSecAssert2(xmlSecPtrListDataIsValid(list), -1);
    xmlSecAssert2(compare != NULL, -1);

    if(list->dataCount >= 2) {
        xmlSecAssert2(list->data != NULL, -1);

        /* build a max-heap over data[0..dataCount) */
        for(pos = (list->dataCount - 1) / 2; pos != 0; --pos) {
            xmlSecPtrListHeapSiftDown(list->data, list->dataCount, pos, compare);
        }
        xmlSecPtrListHeapSiftDown(list->data, list->dataCount, 0, compare);

        /* move the max item to the end of the list, shrink the heap, and repeat */
        for(pos = list->dataCount - 1; pos > 0; --pos) {
            xmlSecPtrListSwapItems(&(list->data[0]), &(list->data[pos]));
            xmlSecPtrListHeapSiftDown(list->data, pos, 0, compare);
        }
    }

    return(0);
}

/**
 * @brief Prints debug info about a list.
 * @details Prints debug information about @p list to the @p output.
 * @param list the pointer to list.
 * @param output the pointer to output FILE.
 */
void
xmlSecPtrListDebugDump(xmlSecPtrListPtr list, FILE* output) {
    xmlSecAssert(xmlSecPtrListIsValid(list));
    xmlSecAssert(xmlSecPtrListDataIsValid(list));
    xmlSecAssert(output != NULL);

    fprintf(output, "=== list size: " XMLSEC_SIZE_FMT "\n", list->dataCount);
    if(list->id->debugDumpItem != NULL) {
        xmlSecSize pos;

        for(pos = 0; pos < list->dataCount; ++pos) {
            xmlSecAssert(list->data != NULL);
            if(list->data[pos] != NULL) {
                list->id->debugDumpItem(list->data[pos], output);
            }
        }
    }
}

/**
 * @brief Prints debug info about a list in XML format.
 * @details Prints debug information about @p list to the @p output in XML format.
 * @param list the pointer to list.
 * @param output the pointer to output FILE.
 */
void
xmlSecPtrListDebugXmlDump(xmlSecPtrListPtr list, FILE* output) {
    xmlSecAssert(xmlSecPtrListIsValid(list));
    xmlSecAssert(xmlSecPtrListDataIsValid(list));
    xmlSecAssert(output != NULL);

    fprintf(output, "<List size=\"" XMLSEC_SIZE_FMT "\">\n", list->dataCount);
    if(list->id->debugXmlDumpItem != NULL) {
        xmlSecSize pos;

        for(pos = 0; pos < list->dataCount; ++pos) {
            xmlSecAssert(list->data != NULL);
            if(list->data[pos] != NULL) {
                list->id->debugXmlDumpItem(list->data[pos], output);
            }
        }
    }
    fprintf(output, "</List>\n");
}

static int
xmlSecPtrListEnsureSize(xmlSecPtrListPtr list, xmlSecSize size) {
    xmlSecPtr* newData;
    xmlSecSize newSize;

    xmlSecAssert2(xmlSecPtrListIsValid(list), -1);
    xmlSecAssert2(xmlSecPtrListDataIsValid(list), -1);

    if(size <= list->dataCapacity) {
        return(0);
    }

    /* determine the new list size based on the allocation mode */
    newSize = list->dataCapacity;
    while(newSize < size) {
        xmlSecSize tmpSize = xmlSecAllocModeGrowSize(
            list->allocMode,
            newSize,
            XMLSEC_PTR_LIST_GROW_MIN_SIZE_DELTA,
            XMLSEC_PTR_LIST_GROW_MAX_SIZE_DELTA
        );
        if(tmpSize == 0) {
            xmlSecInternalError("xmlSecAllocModeGrowSize", NULL);
            return(-1);
        }
        xmlSecAssert2(newSize < tmpSize, -1);
        newSize = tmpSize;
    }

    /* guard against sizeof(xmlSecPtr) * newSize overflowing xmlSecSize */
    if(newSize > (XMLSEC_SIZE_MAX / sizeof(xmlSecPtr))) {
        xmlSecInvalidSizeMoreThanError("size", newSize, (XMLSEC_SIZE_MAX / sizeof(xmlSecPtr)), NULL);
        return(-1);
    }

    if(list->data != NULL) {
        newData = (xmlSecPtr*)xmlRealloc(list->data, sizeof(xmlSecPtr) * newSize);
    } else {
        newData = (xmlSecPtr*)xmlMalloc(sizeof(xmlSecPtr) * newSize);
    }
    if(newData == NULL) {
        xmlSecMallocError(sizeof(xmlSecPtr) * newSize,
                          xmlSecPtrListGetName(list));
        return(-1);
    }

    /* done */
    list->data = newData;
    list->dataCapacity = newSize;
    return(0);
}

/******************************************************************************
 *
 * strings list
 *
 *****************************************************************************/
static xmlSecPtr        xmlSecStringListDuplicateItem           (xmlSecPtr ptr);
static void             xmlSecStringListDestroyItem             (xmlSecPtr ptr);

static xmlSecPtrListKlass xmlSecStringListKlass = {
    BAD_CAST "strings-list",
    xmlSecStringListDuplicateItem,              /* xmlSecPtrDuplicateItemMethod duplicateItem; */
    xmlSecStringListDestroyItem,                /* xmlSecPtrDestroyItemMethod destroyItem; */
    NULL,                                       /* xmlSecPtrDebugDumpItemMethod debugDumpItem; */
    NULL,                                       /* xmlSecPtrDebugDumpItemMethod debugXmlDumpItem; */
};

/**
 * @brief The strings list klass.
 * @return strings list klass.
 */
xmlSecPtrListId
xmlSecStringListGetKlass(void) {
    return(&xmlSecStringListKlass);
}

static xmlSecPtr
xmlSecStringListDuplicateItem(xmlSecPtr ptr) {
    xmlSecAssert2(ptr != NULL, NULL);

    return(xmlStrdup((xmlChar*)ptr));
}

static void
xmlSecStringListDestroyItem(xmlSecPtr ptr) {
    xmlSecAssert(ptr != NULL);

    xmlFree(ptr);
}
