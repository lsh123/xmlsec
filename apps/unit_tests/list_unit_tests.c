/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library ptr list unit tests.
 */
#include <stdio.h>
#include <string.h>

#include <libxml/tree.h>

/* must be included before any other xmlsec header */
#include "xmlsec_unit_tests.h"
#include <xmlsec/private/list.h>

typedef struct _xmlSecListTestItem {
    int value;
} xmlSecListTestItem;

static int g_listItemDuplicateCount = 0;
static int g_listItemDestroyCount = 0;
static int g_listItemDebugDumpCount = 0;
static int g_listItemDebugXmlDumpCount = 0;

static xmlSecListTestItem* test_list_item_create                (int value);
static xmlSecPtr          test_list_item_duplicate              (xmlSecPtr ptr);
static xmlSecPtr          test_list_item_duplicateFail          (xmlSecPtr ptr);
static void               test_list_item_destroy                (xmlSecPtr ptr);
static void               test_list_item_debug_dump             (xmlSecPtr ptr, FILE* output);
static void               test_list_item_debug_xml_dump         (xmlSecPtr ptr, FILE* output);
static void               test_list_item_reset_counters         (void);
static void               test_list_reset_default_alloc_mode    (void);

static void               test_ptr_list_default_alloc_mode      (void);
static void               test_ptr_list_default_alloc_mode_one_and_half (void);
static void               test_ptr_list_initialize_finalize     (void);
static void               test_ptr_list_empty                   (void);
static void               test_ptr_list_insert                  (void);
static void               test_ptr_list_set                     (void);
static void               test_ptr_list_remove                  (void);
static void               test_ptr_list_remove_and_return       (void);
static void               test_ptr_list_pop_last                (void);
static void               test_ptr_list_sort_null_compare       (void);
static void               test_ptr_list_sort_empty              (void);
static void               test_ptr_list_sort_single             (void);
static void               test_ptr_list_sort_shuffled           (void);
static void               test_ptr_list_sort_reversed           (void);
static void               test_ptr_list_sort_already_sorted     (void);
static void               test_ptr_list_sort_all_equal          (void);
static void               test_ptr_list_sort_duplicates         (void);
static void               test_ptr_list_sort_exact_order        (void);
static int                test_ptr_list_sort_compare            (xmlSecPtr item1, xmlSecPtr item2);
static int                test_ptr_list_sort_verify_sorted      (xmlSecPtrListPtr list);
static int                test_ptr_list_sort_fill_and_verify    (int* values, int size);
static void               test_ptr_list_copy_duplicate          (void);
static void               test_ptr_list_copy_replace            (void);
static void               test_ptr_list_copy_self               (void);
static void               test_ptr_list_append                  (void);
static void               test_ptr_list_append_self             (void);
static void               test_ptr_list_append_duplicate_failure(void);
static void               test_ptr_list_copy_duplicate_failure  (void);
static void               test_ptr_list_copy_append_reject_klass(void);
static void               test_ptr_list_invalid_alloc_mode      (void);
static void               test_ptr_list_get_item_out_of_range   (void);
static void               test_ptr_list_debug_dump              (void);
static void               test_string_list_klass                (void);

static xmlSecPtrListKlass g_xmlSecListTestKlass = {
    BAD_CAST "test-list",
    test_list_item_duplicate,
    test_list_item_destroy,
    NULL,
    NULL,
};

static xmlSecPtrListKlass g_xmlSecListShallowKlass = {
    BAD_CAST "test-list-shallow",
    NULL,
    NULL,
    NULL,
    NULL,
};

static xmlSecPtrListKlass g_xmlSecListDebugKlass = {
    BAD_CAST "test-list-debug",
    test_list_item_duplicate,
    test_list_item_destroy,
    test_list_item_debug_dump,
    test_list_item_debug_xml_dump,
};

/* an item value that makes the failing duplicate method return NULL
 * (used to test the copy and the append error handling) */
#define XMLSEC_LIST_TEST_FAIL_VALUE          (-1)

/* a test klass whose duplicateItem fails for the XMLSEC_LIST_TEST_FAIL_VALUE items */
static xmlSecPtrListKlass g_xmlSecListTestFailKlass = {
    BAD_CAST "test-list-fail",
    test_list_item_duplicateFail,
    test_list_item_destroy,
    NULL,
    NULL,
};

/* a broken test klass: destroyItem without duplicateItem; the copy and the
 * append functions must reject it (see the #xmlSecPtrListKlass documentation) */
static xmlSecPtrListKlass g_xmlSecListTestNoDupKlass = {
    BAD_CAST "test-list-no-dup",
    NULL,
    test_list_item_destroy,
    NULL,
    NULL,
};

static xmlSecListTestItem*
test_list_item_create(int value) {
    xmlSecListTestItem* item;

    item = (xmlSecListTestItem*)xmlMalloc(sizeof(xmlSecListTestItem));
    if(item == NULL) {
        return(NULL);
    }

    item->value = value;
    return(item);
}

static xmlSecPtr
test_list_item_duplicate(xmlSecPtr ptr) {
    xmlSecListTestItem* item;
    xmlSecListTestItem* copy;

    if(ptr == NULL) {
        return(NULL);
    }

    item = (xmlSecListTestItem*)ptr;
    copy = test_list_item_create(item->value);
    if(copy != NULL) {
        ++g_listItemDuplicateCount;
    }
    return(copy);
}

/* a duplicate method that fails for the XMLSEC_LIST_TEST_FAIL_VALUE items */
static xmlSecPtr
test_list_item_duplicateFail(xmlSecPtr ptr) {
    xmlSecListTestItem* item;

    if(ptr == NULL) {
        return(NULL);
    }

    item = (xmlSecListTestItem*)ptr;
    if(item->value == XMLSEC_LIST_TEST_FAIL_VALUE) {
        return(NULL);
    }
    return(test_list_item_duplicate(ptr));
}

static void
test_list_item_destroy(xmlSecPtr ptr) {
    if(ptr == NULL) {
        return;
    }

    ++g_listItemDestroyCount;
    xmlFree(ptr);
}

static void
test_list_item_debug_dump(xmlSecPtr ptr, FILE* output) {
    xmlSecListTestItem* item;

    if(ptr == NULL) {
        return;
    }

    item = (xmlSecListTestItem*)ptr;
    fprintf(output, "item value=%d\n", item->value);
    ++g_listItemDebugDumpCount;
}

static void
test_list_item_debug_xml_dump(xmlSecPtr ptr, FILE* output) {
    xmlSecListTestItem* item;

    if(ptr == NULL) {
        return;
    }

    item = (xmlSecListTestItem*)ptr;
    fprintf(output, "  <Item value=\"%d\"/>\n", item->value);
    ++g_listItemDebugXmlDumpCount;
}

static void
test_list_item_reset_counters(void) {
    g_listItemDuplicateCount = 0;
    g_listItemDestroyCount = 0;
    g_listItemDebugDumpCount = 0;
    g_listItemDebugXmlDumpCount = 0;
}

static void
test_list_reset_default_alloc_mode(void) {
    xmlSecAllocModeSetDefault(xmlSecAllocModeOneAndHalf);
}

static void
test_ptr_list_default_alloc_mode(void) {
    xmlSecPtrListPtr list = NULL;
    xmlSecListTestItem* item = NULL;
    xmlSecSize expectedCapacity;

    testStart("xmlSecAllocModeSetDefault/xmlSecPtrListCreate/xmlSecPtrListDestroy");
    test_list_item_reset_counters();
    test_list_reset_default_alloc_mode();
    xmlSecAllocModeSetDefault(xmlSecAllocModeExact);

    list = xmlSecPtrListCreate(&g_xmlSecListTestKlass);
    if(list == NULL) {
        testLog("Error: xmlSecPtrListCreate failed\n");
        goto done;
    }
    if(list->allocMode != xmlSecAllocModeExact) {
        testLog("Error: unexpected alloc mode, got=%d expected=%d\n",
            (int)list->allocMode, (int)xmlSecAllocModeExact);
        goto done;
    }
    if(xmlSecPtrListGetSize(list) != 0) {
        testLog("Error: new list is not empty\n");
        goto done;
    }

    item = test_list_item_create(10);
    if(item == NULL) {
        testLog("Error: failed to create test item\n");
        goto done;
    }
    if(xmlSecPtrListAdd(list, item) < 0) {
        testLog("Error: xmlSecPtrListAdd failed\n");
        goto done;
    }
    item = NULL;

    /* the exact mode grows the list by the fixed min delta: the first add
     * grows the capacity from 0 to XMLSEC_PTR_LIST_GROW_MIN_SIZE_DELTA items */
    expectedCapacity = XMLSEC_PTR_LIST_GROW_MIN_SIZE_DELTA;
    if(list->dataCapacity != expectedCapacity) {
        testLog("Error: unexpected list capacity=" XMLSEC_SIZE_FMT ", expected " XMLSEC_SIZE_FMT "\n",
            list->dataCapacity, expectedCapacity);
        goto done;
    }

    xmlSecPtrListDestroy(list);
    list = NULL;
    test_list_reset_default_alloc_mode();
    testFinishedSuccess();
    return;

done:
    if(item != NULL) {
        test_list_item_destroy(item);
    }
    if(list != NULL) {
        xmlSecPtrListDestroy(list);
    }
    test_list_reset_default_alloc_mode();
    testFinishedFailure();
}

static void
test_ptr_list_default_alloc_mode_one_and_half(void) {
    xmlSecPtrListPtr list = NULL;
    xmlSecListTestItem* item = NULL;
    xmlSecSize ii;
    xmlSecSize minDelta;

    testStart("xmlSecAllocModeSetDefault - one-and-half mode");
    test_list_item_reset_counters();
    test_list_reset_default_alloc_mode();
    xmlSecAllocModeSetDefault(xmlSecAllocModeOneAndHalf);

    list = xmlSecPtrListCreate(&g_xmlSecListTestKlass);
    if(list == NULL) {
        testLog("Error: xmlSecPtrListCreate failed\n");
        goto done;
    }
    if(list->allocMode != xmlSecAllocModeOneAndHalf) {
        testLog("Error: unexpected alloc mode, got=%d expected=%d\n",
            (int)list->allocMode, (int)xmlSecAllocModeOneAndHalf);
        goto done;
    }

    /* One-and-half mode grows the list capacity by max(capacity / 2,
     * XMLSEC_PTR_LIST_GROW_MIN_SIZE_DELTA) (M = XMLSEC_PTR_LIST_GROW_MIN_SIZE_DELTA); the growth
     * is iterative from 0: M (the clamped half of 0), 2M (the clamped half of
     * M), 3M (the half of 2M) and 4.5M (the half of 3M). The min delta
     * dominates while capacity / 2 <= M; once the capacity grows past 2 * M
     * (from 3M on) the growth becomes a clean 1.5x. Each step is triggered by
     * the add number (previous capacity + 1), so the capacity is checked after
     * the add that triggers each step. With one-and-half mode the capacity
     * after the add number (3 * M + 1) is exactly 4.5M, while exact mode would
     * be at 4M there, so a wrong mode cannot pass this check. */
    minDelta = XMLSEC_PTR_LIST_GROW_MIN_SIZE_DELTA;
    for(ii = 0; ii < (3 * minDelta + 1); ++ii) {
        item = test_list_item_create((int)ii);
        if(item == NULL) {
            testLog("Error: failed to create test item\n");
            goto done;
        }
        if(xmlSecPtrListAdd(list, item) < 0) {
            testLog("Error: xmlSecPtrListAdd failed\n");
            goto done;
        }
        item = NULL;

        /* the first add grows the capacity from 0 to M */
        if((ii == 0) && (list->dataCapacity != minDelta)) {
            testLog("Error: list capacity=" XMLSEC_SIZE_FMT " expected " XMLSEC_SIZE_FMT " (after the first add)\n",
                list->dataCapacity, minDelta);
            goto done;
        }
        /* the add number (M + 1) grows the capacity from M to 2M */
        if((ii == minDelta) && (list->dataCapacity != (2 * minDelta))) {
            testLog("Error: list capacity=" XMLSEC_SIZE_FMT " expected " XMLSEC_SIZE_FMT " (after " XMLSEC_SIZE_FMT " items)\n",
                list->dataCapacity, 2 * minDelta, ii + 1);
            goto done;
        }
        /* the add number (2 * M + 1) grows the capacity from 2M to 3M */
        if((ii == (2 * minDelta)) && (list->dataCapacity != (3 * minDelta))) {
            testLog("Error: list capacity=" XMLSEC_SIZE_FMT " expected " XMLSEC_SIZE_FMT " (after " XMLSEC_SIZE_FMT " items)\n",
                list->dataCapacity, 3 * minDelta, ii + 1);
            goto done;
        }
        /* the add number (3 * M + 1) grows the capacity from 3M to 4.5M: the
         * first 1.5x step (exact mode would be at 4M here) */
        if((ii == (3 * minDelta)) && (list->dataCapacity != ((9 * minDelta) / 2))) {
            testLog("Error: list capacity=" XMLSEC_SIZE_FMT " expected " XMLSEC_SIZE_FMT " (after " XMLSEC_SIZE_FMT " items)\n",
                list->dataCapacity, (9 * minDelta) / 2, ii + 1);
            goto done;
        }
    }

    xmlSecPtrListDestroy(list);
    list = NULL;
    test_list_reset_default_alloc_mode();
    testFinishedSuccess();
    return;

done:
    if(item != NULL) {
        test_list_item_destroy(item);
    }
    if(list != NULL) {
        xmlSecPtrListDestroy(list);
    }
    test_list_reset_default_alloc_mode();
    testFinishedFailure();
}

static void
test_ptr_list_initialize_finalize(void) {
    xmlSecPtrList list;
    xmlSecListTestItem* item1 = NULL;
    xmlSecListTestItem* item2 = NULL;
    xmlSecListTestItem* item = NULL;
    int ret;

    memset(&list, 0, sizeof(list));

    testStart("xmlSecPtrListInitialize/xmlSecPtrListFinalize/xmlSecPtrListAdd/xmlSecPtrListGetSize/xmlSecPtrListGetItem");
    test_list_item_reset_counters();

    ret = xmlSecPtrListInitialize(&list, &g_xmlSecListTestKlass);
    if(ret < 0) {
        testLog("Error: xmlSecPtrListInitialize failed\n");
        goto done;
    }
    if(list.id != &g_xmlSecListTestKlass) {
        testLog("Error: xmlSecPtrListInitialize set an unexpected klass\n");
        goto done;
    }

    item1 = test_list_item_create(11);
    item2 = test_list_item_create(22);
    if((item1 == NULL) || (item2 == NULL)) {
        testLog("Error: failed to create test items\n");
        goto done;
    }
    if(xmlSecPtrListAdd(&list, item1) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for item1\n");
        goto done;
    }
    item1 = NULL;
    if(xmlSecPtrListAdd(&list, item2) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for item2\n");
        goto done;
    }
    item2 = NULL;

    if(xmlSecPtrListGetSize(&list) != 2) {
        testLog("Error: unexpected list size, got=" XMLSEC_SIZE_FMT " expected=2\n", xmlSecPtrListGetSize(&list));
        goto done;
    }
    item = (xmlSecListTestItem*)xmlSecPtrListGetItem(&list, 0);
    if((item == NULL) || (item->value != 11)) {
        testLog("Error: xmlSecPtrListGetItem returned unexpected first item\n");
        goto done;
    }
    item = (xmlSecListTestItem*)xmlSecPtrListGetItem(&list, 1);
    if((item == NULL) || (item->value != 22)) {
        testLog("Error: xmlSecPtrListGetItem returned unexpected second item\n");
        goto done;
    }

    xmlSecPtrListFinalize(&list);
    if((list.id != NULL) || (list.data != NULL) || (list.dataCount != 0) || (list.dataCapacity != 0)) {
        testLog("Error: xmlSecPtrListFinalize did not reset list state\n");
        goto done_after_finalize;
    }

    testFinishedSuccess();
    return;

done:
    if(item1 != NULL) {
        test_list_item_destroy(item1);
    }
    if(item2 != NULL) {
        test_list_item_destroy(item2);
    }
    if(xmlSecPtrListIsValid(&list)) {
        xmlSecPtrListFinalize(&list);
    }
done_after_finalize:
    testFinishedFailure();
}

static void
test_ptr_list_empty(void) {
    xmlSecPtrList list;
    xmlSecListTestItem* item1 = NULL;
    xmlSecListTestItem* item2 = NULL;

    memset(&list, 0, sizeof(list));

    testStart("xmlSecPtrListEmpty");
    test_list_item_reset_counters();

    if(xmlSecPtrListInitialize(&list, &g_xmlSecListTestKlass) < 0) {
        testLog("Error: xmlSecPtrListInitialize failed\n");
        goto done;
    }

    item1 = test_list_item_create(1);
    item2 = test_list_item_create(2);
    if((item1 == NULL) || (item2 == NULL)) {
        testLog("Error: failed to create test items\n");
        goto done;
    }
    if(xmlSecPtrListAdd(&list, item1) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for item1\n");
        goto done;
    }
    item1 = NULL;
    if(xmlSecPtrListAdd(&list, item2) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for item2\n");
        goto done;
    }
    item2 = NULL;

    xmlSecPtrListEmpty(&list);
    if((list.dataCount != 0) || (list.dataCapacity != 0) || (list.data != NULL)) {
        testLog("Error: xmlSecPtrListEmpty did not reset list storage\n");
        goto done;
    }
    if(g_listItemDestroyCount != 2) {
        testLog("Error: xmlSecPtrListEmpty destroyed %d items instead of 2\n", g_listItemDestroyCount);
        goto done;
    }

    xmlSecPtrListFinalize(&list);
    testFinishedSuccess();
    return;

done:
    if(item1 != NULL) {
        test_list_item_destroy(item1);
    }
    if(item2 != NULL) {
        test_list_item_destroy(item2);
    }
    if(xmlSecPtrListIsValid(&list)) {
        xmlSecPtrListFinalize(&list);
    }
    testFinishedFailure();
}

static void
test_ptr_list_insert(void) {
    xmlSecPtrList list;
    int value1 = 1;
    int value2 = 2;
    int value3 = 3;
    int value4 = 4;

    memset(&list, 0, sizeof(list));

    testStart("xmlSecPtrListInsert");

    if(xmlSecPtrListInitialize(&list, &g_xmlSecListShallowKlass) < 0) {
        testLog("Error: xmlSecPtrListInitialize failed\n");
        goto done;
    }
    if(xmlSecPtrListAdd(&list, &value1) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for value1\n");
        goto done;
    }
    if(xmlSecPtrListAdd(&list, &value3) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for value3\n");
        goto done;
    }
    if(xmlSecPtrListInsert(&list, &value2, 1) < 0) {
        testLog("Error: xmlSecPtrListInsert failed for middle insert\n");
        goto done;
    }
    if(xmlSecPtrListInsert(&list, &value4, 32) < 0) {
        testLog("Error: xmlSecPtrListInsert failed for append insert\n");
        goto done;
    }

    if((xmlSecPtrListGetSize(&list) != 4) ||
       (xmlSecPtrListGetItem(&list, 0) != &value1) ||
       (xmlSecPtrListGetItem(&list, 1) != &value2) ||
       (xmlSecPtrListGetItem(&list, 2) != &value3) ||
       (xmlSecPtrListGetItem(&list, 3) != &value4)) {
        testLog("Error: xmlSecPtrListInsert produced unexpected item order\n");
        goto done;
    }

    xmlSecPtrListFinalize(&list);
    testFinishedSuccess();
    return;

done:
    if(xmlSecPtrListIsValid(&list)) {
        xmlSecPtrListFinalize(&list);
    }
    testFinishedFailure();
}

static void
test_ptr_list_set(void) {
    xmlSecPtrList list;
    xmlSecListTestItem* item1 = NULL;
    xmlSecListTestItem* item2 = NULL;
    xmlSecListTestItem* item3 = NULL;
    xmlSecListTestItem* remaining = NULL;

    memset(&list, 0, sizeof(list));

    testStart("xmlSecPtrListSet");
    test_list_item_reset_counters();

    if(xmlSecPtrListInitialize(&list, &g_xmlSecListTestKlass) < 0) {
        testLog("Error: xmlSecPtrListInitialize failed\n");
        goto done;
    }

    item1 = test_list_item_create(1);
    item2 = test_list_item_create(2);
    item3 = test_list_item_create(3);
    if((item1 == NULL) || (item2 == NULL) || (item3 == NULL)) {
        testLog("Error: failed to create test items\n");
        goto done;
    }
    if(xmlSecPtrListAdd(&list, item1) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for item1\n");
        goto done;
    }
    item1 = NULL;
    if(xmlSecPtrListAdd(&list, item2) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for item2\n");
        goto done;
    }
    item2 = NULL;

    if(xmlSecPtrListSet(&list, item3, 1) < 0) {
        testLog("Error: xmlSecPtrListSet failed\n");
        goto done;
    }
    item3 = NULL;

    if(g_listItemDestroyCount != 1) {
        testLog("Error: xmlSecPtrListSet destroyed %d items instead of 1\n", g_listItemDestroyCount);
        goto done;
    }
    remaining = (xmlSecListTestItem*)xmlSecPtrListGetItem(&list, 1);
    if((remaining == NULL) || (remaining->value != 3)) {
        testLog("Error: xmlSecPtrListSet did not replace the target item\n");
        goto done;
    }

    xmlSecPtrListFinalize(&list);
    testFinishedSuccess();
    return;

done:
    if(item1 != NULL) {
        test_list_item_destroy(item1);
    }
    if(item2 != NULL) {
        test_list_item_destroy(item2);
    }
    if(item3 != NULL) {
        test_list_item_destroy(item3);
    }
    if(xmlSecPtrListIsValid(&list)) {
        xmlSecPtrListFinalize(&list);
    }
    testFinishedFailure();
}

static void
test_ptr_list_remove(void) {
    xmlSecPtrList list;
    xmlSecListTestItem* item1 = NULL;
    xmlSecListTestItem* item2 = NULL;
    xmlSecListTestItem* item3 = NULL;
    xmlSecListTestItem* remaining = NULL;

    memset(&list, 0, sizeof(list));

    testStart("xmlSecPtrListRemove");
    test_list_item_reset_counters();

    if(xmlSecPtrListInitialize(&list, &g_xmlSecListTestKlass) < 0) {
        testLog("Error: xmlSecPtrListInitialize failed\n");
        goto done;
    }

    item1 = test_list_item_create(1);
    item2 = test_list_item_create(2);
    item3 = test_list_item_create(3);
    if((item1 == NULL) || (item2 == NULL) || (item3 == NULL)) {
        testLog("Error: failed to create test items\n");
        goto done;
    }
    if(xmlSecPtrListAdd(&list, item1) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for item1\n");
        goto done;
    }
    item1 = NULL;
    if(xmlSecPtrListAdd(&list, item2) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for item2\n");
        goto done;
    }
    item2 = NULL;
    if(xmlSecPtrListAdd(&list, item3) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for item3\n");
        goto done;
    }
    item3 = NULL;

    if(xmlSecPtrListRemove(&list, 1) < 0) {
        testLog("Error: xmlSecPtrListRemove failed for middle item\n");
        goto done;
    }
    remaining = (xmlSecListTestItem*)xmlSecPtrListGetItem(&list, 1);
    if((g_listItemDestroyCount != 1) || (xmlSecPtrListGetSize(&list) != 2) ||
       (remaining == NULL) || (remaining->value != 3)) {
        testLog("Error: xmlSecPtrListRemove did not shift remaining items as expected\n");
        goto done;
    }

    if(xmlSecPtrListRemove(&list, 1) < 0) {
        testLog("Error: xmlSecPtrListRemove failed for last item\n");
        goto done;
    }
    remaining = (xmlSecListTestItem*)xmlSecPtrListGetItem(&list, 0);
    if((g_listItemDestroyCount != 2) || (xmlSecPtrListGetSize(&list) != 1) ||
       (remaining == NULL) || (remaining->value != 1)) {
        testLog("Error: xmlSecPtrListRemove of the last item did not update list state as expected\n");
        goto done;
    }

    xmlSecPtrListFinalize(&list);
    testFinishedSuccess();
    return;

done:
    if(item1 != NULL) {
        test_list_item_destroy(item1);
    }
    if(item2 != NULL) {
        test_list_item_destroy(item2);
    }
    if(item3 != NULL) {
        test_list_item_destroy(item3);
    }
    if(xmlSecPtrListIsValid(&list)) {
        xmlSecPtrListFinalize(&list);
    }
    testFinishedFailure();
}

static void
test_ptr_list_remove_and_return(void) {
    xmlSecPtrList list;
    xmlSecListTestItem* item1 = NULL;
    xmlSecListTestItem* item2 = NULL;
    xmlSecListTestItem* item3 = NULL;
    xmlSecListTestItem* removed = NULL;
    xmlSecListTestItem* remaining = NULL;

    memset(&list, 0, sizeof(list));

    testStart("xmlSecPtrListRemoveAndReturn");
    test_list_item_reset_counters();

    if(xmlSecPtrListInitialize(&list, &g_xmlSecListTestKlass) < 0) {
        testLog("Error: xmlSecPtrListInitialize failed\n");
        goto done;
    }

    item1 = test_list_item_create(7);
    item2 = test_list_item_create(8);
    item3 = test_list_item_create(9);
    if((item1 == NULL) || (item2 == NULL) || (item3 == NULL)) {
        testLog("Error: failed to create test items\n");
        goto done;
    }
    if(xmlSecPtrListAdd(&list, item1) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for item1\n");
        goto done;
    }
    item1 = NULL;
    if(xmlSecPtrListAdd(&list, item2) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for item2\n");
        goto done;
    }
    item2 = NULL;
    if(xmlSecPtrListAdd(&list, item3) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for item3\n");
        goto done;
    }
    item3 = NULL;

    removed = (xmlSecListTestItem*)xmlSecPtrListRemoveAndReturn(&list, 1);
    if((removed == NULL) || (removed->value != 8)) {
        testLog("Error: xmlSecPtrListRemoveAndReturn returned unexpected item\n");
        goto done;
    }
    remaining = (xmlSecListTestItem*)xmlSecPtrListGetItem(&list, 1);
    if((g_listItemDestroyCount != 0) || (xmlSecPtrListGetSize(&list) != 2) ||
       (remaining == NULL) || (remaining->value != 9)) {
        testLog("Error: xmlSecPtrListRemoveAndReturn changed list state unexpectedly\n");
        goto done;
    }

    test_list_item_destroy(removed);
    removed = NULL;

    xmlSecPtrListFinalize(&list);
    testFinishedSuccess();
    return;

done:
    if(item1 != NULL) {
        test_list_item_destroy(item1);
    }
    if(item2 != NULL) {
        test_list_item_destroy(item2);
    }
    if(item3 != NULL) {
        test_list_item_destroy(item3);
    }
    if(removed != NULL) {
        test_list_item_destroy(removed);
    }
    if(xmlSecPtrListIsValid(&list)) {
        xmlSecPtrListFinalize(&list);
    }
    testFinishedFailure();
}

static void
test_ptr_list_pop_last(void) {
    xmlSecPtrList list;
    xmlSecListTestItem* item1 = NULL;
    xmlSecListTestItem* item2 = NULL;
    xmlSecListTestItem* popped = NULL;

    memset(&list, 0, sizeof(list));

    testStart("xmlSecPtrListPopLast");
    test_list_item_reset_counters();

    if(xmlSecPtrListInitialize(&list, &g_xmlSecListTestKlass) < 0) {
        testLog("Error: xmlSecPtrListInitialize failed\n");
        goto done;
    }
    if(xmlSecPtrListPopLast(&list) != NULL) {
        testLog("Error: xmlSecPtrListPopLast should return NULL for an empty list\n");
        goto done;
    }

    item1 = test_list_item_create(10);
    item2 = test_list_item_create(20);
    if((item1 == NULL) || (item2 == NULL)) {
        testLog("Error: failed to create test items\n");
        goto done;
    }
    if(xmlSecPtrListAdd(&list, item1) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for item1\n");
        goto done;
    }
    item1 = NULL;
    if(xmlSecPtrListAdd(&list, item2) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for item2\n");
        goto done;
    }
    item2 = NULL;

    popped = (xmlSecListTestItem*)xmlSecPtrListPopLast(&list);
    if((popped == NULL) || (popped->value != 20)) {
        testLog("Error: xmlSecPtrListPopLast returned unexpected item\n");
        goto done;
    }
    if((g_listItemDestroyCount != 0) || (xmlSecPtrListGetSize(&list) != 1)) {
        testLog("Error: xmlSecPtrListPopLast changed list state unexpectedly\n");
        goto done;
    }

    test_list_item_destroy(popped);
    popped = NULL;

    xmlSecPtrListFinalize(&list);
    testFinishedSuccess();
    return;

done:
    if(item1 != NULL) {
        test_list_item_destroy(item1);
    }
    if(item2 != NULL) {
        test_list_item_destroy(item2);
    }
    if(popped != NULL) {
        test_list_item_destroy(popped);
    }
    if(xmlSecPtrListIsValid(&list)) {
        xmlSecPtrListFinalize(&list);
    }
    testFinishedFailure();
}

static int
test_ptr_list_sort_compare(xmlSecPtr item1, xmlSecPtr item2) {
    const int* a = (const int*)item1;
    const int* b = (const int*)item2;

    if(*a < *b) {
        return(-1);
    }
    if(*a > *b) {
        return(1);
    }
    return(0);
}

/* returns 1 if all items of @p list are in non-decreasing order */
static int
test_ptr_list_sort_verify_sorted(xmlSecPtrListPtr list) {
    xmlSecSize pos;
    const int* item;
    const int* prev = NULL;

    for(pos = 0; pos < xmlSecPtrListGetSize(list); ++pos) {
        item = (const int*)xmlSecPtrListGetItem(list, pos);
        if(item == NULL) {
            return(0);
        }
        if((prev != NULL) && (*prev > *item)) {
            return(0);
        }
        prev = item;
    }
    return(1);
}

/*
 * Fills a fresh list with @p values (which must fit in the 0..49 range),
 * sorts it, and verifies that the result is sorted and is a permutation of
 * the input values. Returns 1 on success.
 */
static int
test_ptr_list_sort_fill_and_verify(int* values, int size) {
    xmlSecPtrList list;
    int counts[50] = {0};
    int ii;
    xmlSecSize pos;
    const int* item;

    memset(&list, 0, sizeof(list));
    if(xmlSecPtrListInitialize(&list, &g_xmlSecListShallowKlass) < 0) {
        return(0);
    }
    for(ii = 0; ii < size; ++ii) {
        if((values[ii] < 0) || (values[ii] > 49)) {
            xmlSecPtrListFinalize(&list);
            return(0);
        }
        ++counts[values[ii]];
        if(xmlSecPtrListAdd(&list, (xmlSecPtr)&values[ii]) < 0) {
            xmlSecPtrListFinalize(&list);
            return(0);
        }
    }

    if(xmlSecPtrListSort(&list, test_ptr_list_sort_compare) < 0) {
        xmlSecPtrListFinalize(&list);
        return(0);
    }
    if(!test_ptr_list_sort_verify_sorted(&list)) {
        xmlSecPtrListFinalize(&list);
        return(0);
    }

    /* the sorted list must contain exactly the input values */
    for(pos = 0; pos < xmlSecPtrListGetSize(&list); ++pos) {
        item = (const int*)xmlSecPtrListGetItem(&list, pos);
        if((item == NULL) || (counts[*item] == 0)) {
            xmlSecPtrListFinalize(&list);
            return(0);
        }
        --counts[*item];
    }
    for(ii = 0; ii < 50; ++ii) {
        if(counts[ii] != 0) {
            xmlSecPtrListFinalize(&list);
            return(0);
        }
    }

    xmlSecPtrListFinalize(&list);
    return(1);
}

static void
test_ptr_list_sort_null_compare(void) {
    xmlSecPtrList list;

    memset(&list, 0, sizeof(list));

    testStart("xmlSecPtrListSort(NULL compare)");

    if(xmlSecPtrListInitialize(&list, &g_xmlSecListShallowKlass) < 0) {
        testLog("Error: xmlSecPtrListInitialize failed\n");
        goto done;
    }

    /* a NULL comparison function must be rejected */
    if(xmlSecPtrListSort(&list, NULL) >= 0) {
        testLog("Error: xmlSecPtrListSort accepted a NULL comparison function\n");
        goto done;
    }

    xmlSecPtrListFinalize(&list);
    testFinishedSuccess();
    return;

done:
    if(xmlSecPtrListIsValid(&list)) {
        xmlSecPtrListFinalize(&list);
    }
    testFinishedFailure();
}

static void
test_ptr_list_sort_empty(void) {
    xmlSecPtrList list;

    memset(&list, 0, sizeof(list));

    testStart("xmlSecPtrListSort(empty list)");

    if(xmlSecPtrListInitialize(&list, &g_xmlSecListShallowKlass) < 0) {
        testLog("Error: xmlSecPtrListInitialize failed\n");
        goto done;
    }

    /* sorting an empty list is a no-op */
    if(xmlSecPtrListSort(&list, test_ptr_list_sort_compare) < 0) {
        testLog("Error: xmlSecPtrListSort failed for an empty list\n");
        goto done;
    }

    xmlSecPtrListFinalize(&list);
    testFinishedSuccess();
    return;

done:
    if(xmlSecPtrListIsValid(&list)) {
        xmlSecPtrListFinalize(&list);
    }
    testFinishedFailure();
}

static void
test_ptr_list_sort_single(void) {
    xmlSecPtrList list;
    int singleItem = 7;

    memset(&list, 0, sizeof(list));

    testStart("xmlSecPtrListSort(single item)");

    if(xmlSecPtrListInitialize(&list, &g_xmlSecListShallowKlass) < 0) {
        testLog("Error: xmlSecPtrListInitialize failed\n");
        goto done;
    }

    /* a single item list is a no-op */
    if(xmlSecPtrListAdd(&list, (xmlSecPtr)&singleItem) < 0) {
        testLog("Error: xmlSecPtrListAdd failed\n");
        goto done;
    }
    if(xmlSecPtrListSort(&list, test_ptr_list_sort_compare) < 0) {
        testLog("Error: xmlSecPtrListSort failed for a single-item list\n");
        goto done;
    }
    if(xmlSecPtrListGetItem(&list, 0) != (xmlSecPtr)&singleItem) {
        testLog("Error: xmlSecPtrListSort changed a single-item list\n");
        goto done;
    }
    if(xmlSecPtrListRemove(&list, 0) < 0) {
        testLog("Error: xmlSecPtrListRemove failed\n");
        goto done;
    }

    xmlSecPtrListFinalize(&list);
    testFinishedSuccess();
    return;

done:
    if(xmlSecPtrListIsValid(&list)) {
        xmlSecPtrListFinalize(&list);
    }
    testFinishedFailure();
}

static void
test_ptr_list_sort_shuffled(void) {
    int shuffled[50];
    int ii;

    testStart("xmlSecPtrListSort(shuffled)");

    for(ii = 0; ii < 50; ++ii) {
        shuffled[ii] = (int)((ii * 37) % 50);  /* a permutation of 0..49 */
    }
    if(!test_ptr_list_sort_fill_and_verify(shuffled, 50)) {
        testLog("Error: xmlSecPtrListSort failed for shuffled input\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_ptr_list_sort_reversed(void) {
    int reversed[50];
    int ii;

    testStart("xmlSecPtrListSort(reversed)");

    for(ii = 0; ii < 50; ++ii) {
        reversed[ii] = 49 - ii;
    }
    if(!test_ptr_list_sort_fill_and_verify(reversed, 50)) {
        testLog("Error: xmlSecPtrListSort failed for reversed input\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_ptr_list_sort_already_sorted(void) {
    int sorted[50];
    int ii;

    testStart("xmlSecPtrListSort(already sorted)");

    for(ii = 0; ii < 50; ++ii) {
        sorted[ii] = ii;
    }
    if(!test_ptr_list_sort_fill_and_verify(sorted, 50)) {
        testLog("Error: xmlSecPtrListSort failed for already sorted input\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_ptr_list_sort_all_equal(void) {
    int allEqual[50];
    int ii;

    testStart("xmlSecPtrListSort(all equal items)");

    for(ii = 0; ii < 50; ++ii) {
        allEqual[ii] = 42;
    }
    if(!test_ptr_list_sort_fill_and_verify(allEqual, 50)) {
        testLog("Error: xmlSecPtrListSort failed for all equal items\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_ptr_list_sort_duplicates(void) {
    int duplicates[50];
    int ii;

    testStart("xmlSecPtrListSort(duplicated values)");

    for(ii = 0; ii < 50; ++ii) {
        duplicates[ii] = (ii / 2) % 25;
    }
    if(!test_ptr_list_sort_fill_and_verify(duplicates, 50)) {
        testLog("Error: xmlSecPtrListSort failed for duplicated values\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_ptr_list_sort_exact_order(void) {
    xmlSecPtrList list;
    int shuffled[50];
    int ii;
    const int* item;

    memset(&list, 0, sizeof(list));

    testStart("xmlSecPtrListSort(exact order)");

    if(xmlSecPtrListInitialize(&list, &g_xmlSecListShallowKlass) < 0) {
        testLog("Error: xmlSecPtrListInitialize failed\n");
        goto done;
    }
    for(ii = 0; ii < 50; ++ii) {
        shuffled[ii] = (int)((ii * 37) % 50);  /* a permutation of 0..49 */
        if(xmlSecPtrListAdd(&list, (xmlSecPtr)&shuffled[ii]) < 0) {
            testLog("Error: xmlSecPtrListAdd failed\n");
            goto done;
        }
    }
    if(xmlSecPtrListSort(&list, test_ptr_list_sort_compare) < 0) {
        testLog("Error: xmlSecPtrListSort failed\n");
        goto done;
    }

    /* verify the exact order of the sorted shuffled permutation */
    for(ii = 0; ii < 50; ++ii) {
        item = (const int*)xmlSecPtrListGetItem(&list, (xmlSecSize)ii);
        if((item == NULL) || (*item != ii)) {
            testLog("Error: xmlSecPtrListSort produced unexpected item order\n");
            goto done;
        }
    }

    xmlSecPtrListFinalize(&list);
    testFinishedSuccess();
    return;

done:
    if(xmlSecPtrListIsValid(&list)) {
        xmlSecPtrListFinalize(&list);
    }
    testFinishedFailure();
}

static void
test_ptr_list_copy_duplicate(void) {
    xmlSecPtrList src;
    xmlSecPtrList dst;
    xmlSecPtrListPtr dup = NULL;
    xmlSecListTestItem* item1 = NULL;
    xmlSecListTestItem* item2 = NULL;
    xmlSecListTestItem* dstItem1;
    xmlSecListTestItem* dupItem1;

    memset(&src, 0, sizeof(src));
    memset(&dst, 0, sizeof(dst));

    testStart("xmlSecPtrListCopyAndReplace/xmlSecPtrListDuplicate");
    test_list_item_reset_counters();

    if((xmlSecPtrListInitialize(&src, &g_xmlSecListTestKlass) < 0) ||
       (xmlSecPtrListInitialize(&dst, &g_xmlSecListTestKlass) < 0)) {
        testLog("Error: xmlSecPtrListInitialize failed\n");
        goto done;
    }

    item1 = test_list_item_create(100);
    item2 = test_list_item_create(200);
    if((item1 == NULL) || (item2 == NULL)) {
        testLog("Error: failed to create test items\n");
        goto done;
    }
    if(xmlSecPtrListAdd(&src, item1) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for item1\n");
        goto done;
    }
    item1 = NULL;
    if(xmlSecPtrListAdd(&src, item2) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for item2\n");
        goto done;
    }
    item2 = NULL;

    if(xmlSecPtrListCopyAndReplace(&dst, &src) < 0) {
        testLog("Error: xmlSecPtrListCopyAndReplace failed\n");
        goto done;
    }
    if((g_listItemDuplicateCount != 2) || (xmlSecPtrListGetSize(&dst) != 2)) {
        testLog("Error: xmlSecPtrListCopyAndReplace did not duplicate all source items\n");
        goto done;
    }
    dstItem1 = (xmlSecListTestItem*)xmlSecPtrListGetItem(&dst, 0);
    if((dstItem1 == NULL) || (dstItem1 == xmlSecPtrListGetItem(&src, 0)) || (dstItem1->value != 100)) {
        testLog("Error: xmlSecPtrListCopyAndReplace produced unexpected destination items\n");
        goto done;
    }

    dup = xmlSecPtrListDuplicate(&src);
    if(dup == NULL) {
        testLog("Error: xmlSecPtrListDuplicate failed\n");
        goto done;
    }
    if((g_listItemDuplicateCount != 4) || (xmlSecPtrListGetSize(dup) != 2)) {
        testLog("Error: xmlSecPtrListDuplicate did not duplicate all source items\n");
        goto done;
    }
    dupItem1 = (xmlSecListTestItem*)xmlSecPtrListGetItem(dup, 0);
    if((dupItem1 == NULL) || (dupItem1 == xmlSecPtrListGetItem(&src, 0)) || (dupItem1->value != 100)) {
        testLog("Error: xmlSecPtrListDuplicate produced unexpected duplicate items\n");
        goto done;
    }

    xmlSecPtrListDestroy(dup);
    dup = NULL;
    xmlSecPtrListFinalize(&dst);
    xmlSecPtrListFinalize(&src);
    testFinishedSuccess();
    return;

done:
    if(item1 != NULL) {
        test_list_item_destroy(item1);
    }
    if(item2 != NULL) {
        test_list_item_destroy(item2);
    }
    if(dup != NULL) {
        xmlSecPtrListDestroy(dup);
    }
    if(xmlSecPtrListIsValid(&dst)) {
        xmlSecPtrListFinalize(&dst);
    }
    if(xmlSecPtrListIsValid(&src)) {
        xmlSecPtrListFinalize(&src);
    }
    testFinishedFailure();
}

static void
test_ptr_list_copy_replace(void) {
    xmlSecPtrList src;
    xmlSecPtrList dst;
    xmlSecListTestItem* dstItem = NULL;
    xmlSecListTestItem* srcItem1 = NULL;
    xmlSecListTestItem* srcItem2 = NULL;
    xmlSecListTestItem* copiedItem;

    memset(&src, 0, sizeof(src));
    memset(&dst, 0, sizeof(dst));

    testStart("xmlSecPtrListCopyAndReplace replaces the destination contents");
    test_list_item_reset_counters();

    if((xmlSecPtrListInitialize(&src, &g_xmlSecListTestKlass) < 0) ||
       (xmlSecPtrListInitialize(&dst, &g_xmlSecListTestKlass) < 0)) {
        testLog("Error: xmlSecPtrListInitialize failed\n");
        goto done;
    }

    dstItem = test_list_item_create(999);
    srcItem1 = test_list_item_create(100);
    srcItem2 = test_list_item_create(200);
    if((dstItem == NULL) || (srcItem1 == NULL) || (srcItem2 == NULL)) {
        testLog("Error: failed to create test items\n");
        goto done;
    }
    if(xmlSecPtrListAdd(&dst, dstItem) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for dstItem\n");
        goto done;
    }
    dstItem = NULL;
    if(xmlSecPtrListAdd(&src, srcItem1) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for srcItem1\n");
        goto done;
    }
    srcItem1 = NULL;
    if(xmlSecPtrListAdd(&src, srcItem2) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for srcItem2\n");
        goto done;
    }
    srcItem2 = NULL;

    if(xmlSecPtrListCopyAndReplace(&dst, &src) < 0) {
        testLog("Error: xmlSecPtrListCopyAndReplace failed\n");
        goto done;
    }

    /* the destination must hold only the duplicated source items:
     * its previous contents are replaced (and destroyed) */
    if(xmlSecPtrListGetSize(&dst) != 2) {
        testLog("Error: xmlSecPtrListCopyAndReplace should replace the destination contents\n");
        goto done;
    }
    if((g_listItemDuplicateCount != 2) || (g_listItemDestroyCount != 1)) {
        testLog("Error: unexpected duplicate/destroy counts after copy: duplicate=%d destroy=%d (expected duplicate=2 destroy=1)\n",
                g_listItemDuplicateCount, g_listItemDestroyCount);
        goto done;
    }
    copiedItem = (xmlSecListTestItem*)xmlSecPtrListGetItem(&dst, 0);
    if((copiedItem == NULL) || (copiedItem->value != 100)) {
        testLog("Error: the first destination item should be a copy of the first source item\n");
        goto done;
    }
    copiedItem = (xmlSecListTestItem*)xmlSecPtrListGetItem(&dst, 1);
    if((copiedItem == NULL) || (copiedItem->value != 200)) {
        testLog("Error: the second destination item should be a copy of the second source item\n");
        goto done;
    }

    xmlSecPtrListFinalize(&dst);
    xmlSecPtrListFinalize(&src);
    testFinishedSuccess();
    return;

done:
    if(dstItem != NULL) {
        test_list_item_destroy(dstItem);
    }
    if(srcItem1 != NULL) {
        test_list_item_destroy(srcItem1);
    }
    if(srcItem2 != NULL) {
        test_list_item_destroy(srcItem2);
    }
    if(xmlSecPtrListIsValid(&dst)) {
        xmlSecPtrListFinalize(&dst);
    }
    if(xmlSecPtrListIsValid(&src)) {
        xmlSecPtrListFinalize(&src);
    }
    testFinishedFailure();
}

static void
test_ptr_list_copy_self(void) {
    xmlSecPtrList list;
    xmlSecListTestItem* item1 = NULL;
    xmlSecListTestItem* item2 = NULL;

    memset(&list, 0, sizeof(list));

    testStart("xmlSecPtrListCopyAndReplace to itself is a no-op");
    test_list_item_reset_counters();

    if(xmlSecPtrListInitialize(&list, &g_xmlSecListTestKlass) < 0) {
        testLog("Error: xmlSecPtrListInitialize failed\n");
        goto done;
    }

    item1 = test_list_item_create(100);
    item2 = test_list_item_create(200);
    if((item1 == NULL) || (item2 == NULL)) {
        testLog("Error: failed to create test items\n");
        goto done;
    }
    if(xmlSecPtrListAdd(&list, item1) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for item1\n");
        goto done;
    }
    item1 = NULL;
    if(xmlSecPtrListAdd(&list, item2) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for item2\n");
        goto done;
    }
    item2 = NULL;

    if(xmlSecPtrListCopyAndReplace(&list, &list) != 0) {
        testLog("Error: copying a list to itself should succeed\n");
        goto done;
    }
    if((xmlSecPtrListGetSize(&list) != 2) || (g_listItemDuplicateCount != 0)) {
        testLog("Error: copying a list to itself should be a no-op\n");
        goto done;
    }

    xmlSecPtrListFinalize(&list);
    testFinishedSuccess();
    return;

done:
    if(item1 != NULL) {
        test_list_item_destroy(item1);
    }
    if(item2 != NULL) {
        test_list_item_destroy(item2);
    }
    if(xmlSecPtrListIsValid(&list)) {
        xmlSecPtrListFinalize(&list);
    }
    testFinishedFailure();
}

static void
test_ptr_list_append(void) {
    xmlSecPtrList src;
    xmlSecPtrList dst;
    xmlSecListTestItem* dstItem = NULL;
    xmlSecListTestItem* srcItem1 = NULL;
    xmlSecListTestItem* srcItem2 = NULL;
    xmlSecListTestItem* appendedItem;

    memset(&src, 0, sizeof(src));
    memset(&dst, 0, sizeof(dst));

    testStart("xmlSecPtrListCopy appends the source items");
    test_list_item_reset_counters();

    if((xmlSecPtrListInitialize(&src, &g_xmlSecListTestKlass) < 0) ||
       (xmlSecPtrListInitialize(&dst, &g_xmlSecListTestKlass) < 0)) {
        testLog("Error: xmlSecPtrListInitialize failed\n");
        goto done;
    }

    dstItem = test_list_item_create(1);
    srcItem1 = test_list_item_create(100);
    srcItem2 = test_list_item_create(200);
    if((dstItem == NULL) || (srcItem1 == NULL) || (srcItem2 == NULL)) {
        testLog("Error: failed to create test items\n");
        goto done;
    }
    if(xmlSecPtrListAdd(&dst, dstItem) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for dstItem\n");
        goto done;
    }
    dstItem = NULL;
    if(xmlSecPtrListAdd(&src, srcItem1) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for srcItem1\n");
        goto done;
    }
    srcItem1 = NULL;
    if(xmlSecPtrListAdd(&src, srcItem2) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for srcItem2\n");
        goto done;
    }
    srcItem2 = NULL;

    if(xmlSecPtrListCopy(&dst, &src) < 0) {
        testLog("Error: xmlSecPtrListCopy failed\n");
        goto done;
    }

    /* the destination must keep its own item first and then hold the
     * duplicated source items */
    if(xmlSecPtrListGetSize(&dst) != 3) {
        testLog("Error: xmlSecPtrListCopy should keep the destination items and append the source items\n");
        goto done;
    }
    appendedItem = (xmlSecListTestItem*)xmlSecPtrListGetItem(&dst, 0);
    if((appendedItem == NULL) || (appendedItem->value != 1)) {
        testLog("Error: xmlSecPtrListCopy should keep the destination item in place\n");
        goto done;
    }
    appendedItem = (xmlSecListTestItem*)xmlSecPtrListGetItem(&dst, 1);
    if((appendedItem == NULL) || (appendedItem->value != 100)) {
        testLog("Error: the first appended item should be a copy of the first source item\n");
        goto done;
    }
    appendedItem = (xmlSecListTestItem*)xmlSecPtrListGetItem(&dst, 2);
    if((appendedItem == NULL) || (appendedItem->value != 200)) {
        testLog("Error: the second appended item should be a copy of the second source item\n");
        goto done;
    }
    if((g_listItemDuplicateCount != 2) || (g_listItemDestroyCount != 0)) {
        testLog("Error: unexpected duplicate/destroy counts after append: duplicate=%d destroy=%d (expected duplicate=2 destroy=0)\n",
                g_listItemDuplicateCount, g_listItemDestroyCount);
        goto done;
    }

    xmlSecPtrListFinalize(&dst);
    xmlSecPtrListFinalize(&src);
    testFinishedSuccess();
    return;

done:
    if(dstItem != NULL) {
        test_list_item_destroy(dstItem);
    }
    if(srcItem1 != NULL) {
        test_list_item_destroy(srcItem1);
    }
    if(srcItem2 != NULL) {
        test_list_item_destroy(srcItem2);
    }
    if(xmlSecPtrListIsValid(&dst)) {
        xmlSecPtrListFinalize(&dst);
    }
    if(xmlSecPtrListIsValid(&src)) {
        xmlSecPtrListFinalize(&src);
    }
    testFinishedFailure();
}

static void
test_ptr_list_append_self(void) {
    xmlSecPtrList list;
    xmlSecListTestItem* item1 = NULL;
    xmlSecListTestItem* item2 = NULL;

    memset(&list, 0, sizeof(list));

    testStart("xmlSecPtrListCopy to itself is a no-op");
    test_list_item_reset_counters();

    if(xmlSecPtrListInitialize(&list, &g_xmlSecListTestKlass) < 0) {
        testLog("Error: xmlSecPtrListInitialize failed\n");
        goto done;
    }

    item1 = test_list_item_create(100);
    item2 = test_list_item_create(200);
    if((item1 == NULL) || (item2 == NULL)) {
        testLog("Error: failed to create test items\n");
        goto done;
    }
    if(xmlSecPtrListAdd(&list, item1) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for item1\n");
        goto done;
    }
    item1 = NULL;
    if(xmlSecPtrListAdd(&list, item2) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for item2\n");
        goto done;
    }
    item2 = NULL;

    if(xmlSecPtrListCopy(&list, &list) != 0) {
        testLog("Error: appending a list to itself should succeed\n");
        goto done;
    }
    if((xmlSecPtrListGetSize(&list) != 2) || (g_listItemDuplicateCount != 0)) {
        testLog("Error: appending a list to itself should be a no-op\n");
        goto done;
    }

    xmlSecPtrListFinalize(&list);
    testFinishedSuccess();
    return;

done:
    if(item1 != NULL) {
        test_list_item_destroy(item1);
    }
    if(item2 != NULL) {
        test_list_item_destroy(item2);
    }
    if(xmlSecPtrListIsValid(&list)) {
        xmlSecPtrListFinalize(&list);
    }
    testFinishedFailure();
}

static void
test_ptr_list_append_duplicate_failure(void) {
    xmlSecPtrList src;
    xmlSecPtrList dst;
    xmlSecListTestItem* dstItem = NULL;
    xmlSecListTestItem* srcItem = NULL;
    xmlSecListTestItem* srcFailItem = NULL;

    memset(&src, 0, sizeof(src));
    memset(&dst, 0, sizeof(dst));

    testStart("xmlSecPtrListCopy rolls back on duplicateItem failure");
    test_list_item_reset_counters();

    if((xmlSecPtrListInitialize(&src, &g_xmlSecListTestFailKlass) < 0) ||
       (xmlSecPtrListInitialize(&dst, &g_xmlSecListTestFailKlass) < 0)) {
        testLog("Error: xmlSecPtrListInitialize failed\n");
        goto done;
    }

    dstItem = test_list_item_create(10);
    srcItem = test_list_item_create(100);
    srcFailItem = test_list_item_create(XMLSEC_LIST_TEST_FAIL_VALUE);
    if((dstItem == NULL) || (srcItem == NULL) || (srcFailItem == NULL)) {
        testLog("Error: failed to create test items\n");
        goto done;
    }
    if(xmlSecPtrListAdd(&dst, dstItem) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for dstItem\n");
        goto done;
    }
    dstItem = NULL;
    if(xmlSecPtrListAdd(&src, srcItem) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for srcItem\n");
        goto done;
    }
    srcItem = NULL;
    if(xmlSecPtrListAdd(&src, srcFailItem) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for srcFailItem\n");
        goto done;
    }
    srcFailItem = NULL;

    /* the second source item fails to duplicate: the append must fail and
     * the destination must be left unchanged */
    if(xmlSecPtrListCopy(&dst, &src) >= 0) {
        testLog("Error: xmlSecPtrListCopy should fail when duplicateItem fails\n");
        goto done;
    }
    if(xmlSecPtrListGetSize(&dst) != 1) {
        testLog("Error: xmlSecPtrListCopy should restore the destination size on failure\n");
        goto done;
    }
    if((g_listItemDuplicateCount != 1) || (g_listItemDestroyCount != 1)) {
        testLog("Error: unexpected duplicate/destroy counts after a failed append: duplicate=%d destroy=%d (expected duplicate=1 destroy=1)\n",
                g_listItemDuplicateCount, g_listItemDestroyCount);
        goto done;
    }

    xmlSecPtrListFinalize(&dst);
    xmlSecPtrListFinalize(&src);
    testFinishedSuccess();
    return;

done:
    if(dstItem != NULL) {
        test_list_item_destroy(dstItem);
    }
    if(srcItem != NULL) {
        test_list_item_destroy(srcItem);
    }
    if(srcFailItem != NULL) {
        test_list_item_destroy(srcFailItem);
    }
    if(xmlSecPtrListIsValid(&dst)) {
        xmlSecPtrListFinalize(&dst);
    }
    if(xmlSecPtrListIsValid(&src)) {
        xmlSecPtrListFinalize(&src);
    }
    testFinishedFailure();
}

static void
test_ptr_list_copy_duplicate_failure(void) {
    xmlSecPtrList src;
    xmlSecPtrList dst;
    xmlSecListTestItem* dstItem = NULL;
    xmlSecListTestItem* srcItem = NULL;
    xmlSecListTestItem* srcFailItem = NULL;

    memset(&src, 0, sizeof(src));
    memset(&dst, 0, sizeof(dst));

    testStart("xmlSecPtrListCopyAndReplace leaves the destination empty on failure");
    test_list_item_reset_counters();

    if((xmlSecPtrListInitialize(&src, &g_xmlSecListTestFailKlass) < 0) ||
       (xmlSecPtrListInitialize(&dst, &g_xmlSecListTestFailKlass) < 0)) {
        testLog("Error: xmlSecPtrListInitialize failed\n");
        goto done;
    }

    dstItem = test_list_item_create(10);
    srcItem = test_list_item_create(100);
    srcFailItem = test_list_item_create(XMLSEC_LIST_TEST_FAIL_VALUE);
    if((dstItem == NULL) || (srcItem == NULL) || (srcFailItem == NULL)) {
        testLog("Error: failed to create test items\n");
        goto done;
    }
    if(xmlSecPtrListAdd(&dst, dstItem) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for dstItem\n");
        goto done;
    }
    dstItem = NULL;
    if(xmlSecPtrListAdd(&src, srcItem) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for srcItem\n");
        goto done;
    }
    srcItem = NULL;
    if(xmlSecPtrListAdd(&src, srcFailItem) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for srcFailItem\n");
        goto done;
    }
    srcFailItem = NULL;

    /* the copy must fail and the destination must be left empty: it is
     * reset before the copy starts and the partially copied items are
     * released */
    if(xmlSecPtrListCopyAndReplace(&dst, &src) >= 0) {
        testLog("Error: xmlSecPtrListCopyAndReplace should fail when duplicateItem fails\n");
        goto done;
    }
    if(xmlSecPtrListGetSize(&dst) != 0) {
        testLog("Error: xmlSecPtrListCopyAndReplace should leave the destination empty on failure\n");
        goto done;
    }
    if((g_listItemDuplicateCount != 1) || (g_listItemDestroyCount != 2)) {
        testLog("Error: unexpected duplicate/destroy counts after a failed copy: duplicate=%d destroy=%d (expected duplicate=1 destroy=2)\n",
                g_listItemDuplicateCount, g_listItemDestroyCount);
        goto done;
    }

    xmlSecPtrListFinalize(&dst);
    xmlSecPtrListFinalize(&src);
    testFinishedSuccess();
    return;

done:
    if(dstItem != NULL) {
        test_list_item_destroy(dstItem);
    }
    if(srcItem != NULL) {
        test_list_item_destroy(srcItem);
    }
    if(srcFailItem != NULL) {
        test_list_item_destroy(srcFailItem);
    }
    if(xmlSecPtrListIsValid(&dst)) {
        xmlSecPtrListFinalize(&dst);
    }
    if(xmlSecPtrListIsValid(&src)) {
        xmlSecPtrListFinalize(&src);
    }
    testFinishedFailure();
}

static void
test_ptr_list_copy_append_reject_klass(void) {
    xmlSecPtrList src;
    xmlSecPtrList dst;
    xmlSecListTestItem* dstItem = NULL;
    xmlSecListTestItem* srcItem = NULL;

    memset(&src, 0, sizeof(src));
    memset(&dst, 0, sizeof(dst));

    testStart("xmlSecPtrListCopyAndReplace/xmlSecPtrListCopy reject klasses that cannot duplicate items");
    test_list_item_reset_counters();

    if((xmlSecPtrListInitialize(&src, &g_xmlSecListTestNoDupKlass) < 0) ||
       (xmlSecPtrListInitialize(&dst, &g_xmlSecListTestNoDupKlass) < 0)) {
        testLog("Error: xmlSecPtrListInitialize failed\n");
        goto done;
    }

    dstItem = test_list_item_create(10);
    srcItem = test_list_item_create(20);
    if((dstItem == NULL) || (srcItem == NULL)) {
        testLog("Error: failed to create test items\n");
        goto done;
    }
    if(xmlSecPtrListAdd(&dst, dstItem) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for dstItem\n");
        goto done;
    }
    dstItem = NULL;
    if(xmlSecPtrListAdd(&src, srcItem) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for srcItem\n");
        goto done;
    }
    srcItem = NULL;

    /* both functions must reject the klass before touching the destination */
    if(xmlSecPtrListCopyAndReplace(&dst, &src) >= 0) {
        testLog("Error: xmlSecPtrListCopyAndReplace should reject a klass with destroyItem but no duplicateItem\n");
        goto done;
    }
    if(xmlSecPtrListCopy(&dst, &src) >= 0) {
        testLog("Error: xmlSecPtrListCopy should reject a klass with destroyItem but no duplicateItem\n");
        goto done;
    }
    if((xmlSecPtrListGetSize(&dst) != 1) || (g_listItemDuplicateCount != 0) || (g_listItemDestroyCount != 0)) {
        testLog("Error: the destination should be untouched when the klass is rejected\n");
        goto done;
    }

    xmlSecPtrListFinalize(&dst);
    xmlSecPtrListFinalize(&src);
    testFinishedSuccess();
    return;

done:
    if(dstItem != NULL) {
        test_list_item_destroy(dstItem);
    }
    if(srcItem != NULL) {
        test_list_item_destroy(srcItem);
    }
    if(xmlSecPtrListIsValid(&dst)) {
        xmlSecPtrListFinalize(&dst);
    }
    if(xmlSecPtrListIsValid(&src)) {
        xmlSecPtrListFinalize(&src);
    }
    testFinishedFailure();
}

static void
test_ptr_list_get_item_out_of_range(void) {
    xmlSecPtrList list;
    xmlSecListTestItem* item = NULL;
    xmlSecListTestItem* firstItem;

    memset(&list, 0, sizeof(list));

    testStart("xmlSecPtrListGetItem out-of-range returns NULL");
    test_list_item_reset_counters();

    if(xmlSecPtrListInitialize(&list, &g_xmlSecListTestKlass) < 0) {
        testLog("Error: xmlSecPtrListInitialize failed\n");
        goto done;
    }

    item = test_list_item_create(42);
    if(item == NULL) {
        testLog("Error: failed to create test item\n");
        goto done;
    }
    if(xmlSecPtrListAdd(&list, item) < 0) {
        testLog("Error: xmlSecPtrListAdd failed\n");
        goto done;
    }
    item = NULL;

    /* in-bounds access must still work */
    firstItem = (xmlSecListTestItem*)xmlSecPtrListGetItem(&list, 0);
    if((firstItem == NULL) || (firstItem->value != 42)) {
        testLog("Error: xmlSecPtrListGetItem(0) returned unexpected item\n");
        goto done;
    }

    /* out-of-range access (pos == use and pos > use) must return NULL */
    if(xmlSecPtrListGetItem(&list, 1) != NULL) {
        testLog("Error: xmlSecPtrListGetItem(pos==use) should return NULL\n");
        goto done;
    }
    if(xmlSecPtrListGetItem(&list, 5) != NULL) {
        testLog("Error: xmlSecPtrListGetItem(pos>use) should return NULL\n");
        goto done;
    }

    xmlSecPtrListFinalize(&list);
    testFinishedSuccess();
    return;

done:
    if(item != NULL) {
        test_list_item_destroy(item);
    }
    if(xmlSecPtrListIsValid(&list)) {
        xmlSecPtrListFinalize(&list);
    }
    testFinishedFailure();
}

static void
test_ptr_list_debug_dump(void) {
    xmlSecPtrList list;
    xmlSecListTestItem* item1 = NULL;
    xmlSecListTestItem* item2 = NULL;

    memset(&list, 0, sizeof(list));

    testStart("xmlSecPtrListDebugDump/xmlSecPtrListDebugXmlDump");
    test_list_item_reset_counters();

    if(xmlSecPtrListInitialize(&list, &g_xmlSecListDebugKlass) < 0) {
        testLog("Error: xmlSecPtrListInitialize failed\n");
        goto done;
    }

    item1 = test_list_item_create(1);
    item2 = test_list_item_create(2);
    if((item1 == NULL) || (item2 == NULL)) {
        testLog("Error: failed to create test items\n");
        goto done;
    }
    if(xmlSecPtrListAdd(&list, item1) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for item1\n");
        goto done;
    }
    item1 = NULL;
    if(xmlSecPtrListAdd(&list, item2) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for item2\n");
        goto done;
    }
    item2 = NULL;

    /* DebugDump must invoke the per-item debug dump method once per item */
    xmlSecPtrListDebugDump(&list, stdout);
    if(g_listItemDebugDumpCount != 2) {
        testLog("Error: xmlSecPtrListDebugDump invoked the item dump %d times instead of 2\n",
            g_listItemDebugDumpCount);
        goto done;
    }

    /* DebugXmlDump must invoke the per-item XML dump method once per item */
    xmlSecPtrListDebugXmlDump(&list, stdout);
    if(g_listItemDebugXmlDumpCount != 2) {
        testLog("Error: xmlSecPtrListDebugXmlDump invoked the item XML dump %d times instead of 2\n",
            g_listItemDebugXmlDumpCount);
        goto done;
    }

    xmlSecPtrListFinalize(&list);
    testFinishedSuccess();
    return;

done:
    if(item1 != NULL) {
        test_list_item_destroy(item1);
    }
    if(item2 != NULL) {
        test_list_item_destroy(item2);
    }
    if(xmlSecPtrListIsValid(&list)) {
        xmlSecPtrListFinalize(&list);
    }
    testFinishedFailure();
}

static void
test_string_list_klass(void) {
    xmlSecPtrListPtr list = NULL;
    xmlSecPtrListPtr duplicate = NULL;
    xmlChar* item1 = NULL;
    xmlChar* item2 = NULL;
    xmlChar* duplicateItem1;

    testStart("xmlSecStringListGetKlass");
    test_list_reset_default_alloc_mode();

    if(xmlStrcmp(xmlSecPtrListKlassGetName(xmlSecStringListGetKlass()), BAD_CAST "strings-list") != 0) {
        testLog("Error: xmlSecStringListGetKlass returned unexpected klass name\n");
        goto done;
    }

    list = xmlSecPtrListCreate(xmlSecStringListGetKlass());
    if(list == NULL) {
        testLog("Error: xmlSecPtrListCreate failed for string list\n");
        goto done;
    }

    item1 = xmlStrdup(BAD_CAST "alpha");
    item2 = xmlStrdup(BAD_CAST "beta");
    if((item1 == NULL) || (item2 == NULL)) {
        testLog("Error: failed to allocate string list items\n");
        goto done;
    }
    if(xmlSecPtrListAdd(list, item1) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for string list item1\n");
        goto done;
    }
    item1 = NULL;
    if(xmlSecPtrListAdd(list, item2) < 0) {
        testLog("Error: xmlSecPtrListAdd failed for string list item2\n");
        goto done;
    }
    item2 = NULL;

    duplicate = xmlSecPtrListDuplicate(list);
    if(duplicate == NULL) {
        testLog("Error: xmlSecPtrListDuplicate failed for string list\n");
        goto done;
    }
    if(xmlSecPtrListGetSize(duplicate) != 2) {
        testLog("Error: duplicated string list has unexpected size\n");
        goto done;
    }

    duplicateItem1 = (xmlChar*)xmlSecPtrListGetItem(duplicate, 0);
    if((duplicateItem1 == NULL) ||
       (duplicateItem1 == xmlSecPtrListGetItem(list, 0)) ||
       (xmlStrcmp(duplicateItem1, BAD_CAST "alpha") != 0)) {
        testLog("Error: duplicated string list item is invalid\n");
        goto done;
    }

    xmlSecPtrListDestroy(duplicate);
    duplicate = NULL;
    xmlSecPtrListDestroy(list);
    list = NULL;
    testFinishedSuccess();
    return;

done:
    if(item1 != NULL) {
        xmlFree(item1);
    }
    if(item2 != NULL) {
        xmlFree(item2);
    }
    if(duplicate != NULL) {
        xmlSecPtrListDestroy(duplicate);
    }
    if(list != NULL) {
        xmlSecPtrListDestroy(list);
    }
    testFinishedFailure();
}

static void
test_ptr_list_invalid_alloc_mode(void) {
    xmlSecPtrListPtr list = NULL;
    xmlSecListTestItem* item = NULL;
    int ret;

    testStart("xmlSecPtrListAdd rejects an invalid allocation mode");
    test_list_item_reset_counters();
    test_list_reset_default_alloc_mode();

    list = xmlSecPtrListCreate(&g_xmlSecListShallowKlass);
    if(list == NULL) {
        testLog("Error: xmlSecPtrListCreate failed\n");
        goto done;
    }

    /* force the reallocation path and corrupt the allocation mode so that
     * xmlSecPtrListEnsureSize must reject the growth instead of accepting the
     * zero size returned for an invalid allocation mode (which would allow an
     * out-of-bounds write) */
    list->dataCapacity = 0;
    list->allocMode = (xmlSecAllocMode)99;

    item = test_list_item_create(42);
    if(item == NULL) {
        testLog("Error: failed to create test item\n");
        goto done;
    }

    ret = xmlSecPtrListAdd(list, item);
    if(ret >= 0) {
        testLog("Error: xmlSecPtrListAdd succeeded with an invalid allocation mode\n");
        goto done;
    }
    if(xmlSecPtrListGetSize(list) != 0) {
        testLog("Error: list size changed after a failed add\n");
        goto done;
    }

    /* free item since list doesn't take ownership */
    test_list_item_destroy(item);
    item = NULL;
    xmlSecPtrListDestroy(list);
    list = NULL;
    test_list_reset_default_alloc_mode();
    testFinishedSuccess();
    return;

done:
    /* free item since list doesn't take ownership */
    if(item != NULL) {
        test_list_item_destroy(item);
    }
    if(list != NULL) {
        xmlSecPtrListDestroy(list);
    }
    test_list_reset_default_alloc_mode();
    testFinishedFailure();
}

int test_list(void) {
    testGroupStart("list");

    test_ptr_list_default_alloc_mode();
    test_ptr_list_default_alloc_mode_one_and_half();
    test_ptr_list_initialize_finalize();
    test_ptr_list_empty();
    test_ptr_list_insert();
    test_ptr_list_set();
    test_ptr_list_remove();
    test_ptr_list_remove_and_return();
    test_ptr_list_pop_last();
    test_ptr_list_sort_null_compare();
    test_ptr_list_sort_empty();
    test_ptr_list_sort_single();
    test_ptr_list_sort_shuffled();
    test_ptr_list_sort_reversed();
    test_ptr_list_sort_already_sorted();
    test_ptr_list_sort_all_equal();
    test_ptr_list_sort_duplicates();
    test_ptr_list_sort_exact_order();
    test_ptr_list_copy_duplicate();
    test_ptr_list_copy_replace();
    test_ptr_list_copy_self();
    test_ptr_list_append();
    test_ptr_list_append_self();
    test_ptr_list_append_duplicate_failure();
    test_ptr_list_copy_duplicate_failure();
    test_ptr_list_copy_append_reject_klass();
    test_ptr_list_invalid_alloc_mode();
    test_ptr_list_get_item_out_of_range();
    test_ptr_list_debug_dump();
    test_string_list_klass();

    return(testGroupFinished());
}