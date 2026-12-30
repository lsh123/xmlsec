/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library pointer hash set unit tests.
 */
#include <string.h>

#include <libxml/tree.h>

/* must be included before any other xmlsec header */
#include "unit_tests.h"
#include <xmlsec/private/hashset.h>

static void test_ptr_hash_set_create_destroy_defaults(void);
static void test_ptr_hash_set_initial_size_power_of_two(void);
static void test_ptr_hash_set_create_destroy(void);
static void test_ptr_hash_set_add_contains(void);
static void test_ptr_hash_set_empty_contains(void);
static void test_ptr_hash_set_add_duplicates(void);
static void test_ptr_hash_set_add_duplicate_at_load_threshold(void);
static void test_ptr_hash_set_null_arguments(void);
static void test_ptr_hash_set_destroy_then_recreate(void);
static void test_ptr_hash_set_growth(void);
static void test_ptr_hash_set_alloc_mode_one_and_half(void);
static void test_ptr_hash_set_alloc_mode_double(void);
static void test_ptr_hash_set_alloc_mode_exact(void);
static void test_ptr_hash_set_invalid_alloc_mode(void);
static void test_ptr_hash_set_destroy_then_create_again(void);
static void test_ptr_hash_set_is_empty(void);
static void test_ptr_hash_set_duplicate(void);
static void test_ptr_hash_set_append(void);
static void test_ptr_hash_set_custom_callbacks(void);
static void test_ptr_hash_set_callbacks_saved(void);

/* hash/equal callbacks keying a set by the int value pointed to, so two
 * distinct pointers holding the same value are the same member */
static xmlSecSize
test_ptr_hash_set_value_hash(xmlSecPtr ptr) {
    return((xmlSecSize)*(int*)ptr);
}
static int
test_ptr_hash_set_value_equal(xmlSecPtr ptr1, xmlSecPtr ptr2) {
    return((*(int*)ptr1 == *(int*)ptr2) ? 1 : 0);
}
/* a hash that maps every pointer to the same bucket, to exercise probing */
static xmlSecSize
test_ptr_hash_set_constant_hash(xmlSecPtr ptr) {
    (void)ptr;
    return(0);
}

static void
test_ptr_hash_set_create_destroy_defaults(void) {
    xmlSecPtrHashSetPtr set = NULL;
    int value = 42;

    testStart("xmlSecPtrHashSetCreate/xmlSecPtrHashSetDestroy (empty set)");

    /* destroying a NULL (never created) set is a no-op */
    xmlSecPtrHashSetDestroy(set);
    if((xmlSecPtrHashSetGetSize(set) != 0) || (xmlSecPtrHashSetIsEmpty(set) != 1)) {
        testLog("Error: a NULL hash set should report size 0 and be empty\n");
        testFinishedFailure();
        return;
    }

    set = xmlSecPtrHashSetCreate();
    if(set == NULL) {
        testLog("Error: xmlSecPtrHashSetCreate failed\n");
        testFinishedFailure();
        return;
    }
    if((set->data != NULL) || (set->size != 0) || (xmlSecPtrHashSetGetSize(set) != 0)) {
        testLog("Error: a newly created hash set is not empty\n");
        goto done;
    }
    /* the default creation installs the default pointer hash /
     * identity check and the default flags */
    if((set->hashFunc == NULL) || (set->equalFunc == NULL) ||
       (set->flags != XMLSEC_PTR_HASH_SET_FLAGS_DEFAULT)) {
        testLog("Error: default creation did not install the defaults\n");
        goto done;
    }
    if(xmlSecPtrHashSetGetSize(set) != 0) {
        testLog("Error: a newly created hash set has a non-zero size\n");
        goto done;
    }
    if(xmlSecPtrHashSetContains(set, (xmlSecPtr)&value) != 0) {
        testLog("Error: xmlSecPtrHashSetContains reported a member in an empty set\n");
        goto done;
    }

    /* destroying frees the struct itself, so the caller must set the
     * pointer to NULL; the struct fields are no longer accessible */
    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    if((xmlSecPtrHashSetGetSize(set) != 0) || (xmlSecPtrHashSetIsEmpty(set) != 1)) {
        testLog("Error: a destroyed hash set should report size 0 and be empty\n");
        testFinishedFailure();
        return;
    }

    /* destroying again (NULL) must be a no-op */
    xmlSecPtrHashSetDestroy(set);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedFailure();
}

static void
test_ptr_hash_set_initial_size_power_of_two(void) {
    testStart("XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA is a power of two");

    if((XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA == 0) ||
       ((XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA & (XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA - 1)) != 0)) {
        testLog("Error: XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA (" XMLSEC_SIZE_FMT
            ") must be a non-zero power of two\n",
            (xmlSecSize)XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA);
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

static void
test_ptr_hash_set_create_destroy(void) {
    xmlSecPtrHashSetPtr set = NULL;
    int value = 42;

    testStart("xmlSecPtrHashSetCreate/xmlSecPtrHashSetDestroy");

    set = xmlSecPtrHashSetCreate();
    if(set == NULL) {
        testLog("Error: xmlSecPtrHashSetCreate failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashSetGetSize(set) != 0) {
        testLog("Error: a newly created hash set is not empty\n");
        goto done;
    }
    if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&value) != 1) {
        testLog("Error: xmlSecPtrHashSetAdd failed on a created hash set\n");
        goto done;
    }
    if((xmlSecPtrHashSetGetSize(set) != 1) ||
       (xmlSecPtrHashSetContains(set, (xmlSecPtr)&value) != 1)) {
        testLog("Error: a created hash set did not record the added pointer\n");
        goto done;
    }

    xmlSecPtrHashSetDestroy(set);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetDestroy(set);
    testFinishedFailure();
}

static void
test_ptr_hash_set_add_contains(void) {
    xmlSecPtrHashSetPtr set = NULL;
    int values[3] = { 1, 2, 3 };
    int absent = 4;
    int sameValue = 1; /* same value as values[0], but a distinct pointer */
    int ii;

    testStart("xmlSecPtrHashSetAdd/xmlSecPtrHashSetContains/xmlSecPtrHashSetGetSize");

    set = xmlSecPtrHashSetCreate();
    if(set == NULL) {
        testLog("Error: xmlSecPtrHashSetCreate failed\n");
        testFinishedFailure();
        return;
    }

    for(ii = 0; ii < 3; ++ii) {
        if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashSetAdd did not report a new pointer\n");
            goto done;
        }
    }
    if(xmlSecPtrHashSetGetSize(set) != 3) {
        testLog("Error: unexpected hash set size, got=" XMLSEC_SIZE_FMT " expected=3\n",
            xmlSecPtrHashSetGetSize(set));
        goto done;
    }
    for(ii = 0; ii < 3; ++ii) {
        if(xmlSecPtrHashSetContains(set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashSetContains missed an added pointer\n");
            goto done;
        }
    }
    if(xmlSecPtrHashSetContains(set, (xmlSecPtr)&absent) != 0) {
        testLog("Error: xmlSecPtrHashSetContains reported a pointer that was never added\n");
        goto done;
    }
    /* membership is by pointer identity, not by the value pointed to */
    if(xmlSecPtrHashSetContains(set, (xmlSecPtr)&sameValue) != 0) {
        testLog("Error: a distinct pointer with an equal value should not match\n");
        goto done;
    }

    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedFailure();
}

static void
test_ptr_hash_set_empty_contains(void) {
    xmlSecPtrHashSetPtr set = NULL;
    int value = 42;

    testStart("xmlSecPtrHashSetContains on an empty set");

    set = xmlSecPtrHashSetCreate();
    if(set == NULL) {
        testLog("Error: xmlSecPtrHashSetCreate failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashSetContains(set, (xmlSecPtr)&value) != 0) {
        testLog("Error: xmlSecPtrHashSetContains on an empty set should return 0\n");
        goto done;
    }

    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedFailure();
}

static void
test_ptr_hash_set_add_duplicates(void) {
    xmlSecPtrHashSetPtr set = NULL;
    int values[16];
    int ii;
    for(ii = 0; ii < 16; ++ii) {
        values[ii] = ii;
    }

    testStart("xmlSecPtrHashSetAdd duplicate pointers");

    set = xmlSecPtrHashSetCreate();
    if(set == NULL) {
        testLog("Error: xmlSecPtrHashSetCreate failed\n");
        testFinishedFailure();
        return;
    }

    for(ii = 0; ii < 16; ++ii) {
        if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashSetAdd did not report a new pointer\n");
            goto done;
        }
    }
    /* re-adding every pointer must report "already present" and keep the size */
    for(ii = 0; ii < 16; ++ii) {
        if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[ii]) != 0) {
            testLog("Error: xmlSecPtrHashSetAdd did not report a duplicate pointer\n");
            goto done;
        }
    }
    if(xmlSecPtrHashSetGetSize(set) != 16) {
        testLog("Error: duplicate adds changed the hash set size, got=" XMLSEC_SIZE_FMT
            " expected=16\n", xmlSecPtrHashSetGetSize(set));
        goto done;
    }

    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedFailure();
}

static void
test_ptr_hash_set_add_duplicate_at_load_threshold(void) {
    xmlSecPtrHashSetPtr set = NULL;
    int values[XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2 + 1];
    int ii;
    for(ii = 0; ii < XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2 + 1; ++ii) {
        values[ii] = ii;
    }

    testStart("xmlSecPtrHashSetAdd duplicate at the load threshold does not grow");

    set = xmlSecPtrHashSetCreate();
    if(set == NULL) {
        testLog("Error: xmlSecPtrHashSetCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2 pointers fill the initial
     * XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA-slot table to exactly the 50% load
     * threshold */
    for(ii = 0; ii < XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2; ++ii) {
        if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashSetAdd did not report a new pointer\n");
            goto done;
        }
    }
    if((set->size != XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA) ||
       (xmlSecPtrHashSetGetSize(set) != (XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2))) {
        testLog("Error: unexpected table after filling it to the load threshold, "
            "size=" XMLSEC_SIZE_FMT " count=" XMLSEC_SIZE_FMT "\n", set->size, xmlSecPtrHashSetGetSize(set));
        goto done;
    }

    /* re-adding existing pointers at the threshold must report duplicates
     * without growing the table */
    for(ii = 0; ii < XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2; ++ii) {
        if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[ii]) != 0) {
            testLog("Error: xmlSecPtrHashSetAdd did not report a duplicate pointer\n");
            goto done;
        }
    }
    if((set->size != XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA) ||
       (xmlSecPtrHashSetGetSize(set) != (XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2))) {
        testLog("Error: duplicate adds at the load threshold grew the table, "
            "size=" XMLSEC_SIZE_FMT " count=" XMLSEC_SIZE_FMT "\n", set->size, xmlSecPtrHashSetGetSize(set));
        goto done;
    }

    /* adding a new pointer at the threshold must grow the table */
    if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2]) != 1) {
        testLog("Error: xmlSecPtrHashSetAdd did not report a new pointer at the threshold\n");
        goto done;
    }
    /* the fixed size delta dominates the 1.5x growth while size / 2 <= delta,
     * so the table grows from XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA to
     * 2 * XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA slots */
    if((set->size != (2 * XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA)) ||
       (xmlSecPtrHashSetGetSize(set) != (XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2 + 1))) {
        testLog("Error: adding a new pointer at the load threshold did not grow the table to the expected size, "
            "size=" XMLSEC_SIZE_FMT " count=" XMLSEC_SIZE_FMT "\n", set->size, xmlSecPtrHashSetGetSize(set));
        goto done;
    }
    for(ii = 0; ii < XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2 + 1; ++ii) {
        if(xmlSecPtrHashSetContains(set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashSetContains missed a pointer after threshold growth\n");
            goto done;
        }
    }

    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedFailure();
}

static void
test_ptr_hash_set_null_arguments(void) {
    xmlSecPtrHashSetPtr set = NULL;
    int value = 42;

    testStart("xmlSecPtrHashSet NULL arguments");

    set = xmlSecPtrHashSetCreate();
    if(set == NULL) {
        testLog("Error: xmlSecPtrHashSetCreate failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashSetAdd(NULL, (xmlSecPtr)&value) != -1) {
        testLog("Error: xmlSecPtrHashSetAdd(NULL, ptr) should return -1\n");
        goto done;
    }
    if(xmlSecPtrHashSetAdd(set, NULL) != -1) {
        testLog("Error: xmlSecPtrHashSetAdd(set, NULL) should return -1\n");
        goto done;
    }
    if(xmlSecPtrHashSetContains(NULL, (xmlSecPtr)&value) != 0) {
        testLog("Error: xmlSecPtrHashSetContains(NULL, ptr) should return 0\n");
        goto done;
    }
    if(xmlSecPtrHashSetContains(set, NULL) != 0) {
        testLog("Error: xmlSecPtrHashSetContains(set, NULL) should return 0\n");
        goto done;
    }
    if(xmlSecPtrHashSetGetSize(NULL) != 0) {
        testLog("Error: xmlSecPtrHashSetGetSize(NULL) should return 0\n");
        goto done;
    }
    /* rejected NULL adds must not have allocated or stored anything */
    if((set->data != NULL) || (set->size != 0) || (xmlSecPtrHashSetGetSize(set) != 0)) {
        testLog("Error: NULL arguments changed the hash set\n");
        goto done;
    }
    /* void entry points must tolerate NULL without crashing */
    xmlSecPtrHashSetDestroy(NULL);
    xmlSecPtrHashSetDestroy(NULL);

    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedFailure();
}

static void
test_ptr_hash_set_destroy_then_recreate(void) {
    xmlSecPtrHashSetPtr set = NULL;
    int value = 42;

    testStart("xmlSecPtrHashSetAdd after destroying and recreating a set");

    /* Create installs the default pointer hash / identity check */
    set = xmlSecPtrHashSetCreate();
    if(set == NULL) {
        testLog("Error: xmlSecPtrHashSetCreate failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&value) != 1) {
        testLog("Error: xmlSecPtrHashSetAdd failed on a created hash set\n");
        goto done;
    }
    if(xmlSecPtrHashSetContains(set, (xmlSecPtr)&value) != 1) {
        testLog("Error: xmlSecPtrHashSetContains missed a pointer added to a created set\n");
        goto done;
    }

    /* Destroy frees the struct itself, so the caller sets the pointer
     * to NULL; Add and Contains must not be called on a destroyed set
     * until a new set is created (GetSize and IsEmpty tolerate NULL) */
    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    if((xmlSecPtrHashSetGetSize(set) != 0) || (xmlSecPtrHashSetIsEmpty(set) != 1)) {
        testLog("Error: a destroyed hash set should report size 0 and be empty\n");
        testFinishedFailure();
        return;
    }

    /* a destroyed set must be created again before it can be used again */
    set = xmlSecPtrHashSetCreate();
    if(set == NULL) {
        testLog("Error: recreating a destroyed hash set failed\n");
        goto done;
    }
    if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&value) != 1) {
        testLog("Error: xmlSecPtrHashSetAdd failed on a recreated hash set\n");
        goto done;
    }
    if(xmlSecPtrHashSetContains(set, (xmlSecPtr)&value) != 1) {
        testLog("Error: xmlSecPtrHashSetContains missed a pointer added after recreating\n");
        goto done;
    }

    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedFailure();
}

static void
test_ptr_hash_set_growth(void) {
    xmlSecPtrHashSetPtr set = NULL;
    int values[1024];
    int ii;
    for(ii = 0; ii < 1024; ++ii) {
        values[ii] = ii;
    }

    testStart("xmlSecPtrHashSetAdd growth (1024 pointers)");

    set = xmlSecPtrHashSetCreate();
    if(set == NULL) {
        testLog("Error: xmlSecPtrHashSetCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* inserting more pointers than the initial table can hold at the 50%
     * load factor forces several growths and rehashes */
    for(ii = 0; ii < 1024; ++ii) {
        if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashSetAdd failed while growing the hash set\n");
            goto done;
        }
    }
    if(xmlSecPtrHashSetGetSize(set) != 1024) {
        testLog("Error: unexpected hash set size after growth, got=" XMLSEC_SIZE_FMT
            " expected=1024\n", xmlSecPtrHashSetGetSize(set));
        goto done;
    }
    /* the table capacity must keep the load factor at or below 50%,
     * i.e. at least twice the entry count */
    if((set->size == 0) || (set->size < (xmlSecPtrHashSetGetSize(set) * 2))) {
        testLog("Error: unexpected hash table capacity after growth, size=" XMLSEC_SIZE_FMT
            " count=" XMLSEC_SIZE_FMT "\n", set->size, xmlSecPtrHashSetGetSize(set));
        goto done;
    }
    /* every pointer must still be found after the rehashes; record the
     * capacity so duplicate adds below can be checked for spurious growth */
    {
        xmlSecSize sizeBeforeDuplicates = set->size;

        for(ii = 0; ii < 1024; ++ii) {
            if(xmlSecPtrHashSetContains(set, (xmlSecPtr)&values[ii]) != 1) {
                testLog("Error: xmlSecPtrHashSetContains missed a pointer after growth\n");
                goto done;
            }
            if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[ii]) != 0) {
                testLog("Error: a pointer added before growth was not reported as duplicate\n");
                goto done;
            }
        }
        if(set->size != sizeBeforeDuplicates) {
            testLog("Error: duplicate adds after growth changed the table capacity, "
                "size=" XMLSEC_SIZE_FMT " expected=" XMLSEC_SIZE_FMT "\n",
                set->size, sizeBeforeDuplicates);
            goto done;
        }
    }

    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedFailure();
}

static void
test_ptr_hash_set_destroy_then_create_again(void) {
    xmlSecPtrHashSetPtr set = NULL;
    int value = 42;

    testStart("xmlSecPtrHashSetDestroy frees the set and a new set can be created");

    set = xmlSecPtrHashSetCreate();
    if(set == NULL) {
        testLog("Error: xmlSecPtrHashSetCreate failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&value) != 1) {
        testLog("Error: xmlSecPtrHashSetAdd failed\n");
        goto done;
    }
    /* Destroy frees the struct itself; the caller sets the pointer to
     * NULL, after which GetSize reports 0 for the NULL set */
    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    if(xmlSecPtrHashSetGetSize(set) != 0) {
        testLog("Error: a destroyed hash set should report size 0\n");
        testFinishedFailure();
        return;
    }

    /* a new set can be created and used after destroying the previous one */
    set = xmlSecPtrHashSetCreate();
    if(set == NULL) {
        testLog("Error: creating a hash set after destroying one failed\n");
        testFinishedFailure();
        return;
    }
    if((xmlSecPtrHashSetAdd(set, (xmlSecPtr)&value) != 1) ||
       (xmlSecPtrHashSetContains(set, (xmlSecPtr)&value) != 1)) {
        testLog("Error: a newly created hash set did not record the added pointer\n");
        goto done;
    }

    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedFailure();
}

static void
test_ptr_hash_set_is_empty(void) {
    xmlSecPtrHashSetPtr set = NULL;
    int value = 42;

    testStart("xmlSecPtrHashSetIsEmpty");

    if(xmlSecPtrHashSetIsEmpty(NULL) != 1) {
        testLog("Error: a NULL hash set should be considered empty\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashSetIsEmpty(set) != 1) {
        testLog("Error: a NULL (uncreated) hash set should be empty\n");
        testFinishedFailure();
        return;
    }
    set = xmlSecPtrHashSetCreate();
    if(set == NULL) {
        testLog("Error: xmlSecPtrHashSetCreate failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashSetIsEmpty(set) != 1) {
        testLog("Error: a newly created hash set should be empty\n");
        xmlSecPtrHashSetDestroy(set);
        set = NULL;
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&value) < 0) {
        testLog("Error: xmlSecPtrHashSetAdd failed\n");
        xmlSecPtrHashSetDestroy(set);
        set = NULL;
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashSetIsEmpty(set) != 0) {
        testLog("Error: a hash set holding a pointer should not be empty\n");
        xmlSecPtrHashSetDestroy(set);
        set = NULL;
        testFinishedFailure();
        return;
    }
    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    if(xmlSecPtrHashSetIsEmpty(set) != 1) {
        testLog("Error: a destroyed hash set should be empty\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_ptr_hash_set_duplicate(void) {
    xmlSecPtrHashSetPtr set = NULL;
    xmlSecPtrHashSetPtr copy = NULL;
    int values[3] = { 1, 2, 3 };
    int absent = 4;

    testStart("xmlSecPtrHashSetDuplicate");

    if(xmlSecPtrHashSetDuplicate(NULL) != NULL) {
        testLog("Error: duplicating a NULL hash set should return NULL\n");
        testFinishedFailure();
        return;
    }

    set = xmlSecPtrHashSetCreate();
    if(set == NULL) {
        testLog("Error: xmlSecPtrHashSetCreate failed\n");
        testFinishedFailure();
        return;
    }
    copy = xmlSecPtrHashSetDuplicate(set);
    if(copy == NULL) {
        testLog("Error: duplicating an empty hash set should return a new empty hash set\n");
        xmlSecPtrHashSetDestroy(set);
        testFinishedFailure();
        return;
    }
    if((xmlSecPtrHashSetIsEmpty(copy) != 1) || (xmlSecPtrHashSetGetSize(copy) != 0)) {
        testLog("Error: the duplicate of an empty hash set should be empty\n");
        xmlSecPtrHashSetDestroy(copy);
        xmlSecPtrHashSetDestroy(set);
        testFinishedFailure();
        return;
    }
    xmlSecPtrHashSetDestroy(copy);
    copy = NULL;

    if((xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[0]) != 1) ||
       (xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[1]) != 1) ||
       (xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[2]) != 1)) {
        testLog("Error: failed to add pointers to the hash set\n");
        xmlSecPtrHashSetDestroy(set);
        testFinishedFailure();
        return;
    }
    copy = xmlSecPtrHashSetDuplicate(set);
    if(copy == NULL) {
        testLog("Error: xmlSecPtrHashSetDuplicate failed\n");
        xmlSecPtrHashSetDestroy(set);
        testFinishedFailure();
        return;
    }
    if((xmlSecPtrHashSetGetSize(copy) != 3) ||
       (xmlSecPtrHashSetContains(copy, (xmlSecPtr)&values[0]) != 1) ||
       (xmlSecPtrHashSetContains(copy, (xmlSecPtr)&values[1]) != 1) ||
       (xmlSecPtrHashSetContains(copy, (xmlSecPtr)&values[2]) != 1) ||
       (xmlSecPtrHashSetContains(copy, (xmlSecPtr)&absent) != 0)) {
        testLog("Error: the duplicate should hold exactly the source pointers\n");
        xmlSecPtrHashSetDestroy(copy);
        xmlSecPtrHashSetDestroy(set);
        testFinishedFailure();
        return;
    }

    /* the duplicate is independent: destroying the source keeps the copy */
    xmlSecPtrHashSetDestroy(set);
    if((xmlSecPtrHashSetGetSize(copy) != 3) ||
       (xmlSecPtrHashSetContains(copy, (xmlSecPtr)&values[1]) != 1)) {
        testLog("Error: the duplicate should survive destroying the source\n");
        xmlSecPtrHashSetDestroy(copy);
        testFinishedFailure();
        return;
    }
    xmlSecPtrHashSetDestroy(copy);
    testFinishedSuccess();
}

static void
test_ptr_hash_set_append(void) {
    xmlSecPtrHashSetPtr dst = NULL;
    xmlSecPtrHashSetPtr src = NULL;
    xmlSecPtrHashSetPtr customDst = NULL;
    xmlSecPtrHashSetPtr customSrc = NULL;
    int values[5] = { 0, 1, 2, 3, 4 };
    int otherZero = 0;
    int ii;
    int ok = 0;

    testStart("xmlSecPtrHashSetAppend");

    dst = xmlSecPtrHashSetCreate();
    src = xmlSecPtrHashSetCreate();
    if((dst == NULL) || (src == NULL)) {
        testLog("Error: xmlSecPtrHashSetCreate failed\n");
        goto done;
    }
    if((xmlSecPtrHashSetAppend(NULL, src) >= 0) ||
       (xmlSecPtrHashSetAppend(dst, NULL) >= 0) ||
       (xmlSecPtrHashSetAppend(NULL, NULL) >= 0)) {
        testLog("Error: appending with NULL sets should fail\n");
        goto done;
    }
    /* appending an empty source set is a no-op */
    if((xmlSecPtrHashSetAppend(dst, src) < 0) || (xmlSecPtrHashSetGetSize(dst) != 0)) {
        testLog("Error: appending an empty source set failed\n");
        goto done;
    }

    /* dst = {values[0], values[1]}, src = {values[1], values[2], values[3]} */
    for(ii = 0; ii < 2; ++ii) {
        if(xmlSecPtrHashSetAdd(dst, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: failed to populate the destination set\n");
            goto done;
        }
    }
    for(ii = 1; ii < 4; ++ii) {
        if(xmlSecPtrHashSetAdd(src, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: failed to populate the source set\n");
            goto done;
        }
    }
    if(xmlSecPtrHashSetSetAllocMode(dst, xmlSecAllocModeDouble) < 0) {
        testLog("Error: failed to set the destination allocation mode\n");
        goto done;
    }
    if(xmlSecPtrHashSetAppend(dst, src) < 0) {
        testLog("Error: xmlSecPtrHashSetAppend failed\n");
        goto done;
    }
    if((xmlSecPtrHashSetGetSize(dst) != 4) || (xmlSecPtrHashSetGetSize(src) != 3)) {
        testLog("Error: unexpected set sizes after append: dst=" XMLSEC_SIZE_FMT " src=" XMLSEC_SIZE_FMT "\n",
            xmlSecPtrHashSetGetSize(dst), xmlSecPtrHashSetGetSize(src));
        goto done;
    }
    for(ii = 0; ii < 4; ++ii) {
        if(xmlSecPtrHashSetContains(dst, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: appended pointer %d is missing from the destination set\n", ii);
            goto done;
        }
    }
    if(xmlSecPtrHashSetContains(dst, (xmlSecPtr)&values[4]) != 0) {
        testLog("Error: append added a pointer that is not in the source set\n");
        goto done;
    }
    if((xmlSecPtrHashSetGetAllocMode(dst) != xmlSecAllocModeDouble) ||
       (xmlSecPtrHashSetGetSize(src) != 3)) {
        testLog("Error: append did not preserve the destination allocation mode or modified the source\n");
        goto done;
    }
    for(ii = 1; ii < 4; ++ii) {
        if(xmlSecPtrHashSetContains(src, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: append modified the source set\n");
            goto done;
        }
    }
    if(xmlSecPtrHashSetContains(src, (xmlSecPtr)&values[0]) != 0) {
        testLog("Error: append added a destination pointer to the source set\n");
        goto done;
    }
    /* appending a set to itself is a no-op */
    if((xmlSecPtrHashSetAppend(dst, dst) < 0) || (xmlSecPtrHashSetGetSize(dst) != 4)) {
        testLog("Error: appending a set to itself should be a no-op\n");
        goto done;
    }

    /* membership uses the destination callbacks: equal values from distinct
     * pointers are skipped when the destination compares by value */
    customDst = xmlSecPtrHashSetCreateEx(test_ptr_hash_set_value_hash,
        test_ptr_hash_set_value_equal, XMLSEC_PTR_HASH_SET_FLAGS_DEFAULT);
    customSrc = xmlSecPtrHashSetCreate();
    if((customDst == NULL) || (customSrc == NULL)) {
        testLog("Error: failed to create sets for the custom callbacks append test\n");
        goto done;
    }
    if((xmlSecPtrHashSetAdd(customDst, (xmlSecPtr)&values[0]) != 1) ||
       (xmlSecPtrHashSetAdd(customSrc, (xmlSecPtr)&otherZero) != 1)) {
        testLog("Error: failed to populate sets for the custom callbacks append test\n");
        goto done;
    }
    if((xmlSecPtrHashSetAppend(customDst, customSrc) < 0) ||
       (xmlSecPtrHashSetGetSize(customDst) != 1)) {
        testLog("Error: append did not use the destination equality callback\n");
        goto done;
    }

    ok = 1;
done:
    xmlSecPtrHashSetDestroy(customDst);
    xmlSecPtrHashSetDestroy(customSrc);
    xmlSecPtrHashSetDestroy(dst);
    xmlSecPtrHashSetDestroy(src);
    if(ok != 0) {
        testFinishedSuccess();
    } else {
        testFinishedFailure();
    }
}

static void
test_ptr_hash_set_custom_callbacks(void) {
    xmlSecPtrHashSetPtr set = NULL;
    int values[16];
    int ii;
    for(ii = 0; ii < 16; ++ii) {
        values[ii] = ii;
    }

    testStart("xmlSecPtrHashSet custom hash/equal callbacks (by value, constant hash)");

    set = xmlSecPtrHashSetCreateEx(test_ptr_hash_set_constant_hash,
                                  test_ptr_hash_set_value_equal, XMLSEC_PTR_HASH_SET_FLAGS_DEFAULT);
    if(set == NULL) {
        testLog("Error: xmlSecPtrHashSetCreateEx with custom callbacks failed\n");
        testFinishedFailure();
        return;
    }
    if((set->hashFunc != test_ptr_hash_set_constant_hash) ||
       (set->equalFunc != test_ptr_hash_set_value_equal)) {
        testLog("Error: xmlSecPtrHashSetCreateEx did not save the custom callbacks\n");
        goto done;
    }
    /* all entries share one bucket: probing must still find them, and
     * equality is by value, not by pointer identity */
    for(ii = 0; ii < 16; ++ii) {
        if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: custom-callback Add did not report a new member\n");
            goto done;
        }
    }
    if(xmlSecPtrHashSetGetSize(set) != 16) {
        testLog("Error: unexpected custom-callback hash set size, got=" XMLSEC_SIZE_FMT
            " expected=16\n", xmlSecPtrHashSetGetSize(set));
        goto done;
    }
    for(ii = 0; ii < 16; ++ii) {
        if(xmlSecPtrHashSetContains(set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: custom-callback Contains missed an added value\n");
            goto done;
        }
    }
    /* a distinct pointer holding an already added value is a duplicate */
    {
        int duplicate = 7;
        int absent = 100;
        if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&duplicate) != 0) {
            testLog("Error: custom-callback Add did not report a duplicate value\n");
            goto done;
        }
        if((xmlSecPtrHashSetGetSize(set) != 16) ||
           (xmlSecPtrHashSetContains(set, (xmlSecPtr)&duplicate) != 1) ||
           (xmlSecPtrHashSetContains(set, (xmlSecPtr)&absent) != 0)) {
            testLog("Error: custom-callback set did not match by value\n");
            goto done;
        }
    }

    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedFailure();
}

static void
test_ptr_hash_set_callbacks_saved(void) {
    xmlSecPtrHashSetPtr set = NULL;
    xmlSecPtrHashSetPtr created = NULL;
    xmlSecPtrHashSetPtr copy = NULL;
    int value = 42;

    testStart("xmlSecPtrHashSet Create/CreateEx/Duplicate save hash/equal callbacks");

    /* NULL callbacks select the defaults and are stored as the
     * default pointer hash / identity check, not as NULL */
    set = xmlSecPtrHashSetCreate();
    if(set == NULL) {
        testLog("Error: xmlSecPtrHashSetCreate failed\n");
        testFinishedFailure();
        return;
    }
    if((set->hashFunc == NULL) || (set->equalFunc == NULL)) {
        testLog("Error: NULL callbacks were not replaced by the defaults\n");
        goto done;
    }
    if((xmlSecPtrHashSetAdd(set, (xmlSecPtr)&value) != 1) ||
       (xmlSecPtrHashSetContains(set, (xmlSecPtr)&value) != 1)) {
        testLog("Error: a NULL-callback (default) set did not record the added pointer\n");
        goto done;
    }

    created = xmlSecPtrHashSetCreateEx(test_ptr_hash_set_value_hash,
                                     test_ptr_hash_set_value_equal, XMLSEC_PTR_HASH_SET_FLAGS_DEFAULT);
    if(created == NULL) {
        testLog("Error: xmlSecPtrHashSetCreateEx with custom callbacks failed\n");
        goto done;
    }
    if((created->hashFunc != test_ptr_hash_set_value_hash) ||
       (created->equalFunc != test_ptr_hash_set_value_equal)) {
        testLog("Error: xmlSecPtrHashSetCreateEx did not save the custom callbacks\n");
        goto done;
    }
    if(xmlSecPtrHashSetAdd(created, (xmlSecPtr)&value) != 1) {
        testLog("Error: failed to add a pointer to the created custom-callback set\n");
        goto done;
    }
    copy = xmlSecPtrHashSetDuplicate(created);
    if(copy == NULL) {
        testLog("Error: xmlSecPtrHashSetDuplicate of a custom-callback set failed\n");
        goto done;
    }
    if((copy->hashFunc != test_ptr_hash_set_value_hash) ||
       (copy->equalFunc != test_ptr_hash_set_value_equal) ||
       (xmlSecPtrHashSetContains(copy, (xmlSecPtr)&value) != 1)) {
        testLog("Error: the duplicate did not preserve callbacks or members\n");
        goto done;
    }
    xmlSecPtrHashSetDestroy(copy);
    xmlSecPtrHashSetDestroy(created);
    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedSuccess();
    return;

done:
    if(copy != NULL) {
        xmlSecPtrHashSetDestroy(copy);
    }
    if(created != NULL) {
        xmlSecPtrHashSetDestroy(created);
    }
    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedFailure();
}


static void
test_hashset_reset_default_alloc_mode(void) {
    /* restore the library-wide default so subsequent tests are unaffected */
    xmlSecAllocModeSetDefault(xmlSecAllocModeOneAndHalf);
}

static void
test_ptr_hash_set_alloc_mode_one_and_half(void) {
    xmlSecPtrHashSetPtr set = NULL;
    int values[XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA + 1];
    int ii;
    for(ii = 0; ii < XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA + 1; ++ii) {
        values[ii] = ii;
    }

    testStart("xmlSecPtrHashSet xmlSecAllocModeOneAndHalf grows the table");
    test_hashset_reset_default_alloc_mode();

    set = xmlSecPtrHashSetCreateEx(NULL, NULL, XMLSEC_PTR_HASH_SET_FLAGS_DEFAULT);
    if(set == NULL) {
        testLog("Error: xmlSecPtrHashSetCreateEx failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashSetGetAllocMode(set) != xmlSecAllocModeOneAndHalf) {
        testLog("Error: xmlSecPtrHashSetCreateEx did not capture the project-wide default xmlSecAllocModeOneAndHalf alloc mode\n");
        goto done;
    }

    /* fill the initial table to the 50% load threshold */
    for(ii = 0; ii < XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2; ++ii) {
        if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashSetAdd failed\n");
            goto done;
        }
    }
    if(set->size != XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA) {
        testLog("Error: unexpected table size before growth, size=" XMLSEC_SIZE_FMT "\n", set->size);
        goto done;
    }
    /* the fixed size delta dominates the 1.5x growth while size / 2 <= delta,
     * so the next pointer grows the table from
     * XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA to 2 * XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA */
    if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2]) != 1) {
        testLog("Error: xmlSecPtrHashSetAdd failed at the load threshold\n");
        goto done;
    }
    if(set->size != (2 * XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA)) {
        testLog("Error: expected the growth to size=" XMLSEC_SIZE_FMT ", got size=" XMLSEC_SIZE_FMT "\n",
            2 * (xmlSecSize)XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA, set->size);
        goto done;
    }
    for(ii = 0; ii < XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2 + 1; ++ii) {
        if(xmlSecPtrHashSetContains(set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashSetContains missed a pointer after growth\n");
            goto done;
        }
    }
    /* 2 * XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA slots hold up to
     * XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA pointers at the 50% load threshold */
    for(ii = XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2 + 1; ii < XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA; ++ii) {
        if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashSetAdd failed below the load threshold\n");
            goto done;
        }
    }
    if((set->size != (2 * XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA)) ||
       (xmlSecPtrHashSetGetSize(set) != XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA)) {
        testLog("Error: unexpected table after filling it to the load threshold, "
            "size=" XMLSEC_SIZE_FMT " count=" XMLSEC_SIZE_FMT "\n", set->size, xmlSecPtrHashSetGetSize(set));
        goto done;
    }
    /* a duplicate at the threshold must not grow the table */
    if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[0]) != 0) {
        testLog("Error: a duplicate pointer at the load threshold should return 0\n");
        goto done;
    }
    if(set->size != (2 * XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA)) {
        testLog("Error: a duplicate pointer grew the table\n");
        goto done;
    }
    /* once size / 2 reaches the delta the growth is a clean 1.5x:
     * 2 * XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA -> 3 * XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA */
    if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA]) != 1) {
        testLog("Error: xmlSecPtrHashSetAdd failed at the second load threshold\n");
        goto done;
    }
    if((set->size != (3 * XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA)) ||
       (xmlSecPtrHashSetGetSize(set) != (XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA + 1))) {
        testLog("Error: expected the second growth to size=" XMLSEC_SIZE_FMT ", got size=" XMLSEC_SIZE_FMT
            " count=" XMLSEC_SIZE_FMT "\n",
            3 * (xmlSecSize)XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA, set->size, xmlSecPtrHashSetGetSize(set));
        goto done;
    }
    for(ii = 0; ii < XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA + 1; ++ii) {
        if(xmlSecPtrHashSetContains(set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashSetContains missed a pointer after second growth\n");
            goto done;
        }
    }

    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    test_hashset_reset_default_alloc_mode();
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    test_hashset_reset_default_alloc_mode();
    testFinishedFailure();
}

static void
test_ptr_hash_set_alloc_mode_double(void) {
    xmlSecPtrHashSetPtr set = NULL;
    xmlSecPtrHashSetPtr newSet;
    int values[XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2 + 1];
    int ii;
    for(ii = 0; ii < XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2 + 1; ++ii) {
        values[ii] = ii;
    }

    testStart("xmlSecPtrHashSet xmlSecAllocModeDouble grows the table by 2x");

    set = xmlSecPtrHashSetCreate();
    if(set == NULL) {
        testLog("Error: xmlSecPtrHashSetCreate failed\n");
        testFinishedFailure();
        return;
    }
    (void)xmlSecPtrHashSetSetAllocMode(set, xmlSecAllocModeDouble);

    /* XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2 pointers fill the initial
     * XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA-slot table to the 50% load threshold */
    for(ii = 0; ii < XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2; ++ii) {
        if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashSetAdd failed\n");
            goto done;
        }
    }
    /* the next pointer grows the table by 2x, not 1.5x:
     * XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA -> 2 * XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA */
    if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2]) != 1) {
        testLog("Error: xmlSecPtrHashSetAdd failed at the load threshold\n");
        goto done;
    }
    if(set->size != (XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA * 2)) {
        testLog("Error: expected a 2x growth to size=" XMLSEC_SIZE_FMT ", got size=" XMLSEC_SIZE_FMT "\n",
            (xmlSecSize)XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA * 2, set->size);
        goto done;
    }
    for(ii = 0; ii < XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2 + 1; ++ii) {
        if(xmlSecPtrHashSetContains(set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashSetContains missed a pointer after 2x growth\n");
            goto done;
        }
    }
    /* the duplicate must preserve the allocation mode */
    newSet = xmlSecPtrHashSetDuplicate(set);
    if(newSet == NULL) {
        testLog("Error: xmlSecPtrHashSetDuplicate failed\n");
        goto done;
    }
    if((xmlSecPtrHashSetGetAllocMode(newSet) != xmlSecAllocModeDouble) ||
       (xmlSecPtrHashSetGetSize(newSet) != (XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2 + 1)) ||
       (xmlSecPtrHashSetContains(newSet, (xmlSecPtr)&values[0]) != 1)) {
        testLog("Error: xmlSecPtrHashSetDuplicate did not preserve the allocation mode or the pointers\n");
        xmlSecPtrHashSetDestroy(newSet);
        goto done;
    }
    xmlSecPtrHashSetDestroy(newSet);

    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedFailure();
}

static void
test_ptr_hash_set_alloc_mode_exact(void) {
    xmlSecPtrHashSetPtr set = NULL;
    int values[XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2 + 1];
    int ii;
    for(ii = 0; ii < XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2 + 1; ++ii) {
        values[ii] = ii;
    }

    testStart("xmlSecPtrHashSet xmlSecAllocModeExact grows the table by a fixed delta");

    set = xmlSecPtrHashSetCreate();
    if(set == NULL) {
        testLog("Error: xmlSecPtrHashSetCreate failed\n");
        testFinishedFailure();
        return;
    }
    (void)xmlSecPtrHashSetSetAllocMode(set, xmlSecAllocModeExact);

    /* XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2 pointers fill the initial
     * XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA-slot table to the 50% load threshold */
    for(ii = 0; ii < XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2; ++ii) {
        if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashSetAdd failed\n");
            goto done;
        }
    }
    /* the next pointer grows the table by the fixed min delta:
     * XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA -> 2 * XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA */
    if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2]) != 1) {
        testLog("Error: xmlSecPtrHashSetAdd failed at the load threshold\n");
        goto done;
    }
    if(set->size != (2 * XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA)) {
        testLog("Error: expected a fixed-delta growth to size=" XMLSEC_SIZE_FMT
            ", got size=" XMLSEC_SIZE_FMT "\n",
            2 * (xmlSecSize)XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA, set->size);
        goto done;
    }
    for(ii = 0; ii < XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2 + 1; ++ii) {
        if(xmlSecPtrHashSetContains(set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashSetContains missed a pointer after the fixed-delta growth\n");
            goto done;
        }
    }

    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedFailure();
}

static void
test_ptr_hash_set_invalid_alloc_mode(void) {
    xmlSecPtrHashSetPtr set = NULL;
    int values[XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2 + 1];
    int ii;

    testStart("xmlSecPtrHashSetAdd rejects an invalid allocation mode");

    set = xmlSecPtrHashSetCreate();
    if(set == NULL) {
        testLog("Error: xmlSecPtrHashSetCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* fill the table to the 50% load threshold with the valid default
     * allocation mode (the initial growth happens on the first add) */
    for(ii = 0; ii < XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2; ++ii) {
        if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashSetAdd failed\n");
            goto done;
        }
    }
    /* corrupt the allocation mode so that xmlSecPtrHashSetGrow must reject
     * it instead of silently picking a growth factor */
    (void)xmlSecPtrHashSetSetAllocMode(set, (xmlSecAllocMode)99);

    /* the next pointer at the load threshold grows the table and must reject
     * the invalid allocation mode */
    if(xmlSecPtrHashSetAdd(set, (xmlSecPtr)&values[XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2]) >= 0) {
        testLog("Error: xmlSecPtrHashSetAdd succeeded with an invalid allocation mode\n");
        goto done;
    }
    if((xmlSecPtrHashSetGetSize(set) != (XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA / 2)) ||
       (set->size != XMLSEC_PTR_HASH_SET_GROW_MIN_SIZE_DELTA)) {
        testLog("Error: the hash set was modified after the failed add\n");
        goto done;
    }

    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetDestroy(set);
    set = NULL;
    testFinishedFailure();
}

int
test_hashset(void) {
    testGroupStart("hash set");

    test_ptr_hash_set_create_destroy_defaults();
    test_ptr_hash_set_initial_size_power_of_two();
    test_ptr_hash_set_create_destroy();
    test_ptr_hash_set_add_contains();
    test_ptr_hash_set_empty_contains();
    test_ptr_hash_set_add_duplicates();
    test_ptr_hash_set_add_duplicate_at_load_threshold();
    test_ptr_hash_set_null_arguments();
    test_ptr_hash_set_destroy_then_recreate();
    test_ptr_hash_set_growth();
    test_ptr_hash_set_alloc_mode_one_and_half();
    test_ptr_hash_set_alloc_mode_double();
    test_ptr_hash_set_alloc_mode_exact();
    test_ptr_hash_set_invalid_alloc_mode();
    test_ptr_hash_set_destroy_then_create_again();
    test_ptr_hash_set_is_empty();
    test_ptr_hash_set_duplicate();
    test_ptr_hash_set_append();
    test_ptr_hash_set_custom_callbacks();
    test_ptr_hash_set_callbacks_saved();

    return(testGroupFinished());
}
