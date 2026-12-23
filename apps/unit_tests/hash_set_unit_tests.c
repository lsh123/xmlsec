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
#include "xmlsec_unit_tests.h"
#include "../../src/hash_set.h"

static void test_ptr_hash_set_initialize_finalize(void);
static void test_ptr_hash_set_initial_size_power_of_two(void);
static void test_ptr_hash_set_create_destroy(void);
static void test_ptr_hash_set_add_contains(void);
static void test_ptr_hash_set_empty_contains(void);
static void test_ptr_hash_set_add_duplicates(void);
static void test_ptr_hash_set_add_duplicate_at_load_threshold(void);
static void test_ptr_hash_set_null_arguments(void);
static void test_ptr_hash_set_finalize_then_add_without_initialize(void);
static void test_ptr_hash_set_growth(void);
static void test_ptr_hash_set_finalize_resets(void);

static void
test_ptr_hash_set_initialize_finalize(void) {
    xmlSecPtrHashSet set;
    int value = 42;

    memset(&set, 0, sizeof(set));

    testStart("xmlSecPtrHashSetInitialize/xmlSecPtrHashSetFinalize (empty set)");

    /* finalizing a zeroed (never initialized) set is a no-op */
    xmlSecPtrHashSetFinalize(&set);
    if((set.data != NULL) || (set.size != 0) || (set.count != 0)) {
        testLog("Error: finalizing a zeroed hash set did not leave it zeroed\n");
        testFinishedFailure();
        return;
    }

    if(xmlSecPtrHashSetInitialize(&set) < 0) {
        testLog("Error: xmlSecPtrHashSetInitialize failed\n");
        testFinishedFailure();
        return;
    }
    if((set.data != NULL) || (set.size != 0) || (set.count != 0)) {
        testLog("Error: a newly initialized hash set is not empty\n");
        goto done;
    }
    if(xmlSecPtrHashSetGetSize(&set) != 0) {
        testLog("Error: a newly initialized hash set has a non-zero size\n");
        goto done;
    }
    if(xmlSecPtrHashSetContains(&set, (xmlSecPtr)&value) != 0) {
        testLog("Error: xmlSecPtrHashSetContains reported a member in an empty set\n");
        goto done;
    }

    xmlSecPtrHashSetFinalize(&set);
    if((set.data != NULL) || (set.size != 0) || (set.count != 0)) {
        testLog("Error: xmlSecPtrHashSetFinalize did not reset the hash set\n");
        testFinishedFailure();
        return;
    }

    /* finalizing again must be a no-op */
    xmlSecPtrHashSetFinalize(&set);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetFinalize(&set);
    testFinishedFailure();
}

static void
test_ptr_hash_set_initial_size_power_of_two(void) {
    testStart("XMLSEC_PTR_HASH_SET_INITIAL_SIZE is a power of two");

    if((XMLSEC_PTR_HASH_SET_INITIAL_SIZE == 0) ||
       ((XMLSEC_PTR_HASH_SET_INITIAL_SIZE & (XMLSEC_PTR_HASH_SET_INITIAL_SIZE - 1)) != 0)) {
        testLog("Error: XMLSEC_PTR_HASH_SET_INITIAL_SIZE (" XMLSEC_SIZE_FMT
            ") must be a non-zero power of two\n",
            (xmlSecSize)XMLSEC_PTR_HASH_SET_INITIAL_SIZE);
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
    xmlSecPtrHashSet set;
    int values[3] = { 1, 2, 3 };
    int absent = 4;
    int sameValue = 1; /* same value as values[0], but a distinct pointer */
    int ii;

    memset(&set, 0, sizeof(set));

    testStart("xmlSecPtrHashSetAdd/xmlSecPtrHashSetContains/xmlSecPtrHashSetGetSize");

    if(xmlSecPtrHashSetInitialize(&set) < 0) {
        testLog("Error: xmlSecPtrHashSetInitialize failed\n");
        testFinishedFailure();
        return;
    }

    for(ii = 0; ii < 3; ++ii) {
        if(xmlSecPtrHashSetAdd(&set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashSetAdd did not report a new pointer\n");
            goto done;
        }
    }
    if(xmlSecPtrHashSetGetSize(&set) != 3) {
        testLog("Error: unexpected hash set size, got=" XMLSEC_SIZE_FMT " expected=3\n",
            xmlSecPtrHashSetGetSize(&set));
        goto done;
    }
    for(ii = 0; ii < 3; ++ii) {
        if(xmlSecPtrHashSetContains(&set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashSetContains missed an added pointer\n");
            goto done;
        }
    }
    if(xmlSecPtrHashSetContains(&set, (xmlSecPtr)&absent) != 0) {
        testLog("Error: xmlSecPtrHashSetContains reported a pointer that was never added\n");
        goto done;
    }
    /* membership is by pointer identity, not by the value pointed to */
    if(xmlSecPtrHashSetContains(&set, (xmlSecPtr)&sameValue) != 0) {
        testLog("Error: a distinct pointer with an equal value should not match\n");
        goto done;
    }

    xmlSecPtrHashSetFinalize(&set);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetFinalize(&set);
    testFinishedFailure();
}

static void
test_ptr_hash_set_empty_contains(void) {
    xmlSecPtrHashSet set;
    int value = 42;

    memset(&set, 0, sizeof(set));

    testStart("xmlSecPtrHashSetContains on an empty set");

    if(xmlSecPtrHashSetInitialize(&set) < 0) {
        testLog("Error: xmlSecPtrHashSetInitialize failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashSetContains(&set, (xmlSecPtr)&value) != 0) {
        testLog("Error: xmlSecPtrHashSetContains on an empty set should return 0\n");
        goto done;
    }

    xmlSecPtrHashSetFinalize(&set);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetFinalize(&set);
    testFinishedFailure();
}

static void
test_ptr_hash_set_add_duplicates(void) {
    xmlSecPtrHashSet set;
    int values[16];
    int ii;

    memset(&set, 0, sizeof(set));
    for(ii = 0; ii < 16; ++ii) {
        values[ii] = ii;
    }

    testStart("xmlSecPtrHashSetAdd duplicate pointers");

    if(xmlSecPtrHashSetInitialize(&set) < 0) {
        testLog("Error: xmlSecPtrHashSetInitialize failed\n");
        testFinishedFailure();
        return;
    }

    for(ii = 0; ii < 16; ++ii) {
        if(xmlSecPtrHashSetAdd(&set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashSetAdd did not report a new pointer\n");
            goto done;
        }
    }
    /* re-adding every pointer must report "already present" and keep the size */
    for(ii = 0; ii < 16; ++ii) {
        if(xmlSecPtrHashSetAdd(&set, (xmlSecPtr)&values[ii]) != 0) {
            testLog("Error: xmlSecPtrHashSetAdd did not report a duplicate pointer\n");
            goto done;
        }
    }
    if(xmlSecPtrHashSetGetSize(&set) != 16) {
        testLog("Error: duplicate adds changed the hash set size, got=" XMLSEC_SIZE_FMT
            " expected=16\n", xmlSecPtrHashSetGetSize(&set));
        goto done;
    }

    xmlSecPtrHashSetFinalize(&set);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetFinalize(&set);
    testFinishedFailure();
}

static void
test_ptr_hash_set_add_duplicate_at_load_threshold(void) {
    xmlSecPtrHashSet set;
    int values[17];
    int ii;

    memset(&set, 0, sizeof(set));
    for(ii = 0; ii < 17; ++ii) {
        values[ii] = ii;
    }

    testStart("xmlSecPtrHashSetAdd duplicate at the load threshold does not grow");

    if(xmlSecPtrHashSetInitialize(&set) < 0) {
        testLog("Error: xmlSecPtrHashSetInitialize failed\n");
        testFinishedFailure();
        return;
    }

    /* 16 pointers fill the initial 32-slot table to exactly the 50%
     * load threshold */
    for(ii = 0; ii < 16; ++ii) {
        if(xmlSecPtrHashSetAdd(&set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashSetAdd did not report a new pointer\n");
            goto done;
        }
    }
    if((set.size != XMLSEC_PTR_HASH_SET_INITIAL_SIZE) || (set.count != 16)) {
        testLog("Error: unexpected table after filling it to the load threshold, "
            "size=" XMLSEC_SIZE_FMT " count=" XMLSEC_SIZE_FMT "\n", set.size, set.count);
        goto done;
    }

    /* re-adding existing pointers at the threshold must report duplicates
     * without doubling the table */
    for(ii = 0; ii < 16; ++ii) {
        if(xmlSecPtrHashSetAdd(&set, (xmlSecPtr)&values[ii]) != 0) {
            testLog("Error: xmlSecPtrHashSetAdd did not report a duplicate pointer\n");
            goto done;
        }
    }
    if((set.size != XMLSEC_PTR_HASH_SET_INITIAL_SIZE) || (set.count != 16)) {
        testLog("Error: duplicate adds at the load threshold grew the table, "
            "size=" XMLSEC_SIZE_FMT " count=" XMLSEC_SIZE_FMT "\n", set.size, set.count);
        goto done;
    }

    /* adding a new pointer at the threshold must grow the table */
    if(xmlSecPtrHashSetAdd(&set, (xmlSecPtr)&values[16]) != 1) {
        testLog("Error: xmlSecPtrHashSetAdd did not report a new pointer at the threshold\n");
        goto done;
    }
    if((set.size != (XMLSEC_PTR_HASH_SET_INITIAL_SIZE * 2)) || (set.count != 17)) {
        testLog("Error: adding a new pointer at the load threshold did not double the table, "
            "size=" XMLSEC_SIZE_FMT " count=" XMLSEC_SIZE_FMT "\n", set.size, set.count);
        goto done;
    }
    for(ii = 0; ii < 17; ++ii) {
        if(xmlSecPtrHashSetContains(&set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashSetContains missed a pointer after threshold growth\n");
            goto done;
        }
    }

    xmlSecPtrHashSetFinalize(&set);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetFinalize(&set);
    testFinishedFailure();
}

static void
test_ptr_hash_set_null_arguments(void) {
    xmlSecPtrHashSet set;
    int value = 42;

    memset(&set, 0, sizeof(set));

    testStart("xmlSecPtrHashSet NULL arguments");

    if(xmlSecPtrHashSetInitialize(&set) < 0) {
        testLog("Error: xmlSecPtrHashSetInitialize failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashSetAdd(NULL, (xmlSecPtr)&value) != -1) {
        testLog("Error: xmlSecPtrHashSetAdd(NULL, ptr) should return -1\n");
        goto done;
    }
    if(xmlSecPtrHashSetAdd(&set, NULL) != -1) {
        testLog("Error: xmlSecPtrHashSetAdd(set, NULL) should return -1\n");
        goto done;
    }
    if(xmlSecPtrHashSetContains(NULL, (xmlSecPtr)&value) != 0) {
        testLog("Error: xmlSecPtrHashSetContains(NULL, ptr) should return 0\n");
        goto done;
    }
    if(xmlSecPtrHashSetContains(&set, NULL) != 0) {
        testLog("Error: xmlSecPtrHashSetContains(set, NULL) should return 0\n");
        goto done;
    }
    if(xmlSecPtrHashSetGetSize(NULL) != 0) {
        testLog("Error: xmlSecPtrHashSetGetSize(NULL) should return 0\n");
        goto done;
    }
    /* rejected NULL adds must not have allocated or stored anything */
    if((set.data != NULL) || (set.size != 0) || (set.count != 0)) {
        testLog("Error: NULL arguments changed the hash set\n");
        goto done;
    }
    /* void entry points must tolerate NULL without crashing */
    xmlSecPtrHashSetFinalize(NULL);
    xmlSecPtrHashSetDestroy(NULL);

    xmlSecPtrHashSetFinalize(&set);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetFinalize(&set);
    testFinishedFailure();
}

static void
test_ptr_hash_set_finalize_then_add_without_initialize(void) {
    xmlSecPtrHashSet set;
    int value = 42;

    memset(&set, 0, sizeof(set));

    testStart("xmlSecPtrHashSetAdd on a zeroed/finalized set without re-initializing");

    /* a zeroed (never initialized) set accepts Add directly */
    if(xmlSecPtrHashSetAdd(&set, (xmlSecPtr)&value) != 1) {
        testLog("Error: xmlSecPtrHashSetAdd failed on a zeroed hash set\n");
        goto done;
    }
    if(xmlSecPtrHashSetContains(&set, (xmlSecPtr)&value) != 1) {
        testLog("Error: xmlSecPtrHashSetContains missed a pointer added to a zeroed set\n");
        goto done;
    }

    xmlSecPtrHashSetFinalize(&set);
    if((xmlSecPtrHashSetContains(&set, (xmlSecPtr)&value) != 0) ||
       (xmlSecPtrHashSetGetSize(&set) != 0)) {
        testLog("Error: a finalized hash set still reports members\n");
        testFinishedFailure();
        return;
    }

    /* a finalized set likewise accepts Add without re-initializing */
    if(xmlSecPtrHashSetAdd(&set, (xmlSecPtr)&value) != 1) {
        testLog("Error: xmlSecPtrHashSetAdd failed on a finalized hash set\n");
        goto done;
    }
    if(xmlSecPtrHashSetContains(&set, (xmlSecPtr)&value) != 1) {
        testLog("Error: xmlSecPtrHashSetContains missed a pointer added after Finalize\n");
        goto done;
    }

    xmlSecPtrHashSetFinalize(&set);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetFinalize(&set);
    testFinishedFailure();
}

static void
test_ptr_hash_set_growth(void) {
    xmlSecPtrHashSet set;
    int values[1024];
    int ii;

    memset(&set, 0, sizeof(set));
    for(ii = 0; ii < 1024; ++ii) {
        values[ii] = ii;
    }

    testStart("xmlSecPtrHashSetAdd growth (1024 pointers)");

    if(xmlSecPtrHashSetInitialize(&set) < 0) {
        testLog("Error: xmlSecPtrHashSetInitialize failed\n");
        testFinishedFailure();
        return;
    }

    /* inserting more pointers than the initial table can hold at the 50%
     * load factor forces several doublings and rehashes */
    for(ii = 0; ii < 1024; ++ii) {
        if(xmlSecPtrHashSetAdd(&set, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashSetAdd failed while growing the hash set\n");
            goto done;
        }
    }
    if(xmlSecPtrHashSetGetSize(&set) != 1024) {
        testLog("Error: unexpected hash set size after growth, got=" XMLSEC_SIZE_FMT
            " expected=1024\n", xmlSecPtrHashSetGetSize(&set));
        goto done;
    }
    /* the table capacity must stay a power of two and keep the load
     * factor at or below 50%, i.e. at least twice the entry count */
    if((set.size == 0) || ((set.size & (set.size - 1)) != 0) ||
       (set.size < (set.count * 2))) {
        testLog("Error: unexpected hash table capacity after growth, size=" XMLSEC_SIZE_FMT
            " count=" XMLSEC_SIZE_FMT "\n", set.size, set.count);
        goto done;
    }
    /* every pointer must still be found after the rehashes; record the
     * capacity so duplicate adds below can be checked for spurious growth */
    {
        xmlSecSize sizeBeforeDuplicates = set.size;

        for(ii = 0; ii < 1024; ++ii) {
            if(xmlSecPtrHashSetContains(&set, (xmlSecPtr)&values[ii]) != 1) {
                testLog("Error: xmlSecPtrHashSetContains missed a pointer after growth\n");
                goto done;
            }
            if(xmlSecPtrHashSetAdd(&set, (xmlSecPtr)&values[ii]) != 0) {
                testLog("Error: a pointer added before growth was not reported as duplicate\n");
                goto done;
            }
        }
        if(set.size != sizeBeforeDuplicates) {
            testLog("Error: duplicate adds after growth changed the table capacity, "
                "size=" XMLSEC_SIZE_FMT " expected=" XMLSEC_SIZE_FMT "\n",
                set.size, sizeBeforeDuplicates);
            goto done;
        }
    }

    xmlSecPtrHashSetFinalize(&set);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetFinalize(&set);
    testFinishedFailure();
}

static void
test_ptr_hash_set_finalize_resets(void) {
    xmlSecPtrHashSet set;
    int value = 42;

    memset(&set, 0, sizeof(set));

    testStart("xmlSecPtrHashSetFinalize resets and the set can be reused");

    if(xmlSecPtrHashSetInitialize(&set) < 0) {
        testLog("Error: xmlSecPtrHashSetInitialize failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashSetAdd(&set, (xmlSecPtr)&value) != 1) {
        testLog("Error: xmlSecPtrHashSetAdd failed\n");
        goto done;
    }
    xmlSecPtrHashSetFinalize(&set);
    if((set.data != NULL) || (set.size != 0) || (set.count != 0) ||
       (xmlSecPtrHashSetGetSize(&set) != 0)) {
        testLog("Error: xmlSecPtrHashSetFinalize did not reset the hash set\n");
        testFinishedFailure();
        return;
    }

    /* a finalized set can be initialized and used again */
    if(xmlSecPtrHashSetInitialize(&set) < 0) {
        testLog("Error: re-initializing a finalized hash set failed\n");
        testFinishedFailure();
        return;
    }
    if((xmlSecPtrHashSetAdd(&set, (xmlSecPtr)&value) != 1) ||
       (xmlSecPtrHashSetContains(&set, (xmlSecPtr)&value) != 1)) {
        testLog("Error: a re-initialized hash set did not record the added pointer\n");
        goto done;
    }

    xmlSecPtrHashSetFinalize(&set);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashSetFinalize(&set);
    testFinishedFailure();
}

int
test_hash_set(void) {
    testGroupStart("hash set");

    test_ptr_hash_set_initialize_finalize();
    test_ptr_hash_set_initial_size_power_of_two();
    test_ptr_hash_set_create_destroy();
    test_ptr_hash_set_add_contains();
    test_ptr_hash_set_empty_contains();
    test_ptr_hash_set_add_duplicates();
    test_ptr_hash_set_add_duplicate_at_load_threshold();
    test_ptr_hash_set_null_arguments();
    test_ptr_hash_set_finalize_then_add_without_initialize();
    test_ptr_hash_set_growth();
    test_ptr_hash_set_finalize_resets();

    return(testGroupFinished());
}