/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library pointer hash map unit tests.
 */
#include <string.h>

#include <libxml/tree.h>

/* must be included before any other xmlsec header */
#include "xmlsec_unit_tests.h"
#include <xmlsec/private/hash_map.h>
#include <xmlsec/private/list.h>

static void test_ptr_hash_map_initialize_finalize(void);
static void test_ptr_hash_map_initial_size_power_of_two(void);
static void test_ptr_hash_map_create_destroy(void);
static void test_ptr_hash_map_set_get_contains(void);
static void test_ptr_hash_map_set_replaces_value(void);
static void test_ptr_hash_map_set_at_load_threshold(void);
static void test_ptr_hash_map_null_arguments(void);
static void test_ptr_hash_map_finalize_then_reinitialize(void);
static void test_ptr_hash_map_growth(void);
static void test_ptr_hash_map_alloc_mode_one_and_half(void);
static void test_ptr_hash_map_alloc_mode_double(void);
static void test_ptr_hash_map_alloc_mode_exact(void);
static void test_ptr_hash_map_invalid_alloc_mode(void);
static void test_ptr_hash_map_finalize_resets(void);
static void test_ptr_hash_map_is_empty(void);
static void test_ptr_hash_map_duplicate(void);
static void test_ptr_hash_map_custom_callbacks(void);
static void test_ptr_hash_map_callbacks_saved(void);
static void test_ptr_hash_map_multi_set_appends(void);
static void test_ptr_hash_map_multi_distinct_keys(void);
static void test_ptr_hash_map_multi_flags_preserved(void);
static void test_ptr_hash_map_multi_many_values_one_key(void);
static void test_ptr_hash_map_multi_custom_callbacks(void);
static void test_ptr_hash_map_get_all_callback(void);

/* hash/equal callbacks keying a map by the int value pointed to, so two
 * distinct pointers holding the same value are the same key */
static xmlSecSize
test_ptr_hash_map_value_hash(xmlSecPtr ptr) {
    return((xmlSecSize)*(int*)ptr);
}
static int
test_ptr_hash_map_value_equal(xmlSecPtr ptr1, xmlSecPtr ptr2) {
    return((*(int*)ptr1 == *(int*)ptr2) ? 1 : 0);
}
/* a hash that maps every pointer to the same bucket, to exercise probing */
static xmlSecSize
test_ptr_hash_map_constant_hash(xmlSecPtr ptr) {
    (void)ptr;
    return(0);
}

/* non-owning pointer list klass used to collect values from GetAll */
static xmlSecPtrListKlass test_ptr_hash_map_list_klass = {
    BAD_CAST "test-hash-map-values",
    NULL,                                       /* xmlSecPtrDuplicateItemMethod duplicateItem; */
    NULL,                                       /* xmlSecPtrDestroyItemMethod destroyItem; */
    NULL,                                       /* xmlSecPtrDebugDumpItemMethod debugDumpItem; */
    NULL,                                       /* xmlSecPtrDebugDumpItemMethod debugXmlDumpItem; */
};

/* collects each visited value into the list passed as ctx */
static int
test_ptr_hash_map_collect_value(xmlSecPtr value, xmlSecPtr ctx) {
    return(xmlSecPtrListAdd((xmlSecPtrListPtr)ctx, value));
}

/* counts visited values in *ctx and always continues */
static int
test_ptr_hash_map_count_value(xmlSecPtr value, xmlSecPtr ctx) {
    (void)value;
    ++*(xmlSecSize*)ctx;
    return(XMLSEC_PTR_HASH_MAP_GET_MULTI_CONTINUE);
}

/* counts visited values in *ctx and stops after the first one */
static int
test_ptr_hash_map_stop_value(xmlSecPtr value, xmlSecPtr ctx) {
    (void)value;
    ++*(xmlSecSize*)ctx;
    return(XMLSEC_PTR_HASH_MAP_GET_MULTI_STOP);
}

/* counts visited values in *ctx and reports an error on the first one */
static int
test_ptr_hash_map_error_value(xmlSecPtr value, xmlSecPtr ctx) {
    (void)value;
    ++*(xmlSecSize*)ctx;
    return(-1);
}

/* counts visited values in *ctx and returns an invalid positive value */
static int
test_ptr_hash_map_invalid_value(xmlSecPtr value, xmlSecPtr ctx) {
    (void)value;
    ++*(xmlSecSize*)ctx;
    return(2);
}

/* verifies GetAll finds exactly the expected value pointers for key, in any order */
static int
test_ptr_hash_map_get_all_matches_ints(xmlSecPtrHashMapPtr map, xmlSecPtr key,
                                       const int* expected, xmlSecSize expectedCount) {
    xmlSecPtrList values;
    xmlSecSize ii, jj;
    int ret;

    if(xmlSecPtrListInitialize(&values, &test_ptr_hash_map_list_klass) < 0) {
        return(0);
    }
    ret = xmlSecPtrHashMapGetMulti(map, key, test_ptr_hash_map_collect_value, (xmlSecPtr)&values);
    if(ret != ((expectedCount == 0) ? 0 : 1)) {
        xmlSecPtrListFinalize(&values);
        return(0);
    }
    if(xmlSecPtrListGetSize(&values) != expectedCount) {
        xmlSecPtrListFinalize(&values);
        return(0);
    }
    for(ii = 0; ii < expectedCount; ++ii) {
        xmlSecSize matches = 0;

        for(jj = 0; jj < xmlSecPtrListGetSize(&values); ++jj) {
            if(xmlSecPtrListGetItem(&values, jj) == (xmlSecPtr)&expected[ii]) {
                ++matches;
            }
        }
        if(matches != 1) {
            xmlSecPtrListFinalize(&values);
            return(0);
        }
    }
    xmlSecPtrListFinalize(&values);
    return(1);
}

static void
test_ptr_hash_map_initialize_finalize(void) {
    xmlSecPtrHashMap map;
    int key = 42;

    memset(&map, 0, sizeof(map));

    testStart("xmlSecPtrHashMapInitialize/xmlSecPtrHashMapFinalize (empty map)");

    /* finalizing a zeroed (never initialized) map is a no-op */
    xmlSecPtrHashMapFinalize(&map);
    if((map.entries != NULL) || (map.size != 0) || (map.count != 0)) {
        testLog("Error: finalizing a zeroed hash map did not leave it zeroed\n");
        testFinishedFailure();
        return;
    }

    if(xmlSecPtrHashMapInitialize(&map) < 0) {
        testLog("Error: xmlSecPtrHashMapInitialize failed\n");
        testFinishedFailure();
        return;
    }
    if((map.entries != NULL) || (map.size != 0) || (map.count != 0)) {
        testLog("Error: a newly initialized hash map is not empty\n");
        goto done;
    }
    /* the default initialization installs the default pointer hash /
     * identity check and the default flags */
    if((map.hashFunc == NULL) || (map.equalFunc == NULL) ||
       (map.flags != 0)) {
        testLog("Error: default initialization did not install the defaults\n");
        goto done;
    }
    if(xmlSecPtrHashMapGetSize(&map) != 0) {
        testLog("Error: a newly initialized hash map has a non-zero size\n");
        goto done;
    }
    if(xmlSecPtrHashMapGet(&map, (xmlSecPtr)&key) != NULL) {
        testLog("Error: xmlSecPtrHashMapGet reported a value in an empty map\n");
        goto done;
    }

    xmlSecPtrHashMapFinalize(&map);
    if((map.entries != NULL) || (map.size != 0) || (map.count != 0) ||
       (map.hashFunc != NULL) || (map.equalFunc != NULL)) {
        testLog("Error: xmlSecPtrHashMapFinalize did not reset the hash map\n");
        testFinishedFailure();
        return;
    }

    /* finalizing again must be a no-op */
    xmlSecPtrHashMapFinalize(&map);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashMapFinalize(&map);
    testFinishedFailure();
}

static void
test_ptr_hash_map_initial_size_power_of_two(void) {
    testStart("XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA is a power of two");

    if((XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA == 0) ||
       ((XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA & (XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA - 1)) != 0)) {
        testLog("Error: XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA (" XMLSEC_SIZE_FMT
            ") must be a non-zero power of two\n",
            (xmlSecSize)XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA);
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

static void
test_ptr_hash_map_create_destroy(void) {
    xmlSecPtrHashMapPtr map = NULL;
    int key = 42;
    int value = 1;

    testStart("xmlSecPtrHashMapCreate/xmlSecPtrHashMapDestroy");

    map = xmlSecPtrHashMapCreate();
    if(map == NULL) {
        testLog("Error: xmlSecPtrHashMapCreate failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashMapGetSize(map) != 0) {
        testLog("Error: a newly created hash map is not empty\n");
        goto done;
    }
    if(xmlSecPtrHashMapSet(map, (xmlSecPtr)&key, (xmlSecPtr)&value) != 1) {
        testLog("Error: xmlSecPtrHashMapSet failed on a created hash map\n");
        goto done;
    }
    if((xmlSecPtrHashMapGetSize(map) != 1) ||
       (xmlSecPtrHashMapGet(map, (xmlSecPtr)&key) != (xmlSecPtr)&value) ||
       (xmlSecPtrHashMapContains(map, (xmlSecPtr)&key) != 1)) {
        testLog("Error: a created hash map did not record the added pair\n");
        goto done;
    }

    xmlSecPtrHashMapDestroy(map);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashMapDestroy(map);
    testFinishedFailure();
}

static void
test_ptr_hash_map_set_get_contains(void) {
    xmlSecPtrHashMap map;
    int keys[3] = { 1, 2, 3 };
    int values[3] = { 10, 20, 30 };
    int absentKey = 4;
    int sameValueKey = 1; /* same value as keys[0], but a distinct pointer */
    int ii;

    memset(&map, 0, sizeof(map));

    testStart("xmlSecPtrHashMapSet/Get/Contains/xmlSecPtrHashMapGetSize");

    if(xmlSecPtrHashMapInitialize(&map) < 0) {
        testLog("Error: xmlSecPtrHashMapInitialize failed\n");
        testFinishedFailure();
        return;
    }

    for(ii = 0; ii < 3; ++ii) {
        if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&keys[ii], (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashMapSet did not report a new key\n");
            goto done;
        }
    }
    if(xmlSecPtrHashMapGetSize(&map) != 3) {
        testLog("Error: unexpected hash map size, got=" XMLSEC_SIZE_FMT " expected=3\n",
            xmlSecPtrHashMapGetSize(&map));
        goto done;
    }
    for(ii = 0; ii < 3; ++ii) {
        if(xmlSecPtrHashMapGet(&map, (xmlSecPtr)&keys[ii]) != (xmlSecPtr)&values[ii] ||
           (xmlSecPtrHashMapContains(&map, (xmlSecPtr)&keys[ii]) != 1)) {
            testLog("Error: xmlSecPtrHashMapGet/Contains missed an added pair\n");
            goto done;
        }
    }
    if(xmlSecPtrHashMapGet(&map, (xmlSecPtr)&absentKey) != NULL ||
       (xmlSecPtrHashMapContains(&map, (xmlSecPtr)&absentKey) != 0)) {
        testLog("Error: xmlSecPtrHashMapGet/Contains reported a key that was never added\n");
        goto done;
    }
    /* keys are matched by pointer identity, not by the value pointed to */
    if(xmlSecPtrHashMapGet(&map, (xmlSecPtr)&sameValueKey) != NULL ||
       (xmlSecPtrHashMapContains(&map, (xmlSecPtr)&sameValueKey) != 0)) {
        testLog("Error: a distinct pointer with an equal value should not match\n");
        goto done;
    }

    xmlSecPtrHashMapFinalize(&map);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashMapFinalize(&map);
    testFinishedFailure();
}

static void
test_ptr_hash_map_set_replaces_value(void) {
    xmlSecPtrHashMap map;
    int key = 42;
    int firstValue = 1;
    int secondValue = 2;

    memset(&map, 0, sizeof(map));

    testStart("xmlSecPtrHashMapSet replaces the value of an existing key");

    if(xmlSecPtrHashMapInitialize(&map) < 0) {
        testLog("Error: xmlSecPtrHashMapInitialize failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&key, (xmlSecPtr)&firstValue) != 1) {
        testLog("Error: xmlSecPtrHashMapSet did not report a new key\n");
        goto done;
    }
    if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&key, (xmlSecPtr)&secondValue) != 0) {
        testLog("Error: xmlSecPtrHashMapSet did not report an existing key\n");
        goto done;
    }
    if((xmlSecPtrHashMapGetSize(&map) != 1) ||
       (xmlSecPtrHashMapGet(&map, (xmlSecPtr)&key) != (xmlSecPtr)&secondValue)) {
        testLog("Error: replacing a value changed the size or did not replace the value\n");
        goto done;
    }

    xmlSecPtrHashMapFinalize(&map);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashMapFinalize(&map);
    testFinishedFailure();
}

static void
test_ptr_hash_map_set_at_load_threshold(void) {
    xmlSecPtrHashMap map;
    int keys[XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2 + 1];
    int values[XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2 + 1];
    int ii;

    memset(&map, 0, sizeof(map));
    for(ii = 0; ii < XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2 + 1; ++ii) {
        keys[ii] = ii;
        values[ii] = ii;
    }

    testStart("xmlSecPtrHashMapSet at the load threshold: replace does not grow, insert does");

    if(xmlSecPtrHashMapInitialize(&map) < 0) {
        testLog("Error: xmlSecPtrHashMapInitialize failed\n");
        testFinishedFailure();
        return;
    }

    /* XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2 pairs fill the initial
     * XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA-slot table to exactly the 50% load
     * threshold */
    for(ii = 0; ii < XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2; ++ii) {
        if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&keys[ii], (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashMapSet did not report a new key\n");
            goto done;
        }
    }
    if((map.size != XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA) ||
       (map.count != (XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2))) {
        testLog("Error: unexpected table after filling it to the load threshold, "
            "size=" XMLSEC_SIZE_FMT " count=" XMLSEC_SIZE_FMT "\n", map.size, map.count);
        goto done;
    }

    /* replacing existing values at the threshold must not grow the table */
    for(ii = 0; ii < XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2; ++ii) {
        if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&keys[ii], (xmlSecPtr)&values[ii]) != 0) {
            testLog("Error: xmlSecPtrHashMapSet did not report an existing key\n");
            goto done;
        }
    }
    if((map.size != XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA) ||
       (map.count != (XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2))) {
        testLog("Error: replacing values at the load threshold grew the table, "
            "size=" XMLSEC_SIZE_FMT " count=" XMLSEC_SIZE_FMT "\n", map.size, map.count);
        goto done;
    }

    /* inserting a new key at the threshold must grow the table */
    if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&keys[XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2],
                           (xmlSecPtr)&values[XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2]) != 1) {
        testLog("Error: xmlSecPtrHashMapSet did not report a new key at the threshold\n");
        goto done;
    }
    /* the fixed size delta dominates the 1.5x growth while size / 2 <= delta,
     * so the table grows from XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA to
     * 2 * XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA slots */
    if((map.size != (2 * XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA)) ||
       (map.count != (XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2 + 1))) {
        testLog("Error: inserting a new key at the load threshold did not grow the table to the expected size, "
            "size=" XMLSEC_SIZE_FMT " count=" XMLSEC_SIZE_FMT "\n", map.size, map.count);
        goto done;
    }
    for(ii = 0; ii < XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2 + 1; ++ii) {
        if(xmlSecPtrHashMapGet(&map, (xmlSecPtr)&keys[ii]) != (xmlSecPtr)&values[ii]) {
            testLog("Error: xmlSecPtrHashMapGet missed a key after threshold growth\n");
            goto done;
        }
    }

    xmlSecPtrHashMapFinalize(&map);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashMapFinalize(&map);
    testFinishedFailure();
}

static void
test_ptr_hash_map_null_arguments(void) {
    xmlSecPtrHashMap map;
    xmlSecPtrList values;
    int key = 42;
    int value = 1;

    memset(&map, 0, sizeof(map));

    testStart("xmlSecPtrHashMap NULL arguments");

    if(xmlSecPtrHashMapInitialize(&map) < 0) {
        testLog("Error: xmlSecPtrHashMapInitialize failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrListInitialize(&values, &test_ptr_hash_map_list_klass) < 0) {
        testLog("Error: xmlSecPtrListInitialize failed\n");
        xmlSecPtrHashMapFinalize(&map);
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashMapSet(NULL, (xmlSecPtr)&key, (xmlSecPtr)&value) != -1) {
        testLog("Error: xmlSecPtrHashMapSet(NULL, key, value) should return -1\n");
        goto done;
    }
    if(xmlSecPtrHashMapSet(&map, NULL, (xmlSecPtr)&value) != -1) {
        testLog("Error: xmlSecPtrHashMapSet(map, NULL, value) should return -1\n");
        goto done;
    }
    if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&key, NULL) != -1) {
        testLog("Error: xmlSecPtrHashMapSet(map, key, NULL) should return -1\n");
        goto done;
    }
    if(xmlSecPtrHashMapGet(NULL, (xmlSecPtr)&key) != NULL) {
        testLog("Error: xmlSecPtrHashMapGet(NULL, key) should return NULL\n");
        goto done;
    }
    if(xmlSecPtrHashMapGet(&map, NULL) != NULL) {
        testLog("Error: xmlSecPtrHashMapGet(map, NULL) should return NULL\n");
        goto done;
    }
    if(xmlSecPtrHashMapContains(NULL, (xmlSecPtr)&key) != -1) {
        testLog("Error: xmlSecPtrHashMapContains(NULL, key) should return -1\n");
        goto done;
    }
    if(xmlSecPtrHashMapContains(&map, NULL) != -1) {
        testLog("Error: xmlSecPtrHashMapContains(map, NULL) should return -1\n");
        goto done;
    }
    if(xmlSecPtrHashMapGetMulti(NULL, (xmlSecPtr)&key, test_ptr_hash_map_collect_value, (xmlSecPtr)&values) != -1) {
        testLog("Error: xmlSecPtrHashMapGetMulti(NULL, key, callback, ctx) should return -1\n");
        goto done;
    }
    if(xmlSecPtrHashMapGetMulti(&map, NULL, test_ptr_hash_map_collect_value, (xmlSecPtr)&values) != -1) {
        testLog("Error: xmlSecPtrHashMapGetMulti(map, NULL, callback, ctx) should return -1\n");
        goto done;
    }
    if(xmlSecPtrHashMapGetMulti(&map, (xmlSecPtr)&key, NULL, NULL) != -1) {
        testLog("Error: xmlSecPtrHashMapGetMulti(map, key, NULL, ctx) should return -1\n");
        goto done;
    }
    if(xmlSecPtrHashMapGetMulti(&map, (xmlSecPtr)&key, test_ptr_hash_map_collect_value, (xmlSecPtr)&values) != 0) {
        testLog("Error: xmlSecPtrHashMapGetMulti on an absent key should return 0\n");
        goto done;
    }
    if(xmlSecPtrListGetSize(&values) != 0) {
        testLog("Error: xmlSecPtrHashMapGetMulti on an absent key added values\n");
        goto done;
    }
    /* void entry points assert on NULL and return without crashing */
    xmlSecPtrHashMapFinalize(NULL);
    xmlSecPtrHashMapDestroy(NULL);

    xmlSecPtrListFinalize(&values);
    xmlSecPtrHashMapFinalize(&map);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrListFinalize(&values);
    xmlSecPtrHashMapFinalize(&map);
    testFinishedFailure();
}

static void
test_ptr_hash_map_finalize_then_reinitialize(void) {
    xmlSecPtrHashMap map;
    int key = 42;
    int value = 1;

    memset(&map, 0, sizeof(map));

    testStart("xmlSecPtrHashMapSet on a finalized map after re-initializing");

    if(xmlSecPtrHashMapInitialize(&map) < 0) {
        testLog("Error: xmlSecPtrHashMapInitialize failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&key, (xmlSecPtr)&value) != 1) {
        testLog("Error: xmlSecPtrHashMapSet failed on an initialized hash map\n");
        goto done;
    }
    if(xmlSecPtrHashMapGet(&map, (xmlSecPtr)&key) != (xmlSecPtr)&value) {
        testLog("Error: xmlSecPtrHashMapGet missed a pair added to an initialized map\n");
        goto done;
    }

    xmlSecPtrHashMapFinalize(&map);
    /* Finalize zeroes the whole struct, including the callbacks, so Set
     * and Get (which require non-NULL callbacks) must not be called
     * until the map is re-initialized; GetSize only reads count */
    if((xmlSecPtrHashMapGetSize(&map) != 0) ||
       (map.hashFunc != NULL) || (map.equalFunc != NULL) ||
       (map.entries != NULL) || (map.size != 0) || (map.count != 0)) {
        testLog("Error: a finalized hash map still reports entries or callbacks\n");
        testFinishedFailure();
        return;
    }

    if(xmlSecPtrHashMapInitialize(&map) < 0) {
        testLog("Error: re-initializing a finalized hash map failed\n");
        goto done;
    }
    if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&key, (xmlSecPtr)&value) != 1) {
        testLog("Error: xmlSecPtrHashMapSet failed on a re-initialized hash map\n");
        goto done;
    }
    if(xmlSecPtrHashMapGet(&map, (xmlSecPtr)&key) != (xmlSecPtr)&value) {
        testLog("Error: xmlSecPtrHashMapGet missed a pair added after re-initializing\n");
        goto done;
    }

    xmlSecPtrHashMapFinalize(&map);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashMapFinalize(&map);
    testFinishedFailure();
}

static void
test_ptr_hash_map_growth(void) {
    xmlSecPtrHashMap map;
    int keys[1024];
    int values[1024];
    int ii;

    memset(&map, 0, sizeof(map));
    for(ii = 0; ii < 1024; ++ii) {
        keys[ii] = ii;
        values[ii] = ii;
    }

    testStart("xmlSecPtrHashMapSet growth (1024 pairs)");

    if(xmlSecPtrHashMapInitialize(&map) < 0) {
        testLog("Error: xmlSecPtrHashMapInitialize failed\n");
        testFinishedFailure();
        return;
    }

    for(ii = 0; ii < 1024; ++ii) {
        if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&keys[ii], (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashMapSet failed while growing the hash map\n");
            goto done;
        }
    }
    if(xmlSecPtrHashMapGetSize(&map) != 1024) {
        testLog("Error: unexpected hash map size after growth, got=" XMLSEC_SIZE_FMT
            " expected=1024\n", xmlSecPtrHashMapGetSize(&map));
        goto done;
    }
    if((map.size == 0) || (map.size < (map.count * 2))) {
        testLog("Error: unexpected hash table capacity after growth, size=" XMLSEC_SIZE_FMT
            " count=" XMLSEC_SIZE_FMT "\n", map.size, map.count);
        goto done;
    }
    for(ii = 0; ii < 1024; ++ii) {
        if(xmlSecPtrHashMapGet(&map, (xmlSecPtr)&keys[ii]) != (xmlSecPtr)&values[ii]) {
            testLog("Error: xmlSecPtrHashMapGet missed a key after growth\n");
            goto done;
        }
    }

    xmlSecPtrHashMapFinalize(&map);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashMapFinalize(&map);
    testFinishedFailure();
}

static void
test_ptr_hash_map_finalize_resets(void) {
    xmlSecPtrHashMap map;
    int key = 42;
    int value = 1;

    memset(&map, 0, sizeof(map));

    testStart("xmlSecPtrHashMapFinalize resets and the map can be reused");

    if(xmlSecPtrHashMapInitialize(&map) < 0) {
        testLog("Error: xmlSecPtrHashMapInitialize failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&key, (xmlSecPtr)&value) != 1) {
        testLog("Error: xmlSecPtrHashMapSet failed\n");
        goto done;
    }
    xmlSecPtrHashMapFinalize(&map);
    if((map.entries != NULL) || (map.size != 0) || (map.count != 0) ||
       (xmlSecPtrHashMapGetSize(&map) != 0)) {
        testLog("Error: xmlSecPtrHashMapFinalize did not reset the hash map\n");
        testFinishedFailure();
        return;
    }

    if(xmlSecPtrHashMapInitialize(&map) < 0) {
        testLog("Error: re-initializing a finalized hash map failed\n");
        goto done;
    }
    if((xmlSecPtrHashMapSet(&map, (xmlSecPtr)&key, (xmlSecPtr)&value) != 1) ||
       (xmlSecPtrHashMapGet(&map, (xmlSecPtr)&key) != (xmlSecPtr)&value)) {
        testLog("Error: a re-initialized hash map did not record the added pair\n");
        goto done;
    }

    xmlSecPtrHashMapFinalize(&map);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashMapFinalize(&map);
    testFinishedFailure();
}

static void
test_ptr_hash_map_is_empty(void) {
    xmlSecPtrHashMap map;
    int key = 42;
    int value = 1;

    memset(&map, 0, sizeof(map));

    testStart("xmlSecPtrHashMapIsEmpty");

    if(xmlSecPtrHashMapIsEmpty(NULL) != 1) {
        testLog("Error: a NULL hash map should be considered empty\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashMapIsEmpty(&map) != 1) {
        testLog("Error: a zeroed hash map should be empty\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashMapInitialize(&map) < 0) {
        testLog("Error: xmlSecPtrHashMapInitialize failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashMapIsEmpty(&map) != 1) {
        testLog("Error: a newly initialized hash map should be empty\n");
        xmlSecPtrHashMapFinalize(&map);
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&key, (xmlSecPtr)&value) < 0) {
        testLog("Error: xmlSecPtrHashMapSet failed\n");
        xmlSecPtrHashMapFinalize(&map);
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashMapIsEmpty(&map) != 0) {
        testLog("Error: a hash map holding a pair should not be empty\n");
        xmlSecPtrHashMapFinalize(&map);
        testFinishedFailure();
        return;
    }
    xmlSecPtrHashMapFinalize(&map);
    if(xmlSecPtrHashMapIsEmpty(&map) != 1) {
        testLog("Error: a finalized hash map should be empty\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_ptr_hash_map_duplicate(void) {
    xmlSecPtrHashMapPtr map = NULL;
    xmlSecPtrHashMapPtr copy = NULL;
    int keys[3] = { 1, 2, 3 };
    int values[3] = { 10, 20, 30 };
    int absentKey = 4;
    int ii;

    testStart("xmlSecPtrHashMapDuplicate");

    if(xmlSecPtrHashMapDuplicate(NULL) != NULL) {
        testLog("Error: duplicating a NULL hash map should return NULL\n");
        testFinishedFailure();
        return;
    }

    map = xmlSecPtrHashMapCreate();
    if(map == NULL) {
        testLog("Error: xmlSecPtrHashMapCreate failed\n");
        testFinishedFailure();
        return;
    }
    copy = xmlSecPtrHashMapDuplicate(map);
    if(copy == NULL) {
        testLog("Error: duplicating an empty hash map should return a new empty hash map\n");
        xmlSecPtrHashMapDestroy(map);
        testFinishedFailure();
        return;
    }
    if((xmlSecPtrHashMapIsEmpty(copy) != 1) || (xmlSecPtrHashMapGetSize(copy) != 0)) {
        testLog("Error: the duplicate of an empty hash map should be empty\n");
        xmlSecPtrHashMapDestroy(copy);
        xmlSecPtrHashMapDestroy(map);
        testFinishedFailure();
        return;
    }
    xmlSecPtrHashMapDestroy(copy);
    copy = NULL;

    for(ii = 0; ii < 3; ++ii) {
        if(xmlSecPtrHashMapSet(map, (xmlSecPtr)&keys[ii], (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: failed to add pairs to the hash map\n");
            xmlSecPtrHashMapDestroy(map);
            testFinishedFailure();
            return;
        }
    }
    copy = xmlSecPtrHashMapDuplicate(map);
    if(copy == NULL) {
        testLog("Error: xmlSecPtrHashMapDuplicate failed\n");
        xmlSecPtrHashMapDestroy(map);
        testFinishedFailure();
        return;
    }
    for(ii = 0; ii < 3; ++ii) {
        if(xmlSecPtrHashMapGet(copy, (xmlSecPtr)&keys[ii]) != (xmlSecPtr)&values[ii]) {
            testLog("Error: the duplicate should hold exactly the source pairs\n");
            xmlSecPtrHashMapDestroy(copy);
            xmlSecPtrHashMapDestroy(map);
            testFinishedFailure();
            return;
        }
    }
    if(xmlSecPtrHashMapGet(copy, (xmlSecPtr)&absentKey) != NULL ||
       (xmlSecPtrHashMapGetSize(copy) != 3)) {
        testLog("Error: the duplicate should hold exactly the source pairs\n");
        xmlSecPtrHashMapDestroy(copy);
        xmlSecPtrHashMapDestroy(map);
        testFinishedFailure();
        return;
    }

    /* the duplicate is independent: destroying the source keeps the copy */
    xmlSecPtrHashMapDestroy(map);
    if((xmlSecPtrHashMapGetSize(copy) != 3) ||
       (xmlSecPtrHashMapGet(copy, (xmlSecPtr)&keys[1]) != (xmlSecPtr)&values[1])) {
        testLog("Error: the duplicate should survive destroying the source\n");
        xmlSecPtrHashMapDestroy(copy);
        testFinishedFailure();
        return;
    }
    xmlSecPtrHashMapDestroy(copy);
    testFinishedSuccess();
}

static void
test_ptr_hash_map_custom_callbacks(void) {
    xmlSecPtrHashMap map;
    int keys[16];
    int values[16];
    int ii;

    memset(&map, 0, sizeof(map));
    for(ii = 0; ii < 16; ++ii) {
        keys[ii] = ii;
        values[ii] = ii;
    }

    testStart("xmlSecPtrHashMap custom hash/equal callbacks (by value, constant hash)");

    if(xmlSecPtrHashMapInitializeEx(&map, test_ptr_hash_map_constant_hash, test_ptr_hash_map_value_equal, 0) < 0) {
        testLog("Error: xmlSecPtrHashMapInitializeEx with custom callbacks failed\n");
        testFinishedFailure();
        return;
    }
    if((map.hashFunc != test_ptr_hash_map_constant_hash) ||
       (map.equalFunc != test_ptr_hash_map_value_equal)) {
        testLog("Error: xmlSecPtrHashMapInitializeEx did not save the custom callbacks\n");
        goto done;
    }
    /* all entries share one bucket: probing must still find them, and
     * equality is by value, not by pointer identity */
    for(ii = 0; ii < 16; ++ii) {
        if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&keys[ii], (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: custom-callback Set did not report a new key\n");
            goto done;
        }
    }
    if(xmlSecPtrHashMapGetSize(&map) != 16) {
        testLog("Error: unexpected custom-callback hash map size, got=" XMLSEC_SIZE_FMT
            " expected=16\n", xmlSecPtrHashMapGetSize(&map));
        goto done;
    }
    for(ii = 0; ii < 16; ++ii) {
        if(xmlSecPtrHashMapGet(&map, (xmlSecPtr)&keys[ii]) != (xmlSecPtr)&values[ii]) {
            testLog("Error: custom-callback Get missed an added pair\n");
            goto done;
        }
    }
    /* a distinct pointer holding an already added value is the same key:
     * it replaces the value instead of adding a second entry */
    {
        int duplicateKey = 7;
        int absentKey = 100;
        int replacement = 77;
        if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&duplicateKey, (xmlSecPtr)&replacement) != 0) {
            testLog("Error: custom-callback Set did not report an existing value key\n");
            goto done;
        }
        if((xmlSecPtrHashMapGetSize(&map) != 16) ||
           (xmlSecPtrHashMapGet(&map, (xmlSecPtr)&keys[7]) != (xmlSecPtr)&replacement) ||
           (xmlSecPtrHashMapGet(&map, (xmlSecPtr)&duplicateKey) != (xmlSecPtr)&replacement) ||
           (xmlSecPtrHashMapGet(&map, (xmlSecPtr)&absentKey) != NULL)) {
            testLog("Error: custom-callback map did not match by value\n");
            goto done;
        }
    }

    xmlSecPtrHashMapFinalize(&map);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashMapFinalize(&map);
    testFinishedFailure();
}

static void
test_ptr_hash_map_callbacks_saved(void) {
    xmlSecPtrHashMap map;
    xmlSecPtrHashMapPtr created = NULL;
    xmlSecPtrHashMapPtr copy = NULL;
    int key = 42;
    int value = 1;

    memset(&map, 0, sizeof(map));

    testStart("xmlSecPtrHashMap Create/Initialize/Duplicate save hash/equal callbacks");

    /* NULL callbacks select the defaults and are stored as the
     * default pointer hash / identity check, not as NULL */
    if(xmlSecPtrHashMapInitialize(&map) < 0) {
        testLog("Error: xmlSecPtrHashMapInitialize failed\n");
        testFinishedFailure();
        return;
    }
    if((map.hashFunc == NULL) || (map.equalFunc == NULL)) {
        testLog("Error: NULL callbacks were not replaced by the defaults\n");
        goto done;
    }
    if((xmlSecPtrHashMapSet(&map, (xmlSecPtr)&key, (xmlSecPtr)&value) != 1) ||
       (xmlSecPtrHashMapGet(&map, (xmlSecPtr)&key) != (xmlSecPtr)&value)) {
        testLog("Error: a NULL-callback (default) map did not record the added pair\n");
        goto done;
    }

    created = xmlSecPtrHashMapCreateEx(test_ptr_hash_map_value_hash, test_ptr_hash_map_value_equal, 0);
    if(created == NULL) {
        testLog("Error: xmlSecPtrHashMapCreateEx with custom callbacks failed\n");
        goto done;
    }
    if((created->hashFunc != test_ptr_hash_map_value_hash) ||
       (created->equalFunc != test_ptr_hash_map_value_equal)) {
        testLog("Error: xmlSecPtrHashMapCreateEx did not save the custom callbacks\n");
        goto done;
    }
    if(xmlSecPtrHashMapSet(created, (xmlSecPtr)&key, (xmlSecPtr)&value) != 1) {
        testLog("Error: failed to add a pair to the created custom-callback map\n");
        goto done;
    }
    copy = xmlSecPtrHashMapDuplicate(created);
    if(copy == NULL) {
        testLog("Error: xmlSecPtrHashMapDuplicate of a custom-callback map failed\n");
        goto done;
    }
    if((copy->hashFunc != test_ptr_hash_map_value_hash) ||
       (copy->equalFunc != test_ptr_hash_map_value_equal) ||
       (xmlSecPtrHashMapGet(copy, (xmlSecPtr)&key) != (xmlSecPtr)&value)) {
        testLog("Error: the duplicate did not preserve callbacks or pairs\n");
        goto done;
    }
    xmlSecPtrHashMapDestroy(copy);
    xmlSecPtrHashMapDestroy(created);
    xmlSecPtrHashMapFinalize(&map);
    testFinishedSuccess();
    return;

done:
    if(copy != NULL) {
        xmlSecPtrHashMapDestroy(copy);
    }
    if(created != NULL) {
        xmlSecPtrHashMapDestroy(created);
    }
    xmlSecPtrHashMapFinalize(&map);
    testFinishedFailure();
}

static void
test_ptr_hash_map_multi_set_appends(void) {
    xmlSecPtrHashMap map;
    int key = 42;
    int values[3] = { 10, 20, 30 };
    xmlSecPtr got;
    int ii;

    memset(&map, 0, sizeof(map));

    testStart("xmlSecPtrHashMap multi-value flag: Set appends, GetAll returns all values, Get returns one value");

    if(xmlSecPtrHashMapInitializeEx(&map, NULL, NULL, XMLSEC_PTR_HASH_MAP_FLAGS_MULTI) < 0) {
        testLog("Error: xmlSecPtrHashMapInitialize with the multi-value flag failed\n");
        testFinishedFailure();
        return;
    }
    if(map.flags != XMLSEC_PTR_HASH_MAP_FLAGS_MULTI) {
        testLog("Error: xmlSecPtrHashMapInitialize did not save the multi-value flag\n");
        goto done;
    }
    /* setting the same key several times must keep every value instead
     * of replacing the previous one */
    for(ii = 0; ii < 3; ++ii) {
        if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&key, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: multi-value xmlSecPtrHashMapSet did not report an added value\n");
            goto done;
        }
    }
    if(xmlSecPtrHashMapGetSize(&map) != 3) {
        testLog("Error: multi-value map should hold three pairs, got size="
            XMLSEC_SIZE_FMT "\n", xmlSecPtrHashMapGetSize(&map));
        goto done;
    }
    /* Get on a multi-value map returns one of the stored values */
    got = xmlSecPtrHashMapGet(&map, (xmlSecPtr)&key);
    if((got != (xmlSecPtr)&values[0]) && (got != (xmlSecPtr)&values[1]) &&
       (got != (xmlSecPtr)&values[2])) {
        testLog("Error: multi-value xmlSecPtrHashMapGet should return one of the stored values\n");
        goto done;
    }
    /* GetAll returns every value stored for the key */
    if(!test_ptr_hash_map_get_all_matches_ints(&map, (xmlSecPtr)&key, values, 3)) {
        testLog("Error: multi-value xmlSecPtrHashMapGetMulti did not return all values\n");
        goto done;
    }
    if(xmlSecPtrHashMapContains(&map, (xmlSecPtr)&key) != 1) {
        testLog("Error: multi-value xmlSecPtrHashMapContains missed the key\n");
        goto done;
    }
    /* adding a value that is already stored for the key is a no-op */
    if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&key, (xmlSecPtr)&values[1]) != 0) {
        testLog("Error: multi-value xmlSecPtrHashMapSet did not report a duplicate value\n");
        goto done;
    }
    if(xmlSecPtrHashMapGetSize(&map) != 3) {
        testLog("Error: a duplicate value changed the size\n");
        goto done;
    }

    xmlSecPtrHashMapFinalize(&map);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashMapFinalize(&map);
    testFinishedFailure();
}

static void
test_ptr_hash_map_multi_distinct_keys(void) {
    xmlSecPtrHashMap map;
    int keys[2] = { 1, 2 };
    /* keys[0] gets values[0..1], keys[1] gets values[2..4] */
    int values[5] = { 10, 11, 20, 21, 22 };

    memset(&map, 0, sizeof(map));

    testStart("xmlSecPtrHashMap multi-value flag: several keys with several values");

    if(xmlSecPtrHashMapInitializeEx(&map, NULL, NULL, XMLSEC_PTR_HASH_MAP_FLAGS_MULTI) < 0) {
        testLog("Error: xmlSecPtrHashMapInitialize with the multi-value flag failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&keys[0], (xmlSecPtr)&values[0]) != 1 ||
       xmlSecPtrHashMapSet(&map, (xmlSecPtr)&keys[0], (xmlSecPtr)&values[1]) != 1 ||
       xmlSecPtrHashMapSet(&map, (xmlSecPtr)&keys[1], (xmlSecPtr)&values[2]) != 1 ||
       xmlSecPtrHashMapSet(&map, (xmlSecPtr)&keys[1], (xmlSecPtr)&values[3]) != 1 ||
       xmlSecPtrHashMapSet(&map, (xmlSecPtr)&keys[1], (xmlSecPtr)&values[4]) != 1) {
        testLog("Error: multi-value xmlSecPtrHashMapSet failed\n");
        goto done;
    }
    if(xmlSecPtrHashMapGetSize(&map) != 5) {
        testLog("Error: expected five pairs, got size=" XMLSEC_SIZE_FMT "\n",
            xmlSecPtrHashMapGetSize(&map));
        goto done;
    }
    /* each key returns its own values */
    if(!test_ptr_hash_map_get_all_matches_ints(&map, (xmlSecPtr)&keys[0], &values[0], 2)) {
        testLog("Error: multi-value xmlSecPtrHashMapGetMulti missed values of keys[0]\n");
        goto done;
    }
    if(!test_ptr_hash_map_get_all_matches_ints(&map, (xmlSecPtr)&keys[1], &values[2], 3)) {
        testLog("Error: multi-value xmlSecPtrHashMapGetMulti missed values of keys[1]\n");
        goto done;
    }
    /* Get returns one of the values stored for each key */
    if((xmlSecPtrHashMapGet(&map, (xmlSecPtr)&keys[0]) != (xmlSecPtr)&values[0]) &&
       (xmlSecPtrHashMapGet(&map, (xmlSecPtr)&keys[0]) != (xmlSecPtr)&values[1])) {
        testLog("Error: multi-value xmlSecPtrHashMapGet for keys[0] should return one of its values\n");
        goto done;
    }
    if((xmlSecPtrHashMapGet(&map, (xmlSecPtr)&keys[1]) != (xmlSecPtr)&values[2]) &&
       (xmlSecPtrHashMapGet(&map, (xmlSecPtr)&keys[1]) != (xmlSecPtr)&values[3]) &&
       (xmlSecPtrHashMapGet(&map, (xmlSecPtr)&keys[1]) != (xmlSecPtr)&values[4])) {
        testLog("Error: multi-value xmlSecPtrHashMapGet for keys[1] should return one of its values\n");
        goto done;
    }

    xmlSecPtrHashMapFinalize(&map);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashMapFinalize(&map);
    testFinishedFailure();
}

static void
test_ptr_hash_map_multi_flags_preserved(void) {
    xmlSecPtrHashMap map;
    xmlSecPtrHashMapPtr created = NULL;
    xmlSecPtrHashMapPtr copy = NULL;
    int key = 42;
    int values[2] = { 10, 20 };

    memset(&map, 0, sizeof(map));

    testStart("xmlSecPtrHashMap Create/Initialize/Duplicate preserve the multi-value flag");

    if(xmlSecPtrHashMapInitializeEx(&map, NULL, NULL, XMLSEC_PTR_HASH_MAP_FLAGS_MULTI) < 0) {
        testLog("Error: xmlSecPtrHashMapInitialize with the multi-value flag failed\n");
        testFinishedFailure();
        return;
    }
    if((xmlSecPtrHashMapSet(&map, (xmlSecPtr)&key, (xmlSecPtr)&values[0]) != 1) ||
       (xmlSecPtrHashMapSet(&map, (xmlSecPtr)&key, (xmlSecPtr)&values[1]) != 1) ||
       (xmlSecPtrHashMapGetSize(&map) != 2)) {
        testLog("Error: an initialized multi-value map did not append values\n");
        goto done;
    }

    created = xmlSecPtrHashMapCreateEx(NULL, NULL, XMLSEC_PTR_HASH_MAP_FLAGS_MULTI);
    if(created == NULL) {
        testLog("Error: xmlSecPtrHashMapCreate with the multi-value flag failed\n");
        goto done;
    }
    if(created->flags != XMLSEC_PTR_HASH_MAP_FLAGS_MULTI) {
        testLog("Error: xmlSecPtrHashMapCreate did not save the multi-value flag\n");
        goto done;
    }
    if((xmlSecPtrHashMapSet(created, (xmlSecPtr)&key, (xmlSecPtr)&values[0]) != 1) ||
       (xmlSecPtrHashMapSet(created, (xmlSecPtr)&key, (xmlSecPtr)&values[1]) != 1)) {
        testLog("Error: a created multi-value map did not append values\n");
        goto done;
    }
    copy = xmlSecPtrHashMapDuplicate(created);
    if(copy == NULL) {
        testLog("Error: xmlSecPtrHashMapDuplicate of a multi-value map failed\n");
        goto done;
    }
    if((copy->flags != XMLSEC_PTR_HASH_MAP_FLAGS_MULTI) ||
       (xmlSecPtrHashMapGetSize(copy) != 2) ||
       !test_ptr_hash_map_get_all_matches_ints(copy, (xmlSecPtr)&key, values, 2)) {
        testLog("Error: the duplicate did not preserve the multi-value flag or pairs\n");
        goto done;
    }
    /* the duplicate is independent: destroying the source keeps the copy */
    xmlSecPtrHashMapDestroy(created);
    if((xmlSecPtrHashMapGetSize(copy) != 2) ||
       !test_ptr_hash_map_get_all_matches_ints(copy, (xmlSecPtr)&key, values, 2)) {
        testLog("Error: the multi-value duplicate did not survive destroying the source\n");
        xmlSecPtrHashMapDestroy(copy);
        xmlSecPtrHashMapFinalize(&map);
        testFinishedFailure();
        return;
    }
    xmlSecPtrHashMapDestroy(copy);
    xmlSecPtrHashMapFinalize(&map);
    testFinishedSuccess();
    return;

done:
    if(copy != NULL) {
        xmlSecPtrHashMapDestroy(copy);
    }
    if(created != NULL) {
        xmlSecPtrHashMapDestroy(created);
    }
    xmlSecPtrHashMapFinalize(&map);
    testFinishedFailure();
}

static void
test_ptr_hash_map_multi_many_values_one_key(void) {
    xmlSecPtrHashMap map;
    int key = 42;
    int values[200];
    xmlSecPtr got;
    int ii;

    memset(&map, 0, sizeof(map));
    for(ii = 0; ii < 200; ++ii) {
        values[ii] = ii;
    }

    testStart("xmlSecPtrHashMap multi-value flag: many values for one key grow the table by pairs");

    if(xmlSecPtrHashMapInitializeEx(&map, NULL, NULL, XMLSEC_PTR_HASH_MAP_FLAGS_MULTI) < 0) {
        testLog("Error: xmlSecPtrHashMapInitialize with the multi-value flag failed\n");
        testFinishedFailure();
        return;
    }
    for(ii = 0; ii < 200; ++ii) {
        if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&key, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: multi-value xmlSecPtrHashMapSet failed for value %d\n", ii);
            goto done;
        }
    }
    /* every pair occupies its own slot, so 200 pairs for one key
     * grow the table like 200 distinct keys would */
    if((map.size == 0) ||
       (map.size < (map.count * 2)) || (map.count != 200) ||
       (xmlSecPtrHashMapGetSize(&map) != 200)) {
        testLog("Error: unexpected state after adding 200 values to one key, "
            "size=" XMLSEC_SIZE_FMT " count=" XMLSEC_SIZE_FMT "\n",
            map.size, map.count);
        goto done;
    }
    /* GetAll returns every stored value (growth may reorder the pairs
     * within the probe chain) */
    if(!test_ptr_hash_map_get_all_matches_ints(&map, (xmlSecPtr)&key, values, 200)) {
        testLog("Error: multi-value xmlSecPtrHashMapGetMulti did not return all 200 values\n");
        goto done;
    }
    /* Get returns one of the stored values */
    got = xmlSecPtrHashMapGet(&map, (xmlSecPtr)&key);
    for(ii = 0; ii < 200; ++ii) {
        if(got == (xmlSecPtr)&values[ii]) {
            break;
        }
    }
    if((got == NULL) || (ii >= 200)) {
        testLog("Error: multi-value xmlSecPtrHashMapGet should return one of the stored values\n");
        goto done;
    }

    xmlSecPtrHashMapFinalize(&map);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashMapFinalize(&map);
    testFinishedFailure();
}

static void
test_ptr_hash_map_multi_custom_callbacks(void) {
    xmlSecPtrHashMap map;
    int key = 7;
    int duplicateKey = 7; /* same value as key, distinct pointer */
    int values[2] = { 10, 20 };
    int otherKey = 8;

    memset(&map, 0, sizeof(map));

    testStart("xmlSecPtrHashMap multi-value flag with custom hash/equal callbacks");

    if(xmlSecPtrHashMapInitializeEx(&map, test_ptr_hash_map_constant_hash,
                                  test_ptr_hash_map_value_equal, XMLSEC_PTR_HASH_MAP_FLAGS_MULTI) < 0) {
        testLog("Error: xmlSecPtrHashMapInitializeEx with custom callbacks failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&key, (xmlSecPtr)&values[0]) != 1) {
        testLog("Error: multi-value xmlSecPtrHashMapSet failed\n");
        goto done;
    }
    /* a distinct pointer holding the same key value appends to the
     * same entry instead of creating a second key */
    if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&duplicateKey, (xmlSecPtr)&values[1]) != 1) {
        testLog("Error: multi-value xmlSecPtrHashMapSet by equal key value did not append\n");
        goto done;
    }
    if((xmlSecPtrHashMapGetSize(&map) != 2) ||
       !test_ptr_hash_map_get_all_matches_ints(&map, (xmlSecPtr)&key, values, 2) ||
       !test_ptr_hash_map_get_all_matches_ints(&map, (xmlSecPtr)&duplicateKey, values, 2)) {
        testLog("Error: multi-value map did not match keys by value\n");
        goto done;
    }
    if(!test_ptr_hash_map_get_all_matches_ints(&map, (xmlSecPtr)&otherKey, NULL, 0)) {
        testLog("Error: multi-value map reported a key that was never set\n");
        goto done;
    }
    /* Get returns one of the stored values for an equal key, and
     * NULL for an absent key */
    if((xmlSecPtrHashMapGet(&map, (xmlSecPtr)&key) != (xmlSecPtr)&values[0]) &&
       (xmlSecPtrHashMapGet(&map, (xmlSecPtr)&key) != (xmlSecPtr)&values[1])) {
        testLog("Error: multi-value xmlSecPtrHashMapGet should return one of the stored values\n");
        goto done;
    }
    if((xmlSecPtrHashMapGet(&map, (xmlSecPtr)&duplicateKey) != (xmlSecPtr)&values[0]) &&
       (xmlSecPtrHashMapGet(&map, (xmlSecPtr)&duplicateKey) != (xmlSecPtr)&values[1])) {
        testLog("Error: multi-value xmlSecPtrHashMapGet by equal key value should return one of the stored values\n");
        goto done;
    }
    if(xmlSecPtrHashMapGet(&map, (xmlSecPtr)&otherKey) != NULL) {
        testLog("Error: multi-value xmlSecPtrHashMapGet for an absent key should return NULL\n");
        goto done;
    }

    xmlSecPtrHashMapFinalize(&map);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashMapFinalize(&map);
    testFinishedFailure();
}

static void
test_ptr_hash_map_get_all_callback(void) {
    xmlSecPtrHashMap map;
    int key = 42;
    int absentKey = 99;
    int values[3] = { 10, 20, 30 };
    xmlSecSize calls;
    int ii;

    memset(&map, 0, sizeof(map));

    testStart("xmlSecPtrHashMapGetMulti callback iteration, early stop, and error");

    if(xmlSecPtrHashMapInitializeEx(&map, NULL, NULL, XMLSEC_PTR_HASH_MAP_FLAGS_MULTI) < 0) {
        testLog("Error: xmlSecPtrHashMapInitializeEx with the multi-value flag failed\n");
        testFinishedFailure();
        return;
    }
    for(ii = 0; ii < 3; ++ii) {
        if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&key, (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: multi-value xmlSecPtrHashMapSet failed\n");
            goto done;
        }
    }
    /* stopping after the first value visits exactly one value but
     * still reports the key as present */
    calls = 0;
    if(xmlSecPtrHashMapGetMulti(&map, (xmlSecPtr)&key, test_ptr_hash_map_stop_value, (xmlSecPtr)&calls) != 1 ||
       (calls != 1)) {
        testLog("Error: xmlSecPtrHashMapGetMulti early stop should return 1 after one call, got calls="
            XMLSEC_SIZE_FMT "\n", calls);
        goto done;
    }
    /* a negative callback return stops iteration with an error */
    calls = 0;
    if(xmlSecPtrHashMapGetMulti(&map, (xmlSecPtr)&key, test_ptr_hash_map_error_value, (xmlSecPtr)&calls) != -1 ||
       (calls != 1)) {
        testLog("Error: xmlSecPtrHashMapGetMulti callback error should return -1 after one call, got calls="
            XMLSEC_SIZE_FMT "\n", calls);
        goto done;
    }
    /* an invalid positive callback return is an error */
    calls = 0;
    if(xmlSecPtrHashMapGetMulti(&map, (xmlSecPtr)&key, test_ptr_hash_map_invalid_value, (xmlSecPtr)&calls) != -1 ||
       (calls != 1)) {
        testLog("Error: xmlSecPtrHashMapGetMulti callback invalid return should return -1 after one call, got calls="
            XMLSEC_SIZE_FMT "\n", calls);
        goto done;
    }
    /* an absent key never invokes the callback and returns 0 */
    calls = 0;
    if(xmlSecPtrHashMapGetMulti(&map, (xmlSecPtr)&absentKey, test_ptr_hash_map_count_value, (xmlSecPtr)&calls) != 0 ||
       (calls != 0)) {
        testLog("Error: xmlSecPtrHashMapGetMulti on an absent key should return 0 without invoking the callback\n");
        goto done;
    }
    /* a full iteration visits every value exactly once */
    calls = 0;
    if(xmlSecPtrHashMapGetMulti(&map, (xmlSecPtr)&key, test_ptr_hash_map_count_value, (xmlSecPtr)&calls) != 1 ||
       (calls != 3)) {
        testLog("Error: xmlSecPtrHashMapGetMulti should visit all 3 values, got calls=" XMLSEC_SIZE_FMT "\n", calls);
        goto done;
    }

    xmlSecPtrHashMapFinalize(&map);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashMapFinalize(&map);
    testFinishedFailure();
}

static void
test_hash_map_reset_default_alloc_mode(void) {
    /* restore the library-wide default so subsequent tests are unaffected */
    xmlSecAllocModeSetDefault(xmlSecAllocModeOneAndHalf);
}

static void
test_ptr_hash_map_alloc_mode_one_and_half(void) {
    xmlSecPtrHashMap map;
    int keys[XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA + 1];
    int values[XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA + 1];
    int ii;

    memset(&map, 0, sizeof(map));
    for(ii = 0; ii < XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA + 1; ++ii) {
        keys[ii] = ii;
        values[ii] = ii;
    }

    testStart("xmlSecPtrHashMap xmlSecAllocModeOneAndHalf grows the table");
    test_hash_map_reset_default_alloc_mode();

    if(xmlSecPtrHashMapInitializeEx(&map, NULL, NULL, 0) < 0) {
        testLog("Error: xmlSecPtrHashMapInitializeEx failed\n");
        testFinishedFailure();
        return;
    }
    if(map.allocMode != xmlSecAllocModeOneAndHalf) {
        testLog("Error: xmlSecPtrHashMapInitializeEx did not capture the project-wide default xmlSecAllocModeOneAndHalf alloc mode\n");
        goto done;
    }

    /* fill the initial table to the 50% load threshold */
    for(ii = 0; ii < XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2; ++ii) {
        if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&keys[ii], (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashMapSet failed\n");
            goto done;
        }
    }
    if(map.size != XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA) {
        testLog("Error: unexpected table size before growth, size=" XMLSEC_SIZE_FMT "\n", map.size);
        goto done;
    }
    /* the fixed size delta dominates the 1.5x growth while size / 2 <= delta,
     * so the next pair grows the table from XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA to
     * 2 * XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA */
    if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&keys[XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2],
                           (xmlSecPtr)&values[XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2]) != 1) {
        testLog("Error: xmlSecPtrHashMapSet failed at the load threshold\n");
        goto done;
    }
    if(map.size != (2 * XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA)) {
        testLog("Error: expected the growth to size=" XMLSEC_SIZE_FMT ", got size=" XMLSEC_SIZE_FMT "\n",
            2 * (xmlSecSize)XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA, map.size);
        goto done;
    }
    for(ii = 0; ii < XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2 + 1; ++ii) {
        if(xmlSecPtrHashMapGet(&map, (xmlSecPtr)&keys[ii]) != (xmlSecPtr)&values[ii]) {
            testLog("Error: xmlSecPtrHashMapGet missed a pair after growth\n");
            goto done;
        }
    }
    /* 2 * XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA slots hold up to
     * XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA pairs at the 50% load threshold */
    for(ii = XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2 + 1; ii < XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA; ++ii) {
        if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&keys[ii], (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashMapSet failed below the load threshold\n");
            goto done;
        }
    }
    if((map.size != (2 * XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA)) ||
       (map.count != XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA)) {
        testLog("Error: unexpected table after filling it to the load threshold, "
            "size=" XMLSEC_SIZE_FMT " count=" XMLSEC_SIZE_FMT "\n", map.size, map.count);
        goto done;
    }
    /* replacing a value at the threshold must not grow the table */
    if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&keys[0], (xmlSecPtr)&values[0]) != 0) {
        testLog("Error: replacing a value at the load threshold should return 0\n");
        goto done;
    }
    if(map.size != (2 * XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA)) {
        testLog("Error: replacing a value grew the table\n");
        goto done;
    }
    /* once size / 2 reaches the delta the growth is a clean 1.5x:
     * 2 * XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA -> 3 * XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA */
    if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&keys[XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA],
                           (xmlSecPtr)&values[XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA]) != 1) {
        testLog("Error: xmlSecPtrHashMapSet failed at the second load threshold\n");
        goto done;
    }
    if((map.size != (3 * XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA)) ||
       (map.count != (XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA + 1))) {
        testLog("Error: expected the second growth to size=" XMLSEC_SIZE_FMT ", got size=" XMLSEC_SIZE_FMT
            " count=" XMLSEC_SIZE_FMT "\n",
            3 * (xmlSecSize)XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA, map.size, map.count);
        goto done;
    }
    for(ii = 0; ii < XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA + 1; ++ii) {
        if(xmlSecPtrHashMapGet(&map, (xmlSecPtr)&keys[ii]) != (xmlSecPtr)&values[ii]) {
            testLog("Error: xmlSecPtrHashMapGet missed a pair after second growth\n");
            goto done;
        }
    }

    xmlSecPtrHashMapFinalize(&map);
    test_hash_map_reset_default_alloc_mode();
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashMapFinalize(&map);
    test_hash_map_reset_default_alloc_mode();
    testFinishedFailure();
}

static void
test_ptr_hash_map_alloc_mode_double(void) {
    xmlSecPtrHashMap map;
    xmlSecPtrHashMapPtr newMap;
    int keys[XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2 + 1];
    int values[XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2 + 1];
    int ii;

    memset(&map, 0, sizeof(map));
    for(ii = 0; ii < XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2 + 1; ++ii) {
        keys[ii] = ii;
        values[ii] = ii;
    }

    testStart("xmlSecPtrHashMap xmlSecAllocModeDouble grows the table by 2x");

    if(xmlSecPtrHashMapInitialize(&map) < 0) {
        testLog("Error: xmlSecPtrHashMapInitialize failed\n");
        testFinishedFailure();
        return;
    }
    map.allocMode = xmlSecAllocModeDouble;

    /* XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2 pairs fill the initial
     * XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA-slot table to the 50% load threshold */
    for(ii = 0; ii < XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2; ++ii) {
        if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&keys[ii], (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashMapSet failed\n");
            goto done;
        }
    }
    /* the next pair grows the table by 2x, not 1.5x:
     * XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA -> 2 * XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA */
    if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&keys[XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2],
                           (xmlSecPtr)&values[XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2]) != 1) {
        testLog("Error: xmlSecPtrHashMapSet failed at the load threshold\n");
        goto done;
    }
    if(map.size != (XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA * 2)) {
        testLog("Error: expected a 2x growth to size=" XMLSEC_SIZE_FMT ", got size=" XMLSEC_SIZE_FMT "\n",
            (xmlSecSize)XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA * 2, map.size);
        goto done;
    }
    for(ii = 0; ii < XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2 + 1; ++ii) {
        if(xmlSecPtrHashMapGet(&map, (xmlSecPtr)&keys[ii]) != (xmlSecPtr)&values[ii]) {
            testLog("Error: xmlSecPtrHashMapGet missed a pair after 2x growth\n");
            goto done;
        }
    }
    /* the duplicate must preserve the allocation mode */
    newMap = xmlSecPtrHashMapDuplicate(&map);
    if(newMap == NULL) {
        testLog("Error: xmlSecPtrHashMapDuplicate failed\n");
        goto done;
    }
    if((newMap->allocMode != xmlSecAllocModeDouble) ||
       (xmlSecPtrHashMapGetSize(newMap) != (XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2 + 1)) ||
       (xmlSecPtrHashMapGet(newMap, (xmlSecPtr)&keys[0]) != (xmlSecPtr)&values[0])) {
        testLog("Error: xmlSecPtrHashMapDuplicate did not preserve the allocation mode or the pairs\n");
        xmlSecPtrHashMapDestroy(newMap);
        goto done;
    }
    xmlSecPtrHashMapDestroy(newMap);

    xmlSecPtrHashMapFinalize(&map);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashMapFinalize(&map);
    testFinishedFailure();
}

static void
test_ptr_hash_map_alloc_mode_exact(void) {
    xmlSecPtrHashMap map;
    int keys[XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2 + 1];
    int values[XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2 + 1];
    int ii;

    memset(&map, 0, sizeof(map));
    for(ii = 0; ii < XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2 + 1; ++ii) {
        keys[ii] = ii;
        values[ii] = ii;
    }

    testStart("xmlSecPtrHashMap xmlSecAllocModeExact grows the table by a fixed delta");

    if(xmlSecPtrHashMapInitialize(&map) < 0) {
        testLog("Error: xmlSecPtrHashMapInitialize failed\n");
        testFinishedFailure();
        return;
    }
    map.allocMode = xmlSecAllocModeExact;

    /* XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2 pairs fill the initial
     * XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA-slot table to the 50% load threshold */
    for(ii = 0; ii < XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2; ++ii) {
        if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&keys[ii], (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashMapSet failed\n");
            goto done;
        }
    }
    /* the next pair grows the table by the fixed min delta:
     * XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA -> 2 * XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA */
    if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&keys[XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2],
                           (xmlSecPtr)&values[XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2]) != 1) {
        testLog("Error: xmlSecPtrHashMapSet failed at the load threshold\n");
        goto done;
    }
    if(map.size != (2 * XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA)) {
        testLog("Error: expected a fixed-delta growth to size=" XMLSEC_SIZE_FMT
            ", got size=" XMLSEC_SIZE_FMT "\n",
            2 * (xmlSecSize)XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA, map.size);
        goto done;
    }
    for(ii = 0; ii < XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2 + 1; ++ii) {
        if(xmlSecPtrHashMapGet(&map, (xmlSecPtr)&keys[ii]) != (xmlSecPtr)&values[ii]) {
            testLog("Error: xmlSecPtrHashMapGet missed a pair after the fixed-delta growth\n");
            goto done;
        }
    }

    xmlSecPtrHashMapFinalize(&map);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashMapFinalize(&map);
    testFinishedFailure();
}

static void
test_ptr_hash_map_invalid_alloc_mode(void) {
    xmlSecPtrHashMap map;
    int keys[XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2 + 1];
    int values[XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2 + 1];
    int ii;

    memset(&map, 0, sizeof(map));

    testStart("xmlSecPtrHashMapSet rejects an invalid allocation mode");

    if(xmlSecPtrHashMapInitialize(&map) < 0) {
        testLog("Error: xmlSecPtrHashMapInitialize failed\n");
        testFinishedFailure();
        return;
    }

    /* fill the table to the 50% load threshold with the valid default
     * allocation mode (the initial growth happens on the first set) */
    for(ii = 0; ii < XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2; ++ii) {
        if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&keys[ii], (xmlSecPtr)&values[ii]) != 1) {
            testLog("Error: xmlSecPtrHashMapSet failed\n");
            goto done;
        }
    }
    /* corrupt the allocation mode so that xmlSecPtrHashMapGrow must reject
     * it instead of silently picking a growth factor */
    map.allocMode = (xmlSecAllocMode)99;

    /* the next pair at the load threshold grows the table and must reject
     * the invalid allocation mode */
    if(xmlSecPtrHashMapSet(&map, (xmlSecPtr)&keys[XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2],
                           (xmlSecPtr)&values[XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2]) >= 0) {
        testLog("Error: xmlSecPtrHashMapSet succeeded with an invalid allocation mode\n");
        goto done;
    }
    if((map.count != (XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA / 2)) ||
       (map.size != XMLSEC_PTR_HASH_MAP_GROW_MIN_SIZE_DELTA)) {
        testLog("Error: the hash map was modified after the failed set\n");
        goto done;
    }

    xmlSecPtrHashMapFinalize(&map);
    testFinishedSuccess();
    return;

done:
    xmlSecPtrHashMapFinalize(&map);
    testFinishedFailure();
}

int
test_hash_map(void) {
    testGroupStart("hash map");

    test_ptr_hash_map_initialize_finalize();
    test_ptr_hash_map_initial_size_power_of_two();
    test_ptr_hash_map_create_destroy();
    test_ptr_hash_map_set_get_contains();
    test_ptr_hash_map_set_replaces_value();
    test_ptr_hash_map_set_at_load_threshold();
    test_ptr_hash_map_null_arguments();
    test_ptr_hash_map_finalize_then_reinitialize();
    test_ptr_hash_map_growth();
    test_ptr_hash_map_alloc_mode_one_and_half();
    test_ptr_hash_map_alloc_mode_double();
    test_ptr_hash_map_alloc_mode_exact();
    test_ptr_hash_map_invalid_alloc_mode();
    test_ptr_hash_map_finalize_resets();
    test_ptr_hash_map_is_empty();
    test_ptr_hash_map_duplicate();
    test_ptr_hash_map_custom_callbacks();
    test_ptr_hash_map_callbacks_saved();
    test_ptr_hash_map_multi_set_appends();
    test_ptr_hash_map_multi_distinct_keys();
    test_ptr_hash_map_multi_flags_preserved();
    test_ptr_hash_map_multi_many_values_one_key();
    test_ptr_hash_map_multi_custom_callbacks();
    test_ptr_hash_map_get_all_callback();

    return(testGroupFinished());
}
