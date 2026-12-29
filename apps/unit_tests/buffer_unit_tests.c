/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library buffer unit tests.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <libxml/tree.h>
#include <libxml/xmlIO.h>

/* must be included before any other xmlsec header */
#include "unit_tests.h"
#include <xmlsec/private/buffer.h>

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

static void
test_buffer_reset_default_alloc_mode(void) {
    /* restore the library-wide default so subsequent tests are unaffected */
    xmlSecAllocModeSetDefault(xmlSecAllocModeOneAndHalf);
}

static void
test_buffer_remove_temp_file(const char* tmpName) {
    if(remove(tmpName) != 0) {
        testLog("Error: failed to remove temp file '%s'\n", tmpName);
    }
}

/* ------------------------------------------------------------------ */
/* Individual test functions                                           */
/* ------------------------------------------------------------------ */
static void
test_buffer_default_alloc_mode(void) {
    xmlSecBufferPtr buf = NULL;
    xmlSecSize requestedSize;
    xmlSecSize expectedSize;
    xmlSecSize maxSize;

    testStart("xmlSecAllocModeSetDefault - exact mode");
    test_buffer_reset_default_alloc_mode();

    /* Switch to exact mode. */
    xmlSecAllocModeSetDefault(xmlSecAllocModeExact);

    /* Exact mode grows the buffer in fixed min delta steps (M =
     * XMLSEC_BUFFER_GROW_MIN_SIZE_DELTA): the capacity goes M, 2M, 3M ... until it
     * reaches the requested size. Request 4M + 1 so every step up to 4M
     * falls short and the buffer must grow one more step to 5M. */
    requestedSize = 4 * XMLSEC_BUFFER_GROW_MIN_SIZE_DELTA + 1;
    expectedSize = 5 * XMLSEC_BUFFER_GROW_MIN_SIZE_DELTA;

    buf = xmlSecBufferCreate(requestedSize);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate failed\n");
        goto done;
    }

    /* With exact mode the growth steps are exact multiples of the min delta,
     * so maxSize must be exactly expectedSize. Note: one-and-half mode would
     * stop earlier at 4.5M (18432) and double mode would overshoot to 8M
     * (32768), so a wrong mode cannot pass this check. */
    maxSize = xmlSecBufferGetMaxSize(buf);
    if(maxSize != expectedSize) {
        testLog("Error: maxSize=" XMLSEC_SIZE_FMT " expected " XMLSEC_SIZE_FMT "\n",
            maxSize, expectedSize);
        goto done;
    }

    xmlSecBufferDestroy(buf);
    buf = NULL;
    test_buffer_reset_default_alloc_mode();
    testFinishedSuccess();
    return;

done:
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
        buf = NULL;
    }
    test_buffer_reset_default_alloc_mode();
    testFinishedFailure();
}

static void
test_buffer_default_alloc_mode_one_and_half(void) {
    xmlSecBufferPtr buf = NULL;
    xmlSecSize requestedSize;
    xmlSecSize expectedSize;
    xmlSecSize maxSize;

    testStart("xmlSecAllocModeSetDefault - one-and-half mode");
    test_buffer_reset_default_alloc_mode();

    /* Switch to one-and-half mode. */
    xmlSecAllocModeSetDefault(xmlSecAllocModeOneAndHalf);

    /* One-and-half mode grows the buffer by size / 2 clamped to at least the
     * min delta (M = XMLSEC_BUFFER_GROW_MIN_SIZE_DELTA). The growth is iterative from 0:
     * M (the clamped half of 0), 2M (the clamped half of M), 3M (the half of
     * 2M) and 4.5M (the half of 3M), so a 4M request is met at 4.5M. */
    requestedSize = 4 * XMLSEC_BUFFER_GROW_MIN_SIZE_DELTA;
    expectedSize = (9 * XMLSEC_BUFFER_GROW_MIN_SIZE_DELTA) / 2;

    buf = xmlSecBufferCreate(requestedSize);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate failed\n");
        goto done;
    }

    /* With one-and-half mode maxSize must be exactly expectedSize; in exact
     * and double mode the same 4M request would be met exactly at 4M, so a
     * wrong mode cannot pass this check. */
    maxSize = xmlSecBufferGetMaxSize(buf);
    if(maxSize != expectedSize) {
        testLog("Error: maxSize=" XMLSEC_SIZE_FMT " expected " XMLSEC_SIZE_FMT "\n",
            maxSize, expectedSize);
        goto done;
    }

    xmlSecBufferDestroy(buf);
    buf = NULL;
    test_buffer_reset_default_alloc_mode();
    testFinishedSuccess();
    return;

done:
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
        buf = NULL;
    }
    test_buffer_reset_default_alloc_mode();
    testFinishedFailure();
}

static void
test_buffer_create_destroy(void) {
    xmlSecBufferPtr buf = NULL;

    testStart("xmlSecBufferCreate/xmlSecBufferDestroy");
    test_buffer_reset_default_alloc_mode();

    buf = xmlSecBufferCreate(64);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate(64) returned NULL\n");
        goto done;
    }

    /* freshly created buffer must be empty */
    if(xmlSecBufferGetSize(buf) != 0) {
        testLog("Error: new buffer size is " XMLSEC_SIZE_FMT " expected 0\n",
            xmlSecBufferGetSize(buf));
        goto done;
    }
    if(xmlSecBufferGetMaxSize(buf) < 64) {
        testLog("Error: new buffer maxSize=" XMLSEC_SIZE_FMT " expected >= 64\n",
            xmlSecBufferGetMaxSize(buf));
        goto done;
    }
    if(!xmlSecBufferIsEmpty(buf)) {
        testLog("Error: new buffer should be empty\n");
        goto done;
    }

    xmlSecBufferDestroy(buf);
    buf = NULL;
    testFinishedSuccess();
    return;

done:
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
        buf = NULL;
    }
    testFinishedFailure();
}

static void
test_buffer_create_zero_size(void) {
    xmlSecBufferPtr buf = NULL;

    testStart("xmlSecBufferCreate(0) - zero-size creation");

    buf = xmlSecBufferCreate(0);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate(0) returned NULL\n");
        goto done;
    }

    if(xmlSecBufferGetSize(buf) != 0) {
        testLog("Error: zero-size buffer has size=" XMLSEC_SIZE_FMT " expected 0\n",
            xmlSecBufferGetSize(buf));
        goto done;
    }
    if(!xmlSecBufferIsEmpty(buf)) {
        testLog("Error: zero-size buffer should be empty\n");
        goto done;
    }

    xmlSecBufferDestroy(buf);
    buf = NULL;
    testFinishedSuccess();
    return;

done:
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
        buf = NULL;
    }
    testFinishedFailure();
}

static void
test_buffer_create_destroy_with_initial_size(void) {
    xmlSecBufferPtr buf = NULL;
    const xmlSecByte data[] = { 0x01, 0x02, 0x03 };
    int ret;

    testStart("xmlSecBufferCreate(32)/xmlSecBufferDestroy - initial state");

    buf = xmlSecBufferCreate(32);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate(32) failed\n");
        goto done;
    }

    /* a freshly created buffer must be empty and have at least the
     * requested capacity */
    if(xmlSecBufferGetSize(buf) != 0) {
        testLog("Error: new buffer size=" XMLSEC_SIZE_FMT " expected 0\n",
            xmlSecBufferGetSize(buf));
        goto done;
    }
    if(xmlSecBufferGetMaxSize(buf) < 32) {
        testLog("Error: new buffer maxSize=" XMLSEC_SIZE_FMT " expected >= 32\n",
            xmlSecBufferGetMaxSize(buf));
        goto done;
    }
    if(!xmlSecBufferIsEmpty(buf)) {
        testLog("Error: new buffer should be empty\n");
        goto done;
    }

    /* write some data so Destroy has allocated storage to release */
    ret = xmlSecBufferSetData(buf, data, sizeof(data));
    if(ret < 0) {
        testLog("Error: xmlSecBufferSetData failed\n");
        goto done;
    }

    /* Destroy frees the buffer (including its data), so the pointer must
     * be set to NULL afterwards and must not be dereferenced. */
    xmlSecBufferDestroy(buf);
    buf = NULL;
    /* a destroyed (NULL) buffer is reported as empty */
    if(!xmlSecBufferIsEmpty(buf)) {
        testLog("Error: a destroyed buffer should be empty\n");
        goto done;
    }

    testFinishedSuccess();
    return;

done:
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
    }
    testFinishedFailure();
}

static void
test_buffer_empty(void) {
    xmlSecBufferPtr buf = NULL;
    const xmlSecByte data[] = { 0xAA, 0xBB, 0xCC, 0xDD };
    const xmlSecByte* ptr;
    xmlSecSize ii, maxSize;
    int ret;

    testStart("xmlSecBufferClear");

    buf = xmlSecBufferCreate(64);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate failed\n");
        goto done;
    }

    ret = xmlSecBufferSetData(buf, data, sizeof(data));
    if(ret < 0) {
        testLog("Error: xmlSecBufferSetData failed\n");
        goto done;
    }

    /* record max size before empty */
    maxSize = xmlSecBufferGetMaxSize(buf);
    ptr     = xmlSecBufferGetData(buf);

    xmlSecBufferClear(buf);

    /* logical size must be 0 */
    if(xmlSecBufferGetSize(buf) != 0) {
        testLog("Error: size after Empty=" XMLSEC_SIZE_FMT " expected 0\n",
            xmlSecBufferGetSize(buf));
        goto done;
    }
    /* allocated storage must not shrink */
    if(xmlSecBufferGetMaxSize(buf) != maxSize) {
        testLog("Error: maxSize changed after Empty: " XMLSEC_SIZE_FMT " vs " XMLSEC_SIZE_FMT "\n",
            xmlSecBufferGetMaxSize(buf), maxSize);
        goto done;
    }
    /* data pointer must be unchanged */
    if(xmlSecBufferGetData(buf) != ptr) {
        testLog("Error: data pointer changed after Empty\n");
        goto done;
    }
    /* all bytes of the allocation must be zeroed */
    for(ii = 0; ii < maxSize; ++ii) {
        if(ptr[ii] != 0) {
            testLog("Error: byte at offset " XMLSEC_SIZE_FMT " is 0x%02x after Empty, expected 0x00\n",
                ii, (unsigned)ptr[ii]);
            goto done;
        }
    }

    xmlSecBufferDestroy(buf);
    buf = NULL;
    testFinishedSuccess();
    return;

done:
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
        buf = NULL;
    }
    testFinishedFailure();
}

static void
test_buffer_is_empty(void) {
    xmlSecBufferPtr buf = NULL;
    const xmlSecByte data[] = { 0x01 };
    int ret;

    testStart("xmlSecBufferIsEmpty");

    /* NULL pointer must be treated as empty */
    if(!xmlSecBufferIsEmpty(NULL)) {
        testLog("Error: NULL buffer should be empty\n");
        testFinishedFailure();
        return;
    }

    /* freshly created buffer with no data is empty */
    buf = xmlSecBufferCreate(0);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate failed\n");
        testFinishedFailure();
        return;
    }
    if(!xmlSecBufferIsEmpty(buf)) {
        testLog("Error: zero-size buffer should be empty\n");
        goto done;
    }

    /* once data is written the buffer is non-empty */
    ret = xmlSecBufferSetData(buf, data, sizeof(data));
    if(ret < 0) {
        testLog("Error: xmlSecBufferSetData failed\n");
        goto done;
    }
    if(xmlSecBufferIsEmpty(buf)) {
        testLog("Error: buffer with data should not be empty\n");
        goto done;
    }

    /* after empty it must be empty again */
    xmlSecBufferClear(buf);
    if(!xmlSecBufferIsEmpty(buf)) {
        testLog("Error: buffer should be empty after xmlSecBufferClear\n");
        goto done;
    }

    xmlSecBufferDestroy(buf);
    buf = NULL;
    testFinishedSuccess();
    return;

done:
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
        buf = NULL;
    }
    testFinishedFailure();
}

static void
test_buffer_set_get_data(void) {
    xmlSecBufferPtr buf = NULL;
    const xmlSecByte data1[] = { 0x10, 0x20, 0x30 };
    const xmlSecByte data2[] = { 0xAA, 0xBB };
    const xmlSecByte* ptr;
    int ret;

    testStart("xmlSecBufferSetData/xmlSecBufferGetData");

    buf = xmlSecBufferCreate(0);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* set first data block */
    ret = xmlSecBufferSetData(buf, data1, sizeof(data1));
    if(ret < 0) {
        testLog("Error: xmlSecBufferSetData(data1) failed\n");
        goto done;
    }
    if(xmlSecBufferGetSize(buf) != sizeof(data1)) {
        testLog("Error: size=" XMLSEC_SIZE_FMT " expected=" XMLSEC_SIZE_T_FMT "\n",
            xmlSecBufferGetSize(buf), sizeof(data1));
        goto done;
    }
    ptr = xmlSecBufferGetData(buf);
    if(ptr == NULL) {
        testLog("Error: GetData returned NULL after SetData\n");
        goto done;
    }
    if(memcmp(ptr, data1, sizeof(data1)) != 0) {
        testLog("Error: data mismatch after SetData(data1)\n");
        goto done;
    }

    /* overwrite with a different (shorter) data block - old data must be gone */
    ret = xmlSecBufferSetData(buf, data2, sizeof(data2));
    if(ret < 0) {
        testLog("Error: xmlSecBufferSetData(data2) failed\n");
        goto done;
    }
    if(xmlSecBufferGetSize(buf) != sizeof(data2)) {
        testLog("Error: size=" XMLSEC_SIZE_FMT " expected=" XMLSEC_SIZE_T_FMT "\n",
            xmlSecBufferGetSize(buf), sizeof(data2));
        goto done;
    }
    ptr = xmlSecBufferGetData(buf);
    if(memcmp(ptr, data2, sizeof(data2)) != 0) {
        testLog("Error: data mismatch after SetData(data2)\n");
        goto done;
    }
    /* old data beyond the new size must be wiped */
    if((xmlSecBufferGetMaxSize(buf) > sizeof(data2)) && (xmlSecBufferGetData(buf)[sizeof(data2)] != 0)) {
        testLog("Error: old data is not wiped after SetData(data2)\n");
        goto done;
    }

    /* set empty data (size 0) */
    ret = xmlSecBufferSetData(buf, NULL, 0);
    if(ret < 0) {
        testLog("Error: xmlSecBufferSetData(NULL, 0) failed\n");
        goto done;
    }
    if(xmlSecBufferGetSize(buf) != 0) {
        testLog("Error: size should be 0 after SetData(NULL, 0)\n");
        goto done;
    }

    xmlSecBufferDestroy(buf);
    buf = NULL;
    testFinishedSuccess();
    return;

done:
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
        buf = NULL;
    }
    testFinishedFailure();
}

static void
test_buffer_set_get_size(void) {
    xmlSecBufferPtr buf = NULL;
    const xmlSecByte data[] = { 0x01, 0x02, 0x03, 0x04, 0x05 };
    int ret;

    testStart("xmlSecBufferSetSize/xmlSecBufferGetSize");

    buf = xmlSecBufferCreate(0);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* grow the logical + physical size */
    ret = xmlSecBufferSetSize(buf, sizeof(data));
    if(ret < 0) {
        testLog("Error: xmlSecBufferSetSize(" XMLSEC_SIZE_T_FMT ") failed\n", sizeof(data));
        goto done;
    }
    if(xmlSecBufferGetSize(buf) != sizeof(data)) {
        testLog("Error: size=" XMLSEC_SIZE_FMT " expected=" XMLSEC_SIZE_T_FMT "\n",
            xmlSecBufferGetSize(buf), sizeof(data));
        goto done;
    }
    if(xmlSecBufferGetMaxSize(buf) < sizeof(data)) {
        testLog("Error: maxSize=" XMLSEC_SIZE_FMT " expected >= " XMLSEC_SIZE_T_FMT "\n",
            xmlSecBufferGetMaxSize(buf), sizeof(data));
        goto done;
    }

    /* shrink the logical size - maxSize must not decrease and tail must be zeroed */
    {
        const xmlSecByte shrinkData[] = { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE };
        xmlSecSize prevMax;
        const xmlSecByte* ptr;
        xmlSecSize ii;

        ret = xmlSecBufferSetData(buf, shrinkData, sizeof(shrinkData));
        if(ret < 0) {
            testLog("Error: xmlSecBufferSetData(shrinkData) failed\n");
            goto done;
        }
        prevMax = xmlSecBufferGetMaxSize(buf);
        ptr     = xmlSecBufferGetData(buf);

        ret = xmlSecBufferSetSize(buf, 2);
        if(ret < 0) {
            testLog("Error: xmlSecBufferSetSize(2) failed\n");
            goto done;
        }
        if(xmlSecBufferGetSize(buf) != 2) {
            testLog("Error: shrunken size=" XMLSEC_SIZE_FMT " expected 2\n",
                xmlSecBufferGetSize(buf));
            goto done;
        }
        if(xmlSecBufferGetMaxSize(buf) != prevMax) {
            testLog("Error: maxSize changed on shrink: " XMLSEC_SIZE_FMT " vs " XMLSEC_SIZE_FMT "\n",
                xmlSecBufferGetMaxSize(buf), prevMax);
            goto done;
        }
        /* bytes from new size to old size must be zeroed */
        for(ii = 2; ii < sizeof(shrinkData); ++ii) {
            if(ptr[ii] != 0) {
                testLog("Error: byte at offset " XMLSEC_SIZE_FMT " is 0x%02x after shrink, expected 0x00\n",
                    ii, (unsigned)ptr[ii]);
                goto done;
            }
        }
    }

    xmlSecBufferDestroy(buf);
    buf = NULL;
    testFinishedSuccess();
    return;

done:
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
        buf = NULL;
    }
    testFinishedFailure();
}

static void
test_buffer_set_get_max_size(void) {
    xmlSecBufferPtr buf = NULL;
    xmlSecSize maxAfterGrow, maxAfterShrinkAttempt;
    int ret;

    testStart("xmlSecBufferSetMaxSize/xmlSecBufferGetMaxSize");

    buf = xmlSecBufferCreate(0);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* grow the allocated buffer */
    ret = xmlSecBufferSetMaxSize(buf, 256);
    if(ret < 0) {
        testLog("Error: xmlSecBufferSetMaxSize(256) failed\n");
        goto done;
    }
    maxAfterGrow = xmlSecBufferGetMaxSize(buf);
    if(maxAfterGrow < 256) {
        testLog("Error: maxSize=" XMLSEC_SIZE_FMT " expected >= 256\n", maxAfterGrow);
        goto done;
    }

    /* requesting a smaller max must be a no-op (buffer never shrinks) */
    ret = xmlSecBufferSetMaxSize(buf, 16);
    if(ret < 0) {
        testLog("Error: xmlSecBufferSetMaxSize(16) failed\n");
        goto done;
    }
    maxAfterShrinkAttempt = xmlSecBufferGetMaxSize(buf);
    if(maxAfterShrinkAttempt != maxAfterGrow) {
        testLog("Error: buffer shrank from " XMLSEC_SIZE_FMT " to " XMLSEC_SIZE_FMT " (should not shrink)\n",
            maxAfterGrow, maxAfterShrinkAttempt);
        goto done;
    }

    xmlSecBufferDestroy(buf);
    buf = NULL;
    testFinishedSuccess();
    return;

done:
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
        buf = NULL;
    }
    testFinishedFailure();
}

static void
test_buffer_swap(void) {
    xmlSecBufferPtr buf1 = NULL;
    xmlSecBufferPtr buf2 = NULL;
    const xmlSecByte data1[] = { 0xAA, 0xBB, 0xCC };
    const xmlSecByte data2[] = { 0x11, 0x22 };
    xmlSecSize max1, max2;
    int ret;

    testStart("xmlSecBufferSwap");

    buf1 = xmlSecBufferCreate(0);
    if(buf1 == NULL) {
        testLog("Error: xmlSecBufferCreate(buf1) failed\n");
        testFinishedFailure();
        return;
    }
    buf2 = xmlSecBufferCreate(0);
    if(buf2 == NULL) {
        testLog("Error: xmlSecBufferCreate(buf2) failed\n");
        xmlSecBufferDestroy(buf1);
        buf1 = NULL;
        testFinishedFailure();
        return;
    }

    /* give the buffers different alloc modes and flags so the swap of
     * the allocMode and flags fields can be verified */
    (void)xmlSecBufferSetAllocMode(buf1, xmlSecAllocModeExact);
    (void)xmlSecBufferSetAllocMode(buf2, xmlSecAllocModeDouble);
    xmlSecBufferMakeSecure(buf2);

    ret = xmlSecBufferSetData(buf1, data1, sizeof(data1));
    if(ret < 0) {
        testLog("Error: xmlSecBufferSetData(buf1) failed\n");
        goto done;
    }
    ret = xmlSecBufferSetData(buf2, data2, sizeof(data2));
    if(ret < 0) {
        testLog("Error: xmlSecBufferSetData(buf2) failed\n");
        goto done;
    }

    /* grow the buffers to different max sizes so the swap of the maxSize
     * field can be verified: the SetData calls above grow the fresh buffers
     * to XMLSEC_BUFFER_GROW_MIN_SIZE_DELTA (the initial growth step is mode
     * independent), so keep buf1 at that capacity and request one byte more
     * for buf2 to force a second growth step to
     * 2 * XMLSEC_BUFFER_GROW_MIN_SIZE_DELTA regardless of its allocation mode */
    ret = xmlSecBufferSetMaxSize(buf1, XMLSEC_BUFFER_GROW_MIN_SIZE_DELTA);
    if(ret < 0) {
        testLog("Error: xmlSecBufferSetMaxSize(buf1) failed\n");
        goto done;
    }
    ret = xmlSecBufferSetMaxSize(buf2, XMLSEC_BUFFER_GROW_MIN_SIZE_DELTA + 1);
    if(ret < 0) {
        testLog("Error: xmlSecBufferSetMaxSize(buf2) failed\n");
        goto done;
    }
    max1 = xmlSecBufferGetMaxSize(buf1);
    max2 = xmlSecBufferGetMaxSize(buf2);
    if(max1 == max2) {
        testLog("Error: max sizes are equal (" XMLSEC_SIZE_FMT ") before the swap, test is ineffective\n", max1);
        goto done;
    }

    xmlSecBufferSwap(buf1, buf2);

    /* buf1 must now contain data2 and buf2's allocation parameters */
    if(xmlSecBufferGetSize(buf1) != sizeof(data2)) {
        testLog("Error: buf1 size=" XMLSEC_SIZE_FMT " after swap, expected=" XMLSEC_SIZE_T_FMT "\n",
            xmlSecBufferGetSize(buf1), sizeof(data2));
        goto done;
    }
    if(memcmp(xmlSecBufferGetData(buf1), data2, sizeof(data2)) != 0) {
        testLog("Error: buf1 content mismatch after swap\n");
        goto done;
    }
    if(xmlSecBufferGetMaxSize(buf1) != max2) {
        testLog("Error: buf1 maxSize=" XMLSEC_SIZE_FMT " after swap, expected=" XMLSEC_SIZE_FMT "\n",
            xmlSecBufferGetMaxSize(buf1), max2);
        goto done;
    }
    if(xmlSecBufferGetAllocMode(buf1) != xmlSecAllocModeDouble) {
        testLog("Error: buf1 allocation mode not swapped after xmlSecBufferSwap\n");
        goto done;
    }
    if(xmlSecBufferIsSecure(buf1) == 0) {
        testLog("Error: buf1 flags not swapped after xmlSecBufferSwap\n");
        goto done;
    }

    /* buf2 must now contain data1 and buf1's allocation parameters */
    if(xmlSecBufferGetSize(buf2) != sizeof(data1)) {
        testLog("Error: buf2 size=" XMLSEC_SIZE_FMT " after swap, expected=" XMLSEC_SIZE_T_FMT "\n",
            xmlSecBufferGetSize(buf2), sizeof(data1));
        goto done;
    }
    if(memcmp(xmlSecBufferGetData(buf2), data1, sizeof(data1)) != 0) {
        testLog("Error: buf2 content mismatch after swap\n");
        goto done;
    }
    if(xmlSecBufferGetMaxSize(buf2) != max1) {
        testLog("Error: buf2 maxSize=" XMLSEC_SIZE_FMT " after swap, expected=" XMLSEC_SIZE_FMT "\n",
            xmlSecBufferGetMaxSize(buf2), max1);
        goto done;
    }
    if(xmlSecBufferGetAllocMode(buf2) != xmlSecAllocModeExact) {
        testLog("Error: buf2 allocation mode not swapped after xmlSecBufferSwap\n");
        goto done;
    }
    if(xmlSecBufferIsSecure(buf2) != 0) {
        testLog("Error: buf2 flags not swapped after xmlSecBufferSwap\n");
        goto done;
    }

    xmlSecBufferDestroy(buf1);
    buf1 = NULL;
    xmlSecBufferDestroy(buf2);
    buf2 = NULL;
    testFinishedSuccess();
    return;

done:
    if(buf1 != NULL) {
        xmlSecBufferDestroy(buf1);
        buf1 = NULL;
    }
    if(buf2 != NULL) {
        xmlSecBufferDestroy(buf2);
        buf2 = NULL;
    }
    testFinishedFailure();
}

static void
test_buffer_append(void) {
    xmlSecBufferPtr buf = NULL;
    const xmlSecByte chunk1[] = { 0x01, 0x02, 0x03 };
    const xmlSecByte chunk2[] = { 0x04, 0x05 };
    const xmlSecByte expected[] = { 0x01, 0x02, 0x03, 0x04, 0x05 };
    int ret;

    testStart("xmlSecBufferAppend");

    buf = xmlSecBufferCreate(0);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* append to empty buffer */
    ret = xmlSecBufferAppend(buf, chunk1, sizeof(chunk1));
    if(ret < 0) {
        testLog("Error: xmlSecBufferAppend(chunk1) failed\n");
        goto done;
    }
    if(xmlSecBufferGetSize(buf) != sizeof(chunk1)) {
        testLog("Error: size=" XMLSEC_SIZE_FMT " after first append, expected=" XMLSEC_SIZE_T_FMT "\n",
            xmlSecBufferGetSize(buf), sizeof(chunk1));
        goto done;
    }
    if(memcmp(xmlSecBufferGetData(buf), chunk1, sizeof(chunk1)) != 0) {
        testLog("Error: data mismatch after first append\n");
        goto done;
    }

    /* append second chunk */
    ret = xmlSecBufferAppend(buf, chunk2, sizeof(chunk2));
    if(ret < 0) {
        testLog("Error: xmlSecBufferAppend(chunk2) failed\n");
        goto done;
    }
    if(xmlSecBufferGetSize(buf) != sizeof(expected)) {
        testLog("Error: size=" XMLSEC_SIZE_FMT " after second append, expected=" XMLSEC_SIZE_T_FMT "\n",
            xmlSecBufferGetSize(buf), sizeof(expected));
        goto done;
    }
    if(memcmp(xmlSecBufferGetData(buf), expected, sizeof(expected)) != 0) {
        testLog("Error: data mismatch after second append\n");
        goto done;
    }

    /* appending zero bytes must be a no-op */
    ret = xmlSecBufferAppend(buf, chunk1, 0);
    if(ret < 0) {
        testLog("Error: xmlSecBufferAppend(size=0) failed\n");
        goto done;
    }
    if(xmlSecBufferGetSize(buf) != sizeof(expected)) {
        testLog("Error: size changed after zero-byte append\n");
        goto done;
    }

    xmlSecBufferDestroy(buf);
    buf = NULL;
    testFinishedSuccess();
    return;

done:
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
        buf = NULL;
    }
    testFinishedFailure();
}

static void
test_buffer_prepend(void) {
    xmlSecBufferPtr buf = NULL;
    const xmlSecByte initial[] = { 0x03, 0x04, 0x05 };
    const xmlSecByte prefix[]  = { 0x01, 0x02 };
    const xmlSecByte expected[] = { 0x01, 0x02, 0x03, 0x04, 0x05 };
    int ret;

    testStart("xmlSecBufferPrepend");

    buf = xmlSecBufferCreate(0);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* prepend to empty buffer */
    ret = xmlSecBufferPrepend(buf, initial, sizeof(initial));
    if(ret < 0) {
        testLog("Error: xmlSecBufferPrepend(initial) failed\n");
        goto done;
    }
    if(xmlSecBufferGetSize(buf) != sizeof(initial)) {
        testLog("Error: size=" XMLSEC_SIZE_FMT " after first prepend, expected=" XMLSEC_SIZE_T_FMT "\n",
            xmlSecBufferGetSize(buf), sizeof(initial));
        goto done;
    }
    if(memcmp(xmlSecBufferGetData(buf), initial, sizeof(initial)) != 0) {
        testLog("Error: data mismatch after first prepend\n");
        goto done;
    }

    /* prepend a prefix */
    ret = xmlSecBufferPrepend(buf, prefix, sizeof(prefix));
    if(ret < 0) {
        testLog("Error: xmlSecBufferPrepend(prefix) failed\n");
        goto done;
    }
    if(xmlSecBufferGetSize(buf) != sizeof(expected)) {
        testLog("Error: size=" XMLSEC_SIZE_FMT " after second prepend, expected=" XMLSEC_SIZE_T_FMT "\n",
            xmlSecBufferGetSize(buf), sizeof(expected));
        goto done;
    }
    if(memcmp(xmlSecBufferGetData(buf), expected, sizeof(expected)) != 0) {
        testLog("Error: data mismatch after second prepend\n");
        goto done;
    }

    /* prepending zero bytes must be a no-op */
    ret = xmlSecBufferPrepend(buf, prefix, 0);
    if(ret < 0) {
        testLog("Error: xmlSecBufferPrepend(size=0) failed\n");
        goto done;
    }
    if(xmlSecBufferGetSize(buf) != sizeof(expected)) {
        testLog("Error: size changed after zero-byte prepend\n");
        goto done;
    }

    xmlSecBufferDestroy(buf);
    buf = NULL;
    testFinishedSuccess();
    return;

done:
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
        buf = NULL;
    }
    testFinishedFailure();
}

static void
test_buffer_remove_head(void) {
    xmlSecBufferPtr buf = NULL;
    const xmlSecByte data[] = { 0x01, 0x02, 0x03, 0x04, 0x05 };
    int ret;

    testStart("xmlSecBufferRemoveHead");

    buf = xmlSecBufferCreate(0);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate failed\n");
        testFinishedFailure();
        return;
    }
    ret = xmlSecBufferSetData(buf, data, sizeof(data));
    if(ret < 0) {
        testLog("Error: xmlSecBufferSetData failed\n");
        goto done;
    }

    /* remove 2 bytes from head */
    ret = xmlSecBufferRemoveHead(buf, 2);
    if(ret < 0) {
        testLog("Error: xmlSecBufferRemoveHead(2) failed\n");
        goto done;
    }
    if(xmlSecBufferGetSize(buf) != 3) {
        testLog("Error: size=" XMLSEC_SIZE_FMT " after RemoveHead(2), expected=3\n",
            xmlSecBufferGetSize(buf));
        goto done;
    }
    if(memcmp(xmlSecBufferGetData(buf), data + 2, 3) != 0) {
        testLog("Error: data mismatch after RemoveHead(2)\n");
        goto done;
    }
    /* the vacated region must be wiped */
    {
        const xmlSecByte* ptr = xmlSecBufferGetData(buf);
        xmlSecSize maxSize = xmlSecBufferGetMaxSize(buf);
        xmlSecSize ii;

        for(ii = 3; ii < maxSize; ++ii) {
            if(ptr[ii] != 0) {
                testLog("Error: byte at offset " XMLSEC_SIZE_FMT " is 0x%02x after RemoveHead(2), expected 0x00\n",
                    ii, (unsigned)ptr[ii]);
                goto done;
            }
        }
    }

    /* remove zero bytes - no-op */
    ret = xmlSecBufferRemoveHead(buf, 0);
    if(ret < 0) {
        testLog("Error: xmlSecBufferRemoveHead(0) failed\n");
        goto done;
    }
    if(xmlSecBufferGetSize(buf) != 3) {
        testLog("Error: size changed after RemoveHead(0)\n");
        goto done;
    }

    /* remove all remaining bytes */
    ret = xmlSecBufferRemoveHead(buf, 3);
    if(ret < 0) {
        testLog("Error: xmlSecBufferRemoveHead(3) [exact] failed\n");
        goto done;
    }
    if(xmlSecBufferGetSize(buf) != 0) {
        testLog("Error: size=" XMLSEC_SIZE_FMT " after RemoveHead(all), expected=0\n",
            xmlSecBufferGetSize(buf));
        goto done;
    }

    /* removing more than the current size silently truncates
     * to zero instead of returning an error.  We test that the function
     * at least succeeds and leaves size == 0. */
    ret = xmlSecBufferSetData(buf, data, sizeof(data));
    if(ret < 0) {
        testLog("Error: xmlSecBufferSetData (restore) failed\n");
        goto done;
    }
    ret = xmlSecBufferRemoveHead(buf, sizeof(data) + 10);  /* more than current size */
    if(ret < 0) {
        testLog("Error: xmlSecBufferRemoveHead(over) failed\n");
        goto done;
    }
    if(xmlSecBufferGetSize(buf) != 0) {
        testLog("Error: size=" XMLSEC_SIZE_FMT " after over-RemoveHead, expected=0\n",
            xmlSecBufferGetSize(buf));
        goto done;
    }

    xmlSecBufferDestroy(buf);
    buf = NULL;
    testFinishedSuccess();
    return;

done:
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
        buf = NULL;
    }
    testFinishedFailure();
}

static void
test_buffer_remove_tail(void) {
    xmlSecBufferPtr buf = NULL;
    const xmlSecByte data[] = { 0x01, 0x02, 0x03, 0x04, 0x05 };
    int ret;

    testStart("xmlSecBufferRemoveTail");

    buf = xmlSecBufferCreate(0);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate failed\n");
        testFinishedFailure();
        return;
    }
    ret = xmlSecBufferSetData(buf, data, sizeof(data));
    if(ret < 0) {
        testLog("Error: xmlSecBufferSetData failed\n");
        goto done;
    }

    /* remove 2 bytes from tail */
    ret = xmlSecBufferRemoveTail(buf, 2);
    if(ret < 0) {
        testLog("Error: xmlSecBufferRemoveTail(2) failed\n");
        goto done;
    }
    if(xmlSecBufferGetSize(buf) != 3) {
        testLog("Error: size=" XMLSEC_SIZE_FMT " after RemoveTail(2), expected=3\n",
            xmlSecBufferGetSize(buf));
        goto done;
    }
    if(memcmp(xmlSecBufferGetData(buf), data, 3) != 0) {
        testLog("Error: data mismatch after RemoveTail(2): expected first 3 bytes unchanged\n");
        goto done;
    }
    /* the vacated region must be wiped */
    {
        const xmlSecByte* ptr = xmlSecBufferGetData(buf);
        xmlSecSize maxSize = xmlSecBufferGetMaxSize(buf);
        xmlSecSize ii;

        for(ii = 3; ii < maxSize; ++ii) {
            if(ptr[ii] != 0) {
                testLog("Error: byte at offset " XMLSEC_SIZE_FMT " is 0x%02x after RemoveTail(2), expected 0x00\n",
                    ii, (unsigned)ptr[ii]);
                goto done;
            }
        }
    }

    /* remove zero bytes - no-op */
    ret = xmlSecBufferRemoveTail(buf, 0);
    if(ret < 0) {
        testLog("Error: xmlSecBufferRemoveTail(0) failed\n");
        goto done;
    }
    if(xmlSecBufferGetSize(buf) != 3) {
        testLog("Error: size changed after RemoveTail(0)\n");
        goto done;
    }

    /* remove all remaining bytes */
    ret = xmlSecBufferRemoveTail(buf, 3);
    if(ret < 0) {
        testLog("Error: xmlSecBufferRemoveTail(3) [exact] failed\n");
        goto done;
    }
    if(xmlSecBufferGetSize(buf) != 0) {
        testLog("Error: size=" XMLSEC_SIZE_FMT " after RemoveTail(all), expected=0\n",
            xmlSecBufferGetSize(buf));
        goto done;
    }

    /* removing more than the current size silently truncates
     * to zero instead of returning an error. */
    ret = xmlSecBufferSetData(buf, data, sizeof(data));
    if(ret < 0) {
        testLog("Error: xmlSecBufferSetData (restore) failed\n");
        goto done;
    }
    ret = xmlSecBufferRemoveTail(buf, sizeof(data) + 10);
    if(ret < 0) {
        testLog("Error: xmlSecBufferRemoveTail(over) failed\n");
        goto done;
    }
    if(xmlSecBufferGetSize(buf) != 0) {
        testLog("Error: size=" XMLSEC_SIZE_FMT " after over-RemoveTail, expected=0\n",
            xmlSecBufferGetSize(buf));
        goto done;
    }

    xmlSecBufferDestroy(buf);
    buf = NULL;
    testFinishedSuccess();
    return;

done:
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
        buf = NULL;
    }
    testFinishedFailure();
}

static void
test_buffer_reverse(void) {
    xmlSecBufferPtr buf = NULL;
    int ret;

    testStart("xmlSecBufferReverse");

    buf = xmlSecBufferCreate(0);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* reverse empty buffer - must be a no-op */
    ret = xmlSecBufferReverse(buf);
    if(ret < 0) {
        testLog("Error: xmlSecBufferReverse(empty) failed\n");
        goto done;
    }
    if(xmlSecBufferGetSize(buf) != 0) {
        testLog("Error: size changed after reversing empty buffer\n");
        goto done;
    }

    /* single byte - must be a no-op */
    {
        const xmlSecByte single[] = { 0x42 };
        ret = xmlSecBufferSetData(buf, single, sizeof(single));
        if(ret < 0) { testLog("Error: SetData(single) failed\n"); goto done; }
        ret = xmlSecBufferReverse(buf);
        if(ret < 0) { testLog("Error: Reverse(single) failed\n"); goto done; }
        if(xmlSecBufferGetData(buf)[0] != 0x42) {
            testLog("Error: single-byte reverse changed the byte\n");
            goto done;
        }
    }

    /* even number of bytes */
    {
        const xmlSecByte even[]     = { 0x01, 0x02, 0x03, 0x04 };
        const xmlSecByte expected[] = { 0x04, 0x03, 0x02, 0x01 };
        ret = xmlSecBufferSetData(buf, even, sizeof(even));
        if(ret < 0) { testLog("Error: SetData(even) failed\n"); goto done; }
        ret = xmlSecBufferReverse(buf);
        if(ret < 0) { testLog("Error: Reverse(even) failed\n"); goto done; }
        if(memcmp(xmlSecBufferGetData(buf), expected, sizeof(expected)) != 0) {
            testLog("Error: data mismatch after reversing even-length buffer\n");
            goto done;
        }
    }

    /* odd number of bytes */
    {
        const xmlSecByte odd[]      = { 0x01, 0x02, 0x03, 0x04, 0x05 };
        const xmlSecByte expected[] = { 0x05, 0x04, 0x03, 0x02, 0x01 };
        ret = xmlSecBufferSetData(buf, odd, sizeof(odd));
        if(ret < 0) { testLog("Error: SetData(odd) failed\n"); goto done; }
        ret = xmlSecBufferReverse(buf);
        if(ret < 0) { testLog("Error: Reverse(odd) failed\n"); goto done; }
        if(memcmp(xmlSecBufferGetData(buf), expected, sizeof(expected)) != 0) {
            testLog("Error: data mismatch after reversing odd-length buffer\n");
            goto done;
        }
    }

    /* reversing twice must produce the original */
    {
        const xmlSecByte orig[] = { 0xDE, 0xAD, 0xBE, 0xEF };
        ret = xmlSecBufferSetData(buf, orig, sizeof(orig));
        if(ret < 0) { testLog("Error: SetData(double-reverse) failed\n"); goto done; }
        ret = xmlSecBufferReverse(buf);
        if(ret < 0) { testLog("Error: first Reverse(double-reverse) failed\n"); goto done; }
        ret = xmlSecBufferReverse(buf);
        if(ret < 0) { testLog("Error: second Reverse(double-reverse) failed\n"); goto done; }
        if(memcmp(xmlSecBufferGetData(buf), orig, sizeof(orig)) != 0) {
            testLog("Error: double-reverse did not restore original data\n");
            goto done;
        }
    }

    xmlSecBufferDestroy(buf);
    buf = NULL;
    testFinishedSuccess();
    return;

done:
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
        buf = NULL;
    }
    testFinishedFailure();
}

/* ------------------------------------------------------------------ */
/* xmlSecBufferHexRead tests                                           */
/* ------------------------------------------------------------------ */

static void
test_buffer_hex_read_success(
    const char* name,
    const xmlChar* hexStr,
    const xmlSecByte* expectedBytes,
    xmlSecSize expectedLen
) {
    xmlSecBufferPtr buf = NULL;
    int ret;

    testStart(name);

    buf = xmlSecBufferCreate(0);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate failed\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferHexRead(buf, hexStr);
    if(ret < 0) {
        testLog("Error: xmlSecBufferHexRead('%s') failed unexpectedly\n", (const char*)hexStr);
        goto done;
    }

    if(xmlSecBufferGetSize(buf) != expectedLen) {
        testLog("Error: size=" XMLSEC_SIZE_FMT " expected=" XMLSEC_SIZE_FMT "\n",
            xmlSecBufferGetSize(buf), expectedLen);
        goto done;
    }

    if(expectedLen > 0) {
        if(memcmp(xmlSecBufferGetData(buf), expectedBytes, expectedLen) != 0) {
            testLog("Error: decoded bytes do not match expected\n");
            goto done;
        }
    }

    xmlSecBufferDestroy(buf);
    buf = NULL;
    testFinishedSuccess();
    return;

done:
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
        buf = NULL;
    }
    testFinishedFailure();
}

static void
test_buffer_hex_read_failure(
    const char* name,
    const xmlChar* hexStr
) {
    xmlSecBufferPtr buf = NULL;
    int ret;

    testStart(name);

    buf = xmlSecBufferCreate(0);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate failed\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferHexRead(buf, hexStr);
    if(ret >= 0) {
        testLog("Error: xmlSecBufferHexRead('%s') succeeded but should have failed\n",
            (const char*)hexStr);
        xmlSecBufferDestroy(buf);
        buf = NULL;
        testFinishedFailure();
        return;
    }

    /* a failed decode must leave the buffer empty (src/buffer.c guarantees this) */
    if(!xmlSecBufferIsEmpty(buf)) {
        testLog("Error: buffer is not empty after a failed hex read "
            "(size=" XMLSEC_SIZE_FMT ")\n", xmlSecBufferGetSize(buf));
        xmlSecBufferDestroy(buf);
        buf = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBufferDestroy(buf);
    buf = NULL;
    testFinishedSuccess();
}

static void
test_buffer_hex_read(void) {
    /* empty string -> zero bytes */
    test_buffer_hex_read_success(
        "xmlSecBufferHexRead - empty string",
        BAD_CAST "",
        NULL, 0);

    /* single byte */
    {
        const xmlSecByte expected[] = { 0xAB };
        test_buffer_hex_read_success(
            "xmlSecBufferHexRead - single byte 'ab'",
            BAD_CAST "ab",
            expected, sizeof(expected));
    }

    /* uppercase hex */
    {
        const xmlSecByte expected[] = { 0xAB };
        test_buffer_hex_read_success(
            "xmlSecBufferHexRead - single byte 'AB' (uppercase)",
            BAD_CAST "AB",
            expected, sizeof(expected));
    }

    /* mixed case */
    {
        const xmlSecByte expected[] = { 0xDE, 0xAD, 0xBE, 0xEF };
        test_buffer_hex_read_success(
            "xmlSecBufferHexRead - 'DeAdBeEf' mixed case",
            BAD_CAST "DeAdBeEf",
            expected, sizeof(expected));
    }

    /* longer sequence */
    {
        const xmlSecByte expected[] = { 0x00, 0x01, 0x7F, 0x80, 0xFF };
        test_buffer_hex_read_success(
            "xmlSecBufferHexRead - '00017f80ff'",
            BAD_CAST "00017f80ff",
            expected, sizeof(expected));
    }

    /* odd number of hex digits -> must fail */
    test_buffer_hex_read_failure(
        "xmlSecBufferHexRead - odd length 'abc' must fail",
        BAD_CAST "abc");

    /* invalid character -> must fail */
    test_buffer_hex_read_failure(
        "xmlSecBufferHexRead - invalid char 'GG' must fail",
        BAD_CAST "GG");

    /* invalid character in second nibble -> must fail */
    test_buffer_hex_read_failure(
        "xmlSecBufferHexRead - invalid second nibble '0Z' must fail",
        BAD_CAST "0Z");
}

/* ------------------------------------------------------------------ */
/* xmlSecBufferBase64NodeContentReadWithMaxSize tests                 */
/* ------------------------------------------------------------------ */

static xmlDocPtr
test_buffer_create_doc_with_content(const xmlChar* content) {
    xmlDocPtr doc;
    xmlNodePtr root;

    doc = xmlNewDoc(BAD_CAST "1.0");
    if(doc == NULL) {
        return(NULL);
    }
    root = xmlNewDocNode(doc, NULL, BAD_CAST "Root", content);
    if(root == NULL) {
        xmlFreeDoc(doc);
        return(NULL);
    }
    /* xmlDocSetRootElement() returns the previous root element, not an error
     * code, so there is no error condition to check here. */
    (void)xmlDocSetRootElement(doc, root);
    return(doc);
}

static void
test_buffer_base64_node_content_read_with_max_size_case_success(
    const char* name,
    const xmlChar* content,
    xmlSecSize maxSize,
    const xmlSecByte* expectedBytes,
    xmlSecSize expectedLen
) {
    /* stale data pre-filling the buffer before the read */
    static const xmlSecByte stale[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0xFF };
    xmlDocPtr doc = NULL;
    xmlSecBufferPtr buf = NULL;
    xmlNodePtr node;
    int ret;

    testStart(name);

    doc = test_buffer_create_doc_with_content(content);
    if(doc == NULL) {
        testLog("Error: failed to create the test document\n");
        testFinishedFailure();
        return;
    }
    node = xmlDocGetRootElement(doc);
    if(node == NULL) {
        testLog("Error: failed to get the document root element\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    buf = xmlSecBufferCreate(0);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate(0) failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* pre-fill the buffer so a successful read must overwrite the stale data */
    if(xmlSecBufferSetData(buf, stale, sizeof(stale)) < 0) {
        testLog("Error: xmlSecBufferSetData failed\n");
        goto done;
    }

    ret = xmlSecBufferBase64NodeContentReadWithMaxSize(buf, node, maxSize);
    if(ret < 0) {
        testLog("Error: xmlSecBufferBase64NodeContentReadWithMaxSize(maxSize=" XMLSEC_SIZE_FMT ") failed\n",
            maxSize);
        goto done;
    }
    if(xmlSecBufferGetSize(buf) != expectedLen) {
        testLog("Error: size=" XMLSEC_SIZE_FMT " expected " XMLSEC_SIZE_FMT "\n",
            xmlSecBufferGetSize(buf), expectedLen);
        goto done;
    }
    if((expectedLen > 0) &&
        (memcmp(xmlSecBufferGetData(buf), expectedBytes, expectedLen) != 0)) {
        testLog("Error: decoded data mismatch\n");
        goto done;
    }

    xmlSecBufferDestroy(buf);
    buf = NULL;
    xmlFreeDoc(doc);
    doc = NULL;
    testFinishedSuccess();
    return;

done:
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
        buf = NULL;
    }
    if(doc != NULL) {
        xmlFreeDoc(doc);
    }
    testFinishedFailure();
}

static void
test_buffer_base64_node_content_read_with_max_size_case_failure(
    const char* name,
    const xmlChar* content,
    xmlSecSize maxSize
) {
    /* stale data pre-filling the buffer before the read */
    static const xmlSecByte stale[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0xFF };
    xmlDocPtr doc = NULL;
    xmlSecBufferPtr buf = NULL;
    xmlNodePtr node;
    int ret;

    testStart(name);

    doc = test_buffer_create_doc_with_content(content);
    if(doc == NULL) {
        testLog("Error: failed to create the test document\n");
        testFinishedFailure();
        return;
    }
    node = xmlDocGetRootElement(doc);
    if(node == NULL) {
        testLog("Error: failed to get the document root element\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    buf = xmlSecBufferCreate(0);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate(0) failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* pre-fill the buffer so a failed read must leave it empty */
    if(xmlSecBufferSetData(buf, stale, sizeof(stale)) < 0) {
        testLog("Error: xmlSecBufferSetData failed\n");
        goto done;
    }

    ret = xmlSecBufferBase64NodeContentReadWithMaxSize(buf, node, maxSize);
    if(ret >= 0) {
        testLog("Error: xmlSecBufferBase64NodeContentReadWithMaxSize(maxSize=" XMLSEC_SIZE_FMT ") succeeded but should have failed\n",
            maxSize);
        goto done;
    }
    /* a failed read must leave the buffer empty unless it's failed maxSize > 0 check */
    if((maxSize > 0) && !xmlSecBufferIsEmpty(buf)) {
        testLog("Error: buffer is not empty after a failed read (size=" XMLSEC_SIZE_FMT ")\n",
            xmlSecBufferGetSize(buf));
        goto done;
    }

    xmlSecBufferDestroy(buf);
    buf = NULL;
    xmlFreeDoc(doc);
    doc = NULL;
    testFinishedSuccess();
    return;

done:
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
        buf = NULL;
    }
    if(doc != NULL) {
        xmlFreeDoc(doc);
    }
    testFinishedFailure();
}

static void
test_buffer_base64_node_content_read_with_max_size(void) {
    /* "AQID" base64-decodes to { 0x01, 0x02, 0x03 } */
    static const xmlSecByte data3[] = { 0x01, 0x02, 0x03 };
    /* "QQ==" base64-decodes to { 0x41 } */
    static const xmlSecByte data1[] = { 0x41 };
    /* "MDEyMzQ1Njc4OWFi" base64-decodes to "0123456789ab" */
    static const xmlSecByte data12[] = {
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b' };

    /* maxSize equal to or greater than the decoded size is accepted */
    test_buffer_base64_node_content_read_with_max_size_case_success(
        "xmlSecBufferBase64NodeContentReadWithMaxSize - maxSize equal to the decoded size",
        BAD_CAST "AQID",
        sizeof(data3),
        data3,
        sizeof(data3));
    test_buffer_base64_node_content_read_with_max_size_case_success(
        "xmlSecBufferBase64NodeContentReadWithMaxSize - maxSize greater than the decoded size",
        BAD_CAST "AQID",
        sizeof(data3) + 1,
        data3,
        sizeof(data3));

    /* padded base64 with maxSize equal to the decoded size is accepted */
    test_buffer_base64_node_content_read_with_max_size_case_success(
        "xmlSecBufferBase64NodeContentReadWithMaxSize - padded 'QQ==' with maxSize equal to the decoded size",
        BAD_CAST "QQ==",
        sizeof(data1),
        data1,
        sizeof(data1));

    /* a longer payload with maxSize exactly equal to the decoded size is accepted */
    test_buffer_base64_node_content_read_with_max_size_case_success(
        "xmlSecBufferBase64NodeContentReadWithMaxSize - 12-byte payload with maxSize equal to the decoded size",
        BAD_CAST "MDEyMzQ1Njc4OWFi",
        sizeof(data12),
        data12,
        sizeof(data12));

    /* values that decode to more than maxSize bytes must be rejected */
    test_buffer_base64_node_content_read_with_max_size_case_failure(
        "xmlSecBufferBase64NodeContentReadWithMaxSize - longer value with maxSize one byte short is rejected",
        BAD_CAST "AQID",
        sizeof(data3) - 1);
    test_buffer_base64_node_content_read_with_max_size_case_failure(
        "xmlSecBufferBase64NodeContentReadWithMaxSize - 12-byte payload with maxSize one byte short is rejected",
        BAD_CAST "MDEyMzQ1Njc4OWFi",
        sizeof(data12) - 1);
    test_buffer_base64_node_content_read_with_max_size_case_failure(
        "xmlSecBufferBase64NodeContentReadWithMaxSize - padded payload with maxSize one byte short is rejected",
        BAD_CAST "MDEyMzQ1Njc4OWE=",
        sizeof(data12) - 2);
    test_buffer_base64_node_content_read_with_max_size_case_failure(
        "xmlSecBufferBase64NodeContentReadWithMaxSize - maxSize 0 with non-empty content is rejected",
        BAD_CAST "QQ==",
        0);

    test_buffer_base64_node_content_read_with_max_size_case_success(
        "xmlSecBufferBase64NodeContentReadWithMaxSize - empty content with maxSize greater than 0",
        BAD_CAST "",
        5,
        NULL,
        0);
    test_buffer_base64_node_content_read_with_max_size_case_success(
        "xmlSecBufferBase64NodeContentReadWithMaxSize - whitespace-only content with maxSize greater than 0",
        BAD_CAST " \n\t ",
        5,
        NULL,
        0);
}

/* A freshly created zero-size buffer has no data pointer (the buffer does
 * not allocate until it grows), so the maxSize 0 rejection must not pass
 * the NULL pointer to the decoder. */
static void
test_buffer_base64_node_content_read_with_max_size_zero_fresh_buffer(void) {
    xmlDocPtr doc = NULL;
    xmlSecBufferPtr buf = NULL;
    xmlNodePtr node;
    int ret;

    testStart("xmlSecBufferBase64NodeContentReadWithMaxSize - maxSize 0 with a fresh buffer is rejected");

    doc = test_buffer_create_doc_with_content(BAD_CAST "AQID");
    if(doc == NULL) {
        testLog("Error: failed to create the test document\n");
        testFinishedFailure();
        return;
    }
    node = xmlDocGetRootElement(doc);
    if(node == NULL) {
        testLog("Error: failed to get the document root element\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    buf = xmlSecBufferCreate(0);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate(0) failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferBase64NodeContentReadWithMaxSize(buf, node, 0);
    if((ret >= 0) || (!xmlSecBufferIsEmpty(buf))) {
        testLog("Error: maxSize 0 with a fresh buffer must fail and leave the buffer empty\n");
        goto done;
    }

    xmlSecBufferDestroy(buf);
    buf = NULL;
    xmlFreeDoc(doc);
    doc = NULL;
    testFinishedSuccess();
    return;

done:
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
        buf = NULL;
    }
    if(doc != NULL) {
        xmlFreeDoc(doc);
    }
    testFinishedFailure();
}

/* ------------------------------------------------------------------ */
/* xmlSecBuffer grow / realloc path test                               */
/* ------------------------------------------------------------------ */

static void
test_buffer_grow_beyond_initial_allocation(void) {
    xmlSecBufferPtr buf = NULL;
    const xmlSecByte head[] = { 'A', 'B', 'C', 'D', 'E', 'F' };
    xmlSecSize headLen = sizeof(head);
    xmlSecSize bigLen = 2048;
    xmlSecByte* big = NULL;
    xmlSecSize ii;

    testStart("xmlSecBufferAppend - grow beyond initial allocation (realloc path)");
    test_buffer_reset_default_alloc_mode();

    buf = xmlSecBufferCreate(0);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate(0) failed\n");
        goto done;
    }

    /* first append allocates the buffer (data was NULL -> xmlMalloc path) */
    if(xmlSecBufferAppend(buf, head, headLen) < 0) {
        testLog("Error: initial xmlSecBufferAppend failed\n");
        goto done;
    }

    /* build a payload large enough to force a regrowth (xmlRealloc path) */
    big = (xmlSecByte*)malloc(bigLen);
    if(big == NULL) {
        testLog("Error: malloc for grow payload failed\n");
        goto done;
    }
    for(ii = 0; ii < bigLen; ++ii) {
        big[ii] = (xmlSecByte)(ii & 0xFF);
    }

    if(xmlSecBufferAppend(buf, big, bigLen) < 0) {
        testLog("Error: xmlSecBufferAppend (grow) failed\n");
        goto done;
    }

    /* total size must be head + big */
    if(xmlSecBufferGetSize(buf) != (headLen + bigLen)) {
        testLog("Error: size=" XMLSEC_SIZE_FMT " expected " XMLSEC_SIZE_FMT "\n",
            xmlSecBufferGetSize(buf), headLen + bigLen);
        goto done;
    }

    /* the pre-existing head bytes must be preserved across the regrowth */
    if(memcmp(xmlSecBufferGetData(buf), head, headLen) != 0) {
        testLog("Error: head bytes were not preserved after regrowth\n");
        goto done;
    }

    /* and the appended payload must be intact */
    if(memcmp(xmlSecBufferGetData(buf) + headLen, big, bigLen) != 0) {
        testLog("Error: appended payload does not match after regrowth\n");
        goto done;
    }

    free(big);
    big = NULL;
    xmlSecBufferDestroy(buf);
    buf = NULL;
    testFinishedSuccess();
    return;

done:
    if(big != NULL) {
        free(big);
    }
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
        buf = NULL;
    }
    testFinishedFailure();
}

/* ------------------------------------------------------------------ */
/* xmlSecMemEqual / xmlSecMemCleanse tests                             */
/* ------------------------------------------------------------------ */

static void
test_buffer_mem_equal(void) {
    const xmlSecByte a[] = { 0x00, 0x11, 0x22, 0x33, 0xFF };
    const xmlSecByte b[] = { 0x00, 0x11, 0x22, 0x33, 0xFF };
    const xmlSecByte c[] = { 0x00, 0x11, 0x22, 0x34, 0xFF };

    testStart("xmlSecMemEqual");

    /* identical buffers -> equal */
    if(xmlSecMemEqual(a, b, sizeof(a)) != 1) {
        testLog("Error: xmlSecMemEqual should report equal buffers as equal\n");
        testFinishedFailure();
        return;
    }

    /* differing buffers -> not equal */
    if(xmlSecMemEqual(a, c, sizeof(a)) != 0) {
        testLog("Error: xmlSecMemEqual should report differing buffers as not equal\n");
        testFinishedFailure();
        return;
    }

    /* zero length -> trivially equal */
    if(xmlSecMemEqual(a, c, 0) != 1) {
        testLog("Error: xmlSecMemEqual with size 0 should return 1\n");
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

static void
test_buffer_mem_cleanse(void) {
    unsigned char block[16];
    size_t ii;
    int allZero;

    testStart("xmlSecMemCleanse");

    /* NULL / zero-size calls must be safe no-ops */
    xmlSecMemCleanse(NULL, 0);
    xmlSecMemCleanse(block, 0);

    /* fill with a non-zero pattern, then wipe and verify all bytes are zero */
    for(ii = 0; ii < sizeof(block); ++ii) {
        block[ii] = (unsigned char)(0xA5 + ii);
    }

    xmlSecMemCleanse(block, sizeof(block));

    allZero = 1;
    for(ii = 0; ii < sizeof(block); ++ii) {
        if(block[ii] != 0) {
            allZero = 0;
            break;
        }
    }
    if(!allZero) {
        testLog("Error: xmlSecMemCleanse did not zero the memory block\n");
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

/* ------------------------------------------------------------------ */
/* xmlSecBufferReadFile / xmlSecBufferDebugHexDump tests               */
/* ------------------------------------------------------------------ */

static void
test_buffer_read_file(void) {
    xmlSecBufferPtr buf = NULL;
    char tmpName[160] = { '\0' };
    char tmpNameMissing[160] = { '\0' };
    const xmlSecByte payload[] = { 0x00, 0x01, 0x02, 0xAB, 0xCD, 0xEF, 0xFF };
    FILE* f = NULL;
    int fileCreated = 0;

    testStart("xmlSecBufferReadFile");
    test_buffer_reset_default_alloc_mode();

    if(testMakeTempFileName(tmpName, sizeof(tmpName), "readfile_tmp.bin") < 0) {
        testLog("Error: failed to build temp file name\n");
        testFinishedFailure();
        return;
    }
    /* A name under the temp dir that is intentionally never created, for the
     * missing-file negative test (avoids a CWD-relative hardcoded name). */
    if(testMakeTempFileName(tmpNameMissing, sizeof(tmpNameMissing), "readfile_missing.bin") < 0) {
        testLog("Error: failed to build missing-file temp name\n");
        testFinishedFailure();
        return;
    }

    /* write a known payload to a temp file in the temp directory */
#ifndef _MSC_VER
    f = fopen(tmpName, "wb");
#else
    fopen_s(&f, tmpName, "wb");
#endif
    if(f == NULL) {
        testLog("Error: failed to create temp file '%s'\n", tmpName);
        goto done;
    }
    fileCreated = 1;
    if(fwrite(payload, 1, sizeof(payload), f) != sizeof(payload)) {
        testLog("Error: failed to write temp file payload\n");
        goto done;
    }
    if(fclose(f) != 0) {
        testLog("Error: failed to close temp file '%s'\n", tmpName);
        f = NULL;
        goto done;
    }
    f = NULL;

    buf = xmlSecBufferCreate(0);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate(0) failed\n");
        goto done;
    }

    if(xmlSecBufferReadFile(buf, tmpName) < 0) {
        testLog("Error: xmlSecBufferReadFile failed for an existing file\n");
        goto done;
    }

    if(xmlSecBufferGetSize(buf) != sizeof(payload)) {
        testLog("Error: size=" XMLSEC_SIZE_FMT " expected " XMLSEC_SIZE_FMT "\n",
            xmlSecBufferGetSize(buf), sizeof(payload));
        goto done;
    }
    if(memcmp(xmlSecBufferGetData(buf), payload, sizeof(payload)) != 0) {
        testLog("Error: read file content does not match the written payload\n");
        goto done;
    }

    /* a missing file must be rejected */
    if(xmlSecBufferReadFile(buf, tmpNameMissing) >= 0) {
        testLog("Error: xmlSecBufferReadFile should fail for a missing file\n");
        goto done;
    }

    xmlSecBufferDestroy(buf);
    buf = NULL;
    if(fileCreated) {
        test_buffer_remove_temp_file(tmpName);
    }
    testFinishedSuccess();
    return;

done:
    if(f != NULL) {
        if(fclose(f) != 0) {
            testLog("Error: failed to close temp file '%s'\n", tmpName);
        }
    }
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
        buf = NULL;
    }
    if(fileCreated) {
        test_buffer_remove_temp_file(tmpName);
    }
    testFinishedFailure();
}

static void
test_buffer_debug_hex_dump(void) {
    xmlSecBufferPtr buf = NULL;
    char tmpName[160] = { '\0' };
    const xmlSecByte data[] = { 0x00, 0x01, 0x7F, 0x80, 0xFF };
    FILE* f = NULL;
    char line[64];
    int fileCreated = 0;

    testStart("xmlSecBufferDebugHexDump");
    test_buffer_reset_default_alloc_mode();

    if(testMakeTempFileName(tmpName, sizeof(tmpName), "hexdump_tmp.txt") < 0) {
        testLog("Error: failed to build temp file name\n");
        testFinishedFailure();
        return;
    }

    buf = xmlSecBufferCreate(0);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate(0) failed\n");
        goto done;
    }
    if(xmlSecBufferAppend(buf, data, sizeof(data)) < 0) {
        testLog("Error: xmlSecBufferAppend failed\n");
        goto done;
    }

#ifndef _MSC_VER
    f = fopen(tmpName, "w");
#else
    fopen_s(&f, tmpName, "w");
#endif
    if(f == NULL) {
        testLog("Error: failed to create hex dump temp file\n");
        goto done;
    }
    fileCreated = 1;

    xmlSecBufferDebugHexDump(buf, f);
    if(fclose(f) != 0) {
        testLog("Error: failed to close hex dump temp file '%s'\n", tmpName);
        f = NULL;
        goto done;
    }
    f = NULL;

#ifndef _MSC_VER
    f = fopen(tmpName, "r");
#else
    fopen_s(&f, tmpName, "r");
#endif
    if(f == NULL) {
        testLog("Error: failed to reopen hex dump temp file\n");
        goto done;
    }
    if(fgets(line, sizeof(line), f) == NULL) {
        testLog("Error: failed to read hex dump output\n");
        goto done;
    }
    if(fclose(f) != 0) {
        testLog("Error: failed to close hex dump temp file '%s'\n", tmpName);
    }
    f = NULL;

    /* 5 bytes (< 32) -> a single line of lowercase hex, no trailing newline */
    if(strcmp(line, "00017f80ff") != 0) {
        testLog("Error: hex dump output '%s' expected '00017f80ff'\n", line);
        goto done;
    }

    xmlSecBufferDestroy(buf);
    buf = NULL;
    if(fileCreated) {
        test_buffer_remove_temp_file(tmpName);
    }
    testFinishedSuccess();
    return;

done:
    if(f != NULL) {
        if(fclose(f) != 0) {
            testLog("Error: failed to close hex dump temp file '%s'\n", tmpName);
        }
    }
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
        buf = NULL;
    }
    if(fileCreated) {
        test_buffer_remove_temp_file(tmpName);
    }
    testFinishedFailure();
}

/* ------------------------------------------------------------------ */
/* xmlSecBufferCreateOutputBuffer test                                 */
/* ------------------------------------------------------------------ */

static void
test_buffer_create_output_buffer(void) {
    xmlSecBufferPtr buf = NULL;
    xmlOutputBufferPtr out = NULL;
    const char* text = "hello output buffer";

    testStart("xmlSecBufferCreateOutputBuffer");
    test_buffer_reset_default_alloc_mode();

    /* NULL input must be rejected */
    if(xmlSecBufferCreateOutputBuffer(NULL) != NULL) {
        testLog("Error: xmlSecBufferCreateOutputBuffer(NULL) should return NULL\n");
        testFinishedFailure();
        return;
    }

    buf = xmlSecBufferCreate(0);
    if(buf == NULL) {
        testLog("Error: xmlSecBufferCreate(0) failed\n");
        goto done;
    }

    out = xmlSecBufferCreateOutputBuffer(buf);
    if(out == NULL) {
        testLog("Error: xmlSecBufferCreateOutputBuffer returned NULL\n");
        goto done;
    }

    /* writing through the libxml output buffer must land in the xmlSecBuffer */
    if(xmlOutputBufferWrite(out, (int)strlen(text), text) < 0) {
        testLog("Error: xmlOutputBufferWrite failed\n");
        goto done;
    }
    if(xmlOutputBufferClose(out) != 0) {
        testLog("Error: xmlOutputBufferClose failed\n");
    }
    /* A failed xmlOutputBufferClose() still frees the output buffer (libxml2
     * behavior), so clearing `out` is safe: no leak, and the done: path will not
     * double-close it. We do not goto done here because the size/content checks
     * below are the real verification -- if the failed close lost data, they fail. */
    out = NULL;

    if(xmlSecBufferGetSize(buf) != strlen(text)) {
        testLog("Error: size=" XMLSEC_SIZE_FMT " expected " XMLSEC_SIZE_FMT "\n",
            xmlSecBufferGetSize(buf), strlen(text));
        goto done;
    }
    if(memcmp(xmlSecBufferGetData(buf), text, strlen(text)) != 0) {
        testLog("Error: output buffer content does not match the written text\n");
        goto done;
    }

    xmlSecBufferDestroy(buf);
    buf = NULL;
    testFinishedSuccess();
    return;

done:
    if(out != NULL) {
        if(xmlOutputBufferClose(out) != 0) {
            testLog("Error: xmlOutputBufferClose failed\n");
        }
    }
    if(buf != NULL) {
        xmlSecBufferDestroy(buf);
        buf = NULL;
    }
    testFinishedFailure();
}

/* ------------------------------------------------------------------ */
/* Public entry point                                                  */
/* ------------------------------------------------------------------ */

/**
 * @brief Runs all buffer unit tests.
 * @return 1 on overall success, 0 on failure.
 */
int
test_buffer(void) {
    testGroupStart("buffer");

    test_buffer_default_alloc_mode();
    test_buffer_default_alloc_mode_one_and_half();
    test_buffer_create_destroy();
    test_buffer_create_zero_size();
    test_buffer_create_destroy_with_initial_size();
    test_buffer_empty();
    test_buffer_is_empty();
    test_buffer_set_get_data();
    test_buffer_set_get_size();
    test_buffer_set_get_max_size();
    test_buffer_swap();
    test_buffer_append();
    test_buffer_prepend();
    test_buffer_remove_head();
    test_buffer_remove_tail();
    test_buffer_reverse();
    test_buffer_hex_read();
    test_buffer_base64_node_content_read_with_max_size();
    test_buffer_base64_node_content_read_with_max_size_zero_fresh_buffer();
    test_buffer_grow_beyond_initial_allocation();
    test_buffer_mem_equal();
    test_buffer_mem_cleanse();
    test_buffer_read_file();
    test_buffer_debug_hex_dump();
    test_buffer_create_output_buffer();

    return testGroupFinished();
}
