/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library unit tests for <xmlsec/xmlsec.h> functions.
 */
/* must be included before any other xmlsec header */
#include "unit_tests.h"

#include <xmlsec/private/xmltree.h>

/******************************************************************************
 *
 * src/xmlsec.c: xmlSecStrlen / xmlSecAllocModeSetDefault / xmlSecAllocModeGrowSize / xmlSecCheckVersionExt
 *
 *****************************************************************************/
static void
test_xmlSecStrlen_null(void) {
    testStart("xmlSecStrlen(NULL)");

    if(xmlSecStrlen(NULL) != 0) {
        testLog("Error: xmlSecStrlen(NULL) should return 0\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_xmlSecStrlen_string(void) {
    testStart("xmlSecStrlen(\"abc\")");

    if(xmlSecStrlen(BAD_CAST "abc") != 3) {
        testLog("Error: xmlSecStrlen(\"abc\") should return 3\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_xmlSecCheckVersionExt_exact_match(void) {
    testStart("xmlSecCheckVersionExt exact match (self)");

    if(xmlSecCheckVersionExt(XMLSEC_VERSION_MAJOR, XMLSEC_VERSION_MINOR,
            XMLSEC_VERSION_SUBMINOR, xmlSecCheckVersionExactMatch) != 1) {
        testLog("Error: exact match against own version should return 1\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_xmlSecCheckVersionExt_abi_compatible(void) {
    testStart("xmlSecCheckVersionExt ABI compatible (self)");

    if(xmlSecCheckVersionExt(XMLSEC_VERSION_MAJOR, XMLSEC_VERSION_MINOR,
            XMLSEC_VERSION_SUBMINOR, xmlSecCheckVersionABICompatible) != 1) {
        testLog("Error: ABI-compatible check against own version should return 1\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_xmlSecCheckVersionExt_major_mismatch(void) {
    testStart("xmlSecCheckVersionExt major mismatch");

    if(xmlSecCheckVersionExt(XMLSEC_VERSION_MAJOR + 1, XMLSEC_VERSION_MINOR,
            XMLSEC_VERSION_SUBMINOR, xmlSecCheckVersionExactMatch) != 0) {
        testLog("Error: major version mismatch should return 0\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_xmlSecCheckVersionExt_invalid_mode(void) {
    testStart("xmlSecCheckVersionExt invalid mode (default case)");

    /* an out-of-range mode must be rejected (exercises the switch default) */
    if(xmlSecCheckVersionExt(XMLSEC_VERSION_MAJOR, XMLSEC_VERSION_MINOR,
            XMLSEC_VERSION_SUBMINOR, (xmlSecCheckVersionMode)99) != 0) {
        testLog("Error: invalid mode should return 0\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_xmlSecCheckVersionExt_abi_mismatch_minor_lower(void) {
    testStart("xmlSecCheckVersionExt ABI compatible (lower minor)");

    if(XMLSEC_VERSION_MINOR == 0) {
        testLog("Info: lower-minor ABI check skipped because current minor is 0\n");
        testFinishedSuccess();
        return;
    }

    if(xmlSecCheckVersionExt(XMLSEC_VERSION_MAJOR, XMLSEC_VERSION_MINOR - 1,
            XMLSEC_VERSION_SUBMINOR, xmlSecCheckVersionABICompatible) != 0) {
        testLog("Error: ABI-compatible check with a lower minor version should return 0\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_xmlSecCheckVersionExt_abi_lower_subminor(void) {
    testStart("xmlSecCheckVersionExt ABI compatible (lower subminor)");

    if(XMLSEC_VERSION_SUBMINOR == 0) {
        testLog("Info: lower-subminor ABI check skipped because current subminor is 0\n");
        testFinishedSuccess();
        return;
    }

    /* the library subminor version must be greater than or equal to the
     * required one, so a lower required subminor version is accepted */
    if(xmlSecCheckVersionExt(XMLSEC_VERSION_MAJOR, XMLSEC_VERSION_MINOR,
            XMLSEC_VERSION_SUBMINOR - 1, xmlSecCheckVersionABICompatible) != 1) {
        testLog("Error: ABI-compatible check with a lower subminor version should return 1\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_xmlSecCheckVersionExt_abi_higher_minor(void) {
    testStart("xmlSecCheckVersionExt ABI compatible (higher minor)");

    if(xmlSecCheckVersionExt(XMLSEC_VERSION_MAJOR, XMLSEC_VERSION_MINOR + 1,
            XMLSEC_VERSION_SUBMINOR, xmlSecCheckVersionABICompatible) != 0) {
        testLog("Error: ABI-compatible check with a higher minor version should return 0\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_xmlSecCheckVersionExt_abi_higher_subminor(void) {
    testStart("xmlSecCheckVersionExt ABI compatible (higher subminor)");

    if(xmlSecCheckVersionExt(XMLSEC_VERSION_MAJOR, XMLSEC_VERSION_MINOR,
            XMLSEC_VERSION_SUBMINOR + 1, xmlSecCheckVersionABICompatible) != 0) {
        testLog("Error: ABI-compatible check with a higher subminor version should return 0\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_xmlSecCheckVersionExt_exact_mismatch_minor_lower(void) {
    testStart("xmlSecCheckVersionExt exact match (lower minor)");

    if(XMLSEC_VERSION_MINOR == 0) {
        testLog("Info: lower-minor exact-match check skipped because current minor is 0\n");
        testFinishedSuccess();
        return;
    }

    if(xmlSecCheckVersionExt(XMLSEC_VERSION_MAJOR, XMLSEC_VERSION_MINOR - 1,
            XMLSEC_VERSION_SUBMINOR, xmlSecCheckVersionExactMatch) != 0) {
        testLog("Error: exact match with a lower minor version should return 0\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_xmlSecCheckVersionExt_exact_mismatch_minor_higher(void) {
    testStart("xmlSecCheckVersionExt exact match (higher minor)");

    if(xmlSecCheckVersionExt(XMLSEC_VERSION_MAJOR, XMLSEC_VERSION_MINOR + 1,
            XMLSEC_VERSION_SUBMINOR, xmlSecCheckVersionExactMatch) != 0) {
        testLog("Error: exact match with a higher minor version should return 0\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_xmlSecCheckVersionExt_exact_mismatch_subminor_lower(void) {
    testStart("xmlSecCheckVersionExt exact match (lower subminor)");

    if(XMLSEC_VERSION_SUBMINOR == 0) {
        testLog("Info: lower-subminor exact-match check skipped because current subminor is 0\n");
        testFinishedSuccess();
        return;
    }

    if(xmlSecCheckVersionExt(XMLSEC_VERSION_MAJOR, XMLSEC_VERSION_MINOR,
            XMLSEC_VERSION_SUBMINOR - 1, xmlSecCheckVersionExactMatch) != 0) {
        testLog("Error: exact match with a lower subminor version should return 0\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_xmlSecCheckVersionExt_exact_mismatch_subminor_higher(void) {
    testStart("xmlSecCheckVersionExt exact match (higher subminor)");

    if(xmlSecCheckVersionExt(XMLSEC_VERSION_MAJOR, XMLSEC_VERSION_MINOR,
            XMLSEC_VERSION_SUBMINOR + 1, xmlSecCheckVersionExactMatch) != 0) {
        testLog("Error: exact match with a higher subminor version should return 0\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_xmlSecCheckVersionExt_negative_components(void) {
    testStart("xmlSecCheckVersionExt negative components (abi compatible)");

    if(xmlSecCheckVersionExt(XMLSEC_VERSION_MAJOR, -1,
            XMLSEC_VERSION_SUBMINOR, xmlSecCheckVersionABICompatible) != 0) {
        testLog("Error: ABI-compatible check with a negative minor version should return 0\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecCheckVersionExt(XMLSEC_VERSION_MAJOR, XMLSEC_VERSION_MINOR, -1,
            xmlSecCheckVersionABICompatible) != 0) {
        testLog("Error: ABI-compatible check with a negative subminor version should return 0\n");
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

static void
test_xmlSecAllocModeSetDefault_get_default(void) {
    xmlSecAllocMode modes[] = {
        xmlSecAllocModeDouble,
        xmlSecAllocModeExact,
        xmlSecAllocModeOneAndHalf
    };
    xmlSecSize ii;
    xmlSecAllocMode defaultMode;

    testStart("xmlSecAllocModeSetDefault/xmlSecAllocModeGetDefault");

    /* remember the current default and restore it on exit */
    defaultMode = xmlSecAllocModeGetDefault();

    for(ii = 0; ii < (sizeof(modes) / sizeof(modes[0])); ++ii) {
        xmlSecAllocModeSetDefault(modes[ii]);
        if(xmlSecAllocModeGetDefault() != modes[ii]) {
            testLog("Error: xmlSecAllocModeGetDefault did not return the mode set by xmlSecAllocModeSetDefault\n");
            xmlSecAllocModeSetDefault(defaultMode);
            testFinishedFailure();
            return;
        }
    }

    /* the library-wide default is xmlSecAllocModeOneAndHalf */
    if(defaultMode != xmlSecAllocModeOneAndHalf) {
        testLog("Error: unexpected library-wide default alloc mode, got=%d expected=%d\n",
            (int)defaultMode, (int)xmlSecAllocModeOneAndHalf);
        xmlSecAllocModeSetDefault(defaultMode);
        testFinishedFailure();
        return;
    }

    xmlSecAllocModeSetDefault(defaultMode);
    testFinishedSuccess();
}

/* xmlSecAllocModeGrowSize test parameters: the function is a pure computation,
 * all expected values below are computed from these defines */
#define XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA       16
#define XMLSEC_GROW_SIZE_TEST_GROW_MAX_SIZE_DELTA       (4 * XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA)
#define XMLSEC_GROW_SIZE_TEST_SMALL_SIZE      XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA
#define XMLSEC_GROW_SIZE_TEST_MED_SIZE        (3 * XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA)
#define XMLSEC_GROW_SIZE_TEST_BIG_SIZE        (8 * XMLSEC_GROW_SIZE_TEST_GROW_MAX_SIZE_DELTA)

static void
test_xmlSecAllocModeGrowSize_exact(void) {
    static const xmlSecSize sizes[] = {
        0,
        XMLSEC_GROW_SIZE_TEST_SMALL_SIZE,
        XMLSEC_GROW_SIZE_TEST_MED_SIZE,
        XMLSEC_GROW_SIZE_TEST_BIG_SIZE
    };
    xmlSecSize ii;
    xmlSecSize expected;

    testStart("xmlSecAllocModeGrowSize exact mode");

    /* exact mode grows by the min delta; the max delta never clamps it
     * (the library requires maxDelta == 0 or maxDelta >= minDelta) */
    for(ii = 0; ii < (sizeof(sizes) / sizeof(sizes[0])); ++ii) {
        expected = sizes[ii] + XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA;
        if(xmlSecAllocModeGrowSize(xmlSecAllocModeExact, sizes[ii],
                XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA, 0) != expected) {
            testLog("Error: exact growth from " XMLSEC_SIZE_FMT " should be " XMLSEC_SIZE_FMT "\n",
                    sizes[ii], expected);
            testFinishedFailure();
            return;
        }
        if(xmlSecAllocModeGrowSize(xmlSecAllocModeExact, sizes[ii],
                XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA, XMLSEC_GROW_SIZE_TEST_GROW_MAX_SIZE_DELTA) != expected) {
            testLog("Error: exact growth from " XMLSEC_SIZE_FMT " with a max delta should be " XMLSEC_SIZE_FMT "\n",
                    sizes[ii], expected);
            testFinishedFailure();
            return;
        }
    }

    testFinishedSuccess();
}

static void
test_xmlSecAllocModeGrowSize_one_and_half(void) {
    testStart("xmlSecAllocModeGrowSize one-and-half mode");

    /* the initial growth (size == 0) is clamped to the min delta */
    if(xmlSecAllocModeGrowSize(xmlSecAllocModeOneAndHalf, 0,
            XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA, XMLSEC_GROW_SIZE_TEST_GROW_MAX_SIZE_DELTA)
            != XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA) {
        testLog("Error: the initial one-and-half growth should be the min delta\n");
        testFinishedFailure();
        return;
    }

    /* a small size grows by the min delta (half of the size is below the min delta) */
    if(xmlSecAllocModeGrowSize(xmlSecAllocModeOneAndHalf, XMLSEC_GROW_SIZE_TEST_SMALL_SIZE,
            XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA, XMLSEC_GROW_SIZE_TEST_GROW_MAX_SIZE_DELTA)
            != (XMLSEC_GROW_SIZE_TEST_SMALL_SIZE + XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA)) {
        testLog("Error: a small one-and-half growth should be the size plus the min delta\n");
        testFinishedFailure();
        return;
    }

    /* a medium size grows by 1.5x (the delta is within the [min, max] range) */
    if(xmlSecAllocModeGrowSize(xmlSecAllocModeOneAndHalf, XMLSEC_GROW_SIZE_TEST_MED_SIZE,
            XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA, XMLSEC_GROW_SIZE_TEST_GROW_MAX_SIZE_DELTA)
            != (XMLSEC_GROW_SIZE_TEST_MED_SIZE + (XMLSEC_GROW_SIZE_TEST_MED_SIZE / 2))) {
        testLog("Error: a medium one-and-half growth should be the size plus half of the size\n");
        testFinishedFailure();
        return;
    }

    /* a big size grows by the max delta (half of the size is above the max delta) */
    if(xmlSecAllocModeGrowSize(xmlSecAllocModeOneAndHalf, XMLSEC_GROW_SIZE_TEST_BIG_SIZE,
            XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA, XMLSEC_GROW_SIZE_TEST_GROW_MAX_SIZE_DELTA)
            != (XMLSEC_GROW_SIZE_TEST_BIG_SIZE + XMLSEC_GROW_SIZE_TEST_GROW_MAX_SIZE_DELTA)) {
        testLog("Error: a big one-and-half growth should be the size plus the max delta\n");
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

static void
test_xmlSecAllocModeGrowSize_double(void) {
    testStart("xmlSecAllocModeGrowSize double mode");

    /* the initial growth (size == 0) is clamped to the min delta */
    if(xmlSecAllocModeGrowSize(xmlSecAllocModeDouble, 0,
            XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA, XMLSEC_GROW_SIZE_TEST_GROW_MAX_SIZE_DELTA)
            != XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA) {
        testLog("Error: the initial double growth should be the min delta\n");
        testFinishedFailure();
        return;
    }

    /* a medium size grows by 2x (the delta is within the [min, max] range) */
    if(xmlSecAllocModeGrowSize(xmlSecAllocModeDouble, XMLSEC_GROW_SIZE_TEST_MED_SIZE,
            XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA, XMLSEC_GROW_SIZE_TEST_GROW_MAX_SIZE_DELTA)
            != (2 * XMLSEC_GROW_SIZE_TEST_MED_SIZE)) {
        testLog("Error: a medium double growth should be twice the size\n");
        testFinishedFailure();
        return;
    }

    /* a big size grows by the max delta when the max delta is set */
    if(xmlSecAllocModeGrowSize(xmlSecAllocModeDouble, XMLSEC_GROW_SIZE_TEST_BIG_SIZE,
            XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA, XMLSEC_GROW_SIZE_TEST_GROW_MAX_SIZE_DELTA)
            != (XMLSEC_GROW_SIZE_TEST_BIG_SIZE + XMLSEC_GROW_SIZE_TEST_GROW_MAX_SIZE_DELTA)) {
        testLog("Error: a big double growth should be the size plus the max delta\n");
        testFinishedFailure();
        return;
    }

    /* a big size grows by 2x when the max delta is not set (unlimited growth) */
    if(xmlSecAllocModeGrowSize(xmlSecAllocModeDouble, XMLSEC_GROW_SIZE_TEST_BIG_SIZE,
            XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA, 0)
            != (2 * XMLSEC_GROW_SIZE_TEST_BIG_SIZE)) {
        testLog("Error: an unlimited double growth should be twice the size\n");
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

static void
test_xmlSecAllocModeGrowSize_delta_bounds(void) {
    testStart("xmlSecAllocModeGrowSize delta bounds and invalid arguments");

    /* minDelta == maxDelta is a valid boundary */
    if(xmlSecAllocModeGrowSize(xmlSecAllocModeExact, 0,
            XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA, XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA)
            != XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA) {
        testLog("Error: growth with min delta equal to max delta should be the min delta\n");
        testFinishedFailure();
        return;
    }

    /* the min delta must be non-zero */
    if(xmlSecAllocModeGrowSize(xmlSecAllocModeExact, 0, 0, 0) != 0) {
        testLog("Error: a zero min delta should be rejected\n");
        testFinishedFailure();
        return;
    }

    /* a non-zero max delta must not be less than the min delta */
    if(xmlSecAllocModeGrowSize(xmlSecAllocModeExact, 0,
            XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA,
            (XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA - 1)) != 0) {
        testLog("Error: a max delta less than the min delta should be rejected\n");
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

static void
test_xmlSecAllocModeGrowSize_overflow(void) {
    static const xmlSecAllocMode modes[] = {
        xmlSecAllocModeExact,
        xmlSecAllocModeOneAndHalf,
        xmlSecAllocModeDouble
    };
    xmlSecSize ii;

    testStart("xmlSecAllocModeGrowSize overflow");

    /* a size at the maximum overflows in every mode */
    for(ii = 0; ii < (sizeof(modes) / sizeof(modes[0])); ++ii) {
        if(xmlSecAllocModeGrowSize(modes[ii], XMLSEC_SIZE_MAX,
                XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA, XMLSEC_GROW_SIZE_TEST_GROW_MAX_SIZE_DELTA) != 0) {
            testLog("Error: growth from XMLSEC_SIZE_MAX should fail with an overflow error\n");
            testFinishedFailure();
            return;
        }
    }

    /* the largest size that still fits: exact growth reaches exactly XMLSEC_SIZE_MAX */
    if(xmlSecAllocModeGrowSize(xmlSecAllocModeExact,
            (XMLSEC_SIZE_MAX - XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA),
            XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA, 0) != XMLSEC_SIZE_MAX) {
        testLog("Error: exact growth of the largest fitting size should reach XMLSEC_SIZE_MAX\n");
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

static void
test_xmlSecAllocModeGrowSize_invalid_mode(void) {
    testStart("xmlSecAllocModeGrowSize invalid mode");

    /* an out-of-range mode must be rejected (exercises the switch default) */
    if(xmlSecAllocModeGrowSize((xmlSecAllocMode)99, 0,
            XMLSEC_GROW_SIZE_TEST_GROW_MIN_SIZE_DELTA, 0) != 0) {
        testLog("Error: an invalid alloc mode should return 0\n");
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

int
test_xmlsec(void) {
    int success = 1;

    testGroupStart("xmlsec core helpers");

    test_xmlSecStrlen_null();
    test_xmlSecStrlen_string();
    test_xmlSecCheckVersionExt_exact_match();
    test_xmlSecCheckVersionExt_abi_compatible();
    test_xmlSecCheckVersionExt_major_mismatch();
    test_xmlSecCheckVersionExt_invalid_mode();
    test_xmlSecCheckVersionExt_abi_mismatch_minor_lower();
    test_xmlSecCheckVersionExt_abi_lower_subminor();
    test_xmlSecCheckVersionExt_abi_higher_minor();
    test_xmlSecCheckVersionExt_abi_higher_subminor();
    test_xmlSecCheckVersionExt_exact_mismatch_minor_lower();
    test_xmlSecCheckVersionExt_exact_mismatch_minor_higher();
    test_xmlSecCheckVersionExt_exact_mismatch_subminor_lower();
    test_xmlSecCheckVersionExt_exact_mismatch_subminor_higher();
    test_xmlSecCheckVersionExt_negative_components();
    test_xmlSecAllocModeSetDefault_get_default();
    test_xmlSecAllocModeGrowSize_exact();
    test_xmlSecAllocModeGrowSize_one_and_half();
    test_xmlSecAllocModeGrowSize_double();
    test_xmlSecAllocModeGrowSize_delta_bounds();
    test_xmlSecAllocModeGrowSize_overflow();
    test_xmlSecAllocModeGrowSize_invalid_mode();

    if(testGroupFinished() != 1) { success = 0; }

    return(success);
}
