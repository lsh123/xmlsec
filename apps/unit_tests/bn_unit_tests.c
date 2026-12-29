/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library big number unit tests.
 */
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include <libxml/tree.h>

/* must be included before any other xmlsec header */
#include "xmlsec_unit_tests.h"
#include <xmlsec/private.h>

#include <xmlsec/private/bn.h>
#include <xmlsec/private/buffer.h>

/******************************************************************************
 * helpers
 *****************************************************************************/
static int
bnTestCheckData(xmlSecBnPtr bn, const xmlSecByte* expected, xmlSecSize expectedSize) {
    const xmlSecByte* actual;
    xmlSecSize actualSize;

    xmlSecAssert2(bn != NULL, 0);

    actual = xmlSecBnGetData(bn);
    actualSize = xmlSecBnGetSize(bn);
    if(actualSize != expectedSize) {
        testLog("Error: expected size=%u, got size=%u\n",
            (unsigned int)expectedSize, (unsigned int)actualSize);
        return(0);
    }

    if(expectedSize > 0) {
        if((actual == NULL) || (expected == NULL) || (memcmp(actual, expected, expectedSize) != 0)) {
            testLog("Error: BN data mismatch\n");
            return(0);
        }
    }

    return(1);
}

static int
bnTestCheckString(xmlChar* actual, const char* expected) {
    xmlSecAssert2(expected != NULL, 0);

    if((actual == NULL) || (xmlStrcmp(actual, BAD_CAST expected) != 0)) {
        testLog("Error: expected string='%s', got '%s'\n",
            expected,
            (actual != NULL) ? (const char*)actual : "NULL");
        return(0);
    }

    return(1);
}

static xmlDocPtr
bnTestCreateDoc(const xmlChar* rootName) {
    xmlDocPtr doc;
    xmlNodePtr root;

    doc = xmlNewDoc(BAD_CAST "1.0");
    if(doc == NULL) {
        return(NULL);
    }

    root = xmlNewDocNode(doc, NULL, rootName, NULL);
    if(root == NULL) {
        xmlFreeDoc(doc);
        return(NULL);
    }

    /* xmlDocSetRootElement() returns the previous root element, not an error
     * code, so there is no error condition to check here. */
    (void)xmlDocSetRootElement(doc, root);
    return(doc);
}

/******************************************************************************
 * basic buffer helpers
 *****************************************************************************/
static void
test_xmlSecBnCreateSetGetZero(void) {
    static const xmlSecByte expected[] = { 0x01, 0x02, 0x03 };
    xmlSecBnPtr bn;
    int ret;

    testStart("xmlSecBnCreate/xmlSecBnSetData/xmlSecBnGetData/xmlSecBnZero");

    bn = xmlSecBnCreate(2);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnSetData(bn, expected, sizeof(expected));
    if(ret < 0) {
        testLog("Error: xmlSecBnSetData failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    if(!bnTestCheckData(bn, expected, sizeof(expected))) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnZero(bn);
    if(xmlSecBnGetSize(bn) != 0) {
        testLog("Error: xmlSecBnZero did not clear the buffer\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

/******************************************************************************
 * string conversions
 *****************************************************************************/
static void
test_xmlSecBnFromHexString_msbNoPrefix(void) {
    static const xmlSecByte expected[] = { 0x80 };
    xmlSecBnPtr bn = NULL;
    xmlChar* str;
    int ret;

    testStart("xmlSecBnFromHexString/xmlSecBnToHexString: no MSB sign prefix");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnFromHexString(bn, BAD_CAST "  80 ");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    if(!bnTestCheckData(bn, expected, sizeof(expected))) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    str = xmlSecBnToHexString(bn);
    if(!bnTestCheckString(str, "80")) {
        xmlFree(str);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    xmlFree(str);

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnFromString_invalidCharFails(void) {
    xmlSecBnPtr bn = NULL;
    int ret;

    testStart("xmlSecBnFromString: invalid digit fails");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnFromString(bn, BAD_CAST "1G", 16);
    if(ret >= 0) {
        testLog("Error: xmlSecBnFromString unexpectedly succeeded for invalid hex digit\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnFromString_signIsRejected(void) {
    xmlSecBnPtr bn = NULL;
    int ret;

    testStart("xmlSecBnFromString: sign characters are rejected");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* a leading '-' must be rejected as an invalid digit */
    ret = xmlSecBnFromHexString(bn, BAD_CAST "-80");
    if(ret >= 0) {
        testLog("Error: xmlSecBnFromHexString unexpectedly succeeded for '-80'\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* a leading '+' must be rejected as an invalid digit too */
    ret = xmlSecBnFromDecString(bn, BAD_CAST "+255");
    if(ret >= 0) {
        testLog("Error: xmlSecBnFromDecString unexpectedly succeeded for '+255'\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnFromString_replacesExistingValue(void) {
    static const xmlSecByte expected[] = { 0x0A };
    xmlSecBnPtr bn = NULL;
    int ret;

    testStart("xmlSecBnFromString: replaces existing value (no accumulation)");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* seed the buffer with a non-zero value first */
    ret = xmlSecBnFromHexString(bn, BAD_CAST "5");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for seed '5'\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* parsing a new value must replace, not accumulate onto, the old one */
    ret = xmlSecBnFromHexString(bn, BAD_CAST "A");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for 'A'\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* expected is 0x0A (10), NOT 0x5A (90) which accumulation would produce */
    if(!bnTestCheckData(bn, expected, sizeof(expected))) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnFromString_emptyAndWhitespaceBothZero(void) {
    static const xmlSecByte expected[] = { 0x00 };
    xmlSecBnPtr bn = NULL;
    int ret;

    testStart("xmlSecBnFromString: empty and whitespace-only both yield zero");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* empty string must normalize to zero */
    ret = xmlSecBnFromHexString(bn, BAD_CAST "");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for empty string\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    if(!bnTestCheckData(bn, expected, sizeof(expected))) {
        testLog("Error: empty string did not yield zero\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* whitespace-only must normalize to the same zero representation */
    ret = xmlSecBnFromHexString(bn, BAD_CAST "   ");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for whitespace\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    if(!bnTestCheckData(bn, expected, sizeof(expected))) {
        testLog("Error: whitespace-only did not yield the same zero as empty\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnFromString_ignoresEmbeddedWhitespace(void) {
    static const xmlSecByte expected[] = { 0x01, 0x23 };
    xmlSecBnPtr bn = NULL;
    int ret;

    testStart("xmlSecBnFromString: whitespace inside the value is ignored");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* whitespace (e.g. from pretty-printed node content) is ignored anywhere
     * inside the value: " 1 2\t3 " must parse the same as "123" */
    ret = xmlSecBnFromHexString(bn, BAD_CAST " 1 2\t3 ");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for embedded whitespace\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    if(!bnTestCheckData(bn, expected, sizeof(expected))) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnFromString_vertTabAndFormFeed_rejected(void) {
    xmlSecBnPtr bn = NULL;

    testStart("xmlSecBnFromString: vertical tab and form feed are rejected");

    /* only XML whitespace (space, tab, CR, LF) is ignored inside the value;
     * '\v' (0x0B) and '\f' (0x0C) are not XML whitespace and must be rejected */
    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    if(xmlSecBnFromString(bn, BAD_CAST "\v123", 10) >= 0) {
        testLog("Error: leading '\\v' (0x0B) was accepted by xmlSecBnFromString()\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    if(xmlSecBnFromString(bn, BAD_CAST "123\f", 10) >= 0) {
        testLog("Error: trailing '\\f' (0x0C) was accepted by xmlSecBnFromString()\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    if(xmlSecBnFromHexString(bn, BAD_CAST "\v12") >= 0) {
        testLog("Error: leading '\\v' (0x0B) was accepted by xmlSecBnFromHexString()\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* sanity check: real XML whitespace is still ignored */
    if(xmlSecBnFromString(bn, BAD_CAST " 1 2\r\n3 ", 10) < 0) {
        testLog("Error: XML whitespace is no longer ignored by xmlSecBnFromString()\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnFromString_base2AndBase8_roundTrip(void) {
    xmlSecBnPtr bn = NULL;
    xmlChar* str;
    int ret;

    testStart("xmlSecBnFromString/xmlSecBnToString: base 2 and base 8 round trip");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* base 2: "1011" == 11 == 0xB */
    ret = xmlSecBnFromString(bn, BAD_CAST "1011", 2);
    if(ret < 0) {
        testLog("Error: xmlSecBnFromString failed for base 2\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    str = xmlSecBnToHexString(bn);
    if(!bnTestCheckString(str, "B")) {
        testLog("Error: base-2 value did not equal 0xB\n");
        xmlFree(str);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    xmlFree(str);

    str = xmlSecBnToString(bn, 2);
    if(!bnTestCheckString(str, "1011")) {
        testLog("Error: base-2 round trip mismatch\n");
        xmlFree(str);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    xmlFree(str);

    /* base 8: "15" == 13 == 0xD */
    ret = xmlSecBnFromString(bn, BAD_CAST "15", 8);
    if(ret < 0) {
        testLog("Error: xmlSecBnFromString failed for base 8\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    str = xmlSecBnToHexString(bn);
    if(!bnTestCheckString(str, "D")) {
        testLog("Error: base-8 value did not equal 0xD\n");
        xmlFree(str);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    xmlFree(str);

    str = xmlSecBnToString(bn, 8);
    if(!bnTestCheckString(str, "15")) {
        testLog("Error: base-8 round trip mismatch\n");
        xmlFree(str);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    xmlFree(str);

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnFromString_baseBoundsRejected(void) {
    xmlSecBnPtr bn = NULL;
    xmlChar* str;
    int ret;

    testStart("xmlSecBnFromString/xmlSecBnToString: base out of [2,16] is rejected");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* base must be > 1 */
    ret = xmlSecBnFromString(bn, BAD_CAST "A", 1);
    if(ret >= 0) {
        testLog("Error: xmlSecBnFromString unexpectedly succeeded for base=1\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* base must be <= 16 (XMLSEC_BN_REV_MAX) */
    ret = xmlSecBnFromString(bn, BAD_CAST "A", 17);
    if(ret >= 0) {
        testLog("Error: xmlSecBnFromString unexpectedly succeeded for base=17\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* ToString enforces the same bounds */
    str = xmlSecBnToString(bn, 1);
    if(str != NULL) {
        testLog("Error: xmlSecBnToString unexpectedly succeeded for base=1\n");
        xmlFree(str);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    str = xmlSecBnToString(bn, 17);
    if(str != NULL) {
        testLog("Error: xmlSecBnToString unexpectedly succeeded for base=17\n");
        xmlFree(str);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnFromString_oversizedStringRejected(void) {
    char str[XMLSEC_BN_FROM_STRING_MAX_LEN + 2];
    xmlSecBnPtr bn = NULL;
    int ret;

    testStart("xmlSecBnFromString: strings longer than the limit are rejected");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* a string of exactly the limit length must still be accepted */
    memset(str, '1', sizeof(str));
    str[XMLSEC_BN_FROM_STRING_MAX_LEN] = '\0';
    ret = xmlSecBnFromHexString(bn, BAD_CAST str);
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for a string of the maximum length\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* extend the string by one character: it must now be rejected */
    str[XMLSEC_BN_FROM_STRING_MAX_LEN] = '1';
    str[XMLSEC_BN_FROM_STRING_MAX_LEN + 1] = '\0';
    ret = xmlSecBnFromHexString(bn, BAD_CAST str);
    if(ret >= 0) {
        testLog("Error: xmlSecBnFromHexString unexpectedly succeeded for an over-long string\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* the same limit applies to the decimal entry point */
    ret = xmlSecBnFromDecString(bn, BAD_CAST str);
    if(ret >= 0) {
        testLog("Error: xmlSecBnFromDecString unexpectedly succeeded for an over-long string\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBn_maxSizeRoundTrip_allBases(void) {
    static xmlSecByte data[XMLSEC_BN_TO_STRING_MAX_SIZE];
    static const xmlSecSize bases[] = { 2, 10, 16 };
    xmlSecBnPtr bn = NULL;
    xmlChar* str;
    size_t ii;
    size_t kk;
    int ret;

    testStart("xmlSecBnToString / xmlSecBnFromString: the largest supported BN round trips in every base");

    /* the biggest BN the serializer accepts */
    for(ii = 0; ii < sizeof(data); ++ii) {
        data[ii] = 0xff;
    }

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnSetData(bn, data, sizeof(data));
    if(ret < 0) {
        testLog("Error: xmlSecBnSetData failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* the parse limit must accept every string the serializer produces, in
     * particular the long binary and decimal representations */
    for(kk = 0; kk < sizeof(bases) / sizeof(bases[0]); ++kk) {
        str = xmlSecBnToString(bn, bases[kk]);
        if(str == NULL) {
            testLog("Error: xmlSecBnToString failed for base " XMLSEC_SIZE_FMT "\n", bases[kk]);
            xmlSecBnDestroy(bn);
            bn = NULL;
            testFinishedFailure();
            return;
        }

        ret = xmlSecBnFromString(bn, str, bases[kk]);
        xmlFree(str);
        if(ret < 0) {
            testLog("Error: the base " XMLSEC_SIZE_FMT " representation of a "
                    XMLSEC_SIZE_FMT " bytes BN was rejected by xmlSecBnFromString\n",
                    bases[kk], sizeof(data));
            xmlSecBnDestroy(bn);
            bn = NULL;
            testFinishedFailure();
            return;
        }
        if(!bnTestCheckData(bn, data, sizeof(data))) {
            testLog("Error: the base " XMLSEC_SIZE_FMT " round trip did not reproduce the value\n", bases[kk]);
            xmlSecBnDestroy(bn);
            bn = NULL;
            testFinishedFailure();
            return;
        }
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnToString_largeMultiByte_roundTrip(void) {
    static const xmlSecByte expected[] = { 0x01, 0x23, 0x45, 0x67, 0x89 };
    xmlSecBnPtr bn = NULL;
    xmlChar* str;
    int ret;

    testStart("xmlSecBnToString: large multi-byte hex/decimal round trip");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* 0x123456789 == 4886718345 */
    ret = xmlSecBnFromHexString(bn, BAD_CAST "123456789");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for '123456789'\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    str = xmlSecBnToHexString(bn);
    if(!bnTestCheckString(str, "123456789")) {
        testLog("Error: hex round trip mismatch\n");
        xmlFree(str);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    xmlFree(str);

    str = xmlSecBnToDecString(bn);
    if(!bnTestCheckString(str, "4886718345")) {
        testLog("Error: decimal round trip mismatch\n");
        xmlFree(str);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    xmlFree(str);

    /* parsing the decimal form back must reproduce the exact bytes */
    ret = xmlSecBnFromDecString(bn, BAD_CAST "4886718345");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromDecString failed for '4886718345'\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    if(!bnTestCheckData(bn, expected, sizeof(expected))) {
        testLog("Error: decimal parse did not reproduce the original bytes\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnToString_zeroBnProducesZero(void) {
    xmlSecBnPtr bn = NULL;
    xmlChar* str;

    testStart("xmlSecBnToHexString/xmlSecBnToDecString: empty BN produces '0'");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    str = xmlSecBnToHexString(bn);
    if(!bnTestCheckString(str, "0")) {
        xmlFree(str);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    xmlFree(str);

    str = xmlSecBnToDecString(bn);
    if(!bnTestCheckString(str, "0")) {
        xmlFree(str);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    xmlFree(str);

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

/******************************************************************************
 * arithmetic helpers
 *****************************************************************************/
static int
testBnAdd(xmlSecBn* bn, const char * hexStart, int delta, const char * hexExpected) {
    xmlChar* str;
    int ret;

    xmlSecAssert2(bn != NULL, -1);
    xmlSecAssert2(hexStart != NULL, -1);
    xmlSecAssert2(hexExpected != NULL, -1);

    xmlSecBnZero(bn);

    ret = xmlSecBnFromHexString(bn, BAD_CAST hexStart);
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for '%s'\n", hexStart);
        return(-1);
    }

    ret = xmlSecBnAdd(bn, delta);
    if(ret < 0) {
        testLog("Error: xmlSecBnAdd failed for delta=%d\n", delta);
        return(-1);
    }

    str = xmlSecBnToHexString(bn);
    if(!bnTestCheckString(str, hexExpected)) {
        testLog("Error: xmlSecBnAdd result mismatch for start='%s' delta=%d, expected='%s', got='%s'\n", hexStart, delta, hexExpected, xmlSecErrorsSafeString(str));
        xmlFree(str);
        return(-1);
    }

    /* done */
    xmlFree(str);
    return(0);
}

static int
testBnAddWithData(xmlSecBn* bn, const char * hexStart, int delta, const char * hexExpected,
        const xmlSecByte* expectedData, xmlSecSize expectedDataSize) {
    int ret;

    xmlSecAssert2(bn != NULL, -1);
    xmlSecAssert2(hexStart != NULL, -1);
    xmlSecAssert2(hexExpected != NULL, -1);

    ret = testBnAdd(bn, hexStart, delta, hexExpected);
    if(ret < 0) {
        return(-1);
    }

    if(!bnTestCheckData(bn, expectedData, expectedDataSize)) {
        testLog("Error: xmlSecBnAdd raw data mismatch for start='%s' delta=%d\n",
            hexStart, delta);
        return(-1);
    }

    return(0);
}

static void
test_xmlSecBnAdd_updatesValue(void) {
    xmlSecBnPtr bn = NULL;

    testStart("xmlSecBnAdd: updates hex value");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* all strings are hexadecimal */
    if(testBnAdd(bn, "0100", -1, "FF") < 0) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    if(testBnAdd(bn, "FF", 1, "100") < 0) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    if(testBnAdd(bn, "100", 0x101, "201") < 0) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    if(testBnAdd(bn, "201", -0x102, "FF") < 0) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static int
testBnMul(xmlSecBn* bn, const char * hexStart, int multiplier, const char * hexExpected) {
    xmlChar* str;
    int ret;

    xmlSecAssert2(bn != NULL, -1);
    xmlSecAssert2(hexStart != NULL, -1);
    xmlSecAssert2(hexExpected != NULL, -1);

    xmlSecBnZero(bn);

    ret = xmlSecBnFromHexString(bn, BAD_CAST hexStart);
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for '%s'\n", hexStart);
        return(-1);
    }

    ret = xmlSecBnMul(bn, multiplier);
    if(ret < 0) {
        testLog("Error: xmlSecBnMul failed for multiplier=%d\n", multiplier);
        return(-1);
    }

    str = xmlSecBnToHexString(bn);
    if(!bnTestCheckString(str, hexExpected)) {
        testLog("Error: xmlSecBnMul result mismatch for start='%s' multiplier=%d, expected='%s', got='%s'\n", hexStart, multiplier, hexExpected, xmlSecErrorsSafeString(str));
        xmlFree(str);
        return(-1);
    }

    xmlFree(str);
    return(0);
}

static void
test_xmlSecBnAdd_underflowReturnsError(void) {
    xmlSecBnPtr bn = NULL;
    int ret;

    testStart("xmlSecBnAdd: underflow (result below zero) returns an error");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* all strings are hexadecimal */

    /* 5 - 10 = -5: underflow must be rejected */
    ret = xmlSecBnFromHexString(bn, BAD_CAST "5");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for '5'\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnAdd(bn, -10);
    if(ret >= 0) {
        testLog("Error: xmlSecBnAdd unexpectedly succeeded for 5 - 10 (underflow)\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* FF - 256 = -1: underflow must be rejected */
    xmlSecBnZero(bn);
    ret = xmlSecBnFromHexString(bn, BAD_CAST "FF");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for 'FF'\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnAdd(bn, -256);
    if(ret >= 0) {
        testLog("Error: xmlSecBnAdd unexpectedly succeeded for FF - 256 (underflow)\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* a negative delta on an empty (zero) BN must be rejected */
    xmlSecBnZero(bn);
    ret = xmlSecBnAdd(bn, -5);
    if(ret >= 0) {
        testLog("Error: xmlSecBnAdd unexpectedly succeeded for 0 - 5 (underflow)\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* a multi-byte (>= 4 byte) value smaller than |delta| must also be rejected */
    xmlSecBnZero(bn);
    ret = xmlSecBnFromHexString(bn, BAD_CAST "01000000");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for '01000000'\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnAdd(bn, -20000000);
    if(ret >= 0) {
        testLog("Error: xmlSecBnAdd unexpectedly succeeded for 0x01000000 - 20000000 (underflow)\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnAdd_zeroResultAndTrimBoundaries(void) {
    static const xmlSecByte zero[] = { 0x00 };
    static const xmlSecByte plus127[] = { 0x7F };
    static const xmlSecByte plus128[] = { 0x80 };
    xmlSecBnPtr bn = NULL;

    testStart("xmlSecBnAdd: zero result and 127/128 trim boundaries");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* exact zero result keeps a single zero byte */
    if(testBnAddWithData(bn, "5", -5, "0", zero, sizeof(zero)) < 0) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* 0x80 - 1 = 127: single-byte result 0x7F, nothing to trim */
    if(testBnAddWithData(bn, "80", -1, "7F", plus127, sizeof(plus127)) < 0) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* 0x81 - 1 = 128: MSB set, no 0x00 prefix is added */
    if(testBnAddWithData(bn, "81", -1, "80", plus128, sizeof(plus128)) < 0) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnAdd_bnValueUndefinedAfterUnderflow(void) {
    xmlSecBnPtr bn = NULL;
    int ret;

    testStart("xmlSecBnAdd: bn value is undefined after underflow error");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* Set bn to 10 */
    ret = xmlSecBnFromHexString(bn, BAD_CAST "0A");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for '0A'\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* Attempt 10 - 20 = -10 which should fail */
    ret = xmlSecBnAdd(bn, -20);
    if(ret >= 0) {
        testLog("Error: xmlSecBnAdd unexpectedly succeeded for underflow (10 - 20)\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* After underflow error, bn value is undefined - we only verify the function
     * returned an error as documented. Do NOT use bn after this point as its
     * state is indeterminate. */

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnAdd_trimsManyLeadingZeros(void) {
    static xmlSecByte data[300];
    xmlSecBnPtr bn = NULL;
    size_t ii;
    int ret;

    testStart("xmlSecBnAdd: many leading zero bytes are trimmed, at least one byte remains");

    /* the subtraction result is trimmed to the canonical form: a value that
     * collapses to a single byte through a long chain of borrows must end up
     * with exactly one byte */
    for(ii = 0; ii < sizeof(data); ++ii) {
        data[ii] = 0x00;
    }
    data[sizeof(data) - 1] = 0x10;

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnSetData(bn, data, sizeof(data));
    if(ret < 0) {
        testLog("Error: xmlSecBnSetData failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* 0x...0010 - 0x10 == 0 */
    ret = xmlSecBnAdd(bn, -16);
    if(ret < 0) {
        testLog("Error: xmlSecBnAdd(-16) failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    if(!bnTestCheckData(bn, (const xmlSecByte*)"\x00", 1)) {
        testLog("Error: expected a single zero byte, got " XMLSEC_SIZE_FMT " bytes\n",
                xmlSecBnGetSize(bn));
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* 0x...0100 - 0xFF == 1: the trim must stop at the first non zero byte */
    for(ii = 0; ii < sizeof(data); ++ii) {
        data[ii] = 0x00;
    }
    data[sizeof(data) - 2] = 0x01;
    ret = xmlSecBnSetData(bn, data, sizeof(data));
    if(ret < 0) {
        testLog("Error: xmlSecBnSetData failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnAdd(bn, -255);
    if(ret < 0) {
        testLog("Error: xmlSecBnAdd(-255) failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    if(!bnTestCheckData(bn, (const xmlSecByte*)"\x01", 1)) {
        testLog("Error: expected a single byte 0x01, got " XMLSEC_SIZE_FMT " bytes\n",
                xmlSecBnGetSize(bn));
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnAdd_intMinDelta(void) {
    xmlSecBnPtr bn = NULL;
    xmlChar* str;
    int ret;

    testStart("xmlSecBnAdd: INT_MIN delta (valid subtraction and underflow)");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* valid: 0xFFFFFFFF + INT_MIN == 0xFFFFFFFF - 2^31 == 0x7FFFFFFF */
    ret = xmlSecBnFromHexString(bn, BAD_CAST "FFFFFFFF");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for 'FFFFFFFF'\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnAdd(bn, INT_MIN);
    if(ret < 0) {
        testLog("Error: xmlSecBnAdd failed for 0xFFFFFFFF + INT_MIN\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    str = xmlSecBnToHexString(bn);
    if(!bnTestCheckString(str, "7FFFFFFF")) {
        testLog("Error: 0xFFFFFFFF + INT_MIN did not equal 0x7FFFFFFF\n");
        xmlFree(str);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    xmlFree(str);

    /* underflow: 0x7FFFFFFF < 2^31, so 0x7FFFFFFF + INT_MIN must be rejected */
    ret = xmlSecBnFromHexString(bn, BAD_CAST "7FFFFFFF");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for '7FFFFFFF'\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnAdd(bn, INT_MIN);
    if(ret >= 0) {
        testLog("Error: xmlSecBnAdd unexpectedly succeeded for 0x7FFFFFFF + INT_MIN (underflow)\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnMul_updatesValue(void) {
    xmlSecBnPtr bn = NULL;

    testStart("xmlSecBnMul: updates hex value");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* all strings are hexadecimal */
    if(testBnMul(bn, "ABCD", 1, "ABCD") < 0) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    if(testBnMul(bn, "80", 2, "100") < 0) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    if(testBnMul(bn, "FF", 2, "1FE") < 0) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    if(testBnMul(bn, "1234", 0x10, "12340") < 0) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnMul_largeMultiplier(void) {
    xmlSecBnPtr bn = NULL;

    testStart("xmlSecBnMul: large multipliers do not overflow");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* all strings are hexadecimal */
    if(testBnMul(bn, "10000", 0x10000, "100000000") < 0) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    if(testBnMul(bn, "FF", 0x8000000, "7F8000000") < 0) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}


static int
testBnDiv(xmlSecBn* bn, const char * hexStart, int divider, const char * hexExpected, int expectedMod) {
    xmlChar* str;
    int mod;
    int ret;

    xmlSecAssert2(bn != NULL, -1);
    xmlSecAssert2(hexStart != NULL, -1);
    xmlSecAssert2(hexExpected != NULL, -1);

    xmlSecBnZero(bn);

    ret = xmlSecBnFromHexString(bn, BAD_CAST hexStart);
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for '%s'\n", hexStart);
        return(-1);
    }

    mod = -1;
    ret = xmlSecBnDiv(bn, divider, &mod);
    if(ret < 0) {
        testLog("Error: xmlSecBnDiv failed for divider=%d\n", divider);
        return(-1);
    }
    if(mod != expectedMod) {
        testLog("Error: xmlSecBnDiv modulus mismatch for start='%s' divider=%d, expected=%d, got=%d\n",
            hexStart, divider, expectedMod, mod);
        return(-1);
    }

    str = xmlSecBnToHexString(bn);
    if(!bnTestCheckString(str, hexExpected)) {
        testLog("Error: xmlSecBnDiv result mismatch for start='%s' divider=%d, expected='%s', got='%s'\n",
            hexStart, divider, hexExpected, xmlSecErrorsSafeString(str));
        xmlFree(str);
        return(-1);
    }

    xmlFree(str);
    return(0);
}

static void
test_xmlSecBnDiv_updatesValue(void) {
    xmlSecBnPtr bn = NULL;

    testStart("xmlSecBnDiv: updates hex value and modulus");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* all strings are hexadecimal */
    if(testBnDiv(bn, "FF", 2, "7F", 1) < 0) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    if(testBnDiv(bn, "100", 0x10, "10", 0) < 0) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    if(testBnDiv(bn, "1234", 0x10, "123", 4) < 0) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    if(testBnDiv(bn, "1", 2, "0", 1) < 0) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnDiv_largeDivider(void) {
    xmlSecBnPtr bn = NULL;

    testStart("xmlSecBnDiv: large dividers do not overflow");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* all strings are hexadecimal */
    if(testBnDiv(bn, "123456789", 0x8000000, "24", 0x3456789) < 0) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    if(testBnDiv(bn, "80000000000", 0x8000000, "10000", 0) < 0) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnMulAddDiv_sequence(void) {
    xmlSecBnPtr bn = NULL;
    xmlChar* str;
    int mod;
    int ret;

    testStart("xmlSecBnMul/xmlSecBnAdd/xmlSecBnDiv: arithmetic sequence");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnFromDecString(bn, BAD_CAST "255");
    if((ret < 0) || (xmlSecBnMul(bn, 2) < 0) || (xmlSecBnAdd(bn, 5) < 0)) {
        testLog("Error: BN arithmetic setup failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    str = xmlSecBnToDecString(bn);
    if(!bnTestCheckString(str, "515")) {
        xmlFree(str);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    xmlFree(str);

    mod = -1;
    ret = xmlSecBnDiv(bn, 10, &mod);
    if((ret < 0) || (mod != 5)) {
        testLog("Error: xmlSecBnDiv failed, ret=%d mod=%d\n", ret, mod);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    str = xmlSecBnToDecString(bn);
    if(!bnTestCheckString(str, "51")) {
        xmlFree(str);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    xmlFree(str);

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnDiv_byOneKeepsValueAndSetsZeroMod(void) {
    xmlSecBnPtr bn = NULL;
    xmlChar* str;
    int mod;
    int ret;

    testStart("xmlSecBnDiv: divider one keeps value and returns zero modulus");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnFromDecString(bn, BAD_CAST "513");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromDecString failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    mod = -1;
    ret = xmlSecBnDiv(bn, 1, &mod);
    if(ret < 0) {
        testLog("Error: xmlSecBnDiv failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    if(mod != 0) {
        testLog("Error: expected modulus=0 for divider=1, got %d\n", mod);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    str = xmlSecBnToDecString(bn);
    if(!bnTestCheckString(str, "513")) {
        xmlFree(str);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    xmlFree(str);

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnDiv_byOneNormalizesLeadingZeroes(void) {
    static const xmlSecByte initial[] = { 0x00, 0x00, 0x01, 0x02 };
    static const xmlSecByte expected[] = { 0x01, 0x02 };
    xmlSecBnPtr bn = NULL;
    int mod;
    int ret;

    testStart("xmlSecBnDiv: divider one normalizes leading zeroes");

    bn = xmlSecBnCreate(sizeof(initial));
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnSetData(bn, initial, sizeof(initial));
    if(ret < 0) {
        testLog("Error: xmlSecBnSetData failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    mod = -1;
    ret = xmlSecBnDiv(bn, 1, &mod);
    if(ret < 0) {
        testLog("Error: xmlSecBnDiv failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    if(mod != 0) {
        testLog("Error: expected modulus=0 for divider=1, got %d\n", mod);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    if(!bnTestCheckData(bn, expected, sizeof(expected))) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnDiv_byOneAllZeroBnBecomesSingleZero(void) {
    static const xmlSecByte initial[] = { 0x00, 0x00 };
    static const xmlSecByte expected[] = { 0x00 };
    xmlSecBnPtr bn = NULL;
    int mod;
    int ret;

    testStart("xmlSecBnDiv: divider one on an all-zero BN yields a single zero byte");

    bn = xmlSecBnCreate(sizeof(initial));
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnSetData(bn, initial, sizeof(initial));
    if(ret < 0) {
        testLog("Error: xmlSecBnSetData failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    mod = -1;
    ret = xmlSecBnDiv(bn, 1, &mod);
    if(ret < 0) {
        testLog("Error: xmlSecBnDiv failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    if(mod != 0) {
        testLog("Error: expected modulus=0 for divider=1, got %d\n", mod);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    if(!bnTestCheckData(bn, expected, sizeof(expected))) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

/******************************************************************************
 * compare/reverse helpers
 *****************************************************************************/
static void
test_xmlSecBnReverse_reversesBytes(void) {
    static const xmlSecByte initial[] = { 0x01, 0x02, 0x03 };
    static const xmlSecByte reversed[] = { 0x03, 0x02, 0x01 };
    xmlSecBnPtr bn = NULL;
    int ret;

    testStart("xmlSecBnReverse: reverse bytes");

    bn = xmlSecBnCreate(sizeof(initial));
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnSetData(bn, initial, sizeof(initial));
    if((ret < 0) || (xmlSecBnReverse(bn) < 0)) {
        testLog("Error: xmlSecBnReverse failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    if(!bnTestCheckData(bn, reversed, sizeof(reversed))) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnCompare_ignoresLeadingZeroes(void) {
    static const xmlSecByte initial[] = { 0x00, 0x01, 0x02 };
    static const xmlSecByte expected[] = { 0x01, 0x02 };
    xmlSecBnPtr bn = NULL;
    int ret;

    testStart("xmlSecBnCompare: ignores leading zeroes");

    bn = xmlSecBnCreate(sizeof(initial));
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnSetData(bn, initial, sizeof(initial));
    if(ret < 0) {
        testLog("Error: xmlSecBnSetData failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnCompare(bn, expected, sizeof(expected));
    if(ret != 0) {
        testLog("Error: expected compare result 0, got %d\n", ret);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnCompare_greaterThanShorterData(void) {
    static const xmlSecByte initial[] = { 0x01, 0x00 };
    static const xmlSecByte smaller[] = { 0xFF };
    xmlSecBnPtr bn = NULL;
    int ret;

    testStart("xmlSecBnCompare: greater value with longer data");

    bn = xmlSecBnCreate(sizeof(initial));
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnSetData(bn, initial, sizeof(initial));
    if(ret < 0) {
        testLog("Error: xmlSecBnSetData failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnCompare(bn, smaller, sizeof(smaller));
    if(ret <= 0) {
        testLog("Error: expected positive compare result, got %d\n", ret);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnCompareReverse_greaterThanShorterData(void) {
    static const xmlSecByte initial[] = { 0x01, 0x00 };
    static const xmlSecByte smallerReverse[] = { 0xFF };
    xmlSecBnPtr bn = NULL;
    int ret;

    testStart("xmlSecBnCompareReverse: greater value with longer data");

    bn = xmlSecBnCreate(sizeof(initial));
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnSetData(bn, initial, sizeof(initial));
    if(ret < 0) {
        testLog("Error: xmlSecBnSetData failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnCompareReverse(bn, smallerReverse, sizeof(smallerReverse));
    if(ret <= 0) {
        testLog("Error: expected positive compare result, got %d\n", ret);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnCompare_sameSizeDifferentBytes(void) {
    static const xmlSecByte dataLess[] = { 0x01 };
    static const xmlSecByte dataGreater[] = { 0x02 };
    xmlSecBnPtr bn = NULL;
    int ret;

    testStart("xmlSecBnCompare: equal-size buffers with different bytes");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* bn = 0x02 > data = 0x01 (same size, different bytes) */
    ret = xmlSecBnFromHexString(bn, BAD_CAST "02");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for '02'\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnCompare(bn, dataLess, sizeof(dataLess));
    if(ret <= 0) {
        testLog("Error: expected bn(0x02) > data(0x01), got %d\n", ret);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* bn = 0x01 < data = 0x02 (same size, different bytes) */
    ret = xmlSecBnFromHexString(bn, BAD_CAST "01");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for '01'\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnCompare(bn, dataGreater, sizeof(dataGreater));
    if(ret >= 0) {
        testLog("Error: expected bn(0x01) < data(0x02), got %d\n", ret);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnCompare_emptyAndNullBranches(void) {
    static const xmlSecByte data[] = { 0x01 };
    xmlSecBnPtr bn = NULL;
    int ret;

    testStart("xmlSecBnCompare: empty and NULL branches");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* both empty -> equal */
    ret = xmlSecBnCompare(bn, NULL, 0);
    if(ret != 0) {
        testLog("Error: expected compare result 0 for two empty values, got %d\n", ret);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* bn empty, data non-empty -> bn less */
    ret = xmlSecBnCompare(bn, data, sizeof(data));
    if(ret >= 0) {
        testLog("Error: expected negative compare result (empty < data), got %d\n", ret);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* bn non-empty, data empty -> bn greater */
    ret = xmlSecBnFromHexString(bn, BAD_CAST "01");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for '01'\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnCompare(bn, NULL, 0);
    if(ret <= 0) {
        testLog("Error: expected positive compare result (data empty < bn), got %d\n", ret);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnCompare_nullDataWithNonZeroSizeFails(void) {
    xmlSecBnPtr bn = NULL;
    int ret;

    testStart("xmlSecBnCompare: NULL data with non-zero size is rejected");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* a NULL pointer with a non-zero size is an inconsistent argument and must
     * be reported as an error rather than silently compared as the value zero */
    ret = xmlSecBnCompare(bn, NULL, 3);
    if(ret >= 0) {
        testLog("Error: expected a negative result for NULL data with size=3, got %d\n", ret);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnCompareReverse(bn, NULL, 3);
    if(ret >= 0) {
        testLog("Error: expected a negative result for NULL reverse data with size=3, got %d\n", ret);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* the same for a non-empty BN */
    ret = xmlSecBnFromHexString(bn, BAD_CAST "01");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for '01'\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnCompare(bn, NULL, 1);
    if(ret >= 0) {
        testLog("Error: expected a negative result for NULL data with size=1, got %d\n", ret);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnReverse_emptyAndSingleByte(void) {
    static const xmlSecByte single[] = { 0x05 };
    xmlSecBnPtr bn = NULL;
    int ret;

    testStart("xmlSecBnReverse: empty and single-byte buffers");

    /* empty buffer reverse is a no-op */
    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnReverse(bn);
    if((ret < 0) || (xmlSecBnGetSize(bn) != 0)) {
        testLog("Error: empty buffer reverse should be a no-op\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* single-byte buffer reverse is a no-op */
    ret = xmlSecBnSetData(bn, single, sizeof(single));
    if(ret < 0) {
        testLog("Error: xmlSecBnSetData failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnReverse(bn);
    if((ret < 0) || !bnTestCheckData(bn, single, sizeof(single))) {
        testLog("Error: single-byte buffer reverse should be a no-op\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnAdd_mulMsbNoPrefix(void) {
    static const xmlSecByte expectedAdd[] = { 0x80 };
    static const xmlSecByte expectedMul[] = { 0xFE };
    xmlSecBnPtr bn = NULL;
    int ret;

    testStart("xmlSecBnAdd/xmlSecBnMul: no 0x00 prefix when MSB set");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* 0x7F + 1 = 0x80 (MSB set) must not carry a 0x00 prefix */
    ret = xmlSecBnFromHexString(bn, BAD_CAST "7F");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for '7F'\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnAdd(bn, 1);
    if(ret < 0) {
        testLog("Error: xmlSecBnAdd failed for 0x7F + 1\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    if(!bnTestCheckData(bn, expectedAdd, sizeof(expectedAdd))) {
        testLog("Error: 0x7F + 1 produced an unexpected 0x00 prefix\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* 0x7F * 2 = 0xFE (MSB set) must not carry a 0x00 prefix */
    ret = xmlSecBnFromHexString(bn, BAD_CAST "7F");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for '7F'\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnMul(bn, 2);
    if(ret < 0) {
        testLog("Error: xmlSecBnMul failed for 0x7F * 2\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    if(!bnTestCheckData(bn, expectedMul, sizeof(expectedMul))) {
        testLog("Error: 0x7F * 2 produced an unexpected 0x00 prefix\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnAdd_cascadingBorrow(void) {
    xmlSecBnPtr bn = NULL;

    testStart("xmlSecBnAdd: 3-byte cascading borrow 0x010000 - 1 = 0xFFFF");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    if(testBnAdd(bn, "010000", -1, "FFFF") < 0) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnAdd_toEmptyBn(void) {
    xmlSecBnPtr bn = NULL;
    xmlChar* str;
    int ret;

    testStart("xmlSecBnAdd: positive delta to empty BN");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnAdd(bn, 5);
    if(ret < 0) {
        testLog("Error: xmlSecBnAdd failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    str = xmlSecBnToDecString(bn);
    if(!bnTestCheckString(str, "5")) {
        xmlFree(str);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    xmlFree(str);

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnCompare_lessThanLongerData(void) {
    static const xmlSecByte initial[] = { 0x01 };
    static const xmlSecByte larger[] = { 0x01, 0x00 };
    xmlSecBnPtr bn = NULL;
    int ret;

    testStart("xmlSecBnCompare: less than value with longer data");

    bn = xmlSecBnCreate(sizeof(initial));
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnSetData(bn, initial, sizeof(initial));
    if(ret < 0) {
        testLog("Error: xmlSecBnSetData failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnCompare(bn, larger, sizeof(larger));
    if(ret >= 0) {
        testLog("Error: expected negative compare result, got %d\n", ret);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnCompareReverse_equalAndLessThan(void) {
    static const xmlSecByte initial_eq[] = { 0x01, 0x02 };
    static const xmlSecByte dataReverse_eq[] = { 0x02, 0x01 };
    static const xmlSecByte initial_lt[] = { 0x01 };
    static const xmlSecByte dataReverse_lt[] = { 0x00, 0x01 };
    xmlSecBnPtr bn = NULL;
    int ret;

    testStart("xmlSecBnCompareReverse: equal and less-than cases");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* equal case: BN {0x01, 0x02} vs reverse data {0x02, 0x01} */
    ret = xmlSecBnSetData(bn, initial_eq, sizeof(initial_eq));
    if(ret < 0) {
        testLog("Error: xmlSecBnSetData failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnCompareReverse(bn, dataReverse_eq, sizeof(dataReverse_eq));
    if(ret != 0) {
        testLog("Error: expected compare result 0 (equal), got %d\n", ret);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* less-than case: BN {0x01} (=1) vs reverse data {0x00, 0x01} (=256) */
    ret = xmlSecBnSetData(bn, initial_lt, sizeof(initial_lt));
    if(ret < 0) {
        testLog("Error: xmlSecBnSetData failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnCompareReverse(bn, dataReverse_lt, sizeof(dataReverse_lt));
    if(ret >= 0) {
        testLog("Error: expected negative compare result (less-than), got %d\n", ret);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnDiv_zeroBn(void) {
    xmlSecBnPtr bn = NULL;

    testStart("xmlSecBnDiv: zero BN divided gives zero quotient and zero modulus");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    if(testBnDiv(bn, "0", 2, "0", 0) < 0) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnAdd_zeroDeltaIsNoop(void) {
    xmlSecBnPtr bn = NULL;
    xmlChar* str;
    int ret;

    testStart("xmlSecBnAdd: delta=0 is a no-op");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* all strings are hexadecimal */
    ret = xmlSecBnFromHexString(bn, BAD_CAST "1234");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for '1234'\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnAdd(bn, 0);
    if(ret < 0) {
        testLog("Error: xmlSecBnAdd with delta=0 failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    str = xmlSecBnToHexString(bn);
    if(!bnTestCheckString(str, "1234")) {
        testLog("Error: xmlSecBnAdd with delta=0 changed the value\n");
        xmlFree(str);
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }
    xmlFree(str);

    /* delta=0 on an empty (zero) BN must also succeed */
    xmlSecBnZero(bn);
    ret = xmlSecBnAdd(bn, 0);
    if(ret < 0) {
        testLog("Error: xmlSecBnAdd with delta=0 on an empty BN failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnMul_invalidMultiplierReturnsError(void) {
    xmlSecBnPtr bn = NULL;
    int ret;

    testStart("xmlSecBnMul: zero and negative multipliers are rejected");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* all strings are hexadecimal */
    ret = xmlSecBnFromHexString(bn, BAD_CAST "1234");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for '1234'\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* multiplier=0 must be rejected */
    ret = xmlSecBnMul(bn, 0);
    if(ret >= 0) {
        testLog("Error: xmlSecBnMul unexpectedly succeeded with multiplier=0\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* a negative multiplier must be rejected */
    ret = xmlSecBnMul(bn, -1);
    if(ret >= 0) {
        testLog("Error: xmlSecBnMul unexpectedly succeeded with multiplier=-1\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

static void
test_xmlSecBnDiv_invalidArgsReturnError(void) {
    xmlSecBnPtr bn = NULL;
    int mod;
    int ret;

    testStart("xmlSecBnDiv: zero divider and NULL mod are rejected");

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        testFinishedFailure();
        return;
    }

    /* all strings are hexadecimal */
    ret = xmlSecBnFromHexString(bn, BAD_CAST "1234");
    if(ret < 0) {
        testLog("Error: xmlSecBnFromHexString failed for '1234'\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* divider=0 must be rejected */
    mod = -1;
    ret = xmlSecBnDiv(bn, 0, &mod);
    if(ret >= 0) {
        testLog("Error: xmlSecBnDiv unexpectedly succeeded with divider=0\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    /* a NULL mod pointer must be rejected */
    ret = xmlSecBnDiv(bn, 2, NULL);
    if(ret >= 0) {
        testLog("Error: xmlSecBnDiv unexpectedly succeeded with a NULL mod pointer\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    testFinishedSuccess();
}

/******************************************************************************
 * XML node helpers
 *****************************************************************************/
static void
test_xmlSecBnSetGetNodeValue_hexRoundTrip(void) {
    static const xmlSecByte initial[] = { 0x01, 0xAB };
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlChar* content;
    xmlSecBnPtr bn = NULL;
    xmlSecBnPtr bn2 = NULL;
    int ret;

    testStart("xmlSecBnSetNodeValue/xmlSecBnGetNodeValue: hex round trip");

    doc = bnTestCreateDoc(BAD_CAST "Value");
    if(doc == NULL) {
        testLog("Error: failed to create XML document\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);

    bn = xmlSecBnCreate(sizeof(initial));
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnSetData(bn, initial, sizeof(initial));
    if(ret < 0) {
        testLog("Error: xmlSecBnSetData failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnSetNodeValue(bn, root, xmlSecBnHex, 0, 0);
    if(ret < 0) {
        testLog("Error: xmlSecBnSetNodeValue failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    content = xmlNodeGetContent(root);
    if(!bnTestCheckString(content, "1AB")) {
        xmlFree(content);
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(content);

    bn2 = xmlSecBnCreate(0);
    if(bn2 == NULL) {
        testLog("Error: xmlSecBnCreate failed for bn2\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnGetNodeValue(bn2, root, xmlSecBnHex, 0);
    if(ret < 0) {
        testLog("Error: xmlSecBnGetNodeValue failed\n");
        xmlSecBnDestroy(bn2);
        bn2 = NULL;
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if(!bnTestCheckData(bn2, initial, sizeof(initial))) {
        xmlSecBnDestroy(bn2);
        bn2 = NULL;
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn2);
    bn2 = NULL;
    xmlSecBnDestroy(bn);
    bn = NULL;
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecBnBlobSetNodeValue_base64ReverseRoundTrip(void) {
    static const xmlSecByte initial[] = { 0x01, 0x02, 0x03 };
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlChar* content;
    xmlSecBnPtr bn = NULL;
    int ret;

    testStart("xmlSecBnBlobSetNodeValue/xmlSecBnGetNodeValue: base64 reverse round trip");

    doc = bnTestCreateDoc(BAD_CAST "Value");
    if(doc == NULL) {
        testLog("Error: failed to create XML document\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);

    ret = xmlSecBnBlobSetNodeValue(initial, sizeof(initial), root, xmlSecBnBase64, 1, 0);
    if(ret < 0) {
        testLog("Error: xmlSecBnBlobSetNodeValue failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    content = xmlNodeGetContent(root);
    if(!bnTestCheckString(content, "AwIB")) {
        xmlFree(content);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(content);

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnGetNodeValue(bn, root, xmlSecBnBase64, 1);
    if(ret < 0) {
        testLog("Error: xmlSecBnGetNodeValue failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if(!bnTestCheckData(bn, initial, sizeof(initial))) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecBnSetNodeValue_base64AndBlob_hexDec(void) {
    static const xmlSecByte b64Initial[] = { 0x01, 0x02, 0x03 };
    static const xmlSecByte hexInitial[] = { 0x01, 0xAB };
    static const xmlSecByte decInitial[] = { 0x01, 0x2A };
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlChar* content;
    xmlSecBnPtr bn = NULL;
    int ret;

    testStart("xmlSecBnSetNodeValue base64 and BlobSetNodeValue hex/dec round trips");

    doc = bnTestCreateDoc(BAD_CAST "Value");
    if(doc == NULL) {
        testLog("Error: failed to create XML document\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* --- SetNodeValue with base64 (reverse=0): [01 02 03] -> "AQID" --- */
    ret = xmlSecBnSetData(bn, b64Initial, sizeof(b64Initial));
    if(ret < 0) {
        testLog("Error: xmlSecBnSetData failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnSetNodeValue(bn, root, xmlSecBnBase64, 0, 0);
    if(ret < 0) {
        testLog("Error: xmlSecBnSetNodeValue (base64) failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    content = xmlNodeGetContent(root);
    if(!bnTestCheckString(content, "AQID")) {
        xmlFree(content);
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(content);

    /* read the base64 value back */
    xmlSecBnDestroy(bn);
    bn = NULL;
    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed for base64 read-back\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnGetNodeValue(bn, root, xmlSecBnBase64, 0);
    if(ret < 0) {
        testLog("Error: xmlSecBnGetNodeValue (base64) failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(!bnTestCheckData(bn, b64Initial, sizeof(b64Initial))) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* --- BlobSetNodeValue with hex (reverse=0): [01 AB] -> "1AB" --- */
    xmlSecBnDestroy(bn);
    bn = NULL;
    ret = xmlSecBnBlobSetNodeValue(hexInitial, sizeof(hexInitial), root, xmlSecBnHex, 0, 0);
    if(ret < 0) {
        testLog("Error: xmlSecBnBlobSetNodeValue (hex) failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    content = xmlNodeGetContent(root);
    if(!bnTestCheckString(content, "1AB")) {
        xmlFree(content);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(content);

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed for hex read-back\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnGetNodeValue(bn, root, xmlSecBnHex, 0);
    if(ret < 0) {
        testLog("Error: xmlSecBnGetNodeValue (hex) failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(!bnTestCheckData(bn, hexInitial, sizeof(hexInitial))) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* --- BlobSetNodeValue with dec (reverse=0): [01 2A] == 298 -> "298" --- */
    xmlSecBnDestroy(bn);
    bn = NULL;
    ret = xmlSecBnBlobSetNodeValue(decInitial, sizeof(decInitial), root, xmlSecBnDec, 0, 0);
    if(ret < 0) {
        testLog("Error: xmlSecBnBlobSetNodeValue (dec) failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    content = xmlNodeGetContent(root);
    if(!bnTestCheckString(content, "298")) {
        xmlFree(content);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(content);

    bn = xmlSecBnCreate(0);
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed for dec read-back\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnGetNodeValue(bn, root, xmlSecBnDec, 0);
    if(ret < 0) {
        testLog("Error: xmlSecBnGetNodeValue (dec) failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(!bnTestCheckData(bn, decInitial, sizeof(decInitial))) {
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn);
    bn = NULL;
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecBnSetGetNodeValue_decRoundTrip(void) {
    static const xmlSecByte initial[] = { 0x01, 0x02 };
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlChar* content;
    xmlSecBnPtr bn = NULL;
    xmlSecBnPtr bn2 = NULL;
    int ret;

    testStart("xmlSecBnSetNodeValue/xmlSecBnGetNodeValue: decimal round trip");

    doc = bnTestCreateDoc(BAD_CAST "Value");
    if(doc == NULL) {
        testLog("Error: failed to create XML document\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);

    bn = xmlSecBnCreate(sizeof(initial));
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnSetData(bn, initial, sizeof(initial));
    if(ret < 0) {
        testLog("Error: xmlSecBnSetData failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnSetNodeValue(bn, root, xmlSecBnDec, 0, 0);
    if(ret < 0) {
        testLog("Error: xmlSecBnSetNodeValue failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    content = xmlNodeGetContent(root);
    if(!bnTestCheckString(content, "258")) {
        xmlFree(content);
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(content);

    bn2 = xmlSecBnCreate(0);
    if(bn2 == NULL) {
        testLog("Error: xmlSecBnCreate failed for bn2\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecBnGetNodeValue(bn2, root, xmlSecBnDec, 0);
    if(ret < 0) {
        testLog("Error: xmlSecBnGetNodeValue failed\n");
        xmlSecBnDestroy(bn2);
        bn2 = NULL;
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if(!bnTestCheckData(bn2, initial, sizeof(initial))) {
        xmlSecBnDestroy(bn2);
        bn2 = NULL;
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn2);
    bn2 = NULL;
    xmlSecBnDestroy(bn);
    bn = NULL;
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecBnGetNodeValue_hexReverse(void) {
    static const xmlSecByte initial[] = { 0x01, 0x02, 0x03 };
    static const xmlSecByte expected_reversed[] = { 0x03, 0x02, 0x01 };
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlSecBnPtr bn = NULL;
    xmlSecBnPtr bn2 = NULL;
    int ret;

    testStart("xmlSecBnGetNodeValue: hex with reverse=1");

    doc = bnTestCreateDoc(BAD_CAST "Value");
    if(doc == NULL) {
        testLog("Error: failed to create XML document\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);

    bn = xmlSecBnCreate(sizeof(initial));
    if(bn == NULL) {
        testLog("Error: xmlSecBnCreate failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    ret = xmlSecBnSetData(bn, initial, sizeof(initial));
    if(ret < 0) {
        testLog("Error: xmlSecBnSetData failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* write node with reverse=0 so content is the straight hex "10203" */
    ret = xmlSecBnSetNodeValue(bn, root, xmlSecBnHex, 0, 0);
    if(ret < 0) {
        testLog("Error: xmlSecBnSetNodeValue failed\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    bn2 = xmlSecBnCreate(0);
    if(bn2 == NULL) {
        testLog("Error: xmlSecBnCreate failed for bn2\n");
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* read with reverse=1: parses hex then reverses the byte array */
    ret = xmlSecBnGetNodeValue(bn2, root, xmlSecBnHex, 1);
    if(ret < 0) {
        testLog("Error: xmlSecBnGetNodeValue failed\n");
        xmlSecBnDestroy(bn2);
        bn2 = NULL;
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if(!bnTestCheckData(bn2, expected_reversed, sizeof(expected_reversed))) {
        xmlSecBnDestroy(bn2);
        bn2 = NULL;
        xmlSecBnDestroy(bn);
        bn = NULL;
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecBnDestroy(bn2);
    bn2 = NULL;
    xmlSecBnDestroy(bn);
    bn = NULL;
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

int
test_bn(void) {
    testGroupStart("bn");

    test_xmlSecBnCreateSetGetZero();
    test_xmlSecBnFromHexString_msbNoPrefix();
    test_xmlSecBnFromString_invalidCharFails();
    test_xmlSecBnFromString_signIsRejected();
    test_xmlSecBnFromString_replacesExistingValue();
    test_xmlSecBnFromString_emptyAndWhitespaceBothZero();
    test_xmlSecBnFromString_ignoresEmbeddedWhitespace();
    test_xmlSecBnFromString_vertTabAndFormFeed_rejected();
    test_xmlSecBnFromString_base2AndBase8_roundTrip();
    test_xmlSecBnFromString_baseBoundsRejected();
    test_xmlSecBnFromString_oversizedStringRejected();
    test_xmlSecBn_maxSizeRoundTrip_allBases();
    test_xmlSecBnToString_largeMultiByte_roundTrip();
    test_xmlSecBnToString_zeroBnProducesZero();
    test_xmlSecBnAdd_updatesValue();
    test_xmlSecBnAdd_cascadingBorrow();
    test_xmlSecBnAdd_toEmptyBn();
    test_xmlSecBnAdd_underflowReturnsError();
    test_xmlSecBnAdd_zeroResultAndTrimBoundaries();
    test_xmlSecBnAdd_trimsManyLeadingZeros();
    test_xmlSecBnAdd_bnValueUndefinedAfterUnderflow();
    test_xmlSecBnAdd_intMinDelta();
    test_xmlSecBnAdd_zeroDeltaIsNoop();
    test_xmlSecBnMul_updatesValue();
    test_xmlSecBnMul_largeMultiplier();
    test_xmlSecBnAdd_mulMsbNoPrefix();
    test_xmlSecBnMul_invalidMultiplierReturnsError();
    test_xmlSecBnDiv_updatesValue();
    test_xmlSecBnDiv_largeDivider();
    test_xmlSecBnDiv_invalidArgsReturnError();
    test_xmlSecBnDiv_zeroBn();
    test_xmlSecBnMulAddDiv_sequence();
    test_xmlSecBnDiv_byOneKeepsValueAndSetsZeroMod();
    test_xmlSecBnDiv_byOneNormalizesLeadingZeroes();
    test_xmlSecBnDiv_byOneAllZeroBnBecomesSingleZero();
    test_xmlSecBnReverse_reversesBytes();
    test_xmlSecBnReverse_emptyAndSingleByte();
    test_xmlSecBnCompare_ignoresLeadingZeroes();
    test_xmlSecBnCompare_greaterThanShorterData();
    test_xmlSecBnCompare_lessThanLongerData();
    test_xmlSecBnCompareReverse_greaterThanShorterData();
    test_xmlSecBnCompareReverse_equalAndLessThan();
    test_xmlSecBnCompare_sameSizeDifferentBytes();
    test_xmlSecBnCompare_emptyAndNullBranches();
    test_xmlSecBnCompare_nullDataWithNonZeroSizeFails();
    test_xmlSecBnSetGetNodeValue_hexRoundTrip();
    test_xmlSecBnSetGetNodeValue_decRoundTrip();
    test_xmlSecBnGetNodeValue_hexReverse();
    test_xmlSecBnBlobSetNodeValue_base64ReverseRoundTrip();
    test_xmlSecBnSetNodeValue_base64AndBlob_hexDec();

    return(testGroupFinished());
}
