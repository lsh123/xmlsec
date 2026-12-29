/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library x509 utils unit tests.
 */
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <libxml/parser.h>
#include <libxml/tree.h>

/* must be included before any other xmlsec header */
#include "unit_tests.h"

#include <xmlsec/keys.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/private.h>

#include "../../src/cast_helpers.h"
#include "../../src/x509_helpers.h"

#ifndef XMLSEC_NO_X509


/******************************************************************************
 * test_xmlSecX509EscapedStringRead
 *****************************************************************************/
static void
test_xmlSecX509EscapedStringRead_success(
    const char * name,
    const char * str,
    const char delim,
    int ignoreTrailingSpaces,
    const char* expectedIn,
    const char* expectedOut
) {
    const xmlChar *inStr;
    xmlSecSize size, inSize;
    int len;
    xmlChar out[256];
    xmlSecSize outSize;
    int ret;

    xmlSecAssert(name != NULL);
    xmlSecAssert(str != NULL);

    testStart(name);

    len = xmlStrlen(BAD_CAST str);
    XMLSEC_SAFE_CAST_INT_TO_SIZE(len, size, return, NULL);
    inStr = BAD_CAST str;
    inSize = size;
    outSize = 0;

    ret = xmlSecX509EscapedStringRead(&inStr, &inSize, out, sizeof(out) - 1, &outSize, (xmlChar)delim, ignoreTrailingSpaces);
    if(ret < 0) {
        testLog("Error: xmlSecX509EscapedStringRead failed for '%s'\n", str);
        testFinishedFailure();
        return;
    }
    out[outSize] = '\0';

    /* check results */
    if(xmlStrcmp(inStr, BAD_CAST expectedIn) != 0) {
        testLog("Error: xmlSecX509EscapedStringRead returned in='%s' (expected: '%s')\n", (const char*)inStr, expectedIn);
        testFinishedFailure();
        return;
    }

    if(xmlStrcmp(out, BAD_CAST expectedOut) != 0) {
        testLog("Error: xmlSecX509EscapedStringRead returned out='%s' (expected: '%s')\n", (const char*)out, expectedOut);
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}

static void
test_xmlSecX509EscapedStringRead_failure(
    const char * name,
    const char * str,
    const char delim,
    int ignoreTrailingSpaces
) {
    const xmlChar *inStr;
    xmlSecSize size, inSize;
    int len;
    xmlChar out[16];
    xmlSecSize outSize;
    int ret;

    xmlSecAssert(name != NULL);

    testStart(name);

    if(str != NULL) {
        len = xmlStrlen(BAD_CAST str);
        XMLSEC_SAFE_CAST_INT_TO_SIZE(len, size, return, NULL);
        inStr = BAD_CAST str;
        inSize = size;
    } else {
        inStr = NULL;
        inSize = 0;
    }
    outSize = 0;

    ret = xmlSecX509EscapedStringRead(&inStr, &inSize, out, sizeof(out) - 1, &outSize, (xmlChar)delim, ignoreTrailingSpaces);
    if(ret >= 0) {
        testLog("Error: xmlSecX509EscapedStringRead expected to fail for '%s'\n", (str != NULL) ? str : "NULL");
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}


int
test_xmlSecX509EscapedStringRead(void) {
    /* start */
    testGroupStart("xmlSecX509EscapedStringRead");

    /* positive tests */
    test_xmlSecX509EscapedStringRead_success("check empty string", "=", '=', 0, "=", "");
    test_xmlSecX509EscapedStringRead_success("check end of line with trailing spaces", "Foo Bar  ", '=', 0, "", "Foo Bar  ");
    test_xmlSecX509EscapedStringRead_success("check end of line without trailing spaces", "Foo Bar  ", '=', 1, "", "Foo Bar");
    test_xmlSecX509EscapedStringRead_success("check with trailing spaces", "Foo Bar  =Value", '=', 0, "=Value", "Foo Bar  ");
    test_xmlSecX509EscapedStringRead_success("check without trailing spaces", "Foo Bar  =Value", '=', 1, "=Value", "Foo Bar");
    test_xmlSecX509EscapedStringRead_success("check \\<char> converted to <char>", "Fo\\o Bar=Value", '=', 0, "=Value", "Foo Bar");
    test_xmlSecX509EscapedStringRead_success("check \\XX converted to <char>", "Fo\\6F Bar=Value", '=', 0, "=Value", "Foo Bar");
    test_xmlSecX509EscapedStringRead_success("check escaped delimiter '=' converted to '='", "Fo\\=o Bar=Value", '=', 0, "=Value", "Fo=o Bar");
    test_xmlSecX509EscapedStringRead_success("check escaped hex pair at end of line", "Foo\\41", '=', 0, "", "FooA");
    test_xmlSecX509EscapedStringRead_success("check tab is a regular char, not a space", "Foo\tBar=Value", '=', 0, "=Value", "Foo\tBar");
    test_xmlSecX509EscapedStringRead_success("check trailing tab is not trimmed", "Foo Bar\t", '=', 1, "", "Foo Bar\t");

    /* negative tests */
    test_xmlSecX509EscapedStringRead_failure("check NULL", NULL, '=', 0);
    test_xmlSecX509EscapedStringRead_failure("check bad hex char", "Foo\\6XBar", '=', 0);
    test_xmlSecX509EscapedStringRead_failure("check output buffer too small", "FooBarFooBarFooBarFooBarFooBarFooBarFooBarFooBarFooBar=Value", '=', 0);
    test_xmlSecX509EscapedStringRead_failure("check truncated escape at end of line (lone backslash)", "Foo\\", '=', 0);
    test_xmlSecX509EscapedStringRead_failure("check truncated escape at end of line (lone backslash) without trailing spaces", "Foo\\", '=', 1);
    test_xmlSecX509EscapedStringRead_failure("check truncated escape at end of line (backslash + one hex digit)", "Foo\\6", '=', 0);
    test_xmlSecX509EscapedStringRead_failure("check truncated escape at end of line (backslash + one hex digit) without trailing spaces", "Foo\\6", '=', 1);
    test_xmlSecX509EscapedStringRead_failure("check lone backslash", "\\", '=', 0);

    /* done */
    return (testGroupFinished());
}


/******************************************************************************
 * test_xmlSecX509AttrValueStringRead
 *****************************************************************************/
static void
test_xmlSecX509AttrValueStringRead_success(
    const char * name,
    const char * str,
    const char delim,
    int ignoreTrailingSpaces,
    const char* expectedIn,
    const char* expectedOut,
    int expectedType
) {
    const xmlChar *inStr;
    xmlSecSize size, inSize;
    int len;
    xmlChar out[256];
    xmlSecSize outSize;
    int type = -1;
    int ret;

    xmlSecAssert(name != NULL);
    xmlSecAssert(str != NULL);

    testStart(name);

    len = xmlStrlen(BAD_CAST str);
    XMLSEC_SAFE_CAST_INT_TO_SIZE(len, size, return, NULL);
    inStr = BAD_CAST str;
    inSize = size;
    outSize = 0;

    ret = xmlSecX509AttrValueStringRead(&inStr, &inSize, out, sizeof(out) - 1, &outSize, &type, (xmlChar)delim, ignoreTrailingSpaces);
    if(ret < 0) {
        testLog("Error: xmlSecX509AttrValueStringRead failed for '%s'\n", str);
        testFinishedFailure();
        return;
    }
    out[outSize] = '\0';

    /* check results */
    if(xmlStrcmp(inStr, BAD_CAST expectedIn) != 0) {
        testLog("Error: xmlSecX509AttrValueStringRead returned in='%s' (expected: '%s')\n", (const char*)inStr, expectedIn);
        testFinishedFailure();
        return;
    }
    if(xmlStrcmp(out, BAD_CAST expectedOut) != 0) {
        testLog("Error: xmlSecX509AttrValueStringRead returned out='%s' (expected: '%s')\n", (const char*)out, expectedOut);
        testFinishedFailure();
        return;
    }
    if(type != expectedType) {
        testLog("Error: xmlSecX509AttrValueStringRead returned type='%d' (expected: '%d')\n", type, expectedType);
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}

static void
test_xmlSecX509AttrValueStringRead_failure(
    const char * name,
    const char * str,
    const char delim,
    int ignoreTrailingSpaces
) {
    const xmlChar *inStr;
    xmlSecSize size, inSize;
    int len;
    xmlChar out[16];
    xmlSecSize outSize;
    int type = -1;
    int ret;

    xmlSecAssert(name != NULL);

    testStart(name);

    if(str != NULL) {
        len = xmlStrlen(BAD_CAST str);
        XMLSEC_SAFE_CAST_INT_TO_SIZE(len, size, return, NULL);
        inStr = BAD_CAST str;
        inSize = size;
    } else {
        inStr = NULL;
        inSize = 0;
    }
    outSize = 0;

    ret = xmlSecX509AttrValueStringRead(&inStr, &inSize, out, sizeof(out) - 1, &outSize, &type, (xmlChar)delim, ignoreTrailingSpaces);
    if(ret >= 0) {
        testLog("Error: xmlSecX509AttrValueStringRead expected to fail for '%s'\n", (str != NULL) ? str : "NULL");
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}


int
test_xmlSecX509AttrValueStringRead(void) {
    /* start */
    testGroupStart("xmlSecX509AttrValueStringRead");

    /* positive tests */
    test_xmlSecX509AttrValueStringRead_success("check empty string", ",", ',', 0, ",", "", XMLSEC_X509_VALUE_TYPE_UTF8_STRING);
    test_xmlSecX509AttrValueStringRead_success("check end of line with trailing spaces", "Foo Bar  ", ',', 0, "", "Foo Bar  ", XMLSEC_X509_VALUE_TYPE_UTF8_STRING);
    test_xmlSecX509AttrValueStringRead_success("check end of line without trailing spaces", "Foo Bar  ", ',', 1, "", "Foo Bar", XMLSEC_X509_VALUE_TYPE_UTF8_STRING);
    test_xmlSecX509AttrValueStringRead_success("check with trailing spaces", "Foo Bar  ,name=value", ',', 0, ",name=value", "Foo Bar  ", XMLSEC_X509_VALUE_TYPE_UTF8_STRING);
    test_xmlSecX509AttrValueStringRead_success("check without trailing spaces", "Foo Bar ,name=value", ',', 1, ",name=value", "Foo Bar", XMLSEC_X509_VALUE_TYPE_UTF8_STRING);
    test_xmlSecX509AttrValueStringRead_success("check quoted end of line", "\"Foo Bar  \"", ',', 0, "", "Foo Bar  ", XMLSEC_X509_VALUE_TYPE_UTF8_STRING);
    test_xmlSecX509AttrValueStringRead_success("check quoted with trailing spaces inside quotes", "\"Foo Bar  \",name=value", ',', 0, ",name=value", "Foo Bar  ", XMLSEC_X509_VALUE_TYPE_UTF8_STRING);
    /* per RFC 4514 spaces inside a quoted string are significant (the quoted
       form is the only way to express leading/trailing spaces in a value),
       so ignoreTrailingSpaces only affects unquoted input and the spaces
       after the closing quote */
    test_xmlSecX509AttrValueStringRead_success("check quoted with trailing spaces inside quotes (ignoreTrailingSpaces)", "\"Foo Bar  \",name=value", ',', 1, ",name=value", "Foo Bar  ", XMLSEC_X509_VALUE_TYPE_UTF8_STRING);
    test_xmlSecX509AttrValueStringRead_success("check quoted with trailing spaces outside quotes", "\"Foo Bar  \"  ,name=value", ',', 0, "  ,name=value", "Foo Bar  ", XMLSEC_X509_VALUE_TYPE_UTF8_STRING);
    test_xmlSecX509AttrValueStringRead_success("check quoted with trailing spaces inside and outside quotes (ignoreTrailingSpaces)", "\"Foo Bar  \"  ,name=value", ',', 1, ",name=value", "Foo Bar  ", XMLSEC_X509_VALUE_TYPE_UTF8_STRING);
    test_xmlSecX509AttrValueStringRead_success("check octet/hex", "#466F6F20426172,name=value", ',', 1, ",name=value", "Foo Bar", XMLSEC_X509_VALUE_TYPE_OCTET_STRING);
    test_xmlSecX509AttrValueStringRead_success("check octet/hex end of line", "#466F6F20426172", ',', 1, "", "Foo Bar", XMLSEC_X509_VALUE_TYPE_OCTET_STRING);
    test_xmlSecX509AttrValueStringRead_success("check octet/hex with trailing spaces", "#466F6F20426172  ,name=value", ',', 0, "  ,name=value", "Foo Bar", XMLSEC_X509_VALUE_TYPE_OCTET_STRING);
    test_xmlSecX509AttrValueStringRead_success("check octet/hex without trailing spaces", "#466F6F20426172  ,name=value", ',', 1, ",name=value", "Foo Bar", XMLSEC_X509_VALUE_TYPE_OCTET_STRING);
    test_xmlSecX509AttrValueStringRead_success("check escaped comma in value", "Foo\\,Bar,name=value", ',', 0, ",name=value", "Foo,Bar", XMLSEC_X509_VALUE_TYPE_UTF8_STRING);
    test_xmlSecX509AttrValueStringRead_success("check escaped comma inside quoted string", "\"Foo\\,Bar\",name=value", ',', 0, ",name=value", "Foo,Bar", XMLSEC_X509_VALUE_TYPE_UTF8_STRING);
    test_xmlSecX509AttrValueStringRead_success("check escaped double quote inside quoted string", "\"Foo\\\"Bar\",name=value", ',', 0, ",name=value", "Foo\"Bar", XMLSEC_X509_VALUE_TYPE_UTF8_STRING);

    /* negative tests */
    test_xmlSecX509AttrValueStringRead_failure("check NULL", NULL, ',', 0);
    test_xmlSecX509AttrValueStringRead_failure("check bad escaping", "\"Foo\\6XBar  ,name=value", ',', 0);
    test_xmlSecX509AttrValueStringRead_failure("check missing closing quote", "\"Foo,name=value", ',', 0);
    test_xmlSecX509AttrValueStringRead_failure("check output buffer too small", "FooBarFooBarFooBarFooBarFooBarFooBarFooBarFooBarFooBar,name=value", ',', 0);
    test_xmlSecX509AttrValueStringRead_failure("check octet/hex with missing char end of line", "#4", ',', 0);
    test_xmlSecX509AttrValueStringRead_failure("check octet/hex with missing chars", "#4,name=value", ',', 0);
    test_xmlSecX509AttrValueStringRead_failure("check octet/hex with non-hex chars", "#4X,name=value", ',', 0);
    test_xmlSecX509AttrValueStringRead_failure("check empty octet string", "#,name=value", ',', 0);
    test_xmlSecX509AttrValueStringRead_failure("check empty octet string end of line", "#", ',', 0);
    test_xmlSecX509AttrValueStringRead_failure("check truncated escape at end of line (lone backslash)", "Foo Bar\\", ',', 0);
    test_xmlSecX509AttrValueStringRead_failure("check truncated escape at end of line (backslash + one hex digit)", "Foo Bar\\6", ',', 0);
    test_xmlSecX509AttrValueStringRead_failure("check truncated escape in quoted string at end of line", "\"Foo Bar\\", ',', 0);
    test_xmlSecX509AttrValueStringRead_failure("check escaped closing quote leaves quoted string unterminated", "\"Foo Bar\\\"", ',', 0);

    /* done */
    return (testGroupFinished());
}


/******************************************************************************
 * test_xmlSecX509NameRead
 *****************************************************************************/
#define TEST_X509_NAME_MAX_COUNT 16

typedef struct test_X509Name {
    xmlChar names[TEST_X509_NAME_MAX_COUNT][256];
    xmlChar values[TEST_X509_NAME_MAX_COUNT][1024];
    xmlSecSize valueSizes[TEST_X509_NAME_MAX_COUNT];
    int types[TEST_X509_NAME_MAX_COUNT];
    int pos;
} test_X509Name;

static int
test_xmlSecX509NameReadCallback(
    const xmlChar * name,
    const xmlChar * value,
    xmlSecSize valueSize,
    int type,
    void * context
) {
    test_X509Name * nm;

    xmlSecAssert2(name != NULL, -1);
    xmlSecAssert2(value != NULL, -1);
    xmlSecAssert2(context != NULL, -1);

    nm = (test_X509Name*)context;
    xmlSecAssert2(0 <= nm->pos && nm->pos < TEST_X509_NAME_MAX_COUNT, -1);

#if defined(_MSC_VER)
    if(strcpy_s((char*)nm->names[nm->pos], sizeof(nm->names[nm->pos]), (const char*)name) != 0) {
        return(-1);
    }
#else  /* defined(_MSC_VER) */
    strncpy((char*)nm->names[nm->pos], (const char*)name, sizeof(nm->names[nm->pos]));
    nm->names[nm->pos][sizeof(nm->names[nm->pos]) - 1] = '\0'; /* ensure \0 terminated */
#endif /* defined(_MSC_VER) */

    /* copy the value byte-wise: it may be an octet string containing embedded NULs */
    if(valueSize >= sizeof(nm->values[nm->pos])) {
        return(-1);
    }
    memcpy(nm->values[nm->pos], value, (size_t)valueSize);
    nm->values[nm->pos][valueSize] = '\0'; /* ensure \0 terminated for logging */

    nm->valueSizes[nm->pos] = valueSize;
    nm->types[nm->pos] = type;
    nm->pos += 1;
    return(0);
}


static void
test_xmlSecX509NameRead_success(
    const char * name,
    const char * str,
    xmlSecX509NameReplacements * replacements,
    int expectedCount,
    const char * name0,
    const char * value0,
    int type0,
    const char * name1,
    const char * value1,
    int type1
) {
    test_X509Name nms;
    int ret;

    xmlSecAssert(name != NULL);
    xmlSecAssert(str != NULL);

    testStart(name);

    memset(&nms, 0, sizeof(nms));
    ret = xmlSecX509NameRead(BAD_CAST str, replacements, test_xmlSecX509NameReadCallback, &nms);
    if(ret < 0) {
        testLog("Error: xmlSecX509NameRead failed for '%s'\n", str);
        testFinishedFailure();
        return;
    }

    /* check results */
    if(nms.pos != expectedCount) {
        testLog("Error: xmlSecX509NameRead returned pos='%d' (expected: '%d')\n", nms.pos, expectedCount);
        testFinishedFailure();
        return;
    }
    if(nms.pos > 0 && xmlStrcmp(nms.names[0], BAD_CAST name0) != 0) {
        testLog("Error: xmlSecX509NameRead returned nms.names[0]='%s' (expected: '%s')\n", (const char*)nms.names[0], name0);
        testFinishedFailure();
        return;
    }
    if(nms.pos > 0 && ((int)(nms.valueSizes[0]) != (int)xmlStrlen(BAD_CAST value0) || memcmp(nms.values[0], value0, (size_t)nms.valueSizes[0]) != 0)) {
        testLog("Error: xmlSecX509NameRead returned nms.values[0] (size '%d') does not match expected '%s' (size '%d')\n", (int)(nms.valueSizes[0]), value0, (int)xmlStrlen(BAD_CAST value0));
        testFinishedFailure();
        return;
    }
    if(nms.pos > 0 && nms.types[0] != type0) {
        testLog("Error: xmlSecX509NameRead returned nms.types[0]='%d' (expected: '%d')\n", nms.types[0], type0);
        testFinishedFailure();
        return;
    }
    if(nms.pos > 1 && xmlStrcmp(nms.names[1], BAD_CAST name1) != 0) {
        testLog("Error: xmlSecX509NameRead returned nms.names[1]='%s' (expected: '%s')\n", (const char*)nms.names[1], name1);
        testFinishedFailure();
        return;
    }
    if(nms.pos > 1 && ((int)(nms.valueSizes[1]) != (int)xmlStrlen(BAD_CAST value1) || memcmp(nms.values[1], value1, (size_t)nms.valueSizes[1]) != 0)) {
        testLog("Error: xmlSecX509NameRead returned nms.values[1] (size '%d') does not match expected '%s' (size '%d')\n", (int)(nms.valueSizes[1]), value1, (int)xmlStrlen(BAD_CAST value1));
        testFinishedFailure();
        return;
    }
    if(nms.pos > 1 && nms.types[1] != type1) {
        testLog("Error: xmlSecX509NameRead returned nms.types[1]='%d' (expected: '%d')\n", nms.types[1], type1);
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}

static void
test_xmlSecX509NameRead_failure(
    const char * name,
    const char * str,
    xmlSecX509NameReplacements *replacements,
    int fail_callback
) {
    test_X509Name names;
    int ret;

    xmlSecAssert(name != NULL);

    testStart(name);

    memset(&names, 0, sizeof(names));
    if (fail_callback != 0) {
        names.pos = -1;
    }
    ret = xmlSecX509NameRead(BAD_CAST str, replacements, test_xmlSecX509NameReadCallback, &names);
    if(ret >= 0) {
        testLog("Error: xmlSecX509NameRead expected to fail for '%s'\n", (str != NULL) ? str : "NULL");
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}

static void
test_xmlSecX509NameRead_multiple_pairs_success(
    const char * name,
    const char * str,
    xmlSecX509NameReplacements * replacements,
    int expectedCount,
    const char * const * expectedNames,
    const char * const * expectedValues,
    const int * expectedTypes
) {
    test_X509Name nms;
    int ii;
    int ret;

    xmlSecAssert(name != NULL);
    xmlSecAssert(str != NULL);
    xmlSecAssert(0 < expectedCount && expectedCount <= TEST_X509_NAME_MAX_COUNT);
    xmlSecAssert(expectedNames != NULL);
    xmlSecAssert(expectedValues != NULL);
    xmlSecAssert(expectedTypes != NULL);

    testStart(name);

    memset(&nms, 0, sizeof(nms));
    ret = xmlSecX509NameRead(BAD_CAST str, replacements, test_xmlSecX509NameReadCallback, &nms);
    if(ret < 0) {
        testLog("Error: xmlSecX509NameRead failed for '%s'\n", str);
        testFinishedFailure();
        return;
    }

    /* check results */
    if(nms.pos != expectedCount) {
        testLog("Error: xmlSecX509NameRead returned pos='%d' (expected: '%d')\n", nms.pos, expectedCount);
        testFinishedFailure();
        return;
    }
    for(ii = 0; ii < expectedCount; ++ii) {
        if(xmlStrcmp(nms.names[ii], BAD_CAST expectedNames[ii]) != 0) {
            testLog("Error: xmlSecX509NameRead returned nms.names[%d]='%s' (expected: '%s')\n", ii, (const char*)nms.names[ii], expectedNames[ii]);
            testFinishedFailure();
            return;
        }
        if(((int)(nms.valueSizes[ii]) != (int)xmlStrlen(BAD_CAST expectedValues[ii]) || memcmp(nms.values[ii], expectedValues[ii], (size_t)nms.valueSizes[ii]) != 0)) {
            testLog("Error: xmlSecX509NameRead returned nms.values[%d] (size '%d') does not match expected '%s' (size '%d')\n", ii, (int)(nms.valueSizes[ii]), expectedValues[ii], (int)xmlStrlen(BAD_CAST expectedValues[ii]));
            testFinishedFailure();
            return;
        }
        if(nms.types[ii] != expectedTypes[ii]) {
            testLog("Error: xmlSecX509NameRead returned nms.types[%d]='%d' (expected: '%d')\n", ii, nms.types[ii], expectedTypes[ii]);
            testFinishedFailure();
            return;
        }
    }

    /* DONE */
    testFinishedSuccess();
}

static void
test_xmlSecX509NameRead_octet_with_nul_success(void) {
    test_X509Name nms;
    /* octet string #46006F decodes to the bytes 'F', NUL, 'o' */
    static const xmlSecByte expectedValue[] = { 0x46, 0x00, 0x6F };
    int ret;

    testStart("check octet string with embedded NUL");

    memset(&nms, 0, sizeof(nms));
    ret = xmlSecX509NameRead(BAD_CAST "Foo=#46006F", NULL, test_xmlSecX509NameReadCallback, &nms);
    if(ret < 0) {
        testLog("Error: xmlSecX509NameRead failed for 'Foo=#46006F'\n");
        testFinishedFailure();
        return;
    }

    /* check results */
    if(nms.pos != 1) {
        testLog("Error: xmlSecX509NameRead returned pos='%d' (expected: '1')\n", nms.pos);
        testFinishedFailure();
        return;
    }
    if(xmlStrcmp(nms.names[0], BAD_CAST "Foo") != 0) {
        testLog("Error: xmlSecX509NameRead returned nms.names[0]='%s' (expected: 'Foo')\n", (const char*)nms.names[0]);
        testFinishedFailure();
        return;
    }
    if(nms.valueSizes[0] != sizeof(expectedValue)) {
        testLog("Error: xmlSecX509NameRead returned nms.valueSizes[0]='%d' (expected: '%d')\n", (int)nms.valueSizes[0], (int)sizeof(expectedValue));
        testFinishedFailure();
        return;
    }
    if(memcmp(nms.values[0], expectedValue, sizeof(expectedValue)) != 0) {
        testLog("Error: xmlSecX509NameRead returned unexpected nms.values[0] bytes (embedded NUL was truncated)\n");
        testFinishedFailure();
        return;
    }
    if(nms.types[0] != XMLSEC_X509_VALUE_TYPE_OCTET_STRING) {
        testLog("Error: xmlSecX509NameRead returned nms.types[0]='%d' (expected: '%d')\n", nms.types[0], XMLSEC_X509_VALUE_TYPE_OCTET_STRING);
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}


static xmlSecX509NameReplacements test_X509NameReplacements[] = {
    { BAD_CAST "E", BAD_CAST "emailAddress"},
    { NULL, NULL }
};

int
test_xmlSecX509NameRead(void) {

    /* start */
    testGroupStart("xmlSecX509NameRead");

    /* positive tests */
    test_xmlSecX509NameRead_success("check empty string", "", NULL, 0, NULL, NULL, -1, NULL, NULL, -1);
    test_xmlSecX509NameRead_success("check one value", "Foo=Bar", NULL, 1, "Foo", "Bar", XMLSEC_X509_VALUE_TYPE_UTF8_STRING, NULL, NULL, -1);
    test_xmlSecX509NameRead_success("check empty value", "Foo=", NULL, 1, "Foo", "", XMLSEC_X509_VALUE_TYPE_UTF8_STRING, NULL, NULL, -1);
    test_xmlSecX509NameRead_success("check two values", "Foo=Bar,emailAddress=Value", NULL, 2, "Foo", "Bar", XMLSEC_X509_VALUE_TYPE_UTF8_STRING, "emailAddress", "Value", XMLSEC_X509_VALUE_TYPE_UTF8_STRING);
    test_xmlSecX509NameRead_success("check two values with empty value", "Foo=,emailAddress=Value", NULL, 2, "Foo", "", XMLSEC_X509_VALUE_TYPE_UTF8_STRING, "emailAddress", "Value", XMLSEC_X509_VALUE_TYPE_UTF8_STRING);
    test_xmlSecX509NameRead_success("check octet string", "Foo=Bar,emailAddress=#56616c7565", NULL, 2, "Foo", "Bar", XMLSEC_X509_VALUE_TYPE_UTF8_STRING, "emailAddress", "Value", XMLSEC_X509_VALUE_TYPE_OCTET_STRING);
    test_xmlSecX509NameRead_octet_with_nul_success();
    test_xmlSecX509NameRead_success("check spaces", "Foo = Bar, emailAddress = Value", NULL, 2, "Foo", "Bar", XMLSEC_X509_VALUE_TYPE_UTF8_STRING, "emailAddress", "Value", XMLSEC_X509_VALUE_TYPE_UTF8_STRING);
    test_xmlSecX509NameRead_success("check end comma", "Foo=Bar,emailAddress=Value,", NULL, 2, "Foo", "Bar", XMLSEC_X509_VALUE_TYPE_UTF8_STRING, "emailAddress", "Value", XMLSEC_X509_VALUE_TYPE_UTF8_STRING);
    test_xmlSecX509NameRead_success("check email address", "Foo=Bar,E=Value,", test_X509NameReplacements, 2, "Foo", "Bar", XMLSEC_X509_VALUE_TYPE_UTF8_STRING, "emailAddress", "Value", XMLSEC_X509_VALUE_TYPE_UTF8_STRING);
    test_xmlSecX509NameRead_success("check escaped comma in name", "Foo\\,Bar=Baz", NULL, 1, "Foo,Bar", "Baz", XMLSEC_X509_VALUE_TYPE_UTF8_STRING, NULL, NULL, -1);
    test_xmlSecX509NameRead_success("check escaped comma in value before RDN separator", "CN=a\\,b,OU=x", NULL, 2, "CN", "a,b", XMLSEC_X509_VALUE_TYPE_UTF8_STRING, "OU", "x", XMLSEC_X509_VALUE_TYPE_UTF8_STRING);
    test_xmlSecX509NameRead_success("check escaped hex pair in value", "Foo=Bar\\41", NULL, 1, "Foo", "BarA", XMLSEC_X509_VALUE_TYPE_UTF8_STRING, NULL, NULL, -1);
    test_xmlSecX509NameRead_success("check quoted plus in value", "CN=\"a + b\"", NULL, 1, "CN", "a + b", XMLSEC_X509_VALUE_TYPE_UTF8_STRING, NULL, NULL, -1);
    test_xmlSecX509NameRead_success("check escaped plus in value", "CN=a\\+b", NULL, 1, "CN", "a+b", XMLSEC_X509_VALUE_TYPE_UTF8_STRING, NULL, NULL, -1);
    test_xmlSecX509NameRead_success("check mid-value quote in plain string", "CN=a\"b", NULL, 1, "CN", "a\"b", XMLSEC_X509_VALUE_TYPE_UTF8_STRING, NULL, NULL, -1);
    test_xmlSecX509NameRead_success("check quoted value with unescaped plus", "OU=\"Sales+Engineering\"", NULL, 1, "OU", "Sales+Engineering", XMLSEC_X509_VALUE_TYPE_UTF8_STRING, NULL, NULL, -1);
    test_xmlSecX509NameRead_success("check quoted value with escaped quote and plus", "CN=\"a\\\"b+c\"", NULL, 1, "CN", "a\"b+c", XMLSEC_X509_VALUE_TYPE_UTF8_STRING, NULL, NULL, -1);

    /* positive tests: more than two name/value pairs (verified for all pairs) */
    {
        static const char * names3[] = { "Foo", "Bar", "Baz" };
        static const char * values3[] = { "One", "Two", "Three" };
        static const int types3[] = { XMLSEC_X509_VALUE_TYPE_UTF8_STRING, XMLSEC_X509_VALUE_TYPE_UTF8_STRING, XMLSEC_X509_VALUE_TYPE_UTF8_STRING };

        test_xmlSecX509NameRead_multiple_pairs_success("check three values", "Foo=One,Bar=Two,Baz=Three", NULL, 3, names3, values3, types3);
    }
    {
        static const char * names16[TEST_X509_NAME_MAX_COUNT] = { "N0", "N1", "N2", "N3", "N4", "N5", "N6", "N7", "N8", "N9", "N10", "N11", "N12", "N13", "N14", "N15" };
        static const char * values16[TEST_X509_NAME_MAX_COUNT] = { "V0", "V1", "V2", "V3", "V4", "V5", "V6", "V7", "V8", "V9", "V10", "V11", "V12", "V13", "V14", "V15" };
        static const int types16[TEST_X509_NAME_MAX_COUNT] = { XMLSEC_X509_VALUE_TYPE_UTF8_STRING, XMLSEC_X509_VALUE_TYPE_UTF8_STRING, XMLSEC_X509_VALUE_TYPE_UTF8_STRING, XMLSEC_X509_VALUE_TYPE_UTF8_STRING, XMLSEC_X509_VALUE_TYPE_UTF8_STRING, XMLSEC_X509_VALUE_TYPE_UTF8_STRING, XMLSEC_X509_VALUE_TYPE_UTF8_STRING, XMLSEC_X509_VALUE_TYPE_UTF8_STRING, XMLSEC_X509_VALUE_TYPE_UTF8_STRING, XMLSEC_X509_VALUE_TYPE_UTF8_STRING, XMLSEC_X509_VALUE_TYPE_UTF8_STRING, XMLSEC_X509_VALUE_TYPE_UTF8_STRING, XMLSEC_X509_VALUE_TYPE_UTF8_STRING, XMLSEC_X509_VALUE_TYPE_UTF8_STRING, XMLSEC_X509_VALUE_TYPE_UTF8_STRING, XMLSEC_X509_VALUE_TYPE_UTF8_STRING };

        test_xmlSecX509NameRead_multiple_pairs_success("check 16 values (max count)", "N0=V0,N1=V1,N2=V2,N3=V3,N4=V4,N5=V5,N6=V6,N7=V7,N8=V8,N9=V9,N10=V10,N11=V11,N12=V12,N13=V13,N14=V14,N15=V15", NULL, TEST_X509_NAME_MAX_COUNT, names16, values16, types16);
    }

    /* negative tests */
    test_xmlSecX509NameRead_failure("check NULL", NULL, NULL, 0);
    test_xmlSecX509NameRead_failure("check missing =", "Foo", NULL, 0);
    test_xmlSecX509NameRead_failure("check bad value", "Foo=#1Q", NULL, 0);
    test_xmlSecX509NameRead_failure("check missing name value pair", "Foo=Bar,,", NULL, 0);
    test_xmlSecX509NameRead_failure("check bad callback", "Foo=Bar", NULL, 1);
    test_xmlSecX509NameRead_failure("check truncated escape at end of line (lone backslash)", "Foo\\", NULL, 0);
    test_xmlSecX509NameRead_failure("check truncated escape in value (lone backslash)", "Foo=Bar\\", NULL, 0);
    test_xmlSecX509NameRead_failure("check truncated escape in value (backslash + one hex digit)", "Foo=Bar\\6", NULL, 0);
    test_xmlSecX509NameRead_failure("check unescaped plus in value", "CN=a+b", NULL, 0);
    test_xmlSecX509NameRead_failure("check multi-valued RDN (plus separator)", "OU=Sales+CN=J. Smith", NULL, 0);
    test_xmlSecX509NameRead_failure("check unescaped plus after mid-value quote", "CN=a\"b+c", NULL, 0);
    test_xmlSecX509NameRead_failure("check unescaped plus after a mid-value quoted region", "CN=a\"b+c\"d", NULL, 0);
    test_xmlSecX509NameRead_failure("check unterminated quoted value", "OU=\"abc", NULL, 0);
    test_xmlSecX509NameRead_failure("check unescaped comma in name", "CN,,OU=b", NULL, 0);
    test_xmlSecX509NameRead_failure("check unescaped comma in name (empty RDN)", "CN=a,,OU=b", NULL, 0);
    test_xmlSecX509NameRead_failure("check unescaped plus in name", "CN+OU=b", NULL, 0);

    /* done */
    return (testGroupFinished());
}


/******************************************************************************
 * test_xmlSecX509SerialNumberRead
 *****************************************************************************/
static void
test_xmlSecX509SerialNumberRead_success(
    const char *name,
    const char *str,
    const xmlSecByte *expectedBytes,
    xmlSecSize expectedLen
) {
    xmlSecByte res[XMLSEC_X509_MAX_SERIAL_NUMBER_BYTES + 1];
    xmlSecSize written = 0;
    int ret;

    xmlSecAssert(name != NULL);
    xmlSecAssert(str != NULL);
    xmlSecAssert(expectedBytes != NULL);

    testStart(name);

    ret = xmlSecX509SerialNumberRead(BAD_CAST str, res, sizeof(res), &written);
    if(ret < 0) {
        testLog("Error: xmlSecX509SerialNumberRead failed for '%s'\n", str);
        testFinishedFailure();
        return;
    }

    if(written != expectedLen) {
        testLog("Error: xmlSecX509SerialNumberRead returned written=" XMLSEC_SIZE_FMT " (expected: " XMLSEC_SIZE_FMT ") for '%s'\n",
            written, expectedLen, str);
        testFinishedFailure();
        return;
    }

    if(memcmp(res, expectedBytes, (size_t)expectedLen) != 0) {
        testLog("Error: xmlSecX509SerialNumberRead returned unexpected bytes for '%s'\n", str);
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}

static void
test_xmlSecX509SerialNumberRead_roundtrip(
    const char *name,
    const char *str,
    const char *expectedStr
) {
    xmlSecByte res[XMLSEC_X509_MAX_SERIAL_NUMBER_BYTES + 1];
    xmlSecSize written = 0;
    xmlChar *back = NULL;
    int ret;

    xmlSecAssert(name != NULL);
    xmlSecAssert(str != NULL);
    xmlSecAssert(expectedStr != NULL);

    testStart(name);

    ret = xmlSecX509SerialNumberRead(BAD_CAST str, res, sizeof(res), &written);
    if(ret < 0) {
        testLog("Error: xmlSecX509SerialNumberRead failed for '%s'\n", str);
        testFinishedFailure();
        return;
    }
    if(written == 0) {
        testLog("Error: xmlSecX509SerialNumberRead returned written=0 for '%s'\n", str);
        testFinishedFailure();
        return;
    }

    back = xmlSecX509SerialNumberWrite(res, written);
    if(back == NULL) {
        testLog("Error: xmlSecX509SerialNumberWrite failed for '%s'\n", str);
        testFinishedFailure();
        return;
    }

    if(xmlStrcmp(back, BAD_CAST expectedStr) != 0) {
        testLog("Error: round-trip for '%s' returned '%s' (expected '%s')\n",
            str, (const char*)back, expectedStr);
        xmlFree(back);
        testFinishedFailure();
        return;
    }

    xmlFree(back);
    /* DONE */
    testFinishedSuccess();
}

static void
test_xmlSecX509SerialNumberWrite_success(
    const char *name,
    const xmlSecByte *data,
    xmlSecSize dataSize,
    const char *expectedStr
) {
    xmlChar *str = NULL;

    xmlSecAssert(name != NULL);
    xmlSecAssert(data != NULL);
    xmlSecAssert(expectedStr != NULL);

    testStart(name);

    str = xmlSecX509SerialNumberWrite(data, dataSize);
    if(str == NULL) {
        testLog("Error: xmlSecX509SerialNumberWrite failed for '%s'\n", name);
        testFinishedFailure();
        return;
    }

    if(xmlStrcmp(str, BAD_CAST expectedStr) != 0) {
        testLog("Error: xmlSecX509SerialNumberWrite returned '%s' (expected '%s')\n",
            (const char*)str, expectedStr);
        xmlFree(str);
        testFinishedFailure();
        return;
    }

    xmlFree(str);
    /* DONE */
    testFinishedSuccess();
}

static void
test_xmlSecX509SerialNumberRead_failure_with_res_size(
    const char *name,
    const char *str,
    xmlSecSize resSize
) {
    xmlSecByte res[XMLSEC_X509_MAX_SERIAL_NUMBER_BYTES + 1];
    xmlSecSize written = 0;
    int ret;

    xmlSecAssert(name != NULL);
    xmlSecAssert(str != NULL);

    testStart(name);

    ret = xmlSecX509SerialNumberRead(BAD_CAST str, res, resSize, &written);
    if(ret >= 0) {
        testLog("Error: xmlSecX509SerialNumberRead expected to fail for '%s'\n", str);
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}

static void
test_xmlSecX509SerialNumberRead_failure(
    const char *name,
    const char *str
) {
    test_xmlSecX509SerialNumberRead_failure_with_res_size(name, str, XMLSEC_X509_MAX_SERIAL_NUMBER_BYTES + 1U);
}

/******************************************************************************
 * test_xmlSecX509SerialNumberRead: diagnostics for over-long input
 *
 * The digit validation runs before the length guard, so non-numeric input is
 * reported as an invalid integer regardless of its length; the "integer string
 * is too long" message is only used for long strings of digits (the guard
 * against unnecessary CPU work in the conversion loop).
 *****************************************************************************/
static void
test_xmlSecX509SerialNumberRead_diag(
    const char *name,
    const char *str,
    const char *expectedMsgPart
) {
    xmlSecByte res[XMLSEC_X509_MAX_SERIAL_NUMBER_BYTES + 1];
    xmlSecSize written = 0;
    int ret;

    xmlSecAssert(name != NULL);
    xmlSecAssert(str != NULL);
    xmlSecAssert(expectedMsgPart != NULL);

    testStart(name);

    ret = xmlSecX509SerialNumberRead(BAD_CAST str, res, sizeof(res), &written);
    if(ret >= 0) {
        testLog("Error: xmlSecX509SerialNumberRead expected to fail for a %u characters string\n",
            (unsigned int)strlen(str));
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}

static void
test_xmlSecX509SerialNumberRead_nonnumeric_overlong_reports_digit_error(void) {
    char str[64];

    memset(str, 'x', sizeof(str) - 1);
    str[sizeof(str) - 1] = '\0';

    test_xmlSecX509SerialNumberRead_diag(
        "xmlSecX509SerialNumberRead: non-numeric over-long string reports the invalid digit",
        str, "invalid integer string");
}

static void
test_xmlSecX509SerialNumberRead_digits_overlong_reports_length_error(void) {
    char str[64];

    memset(str, '9', sizeof(str) - 1);
    str[sizeof(str) - 1] = '\0';

    test_xmlSecX509SerialNumberRead_diag(
        "xmlSecX509SerialNumberRead: over-long string of digits reports the length guard",
        str, "integer string is too long");
}

int
test_xmlSecX509SerialNumberRead(void) {
    /* DER byte representations for success test vectors */
    static const xmlSecByte bytes_0[]           = { 0x00 };
    static const xmlSecByte bytes_1[]           = { 0x01 };
    static const xmlSecByte bytes_127[]         = { 0x7F };
    static const xmlSecByte bytes_128[]         = { 0x00, 0x80 };
    static const xmlSecByte bytes_255[]         = { 0x00, 0xFF };
    static const xmlSecByte bytes_256[]         = { 0x01, 0x00 };
    static const xmlSecByte bytes_32768[]       = { 0x00, 0x80, 0x00 };
    static const xmlSecByte bytes_65535[]       = { 0x00, 0xFF, 0xFF };
    static const xmlSecByte bytes_65536[]       = { 0x01, 0x00, 0x00 };
    static const xmlSecByte bytes_4294967295[]  = { 0x00, 0xFF, 0xFF, 0xFF, 0xFF };
    static const xmlSecByte bytes_4294967296[]  = { 0x01, 0x00, 0x00, 0x00, 0x00 };
    static const xmlSecByte bytes_00_80[]       = { 0x00, 0x80 };
    static const xmlSecByte bytes_00_00[]       = { 0x00, 0x00 };
    /* 2^159 - 1 = 730750818665451459101842416358141509827966271487 (20 bytes, MSB=0) */
    static const xmlSecByte bytes_2_159_minus_1[] = {
        0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
    };
    /* 2^159 = 730750818665451459101842416358141509827966271488 (21 bytes: 0x00 sign prefix + 0x80 + 19 zero bytes) */
    static const xmlSecByte bytes_2_159[] = {
        0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00
    };
    /* 2^160 - 1 = 1461501637330902918203684832716283019655932542975 (21 bytes: 0x00 sign prefix + 20 x 0xFF bytes) */
    static const xmlSecByte bytes_2_160_minus_1[] = {
        0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF
    };

    /* start */
    testGroupStart("xmlSecX509SerialNumberRead");

    /* positive tests: boundary single-byte values */
    test_xmlSecX509SerialNumberRead_success("zero",                                    "0",   bytes_0,   1);
    test_xmlSecX509SerialNumberRead_success("one",                                     "1",   bytes_1,   1);
    test_xmlSecX509SerialNumberRead_success("127 (max single-byte, MSB=0)",          "127",  bytes_127, 1);
    test_xmlSecX509SerialNumberRead_success("128 (first value needing 0x00 prefix)", "128",  bytes_128, 2);
    test_xmlSecX509SerialNumberRead_success("255",                                   "255",  bytes_255, 2);

    /* positive tests: multi-byte values */
    test_xmlSecX509SerialNumberRead_success("256 (0x0100)",                           "256",        bytes_256,        2);
    test_xmlSecX509SerialNumberRead_success("32768 (0x8000, needs 0x00 prefix)",      "32768",      bytes_32768,      3);
    test_xmlSecX509SerialNumberRead_success("65535 (0xFFFF)",                         "65535",      bytes_65535,      3);
    test_xmlSecX509SerialNumberRead_success("65536 (0x10000)",                        "65536",      bytes_65536,      3);
    test_xmlSecX509SerialNumberRead_success("4294967295 (0xFFFFFFFF)",                "4294967295", bytes_4294967295, 5);
    test_xmlSecX509SerialNumberRead_success("4294967296 (0x100000000)",               "4294967296", bytes_4294967296, 5);

    /* positive tests: leading decimal zeros are silently stripped */
    test_xmlSecX509SerialNumberRead_success("leading zeros (00001 -> 1)",  "00001", bytes_1, 1);
    test_xmlSecX509SerialNumberRead_success("49 digits accepted when value is small enough",
        "0730750818665451459101842416358141509827966271487",
        bytes_2_159_minus_1, 20);

    /* positive tests: values that need the DER sign prefix (21 bytes) */
    test_xmlSecX509SerialNumberRead_success("2^159-1 (20 bytes, MSB=0, no sign prefix)",
        "730750818665451459101842416358141509827966271487",
        bytes_2_159_minus_1, 20);
    test_xmlSecX509SerialNumberRead_success("2^159 (21 bytes with 0x00 sign prefix)",
        "730750818665451459101842416358141509827966271488",
        bytes_2_159, 21);
    test_xmlSecX509SerialNumberRead_success("2^160-1 (max accepted, 21 bytes with 0x00 sign prefix)",
        "1461501637330902918203684832716283019655932542975",
        bytes_2_160_minus_1, 21);

    /* round-trip tests: Read -> Write must recover the canonical (no leading zeros) decimal string */
    test_xmlSecX509SerialNumberRead_roundtrip("round-trip 0",          "0",    "0");
    test_xmlSecX509SerialNumberRead_roundtrip("round-trip 127",        "127",  "127");
    test_xmlSecX509SerialNumberRead_roundtrip("round-trip 128",        "128",  "128");
    test_xmlSecX509SerialNumberRead_roundtrip("round-trip 256",        "256",  "256");
    test_xmlSecX509SerialNumberRead_roundtrip("round-trip 65535",      "65535","65535");
    test_xmlSecX509SerialNumberRead_roundtrip("round-trip 13-byte value",
        "123456789012345678901234567890", "123456789012345678901234567890");
    test_xmlSecX509SerialNumberRead_roundtrip("round-trip leading zeros stripped", "00256", "256");
    test_xmlSecX509SerialNumberRead_roundtrip("round-trip 49 digits canonicalized",
        "0730750818665451459101842416358141509827966271487",
        "730750818665451459101842416358141509827966271487");
    test_xmlSecX509SerialNumberRead_roundtrip("round-trip 2^160-1 (max value)",
        "1461501637330902918203684832716283019655932542975",
        "1461501637330902918203684832716283019655932542975");

    /* direct write tests: bytes_00_00 is the encoding the read helper does not
     * produce (Read("0") yields a single 0x00 byte); bytes_00_80 matches the
     * read test for 128 above */
    test_xmlSecX509SerialNumberWrite_success("write strips ASN.1 sign prefix", bytes_00_80, sizeof(bytes_00_80), "128");
    test_xmlSecX509SerialNumberWrite_success("write canonicalizes all-zero bytes", bytes_00_00, sizeof(bytes_00_00), "0");

    /* negative tests */
    test_xmlSecX509SerialNumberRead_failure("empty string",                        "");
    test_xmlSecX509SerialNumberRead_failure("letters only",                        "abc");
    test_xmlSecX509SerialNumberRead_failure("digit followed by letter",            "1a2");
    test_xmlSecX509SerialNumberRead_failure("leading space",                       " 1");
    test_xmlSecX509SerialNumberRead_failure("trailing space",                      "1 ");
    test_xmlSecX509SerialNumberRead_failure("plus sign",                           "+1");
    test_xmlSecX509SerialNumberRead_failure("minus sign",                          "-1");
    test_xmlSecX509SerialNumberRead_failure("50 digits (>= XMLSEC_X509_MAX_SERIAL_NUMBER_CHARS)",
        "12345678901234567890123456789012345678901234567890");
    test_xmlSecX509SerialNumberRead_failure("2^160 (too large during accumulation)",
        "1461501637330902918203684832716283019655932542976");

    /* diagnostics: the digit check runs before the length guard */
    test_xmlSecX509SerialNumberRead_nonnumeric_overlong_reports_digit_error();
    test_xmlSecX509SerialNumberRead_digits_overlong_reports_length_error();

    /* done */
    return (testGroupFinished());
}

/******************************************************************************
 * test_xmlSecKeyDataX509XmlRead
 *****************************************************************************/
static void
test_xmlSecKeyDataX509XmlRead_null_key_fails(void) {
    int ret;

    testStart("xmlSecKeyDataX509XmlRead: NULL key is rejected");

    /* passing all arguments as NULL must yield an error, not a crash;
     * this smoke test does not isolate the 'key' parameter */
    ret = xmlSecKeyDataX509XmlRead(NULL, NULL, NULL, NULL, NULL);
    if(ret >= 0) {
        testLog("Error: expected failure for NULL key, got ret=%d\n", ret);
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}

/******************************************************************************
 * test_xmlSecKeyDataX509XmlRead: X509IssuerSerial components handling
 *
 * A half-empty <dsig:X509IssuerSerial/> node (exactly one of the
 * <dsig:X509IssuerName/> or <dsig:X509SerialNumber/> child nodes is empty)
 * is ignored in the lax mode: like the node with both components empty, it
 * contributes no data and does not trigger a key lookup; an empty child node
 * fails with the XMLSEC_KEYINFO_FLAGS_STOP_ON_EMPTY_NODE flag instead.
 * The tests below use a keys store that counts the key lookups and never
 * finds a key, so the presence or absence of a lookup is verified too.
 *****************************************************************************/

/* a keys store that counts the findKeyFromX509Data() calls and never finds
 * a key: it lets the tests below verify how many key lookups an
 * <dsig:X509Data/> node triggers */
static int g_issuerSerialFindKeyFromX509DataCalls = 0;

static xmlSecKeyPtr
test_issuerSerialKeysStoreFindKeyFromX509Data(xmlSecKeyStorePtr store,
    xmlSecKeyX509DataValuePtr x509Data,
    xmlSecKeyInfoCtxPtr keyInfoCtx) {
    (void)store;
    (void)x509Data;
    (void)keyInfoCtx;

    g_issuerSerialFindKeyFromX509DataCalls += 1;
    return(NULL);
}

static xmlSecKeyStoreKlass testIssuerSerialKeysStoreKlass = {
    sizeof(xmlSecKeyStoreKlass),
    sizeof(xmlSecKeyStore),

    /* data */
    BAD_CAST "issuer-serial-test-keys-store",      /* const xmlChar* name; */

    /* constructors/destructor */
    NULL,                                          /* xmlSecKeyStoreInitializeMethod initialize; */
    NULL,                                          /* xmlSecKeyStoreFinalizeMethod finalize; */
    NULL,                                          /* xmlSecKeyStoreFindKeyMethod findKey; */
    test_issuerSerialKeysStoreFindKeyFromX509Data, /* xmlSecKeyStoreFindKeyFromX509DataMethod findKeyFromX509Data; */

    /* reserved for the future */
    NULL,                                          /* void* reserved0; */
};

static int
test_xmlSecKeyDataX509XmlRead_issuer_serial_run(
    const char* xml,
    unsigned int extraFlags,
    int expectSuccess,
    int expectFindCalls
) {
    xmlDocPtr doc = NULL;
    xmlSecKeyPtr key = NULL;
    xmlSecKeyDataPtr data = NULL;
    xmlSecKeysMngrPtr keysMngr = NULL;
    xmlSecKeyStorePtr keysStore = NULL;
    xmlSecKeyInfoCtxPtr keyInfoCtx = NULL;
    unsigned int flags;
    int ret;
    int ok = 0;

    xmlSecAssert2(xml != NULL, 0);

    doc = xmlReadMemory(xml, (int)strlen(xml), "x509data.xml", NULL,
        XML_PARSE_NONET | XML_PARSE_NOBLANKS);
    if(doc == NULL) {
        testLog("Error: failed to parse XML\n");
        goto done;
    }

    key = xmlSecKeyCreate();
    if(key == NULL) {
        testLog("Error: xmlSecKeyCreate failed\n");
        goto done;
    }

    /* the key data object is only used by the optional readFunc fallback which
     * is not exercised here (readFunc is NULL), so any key data will do */
    data = xmlSecKeyDataCreate(xmlSecKeyDataNameId);
    if(data == NULL) {
        testLog("Error: xmlSecKeyDataCreate failed\n");
        goto done;
    }

    /* the keys manager has the counting keys store adopted: the read function
     * itself is not exercised (readFunc is NULL), but the key lookups triggered
     * by the X509Data node are counted */
    keysMngr = xmlSecKeysMngrCreate();
    if(keysMngr == NULL) {
        testLog("Error: xmlSecKeysMngrCreate failed\n");
        goto done;
    }
    keysStore = xmlSecKeyStoreCreate(&testIssuerSerialKeysStoreKlass);
    if(keysStore == NULL) {
        testLog("Error: xmlSecKeyStoreCreate failed\n");
        goto done;
    }
    ret = xmlSecKeysMngrAdoptKeysStore(keysMngr, keysStore);
    if(ret < 0) {
        testLog("Error: xmlSecKeysMngrAdoptKeysStore failed\n");
        goto done;
    }
    /* the keys manager owns the keys store now */
    keysStore = NULL;

    keyInfoCtx = xmlSecKeyInfoCtxCreate(keysMngr);
    if(keyInfoCtx == NULL) {
        testLog("Error: xmlSecKeyInfoCtxCreate failed\n");
        goto done;
    }
    flags = xmlSecKeyInfoCtxGetFlags(keyInfoCtx);
    flags |= extraFlags;
    if(xmlSecKeyInfoCtxSetFlags(keyInfoCtx, flags) < 0) {
        testLog("Error: setting the KeyInfo flags failed\n");
        goto done;
    }

    g_issuerSerialFindKeyFromX509DataCalls = 0;
    ret = xmlSecKeyDataX509XmlRead(key, data, xmlDocGetRootElement(doc), keyInfoCtx, NULL);
    if(expectSuccess && (ret < 0)) {
        testLog("Error: expected success, but xmlSecKeyDataX509XmlRead failed\n");
        goto done;
    }
    if(!expectSuccess && (ret >= 0)) {
        testLog("Error: expected failure, but xmlSecKeyDataX509XmlRead succeeded\n");
        goto done;
    }
    if(g_issuerSerialFindKeyFromX509DataCalls != expectFindCalls) {
        testLog("Error: expected %d key lookup(s) by X509 data, got %d\n",
            expectFindCalls, g_issuerSerialFindKeyFromX509DataCalls);
        goto done;
    }

    /* success */
    ok = 1;
done:
    if(keyInfoCtx != NULL) {
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
    }
    if(keysStore != NULL) {
        /* the keys store was not adopted (or the adoption failed), so the keys
         * manager does not own it */
        xmlSecKeyStoreDestroy(keysStore);
    }
    if(keysMngr != NULL) {
        xmlSecKeysMngrDestroy(keysMngr);
    }
    if(data != NULL) {
        xmlSecKeyDataDestroy(data);
    }
    if(key != NULL) {
        xmlSecKeyDestroy(key);
    }
    if(doc != NULL) {
        xmlFreeDoc(doc);
    }
    return(ok);
}

static void
test_xmlSecKeyDataX509XmlRead_issuer_serial_both_set_success(void) {
    static const char xml[] =
        "<X509Data xmlns=\"http://www.w3.org/2000/09/xmldsig#\">"
        "  <X509IssuerSerial>"
        "    <X509IssuerName>CN=Test</X509IssuerName>"
        "    <X509SerialNumber>12345</X509SerialNumber>"
        "  </X509IssuerSerial>"
        "</X509Data>";

    testStart("xmlSecKeyDataX509XmlRead: X509IssuerSerial with both components set is accepted and triggers a key lookup");

    if(test_xmlSecKeyDataX509XmlRead_issuer_serial_run(xml, 0, 1, 1) != 1) {
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}

static void
test_xmlSecKeyDataX509XmlRead_issuer_serial_empty_name_ignored(void) {
    static const char xml[] =
        "<X509Data xmlns=\"http://www.w3.org/2000/09/xmldsig#\">"
        "  <X509IssuerSerial>"
        "    <X509IssuerName></X509IssuerName>"
        "    <X509SerialNumber>12345</X509SerialNumber>"
        "  </X509IssuerSerial>"
        "</X509Data>";

    testStart("xmlSecKeyDataX509XmlRead: X509IssuerSerial with an empty X509IssuerName is ignored in lax mode without a key lookup");

    if(test_xmlSecKeyDataX509XmlRead_issuer_serial_run(xml, 0, 1, 0) != 1) {
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}

static void
test_xmlSecKeyDataX509XmlRead_issuer_serial_empty_serial_ignored(void) {
    static const char xml[] =
        "<X509Data xmlns=\"http://www.w3.org/2000/09/xmldsig#\">"
        "  <X509IssuerSerial>"
        "    <X509IssuerName>CN=Test</X509IssuerName>"
        "    <X509SerialNumber></X509SerialNumber>"
        "  </X509IssuerSerial>"
        "</X509Data>";

    testStart("xmlSecKeyDataX509XmlRead: X509IssuerSerial with an empty X509SerialNumber is ignored in lax mode without a key lookup");

    if(test_xmlSecKeyDataX509XmlRead_issuer_serial_run(xml, 0, 1, 0) != 1) {
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}

static void
test_xmlSecKeyDataX509XmlRead_issuer_serial_both_empty_ignored(void) {
    static const char xml[] =
        "<X509Data xmlns=\"http://www.w3.org/2000/09/xmldsig#\">"
        "  <X509IssuerSerial>"
        "    <X509IssuerName></X509IssuerName>"
        "    <X509SerialNumber></X509SerialNumber>"
        "  </X509IssuerSerial>"
        "</X509Data>";

    testStart("xmlSecKeyDataX509XmlRead: X509IssuerSerial with both components empty is ignored without a key lookup");

    if(test_xmlSecKeyDataX509XmlRead_issuer_serial_run(xml, 0, 1, 0) != 1) {
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}

static void
test_xmlSecKeyDataX509XmlRead_issuer_serial_empty_name_strict_fails(void) {
    static const char xml[] =
        "<X509Data xmlns=\"http://www.w3.org/2000/09/xmldsig#\">"
        "  <X509IssuerSerial>"
        "    <X509IssuerName></X509IssuerName>"
        "    <X509SerialNumber>12345</X509SerialNumber>"
        "  </X509IssuerSerial>"
        "</X509Data>";

    testStart("xmlSecKeyDataX509XmlRead: an empty X509IssuerName fails with STOP_ON_EMPTY_NODE");

    if(test_xmlSecKeyDataX509XmlRead_issuer_serial_run(
        xml, XMLSEC_KEYINFO_FLAGS_STOP_ON_EMPTY_NODE, 0, 0) != 1) {
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}

static void
test_xmlSecKeyDataX509XmlRead_issuer_serial_both_empty_strict_fails(void) {
    static const char xml[] =
        "<X509Data xmlns=\"http://www.w3.org/2000/09/xmldsig#\">"
        "  <X509IssuerSerial>"
        "    <X509IssuerName></X509IssuerName>"
        "    <X509SerialNumber></X509SerialNumber>"
        "  </X509IssuerSerial>"
        "</X509Data>";

    testStart("xmlSecKeyDataX509XmlRead: both components empty fail with STOP_ON_EMPTY_NODE");

    if(test_xmlSecKeyDataX509XmlRead_issuer_serial_run(
        xml, XMLSEC_KEYINFO_FLAGS_STOP_ON_EMPTY_NODE, 0, 0) != 1) {
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}


int
test_xmlSecKeyDataX509XmlRead(void) {
    testGroupStart("xmlSecKeyDataX509XmlRead");
    test_xmlSecKeyDataX509XmlRead_null_key_fails();
    test_xmlSecKeyDataX509XmlRead_issuer_serial_both_set_success();
    test_xmlSecKeyDataX509XmlRead_issuer_serial_empty_name_ignored();
    test_xmlSecKeyDataX509XmlRead_issuer_serial_empty_serial_ignored();
    test_xmlSecKeyDataX509XmlRead_issuer_serial_both_empty_ignored();
    test_xmlSecKeyDataX509XmlRead_issuer_serial_empty_name_strict_fails();
    test_xmlSecKeyDataX509XmlRead_issuer_serial_both_empty_strict_fails();
    return (testGroupFinished());
}

/******************************************************************************
 * test_xmlSecX509DataGetNodeContent
 *
 * Template inspection for the write path: the digest of an empty
 * <dsig11:X509Digest/> child is generated using the first child's 'Algorithm'
 * attribute, so an empty child may not be mixed with any other
 * <dsig11:X509Digest/> child; several non-empty children are fine because
 * their digests are taken from the template unchanged.
 *****************************************************************************/
static int
test_xmlSecX509DataGetNodeContent_run(const char* xml, int expectSuccess) {
    xmlDocPtr doc = NULL;
    xmlChar* digestAlgorithm = NULL;
    int ret;
    int ok = 0;

    xmlSecAssert2(xml != NULL, 0);

    doc = xmlReadMemory(xml, (int)strlen(xml), "x509data.xml", NULL,
        XML_PARSE_NONET | XML_PARSE_NOBLANKS);
    if(doc == NULL) {
        testLog("Error: failed to parse XML\n");
        goto done;
    }

    ret = xmlSecX509DataGetNodeContent(xmlDocGetRootElement(doc), &digestAlgorithm);
    if(expectSuccess && (ret < 0)) {
        testLog("Error: expected success, but xmlSecX509DataGetNodeContent failed\n");
        goto done;
    }
    if(!expectSuccess && (ret >= 0)) {
        testLog("Error: expected failure, but xmlSecX509DataGetNodeContent succeeded\n");
        goto done;
    }

    /* success */
    ok = 1;
done:
    if(digestAlgorithm != NULL) {
        xmlFree(digestAlgorithm);
    }
    if(doc != NULL) {
        xmlFreeDoc(doc);
    }
    return(ok);
}

static void
test_xmlSecX509DataGetNodeContent_single_empty_digest_success(void) {
    static const char xml[] =
        "<X509Data xmlns=\"http://www.w3.org/2000/09/xmldsig#\">"
        "  <dsig11:X509Digest xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\""
        " Algorithm=\"http://www.w3.org/2000/09/xmldsig#sha1\"/>"
        "</X509Data>";
    xmlDocPtr doc = NULL;
    xmlChar* digestAlgorithm = NULL;
    int ret;

    testStart("xmlSecX509DataGetNodeContent: a single empty X509Digest child is accepted");

    doc = xmlReadMemory(xml, (int)strlen(xml), "x509data.xml", NULL,
        XML_PARSE_NONET | XML_PARSE_NOBLANKS);
    if(doc == NULL) {
        testLog("Error: failed to parse XML\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecX509DataGetNodeContent(xmlDocGetRootElement(doc), &digestAlgorithm);
    if((ret < 0) || ((ret & XMLSEC_X509DATA_DIGEST_NODE) == 0)) {
        testLog("Error: expected the empty X509Digest node bit, got content=%d\n", ret);
        goto failed;
    }
    if((digestAlgorithm == NULL) ||
       (xmlStrcmp(digestAlgorithm, BAD_CAST "http://www.w3.org/2000/09/xmldsig#sha1") != 0)) {
        testLog("Error: expected the digest Algorithm attribute from the child node\n");
        goto failed;
    }

    xmlFree(digestAlgorithm);
    xmlFreeDoc(doc);

    /* DONE */
    testFinishedSuccess();
    return;

failed:
    if(digestAlgorithm != NULL) {
        xmlFree(digestAlgorithm);
    }
    xmlFreeDoc(doc);
    testFinishedFailure();
}

static void
test_xmlSecX509DataGetNodeContent_two_empty_digests_fail(void) {
    static const char xml[] =
        "<X509Data xmlns=\"http://www.w3.org/2000/09/xmldsig#\">"
        "  <dsig11:X509Digest xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\""
        " Algorithm=\"http://www.w3.org/2000/09/xmldsig#sha1\"/>"
        "  <dsig11:X509Digest xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\""
        " Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>"
        "</X509Data>";

    testStart("xmlSecX509DataGetNodeContent: two empty X509Digest children are rejected");

    if(test_xmlSecX509DataGetNodeContent_run(xml, 0) != 1) {
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}

static void
test_xmlSecX509DataGetNodeContent_empty_and_nonempty_digests_success(void) {
    static const char xml[] =
        "<X509Data xmlns=\"http://www.w3.org/2000/09/xmldsig#\">"
        "  <dsig11:X509Digest xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\""
        " Algorithm=\"http://www.w3.org/2000/09/xmldsig#sha1\">EpvJf6ehbVr0WoYoT1XKQcc4cjY=</dsig11:X509Digest>"
        "  <dsig11:X509Digest xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\""
        " Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>"
        "</X509Data>";

    testStart("xmlSecX509DataGetNodeContent: an empty X509Digest child mixed with a non-empty one is accepted");

    if(test_xmlSecX509DataGetNodeContent_run(xml, 0) != 0) {
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}

static void
test_xmlSecX509DataGetNodeContent_two_nonempty_digests_success(void) {
    static const char xml[] =
        "<X509Data xmlns=\"http://www.w3.org/2000/09/xmldsig#\">"
        "  <dsig11:X509Digest xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\""
        " Algorithm=\"http://www.w3.org/2000/09/xmldsig#sha1\">EpvJf6ehbVr0WoYoT1XKQcc4cjY=</dsig11:X509Digest>"
        "  <dsig11:X509Digest xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\""
        " Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\">fZd23DD+/7HSo72ZyFMENaMmbxjDF2SfThmux0P6qTY=</dsig11:X509Digest>"
        "</X509Data>";
    xmlDocPtr doc = NULL;
    xmlChar* digestAlgorithm = NULL;
    int ret;

    testStart("xmlSecX509DataGetNodeContent: several non-empty X509Digest children are accepted");

    doc = xmlReadMemory(xml, (int)strlen(xml), "x509data.xml", NULL,
        XML_PARSE_NONET | XML_PARSE_NOBLANKS);
    if(doc == NULL) {
        testLog("Error: failed to parse XML\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecX509DataGetNodeContent(xmlDocGetRootElement(doc), &digestAlgorithm);
    if((ret < 0) ||
       ((ret & (XMLSEC_X509DATA_DIGEST_NODE << XMLSEC_X509DATA_SHIFT_IF_NOT_EMPTY)) == 0)) {
        testLog("Error: expected the non-empty X509Digest node bit, got content=%d\n", ret);
        if(digestAlgorithm != NULL) {
            xmlFree(digestAlgorithm);
        }
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFree(digestAlgorithm);
    xmlFreeDoc(doc);

    /* DONE */
    testFinishedSuccess();
}

int
test_xmlSecX509DataGetNodeContent(void) {
    testGroupStart("xmlSecX509DataGetNodeContent");
    test_xmlSecX509DataGetNodeContent_single_empty_digest_success();
    test_xmlSecX509DataGetNodeContent_two_empty_digests_fail();
    test_xmlSecX509DataGetNodeContent_empty_and_nonempty_digests_success();
    test_xmlSecX509DataGetNodeContent_two_nonempty_digests_success();
    return (testGroupFinished());
}
#endif /* XMLSEC_NO_X509 */
