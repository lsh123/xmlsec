/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library unit tests for <xmlsec/errors.h> functions.
 */
#include <string.h>

/* must be included before any other xmlsec header */
#include "unit_tests.h"

/******************************************************************************
 *
 * src/errors.c: error message truncation and shutdown callbacks reset
 *
 *****************************************************************************/
/* the formatted error message buffer in the library is 1024 bytes
 * (XMLSEC_ERRORS_BUFFER_SIZE in src/errors.c) */
#define XMLSEC_ERRORS_TEST_BUFFER_SIZE    1024

static char g_errorsTestMsg[2 * XMLSEC_ERRORS_TEST_BUFFER_SIZE];
static int g_errorsTestCallbackCalls = 0;

static void
test_errorsCaptureCallback(const char* file, int line, const char* func,
        const char* errorObject, const char* errorSubject,
        int reason, const char* msg) {
    (void)file;
    (void)line;
    (void)func;
    (void)errorObject;
    (void)errorSubject;
    (void)reason;

    g_errorsTestCallbackCalls += 1;
    if(msg != NULL) {
        snprintf(g_errorsTestMsg, sizeof(g_errorsTestMsg), "%s", msg);
    } else {
        g_errorsTestMsg[0] = '\0';
    }
}

static void
test_errorsRestoreCallback(void) {
    xmlSecErrorsSetCallback(testXmlSecErrorsCallback);
}

static void
test_xmlSecError_shortMessagePassedThrough(void) {
    testStart("xmlSecError: a short message is passed to the callback unchanged");

    xmlSecErrorsSetCallback(test_errorsCaptureCallback);
    g_errorsTestCallbackCalls = 0;
    g_errorsTestMsg[0] = '\0';

    xmlSecError(XMLSEC_ERRORS_HERE, NULL, NULL, XMLSEC_ERRORS_R_INVALID_DATA,
        "value=%s", "abc");

    if(g_errorsTestCallbackCalls != 1) {
        testLog("Error: the error callback was called %d times, expected 1\n",
            g_errorsTestCallbackCalls);
        test_errorsRestoreCallback();
        testFinishedFailure();
        return;
    }
    if(strcmp(g_errorsTestMsg, "value=abc") != 0) {
        testLog("Error: expected message 'value=abc', got '%s'\n", g_errorsTestMsg);
        test_errorsRestoreCallback();
        testFinishedFailure();
        return;
    }

    test_errorsRestoreCallback();
    testFinishedSuccess();
}

static void
test_xmlSecError_oversizedMessageTruncatedButKept(void) {
    static const char prefix[] = "PREFIX:";
    xmlChar* huge;
    size_t ii;
    size_t msgLen;

    testStart("xmlSecError: an oversized message is truncated but kept");

    huge = (xmlChar*)xmlMalloc(8192);
    if(huge == NULL) {
        testLog("Error: xmlMalloc failed\n");
        testFinishedFailure();
        return;
    }
    memcpy(huge, prefix, sizeof(prefix) - 1);
    for(ii = sizeof(prefix) - 1; ii + 1 < 8192; ++ii) { huge[ii] = 'A'; }
    huge[8191] = '\0';

    xmlSecErrorsSetCallback(test_errorsCaptureCallback);
    g_errorsTestCallbackCalls = 0;
    g_errorsTestMsg[0] = '\0';

    xmlSecError(XMLSEC_ERRORS_HERE, NULL, NULL, XMLSEC_ERRORS_R_INVALID_DATA,
        "%s", (const char*)huge);
    xmlFree(huge);

    if(g_errorsTestCallbackCalls != 1) {
        testLog("Error: the error callback was called %d times, expected 1\n",
            g_errorsTestCallbackCalls);
        test_errorsRestoreCallback();
        testFinishedFailure();
        return;
    }

    /* a truncated copy of the original message must be reported (not the
     * generic "Cannot format error message" text) and it must fit into the
     * library's fixed size error message buffer */
    msgLen = strlen(g_errorsTestMsg);
    if(msgLen >= XMLSEC_ERRORS_TEST_BUFFER_SIZE) {
        testLog("Error: message length %u is not truncated to %d\n",
            (unsigned int)msgLen, XMLSEC_ERRORS_TEST_BUFFER_SIZE - 1);
        test_errorsRestoreCallback();
        testFinishedFailure();
        return;
    }
    if((msgLen < XMLSEC_ERRORS_TEST_BUFFER_SIZE - 24) ||
       (strncmp(g_errorsTestMsg, prefix, sizeof(prefix) - 1) != 0)) {
        testLog("Error: the truncated message is not a prefix of the original "
            "(length=%u, starts with '%.7s')\n", (unsigned int)msgLen, g_errorsTestMsg);
        test_errorsRestoreCallback();
        testFinishedFailure();
        return;
    }

    test_errorsRestoreCallback();
    testFinishedSuccess();
}

static void
test_xmlSecErrorsShutdown_resetsCallbacks(void) {
    testStart("xmlSecErrorsShutdown: installed callbacks are reset to the defaults");

    /* after the reset the built-in default callback is active: silence its
     * output while it may be invoked */
    xmlSecErrorsDefaultCallbackEnableOutput(0);

    xmlSecErrorsSetCallback(test_errorsCaptureCallback);
    xmlSecErrorsShutdown();

    g_errorsTestCallbackCalls = 0;
    xmlSecError(XMLSEC_ERRORS_HERE, NULL, NULL, XMLSEC_ERRORS_R_INVALID_DATA,
        "reported after xmlSecErrorsShutdown()");
    if(g_errorsTestCallbackCalls != 0) {
        testLog("Error: the user callback is still active after xmlSecErrorsShutdown()\n");
        xmlSecErrorsDefaultCallbackEnableOutput(1);
        test_errorsRestoreCallback();
        testFinishedFailure();
        return;
    }

    /* a new callback can be installed after the reset */
    xmlSecErrorsSetCallback(test_errorsCaptureCallback);
    g_errorsTestCallbackCalls = 0;
    xmlSecError(XMLSEC_ERRORS_HERE, NULL, NULL, XMLSEC_ERRORS_R_INVALID_DATA,
        "reported after reinstalling the callback");
    if(g_errorsTestCallbackCalls != 1) {
        testLog("Error: the reinstalled error callback was called %d times, expected 1\n",
            g_errorsTestCallbackCalls);
        xmlSecErrorsDefaultCallbackEnableOutput(1);
        test_errorsRestoreCallback();
        testFinishedFailure();
        return;
    }

    xmlSecErrorsDefaultCallbackEnableOutput(1);
    test_errorsRestoreCallback();
    testFinishedSuccess();
}

int
test_errors(void) {
    int success = 1;

    testGroupStart("errors");

    test_xmlSecError_shortMessagePassedThrough();
    test_xmlSecError_oversizedMessageTruncatedButKept();
    test_xmlSecErrorsShutdown_resetsCallbacks();

    if(testGroupFinished() != 1) { success = 0; }

    return(success);
}
