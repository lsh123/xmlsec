/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library unit tests main file.
 */
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>

#ifdef _MSC_VER
#include <process.h>
#else
#include <unistd.h>
#endif

/* must be included before any other xmlsec header */
#include "xmlsec_unit_tests.h"
#include <xmlsec/private.h>

#include <libxml/parser.h>

#ifndef XMLSEC_NO_XSLT
#include <libxslt/xslt.h>
#include <libxslt/extensions.h>
#include <libxslt/xsltInternals.h>
#include <libxslt/xsltutils.h>
#include <libxslt/security.h>
#include <libexslt/exslt.h>
#endif /* XMLSEC_NO_XSLT */

#if defined(_MSC_VER) && defined(_CRTDBG_MAP_ALLOC)
#include <crtdbg.h>
#endif /*defined(_MSC_VER) && defined(_CRTDBG_MAP_ALLOC) */

/* per-test log buffer */
static char *  g_testLogBuffer;
static size_t  g_testLogBufferLen;
static size_t  g_testLogBufferCap;
static void testXmlSecErrorsCallback(const char* file, int line, const char* func,
        const char* errorObject, const char* errorSubject,
        int reason, const char* msg);

/* test group filter: if non-NULL, only the matching group runs */
static const char * g_testGroupFilter;
static int g_testGroupSkip;
static int g_testGroupsMatched;

static void testPrintFailedTests(void);
static void testFreeFailedTests(void);

/* failed tests, in the order they failed, printed at the end of the run */
typedef struct _testFailedEntry {
    char * groupName; /**< a copy of the test group (section) name */
    char * name;      /**< a copy of the test name */
} testFailedEntry;

static testFailedEntry * g_failedTests;
static size_t g_failedTestsCount;
static size_t g_failedTestsCap;

#ifndef XMLSEC_NO_XSLT
static xsltSecurityPrefsPtr xsltSecPrefs = NULL;
#endif /* XMLSEC_NO_XSLT */


#if defined(XMLSEC_WINDOWS) && defined(UNICODE) && defined(__MINGW32__)
int wmain(int argc, wchar_t* argv[]);
#endif /* defined(XMLSEC_WINDOWS) && defined(UNICODE) && defined(__MINGW32__) */


#if defined(XMLSEC_WINDOWS) && defined(UNICODE)
int wmain(int argc, wchar_t *argv[]) {
#else /* defined(XMLSEC_WINDOWS) && defined(UNICODE) */
int main(int argc, const char **argv) {
#endif /* defined(XMLSEC_WINDOWS) && defined(UNICODE) */
    int success = 1;
    int res = 1;
#if defined(XMLSEC_WINDOWS) && defined(UNICODE)
    errno_t wcstombsRet;
    char testGroupFilterBuf[256] = { '\0' };
#endif /* defined(XMLSEC_WINDOWS) && defined(UNICODE) */

#if defined(_MSC_VER) && defined(_CRTDBG_MAP_ALLOC)
    _CrtMemState memStateAtStart;
    int memStateAtStartSet = 0;
#endif /* defined(_MSC_VER) && defined(_CRTDBG_MAP_ALLOC) */

    /* Init LibXML2 */
    xmlInitParser();
    LIBXML_TEST_VERSION

    /* Init LibXSLT */
#ifndef XMLSEC_NO_XSLT
    /* disable everything */
    xsltSecPrefs = xsltNewSecurityPrefs();
    if(xsltSecPrefs == NULL) {
        fprintf(stderr, "Error: xsltNewSecurityPrefs failed\n");
        goto done;
    }
    if(xsltSetSecurityPrefs(xsltSecPrefs,  XSLT_SECPREF_READ_FILE,        xsltSecurityForbid) < 0) {
        fprintf(stderr, "Error: failed to set the XSLT_SECPREF_READ_FILE security preference\n");
        goto done;
    }
    if(xsltSetSecurityPrefs(xsltSecPrefs,  XSLT_SECPREF_WRITE_FILE,       xsltSecurityForbid) < 0) {
        fprintf(stderr, "Error: failed to set the XSLT_SECPREF_WRITE_FILE security preference\n");
        goto done;
    }
    if(xsltSetSecurityPrefs(xsltSecPrefs,  XSLT_SECPREF_CREATE_DIRECTORY, xsltSecurityForbid) < 0) {
        fprintf(stderr, "Error: failed to set the XSLT_SECPREF_CREATE_DIRECTORY security preference\n");
        goto done;
    }
    if(xsltSetSecurityPrefs(xsltSecPrefs,  XSLT_SECPREF_READ_NETWORK,     xsltSecurityForbid) < 0) {
        fprintf(stderr, "Error: failed to set the XSLT_SECPREF_READ_NETWORK security preference\n");
        goto done;
    }
    if(xsltSetSecurityPrefs(xsltSecPrefs,  XSLT_SECPREF_WRITE_NETWORK,    xsltSecurityForbid) < 0) {
        fprintf(stderr, "Error: failed to set the XSLT_SECPREF_WRITE_NETWORK security preference\n");
        goto done;
    }
    xsltSetDefaultSecurityPrefs(xsltSecPrefs);
#endif /* XMLSEC_NO_XSLT */

#if defined(_MSC_VER) && defined(_CRTDBG_MAP_ALLOC)
    fprintf(stderr, "Enabling memory leaks detection\n");
    /* Force libxml2 thread-local state allocation (xmlNewGlobalState)
     * before the checkpoint. It is triggered lazily on the first
     * xmlNewParserCtxt() via xmlDictCreate() -> xmlRandom(). */
    {
        xmlParserCtxtPtr warmupCtxt = xmlNewParserCtxt();
        if(warmupCtxt != NULL) { xmlFreeParserCtxt(warmupCtxt); }
    }
    _CrtSetDbgFlag(_CRTDBG_ALLOC_MEM_DF | _CRTDBG_CHECK_ALWAYS_DF | _CRTDBG_DELAY_FREE_MEM_DF);
    _CrtMemCheckpoint(&memStateAtStart);
    memStateAtStartSet = 1;
#endif /* defined(_MSC_VER) && defined(_CRTDBG_MAP_ALLOC) */


    /* check command line params */
    if((argc > 2) || (argv == NULL)) {
        fprintf(stderr, "Error: usage: xmlsec_unit_tests [test-group-name]\n");
        goto done;
    }
    if(argc == 2) {
#if defined(XMLSEC_WINDOWS) && defined(UNICODE)
        wcstombsRet = wcstombs_s(NULL, testGroupFilterBuf, sizeof(testGroupFilterBuf), argv[1], sizeof(testGroupFilterBuf) - 1);
        if(wcstombsRet != 0) {
            fprintf(stderr, "Error: failed to convert the test group filter name\n");
            goto done;
        }
        g_testGroupFilter = testGroupFilterBuf;
#else /* defined(XMLSEC_WINDOWS) && defined(UNICODE) */
        g_testGroupFilter = argv[1];
#endif /* defined(XMLSEC_WINDOWS) && defined(UNICODE) */
    }
    xmlSecErrorsSetCallback(testXmlSecErrorsCallback);
    /* run tests */
    fprintf(stdout, "=================== Checking xmlsec-core =================================\n");

    if (test_xmlsec() != 1) {
        success = 0;
    }
    if (test_errors() != 1) {
        success = 0;
    }
    if (test_base64() != 1) {
        success = 0;
    }
    if (test_bn() != 1) {
        success = 0;
    }
    if (test_buffer() != 1) {
        success = 0;
    }
    if (test_cast_helpers() != 1) {
        success = 0;
    }
    if (test_list() != 1) {
        success = 0;
    }
    if (test_hash_set() != 1) {
        success = 0;
    }
    if (test_hash_map() != 1) {
        success = 0;
    }
    if (test_transform_helpers() != 1) {
        success = 0;
    }
    if (test_transforms() != 1) {
        success = 0;
    }
#ifndef XMLSEC_NO_X509
    if (test_xmlSecX509EscapedStringRead() != 1) {
        success = 0;
    }
    if (test_xmlSecX509AttrValueStringRead() != 1) {
        success = 0;
    }
    if (test_xmlSecX509NameRead() != 1) {
        success = 0;
    }
    if (test_xmlSecX509SerialNumberRead() != 1) {
        success = 0;
    }
    if (test_xmlSecKeyDataX509XmlRead() != 1) {
        success = 0;
    }
    if (test_xmlSecX509DataGetNodeContent() != 1) {
        success = 0;
    }
#endif /* XMLSEC_NO_X509 */
    if (test_nodeset() != 1) {
        success = 0;
    }
    if (test_xmltree() != 1) {
        success = 0;
    }
    if (test_templates() != 1) {
        success = 0;
    }
    if (test_keys() != 1) {
        success = 0;
    }
    if (test_keysdata() != 1) {
        success = 0;
    }
    if (test_keysmngr() != 1) {
        success = 0;
    }

    /* a filter that matches no group is a user error (e.g. a typo), not a pass */
    if((g_testGroupFilter != NULL) && (g_testGroupsMatched == 0)) {
        fprintf(stderr, "Error: no test group matched the filter \"%s\"\n", g_testGroupFilter);
        success = 0;
    }

    if(g_failedTestsCount > 0) {
        success = 0;
    }
    testPrintFailedTests();

    if(success == 1) {
        /* success! */
        fprintf(stdout, "=================== Checking xmlsec-core: SUCCESS ========================\n");
        res = 0;
    } else {
        fprintf(stdout, "=================== Checking xmlsec-core: FAILURE ========================\n");
        res = 1;
    }

done:
    xmlSecErrorsSetCallback(xmlSecErrorsDefaultCallback);
    free(g_testLogBuffer);
    g_testLogBuffer = NULL;
    testFreeFailedTests();
    g_testGroupFilter = NULL;

    /* shutdown LibXSLT / LibXML2 */
#ifndef XMLSEC_NO_XSLT
    xsltFreeSecurityPrefs(xsltSecPrefs);
    xsltCleanupGlobals();
#endif /* XMLSEC_NO_XSLT */
    xmlCleanupParser();

#if defined(_MSC_VER) && defined(_CRTDBG_MAP_ALLOC)
    _CrtSetReportMode(_CRT_WARN,    _CRTDBG_MODE_FILE);
    _CrtSetReportMode(_CRT_ERROR,   _CRTDBG_MODE_FILE);
    _CrtSetReportMode(_CRT_ASSERT,  _CRTDBG_MODE_FILE);

    _CrtSetReportFile(_CRT_WARN,    _CRTDBG_FILE_STDERR);
    _CrtSetReportFile(_CRT_ERROR,   _CRTDBG_FILE_STDERR);
    _CrtSetReportFile(_CRT_ASSERT,  _CRTDBG_FILE_STDERR);
    if(memStateAtStartSet) {
        _CrtMemState memStateNow, memStateDiff;
        _CrtMemCheckpoint(&memStateNow);
        if (_CrtMemDifference(&memStateDiff, &memStateAtStart, &memStateNow)
            && ((ptrdiff_t)memStateDiff.lCounts[_NORMAL_BLOCK] > 0 || (ptrdiff_t)memStateDiff.lCounts[_CLIENT_BLOCK] > 0)) {
            _CrtMemDumpAllObjectsSince(&memStateAtStart);
            return(1);
        }
    } else {
        /* the checkpoint was not taken because initialization failed early,
         * so fall back to the default leak detection */
        if(_CrtDumpMemoryLeaks()) {
            return(1);
        }
    }
#endif /*  defined(_MSC_VER) && defined(_CRTDBG_MAP_ALLOC) */

    return(res);
}


static void testLogReset(void) {
    g_testLogBufferLen = 0;
}

static void testLogFlush(void) {
    if (g_testLogBufferLen > 0) {
        fwrite(g_testLogBuffer, 1, g_testLogBufferLen, stdout);
        fflush(stdout);
    }
    g_testLogBufferLen = 0;
}

void testLog(const char* fmt, ...) {
    /* Make coverity + C23 happy */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L
    va_list args = {0};
#else /* defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L */
    va_list args;
#endif /* defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L */
    char buf[8192];
    int len;
    char* newBuf;
    size_t newCap;

    if (fmt == NULL) return;

    va_start(args, fmt);
    len = vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    if (len <= 0) return;
    if ((size_t)len >= sizeof(buf)) {
        /*
         * The message did not fit into the local buffer; append a visible
         * truncation marker so it is clear the tail of the message was cut.
         */
        const char truncMarker[] = " ... [truncated]";
        const int truncMarkerLen = (int)sizeof(truncMarker) - 1;

        len = (int)(sizeof(buf) - 1) - truncMarkerLen;
        memcpy(buf + len, truncMarker, (size_t)truncMarkerLen);
        len += truncMarkerLen;
    }

    if (g_testLogBufferLen + (size_t)len + 1 > g_testLogBufferCap) {
        newCap = g_testLogBufferLen + (size_t)len + 1 + 4096;
        newBuf = (char*)realloc(g_testLogBuffer, newCap);
        /* On realloc failure the original buffer remains valid (realloc only
         * frees the old block on success), so returning is safe; the message is
         * dropped only under OOM, and falling back to fprintf() would bypass the
         * test-log buffer used for pass/fail verification. */
        if (newBuf == NULL) return;
        g_testLogBuffer = newBuf;
        g_testLogBufferCap = newCap;
    }
    memcpy(g_testLogBuffer + g_testLogBufferLen, buf, (size_t)len);
    g_testLogBufferLen += (size_t)len;
    g_testLogBuffer[g_testLogBufferLen] = '\0';
}

static void testXmlSecErrorsCallback(const char* file, int line, const char* func,
        const char* errorObject, const char* errorSubject,
        int reason, const char* msg) {
    testLog("xmlsec error: func=%s:file=%s:line=%d:obj=%s:subj=%s:error=%d:%s\n",
        (func != NULL) ? func : "unknown",
        (file != NULL) ? file : "unknown",
        line,
        (errorObject != NULL) ? errorObject : "unknown",
        (errorSubject != NULL) ? errorSubject : "unknown",
        reason,
        (msg != NULL) ? msg : "");
}

static const char * testsGroupName = NULL;
static const char * testsName = NULL;
static int testsStarted = 0;
static int testsFinishedSuccess = 0;
static int testsFinishedFailed = 0;

static char *
testDuplicateString(const char * str) {
    size_t len;
    char * copy;

    if(str == NULL) {
        return(NULL);
    }
    len = strlen(str);
    copy = (char *)malloc(len + 1);
    if(copy == NULL) {
        return(NULL);
    }
    memcpy(copy, str, len + 1);
    return(copy);
}

/* Records a failed test (its group and name) for the end-of-run summary.
 * The strings are copied, so callers may reuse or free their own names. */
static void
testRecordFailedTest(const char * groupName, const char * name) {
    testFailedEntry * newFailedTests;
    size_t newCap;

    if((groupName == NULL) || (name == NULL)) {
        return;
    }
    if(g_failedTestsCount == g_failedTestsCap) {
        newCap = (g_failedTestsCap == 0) ? 16 : (g_failedTestsCap * 2);
        newFailedTests = (testFailedEntry *)realloc(g_failedTests, newCap * sizeof(testFailedEntry));
        if(newFailedTests == NULL) {
            fprintf(stderr, "Warning: failed to record failed test '%s: %s' in the end-of-run summary\n",
                groupName, name);
            return;
        }
        g_failedTests = newFailedTests;
        g_failedTestsCap = newCap;
    }
    g_failedTests[g_failedTestsCount].groupName = testDuplicateString(groupName);
    g_failedTests[g_failedTestsCount].name = testDuplicateString(name);
    if((g_failedTests[g_failedTestsCount].groupName == NULL) ||
       (g_failedTests[g_failedTestsCount].name == NULL)) {
        fprintf(stderr, "Warning: failed to record failed test '%s: %s' in the end-of-run summary\n",
            groupName, name);
        free(g_failedTests[g_failedTestsCount].groupName);
        free(g_failedTests[g_failedTestsCount].name);
        return;
    }
    g_failedTestsCount += 1;
}

/* Prints the collected failed tests, if there are any. */
static void
testPrintFailedTests(void) {
    size_t ii;

    if(g_failedTestsCount == 0) {
        return;
    }
    fprintf(stdout, "=== FAILED TESTS: " XMLSEC_SIZE_FMT " ===\n",
        (xmlSecSize)g_failedTestsCount);
    for(ii = 0; ii < g_failedTestsCount; ++ii) {
        fprintf(stdout, "    %s: %s\n",
            g_failedTests[ii].groupName, g_failedTests[ii].name);
    }
}

static void
testFreeFailedTests(void) {
    size_t ii;

    for(ii = 0; ii < g_failedTestsCount; ++ii) {
        free(g_failedTests[ii].groupName);
        free(g_failedTests[ii].name);
    }
    free(g_failedTests);
    g_failedTests = NULL;
    g_failedTestsCount = 0;
    g_failedTestsCap = 0;
}

void testGroupStart(const char * name) {
    xmlSecAssert(name != NULL);

    testsGroupName = name;
    testsStarted = 0;
    testsFinishedSuccess = 0;
    testsFinishedFailed = 0;
    if((g_testGroupFilter != NULL) && (strcmp(g_testGroupFilter, name) != 0)) {
        g_testGroupSkip = 1;
        return;
    }
    g_testGroupSkip = 0;
    g_testGroupsMatched += 1;
    fprintf(stdout, "=== STARTED TESTS FOR '%s'\n", testsGroupName);
}

int testGroupFinished(void) {
    xmlSecAssert2(testsGroupName != NULL, 0);
    if(g_testGroupSkip) {
        g_testGroupSkip = 0;
        testsGroupName = NULL;
        return 1;
    }
    /* a test still in progress was never finished: count it as failed in
     * the end-of-run summary as well */
    if(testsName != NULL) {
        testRecordFailedTest(testsGroupName, testsName);
        testsName = NULL;
    }
    fprintf(stdout, "=== FINISHED TESTS FOR '%s': TOTAL=%d, SUCCESS=%d, FAILURE=%d, NOT FINISHED=%d\n",
        testsGroupName,
        testsStarted,
        testsFinishedSuccess,
        testsFinishedFailed,
        (testsStarted - (testsFinishedSuccess + testsFinishedFailed))
    );
    testsGroupName = NULL;
    return ((testsFinishedFailed == 0) && (testsStarted == testsFinishedSuccess)) ? 1 : 0;
}

void testStart(const char * name) {
    xmlSecAssert(name != NULL);

    if(g_testGroupSkip) { return; }
    /* a test still in progress was never finished: count it as failed in
     * the end-of-run summary as well */
    if(testsName != NULL) {
        testRecordFailedTest(testsGroupName, testsName);
    }
    testsName = name;
    testsStarted += 1;
    testLogReset();
    fprintf(stdout, "    %s ...\n", testsName);
}

void testFinishedSuccess(void) {
    if(g_testGroupSkip) { return; }
    if(testsName == NULL) {
        /* the test is not (or no longer) in progress; do not count it */
        return;
    }
    fprintf(stdout, "    %s     OK\n", testsName);
    testLogReset();
    testsFinishedSuccess += 1;
    testsName = NULL;
}

void testFinishedFailure(void) {
    if(g_testGroupSkip) { return; }
    if(testsName == NULL) {
        /* the test is not (or no longer) in progress; do not count it */
        return;
    }
    fprintf(stdout, "    %s     FAILED\n", testsName);
    testLogFlush();
    testRecordFailedTest(testsGroupName, testsName);
    testsFinishedFailed += 1;
    testsName = NULL;
}




#ifdef _MSC_VER
static int
testGetEnv(const char* name, char* out, size_t outSize) {
    char* value = NULL;
    size_t required = 0;
    errno_t err;

    xmlSecAssert2(name != NULL, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2(outSize > 0, -1);

    out[0] = '\0';
    err = _dupenv_s(&value, &required, name);
    if((err != 0) || (value == NULL) || (required == 0) || (value[0] == '\0')) {
        if(value != NULL) {
            free(value);
        }
        return(-1);
    }

    /* MSVC sprintf_s() invokes the invalid parameter handler (which aborts
     * by default) when the value does not fit; fail instead of truncating */
    if(strlen(value) >= outSize) {
        free(value);
        return(-1);
    }
    if(sprintf_s(out, outSize, "%s", value) < 0) {
        free(value);
        return(-1);
    }

    free(value);
    return(0);
}
#endif

/* gets temp directory */
const char*
testGetTempDir(void) {
#ifdef _MSC_VER
    static char tmpPath[512];
#else
    const char* value;
#endif

    /* Prefer OS-provided temp locations; CI working directories may be read-only. */
#ifndef _MSC_VER
    value = getenv("TMPDIR");
    if((value != NULL) && (value[0] != '\0')) {
        return(value);
    }
#endif

#ifdef _MSC_VER
    if(testGetEnv("TMP", tmpPath, sizeof(tmpPath)) == 0) {
        return(tmpPath);
    }

    if(testGetEnv("TEMP", tmpPath, sizeof(tmpPath)) == 0) {
        return(tmpPath);
    }

    if(testGetEnv("USERPROFILE", tmpPath, sizeof(tmpPath)) == 0) {
        return(tmpPath);
    }
#else
    value = getenv("TMP");
    if((value != NULL) && (value[0] != '\0')) {
        return(value);
    }

    value = getenv("TEMP");
    if((value != NULL) && (value[0] != '\0')) {
        return(value);
    }

#ifdef P_tmpdir
    if((P_tmpdir != NULL) && (P_tmpdir[0] != '\0')) {
        return(P_tmpdir);
    }
#endif

    /* Common writable fallback on Unix-like CI runners. */
    if(access("/tmp", W_OK) == 0) {
        return("/tmp");
    }

    if(access("/var/tmp", W_OK) == 0) {
        return("/var/tmp");
    }
#endif

    return(".");
}


/* Builds "<temp dir>/xmlsec-unit-test_<now>_<pid>_<ticks>_<suffix>" into @p tmpName. */
int
testMakeTempFileName(char* tmpName, size_t tmpNameSize, const char* suffix) {
    const char* tmpDir;
    size_t tmpDirLen;
    const char* sep;
    long now;
    clock_t ticks;
    int pid;
    int ret;

    xmlSecAssert2(tmpName != NULL, -1);
    xmlSecAssert2(tmpNameSize > 0, -1);
    xmlSecAssert2(suffix != NULL, -1);

#ifdef _MSC_VER
    pid = _getpid();
#else
    pid = getpid();
#endif
    if(pid < 0) {
        return(-1);
    }

    tmpDir = testGetTempDir();
    xmlSecAssert2(tmpDir != NULL, -1);
    tmpDirLen = strlen(tmpDir);

#ifdef _MSC_VER
    sep = ((tmpDirLen > 0) && (tmpDir[tmpDirLen - 1] != '\\') && (tmpDir[tmpDirLen - 1] != '/')) ? "\\" : "";
#else
    sep = ((tmpDirLen > 0) && (tmpDir[tmpDirLen - 1] != '/')) ? "/" : "";
#endif

    now = (long)time(NULL);
    if(now < 0) {
        return(-1);
    }
    ticks = clock();
    if(ticks == (clock_t)-1) {
        return(-1);
    }

#ifdef _MSC_VER
    /* MSVC sprintf_s() invokes the invalid parameter handler (which aborts
     * by default) when the name does not fit instead of reporting it, so
     * check the required length up front with snprintf() (which truncates
     * safely and returns the would-be length) -- the same behavior as the
     * POSIX branch below. */
    ret = snprintf(NULL, 0, "%s%sxmlsec_unit_tests_%ld_%d_%ld_%s",
        tmpDir, sep, now, pid, (long)ticks, suffix);
    if((ret < 0) || ((size_t)ret >= tmpNameSize)) {
        return(-1);
    }
    /* sprintf_s() returns the number of characters written on success and -1
     * on failure, unlike snprintf() which returns the would-be length. */
    ret = sprintf_s(tmpName, tmpNameSize, "%s%sxmlsec_unit_tests_%ld_%d_%ld_%s",
        tmpDir, sep, now, pid, (long)ticks, suffix);
    if(ret < 0) {
        return(-1);
    }
#else /* _MSC_VER */
    ret = snprintf(tmpName, tmpNameSize, "%s%sxmlsec_unit_tests_%ld_%d_%ld_%s",
        tmpDir, sep, now, pid, (long)ticks, suffix);
    if((ret < 0) || ((size_t)ret >= tmpNameSize)) {
        return(-1);
    }
#endif /* _MSC_VER */

    /* success */
    return(0);
}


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
test_xmlSecCheckVersionExt_abi_mismatch_subminor_lower(void) {
    testStart("xmlSecCheckVersionExt ABI compatible (lower subminor)");

    if(XMLSEC_VERSION_SUBMINOR == 0) {
        testLog("Info: lower-subminor ABI check skipped because current subminor is 0\n");
        testFinishedSuccess();
        return;
    }

    if(xmlSecCheckVersionExt(XMLSEC_VERSION_MAJOR, XMLSEC_VERSION_MINOR,
            XMLSEC_VERSION_SUBMINOR - 1, xmlSecCheckVersionABICompatible) != 0) {
        testLog("Error: ABI-compatible check with a lower subminor version should return 0\n");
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
    test_xmlSecCheckVersionExt_abi_mismatch_subminor_lower();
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
