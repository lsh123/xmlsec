/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library unit test framework helpers and per-group test runners.
 */
#ifndef UNIT_TESTS_H
#define UNIT_TESTS_H

#ifndef XMLSEC_PRIVATE
#define XMLSEC_PRIVATE
#endif /* XMLSEC_PRIVATE */

#include <xmlsec/xmlsec.h>
#include <xmlsec/errors.h>
#include <xmlsec/private/errors.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */


/* helper functions */
void testGroupStart(const char * name);
int testGroupFinished(void);

void testStart(const char * name);
void testFinishedSuccess(void);
void testFinishedFailure(void);
#ifdef __GNUC__
void testLog(const char * fmt, ...) __attribute__ ((format (printf, 1, 2)));
#else /* __GNUC__ */
void testLog(const char * fmt, ...);
#endif /* __GNUC__ */

/* the error callback installed by the framework in main(); per-module tests
 * may temporarily replace it and restore it with this function */
void testXmlSecErrorsCallback(const char* file, int line, const char* func,
        const char* errorObject, const char* errorSubject,
        int reason, const char* msg);

/* variadic helper functions */
const char* testGetTempDir(void);
int testMakeTempFileName(char* tmpName, size_t tmpNameSize, const char* suffix);

/* tests */
int test_xmlsec(void);
int test_errors(void);
int test_base64(void);
int test_bn(void);
int test_buffer(void);
int test_cast_helpers(void);
int test_list(void);
int test_hashset(void);
int test_hashmap(void);
int test_transform_helpers(void);
int test_transforms(void);
int test_xmlSecX509EscapedStringRead(void);
int test_xmlSecX509AttrValueStringRead(void);
int test_xmlSecX509NameRead(void);
int test_xmlSecX509SerialNumberRead(void);
int test_xmlSecKeyDataX509XmlRead(void);
int test_xmlSecX509DataGetNodeContent(void);
int test_nodeset(void);
int test_xmltree(void);
int test_templates(void);
int test_xmldsig(void);
int test_xmlenc(void);
int test_keys(void);
int test_keysdata(void);
int test_keysmngr(void);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* UNIT_TESTS_H */
