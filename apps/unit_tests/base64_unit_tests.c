/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library base64 encode/decode unit tests.
 */
#include <string.h>

#include <libxml/tree.h>

/* must be included before any other xmlsec header */
#include "xmlsec_unit_tests.h"
#include <xmlsec/private/base64.h>


static void
test_base64_success(
    const char * name,
    const char * str,
    int columns,
    const char * expected
) {
    xmlSecByte decoded[256];
    xmlSecSize decodedSize = 0;
    xmlChar * encoded;
    int ret;

    xmlSecAssert(name != NULL);
    xmlSecAssert(str != NULL);

    testStart(name);

    ret = xmlSecBase64Decode_ex(BAD_CAST str, decoded, sizeof(decoded), &decodedSize);
    if(ret < 0) {
        testLog("Error: base64 decode failed for '%s'\n", str);
        testFinishedFailure();
        return;
    }

    encoded = xmlSecBase64Encode(decoded, decodedSize, columns);
    if(encoded == NULL) {
        testLog("Error: base64 encode failed for '%s'\n", str);
        testFinishedFailure();
        return;
    }

    /* check results */
    if(xmlStrcmp(encoded, (expected != NULL) ? BAD_CAST expected : BAD_CAST str) != 0) {
        testLog("Error: base64 encode returned '%s' (expected: '%s')\n", (const char*)encoded, (expected != NULL) ? expected : str);
        xmlFree(encoded);
        testFinishedFailure();
        return;
    }

    /* DONE */
    xmlFree(encoded);
    testFinishedSuccess();
}

static void
test_base64_failure(
    const char * name,
    const char * str
) {
    xmlSecByte decoded[16];
    xmlSecSize decodedSize = 0;
    int ret;

    xmlSecAssert(name != NULL);

    testStart(name);

    ret = xmlSecBase64Decode_ex(BAD_CAST str, decoded, sizeof(decoded), &decodedSize);
    if(ret >= 0) {
        testLog("Error: base64 decode expected to fail for '%s'\n", (str != NULL) ? str : "NULL");
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}

/*
 * Decodes @p str into a buffer of exactly @p expectedSize bytes and checks
 * that the result matches @p expected. This covers the case where the caller
 * allocates precisely the decoded length (no extra room for trailing
 * '='/whitespace consumption or the NUL terminator).
 */
static void
test_base64_decode_exact_size(
    const char * name,
    const char * str,
    const char * expected,
    xmlSecSize expectedSize
) {
    xmlSecByte decoded[257];
    xmlSecSize decodedSize = 0;
    xmlSecSize i;
    int ret;

    xmlSecAssert(name != NULL);
    xmlSecAssert(str != NULL);
    xmlSecAssert(expected != NULL);
    /* Keep at least one canary byte past the declared buffer size. */
    xmlSecAssert(expectedSize < sizeof(decoded));

    testStart(name);

    /* Fill the decode target with 0xAA and the remainder with a canary (0xBB)
     * so any write past the declared buffer size (expectedSize) is detected,
     * even though the backing array is larger. */
    memset(decoded, 0xBB, sizeof(decoded));
    memset(decoded, 0xAA, expectedSize);
    ret = xmlSecBase64Decode_ex(BAD_CAST str, decoded, expectedSize, &decodedSize);
    if(ret < 0) {
        testLog("Error: base64 decode into exactly-sized buffer (%d bytes) failed for '%s'\n",
            (int)expectedSize, str);
        testFinishedFailure();
        return;
    }

    /* The function must not write past the declared buffer size; the canary
     * bytes beyond expectedSize must remain untouched. */
    for (i = expectedSize; i < sizeof(decoded); i++) {
        if (decoded[i] != 0xBB) {
            testLog("Error: base64 decode wrote past the exactly-sized buffer (%d bytes) for '%s'\n",
                (int)expectedSize, str);
            testFinishedFailure();
            return;
        }
    }

    if(decodedSize != expectedSize) {
        testLog("Error: base64 decode returned size=%d (expected: %d) for '%s'\n",
            (int)decodedSize, (int)expectedSize, str);
        testFinishedFailure();
        return;
    }

    if(memcmp(decoded, expected, expectedSize) != 0) {
        testLog("Error: base64 decode returned wrong data for '%s'\n", str);
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}

static void
test_base64_decode_too_small(
    const char * name,
    const char * str,
    xmlSecSize outSize
) {
    xmlSecByte decoded[16];
    xmlSecSize decodedSize = 0;
    int ret;

    xmlSecAssert(name != NULL);
    xmlSecAssert(str != NULL);
    xmlSecAssert(outSize <= sizeof(decoded));

    testStart(name);

    ret = xmlSecBase64Decode_ex(BAD_CAST str, decoded, outSize, &decodedSize);
    if(ret >= 0) {
        testLog("Error: base64 decode expected to fail for '%s' with outSize=%d\n", str, (int)outSize);
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}

static void
test_base64_empty_input(
    const char * name,
    int columns
) {
    xmlSecByte dummy = 0;
    xmlSecByte decoded[16];
    xmlSecSize decodedSize = 0xAAAA;
    xmlChar * encoded;
    int ret;

    xmlSecAssert(name != NULL);

    testStart(name);

    /* decoding an empty string must succeed and report 0 bytes written */
    memset(decoded, 0xAA, sizeof(decoded));
    ret = xmlSecBase64Decode_ex(BAD_CAST "", decoded, sizeof(decoded), &decodedSize);
    if(ret < 0) {
        testLog("Error: base64 decode of empty string failed\n");
        testFinishedFailure();
        return;
    }
    if(decodedSize != 0) {
        testLog("Error: base64 decode of empty string returned size=%d (expected: 0)\n", (int)decodedSize);
        testFinishedFailure();
        return;
    }

    /* encoding 0 bytes must return an empty string */
    encoded = xmlSecBase64Encode(&dummy, 0, columns);
    if(encoded == NULL) {
        testLog("Error: base64 encode of 0 bytes (columns=%d) failed\n", columns);
        testFinishedFailure();
        return;
    }
    if(xmlStrlen(encoded) != 0) {
        testLog("Error: base64 encode of 0 bytes (columns=%d) returned '%s' (expected empty string)\n",
            columns, (const char*)encoded);
        xmlFree(encoded);
        testFinishedFailure();
        return;
    }

    /* DONE */
    xmlFree(encoded);
    testFinishedSuccess();
}

static void
test_base64_ctx_empty_update(
    const char * name,
    int encode
) {
    xmlSecBase64CtxPtr ctx;
    xmlSecByte out[8];
    xmlSecSize outSize = 0xAAAA;
    int ret;

    xmlSecAssert(name != NULL);

    testStart(name);

    ctx = xmlSecBase64CtxCreate(encode, 0);
    if(ctx == NULL) {
        testLog("Error: failed to create base64 context\n");
        testFinishedFailure();
        return;
    }

    memset(out, 0xAA, sizeof(out));
    ret = xmlSecBase64CtxUpdate_ex(ctx, NULL, 0, out, sizeof(out), &outSize);
    if(ret < 0) {
        testLog("Error: base64 update with NULL/0 failed (encode=%d)\n", encode);
        xmlSecBase64CtxDestroy(ctx);
        testFinishedFailure();
        return;
    }
    if(outSize != 0) {
        testLog("Error: base64 update with NULL/0 returned size=%d (expected: 0)\n", (int)outSize);
        xmlSecBase64CtxDestroy(ctx);
        testFinishedFailure();
        return;
    }

    outSize = 0xAAAA;
    ret = xmlSecBase64CtxFinal_ex(ctx, out, sizeof(out), &outSize);
    if(ret < 0) {
        testLog("Error: base64 final after NULL/0 update failed (encode=%d)\n", encode);
        xmlSecBase64CtxDestroy(ctx);
        testFinishedFailure();
        return;
    }
    if(outSize != 0) {
        testLog("Error: base64 final after NULL/0 update returned size=%d (expected: 0)\n", (int)outSize);
        xmlSecBase64CtxDestroy(ctx);
        testFinishedFailure();
        return;
    }

    xmlSecBase64CtxDestroy(ctx);
    testFinishedSuccess();
}

static void
test_base64_encode_invalid_columns(
    const char * name,
    int columns
) {
    xmlSecByte data[] = { 'F', 'o', 'o' };
    xmlChar * encoded;

    xmlSecAssert(name != NULL);

    testStart(name);

    /* columns=1 is invalid ("use 0 for no line breaks or a value greater than 1") */
    encoded = xmlSecBase64Encode(data, sizeof(data), columns);
    if(encoded != NULL) {
        testLog("Error: base64 encode with invalid columns=%d was expected to fail\n", columns);
        xmlFree(encoded);
        testFinishedFailure();
        return;
    }

    /* DONE */
    testFinishedSuccess();
}

static void
test_base64_decode_in_place(
    const char * name,
    const char * str,
    const char * expected,
    xmlSecSize expectedSize
) {
    xmlChar * buf;
    xmlSecSize decodedSize = 0;
    int ret;

    xmlSecAssert(name != NULL);
    xmlSecAssert(str != NULL);
    xmlSecAssert(expected != NULL);

    testStart(name);

    buf = (xmlChar*)xmlStrdup(BAD_CAST str);
    if(buf == NULL) {
        testLog("Error: failed to allocate buffer\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecBase64DecodeInPlace(buf, &decodedSize);
    if(ret < 0) {
        testLog("Error: base64 in-place decode failed for '%s'\n", str);
        xmlFree(buf);
        testFinishedFailure();
        return;
    }

    if((decodedSize != expectedSize) || (memcmp(buf, expected, expectedSize) != 0)) {
        testLog("Error: base64 in-place decode returned wrong result for '%s' (size=%d)\n", str, (int)decodedSize);
        xmlFree(buf);
        testFinishedFailure();
        return;
    }

    /* DONE */
    xmlFree(buf);
    testFinishedSuccess();
}

/*
 * Encodes @p data through the incremental context API and finishes with
 * xmlSecBase64CtxFinal_ex() into a buffer sized exactly to the final piece the
 * context still holds. The final piece is non-empty when the input length is
 * not a multiple of 3 (pending input bytes left over after the last full
 * 3-byte block). The final buffer is backed by a larger array with canary bytes
 * past the declared size so any write beyond it is detected. This mirrors
 * test_base64_decode_exact_size() for the encode direction: the decode path
 * accepts exactly-sized buffers, so the encode path should too.
 */
static void
test_base64_encode_final_exact_size(
    const char * name,
    const char * data,
    xmlSecSize dataSize,
    const char * expected
) {
    xmlSecBase64CtxPtr ctx;
    xmlSecByte probeBuf[64];
    xmlSecByte updateBuf[64];
    xmlSecByte finalBuf[64];
    xmlSecSize probeUpdateWritten = 0;
    xmlSecSize finalNeeded = 0;
    xmlSecSize updateWritten = 0;
    xmlSecSize finalWritten = 0;
    xmlSecSize expectedSize;
    xmlSecSize i;
    int ret;

    xmlSecAssert(name != NULL);
    xmlSecAssert(data != NULL);
    xmlSecAssert(expected != NULL);

    testStart(name);

    expectedSize = strlen(expected);

    /* Probe with a generously sized buffer to learn how many bytes the Final
     * step must write (non-zero only when the input leaves pending bytes). */
    ctx = xmlSecBase64CtxCreate(1, 0);
    if(ctx == NULL) {
        testLog("Error: failed to create base64 context\n");
        testFinishedFailure();
        return;
    }
    ret = xmlSecBase64CtxUpdate_ex(ctx, (const xmlSecByte*)data, dataSize,
        probeBuf, sizeof(probeBuf), &probeUpdateWritten);
    if(ret < 0) {
        testLog("Error: base64 update failed for '%s'\n", data);
        xmlSecBase64CtxDestroy(ctx);
        testFinishedFailure();
        return;
    }
    ret = xmlSecBase64CtxFinal_ex(ctx, probeBuf + probeUpdateWritten,
        sizeof(probeBuf) - probeUpdateWritten, &finalNeeded);
    if(ret < 0) {
        testLog("Error: base64 final (probe) failed for '%s'\n", data);
        xmlSecBase64CtxDestroy(ctx);
        testFinishedFailure();
        return;
    }
    xmlSecBase64CtxDestroy(ctx);

    /* Keep at least one canary byte past the declared buffer size. */
    xmlSecAssert(finalNeeded < sizeof(finalBuf));

    /* Fill the final target with 0xAA and the remainder with a canary (0xBB)
     * so any write past the declared size (finalNeeded) is detected. */
    memset(finalBuf, 0xBB, sizeof(finalBuf));
    memset(finalBuf, 0xAA, finalNeeded);

    ctx = xmlSecBase64CtxCreate(1, 0);
    if(ctx == NULL) {
        testLog("Error: failed to create base64 context\n");
        testFinishedFailure();
        return;
    }
    ret = xmlSecBase64CtxUpdate_ex(ctx, (const xmlSecByte*)data, dataSize,
        updateBuf, sizeof(updateBuf), &updateWritten);
    if((ret < 0) || (updateWritten != probeUpdateWritten)) {
        testLog("Error: base64 update failed (or size mismatch) for '%s'\n", data);
        xmlSecBase64CtxDestroy(ctx);
        testFinishedFailure();
        return;
    }

    finalWritten = 0;
    ret = xmlSecBase64CtxFinal_ex(ctx, finalBuf, finalNeeded, &finalWritten);
    if(ret < 0) {
        testLog("Error: base64 final with an exactly-sized buffer (%d bytes) "
            "failed for '%s'\n", (int)finalNeeded, data);
        xmlSecBase64CtxDestroy(ctx);
        testFinishedFailure();
        return;
    }
    if(finalWritten != finalNeeded) {
        testLog("Error: base64 final returned size=%d (expected: %d) for '%s'\n",
            (int)finalWritten, (int)finalNeeded, data);
        xmlSecBase64CtxDestroy(ctx);
        testFinishedFailure();
        return;
    }

    /* The function must not write past the declared buffer size; the canary
     * bytes beyond finalNeeded must remain untouched. */
    for(i = finalNeeded; i < sizeof(finalBuf); i++) {
        if(finalBuf[i] != 0xBB) {
            testLog("Error: base64 final wrote past the exactly-sized buffer for '%s'\n", data);
            xmlSecBase64CtxDestroy(ctx);
            testFinishedFailure();
            return;
        }
    }

    /* The full output (update piece + final piece) must equal @p expected. */
    if((updateWritten + finalWritten != expectedSize) ||
       (memcmp(updateBuf, expected, updateWritten) != 0) ||
       (memcmp(finalBuf, expected + updateWritten, finalWritten) != 0)) {
        testLog("Error: base64 encode produced wrong output for '%s'\n", data);
        xmlSecBase64CtxDestroy(ctx);
        testFinishedFailure();
        return;
    }

    xmlSecBase64CtxDestroy(ctx);
    testFinishedSuccess();
}


int test_base64(void) {
    /* start */
    testGroupStart("base64");

    /* empty input edge cases */
    test_base64_empty_input("check empty input (no line breaks)", 0);
    test_base64_empty_input("check empty input (with line breaks)", 10);
    test_base64_ctx_empty_update("check empty incremental update encode", 1);
    test_base64_ctx_empty_update("check empty incremental update decode", 0);

    /* positive tests */
    test_base64_success("check 1 char", "Rg==", 0, NULL);
    test_base64_success("check 2 chars", "Rm8=", 0, NULL);
    test_base64_success("check 3 chars", "Rm9v", 0, NULL);
    test_base64_success("check 4 chars", "Rm9vQg==", 0, NULL);
    test_base64_success("check 5 chars", "Rm9vQmE=", 0, NULL);
    test_base64_success("check 6 chars", "Rm9vQmFy", 0, NULL);
    test_base64_success("check multiline", "Rm9vQmFyIE\nZvb0JhciBG\nb29CYXI=", 10, NULL);
    test_base64_success("check multiline with space characters", "Rm9vQmFyIE\n   Zvb0JhciBG\n   b29CYXI=", 10, "Rm9vQmFyIE\nZvb0JhciBG\nb29CYXI=");
    /* vectors that exercise the '+' (62) and '/' (63) alphabet entries in
     * both the decode and the encode tables */
    test_base64_success("check 1 byte with '+' char", "+A==", 0, NULL);
    test_base64_success("check 2 bytes with '+' char", "+P8=", 0, NULL);
    test_base64_success("check 3 bytes with '+' and '/' chars", "+P8/", 0, NULL);
    test_base64_success("check 3 bytes with '/' chars", "////", 0, NULL);

    /* decode into a buffer of exactly the decoded size */
    test_base64_decode_exact_size("decode exact size 1 byte", "Rg==", "F", 1);
    test_base64_decode_exact_size("decode exact size 2 bytes", "Rm8=", "Fo", 2);
    test_base64_decode_exact_size("decode exact size 3 bytes", "Rm9v", "Foo", 3);
    test_base64_decode_exact_size("decode exact size 6 bytes", "Rm9vQmFy", "FooBar", 6);
    test_base64_decode_exact_size("decode exact size with trailing newline", "Rg==\n", "F", 1);
    test_base64_decode_exact_size("decode exact size with trailing spaces", "Rg==   \t", "F", 1);
    test_base64_decode_exact_size("decode exact size with trailing CRLF", "Rg==\r\n", "F", 1);

    /* encode final into a buffer of exactly the size the final piece needs
     * (mirrors the decode exact-size tests above; the encode Final path must
     * accept exactly-sized buffers too). The final piece is non-empty only
     * when the input leaves pending bytes (input length not a multiple of 3). */
    test_base64_encode_final_exact_size("encode final exact size 1 pending byte", "A", 1, "QQ==");
    test_base64_encode_final_exact_size("encode final exact size 2 pending bytes", "Ab", 2, "QWI=");

    /* decode into an undersized buffer must still fail */
    test_base64_decode_too_small("decode too small 2 of 3 bytes", "Rm9v", 2);
    test_base64_decode_too_small("decode zero-size buffer", "Rg==", 0);

    /* in-place decode */
    test_base64_decode_in_place("in-place decode 1 byte", "Rg==", "F", 1);
    test_base64_decode_in_place("in-place decode 3 bytes", "Rm9v", "Foo", 3);

    /* invalid columns boundary (columns must be 0 or > 1) */
    test_base64_encode_invalid_columns("encode with invalid columns=1", 1);

    /* negative tests */
    test_base64_failure("check NULL", NULL);
    test_base64_failure("check missing both '='", "Rg");
    test_base64_failure("check missing second '='", "Rg=");
    test_base64_failure("check missing '='", "Rm8");
    test_base64_failure("check output buffer too small", "Rm9vQmFyIEZvb0JhciBGb29CYXIgRm9vQmFyIEZvb0JhciBGb29CYXIgRm9vQmFyIEZvb0JhciBGb29CYXIgRm9vQmFyIA==");
    test_base64_failure("check non base64 chars", "Rm9v;g==");

    /* done */
    return (testGroupFinished());
}
