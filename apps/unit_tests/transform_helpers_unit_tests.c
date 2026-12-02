/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library transform helpers unit tests.
 */
#include <stdio.h>
#include <string.h>

#include <libxml/parser.h>
#include <libxml/tree.h>

#include "xmlsec_unit_tests.h"
#include <xmlsec/base64.h>
#include <xmlsec/strings.h>
#include <xmlsec/xmltree.h>
#include "../../src/transform_helpers.h"

#if !defined(XMLSEC_NO_CHACHA20) || !defined(XMLSEC_NO_HMAC) || !defined(XMLSEC_NO_MLDSA) || !defined(XMLSEC_NO_SLHDSA) || !defined(XMLSEC_NO_EDDSA) || !defined(XMLSEC_NO_PBKDF2) || !defined(XMLSEC_NO_HKDF)
static xmlNodePtr
xmlSecUnitTestParseNode(const char* xml, xmlDocPtr* doc) {
    xmlNodePtr node;

    xmlSecAssert2(xml != NULL, NULL);
    xmlSecAssert2(doc != NULL, NULL);

    (*doc) = xmlReadMemory(xml, (int)strlen(xml), "transform-helpers.xml", NULL,
        XML_PARSE_NONET | XML_PARSE_NOBLANKS);
    if((*doc) == NULL) {
        testLog("Error: failed to parse XML\n");
        return(NULL);
    }

    node = xmlDocGetRootElement((*doc));
    if(node == NULL) {
        testLog("Error: parsed XML does not have a root node\n");
        xmlFreeDoc((*doc));
        (*doc) = NULL;
        return(NULL);
    }
    return(node);
}
#endif /* !defined(XMLSEC_NO_CHACHA20) || !defined(XMLSEC_NO_HMAC) || !defined(XMLSEC_NO_MLDSA) || !defined(XMLSEC_NO_SLHDSA) || !defined(XMLSEC_NO_EDDSA) || !defined(XMLSEC_NO_PBKDF2) || !defined(XMLSEC_NO_HKDF) */

#if !defined(XMLSEC_NO_PBKDF2) || !defined(XMLSEC_NO_HKDF)
/*
 * Fills @p out with the base64 representation of @p numBytes zero bytes ('A' encodes
 * six zero bits and a whole number of 3 byte groups needs no padding).
 * @p outSize must be at least (numBytes / 3) * 4 + 1 bytes.
 */
static int
xmlSecUnitTestBuildBase64Zeros(char* out, size_t outSize, size_t numBytes) {
    size_t ii;
    size_t jj;

    if((out == NULL) || (outSize == 0) || ((numBytes % 3) != 0)) {
        return(-1);
    }
    if(outSize < ((numBytes / 3) * 4) + 1) {
        return(-1);
    }
    for(ii = 0, jj = 0; ii < numBytes; ii += 3) {
        out[jj++] = 'A'; out[jj++] = 'A'; out[jj++] = 'A'; out[jj++] = 'A';
    }
    out[jj] = '\0';
    return(0);
}

/* finds the first child element of @p node with the given name and namespace */
static xmlNodePtr
xmlSecUnitTestFindChildElement(xmlNodePtr node, const xmlChar* name, const xmlChar* ns) {
    xmlNodePtr cur;

    if((node == NULL) || (name == NULL) || (ns == NULL)) {
        return(NULL);
    }
    for(cur = xmlSecGetNextElementNode(node->children); cur != NULL; cur = xmlSecGetNextElementNode(cur->next)) {
        if(xmlSecCheckNodeName(cur, name, ns)) {
            return(cur);
        }
    }
    return(NULL);
}
#endif /* !XMLSEC_NO_PBKDF2 || !XMLSEC_NO_HKDF */

#ifndef XMLSEC_NO_CHACHA20

static xmlNodePtr
xmlSecUnitTestFindChild(xmlNodePtr node, const xmlChar* name) {
    xmlNodePtr cur;

    xmlSecAssert2(node != NULL, NULL);
    xmlSecAssert2(name != NULL, NULL);

    for(cur = xmlSecGetNextElementNode(node->children); cur != NULL; cur = xmlSecGetNextElementNode(cur->next)) {
        if(xmlSecCheckNodeName(cur, name, xmlSecDSig2021MoreNs)) {
            return(cur);
        }
    }
    return(NULL);
}

static void
test_xmlSecTransformChaCha20ParamsRead_missing_nonce(void) {
    static const char xml[] =
        "<EncryptionMethod xmlns=\"http://www.w3.org/2001/04/xmlenc#\" "
        "xmlns:dsig-more=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<dsig-more:Counter>01020304</dsig-more:Counter>"
        "</EncryptionMethod>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecByte iv[XMLSEC_CHACHA20_IV_SIZE];
    xmlSecSize ivSize = 0;
    int noncePresent = 1;
    int ret;

    testStart("ChaCha20 read missing nonce");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    memset(iv, 0xFF, sizeof(iv));
    ret = xmlSecTransformChaCha20ParamsRead(node, iv, sizeof(iv), &ivSize, &noncePresent);
    if((ret < 0) || (ivSize != XMLSEC_CHACHA20_IV_SIZE) || (noncePresent != 0) ||
       (memcmp(iv, "\x01\x02\x03\x04", XMLSEC_CHACHA20_COUNTER_SIZE) != 0) ||
       (memcmp(iv + XMLSEC_CHACHA20_COUNTER_SIZE, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", XMLSEC_CHACHA20_NONCE_SIZE) != 0)) {
        testLog("Error: ChaCha20 params read did not accept missing nonce with required counter\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformChaCha20ParamsRead_missing_counter(void) {
    static const char xml[] =
        "<EncryptionMethod xmlns=\"http://www.w3.org/2001/04/xmlenc#\" "
        "xmlns:dsig-more=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<dsig-more:Nonce>000102030405060708090a0b</dsig-more:Nonce>"
        "</EncryptionMethod>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecByte iv[XMLSEC_CHACHA20_IV_SIZE];
    xmlSecSize ivSize = 0;
    int noncePresent = 0;
    int ret;

    testStart("ChaCha20 read missing counter");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    memset(iv, 0xFF, sizeof(iv));
    ret = xmlSecTransformChaCha20ParamsRead(node, iv, sizeof(iv), &ivSize, &noncePresent);
    if(ret >= 0) {
        testLog("Error: ChaCha20 params read accepted missing counter\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformChaCha20ParamsWrite_roundtrip(void) {
    static const char xml[] =
        "<EncryptionMethod xmlns=\"http://www.w3.org/2001/04/xmlenc#\"/>";
    static const xmlSecByte iv[XMLSEC_CHACHA20_IV_SIZE] = {
        0x01, 0x02, 0x03, 0x04,
        0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B
    };
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlNodePtr nonceNode;
    xmlNodePtr counterNode;
    xmlChar* nonceContent;
    xmlChar* counterContent;
    xmlSecByte ivRoundTrip[XMLSEC_CHACHA20_IV_SIZE];
    xmlSecSize ivSize = 0;
    int noncePresent = 0;
    int ret;

    testStart("ChaCha20 write roundtrip");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformChaCha20ParamsWrite(node, iv, sizeof(iv));
    if(ret < 0) {
        testLog("Error: failed to write ChaCha20 params\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    nonceNode = xmlSecUnitTestFindChild(node, xmlSecNodeChaCha20Nonce);
    counterNode = xmlSecUnitTestFindChild(node, xmlSecNodeChaCha20Counter);
    if((nonceNode == NULL) || (counterNode == NULL)) {
        testLog("Error: ChaCha20 params write did not create both nodes\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    nonceContent = xmlNodeGetContent(nonceNode);
    counterContent = xmlNodeGetContent(counterNode);
    if((nonceContent == NULL) || (counterContent == NULL) ||
       (xmlStrcmp(nonceContent, BAD_CAST "000102030405060708090a0b") != 0) ||
       (xmlStrcmp(counterContent, BAD_CAST "01020304") != 0)) {
        testLog("Error: ChaCha20 params write serialized unexpected values\n");
        xmlFree(nonceContent);
        xmlFree(counterContent);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(nonceContent);
    xmlFree(counterContent);

    ret = xmlSecTransformChaCha20ParamsRead(node, ivRoundTrip, sizeof(ivRoundTrip), &ivSize, &noncePresent);
    if((ret < 0) || (ivSize != XMLSEC_CHACHA20_IV_SIZE) || (noncePresent != 1) ||
       (memcmp(ivRoundTrip, iv, sizeof(iv)) != 0)) {
        testLog("Error: ChaCha20 params write did not round-trip through strict read\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformChaCha20Poly1305ParamsWrite_roundtrip(void) {
    static const char xml[] =
        "<EncryptionMethod xmlns=\"http://www.w3.org/2001/04/xmlenc#\"/>";
    static const xmlSecByte iv[XMLSEC_CHACHA20_NONCE_SIZE] = {
        0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B
    };
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlNodePtr nonceNode;
    xmlChar* nonceContent;
    xmlSecBuffer aad;
    xmlSecByte ivRoundTrip[XMLSEC_CHACHA20_NONCE_SIZE];
    xmlSecSize ivSize = 0;
    int noncePresent = 0;
    int ret;

    testStart("ChaCha20-Poly1305 write roundtrip");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformChaCha20Poly1305ParamsWrite(node, iv, sizeof(iv));
    if(ret < 0) {
        testLog("Error: failed to write ChaCha20-Poly1305 params\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    nonceNode = xmlSecUnitTestFindChild(node, xmlSecNodeChaCha20Nonce);
    if(nonceNode == NULL) {
        testLog("Error: ChaCha20-Poly1305 params write did not create nonce node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    nonceContent = xmlNodeGetContent(nonceNode);
    if((nonceContent == NULL) || (xmlStrcmp(nonceContent, BAD_CAST "000102030405060708090a0b") != 0)) {
        testLog("Error: ChaCha20-Poly1305 params write serialized unexpected nonce\n");

        xmlFree(nonceContent);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(nonceContent);

    ret = xmlSecBufferInitialize(&aad, 0);
    if(ret < 0) {
        testLog("Error: failed to initialize AAD buffer\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformChaCha20Poly1305ParamsRead(node, &aad, ivRoundTrip, sizeof(ivRoundTrip), &ivSize, &noncePresent);
    xmlSecBufferFinalize(&aad);
    if((ret < 0) || (ivSize != XMLSEC_CHACHA20_NONCE_SIZE) || (noncePresent != 1) ||
       (memcmp(ivRoundTrip, iv, sizeof(iv)) != 0)) {
        testLog("Error: ChaCha20-Poly1305 params write did not round-trip through strict read\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformChaCha20Poly1305ParamsRead_missing_nonce(void) {
    static const char xml[] =
        "<EncryptionMethod xmlns=\"http://www.w3.org/2001/04/xmlenc#\"/>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecBuffer aad;
    xmlSecByte iv[XMLSEC_CHACHA20_NONCE_SIZE];
    xmlSecSize ivSize = 0;
    int noncePresent = 1;
    int ret;

    testStart("ChaCha20-Poly1305 read missing nonce");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferInitialize(&aad, 0);
    if(ret < 0) {
        testLog("Error: failed to initialize AAD buffer\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    memset(iv, 0xFF, sizeof(iv));
    ret = xmlSecTransformChaCha20Poly1305ParamsRead(node, &aad, iv, sizeof(iv), &ivSize, &noncePresent);
    xmlSecBufferFinalize(&aad);
    if((ret < 0) || (ivSize != XMLSEC_CHACHA20_NONCE_SIZE) || (noncePresent != 0) ||
       (memcmp(iv, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", XMLSEC_CHACHA20_NONCE_SIZE) != 0)) {
        testLog("Error: ChaCha20-Poly1305 params read did not accept missing nonce\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformChaCha20ParamsRead_invalid_nonce_hex_odd_length(void) {
    static const char xml[] =
        "<EncryptionMethod xmlns=\"http://www.w3.org/2001/04/xmlenc#\" "
        "xmlns:dsig-more=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<dsig-more:Nonce>0102030</dsig-more:Nonce>"
        "<dsig-more:Counter>01020304</dsig-more:Counter>"
        "</EncryptionMethod>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecByte iv[XMLSEC_CHACHA20_IV_SIZE];
    xmlSecSize ivSize = 0;
    int noncePresent = 0;
    int ret;

    testStart("ChaCha20 read invalid nonce hex (odd length)");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    memset(iv, 0xFF, sizeof(iv));
    ret = xmlSecTransformChaCha20ParamsRead(node, iv, sizeof(iv), &ivSize, &noncePresent);
    if(ret >= 0) {
        testLog("Error: ChaCha20 params read accepted nonce with odd-length hex content\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformChaCha20ParamsRead_invalid_nonce_hex_non_hex_chars(void) {
    static const char xml[] =
        "<EncryptionMethod xmlns=\"http://www.w3.org/2001/04/xmlenc#\" "
        "xmlns:dsig-more=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<dsig-more:Nonce>0102zz0405060708090a0b</dsig-more:Nonce>"
        "<dsig-more:Counter>01020304</dsig-more:Counter>"
        "</EncryptionMethod>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecByte iv[XMLSEC_CHACHA20_IV_SIZE];
    xmlSecSize ivSize = 0;
    int noncePresent = 0;
    int ret;

    testStart("ChaCha20 read invalid nonce hex (non-hex characters)");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    memset(iv, 0xFF, sizeof(iv));
    ret = xmlSecTransformChaCha20ParamsRead(node, iv, sizeof(iv), &ivSize, &noncePresent);
    if(ret >= 0) {
        testLog("Error: ChaCha20 params read accepted nonce with non-hex characters\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformChaCha20ParamsRead_invalid_nonce_size(void) {
    static const char xml[] =
        "<EncryptionMethod xmlns=\"http://www.w3.org/2001/04/xmlenc#\" "
        "xmlns:dsig-more=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<dsig-more:Nonce>0102030405060708</dsig-more:Nonce>"
        "<dsig-more:Counter>01020304</dsig-more:Counter>"
        "</EncryptionMethod>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecByte iv[XMLSEC_CHACHA20_IV_SIZE];
    xmlSecSize ivSize = 0;
    int noncePresent = 0;
    int ret;

    testStart("ChaCha20 read invalid nonce size");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    memset(iv, 0xFF, sizeof(iv));
    ret = xmlSecTransformChaCha20ParamsRead(node, iv, sizeof(iv), &ivSize, &noncePresent);
    if(ret >= 0) {
        testLog("Error: ChaCha20 params read accepted nonce of wrong size\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformChaCha20ParamsRead_invalid_counter_size(void) {
    static const char xml[] =
        "<EncryptionMethod xmlns=\"http://www.w3.org/2001/04/xmlenc#\" "
        "xmlns:dsig-more=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<dsig-more:Nonce>000102030405060708090a0b</dsig-more:Nonce>"
        "<dsig-more:Counter>0102030405</dsig-more:Counter>"
        "</EncryptionMethod>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecByte iv[XMLSEC_CHACHA20_IV_SIZE];
    xmlSecSize ivSize = 0;
    int noncePresent = 0;
    int ret;

    testStart("ChaCha20 read invalid counter size");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    memset(iv, 0xFF, sizeof(iv));
    ret = xmlSecTransformChaCha20ParamsRead(node, iv, sizeof(iv), &ivSize, &noncePresent);
    if(ret >= 0) {
        testLog("Error: ChaCha20 params read accepted counter of wrong size\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformChaCha20ParamsRead_unexpected_extra_child(void) {
    static const char xml[] =
        "<EncryptionMethod xmlns=\"http://www.w3.org/2001/04/xmlenc#\" "
        "xmlns:dsig-more=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<dsig-more:Nonce>000102030405060708090a0b</dsig-more:Nonce>"
        "<dsig-more:Counter>01020304</dsig-more:Counter>"
        "<dsig-more:Extra>unexpected</dsig-more:Extra>"
        "</EncryptionMethod>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecByte iv[XMLSEC_CHACHA20_IV_SIZE];
    xmlSecSize ivSize = 0;
    int noncePresent = 0;
    int ret;

    testStart("ChaCha20 read unexpected extra child");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    memset(iv, 0xFF, sizeof(iv));
    ret = xmlSecTransformChaCha20ParamsRead(node, iv, sizeof(iv), &ivSize, &noncePresent);
    if(ret >= 0) {
        testLog("Error: ChaCha20 params read accepted an unexpected extra child element\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformChaCha20ParamsRead_counter_before_nonce(void) {
    static const char xml[] =
        "<EncryptionMethod xmlns=\"http://www.w3.org/2001/04/xmlenc#\" "
        "xmlns:dsig-more=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<dsig-more:Counter>01020304</dsig-more:Counter>"
        "<dsig-more:Nonce>000102030405060708090a0b</dsig-more:Nonce>"
        "</EncryptionMethod>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecByte iv[XMLSEC_CHACHA20_IV_SIZE];
    xmlSecSize ivSize = 0;
    int noncePresent = 0;
    int ret;

    testStart("ChaCha20 read counter before nonce");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    memset(iv, 0xFF, sizeof(iv));
    ret = xmlSecTransformChaCha20ParamsRead(node, iv, sizeof(iv), &ivSize, &noncePresent);
    if(ret >= 0) {
        testLog("Error: ChaCha20 params read accepted counter appearing before nonce\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformChaCha20Poly1305ParamsRead_aad(void) {
    static const char xml[] =
        "<EncryptionMethod xmlns=\"http://www.w3.org/2001/04/xmlenc#\" "
        "xmlns:dsig-more=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<dsig-more:Nonce>000102030405060708090a0b</dsig-more:Nonce>"
        "<dsig-more:AAD>0123456789abcdef</dsig-more:AAD>"
        "</EncryptionMethod>";
    static const xmlSecByte ivExpected[XMLSEC_CHACHA20_NONCE_SIZE] = {
        0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B
    };
    static const char aadExpected[] = "0123456789abcdef";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecBuffer aad;
    xmlSecByte iv[XMLSEC_CHACHA20_NONCE_SIZE];
    xmlSecSize ivSize = 0;
    int noncePresent = 0;
    int ret;

    testStart("ChaCha20-Poly1305 read AAD");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferInitialize(&aad, 0);
    if(ret < 0) {
        testLog("Error: failed to initialize AAD buffer\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    memset(iv, 0xFF, sizeof(iv));
    ret = xmlSecTransformChaCha20Poly1305ParamsRead(node, &aad, iv, sizeof(iv), &ivSize, &noncePresent);
    if((ret < 0) || (ivSize != XMLSEC_CHACHA20_NONCE_SIZE) || (noncePresent != 1) ||
       (memcmp(iv, ivExpected, sizeof(ivExpected)) != 0)) {
        testLog("Error: ChaCha20-Poly1305 params read failed with AAD present\n");
        xmlSecBufferFinalize(&aad);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if((xmlSecBufferGetSize(&aad) != (xmlSecSize)(sizeof(aadExpected) - 1)) ||
       (memcmp(xmlSecBufferGetData(&aad), aadExpected, sizeof(aadExpected) - 1) != 0)) {
        testLog("Error: ChaCha20-Poly1305 params read did not store AAD content into the buffer\n");
        xmlSecBufferFinalize(&aad);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecBufferFinalize(&aad);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformChaCha20Poly1305ParamsRead_invalid_nonce_hex_odd_length(void) {
    static const char xml[] =
        "<EncryptionMethod xmlns=\"http://www.w3.org/2001/04/xmlenc#\" "
        "xmlns:dsig-more=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<dsig-more:Nonce>0102030</dsig-more:Nonce>"
        "</EncryptionMethod>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecBuffer aad;
    xmlSecByte iv[XMLSEC_CHACHA20_NONCE_SIZE];
    xmlSecSize ivSize = 0;
    int noncePresent = 0;
    int ret;

    testStart("ChaCha20-Poly1305 read invalid nonce hex (odd length)");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferInitialize(&aad, 0);
    if(ret < 0) {
        testLog("Error: failed to initialize AAD buffer\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    memset(iv, 0xFF, sizeof(iv));
    ret = xmlSecTransformChaCha20Poly1305ParamsRead(node, &aad, iv, sizeof(iv), &ivSize, &noncePresent);
    if(ret >= 0) {
        testLog("Error: ChaCha20-Poly1305 params read accepted nonce with odd-length hex content\n");
        xmlSecBufferFinalize(&aad);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecBufferFinalize(&aad);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformChaCha20Poly1305ParamsRead_invalid_nonce_size(void) {
    static const char xml[] =
        "<EncryptionMethod xmlns=\"http://www.w3.org/2001/04/xmlenc#\" "
        "xmlns:dsig-more=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<dsig-more:Nonce>0102030405060708</dsig-more:Nonce>"
        "</EncryptionMethod>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecBuffer aad;
    xmlSecByte iv[XMLSEC_CHACHA20_NONCE_SIZE];
    xmlSecSize ivSize = 0;
    int noncePresent = 0;
    int ret;

    testStart("ChaCha20-Poly1305 read invalid nonce size");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferInitialize(&aad, 0);
    if(ret < 0) {
        testLog("Error: failed to initialize AAD buffer\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    memset(iv, 0xFF, sizeof(iv));
    ret = xmlSecTransformChaCha20Poly1305ParamsRead(node, &aad, iv, sizeof(iv), &ivSize, &noncePresent);
    if(ret >= 0) {
        testLog("Error: ChaCha20-Poly1305 params read accepted nonce of wrong size\n");
        xmlSecBufferFinalize(&aad);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecBufferFinalize(&aad);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformChaCha20Poly1305ParamsRead_unexpected_extra_child(void) {
    static const char xml[] =
        "<EncryptionMethod xmlns=\"http://www.w3.org/2001/04/xmlenc#\" "
        "xmlns:dsig-more=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<dsig-more:Nonce>000102030405060708090a0b</dsig-more:Nonce>"
        "<dsig-more:AAD>0123456789abcdef</dsig-more:AAD>"
        "<dsig-more:Extra>unexpected</dsig-more:Extra>"
        "</EncryptionMethod>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecBuffer aad;
    xmlSecByte iv[XMLSEC_CHACHA20_NONCE_SIZE];
    xmlSecSize ivSize = 0;
    int noncePresent = 0;
    int ret;

    testStart("ChaCha20-Poly1305 read unexpected extra child");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferInitialize(&aad, 0);
    if(ret < 0) {
        testLog("Error: failed to initialize AAD buffer\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    memset(iv, 0xFF, sizeof(iv));
    ret = xmlSecTransformChaCha20Poly1305ParamsRead(node, &aad, iv, sizeof(iv), &ivSize, &noncePresent);
    if(ret >= 0) {
        testLog("Error: ChaCha20-Poly1305 params read accepted an unexpected extra child element\n");
        xmlSecBufferFinalize(&aad);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecBufferFinalize(&aad);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformChaCha20Poly1305ParamsRead_aad_before_nonce(void) {
    static const char xml[] =
        "<EncryptionMethod xmlns=\"http://www.w3.org/2001/04/xmlenc#\" "
        "xmlns:dsig-more=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<dsig-more:AAD>0123456789abcdef</dsig-more:AAD>"
        "<dsig-more:Nonce>000102030405060708090a0b</dsig-more:Nonce>"
        "</EncryptionMethod>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecBuffer aad;
    xmlSecByte iv[XMLSEC_CHACHA20_NONCE_SIZE];
    xmlSecSize ivSize = 0;
    int noncePresent = 0;
    int ret;

    testStart("ChaCha20-Poly1305 read AAD before nonce");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferInitialize(&aad, 0);
    if(ret < 0) {
        testLog("Error: failed to initialize AAD buffer\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    memset(iv, 0xFF, sizeof(iv));
    ret = xmlSecTransformChaCha20Poly1305ParamsRead(node, &aad, iv, sizeof(iv), &ivSize, &noncePresent);
    if(ret >= 0) {
        testLog("Error: ChaCha20-Poly1305 params read accepted AAD appearing before nonce\n");
        xmlSecBufferFinalize(&aad);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecBufferFinalize(&aad);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

#endif /* XMLSEC_NO_CHACHA20 */

#ifndef XMLSEC_NO_HMAC

/******************************************************************************
 * xmlSecTransformHmacWriteOutput
 *****************************************************************************/
static void
test_xmlSecTransformHmacWriteOutput_empty_full_bytes(void) {
    static const xmlSecByte hmac[3] = { 0x12, 0x34, 0xAB };
    xmlSecBuffer buf;
    xmlSecByte* data;
    int ret;

    testStart("xmlSecTransformHmacWriteOutput: empty buffer, full byte length");

    ret = xmlSecBufferInitialize(&buf, 16);
    if(ret < 0) {
        testLog("Error: failed to initialize buffer\n");
        testFinishedFailure();
        return;
    }

    /* 16 bits => 2 bytes written */
    ret = xmlSecTransformHmacWriteOutput(hmac, 16, 3, &buf);
    if(ret < 0) {
        testLog("Error: xmlSecTransformHmacWriteOutput failed\n");
        xmlSecBufferFinalize(&buf);
        testFinishedFailure();
        return;
    }

    if(xmlSecBufferGetSize(&buf) != 2) {
        testLog("Error: expected buffer size 2, got %u\n", (unsigned)xmlSecBufferGetSize(&buf));
        xmlSecBufferFinalize(&buf);
        testFinishedFailure();
        return;
    }
    data = xmlSecBufferGetData(&buf);
    if((data == NULL) || (data[0] != 0x12) || (data[1] != 0x34)) {
        testLog("Error: expected bytes {0x12,0x34}, got {%02X,%02X}\n",
                data ? (unsigned)data[0] : 0, data ? (unsigned)data[1] : 0);
        xmlSecBufferFinalize(&buf);
        testFinishedFailure();
        return;
    }

    xmlSecBufferFinalize(&buf);
    testFinishedSuccess();
}

static void
test_xmlSecTransformHmacWriteOutput_empty_partial_bytes(void) {
    static const xmlSecByte hmac[3] = { 0x12, 0x34, 0xAB };
    xmlSecBuffer buf;
    xmlSecByte* data;
    int ret;

    testStart("xmlSecTransformHmacWriteOutput: empty buffer, partial byte masks last byte");

    ret = xmlSecBufferInitialize(&buf, 16);
    if(ret < 0) {
        testLog("Error: failed to initialize buffer\n");
        testFinishedFailure();
        return;
    }

    /* 12 bits => 2 bytes written, last byte masked with 0xF0 (0x34 & 0xF0 = 0x30) */
    ret = xmlSecTransformHmacWriteOutput(hmac, 12, 3, &buf);
    if(ret < 0) {
        testLog("Error: xmlSecTransformHmacWriteOutput failed\n");
        xmlSecBufferFinalize(&buf);
        testFinishedFailure();
        return;
    }

    if(xmlSecBufferGetSize(&buf) != 2) {
        testLog("Error: expected buffer size 2, got %u\n", (unsigned)xmlSecBufferGetSize(&buf));
        xmlSecBufferFinalize(&buf);
        testFinishedFailure();
        return;
    }
    data = xmlSecBufferGetData(&buf);
    if((data == NULL) || (data[0] != 0x12) || (data[1] != 0x30)) {
        testLog("Error: expected bytes {0x12,0x30}, got {%02X,%02X}\n",
                data ? (unsigned)data[0] : 0, data ? (unsigned)data[1] : 0);
        xmlSecBufferFinalize(&buf);
        testFinishedFailure();
        return;
    }

    xmlSecBufferFinalize(&buf);
    testFinishedSuccess();
}

static void
test_xmlSecTransformHmacWriteOutput_prefilled_partial_bytes(void) {
    static const xmlSecByte hmac[3] = { 0x12, 0x34, 0xAB };
    static const xmlSecByte prefill[2] = { 0xAA, 0xBB };
    xmlSecBuffer buf;
    xmlSecByte* data;
    int ret;

    testStart("xmlSecTransformHmacWriteOutput: prefilled buffer masks appended last byte only");

    ret = xmlSecBufferInitialize(&buf, 16);
    if(ret < 0) {
        testLog("Error: failed to initialize buffer\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferAppend(&buf, prefill, sizeof(prefill));
    if(ret < 0) {
        testLog("Error: failed to prefill buffer\n");
        xmlSecBufferFinalize(&buf);
        testFinishedFailure();
        return;
    }

    /* 12 bits => 2 bytes appended after the 2 prefilled bytes.
     * The last byte of the *appended* HMAC (index 3) must be masked with 0xF0,
     * while the prefilled bytes (indices 0..1) must remain untouched. */
    ret = xmlSecTransformHmacWriteOutput(hmac, 12, 3, &buf);
    if(ret < 0) {
        testLog("Error: xmlSecTransformHmacWriteOutput failed\n");
        xmlSecBufferFinalize(&buf);
        testFinishedFailure();
        return;
    }

    if(xmlSecBufferGetSize(&buf) != 4) {
        testLog("Error: expected buffer size 4, got %u\n", (unsigned)xmlSecBufferGetSize(&buf));
        xmlSecBufferFinalize(&buf);
        testFinishedFailure();
        return;
    }
    data = xmlSecBufferGetData(&buf);
    if((data == NULL) || (data[0] != 0xAA) || (data[1] != 0xBB) ||
       (data[2] != 0x12) || (data[3] != 0x30)) {
        testLog("Error: expected bytes {AA,BB,12,30}, got {%02X,%02X,%02X,%02X}\n",
                data ? (unsigned)data[0] : 0, data ? (unsigned)data[1] : 0,
                data ? (unsigned)data[2] : 0, data ? (unsigned)data[3] : 0);
        xmlSecBufferFinalize(&buf);
        testFinishedFailure();
        return;
    }

    xmlSecBufferFinalize(&buf);
    testFinishedSuccess();
}

static void
test_xmlSecTransformHmacWriteOutput_prefilled_full_bytes(void) {
    static const xmlSecByte hmac[2] = { 0x12, 0x34 };
    static const xmlSecByte prefill[1] = { 0xAA };
    xmlSecBuffer buf;
    xmlSecByte* data;
    int ret;

    testStart("xmlSecTransformHmacWriteOutput: prefilled buffer, full byte length");

    ret = xmlSecBufferInitialize(&buf, 16);
    if(ret < 0) {
        testLog("Error: failed to initialize buffer\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferAppend(&buf, prefill, sizeof(prefill));
    if(ret < 0) {
        testLog("Error: failed to prefill buffer\n");
        xmlSecBufferFinalize(&buf);
        testFinishedFailure();
        return;
    }

    /* 16 bits => 2 bytes appended after the 1 prefilled byte */
    ret = xmlSecTransformHmacWriteOutput(hmac, 16, 2, &buf);
    if(ret < 0) {
        testLog("Error: xmlSecTransformHmacWriteOutput failed\n");
        xmlSecBufferFinalize(&buf);
        testFinishedFailure();
        return;
    }

    if(xmlSecBufferGetSize(&buf) != 3) {
        testLog("Error: expected buffer size 3, got %u\n", (unsigned)xmlSecBufferGetSize(&buf));
        xmlSecBufferFinalize(&buf);
        testFinishedFailure();
        return;
    }
    data = xmlSecBufferGetData(&buf);
    if((data == NULL) || (data[0] != 0xAA) || (data[1] != 0x12) || (data[2] != 0x34)) {
        testLog("Error: expected bytes {AA,12,34}, got {%02X,%02X,%02X}\n",
                data ? (unsigned)data[0] : 0, data ? (unsigned)data[1] : 0, data ? (unsigned)data[2] : 0);
        xmlSecBufferFinalize(&buf);
        testFinishedFailure();
        return;
    }

    xmlSecBufferFinalize(&buf);
    testFinishedSuccess();
}

static void
test_xmlSecTransformHmacWriteOutput_requested_size_above_buffer_errors(void) {
    static const xmlSecByte hmac[2] = { 0x12, 0x34 };
    xmlSecBuffer buf;
    int ret;

    testStart("xmlSecTransformHmacWriteOutput: requested size above the available MAC data is an error");

    ret = xmlSecBufferInitialize(&buf, 16);
    if(ret < 0) {
        testLog("Error: failed to initialize buffer\n");
        testFinishedFailure();
        return;
    }

    /* the requested size comes from the untrusted document: asking for 3 bytes
     * out of a 2 byte MAC must be reported as an error instead of reading past
     * the end of the MAC */
    ret = xmlSecTransformHmacWriteOutput(hmac, 24, sizeof(hmac), &buf);
    if(ret >= 0) {
        testLog("Error: an over-long HMAC was not reported as an error (ret=%d)\n", ret);
        xmlSecBufferFinalize(&buf);
        testFinishedFailure();
        return;
    }
    if(xmlSecBufferGetSize(&buf) != 0) {
        testLog("Error: nothing must be appended on failure, got size %u\n",
                (unsigned)xmlSecBufferGetSize(&buf));
        xmlSecBufferFinalize(&buf);
        testFinishedFailure();
        return;
    }

    xmlSecBufferFinalize(&buf);
    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecTransformHmacVerify
 *****************************************************************************/
static void
test_xmlSecTransformHmacVerify_full_bytes_match(void) {
    static const xmlSecByte data[3] = { 0x12, 0x34, 0xAB };
    static const xmlSecByte hmac[3] = { 0x12, 0x34, 0xAB };
    int ret;

    testStart("xmlSecTransformHmacVerify: full byte length, digests match");

    ret = xmlSecTransformHmacVerify(data, sizeof(data), hmac, 24, 3);
    if(ret != 1) {
        testLog("Error: matching digests were not verified (ret=%d)\n", ret);
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

static void
test_xmlSecTransformHmacVerify_full_bytes_mismatch(void) {
    static const xmlSecByte data[3] = { 0x12, 0x34, 0xAB };
    static const xmlSecByte hmac[3] = { 0x12, 0x34, 0xCD };
    int ret;

    testStart("xmlSecTransformHmacVerify: full byte length, digests differ");

    ret = xmlSecTransformHmacVerify(data, sizeof(data), hmac, 24, 3);
    if(ret != 0) {
        testLog("Error: differing digests were verified (ret=%d)\n", ret);
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

static void
test_xmlSecTransformHmacVerify_partial_bytes_match_masked_low_bits(void) {
    static const xmlSecByte data[3] = { 0x12, 0x34, 0xA0 };
    static const xmlSecByte hmac[3] = { 0x12, 0x34, 0xAF };
    int ret;

    testStart("xmlSecTransformHmacVerify: truncated length, masked low bits differ");

    /* 20 bits => 3 bytes with the last byte masked with 0xF0, so the low
     * 4 bits (0xA0 vs 0xAF) must be ignored; the document value uses the
     * canonical form with the trailing bits set to zero (see
     * test_xmlSecTransformHmacVerify_partial_bytes_non_zero_trailing_bits_rejected) */
    ret = xmlSecTransformHmacVerify(data, sizeof(data), hmac, 20, 3);
    if(ret != 1) {
        testLog("Error: matching truncated digests were not verified (ret=%d)\n", ret);
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

static void
test_xmlSecTransformHmacVerify_partial_bytes_non_zero_trailing_bits_rejected(void) {
    static const xmlSecByte data[3] = { 0x12, 0x34, 0xAB };
    static const xmlSecByte hmac[3] = { 0x12, 0x34, 0xAF };
    int ret;

    testStart("xmlSecTransformHmacVerify: truncated length, non zero trailing bits in the document are rejected");

    /* 20 bits => only the high nibble of the last byte belongs to the MAC, so
     * xmlSecTransformHmacWriteOutput() always emits zero there: accepting 0xB
     * would make the stored signature value malleable */
    ret = xmlSecTransformHmacVerify(data, sizeof(data), hmac, 20, 3);
    if(ret != 0) {
        testLog("Error: a non canonical truncated digest was verified (ret=%d)\n", ret);
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

static void
test_xmlSecTransformHmacVerify_requested_size_above_buffer_errors(void) {
    static const xmlSecByte data[3] = { 0x12, 0x34, 0xAB };
    static const xmlSecByte hmac[1] = { 0x12 };
    int ret;

    testStart("xmlSecTransformHmacVerify: requested size above the available MAC data is an error");

    /* the requested size comes from the untrusted document: asking for more bytes
     * than the backend computed must be reported as an error instead of reading
     * past the end of the MAC */
    ret = xmlSecTransformHmacVerify(data, sizeof(data), hmac, 24, sizeof(hmac));
    if(ret >= 0) {
        testLog("Error: an over-long digest was not reported as an error (ret=%d)\n", ret);
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

static void
test_xmlSecTransformHmacVerify_partial_bytes_mismatch(void) {
    static const xmlSecByte data[3] = { 0x12, 0x34, 0xAB };
    static const xmlSecByte hmac[3] = { 0x12, 0x34, 0xBF };
    int ret;

    testStart("xmlSecTransformHmacVerify: truncated length, unmasked bits differ");

    /* 20 bits => 3 bytes with the last byte masked with 0xF0, so the high
     * nibble difference (0xA vs 0xB) must be detected */
    ret = xmlSecTransformHmacVerify(data, sizeof(data), hmac, 20, 3);
    if(ret != 0) {
        testLog("Error: differing truncated digests were verified (ret=%d)\n", ret);
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

static void
test_xmlSecTransformHmacVerify_size_mismatch(void) {
    static const xmlSecByte data[2] = { 0x12, 0x34 };
    static const xmlSecByte hmac[3] = { 0x12, 0x34, 0xAB };
    int ret;

    testStart("xmlSecTransformHmacVerify: data size does not match the digest size");

    /* 24 bits => 3 bytes, so the 2-byte data must not verify */
    ret = xmlSecTransformHmacVerify(data, sizeof(data), hmac, 24, 3);
    if(ret != 0) {
        testLog("Error: size-mismatched digests were verified (ret=%d)\n", ret);
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecTransformHmacReadOutputBitsSize
 *****************************************************************************/
static void
test_xmlSecTransformHmacReadOutputBitsSize_no_child_uses_default(void) {
    static const char xml[] =
        "<SignatureMethod xmlns=\"http://www.w3.org/2000/09/xmldsig#\" "
        "Algorithm=\"http://www.w3.org/2000/09/xmldsig#hmac-sha1\"/>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecSize res = 0;
    int ret;

    testStart("xmlSecTransformHmacReadOutputBitsSize: no child uses the default size");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformHmacReadOutputBitsSize(node, 160, &res);
    if((ret < 0) || (res != 160)) {
        testLog("Error: expected the default size 160, got %u (ret=%d)\n", (unsigned)res, ret);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformHmacReadOutputBitsSize_valid(void) {
    static const char xml[] =
        "<SignatureMethod xmlns=\"http://www.w3.org/2000/09/xmldsig#\" "
        "Algorithm=\"http://www.w3.org/2000/09/xmldsig#hmac-sha1\">"
        "<HMACOutputLength>128</HMACOutputLength>"
        "</SignatureMethod>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecSize res = 0;
    int ret;

    testStart("xmlSecTransformHmacReadOutputBitsSize: valid value");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformHmacReadOutputBitsSize(node, 160, &res);
    if((ret < 0) || (res != 128)) {
        testLog("Error: expected size 128, got %u (ret=%d)\n", (unsigned)res, ret);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformHmacReadOutputBitsSize_below_min(void) {
    static const char xml[] =
        "<SignatureMethod xmlns=\"http://www.w3.org/2000/09/xmldsig#\" "
        "Algorithm=\"http://www.w3.org/2000/09/xmldsig#hmac-sha1\">"
        "<HMACOutputLength>64</HMACOutputLength>"
        "</SignatureMethod>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecSize res = 0;
    int ret;

    testStart("xmlSecTransformHmacReadOutputBitsSize: value below the minimum");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    /* the default minimum output size is 80 bits */
    ret = xmlSecTransformHmacReadOutputBitsSize(node, 160, &res);
    if(ret >= 0) {
        testLog("Error: HMAC output length 64 bits was accepted\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformHmacReadOutputBitsSize_above_max(void) {
    static const char xml[] =
        "<SignatureMethod xmlns=\"http://www.w3.org/2000/09/xmldsig#\" "
        "Algorithm=\"http://www.w3.org/2000/09/xmldsig#hmac-sha1\">"
        "<HMACOutputLength>2048</HMACOutputLength>"
        "</SignatureMethod>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecSize res = 0;
    int ret;

    testStart("xmlSecTransformHmacReadOutputBitsSize: value above the maximum");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    /* the maximum output size is XMLSEC_TRANSFORM_HMAC_MAX_OUTPUT_SIZE * 8 = 1024 bits */
    ret = xmlSecTransformHmacReadOutputBitsSize(node, 160, &res);
    if(ret >= 0) {
        testLog("Error: HMAC output length 2048 bits was accepted\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformHmacReadOutputBitsSize_unexpected_sibling(void) {
    static const char xml[] =
        "<SignatureMethod xmlns=\"http://www.w3.org/2000/09/xmldsig#\" "
        "Algorithm=\"http://www.w3.org/2000/09/xmldsig#hmac-sha1\">"
        "<HMACOutputLength>128</HMACOutputLength>"
        "<Extra>unexpected</Extra>"
        "</SignatureMethod>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecSize res = 0;
    int ret;

    testStart("xmlSecTransformHmacReadOutputBitsSize: unexpected sibling element");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformHmacReadOutputBitsSize(node, 160, &res);
    if(ret >= 0) {
        testLog("Error: unexpected sibling element after HMACOutputLength was accepted\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformHmacReadOutputBitsSize_rejected_value_does_not_update_res(void) {
    static const char xmlAboveMax[] =
        "<SignatureMethod xmlns=\"http://www.w3.org/2000/09/xmldsig#\" "
        "Algorithm=\"http://www.w3.org/2000/09/xmldsig#hmac-sha1\">"
        "<HMACOutputLength>2048</HMACOutputLength>"
        "</SignatureMethod>";
    static const char xmlBelowMin[] =
        "<SignatureMethod xmlns=\"http://www.w3.org/2000/09/xmldsig#\" "
        "Algorithm=\"http://www.w3.org/2000/09/xmldsig#hmac-sha1\">"
        "<HMACOutputLength>64</HMACOutputLength>"
        "</SignatureMethod>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecSize size;
    int ret;

    testStart("xmlSecTransformHmacReadOutputBitsSize: a rejected value does not reach the caller");

    /* every in-tree caller passes the same transform field as the default size and
     * as the result, so a rejected document value must not be stored there */
    node = xmlSecUnitTestParseNode(xmlAboveMax, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }
    size = 160;
    ret = xmlSecTransformHmacReadOutputBitsSize(node, size, &size);
    if((ret >= 0) || (size != 160)) {
        testLog("Error: expected a failure with the size left at 160, got ret=%d size=%u\n",
                ret, (unsigned)size);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    doc = NULL;

    node = xmlSecUnitTestParseNode(xmlBelowMin, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }
    size = 160;
    ret = xmlSecTransformHmacReadOutputBitsSize(node, size, &size);
    if((ret >= 0) || (size != 160)) {
        testLog("Error: expected a failure with the size left at 160, got ret=%d size=%u\n",
                ret, (unsigned)size);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);

    testFinishedSuccess();
}

static void
test_xmlSecTransformHmacReadOutputBitsSize_zero_default_is_sentinel(void) {
    static const char xml[] =
        "<SignatureMethod xmlns=\"http://www.w3.org/2000/09/xmldsig#\" "
        "Algorithm=\"http://www.w3.org/2000/09/xmldsig#hmac-sha1\"/>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecSize res = 999;
    int ret;

    testStart("xmlSecTransformHmacReadOutputBitsSize: a zero default size is a sentinel for \"unknown\"");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    /* a backend that does not know the digest output size yet passes 0: the value
     * is reported back as 0 and the backend fills it in when the transform runs */
    ret = xmlSecTransformHmacReadOutputBitsSize(node, 0, &res);
    if((ret < 0) || (res != 0)) {
        testLog("Error: expected the sentinel size 0, got %u (ret=%d)\n", (unsigned)res, ret);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformHmacSetMinOutputBitsSize_caps_value(void) {
    xmlSecSize original;
    xmlSecSize actual;

    testStart("xmlSecTransformHmacSetMinOutputBitsSize: an unusable minimum is capped");

    /* the value is a process wide global: restore it when done */
    original = xmlSecTransformHmacGetMinOutputBitsSize();

    /* a minimum bigger than the largest HMAC output the library accepts would make
     * every document fail, so it is capped at that limit */
    xmlSecTransformHmacSetMinOutputBitsSize((xmlSecSize)-1);
    actual = xmlSecTransformHmacGetMinOutputBitsSize();
    if(actual != (XMLSEC_TRANSFORM_HMAC_MAX_OUTPUT_SIZE * 8)) {
        testLog("Error: expected the minimum to be capped at " XMLSEC_SIZE_FMT ", got " XMLSEC_SIZE_FMT "\n",
                XMLSEC_TRANSFORM_HMAC_MAX_OUTPUT_SIZE * 8, actual);
        xmlSecTransformHmacSetMinOutputBitsSize(original);
        testFinishedFailure();
        return;
    }

    /* short MAC lengths remain allowed on purpose (documents with truncated HMACs
     * exist in the wild, see tests/testDSig.sh using 40 bits) */
    xmlSecTransformHmacSetMinOutputBitsSize(40);
    actual = xmlSecTransformHmacGetMinOutputBitsSize();
    if(actual != 40) {
        testLog("Error: expected the minimum 40, got " XMLSEC_SIZE_FMT "\n", actual);
        xmlSecTransformHmacSetMinOutputBitsSize(original);
        testFinishedFailure();
        return;
    }

    xmlSecTransformHmacSetMinOutputBitsSize(original);
    testFinishedSuccess();
}

#endif /* XMLSEC_NO_HMAC */

#if !defined(XMLSEC_NO_MLDSA) || !defined(XMLSEC_NO_SLHDSA) || !defined(XMLSEC_NO_EDDSA)

/******************************************************************************
 * xmlSecTransformMLDSAReadContextString / xmlSecTransformSLHDSAReadContextString /
 * xmlSecTransformEdDSAReadContextString
 *
 * All three functions read a base64 encoded context string either from the
 * first child of a <SignatureMethod> element or from a <ds:Object> element
 * of the containing <ds:Signature> element. The three readers are
 * identical; the maximum allowed context string size is currently the
 * same for all of them, so the tests below are shared and parameterized
 * by the reader function and the expected limits.
 *****************************************************************************/

#define XMLSEC_UNIT_TEST_DSIG_NS_URI      "http://www.w3.org/2000/09/xmldsig#"
#define XMLSEC_UNIT_TEST_CONTEXT_NS_URI   "http://www.w3.org/2026/08/xmldsig-more#"
#define XMLSEC_UNIT_TEST_WRONG_NS_URI     "http://www.w3.org/2021/04/xmldsig-more#"
#define XMLSEC_UNIT_TEST_CONTEXT_B64      "AQIDBA=="
#define XMLSEC_UNIT_TEST_XML_BUF_SIZE     1024

/* "AQIDBA==" is the base64 encoding of { 0x01, 0x02, 0x03, 0x04 } */
static const xmlSecByte g_unitTestContextBytes[] = { 0x01, 0x02, 0x03, 0x04 };

typedef int (*xmlSecUnitTestContextStringReadFunc)(xmlNodePtr node, xmlSecBufferPtr res);

typedef struct xmlSecUnitTestContextStringParams {
    const char* label;
    const char* algorithm;
    xmlSecSize maxSize;
    xmlSecUnitTestContextStringReadFunc readFunc;
} xmlSecUnitTestContextStringParams;

/*
 * Starts a test with a name of "<label> read: <suffix>". testStart() keeps a
 * pointer to the name, so the name is built in a static buffer; the harness
 * runs the tests sequentially, so this is safe. If the combined name does
 * not fit into the buffer, the label alone is used to start the test and the
 * test is marked as failed. Returns 0 on success and a negative value if the
 * combined name does not fit into the buffer; in that case the caller must
 * stop executing the test body immediately (the test is already finished).
 */
static int
xmlSecUnitTestStartTest(const char* label, const char* suffix) {
    static char name[128];
    int ret;

    ret = snprintf(name, sizeof(name), "%s read: %s", label, suffix);
    if((ret < 0) || ((size_t)ret >= sizeof(name))) {
        testStart(label);
        testLog("Error: failed to build test name\n");
        testFinishedFailure();
        return(-1);
    }
    testStart(name);
    return(0);
}

/*
 * Builds the XML for a <SignatureContext> element with the given namespace
 * and base64 encoded content. Returns 0 on success and a negative value if
 * the result does not fit into the output buffer.
 */
static int
xmlSecUnitTestBuildContextElementXml(const char* nsUri, const char* content,
    char* buf, size_t bufSize) {
    int ret;

    ret = snprintf(buf, bufSize, "<SignatureContext xmlns=\"%s\">%s</SignatureContext>",
        nsUri, content);
    if((ret < 0) || ((size_t)ret >= bufSize)) {
        return(-1);
    }
    return(0);
}

/*
 * Builds the XML for a <SignatureMethod> element with the given Algorithm
 * attribute and content. Returns 0 on success and a negative value if the
 * result does not fit into the output buffer.
 */
static int
xmlSecUnitTestBuildSignatureMethodXml(const char* algorithm, const char* content,
    char* buf, size_t bufSize) {
    int ret;

    ret = snprintf(buf, bufSize, "<SignatureMethod Algorithm=\"%s\">%s</SignatureMethod>",
        algorithm, content);
    if((ret < 0) || ((size_t)ret >= bufSize)) {
        return(-1);
    }
    return(0);
}

/*
 * Builds the XML for a <ds:Signature> element with a <ds:SignedInfo>
 * containing a <SignatureMethod> element with the given content and a
 * <ds:Object> element with the given content. Returns 0 on success and a
 * negative value if the result does not fit into the output buffer.
 */
static int
xmlSecUnitTestBuildObjectSignatureXml(const char* algorithm, const char* methodContent,
    const char* objectContent, char* buf, size_t bufSize) {
    int ret;

    ret = snprintf(buf, bufSize,
        "<ds:Signature xmlns:ds=\"" XMLSEC_UNIT_TEST_DSIG_NS_URI "\">"
        "<ds:SignedInfo>"
        "<ds:SignatureMethod Algorithm=\"%s\">%s</ds:SignatureMethod>"
        "</ds:SignedInfo>"
        "<ds:SignatureValue>dummy</ds:SignatureValue>"
        "<ds:Object>%s</ds:Object>"
        "</ds:Signature>",
        algorithm, methodContent, objectContent);
    if((ret < 0) || ((size_t)ret >= bufSize)) {
        return(-1);
    }
    return(0);
}

/*
 * Builds a NUL-terminated base64 encoded string for the first @p size bytes
 * of the test payload (byte i is (xmlSecByte)i). The caller is responsible
 * for freeing the returned string using xmlFree(). Returns NULL on error.
 */
static char*
xmlSecUnitTestBuildBase64Payload(xmlSecSize size) {
    xmlSecByte data[256];
    int ii;
    xmlChar* encoded;

    xmlSecAssert2(size <= 256, NULL);

    for(ii = 0; ii < 256; ii++) {
        data[ii] = (xmlSecByte)ii;
    }
    encoded = xmlSecBase64Encode(data, size, 0);
    return((char*)encoded);
}

static void
test_xmlSecTransformContextStringRead_null_node(const xmlSecUnitTestContextStringParams* params) {
    xmlSecBuffer buf;
    int ret;

    if(xmlSecUnitTestStartTest(params->label, "null node") < 0) {
        return;
    }

    ret = xmlSecBufferInitialize(&buf, 0);
    if(ret < 0) {
        testLog("Error: failed to initialize buffer\n");
        testFinishedFailure();
        return;
    }

    ret = params->readFunc(NULL, &buf);
    if(ret >= 0) {
        testLog("Error: read accepted a NULL node\n");
        xmlSecBufferFinalize(&buf);
        testFinishedFailure();
        return;
    }

    xmlSecBufferFinalize(&buf);
    testFinishedSuccess();
}

static void
test_xmlSecTransformContextStringRead_null_buffer(const xmlSecUnitTestContextStringParams* params) {
    char contextXml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    char xml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    int ret;

    if(xmlSecUnitTestStartTest(params->label, "null buffer") < 0) {
        return;
    }

    ret = xmlSecUnitTestBuildContextElementXml(XMLSEC_UNIT_TEST_CONTEXT_NS_URI,
        XMLSEC_UNIT_TEST_CONTEXT_B64, contextXml, sizeof(contextXml));
    if(ret < 0) {
        testLog("Error: failed to build context element XML\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecUnitTestBuildSignatureMethodXml(params->algorithm, contextXml, xml, sizeof(xml));
    if(ret < 0) {
        testLog("Error: failed to build SignatureMethod XML\n");
        testFinishedFailure();
        return;
    }

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = params->readFunc(node, NULL);
    if(ret >= 0) {
        testLog("Error: read accepted a NULL buffer\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformContextStringRead_no_context(const xmlSecUnitTestContextStringParams* params) {
    char xml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecBuffer buf;
    int ret;

    if(xmlSecUnitTestStartTest(params->label, "no context string") < 0) {
        return;
    }

    ret = xmlSecUnitTestBuildSignatureMethodXml(params->algorithm, "", xml, sizeof(xml));
    if(ret < 0) {
        testLog("Error: failed to build SignatureMethod XML\n");
        testFinishedFailure();
        return;
    }

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferInitialize(&buf, 0);
    if(ret < 0) {
        testLog("Error: failed to initialize buffer\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = params->readFunc(node, &buf);
    if((ret != 0) || !xmlSecBufferIsEmpty(&buf)) {
        testLog("Error: read of a SignatureMethod without a context string failed or filled the buffer\n");
        xmlSecBufferFinalize(&buf);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecBufferFinalize(&buf);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformContextStringRead_signature_method(const xmlSecUnitTestContextStringParams* params) {
    char contextXml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    char xml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecBuffer buf;
    const xmlSecByte* data;
    int ret;

    if(xmlSecUnitTestStartTest(params->label, "valid context string in SignatureMethod") < 0) {
        return;
    }

    ret = xmlSecUnitTestBuildContextElementXml(XMLSEC_UNIT_TEST_CONTEXT_NS_URI,
        XMLSEC_UNIT_TEST_CONTEXT_B64, contextXml, sizeof(contextXml));
    if(ret < 0) {
        testLog("Error: failed to build context element XML\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecUnitTestBuildSignatureMethodXml(params->algorithm, contextXml, xml, sizeof(xml));
    if(ret < 0) {
        testLog("Error: failed to build SignatureMethod XML\n");
        testFinishedFailure();
        return;
    }

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferInitialize(&buf, 0);
    if(ret < 0) {
        testLog("Error: failed to initialize buffer\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = params->readFunc(node, &buf);
    if(ret < 0) {
        testLog("Error: failed to read context string from SignatureMethod\n");
        xmlSecBufferFinalize(&buf);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if(xmlSecBufferGetSize(&buf) != sizeof(g_unitTestContextBytes)) {
        testLog("Error: expected buffer size %u, got %u\n",
            (unsigned)sizeof(g_unitTestContextBytes), (unsigned)xmlSecBufferGetSize(&buf));
        xmlSecBufferFinalize(&buf);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    data = xmlSecBufferGetData(&buf);
    if((data == NULL) || (memcmp(data, g_unitTestContextBytes, sizeof(g_unitTestContextBytes)) != 0)) {
        testLog("Error: read context string does not match the expected value\n");
        xmlSecBufferFinalize(&buf);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecBufferFinalize(&buf);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformContextStringRead_signature_method_max_size(const xmlSecUnitTestContextStringParams* params) {
    char* contextB64 = NULL;
    char contextXml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    char xml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecBuffer buf;
    int ret;

    if(xmlSecUnitTestStartTest(params->label, "SignatureMethod context string at max size") < 0) {
        return;
    }

    contextB64 = xmlSecUnitTestBuildBase64Payload(params->maxSize);
    if(contextB64 == NULL) {
        testLog("Error: failed to build base64 payload\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecUnitTestBuildContextElementXml(XMLSEC_UNIT_TEST_CONTEXT_NS_URI,
        contextB64, contextXml, sizeof(contextXml));
    if(ret < 0) {
        testLog("Error: failed to build context element XML\n");
        xmlFree(contextB64);
        testFinishedFailure();
        return;
    }

    ret = xmlSecUnitTestBuildSignatureMethodXml(params->algorithm, contextXml, xml, sizeof(xml));
    if(ret < 0) {
        testLog("Error: failed to build SignatureMethod XML\n");
        xmlFree(contextB64);
        testFinishedFailure();
        return;
    }

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        xmlFree(contextB64);
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferInitialize(&buf, 0);
    if(ret < 0) {
        testLog("Error: failed to initialize buffer\n");
        xmlFree(contextB64);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = params->readFunc(node, &buf);
    if(ret < 0) {
        testLog("Error: failed to read max size context string from SignatureMethod\n");
        xmlFree(contextB64);
        xmlSecBufferFinalize(&buf);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if(xmlSecBufferGetSize(&buf) != params->maxSize) {
        testLog("Error: expected buffer size " XMLSEC_SIZE_FMT ", got " XMLSEC_SIZE_FMT "\n",
            params->maxSize, xmlSecBufferGetSize(&buf));
        xmlFree(contextB64);
        xmlSecBufferFinalize(&buf);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFree(contextB64);
    xmlSecBufferFinalize(&buf);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformContextStringRead_signature_method_exceeds_max(const xmlSecUnitTestContextStringParams* params) {
    char* contextB64 = NULL;
    char contextXml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    char xml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecBuffer buf;
    int ret;

    if(xmlSecUnitTestStartTest(params->label, "SignatureMethod context string exceeds max size") < 0) {
        return;
    }

    contextB64 = xmlSecUnitTestBuildBase64Payload(params->maxSize + 1);
    if(contextB64 == NULL) {
        testLog("Error: failed to build base64 payload\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecUnitTestBuildContextElementXml(XMLSEC_UNIT_TEST_CONTEXT_NS_URI,
        contextB64, contextXml, sizeof(contextXml));
    if(ret < 0) {
        testLog("Error: failed to build context element XML\n");
        xmlFree(contextB64);
        testFinishedFailure();
        return;
    }

    ret = xmlSecUnitTestBuildSignatureMethodXml(params->algorithm, contextXml, xml, sizeof(xml));
    if(ret < 0) {
        testLog("Error: failed to build SignatureMethod XML\n");
        xmlFree(contextB64);
        testFinishedFailure();
        return;
    }

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        xmlFree(contextB64);
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferInitialize(&buf, 0);
    if(ret < 0) {
        testLog("Error: failed to initialize buffer\n");
        xmlFree(contextB64);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = params->readFunc(node, &buf);
    if(ret >= 0) {
        testLog("Error: read accepted a context string exceeding the max size\n");
        xmlFree(contextB64);
        xmlSecBufferFinalize(&buf);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFree(contextB64);
    xmlSecBufferFinalize(&buf);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformContextStringRead_invalid_base64(const xmlSecUnitTestContextStringParams* params) {
    char contextXml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    char xml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecBuffer buf;
    int ret;

    if(xmlSecUnitTestStartTest(params->label, "invalid base64 content in SignatureMethod") < 0) {
        return;
    }

    ret = xmlSecUnitTestBuildContextElementXml(XMLSEC_UNIT_TEST_CONTEXT_NS_URI,
        "QQ!Q", contextXml, sizeof(contextXml));
    if(ret < 0) {
        testLog("Error: failed to build context element XML\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecUnitTestBuildSignatureMethodXml(params->algorithm, contextXml, xml, sizeof(xml));
    if(ret < 0) {
        testLog("Error: failed to build SignatureMethod XML\n");
        testFinishedFailure();
        return;
    }

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferInitialize(&buf, 0);
    if(ret < 0) {
        testLog("Error: failed to initialize buffer\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = params->readFunc(node, &buf);
    if(ret >= 0) {
        testLog("Error: read accepted invalid base64 content\n");
        xmlSecBufferFinalize(&buf);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecBufferFinalize(&buf);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformContextStringRead_unexpected_first_child(const xmlSecUnitTestContextStringParams* params) {
    const char* extraXml = "<Extra xmlns=\"" XMLSEC_UNIT_TEST_DSIG_NS_URI "\">unexpected</Extra>";
    char xml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecBuffer buf;
    int ret;

    if(xmlSecUnitTestStartTest(params->label, "unexpected first child in SignatureMethod") < 0) {
        return;
    }

    ret = xmlSecUnitTestBuildSignatureMethodXml(params->algorithm, extraXml, xml, sizeof(xml));
    if(ret < 0) {
        testLog("Error: failed to build SignatureMethod XML\n");
        testFinishedFailure();
        return;
    }

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferInitialize(&buf, 0);
    if(ret < 0) {
        testLog("Error: failed to initialize buffer\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = params->readFunc(node, &buf);
    if(ret >= 0) {
        testLog("Error: read accepted an unexpected first child element\n");
        xmlSecBufferFinalize(&buf);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecBufferFinalize(&buf);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformContextStringRead_extra_child_after_context(const xmlSecUnitTestContextStringParams* params) {
    const char* extraXml = "<Extra xmlns=\"" XMLSEC_UNIT_TEST_DSIG_NS_URI "\">unexpected</Extra>";
    char contextXml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    char innerXml[2 * XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    char xml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecBuffer buf;
    int ret;

    if(xmlSecUnitTestStartTest(params->label, "extra child after context string in SignatureMethod") < 0) {
        return;
    }

    ret = xmlSecUnitTestBuildContextElementXml(XMLSEC_UNIT_TEST_CONTEXT_NS_URI,
        XMLSEC_UNIT_TEST_CONTEXT_B64, contextXml, sizeof(contextXml));
    if(ret < 0) {
        testLog("Error: failed to build context element XML\n");
        testFinishedFailure();
        return;
    }

    ret = snprintf(innerXml, sizeof(innerXml), "%s%s", contextXml, extraXml);
    if((ret < 0) || ((size_t)ret >= sizeof(innerXml))) {
        testLog("Error: failed to build SignatureMethod content XML\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecUnitTestBuildSignatureMethodXml(params->algorithm, innerXml, xml, sizeof(xml));
    if(ret < 0) {
        testLog("Error: failed to build SignatureMethod XML\n");
        testFinishedFailure();
        return;
    }

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferInitialize(&buf, 0);
    if(ret < 0) {
        testLog("Error: failed to initialize buffer\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = params->readFunc(node, &buf);
    if(ret >= 0) {
        testLog("Error: read accepted an extra child element after the context string\n");
        xmlSecBufferFinalize(&buf);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecBufferFinalize(&buf);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformContextStringRead_wrong_namespace(const xmlSecUnitTestContextStringParams* params) {
    char contextXml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    char xml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecBuffer buf;
    int ret;

    if(xmlSecUnitTestStartTest(params->label, "context string with wrong namespace") < 0) {
        return;
    }

    ret = xmlSecUnitTestBuildContextElementXml(XMLSEC_UNIT_TEST_WRONG_NS_URI,
        XMLSEC_UNIT_TEST_CONTEXT_B64, contextXml, sizeof(contextXml));
    if(ret < 0) {
        testLog("Error: failed to build context element XML\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecUnitTestBuildSignatureMethodXml(params->algorithm, contextXml, xml, sizeof(xml));
    if(ret < 0) {
        testLog("Error: failed to build SignatureMethod XML\n");
        testFinishedFailure();
        return;
    }

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferInitialize(&buf, 0);
    if(ret < 0) {
        testLog("Error: failed to initialize buffer\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = params->readFunc(node, &buf);
    if(ret >= 0) {
        testLog("Error: read accepted a context string element with a wrong namespace\n");
        xmlSecBufferFinalize(&buf);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecBufferFinalize(&buf);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformContextStringRead_object(const xmlSecUnitTestContextStringParams* params) {
    char contextXml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    char xml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlNodePtr signedInfo;
    xmlNodePtr signatureMethodNode;
    xmlSecBuffer buf;
    const xmlSecByte* data;
    int ret;

    if(xmlSecUnitTestStartTest(params->label, "valid context string in Object") < 0) {
        return;
    }

    ret = xmlSecUnitTestBuildContextElementXml(XMLSEC_UNIT_TEST_CONTEXT_NS_URI,
        XMLSEC_UNIT_TEST_CONTEXT_B64, contextXml, sizeof(contextXml));
    if(ret < 0) {
        testLog("Error: failed to build context element XML\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecUnitTestBuildObjectSignatureXml(params->algorithm, "", contextXml, xml, sizeof(xml));
    if(ret < 0) {
        testLog("Error: failed to build Signature XML\n");
        testFinishedFailure();
        return;
    }

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    /* locate the <SignatureMethod> element: Signature -> SignedInfo -> SignatureMethod */
    signedInfo = xmlSecGetNextElementNode(node->children);
    signatureMethodNode = (signedInfo != NULL) ? xmlSecGetNextElementNode(signedInfo->children) : NULL;
    if(signatureMethodNode == NULL) {
        testLog("Error: failed to locate the SignatureMethod node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferInitialize(&buf, 0);
    if(ret < 0) {
        testLog("Error: failed to initialize buffer\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = params->readFunc(signatureMethodNode, &buf);
    if(ret < 0) {
        testLog("Error: failed to read context string from Object\n");
        xmlSecBufferFinalize(&buf);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if(xmlSecBufferGetSize(&buf) != sizeof(g_unitTestContextBytes)) {
        testLog("Error: expected buffer size %u, got %u\n",
            (unsigned)sizeof(g_unitTestContextBytes), (unsigned)xmlSecBufferGetSize(&buf));
        xmlSecBufferFinalize(&buf);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    data = xmlSecBufferGetData(&buf);
    if((data == NULL) || (memcmp(data, g_unitTestContextBytes, sizeof(g_unitTestContextBytes)) != 0)) {
        testLog("Error: read context string does not match the expected value\n");
        xmlSecBufferFinalize(&buf);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecBufferFinalize(&buf);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformContextStringRead_object_exceeds_max(const xmlSecUnitTestContextStringParams* params) {
    char* contextB64 = NULL;
    char contextXml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    char xml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlNodePtr signedInfo;
    xmlNodePtr signatureMethodNode;
    xmlSecBuffer buf;
    int ret;

    if(xmlSecUnitTestStartTest(params->label, "Object context string exceeds max size") < 0) {
        return;
    }

    contextB64 = xmlSecUnitTestBuildBase64Payload(params->maxSize + 1);
    if(contextB64 == NULL) {
        testLog("Error: failed to build base64 payload\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecUnitTestBuildContextElementXml(XMLSEC_UNIT_TEST_CONTEXT_NS_URI,
        contextB64, contextXml, sizeof(contextXml));
    if(ret < 0) {
        testLog("Error: failed to build context element XML\n");
        xmlFree(contextB64);
        testFinishedFailure();
        return;
    }

    ret = xmlSecUnitTestBuildObjectSignatureXml(params->algorithm, "", contextXml, xml, sizeof(xml));
    if(ret < 0) {
        testLog("Error: failed to build Signature XML\n");
        xmlFree(contextB64);
        testFinishedFailure();
        return;
    }

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        xmlFree(contextB64);
        testFinishedFailure();
        return;
    }

    /* locate the <SignatureMethod> element: Signature -> SignedInfo -> SignatureMethod */
    signedInfo = xmlSecGetNextElementNode(node->children);
    signatureMethodNode = (signedInfo != NULL) ? xmlSecGetNextElementNode(signedInfo->children) : NULL;
    if(signatureMethodNode == NULL) {
        testLog("Error: failed to locate the SignatureMethod node\n");
        xmlFree(contextB64);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferInitialize(&buf, 0);
    if(ret < 0) {
        testLog("Error: failed to initialize buffer\n");
        xmlFree(contextB64);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = params->readFunc(signatureMethodNode, &buf);
    if(ret >= 0) {
        testLog("Error: read accepted a context string exceeding the max size\n");
        xmlFree(contextB64);
        xmlSecBufferFinalize(&buf);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFree(contextB64);
    xmlSecBufferFinalize(&buf);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformContextStringRead_both_method_and_object(const xmlSecUnitTestContextStringParams* params) {
    char contextXml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    char xml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlNodePtr signedInfo;
    xmlNodePtr signatureMethodNode;
    xmlSecBuffer buf;
    int ret;

    if(xmlSecUnitTestStartTest(params->label, "context strings in both SignatureMethod and Object") < 0) {
        return;
    }

    ret = xmlSecUnitTestBuildContextElementXml(XMLSEC_UNIT_TEST_CONTEXT_NS_URI,
        XMLSEC_UNIT_TEST_CONTEXT_B64, contextXml, sizeof(contextXml));
    if(ret < 0) {
        testLog("Error: failed to build context element XML\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecUnitTestBuildObjectSignatureXml(params->algorithm, contextXml, contextXml, xml, sizeof(xml));
    if(ret < 0) {
        testLog("Error: failed to build Signature XML\n");
        testFinishedFailure();
        return;
    }

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    /* locate the <SignatureMethod> element: Signature -> SignedInfo -> SignatureMethod */
    signedInfo = xmlSecGetNextElementNode(node->children);
    signatureMethodNode = (signedInfo != NULL) ? xmlSecGetNextElementNode(signedInfo->children) : NULL;
    if(signatureMethodNode == NULL) {
        testLog("Error: failed to locate the SignatureMethod node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferInitialize(&buf, 0);
    if(ret < 0) {
        testLog("Error: failed to initialize buffer\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = params->readFunc(signatureMethodNode, &buf);
    if(ret >= 0) {
        testLog("Error: read accepted context strings in both SignatureMethod and Object\n");
        xmlSecBufferFinalize(&buf);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecBufferFinalize(&buf);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformContextStringRead_non_empty_buffer(const xmlSecUnitTestContextStringParams* params) {
    static const xmlSecByte prefill[] = { 0x01 };
    char xml[XMLSEC_UNIT_TEST_XML_BUF_SIZE];
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecBuffer buf;
    int ret;

    if(xmlSecUnitTestStartTest(params->label, "non-empty result buffer") < 0) {
        return;
    }

    ret = xmlSecUnitTestBuildSignatureMethodXml(params->algorithm, "", xml, sizeof(xml));
    if(ret < 0) {
        testLog("Error: failed to build SignatureMethod XML\n");
        testFinishedFailure();
        return;
    }

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferInitialize(&buf, 0);
    if(ret < 0) {
        testLog("Error: failed to initialize buffer\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecBufferAppend(&buf, prefill, sizeof(prefill));
    if(ret < 0) {
        testLog("Error: failed to prefill buffer\n");
        xmlSecBufferFinalize(&buf);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = params->readFunc(node, &buf);
    if(ret >= 0) {
        testLog("Error: read accepted a non-empty result buffer\n");
        xmlSecBufferFinalize(&buf);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecBufferFinalize(&buf);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

#endif /* !XMLSEC_NO_MLDSA || !XMLSEC_NO_SLHDSA || !XMLSEC_NO_EDDSA */


#ifndef XMLSEC_NO_PBKDF2

/******************************************************************************
 * xmlSecTransformPbkdf2ParamsRead
 *****************************************************************************/
static void
test_xmlSecTransformPbkdf2ParamsRead_valid(void) {
    static const char xml[] =
        "<PBKDF2-params xmlns=\"http://www.w3.org/2009/xmlenc11#\">"
        "<Salt><Specified>AQIDBAUGBwg=</Specified></Salt>"
        "<IterationCount>1000</IterationCount>"
        "<KeyLength>32</KeyLength>"
        "<PRF Algorithm=\"http://www.w3.org/2009/xmlenc11#hmac-sha256\"/>"
        "</PBKDF2-params>";
    static const xmlChar* expectedHref = BAD_CAST "http://www.w3.org/2009/xmlenc11#hmac-sha256";
    static const xmlSecByte expectedSalt[] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecTransformPbkdf2Params params;
    int ret;

    testStart("PBKDF2 params read valid");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformPbkdf2ParamsInitialize(&params);
    if(ret < 0) {
        testLog("Error: xmlSecTransformPbkdf2ParamsInitialize failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformPbkdf2ParamsRead(&params, node);
    if(ret < 0) {
        testLog("Error: xmlSecTransformPbkdf2ParamsRead failed for a valid params node\n");
        xmlSecTransformPbkdf2ParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if((params.iterationCount != 1000) || (params.keyLength != 32)) {
        testLog("Error: unexpected iterationCount=%u / keyLength=%u\n",
                (unsigned int)params.iterationCount, (unsigned int)params.keyLength);
        xmlSecTransformPbkdf2ParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if((params.prfAlgorithmHref == NULL) ||
       (xmlStrcmp(params.prfAlgorithmHref, BAD_CAST expectedHref) != 0)) {
        testLog("Error: unexpected PRF algorithm href '%s'\n",
                (params.prfAlgorithmHref != NULL) ? (const char*)params.prfAlgorithmHref : "NULL");
        xmlSecTransformPbkdf2ParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if((xmlSecBufferGetSize(&(params.salt)) != sizeof(expectedSalt)) ||
       (params.salt.data == NULL) ||
       (memcmp(params.salt.data, expectedSalt, sizeof(expectedSalt)) != 0)) {
        testLog("Error: unexpected salt content\n");
        xmlSecTransformPbkdf2ParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecTransformPbkdf2ParamsFinalize(&params);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformPbkdf2ParamsRead_prf_with_child_fails(void) {
    /* PRF algorithm parameters are not supported: the PRF node must have no children */
    static const char xml[] =
        "<PBKDF2-params xmlns=\"http://www.w3.org/2009/xmlenc11#\">"
        "<Salt><Specified>AQIDBAUG</Specified></Salt>"
        "<IterationCount>1000</IterationCount>"
        "<KeyLength>32</KeyLength>"
        "<PRF Algorithm=\"http://www.w3.org/2009/xmlenc11#hmac-sha256\">"
        "<Parameters>00112233</Parameters>"
        "</PRF>"
        "</PBKDF2-params>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecTransformPbkdf2Params params;
    int ret;

    testStart("PBKDF2 params read PRF with a child element is rejected");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformPbkdf2ParamsInitialize(&params);
    if(ret < 0) {
        testLog("Error: xmlSecTransformPbkdf2ParamsInitialize failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformPbkdf2ParamsRead(&params, node);
    if(ret >= 0) {
        testLog("Error: xmlSecTransformPbkdf2ParamsRead accepted a PRF node with a child element\n");
        xmlSecTransformPbkdf2ParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecTransformPbkdf2ParamsFinalize(&params);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformPbkdf2ParamsRead_prf_missing_algorithm_fails(void) {
    static const char xml[] =
        "<PBKDF2-params xmlns=\"http://www.w3.org/2009/xmlenc11#\">"
        "<Salt><Specified>AQIDBAUG</Specified></Salt>"
        "<IterationCount>1000</IterationCount>"
        "<KeyLength>32</KeyLength>"
        "<PRF/>"
        "</PBKDF2-params>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecTransformPbkdf2Params params;
    int ret;

    testStart("PBKDF2 params read PRF without the Algorithm attribute is rejected");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformPbkdf2ParamsInitialize(&params);
    if(ret < 0) {
        testLog("Error: xmlSecTransformPbkdf2ParamsInitialize failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformPbkdf2ParamsRead(&params, node);
    if(ret >= 0) {
        testLog("Error: xmlSecTransformPbkdf2ParamsRead accepted a PRF node without the Algorithm attribute\n");
        xmlSecTransformPbkdf2ParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecTransformPbkdf2ParamsFinalize(&params);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformPbkdf2ParamsRead_missing_salt_fails(void) {
    static const char xml[] =
        "<PBKDF2-params xmlns=\"http://www.w3.org/2009/xmlenc11#\">"
        "<IterationCount>1000</IterationCount>"
        "<KeyLength>32</KeyLength>"
        "<PRF Algorithm=\"http://www.w3.org/2009/xmlenc11#hmac-sha256\"/>"
        "</PBKDF2-params>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecTransformPbkdf2Params params;
    int ret;

    testStart("PBKDF2 params read missing Salt is rejected");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformPbkdf2ParamsInitialize(&params);
    if(ret < 0) {
        testLog("Error: xmlSecTransformPbkdf2ParamsInitialize failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformPbkdf2ParamsRead(&params, node);
    if(ret >= 0) {
        testLog("Error: xmlSecTransformPbkdf2ParamsRead accepted a node without the Salt element\n");
        xmlSecTransformPbkdf2ParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecTransformPbkdf2ParamsFinalize(&params);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformPbkdf2ParamsRead_empty_salt_fails(void) {
    static const char xml[] =
        "<PBKDF2-params xmlns=\"http://www.w3.org/2009/xmlenc11#\">"
        "<Salt><Specified></Specified></Salt>"
        "<IterationCount>1000</IterationCount>"
        "<KeyLength>32</KeyLength>"
        "<PRF Algorithm=\"http://www.w3.org/2009/xmlenc11#hmac-sha256\"/>"
        "</PBKDF2-params>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecTransformPbkdf2Params params;
    int ret;

    testStart("PBKDF2 params read empty Salt is rejected");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformPbkdf2ParamsInitialize(&params);
    if(ret < 0) {
        testLog("Error: xmlSecTransformPbkdf2ParamsInitialize failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformPbkdf2ParamsRead(&params, node);
    if(ret >= 0) {
        testLog("Error: xmlSecTransformPbkdf2ParamsRead accepted an empty Salt\n");
        xmlSecTransformPbkdf2ParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecTransformPbkdf2ParamsFinalize(&params);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformPbkdf2ParamsRead_iteration_count_zero_fails(void) {
    static const char xml[] =
        "<PBKDF2-params xmlns=\"http://www.w3.org/2009/xmlenc11#\">"
        "<Salt><Specified>AQIDBAUG</Specified></Salt>"
        "<IterationCount>0</IterationCount>"
        "<KeyLength>32</KeyLength>"
        "<PRF Algorithm=\"http://www.w3.org/2009/xmlenc11#hmac-sha256\"/>"
        "</PBKDF2-params>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecTransformPbkdf2Params params;
    int ret;

    testStart("PBKDF2 params read zero iteration count is rejected");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformPbkdf2ParamsInitialize(&params);
    if(ret < 0) {
        testLog("Error: xmlSecTransformPbkdf2ParamsInitialize failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformPbkdf2ParamsRead(&params, node);
    if(ret >= 0) {
        testLog("Error: xmlSecTransformPbkdf2ParamsRead accepted a zero iteration count\n");
        xmlSecTransformPbkdf2ParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecTransformPbkdf2ParamsFinalize(&params);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformPbkdf2ParamsRead_iteration_count_too_big_fails(void) {
    /* build the input from XMLSEC_PBKDF2_MAX_ITERATIONS so the test stays
     * valid in builds that override the default limit */
    char xmlInputBuf[512];
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecTransformPbkdf2Params params;
    int ret;

    testStart("PBKDF2 params read too big iteration count is rejected");

    snprintf(xmlInputBuf, sizeof(xmlInputBuf),
        "<PBKDF2-params xmlns=\"http://www.w3.org/2009/xmlenc11#\">"
        "<Salt><Specified>AQIDBAUG</Specified></Salt>"
        "<IterationCount>%llu</IterationCount>"
        "<KeyLength>32</KeyLength>"
        "<PRF Algorithm=\"http://www.w3.org/2009/xmlenc11#hmac-sha256\"/>"
        "</PBKDF2-params>",
        (unsigned long long)(XMLSEC_PBKDF2_MAX_ITERATIONS + 1));

    node = xmlSecUnitTestParseNode(xmlInputBuf, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformPbkdf2ParamsInitialize(&params);
    if(ret < 0) {
        testLog("Error: xmlSecTransformPbkdf2ParamsInitialize failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformPbkdf2ParamsRead(&params, node);
    if(ret >= 0) {
        testLog("Error: xmlSecTransformPbkdf2ParamsRead accepted an iteration count above XMLSEC_PBKDF2_MAX_ITERATIONS\n");
        xmlSecTransformPbkdf2ParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecTransformPbkdf2ParamsFinalize(&params);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformPbkdf2ParamsRead_key_length_too_big_fails(void) {
    /* build the input from XMLSEC_PBKDF2_MAX_KEY_LENGTH so the test stays
     * valid in builds that override the default limit */
    char xmlInputBuf[512];
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecTransformPbkdf2Params params;
    int ret;

    testStart("PBKDF2 params read too big key length is rejected");

    snprintf(xmlInputBuf, sizeof(xmlInputBuf),
        "<PBKDF2-params xmlns=\"http://www.w3.org/2009/xmlenc11#\">"
        "<Salt><Specified>AQIDBAUG</Specified></Salt>"
        "<IterationCount>1000</IterationCount>"
        "<KeyLength>%llu</KeyLength>"
        "<PRF Algorithm=\"http://www.w3.org/2009/xmlenc11#hmac-sha256\"/>"
        "</PBKDF2-params>",
        (unsigned long long)(XMLSEC_PBKDF2_MAX_KEY_LENGTH + 1));

    node = xmlSecUnitTestParseNode(xmlInputBuf, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformPbkdf2ParamsInitialize(&params);
    if(ret < 0) {
        testLog("Error: xmlSecTransformPbkdf2ParamsInitialize failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformPbkdf2ParamsRead(&params, node);
    if(ret >= 0) {
        testLog("Error: xmlSecTransformPbkdf2ParamsRead accepted a key length above XMLSEC_PBKDF2_MAX_KEY_LENGTH\n");
        xmlSecTransformPbkdf2ParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecTransformPbkdf2ParamsFinalize(&params);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformPbkdf2ParamsRead_salt_too_big_fails(void) {
    static const char xml[] =
        "<PBKDF2-params xmlns=\"http://www.w3.org/2009/xmlenc11#\">"
        "<Salt><Specified>AQIDBAUGBwg=</Specified></Salt>"
        "<IterationCount>1000</IterationCount>"
        "<KeyLength>32</KeyLength>"
        "<PRF Algorithm=\"http://www.w3.org/2009/xmlenc11#hmac-sha256\"/>"
        "</PBKDF2-params>";
    /* big enough for the base64 form of a few bytes more than the salt limit */
    static char salt[8192];
    xmlNodePtr saltNode;
    xmlNodePtr specifiedNode;
    size_t saltBytes;
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecTransformPbkdf2Params params;
    int ret;

    testStart("PBKDF2 params read salt above the limit is rejected");

    /* a whole number of 3 byte groups just above the limit */
    saltBytes = ((XMLSEC_PBKDF2_MAX_SALT_LENGTH / 3) + 1) * 3;
    if(xmlSecUnitTestBuildBase64Zeros(salt, sizeof(salt), saltBytes) < 0) {
        testLog("Error: failed to build the oversized salt\n");
        testFinishedFailure();
        return;
    }

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }
    saltNode = xmlSecUnitTestFindChildElement(node, xmlSecNodePbkdf2Salt, xmlSecEnc11Ns);
    specifiedNode = (saltNode != NULL) ?
        xmlSecUnitTestFindChildElement(saltNode, xmlSecNodePbkdf2SaltSpecified, xmlSecEnc11Ns) : NULL;
    if(specifiedNode == NULL) {
        testLog("Error: failed to find the Salt/Specified node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlNodeSetContent(specifiedNode, BAD_CAST salt);

    ret = xmlSecTransformPbkdf2ParamsInitialize(&params);
    if(ret < 0) {
        testLog("Error: xmlSecTransformPbkdf2ParamsInitialize failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformPbkdf2ParamsRead(&params, node);
    if(ret >= 0) {
        testLog("Error: xmlSecTransformPbkdf2ParamsRead accepted a " XMLSEC_SIZE_FMT " bytes salt\n",
                saltBytes);
        xmlSecTransformPbkdf2ParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecTransformPbkdf2ParamsFinalize(&params);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformPbkdf2ParamsRead_salt_at_limit_ok(void) {
    static const char xml[] =
        "<PBKDF2-params xmlns=\"http://www.w3.org/2009/xmlenc11#\">"
        "<Salt><Specified>AQIDBAUGBwg=</Specified></Salt>"
        "<IterationCount>1000</IterationCount>"
        "<KeyLength>32</KeyLength>"
        "<PRF Algorithm=\"http://www.w3.org/2009/xmlenc11#hmac-sha256\"/>"
        "</PBKDF2-params>";
    static char salt[8192];
    xmlNodePtr saltNode;
    xmlNodePtr specifiedNode;
    size_t saltBytes;
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecTransformPbkdf2Params params;
    int ret;

    testStart("PBKDF2 params read salt at the limit is accepted");

    /* the largest whole number of 3 byte groups not exceeding the limit */
    saltBytes = (XMLSEC_PBKDF2_MAX_SALT_LENGTH / 3) * 3;
    if(xmlSecUnitTestBuildBase64Zeros(salt, sizeof(salt), saltBytes) < 0) {
        testLog("Error: failed to build the salt\n");
        testFinishedFailure();
        return;
    }

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }
    saltNode = xmlSecUnitTestFindChildElement(node, xmlSecNodePbkdf2Salt, xmlSecEnc11Ns);
    specifiedNode = (saltNode != NULL) ?
        xmlSecUnitTestFindChildElement(saltNode, xmlSecNodePbkdf2SaltSpecified, xmlSecEnc11Ns) : NULL;
    if(specifiedNode == NULL) {
        testLog("Error: failed to find the Salt/Specified node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlNodeSetContent(specifiedNode, BAD_CAST salt);

    ret = xmlSecTransformPbkdf2ParamsInitialize(&params);
    if(ret < 0) {
        testLog("Error: xmlSecTransformPbkdf2ParamsInitialize failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformPbkdf2ParamsRead(&params, node);
    if((ret < 0) || (xmlSecBufferGetSize(&(params.salt)) != saltBytes)) {
        testLog("Error: xmlSecTransformPbkdf2ParamsRead rejected a " XMLSEC_SIZE_FMT " bytes salt (ret=%d)\n",
                saltBytes, ret);
        xmlSecTransformPbkdf2ParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecTransformPbkdf2ParamsFinalize(&params);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformPbkdf2ParamsRead_unexpected_trailing_node_fails(void) {
    static const char xml[] =
        "<PBKDF2-params xmlns=\"http://www.w3.org/2009/xmlenc11#\">"
        "<Salt><Specified>AQIDBAUG</Specified></Salt>"
        "<IterationCount>1000</IterationCount>"
        "<KeyLength>32</KeyLength>"
        "<PRF Algorithm=\"http://www.w3.org/2009/xmlenc11#hmac-sha256\"/>"
        "<Nonce>01020304</Nonce>"
        "</PBKDF2-params>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecTransformPbkdf2Params params;
    int ret;

    testStart("PBKDF2 params read unexpected node after PRF is rejected");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformPbkdf2ParamsInitialize(&params);
    if(ret < 0) {
        testLog("Error: xmlSecTransformPbkdf2ParamsInitialize failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformPbkdf2ParamsRead(&params, node);
    if(ret >= 0) {
        testLog("Error: xmlSecTransformPbkdf2ParamsRead accepted an unexpected node after the PRF element\n");
        xmlSecTransformPbkdf2ParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecTransformPbkdf2ParamsFinalize(&params);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

#endif /* XMLSEC_NO_PBKDF2 */


#ifndef XMLSEC_NO_HKDF

/******************************************************************************
 * xmlSecTransformHkdfParamsRead
 *****************************************************************************/
static void
test_xmlSecTransformHkdfParamsRead_valid_prf_only(void) {
    static const char xml[] =
        "<HKDFParams xmlns=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<PRF Algorithm=\"http://www.w3.org/2021/04/xmldsig-more#hmac-sha256\"/>"
        "</HKDFParams>";
    static const xmlChar* expectedHref = BAD_CAST "http://www.w3.org/2021/04/xmldsig-more#hmac-sha256";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecTransformHkdfParams params;
    int ret;

    testStart("HKDF params read valid (PRF only)");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformHkdfParamsInitialize(&params);
    if(ret < 0) {
        testLog("Error: xmlSecTransformHkdfParamsInitialize failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformHkdfParamsRead(&params, node);
    if(ret < 0) {
        testLog("Error: xmlSecTransformHkdfParamsRead failed for a valid params node\n");
        xmlSecTransformHkdfParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if((params.prfAlgorithmHref == NULL) ||
       (xmlStrcmp(params.prfAlgorithmHref, BAD_CAST expectedHref) != 0)) {
        testLog("Error: unexpected PRF algorithm href '%s'\n",
                (params.prfAlgorithmHref != NULL) ? (const char*)params.prfAlgorithmHref : "NULL");
        xmlSecTransformHkdfParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if((params.keyLength != 0) ||
       (xmlSecBufferGetSize(&(params.salt)) != 0) ||
       (xmlSecBufferGetSize(&(params.info)) != 0)) {
        testLog("Error: unexpected optional params (keyLength=%u, salt size=%u, info size=%u)\n",
                (unsigned int)params.keyLength,
                (unsigned int)xmlSecBufferGetSize(&(params.salt)),
                (unsigned int)xmlSecBufferGetSize(&(params.info)));
        xmlSecTransformHkdfParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecTransformHkdfParamsFinalize(&params);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformHkdfParamsRead_valid_all(void) {
    static const char xml[] =
        "<HKDFParams xmlns=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<PRF Algorithm=\"http://www.w3.org/2021/04/xmldsig-more#hmac-sha256\"/>"
        "<Salt>AQID</Salt>"
        "<Info>BQY=</Info>"
        "<KeyLength>64</KeyLength>"
        "</HKDFParams>";
    static const xmlChar* expectedHref = BAD_CAST "http://www.w3.org/2021/04/xmldsig-more#hmac-sha256";
    static const xmlSecByte expectedSalt[] = {0x01, 0x02, 0x03};
    static const xmlSecByte expectedInfo[] = {0x05, 0x06};
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecTransformHkdfParams params;
    int ret;

    testStart("HKDF params read valid (all elements)");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformHkdfParamsInitialize(&params);
    if(ret < 0) {
        testLog("Error: xmlSecTransformHkdfParamsInitialize failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformHkdfParamsRead(&params, node);
    if(ret < 0) {
        testLog("Error: xmlSecTransformHkdfParamsRead failed for a valid params node\n");
        xmlSecTransformHkdfParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if((params.prfAlgorithmHref == NULL) ||
       (xmlStrcmp(params.prfAlgorithmHref, BAD_CAST expectedHref) != 0)) {
        testLog("Error: unexpected PRF algorithm href '%s'\n",
                (params.prfAlgorithmHref != NULL) ? (const char*)params.prfAlgorithmHref : "NULL");
        xmlSecTransformHkdfParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(params.keyLength != 64) {
        testLog("Error: unexpected keyLength=%u\n", (unsigned int)params.keyLength);
        xmlSecTransformHkdfParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if((xmlSecBufferGetSize(&(params.salt)) != sizeof(expectedSalt)) ||
       (params.salt.data == NULL) ||
       (memcmp(params.salt.data, expectedSalt, sizeof(expectedSalt)) != 0)) {
        testLog("Error: unexpected salt content\n");
        xmlSecTransformHkdfParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if((xmlSecBufferGetSize(&(params.info)) != sizeof(expectedInfo)) ||
       (params.info.data == NULL) ||
       (memcmp(params.info.data, expectedInfo, sizeof(expectedInfo)) != 0)) {
        testLog("Error: unexpected info content\n");
        xmlSecTransformHkdfParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecTransformHkdfParamsFinalize(&params);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformHkdfParamsRead_prf_with_child_fails(void) {
    /* PRF algorithm parameters are not supported: the PRF node must have no children */
    static const char xml[] =
        "<HKDFParams xmlns=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<PRF Algorithm=\"http://www.w3.org/2021/04/xmldsig-more#hmac-sha256\">"
        "<Parameters>00112233</Parameters>"
        "</PRF>"
        "</HKDFParams>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecTransformHkdfParams params;
    int ret;

    testStart("HKDF params read PRF with a child element is rejected");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformHkdfParamsInitialize(&params);
    if(ret < 0) {
        testLog("Error: xmlSecTransformHkdfParamsInitialize failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformHkdfParamsRead(&params, node);
    if(ret >= 0) {
        testLog("Error: xmlSecTransformHkdfParamsRead accepted a PRF node with a child element\n");
        xmlSecTransformHkdfParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecTransformHkdfParamsFinalize(&params);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformHkdfParamsRead_prf_missing_algorithm_fails(void) {
    static const char xml[] =
        "<HKDFParams xmlns=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<PRF/>"
        "</HKDFParams>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecTransformHkdfParams params;
    int ret;

    testStart("HKDF params read PRF without the Algorithm attribute is rejected");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformHkdfParamsInitialize(&params);
    if(ret < 0) {
        testLog("Error: xmlSecTransformHkdfParamsInitialize failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformHkdfParamsRead(&params, node);
    if(ret >= 0) {
        testLog("Error: xmlSecTransformHkdfParamsRead accepted a PRF node without the Algorithm attribute\n");
        xmlSecTransformHkdfParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecTransformHkdfParamsFinalize(&params);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformHkdfParamsRead_missing_prf_fails(void) {
    static const char xml[] =
        "<HKDFParams xmlns=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<Salt>AQID</Salt>"
        "</HKDFParams>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecTransformHkdfParams params;
    int ret;

    testStart("HKDF params read missing PRF is rejected");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformHkdfParamsInitialize(&params);
    if(ret < 0) {
        testLog("Error: xmlSecTransformHkdfParamsInitialize failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformHkdfParamsRead(&params, node);
    if(ret >= 0) {
        testLog("Error: xmlSecTransformHkdfParamsRead accepted a node without the PRF element\n");
        xmlSecTransformHkdfParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecTransformHkdfParamsFinalize(&params);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformHkdfParamsRead_key_length_zero_fails(void) {
    static const char xml[] =
        "<HKDFParams xmlns=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<PRF Algorithm=\"http://www.w3.org/2021/04/xmldsig-more#hmac-sha256\"/>"
        "<KeyLength>0</KeyLength>"
        "</HKDFParams>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecTransformHkdfParams params;
    int ret;

    testStart("HKDF params read zero key length is rejected");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformHkdfParamsInitialize(&params);
    if(ret < 0) {
        testLog("Error: xmlSecTransformHkdfParamsInitialize failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformHkdfParamsRead(&params, node);
    if(ret >= 0) {
        testLog("Error: xmlSecTransformHkdfParamsRead accepted a zero key length\n");
        xmlSecTransformHkdfParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecTransformHkdfParamsFinalize(&params);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformHkdfParamsRead_key_length_too_big_fails(void) {
    /* build the input from XMLSEC_HKDF_MAX_KEY_LENGTH so the test stays
     * valid in builds that override the default limit */
    char xmlInputBuf[512];
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecTransformHkdfParams params;
    int ret;

    testStart("HKDF params read too big key length is rejected");

    snprintf(xmlInputBuf, sizeof(xmlInputBuf),
        "<HKDFParams xmlns=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<PRF Algorithm=\"http://www.w3.org/2021/04/xmldsig-more#hmac-sha256\"/>"
        "<KeyLength>%llu</KeyLength>"
        "</HKDFParams>",
        (unsigned long long)(XMLSEC_HKDF_MAX_KEY_LENGTH + 1));

    node = xmlSecUnitTestParseNode(xmlInputBuf, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformHkdfParamsInitialize(&params);
    if(ret < 0) {
        testLog("Error: xmlSecTransformHkdfParamsInitialize failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformHkdfParamsRead(&params, node);
    if(ret >= 0) {
        testLog("Error: xmlSecTransformHkdfParamsRead accepted a key length above XMLSEC_HKDF_MAX_KEY_LENGTH\n");
        xmlSecTransformHkdfParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecTransformHkdfParamsFinalize(&params);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformHkdfParamsRead_salt_too_big_fails(void) {
    static const char xml[] =
        "<HKDFParams xmlns=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<PRF Algorithm=\"http://www.w3.org/2021/04/xmldsig-more#hmac-sha256\"/>"
        "<Salt>AQID</Salt>"
        "</HKDFParams>";
    /* big enough for the base64 form of a few bytes more than the salt limit */
    static char salt[8192];
    size_t saltBytes;
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlNodePtr saltNode;
    xmlSecTransformHkdfParams params;
    int ret;

    testStart("HKDF params read salt above the limit is rejected");

    /* a whole number of 3 byte groups just above the limit */
    saltBytes = ((XMLSEC_HKDF_MAX_SALT_LENGTH / 3) + 1) * 3;
    if(xmlSecUnitTestBuildBase64Zeros(salt, sizeof(salt), saltBytes) < 0) {
        testLog("Error: failed to build the oversized salt\n");
        testFinishedFailure();
        return;
    }

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }
    saltNode = xmlSecUnitTestFindChildElement(node, xmlSecNodeHkdfSalt, xmlSecDSig2021MoreNs);
    if(saltNode == NULL) {
        testLog("Error: failed to find the Salt node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlNodeSetContent(saltNode, BAD_CAST salt);

    ret = xmlSecTransformHkdfParamsInitialize(&params);
    if(ret < 0) {
        testLog("Error: xmlSecTransformHkdfParamsInitialize failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformHkdfParamsRead(&params, node);
    if(ret >= 0) {
        testLog("Error: xmlSecTransformHkdfParamsRead accepted a " XMLSEC_SIZE_FMT " bytes salt\n", saltBytes);
        xmlSecTransformHkdfParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecTransformHkdfParamsFinalize(&params);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformHkdfParamsRead_info_too_big_fails(void) {
    static const char xml[] =
        "<HKDFParams xmlns=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<PRF Algorithm=\"http://www.w3.org/2021/04/xmldsig-more#hmac-sha256\"/>"
        "<Info>AQID</Info>"
        "</HKDFParams>";
    static char info[8192];
    size_t infoBytes;
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlNodePtr infoNode;
    xmlSecTransformHkdfParams params;
    int ret;

    testStart("HKDF params read info above the limit is rejected");

    infoBytes = ((XMLSEC_HKDF_MAX_INFO_LENGTH / 3) + 1) * 3;
    if(xmlSecUnitTestBuildBase64Zeros(info, sizeof(info), infoBytes) < 0) {
        testLog("Error: failed to build the oversized info\n");
        testFinishedFailure();
        return;
    }

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }
    infoNode = xmlSecUnitTestFindChildElement(node, xmlSecNodeHkdfInfo, xmlSecDSig2021MoreNs);
    if(infoNode == NULL) {
        testLog("Error: failed to find the Info node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlNodeSetContent(infoNode, BAD_CAST info);

    ret = xmlSecTransformHkdfParamsInitialize(&params);
    if(ret < 0) {
        testLog("Error: xmlSecTransformHkdfParamsInitialize failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformHkdfParamsRead(&params, node);
    if(ret >= 0) {
        testLog("Error: xmlSecTransformHkdfParamsRead accepted a " XMLSEC_SIZE_FMT " bytes info\n", infoBytes);
        xmlSecTransformHkdfParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecTransformHkdfParamsFinalize(&params);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecTransformHkdfParamsRead_unexpected_trailing_node_fails(void) {
    static const char xml[] =
        "<HKDFParams xmlns=\"http://www.w3.org/2021/04/xmldsig-more#\">"
        "<PRF Algorithm=\"http://www.w3.org/2021/04/xmldsig-more#hmac-sha256\"/>"
        "<Nonce>01020304</Nonce>"
        "</HKDFParams>";
    xmlDocPtr doc = NULL;
    xmlNodePtr node;
    xmlSecTransformHkdfParams params;
    int ret;

    testStart("HKDF params read unexpected node after PRF is rejected");

    node = xmlSecUnitTestParseNode(xml, &doc);
    if(node == NULL) {
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformHkdfParamsInitialize(&params);
    if(ret < 0) {
        testLog("Error: xmlSecTransformHkdfParamsInitialize failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformHkdfParamsRead(&params, node);
    if(ret >= 0) {
        testLog("Error: xmlSecTransformHkdfParamsRead accepted an unexpected node after the PRF element\n");
        xmlSecTransformHkdfParamsFinalize(&params);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecTransformHkdfParamsFinalize(&params);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

#endif /* XMLSEC_NO_HKDF */


int
test_transform_helpers(void) {
    int success = 1;

#ifndef XMLSEC_NO_CHACHA20
    testGroupStart("transform helpers");

    test_xmlSecTransformChaCha20ParamsRead_missing_nonce();
    test_xmlSecTransformChaCha20ParamsRead_missing_counter();
    test_xmlSecTransformChaCha20ParamsWrite_roundtrip();
    test_xmlSecTransformChaCha20ParamsRead_invalid_nonce_hex_odd_length();
    test_xmlSecTransformChaCha20ParamsRead_invalid_nonce_hex_non_hex_chars();
    test_xmlSecTransformChaCha20ParamsRead_invalid_nonce_size();
    test_xmlSecTransformChaCha20ParamsRead_invalid_counter_size();
    test_xmlSecTransformChaCha20ParamsRead_unexpected_extra_child();
    test_xmlSecTransformChaCha20ParamsRead_counter_before_nonce();
    test_xmlSecTransformChaCha20Poly1305ParamsRead_missing_nonce();
    test_xmlSecTransformChaCha20Poly1305ParamsWrite_roundtrip();
    test_xmlSecTransformChaCha20Poly1305ParamsRead_aad();
    test_xmlSecTransformChaCha20Poly1305ParamsRead_invalid_nonce_hex_odd_length();
    test_xmlSecTransformChaCha20Poly1305ParamsRead_invalid_nonce_size();
    test_xmlSecTransformChaCha20Poly1305ParamsRead_unexpected_extra_child();
    test_xmlSecTransformChaCha20Poly1305ParamsRead_aad_before_nonce();

    if(testGroupFinished() != 1) { success = 0; }
#endif /* XMLSEC_NO_CHACHA20 */

#ifndef XMLSEC_NO_HMAC
    testGroupStart("xmlSecTransformHmac helpers");

    test_xmlSecTransformHmacWriteOutput_empty_full_bytes();
    test_xmlSecTransformHmacWriteOutput_empty_partial_bytes();
    test_xmlSecTransformHmacWriteOutput_prefilled_partial_bytes();
    test_xmlSecTransformHmacWriteOutput_prefilled_full_bytes();
    test_xmlSecTransformHmacWriteOutput_requested_size_above_buffer_errors();
    test_xmlSecTransformHmacVerify_full_bytes_match();
    test_xmlSecTransformHmacVerify_full_bytes_mismatch();
    test_xmlSecTransformHmacVerify_partial_bytes_match_masked_low_bits();
    test_xmlSecTransformHmacVerify_partial_bytes_non_zero_trailing_bits_rejected();
    test_xmlSecTransformHmacVerify_partial_bytes_mismatch();
    test_xmlSecTransformHmacVerify_size_mismatch();
    test_xmlSecTransformHmacVerify_requested_size_above_buffer_errors();
    test_xmlSecTransformHmacReadOutputBitsSize_no_child_uses_default();
    test_xmlSecTransformHmacReadOutputBitsSize_valid();
    test_xmlSecTransformHmacReadOutputBitsSize_below_min();
    test_xmlSecTransformHmacReadOutputBitsSize_above_max();
    test_xmlSecTransformHmacReadOutputBitsSize_unexpected_sibling();
    test_xmlSecTransformHmacReadOutputBitsSize_rejected_value_does_not_update_res();
    test_xmlSecTransformHmacReadOutputBitsSize_zero_default_is_sentinel();
    test_xmlSecTransformHmacSetMinOutputBitsSize_caps_value();

    if(testGroupFinished() != 1) { success = 0; }
#endif /* XMLSEC_NO_HMAC */

#if !defined(XMLSEC_NO_MLDSA) || !defined(XMLSEC_NO_SLHDSA) || !defined(XMLSEC_NO_EDDSA)
#ifndef XMLSEC_NO_MLDSA
    {
        const xmlSecUnitTestContextStringParams mldsaParams = {
            "ML-DSA",
            "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44",
            XMLSEC_MLDSA_MAX_SIZE,
            xmlSecTransformMLDSAReadContextString
        };

        testGroupStart("xmlSecTransformMLDSAReadContextString");

        test_xmlSecTransformContextStringRead_null_node(&mldsaParams);
        test_xmlSecTransformContextStringRead_null_buffer(&mldsaParams);
        test_xmlSecTransformContextStringRead_no_context(&mldsaParams);
        test_xmlSecTransformContextStringRead_signature_method(&mldsaParams);
        test_xmlSecTransformContextStringRead_signature_method_max_size(&mldsaParams);
        test_xmlSecTransformContextStringRead_signature_method_exceeds_max(&mldsaParams);
        test_xmlSecTransformContextStringRead_invalid_base64(&mldsaParams);
        test_xmlSecTransformContextStringRead_unexpected_first_child(&mldsaParams);
        test_xmlSecTransformContextStringRead_extra_child_after_context(&mldsaParams);
        test_xmlSecTransformContextStringRead_wrong_namespace(&mldsaParams);
        test_xmlSecTransformContextStringRead_object(&mldsaParams);
        test_xmlSecTransformContextStringRead_object_exceeds_max(&mldsaParams);
        test_xmlSecTransformContextStringRead_both_method_and_object(&mldsaParams);
        test_xmlSecTransformContextStringRead_non_empty_buffer(&mldsaParams);

        if(testGroupFinished() != 1) { success = 0; }
    }
#endif /* XMLSEC_NO_MLDSA */

#ifndef XMLSEC_NO_SLHDSA
    {
        const xmlSecUnitTestContextStringParams slhdsaParams = {
            "SLH-DSA",
            "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s",
            XMLSEC_SLHDSA_MAX_SIZE,
            xmlSecTransformSLHDSAReadContextString
        };

        testGroupStart("xmlSecTransformSLHDSAReadContextString");

        test_xmlSecTransformContextStringRead_null_node(&slhdsaParams);
        test_xmlSecTransformContextStringRead_null_buffer(&slhdsaParams);
        test_xmlSecTransformContextStringRead_no_context(&slhdsaParams);
        test_xmlSecTransformContextStringRead_signature_method(&slhdsaParams);
        test_xmlSecTransformContextStringRead_signature_method_max_size(&slhdsaParams);
        test_xmlSecTransformContextStringRead_signature_method_exceeds_max(&slhdsaParams);
        test_xmlSecTransformContextStringRead_invalid_base64(&slhdsaParams);
        test_xmlSecTransformContextStringRead_unexpected_first_child(&slhdsaParams);
        test_xmlSecTransformContextStringRead_extra_child_after_context(&slhdsaParams);
        test_xmlSecTransformContextStringRead_wrong_namespace(&slhdsaParams);
        test_xmlSecTransformContextStringRead_object(&slhdsaParams);
        test_xmlSecTransformContextStringRead_object_exceeds_max(&slhdsaParams);
        test_xmlSecTransformContextStringRead_both_method_and_object(&slhdsaParams);
        test_xmlSecTransformContextStringRead_non_empty_buffer(&slhdsaParams);

        if(testGroupFinished() != 1) { success = 0; }
    }
#endif /* XMLSEC_NO_SLHDSA */

#ifndef XMLSEC_NO_EDDSA
    {
        const xmlSecUnitTestContextStringParams eddsaParams = {
            "EdDSA",
            "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519ctx",
            XMLSEC_EDDSA_MAX_SIZE,
            xmlSecTransformEdDSAReadContextString
        };

        testGroupStart("xmlSecTransformEdDSAReadContextString");

        test_xmlSecTransformContextStringRead_null_node(&eddsaParams);
        test_xmlSecTransformContextStringRead_null_buffer(&eddsaParams);
        test_xmlSecTransformContextStringRead_no_context(&eddsaParams);
        test_xmlSecTransformContextStringRead_signature_method(&eddsaParams);
        test_xmlSecTransformContextStringRead_signature_method_max_size(&eddsaParams);
        test_xmlSecTransformContextStringRead_signature_method_exceeds_max(&eddsaParams);
        test_xmlSecTransformContextStringRead_invalid_base64(&eddsaParams);
        test_xmlSecTransformContextStringRead_unexpected_first_child(&eddsaParams);
        test_xmlSecTransformContextStringRead_extra_child_after_context(&eddsaParams);
        test_xmlSecTransformContextStringRead_wrong_namespace(&eddsaParams);
        test_xmlSecTransformContextStringRead_object(&eddsaParams);
        test_xmlSecTransformContextStringRead_object_exceeds_max(&eddsaParams);
        test_xmlSecTransformContextStringRead_both_method_and_object(&eddsaParams);
        test_xmlSecTransformContextStringRead_non_empty_buffer(&eddsaParams);

        if(testGroupFinished() != 1) { success = 0; }
    }
#endif /* XMLSEC_NO_EDDSA */
#endif /* !XMLSEC_NO_MLDSA || !XMLSEC_NO_SLHDSA || !XMLSEC_NO_EDDSA */

#ifndef XMLSEC_NO_PBKDF2
    testGroupStart("xmlSecTransformPbkdf2ParamsRead");

    test_xmlSecTransformPbkdf2ParamsRead_valid();
    test_xmlSecTransformPbkdf2ParamsRead_prf_with_child_fails();
    test_xmlSecTransformPbkdf2ParamsRead_prf_missing_algorithm_fails();
    test_xmlSecTransformPbkdf2ParamsRead_missing_salt_fails();
    test_xmlSecTransformPbkdf2ParamsRead_empty_salt_fails();
    test_xmlSecTransformPbkdf2ParamsRead_iteration_count_zero_fails();
    test_xmlSecTransformPbkdf2ParamsRead_iteration_count_too_big_fails();
    test_xmlSecTransformPbkdf2ParamsRead_key_length_too_big_fails();
    test_xmlSecTransformPbkdf2ParamsRead_salt_too_big_fails();
    test_xmlSecTransformPbkdf2ParamsRead_salt_at_limit_ok();
    test_xmlSecTransformPbkdf2ParamsRead_unexpected_trailing_node_fails();

    if(testGroupFinished() != 1) { success = 0; }
#endif /* XMLSEC_NO_PBKDF2 */

#ifndef XMLSEC_NO_HKDF
    testGroupStart("xmlSecTransformHkdfParamsRead");

    test_xmlSecTransformHkdfParamsRead_valid_prf_only();
    test_xmlSecTransformHkdfParamsRead_valid_all();
    test_xmlSecTransformHkdfParamsRead_prf_with_child_fails();
    test_xmlSecTransformHkdfParamsRead_prf_missing_algorithm_fails();
    test_xmlSecTransformHkdfParamsRead_missing_prf_fails();
    test_xmlSecTransformHkdfParamsRead_key_length_zero_fails();
    test_xmlSecTransformHkdfParamsRead_key_length_too_big_fails();
    test_xmlSecTransformHkdfParamsRead_salt_too_big_fails();
    test_xmlSecTransformHkdfParamsRead_info_too_big_fails();
    test_xmlSecTransformHkdfParamsRead_unexpected_trailing_node_fails();

    if(testGroupFinished() != 1) { success = 0; }
#endif /* XMLSEC_NO_HKDF */

    return(success);
}
