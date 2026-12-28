/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library unit xmltree tests.
 */
#include <stdlib.h>
#include <string.h>

#include <libxml/tree.h>
#include <libxml/parser.h>
#include <libxml/HTMLparser.h>

/* must be included before any other xmlsec header */
#include "unit_tests.h"
#include <xmlsec/xmltree.h>
#include <xmlsec/private/xmltree.h>
#include <xmlsec/strings.h>

#define TEST_NS BAD_CAST "http://test.ns"

/******************************************************************************
 * helpers
 *****************************************************************************/
static xmlDocPtr
xmltreeTestCreateDoc(const xmlChar* rootName, const xmlChar* rootNs) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNsPtr ns;

    doc = xmlNewDoc(BAD_CAST "1.0");
    if(doc == NULL) { return(NULL); }

    root = xmlNewDocNode(doc, NULL, rootName, NULL);
    if(root == NULL) { xmlFreeDoc(doc); return(NULL); }

    xmlDocSetRootElement(doc, root);

    if(rootNs != NULL) {
        ns = xmlNewNs(root, rootNs, NULL);
        if(ns == NULL) { xmlFreeDoc(doc); return(NULL); }
        xmlSetNs(root, ns);
    }
    return(doc);
}

/******************************************************************************
 * xmlSecIsEmptyString
 *****************************************************************************/
static void
test_xmlSecIsEmptyString_empty(void) {
    testStart("xmlSecIsEmptyString: empty string");
    if(xmlSecIsEmptyString(BAD_CAST "") != 1) {
        testLog("Error: empty string was not detected as empty\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_xmlSecIsEmptyString_whitespace_only(void) {
    testStart("xmlSecIsEmptyString: whitespace-only string");
    if(xmlSecIsEmptyString(BAD_CAST "   \t\n\r") != 1) {
        testLog("Error: whitespace-only string was not detected as empty\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_xmlSecIsEmptyString_nonempty(void) {
    testStart("xmlSecIsEmptyString: non-empty string");
    if(xmlSecIsEmptyString(BAD_CAST "hello") != 0) {
        testLog("Error: non-empty string was detected as empty\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_xmlSecIsEmptyString_embedded_text(void) {
    testStart("xmlSecIsEmptyString: string with embedded text");
    if(xmlSecIsEmptyString(BAD_CAST " \t hello \t ") != 0) {
        testLog("Error: string with text was detected as empty\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecGetNodeContentAndTrim
 *****************************************************************************/
static void
test_xmlSecGetNodeContentAndTrim_plain(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlChar* content;

    testStart("xmlSecGetNodeContentAndTrim: plain content");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(xmlSecNodeSetContent(root, BAD_CAST "hello") < 0) {
        testLog("Error: failed to set node content\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    content = xmlSecGetNodeContentAndTrim(root);
    if(content == NULL || xmlStrcmp(content, BAD_CAST "hello") != 0) {
        testLog("Error: expected 'hello', got '%s'\n", content ? (char*)content : "NULL");
        xmlFree(content);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(content);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecGetNodeContentAndTrim_leading_trailing_spaces(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlChar* content;

    testStart("xmlSecGetNodeContentAndTrim: leading/trailing spaces trimmed");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(xmlSecNodeSetContent(root, BAD_CAST "   hello world   ") < 0) {
        testLog("Error: failed to set node content\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    content = xmlSecGetNodeContentAndTrim(root);
    if(content == NULL || xmlStrcmp(content, BAD_CAST "hello world") != 0) {
        testLog("Error: expected 'hello world', got '%s'\n", content ? (char*)content : "NULL");
        xmlFree(content);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(content);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecGetNodeContentAndTrim_tabs_and_newlines(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlChar* content;

    testStart("xmlSecGetNodeContentAndTrim: tabs and newlines trimmed");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(xmlSecNodeSetContent(root, BAD_CAST "\t\n  value  \n\t") < 0) {
        testLog("Error: failed to set node content\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    content = xmlSecGetNodeContentAndTrim(root);
    if(content == NULL || xmlStrcmp(content, BAD_CAST "value") != 0) {
        testLog("Error: expected 'value', got '%s'\n", content ? (char*)content : "NULL");
        xmlFree(content);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(content);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecGetNodeContentAndTrim_whitespace_only_becomes_empty(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlChar* content;

    testStart("xmlSecGetNodeContentAndTrim: whitespace-only content returns empty string");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(xmlSecNodeSetContent(root, BAD_CAST "   \t ") < 0) {
        testLog("Error: failed to set node content\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    content = xmlSecGetNodeContentAndTrim(root);
    /* whitespace-only input → trimmed to empty string "" (not NULL) */
    if(content == NULL || xmlStrcmp(content, BAD_CAST "") != 0) {
        testLog("Error: expected empty string, got '%s'\n", content ? (char*)content : "NULL");
        xmlFree(content);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(content);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecGetNodeContentAndTrim_empty_element_returns_empty_string(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlChar* content;

    testStart("xmlSecGetNodeContentAndTrim: empty element returns empty string");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    /* no content set: node has no children at all */

    content = xmlSecGetNodeContentAndTrim(root);
    if((content == NULL) || (content[0] != '\0')) {
        testLog("Error: expected empty string for empty element, got '%s'\n",
                (content != NULL) ? (char*)content : "NULL");
        if(content != NULL) { xmlFree(content); }
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(content);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecGetNodeContentAndTrim_mixed_content_concatenates_text_nodes(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr text1, child, text2;
    xmlChar* content;

    testStart("xmlSecGetNodeContentAndTrim: mixed content concatenates text nodes only");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);

    /* build: <Root>hello <Child>world</Child> tail</Root> */
    text1 = xmlNewText(BAD_CAST "hello ");
    if(text1 == NULL) {
        testLog("Error: failed to create text node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlAddChild(root, text1) == NULL) {
        testLog("Error: failed to add text node\n");
        xmlFreeNode(text1);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    child = xmlNewChild(root, NULL, BAD_CAST "Child", NULL);
    if(child == NULL) {
        testLog("Error: failed to add child element\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlSecNodeSetContent(child, BAD_CAST "world") < 0) {
        testLog("Error: failed to set child content\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    text2 = xmlNewText(BAD_CAST " tail");
    if(text2 == NULL) {
        testLog("Error: failed to create text node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlAddChild(root, text2) == NULL) {
        testLog("Error: failed to add text node\n");
        xmlFreeNode(text2);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    content = xmlSecGetNodeContentAndTrim(root);
    /* libxml2's xmlNodeGetContent() concatenates only the text/CDATA
     * descendants of the node; child element tags are not serialized.
     * So <Root>hello <Child>world</Child> tail</Root> yields "hello world tail". */
    if(content == NULL || xmlStrcmp(content, BAD_CAST "hello world tail") != 0) {
        testLog("Error: expected 'hello world tail', got '%s'\n",
                content ? (char*)content : "NULL");
        xmlFree(content);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(content);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecGetNodeContentAsSize
 *****************************************************************************/
static void
test_xmlSecGetNodeContentAsSize_valid(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlSecSize val = 0;
    int ret;

    testStart("xmlSecGetNodeContentAsSize: valid number");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(xmlSecNodeSetContent(root, BAD_CAST "42") < 0) {
        testLog("Error: failed to set node content\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecGetNodeContentAsSize(root, 0, &val);
    if(ret < 0 || val != 42) {
        testLog("Error: expected val=42, got ret=%d val=%u\n", ret, (unsigned int)val);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecGetNodeContentAsSize_with_spaces(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlSecSize val = 0;
    int ret;

    testStart("xmlSecGetNodeContentAsSize: number with surrounding spaces");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(xmlSecNodeSetContent(root, BAD_CAST "  128  ") < 0) {
        testLog("Error: failed to set node content\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecGetNodeContentAsSize(root, 0, &val);
    if(ret < 0 || val != 128) {
        testLog("Error: expected val=128, got ret=%d val=%u\n", ret, (unsigned int)val);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecGetNodeContentAsSize_zero(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlSecSize val = 99;
    int ret;

    testStart("xmlSecGetNodeContentAsSize: zero value");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(xmlSecNodeSetContent(root, BAD_CAST "0") < 0) {
        testLog("Error: failed to set node content\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecGetNodeContentAsSize(root, 99, &val);
    if(ret < 0 || val != 0) {
        testLog("Error: expected val=0, got ret=%d val=%u\n", ret, (unsigned int)val);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecGetNodeContentAsSize_negative_fails(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlSecSize val = 0;
    int ret;

    testStart("xmlSecGetNodeContentAsSize: negative number fails");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(xmlSecNodeSetContent(root, BAD_CAST "-5") < 0) {
        testLog("Error: failed to set node content\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecGetNodeContentAsSize(root, 0, &val);
    if(ret >= 0) {
        testLog("Error: expected failure for negative number, got ret=%d\n", ret);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecGetNodeContentAsSize_nonnumeric_fails(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlSecSize val = 0;
    int ret;

    testStart("xmlSecGetNodeContentAsSize: non-numeric content fails");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(xmlSecNodeSetContent(root, BAD_CAST "abc") < 0) {
        testLog("Error: failed to set node content\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecGetNodeContentAsSize(root, 0, &val);
    if(ret >= 0) {
        testLog("Error: expected failure for non-numeric content, got ret=%d\n", ret);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecGetNodeContentAsSize_empty_returns_default(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlSecSize val = 0;
    int ret;

    testStart("xmlSecGetNodeContentAsSize: empty content returns default");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    /* no content set: node is empty */

    ret = xmlSecGetNodeContentAsSize(root, 7, &val);
    if(ret < 0 || val != 7) {
        testLog("Error: expected val=7 (default), got ret=%d val=%u\n", ret, (unsigned int)val);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecGetNodeContentAsSize_whitespace_only_returns_default(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlSecSize val = 0;
    int ret;

    testStart("xmlSecGetNodeContentAsSize: whitespace-only content returns default");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(xmlSecNodeSetContent(root, BAD_CAST "   \t\n\r  ") < 0) {
        testLog("Error: failed to set node content\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecGetNodeContentAsSize(root, 42, &val);
    if(ret < 0 || val != 42) {
        testLog("Error: expected val=42 (default), got ret=%d val=%u\n", ret, (unsigned int)val);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecGetNodeContentAsSize_overflow_fails(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlSecSize val = 0;
    int ret;

    testStart("xmlSecGetNodeContentAsSize: overflowing number fails");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(xmlSecNodeSetContent(root, BAD_CAST "99999999999999999999") < 0) {
        testLog("Error: failed to set node content\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecGetNodeContentAsSize(root, 0, &val);
    if(ret >= 0) {
        testLog("Error: expected failure for overflowing number, got ret=%d val=%u\n",
                ret, (unsigned int)val);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecGetNodeContentAsSize_trailing_garbage_fails(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlSecSize val = 0;
    int ret;

    testStart("xmlSecGetNodeContentAsSize: trailing non-numeric characters fail");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(xmlSecNodeSetContent(root, BAD_CAST "123abc") < 0) {
        testLog("Error: failed to set node content\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecGetNodeContentAsSize(root, 0, &val);
    if(ret >= 0) {
        testLog("Error: expected failure for trailing non-numeric characters, got ret=%d val=%u\n",
                ret, (unsigned int)val);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecGetNodeContentAsHex / xmlSecSetNodeContentAsHex
 *****************************************************************************/
static void
test_xmlSecNodeContentHex_roundtrip(void) {
    static const xmlSecByte data[] = { 0x00, 0x11, 0xAB, 0xCD, 0xEF, 0xFF };
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlSecBufferPtr buf = NULL;
    const xmlSecByte* bufData;
    xmlSecSize bufSize;
    int ret;

    testStart("xmlSecSetNodeContentAsHex/xmlSecGetNodeContentAsHex: roundtrip");

    buf = xmlSecBufferCreate(64);
    if(buf == NULL) {
        testLog("Error: failed to create buffer\n");
        testFinishedFailure();
        return;
    }

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        xmlSecBufferDestroy(buf);
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);

    ret = xmlSecSetNodeContentAsHex(root, data, sizeof(data));
    if(ret < 0) {
        testLog("Error: xmlSecSetNodeContentAsHex failed\n");
        xmlFreeDoc(doc);
        xmlSecBufferDestroy(buf);
        testFinishedFailure();
        return;
    }

    ret = xmlSecGetNodeContentAsHex(root, buf);
    if(ret < 0) {
        testLog("Error: xmlSecGetNodeContentAsHex failed\n");
        xmlFreeDoc(doc);
        xmlSecBufferDestroy(buf);
        testFinishedFailure();
        return;
    }

    bufData = xmlSecBufferGetData(buf);
    bufSize = xmlSecBufferGetSize(buf);
    if(bufSize != sizeof(data) || bufData == NULL ||
       memcmp(bufData, data, sizeof(data)) != 0) {
        testLog("Error: hex roundtrip data mismatch (size=%u, expected=%u)\n",
                (unsigned int)bufSize, (unsigned int)sizeof(data));
        xmlFreeDoc(doc);
        xmlSecBufferDestroy(buf);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    xmlSecBufferDestroy(buf);
    testFinishedSuccess();
}

static void
test_xmlSecSetNodeContentAsHex_encoding(void) {
    static const xmlSecByte data[] = { 0xDE, 0xAD, 0xBE, 0xEF };
    static const char expected[] = "deadbeef";
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlChar* content;
    int ret;

    testStart("xmlSecSetNodeContentAsHex: correct lowercase hex encoding");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);

    ret = xmlSecSetNodeContentAsHex(root, data, sizeof(data));
    if(ret < 0) {
        testLog("Error: xmlSecSetNodeContentAsHex failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    content = xmlNodeGetContent(root);
    if(content == NULL || xmlStrcmp(content, BAD_CAST expected) != 0) {
        testLog("Error: expected '%s', got '%s'\n", expected,
                content ? (char*)content : "NULL");
        xmlFree(content);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(content);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecSetNodeContentAsHex_empty(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlChar* content;
    int ret;

    testStart("xmlSecSetNodeContentAsHex: empty data produces empty content");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);

    ret = xmlSecSetNodeContentAsHex(root, BAD_CAST "", 0);
    if(ret < 0) {
        testLog("Error: xmlSecSetNodeContentAsHex failed for empty data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    content = xmlNodeGetContent(root);
    if(content == NULL || xmlStrcmp(content, BAD_CAST "") != 0) {
        testLog("Error: expected empty string, got '%s'\n",
                content ? (char*)content : "NULL");
        xmlFree(content);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(content);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecGetNodeContentAsHex_odd_length_fails(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlSecBufferPtr buf = NULL;
    int ret;

    testStart("xmlSecGetNodeContentAsHex: odd-length hex string fails");

    buf = xmlSecBufferCreate(64);
    if(buf == NULL) {
        testLog("Error: failed to create buffer\n");
        testFinishedFailure();
        return;
    }

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        xmlSecBufferDestroy(buf);
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(xmlSecNodeSetContent(root, BAD_CAST "abc") < 0) {
        testLog("Error: failed to set node content\n");
        xmlFreeDoc(doc);
        xmlSecBufferDestroy(buf);
        testFinishedFailure();
        return;
    }

    ret = xmlSecGetNodeContentAsHex(root, buf);
    if(ret >= 0) {
        testLog("Error: expected failure for odd-length hex string, got ret=%d\n", ret);
        xmlFreeDoc(doc);
        xmlSecBufferDestroy(buf);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    xmlSecBufferDestroy(buf);
    testFinishedSuccess();
}

static void
test_xmlSecGetNodeContentAsHex_nonhex_fails(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlSecBufferPtr buf = NULL;
    int ret;

    testStart("xmlSecGetNodeContentAsHex: non-hex characters fail");

    buf = xmlSecBufferCreate(64);
    if(buf == NULL) {
        testLog("Error: failed to create buffer\n");
        testFinishedFailure();
        return;
    }

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        xmlSecBufferDestroy(buf);
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(xmlSecNodeSetContent(root, BAD_CAST "zz") < 0) {
        testLog("Error: failed to set node content\n");
        xmlFreeDoc(doc);
        xmlSecBufferDestroy(buf);
        testFinishedFailure();
        return;
    }

    ret = xmlSecGetNodeContentAsHex(root, buf);
    if(ret >= 0) {
        testLog("Error: expected failure for non-hex characters, got ret=%d\n", ret);
        xmlFreeDoc(doc);
        xmlSecBufferDestroy(buf);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    xmlSecBufferDestroy(buf);
    testFinishedSuccess();
}

static void
test_xmlSecGetNodeContentAsHex_empty_node_succeeds_with_zero_bytes(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlSecBufferPtr buf = NULL;
    int ret;

    testStart("xmlSecGetNodeContentAsHex: empty node content succeeds with zero bytes");

    buf = xmlSecBufferCreate(64);
    if(buf == NULL) {
        testLog("Error: failed to create buffer\n");
        testFinishedFailure();
        return;
    }

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        xmlSecBufferDestroy(buf);
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    /* no content set: node has no children at all */

    ret = xmlSecGetNodeContentAsHex(root, buf);
    if(ret < 0) {
        testLog("Error: expected success for empty node content, got ret=%d\n", ret);
        xmlFreeDoc(doc);
        xmlSecBufferDestroy(buf);
        testFinishedFailure();
        return;
    }
    /* xmlNodeGetContent() yields an empty string for a childless element and
     * xmlSecBufferHexRead() treats an empty hex string as a valid zero-byte read. */
    if(xmlSecBufferGetSize(buf) != 0) {
        testLog("Error: expected zero bytes for empty node content, got %u\n",
                (unsigned int)xmlSecBufferGetSize(buf));
        xmlFreeDoc(doc);
        xmlSecBufferDestroy(buf);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    xmlSecBufferDestroy(buf);
    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecIsEmptyNode
 *****************************************************************************/
static void
test_xmlSecIsEmptyNode_no_children(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    int ret;

    testStart("xmlSecIsEmptyNode: no children");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);

    ret = xmlSecIsEmptyNode(root);
    if(ret != 1) {
        testLog("Error: expected empty (1), got %d\n", ret);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecIsEmptyNode_whitespace_text(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    int ret;

    testStart("xmlSecIsEmptyNode: whitespace-only text child");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(xmlSecNodeSetContent(root, BAD_CAST "   \n\t  ") < 0) {
        testLog("Error: failed to set node content\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecIsEmptyNode(root);
    if(ret != 1) {
        testLog("Error: expected empty (1) for whitespace-only node, got %d\n", ret);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecIsEmptyNode_text_content(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    int ret;

    testStart("xmlSecIsEmptyNode: non-empty text content");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(xmlSecNodeSetContent(root, BAD_CAST "hello") < 0) {
        testLog("Error: failed to set node content\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecIsEmptyNode(root);
    if(ret != 0) {
        testLog("Error: expected non-empty (0), got %d\n", ret);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecIsEmptyNode_child_element(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    int ret;

    testStart("xmlSecIsEmptyNode: child element makes node non-empty");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(xmlNewChild(root, NULL, BAD_CAST "Child", NULL) == NULL) {
        testLog("Error: failed to add child element\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecIsEmptyNode(root);
    if(ret != 0) {
        testLog("Error: expected non-empty (0) for node with element child, got %d\n", ret);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecCreateTree
 *****************************************************************************/
static void
test_xmlSecCreateTree_with_ns(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    const xmlChar* nsHref;

    testStart("xmlSecCreateTree: creates tree with correct root name and namespace");

    doc = xmlSecCreateTree(BAD_CAST "TestRoot", BAD_CAST "http://test.example.com/ns");
    if(doc == NULL) {
        testLog("Error: xmlSecCreateTree returned NULL\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(root == NULL) {
        testLog("Error: no root element\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlStrcmp(root->name, BAD_CAST "TestRoot") != 0) {
        testLog("Error: expected root name 'TestRoot', got '%s'\n", (char*)root->name);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    nsHref = xmlSecGetNodeNsHref(root);
    if(nsHref == NULL || xmlStrcmp(nsHref, BAD_CAST "http://test.example.com/ns") != 0) {
        testLog("Error: expected ns 'http://test.example.com/ns', got '%s'\n",
                nsHref ? (char*)nsHref : "NULL");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecCreateTree_null_ns(void) {
    xmlDocPtr doc;
    xmlNodePtr root;

    testStart("xmlSecCreateTree: creates tree with NULL namespace");

    doc = xmlSecCreateTree(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: xmlSecCreateTree returned NULL\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(root == NULL || xmlStrcmp(root->name, BAD_CAST "Root") != 0) {
        testLog("Error: root element missing or wrong name\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecAddChild
 *****************************************************************************/
static void
test_xmlSecAddChild_name_and_ns(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;
    const xmlChar* nsHref;

    testStart("xmlSecAddChild: child has correct name and namespace");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    child = xmlSecAddChild(root, BAD_CAST "Child", BAD_CAST "http://ns.example.com");
    if(child == NULL) {
        testLog("Error: xmlSecAddChild returned NULL\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlStrcmp(child->name, BAD_CAST "Child") != 0) {
        testLog("Error: expected name 'Child', got '%s'\n", (char*)child->name);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    nsHref = xmlSecGetNodeNsHref(child);
    if(nsHref == NULL || xmlStrcmp(nsHref, BAD_CAST "http://ns.example.com") != 0) {
        testLog("Error: expected ns 'http://ns.example.com', got '%s'\n",
                nsHref ? (char*)nsHref : "NULL");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecAddChild_multiple_distinct(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child1, child2;

    testStart("xmlSecAddChild: two calls produce two distinct nodes");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    child1 = xmlSecAddChild(root, BAD_CAST "First",  BAD_CAST "http://ns.example.com");
    child2 = xmlSecAddChild(root, BAD_CAST "Second", BAD_CAST "http://ns.example.com");
    if(child1 == NULL || child2 == NULL || child1 == child2) {
        testLog("Error: expected two distinct children\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecAddNextSibling
 *****************************************************************************/
static void
test_xmlSecAddNextSibling_name_and_ns(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr first, second, cur;
    xmlNodePtr text;
    const xmlChar* nsHref;
    xmlChar* content;

    testStart("xmlSecAddNextSibling: new element is inserted after the node with correct name and namespace");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    /* use xmlNewChild (no text nodes) so the child order is predictable */
    first  = xmlNewChild(root, NULL, BAD_CAST "First",  NULL);
    second = xmlNewChild(root, NULL, BAD_CAST "Second", NULL);
    if((first == NULL) || (second == NULL)) {
        testLog("Error: failed to add children\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    cur = xmlSecAddNextSibling(first, BAD_CAST "New", TEST_NS);
    if(cur == NULL) {
        testLog("Error: xmlSecAddNextSibling returned NULL\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlStrcmp(cur->name, BAD_CAST "New") != 0) {
        testLog("Error: expected name 'New', got '%s'\n", (char*)cur->name);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    nsHref = xmlSecGetNodeNsHref(cur);
    if((nsHref == NULL) || (xmlStrcmp(nsHref, TEST_NS) != 0)) {
        testLog("Error: expected ns 'http://test.ns', got '%s'\n",
                nsHref ? (char*)nsHref : "NULL");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(cur->parent != root) {
        testLog("Error: the new node is not a child of the same parent\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the new element must be placed immediately after the node; the
     * line feed text node follows the new element (matching
     * xmlSecAddChild and xmlSecAddPrevSibling), not the node */
    if(first->next != cur) {
        testLog("Error: the new element is not immediately after the node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    text = cur->next;
    if((text == NULL) || (text->type != XML_TEXT_NODE)) {
        testLog("Error: expected a text node after the new element\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    content = xmlNodeGetContent(text);
    if((content == NULL) || (xmlStrcmp(content, xmlSecGetDefaultLineFeed()) != 0)) {
        testLog("Error: unexpected content of the line feed node: '%s'\n",
                content ? (char*)content : "NULL");
        xmlFree(content);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(content);
    /* the pre-existing next sibling must remain after the line feed node */
    if(text->next != second) {
        testLog("Error: the pre-existing next sibling was not preserved after the line feed node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecAddNextSibling_at_end_of_children(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr last, cur;
    xmlNodePtr text;

    testStart("xmlSecAddNextSibling: line feed node becomes the last child when the node is last");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    last = xmlNewChild(root, NULL, BAD_CAST "Last", NULL);
    if(last == NULL) {
        testLog("Error: failed to add child\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    cur = xmlSecAddNextSibling(last, BAD_CAST "New", TEST_NS);
    if(cur == NULL) {
        testLog("Error: xmlSecAddNextSibling returned NULL\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if(last->next != cur) {
        testLog("Error: the new element is not immediately after the node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    text = cur->next;
    if((text == NULL) || (text->type != XML_TEXT_NODE)) {
        testLog("Error: expected a text node after the new element\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(text->next != NULL) {
        testLog("Error: expected the line feed node to be the last child of the parent\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(root->last != text) {
        testLog("Error: the line feed node is not the last child of the parent\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecAddNextSibling_after_node_with_line_feed(void) {
    /* mirrors the src/templates.c case: <ds:KeyInfo/> is appended after a
     * <ds:SignatureValue/> element created by xmlSecAddChild(), which already
     * has a line feed text node after it */
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr value, cur;
    xmlNodePtr text1, text2;
    xmlChar* content;

    testStart("xmlSecAddNextSibling: new element is inserted before the pre-existing line feed node");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    value = xmlSecAddChild(root, BAD_CAST "Value", TEST_NS);
    if(value == NULL) {
        testLog("Error: xmlSecAddChild returned NULL\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    /* test setup: xmlSecAddChild adds a line feed text node after the child */
    text1 = value->next;
    if((text1 == NULL) || (text1->type != XML_TEXT_NODE)) {
        testLog("Error: expected the line feed node after the value node (test setup)\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    cur = xmlSecAddNextSibling(value, BAD_CAST "KeyInfo", TEST_NS);
    if(cur == NULL) {
        testLog("Error: xmlSecAddNextSibling returned NULL\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the new element must be placed immediately after the value node,
     * pushing the pre-existing line feed node behind the new one */
    if(value->next != cur) {
        testLog("Error: the new element is not immediately after the node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    text2 = cur->next;
    if((text2 == NULL) || (text2->type != XML_TEXT_NODE)) {
        testLog("Error: expected a text node after the new element\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    content = xmlNodeGetContent(text2);
    if((content == NULL) || (xmlStrcmp(content, xmlSecGetDefaultLineFeed()) != 0)) {
        testLog("Error: unexpected content of the new line feed node: '%s'\n",
                content ? (char*)content : "NULL");
        xmlFree(content);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(content);
    if(text2->next != text1) {
        testLog("Error: the pre-existing line feed node was not preserved after the new one\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecAddNextSibling_null_ns(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr first, cur;
    const xmlChar* nsHref;

    testStart("xmlSecAddNextSibling: NULL namespace produces an unnamespaced element");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    first = xmlNewChild(root, NULL, BAD_CAST "First", NULL);
    if(first == NULL) {
        testLog("Error: failed to add child\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    cur = xmlSecAddNextSibling(first, BAD_CAST "New", NULL);
    if(cur == NULL) {
        testLog("Error: xmlSecAddNextSibling returned NULL\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    nsHref = xmlSecGetNodeNsHref(cur);
    if(nsHref != NULL) {
        testLog("Error: expected no namespace, got '%s'\n", (char*)nsHref);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(first->next != cur) {
        testLog("Error: the new element is not immediately after the node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecCheckNodeName
 *****************************************************************************/
static void
test_xmlSecCheckNodeName_match(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;

    testStart("xmlSecCheckNodeName: matching name and ns returns 1");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    child = xmlSecAddChild(root, BAD_CAST "Target", TEST_NS);
    if(child == NULL) {
        testLog("Error: failed to add child\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlSecCheckNodeName(child, BAD_CAST "Target", TEST_NS) != 1) {
        testLog("Error: expected 1 for matching name and ns\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecCheckNodeName_wrong_name(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;

    testStart("xmlSecCheckNodeName: wrong name returns 0");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    child = xmlSecAddChild(root, BAD_CAST "Target", TEST_NS);
    if(child == NULL) {
        testLog("Error: failed to add child\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlSecCheckNodeName(child, BAD_CAST "Other", TEST_NS) != 0) {
        testLog("Error: expected 0 for wrong name\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecCheckNodeName_wrong_ns(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;

    testStart("xmlSecCheckNodeName: wrong namespace returns 0");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    child = xmlSecAddChild(root, BAD_CAST "Target", TEST_NS);
    if(child == NULL) {
        testLog("Error: failed to add child\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlSecCheckNodeName(child, BAD_CAST "Target", BAD_CAST "http://other.ns") != 0) {
        testLog("Error: expected 0 for wrong namespace\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecFindChild
 *****************************************************************************/
static void
test_xmlSecFindChild_found(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child, found;

    testStart("xmlSecFindChild: finds existing child");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    child = xmlSecAddChild(root, BAD_CAST "Child", TEST_NS);
    if(child == NULL) {
        testLog("Error: failed to add child\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    found = xmlSecFindChild(root, BAD_CAST "Child", TEST_NS);
    if(found == NULL || found != child) {
        testLog("Error: xmlSecFindChild did not return the expected node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecFindChild_not_found(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr found;

    testStart("xmlSecFindChild: returns NULL when child not found");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);

    found = xmlSecFindChild(root, BAD_CAST "Missing", TEST_NS);
    if(found != NULL) {
        testLog("Error: expected NULL for missing child\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecFindChild_first_of_two(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child1, child2, found;

    testStart("xmlSecFindChild: returns first matching child when multiple exist");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    child1 = xmlSecAddChild(root, BAD_CAST "Child", TEST_NS);
    child2 = xmlSecAddChild(root, BAD_CAST "Child", TEST_NS);
    if(child1 == NULL || child2 == NULL) {
        testLog("Error: failed to add children\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    found = xmlSecFindChild(root, BAD_CAST "Child", TEST_NS);
    if(found != child1) {
        testLog("Error: expected first child to be returned\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecFindSibling
 *****************************************************************************/
static void
test_xmlSecFindSibling_finds_next(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child1, child2, found;

    testStart("xmlSecFindSibling: finds next sibling by name and ns");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    child1 = xmlSecAddChild(root, BAD_CAST "First",  TEST_NS);
    child2 = xmlSecAddChild(root, BAD_CAST "Second", TEST_NS);
    if(child1 == NULL || child2 == NULL) {
        testLog("Error: failed to add children\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    found = xmlSecFindSibling(child1, BAD_CAST "Second", TEST_NS);
    if(found == NULL || found != child2) {
        testLog("Error: xmlSecFindSibling did not find second child\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecFindSibling_matches_self(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child, found;

    testStart("xmlSecFindSibling: matches self if it satisfies criteria");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    child = xmlSecAddChild(root, BAD_CAST "Only", TEST_NS);
    if(child == NULL) {
        testLog("Error: failed to add child\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    found = xmlSecFindSibling(child, BAD_CAST "Only", TEST_NS);
    if(found != child) {
        testLog("Error: expected self to be returned\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecFindParent
 *****************************************************************************/
static void
test_xmlSecFindParent_matches_self(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr found;

    testStart("xmlSecFindParent: returns self when cur matches");

    doc = xmlSecCreateTree(BAD_CAST "Root", TEST_NS);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);

    found = xmlSecFindParent(root, BAD_CAST "Root", TEST_NS);
    if(found != root) {
        testLog("Error: expected self, got different node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecFindParent_finds_ancestor(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr middle, leaf;
    xmlNodePtr found;

    testStart("xmlSecFindParent: finds ancestor by walking up tree");

    doc = xmlSecCreateTree(BAD_CAST "Root", TEST_NS);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    middle = xmlSecAddChild(root,   BAD_CAST "Middle", TEST_NS);
    leaf   = xmlSecAddChild(middle, BAD_CAST "Leaf",   TEST_NS);
    if(middle == NULL || leaf == NULL) {
        testLog("Error: failed to add nodes\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    found = xmlSecFindParent(leaf, BAD_CAST "Root", TEST_NS);
    if(found != root) {
        testLog("Error: expected root ancestor\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecFindParent_not_found(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;
    xmlNodePtr found;

    testStart("xmlSecFindParent: returns NULL when no match found");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    child = xmlSecAddChild(root, BAD_CAST "Child", TEST_NS);
    if(child == NULL) {
        testLog("Error: failed to add child\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    found = xmlSecFindParent(child, BAD_CAST "Missing", TEST_NS);
    if(found != NULL) {
        testLog("Error: expected NULL for non-existent ancestor\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecFindNode
 *****************************************************************************/
static void
test_xmlSecFindNode_direct_child(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child, found;

    testStart("xmlSecFindNode: finds direct child");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    child = xmlSecAddChild(root, BAD_CAST "Target", TEST_NS);
    if(child == NULL) {
        testLog("Error: failed to add child\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    found = xmlSecFindNode(root, BAD_CAST "Target", TEST_NS);
    if(found != child) {
        testLog("Error: xmlSecFindNode did not find direct child\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecFindNode_nested_child(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr parent, target, found;

    testStart("xmlSecFindNode: finds deeply nested node");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    parent = xmlSecAddChild(root,   BAD_CAST "Parent",   TEST_NS);
    target = xmlSecAddChild(parent, BAD_CAST "DeepNode", TEST_NS);
    if(parent == NULL || target == NULL) {
        testLog("Error: failed to add nodes\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    found = xmlSecFindNode(root, BAD_CAST "DeepNode", TEST_NS);
    if(found != target) {
        testLog("Error: xmlSecFindNode did not find nested node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecFindNode_not_found(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr found;

    testStart("xmlSecFindNode: returns NULL when node not found");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);

    found = xmlSecFindNode(root, BAD_CAST "Missing", TEST_NS);
    if(found != NULL) {
        testLog("Error: expected NULL\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecGetNextElementNode
 *****************************************************************************/
static void
test_xmlSecGetNextElementNode_already_element(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr elem, found;

    testStart("xmlSecGetNextElementNode: returns self when already an element");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    elem = xmlSecAddChild(root, BAD_CAST "Elem", TEST_NS);
    if(elem == NULL) {
        testLog("Error: failed to add child\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    found = xmlSecGetNextElementNode(elem);
    if(found != elem) {
        testLog("Error: expected same element node, got different node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecGetNextElementNode_skips_text(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr textNode, elemNode, found;

    testStart("xmlSecGetNextElementNode: skips text node to find element");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);

    /* build: <Root>some text<Elem/></Root> */
    textNode = xmlNewText(BAD_CAST "some text");
    if(textNode == NULL) {
        testLog("Error: failed to create text node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlAddChild(root, textNode) == NULL) {
        testLog("Error: failed to add text node\n");
        xmlFreeNode(textNode);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    elemNode = xmlNewChild(root, NULL, BAD_CAST "Elem", NULL);
    if(elemNode == NULL) {
        testLog("Error: failed to add element node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    found = xmlSecGetNextElementNode(textNode);
    if(found != elemNode) {
        testLog("Error: expected element node after text, got unexpected node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecGetNextElementNode_no_elements(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr textNode, found;

    testStart("xmlSecGetNextElementNode: returns NULL when no element follows");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);

    textNode = xmlNewText(BAD_CAST "only text");
    if(textNode == NULL) {
        testLog("Error: failed to create text node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlAddChild(root, textNode) == NULL) {
        testLog("Error: failed to add text node\n");
        xmlFreeNode(textNode);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    found = xmlSecGetNextElementNode(textNode);
    if(found != NULL) {
        testLog("Error: expected NULL when no element follows text\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecDepthFirstTreeWalk
 *****************************************************************************/
typedef struct {
    int count;
    xmlNodePtr nodes[32];
    xmlNodePtr skipNode; /* node for which to return XMLSEC_TREE_WALK_CONTINUE_NO_CHILDREN */
} xmlTreeWalkTestCtx;

static int
xmlTreeWalkTestCollect(xmlNodePtr cur, void* data) {
    xmlTreeWalkTestCtx* ctx = (xmlTreeWalkTestCtx*)data;
    if(ctx->count < 32) {
        ctx->nodes[ctx->count++] = cur;
    }
    return(XMLSEC_TREE_WALK_CONTINUE); /* continue */
}

static int
xmlTreeWalkTestStop(xmlNodePtr cur, void* data) {
    xmlTreeWalkTestCtx* ctx = (xmlTreeWalkTestCtx*)data;
    if(ctx->count < 32) {
        ctx->nodes[ctx->count++] = cur;
    }
    return(XMLSEC_TREE_WALK_STOP); /* stop */
}

static int
xmlTreeWalkTestSkipChildren(xmlNodePtr cur, void* data) {
    xmlTreeWalkTestCtx* ctx = (xmlTreeWalkTestCtx*)data;
    if(ctx->count < 32) {
        ctx->nodes[ctx->count++] = cur;
    }
    if((ctx->skipNode != NULL) && (cur == ctx->skipNode)) {
        return(XMLSEC_TREE_WALK_CONTINUE_NO_CHILDREN); /* continue without children */
    }
    return(XMLSEC_TREE_WALK_CONTINUE); /* continue */
}

static int
xmlTreeWalkTestError(xmlNodePtr cur, void* data) {
    (void)cur;
    (void)data;
    return(XMLSEC_TREE_WALK_ERROR); /* error */
}

static void
test_xmlSecDepthFirstTreeWalk_null_node(void) {
    testStart("xmlSecDepthFirstTreeWalk: NULL node returns success without calling callback");

    /* callback should never be called, just check return value */
    if(xmlSecDepthFirstTreeWalk(NULL, xmlTreeWalkTestCollect, NULL) != 0) {
        testLog("Error: expected 0 for NULL node\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_xmlSecDepthFirstTreeWalk_single_node(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlTreeWalkTestCtx ctx;
    int ret;

    testStart("xmlSecDepthFirstTreeWalk: visits single root node");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);

    memset(&ctx, 0, sizeof(ctx));
    ret = xmlSecDepthFirstTreeWalk(root, xmlTreeWalkTestCollect, &ctx);
    if(ret < 0) {
        testLog("Error: xmlSecDepthFirstTreeWalk failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(ctx.count != 1 || ctx.nodes[0] != root) {
        testLog("Error: expected 1 visit to root, got %d\n", ctx.count);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecDepthFirstTreeWalk_visits_children(void) {
    xmlDocPtr doc;
    xmlNodePtr root, child1, child2;
    xmlTreeWalkTestCtx ctx;
    int ret;

    testStart("xmlSecDepthFirstTreeWalk: visits root and all children in order");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root   = xmlDocGetRootElement(doc);
    /* use xmlNewChild (no text nodes) so the count is predictable */
    child1 = xmlNewChild(root, NULL, BAD_CAST "Child1", NULL);
    child2 = xmlNewChild(root, NULL, BAD_CAST "Child2", NULL);
    if(child1 == NULL || child2 == NULL) {
        testLog("Error: failed to add children\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    memset(&ctx, 0, sizeof(ctx));
    ret = xmlSecDepthFirstTreeWalk(root, xmlTreeWalkTestCollect, &ctx);
    if(ret < 0) {
        testLog("Error: xmlSecDepthFirstTreeWalk failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    /* root visited first, then children in document order */
    if(ctx.count != 3) {
        testLog("Error: expected 3 visits, got %d\n", ctx.count);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(ctx.nodes[0] != root || ctx.nodes[1] != child1 || ctx.nodes[2] != child2) {
        testLog("Error: nodes visited in wrong order\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecDepthFirstTreeWalk_visits_nested(void) {
    xmlDocPtr doc;
    xmlNodePtr root, parent, child;
    xmlTreeWalkTestCtx ctx;
    int ret;

    testStart("xmlSecDepthFirstTreeWalk: visits deeply nested nodes");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root   = xmlDocGetRootElement(doc);
    /* use xmlNewChild (no text nodes) so the count is predictable */
    parent = xmlNewChild(root,   NULL, BAD_CAST "Parent", NULL);
    child  = xmlNewChild(parent, NULL, BAD_CAST "Child",  NULL);
    if(parent == NULL || child == NULL) {
        testLog("Error: failed to add nodes\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    memset(&ctx, 0, sizeof(ctx));
    ret = xmlSecDepthFirstTreeWalk(root, xmlTreeWalkTestCollect, &ctx);
    if(ret < 0) {
        testLog("Error: xmlSecDepthFirstTreeWalk failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(ctx.count != 3) {
        testLog("Error: expected 3 visits, got %d\n", ctx.count);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(ctx.nodes[0] != root || ctx.nodes[1] != parent || ctx.nodes[2] != child) {
        testLog("Error: nested nodes visited in wrong order\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecDepthFirstTreeWalk_stop(void) {
    xmlDocPtr doc;
    xmlNodePtr root, child1;
    xmlTreeWalkTestCtx ctx;
    int ret;

    testStart("xmlSecDepthFirstTreeWalk: stops walk when callback returns 0");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root   = xmlDocGetRootElement(doc);
    child1 = xmlSecAddChild(root, BAD_CAST "Child1", NULL);
    if(child1 == NULL) {
        testLog("Error: failed to add child\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    (void)xmlSecAddChild(root, BAD_CAST "Child2", NULL);

    /* stop on first visit (root) — should not visit children */
    memset(&ctx, 0, sizeof(ctx));
    ret = xmlSecDepthFirstTreeWalk(root, xmlTreeWalkTestStop, &ctx);
    if(ret < 0) {
        testLog("Error: xmlSecDepthFirstTreeWalk failed unexpectedly\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(ctx.count != 1 || ctx.nodes[0] != root) {
        testLog("Error: expected walk to stop after root, got %d visits\n", ctx.count);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecDepthFirstTreeWalk_callback_error(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlTreeWalkTestCtx ctx;
    int ret;

    testStart("xmlSecDepthFirstTreeWalk: returns error when callback returns negative");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);

    memset(&ctx, 0, sizeof(ctx));
    ret = xmlSecDepthFirstTreeWalk(root, xmlTreeWalkTestError, &ctx);
    if(ret >= 0) {
        testLog("Error: expected negative return on callback error, got %d\n", ret);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecDepthFirstTreeWalk_skips_siblings(void) {
    xmlDocPtr doc;
    xmlNodePtr root, sib1, sib2;
    xmlTreeWalkTestCtx ctx;
    int ret;

    testStart("xmlSecDepthFirstTreeWalk: does not visit siblings of start node");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    sib1 = xmlSecAddChild(root, BAD_CAST "Sibling1", NULL);
    sib2 = xmlSecAddChild(root, BAD_CAST "Sibling2", NULL);
    if(sib1 == NULL || sib2 == NULL) {
        testLog("Error: failed to add siblings\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* walk starting from sib1 — should NOT visit sib2 */
    memset(&ctx, 0, sizeof(ctx));
    ret = xmlSecDepthFirstTreeWalk(sib1, xmlTreeWalkTestCollect, &ctx);
    if(ret < 0) {
        testLog("Error: xmlSecDepthFirstTreeWalk failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(ctx.count != 1 || ctx.nodes[0] != sib1) {
        testLog("Error: expected only sib1, got %d nodes\n", ctx.count);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecDepthFirstTreeWalk_skip_children_at_root(void) {
    xmlDocPtr doc;
    xmlNodePtr root, child1;
    xmlTreeWalkTestCtx ctx;
    int ret;

    testStart("xmlSecDepthFirstTreeWalk: CONTINUE_NO_CHILDREN at root visits only the root");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root   = xmlDocGetRootElement(doc);
    child1 = xmlNewChild(root, NULL, BAD_CAST "Child1", NULL);
    if(child1 == NULL) {
        testLog("Error: failed to add child\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.skipNode = root;
    ret = xmlSecDepthFirstTreeWalk(root, xmlTreeWalkTestSkipChildren, &ctx);
    if(ret < 0) {
        testLog("Error: xmlSecDepthFirstTreeWalk failed unexpectedly\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(ctx.count != 1 || ctx.nodes[0] != root) {
        testLog("Error: expected walk to skip root children, got %d visits\n", ctx.count);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecDepthFirstTreeWalk_skip_children_at_child(void) {
    xmlDocPtr doc;
    xmlNodePtr root, child1, child2, grandchild;
    xmlTreeWalkTestCtx ctx;
    int ret;

    testStart("xmlSecDepthFirstTreeWalk: CONTINUE_NO_CHILDREN skips children but visits siblings");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root       = xmlDocGetRootElement(doc);
    child1     = xmlNewChild(root,   NULL, BAD_CAST "Child1", NULL);
    grandchild = (child1 != NULL) ? xmlNewChild(child1, NULL, BAD_CAST "Grandchild", NULL) : NULL;
    child2     = xmlNewChild(root,   NULL, BAD_CAST "Child2", NULL);
    if((child1 == NULL) || (grandchild == NULL) || (child2 == NULL)) {
        testLog("Error: failed to add nodes\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.skipNode = child1;
    ret = xmlSecDepthFirstTreeWalk(root, xmlTreeWalkTestSkipChildren, &ctx);
    if(ret < 0) {
        testLog("Error: xmlSecDepthFirstTreeWalk failed unexpectedly\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    /* child1 is visited but its grandchild is skipped; child2 is still visited */
    if((ctx.count != 3) || (ctx.nodes[0] != root) || (ctx.nodes[1] != child1) ||
       (ctx.nodes[2] != child2)) {
        testLog("Error: expected root, child1 and child2, got %d visits\n", ctx.count);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecReplaceNodeBuffer / xmlSecReplaceNodeBufferAndReturn
 *****************************************************************************/
static void
test_xmlSecReplaceNodeBuffer_empty_buffer_removes_node(void) {
    xmlDocPtr doc = NULL;
    xmlNodePtr root;
    xmlNodePtr target;
    static const xmlSecByte emptyBuf[] = {0};
    int ret;

    testStart("xmlSecReplaceNodeBuffer: zero-size buffer removes the node");

    doc = xmltreeTestCreateDoc(BAD_CAST "root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    target = xmlNewChild(root, NULL, BAD_CAST "target", BAD_CAST "content");
    if(target == NULL) {
        testLog("Error: failed to create target node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecReplaceNodeBuffer(target, emptyBuf, 0);
    if(ret < 0) {
        testLog("Error: xmlSecReplaceNodeBuffer returned %d for a zero-size buffer\n", ret);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the node must be removed from the tree (and freed by the function) */
    if(xmlSecFindChild(root, BAD_CAST "target", NULL) != NULL) {
        testLog("Error: the target node was not removed from the tree\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(root->children != NULL) {
        testLog("Error: expected the root node to have no children\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecReplaceNodeBuffer_nonempty_buffer_replaces_node(void) {
    static const xmlChar buffer[] = "<replaced>new</replaced>";
    xmlDocPtr doc = NULL;
    xmlNodePtr root;
    xmlNodePtr target;
    xmlNodePtr replNode;
    xmlChar* content;
    int len;
    int ret;

    testStart("xmlSecReplaceNodeBuffer: non-empty buffer replaces the node");

    doc = xmltreeTestCreateDoc(BAD_CAST "root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    target = xmlNewChild(root, NULL, BAD_CAST "target", BAD_CAST "old");
    if(target == NULL) {
        testLog("Error: failed to create target node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    len = xmlStrlen(buffer);
    if(len <= 0) {
        testLog("Error: buffer length is zero\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecReplaceNodeBuffer(target, buffer, (xmlSecSize)len);
    if(ret < 0) {
        testLog("Error: xmlSecReplaceNodeBuffer returned %d\n", ret);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the old node must be gone and the parsed content in its place */
    if(xmlSecFindChild(root, BAD_CAST "target", NULL) != NULL) {
        testLog("Error: the target node was not removed from the tree\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    replNode = xmlSecFindChild(root, BAD_CAST "replaced", NULL);
    if(replNode == NULL) {
        testLog("Error: the parsed <replaced> node was not found\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    content = xmlNodeGetContent(replNode);
    if(content == NULL || xmlStrcmp(content, BAD_CAST "new") != 0) {
        testLog("Error: unexpected content of the replaced node: '%s'\n",
                content ? (const char*)content : "NULL");
        xmlFree(content);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(content);

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecReplaceNodeBuffer_plain_text_replaces_with_text_node(void) {
    xmlDocPtr doc = NULL;
    xmlNodePtr root;
    xmlNodePtr target;
    xmlNodePtr cur;
    xmlChar* content;
    int ret;

    testStart("xmlSecReplaceNodeBuffer: plain text buffer replaces the node with a text node");

    doc = xmltreeTestCreateDoc(BAD_CAST "root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    target = xmlNewChild(root, NULL, BAD_CAST "target", BAD_CAST "old");
    if(target == NULL) {
        testLog("Error: failed to create target node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* a non-XML (plain text) buffer is parsed as a text node: this is the
     * case when the decrypted content is not an XML fragment */
    ret = xmlSecReplaceNodeBuffer(target, BAD_CAST "hello world", 11);
    if(ret < 0) {
        testLog("Error: xmlSecReplaceNodeBuffer returned %d for a plain text buffer\n", ret);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the old node must be gone and replaced by a single text node */
    if(xmlSecFindChild(root, BAD_CAST "target", NULL) != NULL) {
        testLog("Error: the target node was not removed from the tree\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    for(cur = root->children; cur != NULL; cur = cur->next) {
        if(cur->type != XML_TEXT_NODE) {
            testLog("Error: expected only a text node to replace the target node\n");
            xmlFreeDoc(doc);
            testFinishedFailure();
            return;
        }
    }
    content = xmlNodeGetContent(root);
    if(content == NULL || xmlStrcmp(content, BAD_CAST "hello world") != 0) {
        testLog("Error: unexpected content of the root node: '%s'\n",
                content ? (const char*)content : "NULL");
        xmlFree(content);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(content);

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/*
 * The replaced node may have siblings: the parsed fragment must take its
 * exact place in the parent's children list, between the previous and the
 * next sibling. This is the common case for the decrypt flow, where the
 * EncryptedData element is often followed by other elements.
 */
static void
test_xmlSecReplaceNodeBuffer_node_with_next_sibling_replaced_by_fragment(void) {
    static const xmlChar buffer[] = "<x/><y/>";
    xmlDocPtr doc = NULL;
    xmlNodePtr root;
    xmlNodePtr target;
    xmlNodePtr cur;
    int len;
    int ret;

    testStart("xmlSecReplaceNodeBuffer: a node with a next sibling is replaced by the parsed fragment in place");

    doc = xmltreeTestCreateDoc(BAD_CAST "root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    /* build <root><a/><target/><b/></root>: the target node has both a
     * previous and a next sibling, which must survive the replacement */
    cur = xmlNewChild(root, NULL, BAD_CAST "a", NULL);
    if(cur == NULL) {
        testLog("Error: failed to create the first child node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    target = xmlNewChild(root, NULL, BAD_CAST "target", NULL);
    if(target == NULL) {
        testLog("Error: failed to create target node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    cur = xmlNewChild(root, NULL, BAD_CAST "b", NULL);
    if(cur == NULL) {
        testLog("Error: failed to create the last child node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    len = xmlStrlen(buffer);
    if(len <= 0) {
        testLog("Error: buffer length is zero\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecReplaceNodeBuffer(target, buffer, (xmlSecSize)len);
    if(ret < 0) {
        testLog("Error: xmlSecReplaceNodeBuffer returned %d\n", ret);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the children must be exactly <a/>, <x/>, <y/>, <b/> in that order */
    cur = root->children;
    if((cur == NULL) || (xmlSecCheckNodeName(cur, BAD_CAST "a", NULL) != 1)) {
        testLog("Error: the first child is not <a/>\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    cur = cur->next;
    if((cur == NULL) || (xmlSecCheckNodeName(cur, BAD_CAST "x", NULL) != 1)) {
        testLog("Error: the second child is not <x/>\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    cur = cur->next;
    if((cur == NULL) || (xmlSecCheckNodeName(cur, BAD_CAST "y", NULL) != 1)) {
        testLog("Error: the third child is not <y/>\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    cur = cur->next;
    if((cur == NULL) || (xmlSecCheckNodeName(cur, BAD_CAST "b", NULL) != 1)) {
        testLog("Error: the fourth child is not <b/>\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(cur->next != NULL) {
        testLog("Error: the root node has unexpected extra children\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecReplaceNodeBufferAndReturn_node_with_next_sibling_returns_old_node(void) {
    static const xmlChar buffer[] = "<x/>";
    xmlDocPtr doc = NULL;
    xmlNodePtr root;
    xmlNodePtr target;
    xmlNodePtr replaced = NULL;
    xmlNodePtr cur;
    int len;
    int ret;

    testStart("xmlSecReplaceNodeBufferAndReturn: a node with a next sibling is replaced and the old node is returned");

    doc = xmltreeTestCreateDoc(BAD_CAST "root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    /* build <root><target/><b/></root>: the target node has a next sibling,
     * which must survive the replacement */
    target = xmlNewChild(root, NULL, BAD_CAST "target", NULL);
    if(target == NULL) {
        testLog("Error: failed to create target node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    cur = xmlNewChild(root, NULL, BAD_CAST "b", NULL);
    if(cur == NULL) {
        testLog("Error: failed to create the last child node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    len = xmlStrlen(buffer);
    if(len <= 0) {
        testLog("Error: buffer length is zero\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecReplaceNodeBufferAndReturn(target, buffer, (xmlSecSize)len, &replaced);
    if(ret < 0) {
        testLog("Error: xmlSecReplaceNodeBufferAndReturn returned %d\n", ret);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the original node must be returned and detached from the tree */
    if(replaced != target) {
        testLog("Error: expected the original node to be returned\n");
        /* on success the function detaches the target node from the tree,
         * so release it explicitly: neither xmlFreeNode(replaced) nor
         * xmlFreeDoc(doc) would free it in that case */
        xmlUnlinkNode(target);
        xmlFreeNode(target);
        xmlFreeNode(replaced);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlSecFindChild(root, BAD_CAST "target", NULL) != NULL) {
        testLog("Error: the returned node is still attached to the tree\n");
        /* here replaced == target and the node is still attached to the
         * document, so xmlFreeDoc() releases it; freeing it explicitly as
         * well would be a double-free */
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the parsed node must take the target's place, before the next sibling */
    cur = root->children;
    if((cur == NULL) || (xmlSecCheckNodeName(cur, BAD_CAST "x", NULL) != 1)) {
        testLog("Error: the first child is not <x/>\n");
        /* here replaced == target is detached from the tree, so release it
         * explicitly: xmlFreeDoc(doc) would not free it */
        xmlFreeNode(replaced);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    cur = cur->next;
    if((cur == NULL) || (xmlSecCheckNodeName(cur, BAD_CAST "b", NULL) != 1)) {
        testLog("Error: the second child is not <b/>\n");
        xmlFreeNode(replaced);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(cur->next != NULL) {
        testLog("Error: the root node has unexpected extra children\n");
        xmlFreeNode(replaced);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeNode(replaced);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecReplaceNodeBufferAndReturn_empty_buffer_returns_node(void) {
    xmlDocPtr doc = NULL;
    xmlNodePtr root;
    xmlNodePtr target;
    xmlNodePtr replaced = NULL;
    xmlChar* content;
    static const xmlSecByte emptyBuf[] = {0};
    int ret;

    testStart("xmlSecReplaceNodeBufferAndReturn: zero-size buffer returns the detached node");

    doc = xmltreeTestCreateDoc(BAD_CAST "root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    target = xmlNewChild(root, NULL, BAD_CAST "target", BAD_CAST "content");
    if(target == NULL) {
        testLog("Error: failed to create target node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecReplaceNodeBufferAndReturn(target, emptyBuf, 0, &replaced);
    if(ret < 0) {
        testLog("Error: xmlSecReplaceNodeBufferAndReturn returned %d for a zero-size buffer\n", ret);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the original node must be returned and detached from the tree */
    if(replaced != target) {
        testLog("Error: expected the original node to be returned\n");
        /* on success the function detaches the target node from the tree,
         * so release it explicitly: neither xmlFreeNode(replaced) nor
         * xmlFreeDoc(doc) would free it in that case */
        xmlUnlinkNode(target);
        xmlFreeNode(target);
        xmlFreeNode(replaced);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlSecFindChild(root, BAD_CAST "target", NULL) != NULL) {
        testLog("Error: the returned node is still attached to the tree\n");
        /* here replaced == target and the node is still attached to the
         * document, so xmlFreeDoc() releases it; freeing it explicitly as
         * well would be a double-free */
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the returned node keeps its original content and is owned by the caller */
    content = xmlNodeGetContent(replaced);
    if(content == NULL || xmlStrcmp(content, BAD_CAST "content") != 0) {
        testLog("Error: unexpected content of the returned node: '%s'\n",
                content ? (const char*)content : "NULL");
        xmlFree(content);
        xmlFreeNode(replaced);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(content);

    xmlFreeNode(replaced);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecReplaceNodeBufferAndReturn_null_buffer_zero_size(void) {
    xmlDocPtr doc = NULL;
    xmlNodePtr root;
    xmlNodePtr target;
    xmlNodePtr replaced = NULL;
    int ret;

    testStart("xmlSecReplaceNodeBufferAndReturn: NULL buffer with zero size is accepted");

    doc = xmltreeTestCreateDoc(BAD_CAST "root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    target = xmlNewChild(root, NULL, BAD_CAST "target", BAD_CAST "content");
    if(target == NULL) {
        testLog("Error: failed to create target node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* a NULL buffer is allowed when the size is zero */
    ret = xmlSecReplaceNodeBufferAndReturn(target, NULL, 0, &replaced);
    if(ret < 0) {
        testLog("Error: xmlSecReplaceNodeBufferAndReturn returned %d for a NULL buffer with zero size\n", ret);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the node must be returned and detached from the tree */
    if(replaced != target) {
        testLog("Error: expected the original node to be returned\n");
        /* on success the function detaches the target node from the tree,
         * so release it explicitly: neither xmlFreeNode(replaced) nor
         * xmlFreeDoc(doc) would free it in that case */
        xmlUnlinkNode(target);
        xmlFreeNode(target);
        xmlFreeNode(replaced);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlSecFindChild(root, BAD_CAST "target", NULL) != NULL) {
        testLog("Error: the returned node is still attached to the tree\n");
        /* here replaced == target and the node is still attached to the
         * document, so xmlFreeDoc() releases it; freeing it explicitly as
         * well would be a double-free */
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeNode(replaced);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/*
 * The document root element is a special case for the buffer replacement
 * helpers: libxml2 stores the root element's parent as the document, so it
 * passes the "node must have a parent" check while adding siblings to it (or
 * making a text node its replacement) would leave the document without a
 * single element root.
 */
static void
test_xmlSecReplaceNodeBuffer_root_element_replaced_by_element(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    const xmlChar* buf = BAD_CAST "<new attr=\"1\"><child/></new>";
    xmlAttrPtr attr;
    int ret;

    testStart("xmlSecReplaceNodeBuffer: the document root element is replaced by the parsed element");

    doc = xmltreeTestCreateDoc(BAD_CAST "old", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecReplaceNodeBuffer(xmlDocGetRootElement(doc), buf, (xmlSecSize)xmlStrlen(buf));
    if(ret < 0) {
        testLog("Error: xmlSecReplaceNodeBuffer returned %d\n", ret);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    if((root == NULL) || (xmlSecCheckNodeName(root, BAD_CAST "new", NULL) != 1)) {
        testLog("Error: the document root is not the parsed element\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if((root->next != NULL) || (doc->last != root) || (root->parent != (xmlNodePtr)doc)) {
        testLog("Error: the document does not have exactly one root element\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    attr = root->properties;
    if((attr == NULL) || (xmlSecCheckNodeName((xmlNodePtr)attr, BAD_CAST "attr", NULL) != 1)) {
        testLog("Error: the attributes of the new root element are lost\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if((root->children == NULL) || (xmlSecCheckNodeName(root->children, BAD_CAST "child", NULL) != 1)) {
        testLog("Error: the content of the new root element is lost\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecReplaceNodeBuffer_root_element_replaced_with_element_list(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    const xmlChar* buf = BAD_CAST "<a/><b/>";
    int ret;

    testStart("xmlSecReplaceNodeBuffer: the document root element cannot be replaced with several elements");

    doc = xmltreeTestCreateDoc(BAD_CAST "old", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecReplaceNodeBuffer(xmlDocGetRootElement(doc), buf, (xmlSecSize)xmlStrlen(buf));
    if(ret == 0) {
        testLog("Error: a multi element fragment was accepted as the new document root\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the document must be left alone */
    root = xmlDocGetRootElement(doc);
    if((root == NULL) || (xmlSecCheckNodeName(root, BAD_CAST "old", NULL) != 1) || (root->next != NULL)) {
        testLog("Error: the document was modified by the failed replacement\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecReplaceNodeBuffer_root_element_replaced_with_text(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    int ret;

    testStart("xmlSecReplaceNodeBuffer: the document root element cannot be replaced with a text node");

    doc = xmltreeTestCreateDoc(BAD_CAST "old", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecReplaceNodeBuffer(xmlDocGetRootElement(doc), BAD_CAST "hello", 5);
    if(ret == 0) {
        testLog("Error: a text node was accepted as the new document root\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the document must be left alone */
    root = xmlDocGetRootElement(doc);
    if((root == NULL) || (root->type != XML_ELEMENT_NODE) ||
       (xmlSecCheckNodeName(root, BAD_CAST "old", NULL) != 1) || (root->next != NULL)) {
        testLog("Error: the document was modified by the failed replacement\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/*
 * Creates a document with an &lt;old/&gt; root element and a comment before and
 * after it. Documents with comments or processing instructions around the root
 * element are common and must not prevent the detection of the root element.
 */
static xmlDocPtr
xmltreeTestCreateDocWithSiblingComments(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr comment;

    doc = xmltreeTestCreateDoc(BAD_CAST "old", NULL);
    if(doc == NULL) { return(NULL); }

    root = xmlDocGetRootElement(doc);
    comment = xmlNewDocComment(doc, BAD_CAST " leading ");
    if((comment == NULL) || (xmlAddPrevSibling(root, comment) == NULL)) {
        xmlFreeDoc(doc);
        return(NULL);
    }
    comment = xmlNewDocComment(doc, BAD_CAST " trailing ");
    if((comment == NULL) || (xmlAddNextSibling(root, comment) == NULL)) {
        xmlFreeDoc(doc);
        return(NULL);
    }
    return(doc);
}

static void
test_xmlSecReplaceNodeBuffer_root_element_with_sibling_comments(void) {
    xmlDocPtr doc;
    xmlNodePtr cur;
    xmlNodePtr root;
    const xmlChar* buf = BAD_CAST "<new><child/></new>";
    int numElements = 0;
    int ret;

    testStart("xmlSecReplaceNodeBuffer: the root element with sibling comments is replaced by the parsed element");

    doc = xmltreeTestCreateDocWithSiblingComments();
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecReplaceNodeBuffer(xmlDocGetRootElement(doc), buf, (xmlSecSize)xmlStrlen(buf));
    if(ret < 0) {
        testLog("Error: xmlSecReplaceNodeBuffer returned %d\n", ret);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* note: the root element may legitimately have comment siblings */
    root = xmlDocGetRootElement(doc);
    if((root == NULL) || (xmlSecCheckNodeName(root, BAD_CAST "new", NULL) != 1) ||
       (root->parent != (xmlNodePtr)doc)) {
        testLog("Error: the document root is not the parsed element\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if((root->children == NULL) || (xmlSecCheckNodeName(root->children, BAD_CAST "child", NULL) != 1)) {
        testLog("Error: the content of the new root element is lost\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    /* the comments must survive and the document must still have exactly one element */
    for(cur = doc->children; cur != NULL; cur = cur->next) {
        if(cur->type == XML_ELEMENT_NODE) {
            ++numElements;
        } else if(cur->type != XML_COMMENT_NODE) {
            testLog("Error: unexpected top level node type %d\n", (int)cur->type);
            xmlFreeDoc(doc);
            testFinishedFailure();
            return;
        }
    }
    if(numElements != 1) {
        testLog("Error: the document does not have exactly one root element (found %d)\n", numElements);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecReplaceNodeBuffer_root_element_with_sibling_comments_rejects_element_list(void) {
    xmlDocPtr doc;
    xmlNodePtr cur;
    xmlNodePtr root;
    const xmlChar* buf = BAD_CAST "<a/><b/>";
    int numElements = 0;
    int ret;

    testStart("xmlSecReplaceNodeBuffer: the root element with sibling comments cannot be replaced with several elements");

    doc = xmltreeTestCreateDocWithSiblingComments();
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecReplaceNodeBuffer(xmlDocGetRootElement(doc), buf, (xmlSecSize)xmlStrlen(buf));
    if(ret == 0) {
        testLog("Error: a multi element fragment was accepted as the new document root\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the document must be left alone: the old root (with its comment siblings) must stay */
    root = xmlDocGetRootElement(doc);
    if((root == NULL) || (xmlSecCheckNodeName(root, BAD_CAST "old", NULL) != 1) ||
       (root->parent != (xmlNodePtr)doc)) {
        testLog("Error: the document was modified by the failed replacement\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    for(cur = doc->children; cur != NULL; cur = cur->next) {
        if(cur->type == XML_ELEMENT_NODE) {
            ++numElements;
        }
    }
    if(numElements != 1) {
        testLog("Error: the document does not have exactly one root element (found %d)\n", numElements);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecAddIDs
 *****************************************************************************/
static void
test_xmlSecAddIDs_registers_ids(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;
    const xmlChar* ids[] = { BAD_CAST "Id", NULL };

    testStart("xmlSecAddIDs: the id attributes of the subtree are registered");

    doc = xmltreeTestCreateDoc(BAD_CAST "test", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    child = xmlNewDocNode(doc, NULL, BAD_CAST "child", NULL);
    if((xmlNewProp(root, BAD_CAST "Id", BAD_CAST "root-id") == NULL) || (child == NULL) ||
       (xmlNewProp(child, BAD_CAST "Id", BAD_CAST "child-id") == NULL) ||
       (xmlAddChild(root, child) == NULL)) {
        testLog("Error: failed to build the test tree\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecAddIDs(doc, root, ids);

    if(xmlGetID(doc, BAD_CAST "root-id") == NULL) {
        testLog("Error: the root element id was not registered\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlGetID(doc, BAD_CAST "child-id") == NULL) {
        testLog("Error: the child element id was not registered\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecAddIDs_duplicate_id_does_not_stop_registration(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child1;
    xmlNodePtr child2;
    const xmlChar* ids[] = { BAD_CAST "Id", NULL };

    testStart("xmlSecAddIDs: a duplicate id value does not stop the registration of the other ids");

    doc = xmltreeTestCreateDoc(BAD_CAST "test", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    child1 = xmlNewDocNode(doc, NULL, BAD_CAST "child1", NULL);
    child2 = xmlNewDocNode(doc, NULL, BAD_CAST "child2", NULL);
    if((xmlNewProp(root, BAD_CAST "Id", BAD_CAST "dup-id") == NULL) || (child1 == NULL) ||
       (xmlNewProp(child1, BAD_CAST "Id", BAD_CAST "dup-id") == NULL) ||
       (xmlAddChild(root, child1) == NULL) || (child2 == NULL) ||
       (xmlNewProp(child2, BAD_CAST "Id", BAD_CAST "last-id") == NULL) ||
       (xmlAddChild(root, child2) == NULL)) {
        testLog("Error: failed to build the test tree\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecAddIDs(doc, root, ids);

    /* the first attribute keeps the id and the rest of the subtree is still processed */
    if(xmlGetID(doc, BAD_CAST "dup-id") != root->properties) {
        testLog("Error: the duplicate id handling changed the registered attribute\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlGetID(doc, BAD_CAST "last-id") == NULL) {
        testLog("Error: the id following the duplicate id was not registered\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecAddIDs_empty_id_does_not_stop_registration(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;
    const xmlChar* ids[] = { BAD_CAST "Id", NULL };

    testStart("xmlSecAddIDs: an empty id value does not stop the registration of the other ids");

    doc = xmltreeTestCreateDoc(BAD_CAST "test", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    child = xmlNewDocNode(doc, NULL, BAD_CAST "child", NULL);
    if((xmlNewProp(root, BAD_CAST "Id", BAD_CAST "") == NULL) || (child == NULL) ||
       (xmlNewProp(child, BAD_CAST "Id", BAD_CAST "child-id") == NULL) ||
       (xmlAddChild(root, child) == NULL)) {
        testLog("Error: failed to build the test tree\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecAddIDs(doc, root, ids);

    /* an empty id value is rejected by libxml2 and must be skipped instead of
     * aborting the whole walk (this used to prevent the registration of every
     * id positioned after the empty one) */
    if(xmlGetID(doc, BAD_CAST "child-id") == NULL) {
        testLog("Error: the id following the empty id was not registered\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecAddIDsWithNs
 *****************************************************************************/
static void
test_xmlSecAddIDsWithNs_null_ns_registers_only_unqualified_ids(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;
    xmlNsPtr ns;
    const xmlChar* ids[] = { BAD_CAST "Id", NULL };

    testStart("xmlSecAddIDsWithNs: a NULL ns href registers unqualified ids only");

    doc = xmltreeTestCreateDoc(BAD_CAST "test", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    child = xmlNewDocNode(doc, NULL, BAD_CAST "child", NULL);
    ns = xmlNewNs(child, TEST_NS, BAD_CAST "p");
    if((xmlNewProp(root, BAD_CAST "Id", BAD_CAST "root-id") == NULL) || (child == NULL) ||
       (ns == NULL) ||
       (xmlNewNsProp(child, ns, BAD_CAST "Id", BAD_CAST "prefixed-id") == NULL) ||
       (xmlAddChild(root, child) == NULL)) {
        testLog("Error: failed to build the test tree\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if(xmlSecAddIDsWithNs(doc, root, ids, NULL) != 0) {
        testLog("Error: xmlSecAddIDsWithNs failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the unqualified id must be registered */
    if(xmlGetID(doc, BAD_CAST "root-id") == NULL) {
        testLog("Error: the unqualified id was not registered\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    /* the namespaced id must be ignored */
    if(xmlGetID(doc, BAD_CAST "prefixed-id") != NULL) {
        testLog("Error: the namespaced id was registered despite the ns mismatch\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecAddIDsWithNs_matching_ns_registers_only_qualified_ids(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;
    xmlNsPtr ns;
    xmlAttrPtr attr;
    const xmlChar* ids[] = { BAD_CAST "Id", NULL };

    testStart("xmlSecAddIDsWithNs: a matching ns href registers qualified ids only");

    doc = xmltreeTestCreateDoc(BAD_CAST "test", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    child = xmlNewDocNode(doc, NULL, BAD_CAST "child", NULL);
    ns = xmlNewNs(child, TEST_NS, BAD_CAST "p");
    if((xmlNewProp(root, BAD_CAST "Id", BAD_CAST "root-id") == NULL) || (child == NULL) ||
       (ns == NULL) ||
       (xmlNewNsProp(child, ns, BAD_CAST "Id", BAD_CAST "prefixed-id") == NULL) ||
       (xmlAddChild(root, child) == NULL)) {
        testLog("Error: failed to build the test tree\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if(xmlSecAddIDsWithNs(doc, root, ids, TEST_NS) != 0) {
        testLog("Error: xmlSecAddIDsWithNs failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the unqualified id must be ignored */
    if(xmlGetID(doc, BAD_CAST "root-id") != NULL) {
        testLog("Error: the unqualified id was registered despite the ns mismatch\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    /* the namespaced id must be registered */
    attr = xmlGetID(doc, BAD_CAST "prefixed-id");
    if((attr == NULL) || (attr->parent != child)) {
        testLog("Error: the namespaced id was not registered\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecAddIDsWithNs_other_ns_registers_nothing(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;
    xmlNsPtr ns;
    const xmlChar* ids[] = { BAD_CAST "Id", NULL };

    testStart("xmlSecAddIDsWithNs: an unrelated ns href registers no ids");

    doc = xmltreeTestCreateDoc(BAD_CAST "test", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    child = xmlNewDocNode(doc, NULL, BAD_CAST "child", NULL);
    ns = xmlNewNs(child, TEST_NS, BAD_CAST "p");
    if((xmlNewProp(root, BAD_CAST "Id", BAD_CAST "root-id") == NULL) || (child == NULL) ||
       (ns == NULL) ||
       (xmlNewNsProp(child, ns, BAD_CAST "Id", BAD_CAST "prefixed-id") == NULL) ||
       (xmlAddChild(root, child) == NULL)) {
        testLog("Error: failed to build the test tree\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if(xmlSecAddIDsWithNs(doc, root, ids, BAD_CAST "http://other.ns") != 0) {
        testLog("Error: xmlSecAddIDsWithNs failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if((xmlGetID(doc, BAD_CAST "root-id") != NULL) || (xmlGetID(doc, BAD_CAST "prefixed-id") != NULL)) {
        testLog("Error: an id was registered despite the ns mismatch\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecAddIDsWithNodeName
 *****************************************************************************/
static void
test_xmlSecAddIDsWithNodeName_only_matching_element_name(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;
    xmlNodePtr other;
    xmlNodePtr nested;
    xmlNsPtr ns;
    const xmlChar* ids[] = { BAD_CAST "Id", NULL };

    testStart("xmlSecAddIDsWithNodeName: only elements with the given name register ids");

    doc = xmltreeTestCreateDoc(BAD_CAST "test", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    child = xmlNewDocNode(doc, NULL, BAD_CAST "child", NULL);
    other = xmlNewDocNode(doc, NULL, BAD_CAST "other", NULL);
    nested = xmlNewDocNode(doc, NULL, BAD_CAST "child", NULL);
    if((child == NULL) || (other == NULL) || (nested == NULL) ||
       (xmlNewProp(root, BAD_CAST "Id", BAD_CAST "root-id") == NULL) ||
       ((ns = xmlNewNs(child, TEST_NS, BAD_CAST "p")) == NULL) ||
       (xmlNewNsProp(child, ns, BAD_CAST "Id", BAD_CAST "namespaced-attr-id") == NULL) ||
       (xmlNewProp(other, BAD_CAST "Id", BAD_CAST "other-id") == NULL) ||
       (xmlNewProp(nested, BAD_CAST "Id", BAD_CAST "nested-id") == NULL) ||
       (xmlAddChild(root, child) == NULL) ||
       (xmlAddChild(root, other) == NULL) ||
       (xmlAddChild(other, nested) == NULL)) {
        testLog("Error: failed to build the test tree\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if(xmlSecAddIDsWithNodeName(doc, root, ids, BAD_CAST "child", NULL) != 0) {
        testLog("Error: xmlSecAddIDsWithNodeName failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* matching elements register, even nested and with a namespaced attribute */
    if((xmlGetID(doc, BAD_CAST "namespaced-attr-id") == NULL) ||
       (xmlGetID(doc, BAD_CAST "nested-id") == NULL)) {
        testLog("Error: an id of a matching element was not registered\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    /* elements with other names do not register */
    if((xmlGetID(doc, BAD_CAST "root-id") != NULL) || (xmlGetID(doc, BAD_CAST "other-id") != NULL)) {
        testLog("Error: an id of a non-matching element was registered\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecAddIDsWithNodeName_matching_ns_registers_only_qualified_elements(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;
    xmlNodePtr plain;
    xmlNodePtr other;
    xmlNsPtr ns;
    xmlNsPtr otherNs;
    const xmlChar* ids[] = { BAD_CAST "Id", NULL };

    testStart("xmlSecAddIDsWithNodeName: a matching ns href registers qualified elements only");

    doc = xmltreeTestCreateDoc(BAD_CAST "test", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    child = xmlNewDocNode(doc, NULL, BAD_CAST "child", NULL);
    plain = xmlNewDocNode(doc, NULL, BAD_CAST "child", NULL);
    other = xmlNewDocNode(doc, NULL, BAD_CAST "other", NULL);
    if((child == NULL) || (plain == NULL) || (other == NULL) ||
       ((ns = xmlNewNs(child, TEST_NS, BAD_CAST "p")) == NULL) ||
       ((otherNs = xmlNewNs(other, TEST_NS, BAD_CAST "p")) == NULL) ||
       (xmlNewProp(child, BAD_CAST "Id", BAD_CAST "prefixed-id") == NULL) ||
       (xmlNewProp(plain, BAD_CAST "Id", BAD_CAST "plain-id") == NULL) ||
       (xmlNewProp(other, BAD_CAST "Id", BAD_CAST "other-id") == NULL) ||
       (xmlAddChild(root, child) == NULL) ||
       (xmlAddChild(root, plain) == NULL) ||
       (xmlAddChild(root, other) == NULL)) {
        testLog("Error: failed to build the test tree\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSetNs(child, ns);
    xmlSetNs(other, otherNs);
    if((child->ns == NULL) || (other->ns == NULL)) {
        testLog("Error: failed to set the element namespaces\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if(xmlSecAddIDsWithNodeName(doc, root, ids, BAD_CAST "child", TEST_NS) != 0) {
        testLog("Error: xmlSecAddIDsWithNodeName failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* only the element with both the name and the namespace registers */
    if(xmlGetID(doc, BAD_CAST "prefixed-id") == NULL) {
        testLog("Error: the qualified matching id was not registered\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if((xmlGetID(doc, BAD_CAST "plain-id") != NULL) || (xmlGetID(doc, BAD_CAST "other-id") != NULL)) {
        testLog("Error: an id of an element with a mismatching name or namespace was registered\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecAddIDsWithNodeName_null_ns_registers_any_namespace(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;
    xmlNodePtr plain;
    xmlNodePtr other;
    xmlNsPtr ns;
    xmlNsPtr otherNs;
    const xmlChar* ids[] = { BAD_CAST "Id", NULL };

    testStart("xmlSecAddIDsWithNodeName: a NULL ns href registers matching elements in any namespace");

    doc = xmltreeTestCreateDoc(BAD_CAST "test", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    child = xmlNewDocNode(doc, NULL, BAD_CAST "child", NULL);
    plain = xmlNewDocNode(doc, NULL, BAD_CAST "child", NULL);
    other = xmlNewDocNode(doc, NULL, BAD_CAST "other", NULL);
    if((child == NULL) || (plain == NULL) || (other == NULL) ||
       ((ns = xmlNewNs(child, TEST_NS, BAD_CAST "p")) == NULL) ||
       ((otherNs = xmlNewNs(other, TEST_NS, BAD_CAST "p")) == NULL) ||
       (xmlNewProp(child, BAD_CAST "Id", BAD_CAST "prefixed-id") == NULL) ||
       (xmlNewProp(plain, BAD_CAST "Id", BAD_CAST "plain-id") == NULL) ||
       (xmlNewProp(other, BAD_CAST "Id", BAD_CAST "other-id") == NULL) ||
       (xmlAddChild(root, child) == NULL) ||
       (xmlAddChild(root, plain) == NULL) ||
       (xmlAddChild(root, other) == NULL)) {
        testLog("Error: failed to build the test tree\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSetNs(child, ns);
    xmlSetNs(other, otherNs);
    if((child->ns == NULL) || (other->ns == NULL)) {
        testLog("Error: failed to set the element namespaces\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if(xmlSecAddIDsWithNodeName(doc, root, ids, BAD_CAST "child", NULL) != 0) {
        testLog("Error: xmlSecAddIDsWithNodeName failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* qualified and unqualified matching elements both register */
    if((xmlGetID(doc, BAD_CAST "prefixed-id") == NULL) || (xmlGetID(doc, BAD_CAST "plain-id") == NULL)) {
        testLog("Error: an id of a matching element was not registered\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlGetID(doc, BAD_CAST "other-id") != NULL) {
        testLog("Error: an id of a non-matching element was registered\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecAddIDsWithNodeName_empty_ns_registers_only_no_namespace_elements(void) {
    static const char xml[] =
        "<test>"
        "<child Id=\"plain-id\"/>"
        "<child xmlns=\"\" Id=\"empty-ns-id\"/>"
        "<p:child xmlns:p=\"http://test.ns\" Id=\"prefixed-id\"/>"
        "<other Id=\"other-id\"/>"
        "</test>";
    xmlDocPtr doc;
    xmlNodePtr root;
    const xmlChar* ids[] = { BAD_CAST "Id", NULL };

    testStart("xmlSecAddIDsWithNodeName: an empty ns href registers no-namespace elements only");

    doc = xmlReadMemory(xml, (int)sizeof(xml) - 1, "test.xml", NULL, 0);
    if(doc == NULL) {
        testLog("Error: failed to parse the test doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(root == NULL) {
        testLog("Error: failed to get the root element\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if(xmlSecAddIDsWithNodeName(doc, root, ids, BAD_CAST "child", BAD_CAST "") != 0) {
        testLog("Error: xmlSecAddIDsWithNodeName failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* both plain and xmlns="" elements are in no namespace and register */
    if((xmlGetID(doc, BAD_CAST "plain-id") == NULL) || (xmlGetID(doc, BAD_CAST "empty-ns-id") == NULL)) {
        testLog("Error: an id of a no-namespace matching element was not registered\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    /* namespaced and differently named elements do not register */
    if((xmlGetID(doc, BAD_CAST "prefixed-id") != NULL) || (xmlGetID(doc, BAD_CAST "other-id") != NULL)) {
        testLog("Error: an id of a namespaced or differently named element was registered\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecReplaceContent / xmlSecReplaceContentAndReturn
 *****************************************************************************/
/*
 * Note: xmlSecReplaceContent() replaces the content of a node with the new
 * node itself: after a successful call, the new node (name, namespace,
 * attributes and subtree intact) becomes a child of the original node,
 * i.e. <node><newNode>...</newNode></node>; the old content is removed
 * (or detached into *replaced by the AndReturn variant). This is the behavior
 * the callers rely on: src/xmlenc.c nests <enc:EncryptedData> inside the
 * original element when encrypting its content, and
 * xmlSecTmplTransformAddXsltStylesheet() in src/templates.c nests the
 * <xsl:stylesheet> root inside the <ds:Transform> node.
 */
static void
test_xmlSecReplaceContent_new_node_becomes_child(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr node;
    xmlNodePtr x;
    xmlNodePtr y;
    xmlNodePtr newNode;
    xmlNodePtr cur;
    xmlChar* content;
    int children;
    int ret;

    testStart("xmlSecReplaceContent: the new node itself becomes the node's content");

    doc = xmltreeTestCreateDoc(BAD_CAST "root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    node = xmlNewChild(root, NULL, BAD_CAST "node", NULL);
    x = xmlNewChild(node, NULL, BAD_CAST "x", BAD_CAST "old-x");
    y = xmlNewChild(node, NULL, BAD_CAST "y", BAD_CAST "old-y");
    newNode = xmlNewChild(root, NULL, BAD_CAST "new", BAD_CAST "payload");
    if((node == NULL) || (x == NULL) || (y == NULL) || (newNode == NULL)) {
        testLog("Error: failed to create nodes\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecReplaceContent(node, newNode);
    if(ret < 0) {
        testLog("Error: xmlSecReplaceContent returned %d\n", ret);
        /* on error the newNode may have been detached from the tree and is
           then owned by the caller (see the xmlSecReplaceContent docs) */
        xmlUnlinkNode(newNode);
        xmlFreeNode(newNode);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the old content must be removed */
    if((xmlSecFindChild(node, BAD_CAST "x", NULL) != NULL) ||
       (xmlSecFindChild(node, BAD_CAST "y", NULL) != NULL)) {
        testLog("Error: the old content was not removed from the node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the new node itself (not its children) must be the only child of node */
    if((node->children != newNode) || (node->last != newNode) ||
       (newNode->prev != NULL) || (newNode->next != NULL)) {
        testLog("Error: the new node is not the only child of the node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(newNode->parent != node) {
        testLog("Error: the new node's parent does not point to the node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the new node must keep its own name and subtree */
    if(xmlStrcmp(newNode->name, BAD_CAST "new") != 0) {
        testLog("Error: the new node's name was changed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    children = 0;
    for(cur = newNode->children; cur != NULL; cur = cur->next) {
        children++;
    }
    if(children != 1) {
        testLog("Error: expected the new node to keep its single child, got %d\n", children);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    content = xmlNodeGetContent(newNode);
    if((content == NULL) || (xmlStrcmp(content, BAD_CAST "payload") != 0)) {
        testLog("Error: unexpected content of the new node: '%s'\n",
                content ? (const char*)content : "NULL");
        xmlFree(content);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(content);

    /* the new node must no longer be a child of the root */
    if(xmlSecFindChild(root, BAD_CAST "new", NULL) != NULL) {
        testLog("Error: the new node is still a child of the root node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecReplaceContent_same_node_fails(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr node;
    xmlNodePtr child;
    int ret;

    testStart("xmlSecReplaceContent: replacing a node's content with the node itself fails");

    doc = xmltreeTestCreateDoc(BAD_CAST "root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    node = xmlNewChild(root, NULL, BAD_CAST "node", NULL);
    child = xmlNewChild(node, NULL, BAD_CAST "child", NULL);
    if((node == NULL) || (child == NULL)) {
        testLog("Error: failed to create nodes\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecReplaceContent(node, node);
    if(ret >= 0) {
        testLog("Error: xmlSecReplaceContent accepted a node as its own content\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the check happens before the tree is modified */
    if(xmlSecFindChild(node, BAD_CAST "child", NULL) != child) {
        testLog("Error: the tree was modified after the failed replacement\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecReplaceContent_new_node_descendant_fails(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr node;
    xmlNodePtr child;
    int ret;

    testStart("xmlSecReplaceContent: a descendant of the node cannot be the new content");

    doc = xmltreeTestCreateDoc(BAD_CAST "root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    node = xmlNewChild(root, NULL, BAD_CAST "node", NULL);
    child = xmlNewChild(node, NULL, BAD_CAST "child", NULL);
    if((node == NULL) || (child == NULL)) {
        testLog("Error: failed to create nodes\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecReplaceContent(node, child);
    if(ret >= 0) {
        testLog("Error: xmlSecReplaceContent accepted a descendant of the node as the new content\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* on error the state of the tree is left as is; the caller owns the cleanup */
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecReplaceContent_new_node_ancestor_fails(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr node;
    xmlNodePtr child;
    int ret;

    testStart("xmlSecReplaceContent: an ancestor of the node cannot be the new content");

    doc = xmltreeTestCreateDoc(BAD_CAST "root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    node = xmlNewChild(root, NULL, BAD_CAST "node", NULL);
    child = xmlNewChild(node, NULL, BAD_CAST "child", NULL);
    if((node == NULL) || (child == NULL)) {
        testLog("Error: failed to create nodes\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecReplaceContent(child, node);
    if(ret >= 0) {
        testLog("Error: xmlSecReplaceContent accepted an ancestor of the node as the new content\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* on error the state of the tree is left as is; the caller owns the cleanup */
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecReplaceContent_cross_document_new_node(void) {
    xmlDocPtr doc;
    xmlDocPtr extDoc;
    xmlNodePtr root;
    xmlNodePtr node;
    xmlNodePtr newNode;
    xmlChar* content;
    int ret;

    testStart("xmlSecReplaceContent: the new node from a different document is moved into the node");

    doc = xmltreeTestCreateDoc(BAD_CAST "root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    node = xmlNewChild(root, NULL, BAD_CAST "node", BAD_CAST "old");
    if(node == NULL) {
        testLog("Error: failed to create node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the new node is the root of a different document (the
     * xmlSecTmplTransformAddXsltStylesheet() case in src/templates.c) */
    extDoc = xmlNewDoc(BAD_CAST "1.0");
    if(extDoc == NULL) {
        testLog("Error: failed to create the external doc\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    newNode = xmlNewDocNode(extDoc, NULL, BAD_CAST "imported", BAD_CAST "payload");
    if(newNode == NULL) {
        testLog("Error: failed to create the external node\n");
        xmlFreeDoc(extDoc);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlDocSetRootElement(extDoc, newNode);

    ret = xmlSecReplaceContent(node, newNode);
    if(ret < 0) {
        testLog("Error: xmlSecReplaceContent returned %d\n", ret);
        /* on error the newNode may have been detached from its tree and is
           then owned by the caller (see the xmlSecReplaceContent docs) */
        xmlUnlinkNode(newNode);
        xmlFreeNode(newNode);
        xmlFreeDoc(extDoc);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if((node->children != newNode) || (node->last != newNode) ||
       (newNode->parent != node) || (newNode->next != NULL)) {
        testLog("Error: the external node was not placed into the node\n");
        xmlFreeDoc(extDoc);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* as in src/templates.c, make sure the moved subtree points at the
     * target document */
#if LIBXML_VERSION < 21300
    xmlSetTreeDoc(newNode, doc);
#else  /* LIBXML_VERSION < 21300 */
    if(xmlSetTreeDoc(newNode, doc) < 0) {
        testLog("Error: xmlSetTreeDoc returned an error\n");
        xmlFreeDoc(extDoc);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
#endif /* LIBXML_VERSION < 21300 */

    content = xmlNodeGetContent(node);
    if((content == NULL) || (xmlStrcmp(content, BAD_CAST "payload") != 0)) {
        testLog("Error: unexpected content of the node: '%s'\n",
                content ? (const char*)content : "NULL");
        xmlFree(content);
        xmlFreeDoc(extDoc);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(content);

    /* the external document no longer references the moved node */
    if(extDoc->children != NULL) {
        testLog("Error: the external document still references the moved node\n");
        xmlFreeDoc(extDoc);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(extDoc);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecReplaceContentAndReturn_returns_old_content_in_order(void) {
    static const xmlChar* expectedNames[] = { BAD_CAST "a", BAD_CAST "b", BAD_CAST "c" };
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr node;
    xmlNodePtr newNode;
    xmlNodePtr replaced;
    xmlNodePtr cur;
    int idx;
    int ret;

    testStart("xmlSecReplaceContentAndReturn: the old content is returned detached in the original order");

    doc = xmltreeTestCreateDoc(BAD_CAST "root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    node = xmlNewChild(root, NULL, BAD_CAST "node", NULL);
    (void)xmlNewChild(node, NULL, BAD_CAST "a", BAD_CAST "1");
    (void)xmlNewChild(node, NULL, BAD_CAST "b", BAD_CAST "2");
    (void)xmlNewChild(node, NULL, BAD_CAST "c", BAD_CAST "3");
    newNode = xmlNewChild(root, NULL, BAD_CAST "new", NULL);
    if((node == NULL) || (newNode == NULL)) {
        testLog("Error: failed to create nodes\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    replaced = NULL;
    ret = xmlSecReplaceContentAndReturn(node, newNode, &replaced);
    if(ret < 0) {
        testLog("Error: xmlSecReplaceContentAndReturn returned %d\n", ret);
        /* on error the old content may have been detached into 'replaced'
           (caller-owned) and the newNode may have been detached as well */
        if(replaced != NULL) {
            xmlFreeNodeList(replaced);
        }
        xmlUnlinkNode(newNode);
        xmlFreeNode(newNode);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if((node->children != newNode) || (newNode->parent != node)) {
        testLog("Error: the new node was not placed into the node\n");
        xmlFreeNodeList(replaced);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if(replaced == NULL) {
        testLog("Error: the replaced content was not returned\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the old children must be detached and linked in the original order */
    idx = 0;
    for(cur = replaced; cur != NULL; cur = cur->next) {
        if(cur->parent != NULL) {
            testLog("Error: a replaced child is still attached to the tree\n");
            xmlFreeNodeList(replaced);
            xmlFreeDoc(doc);
            testFinishedFailure();
            return;
        }
        if(idx >= 3) {
            testLog("Error: the replaced list has more children than expected\n");
            xmlFreeNodeList(replaced);
            xmlFreeDoc(doc);
            testFinishedFailure();
            return;
        }
        if(xmlStrcmp(cur->name, expectedNames[idx]) != 0) {
            testLog("Error: unexpected name or order in the replaced list\n");
            xmlFreeNodeList(replaced);
            xmlFreeDoc(doc);
            testFinishedFailure();
            return;
        }
        idx++;
    }
    if(idx != 3) {
        testLog("Error: expected 3 replaced children, got %d\n", idx);
        xmlFreeNodeList(replaced);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(replaced->prev != NULL) {
        testLog("Error: the first replaced child has a non-NULL prev pointer\n");
        xmlFreeNodeList(replaced);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the replaced list is owned by the caller */
    xmlFreeNodeList(replaced);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecReplaceContentAndReturn_empty_node_returns_null(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr node;
    xmlNodePtr newNode;
    xmlNodePtr replaced;
    int ret;

    testStart("xmlSecReplaceContentAndReturn: an empty node yields a NULL replaced list");

    doc = xmltreeTestCreateDoc(BAD_CAST "root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    node = xmlNewChild(root, NULL, BAD_CAST "node", NULL);
    newNode = xmlNewChild(root, NULL, BAD_CAST "new", NULL);
    if((node == NULL) || (newNode == NULL)) {
        testLog("Error: failed to create nodes\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* use a non-NULL sentinel to make sure the function initializes *replaced */
    replaced = node;
    ret = xmlSecReplaceContentAndReturn(node, newNode, &replaced);
    if(ret < 0) {
        testLog("Error: xmlSecReplaceContentAndReturn returned %d\n", ret);
        /* on error the newNode may have been detached from the tree and is
           then owned by the caller; 'replaced' is left as-is because it may
           still hold the non-NULL sentinel pointing inside the doc */
        xmlUnlinkNode(newNode);
        xmlFreeNode(newNode);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if(replaced != NULL) {
        testLog("Error: expected a NULL replaced list for an empty node\n");
        xmlFreeNodeList(replaced);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if((node->children != newNode) || (newNode->parent != node)) {
        testLog("Error: the new node was not placed into the node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecGetNodeContentAndTrim_vertTab_formFeed_not_trimmed(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlChar* content;

    testStart("xmlSecGetNodeContentAndTrim: vertical tab and form feed are not trimmed");

    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(xmlSecNodeSetContent(root, BAD_CAST "\v hello \f") < 0) {
        testLog("Error: failed to set node content\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* '\v' (0x0B) and '\f' (0x0C) are not XML whitespace (they are not even
     * allowed by XML 1.0 and can only come from an in-memory built tree), so
     * trimming must stop at them and the content must be returned unchanged */
    content = xmlSecGetNodeContentAndTrim(root);
    if(content == NULL || xmlStrcmp(content, BAD_CAST "\v hello \f") != 0) {
        testLog("Error: expected '\\v hello \\f', got '%s'\n", content ? (char*)content : "NULL");
        xmlFree(content);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(content);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecGetNodeContentAsSize_vertTab_fails(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlSecSize val = 0;
    int ret;

    testStart("xmlSecGetNodeContentAsSize: vertical tab is not whitespace");

    /* case 1: '\v'-only content used to be trimmed as whitespace and yield
     * the default value; now it is not a number and the parse must fail */
    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(xmlSecNodeSetContent(root, BAD_CAST "\v") < 0) {
        testLog("Error: failed to set node content\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecGetNodeContentAsSize(root, 7, &val);
    if(ret >= 0) {
        testLog("Error: expected failure for content '\\v', got ret=%d val=%u\n",
            ret, (unsigned int)val);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);

    /* case 2: a trailing '\v' used to be trimmed so "123\v" parsed as 123;
     * now it is trailing garbage and the parse must fail */
    doc = xmltreeTestCreateDoc(BAD_CAST "Root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(xmlSecNodeSetContent(root, BAD_CAST "123\v") < 0) {
        testLog("Error: failed to set node content\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecGetNodeContentAsSize(root, 0, &val);
    if(ret >= 0) {
        testLog("Error: expected failure for content '123\\v', got ret=%d val=%u\n",
            ret, (unsigned int)val);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFreeDoc(doc);

    testFinishedSuccess();
}

/*
 * When the node moved into the target tree is the document element of another
 * document that has no ->parent link (an inconsistent tree), the fixup in
 * xmlSecReplaceContentAndReturn() must clear both 'children' and 'last' of the
 * source document, just like xmlUnlinkNode() does for a consistent tree.
 */
static void
test_xmlSecReplaceContentAndReturn_inconsistent_tree_doc_last(void) {
    xmlDocPtr doc;
    xmlDocPtr extDoc;
    xmlNodePtr node;
    xmlNodePtr newNode;
    int ret;

    testStart("xmlSecReplaceContent: moving a parent-less document element clears 'children' and 'last'");

    doc = xmltreeTestCreateDoc(BAD_CAST "root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    node = xmlNewChild(xmlDocGetRootElement(doc), NULL, BAD_CAST "node", NULL);
    if(node == NULL) {
        testLog("Error: failed to create node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    extDoc = xmlNewDoc(BAD_CAST "1.0");
    newNode = (extDoc != NULL) ? xmlNewDocNode(extDoc, NULL, BAD_CAST "imported", NULL) : NULL;
    if((extDoc == NULL) || (newNode == NULL)) {
        testLog("Error: failed to create the external doc\n");
        xmlFreeDoc(extDoc);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlDocSetRootElement(extDoc, newNode);

    /* make the source tree inconsistent on purpose: a document element without
     * the parent link back to the document */
    newNode->parent = NULL;

    ret = xmlSecReplaceContent(node, newNode);
    if(ret < 0) {
        testLog("Error: xmlSecReplaceContent returned %d\n", ret);
        xmlUnlinkNode(newNode);
        xmlFreeNode(newNode);
        xmlFreeDoc(extDoc);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if(node->children != newNode) {
        testLog("Error: the external node was not placed into the node\n");
        xmlFreeDoc(extDoc);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(extDoc->children != NULL) {
        testLog("Error: the source document still points at the moved node via 'children'\n");
        xmlFreeDoc(extDoc);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(extDoc->last != NULL) {
        testLog("Error: the source document still points at the moved node via 'last'\n");
        xmlFreeDoc(extDoc);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(extDoc);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/******************************************************************************
 * regression tests for node replacement, namespace matching, tree walking
 * and QName resolution edge cases
 *****************************************************************************/
static void
test_xmlSecReplaceNodeBuffer_root_element_empty_buffer_fails(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    static const xmlSecByte emptyBuf[] = {0};
    int ret;

    testStart("xmlSecReplaceNodeBuffer: the document root element cannot be removed with an empty buffer");

    doc = xmltreeTestCreateDoc(BAD_CAST "root", NULL);
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);

    ret = xmlSecReplaceNodeBuffer(root, emptyBuf, 0);
    if(ret >= 0) {
        testLog("Error: xmlSecReplaceNodeBuffer removed the document root element with an empty buffer\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the root element must be left intact */
    if(xmlDocGetRootElement(doc) != root) {
        testLog("Error: the document root element was removed or replaced\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecReplaceNodeBufferAndReturn_second_top_level_element(void) {
    xmlDocPtr doc;
    xmlNodePtr root1;
    xmlNodePtr root2;
    xmlNodePtr replaced = NULL;
    xmlNodePtr cur;
    static const xmlSecByte buf[] = "<new/>";
    int ret;
    int found = 0;

    testStart("xmlSecReplaceNodeBufferAndReturn: a non first top level element is not treated as the document root");

    /* the parser rejects documents with several top level elements, so build
     * such a malformed document manually */
    doc = xmlNewDoc(BAD_CAST "1.0");
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }
    root1 = xmlNewDocNode(doc, NULL, BAD_CAST "Root1", NULL);
    root2 = xmlNewDocNode(doc, NULL, BAD_CAST "Root2", NULL);
    if((root1 == NULL) || (root2 == NULL)) {
        testLog("Error: failed to create the top level nodes\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if((xmlAddChild((xmlNodePtr)doc, root1) == NULL) ||
       (xmlAddChild((xmlNodePtr)doc, root2) == NULL)) {
        testLog("Error: failed to add the top level nodes\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecReplaceNodeBufferAndReturn(root2, buf, (xmlSecSize)(sizeof(buf) - 1), &replaced);
    if(ret < 0) {
        testLog("Error: xmlSecReplaceNodeBufferAndReturn returned %d\n", ret);
        /* on failure the function frees the target node on some paths but
         * leaves it attached on others; in both cases the document cleanup
         * below is safe */
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the returned node must be the one passed in */
    if(replaced != root2) {
        testLog("Error: expected the original node to be returned\n");
        /* best effort cleanup: release the node passed in (detached on
         * success) and the returned one (owned by the caller) */
        xmlUnlinkNode(root2);
        xmlFreeNode(root2);
        if(replaced != NULL) {
            xmlUnlinkNode(replaced);
            xmlFreeNode(replaced);
        }
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the first top level element is the document root: it must be left
     * intact (the parent based root detection replaced it instead) */
    if(xmlDocGetRootElement(doc) != root1) {
        testLog("Error: the document root element was replaced\n");
        /* the returned node is still attached to the document in this case,
         * so xmlFreeDoc() releases it; freeing it explicitly as well would
         * be a double-free */
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the returned node must be detached from the tree and owned by the
     * caller: a still attached node would dangle in the document */
    if(root2->parent != NULL) {
        testLog("Error: the returned node is still attached to the tree\n");
        /* xmlFreeDoc() releases the still attached node */
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the parsed replacement must be linked into the document */
    for(cur = doc->children; cur != NULL; cur = cur->next) {
        if((cur->type == XML_ELEMENT_NODE) && (xmlStrcmp(cur->name, BAD_CAST "new") == 0)) {
            found = 1;
            break;
        }
    }
    if(!found) {
        testLog("Error: the parsed replacement node is lost\n");
        xmlFreeNode(replaced);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeNode(replaced);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecCheckNodeName_xmlns_empty(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;

    testStart("xmlSecCheckNodeName: xmlns=\"\" elements match a NULL ns, default-ns elements do not");

    doc = xmlReadMemory("<Root xmlns=\"urn:outer\"><Child xmlns=\"\"/></Root>",
                        (int)sizeof("<Root xmlns=\"urn:outer\"><Child xmlns=\"\"/></Root>") - 1,
                        "test.xml", NULL, 0);
    if(doc == NULL) {
        testLog("Error: failed to parse the test doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    child = xmlSecGetNextElementNode(root->children);
    if((child == NULL) || (xmlStrcmp(child->name, BAD_CAST "Child") != 0)) {
        testLog("Error: failed to find the test child node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* an element explicitly put into no namespace (xmlns="") matches a NULL ns */
    if(xmlSecCheckNodeName(child, BAD_CAST "Child", NULL) != 1) {
        testLog("Error: the xmlns=\"\" element did not match a NULL ns\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    /* an element in a default namespace does not match a NULL ns */
    if(xmlSecCheckNodeName(root, BAD_CAST "Root", NULL) != 0) {
        testLog("Error: the default-ns element matched a NULL ns\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    /* an empty string is not the representation of "no namespace" */
    if(xmlSecCheckNodeName(child, BAD_CAST "Child", BAD_CAST "") != 0) {
        testLog("Error: the xmlns=\"\" element matched an empty string ns\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecGetNodeNsHref_non_element_nodes_have_no_namespace(void) {
    static const char xml[] = "<Root xmlns=\"urn:outer\" attr=\"1\"><!--c-->text</Root>";
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr cur;
    xmlAttrPtr attr;

    testStart("xmlSecGetNodeNsHref: non element nodes have no namespace inside a default namespace");

    doc = xmlReadMemory(xml, (int)sizeof(xml) - 1, "test.xml", NULL, 0);
    if(doc == NULL) {
        testLog("Error: failed to parse the test doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(root == NULL) {
        testLog("Error: the test doc has no root element\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* sanity check: an element inherits the default namespace */
    if((xmlSecGetNodeNsHref(root) == NULL) ||
       (xmlStrcmp(xmlSecGetNodeNsHref(root), BAD_CAST "urn:outer") != 0)) {
        testLog("Error: the element did not report the default namespace\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the default namespace does not apply to unprefixed attributes */
    attr = root->properties;
    if((attr == NULL) || (xmlStrcmp(attr->name, BAD_CAST "attr") != 0)) {
        testLog("Error: failed to find the test attribute\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlSecGetNodeNsHref((xmlNodePtr)attr) != NULL) {
        testLog("Error: the unprefixed attribute reported a namespace\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the other non element nodes (comment, text) carry no namespace either */
    for(cur = root->children; cur != NULL; cur = cur->next) {
        if((cur->type != XML_ELEMENT_NODE) && (xmlSecGetNodeNsHref(cur) != NULL)) {
            testLog("Error: a non element node reported a namespace\n");
            xmlFreeDoc(doc);
            testFinishedFailure();
            return;
        }
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecDepthFirstTreeWalk_html_document(void) {
    xmlDocPtr doc;
    xmlTreeWalkTestCtx ctx;

    testStart("xmlSecDepthFirstTreeWalk: an HTML document node is walked");

    doc = (xmlDocPtr)htmlReadMemory("<html><head><title>t</title></head><body><p>hi</p></body></html>",
                                    (int)sizeof("<html><head><title>t</title></head><body><p>hi</p></body></html>") - 1,
                                    NULL, NULL, 0);
    if(doc == NULL) {
        testLog("Error: failed to parse the test html doc\n");
        testFinishedFailure();
        return;
    }

    ctx.count = 0;
    if(xmlSecDepthFirstTreeWalk((xmlNodePtr)doc, xmlTreeWalkTestCollect, &ctx) != 0) {
        testLog("Error: xmlSecDepthFirstTreeWalk failed\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the doc, html, head, title, its text, body, p and its text are at least 8 nodes */
    if(ctx.count < 8) {
        testLog("Error: only %d nodes were visited under the html document node\n", ctx.count);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static xmlSecQName2IntegerInfo qname2IntegerTestInfo[] = {
    { TEST_NS,                  BAD_CAST "one",  1 },
    { NULL,                     BAD_CAST "bare", 2 },
    { BAD_CAST "urn:default",   BAD_CAST "two",  3 },
    { NULL,                     NULL,            0 }
};

static void
test_xmlSecQName2IntegerGetIntegerFromString_unprefixed(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    int value;

    testStart("xmlSecQName2IntegerGetIntegerFromString: an unprefixed qname does not use the default namespace");

    doc = xmlReadMemory("<Root xmlns:m=\"http://test.ns\" xmlns=\"urn:default\"><V>m:one</V></Root>",
                        (int)sizeof("<Root xmlns:m=\"http://test.ns\" xmlns=\"urn:default\"><V>m:one</V></Root>") - 1,
                        "test.xml", NULL, 0);
    if(doc == NULL) {
        testLog("Error: failed to parse the test doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);

    /* a prefixed qname resolves through its prefix */
    if((xmlSecQName2IntegerGetIntegerFromString(qname2IntegerTestInfo, root, BAD_CAST "m:one", &value) != 0) ||
       (value != 1)) {
        testLog("Error: the prefixed qname did not resolve\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    /* an unprefixed qname must not resolve through the default namespace,
     * even when a table entry matches the default namespace href */
    if(xmlSecQName2IntegerGetIntegerFromString(qname2IntegerTestInfo, root, BAD_CAST "two", &value) >= 0) {
        testLog("Error: the unprefixed qname resolved through the default namespace\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    /* an unprefixed qname matches a table entry with no namespace */
    if((xmlSecQName2IntegerGetIntegerFromString(qname2IntegerTestInfo, root, BAD_CAST "bare", &value) != 0) ||
       (value != 2)) {
        testLog("Error: the unprefixed qname did not match the no-namespace table entry\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static xmlSecQName2BitMaskInfo qname2BitMaskTestInfo[] = {
    { TEST_NS,                  BAD_CAST "one",   0x1 },
    { NULL,                     BAD_CAST "plain", 0x2 },
    { BAD_CAST "urn:default",   BAD_CAST "two",   0x4 },
    { NULL,                     NULL,             0 }
};

static void
test_xmlSecQName2BitMaskGetBitMaskFromString_unprefixed(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlSecBitMask mask;

    testStart("xmlSecQName2BitMaskGetBitMaskFromString: an unprefixed qname does not use the default namespace");

    doc = xmlReadMemory("<Root xmlns:m=\"http://test.ns\" xmlns=\"urn:default\"><V>m:one</V></Root>",
                        (int)sizeof("<Root xmlns:m=\"http://test.ns\" xmlns=\"urn:default\"><V>m:one</V></Root>") - 1,
                        "test.xml", NULL, 0);
    if(doc == NULL) {
        testLog("Error: failed to parse the test doc\n");
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);

    /* a prefixed qname resolves through its prefix */
    if((xmlSecQName2BitMaskGetBitMaskFromString(qname2BitMaskTestInfo, root, BAD_CAST "m:one", &mask) != 0) ||
       (mask != 0x1)) {
        testLog("Error: the prefixed qname did not resolve\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    /* an unprefixed qname must not resolve through the default namespace */
    if(xmlSecQName2BitMaskGetBitMaskFromString(qname2BitMaskTestInfo, root, BAD_CAST "two", &mask) >= 0) {
        testLog("Error: the unprefixed qname resolved through the default namespace\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    /* an unprefixed qname matches a table entry with no namespace */
    if((xmlSecQName2BitMaskGetBitMaskFromString(qname2BitMaskTestInfo, root, BAD_CAST "plain", &mask) != 0) ||
       (mask != 0x2)) {
        testLog("Error: the unprefixed qname did not match the no-namespace table entry\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecQName2BitMaskNodesRead_unresolvable_prefix(void) {
    xmlDocPtr doc;
    xmlNodePtr cur;
    xmlSecBitMask mask;
    int ret;

    testStart("xmlSecQName2BitMaskNodesRead: an unresolvable prefix is treated as an unknown value");

    doc = xmlReadMemory("<Root xmlns:m=\"http://test.ns\"><M>undef:one</M><M>m:one</M></Root>",
                        (int)sizeof("<Root xmlns:m=\"http://test.ns\"><M>undef:one</M><M>m:one</M></Root>") - 1,
                        "test.xml", NULL, 0);
    if(doc == NULL) {
        testLog("Error: failed to parse the test doc\n");
        testFinishedFailure();
        return;
    }

    /* lenient mode: values with an unresolvable prefix are skipped like any
     * other unknown value and the remaining nodes are still read */
    cur = xmlSecGetNextElementNode(xmlDocGetRootElement(doc)->children);
    ret = xmlSecQName2BitMaskNodesRead(qname2BitMaskTestInfo, &cur, BAD_CAST "M", NULL, 0, &mask);
    if((ret != 0) || (mask != 0x1)) {
        testLog("Error: expected success with mask=0x1, got ret=%d mask=0x%x\n", ret, (unsigned int)mask);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(cur != NULL) {
        testLog("Error: the node pointer was not advanced past the mask nodes\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* stop-on-unknown mode: an unresolvable prefix is an error */
    cur = xmlSecGetNextElementNode(xmlDocGetRootElement(doc)->children);
    ret = xmlSecQName2BitMaskNodesRead(qname2BitMaskTestInfo, &cur, BAD_CAST "M", NULL, 1, &mask);
    if(ret >= 0) {
        testLog("Error: an unresolvable prefix did not fail with stopOnUnknown\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/******************************************************************************
 * exported entry point
 *****************************************************************************/
int
test_xmltree(void) {
    int success = 1;

    testGroupStart("xmlSecIsEmptyString");
    test_xmlSecIsEmptyString_empty();
    test_xmlSecIsEmptyString_whitespace_only();
    test_xmlSecIsEmptyString_nonempty();
    test_xmlSecIsEmptyString_embedded_text();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecGetNodeContentAndTrim");
    test_xmlSecGetNodeContentAndTrim_plain();
    test_xmlSecGetNodeContentAndTrim_leading_trailing_spaces();
    test_xmlSecGetNodeContentAndTrim_tabs_and_newlines();
    test_xmlSecGetNodeContentAndTrim_whitespace_only_becomes_empty();
    test_xmlSecGetNodeContentAndTrim_empty_element_returns_empty_string();
    test_xmlSecGetNodeContentAndTrim_mixed_content_concatenates_text_nodes();
    test_xmlSecGetNodeContentAndTrim_vertTab_formFeed_not_trimmed();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecGetNodeContentAsSize");
    test_xmlSecGetNodeContentAsSize_valid();
    test_xmlSecGetNodeContentAsSize_with_spaces();
    test_xmlSecGetNodeContentAsSize_zero();
    test_xmlSecGetNodeContentAsSize_negative_fails();
    test_xmlSecGetNodeContentAsSize_nonnumeric_fails();
    test_xmlSecGetNodeContentAsSize_empty_returns_default();
    test_xmlSecGetNodeContentAsSize_whitespace_only_returns_default();
    test_xmlSecGetNodeContentAsSize_overflow_fails();
    test_xmlSecGetNodeContentAsSize_trailing_garbage_fails();
    test_xmlSecGetNodeContentAsSize_vertTab_fails();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecNodeContentHex");
    test_xmlSecNodeContentHex_roundtrip();
    test_xmlSecSetNodeContentAsHex_encoding();
    test_xmlSecSetNodeContentAsHex_empty();
    test_xmlSecGetNodeContentAsHex_odd_length_fails();
    test_xmlSecGetNodeContentAsHex_nonhex_fails();
    test_xmlSecGetNodeContentAsHex_empty_node_succeeds_with_zero_bytes();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecIsEmptyNode");
    test_xmlSecIsEmptyNode_no_children();
    test_xmlSecIsEmptyNode_whitespace_text();
    test_xmlSecIsEmptyNode_text_content();
    test_xmlSecIsEmptyNode_child_element();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecCreateTree");
    test_xmlSecCreateTree_with_ns();
    test_xmlSecCreateTree_null_ns();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecAddChild");
    test_xmlSecAddChild_name_and_ns();
    test_xmlSecAddChild_multiple_distinct();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecAddNextSibling");
    test_xmlSecAddNextSibling_name_and_ns();
    test_xmlSecAddNextSibling_at_end_of_children();
    test_xmlSecAddNextSibling_after_node_with_line_feed();
    test_xmlSecAddNextSibling_null_ns();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecCheckNodeName");
    test_xmlSecCheckNodeName_match();
    test_xmlSecCheckNodeName_wrong_name();
    test_xmlSecCheckNodeName_wrong_ns();
    test_xmlSecCheckNodeName_xmlns_empty();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecGetNodeNsHref");
    test_xmlSecGetNodeNsHref_non_element_nodes_have_no_namespace();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecFindChild");
    test_xmlSecFindChild_found();
    test_xmlSecFindChild_not_found();
    test_xmlSecFindChild_first_of_two();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecFindSibling");
    test_xmlSecFindSibling_finds_next();
    test_xmlSecFindSibling_matches_self();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecFindParent");
    test_xmlSecFindParent_matches_self();
    test_xmlSecFindParent_finds_ancestor();
    test_xmlSecFindParent_not_found();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecFindNode");
    test_xmlSecFindNode_direct_child();
    test_xmlSecFindNode_nested_child();
    test_xmlSecFindNode_not_found();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecGetNextElementNode");
    test_xmlSecGetNextElementNode_already_element();
    test_xmlSecGetNextElementNode_skips_text();
    test_xmlSecGetNextElementNode_no_elements();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecDepthFirstTreeWalk");
    test_xmlSecDepthFirstTreeWalk_null_node();
    test_xmlSecDepthFirstTreeWalk_single_node();
    test_xmlSecDepthFirstTreeWalk_visits_children();
    test_xmlSecDepthFirstTreeWalk_visits_nested();
    test_xmlSecDepthFirstTreeWalk_stop();
    test_xmlSecDepthFirstTreeWalk_callback_error();
    test_xmlSecDepthFirstTreeWalk_skips_siblings();
    test_xmlSecDepthFirstTreeWalk_skip_children_at_root();
    test_xmlSecDepthFirstTreeWalk_skip_children_at_child();
    test_xmlSecDepthFirstTreeWalk_html_document();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecAddIDs");
    test_xmlSecAddIDs_registers_ids();
    test_xmlSecAddIDs_duplicate_id_does_not_stop_registration();
    test_xmlSecAddIDs_empty_id_does_not_stop_registration();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecAddIDsWithNs");
    test_xmlSecAddIDsWithNs_null_ns_registers_only_unqualified_ids();
    test_xmlSecAddIDsWithNs_matching_ns_registers_only_qualified_ids();
    test_xmlSecAddIDsWithNs_other_ns_registers_nothing();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecAddIDsWithNodeName");
    test_xmlSecAddIDsWithNodeName_only_matching_element_name();
    test_xmlSecAddIDsWithNodeName_matching_ns_registers_only_qualified_elements();
    test_xmlSecAddIDsWithNodeName_null_ns_registers_any_namespace();
    test_xmlSecAddIDsWithNodeName_empty_ns_registers_only_no_namespace_elements();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecQName2Integer");
    test_xmlSecQName2IntegerGetIntegerFromString_unprefixed();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecQName2BitMask");
    test_xmlSecQName2BitMaskGetBitMaskFromString_unprefixed();
    test_xmlSecQName2BitMaskNodesRead_unresolvable_prefix();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecReplaceNodeBuffer");
    test_xmlSecReplaceNodeBuffer_empty_buffer_removes_node();
    test_xmlSecReplaceNodeBuffer_nonempty_buffer_replaces_node();
    test_xmlSecReplaceNodeBuffer_plain_text_replaces_with_text_node();
    test_xmlSecReplaceNodeBuffer_node_with_next_sibling_replaced_by_fragment();
    test_xmlSecReplaceNodeBufferAndReturn_node_with_next_sibling_returns_old_node();
    test_xmlSecReplaceNodeBufferAndReturn_empty_buffer_returns_node();
    test_xmlSecReplaceNodeBufferAndReturn_null_buffer_zero_size();
    test_xmlSecReplaceNodeBuffer_root_element_replaced_by_element();
    test_xmlSecReplaceNodeBuffer_root_element_replaced_with_element_list();
    test_xmlSecReplaceNodeBuffer_root_element_replaced_with_text();
    test_xmlSecReplaceNodeBuffer_root_element_with_sibling_comments();
    test_xmlSecReplaceNodeBuffer_root_element_with_sibling_comments_rejects_element_list();
    test_xmlSecReplaceNodeBuffer_root_element_empty_buffer_fails();
    test_xmlSecReplaceNodeBufferAndReturn_second_top_level_element();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecReplaceContent");
    test_xmlSecReplaceContent_new_node_becomes_child();
    test_xmlSecReplaceContent_same_node_fails();
    test_xmlSecReplaceContent_new_node_descendant_fails();
    test_xmlSecReplaceContent_new_node_ancestor_fails();
    test_xmlSecReplaceContent_cross_document_new_node();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecReplaceContentAndReturn");
    test_xmlSecReplaceContentAndReturn_returns_old_content_in_order();
    test_xmlSecReplaceContentAndReturn_empty_node_returns_null();
    test_xmlSecReplaceContentAndReturn_inconsistent_tree_doc_last();
    if(testGroupFinished() != 1) { success = 0; }

    return(success);
}
