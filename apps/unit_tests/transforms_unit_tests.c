/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library transforms unit tests.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _MSC_VER
#include <process.h>
#else  /* _MSC_VER */
#include <unistd.h>
#endif /* _MSC_VER */

#include <libxml/parser.h>
#include <libxml/tree.h>

#include "unit_tests.h"
#include <xmlsec/io.h>
#include <xmlsec/private/io.h>
#include <xmlsec/private/transforms.h>

/******************************************************************************
 * helpers
 *****************************************************************************/
static xmlDocPtr
transformsTestCreateDoc(void) {
    static const char xml[] =
        "<root xmlns=\"urn:test\"><elem id=\"chapter1\">x</elem></root>";
    xmlDocPtr doc;

    doc = xmlReadMemory(xml, (int)strlen(xml), "transforms.xml", NULL,
        XML_PARSE_NONET | XML_PARSE_NOBLANKS);
    if(doc == NULL) {
        testLog("Error: failed to parse XML\n");
    }
    return(doc);
}

static xmlSecTransformCtxPtr
transformsTestCreateCtx(void) {
    xmlSecTransformCtxPtr ctx;

    ctx = xmlSecTransformCtxCreate();
    if(ctx == NULL) {
        testLog("Error: xmlSecTransformCtxCreate failed\n");
    }
    return(ctx);
}

static void
transformsTestCleanup(xmlDocPtr doc, xmlSecTransformCtxPtr ctx) {
    if(ctx != NULL) {
        xmlSecTransformCtxDestroy(ctx);
    }
    if(doc != NULL) {
        xmlFreeDoc(doc);
    }
}


/******************************************************************************
 * xmlSecTransformCtxSetUri
 *****************************************************************************/
static void
test_xmlSecTransformCtxSetUri_empty_uri(void) {
    static const xmlChar* expectedUri = NULL;
    static const xmlChar* expectedXptrExpr = NULL;
    xmlDocPtr doc;
    xmlSecTransformCtxPtr ctx;
    xmlNodePtr hereNode;
    int ret;
    const xmlChar* actualUri;
    const xmlChar* actualXptrExpr;
    xmlSecTransformPtr first;

    testStart("SetUri empty uri");

    doc = transformsTestCreateDoc();
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }
    hereNode = xmlDocGetRootElement(doc);
    if(hereNode == NULL) {
        testLog("Error: parsed XML does not have a root node\n");
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST "", hereNode);
    if(ret < 0) {
        testLog("Error: xmlSecTransformCtxSetUri returned %d for an empty uri\n", ret);
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    actualUri = xmlSecTransformCtxGetUri(ctx);
    actualXptrExpr = xmlSecTransformCtxGetXptrExpr(ctx);
    first = xmlSecTransformCtxGetFirst(ctx);
    if((actualUri != expectedUri) || (actualXptrExpr != expectedXptrExpr) || (first != NULL)) {
        testLog("Error: unexpected ctx state for an empty uri (uri='%s', xptrExpr='%s')\n",
                (actualUri != NULL) ? (const char*)actualUri : "NULL",
                (actualXptrExpr != NULL) ? (const char*)actualXptrExpr : "NULL");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    transformsTestCleanup(doc, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformCtxSetUri_null_uri(void) {
    static const xmlChar* expectedUri = NULL;
    static const xmlChar* expectedXptrExpr = NULL;
    xmlDocPtr doc;
    xmlSecTransformCtxPtr ctx;
    xmlNodePtr hereNode;
    int ret;
    const xmlChar* actualUri;
    const xmlChar* actualXptrExpr;
    xmlSecTransformPtr first;

    testStart("SetUri NULL uri");

    doc = transformsTestCreateDoc();
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }
    hereNode = xmlDocGetRootElement(doc);
    if(hereNode == NULL) {
        testLog("Error: parsed XML does not have a root node\n");
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformCtxSetUri(ctx, NULL, hereNode);
    if(ret < 0) {
        testLog("Error: xmlSecTransformCtxSetUri returned %d for a NULL uri\n", ret);
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    actualUri = xmlSecTransformCtxGetUri(ctx);
    actualXptrExpr = xmlSecTransformCtxGetXptrExpr(ctx);
    first = xmlSecTransformCtxGetFirst(ctx);
    if((actualUri != expectedUri) || (actualXptrExpr != expectedXptrExpr) || (first != NULL)) {
        testLog("Error: unexpected ctx state for a NULL uri (uri='%s', xptrExpr='%s')\n",
                (actualUri != NULL) ? (const char*)actualUri : "NULL",
                (actualXptrExpr != NULL) ? (const char*)actualXptrExpr : "NULL");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    transformsTestCleanup(doc, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformCtxSetUri_plain_uri(void) {
    static const char uri[] = "http://example.com/bar.xml";
    static const xmlChar* expectedUri = BAD_CAST "http://example.com/bar.xml";
    static const xmlChar* expectedXptrExpr = NULL;
    xmlDocPtr doc;
    xmlSecTransformCtxPtr ctx;
    xmlNodePtr hereNode;
    int ret;
    const xmlChar* actualUri;
    const xmlChar* actualXptrExpr;
    xmlSecTransformPtr first;

    testStart("SetUri plain uri without fragment");

    doc = transformsTestCreateDoc();
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }
    hereNode = xmlDocGetRootElement(doc);
    if(hereNode == NULL) {
        testLog("Error: parsed XML does not have a root node\n");
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    (void)xmlSecTransformCtxSetEnabledUris(ctx, xmlSecTransformUriTypeAny);

    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret < 0) {
        testLog("Error: xmlSecTransformCtxSetUri returned %d for a plain uri\n", ret);
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    actualUri = xmlSecTransformCtxGetUri(ctx);
    actualXptrExpr = xmlSecTransformCtxGetXptrExpr(ctx);
    first = xmlSecTransformCtxGetFirst(ctx);
    if((actualUri == NULL) || (xmlStrcmp(actualUri, expectedUri) != 0) ||
       (actualXptrExpr != expectedXptrExpr) || (first != NULL)) {
        testLog("Error: unexpected ctx state for a plain uri (uri='%s', xptrExpr='%s')\n",
                (actualUri != NULL) ? (const char*)actualUri : "NULL",
                (actualXptrExpr != NULL) ? (const char*)actualXptrExpr : "NULL");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    transformsTestCleanup(doc, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformCtxSetUri_trailing_empty_fragment(void) {
    /* a trailing empty fragment ("uri#") identifies the whole document, so it
     * must be treated as the uri "http://example.com/bar.xml" without a
     * fragment and without creating the XPointer transform */
    static const char uri[] = "http://example.com/bar.xml#";
    static const xmlChar* expectedUri = BAD_CAST "http://example.com/bar.xml";
    static const xmlChar* expectedXptrExpr = NULL;
    xmlDocPtr doc;
    xmlSecTransformCtxPtr ctx;
    xmlNodePtr hereNode;
    int ret;
    const xmlChar* actualUri;
    const xmlChar* actualXptrExpr;
    xmlSecTransformPtr first;

    testStart("SetUri trailing empty fragment is treated as the uri without a fragment");

    doc = transformsTestCreateDoc();
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }
    hereNode = xmlDocGetRootElement(doc);
    if(hereNode == NULL) {
        testLog("Error: parsed XML does not have a root node\n");
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    (void)xmlSecTransformCtxSetEnabledUris(ctx, xmlSecTransformUriTypeAny);

    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret < 0) {
        testLog("Error: xmlSecTransformCtxSetUri returned %d for a uri with a trailing empty fragment\n", ret);
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    actualUri = xmlSecTransformCtxGetUri(ctx);
    actualXptrExpr = xmlSecTransformCtxGetXptrExpr(ctx);
    first = xmlSecTransformCtxGetFirst(ctx);
    if((actualUri == NULL) || (xmlStrcmp(actualUri, expectedUri) != 0) ||
       (actualXptrExpr != expectedXptrExpr) || (first != NULL)) {
        testLog("Error: unexpected ctx state for a trailing empty fragment (uri='%s', xptrExpr='%s')\n",
                (actualUri != NULL) ? (const char*)actualUri : "NULL",
                (actualXptrExpr != NULL) ? (const char*)actualXptrExpr : "NULL");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    transformsTestCleanup(doc, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformCtxSetUri_bare_empty_fragment(void) {
    /* a bare "#" identifies the whole document, so it must be accepted with
     * an empty uri part and no xpointer expression */
    static const char uri[] = "#";
    xmlDocPtr doc;
    xmlSecTransformCtxPtr ctx;
    xmlNodePtr hereNode;
    int ret;
    const xmlChar* actualUri;
    const xmlChar* actualXptrExpr;
    xmlSecTransformPtr first;

    testStart("SetUri bare empty fragment is accepted");

    doc = transformsTestCreateDoc();
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }
    hereNode = xmlDocGetRootElement(doc);
    if(hereNode == NULL) {
        testLog("Error: parsed XML does not have a root node\n");
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret < 0) {
        testLog("Error: xmlSecTransformCtxSetUri returned %d for a bare empty fragment\n", ret);
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    actualUri = xmlSecTransformCtxGetUri(ctx);
    actualXptrExpr = xmlSecTransformCtxGetXptrExpr(ctx);
    first = xmlSecTransformCtxGetFirst(ctx);
    if((actualUri == NULL) || (actualUri[0] != '\0') ||
       (actualXptrExpr != NULL) || (first != NULL)) {
        testLog("Error: unexpected ctx state for a bare empty fragment (uri='%s', xptrExpr='%s')\n",
                (actualUri != NULL) ? (const char*)actualUri : "NULL",
                (actualXptrExpr != NULL) ? (const char*)actualXptrExpr : "NULL");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    transformsTestCleanup(doc, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformCtxSetUri_xpointer_root_fragment(void) {
    static const char uri[] = "#xpointer(/)";
    static const xmlChar* expectedXptrExpr = BAD_CAST "#xpointer(/)";
    xmlDocPtr doc;
    xmlSecTransformCtxPtr ctx;
    xmlNodePtr hereNode;
    int ret;
    const xmlChar* actualUri;
    const xmlChar* actualXptrExpr;
    xmlSecTransformPtr first;

    testStart("SetUri #xpointer(/) fragment");

    doc = transformsTestCreateDoc();
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }
    hereNode = xmlDocGetRootElement(doc);
    if(hereNode == NULL) {
        testLog("Error: parsed XML does not have a root node\n");
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret < 0) {
        testLog("Error: xmlSecTransformCtxSetUri returned %d for a #xpointer(/) uri\n", ret);
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    actualUri = xmlSecTransformCtxGetUri(ctx);
    actualXptrExpr = xmlSecTransformCtxGetXptrExpr(ctx);
    first = xmlSecTransformCtxGetFirst(ctx);
    if((actualUri != NULL) ||
       ((actualXptrExpr == NULL) || (xmlStrcmp(actualXptrExpr, expectedXptrExpr) != 0)) ||
       (first != NULL)) {
        testLog("Error: unexpected ctx state for a #xpointer(/) uri (uri='%s', xptrExpr='%s')\n",
                (actualUri != NULL) ? (const char*)actualUri : "NULL",
                (actualXptrExpr != NULL) ? (const char*)actualXptrExpr : "NULL");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    transformsTestCleanup(doc, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformCtxSetUri_bare_id_fragment(void) {
    static const char uri[] = "#chapter1";
    static const xmlChar* expectedXptrExpr = BAD_CAST "#chapter1";
    xmlDocPtr doc;
    xmlSecTransformCtxPtr ctx;
    xmlNodePtr hereNode;
    int ret;
    const xmlChar* actualUri;
    const xmlChar* actualXptrExpr;
    xmlSecTransformPtr first;

    testStart("SetUri bare id fragment creates the XPointer transform");

    doc = transformsTestCreateDoc();
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }
    hereNode = xmlDocGetRootElement(doc);
    if(hereNode == NULL) {
        testLog("Error: parsed XML does not have a root node\n");
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret < 0) {
        testLog("Error: xmlSecTransformCtxSetUri returned %d for a bare id fragment\n", ret);
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    actualUri = xmlSecTransformCtxGetUri(ctx);
    actualXptrExpr = xmlSecTransformCtxGetXptrExpr(ctx);
    first = xmlSecTransformCtxGetFirst(ctx);
    if((actualUri == NULL) || (actualUri[0] != '\0') ||
       ((actualXptrExpr == NULL) || (xmlStrcmp(actualXptrExpr, expectedXptrExpr) != 0)) ||
       (first == NULL) || (!xmlSecTransformCheckId(first, xmlSecTransformXPointerId))) {
        testLog("Error: unexpected ctx state for a bare id fragment (uri='%s', xptrExpr='%s')\n",
                (actualUri != NULL) ? (const char*)actualUri : "NULL",
                (actualXptrExpr != NULL) ? (const char*)actualXptrExpr : "NULL");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    transformsTestCleanup(doc, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformCtxSetUri_uri_with_id_fragment(void) {
    static const char uri[] = "http://example.com/bar.xml#chapter1";
    static const xmlChar* expectedUri = BAD_CAST "http://example.com/bar.xml";
    static const xmlChar* expectedXptrExpr = BAD_CAST "#chapter1";
    xmlDocPtr doc;
    xmlSecTransformCtxPtr ctx;
    xmlNodePtr hereNode;
    int ret;
    const xmlChar* actualUri;
    const xmlChar* actualXptrExpr;
    xmlSecTransformPtr first;

    testStart("SetUri uri with id fragment creates the XPointer transform");

    doc = transformsTestCreateDoc();
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }
    hereNode = xmlDocGetRootElement(doc);
    if(hereNode == NULL) {
        testLog("Error: parsed XML does not have a root node\n");
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    (void)xmlSecTransformCtxSetEnabledUris(ctx, xmlSecTransformUriTypeAny);

    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret < 0) {
        testLog("Error: xmlSecTransformCtxSetUri returned %d for a uri with an id fragment\n", ret);
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    actualUri = xmlSecTransformCtxGetUri(ctx);
    actualXptrExpr = xmlSecTransformCtxGetXptrExpr(ctx);
    first = xmlSecTransformCtxGetFirst(ctx);
    if((actualUri == NULL) || (xmlStrcmp(actualUri, expectedUri) != 0) ||
       ((actualXptrExpr == NULL) || (xmlStrcmp(actualXptrExpr, expectedXptrExpr) != 0)) ||
       (first == NULL) || (!xmlSecTransformCheckId(first, xmlSecTransformXPointerId))) {
        testLog("Error: unexpected ctx state for a uri with an id fragment (uri='%s', xptrExpr='%s')\n",
                (actualUri != NULL) ? (const char*)actualUri : "NULL",
                (actualXptrExpr != NULL) ? (const char*)actualXptrExpr : "NULL");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    transformsTestCleanup(doc, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformCtxSetUri_uri_with_xpointer_fragment(void) {
    static const char uri[] = "http://example.com/bar.xml#xpointer(//foo)";
    static const xmlChar* expectedUri = BAD_CAST "http://example.com/bar.xml";
    static const xmlChar* expectedXptrExpr = BAD_CAST "#xpointer(//foo)";
    xmlDocPtr doc;
    xmlSecTransformCtxPtr ctx;
    xmlNodePtr hereNode;
    int ret;
    const xmlChar* actualUri;
    const xmlChar* actualXptrExpr;
    xmlSecTransformPtr first;

    testStart("SetUri uri with xpointer fragment creates the XPointer transform");

    doc = transformsTestCreateDoc();
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }
    hereNode = xmlDocGetRootElement(doc);
    if(hereNode == NULL) {
        testLog("Error: parsed XML does not have a root node\n");
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    (void)xmlSecTransformCtxSetEnabledUris(ctx, xmlSecTransformUriTypeAny);

    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret < 0) {
        testLog("Error: xmlSecTransformCtxSetUri returned %d for a uri with an xpointer fragment\n", ret);
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    actualUri = xmlSecTransformCtxGetUri(ctx);
    actualXptrExpr = xmlSecTransformCtxGetXptrExpr(ctx);
    first = xmlSecTransformCtxGetFirst(ctx);
    if((actualUri == NULL) || (xmlStrcmp(actualUri, expectedUri) != 0) ||
       ((actualXptrExpr == NULL) || (xmlStrcmp(actualXptrExpr, expectedXptrExpr) != 0)) ||
       (first == NULL) || (!xmlSecTransformCheckId(first, xmlSecTransformXPointerId))) {
        testLog("Error: unexpected ctx state for a uri with an xpointer fragment (uri='%s', xptrExpr='%s')\n",
                (actualUri != NULL) ? (const char*)actualUri : "NULL",
                (actualXptrExpr != NULL) ? (const char*)actualXptrExpr : "NULL");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    transformsTestCleanup(doc, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformCtxSetUri_bare_id_fragment_transform_not_enabled(void) {
    static const char uri[] = "#chapter1";
    static const xmlChar* expectedXptrExpr = BAD_CAST "#chapter1";
    xmlDocPtr doc;
    xmlSecTransformCtxPtr ctx;
    xmlNodePtr hereNode;
    int ret;
    const xmlChar* actualXptrExpr;
    xmlSecTransformPtr first;

    testStart("SetUri bare id fragment inserts XPointer even when the XPointer transform is not enabled");

    doc = transformsTestCreateDoc();
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }
    hereNode = xmlDocGetRootElement(doc);
    if(hereNode == NULL) {
        testLog("Error: parsed XML does not have a root node\n");
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    /* a non-empty enabled transforms list that does not contain the XPointer transform */
    if(xmlSecTransformCtxEnabledTransformsAdd(ctx, xmlSecTransformBase64Id) < 0) {
        testLog("Error: failed to add a transform to the enabled transforms list\n");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    /* barename fragments are expanded by the library: the auto-inserted XPointer
     * transform bypasses the local enabled transforms check */
    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret < 0) {
        testLog("Error: xmlSecTransformCtxSetUri returned %d for a bare id fragment\n", ret);
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    actualXptrExpr = xmlSecTransformCtxGetXptrExpr(ctx);
    first = xmlSecTransformCtxGetFirst(ctx);
    if(((actualXptrExpr == NULL) || (xmlStrcmp(actualXptrExpr, expectedXptrExpr) != 0)) ||
       (first == NULL) || (!xmlSecTransformCheckId(first, xmlSecTransformXPointerId))) {
        testLog("Error: unexpected ctx state for a bare id fragment (xptrExpr='%s')\n",
                (actualXptrExpr != NULL) ? (const char*)actualXptrExpr : "NULL");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    transformsTestCleanup(doc, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformCtxSetUri_xpointer_fragment_transform_disabled(void) {
    static const char uri[] = "http://example.com/bar.xml#xpointer(//foo)";
    xmlDocPtr doc;
    xmlSecTransformCtxPtr ctx;
    xmlNodePtr hereNode;
    int ret;
    xmlSecTransformPtr first;

    testStart("SetUri uri with xpointer fragment is rejected when the XPointer transform is not enabled");

    doc = transformsTestCreateDoc();
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }
    hereNode = xmlDocGetRootElement(doc);
    if(hereNode == NULL) {
        testLog("Error: parsed XML does not have a root node\n");
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    (void)xmlSecTransformCtxSetEnabledUris(ctx, xmlSecTransformUriTypeAny);
    /* a non-empty enabled transforms list that does not contain the XPointer transform */
    if(xmlSecTransformCtxEnabledTransformsAdd(ctx, xmlSecTransformBase64Id) < 0) {
        testLog("Error: failed to add a transform to the enabled transforms list\n");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret >= 0) {
        testLog("Error: xmlSecTransformCtxSetUri accepted a uri with an xpointer fragment when the XPointer transform is not enabled\n");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    first = xmlSecTransformCtxGetFirst(ctx);
    if(first != NULL) {
        testLog("Error: a transform was created for a rejected uri with an xpointer fragment\n");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    transformsTestCleanup(doc, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformCtxSetUri_xpointer_fragment_transform_enabled(void) {
    static const char uri[] = "http://example.com/bar.xml#xpointer(//foo)";
    static const xmlChar* expectedUri = BAD_CAST "http://example.com/bar.xml";
    static const xmlChar* expectedXptrExpr = BAD_CAST "#xpointer(//foo)";
    xmlDocPtr doc;
    xmlSecTransformCtxPtr ctx;
    xmlNodePtr hereNode;
    int ret;
    const xmlChar* actualUri;
    const xmlChar* actualXptrExpr;
    xmlSecTransformPtr first;

    testStart("SetUri uri with xpointer fragment is accepted when the XPointer transform is enabled");

    doc = transformsTestCreateDoc();
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }
    hereNode = xmlDocGetRootElement(doc);
    if(hereNode == NULL) {
        testLog("Error: parsed XML does not have a root node\n");
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    (void)xmlSecTransformCtxSetEnabledUris(ctx, xmlSecTransformUriTypeAny);
    /* a non-empty enabled transforms list that contains the XPointer transform */
    if(xmlSecTransformCtxEnabledTransformsAdd(ctx, xmlSecTransformXPointerId) < 0) {
        testLog("Error: failed to add a transform to the enabled transforms list\n");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret < 0) {
        testLog("Error: xmlSecTransformCtxSetUri returned %d for a uri with an xpointer fragment when the XPointer transform is enabled\n", ret);
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    actualUri = xmlSecTransformCtxGetUri(ctx);
    actualXptrExpr = xmlSecTransformCtxGetXptrExpr(ctx);
    first = xmlSecTransformCtxGetFirst(ctx);
    if((actualUri == NULL) || (xmlStrcmp(actualUri, expectedUri) != 0) ||
       ((actualXptrExpr == NULL) || (xmlStrcmp(actualXptrExpr, expectedXptrExpr) != 0)) ||
       (first == NULL) || (!xmlSecTransformCheckId(first, xmlSecTransformXPointerId))) {
        testLog("Error: unexpected ctx state for a uri with an xpointer fragment and the XPointer transform enabled (uri='%s', xptrExpr='%s')\n",
                (actualUri != NULL) ? (const char*)actualUri : "NULL",
                (actualXptrExpr != NULL) ? (const char*)actualXptrExpr : "NULL");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    transformsTestCleanup(doc, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformCtxSetUri_remote_uri_disabled_by_default(void) {
    static const char uri[] = "http://example.com/bar.xml";
    xmlDocPtr doc;
    xmlSecTransformCtxPtr ctx;
    xmlNodePtr hereNode;
    int ret;
    const xmlChar* actualUri;
    const xmlChar* actualXptrExpr;

    testStart("SetUri remote uri is rejected by the default uri type mask");

    doc = transformsTestCreateDoc();
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }
    hereNode = xmlDocGetRootElement(doc);
    if(hereNode == NULL) {
        testLog("Error: parsed XML does not have a root node\n");
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }

    /* by default only the Empty and SameDocument uri types are enabled */
    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret >= 0) {
        testLog("Error: xmlSecTransformCtxSetUri accepted a remote uri with the default uri type mask\n");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    actualUri = xmlSecTransformCtxGetUri(ctx);
    actualXptrExpr = xmlSecTransformCtxGetXptrExpr(ctx);
    if((actualUri != NULL) || (actualXptrExpr != NULL)) {
        testLog("Error: unexpected ctx state after a rejected remote uri (uri='%s', xptrExpr='%s')\n",
                (actualUri != NULL) ? (const char*)actualUri : "NULL",
                (actualXptrExpr != NULL) ? (const char*)actualXptrExpr : "NULL");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    transformsTestCleanup(doc, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformCtxSetUri_local_uri_disabled_by_default(void) {
    static const char uri[] = "file:///tmp/test.xml";
    xmlDocPtr doc;
    xmlSecTransformCtxPtr ctx;
    xmlNodePtr hereNode;
    int ret;
    const xmlChar* actualUri;
    const xmlChar* actualXptrExpr;

    testStart("SetUri local uri is rejected by the default uri type mask");

    doc = transformsTestCreateDoc();
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }
    hereNode = xmlDocGetRootElement(doc);
    if(hereNode == NULL) {
        testLog("Error: parsed XML does not have a root node\n");
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }

    /* by default only the Empty and SameDocument uri types are enabled */
    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret >= 0) {
        testLog("Error: xmlSecTransformCtxSetUri accepted a local uri with the default uri type mask\n");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    actualUri = xmlSecTransformCtxGetUri(ctx);
    actualXptrExpr = xmlSecTransformCtxGetXptrExpr(ctx);
    if((actualUri != NULL) || (actualXptrExpr != NULL)) {
        testLog("Error: unexpected ctx state after a rejected local uri (uri='%s', xptrExpr='%s')\n",
                (actualUri != NULL) ? (const char*)actualUri : "NULL",
                (actualXptrExpr != NULL) ? (const char*)actualXptrExpr : "NULL");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    transformsTestCleanup(doc, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformCtxSetUri_local_uri_enabled(void) {
    static const char uri[] = "file:///tmp/test.xml";
    static const xmlChar* expectedUri = BAD_CAST "file:///tmp/test.xml";
    xmlDocPtr doc;
    xmlSecTransformCtxPtr ctx;
    xmlNodePtr hereNode;
    int ret;
    const xmlChar* actualUri;
    const xmlChar* actualXptrExpr;
    xmlSecTransformPtr first;

    testStart("SetUri local uri is accepted when the local uri type is enabled");

    doc = transformsTestCreateDoc();
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }
    hereNode = xmlDocGetRootElement(doc);
    if(hereNode == NULL) {
        testLog("Error: parsed XML does not have a root node\n");
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    (void)xmlSecTransformCtxSetEnabledUris(ctx,
        xmlSecTransformUriTypeEmpty | xmlSecTransformUriTypeSameDocument | xmlSecTransformUriTypeLocal);

    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret < 0) {
        testLog("Error: xmlSecTransformCtxSetUri returned %d for a local uri with the local uri type enabled\n", ret);
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    actualUri = xmlSecTransformCtxGetUri(ctx);
    actualXptrExpr = xmlSecTransformCtxGetXptrExpr(ctx);
    first = xmlSecTransformCtxGetFirst(ctx);
    if((actualUri == NULL) || (xmlStrcmp(actualUri, expectedUri) != 0) ||
       (actualXptrExpr != NULL) || (first != NULL)) {
        testLog("Error: unexpected ctx state for a local uri (uri='%s', xptrExpr='%s')\n",
                (actualUri != NULL) ? (const char*)actualUri : "NULL",
                (actualXptrExpr != NULL) ? (const char*)actualXptrExpr : "NULL");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    transformsTestCleanup(doc, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformCtxSetUri_visa3d_hack_bare_fragment(void) {
    static const char uri[] = "#12345";
    static const xmlChar* expectedXptrExpr = BAD_CAST "#12345";
    xmlDocPtr doc;
    xmlSecTransformCtxPtr ctx;
    xmlNodePtr hereNode;
    int ret;
    const xmlChar* actualUri;
    const xmlChar* actualXptrExpr;
    xmlSecTransformPtr first;
    unsigned int flags;

    testStart("SetUri visa3d hack creates the Visa3DHack transform for a bare fragment");

    doc = transformsTestCreateDoc();
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }
    hereNode = xmlDocGetRootElement(doc);
    if(hereNode == NULL) {
        testLog("Error: parsed XML does not have a root node\n");
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    flags = xmlSecTransformCtxGetFlags(ctx);
    flags |= XMLSEC_TRANSFORMCTX_FLAGS_USE_VISA3D_HACK;
    (void)xmlSecTransformCtxSetFlags(ctx, flags);

    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret < 0) {
        testLog("Error: xmlSecTransformCtxSetUri returned %d for a bare fragment with the visa3d hack enabled\n", ret);
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    actualUri = xmlSecTransformCtxGetUri(ctx);
    actualXptrExpr = xmlSecTransformCtxGetXptrExpr(ctx);
    first = xmlSecTransformCtxGetFirst(ctx);
    if((actualUri == NULL) || (actualUri[0] != '\0') ||
       ((actualXptrExpr == NULL) || (xmlStrcmp(actualXptrExpr, expectedXptrExpr) != 0)) ||
       (first == NULL) || (!xmlSecTransformCheckId(first, xmlSecTransformVisa3DHackId))) {
        testLog("Error: unexpected ctx state for a bare fragment with the visa3d hack (uri='%s', xptrExpr='%s')\n",
                (actualUri != NULL) ? (const char*)actualUri : "NULL",
                (actualXptrExpr != NULL) ? (const char*)actualXptrExpr : "NULL");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    transformsTestCleanup(doc, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformCtxSetUri_visa3d_hack_uri_with_fragment(void) {
    static const char uri[] = "http://example.com/bar.xml#12345";
    static const xmlChar* expectedUri = BAD_CAST "http://example.com/bar.xml";
    static const xmlChar* expectedXptrExpr = BAD_CAST "#12345";
    xmlDocPtr doc;
    xmlSecTransformCtxPtr ctx;
    xmlNodePtr hereNode;
    int ret;
    const xmlChar* actualUri;
    const xmlChar* actualXptrExpr;
    xmlSecTransformPtr first;
    unsigned int flags;

    testStart("SetUri visa3d hack creates the Visa3DHack transform for a uri with a fragment");

    doc = transformsTestCreateDoc();
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }
    hereNode = xmlDocGetRootElement(doc);
    if(hereNode == NULL) {
        testLog("Error: parsed XML does not have a root node\n");
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    flags = xmlSecTransformCtxGetFlags(ctx);
    flags |= XMLSEC_TRANSFORMCTX_FLAGS_USE_VISA3D_HACK;
    (void)xmlSecTransformCtxSetFlags(ctx, flags);
    (void)xmlSecTransformCtxSetEnabledUris(ctx, xmlSecTransformUriTypeAny);

    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret < 0) {
        testLog("Error: xmlSecTransformCtxSetUri returned %d for a uri with a fragment and the visa3d hack enabled\n", ret);
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    actualUri = xmlSecTransformCtxGetUri(ctx);
    actualXptrExpr = xmlSecTransformCtxGetXptrExpr(ctx);
    first = xmlSecTransformCtxGetFirst(ctx);
    if((actualUri == NULL) || (xmlStrcmp(actualUri, expectedUri) != 0) ||
       ((actualXptrExpr == NULL) || (xmlStrcmp(actualXptrExpr, expectedXptrExpr) != 0)) ||
       (first == NULL) || (!xmlSecTransformCheckId(first, xmlSecTransformVisa3DHackId))) {
        testLog("Error: unexpected ctx state for a uri with a fragment and the visa3d hack (uri='%s', xptrExpr='%s')\n",
                (actualUri != NULL) ? (const char*)actualUri : "NULL",
                (actualXptrExpr != NULL) ? (const char*)actualXptrExpr : "NULL");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    transformsTestCleanup(doc, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformCtxSetUri_visa3d_hack_transform_disabled(void) {
    static const char uri[] = "#12345";
    xmlDocPtr doc;
    xmlSecTransformCtxPtr ctx;
    xmlNodePtr hereNode;
    int ret;
    xmlSecTransformPtr first;
    unsigned int flags;

    testStart("SetUri bare fragment is rejected when the Visa3DHack transform is not enabled");

    doc = transformsTestCreateDoc();
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }
    hereNode = xmlDocGetRootElement(doc);
    if(hereNode == NULL) {
        testLog("Error: parsed XML does not have a root node\n");
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    flags = xmlSecTransformCtxGetFlags(ctx);
    flags |= XMLSEC_TRANSFORMCTX_FLAGS_USE_VISA3D_HACK;
    (void)xmlSecTransformCtxSetFlags(ctx, flags);
    /* a non-empty enabled transforms list that does not contain the Visa3DHack transform */
    if(xmlSecTransformCtxEnabledTransformsAdd(ctx, xmlSecTransformBase64Id) < 0) {
        testLog("Error: failed to add a transform to the enabled transforms list\n");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret >= 0) {
        testLog("Error: xmlSecTransformCtxSetUri accepted a bare fragment when the Visa3DHack transform is not enabled\n");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    first = xmlSecTransformCtxGetFirst(ctx);
    if(first != NULL) {
        testLog("Error: a transform was created for a rejected bare fragment\n");
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    transformsTestCleanup(doc, ctx);
    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecTransformUriTypeCheck
 *****************************************************************************/
static const char*
transformsTestUriTypeName(xmlSecTransformUriType type) {
    switch(type) {
    case xmlSecTransformUriTypeEmpty:
        return("empty");
    case xmlSecTransformUriTypeSameDocument:
        return("same-document");
    case xmlSecTransformUriTypeLocal:
        return("local");
    case xmlSecTransformUriTypeRemote:
        return("remote");
    default:
        return("unknown");
    }
}

static void
test_xmlSecTransformUriTypeCheck_one(const char* name, const char* uri, xmlSecTransformUriType expectedType) {
    static const xmlSecTransformUriType allTypes[] = {
        xmlSecTransformUriTypeEmpty,
        xmlSecTransformUriTypeSameDocument,
        xmlSecTransformUriTypeLocal,
        xmlSecTransformUriTypeRemote
    };
    xmlSecSize ii;
    int ret;
    int expected;

    testStart(name);

    /* the uri must match its own type and must not match any of the other types */
    for(ii = 0; ii < sizeof(allTypes) / sizeof(allTypes[0]); ++ii) {
        expected = (allTypes[ii] == expectedType) ? 1 : 0;

        ret = xmlSecTransformUriTypeCheck(allTypes[ii], BAD_CAST uri);
        if(ret != expected) {
            testLog("Error: xmlSecTransformUriTypeCheck(%s, '%s') returned %d (expected: %d)\n",
                    transformsTestUriTypeName(allTypes[ii]),
                    (uri != NULL) ? uri : "(null)", ret, expected);
            testFinishedFailure();
            return;
        }
    }

    testFinishedSuccess();
}

static void
test_xmlSecTransformUriTypeCheck_error(const char* name, const char* uri) {
    static const xmlSecTransformUriType allTypes[] = {
        xmlSecTransformUriTypeEmpty,
        xmlSecTransformUriTypeSameDocument,
        xmlSecTransformUriTypeLocal,
        xmlSecTransformUriTypeRemote
    };
    xmlSecSize ii;
    int ret;

    testStart(name);

    /* a malformed uri is an error for every uri type */
    for(ii = 0; ii < sizeof(allTypes) / sizeof(allTypes[0]); ++ii) {
        ret = xmlSecTransformUriTypeCheck(allTypes[ii], BAD_CAST uri);
        if(ret != -1) {
            testLog("Error: xmlSecTransformUriTypeCheck(%s, '%s') returned %d (expected: -1)\n",
                    transformsTestUriTypeName(allTypes[ii]),
                    (uri != NULL) ? uri : "(null)", ret);
            testFinishedFailure();
            return;
        }
    }

    testFinishedSuccess();
}

static void
test_xmlSecTransformUriTypeCheck_local(void) {
    /* every form of the "file" scheme that dereferences to a local file
     * (RFC 8089: no authority or the "localhost" authority), and uris
     * without a scheme */
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck file:/// uri is local",
        "file:///tmp/test.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck file:/ uri is local",
        "file:/tmp/test.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck file: uri with a rootless path is local",
        "file:tmp/test.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck file://localhost/ uri is local",
        "file://localhost/tmp/test.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck uppercase file scheme is local",
        "FILE:///tmp/test.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck mixed case file scheme is local",
        "File://localhost/tmp/test.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck uppercase localhost authority is local",
        "file://LOCALHOST/tmp/test.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck absolute path without a scheme is local",
        "/etc/passwd", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck relative path without a scheme is local",
        "../../etc/passwd", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck plain file name is local",
        "test.xml", xmlSecTransformUriTypeLocal);
#if defined(XMLSEC_WINDOWS)
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck file: uri with a Windows drive letter path is local",
        "file:C:/tmp/test.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows drive letter path is local",
        "C:/tmp/test.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows drive letter path with backslashes is local",
        "C:\\tmp\\test.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows drive letter path without backslashes is local",
        "C:tmp/test.xml", xmlSecTransformUriTypeLocal);
#endif /* defined(XMLSEC_WINDOWS) */
#if !defined(XMLSEC_WINDOWS)
    /* on non-Windows platforms a leading "//" or "\\" (and the mixed-separator
     * forms) is an ordinary local path: a backslash is a regular file name
     * character on Unix */
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck double-slash path is local on non-Windows platforms",
        "//host/share/file.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck backslash path is local on non-Windows platforms",
        "\\\\host\\share\\file.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck mixed-separator path is local on non-Windows platforms",
        "/\\host\\share\\file.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck reversed mixed-separator path is local on non-Windows platforms",
        "\\/host/share/file.xml", xmlSecTransformUriTypeLocal);
#endif /* !defined(XMLSEC_WINDOWS) */
}

static void
test_xmlSecTransformUriTypeCheck_remote(void) {
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck http uri is remote",
        "http://example.com/test.xml", xmlSecTransformUriTypeRemote);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck https uri is remote",
        "https://example.com/test.xml", xmlSecTransformUriTypeRemote);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck ftp uri is remote",
        "ftp://example.com/test.xml", xmlSecTransformUriTypeRemote);
    /* RFC 8089 section 3: a "file" uri with a non-localhost authority names
     * a file on a remote host */
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck file uri with a host is remote",
        "file://tmp/test.xml", xmlSecTransformUriTypeRemote);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck file uri with a host starting with \"localhost\" is remote",
        "file://localhost.example.com/test.xml", xmlSecTransformUriTypeRemote);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck uri with another scheme is remote",
        "urn:example:test", xmlSecTransformUriTypeRemote);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck scheme with a file prefix is remote",
        "filex://example.com/test.xml", xmlSecTransformUriTypeRemote);
#if defined(XMLSEC_WINDOWS)
    /* a scheme-less path that begins with two separator characters (in any
     * combination of "/" and "\") can be resolved to a UNC network share on
     * Windows and must not be classified as local (see xmlSecIOFileIsLocalUri()) */
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows UNC path with forward slashes is remote",
        "//host/share/file.xml", xmlSecTransformUriTypeRemote);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows UNC path with backslashes is remote",
        "\\\\host\\share\\file.xml", xmlSecTransformUriTypeRemote);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows mixed-separator path is remote",
        "/\\host\\share\\file.xml", xmlSecTransformUriTypeRemote);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows reversed mixed-separator path is remote",
        "\\/host/share/file.xml", xmlSecTransformUriTypeRemote);
#endif /* defined(XMLSEC_WINDOWS) */
#if !defined(XMLSEC_WINDOWS)
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck single-letter scheme on non-Windows platforms is remote",
        "a:foo", xmlSecTransformUriTypeRemote);
#endif /* !defined(XMLSEC_WINDOWS) */
}

static void
test_xmlSecTransformUriTypeCheck_invalid_local_uri(void) {
    /* a "file" uri that names a local host but has no local path: there is
     * nothing to open, so the check fails with an error instead of classifying
     * the uri (RFC 8089 sections 2 and 3) */
    test_xmlSecTransformUriTypeCheck_error("UriTypeCheck file:// without a path is an error",
        "file://");
    test_xmlSecTransformUriTypeCheck_error("UriTypeCheck file://localhost without a path is an error",
        "file://localhost");
    test_xmlSecTransformUriTypeCheck_error("UriTypeCheck uppercase file uri without a path is an error",
        "FILE://LOCALHOST");
}

#if defined(XMLSEC_WINDOWS)
static void
test_xmlSecTransformUriTypeCheck_windows_unc(void) {
    /* On Windows a uri that resolves to a UNC network share (a path that begins
     * with two separator characters in any combination of "/" and "\") must not
     * be classified as local: Win32 path handling resolves such a path to an
     * outbound SMB connection authenticated with the credentials of the
     * verifying process (see xmlSecIOFileIsLocalUri() and the
     * xmlSecIOUriIsWindowsUNC() helper). The check percent-decodes the leading
     * characters of the uri exactly once and runs after the "file:" scheme
     * prefix is stripped, so both plain paths and "file:" uris are covered. */
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows UNC path with a percent-encoded separator is remote",
        "/%2Fhost/share/file.xml", xmlSecTransformUriTypeRemote);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows UNC path with percent-encoded separators is remote",
        "%2F%2Fhost/share/file.xml", xmlSecTransformUriTypeRemote);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows UNC path with a percent-encoded backslash is remote",
        "/%5Chost/share/file.xml", xmlSecTransformUriTypeRemote);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows UNC path with lowercase percent escapes is remote",
        "/%2f%5chost/share/file.xml", xmlSecTransformUriTypeRemote);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows UNC path with raw and percent-encoded separators is remote",
        "\\\\%2Fhost/share/file.xml", xmlSecTransformUriTypeRemote);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows file uri resolving to a UNC path is remote",
        "file:////host/share/file.xml", xmlSecTransformUriTypeRemote);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows file uri with an authority resolving to a UNC path is remote",
        "file://host/share/file.xml", xmlSecTransformUriTypeRemote);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows file uri with a percent-encoded UNC path is remote",
        "file:///%2F%2Fhost/share/file.xml", xmlSecTransformUriTypeRemote);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows file uri with a percent-encoded separator is remote",
        "file:///%2Fhost/share/file.xml", xmlSecTransformUriTypeRemote);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows uppercase file scheme resolving to a UNC path is remote",
        "FILE:////host/share/file.xml", xmlSecTransformUriTypeRemote);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows file localhost uri with a UNC path is remote",
        "file://localhost//host/share/file.xml", xmlSecTransformUriTypeRemote);

    /* a single separator character (raw or percent-encoded) is an ordinary
     * local path on Windows: only two leading separators resolve to a UNC
     * share; the check looks at the leading characters only */
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows single-separator path is local",
        "/host/share/file.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows path with a single percent-encoded separator is local",
        "%2Fhost/share/file.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows path with a percent-encoded UNC in the middle is local",
        "/tmp/%2F%2Fhost/file.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows double-encoded UNC path is local",
        "%252F%252Fhost/share/file.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck Windows file uri with a drive letter path is local",
        "file:///C:/tmp/test.xml", xmlSecTransformUriTypeLocal);
}
#endif /* defined(XMLSEC_WINDOWS) */

static void
test_xmlSecTransformUriTypeCheck_empty_and_same_document(void) {
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck NULL uri is empty",
        NULL, xmlSecTransformUriTypeEmpty);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck empty uri is empty",
        "", xmlSecTransformUriTypeEmpty);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck fragment uri is same-document",
        "#chapter1", xmlSecTransformUriTypeSameDocument);
}


#ifndef XMLSEC_NO_FILES
/******************************************************************************
 * xmlSecTransformInputURIOpen (built-in local files handler)
 *
 * Note: the built-in io callbacks are registered by the xmlSecInit() call
 * in the unit tests framework main().
 *****************************************************************************/
static int
transformsTestCreateTempFile(const char* path) {
    FILE* f = NULL;

#ifndef _MSC_VER
    f = fopen(path, "wb");
#else  /* _MSC_VER */
    if(fopen_s(&f, path, "wb") != 0) {
        f = NULL;
    }
#endif /* _MSC_VER */
    if(f == NULL) {
        return(-1);
    }
    if(fwrite("test", 1, 4, f) != 4) {
        /* ignore fclose() errors */
        (void)fclose(f);
        return(-1);
    }
    if(fclose(f) != 0) {
        return(-1);
    }
    /* done creating the temp file */
    return(0);
}

static void
test_xmlSecTransformInputURIOpen_file_uri(void) {
    char path[512];
    const char* absPath;
    char uri[600];
    xmlSecTransformPtr transform;
    int ret;

    testStart("xmlSecTransformInputURIOpen: a file uri is opened with the path decoded exactly once");

    if((testMakeTempFileName(path, sizeof(path), ".txt") < 0) ||
       (transformsTestCreateTempFile(path) < 0)) {
        testLog("Error: failed to create the temp test file\n");
        testFinishedFailure();
        return;
    }
    /* build the standard "file:///path" uri (RFC 8089: empty authority +
     * absolute path); note that the "file://path" form with a Windows drive
     * letter path would make the drive letter the uri authority (a remote
     * host) */
    absPath = (path[0] == '/') ? (path + 1) : path;
#ifndef _MSC_VER
    if(snprintf(uri, sizeof(uri), "file:///%s", absPath) < 0) {
#else  /* _MSC_VER */
    if(sprintf_s(uri, sizeof(uri), "file:///%s", absPath) < 0) {
#endif /* _MSC_VER */
        testLog("Error: failed to build the file uri\n");
        testFinishedFailure();
        return;
    }

    transform = xmlSecTransformCreate(xmlSecTransformInputURIGetKlass());
    if(transform == NULL) {
        testLog("Error: failed to create the input uri transform\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformInputURIOpen(transform, BAD_CAST uri);
    if(ret < 0) {
        testLog("Error: failed to open uri '%s'\n", uri);
        xmlSecTransformDestroy(transform);
        testFinishedFailure();
        return;
    }
    (void)xmlSecTransformInputURIClose(transform);
    xmlSecTransformDestroy(transform);

    testFinishedSuccess();
}

static void
test_xmlSecTransformInputURIOpen_file_uri_with_percent_encoded_null(void) {
    char path[512];
    const char* absPath;
    char uri[600];
    xmlSecTransformPtr transform;
    int ret;

    testStart("xmlSecTransformInputURIOpen: a file uri with a percent encoded NULL is rejected");

    /* the truncated path (everything before "%00") does point at an existing file:
     * without the check the file would be opened for a uri that asks for a different
     * file than the one the application (or its uri policy) selected */
    if((testMakeTempFileName(path, sizeof(path), ".txt") < 0) ||
       (transformsTestCreateTempFile(path) < 0)) {
        testLog("Error: failed to create the temp test file\n");
        testFinishedFailure();
        return;
    }
    /* build the standard "file:///path" uri (RFC 8089: empty authority +
     * absolute path) */
    absPath = (path[0] == '/') ? (path + 1) : path;
#ifndef _MSC_VER
    if(snprintf(uri, sizeof(uri), "file:///%s%%00.png", absPath) < 0) {
#else  /* _MSC_VER */
    if(sprintf_s(uri, sizeof(uri), "file:///%s%%00.png", absPath) < 0) {
#endif /* _MSC_VER */
        testLog("Error: failed to build the file uri\n");
        testFinishedFailure();
        return;
    }

    transform = xmlSecTransformCreate(xmlSecTransformInputURIGetKlass());
    if(transform == NULL) {
        testLog("Error: failed to create the input uri transform\n");
        testFinishedFailure();
        return;
    }

    ret = xmlSecTransformInputURIOpen(transform, BAD_CAST uri);
    if(ret == 0) {
        testLog("Error: uri '%s' was accepted\n", uri);
        (void)xmlSecTransformInputURIClose(transform);
        xmlSecTransformDestroy(transform);
        testFinishedFailure();
        return;
    }
    xmlSecTransformDestroy(transform);

    testFinishedSuccess();
}

#ifdef XMLSEC_WINDOWS
static void
test_xmlSecTransformInputURIOpen_file_uri_resolving_to_unc_path_fails_to_open(void) {
    xmlSecTransformPtr transform;
    int ret;

    testStart("xmlSecTransformInputURIOpen: a file uri that resolves to a UNC path fails to open");

    transform = xmlSecTransformCreate(xmlSecTransformInputURIGetKlass());
    if(transform == NULL) {
        testLog("Error: failed to create the input uri transform\n");
        testFinishedFailure();
        return;
    }

    /* "file:////host.invalid/share" has an empty authority with a UNC path: it
     * is a remote uri (RFC 8089 section 3), and although the file I/O callback
     * can still open it via UNC on Windows (fopen() resolves the UNC path), the
     * open fails because the ".invalid" host never resolves (RFC 2606) */
    ret = xmlSecTransformInputURIOpen(transform, BAD_CAST "file:////host.invalid/share/file.xml");
    if(ret == 0) {
        testLog("Error: uri 'file:////host.invalid/share/file.xml' was accepted\n");
        (void)xmlSecTransformInputURIClose(transform);
        xmlSecTransformDestroy(transform);
        testFinishedFailure();
        return;
    }
    xmlSecTransformDestroy(transform);

    testFinishedSuccess();
}
#endif /* XMLSEC_WINDOWS */
#endif /* XMLSEC_NO_FILES */

/******************************************************************************
 * exported entry point
 *****************************************************************************/
/******************************************************************************
 * test_xmlSecTransformVerifyNodeContent
 *
 * Uses a minimal test-only transform klass with a custom verify method to
 * check that:
 *   - node content that base64-decodes to zero bytes is rejected before
 *     the transform's verify method is called;
 *   - non-empty decoded content is passed to the verify method.
 *****************************************************************************/
static int transformsTestVerifyCalled = 0;
static xmlSecSize transformsTestVerifiedSize = 0;

static int
transformsTestVerify(xmlSecTransformPtr transform, const xmlSecByte* data,
                     xmlSecSize dataSize, xmlSecTransformCtxPtr transformCtx) {
    (void)transform;
    (void)data;
    (void)transformCtx;

    transformsTestVerifyCalled = 1;
    transformsTestVerifiedSize = dataSize;
    return(0);
}

static xmlSecTransformKlass transformsTestVerifyKlass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    sizeof(xmlSecTransform),                    /* xmlSecSize objSize */

    BAD_CAST "test-verify-transform",           /* const xmlChar* name; */
    BAD_CAST "test-verify-transform",           /* const xmlChar* href; */
    xmlSecTransformUsageDigestMethod,           /* xmlSecTransformUsage usage; */

    NULL,                                       /* xmlSecTransformInitializeMethod initialize; */
    NULL,                                       /* xmlSecTransformFinalizeMethod finalize; */
    NULL,                                       /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    NULL,                                       /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    NULL,                                       /* xmlSecTransformSetKeyMethod setKey; */
    transformsTestVerify,                       /* xmlSecTransformVerifyMethod verify; */
    NULL,                                       /* xmlSecTransformGetDataTypeMethod getDataType; */
    NULL,                                       /* xmlSecTransformPushBinMethod pushBin; */
    NULL,                                       /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */
    NULL,                                       /* xmlSecTransformExecuteMethod execute; */
    NULL,                                       /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief Runs xmlSecTransformVerifyNodeContent() on the root node of @p xml.
 * @return 1 if the test expectation was met, 0 otherwise.
 */
static int
transformsTestVerifyNodeContentRun(
    const char* xml,
    int parseOptions,
    int expectSuccess,
    int expectVerifyCalled,
    xmlSecSize expectedVerifiedSize
) {
    xmlSecTransformCtxPtr ctx = NULL;
    xmlSecTransformPtr transform = NULL;
    xmlDocPtr doc = NULL;
    int ret;
    int ok = 0;

    xmlSecAssert2(xml != NULL, 0);

    transformsTestVerifyCalled = 0;
    transformsTestVerifiedSize = 0;

    doc = xmlReadMemory(xml, (int)strlen(xml), "test.xml", NULL, parseOptions);
    if(doc == NULL) {
        testLog("Error: failed to parse XML\n");
        goto done;
    }

    ctx = xmlSecTransformCtxCreate();
    if(ctx == NULL) {
        testLog("Error: xmlSecTransformCtxCreate failed\n");
        goto done;
    }

    transform = xmlSecTransformCreate(&transformsTestVerifyKlass);
    if(transform == NULL) {
        testLog("Error: xmlSecTransformCreate failed\n");
        goto done;
    }

    ret = xmlSecTransformVerifyNodeContent(transform, xmlDocGetRootElement(doc), ctx);
    if(expectSuccess && (ret < 0)) {
        testLog("Error: expected success, but xmlSecTransformVerifyNodeContent failed\n");
        goto done;
    }
    if(!expectSuccess && (ret >= 0)) {
        testLog("Error: expected failure, but xmlSecTransformVerifyNodeContent succeeded\n");
        goto done;
    }
    if(transformsTestVerifyCalled != expectVerifyCalled) {
        testLog("Error: expected verify called=%d, got verify called=%d\n",
            expectVerifyCalled, transformsTestVerifyCalled);
        goto done;
    }
    if((expectVerifyCalled != 0) && (transformsTestVerifiedSize != expectedVerifiedSize)) {
        testLog("Error: expected verified size=" XMLSEC_SIZE_FMT ", got " XMLSEC_SIZE_FMT "\n",
            expectedVerifiedSize, transformsTestVerifiedSize);
        goto done;
    }

    /* success */
    ok = 1;
done:
    if(transform != NULL) {
        xmlSecTransformDestroy(transform);
    }
    if(ctx != NULL) {
        xmlSecTransformCtxDestroy(ctx);
    }
    if(doc != NULL) {
        xmlFreeDoc(doc);
    }
    return(ok);
}

static void
test_xmlSecTransformVerifyNodeContent_empty_content_rejected(void) {
    static const char xml[] =
        "<Value xmlns=\"http://www.w3.org/2000/09/xmldsig#\"></Value>";

    testStart("VerifyNodeContent: empty node content is rejected before verify");

    if(transformsTestVerifyNodeContentRun(xml, XML_PARSE_NONET | XML_PARSE_NOBLANKS,
        0 /* expect failure */, 0 /* verify must not be called */, 0) != 1) {
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

static void
test_xmlSecTransformVerifyNodeContent_whitespace_only_content_rejected(void) {
    static const char xml[] =
        "<Value xmlns=\"http://www.w3.org/2000/09/xmldsig#\"> \t\n </Value>";

    testStart("VerifyNodeContent: whitespace-only content decoding to zero bytes is rejected");

    /* note: no XML_PARSE_NOBLANKS so that the whitespace text node is kept */
    if(transformsTestVerifyNodeContentRun(xml, XML_PARSE_NONET,
        0 /* expect failure */, 0 /* verify must not be called */, 0) != 1) {
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

static void
test_xmlSecTransformVerifyNodeContent_valid_content_passed_to_verify(void) {
    static const char xml[] =
        "<Value xmlns=\"http://www.w3.org/2000/09/xmldsig#\">AQID</Value>";

    testStart("VerifyNodeContent: base64 content is decoded and passed to verify");

    /* "AQID" base64-decodes to the 3 bytes 0x01 0x02 0x03 */
    if(transformsTestVerifyNodeContentRun(xml, XML_PARSE_NONET | XML_PARSE_NOBLANKS,
        1 /* expect success */, 1 /* verify must be called */, 3) != 1) {
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecTransformPushXml (c14n)
 *****************************************************************************/
static void
test_xmlSecTransformC14NPushXml_secondPushFails(void) {
    xmlDocPtr doc;
    xmlSecNodeSetPtr nodes;
    xmlSecTransformPtr transform;
    xmlSecTransformCtxPtr transformCtx;
    int ret;

    testStart("xmlSecTransformC14NPushXml: a second node set is rejected");

    doc = transformsTestCreateDoc();
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    transform = xmlSecTransformCreate(xmlSecTransformExclC14NGetKlass());
    if(transform == NULL) {
        testLog("Error: failed to create the c14n transform\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    transformCtx = xmlSecTransformCtxCreate();
    if(transformCtx == NULL) {
        testLog("Error: failed to create the transforms ctx\n");
        xmlSecTransformDestroy(transform);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    nodes = xmlSecNodeSetCreate(doc, NULL, xmlSecNodeSetTree);
    if(nodes == NULL) {
        testLog("Error: failed to create the node set\n");
        xmlSecTransformCtxDestroy(transformCtx);
        xmlSecTransformDestroy(transform);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the first push canonicalizes the whole document */
    ret = xmlSecTransformPushXml(transform, nodes, transformCtx);
    if(ret < 0) {
        testLog("Error: the first push of a node set failed\n");
        xmlSecNodeSetDestroy(nodes);
        xmlSecTransformCtxDestroy(transformCtx);
        xmlSecTransformDestroy(transform);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlSecBufferGetSize(&(transform->outBuf)) == 0) {
        testLog("Error: the first push produced no output\n");
        xmlSecNodeSetDestroy(nodes);
        xmlSecTransformCtxDestroy(transformCtx);
        xmlSecTransformDestroy(transform);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the canonicalization is a one shot operation: a second node set cannot be
     * appended, so it must be rejected instead of being silently dropped */
    ret = xmlSecTransformPushXml(transform, nodes, transformCtx);
    if(ret >= 0) {
        testLog("Error: a node set pushed to a finished transform was accepted\n");
        xmlSecNodeSetDestroy(nodes);
        xmlSecTransformCtxDestroy(transformCtx);
        xmlSecTransformDestroy(transform);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDestroy(nodes);
    xmlSecTransformCtxDestroy(transformCtx);
    xmlSecTransformDestroy(transform);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/******************************************************************************
 * xmlSecTransformCtxAppend / xmlSecTransformCtxPrepend
 *****************************************************************************/
static void
test_xmlSecTransformCtxAppend_transformAlreadyInChainFails(void) {
    xmlSecTransformCtxPtr ctx;
    xmlSecTransformPtr first;
    xmlSecTransformPtr second;
    int ret;

    testStart("Append/Prepend: a transform that is already in the chain is rejected");

    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        testFinishedFailure();
        return;
    }

    /* a single transform chain: prev and next are both NULL, so the transform
     * has to be found by walking the chain */
    first = xmlSecTransformCtxCreateAndAppend(ctx, xmlSecTransformBase64Id);
    if(!xmlSecTransformIsValid(first)) {
        testLog("Error: failed to append the first transform\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    ret = xmlSecTransformCtxAppend(ctx, first);
    if(ret >= 0) {
        testLog("Error: appending the last transform of the chain to itself was accepted\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    ret = xmlSecTransformCtxPrepend(ctx, first);
    if(ret >= 0) {
        testLog("Error: prepending the first transform of the chain to itself was accepted\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }

    /* a two transforms chain: the second transform is already linked */
    second = xmlSecTransformCtxCreateAndAppend(ctx, xmlSecTransformBase64Id);
    if(!xmlSecTransformIsValid(second)) {
        testLog("Error: failed to append the second transform\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    ret = xmlSecTransformCtxAppend(ctx, second);
    if(ret >= 0) {
        testLog("Error: appending an already connected transform was accepted\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    ret = xmlSecTransformCtxPrepend(ctx, second);
    if(ret >= 0) {
        testLog("Error: prepending an already connected transform was accepted\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }

    /* the rejected operations must not have damaged the chain */
    if((xmlSecTransformCtxGetFirst(ctx) != first) || (xmlSecTransformCtxGetLast(ctx) != second) ||
       (xmlSecTransformGetNext(first) != second) || (xmlSecTransformGetPrev(second) != first) ||
       (xmlSecTransformGetNext(second) != NULL) || (xmlSecTransformGetPrev(first) != NULL)) {
        testLog("Error: the transforms chain was damaged by a rejected Append/Prepend\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }

    transformsTestCleanup(NULL, ctx);
    testFinishedSuccess();
}

/******************************************************************************
 * XPath2 transform: subtract with a NULL input node set
 *
 * A first-in-chain transform receives no input node set. For subtract the
 * documented semantics (xmldsig-filter2 REC, sec 3.3) start from all nodes of
 * the input document, so the result must be the whole document minus the
 * matched nodes; before the fix the matched nodes themselves were returned.
 *****************************************************************************/
static void
test_xmlSecTransformXPath2_subtractNullInputUsesFullDocument(void) {
    static const char transformXml[] =
        "<Transform Algorithm=\"http://www.w3.org/2002/06/xmldsig-filter2\">"
        "<XPath Filter=\"subtract\" xmlns=\"http://www.w3.org/2002/06/xmldsig-filter2\">"
        "//drop"
        "</XPath></Transform>";
    static const char docXml[] = "<root><keep/><drop/></root>";
    xmlDocPtr doc = NULL;
    xmlDocPtr transformDoc = NULL;
    xmlNodePtr root;
    xmlNodePtr keepNode;
    xmlNodePtr dropNode;
    xmlSecTransformPtr transform = NULL;
    xmlSecTransformCtxPtr transformCtx = NULL;
    int ret;
    int ok = 0;

    testStart("XPath2 subtract: NULL input node set starts from the full document");

    doc = xmlReadMemory(docXml, (int)strlen(docXml), "doc.xml", NULL,
        XML_PARSE_NONET);
    if(doc == NULL) {
        testLog("Error: failed to parse the target XML\n");
        goto done;
    }
    root = xmlDocGetRootElement(doc);
    if(root == NULL) {
        testLog("Error: the target XML does not have a root node\n");
        goto done;
    }
    keepNode = root->children;
    if((keepNode == NULL) || (strcmp((const char*)keepNode->name, "keep") != 0)) {
        testLog("Error: unexpected target XML structure\n");
        goto done;
    }
    dropNode = keepNode->next;
    if((dropNode == NULL) || (strcmp((const char*)dropNode->name, "drop") != 0)) {
        testLog("Error: unexpected target XML structure\n");
        goto done;
    }

    transformDoc = xmlReadMemory(transformXml, (int)strlen(transformXml),
        "transform.xml", NULL, XML_PARSE_NONET);
    if(transformDoc == NULL) {
        testLog("Error: failed to parse the transform XML\n");
        goto done;
    }

    transformCtx = transformsTestCreateCtx();
    if(transformCtx == NULL) {
        goto done;
    }

    transform = xmlSecTransformCreate(xmlSecTransformXPath2GetKlass());
    if(transform == NULL) {
        testLog("Error: failed to create the XPath2 transform\n");
        goto done;
    }

    ret = (xmlSecTransformGetId(transform)->readNode)(transform,
        xmlDocGetRootElement(transformDoc), transformCtx);
    if(ret < 0) {
        testLog("Error: failed to read the XPath2 transform node\n");
        goto done;
    }

    /* the transform is the first in the chain: it receives no input node set
     * and the document to work on comes from hereNode */
    transform->hereNode = root;

    ret = xmlSecTransformExecute(transform, 1, transformCtx);
    if(ret < 0) {
        testLog("Error: the XPath2 transform execute failed\n");
        goto done;
    }
    if(transform->outNodes == NULL) {
        testLog("Error: the XPath2 transform produced no output node set\n");
        goto done;
    }

    /* the whole document minus <drop/>: <keep/> and the root element must
     * survive and <drop/> must be removed */
    if(xmlSecNodeSetContains(transform->outNodes, keepNode, NULL) != 1) {
        testLog("Error: <keep/> was removed by the subtract transform\n");
        goto done;
    }
    if(xmlSecNodeSetContains(transform->outNodes, root, NULL) != 1) {
        testLog("Error: the root element was removed by the subtract transform\n");
        goto done;
    }
    if(xmlSecNodeSetContains(transform->outNodes, dropNode, NULL) != 0) {
        testLog("Error: <drop/> was not removed by the subtract transform\n");
        goto done;
    }

    ok = 1;
done:
    if(transform != NULL) {
        xmlSecTransformDestroy(transform);
    }
    if(transformCtx != NULL) {
        xmlSecTransformCtxDestroy(transformCtx);
    }
    if(transformDoc != NULL) {
        xmlFreeDoc(transformDoc);
    }
    if(doc != NULL) {
        xmlFreeDoc(doc);
    }

    if(ok == 1) {
        testFinishedSuccess();
    } else {
        testFinishedFailure();
    }
}

#ifndef XMLSEC_NO_XSLT
/******************************************************************************
 * XSLT transform: an empty <Transform> element is rejected
 *
 * An empty <Transform> dumps to an empty buffer and xmlBufferContent()
 * returns NULL for it: the readNode method must reject it with a clean
 * error instead of passing a NULL/zero-size buffer to the XML parser.
 * Note: both the fixed and the pre-fix code fail the read (the pre-fix code
 * fired an assertion inside xmlSecParseMemory()), so this test pins the
 * rejection contract rather than the error reason, which is not observable
 * through the public API without replacing the error callback owned by the
 * test harness.
 *****************************************************************************/
static void
test_xmlSecTransformXslt_emptyStylesheetRejected(void) {
    static const char xml[] =
        "<Transform Algorithm=\"http://www.w3.org/TR/1999/REC-xslt-19991116\">"
        "</Transform>";
    xmlDocPtr doc = NULL;
    xmlSecTransformPtr transform = NULL;
    xmlSecTransformCtxPtr transformCtx = NULL;
    int ret;
    int ok = 0;

    testStart("XSLT: an empty stylesheet is rejected");

    doc = xmlReadMemory(xml, (int)strlen(xml), "transform.xml", NULL,
        XML_PARSE_NONET);
    if(doc == NULL) {
        testLog("Error: failed to parse the transform XML\n");
        goto done;
    }

    transformCtx = transformsTestCreateCtx();
    if(transformCtx == NULL) {
        goto done;
    }

    transform = xmlSecTransformCreate(xmlSecTransformXsltGetKlass());
    if(transform == NULL) {
        testLog("Error: failed to create the XSLT transform\n");
        goto done;
    }

    ret = (xmlSecTransformGetId(transform)->readNode)(transform, xmlDocGetRootElement(doc),
        transformCtx);
    if(ret >= 0) {
        testLog("Error: an empty stylesheet was accepted\n");
        goto done;
    }

    ok = 1;
done:
    if(transform != NULL) {
        xmlSecTransformDestroy(transform);
    }
    if(transformCtx != NULL) {
        xmlSecTransformCtxDestroy(transformCtx);
    }
    if(doc != NULL) {
        xmlFreeDoc(doc);
    }

    if(ok == 1) {
        testFinishedSuccess();
    } else {
        testFinishedFailure();
    }
}
#endif /* XMLSEC_NO_XSLT */

/******************************************************************************
 *
 * src/transforms.c: xmlSecTransformIdsFindByHref() uses the hash index
 * built by xmlSecTransformIdsRegister() over the global set
 *
 *****************************************************************************/
/* Test-only transform klasses: the indexed lookup only inspects name,
 * href and usage, so all method pointers can be NULL. */
#define XMLSEC_TEST_TRANSFORM_KLASS(var, name, href, usage) \
    static xmlSecTransformKlass var = { \
        sizeof(xmlSecTransformKlass), \
        sizeof(xmlSecTransform), \
        name,                                   /* const xmlChar* name; */ \
        href,                                   /* const xmlChar* href; */ \
        usage,                                  /* xmlSecTransformUsage usage; */ \
        NULL,                                   /* xmlSecTransformInitializeMethod initialize; */ \
        NULL,                                   /* xmlSecTransformFinalizeMethod finalize; */ \
        NULL,                                   /* xmlSecTransformNodeReadMethod readNode; */ \
        NULL,                                   /* xmlSecTransformNodeWriteMethod writeNode; */ \
        NULL,                                   /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */ \
        NULL,                                   /* xmlSecTransformSetKeyMethod setKey; */ \
        NULL,                                   /* xmlSecTransformVerifyMethod verify; */ \
        NULL,                                   /* xmlSecTransformGetDataTypeMethod getDataType; */ \
        NULL,                                   /* xmlSecTransformPushBinMethod pushBin; */ \
        NULL,                                   /* xmlSecTransformPopBinMethod popBin; */ \
        NULL,                                   /* xmlSecTransformPushXmlMethod pushXml; */ \
        NULL,                                   /* xmlSecTransformPopXmlMethod popXml; */ \
        NULL,                                   /* xmlSecTransformExecuteMethod execute; */ \
        NULL,                                   /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */ \
        NULL,                                   /* void* reserved1; */ \
    };

XMLSEC_TEST_TRANSFORM_KLASS(xmlSecTestTransformKlass,
    BAD_CAST "test-transform", BAD_CAST "urn:xmlsec:test:transform",
    xmlSecTransformUsageDSigTransform)
XMLSEC_TEST_TRANSFORM_KLASS(xmlSecTestTransformSameHrefKlass,
    BAD_CAST "test-transform-same-href", BAD_CAST "urn:xmlsec:test:transform",
    xmlSecTransformUsageDigestMethod)
XMLSEC_TEST_TRANSFORM_KLASS(xmlSecTestTransformNoHrefKlass,
    BAD_CAST "test-transform-no-href", NULL,
    xmlSecTransformUsageDSigTransform)
XMLSEC_TEST_TRANSFORM_KLASS(xmlSecTestTransformEnabledKlass,
    BAD_CAST "test-transform-enabled", BAD_CAST "urn:xmlsec:test:transform:enabled",
    xmlSecTransformUsageDSigTransform)
XMLSEC_TEST_TRANSFORM_KLASS(xmlSecTestTransformDisabledKlass,
    BAD_CAST "test-transform-disabled", BAD_CAST "urn:xmlsec:test:transform:disabled",
    xmlSecTransformUsageDSigTransform)
XMLSEC_TEST_TRANSFORM_KLASS(xmlSecTestTransformUnregisteredKlass,
    BAD_CAST "test-transform-unregistered", BAD_CAST "urn:xmlsec:test:transform:unregistered",
    xmlSecTransformUsageDSigTransform)
XMLSEC_TEST_TRANSFORM_KLASS(xmlSecTestTransformDuplicateNameKlass,
    BAD_CAST "test-transform", BAD_CAST "urn:xmlsec:test:transform:dup-name",
    xmlSecTransformUsageDSigTransform)

static int
transformsTestDummyPreExecCallback(xmlSecTransformCtxPtr ctx) {
    (void)ctx;
    return(0);
}

static void
test_xmlSecTransform_accessors(void) {
    xmlSecTransformPtr transform;

    testStart("xmlSecTransformGet*/Set*: field accessors");

    transform = xmlSecTransformCreate(xmlSecTransformBase64Id);
    if(transform == NULL) {
        testLog("Error: xmlSecTransformCreate failed\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecTransformGetId(transform) != xmlSecTransformBase64Id ||
       xmlSecTransformGetOperation(transform) != xmlSecTransformOperationDecode ||
       xmlSecTransformGetStatus(transform) != xmlSecTransformStatusNone ||
       xmlSecTransformGetFlags(transform) != 0 ||
       xmlSecTransformGetNext(transform) != NULL ||
       xmlSecTransformGetPrev(transform) != NULL) {
        testLog("Error: unexpected defaults of a new transform\n");
        xmlSecTransformDestroy(transform);
        testFinishedFailure();
        return;
    }
    if(xmlSecTransformSetFlags(transform, XMLSEC_TRANSFORM_FLAGS_USER_SPECIFIED) < 0 ||
       xmlSecTransformGetFlags(transform) != XMLSEC_TRANSFORM_FLAGS_USER_SPECIFIED) {
        testLog("Error: the transform flags accessor should round-trip its value\n");
        xmlSecTransformDestroy(transform);
        testFinishedFailure();
        return;
    }
    if(xmlSecTransformGetId(NULL) != xmlSecTransformIdUnknown ||
       xmlSecTransformGetOperation(NULL) != xmlSecTransformOperationNone ||
       xmlSecTransformGetStatus(NULL) != xmlSecTransformStatusNone ||
       xmlSecTransformGetFlags(NULL) != 0 ||
       xmlSecTransformGetNext(NULL) != NULL ||
       xmlSecTransformGetPrev(NULL) != NULL ||
       xmlSecTransformSetFlags(NULL, 0) >= 0) {
        testLog("Error: the transform accessors should reject NULL\n");
        xmlSecTransformDestroy(transform);
        testFinishedFailure();
        return;
    }
    xmlSecTransformDestroy(transform);
    testFinishedSuccess();
}

static void
test_xmlSecTransformCtx_accessors(void) {
    xmlSecTransformCtxPtr ctx;
    xmlSecTransformPtr transform;
    int dummyUserData;

    testStart("xmlSecTransformCtxGet*/Set*: field accessors");

    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        testFinishedFailure();
        return;
    }
    if(xmlSecTransformCtxGetUserData(ctx) != NULL ||
       xmlSecTransformCtxGetFlags(ctx) != XMLSEC_TRANSFORMCTX_FLAGS_DEFAULT ||
       xmlSecTransformCtxGetMaxDepth(ctx) != XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_DEPTH ||
       xmlSecTransformCtxGetBinaryChunkSize(ctx) != XMLSEC_TRANSFORM_CTX_DEFAULT_BINARY_CHUNK_SIZE ||
       xmlSecTransformCtxGetUriReadBytesLimit(ctx) != XMLSEC_TRANSFORM_CTX_DEFAULT_URI_READ_BYTES_LIMIT ||
       xmlSecTransformCtxGetXpathOpsLimit(ctx) != XMLSEC_TRANSFORM_CTX_DEFAULT_XPATH_OPS_LIMIT ||
       xmlSecTransformCtxGetMaxTransforms(ctx) != XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_TRANSFORMS_CHILDREN ||
       xmlSecTransformCtxGetEnabledUris(ctx) !=
            (xmlSecTransformUriTypeEmpty | xmlSecTransformUriTypeSameDocument) ||
       xmlSecTransformCtxGetPreExecCallback(ctx) != NULL ||
       xmlSecTransformCtxGetResult(ctx) != NULL ||
       xmlSecTransformCtxGetStatus(ctx) != xmlSecTransformStatusNone ||
       xmlSecTransformCtxGetUri(ctx) != NULL ||
       xmlSecTransformCtxGetXptrExpr(ctx) != NULL ||
       xmlSecTransformCtxGetFirst(ctx) != NULL ||
       xmlSecTransformCtxGetLast(ctx) != NULL) {
        testLog("Error: unexpected defaults of a new transform context\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    if(xmlSecTransformCtxSetUserData(ctx, &dummyUserData) < 0 ||
       xmlSecTransformCtxSetFlags(ctx, XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT) < 0 ||
       xmlSecTransformCtxSetMaxDepth(ctx, 3) < 0 ||
       xmlSecTransformCtxSetBinaryChunkSize(ctx, 1024) < 0 ||
       xmlSecTransformCtxSetUriReadBytesLimit(ctx, 4096) < 0 ||
       xmlSecTransformCtxSetXpathOpsLimit(ctx, 42) < 0 ||
       xmlSecTransformCtxSetMaxTransforms(ctx, 5) < 0 ||
       xmlSecTransformCtxSetEnabledUris(ctx, xmlSecTransformUriTypeAny) < 0 ||
       xmlSecTransformCtxSetPreExecCallback(ctx, transformsTestDummyPreExecCallback) < 0 ||
       xmlSecTransformCtxGetUserData(ctx) != &dummyUserData ||
       xmlSecTransformCtxGetFlags(ctx) != XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT ||
       xmlSecTransformCtxGetMaxDepth(ctx) != 3 ||
       xmlSecTransformCtxGetBinaryChunkSize(ctx) != 1024 ||
       xmlSecTransformCtxGetUriReadBytesLimit(ctx) != 4096 ||
       xmlSecTransformCtxGetXpathOpsLimit(ctx) != 42 ||
       xmlSecTransformCtxGetMaxTransforms(ctx) != 5 ||
       xmlSecTransformCtxGetEnabledUris(ctx) != xmlSecTransformUriTypeAny ||
       xmlSecTransformCtxGetPreExecCallback(ctx) != transformsTestDummyPreExecCallback) {
        testLog("Error: the transform context accessors should round-trip their values\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    /* invalid values are rejected and the previous values are kept */
    if(xmlSecTransformCtxSetBinaryChunkSize(ctx, 0) >= 0 ||
       xmlSecTransformCtxGetBinaryChunkSize(ctx) != 1024) {
        testLog("Error: the transform context setters should reject invalid values and keep the previous values\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    if(xmlSecTransformCtxGetUserData(NULL) != NULL ||
       xmlSecTransformCtxGetFlags(NULL) != 0 ||
       xmlSecTransformCtxGetMaxDepth(NULL) != 0 ||
       xmlSecTransformCtxGetBinaryChunkSize(NULL) != 0 ||
       xmlSecTransformCtxGetUriReadBytesLimit(NULL) != 0 ||
       xmlSecTransformCtxGetXpathOpsLimit(NULL) != 0 ||
       xmlSecTransformCtxGetMaxTransforms(NULL) != 0 ||
       xmlSecTransformCtxGetEnabledUris(NULL) != xmlSecTransformUriTypeNone ||
       xmlSecTransformCtxGetPreExecCallback(NULL) != NULL ||
       xmlSecTransformCtxGetResult(NULL) != NULL ||
       xmlSecTransformCtxGetStatus(NULL) != xmlSecTransformStatusNone ||
       xmlSecTransformCtxGetUri(NULL) != NULL ||
       xmlSecTransformCtxGetXptrExpr(NULL) != NULL ||
       xmlSecTransformCtxGetFirst(NULL) != NULL ||
       xmlSecTransformCtxGetLast(NULL) != NULL ||
       xmlSecTransformCtxSetUserData(NULL, NULL) >= 0) {
        testLog("Error: the transform context accessors should reject NULL\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }

    transform = xmlSecTransformCtxCreateAndAppend(ctx, xmlSecTransformBase64Id);
    if(transform == NULL ||
       xmlSecTransformCtxGetFirst(ctx) != transform ||
       xmlSecTransformCtxGetLast(ctx) != transform ||
       xmlSecTransformGetNext(transform) != NULL ||
       xmlSecTransformGetPrev(transform) != NULL) {
        testLog("Error: GetFirst/GetLast should report the appended transform\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    transformsTestCleanup(NULL, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformKlass_get_name_and_href(void) {
    testStart("xmlSecTransformIdGetName/GetHref: name and href accessors");

    if(xmlStrcmp(xmlSecTransformIdGetName(xmlSecTransformBase64Id),
            xmlSecNameBase64) != 0 ||
       xmlStrcmp(xmlSecTransformIdGetHref(xmlSecTransformBase64Id),
            xmlSecHrefBase64) != 0) {
        testLog("Error: the Base64 klass should report its name and href\n");
        testFinishedFailure();
        return;
    }
    if(xmlStrcmp(xmlSecTransformIdGetName((xmlSecTransformId)&xmlSecTestTransformKlass),
            BAD_CAST "test-transform") != 0 ||
       xmlStrcmp(xmlSecTransformIdGetHref((xmlSecTransformId)&xmlSecTestTransformKlass),
            BAD_CAST "urn:xmlsec:test:transform") != 0) {
        testLog("Error: a custom klass should report its name and href\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecTransformIdGetHref((xmlSecTransformId)&xmlSecTestTransformNoHrefKlass) != NULL) {
        testLog("Error: a klass without an href should report NULL\n");
        testFinishedFailure();
        return;
    }
    if(xmlSecTransformIdGetName(xmlSecTransformIdUnknown) != NULL ||
       xmlSecTransformIdGetHref(xmlSecTransformIdUnknown) != NULL) {
        testLog("Error: an unknown klass should report NULL name and href\n");
        testFinishedFailure();
        return;
    }
    testFinishedSuccess();
}

static void
test_xmlSecTransformIdsFindByHref_indexed_lookup(void) {
    testStart("xmlSecTransformIdsFindByHref: indexed href lookup");

    /* reset state */
    xmlSecTransformIdsShutdown();
    if(xmlSecTransformIdsInit() < 0) {
        testLog("Error: xmlSecTransformIdsInit failed\n");
        testFinishedFailure();
        return;
    }

#define TEST_TRANSFORM_CHECK(cond, msg) do { \
        if(!(cond)) { \
            xmlSecTransformIdsShutdown(); \
            (void)xmlSecTransformIdsInit(); \
            testLog("Error: %s\n", msg); \
            testFinishedFailure(); \
            return; \
        } \
    } while(0)

    /* built-in klasses registered by xmlSecTransformIdsInit() */
    TEST_TRANSFORM_CHECK(xmlSecTransformIdsFindByHref(xmlSecHrefBase64,
            xmlSecTransformUsageDSigTransform) == xmlSecTransformBase64Id,
        "Base64 should be found by href");
    TEST_TRANSFORM_CHECK(xmlSecTransformIdsFindByHref(xmlSecHrefBase64,
            xmlSecTransformUsageDigestMethod) == xmlSecTransformIdUnknown,
        "Base64 should not be found for an unsupported usage");
    TEST_TRANSFORM_CHECK(xmlSecTransformIdsFindByHref(xmlSecHrefC14N,
            xmlSecTransformUsageC14NMethod) == xmlSecTransformInclC14NId,
        "inclusive C14N should be found for C14N usage");
    TEST_TRANSFORM_CHECK(xmlSecTransformIdsFindByHref(xmlSecHrefC14N,
            xmlSecTransformUsageDSigTransform) == xmlSecTransformInclC14NId,
        "inclusive C14N should be found for dsig:Transform usage");
    TEST_TRANSFORM_CHECK(xmlSecTransformIdsFindByHref(xmlSecHrefC14N,
            xmlSecTransformUsageDigestMethod) == xmlSecTransformIdUnknown,
        "inclusive C14N should not be found for DigestMethod usage");
    TEST_TRANSFORM_CHECK(xmlSecTransformIdsFindByHref(BAD_CAST "urn:xmlsec:test:unknown",
            xmlSecTransformUsageDSigTransform) == xmlSecTransformIdUnknown,
        "unknown href should not be found");

    /* custom klasses: registering the same klass twice is a no-op, while
     * registering a different klass with the same href fails */
    TEST_TRANSFORM_CHECK(xmlSecTransformIdsRegister((xmlSecTransformId)&xmlSecTestTransformKlass) == 0,
        "failed to register the custom transform klass");
    TEST_TRANSFORM_CHECK(xmlSecTransformIdsRegister((xmlSecTransformId)&xmlSecTestTransformKlass) == 0,
        "re-registering the same klass should be a no-op");
    TEST_TRANSFORM_CHECK(xmlSecTransformIdsRegister((xmlSecTransformId)&xmlSecTestTransformSameHrefKlass) < 0,
        "registering a different klass with the same href should fail");
    TEST_TRANSFORM_CHECK(xmlSecPtrHashSetContains(xmlSecTransformIdsGet(),
            (xmlSecPtr)&xmlSecTestTransformSameHrefKlass) == 0,
        "the rejected duplicate href klass should not be registered");
    TEST_TRANSFORM_CHECK(xmlSecTransformIdsRegister((xmlSecTransformId)&xmlSecTestTransformDuplicateNameKlass) < 0,
        "registering a different klass with the same name should fail");
    TEST_TRANSFORM_CHECK(xmlSecPtrHashSetContains(xmlSecTransformIdsGet(),
            (xmlSecPtr)&xmlSecTestTransformDuplicateNameKlass) == 0,
        "the rejected duplicate name klass should not be registered");
    TEST_TRANSFORM_CHECK(xmlSecTransformIdsFindByHref(BAD_CAST "urn:xmlsec:test:transform:dup-name",
            xmlSecTransformUsageDSigTransform) == xmlSecTransformIdUnknown,
        "the rejected duplicate name klass should not leave an href index entry");
    TEST_TRANSFORM_CHECK(xmlSecTransformIdsRegister((xmlSecTransformId)&xmlSecTestTransformNoHrefKlass) == 0,
        "failed to register the custom transform klass without an href");

    TEST_TRANSFORM_CHECK(xmlSecTransformIdsFindByHref(BAD_CAST "urn:xmlsec:test:transform",
            xmlSecTransformUsageDSigTransform) == (xmlSecTransformId)&xmlSecTestTransformKlass,
        "custom transform should be found by href");
    TEST_TRANSFORM_CHECK(xmlSecTransformIdsFindByHref(BAD_CAST "urn:xmlsec:test:transform",
            xmlSecTransformUsageDigestMethod) == xmlSecTransformIdUnknown,
        "the registered klass for the href does not support the DigestMethod usage");
    /* the no-href klass is still in the global set */
    TEST_TRANSFORM_CHECK(xmlSecPtrHashSetContains(xmlSecTransformIdsGet(),
            (xmlSecPtr)&xmlSecTestTransformNoHrefKlass) == 1,
        "no-href klass should be in the global set");

#undef TEST_TRANSFORM_CHECK

    /* reset state */
    xmlSecTransformIdsShutdown();
    if(xmlSecTransformIdsInit() < 0) {
        testLog("Error: xmlSecTransformIdsInit failed\n");
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

/******************************************************************************
 *
 * src/transforms.c: xmlSecTransformIdsRegister() registers the klasses as
 * globally enabled while xmlSecTransformIdsRegisterDisabled() registers them
 * as globally disabled; the href and name lookups report the klasses from
 * both collections and xmlSecTransformIdsIsEnabled() reports the enabled
 * state (klasses that are not registered at all are reported as disabled)
 *
 *****************************************************************************/
static void
test_xmlSecTransformIdsRegister_enabled_disabled(void) {
    xmlSecTransformCtxPtr ctx;

    testStart("xmlSecTransformIdsRegister/RegisterDisabled: enabled state and lookups");

    /* clear state */
    xmlSecTransformIdsShutdown();
    if(xmlSecTransformIdsInit() < 0) {
        testLog("Error: xmlSecTransformIdsInit failed\n");
        testFinishedFailure();
        return;
    }

#define TEST_REGISTERED_CHECK(cond, msg) do { \
        if(!(cond)) { \
            xmlSecTransformIdsShutdown(); \
            (void)xmlSecTransformIdsInit(); \
            testLog("Error: %s\n", msg); \
            testFinishedFailure(); \
            return; \
        } \
    } while(0)

    /* the default klasses are registered enabled */
    TEST_REGISTERED_CHECK(xmlSecTransformIdsFindByHref(xmlSecHrefBase64,
            xmlSecTransformUsageDSigTransform) == xmlSecTransformBase64Id,
        "Base64 should be found by href");

    /* the klass registered enabled is found by href and by name and is
     * globally enabled */
    TEST_REGISTERED_CHECK(xmlSecTransformIdsRegister((xmlSecTransformId)&xmlSecTestTransformEnabledKlass) == 0,
        "failed to register the enabled transform klass");
    TEST_REGISTERED_CHECK(xmlSecTransformIdsFindByHref(BAD_CAST "urn:xmlsec:test:transform:enabled",
            xmlSecTransformUsageDSigTransform) == (xmlSecTransformId)&xmlSecTestTransformEnabledKlass,
        "enabled klass should be found by href");
    TEST_REGISTERED_CHECK(xmlSecTransformIdsFindByHref(BAD_CAST "urn:xmlsec:test:transform:enabled",
            xmlSecTransformUsageDigestMethod) == xmlSecTransformIdUnknown,
        "enabled klass should not be found for an unsupported usage");
    TEST_REGISTERED_CHECK(xmlSecTransformIdsFindByName(BAD_CAST "test-transform-enabled",
            xmlSecTransformUsageDSigTransform) == (xmlSecTransformId)&xmlSecTestTransformEnabledKlass,
        "enabled klass should be found by name");
    TEST_REGISTERED_CHECK(xmlSecTransformIdsIsEnabled((xmlSecTransformId)&xmlSecTestTransformEnabledKlass) == 1,
        "enabled klass should be reported as enabled");

    /* the klass registered disabled is in the "all" collection: the href and
     * name lookups report it, but it is not globally enabled */
    TEST_REGISTERED_CHECK(xmlSecTransformIdsRegisterDisabled((xmlSecTransformId)&xmlSecTestTransformDisabledKlass) == 0,
        "failed to register the disabled transform klass");
    TEST_REGISTERED_CHECK(xmlSecTransformIdsFindByHref(BAD_CAST "urn:xmlsec:test:transform:disabled",
            xmlSecTransformUsageDSigTransform) == (xmlSecTransformId)&xmlSecTestTransformDisabledKlass,
        "disabled klass should be found by href in the all-registered collection");
    TEST_REGISTERED_CHECK(xmlSecTransformIdsFindByName(BAD_CAST "test-transform-disabled",
            xmlSecTransformUsageDSigTransform) == (xmlSecTransformId)&xmlSecTestTransformDisabledKlass,
        "disabled klass should be found by name in the all-registered collection");
    TEST_REGISTERED_CHECK(xmlSecPtrHashSetContains(xmlSecTransformIdsGet(),
            (xmlSecPtr)&xmlSecTestTransformDisabledKlass) == 1,
        "disabled klass should be in the global set");
    TEST_REGISTERED_CHECK(xmlSecTransformIdsIsEnabled((xmlSecTransformId)&xmlSecTestTransformDisabledKlass) == 0,
        "disabled klass should not be reported as enabled");
    TEST_REGISTERED_CHECK(xmlSecTransformIdsIsEnabled((xmlSecTransformId)&xmlSecTestTransformUnregisteredKlass) == 0,
        "unregistered klass should be reported as disabled");

    /* the ctx-level check defers to the global enabled collection while the
     * local set is empty; a non-empty local set wins and an explicitly
     * enabled klass overrides the global default */
    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        xmlSecTransformIdsShutdown();
        (void)xmlSecTransformIdsInit();
        testFinishedFailure();
        return;
    }

#define TEST_CTX_CHECK(cond, msg) do { \
        if(!(cond)) { \
            transformsTestCleanup(NULL, ctx); \
            xmlSecTransformIdsShutdown(); \
            (void)xmlSecTransformIdsInit(); \
            testLog("Error: %s\n", msg); \
            testFinishedFailure(); \
            return; \
        } \
    } while(0)

    TEST_CTX_CHECK(xmlSecTransformCtxIsTransformEnabled(ctx,
            (xmlSecTransformId)&xmlSecTestTransformEnabledKlass) == 1,
        "an empty local set should defer to the global enabled collection (enabled klass)");
    TEST_CTX_CHECK(xmlSecTransformCtxIsTransformEnabled(ctx,
            (xmlSecTransformId)&xmlSecTestTransformDisabledKlass) == 0,
        "an empty local set should defer to the global enabled collection (disabled klass)");
    TEST_CTX_CHECK(xmlSecTransformCtxEnabledTransformsAdd(ctx,
            (xmlSecTransformId)&xmlSecTestTransformEnabledKlass) == 0,
        "failed to enable a transform in the local set");
    TEST_CTX_CHECK(xmlSecTransformCtxIsTransformEnabled(ctx,
            (xmlSecTransformId)&xmlSecTestTransformEnabledKlass) == 1,
        "the explicitly enabled klass should be accepted");
    TEST_CTX_CHECK(xmlSecTransformCtxIsTransformEnabled(ctx,
            (xmlSecTransformId)&xmlSecTestTransformDisabledKlass) == 0,
        "a klass missing from a non-empty local set should not be accepted");
    TEST_CTX_CHECK(xmlSecTransformCtxEnabledTransformsAdd(ctx,
            (xmlSecTransformId)&xmlSecTestTransformDisabledKlass) == 0,
        "failed to enable the disabled klass in the local set");
    TEST_CTX_CHECK(xmlSecTransformCtxIsTransformEnabled(ctx,
            (xmlSecTransformId)&xmlSecTestTransformDisabledKlass) == 1,
        "an explicitly enabled globally disabled klass should be accepted");

#undef TEST_CTX_CHECK

    transformsTestCleanup(NULL, ctx);

    /* re-registering the same klass is a no-op */
    TEST_REGISTERED_CHECK(xmlSecTransformIdsRegister((xmlSecTransformId)&xmlSecTestTransformEnabledKlass) == 0,
        "re-registering the same enabled klass should be a no-op");
    TEST_REGISTERED_CHECK(xmlSecTransformIdsRegisterDisabled((xmlSecTransformId)&xmlSecTestTransformDisabledKlass) == 0,
        "re-registering the same disabled klass should be a no-op");

#undef TEST_REGISTERED_CHECK

    /* clear state */
    xmlSecTransformIdsShutdown();
    if(xmlSecTransformIdsInit() < 0) {
        testLog("Error: xmlSecTransformIdsInit failed\n");
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

/******************************************************************************
 *
 * src/transforms.c: xmlSecTransformIdsGetRegistered() sorts the results
 *
 *****************************************************************************/
static void
test_xmlSecTransformIdsGetRegistered_sorted(void) {
    xmlSecTransformId* ids;
    xmlSecTransformId* cur;
    const xmlChar* prevName;

    testStart("xmlSecTransformIdsGetRegistered: sorted by name");

    /* reset state */
    xmlSecTransformIdsShutdown();
    if(xmlSecTransformIdsInit() < 0) {
        testLog("Error: xmlSecTransformIdsInit failed\n");
        testFinishedFailure();
        return;
    }

    ids = xmlSecTransformIdsGetRegistered();
    if(ids == NULL) {
        xmlSecTransformIdsShutdown();
        (void)xmlSecTransformIdsInit();
        testLog("Error: xmlSecTransformIdsGetRegistered failed\n");
        testFinishedFailure();
        return;
    }
    if(ids[0] == NULL) {
        xmlFree(ids);
        xmlSecTransformIdsShutdown();
        (void)xmlSecTransformIdsInit();
        testLog("Error: the registered array should not be empty after initialization\n");
        testFinishedFailure();
        return;
    }

    prevName = NULL;
    for(cur = ids; *cur != NULL; ++cur) {
        if(xmlSecTransformIdGetName(*cur) == NULL) {
            xmlFree(ids);
            xmlSecTransformIdsShutdown();
            (void)xmlSecTransformIdsInit();
            testLog("Error: a registered klass should have a name\n");
            testFinishedFailure();
            return;
        }
        if((prevName != NULL) && (xmlStrcmp(prevName, xmlSecTransformIdGetName(*cur)) > 0)) {
            xmlFree(ids);
            xmlSecTransformIdsShutdown();
            (void)xmlSecTransformIdsInit();
            testLog("Error: the registered klasses should be sorted by name\n");
            testFinishedFailure();
            return;
        }
        prevName = xmlSecTransformIdGetName(*cur);
    }

    xmlFree(ids);

    /* reset state */
    xmlSecTransformIdsShutdown();
    if(xmlSecTransformIdsInit() < 0) {
        testLog("Error: xmlSecTransformIdsInit failed\n");
        testFinishedFailure();
        return;
    }

    testFinishedSuccess();
}

/******************************************************************************
 *
 * xmlSecTransformCtxEnabledTransformsAdd() /
 * xmlSecTransformCtxEnabledTransformsContains()
 *
 *****************************************************************************/
static void
test_xmlSecTransformCtxEnabledTransforms_helpers(void) {
    xmlSecTransformCtxPtr ctx;
    xmlSecTransformCtxPtr copy;

    testStart("xmlSecTransformCtxEnabledTransformsAdd/Contains: enabled transforms");

    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        testFinishedFailure();
        return;
    }

    /* the enabled set is created lazily: a fresh context has none yet */
    if(ctx->enabledTransforms != NULL) {
        testLog("Error: a new context should not have an enabled transforms set yet\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }

    /* Contains only reports the local set: nothing is in it yet, even
     * though processing treats an empty set as enabling all transforms */
    if(xmlSecTransformCtxEnabledTransformsContains(ctx, xmlSecTransformBase64Id) != 0) {
        testLog("Error: a transform should not be in the local set when the enabled set is empty\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    if(xmlSecTransformCtxEnabledTransformsContains(ctx, xmlSecTransformXPointerId) != 0) {
        testLog("Error: another transform should not be in the local set when the enabled set is empty\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    if(xmlSecTransformCtxEnabledTransformsAdd(ctx, xmlSecTransformBase64Id) < 0) {
        testLog("Error: failed to add a transform to the enabled set\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    if(ctx->enabledTransforms == NULL) {
        testLog("Error: adding a transform should create the enabled set\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    /* adding the same transform again is a no-op */
    if(xmlSecTransformCtxEnabledTransformsAdd(ctx, xmlSecTransformBase64Id) < 0) {
        testLog("Error: re-adding the same transform should succeed\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    if(xmlSecPtrHashSetGetSize(ctx->enabledTransforms) != 1) {
        testLog("Error: the enabled set should hold the transform only once\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    if(xmlSecTransformCtxEnabledTransformsContains(ctx, xmlSecTransformBase64Id) != 1) {
        testLog("Error: the added transform should be in the local set\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    if(xmlSecTransformCtxEnabledTransformsContains(ctx, xmlSecTransformXPointerId) != 0) {
        testLog("Error: a transform not in the local enabled set should not be reported\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    if(xmlSecTransformCtxEnabledTransformsContains(ctx, xmlSecTransformIdUnknown) >= 0) {
        testLog("Error: an unknown transform id should be rejected\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }

    /* copying user preferences copies the enabled set */
    copy = transformsTestCreateCtx();
    if(copy == NULL) {
        testLog("Error: failed to create a copy context\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    if(xmlSecTransformCtxCopyUserPref(copy, ctx) < 0) {
        testLog("Error: xmlSecTransformCtxCopyUserPref failed\n");
        transformsTestCleanup(NULL, copy);
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    if((xmlSecTransformCtxEnabledTransformsContains(copy, xmlSecTransformBase64Id) != 1) ||
       (xmlSecTransformCtxEnabledTransformsContains(copy, xmlSecTransformXPointerId) != 0) ||
       (xmlSecPtrHashSetGetSize(copy->enabledTransforms) != 1)) {
        testLog("Error: the copied enabled set should match the source\n");
        transformsTestCleanup(NULL, copy);
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    transformsTestCleanup(NULL, copy);

    /* copying from a context without an enabled set leaves the destination
     * without one too */
    copy = transformsTestCreateCtx();
    if(copy == NULL) {
        testLog("Error: failed to create a second copy context\n");
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    if(xmlSecTransformCtxCopyUserPref(ctx, copy) < 0) {
        testLog("Error: xmlSecTransformCtxCopyUserPref from an empty context failed\n");
        transformsTestCleanup(NULL, copy);
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    if((ctx->enabledTransforms != NULL) ||
       (xmlSecTransformCtxEnabledTransformsContains(ctx, xmlSecTransformBase64Id) != 0)) {
        testLog("Error: copying from an empty context should clear the enabled set\n");
        transformsTestCleanup(NULL, copy);
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    transformsTestCleanup(NULL, copy);

    /* GetAll reports only the local set, and Clear empties it (keeping the
     * set itself) so Contains/GetAll no longer report the added transform */
    {
        xmlSecTransformId* all;

        all = xmlSecTransformCtxEnabledTransformsGetAll(ctx);
        if((all == NULL) || (all[0] != xmlSecTransformIdUnknown)) {
            testLog("Error: GetAll on an empty local set should return only the NULL terminator\n");
            xmlFree(all);
            transformsTestCleanup(NULL, ctx);
            testFinishedFailure();
            return;
        }
        xmlFree(all);

        if(xmlSecTransformCtxEnabledTransformsAdd(ctx, xmlSecTransformBase64Id) < 0) {
            testLog("Error: failed to re-add a transform to the enabled set\n");
            transformsTestCleanup(NULL, ctx);
            testFinishedFailure();
            return;
        }
        all = xmlSecTransformCtxEnabledTransformsGetAll(ctx);
        if((all == NULL) || (all[0] != xmlSecTransformBase64Id) ||
           (all[1] != xmlSecTransformIdUnknown)) {
            testLog("Error: GetAll should return exactly the locally added transform\n");
            xmlFree(all);
            transformsTestCleanup(NULL, ctx);
            testFinishedFailure();
            return;
        }
        xmlFree(all);

        xmlSecTransformCtxEnabledTransformsClear(ctx);
        if((ctx->enabledTransforms == NULL) ||
           (xmlSecTransformCtxEnabledTransformsContains(ctx, xmlSecTransformBase64Id) != 0)) {
            testLog("Error: Clear should empty the local set but keep the set itself\n");
            transformsTestCleanup(NULL, ctx);
            testFinishedFailure();
            return;
        }
        all = xmlSecTransformCtxEnabledTransformsGetAll(ctx);
        if((all == NULL) || (all[0] != xmlSecTransformIdUnknown)) {
            testLog("Error: GetAll after Clear should return only the NULL terminator\n");
            xmlFree(all);
            transformsTestCleanup(NULL, ctx);
            testFinishedFailure();
            return;
        }
        xmlFree(all);
    }
    transformsTestCleanup(NULL, ctx);
    testFinishedSuccess();
}

/******************************************************************************
 * Relationship transform: the number of distinct SourceId values is capped
 * at XMLSEC_TRANSFORMS_RELATIONSHIP_MAX_SOURCE_IDS
 *
 * readNode() collects the SourceId values from the RelationshipReference
 * children into a hash table; only distinct SourceId values count against
 * the cap enforced by xmlSecRelationshipCtxAddSourceId(). Exactly the cap
 * must be accepted and one more distinct value must be rejected.
 *****************************************************************************/
static xmlDocPtr
testRelationshipTransformDoc(xmlSecSize count) {
    static const char head[] =
        "<Transform xmlns:mdssi=\"http://schemas.openxmlformats.org/package/2006/digital-signature\" "
        "Algorithm=\"http://schemas.openxmlformats.org/package/2006/RelationshipTransform\">";
    static const char tail[] = "</Transform>";
    char* xml;
    size_t cap;
    size_t len;
    xmlSecSize ii;
    xmlDocPtr doc;

    cap = sizeof(head) + sizeof(tail) + count * 128 + 1;
    xml = (char*)malloc(cap);
    if(xml == NULL) {
        testLog("Error: failed to allocate the transform XML\n");
        return(NULL);
    }
    len = 0;
    if(snprintf(xml + len, cap - len, "%s", head) < 0) {
        free(xml);
        return(NULL);
    }
    len += strlen(head);
    for(ii = 0; ii < count; ++ii) {
        int written = snprintf(xml + len, cap - len,
            "<mdssi:RelationshipReference SourceId=\"" XMLSEC_SIZE_FMT "\"/>", ii);
        if((written < 0) || ((size_t)written >= cap - len)) {
            free(xml);
            return(NULL);
        }
        len += (size_t)written;
    }
    if(snprintf(xml + len, cap - len, "%s", tail) < 0) {
        free(xml);
        return(NULL);
    }

    doc = xmlReadMemory(xml, (int)(len + strlen(tail)), "relationship-transform.xml", NULL,
        XML_PARSE_NONET | XML_PARSE_NOBLANKS);
    free(xml);
    if(doc == NULL) {
        testLog("Error: failed to parse the relationship transform XML\n");
    }
    return(doc);
}

static int
testRelationshipReadNodeCase(xmlSecSize count, int expectSuccess) {
    xmlDocPtr doc;
    xmlSecTransformPtr transform;
    xmlSecTransformCtxPtr transformCtx;
    int ret;
    int ok = 0;

    doc = testRelationshipTransformDoc(count);
    if(doc == NULL) {
        return(-1);
    }
    transformCtx = transformsTestCreateCtx();
    if(transformCtx == NULL) {
        xmlFreeDoc(doc);
        return(-1);
    }
    transform = xmlSecTransformCreate(xmlSecTransformRelationshipGetKlass());
    if(transform == NULL) {
        testLog("Error: failed to create the relationship transform\n");
        xmlSecTransformCtxDestroy(transformCtx);
        xmlFreeDoc(doc);
        return(-1);
    }

    ret = (xmlSecTransformGetId(transform)->readNode)(transform, xmlDocGetRootElement(doc), transformCtx);
    if(((expectSuccess != 0) && (ret >= 0)) || ((expectSuccess == 0) && (ret < 0))) {
        ok = 1;
    } else {
        testLog("Error: readNode with " XMLSEC_SIZE_FMT " distinct SourceId values returned %d, "
                "expected %s\n", count, ret,
                (expectSuccess != 0) ? "success" : "failure");
    }

    xmlSecTransformDestroy(transform);
    xmlSecTransformCtxDestroy(transformCtx);
    xmlFreeDoc(doc);
    return(ok);
}

static void
test_xmlSecTransformRelationship_sourceIdLimit(void) {
    int ok = 1;

    testStart("Relationship: SourceId limit");

    if(testRelationshipReadNodeCase(XMLSEC_TRANSFORMS_RELATIONSHIP_MAX_SOURCE_IDS, 1) != 1) {
        ok = 0;
    }
    if(testRelationshipReadNodeCase(XMLSEC_TRANSFORMS_RELATIONSHIP_MAX_SOURCE_IDS + 1, 0) != 1) {
        ok = 0;
    }

    if(ok == 1) {
        testFinishedSuccess();
    } else {
        testFinishedFailure();
    }
}

/******************************************************************************
 * xmlSecTransformCtxPrepare: pre-Base64 tag-stripping conversion
 *****************************************************************************/
static int
transformsTestCheckPrepareResult(
    xmlSecTransformCtxPtr ctx,
    xmlSecTransformId expectedFirstId,
    const char* expected
) {
    xmlSecTransformPtr first;
    xmlSecBufferPtr result;
    xmlSecSize expectedSize;

    expectedSize = (xmlSecSize)strlen(expected);
    first = xmlSecTransformCtxGetFirst(ctx);
    if((first == NULL) || (xmlSecTransformGetId(first) != expectedFirstId)) {
        testLog("Error: unexpected prepended transform (expected %s)\n",
            (const char*)xmlSecTransformIdGetName(expectedFirstId));
        return(-1);
    }
    result = xmlSecTransformCtxGetResult(ctx);
    if((result == NULL) ||
       (xmlSecBufferGetData(result) == NULL) ||
       (xmlSecBufferGetSize(result) != expectedSize) ||
       (memcmp(xmlSecBufferGetData(result), expected, expectedSize) != 0)) {
        testLog("Error: unexpected transform result (size=%lu)\n",
            (result != NULL) ? (unsigned long)xmlSecBufferGetSize(result) : 0UL);
        return(-1);
    }
    return(0);
}

static void
test_xmlSecTransformCtxPrepare_base64XmlInput(void) {
    static const char docXml[] =
        "<Doc><!-- comment --><Inner>SGVs</Inner><?pi test?>bG8=</Doc>";
    static const char* uris[] = { NULL, "", "#xpointer(/)" };
    xmlDocPtr doc;
    xmlNodePtr root;
    size_t ii;
    int ok = 1;

    testStart("xmlSecTransformCtxPrepare: Base64 as first transform on XML input");

    doc = xmlReadMemory(docXml, (int)strlen(docXml), "base64.xml", NULL, XML_PARSE_NONET);
    root = (doc != NULL) ? xmlDocGetRootElement(doc) : NULL;
    if(root == NULL) {
        testLog("Error: failed to parse XML\n");
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }

    for(ii = 0; ii < sizeof(uris) / sizeof(uris[0]); ++ii) {
        xmlSecTransformCtxPtr ctx;
        xmlSecNodeSetPtr nodes = NULL;
        int ret;

        ctx = transformsTestCreateCtx();
        if(ctx == NULL) {
            ok = 0;
            break;
        }
        if(uris[ii] != NULL) {
            ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uris[ii], root);
        } else {
            nodes = xmlSecNodeSetCreate(doc, NULL, xmlSecNodeSetTreeWithoutComments);
            ret = (nodes != NULL) ? 0 : -1;
        }
        if((ret < 0) || (xmlSecTransformCtxCreateAndAppend(ctx, xmlSecTransformBase64Id) == NULL)) {
            testLog("Error: failed to set up Base64 chain\n");
            ok = 0;
        } else if(((nodes != NULL) ? xmlSecTransformCtxXmlExecute(ctx, nodes)
                                   : xmlSecTransformCtxExecute(ctx, doc)) < 0) {
            testLog("Error: Base64 execution failed (uri=%s)\n",
                (uris[ii] != NULL) ? uris[ii] : "<nodeset>");
            ok = 0;
        } else if(transformsTestCheckPrepareResult(ctx, xmlSecTransformRemoveXmlTagsC14NId, "Hello") < 0) {
            ok = 0;
        }
        xmlSecTransformCtxDestroy(ctx);
        if(nodes != NULL) {
            xmlSecNodeSetDestroy(nodes);
        }
        if(ok == 0) {
            break;
        }
    }

    transformsTestCleanup(doc, NULL);
    if(ok != 0) {
        testFinishedSuccess();
    } else {
        testFinishedFailure();
    }
}

static void
test_xmlSecTransformCtxPrepare_nonBase64UsesInclC14N(void) {
    static const char docXml[] = "<Doc>SGVsbG8=</Doc>";
    xmlDocPtr doc;
    xmlSecNodeSetPtr nodes = NULL;
    xmlSecTransformCtxPtr ctx = NULL;
    int ok = 0;

    testStart("xmlSecTransformCtxPrepare: non-Base64 binary transform still prepends InclC14N");

    doc = xmlReadMemory(docXml, (int)strlen(docXml), "c14n.xml", NULL, XML_PARSE_NONET);
    nodes = (doc != NULL) ? xmlSecNodeSetCreate(doc, NULL, xmlSecNodeSetTreeWithoutComments) : NULL;
    ctx = (nodes != NULL) ? transformsTestCreateCtx() : NULL;
    if((ctx != NULL) &&
       (xmlSecTransformCtxXmlExecute(ctx, nodes) == 0) &&
       (transformsTestCheckPrepareResult(ctx, xmlSecTransformInclC14NId, docXml) == 0)) {
        ok = 1;
    }

    if(ctx != NULL) {
        xmlSecTransformCtxDestroy(ctx);
    }
    if(nodes != NULL) {
        xmlSecNodeSetDestroy(nodes);
    }
    transformsTestCleanup(doc, NULL);
    if(ok != 0) {
        testFinishedSuccess();
    } else {
        testFinishedFailure();
    }
}

/******************************************************************************
 * xmlSecTransformConnect
 *****************************************************************************/
static void
transformsTestDestroyChain(xmlSecTransformPtr head) {
    while(head != NULL) {
        xmlSecTransformPtr next = xmlSecTransformGetNext(head);
        xmlSecTransformDestroy(head);
        head = next;
    }
}

/* Connects @p left to @p right and checks that the expected conversion
 * transform (@p expectedMiddleId, or NULL when the two transforms are
 * directly compatible) was inserted between them. */
static int
transformsTestCheckConnect(xmlSecTransformPtr left, xmlSecTransformPtr right,
                            xmlSecTransformCtxPtr ctx,
                            xmlSecTransformId expectedMiddleId) {
    xmlSecTransformPtr middle;
    int ret;

    ret = xmlSecTransformConnect(left, right, ctx);
    if(ret < 0) {
        testLog("Error: xmlSecTransformConnect failed\n");
        return(-1);
    }
    middle = xmlSecTransformGetNext(left);
    if(expectedMiddleId == NULL) {
        if((middle != right) || (xmlSecTransformGetPrev(right) != left)) {
            testLog("Error: expected a direct link between the transforms\n");
            return(-1);
        }
    } else if((middle == NULL) || (middle == right) ||
              (xmlSecTransformGetId(middle) != expectedMiddleId) ||
              (xmlSecTransformGetNext(middle) != right) ||
              (xmlSecTransformGetPrev(right) != middle) ||
              (xmlSecTransformGetPrev(middle) != left)) {
        testLog("Error: unexpected conversion transform inserted (expected %s)\n",
            (const char*)xmlSecTransformIdGetName(expectedMiddleId));
        return(-1);
    }
    return(0);
}

static void
test_xmlSecTransformConnect_xmlToBase64(void) {
    xmlSecTransformCtxPtr ctx;
    xmlSecTransformPtr left;
    xmlSecTransformPtr right;

    testStart("xmlSecTransformConnect: Xml to Base64 inserts RemoveXmlTags");

    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        testFinishedFailure();
        return;
    }
    left = xmlSecTransformCreate(xmlSecTransformXPointerId);
    right = xmlSecTransformCreate(xmlSecTransformBase64Id);
    if(!xmlSecTransformIsValid(left) || !xmlSecTransformIsValid(right)) {
        testLog("Error: failed to create transforms\n");
        transformsTestDestroyChain(left);
        if(right != NULL && xmlSecTransformGetPrev(right) == NULL && xmlSecTransformGetNext(right) == NULL) {
            xmlSecTransformDestroy(right);
        }
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    if(transformsTestCheckConnect(left, right, ctx, xmlSecTransformRemoveXmlTagsC14NId) != 0) {
        transformsTestDestroyChain(left);
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    transformsTestDestroyChain(left);
    transformsTestCleanup(NULL, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformConnect_xmlToNonBase64(void) {
    xmlSecTransformCtxPtr ctx;
    xmlSecTransformPtr left;
    xmlSecTransformPtr right;

    testStart("xmlSecTransformConnect: Xml to non-Base64 inserts InclC14N");

    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        testFinishedFailure();
        return;
    }
    left = xmlSecTransformCreate(xmlSecTransformXPointerId);
    right = xmlSecTransformCreate(xmlSecTransformMemBufId);
    if(!xmlSecTransformIsValid(left) || !xmlSecTransformIsValid(right)) {
        testLog("Error: failed to create transforms\n");
        transformsTestDestroyChain(left);
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    if(transformsTestCheckConnect(left, right, ctx, xmlSecTransformInclC14NId) != 0) {
        transformsTestDestroyChain(left);
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    transformsTestDestroyChain(left);
    transformsTestCleanup(NULL, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformConnect_binToXml(void) {
    xmlSecTransformCtxPtr ctx;
    xmlSecTransformPtr left;
    xmlSecTransformPtr right;

    testStart("xmlSecTransformConnect: Bin to Xml inserts XmlParser");

    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        testFinishedFailure();
        return;
    }
    left = xmlSecTransformCreate(xmlSecTransformBase64Id);
    right = xmlSecTransformCreate(xmlSecTransformXPointerId);
    if(!xmlSecTransformIsValid(left) || !xmlSecTransformIsValid(right)) {
        testLog("Error: failed to create transforms\n");
        transformsTestDestroyChain(left);
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    if(transformsTestCheckConnect(left, right, ctx, xmlSecTransformXmlParserId) != 0) {
        transformsTestDestroyChain(left);
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    transformsTestDestroyChain(left);
    transformsTestCleanup(NULL, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformConnect_matchingTypes(void) {
    xmlSecTransformCtxPtr ctx;
    xmlSecTransformPtr left;
    xmlSecTransformPtr right;

    testStart("xmlSecTransformConnect: matching types link directly");

    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        testFinishedFailure();
        return;
    }

    /* Xml -> Xml */
    left = xmlSecTransformCreate(xmlSecTransformXPointerId);
    right = xmlSecTransformCreate(xmlSecTransformXPointerId);
    if(!xmlSecTransformIsValid(left) || !xmlSecTransformIsValid(right) ||
       (transformsTestCheckConnect(left, right, ctx, NULL) != 0)) {
        testLog("Error: Xml to Xml connection failed\n");
        transformsTestDestroyChain(left);
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    transformsTestDestroyChain(left);

    /* Bin -> Bin */
    left = xmlSecTransformCreate(xmlSecTransformBase64Id);
    right = xmlSecTransformCreate(xmlSecTransformMemBufId);
    if(!xmlSecTransformIsValid(left) || !xmlSecTransformIsValid(right) ||
       (transformsTestCheckConnect(left, right, ctx, NULL) != 0)) {
        testLog("Error: Bin to Bin connection failed\n");
        transformsTestDestroyChain(left);
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    transformsTestDestroyChain(left);
    transformsTestCleanup(NULL, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformConnect_invalidConnections(void) {
    xmlSecTransformCtxPtr ctx;
    xmlSecTransformPtr first;
    xmlSecTransformPtr second;
    xmlSecTransformPtr third;

    testStart("xmlSecTransformConnect: self, connected, cycle and incompatible connections fail");

    ctx = transformsTestCreateCtx();
    if(ctx == NULL) {
        testFinishedFailure();
        return;
    }

    /* a transform cannot be connected to itself */
    first = xmlSecTransformCreate(xmlSecTransformBase64Id);
    if(!xmlSecTransformIsValid(first) || (xmlSecTransformConnect(first, first, ctx) >= 0) ||
       (xmlSecTransformGetNext(first) != NULL) || (xmlSecTransformGetPrev(first) != NULL)) {
        testLog("Error: connecting a transform to itself was accepted or damaged the transform\n");
        transformsTestDestroyChain(first);
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    xmlSecTransformDestroy(first);

    /* transforms that already have a neighbor cannot be connected again,
     * and connecting the tail of a chain back to its head would form a cycle */
    first = xmlSecTransformCreate(xmlSecTransformXPointerId);
    second = xmlSecTransformCreate(xmlSecTransformXPointerId);
    third = xmlSecTransformCreate(xmlSecTransformXPointerId);
    if(!xmlSecTransformIsValid(first) || !xmlSecTransformIsValid(second) ||
       !xmlSecTransformIsValid(third) || (xmlSecTransformConnect(first, second, ctx) < 0) ||
       (xmlSecTransformConnect(first, third, ctx) >= 0) ||
       (xmlSecTransformConnect(second, first, ctx) >= 0) ||
       (xmlSecTransformGetNext(first) != second) || (xmlSecTransformGetPrev(second) != first) ||
       (xmlSecTransformGetNext(second) != NULL) || (xmlSecTransformGetPrev(first) != NULL) ||
       (xmlSecTransformGetNext(third) != NULL) || (xmlSecTransformGetPrev(third) != NULL)) {
        testLog("Error: connecting an already connected transform or closing a cycle was accepted\n");
        transformsTestDestroyChain(first);
        if((third != NULL) && (xmlSecTransformGetNext(third) == NULL) &&
           (xmlSecTransformGetPrev(third) == NULL)) {
            xmlSecTransformDestroy(third);
        }
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    transformsTestDestroyChain(first);
    xmlSecTransformDestroy(third);

    /* MemBuf pops Bin while InputURI pushes nothing: no conversion applies */
    first = xmlSecTransformCreate(xmlSecTransformMemBufId);
    second = xmlSecTransformCreate(xmlSecTransformInputURIId);
    if(!xmlSecTransformIsValid(first) || !xmlSecTransformIsValid(second) ||
       (xmlSecTransformConnect(first, second, ctx) >= 0) ||
       (xmlSecTransformGetNext(first) != NULL) || (xmlSecTransformGetPrev(second) != NULL)) {
        testLog("Error: connecting incompatible transforms was accepted\n");
        transformsTestDestroyChain(first);
        if((second != NULL) && (xmlSecTransformGetNext(second) == NULL) &&
           (xmlSecTransformGetPrev(second) == NULL)) {
            xmlSecTransformDestroy(second);
        }
        transformsTestCleanup(NULL, ctx);
        testFinishedFailure();
        return;
    }
    xmlSecTransformDestroy(first);
    xmlSecTransformDestroy(second);
    transformsTestCleanup(NULL, ctx);
    testFinishedSuccess();
}

static void
test_xmlSecTransformConnect_idFragmentBase64(void) {
    static const char docXml[] =
        "<?xml version=\"1.0\"?>\n"
        "<!DOCTYPE Doc [<!ATTLIST CipherValue Id ID #IMPLIED>]>\n"
        "<Doc><CipherValue Id=\"ciphertext\">SGVs<Inner>bG8=</Inner></CipherValue></Doc>";
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlSecTransformCtxPtr ctx;
    xmlSecTransformPtr first;
    xmlSecTransformPtr second;
    xmlSecTransformPtr third;
    xmlSecBufferPtr result;
    int ok = 0;

    testStart("xmlSecTransformConnect: \"#id\" fragment inserts RemoveXmlTags before Base64");

    doc = xmlReadMemory(docXml, (int)strlen(docXml), "connect.xml", NULL, XML_PARSE_NONET);
    root = (doc != NULL) ? xmlDocGetRootElement(doc) : NULL;
    if(root == NULL) {
        testLog("Error: failed to parse XML\n");
        transformsTestCleanup(doc, NULL);
        testFinishedFailure();
        return;
    }
    ctx = transformsTestCreateCtx();
    if(ctx != NULL) {
        /* SetUri() prepends the XPointer transform; appending Base64 then
         * goes through xmlSecTransformConnect(), which must insert the
         * tag-stripping transform between them */
        if((xmlSecTransformCtxSetUri(ctx, BAD_CAST "#ciphertext", root) == 0) &&
           (xmlSecTransformCtxCreateAndAppend(ctx, xmlSecTransformBase64Id) != NULL) &&
           (xmlSecTransformCtxExecute(ctx, doc) == 0)) {
            first = xmlSecTransformCtxGetFirst(ctx);
            second = (first != NULL) ? xmlSecTransformGetNext(first) : NULL;
            third = (second != NULL) ? xmlSecTransformGetNext(second) : NULL;
            result = xmlSecTransformCtxGetResult(ctx);
            ok = (first != NULL) && xmlSecTransformCheckId(first, xmlSecTransformXPointerId) &&
                 (second != NULL) && xmlSecTransformCheckId(second, xmlSecTransformRemoveXmlTagsC14NId) &&
                 (third != NULL) && xmlSecTransformCheckId(third, xmlSecTransformBase64Id) &&
                 (result != NULL) && (xmlSecBufferGetSize(result) == 5) &&
                 (xmlSecBufferGetData(result) != NULL) &&
                 (memcmp(xmlSecBufferGetData(result), "Hello", 5) == 0);
        }
        transformsTestCleanup(NULL, ctx);
    }
    transformsTestCleanup(doc, NULL);
    if(ok != 0) {
        testFinishedSuccess();
    } else {
        testFinishedFailure();
    }
}

int
test_transforms(void) {
    int success = 1;

    testGroupStart("xmlSecTransformCtxSetUri");

    /* ensure the default transform klasses are registered: the SetUri
     * processing relies on the registered (and enabled) XPointer transform;
     * clear the registry first so that the setup does not depend on the
     * state the previous tests left it in */
    xmlSecTransformIdsShutdown();
    (void)xmlSecTransformIdsInit();

    if(xmlSecTransformIdsRegisterDefault() < 0) {
        testLog("Error: failed to register the default transform klasses\n");
    }
    test_xmlSecTransformCtxSetUri_empty_uri();
    test_xmlSecTransformCtxSetUri_null_uri();
    test_xmlSecTransformCtxSetUri_plain_uri();
    test_xmlSecTransformCtxSetUri_trailing_empty_fragment();
    test_xmlSecTransformCtxSetUri_bare_empty_fragment();
    test_xmlSecTransformCtxSetUri_xpointer_root_fragment();
    test_xmlSecTransformCtxSetUri_bare_id_fragment();
    test_xmlSecTransformCtxSetUri_uri_with_id_fragment();
    test_xmlSecTransformCtxSetUri_uri_with_xpointer_fragment();
    test_xmlSecTransformCtxSetUri_bare_id_fragment_transform_not_enabled();
    test_xmlSecTransformCtxSetUri_xpointer_fragment_transform_disabled();
    test_xmlSecTransformCtxSetUri_xpointer_fragment_transform_enabled();
    test_xmlSecTransformCtxSetUri_remote_uri_disabled_by_default();
    test_xmlSecTransformCtxSetUri_local_uri_disabled_by_default();
    test_xmlSecTransformCtxSetUri_local_uri_enabled();
    test_xmlSecTransformCtxSetUri_visa3d_hack_bare_fragment();
    test_xmlSecTransformCtxSetUri_visa3d_hack_uri_with_fragment();
    test_xmlSecTransformCtxSetUri_visa3d_hack_transform_disabled();

    /* tear the registry down so that the later tests can (re)initialize it
     * on their own */
    xmlSecTransformIdsShutdown();
    (void)xmlSecTransformIdsInit();

    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecTransformUriTypeCheck");
    test_xmlSecTransformUriTypeCheck_empty_and_same_document();
    test_xmlSecTransformUriTypeCheck_local();
    test_xmlSecTransformUriTypeCheck_remote();
    test_xmlSecTransformUriTypeCheck_invalid_local_uri();
#if defined(XMLSEC_WINDOWS)
    test_xmlSecTransformUriTypeCheck_windows_unc();
#endif /* defined(XMLSEC_WINDOWS) */
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecTransformVerifyNodeContent");
    test_xmlSecTransformVerifyNodeContent_empty_content_rejected();
    test_xmlSecTransformVerifyNodeContent_whitespace_only_content_rejected();
    test_xmlSecTransformVerifyNodeContent_valid_content_passed_to_verify();
    if(testGroupFinished() != 1) { success = 0; }

#ifndef XMLSEC_NO_FILES
    testGroupStart("xmlSecTransformInputURIOpen");
    test_xmlSecTransformInputURIOpen_file_uri();
    test_xmlSecTransformInputURIOpen_file_uri_with_percent_encoded_null();
#ifdef XMLSEC_WINDOWS
    test_xmlSecTransformInputURIOpen_file_uri_resolving_to_unc_path_fails_to_open();
#endif /* XMLSEC_WINDOWS */
    if(testGroupFinished() != 1) { success = 0; }
#endif /* XMLSEC_NO_FILES */

    testGroupStart("xmlSecTransformCtxPrepare");
    test_xmlSecTransformCtxPrepare_base64XmlInput();
    test_xmlSecTransformCtxPrepare_nonBase64UsesInclC14N();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecTransformConnect");
    test_xmlSecTransformConnect_xmlToBase64();
    test_xmlSecTransformConnect_xmlToNonBase64();
    test_xmlSecTransformConnect_binToXml();
    test_xmlSecTransformConnect_matchingTypes();
    test_xmlSecTransformConnect_invalidConnections();
    test_xmlSecTransformConnect_idFragmentBase64();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecTransformCtxAppend");
    test_xmlSecTransformCtxAppend_transformAlreadyInChainFails();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecTransformPushXml");
    test_xmlSecTransformC14NPushXml_secondPushFails();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecTransformXPath2");
    test_xmlSecTransformXPath2_subtractNullInputUsesFullDocument();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecTransformCtxEnabledTransforms");
    test_xmlSecTransformCtxEnabledTransforms_helpers();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecTransformIdGetName/GetHref");
    test_xmlSecTransformKlass_get_name_and_href();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecTransformGet*/Set*");
    test_xmlSecTransform_accessors();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecTransformCtxGet*/Set*");
    test_xmlSecTransformCtx_accessors();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecTransformIdsFindByHref");
    test_xmlSecTransformIdsFindByHref_indexed_lookup();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecTransformIdsRegister/RegisterDisabled");
    test_xmlSecTransformIdsRegister_enabled_disabled();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecTransformIdsGetRegistered");
    test_xmlSecTransformIdsGetRegistered_sorted();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecTransformRelationshipSourceIds");
    test_xmlSecTransformRelationship_sourceIdLimit();
    if(testGroupFinished() != 1) { success = 0; }

#ifndef XMLSEC_NO_XSLT
    testGroupStart("xmlSecTransformXslt");
    test_xmlSecTransformXslt_emptyStylesheetRejected();
    if(testGroupFinished() != 1) { success = 0; }
#endif /* XMLSEC_NO_XSLT */

    return(success);
}
