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

#include "xmlsec_unit_tests.h"
#include <xmlsec/io.h>
#include <xmlsec/transforms.h>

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

    if((ctx->uri != expectedUri) || (ctx->xptrExpr != expectedXptrExpr) || (ctx->first != NULL)) {
        testLog("Error: unexpected ctx state for an empty uri (uri='%s', xptrExpr='%s')\n",
                (ctx->uri != NULL) ? (const char*)ctx->uri : "NULL",
                (ctx->xptrExpr != NULL) ? (const char*)ctx->xptrExpr : "NULL");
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

    if((ctx->uri != expectedUri) || (ctx->xptrExpr != expectedXptrExpr) || (ctx->first != NULL)) {
        testLog("Error: unexpected ctx state for a NULL uri (uri='%s', xptrExpr='%s')\n",
                (ctx->uri != NULL) ? (const char*)ctx->uri : "NULL",
                (ctx->xptrExpr != NULL) ? (const char*)ctx->xptrExpr : "NULL");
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
    ctx->enabledUris = xmlSecTransformUriTypeAny;

    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret < 0) {
        testLog("Error: xmlSecTransformCtxSetUri returned %d for a plain uri\n", ret);
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    if((ctx->uri == NULL) || (xmlStrcmp(ctx->uri, expectedUri) != 0) ||
       (ctx->xptrExpr != expectedXptrExpr) || (ctx->first != NULL)) {
        testLog("Error: unexpected ctx state for a plain uri (uri='%s', xptrExpr='%s')\n",
                (ctx->uri != NULL) ? (const char*)ctx->uri : "NULL",
                (ctx->xptrExpr != NULL) ? (const char*)ctx->xptrExpr : "NULL");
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
    ctx->enabledUris = xmlSecTransformUriTypeAny;

    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret < 0) {
        testLog("Error: xmlSecTransformCtxSetUri returned %d for a uri with a trailing empty fragment\n", ret);
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    if((ctx->uri == NULL) || (xmlStrcmp(ctx->uri, expectedUri) != 0) ||
       (ctx->xptrExpr != expectedXptrExpr) || (ctx->first != NULL)) {
        testLog("Error: unexpected ctx state for a trailing empty fragment (uri='%s', xptrExpr='%s')\n",
                (ctx->uri != NULL) ? (const char*)ctx->uri : "NULL",
                (ctx->xptrExpr != NULL) ? (const char*)ctx->xptrExpr : "NULL");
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

    if((ctx->uri == NULL) || (ctx->uri[0] != '\0') ||
       (ctx->xptrExpr != NULL) || (ctx->first != NULL)) {
        testLog("Error: unexpected ctx state for a bare empty fragment (uri='%s', xptrExpr='%s')\n",
                (ctx->uri != NULL) ? (const char*)ctx->uri : "NULL",
                (ctx->xptrExpr != NULL) ? (const char*)ctx->xptrExpr : "NULL");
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

    if((ctx->uri != NULL) ||
       ((ctx->xptrExpr == NULL) || (xmlStrcmp(ctx->xptrExpr, expectedXptrExpr) != 0)) ||
       (ctx->first != NULL)) {
        testLog("Error: unexpected ctx state for a #xpointer(/) uri (uri='%s', xptrExpr='%s')\n",
                (ctx->uri != NULL) ? (const char*)ctx->uri : "NULL",
                (ctx->xptrExpr != NULL) ? (const char*)ctx->xptrExpr : "NULL");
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

    if((ctx->uri == NULL) || (ctx->uri[0] != '\0') ||
       ((ctx->xptrExpr == NULL) || (xmlStrcmp(ctx->xptrExpr, expectedXptrExpr) != 0)) ||
       (ctx->first == NULL) || (!xmlSecTransformCheckId(ctx->first, xmlSecTransformXPointerId))) {
        testLog("Error: unexpected ctx state for a bare id fragment (uri='%s', xptrExpr='%s')\n",
                (ctx->uri != NULL) ? (const char*)ctx->uri : "NULL",
                (ctx->xptrExpr != NULL) ? (const char*)ctx->xptrExpr : "NULL");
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
    ctx->enabledUris = xmlSecTransformUriTypeAny;

    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret < 0) {
        testLog("Error: xmlSecTransformCtxSetUri returned %d for a uri with an id fragment\n", ret);
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    if((ctx->uri == NULL) || (xmlStrcmp(ctx->uri, expectedUri) != 0) ||
       ((ctx->xptrExpr == NULL) || (xmlStrcmp(ctx->xptrExpr, expectedXptrExpr) != 0)) ||
       (ctx->first == NULL) || (!xmlSecTransformCheckId(ctx->first, xmlSecTransformXPointerId))) {
        testLog("Error: unexpected ctx state for a uri with an id fragment (uri='%s', xptrExpr='%s')\n",
                (ctx->uri != NULL) ? (const char*)ctx->uri : "NULL",
                (ctx->xptrExpr != NULL) ? (const char*)ctx->xptrExpr : "NULL");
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
    ctx->enabledUris = xmlSecTransformUriTypeAny;

    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret < 0) {
        testLog("Error: xmlSecTransformCtxSetUri returned %d for a uri with an xpointer fragment\n", ret);
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    if((ctx->uri == NULL) || (xmlStrcmp(ctx->uri, expectedUri) != 0) ||
       ((ctx->xptrExpr == NULL) || (xmlStrcmp(ctx->xptrExpr, expectedXptrExpr) != 0)) ||
       (ctx->first == NULL) || (!xmlSecTransformCheckId(ctx->first, xmlSecTransformXPointerId))) {
        testLog("Error: unexpected ctx state for a uri with an xpointer fragment (uri='%s', xptrExpr='%s')\n",
                (ctx->uri != NULL) ? (const char*)ctx->uri : "NULL",
                (ctx->xptrExpr != NULL) ? (const char*)ctx->xptrExpr : "NULL");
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
    ctx->enabledUris = xmlSecTransformUriTypeAny;
    /* a non-empty enabled transforms list that does not contain the XPointer transform */
    if(xmlSecPtrListAdd(&(ctx->enabledTransforms), (void*)xmlSecTransformBase64Id) < 0) {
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

    if(ctx->first != NULL) {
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
    ctx->enabledUris = xmlSecTransformUriTypeAny;
    /* a non-empty enabled transforms list that contains the XPointer transform */
    if(xmlSecPtrListAdd(&(ctx->enabledTransforms), (void*)xmlSecTransformXPointerId) < 0) {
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

    if((ctx->uri == NULL) || (xmlStrcmp(ctx->uri, expectedUri) != 0) ||
       ((ctx->xptrExpr == NULL) || (xmlStrcmp(ctx->xptrExpr, expectedXptrExpr) != 0)) ||
       (ctx->first == NULL) || (!xmlSecTransformCheckId(ctx->first, xmlSecTransformXPointerId))) {
        testLog("Error: unexpected ctx state for a uri with an xpointer fragment and the XPointer transform enabled (uri='%s', xptrExpr='%s')\n",
                (ctx->uri != NULL) ? (const char*)ctx->uri : "NULL",
                (ctx->xptrExpr != NULL) ? (const char*)ctx->xptrExpr : "NULL");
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

    if((ctx->uri != NULL) || (ctx->xptrExpr != NULL)) {
        testLog("Error: unexpected ctx state after a rejected remote uri (uri='%s', xptrExpr='%s')\n",
                (ctx->uri != NULL) ? (const char*)ctx->uri : "NULL",
                (ctx->xptrExpr != NULL) ? (const char*)ctx->xptrExpr : "NULL");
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

    if((ctx->uri != NULL) || (ctx->xptrExpr != NULL)) {
        testLog("Error: unexpected ctx state after a rejected local uri (uri='%s', xptrExpr='%s')\n",
                (ctx->uri != NULL) ? (const char*)ctx->uri : "NULL",
                (ctx->xptrExpr != NULL) ? (const char*)ctx->xptrExpr : "NULL");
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
    ctx->enabledUris = xmlSecTransformUriTypeEmpty | xmlSecTransformUriTypeSameDocument |
        xmlSecTransformUriTypeLocal;

    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret < 0) {
        testLog("Error: xmlSecTransformCtxSetUri returned %d for a local uri with the local uri type enabled\n", ret);
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    if((ctx->uri == NULL) || (xmlStrcmp(ctx->uri, expectedUri) != 0) ||
       (ctx->xptrExpr != NULL) || (ctx->first != NULL)) {
        testLog("Error: unexpected ctx state for a local uri (uri='%s', xptrExpr='%s')\n",
                (ctx->uri != NULL) ? (const char*)ctx->uri : "NULL",
                (ctx->xptrExpr != NULL) ? (const char*)ctx->xptrExpr : "NULL");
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
    ctx->flags |= XMLSEC_TRANSFORMCTX_FLAGS_USE_VISA3D_HACK;

    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret < 0) {
        testLog("Error: xmlSecTransformCtxSetUri returned %d for a bare fragment with the visa3d hack enabled\n", ret);
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    if((ctx->uri == NULL) || (ctx->uri[0] != '\0') ||
       ((ctx->xptrExpr == NULL) || (xmlStrcmp(ctx->xptrExpr, expectedXptrExpr) != 0)) ||
       (ctx->first == NULL) || (!xmlSecTransformCheckId(ctx->first, xmlSecTransformVisa3DHackId))) {
        testLog("Error: unexpected ctx state for a bare fragment with the visa3d hack (uri='%s', xptrExpr='%s')\n",
                (ctx->uri != NULL) ? (const char*)ctx->uri : "NULL",
                (ctx->xptrExpr != NULL) ? (const char*)ctx->xptrExpr : "NULL");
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
    ctx->flags |= XMLSEC_TRANSFORMCTX_FLAGS_USE_VISA3D_HACK;
    ctx->enabledUris = xmlSecTransformUriTypeAny;

    ret = xmlSecTransformCtxSetUri(ctx, BAD_CAST uri, hereNode);
    if(ret < 0) {
        testLog("Error: xmlSecTransformCtxSetUri returned %d for a uri with a fragment and the visa3d hack enabled\n", ret);
        transformsTestCleanup(doc, ctx);
        testFinishedFailure();
        return;
    }

    if((ctx->uri == NULL) || (xmlStrcmp(ctx->uri, expectedUri) != 0) ||
       ((ctx->xptrExpr == NULL) || (xmlStrcmp(ctx->xptrExpr, expectedXptrExpr) != 0)) ||
       (ctx->first == NULL) || (!xmlSecTransformCheckId(ctx->first, xmlSecTransformVisa3DHackId))) {
        testLog("Error: unexpected ctx state for a uri with a fragment and the visa3d hack (uri='%s', xptrExpr='%s')\n",
                (ctx->uri != NULL) ? (const char*)ctx->uri : "NULL",
                (ctx->xptrExpr != NULL) ? (const char*)ctx->xptrExpr : "NULL");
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
    ctx->flags |= XMLSEC_TRANSFORMCTX_FLAGS_USE_VISA3D_HACK;
    /* a non-empty enabled transforms list that does not contain the Visa3DHack transform */
    if(xmlSecPtrListAdd(&(ctx->enabledTransforms), (void*)xmlSecTransformBase64Id) < 0) {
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

    if(ctx->first != NULL) {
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
test_xmlSecTransformUriTypeCheck_local(void) {
    /* every form of the "file" scheme accepted by the file I/O callback, and a uri
     * without a scheme, dereference to a local file */
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck file:/// uri is local",
        "file:///tmp/test.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck file:// uri is local",
        "file://tmp/test.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck file:/ uri is local",
        "file:/tmp/test.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck file://localhost/ uri is local",
        "file://localhost/tmp/test.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck uppercase file scheme is local",
        "FILE:///tmp/test.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck mixed case file scheme is local",
        "File://localhost/tmp/test.xml", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck absolute path without a scheme is local",
        "/etc/passwd", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck relative path without a scheme is local",
        "../../etc/passwd", xmlSecTransformUriTypeLocal);
    test_xmlSecTransformUriTypeCheck_one("UriTypeCheck plain file name is local",
        "test.xml", xmlSecTransformUriTypeLocal);
#if defined(XMLSEC_WINDOWS)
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
 * Note: the unit tests do not call xmlSecInit(), so the built-in io callbacks
 * have to be registered before the file uris can be opened.
 *****************************************************************************/
static int g_transformsTestIOInitialized = 0;

static int
transformsTestIOInit(void) {
    if(g_transformsTestIOInitialized == 0) {
        if(xmlSecIOInit() < 0) {
            return(-1);
        }
        g_transformsTestIOInitialized = 1;
    }
    return(0);
}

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
    if((fwrite("test", 1, 4, f) != 4) || (fclose(f) != 0)) {
        return(-1);
    }
    return(0);
}

static void
test_xmlSecTransformInputURIOpen_file_uri(void) {
    char path[512];
    char uri[600];
    xmlSecTransformPtr transform;
    int ret;

    testStart("xmlSecTransformInputURIOpen: a file uri is opened with the path decoded exactly once");

    if((transformsTestIOInit() < 0) ||
       (testMakeTempFileName(path, sizeof(path), ".txt") < 0) ||
       (transformsTestCreateTempFile(path) < 0)) {
        testLog("Error: failed to create the temp test file\n");
        testFinishedFailure();
        return;
    }
#ifndef _MSC_VER
    if(snprintf(uri, sizeof(uri), "file://%s", path) < 0) {
#else  /* _MSC_VER */
    if(sprintf_s(uri, sizeof(uri), "file://%s", path) < 0) {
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
    char uri[600];
    xmlSecTransformPtr transform;
    int ret;

    testStart("xmlSecTransformInputURIOpen: a file uri with a percent encoded NULL is rejected");

    /* the truncated path (everything before "%00") does point at an existing file:
     * without the check the file would be opened for a uri that asks for a different
     * file than the one the application (or its uri policy) selected */
    if((transformsTestIOInit() < 0) ||
       (testMakeTempFileName(path, sizeof(path), ".txt") < 0) ||
       (transformsTestCreateTempFile(path) < 0)) {
        testLog("Error: failed to create the temp test file\n");
        testFinishedFailure();
        return;
    }
#ifndef _MSC_VER
    if(snprintf(uri, sizeof(uri), "file://%s%%00.png", path) < 0) {
#else  /* _MSC_VER */
    if(sprintf_s(uri, sizeof(uri), "file://%s%%00.png", path) < 0) {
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
test_xmlSecTransformInputURIOpen_file_uri_resolving_to_unc_path_rejected(void) {
    xmlSecTransformPtr transform;
    int ret;

    testStart("xmlSecTransformInputURIOpen: a file uri that resolves to a UNC path is rejected");

    if(transformsTestIOInit() < 0) {
        testLog("Error: failed to initialize the io callbacks\n");
        testFinishedFailure();
        return;
    }

    transform = xmlSecTransformCreate(xmlSecTransformInputURIGetKlass());
    if(transform == NULL) {
        testLog("Error: failed to create the input uri transform\n");
        testFinishedFailure();
        return;
    }

    /* "file:////host/share" decodes to "//host/share": on Windows fopen()
     * would resolve it to a UNC network share, so the uri must be rejected
     * (see xmlSecIOFileExtractFilename()) */
    ret = xmlSecTransformInputURIOpen(transform, BAD_CAST "file:////host/share/file.xml");
    if(ret == 0) {
        testLog("Error: uri 'file:////host/share/file.xml' was accepted\n");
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

    NULL,                                       /* void* reserved0; */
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
    if((ctx->first != first) || (ctx->last != second) ||
       (first->next != second) || (second->prev != first) ||
       (second->next != NULL) || (first->prev != NULL)) {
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

    ret = (transform->id->readNode)(transform,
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

    ret = (transform->id->readNode)(transform, xmlDocGetRootElement(doc),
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

int
test_transforms(void) {
    int success = 1;

    testGroupStart("xmlSecTransformCtxSetUri");
    test_xmlSecTransformCtxSetUri_empty_uri();
    test_xmlSecTransformCtxSetUri_null_uri();
    test_xmlSecTransformCtxSetUri_plain_uri();
    test_xmlSecTransformCtxSetUri_trailing_empty_fragment();
    test_xmlSecTransformCtxSetUri_bare_empty_fragment();
    test_xmlSecTransformCtxSetUri_xpointer_root_fragment();
    test_xmlSecTransformCtxSetUri_bare_id_fragment();
    test_xmlSecTransformCtxSetUri_uri_with_id_fragment();
    test_xmlSecTransformCtxSetUri_uri_with_xpointer_fragment();
    test_xmlSecTransformCtxSetUri_xpointer_fragment_transform_disabled();
    test_xmlSecTransformCtxSetUri_xpointer_fragment_transform_enabled();
    test_xmlSecTransformCtxSetUri_remote_uri_disabled_by_default();
    test_xmlSecTransformCtxSetUri_local_uri_disabled_by_default();
    test_xmlSecTransformCtxSetUri_local_uri_enabled();
    test_xmlSecTransformCtxSetUri_visa3d_hack_bare_fragment();
    test_xmlSecTransformCtxSetUri_visa3d_hack_uri_with_fragment();
    test_xmlSecTransformCtxSetUri_visa3d_hack_transform_disabled();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecTransformUriTypeCheck");
    test_xmlSecTransformUriTypeCheck_empty_and_same_document();
    test_xmlSecTransformUriTypeCheck_local();
    test_xmlSecTransformUriTypeCheck_remote();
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
    test_xmlSecTransformInputURIOpen_file_uri_resolving_to_unc_path_rejected();
#endif /* XMLSEC_WINDOWS */
    if(testGroupFinished() != 1) { success = 0; }
#endif /* XMLSEC_NO_FILES */

    testGroupStart("xmlSecTransformCtxAppend");
    test_xmlSecTransformCtxAppend_transformAlreadyInChainFails();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecTransformPushXml");
    test_xmlSecTransformC14NPushXml_secondPushFails();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecTransformXPath2");
    test_xmlSecTransformXPath2_subtractNullInputUsesFullDocument();
    if(testGroupFinished() != 1) { success = 0; }

#ifndef XMLSEC_NO_XSLT
    testGroupStart("xmlSecTransformXslt");
    test_xmlSecTransformXslt_emptyStylesheetRejected();
    if(testGroupFinished() != 1) { success = 0; }
#endif /* XMLSEC_NO_XSLT */

    return(success);
}
