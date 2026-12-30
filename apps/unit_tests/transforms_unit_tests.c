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
#include <xmlsec/membuf.h>
#include <xmlsec/parser.h>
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

    if((transformsTestIOInit() < 0) ||
       (testMakeTempFileName(path, sizeof(path), ".txt") < 0) ||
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
    if((transformsTestIOInit() < 0) ||
       (testMakeTempFileName(path, sizeof(path), ".txt") < 0) ||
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
    first = ctx->first;
    if((first == NULL) || (first->id != expectedFirstId)) {
        testLog("Error: unexpected prepended transform (expected %s)\n",
            (const char*)xmlSecTransformKlassGetName(expectedFirstId));
        return(-1);
    }
    result = ctx->result;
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
        xmlSecTransformPtr next = head->next;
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
    middle = left->next;
    if(expectedMiddleId == NULL) {
        if((middle != right) || (right->prev != left)) {
            testLog("Error: expected a direct link between the transforms\n");
            return(-1);
        }
    } else if((middle == NULL) || (middle == right) ||
              (middle->id != expectedMiddleId) ||
              (middle->next != right) ||
              (right->prev != middle) ||
              (middle->prev != left)) {
        testLog("Error: unexpected conversion transform inserted (expected %s)\n",
            (const char*)xmlSecTransformKlassGetName(expectedMiddleId));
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
        if(right != NULL && right->prev == NULL && right->next == NULL) {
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
       (first->next != NULL) || (first->prev != NULL)) {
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
       (first->next != second) || (second->prev != first) ||
       (second->next != NULL) || (first->prev != NULL) ||
       (third->next != NULL) || (third->prev != NULL)) {
        testLog("Error: connecting an already connected transform or closing a cycle was accepted\n");
        transformsTestDestroyChain(first);
        if((third != NULL) && (third->next == NULL) &&
           (third->prev == NULL)) {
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
       (first->next != NULL) || (second->prev != NULL)) {
        testLog("Error: connecting incompatible transforms was accepted\n");
        transformsTestDestroyChain(first);
        if((second != NULL) && (second->next == NULL) &&
           (second->prev == NULL)) {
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
            first = ctx->first;
            second = (first != NULL) ? first->next : NULL;
            third = (second != NULL) ? second->next : NULL;
            result = ctx->result;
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

#ifndef XMLSEC_NO_XSLT
    testGroupStart("xmlSecTransformXslt");
    test_xmlSecTransformXslt_emptyStylesheetRejected();
    if(testGroupFinished() != 1) { success = 0; }
#endif /* XMLSEC_NO_XSLT */

    return(success);
}
