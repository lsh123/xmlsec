/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_transforms
 * @brief [XSLT transform](http://www.w3.org/TR/xmldsig-core/#sec-XSLT) implementation.
 */
#include "globals.h"

#ifndef XMLSEC_NO_XSLT

#include <string.h>

#include <libxml/tree.h>
#include <libxslt/xslt.h>
#include <libxslt/xsltInternals.h>
#include <libxslt/transform.h>
#include <libxslt/xsltutils.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/parser.h>
#include <xmlsec/errors.h>
#include <xmlsec/private/transforms.h>

#include "cast_helpers.h"
#include "xslt_helpers.h"

/******************************************************************************
 *
 * Internal xslt ctx
 *
 *****************************************************************************/
typedef struct _xmlSecXsltCtx                   xmlSecXsltCtx, *xmlSecXsltCtxPtr;
struct _xmlSecXsltCtx {
    xsltStylesheetPtr   xslt;
    xmlParserCtxtPtr    parserCtx;
};

/******************************************************************************
 *
 * XSLT transform
 *
 * xmlSecTransform + xmlSecXsltCtx
 *
 *****************************************************************************/
XMLSEC_TRANSFORM_DECLARE(Xslt, xmlSecXsltCtx)
#define xmlSecXsltSize XMLSEC_TRANSFORM_SIZE(Xslt)

static int              xmlSecXsltInitialize                    (xmlSecTransformPtr transform);
static void             xmlSecXsltFinalize                      (xmlSecTransformPtr transform);
static int              xmlSecXsltReadNode                      (xmlSecTransformPtr transform,
                                                                 xmlNodePtr node,
                                                                 xmlSecTransformCtxPtr transformCtx);
static int              xmlSecXsltPushBin                       (xmlSecTransformPtr transform,
                                                                 const xmlSecByte* data,
                                                                 xmlSecSize dataSize,
                                                                 int final,
                                                                 xmlSecTransformCtxPtr transformCtx);
static int              xmlSecXsltExecute                       (xmlSecTransformPtr transform,
                                                                 int last,
                                                                 xmlSecTransformCtxPtr transformCtx);
static int              xmlSecXsltProcess                       (xmlSecXsltCtxPtr ctx,
                                                                 xmlSecBufferPtr in,
                                                                 xmlSecBufferPtr out);
static xmlDocPtr        xmlSecXsltApplyStylesheet               (xmlSecXsltCtxPtr ctx,
                                                                 xmlDocPtr doc);

static xmlSecTransformKlass xmlSecXsltKlass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecXsltSize,                             /* xmlSecSize objSize */

    xmlSecNameXslt,                             /* const xmlChar* name; */
    xmlSecHrefXslt,                             /* const xmlChar* href; */
    xmlSecTransformUsageDSigTransform,          /* xmlSecTransformUsage usage; */

    xmlSecXsltInitialize,                       /* xmlSecTransformInitializeMethod initialize; */
    xmlSecXsltFinalize,                         /* xmlSecTransformFinalizeMethod finalize; */
    xmlSecXsltReadNode,                         /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    NULL,                                       /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    NULL,                                       /* xmlSecTransformSetKeyMethod setKey; */
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    xmlSecXsltPushBin,                          /* xmlSecTransformPushBinMethod pushBin; */
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecXsltExecute,                          /* xmlSecTransformExecuteMethod execute; */
    NULL,                                       /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */
    NULL,                                       /* void* reserved1; */
};


static xsltSecurityPrefsPtr g_xslt_default_security_prefs = NULL;
static xsltSecurityPrefsPtr g_xslt_saved_default_security_prefs = NULL;

/** This function is not thread safe and it should be called only once during application
 * initialization.
 *
 * Note that this function installs the xmlsec "forbid everything" policy as the PROCESS
 * GLOBAL libxslt security preferences (xsltSetDefaultSecurityPrefs()); the previous value
 * is saved and restored by xmlSecTransformXsltShutdown(). Because libxslt uses the global
 * preferences when parsing stylesheets (including "xsl:import" and "xsl:include"), the
 * application must not call xsltSetDefaultSecurityPrefs() while xmlsec is initialized:
 * use xmlSecTransformXsltSetDefaultSecurityPrefs() to change the policy instead
 * (see also the "Initialization and shutdown" tutorial).
 */
int xmlSecTransformXsltInitialize(void) {
    xsltSecurityPrefsPtr sec;

    xmlSecAssert2(g_xslt_default_security_prefs == NULL, -1);

    sec = xsltNewSecurityPrefs();
    if(sec == NULL) {
        xmlSecXsltError("xsltNewSecurityPrefs", NULL);
        return(-1);
    }
    if((xsltSetSecurityPrefs(sec, XSLT_SECPREF_READ_FILE, xsltSecurityForbid) < 0) ||
       (xsltSetSecurityPrefs(sec, XSLT_SECPREF_WRITE_FILE, xsltSecurityForbid) < 0) ||
       (xsltSetSecurityPrefs(sec, XSLT_SECPREF_CREATE_DIRECTORY, xsltSecurityForbid) < 0) ||
       (xsltSetSecurityPrefs(sec, XSLT_SECPREF_READ_NETWORK, xsltSecurityForbid) < 0) ||
       (xsltSetSecurityPrefs(sec, XSLT_SECPREF_WRITE_NETWORK, xsltSecurityForbid) < 0)
    ) {
        xmlSecXsltError("xsltSetSecurityPrefs", NULL);
        xsltFreeSecurityPrefs(sec);
        return(-1);
    }
    g_xslt_default_security_prefs = sec;

    g_xslt_saved_default_security_prefs = xsltGetDefaultSecurityPrefs();
    xsltSetDefaultSecurityPrefs(g_xslt_default_security_prefs);
    return(0);
}

void xmlSecTransformXsltShutdown(void) {
    if(g_xslt_default_security_prefs != NULL) {
        /* restore the application's default preferences saved at initialization;
         * the application is required not to free or replace that object while
         * xmlsec is initialized (see xmlSecTransformXsltInitialize()) */
        xsltSetDefaultSecurityPrefs(g_xslt_saved_default_security_prefs);
        xsltFreeSecurityPrefs(g_xslt_default_security_prefs);
        g_xslt_default_security_prefs = NULL;
        g_xslt_saved_default_security_prefs = NULL;
    }
}

static int
xmlSecXsltCopySecPref(xsltSecurityPrefsPtr src, xsltSecurityPrefsPtr dst, xsltSecurityOption pref) {
    xsltSecurityCheck check;

    check = xsltGetSecurityPrefs(src, pref);
    if(check == NULL) {
        return(0);
    }
    if(xsltSetSecurityPrefs(dst, pref, check) < 0) {
        xmlSecXsltError("xsltSetSecurityPrefs", NULL);
        return(-1);
    }
    return(0);
}

/**
 * @brief Sets the default XSLT security preferences.
 * @details Sets the new default security preferences. The xmlsec default security policy is
 * to disable everything.
 *
 * Note the merge semantics: only the non-NULL check functions of @p sec are copied
 * into the xmlsec default security preferences object, so a category left NULL in
 * @p sec keeps its current value (all categories are forbidden right after
 * initialization, but a category allowed by a previous call stays allowed). In
 * libxslt a NULL check function means "unrestricted", so use a non-NULL "allow"
 * check (e.g. xsltSecurityAllow) to permit a category and xsltSecurityForbid to
 * forbid it again.
 *
 * Also note that the security preferences apply to the whole process while xmlsec
 * is initialized (see xmlSecTransformXsltInitialize() and the "Initialization and
 * shutdown" tutorial): the application must not call xsltSetDefaultSecurityPrefs()
 * directly while xmlsec is initialized: use this function instead.
 *
 * Thread-safety: this function modifies the library-wide (process-global) default
 * security preferences object in place, updating each security category separately
 * because libxslt provides no atomic multi-category preferences update. Therefore
 * it MUST be called from a single thread before any XSLT transformations are started.
 * There is no runtime-safe way to change the policy once transformations are running:
 * calling this function while other threads are performing XSLT transformations is
 * not thread-safe; those transformations may observe a mix of the old and the new
 * security policy and the resulting behavior is unspecified.
 *
 * @param sec the new security preferences
 */
void
xmlSecTransformXsltSetDefaultSecurityPrefs(xsltSecurityPrefsPtr sec) {
    int failed = 0;

    xmlSecAssert(sec != NULL);
    xmlSecAssert(g_xslt_default_security_prefs != NULL);

    /* copy prefs (the categories are updated separately because libxslt
     * provides no atomic multi-category update; if any update fails, report
     * the inconsistent resulting policy prominently -- this function has no
     * return value to propagate the failure through) */
    if(xmlSecXsltCopySecPref(sec, g_xslt_default_security_prefs, XSLT_SECPREF_READ_FILE) < 0) {
        failed = 1;
    }
    if(xmlSecXsltCopySecPref(sec, g_xslt_default_security_prefs, XSLT_SECPREF_WRITE_FILE) < 0) {
        failed = 1;
    }
    if(xmlSecXsltCopySecPref(sec, g_xslt_default_security_prefs, XSLT_SECPREF_CREATE_DIRECTORY) < 0) {
        failed = 1;
    }
    if(xmlSecXsltCopySecPref(sec, g_xslt_default_security_prefs, XSLT_SECPREF_READ_NETWORK) < 0) {
        failed = 1;
    }
    if(xmlSecXsltCopySecPref(sec, g_xslt_default_security_prefs, XSLT_SECPREF_WRITE_NETWORK) < 0) {
        failed = 1;
    }
    if(failed != 0) {
        xmlSecOtherError(XMLSEC_ERRORS_R_XMLSEC_FAILED, NULL,
            "the default XSLT security policy cannot be fully applied: the effective "
            "policy is a mix of the previous and the requested policy (see the "
            "xsltSetSecurityPrefs errors reported above)");
    }
}

/**
 * @brief Gets the XSLT transform klass.
 * @details XSLT transform klass (http://www.w3.org/TR/xmldsig-core/#sec-XSLT):
 *
 * The normative specification for XSL Transformations is [XSLT].
 * Specification of a namespace-qualified stylesheet element, which MUST be
 * the sole child of the Transform element, indicates that the specified style
 * sheet should be used. Whether this instantiates in-line processing of local
 * XSLT declarations within the resource is determined by the XSLT processing
 * model; the ordered application of multiple stylesheets may require multiple
 * Transforms. No special provision is made for the identification of a remote
 * stylesheet at a given URI because it can be communicated via an xsl:include
 * or xsl:import within the stylesheet child of the Transform.
 *
 * This transform requires an octet stream as input. If the actual input is an
 * XPath node-set, then the signature application should attempt to convert it
 * to octets (apply Canonical XML) as described in the Reference Processing
 * Model (section 4.3.3.2).
 *
 * The output of this transform is an octet stream. The processing rules for
 * the XSL style sheet or transform element are stated in the XSLT specification
 * [XSLT]. We RECOMMEND that XSLT transform authors use an output method of xml
 * for XML and HTML. As XSLT implementations do not produce consistent
 * serializations of their output, we further RECOMMEND inserting a transform
 * after the XSLT transform to canonicalize the output. These steps will help
 * to ensure interoperability of the resulting signatures among applications
 * that support the XSLT transform. Note that if the output is actually HTML,
 * then the result of these steps is logically equivalent [XHTML].
 *
 * Note that the size of the transformation output is not limited by xmlsec
 * (the output buffer grows as needed) and the XSLT security preferences only
 * forbid file and network access: a malicious "billion-laughs"-style
 * stylesheet or a document from an untrusted source may result in an
 * arbitrarily large output. Do not count on libxml2's hardcoded parser limits
 * (nesting depth, token length, etc.) to bound the input either: xmlsec parses
 * with #xmlSecParserGetDefaultOptions(), which includes XML_PARSE_HUGE by
 * default and thereby relaxes those limits. Applications processing untrusted
 * data must enforce their own external limits (e.g. a cap on the reference
 * data size and on the size of the transformation output) or be built without
 * XSLT support (--without-libxslt, XMLSEC_NO_XSLT) to remove this transform
 * completely.
 * @return pointer to XSLT transform klass.
 */
xmlSecTransformId
xmlSecTransformXsltGetKlass(void) {
    return(&xmlSecXsltKlass);
}

static int
xmlSecXsltInitialize(xmlSecTransformPtr transform) {
    xmlSecXsltCtxPtr ctx;

    xmlSecAssert2(xmlSecTransformCheckId(transform, xmlSecTransformXsltId), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecXsltSize), -1);

    ctx = xmlSecXsltGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    /* initialize context */
    memset(ctx, 0, sizeof(xmlSecXsltCtx));

    /* done */
    return(0);
}

static void
xmlSecXsltFinalize(xmlSecTransformPtr transform) {
    xmlSecXsltCtxPtr ctx;

    xmlSecAssert(xmlSecTransformCheckId(transform, xmlSecTransformXsltId));
    xmlSecAssert(xmlSecTransformCheckSize(transform, xmlSecXsltSize));

    ctx = xmlSecXsltGetCtx(transform);
    xmlSecAssert(ctx != NULL);

    if(ctx->xslt != NULL) {
        xsltFreeStylesheet(ctx->xslt);
    }
    if(ctx->parserCtx != NULL) {
        if(ctx->parserCtx->myDoc != NULL) {
            xmlFreeDoc(ctx->parserCtx->myDoc);
            ctx->parserCtx->myDoc = NULL;
        }
        xmlFreeParserCtxt(ctx->parserCtx);
    }
    memset(ctx, 0, sizeof(xmlSecXsltCtx));
}

/** Namespace declarations inherited from ancestor elements (e.g. `xmlns:xsl`
 * declared on `<dsig:Transform>` or the document root, which is legal XML) are
 * dropped by the xmlNodeDump method (libxml2's `xmlNsListDumpOutputCtxt` writes
 * only `cur->nsDef`). As a result, reparsing a stylesheet that relies on such
 * inherited namespaces will fail: every prefix used inside the dumped subtree
 * must be declared there, whether it is the prefix of the stylesheet elements
 * themselves (e.g. `xsl:`) or a prefix used inside an attribute value (e.g.
 * the `r:` prefix in select='//r:name').
 * libxml2 doesn't have built-in support for preserving inherited namespace declarations
 * when dumping and reparsing XML nodes so this limitation must be taken into account
 * when working with XSLT stylesheets that rely on such namespaces.
 */
static int
xmlSecXsltReadNode(xmlSecTransformPtr transform, xmlNodePtr node, xmlSecTransformCtxPtr transformCtx) {
    xmlSecXsltCtxPtr ctx;
    xmlBufferPtr buffer = NULL;
    xmlDocPtr doc = NULL;
    xmlNodePtr cur;
    const xmlChar* buf;
    xmlSecSize bufSize;
    int bufLen;
    int res = -1;

    xmlSecAssert2(xmlSecTransformCheckId(transform, xmlSecTransformXsltId), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecXsltSize), -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecXsltGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->xslt == NULL, -1);

    /* read content into the buffer */
    buffer = xmlBufferCreate();
    if(buffer == NULL) {
        xmlSecXmlError("xmlBufferCreate", xmlSecTransformGetName(transform));
        goto done;
    }
    cur = node->children;
    while(cur != NULL) {
        /* xmlNodeDump(buffer, doc, node, level, format): dump at level 0 and
         * without formatting (no indentation) */
        if(xmlNodeDump(buffer, cur->doc, cur, 0, 0) < 0) {
            xmlSecXmlError("xmlNodeDump", xmlSecTransformGetName(transform));
            goto done;
        }
        cur = cur->next;
    }

    /* parse the buffer */
    buf = xmlBufferContent(buffer);
    bufLen = xmlBufferLength(buffer);
    XMLSEC_SAFE_CAST_INT_TO_SIZE(bufLen, bufSize, goto done, xmlSecTransformGetName(transform));

    /* an empty <Transform> element dumps to an empty buffer. A created buffer
     * always has non-NULL content, so xmlBufferContent() returns a valid
     * pointer to an empty string here and the empty case is caught by the
     * bufSize == 0 test: reject it with a clean error instead of passing a
     * zero-size buffer to xmlSecParseMemory() (which asserts on a NULL
     * buffer). The buf == NULL guard is defensive only. */
    if((buf == NULL) || (bufSize == 0)) {
        xmlSecInvalidDataError("empty stylesheet", xmlSecTransformGetName(transform));
        goto done;
    }

    doc = xmlSecParseMemory(buf, bufSize, 0);
    if(doc == NULL) {
        xmlSecInternalError("xmlSecParseMemory", xmlSecTransformGetName(transform));
        goto done;
    }

    /* pre-process stylesheet: xmlsec installs its own forbid-all default security
     * preferences application-wide for the lifetime of the library (from
     * xmlSecTransformXsltInitialize() to xmlSecTransformXsltShutdown()); the
     * application's previous default is saved and restored at shutdown.
     * Fail closed before parsing, as xmlSecXsltApplyStylesheet() does:
     * xsltParseStylesheetDoc() resolves xsl:import/xsl:include at parse
     * time, so without the installed policy a fetch could happen before
     * the (assert-only) check in the transformation step */
    xmlSecAssert2(g_xslt_default_security_prefs != NULL, -1);
    ctx->xslt = xsltParseStylesheetDoc(doc);
    if(ctx->xslt == NULL) {
        xmlSecXsltError("xsltParseStylesheetDoc", xmlSecTransformGetName(transform));
        goto done;
    }
    doc = NULL; /* owned by ctx->xslt and will be freed by xsltFreeStylesheet() */

    /* success */
    res = 0;

done:
    if(doc != NULL) {
        xmlFreeDoc(doc);
    }
    if(buffer != NULL) {
        xmlBufferFree(buffer);
    }
    return(res);
}

/* Pushes the input data through the streaming parser and, on the final call, applies
 * the stylesheet and serializes the result to the output buffer (the next transform's
 * input or our own output buffer).
 *
 * Security: unbounded output. See the security note in
 * #xmlSecTransformXsltGetKlass() for details.
 */
static int
xmlSecXsltPushBin(
    xmlSecTransformPtr transform,
    const xmlSecByte* data,
    xmlSecSize dataSize,
    int final,
    xmlSecTransformCtxPtr transformCtx
) {
    xmlSecXsltCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecTransformCheckId(transform, xmlSecTransformXsltId), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecXsltSize), -1);
    xmlSecAssert2(transformCtx != NULL, -1);
    xmlSecAssert2((data != NULL) || (dataSize == 0), -1);

    ctx = xmlSecXsltGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->xslt != NULL, -1);

    /* check/update current transform status */
    if(transform->status == xmlSecTransformStatusNone) {
        xmlSecAssert2(ctx->parserCtx == NULL, -1);

        ctx->parserCtx = xmlCreatePushParserCtxt(NULL, NULL, NULL, 0, NULL);
        if(ctx->parserCtx == NULL) {
            xmlSecXmlError("xmlCreatePushParserCtxt", xmlSecTransformGetName(transform));
            transform->status = xmlSecTransformStatusFail;
            return(-1);
        }
        xmlSecParsePrepareCtxt(ctx->parserCtx);

        transform->status = xmlSecTransformStatusWorking;
    } else if(transform->status == xmlSecTransformStatusFinished) {
        if((data != NULL) && (dataSize > 0)) {
            xmlSecInvalidTransformStatusError2(transform, "data pushed after transform finished");
            transform->status = xmlSecTransformStatusFail;
            return(-1);
        }
        return(0);
    } else if(transform->status != xmlSecTransformStatusWorking) {
        xmlSecInvalidTransformStatusError(transform);
        return(-1);
    }
    xmlSecAssert2(transform->status == xmlSecTransformStatusWorking, -1);
    xmlSecAssert2(ctx->parserCtx != NULL, -1);

    /* push data to the input buffer */
    if((data != NULL) && (dataSize > 0)) {
        int dataLen;

        XMLSEC_SAFE_CAST_SIZE_TO_INT(dataSize, dataLen,
            { transform->status = xmlSecTransformStatusFail; return(-1); },
            xmlSecTransformGetName(transform));
        ret = xmlParseChunk(ctx->parserCtx, (const char*)data, dataLen, 0);
        if(ret != 0) {
            xmlSecXmlParserError2("xmlParseChunk", ctx->parserCtx, xmlSecTransformGetName(transform),
                "size=" XMLSEC_SIZE_FMT, dataSize);
            transform->status = xmlSecTransformStatusFail;
            return(-1);
        }

        /* keep track of the total input size received (saturated), see the
         * 'inTotalSize' requirement in xmlSecTransformDefaultPushBin() */
        if(transform->inTotalSize <= (XMLSEC_SIZE_MAX - dataSize)) {
            transform->inTotalSize += dataSize;
        } else {
            transform->inTotalSize = XMLSEC_SIZE_MAX;
        }
    }

    /* finish parsing, apply xslt transforms and push to next in the chain */
    if(final != 0) {
        xmlDocPtr docIn;
        xmlDocPtr docOut;
        xmlOutputBufferPtr output;

        /* finalize */
        ret = xmlParseChunk(ctx->parserCtx, NULL, 0, 1);
        if(ret != 0) {
            xmlSecXmlParserError("xmlParseChunk", ctx->parserCtx, xmlSecTransformGetName(transform));
            transform->status = xmlSecTransformStatusFail;
            return(-1);
        }
        if(ctx->parserCtx->myDoc == NULL) {
            xmlSecInvalidDataError("parsing produced no output document",
                xmlSecTransformGetName(transform));
            transform->status = xmlSecTransformStatusFail;
            return(-1);
        }

        /* check the wellFormed flag explicitly
         * (same contract as xmlSecParseFile and xmlSecParseMemory) */
        if(!(ctx->parserCtx->wellFormed)) {
            xmlSecInvalidDataError("document is not well formed",
                xmlSecTransformGetName(transform));
            transform->status = xmlSecTransformStatusFail;
            return(-1);
        }

        docIn = ctx->parserCtx->myDoc;
        ctx->parserCtx->myDoc = NULL;

        docOut = xmlSecXsltApplyStylesheet(ctx, docIn);
        if(docOut == NULL) {
            xmlSecInternalError("xmlSecXsltApplyStylesheet", xmlSecTransformGetName(transform));
            xmlFreeDoc(docIn);
            transform->status = xmlSecTransformStatusFail;
            return(-1);
        }
        xmlFreeDoc(docIn);

        if(transform->next != NULL) {
            output = xmlSecTransformCreateOutputBuffer(transform->next, transformCtx);
            if(output == NULL) {
                xmlSecInternalError("xmlSecTransformCreateOutputBuffer", xmlSecTransformGetName(transform));
                xmlFreeDoc(docOut);
                transform->status = xmlSecTransformStatusFail;
                return(-1);
            }
        } else {
            output = xmlSecBufferCreateOutputBuffer(&(transform->outBuf));
            if(output == NULL) {
                xmlSecInternalError("xmlSecBufferCreateOutputBuffer", xmlSecTransformGetName(transform));
                xmlFreeDoc(docOut);
                transform->status = xmlSecTransformStatusFail;
                return(-1);
            }
        }

        ret = xsltSaveResultTo(output, docOut, ctx->xslt);
        if(ret < 0) {
            xmlSecXsltError("xsltSaveResultTo", xmlSecTransformGetName(transform));
            (void)xmlOutputBufferClose(output);
            xmlFreeDoc(docOut);
            /* discard any partial output kept in our own output buffer so it
             * cannot be picked up by a later operation (when a next transform
             * is present the output buffer belongs to the next transform's
             * input, so the partial data left there is not cleared, but the
             * whole operation is aborted, so it is of no use) and mark the
             * transform as failed */
            xmlSecBufferClear(&(transform->outBuf));
            transform->status = xmlSecTransformStatusFail;
            return(-1);
        }
        ret = xmlOutputBufferClose(output);
        if(ret < 0) {
            xmlSecXmlError("xmlOutputBufferClose", xmlSecTransformGetName(transform));
            xmlFreeDoc(docOut);
            /* discard any partial output and mark the transform as failed
             * (see the comment in the 'xsltSaveResultTo' error handler above) */
            xmlSecBufferClear(&(transform->outBuf));
            transform->status = xmlSecTransformStatusFail;
            return(-1);
        }
        xmlFreeDoc(docOut);

        transform->status = xmlSecTransformStatusFinished;
    }

    return(0);
}

static int
xmlSecXsltExecute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr transformCtx) {
    xmlSecXsltCtxPtr ctx;
    xmlSecBufferPtr in, out;
    xmlSecSize inSize, outSize;
    int ret;

    xmlSecAssert2(xmlSecTransformCheckId(transform, xmlSecTransformXsltId), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecXsltSize), -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecXsltGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->xslt != NULL, -1);

    in = &(transform->inBuf);
    out = &(transform->outBuf);
    inSize = xmlSecBufferGetSize(in);
    outSize = xmlSecBufferGetSize(out);

    if(transform->status == xmlSecTransformStatusNone) {
        transform->status = xmlSecTransformStatusWorking;
    }

    if((transform->status == xmlSecTransformStatusWorking) && (last == 0)) {
        /* just do nothing */
        xmlSecAssert2(outSize == 0, -1);

    } else if((transform->status == xmlSecTransformStatusWorking) && (last != 0)) {
        xmlSecAssert2(outSize == 0, -1);

        ret = xmlSecXsltProcess(ctx, in, out);
        if(ret < 0) {
            xmlSecInternalError("xmlSecXsltProcess", xmlSecTransformGetName(transform));
            /* discard any partial output so it cannot be picked up by a
             * later operation and mark the transform as failed */
            xmlSecBufferClear(out);
            transform->status = xmlSecTransformStatusFail;
            return(-1);
        }

        ret = xmlSecBufferRemoveHead(in, inSize);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBufferRemoveHead", xmlSecTransformGetName(transform),
                "size=" XMLSEC_SIZE_FMT, inSize);
            /* the input was not consumed, so the output cannot be used;
             * discard it and mark the transform as failed */
            xmlSecBufferClear(out);
            transform->status = xmlSecTransformStatusFail;
            return(-1);
        }

        transform->status = xmlSecTransformStatusFinished;
    } else if(transform->status == xmlSecTransformStatusFinished) {
        /* the only way we can get here is if there is no input */
        xmlSecAssert2(inSize == 0, -1);
    } else {
        xmlSecInvalidTransformStatusError(transform);
        return(-1);
    }
    return(0);
}

/* Parses the whole input buffer, applies the stylesheet and serializes the result
 * to the output buffer.
 *
 * Security: unbounded output. See the security note in
 * #xmlSecTransformXsltGetKlass() for details.
 */
static int
xmlSecXsltProcess(xmlSecXsltCtxPtr ctx, xmlSecBufferPtr in, xmlSecBufferPtr out) {
    xmlDocPtr docIn = NULL;
    xmlDocPtr docOut = NULL;
    xmlOutputBufferPtr output = NULL;
    int res = -1;
    int ret;

    xmlSecAssert2(in != NULL, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2(ctx != NULL, -1);

    if(xmlSecBufferIsEmpty(in)) {
        xmlSecInvalidDataError("empty input", NULL);
        return(-1);
    }

    docIn = xmlSecParseMemory(xmlSecBufferGetData(in), xmlSecBufferGetSize(in), 0);
    if(docIn == NULL) {
        xmlSecInternalError("xmlSecParseMemory", NULL);
        goto done;
    }

    docOut = xmlSecXsltApplyStylesheet(ctx, docIn);
    if(docOut == NULL) {
        xmlSecInternalError("xmlSecXsltApplyStylesheet", NULL);
        goto done;
    }

    output = xmlSecBufferCreateOutputBuffer(out);
    if(output == NULL) {
        xmlSecInternalError("xmlSecBufferCreateOutputBuffer", NULL);
        goto done;
    }

    ret = xsltSaveResultTo(output, docOut, ctx->xslt);
    if(ret < 0) {
        xmlSecXsltError("xsltSaveResultTo", NULL);
        goto done;
    }

    ret = xmlOutputBufferClose(output);
    output = NULL;
    if(ret < 0) {
        xmlSecXmlError("xmlOutputBufferClose", NULL);
        goto done;
    }

    res = 0;

done:
    if(output != NULL) {
        (void)xmlOutputBufferClose(output);
    }
    if(docIn != NULL) {
        xmlFreeDoc(docIn);
    }
    if(docOut != NULL) {
        xmlFreeDoc(docOut);
    }
    return(res);
}


static xmlDocPtr
xmlSecXsltApplyStylesheet(xmlSecXsltCtxPtr ctx, xmlDocPtr doc) {
    xsltTransformContextPtr xsltCtx = NULL;
    xmlDocPtr res = NULL;
    int ret;

    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(ctx->xslt != NULL, NULL);
    xmlSecAssert2(doc != NULL, NULL);
    xmlSecAssert2(g_xslt_default_security_prefs != NULL, NULL);

    xsltCtx = xsltNewTransformContext(ctx->xslt, doc);
    if(xsltCtx == NULL) {
        xmlSecXsltError("xsltNewTransformContext", NULL);
        goto done;
    }

    /* set security prefs on the context (overriding the process-global prefs
     * xsltNewTransformContext() seeded) */
    ret = xsltSetCtxtSecurityPrefs(g_xslt_default_security_prefs, xsltCtx);
    if(ret < 0) {
        xmlSecXsltError("xsltSetCtxtSecurityPrefs", NULL);
        goto done;
    }

    res = xsltApplyStylesheetUser(ctx->xslt, doc, NULL, NULL, NULL, xsltCtx);
    if(res == NULL) {
        xmlSecXsltError("xsltApplyStylesheetUser", NULL);
        goto done;
    }
    /* there are multiple cases when XSLT can produce a document that
     * would serialize into an empty output downstream (e.g. only a DOCTYPE
     * node is present alone). Check for the simplest case and let the
     * downstream handle more complex errors. */
    if(res->children == NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_XMLSEC_FAILED, NULL,
            "the stylesheet produced no output (the result tree is empty)");
        xmlFreeDoc(res);
        res = NULL;
        goto done;
    }

    /* success */

done:
    if(xsltCtx != NULL) {
        xsltFreeTransformContext(xsltCtx);
    }
    return(res);
}

#else /* XMLSEC_NO_XSLT */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* XMLSEC_NO_XSLT */
