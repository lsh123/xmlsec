/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_parser
 * @brief XML parser functions and the XML parser transform implementation.
 */
#include "globals.h"

#include <stdlib.h>
#include <string.h>

#include <libxml/tree.h>
#include <libxml/parser.h>
#include <libxml/parserInternals.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/parser.h>
#include <xmlsec/errors.h>
#include <xmlsec/private/transforms.h>
#include <xmlsec/private/xmltree.h>

#include "cast_helpers.h"

/* inputPush was renamed to xmlCtxtPushInput in libxml2 2.14.0, which keeps
 * inputPush as a deprecated alias for xmlCtxtPushInput, so the compatibility
 * definition below also works on libxml2 2.14.x */
#if (LIBXML_VERSION < 21500)
#define xmlCtxtPushInput    inputPush
#endif /* (LIBXML_VERSION < 21500) */

/******************************************************************************
 *
 * Internal parser
 *
 *****************************************************************************/
typedef struct _xmlSecParserCtx                                 xmlSecParserCtx,
                                                                *xmlSecParserCtxPtr;
struct _xmlSecParserCtx {
    xmlParserCtxtPtr    parserCtx;
};

/******************************************************************************
 *
 * XML Parser transform
 *
 * xmlSecTransform + xmlSecParserCtx
 *
 *****************************************************************************/
XMLSEC_TRANSFORM_DECLARE(Parser, xmlSecParserCtx)
#define xmlSecParserSize XMLSEC_TRANSFORM_SIZE(Parser)

static int              xmlSecParserInitialize                  (xmlSecTransformPtr transform);
static void             xmlSecParserFinalize                    (xmlSecTransformPtr transform);
static int              xmlSecParserPushBin                     (xmlSecTransformPtr transform,
                                                                 const xmlSecByte* data,
                                                                 xmlSecSize dataSize,
                                                                 int final,
                                                                 xmlSecTransformCtxPtr transformCtx);
static int              xmlSecParserPopXml                      (xmlSecTransformPtr transform,
                                                                 xmlSecNodeSetPtr* nodes,
                                                                 xmlSecTransformCtxPtr transformCtx);

static xmlSecTransformKlass xmlSecParserKlass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecParserSize,                           /* xmlSecSize objSize */

    BAD_CAST "xml-parser",                      /* const xmlChar* name; */
    NULL,                                       /* const xmlChar* href; */
    xmlSecTransformUsageDSigTransform,          /* xmlSecTransformUsage usage; */

    xmlSecParserInitialize,                     /* xmlSecTransformInitializeMethod initialize; */
    xmlSecParserFinalize,                       /* xmlSecTransformFinalizeMethod finalize; */
    NULL,                                       /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    NULL,                                       /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    NULL,                                       /* xmlSecTransformSetKeyMethod setKey; */
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    xmlSecParserPushBin,                        /* xmlSecTransformPushBinMethod pushBin; */
    NULL,                                       /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */
    xmlSecParserPopXml,                         /* xmlSecTransformPopXmlMethod popXml; */
    NULL,                                       /* xmlSecTransformExecuteMethod execute; */

    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};


/**
 * @brief The XML parser transform.
 * @return XML parser transform klass.
 */
xmlSecTransformId
xmlSecTransformXmlParserGetKlass(void) {
    return(&xmlSecParserKlass);
}

static int
xmlSecParserInitialize(xmlSecTransformPtr transform) {
    xmlSecParserCtxPtr ctx;

    xmlSecAssert2(xmlSecTransformCheckId(transform, xmlSecTransformXmlParserId), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecParserSize), -1);

    ctx = xmlSecParserGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    /* initialize context */
    memset(ctx, 0, sizeof(xmlSecParserCtx));
    return(0);
}

static void
xmlSecParserFinalize(xmlSecTransformPtr transform) {
    xmlSecParserCtxPtr ctx;

    xmlSecAssert(xmlSecTransformCheckId(transform, xmlSecTransformXmlParserId));
    xmlSecAssert(xmlSecTransformCheckSize(transform, xmlSecParserSize));

    ctx = xmlSecParserGetCtx(transform);
    xmlSecAssert(ctx != NULL);

    if(ctx->parserCtx != NULL) {
        if(ctx->parserCtx->myDoc != NULL) {
            xmlFreeDoc(ctx->parserCtx->myDoc);
            ctx->parserCtx->myDoc = NULL;
        }
        xmlFreeParserCtxt(ctx->parserCtx);
    }
    memset(ctx, 0, sizeof(xmlSecParserCtx));
}

static int
xmlSecParserPushBin(xmlSecTransformPtr transform, const xmlSecByte* data,
                    xmlSecSize dataSize, int final, xmlSecTransformCtxPtr transformCtx) {
    xmlSecParserCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecTransformCheckId(transform, xmlSecTransformXmlParserId), -1);
    xmlSecAssert2(transformCtx != NULL, -1);
    xmlSecAssert2((data != NULL) || (dataSize == 0), -1);

    ctx = xmlSecParserGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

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
        transform->status = xmlSecTransformStatusFail;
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
            xmlSecXmlParserError2("xmlParseChunk", ctx->parserCtx,
                xmlSecTransformGetName(transform),
                "chunkSize=%d", dataLen);
            transform->status = xmlSecTransformStatusFail;
            return(-1);
        }
    }

    /* finish parsing and push to next in the chain */
    if(final != 0) {
        ret = xmlParseChunk(ctx->parserCtx, NULL, 0, 1);
        if((ret != 0) || (ctx->parserCtx->myDoc == NULL)) {
            xmlSecXmlParserError("xmlParseChunk", ctx->parserCtx, xmlSecTransformGetName(transform));
            transform->status = xmlSecTransformStatusFail;
            return(-1);
        }

        /* check the wellFormed flag explicitly
         * (same contract as xmlSecParseFile and xmlSecParseMemory for
         * non-recovery parses) */
        if(!(ctx->parserCtx->wellFormed)) {
            xmlSecInternalError("document is not well formed", NULL);
            transform->status = xmlSecTransformStatusFail;
            return(-1);
        }

        /* defensive: the node set owns its document; release any set left over
         * from a previous final push before replacing it */
        if(transform->outNodes != NULL) {
            xmlSecNodeSetDestroy(transform->outNodes);
            transform->outNodes = NULL;
        }

        transform->outNodes = xmlSecNodeSetCreate(ctx->parserCtx->myDoc, NULL, xmlSecNodeSetTree);
        if(transform->outNodes == NULL) {
            xmlSecInternalError("xmlSecNodeSetCreate", xmlSecTransformGetName(transform));
            xmlFreeDoc(ctx->parserCtx->myDoc);
            ctx->parserCtx->myDoc = NULL;
            transform->status = xmlSecTransformStatusFail;
            return(-1);
        }
        xmlSecNodeSetDocDestroy(transform->outNodes); /* this node set "owns" the doc pointer */
        ctx->parserCtx->myDoc = NULL;

        /* push result to the next transform (if it exists) */
        if(transform->next != NULL) {
            ret = xmlSecTransformPushXml(transform->next, transform->outNodes, transformCtx);
            if(ret < 0) {
                xmlSecInternalError("xmlSecTransformPushXml", xmlSecTransformGetName(transform->next));
                transform->status = xmlSecTransformStatusFail;
                return(-1);
            }
        }

        transform->status = xmlSecTransformStatusFinished;
    }

    return(0);
}

static int
xmlSecParserPopXml(xmlSecTransformPtr transform, xmlSecNodeSetPtr* nodes, xmlSecTransformCtxPtr transformCtx) {
    xmlSecParserCtxPtr ctx;
    xmlParserInputBufferPtr buf;
    xmlParserInputPtr input;
    xmlParserCtxtPtr ctxt;
    xmlDocPtr doc;
    int ret;
    xmlSecTransformStatus origStatus;

    xmlSecAssert2(xmlSecTransformCheckId(transform, xmlSecTransformXmlParserId), -1);
    xmlSecAssert2(nodes != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecParserGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    /* check/update current transform status */
    origStatus = transform->status;
    switch(transform->status) {
    case xmlSecTransformStatusNone:
        transform->status = xmlSecTransformStatusWorking;
        break;
    case xmlSecTransformStatusWorking:
        /* just do nothing */
        break;
    case xmlSecTransformStatusFinished:
        xmlSecInvalidTransformStatusError2(transform, "data popped after transform finished");
        transform->status = xmlSecTransformStatusFail;
        return(-1);
    default:
        xmlSecInvalidTransformStatusError(transform);
        transform->status = xmlSecTransformStatusFail;
        return(-1);
    }
    xmlSecAssert2(transform->status == xmlSecTransformStatusWorking, -1);

    /* prepare parser context */
    if(transform->prev == NULL) {
        /* report status for debugging */
        xmlSecInvalidTransformError2(transform, "transform has no previous transform: status=%d", (int)origStatus);
        transform->status = xmlSecTransformStatusFail;
        return(-1);
    }

    buf = xmlSecTransformCreateInputBuffer(transform->prev, transformCtx);
    if(buf == NULL) {
        xmlSecInternalError("xmlSecTransformCreateInputBuffer", xmlSecTransformGetName(transform));
        transform->status = xmlSecTransformStatusFail;
        return(-1);
    }

    ctxt = xmlNewParserCtxt();
    if (ctxt == NULL) {
        xmlSecXmlError("xmlNewParserCtxt", xmlSecTransformGetName(transform));
        xmlFreeParserInputBuffer(buf);
        transform->status = xmlSecTransformStatusFail;
        return(-1);
    }
    xmlSecParsePrepareCtxt(ctxt);

    input = xmlNewIOInputStream(ctxt, buf, XML_CHAR_ENCODING_NONE);
    if(input == NULL) {
        xmlSecXmlParserError("xmlNewIOInputStream", ctxt, xmlSecTransformGetName(transform));
        xmlFreeParserCtxt(ctxt);
#if (LIBXML_VERSION < 21300)
        /* libxml2 >= 2.13 frees the buffer itself on failure */
        xmlFreeParserInputBuffer(buf);
#endif /* (LIBXML_VERSION < 21300) */
        transform->status = xmlSecTransformStatusFail;
        return(-1);
    }

    ret = xmlCtxtPushInput(ctxt, input);
    if(ret < 0) {
        xmlSecXmlParserError("xmlCtxtPushInput", ctxt, xmlSecTransformGetName(transform));
#if (LIBXML_VERSION >= 21000)
        /*
         * libxml2 >= 2.10 does not free the pushed input on failure
         * (inputPush() only returns -1), so we must destroy the input
         * stream here; xmlFreeInputStream() releases the input buffer
         * the input owns.
         *
         * libxml2 < 2.10 frees the input itself on realloc failure in
         * inputPush() (via xmlFreeInputStream(), which releases the
         * input buffer as well); do not double-free it here.
         */
        xmlFreeInputStream(input);
#endif /* (LIBXML_VERSION >= 21000) */
        if(ctxt->myDoc != NULL) {
            xmlFreeDoc(ctxt->myDoc);
            ctxt->myDoc = NULL;
        }
        xmlFreeParserCtxt(ctxt);
        transform->status = xmlSecTransformStatusFail;
        return(-1);
    }

    /* finally do the parsing */
    ret = xmlParseDocument(ctxt);
    if((ret < 0) || (ctxt->myDoc == NULL) || (ctxt->wellFormed == 0)) {
        xmlSecXmlParserError("xmlParseDocument", ctxt, xmlSecTransformGetName(transform));
        if(ctxt->myDoc != NULL) {
            xmlFreeDoc(ctxt->myDoc);
            ctxt->myDoc = NULL;
        }
        xmlFreeParserCtxt(ctxt);
        transform->status = xmlSecTransformStatusFail;
        return(-1);
    }

    /* remember the result and free parsing context */
    doc = ctxt->myDoc;
    ctxt->myDoc = NULL;
    xmlFreeParserCtxt(ctxt);

    /* return result to the caller; note that xmlSecTransformRelationshipPushXml() expects
     * exactly this format for the whole document nodeset */
    (*nodes) = xmlSecNodeSetCreate(doc, NULL, xmlSecNodeSetTree);
    if((*nodes) == NULL) {
        xmlSecInternalError("xmlSecNodeSetCreate", xmlSecTransformGetName(transform));
        xmlFreeDoc(doc);
        transform->status = xmlSecTransformStatusFail;
        return(-1);
    }
    xmlSecNodeSetDocDestroy((*nodes)); /* this node set "owns" the doc pointer */
    transform->status = xmlSecTransformStatusFinished;
    return(0);
}

/******************************************************************************
 *
 * XML Parser functions
 *
 *****************************************************************************/
/**
 * @brief Loads an XML document from a file.
 * @details Loads an XML document from the file @p filename. The caller owns
 * the returned document and must free it with xmlFreeDoc().
 * @param filename the filename.
 * @return pointer to the loaded XML document or NULL if an error occurs.
 */
xmlDocPtr
xmlSecParseFile(const char *filename) {
    xmlParserCtxtPtr ctxt;
    int ret;
    xmlDocPtr res = NULL;

    xmlSecAssert2(filename != NULL, NULL);

    ctxt = xmlCreateFileParserCtxt(filename);
    if (ctxt == NULL) {
        xmlSecXmlError2("xmlCreateFileParserCtxt", NULL, "filename=%s", xmlSecErrorsSafeString(filename));
        goto done;
    }
    xmlSecParsePrepareCtxt(ctxt);

    /* defensive: xmlCreateFileParserCtxt() already sets ctxt->directory
     * (via xmlParserGetDirectory); only re-set it if it is missing */
    if (ctxt->directory == NULL) {
        ctxt->directory = xmlParserGetDirectory(filename);
        if(ctxt->directory == NULL) {
            xmlSecXmlError2("xmlParserGetDirectory", NULL, "filename=%s", xmlSecErrorsSafeString(filename));
            goto done;
        }
    }

    ret = xmlParseDocument(ctxt);
    if(ret < 0) {
        xmlSecXmlParserError2("xmlParseDocument", ctxt, NULL, "filename=%s", xmlSecErrorsSafeString(filename));
        goto done;
    }

    /* the parse ended without producing a document; log the parser
     * error instead of returning NULL silently */
    if(ctxt->myDoc == NULL) {
        xmlSecXmlParserError("xmlParseDocument", ctxt, NULL);
        goto done;
    }

    if(!ctxt->wellFormed) {
        xmlSecInternalError("document is not well formed", NULL);
        goto done;
    }

    /* success */
    res = ctxt->myDoc;
    ctxt->myDoc = NULL;

done:
    /* cleanup */
    if(ctxt != NULL) {
        if(ctxt->myDoc != NULL) {
            xmlFreeDoc(ctxt->myDoc);
            ctxt->myDoc = NULL;
        }
        xmlFreeParserCtxt(ctxt);
    }
    return(res);

}

/**
 * @brief Loads an XML document from 3 memory chunks.
 * @details Loads an XML document from 3 chunks of memory: @p prefix, @p buffer and @p postfix.
 * The caller owns the returned document and must free it with xmlFreeDoc().
 * Every non-empty chunk (size > 0) must have a non-NULL pointer.
 * @param prefix the first part of the input.
 * @param prefixSize the size of the first part of the input.
 * @param buffer the second part of the input.
 * @param bufferSize the size of the second part of the input.
 * @param postfix the third part of the input.
 * @param postfixSize the size of the third part of the input.
 * @return pointer to the loaded XML document or NULL if an error occurs.
 */
xmlDocPtr
xmlSecParseMemoryExt(const xmlSecByte *prefix, xmlSecSize prefixSize,
                     const xmlSecByte *buffer, xmlSecSize bufferSize,
                     const xmlSecByte *postfix, xmlSecSize postfixSize) {
    xmlParserCtxtPtr ctxt = NULL;
    xmlDocPtr doc = NULL;
    int ret;

    /* a non-zero chunk size requires a non-NULL pointer; otherwise the chunk
     * would be silently skipped and the spliced document would be truncated */
    xmlSecAssert2((prefix != NULL) || (prefixSize == 0), NULL);
    xmlSecAssert2((buffer != NULL) || (bufferSize == 0), NULL);
    xmlSecAssert2((postfix != NULL) || (postfixSize == 0), NULL);

    /* create context */
    ctxt = xmlCreatePushParserCtxt(NULL, NULL, NULL, 0, NULL);
    if(ctxt == NULL) {
        xmlSecXmlError("xmlCreatePushParserCtxt", NULL);
        goto done;
    }
    xmlSecParsePrepareCtxt(ctxt);

    /* prefix */
    if((prefix != NULL) && (prefixSize > 0)) {
        int prefixLen;

        XMLSEC_SAFE_CAST_SIZE_TO_INT(prefixSize, prefixLen, goto done, NULL);
        ret = xmlParseChunk(ctxt, (const char*)prefix, prefixLen, 0);
        if(ret != 0) {
            xmlSecXmlParserError2("xmlParseChunk", ctxt, NULL, "chunkSize=%d", prefixLen);
            goto done;
        }
    }

    /* buffer */
    if((buffer != NULL) && (bufferSize > 0)) {
        int bufferLen;

        XMLSEC_SAFE_CAST_SIZE_TO_INT(bufferSize, bufferLen, goto done, NULL);
        ret = xmlParseChunk(ctxt, (const char*)buffer, bufferLen, 0);
        if(ret != 0) {
            xmlSecXmlParserError2("xmlParseChunk", ctxt, NULL, "chunkSize=%d", bufferLen);
            goto done;
        }
    }

    /* postfix */
    if((postfix != NULL) && (postfixSize > 0)) {
        int postfixLen;

        XMLSEC_SAFE_CAST_SIZE_TO_INT(postfixSize, postfixLen, goto done, NULL);
        ret = xmlParseChunk(ctxt, (const char*)postfix, postfixLen, 0);
        if(ret != 0) {
            xmlSecXmlParserError2("xmlParseChunk", ctxt, NULL, "chunkSize=%d", postfixLen);
            goto done;
        }
    }

    /* finishing */
    ret = xmlParseChunk(ctxt, NULL, 0, 1);
    if((ret != 0) || (ctxt->myDoc == NULL)) {
        xmlSecXmlParserError("xmlParseChunk", ctxt, NULL);
        goto done;
    }

    /* check the wellFormed flag explicitly
     * (same contract as xmlSecParseFile and xmlSecParseMemory for
     * non-recovery parses) */
    if(!(ctxt->wellFormed)) {
        xmlSecInternalError("document is not well formed", NULL);
        goto done;
    }

    doc = ctxt->myDoc;
    ctxt->myDoc = NULL;

done:
    if(ctxt != NULL) {
        if(ctxt->myDoc != NULL) {
            xmlFreeDoc(ctxt->myDoc);
            ctxt->myDoc = NULL;
        }
        xmlFreeParserCtxt(ctxt);
    }
    return(doc);
}


/**
 * @brief Loads an XML document from memory.
 * @details Loads an XML document from the memory @p buffer. The caller owns
 * the returned document and must free it with xmlFreeDoc().
 * @param buffer the input buffer.
 * @param size the input buffer size; must be greater than 0.
 * @param recovery the recovery flag: if non-zero, libxml2 recovery mode is
 * enabled and a document recovered from a failing parse is returned as a
 * successful result. Such a document may be incomplete (e.g. when the parse
 * was halted by a parser security limit) or may have no root element at
 * all, so a successful return does not guarantee that the whole input was
 * parsed; the parse failure is reported through the xmlsec error callback.
 * @return pointer to the loaded XML document or NULL if an error occurs.
 */
xmlDocPtr
xmlSecParseMemory(const xmlSecByte *buffer, xmlSecSize size, int recovery) {
    xmlParserCtxtPtr ctxt;
    xmlDocPtr res = NULL;
    int len;
    int ret;

    xmlSecAssert2(buffer != NULL, NULL);

    /* libxml2 <= 2.12 rejects a zero size in xmlCreateMemoryParserCtxt()
     * while newer versions accept it and fail later with "Document is
     * empty"; check it here so the diagnostics are identical across
     * libxml2 versions */
    if(size == 0) {
        xmlSecInvalidSizeDataError("size", size, "non-zero", NULL);
        return(NULL);
    }

    XMLSEC_SAFE_CAST_SIZE_TO_INT(size, len, return(NULL), NULL);
    ctxt = xmlCreateMemoryParserCtxt((const char*)buffer, len);
    if (ctxt == NULL) {
        xmlSecXmlError("xmlCreateMemoryParserCtxt", NULL);
        return(NULL);
    }
    xmlSecParsePrepareCtxt(ctxt);

    /* enable recovery mode */
    if(recovery != 0) {
#if (LIBXML_VERSION < 21300)
        ctxt->recovery = 1;
#else  /* (LIBXML_VERSION < 21300) */
        ret = xmlCtxtSetOptions(ctxt, xmlSecParserGetDefaultOptions() | XML_PARSE_RECOVER);
        if(ret != 0) {
            /* libxml2 ignores the unknown options and returns their mask */
            xmlSecXmlError2("xmlCtxtSetOptions", NULL,
                "unknown options mask=0x%lx were not applied", (unsigned long)ret);
        }
#endif /* (LIBXML_VERSION < 21300) */
    }

    ret = xmlParseDocument(ctxt);
    if(ret < 0) {
        /* in recovery mode xmlParseDocument() returns -1 even when a (partial)
         * document was recovered; accept the recovered document if present */
        if((recovery != 0) && (ctxt->myDoc != NULL)) {
            /* log the failure: the recovered document may be incomplete (e.g.
             * when the parse was halted by a parser security limit) or may
             * have no root element, so a successful return must not be taken
             * as "the whole input was parsed" */
            xmlSecXmlParserError2("xmlParseDocument", ctxt, NULL,
                "recovery mode: the recovered document may be incomplete or have no root element (wellFormed=%d)",
                ctxt->wellFormed);
            res = ctxt->myDoc;
            ctxt->myDoc = NULL;
            xmlFreeParserCtxt(ctxt);
            return(res);
        }
        xmlSecXmlParserError("xmlParseDocument", ctxt, NULL);
        if(ctxt->myDoc != NULL) {
            xmlFreeDoc(ctxt->myDoc);
            ctxt->myDoc = NULL;
        }
        xmlFreeParserCtxt(ctxt);
        return(NULL);
    }

    /* the parse ended without producing a document (e.g. empty or
     * completely invalid input in recovery mode); log the parser error
     * instead of returning NULL silently */
    if(ctxt->myDoc == NULL) {
        xmlSecXmlParserError("xmlParseDocument", ctxt, NULL);
        xmlFreeParserCtxt(ctxt);
        return(NULL);
    }

    if(!(ctxt->wellFormed) && !recovery) {
        xmlSecInternalError("document is not well formed", NULL);
        xmlFreeDoc(ctxt->myDoc);
        ctxt->myDoc = NULL;
        xmlFreeParserCtxt(ctxt);
        return(NULL);
    }


    /* done */
    res = ctxt->myDoc;
    ctxt->myDoc = NULL;
    xmlFreeParserCtxt(ctxt);
    return(res);
}

/**
 * @brief Prepares parser context for XML parsing.
 * @details Applies xmlsec's parser options to @p ctxt: the process-wide mask
 * from #xmlSecParserGetDefaultOptions(), which is where the XXE and network
 * hardening bits live. Note that libxml2 ignores options it does not
 * understand and returns their mask: a non-zero return means those bits were
 * not applied, so the hardening mask can only be partial. This case is
 * detected and reported through the xmlsec error callback, but this function
 * returns void (changing the return type would break the ABI of this
 * exported function) and cannot make the callers fail closed: parsing
 * proceeds with the remaining bits applied. xmlsec's own default mask
 * contains no bits unknown to the supported libxml2 versions, so this can
 * only happen for a mask installed by the application via
 * #xmlSecParserSetDefaultOptions().
 *
 * @param ctxt the parser context.
 */
void
xmlSecParsePrepareCtxt(xmlParserCtxtPtr ctxt) {
    int ret;

    xmlSecAssert(ctxt != NULL);

#if (LIBXML_VERSION < 21300)
    ret = xmlCtxtUseOptions(ctxt, xmlSecParserGetDefaultOptions());
    if(ret != 0) {
        /* libxml2 ignores the unknown options and returns their mask */
        xmlSecXmlError2("xmlCtxtUseOptions", NULL,
            "unknown options mask=0x%lx were not applied", (unsigned long)ret);
    }
#else  /* (LIBXML_VERSION < 21300) */
    ret = xmlCtxtSetOptions(ctxt, xmlSecParserGetDefaultOptions());
    if(ret != 0) {
        /* libxml2 ignores the unknown options and returns their mask */
        xmlSecXmlError2("xmlCtxtSetOptions", NULL,
            "unknown options mask=0x%lx were not applied", (unsigned long)ret);
    }
#endif /* (LIBXML_VERSION < 21300) */
}


/*
 * To block network access and loading of external entities:
 * - XML_PARSE_NO_XXE: disable loading of external content (available >= 2.13.0);
 *   it disables the external loading implied by XML_PARSE_DTDLOAD | XML_PARSE_DTDATTR
 *   (the internal DTD subset is still processed) but we keep those in defaults
 *   to make it work if XML_PARSE_NO_XXE is disabled via xmlSecParserSetDefaultOptions()
 * - XML_PARSE_NONET: forbid network access
 *
 * To support c14n:
 * - XML_PARSE_NOENT: substitute entities
 * - XML_PARSE_DTDLOAD: load the external subset (disabled with XML_PARSE_NO_XXE)
 * - XML_PARSE_DTDATTR: default DTD attributes (disabled with XML_PARSE_NO_XXE)
 *
 * Misc:
 * XML_PARSE_NODICT: do not reuse the context dictionary (to avoid problems with moving nodes around)
 * XML_PARSE_HUGE: relax any hardcoded limit from the parser (to enable parsing of XML documents with large text nodes)
 *
 * Note: libxml2 instantiates 'xmlns' and 'xmlns:*' default values declared
 * by ATTLIST declarations unconditionally, regardless of XML_PARSE_DTDATTR
 * (which only gates the injection of the other, non-namespace, default
 * attribute values): such bindings become namespace definitions on the
 * parsed elements, and when parsing content in the context of an existing
 * node (e.g. the decrypted plaintext in xmlSecReplaceNodeBufferAndReturn())
 * they also reach the new nodes through the ancestor elements' namespace
 * definitions pushed on the parser's namespace stack. So a namespace binding
 * that exists only as a DTD default (in the internal DTD subset, which is
 * always processed, or in an external subset loaded only when XML_PARSE_NO_XXE
 * is not in effect) is live for c14n, signature verification and decryption
 * even though the document's bytes contain no matching 'xmlns:...=' declaration,
 * while parsers that do not apply DTD defaults see those elements with unbound
 * prefixes instead. This is libxml2's long-standing parsing behaviour (the
 * same in libxml2 2.9.x and in current versions) that xmlsec inherits by
 * design; applications that must reject or flag such documents can check
 * the DTD subsets for ATTLIST declarations of 'xmlns'/'xmlns:*' attributes
 * with default values, or strip DOCTYPE declarations from untrusted input
 * before parsing.
 *
 * Note: for libxml2 < 2.13 (which lacks XML_PARSE_NO_XXE), XXE is mitigated by
 * the custom external entity loader installed by xmlSecInit() (see xmlsec.c,
 * xmlSecNoXxeExternalEntityLoader), not by XML_PARSE_NONET alone. That
 * mitigation lives in process-wide global state (libxml2's global external
 * entity loader) that the parser contexts created by this file do not own:
 * they are created without a SAX handler and inherit whatever global loader
 * happens to be installed at parse time. So if the application clears the
 * loader (xmlSecSetExternalEntityLoader(NULL)), calls xmlSecShutdown(), or
 * never calls xmlSecInit(), external entities and DTD subsets in
 * XML_PARSE_NOENT | XML_PARSE_DTDLOAD input are resolved by libxml2's
 * permissive default loader instead. Also note that XML_PARSE_NONET cannot
 * block network access by itself on libxml2 >= 2.15 (the built-in network
 * clients were removed there), but it is still honored by the default entity
 * loader for http:// URLs and for the XML_INPUT_NETWORK flag passed to
 * application-registered loaders.
 */
#if (LIBXML_VERSION < 21300)
static int g_xmlsec_parser_default_options = XML_PARSE_NONET | XML_PARSE_NOENT | XML_PARSE_DTDLOAD | XML_PARSE_DTDATTR | XML_PARSE_NODICT | XML_PARSE_HUGE;
#else  /* (LIBXML_VERSION < 21300) */
static int g_xmlsec_parser_default_options = XML_PARSE_NO_XXE | XML_PARSE_NONET | XML_PARSE_NOENT | XML_PARSE_DTDLOAD | XML_PARSE_DTDATTR | XML_PARSE_NODICT | XML_PARSE_HUGE;
#endif /* (LIBXML_VERSION < 21300) */
/**
 * @brief Gets default LibXML2 parser options.
 * @note Not thread-safe: the value is a process-wide global. Set it before
 * concurrent use of the XML parsing APIs (see xmlSecParserSetDefaultOptions).
 * @return the current default LibXML2 parser options.
 */
int
xmlSecParserGetDefaultOptions(void) {
    return (g_xmlsec_parser_default_options);
}

/**
 * @brief Sets default LibXML2 parser options.
 * @details This function replaces the whole mask. It does not add bits to
 * the current value. To weaken a single hardening bit while keeping the
 * rest, mask that bit out of the current value instead; the in-tree pattern
 * in apps/xmlsec.c is:
 * @code
 * int options = xmlSecParserGetDefaultOptions();
 * options &= (~(XML_PARSE_NO_XXE));
 * xmlSecParserSetDefaultOptions(options);
 * @endcode
 * Replacing the mask with an externally sourced option recipe silently drops
 * the XXE/network hardening bits (XML_PARSE_NO_XXE, XML_PARSE_NONET) and the
 * other defaults (XML_PARSE_NODICT, XML_PARSE_HUGE), with no diagnostic; on
 * libxml2 >= 2.13 XML_PARSE_NO_XXE is the only XXE mitigation (see the note
 * above the default options mask in parser.c).
 * @note Not thread-safe: the value is a process-wide global. Call this
 * function before any concurrent use of the XML parsing APIs
 * (e.g. during application initialization) and do not change it while other
 * threads may be parsing.
 * @param options the new parser options.
 */
void
xmlSecParserSetDefaultOptions(int options) {
    g_xmlsec_parser_default_options = options;
}
