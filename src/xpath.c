/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_transforms
 * @brief XPath transform implementation.
 */
#include "globals.h"

#include <stdint.h>
#include <string.h>

#include <libxml/tree.h>
#include <libxml/xpath.h>
#include <libxml/xpathInternals.h>
#include <libxml/xpointer.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/private.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/list.h>
#include <xmlsec/transforms.h>
#include <xmlsec/errors.h>

#include "cast_helpers.h"

/**
 * @brief Implements the XPath here() function.
 * @details The implementation of XPath "here()" function.
 * See xmlXPtrHereFunction() in xpointer.c. There are two changes compared to
 * the libxml2 implementation: we return NodeSet instead of NodeInterval and a
 * missing context node is reported as an invalid context error instead of a
 * syntax error (it never is one), with an extra xmlsec level error message to
 * make the reason clear.
 * @param ctxt the pointer to the XPath parser context.
 * @param nargs the number of arguments.
 */
static void
xmlSecXPathHereFunction(xmlXPathParserContextPtr ctxt, int nargs) {
    xmlXPathObjectPtr obj;
    int ret;

    CHECK_ARITY(0);

    /* ctxt should not be NULL here but let's double check */
    if((ctxt == NULL) || (ctxt->context == NULL) || (ctxt->context->here == NULL)) {
        /* the "here" function is registered unconditionally, but the context node
         * is only set when the node the transform refers to belongs to the document
         * being processed (see xmlSecXPathDataExecute), so report the real reason */
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_NODE, NULL,
            "xmlSecXPathHereFunction: no context node is available for the \"here\" "
            "function: the function is only supported when the processed document is "
            "the document containing the node the transform refers to");
        XP_ERROR(XPATH_INVALID_CTXT);
    }
    obj = xmlXPathNewNodeSet(ctxt->context->here);
    if(obj == NULL) {
        XP_ERROR(XPATH_MEMORY_ERROR);
    }
    ret = valuePush(ctxt, obj);
    if(ret < 0) {
#if (LIBXML_VERSION < 21100)
        /* libxml2 < 2.11 does not free the object on a valuePush failure
         * https://github.com/GNOME/libxml2/commit/85bc313e7996c06d52b6f6f5c6a467ff3a148e75
         */
        xmlXPathFreeObject(obj);
#endif /* (LIBXML_VERSION < 21100) */
        XP_ERROR(XPATH_MEMORY_ERROR);
    }
}

/******************************************************************************
 *
 * XPath/XPointer data
 *
 *****************************************************************************/
typedef struct _xmlSecXPathData                 xmlSecXPathData,
                                                *xmlSecXPathDataPtr;
typedef enum {
    xmlSecXPathDataTypeXPath,
    xmlSecXPathDataTypeXPath2,
    xmlSecXPathDataTypeXPointer
} xmlSecXPathDataType;

struct _xmlSecXPathData {
    xmlSecXPathDataType                 type;
    xmlXPathContextPtr                  ctx;
    xmlChar*                            expr;
    xmlSecNodeSetOp                     nodeSetOp;
    xmlSecNodeSetType                   nodeSetType;
};

static xmlSecXPathDataPtr       xmlSecXPathDataCreate           (xmlSecXPathDataType type);
static void                     xmlSecXPathDataDestroy          (xmlSecXPathDataPtr data);
static int                      xmlSecXPathDataSetExpr          (xmlSecXPathDataPtr data,
                                                                 const xmlChar* expr);
static int                      xmlSecXPathDataRegisterNamespaces(xmlSecXPathDataPtr data,
                                                                 xmlNodePtr node);
static int                      xmlSecXPathDataNodeRead         (xmlSecXPathDataPtr data,
                                                                 xmlNodePtr node);
static xmlSecNodeSetPtr         xmlSecXPathDataExecute          (xmlSecXPathDataPtr data,
                                                                 xmlDocPtr doc,
                                                                 xmlNodePtr hereNode,
                                                                 xmlSecTransformCtxPtr transformCtx);

static xmlSecXPathDataPtr
xmlSecXPathDataCreate(xmlSecXPathDataType type) {
    xmlSecXPathDataPtr data;

    data = (xmlSecXPathDataPtr) xmlMalloc(sizeof(xmlSecXPathData));
    if(data == NULL) {
        xmlSecMallocError(sizeof(xmlSecXPathData), NULL);
        return(NULL);
    }
    memset(data, 0, sizeof(xmlSecXPathData));

    data->type = type;
    data->nodeSetType = xmlSecNodeSetTree; /* the default node set type for all types */

    /* create xpath or xpointer context */
    switch(data->type) {
    case xmlSecXPathDataTypeXPath:
    case xmlSecXPathDataTypeXPath2:
    case xmlSecXPathDataTypeXPointer:
        data->ctx = xmlXPathNewContext(NULL); /* we'll set doc in the context later */
        if(data->ctx == NULL) {
            xmlSecXmlError("xmlXPathNewContext", NULL);
            xmlSecXPathDataDestroy(data);
            return(NULL);
        }
        break;
    default:
        xmlSecUnsupportedEnumValueError("xpath data type", data->type, NULL);
        xmlSecXPathDataDestroy(data);
        return(NULL);
    }

    return(data);
}

static void
xmlSecXPathDataDestroy(xmlSecXPathDataPtr data) {
    xmlSecAssert(data != NULL);

    if(data->expr != NULL) {
        xmlFree(data->expr);
    }
    if(data->ctx != NULL) {
        xmlXPathFreeContext(data->ctx);
    }
    memset(data, 0, sizeof(xmlSecXPathData));
    xmlFree(data);
}

static int
xmlSecXPathDataSetExpr(xmlSecXPathDataPtr data, const xmlChar* expr) {
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(data->expr == NULL, -1);
    xmlSecAssert2(data->ctx != NULL, -1);
    xmlSecAssert2(expr != NULL, -1);

    data->expr = xmlStrdup(expr);
    if(data->expr == NULL) {
        xmlSecStrdupError(expr, NULL);
        return(-1);
    }
    return(0);
}


static int
xmlSecXPathDataRegisterNamespaces(xmlSecXPathDataPtr data, xmlNodePtr node) {
    xmlNodePtr cur;
    xmlNsPtr ns;
    int ret;

    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(data->ctx != NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    /* register namespaces */
    for(cur = node; cur != NULL; cur = cur->parent) {
        /* only element nodes have nsDef */
        if(cur->type != XML_ELEMENT_NODE) {
            continue;
        }

        for(ns = cur->nsDef; ns != NULL; ns = ns->next) {
            /* check that we have no other namespace with the same prefix already registered;
             * skip entries with a prefix but a NULL href (libxml2's fallback
             * for undefined prefixes): xmlXPathRegisterNs() with a NULL href
             * unregisters instead of registering and returns -1, which would
             * spuriously fail the whole lookup */
            if((ns->prefix != NULL) && (ns->href != NULL) && (xmlXPathNsLookup(data->ctx, ns->prefix) == NULL)) {
                ret = xmlXPathRegisterNs(data->ctx, ns->prefix, ns->href);
                if(ret != 0) {
                    xmlSecXmlError2("xmlXPathRegisterNs", NULL, "prefix=%s", xmlSecErrorsSafeString(ns->prefix));
                    return(-1);
                }
            }
        }
    }

    return(0);
}

static int
xmlSecXPathDataNodeRead(xmlSecXPathDataPtr data, xmlNodePtr node) {
    int ret;

    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(data->expr == NULL, -1);
    xmlSecAssert2(data->ctx != NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    ret = xmlSecXPathDataRegisterNamespaces(data, node);
    if(ret < 0) {
        xmlSecInternalError("xmlSecXPathDataRegisterNamespaces", NULL);
        return(-1);
    }

    /* xmlNodeGetContent returns NULL only on allocation failure (an element
     * without content yields an empty string, not NULL) */
    data->expr = xmlNodeGetContent(node);
    if(data->expr == NULL) {
        xmlSecError(XMLSEC_ERRORS_HERE, NULL, "xmlNodeGetContent",
                    XMLSEC_ERRORS_R_MALLOC_FAILED, NULL);
        return(-1);
    }

    return(0);
}

/* this function can be run only once per xmlSecXPathDataPtr; an attempt to run it multiple times
 * on the same xmlSecXPathDataPtr object will result in undefined behavior */
static xmlSecNodeSetPtr
xmlSecXPathDataExecute(
    xmlSecXPathDataPtr data,
    xmlDocPtr doc,
    xmlNodePtr hereNode,
    xmlSecTransformCtxPtr transformCtx
) {
    xmlXPathObjectPtr xpathObj = NULL;
    xmlSecNodeSetPtr nodes;

    xmlSecAssert2(data != NULL, NULL);
    xmlSecAssert2(data->expr != NULL, NULL);
    xmlSecAssert2(data->ctx != NULL, NULL);
    xmlSecAssert2(doc != NULL, NULL);
    xmlSecAssert2(hereNode != NULL, NULL);
    xmlSecAssert2(transformCtx != NULL, NULL);

    /* do not forget to set the doc */
    data->ctx->doc = doc;

    /* Set the limit on the number of XPath operations per XPath expression (0 means unlimited). */
    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(transformCtx->xpathOpsLimit, data->ctx->opLimit, return(NULL), NULL);

    /*
     * Set the document root node (the document node itself) as the context
     * node and the context size to 1. Per the xmldsig-filter2 REC (sec 3.3)
     * the filter expressions are evaluated with the document root node as
     * the context node, context position and size 1. The same context is
     * used for the original XPath and XPointer transforms; the original
     * XPath expression is wrapped into an absolute path, so it is not
     * affected by the context node.
     */
    if(xmlXPathSetContextNode((xmlNodePtr)doc, data->ctx) != 0) {
        xmlSecXmlError("xmlXPathSetContextNode", NULL);
        return(NULL);
    }
    data->ctx->contextSize = 1;
    data->ctx->proximityPosition = 1;

    /* register here(); not all libxml2 versions support unregistering with NULL. */
    if(xmlXPathRegisterFunc(data->ctx, (xmlChar *)"here", xmlSecXPathHereFunction) < 0) {
        xmlSecXmlError("xmlXPathRegisterFunc", NULL);
        return(NULL);
    }

    /* here function works only on the same document */
    if(hereNode->doc == doc) {
        data->ctx->here = hereNode;
        data->ctx->xptr = 1; /* this flag is unused in newer libxml2 versions, keep it for compatibility */
    } else {
        /* clear any stale "here" node/xptr flag left over from a previous execution */
        data->ctx->here = NULL;
        data->ctx->xptr = 0;  /* this flag is unused in newer libxml2 versions, keep it for compatibility */
    }

    /* execute xpath or xpointer expression */
    switch(data->type) {
    case xmlSecXPathDataTypeXPath:
    case xmlSecXPathDataTypeXPath2:
        xpathObj = xmlXPathEvalExpression(data->expr, data->ctx);
        if(xpathObj == NULL) {
            xmlSecXmlError2("xmlXPathEvalExpression", NULL, "expr=%s", xmlSecErrorsSafeString(data->expr));
            return(NULL);
        }
        break;
    case xmlSecXPathDataTypeXPointer:
#ifdef LIBXML_XPTR_ENABLED
        xpathObj = xmlXPtrEval(data->expr, data->ctx);
        if(xpathObj == NULL) {
            xmlSecXmlError2("xmlXPtrEval", NULL, "expr=%s", xmlSecErrorsSafeString(data->expr));
            return(NULL);
        }
        break;
#else /* LIBXML_XPTR_ENABLED */
        xmlSecNotImplementedError("XPointer support is not enabled in the libxml2 build");
        return(NULL);
#endif /* LIBXML_XPTR_ENABLED */
    default:
        xmlSecInternalError("Invalid XPath transform type", NULL);
        return(NULL);
    }

    /* A Reference URI must resolve to a node set; if the expression did not
     * evaluate to a node set (e.g. it evaluated to a boolean, number, or
     * string), report an error instead of silently substituting an empty node
     * set, which would cause a legitimate reference to resolve to nothing.
     * Note that libxml2 returns an (empty) node set for xmlXPathEvalExpression()
     * expressions that match no nodes, so a NULL nodesetval here means the
     * result was not a node set at all. For the XPointer data type
     * (xmlXPtrEval()) there is one more case with a NULL nodesetval: a
     * successful *location set* result (e.g. an expression using range-to())
     * fills only the object's user data, not nodesetval. Rejecting it is the
     * intended behavior because the transform's output must be a node set, so
     * do not "fix" this check into accepting a NULL nodesetval as empty. */
    if(xpathObj->nodesetval == NULL) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_RESULT, NULL,
            "expression did not evaluate to a node set, expr=%s",
            xmlSecErrorsSafeString(data->expr));
        xmlXPathFreeObject(xpathObj);
        return(NULL);
    }

    nodes = xmlSecNodeSetCreate(doc, xpathObj->nodesetval, data->nodeSetType);
    if(nodes == NULL) {
        xmlSecInternalError2("xmlSecNodeSetCreate", NULL,
            "type=" XMLSEC_ENUM_FMT, XMLSEC_ENUM_CAST(data->nodeSetType));
        xmlXPathFreeObject(xpathObj);
        return(NULL);
    }
    xpathObj->nodesetval = NULL;
    xmlXPathFreeObject(xpathObj);

    return(nodes);
}


/******************************************************************************
 *
 * XPath data list
 *
 *****************************************************************************/
#define xmlSecXPathDataListId   \
        xmlSecXPathDataListGetKlass()
static xmlSecPtrListId  xmlSecXPathDataListGetKlass             (void);
static xmlSecNodeSetPtr xmlSecXPathDataListExecute              (xmlSecPtrListPtr dataList,
                                                                 xmlDocPtr doc,
                                                                 xmlNodePtr hereNode,
                                                                 xmlSecNodeSetPtr nodes,
                                                                 xmlSecTransformCtxPtr transformCtx);

/* the list calls these through the xmlSecPtr*ItemMethod types, see xmlSecKeyPtrListDestroyItem() */
static void
xmlSecXPathDataListDestroyItem(xmlSecPtr ptr) {
    xmlSecXPathDataDestroy((xmlSecXPathDataPtr)ptr);
}

static xmlSecPtrListKlass xmlSecXPathDataListKlass = {
    BAD_CAST "xpath-data-list",
    NULL,                                               /* xmlSecPtrDuplicateItemMethod duplicateItem; */
    xmlSecXPathDataListDestroyItem,                     /* xmlSecPtrDestroyItemMethod destroyItem; */
    NULL,                                               /* xmlSecPtrDebugDumpItemMethod debugDumpItem; */
    NULL,                                               /* xmlSecPtrDebugDumpItemMethod debugXmlDumpItem; */
};

static xmlSecPtrListId
xmlSecXPathDataListGetKlass(void) {
    return(&xmlSecXPathDataListKlass);
}

/* collect-callback context: the materialized node list of a node set */
typedef struct {
    xmlNodeSetPtr nodes;
    xmlSecSize maxNodes; /* maximum number of nodes to collect; 0 = unlimited */
    xmlNodePtr* seenNodes; /* open-addressing hash set of collected node pointers */
    xmlSecSize seenNodesSize; /* number of slots in seenNodes (a power of two, or 0) */
    xmlSecSize seenNodesCount; /* number of occupied slots in seenNodes */
    int failed;
} xmlSecXPathNodeSetCollectCtx;

/* hashes a node pointer for the collect-callback deduplication set */
static xmlSecSize
xmlSecXPathNodeSetSeenNodeHash(xmlNodePtr node) {
    uintptr_t value;

    xmlSecAssert2(node != NULL, 0);

    value = (uintptr_t)node;

    /* mix the pointer bits: node pointers are aligned, so the low bits alone
     * do not distinguish entries well */
    value ^= value >> 16;
    value *= (uintptr_t)0x7feb352dU;
    value ^= value >> 15;
    return((xmlSecSize)value);
}

/* grows the collect-callback seen-nodes hash set to at least one more entry */
static int
xmlSecXPathNodeSetSeenNodesGrow(xmlSecXPathNodeSetCollectCtx* ctx) {
    xmlNodePtr* oldNodes;
    xmlSecSize oldSize;
    xmlNodePtr* newNodes;
    xmlSecSize newSize;
    xmlSecSize ii;

    xmlSecAssert2(ctx != NULL, -1);

    if(ctx->seenNodesSize == 0) {
        newSize = 32;
    } else {
        if(ctx->seenNodesSize > (XMLSEC_SIZE_MAX / 2)) {
            xmlSecInvalidSizeMoreThanError("seen nodes hash size", ctx->seenNodesSize,
                XMLSEC_SIZE_MAX / 2, NULL);
            return(-1);
        }
        newSize = ctx->seenNodesSize * 2;
    }
    if(newSize > (XMLSEC_SIZE_MAX / sizeof(xmlNodePtr))) {
        xmlSecInvalidSizeMoreThanError("seen nodes hash size", newSize,
            XMLSEC_SIZE_MAX / sizeof(xmlNodePtr), NULL);
        return(-1);
    }

    newNodes = (xmlNodePtr*)xmlMalloc(newSize * sizeof(xmlNodePtr));
    if(newNodes == NULL) {
        xmlSecMallocError(newSize * sizeof(xmlNodePtr), NULL);
        return(-1);
    }
    memset(newNodes, 0, newSize * sizeof(xmlNodePtr));

    oldNodes = ctx->seenNodes;
    oldSize = ctx->seenNodesSize;
    ctx->seenNodes = newNodes;
    ctx->seenNodesSize = newSize;
    ctx->seenNodesCount = 0;

    /* reinsert the old entries into the new table */
    for(ii = 0; ii < oldSize; ++ii) {
        if(oldNodes[ii] != NULL) {
            xmlSecSize mask = newSize - 1;
            xmlSecSize pos = xmlSecXPathNodeSetSeenNodeHash(oldNodes[ii]) & mask;

            while(ctx->seenNodes[pos] != NULL) {
                pos = (pos + 1) & mask;
            }
            ctx->seenNodes[pos] = oldNodes[ii];
            ++ctx->seenNodesCount;
        }
    }
    if(oldNodes != NULL) {
        xmlFree(oldNodes);
    }

    /* done */
    return(0);
}

/* adds @p node to the collect-callback seen-nodes hash set; returns 1 if the
 * node was added, 0 if it was already present, or -1 on error */
static int
xmlSecXPathNodeSetAddSeenNode(xmlSecXPathNodeSetCollectCtx* ctx, xmlNodePtr node) {
    xmlSecSize mask;
    xmlSecSize pos;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    /* keep the load factor at or below 50% */
    if((ctx->seenNodesSize == 0) || (ctx->seenNodesCount >= (ctx->seenNodesSize / 2))) {
        if(xmlSecXPathNodeSetSeenNodesGrow(ctx) < 0) {
            return(-1);
        }
    }

    mask = ctx->seenNodesSize - 1;
    pos = xmlSecXPathNodeSetSeenNodeHash(node) & mask;
    while(ctx->seenNodes[pos] != NULL) {
        if(ctx->seenNodes[pos] == node) {
            return(0);
        }
        pos = (pos + 1) & mask;
    }
    ctx->seenNodes[pos] = node;
    ++ctx->seenNodesCount;

    /* success */
    return(1);
}

/* the walk callback appends every visited node to the list in @p data; returns
 * a negative value to stop the walk on an out of memory error */
static int
xmlSecXPathNodeSetCollectCb(
    xmlSecNodeSetPtr nset,
    xmlNodePtr cur,
    xmlNodePtr parent XMLSEC_ATTRIBUTE_UNUSED,
    void* data
) {
    xmlSecXPathNodeSetCollectCtx* ctx = (xmlSecXPathNodeSetCollectCtx*)data;
    int ret;

    xmlSecAssert2(nset != NULL, -1);
    xmlSecAssert2(cur != NULL, -1);
    xmlSecAssert2(ctx != NULL, -1);
    XMLSEC_UNREFERENCED(parent);

    /* xmlXPathNodeSetAddUnique() only appends (it does not check for
     * duplicates), and the walk reports a namespace node once per
     * descendant element, so dedup explicitly to keep the collected
     * set unique as its name claims. The walk passes actual document
     * node pointers (for namespace nodes, the declarations returned by
     * xmlGetNsList(), not XPath copies), so pointer identity is a valid
     * key for the hash set. */
    ret = xmlSecXPathNodeSetAddSeenNode(ctx, cur);
    if(ret < 0) {
        xmlSecInternalError("xmlSecXPathNodeSetAddSeenNode", NULL);
        ctx->failed = 1;
        return(-1);
    }
    if(ret == 0) {
        return(0);
    }
    if(xmlXPathNodeSetAddUnique(ctx->nodes, cur) < 0) {
        xmlSecXmlError("xmlXPathNodeSetAddUnique", NULL);
        ctx->failed = 1;
        return(-1);
    }
    if((ctx->maxNodes > 0) && (((xmlSecSize)ctx->nodes->nodeNr) > ctx->maxNodes)) {
        xmlSecInvalidSizeMoreThanError("materialized node set size", (xmlSecSize)ctx->nodes->nodeNr, ctx->maxNodes, NULL);
        ctx->failed = 1;
        return(-1);
    }
    return(0);
}

/* materializes @p nset into a libxml2 node list containing every node of the
 * set; returns NULL on error. The number of collected nodes is bounded by
 * @p transformCtx->xpathOpsLimit (0 = unlimited, as for expression
 * evaluation), so an attacker-chosen large document cannot make the clip
 * below allocate an unbounded node list; exceeding the limit fails the
 * transform instead. The collected node set still feeds the quadratic
 * membership-test fallback of xmlSecNodeSetWalk(); see the performance
 * note for XMLSEC_TRANSFORM_XPATH_TMPL */
static xmlNodeSetPtr
xmlSecXPathNodeSetCollect(xmlSecNodeSetPtr nset, xmlSecTransformCtxPtr transformCtx) {
    xmlSecXPathNodeSetCollectCtx ctx;
    int ret;

    xmlSecAssert2(nset != NULL, NULL);
    xmlSecAssert2(transformCtx != NULL, NULL);

    ctx.nodes = xmlXPathNodeSetCreate(NULL);
    if(ctx.nodes == NULL) {
        xmlSecXmlError("xmlXPathNodeSetCreate", NULL);
        return(NULL);
    }
    ctx.maxNodes = transformCtx->xpathOpsLimit;
    ctx.seenNodes = NULL;
    ctx.seenNodesSize = 0;
    ctx.seenNodesCount = 0;
    ctx.failed = 0;

    ret = xmlSecNodeSetWalk(nset, xmlSecXPathNodeSetCollectCb, &ctx);
    if(ctx.seenNodes != NULL) {
        xmlFree(ctx.seenNodes);
    }
    if((ret < 0) || (ctx.failed != 0)) {
        xmlXPathFreeNodeSet(ctx.nodes);
        return(NULL);
    }
    return(ctx.nodes);
}

/** Duplicates a node set for use in the XPath clip operation. */
static xmlSecNodeSetPtr
xmlSecXPathNodeSetDuplicateForClip(xmlSecNodeSetPtr nset, xmlSecTransformCtxPtr transformCtx) {
    xmlSecNodeSetPtr res = NULL;

    xmlSecAssert2(nset != NULL, NULL);

    if(nset->next == nset) {
        /* if the node set is just a single element, then we can just duplicate it */
        res = xmlSecNodeSetDuplicate(nset);
        if(res == NULL) {
            xmlSecInternalError("xmlSecNodeSetDuplicate", NULL);
            return(NULL);
        }
    } else {
        xmlNodeSetPtr inputNodes = NULL;

        /* otherwise we need to "calculate" the node set first by collecting its nodes
         * since the node set may consist of multiple linked "subnodesets" */
        inputNodes = xmlSecXPathNodeSetCollect(nset, transformCtx);
        if(inputNodes == NULL) {
            xmlSecInternalError("xmlSecXPathNodeSetCollect", NULL);
            return(NULL);
        }

        res = xmlSecNodeSetCreate(nset->doc, inputNodes, xmlSecNodeSetNormal);
        if(res == NULL) {
            xmlSecInternalError("xmlSecNodeSetCreate", NULL);
            xmlXPathFreeNodeSet(inputNodes);
            return(NULL);
        }
    }

    /* done */
    return(res);
}

/* checks if the node set represents the full document (simple cases only),
 * returns 1 if it is a full document, 0 otherwise */
static int
xmlSecXPathNodeSetIsFullDocument(xmlSecNodeSetPtr nset) {
    xmlSecAssert2(nset != NULL, 0);

    /* just a simple case of a single list node set */
    if((nset->next != nset)) {
        return(0);
    }

    /* normal or tree node set without any nodes is considered a full document */
    switch(nset->type) {
    case xmlSecNodeSetNormal:
    case xmlSecNodeSetTree:
        return((nset->nodes == NULL) ? 1 : 0);
    default:
        return(0);
    }
}

/**
 * Executes a list of XPath/XPath2/XPointer expressions against a node set.
 *
 * The XML Signature XPath Filter 2.0 transform (https://www.w3.org/TR/xmldsig-filter2/
 * section 3.4, also RFC 3653 section 3.4) computes a filter node set F that
 * starts as all nodes of the input document, combines each subtree-expanded
 * expression result into F using intersect/subtract/union, and then outputs
 * O = I INTERSECT F where I is the transform's input node set; in particular
 * "An empty input node-set will always result in an empty output node-set."
 *
 * The fold below starts with F := I ("res = nset") which is exact for the
 * intersect and subtract operations, because I ∩ (F ∩ S') = (I ∩ F) ∩ S' and
 * I ∩ (F - S') = (I ∩ F) - S'. It is not exact for the union operation though:
 * the spec's I ∩ (F ∪ S') = (I ∩ F) ∪ (I ∩ S') only re-adds nodes that are
 * already in I, while a plain union would also add nodes the input never had
 * (e.g. resurrecting a subtree removed by a preceding transform or subtract).
 * To restore the spec semantics, when the list contains a union we materialize
 * I once and append it to the resulting node set chain as an intersection
 * after the last expression. The chain combines its members left-to-right and
 * intersecting with I commutes with the other set operations:
 * (A OP S') ∩ I = (A ∩ I) OP S' for OP being intersection or subtraction, and
 * (A ∪ S') ∩ I = (A ∩ I) ∪ (S' ∩ I) for union. A single intersection with I at
 * the end of the chain is therefore equivalent to clipping after every union,
 * and it makes the chain evaluate to I ∩ F = O per the spec.
 *
 * Note that the clip materializes the input node set (bounded by
 * transformCtx->xpathOpsLimit, see xmlSecXPathNodeSetCollect()) and the
 * resulting chain hits the node-set layer's quadratic fallback, so
 * verifying an attacker-chosen large document with an XPath2 union
 * transform can still consume quadratic CPU (see the performance note
 * for XMLSEC_TRANSFORM_XPATH_TMPL).
 */
static xmlSecNodeSetPtr
xmlSecXPathDataListExecute(
    xmlSecPtrListPtr dataList,
    xmlDocPtr doc,
    xmlNodePtr hereNode,
    xmlSecNodeSetPtr nset,
    xmlSecTransformCtxPtr transformCtx
) {
    xmlSecXPathDataPtr data;
    xmlSecNodeSetPtr res, tmp, tmp2;
    xmlSecNodeSetPtr clipNset = NULL;
    xmlSecSize pos;

    xmlSecAssert2(xmlSecPtrListCheckId(dataList, xmlSecXPathDataListId), NULL);
    xmlSecAssert2(xmlSecPtrListGetSize(dataList) > 0, NULL);
    xmlSecAssert2(doc != NULL, NULL);
    xmlSecAssert2(hereNode != NULL, NULL);
    xmlSecAssert2(transformCtx != NULL, NULL);

    /* if the input node set is NULL (a first-in-chain transform receives no
     * input node set), the fold below would start from NULL and the first
     * operation would be dropped by xmlSecNodeSetAdd(): that is correct when
     * the first operation is an intersection ("all nodes ∩ S = S") but not
     * for subtract/union, where the documented semantics start F from all
     * nodes of the input document (see above); use a full-document node set
     * as the base in that case */
    res = nset;
    if((nset == NULL) && (xmlSecPtrListGetSize(dataList) > 0)) {
        /* only the first operation determines whether a full-document base is
         * needed */
        data = (xmlSecXPathDataPtr)xmlSecPtrListGetItem(dataList, 0);
        if(
            (data != NULL) &&
            ((data->nodeSetOp == xmlSecNodeSetSubtraction) || (data->nodeSetOp == xmlSecNodeSetUnion))
        ) {
            res = xmlSecNodeSetCreate(doc, NULL, xmlSecNodeSetTree);
            if(res == NULL) {
                xmlSecInternalError("xmlSecNodeSetCreate", NULL);
                return(NULL);
            }
        }
    }

    /* if the list has a union operation, materialize the input node set I to
     * clip the result with at the end (see above); if the input node set is
     * full document then there is no point in clipping against it */
    if((nset != NULL) && (xmlSecXPathNodeSetIsFullDocument(nset) != 1)) {
        for(pos = 0; pos < xmlSecPtrListGetSize(dataList); ++pos) {
            data = (xmlSecXPathDataPtr)xmlSecPtrListGetItem(dataList, pos);
            if((data != NULL) && (data->nodeSetOp == xmlSecNodeSetUnion)) {
                clipNset = xmlSecXPathNodeSetDuplicateForClip(nset, transformCtx);
                if(clipNset == NULL) {
                    xmlSecInternalError("xmlSecXPathNodeSetDuplicateForClip", NULL);
                    return(NULL);
                }
                break;
            }
        }
    }

    for(pos = 0; pos < xmlSecPtrListGetSize(dataList); ++pos) {
        data = (xmlSecXPathDataPtr)xmlSecPtrListGetItem(dataList, pos);
        if(data == NULL) {
            xmlSecInternalError2("xmlSecPtrListGetItem", NULL, "pos=" XMLSEC_SIZE_FMT, pos);
            if((res != NULL) && (res != nset)) {
                xmlSecNodeSetDestroy(res);
            }
            if(clipNset != NULL) {
                xmlSecNodeSetDestroy(clipNset);
            }
            return(NULL);
        }

        tmp = xmlSecXPathDataExecute(data, doc, hereNode, transformCtx);
        if(tmp == NULL) {
            xmlSecInternalError("xmlSecXPathDataExecute", NULL);
            if((res != NULL) && (res != nset)) {
                xmlSecNodeSetDestroy(res);
            }
            if(clipNset != NULL) {
                xmlSecNodeSetDestroy(clipNset);
            }
            return(NULL);
        }

        tmp2 = xmlSecNodeSetAdd(res, tmp, data->nodeSetOp);
        if(tmp2 == NULL) {
            xmlSecInternalError2("xmlSecNodeSetAdd", NULL, "nodeSetOp=" XMLSEC_ENUM_FMT, XMLSEC_ENUM_CAST(data->nodeSetOp));
            if((res != NULL) && (res != nset)) {
                xmlSecNodeSetDestroy(res);
            }
            xmlSecNodeSetDestroy(tmp);
            if(clipNset != NULL) {
                xmlSecNodeSetDestroy(clipNset);
            }
            return(NULL);
        }
        res = tmp2;
    }

    /* clip the result with the input node set (see above) */
    if(clipNset != NULL) {
        tmp = xmlSecNodeSetAdd(res, clipNset, xmlSecNodeSetIntersection);
        if(tmp == NULL) {
            xmlSecInternalError("xmlSecNodeSetAdd", NULL);
            if((res != NULL) && (res != nset)) {
                xmlSecNodeSetDestroy(res);
            }
            xmlSecNodeSetDestroy(clipNset);
            return(NULL);
        }
        res = tmp;
    }

    /* done */
    return(res);
}

/******************************************************************************
 *
 * XPath/XPointer transforms
 *
 * xmlSecTransform + xmlSecXPathDataList
 *
 *****************************************************************************/
XMLSEC_TRANSFORM_DECLARE(XPath, xmlSecPtrList)
#define xmlSecXPathSize XMLSEC_TRANSFORM_SIZE(XPath)

#define xmlSecTransformXPathCheckId(transform) \
    (xmlSecTransformCheckId((transform), xmlSecTransformXPathId) || \
     xmlSecTransformCheckId((transform), xmlSecTransformXPath2Id) || \
     xmlSecTransformCheckId((transform), xmlSecTransformXPointerId) || \
     xmlSecTransformCheckId((transform), xmlSecTransformXPointerLegacyId))

#define xmlSecTransformXPointerCheckId(transform) \
    (xmlSecTransformCheckId((transform), xmlSecTransformXPointerId) || \
     xmlSecTransformCheckId((transform), xmlSecTransformXPointerLegacyId))

static int              xmlSecTransformXPathInitialize  (xmlSecTransformPtr transform);
static void             xmlSecTransformXPathFinalize    (xmlSecTransformPtr transform);
static int              xmlSecTransformXPathExecute     (xmlSecTransformPtr transform,
                                                         int last,
                                                         xmlSecTransformCtxPtr transformCtx);

static int
xmlSecTransformXPathInitialize(xmlSecTransformPtr transform) {
    xmlSecPtrListPtr dataList;
    int ret;

    xmlSecAssert2(xmlSecTransformXPathCheckId(transform), -1);

    dataList = xmlSecXPathGetCtx(transform);
    xmlSecAssert2(dataList != NULL, -1);

    ret = xmlSecPtrListInitialize(dataList, xmlSecXPathDataListId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListInitialize",
                            xmlSecTransformGetName(transform));
        return(-1);
    }
    return(0);
}

static void
xmlSecTransformXPathFinalize(xmlSecTransformPtr transform) {
    xmlSecPtrListPtr dataList;

    xmlSecAssert(xmlSecTransformXPathCheckId(transform));

    dataList = xmlSecXPathGetCtx(transform);
    xmlSecAssert(xmlSecPtrListCheckId(dataList, xmlSecXPathDataListId));

    xmlSecPtrListFinalize(dataList);
}

static int
xmlSecTransformXPathExecute(xmlSecTransformPtr transform, int last,
                            xmlSecTransformCtxPtr transformCtx) {
    xmlSecPtrListPtr dataList;
    xmlDocPtr doc;

    xmlSecAssert2(xmlSecTransformXPathCheckId(transform), -1);
    xmlSecAssert2(transform->hereNode != NULL, -1);
    xmlSecAssert2(transform->outNodes == NULL, -1);
    xmlSecAssert2(last != 0, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    dataList = xmlSecXPathGetCtx(transform);
    xmlSecAssert2(xmlSecPtrListCheckId(dataList, xmlSecXPathDataListId), -1);
    xmlSecAssert2(xmlSecPtrListGetSize(dataList) > 0, -1);

    doc = (transform->inNodes != NULL) ? transform->inNodes->doc : transform->hereNode->doc;
    xmlSecAssert2(doc != NULL, -1);

    transform->outNodes = xmlSecXPathDataListExecute(dataList, doc,
        transform->hereNode, transform->inNodes, transformCtx);
    if(transform->outNodes == NULL) {
        xmlSecInternalError("xmlSecXPathDataListExecute",
                            xmlSecTransformGetName(transform));
        return(-1);
    }
    return(0);
}

/******************************************************************************
 *
 * XPath transform
 *
 *****************************************************************************/
static int              xmlSecTransformXPathNodeRead    (xmlSecTransformPtr transform,
                                                         xmlNodePtr node,
                                                         xmlSecTransformCtxPtr transformCtx);

static xmlSecTransformKlass xmlSecTransformXPathKlass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecXPathSize,                            /* xmlSecSize objSize */

    xmlSecNameXPath,                            /* const xmlChar* name; */
    xmlSecXPathNs,                              /* const xmlChar* href; */
    xmlSecTransformUsageDSigTransform,          /* xmlSecTransformUsage usage; */

    xmlSecTransformXPathInitialize,             /* xmlSecTransformInitializeMethod initialize; */
    xmlSecTransformXPathFinalize,               /* xmlSecTransformFinalizeMethod finalize; */
    xmlSecTransformXPathNodeRead,               /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    NULL,                                       /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    NULL,                                       /* xmlSecTransformSetKeyMethod setKey; */
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    NULL,                                       /* xmlSecTransformPushBinMethod pushBin; */
    NULL,                                       /* xmlSecTransformPopBinMethod popBin; */
    xmlSecTransformDefaultPushXml,              /* xmlSecTransformPushXmlMethod pushXml; */
    xmlSecTransformDefaultPopXml,               /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecTransformXPathExecute,                /* xmlSecTransformExecuteMethod execute; */

    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief Gets the XPath transform klass.
 * @details The XPath transform filters the previous nodes set as defined in
 * XML Signature 1.0 section 6.6.3: the given XPath expression is evaluated
 * once for every candidate node with that node as the context node, and the
 * node is kept when the expression converts to true. The result of the
 * expression itself is not intersected with the previous nodes set: for
 * example, the expression "//foo" keeps the whole input when the document
 * contains at least one "foo" element.
 * See http://www.w3.org/TR/xmldsig-core/#sec-XPath for more details.
 * @return XPath transform klass.
 */
xmlSecTransformId
xmlSecTransformXPathGetKlass(void) {
    return(&xmlSecTransformXPathKlass);
}

/* The template implements the per-node filtering of XML Signature 1.0 section
 * 6.6.3: the whole document is walked and the expression is evaluated as a
 * predicate for every node. Note that the predicate's context position is the
 * node's index in that walk and the context size is the number of nodes, not
 * the 1/1 pair used by other implementations, so expressions relying on
 * position() or last() may select different nodes (and so produce a different
 * digest) than with another XMLDSig implementation.
 *
 * Performance note (known limitation): the template result is a fully
 * materialized node set holding every node of the document (elements,
 * attributes, text, comments, PIs and namespace nodes). Node sets with
 * namespace nodes or non-intersection operations cannot use the fast path,
 * so xmlSecNodeSetWalk() falls back to its quadratic membership tests:
 * verifying an attacker-chosen large document with an XPath/XPath2
 * transform can consume quadratic CPU. The XPath2 union clip
 * (xmlSecXPathNodeSetDuplicateForClip()) is bounded by
 * transformCtx->xpathOpsLimit, which also bounds the expression
 * evaluation, but the walk itself has no node-count cap. A full fix
 * requires a node-set layer redesign (lazy predicate evaluation or
 * non-linear membership tests) and is deferred to a dedicated design
 * pass. */
#define XMLSEC_TRANSFORM_XPATH_TMPL "(//. | //@* | //namespace::*)[boolean(%s)]"

static int
xmlSecTransformXPathNodeRead(
    xmlSecTransformPtr transform,
    xmlNodePtr node,
    xmlSecTransformCtxPtr transformCtx
) {
    xmlSecPtrListPtr dataList;
    xmlSecXPathDataPtr data;
    xmlNodePtr cur;
    xmlChar* tmp;
    int ret;

    xmlSecAssert2(xmlSecTransformCheckId(transform, xmlSecTransformXPathId), -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    dataList = xmlSecXPathGetCtx(transform);
    xmlSecAssert2(xmlSecPtrListCheckId(dataList, xmlSecXPathDataListId), -1);
    xmlSecAssert2(xmlSecPtrListGetSize(dataList) == 0, -1);

    /* there is only one required node */
    cur = xmlSecGetNextElementNode(node->children);
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeXPath, xmlSecDSigNs))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeXPath, xmlSecTransformGetName(transform));
        return(-1);
    }

    /* read information from the node */
    data = xmlSecXPathDataCreate(xmlSecXPathDataTypeXPath);
    if(data == NULL) {
        xmlSecInternalError("xmlSecXPathDataCreate", xmlSecTransformGetName(transform));
        return(-1);
    }

    ret = xmlSecXPathDataNodeRead(data, cur);
    if(ret < 0) {
        xmlSecInternalError("xmlSecXPathDataNodeRead", xmlSecTransformGetName(transform));
        xmlSecXPathDataDestroy(data);
        return(-1);
    }

    /* append it to the list */
    ret = xmlSecPtrListAdd(dataList, data);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListAdd", xmlSecTransformGetName(transform));
        xmlSecXPathDataDestroy(data);
        return(-1);
    }
    /* data now owned by dataList which is owned by transform */

    /* create full XPath expression */
    tmp = xmlSecPrintfOneString(BAD_CAST XMLSEC_TRANSFORM_XPATH_TMPL, data->expr);
    if(tmp == NULL) {
        xmlSecInternalError("xmlSecPrintfOneString", xmlSecTransformGetName(transform));
        return(-1);
    }
    xmlFree(data->expr);
    data->expr = tmp;

    /* set correct node set type and operation */
    data->nodeSetOp     = xmlSecNodeSetIntersection;
    data->nodeSetType   = xmlSecNodeSetNormal;

    /* check that we have nothing else */
    cur = xmlSecGetNextElementNode(cur->next);
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, xmlSecTransformGetName(transform));
        return(-1);
    }
    return(0);
}

/******************************************************************************
 *
 * XPath2 transform
 *
 *****************************************************************************/
static int              xmlSecTransformXPath2NodeRead   (xmlSecTransformPtr transform,
                                                         xmlNodePtr node,
                                                         xmlSecTransformCtxPtr transformCtx);
static xmlSecTransformKlass xmlSecTransformXPath2Klass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecXPathSize,                            /* xmlSecSize objSize */

    xmlSecNameXPath2,                           /* const xmlChar* name; */
    xmlSecXPath2Ns,                             /* const xmlChar* href; */
    xmlSecTransformUsageDSigTransform,          /* xmlSecTransformUsage usage; */

    xmlSecTransformXPathInitialize,             /* xmlSecTransformInitializeMethod initialize; */
    xmlSecTransformXPathFinalize,               /* xmlSecTransformFinalizeMethod finalize; */
    xmlSecTransformXPath2NodeRead,              /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    NULL,                                       /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    NULL,                                       /* xmlSecTransformSetKeyMethod setKey; */
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    NULL,                                       /* xmlSecTransformPushBinMethod pushBin; */
    NULL,                                       /* xmlSecTransformPopBinMethod popBin; */
    xmlSecTransformDefaultPushXml,              /* xmlSecTransformPushXmlMethod pushXml; */
    xmlSecTransformDefaultPopXml,               /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecTransformXPathExecute,                /* xmlSecTransformExecuteMethod execute; */

    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief Gets the XPath2 transform klass.
 * @details The XPath2 transform (http://www.w3.org/TR/xmldsig-filter2/).
 * @return XPath2 transform klass.
 */
xmlSecTransformId
xmlSecTransformXPath2GetKlass(void) {
    return(&xmlSecTransformXPath2Klass);
}

static int
xmlSecTransformXPath2NodeRead(xmlSecTransformPtr transform, xmlNodePtr node, xmlSecTransformCtxPtr transformCtx) {
    xmlSecPtrListPtr dataList;
    xmlSecXPathDataPtr data;
    xmlNodePtr cur;
    xmlAttrPtr attr;
    xmlChar* op;
    int ret;

    xmlSecAssert2(xmlSecTransformCheckId(transform, xmlSecTransformXPath2Id), -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    dataList = xmlSecXPathGetCtx(transform);
    xmlSecAssert2(xmlSecPtrListCheckId(dataList, xmlSecXPathDataListId), -1);
    xmlSecAssert2(xmlSecPtrListGetSize(dataList) == 0, -1);

    /* There are only xpath nodes */
    cur = xmlSecGetNextElementNode(node->children);
    while((cur != NULL) && xmlSecCheckNodeName(cur, xmlSecNodeXPath2, xmlSecXPath2Ns)) {
        /* read information from the node */
        data = xmlSecXPathDataCreate(xmlSecXPathDataTypeXPath2);
        if(data == NULL) {
            xmlSecInternalError("xmlSecXPathDataCreate",
                                xmlSecTransformGetName(transform));
            return(-1);
        }

        ret = xmlSecXPathDataNodeRead(data, cur);
        if(ret < 0) {
            xmlSecInternalError("xmlSecXPathDataNodeRead",
                                xmlSecTransformGetName(transform));
            xmlSecXPathDataDestroy(data);
            return(-1);
        }

        /* append it to the list */
        ret = xmlSecPtrListAdd(dataList, data);
        if(ret < 0) {
            xmlSecInternalError("xmlSecPtrListAdd",
                                xmlSecTransformGetName(transform));
            xmlSecXPathDataDestroy(data);
            return(-1);
        }

        /* defensive check: ensure defaults are correct */
        xmlSecAssert2(data->nodeSetType == xmlSecNodeSetTree, -1);

        /* The filter attribute is required and unqualified per the
         * XPath Filter 2.0 schema */
        attr = xmlHasNsProp(cur, xmlSecAttrFilter, NULL);
        if((attr == NULL) || (attr->type != XML_ATTRIBUTE_NODE) || (attr->children == NULL)) {
            xmlSecInvalidNodeAttributeError(cur, xmlSecAttrFilter,
                xmlSecTransformGetName(transform), "empty or missing");
            return(-1);
        }
        op = xmlNodeListGetString(attr->doc, attr->children, 1);
        if(op == NULL) {
            xmlSecXmlError("xmlNodeListGetString", xmlSecTransformGetName(transform));
            return(-1);
        }
        if(xmlStrEqual(op, xmlSecXPath2FilterIntersect)) {
            data->nodeSetOp = xmlSecNodeSetIntersection;
        } else if(xmlStrEqual(op, xmlSecXPath2FilterSubtract)) {
            data->nodeSetOp = xmlSecNodeSetSubtraction;
        } else if(xmlStrEqual(op, xmlSecXPath2FilterUnion)) {
            data->nodeSetOp = xmlSecNodeSetUnion;
        } else {
            xmlSecInvalidNodeAttributeError(cur, xmlSecAttrFilter,
                xmlSecTransformGetName(transform), "unknown");
            xmlFree(op);
            return(-1);
        }
        xmlFree(op);

        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* check that we have nothing else */
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, xmlSecTransformGetName(transform));
        return(-1);
    }

    /* check that we have at least one XPath node */
    if(xmlSecPtrListGetSize(dataList) == 0) {
        xmlSecInvalidNodeContentError(node, xmlSecTransformGetName(transform), "empty");
        return(-1);
    }
    return(0);
}

/******************************************************************************
 *
 * XPointer transform
 *
 *****************************************************************************/
static int              xmlSecTransformXPointerNodeRead (xmlSecTransformPtr transform,
                                                         xmlNodePtr node,
                                                         xmlSecTransformCtxPtr transformCtx);
static xmlSecTransformKlass xmlSecTransformXPointerKlass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecXPathSize,                            /* xmlSecSize objSize */

    xmlSecNameXPointer,                         /* const xmlChar* name; */
    xmlSecXPointerNs,                           /* const xmlChar* href; */
    xmlSecTransformUsageDSigTransform,          /* xmlSecTransformUsage usage; */

    xmlSecTransformXPathInitialize,             /* xmlSecTransformInitializeMethod initialize; */
    xmlSecTransformXPathFinalize,               /* xmlSecTransformFinalizeMethod finalize; */
    xmlSecTransformXPointerNodeRead,            /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    NULL,                                       /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    NULL,                                       /* xmlSecTransformSetKeyMethod setKey; */
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    NULL,                                       /* xmlSecTransformPushBinMethod pushBin; */
    NULL,                                       /* xmlSecTransformPopBinMethod popBin; */
    xmlSecTransformDefaultPushXml,              /* xmlSecTransformPushXmlMethod pushXml; */
    xmlSecTransformDefaultPopXml,               /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecTransformXPathExecute,                /* xmlSecTransformExecuteMethod execute; */

    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief Gets the XPointer transform klass.
 * @details The XPointer transform klass
 * (https://www.rfc-editor.org/rfc/rfc9231.html).
 * @return XPointer transform klass.
 */
xmlSecTransformId
xmlSecTransformXPointerGetKlass(void) {
    return(&xmlSecTransformXPointerKlass);
}

static xmlSecTransformKlass xmlSecTransformXPointerLegacyKlass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecXPathSize,                            /* xmlSecSize objSize */

    xmlSecNameXPointerLegacy,                   /* const xmlChar* name; */
    xmlSecXPointerLegacyNs,                     /* const xmlChar* href; */
    xmlSecTransformUsageDSigTransform,          /* xmlSecTransformUsage usage; */

    xmlSecTransformXPathInitialize,             /* xmlSecTransformInitializeMethod initialize; */
    xmlSecTransformXPathFinalize,               /* xmlSecTransformFinalizeMethod finalize; */
    xmlSecTransformXPointerNodeRead,            /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    NULL,                                       /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    NULL,                                       /* xmlSecTransformSetKeyMethod setKey; */
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    NULL,                                       /* xmlSecTransformPushBinMethod pushBin; */
    NULL,                                       /* xmlSecTransformPopBinMethod popBin; */
    xmlSecTransformDefaultPushXml,              /* xmlSecTransformPushXmlMethod pushXml; */
    xmlSecTransformDefaultPopXml,               /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecTransformXPathExecute,                /* xmlSecTransformExecuteMethod execute; */

    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief Deprecated. Gets the legacy XPointer transform klass.
 * @details Deprecated. The legacy XPointer transform klass, registered under the pre-RFC 9231
 * (RFC 4051) identifier <http://www.w3.org/2001/04/xmldsig-more/xptr>. It behaves
 * identically to the XPointer transform (see xmlSecTransformXPointerGetKlass) and
 * exists for backward compatibility with documents that use the legacy identifier.
 * @return legacy XPointer transform klass.
 */
xmlSecTransformId
xmlSecTransformXPointerLegacyGetKlass(void) {
    return(&xmlSecTransformXPointerLegacyKlass);
}

/**
 * @brief Sets the XPointer expression for a transform.
 * @details Sets the XPointer expression for an XPointer @p transform.
 * @param transform the pointer to XPointer transform.
 * @param expr the XPointer expression.
 * @param nodeSetType the type of evaluated XPointer expression.
 * @param hereNode the pointer to "here" node.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformXPointerSetExpr(xmlSecTransformPtr transform, const xmlChar* expr,
                            xmlSecNodeSetType  nodeSetType, xmlNodePtr hereNode) {
    xmlSecPtrListPtr dataList;
    xmlSecXPathDataPtr data;
    int ret;

    xmlSecAssert2(xmlSecTransformXPointerCheckId(transform), -1);
    xmlSecAssert2(transform->hereNode == NULL, -1);
    xmlSecAssert2(expr != NULL, -1);
    xmlSecAssert2(hereNode != NULL, -1);

    dataList = xmlSecXPathGetCtx(transform);
    xmlSecAssert2(xmlSecPtrListCheckId(dataList, xmlSecXPathDataListId), -1);
    xmlSecAssert2(xmlSecPtrListGetSize(dataList) == 0, -1);

    data = xmlSecXPathDataCreate(xmlSecXPathDataTypeXPointer);
    if(data == NULL) {
        xmlSecInternalError("xmlSecXPathDataCreate", xmlSecTransformGetName(transform));
        return(-1);
    }

    ret = xmlSecXPathDataRegisterNamespaces(data, hereNode);
    if(ret < 0) {
        xmlSecInternalError("xmlSecXPathDataRegisterNamespaces", xmlSecTransformGetName(transform));
        xmlSecXPathDataDestroy(data);
        return(-1);
    }

    ret = xmlSecXPathDataSetExpr(data, expr);
    if(ret < 0) {
        xmlSecInternalError("xmlSecXPathDataSetExpr", xmlSecTransformGetName(transform));
        xmlSecXPathDataDestroy(data);
        return(-1);
    }

    /* append it to the list */
    ret = xmlSecPtrListAdd(dataList, data);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListAdd", xmlSecTransformGetName(transform));
        xmlSecXPathDataDestroy(data);
        return(-1);
    }

    /* set correct node set type and operation */
    data->nodeSetOp     = xmlSecNodeSetIntersection;
    data->nodeSetType   = nodeSetType;

    /* set the "here" node only after all fallible operations succeeded,
     * so a failed call leaves the transform unmodified */
    transform->hereNode = hereNode;

    return(0);
}

static int
xmlSecTransformXPointerNodeRead(xmlSecTransformPtr transform, xmlNodePtr node, xmlSecTransformCtxPtr transformCtx) {
    xmlSecPtrListPtr dataList;
    xmlSecXPathDataPtr data;
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(xmlSecTransformXPointerCheckId(transform), -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    dataList = xmlSecXPathGetCtx(transform);
    xmlSecAssert2(xmlSecPtrListCheckId(dataList, xmlSecXPathDataListId), -1);
    xmlSecAssert2(xmlSecPtrListGetSize(dataList) == 0, -1);

    /* there is only one required node; accept the <XPointer> child element in both
     * the current and the legacy (RFC 4051) namespaces */
    cur = xmlSecGetNextElementNode(node->children);
    if((cur == NULL) ||
       (!xmlSecCheckNodeName(cur, xmlSecNodeXPointer, xmlSecXPointerNs) &&
        !xmlSecCheckNodeName(cur, xmlSecNodeXPointer, xmlSecXPointerLegacyNs))
    ) {
        xmlSecInvalidNodeError(cur, xmlSecNodeXPointer, xmlSecTransformGetName(transform));
        return(-1);
    }

    /* read information from the node */
    data = xmlSecXPathDataCreate(xmlSecXPathDataTypeXPointer);
    if(data == NULL) {
        xmlSecInternalError("xmlSecXPathDataCreate", xmlSecTransformGetName(transform));
        return(-1);
    }

    ret = xmlSecXPathDataNodeRead(data, cur);
    if(ret < 0) {
        xmlSecInternalError("xmlSecXPathDataNodeRead", xmlSecTransformGetName(transform));
        xmlSecXPathDataDestroy(data);
        return(-1);
    }

    /* append it to the list */
    ret = xmlSecPtrListAdd(dataList, data);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListAdd", xmlSecTransformGetName(transform));
        xmlSecXPathDataDestroy(data);
        return(-1);
    }


    /* set correct node set operation */
    data->nodeSetOp     = xmlSecNodeSetIntersection;

    /* defensive check: ensure defaults are correct */
    xmlSecAssert2(data->nodeSetType == xmlSecNodeSetTree, -1);

    /* check that we have nothing else */
    cur = xmlSecGetNextElementNode(cur->next);
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, xmlSecTransformGetName(transform));
        return(-1);
    }
    return(0);
}


/******************************************************************************
 *
 * Visa3DHack transform
 *
 * xmlSecTransform + xmlChar* (pointer to ID)
 *
 *****************************************************************************/
XMLSEC_TRANSFORM_DECLARE(Visa3DHack, xmlChar*)
#define xmlSecVisa3DHackSize XMLSEC_TRANSFORM_SIZE(Visa3DHack)

#define xmlSecTransformVisa3DHackCheckId(transform) \
    (xmlSecTransformCheckId((transform), xmlSecTransformVisa3DHackId))

static int              xmlSecTransformVisa3DHackInitialize     (xmlSecTransformPtr transform);
static void             xmlSecTransformVisa3DHackFinalize       (xmlSecTransformPtr transform);
static int              xmlSecTransformVisa3DHackExecute        (xmlSecTransformPtr transform,
                                                                 int last,
                                                                 xmlSecTransformCtxPtr transformCtx);

static xmlSecTransformKlass xmlSecTransformVisa3DHackKlass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecVisa3DHackSize,                       /* xmlSecSize objSize */

    BAD_CAST "Visa3DHackTransform",             /* const xmlChar* name; */
    NULL,                                       /* const xmlChar* href; */
    xmlSecTransformUsageDSigTransform,          /* xmlSecTransformUsage usage; */

    xmlSecTransformVisa3DHackInitialize,        /* xmlSecTransformInitializeMethod initialize; */
    xmlSecTransformVisa3DHackFinalize,          /* xmlSecTransformFinalizeMethod finalize; */
    NULL,                                       /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    NULL,                                       /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    NULL,                                       /* xmlSecTransformSetKeyMethod setKey; */
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    NULL,                                       /* xmlSecTransformPushBinMethod pushBin; */
    NULL,                                       /* xmlSecTransformPopBinMethod popBin; */
    xmlSecTransformDefaultPushXml,              /* xmlSecTransformPushXmlMethod pushXml; */
    xmlSecTransformDefaultPopXml,               /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecTransformVisa3DHackExecute,           /* xmlSecTransformExecuteMethod execute; */

    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief Gets the Visa3DHack transform klass.
 * @details The Visa3DHack transform klass. The only reason why we need this
 * is the Visa3D protocol. It doesn't follow XML/XPointer/XMLDSig specs and allows
 * invalid XPointer expressions in the URI attribute. Since we couldn't evaluate
 * such expressions through the XPath/XPointer engine, we need to have this hack here.
 * @return Visa3DHack transform klass.
 */
xmlSecTransformId
xmlSecTransformVisa3DHackGetKlass(void) {
    return(&xmlSecTransformVisa3DHackKlass);
}

/**
 * @brief Sets the ID value for a Visa3DHack @p transform.
 * @param transform the pointer to Visa3DHack transform.
 * @param id the ID value.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformVisa3DHackSetID(xmlSecTransformPtr transform, const xmlChar* id) {
    xmlChar** idPtr;

    xmlSecAssert2(xmlSecTransformCheckId(transform, xmlSecTransformVisa3DHackId), -1);
    xmlSecAssert2(id != NULL, -1);

    idPtr = xmlSecVisa3DHackGetCtx(transform);
    xmlSecAssert2(idPtr != NULL, -1);
    xmlSecAssert2((*idPtr) == NULL, -1);

    (*idPtr) = xmlStrdup(id);
    if((*idPtr) == NULL) {
        xmlSecStrdupError(id, xmlSecTransformGetName(transform));
        return(-1);
    }

    return(0);
}

static int
xmlSecTransformVisa3DHackInitialize(xmlSecTransformPtr transform) {
    xmlSecAssert2(xmlSecTransformVisa3DHackCheckId(transform), -1);

    return(0);
}

static void
xmlSecTransformVisa3DHackFinalize(xmlSecTransformPtr transform) {
    xmlChar** idPtr;

    xmlSecAssert(xmlSecTransformVisa3DHackCheckId(transform));

    idPtr = xmlSecVisa3DHackGetCtx(transform);
    xmlSecAssert(idPtr != NULL);

    if((*idPtr) != NULL) {
        xmlFree((*idPtr));
    }
    (*idPtr) = NULL;
}

static int
xmlSecTransformVisa3DHackExecute(
    xmlSecTransformPtr transform, int last,
    xmlSecTransformCtxPtr transformCtx
) {
    xmlChar** idPtr;
    xmlDocPtr doc;
    xmlAttrPtr attr;
    xmlNodeSetPtr nodeSet;

    xmlSecAssert2(xmlSecTransformVisa3DHackCheckId(transform), -1);
    xmlSecAssert2(transform->outNodes == NULL, -1);
    xmlSecAssert2(last != 0, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    idPtr = xmlSecVisa3DHackGetCtx(transform);
    xmlSecAssert2(idPtr != NULL, -1);
    xmlSecAssert2((*idPtr) != NULL, -1);

    /* if there are no input nodes we must have a "here" node to get the
     * document from (in the normal flow inNodes is always set) */
    if(transform->inNodes == NULL) {
        xmlSecAssert2(transform->hereNode != NULL, -1);
    }

    doc = (transform->inNodes != NULL) ? transform->inNodes->doc : transform->hereNode->doc;
    xmlSecAssert2(doc != NULL, -1);

    /* streaming parsers are not supported, no need to worry about the sentinel value (xmlAttrPtr)doc */
    attr = xmlGetID(doc, (*idPtr));
    if((attr == NULL) || (attr->parent == NULL)) {
        /* xmlGetID() returns NULL when the ID is not registered in the document
         * (the common case), so report a missing ID rather than an XML API failure */
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_NODE, xmlSecTransformGetName(transform),
            "id=\"%s\" not found in the document", xmlSecErrorsSafeString(*idPtr));
        return(-1);
    }

    nodeSet = xmlXPathNodeSetCreate(attr->parent);
    if(nodeSet == NULL) {
        xmlSecXmlError2("xmlXPathNodeSetCreate", xmlSecTransformGetName(transform),
            "id=\"%s\"", xmlSecErrorsSafeString(*idPtr));
        return(-1);
    }

    /* Visa 3D hack: create the output node set as a tree without comments to match Visa's buggy
     * behavior */
    transform->outNodes = xmlSecNodeSetCreate(doc, nodeSet, xmlSecNodeSetTreeWithoutComments);
    if(transform->outNodes == NULL) {
        xmlSecInternalError("xmlSecNodeSetCreate", xmlSecTransformGetName(transform));
        xmlXPathFreeNodeSet(nodeSet);
        return(-1);
    }
    return(0);
}
