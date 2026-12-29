/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_transforms
 * @brief Relationship transform implementation.
 */
#include "globals.h"

#include <stdlib.h>
#include <string.h>

#include <libxml/tree.h>
#include <libxml/hash.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/list.h>
#include <xmlsec/transforms.h>
#include <xmlsec/errors.h>
#include <xmlsec/private.h>

#include "cast_helpers.h"

/* The standard XML namespace (http://www.w3.org/XML/1998/namespace); not related
 * to the Relationships namespace. Only used to validate the built-in "xml" prefix
 * in xmlSecTransformRelationshipIsOutputAttr(). */
#define xmlSecRelationshipXmlNs         BAD_CAST "http://www.w3.org/XML/1998/namespace"


/******************************************************************************
 *
 * XML Relationship transform
 *
 *  * [Relationship transform](http://standards.iso.org/ittf/PubliclyAvailableStandards/c061796_ISO_IEC_29500-2_2012.zip)
 *
 * The relationships transform takes the XML document from the Relationships part and converts
 * it to another XML document.
 *
 * The package implementer might create relationships XML that contains content from several namespaces,
 * along with versioning instructions as defined in Part 3, “Markup Compatibility and Extensibility”. [O6.11]
 *
 * The relationships transform algorithm is as follows:
 *
 * Step 1: Process versioning instructions
 *   1. The package implementer shall process the versioning instructions, considering that the only
 *   known namespace is the Relationships namespace.
 *   2. The package implementer shall remove all ignorable content, ignoring preservation attributes.
 *   3. The package implementer shall remove all versioning instructions.
 *
 * Step 2: Sort and filter relationships
 *   1. The package implementer shall remove all namespace declarations except the Relationships
 *   namespace declaration.
 *   2. The package implementer shall remove the Relationships namespace prefix, if it is present.
 *   3. The package implementer shall sort relationship elements by Id value in lexicographical
 *   order, considering Id values as case-sensitive Unicode strings.
 *   4. The package implementer shall remove all Relationship elements that do not have either an Id
 *   value that matches any SourceId value or a Type value that matches any SourceType value, among
 *   the SourceId and SourceType values specified in the transform definition. Producers and consumers
 *   shall compare values as case-sensitive Unicode strings. [M6.27] The resulting XML document holds
 *   all Relationship elements that either have an Id value that matches a SourceId value or a Type value
 *   that matches a SourceType value specified in the transform definition.
 *
 * Step 3: Prepare for canonicalization
 *   1. The package implementer shall remove all characters between the Relationships start tag and
 *   the first Relationship start tag.
 *   2. The package implementer shall remove any contents of the Relationship element.
 *   3. The package implementer shall remove all characters between the last Relationship end tag and
 *   the Relationships end tag.
 *   4. If there are no Relationship elements, the package implementer shall remove all characters
 *   between the Relationships start tag and the Relationships end tag.
 *   5. The package implementer shall remove comments from the Relationships XML content.
 *   6. The package implementer shall add a TargetMode attribute with its default value, if this
 *   optional attribute is missing from the Relationship element.
 *   7. The package implementer can generate Relationship elements as start-tag/end-tag pairs with
 *   empty content, or as empty elements. A canonicalization transform, applied immediately after the
 *   Relationships Transform, converts all XML elements into start-tag/end-tag pairs.
 *
 *
 *   IMPLEMENTATION NOTES (https://github.com/lsh123/xmlsec/pull/24):
 *
 *   * We don't simply manipulate the XML tree, but do an XML tree -> output bytes transformation,
 *     because we never write characters inside XML elements, we implicitly remove all character
 *     contents, as required by step 3, points 1-4. It also simplifies the processing: realistically
 *     the input of the transformation is always a document that conforms to the OOXML
 *     relationships XML schema, so in practice it'll never happen that the input document has e.g.
 *     characters, as the schema requires that the document has only XML elements and attributes,
 *     but no characters.
 *
 *   * Step 1 says that versioning instructions are processed with only the Relationships namespace
 *     treated as known. In non-legacy mode we therefore serialize only elements in the Relationships
 *     namespace plus unprefixed or built-in xml:* attributes; MCE attributes/elements and other
 *     foreign-namespaced content are omitted from the canonical output.
 *
 *   * Step 2, point 4 talks about a SourceType value, but given that neither Microsoft Office nor LibreOffice
 *     writes that theoretical attribute, the implementation doesn't handle it. If such an input is ever
 *     encountered in the real world, support for it can be added easily. The current implementation was
 *     deliberately kept free of details that don't seem to be used in practice.
 *
 * Relationships Transform
 *
 * xmlSecTransform + xmlSecRelationshipCtx
 *
 *****************************************************************************/
typedef struct _xmlSecRelationshipCtx           xmlSecRelationshipCtx,
                                                *xmlSecRelationshipCtxPtr;
struct _xmlSecRelationshipCtx {
    xmlSecPtrListPtr sourceIdList;
};

XMLSEC_TRANSFORM_DECLARE(Relationship, xmlSecRelationshipCtx)
#define xmlSecRelationshipSize XMLSEC_TRANSFORM_SIZE(Relationship)

static int              xmlSecRelationshipInitialize      (xmlSecTransformPtr transform);
static void             xmlSecRelationshipFinalize        (xmlSecTransformPtr transform);
static int              xmlSecTransformRelationshipPopBin (xmlSecTransformPtr transform,
                                                           xmlSecByte* data,
                                                           xmlSecSize maxDataSize,
                                                           xmlSecSize* dataSize,
                                                           xmlSecTransformCtxPtr transformCtx);
static int              xmlSecTransformRelationshipPushXml(xmlSecTransformPtr transform,
                                                           xmlSecNodeSetPtr nodes,
                                                           xmlSecTransformCtxPtr transformCtx);
static int              xmlSecRelationshipReadNode        (xmlSecTransformPtr transform,
                                                           xmlNodePtr node,
                                                           xmlSecTransformCtxPtr transformCtx);

static int              xmlSecTransformRelationshipProcessElementNode(xmlSecTransformPtr transform,
                                                            xmlOutputBufferPtr buf,
                                                            xmlNodePtr cur,
                                                            unsigned int depth,
                                                            xmlSecTransformCtxPtr transformCtx);


static xmlSecTransformKlass xmlSecRelationshipKlass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecRelationshipSize,                     /* xmlSecSize objSize */

    xmlSecNameRelationship,                     /* const xmlChar* name; */
    xmlSecHrefRelationship,                     /* const xmlChar* href; */
    xmlSecTransformUsageDSigTransform,          /* xmlSecTransformUsage usage; */

    xmlSecRelationshipInitialize,               /* xmlSecTransformInitializeMethod initialize; */
    xmlSecRelationshipFinalize,                 /* xmlSecTransformFinalizeMethod finalize; */
    xmlSecRelationshipReadNode,                 /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    NULL,                                       /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    NULL,                                       /* xmlSecTransformSetKeyMethod setKey; */
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    NULL,                                       /* xmlSecTransformPushBinMethod pushBin; */
    xmlSecTransformRelationshipPopBin,          /* xmlSecTransformPopBinMethod popBin; */
    xmlSecTransformRelationshipPushXml,         /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */
    NULL,                                       /* xmlSecTransformExecuteMethod execute; */

    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief Gets the Relationship transform klass.
 *
 * @return Relationship transform klass.
 */
xmlSecTransformId
xmlSecTransformRelationshipGetKlass(void) {
    return(&xmlSecRelationshipKlass);
}

static int
xmlSecRelationshipInitialize(xmlSecTransformPtr transform) {
    xmlSecRelationshipCtxPtr ctx;

    xmlSecAssert2(xmlSecTransformCheckId(transform, xmlSecTransformRelationshipId), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecRelationshipSize), -1);

    ctx = xmlSecRelationshipGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    /* initialize context */
    memset(ctx, 0, sizeof(xmlSecRelationshipCtx));

    ctx->sourceIdList = xmlSecPtrListCreate(xmlSecStringListId);
    if(ctx->sourceIdList == NULL) {
        xmlSecInternalError("xmlSecPtrListCreate",
                            xmlSecTransformGetName(transform));
        return(-1);
    }
    return(0);
}

static void
xmlSecRelationshipFinalize(xmlSecTransformPtr transform) {
    xmlSecRelationshipCtxPtr ctx;

    xmlSecAssert(xmlSecTransformCheckId(transform, xmlSecTransformRelationshipId));
    xmlSecAssert(xmlSecTransformCheckSize(transform, xmlSecRelationshipSize));

    ctx = xmlSecRelationshipGetCtx(transform);
    xmlSecAssert(ctx != NULL);

    if(ctx->sourceIdList != NULL) {
        xmlSecPtrListDestroy(ctx->sourceIdList);
    }

    memset(ctx, 0, sizeof(xmlSecRelationshipCtx));
}

/* returns 1 if the transform is in legacy mode, 0 otherwise */
static inline int
xmlSecTransformRelationshipIsLegacy(xmlSecTransformCtxPtr transformCtx) {
    if(transformCtx == NULL) {
        return(0);
    }
    if((transformCtx->flags & XMLSEC_TRANSFORMCTX_FLAGS_RELATIONSHIP_LEGACY) == 0) {
        return(0);
    }
    return(1);
}

/*
 * Finds the attribute that drives the SourceId processing (the Id attribute of a
 * Relationship element or the SourceId attribute of a RelationshipReference
 * element), or NULL if there is no such attribute.
 *
 * Per ECMA-376 these attributes are unprefixed, while the xmlGetProp() and
 * xmlHasProp() helpers match by local name and ignore the namespace: a foreign
 * namespaced attribute (e.g. foo:Id) would drive the filtering and sorting while
 * the serializer only emits the unprefixed attribute (or drops the foreign one),
 * so the selected element could disagree with the serialized "Id" value. To keep
 * the selection consistent with the serialized output, in non-legacy mode we
 * accept an unprefixed attribute first, then the first attribute bound to the
 * Relationships namespace (the serializer treats those as the same attribute as
 * the unprefixed one, see step 2, point 2), and ignore attributes bound to any
 * other namespace.
 *
 * Note: a Relationships-namespace attribute is accepted here regardless of
 * whether it carries a prefix, while the serializer's generic branch
 * (xmlSecTransformRelationshipProcessElementNode()) requires a prefix and
 * drops a prefix-less attribute bound to the Relationships namespace via
 * xmlSecTransformRelationshipIsOutputAttr() (the TargetMode branch,
 * conversely, serializes such an attribute unprefixed). For parser-produced
 * documents this asymmetry is unreachable because libxml2 leaves unprefixed
 * attributes with ns == NULL; it can only arise in a programmatically built
 * tree, where an element could then be selected or sorted by an Id value
 * that never reaches the output. The check is kept as is, in the same
 * defensive class as the xml: prefix checks in
 * xmlSecTransformRelationshipIsOutputAttr().
 *
 * Legacy mode (XMLSEC_TRANSFORMCTX_FLAGS_RELATIONSHIP_LEGACY): restore the old
 * behavior of matching by local name only, regardless of the namespace, for
 * backward compatibility with documents processed by older xmlsec versions.
 */
static xmlAttrPtr
xmlSecTransformRelationshipFindAttr(xmlNodePtr node, const xmlChar* name, xmlSecTransformCtxPtr transformCtx) {
    xmlAttrPtr attr;
    xmlAttrPtr relNsAttr = NULL;

    xmlSecAssert2(node != NULL, NULL);
    xmlSecAssert2(name != NULL, NULL);

    /* only element nodes have properties */
    if(node->type != XML_ELEMENT_NODE) {
        return(NULL);
    }

    if((transformCtx != NULL) && (xmlSecTransformRelationshipIsLegacy(transformCtx))) {
        return(xmlHasProp(node, name));
    }

    for(attr = node->properties; attr != NULL; attr = attr->next) {
        if(xmlStrcmp(attr->name, name) != 0) {
            continue;
        }
        if(attr->ns == NULL) {
            return(attr);
        }
        if((relNsAttr == NULL) && (attr->ns->href != NULL) && (xmlStrcmp(attr->ns->href, xmlSecRelationshipsNs) == 0)) {
            relNsAttr = attr;
        }
    }

    return(relNsAttr);
}

/*
 * Reads the (entity-substituted) value of an attribute found by
 * xmlSecTransformRelationshipFindAttr() (which applies namespace-aware
 * selection rules, unlike xmlGetProp()). Unlike xmlGetProp() on libxml2
 * < 2.13.0, which silently falls back to an empty string when the value
 * read fails, this function returns NULL on a read failure, letting
 * callers distinguish a failed read from an absent attribute; on success
 * it returns at least the empty string, so that a value-less attribute
 * counts as an empty Id/SourceId rather than as a missing attribute
 * (xmlGetProp() likewise returns the empty string for an attribute
 * without child nodes).
 */
static xmlChar*
xmlSecTransformRelationshipGetAttrValue(xmlAttrPtr attr) {
    xmlChar* value;

    xmlSecAssert2(attr != NULL, NULL);

    /* legacy mode (xmlHasProp()) may return a DTD attribute declaration
     * for an attribute supplied only by an ATTLIST default: it has no
     * children, and its value is the declaration's default value */
    if(attr->type == XML_ATTRIBUTE_DECL) {
        const xmlChar* defaultValue = ((xmlAttributePtr)attr)->defaultValue;

        return(xmlStrdup(defaultValue != NULL ? defaultValue : BAD_CAST ""));
    }
    if(attr->children != NULL) {
        value = xmlNodeListGetString(attr->doc, attr->children, 1);
        if(value == NULL) {
            xmlSecInternalError("xmlNodeListGetString", NULL);
            return(NULL);
        }
        return(value);
    }
    return(xmlStrdup(BAD_CAST ""));
}

static int
xmlSecRelationshipReadNode(xmlSecTransformPtr transform, xmlNodePtr node, xmlSecTransformCtxPtr transformCtx) {
    xmlSecRelationshipCtxPtr ctx;
    xmlNodePtr cur;
    xmlAttrPtr attr;
    xmlChar* sourceId;
    int ret;

    xmlSecAssert2(xmlSecTransformCheckId(transform, xmlSecTransformRelationshipId), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecRelationshipSize), -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    /* Collect list of source ids from all RelationshipReference nodes */
    ctx = xmlSecRelationshipGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    for(cur = node->children; cur != NULL; cur = cur->next) {
        /* we only care about RelationshipReference nodes */
        if(!xmlSecCheckNodeName(cur, xmlSecNodeRelationshipReference, xmlSecRelationshipReferenceNs)) {
            continue;
        }

        /* which MUST have an unprefixed SourceId attribute (see
         * xmlSecTransformRelationshipFindAttr()). Checking for presence first
         * lets us report the correct error: reading the value afterwards can
         * only fail on an out-of-memory condition. */
        attr = xmlSecTransformRelationshipFindAttr(cur, xmlSecRelationshipAttrSourceId, transformCtx);
        if(attr == NULL) {
            xmlSecInvalidNodeAttributeError(cur, xmlSecRelationshipAttrSourceId,
                xmlSecTransformGetName(transform), "missing");
            return(-1);
        }

        /* Every Relationship element of the document being transformed is looked
         * up (linearly) in the SourceId list, so an attacker who controls the
         * transform definition could force excessive processing by requesting a
         * huge number of RelationshipReference elements. Each accepted element
         * contributes exactly one SourceId to the list, so capping the list also
         * caps their number; the reported value is the size the list would reach
         * by the append we are about to do. */
        if(xmlSecPtrListGetSize(ctx->sourceIdList) + 1 > XMLSEC_RELATIONSHIP_MAX_SOURCE_IDS) {
            xmlSecInvalidSizeMoreThanError("SourceId values",
                xmlSecPtrListGetSize(ctx->sourceIdList) + 1, XMLSEC_RELATIONSHIP_MAX_SOURCE_IDS,
                xmlSecTransformGetName(transform));
            return(-1);
        }
        sourceId = xmlSecTransformRelationshipGetAttrValue(attr);
        if(sourceId == NULL) {
            xmlSecInternalError("xmlSecTransformRelationshipGetAttrValue",
                                xmlSecTransformGetName(transform));
            return(-1);
        }

        /* add it to the list */
        ret = xmlSecPtrListAdd(ctx->sourceIdList, sourceId);
        if(ret < 0) {
            xmlSecInternalError("xmlSecPtrListAdd", xmlSecTransformGetName(transform));
            xmlFree(sourceId);
            return(-1);
        }
    }

    /* done */
    return(0);
}

/*
 * An item of the list used to collect Relationship elements before sorting:
 * the element itself plus the (cached) value of its Id attribute. Caching the
 * Id value avoids re-reading (and re-allocating) the attribute on every
 * comparison while the list is being sorted.
 */
typedef struct _xmlSecRelationshipListItem      xmlSecRelationshipListItem,
                                                *xmlSecRelationshipListItemPtr;
struct _xmlSecRelationshipListItem {
    xmlNodePtr                  node;  /**< the Relationship element. */
    xmlChar*                    id;  /**< the cached value of the Id attribute (NULL if the element has no Id or it cannot be read). */
    xmlSecSize                  index;  /**< the position of the element in the collected list (document order), used as a sort tie-break. */
};

static void             xmlSecRelationshipListItemDestroy     (xmlSecPtr item);

static xmlSecPtrListKlass xmlSecRelationshipListItemKlass = {
    BAD_CAST "relationship-list-items",
    NULL,                                       /* xmlSecPtrDuplicateItemMethod duplicateItem; */
    xmlSecRelationshipListItemDestroy,          /* xmlSecPtrDestroyItemMethod destroyItem; */
    NULL,                                       /* xmlSecPtrDebugDumpItemMethod debugDumpItem; */
    NULL,                                       /* xmlSecPtrDebugDumpItemMethod debugXmlDumpItem; */
};

/**
 * @brief Creates a new list item for @p node.
 * @details The Id attribute of @p node is read once and cached in the new
 * item. Caller is responsible for freeing the returned item by calling
 * #xmlSecRelationshipListItemDestroy function, unless the item gets added to
 * a list created with xmlSecRelationshipListItemKlass: in that case the list
 * owns the item and destroys it when the list is finalized or emptied.
 * @param node the pointer to the Relationship element.
 * @param index the position of @p node in the collected list (document order, used as a sort tie-break).
 * @param transformCtx the transform's chain processing context (may be NULL); used
 *        for reading @p node's Id attribute (the legacy relationship processing mode
 *        matches the attribute by name only, ignoring the namespace).
 * @return pointer to the newly allocated item or NULL if an error occurs.
 */
static xmlSecRelationshipListItemPtr
xmlSecRelationshipListItemCreate(xmlNodePtr node, xmlSecSize index, xmlSecTransformCtxPtr transformCtx) {
    xmlSecRelationshipListItemPtr item;
    xmlAttrPtr attr;

    xmlSecAssert2(node != NULL, NULL);

    item = (xmlSecRelationshipListItemPtr)xmlMalloc(sizeof(xmlSecRelationshipListItem));
    if(item == NULL) {
        xmlSecMallocError(sizeof(xmlSecRelationshipListItem), NULL);
        return(NULL);
    }

    item->node = node;
    item->index = index;
    item->id = NULL;

    /*
     * The Id attribute is looked up with the same namespace rules the
     * serializer applies (see xmlSecTransformRelationshipFindAttr()); a
     * missing attribute leaves the item with no cached Id (the element is
     * dropped later by xmlSecTransformRelationshipProcessNode, which
     * silently skips nodes without a usable Id). A present attribute can
     * only fail to produce a value on a read failure, which is a real
     * error and fails item creation.
     */
    attr = xmlSecTransformRelationshipFindAttr(node, xmlSecRelationshipAttrId, transformCtx);
    if(attr != NULL) {
        item->id = xmlSecTransformRelationshipGetAttrValue(attr);
        if(item->id == NULL) {
            xmlSecInternalError("xmlSecTransformRelationshipGetAttrValue", NULL);
            xmlFree(item);
            return(NULL);
        }
    }
    return(item);
}

static void
xmlSecRelationshipListItemDestroy(xmlSecPtr item) {
    xmlSecRelationshipListItemPtr listItem = (xmlSecRelationshipListItemPtr)item;

    xmlSecAssert(item != NULL);

    if(listItem->id != NULL) {
        xmlFree(listItem->id);
    }
    xmlFree(listItem);
}

/*
 * Compares two list items by their cached Id value in lexicographical order
 * (case-sensitive). Items without an Id value sort before items that have
 * one; items that compare equal (both lacking an Id, or - invalid per ECMA-376,
 * but not validated here - sharing the same Id value) are ordered by their
 * original document position. The tie-break matters because
 * xmlSecPtrListSort() is an unstable heap sort: without it, equal-key items
 * would serialize in an implementation-dependent order and could produce a
 * digest that diverges from other conformant implementations. With the
 * tie-break the comparator is a strict total order.
 */
static int
xmlSecTransformRelationshipCompareItems(xmlSecPtr item1, xmlSecPtr item2) {
    const xmlSecRelationshipListItem* listItem1 = (const xmlSecRelationshipListItem*)item1;
    const xmlSecRelationshipListItem* listItem2 = (const xmlSecRelationshipListItem*)item2;
    int ret;

    if((listItem1->id == NULL) && (listItem2->id == NULL)) {
        ret = 0;
    } else if(listItem1->id == NULL) {
        ret = -1;
    } else if(listItem2->id == NULL) {
        ret = 1;
    } else {
        ret = xmlStrcmp(listItem1->id, listItem2->id);
    }

    if(ret == 0) {
        /* keep the original document order for equal keys (stable sort) */
        if(listItem1->index < listItem2->index) {
            ret = -1;
        } else if(listItem1->index > listItem2->index) {
            ret = 1;
        }
    }
    return(ret);
}


/*
 * Looks up @p id in the SourceId list. Returns 1 if the id is found, 0 if it
 * is not found, and a negative value on an internal error; the only caller
 * (#xmlSecTransformRelationshipProcessNode) treats any value other than 1 as
 * "not found", so an error never includes a node in the output.
 */
static int
xmlSecRelationshipCtxFindSourceId(xmlSecRelationshipCtxPtr ctx, const xmlChar* id) {
    xmlSecSize ii, size;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(id != NULL, -1);

    size = xmlSecPtrListGetSize(ctx->sourceIdList);
    for(ii = 0; ii < size; ++ii) {
        if(xmlStrcmp((xmlChar *)xmlSecPtrListGetItem(ctx->sourceIdList, ii), id) == 0) {
            return(1);
        }
    }

    return(0);
}

static int
xmlSecTransformRelationshipIsOutputElement(xmlNodePtr cur) {
    xmlSecAssert2(cur != NULL, 0);

    return(xmlStrEqual(xmlSecGetNodeNsHref(cur), xmlSecRelationshipsNs));
}

static int
xmlSecTransformRelationshipIsOutputAttr(xmlAttrPtr attr) {
    xmlSecAssert2(attr != NULL, 0);

    /* Unprefixed attributes and the built-in xml:* attributes (the predefined
     * "xml" prefix bound to the XML namespace) are serialized as is; an
     * attribute in the XML namespace bound to any other prefix is dropped,
     * like other foreign-namespaced content, since the output never declares
     * such a prefix.
     *
     * Note: current version of LibXML2 rejects the non-xml prefixes for the XML namespace
     * and this check is defensive protection in case LibXML2 behavior changes. */
    return((attr->ns == NULL) ||
           ((attr->ns->prefix != NULL) &&
            (xmlStrcmp(attr->ns->prefix, BAD_CAST "xml") == 0) &&
            (attr->ns->href != NULL) &&
            (xmlStrcmp(attr->ns->href, xmlSecRelationshipXmlNs) == 0)));
}

/*
 * Step 1 processes versioning instructions with only the Relationships namespace
 * treated as known, so in non-legacy mode we drop any element outside that
 * namespace before serialization. Step 2, point 4 then filters surviving
 * Relationship elements by SourceId.
 */
static int
xmlSecTransformRelationshipProcessNode(xmlSecTransformPtr transform, xmlOutputBufferPtr buf, xmlNodePtr cur, unsigned int depth, xmlSecTransformCtxPtr transformCtx) {
    xmlSecRelationshipCtxPtr ctx;
    int ret;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(cur != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecRelationshipGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    if((!xmlSecTransformRelationshipIsLegacy(transformCtx)) && !xmlSecTransformRelationshipIsOutputElement(cur)) {
        return(0);
    }

    if(xmlSecCheckNodeName(cur, xmlSecNodeRelationship, xmlSecRelationshipsNs)) {
        xmlAttrPtr attr = xmlSecTransformRelationshipFindAttr(cur, xmlSecRelationshipAttrId, transformCtx);
        xmlChar* id;

        if(attr == NULL) {
            /* No Id attribute (matching the xmlGetProp() behavior this
             * replaces): per step 2, point 4 the node is dropped instead of
             * failing the transform. */
            return(0);
        }

        id = xmlSecTransformRelationshipGetAttrValue(attr);
        if(id == NULL) {
            xmlSecInternalError("xmlSecTransformRelationshipGetAttrValue", xmlSecTransformGetName(transform));
            return(-1);
        }

        ret = xmlSecRelationshipCtxFindSourceId(ctx, id);
        xmlFree(id);

        if(ret != 1) {
            /* Id is not in the sourceId list (ret == 0) or the lookup failed
             * (ret < 0, an internal error only possible on broken state):
             * skip this node either way, so an error is never mistaken for
             * a match. */
            return(0);
        }
    }

    ret = xmlSecTransformRelationshipProcessElementNode(transform, buf, cur, depth, transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformRelationshipProcessElementNode", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* done */
    return(0);
}

/*
 * This is step 2, point 3: sort elements by Id: non-Relationship elements are written
 * to the output immediately, in their document order, while Relationship elements are
 * collected in a list, sorted in place, and written in the sorted order after the
 * first pass.
 */
static int
xmlSecTransformRelationshipProcessNodeList(xmlSecTransformPtr transform, xmlOutputBufferPtr buf, xmlNodePtr cur, unsigned int depth, xmlSecTransformCtxPtr transformCtx) {
    xmlSecPtrListPtr list;
    xmlSecSize ii;
    int ret;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(cur != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    /* check depth */
    if((transformCtx->maxDepth > 0) && (depth > transformCtx->maxDepth)) {
        xmlSecInternalError2("xmlSecTransformRelationshipProcessNodeList", NULL,
            "recursion level exceeded: level=%u", depth);
        return(-1);
    }

    list = xmlSecPtrListCreate(&xmlSecRelationshipListItemKlass);
    if(list == NULL) {
        xmlSecInternalError("xmlSecPtrListCreate", xmlSecTransformGetName(transform));
        return(-1);
    }

    for(; cur; cur = cur->next) {
        /*
         * A DTD is not markup content: LibXML2 stores it as an xmlDtd whose fields at
         * the xmlNode offsets the serializer reads (eg ns, nsDef, properties) hold hash
         * table pointers, and its children are declaration nodes with yet another
         * layout. Serializing or walking into it reads from invalid addresses (crash)
         * or emits spurious elements that make the output non-well-formed. Skip it in
         * both modes.
         */
        if(cur->type == XML_DTD_NODE) {
            continue;
        }

        /*
         * Step 3: remove all characters (text nodes) and comments from the Relationships
         * XML content. Only element nodes are serialized; text/comment/PI nodes are skipped
         * so they are not written out as spurious <text>/<comment> elements.
         *
         * Legacy mode (XMLSEC_TRANSFORMCTX_FLAGS_RELATIONSHIP_LEGACY): restore the old
         * behaviour and serialize non-element nodes as well. Nodes without a name (eg
         * CDATA sections) cannot be serialized as elements, so they are skipped even in
         * legacy mode.
         */
        if((cur->type != XML_ELEMENT_NODE) &&
           ((!xmlSecTransformRelationshipIsLegacy(transformCtx)) || (cur->name == NULL))) {
            continue;
        }

        /*
         * Step 2: only Relationship elements in the Relationships namespace are sorted and
         * filtered. Match on name AND namespace so a foreign element that merely shares the
         * local name "Relationship" is not mistaken for a real relationship entry.
         */
        if(xmlSecCheckNodeName(cur, xmlSecNodeRelationship, xmlSecRelationshipsNs)) {
            xmlSecRelationshipListItemPtr item;

            /* the current list size is the position of the new item in the collected list (document order) */
            item = xmlSecRelationshipListItemCreate(cur, xmlSecPtrListGetSize(list), transformCtx);
            if(item == NULL) {
                xmlSecInternalError("xmlSecRelationshipListItemCreate", xmlSecTransformGetName(transform));
                xmlSecPtrListDestroy(list);
                return(-1);
            }
            ret = xmlSecPtrListAdd(list, (xmlSecPtr)item);
            if(ret < 0) {
                xmlSecInternalError("xmlSecPtrListAdd", xmlSecTransformGetName(transform));
                xmlSecRelationshipListItemDestroy((xmlSecPtr)item);
                xmlSecPtrListDestroy(list);
                return(-1);
            }
            /* item is now owned by the list */
        } else {
            ret = xmlSecTransformRelationshipProcessNode(transform, buf, cur, depth, transformCtx);
            if(ret < 0) {
                xmlSecInternalError("xmlSecTransformRelationshipProcessNode", xmlSecTransformGetName(transform));
                xmlSecPtrListDestroy(list);
                return(-1);
            }
        }
    }

    /* sort the collected elements by their cached Id value */
    ret = xmlSecPtrListSort(list, xmlSecTransformRelationshipCompareItems);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListSort", xmlSecTransformGetName(transform));
        xmlSecPtrListDestroy(list);
        return(-1);
    }

    for(ii = 0; ii < xmlSecPtrListGetSize(list); ++ii) {
        const xmlSecRelationshipListItem* listItem =
            (const xmlSecRelationshipListItem*)xmlSecPtrListGetItem(list, ii);

        ret = xmlSecTransformRelationshipProcessNode(transform, buf, listItem->node, depth, transformCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformRelationshipProcessNode", xmlSecTransformGetName(transform));
            xmlSecPtrListDestroy(list);
            return(-1);
        }
    }

    /* done */
    xmlSecPtrListDestroy(list);
    return(0);
}

/*
 * Writes an attribute value, escaping the XML special characters (&, <, >, ") and
 * the whitespace characters (TAB, LF, CR) so that the generated document stays
 * well-formed and keeps the original value when it gets re-parsed. Without escaping
 * the special characters, a Target value containing e.g. '&' or '"' would produce
 * invalid XML that fails to re-parse ("EntityRef: expecting ';'"). Without escaping
 * TAB/LF/CR, XML attribute value normalization would turn them into a space on the
 * next parse, silently changing the value (and so the digest of the transformed
 * document); only character references preserve these characters verbatim.
 * Returns 0 on success and a negative value otherwise.
 */
static int
xmlSecTransformRelationshipWriteEscapedValue(xmlOutputBufferPtr buf, const xmlChar* value) {
    xmlChar* escaped;
    xmlChar* dst;
    const xmlChar* src;
    size_t len;
    int ret;

    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(value != NULL, -1);

    /* Worst case every character expands to "&quot;" (6 bytes). */
    len = strlen((const char*)value);
    if(len > ((SIZE_MAX - 1U) / 6U)) {
        xmlSecInvalidSizeMoreThanError("value", len, ((SIZE_MAX - 1U) / 6U), NULL);
        return(-1);
    }
    escaped = xmlMalloc(len * 6 + 1);
    if(escaped == NULL) {
        xmlSecMallocError(len * 6 + 1, NULL);
        return(-1);
    }

    dst = escaped;
    for(src = value; *src != '\0'; ++src) {
        switch(*src) {
        case '&':
            memcpy(dst, "&amp;", 5);
            dst += 5;
            break;
        case '<':
            memcpy(dst, "&lt;", 4);
            dst += 4;
            break;
        case '>':
            memcpy(dst, "&gt;", 4);
            dst += 4;
            break;
        case '"':
            memcpy(dst, "&quot;", 6);
            dst += 6;
            break;
        case '\n':
            memcpy(dst, "&#10;", 5);
            dst += 5;
            break;
        case '\r':
            memcpy(dst, "&#13;", 5);
            dst += 5;
            break;
        case '\t':
            memcpy(dst, "&#9;", 4);
            dst += 4;
            break;
        default:
            *dst++ = *src;
            break;
        }
    }
    *dst = '\0';

    ret = xmlOutputBufferWriteString(buf, (const char*)escaped);
    if(ret < 0) {
        xmlSecXmlError("xmlOutputBufferWriteString", NULL);
        xmlFree(escaped);
        return(-1);
    }
    xmlFree(escaped);

    /* success */
    return(0);
}

/*
 * Writes a ' name="value"' attribute chunk, escaping @p value for an attribute
 * value. Every attribute the serializer writes carries a value (callers
 * substitute an empty string where the source value is missing), so a NULL
 * @p value would produce not-well-formed output and is rejected.
 */
static int
xmlSecTransformRelationshipWriteProp(xmlOutputBufferPtr buf, const xmlChar * name, const xmlChar * value) {
    int ret;

    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(name != NULL, -1);
    xmlSecAssert2(value != NULL, -1);

    ret = xmlOutputBufferWriteString(buf, " ");
    if(ret < 0) {
        xmlSecXmlError("xmlOutputBufferWriteString", NULL);
        return(-1);
    }

    ret = xmlOutputBufferWriteString(buf, (const char*) name);
    if(ret < 0) {
        xmlSecXmlError("xmlOutputBufferWriteString", NULL);
        return(-1);
    }

    ret = xmlOutputBufferWriteString(buf, "=\"");
    if(ret < 0) {
        xmlSecXmlError("xmlOutputBufferWriteString", NULL);
        return(-1);
    }
    ret = xmlSecTransformRelationshipWriteEscapedValue(buf, value);
    if(ret < 0) {
        xmlSecXmlError("xmlSecTransformRelationshipWriteEscapedValue", NULL);
        return(-1);
    }
    ret = xmlOutputBufferWriteString(buf, "\"");
    if(ret < 0) {
        xmlSecXmlError("xmlOutputBufferWriteString", NULL);
        return(-1);
    }

    return(0);
}

/*
 * Writes a single attribute to the output buffer using the attribute itself as
 * the value source. In non-legacy mode the caller only passes attributes that
 * survive Step 1 / Step 2 filtering, which means unprefixed attributes plus
 * built-in xml:* attributes.
 */
static int
xmlSecTransformRelationshipWriteAttribute(xmlSecTransformPtr transform, xmlOutputBufferPtr buf, xmlAttrPtr attr) {
    xmlChar * value = NULL;
    xmlChar * nameCopy = NULL;
    const xmlChar * attrName;
    xmlSecSize prefixSize, nameSize, size;
    int ret;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(attr != NULL, -1);
    xmlSecAssert2(attr->name != NULL, -1);

    /* get correct attribute name */
    if((attr->ns != NULL) && (attr->ns->prefix != NULL)) {
        prefixSize = strlen((const char*)attr->ns->prefix);
        nameSize = strlen((const char*)attr->name);
        if(prefixSize > (XMLSEC_SIZE_MAX - 2)) {
            xmlSecInvalidSizeMoreThanError("size", prefixSize, (xmlSecSize)(XMLSEC_SIZE_MAX - 2), NULL);
            return(-1);
        }
        if(nameSize > (XMLSEC_SIZE_MAX - (prefixSize + 2))) {
            xmlSecInvalidSizeMoreThanError("size", nameSize, (xmlSecSize)(XMLSEC_SIZE_MAX - (prefixSize + 2)), NULL);
            return(-1);
        }
        size = prefixSize + nameSize + 2;

        nameCopy = (xmlChar *)xmlMalloc(size);
        if(nameCopy == NULL) {
            xmlSecMallocError(size, NULL);
            return(-1);
        }
        memcpy(nameCopy, attr->ns->prefix, prefixSize);
        nameCopy[prefixSize] = ':';
        memcpy(nameCopy + prefixSize + 1, attr->name, nameSize);
        nameCopy[prefixSize + nameSize + 1] = '\0';
        attrName = nameCopy;
    } else {
        attrName = attr->name;
    }

    /* Get the attribute value as raw (unescaped) text */
    if(attr->children != NULL) {
        value = xmlNodeListGetString(attr->doc, attr->children, 1);
        if(value == NULL) {
            xmlSecXmlError("xmlNodeListGetString", xmlSecTransformGetName(transform));
            xmlFree(nameCopy);
            return(-1);
        }
    }

    /* finally write the attribute to the output; an attribute without child
     * nodes has an empty value, e.g. Target="" */
    ret = xmlSecTransformRelationshipWriteProp(buf, attrName, (value != NULL) ? value : BAD_CAST "");
    if(ret < 0) {
        xmlSecXmlError("xmlSecTransformRelationshipWriteProp", xmlSecTransformGetName(transform));
        xmlFree(nameCopy);
        if(value != NULL) {
            xmlFree(value);
        }
        return(-1);
    }

    xmlFree(nameCopy);
    if(value != NULL) {
        xmlFree(value);
    }
    return(0);
}

/*
 * Write children.
 *
 * Step 3, point 2: remove any contents of the Relationship element. In
 * non-legacy mode a Relationship element is written with no content even
 * if the (non-conformant) input has content inside it; legacy mode keeps
 * the old behaviour of serializing the children.
 */
static int
xmlSecTransformRelationshipProcessElementNodeChildren(
    xmlSecTransformPtr transform,
    xmlOutputBufferPtr buf,
    xmlNodePtr cur,
    unsigned int depth,
    xmlSecTransformCtxPtr transformCtx
) {
    int ret;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(cur != NULL, -1);
    xmlSecAssert2(cur->name != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    /* only element nodes have children */
    if(cur->type != XML_ELEMENT_NODE) {
        return(0);
    }

    /* do nothing if there are no children */
    if(cur->children == NULL) {
        return(0);
    }

    /* in non-legacy mode, skip writing children for the Relationship element */
    if(
        (!xmlSecTransformRelationshipIsLegacy(transformCtx)) &&
        (xmlSecCheckNodeName(cur, xmlSecNodeRelationship, xmlSecRelationshipsNs) == 1)
     ) {
        return(0);
    }

    /* process the list of child nodes */
    ret = xmlSecTransformRelationshipProcessNodeList(transform, buf, cur->children, depth + 1, transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformRelationshipProcessNodeList", xmlSecTransformGetName(transform));
        return(-1);
    }

    return(0);
}

/* Returns 1 if an attribute is bound to the Relationships namespace (with a prefix)
 * and is not the reserved local name "xmlns", 0 otherwise */
static inline int
xmlSecTransformRelationshipIsRelationshipAttrWithPrefix(xmlAttrPtr attr)
{
    if(attr == NULL) {
        return(0);
    }
    if((attr->name != NULL) && (xmlStrcmp(attr->name, BAD_CAST "xmlns") == 0)) {
        /* the "xmlns" attribute is excluded */
        return(0);
    }
    if((attr->ns == NULL) || (attr->ns->prefix == NULL) || (attr->ns->href == NULL) ) {
        /* no namespace prefix or href */
        return(0);
    }
    if(xmlStrcmp(attr->ns->href, xmlSecRelationshipsNs) != 0) {
        /* not the Relationships namespace */
        return(0);
    }

    /* this attribute has a prefix and is bound to the Relationships namespace (and it is not "xmlns") */
    return(1);
}

/* returns 1 if the attribute is a TargetMode attribute bound to the Relationships namespace, 0 otherwise */
static int
xmlSecTransformRelationshipIsTargetModeAttr(xmlAttrPtr attr) {
    if((attr == NULL) || (attr->name == NULL)) {
        return(0);
    }
    if((attr->ns == NULL) || (attr->ns->href == NULL)) {
        return(0);
    }
    if(xmlStrcmp(attr->name, xmlSecRelationshipAttrTargetMode) != 0) {
        return(0);
    }
    if(xmlStrcmp(attr->ns->href, xmlSecRelationshipsNs) != 0) {
        return(0);
    }
    /* success */
    return(1);
}

/* Adds @p name to @p seenNames; an existing entry is not an error */
static int
xmlSecTransformRelationshipAddSeenName(xmlHashTablePtr seenNames, const xmlChar* name) {
    xmlSecAssert2(seenNames != NULL, -1);
    xmlSecAssert2(name != NULL, -1);

#if LIBXML_VERSION >= 21300
    /* returns 1 on success, 0 if an entry exists and -1 in case of error. */
    if(xmlHashAdd(seenNames, name, (void*)1) < 0) {
        return(-1);
    }
#else /* LIBXML_VERSION >= 21300 */
    /* need to check for duplicates manually since xmlHashAddEntry returns an error if a key already exists */
    if(xmlHashLookup(seenNames, name) != NULL) {
        return(0);
    }
    if(xmlHashAddEntry(seenNames, name, (void*)1) < 0) {
        return(-1);
    }
#endif /* LIBXML_VERSION >= 21300 */

    /* success */
    return(0);
}

/*
 * Write attributes.
 *
 * Step 2, point 2: attributes bound to the Relationships namespace with a
 * prefix (e.g. rel:Id="...") are the same attributes as the unprefixed ones, so
 * in non-legacy mode they are serialized unprefixed to keep the output well
 * formed; when both forms are present the unprefixed one takes precedence.
 * (In legacy mode a prefixed TargetMode is also serialized unprefixed to
 * preserve the historical output, while other prefixed attributes are kept
 * as is.) A prefixed or unprefixed TargetMode counts as present and
 * suppresses the default value (step 3, point 6); in legacy mode any
 * TargetMode attribute counts as present, matched on the local name only
 * regardless of the namespace (see the presence scan below).
 *
 * Diagnostic note for legacy mode: the namespace section above writes at
 * most a single default xmlns="..." declaration, so a prefixed attribute
 * kept as is (e.g. foo:Target="x") can reference a prefix that the output
 * never declares, making the output not re-parseable. Since the chain
 * inserts a parser between this transform's binary output and the
 * following c14n transform, this surfaces as an obscure namespace parse
 * error there rather than a clear error from this transform. This is the
 * documented historical 1.2.x behavior and it fails closed (verification
 * fails rather than passing wrongly), so it is noted here only to aid
 * diagnostics and interop debugging.
 */
static int
xmlSecTransformRelationshipWriteAttributes(
    xmlSecTransformPtr transform,
    xmlOutputBufferPtr buf,
    xmlNodePtr cur,
    xmlSecTransformCtxPtr transformCtx,
    int *foundTargetMode
) {
    /* Local names that suppress a prefixed Relationships-namespace
     * attribute: pre-seeded with the local names of all unprefixed
     * attributes on the element, then extended with the local name of
     * each prefixed attribute written unprefixed, so a lookup hit
     * means either an unprefixed form exists or a prefixed form was
     * already written. Payloads are (void*)1; libxml2 copies the key
     * strings and frees its copies in xmlHashFree(), so no deallocator
     * is needed. A single hash serves both purposes: the two cases are
     * indistinguishable for the skip decision. */
    xmlHashTablePtr seenNames = NULL;
    xmlAttrPtr attr;
    xmlChar* targetModeValue = NULL;
    xmlChar* attrValue = NULL;
    int ret;
    int res = -1;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(cur != NULL, -1);
    xmlSecAssert2(cur->name != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);
    xmlSecAssert2(foundTargetMode != NULL, -1);
    (*foundTargetMode) = 0;

    /* only element nodes have properties */
    if(cur->type != XML_ELEMENT_NODE) {
        return(0);
    }

    /* create the hash table for tracking attribute names */
    seenNames = xmlHashCreate(16);
    if(seenNames == NULL) {
        xmlSecXmlError("xmlHashCreate", xmlSecTransformGetName(transform));
        goto done;
    }

    for(attr = cur->properties; attr != NULL; attr = attr->next) {
        if(attr->ns == NULL) {
            if(xmlSecTransformRelationshipAddSeenName(seenNames, attr->name) < 0) {
                xmlSecXmlError("xmlSecTransformRelationshipAddSeenName", xmlSecTransformGetName(transform));
                goto done;
            }
        }
        if(xmlStrcmp(attr->name, xmlSecRelationshipAttrTargetMode) != 0) {
            continue;
        }
        if(xmlSecTransformRelationshipIsLegacy(transformCtx)) {
            /* legacy mode: matching on the local name only, regardless of
             * the namespace (as xmlSecTransformRelationshipFindAttr() does),
             * so a TargetMode attribute bound to a foreign namespace still suppresses
             * the default value like in older xmlsec versions. */
            (*foundTargetMode) = 1;
        } else if(attr->ns == NULL) {
            (*foundTargetMode) = 1;
        } else if((attr->ns->href != NULL) && (xmlStrcmp(attr->ns->href, xmlSecRelationshipsNs) == 0)) {
            (*foundTargetMode) = 1;
        }
    }

    for(attr = cur->properties; attr != NULL; attr = attr->next) {
        /* a TargetMode attribute bound to the Relationships namespace (with a
         * prefix) is the same attribute as the unprefixed one; serialize it
         * unprefixed so that the output is well formed in both modes */
        if(xmlSecTransformRelationshipIsTargetModeAttr(attr) == 1) {
            if(xmlHashLookup(seenNames, attr->name) != NULL) {
                /* the unprefixed attribute (or the first prefixed attribute bound
                 * to the Relationships namespace) is the authoritative one;
                 * writing both would duplicate the attribute */
                continue;
            }
            targetModeValue = NULL;

            if(attr->children != NULL) {
                targetModeValue = xmlNodeListGetString(attr->doc, attr->children, 1);
                if(targetModeValue == NULL) {
                    xmlSecXmlError("xmlNodeListGetString", xmlSecTransformGetName(transform));
                    goto done;
                }
            }
            ret = xmlSecTransformRelationshipWriteProp(buf, xmlSecRelationshipAttrTargetMode,
                        (targetModeValue != NULL) ? targetModeValue : BAD_CAST "");
            if(ret < 0) {
                xmlSecInternalError("xmlSecTransformRelationshipWriteProp(TargetMode)",
                                    xmlSecTransformGetName(transform));
                xmlFree(targetModeValue);
                targetModeValue = NULL;
                goto done;
            }
            xmlFree(targetModeValue);
            targetModeValue = NULL;

            if(xmlSecTransformRelationshipAddSeenName(seenNames, attr->name) < 0) {
                xmlSecXmlError("xmlSecTransformRelationshipAddSeenName", xmlSecTransformGetName(transform));
                goto done;
            }
            continue;
        }

        /* any other attribute bound to the Relationships namespace (with a
         * prefix) is the same attribute as the unprefixed one, so step 2,
         * point 2 removes the prefix and it is serialized unprefixed; when
         * both forms are present the unprefixed one takes precedence.
         * The reserved local name "xmlns" is excluded: stripping the prefix
         * would emit a default namespace declaration (xmlns="...") instead of
         * a plain attribute, which could duplicate the real default namespace
         * declaration of the element or change its effective default namespace
         * in the output; the attribute is then dropped by the output
         * attributes filter below, like other foreign prefixed attributes */
        if(
            (!xmlSecTransformRelationshipIsLegacy(transformCtx)) &&
            (xmlSecTransformRelationshipIsRelationshipAttrWithPrefix(attr))
        ) {
            if(xmlHashLookup(seenNames, attr->name) != NULL) {
                /* the unprefixed attribute (or the first prefixed attribute bound
                 * to the Relationships namespace) is the authoritative one;
                 * writing both would duplicate the attribute */
                continue;
            }
            attrValue = NULL;

            if(attr->children != NULL) {
                attrValue = xmlNodeListGetString(attr->doc, attr->children, 1);
                if(attrValue == NULL) {
                    xmlSecXmlError("xmlNodeListGetString", xmlSecTransformGetName(transform));
                    goto done;
                }
            }
            ret = xmlSecTransformRelationshipWriteProp(buf, attr->name,
                        (attrValue != NULL) ? attrValue : BAD_CAST "");
            if(ret < 0) {
                xmlSecInternalError("xmlSecTransformRelationshipWriteProp", xmlSecTransformGetName(transform));
                xmlFree(attrValue);
                attrValue = NULL;
                goto done;
            }
            xmlFree(attrValue);
            attrValue = NULL;
            if(xmlSecTransformRelationshipAddSeenName(seenNames, attr->name) < 0) {
                xmlSecXmlError("xmlSecTransformRelationshipAddSeenName", xmlSecTransformGetName(transform));
                goto done;
            }
            continue;
        }

        if((!xmlSecTransformRelationshipIsLegacy(transformCtx)) && !xmlSecTransformRelationshipIsOutputAttr(attr)) {
            continue;
        }

        ret = xmlSecTransformRelationshipWriteAttribute(transform, buf, attr);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformRelationshipWriteAttribute", xmlSecTransformGetName(transform));
            goto done;
        }
    }

    /* success */
    res = 0;

done:
    if(seenNames != NULL) {
        xmlHashFree(seenNames, NULL);
    }
    return(res);
}

/**
 * Write namespaces.
 *
 * Step 2, point 1: remove all namespace declarations except the Relationships namespace
 * declaration. Step 1 has already filtered out versioning instructions and
 * foreign-namespaced content from the serialized output, so we emit only the
 * namespace binding for Relationships itself here. Foreign namespace
 * declarations (e.g. xmlns:foo="...") are dropped so they do not leak into
 * the canonical output.
 *
 * Step 2, point 2: remove the Relationships namespace prefix, if it is present. Element
 * names are written bare, so the Relationships namespace is bound as the default
 * namespace (xmlns="...") for them to resolve into it.
 *
 * Legacy mode (XMLSEC_TRANSFORMCTX_FLAGS_RELATIONSHIP_LEGACY): restore the old behaviour
 * of writing a single unprefixed xmlns="..." declaration for the first declared namespace,
 * regardless of whether it is the Relationships namespace.
 */
static int
xmlSecTransformRelationshipWriteNamespaces(
    xmlSecTransformPtr transform,
    xmlOutputBufferPtr buf,
    xmlNodePtr cur,
    xmlSecTransformCtxPtr transformCtx
) {
    xmlNsPtr ns;
    int relNsWritten = 0;
    int ret;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(cur != NULL, -1);
    xmlSecAssert2(cur->name != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    /* process only element nodes */
    if(cur->type != XML_ELEMENT_NODE) {
        return(0);
    }

    if(xmlSecTransformRelationshipIsLegacy(transformCtx)) {
        if(cur->nsDef != NULL) {
            ret = xmlSecTransformRelationshipWriteProp(buf, BAD_CAST "xmlns",
                        (cur->nsDef->href != NULL) ? cur->nsDef->href : BAD_CAST "");
            if(ret < 0) {
                xmlSecInternalError("xmlSecTransformRelationshipWriteProp(xmlns)",
                    xmlSecTransformGetName(transform));
                return(-1);
            }
        }
    } else {
        for(ns = cur->nsDef; ns != NULL; ns = ns->next) {
            if((ns->href == NULL) || (xmlStrcmp(ns->href, xmlSecRelationshipsNs) != 0)) {
                continue;
            }
            if(relNsWritten) {
                /* The Relationships namespace is already emitted as the default
                 * namespace; skip any further declarations bound to it. */
                continue;
            }
            ret = xmlSecTransformRelationshipWriteProp(buf, BAD_CAST "xmlns", ns->href);
            if(ret < 0) {
                xmlSecInternalError("xmlSecTransformRelationshipWriteProp(xmlns)",
                                    xmlSecTransformGetName(transform));
                return(-1);
            }
            relNsWritten = 1;
        }
    }

    return(0);
}

static int
xmlSecTransformRelationshipProcessElementNode(
    xmlSecTransformPtr transform,
    xmlOutputBufferPtr buf,
    xmlNodePtr cur,
    unsigned int depth,
    xmlSecTransformCtxPtr transformCtx
) {
    int foundTargetMode = 0;
    int ret;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(cur != NULL, -1);
    xmlSecAssert2(cur->name != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    /* write open node */
    ret = xmlOutputBufferWriteString(buf, "<");
    if(ret < 0) {
        xmlSecXmlError("xmlOutputBufferWriteString", xmlSecTransformGetName(transform));
        return(-1);
    }
    ret = xmlOutputBufferWriteString(buf, (const char *)cur->name);
    if(ret < 0) {
        xmlSecXmlError("xmlOutputBufferWriteString", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* Write namespaces: Step 2, point 1 */
    ret = xmlSecTransformRelationshipWriteNamespaces(transform, buf, cur, transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformRelationshipWriteNamespaces", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* Write attributes: Step 2, point 2 */
    ret = xmlSecTransformRelationshipWriteAttributes(transform, buf, cur, transformCtx, &foundTargetMode);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformRelationshipWriteAttributes", xmlSecTransformGetName(transform));
        return(-1);
    }

    /*
     * Step 3, point 6: add a TargetMode attribute with its default value ("Internal") if this
     * optional attribute is missing. Only apply to real Relationship elements (Relationships
     * namespace), not to foreign elements that merely share the local name.
     */
    if(xmlSecCheckNodeName(cur, xmlSecNodeRelationship, xmlSecRelationshipsNs) && !foundTargetMode) {
        ret = xmlSecTransformRelationshipWriteProp(buf, xmlSecRelationshipAttrTargetMode, BAD_CAST "Internal");
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformRelationshipWriteProp(TargetMode=Internal)", xmlSecTransformGetName(transform));
            return(-1);
        }
    }

    /* finish writing open node */
    ret = xmlOutputBufferWriteString(buf, ">");
    if(ret < 0) {
        xmlSecXmlError("xmlOutputBufferWriteString", xmlSecTransformGetName(transform));
        return(-1);
    }

    /*
     * Write children.
     */
    ret = xmlSecTransformRelationshipProcessElementNodeChildren(transform, buf, cur, depth, transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformRelationshipProcessElementNodeChildren", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* write closing node */
    ret = xmlOutputBufferWriteString(buf, "</");
    if(ret < 0) {
        xmlSecXmlError("xmlOutputBufferWriteString", xmlSecTransformGetName(transform));
        return(-1);
    }
    ret = xmlOutputBufferWriteString(buf, (const char *)cur->name);
    if(ret < 0) {
        xmlSecXmlError("xmlOutputBufferWriteString", xmlSecTransformGetName(transform));
        return(-1);
    }
    if(xmlOutputBufferWriteString(buf, ">") < 0) {
        xmlSecXmlError("xmlOutputBufferWriteString", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* done */
    return(0);
}

static int
xmlSecTransformRelationshipExecute(xmlSecTransformPtr transform, xmlOutputBufferPtr buf, xmlDocPtr doc, xmlSecTransformCtxPtr transformCtx) {
    int ret;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(doc != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    /*
     * In non-legacy mode the top-level content must be in the Relationships namespace;
     * otherwise the whole document would be silently dropped and the transform would
     * produce empty output. Fail explicitly instead.
     */
    if(!xmlSecTransformRelationshipIsLegacy(transformCtx)) {
        xmlNodePtr top;
        int foundTopLevelElement = 0;

        for(top = doc->children; top != NULL; top = top->next) {
            if(top->type != XML_ELEMENT_NODE) {
                continue;
            }
            foundTopLevelElement = 1;
            ret = xmlSecTransformRelationshipIsOutputElement(top);
            if(ret != 1) {
                xmlSecInvalidNodeContentError(top, xmlSecTransformGetName(transform),
                    "top-level node is not in the Relationships namespace");
                return(-1);
            }
        }
        if(foundTopLevelElement == 0) {
            /* no element nodes at all (e.g. an empty document); fail explicitly
             * instead of producing empty output */
            xmlSecInvalidNodeContentError((xmlNodePtr)NULL, xmlSecTransformGetName(transform),
                "no top-level element nodes in the document");
            return(-1);
        }
    }

    if(doc->children != NULL) {
        ret = xmlSecTransformRelationshipProcessNodeList(transform, buf, doc->children, 0, transformCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformRelationshipProcessNodeList", xmlSecTransformGetName(transform));
            return(-1);
        }
    }

    return(0);
}

/* This is a basic check and doesn't cover all possible types of node sets.
 * Returns 1 if the node set covers the whole document or whole document without
 * comments, 0 otherwise */
static int
xmlSecTransformRelationshipIsFullDocument(xmlSecNodeSetPtr nodes) {
    xmlSecAssert2(nodes != NULL, 0);

    /* doc must exist */
    if(nodes->doc == NULL) {
        return(0);
    }

    /* nodes must be empty and self-referential for a full document node set */
    if((nodes->nodes != NULL) || (nodes->next != nodes)) {
        return(0);
    }

    /* only support specific type of node sets */
    switch(nodes->type) {
    case xmlSecNodeSetNormal:
    case xmlSecNodeSetTree:
    case xmlSecNodeSetTreeWithoutComments:
        return(1);
    default:
        return(0);
    }
}

static int
xmlSecTransformRelationshipPushXml(xmlSecTransformPtr transform, xmlSecNodeSetPtr nodes, xmlSecTransformCtxPtr transformCtx)
{
    xmlOutputBufferPtr buf;
    xmlSecRelationshipCtxPtr ctx;
    int ret;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(nodes != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecRelationshipGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    /* check/update current transform status: the serialization is a one shot
     * operation, so a second node set cannot be pushed into the same transform
     * (same contract as the exclusive c14n transform, see
     * xmlSecTransformC14NPushXml()) */
    switch(transform->status) {
    case xmlSecTransformStatusNone:
        transform->status = xmlSecTransformStatusWorking;
        break;
    default:
        xmlSecInvalidTransformStatusError(transform);
        transform->status = xmlSecTransformStatusFail;
        return(-1);
    }
    xmlSecAssert2(transform->status == xmlSecTransformStatusWorking, -1);

    /* The transform serializes the whole document and we expect to have
     * the whole document as the input. */
    if(xmlSecTransformRelationshipIsFullDocument(nodes) != 1) {
        xmlSecInvalidNodeContentError((xmlNodePtr)NULL, xmlSecTransformGetName(transform),
            "the input node set does not cover the whole document");
        transform->status = xmlSecTransformStatusFail;
        return(-1);
    }

    /* prepare output buffer: next transform or ourselves */
    if(transform->next != NULL) {
        buf = xmlSecTransformCreateOutputBuffer(transform->next, transformCtx);
        if(buf == NULL) {
            xmlSecInternalError("xmlSecTransformCreateOutputBuffer", xmlSecTransformGetName(transform));
            transform->status = xmlSecTransformStatusFail;
            return(-1);
        }
    } else {
        buf = xmlSecBufferCreateOutputBuffer(&(transform->outBuf));
        if(buf == NULL) {
            xmlSecInternalError("xmlSecBufferCreateOutputBuffer", xmlSecTransformGetName(transform));
            transform->status = xmlSecTransformStatusFail;
            return(-1);
        }
    }

    /* execute the relationship transform on the whole document */
    ret = xmlSecTransformRelationshipExecute(transform, buf, nodes->doc, transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformRelationshipExecute", xmlSecTransformGetName(transform));
        /* the buffer must be closed to release it (the IO buffer is only
         * freed by its close callback). When a next transform exists, the
         * close pushes the partial data into its input buffer, which is
         * harmless here: the whole operation is aborted */
        (void)xmlOutputBufferClose(buf);
        xmlSecBufferEmpty(&(transform->outBuf));
        transform->status = xmlSecTransformStatusFail;
        return(-1);
    }

    ret = xmlOutputBufferClose(buf);
    if(ret < 0) {
        xmlSecXmlError("xmlOutputBufferClose", xmlSecTransformGetName(transform));
        xmlSecBufferEmpty(&(transform->outBuf));
        transform->status = xmlSecTransformStatusFail;
        return(-1);
    }
    transform->status = xmlSecTransformStatusFinished;
    return(0);
}

static int
xmlSecTransformRelationshipPopBin(xmlSecTransformPtr transform, xmlSecByte* data, xmlSecSize maxDataSize, xmlSecSize* dataSize, xmlSecTransformCtxPtr transformCtx) {
    /*
     * Intentionally unimplemented. The xmlsec1 sign/verify and encrypt/decrypt flows drive
     * the transform chain in push mode only: a parser is inserted before this transform (to
     * turn the input bytes into XML) and its PushXml serializes the result and writes it
     * straight into the following transform, so the pull-style PopBin entry point is never
     * reached. The popBin method pointer is kept set solely so that data-type negotiation
     * (xmlSecTransformConnect) still reports a "Bin" output and inserts the required parser
     * after this transform; if it is ever invoked we fail loudly rather than produce output.
     */
    (void)transform;
    (void)data;
    (void)maxDataSize;
    (void)dataSize;
    (void)transformCtx;
    xmlSecNotImplementedError("xmlSecTransformRelationshipPopBin");
    return(-1);
}
