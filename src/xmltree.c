/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_xmltree
 * @brief XML tree functions.
 */
#include "globals.h"

#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>

#include <libxml/chvalid.h>
#include <libxml/tree.h>
#include <libxml/valid.h>
#include <libxml/xmlversion.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/buffer.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/parser.h>
#include <xmlsec/errors.h>
#include <xmlsec/private/list.h>
#include <xmlsec/private/base64.h>
#include <xmlsec/private/xmltree.h>

#include "cast_helpers.h"


/* forward declarations */
static int                  xmlSecIsDescendant                      (xmlNodePtr node,
                                                                     xmlNodePtr potentialAncestor);


static const xmlChar*    g_xmlsec_xmltree_default_linefeed = xmlSecStringLF;

/**
 * @brief Gets the current default linefeed.
 * @return the current default linefeed.
 */
const xmlChar*
xmlSecGetDefaultLineFeed(void)
{
    return g_xmlsec_xmltree_default_linefeed;
}

/**
 * @brief Sets the current default linefeed.
 * @details The caller must ensure that the linefeed
 * string exists for the lifetime of the program or until the new linefeed is set.
 * @param linefeed default linefeed (must not be NULL).
 */
void
xmlSecSetDefaultLineFeed(const xmlChar *linefeed)
{
    xmlSecAssert(linefeed != NULL);

    g_xmlsec_xmltree_default_linefeed = linefeed;
}

/**
 * @brief Returns node's name.
 * @param node the pointer to the node.
 * @return pointer to the node's name, or NULL if @p node is NULL.
 */
const char*
xmlSecNodeGetName(const xmlNodePtr node) {
    if(node == NULL) {
        return(NULL);
    }
    return((const char*)(node->name));
}


/**
 * @brief Reads and trims XML node content.
 * @details Reads @p cur node content and trims it (both sides). The returned
 * string is newly allocated and must be freed by the caller with xmlFree.
 * @param cur the pointer to XML node.
 * @return trimmed node content or NULL if an error occurs.
 */
xmlChar*
xmlSecGetNodeContentAndTrim(const xmlNodePtr cur) {
    xmlChar * content;
    xmlChar * bb;
    xmlChar * ee;

    xmlSecAssert2(cur != NULL, NULL);

    content = xmlNodeGetContent(cur);
    if(content == NULL) {
        return(NULL);
    }

    /* ltrim */
    bb = content;
    while(((*bb) != '\0') && xmlIsBlank_ch((*bb))) { ++bb; }

    /* rtrim; use strlen() (size_t) instead of xmlStrlen(): the latter
     * returns 0 for strings longer than INT_MAX, which would make ee
     * point before bb and truncate the result to an empty string */
    if((*bb) != '\0') {
        ee = bb + strlen((const char*)bb) - 1;
        while((bb <= ee) && xmlIsBlank_ch((*ee))) { --ee; }
        *(ee + 1) = '\0';
    }

    /* move string to the beginning */
    if(content != bb) {
        memmove(content, bb, strlen((const char*)bb) + 1);
    }
    return(content);
}

/**
 * @brief Reads node content and hex-decodes it into a buffer.
 * @details Reads @p cur node content (whitespace-trimmed), hex-decodes it, and stores
 * the result in @p res. The buffer is emptied before writing.
 * @param cur the pointer to XML node.
 * @param res the output buffer to store the decoded bytes.
 * @return 0 on success or -1 on error.
 */
int
xmlSecGetNodeContentAsHex(const xmlNodePtr cur, xmlSecBufferPtr res) {
    xmlChar* content;
    int ret;

    xmlSecAssert2(cur != NULL, -1);
    xmlSecAssert2(res != NULL, -1);

    content = xmlSecGetNodeContentAndTrim(cur);
    if(content == NULL) {
        xmlSecInternalError("xmlSecGetNodeContentAndTrim", NULL);
        return(-1);
    }

    ret = xmlSecBufferHexRead(res, content);
    xmlFree(content);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferHexRead", NULL);
        return(-1);
    }

    return(0);
}

/**
 * @brief Sets node content.
 * @details Replaces the content of @p node with @p content (passing NULL
 * clears the content). Wraps the libxml2 xmlNodeSetContent() function:
 * on libxml2 2.13.0 and later it reports any error (a positive or
 * negative return value), on earlier versions xmlNodeSetContent()
 * returns void and no error can be reported.
 * @param node the pointer to XML node.
 * @param content the new node content, or NULL to clear the content.
 * @return 0 on success or a negative value on error.
 */
int
xmlSecNodeSetContent(xmlNodePtr node, const xmlChar* content) {
    xmlSecAssert2(node != NULL, -1);

#if LIBXML_VERSION >= 21300
    if(xmlNodeSetContent(node, content) != 0) {
        xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(node));
        return(-1);
    }
#else /* LIBXML_VERSION >= 21300 */
    /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
    xmlNodeSetContent(node, content);
#endif /* LIBXML_VERSION >= 21300 */

    /* success */
    return(0);
}

/**
 * @brief Sets node content with an explicit length.
 * @details Replaces the content of @p node with the first @p len bytes of
 * @p content. Wraps the libxml2 xmlNodeSetContentLen() function: on
 * libxml2 2.13.0 and later it reports any error (a positive or negative
 * return value), on earlier versions xmlNodeSetContentLen() returns void
 * and no error can be reported.
 * @param node the pointer to XML node.
 * @param content the new node content.
 * @param len the length of the @p content in bytes.
 * @return 0 on success or a negative value on error.
 */
int
xmlSecNodeSetContentLen(xmlNodePtr node, const xmlChar* content, int len) {
    xmlSecAssert2(node != NULL, -1);

#if LIBXML_VERSION >= 21300
    if(xmlNodeSetContentLen(node, content, len) != 0) {
        xmlSecXmlError("xmlNodeSetContentLen", xmlSecNodeGetName(node));
        return(-1);
    }
#else /* LIBXML_VERSION >= 21300 */
    /* libxml2 < 2.13.0: xmlNodeSetContentLen() returns void and cannot report errors */
    xmlNodeSetContentLen(node, content, len);
#endif /* LIBXML_VERSION >= 21300 */

    /* success */
    return(0);
}

/**
 * @brief Appends content to a node.
 * @details Appends @p content to the end of the @p node content. Wraps the
 * libxml2 xmlNodeAddContent() function: on libxml2 2.13.0 and later it reports
 * any error (a positive or negative return value), on earlier versions
 * xmlNodeAddContent() returns void and no error can be reported.
 * @param node the pointer to XML node.
 * @param content the content to append to the node.
 * @return 0 on success or a negative value on error.
 */
int
xmlSecNodeAddContent(xmlNodePtr node, const xmlChar* content) {
    xmlSecAssert2(node != NULL, -1);

#if LIBXML_VERSION >= 21300
    if(xmlNodeAddContent(node, content) != 0) {
        xmlSecXmlError("xmlNodeAddContent", xmlSecNodeGetName(node));
        return(-1);
    }
#else /* LIBXML_VERSION >= 21300 */
    /* libxml2 < 2.13.0: xmlNodeAddContent() returns void and cannot report errors */
    xmlNodeAddContent(node, content);
#endif /* LIBXML_VERSION >= 21300 */

    /* success */
    return(0);
}

/**
 * @brief Hex-encodes data and sets it as node content.
 * @details Hex-encodes @p data and stores the result as node content for @p node.
 * @param node the pointer to XML node.
 * @param data the input bytes.
 * @param size the input data size.
 * @return 0 on success or -1 on error.
 */
int
xmlSecSetNodeContentAsHex(xmlNodePtr node, const xmlSecByte* data, xmlSecSize size) {
    static const xmlChar hexDigits[] = "0123456789abcdef";
    xmlChar* content;
    xmlSecSize contentSize;
    xmlSecSize ii;

    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(data != NULL, -1);

    /* guard against integer overflow in 'contentSize = (2 * size) + 1' */
    if(size > ((XMLSEC_SIZE_MAX - 1) / 2)) {
        xmlSecInvalidSizeMoreThanError("size", size, ((XMLSEC_SIZE_MAX - 1) / 2), NULL);
        return(-1);
    }

    contentSize = (2 * size) + 1;
    content = (xmlChar*)xmlMalloc(contentSize);
    if(content == NULL) {
        xmlSecMallocError(contentSize, NULL);
        return(-1);
    }

    for(ii = 0; ii < size; ++ii) {
        content[(2 * ii)] = hexDigits[(data[ii] >> 4) & 0x0F];
        content[(2 * ii) + 1] = hexDigits[data[ii] & 0x0F];
    }
    content[2 * size] = '\0';

    if(xmlSecNodeSetContent(node, content) < 0) {
        xmlFree(content);
        return(-1);
    }
    xmlFree(content);
    return(0);
}

/**
 * @brief Reads node content and converts it to an xmlSecSize.
 * @details Reads @p cur node content and converts it to xmlSecSize value.
 * @param cur the pointer to XML node.
 * @param defValue the default value that will be returned in @p res if there is no node content.
 * @param res the pointer to the result value.
 * @return 0 on success or -1 on error.
 */
int
xmlSecGetNodeContentAsSize(const xmlNodePtr cur, xmlSecSize defValue, xmlSecSize* res) {
    xmlChar *content;
    xmlChar *start;
    unsigned long long int val;
    char* endptr = NULL;

    xmlSecAssert2(cur != NULL, -1);
    xmlSecAssert2(res != NULL, -1);

    /* a node without children has no content: use the default value */
    if(cur->children == NULL) {
        (*res) = defValue;
        return(0);
    }

    /* get the content of the node and trim whitespace; the function returns
     * NULL only on error (a node without content returns an empty string) */
    content = xmlSecGetNodeContentAndTrim(cur);
    if(content == NULL) {
        xmlSecInternalError2("xmlSecGetNodeContentAndTrim", NULL,
                        "node=%s", xmlSecErrorsSafeString(cur->name));
        return(-1);
    }

    /* skip whitespaces at the beginning (the content is already trimmed by
     * xmlSecGetNodeContentAndTrim(), this is defensive) */
    start = content;
    while(xmlIsBlank_ch((*start))) {
        ++start;
    }
    if((*start) == '\0') {
        /* empty or whitespace-only content: use the default value */
        xmlFree(content);
        (*res) = defValue;
        return(0);
    }

    /* reject negative values and the non-canonical explicit '+' sign: the
     * XML Schema types these values come from (xs:positiveInteger /
     * xs:nonNegativeInteger) forbid any sign, but strtoull() would accept one */
    if((*start == '-') || (*start == '+')) {
        xmlSecInvalidNodeContentError(cur, NULL, "can't parse node content as size (invalid sign)");
        xmlFree(content);
        return(-1);
    }

    /* parse as an unsigned 64-bit value and check for overflow; using an unsigned
     * conversion allows values that exceed LONG_MAX on platforms where long is
     * narrower than size_t (e.g. LLP64/Windows 64-bit) */
    errno = 0;
    val = strtoull((char*)start, &endptr, 10);
    if(errno == ERANGE) {
        xmlSecInvalidNodeContentError(cur, NULL, "can't parse node content as size (value out of range)");
        xmlFree(content);
        return(-1);
    }

    /* skip spaces at the end */
    while(xmlIsBlank_ch((*endptr))) {
        ++endptr;
    }
    if((*endptr) != '\0') {
        xmlSecInvalidNodeContentError(cur, NULL, "can't parse node content as size (invalid or extra characters)");
        xmlFree(content);
        return(-1);
    }
    xmlFree(content);

    /* check that the value fits into xmlSecSize */
    XMLSEC_SAFE_CAST_ULLONG_TO_SIZE(val, (*res), return(-1), NULL);
    return(0);
}

/**
 * @brief Searches a node and its next siblings by name and namespace.
 * @details Searches @p cur and the next siblings of the @p cur node having given name and
 * namespace href.
 * @param cur the pointer to XML node.
 * @param name the name.
 * @param ns the namespace href (may be NULL).
 * @return the pointer to the found node or NULL if an error occurs or
 * node is not found.
 */
xmlNodePtr
xmlSecFindSibling(const xmlNodePtr cur, const xmlChar *name, const xmlChar *ns) {
    xmlNodePtr tmp;
    xmlSecAssert2(name != NULL, NULL);

    for(tmp = cur; tmp != NULL; tmp = tmp->next) {
        if(tmp->type == XML_ELEMENT_NODE) {
            if(xmlSecCheckNodeName(tmp, name, ns)) {
                return(tmp);
            }
        }
    }
    return(NULL);
}

/**
 * @brief Finds a direct child node by name and namespace.
 * @details Searches a direct child of the @p parent node having given name and
 * namespace href.
 * @param parent the pointer to XML node.
 * @param name the name.
 * @param ns the namespace href (may be NULL).
 * @return the pointer to the found node or NULL if an error occurs or
 * node is not found.
 */
xmlNodePtr
xmlSecFindChild(const xmlNodePtr parent, const xmlChar *name, const xmlChar *ns) {
    xmlSecAssert2(parent != NULL, NULL);
    xmlSecAssert2(name != NULL, NULL);

    return(xmlSecFindSibling(parent->children, name, ns));
}

/**
 * @brief Searches a node and its ancestors by name and namespace.
 * @details Searches the @p cur node itself and its ancestor elements for a node
 * having given name and namespace href. Only element nodes can match; the walk
 * still reaches the document node, but never matches it.
 * @param cur the pointer to an XML node.
 * @param name the name.
 * @param ns the namespace href (may be NULL).
 * @return the pointer to the found node or NULL if an error occurs or
 * node is not found.
 */
xmlNodePtr
xmlSecFindParent(const xmlNodePtr cur, const xmlChar *name, const xmlChar *ns) {
    xmlNodePtr node;

    xmlSecAssert2(cur != NULL, NULL);
    xmlSecAssert2(name != NULL, NULL);

    for(node = cur; node != NULL; node = node->parent) {
        if((node->type == XML_ELEMENT_NODE) && xmlSecCheckNodeName(node, name, ns)) {
            return(node);
        }
    }
    return(NULL);
}

typedef struct {
    const xmlChar* name;
    const xmlChar* ns;
    xmlNodePtr result;
} xmlSecFindNodeCtx;

static int
xmlSecFindNodeCallback(xmlNodePtr cur, void* data) {
    xmlSecFindNodeCtx* ctx = (xmlSecFindNodeCtx*)data;
    xmlSecAssert2(ctx != NULL, XMLSEC_TREE_WALK_ERROR);

    /* we only care about element nodes which can only be children of the doc or another element nodes */
    if((cur->type == XML_DOCUMENT_NODE) || (cur->type == XML_HTML_DOCUMENT_NODE)) {
        return(XMLSEC_TREE_WALK_CONTINUE);
    }
    if(cur->type != XML_ELEMENT_NODE) {
        return(XMLSEC_TREE_WALK_CONTINUE_NO_CHILDREN);
    }

    if(xmlSecCheckNodeName(cur, ctx->name, ctx->ns)) {
        ctx->result = cur;
        return(XMLSEC_TREE_WALK_STOP); /* found it: stop the walk */
    }
    return(XMLSEC_TREE_WALK_CONTINUE); /* continue */
}

/**
 * @brief Searches for a node by name and namespace.
 * @details Searches the @p parent node, all of its following siblings, and
 * their entire subtrees for a node having the given name and namespace href.
 * A NULL @p parent is allowed and simply reports "not found".
 * @param parent the pointer to XML node (may be NULL).
 * @param name the name.
 * @param ns the namespace href (may be NULL).
 * @return the pointer to the found node or NULL if an error occurs or
 * node is not found.
 */
xmlNodePtr
xmlSecFindNode(const xmlNodePtr parent, const xmlChar *name, const xmlChar *ns) {
    xmlSecFindNodeCtx ctx;
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(name != NULL, NULL);

    /* Setup context */
    ctx.name = name;
    ctx.ns = ns;
    ctx.result = NULL;

    /* Walk the tree */
    for(cur = parent; cur != NULL; cur = cur->next) {
        ret = xmlSecDepthFirstTreeWalk(cur, xmlSecFindNodeCallback, &ctx);
        if(ret < 0) {
            return(NULL);
        }
        if(ctx.result != NULL) {
            break;
        }
    }
    return(ctx.result);
}

/**
 * @brief Gets the node's namespace href.
 * @details Returns the node's namespace href. Per the XML specification the
 * default namespace applies to element names only, so non element nodes
 * (unprefixed attributes, text nodes, comments, etc.) are reported as having
 * no namespace. A node explicitly put into no namespace (e.g. with xmlns="")
 * is reported as having no namespace too, so that "no namespace" has a single
 * representation (NULL).
 * @param cur the pointer to node.
 * @return node's namespace href or NULL if the node has no namespace.
 */
const xmlChar*
xmlSecGetNodeNsHref(const xmlNodePtr cur) {
    xmlNsPtr ns;

    xmlSecAssert2(cur != NULL, NULL);

    /* A document node has no namespace */
    if((cur->type == XML_DOCUMENT_NODE) || (cur->type == XML_HTML_DOCUMENT_NODE)) {
        return(NULL);
    }

    /* do we have a namespace in the node? */
    if(cur->ns != NULL) {
        /* an element explicitly put into no namespace (xmlns="") has a
         * namespace node with an empty href: normalize it to NULL (check
         * the first character, not xmlStrlen(): the latter returns 0 for
         * hrefs longer than INT_MAX as well) */
        if((cur->ns->href == NULL) || (cur->ns->href[0] == '\0')) {
            return(NULL);
        }
        return(cur->ns->href);
    }

    /* the default namespace applies to element names only: unprefixed
     * attributes are in no namespace (libxml2 leaves attr->ns == NULL for
     * them) and the other non element nodes carry no namespace either */
    if(cur->type != XML_ELEMENT_NODE) {
        return(NULL);
    }

    /* search for default namespace */
    ns = xmlSearchNs(cur->doc, cur, NULL);
    if(ns != NULL) {
        /* normalize an empty default namespace to NULL (see above) */
        if((ns->href == NULL) || (ns->href[0] == '\0')) {
            return(NULL);
        }
        return(ns->href);
    }

    return(NULL);
}

/**
 * @brief Checks if a node has the given name and namespace.
 * @details Checks that the node has a given name and a given namespace href.
 * @param cur the pointer to an XML node.
 * @param name the name.
 * @param ns the namespace href; NULL matches nodes that have no namespace
 *        (including nodes explicitly put into no namespace with xmlns="").
 * @return 1 if the node matches or 0 otherwise.
 */
int
xmlSecCheckNodeName(const xmlNodePtr cur, const xmlChar *name, const xmlChar *ns) {
    xmlSecAssert2(cur != NULL, 0);

    return(xmlStrEqual(cur->name, name) &&
           xmlStrEqual(xmlSecGetNodeNsHref(cur), ns));
}

/**
 * @brief Adds a new child element with the given name and namespace.
 * @details Adds a child to the node @p parent with given @p name and namespace @p ns.
 * @param parent the pointer to an XML node.
 * @param name the new node name.
 * @param ns the new node namespace.
 *
 * Note: in case of failure, the @p parent node might be left in an inconsistent
 * state.
 *
 * @return pointer to the new node or NULL if an error occurs.
 */
xmlNodePtr
xmlSecAddChild(xmlNodePtr parent, const xmlChar *name, const xmlChar *ns) {
    xmlNodePtr cur;
    xmlNodePtr text;

    xmlSecAssert2(parent != NULL, NULL);
    xmlSecAssert2(name != NULL, NULL);

    if(parent->children == NULL) {
        /* TODO: add indents */
        text = xmlNewText(xmlSecGetDefaultLineFeed());
        if(text == NULL) {
            xmlSecXmlError("xmlNewText", NULL);
            return(NULL);
        }
        if(xmlAddChild(parent, text) == NULL) {
            xmlSecXmlError("xmlAddChild", NULL);
            xmlFreeNode(text);
            return(NULL);
        }
    }

    cur = xmlNewChild(parent, NULL, name, NULL);
    if(cur == NULL) {
        xmlSecXmlError("xmlNewChild", NULL);
        return(NULL);
    }

    /* namespaces support */
    if(ns != NULL) {
        xmlNsPtr nsPtr;

        /* find namespace by href and check that its prefix is not overwritten */
        nsPtr = xmlSearchNsByHref(cur->doc, cur, ns);
        if((nsPtr == NULL) || (xmlSearchNs(cur->doc, cur, nsPtr->prefix) != nsPtr)) {
            nsPtr = xmlNewNs(cur, ns, NULL);
            if(nsPtr == NULL) {
                xmlSecXmlError("xmlNewNs", NULL);
                xmlUnlinkNode(cur);
                xmlFreeNode(cur);
                return(NULL);
            }
        }
        xmlSetNs(cur, nsPtr);
    }

    /* TODO: add indents */
    text = xmlNewText(xmlSecGetDefaultLineFeed());
    if(text == NULL) {
        xmlSecXmlError("xmlNewText", NULL);
        xmlUnlinkNode(cur);
        xmlFreeNode(cur);
        return(NULL);
    }
    if(xmlAddChild(parent, text) == NULL) {
        xmlSecXmlError("xmlAddChild", NULL);
        xmlFreeNode(text);
        xmlUnlinkNode(cur);
        xmlFreeNode(cur);
        return(NULL);
    }

    return(cur);
}

/**
 * @brief Adds @p child node to the @p parent element node.
 * @details If @p child is attached to another parent, it is first detached
 * from it.
 * @param parent the pointer to an XML node.
 * @param child the new node.
 *
 * Note: in case of failure, the @p parent node might be left in an inconsistent
 * state.
 *
 * @return pointer to the new node or NULL if an error occurs.
 */
xmlNodePtr
xmlSecAddChildNode(xmlNodePtr parent, xmlNodePtr child) {
    xmlNodePtr text;
    xmlNodePtr childAdded;
    int textNode;

    xmlSecAssert2(parent != NULL, NULL);
    xmlSecAssert2(parent->type == XML_ELEMENT_NODE, NULL);
    xmlSecAssert2(child != NULL, NULL);
    xmlSecAssert2(child != parent, NULL);

    /* child must not be an ancestor of parent: detaching it below would detach
     * the whole subtree containing parent */
    if(xmlSecIsDescendant(parent, child)) {
        xmlSecInvalidDataError("child is an ancestor of parent", NULL);
        return(NULL);
    }

    /* libxml2 < 2.13.0: xmlAddChild() does not unlink a node that is attached
     * to a different parent, which would corrupt the old parent's children
     * list, so detach the child from that parent first (a no-op for a
     * detached child or for a child of @p parent) */
    if((child->parent != NULL) && (child->parent != parent)) {
        xmlUnlinkNode(child);
    }

    /* LibXML2 merges adjacent TEXT nodes into a single node, so we need to track if the child is a text node */
    textNode = (child->type == XML_TEXT_NODE) ? 1 : 0;

    if(parent->children == NULL) {
        text = xmlNewText(xmlSecGetDefaultLineFeed());
        if(text == NULL) {
            xmlSecXmlError("xmlNewText", NULL);
            return(NULL);
        }
        childAdded = xmlAddChild(parent, text);
        if(childAdded == NULL) {
            xmlSecXmlError("xmlAddChild", NULL);
            xmlFreeNode(text);
            return(NULL);
        }
    }

    childAdded = xmlAddChild(parent, child);
    if(childAdded == NULL) {
        xmlSecXmlError("xmlAddChild", NULL);
        return(NULL);
    }

    text = xmlNewText(xmlSecGetDefaultLineFeed());
    if(text == NULL) {
        xmlSecXmlError("xmlNewText", NULL);
        return(NULL);
    }
    childAdded = xmlAddChild(parent, text);
    if(childAdded == NULL) {
        xmlSecXmlError("xmlAddChild", NULL);
        xmlFreeNode(text);
        return(NULL);
    }

    /* libxml2's xmlAddChild() merges an adjacent TEXT child into the
     * previous TEXT sibling and frees the node it was given */
    return((textNode == 0) ? child : childAdded);
}

/**
 * @brief Finds or creates an empty child element by name and namespace.
 * @details Searches a direct child of the @p parent node having given name and
 * namespace href. If not found then an element node with given name / namespace
 * is added.
 * @param parent the pointer to XML node.
 * @param name the name.
 * @param ns the namespace href (may be NULL).
 * @return the pointer to the found or created node; or NULL if an error occurs.
 */
xmlNodePtr
xmlSecEnsureEmptyChild(xmlNodePtr parent, const xmlChar *name, const xmlChar *ns) {
    xmlNodePtr cur = NULL;
    xmlNodePtr tmp;
    int ret;

    xmlSecAssert2(parent != NULL, NULL);
    xmlSecAssert2(name != NULL, NULL);

    /* try to find an empty node first */
    tmp = xmlSecFindChild(parent, name, ns);
    while(tmp != NULL) {
        ret = xmlSecIsEmptyNode(tmp);
        if(ret < 0) {
            xmlSecInternalError("xmlSecIsEmptyNode", NULL);
            return(NULL);
        } else if(ret == 1) {
            /* found! */
            return(tmp);
        }
        /* remember that we found this node */
        cur = tmp;
        tmp = xmlSecFindSibling(tmp->next, name, ns);
    }

    /* if not found then either add next or add at the end */
    if(cur == NULL) {
        cur = xmlSecAddChild(parent, name, ns);
    } else {
        cur = xmlSecAddNextSibling(cur, name, ns);
    }
    if(cur == NULL) {
        xmlSecInternalError2("xmlSecAddChild or xmlSecAddNextSibling", NULL,
                             "nodeName=%s", xmlSecErrorsSafeString(name));
        return(NULL);
    }
    return(cur);
}

/**
 * @brief Adds a new next-sibling element with the given name and namespace.
 * @details Adds next sibling to the node @p node with given @p name and namespace @p ns.
 * @param node the pointer to an XML node.
 * @param name the new node name.
 * @param ns the new node namespace.
 * @return pointer to the new node or NULL if an error occurs.
 */
xmlNodePtr
xmlSecAddNextSibling(xmlNodePtr node, const xmlChar *name, const xmlChar *ns) {
    xmlNodePtr cur;
    xmlNodePtr text;

    xmlSecAssert2(node != NULL, NULL);
    xmlSecAssert2(name != NULL, NULL);

    cur = xmlNewNode(NULL, name);
    if(cur == NULL) {
        xmlSecXmlError("xmlNewNode", NULL);
        return(NULL);
    }
    if(xmlAddNextSibling(node, cur) == NULL) {
        xmlSecXmlError("xmlAddNextSibling", NULL);
        xmlFreeNode(cur);
        return(NULL);
    }

    /* namespaces support */
    if(ns != NULL) {
        xmlNsPtr nsPtr;

        /* find namespace by href and check that its prefix is not overwritten */
        nsPtr = xmlSearchNsByHref(cur->doc, cur, ns);
        if((nsPtr == NULL) || (xmlSearchNs(cur->doc, cur, nsPtr->prefix) != nsPtr)) {
            nsPtr = xmlNewNs(cur, ns, NULL);
            if(nsPtr == NULL) {
                xmlSecXmlError("xmlNewNs", NULL);
                xmlUnlinkNode(cur);
                xmlFreeNode(cur);
                return(NULL);
            }
        }
        xmlSetNs(cur, nsPtr);
    }

    text = xmlNewText(xmlSecGetDefaultLineFeed());
    if(text == NULL) {
        xmlSecXmlError("xmlNewText", NULL);
        xmlUnlinkNode(cur);
        xmlFreeNode(cur);
        return(NULL);
    }
    if(xmlAddNextSibling(cur, text) == NULL) {
        xmlSecXmlError("xmlAddNextSibling", NULL);
        xmlFreeNode(text);
        xmlUnlinkNode(cur);
        xmlFreeNode(cur);
        return(NULL);
    }

    return(cur);
}

/**
 * @brief Adds a new previous-sibling element with the given name and namespace.
 * @details Adds prev sibling to the node @p node with given @p name and namespace @p ns.
 * @param node the pointer to an XML node.
 * @param name the new node name.
 * @param ns the new node namespace.
 * @return pointer to the new node or NULL if an error occurs.
 */
xmlNodePtr
xmlSecAddPrevSibling(xmlNodePtr node, const xmlChar *name, const xmlChar *ns) {
    xmlNodePtr cur;
    xmlNodePtr text;

    xmlSecAssert2(node != NULL, NULL);
    xmlSecAssert2(name != NULL, NULL);

    cur = xmlNewNode(NULL, name);
    if(cur == NULL) {
        xmlSecXmlError("xmlNewNode", NULL);
        return(NULL);
    }
    if(xmlAddPrevSibling(node, cur) == NULL) {
        xmlSecXmlError("xmlAddPrevSibling", NULL);
        xmlFreeNode(cur);
        return(NULL);
    }

    /* namespaces support */
    if(ns != NULL) {
        xmlNsPtr nsPtr;

        /* find namespace by href and check that its prefix is not overwritten */
        nsPtr = xmlSearchNsByHref(cur->doc, cur, ns);
        if((nsPtr == NULL) || (xmlSearchNs(cur->doc, cur, nsPtr->prefix) != nsPtr)) {
            nsPtr = xmlNewNs(cur, ns, NULL);
            if(nsPtr == NULL) {
                xmlSecXmlError("xmlNewNs", NULL);
                xmlUnlinkNode(cur);
                xmlFreeNode(cur);
                return(NULL);
            }
        }
        xmlSetNs(cur, nsPtr);
    }

    text = xmlNewText(xmlSecGetDefaultLineFeed());
    if(text == NULL) {
        xmlSecXmlError("xmlNewText", NULL);
        xmlUnlinkNode(cur);
        xmlFreeNode(cur);
        return(NULL);
    }
    if(xmlAddPrevSibling(node, text) == NULL) {
        xmlSecXmlError("xmlAddPrevSibling", NULL);
        xmlFreeNode(text);
        xmlUnlinkNode(cur);
        xmlFreeNode(cur);
        return(NULL);
    }

    return(cur);
}

/**
 * @brief Searches for the first element node at or after @p cur.
 * @param cur the pointer to an XML node.
 * @return the pointer to the first element node at or after @p cur or NULL
 * if it is not found.
 */
xmlNodePtr
xmlSecGetNextElementNode(xmlNodePtr cur) {

    while((cur != NULL) && (cur->type != XML_ELEMENT_NODE)) {
        cur = cur->next;
    }
    return(cur);
}

/* returns 1 if node is a descendant of potentialAncestor, 0 otherwise */
static int
xmlSecIsDescendant(xmlNodePtr node, xmlNodePtr potentialAncestor) {
    xmlNodePtr cur;

    /* fast path */
    if(node->doc != potentialAncestor->doc) {
        return(0);
    }

    /* slow path */
    for(cur = node->parent; cur != NULL; cur = cur->parent) {
        if(cur == potentialAncestor) {
            return(1);
        }
    }
    return(0);
}

/**
 * @brief Swaps a node with a new node in the XML tree.
 * @details Swaps the @p node and @p newNode in the XML tree. Both the old
 * and the new node must have the same node type.
 *
 * @param node the current node.
 * @param newNode the new node.
 * @return 0 on success or a negative value if an error occurs. On error, the state of
 * the @p newNode is undefined and the caller should not make any assumptions about it.
 * The recommended way is to release it with xmlUnlinkNode(newNode); xmlFreeNode(newNode);
 * immediately.
 */
int
xmlSecReplaceNode(xmlNodePtr node, xmlNodePtr newNode) {
    return xmlSecReplaceNodeAndReturn(node, newNode, NULL);
}

/**
 * @brief Swaps a node with another and optionally returns the replaced node.
 * @details Swaps the @p node and @p newNode in the XML tree. Both the old
 * and the new node must have the same node type.
 *
 * @param node the current node.
 * @param newNode the new node.
 * @param replaced the pointer to receive the replaced node; when NULL is given,
 * the replaced node is released internally
 *
 * @return 0 on success or a negative value if an error occurs. On error, the state of
 * the @p newNode is undefined and the caller should not make any assumptions about it.
 * The recommended way is to release it with xmlUnlinkNode(newNode); xmlFreeNode(newNode);
 * immediately.
 */
int
xmlSecReplaceNodeAndReturn(xmlNodePtr node, xmlNodePtr newNode, xmlNodePtr* replaced) {
    xmlNodePtr oldNode;

    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(newNode != NULL, -1);
    xmlSecAssert2(node != newNode, -1);
    xmlSecAssert2(node->type == newNode->type, -1);

    /* neither node nor newNode may be a descendant of the other */
    if(xmlSecIsDescendant(node, newNode)) {
        xmlSecInvalidDataError("node is a descendant of newNode", NULL);
        return(-1);
    }
    if(xmlSecIsDescendant(newNode, node)) {
        xmlSecInvalidDataError("newNode is a descendant of node", NULL);
        return(-1);
    }

    if((node->doc != NULL) && (xmlDocGetRootElement(node->doc) == node)) {
        /* Handle Root node */
        oldNode = xmlDocSetRootElement(node->doc, newNode);
        if(oldNode == NULL) {
            xmlSecXmlError("xmlDocSetRootElement", NULL);
            return(-1);
        }
    } else {
        /* Handle generic structural replacement */
        oldNode = xmlReplaceNode(node, newNode);
        if(oldNode == NULL) {
            xmlSecXmlError("xmlReplaceNode", NULL);
            return(-1);
        }
    }

    /* Return or free the unlinked node */
    if(replaced != NULL) {
        (*replaced) = oldNode;
    } else {
        xmlUnlinkNode(oldNode);
        xmlFreeNode(oldNode);
    }

    return(0);
}


/**
 * @brief Replaces the content of @p node with @p newNode.
 * @details Replaces the content of @p node with @p newNode. The @p newNode
 * (name, namespace, attributes and subtree intact) is detached from its
 * current position and appended as the only child of @p node. The previous
 * content of @p node is removed.
 * The function returns an error if one node is a descendant of the other.
 *
 * @param node the current node.
 * @param newNode the new node.
 * @return 0 on success or a negative value if an error occurs. On error, the state of
 * the @p newNode is undefined and the caller should not make any assumptions about it.
 * The recommended way is to release it with xmlUnlinkNode(newNode); xmlFreeNode(newNode);
 * immediately.
 */
int
xmlSecReplaceContent(xmlNodePtr node, xmlNodePtr newNode) {
    return(xmlSecReplaceContentAndReturn(node, newNode, NULL));
}

/**
 * @brief Replaces the content of @p node with @p newNode, optionally returning the replaced content.
 * @details Replaces the content of @p node with @p newNode. The @p newNode
 * (name, namespace, attributes and subtree intact) is detached from its
 * current position and appended as the only child of @p node. The previous
 * content of @p node is detached and returned through @p replaced as a linked
 * list in the original order, or removed if @p replaced is NULL. If @p node
 * had no content, @p replaced is set to NULL. The caller owns the returned
 * list and should release it with xmlFreeNodeList().
 * The function returns an error if one node is a descendant of the other.
 *
 * @param node the current node.
 * @param newNode the new node.
 * @param replaced the pointer to receive the replaced content; when NULL is given,
 * the replaced content is released internally
 *
 * @return 0 on success or a negative value if an error occurs. On error, the state of
 * the @p newNode is undefined and the caller should not make any assumptions about it.
 * The recommended way is to release it with xmlUnlinkNode(newNode); xmlFreeNode(newNode);
 * immediately.
 */
int
xmlSecReplaceContentAndReturn(xmlNodePtr node, xmlNodePtr newNode, xmlNodePtr *replaced) {
    xmlNodePtr cur, next, tail;

    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(newNode != NULL, -1);
    xmlSecAssert2(node != newNode, -1);

    /* neither node nor newNode may be a descendant of the other */
    if(xmlSecIsDescendant(node, newNode)) {
        xmlSecInvalidDataError("node is a descendant of newNode", NULL);
        return(-1);
    }
    if(xmlSecIsDescendant(newNode, node)) {
        xmlSecInvalidDataError("newNode is a descendant of node", NULL);
        return(-1);
    }

    /* return the old nodes if requested */
    if(replaced != NULL) {
        (*replaced) = tail = NULL;
        for(cur = node->children; (cur != NULL); cur = next) {
            next = cur->next;
            /* unlink cur and append it to the detached *replaced list;
             * xmlUnlinkNode() does not merge text nodes, so cur stays valid */
            xmlUnlinkNode(cur);
            if(tail != NULL) {
                tail->next = cur;
                cur->prev = tail;
            } else {
                (*replaced) = cur;
            }
            tail = cur;
        }
    } else {
        /* just delete the content */
        if(xmlSecNodeSetContent(node, NULL) < 0) {
            return(-1);
        }
    }

    /* move newNode into node */
    /*
     * Keep the document's children list consistent if newNode is the document
     * element but has no ->parent link (an inconsistent tree); for a
     * consistent tree xmlUnlinkNode() performs this fixup itself. Mirror what
     * xmlUnlinkNode() does and fix up the 'last' pointer too, otherwise the
     * source document would keep pointing at a node that just moved into the
     * target tree and any later append to the source document would corrupt it.
     */
    if((newNode->doc != NULL) && (newNode->doc->children == newNode)) {
        newNode->doc->children = newNode->next;
        if(newNode->next == NULL) {
            newNode->doc->last = newNode->prev;
        }
    }
    xmlUnlinkNode(newNode);

    if(xmlAddChildList(node, newNode) == NULL) {
        xmlSecXmlError("xmlAddChildList", xmlSecNodeGetName(node));
        /* don't try to recover the tree if adding the new node fails */
        if(replaced != NULL) {
            for(cur = (*replaced); cur != NULL; cur = next) {
                next = cur->next;
                xmlUnlinkNode(cur);
                xmlFreeNode(cur);
            }
            (*replaced) = NULL;
        }
        return(-1);
    }

    return(0);
}

static inline
void xmlSecUnlinkAndFreeNodesList(xmlNodePtr cur) {
    xmlNodePtr next;

    while(cur != NULL) {
        next = cur->next;
        xmlUnlinkNode(cur);
        xmlFreeNode(cur);
        cur = next;
    }
}

/**
 * @brief Replaces a node with parsed XML data from a buffer.
 * @details Swaps the @p node and the parsed XML data from the @p buffer in the XML tree.
 * @param node the current node.
 * @param buffer the XML data.
 * @param size the XML data size.
 * @return 0 on success or a negative value if an error occurs. In case of an error, the XML tree
 * state is undefined and might include partially replaced nodes.
 */
int
xmlSecReplaceNodeBuffer(xmlNodePtr node, const xmlSecByte *buffer, xmlSecSize size) {
    return xmlSecReplaceNodeBufferAndReturn(node, buffer, size, NULL);
}

/**
 * @brief Replaces a node with parsed XML data from a buffer, optionally returning the replaced node.
 * @details Swaps the @p node and the parsed XML data from the @p buffer in the XML tree. If @p buffer
 * is empty then the old node is simply removed without replacement. If @p node is the document root
 * element then the buffer must contain exactly one element and this element becomes the new document
 * root element; otherwise the resulting document would not be well formed. In particular, an empty
 * buffer cannot be used to remove the document root element: this is reported as an error.
 * @param node the current node.
 * @param buffer the XML data.
 * @param size the XML data size.
 * @param replaced the pointer to receive the replaced node; when NULL is given,
 * the replaced node is released internally
 * @return 0 on success or a negative value if an error occurs. In case of an error, the XML tree
 * state is undefined and might include partially replaced nodes.
 */
int
xmlSecReplaceNodeBufferAndReturn(xmlNodePtr node, const xmlSecByte *buffer, xmlSecSize size, xmlNodePtr *replaced) {
    xmlNodePtr results = NULL;
    xmlNodePtr next = NULL;
    int len;
    xmlParserErrors ret;

    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(node->parent != NULL, -1);
    xmlSecAssert2(node->doc != NULL, -1);
    xmlSecAssert2((buffer != NULL) || (size == 0), -1);

    /* parse buffer in the context of node's parent */
    if((buffer != NULL) && (size > 0)) {
#if (LIBXML_VERSION >= 21500)
        xmlChar *oldenc;
#else  /* (LIBXML_VERSION >= 21500) */
        const xmlChar *oldenc;
#endif /* (LIBXML_VERSION >= 21500) */

        XMLSEC_SAFE_CAST_SIZE_TO_INT(size, len, return(-1), NULL);
        oldenc = node->doc->encoding;
        node->doc->encoding = NULL;
        ret = xmlParseInNodeContext(node->parent, (const char*)buffer, len,
                xmlSecParserGetDefaultOptions(), &results);
        node->doc->encoding = oldenc;
        if(ret != XML_ERR_OK) {
            xmlSecXmlError("xmlParseInNodeContext", NULL);
            return(-1);
        }
        if(results == NULL) {
            xmlSecInvalidDataError("buffer does not contain any XML nodes", xmlSecNodeGetName(node));
            return(-1);
        }
    }

    /* The document root element needs a special handling: libxml2 stores the root
     * element's parent as the document itself, so the assert above does not exclude
     * it. Adding siblings to the root element (or replacing it with a text node)
     * would leave the document with several top level nodes or with a non element
     * root, i.e. with a document that is not well formed. Detect the root element
     * by comparing the node with the result of xmlDocGetRootElement() (the same
     * check as in xmlSecReplaceNodeAndReturn()): top level comments or processing
     * instructions around the root element do not affect the result. Note that
     * xmlDocGetRootElement() returns the first element child of the document, so
     * for a malformed document with several top level element nodes only the first
     * one is treated as the root and the remaining ones fall through to the generic
     * handling below (the parser cannot produce such documents). */
    if((node->type == XML_ELEMENT_NODE) && (xmlDocGetRootElement(node->doc) == node)) {
        xmlNodePtr oldRoot;

        /* an empty buffer must not be used to remove the document root element:
         * the result would be a document with no root element, which is not
         * well formed (see the comment above) */
        if(results == NULL) {
            xmlSecInvalidDataError("cannot remove the document root element", xmlSecNodeGetName(node));
            return(-1);
        }

        /* the replacement must be exactly one element node */
        if((results->next != NULL) || (results->type != XML_ELEMENT_NODE)) {
            xmlSecInvalidDataError("cannot replace the document root element with a non element fragment",
                xmlSecNodeGetName(node));
            xmlFreeNodeList(results);
            return(-1);
        }

        /* this unlinks the old root element and returns it to us */
        oldRoot = xmlDocSetRootElement(node->doc, results);
        if(oldRoot == NULL) {
            /* this should not happen: node is the document root element, so an
             * old root element must exist; a NULL return means an internal
             * failure inside xmlDocSetRootElement() (the new root is left
             * unlinked in the known libxml2 versions), but detach the parsed
             * nodes before releasing them anyway in case some version links
             * the new root into the document before failing */
            xmlSecXmlError("xmlDocSetRootElement", xmlSecNodeGetName(node));
            xmlUnlinkNode(results);
            xmlFreeNodeList(results);
            return(-1);
        }
#if LIBXML_VERSION >= 21300
    } else if(node->next != NULL) {
        xmlNodePtr nextSibling = node->next;

        /* we have next sibling, unlink the current node first
         * and then add nodes before next sibling */
        xmlUnlinkNode(node);

        /* add new nodes */
        while (results != NULL) {
            next = results->next;
            if(xmlAddPrevSibling(nextSibling, results) == NULL) {
                xmlSecXmlError("xmlAddPrevSibling", NULL);
                /* release the current node separately since it might have been linked into the tree already */
                xmlUnlinkNode(results);
                xmlFreeNode(results);
                /* release all remaining parsed nodes */
                xmlSecUnlinkAndFreeNodesList(next);
                /* release the old node (already unlinked) */
                xmlFreeNode(node);
                return(-1);
            }
            results = next;
        }
    } else {
        xmlNodePtr parent = node->parent;

        /* this is the last sibling, unlink the current node first
         * and then add nodes as children at the end */
        xmlUnlinkNode(node);

        /* add new nodes */
        while (results != NULL) {
            next = results->next;
            if(xmlAddChild(parent, results) == NULL) {
                xmlSecXmlError("xmlAddChild", NULL);
                /* release the current node separately since it might have been linked into the tree already */
                xmlUnlinkNode(results);
                xmlFreeNode(results);
                /* release all remaining parsed nodes */
                xmlSecUnlinkAndFreeNodesList(next);
                /* release the old node (already unlinked) */
                xmlFreeNode(node);
                return(-1);
            }
            results = next;
        }
    }
#else /* LIBXML_VERSION >= 21300 */
    } else {
        xmlNodePtr dummy;

        /* libxml2 < 2.13.0 coalesce the text nodes after the node is unlinked which produces
         * wrong results. Fix it by first inserting a dummy and then replacing the node.
         * Use a comment node to keep this safe for top-level document children. */
        dummy = xmlNewDocComment(node->doc, BAD_CAST "xmlsec-temp");
        if(dummy == NULL) {
            xmlSecXmlError("xmlNewDocComment", NULL);
            xmlSecUnlinkAndFreeNodesList(results);
            return(-1);
        }
        if(xmlAddNextSibling(node, dummy) == NULL) {
            xmlSecXmlError("xmlAddNextSibling", NULL);
            xmlFreeNode(dummy);
            xmlSecUnlinkAndFreeNodesList(results);
            return(-1);
        }

        /* now we can remove node */
        xmlUnlinkNode(node);

        /* add new nodes */
        while (results != NULL) {
            next = results->next;
            if(xmlAddPrevSibling(dummy, results) == NULL) {
                xmlSecXmlError("xmlAddPrevSibling", NULL);
                /* release the current node and all remaining parsed nodes
                 * (unlinking is required in case the failed node is still
                 * linked in the parsed nodes list) */
                xmlSecUnlinkAndFreeNodesList(results);
                /* release the old node */
                xmlFreeNode(node);
                /* release dummy node */
                xmlUnlinkNode(dummy);
                xmlFreeNode(dummy);
                return(-1);
            }
            results = next;
        }

        /* remove the dummy node */
        xmlUnlinkNode(dummy);
        xmlFreeNode(dummy);
    }
#endif /* LIBXML_VERSION >= 21300 */

    /* return the old node if requested */
    if(replaced != NULL) {
        (*replaced) = node;
    } else {
        xmlFreeNode(node);
    }

    return(0);
}

/**
 * @brief Encodes special characters in a buffer and sets it as node content.
 * @details Encodes "special" characters in the @p buffer and sets the result
 * as the node content.
 * @param node the pointer to an XML node.
 * @param buffer the pointer to the node content.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecNodeEncodeAndSetContent(xmlNodePtr node, const xmlChar* buffer) {
    xmlSecAssert2(node != NULL, -1);

    if(buffer != NULL) {
        xmlChar * tmp;
        tmp = xmlEncodeSpecialChars(node->doc, buffer);
        if (tmp == NULL) {
            xmlSecXmlError("xmlEncodeSpecialChars", NULL);
            return(-1);
        }
        if(xmlSecNodeSetContent(node, tmp) < 0) {
            xmlFree(tmp);
            return(-1);
        }
        xmlFree(tmp);
    } else {
        if(xmlSecNodeSetContent(node, NULL) < 0) {
            return(-1);
        }
    }
    return(0);
}


typedef struct {
    xmlDocPtr doc;
    const xmlChar** ids;
    const xmlChar* nsHref;
    int checkNs;
    const xmlChar* nodeName;
    const xmlChar* nodeNsHref;
} xmlSecAddIDsCtx;

/* fail on any error during ID registration except duplicate IDs, the caller is
 * responsible for providing correct ID attributes (e.g. non-empty)*/
static int
xmlSecAddIDsCallback(xmlNodePtr cur, void* data) {
    xmlSecAddIDsCtx* ctx = (xmlSecAddIDsCtx*)data;
    xmlAttrPtr attr;
    xmlAttrPtr tmp;
    xmlChar* value;
    int ii;

    xmlSecAssert2(ctx != NULL, XMLSEC_TREE_WALK_ERROR);

    /* we only care about element nodes which can only be children of the doc or another element nodes */
    if((cur->type == XML_DOCUMENT_NODE) || (cur->type == XML_HTML_DOCUMENT_NODE)) {
        return(XMLSEC_TREE_WALK_CONTINUE);
    }
    if(cur->type != XML_ELEMENT_NODE) {
        return(XMLSEC_TREE_WALK_CONTINUE_NO_CHILDREN);
    }

    /* if needed, only elements with the given name (and namespace) qualify */
    if(ctx->nodeName != NULL) {
        if(xmlStrEqual(cur->name, ctx->nodeName) == 0) {
            return(XMLSEC_TREE_WALK_CONTINUE);
        }
        if(ctx->nodeNsHref != NULL) {
            const xmlChar* nsHref = xmlSecGetNodeNsHref(cur);

            /* an empty ns href matches empty or no namespace, the same as a NULL ns href
             * returned by xmlSecGetNodeNsHref (e.g. for xmlns="") */
            if(ctx->nodeNsHref[0] == '\0') {
                if((nsHref != NULL) && (nsHref[0] != '\0')) {
                    return(XMLSEC_TREE_WALK_CONTINUE);
                }
            } else {
                if((nsHref == NULL) || (xmlStrEqual(nsHref, ctx->nodeNsHref) == 0)) {
                    return(XMLSEC_TREE_WALK_CONTINUE);
                }
            }
        }
    }

    for(attr = cur->properties; attr != NULL; attr = attr->next) {
        for(ii = 0; ctx->ids[ii] != NULL; ++ii) {
            /* check attribute name */
            if(xmlStrEqual(attr->name, ctx->ids[ii]) == 0) {
                continue;
            }

            /* if needed, check that the attribute namespace matches */
            if(ctx->checkNs != 0) {
                const xmlChar * href = (attr->ns != NULL) ? attr->ns->href : NULL;

                /* compare the namespace href of the attribute with the expected one */
                if((ctx->nsHref == NULL) && (href != NULL)) {
                    continue;
                } else if((ctx->nsHref != NULL) && (href == NULL)) {
                    continue;
                } else if((ctx->nsHref != NULL) && (href != NULL) && (xmlStrEqual(ctx->nsHref, href) == 0)) {
                    continue;
                }
            }

            /* skip empty values for the attributes*/
            value = xmlNodeListGetString(ctx->doc, attr->children, 1);
            if((value == NULL) || ((*value) == '\0')) {
                xmlFree(value);
                continue;
            }

            /* check if the ID is already registered */
            tmp = xmlGetID(ctx->doc, value);
            if(tmp != NULL) {
                if(tmp != attr) {
                    xmlSecInvalidStringDataError("id", value, "unique id (id already defined)", NULL);
                    /* ignore error */
                }
                xmlFree(value);
                continue;
            }

            /* finally add new ID */
            if(xmlAddID(NULL, ctx->doc, value, attr) == NULL) {
                xmlSecXmlError("xmlAddID", NULL);
                xmlFree(value);
                return(XMLSEC_TREE_WALK_ERROR);
            }

            /* done */
            xmlFree(value);
        }
    }

    return(XMLSEC_TREE_WALK_CONTINUE); /* continue walk */
}

/* Walks the subtree rooted at @p node (or every root element of @p doc when
 * @p node is NULL or the document node) registering IDs per @p ctx. */
static int
xmlSecAddIDsWalk(xmlDocPtr doc, xmlNodePtr node, xmlSecAddIDsCtx* ctx) {
    xmlNodePtr cur;
    int ret;

    if((node != NULL) && (node->type == XML_ELEMENT_NODE)) {
        ret = xmlSecDepthFirstTreeWalk(node, xmlSecAddIDsCallback, ctx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecDepthFirstTreeWalk", NULL);
            return(-1);
        }
    } else if(
        (node == NULL) ||
        (node->type == XML_DOCUMENT_NODE) ||
        (node->type == XML_HTML_DOCUMENT_NODE)
    ) {
        for(cur = doc->children; cur != NULL; cur = cur->next) {
            if(cur->type != XML_ELEMENT_NODE) {
                continue;
            }
            ret = xmlSecDepthFirstTreeWalk(cur, xmlSecAddIDsCallback, ctx);
            if(ret < 0) {
                xmlSecInternalError("xmlSecDepthFirstTreeWalk", NULL);
                return(-1);
            }
        }
    }
    return(0);
}

/**
 * @brief Deprecated (use #xmlSecAddIDsWithNs instead). Registers ID attributes
 * from a node subtree in the document's ID table without checking namespace.
 * @details Walks through @p node and all of its children and adds all attributes
 * from the @p ids list to the @p doc document IDs attributes hash. Attributes
 * with a value already registered for another attribute are skipped.
 * Note that @p doc must be the document @p node belongs to; the behavior
 * is unspecified if it is not.
 * Passing NULL or the document node registers the IDs of every root element of
 * @p doc; passing a node that is neither an element nor the document (e.g. a
 * text or attribute node) registers nothing, because only element nodes carry
 * attributes.
 * @param doc the pointer to an XML document.
 * @param node the pointer to an XML node.
 * @param ids the pointer to a NULL terminated list of ID attributes.
 */
void
xmlSecAddIDs(xmlDocPtr doc, xmlNodePtr node, const xmlChar** ids) {
    xmlSecAddIDsCtx ctx;
    int ret;

    xmlSecAssert(doc != NULL);
    xmlSecAssert(ids != NULL);

    ctx.doc = doc;
    ctx.ids = ids;
    ctx.nsHref = NULL;
    ctx.checkNs = 0; /* legacy mode */
    ctx.nodeName = NULL;
    ctx.nodeNsHref = NULL;

    ret = xmlSecAddIDsWalk(doc, node, &ctx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecAddIDs", NULL);
        return;
    }
}

/**
 * @brief Registers ID attributes from a node subtree in the document's ID table
 * for the given namespace.
 * @details Walks through @p node and all of its children and adds all attributes
 * from the @p ids list to the @p doc document IDs attributes hash. Attributes
 * with a value already registered for another attribute are skipped.
 * Note that @p doc must be the document @p node belongs to; the behavior
 * is unspecified if it is not.
 * Passing NULL or the document node registers the IDs of every root element of
 * @p doc; passing a node that is neither an element nor the document (e.g. a
 * text or attribute node) registers nothing, because only element nodes carry
 * attributes.
 * @param doc the pointer to an XML document.
 * @param node the pointer to an XML node.
 * @param ids the pointer to a NULL terminated list of ID attributes.
 * @param nsHref the namespace href the ID attributes must be qualified with;
 *        when NULL, only unqualified (namespace-less) ID attributes are
 *        registered.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecAddIDsWithNs(
    xmlDocPtr doc,
    xmlNodePtr node,
    const xmlChar** ids,
    const xmlChar* nsHref
) {
    xmlSecAddIDsCtx ctx;

    xmlSecAssert2(doc != NULL, -1);
    xmlSecAssert2(ids != NULL, -1);

    ctx.doc = doc;
    ctx.ids = ids;
    ctx.nsHref = nsHref;
    ctx.checkNs = 1; /* check namespace */
    ctx.nodeName = NULL;
    ctx.nodeNsHref = NULL;

    return(xmlSecAddIDsWalk(doc, node, &ctx));
}

/**
 * @brief Registers ID attributes from a node subtree in the document's ID table,
 * but only on elements with the given name.
 * @details Walks through @p node and all of its children and adds attributes
 * from the @p ids list to the @p doc document IDs attributes hash, but only
 * for elements whose local name is @p nodeName. Unlike
 * #xmlSecAddIDsWithNs, the namespace of the attributes themselves is not
 * checked: qualified and unqualified attributes with a matching name are
 * both registered. Attributes with an empty value and attributes with a
 * value already registered for another attribute are skipped.
 * Note that @p doc must be the document @p node belongs to; the behavior
 * is unspecified if it is not.
 * Passing NULL or the document node registers the IDs of every root element of
 * @p doc; passing a node that is neither an element nor the document (e.g. a
 * text or attribute node) registers nothing, because only element nodes carry
 * attributes.
 * @param doc the pointer to an XML document.
 * @param node the pointer to an XML node.
 * @param ids the pointer to a NULL terminated list of ID attributes.
 * @param nodeName the local name of the elements whose ID attributes are
 *        registered.
 * @param nodeNsHref the namespace href the elements must be qualified with;
 *        when NULL, elements in any namespace (including no namespace) match;
 *        an empty string matches only elements in no namespace (the same as
 *        #xmlSecGetNodeNsHref returning NULL, e.g. for xmlns="").
 *        The namespace is resolved the same way as by
 *        #xmlSecGetNodeNsHref, so elements in a default namespace match.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecAddIDsWithNodeName(
    xmlDocPtr doc,
    xmlNodePtr node,
    const xmlChar** ids,
    const xmlChar* nodeName,
    const xmlChar* nodeNsHref
) {
    xmlSecAddIDsCtx ctx;

    xmlSecAssert2(doc != NULL, -1);
    xmlSecAssert2(ids != NULL, -1);
    xmlSecAssert2(nodeName != NULL, -1);

    ctx.doc = doc;
    ctx.ids = ids;
    ctx.nsHref = NULL;
    ctx.checkNs = 0; /* attribute namespace is not checked */
    ctx.nodeName = nodeName;
    ctx.nodeNsHref = nodeNsHref;

    return(xmlSecAddIDsWalk(doc, node, &ctx));
}
/**
 * @brief Creates a new XML document with a single root node.
 * @details Creates a new XML tree with one root node @p rootNodeName.
 * @param rootNodeName the root node name.
 * @param rootNodeNs the root node namespace (optional).
 * @return pointer to the newly created tree or NULL if an error occurs.
 */
xmlDocPtr
xmlSecCreateTree(const xmlChar* rootNodeName, const xmlChar* rootNodeNs) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr oldRoot;
    xmlNsPtr ns;

    xmlSecAssert2(rootNodeName != NULL, NULL);

    /* create doc */
    doc = xmlNewDoc(BAD_CAST "1.0");
    if(doc == NULL) {
        xmlSecXmlError("xmlNewDoc", NULL);
        return(NULL);
    }

    /* create root node */
    root = xmlNewDocNode(doc, NULL, rootNodeName, NULL);
    if(root == NULL) {
        xmlSecXmlError2("xmlNewDocNode", NULL,
            "node=%s", xmlSecErrorsSafeString(rootNodeName));
        xmlFreeDoc(doc);
        return(NULL);
    }

    /* make sure to remove old root; a fresh document has none, so a NULL
     * return is both the success and (on libxml2 >= 2.13, where
     * xmlDocSetRootElement() can fail after unlinking the root) the
     * failure case: distinguish them by whether the root was linked */
    oldRoot = xmlDocSetRootElement(doc, root);
    if(oldRoot != NULL) {
        xmlUnlinkNode(oldRoot);
        xmlFreeNode(oldRoot);
    }
    if(doc->children == NULL) {
        xmlSecXmlError("xmlDocSetRootElement", NULL);
        xmlFreeNode(root);
        xmlFreeDoc(doc);
        return(NULL);
    }

    /* and set root node namespace */
    if(rootNodeNs != NULL) {
        ns = xmlNewNs(root, rootNodeNs, NULL);
        if(ns == NULL) {
            xmlSecXmlError2("xmlNewNs", NULL, "ns=%s", xmlSecErrorsSafeString(rootNodeNs));
            xmlFreeDoc(doc);
            return(NULL);
        }
        xmlSetNs(root, ns);
    }

    return(doc);
}

/**
 * @brief Checks whether a node is empty (whitespace only).
 * @details Checks whether the @p node has no element children and its character
 * data is only whitespace. Comments and processing instructions do not
 * contribute to the node content and are ignored.
 * @param node the node to check
 * @return 1 if @p node is empty, 0 otherwise or a negative value if an error occurs.
 */
int
xmlSecIsEmptyNode(xmlNodePtr node) {
    xmlChar* content;
    int res;

    xmlSecAssert2(node != NULL, -1);

    if(xmlSecGetNextElementNode(node->children) != NULL) {
        return(0);
    }

    /* xmlNodeGetContent returns NULL only on allocation failure (a node
     * without content yields an empty string) */
    content = xmlNodeGetContent(node);
    if(content == NULL) {
        xmlSecError(XMLSEC_ERRORS_HERE, NULL, "xmlNodeGetContent",
                    XMLSEC_ERRORS_R_MALLOC_FAILED, NULL);
        return(-1);
    }

    res = xmlSecIsEmptyString(content);
    xmlFree(content);
    return(res);
}

/**
 * @brief Checks whether a string contains only whitespace.
 * @details Checks whether the @p str is empty (i.e. contains only whitespace characters).
 * @param str the string to check
 * @return 1 if @p str is empty, 0 otherwise or a negative value if an error occurs.
 */
int
xmlSecIsEmptyString(const xmlChar* str) {
    xmlSecAssert2(str != NULL, -1);

    for( ;*str != '\0'; ++str) {
        if(!xmlIsBlank_ch((*str))) {
            return(0);
        }
    }
    return(1);
}


/* Helpers for XML Tree traversal */
#define xmlSecXmlNodePtrListId  (&xmlSecXmlNodePtrListKlass)
static xmlSecPtrListKlass xmlSecXmlNodePtrListKlass = {
    BAD_CAST "xml-node-ptr-list",
    NULL,   /* duplicateItem */
    NULL,   /* destroyItem */
    NULL,   /* debugDumpItem */
    NULL,   /* debugXmlDumpItem */
};

/* Returns 1 if @p node can have child nodes (i.e. its ->children member
 * is meaningful and may be traversed), or 0 otherwise. Namespace
 * declarations (xmlNs) have no ->children member, and text, CDATA,
 * comment, processing instruction and notation nodes never have
 * children, so they are not pushed. Attributes are included: their
 * ->children are the attribute value nodes. */
static int
xmlSecNodeCanHaveChildren(xmlNodePtr node) {
    switch(node->type) {
    case XML_ELEMENT_NODE:
    case XML_ATTRIBUTE_NODE:
    case XML_ENTITY_REF_NODE:
    case XML_ENTITY_NODE:
    case XML_DOCUMENT_NODE:
    case XML_DOCUMENT_TYPE_NODE:
    case XML_DOCUMENT_FRAG_NODE:
    case XML_HTML_DOCUMENT_NODE:
    case XML_DTD_NODE:
        return(1);
    default:
        return(0);
    }
}

/**
 * @brief Walks through the XML tree and calls a callback for each node.
 * @details Walks through the XML tree starting from @p node and calls @p callback for each node.
 * The traversal is pre-order depth-first (the nodes to visit are kept on a LIFO stack).
 * After a callback returns 1, the children of the node are pushed onto the
 * stack if the node can have children (see xmlSecNodeCanHaveChildren()).
 * The @p callback is called with the current node and @p data as parameters
 * and should return 1 to continue the walk (including the node's children),
 * 2 to continue the walk without visiting the node's children, 0 to stop
 * the walk, or a negative value to stop the walk with an error.
 * @param node the pointer to an XML node to start the walk from.
 * @param callback the callback function to call for each node.
 * @param data the pointer to data to pass to the callback function.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecDepthFirstTreeWalk(xmlNodePtr node, xmlSecTreeWalkCallback callback, void* data) {
    xmlSecPtrList stack;
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(callback != NULL, -1);

    if(node == NULL) {
        return(0);
    }

    ret = xmlSecPtrListInitialize(&stack, xmlSecXmlNodePtrListId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListInitialize", NULL);
        return(-1);
    }

    /* seed the stack */
    ret = xmlSecPtrListAdd(&stack, (xmlSecPtr)node);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListAdd", NULL);
        xmlSecPtrListFinalize(&stack);
        return(-1);
    }

    /* process the stack (LIFO order gives a pre-order depth-first traversal) */
    while((cur = (xmlNodePtr)xmlSecPtrListPopLast(&stack)) != NULL) {
        /* call the callback */
        ret = callback(cur, data);
        if(ret < 0) {
            /* stop with an error */
            xmlSecInternalError("callback", NULL);
            xmlSecPtrListFinalize(&stack);
            return(-1);
        } else if(ret == XMLSEC_TREE_WALK_STOP) {
            /* stop the walk */
            break;
        } else if(ret == XMLSEC_TREE_WALK_CONTINUE) {
            /* push children onto the stack in reverse order for correct
             * pre-order traversal, if the node can have children */
            if(xmlSecNodeCanHaveChildren(cur) != 0) {
                xmlNodePtr child;

                for(child = cur->last; child != NULL; child = child->prev) {
                    ret = xmlSecPtrListAdd(&stack, (xmlSecPtr)child);
                    if(ret < 0) {
                        xmlSecInternalError("xmlSecPtrListAdd", NULL);
                        xmlSecPtrListFinalize(&stack);
                        return(-1);
                    }
                }
            }
        } else if(ret == XMLSEC_TREE_WALK_CONTINUE_NO_CHILDREN) {
            /* continue the walk but skip children */
        } else {
            xmlSecInvalidDataError("callback returned invalid value", NULL);
            xmlSecPtrListFinalize(&stack);
            return(-1);
        }
    }

    /* done */
    xmlSecPtrListFinalize(&stack);
    return(0);
}


/**
 * @brief Encodes an XML string and writes it to a file.
 * @details Encodes the @p str (e.g. replaces '&' with '&amp;') and writes it to @p file.
 * If @p str is NULL then the literal string "NULL" is written (consistent with the
 * other debug / XML dump functions in the library).
 * @param file the file to write the XML string to
 * @param str the string, may be NULL.
 * @return the number of characters written or a negative value if an error occurs.
 */
int
xmlSecPrintXmlString(FILE * file, const xmlChar * str) {
    int res;

    xmlSecAssert2(file != NULL, -1);

    if(str != NULL) {
        xmlChar * encoded_str = NULL;
        encoded_str = xmlEncodeSpecialChars(NULL, str);
        if(encoded_str == NULL) {
            xmlSecXmlError2("xmlEncodeSpecialChars", NULL,
                            "string=%s", xmlSecErrorsSafeString(str));
            return(-1);
        }

        res = fprintf(file, "%s", (const char*)encoded_str);
        xmlFree(encoded_str);
    } else {
        res = fprintf(file, "NULL");
    }

    if(res < 0) {
        xmlSecIOError("fprintf", NULL, NULL);
        return(-1);
    }
    return(res);
}

/**
 * @brief DEPRECATED: Creates a QName string from a namespace href and a local name (only used by the deprecated QName <-> Integer and QName <-> Bitmask mapping helpers).
 * @details Creates QName (prefix:local) from @p href and @p local in the context of the @p node.
 * Caller is responsible for freeing returned string with xmlFree.
 * @param node the context node.
 * @param href the QName href (can be NULL).
 * @param local the QName local part.
 * @return qname or NULL if an error occurs.
 */
xmlChar*
xmlSecGetQName(xmlNodePtr node, const xmlChar* href, const xmlChar* local) {
    xmlChar* qname;
    xmlNsPtr ns;
    int ret;

    xmlSecAssert2(node != NULL, NULL);
    xmlSecAssert2(local != NULL, NULL);

    /* we don't want to create a namespace node ourselves because
     * it might cause collisions */
    ns = xmlSearchNsByHref(node->doc, node, href);
    if((ns == NULL) && (href != NULL)) {
        xmlSecXmlError2("xmlSearchNsByHref", NULL,
                        "node=%s", xmlSecErrorsSafeString(node->name));
        return(NULL);
    }

    if((ns != NULL) && (ns->prefix != NULL)) {
        xmlSecSize size;
        xmlSecSize localSize, prefixSize;
        int len;

        /* use strlen() (size_t) instead of xmlStrlen(): the latter returns
         * 0 for strings longer than INT_MAX, which would slip past the
         * size guards below and allocate a too-small buffer */
        localSize = strlen((const char*)local);
        prefixSize = strlen((const char*)ns->prefix);
        if(prefixSize > (XMLSEC_SIZE_MAX - 2)) {
            xmlSecInvalidSizeMoreThanError("prefix size", prefixSize, (XMLSEC_SIZE_MAX - 2), NULL);
            return(NULL);
        }
        if(localSize > (XMLSEC_SIZE_MAX - prefixSize - 2)) {
            xmlSecInvalidSizeMoreThanError("size", localSize, (XMLSEC_SIZE_MAX - prefixSize - 2), NULL);
            return(NULL);
        }
        size = localSize + prefixSize + 2;
        XMLSEC_SAFE_CAST_SIZE_TO_INT(size, len, return(NULL), NULL);

        qname = (xmlChar *)xmlMalloc(size);
        if(qname == NULL) {
            xmlSecMallocError(size, NULL);
            return(NULL);
        }

        ret = xmlStrPrintf(qname, len, "%s:%s", ns->prefix, local);
        if((ret < 0) || (ret != (len - 1))) {
            /* ret is the would-be length: anything but exactly len - 1
             * means the buffer was too small and the result truncated */
            xmlSecXmlError("xmlStrPrintf", NULL);
            xmlFree(qname);
            return(NULL);
        }
    } else {
        qname = xmlStrdup(local);
        if(qname == NULL) {
            xmlSecStrdupError(local, NULL);
            return(NULL);
        }
    }


    return(qname);
}


/******************************************************************************
 *
 * QName <-> Integer mapping
 *
 *****************************************************************************/
/**
 * @brief DEPRECATED: Maps integer @p intValue to a QName.
 * @param info the qname<->integer mapping information.
 * @param intValue the integer value.
 * @return the QName info that is mapped to @p intValue or NULL if such value
 * is not found.
 */
xmlSecQName2IntegerInfoConstPtr
xmlSecQName2IntegerGetInfo(xmlSecQName2IntegerInfoConstPtr info, int intValue) {
    unsigned int ii;

    xmlSecAssert2(info != NULL, NULL);

    for(ii = 0; info[ii].qnameLocalPart != NULL; ii++) {
        if(info[ii].intValue == intValue) {
            return(&info[ii]);
        }
    }

    return(NULL);
}

/**
 * @brief DEPRECATED: Maps a QName to an integer value.
 * @details Maps a qname to an integer and returns it in @p intValue. Note that
 * the @p qnameHref and @p qnameLocalPart parameters are in the opposite order
 * to the corresponding parameters of xmlSecQName2BitMaskGetBitMask().
 * @param info the qname<->integer mapping information.
 * @param qnameHref the qname href value.
 * @param qnameLocalPart the qname local part value.
 * @param intValue the pointer to result integer value.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecQName2IntegerGetInteger(xmlSecQName2IntegerInfoConstPtr info,
                             const xmlChar* qnameHref, const xmlChar* qnameLocalPart,
                             int* intValue) {
    unsigned int ii;

    xmlSecAssert2(info != NULL, -1);
    xmlSecAssert2(qnameLocalPart != NULL, -1);
    xmlSecAssert2(intValue != NULL, -1);

    for(ii = 0; info[ii].qnameLocalPart != NULL; ii++) {
        if(xmlStrEqual(info[ii].qnameLocalPart, qnameLocalPart) &&
           xmlStrEqual(info[ii].qnameHref, qnameHref)) {
            (*intValue) = info[ii].intValue;
            return(0);
        }
    }

    return(-1);
}

/**
 * @brief DEPRECATED: Converts a QName string to an integer value.
 * @details Converts @p qname into integer in context of @p node.
 * @param info the qname<->integer mapping information.
 * @param node the pointer to node.
 * @param qname the qname string.
 * @param intValue the pointer to result integer value.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecQName2IntegerGetIntegerFromString(xmlSecQName2IntegerInfoConstPtr info,
                                        xmlNodePtr node, const xmlChar* qname,
                                        int* intValue) {
    const xmlChar* qnameLocalPart = NULL;
    xmlChar* qnamePrefix = NULL;
    const xmlChar* qnameHref;
    xmlNsPtr ns;
    int ret;

    xmlSecAssert2(info != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(qname != NULL, -1);
    xmlSecAssert2(intValue != NULL, -1);

    qnameLocalPart = xmlStrchr(qname, ':');
    if(qnameLocalPart != NULL) {
        int qnameLen;

        XMLSEC_SAFE_CAST_PTRDIFF_TO_INT((qnameLocalPart - qname), qnameLen, return(-1), NULL);
        qnamePrefix = xmlStrndup(qname, qnameLen);
        if(qnamePrefix == NULL) {
            xmlSecStrdupError(qname, NULL);
            return(-1);
        }
        qnameLocalPart++;
    } else {
        qnamePrefix = NULL;
        qnameLocalPart = qname;
    }

    /* search namespace href: per XML Namespaces the default namespace does not
     * apply to QNames, so an unprefixed qname has no namespace */
    if(qnamePrefix != NULL) {
        ns = xmlSearchNs(node->doc, node, qnamePrefix);
        if(ns == NULL) {
            xmlSecXmlError2("xmlSearchNs", NULL, "node=%s", xmlSecErrorsSafeString(node->name));
            xmlFree(qnamePrefix);
            return(-1);
        }
        qnameHref = ns->href;
    } else {
        qnameHref = NULL;
    }

    /* and finally search for integer */
    ret = xmlSecQName2IntegerGetInteger(info, qnameHref, qnameLocalPart, intValue);
    if(ret < 0) {
        xmlSecInvalidNodeContentError3(node, NULL,
            "unknown value: qnameLocalPart=%s,qnameHref=%s",
            xmlSecErrorsSafeString(qnameLocalPart),
            xmlSecErrorsSafeString(qnameHref));
        if(qnamePrefix != NULL) {
            xmlFree(qnamePrefix);
        }
        return(-1);
    }

    if(qnamePrefix != NULL) {
        xmlFree(qnamePrefix);
    }
    return(0);
}


/**
 * @brief DEPRECATED: Creates a QName string from an integer value.
 * @details Creates qname string for @p intValue in context of given @p node. Caller
 * is responsible for freeing returned string with xmlFree().
 * @param info the qname<->integer mapping information.
 * @param node the pointer to node.
 * @param intValue the integer value.
 * @return pointer to newly allocated string on success or NULL if an error occurs.
 */
xmlChar*
xmlSecQName2IntegerGetStringFromInteger(xmlSecQName2IntegerInfoConstPtr info,
                                        xmlNodePtr node, int intValue) {
    xmlSecQName2IntegerInfoConstPtr qnameInfo;

    xmlSecAssert2(info != NULL, NULL);
    xmlSecAssert2(node != NULL, NULL);

    qnameInfo = xmlSecQName2IntegerGetInfo(info, intValue);
    if(qnameInfo == NULL) {
        xmlSecInternalError3("xmlSecQName2IntegerGetInfo", NULL,
                             "node=%s,intValue=%d",
                             xmlSecErrorsSafeString(node->name),
                             intValue);
        return(NULL);
    }

    return(xmlSecGetQName(node, qnameInfo->qnameHref, qnameInfo->qnameLocalPart));
}

/**
 * @brief DEPRECATED: Reads a node's content and converts it to an integer using QName mapping.
 * @details Reads the content of @p node and converts it to an integer using mapping
 * from @p info.
 * @param info the qname<->integer mapping information.
 * @param node the pointer to node.
 * @param intValue the pointer to result integer value.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecQName2IntegerNodeRead(xmlSecQName2IntegerInfoConstPtr info, xmlNodePtr node, int* intValue) {
    xmlChar* content = NULL;
    int ret;

    xmlSecAssert2(info != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(intValue != NULL, -1);

    content = xmlSecGetNodeContentAndTrim(node);
    if(content == NULL) {
        xmlSecInternalError2("xmlSecGetNodeContentAndTrim", NULL,
                        "node=%s", xmlSecErrorsSafeString(node->name));
        return(-1);
    }

    ret = xmlSecQName2IntegerGetIntegerFromString(info, node, content, intValue);
    if(ret < 0) {
        xmlSecInternalError3("xmlSecQName2IntegerGetIntegerFromString", NULL,
                             "node=%s,value=%s",
                             xmlSecErrorsSafeString(node->name),
                             xmlSecErrorsSafeString(content));
        xmlFree(content);
        return(-1);
    }

    xmlFree(content);
    return(0);
}

/**
 * @brief DEPRECATED: Creates a child node holding a QName string for an integer value.
 * @details Creates new child node in @p node and sets its value to @p intValue.
 * @param info the qname<->integer mapping information.
 * @param node the parent node.
 * @param nodeName the child node name.
 * @param nodeNs the child node namespace.
 * @param intValue the integer value.
 *
 * @return 0 on success or a negative value if an error occurs (on failure,
 * the state of the tree is undefined).
 */
int
xmlSecQName2IntegerNodeWrite(xmlSecQName2IntegerInfoConstPtr info, xmlNodePtr node,
                            const xmlChar* nodeName, const xmlChar* nodeNs, int intValue) {
    xmlNodePtr cur;
    xmlChar* qname = NULL;

    xmlSecAssert2(info != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(nodeName != NULL, -1);

    /* find and build qname */
    qname = xmlSecQName2IntegerGetStringFromInteger(info, node, intValue);
    if(qname == NULL) {
        xmlSecInternalError3("xmlSecQName2IntegerGetStringFromInteger", NULL,
                             "node=%s,intValue=%d",
                             xmlSecErrorsSafeString(node->name),
                             intValue);
        return(-1);
    }

    cur = xmlSecAddChild(node, nodeName, nodeNs);
    if(cur == NULL) {
        xmlSecInternalError3("xmlSecAddChild", NULL,
                             "nodeName=%s,intValue=%d",
                             xmlSecErrorsSafeString(nodeName),
                             intValue);
        xmlFree(qname);
        return(-1);
    }

    if(xmlSecNodeSetContent(cur, qname) < 0) {
        xmlFree(qname);
        return(-1);
    }
    xmlFree(qname);
    return(0);
}

/**
 * @brief DEPRECATED: Reads an attribute's QName value and converts it to an integer.
 * @details Gets the value of @p attrName attribute from @p node and converts it to integer
 * according to @p info.
 * @param info the qname<->integer mapping information.
 * @param node the element node.
 * @param attrName the attribute name.
 * @param intValue the pointer to result integer value.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecQName2IntegerAttributeRead(xmlSecQName2IntegerInfoConstPtr info, xmlNodePtr node,
                            const xmlChar* attrName, int* intValue) {
    xmlChar* attrValue;
    int ret;

    xmlSecAssert2(info != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(attrName != NULL, -1);
    xmlSecAssert2(intValue != NULL, -1);

    attrValue = xmlGetProp(node, attrName);
    if(attrValue == NULL) {
        xmlSecXmlError2("xmlGetProp", NULL, "node=%s", xmlSecErrorsSafeString(node->name));
        return(-1);
    }

    ret = xmlSecQName2IntegerGetIntegerFromString(info, node, attrValue, intValue);
    if(ret < 0) {
        xmlSecInternalError4("xmlSecQName2IntegerGetIntegerFromString", NULL,
                             "node=%s,attrName=%s,attrValue=%s",
                             xmlSecErrorsSafeString(node->name),
                             xmlSecErrorsSafeString(attrName),
                             xmlSecErrorsSafeString(attrValue));
        xmlFree(attrValue);
        return(-1);
    }

    xmlFree(attrValue);
    return(0);
}

/**
 * @brief DEPRECATED: Converts an integer to a QName and sets it as an attribute value.
 * @details Converts @p intValue to a qname and sets it to the value of
 * attribute @p attrName in @p node.
 * @param info the qname<->integer mapping information.
 * @param node the parent node.
 * @param attrName the name of attribute.
 * @param intValue the integer value.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecQName2IntegerAttributeWrite(xmlSecQName2IntegerInfoConstPtr info, xmlNodePtr node,
                            const xmlChar* attrName, int intValue) {
    xmlChar* qname;
    xmlAttrPtr attr;

    xmlSecAssert2(info != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(attrName != NULL, -1);

    /* find and build qname */
    qname = xmlSecQName2IntegerGetStringFromInteger(info, node, intValue);
    if(qname == NULL) {
        xmlSecInternalError4("xmlSecQName2IntegerGetStringFromInteger", NULL,
                             "node=%s,attrName=%s,intValue=%d",
                             xmlSecErrorsSafeString(node->name),
                             xmlSecErrorsSafeString(attrName),
                             intValue);
        return(-1);
    }

    attr = xmlSetProp(node, attrName, qname);
    if(attr == NULL) {
        xmlSecInternalError4("xmlSetProp", NULL,
                             "node=%s,attrName=%s,intValue=%d",
                             xmlSecErrorsSafeString(node->name),
                             xmlSecErrorsSafeString(attrName),
                             intValue);
        xmlFree(qname);
        return(-1);
    }

    xmlFree(qname);
    return(0);
}

/**
 * @brief DEPRECATED: Prints @p intValue into @p output.
 * @param info the qname<->integer mapping information.
 * @param intValue the integer value.
 * @param name the value name to print.
 * @param output the pointer to output FILE.
 */
void
xmlSecQName2IntegerDebugDump(xmlSecQName2IntegerInfoConstPtr info, int intValue,
                            const xmlChar* name, FILE* output) {
    xmlSecQName2IntegerInfoConstPtr qnameInfo;

    xmlSecAssert(info != NULL);
    xmlSecAssert(name != NULL);
    xmlSecAssert(output != NULL);

    qnameInfo = xmlSecQName2IntegerGetInfo(info, intValue);
    if(qnameInfo != NULL) {
        fprintf(output, "== %s: %d (name=\"%s\", href=\"%s\")\n", (const char*)name, intValue,
            ((const char*)((qnameInfo->qnameLocalPart) ? qnameInfo->qnameLocalPart : BAD_CAST "")),
            ((const char*)((qnameInfo->qnameHref) ? qnameInfo->qnameHref : BAD_CAST "")));
    }
}

/**
 * @brief DEPRECATED: Prints @p intValue into @p output in XML format.
 * @param info the qname<->integer mapping information.
 * @param intValue the integer value.
 * @param name the value name to print.
 * @param output the pointer to output FILE.
 */
void
xmlSecQName2IntegerDebugXmlDump(xmlSecQName2IntegerInfoConstPtr info, int intValue,
                            const xmlChar* name, FILE* output) {
    xmlSecQName2IntegerInfoConstPtr qnameInfo;

    xmlSecAssert(info != NULL);
    xmlSecAssert(name != NULL);
    xmlSecAssert(output != NULL);

    qnameInfo = xmlSecQName2IntegerGetInfo(info, intValue);
    if(qnameInfo != NULL) {
        fprintf(output, "<%s value=\"%d\" href=\"%s\">%s</%s>\n", (const char*)name, intValue,
            ((const char*)((qnameInfo->qnameHref) ? qnameInfo->qnameHref : BAD_CAST "")),
            ((const char*)((qnameInfo->qnameLocalPart) ? qnameInfo->qnameLocalPart : BAD_CAST "")),
            (const char*)name);
    }
}


/******************************************************************************
 *
 * QName <-> Bits mask mapping
 *
 *****************************************************************************/
/**
 * @brief DEPRECATED: Converts @p mask to qname.
 * @param info the qname<->bit mask mapping information.
 * @param mask the bit mask.
 * @return pointer to the qname info for @p mask or NULL if mask is unknown.
 */
xmlSecQName2BitMaskInfoConstPtr
xmlSecQName2BitMaskGetInfo(xmlSecQName2BitMaskInfoConstPtr info, xmlSecBitMask mask) {
    unsigned int ii;

    xmlSecAssert2(info != NULL, NULL);

    for(ii = 0; info[ii].qnameLocalPart != NULL; ii++) {
        xmlSecAssert2(info[ii].mask != 0, NULL);
        if(info[ii].mask == mask) {
            return(&info[ii]);
        }
    }

    return(NULL);
}

/**
 * @brief DEPRECATED: Converts @p qnameLocalPart to @p mask.
 * @details Converts @p qnameLocalPart and @p qnameHref to a bit mask. Note that
 * the @p qnameLocalPart and @p qnameHref parameters are in the opposite order
 * to the corresponding parameters of xmlSecQName2IntegerGetInteger().
 * @param info the qname<->bit mask mapping information.
 * @param qnameLocalPart the qname LocalPart value.
 * @param qnameHref the qname Href value.
 * @param mask the pointer to result mask.
 * @return 0 on success (the bit mask is written to @p mask) or a negative value if an error occurs (including for an unknown qname).
 */
int
xmlSecQName2BitMaskGetBitMask(
    xmlSecQName2BitMaskInfoConstPtr info,
    const xmlChar* qnameLocalPart,
    const xmlChar* qnameHref,
    xmlSecBitMask* mask
) {
    unsigned int ii;

    xmlSecAssert2(info != NULL, -1);
    xmlSecAssert2(qnameLocalPart != NULL, -1);
    xmlSecAssert2(mask != NULL, -1);

    for(ii = 0; info[ii].qnameLocalPart != NULL; ii++) {
        xmlSecAssert2(info[ii].mask != 0, -1);
        if(xmlStrEqual(info[ii].qnameLocalPart, qnameLocalPart) &&
           xmlStrEqual(info[ii].qnameHref, qnameHref)) {

            (*mask) = info[ii].mask;
            return(0);
        }
    }

    /* unknown qname values should return an error */
    return(-1);
}

/* Resolves the qname string to a local part and a namespace href in the
 * context of @p node. On success @p qnameLocalPart points to the local part
 * of @p qname, @p qnameHref points to the href of the namespace the prefix
 * resolves to (or NULL for an unprefixed qname) and @p qnamePrefix points to
 * a newly allocated copy of the prefix (or NULL for an unprefixed qname) that
 * the caller must free with xmlFree.
 * Returns 0 on success or a negative value if an error occurs.
 */
static int
xmlSecQName2BitMaskQNameResolve(
    xmlNodePtr node,
    const xmlChar* qname,
    const xmlChar** qnameLocalPart,
    const xmlChar** qnameHref,
    xmlChar** qnamePrefix,
    int* qnameResolved
) {
    const xmlChar* pos;
    xmlNsPtr ns;
    int qnameLen;

    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(qname != NULL, -1);
    xmlSecAssert2(qnameLocalPart != NULL, -1);
    xmlSecAssert2(qnameHref != NULL, -1);
    xmlSecAssert2(qnamePrefix != NULL, -1);
    xmlSecAssert2(qnameResolved != NULL, -1);

    (*qnamePrefix) = NULL;
    (*qnameResolved) = 0;

    pos = xmlStrchr(qname, ':');
    if(pos != NULL) {
        XMLSEC_SAFE_CAST_PTRDIFF_TO_INT((pos - qname), qnameLen, return(-1), NULL);
        (*qnamePrefix) = xmlStrndup(qname, qnameLen);
        if((*qnamePrefix) == NULL) {
            xmlSecStrdupError(qname, NULL);
            return(-1);
        }
        (*qnameLocalPart) = pos + 1;
    } else {
        (*qnameLocalPart) = qname;
    }

    /* search namespace href: per XML Namespaces the default namespace does not
     * apply to QNames, so an unprefixed qname has no namespace */
    if((*qnamePrefix) == NULL) {
        (*qnameHref) = NULL;
        (*qnameResolved) = 1;
        return(0);
    }
    ns = xmlSearchNs(node->doc, node, (*qnamePrefix));
    if(ns != NULL) {
        (*qnameHref) = ns->href;
        (*qnameResolved) = 1;
    } else {
        (*qnameHref) = NULL;
        (*qnameResolved) = 0;
    }

    /* done */
    return(0);
}

/**
 * @brief DEPRECATED: Converts a QName string to a bit mask value.
 * @details Converts @p qname into a bit mask value in context of @p node.
 * @param info the qname<->bit mask mapping information.
 * @param node the pointer to node.
 * @param qname the qname string.
 * @param mask the pointer to result mask value.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecQName2BitMaskGetBitMaskFromString(xmlSecQName2BitMaskInfoConstPtr info,
                                        xmlNodePtr node, const xmlChar* qname,
                                        xmlSecBitMask* mask) {
    const xmlChar* qnameLocalPart = NULL;
    const xmlChar* qnameHref = NULL;
    xmlChar* qnamePrefix = NULL;
    int qnameResolved = 0;
    int res = -1;
    int ret;

    xmlSecAssert2(info != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(qname != NULL, -1);
    xmlSecAssert2(mask != NULL, -1);

    ret = xmlSecQName2BitMaskQNameResolve(
        node,
        qname,
        &qnameLocalPart,
        &qnameHref,
        &qnamePrefix,
        &qnameResolved
    );
    if(ret < 0) {
        xmlSecInternalError("xmlSecQName2BitMaskQNameResolve", NULL);
        goto done;
    }
    if(qnameResolved != 1) {
        xmlSecInvalidNodeContentError3(node, NULL,
            "cannot resolve QName: qnameLocalPart=%s,qnameHref=%s",
            xmlSecErrorsSafeString(qnameLocalPart),
            xmlSecErrorsSafeString(qnameHref));
        goto done;
    }

    /* and finally search for mask */
    ret = xmlSecQName2BitMaskGetBitMask(info, qnameLocalPart, qnameHref, mask);
    if(ret < 0) {
        xmlSecInvalidNodeContentError3(node, NULL,
            "unknown value: qnameLocalPart=%s,qnameHref=%s",
            xmlSecErrorsSafeString(qnameLocalPart),
            xmlSecErrorsSafeString(qnameHref));
        goto done;
    }

    /* success */
    res = 0;

done:
    if(qnamePrefix != NULL) {
        xmlFree(qnamePrefix);
    }
    return(res);
}


/**
 * @brief DEPRECATED: Creates a QName string from a bit mask value.
 * @details Creates qname string for @p mask in context of given @p node. Caller
 * is responsible for freeing returned string with xmlFree.
 * @param info the qname<->bit mask mapping information.
 * @param node the pointer to node.
 * @param mask the mask.
 * @return pointer to newly allocated string on success or NULL if an error occurs.
 */
xmlChar*
xmlSecQName2BitMaskGetStringFromBitMask(xmlSecQName2BitMaskInfoConstPtr info,
                                        xmlNodePtr node, xmlSecBitMask mask) {
    xmlSecQName2BitMaskInfoConstPtr qnameInfo;

    xmlSecAssert2(info != NULL, NULL);
    xmlSecAssert2(node != NULL, NULL);

    qnameInfo = xmlSecQName2BitMaskGetInfo(info, mask);
    if(qnameInfo == NULL) {
        xmlSecInternalError3("xmlSecQName2BitMaskGetInfo", NULL,
            "node=%s,mask=%u", xmlSecErrorsSafeString(node->name), mask);
        return(NULL);
    }

    return(xmlSecGetQName(node, qnameInfo->qnameHref, qnameInfo->qnameLocalPart));
}

/**
 * @brief DEPRECATED: Reads QName elements and accumulates their values into a bit mask.
 * @details Reads <@p nodeNs:@p nodeName> elements and puts the result bit mask
 * into @p mask. When function exits, @p node points to the first element node
 * after all the <@p nodeNs:@p nodeName> elements. If the @p stopOnUnknown flag
 * is not set, elements with unknown values are skipped.
 * @param info the qname<->bit mask mapping information.
 * @param node the start.
 * @param nodeName the mask nodes name.
 * @param nodeNs the mask nodes namespace.
 * @param stopOnUnknown if this flag is set then function exits if unknown
 *                      value was found.
 * @param mask the pointer to result mask.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecQName2BitMaskNodesRead(xmlSecQName2BitMaskInfoConstPtr info, xmlNodePtr* node,
                            const xmlChar* nodeName, const xmlChar* nodeNs,
                            int stopOnUnknown, xmlSecBitMask* mask) {
    xmlNodePtr cur;
    xmlChar* content = NULL;
    const xmlChar* qnameLocalPart = NULL;
    const xmlChar* qnameHref = NULL;
    xmlChar* qnamePrefix = NULL;
    int qnameResolved = 0;
    xmlSecBitMask tmp;
    int res = -1;
    int ret;

    xmlSecAssert2(info != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(mask != NULL, -1);
    xmlSecAssert2(nodeName != NULL, -1);

    (*mask) = 0;
    for(cur = (*node); (cur != NULL); cur = xmlSecGetNextElementNode(cur->next)) {
        if(!xmlSecCheckNodeName(cur, nodeName, nodeNs)) {
            break;
        }

        /* prepare for reading the next QName element */
        if(qnamePrefix != NULL) {
            xmlFree(qnamePrefix);
            qnamePrefix = NULL;
        }
        if(content != NULL) {
            xmlFree(content);
            content = NULL;
        }
        qnameResolved = 0;

        content = xmlSecGetNodeContentAndTrim(cur);
        if(content == NULL) {
            xmlSecInternalError2("xmlSecGetNodeContentAndTrim", NULL, "node=%s", xmlSecErrorsSafeString(cur->name));
            goto done;
        }

        /* resolve the QName from the node content */
        ret = xmlSecQName2BitMaskQNameResolve(
            cur,
            content,
            &qnameLocalPart,
            &qnameHref,
            &qnamePrefix,
            &qnameResolved
        );
        if(ret < 0) {
            xmlSecInternalError2("xmlSecQName2BitMaskQNameResolve", NULL, "node=%s", xmlSecErrorsSafeString(cur->name));
            goto done;
        }
        if(qnameResolved == 0) {
            /* if stopOnUnknown is not set, skip the unknown value and
            * continue reading the remaining mask nodes */
            if(stopOnUnknown != 0) {
                xmlSecInvalidNodeContentError3(cur, NULL,
                    "cannot resolve QName: qnameLocalPart=%s,qnameHref=%s",
                    xmlSecErrorsSafeString(qnameLocalPart),
                    xmlSecErrorsSafeString(qnameHref));
                goto done;
            }
            continue;
        }

        ret = xmlSecQName2BitMaskGetBitMask(info, qnameLocalPart, qnameHref, &tmp);
        if(ret < 0) {
            /* if stopOnUnknown is not set, skip the unknown value and
            * continue reading the remaining mask nodes */
            if(stopOnUnknown != 0) {
                xmlSecInvalidNodeContentError(cur, NULL, "unknown value");
                goto done;
            }
            continue;
        }

        /* add the resolved bit mask to the final mask */
        (*mask) |= tmp;
    }

    /* success */
    (*node) = cur;
    res = 0;

done:
    if(qnamePrefix != NULL) {
        xmlFree(qnamePrefix);
    }
    if(content != NULL) {
        xmlFree(content);
    }
    return(res);
}

/**
 * @brief DEPRECATED: Writes bit mask values as QName child elements.
 * @details Writes <@p nodeNs:@p nodeName> elements with values from @p mask to @p node.
 * @param info the qname<->bit mask mapping information.
 * @param node the parent element for mask nodes.
 * @param nodeName the mask nodes name.
 * @param nodeNs the mask nodes namespace.
 * @param mask the bit mask.
 *
 * @return 0 on success or a negative value if an error occurs (on failure,
 * the state of the tree is undefined).
 */
int
xmlSecQName2BitMaskNodesWrite(xmlSecQName2BitMaskInfoConstPtr info, xmlNodePtr node,
                            const xmlChar* nodeName, const xmlChar* nodeNs,
                            xmlSecBitMask mask) {
    unsigned int ii;

    xmlSecAssert2(info != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(nodeName != NULL, -1);

    for(ii = 0; info[ii].qnameLocalPart != NULL; ii++) {
        xmlSecAssert2(info[ii].mask != 0, -1);

        if((mask & info[ii].mask) != 0) {
            xmlNodePtr cur;
            xmlChar* qname;

            qname = xmlSecGetQName(node, info[ii].qnameHref, info[ii].qnameLocalPart);
            if(qname == NULL) {
                xmlSecXmlError2("xmlSecGetQName", NULL, "nodeName=%s", xmlSecErrorsSafeString(nodeName));
                return(-1);
            }

            cur = xmlSecAddChild(node, nodeName, nodeNs);
            if(cur == NULL) {
                xmlSecXmlError2("xmlSecAddChild", NULL, "nodeName=%s", xmlSecErrorsSafeString(nodeName));
                xmlFree(qname);
                return(-1);
            }

            if(xmlSecNodeSetContent(cur, qname) < 0) {
                xmlFree(qname);
                return(-1);
            }
            xmlFree(qname);
        }
    }
    return(0);
}

/**
 * @brief DEPRECATED: Prints debug information about a bit mask.
 * @details Prints debug information about @p mask to @p output.
 * @param info the qname<->bit mask mapping information.
 * @param mask the bit mask.
 * @param name the value name to print.
 * @param output the pointer to output FILE.
 */
void
xmlSecQName2BitMaskDebugDump(xmlSecQName2BitMaskInfoConstPtr info, xmlSecBitMask mask,
                            const xmlChar* name, FILE* output) {
    unsigned int ii;
    int printed = 0;

    xmlSecAssert(info != NULL);
    xmlSecAssert(name != NULL);
    xmlSecAssert(output != NULL);

    if(mask == 0) {
        return;
    }

    fprintf(output, "== %s (0x%08x): ", (const char*)name, mask);
    for(ii = 0; info[ii].qnameLocalPart != NULL; ii++) {
        xmlSecAssert(info[ii].mask != 0);

        if((mask & info[ii].mask) != 0) {
            if(printed != 0) {
                fprintf(output, ",");
            }
            fprintf(output, "name=\"%s\" (href=\"%s\")", (const char*)info[ii].qnameLocalPart,
                    ((const char*)((info[ii].qnameHref != NULL) ? info[ii].qnameHref : BAD_CAST "")));
            printed = 1;
        }
    }
    fprintf(output, "\n");
}

/**
 * @brief DEPRECATED: Prints debug information about a bit mask in XML format.
 * @details Prints debug information about @p mask to @p output in XML format.
 * @param info the qname<->bit mask mapping information.
 * @param mask the bit mask.
 * @param name the value name to print.
 * @param output the pointer to output FILE.
 */
void
xmlSecQName2BitMaskDebugXmlDump(xmlSecQName2BitMaskInfoConstPtr info, xmlSecBitMask mask,
                            const xmlChar* name, FILE* output) {
    unsigned int ii;

    xmlSecAssert(info != NULL);
    xmlSecAssert(name != NULL);
    xmlSecAssert(output != NULL);

    if(mask == 0) {
        return;
    }

    fprintf(output, "<%sList>\n", (const char*)name);
    for(ii = 0; info[ii].qnameLocalPart != NULL; ii++) {
        xmlSecAssert(info[ii].mask != 0);

        if((mask & info[ii].mask) != 0) {
            fprintf(output, "<%s href=\"%s\">%s</%s>\n", (const char*)name,
                    ((const char*)((info[ii].qnameHref != NULL) ? info[ii].qnameHref : BAD_CAST "")),
                    (const char*)info[ii].qnameLocalPart, (const char*)name);
        }
    }
    fprintf(output, "</%sList>\n", (const char*)name);
}

/******************************************************************************
 *
 * Windows string conversions
 *
 *****************************************************************************/
#if defined(XMLSEC_WINDOWS)

/**
 * @brief Converts input string from UTF8 to Unicode.
 * @param str the string to convert.
 * @return a pointer to newly allocated string (must be freed with xmlFree) or NULL if an error occurs.
 */
LPWSTR
xmlSecWin32ConvertUtf8ToUnicode(const xmlChar* str) {
    LPWSTR res = NULL;
    xmlSecSize size;
    int len;
    int ret;

    xmlSecAssert2(str != NULL, NULL);

    /* call MultiByteToWideChar first to get the buffer size */
    ret = MultiByteToWideChar(CP_UTF8, 0, (LPCCH)str, -1, NULL, 0);
    if(ret <= 0) {
        xmlSecInternalError("MultiByteToWideChar", NULL);
        return(NULL);
    }
    len = ret;
    XMLSEC_SAFE_CAST_INT_TO_SIZE(len, size, return(NULL), NULL);

    /* allocate buffer */
    res = (LPWSTR)xmlMalloc(sizeof(WCHAR) * size);
    if(res == NULL) {
        xmlSecMallocError(sizeof(WCHAR) * size, NULL);
        return(NULL);
    }

    /* convert */
    ret = MultiByteToWideChar(CP_UTF8, 0, (LPCCH)str, -1, res, len);
    if(ret <= 0) {
        xmlSecInternalError("MultiByteToWideChar", NULL);
        xmlFree(res);
        return(NULL);
    }

    /* done */
    return(res);
}

/**
 * @brief Converts input string from Unicode to UTF8.
 * @param str the string to convert.
 * @return a pointer to newly allocated string (must be freed with xmlFree) or NULL if an error occurs.
 */
xmlChar*
xmlSecWin32ConvertUnicodeToUtf8(LPCWSTR str) {
    xmlChar * res = NULL;
    xmlSecSize size;
    int len;
    int ret;

    xmlSecAssert2(str != NULL, NULL);

    /* call WideCharToMultiByte first to get the buffer size */
    ret = WideCharToMultiByte(CP_UTF8, 0, str, -1, NULL, 0, NULL, NULL);
    if(ret <= 0) {
        xmlSecInternalError("WideCharToMultiByte", NULL);
        return(NULL);
    }
    len = ret;
    XMLSEC_SAFE_CAST_INT_TO_SIZE(len, size, return(NULL), NULL);

    /* allocate buffer */
    res = (xmlChar*)xmlMalloc(sizeof(xmlChar) * size);
    if(res == NULL) {
        xmlSecMallocError(sizeof(xmlChar) * size, NULL);
        return(NULL);
    }

    /* convert */
    ret = WideCharToMultiByte(CP_UTF8, 0, str, -1, (LPSTR)res, len, NULL, NULL);
    if(ret <= 0) {
        xmlSecInternalError("WideCharToMultiByte", NULL);
        xmlFree(res);
        return(NULL);
    }

    /* done */
    return(res);
}

/**
 * @brief Converts input string from current system locale to Unicode.
 * @param str the string to convert.
 * @return a pointer to newly allocated string (must be freed with xmlFree) or NULL if an error occurs.
 */
LPWSTR
xmlSecWin32ConvertLocaleToUnicode(const char* str) {
    LPWSTR res = NULL;
    xmlSecSize size;
    int len;
    int ret;

    xmlSecAssert2(str != NULL, NULL);

    /* call MultiByteToWideChar first to get the buffer size */
    ret = MultiByteToWideChar(CP_ACP, 0, str, -1, NULL, 0);
    if(ret <= 0) {
        xmlSecInternalError("MultiByteToWideChar", NULL);
        return(NULL);
    }
    len = ret;
    XMLSEC_SAFE_CAST_INT_TO_SIZE(len, size, return(NULL), NULL);

    /* allocate buffer */
    res = (LPWSTR)xmlMalloc(sizeof(WCHAR) * size);
    if(res == NULL) {
        xmlSecMallocError(sizeof(WCHAR) * size, NULL);
        return(NULL);
    }

    /* convert */
    ret = MultiByteToWideChar(CP_ACP, 0, str, -1, res, len);
    if(ret <= 0) {
        xmlSecInternalError("MultiByteToWideChar", NULL);
        xmlFree(res);
        return(NULL);
    }

    /* done */
    return(res);
}

/**
 * @brief Converts input string from locale to UTF8.
 * @param str the string to convert.
 * @return a pointer to newly allocated string (must be freed with xmlFree) or NULL if an error occurs.
 */
xmlChar*
xmlSecWin32ConvertLocaleToUtf8(const char * str) {
    LPWSTR strW = NULL;
    xmlChar * res = NULL;
    xmlSecSize size;
    int len;
    int ret;

    xmlSecAssert2(str != NULL, NULL);

    strW = xmlSecWin32ConvertLocaleToUnicode(str);
    if(strW == NULL) {
        xmlSecInternalError("xmlSecWin32ConvertLocaleToUnicode", NULL);
        return(NULL);
    }

    /* call WideCharToMultiByte first to get the buffer size */
    ret = WideCharToMultiByte(CP_UTF8, 0, strW, -1, NULL, 0, NULL, NULL);
    if(ret <= 0) {
        xmlSecInternalError("WideCharToMultiByte", NULL);
        xmlFree(strW);
        return(NULL);
    }
    len = ret;
    XMLSEC_SAFE_CAST_INT_TO_SIZE(len, size, { xmlFree(strW); return(NULL); }, NULL);

    /* allocate buffer */
    res = (xmlChar*)xmlMalloc(sizeof(xmlChar) * size);
    if(res == NULL) {
        xmlSecMallocError(sizeof(xmlChar) * size, NULL);
        xmlFree(strW);
        return(NULL);
    }

    /* convert */
    ret = WideCharToMultiByte(CP_UTF8, 0, strW, -1, (LPSTR)res, len, NULL, NULL);
    if(ret <= 0) {
        xmlSecInternalError("WideCharToMultiByte", NULL);
        xmlFree(strW);
        xmlFree(res);
        return(NULL);
    }

    /* done */
    xmlFree(strW);
    return(res);
}

/**
 * @brief Converts input string from UTF8 to locale.
 * @param str the string to convert.
 * @return a pointer to newly allocated string (must be freed with xmlFree) or NULL if an error occurs.
 */
char *
xmlSecWin32ConvertUtf8ToLocale(const xmlChar* str) {
    LPWSTR strW = NULL;
    char * res = NULL;
    xmlSecSize size;
    int len;
    int ret;

    xmlSecAssert2(str != NULL, NULL);

    strW = xmlSecWin32ConvertUtf8ToUnicode(str);
    if(strW == NULL) {
        xmlSecInternalError("xmlSecWin32ConvertUtf8ToUnicode", NULL);
        return(NULL);
    }

    /* call WideCharToMultiByte first to get the buffer size */
    ret = WideCharToMultiByte(CP_ACP, 0, strW, -1, NULL, 0, NULL, NULL);
    if(ret <= 0) {
        xmlSecInternalError("WideCharToMultiByte", NULL);
        xmlFree(strW);
        return(NULL);
    }
    len = ret;
    XMLSEC_SAFE_CAST_INT_TO_SIZE(len, size, { xmlFree(strW); return(NULL); }, NULL);

    /* allocate buffer */
    res = (char*)xmlMalloc(sizeof(char) * size);
    if(res == NULL) {
        xmlSecMallocError(sizeof(char) * size, NULL);
        xmlFree(strW);
        return(NULL);
    }

    /* convert */
    ret = WideCharToMultiByte(CP_ACP, 0, strW, -1, res, len, NULL, NULL);
    if(ret <= 0) {
        xmlSecInternalError("WideCharToMultiByte", NULL);
        xmlFree(strW);
        xmlFree(res);
        return(NULL);
    }

    /* done */
    xmlFree(strW);
    return(res);
}

/**
 * @brief Converts a TSTR string (locale or Unicode) to UTF-8.
 * @details Converts input string from TSTR (locale or Unicode) to UTF8.
 * @param str the string to convert.
 * @return a pointer to newly allocated string (must be freed with xmlFree) or NULL if an error occurs.
 */
xmlChar*
xmlSecWin32ConvertTstrToUtf8(LPCTSTR str) {
#ifdef UNICODE
    return xmlSecWin32ConvertUnicodeToUtf8(str);
#else  /* UNICODE */
    return xmlSecWin32ConvertLocaleToUtf8(str);
#endif /* UNICODE */
}

/**
 * @brief Converts a UTF-8 string to TSTR (locale or Unicode).
 * @details Converts input string from UTF8 to TSTR (locale or Unicode).
 * @param str the string to convert.
 * @return a pointer to newly allocated string (must be freed with xmlFree) or NULL if an error occurs.
 */
LPTSTR
xmlSecWin32ConvertUtf8ToTstr(const xmlChar* str) {
#ifdef UNICODE
    return xmlSecWin32ConvertUtf8ToUnicode(str);
#else  /* UNICODE */
    return xmlSecWin32ConvertUtf8ToLocale(str);
#endif /* UNICODE */
}

#endif /* defined(XMLSEC_WINDOWS) */
