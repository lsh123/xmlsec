/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_nodeset
 * @brief XML nodes set functions
 */
#include "globals.h"

#include <stdlib.h>
#include <string.h>

#include <libxml/tree.h>
#include <libxml/xpath.h>
#include <libxml/xpathInternals.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/nodeset.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/errors.h>
#include <xmlsec/private.h>

#include "cast_helpers.h"

static int      xmlSecNodeSetWalkRecursive              (xmlSecNodeSetPtr nset,
                                                         xmlNodePtr startNode,
                                                         xmlSecNodeSetWalkCallback walkFunc,
                                                         void* data);

/**
 * @brief Creates a new nodes set.
 * @details Creates a new nodes set. Caller is responsible for freeing returned object
 * by calling #xmlSecNodeSetDestroy function.
 * @param doc the pointer to a parent XML document.
 * @param nodes the list of nodes; the node set takes ownership of this list
 * and frees it (with xmlXPathFreeNodeSet, so the tree nodes the list points
 * to are left alone, but namespace node entries are freed too: libxml2's
 * xmlXPathFreeNodeSet() releases the XPath namespace copies stored in the
 * list, e.g. the ones produced by namespace:: expressions) when the node set
 * is destroyed. The caller must not free the list itself or use it after
 * #xmlSecNodeSetDestroy. The list must
 * not contain NULL entries: they can only appear in a manually built list or
 * after an allocation failure in an older libxml2 version, and the membership
 * and walk code paths dereference the entries without a NULL check, so such
 * a list crashes instead of failing cleanly.
 * @param type the nodes set type.
 * @return pointer to newly allocated node set or NULL if an error occurs.
 */
xmlSecNodeSetPtr
xmlSecNodeSetCreate(xmlDocPtr doc, xmlNodeSetPtr nodes, xmlSecNodeSetType type) {
    xmlSecNodeSetPtr nset;

    nset = (xmlSecNodeSetPtr)xmlMalloc(sizeof(xmlSecNodeSet));
    if(nset == NULL) {
        xmlSecMallocError(sizeof(xmlSecNodeSet), NULL);
        return(NULL);
    }
    memset(nset, 0, sizeof(xmlSecNodeSet));

    nset->doc   = doc;
    nset->nodes = nodes;
    nset->destroyNodes = 1;
    nset->type  = type;
    nset->next  = nset->prev = nset;
    return(nset);
}

/**
 * @brief Destroys a nodes set.
 * @details Destroys the nodes set created with #xmlSecNodeSetCreate function.
 * Node sets are linked into a circular doubly-linked list and this function
 * destroys the entire list, so destroying a node set that is also reachable
 * through a second pointer double-frees the chain. The parent document is
 * destroyed if any member of the list was marked with #xmlSecNodeSetDocDestroy;
 * otherwise the caller must free the document itself.
 * @param nset the pointer to node set.
 */
void
xmlSecNodeSetDestroy(xmlSecNodeSetPtr nset) {
    xmlSecNodeSetPtr tmp;
    xmlDocPtr destroyDoc = NULL;

    xmlSecAssert(nset != NULL);

    while((tmp = nset) != NULL) {
        if((nset->next != NULL) && (nset->next != nset)) {
            nset->next->prev = nset->prev;
            nset->prev->next = nset->next;
            nset = nset->next;
        } else {
            nset = NULL;
        }

        if((tmp->nodes != NULL) && (tmp->destroyNodes != 0)) {
            xmlXPathFreeNodeSet(tmp->nodes);
        }
        if((tmp->doc != NULL) && (tmp->destroyDoc != 0)) {
            /* all nodesets should belong to the same doc */
            xmlSecAssert((destroyDoc == NULL) || (tmp->doc == destroyDoc));
            destroyDoc = tmp->doc; /* can't destroy here because other node sets can refer to it */
        }
        xmlFree(tmp);
    }

    /* finally, destroy the doc if needed */
    if(destroyDoc != NULL) {
        xmlFreeDoc(destroyDoc);
    }
}

/**
 * @brief Marks the node set to destroy the parent document.
 * @details Instructs the node set to destroy its parent document when the node set is destroyed.
 * @param nset the pointer to node set.
 */
void
xmlSecNodeSetDocDestroy(xmlSecNodeSetPtr nset) {
    xmlSecAssert(nset != NULL);

    nset->destroyDoc = 1;
}

/**
 * @brief Duplicates a node set.
 * @details Creates a shallow copy of the node set @p nset. The caller must
 * ensure that the source node set @p nset and its parent document remain valid for
 * the lifetime of the duplicated set.
 * @param nset the pointer to node set.
 * @return pointer to newly allocated node set or NULL if an error occurs.
 */
xmlSecNodeSetPtr
xmlSecNodeSetDuplicate(xmlSecNodeSetPtr nset) {
    xmlSecNodeSetPtr res = NULL;
    xmlSecNodeSetPtr tail = NULL;
    xmlSecNodeSetPtr cur;

    xmlSecAssert2(nset != NULL, NULL);

    /* rebuild the circular list, preserving order, types and operations */
    cur = nset;
    do {
        xmlSecNodeSetPtr newNodeSet;

        newNodeSet = xmlSecNodeSetCreate(cur->doc, cur->nodes, cur->type);
        if(newNodeSet == NULL) {
            xmlSecInternalError("xmlSecNodeSetCreate", NULL);
            if(res != NULL) {
                xmlSecNodeSetDestroy(res);
            }
            return(NULL);
        }
        newNodeSet->destroyNodes = 0; /* shallow copy, do not destroy nodes */

        /* preserve the operation; the destroyDoc flag is deliberately not
         * copied so the duplicate never frees the shared document */
        newNodeSet->op = cur->op;

        /* append at the tail so the new list keeps the source list order */
        if(res == NULL) {
            res  = newNodeSet;
            tail = newNodeSet;
        } else {
            newNodeSet->next = res;
            newNodeSet->prev = tail;
            tail->next       = newNodeSet;
            res->prev        = newNodeSet;
            tail             = newNodeSet;
        }

        cur = cur->next;
        if(cur == NULL) {
            xmlSecInternalError("Invalid node set", NULL);
            if(res != NULL) {
                xmlSecNodeSetDestroy(res);
            }
            return(NULL);
        }
    } while(cur != nset);

    /* done */
    return(res);
}

/* checks node against LibXML2 nodeset */
static int
xmlSecNodeSetCheckNode(xmlNodeSetPtr nodes, xmlNodePtr node, xmlNodePtr parent) {
    xmlSecAssert2(node != NULL, 0);

    /* assume whole tree is included if nodes is NULL */
    if(nodes == NULL) {
        return(1);
    }

    if(node->type != XML_NAMESPACE_DECL) {
        return(xmlXPathNodeSetContains(nodes, node));
    } else {
        xmlNsPtr ns;
        xmlNodePtr hostingNode;
        int ii;

        /* the "hosting" element the namespace is in scope on (this is a libxml2 hack! check xpath.c for details) */
        if((parent != NULL) && (parent->type == XML_ATTRIBUTE_NODE)) {
            hostingNode = parent->parent;
        } else {
            hostingNode = parent;
        }
        if(hostingNode == NULL) {
            /* No hosting element: the caller passed no parent for a namespace
             * node (the xmlSecNodeSetContains() docs require the hosting
             * element or its attribute). The copy-matching loop below
             * identifies libxml2's namespace copies through the hosting
             * element, so it cannot run without one; fall back to
             * xmlXPathNodeSetContains() alone, which matches the node by
             * pointer identity (and by copies sharing its ->next) exactly as
             * libxml2 does, instead of failing closed. All internal callers
             * pass the hosting element, so this only affects external
             * callers passing NULL. */
            return(xmlXPathNodeSetContains(nodes, node));
        }

        /* If the input is an XPath node-set, then the node-set must explicitly
         * contain every node to be rendered to the canonical form.
         */
        /*
         * libxml2 stores namespace nodes in XPath node sets as copies whose
         * ->next field points at the hosting element. For non-namespace nodes
         * xmlXPathNodeSetContains() compares nodes by pointer only; for
         * namespace nodes it matches by pointer identity, or when both
         * entries have an equal non-NULL ->next and an equal prefix, without
         * comparing the namespace URI (xpath.c, all supported libxml2
         * versions). A real namespace node's ->next points at the next
         * namespace declaration on its element (or is NULL), never at the
         * hosting element, so the fast path below does not match a real
         * namespace node against a libxml2 copy; it matches the node itself
         * by pointer identity (e.g. a set built via the public API). The
         * manual match below is the primary mechanism for matching real
         * namespace nodes against the libxml2 copies: it compares the
         * hosting element (->next), the prefix and the namespace URI.
         *
         * On a single element the prefix uniquely identifies the namespace
         * declaration (XML well-formedness forbids duplicate namespace
         * prefixes on the same element, and libxml2 enforces this both in
         * the parser and in xmlNewNs()), so comparing the namespace URI
         * cannot change the outcome for the namespace nodes libxml2 itself
         * produces: a copy is only ever built for an element the namespace
         * is in scope on, and for a given host element only the innermost
         * (effective) binding of a prefix is enumerated (xmlGetNsList()
         * skips prefixes shadowed on ancestors). The URI comparison is kept
         * as belt-and-braces to make the manual match a same-prefix
         * same-URI one for hand-crafted node sets.
         */
        if(xmlXPathNodeSetContains(nodes, node)) {
            return(1);
        }
        for(ii = 0; ii < nodes->nodeNr; ii++) {
            if(nodes->nodeTab[ii]->type != XML_NAMESPACE_DECL) {
                continue;
            }
            ns = (xmlNsPtr)nodes->nodeTab[ii];
            if((ns->next == (xmlNsPtr)hostingNode) &&
               (xmlStrEqual(ns->prefix, ((xmlNsPtr)node)->prefix)) &&
               (xmlStrEqual(ns->href, ((xmlNsPtr)node)->href))) {
                return(1);
            }
        }
        return(0);
    }
}

/* returns 1 if the node is a root node or 0 otherwise */
static inline int
xmlSecNodeSetIsRoot(xmlNodePtr node) {
    xmlSecAssert2(node != NULL, 0);
    return(((node->type == XML_DOCUMENT_NODE) || (node->type == XML_HTML_DOCUMENT_NODE)) ? 1 : 0);
}

/* checks node or parents against LibXML2 nodeset; the ancestors to check are
 * the caller-supplied @p parent and its parents, not @p node's own parent
 * pointers (see xmlSecNodeSetContains for why the parent is passed in) */
static int
xmlSecNodeSetCheckNodeOrParent(xmlNodeSetPtr nodes, xmlNodePtr node, xmlNodePtr parent) {
    xmlSecAssert2(node != NULL, 0);

    /* assume whole tree is included if nodes is NULL */
    if(nodes == NULL) {
        return(1);
    }

    /* A namespace node is hosted on the element the namespace is in scope on
     * (the binding itself may be declared on an ancestor): the parent of
     * a namespace node is this element, never the attribute node a caller may
     * pass as @p parent for the namespace of an attribute (see
     * xmlSecNodeSetContains). Normalize the parent to the hosting element here
     * so that both documented parent forms walk exactly the same nodes and
     * cannot answer differently (xmlSecNodeSetCheckNode() uses the same hosting
     * element when it matches the namespace). */
    if((node->type == XML_NAMESPACE_DECL) && (parent != NULL) && (parent->type == XML_ATTRIBUTE_NODE)) {
        parent = parent->parent;
    }

    do {
        if(xmlSecNodeSetCheckNode(nodes, node, parent)) {
            return(1);
        }

        /* Traverse up the tree: element nodes continue the walk upwards, and
         * so do attribute nodes: a caller may pass an attribute node as @p
         * parent, and an attribute is only in the tree through its owning
         * element, so the walk steps through the attribute to that element and
         * continues from there (namespace nodes are normalized to their hosting
         * element above and never get here with an attribute parent). Entity
         * reference nodes also continue the walk: their children are parented
         * to the reference, so stopping at a reference would miss the element
         * ancestors above it.
         * The document node is checked as a member too: a document node in the
         * list stands for the whole document (see the xmlSecNodeSetTree and
         * xmlSecNodeSetTreeWithoutComments docs in include/xmlsec/nodeset.h),
         * so when it is in the list every node of the document is a member.
         * This does not report any node twice: a node is reached through one
         * ancestor chain only and the document node itself is never reported
         * to the walk callback (see xmlSecNodeSetWalkFast() and
         * xmlSecNodeSetWalkSlow(), which both start at the doc's children). */
        if((parent != NULL) && ((parent->type == XML_ELEMENT_NODE) || (parent->type == XML_ATTRIBUTE_NODE) || (parent->type == XML_ENTITY_REF_NODE))) {
            node = parent;
            parent = parent->parent;
        } else if((parent != NULL) && (xmlSecNodeSetIsRoot(parent) == 1)) {
            /* the top of the tree: check the doc node and stop, the doc node is
             * not a child of any other node (an external parsed entity's
             * doc->parent points into a different document, which the node set
             * cannot contain) */
            node = parent;
            parent = NULL;
        } else {
            node = NULL;
            parent = NULL;
        }
    } while(node != NULL);

    /* done */
    return(0);
}

/* checks node against THIS nodeset only: returns 1 if the node is in the set, 0 otherwise or if an error occurs */
static int
xmlSecNodeSetContainsNode(xmlSecNodeSetPtr nset, xmlNodePtr node, xmlNodePtr parent) {
    xmlSecAssert2(nset != NULL, 0);
    xmlSecAssert2(node != NULL, 0);

    switch(nset->type) {
    case xmlSecNodeSetNormal:
        /* simple case */
        return(xmlSecNodeSetCheckNode(nset->nodes, node, parent));
    case xmlSecNodeSetInvert:
        /* simple case: return inverted result */
        return(!xmlSecNodeSetCheckNode(nset->nodes, node, parent));
    case xmlSecNodeSetTree:
        /* just traverse up the tree to see if any parents are in the nodeset */
        return(xmlSecNodeSetCheckNodeOrParent(nset->nodes, node, parent));
    case xmlSecNodeSetTreeWithoutComments:
        /* drop comments */
        if(node->type == XML_COMMENT_NODE) {
            return(0);
        }
        /* just traverse up the tree to see if any parents are in the nodeset */
        return(xmlSecNodeSetCheckNodeOrParent(nset->nodes, node, parent));
    case xmlSecNodeSetTreeInvert:
        /* just traverse up the tree to see if any parents are in the nodeset and invert result */
        return(!xmlSecNodeSetCheckNodeOrParent(nset->nodes, node, parent));
    case xmlSecNodeSetTreeWithoutCommentsInvert:
        /* drop comments */
        if(node->type == XML_COMMENT_NODE) {
            return(0);
        }
        /* just traverse up the tree to see if any parents are in the nodeset and invert result */
        return(!xmlSecNodeSetCheckNodeOrParent(nset->nodes, node, parent));
    default:
        xmlSecUnsupportedEnumValueError("node set type", nset->type, NULL);
        return(0);
    }
}

/**
 * @brief Checks if a node is in the nodes set.
 * @details Checks whether the @p node is in the nodes set or not. The function returns
 * 0 (not visible) in case of an error to match the LibXML2 C14N IsVisibleCallback expectations.
 *
 * Performance: the membership tests below delegate to libxml2's
 * xmlXPathNodeSetContains() (and to the manual namespace scan in
 * xmlSecNodeSetCheckNode()), which scan the node list linearly, so one check
 * costs O(m) for a set of m nodes and checking every node of a document walk
 * costs O(n*m). This quadratic fallback is acceptable because the common case
 * avoids it: xmlSecNodeSetWalk() uses the fast path
 * (xmlSecNodeSetGetFastPathNodes()/xmlSecNodeSetWalkFast()) and walks only
 * the subtrees known to contain the set, so the checks run on a small subset
 * of nodes instead of the whole document. A possible future optimization is
 * to visit the set members once and mark them (e.g. in a hash set keyed by
 * node pointer), turning each membership test into an O(1) lookup.
 * @param nset the pointer to node set.
 * @param node the pointer to XML node to check.
 * @param parent the pointer to @p node parent node: for a namespace node pass
 * the element the namespace is in scope on, or the attribute node for the
 * namespace of an attribute (the attribute node is handled as its owning
 * element: the namespace of an attribute's prefix is the binding in scope on
 * that element, which may be declared on one of its ancestors; both forms
 * give identical results).
 * @return 1 if the @p node is in the nodes set @p nset or if @p nset is NULL,
 * 0 if the @p node is not in the set, if @p node is NULL, or if an error occurs.
 */
int
xmlSecNodeSetContains(xmlSecNodeSetPtr nset, xmlNodePtr node, xmlNodePtr parent) {
    int status;
    int first = 1;
    xmlSecNodeSetPtr curNset;

    xmlSecAssert2(node != NULL, 0);

    /* special cases: */
    if(nset == NULL) {
        return(1);
    }

    /* iterate through the nodesets list */
    status = 1;
    curNset = nset;
    do {
        /* the first element defines the base set */
        if(first) {
            status = xmlSecNodeSetContainsNode(curNset, node, parent);
            first = 0;
        } else {
            switch(curNset->op) {
            case xmlSecNodeSetIntersection:
                if(status && !xmlSecNodeSetContainsNode(curNset, node, parent)) {
                    status = 0;
                }
                break;
            case xmlSecNodeSetSubtraction:
                if(status && xmlSecNodeSetContainsNode(curNset, node, parent)) {
                    status = 0;
                }
                break;
            case xmlSecNodeSetUnion:
                if(!status && xmlSecNodeSetContainsNode(curNset, node, parent)) {
                    status = 1;
                }
                break;
            default:
                xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_OPERATION, NULL,
                    "node set operation=" XMLSEC_ENUM_FMT, XMLSEC_ENUM_CAST(curNset->op));
                return(0);
            }
        }
        curNset = curNset->next;
        xmlSecAssert2(curNset != NULL, 0);
    } while(curNset != nset);

    /* done */
    return(status);
}

/**
 * @brief Adds a nodes set to another with an operation.
 * @details Adds @p newNSet to the @p nset using operation @p op.
 * @param nset the pointer to current nodes set (or NULL).
 * @param newNSet the pointer to new nodes set.
 * @param op the operation type.
 * @return the pointer to combined nodes set or NULL if an error
 * occurs.
 */
xmlSecNodeSetPtr
xmlSecNodeSetAdd(xmlSecNodeSetPtr nset, xmlSecNodeSetPtr newNSet, xmlSecNodeSetOp op) {
    xmlSecAssert2(newNSet != NULL, NULL);
    xmlSecAssert2(newNSet->next == newNSet, NULL);

    newNSet->op = op;
    if(nset == NULL) {
        return(newNSet);
    }

    /* all nodesets should belong to the same doc */
    xmlSecAssert2(nset->doc == newNSet->doc, NULL);

    newNSet->next = nset;
    newNSet->prev = nset->prev;
    nset->prev->next = newNSet;
    nset->prev       = newNSet;
    return(nset);
}

/**
 * @brief DEPRECATED: Adds a nodes set as a child list.
 * @details Adds @p newNSet to the @p nset as child using operation @p op.
 * @param nset the pointer to current nodes set (or NULL).
 * @param newNSet the pointer to new nodes set.
 * @param op the operation type.
 * @return the pointer to combined nodes set or NULL if an error
 * occurs.
 */
xmlSecNodeSetPtr
xmlSecNodeSetAddList(xmlSecNodeSetPtr nset XMLSEC_ATTRIBUTE_UNUSED,
    xmlSecNodeSetPtr newNSet XMLSEC_ATTRIBUTE_UNUSED,
    xmlSecNodeSetOp op XMLSEC_ATTRIBUTE_UNUSED
) {
    XMLSEC_UNREFERENCED(nset);
    XMLSEC_UNREFERENCED(newNSet);
    XMLSEC_UNREFERENCED(op);

    xmlSecNotImplementedError("xmlSecNodeSetAddList is deprecated");
    return(NULL);
}

/* checks if any of the walk roots is a strict ancestor of the node */
static int
xmlSecNodeSetWalkRootIsAncestor(xmlNodeSetPtr roots, xmlNodePtr node) {
    xmlNodePtr cur;

    xmlSecAssert2(roots != NULL, 0);
    xmlSecAssert2(node != NULL, 0);

    for(cur = node->parent; (cur != NULL) && (cur->type != XML_NAMESPACE_DECL); cur = cur->parent) {
        if(xmlXPathNodeSetContains(roots, cur)) {
            return(1);
        }
    }
    return(0);
}

/*
 * Checks if the node set contains any namespace nodes.
 *
 * Namespace nodes in an XPath node set may be copies (sets populated by the
 * XPath engine) or the actual namespace nodes from the document tree (sets
 * built via the public API, since xmlXPathNodeSetDupNs returns the original
 * node for NS nodes), so the presence of any ns node disables the fast path:
 * for sets holding copies the fast path would report the copies while the
 * slow path reports the document nodes.
 */
static int
xmlSecNodeSetContainsNamespaceNode(xmlNodeSetPtr nodes) {
    int ii;

    xmlSecAssert2(nodes != NULL, 0);

    for(ii = 0; ii < nodes->nodeNr; ++ii) {
        if(nodes->nodeTab[ii]->type == XML_NAMESPACE_DECL) {
            return(1);
        }
    }
    return(0);
}

/*
 * Returns the node list to use as the fast-path walk roots for @p nset, or
 * NULL if the fast path cannot be used. The fast path exists to avoid the
 * O(n*m) cost of walking the whole document and checking every node against
 * the set (see xmlSecNodeSetContains): with walk roots, only the subtrees
 * known to contain the set are visited.
 *
 * The fast path walks the subtrees rooted at the returned nodes, so it is only
 * valid when every node of the combined set is guaranteed to lie inside those
 * subtrees:
 *   - a single Normal/Tree/TreeWithoutComments set: its own nodes; or
 *   - a combined set whose operations are all intersections: the nodes of the
 *     first member that has a non-NULL node list and is a
 *     Normal/Tree/TreeWithoutComments set. The intersection is a subset
 *     of every member, so it is fully covered by that member's subtrees.
 *     Members with a NULL node list (the whole document, e.g. the Normal input
 *     set of a "#fragment" reference) or with a different node set type are skipped.
 *
 * The fast path is also disabled when the candidate node set contains namespace
 * nodes, see xmlSecNodeSetContainsNamespaceNode.
 */
static xmlNodeSetPtr
xmlSecNodeSetGetFastPathNodes(xmlSecNodeSetPtr nset) {
    xmlSecNodeSetPtr cur;
    xmlNodeSetPtr res = NULL;

    xmlSecAssert2(nset != NULL, NULL);

    /* a single set */
    if(nset->next == nset) {
        switch(nset->type) {
        case xmlSecNodeSetNormal:
        case xmlSecNodeSetTree:
        case xmlSecNodeSetTreeWithoutComments:
            /* the fast path must not use namespace node copies as walk roots */
            if((nset->nodes != NULL) && xmlSecNodeSetContainsNamespaceNode(nset->nodes)) {
                return(NULL);
            }
            return(nset->nodes);
        default:
            return(NULL);
        }
    }

    /* an intersections only list of sets; the first member defines the base
     * set and its op is unused */
    cur = nset;
    do {
        if((cur != nset) && (cur->op != xmlSecNodeSetIntersection)) {
            return(NULL);
        }
        /* use the first member that has a non-NULL node list; a NULL node list
         * represents the whole document and provides no walk roots */
        if((res == NULL) && (cur->nodes != NULL)) {
            switch(cur->type) {
            case xmlSecNodeSetNormal:
            case xmlSecNodeSetTree:
            case xmlSecNodeSetTreeWithoutComments:
                res = cur->nodes;
                break;
            default:
                break;
            }
        }
        cur = cur->next;
    } while(cur != nset);

    /* the fast path must not use namespace node copies as walk roots */
    if((res != NULL) && xmlSecNodeSetContainsNamespaceNode(res)) {
        return(NULL);
    }

    /* done */
    return(res);
}

/* The fast path walks every nodeTab entry independently. If
 * the same node pointer appears twice in nodeTab (possible only via
 * a hand-crafted xmlNodeSet; libxml2's xmlXPathNodeSetAdd/Merge
 * deduplicate entries), the skip guard below checks only strict
 * ancestors, so the node's subtree is walked twice and the callback
 * fires twice, while the slow path visits each node exactly once. */
static int
xmlSecNodeSetWalkFast(
    xmlNodeSetPtr fastPathNodes,
    xmlSecNodeSetPtr nset,
    xmlSecNodeSetWalkCallback walkFunc,
    void* data
) {
    xmlNodePtr cur;
    int ii;
    int ret = 0;

    xmlSecAssert2(fastPathNodes != NULL, -1);
    xmlSecAssert2(nset != NULL, -1);
    xmlSecAssert2(nset->doc != NULL, -1);
    xmlSecAssert2(walkFunc != NULL, -1);

    for(ii = 0; (ret == 0) && (ii < fastPathNodes->nodeNr); ++ii) {
        cur = fastPathNodes->nodeTab[ii];
        xmlSecAssert2(cur != NULL, -1);

        /* skip nodes that are covered by an ancestor walk root: that
         * ancestor's walk covers this node's entire subtree, so
         * starting a second walk here would visit the overlapping
         * nodes more than once. For a combined set the walk roots are
         * the first eligible member's nodes, which are not all part
         * of the set, so the check must be against the walk roots
         * rather than the set itself */
        if(xmlSecNodeSetWalkRootIsAncestor(fastPathNodes, cur)) {
            continue;
        }

        /* the doc node itself is never reported: the slow path starts at
         * the doc's children, so the fast path must not report the doc
         * node either (including HTML document nodes); walk all of the
         * doc's top-level children (mirroring the slow path). Note that
         * a doc node may well be a member of the set (which stands for
         * the whole document); it just has no canonical form of its own
         * to report (see xmlSecNodeSetCheckNodeOrParent) */
        if(xmlSecNodeSetIsRoot(cur) == 1) {
            xmlNodePtr docChild;

            for(docChild = cur->children; (docChild != NULL) && (ret == 0); docChild = docChild->next) {
                ret = xmlSecNodeSetWalkRecursive(nset, docChild, walkFunc, data);
                if(ret < 0) {
                    xmlSecInternalError("xmlSecNodeSetWalkRecursive", NULL);
                    return(ret);
                }
            }
        } else {
            ret = xmlSecNodeSetWalkRecursive(nset, cur, walkFunc, data);
            if(ret < 0) {
                xmlSecInternalError("xmlSecNodeSetWalkRecursive", NULL);
                return(ret);
            }
        }
    }
    return(0);
}

static int
xmlSecNodeSetWalkSlow(xmlSecNodeSetPtr nset, xmlSecNodeSetWalkCallback walkFunc, void* data) {
    xmlNodePtr cur;
    int ret = 0;

    /* if we can't do fast path, fall back to the slow path iterating through all doc nodes */
    for(cur = nset->doc->children; (cur != NULL) && (ret == 0); cur = cur->next) {
        ret = xmlSecNodeSetWalkRecursive(nset, cur, walkFunc, data);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNodeSetWalkRecursive", NULL);
            return(ret);
        }
    }

    /* done */
    return(0);
}

/**
 * @brief Walks all nodes in a set calling a callback function.
 * @details Calls the function @p walkFunc for each node in the nodes set @p nset.
 * Element and attribute nodes are reported once each. This holds as long as
 * the node list does not contain the same node pointer twice; libxml2's own
 * set-building APIs deduplicate entries, so a repeated pointer can only come
 * from a hand-crafted list, in which case the fast walk path may report that
 * node more than once. A namespace node is
 * reported once for every walked element the set contains it for, with that
 * element passed as the parent: the walk asks about every in-scope namespace
 * declaration of every element it visits, so a declaration stays reported
 * while it remains in scope and is reported again for each such element. This
 * is not restricted to Tree and TreeWithoutComments sets: a Normal set that
 * holds the document's own declaration node is reported the same way, because
 * the namespace list of an element enumerates the very same declaration
 * pointer for every descendant element the declaration is in scope on. A
 * declaration whose prefix is re-declared on a walked descendant is only
 * reported up to that re-declaration, since xmlGetNsList() and
 * xmlGetNsListSafe() skip prefixes shadowed on ancestors. Namespace nodes
 * stored as libxml2 XPath copies (the normal result of a namespace::
 * expression) match only the element recorded on the copy, i.e. the element
 * the expression was evaluated on (see xmlSecNodeSetCheckNode), so such a
 * copy is reported at most once, regardless of the node set type. Namespace nodes are
 * enumerated via xmlGetNsList()/xmlGetNsListSafe(), which do not include the
 * implicit "xml" namespace, so implicit "xml"-namespace entries present in the
 * set (e.g. the copies created by the XPath engine for namespace::* results)
 * are never reported.
 * If the @p walkFunc returns a negative value, then the walk procedure
 * is interrupted; an interrupted walk is not an error.
 * @param nset the pointer to node set.
 * @param walkFunc the callback function.
 * @param data the application specific data passed to the @p walkFunc.
 * @return 0 on success (including when the walk is interrupted by the
 * callback) or a negative value if an error occurs.
 */
int
xmlSecNodeSetWalk(xmlSecNodeSetPtr nset, xmlSecNodeSetWalkCallback walkFunc, void* data) {
    xmlNodeSetPtr fastPathNodes;
    int ret = 0;

    xmlSecAssert2(nset != NULL, -1);
    xmlSecAssert2(nset->doc != NULL, -1);
    xmlSecAssert2(walkFunc != NULL, -1);

    /* try fast path first if we can iterate through a subset of nodes: it
     * avoids walking the whole document and checking every node against the
     * set, which is quadratic (see xmlSecNodeSetContains) */
    fastPathNodes = xmlSecNodeSetGetFastPathNodes(nset);
    if(fastPathNodes != NULL) {
        ret = xmlSecNodeSetWalkFast(fastPathNodes, nset, walkFunc, data);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNodeSetWalkFast", NULL);
            return(ret);
        }
    } else {
        /* quadratic fallback: every document node is checked against the set */
        ret = xmlSecNodeSetWalkSlow(nset, walkFunc, data);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNodeSetWalkSlow", NULL);
            return(ret);
        }
    }

    /* done */
    return(0);
}

typedef struct {
    xmlSecNodeSetPtr nset;
    xmlSecNodeSetWalkCallback walkFunc;
    void* data;
    int interrupted;
} xmlSecNodeSetWalkCtx;

/* returns 0 on success (ctx->interrupted flag might be set), and a negative value on error */
static int
xmlSecNodeSetAttributesWalk(xmlNodePtr cur, xmlSecNodeSetWalkCtx* ctx) {
    xmlAttrPtr attr;
    int ret;

    xmlSecAssert2(cur != NULL, -1);
    xmlSecAssert2(cur->type == XML_ELEMENT_NODE, -1);
    xmlSecAssert2(ctx != NULL, -1);

    /* All attributes of the current element */
    for(attr = (xmlAttrPtr)cur->properties; attr != NULL; attr = attr->next) {
        if(xmlSecNodeSetContains(ctx->nset, (xmlNodePtr)attr, cur) != 1) {
            continue;
        }
        ret = ctx->walkFunc(ctx->nset, (xmlNodePtr)attr, cur, ctx->data);
        if(ret < 0) {
            /* a negative value from the callback interrupts the walk;
             * stop the tree walk cleanly, without reporting an error */
            ctx->interrupted = 1;
            return(0);
        }
    }

    /* done with all attributes */
    return(0);
}

/* returns 0 on success (ctx->interrupted flag might be set), and a negative value on error */
static int
xmlSecNodeSetNamespacesWalk(xmlNodePtr cur, xmlSecNodeSetWalkCtx* ctx) {
    xmlNsPtr *nsList = NULL;
    xmlNsPtr *ns;
    int ret;

    xmlSecAssert2(cur != NULL, -1);
    xmlSecAssert2(cur->type == XML_ELEMENT_NODE, -1);
    xmlSecAssert2(ctx != NULL, -1);

    /* Get the list of in-scope namespaces for the current element */
#if LIBXML_VERSION >= 21300
    ret = xmlGetNsListSafe(cur->doc, cur, &nsList);
    if(ret < 0) {
        xmlSecXmlError("xmlGetNsListSafe", NULL);
        return(-1);
    }
#else /* LIBXML_VERSION >= 21300 */
    /* can return NULL if there are no namespace declarations or if there is a failure,
     * we don't bother to distinguish between the two cases */
    nsList = xmlGetNsList(cur->doc, cur);
#endif /* LIBXML_VERSION >= 21300 */

    /* If there are no in-scope namespaces, nothing to do */
    if(nsList == NULL) {
        return(0);
    }

    for(ns = nsList; (((*ns) != NULL) && (ctx->interrupted == 0)); ns++) {
        if(xmlSecNodeSetContains(ctx->nset, (xmlNodePtr)(*ns), cur) != 1) {
            continue;
        }
        ret = ctx->walkFunc(ctx->nset, (xmlNodePtr)(*ns), cur, ctx->data);
        if(ret < 0) {
            /* a negative value from the callback interrupts the walk;
             * stop the tree walk cleanly, without reporting an error */
            ctx->interrupted = 1;
            xmlFree(nsList);
            return(0);
        }
    }

    /* done with all in-scope namespace declarations */
    xmlFree(nsList);
    return(0);
}

static int
xmlSecNodeSetWalkRecursiveCallback(xmlNodePtr cur, void* data) {
    xmlSecNodeSetWalkCtx* ctx = (xmlSecNodeSetWalkCtx*)data;
    xmlNodePtr parent = cur->parent;
    int ret;

    xmlSecAssert2(cur != NULL, -1);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->nset != NULL, -1);
    xmlSecAssert2(ctx->walkFunc != NULL, -1);

    /* The node itself */
    if(xmlSecNodeSetContains(ctx->nset, cur, parent) == 1) {
        ret = ctx->walkFunc(ctx->nset, cur, parent, ctx->data);
        if(ret < 0) {
            /* a negative value from the callback interrupts the walk;
             * stop the tree walk cleanly, without reporting an error */
            ctx->interrupted = 1;
            return(0);
        }
    }

    /* defensive check: if the callback interrupted the walk during the node
     * itself, stop the tree walk cleanly */
    if(ctx->interrupted) {
        return(0);
    }

    /* Element nodes have attributes and namespaces */
    if(cur->type == XML_ELEMENT_NODE) {
        /* Walk all attributes of the current element */
        ret = xmlSecNodeSetAttributesWalk(cur, ctx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNodeSetAttributesWalk", NULL);
            return(-1);
        }
        /* if the callback interrupted the walk during the attributes walk, stop the tree walk cleanly */
        if(ctx->interrupted) {
            return(0);
        }

        /* Walk all in-scope namespaces of the current element */
        ret = xmlSecNodeSetNamespacesWalk(cur, ctx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNodeSetNamespacesWalk", NULL);
            return(-1);
        }
        /* if the callback interrupted the walk during the namespaces walk, stop the tree walk cleanly */
        if(ctx->interrupted) {
            return(0);
        }
    }

    /* done, continue the walk */
    return(1);
}

/* walks the subtree rooted at startNode; returns 0 on completion,
 * 1 if the walk was interrupted by the callback, or a negative value
 * if an error occurs */
static int
xmlSecNodeSetWalkRecursive(
    xmlSecNodeSetPtr nset,
    xmlNodePtr startNode,
    xmlSecNodeSetWalkCallback walkFunc,
    void* data
) {
    xmlSecNodeSetWalkCtx ctx;
    int ret;

    xmlSecAssert2(nset != NULL, -1);
    xmlSecAssert2(startNode != NULL, -1);
    xmlSecAssert2(walkFunc != NULL, -1);

    ctx.nset = nset;
    ctx.walkFunc = walkFunc;
    ctx.data = data;
    ctx.interrupted = 0;

    ret = xmlSecDepthFirstTreeWalk(startNode, xmlSecNodeSetWalkRecursiveCallback, &ctx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecDepthFirstTreeWalk", NULL);
        return(-1);
    }

    return(ctx.interrupted ? 1 : 0);
}

/**
 * @brief Creates a nodes set from parent subtree children.
 * @details Creates a new nodes set that contains:
 *  - if @p withComments is not 0 and @p invert is 0:
 *    all nodes in the @p parent subtree;
 *  - if @p withComments is 0 and @p invert is 0:
 *    all nodes in the @p parent subtree except comment nodes;
 *  - if @p withComments is not 0 and @p invert is not 0:
 *    all nodes in the @p doc except nodes in the @p parent subtree;
 *  - if @p withComments is 0 and @p invert is not 0:
 *    all nodes in the @p doc except nodes in the @p parent subtree
 *    and comment nodes.
 * @param doc the pointer to an XML document.
 * @param parent the pointer to parent XML node or NULL if we want to include all document
 * nodes; a document node is treated the same as a NULL parent, since its subtree is the
 * whole document.
 * @param withComments the flag to include comments or not.
 * @param invert the "invert" flag.
 * @return pointer to the newly created xmlSecNodeSet structure
 * or NULL if an error occurs.
 */
xmlSecNodeSetPtr
xmlSecNodeSetGetChildren(xmlDocPtr doc, const xmlNodePtr parent, int withComments, int invert) {
    xmlSecNodeSetPtr nset;
    xmlNodeSetPtr nodes;
    xmlSecNodeSetType type;
    xmlNodePtr curParent;

    xmlSecAssert2(doc != NULL, NULL);

    /* the public API types @p parent as xmlNodePtr, but a namespace node is an
     * xmlNs cast to that type and xmlNs has no "doc" member: reject it before
     * any xmlNode field of @p parent is read (its own "type" field sits at the
     * same offset in both structs, so reading it is safe) */
    if((parent != NULL) && (parent->type == XML_NAMESPACE_DECL)) {
        xmlSecInvalidTypeError("parent must not be a namespace node", NULL);
        return(NULL);
    }

    xmlSecAssert2((parent == NULL) || (parent->doc == doc), NULL);

    /* a document node is the root of the tree, so its "subtree" is the whole
     * document; treat it the same as a NULL parent (all the document's
     * children) to match the documented semantics */
    curParent = parent;
    if((curParent != NULL) && (xmlSecNodeSetIsRoot(curParent) == 1)) {
        curParent = NULL;
    }

    nodes = xmlXPathNodeSetCreate(curParent);
    if(nodes == NULL) {
        xmlSecXmlError("xmlXPathNodeSetCreate", NULL);
        return(NULL);
    }

    /* if parent is NULL (or was a document node) then we add all the doc children */
    if(curParent == NULL) {
        xmlNodePtr cur;
        for(cur = doc->children; cur != NULL; cur = cur->next) {
            if(withComments || (cur->type != XML_COMMENT_NODE)) {
                int ret;

                ret = xmlXPathNodeSetAdd(nodes, cur);
                if(ret < 0) {
                    xmlSecXmlError("xmlXPathNodeSetAdd", NULL);
                    xmlXPathFreeNodeSet(nodes);
                    return(NULL);
                }
            }
        }
    }

    if(withComments && invert) {
        type = xmlSecNodeSetTreeInvert;
    } else if(withComments && !invert) {
        type = xmlSecNodeSetTree;
    } else if(!withComments && invert) {
        type = xmlSecNodeSetTreeWithoutCommentsInvert;
    } else { /* if(!withComments && !invert) */
        type = xmlSecNodeSetTreeWithoutComments;
    }

    nset = xmlSecNodeSetCreate(doc, nodes, type);
    if(nset == NULL) {
        xmlSecInternalError("xmlSecNodeSetCreate", NULL);
        xmlXPathFreeNodeSet(nodes);
        return(NULL);
    }
    return(nset);
}

/* Returns a private copy of the walk roots @p nodes sorted into document
 * order with duplicate entries removed, or NULL if an error occurs. The
 * copy holds node pointers only; release it with xmlXPathFreeNodeSet()
 * (which frees the set itself and any namespace nodes it holds, but not
 * the actual document nodes). NULL entries (only possible for
 * manually built node lists) are skipped. The fast path walk emits the
 * subtrees rooted at the walk roots root-by-root in walk-roots order (see
 * xmlSecNodeSetWalkFast), so it preserves document order only when the
 * walk roots themselves are in document order; a node set built through
 * the public API can have its node list in an arbitrary order (see
 * xmlSecNodeSetDumpTextNodes). */
static xmlNodeSetPtr
xmlSecNodeSetWalkRootsCopySorted(xmlNodeSetPtr nodes) {
    xmlNodeSetPtr res;
    xmlNodePtr* tab;
    int ii;
    int jj;

    xmlSecAssert2(nodes != NULL, NULL);

    res = xmlXPathNodeSetCreate(NULL);
    if(res == NULL) {
        xmlSecInternalError("xmlXPathNodeSetCreate", NULL);
        return(NULL);
    }
    if(nodes->nodeNr > 0) {
        if(nodes->nodeTab == NULL) {
            xmlSecInternalError("Invalid node list", NULL);
            xmlXPathFreeNodeSet(res);
            return(NULL);
        }
        tab = (xmlNodePtr*)xmlMalloc(sizeof(xmlNodePtr) * (size_t)nodes->nodeNr);
        if(tab == NULL) {
            xmlSecMallocError(sizeof(xmlNodePtr) * (size_t)nodes->nodeNr, NULL);
            xmlXPathFreeNodeSet(res);
            return(NULL);
        }
        jj = 0;
        for(ii = 0; ii < nodes->nodeNr; ++ii) {
            if(nodes->nodeTab[ii] != NULL) {
                tab[jj++] = nodes->nodeTab[ii];
            }
        }
        res->nodeTab = tab;
        res->nodeMax = nodes->nodeNr;
        res->nodeNr = jj;
    }
    if(res->nodeNr > 1) {
        xmlXPathNodeSetSort(res);

        /* duplicate roots compare equal and are adjacent after the sort; drop
         * them so that a set with duplicate node pointers (only possible for
         * manually built node lists) produces the same output as the slow
         * path, which visits each document node exactly once */
        jj = 0;
        for(ii = 0; ii < res->nodeNr; ++ii) {
            if((ii == 0) || (res->nodeTab[ii] != res->nodeTab[ii - 1])) {
                res->nodeTab[jj++] = res->nodeTab[ii];
            }
        }
        res->nodeNr = jj;
    }
    return(res);
}

typedef struct {
    xmlOutputBufferPtr out;
    int error;
} xmlSecNodeSetDumpTextNodesCtx;

static int
xmlSecNodeSetDumpTextNodesWalkCallback(
    xmlSecNodeSetPtr nset,
    xmlNodePtr cur,
    xmlNodePtr parent XMLSEC_ATTRIBUTE_UNUSED,
    void* data
) {
    xmlSecNodeSetDumpTextNodesCtx* ctx = (xmlSecNodeSetDumpTextNodesCtx*)data;
    int ret;
    xmlSecAssert2(nset != NULL, -1);
    xmlSecAssert2(cur != NULL, -1);
    xmlSecAssert2(ctx != NULL, -1);

    XMLSEC_UNREFERENCED(parent);

    /* both text and CDATA section nodes carry character data in cur->content;
     * CDATA sections are XML character data too, so their content must not be
     * dropped (see the xmlSecNodeSetDumpTextNodes() docs) */
    if((cur->type != XML_TEXT_NODE) && (cur->type != XML_CDATA_SECTION_NODE)) {
        return(0);
    }
    if(cur->content == NULL) {
        return(0);
    }
    ret = xmlOutputBufferWriteString(ctx->out, (const char*)(cur->content));
    if(ret < 0) {
        xmlSecXmlError("xmlOutputBufferWriteString", NULL);
        /* a negative value interrupts the walk without reporting an error,
         * so record the failure in ctx and let the caller propagate it */
        ctx->error = 1;
        return(-1);
    }
    return(0);
}

/**
 * @brief Dumps text node content from a nodes set.
 * @details Dumps content of all the text nodes from @p nset to @p out.
 * CDATA sections are character data as well and are dumped as plain text
 * (the same treatment xmlNodeGetContent() gives them). Entity reference
 * nodes are not traversed: the document is expected to be parsed with
 * XML_PARSE_NOENT (the xmlsec parsers do that by default), so general
 * entities are already expanded into text nodes.
 * The text nodes are dumped in document order, regardless of the order of
 * the nodes in the set.
 * @param nset the pointer to node set.
 * @param out the output buffer.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecNodeSetDumpTextNodes(xmlSecNodeSetPtr nset, xmlOutputBufferPtr out) {
    xmlSecNodeSetDumpTextNodesCtx ctx;
    xmlNodeSetPtr fastPathNodes;
    int ret;

    xmlSecAssert2(nset != NULL, -1);
    xmlSecAssert2(nset->doc != NULL, -1);
    xmlSecAssert2(out != NULL, -1);

    ctx.out = out;
    ctx.error = 0;

    /* use the fast path when the set provides walk roots (see
     * xmlSecNodeSetWalk()): the slow path walks every document node and
     * checks it against the set, which is quadratic in the set size. The
     * fast path emits the subtrees rooted at the walk roots root-by-root
     * in walk-roots order, so to preserve the document order the walk
     * roots are used through a private copy sorted into document order
     * (see xmlSecNodeSetWalkRootsCopySorted); the input set is not
     * modified */
    fastPathNodes = xmlSecNodeSetGetFastPathNodes(nset);
    if((fastPathNodes != NULL) && (fastPathNodes->nodeNr == 1)) {
        ret = xmlSecNodeSetWalkFast(fastPathNodes, nset, xmlSecNodeSetDumpTextNodesWalkCallback, &ctx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNodeSetWalkFast", NULL);
            return(-1);
        }
    } else if(fastPathNodes != NULL) {
        xmlNodeSetPtr walkRoots = xmlSecNodeSetWalkRootsCopySorted(fastPathNodes);
        if(walkRoots == NULL) {
            xmlSecInternalError("xmlSecNodeSetWalkRootsCopySorted", NULL);
            return(-1);
        }

        ret = xmlSecNodeSetWalkFast(walkRoots, nset, xmlSecNodeSetDumpTextNodesWalkCallback, &ctx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNodeSetWalkFast", NULL);
            xmlXPathFreeNodeSet(walkRoots);
            return(-1);
        }

        xmlXPathFreeNodeSet(walkRoots);
    } else {
        /* no usable fast walk roots (e.g. an inverted or combined set): fall back
         * to walking the whole document */
        ret = xmlSecNodeSetWalkSlow(nset, xmlSecNodeSetDumpTextNodesWalkCallback, &ctx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNodeSetWalkSlow", NULL);
            return(-1);
        }
    }
    if(ctx.error != 0) {
        return(-1);
    }
    return(0);
}

/**
 * @brief Prints information about @p nset to the @p output.
 * @details Prints the type, operation, and node count of each set in the
 * circular list starting from @p nset. The first set defines the base and
 * has no operation; each following set carries the operation that combines
 * it with the previous ones.
 * @param nset the pointer to node set.
 * @param output the pointer to output FILE.
 */
void
xmlSecNodeSetDebugDump(xmlSecNodeSetPtr nset, FILE *output) {
    xmlSecNodeSetPtr curNset;

    xmlSecAssert(nset != NULL);
    xmlSecAssert(output != NULL);

    fprintf(output, "== Nodes set\n");

    /* the sets are linked in a circular list; walk all of them */
    curNset = nset;
    do {
        switch(curNset->type) {
        case xmlSecNodeSetNormal:
            fprintf(output, "  type: (xmlSecNodeSetNormal)\n");
            break;
        case xmlSecNodeSetInvert:
            fprintf(output, "  type: (xmlSecNodeSetInvert)\n");
            break;
        case xmlSecNodeSetTree:
            fprintf(output, "  type: (xmlSecNodeSetTree)\n");
            break;
        case xmlSecNodeSetTreeWithoutComments:
            fprintf(output, "  type: (xmlSecNodeSetTreeWithoutComments)\n");
            break;
        case xmlSecNodeSetTreeInvert:
            fprintf(output, "  type: (xmlSecNodeSetTreeInvert)\n");
            break;
        case xmlSecNodeSetTreeWithoutCommentsInvert:
            fprintf(output, "  type: (xmlSecNodeSetTreeWithoutCommentsInvert)\n");
            break;
        default:
            xmlSecUnsupportedEnumValueError("node set type", curNset->type, NULL);
            break;
        }

        if(curNset == nset) {
            /* the first set has no operation (the op field is only used for combined sets) */
            fprintf(output, "  operation: (none)\n");
        } else {
            switch(curNset->op) {
            case xmlSecNodeSetUnion:
                fprintf(output, "  operation: xmlSecNodeSetUnion\n");
                break;
            case xmlSecNodeSetIntersection:
                fprintf(output, "  operation: xmlSecNodeSetIntersection\n");
                break;
            case xmlSecNodeSetSubtraction:
                fprintf(output, "  operation: xmlSecNodeSetSubtraction\n");
                break;
            default:
                xmlSecUnsupportedEnumValueError("node set operation", curNset->op, NULL);
                break;
            }
        }

        if(curNset->nodes != NULL) {
            int len;
            len = xmlXPathNodeSetGetLength(curNset->nodes);
            fprintf(output, "  nodes: %d\n", len);
        } else {
            /* a NULL node list means the whole document (see include/xmlsec/nodeset.h) */
            fprintf(output, "  nodes: (whole document)\n");
        }

        curNset = curNset->next;
        xmlSecAssert(curNset != NULL);
    } while(curNset != nset);
}
