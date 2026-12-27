/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_PRIVATE_NODESET_H
#define XMLSEC_PRIVATE_NODESET_H

/* Private file warning */
#ifndef XMLSEC_ALLOW_PRIVATE_HEADERS
#ifndef XMLSEC_PRIVATE
#pragma message("This file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries. The API in this file is unstable and subject to change without notice.")
#endif /* XMLSEC_PRIVATE */
#endif /* XMLSEC_ALLOW_PRIVATE_HEADERS */

#include <stdio.h>

#include <libxml/tree.h>
#include <libxml/xmlIO.h>
#include <libxml/xpath.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/exports.h>
#include <xmlsec/private/hash_set.h>
#include <xmlsec/private/hash_map.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */


/**
 * @brief Pointer to node set
 */
typedef struct _xmlSecNodeSet               *xmlSecNodeSetPtr;


/**
 * @brief The basic node set types.
 */
typedef enum {
    xmlSecNodeSetNormal = 0,  /**< node set = nodes in the list. */
    xmlSecNodeSetInvert,  /**< node set = all document nodes minus nodes in the list. */
    xmlSecNodeSetTree,  /**< node set = nodes in the list and all their subtrees; a document node in the list stands for the whole document. */
    xmlSecNodeSetTreeWithoutComments,  /**< node set = nodes in the list and all their subtrees but no comment nodes; a document node in the list stands for the whole document. */
    xmlSecNodeSetTreeInvert,  /**< node set = all document nodes minus nodes in the list and all their subtrees. */
    xmlSecNodeSetTreeWithoutCommentsInvert,  /**< node set = all document nodes minus (nodes in the list and all their subtrees plus all comment nodes). */
    xmlSecNodeSetList  /**< DEPRECATED: node set = all nodes in the children list of node sets. */
} xmlSecNodeSetType;

/**
 * @brief The simple node set operations.
 */
typedef enum {
    xmlSecNodeSetIntersection = 0,  /**< intersection. */
    xmlSecNodeSetSubtraction,  /**< subtraction. */
    xmlSecNodeSetUnion  /**< union. */
} xmlSecNodeSetOp;

/**
 * @brief The enhanced node set.
 * @details The node set adopts the node list passed to #xmlSecNodeSetCreate:
 * #xmlSecNodeSetDestroy frees it and the caller must not free it. The document
 * is adopted (and freed by #xmlSecNodeSetDestroy) only if
 * #xmlSecNodeSetDocDestroy was called; otherwise the caller must free the
 * document itself. Node sets are linked into a circular doubly-linked list
 * via #next and #prev; #xmlSecNodeSetDestroy destroys the entire list.
 * Destroying a member that is
 * also reachable through a second pointer double-frees the chain.
 */
typedef struct _xmlSecNodeSet {
    xmlNodeSetPtr       nodes;  /**< the nodes list (adopted from the caller; NULL means the whole document). */
    int                 destroyNodes;  /**< the flag: if set to 1 then @p nodes will be destroyed when the node set is destroyed. */
    xmlDocPtr           doc;  /**< the parent XML document (adopted from the caller only if #xmlSecNodeSetDocDestroy was called). */
    int                 destroyDoc;  /**< the flag: if set to 1 then @p doc will be destroyed when the node set is destroyed. */
    xmlSecNodeSetType   type;  /**< the node set type. */
    xmlSecNodeSetOp     op;  /**< the operation type. */
    xmlSecNodeSetPtr    next;  /**< the next node set. */
    xmlSecNodeSetPtr    prev;  /**< the previous node set. */
    xmlSecPtrHashSetPtr materializedNodes; /**< the pre-computed hash set of seed nodes (Normal/Invert) or expanded tree nodes (Tree types), built by xmlSecNodeSetMaterializeNodes() (optimization only; trades memory for faster membership tests and is skipped by C14N and XPath transforms when #XMLSEC_TRANSFORMCTX_FLAGS_OPTIMIZE_FOR_MEMORY is set) */
    xmlSecPtrHashMapPtr materializedSeedNsNodes; /**< the precomputed multi-value hash map of the Namespace seed nodes from the seed nodes list, keyed by the hash of the namespace hosting element and prefix with the seed node as the value (optimization only; built by xmlSecNodeSetMaterializeNodes(), NULL before materialization and empty when the seed nodes list has no Namespace seed nodes that can be looked up by a hosting element; see #materializedNodes) */
} xmlSecNodeSet;

/**
 * @brief Node walk callback, called once per node in the node set.
 * @details The callback function called once per node in the node set. For Tree and
 * TreeWithoutComments sets, namespace nodes are reported once per descendant element
 * in which they are in scope; for Normal sets the namespace copies are reported
 * at most once each. Note that the per-descendant reporting applies to the original
 * namespace nodes from the document; a namespace-node copy (the normal result of
 * an XPath namespace:: expression) is reported at most once, at the element that
 * declared the namespace.
 * @param nset the pointer to the xmlSecNodeSet structure.
 * @param cur the pointer to the current XML node.
 * @param parent the pointer to the parent node of @p cur.
 * @param data the pointer to application specific data.
 * @return a non-negative value to continue the walk, or a negative value
 * if the walk procedure should be interrupted.
 */
typedef int (*xmlSecNodeSetWalkCallback)                (xmlSecNodeSetPtr nset,
                                                         xmlNodePtr cur,
                                                         xmlNodePtr parent,
                                                         void* data);

XMLSEC_EXPORT xmlSecNodeSetPtr  xmlSecNodeSetCreate     (xmlDocPtr doc,
                                                         xmlNodeSetPtr nodes,
                                                         xmlSecNodeSetType type);
XMLSEC_EXPORT void              xmlSecNodeSetDestroy    (xmlSecNodeSetPtr nset);
XMLSEC_EXPORT void              xmlSecNodeSetDocDestroy (xmlSecNodeSetPtr nset);
XMLSEC_EXPORT xmlSecNodeSetPtr  xmlSecNodeSetDuplicate  (xmlSecNodeSetPtr nset);
XMLSEC_EXPORT int               xmlSecNodeSetContains   (xmlSecNodeSetPtr nset,
                                                         xmlNodePtr node,
                                                         xmlNodePtr parent);
XMLSEC_EXPORT int               xmlSecNodeSetMaterializeNodes
                                                        (xmlSecNodeSetPtr nset);
XMLSEC_EXPORT xmlSecNodeSetPtr  xmlSecNodeSetAdd        (xmlSecNodeSetPtr nset,
                                                         xmlSecNodeSetPtr newNSet,
                                                         xmlSecNodeSetOp op);
XMLSEC_EXPORT xmlSecNodeSetPtr  xmlSecNodeSetGetChildren(xmlDocPtr doc,
                                                         const xmlNodePtr parent,
                                                         int withComments,
                                                         int invert);
XMLSEC_EXPORT int               xmlSecNodeSetWalk       (xmlSecNodeSetPtr nset,
                                                         xmlSecNodeSetWalkCallback walkFunc,
                                                         void* data);
XMLSEC_EXPORT int               xmlSecNodeSetDumpTextNodes(xmlSecNodeSetPtr nset,
                                                           xmlOutputBufferPtr out);
XMLSEC_EXPORT void              xmlSecNodeSetDebugDump  (xmlSecNodeSetPtr nset,
                                                         FILE *output);

XMLSEC_EXPORT XMLSEC_DEPRECATED xmlSecNodeSetPtr  xmlSecNodeSetAddList(xmlSecNodeSetPtr nset,
                                                                       xmlSecNodeSetPtr newNSet,
                                                                       xmlSecNodeSetOp op);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_PRIVATE_NODESET_H */
