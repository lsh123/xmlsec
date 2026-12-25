/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library unit nodeset tests.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/xmlIO.h>
#include <libxml/xpathInternals.h>

/* must be included before any other xmlsec header */
#include "xmlsec_unit_tests.h"
#include <xmlsec/private/nodeset.h>
#include <xmlsec/parser.h>

static xmlDocPtr
nodesetTestParseDoc(const char* xml) {
    xmlDocPtr doc;

    xmlSecAssert2(xml != NULL, NULL);

    doc = xmlReadMemory(xml, (int)strlen(xml), "nodeset-test.xml", NULL, xmlSecParserGetDefaultOptions());
    if(doc == NULL) {
        testLog("Error: failed to parse XML\n");
        return(NULL);
    }
    return(doc);
}

static xmlNodePtr
nodesetTestFindChild(xmlNodePtr parent, const xmlChar* name) {
    xmlNodePtr cur;

    xmlSecAssert2(parent != NULL, NULL);
    xmlSecAssert2(name != NULL, NULL);

    for(cur = parent->children; cur != NULL; cur = cur->next) {
        if((cur->type == XML_ELEMENT_NODE) && xmlStrEqual(cur->name, name)) {
            return(cur);
        }
    }
    return(NULL);
}

static xmlNodePtr
nodesetTestFindChildByType(xmlNodePtr parent, xmlElementType type) {
    xmlNodePtr cur;

    xmlSecAssert2(parent != NULL, NULL);

    for(cur = parent->children; cur != NULL; cur = cur->next) {
        if(cur->type == type) {
            return(cur);
        }
    }
    return(NULL);
}

struct nodesetWalkStats {
    int total;
    int elements;
    int attributes;
    int namespaces;
    int text;
    int comments;
    int declarations;
};

static int
nodesetTestWalkStatsCallback(
    xmlSecNodeSetPtr nset,
    xmlNodePtr cur,
    xmlNodePtr parent,
    void* data
) {
    struct nodesetWalkStats* stats = (struct nodesetWalkStats*)data;

    (void)nset;
    (void)parent;

    xmlSecAssert2(cur != NULL, -1);
    xmlSecAssert2(stats != NULL, -1);

    ++stats->total;
    switch(cur->type) {
    case XML_ELEMENT_NODE:
        ++stats->elements;
        break;
    case XML_ATTRIBUTE_NODE:
        ++stats->attributes;
        break;
    case XML_NAMESPACE_DECL:
        ++stats->namespaces;
        break;
    case XML_TEXT_NODE:
        ++stats->text;
        break;
    case XML_COMMENT_NODE:
        ++stats->comments;
        break;
    case XML_DTD_NODE:
    case XML_DOCUMENT_TYPE_NODE:
    case XML_ENTITY_REF_NODE:
    case XML_ENTITY_NODE:
    case XML_ENTITY_DECL:
    case XML_ELEMENT_DECL:
    case XML_ATTRIBUTE_DECL:
    case XML_NOTATION_NODE:
        ++stats->declarations;
        break;
    default:
        break;
    }
    return(0);
}

static void
test_xmlSecNodeSetCreate_destroy_doc_destroy(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodeSetPtr nodes;
    xmlSecNodeSetPtr nset;

    testStart("xmlSecNodeSetCreate/xmlSecNodeSetDocDestroy/xmlSecNodeSetDestroy");

    doc = xmlNewDoc(BAD_CAST "1.0");
    if(doc == NULL) {
        testLog("Error: failed to create doc\n");
        testFinishedFailure();
        return;
    }

    root = xmlNewDocNode(doc, NULL, BAD_CAST "Root", NULL);
    if(root == NULL) {
        testLog("Error: failed to create root node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    /* xmlDocSetRootElement() returns the previous root element, not an error
     * code, so there is no error condition to check here. */
    xmlDocSetRootElement(doc, root);

    nodes = xmlXPathNodeSetCreate(root);
    if(nodes == NULL) {
        testLog("Error: failed to create XPath node set\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    nset = xmlSecNodeSetCreate(doc, nodes, xmlSecNodeSetNormal);
    if(nset == NULL) {
        testLog("Error: failed to create xmlsec node set\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if((nset->doc != doc) || (nset->nodes != nodes) ||
       (nset->type != xmlSecNodeSetNormal) || (nset->destroyDoc != 0) ||
       (nset->next != nset) || (nset->prev != nset)) {
        testLog("Error: xmlSecNodeSetCreate initialized fields incorrectly\n");
        nset->destroyDoc = 1;
        xmlSecNodeSetDestroy(nset);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDocDestroy(nset);
    if(nset->destroyDoc != 1) {
        testLog("Error: xmlSecNodeSetDocDestroy did not set destroyDoc flag\n");
        nset->destroyDoc = 1;
        xmlSecNodeSetDestroy(nset);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDestroy(nset);
    testFinishedSuccess();
}

static void
test_xmlSecNodeSetContains_null_nodeset_allows_node(void) {
    xmlDocPtr doc;
    xmlNodePtr root;

    testStart("xmlSecNodeSetContains accepts NULL node set");

    doc = nodesetTestParseDoc("<Root/>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    if((root == NULL) || (xmlSecNodeSetContains(NULL, root, root->parent) != 1)) {
        testLog("Error: NULL node set should contain every node\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/* Demonstrates a problem in xmlSecNodeSetCheckNodeOrParent() (src/nodeset.c):
 * a document node in the node list of a Tree node set is documented to stand
 * for the whole document (see the xmlSecNodeSetTree / xmlSecNodeSetTreeWithoutComments
 * docs in include/xmlsec/private/nodeset.h) and the document node itself is reported as
 * a member, yet the ancestor walk stops at the document node without testing it
 * as a member, so none of the document's own children ever match and the whole
 * document becomes invisible. The XPointer transform builds such a set for
 * expressions that resolve to the root node (e.g. "#xpointer(id("a")/../..)",
 * see src/transforms.c), which then canonicalizes to an empty node set. */
static void
test_xmlSecNodeSetContains_doc_node_in_tree_set_covers_whole_document(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;
    xmlNodePtr text;
    xmlNodePtr comment;
    xmlNodeSetPtr nodes;
    xmlSecNodeSetPtr nset;
    int retDoc;
    int retComment;
    int retRoot;
    int retChild;
    int retText;

    testStart("xmlSecNodeSetContains with a doc node in a Tree set covers the whole document");

    /* the doc has a top-level comment in addition to the root element so that
     * nodes outside the root element's subtree are checked as well */
    doc = nodesetTestParseDoc("<!--comment--><Root><Child>text</Child></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    /* the document node is represented as the xmlDoc itself, whose first
     * fields mirror the common part of the xmlNode structure */
    comment = nodesetTestFindChildByType((xmlNodePtr)doc, XML_COMMENT_NODE);
    child = nodesetTestFindChild(root, BAD_CAST "Child");
    text = nodesetTestFindChildByType(child, XML_TEXT_NODE);
    if((root == NULL) || (comment == NULL) || (child == NULL) || (text == NULL)) {
        testLog("Error: failed to prepare doc node membership test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* a Tree node set whose node list contains nothing but the document node */
    nodes = xmlXPathNodeSetCreate((xmlNodePtr)doc);
    if(nodes == NULL) {
        testLog("Error: failed to create XPath node set\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    nset = xmlSecNodeSetCreate(doc, nodes, xmlSecNodeSetTree);
    if(nset == NULL) {
        testLog("Error: failed to create xmlsec node set\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the document node is a member of the set, so its whole subtree (which is
     * the whole document) must be a member too: the top-level comment, the root
     * element, the nested element and the text node */
    retDoc = xmlSecNodeSetContains(nset, (xmlNodePtr)doc, NULL);
    retComment = xmlSecNodeSetContains(nset, comment, (xmlNodePtr)doc);
    retRoot = xmlSecNodeSetContains(nset, root, (xmlNodePtr)doc);
    retChild = xmlSecNodeSetContains(nset, child, root);
    retText = xmlSecNodeSetContains(nset, text, child);
    if((retDoc != 1) || (retComment != 1) || (retRoot != 1) ||
       (retChild != 1) || (retText != 1)) {
        testLog("Error: a doc node in a Tree set did not make the whole document visible "
            "(doc=%d comment=%d root=%d child=%d text=%d)\n",
            retDoc, retComment, retRoot, retChild, retText);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/* xmlSecNodeSetContains()'s contract: "for a namespace node pass the element
 * the namespace is in scope on, or the attribute node for the namespace of an
 * attribute". The Tree node set types must accept both forms identically: an
 * attribute parent must be stepped up to its owning element before the
 * ancestor walk continues (xmlSecNodeSetCheckNodeOrParent() in src/nodeset.c);
 * stopping at the attribute makes the namespace invisible in Tree sets and
 * visible in the inverted Tree types. */
static void
test_xmlSecNodeSetContains_namespace_with_attribute_parent_matches_element_form(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr deep;
    xmlNodePtr child;
    xmlAttrPtr attr;
    xmlNsPtr ns;
    xmlNsPtr nsB;
    xmlSecNodeSetPtr treeSet;
    xmlSecNodeSetPtr treeNoCommentsSet;
    xmlSecNodeSetPtr treeInvertSet;
    xmlSecNodeSetPtr treeNoCommentsInvertSet;
    int retElem;
    int retAttr;

    testStart("xmlSecNodeSetContains with a namespace node and an attribute parent matches the element-parent form");

    doc = nodesetTestParseDoc(
        "<Root><Deep><Child xmlns:b=\"urn:test-b\" x=\"1\">text</Child></Deep></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    deep = nodesetTestFindChild(root, BAD_CAST "Deep");
    child = (deep != NULL) ? nodesetTestFindChild(deep, BAD_CAST "Child") : NULL;
    attr = (child != NULL) ? child->properties : NULL;
    nsB = NULL;
    for(ns = ((child != NULL) ? child->nsDef : NULL); ns != NULL; ns = ns->next) {
        if(xmlStrEqual(ns->prefix, BAD_CAST "b")) {
            nsB = ns;
            break;
        }
    }
    if((root == NULL) || (deep == NULL) || (child == NULL) ||
       (attr == NULL) || (attr->type != XML_ATTRIBUTE_NODE) || (nsB == NULL)) {
        testLog("Error: failed to prepare namespace attribute-parent test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* four sets rooted at <Deep>: the <Child> subtree is inside the Tree sets
     * and outside the inverted ones */
    treeSet = xmlSecNodeSetGetChildren(doc, deep, 1, 0);
    treeNoCommentsSet = xmlSecNodeSetGetChildren(doc, deep, 0, 0);
    treeInvertSet = xmlSecNodeSetGetChildren(doc, deep, 1, 1);
    treeNoCommentsInvertSet = xmlSecNodeSetGetChildren(doc, deep, 0, 1);
    if((treeSet == NULL) || (treeNoCommentsSet == NULL) ||
       (treeInvertSet == NULL) || (treeNoCommentsInvertSet == NULL)) {
        testLog("Error: failed to prepare namespace attribute-parent node sets\n");
        if(treeSet != NULL) { xmlSecNodeSetDestroy(treeSet); }
        if(treeNoCommentsSet != NULL) { xmlSecNodeSetDestroy(treeNoCommentsSet); }
        if(treeInvertSet != NULL) { xmlSecNodeSetDestroy(treeInvertSet); }
        if(treeNoCommentsInvertSet != NULL) { xmlSecNodeSetDestroy(treeNoCommentsInvertSet); }
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* Tree sets: the namespace declared on <Child> is inside the <Deep>
     * subtree and must be a member via either parent form */
    retElem = xmlSecNodeSetContains(treeSet, (xmlNodePtr)nsB, child);
    retAttr = xmlSecNodeSetContains(treeSet, (xmlNodePtr)nsB, (xmlNodePtr)attr);
    if((retElem != 1) || (retAttr != 1)) {
        testLog("Error: Tree set rejected the namespace (elem=%d attr=%d)\n", retElem, retAttr);
        xmlSecNodeSetDestroy(treeSet);
        xmlSecNodeSetDestroy(treeNoCommentsSet);
        xmlSecNodeSetDestroy(treeInvertSet);
        xmlSecNodeSetDestroy(treeNoCommentsInvertSet);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    retElem = xmlSecNodeSetContains(treeNoCommentsSet, (xmlNodePtr)nsB, child);
    retAttr = xmlSecNodeSetContains(treeNoCommentsSet, (xmlNodePtr)nsB, (xmlNodePtr)attr);
    if((retElem != 1) || (retAttr != 1)) {
        testLog("Error: TreeWithoutComments set rejected the namespace (elem=%d attr=%d)\n", retElem, retAttr);
        xmlSecNodeSetDestroy(treeSet);
        xmlSecNodeSetDestroy(treeNoCommentsSet);
        xmlSecNodeSetDestroy(treeInvertSet);
        xmlSecNodeSetDestroy(treeNoCommentsInvertSet);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* inverted Tree sets: the <Child> subtree is excluded, so the namespace
     * must not be a member via either parent form */
    retElem = xmlSecNodeSetContains(treeInvertSet, (xmlNodePtr)nsB, child);
    retAttr = xmlSecNodeSetContains(treeInvertSet, (xmlNodePtr)nsB, (xmlNodePtr)attr);
    if((retElem != 0) || (retAttr != 0)) {
        testLog("Error: TreeInvert set wrongly accepted the namespace (elem=%d attr=%d)\n", retElem, retAttr);
        xmlSecNodeSetDestroy(treeSet);
        xmlSecNodeSetDestroy(treeNoCommentsSet);
        xmlSecNodeSetDestroy(treeInvertSet);
        xmlSecNodeSetDestroy(treeNoCommentsInvertSet);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    retElem = xmlSecNodeSetContains(treeNoCommentsInvertSet, (xmlNodePtr)nsB, child);
    retAttr = xmlSecNodeSetContains(treeNoCommentsInvertSet, (xmlNodePtr)nsB, (xmlNodePtr)attr);
    if((retElem != 0) || (retAttr != 0)) {
        testLog("Error: TreeWithoutCommentsInvert set wrongly accepted the namespace (elem=%d attr=%d)\n", retElem, retAttr);
        xmlSecNodeSetDestroy(treeSet);
        xmlSecNodeSetDestroy(treeNoCommentsSet);
        xmlSecNodeSetDestroy(treeInvertSet);
        xmlSecNodeSetDestroy(treeNoCommentsInvertSet);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDestroy(treeSet);
    xmlSecNodeSetDestroy(treeNoCommentsSet);
    xmlSecNodeSetDestroy(treeInvertSet);
    xmlSecNodeSetDestroy(treeNoCommentsInvertSet);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/* The two forms of the parent argument must also agree for a node set that
 * holds the attribute node but not the element declaring the namespace: the
 * namespace is hosted on the owning element, so a set rooted at the attribute
 * does not contain the namespace (and an inverted set does) no matter which
 * form is used (xmlSecNodeSetCheckNodeOrParent() normalizes an attribute
 * parent to the attribute's owning element before walking the ancestors). */
static void
test_xmlSecNodeSetContains_namespace_with_attribute_parent_ignores_the_attribute(void) {
    static const xmlSecNodeSetType TYPES[] = {
        xmlSecNodeSetNormal,
        xmlSecNodeSetInvert,
        xmlSecNodeSetTree,
        xmlSecNodeSetTreeInvert,
        xmlSecNodeSetTreeWithoutComments,
        xmlSecNodeSetTreeWithoutCommentsInvert
    };
    /* the expected answer for the namespace node: only the inverted types
     * (the complement of a set that does not hold the namespace) accept it */
    static const int EXPECTED[] = { 0, 1, 0, 1, 0, 1 };
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlAttrPtr attr;
    xmlNsPtr ns;
    xmlNodeSetPtr nodes;
    xmlSecNodeSetPtr nset;
    size_t ii;
    int retElem;
    int retAttr;

    testStart("xmlSecNodeSetContains with a namespace node and an attribute parent ignores the attribute node itself");

    doc = nodesetTestParseDoc("<Root xmlns:n=\"urn:test-n\" p=\"1\"><Child/></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    attr = (root != NULL) ? root->properties : NULL;
    ns = NULL;
    for(ns = ((root != NULL) ? root->nsDef : NULL); ns != NULL; ns = ns->next) {
        if(xmlStrEqual(ns->prefix, BAD_CAST "n")) {
            break;
        }
    }
    if((root == NULL) || (attr == NULL) || (attr->type != XML_ATTRIBUTE_NODE) || (ns == NULL)) {
        testLog("Error: failed to prepare namespace attribute-only test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    for(ii = 0; ii < sizeof(TYPES) / sizeof(TYPES[0]); ++ii) {
        /* the set holds the attribute node '@p' and nothing else */
        nodes = xmlXPathNodeSetCreate((xmlNodePtr)attr);
        if(nodes == NULL) {
            testLog("Error: failed to create XPath node set\n");
            xmlFreeDoc(doc);
            testFinishedFailure();
            return;
        }
        nset = xmlSecNodeSetCreate(doc, nodes, TYPES[ii]);
        if(nset == NULL) {
            testLog("Error: failed to create xmlsec node set\n");
            xmlXPathFreeNodeSet(nodes);
            xmlFreeDoc(doc);
            testFinishedFailure();
            return;
        }

        retElem = xmlSecNodeSetContains(nset, (xmlNodePtr)ns, root);
        retAttr = xmlSecNodeSetContains(nset, (xmlNodePtr)ns, (xmlNodePtr)attr);
        xmlSecNodeSetDestroy(nset);

        if((retElem != EXPECTED[ii]) || (retAttr != EXPECTED[ii])) {
            testLog("Error: node set type %d returned unexpected results "
                "(elem-parent=%d attr-parent=%d, expected %d)\n",
                (int)TYPES[ii], retElem, retAttr, EXPECTED[ii]);
            xmlFreeDoc(doc);
            testFinishedFailure();
            return;
        }
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/* xmlSecNodeSetCheckNode() used to fail closed for a namespace node queried
 * without a parent: it returned 0 before consulting the node list, even when
 * a Normal node set held that exact namespace node. The node list built via
 * the public API stores the document's own namespace nodes as is
 * (xmlXPathNodeSetDupNs() returns the node unchanged when its ->next is NULL
 * or another namespace declaration), and libxml2's own
 * xmlXPathNodeSetContains() matches such a node by pointer identity
 * (verified identical in libxml2 2.9.13 and 2.12.10), so the NULL-parent
 * form must fall back to it instead of failing closed. The documented
 * contract (passing the hosting element or its attribute) is unaffected. */
static void
test_xmlSecNodeSetContains_namespace_with_null_parent_consults_the_node_list(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNsPtr ns;
    xmlNodeSetPtr nodes;
    xmlSecNodeSetPtr nset;
    xmlNodeSetPtr elementOnlyNodes;
    xmlSecNodeSetPtr elementOnlyNset;
    int retHost;
    int retNull;
    int retMissing;

    testStart("xmlSecNodeSetContains with a namespace node and a NULL parent consults the node list");

    doc = nodesetTestParseDoc("<Root xmlns:n=\"urn:test-n\"><Child/></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    ns = NULL;
    for(ns = ((root != NULL) ? root->nsDef : NULL); ns != NULL; ns = ns->next) {
        if(xmlStrEqual(ns->prefix, BAD_CAST "n")) {
            break;
        }
    }
    if((root == NULL) || (ns == NULL)) {
        testLog("Error: failed to prepare namespace NULL-parent test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* a Normal node set holding the namespace node itself */
    nodes = xmlXPathNodeSetCreate((xmlNodePtr)ns);
    if(nodes == NULL) {
        testLog("Error: failed to create XPath node set\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    nset = xmlSecNodeSetCreate(doc, nodes, xmlSecNodeSetNormal);
    if(nset == NULL) {
        testLog("Error: failed to create xmlsec node set\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the documented contract (hosting element as parent) must keep working */
    retHost = xmlSecNodeSetContains(nset, (xmlNodePtr)ns, root);
    /* the NULL-parent form must match the node by pointer identity instead of
     * failing closed */
    retNull = xmlSecNodeSetContains(nset, (xmlNodePtr)ns, NULL);
    xmlSecNodeSetDestroy(nset);

    if((retHost != 1) || (retNull != 1)) {
        testLog("Error: namespace membership mismatch (hosting=%d null-parent=%d)\n",
            retHost, retNull);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* a set that does not hold the namespace node must still reject it with
     * a NULL parent */
    elementOnlyNodes = xmlXPathNodeSetCreate(root);
    if(elementOnlyNodes == NULL) {
        testLog("Error: failed to create XPath node set\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    elementOnlyNset = xmlSecNodeSetCreate(doc, elementOnlyNodes, xmlSecNodeSetNormal);
    if(elementOnlyNset == NULL) {
        testLog("Error: failed to create xmlsec node set\n");
        xmlXPathFreeNodeSet(elementOnlyNodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    retMissing = xmlSecNodeSetContains(elementOnlyNset, (xmlNodePtr)ns, NULL);
    xmlSecNodeSetDestroy(elementOnlyNset);

    if(retMissing != 0) {
        testLog("Error: node set wrongly accepted the namespace with a NULL parent (ret=%d)\n",
            retMissing);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/* xmlSecNodeSetMaterializeNodes() must not change the answer of
 * xmlSecNodeSetContains() for #xmlSecNodeSetNormal and
 * #xmlSecNodeSetInvert: their hash set holds exactly the seed nodes,
 * so an element seed does not imply its descendants, an attribute or
 * namespace seed matches only itself, and a document node seed matches
 * only the document node. Every seed is therefore queried (before and
 * after optimization, for both types) against every node kind, and the
 * two rounds must agree; a few distinguishing expectations are checked
 * explicitly as well. The namespace-copy form (a libxml2 copy created
 * with xmlXPathNodeSetAddNs()) and a combined intersection are checked
 * separately, since the copy is matched by hosting element, prefix and
 * URI rather than by pointer identity. */
static void
test_xmlSecNodeSetMaterializeNodes_normal_and_invert(void) {
    static const xmlSecNodeSetType TYPES[] = {
        xmlSecNodeSetNormal,
        xmlSecNodeSetInvert
    };
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr keep;
    xmlNodePtr drop;
    xmlNodePtr nested;
    xmlNodePtr keepText;
    xmlAttrPtr attr;
    xmlNsPtr ns;
    xmlNodePtr seeds[8];
    xmlNodePtr queryNodes[9];
    xmlNodePtr queryParents[9];
    int before[9];
    int after[9];
    size_t si, ti, qi;
    int failed = 0;

    testStart("xmlSecNodeSetMaterializeNodes materializes Normal and Invert seed nodes");

    doc = nodesetTestParseDoc("<Root xmlns:n=\"urn:test-n\" p=\"1\"><Keep>keep</Keep><Drop><Nested/></Drop></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    keep = (root != NULL) ? nodesetTestFindChild(root, BAD_CAST "Keep") : NULL;
    drop = (root != NULL) ? nodesetTestFindChild(root, BAD_CAST "Drop") : NULL;
    nested = (drop != NULL) ? nodesetTestFindChild(drop, BAD_CAST "Nested") : NULL;
    keepText = (keep != NULL) ? nodesetTestFindChildByType(keep, XML_TEXT_NODE) : NULL;
    attr = (root != NULL) ? root->properties : NULL;
    ns = NULL;
    for(ns = ((root != NULL) ? root->nsDef : NULL); ns != NULL; ns = ns->next) {
        if(xmlStrEqual(ns->prefix, BAD_CAST "n")) {
            break;
        }
    }
    if((root == NULL) || (keep == NULL) || (drop == NULL) || (nested == NULL) ||
       (keepText == NULL) || (attr == NULL) || (attr->type != XML_ATTRIBUTE_NODE) || (ns == NULL)) {
        testLog("Error: failed to prepare ContainsOptimize test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* a NULL seed builds an empty node list */
    seeds[0] = keep;
    seeds[1] = nested;
    seeds[2] = root;
    seeds[3] = (xmlNodePtr)attr;
    seeds[4] = (xmlNodePtr)ns;
    seeds[5] = keepText;
    seeds[6] = (xmlNodePtr)doc;
    seeds[7] = NULL;

    queryNodes[0] = (xmlNodePtr)doc;
    queryParents[0] = NULL;
    queryNodes[1] = root;
    queryParents[1] = (xmlNodePtr)doc;
    queryNodes[2] = keep;
    queryParents[2] = root;
    queryNodes[3] = drop;
    queryParents[3] = root;
    queryNodes[4] = nested;
    queryParents[4] = drop;
    queryNodes[5] = keepText;
    queryParents[5] = keep;
    queryNodes[6] = (xmlNodePtr)attr;
    queryParents[6] = root;
    queryNodes[7] = (xmlNodePtr)ns;
    queryParents[7] = root;
    queryNodes[8] = (xmlNodePtr)ns;
    queryParents[8] = (xmlNodePtr)attr;

    for(si = 0; (si < sizeof(seeds) / sizeof(seeds[0])) && !failed; ++si) {
        for(ti = 0; (ti < sizeof(TYPES) / sizeof(TYPES[0])) && !failed; ++ti) {
            xmlNodeSetPtr nodes;
            xmlSecNodeSetPtr nset;
            int ret, ret2;

            nodes = xmlXPathNodeSetCreate(seeds[si]);
            if(nodes == NULL) {
                testLog("Error: failed to create XPath node set (seed %d)\n", (int)si);
                failed = 1;
                break;
            }
            nset = xmlSecNodeSetCreate(doc, nodes, TYPES[ti]);
            if((nset == NULL) || (nset->materializedNodes != NULL)) {
                testLog("Error: xmlSecNodeSetCreate failed or built a hash set already (seed %d, type %d)\n",
                    (int)si, (int)TYPES[ti]);
                if(nset != NULL) {
                    xmlSecNodeSetDestroy(nset);
                } else {
                    xmlXPathFreeNodeSet(nodes);
                }
                failed = 1;
                break;
            }

            for(qi = 0; qi < sizeof(queryNodes) / sizeof(queryNodes[0]); ++qi) {
                before[qi] = xmlSecNodeSetContains(nset, queryNodes[qi], queryParents[qi]);
            }

            /* optimizing twice must be a no-op the second time */
            ret = xmlSecNodeSetMaterializeNodes(nset);
            ret2 = xmlSecNodeSetMaterializeNodes(nset);
            if((ret < 0) || (ret2 < 0) || (nset->materializedNodes == NULL)) {
                testLog("Error: xmlSecNodeSetMaterializeNodes failed (seed %d, type %d)\n",
                    (int)si, (int)TYPES[ti]);
                failed = 1;
            } else {
                for(qi = 0; qi < sizeof(queryNodes) / sizeof(queryNodes[0]); ++qi) {
                    after[qi] = xmlSecNodeSetContains(nset, queryNodes[qi], queryParents[qi]);
                    if(after[qi] != before[qi]) {
                        testLog("Error: optimization changed membership for normal_and_invert (seed %d, type %d, query %d: %d -> %d)\n",
                            (int)si, (int)TYPES[ti], (int)qi, before[qi], after[qi]);
                        failed = 1;
                    }
                }
            }

            /* distinguishing expectations (checked on the unoptimized round) */
            if(!failed) {
                if((seeds[si] == keep) && (TYPES[ti] == xmlSecNodeSetNormal) &&
                   ((before[2] != 1) || (before[4] != 0) || (before[5] != 0) || (before[1] != 0))) {
                    testLog("Error: Normal set with an element seed matched a descendant or an ancestor\n");
                    failed = 1;
                }
                if((seeds[si] == keep) && (TYPES[ti] == xmlSecNodeSetInvert) &&
                   ((before[2] != 0) || (before[4] != 1) || (before[5] != 1))) {
                    testLog("Error: Invert set with an element seed rejected a descendant\n");
                    failed = 1;
                }
                if((seeds[si] == (xmlNodePtr)doc) && (TYPES[ti] == xmlSecNodeSetNormal) &&
                   ((before[0] != 1) || (before[1] != 0) || (before[2] != 0))) {
                    testLog("Error: Normal set with a doc node seed covered more than the doc node\n");
                    failed = 1;
                }
                if((seeds[si] == NULL) && (TYPES[ti] == xmlSecNodeSetNormal) &&
                   ((before[0] != 0) || (before[1] != 0) || (before[2] != 0))) {
                    testLog("Error: empty Normal set matched a node\n");
                    failed = 1;
                }
                if((seeds[si] == NULL) && (TYPES[ti] == xmlSecNodeSetInvert) &&
                   ((before[0] != 1) || (before[1] != 1) || (before[2] != 1))) {
                    testLog("Error: empty Invert set rejected a node\n");
                    failed = 1;
                }
            }

            xmlSecNodeSetDestroy(nset);
        }
    }

    /* a namespace seed stored as a libxml2 copy: the real namespace node
     * must be found through the copy-matching fallback, not the hash */
    for(ti = 0; (ti < sizeof(TYPES) / sizeof(TYPES[0])) && !failed; ++ti) {
        xmlNodeSetPtr nodes;
        xmlSecNodeSetPtr nset;
        int retElem, retAttr, expected;

        nodes = xmlXPathNodeSetCreate(NULL);
        if((nodes == NULL) || (xmlXPathNodeSetAddNs(nodes, root, ns) < 0)) {
            testLog("Error: failed to create namespace copy node set (type %d)\n", (int)TYPES[ti]);
            if(nodes != NULL) {
                xmlXPathFreeNodeSet(nodes);
            }
            failed = 1;
            break;
        }
        nset = xmlSecNodeSetCreate(doc, nodes, TYPES[ti]);
        if(nset == NULL) {
            testLog("Error: failed to create namespace copy node set (type %d)\n", (int)TYPES[ti]);
            xmlXPathFreeNodeSet(nodes);
            failed = 1;
            break;
        }

        retElem = xmlSecNodeSetContains(nset, (xmlNodePtr)ns, root);
        retAttr = xmlSecNodeSetContains(nset, (xmlNodePtr)ns, (xmlNodePtr)attr);
        if(xmlSecNodeSetMaterializeNodes(nset) < 0 || (nset->materializedNodes == NULL) ||
           (xmlSecNodeSetContains(nset, (xmlNodePtr)ns, root) != retElem) ||
           (xmlSecNodeSetContains(nset, (xmlNodePtr)ns, (xmlNodePtr)attr) != retAttr)) {
            testLog("Error: optimization changed namespace copy membership (type %d)\n", (int)TYPES[ti]);
            failed = 1;
        }
        expected = (TYPES[ti] == xmlSecNodeSetNormal) ? 1 : 0;
        if((retElem != expected) || (retAttr != expected)) {
            testLog("Error: namespace copy membership is wrong (type %d: elem=%d attr=%d, expected %d)\n",
                (int)TYPES[ti], retElem, retAttr, expected);
            failed = 1;
        }
        xmlSecNodeSetDestroy(nset);
    }

    /* a queried namespace *copy* (not the real declaration) against a
     * different stored copy for the same hosting element: only
     * xmlXPathNodeSetContains()'s ->next rule matches these, so the
     * NULL-parent form must keep consulting it after optimization, when
     * the hash set only covers pointer identity */
    if(!failed) {
        xmlNodeSetPtr queryNodes2;
        xmlNodePtr queryCopy;
        int queryFailed = 0;

        queryNodes2 = xmlXPathNodeSetCreate(NULL);
        if((queryNodes2 == NULL) || (xmlXPathNodeSetAddNs(queryNodes2, root, ns) < 0) ||
           (queryNodes2->nodeNr != 1) || (queryNodes2->nodeTab[0] == NULL) ||
           (queryNodes2->nodeTab[0]->type != XML_NAMESPACE_DECL)) {
            testLog("Error: failed to create queried namespace copy\n");
            if(queryNodes2 != NULL) {
                xmlXPathFreeNodeSet(queryNodes2);
            }
            failed = 1;
        } else {
            queryCopy = queryNodes2->nodeTab[0];
            for(ti = 0; (ti < sizeof(TYPES) / sizeof(TYPES[0])) && !queryFailed; ++ti) {
                xmlNodeSetPtr nodes;
                xmlSecNodeSetPtr nset;
                int beforeNull, beforeRoot, expected;

                nodes = xmlXPathNodeSetCreate(NULL);
                if((nodes == NULL) || (xmlXPathNodeSetAddNs(nodes, root, ns) < 0)) {
                    testLog("Error: failed to create stored namespace copy (type %d)\n", (int)TYPES[ti]);
                    if(nodes != NULL) {
                        xmlXPathFreeNodeSet(nodes);
                    }
                    queryFailed = 1;
                    break;
                }
                nset = xmlSecNodeSetCreate(doc, nodes, TYPES[ti]);
                if(nset == NULL) {
                    testLog("Error: failed to create namespace copy node set (type %d)\n", (int)TYPES[ti]);
                    xmlXPathFreeNodeSet(nodes);
                    queryFailed = 1;
                    break;
                }

                beforeNull = xmlSecNodeSetContains(nset, queryCopy, NULL);
                beforeRoot = xmlSecNodeSetContains(nset, queryCopy, root);
                if(xmlSecNodeSetMaterializeNodes(nset) < 0 ||
                   (xmlSecNodeSetContains(nset, queryCopy, NULL) != beforeNull) ||
                   (xmlSecNodeSetContains(nset, queryCopy, root) != beforeRoot)) {
                    testLog("Error: optimization changed namespace copy membership without a parent (type %d)\n",
                        (int)TYPES[ti]);
                    queryFailed = 1;
                }
                expected = (TYPES[ti] == xmlSecNodeSetNormal) ? 1 : 0;
                if((beforeNull != expected) || (beforeRoot != expected)) {
                    testLog("Error: queried namespace copy membership is wrong (type %d: null=%d root=%d, expected %d)\n",
                        (int)TYPES[ti], beforeNull, beforeRoot, expected);
                    queryFailed = 1;
                }
                xmlSecNodeSetDestroy(nset);
            }
            xmlXPathFreeNodeSet(queryNodes2);
            if(queryFailed) {
                failed = 1;
            }
        }
    }

    /* a combined Normal/Invert set: every member must be materialized */
    if(!failed) {
        xmlNodeSetPtr baseNodes;
        xmlNodeSetPtr subNodes;
        xmlSecNodeSetPtr baseNset;
        xmlSecNodeSetPtr subNset;
        xmlSecNodeSetPtr combined;
        int retKeep, retNested, retRoot;

        baseNodes = xmlXPathNodeSetCreate(keep);
        subNodes = xmlXPathNodeSetCreate(nested);
        if((baseNodes == NULL) || (subNodes == NULL)) {
            testLog("Error: failed to create combined node sets\n");
            if(baseNodes != NULL) {
                xmlXPathFreeNodeSet(baseNodes);
            }
            if(subNodes != NULL) {
                xmlXPathFreeNodeSet(subNodes);
            }
            failed = 1;
        } else {
            baseNset = xmlSecNodeSetCreate(doc, baseNodes, xmlSecNodeSetNormal);
            subNset = xmlSecNodeSetCreate(doc, subNodes, xmlSecNodeSetInvert);
            if((baseNset == NULL) || (subNset == NULL)) {
                testLog("Error: failed to create combined node sets\n");
                if(baseNset != NULL) {
                    xmlSecNodeSetDestroy(baseNset);
                }
                if(subNset != NULL) {
                    xmlSecNodeSetDestroy(subNset);
                }
                failed = 1;
            } else {
                combined = xmlSecNodeSetAdd(baseNset, subNset, xmlSecNodeSetIntersection);
                if(combined == NULL) {
                    testLog("Error: xmlSecNodeSetAdd failed for combined set\n");
                    xmlSecNodeSetDestroy(baseNset);
                    failed = 1;
                } else {
                    retKeep = xmlSecNodeSetContains(combined, keep, root);
                    retNested = xmlSecNodeSetContains(combined, nested, drop);
                    retRoot = xmlSecNodeSetContains(combined, root, (xmlNodePtr)doc);
                    if(xmlSecNodeSetMaterializeNodes(combined) < 0 ||
                       (combined->materializedNodes == NULL) ||
                       (combined->next->materializedNodes == NULL) ||
                       (xmlSecNodeSetContains(combined, keep, root) != retKeep) ||
                       (xmlSecNodeSetContains(combined, nested, drop) != retNested) ||
                       (xmlSecNodeSetContains(combined, root, (xmlNodePtr)doc) != retRoot)) {
                        testLog("Error: optimization changed combined set membership\n");
                        failed = 1;
                    }
                    if((retKeep != 1) || (retNested != 0) || (retRoot != 0)) {
                        testLog("Error: combined set membership is wrong (keep=%d nested=%d root=%d)\n",
                            retKeep, retNested, retRoot);
                        failed = 1;
                    }
                    xmlSecNodeSetDestroy(combined);
                }
            }
        }
    }

    xmlFreeDoc(doc);
    if(failed) {
        testFinishedFailure();
    } else {
        testFinishedSuccess();
    }
}

/* xmlSecNodeSetMaterializeNodes() must not change the answer of
 * xmlSecNodeSetContains() for the Tree types either: a seed covers
 * itself and every descendant child node, attributes and namespace
 * nodes are covered through their owning/hosting element, and a
 * document node seed covers the whole document. Attribute and
 * namespace seeds cover only themselves (plus, for an attribute, its
 * value text children); the namespace-copy form is matched by hosting
 * element, prefix and URI rather than by pointer identity. Every seed
 * is therefore queried (before and after optimization, for all four
 * Tree types) against every node kind, and the two rounds must agree;
 * a few distinguishing expectations are checked explicitly as well. */
static void
test_xmlSecNodeSetMaterializeNodes_tree_types(void) {
    static const xmlSecNodeSetType TYPES[] = {
        xmlSecNodeSetTree,
        xmlSecNodeSetTreeWithoutComments,
        xmlSecNodeSetTreeInvert,
        xmlSecNodeSetTreeWithoutCommentsInvert
    };
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr keep;
    xmlNodePtr drop;
    xmlNodePtr nested;
    xmlNodePtr keepText;
    xmlNodePtr comment;
    xmlNodePtr attrText;
    xmlAttrPtr attr;
    xmlNsPtr ns;
    xmlNodePtr seeds[8];
    xmlNodePtr queryNodes[13];
    xmlNodePtr queryParents[13];
    int before[13];
    int after[13];
    size_t si, ti, qi;
    int failed = 0;

    testStart("xmlSecNodeSetMaterializeNodes materializes Tree seed subtrees");

    doc = nodesetTestParseDoc("<Root xmlns:n=\"urn:test-n\" p=\"1\"><Keep>keep</Keep><!--c--><Drop><Nested/></Drop></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    keep = (root != NULL) ? nodesetTestFindChild(root, BAD_CAST "Keep") : NULL;
    drop = (root != NULL) ? nodesetTestFindChild(root, BAD_CAST "Drop") : NULL;
    nested = (drop != NULL) ? nodesetTestFindChild(drop, BAD_CAST "Nested") : NULL;
    keepText = (keep != NULL) ? nodesetTestFindChildByType(keep, XML_TEXT_NODE) : NULL;
    comment = (root != NULL) ? nodesetTestFindChildByType(root, XML_COMMENT_NODE) : NULL;
    attr = (root != NULL) ? root->properties : NULL;
    attrText = (attr != NULL) ? attr->children : NULL;
    ns = NULL;
    for(ns = ((root != NULL) ? root->nsDef : NULL); ns != NULL; ns = ns->next) {
        if(xmlStrEqual(ns->prefix, BAD_CAST "n")) {
            break;
        }
    }
    if((root == NULL) || (keep == NULL) || (drop == NULL) || (nested == NULL) ||
       (keepText == NULL) || (comment == NULL) || (attr == NULL) ||
       (attr->type != XML_ATTRIBUTE_NODE) || (attrText == NULL) ||
       (attrText->type != XML_TEXT_NODE) || (ns == NULL)) {
        testLog("Error: failed to prepare ContainsOptimize Tree test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* a NULL seed builds an empty node list */
    seeds[0] = keep;
    seeds[1] = nested;
    seeds[2] = root;
    seeds[3] = (xmlNodePtr)attr;
    seeds[4] = (xmlNodePtr)ns;
    seeds[5] = keepText;
    seeds[6] = (xmlNodePtr)doc;
    seeds[7] = NULL;

    queryNodes[0] = (xmlNodePtr)doc;
    queryParents[0] = NULL;
    queryNodes[1] = root;
    queryParents[1] = (xmlNodePtr)doc;
    queryNodes[2] = keep;
    queryParents[2] = root;
    queryNodes[3] = drop;
    queryParents[3] = root;
    queryNodes[4] = nested;
    queryParents[4] = drop;
    queryNodes[5] = keepText;
    queryParents[5] = keep;
    queryNodes[6] = (xmlNodePtr)attr;
    queryParents[6] = root;
    queryNodes[7] = (xmlNodePtr)ns;
    queryParents[7] = root;
    queryNodes[8] = (xmlNodePtr)ns;
    queryParents[8] = (xmlNodePtr)attr;
    queryNodes[9] = attrText;
    queryParents[9] = (xmlNodePtr)attr;
    queryNodes[10] = comment;
    queryParents[10] = root;
    queryNodes[11] = (xmlNodePtr)ns;
    queryParents[11] = keep;
    queryNodes[12] = (xmlNodePtr)ns;
    queryParents[12] = drop;

    for(si = 0; (si < sizeof(seeds) / sizeof(seeds[0])) && !failed; ++si) {
        for(ti = 0; (ti < sizeof(TYPES) / sizeof(TYPES[0])) && !failed; ++ti) {
            xmlNodeSetPtr nodes;
            xmlSecNodeSetPtr nset;
            int ret, ret2;

            nodes = xmlXPathNodeSetCreate(seeds[si]);
            if(nodes == NULL) {
                testLog("Error: failed to create XPath node set (seed %d)\n", (int)si);
                failed = 1;
                break;
            }
            nset = xmlSecNodeSetCreate(doc, nodes, TYPES[ti]);
            if((nset == NULL) || (nset->materializedNodes != NULL)) {
                testLog("Error: xmlSecNodeSetCreate failed or built a hash set already (seed %d, type %d)\n",
                    (int)si, (int)TYPES[ti]);
                if(nset != NULL) {
                    xmlSecNodeSetDestroy(nset);
                } else {
                    xmlXPathFreeNodeSet(nodes);
                }
                failed = 1;
                break;
            }

            for(qi = 0; qi < sizeof(queryNodes) / sizeof(queryNodes[0]); ++qi) {
                before[qi] = xmlSecNodeSetContains(nset, queryNodes[qi], queryParents[qi]);
            }

            /* optimizing twice must be a no-op the second time */
            ret = xmlSecNodeSetMaterializeNodes(nset);
            ret2 = xmlSecNodeSetMaterializeNodes(nset);
            if((ret < 0) || (ret2 < 0) || (nset->materializedNodes == NULL)) {
                testLog("Error: xmlSecNodeSetMaterializeNodes failed (seed %d, type %d)\n",
                    (int)si, (int)TYPES[ti]);
                failed = 1;
            } else {
                for(qi = 0; qi < sizeof(queryNodes) / sizeof(queryNodes[0]); ++qi) {
                    after[qi] = xmlSecNodeSetContains(nset, queryNodes[qi], queryParents[qi]);
                    if(after[qi] != before[qi]) {
                        testLog("Error: optimization changed membership (seed %d, type %d, query %d: %d -> %d)\n",
                            (int)si, (int)TYPES[ti], (int)qi, before[qi], after[qi]);
                        failed = 1;
                    }
                }
            }

            /* distinguishing expectations (checked on the unoptimized round) */
            if(!failed) {
                if((seeds[si] == keep) && (TYPES[ti] == xmlSecNodeSetTree) &&
                   ((before[2] != 1) || (before[5] != 1) || (before[4] != 0) ||
                    (before[1] != 0) || (before[3] != 0) || (before[10] != 0))) {
                    testLog("Error: Tree set with an element seed missed a descendant or matched an outsider\n");
                    failed = 1;
                }
                if((seeds[si] == keep) && (TYPES[ti] == xmlSecNodeSetTreeWithoutComments) &&
                   ((before[2] != 1) || (before[5] != 1) || (before[10] != 0))) {
                    testLog("Error: TreeWithoutComments set with an element seed missed a descendant or kept a comment\n");
                    failed = 1;
                }
                if((seeds[si] == keep) && (TYPES[ti] == xmlSecNodeSetTreeInvert) &&
                   ((before[2] != 0) || (before[4] != 1) || (before[1] != 1) || (before[10] != 1))) {
                    testLog("Error: TreeInvert set with an element seed kept the seed or dropped an outsider\n");
                    failed = 1;
                }
                if((seeds[si] == keep) && (TYPES[ti] == xmlSecNodeSetTreeWithoutCommentsInvert) &&
                   ((before[2] != 0) || (before[4] != 1) || (before[10] != 0))) {
                    testLog("Error: TreeWithoutCommentsInvert set kept the seed or kept a comment\n");
                    failed = 1;
                }
                if((seeds[si] == root) && (TYPES[ti] == xmlSecNodeSetTree) &&
                   ((before[1] != 1) || (before[2] != 1) || (before[4] != 1) || (before[6] != 1) ||
                    (before[7] != 1) || (before[9] != 1) || (before[11] != 1) || (before[10] != 1))) {
                    testLog("Error: Tree set with a root seed did not cover the whole document\n");
                    failed = 1;
                }
                if((seeds[si] == root) && (TYPES[ti] == xmlSecNodeSetTreeWithoutComments) &&
                   ((before[1] != 1) || (before[10] != 0))) {
                    testLog("Error: TreeWithoutComments set with a root seed kept a comment\n");
                    failed = 1;
                }
                if((seeds[si] == (xmlNodePtr)attr) && (TYPES[ti] == xmlSecNodeSetTree) &&
                   ((before[6] != 1) || (before[9] != 1) || (before[1] != 0) ||
                    (before[2] != 0) || (before[7] != 0) || (before[11] != 0))) {
                    testLog("Error: Tree set with an attribute seed missed the attribute or covered more\n");
                    failed = 1;
                }
                if((seeds[si] == (xmlNodePtr)attr) && (TYPES[ti] == xmlSecNodeSetTreeInvert) &&
                   ((before[6] != 0) || (before[9] != 0) || (before[1] != 1))) {
                    testLog("Error: TreeInvert set with an attribute seed kept the attribute or dropped the root\n");
                    failed = 1;
                }
                if((seeds[si] == (xmlNodePtr)ns) && (TYPES[ti] == xmlSecNodeSetTree) &&
                   ((before[7] != 1) || (before[8] != 1) || (before[11] != 1) ||
                    (before[1] != 0) || (before[2] != 0) || (before[6] != 0))) {
                    testLog("Error: Tree set with a namespace seed missed the namespace or covered more\n");
                    failed = 1;
                }
                if((seeds[si] == (xmlNodePtr)ns) && (TYPES[ti] == xmlSecNodeSetTreeInvert) &&
                   ((before[7] != 0) || (before[1] != 1))) {
                    testLog("Error: TreeInvert set with a namespace seed kept the namespace or dropped the root\n");
                    failed = 1;
                }
                if((seeds[si] == (xmlNodePtr)doc) && (TYPES[ti] == xmlSecNodeSetTree) &&
                   ((before[0] != 1) || (before[1] != 1) || (before[2] != 1) || (before[6] != 1) ||
                    (before[9] != 1) || (before[10] != 1))) {
                    testLog("Error: Tree set with a doc node seed did not cover the whole document\n");
                    failed = 1;
                }
                if((seeds[si] == (xmlNodePtr)doc) && (TYPES[ti] == xmlSecNodeSetTreeWithoutComments) &&
                   ((before[0] != 1) || (before[10] != 0))) {
                    testLog("Error: TreeWithoutComments set with a doc node seed kept a comment\n");
                    failed = 1;
                }
                if((seeds[si] == (xmlNodePtr)doc) && (TYPES[ti] == xmlSecNodeSetTreeInvert) &&
                   ((before[0] != 0) || (before[1] != 0) || (before[2] != 0))) {
                    testLog("Error: TreeInvert set with a doc node seed kept a node\n");
                    failed = 1;
                }
                if((seeds[si] == NULL) && (TYPES[ti] == xmlSecNodeSetTree) &&
                   ((before[0] != 0) || (before[1] != 0) || (before[2] != 0) || (before[7] != 0))) {
                    testLog("Error: empty Tree set matched a node\n");
                    failed = 1;
                }
                if((seeds[si] == NULL) && (TYPES[ti] == xmlSecNodeSetTreeInvert) &&
                   ((before[0] != 1) || (before[1] != 1) || (before[10] != 1))) {
                    testLog("Error: empty TreeInvert set rejected a node\n");
                    failed = 1;
                }
            }

            xmlSecNodeSetDestroy(nset);
        }
    }

    /* a namespace seed stored as a libxml2 copy: the real namespace node
     * must be found through the copy-matching fallback, not the hash, and
     * only for its hosting element (Root), not for descendant elements */
    for(ti = 0; (ti < sizeof(TYPES) / sizeof(TYPES[0])) && !failed; ++ti) {
        xmlNodeSetPtr nodes;
        xmlSecNodeSetPtr nset;
        int beforeRoot, beforeAttr, beforeDesc, beforeElem, inverted;

        nodes = xmlXPathNodeSetCreate(NULL);
        if((nodes == NULL) || (xmlXPathNodeSetAddNs(nodes, root, ns) < 0)) {
            testLog("Error: failed to create namespace copy node set (type %d)\n", (int)TYPES[ti]);
            if(nodes != NULL) {
                xmlXPathFreeNodeSet(nodes);
            }
            failed = 1;
            break;
        }
        nset = xmlSecNodeSetCreate(doc, nodes, TYPES[ti]);
        if(nset == NULL) {
            testLog("Error: failed to create namespace copy node set (type %d)\n", (int)TYPES[ti]);
            xmlXPathFreeNodeSet(nodes);
            failed = 1;
            break;
        }

        inverted = ((TYPES[ti] == xmlSecNodeSetTreeInvert) ||
                    (TYPES[ti] == xmlSecNodeSetTreeWithoutCommentsInvert)) ? 1 : 0;
        beforeRoot = xmlSecNodeSetContains(nset, (xmlNodePtr)ns, root);
        beforeAttr = xmlSecNodeSetContains(nset, (xmlNodePtr)ns, (xmlNodePtr)attr);
        beforeDesc = xmlSecNodeSetContains(nset, (xmlNodePtr)ns, keep);
        beforeElem = xmlSecNodeSetContains(nset, root, (xmlNodePtr)doc);
        if(xmlSecNodeSetMaterializeNodes(nset) < 0 || (nset->materializedNodes == NULL) ||
           (xmlSecNodeSetContains(nset, (xmlNodePtr)ns, root) != beforeRoot) ||
           (xmlSecNodeSetContains(nset, (xmlNodePtr)ns, (xmlNodePtr)attr) != beforeAttr) ||
           (xmlSecNodeSetContains(nset, (xmlNodePtr)ns, keep) != beforeDesc) ||
           (xmlSecNodeSetContains(nset, root, (xmlNodePtr)doc) != beforeElem)) {
            testLog("Error: optimization changed namespace copy membership (type %d)\n", (int)TYPES[ti]);
            failed = 1;
        }
        if((beforeRoot != !inverted) || (beforeAttr != !inverted) ||
           (beforeDesc != inverted) || (beforeElem != inverted)) {
            testLog("Error: namespace copy membership is wrong (type %d: root=%d attr=%d desc=%d elem=%d, inverted=%d)\n",
                (int)TYPES[ti], beforeRoot, beforeAttr, beforeDesc, beforeElem, inverted);
            failed = 1;
        }
        xmlSecNodeSetDestroy(nset);
    }

    xmlFreeDoc(doc);
    if(failed) {
        testFinishedFailure();
    } else {
        testFinishedSuccess();
    }
}

static void
test_xmlSecNodeSetGetChildren_without_comments_contains_subtree(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;
    xmlNodePtr grandchild;
    xmlNodePtr sibling;
    xmlNodePtr comment;
    xmlAttrPtr childAttr;
    xmlSecNodeSetPtr nset;

    testStart("xmlSecNodeSetGetChildren without comments contains subtree");

    doc = nodesetTestParseDoc(
        "<Root keep=\"1\"><Child childAttr=\"2\">alpha<!--comment--><Grandchild grandAttr=\"3\"/></Child><Sibling/></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    child = nodesetTestFindChild(root, BAD_CAST "Child");
    grandchild = nodesetTestFindChild(child, BAD_CAST "Grandchild");
    sibling = nodesetTestFindChild(root, BAD_CAST "Sibling");
    comment = nodesetTestFindChildByType(child, XML_COMMENT_NODE);
    childAttr = (child != NULL) ? child->properties : NULL;
    nset = xmlSecNodeSetGetChildren(doc, child, 0, 0);
    if((child == NULL) || (grandchild == NULL) || (sibling == NULL) ||
       (comment == NULL) || (childAttr == NULL) || (nset == NULL)) {
        testLog("Error: failed to prepare subtree test data\n");
        if(nset != NULL) {
            xmlSecNodeSetDestroy(nset);
        }
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if((xmlSecNodeSetContains(nset, child, root) != 1) ||
       (xmlSecNodeSetContains(nset, grandchild, child) != 1) ||
       (xmlSecNodeSetContains(nset, (xmlNodePtr)childAttr, child) != 1) ||
       (xmlSecNodeSetContains(nset, comment, child) != 0) ||
       (xmlSecNodeSetContains(nset, sibling, root) != 0) ||
       (xmlSecNodeSetContains(nset, root, root->parent) != 0)) {
        testLog("Error: xmlSecNodeSetGetChildren/xmlSecNodeSetContains returned unexpected results\n");
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecNodeSetGetChildren_invert_excludes_subtree(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;
    xmlNodePtr grandchild;
    xmlNodePtr sibling;
    xmlSecNodeSetPtr nset;

    testStart("xmlSecNodeSetGetChildren invert excludes subtree");

    doc = nodesetTestParseDoc("<Root><Child><Grandchild/></Child><Sibling/></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    child = nodesetTestFindChild(root, BAD_CAST "Child");
    grandchild = nodesetTestFindChild(child, BAD_CAST "Grandchild");
    sibling = nodesetTestFindChild(root, BAD_CAST "Sibling");
    nset = xmlSecNodeSetGetChildren(doc, child, 1, 1);
    if((child == NULL) || (grandchild == NULL) || (sibling == NULL) || (nset == NULL)) {
        testLog("Error: failed to prepare invert test data\n");
        if(nset != NULL) {
            xmlSecNodeSetDestroy(nset);
        }
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if((xmlSecNodeSetContains(nset, root, root->parent) != 1) ||
       (xmlSecNodeSetContains(nset, sibling, root) != 1) ||
       (xmlSecNodeSetContains(nset, child, root) != 0) ||
       (xmlSecNodeSetContains(nset, grandchild, child) != 0)) {
        testLog("Error: inverted node set did not exclude subtree correctly\n");
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecNodeSetGetChildren_document_node_parent(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr keep;
    xmlNodePtr drop;
    xmlNodePtr nested;
    xmlSecNodeSetPtr nset;
    xmlSecNodeSetPtr inverted;

    testStart("xmlSecNodeSetGetChildren with the document node as parent");

    doc = nodesetTestParseDoc("<Root><Keep/><Drop><Nested/></Drop></Root>");
    if(doc == NULL) {
        testLog("Error: failed to parse the test document\n");
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    keep = nodesetTestFindChild(root, BAD_CAST "Keep");
    drop = nodesetTestFindChild(root, BAD_CAST "Drop");
    nested = nodesetTestFindChild(drop, BAD_CAST "Nested");

    /* the document node's "subtree" is the whole document: a non-inverted
     * set must match every node, an inverted set must match none */
    /* the document node is represented as the xmlDoc itself, whose first
     * fields mirror the common part of the xmlNode structure */
    nset = xmlSecNodeSetGetChildren(doc, (xmlNodePtr)doc, 1, 0);
    inverted = xmlSecNodeSetGetChildren(doc, (xmlNodePtr)doc, 1, 1);
    if((root == NULL) || (keep == NULL) || (drop == NULL) || (nested == NULL) ||
       (nset == NULL) || (inverted == NULL)) {
        testLog("Error: failed to prepare the document-node-parent test data\n");
        if(nset != NULL) {
            xmlSecNodeSetDestroy(nset);
        }
        if(inverted != NULL) {
            xmlSecNodeSetDestroy(inverted);
        }
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if((xmlSecNodeSetContains(nset, root, root->parent) != 1) ||
       (xmlSecNodeSetContains(nset, keep, root) != 1) ||
       (xmlSecNodeSetContains(nset, drop, root) != 1) ||
       (xmlSecNodeSetContains(nset, nested, drop) != 1) ||
       (xmlSecNodeSetContains(inverted, root, root->parent) != 0) ||
       (xmlSecNodeSetContains(inverted, keep, root) != 0) ||
       (xmlSecNodeSetContains(inverted, drop, root) != 0) ||
       (xmlSecNodeSetContains(inverted, nested, drop) != 0)) {
        testLog("Error: xmlSecNodeSetGetChildren/xmlSecNodeSetContains returned unexpected results for a document node parent\n");
        xmlSecNodeSetDestroy(nset);
        xmlSecNodeSetDestroy(inverted);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDestroy(nset);
    xmlSecNodeSetDestroy(inverted);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecNodeSetGetChildren_namespace_node_parent(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlSecNodeSetPtr nset;

    testStart("xmlSecNodeSetGetChildren with a namespace node as parent");

    doc = nodesetTestParseDoc("<Root xmlns:n=\"urn:test-n\"><Child n:a=\"x\"/></Root>");
    if(doc == NULL) {
        testLog("Error: failed to parse the test document\n");
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    if((root == NULL) || (root->nsDef == NULL)) {
        testLog("Error: failed to prepare the namespace node test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* a namespace node is an xmlNs cast to xmlNodePtr and has no "doc" member,
     * so it must be rejected instead of being read as an xmlNode */
    nset = xmlSecNodeSetGetChildren(doc, (xmlNodePtr)(root->nsDef), 1, 0);
    if(nset != NULL) {
        testLog("Error: xmlSecNodeSetGetChildren accepted a namespace node as parent\n");
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* an element parent from the same document must still be accepted */
    nset = xmlSecNodeSetGetChildren(doc, root, 1, 0);
    if(nset == NULL) {
        testLog("Error: xmlSecNodeSetGetChildren rejected an element parent\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecNodeSetAdd_subtraction_removes_subtree(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr keep;
    xmlNodePtr drop;
    xmlNodePtr nested;
    xmlSecNodeSetPtr nset;
    xmlSecNodeSetPtr removed;

    testStart("xmlSecNodeSetAdd subtraction removes subtree");

    doc = nodesetTestParseDoc("<Root><Keep/><Drop><Nested/></Drop></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    keep = nodesetTestFindChild(root, BAD_CAST "Keep");
    drop = nodesetTestFindChild(root, BAD_CAST "Drop");
    nested = nodesetTestFindChild(drop, BAD_CAST "Nested");
    nset = xmlSecNodeSetGetChildren(doc, root, 1, 0);
    removed = xmlSecNodeSetGetChildren(doc, drop, 1, 0);
    if((keep == NULL) || (drop == NULL) || (nested == NULL) ||
       (nset == NULL) || (removed == NULL)) {
        testLog("Error: failed to prepare node set subtraction test\n");
        if(nset != NULL) {
            xmlSecNodeSetDestroy(nset);
        }
        if(removed != NULL) {
            xmlSecNodeSetDestroy(removed);
        }
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if(xmlSecNodeSetAdd(nset, removed, xmlSecNodeSetSubtraction) != nset) {
        testLog("Error: xmlSecNodeSetAdd did not return the original list head\n");
        xmlSecNodeSetDestroy(nset);
        xmlSecNodeSetDestroy(removed);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    if((xmlSecNodeSetContains(nset, root, root->parent) != 1) ||
       (xmlSecNodeSetContains(nset, keep, root) != 1) ||
       (xmlSecNodeSetContains(nset, drop, root) != 0) ||
       (xmlSecNodeSetContains(nset, nested, drop) != 0)) {
        testLog("Error: subtraction node set membership is incorrect\n");
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecNodeSetWalk_visits_elements_attributes_and_namespaces(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlSecNodeSetPtr nset;
    struct nodesetWalkStats stats;
    int ret;

    testStart("xmlSecNodeSetWalk visits elements, attributes and namespaces");

    memset(&stats, 0, sizeof(stats));
    doc = nodesetTestParseDoc("<p:Root xmlns:p=\"urn:test\" attr=\"1\"/>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    nset = xmlSecNodeSetGetChildren(doc, root, 1, 0);
    if((root == NULL) || (nset == NULL)) {
        testLog("Error: failed to prepare walk test data\n");
        if(nset != NULL) {
            xmlSecNodeSetDestroy(nset);
        }
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecNodeSetWalk(nset, nodesetTestWalkStatsCallback, &stats);
    if((ret < 0) || (stats.total != 3) || (stats.elements != 1) ||
       (stats.attributes != 1) || (stats.namespaces != 1) || (stats.text != 0)) {
        testLog("Error: walk stats mismatch (ret=%d total=%d elem=%d attr=%d ns=%d text=%d)\n",
            ret, stats.total, stats.elements, stats.attributes, stats.namespaces, stats.text);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecNodeSetDumpTextNodes_preserves_document_order(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlSecNodeSetPtr nset;
    xmlBufferPtr buffer;
    xmlOutputBufferPtr out;
    int ret;

    testStart("xmlSecNodeSetDumpTextNodes preserves document order");

    doc = nodesetTestParseDoc("<Root><A>1</A><B>2</B><C><D>3</D></C></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    nset = xmlSecNodeSetGetChildren(doc, root, 1, 0);
    buffer = xmlBufferCreate();
    out = (buffer != NULL) ? xmlOutputBufferCreateBuffer(buffer, NULL) : NULL;
    if((root == NULL) || (nset == NULL) || (buffer == NULL) || (out == NULL)) {
        testLog("Error: failed to prepare dump text nodes test data\n");
        if(out != NULL) {
            (void)xmlOutputBufferClose(out);
        }
        /* xmlOutputBufferClose() frees only the output-buffer wrapper, not
         * the underlying xmlBuffer. */
        if(buffer != NULL) {
            xmlBufferFree(buffer);
        }
        if(nset != NULL) {
            xmlSecNodeSetDestroy(nset);
        }
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecNodeSetDumpTextNodes(nset, out);
    if((ret < 0) || (xmlOutputBufferFlush(out) < 0) ||
       !xmlStrEqual(xmlBufferContent(buffer), BAD_CAST "123")) {
        testLog("Error: dump text nodes output mismatch (ret=%d, text='%s')\n",
            ret, (xmlBufferContent(buffer) != NULL) ? (const char*)xmlBufferContent(buffer) : "(null)");
        xmlOutputBufferClose(out);
        xmlBufferFree(buffer);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlOutputBufferClose(out);
    xmlBufferFree(buffer);
    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecNodeSetDumpTextNodes_preserves_document_order_normal_set(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr a;
    xmlNodePtr b;
    xmlNodePtr textFirst;
    xmlNodePtr textSecond;
    xmlNodeSetPtr nodes;
    xmlSecNodeSetPtr nset;
    xmlBufferPtr buffer;
    xmlOutputBufferPtr out;
    int ret;

    testStart("xmlSecNodeSetDumpTextNodes preserves document order for a Normal set with a non-document-order node list");

    doc = nodesetTestParseDoc("<Root><A>1</A><B>2</B></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    a = nodesetTestFindChild(root, BAD_CAST "A");
    b = nodesetTestFindChild(root, BAD_CAST "B");
    textFirst = (a != NULL) ? a->children : NULL;
    textSecond = (b != NULL) ? b->children : NULL;
    if((root == NULL) || (a == NULL) || (b == NULL) ||
       (textFirst == NULL) || (textSecond == NULL) ||
       (textFirst->type != XML_TEXT_NODE) || (textSecond->type != XML_TEXT_NODE)) {
        testLog("Error: failed to prepare dump text nodes Normal-set test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* build a Normal node set whose node list is deliberately not in
       document order: the text node of the second element comes first */
    nodes = xmlXPathNodeSetCreate(textSecond);
    if((nodes == NULL) || (xmlXPathNodeSetAdd(nodes, textFirst) < 0)) {
        testLog("Error: failed to create XPath node set\n");
        if(nodes != NULL) {
            xmlXPathFreeNodeSet(nodes);
        }
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if((nodes->nodeNr != 2) || (nodes->nodeTab[0] != textSecond) || (nodes->nodeTab[1] != textFirst)) {
        testLog("Error: XPath node set is not in the expected non-document-order layout\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    nset = xmlSecNodeSetCreate(doc, nodes, xmlSecNodeSetNormal);
    if(nset == NULL) {
        testLog("Error: failed to create xmlsec node set\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    buffer = xmlBufferCreate();
    out = (buffer != NULL) ? xmlOutputBufferCreateBuffer(buffer, NULL) : NULL;
    if((buffer == NULL) || (out == NULL)) {
        testLog("Error: failed to allocate output buffer\n");
        if(buffer != NULL) {
            xmlBufferFree(buffer);
        }
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecNodeSetDumpTextNodes(nset, out);
    if((ret < 0) || (xmlOutputBufferFlush(out) < 0) ||
       !xmlStrEqual(xmlBufferContent(buffer), BAD_CAST "12")) {
        testLog("Error: dump text nodes output mismatch (ret=%d, text='%s')\n",
            ret, (xmlBufferContent(buffer) != NULL) ? (const char*)xmlBufferContent(buffer) : "(null)");
        xmlOutputBufferClose(out);
        xmlBufferFree(buffer);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlOutputBufferClose(out);
    xmlBufferFree(buffer);
    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecNodeSetDumpTextNodes_preserves_document_order_tree_set(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr a;
    xmlNodePtr b;
    xmlNodeSetPtr nodes;
    xmlSecNodeSetPtr nset;
    xmlBufferPtr buffer;
    xmlOutputBufferPtr out;
    int ret;

    testStart("xmlSecNodeSetDumpTextNodes preserves document order for a Tree set with a non-document-order node list");

    doc = nodesetTestParseDoc("<Root><A>1</A><B>2</B></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    a = nodesetTestFindChild(root, BAD_CAST "A");
    b = nodesetTestFindChild(root, BAD_CAST "B");
    if((root == NULL) || (a == NULL) || (b == NULL)) {
        testLog("Error: failed to prepare dump text nodes Tree-set test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* build a Tree node set whose anchor list is deliberately not in
       document order: the second element comes first */
    nodes = xmlXPathNodeSetCreate(b);
    if((nodes == NULL) || (xmlXPathNodeSetAdd(nodes, a) < 0)) {
        testLog("Error: failed to create XPath node set\n");
        if(nodes != NULL) {
            xmlXPathFreeNodeSet(nodes);
        }
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if((nodes->nodeNr != 2) || (nodes->nodeTab[0] != b) || (nodes->nodeTab[1] != a)) {
        testLog("Error: XPath node set is not in the expected non-document-order layout\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    nset = xmlSecNodeSetCreate(doc, nodes, xmlSecNodeSetTree);
    if(nset == NULL) {
        testLog("Error: failed to create xmlsec node set\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    buffer = xmlBufferCreate();
    out = (buffer != NULL) ? xmlOutputBufferCreateBuffer(buffer, NULL) : NULL;
    if((buffer == NULL) || (out == NULL)) {
        testLog("Error: failed to allocate output buffer\n");
        if(buffer != NULL) {
            xmlBufferFree(buffer);
        }
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecNodeSetDumpTextNodes(nset, out);
    if((ret < 0) || (xmlOutputBufferFlush(out) < 0) ||
       !xmlStrEqual(xmlBufferContent(buffer), BAD_CAST "12")) {
        testLog("Error: dump text nodes output mismatch (ret=%d, text='%s')\n",
            ret, (xmlBufferContent(buffer) != NULL) ? (const char*)xmlBufferContent(buffer) : "(null)");
        xmlOutputBufferClose(out);
        xmlBufferFree(buffer);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlOutputBufferClose(out);
    xmlBufferFree(buffer);
    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/* CDATA sections are character data (the XML Infoset "cdata section") and
 * must be dumped as text just like xmlNodeGetContent() treats them: the
 * "remove xml tags" text extraction is the sole implementation of the
 * XML->Binary bridge inserted before the Base64 transform, so any CDATA text
 * dropped here would silently stay outside the reference digest. */
static void
test_xmlSecNodeSetDumpTextNodes_includes_cdata_sections(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr cdata;
    xmlSecNodeSetPtr nset;
    xmlBufferPtr buffer;
    xmlOutputBufferPtr out;
    int ret;

    testStart("xmlSecNodeSetDumpTextNodes includes CDATA section content");

    doc = nodesetTestParseDoc(
        "<Root>plain<![CDATA[CDATA-TEXT]]>tail<A>pre<![CDATA[nested-cdata]]>post</A></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    /* the parser must keep CDATA sections as separate nodes, otherwise the
     * test data does not exercise the CDATA code path at all */
    cdata = nodesetTestFindChildByType(root, XML_CDATA_SECTION_NODE);
    if((root == NULL) || (cdata == NULL) || (cdata->type != XML_CDATA_SECTION_NODE)) {
        testLog("Error: failed to prepare CDATA test data (no CDATA section node in the tree)\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    nset = xmlSecNodeSetGetChildren(doc, root, 1, 0);
    buffer = xmlBufferCreate();
    out = (buffer != NULL) ? xmlOutputBufferCreateBuffer(buffer, NULL) : NULL;
    if((nset == NULL) || (buffer == NULL) || (out == NULL)) {
        testLog("Error: failed to prepare CDATA dump text nodes test data\n");
        if(out != NULL) {
            (void)xmlOutputBufferClose(out);
        }
        /* xmlOutputBufferClose() frees only the output-buffer wrapper, not
         * the underlying xmlBuffer. */
        if(buffer != NULL) {
            xmlBufferFree(buffer);
        }
        if(nset != NULL) {
            xmlSecNodeSetDestroy(nset);
        }
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the CDATA text must appear in the output, interleaved with the plain
     * text nodes in document order */
    ret = xmlSecNodeSetDumpTextNodes(nset, out);
    if((ret < 0) || (xmlOutputBufferFlush(out) < 0) ||
       !xmlStrEqual(xmlBufferContent(buffer), BAD_CAST "plainCDATA-TEXTtailprenested-cdatapost")) {
        testLog("Error: dump text nodes output dropped CDATA content or changed the order "
            "(ret=%d, text='%s')\n",
            ret, (xmlBufferContent(buffer) != NULL) ? (const char*)xmlBufferContent(buffer) : "(null)");
        xmlOutputBufferClose(out);
        xmlBufferFree(buffer);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlOutputBufferClose(out);
    xmlBufferFree(buffer);
    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/* The same through a Normal node set whose members are the text and CDATA
 * nodes themselves: the CDATA member must contribute its content and the
 * document order must be preserved even when the node list is not in
 * document order. */
static void
test_xmlSecNodeSetDumpTextNodes_includes_cdata_sections_normal_set(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr a;
    xmlNodePtr text;
    xmlNodePtr cdata;
    xmlNodeSetPtr nodes;
    xmlSecNodeSetPtr nset;
    xmlBufferPtr buffer;
    xmlOutputBufferPtr out;
    int ret;

    testStart("xmlSecNodeSetDumpTextNodes includes CDATA section content in a Normal set");

    doc = nodesetTestParseDoc("<Root><A>1</A><![CDATA[2]]></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    a = nodesetTestFindChild(root, BAD_CAST "A");
    text = (a != NULL) ? a->children : NULL;
    cdata = nodesetTestFindChildByType(root, XML_CDATA_SECTION_NODE);
    if((root == NULL) || (a == NULL) || (text == NULL) || (cdata == NULL) ||
       (text->type != XML_TEXT_NODE) || (cdata->type != XML_CDATA_SECTION_NODE)) {
        testLog("Error: failed to prepare CDATA Normal-set test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* build a Normal node set whose node list is deliberately not in
       document order: the CDATA node (second in the document) comes first */
    nodes = xmlXPathNodeSetCreate(cdata);
    if((nodes == NULL) || (xmlXPathNodeSetAdd(nodes, text) < 0)) {
        testLog("Error: failed to create XPath node set\n");
        if(nodes != NULL) {
            xmlXPathFreeNodeSet(nodes);
        }
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if((nodes->nodeNr != 2) || (nodes->nodeTab[0] != cdata) || (nodes->nodeTab[1] != text)) {
        testLog("Error: XPath node set is not in the expected non-document-order layout\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    nset = xmlSecNodeSetCreate(doc, nodes, xmlSecNodeSetNormal);
    if(nset == NULL) {
        testLog("Error: failed to create xmlsec node set\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    buffer = xmlBufferCreate();
    out = (buffer != NULL) ? xmlOutputBufferCreateBuffer(buffer, NULL) : NULL;
    if((buffer == NULL) || (out == NULL)) {
        testLog("Error: failed to allocate output buffer\n");
        if(buffer != NULL) {
            xmlBufferFree(buffer);
        }
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    ret = xmlSecNodeSetDumpTextNodes(nset, out);
    if((ret < 0) || (xmlOutputBufferFlush(out) < 0) ||
       !xmlStrEqual(xmlBufferContent(buffer), BAD_CAST "12")) {
        testLog("Error: dump text nodes output dropped CDATA content or changed the order "
            "(ret=%d, text='%s')\n",
            ret, (xmlBufferContent(buffer) != NULL) ? (const char*)xmlBufferContent(buffer) : "(null)");
        xmlOutputBufferClose(out);
        xmlBufferFree(buffer);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlOutputBufferClose(out);
    xmlBufferFree(buffer);
    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecNodeSetWalk_deduplicates_overlapping_subtrees(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;
    xmlNodeSetPtr nodes;
    xmlSecNodeSetPtr nset;
    struct nodesetWalkStats stats;
    int ret;

    testStart("xmlSecNodeSetWalk visits each node once for overlapping subtrees");

    doc = nodesetTestParseDoc("<Root><Child>text</Child></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    child = nodesetTestFindChild(root, BAD_CAST "Child");
    if((root == NULL) || (child == NULL)) {
        testLog("Error: failed to prepare walk overlapping-subtrees test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* build a Tree node set whose list contains both an ancestor and a
     * descendant so that the walked subtrees overlap */
    nodes = xmlXPathNodeSetCreate(root);
    if(nodes == NULL) {
        testLog("Error: failed to create XPath node set\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlXPathNodeSetAdd(nodes, child) < 0) {
        testLog("Error: failed to add descendant to XPath node set\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    nset = xmlSecNodeSetCreate(doc, nodes, xmlSecNodeSetTree);
    if(nset == NULL) {
        testLog("Error: failed to create xmlsec node set\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    memset(&stats, 0, sizeof(stats));
    ret = xmlSecNodeSetWalk(nset, nodesetTestWalkStatsCallback, &stats);
    if((ret < 0) || (stats.total != 3) || (stats.elements != 2) || (stats.text != 1)) {
        testLog("Error: walk did not visit each node exactly once "
            "(ret=%d total=%d elem=%d text=%d)\n",
            ret, stats.total, stats.elements, stats.text);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecNodeSetWalk_normal_set_visits_each_node_once(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;
    xmlNodeSetPtr nodes;
    xmlSecNodeSetPtr nset;
    struct nodesetWalkStats stats;
    int ret;

    testStart("xmlSecNodeSetWalk visits each node once for a Normal set with overlapping members");

    doc = nodesetTestParseDoc("<Root><Child>text</Child></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    child = nodesetTestFindChild(root, BAD_CAST "Child");
    if((root == NULL) || (child == NULL)) {
        testLog("Error: failed to prepare walk Normal-set test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* a Normal node set containing both an ancestor and a descendant */
    nodes = xmlXPathNodeSetCreate(root);
    if(nodes == NULL) {
        testLog("Error: failed to create XPath node set\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlXPathNodeSetAdd(nodes, child) < 0) {
        testLog("Error: failed to add descendant to XPath node set\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    nset = xmlSecNodeSetCreate(doc, nodes, xmlSecNodeSetNormal);
    if(nset == NULL) {
        testLog("Error: failed to create xmlsec node set\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* only the set members are visited (text is not in the set), and each
     * of them must be visited exactly once */
    memset(&stats, 0, sizeof(stats));
    ret = xmlSecNodeSetWalk(nset, nodesetTestWalkStatsCallback, &stats);
    if((ret < 0) || (stats.total != 2) || (stats.elements != 2) || (stats.text != 0)) {
        testLog("Error: walk did not visit each node exactly once "
            "(ret=%d total=%d elem=%d text=%d)\n",
            ret, stats.total, stats.elements, stats.text);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecNodeSetWalk_skips_descendants_listed_before_ancestors(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;
    xmlNodeSetPtr nodes;
    xmlSecNodeSetPtr nset;
    struct nodesetWalkStats stats;
    int ret;

    testStart("xmlSecNodeSetWalk visits each node once when the descendant is listed first");

    doc = nodesetTestParseDoc("<Root><Child>text</Child></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    child = nodesetTestFindChild(root, BAD_CAST "Child");
    if((root == NULL) || (child == NULL)) {
        testLog("Error: failed to prepare walk descendant-first test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* add the descendant first so that it appears before its ancestor in
     * the node list */
    nodes = xmlXPathNodeSetCreate(child);
    if(nodes == NULL) {
        testLog("Error: failed to create XPath node set\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlXPathNodeSetAdd(nodes, root) < 0) {
        testLog("Error: failed to add ancestor to XPath node set\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    nset = xmlSecNodeSetCreate(doc, nodes, xmlSecNodeSetTree);
    if(nset == NULL) {
        testLog("Error: failed to create xmlsec node set\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* each node of the covered subtree must be visited exactly once */
    memset(&stats, 0, sizeof(stats));
    ret = xmlSecNodeSetWalk(nset, nodesetTestWalkStatsCallback, &stats);
    if((ret < 0) || (stats.total != 3) || (stats.elements != 2) || (stats.text != 1)) {
        testLog("Error: walk did not visit each node exactly once "
            "(ret=%d total=%d elem=%d text=%d)\n",
            ret, stats.total, stats.elements, stats.text);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecNodeSetWalk_visits_nested_chain_once(void) {
    xmlDocPtr doc;
    xmlNodePtr a;
    xmlNodePtr b;
    xmlNodePtr c;
    xmlNodeSetPtr nodes;
    xmlSecNodeSetPtr nset;
    struct nodesetWalkStats stats;
    int ret;

    testStart("xmlSecNodeSetWalk visits each node once for a fully nested chain");

    doc = nodesetTestParseDoc("<A><B><C>text</C></B></A>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    a = xmlDocGetRootElement(doc);
    b = nodesetTestFindChild(a, BAD_CAST "B");
    c = (b != NULL) ? nodesetTestFindChild(b, BAD_CAST "C") : NULL;
    if((a == NULL) || (b == NULL) || (c == NULL)) {
        testLog("Error: failed to prepare walk nested-chain test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* a Tree node set containing three nested levels */
    nodes = xmlXPathNodeSetCreate(a);
    if(nodes == NULL) {
        testLog("Error: failed to create XPath node set\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if((xmlXPathNodeSetAdd(nodes, b) < 0) || (xmlXPathNodeSetAdd(nodes, c) < 0)) {
        testLog("Error: failed to add nested nodes to XPath node set\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    nset = xmlSecNodeSetCreate(doc, nodes, xmlSecNodeSetTree);
    if(nset == NULL) {
        testLog("Error: failed to create xmlsec node set\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* A, B, C and the text node must each be visited exactly once */
    memset(&stats, 0, sizeof(stats));
    ret = xmlSecNodeSetWalk(nset, nodesetTestWalkStatsCallback, &stats);
    if((ret < 0) || (stats.total != 4) || (stats.elements != 3) || (stats.text != 1)) {
        testLog("Error: walk did not visit each node exactly once "
            "(ret=%d total=%d elem=%d text=%d)\n",
            ret, stats.total, stats.elements, stats.text);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecNodeSetWalk_combined_intersection_visits_each_node_once(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr a;
    xmlNodePtr b;
    xmlNodeSetPtr nodesA;
    xmlNodeSetPtr nodesB;
    xmlSecNodeSetPtr nset;
    xmlSecNodeSetPtr tmp;
    xmlSecNodeSetPtr tmpNset;
    struct nodesetWalkStats stats;
    int ret;

    testStart("xmlSecNodeSetWalk visits each node once for a combined intersection set");

    doc = nodesetTestParseDoc("<Root><A><B>text</B></A></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    a = nodesetTestFindChild(root, BAD_CAST "A");
    b = (a != NULL) ? nodesetTestFindChild(a, BAD_CAST "B") : NULL;
    if((root == NULL) || (a == NULL) || (b == NULL)) {
        testLog("Error: failed to prepare combined intersection walk test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* first member: a Tree set containing both an ancestor (A) and a
     * descendant (B) so that its walk roots overlap */
    nodesA = xmlXPathNodeSetCreate(a);
    if(nodesA == NULL) {
        testLog("Error: failed to create XPath node set\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlXPathNodeSetAdd(nodesA, b) < 0) {
        testLog("Error: failed to add descendant to XPath node set\n");
        xmlXPathFreeNodeSet(nodesA);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    nset = xmlSecNodeSetCreate(doc, nodesA, xmlSecNodeSetTree);
    if(nset == NULL) {
        testLog("Error: xmlSecNodeSetCreate failed\n");
        xmlXPathFreeNodeSet(nodesA);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* second member: a Tree set containing only the descendant (B); the
     * intersection is the subtree of B, a proper subset of the first member */
    nodesB = xmlXPathNodeSetCreate(b);
    if(nodesB == NULL) {
        testLog("Error: failed to create XPath node set\n");
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    tmp = xmlSecNodeSetCreate(doc, nodesB, xmlSecNodeSetTree);
    if(tmp == NULL) {
        testLog("Error: xmlSecNodeSetCreate failed\n");
        xmlXPathFreeNodeSet(nodesB);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    tmpNset = xmlSecNodeSetAdd(nset, tmp, xmlSecNodeSetIntersection);
    if(tmpNset == NULL) {
        testLog("Error: xmlSecNodeSetAdd failed for intersection\n");
        xmlSecNodeSetDestroy(nset);
        xmlSecNodeSetDestroy(tmp);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    nset = tmpNset;

    /* the intersection is the subtree of B (B and its text); A is not in the
     * set. B and the text node must each be visited exactly once even though
     * both A and B are walk roots of the first member */
    memset(&stats, 0, sizeof(stats));
    ret = xmlSecNodeSetWalk(nset, nodesetTestWalkStatsCallback, &stats);
    if((ret < 0) || (stats.total != 2) || (stats.elements != 1) || (stats.text != 1)) {
        testLog("Error: walk did not visit each node exactly once "
            "(ret=%d total=%d elem=%d text=%d)\n",
            ret, stats.total, stats.elements, stats.text);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecNodeSetWalk_doc_node_in_set_visits_each_node_once(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;
    xmlNodeSetPtr nodes;
    xmlSecNodeSetPtr nset;
    struct nodesetWalkStats stats;
    int ret;

    testStart("xmlSecNodeSetWalk with a doc node in the set visits each node once");

    /* the doc has a top-level comment in addition to the root element so that
     * the walk roots cover more than the root element's subtree */
    doc = nodesetTestParseDoc("<!--comment--><Root><Child>text</Child></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    child = nodesetTestFindChild(root, BAD_CAST "Child");
    if((root == NULL) || (child == NULL)) {
        testLog("Error: failed to prepare walk doc-node test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* a Tree node set whose list contains the doc node: the doc node must act
     * as a walk root covering the whole document (mirroring the slow path,
     * which starts at the doc's children) without the doc node itself being
     * reported to the callback, and the root must not be walked a second time */
    nodes = xmlXPathNodeSetCreate((xmlNodePtr)doc);
    if(nodes == NULL) {
        testLog("Error: failed to create XPath node set\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlXPathNodeSetAdd(nodes, root) < 0) {
        testLog("Error: failed to add root to XPath node set\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    nset = xmlSecNodeSetCreate(doc, nodes, xmlSecNodeSetTree);
    if(nset == NULL) {
        testLog("Error: failed to create xmlsec node set\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the comment, Root, Child and the text node must each be visited exactly
     * once: the doc node in the list stands for the whole document, so the
     * top-level comment is a member too */
    memset(&stats, 0, sizeof(stats));
    ret = xmlSecNodeSetWalk(nset, nodesetTestWalkStatsCallback, &stats);
    if((ret < 0) || (stats.total != 4) || (stats.elements != 2) ||
       (stats.text != 1) || (stats.comments != 1)) {
        testLog("Error: walk did not visit each node exactly once "
            "(ret=%d total=%d elem=%d text=%d comments=%d)\n",
            ret, stats.total, stats.elements, stats.text, stats.comments);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/* Demonstrates the same problem as
 * test_xmlSecNodeSetContains_doc_node_in_tree_set_covers_whole_document() at
 * the level of xmlSecNodeSetWalk(): a document node in the node list of a Tree
 * or TreeWithoutComments node set stands for the whole document (see
 * include/xmlsec/private/nodeset.h and the fast path in src/nodeset.c, which walks all
 * of the doc's top-level children for a doc node walk root), so the walk must
 * visit every node of the document. Today it visits none of them: both the fast
 * and the slow path report a node only if xmlSecNodeSetContains() accepts it
 * and the ancestor walk in xmlSecNodeSetCheckNodeOrParent() never tests the
 * document node as a member. For comparison, xmlSecNodeSetGetChildren() with
 * the document node as parent builds the equivalent sets and those do cover the
 * whole document: that is where the expected numbers below come from. */
static void
test_xmlSecNodeSetWalk_doc_node_in_tree_set_covers_whole_document(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;
    xmlNodeSetPtr nodes;
    xmlSecNodeSetPtr nset;
    struct nodesetWalkStats stats;
    int ret;

    testStart("xmlSecNodeSetWalk with a doc node in a Tree set covers the whole document");

    /* the doc has a top-level comment in addition to the root element: the
     * comment must be visited for a Tree set and skipped for a
     * TreeWithoutComments set */
    doc = nodesetTestParseDoc("<!--comment--><Root><Child>text</Child></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    child = nodesetTestFindChild(root, BAD_CAST "Child");
    if((root == NULL) || (child == NULL)) {
        testLog("Error: failed to prepare doc node whole document walk test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* a Tree node set whose node list contains nothing but the document node */
    nodes = xmlXPathNodeSetCreate((xmlNodePtr)doc);
    if(nodes == NULL) {
        testLog("Error: failed to create XPath node set\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    nset = xmlSecNodeSetCreate(doc, nodes, xmlSecNodeSetTree);
    if(nset == NULL) {
        testLog("Error: failed to create xmlsec node set\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the top-level comment, Root, Child and the text node must each be visited
     * exactly once (the document node itself is never reported) */
    memset(&stats, 0, sizeof(stats));
    ret = xmlSecNodeSetWalk(nset, nodesetTestWalkStatsCallback, &stats);
    if((ret < 0) || (stats.total != 4) || (stats.elements != 2) ||
       (stats.text != 1) || (stats.comments != 1)) {
        testLog("Error: a doc node in a Tree set did not cover the whole document "
            "(ret=%d total=%d elem=%d text=%d comments=%d)\n",
            ret, stats.total, stats.elements, stats.text, stats.comments);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlSecNodeSetDestroy(nset);

    /* the same, for a TreeWithoutComments set: the document is still covered,
     * but the comment node is not */
    nodes = xmlXPathNodeSetCreate((xmlNodePtr)doc);
    if(nodes == NULL) {
        testLog("Error: failed to create XPath node set\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    nset = xmlSecNodeSetCreate(doc, nodes, xmlSecNodeSetTreeWithoutComments);
    if(nset == NULL) {
        testLog("Error: failed to create xmlsec node set\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* Root, Child and the text node must each be visited exactly once and the
     * comment node must not be visited at all */
    memset(&stats, 0, sizeof(stats));
    ret = xmlSecNodeSetWalk(nset, nodesetTestWalkStatsCallback, &stats);
    if((ret < 0) || (stats.total != 3) || (stats.elements != 2) ||
       (stats.text != 1) || (stats.comments != 0)) {
        testLog("Error: a doc node in a TreeWithoutComments set did not cover the whole document "
            "(ret=%d total=%d elem=%d text=%d comments=%d)\n",
            ret, stats.total, stats.elements, stats.text, stats.comments);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecNodeSetAdd_union_head_is_absolute_set(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr keep;
    xmlNodePtr drop;
    xmlNodeSetPtr nodes;
    xmlSecNodeSetPtr nset;
    xmlSecNodeSetPtr tmpNset;
    int retKeep;
    int retDrop;

    testStart("xmlSecNodeSetAdd with a Union head treats the set as absolute");

    doc = nodesetTestParseDoc("<Root><Keep/><Drop/></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    keep = nodesetTestFindChild(root, BAD_CAST "Keep");
    drop = nodesetTestFindChild(root, BAD_CAST "Drop");
    if((root == NULL) || (keep == NULL) || (drop == NULL)) {
        testLog("Error: failed to prepare union head test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* a node set that contains only the Keep element */
    nodes = xmlXPathNodeSetCreate(keep);
    if(nodes == NULL) {
        testLog("Error: failed to create XPath node set\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* adding with a Union head used to match every node (Union is a no-op
     * against the universal set); it must instead behave as an absolute set */
    nset = xmlSecNodeSetCreate(doc, nodes, xmlSecNodeSetNormal);
    if(nset == NULL) {
        testLog("Error: xmlSecNodeSetCreate failed\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    tmpNset = xmlSecNodeSetAdd(NULL, nset, xmlSecNodeSetUnion);
    if(tmpNset == NULL) {
        testLog("Error: xmlSecNodeSetAdd failed for union head\n");
        /* the original nset owns nodes, so both will be freed by destroy */
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    nset = tmpNset;

    retKeep = xmlSecNodeSetContains(nset, keep, root);
    retDrop = xmlSecNodeSetContains(nset, drop, root);
    if((retKeep != 1) || (retDrop != 0)) {
        testLog("Error: union head node set membership is incorrect "
            "(keep=%d drop=%d)\n", retKeep, retDrop);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecNodeSetAdd_union_after_subtraction_keeps_base_set(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr a;
    xmlNodePtr b;
    xmlNodePtr c;
    xmlNodePtr d;
    xmlNodeSetPtr nodesA;
    xmlNodeSetPtr nodesB;
    xmlNodeSetPtr nodesC;
    xmlSecNodeSetPtr nset;
    xmlSecNodeSetPtr tmp;
    xmlSecNodeSetPtr tmpNset;
    int retA;
    int retB;
    int retC;
    int retD;

    testStart("xmlSecNodeSetAdd with a Union after a Subtraction keeps the base set");

    doc = nodesetTestParseDoc("<Root><A><B><C/></B></A><D/></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    a = nodesetTestFindChild(root, BAD_CAST "A");
    d = nodesetTestFindChild(root, BAD_CAST "D");
    b = (a != NULL) ? nodesetTestFindChild(a, BAD_CAST "B") : NULL;
    c = (b != NULL) ? nodesetTestFindChild(b, BAD_CAST "C") : NULL;
    if((root == NULL) || (a == NULL) || (b == NULL) || (c == NULL) || (d == NULL)) {
        testLog("Error: failed to prepare union-after-subtraction test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* build the list exactly like the xpath2 transform does:
     * A is the Normal base set, then B is added with Subtraction,
     * then C is added with Union. The evaluation order (the next
     * traversal used by xmlSecNodeSetContains) is
     * A(Normal) -> B(Subtraction) -> C(Union) */
    nodesA = xmlXPathNodeSetCreate(a);
    nodesB = xmlXPathNodeSetCreate(b);
    nodesC = xmlXPathNodeSetCreate(c);
    if((nodesA == NULL) || (nodesB == NULL) || (nodesC == NULL)) {
        testLog("Error: failed to create XPath node sets\n");
        if(nodesA != NULL) { xmlXPathFreeNodeSet(nodesA); }
        if(nodesB != NULL) { xmlXPathFreeNodeSet(nodesB); }
        if(nodesC != NULL) { xmlXPathFreeNodeSet(nodesC); }
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    nset = xmlSecNodeSetCreate(doc, nodesA, xmlSecNodeSetNormal);
    if(nset == NULL) {
        testLog("Error: xmlSecNodeSetCreate failed\n");
        xmlXPathFreeNodeSet(nodesA);
        xmlXPathFreeNodeSet(nodesB);
        xmlXPathFreeNodeSet(nodesC);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    tmp = xmlSecNodeSetCreate(doc, nodesB, xmlSecNodeSetNormal);
    if(tmp == NULL) {
        testLog("Error: xmlSecNodeSetCreate failed\n");
        xmlXPathFreeNodeSet(nodesB);
        xmlXPathFreeNodeSet(nodesC);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    tmpNset = xmlSecNodeSetAdd(nset, tmp, xmlSecNodeSetSubtraction);
    if(tmpNset == NULL) {
        testLog("Error: xmlSecNodeSetAdd failed for subtraction\n");
        xmlXPathFreeNodeSet(nodesC);
        xmlSecNodeSetDestroy(nset);
        xmlSecNodeSetDestroy(tmp);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    nset = tmpNset;

    tmp = xmlSecNodeSetCreate(doc, nodesC, xmlSecNodeSetNormal);
    if(tmp == NULL) {
        testLog("Error: xmlSecNodeSetCreate failed\n");
        xmlXPathFreeNodeSet(nodesC);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    tmpNset = xmlSecNodeSetAdd(nset, tmp, xmlSecNodeSetUnion);
    if(tmpNset == NULL) {
        testLog("Error: xmlSecNodeSetAdd failed for union\n");
        xmlSecNodeSetDestroy(nset);
        xmlSecNodeSetDestroy(tmp);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    nset = tmpNset;

    /* the expected set is (A union C) minus B: A and C are members,
     * B and D are not. A used to be lost because the Union element
     * overwrote the Normal base set at the head */
    retA = xmlSecNodeSetContains(nset, a, root);
    retB = xmlSecNodeSetContains(nset, b, a);
    retC = xmlSecNodeSetContains(nset, c, b);
    retD = xmlSecNodeSetContains(nset, d, root);
    if((retA != 1) || (retB != 0) || (retC != 1) || (retD != 0)) {
        testLog("Error: union-after-subtraction membership is incorrect "
            "(a=%d b=%d c=%d d=%d)\n", retA, retB, retC, retD);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecNodeSetDuplicate_normal_set(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;
    xmlNodeSetPtr nodes;
    xmlSecNodeSetPtr nset;
    xmlSecNodeSetPtr dup;

    testStart("xmlSecNodeSetDuplicate for a single Normal set");

    doc = nodesetTestParseDoc("<Root><Child/></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    child = nodesetTestFindChild(root, BAD_CAST "Child");
    if((root == NULL) || (child == NULL)) {
        testLog("Error: failed to prepare duplicate Normal-set test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    nodes = xmlXPathNodeSetCreate(root);
    if((nodes == NULL) || (xmlXPathNodeSetAdd(nodes, child) < 0)) {
        testLog("Error: failed to create XPath node set\n");
        if(nodes != NULL) {
            xmlXPathFreeNodeSet(nodes);
        }
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    nset = xmlSecNodeSetCreate(doc, nodes, xmlSecNodeSetNormal);
    if(nset == NULL) {
        testLog("Error: failed to create xmlsec node set\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    dup = xmlSecNodeSetDuplicate(nset);
    if(dup == NULL) {
        testLog("Error: xmlSecNodeSetDuplicate failed\n");
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the duplicate is a single-member list that shares the doc, node type, and
     * node list of the same size. it never adopts the doc or node list.*/
    if((dup->next != dup) || (dup->prev != dup) ||
       (dup->doc != doc) || (dup->type != xmlSecNodeSetNormal) ||
       (dup->destroyDoc != 0) ||
       (dup->destroyNodes != 0) ||
       (dup->nodes != nset->nodes)
    ) {
        testLog("Error: xmlSecNodeSetDuplicate did not build an independent single-member set\n");
        xmlSecNodeSetDestroy(dup);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the same nodes must be members of the duplicate */
    if((xmlSecNodeSetContains(dup, root, root->parent) != 1) ||
       (xmlSecNodeSetContains(dup, child, root) != 1)) {
        testLog("Error: the duplicated set did not preserve node membership\n");
        xmlSecNodeSetDestroy(dup);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* destroying the duplicate must not affect the source set */
    xmlSecNodeSetDestroy(dup);
    if((xmlSecNodeSetContains(nset, root, root->parent) != 1) ||
       (xmlSecNodeSetContains(nset, child, root) != 1)) {
        testLog("Error: destroying the duplicate corrupted the source set\n");
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecNodeSetDuplicate_combined_list_preserves_membership(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr keep;
    xmlNodePtr drop;
    xmlNodePtr nested;
    xmlSecNodeSetPtr nset;
    xmlSecNodeSetPtr removed;
    xmlSecNodeSetPtr dup;
    xmlSecNodeSetPtr cur;
    int members;
    int dupMembers;

    testStart("xmlSecNodeSetDuplicate preserves a combined list's membership and operations");

    doc = nodesetTestParseDoc("<Root><Keep/><Drop><Nested/></Drop></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    keep = nodesetTestFindChild(root, BAD_CAST "Keep");
    drop = nodesetTestFindChild(root, BAD_CAST "Drop");
    nested = nodesetTestFindChild(drop, BAD_CAST "Nested");
    nset = xmlSecNodeSetGetChildren(doc, root, 1, 0);
    removed = xmlSecNodeSetGetChildren(doc, drop, 1, 0);
    if((keep == NULL) || (drop == NULL) || (nested == NULL) ||
       (nset == NULL) || (removed == NULL)) {
        testLog("Error: failed to prepare duplicate combined-list test data\n");
        if(nset != NULL) { xmlSecNodeSetDestroy(nset); }
        if(removed != NULL) { xmlSecNodeSetDestroy(removed); }
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    if(xmlSecNodeSetAdd(nset, removed, xmlSecNodeSetSubtraction) != nset) {
        testLog("Error: failed to combine node sets for the duplicate test\n");
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    dup = xmlSecNodeSetDuplicate(nset);
    if(dup == NULL) {
        testLog("Error: xmlSecNodeSetDuplicate failed\n");
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* count the members of both circular lists and verify the duplicate
     * carries the same operation on its second member */
    members = 0;
    cur = nset;
    do { ++members; cur = cur->next; } while(cur != nset);
    dupMembers = 0;
    cur = dup;
    do { ++dupMembers; cur = cur->next; } while(cur != dup);
    if((members != 2) || (dupMembers != 2) ||
       (dup->next->op != xmlSecNodeSetSubtraction) || (dup->doc != doc)) {
        testLog("Error: the duplicated combined list has the wrong shape "
            "(members=%d dupMembers=%d dupSecondOp=%d)\n",
            members, dupMembers, (int)dup->next->op);
        xmlSecNodeSetDestroy(dup);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the combined membership (all minus Drop subtree) must be reproduced */
    if((xmlSecNodeSetContains(dup, root, root->parent) != 1) ||
       (xmlSecNodeSetContains(dup, keep, root) != 1) ||
       (xmlSecNodeSetContains(dup, drop, root) != 0) ||
       (xmlSecNodeSetContains(dup, nested, drop) != 0)) {
        testLog("Error: the duplicated combined set did not preserve membership\n");
        xmlSecNodeSetDestroy(dup);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* destroying the duplicate must not affect the source set */
    xmlSecNodeSetDestroy(dup);
    if((xmlSecNodeSetContains(nset, keep, root) != 1) ||
       (xmlSecNodeSetContains(nset, drop, root) != 0)) {
        testLog("Error: destroying the duplicate corrupted the source combined set\n");
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

static void
test_xmlSecNodeSetDuplicate_does_not_adopt_doc(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr child;
    xmlNodeSetPtr nodes;
    xmlSecNodeSetPtr nset;
    xmlSecNodeSetPtr dup;

    testStart("xmlSecNodeSetDuplicate does not adopt the parent document");

    doc = nodesetTestParseDoc("<Root><Child/></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    child = nodesetTestFindChild(root, BAD_CAST "Child");
    if((root == NULL) || (child == NULL)) {
        testLog("Error: failed to prepare duplicate doc-ownership test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    nodes = xmlXPathNodeSetCreate(root);
    if((nodes == NULL) || (xmlXPathNodeSetAdd(nodes, child) < 0)) {
        testLog("Error: failed to create XPath node set\n");
        if(nodes != NULL) {
            xmlXPathFreeNodeSet(nodes);
        }
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    nset = xmlSecNodeSetCreate(doc, nodes, xmlSecNodeSetNormal);
    if(nset == NULL) {
        testLog("Error: failed to create xmlsec node set\n");
        xmlXPathFreeNodeSet(nodes);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    /* the source set owns the doc: it must free the doc when destroyed */
    xmlSecNodeSetDocDestroy(nset);

    dup = xmlSecNodeSetDuplicate(nset);
    if(dup == NULL) {
        testLog("Error: xmlSecNodeSetDuplicate failed\n");
        xmlSecNodeSetDestroy(nset);
        testFinishedFailure();
        return;
    }

    /* the duplicate must share the doc pointer but never adopt it */
    if((dup->doc != doc) || (dup->destroyDoc != 0)) {
        testLog("Error: the duplicate unexpectedly adopted the parent document\n");
        xmlSecNodeSetDestroy(dup);
        xmlSecNodeSetDestroy(nset);
        testFinishedFailure();
        return;
    }

    /* destroying the duplicate must leave the doc alive for the source set */
    xmlSecNodeSetDestroy(dup);
    if(xmlSecNodeSetContains(nset, root, root->parent) != 1) {
        testLog("Error: destroying the duplicate did not leave the source set usable\n");
        xmlSecNodeSetDestroy(nset);
        testFinishedFailure();
        return;
    }

    /* the source set frees the doc exactly once (no double free) */
    xmlSecNodeSetDestroy(nset);
    testFinishedSuccess();
}

static void
test_xmlSecNodeSetDuplicate_walk_matches_original(void) {
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlSecNodeSetPtr nset;
    xmlSecNodeSetPtr dup;
    struct nodesetWalkStats statsOrig;
    struct nodesetWalkStats statsDup;
    int retOrig;
    int retDup;

    testStart("xmlSecNodeSetDuplicate produces a set that walks identically to the source");

    doc = nodesetTestParseDoc("<Root attr=\"1\"><Child>text</Child></Root>");
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    nset = xmlSecNodeSetGetChildren(doc, root, 1, 0);
    if((root == NULL) || (nset == NULL)) {
        testLog("Error: failed to prepare duplicate walk-equivalence test data\n");
        if(nset != NULL) { xmlSecNodeSetDestroy(nset); }
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    dup = xmlSecNodeSetDuplicate(nset);
    if(dup == NULL) {
        testLog("Error: xmlSecNodeSetDuplicate failed\n");
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    memset(&statsOrig, 0, sizeof(statsOrig));
    memset(&statsDup, 0, sizeof(statsDup));
    retOrig = xmlSecNodeSetWalk(nset, nodesetTestWalkStatsCallback, &statsOrig);
    retDup = xmlSecNodeSetWalk(dup, nodesetTestWalkStatsCallback, &statsDup);

    /* the walk of the duplicate must visit exactly the same nodes and the walk
     * must have visited something (the fast path must work on the copied list) */
    if((retOrig < 0) || (retDup < 0) || (statsOrig.total == 0) ||
       (statsDup.total != statsOrig.total) ||
       (statsDup.elements != statsOrig.elements) ||
       (statsDup.attributes != statsOrig.attributes) ||
       (statsDup.namespaces != statsOrig.namespaces) ||
       (statsDup.text != statsOrig.text) ||
       (statsDup.comments != statsOrig.comments)) {
        testLog("Error: the duplicated set did not walk identically to the source "
            "(orig: total=%d elem=%d attr=%d ns=%d text=%d | dup: total=%d elem=%d attr=%d ns=%d text=%d)\n",
            statsOrig.total, statsOrig.elements, statsOrig.attributes,
            statsOrig.namespaces, statsOrig.text,
            statsDup.total, statsDup.elements, statsDup.attributes,
            statsDup.namespaces, statsDup.text);
        xmlSecNodeSetDestroy(dup);
        xmlSecNodeSetDestroy(nset);
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    xmlSecNodeSetDestroy(dup);
    xmlSecNodeSetDestroy(nset);
    xmlFreeDoc(doc);
    testFinishedSuccess();
}

/* XML Signature transforms operate on XPath node-sets (XML Signature 1.1
 * sections 4.4.3.2 and 4.4.3.3, Canonical XML 1.1 section 2.1, XPath 1.0
 * section 5). DTD, entity declaration and other declaration nodes present in
 * the libxml2 parse tree are not XPath nodes and must never be node-set
 * members. The DTD still has to be processed for entity expansion and default
 * attributes, and xmlSecNodeSetMaterializeNodes() must preserve these
 * results. */
static void
test_xmlSecNodeSetContains_dtd_nodes_excluded(void) {
    static const char xml[] =
        "<!DOCTYPE Root [\n"
        "  <!ENTITY greeting \"hello\">\n"
        "  <!ENTITY elem \"<Child>nested</Child>\">\n"
        "  <!ATTLIST Root defaultAttr CDATA \"default\">\n"
        "  <!ATTLIST Root id ID #IMPLIED>\n"
        "]>\n"
        "<Root id=\"root\" attr=\"&greeting;\" xmlns:n=\"urn:test-n\">"
        "<Keep n:x=\"1\">&greeting;&elem;</Keep><!--comment--></Root>";
    static const xmlSecNodeSetType treeTypes[] = {
        xmlSecNodeSetTree,
        xmlSecNodeSetTreeWithoutComments,
        xmlSecNodeSetTreeInvert,
        xmlSecNodeSetTreeWithoutCommentsInvert
    };
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr keep;
    xmlNodePtr child;
    xmlNodePtr dtd = NULL;
    xmlNodePtr entityGreeting = NULL;
    xmlNodePtr entityElem = NULL;
    xmlNodePtr attrDecl = NULL;
    xmlNodePtr cur;
    xmlAttrPtr defaultAttr = NULL;
    xmlAttrPtr attr;
    xmlNodeSetPtr nodes;
    xmlSecNodeSetPtr nset;
    xmlChar* value;
    size_t ti;
    int phase;
    int ret;
    int failed = 0;

    testStart("DTD and entity declaration nodes are not node-set members");

    doc = nodesetTestParseDoc(xml);
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    keep = (root != NULL) ? nodesetTestFindChild(root, BAD_CAST "Keep") : NULL;
    child = (keep != NULL) ? nodesetTestFindChild(keep, BAD_CAST "Child") : NULL;
    for(cur = doc->children; cur != NULL; cur = cur->next) {
        if(cur->type == XML_DTD_NODE) {
            dtd = cur;
            break;
        }
    }
    for(cur = ((dtd != NULL) ? dtd->children : NULL); cur != NULL; cur = cur->next) {
        if(cur->type == XML_ENTITY_DECL) {
            if(xmlStrEqual(cur->name, BAD_CAST "greeting")) {
                entityGreeting = cur;
            } else if(xmlStrEqual(cur->name, BAD_CAST "elem")) {
                entityElem = cur;
            }
        } else if((cur->type == XML_ATTRIBUTE_DECL) && (attrDecl == NULL)) {
            attrDecl = cur;
        }
    }
    for(attr = ((root != NULL) ? root->properties : NULL); attr != NULL; attr = attr->next) {
        if(xmlStrEqual(attr->name, BAD_CAST "defaultAttr")) {
            defaultAttr = attr;
            break;
        }
    }
    value = (root != NULL) ? xmlGetProp(root, BAD_CAST "attr") : NULL;
    if((root == NULL) || (keep == NULL) || (child == NULL) || (dtd == NULL) ||
       (entityGreeting == NULL) || (entityElem == NULL) || (attrDecl == NULL) ||
       (defaultAttr == NULL) || (value == NULL) || (xmlStrEqual(value, BAD_CAST "hello") == 0)) {
        testLog("Error: failed to prepare DTD node-set test data\n");
        if(value != NULL) {
            xmlFree(value);
        }
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }
    xmlFree(value);

    /* the empty URI node set built by xmlSecNodeSetGetChildren() (and the
     * whole-document node set used by the transforms context) must include
     * the expanded XPath nodes but not the DTD, entity or attribute
     * declarations, before and after optimization */
    for(ti = 0; !failed && (ti < 2); ++ti) {
        if(ti == 0) {
            nset = xmlSecNodeSetGetChildren(doc, NULL, 0, 0);
        } else {
            nset = xmlSecNodeSetCreate(doc, NULL, xmlSecNodeSetTreeWithoutComments);
        }
        if(nset == NULL) {
            testLog("Error: failed to create whole-document node set %d\n", (int)ti);
            failed = 1;
            break;
        }
        if((ti == 0) && ((nset->nodes == NULL) || (nset->nodes->nodeNr != 1) ||
           (nset->nodes->nodeTab == NULL) || (nset->nodes->nodeTab[0]->type != XML_ELEMENT_NODE))) {
            testLog("Error: xmlSecNodeSetGetChildren included non-XPath doc children "
                "(nodeNr=%d)\n", (nset->nodes != NULL) ? nset->nodes->nodeNr : -1);
            failed = 1;
            xmlSecNodeSetDestroy(nset);
            break;
        }
        for(phase = 0; (phase < 2) && !failed; ++phase) {
            if(phase == 1) {
                ret = xmlSecNodeSetMaterializeNodes(nset);
                if(ret < 0) {
                    testLog("Error: xmlSecNodeSetMaterializeNodes failed for whole-document set %d\n",
                        (int)ti);
                    failed = 1;
                    break;
                }
            }
            if((xmlSecNodeSetContains(nset, root, (xmlNodePtr)doc) != 1) ||
               (xmlSecNodeSetContains(nset, keep, root) != 1) ||
               (xmlSecNodeSetContains(nset, child, keep) != 1) ||
               (xmlSecNodeSetContains(nset, (xmlNodePtr)defaultAttr, root) != 1) ||
               (xmlSecNodeSetContains(nset, dtd, (xmlNodePtr)doc) != 0) ||
               (xmlSecNodeSetContains(nset, entityGreeting, dtd) != 0) ||
               (xmlSecNodeSetContains(nset, entityElem, dtd) != 0) ||
               (xmlSecNodeSetContains(nset, attrDecl, dtd) != 0)) {
                testLog("Error: whole-document node set %d membership is wrong "
                    "(phase=%d, dtd=%d, entity=%d, attrDecl=%d)\n",
                    (int)ti, phase,
                    xmlSecNodeSetContains(nset, dtd, (xmlNodePtr)doc),
                    xmlSecNodeSetContains(nset, entityGreeting, dtd),
                    xmlSecNodeSetContains(nset, attrDecl, dtd));
                failed = 1;
                break;
            }
        }
        xmlSecNodeSetDestroy(nset);
    }

    /* a Tree set seeded with the document node covers every XPath node, but
     * never the declarations; an inverted Tree set must not turn them into
     * visible nodes either */
    for(ti = 0; !failed && (ti < sizeof(treeTypes) / sizeof(treeTypes[0])); ++ti) {
        int visible = ((treeTypes[ti] == xmlSecNodeSetTree) ||
                       (treeTypes[ti] == xmlSecNodeSetTreeWithoutComments)) ? 1 : 0;

        nodes = xmlXPathNodeSetCreate((xmlNodePtr)doc);
        if(nodes == NULL) {
            testLog("Error: failed to create XPath node set for type %d\n", (int)treeTypes[ti]);
            failed = 1;
            break;
        }
        nset = xmlSecNodeSetCreate(doc, nodes, treeTypes[ti]);
        if(nset == NULL) {
            testLog("Error: failed to create xmlsec node set for type %d\n", (int)treeTypes[ti]);
            xmlXPathFreeNodeSet(nodes);
            failed = 1;
            break;
        }
        for(phase = 0; (phase < 2) && !failed; ++phase) {
            if(phase == 1) {
                ret = xmlSecNodeSetMaterializeNodes(nset);
                if(ret < 0) {
                    testLog("Error: xmlSecNodeSetMaterializeNodes failed for type %d\n",
                        (int)treeTypes[ti]);
                    failed = 1;
                    break;
                }
            }
            if((xmlSecNodeSetContains(nset, root, (xmlNodePtr)doc) != visible) ||
               (xmlSecNodeSetContains(nset, keep, root) != visible) ||
               (xmlSecNodeSetContains(nset, child, keep) != visible) ||
               (xmlSecNodeSetContains(nset, (xmlNodePtr)defaultAttr, root) != visible) ||
               (xmlSecNodeSetContains(nset, dtd, (xmlNodePtr)doc) != 0) ||
               (xmlSecNodeSetContains(nset, entityGreeting, dtd) != 0) ||
               (xmlSecNodeSetContains(nset, entityElem, dtd) != 0) ||
               (xmlSecNodeSetContains(nset, attrDecl, dtd) != 0)) {
                testLog("Error: doc-seeded tree node set type %d membership is wrong "
                    "(phase=%d, visible=%d, dtd=%d, entity=%d)\n",
                    (int)treeTypes[ti], phase, visible,
                    xmlSecNodeSetContains(nset, dtd, (xmlNodePtr)doc),
                    xmlSecNodeSetContains(nset, entityGreeting, dtd));
                failed = 1;
                break;
            }
        }
        xmlSecNodeSetDestroy(nset);
    }

    /* even a node list that explicitly names declaration nodes must not make
     * them members (Normal) or visible through inversion (Invert) */
    for(ti = 0; !failed && (ti < 2); ++ti) {
        xmlSecNodeSetType type = (ti == 0) ? xmlSecNodeSetNormal : xmlSecNodeSetInvert;

        nodes = xmlXPathNodeSetCreate(dtd);
        if((nodes == NULL) ||
           (xmlXPathNodeSetAdd(nodes, entityGreeting) < 0) ||
           (xmlXPathNodeSetAdd(nodes, attrDecl) < 0)) {
            testLog("Error: failed to create declaration XPath node set\n");
            if(nodes != NULL) {
                xmlXPathFreeNodeSet(nodes);
            }
            failed = 1;
            break;
        }
        nset = xmlSecNodeSetCreate(doc, nodes, type);
        if(nset == NULL) {
            testLog("Error: failed to create declaration xmlsec node set\n");
            xmlXPathFreeNodeSet(nodes);
            failed = 1;
            break;
        }
        for(phase = 0; (phase < 2) && !failed; ++phase) {
            if(phase == 1) {
                ret = xmlSecNodeSetMaterializeNodes(nset);
                if(ret < 0) {
                    testLog("Error: xmlSecNodeSetMaterializeNodes failed for declaration set\n");
                    failed = 1;
                    break;
                }
            }
            if((xmlSecNodeSetContains(nset, dtd, (xmlNodePtr)doc) != 0) ||
               (xmlSecNodeSetContains(nset, entityGreeting, dtd) != 0) ||
               (xmlSecNodeSetContains(nset, attrDecl, dtd) != 0)) {
                testLog("Error: explicit declaration node was a member of type %d "
                    "(phase=%d, dtd=%d, entity=%d, attrDecl=%d)\n",
                    (int)type, phase,
                    xmlSecNodeSetContains(nset, dtd, (xmlNodePtr)doc),
                    xmlSecNodeSetContains(nset, entityGreeting, dtd),
                    xmlSecNodeSetContains(nset, attrDecl, dtd));
                failed = 1;
                break;
            }
        }
        xmlSecNodeSetDestroy(nset);
    }

    xmlFreeDoc(doc);
    if(failed) {
        testFinishedFailure();
    } else {
        testFinishedSuccess();
    }
}

/* Unexpanded entity references are not part of the XPath data model either
 * (XPath 1.0 section 5). The documents used by transforms are expected to be
 * parsed with XML_PARSE_NOENT, but a caller may pass a tree parsed without it;
 * the entity reference nodes, their shared entity declarations, and the
 * declarations under the DTD must still not become node-set members or walk
 * results. */
static void
test_xmlSecNodeSetContains_unexpanded_entity_nodes_excluded(void) {
    static const char xml[] =
        "<!DOCTYPE Root [<!ENTITY greeting \"hello\">]>"
        "<Root attr=\"&greeting;\">&greeting;</Root>";
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodePtr dtd = NULL;
    xmlNodePtr entityDecl = NULL;
    xmlNodePtr entityRef;
    xmlNodePtr attrRef = NULL;
    xmlNodePtr cur;
    xmlAttrPtr attr;
    xmlAttrPtr targetAttr = NULL;
    xmlNodeSetPtr nodes;
    xmlSecNodeSetPtr nset;
    struct nodesetWalkStats stats;
    int phase;
    int ret;
    int failed = 0;

    testStart("unexpanded entity reference and declaration nodes are not node-set members");

    doc = xmlReadMemory(xml, (int)strlen(xml), "nodeset-test.xml", NULL,
        xmlSecParserGetDefaultOptions() & ~XML_PARSE_NOENT);
    if(doc == NULL) {
        testLog("Error: failed to parse XML without NOENT\n");
        testFinishedFailure();
        return;
    }

    root = xmlDocGetRootElement(doc);
    for(cur = doc->children; cur != NULL; cur = cur->next) {
        if(cur->type == XML_DTD_NODE) {
            dtd = cur;
            break;
        }
    }
    for(cur = ((dtd != NULL) ? dtd->children : NULL); cur != NULL; cur = cur->next) {
        if(cur->type == XML_ENTITY_DECL) {
            entityDecl = cur;
            break;
        }
    }
    entityRef = (root != NULL) ? nodesetTestFindChildByType(root, XML_ENTITY_REF_NODE) : NULL;
    for(attr = ((root != NULL) ? root->properties : NULL); attr != NULL; attr = attr->next) {
        if(xmlStrEqual(attr->name, BAD_CAST "attr")) {
            targetAttr = attr;
            attrRef = attr->children;
            break;
        }
    }
    if((root == NULL) || (dtd == NULL) || (entityDecl == NULL) || (entityRef == NULL) ||
       (targetAttr == NULL) || (attrRef == NULL) || (attrRef->type != XML_ENTITY_REF_NODE)) {
        testLog("Error: failed to prepare unexpanded entity test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    for(phase = 0; (phase < 2) && !failed; ++phase) {
        xmlSecNodeSetType type = (phase == 0) ? xmlSecNodeSetTreeWithoutComments : xmlSecNodeSetTree;
        int withOptimize;

        for(withOptimize = 0; (withOptimize < 2) && !failed; ++withOptimize) {
            nodes = xmlXPathNodeSetCreate((xmlNodePtr)doc);
            if(nodes == NULL) {
                testLog("Error: failed to create XPath node set\n");
                failed = 1;
                break;
            }
            nset = xmlSecNodeSetCreate(doc, nodes, type);
            if(nset == NULL) {
                testLog("Error: failed to create xmlsec node set\n");
                xmlXPathFreeNodeSet(nodes);
                failed = 1;
                break;
            }
            if(withOptimize != 0) {
                ret = xmlSecNodeSetMaterializeNodes(nset);
                if(ret < 0) {
                    testLog("Error: xmlSecNodeSetMaterializeNodes failed\n");
                    xmlSecNodeSetDestroy(nset);
                    failed = 1;
                    break;
                }
            }
            if((xmlSecNodeSetContains(nset, root, (xmlNodePtr)doc) != 1) ||
               (xmlSecNodeSetContains(nset, (xmlNodePtr)targetAttr, root) != 1) ||
               (xmlSecNodeSetContains(nset, entityRef, root) != 0) ||
               (xmlSecNodeSetContains(nset, attrRef, (xmlNodePtr)targetAttr) != 0) ||
               (xmlSecNodeSetContains(nset, entityDecl, dtd) != 0) ||
               (xmlSecNodeSetContains(nset, dtd, (xmlNodePtr)doc) != 0)) {
                testLog("Error: unexpanded entity node-set membership is wrong "
                    "(type=%d, optimize=%d, ref=%d, attrRef=%d, decl=%d, dtd=%d)\n",
                    (int)type, withOptimize,
                    xmlSecNodeSetContains(nset, entityRef, root),
                    xmlSecNodeSetContains(nset, attrRef, (xmlNodePtr)targetAttr),
                    xmlSecNodeSetContains(nset, entityDecl, dtd),
                    xmlSecNodeSetContains(nset, dtd, (xmlNodePtr)doc));
                xmlSecNodeSetDestroy(nset);
                failed = 1;
                break;
            }
            xmlSecNodeSetDestroy(nset);
        }
    }

    /* walking a whole-document node set must not visit the entity reference,
     * its declaration or the DTD */
    if(!failed) {
        nset = xmlSecNodeSetCreate(doc, NULL, xmlSecNodeSetTreeWithoutComments);
        if(nset == NULL) {
            testLog("Error: failed to create whole-document node set\n");
            failed = 1;
        } else {
            memset(&stats, 0, sizeof(stats));
            ret = xmlSecNodeSetWalk(nset, nodesetTestWalkStatsCallback, &stats);
            if((ret < 0) || (stats.declarations != 0) || (stats.elements != 1) ||
               (stats.attributes != 1) || (stats.text != 0)) {
                testLog("Error: unexpanded entity walk is wrong "
                    "(ret=%d total=%d decl=%d elem=%d attr=%d text=%d)\n",
                    ret, stats.total, stats.declarations, stats.elements,
                    stats.attributes, stats.text);
                failed = 1;
            }
            xmlSecNodeSetDestroy(nset);
        }
    }

    xmlFreeDoc(doc);
    if(failed) {
        testFinishedFailure();
    } else {
        testFinishedSuccess();
    }
}

static void
test_xmlSecNodeSetWalk_dtd_nodes_excluded(void) {
    static const char xml[] =
        "<!DOCTYPE Root [\n"
        "  <!ENTITY greeting \"hello\">\n"
        "  <!ENTITY elem \"<Child>nested</Child>\">\n"
        "  <!ATTLIST Root defaultAttr CDATA \"default\">\n"
        "  <!ATTLIST Root id ID #IMPLIED>\n"
        "]>\n"
        "<Root id=\"root\" attr=\"&greeting;\" xmlns:n=\"urn:test-n\">"
        "<Keep n:x=\"1\">&greeting;&elem;</Keep><!--comment--></Root>";
    xmlDocPtr doc;
    xmlNodePtr root;
    xmlNodeSetPtr nodes;
    xmlSecNodeSetPtr nset;
    struct nodesetWalkStats stats;
    int ret;
    int phase;
    int variant;
    int failed = 0;

    testStart("xmlSecNodeSetWalk does not visit DTD/entity declaration nodes");

    doc = nodesetTestParseDoc(xml);
    if(doc == NULL) {
        testFinishedFailure();
        return;
    }
    root = xmlDocGetRootElement(doc);
    if(root == NULL) {
        testLog("Error: failed to prepare DTD walk test data\n");
        xmlFreeDoc(doc);
        testFinishedFailure();
        return;
    }

    for(variant = 0; (variant < 3) && !failed; ++variant) {
        /* variant 0: empty URI node set with the DTD in its top-level seed list;
         * variant 1: whole-document node set (NULL seed list);
         * variant 2: Tree set seeded with the document node */
        if(variant == 0) {
            nset = xmlSecNodeSetGetChildren(doc, NULL, 0, 0);
        } else if(variant == 1) {
            nset = xmlSecNodeSetCreate(doc, NULL, xmlSecNodeSetTreeWithoutComments);
        } else {
            nodes = xmlXPathNodeSetCreate((xmlNodePtr)doc);
            if(nodes == NULL) {
                testLog("Error: failed to create doc seed node set\n");
                failed = 1;
                break;
            }
            nset = xmlSecNodeSetCreate(doc, nodes, xmlSecNodeSetTree);
            if(nset == NULL) {
                xmlXPathFreeNodeSet(nodes);
                failed = 1;
                break;
            }
        }
        if(nset == NULL) {
            testLog("Error: failed to create walk node set variant %d\n", variant);
            failed = 1;
            break;
        }
        for(phase = 0; (phase < 2) && !failed; ++phase) {
            if(phase == 1) {
                ret = xmlSecNodeSetMaterializeNodes(nset);
                if(ret < 0) {
                    testLog("Error: xmlSecNodeSetMaterializeNodes failed for walk variant %d\n", variant);
                    failed = 1;
                    break;
                }
            }
            memset(&stats, 0, sizeof(stats));
            ret = xmlSecNodeSetWalk(nset, nodesetTestWalkStatsCallback, &stats);
            if((ret < 0) || (stats.declarations != 0) || (stats.elements != 3) ||
               (stats.attributes != 4) || (stats.namespaces == 0) ||
               (stats.text != 2) || (stats.comments != ((variant == 2) ? 1 : 0))) {
                testLog("Error: DTD walk variant %d phase %d is wrong "
                    "(ret=%d total=%d decl=%d elem=%d attr=%d ns=%d text=%d comments=%d)\n",
                    variant, phase, ret, stats.total, stats.declarations,
                    stats.elements, stats.attributes, stats.namespaces,
                    stats.text, stats.comments);
                failed = 1;
                break;
            }
        }
        xmlSecNodeSetDestroy(nset);
    }

    xmlFreeDoc(doc);
    if(failed) {
        testFinishedFailure();
    } else {
        testFinishedSuccess();
    }
}

int
test_nodeset(void) {
    int success = 1;

    testGroupStart("xmlSecNodeSetCreate");
    test_xmlSecNodeSetCreate_destroy_doc_destroy();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecNodeSetContains");
    test_xmlSecNodeSetContains_null_nodeset_allows_node();
    test_xmlSecNodeSetContains_doc_node_in_tree_set_covers_whole_document();
    test_xmlSecNodeSetContains_namespace_with_attribute_parent_matches_element_form();
    test_xmlSecNodeSetContains_namespace_with_attribute_parent_ignores_the_attribute();
    test_xmlSecNodeSetContains_namespace_with_null_parent_consults_the_node_list();
    test_xmlSecNodeSetMaterializeNodes_normal_and_invert();
    test_xmlSecNodeSetMaterializeNodes_tree_types();
    test_xmlSecNodeSetContains_dtd_nodes_excluded();
    test_xmlSecNodeSetContains_unexpanded_entity_nodes_excluded();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecNodeSetGetChildren");
    test_xmlSecNodeSetGetChildren_without_comments_contains_subtree();
    test_xmlSecNodeSetGetChildren_invert_excludes_subtree();
    test_xmlSecNodeSetGetChildren_document_node_parent();
    test_xmlSecNodeSetGetChildren_namespace_node_parent();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecNodeSetAdd");
    test_xmlSecNodeSetAdd_subtraction_removes_subtree();
    test_xmlSecNodeSetAdd_union_head_is_absolute_set();
    test_xmlSecNodeSetAdd_union_after_subtraction_keeps_base_set();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecNodeSetWalk");
    test_xmlSecNodeSetWalk_visits_elements_attributes_and_namespaces();
    test_xmlSecNodeSetWalk_deduplicates_overlapping_subtrees();
    test_xmlSecNodeSetWalk_normal_set_visits_each_node_once();
    test_xmlSecNodeSetWalk_skips_descendants_listed_before_ancestors();
    test_xmlSecNodeSetWalk_visits_nested_chain_once();
    test_xmlSecNodeSetWalk_combined_intersection_visits_each_node_once();
    test_xmlSecNodeSetWalk_doc_node_in_set_visits_each_node_once();
    test_xmlSecNodeSetWalk_doc_node_in_tree_set_covers_whole_document();
    test_xmlSecNodeSetWalk_dtd_nodes_excluded();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecNodeSetDumpTextNodes");
    test_xmlSecNodeSetDumpTextNodes_preserves_document_order();
    test_xmlSecNodeSetDumpTextNodes_preserves_document_order_normal_set();
    test_xmlSecNodeSetDumpTextNodes_preserves_document_order_tree_set();
    test_xmlSecNodeSetDumpTextNodes_includes_cdata_sections();
    test_xmlSecNodeSetDumpTextNodes_includes_cdata_sections_normal_set();
    if(testGroupFinished() != 1) { success = 0; }

    testGroupStart("xmlSecNodeSetDuplicate");
    test_xmlSecNodeSetDuplicate_normal_set();
    test_xmlSecNodeSetDuplicate_combined_list_preserves_membership();
    test_xmlSecNodeSetDuplicate_does_not_adopt_doc();
    test_xmlSecNodeSetDuplicate_walk_matches_original();
    if(testGroupFinished() != 1) { success = 0; }

    return(success);
}
