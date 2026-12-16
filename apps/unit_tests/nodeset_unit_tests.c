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
#include <xmlsec/nodeset.h>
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
};

static int
nodesetTestWalkStatsCallback(xmlSecNodeSetPtr nset,
    xmlNodePtr cur,
    xmlNodePtr parent,
    void* data) {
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
 * docs in include/xmlsec/nodeset.h) and the document node itself is reported as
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
 * include/xmlsec/nodeset.h and the fast path in src/nodeset.c, which walks all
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
