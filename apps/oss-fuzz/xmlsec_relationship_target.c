/*
 * xmlsec OPC Relationship Transform fuzz target.
 *
 * The input is a single XML document containing a ds:Transform configuration
 * and an OPC Relationships element. The relationship subtree is copied into a
 * separate in-memory document before execution, matching the transform's real
 * input model without allowing file or network access.
 */
#include <limits.h>
#include <stddef.h>
#include <stdint.h>

#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/xmlerror.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/errors.h>
#include <xmlsec/strings.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/parser.h>

/* needed for internal functions tested in this file */
#define XMLSEC_ALLOW_PRIVATE_HEADERS    1
#include <xmlsec/private/nodeset.h>
#include <xmlsec/private/transforms_ctx.h>

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

static int g_initialized = 0;
static int g_init_failed = 0;

static void ignore_error(void* ctx, const char* msg, ...) {
    (void)ctx;
    (void)msg;
}

static void ignore_xmlsec_error(const char* file, int line, const char* func,
                                const char* errorObject, const char* errorSubject,
                                int reason, const char* msg) {
    (void)file;
    (void)line;
    (void)func;
    (void)errorObject;
    (void)errorSubject;
    (void)reason;
    (void)msg;
}

static int do_init(void) {
    int options;

    xmlInitParser();

    if (xmlSecInit() < 0) {
        return -1;
    }
    if (xmlSecCheckVersion() != 1) {
        xmlSecShutdown();
        return -1;
    }

    xmlSetGenericErrorFunc(NULL, &ignore_error);
    xmlSecErrorsSetCallback(&ignore_xmlsec_error);

    /* xmlReadMemory() parses with the process-wide default options, which
     * include XML_PARSE_HUGE (see src/parser.c). Fuzz inputs are small, so the
     * relaxation is unnecessary; XML_PARSE_HUGE raises the parser depth limit
     * from 256 to 2048, which still risks stack exhaustion on deeply nested
     * fuzz input. */
    options = xmlSecParserGetDefaultOptions();
    options &= ~XML_PARSE_HUGE;
    options |= XML_PARSE_PEDANTIC | XML_PARSE_NONET;
    xmlSecParserSetDefaultOptions(options);

    return 0;
}

/* Maximum recursion depth for find_relationships(). The input is parsed with
 * the process-wide default options, with XML_PARSE_HUGE stripped by
 * do_init(), so how deeply the parser allows element nesting depends on the
 * libxml2 version. The cap bounds find_relationships() recursion as
 * defense-in-depth so the stack cannot be exhausted regardless of the
 * parser's element-depth limit. */
#define RELATIONSHIPS_MAX_DEPTH 10000

static xmlNodePtr find_relationships(xmlNodePtr node, int depth) {
    xmlNodePtr cur;

    if (depth >= RELATIONSHIPS_MAX_DEPTH) {
        return NULL;
    }
    for (cur = node; cur != NULL; cur = cur->next) {
        if (cur->type == XML_ELEMENT_NODE && cur->ns != NULL &&
            cur->ns->href != NULL &&
            xmlStrEqual(cur->ns->href, xmlSecRelationshipsNs)) {
            return cur;
        }
        if (cur->children != NULL) {
            xmlNodePtr found = find_relationships(cur->children, depth + 1);
            if (found != NULL) {
                return found;
            }
        }
    }
    return NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    xmlDocPtr input_doc = NULL;
    xmlDocPtr relationships_doc = NULL;
    xmlNodePtr root, oldRoot;
    xmlNodePtr transform_node;
    xmlNodePtr relationships_node;
    xmlNodePtr relationships_copy;
    xmlSecTransformCtxPtr transform_ctx = NULL;
    xmlSecNodeSetPtr nodes = NULL;

    if (!g_initialized) {
        g_init_failed = (do_init() < 0);
        g_initialized = 1;
    }
    if (g_init_failed || size == 0 || size > (size_t)INT_MAX) {
        return 0;
    }

    input_doc = xmlReadMemory((const char*)data, (int)size, "fuzz.xml", NULL, xmlSecParserGetDefaultOptions());
    if (input_doc == NULL || (root = xmlDocGetRootElement(input_doc)) == NULL) {
        goto done;
    }

    transform_node = xmlSecFindNode(root, xmlSecNodeTransform, xmlSecDSigNs);
    relationships_node = find_relationships(root, 0);
    if (transform_node == NULL || relationships_node == NULL) {
        goto done;
    }

    relationships_doc = xmlNewDoc(BAD_CAST "1.0");
    if (relationships_doc == NULL) {
        goto done;
    }
    relationships_copy = xmlDocCopyNode(relationships_node, relationships_doc, 1);
    if (relationships_copy == NULL) {
        goto done;
    }

    /* defensive: relationships_doc was just created with no root, so the
     * set always succeeds and both branches below are unreachable */
    oldRoot = xmlDocSetRootElement(relationships_doc, relationships_copy);
    if (oldRoot != NULL) {
        xmlUnlinkNode(oldRoot);
        xmlFreeNode(oldRoot);
    }
    if (xmlDocGetRootElement(relationships_doc) != relationships_copy) {
        xmlFreeNode(relationships_copy);
        goto done;
    }

    transform_ctx = xmlSecTransformCtxCreate();
    if (transform_ctx == NULL) {
        goto done;
    }
    (void)xmlSecTransformCtxSetEnabledUris(transform_ctx,
        xmlSecTransformUriTypeEmpty | xmlSecTransformUriTypeSameDocument);
    /* Deeper than the library default (16) so that deeply nested
     * Relationships inputs are processed instead of being rejected by the
     * recursion-depth check, which the fuzzer still exercises at greater
     * nesting. */
    (void)xmlSecTransformCtxSetMaxDepth(transform_ctx, 64);
    if (xmlSecTransformCtxNodeRead(transform_ctx, transform_node,
                                   xmlSecTransformUsageDSigTransform) == NULL) {
        goto done;
    }

    nodes = xmlSecNodeSetCreate(relationships_doc, NULL, xmlSecNodeSetTree);
    if (nodes == NULL) {
        goto done;
    }
    (void)xmlSecTransformCtxXmlExecute(transform_ctx, nodes);

done:
    if (transform_ctx != NULL) {
        xmlSecTransformCtxDestroy(transform_ctx);
    }
    if (nodes != NULL) {
        xmlSecNodeSetDestroy(nodes);
    }
    if (relationships_doc != NULL) {
        xmlFreeDoc(relationships_doc);
    }
    if (input_doc != NULL) {
        xmlFreeDoc(input_doc);
    }
    return 0;
}