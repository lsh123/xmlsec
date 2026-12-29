/*
 * xmlsec <dsig:KeyInfo /> reader fuzz target.
 *
 * xmlsec_target.c only parses XML (xmlSecParseMemory), and the dsig target
 * needs a whole well-formed signature before it reaches any key handling. This
 * target calls xmlSecKeyInfoNodeRead() on a <KeyInfo> element directly, which
 * is reachable from a very small document, so a mutator makes progress from the
 * first input.
 *
 * An initialized, empty keys manager enables X509Data child processing without
 * trusting input certificates. A general-key pass accepts KeyValue classes;
 * a separate fresh AES pass preserves EncryptedKey's concrete extraction
 * requirement. No private keys or trust anchors are installed.
 *
 * External fetches are disabled, so the target stays offline.
 */
#include <assert.h>
#include <stdint.h>
#include <stddef.h>
#include <limits.h>

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/xmlerror.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/keys.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/parser.h>
#include <xmlsec/keysdata.h>
#include <xmlsec/errors.h>
#include <xmlsec/strings.h>

#include <xmlsec/openssl/app.h>
#include <xmlsec/openssl/crypto.h>

/* needed for internal functions tested in this file */
#define XMLSEC_ALLOW_PRIVATE_HEADERS    1
#include <xmlsec/private/keyinfo.h>


static int g_initialized = 0;
/* Set when do_init() fails, so a failed one-time init is not retried on
 * every input. */
static int g_init_failed = 0;
static xmlSecKeysMngrPtr g_mngr = NULL;

static void ignore_error(void* ctx, const char* msg, ...) {
    (void)ctx; (void)msg;
}

static void ignore_xmlsec_error(const char* file, int line, const char* func,
                                const char* errorObject, const char* errorSubject,
                                int reason, const char* msg) {
    (void)file; (void)line; (void)func;
    (void)errorObject; (void)errorSubject; (void)reason; (void)msg;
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
    if (xmlSecOpenSSLAppInit(NULL) < 0) {
        xmlSecShutdown();
        return -1;
    }
    if (xmlSecOpenSSLInit() < 0) {
        xmlSecOpenSSLShutdown();
        xmlSecOpenSSLAppShutdown();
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

    g_mngr = xmlSecKeysMngrCreate();
    if (g_mngr == NULL) {
        goto fail;
    }
    if (xmlSecOpenSSLAppDefaultKeysMngrInit(g_mngr) < 0) {
        xmlSecKeysMngrDestroy(g_mngr);
        g_mngr = NULL;
        goto fail;
    }
    return 0;

fail:
    xmlSecOpenSSLShutdown();
    xmlSecOpenSSLAppShutdown();
    xmlSecShutdown();
    return -1;
}

static void read_keyinfo(xmlNodePtr node, xmlSecKeyDataId keyId) {
    xmlSecKeyPtr key = NULL;
    xmlSecKeyInfoCtxPtr keyInfoCtx = NULL;
    xmlSecKeyReqPtr keyReq = NULL;
    xmlSecTransformCtxPtr retrievalMethodCtx = NULL;
    xmlSecTransformCtxPtr keyInfoReferenceCtx = NULL;

    key = xmlSecKeyCreate();
    if (key == NULL) {
        return;
    }
    keyInfoCtx = xmlSecKeyInfoCtxCreate(g_mngr);
    if (keyInfoCtx == NULL) {
        xmlSecKeyDestroy(key);
        return;
    }
    keyReq = xmlSecKeyInfoCtxGetKeyReq(keyInfoCtx);
    assert(keyReq);
    retrievalMethodCtx = xmlSecKeyInfoCtxEnsureRetrievalMethodCtx(keyInfoCtx);
    assert(retrievalMethodCtx);
    keyInfoReferenceCtx = xmlSecKeyInfoCtxEnsureKeyInfoReferenceCtx(keyInfoCtx);
    assert(keyInfoReferenceCtx);

    (void)xmlSecKeyInfoCtxSetMode(keyInfoCtx, xmlSecKeyInfoModeRead);
    (void)xmlSecKeyReqSetKeyId(keyReq, keyId);
    (void)xmlSecKeyReqSetKeyType(keyReq, xmlSecKeyDataTypeAny);
    (void)xmlSecKeyReqSetKeyUsage(keyReq, xmlSecKeyUsageAny);
    (void)xmlSecTransformCtxSetEnabledUris(retrievalMethodCtx,
        xmlSecTransformUriTypeEmpty | xmlSecTransformUriTypeSameDocument);
    (void)xmlSecTransformCtxSetEnabledUris(keyInfoReferenceCtx,
        xmlSecTransformUriTypeEmpty | xmlSecTransformUriTypeSameDocument);

    (void)xmlSecKeyInfoNodeRead(node, key, keyInfoCtx);

    xmlSecKeyInfoCtxDestroy(keyInfoCtx);
    xmlSecKeyDestroy(key);
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const xmlChar* ids[] = { BAD_CAST "Id", NULL };
    xmlDocPtr doc = NULL;
    xmlNodePtr root = NULL;
    xmlNodePtr node = NULL;
    int ret;

    if (!g_initialized) {
        g_init_failed = (do_init() < 0);
        g_initialized = 1;
    }
    /* Skip inputs that cannot be represented as the int length expected by
     * xmlReadMemory(). */
    if (g_init_failed || size == 0 || size > (size_t)INT_MAX) {
        return 0;
    }

    /* Parse the document from memory. */
    doc = xmlReadMemory((const char*)data, (int)size, "fuzz.xml", NULL, xmlSecParserGetDefaultOptions());
    if (doc == NULL) {
        return 0;
    }
    root = xmlDocGetRootElement(doc);
    if (root == NULL) {
        xmlFreeDoc(doc);
        return 0;
    }

    /* Accept a bare <KeyInfo> document as well as one that contains it, so a
     * seed does not have to carry a signature wrapper. */
    if (xmlSecCheckNodeName(root, xmlSecNodeKeyInfo, xmlSecDSigNs)) {
        node = root;
    } else {
        node = xmlSecFindNode(root, xmlSecNodeKeyInfo, xmlSecDSigNs);
    }
    if (node == NULL) {
        xmlFreeDoc(doc);
        return 0;
    }

    ret = xmlSecAddIDsWithNs(doc, root, ids, NULL);
    if(ret < 0) {
        xmlFreeDoc(doc);
        return 0;
    }

    read_keyinfo(node, xmlSecKeyDataIdUnknown);
#if !defined(XMLSEC_NO_AES) && !defined(XMLSEC_NO_XMLENC)
    read_keyinfo(node, xmlSecOpenSSLKeyDataAesId);
#endif
    xmlFreeDoc(doc);
    return 0;
}
