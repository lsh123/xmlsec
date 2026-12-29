/*
 * xmlsec XML Digital Signature verification fuzz target.
 *
 * The existing xmlsec_target.c only parses XML (xmlSecParseMemory); this drives
 * xmlSecDSigCtxVerify() to exercise <Signature> parsing, c14n, base64/digest
 * transforms, reference resolution and X509 key processing. A fixed self-signed
 * cert is loaded as trusted so the key-resolution paths run. Network and
 * external-entity loading are disabled so the harness stays offline.
 */
#include <assert.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/xmlerror.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/xmldsig.h>
#include <xmlsec/parser.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/errors.h>
#include <xmlsec/strings.h>

#include <xmlsec/openssl/app.h>
#include <xmlsec/openssl/crypto.h>

#ifndef XMLSEC_NO_XMLDSIG
/* Fixed self-signed RSA test certificate (PEM), stored as individual lines so
 * the source contains no backslash-escape sequences; the PEM is re-assembled
 * (with real newline characters) at runtime. Loaded as a trusted cert so the
 * X509 key-resolution path is exercised during verification. */
static const char* const g_cert_lines[] = {
    "-----BEGIN CERTIFICATE-----",
    "MIIDDzCCAfegAwIBAgIUCnv9ljdf65kswXi7sntLjL2/IcowDQYJKoZIhvcNAQEL",
    "BQAwFjEUMBIGA1UEAwwLeG1sc2VjLWZ1enowIBcNMjYwNjA4MTM1OTM0WhgPMjEy",
    "NjA1MTUxMzU5MzRaMBYxFDASBgNVBAMMC3htbHNlYy1mdXp6MIIBIjANBgkqhkiG",
    "9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxfMDmHVegLXYCSYrcmGMCufRsh+XLOqQvpUR",
    "/mQa/1b9lvXYuYtLRKD3JLGdpzmsiXj68qi01sf0+bYdQ1KwXrVnBnSv0WZMOVU0",
    "6gtWDzpn+XOb4S3sW2wlJM6TkWKNtGhp2wsJ/hZyAlILOI+6i9mGXt4hsAAhKx0n",
    "3VDzYgakx1uu6YMd8X58stKdcKeYqGPQA3ZlBlrhSzG+H0q/uCGvegp8QJEa+7Hn",
    "aYS1dg3BnxLp+IM70hvh6oXWhTw7wPGa3dJi8uP4lYAwPKTUWql/Mzf6WXMg6w+d",
    "C/89Ei/5KjHLj/2mVKWDqwku+4scnjpaPjSKNCBT/AVz+onXDwIDAQABo1MwUTAd",
    "BgNVHQ4EFgQUsUjvD4/BRfNY7AYU4t+3sywgKKswHwYDVR0jBBgwFoAUsUjvD4/B",
    "RfNY7AYU4t+3sywgKKswDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOC",
    "AQEAqHDR2Q5RFqx2CKyXWNmd4f5bE7CJDxZCdpQGeiI+oZ6/JvfZTQ3bsbKbM8H+",
    "wLIgwxse7kNueANm97ntD6IxjQklX/NQNbvwkQMXTTl0ZisaI+2nNGrCUye5geQl",
    "J1OfZBLo3+ZEToFPKGNsrbPddZyJLO9LiRt8H1Ih9S1kU8OYivF5EhgSf7DVdAEk",
    "zE+zVJYPjWHNsYXRFhZ5gdN5zJ08Ijw3DZkbJ5wiluD3OYCwB/tjFZWbmEgE17ZI",
    "a59WDB1hYhzZzydviAuh92S1nvCHUuD7PKLVu71Yq3UEpdZt4xvo3pmjn9YhxEH2",
    "O/g/u3qLP1y9nuevc1IKYs0LwQ==",
    "-----END CERTIFICATE-----",
};
#define G_CERT_NLINES ((int)(sizeof(g_cert_lines) / sizeof(g_cert_lines[0])))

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

    /* Silence libxml2 and xmlsec error spam. */
    xmlSetGenericErrorFunc(NULL, &ignore_error);
    xmlSecErrorsSetCallback(&ignore_xmlsec_error);


    /* xmlSecParseMemory() parses with the process-wide default options, which
     * include XML_PARSE_HUGE (see src/parser.c). Fuzz inputs are small, so the
     * relaxation is unnecessary; XML_PARSE_HUGE raises the parser depth limit
     * from 256 to 2048, which still risks stack exhaustion on deeply nested
     * fuzz input. */
    options = xmlSecParserGetDefaultOptions();
    options &= ~XML_PARSE_HUGE;
    options |= XML_PARSE_PEDANTIC | XML_PARSE_NONET;
    xmlSecParserSetDefaultOptions(options);


    /* Build a keys manager once and load the fixed trusted cert into it. */
    g_mngr = xmlSecKeysMngrCreate();
    if (g_mngr == NULL) {
        xmlSecOpenSSLShutdown();
        xmlSecOpenSSLAppShutdown();
        xmlSecShutdown();
        return -1;
    }
    if (xmlSecOpenSSLAppDefaultKeysMngrInit(g_mngr) < 0) {
        xmlSecKeysMngrDestroy(g_mngr);
        g_mngr = NULL;
        xmlSecOpenSSLShutdown();
        xmlSecOpenSSLAppShutdown();
        xmlSecShutdown();
        return -1;
    }
    /* Re-assemble the PEM cert (with real newline characters) into a buffer. */
    {
        char pem[4096];
        size_t off = 0;
        int i;
        for (i = 0; i < G_CERT_NLINES; ++i) {
            size_t len = strlen(g_cert_lines[i]);
            if (off + len + 1 > sizeof(pem)) {
                break;
            }
            memcpy(pem + off, g_cert_lines[i], len);
            off += len;
            pem[off++] = 0x0A;  /* newline; avoid escape sequences (see note above) */
        }
#ifndef XMLSEC_NO_X509
        if (xmlSecOpenSSLAppKeysMngrCertLoadMemory(g_mngr,
            (const xmlSecByte*)pem, (xmlSecSize)off,
            xmlSecKeyDataFormatCertPem, xmlSecKeyDataTypeTrusted) < 0) {
            fprintf(stderr, "xmlsec_dsig_verify_target: failed to load the embedded trusted cert\n");
            xmlSecKeysMngrDestroy(g_mngr);
            g_mngr = NULL;
            xmlSecOpenSSLShutdown();
            xmlSecOpenSSLAppShutdown();
            xmlSecShutdown();
            return -1;
        }
#endif /* XMLSEC_NO_X509 */
    }

    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const xmlChar* ids[] = { BAD_CAST "Id", NULL };
    xmlDocPtr doc = NULL;
    xmlNodePtr node = NULL;
    xmlSecDSigCtxPtr dsigCtx = NULL;
    xmlSecKeyInfoCtxPtr keyInfoCtx = NULL;
    xmlSecTransformCtxPtr retrievalMethodCtx = NULL;
    xmlSecTransformCtxPtr keyInfoReferenceCtx = NULL;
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
    if (doc == NULL || xmlDocGetRootElement(doc) == NULL) {
        if (doc != NULL) xmlFreeDoc(doc);
        return 0;
    }

    /* Locate the <Signature> node. */
    node = xmlSecFindNode(xmlDocGetRootElement(doc), xmlSecNodeSignature, xmlSecDSigNs);
    if (node == NULL) {
        xmlFreeDoc(doc);
        return 0;
    }

    /* Register ID attributes so same-document URI="#id" references resolve:
     * libxml2 only auto-registers DTD-declared IDs, and fuzzer inputs carry
     * no DTD. */
    ret = xmlSecAddIDsWithNs(doc, xmlDocGetRootElement(doc), ids, NULL);
    if(ret < 0) {
        xmlFreeDoc(doc);
        return 0;
    }

    dsigCtx = xmlSecDSigCtxCreate(g_mngr);
    if (dsigCtx == NULL) {
        xmlFreeDoc(doc);
        return 0;
    }

    /* Restrict reference URIs to same-document / empty: never fetch remote or
     * local files. The library defaults already impose the same
     * restrictions, so these assignments are defensive redundancy. */
    (void)xmlSecDSigCtxSetEnabledReferenceUris(dsigCtx,
        xmlSecTransformUriTypeEmpty | xmlSecTransformUriTypeSameDocument);
    /* Also restrict key-info reference / retrieval-method processing so that
     * <RetrievalMethod>/<KeyInfoReference> cannot fetch remote or local data. */
    keyInfoCtx = xmlSecDSigCtxGetKeyInfoReadCtx(dsigCtx);
    assert(keyInfoCtx);
    retrievalMethodCtx = xmlSecKeyInfoCtxEnsureRetrievalMethodCtx(keyInfoCtx);
    assert(retrievalMethodCtx);
    keyInfoReferenceCtx = xmlSecKeyInfoCtxEnsureKeyInfoReferenceCtx(keyInfoCtx);
    assert(keyInfoReferenceCtx);
    (void)xmlSecTransformCtxSetEnabledUris(retrievalMethodCtx,
        xmlSecTransformUriTypeEmpty | xmlSecTransformUriTypeSameDocument);
    (void)xmlSecTransformCtxSetEnabledUris(keyInfoReferenceCtx,
        xmlSecTransformUriTypeEmpty | xmlSecTransformUriTypeSameDocument);

    /* Drive verification. Return value / status are intentionally ignored:
     * the goal is to exercise the parsing + transform code paths. */
    (void)xmlSecDSigCtxVerify(dsigCtx, node);

    xmlSecDSigCtxDestroy(dsigCtx);
    xmlFreeDoc(doc);
    return 0;
}

#else /* XMLSEC_NO_XMLDSIG */
/* XML Digital Signature support is disabled, so there is nothing to fuzz.
 * Provide a no-op entry point so the target still compiles and links when
 * built against a feature-disabled configuration. */
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    (void)data;
    (void)size;
    return 0;
}
#endif /* XMLSEC_NO_XMLDSIG */
