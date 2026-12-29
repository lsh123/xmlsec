/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library example: Signing a template file.
 * @details Signs a template file using a key from a PEM file.
 *
 * Usage:
 *
 * \code{.sh}
 *      ./sign1 <tmpl-file> <key-file> [key-name]
 * \endcode
 *
 * Example:
 *
 * \code{.sh}
 *      ./sign1 sign1-tmpl.xml rsakey.pem test-key-name > sign1-res.xml
 * \endcode
 *
 * The resulting signature can be validated using the verify1 example with the
 * public key file:
 *
 * \code{.sh}
 *      ./verify1 sign1-res.xml rsapub.pem test-key-name
 * \endcode
 */
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include <libxml/tree.h>
#include <libxml/xmlmemory.h>
#include <libxml/parser.h>

#ifndef XMLSEC_NO_XSLT
#include <libxslt/xslt.h>
#include <libxslt/security.h>
#endif /* XMLSEC_NO_XSLT */

#include <xmlsec/xmlsec.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/xmldsig.h>
#include <xmlsec/crypto.h>

int sign_file(const char* tmpl_file, const char* key_file, const char* key_name);

int
main(int argc, char **argv) {
    int xmlsec_initialized = 0;
    int xmlsec_crypto_app_initialized = 0;
    int xmlsec_crypto_initialized = 0;
    int res = -1;
    const char* key_name;
#ifndef XMLSEC_NO_XSLT
    xsltSecurityPrefsPtr xsltSecPrefs = NULL;
#endif /* XMLSEC_NO_XSLT */

    assert(argv);

    if((argc != 3) && (argc != 4)) {
        fprintf(stderr, "Error: wrong number of arguments.\n");
        fprintf(stderr, "Usage: %s <tmpl-file> <key-file> [key-name]\n", argv[0]);
        return(1);
    }

    /* Init LibXML2 */
    xmlInitParser();
    LIBXML_TEST_VERSION

    /* Init LibXSLT */
#ifndef XMLSEC_NO_XSLT
    /* disable all XSLT file and network access */
    xsltSecPrefs = xsltNewSecurityPrefs();
    if(xsltSecPrefs == NULL) {
        fprintf(stderr, "Error: failed to create the xslt security prefs\n");
        goto done;
    }
    if(xsltSetSecurityPrefs(xsltSecPrefs,  XSLT_SECPREF_READ_FILE,        xsltSecurityForbid) < 0) {
        fprintf(stderr, "Error: failed to set XSLT security pref READ_FILE\n");
        goto done;
    }
    if(xsltSetSecurityPrefs(xsltSecPrefs,  XSLT_SECPREF_WRITE_FILE,       xsltSecurityForbid) < 0) {
        fprintf(stderr, "Error: failed to set XSLT security pref WRITE_FILE\n");
        goto done;
    }
    if(xsltSetSecurityPrefs(xsltSecPrefs,  XSLT_SECPREF_CREATE_DIRECTORY, xsltSecurityForbid) < 0) {
        fprintf(stderr, "Error: failed to set XSLT security pref CREATE_DIRECTORY\n");
        goto done;
    }
    if(xsltSetSecurityPrefs(xsltSecPrefs,  XSLT_SECPREF_READ_NETWORK,     xsltSecurityForbid) < 0) {
        fprintf(stderr, "Error: failed to set XSLT security pref READ_NETWORK\n");
        goto done;
    }
    if(xsltSetSecurityPrefs(xsltSecPrefs,  XSLT_SECPREF_WRITE_NETWORK,    xsltSecurityForbid) < 0) {
        fprintf(stderr, "Error: failed to set XSLT security pref WRITE_NETWORK\n");
        goto done;
    }
    xsltSetDefaultSecurityPrefs(xsltSecPrefs);
#endif /* XMLSEC_NO_XSLT */

    /* Init XMLSec */
    if(xmlSecInit() < 0) {
        fprintf(stderr, "Error: xmlsec initialization failed.\n");
        goto done;
    }
    xmlsec_initialized = 1;

    /* Check loaded library version */
    if(xmlSecCheckVersion() != 1) {
        fprintf(stderr, "Error: loaded xmlsec library version is not compatible.\n");
        goto done;
    }

    /* Load default crypto engine if we are supporting dynamic
     * loading for xmlsec-crypto libraries. Use the crypto library
     * name ("openssl", "nss", etc.) to load corresponding
     * xmlsec-crypto library.
     */
#ifdef XMLSEC_CRYPTO_DYNAMIC_LOADING
    if(xmlSecCryptoDLLoadLibrary(NULL) < 0) {
        fprintf(stderr, "Error: unable to load default xmlsec-crypto library. Make sure\n"
                        "that you have it installed and check shared libraries path\n"
                        "(LD_LIBRARY_PATH and/or LTDL_LIBRARY_PATH) environment variables.\n");
        goto done;
    }
#endif /* XMLSEC_CRYPTO_DYNAMIC_LOADING */

    /* Init crypto library */
    if(xmlSecCryptoAppInit(NULL) < 0) {
        fprintf(stderr, "Error: crypto initialization failed.\n");
        goto done;
    }
    xmlsec_crypto_app_initialized = 1;

    /* Init xmlsec-crypto library */
    if(xmlSecCryptoInit() < 0) {
        fprintf(stderr, "Error: xmlsec-crypto initialization failed.\n");
        goto done;
    }
    xmlsec_crypto_initialized = 1;


    /* use the key name from the command line, or default to the key file name */
    key_name = (argc == 4) ? argv[3] : argv[2];

    /* sign file */
    if(sign_file(argv[1], argv[2], key_name) < 0) {
        goto done;
    }

    /* success! */
    res = 0;

done:

    /* shutdown the crypto engine and the library, in the reverse order of
     * initialization, skipping the steps that did not succeed */
    if (xmlsec_crypto_initialized != 0) {
        xmlSecCryptoShutdown();
    }
    if (xmlsec_crypto_app_initialized != 0) {
        xmlSecCryptoAppShutdown();
    }
    if (xmlsec_initialized != 0) {
        xmlSecShutdown();
    }

    /* shutdown LibXSLT / LibXML2 */
#ifndef XMLSEC_NO_XSLT
    xsltFreeSecurityPrefs(xsltSecPrefs);
    xsltCleanupGlobals();
#endif /* XMLSEC_NO_XSLT */
    xmlCleanupParser();

    return(res);
}

/**
 * @brief Signs an XML template file using a private key.
 * @details Signs the #tmpl_file using a private key from #key_file.
 * @param tmpl_file the signature template file name.
 * @param key_file the PEM private key file name.
 * @param key_name the name to assign to the key (used in the signature KeyName).
 * @return 0 on success or a negative value if an error occurs.
 */
int
sign_file(const char* tmpl_file, const char* key_file, const char* key_name) {
    xmlDocPtr doc = NULL;
    xmlNodePtr node = NULL;
    xmlSecDSigCtxPtr dsigCtx = NULL;
    xmlSecKeyPtr key = NULL;
    int res = -1;

    assert(tmpl_file);
    assert(key_file);
    assert(key_name);

    /* load template */
#if LIBXML_VERSION >= 21300
    doc = xmlReadFile(tmpl_file, NULL, XML_PARSE_PEDANTIC | XML_PARSE_NONET | XML_PARSE_NOENT | XML_PARSE_NO_XXE);
#else /* LIBXML_VERSION >= 21300 */
    doc = xmlReadFile(tmpl_file, NULL, XML_PARSE_PEDANTIC | XML_PARSE_NONET | XML_PARSE_NOENT);
#endif /* LIBXML_VERSION >= 21300 */
    if ((doc == NULL) || (xmlDocGetRootElement(doc) == NULL)){
        fprintf(stderr, "Error: unable to parse file \"%s\"\n", tmpl_file);
        goto done;
    }

    /* find start node */
    node = xmlSecFindNode(xmlDocGetRootElement(doc), xmlSecNodeSignature, xmlSecDSigNs);
    if(node == NULL) {
        fprintf(stderr, "Error: start node not found in \"%s\"\n", tmpl_file);
        goto done;
    }

    /* create signature context, we don't need keys manager in this example */
    dsigCtx = xmlSecDSigCtxCreate(NULL);
    if(dsigCtx == NULL) {
        fprintf(stderr, "Error: failed to create signature context\n");
        goto done;
    }

    /* load private key, assuming that there is no password */
    key = xmlSecCryptoAppKeyLoadEx(key_file,
        xmlSecKeyDataTypePrivate,
        xmlSecKeyDataFormatPem,
        NULL,
        NULL,
        NULL);
    if(key == NULL) {
        fprintf(stderr, "Error: failed to load private PEM key from \"%s\"\n", key_file);
        goto done;
    }
    if(xmlSecDSigCtxSetSignKey(dsigCtx, key) < 0) {
        fprintf(stderr, "Error: failed to set the key \"%s\"\n", key_file);
        xmlSecKeyDestroy(key);
        goto done;
    }

    /* set the key name */
    if(xmlSecKeySetName(xmlSecDSigCtxGetSignKey(dsigCtx), BAD_CAST key_name) < 0) {
        fprintf(stderr, "Error: failed to set key name for key from \"%s\"\n", key_file);
        goto done;
    }

    /* sign the template */
    if(xmlSecDSigCtxSign(dsigCtx, node) < 0) {
        fprintf(stderr, "Error: signature failed\n");
        goto done;
    }

    /* print signed document to stdout */
    if(xmlDocDump(stdout, doc) < 0) {
        fprintf(stderr, "Error: failed to write the signed document to stdout\n");
        goto done;
    }

    /* success */
    res = 0;

done:
    /* cleanup */
    if(dsigCtx != NULL) {
        xmlSecDSigCtxDestroy(dsigCtx);
    }

    if(doc != NULL) {
        xmlFreeDoc(doc);
    }
    return(res);
}
