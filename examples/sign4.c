/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library example: Signing a file with a dynamically created template and an X509 certificate.
 * @details Signs a file using a dynamically created template, a key from a PEM file, and
 * an X509 certificate. The signature has one reference using the "ID" attribute
 * of the node to be signed. The key certificate is written in the <dsig:X509Data/> node.
 *
 * This example was developed and tested with the OpenSSL crypto library. The
 * certificate management policies for another crypto library may break it.
 *
 * Usage:
 *
 * \code{.sh}
 *      sign4 <xml-file> <id-attr> <key-file> <cert-file>
 * \endcode
 *
 * Example:
 *
 * \code{.sh}
 *      ./sign4 sign4-doc.xml "data" rsakey.pem rsacert.pem > sign4-res.xml
 * \endcode
 *
 * The resulting signature can be validated using the verify4 example:
 *
 * \code{.sh}
 *      ./verify4 sign4-res.xml "data" ca2cert.pem cacert.pem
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
#include <xmlsec/templates.h>
#include <xmlsec/crypto.h>

int sign_file(const char* xml_file, const char* id_attr, const char* key_file, const char* cert_file);

int
main(int argc, char **argv) {
    int xmlsec_initialized = 0;
    int xmlsec_crypto_app_initialized = 0;
    int xmlsec_crypto_initialized = 0;
#ifndef XMLSEC_NO_XSLT
    xsltSecurityPrefsPtr xsltSecPrefs = NULL;
#endif /* XMLSEC_NO_XSLT */
    int res = -1;

    assert(argv);

    if(argc != 5) {
        fprintf(stderr, "Error: wrong number of arguments.\n");
        fprintf(stderr, "Usage: %s <xml-file> <id-attr> <key-file> <cert-file>\n", argv[0]);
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
     * name ("openssl", "nss", etc.) to load the corresponding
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

    /* sign file */
    if(sign_file(argv[1], argv[2], argv[3], argv[4]) < 0) {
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
 * @brief Signs an XML file using a private key, X.509 certificate, and ID-based reference.
 * @details Signs #xml_file using the private key from #key_file and a
 * dynamically created signature template. The certificate from #cert_file
 * is placed in the <dsig:X509Data/> node.
 * @param xml_file the XML file name.
 * @param id_attr the value of the ID attribute of the node to sign.
 * @param key_file the PEM private key file name.
 * @param cert_file the X.509 certificate PEM file.
 * @return 0 on success or a negative value if an error occurs.
 */
int
sign_file(const char* xml_file, const char* id_attr, const char* key_file, const char* cert_file) {
    xmlDocPtr doc = NULL;
    xmlNodePtr signNode = NULL;
    xmlNodePtr refNode = NULL;
    xmlNodePtr keyInfoNode = NULL;
    xmlNodePtr x509DataNode = NULL;
    xmlSecDSigCtxPtr dsigCtx = NULL;
    xmlSecKeyPtr key = NULL;
    char uri[1024];
    const xmlChar* id_attributes[] = { BAD_CAST "id", BAD_CAST "ID", NULL };
    int res = -1;

    assert(xml_file);
    assert(id_attr);
    assert(key_file);
    assert(cert_file);

    /* load doc file */
#if LIBXML_VERSION >= 21300
    doc = xmlReadFile(xml_file, NULL, XML_PARSE_PEDANTIC | XML_PARSE_NONET | XML_PARSE_NOENT | XML_PARSE_NO_XXE);
#else /* LIBXML_VERSION >= 21300 */
    doc = xmlReadFile(xml_file, NULL, XML_PARSE_PEDANTIC | XML_PARSE_NONET | XML_PARSE_NOENT);
#endif /* LIBXML_VERSION >= 21300 */
    if ((doc == NULL) || (xmlDocGetRootElement(doc) == NULL)) {
        fprintf(stderr, "Error: unable to parse file \"%s\"\n", xml_file);
        goto done;
    }

    /* create signature template for RSA-SHA256 signature */
    signNode = xmlSecTmplSignatureCreate(doc, xmlSecTransformExclC14NId, xmlSecTransformRsaSha256Id, NULL);
    if(signNode == NULL) {
        fprintf(stderr, "Error: failed to create signature template\n");
        goto done;
    }

    /* add <dsig:Signature/> node to the doc */
    if(xmlAddChild(xmlDocGetRootElement(doc), signNode) == NULL) {
        fprintf(stderr, "Error: failed to add signature node to the document\n");
        xmlFreeNode(signNode);
        goto done;
    }

    /* add reference */
    if (strlen(id_attr) + 2 > sizeof(uri)) {
        fprintf(stderr, "Error: id attribute is too long\n");
        goto done;
    }
    sprintf(uri, "#%s", id_attr);

    refNode = xmlSecTmplSignatureAddReference(signNode, xmlSecTransformSha256Id,
                                        NULL, BAD_CAST uri, NULL);
    if(refNode == NULL) {
        fprintf(stderr, "Error: failed to add reference to signature template\n");
        goto done;
    }

    /* add <dsig:KeyInfo/> and <dsig:X509Data/> */
    keyInfoNode = xmlSecTmplSignatureEnsureKeyInfo(signNode, NULL);
    if(keyInfoNode == NULL) {
        fprintf(stderr, "Error: failed to add key info\n");
        goto done;
    }

    x509DataNode = xmlSecTmplKeyInfoAddX509Data(keyInfoNode);
    if(x509DataNode == NULL) {
        fprintf(stderr, "Error: failed to add X509Data node\n");
        goto done;
    }

    if(xmlSecTmplX509DataAddSubjectName(x509DataNode) == NULL) {
        fprintf(stderr, "Error: failed to add X509SubjectName node\n");
        goto done;
    }

    if(xmlSecTmplX509DataAddCertificate(x509DataNode) == NULL) {
        fprintf(stderr, "Error: failed to add X509Certificate node\n");
        goto done;
    }

    /* add ID attributes to the doc context since we don't have DTDs;
     * the id attributes are not in any namespace */
    if(xmlSecAddIDsWithNs(doc, NULL, id_attributes, NULL) < 0) {
        fprintf(stderr, "Error: failed to register id attributes\n");
        goto done;
    }

    /* create signature context, we don't need a keys manager in this example */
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

    /* load certificate and add to the key */
    if(xmlSecCryptoAppKeyCertLoad(xmlSecDSigCtxGetSignKey(dsigCtx), cert_file, xmlSecKeyDataFormatPem) < 0) {
        fprintf(stderr, "Error: failed to load PEM certificate \"%s\"\n", cert_file);
        goto done;
    }

    /* set the key name to the file name; this is only an example */
    if(xmlSecKeySetName(xmlSecDSigCtxGetSignKey(dsigCtx), BAD_CAST key_file) < 0) {
        fprintf(stderr, "Error: failed to set key name for key from \"%s\"\n", key_file);
        goto done;
    }

    /* sign the template */
    if(xmlSecDSigCtxSign(dsigCtx, signNode) < 0) {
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
