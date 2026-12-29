/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library example: Verifying a simple SAML response with an X.509 certificate
 * @details Verifies a simple SAML response. In addition to regular verification
 * it also ensures that the <dsig:Signature/> element is a direct child of the
 * SAML Response element, that the signature has only one <dsig:Reference/>
 * element with an empty or NULL URI attribute and one enveloped signature
 * transform, as required by the SAML specification.
 *
 * This example was developed and tested with the OpenSSL crypto library. The
 * certificate management policies for another crypto library may break it.
 *
 * Usage:
 *
 * \code{.sh}
 *      verify-saml <xml-file> <cert-file1> [<cert-file2> [...]]
 * \endcode
 *
 * Example (success):
 *
 * \code{.sh}
 *      ./verify-saml verify-saml-res.xml ca2cert.pem cacert.pem
 * \endcode
 *
 * Example (failure):
 *
 * \code{.sh}
 *      ./verify-saml verify-saml-bad-res.xml ca2cert.pem cacert.pem
 * \endcode
 *
 * At the same time, the verify3 example also rejects this signature,
 * reporting the extra user-specified XPath transform as unexpected:
 *
 * \code{.sh}
 *      ./verify3 verify-saml-bad-res.xml ca2cert.pem cacert.pem
 * \endcode
 */
#include <stdlib.h>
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

xmlSecKeysMngrPtr load_trusted_certs(char** files, int files_size);
int verify_file(xmlSecKeysMngrPtr mngr, const char* xml_file);
int verify_signature_results(xmlSecDSigCtxPtr dsigCtx);

int
main(int argc, char **argv) {
    int xmlsec_initialized = 0;
    int xmlsec_crypto_app_initialized = 0;
    int xmlsec_crypto_initialized = 0;
#ifndef XMLSEC_NO_XSLT
    xsltSecurityPrefsPtr xsltSecPrefs = NULL;
#endif /* XMLSEC_NO_XSLT */
    xmlSecKeysMngrPtr mngr = NULL;
    int res = -1;

    assert(argv);

    if(argc < 3) {
        fprintf(stderr, "Error: wrong number of arguments.\n");
        fprintf(stderr, "Usage: %s <xml-file> <cert-file1> [<cert-file2> [...]]\n", argv[0]);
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

    /* create keys manager and load trusted certificates */
    mngr = load_trusted_certs(&(argv[2]), argc - 2);
    if(mngr == NULL) {
        goto done;
    }

    /* verify file */
    if(verify_file(mngr, argv[1]) < 0) {
        goto done;
    }
    res = 0;

done:
    /* destroy keys manager */
    if(mngr != NULL) {
        xmlSecKeysMngrDestroy(mngr);
    }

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
 * @brief Creates a keys manager and loads trusted X.509 certificates.
 * @details Creates a simple keys manager and loads trusted certificates from PEM #files.
 * The caller is responsible for destroying returned keys manager using
 * #xmlSecKeysMngrDestroy.
 * @param files the list of filenames.
 * @param files_size the number of filenames in #files.
 * @return the pointer to newly created keys manager or NULL if an error
 * occurs.
 */
xmlSecKeysMngrPtr
load_trusted_certs(char** files, int files_size) {
    xmlSecKeysMngrPtr mngr;
    int i;

    assert(files);
    assert(files_size > 0);

    /* create and initialize keys manager, we use a simple list based
     * keys manager, implement your own xmlSecKeyStoreKlass if you need
     * something more sophisticated
     */
    mngr = xmlSecKeysMngrCreate();
    if(mngr == NULL) {
        fprintf(stderr, "Error: failed to create keys manager.\n");
        return(NULL);
    }
    if(xmlSecCryptoAppDefaultKeysMngrInit(mngr) < 0) {
        fprintf(stderr, "Error: failed to initialize keys manager.\n");
        xmlSecKeysMngrDestroy(mngr);
        return(NULL);
    }

    for(i = 0; i < files_size; ++i) {
        assert(files[i]);

        /* load trusted cert */
        if(xmlSecCryptoAppKeysMngrCertLoad(mngr, files[i], xmlSecKeyDataFormatPem, xmlSecKeyDataTypeTrusted) < 0) {
            fprintf(stderr, "Error: failed to load PEM certificate from \"%s\"\n", files[i]);
            xmlSecKeysMngrDestroy(mngr);
            return(NULL);
        }
    }

    return(mngr);
}

/**
 * @brief Verifies XML signature in #xml_file.
 * @param mngr the pointer to a keys manager.
 * @param xml_file the signed XML file name.
 * @return 0 on success or a negative value if an error occurs.
 */
int
verify_file(xmlSecKeysMngrPtr mngr, const char* xml_file) {
    xmlDocPtr doc = NULL;
    xmlNodePtr rootNode = NULL;
    xmlNodePtr node = NULL;
    xmlSecDSigCtxPtr dsigCtx = NULL;
    xmlSecKeyInfoCtxPtr keyInfoCtx = NULL;
    int res = -1;

    assert(mngr);
    assert(xml_file);

    /* load file: LIBXML_VERSION encodes major*10000+minor*100+micro,
     * so 21300 is libxml2 2.13.0, where XML_PARSE_NO_XXE was introduced. */
#if LIBXML_VERSION >= 21300
    doc = xmlReadFile(xml_file, NULL, XML_PARSE_PEDANTIC | XML_PARSE_NONET | XML_PARSE_NOENT | XML_PARSE_NO_XXE);
#else /* LIBXML_VERSION >= 21300 */
    doc = xmlReadFile(xml_file, NULL, XML_PARSE_PEDANTIC | XML_PARSE_NONET | XML_PARSE_NOENT);
#endif /* LIBXML_VERSION >= 21300 */
    if (doc == NULL) {
        fprintf(stderr, "Error: unable to parse file \"%s\"\n", xml_file);
        goto done;
    }

    /* check that the root node is a SAML Response */
    rootNode = xmlDocGetRootElement(doc);
    if(rootNode == NULL) {
        fprintf(stderr, "Error: unable to get root element from file \"%s\"\n", xml_file);
        goto done;
    }
    if(xmlSecCheckNodeName(rootNode, BAD_CAST "Response", BAD_CAST "urn:oasis:names:tc:SAML:1.0:protocol") != 1) {
        fprintf(stderr, "Error: the root element is not a SAML Response\n");
        goto done;
    }

    /* find start node; per the SAML specification the signature must be a
     * direct child of the signed element, so the <dsig:Signature/> node
     * must be a direct child of the SAML Response (the document root) */
    node = xmlSecFindChild(rootNode, xmlSecNodeSignature, xmlSecDSigNs);
    if(node == NULL) {
        fprintf(stderr, "Error: start node not found in \"%s\"\n", xml_file);
        goto done;
    }

    /* the SAML specification expects exactly one signature, so reject
     * a response with more than one <dsig:Signature/> child */
    if(xmlSecFindSibling(node->next, xmlSecNodeSignature, xmlSecDSigNs) != NULL) {
        fprintf(stderr, "Error: the SAML Response contains more than one signature\n");
        goto done;
    }

    /* create signature context */
    dsigCtx = xmlSecDSigCtxCreate(mngr);
    if(dsigCtx == NULL) {
        fprintf(stderr, "Error: failed to create signature context\n");
        goto done;
    }

    /* limit the Reference URI attributes to empty or NULL */
    if(xmlSecDSigCtxSetEnabledReferenceUris(dsigCtx, xmlSecTransformUriTypeEmpty) < 0) {
        fprintf(stderr, "Error: failed to set enabled reference URIs\n");
        goto done;
    }

    /* limit allowed transforms for signature and reference processing */
    if((xmlSecDSigCtxEnabledSignatureTransformsAdd(dsigCtx, xmlSecTransformInclC14NId) < 0) ||
       (xmlSecDSigCtxEnabledSignatureTransformsAdd(dsigCtx, xmlSecTransformExclC14NId) < 0) ||
       (xmlSecDSigCtxEnabledSignatureTransformsAdd(dsigCtx, xmlSecTransformRsaSha1Id) < 0)) {

        fprintf(stderr, "Error: failed to limit allowed signature transforms\n");
        goto done;
    }
    if((xmlSecDSigCtxEnabledReferenceTransformsAdd(dsigCtx, xmlSecTransformInclC14NId) < 0) ||
       (xmlSecDSigCtxEnabledReferenceTransformsAdd(dsigCtx, xmlSecTransformExclC14NId) < 0) ||
       (xmlSecDSigCtxEnabledReferenceTransformsAdd(dsigCtx, xmlSecTransformSha1Id) < 0) ||
       (xmlSecDSigCtxEnabledReferenceTransformsAdd(dsigCtx, xmlSecTransformEnvelopedId) < 0)) {

        fprintf(stderr, "Error: failed to limit allowed reference transforms\n");
        goto done;
    }

    /* in addition, limit possible key data to valid X.509 certificates and key names */
    keyInfoCtx = xmlSecDSigCtxGetKeyInfoReadCtx(dsigCtx);
    assert(keyInfoCtx);
    if(xmlSecKeyInfoCtxAddEnabledKeyData(keyInfoCtx, xmlSecKeyDataX509Id) < 0) {
        fprintf(stderr, "Error: failed to limit allowed key data\n");
        goto done;
    }
    if(xmlSecKeyInfoCtxAddEnabledKeyData(keyInfoCtx, xmlSecKeyDataNameId) < 0) {
        fprintf(stderr, "Error: failed to limit allowed key data\n");
        goto done;
    }

    /* Verify signature */
    if(xmlSecDSigCtxVerify(dsigCtx, node) < 0) {
        fprintf(stderr, "Error: signature verification failed\n");
        goto done;
    }

    /* verify results and print outcome to stdout */
    if(verify_signature_results(dsigCtx) == 0) {
        fprintf(stdout, "Signature is OK\n");
    } else {
        fprintf(stdout, "Signature is INVALID\n");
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


/**
 * @brief Verifies XML signature results match expected data.
 * @details Verifies XML signature results to ensure that signature was applied
 * to the expected data.
 * @param dsigCtx the XMLDSig context
 * @return 0 on success or a negative value if an error occurs.
 */
int
verify_signature_results(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecDSigReferenceCtxPtr dsigRefCtx;
    xmlSecTransformCtxPtr transformCtx;
    xmlSecTransformPtr transform;
    const xmlChar* transformName;
    unsigned int transformFlags;

    assert(dsigCtx);

    /* check that signature verification succeeded */
    if(xmlSecDSigCtxGetStatus(dsigCtx) != xmlSecDSigStatusSucceeded) {
        fprintf(stderr, "Error: Signature verification result is not SUCCESS\n");
        return(-1);
    }

    /* in this example we expect exactly ONE reference with URI="" and
    *  exactly ONE enveloped signature transform (i.e. the whole document is signed)*/
    if(xmlSecDSigCtxSignedInfoReferencesGetSize(dsigCtx) != 1) {
        fprintf(stderr, "Error: Exactly one Reference is expected\n");
        return(-1);
    }
    dsigRefCtx = xmlSecDSigCtxSignedInfoReferencesGetAt(dsigCtx, 0);
    if((dsigRefCtx == NULL) || (xmlSecDSigReferenceCtxGetStatus(dsigRefCtx) != xmlSecDSigStatusSucceeded)) {
        fprintf(stderr, "Error: Reference verification result is not SUCCESS\n");
        return(-1);
    }

    /* check URI */
    if((xmlSecDSigReferenceCtxGetUri(dsigRefCtx) != NULL) && (!xmlStrEqual(xmlSecDSigReferenceCtxGetUri(dsigRefCtx), BAD_CAST ""))) {
        fprintf(stderr, "Error: Reference URI value doesn't match expected one\n");
        return(-1);
    }

    /* check transforms: we expect only one "enveloped signature" transform */
    transformCtx = xmlSecDSigReferenceCtxGetTransformCtx(dsigRefCtx);
    assert(transformCtx);
    transform = xmlSecTransformCtxGetFirst(transformCtx);
    if(transform == NULL) {
        fprintf(stderr, "Error: First Transform name '%s' doesn't match expected '%s'\n", "NULL", xmlSecNameEnveloped);
        return(-1);
    }
    transformName = xmlSecTransformIdGetName(xmlSecTransformGetId(transform));
    if(!xmlStrEqual(transformName, xmlSecNameEnveloped)) {
        fprintf(stderr, "Error: First Transform name '%s' doesn't match expected '%s'\n", transformName, xmlSecNameEnveloped);
        return(-1);
    }

    /* all other transforms should be inserted by XMLSec */
    transform = xmlSecTransformGetNext(transform);
    while(transform != NULL) {
        transformFlags = xmlSecTransformGetFlags(transform);
        if((transformFlags & XMLSEC_TRANSFORM_FLAGS_USER_SPECIFIED) != 0) {
            transformName = xmlSecTransformIdGetName(xmlSecTransformGetId(transform));
            fprintf(stderr, "Error: Found unexpected Transform name '%s'\n", transformName);
            return(-1);
        }
        transform = xmlSecTransformGetNext(transform);
    }

    /* all good! */
    return(0);
}
