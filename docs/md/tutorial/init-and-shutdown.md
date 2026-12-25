# Initialization and shutdown

The XML Security Library initialization and shutdown process includes
initializing and shutting down the following dependencies:
- the libxml2 library;
- the libxslt library;
- a crypto library such as OpenSSL, NSS, or GnuTLS (the
    `xmlsec-crypto` library provides the convenience functions
    [xmlSecCryptoAppInit](../api/xmlsec_core_app.md#xmlseccryptoappinit)
    and
    [xmlSecCryptoAppShutdown](../api/xmlsec_core_app.md#xmlseccryptoappshutdown));
- the xmlsec library
    ([xmlSecInit](../api/xmlsec_core_helpers.md#xmlsecinit) and
    [xmlSecShutdown](../api/xmlsec_core_helpers.md#xmlsecshutdown));
- the xmlsec-crypto library
    ([xmlSecCryptoDLLoadLibrary](../api/xmlsec_core_helpers.md#xmlseccryptodlloadlibrary)
    for dynamic loading when needed,
    [xmlSecCryptoInit](../api/xmlsec_core_app.md#xmlseccryptoinit), and
    [xmlSecCryptoShutdown](../api/xmlsec_core_app.md#xmlseccryptoshutdown)).

## XSLT security preferences

Unless the library is built without XSLT support (`--without-libxslt`,
`XMLSEC_NO_XSLT`), `xmlSecInit()` registers the XSLT transform and installs xmlsec's
own "forbid everything" policy as the **process global** libxslt security preferences;
the previous value is restored by `xmlSecShutdown()`. Please keep the following in mind:

- Other libxslt code in the same process is subject to this policy while xmlsec
    is initialized.
- Do not call the native `xsltSetDefaultSecurityPrefs()` function while xmlsec
    is initialized: stylesheets are parsed (and `xsl:import` / `xsl:include`
    documents are resolved) through the global default preferences, so relaxing
    it also removes xmlsec's parse time lockdown. Use
    [xmlSecTransformXsltSetDefaultSecurityPrefs](../api/xmlsec_core_transforms.md#xmlsectransformxsltsetdefaultsecurityprefs)
    to change the policy used by the XSLT transform. Note that this function
    only copies the non `NULL` check functions of the provided preferences
    object: a preference left `NULL` in that object stays forbidden.
- The size of the transformation output is not limited by xmlsec. A stylesheet
    or a document that comes from an untrusted source can make the library
    allocate an arbitrarily large result, so applications processing such data
    must enforce their own limits or be built with `--without-libxslt` to remove
    the transform completely.

## Example: Initializing an application

```c
    int xmlsec_initialized = 0;

    /* Init LibXML2 */
    xmlInitParser();
    LIBXML_TEST_VERSION

    /* Init LibXSLT */
#ifndef XMLSEC_NO_XSLT
    /* disable all XSLT file and network access */
    xsltSecPrefs = xsltNewSecurityPrefs();
    if(xsltSetSecurityPrefs(xsltSecPrefs,  XSLT_SECPREF_READ_FILE,        xsltSecurityForbid) < 0) {
        fprintf(stderr, "Error: failed to set XSLT security pref READ_FILE\n");
        return(-1);
    }
    if(xsltSetSecurityPrefs(xsltSecPrefs,  XSLT_SECPREF_WRITE_FILE,       xsltSecurityForbid) < 0) {
        fprintf(stderr, "Error: failed to set XSLT security pref WRITE_FILE\n");
        return(-1);
    }
    if(xsltSetSecurityPrefs(xsltSecPrefs,  XSLT_SECPREF_CREATE_DIRECTORY, xsltSecurityForbid) < 0) {
        fprintf(stderr, "Error: failed to set XSLT security pref CREATE_DIRECTORY\n");
        return(-1);
    }
    if(xsltSetSecurityPrefs(xsltSecPrefs,  XSLT_SECPREF_READ_NETWORK,     xsltSecurityForbid) < 0) {
        fprintf(stderr, "Error: failed to set XSLT security pref READ_NETWORK\n");
        return(-1);
    }
    if(xsltSetSecurityPrefs(xsltSecPrefs,  XSLT_SECPREF_WRITE_NETWORK,    xsltSecurityForbid) < 0) {
        fprintf(stderr, "Error: failed to set XSLT security pref WRITE_NETWORK\n");
        return(-1);
    }
    xsltSetDefaultSecurityPrefs(xsltSecPrefs);
#endif /* XMLSEC_NO_XSLT */

    /* Init XMLSec */
    if(xmlSecInit() < 0) {
        fprintf(stderr, "Error: xmlsec initialization failed.\n");
        return(-1);
    }

    /* Check loaded library version */
    if(xmlSecCheckVersion() != 1) {
        fprintf(stderr, "Error: loaded xmlsec library version is not compatible.\n");
        return(-1);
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
        return(-1);
    }
#endif /* XMLSEC_CRYPTO_DYNAMIC_LOADING */

    /* Init crypto library */
    if(xmlSecCryptoAppInit(NULL) < 0) {
        fprintf(stderr, "Error: crypto initialization failed.\n");
        return(-1);
    }

    /* Init xmlsec-crypto library */
    if(xmlSecCryptoInit() < 0) {
        fprintf(stderr, "Error: xmlsec-crypto initialization failed.\n");
        return(-1);
    }

    xmlsec_initialized = 1;
```

## Example: Shutting down an application

```c
    /* shutdown xmlsec-crypto library and xmlsec itself */
    if (xmlsec_initialized != 0) {
        xmlSecCryptoShutdown();
        xmlSecCryptoAppShutdown();
        xmlSecShutdown();
    }

    /* shutdown LibXSLT / LibXML2 */
#ifndef XMLSEC_NO_XSLT
    xsltFreeSecurityPrefs(xsltSecPrefs);
    xsltCleanupGlobals();
#endif /* XMLSEC_NO_XSLT */
    xmlCleanupParser();
```

[Full program listing](../examples/sign1.md)