# Using context objects


The [XML Digital Signature](http://www.w3.org/TR/xmldsig-core/) and the
[XML Encryption](http://www.w3.org/TR/xmlenc-core/) standards are very
flexible. Without the necessary checks, that flexibility can create
security vulnerabilities if an application does not ensure that the
standards are used properly.

For example, XPath and XSLT transforms can make it very difficult to
find out what exactly was signed by just looking at the transforms and
the input data. Many protocols based on the
[XML Digital Signature](http://www.w3.org/TR/xmldsig-core/)
and the [XML Encryption](http://www.w3.org/TR/xmlenc-core/) standards
restrict allowed key data types, allowed transforms, and input data:
a simple SAML Response should have only one
[dsig:Reference](http://www.w3.org/TR/xmldsig-core/#sec-Reference)
element with an empty or NULL URI attribute, and exactly one enveloped
transform.

The XML Security Library uses "context" objects (e.g.
[xmlSecDSigCtx](../api/xmlsec_core_xmldsig.md#xmlsecdsigctxcreate)
or
[xmlSecEncCtx](../api/xmlsec_core_xmlenc.md#xmlsecencctxcreate)) to
allow the application to control enabled features, and also to return
the additional information that the application MUST verify to confirm
that the signature or encryption meets application requirements.
The application typically creates a new "context" object for each
operation, sets the necessary options, and then uses the result
returned in the context after signing, verification, encryption, or
decryption.

## Example: SAML signature validation

```c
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
    dsigCtx->enabledReferenceUris = xmlSecTransformUriTypeEmpty;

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
    if(xmlSecKeyInfoCtxAddEnabledKeyData(&(dsigCtx->keyInfoReadCtx), xmlSecKeyDataX509Id) < 0) {
        fprintf(stderr, "Error: failed to limit allowed key data\n");
        goto done;
    }
    if(xmlSecKeyInfoCtxAddEnabledKeyData(&(dsigCtx->keyInfoReadCtx), xmlSecKeyDataNameId) < 0) {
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
```
[Full program listing](../examples/verify-saml.md)



