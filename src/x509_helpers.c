/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief Helper functions for X509 certificate processing.
 */
#include "globals.h"
#include <string.h>
#include <stddef.h>

#include <libxml/chvalid.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/base64.h>
#include <xmlsec/errors.h>
#include <xmlsec/private.h>
#include <xmlsec/xmltree.h>

#include "x509_helpers.h"


#ifndef XMLSEC_NO_X509


#define XMLSEC_X509_NAME_SIZE                       512
#define XMLSEC_X509_VALUE_SIZE                      2048


#define XMLSEC_X509_NAME_READ_STATE_NORMAL          0
#define XMLSEC_X509_NAME_READ_STATE_AFTER_SLASH1    1
#define XMLSEC_X509_NAME_READ_STATE_AFTER_SLASH2    2
#define XMLSEC_X509_NAME_READ_STATE_DELIMITER       3

/******************************************************************************
 *
 * Helper functions to read/write &lt;dsig:X509Data/&gt;
 *
 *
 * The X509Data Element (http://www.w3.org/TR/xmldsig-core/#sec-X509Data)
 *
 * An X509Data element within KeyInfo contains one or more identifiers of keys
 * or X509 certificates (or certificates' identifiers or a revocation list).
 * The content of X509Data is:
 *
 *  1. At least one element, from the following set of element types; any of these may appear together or more than once iff (if and only if) each instance describes or is related to the same certificate:
 *    * The X509IssuerSerial element, which contains an X.509 issuer
 *      distinguished name/serial number pair that SHOULD be compliant
 *      with RFC2253 [LDAP-DN],
 *    * The X509SubjectName element, which contains an X.509 subject
 *      distinguished name that SHOULD be compliant with RFC2253 [LDAP-DN],
 *    * The X509SKI element, which contains the base64 encoded plain (i.e.
 *      non-DER-encoded) value of a X509 V.3 SubjectKeyIdentifier extension.
 *    * The X509Certificate element, which contains a base64-encoded [X509v3]
 *      certificate, and
 *    * Elements from an external namespace which accompanies/complements any
 *      of the elements above.
 *    * The X509CRL element, which contains a base64-encoded certificate
 *      revocation list (CRL) [X509v3].
 *
 * Any X509IssuerSerial, X509SKI, and X509SubjectName elements that appear
 * MUST refer to the certificate or certificates containing the validation key.
 * All such elements that refer to a particular individual certificate MUST be
 * grouped inside a single X509Data element and if the certificate to which
 * they refer appears, it MUST also be in that X509Data element.
 *
 * Any X509IssuerSerial, X509SKI, and X509SubjectName elements that relate to
 * the same key but different certificates MUST be grouped within a single
 * KeyInfo but MAY occur in multiple X509Data elements.
 *
 * All certificates appearing in an X509Data element MUST relate to the
 * validation key by either containing it or being part of a certification
 * chain that terminates in a certificate containing the validation key.
 *
 * No ordering is implied by the above constraints.
 *
 * Note, there is no direct provision for a PKCS#7 encoded "bag" of
 * certificates or CRLs. However, a set of certificates and CRLs can occur
 * within an X509Data element and multiple X509Data elements can occur in a
 * KeyInfo. Whenever multiple certificates occur in an X509Data element, at
 * least one such certificate must contain the public key which verifies the
 * signature.
 *
 * <programlisting><![CDATA[
 *  Schema Definition:
 *
 *  <element name="X509Data" type="ds:X509DataType"/>
 *  <complexType name="X509DataType">
 *    <sequence maxOccurs="unbounded">
 *      <choice>
 *        <element name="X509IssuerSerial" type="ds:X509IssuerSerialType"/>
 *        <element name="X509SKI" type="base64Binary"/>
 *        <element name="X509SubjectName" type="string"/>
 *        <element name="X509Certificate" type="base64Binary"/>
 *        <element name="X509CRL" type="base64Binary"/>
 *        <any namespace="##other" processContents="lax"/>
 *      </choice>
 *    </sequence>
 *  </complexType>
 *  <complexType name="X509IssuerSerialType">
 *    <sequence>
 *       <element name="X509IssuerName" type="string"/>
 *       <element name="X509SerialNumber" type="integer"/>
 *     </sequence>
 *  </complexType>
 *
 *  DTD:
 *
 *    <!ELEMENT X509Data ((X509IssuerSerial | X509SKI | X509SubjectName |
 *                          X509Certificate | X509CRL)+ %X509.ANY;)>
 *    <!ELEMENT X509IssuerSerial (X509IssuerName, X509SerialNumber) >
 *    <!ELEMENT X509IssuerName (#PCDATA) >
 *    <!ELEMENT X509SubjectName (#PCDATA) >
 *    <!ELEMENT X509SerialNumber (#PCDATA) >
 *    <!ELEMENT X509SKI (#PCDATA) >
 *    <!ELEMENT X509Certificate (#PCDATA) >
 *    <!ELEMENT X509CRL (#PCDATA) >
 * ]]></programlisting>
 *
 *****************************************************************************/
#define XMLSEC_KEY_DATA_X509_INIT_BUF_SIZE     2048

static int                      xmlSecKeyX509DataValueInitialize            (xmlSecKeyX509DataValuePtr x509Value);
static void                     xmlSecKeyX509DataValueFinalize              (xmlSecKeyX509DataValuePtr x509Value);
static void                     xmlSecKeyX509DataValueReset                 (xmlSecKeyX509DataValuePtr x509Value,
                                                                             int writeMode);
static int                      xmlSecKeyX509DataValueXmlRead               (xmlSecKeyX509DataValuePtr x509Value,
                                                                             xmlNodePtr node,
                                                                             xmlSecKeyInfoCtxPtr keyInfoCtx);
static int                      xmlSecKeyX509DataValueXmlWrite              (xmlSecKeyX509DataValuePtr x509Value,
                                                                             xmlNodePtr node,
                                                                             int base64LineSize,
                                                                             int addLineBreaks);
static int                      xmlSecKeyX509DataValueIsEmpty               (xmlSecKeyX509DataValuePtr x509Value);

/**
 * @brief X509 Key data method for reading XML node.
 * @details The child nodes of @p node are read and validated; a key matching the
 * collected X509 data is then looked up in the keys manager and swapped into @p key.
 * The function does not verify that all child nodes refer to the same
 * certificate (XML-DSig requires that the X509IssuerSerial, X509SKI and
 * X509SubjectName elements of one X509Data refer to the certificate containing
 * the validation key): each child node is read and validated on its own, and
 * checking that the child nodes are consistent with each other and with the
 * found key is left to the crypto backends and the callers.
 * The number of child nodes processed is limited by
 * keyInfoCtx-&gt;maxX509DataChildren (0 disables the limit): processing is aborted
 * with the #XMLSEC_ERRORS_R_MAX_X509DATA_CHILDREN error when the limit is reached.
 * The keys manager (@p keyInfoCtx-&gt;keysMngr) is optional: when it is NULL the XML
 * is still read and validated, but no key is looked up and no read function is called,
 * so the output key and @p data are left untouched and the function returns 0. Callers
 * that need the certificate attached must provide a keys manager.
 * @param key the resulting key
 * @param data the X509 key data.
 * @param node the pointer to data's value XML node.
 * @param keyInfoCtx the &lt;dsig:KeyInfo/&gt; node processing context.
 * @param readFunc the pointer to the function that converts xmlSecKeyX509DataValue to xmlSecKeyData.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyDataX509XmlRead(
    xmlSecKeyPtr key,
    xmlSecKeyDataPtr data,
    xmlNodePtr node,
    xmlSecKeyInfoCtxPtr keyInfoCtx,
    xmlSecKeyDataX509Read readFunc
) {
    xmlSecKeyX509DataValue x509Value;
    int x509ValueInitialized = 0;
    xmlNodePtr cur;
    xmlSecSize childrenCount = 0;
    xmlSecKeyPtr foundKey = NULL;
    int res = -1;
    int ret;

    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    ret = xmlSecKeyX509DataValueInitialize(&x509Value);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyX509DataValueInitialize", NULL);
        goto done;
    }
    x509ValueInitialized = 1;

    for(cur = xmlSecGetNextElementNode(node->children); cur != NULL; cur = xmlSecGetNextElementNode(cur->next)) {
        /* stop processing when the max number of <dsig:X509Data /> child elements is reached */
        ++childrenCount;
        if((keyInfoCtx->maxX509DataChildren != 0) && (childrenCount > keyInfoCtx->maxX509DataChildren)) {
            xmlSecOtherError3(XMLSEC_ERRORS_R_MAX_X509DATA_CHILDREN, "X509Data",
                "cur=" XMLSEC_SIZE_FMT ";max=" XMLSEC_SIZE_FMT, childrenCount, keyInfoCtx->maxX509DataChildren);
            goto done;
        }

        /* cleanup for the next node: each child node is processed with its own
         * data only */
        xmlSecKeyX509DataValueReset(&x509Value, 0);

        ret = xmlSecKeyX509DataValueXmlRead(&x509Value, cur, keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeyX509DataValueXmlRead", NULL);
            goto done;
        }

        /* if the child node did not contribute any data (an unknown child node
         * or an empty node skipped by the lax processing flags), then skip the
         * key lookup and the read function below: searching for a key with an
         * all-empty selector would effectively ask the backends to match any
         * certificate */
        if(xmlSecKeyX509DataValueIsEmpty(&x509Value) != 0) {
            continue;
        }

        /* first try to lookup key in keys manager using x509 data; the found
         * key is not swapped into the output key until the whole X509Data node
         * has been read successfully, so that an error reported for a later
         * child node cannot leave the output key modified */
        if((foundKey == NULL) && (keyInfoCtx->keysMngr != NULL)) {
            foundKey = xmlSecKeysMngrFindKeyFromX509Data(keyInfoCtx->keysMngr, &x509Value, keyInfoCtx);
        }

        /* otherwise, see if we can get it from certs, etc; the read function
         * requires a keys manager (it may look up certificates in the stores) */
        if((foundKey == NULL) && (keyInfoCtx->keysMngr != NULL) && (readFunc != NULL)) {
            /* xmlSecKeyDataX509Read: 0 on success and a negative value otherwise */
            ret = readFunc(data, &x509Value, keyInfoCtx->keysMngr, keyInfoCtx->flags);
            if(ret < 0) {
                xmlSecInternalError("xmlSecKeyDataX509Read", NULL);
                goto done;
            }
        }
    }

    /* the whole X509Data node has been read and is valid (the key was found
     * but we kept reading the X509Data node to ensure it is valid): now it is
     * safe to swap the found key (if any) into the output key; on failure the
     * keys are not swapped and @p key is left untouched. Note that @p data may
     * still have been partially filled by readFunc() before the failure, so the
     * caller is expected to discard the key (and its data) when this function
     * reports an error
     *
     * swap the found key into the output key only if it matches the key requirements;
     * otherwise leave the output key untouched so that subsequent <ds:KeyInfo/> children
     * can still provide a matching key value (consistent with the first-value-wins policy
     * enforced by xmlSecKeyCheckAndSetValue()) */
    if(foundKey != NULL) {
        ret = xmlSecKeyMatch(foundKey, NULL, &(keyInfoCtx->keyReq));
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeyMatch", NULL);
            goto done;
        }
        if(ret == 1) {
            /* use xmlSecKeySwap instead of xmlSecKeyCheckAndSetValue since the key might have
             * come from the keys manager; we lose other KeyInfo data (like KeyName) */
            ret = xmlSecKeySwap(key, foundKey);
            if(ret < 0) {
                xmlSecInternalError("xmlSecKeySwap", NULL);
                goto done;
            }
            /* the found key was swapped into the output key, we will cleanup old key value later */
        }
    }

    /* success */
    res = 0;

done:
    /* cleanup */
    if(foundKey != NULL) {
        xmlSecKeyDestroy(foundKey);
    }
    if(x509ValueInitialized != 0) {
        xmlSecKeyX509DataValueFinalize(&x509Value);
    }

    return(res);
}

/**
 * @brief Inspects the template &lt;dsig:X509Data/&gt; node before writing.
 * @details Returns the bitmask of the child node kinds present in @p node
 * (empty children set the plain XMLSEC_X509DATA_*_NODE bits, meaning "the
 * backend must generate this element"; non-empty children set the shifted
 * bits, meaning "the element is provided by the template as-is") or a
 * negative value if the template cannot be written as specified: at most one
 * empty &lt;dsig11:X509Digest/&gt; child is allowed.
 * @param node the template &lt;dsig:X509Data/&gt; node.
 * @param digestAlgorithm the output pointer to the 'Algorithm' attribute of
 * the first &lt;dsig11:X509Digest/&gt; child (only set when such a child exists;
 * the caller owns the returned string). Note that on failure this parameter
 * may still have been set, and the caller is responsible for freeing the
 * string with xmlFree() even when a negative value is returned.
 * @return the content bitmask on success or a negative value if an error occurs.
 */
int
xmlSecX509DataGetNodeContent(xmlNodePtr node, xmlChar** digestAlgorithm) {
    xmlNodePtr cur;
    xmlAttrPtr attr;
    int ret;
    int content = 0;

    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(digestAlgorithm != NULL, -1);
    xmlSecAssert2((*digestAlgorithm) == NULL, -1);

    /* determine the current node content */
    cur = xmlSecGetNextElementNode(node->children);
    while(cur != NULL) {
        if(xmlSecCheckNodeName(cur, xmlSecNodeX509Certificate, xmlSecDSigNs)) {
            ret = xmlSecIsEmptyNode(cur);
            if(ret < 0) {
                xmlSecInternalError("xmlSecIsEmptyNode", NULL);
                return(-1);
            } else if(ret == 1) {
                content |= XMLSEC_X509DATA_CERTIFICATE_NODE;
            } else {
                /* set the non-empty bit for this node type */
                content |= (XMLSEC_X509DATA_CERTIFICATE_NODE << XMLSEC_X509DATA_SHIFT_IF_NOT_EMPTY);
            }
        } else if(xmlSecCheckNodeName(cur, xmlSecNodeX509SubjectName, xmlSecDSigNs)) {
            ret = xmlSecIsEmptyNode(cur);
            if(ret < 0) {
                xmlSecInternalError("xmlSecIsEmptyNode", NULL);
                return(-1);
            } else if(ret == 1) {
                content |= XMLSEC_X509DATA_SUBJECTNAME_NODE;
            } else {
                content |= (XMLSEC_X509DATA_SUBJECTNAME_NODE << XMLSEC_X509DATA_SHIFT_IF_NOT_EMPTY);
            }
        } else if(xmlSecCheckNodeName(cur, xmlSecNodeX509IssuerSerial, xmlSecDSigNs)) {
            ret = xmlSecIsEmptyNode(cur);
            if(ret < 0) {
                xmlSecInternalError("xmlSecIsEmptyNode", NULL);
                return(-1);
            } else if(ret == 1) {
                content |= XMLSEC_X509DATA_ISSUERSERIAL_NODE;
            } else {
                content |= (XMLSEC_X509DATA_ISSUERSERIAL_NODE << XMLSEC_X509DATA_SHIFT_IF_NOT_EMPTY);
            }
        } else if(xmlSecCheckNodeName(cur, xmlSecNodeX509SKI, xmlSecDSigNs)) {
            ret = xmlSecIsEmptyNode(cur);
            if(ret < 0) {
                xmlSecInternalError("xmlSecIsEmptyNode", NULL);
                return(-1);
            } else if(ret == 1) {
                content |= XMLSEC_X509DATA_SKI_NODE;
            } else {
                content |= (XMLSEC_X509DATA_SKI_NODE << XMLSEC_X509DATA_SHIFT_IF_NOT_EMPTY);
            }
        } else if(xmlSecCheckNodeName(cur, xmlSecNodeX509Digest, xmlSecDSig11Ns)) {

            ret = xmlSecIsEmptyNode(cur);
            if(ret < 0) {
                xmlSecInternalError("xmlSecIsEmptyNode", NULL);
                return(-1);
            } else if(ret == 1) {
                /* not more than a single empty digest child is allowed */
                if((content & XMLSEC_X509DATA_DIGEST_NODE) != 0) {
                    xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_NODE_CONTENT, NULL,
                        "node=%s", xmlSecErrorsSafeString(xmlSecNodeGetName(cur)));
                    return(-1);
                }
                xmlSecAssert2((*digestAlgorithm) == NULL, -1);

                content |= XMLSEC_X509DATA_DIGEST_NODE;
                /* the unqualified Algorithm attribute is required per the XML Signature 1.1 schema */
                attr = xmlHasNsProp(cur, xmlSecAttrAlgorithm, NULL);
                if((attr == NULL) || (attr->type != XML_ATTRIBUTE_NODE) || (attr->children == NULL)) {
                    xmlSecInvalidNodeAttributeError(cur, xmlSecAttrAlgorithm, NULL,
                        "empty or missing");
                    return(-1);
                }
                (*digestAlgorithm) = xmlNodeListGetString(attr->doc, attr->children, 1);
                if((*digestAlgorithm) == NULL) {
                    xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(cur));
                    return(-1);
                }
            } else {
                content |= (XMLSEC_X509DATA_DIGEST_NODE << XMLSEC_X509DATA_SHIFT_IF_NOT_EMPTY);
            }
        } else if(xmlSecCheckNodeName(cur, xmlSecNodeX509CRL, xmlSecDSigNs)) {
            ret = xmlSecIsEmptyNode(cur);
            if(ret < 0) {
                xmlSecInternalError("xmlSecIsEmptyNode", NULL);
                return(-1);
            } else if(ret == 1) {
                content |= XMLSEC_X509DATA_CRL_NODE;
            } else {
                content |= (XMLSEC_X509DATA_CRL_NODE << XMLSEC_X509DATA_SHIFT_IF_NOT_EMPTY);
            }
        } else {
            /* unknown child nodes are ignored here (strict rejection is handled in the read path) */
        }
        cur = xmlSecGetNextElementNode(cur->next);
    }

    return (content);
}

/**
 * @brief X.509 key data method for writing XML node.
 * @param data the x509 key data.
 * @param node the pointer to data's value XML node.
 * @param keyInfoCtx the &lt;dsig:KeyInfo/&gt; node processing context.
 * @param base64LineSize the base64 max line size.
 * @param addLineBreaks the flag indicating if we need to add line breaks around base64 output.
 * @param writeFunc the pointer to the function that writes the next X509 object
 *                      (cert or CRL) into xmlSecKeyX509DataValue.
 * @param writeFuncContext the context passed to @p writeFunc.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyDataX509XmlWrite(xmlSecKeyDataPtr data, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx,
                          int base64LineSize, int addLineBreaks,
                          xmlSecKeyDataX509Write writeFunc, void* writeFuncContext) {
    xmlSecKeyX509DataValue x509Value;
    int x509ValueInitialized = 0;
    int content;
    int ret;
    int res = -1;

    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2((base64LineSize == 0) || (base64LineSize > 1), -1); /* see xmlSecBase64IsValidColumns */
    xmlSecAssert2(writeFunc != NULL, -1);

    if(((xmlSecKeyDataTypePublic) & keyInfoCtx->keyReq.keyType) == 0) {
        /* we can only write a public key */
        return(0);
    }

    ret = xmlSecKeyX509DataValueInitialize(&x509Value);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyX509DataValueInitialize",
            xmlSecKeyDataGetName(data));
        goto done;
    }
    x509ValueInitialized = 1;


    content = xmlSecX509DataGetNodeContent(node, &(x509Value.digestAlgorithm));
    if (content < 0) {
        xmlSecInternalError2("xmlSecX509DataGetNodeContent",
            xmlSecKeyDataGetName(data), "content=%d", content);
        goto done;
    } else if(content == 0) {
        /* by default we are writing certificates and crls */
        content = XMLSEC_X509DATA_DEFAULT;
    }

    while(1) {
        /* xmlSecKeyDataX509Write: returns 1 on success, 0 if no more certs/crls are available,
         * or a negative value if an error occurs.
         */
        ret = writeFunc(data, &x509Value, content, writeFuncContext);
        if(ret < 0) {
            xmlSecInternalError("writeFunc", xmlSecKeyDataGetName(data));
            goto done;
        } else if (ret == 0) {
            break;
        }

        ret = xmlSecKeyX509DataValueXmlWrite(&x509Value, node, base64LineSize, addLineBreaks);
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeyX509DataValueXmlWrite", xmlSecKeyDataGetName(data));
            goto done;
        }

        /* cleanup for the next obj */
        xmlSecKeyX509DataValueReset(&x509Value, 1);
    }

    /* success */
    res = 0;

done:
    /* cleanup */
    if(x509ValueInitialized != 0) {
        xmlSecKeyX509DataValueFinalize(&x509Value);
    }

    return(res);
}

static int
xmlSecKeyX509DataValueInitialize(xmlSecKeyX509DataValuePtr x509Value) {
    int ret;

    xmlSecAssert2(x509Value != NULL, -1);
    memset(x509Value, 0, sizeof(xmlSecKeyX509DataValue));

    ret = xmlSecBufferInitialize(&(x509Value->cert), XMLSEC_KEY_DATA_X509_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(cert)", NULL);
        xmlSecKeyX509DataValueFinalize(x509Value);
        return(-1);
    }
    ret = xmlSecBufferInitialize(&(x509Value->crl), XMLSEC_KEY_DATA_X509_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(crl)", NULL);
        xmlSecKeyX509DataValueFinalize(x509Value);
        return(-1);
    }
    ret = xmlSecBufferInitialize(&(x509Value->ski), XMLSEC_KEY_DATA_X509_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(ski)", NULL);
        xmlSecKeyX509DataValueFinalize(x509Value);
        return(-1);
    }
    ret = xmlSecBufferInitialize(&(x509Value->digest), XMLSEC_KEY_DATA_X509_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(digest)", NULL);
        xmlSecKeyX509DataValueFinalize(x509Value);
        return(-1);
    }
    return(0);
}

static void
xmlSecKeyX509DataValueFinalize(xmlSecKeyX509DataValuePtr x509Value) {
    xmlSecAssert(x509Value != NULL);

    xmlSecBufferFinalize(&(x509Value->cert));
    xmlSecBufferFinalize(&(x509Value->crl));
    xmlSecBufferFinalize(&(x509Value->ski));

    if(x509Value->subject != NULL) {
        xmlFree(x509Value->subject);
    }

    if(x509Value->issuerName != NULL) {
        xmlFree(x509Value->issuerName);
    }
    if(x509Value->issuerSerial != NULL) {
        xmlFree(x509Value->issuerSerial);
    }

    if(x509Value->digestAlgorithm != NULL) {
        xmlFree(x509Value->digestAlgorithm);
    }
    xmlSecBufferFinalize(&(x509Value->digest));

    memset(x509Value, 0, sizeof(xmlSecKeyX509DataValue));
}

static void
xmlSecKeyX509DataValueReset(xmlSecKeyX509DataValuePtr x509Value, int writeMode) {
    xmlSecAssert(x509Value != NULL);

    xmlSecBufferEmpty(&(x509Value->cert));
    xmlSecBufferEmpty(&(x509Value->crl));
    xmlSecBufferEmpty(&(x509Value->ski));

    if(x509Value->subject != NULL) {
        xmlFree(x509Value->subject);
        x509Value->subject = NULL;
    }

    if(x509Value->issuerName != NULL) {
        xmlFree(x509Value->issuerName);
        x509Value->issuerName = NULL;
    }
    if(x509Value->issuerSerial != NULL) {
        xmlFree(x509Value->issuerSerial);
        x509Value->issuerSerial = NULL;
    }

    /* we keep digest algorithm as-is for the next certificate if we are writing it out */
    if((writeMode == 0) && (x509Value->digestAlgorithm != NULL)) {
        xmlFree(x509Value->digestAlgorithm);
        x509Value->digestAlgorithm = NULL;
    }
    xmlSecBufferEmpty(&(x509Value->digest));

}

static int
xmlSecKeyX509DataValueIsEmpty(xmlSecKeyX509DataValuePtr x509Value) {
    xmlSecAssert2(x509Value != NULL, -1);

    /* note that the digest algorithm is deliberately not part of the check: an
     * <dsig11:X509Digest/> with an Algorithm attribute and an empty body carries no
     * constraint either, and searching for a key with an all-empty selector would
     * ask the backends to match any certificate (see xmlSecKeyDataX509XmlRead()) */
    return((xmlSecBufferIsEmpty(&(x509Value->cert)) == 1) &&
           (xmlSecBufferIsEmpty(&(x509Value->crl)) == 1) &&
           (xmlSecBufferIsEmpty(&(x509Value->ski)) == 1) &&
           (xmlSecBufferIsEmpty(&(x509Value->digest)) == 1) &&
           (x509Value->subject == NULL) &&
           (x509Value->issuerName == NULL) &&
           (x509Value->issuerSerial == NULL));
}

static int
xmlSecKeyX509DataValueXmlReadBase64Blob(xmlSecBufferPtr buf, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlChar *content;
    xmlSecSize decodedSize;
    int ret;
    int res = -1;

    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    content = xmlSecGetNodeContentAndTrim(node);
    if(content == NULL) {
        xmlSecInternalError("xmlSecGetNodeContentAndTrim", NULL);
        goto done;
    }
    if(xmlSecIsEmptyString(content) == 1) {
        if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_STOP_ON_EMPTY_NODE) != 0) {
            xmlSecInvalidNodeContentError(node, NULL, "empty");
            goto done;
        }

        /* success */
        res = 0;
        goto done;
    }

    /* usual trick with base64 decoding "in-place" */
    decodedSize = 0;
    ret = xmlSecBase64DecodeInPlace(content, &decodedSize);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBase64DecodeInPlace", NULL,
            "node=%s", xmlSecErrorsSafeString(xmlSecNodeGetName(node)));
        goto done;
    }

    ret = xmlSecBufferSetData(buf, (xmlSecByte*)content, decodedSize);
    if(ret < 0) {
        xmlSecInternalError3("xmlSecBufferSetData", NULL,
            "node=%s; size=" XMLSEC_SIZE_FMT,
            xmlSecErrorsSafeString(xmlSecNodeGetName(node)),
            decodedSize);
        goto done;
    }

    /* success */
    res = 0;

done:
    /* cleanup */
    if(content != NULL) {
        xmlFree(content);
    }
    return(res);
}

static int
xmlSecKeyX509DataValueXmlReadString(xmlChar **str, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlChar *content;
    int res = -1;

    xmlSecAssert2(str != NULL, -1);
    xmlSecAssert2((*str) == NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* trim the string before checking if it is empty */
    content = xmlSecGetNodeContentAndTrim(node);
    if(content == NULL) {
        xmlSecInternalError("xmlSecGetNodeContentAndTrim", NULL);
        goto done;
    }
    if(xmlStrlen(content) == 0) {
        if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_STOP_ON_EMPTY_NODE) != 0) {
            xmlSecInvalidNodeContentError(node, NULL, "empty");
            goto done;
        }

        /* success */
        res = 0;
        goto done;
    }

    /* success */
    (*str) = content;
    content = NULL;
    res = 0;

done:
    /* cleanup */
    if(content != NULL) {
        xmlFree(content);
    }
    return(res);
}

static int
xmlSecKeyX509DataValueXmlReadIssuerSerial(xmlSecKeyX509DataValuePtr x509Value, xmlNodePtr node,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlNodePtr cur;

    xmlSecAssert2(x509Value != NULL, -1);
    xmlSecAssert2(x509Value->issuerName == NULL, -1);
    xmlSecAssert2(x509Value->issuerSerial == NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    cur = xmlSecGetNextElementNode(node->children);
    if(cur == NULL) {
        if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_STOP_ON_EMPTY_NODE) != 0) {
            xmlSecNodeNotFoundError("xmlSecGetNextElementNode", node, xmlSecNodeX509IssuerName, NULL);
            return(-1);
        }
        return(0);
    }

    /* the first node, X509IssuerName, is required */
    if(!xmlSecCheckNodeName(cur, xmlSecNodeX509IssuerName, xmlSecDSigNs)) {
        xmlSecInvalidNodeError(cur, xmlSecNodeX509IssuerName, NULL);
        return(-1);
    }
    x509Value->issuerName = xmlSecGetNodeContentAndTrim(cur);
    if(x509Value->issuerName == NULL) {
        xmlSecInternalError("xmlSecGetNodeContentAndTrim", NULL);
        return(-1);
    }
    if(xmlSecIsEmptyString(x509Value->issuerName) == 1) {
        if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_STOP_ON_EMPTY_NODE) != 0) {
            xmlSecInvalidNodeContentError(cur, NULL, "empty");
            return(-1);
        }
        /* intentionally ignored: free the trimmed string and leave the
         * field NULL */
        xmlFree(x509Value->issuerName);
        x509Value->issuerName = NULL;
    }
    cur = xmlSecGetNextElementNode(cur->next);

    /* the next node, X509SerialNumber, is required */
    if(cur == NULL) {
        xmlSecNodeNotFoundError("xmlSecGetNextElementNode", node, xmlSecNodeX509SerialNumber, NULL);
        return(-1);
    }
    if(!xmlSecCheckNodeName(cur, xmlSecNodeX509SerialNumber, xmlSecDSigNs)) {
        xmlSecInvalidNodeError(cur, xmlSecNodeX509SerialNumber, NULL);
        return(-1);
    }
    /* parsing and validation of the serial number is done in the XMLSec crypto backends */
    x509Value->issuerSerial = xmlSecGetNodeContentAndTrim(cur);
    if(x509Value->issuerSerial == NULL) {
        xmlSecInternalError("xmlSecGetNodeContentAndTrim", NULL);
        return(-1);
    }
    if(xmlSecIsEmptyString(x509Value->issuerSerial) == 1) {
        if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_STOP_ON_EMPTY_NODE) != 0) {
            xmlSecInvalidNodeContentError(cur, NULL, "empty");
            return(-1);
        }
        /* intentionally ignored: free the trimmed string and leave the
         * field NULL */
        xmlFree(x509Value->issuerSerial);
        x509Value->issuerSerial = NULL;
    }
    cur = xmlSecGetNextElementNode(cur->next);

    /* nothing else is expected */
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }

    /* if exactly one of the components is empty (and was intentionally ignored
     * above because XMLSEC_KEYINFO_FLAGS_STOP_ON_EMPTY_NODE is not set) then
     * the X509IssuerSerial node is incomplete: ignore the whole node (leave
     * both components NULL, as the empty node cases above do) instead of
     * failing; the consumers only use the pair when both components are
     * non-NULL (see xmlSecOpenSSLX509FindCertCtxInitialize()) */
    if(((x509Value->issuerName == NULL) && (x509Value->issuerSerial != NULL)) ||
       ((x509Value->issuerName != NULL) && (x509Value->issuerSerial == NULL))) {
        if(x509Value->issuerName != NULL) {
            xmlFree(x509Value->issuerName);
            x509Value->issuerName = NULL;
        }
        if(x509Value->issuerSerial != NULL) {
            xmlFree(x509Value->issuerSerial);
            x509Value->issuerSerial = NULL;
        }
        return(0);
    }

    /* success */
    return(0);
}

static int
xmlSecKeyX509DataValueXmlRead(xmlSecKeyX509DataValuePtr x509Value, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlAttrPtr attr;
    int ret;

    xmlSecAssert2(x509Value != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    if(xmlSecCheckNodeName(node, xmlSecNodeX509Certificate, xmlSecDSigNs)) {
        ret = xmlSecKeyX509DataValueXmlReadBase64Blob(&(x509Value->cert), node, keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeyX509DataValueXmlReadBase64Blob(cert)", NULL);
            return(-1);
        }
    } else if(xmlSecCheckNodeName(node, xmlSecNodeX509CRL, xmlSecDSigNs)) {
        ret = xmlSecKeyX509DataValueXmlReadBase64Blob(&(x509Value->crl), node, keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeyX509DataValueXmlReadBase64Blob(crl)", NULL);
            return(-1);
        }
    } else if(xmlSecCheckNodeName(node, xmlSecNodeX509SKI, xmlSecDSigNs)) {
        ret = xmlSecKeyX509DataValueXmlReadBase64Blob(&(x509Value->ski), node, keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeyX509DataValueXmlReadBase64Blob(ski)", NULL);
            return(-1);
        }
    } else if(xmlSecCheckNodeName(node, xmlSecNodeX509SubjectName, xmlSecDSigNs)) {
        ret = xmlSecKeyX509DataValueXmlReadString(&(x509Value->subject), node, keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeyX509DataValueXmlReadString(subject)", NULL);
            return(-1);
        }
    } else if(xmlSecCheckNodeName(node, xmlSecNodeX509IssuerSerial, xmlSecDSigNs)) {
        ret = xmlSecKeyX509DataValueXmlReadIssuerSerial(x509Value, node, keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeyX509DataValueXmlReadIssuerSerial", NULL);
            return(-1);
        }
    } else if(xmlSecCheckNodeName(node, xmlSecNodeX509Digest, xmlSecDSig11Ns)) {
        xmlSecAssert2(x509Value->digestAlgorithm == NULL, -1);

        /* The digest algorithm URI is identified with a required unqualified Algorithm attribute */
        attr = xmlHasNsProp(node, xmlSecAttrAlgorithm, NULL);
        if((attr == NULL) || (attr->type != XML_ATTRIBUTE_NODE) || (attr->children == NULL)) {
            xmlSecInvalidNodeAttributeError(node, xmlSecAttrAlgorithm, NULL,
                "empty or missing");
            return(-1);
        }
        x509Value->digestAlgorithm = xmlNodeListGetString(attr->doc, attr->children, 1);
        if(x509Value->digestAlgorithm == NULL) {
            xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(node));
            return(-1);
        }

        /* The <dsig11:X509Digest/> element contains a base64-encoded digest of a certificate. */
        ret = xmlSecKeyX509DataValueXmlReadBase64Blob(&(x509Value->digest), node, keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeyX509DataValueXmlReadBase64Blob(digest)", NULL);
            return(-1);
        }

    } else if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_STOP_ON_UNKNOWN_CHILD) != 0) {
        /* strict schema validation: reject unknown nodes (they are ignored when the flag is not set) */
        xmlSecUnexpectedNodeError(node, NULL);
        return(-1);
    }

    /* done */
    return(0);
}

/** returns the newly created node on success or NULL otherwise, in case of failure the state of the
 * XML tree is undefined */
static xmlNodePtr
xmlSecKeyX509DataValueXmlWriteBase64Blob(
    xmlSecBufferPtr buf,
    xmlNodePtr node,
    const xmlChar* nodeName,
    const xmlChar* nodeNs,
    int base64LineSize,
    int addLineBreaks
) {
    xmlNodePtr child = NULL;
    xmlChar *content = NULL;

    xmlSecAssert2(buf != NULL, NULL);
    xmlSecAssert2(node != NULL, NULL);
    xmlSecAssert2(nodeName != NULL, NULL);

    content = xmlSecBase64Encode(xmlSecBufferGetData(buf), xmlSecBufferGetSize(buf),
        base64LineSize);
    if(content == NULL) {
        xmlSecInternalError("xmlSecBase64Encode", NULL);
        goto done;
    }

    child = xmlSecEnsureEmptyChild(node, nodeName, nodeNs);
    if(child == NULL) {
        xmlSecInternalError2("xmlSecEnsureEmptyChild", NULL, "nodeName=%s", xmlSecErrorsSafeString(nodeName));
        goto done;
    }

    /* the node is empty at this point, so the leading linefeed is set
     * with xmlSecNodeSetContent() (which would wipe the node content) and
     * the base64 content is appended afterwards */
    if(addLineBreaks) {
        if(xmlSecNodeSetContent(child, xmlSecGetDefaultLineFeed()) < 0) {
            child = NULL;
            goto done;
        }
    }

#if LIBXML_VERSION >= 21300
    if(xmlNodeAddContent(child, content) < 0) {
        xmlSecXmlError("xmlNodeAddContent", xmlSecNodeGetName(child));

        child = NULL;
        goto done;
    }
#else /* LIBXML_VERSION >= 21300 */
    /* libxml2 < 2.13.0: xmlNodeAddContent() returns void and cannot report errors */
    xmlNodeAddContent(child, content);
#endif /* LIBXML_VERSION >= 21300 */

    if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
        if(xmlNodeAddContent(child, xmlSecGetDefaultLineFeed()) < 0) {
            xmlSecXmlError("xmlNodeAddContent", xmlSecNodeGetName(child));
            child = NULL;
            goto done;
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeAddContent() returns void and cannot report errors */
        xmlNodeAddContent(child, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
    }

    /* success */

done:
    /* cleanup */
    if(content != NULL) {
        xmlFree(content);
    }
    return(child);
}


/** returns 0 on success or a negative value otherwise, in case of failure the state of the
 * XML tree is undefined */
static int
xmlSecKeyX509DataValueXmlWriteString(const xmlChar* content, xmlNodePtr node,
                                 const xmlChar* nodeName, const xmlChar* nodeNs) {
    xmlNodePtr cur;
    xmlNodePtr txt;
    int contentLen;

    xmlSecAssert2(content != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(nodeName != NULL, -1);

    cur = xmlSecEnsureEmptyChild(node, nodeName, nodeNs);
    if(cur == NULL) {
        xmlSecInternalError2("xmlSecEnsureEmptyChild", NULL, "nodeName=%s", xmlSecErrorsSafeString(nodeName));
        return(-1);
    }

    /* clear the content of the current node (might have whitespaces) */
    if(xmlSecNodeSetContent(cur, NULL) < 0) {
        return(-1);
    }

    /* @p content is a raw (not XML escaped) value, typically a distinguished name
     * taken from the certificate, which may well contain an '&' (e.g. "O=Smith & Co").
     * xmlNodeSetContent() does not store such a value verbatim: it parses its argument
     * as an XML attribute value, expanding entity and character references and
     * silently mangling the value. Build a text node instead: the value is then
     * stored as-is and gets escaped on output. */
    contentLen = xmlStrlen(content);
    if(contentLen > 0) {
        txt = xmlNewTextLen(content, contentLen);
        if(txt == NULL) {
            xmlSecError(XMLSEC_ERRORS_HERE, NULL, "xmlNewTextLen", XMLSEC_ERRORS_R_MALLOC_FAILED,
                "nodeName=%s", xmlSecErrorsSafeString(nodeName));
            return(-1);
        }
        /* note: on success this may merge the text node with an adjacent one, in which
         * case the returned node (not @p txt) owns the content */
        if(xmlAddChild(cur, txt) == NULL) {
            xmlSecXmlError("xmlAddChild", xmlSecNodeGetName(cur));
            xmlFreeNode(txt);
            return(-1);
        }
    }

    /* success */
    return(0);
}

/** returns 0 on success or a negative value otherwise, in case of failure the state of the
 * XML tree is undefined */
static int
xmlSecKeyX509DataValueXmlWrite(
    xmlSecKeyX509DataValuePtr x509Value,
    xmlNodePtr node,
    int base64LineSize,
    int addLineBreaks
) {
    xmlSecAssert2(x509Value != NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    if(!xmlSecBufferIsEmpty(&(x509Value->cert))) {
        xmlNodePtr child;

        child = xmlSecKeyX509DataValueXmlWriteBase64Blob(&(x509Value->cert), node,
            xmlSecNodeX509Certificate, xmlSecDSigNs,
            base64LineSize, addLineBreaks);
        if(child == NULL) {
            xmlSecInternalError("xmlSecKeyX509DataValueXmlWriteBase64Blob(cert)", NULL);
            return(-1);
        }
    }
    if(!xmlSecBufferIsEmpty(&(x509Value->crl))) {
        xmlNodePtr child;

        child = xmlSecKeyX509DataValueXmlWriteBase64Blob(&(x509Value->crl), node,
            xmlSecNodeX509CRL, xmlSecDSigNs,
            base64LineSize, addLineBreaks);
        if(child == NULL) {
            xmlSecInternalError("xmlSecKeyX509DataValueXmlWriteBase64Blob(crl)", NULL);
            return(-1);
        }
    }
    if(!xmlSecBufferIsEmpty(&(x509Value->ski))) {
        xmlNodePtr child;

        child = xmlSecKeyX509DataValueXmlWriteBase64Blob(&(x509Value->ski), node,
            xmlSecNodeX509SKI, xmlSecDSigNs,
            base64LineSize, addLineBreaks);
        if(child == NULL) {
            xmlSecInternalError("xmlSecKeyX509DataValueXmlWriteBase64Blob(ski)", NULL);
            return(-1);
        }
    }
    if(x509Value->subject != NULL) {
        int ret;

        ret = xmlSecKeyX509DataValueXmlWriteString(x509Value->subject, node,
            xmlSecNodeX509SubjectName, xmlSecDSigNs);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecKeyX509DataValueXmlWriteString", NULL,
                "subject=%s", xmlSecErrorsSafeString(x509Value->subject));
            return(-1);
        }
    }
    /* both components are required by the X509IssuerSerialType schema, so the
     * whole X509IssuerSerial node is skipped unless both of them are present
     * (xmlSecKeyX509DataValueXmlReadIssuerSerial() maintains the same "both or
     * neither" invariant when reading: it fails on an empty component with
     * XMLSEC_KEYINFO_FLAGS_STOP_ON_EMPTY_NODE and drops the whole node in the
     * lax mode, so the value never ends up half-empty here) */
    if((x509Value->issuerName != NULL) && (x509Value->issuerSerial != NULL)) {
        xmlNodePtr issuerSerial;
        int ret;

        issuerSerial = xmlSecEnsureEmptyChild(node, xmlSecNodeX509IssuerSerial, xmlSecDSigNs);
        if(issuerSerial == NULL) {
            xmlSecInternalError("xmlSecEnsureEmptyChild(xmlSecNodeX509IssuerSerial)", NULL);
            return(-1);
        }
        ret = xmlSecKeyX509DataValueXmlWriteString(x509Value->issuerName, issuerSerial,
            xmlSecNodeX509IssuerName, xmlSecDSigNs);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecKeyX509DataValueXmlWriteString", NULL,
                "issuerName=%s", xmlSecErrorsSafeString(x509Value->issuerName));
            return(-1);
        }

        ret = xmlSecKeyX509DataValueXmlWriteString(x509Value->issuerSerial, issuerSerial,
            xmlSecNodeX509SerialNumber, xmlSecDSigNs);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecKeyX509DataValueXmlWriteString", NULL,
                "issuerSerial=%s", xmlSecErrorsSafeString(x509Value->issuerSerial));
            return(-1);
        }
    }
    if((!xmlSecBufferIsEmpty(&(x509Value->digest))) && (x509Value->digestAlgorithm != NULL)) {
        xmlNodePtr child;

        child = xmlSecKeyX509DataValueXmlWriteBase64Blob(&(x509Value->digest), node,
            xmlSecNodeX509Digest, xmlSecDSig11Ns,
            base64LineSize, addLineBreaks);
        if(child == NULL) {
            xmlSecInternalError("xmlSecKeyX509DataValueXmlWriteBase64Blob(digest)", NULL);
            return(-1);
        }

        if(xmlSetProp(child, xmlSecAttrAlgorithm, x509Value->digestAlgorithm) == NULL) {
            xmlSecXmlError2("xmlSetProp", NULL, "name=%s", xmlSecErrorsSafeString(xmlSecAttrAlgorithm));
            return(-1);
        }
    }
    return(0);
}

/**
 * @brief Checks if the character is a space that can be ignored while parsing a distinguished name.
 * @details Per RFC 4514 (https://datatracker.ietf.org/doc/html/rfc4514) only the
 * space character (' ' 0x20) may appear unescaped adjacent to the ',' and '+'
 * separators or at the beginning or at the end of an attribute value (to be a
 * part of the value it has to be escaped), so such spaces can be ignored while
 * parsing. Any other whitespace (a tab, a carriage return, a line feed, a
 * vertical tab or a form feed) must be escaped, so it is always significant
 * and must not be skipped or trimmed.
 *
 * @param ch the character to check.
 * @return 1 if the character is an ignorable space or 0 otherwise.
 */
static inline int
xmlSecX509HelpersIsIgnorableSpace(int ch) {
    return(ch == ' ');
}

/**
 * @brief Reads X509 escaped string.
 * @details Reads X509 escaped string (see https://datatracker.ietf.org/doc/html/rfc4514#section-3).
 * The function parses the string in the @p in parameter until end of string or @p delim is encountered.
 * The @p in and @p inSize parameters are moved to the next character (e.g. delimiter if it was encountered
 * during parsing).
 * @param in the in/out pointer to the parsed string.
 * @param inSize the in/out size of the parsed string.
 * @param out the pointer to output string.
 * @param outSize the size of the output string.
 * @param outWritten the number of characters written to the output string.
 * @param delim the delimiter (stop char).
 * @param ignoreTrailingSpaces the flag indicating if unescaped trailing spaces (the space character 0x20 only) should not be copied to output.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecX509EscapedStringRead(
    const xmlChar **in,
    xmlSecSize *inSize,
    xmlSecByte *out,
    xmlSecSize outSize,
    xmlSecSize *outWritten,
    xmlSecByte delim,
    int ignoreTrailingSpaces
) {
    xmlSecByte inCh, inFirstHex = 0;
    xmlSecSize ii, jj, nonSpaceJJ;
    int state = XMLSEC_X509_NAME_READ_STATE_NORMAL;

    xmlSecAssert2(in != NULL, -1);
    xmlSecAssert2((*in) != NULL, -1);
    xmlSecAssert2(inSize != NULL, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2(outWritten != NULL, -1);

    ii = jj = nonSpaceJJ = 0;
    while((ii < (*inSize)) && (state != XMLSEC_X509_NAME_READ_STATE_DELIMITER)) {
        inCh = (*in)[ii];

        switch(state) {
        case XMLSEC_X509_NAME_READ_STATE_NORMAL:
            if(inCh == delim) {
                /* stop */
                state = XMLSEC_X509_NAME_READ_STATE_DELIMITER;
            } else if(inCh == '\\') {
                /* do not update output, move to next char */
                state = XMLSEC_X509_NAME_READ_STATE_AFTER_SLASH1;
                ++ii;
            } else {
                /* copy char and move to next */
                if(jj >= outSize) {
                    xmlSecInvalidSizeOtherError("output buffer is too small", NULL);
                    return(-1);
                }
                out[jj] = inCh;
                ++ii;
                ++jj;

                /* remember position of last non-space char */
                if((ignoreTrailingSpaces != 0) && !xmlSecX509HelpersIsIgnorableSpace(inCh)) {
                    nonSpaceJJ = jj;
                }
            }
            break;
        case XMLSEC_X509_NAME_READ_STATE_AFTER_SLASH1:
            /* if the next char after a backslash is a hex then we expect a \XX escape, otherwise we just remove the backslash */
            if(xmlSecIsHex(inCh)) {
                inFirstHex = inCh;
                state = XMLSEC_X509_NAME_READ_STATE_AFTER_SLASH2;
                ++ii;
            } else {
                /* just remove the backslash: per RFC 4514 section 3 a backslash
                 * may only escape an escapable character or two hex digits, but
                 * any other escaped character is accepted here for backwards
                 * compatibility (this leniency predates 1.3.13); note that
                 * this makes "\q" and "q" parse to the same value */
                state = XMLSEC_X509_NAME_READ_STATE_NORMAL;

                /* copy char and move to next */
                if(jj >= outSize) {
                    xmlSecInvalidSizeOtherError("output buffer is too small", NULL);
                    return(-1);
                }
                out[jj] = inCh;
                ++ii;
                ++jj;

                /* an escaped char is always significant (per RFC 4514 a trailing
                 * space is part of the value only if it is escaped) */
                if(ignoreTrailingSpaces != 0) {
                    nonSpaceJJ = jj;
                }
            }
            break;
        case XMLSEC_X509_NAME_READ_STATE_AFTER_SLASH2:
            /* two XX chars are expected */
            if(xmlSecIsHex(inCh)) {
                state = XMLSEC_X509_NAME_READ_STATE_NORMAL;
                inCh = xmlSecFromHex2(inFirstHex, inCh);
                inFirstHex = 0;

                /* the result is stored in a zero terminated string, so a zero byte
                 * cannot be produced and the escape has to be rejected; this is done
                 * before the output buffer capacity check so that a malformed "\00"
                 * escape is always reported as such rather than as a buffer that is
                 * too small */
                if(inCh == 0) {
                    xmlSecInvalidDataError("Hex escape cannot be used to encode a zero byte", NULL);
                    return(-1);
                }

                /* copy char and move to next */
                if(jj >= outSize) {
                    xmlSecInvalidSizeOtherError("output buffer is too small", NULL);
                    return(-1);
                }
                out[jj] = inCh;
                ++ii;
                ++jj;

                /* an escaped char is always significant (per RFC 4514 a trailing
                 * space is part of the value only if it is escaped) */
                if(ignoreTrailingSpaces != 0) {
                    nonSpaceJJ = jj;
                }
            } else {
                xmlSecInvalidDataError("Expected two hex characters in escape sequence but the second character is not a hex digit", NULL);
                return(-1);
            }
            break;
        default:
            /* This should not be possible: logical error! */
            xmlSecInternalError2("xmlSecX509EscapedStringRead", NULL, "invalid state=%d while parsing x509 name", state);
            return(-1);
        }
    }

    /* reject an incomplete trailing escape sequence (a trailing backslash or a backslash
     * followed by a single hex digit) */
    if((state == XMLSEC_X509_NAME_READ_STATE_AFTER_SLASH1) || (state == XMLSEC_X509_NAME_READ_STATE_AFTER_SLASH2)) {
        xmlSecInvalidDataError("Incomplete escape sequence at the end of the string", NULL);
        return(-1);
    }

    /* success */
    (*inSize) -= ii;
    (*in) += ii;
    if(ignoreTrailingSpaces != 0) {
        (*outWritten) = nonSpaceJJ;
    } else {
        (*outWritten) = jj;
    }

    return(0);
}

/**
 * @brief Reads X509 attr value string.
 * @details Reads X509 attr value string (see https://datatracker.ietf.org/doc/html/rfc4514#section-3) of one of the
 * three types:
 *   - string (eg 'abc')
 *   - quoted string (eg '"abc"')
 *   - hexstring (eg '\#A0B0')
 * The function parses the string in the @p in parameter until end of string or @p delim is encountered.
 * The @p in and @p inSize parameters are moved to the next character (e.g. delimiter if it was encountered
 * during parsing).
 * @param in the in/out pointer to the parsed string.
 * @param inSize the in/out size of the parsed string.
 * @param out the pointer to output string.
 * @param outSize the size of the output string.
 * @param outWritten the number of characters written to the output string.
 * @param outType the type of string (UTF8 or octet).
 * @param delim the delimiter (stop char).
 * @param ignoreTrailingSpaces the flag indicating if unescaped trailing spaces (the space character 0x20 only) should not be copied to output.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecX509AttrValueStringRead(
    const xmlChar **in,
    xmlSecSize *inSize,
    xmlSecByte *out,
    xmlSecSize outSize,
    xmlSecSize *outWritten,
    int *outType,
    xmlSecByte delim,
    int ignoreTrailingSpaces
) {
    int ret;

    xmlSecAssert2(in != NULL, -1);
    xmlSecAssert2((*in) != NULL, -1);
    xmlSecAssert2(inSize != NULL, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2(0 < outSize, -1);
    xmlSecAssert2(outWritten != NULL, -1);
    xmlSecAssert2(outType != NULL, -1);

    /* read value */
    if ((*inSize) == 0) {
        /* empty value */
        (*outWritten) = 0;
        (*outType) = XMLSEC_X509_VALUE_TYPE_UTF8_STRING;
    } else if((**in) == '\"') {
        /* read quoted string */

        /* skip quote */
        ++(*in); --(*inSize);

        /* read string till next un-escaped quote; spaces inside the quoted
         * string are significant (the quoted form exists to allow spaces and
         * special chars in the value), only the un-escaped spaces after the
         * closing quote are skipped below */
        ret = xmlSecX509EscapedStringRead(in, inSize, out, outSize, outWritten, '\"', 0);
        if(ret < 0) {
            xmlSecInternalError("xmlSecX509EscapedStringRead", NULL);
            return(-1);
        }
        (*outType) = XMLSEC_X509_VALUE_TYPE_UTF8_STRING;

        /* skip quote */
        if(((*inSize) == 0) || ((**in) != '\"')) {
            xmlSecInvalidDataError("A double quote '\"' is expected at the end of the quoted string", NULL);
            return(-1);
        }
        ++(*in); --(*inSize);

        /* skip trailing spaces if needed */
        if(ignoreTrailingSpaces != 0) {
            while(((*inSize) > 0) && xmlSecX509HelpersIsIgnorableSpace(**in)) {
                ++(*in); --(*inSize);
            }
        }
    } else if((**in) == '#') {
        /* read octet value:
                hexstring = SHARP 1*hexpair
                hexpair = HEX HEX
        */
        xmlSecSize jj = 0;
        xmlChar hex1, hex2;

        /* skip sharp '#' */
        ++(*in); --(*inSize);

        /* RFC 4514 requires at least one hex pair after '#' (SHARP 1*hexpair) */
        if(((*inSize) == 0) || !(xmlSecIsHex(**in))) {
            xmlSecInvalidDataError("Expected at least one hex pair in octet string after '#'", NULL);
            return(-1);
        }

        /* process pair hex hex from input */
        while((jj < outSize) && ((*inSize) > 0) && (xmlSecIsHex(**in))) {
            /* we always expect pairs of hex digits */
            if((*inSize) < 2) {
                xmlSecInvalidDataError("Expected two hex characters in octet string but got only one", NULL);
                return(-1);
            }
            hex1 = (**in); ++(*in); --(*inSize);
            hex2 = (**in); ++(*in); --(*inSize);
            if(!(xmlSecIsHex(hex2))) {
                xmlSecInvalidDataError("Expected two hex characters in octet string but the second character is not a hex digit", NULL);
                return(-1);
            }

            /* convert and save to output */
            out[jj] = xmlSecFromHex2(hex1, hex2);
            ++jj;
        }

        /* fail if the output buffer was exhausted while hex digits are still
         * left in the input (the value would be truncated) */
        if((jj >= outSize) && ((*inSize) > 0) && (xmlSecIsHex(**in))) {
            xmlSecInvalidSizeOtherError("output buffer is too small", NULL);
            return(-1);
        }
        (*outWritten) = jj;
        (*outType) = XMLSEC_X509_VALUE_TYPE_OCTET_STRING;

        /* skip trailing spaces if needed */
        if(ignoreTrailingSpaces != 0) {
            while(((*inSize) > 0) && xmlSecX509HelpersIsIgnorableSpace(**in)) {
                ++(*in); --(*inSize);
            }
        }
    } else {
        /* read string */
        ret = xmlSecX509EscapedStringRead(in, inSize, out, outSize, outWritten, delim, ignoreTrailingSpaces);
        if(ret < 0) {
            xmlSecInternalError("xmlSecX509EscapedStringRead", NULL);
            return(-1);
        }
        (*outType) = XMLSEC_X509_VALUE_TYPE_UTF8_STRING;
    }

    /* success */
    return(0);
}

/**
 * @brief Reads X509 name and calls callback on every found name/value pair.
 * @details Reads X509 name (see https://datatracker.ietf.org/doc/html/rfc4514#section-3) and calls
 * @p callback on every name / value pair found.
 * @param str the pointer to the parsed string.
 * @param replacements the optional replacements table (can be NULL); the table must be
 *        terminated with a { NULL, NULL } entry.
 * @param callback the callback to be called on every found name / value pair.
 * @param context the context to be passed to callback.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecX509NameRead(const xmlChar *str, xmlSecX509NameReplacements *replacements, xmlSecX509NameReadCallback callback, void * context) {
    xmlSecByte name[XMLSEC_X509_NAME_SIZE];
    xmlSecByte value[XMLSEC_X509_VALUE_SIZE];
    const xmlChar *scan;
    xmlSecSize strSize, nameSize, valueSize, scanSize;
    int type;
    int ret;

    xmlSecAssert2(str != NULL, -1);
    xmlSecAssert2(callback != NULL, -1);

    strSize = xmlSecStrlen(str);
    while(strSize > 0) {
        /* skip whitespace after the comma: here any XML whitespace (a space, a tab, a
         * carriage return or a line feed) may be skipped, not only a space: the DN is
         * read from an XML element's content, which is routinely re-formatted
         * (pretty-printed) with a line feed and an indent after every ',', and
         * xmlSecGetNodeContentAndTrim() only trims the very beginning and end of the
         * content. Whitespace that is a part of the attribute name must be escaped
         * (RFC 4514 section 3) and is therefore not affected. */
        while((strSize > 0) && xmlIsBlank_ch(*str)) {
            ++str; --strSize;
        }

        /* reject an unescaped ',' or '+' in the attribute name: per RFC 4514
         * an unescaped ',' separates the name/value pairs (RDNs) and an
         * unescaped '+' separates the values of a multi-valued RDN, which is
         * not supported; a backslash escapes the next character, so an
         * escaped ',' or '+' is allowed. Without this check a stray ',' would
         * end up inside the name (eg "CN=a,,OU=b" would yield the name ",OU"
         * for the second pair) */
        scan = str;
        scanSize = strSize;
        while((scanSize > 0) && (*scan != '=')) {
            if(*scan == '\\') {
                /* the backslash escapes the next character, so skip both; if
                 * it is the last character of the name region the reader
                 * below will report the incomplete escape sequence */
                if(scanSize == 1) {
                    break;
                }
                scan += 2;
                scanSize -= 2;
            } else if((*scan == ',') || (*scan == '+')) {
                xmlSecInvalidDataError("An unescaped ',' or '+' is not allowed in the attribute name", NULL);
                return(-1);
            } else {
                ++scan;
                --scanSize;
            }
        }

        /* read name */
        nameSize = 0;
        ret = xmlSecX509EscapedStringRead(&str, &strSize, name, sizeof(name) - 1, &nameSize, '=', 1);
        if(ret < 0) {
            xmlSecInternalError("xmlSecX509EscapedStringRead", NULL);
            return(-1);
        }
        xmlSecAssert2(nameSize < sizeof(name), -1);
        if(nameSize == 0) {
            xmlSecInvalidDataError("empty attribute name", NULL);
            return(-1);
        }
        name[nameSize] = '\0';

        /* expect and skip '=' */
        if((strSize == 0) || (*str != '=')) {
            xmlSecInvalidDataError("An equal sign '=' is expected between name and value", NULL);
            return(-1);
        }
        ++str; --strSize;

        /* skip spaces after '=': per RFC 4514 only the space character may
         * appear unescaped after '=' (any other whitespace, e.g. a tab, a
         * carriage return or a line feed, must be escaped and is therefore
         * significant); see xmlSecX509HelpersIsIgnorableSpace() */
        while((strSize > 0) && xmlSecX509HelpersIsIgnorableSpace(*str)) {
            ++str; --strSize;
        }

        /* reject an unescaped '+' in the value: per RFC 4514 it separates the
         * values of a multi-valued RDN (eg "OU=Sales+CN=J. Smith"), which is
         * not supported; a backslash escapes the next character, an unescaped
         * ',' terminates the value, and ',' and '+' inside a double-quoted
         * string are literal. The quoted form applies only when the value
         * starts with '"' (a '"' in the middle of a plain string is a regular
         * character, the same way the value reader below treats it) */
        scan = str;
        scanSize = strSize;
        if((scanSize > 0) && (*scan == '\"')) {
            /* the value is a quoted string: skip to the closing unescaped
             * quote, if any; if the quoted string is unterminated the value
             * reader below will report it */
            ++scan;
            --scanSize;
            while((scanSize > 0) && (*scan != '\"')) {
                if(*scan == '\\') {
                    /* the backslash escapes the next character, so skip both;
                     * if it is the last character of the region the value
                     * reader below will report the incomplete escape sequence */
                    if(scanSize == 1) {
                        break;
                    }
                    scan += 2;
                    scanSize -= 2;
                } else {
                    ++scan;
                    --scanSize;
                }
            }
            if((scanSize > 0) && (*scan == '\"')) {
                ++scan;
                --scanSize;
            }
        }
        while((scanSize > 0) && (*scan != ',')) {
            if(*scan == '\\') {
                /* the backslash escapes the next character, so skip both; if
                 * it is the last character of the region the value reader
                 * below will report the incomplete escape sequence */
                if(scanSize == 1) {
                    break;
                }
                scan += 2;
                scanSize -= 2;
            } else if(*scan == '+') {
                xmlSecInvalidDataError("An unescaped '+' is not allowed in the value of a name/value pair since multi-valued RDNs are not supported", NULL);
                return(-1);
            } else {
                ++scan;
                --scanSize;
            }
        }

        /* read value */
        ret = xmlSecX509AttrValueStringRead(&str, &strSize, value, sizeof(value) - 1, &valueSize, &type, ',', 1);
        if(ret < 0) {
            xmlSecInternalError("xmlSecX509AttrValueStringRead", NULL);
            return(-1);
        }
        xmlSecAssert2(valueSize < sizeof(value), -1);
        value[valueSize] = '\0';


        /* handle replacements: only a { NULL, NULL } row terminates the table; a row
         * that has an original value but no replacement value is a bug in the caller */
        if (replacements != NULL) {
            xmlSecX509NameReplacements *cur;
            for(cur = replacements; (cur->original != NULL); ++cur) {
                if (xmlStrcmp(BAD_CAST name, cur->original) != 0) {
                    continue;
                }
                xmlSecAssert2(cur->replacement != NULL, -1);

                /* found replacement; xmlStrPrintf() returns the number of bytes
                 * that *would* have been written, so truncation must be detected
                 * explicitly (a return value >= buffer size means the name was cut) */
                ret = xmlStrPrintf(BAD_CAST name, sizeof(name), "%s", cur->replacement);
                if((ret < 0) || ((size_t)ret >= sizeof(name))) {
                    xmlSecInternalError("replacement name too long", NULL);
                    return(-1);
                }
                break;
            }
        }

        /* callback */
        ret = callback(name, value, valueSize, type, context);
        if(ret < 0) {
            xmlSecInternalError("xmlSecX509NameReadCallback", NULL);
            return(-1);
        }

        /* we expect either end of string or comma separating name / value pairs */
        if((strSize > 0) && ((*str) == ',')) {
            ++str; --strSize;
            /* a single ',' at the very end of the string is intentionally
             * accepted: the loop simply terminates after consuming it (any
             * trailing whitespace is skipped too, see above). A ',' followed
             * by a valid RDN, with or without whitespace (eg "CN=a, OU=b"),
             * is the normal accepted case; a ',' followed by anything else
             * fails below (eg a doubled ',' is caught by the attribute name
             * pre-scan and a malformed RDN by the name and value readers). */
        } else if (strSize > 0) {
            xmlSecInvalidDataError("A comma ',' is expected between name/value pairs", NULL);
            return(-1);
        }
    }

    /* success */
    return(0);
}

/**
 * @brief Converts DER-encoded serial number to decimal string.
 * @details Converts a DER-encoded ASN.1 INTEGER (serial number) to its decimal string
 * representation.
 * @param data the serial number bytes (big-endian, unsigned).
 * @param dataSize the number of bytes in @p data.
 * @return the decimal string on success or NULL if an error occurs.
 * Caller is responsible for freeing the returned string with xmlFree().
 */
xmlChar*
xmlSecX509SerialNumberWrite(const xmlSecByte *data, xmlSecSize dataSize) {
    xmlChar *resString = NULL;
    unsigned char *workBytes = NULL;
    size_t workBytesLen;
    size_t resSize;
    size_t resLen;
    size_t ii;
    unsigned int carry;
    unsigned int remainder;
    int allZero;
    xmlChar *res = NULL;

    xmlSecAssert2(data != NULL, NULL);
    xmlSecAssert2(dataSize > 0, NULL);

    /* Skip leading 0x00 bytes: DER INTEGER encoding of positive values with MSB=1
     * requires a leading 0x00, so dataSize may be one byte greater than the actual
     * value size (e.g. 21 for a 20-byte value). */
    while((dataSize > 1U) && (data[0] == 0x00U)) {
        ++data;
        --dataSize;
    }
    /* enforce the length limit */
    if(dataSize > XMLSEC_X509_MAX_SERIAL_NUMBER_BYTES) {
        xmlSecInvalidDataError("Serial number is longer than the supported length", NULL);
        goto done;
    }

    workBytesLen = (size_t)dataSize;

    /* Allocate buffer for result */
    resSize = XMLSEC_X509_MAX_SERIAL_NUMBER_CHARS;
    resString = (xmlChar*)xmlMalloc(resSize);
    if(resString == NULL) {
        xmlSecMallocError(resSize, NULL);
        goto done;
    }
    memset(resString, 0, resSize);

    /* Make a working copy of bytes */
    workBytes = (unsigned char*)xmlMalloc(workBytesLen);
    if(workBytes == NULL) {
        xmlSecMallocError(workBytesLen, NULL);
        goto done;
    }
    memcpy(workBytes, data, workBytesLen);

    /* Build string from right to left using repeated division by 10 */
    resLen = 0;

    while(workBytesLen > 0) {
        /* Check if all bytes are zero */
        allZero = 1;
        for(ii = 0; ii < workBytesLen; ii++) {
            if(workBytes[ii] != 0) {
                allZero = 0;
                break;
            }
        }
        if(allZero) {
            break;
        }

        /* Divide by 10: for each byte, compute (carry * 256 + byte) / 10 */
        carry = 0;
        for(ii = 0; ii < workBytesLen; ii++) {
            remainder = carry * 256 + workBytes[ii];
            workBytes[ii] = (unsigned char)(remainder / 10);
            carry = remainder % 10;
        }

        /* Add remainder as digit (building string in reverse order) */
        if(resLen >= resSize - 1) {
            xmlSecInternalError("result buffer too small", NULL);
            goto done;
        }
        resString[resLen++] = (xmlChar)('0' + carry);

        /* Remove leading zeros from workBytes */
        while((workBytesLen > 0) && (workBytes[0] == 0)) {
            memmove(workBytes, workBytes + 1, workBytesLen - 1);
            workBytesLen--;
        }
    }

    /* If the number was zero */
    if(resLen == 0) {
        resString[resLen++] = '0';
    }

    /* Reverse the string (since we built it backwards) */
    for(ii = 0; ii < (resLen / 2); ii++) {
        xmlChar tmp = resString[ii];
        size_t reverseIdx = resLen - 1 - ii;
        resString[ii] = resString[reverseIdx];
        resString[reverseIdx] = tmp;
    }

    /* just to make sure */
    resString[resLen] = '\0';

    /* Done */
    res = resString;
    resString = NULL;

done:
    if(workBytes != NULL) {
        xmlFree(workBytes);
    }
    if(resString != NULL) {
        xmlFree(resString);
    }
    return(res);
}

/**
 * @brief Converts decimal string serial number to DER-encoded ASN.1 INTEGER bytes.
 * @details Converts a decimal string serial number to its DER-encoded ASN.1 INTEGER
 * byte representation (big-endian, with a leading 0x00 byte prepended when
 * the most-significant bit is set, per ASN.1 DER (X.690) encoding of signed INTEGERs).
 * @param str the decimal string representation of the serial number.
 * @param res the output buffer for the DER-encoded big-endian bytes.
 * @param resSize the size of @p res in bytes (must be >= XMLSEC_X509_MAX_SERIAL_NUMBER_BYTES + 1).
 * @param written the number of bytes written to @p res.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecX509SerialNumberRead(const xmlChar *str, xmlSecByte *res, xmlSecSize resSize, xmlSecSize *written) {
    unsigned char buf[XMLSEC_X509_MAX_SERIAL_NUMBER_BYTES + 1];
    size_t start;
    size_t len;
    size_t idx;
    unsigned int digit;
    unsigned int carry;

    xmlSecAssert2(str != NULL, -1);
    xmlSecAssert2(res != NULL, -1);
    xmlSecAssert2(written != NULL, -1);

    /* reject empty string */
    if(str[0] == '\0') {
        xmlSecInvalidDataError("empty integer string", NULL);
        return(-1);
    }

    /* Skip leading zeros: they do not change the value, so a number padded with
     * leading zeros must not be rejected by the length check below */
    while((str[0] == '0') && (str[1] != '\0')) {
        ++str;
    }

    /* XMLSEC_X509_MAX_SERIAL_NUMBER_BYTES bytes can hold at most
     * XMLSEC_X509_MAX_SERIAL_NUMBER_CHARS - 1 decimal digits (the macro value
     * includes room for the NUL terminator); reject anything longer to avoid
     * unnecessary CPU work on untrusted input */
    if(xmlStrlen(str) >= XMLSEC_X509_MAX_SERIAL_NUMBER_CHARS) {
        xmlSecInvalidSizeOtherError("integer string is too long", NULL);
        return(-1);
    }

    /* buf[0] is reserved for the DER sign prefix; the value occupies
     * buf[1..sizeof(buf)-1], i.e. at most XMLSEC_X509_MAX_SERIAL_NUMBER_BYTES bytes */
    memset(buf, 0, sizeof(buf));
    start = sizeof(buf) - 1;

    for(idx = 0; str[idx] != '\0'; ++idx) {
        if((str[idx] < '0') || (str[idx] > '9')) {
            xmlSecInvalidDataError("invalid integer string", NULL);
            return(-1);
        }

        digit = (unsigned int)(str[idx] - '0');
        carry = digit;

        /* Multiply the current value by 10 and add the next decimal digit. */
        for(len = sizeof(buf); len > start; --len) {
            unsigned int value;

            value = ((unsigned int)buf[len - 1]) * 10U + carry;
            buf[len - 1] = (unsigned char)(value & 0xFFU);
            carry = value >> 8;
        }

        while(carry > 0U) {
            /* a carry out of the value region means the minimal representation
             * needs one more byte, i.e. the value is >= 2^160 */
            if(start == 1U) {
                xmlSecInvalidDataError("integer value is too large", NULL);
                return(-1);
            }
            --start;
            buf[start] = (unsigned char)(carry & 0xFFU);
            carry >>= 8;
        }
    }

    /* buf[start] is always non-zero here because:
     *   - the carry loop (the only path that decrements start) writes carry & 0xFF where carry > 0;
     *   - for input "0" start stays at sizeof(buf)-1 and buf[start]==0 is the valid zero value,
     *     but that case is guarded by start == sizeof(buf)-1 so no advancement is needed. */
    xmlSecAssert2((start == (sizeof(buf) - 1U)) || (buf[start] != 0U), -1);

    /* ASN.1 INTEGER is signed: prepend 0x00 for positive values with MSB set.
     * start is always > 0 here (the carry loop above errors out before
     * decrementing start below 1), so the sign prefix byte always fits */
    if((buf[start] & 0x80U) != 0U) {
        --start;
        buf[start] = 0U;
    }

    /* start is always in [0, sizeof(buf)-1] at this point */
    xmlSecAssert2(start < sizeof(buf), -1);
    len = sizeof(buf) - start;
    xmlSecAssert2(len > 0, -1);
    xmlSecAssert2(len <= resSize, -1);

    memcpy(res, buf + start, len);
    (*written) = (xmlSecSize)len;
    return(0);
}

#else /* XMLSEC_NO_X509 */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* XMLSEC_NO_X509 */
