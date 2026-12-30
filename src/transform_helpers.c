/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief Helper functions for transform implementations.
 */

#include "globals.h"
#include <string.h>
#include <stddef.h>

#include <libxml/tree.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/keysdata.h>
#include <xmlsec/keys.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/errors.h>
#include <xmlsec/private/buffer.h>
#include <xmlsec/private/keydata.h>
#include <xmlsec/private/keys.h>
#include <xmlsec/private/keyinfo.h>
#include <xmlsec/private/keymngr.h>
#include <xmlsec/private/transforms.h>
#include <xmlsec/private/transforms_ctx.h>
#include <xmlsec/private/base64.h>
#include <xmlsec/private/xmltree.h>

#include "cast_helpers.h"
#include "keysdata_helpers.h"
#include "transform_helpers.h"



/******************************************************************************
 *
 * Helper transform functions
 *
 *****************************************************************************/

#ifndef XMLSEC_NO_CONCATKDF


/* The max size in bytes of a decoded ConcatKDFParams bit string attribute
 * (AlgorithmID / PartyUInfo / PartyVInfo / SuppPubInfo / SuppPrivInfo). These are
 * small identifiers, so the decoded size is bounded to keep the allocation done for
 * untrusted content and the resulting "FixedInfo" value used by the KDF bounded. */
#ifndef XMLSEC_TRANSFORM_CONCATKDF_MAX_BIT_STRING_ATTR_SIZE
#define XMLSEC_TRANSFORM_CONCATKDF_MAX_BIT_STRING_ATTR_SIZE     ((xmlSecSize)1024)
#endif  /* XMLSEC_TRANSFORM_CONCATKDF_MAX_BIT_STRING_ATTR_SIZE */

/* reads optional attribute and decodes it as bit string (https://www.w3.org/TR/xmlenc-core1/#sec-ConcatKDF):
 *
 * 1/ The bitstring is divided into octets using big-endian encoding. If the length of the bitstring is not
 *    a multiple of 8 then add padding bits (value 0) as necessary to the last octet to make it a multiple of 8.
 * 2/ Prepend one octet to the octets string from step 1. This octet shall identify (in a big-endian representation)
 *    the number of padding bits added to the last octet in step 1.
 * 3/ Encode the octet string resulting from step 2 as a hexBinary string.
 *
 * Example: the bitstring 11011, which is 5 bits long, gets 3 additional padding bits to become the bitstring
 * 11011000 (or D8 in hex). This bitstring is then prepended with one octet identifying the number of padding bits
 * to become the octet string (in hex) 03D8, which then finally is encoded as a hexBinary string value of "03D8".
 *
 * While any bit string can be used with ConcatKDF, it is RECOMMENDED to keep byte aligned for greatest interoperability.
 *
 * TODO: only byte aligned bit strings are supported (https://github.com/lsh123/xmlsec/issues/514)
 */
static int
xmlSecTransformConcatKdfParamsReadBitsAttr(xmlSecBufferPtr buf, xmlNodePtr node, const xmlChar* attrName) {
    xmlAttrPtr attr;
    xmlChar * attrValue;
    xmlSecByte* data;
    xmlSecSize attrLen;
    xmlSecSize size;
    int ret;

    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(attrName != NULL, -1);

    /* the bits attributes are optional and unqualified per the XML Encryption 1.1 schema */
    attr = xmlHasNsProp(node, attrName, NULL);
    if((attr == NULL) || (attr->type != XML_ATTRIBUTE_NODE) || (attr->children == NULL)) {
        xmlSecBufferClear(buf);
        return(0);
    }
    attrValue = xmlNodeListGetString(attr->doc, attr->children, 1);
    if(attrValue == NULL) {
        xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(node));
        return(-1);
    }

    /* a hex string decodes to half its length: bound the encoded length before
     * xmlSecBufferHexRead() allocates memory for the decoded value (the decoded
     * size is additionally checked after the decode). */
    attrLen = xmlSecStrlen(attrValue);
    if(attrLen > XMLSEC_TRANSFORM_CONCATKDF_MAX_BIT_STRING_ATTR_SIZE * 2) {
        xmlSecInvalidSizeMoreThanError("ConcatKDF bits attribute length",
            attrLen, XMLSEC_TRANSFORM_CONCATKDF_MAX_BIT_STRING_ATTR_SIZE * 2, NULL);
        xmlFree(attrValue);
        return(-1);
    }

    ret = xmlSecBufferHexRead(buf, attrValue);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferHexRead", NULL);
        xmlFree(attrValue);
        return(-1);
    }
    xmlFree(attrValue);

    data = xmlSecBufferGetData(buf);
    size = xmlSecBufferGetSize(buf);
    if((data == NULL) || (size == 0)) {
        /* empty bits attributes are allowed and simply do not contribute any data to the KDF */
        return(0);
    }
    if(size > XMLSEC_TRANSFORM_CONCATKDF_MAX_BIT_STRING_ATTR_SIZE) {
        xmlSecInvalidSizeMoreThanError("decoded ConcatKDF bits attribute size",
            size, XMLSEC_TRANSFORM_CONCATKDF_MAX_BIT_STRING_ATTR_SIZE, NULL);
        return(-1);
    }

    /* only byte aligned bit strings are supported */
    if(data[0] != 0) {
        xmlSecInvalidDataError("The padding bits count must be 0 (only byte aligned bit strings are supported)", NULL);
        return (-1);
    }

    ret = xmlSecBufferRemoveHead(buf, 1);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferRemoveHead", NULL);
        return(-1);
    }

    /* done */
    return(0);
}


int
xmlSecTransformConcatKdfParamsInitialize(xmlSecTransformConcatKdfParamsPtr params) {
    int ret;

    xmlSecAssert2(params != NULL, -1);
    memset(params, 0, sizeof(*params));

    ret = xmlSecBufferInitialize(&(params->bufAlgorithmID), XMLSEC_TRANSFORM_CONCATKDF_MAX_BIT_STRING_ATTR_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(bufAlgorithmID)", NULL);
        xmlSecTransformConcatKdfParamsFinalize(params);
        return(-1);
    }

    ret = xmlSecBufferInitialize(&(params->bufPartyUInfo), XMLSEC_TRANSFORM_CONCATKDF_MAX_BIT_STRING_ATTR_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(bufPartyUInfo)", NULL);
        xmlSecTransformConcatKdfParamsFinalize(params);
        return(-1);
    }

    ret = xmlSecBufferInitialize(&(params->bufPartyVInfo), XMLSEC_TRANSFORM_CONCATKDF_MAX_BIT_STRING_ATTR_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(bufPartyVInfo)", NULL);
        xmlSecTransformConcatKdfParamsFinalize(params);
        return(-1);
    }

    ret = xmlSecBufferInitialize(&(params->bufSuppPubInfo), XMLSEC_TRANSFORM_CONCATKDF_MAX_BIT_STRING_ATTR_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(bufSuppPubInfo)", NULL);
        xmlSecTransformConcatKdfParamsFinalize(params);
        return(-1);
    }

    ret = xmlSecBufferInitialize(&(params->bufSuppPrivInfo), XMLSEC_TRANSFORM_CONCATKDF_MAX_BIT_STRING_ATTR_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(bufSuppPrivInfo)", NULL);
        xmlSecTransformConcatKdfParamsFinalize(params);
        return(-1);
    }
    xmlSecBufferMakeSecure(&(params->bufSuppPrivInfo));

    /* done */
    return(0);
}

void
xmlSecTransformConcatKdfParamsFinalize(xmlSecTransformConcatKdfParamsPtr params) {
    xmlSecAssert(params != NULL);

    if(params->digestMethod != NULL) {
        xmlFree(params->digestMethod);
    }
    xmlSecBufferFinalize(&(params->bufAlgorithmID));
    xmlSecBufferFinalize(&(params->bufPartyUInfo));
    xmlSecBufferFinalize(&(params->bufPartyVInfo));
    xmlSecBufferFinalize(&(params->bufSuppPubInfo));
    xmlSecBufferFinalize(&(params->bufSuppPrivInfo));

    memset(params, 0, sizeof(*params));
}

int
xmlSecTransformConcatKdfParamsRead(xmlSecTransformConcatKdfParamsPtr params, xmlNodePtr node) {
    xmlNodePtr cur;
    xmlAttrPtr attr;
    int ret;

    xmlSecAssert2(params != NULL, -1);
    xmlSecAssert2(params->digestMethod == NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    /* first (and only) node is required DigestMethod */
    cur  = xmlSecGetNextElementNode(node->children);
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeDigestMethod, xmlSecDSigNs))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeDigestMethod, NULL);
        return(-1);
    }
    /* the unqualified Algorithm attribute is required per the XML Signature schema */
    attr = xmlHasNsProp(cur, xmlSecAttrAlgorithm, NULL);
    if((attr == NULL) || (attr->type != XML_ATTRIBUTE_NODE) || (attr->children == NULL)) {
        xmlSecInvalidNodeAttributeError(cur, xmlSecAttrAlgorithm, NULL,
            "empty or missing");
        return(-1);
    }
    params->digestMethod = xmlNodeListGetString(attr->doc, attr->children, 1);
    if(params->digestMethod == NULL) {
        xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(cur));
        return(-1);
    }
    cur = xmlSecGetNextElementNode(cur->next);

    /* if we have something else then it's an error */
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }

    /* now read all attributes */
    ret = xmlSecTransformConcatKdfParamsReadBitsAttr(&(params->bufAlgorithmID), node, xmlSecAttrConcatKDFAlgorithmID);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformConcatKdfParamsReadBitsAttr(AlgorithmID)", NULL);
        return(-1);
    }
    ret = xmlSecTransformConcatKdfParamsReadBitsAttr(&(params->bufPartyUInfo), node, xmlSecAttrConcatKDFPartyUInfo);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformConcatKdfParamsReadBitsAttr(PartyUInfo)", NULL);
        return(-1);
    }
    ret = xmlSecTransformConcatKdfParamsReadBitsAttr(&(params->bufPartyVInfo), node, xmlSecAttrConcatKDFPartyVInfo);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformConcatKdfParamsReadBitsAttr(PartyVInfo)", NULL);
        return(-1);
    }
    ret = xmlSecTransformConcatKdfParamsReadBitsAttr(&(params->bufSuppPubInfo), node, xmlSecAttrConcatKDFSuppPubInfo);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformConcatKdfParamsReadBitsAttr(SuppPubInfo)", NULL);
        return(-1);
    }
    ret = xmlSecTransformConcatKdfParamsReadBitsAttr(&(params->bufSuppPrivInfo), node, xmlSecAttrConcatKDFSuppPrivInfo);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformConcatKdfParamsReadBitsAttr(SuppPrivInfo)", NULL);
        return(-1);
    }

    /* done! */
    return(0);
}

/*
 * Adds @p size to @p total, saturating at XMLSEC_SIZE_MAX on overflow so that the
 * allocation check performed by the caller fails instead of the sum wrapping around.
 */
static inline void
xmlSecTransformSizeAddChecked(xmlSecSize* total, xmlSecSize size) {
    xmlSecAssert(total != NULL);

    if((*total) > (XMLSEC_SIZE_MAX - size)) {
        (*total) = XMLSEC_SIZE_MAX;
    } else {
        (*total) += size;
    }
}

/* https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Ar3.pdf
 * For this format, FixedInfo is a bit string equal to the following concatenation:
 *
 * AlgorithmID || PartyUInfo || PartyVInfo {|| SuppPubInfo }{|| SuppPrivInfo }
 *
 * Note: the result contains SuppPrivInfo, the only private ConcatKDF parameter
 * (whose buffer is marked secure during initialization), so @p bufFixedInfo is marked
 * secure here too: this keeps the value wiped with xmlSecMemCleanse() when the buffer
 * is freed or grown. All in-tree callers already pass a secure buffer (the output
 * buffer of a key derivation transform).
 */
int
xmlSecTransformConcatKdfParamsGetFixedInfo(
    xmlSecTransformConcatKdfParamsPtr params,
    xmlSecBufferPtr bufFixedInfo
) {
    xmlSecSize size;
    int ret;

    xmlSecAssert2(params != NULL, -1);
    xmlSecAssert2(bufFixedInfo != NULL, -1);

    /* do this before growing the buffer so that the growth is done the secure way
     * (see xmlSecBufferSetMaxSize()) */
    xmlSecBufferMakeSecure(bufFixedInfo);

    size = 0;
    xmlSecTransformSizeAddChecked(&size, xmlSecBufferGetSize(&(params->bufAlgorithmID)));
    xmlSecTransformSizeAddChecked(&size, xmlSecBufferGetSize(&(params->bufPartyUInfo)));
    xmlSecTransformSizeAddChecked(&size, xmlSecBufferGetSize(&(params->bufPartyVInfo)));
    xmlSecTransformSizeAddChecked(&size, xmlSecBufferGetSize(&(params->bufSuppPubInfo)));
    xmlSecTransformSizeAddChecked(&size, xmlSecBufferGetSize(&(params->bufSuppPrivInfo)));
    if(size == XMLSEC_SIZE_MAX) {
        xmlSecInternalError("FixedInfo size overflow", NULL);
        return(-1);
    }

    ret = xmlSecBufferSetMaxSize(bufFixedInfo, size);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetMaxSize", NULL,
            "size=" XMLSEC_SIZE_FMT, size);
        return (-1);
    }

    ret = xmlSecBufferSetData(bufFixedInfo,
        xmlSecBufferGetData(&(params->bufAlgorithmID)),
        xmlSecBufferGetSize(&(params->bufAlgorithmID)));
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferSetData(AlgorithmID)", NULL);
        return (-1);
    }
    ret = xmlSecBufferAppend(bufFixedInfo,
        xmlSecBufferGetData(&(params->bufPartyUInfo)),
        xmlSecBufferGetSize(&(params->bufPartyUInfo)));
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferAppend(PartyUInfo)", NULL);
        return (-1);
    }
    ret = xmlSecBufferAppend(bufFixedInfo,
        xmlSecBufferGetData(&(params->bufPartyVInfo)),
        xmlSecBufferGetSize(&(params->bufPartyVInfo)));
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferAppend(PartyVInfo)", NULL);
        return (-1);
    }
    ret = xmlSecBufferAppend(bufFixedInfo,
        xmlSecBufferGetData(&(params->bufSuppPubInfo)),
        xmlSecBufferGetSize(&(params->bufSuppPubInfo)));
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferAppend(SuppPubInfo)", NULL);
        return (-1);
    }
    ret = xmlSecBufferAppend(bufFixedInfo,
        xmlSecBufferGetData(&(params->bufSuppPrivInfo)),
        xmlSecBufferGetSize(&(params->bufSuppPrivInfo)));
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferAppend(SuppPrivInfo)", NULL);
        return (-1);
    }

    /* done */
    return(0);
}

/**
 * @brief Resolves the extra algorithms of a ConcatKDF transform.
 * @details Resolves the ConcatKDF DigestMethod algorithm (the effective value
 * from @p params) to the corresponding digest transform id: the href is looked
 * up in the global collection of the registered transform klasses with
 * #xmlSecTransformIdsFindByHref(). The resolved transform id is checked
 * against the enabled transforms list by #xmlSecTransformNodeRead().
 * @param params the pointer to the ConcatKDF params.
 * @param digestId the pointer to the variable that receives the resolved
 * DigestMethod transform id.
 *
 * @return 0 on success or a negative value if an error occurs. The function
 * fails if the transform corresponding to the DigestMethod algorithm is not
 * globally registered (for example, when it was not compiled in).
 */
int
xmlSecTransformConcatKdfParamsGetExtraAlgorithms(
    xmlSecTransformConcatKdfParamsPtr params,
    xmlSecTransformId* digestId
) {
    const xmlChar* digestHref;
    xmlSecTransformId digestIdValue;

    xmlSecAssert2(params != NULL, -1);
    xmlSecAssert2(digestId != NULL, -1);

    /* the DigestMethod is required by xmlSecTransformConcatKdfParamsRead() */
    digestHref = params->digestMethod;
    xmlSecAssert2(digestHref != NULL, -1);

    /* the digest transform must be globally registered */
    digestIdValue = xmlSecTransformIdsFindByHref(digestHref, xmlSecTransformUsageDigestMethod);
    if(digestIdValue == xmlSecTransformIdUnknown) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_ALGORITHM, NULL,
            "digest algorithm=\"%s\" is not available: the corresponding transform is not registered",
            xmlSecErrorsSafeString(digestHref));
        return(-1);
    }

    (*digestId) = digestIdValue;
    return(0);
}

#endif /* XMLSEC_NO_CONCATKDF */

/* Seeds the current recursion counters and the operation of a freshly created KeyInfo
 * context used to process a child &lt;dsig:KeyInfo/&gt; element of a transform node (the
 * &lt;enc:OriginatorKeyInfo/&gt; or &lt;enc:RecipientKeyInfo/&gt; of an
 * &lt;enc:AgreementMethod/&gt;). The counters and the operation are internal state and
 * so are deliberately not copied by xmlSecKeyInfoCtxCopyUserPref(). Without the
 * operation, a nested &lt;enc:EncryptedKey/&gt; or &lt;xenc11:DerivedKey/&gt; inside
 * these elements cannot be processed: xmlSecKeyInfoCtxCreateEncCtx() would map the
 * unset operation to xmlSecTransformOperationNone and the encryption/decryption
 * would fail. */
static void
xmlSecTransformKeyInfoCtxSeedInternalState(xmlSecKeyInfoCtxPtr keyInfoCtx, xmlSecKeyInfoCtxPtr parentKeyInfoCtx) {
    xmlSecAssert(keyInfoCtx != NULL);
    xmlSecAssert(parentKeyInfoCtx != NULL);

    keyInfoCtx->operation = parentKeyInfoCtx->operation;
    keyInfoCtx->curRetrievalMethodLevel = parentKeyInfoCtx->curRetrievalMethodLevel;
    keyInfoCtx->curKeyInfoReferenceLevel = parentKeyInfoCtx->curKeyInfoReferenceLevel;

#ifndef XMLSEC_NO_XMLENC
    keyInfoCtx->curEncryptedKeyLevel = parentKeyInfoCtx->curEncryptedKeyLevel + 1;
#endif /* XMLSEC_NO_XMLENC */
}

xmlSecKeyPtr
xmlSecTransformReadKeyInfoNode(xmlSecKeyDataType keyType, xmlNodePtr node,
    xmlSecTransformPtr transform, xmlSecTransformCtxPtr transformCtx)
{
    xmlSecKeyInfoCtx keyInfoCtx;
    xmlSecKeysMngrPtr keysMngr;
    xmlSecKeyPtr key = NULL;
    xmlSecKeyPtr res = NULL;
    int ret;

    xmlSecAssert2(node != NULL, NULL);
    xmlSecAssert2(transform != NULL, NULL);
    xmlSecAssert2(transformCtx != NULL, NULL);
    xmlSecAssert2(transformCtx->parentKeyInfoCtx != NULL, NULL);

    keysMngr = transformCtx->parentKeyInfoCtx->keysMngr;
    xmlSecAssert2(keysMngr != NULL, NULL);
    xmlSecAssert2(keysMngr->getKey != NULL, NULL);

    /* create keyinfo ctx */
    ret = xmlSecKeyInfoCtxInitialize(&keyInfoCtx, keysMngr);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoCtxInitialize", xmlSecNodeGetName(node));
        return(NULL);
    }
    ret = xmlSecKeyInfoCtxCopyUserPref(&keyInfoCtx, transformCtx->parentKeyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoCtxCopyUserPref", xmlSecNodeGetName(node));
        goto done;
    }
    xmlSecTransformKeyInfoCtxSeedInternalState(&keyInfoCtx, transformCtx->parentKeyInfoCtx);
    keyInfoCtx.mode = xmlSecKeyInfoModeRead;

    ret = xmlSecTransformSetKeyReq(transform, &(keyInfoCtx.keyReq));
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformSetKeyReq", xmlSecNodeGetName(node));
        goto done;
    }
    keyInfoCtx.keyReq.keyType = keyType;

    key = (keysMngr->getKey)(node, &keyInfoCtx);
    if(key == NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_KEY_NOT_FOUND, xmlSecNodeGetName(node), "key not found");
        goto done;
    }
    /* xmlSecKeyMatch() is tri-state (1 = match, 0 = no match, negative = error),
     * so only 1 counts as a match */
    if(xmlSecKeyMatch(key, NULL, &(keyInfoCtx.keyReq)) != 1) {
        xmlSecOtherError(XMLSEC_ERRORS_R_KEY_NOT_FOUND, xmlSecNodeGetName(node), "key doesn't match requirements");
        goto done;
    }

    /* success */
    res = key;
    key = NULL;

done:
    if(key != NULL) {
        xmlSecKeyDestroy(key);
    }
    xmlSecKeyInfoCtxFinalize(&keyInfoCtx);
    return(res);
}


int
xmlSecTransformWriteKeyInfoNode(xmlSecKeyPtr key, xmlNodePtr node,
    xmlSecTransformPtr transform, xmlSecTransformCtxPtr transformCtx)
{
    xmlSecKeyInfoCtx keyInfoCtx;
    int ret;
    int res = -1;

    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);
    xmlSecAssert2(transformCtx->parentKeyInfoCtx != NULL, -1);


    /* create keyinfo ctx */
    ret = xmlSecKeyInfoCtxInitialize(&keyInfoCtx, NULL);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoCtxInitialize", xmlSecNodeGetName(node));
        return(-1);
    }
    ret = xmlSecKeyInfoCtxCopyUserPref(&keyInfoCtx, transformCtx->parentKeyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoCtxCopyUserPref", xmlSecNodeGetName(node));
        goto done;
    }
    xmlSecTransformKeyInfoCtxSeedInternalState(&keyInfoCtx, transformCtx->parentKeyInfoCtx);
    keyInfoCtx.mode = xmlSecKeyInfoModeWrite;
    keyInfoCtx.keyReq.keyType = xmlSecKeyDataTypePublic; /* write public keys only */

    /* write node */
    ret = xmlSecKeyInfoNodeWrite(node, key, &(keyInfoCtx));
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoNodeWrite", NULL);
        goto done;
    }

    /* success */
    res = 0;

done:
    xmlSecKeyInfoCtxFinalize(&keyInfoCtx);
    return(res);
}


/******************************************************************************
 *
 * Key Agreement Method (KAM) Transform
 * https://www.w3.org/TR/xmlenc-core1/#sec-AgreementMethod:
 *
 * @code{.xml}
 *  <element name="AgreementMethod" type="xenc:AgreementMethodType"/>
 *  <complexType name="AgreementMethodType" mixed="true">
 *      <sequence>
 *          <element name="KA-Nonce" minOccurs="0" type="base64Binary"/>
 *          <!-- <element ref="ds:DigestMethod" minOccurs="0"/> -->
 *          <any namespace="##other" minOccurs="0" maxOccurs="unbounded"/>
 *          <element name="OriginatorKeyInfo" minOccurs="0" type="ds:KeyInfoType"/>
 *          <element name="RecipientKeyInfo" minOccurs="0" type="ds:KeyInfoType"/>
 *      </sequence>
 *      <attribute name="Algorithm" type="anyURI" use="required"/>
 *  </complexType>
 * @endcode
 *
 * Note: unlike the schema above, in which both are optional, this implementation
 * requires the OriginatorKeyInfo and RecipientKeyInfo elements to be present.
 *
 *****************************************************************************/


int
xmlSecTransformKAMInitialize(xmlSecTransformKAMPtr params) {
    int ret;

    xmlSecAssert2(params != NULL, -1);

    memset(params, 0, sizeof(*params));

    ret = xmlSecKeyInfoCtxInitialize(&(params->kdfKeyInfoCtx), NULL); /* no keys manager needed */
    if(ret < 0) {
        /* xmlSecKeyInfoCtxInitialize() cleans up everything it initialized before failing,
         * so there is nothing to clean up here */
        xmlSecInternalError("xmlSecKeyInfoCtxInitialize", NULL);
        return(-1);
    }

    /* done */
    return(0);
}

void
xmlSecTransformKAMFinalize(xmlSecTransformKAMPtr params) {
    xmlSecAssert(params != NULL);

    xmlSecKeyInfoCtxFinalize(&(params->kdfKeyInfoCtx));

    if(params->kdfTransform != NULL) {
        xmlSecTransformDestroy(params->kdfTransform);
    }
    if(params->memBufTransform != NULL) {
        xmlSecTransformDestroy(params->memBufTransform);
    }

    /* cleanup */
    memset(params, 0, sizeof(*params));
}


/*
 * Returns the output size in bytes for the given digest algorithm href
 * or 0 if the algorithm is not recognized.
 *
 * Used by Key Agreement Methods as the default derived key size when the
 * uplevel key requirements do not specify one (e.g. signature methods
 * such as HMAC which accept keys of any size).
 *
 * Note: the core library has no access to the digest implementations of the crypto
 * backends, so the sizes listed here duplicate the tables in the backend "digests"
 * sources and have to be updated whenever a digest algorithm is added to
 * include/xmlsec/strings.h and to the backends. An algorithm that is not listed here
 * simply has no default derived key size: the key size must then come from the key requirements,
 * otherwise the key derivation fails.
 */
static xmlSecSize
xmlSecTransformKAMDigestOutputSizeGet(const xmlChar* href) {
    xmlSecAssert2(href != NULL, 0);

    if(xmlStrcmp(href, xmlSecHrefMd5) == 0) {
        return(16);
    } else if(xmlStrcmp(href, xmlSecHrefSha1) == 0) {
        return(20);
    } else if(xmlStrcmp(href, xmlSecHrefSha224) == 0) {
        return(28);
    } else if(xmlStrcmp(href, xmlSecHrefSha256) == 0) {
        return(32);
    } else if(xmlStrcmp(href, xmlSecHrefSha384) == 0) {
        return(48);
    } else if(xmlStrcmp(href, xmlSecHrefSha512) == 0) {
        return(64);
    } else if(xmlStrcmp(href, xmlSecHrefSha3_224) == 0) {
        return(28);
    } else if(xmlStrcmp(href, xmlSecHrefSha3_256) == 0) {
        return(32);
    } else if(xmlStrcmp(href, xmlSecHrefSha3_384) == 0) {
        return(48);
    } else if(xmlStrcmp(href, xmlSecHrefSha3_512) == 0) {
        return(64);
    } else if(xmlStrcmp(href, xmlSecHrefRipemd160) == 0) {
        return(20);
    } else if(xmlStrcmp(href, xmlSecHrefGostR3411_94) == 0) {
        return(32);
    } else if(xmlStrcmp(href, xmlSecHrefGostR3411_2012_256) == 0) {
        return(32);
    } else if(xmlStrcmp(href, xmlSecHrefGostR3411_2012_512) == 0) {
        return(64);
    }

    /* not found */
    return(0);
}

static xmlSecSize
xmlSecTransformKAMGetOutputSize(const xmlChar* href, xmlNodePtr node) {
    xmlNodePtr paramsNode;
    xmlNodePtr digestMethodNode;
    xmlAttrPtr attr;
    xmlChar* digestHref;
    xmlSecSize res;

    xmlSecAssert2(node != NULL, 0);

    /* check if we have a ConcatKDF node */
    if((href == NULL) || (xmlStrcmp(href, xmlSecHrefConcatKdf) != 0)) {
        return(0);
    }

    /* check that we have ConcatKDFParams node */
    paramsNode = xmlSecGetNextElementNode(node->children);
    if((paramsNode == NULL) || (!xmlSecCheckNodeName(paramsNode, xmlSecNodeConcatKDFParams, xmlSecEnc11Ns))) {
        return(0);
    }

    /* check that we have DigestMethod node */
    digestMethodNode = xmlSecGetNextElementNode(paramsNode->children);
    if((digestMethodNode == NULL) || (!xmlSecCheckNodeName(digestMethodNode, xmlSecNodeDigestMethod, xmlSecDSigNs))) {
        return(0);
    }

    /* get the unqualified Algorithm attribute; a missing one means the
     * output size cannot be determined */
    attr = xmlHasNsProp(digestMethodNode, xmlSecAttrAlgorithm, NULL);
    if((attr == NULL) || (attr->type != XML_ATTRIBUTE_NODE) || (attr->children == NULL)) {
        return(0);
    }
    digestHref = xmlNodeListGetString(attr->doc, attr->children, 1);
    if(digestHref == NULL) {
        xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(digestMethodNode));
        return(0);
    }

    /* get the output size for the specified digest algorithm */
    res = xmlSecTransformKAMDigestOutputSizeGet(digestHref);
    xmlFree(digestHref);
    return(res);
}

/**
 * @brief Reads an AgreementMethod element into @p params.
 * @details Reads the KeyDerivationMethod, OriginatorKeyInfo and
 * RecipientKeyInfo child elements of @p node and populates @p params.
 * @param params the KAM transform parameters.
 * @param node the AgreementMethod element.
 * @param kamTransform the KAM transform.
 * @param transformCtx the transform context.
 *
 * Note: in case of failure the state of @p params is undefined until
 * it is destroyed or finalized.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformKAMRead(xmlSecTransformKAMPtr params, xmlNodePtr node, xmlSecTransformPtr kamTransform, xmlSecTransformCtxPtr transformCtx)
{
    xmlSecKeyDataPtr kamKeyData;
    xmlSecKeyDataKAM* kamData;
    xmlSecKeyDataType originatorKeyType, recipientKeyType;
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(params != NULL, -1);
    xmlSecAssert2(params->kdfTransform == NULL, -1);
    xmlSecAssert2(params->memBufTransform == NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);
    xmlSecAssert2(transformCtx->parentKeyInfoCtx != NULL, -1);
    xmlSecAssert2(kamTransform != NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    /* When acting as the originator (encrypting or signing) we derive the key
     * with our own private key and the other party's public key; when acting
     * as the recipient (decrypting or verifying) it is the other way around. */
    if((transformCtx->parentKeyInfoCtx->operation == xmlSecTransformOperationEncrypt) ||
       (transformCtx->parentKeyInfoCtx->operation == xmlSecTransformOperationSign)) {
        /* we are the originator (encrypting or signing) which needs our private key */
        originatorKeyType = xmlSecKeyDataTypePrivate;
        recipientKeyType = xmlSecKeyDataTypePublic;
    } else {
        /* we are the recipient (decrypting or verifying) which needs our private key */
        originatorKeyType = xmlSecKeyDataTypePublic;
        recipientKeyType = xmlSecKeyDataTypePrivate;
    }

    /* get or create kamKeyData in transformCtx and set originator/recipient keys;
     * the cache is scoped to this transform context (xmlSecTransformCtxReset() destroys
     * it, so a later <enc:AgreementMethod/> cannot see these keys) and is pre-populated
     * only by the write path (see xmlSecKeyDataAgreementMethodXmlWrite() in
     * src/keyinfo.c), which must serialize the keys already attached to the key */
    kamKeyData = xmlSecTransformCtxExtraKeyDataEnsure(transformCtx, xmlSecKeyDataKAMId);
    if(kamKeyData == NULL) {
        xmlSecInternalError("xmlSecTransformCtxExtraKeyDataEnsure(kamKeyData)", xmlSecNodeGetName(node));
        return(-1);
    }
    xmlSecAssert2(xmlSecKeyDataCheckId(kamKeyData, xmlSecKeyDataKAMId), -1);
    kamData = (xmlSecKeyDataKAM*)kamKeyData;

    /* start with the first child element of the node */
    cur = xmlSecGetNextElementNode(node->children);

    /* skip the optional leading KA-Nonce (xmlenc-core1 AgreementMethodType);
     * the transform does not use it */
    if((cur != NULL) && xmlSecCheckNodeName(cur, xmlSecNodeKANonce, xmlSecEncNs)) {
        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* first is required KeyDerivationMethod */
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeKeyDerivationMethod, xmlSecEnc11Ns))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeKeyDerivationMethod, NULL);
        return(-1);
    }
    params->kdfTransform = xmlSecTransformNodeRead(cur, xmlSecTransformUsageKeyDerivationMethod, transformCtx);
    if(params->kdfTransform == NULL) {
        xmlSecInternalError("xmlSecTransformNodeRead", xmlSecNodeGetName(node));
        return(-1);
    }
    ret = xmlSecTransformSetKeyReq(params->kdfTransform, &(params->kdfKeyInfoCtx.keyReq));
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformSetKeyReq", xmlSecNodeGetName(node));
        return(-1);
    }

    /* remember the default derived key size for KDFs whose XML node does
     * not carry a key length (e.g. ConcatKDF): the KDF digest output size,
     * used when the caller does not specify the key size */
    params->defaultOutputSize = xmlSecTransformKAMGetOutputSize(params->kdfTransform->id->href, cur);

    /* next node is required OriginatorKeyInfo (originator key: private for encrypt, public for decrypt) */
    cur = xmlSecGetNextElementNode(cur->next);
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeOriginatorKeyInfo, xmlSecEncNs))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeOriginatorKeyInfo, NULL);
        return(-1);
    }
    /* only lookup key if not already present in kamData */
    if(kamData->keyOriginator == NULL) {
        kamData->keyOriginator = xmlSecTransformReadKeyInfoNode(originatorKeyType, cur, kamTransform, transformCtx);
        if(kamData->keyOriginator == NULL) {
            xmlSecInternalError("xmlSecTransformReadKeyInfoNode(OriginatorKeyInfo)", xmlSecNodeGetName(node));
            return(-1);
        }
    }
    cur = xmlSecGetNextElementNode(cur->next);

    /* next node is required RecipientKeyInfo (recipient key: public for encrypt, private for decrypt) */
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeRecipientKeyInfo, xmlSecEncNs))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeRecipientKeyInfo, NULL);
        return(-1);
    }
    /* only lookup key if not already present in kamData */
    if(kamData->keyRecipient == NULL) {
        kamData->keyRecipient = xmlSecTransformReadKeyInfoNode(recipientKeyType, cur, kamTransform, transformCtx);
        if(kamData->keyRecipient == NULL) {
            xmlSecInternalError("xmlSecTransformReadKeyInfoNode(RecipientKeyInfo)", xmlSecNodeGetName(node));
            return(-1);
        }
    }
    cur = xmlSecGetNextElementNode(cur->next);

    /* if there is something left, then it's an error */
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }

    /* Append the engine-internal xmlSecTransformMemBufId after the KDF transform
     * to collect results; created through xmlSecTransformCreate(), which
     * bypasses the xmlSecTransformCtxIsTransformEnabled() /
     * xmlSecTransformIdsIsEnabled() checks (unlike xmlSecTransformNodeRead()
     * for the document-driven transforms) */
    params->memBufTransform = xmlSecTransformCreate(xmlSecTransformMemBufId);
    if(params->memBufTransform == NULL) {
        xmlSecInternalError("xmlSecTransformCreate(MemBufId)", xmlSecNodeGetName(node));
        return(-1);
    }
    ret = xmlSecTransformConnect(params->kdfTransform, params->memBufTransform, transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformConnect(kdfTransform, memBufTransform)", xmlSecNodeGetName(node));
        return(-1);
    }

    /* the membuf transform holds the derived key, so make sure the key gets
     * cleansed in a compiler-optimization-proof way when the transform is destroyed */
    xmlSecTransformMemBufMakeSecure(params->memBufTransform);

    /* success */
    return(0);
}


int
xmlSecTransformKAMWrite(xmlSecTransformKAMPtr params, xmlNodePtr node, xmlSecTransformPtr kamTransform, xmlSecTransformCtxPtr transformCtx) {
    xmlSecKeyDataKAM* kamData;
    xmlNodePtr cur;
    int ret;
    int res = -1;

    xmlSecAssert2(params != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(kamTransform != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);
    xmlSecAssert2(transformCtx->parentKeyInfoCtx != NULL, -1);

    {
        xmlSecKeyDataPtr kamKeyData = xmlSecTransformCtxExtraKeyDataGet(transformCtx, xmlSecKeyDataKAMId);
        xmlSecAssert2(kamKeyData != NULL, -1);
        xmlSecAssert2(xmlSecKeyDataCheckId(kamKeyData, xmlSecKeyDataKAMId), -1);
        kamData = (xmlSecKeyDataKAM*)kamKeyData;
    }

    /* start with the first child element of the node */
    cur = xmlSecGetNextElementNode(node->children);

    /* skip the optional leading KA-Nonce (xmlenc-core1 AgreementMethodType);
     * the transform does not use it */
    if((cur != NULL) && xmlSecCheckNodeName(cur, xmlSecNodeKANonce, xmlSecEncNs)) {
        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* first is required KeyDerivationMethod */
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeKeyDerivationMethod, xmlSecEnc11Ns))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeKeyDerivationMethod, NULL);
        goto done;
    }
    /* do nothing for KeyDerivationMethod for now */
    cur = xmlSecGetNextElementNode(cur->next);

    /* next node is required OriginatorKeyInfo */
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeOriginatorKeyInfo, xmlSecEncNs))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeOriginatorKeyInfo, NULL);
        goto done;
    }
    if(kamData->keyOriginator == NULL) {
        /* an empty <OriginatorKeyInfo> node would be structurally invalid;
         * this is expected to be unreachable (the key is set or the read
         * fails) */
        xmlSecInternalError("no key to write in the OriginatorKeyInfo node", xmlSecNodeGetName(node));
        goto done;
    }
    ret = xmlSecTransformWriteKeyInfoNode(kamData->keyOriginator, cur, kamTransform, transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformWriteKeyInfoNode(OriginatorKeyInfo)", xmlSecNodeGetName(node));
        goto done;
    }
    cur = xmlSecGetNextElementNode(cur->next);

    /* next node is required RecipientKeyInfo */
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeRecipientKeyInfo, xmlSecEncNs))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeRecipientKeyInfo, NULL);
        goto done;
    }
    if(kamData->keyRecipient == NULL) {
        /* an empty <RecipientKeyInfo> node would be structurally invalid;
         * this is expected to be unreachable (the key is set or the read
         * fails) */
        xmlSecInternalError("no key to write in the RecipientKeyInfo node", xmlSecNodeGetName(node));
        goto done;
    }
    ret = xmlSecTransformWriteKeyInfoNode(kamData->keyRecipient, cur, kamTransform, transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformWriteKeyInfoNode(RecipientKeyInfo)", xmlSecNodeGetName(node));
        goto done;
    }
    cur = xmlSecGetNextElementNode(cur->next);

    /* if there is something left, then it's an error */
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        goto done;
    }

    /* success */
    res = 0;

done:
    return(res);
}


static xmlSecKeyPtr
xmlSecTransformKAMCreateKdfKey(xmlSecTransformKAMPtr params, xmlSecBufferPtr secret) {
    xmlSecKeyPtr key = NULL;
    xmlSecKeyDataId keyId;
    xmlSecByte * secretData;
    xmlSecSize secretSize;
    int ret;

    xmlSecAssert2(params != NULL, NULL);
    xmlSecAssert2(secret != NULL, NULL);

    secretData = xmlSecBufferGetData(secret);
    secretSize = xmlSecBufferGetSize(secret);
    xmlSecAssert2(secretData != NULL, NULL);
    xmlSecAssert2(secretSize > 0, NULL);

    /* get keyId from kdfTransform's keyReq: a key derivation transform that does not
     * implement setKeyReq leaves the id unknown, which is an invalid configuration. */
    keyId = params->kdfKeyInfoCtx.keyReq.keyId;
    if(keyId == xmlSecKeyDataIdUnknown) {
        xmlSecInvalidDataError("the key derivation transform does not provide the key requirements", NULL);
        return(NULL);
    }

    key = xmlSecKeyCreate();
    if(key == NULL) {
        xmlSecInternalError("xmlSecKeyCreate", xmlSecKeyDataIdGetName(keyId));
        return(NULL);
    }
    ret = xmlSecKeyDataBinRead(keyId, key, secretData, secretSize, &(params->kdfKeyInfoCtx));
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyDataBinRead", xmlSecKeyDataIdGetName(keyId));
        xmlSecKeyDestroy(key);
        return(NULL);
    }

    /* done */
    return(key);
}

int
xmlSecTransformKAMExecuteKdf(xmlSecTransformKAMPtr params, xmlSecTransformOperation operation,
    xmlSecBufferPtr secret, xmlSecBufferPtr out, xmlSecSize expectedOutputSize,
    xmlSecTransformCtxPtr transformCtx)
{
    xmlSecKeyPtr secretKey = NULL;
    xmlSecBufferPtr memBuf;
    xmlSecSize memBufSize;
    int ret;
    int res = -1;

    xmlSecAssert2(params != NULL, -1);
    xmlSecAssert2(params->kdfTransform != NULL, -1);
    xmlSecAssert2(params->memBufTransform != NULL, -1);
    xmlSecAssert2(secret != NULL, -1);
    xmlSecAssert2(out != NULL, -1);

    /* The derived key size is normally specified by the caller (the uplevel
     * key requirements); if it is not specified, fall back to the default
     * size taken from the KDF digest output size. The fallback size comes from
     * the document (<xenc11:ConcatKDFParams/>/<dsig:DigestMethod Algorithm="..."/>),
     * so a document can pick a short digest (e.g. SHA-1 => 20 bytes). */
    if((expectedOutputSize == 0) && (params->defaultOutputSize > 0)) {
        expectedOutputSize = params->defaultOutputSize;
    }

    params->kdfTransform->operation = operation;
    params->kdfTransform->expectedOutputSize = expectedOutputSize;

    secretKey = xmlSecTransformKAMCreateKdfKey(params, secret);
    if(secretKey == NULL) {
        xmlSecInternalError("xmlSecTransformKAMCreateKdfKey", NULL);
        goto done;
    }

    ret = xmlSecTransformSetKey(params->kdfTransform, secretKey);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformSetKey", NULL);
        goto done;
    }

    ret = xmlSecTransformPushBin(params->kdfTransform, NULL, 0, 1, transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformPushBin", NULL);
        goto done;
    }

    memBuf = xmlSecTransformMemBufGetBuffer(params->memBufTransform);
    if(memBuf == NULL) {
        xmlSecInternalError("xmlSecTransformMemBufGetBuffer", NULL);
        goto done;
    }

    /* the KDF must have derived a non-empty key of exactly the expected size before
     * the result is handed to the caller as a key (defense in depth: the in-tree KDF
     * transforms derive exactly the requested number of bytes) */
    memBufSize = xmlSecBufferGetSize(memBuf);
    if(memBufSize == 0) {
        xmlSecInvalidSizeDataError("derived key size", memBufSize, "non-zero", NULL);
        goto done;
    }
    if((expectedOutputSize > 0) && (memBufSize != expectedOutputSize)) {
        xmlSecInvalidSizeError("derived key size", memBufSize, expectedOutputSize, NULL);
        goto done;
    }

    /* swap content and all flags, just to be sure, enforce secure flag on the output */
    xmlSecBufferSwap(out, memBuf);
    xmlSecBufferMakeSecure(out);
    res = 0;

done:
    if(secretKey != NULL) {
        xmlSecKeyDestroy(secretKey);
    }
    return(res);
}


#ifndef XMLSEC_NO_HMAC

/*
 * The highest allowed value for the min HMAC output size in bits: it makes no
 * sense to require more than the largest HMAC output the library accepts
 * (see XMLSEC_TRANSFORM_HMAC_MAX_OUTPUT_SIZE), because such a value would
 * reject every document.
 */
#define XMLSEC_TRANSFORM_HMAC_MAX_MIN_OUTPUT_BITS_SIZE      (XMLSEC_TRANSFORM_HMAC_MAX_OUTPUT_SIZE * 8)

/* min output for hmac transform in bits */
static xmlSecSize g_xmlsec_transform_hmac_min_output_bits_size = 80;


/**
 * @brief Gets the minimum size in bits for HMAC output.
 * @details The value is a process wide global shared by all threads (see
 * #xmlSecTransformHmacSetMinOutputBitsSize).
 *
 * @return the min HMAC output size in bits.
 */
xmlSecSize
xmlSecTransformHmacGetMinOutputBitsSize(void) {
    return(g_xmlsec_transform_hmac_min_output_bits_size);
}

/**
 * @brief Sets the min HMAC output size in bits.
 * @details Sets the min HMAC output size in bits. Low value for min output size
 * might create a security vulnerability and is not recommended: a value of 0
 * disables the minimum output length check altogether, allowing a document to
 * ask for a one bit MAC. The library default is 80 bits.
 *
 * The value is capped at XMLSEC_TRANSFORM_HMAC_MAX_MIN_OUTPUT_BITS_SIZE (the
 * largest HMAC output the library accepts), because a bigger value would reject
 * every document.
 *
 * Note that this is a single process wide global: it is not thread safe (it
 * must not be changed while another thread verifies a document) and it affects
 * every verification in the process, not just the caller's one.
 * @param val the new min hmac output size in bits.
 */
void
xmlSecTransformHmacSetMinOutputBitsSize(xmlSecSize val) {
    if(val > XMLSEC_TRANSFORM_HMAC_MAX_MIN_OUTPUT_BITS_SIZE) {
        val = XMLSEC_TRANSFORM_HMAC_MAX_MIN_OUTPUT_BITS_SIZE;
    }
    g_xmlsec_transform_hmac_min_output_bits_size = val;
}

/**
 * HMAC (http://www.w3.org/TR/xmldsig-core/#sec-HMAC):
 *
 * The HMAC algorithm (RFC2104 [HMAC]) takes the truncation length in bits
 * as a parameter; if the parameter is not specified then all the bits of the
 * hash are output. An example of an HMAC SignatureMethod element:
 *
 * <pre>
 * \<SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#hmac-sha1"\>
 *   \<HMACOutputLength\>128\</HMACOutputLength\>
 * \</SignatureMethod\>
 * </pre>
 *
 * Schema Definition:
 *
 * <pre>
 * \<simpleType name="HMACOutputLengthType"\>
 *   \<restriction base="integer"/\>
 * \</simpleType\>
 * </pre>
 *
 * DTD:
 *
 * \<!ELEMENT HMACOutputLength (\#PCDATA)\>
 *
 * @param node the HMAC transform node.
 * @param defaultSize the HMAC output size to use when the node does not carry an
 *        &lt;dsig:HMACOutputLength/&gt; element; backends pass the digest output size
 *        in bits here, which is also the upper bound for a requested output length.
 *        Pass 0 when the digest output size is not known yet (the digest size is
 *        often only discovered while the transform executes): the requested length
 *        is then bounded by XMLSEC_TRANSFORM_HMAC_MAX_OUTPUT_SIZE only, and the
 *        digest size itself is checked by xmlSecTransformHmacWriteOutput and
 *        xmlSecTransformHmacVerify when the real digest becomes available.
 * @param res on return, the HMAC output size in bits. The value is not modified when
 *        this function fails (all validation is done before writing it), which matters
 *        because callers pass the same transform field as @p defaultSize and @p res.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformHmacReadOutputBitsSize(xmlNodePtr node, xmlSecSize defaultSize, xmlSecSize* res) {
    xmlNodePtr cur;
    xmlSecSize size;

    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(res != NULL, -1);

    cur = xmlSecGetNextElementNode(node->children);
    if((cur != NULL) && xmlSecCheckNodeName(cur, xmlSecNodeHMACOutputLength, xmlSecDSigNs)) {
        xmlSecSize minSize;
        xmlSecSize maxSize;
        int ret;

        /* Read the (untrusted) value into a local variable and only store it in
         * @p res once every check passes: every in-tree caller passes the same
         * transform field as @p defaultSize and @p res, so an early write would
         * leave an attacker-chosen MAC length in the transform's state when this
         * function fails.
         */
        ret = xmlSecGetNodeContentAsSize(cur, 0, &size);
        if(ret != 0) {
            xmlSecInternalError("xmlSecGetNodeContentAsSize(HMACOutputLength)", NULL);
            return(-1);
        }
        if(size == 0) {
            /* a zero length comes from the document, not from a library failure */
            xmlSecInvalidNodeContentError(cur, NULL, "HMAC output length must be greater than zero");
            return(-1);
        }

        /* Ensure that HMAC length is greater than or equal to min specified.
           Otherwise, an attacker can set this length to 0 or a very
           small value
        */
        minSize = xmlSecTransformHmacGetMinOutputBitsSize();
        if(size < minSize) {
            xmlSecInvalidNodeContentError3(cur, NULL,
                "HMAC output length=" XMLSEC_SIZE_FMT "; HMAC min output length=" XMLSEC_SIZE_FMT,
                size, minSize);
            return(-1);
        }

        /* Ensure that HMAC length does not exceed the maximum buffer size.
           Otherwise, an attacker can set an oversized value that causes
           out-of-bounds reads when the truncated digest is accessed.
        */
        maxSize = XMLSEC_TRANSFORM_HMAC_MAX_OUTPUT_SIZE * 8;
        if(size > maxSize) {
            xmlSecInvalidNodeContentError3(cur, NULL,
                "HMAC output length=" XMLSEC_SIZE_FMT "; HMAC max output length=" XMLSEC_SIZE_FMT,
                size, maxSize);
            return(-1);
        }

        /* HMAC output can only be truncated, never extended past the digest output
         * (RFC 2104): when the caller provided the digest size, reject a length
         * bigger than the digest size here instead of relying on the backends to
         * check it later. When the digest size is not known yet (@p defaultSize is
         * 0) then xmlSecTransformHmacWriteOutput and xmlSecTransformHmacVerify
         * do this check against the real digest size.
         */
        if((defaultSize > 0) && (size > defaultSize)) {
            xmlSecInvalidNodeContentError3(cur, NULL,
                "HMAC output length=" XMLSEC_SIZE_FMT "; digest output length=" XMLSEC_SIZE_FMT,
                size, defaultSize);
            return(-1);
        }

        cur = xmlSecGetNextElementNode(cur->next);
    } else {
        /* No <dsig:HMACOutputLength/> element: use @p defaultSize. A value of 0 is a
         * sentinel meaning "the backend does not know the digest output size yet";
         * such a backend fills the value in when the transform executes (see
         * src/openssl/hmac.c and src/nss/hmac.c).
         */
        size = defaultSize;
    }

    /* no other nodes expected */
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }
    (*res) = size;
    return(0);
}

static const xmlSecByte g_hmac_last_byte_masks[] = { 0xFF, 0x80, 0xC0, 0xE0, 0xF0, 0xF8, 0xFC, 0xFE };

/**
 * @brief Writes the (possibly truncated) HMAC value to the output buffer.
 * @details Writes the first @p hmacSizeInBits bits of @p hmac to @p out; the unused
 * trailing bits of the last byte are zeroed, so a truncated MAC always has a single
 * canonical encoding.
 * @param hmac the computed HMAC value.
 * @param hmacSizeInBits the requested HMAC output size in bits; it comes from the
 *        (untrusted) document.
 * @param hmacMaxSizeInBytes the maximum number of bytes that may be read from
 *        @p hmac: the number of bytes the backend computed, or the capacity of the
 *        buffer holding them. This bounds memory access only: the caller is still
 *        responsible for rejecting an output length bigger than the MAC it computed.
 * @param out the output buffer.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformHmacWriteOutput(const xmlSecByte * hmac, xmlSecSize hmacSizeInBits, xmlSecSize hmacMaxSizeInBytes, xmlSecBufferPtr out)
{
    xmlSecSize hmacSize;
    xmlSecByte lastByteMask;
    xmlSecByte* outData;
    xmlSecSize outSize;
    int ret;

    xmlSecAssert2(hmac != NULL, -1);
    xmlSecAssert2(hmacSizeInBits > 0, -1);
    xmlSecAssert2(out != NULL, -1);

    hmacSize = XMLSEC_BITS_TO_BYTES(hmacSizeInBits);
    xmlSecAssert2(hmacSize > 0, -1);

    /* @p hmacSizeInBits comes from the untrusted document: reading that many bytes
     * past a shorter digest would be an out-of-bounds read, so fail gracefully
     * instead of trusting the caller to have checked it already.
     */
    if(hmacSize > hmacMaxSizeInBytes) {
        xmlSecInvalidSizeMoreThanError("HMAC output size", hmacSize, hmacMaxSizeInBytes, NULL);
        return(-1);
    }

    ret = xmlSecBufferAppend(out, hmac, hmacSize);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferAppend", NULL, "size=" XMLSEC_SIZE_FMT, hmacSize);
        return(-1);
    }

    /* fix up last byte */
    lastByteMask = g_hmac_last_byte_masks[hmacSizeInBits % 8];
    outData = xmlSecBufferGetData(out);
    outSize = xmlSecBufferGetSize(out);
    if((outData == NULL) || (outSize == 0)) {
        xmlSecInternalError("xmlSecBufferGetData", NULL);
        return(-1);
    }
    outData[outSize - 1] &= lastByteMask;

    /* success */
    return(0);
}

/**
 * @brief Compares the computed HMAC value with the expected (possibly truncated) one.
 * @details Besides the @p hmacSizeInBits bits of the MAC, the trailing (unused) bits
 * of the last byte of @p data are required to be zero: this is the only form produced
 * by xmlSecTransformHmacWriteOutput and accepting anything else would make the
 * stored signature value malleable.
 * @param data the HMAC value from the document.
 * @param dataSize the size of @p data in bytes.
 * @param hmac the computed HMAC value.
 * @param hmacSizeInBits the requested HMAC output size in bits; it comes from the
 *        (untrusted) document.
 * @param hmacMaxSizeInBytes the maximum number of bytes that may be read from
 *        @p hmac: the number of bytes the backend computed, or the capacity of the
 *        buffer holding them. This bounds memory access only: the caller is still
 *        responsible for rejecting an output length bigger than the MAC it computed.
 *
 * @return 1 for a match, 0 for no match or a negative value if an error occurs.
 */
int
xmlSecTransformHmacVerify(const xmlSecByte* data, xmlSecSize dataSize,
    const xmlSecByte * hmac, xmlSecSize hmacSizeInBits, xmlSecSize hmacMaxSizeInBytes)
{
    xmlSecSize hmacSize;
    xmlSecByte lastByteMask;
    xmlSecByte lastByteDiff;
    int ret;

    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(dataSize > 0, -1);
    xmlSecAssert2(hmac != NULL, -1);
    xmlSecAssert2(hmacSizeInBits > 0, -1);

    hmacSize = XMLSEC_BITS_TO_BYTES(hmacSizeInBits);
    xmlSecAssert2(hmacSize > 0, -1);

    /* @p hmacSizeInBits comes from the untrusted document: reading that many bytes
     * past a shorter digest would be an out-of-bounds read, so fail gracefully
     * instead of trusting the caller to have checked it already.
     */
    if(hmacSize > hmacMaxSizeInBytes) {
        xmlSecInvalidSizeMoreThanError("HMAC output size", hmacSize, hmacMaxSizeInBytes, NULL);
        return(-1);
    }

    if(dataSize != hmacSize) {
        xmlSecInvalidSizeError("HMAC output size", dataSize, hmacSize, NULL);
        return(0);
    }

    /* compare in constant time so the number of matching leading bytes is not
     * leaked through timing; the last byte is masked for truncated HMAC output.
     *
     * The trailing (unused) bits of the last byte are required to be zero as well:
     * xmlSecTransformHmacWriteOutput() only ever produces that canonical form, so
     * accepting a document with those bits set would make the stored signature
     * value malleable (two different <dsig:SignatureValue/> strings verifying for
     * the same key and data) without adding any interoperability benefit.
     */
    lastByteMask = g_hmac_last_byte_masks[hmacSizeInBits % 8];
    lastByteDiff = (xmlSecByte)(
        ((hmac[hmacSize - 1] ^ data[dataSize - 1]) & lastByteMask) |
        (data[dataSize - 1] & (xmlSecByte)(~lastByteMask))
    );

    ret = xmlSecMemEqual(hmac, data, hmacSize - 1);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMemEqual", NULL);
        return(-1);
    }
    if((ret == 0) || (lastByteDiff != 0)) {
        xmlSecOtherError(XMLSEC_ERRORS_R_DATA_NOT_MATCH, NULL,
            "computed and expected MAC do not match");
        return(0);
    }

    /* success */
    return(1);
}

#endif /* XMLSEC_NO_HMAC */


#if !defined(XMLSEC_NO_MLDSA) || !defined(XMLSEC_NO_SLHDSA) || !defined(XMLSEC_NO_EDDSA)

/*
 * SignatureContext element parser.
 *
 * CURRENT RFC DRAFT: https://datatracker.ietf.org/doc/draft-eastlake-rfc9231bis-xmlsec-uris/
 *
 * Schema:
 *
 * <xs:simpleType name="SignatureContextType">
 *  <xs:restriction base="xs:base64Binary">
 *   <xs:maxLength value="255"/>
 *  </xs:restriction>
 * </xs:simpleType>
 * <xs:element name="SignatureContext" type="dsig-more26:SignatureContextType"/>
 *
 * Example:
 *
 * <SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44">
 *   <dsig-more26:SignatureContext>base64 encoded signature context</dsig-more26:SignatureContext>
 * </SignatureMethod>
 *
 */
int
xmlSecTransformReadSignatureContext(xmlNodePtr signatureMethodNode, xmlSecBufferPtr res) {
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(signatureMethodNode != NULL, -1);
    xmlSecAssert2(res != NULL, -1);
    xmlSecAssert2(xmlSecBufferIsEmpty(res), -1);

    /* try to read the signature context from the first child of the SignatureMethod element */
    cur = xmlSecGetNextElementNode(signatureMethodNode->children);
    if((cur != NULL) && xmlSecCheckNodeName(cur, xmlSecNodeSignatureContext, xmlSecNsSignatureContext)) {
        /* the decoded length is capped during the read */
        ret = xmlSecBufferBase64NodeContentReadWithMaxSize(res, cur,
            XMLSEC_SIGNATURE_CONTEXT_MAX_SIZE);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferBase64NodeContentReadWithMaxSize(SignatureContext)", NULL);
            return(-1);
        }

        /* move to the next element node */
        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* no other nodes expected */
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }

    /* done */
    return(0);
}

#endif /* !XMLSEC_NO_MLDSA || !XMLSEC_NO_SLHDSA || !XMLSEC_NO_EDDSA */


/* PBKDF2 */
#ifndef XMLSEC_NO_PBKDF2

#define XMLSEC_TRANSFORM_PBKDF2_DEFAULT_BUF_SIZE       64

xmlSecTransformPbkdf2ParamsPtr
xmlSecTransformPbkdf2ParamsCreate(void) {
    xmlSecTransformPbkdf2ParamsPtr params;
    int ret;

    params = (xmlSecTransformPbkdf2ParamsPtr)xmlMalloc(sizeof(xmlSecTransformPbkdf2Params));
    if(params == NULL) {
        xmlSecMallocError(sizeof(xmlSecTransformPbkdf2Params), NULL);
        return(NULL);
    }

    ret = xmlSecTransformPbkdf2ParamsInitialize(params);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformPbkdf2ParamsInitialize", NULL);
        xmlFree(params);
        return(NULL);
    }

    return(params);
}

void
xmlSecTransformPbkdf2ParamsDestroy(xmlSecTransformPbkdf2ParamsPtr params) {
    xmlSecAssert(params != NULL);

    xmlSecTransformPbkdf2ParamsFinalize(params);
    xmlFree(params);
}

int
xmlSecTransformPbkdf2ParamsInitialize(xmlSecTransformPbkdf2ParamsPtr params) {
    int ret;

    xmlSecAssert2(params != NULL, -1);
    memset(params, 0, sizeof(*params));

    ret = xmlSecBufferInitialize(&(params->salt), XMLSEC_TRANSFORM_PBKDF2_DEFAULT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(salt)", NULL);
        xmlSecTransformPbkdf2ParamsFinalize(params);
        return(-1);
    }
    xmlSecBufferMakeSecure(&(params->salt));

    /* done */
    return(0);
}

void
xmlSecTransformPbkdf2ParamsFinalize(xmlSecTransformPbkdf2ParamsPtr params) {
    xmlSecAssert(params != NULL);

    if(params->prfAlgorithmHref != NULL) {
        xmlFree(params->prfAlgorithmHref);
    }
    xmlSecBufferFinalize(&(params->salt));

    memset(params, 0, sizeof(*params));
}

/*
 * https://www.w3.org/TR/xmlenc-core1/#sec-PBKDF2
 *
 *  <element name="PBKDF2-params" type="xenc11:PBKDF2ParameterType"/>
 *  <complexType name="PBKDF2ParameterType">
 *      <sequence>
 *          <element name="Salt">
 *              <complexType>
 *                  <choice>
 *                      <element name="Specified" type="base64Binary"/>
 *                      <element name="OtherSource" type="xenc11:AlgorithmIdentifierType"/>
 *                  </choice>
 *              </complexType>
 *          </element>
 *          <element name="IterationCount" type="positiveInteger"/>
 *          <element name="KeyLength" type="positiveInteger"/>
 *          <element name="PRF" type="xenc11:PRFAlgorithmIdentifierType"/>
 *      </sequence>
 *  </complexType>
 *
 *  <complexType name="AlgorithmIdentifierType">
 *      <sequence>
 *          <element name="Parameters" type="anyType" minOccurs="0"/>
 *      </sequence>
 *      <attribute name="Algorithm" type="anyURI"/>
 *  </complexType>
 *
 *  <complexType name="PRFAlgorithmIdentifierType">
 *      <complexContent>
 *          <restriction base="xenc11:AlgorithmIdentifierType">
 *              <attribute name="Algorithm" type="anyURI"/>
 *          </restriction>
 *      </complexContent>
 * </complexType>
 *
 * - Salt / OtherSource is not supported
 * - PRF algorithm parameters are not supported
*/
static int
xmlSecTransformPbkdf2ParamsReadSalt(xmlSecTransformPbkdf2ParamsPtr params, xmlNodePtr node) {
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(params != NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    /* the first and only child node must be Salt / Specified (Salt / OtherSource is not supported) */
    cur  = xmlSecGetNextElementNode(node->children);
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodePbkdf2SaltSpecified, xmlSecEnc11Ns))) {
        xmlSecInvalidNodeError(cur, xmlSecNodePbkdf2SaltSpecified, NULL);
        return(-1);
    }
    /* the decoded salt length is capped during the read */
    ret = xmlSecBufferBase64NodeContentReadWithMaxSize(&(params->salt), cur,
        XMLSEC_PBKDF2_MAX_SALT_LENGTH);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferBase64NodeContentReadWithMaxSize(Salt)", NULL);
        return(-1);
    }
    /* PBKDF2 requires a non-empty salt */
    if(xmlSecBufferIsEmpty(&(params->salt))) {
        xmlSecInvalidSizeDataError("Salt", xmlSecBufferGetSize(&(params->salt)), "non-empty", NULL);
        return(-1);
    }

    /* if we have something else then it's an error */
    cur = xmlSecGetNextElementNode(cur->next);
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }

    /* done! */
    return(0);
}

int
xmlSecTransformPbkdf2ParamsRead(xmlSecTransformPbkdf2ParamsPtr params, xmlNodePtr node) {
    xmlNodePtr cur;
    xmlNodePtr prfChild;
    xmlAttrPtr attr;
    int ret;

    xmlSecAssert2(params != NULL, -1);
    xmlSecAssert2(params->prfAlgorithmHref == NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    /* first node is required Salt */
    cur  = xmlSecGetNextElementNode(node->children);
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodePbkdf2Salt, xmlSecEnc11Ns))) {
        xmlSecInvalidNodeError(cur, xmlSecNodePbkdf2Salt, NULL);
        return(-1);
    }
    ret = xmlSecTransformPbkdf2ParamsReadSalt(params, cur);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformPbkdf2ParamsReadSalt", NULL);
        return(-1);
    }

    /* next is required IterationCount */
    cur = xmlSecGetNextElementNode(cur->next);
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodePbkdf2IterationCount, xmlSecEnc11Ns))) {
        xmlSecInvalidNodeError(cur, xmlSecNodePbkdf2IterationCount, NULL);
        return(-1);
    }
    ret = xmlSecGetNodeContentAsSize(cur, 0, &(params->iterationCount));
    if(ret < 0) {
        xmlSecInternalError("xmlSecGetNodeContentAsSize(IterationCount)", NULL);
        return(-1);
    } else if(params->iterationCount == 0) {
        xmlSecInvalidNodeContentError(cur, NULL, "PBKDF2 iteration count is zero");
        return(-1);
    }
    if(params->iterationCount > XMLSEC_PBKDF2_MAX_ITERATIONS) {
        xmlSecInvalidSizeMoreThanError("iterationCount", params->iterationCount,
            XMLSEC_PBKDF2_MAX_ITERATIONS, NULL);
        return(-1);
    }

    /* next is required KeyLength */
    cur = xmlSecGetNextElementNode(cur->next);
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodePbkdf2KeyLength, xmlSecEnc11Ns))) {
        xmlSecInvalidNodeError(cur, xmlSecNodePbkdf2KeyLength, NULL);
        return(-1);
    }
    ret = xmlSecGetNodeContentAsSize(cur, 0, &(params->keyLength));
    if(ret < 0) {
        xmlSecInternalError("xmlSecGetNodeContentAsSize(KeyLength)", NULL);
        return(-1);
    } else if(params->keyLength == 0) {
        xmlSecInvalidNodeContentError(cur, NULL, "PBKDF2 key length is zero");
        return(-1);
    }
    if(params->keyLength > XMLSEC_PBKDF2_MAX_KEY_LENGTH) {
        xmlSecInvalidSizeMoreThanError("keyLength", params->keyLength,
            XMLSEC_PBKDF2_MAX_KEY_LENGTH, NULL);
        return(-1);
    }

    /* next is required PRF */
    cur = xmlSecGetNextElementNode(cur->next);
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodePbkdf2PRF, xmlSecEnc11Ns))) {
        xmlSecInvalidNodeError(cur, xmlSecNodePbkdf2PRF, NULL);
        return(-1);
    }
    /* the unqualified Algorithm attribute is required per the XML Encryption 1.1 schema */
    attr = xmlHasNsProp(cur, xmlSecAttrAlgorithm, NULL);
    if((attr == NULL) || (attr->type != XML_ATTRIBUTE_NODE) || (attr->children == NULL)) {
        xmlSecInvalidNodeAttributeError(cur, xmlSecAttrAlgorithm, NULL,
            "empty or missing");
        return(-1);
    }
    params->prfAlgorithmHref = xmlNodeListGetString(attr->doc, attr->children, 1);
    if(params->prfAlgorithmHref == NULL) {
        xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(cur));
        return(-1);
    }
    /* PRF algorithm parameters are not supported: the PRF node must have no children */
    prfChild = xmlSecGetNextElementNode(cur->children);
    if(prfChild != NULL) {
        xmlSecUnexpectedNodeError(prfChild, NULL);
        return(-1);
    }

    /* if we have something else then it's an error */
    cur = xmlSecGetNextElementNode(cur->next);
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }

    /* done! */
    return(0);
}

/**
 * @brief Resolves the extra algorithms of a PBKDF2 transform.
 * @details Resolves the PBKDF2 PRF algorithm (the effective value from @p
 * params) to the corresponding HMAC transform id: the PRF is specified as an
 * HMAC algorithm href and is looked up in the global collection of the
 * registered transform klasses with #xmlSecTransformIdsFindByHref() (the HMAC
 * transform klasses are registered with the #xmlSecTransformUsageSignatureMethod
 * usage). The resolved transform id is checked against the enabled transforms
 * list by #xmlSecTransformNodeRead().
 * @param params the pointer to the PBKDF2 params.
 * @param prfId the pointer to the variable that receives the resolved PRF
 * transform id.
 *
 * @return 0 on success or a negative value if an error occurs. The function
 * fails if the transform corresponding to the PRF algorithm is not globally
 * registered (for example, when it was not compiled in).
 */
int
xmlSecTransformPbkdf2ParamsGetExtraAlgorithms(xmlSecTransformPbkdf2ParamsPtr params,
                                              xmlSecTransformId* prfId) {
    const xmlChar* prfHref;
    xmlSecTransformId prfIdValue;

    xmlSecAssert2(params != NULL, -1);
    xmlSecAssert2(prfId != NULL, -1);

    /* the PRF is required by xmlSecTransformPbkdf2ParamsRead() */
    prfHref = params->prfAlgorithmHref;
    xmlSecAssert2(prfHref != NULL, -1);

    /* the PRF (HMAC) transform must be globally registered */
    prfIdValue = xmlSecTransformIdsFindByHref(prfHref, xmlSecTransformUsageSignatureMethod);
    if(prfIdValue == xmlSecTransformIdUnknown) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_ALGORITHM, NULL,
            "PRF algorithm=\"%s\" is not available: the corresponding transform is not registered",
            xmlSecErrorsSafeString(prfHref));
        return(-1);
    }

    *prfId = prfIdValue;

    return(0);
}

#endif /* XMLSEC_NO_PBKDF2 */


#ifndef XMLSEC_NO_HKDF

/******************************************************************************
 *
 * HKDF params
 *
 *****************************************************************************/
xmlSecTransformHkdfParamsPtr
xmlSecTransformHkdfParamsCreate(void) {
    xmlSecTransformHkdfParamsPtr params;
    int ret;

    params = (xmlSecTransformHkdfParamsPtr)xmlMalloc(sizeof(xmlSecTransformHkdfParams));
    if(params == NULL) {
        xmlSecMallocError(sizeof(xmlSecTransformHkdfParams), NULL);
        return(NULL);
    }

    ret = xmlSecTransformHkdfParamsInitialize(params);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformHkdfParamsInitialize", NULL);
        xmlFree(params);
        return(NULL);
    }

    return(params);
}

void
xmlSecTransformHkdfParamsDestroy(xmlSecTransformHkdfParamsPtr params) {
    xmlSecAssert(params != NULL);

    xmlSecTransformHkdfParamsFinalize(params);
    xmlFree(params);
}

int
xmlSecTransformHkdfParamsInitialize(xmlSecTransformHkdfParamsPtr params) {
    int ret;

    xmlSecAssert2(params != NULL, -1);

    memset(params, 0, sizeof(*params));

    ret = xmlSecBufferInitialize(&(params->salt), 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(salt)", NULL);
        xmlSecTransformHkdfParamsFinalize(params);
        return(-1);
    }
    xmlSecBufferMakeSecure(&(params->salt));

    ret = xmlSecBufferInitialize(&(params->info), 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(info)", NULL);
        xmlSecTransformHkdfParamsFinalize(params);
        return(-1);
    }
    xmlSecBufferMakeSecure(&(params->info));

    return(0);
}

void
xmlSecTransformHkdfParamsFinalize(xmlSecTransformHkdfParamsPtr params) {
    xmlSecAssert(params != NULL);

    if(params->prfAlgorithmHref != NULL) {
        xmlFree(params->prfAlgorithmHref);
    }
    xmlSecBufferFinalize(&(params->salt));
    xmlSecBufferFinalize(&(params->info));
    memset(params, 0, sizeof(*params));
}

int
xmlSecTransformHkdfParamsRead(xmlSecTransformHkdfParamsPtr params, xmlNodePtr node) {
    xmlNodePtr cur;
    xmlNodePtr prfChild;
    xmlAttrPtr attr;
    int ret;

    xmlSecAssert2(params != NULL, -1);
    xmlSecAssert2(params->prfAlgorithmHref == NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    /* iterate over child nodes */
    cur = xmlSecGetNextElementNode(node->children);

    /* required: PRF */
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeHkdfPRF, xmlSecDSig2021MoreNs))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeHkdfPRF, NULL);
        return(-1);
    }
    /* the unqualified Algorithm attribute is required (PRF syntax follows
     * the xenc11:PRFAlgorithmIdentifierType type) */
    attr = xmlHasNsProp(cur, xmlSecAttrAlgorithm, NULL);
    if((attr == NULL) || (attr->type != XML_ATTRIBUTE_NODE) || (attr->children == NULL)) {
        xmlSecInvalidNodeAttributeError(cur, xmlSecAttrAlgorithm, NULL,
            "empty or missing");
        return(-1);
    }
    params->prfAlgorithmHref = xmlNodeListGetString(attr->doc, attr->children, 1);
    if(params->prfAlgorithmHref == NULL) {
        xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(cur));
        return(-1);
    }
    /* PRF algorithm parameters are not supported: the PRF node must have no children */
    prfChild = xmlSecGetNextElementNode(cur->children);
    if(prfChild != NULL) {
        xmlSecUnexpectedNodeError(prfChild, NULL);
        return(-1);
    }
    cur = xmlSecGetNextElementNode(cur->next);

    /* optional: Salt */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeHkdfSalt, xmlSecDSig2021MoreNs))) {
        /* the decoded salt length is capped during the read */
        ret = xmlSecBufferBase64NodeContentReadWithMaxSize(&(params->salt), cur,
            XMLSEC_HKDF_MAX_SALT_LENGTH);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferBase64NodeContentReadWithMaxSize(salt)", NULL);
            return(-1);
        }
        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* optional: Info */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeHkdfInfo, xmlSecDSig2021MoreNs))) {
        /* the decoded info length is capped during the read */
        ret = xmlSecBufferBase64NodeContentReadWithMaxSize(&(params->info), cur,
            XMLSEC_HKDF_MAX_INFO_LENGTH);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferBase64NodeContentReadWithMaxSize(info)", NULL);
            return(-1);
        }
        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* optional: KeyLength */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeHkdfKeyLength, xmlSecDSig2021MoreNs))) {
        ret = xmlSecGetNodeContentAsSize(cur, 0, &(params->keyLength));
        if(ret < 0) {
            xmlSecInternalError("xmlSecGetNodeContentAsSize(keyLength)", NULL);
            return(-1);
        } else if(params->keyLength == 0) {
            xmlSecInvalidNodeContentError(cur, NULL, "HKDF key length is zero");
            return(-1);
        }
        if(params->keyLength > XMLSEC_HKDF_MAX_KEY_LENGTH) {
            xmlSecInvalidSizeMoreThanError("keyLength", params->keyLength,
                XMLSEC_HKDF_MAX_KEY_LENGTH, NULL);
            return(-1);
        }
        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* no more nodes allowed */
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }

    return(0);
}

/**
 * @brief Resolves the extra algorithms of an HKDF transform.
 * @details Resolves the HKDF PRF algorithm (the effective value from @p
 * params) to the corresponding HMAC transform id: the PRF is specified as an
 * HMAC algorithm href and is looked up in the global collection of the
 * registered transform klasses with #xmlSecTransformIdsFindByHref() (the HMAC
 * transform klasses are registered with the #xmlSecTransformUsageSignatureMethod
 * usage). The resolved transform id is checked against the enabled transforms
 * list by #xmlSecTransformNodeRead().
 * @param params the pointer to the HKDF params.
 * @param prfId the pointer to the variable that receives the resolved PRF
 * transform id.
 *
 * @return 0 on success or a negative value if an error occurs. The function
 * fails if the transform corresponding to the PRF algorithm is not globally
 * registered (for example, when it was not compiled in).
 */
int
xmlSecTransformHkdfParamsGetExtraAlgorithms(xmlSecTransformHkdfParamsPtr params,
                                            xmlSecTransformId* prfId) {
    const xmlChar* prfHref;
    xmlSecTransformId prfIdValue;

    xmlSecAssert2(params != NULL, -1);
    xmlSecAssert2(prfId != NULL, -1);

    /* the PRF is required by xmlSecTransformHkdfParamsRead() */
    prfHref = params->prfAlgorithmHref;
    xmlSecAssert2(prfHref != NULL, -1);

    /* the PRF (HMAC) transform must be globally registered */
    prfIdValue = xmlSecTransformIdsFindByHref(prfHref, xmlSecTransformUsageSignatureMethod);
    if(prfIdValue == xmlSecTransformIdUnknown) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_ALGORITHM, NULL,
            "PRF algorithm=\"%s\" is not available: the corresponding transform is not registered",
            xmlSecErrorsSafeString(prfHref));
        return(-1);
    }

    *prfId = prfIdValue;

    return(0);
}

#endif /* XMLSEC_NO_HKDF */


/* ChaCha20 */
#ifndef XMLSEC_NO_CHACHA20


/*
 * https://www.w3.org/TR/draft-eastlake-rfc9231bis-xmlsec-uris-06/#sec-ChaCha20
 *
 * <xenc:EncryptionMethod Algorithm="...#chacha20">
 *   <dsig-more:Nonce>0123456789abcdef01234567</dsig-more:Nonce>
 *   <dsig-more:Counter>fedcba09</dsig-more:Counter>
 * </xenc:EncryptionMethod>
 */

/* IV: 16 bytes: 4 byte counter + 12 byte nonce */
int
xmlSecTransformChaCha20ParamsRead(xmlNodePtr node, xmlSecByte *iv, xmlSecSize ivSize, xmlSecSize *ivSizeOut, int *noncePresent) {
    xmlSecBuffer buf;
    xmlSecByte* bufData;
    xmlSecSize bufSize;
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(iv != NULL, -1);
    xmlSecAssert2(ivSize >= XMLSEC_CHACHA20_IV_SIZE, -1);
    xmlSecAssert2(ivSizeOut != NULL, -1);
    xmlSecAssert2(noncePresent != NULL, -1);

    /* prep output params */
    memset(iv, 0, XMLSEC_CHACHA20_IV_SIZE);
    (*ivSizeOut) = 0;
    (*noncePresent) = 0;

    ret = xmlSecBufferInitialize(&buf, XMLSEC_CHACHA20_IV_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize", NULL);
        return(-1);
    }

    /* first optional Nonce node (12 bytes, hex-encoded); when it is missing the nonce
     * bytes stay zero and @p noncePresent is 0 (note that
     * xmlSecTransformChaCha20ParamsWrite() always writes the element) */
    cur = xmlSecGetNextElementNode(node->children);
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeChaCha20Nonce, xmlSecDSig2021MoreNs))) {
        ret = xmlSecGetNodeContentAsHex(cur, &buf);
        if(ret < 0) {
            xmlSecInternalError("xmlSecGetNodeContentAsHex(Nonce)", NULL);
            xmlSecBufferFinalize(&buf);
            return(-1);
        }

        bufData = xmlSecBufferGetData(&buf);
        bufSize = xmlSecBufferGetSize(&buf);
        if((bufData == NULL) || (bufSize != XMLSEC_CHACHA20_NONCE_SIZE)) {
            xmlSecInvalidSizeDataError("Nonce", bufSize, "12 bytes", NULL);
            xmlSecBufferFinalize(&buf);
            return(-1);
        }
        memcpy(iv + XMLSEC_CHACHA20_COUNTER_SIZE, bufData, bufSize);
        xmlSecBufferClear(&buf);
        (*noncePresent) = 1;

        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* second is required Counter node (4 bytes, hex-encoded) */
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeChaCha20Counter, xmlSecDSig2021MoreNs))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeChaCha20Counter, NULL);
        xmlSecBufferFinalize(&buf);
        return(-1);
    }
    ret = xmlSecGetNodeContentAsHex(cur, &buf);
    if(ret < 0) {
        xmlSecInternalError("xmlSecGetNodeContentAsHex(Counter)", NULL);
        xmlSecBufferFinalize(&buf);
        return(-1);
    }

    bufData = xmlSecBufferGetData(&buf);
    bufSize = xmlSecBufferGetSize(&buf);
    if((bufData == NULL) || (bufSize != XMLSEC_CHACHA20_COUNTER_SIZE)) {
        xmlSecInvalidSizeDataError("Counter", bufSize, "4 bytes", NULL);
        xmlSecBufferFinalize(&buf);
        return(-1);
    }
    memcpy(iv, bufData, bufSize);
    xmlSecBufferClear(&buf);

    cur = xmlSecGetNextElementNode(cur->next);

    /* nothing else is expected */
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        xmlSecBufferFinalize(&buf);
        return(-1);
    }

    /* done */
    (*ivSizeOut) = XMLSEC_CHACHA20_IV_SIZE;
    xmlSecBufferFinalize(&buf);
    return(0);
}

int
xmlSecTransformChaCha20ParamsWrite(xmlNodePtr node, const xmlSecByte *iv, xmlSecSize ivSize) {
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(iv != NULL, -1);
    xmlSecAssert2(ivSize >= XMLSEC_CHACHA20_IV_SIZE, -1);

    /* always write the nonce: the readers accept a document without the optional
     * <dsig-more:Nonce/> element (the nonce bytes are zero then), but an explicit
     * element leaves no doubt about the effective value. As a consequence, re-writing
     * a document that omitted the element adds an explicit all-zero
     * <dsig-more:Nonce/> element, without changing the effective value. */
    cur = xmlSecGetNextElementNode(node->children);
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeChaCha20Nonce, xmlSecDSig2021MoreNs))) {
        xmlNodePtr nonceNode;

        /* add nonce node */
        if(cur != NULL) {
            nonceNode = xmlSecAddPrevSibling(cur, xmlSecNodeChaCha20Nonce, xmlSecDSig2021MoreNs);
        } else {
            nonceNode = xmlSecAddChild(node, xmlSecNodeChaCha20Nonce, xmlSecDSig2021MoreNs);
        }
        if(nonceNode == NULL) {
            xmlSecInternalError2("xmlSecAddChild or xmlSecAddPrevSibling", NULL, "node=%s", xmlSecErrorsSafeString(xmlSecNodeChaCha20Nonce));
            return(-1);
        }
        cur = nonceNode;
    }
    xmlSecAssert2(cur != NULL, -1);
    xmlSecAssert2(xmlSecCheckNodeName(cur, xmlSecNodeChaCha20Nonce, xmlSecDSig2021MoreNs), -1);

    /* set nonce content */
    ret = xmlSecSetNodeContentAsHex(cur, iv + XMLSEC_CHACHA20_COUNTER_SIZE, XMLSEC_CHACHA20_NONCE_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecSetNodeContentAsHex(Nonce)", NULL);
        return(-1);
    }

    /* add counter node if needed */
    cur = xmlSecGetNextElementNode(cur->next);
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeChaCha20Counter, xmlSecDSig2021MoreNs))) {
        xmlNodePtr counterNode;

        /* add counter node */
        if(cur != NULL) {
            counterNode = xmlSecAddPrevSibling(cur, xmlSecNodeChaCha20Counter, xmlSecDSig2021MoreNs);
        } else {
            counterNode = xmlSecAddChild(node, xmlSecNodeChaCha20Counter, xmlSecDSig2021MoreNs);
        }
        if(counterNode == NULL) {
            xmlSecInternalError2("xmlSecAddChild or xmlSecAddPrevSibling", NULL, "node=%s", xmlSecErrorsSafeString(xmlSecNodeChaCha20Counter));
            return(-1);
        }
        cur = counterNode;
    }
    xmlSecAssert2(cur != NULL, -1);
    xmlSecAssert2(xmlSecCheckNodeName(cur, xmlSecNodeChaCha20Counter, xmlSecDSig2021MoreNs), -1);

    /* set counter content */
    ret = xmlSecSetNodeContentAsHex(cur, iv, XMLSEC_CHACHA20_COUNTER_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecSetNodeContentAsHex(Counter)", NULL);
        return(-1);
    }

    /* nothing else is expected */
    cur = xmlSecGetNextElementNode(cur->next);
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }

    /* done */
    return(0);
}

/*
 * https://www.w3.org/TR/draft-eastlake-rfc9231bis-xmlsec-uris-06/#sec-ChaCha20-Poly1305
 *
 * <xenc:EncryptionMethod Algorithm="...#chacha20poly1305">
 *   <dsig-more:Nonce>0123456789abcdef01234567</dsig-more:Nonce>
 *   <dsig-more:AAD>optional additional authenticated data</dsig-more:AAD>
 * </xenc:EncryptionMethod>
 */

int
xmlSecTransformChaCha20Poly1305ParamsRead(xmlNodePtr node, xmlSecBufferPtr aad,
                                          xmlSecByte *iv, xmlSecSize ivSize,
                                          xmlSecSize *ivSizeOut, int *noncePresent) {
    xmlSecBuffer buf;
    xmlSecByte* bufData;
    xmlSecSize bufSize;
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(aad != NULL, -1);
    xmlSecAssert2(iv != NULL, -1);
    xmlSecAssert2(ivSize >= XMLSEC_CHACHA20_NONCE_SIZE, -1);
    xmlSecAssert2(ivSizeOut != NULL, -1);
    xmlSecAssert2(noncePresent != NULL, -1);

    /* prep output params */
    memset(iv, 0, XMLSEC_CHACHA20_NONCE_SIZE);
    xmlSecBufferClear(aad);
    (*ivSizeOut) = 0;
    (*noncePresent) = 0;

    ret = xmlSecBufferInitialize(&buf, XMLSEC_CHACHA20_NONCE_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize", NULL);
        return(-1);
    }

    /* first optional Nonce node (12 bytes, hex-encoded) */
    cur = xmlSecGetNextElementNode(node->children);
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeChaCha20Nonce, xmlSecDSig2021MoreNs))) {
        ret = xmlSecGetNodeContentAsHex(cur, &buf);
        if(ret < 0) {
            xmlSecInternalError("xmlSecGetNodeContentAsHex(Nonce)", NULL);
            xmlSecBufferFinalize(&buf);
            return(-1);
        }
        bufData = xmlSecBufferGetData(&buf);
        bufSize = xmlSecBufferGetSize(&buf);
        if((bufData == NULL) || (bufSize != XMLSEC_CHACHA20_NONCE_SIZE)) {
            xmlSecInvalidSizeDataError("Nonce", bufSize, "12 bytes", NULL);
            xmlSecBufferFinalize(&buf);
            return(-1);
        }
        memcpy(iv, bufData, bufSize);
        xmlSecBufferClear(&buf);
        (*noncePresent) = 1;

        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* second optional AAD node (plain text string) */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeChaCha20Poly1305AAD, xmlSecDSig2021MoreNs))) {
        xmlSecSize aadContentLen;
        xmlChar* aadContent;

        /* xmlNodeGetContent returns NULL only on allocation failure
         * (an empty element yields an empty string) */
        aadContent = xmlNodeGetContent(cur);
        if(aadContent == NULL) {
            xmlSecError(XMLSEC_ERRORS_HERE, NULL, "xmlNodeGetContent",
                XMLSEC_ERRORS_R_MALLOC_FAILED, NULL);
            xmlSecBufferFinalize(&buf);
            return(-1);
        }

        aadContentLen = xmlSecStrlen(aadContent);
        if(aadContentLen > 0) {
            if(aadContentLen > XMLSEC_CHACHA20_POLY1305_AAD_MAX_SIZE) {
                /* this is the only bound on the AAD size: libxml2 has to materialize
                 * the node content before it can be measured (and entity references,
                 * only present in the tree if the caller disables XML_PARSE_NOENT, can
                 * make it much bigger than the serialized text), so this check must
                 * not be removed as a "duplicate" */
                xmlSecInvalidSizeMoreThanError("AAD content length", aadContentLen,
                    XMLSEC_CHACHA20_POLY1305_AAD_MAX_SIZE, NULL);
                xmlFree(aadContent);
                xmlSecBufferFinalize(&buf);
                return(-1);
            }

            ret = xmlSecBufferSetData(aad, aadContent, aadContentLen);
            if(ret < 0) {
                xmlSecInternalError("xmlSecBufferSetData(aad)", NULL);
                xmlFree(aadContent);
                xmlSecBufferFinalize(&buf);
                return(-1);
            }
        }
        xmlFree(aadContent);

        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* nothing else is expected */
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        xmlSecBufferFinalize(&buf);
        return(-1);
    }

    /* done */
    (*ivSizeOut) = XMLSEC_CHACHA20_NONCE_SIZE;
    xmlSecBufferFinalize(&buf);
    return(0);
}

int
xmlSecTransformChaCha20Poly1305ParamsWrite(xmlNodePtr node, const xmlSecByte *iv, xmlSecSize ivSize) {
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(iv != NULL, -1);
    xmlSecAssert2(ivSize >= XMLSEC_CHACHA20_NONCE_SIZE, -1);

    /* always write the nonce: the readers accept a document without the optional
     * <dsig-more:Nonce/> element (the nonce bytes are zero then), but an explicit
     * element leaves no doubt about the effective value. As a consequence, re-writing
     * a document that omitted the element adds an explicit all-zero
     * <dsig-more:Nonce/> element, without changing the effective value. */
    cur = xmlSecGetNextElementNode(node->children);
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeChaCha20Nonce, xmlSecDSig2021MoreNs))) {
        xmlNodePtr nonceNode;

        /* add nonce node */
        if(cur != NULL) {
            nonceNode = xmlSecAddPrevSibling(cur, xmlSecNodeChaCha20Nonce, xmlSecDSig2021MoreNs);
        } else {
            nonceNode = xmlSecAddChild(node, xmlSecNodeChaCha20Nonce, xmlSecDSig2021MoreNs);
        }
        if(nonceNode == NULL) {
            xmlSecInternalError2("xmlSecAddChild or xmlSecAddPrevSibling", NULL, "node=%s", xmlSecErrorsSafeString(xmlSecNodeChaCha20Nonce));
            return(-1);
        }
        cur = nonceNode;
    }
    xmlSecAssert2(cur != NULL, -1);
    xmlSecAssert2(xmlSecCheckNodeName(cur, xmlSecNodeChaCha20Nonce, xmlSecDSig2021MoreNs), -1);

    /* set nonce content */
    ret = xmlSecSetNodeContentAsHex(cur, iv, XMLSEC_CHACHA20_NONCE_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecSetNodeContentAsHex(Nonce)", NULL);
        return(-1);
    }

    /* next is optional AAD node (plain text string): keep as-is */
    cur = xmlSecGetNextElementNode(cur->next);
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeChaCha20Poly1305AAD, xmlSecDSig2021MoreNs))) {
        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* nothing else is expected */
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }

    /* done */
    return(0);
}

#endif /* XMLSEC_NO_CHACHA20 */


#ifndef XMLSEC_NO_RSA
#ifndef XMLSEC_NO_RSA_OAEP
int
xmlSecTransformRsaOaepParamsInitialize(xmlSecTransformRsaOaepParamsPtr oaepParams) {
    int ret;

    xmlSecAssert2(oaepParams != NULL, -1);

    memset(oaepParams, 0, sizeof(*oaepParams));

    ret = xmlSecBufferInitialize(&(oaepParams->oaepParams), 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(oaepParams)", NULL);
        xmlSecTransformRsaOaepParamsFinalize(oaepParams);
        return(-1);
    }

    return(0);
}

void
xmlSecTransformRsaOaepParamsFinalize(xmlSecTransformRsaOaepParamsPtr oaepParams) {
    xmlSecAssert(oaepParams != NULL);

    xmlSecBufferFinalize(&(oaepParams->oaepParams));
    if(oaepParams->digestAlgorithm != NULL) {
        xmlFree(oaepParams->digestAlgorithm);
    }
    if(oaepParams->mgf1DigestAlgorithm != NULL) {
        xmlFree(oaepParams->mgf1DigestAlgorithm);
    }
    memset(oaepParams, 0, sizeof(*oaepParams));
}

/*
 * See https://www.w3.org/TR/xmlenc-core1/#sec-RSA-OAEP
 *  <EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#rsa-oaep">
 *      <OAEPparams>9lWu3Q==</OAEPparams>
 *      <xenc11:MGF Algorithm="http://www.w3.org/2001/04/xmlenc#MGF1withSHA1" />
 *      <ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1" />
 *  </EncryptionMethod>
 */
int
xmlSecTransformRsaOaepParamsRead(xmlSecTransformRsaOaepParamsPtr oaepParams, xmlNodePtr node) {
    xmlNodePtr cur;
    xmlAttrPtr attr;
    int ret;
    int oaepParamsPresent = 0;

    xmlSecAssert2(oaepParams != NULL, -1);
    xmlSecAssert2(xmlSecBufferGetSize(&(oaepParams->oaepParams)) == 0, -1);
    xmlSecAssert2(oaepParams->digestAlgorithm == NULL, -1);
    xmlSecAssert2(oaepParams->mgf1DigestAlgorithm == NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    /* the optional OAEPparams, MGF and DigestMethod elements are accepted
     * in any order; each of them is allowed at most once */
    cur = xmlSecGetNextElementNode(node->children);
    while(cur != NULL) {
        if(xmlSecCheckNodeName(cur, xmlSecNodeRsaOAEPparams, xmlSecEncNs)) {
            if(oaepParamsPresent != 0) {
                xmlSecNodeAlreadyPresentError(node, xmlSecNodeRsaOAEPparams, NULL);
                return(-1);
            }
            /* the decoded OAEPparams size is capped */
            ret = xmlSecBufferBase64NodeContentReadWithMaxSize(&(oaepParams->oaepParams), cur,
                XMLSEC_RSA_OAEP_PARAMS_MAX_SIZE);
            if(ret < 0) {
                xmlSecInternalError("xmlSecBufferBase64NodeContentReadWithMaxSize", NULL);
                return(-1);
            }
            /* the decoded value can legitimately be empty, so the buffer size
             * cannot serve as the "already set" marker; track presence instead
             * (same pattern as the digestAlgorithm/mgf1DigestAlgorithm checks) */
            oaepParamsPresent = 1;
        } else if(xmlSecCheckNodeName(cur, xmlSecNodeDigestMethod, xmlSecDSigNs)) {
            if(oaepParams->digestAlgorithm != NULL) {
                xmlSecNodeAlreadyPresentError(node, xmlSecNodeDigestMethod, NULL);
                return(-1);
            }
            /* the unqualified Algorithm attribute is required per the XML Signature schema */
            attr = xmlHasNsProp(cur, xmlSecAttrAlgorithm, NULL);
            if((attr == NULL) || (attr->type != XML_ATTRIBUTE_NODE) || (attr->children == NULL)) {
                xmlSecInvalidNodeAttributeError(cur, xmlSecAttrAlgorithm, NULL,
                    "empty or missing");
                return(-1);
            }
            oaepParams->digestAlgorithm = xmlNodeListGetString(attr->doc, attr->children, 1);
            if(oaepParams->digestAlgorithm == NULL) {
                xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(cur));
                return(-1);
            }
        } else if(xmlSecCheckNodeName(cur, xmlSecNodeRsaMGF, xmlSecEnc11Ns)) {
            if(oaepParams->mgf1DigestAlgorithm != NULL) {
                xmlSecNodeAlreadyPresentError(node, xmlSecNodeRsaMGF, NULL);
                return(-1);
            }
            /* the unqualified Algorithm attribute is required per the XML Encryption 1.1 schema */
            attr = xmlHasNsProp(cur, xmlSecAttrAlgorithm, NULL);
            if((attr == NULL) || (attr->type != XML_ATTRIBUTE_NODE) || (attr->children == NULL)) {
                xmlSecInvalidNodeAttributeError(cur, xmlSecAttrAlgorithm, NULL,
                    "empty or missing");
                return(-1);
            }
            oaepParams->mgf1DigestAlgorithm = xmlNodeListGetString(attr->doc, attr->children, 1);
            if(oaepParams->mgf1DigestAlgorithm == NULL) {
                xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(cur));
                return(-1);
            }
        } else {
            xmlSecUnexpectedNodeError(cur, NULL);
            return(-1);
        }

        /* next node */
        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* done */
    return(0);
}

/**
 * @brief Maps an MGF1 algorithm href to the corresponding digest href.
 * @details Maps the MGF1 algorithm href (the Algorithm attribute value of
 * the &lt;enc11:MGF/&gt; element of an RSA-OAEP &lt;enc:EncryptionMethod/&gt;)
 * to the href of the digest algorithm with the same digest (the href of the
 * corresponding digest transform, see #xmlSecTransformIdsFindByHref()).
 * @param mgf1Href the pointer to the MGF1 algorithm href.
 *
 * @return the pointer to the corresponding digest href or NULL if @p mgf1Href
 * is not a known MGF1 algorithm href.
 */
const xmlChar*
xmlSecTransformMgf1HrefGetDigestHref(const xmlChar* mgf1Href) {
    if(mgf1Href == NULL) {
        return(NULL);
    }

    if(xmlStrcmp(mgf1Href, xmlSecHrefMgf1Sha1) == 0) {
        return(xmlSecHrefSha1);
    } else if(xmlStrcmp(mgf1Href, xmlSecHrefMgf1Sha224) == 0) {
        return(xmlSecHrefSha224);
    } else if(xmlStrcmp(mgf1Href, xmlSecHrefMgf1Sha256) == 0) {
        return(xmlSecHrefSha256);
    } else if(xmlStrcmp(mgf1Href, xmlSecHrefMgf1Sha384) == 0) {
        return(xmlSecHrefSha384);
    } else if(xmlStrcmp(mgf1Href, xmlSecHrefMgf1Sha512) == 0) {
        return(xmlSecHrefSha512);
    }

    /* not found */
    return(NULL);
}

/**
 * @brief Resolves the extra algorithms of an RSA-OAEP transform.
 * @details Resolves the RSA-OAEP digest algorithm and the MGF1 digest
 * algorithm (the effective values from @p oaepParams, including the SHA-1
 * defaults used when the document does not specify them) to the
 * corresponding digest transform ids: the hrefs are looked up in the global
 * collection of the registered transform klasses with
 * #xmlSecTransformIdsFindByHref() (the MGF1 algorithm hrefs are mapped to
 * the corresponding digest hrefs with #xmlSecTransformMgf1HrefGetDigestHref()).
 * @param oaepParams the pointer to the RSA-OAEP params.
 * @param digestId the pointer to the variable that receives the resolved
 * OAEP digest transform id.
 * @param mgf1Id the pointer to the variable that receives the resolved MGF1
 * digest transform id; both variables receive the same transform id when the
 * OAEP digest and the MGF1 digest are the same algorithm.
 *
 * @return 0 on success or a negative value if an error occurs. The function
 * fails if the transform corresponding to one of the algorithms is not
 * globally registered (for example, when it was not compiled in).
 */
int
xmlSecTransformRsaOaepParamsGetExtraAlgorithms(xmlSecTransformRsaOaepParamsPtr oaepParams,
                                               xmlSecTransformId* digestId,
                                               xmlSecTransformId* mgf1Id) {
    const xmlChar* digestHref;
    const xmlChar* mgf1Href;
    const xmlChar* mgf1DigestHref;
    xmlSecTransformId digestIdValue;
    xmlSecTransformId mgf1IdValue;

    xmlSecAssert2(oaepParams != NULL, -1);
    xmlSecAssert2(digestId != NULL, -1);
    xmlSecAssert2(mgf1Id != NULL, -1);

    /* the effective algorithm hrefs: the defaults prescribed by the
     * XML Encryption specification (SHA-1 for both algorithms) when the
     * document does not specify them */
    digestHref = (oaepParams->digestAlgorithm != NULL) ? oaepParams->digestAlgorithm
                                                       : xmlSecHrefSha1;
    mgf1Href = (oaepParams->mgf1DigestAlgorithm != NULL) ? oaepParams->mgf1DigestAlgorithm
                                                         : xmlSecHrefMgf1Sha1;

    /* the digest transform must be globally registered */
    digestIdValue = xmlSecTransformIdsFindByHref(digestHref, xmlSecTransformUsageDigestMethod);
    if(digestIdValue == xmlSecTransformIdUnknown) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_ALGORITHM, NULL,
            "digest algorithm=\"%s\" is not available: the corresponding transform is not registered",
            xmlSecErrorsSafeString(digestHref));
        return(-1);
    }

    /* the MGF1 digest transform must be globally registered */
    mgf1DigestHref = xmlSecTransformMgf1HrefGetDigestHref(mgf1Href);
    if(mgf1DigestHref == NULL) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_ALGORITHM, NULL,
            "mgf1 digest algorithm=\"%s\" is not supported",
            xmlSecErrorsSafeString(mgf1Href));
        return(-1);
    }
    mgf1IdValue = xmlSecTransformIdsFindByHref(mgf1DigestHref, xmlSecTransformUsageDigestMethod);
    if(mgf1IdValue == xmlSecTransformIdUnknown) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_ALGORITHM, NULL,
            "mgf1 digest algorithm=\"%s\" is not available: the corresponding transform is not registered",
            xmlSecErrorsSafeString(mgf1Href));
        return(-1);
    }

    *digestId = digestIdValue;
    *mgf1Id = mgf1IdValue;

    return(0);
}
#endif /* XMLSEC_NO_RSA_OAEP */
#endif /* XMLSEC_NO_RSA */

