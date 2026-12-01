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
#include <xmlsec/buffer.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/keysdata.h>
#include <xmlsec/keys.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/transforms.h>
#include <xmlsec/base64.h>
#include <xmlsec/membuf.h>
#include <xmlsec/errors.h>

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
    xmlChar * attrValue;
    xmlSecByte* data;
    xmlSecSize attrLen;
    xmlSecSize size;
    int ret;

    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(attrName != NULL, -1);

    attrValue = xmlGetProp(node, attrName);
    if(attrValue == NULL) {
        xmlSecBufferEmpty(buf);
        return(0);
    }

    /* a hex string decodes to half its length: bound the encoded length before
     * xmlSecBufferHexRead() allocates memory for the decoded value (the decoded
     * size is additionally checked after the decode) */
    attrLen = (xmlSecSize)xmlStrlen(attrValue);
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
    params->digestMethod = xmlGetProp(cur, xmlSecAttrAlgorithm);
    if(params->digestMethod == NULL) {
        xmlSecInvalidNodeAttributeError(cur, xmlSecAttrAlgorithm, NULL, "empty");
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
 */
int
xmlSecTransformConcatKdfParamsGetFixedInfo(xmlSecTransformConcatKdfParamsPtr params, xmlSecBufferPtr bufFixedInfo) {
    xmlSecSize size;
    int ret;

    xmlSecAssert2(params != NULL, -1);
    xmlSecAssert2(bufFixedInfo != NULL, -1);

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

#endif /* XMLSEC_NO_CONCATKDF */

/* Seeds the current recursion counters of a freshly created KeyInfo context used to
 * process a child &lt;dsig:KeyInfo/&gt; element of a transform node (the
 * &lt;enc:OriginatorKeyInfo/&gt; or &lt;enc:RecipientKeyInfo/&gt; of an
 * &lt;enc:AgreementMethod/&gt;). The counters are internal state and so are deliberately
 * not copied by xmlSecKeyInfoCtxCopyUserPref(). */
static void
xmlSecTransformKeyInfoCtxSeedRecursionLevels(xmlSecKeyInfoCtxPtr keyInfoCtx, xmlSecKeyInfoCtxPtr parentKeyInfoCtx) {
    xmlSecAssert(keyInfoCtx != NULL);
    xmlSecAssert(parentKeyInfoCtx != NULL);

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
    xmlSecTransformKeyInfoCtxSeedRecursionLevels(&keyInfoCtx, transformCtx->parentKeyInfoCtx);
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
    if(!xmlSecKeyMatch(key, NULL, &(keyInfoCtx.keyReq))) {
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
    xmlSecTransformKeyInfoCtxSeedRecursionLevels(&keyInfoCtx, transformCtx->parentKeyInfoCtx);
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
        xmlSecInternalError("xmlSecKeyInfoCtxInitialize", NULL);
        xmlSecTransformKAMFinalize(params);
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
 */
static xmlSecSize
xmlSecTransformKAMDigestOutputSizeGet(const xmlChar* href) {
    xmlSecAssert2(href != NULL, 0);

    if(xmlStrcmp(href, xmlSecHrefSha1) == 0) {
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
    }

    /* not found */
    return(0);
}

static xmlSecSize
xmlSecTransformKAMGetOutputSize(const xmlChar* href, xmlNodePtr node) {
    xmlNodePtr paramsNode;
    xmlNodePtr digestMethodNode;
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

    /* get the Algorithm attribute */
    digestHref = xmlGetProp(digestMethodNode, xmlSecAttrAlgorithm);
    if(digestHref == NULL) {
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
 * its destroyed or finalized.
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

    /* append MemBuf transform after kdf transform to collect results */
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
        xmlSecInternalError("xmlSecKeyCreate", xmlSecKeyDataKlassGetName(keyId));
        return(NULL);
    }
    ret = xmlSecKeyDataBinRead(keyId, key, secretData, secretSize, &(params->kdfKeyInfoCtx));
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyDataBinRead", xmlSecKeyDataKlassGetName(keyId));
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
    if((memBufSize == 0) || ((expectedOutputSize > 0) && (memBufSize != expectedOutputSize))) {
        xmlSecInvalidSizeError("derived key size", memBufSize, expectedOutputSize, NULL);
        goto done;
    }

    /* swap content and all flags */
    xmlSecBufferSwap(out, memBuf);
    res = 0;

done:
    if(secretKey != NULL) {
        xmlSecKeyDestroy(secretKey);
    }
    return(res);
}


#ifndef XMLSEC_NO_HMAC

/* min output for hmac transform in bits */
static xmlSecSize g_xmlsec_transform_hmac_min_output_bits_size = 80;


/**
 * @brief Gets the minimum size in bits for HMAC output.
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
 * might create a security vulnerability and is not recommended.
 * @param val the new min hmac output size in bits.
 */
void xmlSecTransformHmacSetMinOutputBitsSize(xmlSecSize val) {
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
 * @param defaultSize the digest output size in bits (used when the node does not
 *        carry an &lt;dsig:HMACOutputLength/&gt; element and as the upper bound for
 *        the requested output length).
 * @param res on return, the HMAC output size in bits.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformHmacReadOutputBitsSize(xmlNodePtr node, xmlSecSize defaultSize, xmlSecSize* res) {
    xmlNodePtr cur;

    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(res != NULL, -1);

    cur = xmlSecGetNextElementNode(node->children);
    if((cur != NULL) && xmlSecCheckNodeName(cur, xmlSecNodeHMACOutputLength, xmlSecDSigNs)) {
        xmlSecSize minSize;
        xmlSecSize maxSize;
        int ret;

        ret = xmlSecGetNodeContentAsSize(cur, 0, res);
        if((ret != 0) || (*res == 0)) {
            xmlSecInternalError("xmlSecGetNodeContentAsSize(HMACOutputLength)", NULL);
            return(-1);
        }

        /* Ensure that HMAC length is greater than or equal to min specified.
           Otherwise, an attacker can set this length to 0 or very
           small value
        */
        minSize = xmlSecTransformHmacGetMinOutputBitsSize();
        if((*res) < minSize) {
            xmlSecInvalidNodeContentError3(cur, NULL,
                "HMAC output length=" XMLSEC_SIZE_FMT "; HMAC min output length=" XMLSEC_SIZE_FMT,
                (*res), minSize);
            return(-1);
        }

        /* Ensure that HMAC length does not exceed the maximum buffer size.
           Otherwise, an attacker can set an oversized value that causes
           out-of-bounds reads when the truncated digest is accessed.
        */
        maxSize = XMLSEC_TRANSFORM_HMAC_MAX_OUTPUT_SIZE * 8;
        if((*res) > maxSize) {
            xmlSecInvalidNodeContentError3(cur, NULL,
                "HMAC output length=" XMLSEC_SIZE_FMT "; HMAC max output length=" XMLSEC_SIZE_FMT,
                (*res), maxSize);
            return(-1);
        }

        /* HMAC output can only be truncated, never extended past the digest output
         * (RFC 2104): reject a length bigger than the digest size here instead of
         *  relying on the backends to check it later.
         */
        if((defaultSize > 0) && ((*res) > defaultSize)) {
            xmlSecInvalidNodeContentError3(cur, NULL,
                "HMAC output length=" XMLSEC_SIZE_FMT "; digest output length=" XMLSEC_SIZE_FMT,
                (*res), defaultSize);
            return(-1);
        }

        cur = xmlSecGetNextElementNode(cur->next);
    } else {
        (*res) = defaultSize;
    }

    /* no other nodes expected */
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }
    return(0);
}

static const xmlSecByte g_hmac_last_byte_masks[] = { 0xFF, 0x80, 0xC0, 0xE0, 0xF0, 0xF8, 0xFC, 0xFE };

/**
 * @brief Writes the (possibly truncated) HMAC value to the output buffer.
 * @param hmac the computed HMAC value.
 * @param hmacSizeInBits the requested HMAC output size in bits.
 * @param hmacMaxSizeInBytes the size of the computed HMAC value in bytes, i.e. the
 *        digest output size; the backend must pass the real size of the digest it
 *        computed because @p hmacSizeInBits comes from the (untrusted) document.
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
    xmlSecAssert2(hmacSize <= hmacMaxSizeInBytes, -1);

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
 * @param data the HMAC value from the document.
 * @param dataSize the size of @p data in bytes.
 * @param hmac the computed HMAC value.
 * @param hmacSizeInBits the requested HMAC output size in bits.
 * @param hmacMaxSizeInBytes the size of the computed HMAC value in bytes, i.e. the
 *        digest output size; the backend must pass the real size of the digest it
 *        computed because @p hmacSizeInBits comes from the (untrusted) document.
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
    xmlSecAssert2(hmacSize <= hmacMaxSizeInBytes, -1);

    if(dataSize != hmacSize) {
        xmlSecInvalidSizeError("HMAC digest", dataSize, hmacSize, NULL);
        return(0);
    }

    /* compare in constant time so the number of matching leading bytes is not
     * leaked through timing; the last byte is masked for truncated HMAC output */
    lastByteMask = g_hmac_last_byte_masks[hmacSizeInBits % 8];
    lastByteDiff = (xmlSecByte)((hmac[hmacSize - 1] & lastByteMask) ^ (data[dataSize - 1] & lastByteMask));

    ret = xmlSecMemEqual(hmac, data, hmacSize - 1);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMemEqual", NULL);
        return(-1);
    }
    if((ret == 0) || (lastByteDiff != 0)) {
        xmlSecOtherError(XMLSEC_ERRORS_R_DATA_NOT_MATCH, NULL, "data and digest do not match");
        return(0);
    }

    /* success */
    return(1);
}

#endif /* XMLSEC_NO_HMAC */


#if !defined(XMLSEC_NO_MLDSA) || !defined(XMLSEC_NO_SLHDSA) || !defined(XMLSEC_NO_EDDSA) || !defined(XMLSEC_NO_CHACHA20) || !defined(XMLSEC_NO_RSA_OAEP)

/*
 * Returns the total length of all text content under @p node, i.e. the
 * length of the string that xmlNodeGetContent() would allocate for @p node
 * (before the trimming performed by xmlSecGetNodeContentAndTrim()). Used to
 * bound the allocation performed by xmlSecBufferBase64NodeContentRead()
 * before decoding untrusted content. Note: the content of entity
 * references (only present in the tree if the caller disables
 * XML_PARSE_NOENT) is not counted; in that case the allocation remains
 * bounded by the document/DTD size.
 */
static xmlSecSize
xmlSecTransformGetNodeContentLength(xmlNodePtr node) {
    xmlNodePtr cur;
    xmlSecSize len = 0;
    xmlSecSize curLen;

    xmlSecAssert2(node != NULL, 0);

    for(cur = node->children; cur != NULL; cur = cur->next) {
        if((cur->type == XML_TEXT_NODE) || (cur->type == XML_CDATA_SECTION_NODE)) {
            curLen = (xmlSecSize)xmlStrlen(cur->content);
            if(len > XMLSEC_SIZE_MAX - curLen) {
                return(XMLSEC_SIZE_MAX);
            }
            len += curLen;
        } else if((cur->type == XML_ELEMENT_NODE) && (cur->children != NULL)) {
            curLen = xmlSecTransformGetNodeContentLength(cur);
            if(len > XMLSEC_SIZE_MAX - curLen) {
                return(XMLSEC_SIZE_MAX);
            }
            len += curLen;
        }
    }

    return(len);
}

/*
 * Returns an upper bound on the length of the base64 content (the raw text
 * as stored in the node, including any line breaks) that can decode to at
 * most @p maxSize bytes. A payload of @p maxSize bytes encodes to at most
 * 4 * ((maxSize + 2) / 3) base64 characters; since the decoder skips
 * whitespace, line-wrapped content is accepted as well. To keep the bound
 * finite (and thus bound the allocation performed by
 * xmlSecBufferBase64NodeContentRead() on untrusted content) we allow at
 * most two whitespace characters (eg \r\n) per base64 character, i.e. the raw content
 * length is bounded by 3x the encoded length. Content with more
 * whitespace than that is rejected.
 */
static xmlSecSize
xmlSecTransformBase64MaxEncodedLength(xmlSecSize maxSize) {
    xmlSecSize blocks;
    xmlSecSize encodedLen;

    /* ceil(maxSize / 3) with overflow check */
    if(maxSize > XMLSEC_SIZE_MAX - 2) {
        return(XMLSEC_SIZE_MAX);
    }
    blocks = (maxSize + 2) / 3;

    /* 4 * blocks with overflow check */
    if(blocks > XMLSEC_SIZE_MAX / 4) {
        return(XMLSEC_SIZE_MAX);
    }
    encodedLen = 4 * blocks;

    /* 3 * encodedLen with overflow check (see the comment above) */
    if(encodedLen > XMLSEC_SIZE_MAX / 3) {
        return(XMLSEC_SIZE_MAX);
    }
    return(3 * encodedLen);
}

#endif /* !XMLSEC_NO_MLDSA || !XMLSEC_NO_SLHDSA || !XMLSEC_NO_EDDSA || !XMLSEC_NO_CHACHA20 || !XMLSEC_NO_RSA_OAEP */


#if !defined(XMLSEC_NO_MLDSA) || !defined(XMLSEC_NO_SLHDSA) || !defined(XMLSEC_NO_EDDSA)


static xmlNodePtr
xmlSecTransformReadContextStringFromObjectGetSignatureNode(xmlNodePtr signatureMethodNode) {
    xmlSecAssert2(signatureMethodNode != NULL, NULL);

    /* Parent of SignatureMethod should be SignedInfo */
    if(signatureMethodNode->parent == NULL) {
        return(NULL);
    }
    if(xmlSecCheckNodeName(signatureMethodNode->parent, xmlSecNodeSignedInfo, xmlSecDSigNs) == 0) {
        return(NULL);
    }
    /* Parent of SignedInfo should be Signature */
    if(signatureMethodNode->parent->parent == NULL) {
        return(NULL);
    }
    if(xmlSecCheckNodeName(signatureMethodNode->parent->parent, xmlSecNodeSignature, xmlSecDSigNs) == 0) {
        return(NULL);
    }

    /* success! */
    return(signatureMethodNode->parent->parent);
}

/*
 * The context string element may be placed in a <ds:Object> element of
 * the <ds:Signature>:
 *
 *   <ds:Signature>
 *     ...
 *     <ds:Object>
 *       <mldsa:SignatureContext>base64 encoded context string</mldsa:SignatureContext>
 *     </ds:Object>
 *   </ds:Signature>
 *
 * The <ds:SignatureMethod> node is a child of the <ds:SignedInfo> element,
 * which is a child of the <ds:Signature> element. If the structure is not
 * as expected (the function called outside of the standard <ds:Signature>
 * processing flow), there is nothing to read.
 */
static int
xmlSecTransformReadContextStringFromObject(
    xmlNodePtr signatureMethodNode,
    const xmlChar* name,
    const xmlChar* ns,
    xmlSecSize maxSize,
    xmlSecBufferPtr res,
    int contextStringsFound
) {
    xmlNodePtr signatureNode;
    xmlNodePtr objectNode;
    xmlNodePtr objNodeChild;
    xmlSecSize contentLen;
    xmlSecSize maxEncodedLen;
    int ret;

    xmlSecAssert2(signatureMethodNode != NULL, -1);
    xmlSecAssert2(name != NULL, -1);
    xmlSecAssert2(ns != NULL, -1);
    xmlSecAssert2(maxSize > 0, -1);
    xmlSecAssert2(res != NULL, -1);

    /* the max encoded (base64) content length that can decode to at most
     * maxSize bytes; checked before the base64 decode to bound the
     * allocation performed on untrusted content (the decoded size is
     * additionally checked after the decode) */
    maxEncodedLen = xmlSecTransformBase64MaxEncodedLength(maxSize);


    /* get <ds:Signature> node */
    signatureNode = xmlSecTransformReadContextStringFromObjectGetSignatureNode(signatureMethodNode);
    if(signatureNode == NULL) {
        return(0);
    }

    /*
     * Not more than one context string element is allowed per signature: the
     * context string may have already been read from the <ds:SignatureMethod>
     * element. The element is counted (instead of checking the result buffer)
     * because an empty (zero-byte) context string element is legal.
     */
    for(objectNode = xmlSecGetNextElementNode(signatureNode->children); objectNode != NULL; objectNode = xmlSecGetNextElementNode(objectNode->next)) {
        if(!xmlSecCheckNodeName(objectNode, xmlSecNodeObject, xmlSecDSigNs)) {
            continue;
        }

        /* process children of <ds:Object> */
        for(objNodeChild = xmlSecGetNextElementNode(objectNode->children); objNodeChild != NULL; objNodeChild = xmlSecGetNextElementNode(objNodeChild->next)) {
            if(!xmlSecCheckNodeName(objNodeChild, name, ns)) {
                continue;
            }
            if(contextStringsFound != 0) {
                xmlSecInvalidNodeContentError(objNodeChild, NULL, "more than one SignatureContext element is not allowed");
                return(-1);
            }
            contextStringsFound = 1;
            contentLen = xmlSecTransformGetNodeContentLength(objNodeChild);
            if(contentLen > maxEncodedLen) {
                xmlSecInvalidNodeContentError3(objNodeChild, NULL,
                    "context string content length=" XMLSEC_SIZE_FMT " exceeds max allowed content length=" XMLSEC_SIZE_FMT,
                    contentLen, maxEncodedLen);
                return(-1);
            }
            ret = xmlSecBufferBase64NodeContentRead(res, objNodeChild);
            if(ret < 0) {
                xmlSecInternalError("xmlSecBufferBase64NodeContentRead(SignatureContext)", NULL);
                return(-1);
            }

            /* ensure length is not exceeded */
            if(xmlSecBufferGetSize(res) > maxSize) {
                xmlSecInvalidNodeContentError3(objNodeChild, NULL,
                    "context string length=" XMLSEC_SIZE_FMT " exceeds max expected length=" XMLSEC_SIZE_FMT,
                    xmlSecBufferGetSize(res), maxSize);
                return(-1);
            }
        }
    }

    return(0);
}

static int
xmlSecTransformReadContextStringFromSignatureMethodOrObjectNodes(
    xmlNodePtr signatureMethodNode,
    const xmlChar* name,
    const xmlChar* ns,
    xmlSecSize maxSize,
    xmlSecBufferPtr res
) {
    xmlNodePtr cur;
    xmlSecSize contentLen;
    xmlSecSize maxEncodedLen;
    int contextStringsFound = 0;
    int ret;

    xmlSecAssert2(signatureMethodNode != NULL, -1);
    xmlSecAssert2(res != NULL, -1);
    xmlSecAssert2(xmlSecBufferIsEmpty(res), -1);

    /* the max encoded (base64) content length that can decode to at most
     * maxSize bytes; checked before the base64 decode to bound the
     * allocation performed on untrusted content (the decoded size is
     * additionally checked after the decode) */
    maxEncodedLen = xmlSecTransformBase64MaxEncodedLength(maxSize);

    /* try to read the context string from the first child of the SignatureMethod element */
    cur = xmlSecGetNextElementNode(signatureMethodNode->children);
    if((cur != NULL) && xmlSecCheckNodeName(cur, name, ns)) {
        contextStringsFound = 1;
        contentLen = xmlSecTransformGetNodeContentLength(cur);
        if(contentLen > maxEncodedLen) {
            xmlSecInvalidNodeContentError3(cur, NULL,
                "context string content length=" XMLSEC_SIZE_FMT " exceeds max allowed content length=" XMLSEC_SIZE_FMT,
                contentLen, maxEncodedLen);
            return(-1);
        }
        ret = xmlSecBufferBase64NodeContentRead(res, cur);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferBase64NodeContentRead(SignatureContext)", NULL);
            return(-1);
        }

        /* ensure length is not exceeded */
        if(xmlSecBufferGetSize(res) > maxSize) {
            xmlSecInvalidNodeContentError3(cur, NULL,
                "context string length=" XMLSEC_SIZE_FMT " exceeds max expected length=" XMLSEC_SIZE_FMT,
                xmlSecBufferGetSize(res), maxSize);
            return(-1);
        }

        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* no other nodes expected */
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }

    /* the context string may also be placed in a <ds:Object> element of the
     * containing <ds:Signature>; not more than one context string element
     * is allowed per signature */
    ret = xmlSecTransformReadContextStringFromObject(signatureMethodNode, name, ns, maxSize, res, contextStringsFound);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformReadContextStringFromObject", NULL);
        return(-1);
    }

    /* done */
    return(0);
}

#endif /* !XMLSEC_NO_MLDSA || !XMLSEC_NO_SLHDSA || !XMLSEC_NO_EDDSA */


/* ML-DSA */
#ifndef XMLSEC_NO_MLDSA


/*
 * THIS IS EXPERIMENTAL (CURRENT RFC DRAFT: https://datatracker.ietf.org/doc/draft-eastlake-rfc9231bis-xmlsec-uris/):
 *
 * The context string may be placed in the <SignatureMethod> element:
 *
 * <SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44">
 *   <mldsa:SignatureContext>base64 encoded context string</mldsa:SignatureContext>
 * </SignatureMethod>
 *
 * or in a <ds:Object> element of the containing <ds:Signature>:
 *
 * <Signature>
 *   ...
 *   <Object>
 *     <mldsa:SignatureContext>base64 encoded context string</mldsa:SignatureContext>
 *   </Object>
 * </Signature>
 *
 * Not more than one context string element is allowed per signature.
 */
int
xmlSecTransformMLDSAReadContextString(xmlNodePtr node, xmlSecBufferPtr res) {
    int ret;

    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(res != NULL, -1);

    ret = xmlSecTransformReadContextStringFromSignatureMethodOrObjectNodes(
        node,
        xmlSecNodeMLDSAContextString,
        xmlSecNsMLDSAContextString,
        XMLSEC_MLDSA_MAX_SIZE,
        res
    );
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformReadContextStringFromSignatureMethodOrObjectNodes", NULL);
        return(-1);
    }

    /* done */
    return(0);
}
#endif /* XMLSEC_NO_MLDSA */


/* SLH-DSA */
#ifndef XMLSEC_NO_SLHDSA

/*
 * THIS IS EXPERIMENTAL AND NON-STANDARD: the context string element
 * is not defined by the draft specification.
 *
 * The context string may be placed in the <SignatureMethod> element:
 *
 * <SignatureMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s">
 *   <slhdsa:SignatureContext>base64 encoded context string</slhdsa:SignatureContext>
 * </SignatureMethod>
 *
 * or in a <ds:Object> element of the containing <ds:Signature>:
 *
 * <Signature>
 *   ...
 *   <Object>
 *     <slhdsa:SignatureContext>base64 encoded context string</slhdsa:SignatureContext>
 *   </Object>
 * </Signature>
 *
 * Not more than one context string element is allowed per signature.
 */
int
xmlSecTransformSLHDSAReadContextString(xmlNodePtr node, xmlSecBufferPtr res) {
    int ret;

    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(res != NULL, -1);

    ret = xmlSecTransformReadContextStringFromSignatureMethodOrObjectNodes(
        node,
        xmlSecNodeSLHDSAContextString,
        xmlSecNsSLHDSAContextString,
        XMLSEC_SLHDSA_MAX_SIZE,
        res
    );
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformReadContextStringFromSignatureMethodOrObjectNodes", NULL);
        return(-1);
    }

    /* done */
    return(0);
}
#endif /* XMLSEC_NO_SLHDSA */


/* EdDSA */
#ifndef XMLSEC_NO_EDDSA

/*
 * THIS IS EXPERIMENTAL AND NON-STANDARD: the context string element
 * is not defined by the draft specification.
 *
 * The context string may be placed in the <SignatureMethod> element:
 *
 * <SignatureMethod Algorithm="http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519ctx">
 *   <eddsa:SignatureContext>base64 encoded context string</eddsa:SignatureContext>
 * </SignatureMethod>
 *
 * or in a <ds:Object> element of the containing <ds:Signature>:
 *
 * <Signature>
 *   ...
 *   <Object>
 *     <eddsa:SignatureContext>base64 encoded context string</eddsa:SignatureContext>
 *   </Object>
 * </Signature>
 *
 * Not more than one context string element is allowed per signature.
 */
int
xmlSecTransformEdDSAReadContextString(xmlNodePtr node, xmlSecBufferPtr res) {
    int ret;

    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(res != NULL, -1);

    ret = xmlSecTransformReadContextStringFromSignatureMethodOrObjectNodes(
        node,
        xmlSecNodeEdDSAContextString,
        xmlSecNsEdDSAContextString,
        XMLSEC_EDDSA_MAX_SIZE,
        res
    );
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformReadContextStringFromSignatureMethodOrObjectNodes", NULL);
        return(-1);
    }

    /* done */
    return(0);
}
#endif /* XMLSEC_NO_EDDSA */


/* PBKDF2 */

#ifndef XMLSEC_NO_PBKDF2

#define XMLSEC_TRANSFORM_PBKDF2_DEFAULT_BUF_SIZE       64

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
    ret = xmlSecBufferBase64NodeContentRead(&(params->salt), cur);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferBase64NodeContentRead(Salt)", NULL);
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
        xmlSecInvalidSizeDataError("iterationCount", params->iterationCount, "too big", NULL);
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
        xmlSecInvalidSizeDataError("keyLength", params->keyLength, "too big", NULL);
        return(-1);
    }

    /* next is required PRF */
    cur = xmlSecGetNextElementNode(cur->next);
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodePbkdf2PRF, xmlSecEnc11Ns))) {
        xmlSecInvalidNodeError(cur, xmlSecNodePbkdf2PRF, NULL);
        return(-1);
    }
    params->prfAlgorithmHref = xmlGetProp(cur, xmlSecAttrAlgorithm);
    if(params->prfAlgorithmHref == NULL) {
        xmlSecInvalidNodeAttributeError(cur, xmlSecAttrAlgorithm, NULL, "empty");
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

#endif /* XMLSEC_NO_PBKDF2 */


#ifndef XMLSEC_NO_HKDF

/******************************************************************************
 *
 * HKDF params
 *
 *****************************************************************************/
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
    params->prfAlgorithmHref = xmlGetProp(cur, xmlSecAttrAlgorithm);
    if(params->prfAlgorithmHref == NULL) {
        xmlSecInvalidNodeAttributeError(cur, xmlSecAttrAlgorithm, NULL, "empty");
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
        ret = xmlSecBufferBase64NodeContentRead(&(params->salt), cur);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferBase64NodeContentRead(salt)", NULL);
            return(-1);
        }
        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* optional: Info */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeHkdfInfo, xmlSecDSig2021MoreNs))) {
        ret = xmlSecBufferBase64NodeContentRead(&(params->info), cur);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferBase64NodeContentRead(info)", NULL);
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
            xmlSecInvalidSizeDataError("keyLength", params->keyLength, "too big", NULL);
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
        memcpy(iv + XMLSEC_CHACHA20_COUNTER_SIZE, bufData, bufSize);
        xmlSecBufferEmpty(&buf);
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
    xmlSecBufferEmpty(&buf);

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

    /* add nonce node if needed */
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
    xmlSecBufferEmpty(aad);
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
        xmlSecBufferEmpty(&buf);
        (*noncePresent) = 1;

        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* second optional AAD node (plain text string) */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeChaCha20Poly1305AAD, xmlSecDSig2021MoreNs))) {
        xmlSecSize contentLen;
        int aadContentLen;
        xmlChar* aadContent;

        /* bound the content length before xmlNodeGetContent() allocates the
         * full content for untrusted input */
        contentLen = xmlSecTransformGetNodeContentLength(cur);
        if(contentLen > XMLSEC_CHACHA20_POLY1305_AAD_MAX_SIZE) {
            xmlSecInvalidNodeContentError3(cur, NULL,
                "AAD content length=" XMLSEC_SIZE_FMT " exceeds max allowed content length=" XMLSEC_SIZE_FMT,
                contentLen, XMLSEC_CHACHA20_POLY1305_AAD_MAX_SIZE);
            xmlSecBufferFinalize(&buf);
            return(-1);
        }

        /* xmlNodeGetContent returns NULL only on allocation failure
         * (an empty element yields an empty string) */
        aadContent = xmlNodeGetContent(cur);
        if(aadContent == NULL) {
            xmlSecError(XMLSEC_ERRORS_HERE, NULL, "xmlNodeGetContent",
                        XMLSEC_ERRORS_R_MALLOC_FAILED, NULL);
            xmlSecBufferFinalize(&buf);
            return(-1);
        }

        aadContentLen = xmlStrlen(aadContent);
        if((xmlSecSize)aadContentLen > XMLSEC_CHACHA20_POLY1305_AAD_MAX_SIZE) {
            /* entity references (only present in the tree if the caller
             * disables XML_PARSE_NOENT) can grow the content beyond the
             * pre-check above */
            xmlSecInvalidSizeMoreThanError("AAD content length", (xmlSecSize)aadContentLen,
                XMLSEC_CHACHA20_POLY1305_AAD_MAX_SIZE, NULL);
            xmlFree(aadContent);
            xmlSecBufferFinalize(&buf);
            return(-1);
        }
        if(aadContentLen > 0) {
            ret = xmlSecBufferSetData(aad, aadContent, (xmlSecSize)aadContentLen);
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

    /* add nonce node if needed */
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
    xmlSecSize contentLen;
    xmlSecSize maxEncodedLen;
    xmlNodePtr cur;
    int ret;
    int oaepParamsPresent = 0;

    xmlSecAssert2(oaepParams != NULL, -1);
    xmlSecAssert2(xmlSecBufferGetSize(&(oaepParams->oaepParams)) == 0, -1);
    xmlSecAssert2(oaepParams->digestAlgorithm == NULL, -1);
    xmlSecAssert2(oaepParams->mgf1DigestAlgorithm == NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    /* the max encoded (base64) content length that can decode to at most
     * XMLSEC_RSA_OAEP_PARAMS_MAX_SIZE bytes; checked before the base64 decode
     * to bound the allocation performed on untrusted content (the decoded
     * size is additionally checked after the decode) */
    maxEncodedLen = xmlSecTransformBase64MaxEncodedLength(XMLSEC_RSA_OAEP_PARAMS_MAX_SIZE);

    /* the optional OAEPparams, MGF and DigestMethod elements are accepted
     * in any order; each of them is allowed at most once */
    cur = xmlSecGetNextElementNode(node->children);
    while(cur != NULL) {
        if(xmlSecCheckNodeName(cur, xmlSecNodeRsaOAEPparams, xmlSecEncNs)) {
            if(oaepParamsPresent != 0) {
                xmlSecNodeAlreadyPresentError(node, xmlSecNodeRsaOAEPparams, NULL);
                return(-1);
            }
            contentLen = xmlSecTransformGetNodeContentLength(cur);
            if(contentLen > maxEncodedLen) {
                xmlSecInvalidNodeContentError3(cur, NULL,
                    "OAEPparams content length=" XMLSEC_SIZE_FMT " exceeds max allowed content length=" XMLSEC_SIZE_FMT,
                    contentLen, maxEncodedLen);
                return(-1);
            }
            ret = xmlSecBufferBase64NodeContentRead(&(oaepParams->oaepParams), cur);
            if(ret < 0) {
                xmlSecInternalError("xmlSecBufferBase64NodeContentRead", NULL);
                return(-1);
            }
            if(xmlSecBufferGetSize(&(oaepParams->oaepParams)) > XMLSEC_RSA_OAEP_PARAMS_MAX_SIZE) {
                /* entity references (only present in the tree if the caller
                 * disables XML_PARSE_NOENT) can grow the decoded content
                 * beyond the pre-check above */
                xmlSecInvalidSizeMoreThanError("decoded OAEPparams size",
                    xmlSecBufferGetSize(&(oaepParams->oaepParams)),
                    XMLSEC_RSA_OAEP_PARAMS_MAX_SIZE, NULL);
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
            oaepParams->digestAlgorithm = xmlGetProp(cur, xmlSecAttrAlgorithm);
            if(oaepParams->digestAlgorithm == NULL) {
                xmlSecInvalidNodeAttributeError(cur, xmlSecAttrAlgorithm, NULL, "empty");
                return(-1);
            }
        } else if(xmlSecCheckNodeName(cur, xmlSecNodeRsaMGF, xmlSecEnc11Ns)) {
            if(oaepParams->mgf1DigestAlgorithm != NULL) {
                xmlSecNodeAlreadyPresentError(node, xmlSecNodeRsaMGF, NULL);
                return(-1);
            }
            oaepParams->mgf1DigestAlgorithm = xmlGetProp(cur, xmlSecAttrAlgorithm);
            if(oaepParams->mgf1DigestAlgorithm == NULL) {
                xmlSecInvalidNodeAttributeError(cur, xmlSecAttrAlgorithm, NULL, "empty");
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
#endif /* XMLSEC_NO_RSA_OAEP */
#endif /* XMLSEC_NO_RSA */

