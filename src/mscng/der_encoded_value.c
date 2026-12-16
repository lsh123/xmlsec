/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2018-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_mscng_crypto
 * @brief DEREncodedKeyValue processing for MSCng.
 */
#include "globals.h"

#include <xmlsec/xmlsec.h>
#include <xmlsec/base64.h>
#include <xmlsec/errors.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/keys.h>
#include <xmlsec/private.h>
#include <xmlsec/xmltree.h>

#include <xmlsec/mscng/crypto.h>


#include "../keysdata_helpers.h"
#include "private.h"


/******************************************************************************
 *
 * <dsig11:DEREncodedKeyValue /> processing
 *
 *****************************************************************************/
static int                      xmlSecMSCngKeyDataDEREncodedKeyValueXmlRead(xmlSecKeyDataId id,
    xmlSecKeyPtr key,
    xmlNodePtr node,
    xmlSecKeyInfoCtxPtr keyInfoCtx);
static int                      xmlSecMSCngKeyDataDEREncodedKeyValueXmlWrite(xmlSecKeyDataId id,
    xmlSecKeyPtr key,
    xmlNodePtr node,
    xmlSecKeyInfoCtxPtr keyInfoCtx);


static xmlSecKeyDataKlass xmlSecMSCngKeyDataDEREncodedKeyValueKlass = {
    sizeof(xmlSecKeyDataKlass),
    sizeof(xmlSecKeyData),

    /* data */
    xmlSecNameDEREncodedKeyValue,
    xmlSecKeyDataUsageKeyInfoNode | xmlSecKeyDataUsageRetrievalMethodNodeXml, /* xmlSecKeyDataUsage usage; */
    xmlSecHrefDEREncodedKeyValue,               /* const xmlChar* href; */
    xmlSecNodeDEREncodedKeyValue,               /* const xmlChar* dataNodeName; */
    xmlSecDSig11Ns,                             /* const xmlChar* dataNodeNs; */

    /* constructors/destructor */
    NULL,                                       /* xmlSecKeyDataInitMethod initialize; */
    NULL,                                       /* xmlSecKeyDataDuplicateMethod duplicate; */
    NULL,                                       /* xmlSecKeyDataFinalizeMethod finalize; */
    NULL,                                       /* xmlSecKeyDataGenerateMethod generate; */

    /* get info */
    NULL,                                       /* xmlSecKeyDataGetTypeMethod getType; */
    NULL,                                       /* xmlSecKeyDataGetSizeMethod getSize; */
    NULL,                                       /* DEPRECATED xmlSecKeyDataGetIdentifier getIdentifier; */

    /* read/write */
    xmlSecMSCngKeyDataDEREncodedKeyValueXmlRead,     /* xmlSecKeyDataXmlReadMethod xmlRead; */
    xmlSecMSCngKeyDataDEREncodedKeyValueXmlWrite,    /* xmlSecKeyDataXmlWriteMethod xmlWrite; */
    NULL,                                       /* xmlSecKeyDataBinReadMethod binRead; */
    NULL,                                       /* xmlSecKeyDataBinWriteMethod binWrite; */

    /* debug */
    NULL,                                       /* xmlSecKeyDataDebugDumpMethod debugDump; */
    NULL,                                       /* xmlSecKeyDataDebugDumpMethod debugXmlDump; */

    /* reserved for the future */
    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

/**
 * The public key algorithm and value are DER-encoded in accordance with the value that would be used
 * in the Subject Public Key Info field of an X.509 certificate, per section 4.1.2.7 of [RFC5280].
 * The DER-encoded value is then base64-encoded.
 *
 * https://www.w3.org/TR/xmldsig-core1/#sec-DEREncodedKeyValue
 *
 * @code{.xml}
 *      <!-- targetNamespace="http://www.w3.org/2009/xmldsig11#" -->
 *      <element name="DEREncodedKeyValue" type="dsig11:DEREncodedKeyValueType" />
 *      <complexType name="DEREncodedKeyValueType">
 *          <simpleContent>
 *              <extension base="base64Binary">
 *                  <attribute name=&quot;Id&quot; type="ID" use="optional"/>
 *              </extension>
 *          </simpleContent>
 *      </complexType>
 * @endcode
 *
 * @return the &lt;dsig11:DEREncodedKeyValue/&gt; element processing key data klass.
 */
xmlSecKeyDataId
xmlSecMSCngKeyDataDEREncodedKeyValueGetKlass(void) {
    return(&xmlSecMSCngKeyDataDEREncodedKeyValueKlass);
}

/* Read the top-level DER TLV (a SEQUENCE) starting at @p p (bounded by @p end).
 * Returns a pointer just past the end of the TLV, or NULL on error. */
static const xmlSecByte*
xmlSecMSCngDerReadTopLevelTlv(const xmlSecByte* p, const xmlSecByte* end) {
    DWORD len;

    if(p >= end || *p != 0x30 /* SEQUENCE */) {
        return(NULL);
    }
    p++;
    if(p >= end) {
        return(NULL);
    }
    if(*p & 0x80) {
        BYTE nBytes = (*p) & 0x7F;
        p++;
        if(nBytes == 0 || nBytes > 4 || p + nBytes > end) {
            return(NULL);
        }
        /* strict DER requires minimal length encoding: the first length
         * byte must be non-zero, and the long form is only used when the
         * length does not fit in a single byte */
        if((*p == 0x00) || (nBytes == 1 && (*p < 0x80))) {
            return(NULL);
        }
        len = 0;
        while(nBytes-- > 0) {
            len = (len << 8) | (*p++);
        }
    } else {
        len = *p++;
    }
    if(len > (size_t)(end - p)) {
        return(NULL);
    }
    return(p + len);
}

static int
xmlSecMSCngKeyDataDEREncodedKeyValueXmlRead(xmlSecKeyDataId id, xmlSecKeyPtr key, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecBuffer buffer;
    const xmlSecByte* data;
    xmlSecSize dataSize;
    const xmlSecByte* tlvEnd;
    xmlSecKeyDataPtr keyData = NULL;
    xmlNodePtr cur;
    int res = -1;
    int ret;

    xmlSecAssert2(id == xmlSecMSCngKeyDataDEREncodedKeyValueId, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(node->doc != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->mode == xmlSecKeyInfoModeRead, -1);

    /* optimization (see xmlSecKeyCheckAndSetValue): the key value may already be set by
     * an earlier element in the same <ds:KeyInfo>; skip this element in that case
     */
    if(xmlSecKeyGetValue(key) != NULL) {
        return(0);
    }

    ret = xmlSecBufferInitialize(&buffer, XMLSEC_KEYDATA_DER_ENCODED_VALUE_DEFAULT_BUFFER_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize", xmlSecKeyDataKlassGetName(id));
        return(-1);
    }

    /* no children are expected */
    cur = xmlSecGetNextElementNode(node->children);
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* read base64 node content */
    ret = xmlSecBufferBase64NodeContentRead(&buffer, node);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferBase64NodeContentRead", xmlSecKeyDataKlassGetName(id));
        goto done;
    }
    data = xmlSecBufferGetData(&buffer);
    dataSize = xmlSecBufferGetSize(&buffer);
    if((data == NULL) || (dataSize == 0)) {
        /* this is not an error if we are reading a doc to be encrypted or signed */
        res = 0;
        goto done;
    }

    /* strictly validate the top-level TLV boundary and the absence of trailing
     * bytes before invoking the lenient CAPI decode, so that malformed input is
     * rejected before CryptDecodeObjectEx (BER-tolerant) sees it. The inner
     * content is then decoded by CAPI's CryptDecodeObjectEx (a standard,
     * well-tested component); any leniency in the inner encoding has no
     * practical security impact because the resulting key is still valid.
     * See https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptdecodeobjectex */
    tlvEnd = xmlSecMSCngDerReadTopLevelTlv(data, data + dataSize);
    if(tlvEnd == NULL) {
        xmlSecInvalidDataError("invalid DER encoded value: expected a single complete DER SEQUENCE TLV", xmlSecKeyDataKlassGetName(id));
        goto done;
    }
    if(tlvEnd != data + dataSize) {
        xmlSecInvalidSizeDataError("Remaining bytes", (xmlSecSize)(data + dataSize - tlvEnd), "0 bytes", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* read key from DER (SPKI public key) */
    keyData = xmlSecMSCngAppKeyReadPubKeyFromDer(data, dataSize);
    if(keyData == NULL) {
        xmlSecInternalError("xmlSecMSCngAppKeyReadPubKeyFromDer", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* set the key value only if it matches the key requirements */
    ret = xmlSecKeyCheckAndSetValue(key, keyData, &(keyInfoCtx->keyReq));
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyCheckAndSetValue", xmlSecKeyDataKlassGetName(id));
        goto done;
    }
    keyData = NULL; /* ownership transferred to the key */

    /* success! */
    res = 0;

done:
    if(keyData != NULL) {
        xmlSecKeyDataDestroy(keyData);
    }
    xmlSecBufferFinalize(&buffer);
    return(res);
}


static int
xmlSecMSCngKeyDataDEREncodedKeyValueXmlWrite(xmlSecKeyDataId id, xmlSecKeyPtr key, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecKeyDataPtr keyData;
    LPVOID keyDer = NULL;
    DWORD keyDerLen = 0;
    xmlChar* content = NULL;
    int res = -1;
    int ret;

    xmlSecAssert2(id == xmlSecMSCngKeyDataDEREncodedKeyValueId, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->mode == xmlSecKeyInfoModeWrite, -1);

    /* get pubkey */
    keyData = xmlSecKeyGetValue(key);
    if(keyData == NULL) {
        xmlSecInvalidDataError("key value is missing",
                               xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* build DER encoded subject public key info */
    ret = xmlSecMSCngCreateDerForBCryptPubkey(keyData, &keyDer, &keyDerLen);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngCreateDerForBCryptPubkey", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* write to XML */
    content = xmlSecBase64Encode(keyDer, keyDerLen, xmlSecBase64GetDefaultLineSize());
    if(content == NULL) {
        xmlSecInternalError("xmlSecBase64Encode", xmlSecKeyDataKlassGetName(id));
        goto done;
    }
#if LIBXML_VERSION >= 21300
    if(xmlNodeAddContent(node, content) < 0) {
        xmlSecXmlError("xmlNodeAddContent", xmlSecNodeGetName(node));
        goto done;
    }
#else /* LIBXML_VERSION >= 21300 */
    /* libxml2 < 2.13.0: xmlNodeAddContent() returns void and cannot report errors */
    xmlNodeAddContent(node, content);
#endif /* LIBXML_VERSION >= 21300 */

    /* success */
    res = 0;

done:
    if(keyDer != NULL) {
        LocalFree(keyDer);
    }
    if(content != NULL) {
        xmlFree(content);
    }
    return(res);
}