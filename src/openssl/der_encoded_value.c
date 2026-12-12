/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_openssl_crypto
 * @brief DEREncodedKeyValue processing for OpenSSL.
 */
#include "globals.h"

#include <xmlsec/xmlsec.h>
#include <xmlsec/base64.h>
#include <xmlsec/keys.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/errors.h>
#include <xmlsec/private.h>
#include <xmlsec/xmltree.h>

#include <xmlsec/openssl/crypto.h>
#include <xmlsec/openssl/evp.h>

#include "openssl_compat.h"

#include <openssl/evp.h>
#include <openssl/x509.h>

#include "../cast_helpers.h"
#include "../keysdata_helpers.h"
#include "private.h"


/******************************************************************************
 *
 * <dsig11:DEREncodedKeyValue /> processing
 *
 *****************************************************************************/
static int                      xmlSecOpenSSLKeyDataDEREncodedKeyValueXmlRead(xmlSecKeyDataId id,
                                                                 xmlSecKeyPtr key,
                                                                 xmlNodePtr node,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);
static int                      xmlSecOpenSSLKeyDataDEREncodedKeyValueXmlWrite(xmlSecKeyDataId id,
                                                                 xmlSecKeyPtr key,
                                                                 xmlNodePtr node,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);



static xmlSecKeyDataKlass xmlSecOpenSSLKeyDataDEREncodedKeyValueKlass = {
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
    xmlSecOpenSSLKeyDataDEREncodedKeyValueXmlRead,     /* xmlSecKeyDataXmlReadMethod xmlRead; */
    xmlSecOpenSSLKeyDataDEREncodedKeyValueXmlWrite,    /* xmlSecKeyDataXmlWriteMethod xmlWrite; */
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
xmlSecOpenSSLKeyDataDEREncodedKeyValueGetKlass(void) {
    return(&xmlSecOpenSSLKeyDataDEREncodedKeyValueKlass);
}

/**
 * @brief Checks that the data consists of a single complete DER TLV
 * (tag, length and value) that consumes all input bytes.
 * @param data the pointer to the data.
 * @param dataSize the size of the data.
 * @return 1 if the data is a single complete DER TLV or 0 otherwise.
 */
static int
xmlSecOpenSSLDerSingleTlvCheck(const xmlSecByte* data, xmlSecSize dataSize) {
    xmlSecSize pos = 0;
    xmlSecSize length = 0;
    xmlSecSize numLenBytes;
    xmlSecSize ii;

    xmlSecAssert2(data != NULL, 0);

    /* tag: at least one tag byte and at least one length byte are required */
    if(dataSize < 2) {
        return(0);
    }
    pos = 1; /* skip the first tag byte */
    /* a multi-byte tag number uses continuation bytes with the high bit set */
    if((data[0] & 0x1F) == 0x1F) {
        while((pos < dataSize) && (data[pos] & 0x80)) {
            pos++;
        }
        if(pos >= dataSize) {
            /* no length field follows the tag continuation */
            return(0);
        }
        pos++; /* skip the last tag byte (the first byte with the high bit clear) */
        if(pos >= dataSize) {
            /* no length field follows the tag */
            return(0);
        }
    }

    /* length */
    if(data[pos] < 0x80) {
        length = data[pos];
        pos += 1;
    } else if(data[pos] == 0x80) {
        /* indefinite length is not allowed in DER */
        return(0);
    } else {
        /* DER technically allows lengths of arbitrary size, but we limit to 4 bytes
         * since this is sufficient for all real key / certificate sizes */
        numLenBytes = data[pos] & 0x7F;
        if((numLenBytes > 4) || ((pos + numLenBytes + 1) > dataSize)) {
            return(0);
        }
        /* strict DER requires minimal length encoding: the first length
         * byte must be non-zero, and the long form is only used when the
         * length does not fit in a single byte */
        if((data[pos + 1] == 0) || ((numLenBytes == 1) && (data[pos + 1] < 0x80))) {
            return(0);
        }
        for(ii = 0; ii < numLenBytes; ++ii) {
            length = (length << 8) | data[pos + 1 + ii];
        }
        pos += 1 + numLenBytes;
    }

    /* value: must consume the rest of the data exactly */
    if((length > dataSize) || ((pos + length) != dataSize)) {
        return(0);
    }

    return(1);
}

static int
xmlSecOpenSSLKeyDataDEREncodedKeyValueXmlRead(xmlSecKeyDataId id, xmlSecKeyPtr key, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecBuffer buffer;
    const xmlSecByte * data;
    xmlSecSize dataSize;
    long dataLen;
    EVP_PKEY * pKey = NULL;
    xmlSecKeyDataPtr keyData = NULL;
    xmlNodePtr cur;
    ptrdiff_t consumed;
    xmlSecSize consumedSize;
    int res = -1;
    int ret;

    xmlSecAssert2(id == xmlSecOpenSSLKeyDataDEREncodedKeyValueId, -1);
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
    if((data == NULL) || (dataSize <= 0)) {
        /* this is not an error if we are reading a doc to be encrypted or signed */
        res = 0;
        goto done;
    }

    /*
     * OpenSSL's d2i_PUBKEY()/d2i_PUBKEY_ex() machinery is BER-tolerant: it
     * accepts indefinite-length and non-minimally length-encoded top-level
     * SEQUENCES. The xmldsig11 spec requires strict DER, so validate the
     * top-level TLV explicitly before parsing, consistent with the GnuTLS
     * and MSCng back-ends.
     */
    if(xmlSecOpenSSLDerSingleTlvCheck(data, dataSize) == 0) {
        xmlSecInvalidDataError("invalid DER encoded value: expected a single complete DER TLV", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* read pkey */
    XMLSEC_SAFE_CAST_SIZE_TO_LONG(dataSize, dataLen, goto done, xmlSecKeyDataKlassGetName(id));

#if !defined(XMLSEC_OPENSSL_API_111)
    pKey = d2i_PUBKEY_ex(NULL, &data, dataLen, xmlSecOpenSSLGetLibCtx(), NULL);
    if(pKey == NULL) {
        xmlSecOpenSSLError2("d2i_PUBKEY_ex", xmlSecKeyDataKlassGetName(id),
            "size=" XMLSEC_SIZE_FMT, dataSize);
        goto done;
    }
#else /* !defined(XMLSEC_OPENSSL_API_111) */
    pKey = d2i_PUBKEY(NULL, &data, dataLen);
    if(pKey == NULL) {
        xmlSecOpenSSLError2("d2i_PUBKEY", xmlSecKeyDataKlassGetName(id),
            "size=" XMLSEC_SIZE_FMT, dataSize);
        goto done;
    }
#endif /* !defined(XMLSEC_OPENSSL_API_111) */

    /* check that no bytes remain */
    consumed = data - (xmlSecBufferGetData(&buffer));
    XMLSEC_SAFE_CAST_PTRDIFF_TO_SIZE(consumed, consumedSize, goto done, xmlSecKeyDataKlassGetName(id));
    if(consumedSize < dataSize) {
        xmlSecInvalidSizeDataError("Remaining bytes", (dataSize - consumedSize), "0 bytes", xmlSecKeyDataKlassGetName(id));
        goto done;
    }
    if(consumedSize > dataSize) {
        /*
         * over-consumption is not expected: d2i_PUBKEY() and d2i_PUBKEY_ex()
         * never advance the input pointer past the end of the buffer
         */
        xmlSecInvalidSizeDataError("Consumed bytes", (consumedSize - dataSize), "0 bytes", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* add to key */
    keyData = xmlSecOpenSSLEvpKeyAdopt(pKey);
    if(keyData == NULL) {
        xmlSecInternalError("xmlSecOpenSSLEvpKeyAdopt", xmlSecKeyDataKlassGetName(id));
        goto done;
    }
    pKey = NULL; /* owned by key data now */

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
    if(pKey != NULL) {
        EVP_PKEY_free(pKey);
    }
    xmlSecBufferFinalize(&buffer);
    return(res);
}

static int
xmlSecOpenSSLKeyDataDEREncodedKeyValueXmlWrite(xmlSecKeyDataId id, xmlSecKeyPtr key, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    EVP_PKEY * pKey;
    xmlSecByte * data = NULL;
    xmlSecSize dataSize = 0;
    xmlChar* content = NULL;
    int ret;
    int res = -1;

    xmlSecAssert2(id == xmlSecOpenSSLKeyDataDEREncodedKeyValueId, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->mode == xmlSecKeyInfoModeWrite, -1);

    /* get EVP_PKEY */
    pKey = xmlSecOpenSSLKeyGetEvp(key);
    if(pKey == NULL) {
        xmlSecInvalidDataError("key value is missing or is not an OpenSSL EVP key data object",
                               xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* encode pubkey */
    ret = i2d_PUBKEY(pKey, &data);
    if((ret <= 0) || (data == NULL)) {
        xmlSecOpenSSLError("i2d_PUBKEY", xmlSecKeyDataKlassGetName(id));
        goto done;
    }
    XMLSEC_SAFE_CAST_INT_TO_SIZE(ret, dataSize, goto done, xmlSecKeyDataKlassGetName(id));

    /* write to XML */
    content = xmlSecBase64Encode(data, dataSize, xmlSecBase64GetDefaultLineSize());
    if(content == NULL) {
        xmlSecInternalError("xmlSecBase64Encode", xmlSecKeyDataKlassGetName(id));
        goto done;
    }
#if LIBXML_VERSION >= 21300
    ret = xmlNodeAddContent(node, content);
    if(ret < 0) {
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
    if(content != NULL) {
        xmlFree(content);
    }
    if(data != NULL) {
        OPENSSL_free(data);
    }
    return(res);
}
