/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_gnutls_crypto
 * @brief DEREncodedKeyValue processing for GnuTLS.
 */
#include "globals.h"

#include <gnutls/abstract.h>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/base64.h>
#include <xmlsec/errors.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/keys.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/private.h>

#include <xmlsec/gnutls/crypto.h>

#include "../cast_helpers.h"
#include "../keysdata_helpers.h"
#include "private.h"

/******************************************************************************
 *
 * <dsig11:DEREncodedKeyValue /> processing
 *
 *****************************************************************************/
static int                      xmlSecGnuTLSKeyDataDEREncodedKeyValueXmlRead(xmlSecKeyDataId id,
                                                                 xmlSecKeyPtr key,
                                                                 xmlNodePtr node,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);
static int                      xmlSecGnuTLSKeyDataDEREncodedKeyValueXmlWrite(xmlSecKeyDataId id,
                                                                 xmlSecKeyPtr key,
                                                                 xmlNodePtr node,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);



static xmlSecKeyDataKlass xmlSecGnuTLSKeyDataDEREncodedKeyValueKlass = {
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
    xmlSecGnuTLSKeyDataDEREncodedKeyValueXmlRead,     /* xmlSecKeyDataXmlReadMethod xmlRead; */
    xmlSecGnuTLSKeyDataDEREncodedKeyValueXmlWrite,    /* xmlSecKeyDataXmlWriteMethod xmlWrite; */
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
xmlSecGnuTLSKeyDataDEREncodedKeyValueGetKlass(void) {
    return(&xmlSecGnuTLSKeyDataDEREncodedKeyValueKlass);
}

/**
 * @brief Checks that the data consists of a single complete DER TLV
 * (tag, length and value) that consumes all input bytes.
 * @param data the pointer to the data.
 * @param dataSize the size of the data.
 * @return 1 if the data is a single complete DER TLV or 0 otherwise.
 */
static int
xmlSecGnuTLSDerSingleTlvCheck(const xmlSecByte* data, xmlSecSize dataSize) {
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
xmlSecGnuTLSKeyDataDEREncodedKeyValueXmlRead(xmlSecKeyDataId id, xmlSecKeyPtr key, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecBuffer buffer;
    const xmlSecByte * data;
    xmlSecSize dataSize;
    gnutls_datum_t datum = { NULL, 0 };
    gnutls_pubkey_t pubkey = NULL;
    xmlSecKeyDataPtr keyData = NULL;
    xmlNodePtr cur;
    int res = -1;
    int err;
    int ret;

    xmlSecAssert2(id == xmlSecGnuTLSKeyDataDEREncodedKeyValueId, -1);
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

    /* read pubkey */
    err = gnutls_pubkey_init(&pubkey);
    if(err < 0) {
        xmlSecGnuTLSError("gnutls_pubkey_init", err, xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    datum.data = (xmlSecByte*)data; /* for const */
    XMLSEC_SAFE_CAST_SIZE_TO_UINT(dataSize, datum.size, goto done, xmlSecKeyDataKlassGetName(id));

    /* check that the data is a single complete DER TLV: gnutls rejects extra
     * trailing bytes and indefinite lengths on import, but it does not enforce
     * strict DER minimal-length encoding (and accepts long-form lengths with
     * more than 4 bytes), so this check adds those requirements */
    if(xmlSecGnuTLSDerSingleTlvCheck(data, dataSize) == 0) {
        xmlSecInvalidDataError("invalid DER encoded value: expected a single complete DER TLV", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    err = gnutls_pubkey_import(pubkey, &datum, GNUTLS_X509_FMT_DER);
    if(err != GNUTLS_E_SUCCESS) {
        xmlSecGnuTLSError("gnutls_pubkey_import", err, xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* add to key */
    keyData = xmlSecGnuTLSAsymKeyDataCreate(pubkey, NULL);
    if(keyData == NULL) {
        xmlSecInternalError("xmlSecGnuTLSAsymKeyDataCreate", xmlSecKeyDataKlassGetName(id));
        goto done;
    }
    pubkey = NULL; /* owned by key data now */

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
    if(pubkey != NULL) {
        gnutls_pubkey_deinit(pubkey);
    }
    xmlSecBufferFinalize(&buffer);
    return(res);
}

static int
xmlSecGnuTLSKeyDataDEREncodedKeyValueXmlWrite(xmlSecKeyDataId id, xmlSecKeyPtr key, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    gnutls_pubkey_t pubkey;
    gnutls_datum_t datum = { NULL, 0 };
    xmlChar* content = NULL;
    int err;
    int res = -1;

    xmlSecAssert2(id == xmlSecGnuTLSKeyDataDEREncodedKeyValueId, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->mode == xmlSecKeyInfoModeWrite, -1);

    /* get pubkey */
    pubkey = xmlSecGnuTLSAsymmetricKeyGetPub(key);
    if(pubkey == NULL) {
        xmlSecInvalidDataError("key value is missing or is not a GnuTLS asymmetric key data object",
            xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* encode it */
    err = gnutls_pubkey_export2(pubkey, GNUTLS_X509_FMT_DER, &datum);
    if(err != GNUTLS_E_SUCCESS) {
        xmlSecGnuTLSError("gnutls_pubkey_export2", err, xmlSecKeyDataKlassGetName(id));
        goto done;
    }
    if((datum.data == NULL) || (datum.size <= 0)) {
        xmlSecInternalError("gnutls_pubkey_export2", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* write to XML */
    content = xmlSecBase64Encode(datum.data, datum.size, xmlSecBase64GetDefaultLineSize());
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
    if(content != NULL) {
        xmlFree(content);
    }
    if(datum.data != NULL) {
        gnutls_free(datum.data);
    }
    return(res);
}
