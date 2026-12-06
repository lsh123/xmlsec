/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief Helper functions for key data implementations.
 */

#include "globals.h"

#include <string.h>

#include <libxml/tree.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/buffer.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/keys.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/base64.h>
#include <xmlsec/membuf.h>
#include <xmlsec/strings.h>
#include <xmlsec/errors.h>
#include <xmlsec/private.h>

#include "cast_helpers.h"
#include "keysdata_helpers.h"

void
xmlSecKeyDataDebugDumpImpl(xmlSecKeyDataPtr data, FILE* output) {
    xmlSecAssert(xmlSecKeyDataIsValid(data));
    xmlSecAssert(data->id->name != NULL);
    xmlSecAssert(output != NULL);

    fprintf(output, "=== %s key: size = " XMLSEC_SIZE_FMT "\n",
        data->id->name, xmlSecKeyDataGetSize(data));
}

void
xmlSecKeyDataDebugXmlDumpImpl(xmlSecKeyDataPtr data, FILE* output) {
    xmlSecAssert(xmlSecKeyDataIsValid(data));
    xmlSecAssert(data->id->name != NULL);
    xmlSecAssert(output != NULL);

    if(data->id->dataNodeName != NULL) {
        fprintf(output, "<%s size=\"" XMLSEC_SIZE_FMT "\"/>\n",
            data->id->dataNodeName, xmlSecKeyDataGetSize(data));
    } else {
        /* the klass has no dedicated data node name (e.g. the internal
         * KAM and KEM key data klasses); use the klass name as-is */
        fprintf(output, "<%s size=\"" XMLSEC_SIZE_FMT "\"/>\n",
            data->id->name, xmlSecKeyDataGetSize(data));
    }
}

/******************************************************************************
 *
 * xmlSecKeyDataBinary methods
 *
 *****************************************************************************/

/**
 * @brief Initializes binary key data.
 * @param data the pointer to binary key data.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecKeyDataBinaryValueInitialize(xmlSecKeyDataPtr data) {
    xmlSecBufferPtr buffer;
    int ret;

    xmlSecAssert2(xmlSecKeyDataIsValid(data), -1);
    xmlSecAssert2(xmlSecKeyDataCheckSize(data, xmlSecKeyDataBinarySize), -1);

    /* initialize buffer */
    buffer = xmlSecKeyDataBinaryValueGetBuffer(data);
    xmlSecAssert2(buffer != NULL, -1);

    ret = xmlSecBufferInitialize(buffer, 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize",
                            xmlSecKeyDataGetName(data));
        return(-1);
    }
    xmlSecBufferMakeSecure(buffer);

    return(0);
}

/**
 * @brief Copies binary key data from @p src to @p dst.
 * @param dst the pointer to destination binary key data.
 * @param src the pointer to source binary key data.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecKeyDataBinaryValueDuplicate(xmlSecKeyDataPtr dst, xmlSecKeyDataPtr src) {
    xmlSecBufferPtr buffer;
    int ret;

    xmlSecAssert2(xmlSecKeyDataIsValid(dst), -1);
    xmlSecAssert2(xmlSecKeyDataCheckSize(dst, xmlSecKeyDataBinarySize), -1);
    xmlSecAssert2(xmlSecKeyDataIsValid(src), -1);
    xmlSecAssert2(xmlSecKeyDataCheckSize(src, xmlSecKeyDataBinarySize), -1);
    xmlSecAssert2(src != dst, -1);

    buffer = xmlSecKeyDataBinaryValueGetBuffer(src);
    xmlSecAssert2(buffer != NULL, -1);

    /* copy data */
    ret = xmlSecKeyDataBinaryValueSetBuffer(
        dst,
        xmlSecBufferGetData(buffer),
        xmlSecBufferGetSize(buffer)
    );
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyDataBinaryValueSetBuffer",
                            xmlSecKeyDataGetName(dst));
        return(-1);
    }

    /* done */
    return(0);
}

/**
 * @brief Cleans up binary key data.
 * @param data the pointer to binary key data.
 */
void
xmlSecKeyDataBinaryValueFinalize(xmlSecKeyDataPtr data) {
    xmlSecBufferPtr buffer;

    xmlSecAssert(xmlSecKeyDataIsValid(data));
    xmlSecAssert(xmlSecKeyDataCheckSize(data, xmlSecKeyDataBinarySize));

    /* finalize buffer */
    buffer = xmlSecKeyDataBinaryValueGetBuffer(data);
    xmlSecAssert(buffer != NULL);

    xmlSecBufferFinalize(buffer);
}

/**
 * @brief Reads binary key data from an XML node (base64 decoded).
 * @details Reads binary key data from @p node to the key by base64 decoding the @p node content.
 * @param id the data klass.
 * @param key the pointer to the destination key.
 * @param node the pointer to an XML node.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecKeyDataBinaryValueXmlRead(
    xmlSecKeyDataId id,
    xmlSecKeyPtr key,
    xmlNodePtr node,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlChar* str = NULL;
    xmlSecKeyDataPtr data = NULL;
    xmlSecSize decodedSize;
    xmlSecSize strSize = 0;
    int ret;
    int res = -1;

    xmlSecAssert2(id != xmlSecKeyDataIdUnknown, -1);
    xmlSecAssert2(key != NULL, -1);
    if(xmlSecKeyGetValue(key) != NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_KEY_DATA, xmlSecKeyDataKlassGetName(id),
            "key already has a value");
        goto done;
    }
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    str = xmlSecGetNodeContentAndTrim(node);
    if(str == NULL) {
        xmlSecInternalError("xmlSecGetNodeContentAndTrim", xmlSecKeyDataKlassGetName(id));
        goto done;
    }
    strSize = xmlSecStrlen(str);
    if(strSize == 0) {
        xmlSecInvalidNodeContentError(node, xmlSecKeyDataKlassGetName(id), "empty");
        goto done;
    }

    /* usual trick: decode into the same buffer */
    decodedSize = 0;
    ret = xmlSecBase64DecodeInPlace(str, &decodedSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBase64DecodeInPlace", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    data = xmlSecKeyDataCreate(id);
    if(data == NULL) {
        xmlSecInternalError("xmlSecKeyDataCreate", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    ret = xmlSecKeyDataBinaryValueSetBuffer(data, (xmlSecByte*)str, decodedSize);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecKeyDataBinaryValueSetBuffer",
            xmlSecKeyDataKlassGetName(id),
            "size=" XMLSEC_SIZE_FMT, decodedSize);
        goto done;
    }

    /* check if the key value matches the key requirements. */
    if(xmlSecKeyReqMatchKeyValue(&(keyInfoCtx->keyReq), data) != 1) {
        xmlSecInternalError("xmlSecKeyReqMatchKeyValue", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    ret = xmlSecKeySetValue(key, data);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeySetValue", xmlSecKeyDataKlassGetName(id));
        goto done;
    }
    data = NULL; /* data is owned by key */

    /* success */
    res = 0;

done:
    if(data != NULL) {
        xmlSecKeyDataDestroy(data);
    }
    if(str != NULL) {
        /* the buffer holds the key material: the base64-encoded value before
         * the in-place decode, the fully decoded key on success, and
         * (partially) decoded bytes on a decode failure; cleanse it before
         * freeing */
        if(strSize > 0) {
            xmlSecMemCleanse(str, strSize);
        }
        xmlFree(str);
    }
    return(res);
}

/**
 * @brief Base64 encodes key data and writes to an XML node.
 * @details Base64 encodes binary key data of klass @p id from the @p key and
 * sets it as the @p node content.
 * @param id the data klass.
 * @param key the pointer to source key.
 * @param node the pointer to an XML node.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 *
 * @return 0 on success or a negative value otherwise (on failure, the state of
 * the XML node is undefined).
 */
int
xmlSecKeyDataBinaryValueXmlWrite(
    xmlSecKeyDataId id,
    xmlSecKeyPtr key,
    xmlNodePtr node,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlSecBufferPtr buffer;
    xmlSecKeyDataPtr value;
    xmlChar* str;

    xmlSecAssert2(id != xmlSecKeyDataIdUnknown, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    if((xmlSecKeyDataTypeSymmetric & keyInfoCtx->keyReq.keyType) == 0) {
        /* we can have only a symmetric key */
        return(0);
    }

    value = xmlSecKeyGetValue(key);
    if(value == NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_KEY_DATA,
            xmlSecKeyDataKlassGetName(id), "key has no value");
        return(-1);
    }
    xmlSecAssert2(xmlSecKeyDataIsValid(value), -1);
    if(!xmlSecKeyDataCheckId(value, id)) {
        xmlSecInvalidTypeError("key value is not of the expected binary key data type",
                               xmlSecKeyDataKlassGetName(id));
        return(-1);
    }

    buffer = xmlSecKeyDataBinaryValueGetBuffer(value);
    xmlSecAssert2(buffer != NULL, -1);

    if(xmlSecBufferGetSize(buffer) == 0) {
        xmlSecInvalidZeroKeyDataSizeError(xmlSecKeyDataKlassGetName(id));
        return(-1);
    }

    str = xmlSecBase64Encode(xmlSecBufferGetData(buffer),
                             xmlSecBufferGetSize(buffer),
                             keyInfoCtx->base64LineSize);
    if(str == NULL) {
        xmlSecInternalError("xmlSecBase64Encode",
                            xmlSecKeyDataKlassGetName(id));
        return(-1);
    }
#if LIBXML_VERSION >= 21300
    if(xmlNodeSetContent(node, str) < 0) {
        xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(node));
        xmlFree(str);
        return(-1);
    }
#else /* LIBXML_VERSION >= 21300 */
    /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
    xmlNodeSetContent(node, str);
#endif /* LIBXML_VERSION >= 21300 */
    xmlFree(str);
    return(0);
}

/**
 * @brief Reads binary key data from a binary buffer into a key.
 * @details Reads binary key data of the klass @p id from @p buf to the @p key.
 * @param id the data klass.
 * @param key the pointer to the destination key.
 * @param buf the source binary buffer.
 * @param bufSize the source binary buffer size.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecKeyDataBinaryValueBinRead(
    xmlSecKeyDataId id,
    xmlSecKeyPtr key,
    const xmlSecByte* buf,
    xmlSecSize bufSize,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlSecKeyDataPtr data;
    int ret;

    xmlSecAssert2(id != xmlSecKeyDataIdUnknown, -1);
    xmlSecAssert2(key != NULL, -1);
    if(xmlSecKeyGetValue(key) != NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_KEY_DATA, xmlSecKeyDataKlassGetName(id),
            "key already has a value");
        return(-1);
    }
    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(bufSize > 0, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    data = xmlSecKeyDataCreate(id);
    if(data == NULL) {
        xmlSecInternalError("xmlSecKeyDataCreate", xmlSecKeyDataKlassGetName(id));
        return(-1);
    }

    ret = xmlSecKeyDataBinaryValueSetBuffer(data, buf, bufSize);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecKeyDataBinaryValueSetBuffer", xmlSecKeyDataKlassGetName(id),
            "size=" XMLSEC_SIZE_FMT, bufSize);
        xmlSecKeyDataDestroy(data);
        return(-1);
    }

    /* check if the key value matches the key requirements. */
    if(xmlSecKeyReqMatchKeyValue(&(keyInfoCtx->keyReq), data) != 1) {
        xmlSecInternalError("xmlSecKeyReqMatchKeyValue", xmlSecKeyDataKlassGetName(id));
        xmlSecKeyDataDestroy(data);
        return(-1);
    }

    ret = xmlSecKeySetValue(key, data);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeySetValue", xmlSecKeyDataKlassGetName(id));
        xmlSecKeyDataDestroy(data);
        return(-1);
    }

    return(0);
}

/**
 * @brief Writes binary key data from a key into a binary buffer.
 * @details Writes binary key data of klass @p id from the @p key to a
 * newly allocated buffer, returned through @p buf. If the key data is
 * empty then the call succeeds with @p buf set to NULL and @p bufSize
 * set to 0. If @p keyInfoCtx selects no symmetric key (see
 * #xmlSecKeyDataTypeSymmetric) then the call succeeds without writing
 * anything and leaves both @p buf and @p bufSize unchanged, so the caller
 * must initialize them.
 * @param id the data klass.
 * @param key the pointer to source key.
 * @param buf the pointer to the output buffer pointer (newly allocated
 * by the function, must be freed by the caller with xmlFree()).
 * @param bufSize the pointer to the output buffer size.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecKeyDataBinaryValueBinWrite(xmlSecKeyDataId id, xmlSecKeyPtr key,
                                xmlSecByte** buf, xmlSecSize* bufSize,
                                xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecKeyDataPtr value;
    xmlSecBufferPtr buffer;

    xmlSecAssert2(id != xmlSecKeyDataIdUnknown, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(bufSize != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    if((xmlSecKeyDataTypeSymmetric & keyInfoCtx->keyReq.keyType) == 0) {
        /* we can have only a symmetric key */
        return(0);
    }

    value = xmlSecKeyGetValue(key);
    if(value == NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_KEY_DATA,
            xmlSecKeyDataKlassGetName(id), "key has no value");
        return(-1);
    }
    xmlSecAssert2(xmlSecKeyDataIsValid(value), -1);
    if(!xmlSecKeyDataCheckId(value, id)) {
        xmlSecInvalidTypeError("key value is not of the expected binary key data type",
                               xmlSecKeyDataKlassGetName(id));
        return(-1);
    }

    buffer = xmlSecKeyDataBinaryValueGetBuffer(value);
    xmlSecAssert2(buffer != NULL, -1);

    (*bufSize) = xmlSecBufferGetSize(buffer);
    if((*bufSize) == 0) {
        /* nothing to write; avoid xmlMalloc(0) which may return NULL */
        (*buf) = NULL;
        return(0);
    }
    (*buf) = (xmlSecByte*) xmlMalloc((*bufSize));
    if((*buf) == NULL) {
        xmlSecMallocError((*bufSize),
                          xmlSecKeyDataKlassGetName(id));
        return(-1);
    }
    memcpy((*buf), xmlSecBufferGetData(buffer), (*bufSize));
    return(0);
}

/**
 * @brief Prints binary key data debug information.
 * @details Prints binary key data debug information to @p output.
 * @param data the pointer to binary key data.
 * @param output the pointer to output FILE.
 */
void
xmlSecKeyDataBinaryValueDebugDump(xmlSecKeyDataPtr data, FILE* output) {
    xmlSecAssert(xmlSecKeyDataIsValid(data));
    xmlSecAssert(xmlSecKeyDataCheckSize(data, xmlSecKeyDataBinarySize));
    xmlSecAssert(output != NULL);

    /* print only size, everything else is sensitive */
    fprintf(output, "=== %s: size=" XMLSEC_SIZE_FMT "\n",
        (data->id->dataNodeName != NULL) ? xmlSecErrorsSafeString(data->id->dataNodeName) : xmlSecErrorsSafeString(data->id->name),
        xmlSecKeyDataGetSize(data));
}

/**
 * @brief Prints binary key data debug information in XML format.
 * @details Prints binary key data debug information to @p output in XML format.
 * @param data the pointer to binary key data.
 * @param output the pointer to output FILE.
 */
void
xmlSecKeyDataBinaryValueDebugXmlDump(xmlSecKeyDataPtr data, FILE* output) {
    xmlSecAssert(xmlSecKeyDataIsValid(data));
    xmlSecAssert(xmlSecKeyDataCheckSize(data, xmlSecKeyDataBinarySize));
    xmlSecAssert(output != NULL);

    /* print only size, everything else is sensitive */
    fprintf(output, "<%s size=\"" XMLSEC_SIZE_FMT "\" />\n",
        (data->id->dataNodeName != NULL) ? xmlSecErrorsSafeString(data->id->dataNodeName) : xmlSecErrorsSafeString(data->id->name),
        xmlSecKeyDataGetSize(data));
}

/**
 * @brief Gets the binary key data size.
 * @param data the pointer to binary key data.
 *
 * @return binary key data size in bits.
 */
xmlSecSize
xmlSecKeyDataBinaryValueGetSize(xmlSecKeyDataPtr data) {
    xmlSecBufferPtr buffer;
    xmlSecSize size;

    xmlSecAssert2(xmlSecKeyDataIsValid(data), 0);
    xmlSecAssert2(xmlSecKeyDataCheckSize(data, xmlSecKeyDataBinarySize), 0);

    buffer = xmlSecKeyDataBinaryValueGetBuffer(data);
    xmlSecAssert2(buffer != NULL, 0);

    size = xmlSecBufferGetSize(buffer);
    if(size > (XMLSEC_SIZE_MAX / 8)) {
        xmlSecInvalidSizeMoreThanError("size", size, (XMLSEC_SIZE_MAX / 8), NULL);
        return(0);
    }

    /* return size in bits */
    return(8 * size);
}

/**
 * @brief Gets the binary key data buffer.
 * @param data the pointer to binary key data.
 *
 * @return pointer to binary key data buffer.
 */
xmlSecBufferPtr
xmlSecKeyDataBinaryValueGetBuffer(xmlSecKeyDataPtr data) {
    xmlSecAssert2(xmlSecKeyDataIsValid(data), NULL);
    xmlSecAssert2(xmlSecKeyDataCheckSize(data, xmlSecKeyDataBinarySize), NULL);

    return(&(((xmlSecKeyDataBinary *)data)->buffer));
}

/**
 * @brief Sets the value of @p data to @p buf.
 * @param data the pointer to binary key data.
 * @param buf the pointer to binary buffer.
 * @param bufSize the binary buffer size.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecKeyDataBinaryValueSetBuffer(
    xmlSecKeyDataPtr data,
    const xmlSecByte* buf,
    xmlSecSize bufSize
) {
    xmlSecBufferPtr buffer;

    xmlSecAssert2(xmlSecKeyDataIsValid(data), -1);
    xmlSecAssert2(xmlSecKeyDataCheckSize(data, xmlSecKeyDataBinarySize), -1);
    xmlSecAssert2((buf != NULL) || (bufSize == 0), -1);

    buffer = xmlSecKeyDataBinaryValueGetBuffer(data);
    xmlSecAssert2(buffer != NULL, -1);

    return(xmlSecBufferSetData(buffer, buf, bufSize));
}

#if !defined(XMLSEC_NO_EC)
/******************************************************************************
 *
 * Helper functions to read/write EC keys
 *
 *****************************************************************************/
#define XMLSEC_KEY_DATA_EC_INIT_BUF_SIZE                               256

static int                      xmlSecKeyValueEcInitialize              (xmlSecKeyValueEcPtr data);
static void                     xmlSecKeyValueEcFinalize                (xmlSecKeyValueEcPtr data);
static int                      xmlSecKeyValueEcXmlRead                 (xmlSecKeyValueEcPtr data,
                                                                         xmlNodePtr node);
static int                      xmlSecKeyValueEcXmlWrite                (xmlSecKeyValueEcPtr data,
                                                                         xmlNodePtr node,
                                                                         int base64LineSize,
                                                                         int addLineBreaks);

/**
 * @brief EC Key data method for reading XML node.
 * @param id the data id.
 * @param key the key.
 * @param node the pointer to data's value XML node.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param readFunc the pointer to the function that converts
 *                      xmlSecKeyValueEc to xmlSecKeyData.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyDataEcXmlRead(
    xmlSecKeyDataId id,
    xmlSecKeyPtr key,
    xmlNodePtr node,
    xmlSecKeyInfoCtxPtr keyInfoCtx,
    xmlSecKeyDataEcRead readFunc)
{
    xmlSecKeyDataPtr data = NULL;
    xmlSecKeyValueEc ecValue;
    int ecDataInitialized = 0;
    int res = -1;
    int ret;

    xmlSecAssert2(id != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(readFunc != NULL, -1);

    if(xmlSecKeyGetValue(key) != NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_KEY_DATA, xmlSecKeyDataKlassGetName(id),
            "key already has a value");
        goto done;
    }

    ret = xmlSecKeyValueEcInitialize(&ecValue);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyValueEcInitialize", xmlSecKeyDataKlassGetName(id));
        goto done;
    }
    ecDataInitialized = 1;

    ret = xmlSecKeyValueEcXmlRead(&ecValue, node);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyValueEcXmlRead", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    data = readFunc(id, &ecValue);
    if(data == NULL) {
        xmlSecInternalError("xmlSecKeyDataEcRead", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* check if the key value matches the key requirements. */
    if(xmlSecKeyReqMatchKeyValue(&(keyInfoCtx->keyReq), data) != 1) {
        xmlSecInternalError("xmlSecKeyReqMatchKeyValue", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* set key value */
    ret = xmlSecKeySetValue(key, data);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeySetValue", xmlSecKeyDataGetName(data));
        goto done;
    }
    data = NULL; /* data is owned by key now */

    /* success */
    res = 0;

done:
    /* cleanup */
    if(ecDataInitialized != 0) {
        xmlSecKeyValueEcFinalize(&ecValue);
    }
    if(data != NULL) {
        xmlSecKeyDataDestroy(data);
    }
    return(res);
}

/**
 * @brief EC Key data method for writing XML node.
 * @param id the data id.
 * @param key the key.
 * @param node the pointer to data's value XML node.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param base64LineSize the base64 max line size.
 * @param addLineBreaks the flag indicating if we need to add line breaks around base64 output.
 * @param writeFunc the pointer to the function that converts xmlSecKeyData to xmlSecKeyValueEc.
 *
 * @return 0 on success or a negative value if an error occurs (on failure, the state of
 * the XML node is undefined).
 */
int
xmlSecKeyDataEcXmlWrite(
    xmlSecKeyDataId id,
    xmlSecKeyPtr key,
    xmlNodePtr node,
    xmlSecKeyInfoCtxPtr keyInfoCtx,
    int base64LineSize,
    int addLineBreaks,
    xmlSecKeyDataEcWrite writeFunc
) {
    xmlSecKeyDataPtr data;
    xmlSecKeyValueEc ecValue;
    int ecDataInitialized = 0;
    int res = -1;
    int ret;

    xmlSecAssert2(id != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(writeFunc != NULL, -1);
    xmlSecAssert2((base64LineSize == 0) || (base64LineSize > 1), -1); /* see xmlSecBase64IsValidColumns */

    if(((xmlSecKeyDataTypePublic | xmlSecKeyDataTypePrivate) & keyInfoCtx->keyReq.keyType) == 0) {
        /* we can have only a private key or a public key */
        return(0);
    }

    data = xmlSecKeyGetValue(key);
    if(data == NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_KEY_DATA,
            xmlSecKeyDataKlassGetName(id), "key has no value");
        goto done;
    }

    ret = xmlSecKeyValueEcInitialize(&ecValue);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyValueEcInitialize",
            xmlSecKeyDataKlassGetName(id));
        goto done;
    }
    ecDataInitialized = 1;

    ret = writeFunc(id, data, &ecValue);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyDataEcWrite",
            xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* check that the required PublicKey component is not empty */
    if(xmlSecBufferGetSize(&ecValue.pubkey) == 0) {
        xmlSecInvalidZeroKeyDataSizeError(xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    ret = xmlSecKeyValueEcXmlWrite(&ecValue, node, base64LineSize, addLineBreaks);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyValueEcXmlWrite",
            xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* success */
    res = 0;

done:
    /* cleanup */
    if(ecDataInitialized != 0) {
        xmlSecKeyValueEcFinalize(&ecValue);
    }
    return(res);
}

static int
xmlSecKeyValueEcInitialize(xmlSecKeyValueEcPtr data) {
    int ret;

    xmlSecAssert2(data != NULL, -1);
    /* zero the struct so the Finalize function can be safely called on a
     * mid-way initialization failure below: xmlSecBufferFinalize tolerates
     * buffers that were never initialized (zeroed) */
    memset(data, 0, sizeof(xmlSecKeyValueEc));

    ret = xmlSecBufferInitialize(&(data->pubkey), XMLSEC_KEY_DATA_EC_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(pubkey)", NULL);
        xmlSecKeyValueEcFinalize(data);
        return(-1);
    }
    ret = xmlSecBufferInitialize(&(data->pub_x), XMLSEC_KEY_DATA_EC_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(pub_x)", NULL);
        xmlSecKeyValueEcFinalize(data);
        return(-1);
    }
    ret = xmlSecBufferInitialize(&(data->pub_y), XMLSEC_KEY_DATA_EC_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(pub_y)", NULL);
        xmlSecKeyValueEcFinalize(data);
        return(-1);
    }
    return(0);
}

static void
xmlSecKeyValueEcFinalize(xmlSecKeyValueEcPtr data) {
    xmlSecAssert(data != NULL);

    if(data->curve != NULL) {
        xmlFree(data->curve);
    }
    xmlSecBufferFinalize(&(data->pubkey));
    xmlSecBufferFinalize(&(data->pub_x));
    xmlSecBufferFinalize(&(data->pub_y));

    memset(data, 0, sizeof(xmlSecKeyValueEc));
}


/*
 * The PublicKey element contains a Base64 encoding of a binary representation of the x and y coordinates of
 * the point. Its value is computed as follows:
 *  1/ Convert the elliptic curve point (x,y) to an octet string by first converting the field elements
 *     x and y to octet strings as specified in Section 6.2 of [ECC-ALGS], and then prepend the
 *     concatenated result of the conversion with 0x04. Support for Elliptic-Curve-Point-to-Octet-String
 *     conversion without point compression is REQUIRED.
 *  2/ Base64 encode the octet string resulting from the conversion in Step 1.
 */
#define XMLSEC_ECKEYVALUE_ECPOINT_MAGIC_BYTE        0x04

int
xmlSecKeyDataEcPublicKeySplitComponents(xmlSecKeyValueEcPtr ecValue) {
    xmlSecSize size;
    xmlSecByte* data;
    int ret;

    xmlSecAssert2(ecValue != NULL, -1);

    /* check size and magic number */
    data = xmlSecBufferGetData(&(ecValue->pubkey));
    size = xmlSecBufferGetSize(&(ecValue->pubkey));
    if((data == NULL) || (size <= 1) || ((size % 2) != 1)) {
        xmlSecInvalidSizeDataError("PublicKey", size, "ECPoint data should have an odd size > 1", NULL);
        return(-1);
    }
    if(data[0] != XMLSEC_ECKEYVALUE_ECPOINT_MAGIC_BYTE) {
        xmlSecInvalidDataError("PublicKey must start with a magic number", NULL);
        return(-1);
    }
    ++data;
    size = (size - 1) / 2;

    /* set pub_x */
    ret = xmlSecBufferSetData(&(ecValue->pub_x), data, size);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetData(pub_x)", NULL,
            "size=" XMLSEC_SIZE_FMT, size);
        return(-1);
    }

    /* set pub_y */
    ret = xmlSecBufferSetData(&(ecValue->pub_y), data + size, size);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetData(pub_y)", NULL,
            "size=" XMLSEC_SIZE_FMT, size);
        return(-1);
    }

    /* done */
    return(0);
}

int
xmlSecKeyDataEcPublicKeyCombineComponents(xmlSecKeyValueEcPtr ecValue) {
    xmlSecByte * dataX, * dataY, * data;
    xmlSecSize sizeX, sizeY, sizeKey, size;
    int ret;

    xmlSecAssert2(ecValue != NULL, -1);

    dataX = xmlSecBufferGetData(&(ecValue->pub_x));
    sizeX = xmlSecBufferGetSize(&(ecValue->pub_x));
    dataY = xmlSecBufferGetData(&(ecValue->pub_y));
    sizeY = xmlSecBufferGetSize(&(ecValue->pub_y));

    xmlSecAssert2(dataX != NULL, -1);
    xmlSecAssert2(dataY != NULL, -1);
    xmlSecAssert2(sizeX > 0, -1);
    xmlSecAssert2(sizeY > 0, -1);

    /* max of the two sizes (prepend 0s if needed) */
    sizeKey = (sizeX >= sizeY) ? sizeX : sizeY;
    if(sizeKey > ((XMLSEC_SIZE_MAX - 1) / 2)) {
        xmlSecInvalidSizeMoreThanError("sizeKey", sizeKey, ((XMLSEC_SIZE_MAX - 1) / 2), NULL);
        return(-1);
    }
    size = 1 + 2 * sizeKey; /* <magic byte> || x || y */
    ret = xmlSecBufferSetSize(&(ecValue->pubkey), size);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetSize(pubkey)", NULL,
            "size=" XMLSEC_SIZE_FMT, size);
        return(-1);
    }
    data = xmlSecBufferGetData(&(ecValue->pubkey));
    xmlSecAssert2(data != NULL, -1);

    /* <magic byte> || x || y, prepend 0s if needed */
    memset(data, 0, size);
    data[0] = XMLSEC_ECKEYVALUE_ECPOINT_MAGIC_BYTE;
    memcpy(data + 1 + sizeKey - sizeX, dataX, sizeX);
    memcpy(data + 1 + sizeKey + sizeKey - sizeY, dataY, sizeY);

    /* done */
    return(0);
}


/* See https://www.w3.org/TR/xmldsig-core/#sec-ECKeyValue
 *
 * <!-- targetNamespace="http://www.w3.org/2009/xmldsig11#" -->
 *
 * <element name="ECKeyValue" type="dsig11:ECKeyValueType" />
 *
 * <complexType name="ECKeyValueType">
 *  <sequence>
 *      <choice>
 *          <element name="ECParameters" type="dsig11:ECParametersType" />
 *          <element name="NamedCurve" type="dsig11:NamedCurveType" />
 *      </choice>
 *      <element name="PublicKey" type="dsig11:ECPointType" />
 *  </sequence>
 *  <attribute name="Id" type="ID" use="optional" />
 * </complexType>
 *
 * <complexType name="NamedCurveType">
 *  <attribute name="URI" type="anyURI" use="required" />
 * </complexType>
 *
 * <simpleType name="ECPointType">
 *  <restriction base="ds:CryptoBinary" />
 * </simpleType>
 *
 * Note that ECParameters node is not supported for now (https://github.com/lsh123/xmlsec/issues/516).
 *
*/
#define XMLSEC_KEYVALUE_EC_OID_PREFIX   (BAD_CAST "urn:oid:")

static int
xmlSecKeyValueEcXmlRead(xmlSecKeyValueEcPtr data, xmlNodePtr node) {
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(data->curve == NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    cur = xmlSecGetNextElementNode(node->children);

    /* first is NamedCurve node with a required URI parameter (ECParameters is not supported) */
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeNamedCurve, xmlSecDSig11Ns))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeNamedCurve, NULL);
        return(-1);
    }
    data->curve = xmlGetProp(cur, xmlSecAttrURI);
    if(data->curve == NULL) {
        xmlSecInvalidNodeAttributeError(cur, xmlSecAttrURI, NULL, "missing");
        return(-1);
    }
    if(data->curve[0] == '\0') {
        xmlSecInvalidNodeAttributeError(cur, xmlSecAttrURI, NULL, "empty");
        return(-1);
    }
    /* remove the oid prefix if needed */
    if((xmlStrncmp(data->curve, XMLSEC_KEYVALUE_EC_OID_PREFIX, xmlStrlen(XMLSEC_KEYVALUE_EC_OID_PREFIX)) == 0)) {
        xmlChar * curve = xmlStrdup(data->curve + xmlStrlen(XMLSEC_KEYVALUE_EC_OID_PREFIX));
        if(curve == NULL) {
            xmlSecStrdupError(data->curve, NULL);
            return(-1);
        }
        xmlFree(data->curve);
        data->curve = curve;
    }
    /* re-check that the curve name is not empty after the oid prefix removal */
    if(data->curve[0] == '\0') {
        xmlSecInvalidNodeAttributeError(cur, xmlSecAttrURI, NULL, "empty");
        return(-1);
    }
    cur = xmlSecGetNextElementNode(cur->next);

    /* second node is PublicKey node: read the "combined" public key only since many
     * crypto libraries don't need a split into (x, y) pair */
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodePublicKey, xmlSecDSig11Ns))) {
        xmlSecInvalidNodeError(cur, xmlSecNodePublicKey, NULL);
        return(-1);
    }
    ret = xmlSecBufferBase64NodeContentRead(&(data->pubkey), cur);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferBase64NodeContentRead(pubkey)", NULL);
        return(-1);
    }
    /* the base64 node reader accepts empty node content, so an empty
     * <dsig11:PublicKey> element reaches here as a zero size buffer */
    if(xmlSecBufferGetSize(&(data->pubkey)) == 0) {
        xmlSecInvalidNodeContentError(cur, NULL, "empty");
        return(-1);
    }
    cur = xmlSecGetNextElementNode(cur->next);

    /* we are done, any other node is not expected */
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }

    /* success */
    return(0);
}

static xmlChar *
xmlSecKeyValueEcAddOidPrefix(const xmlChar * curve) {
    int curveLen, oidPrefixLen, totalLen;
    xmlSecSize size;
    xmlChar * res;
    int ret;

    xmlSecAssert2(curve != NULL, NULL);

    oidPrefixLen = xmlStrlen(XMLSEC_KEYVALUE_EC_OID_PREFIX);
    curveLen = xmlStrlen(curve);
    if(curveLen > (INT_MAX - oidPrefixLen - 1)) {
        xmlSecInternalError("xmlSecKeyValueEcAddOidPrefix", NULL);
        return(NULL);
    }

    totalLen = oidPrefixLen + curveLen + 1;
    XMLSEC_SAFE_CAST_INT_TO_SIZE(totalLen, size, return(NULL), NULL);

    res = (xmlChar *)xmlMalloc(size);
    if(res == NULL) {
        xmlSecMallocError(size, NULL);
        return(NULL);
    }

    ret = xmlStrPrintf(res, totalLen, "%s%s", XMLSEC_KEYVALUE_EC_OID_PREFIX, curve);
    if(ret < 0) {
        xmlSecXmlError("xmlStrPrintf", NULL);
        xmlFree(res);
        return(NULL);
    }

    /* success */
    return(res);
}

/** on failure, the state of the XML node is undefined */
static int
xmlSecKeyValueEcXmlWrite(
    xmlSecKeyValueEcPtr data,
    xmlNodePtr node,
    int base64LineSize,
    int addLineBreaks
) {
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(data->curve != NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    /* first is NamedCurve node */
    cur = xmlSecAddChild(node, xmlSecNodeNamedCurve, xmlSecDSig11Ns);
    if(cur == NULL) {
        xmlSecInternalError("xmlSecAddChild(xmlSecNodeNamedCurve)", NULL);
        return(-1);
    }
    /* add the oid prefix if needed */
    if((xmlStrncmp(data->curve, XMLSEC_KEYVALUE_EC_OID_PREFIX, xmlStrlen(XMLSEC_KEYVALUE_EC_OID_PREFIX)) != 0)) {
        xmlChar * curve;

        curve = xmlSecKeyValueEcAddOidPrefix(data->curve);
        if(curve == NULL) {
            xmlSecInternalError("xmlSecKeyValueEcAddOidPrefix", NULL);
            return(-1);
        }

        if(xmlSetProp(cur, xmlSecAttrURI, curve) == NULL) {
            xmlSecXmlError2("xmlSetProp", NULL, "name=%s", xmlSecErrorsSafeString(xmlSecAttrURI));
            xmlFree(curve);
            return(-1);
        }

        xmlFree(curve);
    } else {
        if(xmlSetProp(cur, xmlSecAttrURI, data->curve) == NULL) {
            xmlSecXmlError2("xmlSetProp", NULL, "name=%s", xmlSecErrorsSafeString(xmlSecAttrURI));
            return(-1);
        }
    }

    /* second node is PublicKey node */
    cur = xmlSecAddChild(node, xmlSecNodePublicKey, xmlSecDSig11Ns);
    if(cur == NULL) {
        xmlSecInternalError("xmlSecAddChild(xmlSecNodePublicKey)", NULL);
        return(-1);
    }
    if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
        if(xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
            xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
        xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
    } else {
#if LIBXML_VERSION >= 21300
        if(xmlNodeSetContent(cur, xmlSecStringEmpty) < 0) {
            xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
        xmlNodeSetContent(cur, xmlSecStringEmpty);
#endif /* LIBXML_VERSION >= 21300 */
    }

    ret = xmlSecBufferBase64NodeContentWrite(&(data->pubkey), cur, base64LineSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferBase64NodeContentWrite(pubkey)", NULL);
        return(-1);
    }
    if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
        if(xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
            xmlSecXmlError("xmlNodeAddContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeAddContent() returns void and cannot report errors */
        xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
    }

    /* done */
    return(0);
}
#endif /* !defined(XMLSEC_NO_EC) */

#if !defined(XMLSEC_NO_DH)
/******************************************************************************
 *
 * Helper functions to read/write DH keys
 *
 *  <element name="DHKeyValue" type="xenc:DHKeyValueType"/>
 *  <complexType name="DHKeyValueType">
 *      <sequence>
 *          <sequence minOccurs="0">
 *              <element name="P" type="ds:CryptoBinary"/>
 *              <element name="Q" type="ds:CryptoBinary"/>
 *              <element name="Generator" type="ds:CryptoBinary"/>
 *          </sequence>
 *          <element name="Public" type="ds:CryptoBinary"/>
 *          <sequence minOccurs="0">
 *              <element name="seed" type="ds:CryptoBinary"/>
 *              <element name="pgenCounter" type="ds:CryptoBinary"/>
 *          </sequence>
 *      </sequence>
 *  </complexType>
 *
 *****************************************************************************/
#define XMLSEC_KEY_DATA_DH_INIT_BUF_SIZE                               512

static int                      xmlSecKeyValueDhInitialize             (xmlSecKeyValueDhPtr data);
static void                     xmlSecKeyValueDhFinalize               (xmlSecKeyValueDhPtr data);
static int                      xmlSecKeyValueDhXmlRead                (xmlSecKeyValueDhPtr data,
                                                                        xmlNodePtr node);
static int                      xmlSecKeyValueDhXmlWrite               (xmlSecKeyValueDhPtr data,
                                                                        xmlNodePtr node,
                                                                        int base64LineSize,
                                                                        int addLineBreaks);

/**
 * @brief DH Key data method for reading XML node.
 * @details Reads the DH key value from @p node. Besides the required
 * &lt;enc:Public/&gt; element, &lt;enc:P/&gt; and &lt;enc:Generator/&gt; are
 * required too: a DH key value without them cannot be used for key agreement,
 * so it is rejected as an invalid node before @p readFunc is called.
 * @param id the data id.
 * @param key the key.
 * @param node the pointer to data's value XML node.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param readFunc the pointer to the function that converts
 *                      xmlSecKeyValueDh to xmlSecKeyData.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyDataDhXmlRead(
    xmlSecKeyDataId id,
    xmlSecKeyPtr key,
    xmlNodePtr node,
    xmlSecKeyInfoCtxPtr keyInfoCtx,
    xmlSecKeyDataDhRead readFunc
) {
    xmlSecKeyDataPtr data = NULL;
    xmlSecKeyValueDh dhValue;
    int dhDataInitialized = 0;
    int res = -1;
    int ret;

    xmlSecAssert2(id != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(readFunc != NULL, -1);

    if(xmlSecKeyGetValue(key) != NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_KEY_DATA, xmlSecKeyDataKlassGetName(id),
            "key already has a value");
        goto done;
    }

    ret = xmlSecKeyValueDhInitialize(&dhValue);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyValueDhInitialize", xmlSecKeyDataKlassGetName(id));
        goto done;
    }
    dhDataInitialized = 1;

    ret = xmlSecKeyValueDhXmlRead(&dhValue, node);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyValueDhXmlRead", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    data = readFunc(id, &dhValue);
    if(data == NULL) {
        xmlSecInternalError("xmlSecKeyDataDhRead",
            xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* check if the key value matches the key requirements. */
    if(xmlSecKeyReqMatchKeyValue(&(keyInfoCtx->keyReq), data) != 1) {
        xmlSecInternalError("xmlSecKeyReqMatchKeyValue", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* set key value */
    ret = xmlSecKeySetValue(key, data);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeySetValue", xmlSecKeyDataGetName(data));
        goto done;
    }
    data = NULL; /* data is owned by key now */

    /* success */
    res = 0;

done:
    /* cleanup */
    if(dhDataInitialized != 0) {
        xmlSecKeyValueDhFinalize(&dhValue);
    }
    if(data != NULL) {
        xmlSecKeyDataDestroy(data);
    }
    return(res);
}

/**
 * @brief DH Key data method for writing XML node.
 * @details Writes the DH key value to @p node. @p writeFunc must fill the
 * required components: &lt;enc:Public/&gt;, &lt;enc:P/&gt; and
 * &lt;enc:Generator/&gt;; if any of them is empty the value is rejected
 * (it could not be read back). The optional &lt;enc:seed/&gt; and
 * &lt;enc:pgenCounter/&gt; components must be filled together as well:
 * a value carrying only one of them is rejected too.
 * @param id the data id.
 * @param key the key.
 * @param node the pointer to data's value XML node.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param base64LineSize the base64 max line size.
 * @param addLineBreaks the flag indicating if we need to add line breaks around base64 output.
 * @param writeFunc the pointer to the function that converts xmlSecKeyData to xmlSecKeyValueDh.
 *
 * @return 0 on success or a negative value if an error occurs (on failure, the state of
 * the XML node is undefined).
 */
int
xmlSecKeyDataDhXmlWrite(
    xmlSecKeyDataId id,
    xmlSecKeyPtr key,
    xmlNodePtr node,
    xmlSecKeyInfoCtxPtr keyInfoCtx,
    int base64LineSize,
    int addLineBreaks,
    xmlSecKeyDataDhWrite writeFunc
) {
    xmlSecKeyDataPtr data;
    xmlSecKeyValueDh dhValue;
    int dhDataInitialized = 0;
    int res = -1;
    int ret;

    xmlSecAssert2(id != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(writeFunc != NULL, -1);
    xmlSecAssert2((base64LineSize == 0) || (base64LineSize > 1), -1); /* see xmlSecBase64IsValidColumns */

    if(((xmlSecKeyDataTypePublic | xmlSecKeyDataTypePrivate) & keyInfoCtx->keyReq.keyType) == 0) {
        /* we can have only a private key or a public key */
        return(0);
    }

    data = xmlSecKeyGetValue(key);
    if(data == NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_KEY_DATA,
            xmlSecKeyDataKlassGetName(id), "key has no value");
        goto done;
    }

    ret = xmlSecKeyValueDhInitialize(&dhValue);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyValueDhInitialize",
            xmlSecKeyDataKlassGetName(id));
        goto done;
    }
    dhDataInitialized = 1;

    ret = writeFunc(id, data, &dhValue, 0 /* writePrivateKey is not supported */);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyDataDhWrite",
            xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* check that the required Public component is not empty */
    if(xmlSecBufferGetSize(&dhValue.pub) == 0) {
        xmlSecInvalidZeroKeyDataSizeError(xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* P and Generator are required as well: a DH key value without them cannot be
     * used for key agreement and xmlSecKeyValueDhXmlRead() rejects such a document,
     * so emitting it would produce XML that cannot be read back */
    if((xmlSecBufferGetSize(&dhValue.p) == 0) || (xmlSecBufferGetSize(&dhValue.generator) == 0)) {
        xmlSecInvalidDataError("DH key value is missing the P or Generator component",
            xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* seed and pgenCounter are an all-or-nothing group as well
     * (xmlSecKeyValueDhXmlRead() requires both or neither): a value carrying
     * only one of them would be rejected when read back */
    if((xmlSecBufferGetSize(&dhValue.seed) > 0) != (xmlSecBufferGetSize(&dhValue.pgenCounter) > 0)) {
        xmlSecInvalidDataError("DH key value has only one of the seed or pgenCounter components",
            xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    ret = xmlSecKeyValueDhXmlWrite(&dhValue, node, base64LineSize, addLineBreaks);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyValueDhXmlWrite",
            xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* success */
    res = 0;

done:
    /* cleanup */
    if(dhDataInitialized != 0) {
        xmlSecKeyValueDhFinalize(&dhValue);
    }
    return(res);
}

static int
xmlSecKeyValueDhInitialize(xmlSecKeyValueDhPtr data) {
    int ret;

    xmlSecAssert2(data != NULL, -1);
    /* zero the struct so the Finalize function can be safely called on a
     * mid-way initialization failure below: xmlSecBufferFinalize tolerates
     * buffers that were never initialized (zeroed) */
    memset(data, 0, sizeof(xmlSecKeyValueDh));

    ret = xmlSecBufferInitialize(&(data->p), XMLSEC_KEY_DATA_DH_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(p)", NULL);
        xmlSecKeyValueDhFinalize(data);
        return(-1);
    }
    ret = xmlSecBufferInitialize(&(data->q), XMLSEC_KEY_DATA_DH_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(q)", NULL);
        xmlSecKeyValueDhFinalize(data);
        return(-1);
    }
    ret = xmlSecBufferInitialize(&(data->generator), XMLSEC_KEY_DATA_DH_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(generator)", NULL);
        xmlSecKeyValueDhFinalize(data);
        return(-1);
    }
    ret = xmlSecBufferInitialize(&(data->pub), XMLSEC_KEY_DATA_DH_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(pub)", NULL);
        xmlSecKeyValueDhFinalize(data);
        return(-1);
    }
    ret = xmlSecBufferInitialize(&(data->seed), XMLSEC_KEY_DATA_DH_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(seed)", NULL);
        xmlSecKeyValueDhFinalize(data);
        return(-1);
    }
    ret = xmlSecBufferInitialize(&(data->pgenCounter), XMLSEC_KEY_DATA_DH_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(pgenCounter)", NULL);
        xmlSecKeyValueDhFinalize(data);
        return(-1);
    }

    return(0);
}

static void
xmlSecKeyValueDhFinalize(xmlSecKeyValueDhPtr data) {
    xmlSecAssert(data != NULL);

    xmlSecBufferFinalize(&(data->p));
    xmlSecBufferFinalize(&(data->q));
    xmlSecBufferFinalize(&(data->generator));
    xmlSecBufferFinalize(&(data->pub));
    xmlSecBufferFinalize(&(data->seed));
    xmlSecBufferFinalize(&(data->pgenCounter));
    memset(data, 0, sizeof(xmlSecKeyValueDh));
}

static int
xmlSecKeyValueDhXmlRead(xmlSecKeyValueDhPtr data, xmlNodePtr node) {
    xmlNodePtr cur;
    int pPresent = 0;
    int genPresent = 0;
    int seedPresent = 0;
    int pgenCounterPresent = 0;
    int ret;

    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    cur = xmlSecGetNextElementNode(node->children);

    /* first is P node. It is OPTIONAL per the schema but required for a usable
     * key (see the validation at the end of the function) */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeDHP, xmlSecEncNs))) {
        ret = xmlSecBufferBase64NodeContentRead(&(data->p), cur);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferBase64NodeContentRead(p)", NULL);
            return(-1);
        }
        if(xmlSecBufferGetSize(&(data->p)) == 0) {
            xmlSecInvalidNodeContentError(cur, NULL, "empty");
            return(-1);
        }
        pPresent = 1;
        cur = xmlSecGetNextElementNode(cur->next);
    }
    /* next is Q node. It is OPTIONAL */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeDHQ, xmlSecEncNs))) {
        ret = xmlSecBufferBase64NodeContentRead(&(data->q), cur);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferBase64NodeContentRead(q)", NULL);
            return(-1);
        }
        if(xmlSecBufferGetSize(&(data->q)) == 0) {
            xmlSecInvalidNodeContentError(cur, NULL, "empty");
            return(-1);
        }
        cur = xmlSecGetNextElementNode(cur->next);
    }
    /* next is Generator node. It is OPTIONAL per the schema but required for a
     * usable key (see the validation at the end of the function) */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeDHGenerator, xmlSecEncNs))) {
        ret = xmlSecBufferBase64NodeContentRead(&(data->generator), cur);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferBase64NodeContentRead(generator)", NULL);
            return(-1);
        }
        if(xmlSecBufferGetSize(&(data->generator)) == 0) {
            xmlSecInvalidNodeContentError(cur, NULL, "empty");
            return(-1);
        }
        genPresent = 1;
        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* next is Public node. It is REQUIRED */
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeDHPublic, xmlSecEncNs))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeDHPublic, NULL);
        return(-1);
    }
    ret = xmlSecBufferBase64NodeContentRead(&(data->pub), cur);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferBase64NodeContentRead(pub)", NULL);
        return(-1);
    }
    /* the base64 node reader accepts empty node content, so an empty
     * <enc:Public> element reaches here as a zero size buffer */
    if(xmlSecBufferGetSize(&(data->pub)) == 0) {
        xmlSecInvalidNodeContentError(cur, NULL, "empty");
        return(-1);
    }
    cur = xmlSecGetNextElementNode(cur->next);

    /* next is seed node. It is OPTIONAL */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeDHSeed, xmlSecEncNs))) {
        ret = xmlSecBufferBase64NodeContentRead(&(data->seed), cur);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferBase64NodeContentRead(seed)", NULL);
            return(-1);
        }
        if(xmlSecBufferGetSize(&(data->seed)) == 0) {
            xmlSecInvalidNodeContentError(cur, NULL, "empty");
            return(-1);
        }
        seedPresent = 1;
        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* next is pgenCounter node. It is OPTIONAL */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeDHPgenCounter, xmlSecEncNs))) {
        ret = xmlSecBufferBase64NodeContentRead(&(data->pgenCounter), cur);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferBase64NodeContentRead(pgenCounter)", NULL);
            return(-1);
        }
        if(xmlSecBufferGetSize(&(data->pgenCounter)) == 0) {
            xmlSecInvalidNodeContentError(cur, NULL, "empty");
            return(-1);
        }
        pgenCounterPresent = 1;
        cur = xmlSecGetNextElementNode(cur->next);
    }

    /* nothing else is expected */
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }

    /* P and Generator are REQUIRED and must come together: a DH key value without
     * the prime and the generator cannot be used for key agreement and every backend
     * readFunc rejects it anyway (see xmlSecOpenSSLKeyDataDhRead() and
     * xmlSecMSCngKeyDataDhRead()). Reporting it here turns a crypto layer failure
     * into a proper XML validation error. Note that this is stricter than the XML
     * Encryption schema, where both elements are optional.
     * (seed, pgenCounter) are an all-or-nothing group too, but they are not required.
     * Unlike the schema above, Q is NOT part of the group: PKCS#3
     * DHdomainParameters make q OPTIONAL, the OpenSSL PKCS#3 form omits q and
     * the MSCng BCrypt blob never carries it, so requiring Q here rejected
     * q-less DH keys that xmlsec 1.3.12 / 1.3.13 accepted and that this file's
     * own writer emits. A present Q is still base64-decoded and validated by
     * the backend readFunc. */
    if(pPresent == 0) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_NODE, NULL,
            "missing required element 'P'");
        return(-1);
    }
    if(genPresent == 0) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_NODE, NULL,
            "missing required element 'Generator'");
        return(-1);
    }
    if(seedPresent != pgenCounterPresent) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_NODE, NULL,
            "seed and pgenCounter must be present or absent together");
        return(-1);
    }

    /* success */
    return(0);
}

/** on failure, the state of the XML node is undefined */
static int
xmlSecKeyValueDhXmlWrite(
    xmlSecKeyValueDhPtr data,
    xmlNodePtr node,
    int base64LineSize,
    int addLineBreaks
) {
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    /* first is optional P node */
    if(xmlSecBufferGetSize(&(data->p)) > 0) {
        cur = xmlSecAddChild(node, xmlSecNodeDHP, xmlSecEncNs);
        if(cur == NULL) {
            xmlSecInternalError("xmlSecAddChild(xmlSecNodeDHP)", NULL);
            return(-1);
        }
        if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
            if(xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
                xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
                return(-1);
            }
#else /* LIBXML_VERSION >= 21300 */
            /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
            xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
        } else {
#if LIBXML_VERSION >= 21300
            if(xmlNodeSetContent(cur, xmlSecStringEmpty) < 0) {
                xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
                return(-1);
            }
#else /* LIBXML_VERSION >= 21300 */
            /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
            xmlNodeSetContent(cur, xmlSecStringEmpty);
#endif /* LIBXML_VERSION >= 21300 */
        }
        ret = xmlSecBufferBase64NodeContentWrite(&(data->p), cur, base64LineSize);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferBase64NodeContentWrite(p)", NULL);
            return(-1);
        }
        if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
            if(xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
                xmlSecXmlError("xmlNodeAddContent", xmlSecNodeGetName(cur));
                return(-1);
            }
#else /* LIBXML_VERSION >= 21300 */
            /* libxml2 < 2.13.0: xmlNodeAddContent() returns void and cannot report errors */
            xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
        }
    }

    /* next is optional Q node. */
    if(xmlSecBufferGetSize(&(data->q)) > 0) {
        cur = xmlSecAddChild(node, xmlSecNodeDHQ, xmlSecEncNs);
        if(cur == NULL) {
            xmlSecInternalError("xmlSecAddChild(xmlSecNodeDHQ)", NULL);
            return(-1);
        }
        if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
            if(xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
                xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
                return(-1);
            }
#else /* LIBXML_VERSION >= 21300 */
            /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
            xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
        } else {
#if LIBXML_VERSION >= 21300
            if(xmlNodeSetContent(cur, xmlSecStringEmpty) < 0) {
                xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
                return(-1);
            }
#else /* LIBXML_VERSION >= 21300 */
            /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
            xmlNodeSetContent(cur, xmlSecStringEmpty);
#endif /* LIBXML_VERSION >= 21300 */
        }
        ret = xmlSecBufferBase64NodeContentWrite(&(data->q), cur, base64LineSize);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferBase64NodeContentWrite(q)", NULL);
            return(-1);
        }
        if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
            if(xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
                xmlSecXmlError("xmlNodeAddContent", xmlSecNodeGetName(cur));
                return(-1);
            }
#else /* LIBXML_VERSION >= 21300 */
            /* libxml2 < 2.13.0: xmlNodeAddContent() returns void and cannot report errors */
            xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
        }
    }

    /* next is optional Generator node. */
    if(xmlSecBufferGetSize(&(data->generator)) > 0) {
        cur = xmlSecAddChild(node, xmlSecNodeDHGenerator, xmlSecEncNs);
        if(cur == NULL) {
            xmlSecInternalError("xmlSecAddChild(xmlSecNodeDHGenerator)", NULL);
            return(-1);
        }
        if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
            if(xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
                xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
                return(-1);
            }
#else /* LIBXML_VERSION >= 21300 */
            /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
            xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
        } else {
#if LIBXML_VERSION >= 21300
            if(xmlNodeSetContent(cur, xmlSecStringEmpty) < 0) {
                xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
                return(-1);
            }
#else /* LIBXML_VERSION >= 21300 */
            /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
            xmlNodeSetContent(cur, xmlSecStringEmpty);
#endif /* LIBXML_VERSION >= 21300 */
        }
        ret = xmlSecBufferBase64NodeContentWrite(&(data->generator), cur, base64LineSize);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferBase64NodeContentWrite(generator)", NULL);
            return(-1);
        }
        if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
            if(xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
                xmlSecXmlError("xmlNodeAddContent", xmlSecNodeGetName(cur));
                return(-1);
            }
#else /* LIBXML_VERSION >= 21300 */
            /* libxml2 < 2.13.0: xmlNodeAddContent() returns void and cannot report errors */
            xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
        }
    }

    /* next is required Public node. */
    cur = xmlSecAddChild(node, xmlSecNodeDHPublic, xmlSecEncNs);
    if(cur == NULL) {
        xmlSecInternalError("xmlSecAddChild(xmlSecNodeDHPublic)", NULL);
        return(-1);
    }
    if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
        if(xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
            xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
        xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
    } else {
#if LIBXML_VERSION >= 21300
        if(xmlNodeSetContent(cur, xmlSecStringEmpty) < 0) {
            xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
        xmlNodeSetContent(cur, xmlSecStringEmpty);
#endif /* LIBXML_VERSION >= 21300 */
    }
    ret = xmlSecBufferBase64NodeContentWrite(&(data->pub), cur, base64LineSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferBase64NodeContentWrite(pub)", NULL);
        return(-1);
    }
    if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
        if(xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
            xmlSecXmlError("xmlNodeAddContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeAddContent() returns void and cannot report errors */
        xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
    }

    /* next is optional seed node. */
    if(xmlSecBufferGetSize(&(data->seed)) > 0) {
        cur = xmlSecAddChild(node, xmlSecNodeDHSeed, xmlSecEncNs);
        if(cur == NULL) {
            xmlSecInternalError("xmlSecAddChild(xmlSecNodeDHSeed)", NULL);
            return(-1);
        }
        if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
            if(xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
                xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
                return(-1);
            }
#else /* LIBXML_VERSION >= 21300 */
            /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
            xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
        } else {
#if LIBXML_VERSION >= 21300
            if(xmlNodeSetContent(cur, xmlSecStringEmpty) < 0) {
                xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
                return(-1);
            }
#else /* LIBXML_VERSION >= 21300 */
            /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
            xmlNodeSetContent(cur, xmlSecStringEmpty);
#endif /* LIBXML_VERSION >= 21300 */
        }
        ret = xmlSecBufferBase64NodeContentWrite(&(data->seed), cur, base64LineSize);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferBase64NodeContentWrite(seed)", NULL);
            return(-1);
        }
        if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
            if(xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
                xmlSecXmlError("xmlNodeAddContent", xmlSecNodeGetName(cur));
                return(-1);
            }
#else /* LIBXML_VERSION >= 21300 */
            /* libxml2 < 2.13.0: xmlNodeAddContent() returns void and cannot report errors */
            xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
        }
    }

    /* next is optional pgenCounter node. */
    if(xmlSecBufferGetSize(&(data->pgenCounter)) > 0) {
        cur = xmlSecAddChild(node, xmlSecNodeDHPgenCounter, xmlSecEncNs);
        if(cur == NULL) {
            xmlSecInternalError("xmlSecAddChild(xmlSecNodeDHPgenCounter)", NULL);
            return(-1);
        }
        if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
            if(xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
                xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
                return(-1);
            }
#else /* LIBXML_VERSION >= 21300 */
            /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
            xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
        } else {
#if LIBXML_VERSION >= 21300
            if(xmlNodeSetContent(cur, xmlSecStringEmpty) < 0) {
                xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
                return(-1);
            }
#else /* LIBXML_VERSION >= 21300 */
            /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
            xmlNodeSetContent(cur, xmlSecStringEmpty);
#endif /* LIBXML_VERSION >= 21300 */
        }
        ret = xmlSecBufferBase64NodeContentWrite(&(data->pgenCounter), cur, base64LineSize);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferBase64NodeContentWrite(pgenCounter)", NULL);
            return(-1);
        }
        if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
            if(xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
                xmlSecXmlError("xmlNodeAddContent", xmlSecNodeGetName(cur));
                return(-1);
            }
#else /* LIBXML_VERSION >= 21300 */
            /* libxml2 < 2.13.0: xmlNodeAddContent() returns void and cannot report errors */
            xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
        }
    }

    /* success */
    return(0);
}
#endif /* !defined(XMLSEC_NO_DH) */


#if !defined(XMLSEC_NO_DSA)
/******************************************************************************
 *
 * Helper functions to read/write DSA keys
 *
 * ============================================================================
 *
 * To support reading/writing private keys an X element is added (before Y).
 *
 * The current implementation does not support Seed and PgenCounter!
 * Because of this, P, Q and G are required.
 *
 * ============================================================================
 *
 * &lt;dsig:DSAKeyValue/&gt; processing
 *
 *
 * The DSAKeyValue Element (http://www.w3.org/TR/xmldsig-core/#sec-DSAKeyValue)
 *
 * DSA keys and the DSA signature algorithm are specified in [DSS].
 * DSA public key values can have the following fields:
 *
 *   * P - a prime modulus meeting the [DSS] requirements
 *   * Q - an integer in the range 2**159 < Q < 2**160 which is a prime
 *         divisor of P-1
 *   * G - an integer with certain properties with respect to P and Q
 *   * Y - G**X mod P (where X is part of the private key and not made
 *         public)
 *   * J - (P - 1) / Q
 *   * seed - a DSA prime generation seed
 *   * pgenCounter - a DSA prime generation counter
 *
 * Parameter J is available for inclusion solely for efficiency as it is
 * computable from P and Q. Parameters seed and pgenCounter are used in the
 * DSA prime number generation algorithm specified in [DSS]. As such, they are
 * optional but must either both be present or both be absent. This prime
 * generation algorithm is designed to provide assurance that a weak prime is
 * not being used and it yields a P and Q value. Parameters P, Q, and G can be
 * public and common to a group of users. They might be known from application
 * context. As such, they are optional but P and Q must either both appear or
 * both be absent. If all of P, Q, seed, and pgenCounter are present,
 * implementations are not required to check if they are consistent and are
 * free to use either P and Q or seed and pgenCounter. All parameters are
 * encoded as base64 [MIME] values.
 *
 * Arbitrary-length integers (e.g. "bignums" such as RSA moduli) are
 * represented in XML as octet strings as defined by the ds:CryptoBinary type.
 *
 * Schema Definition:
 *
 * <element name="DSAKeyValue" type="ds:DSAKeyValueType"/>
 * <complexType name="DSAKeyValueType">
 *   <sequence>
 *     <sequence minOccurs="0">
 *        <element name="P" type="ds:CryptoBinary"/>
 *        <element name="Q" type="ds:CryptoBinary"/>
 *     </sequence>
 *     <element name="G" type="ds:CryptoBinary" minOccurs="0"/>
 *     <element name="Y" type="ds:CryptoBinary"/>
 *     <element name="J" type="ds:CryptoBinary" minOccurs="0"/>
 *     <sequence minOccurs="0">
 *       <element name="Seed" type="ds:CryptoBinary"/>
 *       <element name="PgenCounter" type="ds:CryptoBinary"/>
 *     </sequence>
 *   </sequence>
 * </complexType>
 *
 * DTD Definition:
 *
 *  <!ELEMENT DSAKeyValue ((P, Q)?, G?, Y, J?, (Seed, PgenCounter)?) >
 *  <!ELEMENT P (#PCDATA) >
 *  <!ELEMENT Q (#PCDATA) >
 *  <!ELEMENT G (#PCDATA) >
 *  <!ELEMENT Y (#PCDATA) >
 *  <!ELEMENT J (#PCDATA) >
 *  <!ELEMENT Seed (#PCDATA) >
 *  <!ELEMENT PgenCounter (#PCDATA) >
 *
 *****************************************************************************/
#define XMLSEC_KEY_DATA_DSA_INIT_BUF_SIZE                               512

static int                      xmlSecKeyValueDsaInitialize             (xmlSecKeyValueDsaPtr data);
static void                     xmlSecKeyValueDsaFinalize               (xmlSecKeyValueDsaPtr data);
static int                      xmlSecKeyValueDsaXmlRead                (xmlSecKeyValueDsaPtr data,
                                                                         xmlNodePtr node);
static int                      xmlSecKeyValueDsaXmlWrite               (xmlSecKeyValueDsaPtr data,
                                                                         xmlNodePtr node,
                                                                         int writePrivateKey,
                                                                         int base64LineSize,
                                                                         int addLineBreaks);

/**
 * @brief DSA Key data method for reading XML node.
 * @param id the data id.
 * @param key the key.
 * @param node the pointer to data's value XML node.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param readFunc the pointer to the function that converts
 *                      xmlSecKeyValueDsa to xmlSecKeyData.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyDataDsaXmlRead(
    xmlSecKeyDataId id,
    xmlSecKeyPtr key,
    xmlNodePtr node,
    xmlSecKeyInfoCtxPtr keyInfoCtx,
    xmlSecKeyDataDsaRead readFunc
) {
    xmlSecKeyDataPtr data = NULL;
    xmlSecKeyValueDsa dsaValue;
    int dsaDataInitialized = 0;
    int res = -1;
    int ret;

    xmlSecAssert2(id != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(readFunc != NULL, -1);

    if(xmlSecKeyGetValue(key) != NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_KEY_DATA, xmlSecKeyDataKlassGetName(id),
            "key already has a value");
        goto done;
    }

    ret = xmlSecKeyValueDsaInitialize(&dsaValue);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyValueDsaInitialize", xmlSecKeyDataKlassGetName(id));
        goto done;
    }
    dsaDataInitialized = 1;

    ret = xmlSecKeyValueDsaXmlRead(&dsaValue, node);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyValueDsaXmlRead", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    data = readFunc(id, &dsaValue);
    if(data == NULL) {
        xmlSecInternalError("xmlSecKeyDataDsaRead", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* check if the key value matches the key requirements. */
    if(xmlSecKeyReqMatchKeyValue(&(keyInfoCtx->keyReq), data) != 1) {
        xmlSecInternalError("xmlSecKeyReqMatchKeyValue", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* set key value */
    ret = xmlSecKeySetValue(key, data);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeySetValue", xmlSecKeyDataGetName(data));
        goto done;
    }
    data = NULL; /* data is owned by key now */

    /* success */
    res = 0;

done:
    /* cleanup */
    if(dsaDataInitialized != 0) {
        xmlSecKeyValueDsaFinalize(&dsaValue);
    }
    if(data != NULL) {
        xmlSecKeyDataDestroy(data);
    }
    return(res);
}

/**
 * @brief DSA Key data method for writing XML node.
 * @param id the data id.
 * @param key the key.
 * @param node the pointer to data's value XML node.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param base64LineSize the base64 max line size.
 * @param addLineBreaks the flag indicating if we need to add line breaks around base64 output.
 * @param writeFunc the pointer to the function that converts
 *                      xmlSecKeyData to xmlSecKeyValueDsa.
 *
 * @return 0 on success or a negative value if an error occurs (on failure, the state of
 * the XML node is undefined).
 */
int
xmlSecKeyDataDsaXmlWrite(
    xmlSecKeyDataId id,
    xmlSecKeyPtr key,
    xmlNodePtr node,
    xmlSecKeyInfoCtxPtr keyInfoCtx,
    int base64LineSize,
    int addLineBreaks,
    xmlSecKeyDataDsaWrite writeFunc
) {
    xmlSecKeyDataPtr data;
    xmlSecKeyValueDsa dsaValue;
    int dsaDataInitialized = 0;
    int writePrivateKey = 0;
    int res = -1;
    int ret;

    xmlSecAssert2(id != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(writeFunc != NULL, -1);
    xmlSecAssert2((base64LineSize == 0) || (base64LineSize > 1), -1); /* see xmlSecBase64IsValidColumns */

    if(((xmlSecKeyDataTypePublic | xmlSecKeyDataTypePrivate) & keyInfoCtx->keyReq.keyType) == 0) {
        /* we can have only a private key or a public key */
        return(0);
    }
    if((keyInfoCtx->keyReq.keyType & xmlSecKeyDataTypePrivate) != 0) {
        writePrivateKey = 1;
    }

    data = xmlSecKeyGetValue(key);
    if(data == NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_KEY_DATA,
            xmlSecKeyDataKlassGetName(id), "key has no value");
        goto done;
    }

    ret = xmlSecKeyValueDsaInitialize(&dsaValue);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyValueDsaInitialize",
            xmlSecKeyDataKlassGetName(id));
        goto done;
    }
    dsaDataInitialized = 1;

    ret = writeFunc(id, data, &dsaValue, writePrivateKey);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyDataDsaWrite",
            xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* check that the required P, Q, G and Y components are not empty */
    if((xmlSecBufferGetSize(&dsaValue.p) == 0) ||
       (xmlSecBufferGetSize(&dsaValue.q) == 0) ||
       (xmlSecBufferGetSize(&dsaValue.g) == 0) ||
       (xmlSecBufferGetSize(&dsaValue.y) == 0)) {
        xmlSecInvalidZeroKeyDataSizeError(xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    ret = xmlSecKeyValueDsaXmlWrite(&dsaValue, node, writePrivateKey,
        base64LineSize, addLineBreaks);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyValueDsaXmlWrite",
            xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* success */
    res = 0;

done:
    /* cleanup */
    if(dsaDataInitialized != 0) {
        xmlSecKeyValueDsaFinalize(&dsaValue);
    }
    return(res);
}

static int
xmlSecKeyValueDsaInitialize(xmlSecKeyValueDsaPtr data) {
    int ret;

    xmlSecAssert2(data != NULL, -1);
    /* zero the struct so the Finalize function can be safely called on a
     * mid-way initialization failure below: xmlSecBufferFinalize tolerates
     * buffers that were never initialized (zeroed) */
    memset(data, 0, sizeof(xmlSecKeyValueDsa));

    ret = xmlSecBufferInitialize(&(data->p), XMLSEC_KEY_DATA_DSA_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(p)", NULL);
        xmlSecKeyValueDsaFinalize(data);
        return(-1);
    }
    ret = xmlSecBufferInitialize(&(data->q), XMLSEC_KEY_DATA_DSA_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(q)", NULL);
        xmlSecKeyValueDsaFinalize(data);
        return(-1);
    }
    ret = xmlSecBufferInitialize(&(data->g), XMLSEC_KEY_DATA_DSA_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(g)", NULL);
        xmlSecKeyValueDsaFinalize(data);
        return(-1);
    }
    ret = xmlSecBufferInitialize(&(data->x), XMLSEC_KEY_DATA_DSA_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(x)", NULL);
        xmlSecKeyValueDsaFinalize(data);
        return(-1);
    }
    xmlSecBufferMakeSecure(&(data->x));

    ret = xmlSecBufferInitialize(&(data->y), XMLSEC_KEY_DATA_DSA_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(y)", NULL);
        xmlSecKeyValueDsaFinalize(data);
        return(-1);
    }

    return(0);
}

static void
xmlSecKeyValueDsaFinalize(xmlSecKeyValueDsaPtr data) {
    xmlSecAssert(data != NULL);

    xmlSecBufferFinalize(&(data->p));
    xmlSecBufferFinalize(&(data->q));
    xmlSecBufferFinalize(&(data->g));
    xmlSecBufferFinalize(&(data->x));
    xmlSecBufferFinalize(&(data->y));
    memset(data, 0, sizeof(xmlSecKeyValueDsa));
}

static int
xmlSecKeyValueDsaXmlRead(xmlSecKeyValueDsaPtr data, xmlNodePtr node) {
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    cur = xmlSecGetNextElementNode(node->children);

    /* first is P node. REQUIRED by this implementation: the schema makes
     * (P, Q) and G optional only when the domain parameters are known from
     * the application context or can be derived from (Seed, PgenCounter),
     * and neither is supported. */
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeDSAP, xmlSecDSigNs))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeDSAP, NULL);
        return(-1);
    }
    ret = xmlSecBufferBase64NodeContentRead(&(data->p), cur);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferBase64NodeContentRead(p)", NULL);
        return(-1);
    }
    /* the base64 node reader accepts empty node content, so an empty
     * <dsig:P> element reaches here as a zero size buffer */
    if(xmlSecBufferGetSize(&(data->p)) == 0) {
        xmlSecInvalidNodeContentError(cur, NULL, "empty");
        return(-1);
    }
    cur = xmlSecGetNextElementNode(cur->next);

    /* next is Q node. REQUIRED together with P (see the comment for P above). */
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeDSAQ, xmlSecDSigNs))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeDSAQ, NULL);
        return(-1);
    }
    ret = xmlSecBufferBase64NodeContentRead(&(data->q), cur);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferBase64NodeContentRead(q)", NULL);
        return(-1);
    }
    if(xmlSecBufferGetSize(&(data->q)) == 0) {
        xmlSecInvalidNodeContentError(cur, NULL, "empty");
        return(-1);
    }
    cur = xmlSecGetNextElementNode(cur->next);

    /* next is G node. REQUIRED by this implementation: the key is unusable
     * without it (see the comment for P above). */
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeDSAG, xmlSecDSigNs))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeDSAG, NULL);
        return(-1);
    }
    ret = xmlSecBufferBase64NodeContentRead(&(data->g), cur);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferBase64NodeContentRead(g)", NULL);
        return(-1);
    }
    if(xmlSecBufferGetSize(&(data->g)) == 0) {
        xmlSecInvalidNodeContentError(cur, NULL, "empty");
        return(-1);
    }
    cur = xmlSecGetNextElementNode(cur->next);

    /* DSA X node is a proprietary extension by XMLSec library and uses xmlSecNs namespace.
     * DEPRECATED and will be removed in the future. */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeDSAX, xmlSecNs))) {
        /* next is X node. It is REQUIRED for private key but
         * we are not sure exactly what we are reading */
        ret = xmlSecBufferBase64NodeContentRead(&(data->x), cur);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferBase64NodeContentRead(x)", NULL);
            return(-1);
        }
        if(xmlSecBufferGetSize(&(data->x)) == 0) {
            xmlSecInvalidNodeContentError(cur, NULL, "empty");
            return(-1);
        }
        cur = xmlSecGetNextElementNode(cur->next);
    } else {
        /* make sure it's empty */
        ret = xmlSecBufferSetSize(&(data->x), 0);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferSetSize(0)", NULL);
            return(-1);
        }
    }

    /* next is Y node. */
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeDSAY, xmlSecDSigNs))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeDSAY, NULL);
        return(-1);
    }
    ret = xmlSecBufferBase64NodeContentRead(&(data->y), cur);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferBase64NodeContentRead(y)", NULL);
        return(-1);
    }
    if(xmlSecBufferGetSize(&(data->y)) == 0) {
        xmlSecInvalidNodeContentError(cur, NULL, "empty");
        return(-1);
    }
    cur = xmlSecGetNextElementNode(cur->next);

    /* the J, Seed and PgenCounter parameters are not used for key verification and are skipped */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeDSAJ, xmlSecDSigNs))) {
        /* intentionally ignored */
        cur = xmlSecGetNextElementNode(cur->next);
    }

    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeDSASeed, xmlSecDSigNs))) {
        /* intentionally ignored */
        cur = xmlSecGetNextElementNode(cur->next);
    }

    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeDSAPgenCounter, xmlSecDSigNs))) {
        /* intentionally ignored */
        cur = xmlSecGetNextElementNode(cur->next);
    }
    /* we don't require BOTH seed and pgenCounter nodes to be present, or BOTH to be absent,
     * since we don't process those nodes anyway */

    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }

    /* success */
    return(0);
}

/** on failure, the state of the XML node is undefined */
static int
xmlSecKeyValueDsaXmlWrite(
    xmlSecKeyValueDsaPtr data,
    xmlNodePtr node,
    int writePrivateKey,
    int base64LineSize,
    int addLineBreaks
) {
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    /* first is P node */
    cur = xmlSecAddChild(node, xmlSecNodeDSAP, xmlSecDSigNs);
    if(cur == NULL) {
        xmlSecInternalError("xmlSecAddChild(xmlSecNodeDSAP)", NULL);
        return(-1);
    }
    if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
        if(xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
            xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
        xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
    } else {
#if LIBXML_VERSION >= 21300
        if(xmlNodeSetContent(cur, xmlSecStringEmpty) < 0) {
            xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
        xmlNodeSetContent(cur, xmlSecStringEmpty);
#endif /* LIBXML_VERSION >= 21300 */
    }
    ret = xmlSecBufferBase64NodeContentWrite(&(data->p), cur, base64LineSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferBase64NodeContentWrite(p)", NULL);
        return(-1);
    }
    if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
        if(xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
            xmlSecXmlError("xmlNodeAddContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeAddContent() returns void and cannot report errors */
        xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
    }

    /* next is Q node. */
    cur = xmlSecAddChild(node, xmlSecNodeDSAQ, xmlSecDSigNs);
    if(cur == NULL) {
        xmlSecInternalError("xmlSecAddChild(xmlSecNodeDSAQ)", NULL);
        return(-1);
    }
    if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
        if(xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
            xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
        xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
    } else {
#if LIBXML_VERSION >= 21300
        if(xmlNodeSetContent(cur, xmlSecStringEmpty) < 0) {
            xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
        xmlNodeSetContent(cur, xmlSecStringEmpty);
#endif /* LIBXML_VERSION >= 21300 */
    }
    ret = xmlSecBufferBase64NodeContentWrite(&(data->q), cur, base64LineSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferBase64NodeContentWrite(q)", NULL);
        return(-1);
    }
    if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
        if(xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
            xmlSecXmlError("xmlNodeAddContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeAddContent() returns void and cannot report errors */
        xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
    }

    /* next is G node. */
    cur = xmlSecAddChild(node, xmlSecNodeDSAG, xmlSecDSigNs);
    if(cur == NULL) {
        xmlSecInternalError("xmlSecAddChild(xmlSecNodeDSAG)", NULL);
        return(-1);
    }
    if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
        if(xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
            xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
        xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
    } else {
#if LIBXML_VERSION >= 21300
        if(xmlNodeSetContent(cur, xmlSecStringEmpty) < 0) {
            xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
        xmlNodeSetContent(cur, xmlSecStringEmpty);
#endif /* LIBXML_VERSION >= 21300 */
    }
    ret = xmlSecBufferBase64NodeContentWrite(&(data->g), cur, base64LineSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferBase64NodeContentWrite(g)", NULL);
        return(-1);
    }
    if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
        if(xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
            xmlSecXmlError("xmlNodeAddContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeAddContent() returns void and cannot report errors */
        xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
    }

    /* next is X node: write it ONLY for private keys and ONLY if it is requested.
     * DSA X node is a proprietary extension by XMLSec library and uses xmlSecNs namespace.
     * DEPRECATED and will be removed in the future. */
    if((writePrivateKey != 0) && (xmlSecBufferGetSize(&(data->x)) > 0)) {
        cur = xmlSecAddChild(node, xmlSecNodeDSAX, xmlSecNs);
        if(cur == NULL) {
            xmlSecInternalError("xmlSecAddChild(xmlSecNodeDSAX)", NULL);
            return(-1);
        }
        if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
            if(xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
                xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
                return(-1);
            }
#else /* LIBXML_VERSION >= 21300 */
            /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
            xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
        } else {
#if LIBXML_VERSION >= 21300
            if(xmlNodeSetContent(cur, xmlSecStringEmpty) < 0) {
                xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
                return(-1);
            }
#else /* LIBXML_VERSION >= 21300 */
            /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
            xmlNodeSetContent(cur, xmlSecStringEmpty);
#endif /* LIBXML_VERSION >= 21300 */
        }
        ret = xmlSecBufferBase64NodeContentWrite(&(data->x), cur, base64LineSize);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferBase64NodeContentWrite(x)", NULL);
            return(-1);
        }
        if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
            if(xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
                xmlSecXmlError("xmlNodeAddContent", xmlSecNodeGetName(cur));
                return(-1);
            }
#else /* LIBXML_VERSION >= 21300 */
            /* libxml2 < 2.13.0: xmlNodeAddContent() returns void and cannot report errors */
            xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
        }
    }

    /* next is Y node. */
    cur = xmlSecAddChild(node, xmlSecNodeDSAY, xmlSecDSigNs);
    if(cur == NULL) {
        xmlSecInternalError("xmlSecAddChild(xmlSecNodeDSAY)", NULL);
        return(-1);
    }
    if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
        if(xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
            xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
        xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
    } else {
#if LIBXML_VERSION >= 21300
        if(xmlNodeSetContent(cur, xmlSecStringEmpty) < 0) {
            xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
        xmlNodeSetContent(cur, xmlSecStringEmpty);
#endif /* LIBXML_VERSION >= 21300 */
    }
    ret = xmlSecBufferBase64NodeContentWrite(&(data->y), cur, base64LineSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferBase64NodeContentWrite(y)", NULL);
        return(-1);
    }
    if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
        if(xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
            xmlSecXmlError("xmlNodeAddContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeAddContent() returns void and cannot report errors */
        xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
    }

    return(0);
}
#endif /* !defined(XMLSEC_NO_DSA) */


#if !defined(XMLSEC_NO_RSA)
/******************************************************************************
 *
 * Helper functions to read/write RSA keys
 *
 * ============================================================================
 *
 * To support reading/writing private keys a PrivateExponent element is added
 * to the end
 *
 * ============================================================================
 *
 * &lt;dsig:RSAKeyValue/&gt; processing
 *
 * http://www.w3.org/TR/xmldsig-core/#sec-RSAKeyValue
 * The RSAKeyValue Element
 *
 * RSA key values have two fields: Modulus and Exponent.
 *
 * <RSAKeyValue>
 *   <Modulus>xA7SEU+e0yQH5rm9kbCDN9o3aPIo7HbP7tX6WOocLZAtNfyxSZDU16ksL6W
 *     jubafOqNEpcwR3RdFsT7bCqnXPBe5ELh5u4VEy19MzxkXRgrMvavzyBpVRgBUwUlV
 *        5foK5hhmbktQhyNdy/6LpQRhDUDsTvK+g9Ucj47es9AQJ3U=
 *   </Modulus>
 *   <Exponent>AQAB</Exponent>
 * </RSAKeyValue>
 *
 * Arbitrary-length integers (e.g. "bignums" such as RSA moduli) are
 * represented in XML as octet strings as defined by the ds:CryptoBinary type.
 *
 * Schema Definition:
 *
 * <element name="RSAKeyValue" type="ds:RSAKeyValueType"/>
 * <complexType name="RSAKeyValueType">
 *   <sequence>
 *     <element name="Modulus" type="ds:CryptoBinary"/>
 *     <element name="Exponent" type="ds:CryptoBinary"/>
 *   </sequence>
 * </complexType>
 *
 * DTD Definition:
 *
 * <!ELEMENT RSAKeyValue (Modulus, Exponent) >
 * <!ELEMENT Modulus (#PCDATA) >
 * <!ELEMENT Exponent (#PCDATA) >
 *
 *****************************************************************************/
#define XMLSEC_KEY_DATA_RSA_INIT_BUF_SIZE     1024

static int                      xmlSecKeyValueRsaInitialize             (xmlSecKeyValueRsaPtr data);
static void                     xmlSecKeyValueRsaFinalize               (xmlSecKeyValueRsaPtr data);
static int                      xmlSecKeyValueRsaXmlRead                (xmlSecKeyValueRsaPtr data,
                                                                         xmlNodePtr node);
static int                      xmlSecKeyValueRsaXmlWrite               (xmlSecKeyValueRsaPtr data,
                                                                         xmlNodePtr node,
                                                                         int writePrivateKey,
                                                                         int base64LineSize,
                                                                         int addLineBreaks);

/**
 * @brief RSA Key data method for reading XML node.
 * @param id the data id.
 * @param key the key.
 * @param node the pointer to data's value XML node.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param readFunc the pointer to the function that converts
 *                      xmlSecKeyValueRsa to xmlSecKeyData.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyDataRsaXmlRead(
    xmlSecKeyDataId id,
    xmlSecKeyPtr key,
    xmlNodePtr node,
    xmlSecKeyInfoCtxPtr keyInfoCtx,
    xmlSecKeyDataRsaRead readFunc
) {
    xmlSecKeyDataPtr data = NULL;
    xmlSecKeyValueRsa rsaValue;
    int rsaDataInitialized = 0;
    int res = -1;
    int ret;

    xmlSecAssert2(id != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(readFunc != NULL, -1);

    if(xmlSecKeyGetValue(key) != NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_KEY_DATA, xmlSecKeyDataKlassGetName(id),
            "key already has a value");
        goto done;
    }

    ret = xmlSecKeyValueRsaInitialize(&rsaValue);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyValueRsaInitialize", xmlSecKeyDataKlassGetName(id));
        goto done;
    }
    rsaDataInitialized = 1;

    ret = xmlSecKeyValueRsaXmlRead(&rsaValue, node);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyValueRsaXmlRead", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    data = readFunc(id, &rsaValue);
    if(data == NULL) {
        xmlSecInternalError("xmlSecKeyDataRsaRead", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* check if the key value matches the key requirements. */
    if(xmlSecKeyReqMatchKeyValue(&(keyInfoCtx->keyReq), data) != 1) {
        xmlSecInternalError("xmlSecKeyReqMatchKeyValue", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* set key value */
    ret = xmlSecKeySetValue(key, data);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeySetValue", xmlSecKeyDataGetName(data));
        goto done;
    }
    data = NULL; /* data is owned by key now */

    /* success */
    res = 0;

done:
    /* cleanup */
    if(rsaDataInitialized != 0) {
        xmlSecKeyValueRsaFinalize(&rsaValue);
    }
    if(data != NULL) {
        xmlSecKeyDataDestroy(data);
    }
    return(res);
}

/**
 * @brief RSA Key data method for writing XML node.
 * @param id the data id.
 * @param key the key.
 * @param node the pointer to data's value XML node.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param base64LineSize the base64 max line size.
 * @param addLineBreaks the flag indicating if we need to add line breaks around base64 output.
 * @param writeFunc the pointer to the function that converts xmlSecKeyData to xmlSecKeyValueRsa.
 *
 * @return 0 on success or a negative value if an error occurs (on failure, the state of
 * the XML node is undefined).
 */
int
xmlSecKeyDataRsaXmlWrite(
    xmlSecKeyDataId id,
    xmlSecKeyPtr key,
    xmlNodePtr node,
    xmlSecKeyInfoCtxPtr keyInfoCtx,
    int base64LineSize,
    int addLineBreaks,
    xmlSecKeyDataRsaWrite writeFunc
) {
    xmlSecKeyDataPtr data;
    xmlSecKeyValueRsa rsaValue;
    int rsaDataInitialized = 0;
    int writePrivateKey = 0;
    int res = -1;
    int ret;

    xmlSecAssert2(id != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(writeFunc != NULL, -1);
    xmlSecAssert2((base64LineSize == 0) || (base64LineSize > 1), -1); /* see xmlSecBase64IsValidColumns */

    if(((xmlSecKeyDataTypePublic | xmlSecKeyDataTypePrivate) & keyInfoCtx->keyReq.keyType) == 0) {
        /* we can only write private key or public key */
        return(0);
    }
    if((keyInfoCtx->keyReq.keyType & xmlSecKeyDataTypePrivate) != 0) {
        writePrivateKey = 1;
    }

    data = xmlSecKeyGetValue(key);
    if(data == NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_KEY_DATA,
            xmlSecKeyDataKlassGetName(id), "key has no value");
        goto done;
    }

    ret = xmlSecKeyValueRsaInitialize(&rsaValue);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyValueRsaInitialize",
            xmlSecKeyDataKlassGetName(id));
        goto done;
    }
    rsaDataInitialized = 1;

    ret = writeFunc(id, data, &rsaValue, writePrivateKey);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyDataRsaWrite",
            xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* check that the required Modulus and Exponent components are not empty */
    if((xmlSecBufferGetSize(&rsaValue.modulus) == 0) ||
       (xmlSecBufferGetSize(&rsaValue.publicExponent) == 0)) {
        xmlSecInvalidZeroKeyDataSizeError(xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    ret = xmlSecKeyValueRsaXmlWrite(&rsaValue, node, writePrivateKey,
        base64LineSize, addLineBreaks);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyValueRsaXmlWrite",
            xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* success */
    res = 0;

done:
    /* cleanup */
    if(rsaDataInitialized != 0) {
        xmlSecKeyValueRsaFinalize(&rsaValue);
    }
    return(res);
}

static int
xmlSecKeyValueRsaInitialize(xmlSecKeyValueRsaPtr data) {
    int ret;

    xmlSecAssert2(data != NULL, -1);
    /* zero the struct so the Finalize function can be safely called on a
     * mid-way initialization failure below: xmlSecBufferFinalize tolerates
     * buffers that were never initialized (zeroed) */
    memset(data, 0, sizeof(xmlSecKeyValueRsa));

    ret = xmlSecBufferInitialize(&(data->modulus), XMLSEC_KEY_DATA_RSA_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(modulus)", NULL);
        xmlSecKeyValueRsaFinalize(data);
        return(-1);
    }

    ret = xmlSecBufferInitialize(&(data->publicExponent), XMLSEC_KEY_DATA_RSA_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(publicExponent)", NULL);
        xmlSecKeyValueRsaFinalize(data);
        return(-1);
    }

    ret = xmlSecBufferInitialize(&(data->privateExponent), XMLSEC_KEY_DATA_RSA_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(privateExponent)", NULL);
        xmlSecKeyValueRsaFinalize(data);
        return(-1);
    }
    xmlSecBufferMakeSecure(&(data->privateExponent));

    return(0);
}

static void
xmlSecKeyValueRsaFinalize(xmlSecKeyValueRsaPtr data) {
    xmlSecAssert(data != NULL);

    xmlSecBufferFinalize(&(data->modulus));
    xmlSecBufferFinalize(&(data->publicExponent));
    xmlSecBufferFinalize(&(data->privateExponent));
    memset(data, 0, sizeof(xmlSecKeyValueRsa));
}

static int
xmlSecKeyValueRsaXmlRead(xmlSecKeyValueRsaPtr data, xmlNodePtr node) {
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    cur = xmlSecGetNextElementNode(node->children);

    /* first is REQUIRED Modulus node. */
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeRSAModulus, xmlSecDSigNs))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeRSAModulus, NULL);
        return(-1);
    }
    ret = xmlSecBufferBase64NodeContentRead(&(data->modulus), cur);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferBase64NodeContentRead(modulus)", NULL);
        return(-1);
    }
    /* the base64 node reader accepts empty node content, so an empty
     * <dsig:Modulus> element reaches here as a zero size buffer */
    if(xmlSecBufferGetSize(&(data->modulus)) == 0) {
        xmlSecInvalidNodeContentError(cur, NULL, "empty");
        return(-1);
    }
    cur = xmlSecGetNextElementNode(cur->next);

    /* next is REQUIRED Exponent node. */
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeRSAExponent, xmlSecDSigNs))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeRSAExponent, NULL);
        return(-1);
    }
    ret = xmlSecBufferBase64NodeContentRead(&(data->publicExponent), cur);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferBase64NodeContentRead(publicExponent)", NULL);
        return(-1);
    }
    if(xmlSecBufferGetSize(&(data->publicExponent)) == 0) {
        xmlSecInvalidNodeContentError(cur, NULL, "empty");
        return(-1);
    }
    cur = xmlSecGetNextElementNode(cur->next);

    /* next is PrivateExponent node. It is REQUIRED for private key but
     * we are not sure exactly what we are reading.
     * PrivateExponent node is a proprietary extension by XMLSec library and uses xmlSecNs namespace.
     * DEPRECATED and will be removed in the future. */
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeRSAPrivateExponent, xmlSecNs))) {
        ret = xmlSecBufferBase64NodeContentRead(&(data->privateExponent), cur);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferBase64NodeContentRead(privateExponent)", NULL);
            return(-1);
        }
        if(xmlSecBufferGetSize(&(data->privateExponent)) == 0) {
            xmlSecInvalidNodeContentError(cur, NULL, "empty");
            return(-1);
        }
        cur = xmlSecGetNextElementNode(cur->next);
    } else {
        /* make sure it's empty */
        ret = xmlSecBufferSetSize(&(data->privateExponent), 0);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferSetSize(0)", NULL);
            return(-1);
        }
    }

    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }

    /* success */
    return(0);
}

/** on failure, the state of the XML node is undefined */
static int
xmlSecKeyValueRsaXmlWrite(
    xmlSecKeyValueRsaPtr data,
    xmlNodePtr node,
    int writePrivateKey,
    int base64LineSize,
    int addLineBreaks
) {
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    /* first is Modulus node */
    cur = xmlSecAddChild(node, xmlSecNodeRSAModulus, xmlSecDSigNs);
    if(cur == NULL) {
        xmlSecInternalError("xmlSecAddChild(xmlSecNodeRSAModulus)", NULL);
        return(-1);
    }
    if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
        if(xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
            xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
        xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
    } else {
#if LIBXML_VERSION >= 21300
        if(xmlNodeSetContent(cur, xmlSecStringEmpty) < 0) {
            xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
        xmlNodeSetContent(cur, xmlSecStringEmpty);
#endif /* LIBXML_VERSION >= 21300 */
    }
    ret = xmlSecBufferBase64NodeContentWrite(&(data->modulus), cur, base64LineSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferBase64NodeContentWrite(modulus)", NULL);
        return(-1);
    }
    if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
        if(xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
            xmlSecXmlError("xmlNodeAddContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeAddContent() returns void and cannot report errors */
        xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
    }

    /* next is Exponent node. */
    cur = xmlSecAddChild(node, xmlSecNodeRSAExponent, xmlSecDSigNs);
    if(cur == NULL) {
        xmlSecInternalError("xmlSecAddChild(xmlSecNodeRSAExponent)", NULL);
        return(-1);
    }
    if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
        if(xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
            xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
        xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
    } else {
#if LIBXML_VERSION >= 21300
        if(xmlNodeSetContent(cur, xmlSecStringEmpty) < 0) {
            xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
        xmlNodeSetContent(cur, xmlSecStringEmpty);
#endif /* LIBXML_VERSION >= 21300 */
    }
    ret = xmlSecBufferBase64NodeContentWrite(&(data->publicExponent), cur, base64LineSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferBase64NodeContentWrite(publicExponent)", NULL);
        return(-1);
    }
    if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
        if(xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
            xmlSecXmlError("xmlNodeAddContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeAddContent() returns void and cannot report errors */
        xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
    }

    /* next is PrivateExponent node: write it ONLY for private keys and ONLY if it is requested
     * PrivateExponent node is a proprietary extension by XMLSec library and uses xmlSecNs namespace.
     * DEPRECATED and will be removed in the future. */
    if((writePrivateKey != 0) && (xmlSecBufferGetSize(&(data->privateExponent)) > 0)) {
        cur = xmlSecAddChild(node, xmlSecNodeRSAPrivateExponent, xmlSecNs);
        if(cur == NULL) {
            xmlSecInternalError("xmlSecAddChild(xmlSecNodeRSAPrivateExponent)", NULL);
            return(-1);
        }
        if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
            if(xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
                xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
                return(-1);
            }
#else /* LIBXML_VERSION >= 21300 */
            /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
            xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
        } else {
#if LIBXML_VERSION >= 21300
            if(xmlNodeSetContent(cur, xmlSecStringEmpty) < 0) {
                xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
                return(-1);
            }
#else /* LIBXML_VERSION >= 21300 */
            /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
            xmlNodeSetContent(cur, xmlSecStringEmpty);
#endif /* LIBXML_VERSION >= 21300 */
        }
        ret = xmlSecBufferBase64NodeContentWrite(&(data->privateExponent), cur, base64LineSize);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferBase64NodeContentWrite(privateExponent)", NULL);
            return(-1);
        }
        if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
            if(xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
                xmlSecXmlError("xmlNodeAddContent", xmlSecNodeGetName(cur));
                return(-1);
            }
#else /* LIBXML_VERSION >= 21300 */
            /* libxml2 < 2.13.0: xmlNodeAddContent() returns void and cannot report errors */
            xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
        }
    }

    return(0);
}
#endif /* !defined(XMLSEC_NO_RSA) */

/******************************************************************************
 *
 * xmlSecKeyDataKAM klass - internal cache for key agreement params
 *
 * Holds the originator and recipient keys after a successful Execute so that
 * the write path can reuse them without re-parsing the AgreementMethod node.
 *
 *****************************************************************************/

/** @brief Size of the internal xmlSecKeyDataKAM struct. */
#define xmlSecKeyDataKAMSize    (sizeof(xmlSecKeyDataKAM))

static int  xmlSecKeyDataKAMInitialize (xmlSecKeyDataPtr data);
static int  xmlSecKeyDataKAMDuplicate  (xmlSecKeyDataPtr dst, xmlSecKeyDataPtr src);
static void xmlSecKeyDataKAMFinalize   (xmlSecKeyDataPtr data);

static xmlSecKeyDataKlass xmlSecKeyDataKAMKlass = {
    sizeof(xmlSecKeyDataKlass),         /* xmlSecSize klassSize */
    xmlSecKeyDataKAMSize,               /* xmlSecSize objSize */

    /* data */
    BAD_CAST "ka-params",               /* const xmlChar* name; */
    xmlSecKeyDataUsageUnknown,          /* xmlSecKeyDataUsage usage; */
    NULL,                               /* const xmlChar* href; */
    NULL,                               /* const xmlChar* dataNodeName; */
    NULL,                               /* const xmlChar* dataNodeNs; */

    /* constructors/destructor */
    xmlSecKeyDataKAMInitialize,         /* xmlSecKeyDataInitMethod initialize; */
    xmlSecKeyDataKAMDuplicate,          /* xmlSecKeyDataDuplicateMethod duplicate; */
    xmlSecKeyDataKAMFinalize,           /* xmlSecKeyDataFinalizeMethod finalize; */
    NULL,                               /* xmlSecKeyDataGenerateMethod generate; */

    /* get info */
    NULL,                               /* xmlSecKeyDataGetTypeMethod getType; */
    NULL,                               /* xmlSecKeyDataGetSizeMethod getSize; */
    NULL,                               /* DEPRECATED xmlSecKeyDataGetIdentifier getIdentifier; */

    /* read/write */
    NULL,                               /* xmlSecKeyDataXmlReadMethod xmlRead; */
    NULL,                               /* xmlSecKeyDataXmlWriteMethod xmlWrite; */
    NULL,                               /* xmlSecKeyDataBinReadMethod binRead; */
    NULL,                               /* xmlSecKeyDataBinWriteMethod binWrite; */

    /* debug */
    xmlSecKeyDataDebugDumpImpl,         /* xmlSecKeyDataDebugDumpMethod debugDump; */
    xmlSecKeyDataDebugXmlDumpImpl,      /* xmlSecKeyDataDebugDumpMethod debugXmlDump; */

    /* reserved for the future */
    NULL,                               /* void* reserved0; */
    NULL,                               /* void* reserved1; */
};

static int
xmlSecKeyDataKAMInitialize(xmlSecKeyDataPtr data) {
    xmlSecAssert2(xmlSecKeyDataIsValid(data), -1);
    xmlSecAssert2(xmlSecKeyDataCheckSize(data, xmlSecKeyDataKAMSize), -1);
    /* keyOriginator and keyRecipient already NULL (memory zeroed by xmlSecKeyDataCreate) */
    return(0);
}

static int
xmlSecKeyDataKAMDuplicate(xmlSecKeyDataPtr dst, xmlSecKeyDataPtr src) {
    xmlSecKeyDataKAM* dstData;
    xmlSecKeyDataKAM* srcData;

    xmlSecAssert2(xmlSecKeyDataIsValid(dst), -1);
    xmlSecAssert2(xmlSecKeyDataCheckSize(dst, xmlSecKeyDataKAMSize), -1);
    xmlSecAssert2(xmlSecKeyDataIsValid(src), -1);
    xmlSecAssert2(xmlSecKeyDataCheckSize(src, xmlSecKeyDataKAMSize), -1);

    if(dst == src) {
        /* a self-duplicate would destroy the cached keys (they are freed
         * before the copy and the source pointers would then be seen as
         * NULL); reject it explicitly */
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_OPERATION, xmlSecKeyDataGetName(dst),
            "self-duplicate is not supported");
        return(-1);
    }

    dstData = (xmlSecKeyDataKAM*)dst;
    srcData = (xmlSecKeyDataKAM*)src;

    /* copy originator key */
    if(dstData->keyOriginator != NULL) {
        xmlSecKeyDestroy(dstData->keyOriginator);
        dstData->keyOriginator = NULL;
    }
    if(srcData->keyOriginator != NULL) {
        dstData->keyOriginator = xmlSecKeyDuplicate(srcData->keyOriginator);
        if(dstData->keyOriginator == NULL) {
            xmlSecInternalError("xmlSecKeyDuplicate(keyOriginator)", xmlSecKeyDataGetName(src));
            return(-1);
        }
    }

    /* copy recipient key */
    if(dstData->keyRecipient != NULL) {
        xmlSecKeyDestroy(dstData->keyRecipient);
        dstData->keyRecipient = NULL;
    }
    if(srcData->keyRecipient != NULL) {
        dstData->keyRecipient = xmlSecKeyDuplicate(srcData->keyRecipient);
        if(dstData->keyRecipient == NULL) {
            xmlSecInternalError("xmlSecKeyDuplicate(keyRecipient)", xmlSecKeyDataGetName(src));
            return(-1);
        }
    }

    return(0);
}

static void
xmlSecKeyDataKAMFinalize(xmlSecKeyDataPtr data) {
    xmlSecKeyDataKAM* kamData;

    xmlSecAssert(xmlSecKeyDataIsValid(data));
    xmlSecAssert(xmlSecKeyDataCheckSize(data, xmlSecKeyDataKAMSize));

    kamData = (xmlSecKeyDataKAM*)data;
    if(kamData->keyOriginator != NULL) {
        xmlSecKeyDestroy(kamData->keyOriginator);
        kamData->keyOriginator = NULL;
    }
    if(kamData->keyRecipient != NULL) {
        xmlSecKeyDestroy(kamData->keyRecipient);
        kamData->keyRecipient = NULL;
    }
}

/**
 * @brief Returns the KA params key data klass.
 * @return KA params key data klass.
 */
xmlSecKeyDataId
xmlSecKeyDataKAMGetKlass(void) {
    return(&xmlSecKeyDataKAMKlass);
}


#ifndef XMLSEC_NO_MLKEM
/******************************************************************************
 *
 * xmlSecKeyDataKEM klass - internal helper for KEM ciphertext
 *
 * Holds the KEM ciphertext produced by a key encapsulation mechanism
 * (e.g. ML-KEM) and written into enc:CipherData/enc:CipherValue.
 *
 *****************************************************************************/

#define XMLSEC_KEY_DATA_KEM_CIPHER_VALUE_INIT_BUF_SIZE  2048

#define xmlSecKeyDataKEMSize     (sizeof(xmlSecKeyDataKEM))


static int  xmlSecKeyDataKEMInitialize   (xmlSecKeyDataPtr data);
static int  xmlSecKeyDataKEMDuplicate    (xmlSecKeyDataPtr dst, xmlSecKeyDataPtr src);
static void xmlSecKeyDataKEMFinalize     (xmlSecKeyDataPtr data);

static xmlSecKeyDataKlass xmlSecKeyDataKEMKlass = {
    sizeof(xmlSecKeyDataKlass),             /* xmlSecSize klassSize */
    xmlSecKeyDataKEMSize,                   /* xmlSecSize objSize */

    /* data */
    BAD_CAST "kem-cipher-value",            /* const xmlChar* name; */
    xmlSecKeyDataUsageUnknown,              /* xmlSecKeyDataUsage usage; */
    NULL,                                   /* const xmlChar* href; */
    NULL,                                   /* const xmlChar* dataNodeName; */
    NULL,                                   /* const xmlChar* dataNodeNs; */

    /* constructors/destructor */
    xmlSecKeyDataKEMInitialize,             /* xmlSecKeyDataInitMethod initialize; */
    xmlSecKeyDataKEMDuplicate,              /* xmlSecKeyDataDuplicateMethod duplicate; */
    xmlSecKeyDataKEMFinalize,               /* xmlSecKeyDataFinalizeMethod finalize; */
    NULL,                                   /* xmlSecKeyDataGenerateMethod generate; */

    /* get info */
    NULL,                                   /* xmlSecKeyDataGetTypeMethod getType; */
    NULL,                                   /* xmlSecKeyDataGetSizeMethod getSize; */
    NULL,                                   /* DEPRECATED xmlSecKeyDataGetIdentifier getIdentifier; */

    /* read/write */
    NULL,                                   /* xmlSecKeyDataXmlReadMethod xmlRead; */
    NULL,                                   /* xmlSecKeyDataXmlWriteMethod xmlWrite; */
    NULL,                                   /* xmlSecKeyDataBinReadMethod binRead; */
    NULL,                                   /* xmlSecKeyDataBinWriteMethod binWrite; */

    /* debug */
    xmlSecKeyDataDebugDumpImpl,             /* xmlSecKeyDataDebugDumpMethod debugDump; */
    xmlSecKeyDataDebugXmlDumpImpl,          /* xmlSecKeyDataDebugDumpMethod debugXmlDump; */

    /* reserved for the future */
    NULL,                                   /* void* reserved0; */
    NULL,                                   /* void* reserved1; */
};

static int
xmlSecKeyDataKEMInitialize(xmlSecKeyDataPtr data) {
    xmlSecKeyDataKEM* kemData;
    int ret;

    xmlSecAssert2(xmlSecKeyDataIsValid(data), -1);
    xmlSecAssert2(xmlSecKeyDataCheckSize(data, xmlSecKeyDataKEMSize), -1);

    kemData = (xmlSecKeyDataKEM*)data;

    /* zero the ciphertext buffer so the Finalize function can be safely
     * called on a mid-way initialization failure below: xmlSecBufferFinalize
     * tolerates buffers that were never initialized (zeroed). (The rest of
     * the struct, including the base key data, must not be touched here.) */
    memset(&(kemData->ciphertext), 0, sizeof(kemData->ciphertext));

    ret = xmlSecBufferInitialize(&(kemData->ciphertext), XMLSEC_KEY_DATA_KEM_CIPHER_VALUE_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(ciphertext)", xmlSecKeyDataGetName(data));
        return(-1);
    }
    xmlSecBufferMakeSecure(&(kemData->ciphertext));

    /* done */
    return(0);
}

static int
xmlSecKeyDataKEMDuplicate(xmlSecKeyDataPtr dst, xmlSecKeyDataPtr src) {
    xmlSecKeyDataKEM* dstData;
    xmlSecKeyDataKEM* srcData;
    int ret;

    xmlSecAssert2(xmlSecKeyDataIsValid(dst), -1);
    xmlSecAssert2(xmlSecKeyDataCheckSize(dst, xmlSecKeyDataKEMSize), -1);
    xmlSecAssert2(xmlSecKeyDataIsValid(src), -1);
    xmlSecAssert2(xmlSecKeyDataCheckSize(src, xmlSecKeyDataKEMSize), -1);

    if(dst == src) {
        /* a self-duplicate would zero the key material (the destination
         * buffer is emptied before the copy); reject it explicitly */
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_OPERATION,
                         xmlSecKeyDataGetName(dst), "self-duplicate is not supported");
        return(-1);
    }

    dstData = (xmlSecKeyDataKEM*)dst;
    srcData = (xmlSecKeyDataKEM*)src;

    /* copy ciphertext */
    ret = xmlSecBufferSetData(&(dstData->ciphertext),
        xmlSecBufferGetData(&(srcData->ciphertext)),
        xmlSecBufferGetSize(&(srcData->ciphertext)));
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferSetData(ciphertext)", xmlSecKeyDataGetName(src));
        return(-1);
    }
    return(0);
}

static void
xmlSecKeyDataKEMFinalize(xmlSecKeyDataPtr data) {
    xmlSecKeyDataKEM* kemData;

    xmlSecAssert(xmlSecKeyDataIsValid(data));
    xmlSecAssert(xmlSecKeyDataCheckSize(data, xmlSecKeyDataKEMSize));

    kemData = (xmlSecKeyDataKEM*)data;
    xmlSecBufferFinalize(&(kemData->ciphertext));
}

/**
 * @brief Returns the KEM cipher value key data klass.
 *
 * @return KEM cipher value key data klass.
 */
xmlSecKeyDataId
xmlSecKeyDataKEMGetKlass(void) {
    return(&xmlSecKeyDataKEMKlass);
}

/**
 * @brief Gets the KEM ciphertext buffer from KEM cipher value key data.
 * @param data the pointer to KEM cipher value key data.
 *
 * @return pointer to the ciphertext buffer or NULL if an error occurs.
 */
xmlSecBufferPtr
xmlSecKeyDataKEMGetCiphertext(xmlSecKeyDataPtr data) {
    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecKeyDataKEMId), NULL);

    return(&(((xmlSecKeyDataKEM*)data)->ciphertext));
}

#endif /* !defined(XMLSEC_NO_MLKEM) */

