/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_gcrypt_crypto
 * @brief AES Key Wrap (RFC 3394) implementation for GCrypt.
 */
#ifndef XMLSEC_NO_AES
#include "globals.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gcrypt.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>
#include <xmlsec/errors.h>

#include <xmlsec/private/transforms.h>

#include <xmlsec/gcrypt/crypto.h>

#include "../kw_helpers.h"
#include "../cast_helpers.h"
#include "../keysdata_helpers.h"

/******************************************************************************
 *
 * AES KW implementation
 *
 *****************************************************************************/
static int        xmlSecGCryptKWAesBlockEncrypt                 (xmlSecTransformPtr transform,
                                                                 const xmlSecByte * in,
                                                                 xmlSecSize inSize,
                                                                 xmlSecByte * out,
                                                                 xmlSecSize outSize,
                                                                 xmlSecSize * outWritten);
static int        xmlSecGCryptKWAesBlockDecrypt                 (xmlSecTransformPtr transform,
                                                                 const xmlSecByte * in,
                                                                 xmlSecSize inSize,
                                                                 xmlSecByte * out,
                                                                 xmlSecSize outSize,
                                                                 xmlSecSize * outWritten);
static xmlSecKWRfc3394Klass xmlSecGCryptKWAesKlass = {
    /* callbacks */
    xmlSecGCryptKWAesBlockEncrypt,          /* xmlSecKWRfc3394BlockEncryptMethod       encrypt; */
    xmlSecGCryptKWAesBlockDecrypt,          /* xmlSecKWRfc3394BlockDecryptMethod       decrypt; */

    /* for the future */
    NULL,                                   /* void*                               reserved0; */
    NULL                                    /* void*                               reserved1; */
};


/******************************************************************************
 *
 * AES KW transform context
 *
 *****************************************************************************/
typedef struct _xmlSecGCryptKWAesCtx              xmlSecGCryptKWAesCtx,
                                                  *xmlSecGCryptKWAesCtxPtr;
struct _xmlSecGCryptKWAesCtx {
    xmlSecTransformKWRfc3394Ctx parentCtx;

    int                 cipher;
    int                 mode;
    unsigned int        flags;
    xmlSecSize          blockSize;
    gcry_cipher_hd_t    cipherHandle;
};

/******************************************************************************
 *
 * AES KW transforms
 *
 * xmlSecTransform + xmlSecGCryptKWAesCtx
 *
 *****************************************************************************/
XMLSEC_TRANSFORM_DECLARE(GCryptKWAes, xmlSecGCryptKWAesCtx)
#define xmlSecGCryptKWAesSize XMLSEC_TRANSFORM_SIZE(GCryptKWAes)

static int      xmlSecGCryptKWAesCheckId                        (xmlSecTransformPtr transform);
static int      xmlSecGCryptKWAesInitialize                     (xmlSecTransformPtr transform);
static void     xmlSecGCryptKWAesFinalize                       (xmlSecTransformPtr transform);
static int      xmlSecGCryptKWAesSetKeyReq                      (xmlSecTransformPtr transform,
                                                                 xmlSecKeyReqPtr keyReq);
static int      xmlSecGCryptKWAesSetKey                         (xmlSecTransformPtr transform,
                                                                 xmlSecKeyPtr key);
static int      xmlSecGCryptKWAesExecute                        (xmlSecTransformPtr transform,
                                                                 int last,
                                                                 xmlSecTransformCtxPtr transformCtx);

static int
xmlSecGCryptKWAesCheckId(xmlSecTransformPtr transform) {
    if(xmlSecTransformCheckId(transform, xmlSecGCryptTransformKWAes128Id)) {
        return(1);
    }
    if(xmlSecTransformCheckId(transform, xmlSecGCryptTransformKWAes192Id)) {
        return(1);
    }
    if(xmlSecTransformCheckId(transform, xmlSecGCryptTransformKWAes256Id)) {
        return(1);
    }

    /* not found */
    return(0);
}

static int
xmlSecGCryptKWAesInitialize(xmlSecTransformPtr transform) {
    xmlSecGCryptKWAesCtxPtr ctx;
    xmlSecSize keyExpectedSize;
    size_t blockSize;
    int ret;

    xmlSecAssert2(xmlSecGCryptKWAesCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecGCryptKWAesSize), -1);

    ctx = xmlSecGCryptKWAesGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    /* a cached cipher handle (if any) was initialized with the previous key;
       close it so the memset below does not leak it */
    if(ctx->cipherHandle != NULL) {
        gcry_cipher_close(ctx->cipherHandle);
        ctx->cipherHandle = NULL;
    }
    memset(ctx, 0, sizeof(xmlSecGCryptKWAesCtx));

    if(xmlSecTransformCheckId(transform, xmlSecGCryptTransformKWAes128Id)) {
        ctx->cipher     = GCRY_CIPHER_AES128;
        keyExpectedSize = XMLSEC_BINARY_KEY_BYTES_FOR_128_BITS;
    } else if(xmlSecTransformCheckId(transform, xmlSecGCryptTransformKWAes192Id)) {
        ctx->cipher     = GCRY_CIPHER_AES192;
        keyExpectedSize = XMLSEC_BINARY_KEY_BYTES_FOR_192_BITS;
    } else if(xmlSecTransformCheckId(transform, xmlSecGCryptTransformKWAes256Id)) {
        ctx->cipher     = GCRY_CIPHER_AES256;
        keyExpectedSize = XMLSEC_BINARY_KEY_BYTES_FOR_256_BITS;
    } else {
        xmlSecInvalidTransformError(transform);
        return(-1);
    }

    ret = xmlSecTransformKWRfc3394Initialize(transform, &(ctx->parentCtx),
        &xmlSecGCryptKWAesKlass, xmlSecGCryptKeyDataAesId,
        keyExpectedSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformKWRfc3394Initialize", xmlSecTransformGetName(transform));
        xmlSecGCryptKWAesFinalize(transform);
        return(-1);
    }

    blockSize = gcry_cipher_get_algo_blklen(ctx->cipher);
    if((blockSize == 0) || (blockSize != XMLSEC_KW_RFC3394_BLOCK_SIZE)) {
        xmlSecInternalError2("gcry_cipher_get_algo_blklen", xmlSecTransformGetName(transform),
                             "blockSize=" XMLSEC_SIZE_FMT, (xmlSecSize)blockSize);
        xmlSecGCryptKWAesFinalize(transform);
        return(-1);
    }

    ctx->mode     = GCRY_CIPHER_MODE_CBC;
    ctx->flags    = GCRY_CIPHER_SECURE; /* we are paranoid */
    ctx->blockSize = blockSize;

    return(0);
}

static void
xmlSecGCryptKWAesFinalize(xmlSecTransformPtr transform) {
    xmlSecGCryptKWAesCtxPtr ctx;

    xmlSecAssert(xmlSecGCryptKWAesCheckId(transform));
    xmlSecAssert(xmlSecTransformCheckSize(transform, xmlSecGCryptKWAesSize));

    ctx = xmlSecGCryptKWAesGetCtx(transform);
    xmlSecAssert(ctx != NULL);

    if(ctx->cipherHandle != NULL) {
        gcry_cipher_close(ctx->cipherHandle);
        ctx->cipherHandle = NULL;
    }
    xmlSecTransformKWRfc3394Finalize(transform, &(ctx->parentCtx));
    memset(ctx, 0, sizeof(xmlSecGCryptKWAesCtx));
}

static int
xmlSecGCryptKWAesSetKeyReq(xmlSecTransformPtr transform, xmlSecKeyReqPtr keyReq) {
    xmlSecGCryptKWAesCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecGCryptKWAesCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecGCryptKWAesSize), -1);

    ctx = xmlSecGCryptKWAesGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    ret = xmlSecTransformKWRfc3394SetKeyReq(transform, &(ctx->parentCtx), keyReq);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformKWRfc3394SetKeyReq", xmlSecTransformGetName(transform));
        return(-1);
    }
    return(0);
}

static int
xmlSecGCryptKWAesSetKey(xmlSecTransformPtr transform, xmlSecKeyPtr key) {
    xmlSecGCryptKWAesCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecGCryptKWAesCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecGCryptKWAesSize), -1);

    ctx = xmlSecGCryptKWAesGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    ret = xmlSecTransformKWRfc3394SetKey(transform, &(ctx->parentCtx), key);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformKWRfc3394SetKey", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* a cached cipher handle (if any) was initialized with the previous key;
       close it so it is re-opened with the new key on the next block operation */
    if(ctx->cipherHandle != NULL) {
        gcry_cipher_close(ctx->cipherHandle);
        ctx->cipherHandle = NULL;
    }

    return(0);
}

static int
xmlSecGCryptKWAesExecute(xmlSecTransformPtr transform, int last,
                         xmlSecTransformCtxPtr transformCtx XMLSEC_ATTRIBUTE_UNUSED) {
    xmlSecGCryptKWAesCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecGCryptKWAesCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecGCryptKWAesSize), -1);
    XMLSEC_UNREFERENCED(transformCtx);

    ctx = xmlSecGCryptKWAesGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    ret = xmlSecTransformKWRfc3394Execute(transform, &(ctx->parentCtx), last);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformKWRfc3394Execute", xmlSecTransformGetName(transform));
        return(-1);
    }

    return(0);
}


static xmlSecTransformKlass xmlSecGCryptKWAes128Klass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecGCryptKWAesSize,                      /* xmlSecSize objSize */

    xmlSecNameKWAes128,                         /* const xmlChar* name; */
    xmlSecHrefKWAes128,                         /* const xmlChar* href; */
    xmlSecTransformUsageEncryptionMethod,       /* xmlSecTransformUsage usage; */

    xmlSecGCryptKWAesInitialize,                /* xmlSecTransformInitializeMethod initialize; */
    xmlSecGCryptKWAesFinalize,                  /* xmlSecTransformFinalizeMethod finalize; */
    NULL,                                       /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    xmlSecGCryptKWAesSetKeyReq,                 /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    xmlSecGCryptKWAesSetKey,                    /* xmlSecTransformSetKeyMethod setKey; */
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecGCryptKWAesExecute,                   /* xmlSecTransformExecuteMethod execute; */
    NULL,                                       /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief The AES-128 key wrapper transform klass.
 * @return AES-128 key wrapper transform klass.
 */
xmlSecTransformId
xmlSecGCryptTransformKWAes128GetKlass(void) {
    return(&xmlSecGCryptKWAes128Klass);
}

static xmlSecTransformKlass xmlSecGCryptKWAes192Klass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecGCryptKWAesSize,                      /* xmlSecSize objSize */

    xmlSecNameKWAes192,                         /* const xmlChar* name; */
    xmlSecHrefKWAes192,                         /* const xmlChar* href; */
    xmlSecTransformUsageEncryptionMethod,       /* xmlSecTransformUsage usage; */

    xmlSecGCryptKWAesInitialize,                /* xmlSecTransformInitializeMethod initialize; */
    xmlSecGCryptKWAesFinalize,                  /* xmlSecTransformFinalizeMethod finalize; */
    NULL,                                       /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    xmlSecGCryptKWAesSetKeyReq,                 /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    xmlSecGCryptKWAesSetKey,                    /* xmlSecTransformSetKeyMethod setKey; */
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecGCryptKWAesExecute,                   /* xmlSecTransformExecuteMethod execute; */
    NULL,                                       /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */
    NULL,                                       /* void* reserved1; */
};


/**
 * @brief The AES-192 key wrapper transform klass.
 * @return AES-192 key wrapper transform klass.
 */
xmlSecTransformId
xmlSecGCryptTransformKWAes192GetKlass(void) {
    return(&xmlSecGCryptKWAes192Klass);
}

static xmlSecTransformKlass xmlSecGCryptKWAes256Klass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecGCryptKWAesSize,                      /* xmlSecSize objSize */

    xmlSecNameKWAes256,                         /* const xmlChar* name; */
    xmlSecHrefKWAes256,                         /* const xmlChar* href; */
    xmlSecTransformUsageEncryptionMethod,       /* xmlSecTransformUsage usage; */

    xmlSecGCryptKWAesInitialize,                /* xmlSecTransformInitializeMethod initialize; */
    xmlSecGCryptKWAesFinalize,                  /* xmlSecTransformFinalizeMethod finalize; */
    NULL,                                       /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    xmlSecGCryptKWAesSetKeyReq,                 /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    xmlSecGCryptKWAesSetKey,                    /* xmlSecTransformSetKeyMethod setKey; */
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecGCryptKWAesExecute,                   /* xmlSecTransformExecuteMethod execute; */
    NULL,                                       /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief The AES-256 key wrapper transform klass.
 * @return AES-256 key wrapper transform klass.
 */
xmlSecTransformId
xmlSecGCryptTransformKWAes256GetKlass(void) {
    return(&xmlSecGCryptKWAes256Klass);
}

/******************************************************************************
 *
 * RFC 3394 KW encrypt/decrypt implementation
 *
 *****************************************************************************/
static const unsigned char xmlSecGCryptKWRfc3394ZeroIv[XMLSEC_KW_RFC3394_BLOCK_SIZE] =
    { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };

/**
 * @brief Opens the cached cipher handle and sets the key.
 *
 * The cipher handle is opened once and reused across all block operations of a
 * transform, so that the AES key expansion performed by gcry_cipher_setkey()
 * happens only once instead of once per block. The handle is closed by
 * xmlSecGCryptKWAesFinalize(), or when a new key is set via
 * xmlSecGCryptKWAesSetKey().
 *
 * @param ctx the AES KW transform context.
 * @return 0 on success, -1 otherwise.
 */
static int
xmlSecGCryptKWAesInitCipher(xmlSecGCryptKWAesCtxPtr ctx) {
    xmlSecByte* keyData;
    xmlSecSize keySize;
    gcry_error_t err;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->cipherHandle == NULL, -1);
    xmlSecAssert2(ctx->parentCtx.keyExpectedSize > 0, -1);

    keyData = xmlSecBufferGetData(&(ctx->parentCtx.keyBuffer));
    keySize = xmlSecBufferGetSize(&(ctx->parentCtx.keyBuffer));
    xmlSecAssert2(keyData != NULL, -1);
    xmlSecAssert2(keySize > 0, -1);
    xmlSecAssert2(ctx->parentCtx.keyExpectedSize == keySize, -1);

    err = gcry_cipher_open(&(ctx->cipherHandle), ctx->cipher, ctx->mode, ctx->flags);
    if(err != GPG_ERR_NO_ERROR) {
        xmlSecGCryptError("gcry_cipher_open", err, NULL);
        return(-1);
    }

    err = gcry_cipher_setkey(ctx->cipherHandle, keyData, keySize);
    if(err != GPG_ERR_NO_ERROR) {
        xmlSecGCryptError("gcry_cipher_setkey", err, NULL);
        gcry_cipher_close(ctx->cipherHandle);
        ctx->cipherHandle = NULL;
        return(-1);
    }

    /* done */
    return(0);
}

static int
xmlSecGCryptKWAesBlockEncrypt(xmlSecTransformPtr transform, const xmlSecByte * in, xmlSecSize inSize,
                                xmlSecByte * out, xmlSecSize outSize,
                                xmlSecSize * outWritten) {
    xmlSecGCryptKWAesCtxPtr ctx;
    xmlSecByte tmp[XMLSEC_KW_RFC3394_BLOCK_SIZE];
    const xmlSecByte* src;
    gcry_error_t err;
    int ret;

    xmlSecAssert2(xmlSecGCryptKWAesCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecGCryptKWAesSize), -1);
    xmlSecAssert2(in != NULL, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2(outWritten != NULL, -1);

    ctx = xmlSecGCryptKWAesGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->blockSize > 0, -1);
    xmlSecAssert2(inSize == ctx->blockSize, -1);
    xmlSecAssert2(outSize >= ctx->blockSize, -1);

    if(ctx->cipherHandle == NULL) {
        ret = xmlSecGCryptKWAesInitCipher(ctx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecGCryptKWAesInitCipher", xmlSecTransformGetName(transform));
            return(-1);
        }
    }
    xmlSecAssert2(ctx->cipherHandle != NULL, -1);

    /* use zero IV and CBC mode to ensure we get the result as-is */
    err = gcry_cipher_setiv(ctx->cipherHandle, xmlSecGCryptKWRfc3394ZeroIv, sizeof(xmlSecGCryptKWRfc3394ZeroIv));
    if(err != GPG_ERR_NO_ERROR) {
        xmlSecGCryptError("gcry_cipher_setiv", err, NULL);
        return(-1);
    }

    /* libgcrypt documents in-place operation only for in == NULL, so when
       the input and output are the same buffer, stage the block through a
       scratch buffer; the buffer must stay in scope for the duration of the
       call */
    src = in;
    if(in == out) {
        memcpy(tmp, in, sizeof(tmp));
        src = tmp;
    }
    err = gcry_cipher_encrypt(ctx->cipherHandle, out, outSize, src, inSize);
    if(err != GPG_ERR_NO_ERROR) {
        xmlSecGCryptError("gcry_cipher_encrypt", err, NULL);
        if(src == tmp) {
            xmlSecMemCleanse(tmp, sizeof(tmp));
        }
        return(-1);
    }

    /* success */
    (*outWritten) = ctx->blockSize;
    if(src == tmp) {
        xmlSecMemCleanse(tmp, sizeof(tmp));
    }
    return(0);
}

static int
xmlSecGCryptKWAesBlockDecrypt(xmlSecTransformPtr transform, const xmlSecByte * in, xmlSecSize inSize,
                                xmlSecByte * out, xmlSecSize outSize,
                                xmlSecSize * outWritten) {
    xmlSecGCryptKWAesCtxPtr ctx;
    xmlSecByte tmp[XMLSEC_KW_RFC3394_BLOCK_SIZE];
    const xmlSecByte* src;
    gcry_error_t err;
    int ret;

    xmlSecAssert2(xmlSecGCryptKWAesCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecGCryptKWAesSize), -1);
    xmlSecAssert2(in != NULL, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2(outWritten != NULL, -1);

    ctx = xmlSecGCryptKWAesGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->blockSize > 0, -1);
    xmlSecAssert2(inSize == ctx->blockSize, -1);
    xmlSecAssert2(outSize >= ctx->blockSize, -1);

    if(ctx->cipherHandle == NULL) {
        ret = xmlSecGCryptKWAesInitCipher(ctx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecGCryptKWAesInitCipher", xmlSecTransformGetName(transform));
            return(-1);
        }
    }
    xmlSecAssert2(ctx->cipherHandle != NULL, -1);

    /* use zero IV and CBC mode to ensure we get the result as-is */
    err = gcry_cipher_setiv(ctx->cipherHandle, xmlSecGCryptKWRfc3394ZeroIv, sizeof(xmlSecGCryptKWRfc3394ZeroIv));
    if(err != GPG_ERR_NO_ERROR) {
        xmlSecGCryptError("gcry_cipher_setiv", err, NULL);
        return(-1);
    }

    /* libgcrypt documents in-place operation only for in == NULL, so when
       the input and output are the same buffer, stage the block through a
       scratch buffer; the buffer must stay in scope for the duration of the
       call */
    src = in;
    if(in == out) {
        memcpy(tmp, in, sizeof(tmp));
        src = tmp;
    }
    err = gcry_cipher_decrypt(ctx->cipherHandle, out, outSize, src, inSize);
    if(err != GPG_ERR_NO_ERROR) {
        xmlSecGCryptError("gcry_cipher_decrypt", err, NULL);
        if(src == tmp) {
            xmlSecMemCleanse(tmp, sizeof(tmp));
        }
        return(-1);
    }

    /* success */
    (*outWritten) = ctx->blockSize;
    if(src == tmp) {
        xmlSecMemCleanse(tmp, sizeof(tmp));
    }
    return(0);
}

#else /* XMLSEC_NO_AES */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* XMLSEC_NO_AES */
