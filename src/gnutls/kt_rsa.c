/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_gnutls_crypto
 * @brief RSA Key Transport transforms implementation for GnuTLS.
 */
#include "globals.h"

#ifndef XMLSEC_NO_RSA

#include <string.h>

#include <gnutls/gnutls.h>
#include <gnutls/abstract.h>
#include <gnutls/crypto.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>
#include <xmlsec/private/keys.h>
#include <xmlsec/private/transforms.h>
#include <xmlsec/errors.h>
#include <xmlsec/private.h>

#include <xmlsec/gnutls/crypto.h>

#include "../cast_helpers.h"
#include "../transform_helpers.h"

/******************************************************************************
 *
 * Key transport transforms context
 *
 *****************************************************************************/
typedef struct _xmlSecGnuTLSKeyTransportCtx       xmlSecGnuTLSKeyTransportCtx;
typedef struct _xmlSecGnuTLSKeyTransportCtx*      xmlSecGnuTLSKeyTransportCtxPtr;

struct _xmlSecGnuTLSKeyTransportCtx {
    xmlSecKeyDataId     keyId;
    xmlSecKeyDataPtr    keyData;
};

/******************************************************************************
 *
 * Key transport transform
 *
 *****************************************************************************/
XMLSEC_TRANSFORM_DECLARE(GnuTLSKeyTransport, xmlSecGnuTLSKeyTransportCtx)
#define xmlSecGnuTLSKeyTransportSize XMLSEC_TRANSFORM_SIZE(GnuTLSKeyTransport)

#ifndef XMLSEC_NO_RSA_PKCS15

static int      xmlSecGnuTLSKeyTransportInitialize      (xmlSecTransformPtr transform);
static void     xmlSecGnuTLSKeyTransportFinalize        (xmlSecTransformPtr transform);
static int      xmlSecGnuTLSKeyTransportSetKeyReq       (xmlSecTransformPtr transform,
                                                          xmlSecKeyReqPtr keyReq);
static int      xmlSecGnuTLSKeyTransportSetKey          (xmlSecTransformPtr transform,
                                                          xmlSecKeyPtr key);
static int      xmlSecGnuTLSKeyTransportExecute         (xmlSecTransformPtr transform,
                                                          int last,
                                                          xmlSecTransformCtxPtr transformCtx);

static int
xmlSecGnuTLSKeyTransportCheckId(xmlSecTransformPtr transform) {
    if(xmlSecTransformCheckId(transform, xmlSecGnuTLSTransformRsaPkcs1Id)) {
        return(1);
    }

    /* not found */
    return(0);
}

static int
xmlSecGnuTLSKeyTransportInitialize(xmlSecTransformPtr transform) {
    xmlSecGnuTLSKeyTransportCtxPtr ctx;

    xmlSecAssert2(xmlSecGnuTLSKeyTransportCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecGnuTLSKeyTransportSize), -1);

    ctx = xmlSecGnuTLSKeyTransportGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    /* initialize context */
    memset(ctx, 0, sizeof(xmlSecGnuTLSKeyTransportCtx));

    if(transform->id == xmlSecGnuTLSTransformRsaPkcs1Id) {
        ctx->keyId = xmlSecGnuTLSKeyDataRsaId;
    } else

    /* not found */
    {
        xmlSecInvalidTransformError(transform);
        return(-1);
    }

    /* done */
    return(0);
}

static void
xmlSecGnuTLSKeyTransportFinalize(xmlSecTransformPtr transform) {
    xmlSecGnuTLSKeyTransportCtxPtr ctx;

    xmlSecAssert(xmlSecGnuTLSKeyTransportCheckId(transform));
    xmlSecAssert(xmlSecTransformCheckSize(transform, xmlSecGnuTLSKeyTransportSize));

    ctx = xmlSecGnuTLSKeyTransportGetCtx(transform);
    xmlSecAssert(ctx != NULL);

    if(ctx->keyData != NULL) {
        xmlSecKeyDataDestroy(ctx->keyData);
    }
    memset(ctx, 0, sizeof(xmlSecGnuTLSKeyTransportCtx));
}

static int
xmlSecGnuTLSKeyTransportSetKeyReq(xmlSecTransformPtr transform, xmlSecKeyReqPtr keyReq) {
    xmlSecGnuTLSKeyTransportCtxPtr ctx;

    xmlSecAssert2(xmlSecGnuTLSKeyTransportCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecGnuTLSKeyTransportSize), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationEncrypt) || (transform->operation == xmlSecTransformOperationDecrypt), -1);
    xmlSecAssert2(keyReq != NULL, -1);

    ctx = xmlSecGnuTLSKeyTransportGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    keyReq->keyId = ctx->keyId;
    if(transform->operation == xmlSecTransformOperationEncrypt) {
        keyReq->keyUsage = xmlSecKeyUsageEncrypt;
        keyReq->keyType  = xmlSecKeyDataTypePublic;
    } else {
        keyReq->keyUsage = xmlSecKeyUsageDecrypt;
        keyReq->keyType  = xmlSecKeyDataTypePrivate;
    }

    return(0);
}

static int
xmlSecGnuTLSKeyTransportSetKey(xmlSecTransformPtr transform, xmlSecKeyPtr key) {
    xmlSecGnuTLSKeyTransportCtxPtr ctx = NULL;
    xmlSecKeyDataPtr  value = NULL;

    xmlSecAssert2(xmlSecGnuTLSKeyTransportCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecGnuTLSKeyTransportSize), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationEncrypt) || (transform->operation == xmlSecTransformOperationDecrypt), -1);
    xmlSecAssert2(key != NULL, -1);

    ctx = xmlSecGnuTLSKeyTransportGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->keyData == NULL, -1);

    value = xmlSecKeyGetValue(key);
    xmlSecAssert2(value != NULL, -1);

    ctx->keyData = xmlSecKeyDataDuplicate(value);
    if(ctx->keyData == NULL) {
        xmlSecInternalError("xmlSecKeyDataDuplicate", xmlSecTransformGetName(transform));
        return(-1);
    }

    return(0);
}

static int
xmlSecGnuTLSKeyTransportEncrypt(
    xmlSecTransformPtr transform,
    xmlSecGnuTLSKeyTransportCtxPtr ctx,
    xmlSecBufferPtr inBuf,
    xmlSecBufferPtr outBuf
) {
    gnutls_pubkey_t pubkey;
    gnutls_datum_t plaintext;
    gnutls_datum_t encrypted = { NULL, 0 };
    xmlSecSize keySize;
    xmlSecSize maxPlaintextSize;
    xmlSecSize inSize;
    int ret;
    int err;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->keyData != NULL, -1);
    xmlSecAssert2(inBuf != NULL, -1);
    xmlSecAssert2(outBuf != NULL, -1);

    inSize = xmlSecBufferGetSize(inBuf);
    xmlSecAssert2(inSize > 0, -1);

    /* get key */
    pubkey = xmlSecGnuTLSKeyDataRsaGetPublicKey(ctx->keyData);
    if(pubkey == NULL) {
        xmlSecInternalError("xmlSecGnuTLSKeyDataRsaGetPublicKey", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* check that the input fits into the key
     * (PKCS#1 v1.5: the maximum plaintext size is the key size - 11) */
    keySize = xmlSecKeyDataGetSize(ctx->keyData);
    keySize = XMLSEC_BITS_TO_BYTES(keySize);
    if(keySize <= 11) {
        xmlSecInternalError2("xmlSecGnuTLSKeyTransportEncrypt", xmlSecTransformGetName(transform),
            "key size is too small for the PKCS#1 v1.5 padding: keySize=" XMLSEC_SIZE_FMT, keySize);
        return(-1);
    }
    maxPlaintextSize = keySize - 11;
    if(inSize > maxPlaintextSize) {
        xmlSecInvalidSizeMoreThanError("Input data", inSize, maxPlaintextSize, xmlSecTransformGetName(transform));
        return(-1);
    }

    /* encrypt: gnutls_pubkey_encrypt_data uses PKCS#1 v1.5 padding by default */
    plaintext.data = xmlSecBufferGetData(inBuf);
    XMLSEC_SAFE_CAST_SIZE_TO_UINT(inSize, plaintext.size, return(-1), NULL);
    err = gnutls_pubkey_encrypt_data(pubkey,
        0 /* flags */,
        &plaintext,
        &encrypted);
    if((err != GNUTLS_E_SUCCESS) || (encrypted.data == NULL)) {
        xmlSecGnuTLSError("gnutls_pubkey_encrypt_data", err, xmlSecTransformGetName(transform));
        return(-1);
    }

    /* append the ciphertext (the size is equal to the key size) */
    ret = xmlSecBufferAppend(outBuf, encrypted.data, encrypted.size);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferAppend", xmlSecTransformGetName(transform));
        gnutls_free(encrypted.data);
        return(-1);
    }
    gnutls_free(encrypted.data);

    /* success */
    return(0);
}

static int
xmlSecGnuTLSKeyTransportDecrypt(
    xmlSecTransformPtr transform,
    xmlSecGnuTLSKeyTransportCtxPtr ctx,
    xmlSecBufferPtr inBuf,
    xmlSecBufferPtr outBuf
) {
    gnutls_privkey_t privkey;
    gnutls_datum_t ciphertext;
    gnutls_datum_t plaintext = { NULL, 0 };
    xmlSecSize keySize;
    xmlSecSize inSize;
    int ret;
    int err;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->keyData != NULL, -1);
    xmlSecAssert2(inBuf != NULL, -1);
    xmlSecAssert2(outBuf != NULL, -1);

    inSize = xmlSecBufferGetSize(inBuf);
    xmlSecAssert2(inSize > 0, -1);

    /* get key */
    privkey = xmlSecGnuTLSKeyDataRsaGetPrivateKey(ctx->keyData);
    if(privkey == NULL) {
        xmlSecInternalError("xmlSecGnuTLSKeyDataRsaGetPrivateKey", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* check that the ciphertext size matches the key size */
    keySize = xmlSecKeyDataGetSize(ctx->keyData);
    keySize = XMLSEC_BITS_TO_BYTES(keySize);
    if(keySize == 0) {
        xmlSecInternalError("xmlSecKeyDataGetSize", xmlSecTransformGetName(transform));
        return(-1);
    }
    if(inSize != keySize) {
        xmlSecInvalidSizeError("Input data", inSize, keySize, xmlSecTransformGetName(transform));
        return(-1);
    }

    /* decrypt: gnutls_privkey_decrypt_data uses PKCS#1 v1.5 padding by default */
    ciphertext.data = xmlSecBufferGetData(inBuf);
    XMLSEC_SAFE_CAST_SIZE_TO_UINT(inSize, ciphertext.size, return(-1), NULL);
    err = gnutls_privkey_decrypt_data(privkey,
        0 /* flags */,
        &ciphertext,
        &plaintext);
    if((err != GNUTLS_E_SUCCESS) || (plaintext.data == NULL)) {
        xmlSecGnuTLSError("gnutls_privkey_decrypt_data", err, xmlSecTransformGetName(transform));
        return(-1);
    }

    /* add to output */
    ret = xmlSecBufferAppend(outBuf, plaintext.data, plaintext.size);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferAppend", xmlSecTransformGetName(transform));
        xmlSecMemCleanse(plaintext.data, plaintext.size);
        gnutls_free(plaintext.data);
        return(-1);
    }
    xmlSecMemCleanse(plaintext.data, plaintext.size);
    gnutls_free(plaintext.data);

    /* decrypted buffer contains key */
    xmlSecBufferMakeSecure(outBuf);

    /* success */
    return(0);
}

static int
xmlSecGnuTLSKeyTransportExecute(xmlSecTransformPtr transform, int last,
                                 xmlSecTransformCtxPtr transformCtx XMLSEC_ATTRIBUTE_UNUSED) {
    xmlSecGnuTLSKeyTransportCtxPtr ctx = NULL;
    xmlSecBufferPtr inBuf, outBuf;
    xmlSecSize inSize, outSize;
    int ret;

    xmlSecAssert2(xmlSecGnuTLSKeyTransportCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecGnuTLSKeyTransportSize), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationEncrypt) || (transform->operation == xmlSecTransformOperationDecrypt), -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecGnuTLSKeyTransportGetCtx(transform);
    if(ctx == NULL) {
        xmlSecInternalError("xmlSecGnuTLSKeyTransportGetCtx", xmlSecTransformGetName(transform));
        return(-1);
    }

    inBuf = &(transform->inBuf);
    outBuf = &(transform->outBuf);
    inSize = xmlSecBufferGetSize(inBuf);
    outSize = xmlSecBufferGetSize(outBuf);

    if(transform->status == xmlSecTransformStatusNone) {
        transform->status = xmlSecTransformStatusWorking;
    }

    /* KT transform requires the complete input buffer (key) */
    if((transform->status == xmlSecTransformStatusWorking) && (last != 0)) {
        xmlSecAssert2(outSize == 0, -1);

        if(inSize == 0) {
            xmlSecInvalidTransformStatusError(transform);
            return(-1);
        }

        if(transform->operation == xmlSecTransformOperationEncrypt) {
            ret = xmlSecGnuTLSKeyTransportEncrypt(transform, ctx, inBuf, outBuf);
            if(ret < 0) {
                xmlSecInternalError("xmlSecGnuTLSKeyTransportEncrypt", xmlSecTransformGetName(transform));
                return(-1);
            }
        } else {
            ret = xmlSecGnuTLSKeyTransportDecrypt(transform, ctx, inBuf, outBuf);
            if(ret < 0) {
                xmlSecInternalError("xmlSecGnuTLSKeyTransportDecrypt", xmlSecTransformGetName(transform));
                return(-1);
            }
        }

        /* remove all data */
        ret = xmlSecBufferRemoveHead(inBuf, inSize);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBufferRemoveHead", xmlSecTransformGetName(transform),
                "size=" XMLSEC_SIZE_FMT, inSize);
            return(-1);
        }
        inSize = 0;
        transform->status = xmlSecTransformStatusFinished;
    }

    if(transform->status == xmlSecTransformStatusFinished) {
        if(inSize != 0) {
            xmlSecInvalidTransformStatusError2(transform,
                    "More data available in the input buffer");
            return(-1);
        }
    }

    return(0);
}

static xmlSecTransformKlass xmlSecGnuTLSRsaPkcs1Klass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecGnuTLSKeyTransportSize,               /* xmlSecSize objSize */

    xmlSecNameRsaPkcs1,                         /* const xmlChar* name; */
    xmlSecHrefRsaPkcs1,                         /* const xmlChar* href; */
    xmlSecTransformUsageEncryptionMethod,       /* xmlSecTransformUsage usage; */

    xmlSecGnuTLSKeyTransportInitialize,         /* xmlSecTransformInitializeMethod initialize; */
    xmlSecGnuTLSKeyTransportFinalize,           /* xmlSecTransformFinalizeMethod finalize; */
    NULL,                                       /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    xmlSecGnuTLSKeyTransportSetKeyReq,          /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    xmlSecGnuTLSKeyTransportSetKey,             /* xmlSecTransformSetKeyMethod setKey; */
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecGnuTLSKeyTransportExecute,            /* xmlSecTransformExecuteMethod execute; */

    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief The RSA-PKCS1 key transport transform klass.
 * @return RSA-PKCS1 key transport transform klass.
 */
xmlSecTransformId
xmlSecGnuTLSTransformRsaPkcs1GetKlass(void) {
    return(&xmlSecGnuTLSRsaPkcs1Klass);
}

#endif /* XMLSEC_NO_RSA_PKCS15 */

#ifndef XMLSEC_NO_RSA_OAEP
/******************************************************************************
 *
 * RSA OAEP key transport context
 *
 *****************************************************************************/
typedef struct _xmlSecGnuTLSRsaOaepCtx         xmlSecGnuTLSRsaOaepCtx,
                                                *xmlSecGnuTLSRsaOaepCtxPtr;
struct _xmlSecGnuTLSRsaOaepCtx {
    xmlSecKeyDataId                         keyId;
    xmlSecKeyDataPtr                        keyData;
    gnutls_digest_algorithm_t               digestAlg;  /* OAEP hash; also used for MGF1 */
    xmlSecBuffer                            oaepParams; /* label */
};

/******************************************************************************
 *
 * RSA OAEP key transport transform (XMLEnc 1.0 and 1.1)
 *
 *****************************************************************************/
XMLSEC_TRANSFORM_DECLARE(GnuTLSRsaOaep, xmlSecGnuTLSRsaOaepCtx)
#define xmlSecGnuTLSRsaOaepSize XMLSEC_TRANSFORM_SIZE(GnuTLSRsaOaep)

static int      xmlSecGnuTLSRsaOaepCheckId    (xmlSecTransformPtr transform);
static int      xmlSecGnuTLSRsaOaepInitialize  (xmlSecTransformPtr transform);
static void     xmlSecGnuTLSRsaOaepFinalize    (xmlSecTransformPtr transform);
static int      xmlSecGnuTLSRsaOaepNodeRead    (xmlSecTransformPtr transform,
                                                xmlNodePtr node,
                                                xmlSecTransformCtxPtr transformCtx);
static int      xmlSecGnuTLSRsaOaepSetKeyReq   (xmlSecTransformPtr transform,
                                                xmlSecKeyReqPtr keyReq);
static int      xmlSecGnuTLSRsaOaepSetKey      (xmlSecTransformPtr transform,
                                                xmlSecKeyPtr key);
static int      xmlSecGnuTLSRsaOaepExecute     (xmlSecTransformPtr transform,
                                                int last,
                                                xmlSecTransformCtxPtr transformCtx);

static int
xmlSecGnuTLSRsaOaepCheckId(xmlSecTransformPtr transform) {
    if(xmlSecTransformCheckId(transform, xmlSecGnuTLSTransformRsaOaepId)) {
        return(1);
    } else if(xmlSecTransformCheckId(transform, xmlSecGnuTLSTransformRsaOaepEnc11Id)) {
        return(1);
    }
    return(0);
}

static int
xmlSecGnuTLSRsaOaepInitialize(xmlSecTransformPtr transform) {
    xmlSecGnuTLSRsaOaepCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecGnuTLSRsaOaepCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecGnuTLSRsaOaepSize), -1);

    ctx = xmlSecGnuTLSRsaOaepGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    memset(ctx, 0, sizeof(xmlSecGnuTLSRsaOaepCtx));

    ctx->keyId      = xmlSecGnuTLSKeyDataRsaId;
#ifndef XMLSEC_NO_SHA1
    ctx->digestAlg  = GNUTLS_DIG_SHA1; /* default per XMLEnc spec */
#endif /* XMLSEC_NO_SHA1 */

    ret = xmlSecBufferInitialize(&(ctx->oaepParams), 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize", xmlSecTransformGetName(transform));
        return(-1);
    }
    return(0);
}

static void
xmlSecGnuTLSRsaOaepFinalize(xmlSecTransformPtr transform) {
    xmlSecGnuTLSRsaOaepCtxPtr ctx;

    xmlSecAssert(xmlSecGnuTLSRsaOaepCheckId(transform));
    xmlSecAssert(xmlSecTransformCheckSize(transform, xmlSecGnuTLSRsaOaepSize));

    ctx = xmlSecGnuTLSRsaOaepGetCtx(transform);
    xmlSecAssert(ctx != NULL);

    if(ctx->keyData != NULL) {
        xmlSecKeyDataDestroy(ctx->keyData);
        ctx->keyData = NULL;
    }
    xmlSecBufferFinalize(&(ctx->oaepParams));
    memset(ctx, 0, sizeof(xmlSecGnuTLSRsaOaepCtx));
}

static int
xmlSecGnuTLSRsaOaepNodeRead(xmlSecTransformPtr transform, xmlNodePtr node,
                             xmlSecTransformCtxPtr transformCtx XMLSEC_ATTRIBUTE_UNUSED) {
    xmlSecGnuTLSRsaOaepCtxPtr ctx;
    xmlSecTransformRsaOaepParams oaepParams;
    gnutls_digest_algorithm_t digestAlg;
    gnutls_digest_algorithm_t mgf1DigestAlg;
    int ret;

    xmlSecAssert2(xmlSecGnuTLSRsaOaepCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecGnuTLSRsaOaepSize), -1);
    xmlSecAssert2(node != NULL, -1);
    XMLSEC_UNREFERENCED(transformCtx);

    ctx = xmlSecGnuTLSRsaOaepGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(xmlSecBufferGetSize(&(ctx->oaepParams)) == 0, -1);

    ret = xmlSecTransformRsaOaepParamsInitialize(&oaepParams);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformRsaOaepParamsInitialize",
            xmlSecTransformGetName(transform));
        return(-1);
    }

    ret = xmlSecTransformRsaOaepParamsRead(&oaepParams, node);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformRsaOaepParamsRead",
            xmlSecTransformGetName(transform));
        xmlSecTransformRsaOaepParamsFinalize(&oaepParams);
        return(-1);
    }

    /* map OAEP digest algorithm URI to gnutls_digest_algorithm_t */
    if(oaepParams.digestAlgorithm == NULL) {
#ifndef XMLSEC_NO_SHA1
        digestAlg = GNUTLS_DIG_SHA1;
#else  /* XMLSEC_NO_SHA1 */
        xmlSecOtherError(XMLSEC_ERRORS_R_DISABLED, NULL,
            "No OAEP digest algorithm is specified and the default SHA1 digest is disabled");
        xmlSecTransformRsaOaepParamsFinalize(&oaepParams);
        return(-1);
#endif /* XMLSEC_NO_SHA1 */
    } else
#ifndef XMLSEC_NO_SHA1
    if(xmlStrcmp(oaepParams.digestAlgorithm, xmlSecHrefSha1) == 0) {
        digestAlg = GNUTLS_DIG_SHA1;
    } else
#endif /* XMLSEC_NO_SHA1 */
#ifndef XMLSEC_NO_SHA224
    if(xmlStrcmp(oaepParams.digestAlgorithm, xmlSecHrefSha224) == 0) {
        digestAlg = GNUTLS_DIG_SHA224;
    } else
#endif /* XMLSEC_NO_SHA224 */
#ifndef XMLSEC_NO_SHA256
    if(xmlStrcmp(oaepParams.digestAlgorithm, xmlSecHrefSha256) == 0) {
        digestAlg = GNUTLS_DIG_SHA256;
    } else
#endif /* XMLSEC_NO_SHA256 */
#ifndef XMLSEC_NO_SHA384
    if(xmlStrcmp(oaepParams.digestAlgorithm, xmlSecHrefSha384) == 0) {
        digestAlg = GNUTLS_DIG_SHA384;
    } else
#endif /* XMLSEC_NO_SHA384 */
#ifndef XMLSEC_NO_SHA512
    if(xmlStrcmp(oaepParams.digestAlgorithm, xmlSecHrefSha512) == 0) {
        digestAlg = GNUTLS_DIG_SHA512;
    } else
#endif /* XMLSEC_NO_SHA512 */
    {
        xmlSecInvalidTransformError2(transform,
            "digest algorithm=\"%s\" is not supported for rsa/oaep",
            xmlSecErrorsSafeString(oaepParams.digestAlgorithm));
        xmlSecTransformRsaOaepParamsFinalize(&oaepParams);
        return(-1);
    }

    /* GnuTLS uses the same digest for both OAEP hash and MGF1 hash.
     * Per XMLEnc 1.1 (section 5.5.2), an absent MGF element defaults to
     * MGF1 with SHA1. Since GnuTLS requires the MGF1 digest to equal the
     * OAEP digest, let the check below reject configurations it cannot
     * handle with a clear error. */
    if(oaepParams.mgf1DigestAlgorithm == NULL) {
        /* no MGF1 specified: default to SHA1 per XMLEnc 1.1 */
#ifndef XMLSEC_NO_SHA1
        mgf1DigestAlg = GNUTLS_DIG_SHA1;
#else  /* XMLSEC_NO_SHA1 */
        xmlSecOtherError(XMLSEC_ERRORS_R_DISABLED, NULL,
            "No MGF1 digest algorithm is specified and the default SHA1 digest is disabled");
        xmlSecTransformRsaOaepParamsFinalize(&oaepParams);
        return(-1);
#endif /* XMLSEC_NO_SHA1 */
    } else
#ifndef XMLSEC_NO_SHA1
    if(xmlStrcmp(oaepParams.mgf1DigestAlgorithm, xmlSecHrefMgf1Sha1) == 0) {
        mgf1DigestAlg = GNUTLS_DIG_SHA1;
    } else
#endif /* XMLSEC_NO_SHA1 */
#ifndef XMLSEC_NO_SHA224
    if(xmlStrcmp(oaepParams.mgf1DigestAlgorithm, xmlSecHrefMgf1Sha224) == 0) {
        mgf1DigestAlg = GNUTLS_DIG_SHA224;
    } else
#endif /* XMLSEC_NO_SHA224 */
#ifndef XMLSEC_NO_SHA256
    if(xmlStrcmp(oaepParams.mgf1DigestAlgorithm, xmlSecHrefMgf1Sha256) == 0) {
        mgf1DigestAlg = GNUTLS_DIG_SHA256;
    } else
#endif /* XMLSEC_NO_SHA256 */
#ifndef XMLSEC_NO_SHA384
    if(xmlStrcmp(oaepParams.mgf1DigestAlgorithm, xmlSecHrefMgf1Sha384) == 0) {
        mgf1DigestAlg = GNUTLS_DIG_SHA384;
    } else
#endif /* XMLSEC_NO_SHA384 */
#ifndef XMLSEC_NO_SHA512
    if(xmlStrcmp(oaepParams.mgf1DigestAlgorithm, xmlSecHrefMgf1Sha512) == 0) {
        mgf1DigestAlg = GNUTLS_DIG_SHA512;
    } else
#endif /* XMLSEC_NO_SHA512 */
    {
        xmlSecInvalidTransformError2(transform,
            "mgf1 digest algorithm=\"%s\" is not supported for rsa/oaep",
            xmlSecErrorsSafeString(oaepParams.mgf1DigestAlgorithm));
        xmlSecTransformRsaOaepParamsFinalize(&oaepParams);
        return(-1);
    }

    /* GnuTLS limitation: MGF1 digest must equal the OAEP digest */
    if(mgf1DigestAlg != digestAlg) {
        if(oaepParams.mgf1DigestAlgorithm == NULL) {
            if(transform->id == xmlSecGnuTLSTransformRsaOaepId) {
                xmlSecInvalidTransformError2(transform,
                    "the XMLEnc 1.0 transform fixes MGF1 to SHA1, which "
                    "differs from the specified OAEP digest \"%s\", and "
                    "GnuTLS requires the MGF1 digest to equal the OAEP digest",
                    xmlSecErrorsSafeString(oaepParams.digestAlgorithm));
            } else {
                xmlSecInvalidTransformError2(transform,
                    "No MGF1 digest algorithm is specified: the XMLEnc 1.1 default "
                    "(MGF1 with SHA1) differs from the specified OAEP digest \"%s\", "
                    "and GnuTLS requires the MGF1 digest to equal the OAEP digest",
                    xmlSecErrorsSafeString(oaepParams.digestAlgorithm));
            }
        } else {
            xmlSecInvalidTransformError3(transform,
                "GnuTLS does not support different MGF1 and OAEP digests: "
                "mgf1=\"%s\" differs from oaep digest \"%s\"",
                xmlSecErrorsSafeString(oaepParams.mgf1DigestAlgorithm),
                (oaepParams.digestAlgorithm != NULL) ? xmlSecErrorsSafeString(oaepParams.digestAlgorithm)
                                                     : (const char*)xmlSecHrefSha1);
        }
        xmlSecTransformRsaOaepParamsFinalize(&oaepParams);
        return(-1);
    }

    /* GnuTLS cannot perform RSA-OAEP with SHA1 or SHA-224 digests:
     * gnutls_x509_spki_set_rsa_oaep_params accepts them, but
     * gnutls_pubkey_encrypt_data/gnutls_privkey_decrypt_data fail at
     * runtime; reject them early with a clear error instead. */
    if((digestAlg == GNUTLS_DIG_SHA1) || (digestAlg == GNUTLS_DIG_SHA224)) {
        if(transform->id == xmlSecGnuTLSTransformRsaOaepId) {
            /* Per XMLEnc 1.1 (section 5.5.2) the XMLEnc 1.0
             * rsa-oaep-mgf1p identifier fixes MGF1 to SHA1, and GnuTLS
             * requires the MGF1 digest to equal the OAEP digest, so a
             * spec-conformant document for this identifier would need
             * the OAEP digest to be SHA1 as well - which GnuTLS cannot
             * use for RSA-OAEP. (This backend, like the OpenSSL backend,
             * still accepts an explicit MGF element for the 1.0
             * identifier, so rsa-oaep-mgf1p can be used on GnuTLS with a
             * non-SHA1 OAEP digest as long as MGF1 matches it; the merlin
             * conformance tests covering this are disabled for this backend
             * in the test suite.) Only the SHA1/SHA-224 OAEP digest is
             * rejected here. */
            xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_TRANSFORM, NULL,
                "GnuTLS does not support RSA-OAEP with the SHA1 or "
                "SHA-224 digest algorithm: use SHA-256, SHA-384 or "
                "SHA-512 with a matching MGF1 digest instead");
        } else {
            xmlSecInvalidTransformError2(transform,
                "GnuTLS does not support RSA-OAEP with the SHA1 or SHA-224 digest algorithm (%s): "
                "use SHA-256, SHA-384 or SHA-512 instead",
                (oaepParams.digestAlgorithm != NULL) ? xmlSecErrorsSafeString(oaepParams.digestAlgorithm)
                                                     : "SHA1 (default)");
        }
        xmlSecTransformRsaOaepParamsFinalize(&oaepParams);
        return(-1);
    }

    ctx->digestAlg = digestAlg;

    /* transfer the label buffer ownership to ctx */
    xmlSecBufferSwap(&(oaepParams.oaepParams), &(ctx->oaepParams));

    xmlSecTransformRsaOaepParamsFinalize(&oaepParams);
    return(0);
}

static int
xmlSecGnuTLSRsaOaepSetKeyReq(xmlSecTransformPtr transform, xmlSecKeyReqPtr keyReq) {
    xmlSecGnuTLSRsaOaepCtxPtr ctx;

    xmlSecAssert2(xmlSecGnuTLSRsaOaepCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecGnuTLSRsaOaepSize), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationEncrypt) ||
                  (transform->operation == xmlSecTransformOperationDecrypt), -1);
    xmlSecAssert2(keyReq != NULL, -1);

    ctx = xmlSecGnuTLSRsaOaepGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    keyReq->keyId = ctx->keyId;
    if(transform->operation == xmlSecTransformOperationEncrypt) {
        keyReq->keyUsage = xmlSecKeyUsageEncrypt;
        keyReq->keyType  = xmlSecKeyDataTypePublic;
    } else {
        keyReq->keyUsage = xmlSecKeyUsageDecrypt;
        keyReq->keyType  = xmlSecKeyDataTypePrivate;
    }
    return(0);
}

static int
xmlSecGnuTLSRsaOaepSetKey(xmlSecTransformPtr transform, xmlSecKeyPtr key) {
    xmlSecGnuTLSRsaOaepCtxPtr ctx;
    xmlSecKeyDataPtr value;

    xmlSecAssert2(xmlSecGnuTLSRsaOaepCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecGnuTLSRsaOaepSize), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationEncrypt) ||
                  (transform->operation == xmlSecTransformOperationDecrypt), -1);
    xmlSecAssert2(key != NULL, -1);

    ctx = xmlSecGnuTLSRsaOaepGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->keyData == NULL, -1);

    value = xmlSecKeyGetValue(key);
    xmlSecAssert2(value != NULL, -1);

    ctx->keyData = xmlSecKeyDataDuplicate(value);
    if(ctx->keyData == NULL) {
        xmlSecInternalError("xmlSecKeyDataDuplicate", xmlSecTransformGetName(transform));
        return(-1);
    }
    return(0);
}

static int
xmlSecGnuTLSRsaOaepEncrypt(
    xmlSecTransformPtr transform,
    xmlSecGnuTLSRsaOaepCtxPtr ctx,
    xmlSecBufferPtr inBuf,
    xmlSecBufferPtr outBuf
) {
    gnutls_pubkey_t pubkey;
    gnutls_datum_t plaintext;
    gnutls_x509_spki_t spki = NULL;
    gnutls_datum_t encrypted = { NULL, 0 };
    gnutls_datum_t label;
    xmlSecByte *labelData;
    xmlSecSize labelSize;
    xmlSecSize keySize;
    xmlSecSize hashLen;
    xmlSecSize maxPlaintextSize;
    xmlSecSize inSize;
    int ret;
    int err;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->keyData != NULL, -1);
    xmlSecAssert2(inBuf != NULL, -1);
    xmlSecAssert2(outBuf != NULL, -1);

    /* public key */
    pubkey = xmlSecGnuTLSKeyDataRsaGetPublicKey(ctx->keyData);
    if(pubkey == NULL) {
        xmlSecInternalError("xmlSecGnuTLSKeyDataRsaGetPublicKey", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* plaintext */
    inSize = xmlSecBufferGetSize(inBuf);
    xmlSecAssert2(inSize > 0, -1);

    /* check that the input fits into the key
     * (OAEP: the maximum plaintext size is the key size - 2 * hash size - 2) */
    keySize = xmlSecKeyDataGetSize(ctx->keyData);
    keySize = XMLSEC_BITS_TO_BYTES(keySize);
    if(keySize == 0) {
        xmlSecInternalError("xmlSecKeyDataGetSize", xmlSecTransformGetName(transform));
        return(-1);
    }
    hashLen = (xmlSecSize)gnutls_hash_get_len(ctx->digestAlg);
    if(keySize <= (2 * hashLen + 2)) {
        xmlSecInternalError2("xmlSecGnuTLSRsaOaepEncrypt", xmlSecTransformGetName(transform),
            "key size is too small for the OAEP digest: keySize=" XMLSEC_SIZE_FMT, keySize);
        return(-1);
    }
    maxPlaintextSize = keySize - (2 * hashLen + 2);
    if(inSize > maxPlaintextSize) {
        xmlSecInvalidSizeMoreThanError("Input data", inSize, maxPlaintextSize, xmlSecTransformGetName(transform));
        return(-1);
    }

    plaintext.data = xmlSecBufferGetData(inBuf);
    XMLSEC_SAFE_CAST_SIZE_TO_UINT(inSize, plaintext.size, return(-1), NULL);

    /* OAEP label (RFC 8017). The label datum is always passed; a
     * zero-length label (NULL data) selects the empty label (the
     * default). */
    labelData = xmlSecBufferGetData(&(ctx->oaepParams));
    labelSize = xmlSecBufferGetSize(&(ctx->oaepParams));
    xmlSecAssert2((labelData != NULL) || (labelSize == 0), -1);

    label.data = labelData;
    XMLSEC_SAFE_CAST_SIZE_TO_UINT(labelSize, label.size, return(-1), NULL);

    /* initialize SPKI structure */
    err = gnutls_x509_spki_init(&spki);
    if(err != GNUTLS_E_SUCCESS) {
        xmlSecGnuTLSError("gnutls_x509_spki_init", err, xmlSecTransformGetName(transform));
        return(-1);
    }

    err = gnutls_x509_spki_set_rsa_oaep_params(spki, ctx->digestAlg, &label);
    if(err != GNUTLS_E_SUCCESS) {
        xmlSecGnuTLSError("gnutls_x509_spki_set_rsa_oaep_params", err, xmlSecTransformGetName(transform));
        gnutls_x509_spki_deinit(spki);
        return(-1);
    }

    /* configure public key */
    err = gnutls_pubkey_set_spki(pubkey, spki, 0);
    if(err != GNUTLS_E_SUCCESS) {
        xmlSecGnuTLSError("gnutls_pubkey_set_spki", err, xmlSecTransformGetName(transform));
        gnutls_x509_spki_deinit(spki);
        return(-1);
    }

    /* encrypt */
    err = gnutls_pubkey_encrypt_data(pubkey, 0, &plaintext, &encrypted);
    if((err != GNUTLS_E_SUCCESS) || (encrypted.data == NULL)) {
        xmlSecGnuTLSError("gnutls_pubkey_encrypt_data", err, xmlSecTransformGetName(transform));
        gnutls_x509_spki_deinit(spki);
        return(-1);
    }

    /* set output buffer (ciphertext) */
    ret = xmlSecBufferAppend(outBuf, encrypted.data, encrypted.size);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferAppend", xmlSecTransformGetName(transform));
        gnutls_x509_spki_deinit(spki);
        gnutls_free(encrypted.data);
        return(-1);
    }

    /* cleanup */
    gnutls_x509_spki_deinit(spki);
    gnutls_free(encrypted.data);

    return(0);
}

static int
xmlSecGnuTLSRsaOaepDecrypt(
    xmlSecTransformPtr transform,
    xmlSecGnuTLSRsaOaepCtxPtr ctx,
    xmlSecBufferPtr inBuf,
    xmlSecBufferPtr outBuf
) {
    gnutls_privkey_t privkey;
    gnutls_datum_t ciphertext;
    gnutls_x509_spki_t spki = NULL;
    gnutls_datum_t plaintext = { NULL, 0 };
    gnutls_datum_t label;
    xmlSecByte *labelData;
    xmlSecSize labelSize;
    xmlSecSize keySize;
    xmlSecSize hashLen;
    xmlSecSize inSize;
    int ret;
    int err;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->keyData != NULL, -1);
    xmlSecAssert2(inBuf != NULL, -1);
    xmlSecAssert2(outBuf != NULL, -1);

    /* private key */
    privkey = xmlSecGnuTLSKeyDataRsaGetPrivateKey(ctx->keyData);
    if(privkey == NULL) {
        xmlSecInternalError("xmlSecGnuTLSKeyDataRsaGetPrivateKey", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* ciphertext */
    inSize = xmlSecBufferGetSize(inBuf);
    xmlSecAssert2(inSize > 0, -1);

    /* check that the ciphertext size matches the key size */
    keySize = xmlSecKeyDataGetSize(ctx->keyData);
    keySize = XMLSEC_BITS_TO_BYTES(keySize);
    if(keySize == 0) {
        xmlSecInternalError("xmlSecKeyDataGetSize", xmlSecTransformGetName(transform));
        return(-1);
    }
    if(inSize != keySize) {
        xmlSecInvalidSizeError("Input data", inSize, keySize, xmlSecTransformGetName(transform));
        return(-1);
    }

    /* Check that the key is large enough for the OAEP digest chosen
     * by the document (the same check that the Encrypt path performs):
     * GnuTLS rejects such combinations only as a generic decryption failure
     * (and can underflow for keys no larger than the digest), so validate
     * here for a clear diagnostic. */
    hashLen = (xmlSecSize)gnutls_hash_get_len(ctx->digestAlg);
    if(keySize <= (2 * hashLen + 2)) {
        xmlSecInternalError2("xmlSecGnuTLSRsaOaepDecrypt", xmlSecTransformGetName(transform),
            "key size is too small for the OAEP digest: keySize=" XMLSEC_SIZE_FMT, keySize);
        return(-1);
    }

    ciphertext.data = xmlSecBufferGetData(inBuf);
    XMLSEC_SAFE_CAST_SIZE_TO_UINT(inSize, ciphertext.size, return(-1), NULL);

    /* OAEP label (RFC 8017). The label datum is always passed; a
     * zero-length label (NULL data) selects the empty label (the
     * default). */
    labelData = xmlSecBufferGetData(&(ctx->oaepParams));
    labelSize = xmlSecBufferGetSize(&(ctx->oaepParams));
    xmlSecAssert2((labelData != NULL) || (labelSize == 0), -1);

    label.data = labelData;
    XMLSEC_SAFE_CAST_SIZE_TO_UINT(labelSize, label.size, return(-1), NULL);

    /* initialize SPKI structure */
    err = gnutls_x509_spki_init(&spki);
    if(err != GNUTLS_E_SUCCESS) {
        xmlSecGnuTLSError("gnutls_x509_spki_init", err, xmlSecTransformGetName(transform));
        return(-1);
    }

    err = gnutls_x509_spki_set_rsa_oaep_params(spki, ctx->digestAlg, &label);
    if(err != GNUTLS_E_SUCCESS) {
        xmlSecGnuTLSError("gnutls_x509_spki_set_rsa_oaep_params", err, xmlSecTransformGetName(transform));
        gnutls_x509_spki_deinit(spki);
        return(-1);
    }

    /* configure private key */
    err = gnutls_privkey_set_spki(privkey, spki, 0);
    if(err != GNUTLS_E_SUCCESS) {
        xmlSecGnuTLSError("gnutls_privkey_set_spki", err, xmlSecTransformGetName(transform));
        gnutls_x509_spki_deinit(spki);
        return(-1);
    }

    /* decrypt */
    err = gnutls_privkey_decrypt_data(privkey, 0, &ciphertext, &plaintext);
    if((err != GNUTLS_E_SUCCESS) || (plaintext.data == NULL)) {
        xmlSecGnuTLSError("gnutls_privkey_decrypt_data", err, xmlSecTransformGetName(transform));
        gnutls_x509_spki_deinit(spki);
        return(-1);
    }

    /* set output buffer (plaintext) */
    ret = xmlSecBufferAppend(outBuf, plaintext.data, plaintext.size);
    xmlSecMemCleanse(plaintext.data, plaintext.size);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferAppend", xmlSecTransformGetName(transform));
        gnutls_x509_spki_deinit(spki);
        gnutls_free(plaintext.data);
        return(-1);
    }

    /* cleanup */
    gnutls_x509_spki_deinit(spki);
    gnutls_free(plaintext.data);

    /* decrypted buffer contains key */
    xmlSecBufferMakeSecure(outBuf);

    /* done */
    return(0);
}

static int
xmlSecGnuTLSRsaOaepExecute(xmlSecTransformPtr transform, int last,
                            xmlSecTransformCtxPtr transformCtx XMLSEC_ATTRIBUTE_UNUSED) {
    xmlSecGnuTLSRsaOaepCtxPtr ctx;
    xmlSecBufferPtr inBuf, outBuf;
    xmlSecSize inSize, outSize;
    int ret;

    xmlSecAssert2(xmlSecGnuTLSRsaOaepCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecGnuTLSRsaOaepSize), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationEncrypt) ||
                  (transform->operation == xmlSecTransformOperationDecrypt), -1);
    xmlSecAssert2(transformCtx != NULL, -1);
    XMLSEC_UNREFERENCED(transformCtx);

    ctx = xmlSecGnuTLSRsaOaepGetCtx(transform);
    if(ctx == NULL) {
        xmlSecInternalError("xmlSecGnuTLSRsaOaepGetCtx", xmlSecTransformGetName(transform));
        return(-1);
    }

    if(ctx->digestAlg == GNUTLS_DIG_UNKNOWN) {
        xmlSecOtherError(XMLSEC_ERRORS_R_DISABLED, NULL,
            "No OAEP digest algorithm is specified and the default SHA1 digest is disabled");
        return(-1);
    }

    /* GnuTLS cannot perform RSA-OAEP with SHA1 or SHA-224 digests: reject them
     * here as well, so a transform created programmatically without NodeRead
     * (which defaults the digest to SHA1) gets the same clear rejection. */
    if((ctx->digestAlg == GNUTLS_DIG_SHA1) || (ctx->digestAlg == GNUTLS_DIG_SHA224)) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_TRANSFORM, NULL,
            "GnuTLS does not support RSA-OAEP with the SHA1 or SHA-224 digest algorithm: "
            "use SHA-256, SHA-384 or SHA-512 instead");
        return(-1);
    }

    inBuf  = &(transform->inBuf);
    outBuf = &(transform->outBuf);
    inSize  = xmlSecBufferGetSize(inBuf);
    outSize = xmlSecBufferGetSize(outBuf);

    if(transform->status == xmlSecTransformStatusNone) {
        transform->status = xmlSecTransformStatusWorking;
    }

    if((transform->status == xmlSecTransformStatusWorking) && (last != 0)) {
        xmlSecAssert2(outSize == 0, -1);

        if(inSize == 0) {
            xmlSecInvalidTransformStatusError(transform);
            return(-1);
        }

        if(transform->operation == xmlSecTransformOperationEncrypt) {
            ret = xmlSecGnuTLSRsaOaepEncrypt(transform, ctx, inBuf, outBuf);
            if(ret < 0) {
                xmlSecInternalError("xmlSecGnuTLSRsaOaepEncrypt",
                    xmlSecTransformGetName(transform));
                return(-1);
            }
        } else {
            ret = xmlSecGnuTLSRsaOaepDecrypt(transform, ctx, inBuf, outBuf);
            if(ret < 0) {
                xmlSecInternalError("xmlSecGnuTLSRsaOaepDecrypt",
                    xmlSecTransformGetName(transform));
                return(-1);
            }
        }

        ret = xmlSecBufferRemoveHead(inBuf, inSize);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBufferRemoveHead",
                xmlSecTransformGetName(transform),
                "size=" XMLSEC_SIZE_FMT, inSize);
            return(-1);
        }
        transform->status = xmlSecTransformStatusFinished;
    }

    if(transform->status == xmlSecTransformStatusFinished) {
        inSize = xmlSecBufferGetSize(inBuf);
        if(inSize != 0) {
            xmlSecInvalidTransformStatusError2(transform,
                "More data available in the input buffer");
            return(-1);
        }
    }

    return(0);
}

/* Helper macro to define RSA OAEP transform klasses. */
#define XMLSEC_GNUTLS_RSA_OAEP_KLASS(name)                                                              \
static xmlSecTransformKlass xmlSecGnuTLS ## name ## Klass = {                                           \
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */                              \
    xmlSecGnuTLSRsaOaepSize,                    /* xmlSecSize objSize */                                \
    xmlSecName ## name,                         /* const xmlChar* name; */                              \
    xmlSecHref ## name,                         /* const xmlChar* href; */                              \
    xmlSecTransformUsageEncryptionMethod,       /* xmlSecTransformUsage usage; */                       \
    xmlSecGnuTLSRsaOaepInitialize,              /* xmlSecTransformInitializeMethod initialize; */       \
    xmlSecGnuTLSRsaOaepFinalize,                /* xmlSecTransformFinalizeMethod finalize; */           \
    xmlSecGnuTLSRsaOaepNodeRead,                /* xmlSecTransformNodeReadMethod readNode; */           \
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */         \
    xmlSecGnuTLSRsaOaepSetKeyReq,               /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */\
    xmlSecGnuTLSRsaOaepSetKey,                  /* xmlSecTransformSetKeyMethod setKey; */               \
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */               \
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */     \
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */             \
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */               \
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */             \
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */               \
    xmlSecGnuTLSRsaOaepExecute,                 /* xmlSecTransformExecuteMethod execute; */             \
    NULL,                                       /* void* reserved0; */                                  \
    NULL,                                       /* void* reserved1; */                                  \
};

XMLSEC_GNUTLS_RSA_OAEP_KLASS(RsaOaep)

/**
 * @brief RSA-OAEP key transport klass (XMLEnc 1.0).
 * @details The RSA-OAEP key transport transform klass (XMLEnc 1.0).
 * @return RSA-OAEP key transport transform klass.
 */
xmlSecTransformId
xmlSecGnuTLSTransformRsaOaepGetKlass(void) {
    return(&xmlSecGnuTLSRsaOaepKlass);
}

XMLSEC_GNUTLS_RSA_OAEP_KLASS(RsaOaepEnc11)

/**
 * @brief RSA-OAEP key transport klass (XMLEnc 1.1).
 * @details The RSA-OAEP key transport transform klass (XMLEnc 1.1).
 * @return RSA-OAEP key transport transform klass.
 */
xmlSecTransformId
xmlSecGnuTLSTransformRsaOaepEnc11GetKlass(void) {
    return(&xmlSecGnuTLSRsaOaepEnc11Klass);
}

#endif /* XMLSEC_NO_RSA_OAEP */

#else /* XMLSEC_NO_RSA */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* XMLSEC_NO_RSA */
