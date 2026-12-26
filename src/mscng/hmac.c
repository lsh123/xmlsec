/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2018-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 * Copyright (C) 2018 Miklos Vajna. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_mscng_crypto
 * @brief HMAC transforms implementation for MSCng.
 */
#ifndef XMLSEC_NO_HMAC
#include "globals.h"

#include <string.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/errors.h>
#include <xmlsec/keys.h>
#include <xmlsec/private/keys.h>
#include <xmlsec/private/transforms.h>
#include <xmlsec/private.h>
#include <xmlsec/private/keydata.h>

#include <xmlsec/mscng/crypto.h>

#include "../cast_helpers.h"
#include "../keysdata_helpers.h"
#include "../transform_helpers.h"
#include "private.h"

typedef struct _xmlSecMSCngHmacCtx xmlSecMSCngHmacCtx, *xmlSecMSCngHmacCtxPtr;

struct _xmlSecMSCngHmacCtx {
    LPCWSTR pszAlgId;
    int initialized;
    BCRYPT_ALG_HANDLE hAlg;
    PBYTE hash;
    xmlSecSize hashSizeInBytes;
    xmlSecSize dgstSizeInBits; /* truncation length in bits */
    BCRYPT_HASH_HANDLE hHash;
};

XMLSEC_TRANSFORM_DECLARE(MSCngHmac, xmlSecMSCngHmacCtx)
#define xmlSecMSCngHmacSize XMLSEC_TRANSFORM_SIZE(MSCngHmac)

#define XMLSEC_MSCNG_HMAC_KLASS_EX(name, readNode)                                                             \
static xmlSecTransformKlass xmlSecMSCng ## name ## Klass = {                                                   \
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */                                     \
    xmlSecMSCngHmacSize,                        /* xmlSecSize objSize */                                       \
                                                                                                               \
    xmlSecName ## name,                         /* const xmlChar* name; */                                     \
    xmlSecHref ## name,                         /* const xmlChar* href; */                                     \
    xmlSecTransformUsageSignatureMethod,        /* xmlSecTransformUsage usage; */                              \
                                                                                                               \
    xmlSecMSCngHmacInitialize,                  /* xmlSecTransformInitializeMethod initialize; */              \
    xmlSecMSCngHmacFinalize,                    /* xmlSecTransformFinalizeMethod finalize; */                  \
    readNode,                                   /* xmlSecTransformNodeReadMethod readNode; */                  \
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */                \
    xmlSecMSCngHmacSetKeyReq,                   /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */       \
    xmlSecMSCngHmacSetKey,                      /* xmlSecTransformSetKeyMethod setKey; */                      \
    xmlSecMSCngHmacVerify,                      /* xmlSecTransformVerifyMethod verify; */                      \
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */            \
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */                    \
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */                      \
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */                    \
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */                      \
    xmlSecMSCngHmacExecute,                     /* xmlSecTransformExecuteMethod execute; */                    \
                                                                                                               \
    NULL,                                       /* void* reserved0; */                                         \
    NULL,                                       /* void* reserved1; */                                         \
};

static int
xmlSecMSCngHmacCheckId(xmlSecTransformPtr transform) {

#ifndef XMLSEC_NO_MD5
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformHmacMd5Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_MD5 */

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformHmacSha1Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformHmacSha256Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformHmacSha384Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformHmacSha512Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA512 */

    /* not found */
    {
        return(0);
    }
}
static int
xmlSecMSCngHmacInitialize(xmlSecTransformPtr transform) {
    xmlSecMSCngHmacCtxPtr ctx;

    xmlSecAssert2(xmlSecMSCngHmacCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngHmacSize), -1);

    ctx = xmlSecMSCngHmacGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    /* initialize context */
    memset(ctx, 0, sizeof(xmlSecMSCngHmacCtx));

#ifndef XMLSEC_NO_MD5
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformHmacMd5Id)) {
        ctx->pszAlgId = BCRYPT_MD5_ALGORITHM;
    } else
#endif /* XMLSEC_NO_MD5 */

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformHmacSha1Id)) {
        ctx->pszAlgId = BCRYPT_SHA1_ALGORITHM;
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformHmacSha256Id)) {
        ctx->pszAlgId = BCRYPT_SHA256_ALGORITHM;
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformHmacSha384Id)) {
        ctx->pszAlgId = BCRYPT_SHA384_ALGORITHM;
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformHmacSha512Id)) {
        ctx->pszAlgId = BCRYPT_SHA512_ALGORITHM;
    } else
#endif /* XMLSEC_NO_SHA512 */

    /* not found */
    {
        xmlSecInvalidTransformError(transform);
        return(-1);
    }

    return(0);
}

static void
xmlSecMSCngHmacFinalize(xmlSecTransformPtr transform) {
    xmlSecMSCngHmacCtxPtr ctx;
    NTSTATUS status;

    xmlSecAssert(xmlSecMSCngHmacCheckId(transform));
    xmlSecAssert(xmlSecTransformCheckSize(transform, xmlSecMSCngHmacSize));

    ctx = xmlSecMSCngHmacGetCtx(transform);
    xmlSecAssert(ctx != NULL);

    if(ctx->hash != NULL) {
        xmlSecMemCleanse(ctx->hash, ctx->hashSizeInBytes);
        xmlFree(ctx->hash);
    }

    /* NTSTATUS is logged but ignored: failures at finalization time are not
     * recoverable and cannot be returned from a void finalize method */
    if(ctx->hHash != NULL) {
        status = BCryptDestroyHash(ctx->hHash);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptDestroyHash", NULL, status);
        }
    }

    if(ctx->hAlg != NULL) {
        status = BCryptCloseAlgorithmProvider(ctx->hAlg, 0);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptCloseAlgorithmProvider", NULL, status);
        }
    }

    memset(ctx, 0, sizeof(xmlSecMSCngHmacCtx));
}

/* Returns the full digest size in bits for the given MSCng HMAC transform ID,
 * or -1 if the ID is not a known MSCng HMAC transform. */
static int
xmlSecMSCngHmacDigestSizeInBits(xmlSecTransformPtr transform) {

#ifndef XMLSEC_NO_MD5
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformHmacMd5Id)) {
        return(128);
    } else
#endif /* XMLSEC_NO_MD5 */

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformHmacSha1Id)) {
        return(160);
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformHmacSha256Id)) {
        return(256);
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformHmacSha384Id)) {
        return(384);
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformHmacSha512Id)) {
        return(512);
    } else
#endif /* XMLSEC_NO_SHA512 */

    /* not found */
    {
        return(-1);
    }
}

static int
xmlSecMSCngHmacNodeRead(xmlSecTransformPtr transform, xmlNodePtr node,
                        xmlSecTransformCtxPtr transformCtx XMLSEC_ATTRIBUTE_UNUSED) {
    xmlSecMSCngHmacCtxPtr ctx;
    int dgstSizeInBits;
    int ret;

    xmlSecAssert2(xmlSecMSCngHmacCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngHmacSize), -1);
    xmlSecAssert2(node != NULL, -1);
    XMLSEC_UNREFERENCED(transformCtx);

    ctx = xmlSecMSCngHmacGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    ret = xmlSecTransformHmacReadOutputBitsSize(node, ctx->dgstSizeInBits, &ctx->dgstSizeInBits);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformHmacReadOutputBitsSize",
            xmlSecTransformGetName(transform));
        return(-1);
    }

    /* reject an output length that exceeds the full digest size of the
     * selected HMAC algorithm at node-read time; previously this was only
     * caught later in xmlSecMSCngHmacSetKey */
    dgstSizeInBits = xmlSecMSCngHmacDigestSizeInBits(transform);
    if(dgstSizeInBits < 0) {
        xmlSecInternalError("xmlSecMSCngHmacDigestSizeInBits", xmlSecTransformGetName(transform));
        return(-1);
    }
    if((ctx->dgstSizeInBits != 0) && (ctx->dgstSizeInBits > (xmlSecSize)dgstSizeInBits)) {
        xmlSecInvalidSizeMoreThanError("HMAC output length (bits)",
            ctx->dgstSizeInBits, (xmlSecSize)dgstSizeInBits,
            xmlSecTransformGetName(transform));
        return(-1);
    }

    return(0);
}

static int
xmlSecMSCngHmacSetKeyReq(xmlSecTransformPtr transform, xmlSecKeyReqPtr keyReq) {
    xmlSecAssert2(xmlSecMSCngHmacCheckId(transform), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationSign) || (transform->operation == xmlSecTransformOperationVerify), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngHmacSize), -1);
    xmlSecAssert2(keyReq != NULL, -1);

    keyReq->keyId = xmlSecMSCngKeyDataHmacId;
    keyReq->keyType = xmlSecKeyDataTypeSymmetric;
    if(transform->operation == xmlSecTransformOperationSign) {
        keyReq->keyUsage = xmlSecKeyUsageSign;
    } else {
        keyReq->keyUsage = xmlSecKeyUsageVerify;
    }

    return(0);
}

static int
xmlSecMSCngHmacSetKey(xmlSecTransformPtr transform, xmlSecKeyPtr key) {
    xmlSecMSCngHmacCtxPtr ctx;
    xmlSecKeyDataPtr value;
    xmlSecBufferPtr buffer;
    xmlSecSize bufSize;
    DWORD dwBufSize, resultLength = 0;
    DWORD hashLength = 0;
    NTSTATUS status;
    LPCWSTR savedAlgId;
    xmlSecSize savedDgstSizeInBits;

    xmlSecAssert2(xmlSecMSCngHmacCheckId(transform), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationSign) || (transform->operation == xmlSecTransformOperationVerify), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngHmacSize), -1);
    xmlSecAssert2(key != NULL, -1);

    ctx = xmlSecMSCngHmacGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->initialized == 0, -1);
    xmlSecAssert2(ctx->hAlg == NULL, -1);
    xmlSecAssert2(ctx->hash == NULL, -1);
    xmlSecAssert2(ctx->hHash == NULL, -1);

    value = xmlSecKeyGetValue(key);
    xmlSecAssert2(xmlSecKeyDataCheckId(value, xmlSecMSCngKeyDataHmacId), -1);

    buffer = xmlSecKeyDataBinaryValueGetBuffer(value);
    xmlSecAssert2(buffer != NULL, -1);

    if(xmlSecBufferGetSize(buffer) == 0) {
        xmlSecInvalidZeroKeyDataSizeError(xmlSecTransformGetName(transform));
        return(-1);
    }

    xmlSecAssert2(xmlSecBufferGetData(buffer) != NULL, -1);

    /* the done: cleanup below zeros the whole context; save the algorithm
     * identifier (set during initialize) and the digest size (set during node
     * read) so a setKey retry keeps them intact */
    savedAlgId = ctx->pszAlgId;
    savedDgstSizeInBits = ctx->dgstSizeInBits;

    /* at this point we know what the key should be; go ahead with the CNG
     * calls */
    status = BCryptOpenAlgorithmProvider(&ctx->hAlg,
        ctx->pszAlgId,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptOpenAlgorithmProvider", xmlSecTransformGetName(transform), status);
        /* the out-handle is not guaranteed to be zeroed on failure; reset it so
         * finalize() does not attempt to close an indeterminate handle */
        ctx->hAlg = NULL;
        return(-1);
    }

    status = BCryptGetProperty(ctx->hAlg,
        BCRYPT_HASH_LENGTH,
        (PBYTE)&hashLength,
        sizeof(hashLength),
        &resultLength,
        0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptGetProperty", xmlSecTransformGetName(transform), status);
        goto done;
    }
    if(resultLength != sizeof(hashLength)) {
        xmlSecInternalError2("BCryptGetProperty", xmlSecTransformGetName(transform),
            "unexpected BCRYPT_HASH_LENGTH size=" XMLSEC_SIZE_FMT, (xmlSecSize)resultLength);
        goto done;
    }
    XMLSEC_SAFE_CAST_ULONG_TO_SIZE(hashLength, ctx->hashSizeInBytes, goto done, xmlSecTransformGetName(transform));

    if((ctx->hashSizeInBytes == 0) || (ctx->hashSizeInBytes > XMLSEC_MSCNG_MAX_DIGEST_SIZE)) {
        xmlSecInternalError2("BCryptGetProperty", xmlSecTransformGetName(transform),
            "unexpected hash length=" XMLSEC_SIZE_FMT, ctx->hashSizeInBytes);
        goto done;
    }

    ctx->hash = (PBYTE)xmlMalloc(ctx->hashSizeInBytes);
    if(ctx->hash == NULL) {
        xmlSecMallocError(ctx->hashSizeInBytes, NULL);
        goto done;
    }

    bufSize = xmlSecBufferGetSize(buffer);
    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(bufSize, dwBufSize, goto done, xmlSecTransformGetName(transform));

    /* The key is passed to CNG as-is, even if it is longer than the hash's
     * block size: CNG normalizes such keys per RFC 2104 internally (hashing the
     * over-long key), verified empirically (the digest matches a reference
     * implementation). See https://www.rfc-editor.org/rfc/rfc2104 */
    status = BCryptCreateHash(ctx->hAlg,
        &ctx->hHash,
        NULL,
        0,
        (PBYTE)xmlSecBufferGetData(buffer),
        dwBufSize,
        0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptCreateHash", xmlSecTransformGetName(transform), status);
        /* the out-handle is not guaranteed to be zeroed on failure; reset it so
         * the cleanup below does not attempt to destroy an indeterminate handle */
        ctx->hHash = NULL;
        goto done;
    }

    if(ctx->dgstSizeInBits == 0) {
        /* no custom value is requested, then default to the full length */
        ctx->dgstSizeInBits = ctx->hashSizeInBytes * 8;
    } else if(ctx->dgstSizeInBits > (ctx->hashSizeInBytes * 8)) {
        /* reject oversized values: they would cause out-of-bounds reads when
           the truncated digest buffer is accessed in verify/sign paths */
        xmlSecInvalidSizeMoreThanError("HMAC output length (bits)",
            ctx->dgstSizeInBits, (ctx->hashSizeInBytes * 8),
            xmlSecTransformGetName(transform));
        goto done;
    }

    ctx->initialized = 1;
    return(0);

done:
    if(ctx->hash != NULL) {
        xmlSecMemCleanse(ctx->hash, ctx->hashSizeInBytes);
        xmlFree(ctx->hash);
    }
    if(ctx->hHash != NULL) {
        status = BCryptDestroyHash(ctx->hHash);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptDestroyHash", xmlSecTransformGetName(transform), status);
            /* ignore error */
        }
    }
    if(ctx->hAlg != NULL) {
        status = BCryptCloseAlgorithmProvider(ctx->hAlg, 0);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptCloseAlgorithmProvider", xmlSecTransformGetName(transform), status);
            /* ignore error */
        }
    }
    memset(ctx, 0, sizeof(xmlSecMSCngHmacCtx));
    /* restore the algorithm identifier and the digest size; see the comment
     * at the top of this function */
    ctx->pszAlgId = savedAlgId;
    ctx->dgstSizeInBits = savedDgstSizeInBits;
    return(-1);
}

static int
xmlSecMSCngHmacVerify(
    xmlSecTransformPtr transform,
    const xmlSecByte* data,
    xmlSecSize dataSize,
    xmlSecTransformCtxPtr transformCtx
) {
    xmlSecMSCngHmacCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngHmacSize), -1);
    xmlSecAssert2(transform->operation == xmlSecTransformOperationVerify, -1);
    xmlSecAssert2(transform->status == xmlSecTransformStatusFinished, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecMSCngHmacGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->dgstSizeInBits > 0, -1);

    /* the digest to verify must not be empty */
    if(dataSize == 0) {
        xmlSecInvalidSizeError("HMAC digest", dataSize,
                               XMLSEC_BITS_TO_BYTES(ctx->dgstSizeInBits),
                               xmlSecTransformGetName(transform));
        return(-1);
    }

    /* Returns 1 for match, 0 for no match, <0 for errors. */
    ret = xmlSecTransformHmacVerify(data, dataSize, ctx->hash, ctx->dgstSizeInBits, ctx->hashSizeInBytes);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformHmacVerify", xmlSecTransformGetName(transform));
        return(-1);
    }
    if(ret == 1) {
        transform->status = xmlSecTransformStatusOk;
    }
    else {
        transform->status = xmlSecTransformStatusFail;
    }
    return(0);
}

static int
xmlSecMSCngHmacExecute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr transformCtx) {
    xmlSecMSCngHmacCtxPtr ctx;
    xmlSecBufferPtr in, out;
    NTSTATUS status;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationSign) || (transform->operation == xmlSecTransformOperationVerify), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngHmacSize), -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    in = &(transform->inBuf);
    out = &(transform->outBuf);

    ctx = xmlSecMSCngHmacGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->initialized != 0, -1);

    if(transform->status == xmlSecTransformStatusNone) {
        /* we should be already initialized when we set key */
        transform->status = xmlSecTransformStatusWorking;
    }

    if(transform->status == xmlSecTransformStatusWorking) {
        xmlSecSize inSize;

        inSize = xmlSecBufferGetSize(in);
        if(inSize > 0) {
            DWORD dwInSize;

            XMLSEC_SAFE_CAST_SIZE_TO_ULONG(inSize, dwInSize, return(-1), xmlSecTransformGetName(transform));
            status = BCryptHashData(ctx->hHash,
                xmlSecBufferGetData(in),
                dwInSize,
                0);
            if(status != STATUS_SUCCESS) {
                xmlSecMSCngNtError("BCryptHashData", xmlSecTransformGetName(transform), status);
                return(-1);
            }

            ret = xmlSecBufferRemoveHead(in, inSize);
            if(ret < 0) {
                xmlSecInternalError2("xmlSecBufferRemoveHead", xmlSecTransformGetName(transform),
                    "size=" XMLSEC_SIZE_FMT, inSize);
                return(-1);
            }
        }

        if(last) {
            DWORD hashLength;

            XMLSEC_SAFE_CAST_SIZE_TO_ULONG(ctx->hashSizeInBytes, hashLength, return(-1), xmlSecTransformGetName(transform));
            status = BCryptFinishHash(ctx->hHash,
                ctx->hash,
                hashLength,
                0);
            if(status != STATUS_SUCCESS) {
                xmlSecMSCngNtError("BCryptFinishHash", xmlSecTransformGetName(transform), status);
                return(-1);
            }

            /* write results if needed */
            if(transform->operation == xmlSecTransformOperationSign) {
                ret = xmlSecTransformHmacWriteOutput(ctx->hash, ctx->dgstSizeInBits, ctx->hashSizeInBytes, out);
                if (ret < 0) {
                    xmlSecInternalError("xmlSecTransformHmacWriteOutput", xmlSecTransformGetName(transform));
                    return(-1);
                }
            }
            transform->status = xmlSecTransformStatusFinished;
        }
    } else if(transform->status == xmlSecTransformStatusFinished) {
        /* the only way we can get here is if there is no input */
        xmlSecAssert2(xmlSecBufferGetSize(in) == 0, -1);
    } else {
        xmlSecInvalidTransformStatusError(transform);
        return(-1);
    }

    return(0);
}

#ifndef XMLSEC_NO_MD5
/******************************************************************************
 *
 * HMAC MD5
 *
 *****************************************************************************/
XMLSEC_MSCNG_HMAC_KLASS_EX(HmacMd5, xmlSecMSCngHmacNodeRead)

/**
 * @brief The HMAC-MD5 transform klass.
 * @return the HMAC-MD5 transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformHmacMd5GetKlass(void) {
    return(&xmlSecMSCngHmacMd5Klass);
}

#endif /* XMLSEC_NO_MD5 */

#ifndef XMLSEC_NO_SHA1
/******************************************************************************
 *
 * HMAC SHA1
 *
 *****************************************************************************/
XMLSEC_MSCNG_HMAC_KLASS_EX(HmacSha1, xmlSecMSCngHmacNodeRead)

/**
 * @brief The HMAC-SHA1 transform klass.
 * @return the HMAC-SHA1 transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformHmacSha1GetKlass(void) {
    return(&xmlSecMSCngHmacSha1Klass);
}

#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
/******************************************************************************
 *
 * HMAC SHA256
 *
 *****************************************************************************/
XMLSEC_MSCNG_HMAC_KLASS_EX(HmacSha256, xmlSecMSCngHmacNodeRead)

/**
 * @brief The HMAC-SHA256 transform klass.
 * @return the HMAC-SHA256 transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformHmacSha256GetKlass(void) {
    return(&xmlSecMSCngHmacSha256Klass);
}

#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
/******************************************************************************
 *
 * HMAC SHA384
 *
 *****************************************************************************/
XMLSEC_MSCNG_HMAC_KLASS_EX(HmacSha384, xmlSecMSCngHmacNodeRead)

/**
 * @brief The HMAC-SHA384 transform klass.
 * @return the HMAC-SHA384 transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformHmacSha384GetKlass(void) {
    return(&xmlSecMSCngHmacSha384Klass);
}

#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
/******************************************************************************
 *
 * HMAC SHA512
 *
 *****************************************************************************/
XMLSEC_MSCNG_HMAC_KLASS_EX(HmacSha512, xmlSecMSCngHmacNodeRead)

/**
 * @brief The HMAC-SHA512 transform klass.
 * @return the HMAC-SHA512 transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformHmacSha512GetKlass(void) {
    return(&xmlSecMSCngHmacSha512Klass);
}

#endif /* XMLSEC_NO_SHA512 */

#else /* XMLSEC_NO_HMAC */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* XMLSEC_NO_HMAC */
