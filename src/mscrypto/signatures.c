/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 * Copyright (C) 2003 Cordys R&D BV, All rights reserved.
 * Copyright (c) 2005-2006 Cryptocom LTD (http://www.cryptocom.ru).
 */
/**
 * @addtogroup xmlsec_mscrypto_crypto
 * @brief Signatures implementation for MSCrypto.
 */
#include "globals.h"

#include <string.h>
#include <stdlib.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>
#include <xmlsec/errors.h>

#include <xmlsec/mscrypto/crypto.h>
#include <xmlsec/mscrypto/symbols.h>
#include <xmlsec/mscrypto/certkeys.h>

#include <xmlsec/private/keys.h>
#include <xmlsec/private/transforms.h>

#include <xmlsec/mscrypto/private/crypto.h>

#if !defined(XMLSEC_NO_GOST) || !defined(XMLSEC_NO_GOST2012)
#include "csp_calg.h"
#endif /* !defined(XMLSEC_NO_GOST) || !defined(XMLSEC_NO_GOST2012) */

#include "private.h"
#include "../cast_helpers.h"

#define XMLSEC_MSCRYPTO_SIGNATURE_DSA_SHA1_HALF_LEN              ((xmlSecSize)20)


/******************************************************************************
 *
 * Internal MSCrypto signatures ctx
 *
 *****************************************************************************/
typedef struct _xmlSecMSCryptoSignatureCtx      xmlSecMSCryptoSignatureCtx,
                                                *xmlSecMSCryptoSignatureCtxPtr;
struct _xmlSecMSCryptoSignatureCtx {
    xmlSecKeyDataPtr    data;
    HCRYPTHASH          mscHash;
    HCRYPTPROV          hFallbackProv;  /* fallback provider acquired when default provider can't create hash */
    ALG_ID              digestAlgId;
    xmlSecKeyDataId     keyId;
};

/******************************************************************************
 *
 * Signature transforms
 *
 *****************************************************************************/
XMLSEC_TRANSFORM_DECLARE(MSCryptoSignature, xmlSecMSCryptoSignatureCtx)
#define xmlSecMSCryptoSignatureSize XMLSEC_TRANSFORM_SIZE(MSCryptoSignature)

static int      xmlSecMSCryptoSignatureCheckId          (xmlSecTransformPtr transform);
static int      xmlSecMSCryptoSignatureInitialize       (xmlSecTransformPtr transform);
static void     xmlSecMSCryptoSignatureFinalize         (xmlSecTransformPtr transform);
static int      xmlSecMSCryptoSignatureSetKeyReq        (xmlSecTransformPtr transform,
                                                         xmlSecKeyReqPtr keyReq);
static int      xmlSecMSCryptoSignatureSetKey           (xmlSecTransformPtr transform,
                                                         xmlSecKeyPtr key);
static int      xmlSecMSCryptoSignatureValidateSize     (xmlSecTransformPtr transform,
                                                         HCRYPTKEY hKey,
                                                         xmlSecSize dataSize);
static int      xmlSecMSCryptoSignatureVerify           (xmlSecTransformPtr transform,
                                                          const xmlSecByte* data,
                                                          xmlSecSize dataSize,
                                                          xmlSecTransformCtxPtr transformCtx);
static int      xmlSecMSCryptoSignatureExecute          (xmlSecTransformPtr transform,
                                                         int last,
                                                         xmlSecTransformCtxPtr transformCtx);


static int xmlSecMSCryptoSignatureCheckId(xmlSecTransformPtr transform) {

#ifndef XMLSEC_NO_DSA
    if(xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformDsaSha1Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_DSA */

#ifndef XMLSEC_NO_RSA

#ifndef XMLSEC_NO_MD5
    if(xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaMd5Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_MD5 */

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaSha1Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaSha256Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaSha384Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaSha512Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA512 */

#endif /* XMLSEC_NO_RSA */

#ifndef XMLSEC_NO_GOST
    if(xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformGost2001GostR3411_94Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_GOST */

#ifndef XMLSEC_NO_GOST2012
    if(xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformGost2012_256Id)) {
        return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformGost2012_512Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_GOST2012 */


    /* not found */
    {
        return(0);
    }
}

static int xmlSecMSCryptoSignatureInitialize(xmlSecTransformPtr transform) {
    xmlSecMSCryptoSignatureCtxPtr ctx;

    xmlSecAssert2(xmlSecMSCryptoSignatureCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCryptoSignatureSize), -1);

    ctx = xmlSecMSCryptoSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    memset(ctx, 0, sizeof(xmlSecMSCryptoSignatureCtx));


#ifndef XMLSEC_NO_DSA
    if(xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformDsaSha1Id)) {
        ctx->digestAlgId    = CALG_SHA1;
        ctx->keyId          = xmlSecMSCryptoKeyDataDsaId;
    } else
#endif /* XMLSEC_NO_DSA */

#ifndef XMLSEC_NO_RSA

#ifndef XMLSEC_NO_MD5
    if(xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaMd5Id)) {
        ctx->digestAlgId    = CALG_MD5;
        ctx->keyId          = xmlSecMSCryptoKeyDataRsaId;
    } else
#endif /* XMLSEC_NO_MD5 */

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaSha1Id)) {
        ctx->digestAlgId    = CALG_SHA1;
        ctx->keyId          = xmlSecMSCryptoKeyDataRsaId;
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaSha256Id)) {
        ctx->digestAlgId    = CALG_SHA_256;
        ctx->keyId          = xmlSecMSCryptoKeyDataRsaId;
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaSha384Id)) {
        ctx->digestAlgId    = CALG_SHA_384;
        ctx->keyId          = xmlSecMSCryptoKeyDataRsaId;
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaSha512Id)) {
        ctx->digestAlgId    = CALG_SHA_512;
        ctx->keyId          = xmlSecMSCryptoKeyDataRsaId;
    } else
#endif /* XMLSEC_NO_SHA512 */

#endif /* XMLSEC_NO_RSA */

#ifndef XMLSEC_NO_GOST
    if(xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformGost2001GostR3411_94Id)) {
        ctx->digestAlgId    = CALG_MAGPRO_HASH_R3411_94;
        ctx->keyId          = xmlSecMSCryptoKeyDataGost2001Id;
    } else
#endif /* XMLSEC_NO_GOST */

#ifndef XMLSEC_NO_GOST2012
    if(xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformGost2012_256Id)) {
        ctx->digestAlgId    = CALG_GR3411_2012_256;
        ctx->keyId          = xmlSecMSCryptoKeyDataGost2012_256Id;
    } else
    if(xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformGost2012_512Id)) {
        ctx->digestAlgId    = CALG_GR3411_2012_512;
        ctx->keyId          = xmlSecMSCryptoKeyDataGost2012_512Id;
    } else
#endif /* XMLSEC_NO_GOST2012 */

    /* not found */
    {
        xmlSecInvalidTransformError(transform);
        return(-1);
    }

    return(0);
}

static void xmlSecMSCryptoSignatureFinalize(xmlSecTransformPtr transform) {
    xmlSecMSCryptoSignatureCtxPtr ctx;

    xmlSecAssert(xmlSecMSCryptoSignatureCheckId(transform));
    xmlSecAssert(xmlSecTransformCheckSize(transform, xmlSecMSCryptoSignatureSize));

    ctx = xmlSecMSCryptoSignatureGetCtx(transform);
    xmlSecAssert(ctx != NULL);

    /* teardown: little can be done if these calls fail, so their return
     * values are intentionally not checked */
    if (ctx->mscHash) {
        CryptDestroyHash(ctx->mscHash);
    }

    if (ctx->hFallbackProv != 0) {
        CryptReleaseContext(ctx->hFallbackProv, 0);
    }

    if (ctx->data != NULL) {
        xmlSecKeyDataDestroy(ctx->data);
        ctx->data = NULL;
    }

    memset(ctx, 0, sizeof(xmlSecMSCryptoSignatureCtx));
}

static int xmlSecMSCryptoSignatureSetKey(xmlSecTransformPtr transform, xmlSecKeyPtr key) {
    xmlSecMSCryptoSignatureCtxPtr ctx;
    xmlSecKeyDataPtr value;

    xmlSecAssert2(xmlSecMSCryptoSignatureCheckId(transform), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationSign) || (transform->operation == xmlSecTransformOperationVerify), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCryptoSignatureSize), -1);
    xmlSecAssert2(key != NULL, -1);

    ctx = xmlSecMSCryptoSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->digestAlgId != 0, -1);
    xmlSecAssert2(ctx->keyId != NULL, -1);
    xmlSecAssert2(xmlSecKeyCheckId(key, ctx->keyId), -1);

    value = xmlSecKeyGetValue(key);
    xmlSecAssert2(value != NULL, -1);

    /* free previous value (if any) */
    if(ctx->data != NULL) {
        xmlSecKeyDataDestroy(ctx->data);
        ctx->data = NULL;
    }

    ctx->data = xmlSecKeyDataDuplicate(value);
    if(ctx->data == NULL) {
        xmlSecInternalError("xmlSecKeyDataDuplicate",
                            xmlSecTransformGetName(transform));
        return(-1);
    }

    return(0);
}

static int xmlSecMSCryptoSignatureSetKeyReq(xmlSecTransformPtr transform,  xmlSecKeyReqPtr keyReq) {
    xmlSecMSCryptoSignatureCtxPtr ctx;

    xmlSecAssert2(xmlSecMSCryptoSignatureCheckId(transform), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationSign) || (transform->operation == xmlSecTransformOperationVerify), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCryptoSignatureSize), -1);
    xmlSecAssert2(keyReq != NULL, -1);

    ctx = xmlSecMSCryptoSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->keyId != NULL, -1);

    keyReq->keyId        = ctx->keyId;
    if(transform->operation == xmlSecTransformOperationSign) {
        keyReq->keyType  = xmlSecKeyDataTypePrivate;
        keyReq->keyUsage = xmlSecKeyUsageSign;
    } else {
        keyReq->keyType  = xmlSecKeyDataTypePublic;
        keyReq->keyUsage = xmlSecKeyUsageVerify;
    }
    return(0);
}

/*
 * Validates the signature size (in bytes) for the given transform:
 * the RSA key modulus size, 40 for DSA, 64 or 128 for GOST R 34.10-2001
 * (both its 256-bit and 512-bit parameter sets are valid and the transform
 * id does not encode which parameter set the key uses), 64 for GOST R
 * 34.10-2012 (256-bit) and 128 for GOST R 34.10-2012 (512-bit).
 * Reports an error on any failure (an invalid type for an unrecognized
 * transform, an invalid size for a size mismatch, or the underlying CAPI
 * error).
 * Returns 1 if the size is correct, 0 if the size is incorrect, and a
 * negative value on error.
 */
static int
xmlSecMSCryptoSignatureValidateSize(
    xmlSecTransformPtr transform,
    HCRYPTKEY hKey,
    xmlSecSize dataSize
) {
#ifndef XMLSEC_NO_RSA
    DWORD dwKeyLen;
    DWORD dwKeyLenSize;
    int isRsaTransform = 0;
#endif /* XMLSEC_NO_RSA */

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(hKey != 0, -1);
    xmlSecAssert2(dataSize > 0, -1);

#ifndef XMLSEC_NO_RSA
#ifndef XMLSEC_NO_MD5
    isRsaTransform = isRsaTransform ||
        xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaMd5Id);
#endif /* XMLSEC_NO_MD5 */
#ifndef XMLSEC_NO_SHA1
    isRsaTransform = isRsaTransform ||
        xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaSha1Id);
#endif /* XMLSEC_NO_SHA1 */
#ifndef XMLSEC_NO_SHA256
    isRsaTransform = isRsaTransform ||
        xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaSha256Id);
#endif /* XMLSEC_NO_SHA256 */
#ifndef XMLSEC_NO_SHA384
    isRsaTransform = isRsaTransform ||
        xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaSha384Id);
#endif /* XMLSEC_NO_SHA384 */
#ifndef XMLSEC_NO_SHA512
    isRsaTransform = isRsaTransform ||
        xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaSha512Id);
#endif /* XMLSEC_NO_SHA512 */
    if (isRsaTransform) {
        dwKeyLenSize = sizeof(dwKeyLen);
        if(!CryptGetKeyParam(hKey, KP_KEYLEN, (BYTE*)&dwKeyLen, &dwKeyLenSize, 0)) {
            xmlSecMSCryptoError("CryptGetKeyParam", xmlSecTransformGetName(transform));
            return(-1);
        }
        if(dataSize != (xmlSecSize)(dwKeyLen / 8)) {
            xmlSecInvalidSizeError("Signature", dataSize, (xmlSecSize)(dwKeyLen / 8),
                xmlSecTransformGetName(transform));
            return(0);
        }
        return(1);
    }
#endif /* XMLSEC_NO_RSA */

#ifndef XMLSEC_NO_DSA
    if (xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformDsaSha1Id)) {
        if(dataSize != (2 * XMLSEC_MSCRYPTO_SIGNATURE_DSA_SHA1_HALF_LEN)) {
            xmlSecInvalidSizeError("Signature", dataSize, (2 * XMLSEC_MSCRYPTO_SIGNATURE_DSA_SHA1_HALF_LEN),
                xmlSecTransformGetName(transform));
            return(0);
        }
        return(1);
    }
#endif /* XMLSEC_NO_DSA */

#ifndef XMLSEC_NO_GOST
    /* both 256 and 512 bits keys are possible */
    if (xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformGost2001GostR3411_94Id)) {
        if((dataSize != 64) && (dataSize != 128)) {
            /* two sizes are valid for this transform, so a single expected
             * size can not be reported via xmlSecInvalidSizeError */
            xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_SIZE, xmlSecTransformGetName(transform),
                "invalid size for 'Signature': actual=" XMLSEC_SIZE_FMT " is neither 64 nor 128",
                dataSize);
            return(0);
        }
        return(1);
    }
#endif /* XMLSEC_NO_GOST */

#ifndef XMLSEC_NO_GOST2012
    if (xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformGost2012_256Id)) {
        if(dataSize != 64) {
            xmlSecInvalidSizeError("Signature", dataSize, (xmlSecSize)64,
                xmlSecTransformGetName(transform));
            return(0);
        }
        return(1);
    }
    if (xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformGost2012_512Id)) {
        if(dataSize != 128) {
            xmlSecInvalidSizeError("Signature", dataSize, (xmlSecSize)128,
                xmlSecTransformGetName(transform));
            return(0);
        }
        return(1);
    }
#endif /* XMLSEC_NO_GOST2012 */

    /* this is an error */
    xmlSecInvalidTypeError("Invalid signature algorithm", xmlSecTransformGetName(transform));
    return(-1);
}

static int xmlSecMSCryptoSignatureVerify(
    xmlSecTransformPtr transform,
    const xmlSecByte* data,
    xmlSecSize dataSize,
    xmlSecTransformCtxPtr transformCtx
) {
    xmlSecMSCryptoSignatureCtxPtr ctx;
    xmlSecBuffer tmp;
    int tmp_buf_initialized = 0;
    xmlSecByte *tmpBuf;
    HCRYPTKEY hKey;
    DWORD dwDataSize;
    DWORD dwError;
    int ret;
    int res = -1;

    xmlSecAssert2(xmlSecMSCryptoSignatureCheckId(transform), -1);
    xmlSecAssert2(transform->operation == xmlSecTransformOperationVerify, -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCryptoSignatureSize), -1);
    xmlSecAssert2(transform->status == xmlSecTransformStatusFinished, -1);
    xmlSecAssert2(data != NULL, -1);
    if(dataSize == 0) {
        xmlSecInvalidDataError("zero-length signature data", xmlSecTransformGetName(transform));
        goto done;
    }
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecMSCryptoSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    hKey = xmlSecMSCryptoKeyDataGetKey(ctx->data, xmlSecKeyDataTypePublic);
    if (hKey == 0) {
        xmlSecInternalError("xmlSecMSCryptoKeyDataGetKey", xmlSecTransformGetName(transform));
        goto done;
    }

    ret = xmlSecMSCryptoSignatureValidateSize(transform, hKey, dataSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCryptoSignatureValidateSize", xmlSecTransformGetName(transform));
        transform->status = xmlSecTransformStatusFail;
        goto done;
    }
    if(ret == 0) {
        /* the size mismatch error is already reported by
         * xmlSecMSCryptoSignatureValidateSize; a wrong-size signature is a
         * verification failure, not an internal error */
        transform->status = xmlSecTransformStatusFail;
        res = 0;
        goto done;
    }

    ret = xmlSecBufferInitialize(&tmp, dataSize);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferInitialize", xmlSecTransformGetName(transform),
            "dataSize=" XMLSEC_SIZE_FMT, dataSize);
        goto done;
    }
    tmp_buf_initialized = 1;

    tmpBuf = xmlSecBufferGetData(&tmp);
    if(tmpBuf == NULL) {
        /* Defensive check: tmp was just initialized with a non-zero size, so
         * the data pointer should not be NULL here. */
        xmlSecInternalError("xmlSecBufferGetData", xmlSecTransformGetName(transform));
        goto done;
    }

    /* Reverse the sig - Windows stores integers as octet streams in little endian
     * order.  The I2OSP algorithm used by XMLDSig to store integers is big endian */
#ifndef XMLSEC_NO_RSA

#ifndef XMLSEC_NO_MD5
    if (xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaMd5Id)) {
        ret = xmlSecMSCryptoConvertEndian(data, tmpBuf, dataSize);
    } else
#endif /* XMLSEC_NO_MD5 */

#ifndef XMLSEC_NO_SHA1
    if (xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaSha1Id)) {
        ret = xmlSecMSCryptoConvertEndian(data, tmpBuf, dataSize);
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
    if (xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaSha256Id)) {
        ret = xmlSecMSCryptoConvertEndian(data, tmpBuf, dataSize);
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if (xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaSha384Id)) {
        ret = xmlSecMSCryptoConvertEndian(data, tmpBuf, dataSize);
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if (xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaSha512Id)) {
        ret = xmlSecMSCryptoConvertEndian(data, tmpBuf, dataSize);
    } else
#endif /* XMLSEC_NO_SHA512 */

#endif /* XMLSEC_NO_RSA */

#ifndef XMLSEC_NO_DSA
    /* dataSize is pre-validated against the algorithm's expected size (40 for
     * DSA) above, so the size check can never fail here; it is kept as a cheap
     * safety net mirroring the sign-path DSA size check */
    if (xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformDsaSha1Id) && (dataSize == (2 * XMLSEC_MSCRYPTO_SIGNATURE_DSA_SHA1_HALF_LEN))) {
        ret = xmlSecMSCryptoConvertEndian(data, tmpBuf, XMLSEC_MSCRYPTO_SIGNATURE_DSA_SHA1_HALF_LEN);
        if(ret < 0) {
            xmlSecInternalError("xmlSecMSCryptoConvertEndian(r)", xmlSecTransformGetName(transform));
            goto done;
        }
        ret = xmlSecMSCryptoConvertEndian(data + XMLSEC_MSCRYPTO_SIGNATURE_DSA_SHA1_HALF_LEN, tmpBuf + XMLSEC_MSCRYPTO_SIGNATURE_DSA_SHA1_HALF_LEN, XMLSEC_MSCRYPTO_SIGNATURE_DSA_SHA1_HALF_LEN);
    } else
#endif /* XMLSEC_NO_DSA */

#ifndef XMLSEC_NO_GOST
    /* The CAPI GOST R 34.10-2001 signature blob stores r followed by s, both
     * in little-endian, so reversing the whole buffer (rather than each
     * integer half) restores the s-first big-endian order of the XML signature
     * value defined by RFC 4491. */
    if (xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformGost2001GostR3411_94Id)) {
        ret = xmlSecMSCryptoConvertEndian(data, tmpBuf, dataSize);
    } else
#endif /* XMLSEC_NO_GOST */

#ifndef XMLSEC_NO_GOST2012
    /* Same blob layout as GOST R 34.10-2001: r followed by s, both in
     * little-endian, so the whole-buffer reversal restores the s-first
     * big-endian order of the XML signature value defined by RFC 9215. */
    if (xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformGost2012_256Id) ||
        xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformGost2012_512Id)) {
        ret = xmlSecMSCryptoConvertEndian(data, tmpBuf, dataSize);
    } else
#endif /* XMLSEC_NO_GOST2012 */

    {
        xmlSecInvalidTypeError("Invalid signature algorithm", xmlSecTransformGetName(transform));
        goto done;
    }

    /* the matching branch of the chain above stores the conversion result in
     * ret; a failed conversion must not reach CryptVerifySignature with an
     * unreversed buffer */
    if (ret < 0) {
        xmlSecInternalError("xmlSecMSCryptoConvertEndian", xmlSecTransformGetName(transform));
        goto done;
    }

    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(dataSize, dwDataSize, goto done, xmlSecTransformGetName(transform));
    if (!CryptVerifySignature(ctx->mscHash, tmpBuf, dwDataSize, hKey, NULL, 0)) {
        /* CryptoAPI sets the last error to an NTE_* code, so compare against it directly. */
        dwError = GetLastError();
        if (((DWORD)NTE_BAD_SIGNATURE) == dwError) {
            xmlSecOtherError(XMLSEC_ERRORS_R_DATA_NOT_MATCH, xmlSecTransformGetName(transform),
                "CryptVerifySignature: signature verification failed");
            transform->status = xmlSecTransformStatusFail;
            res = 0;
            goto done;
        } else {
            xmlSecMSCryptoError("CryptVerifySignature", xmlSecTransformGetName(transform));
            goto done;
        }
    }

    /* success */
    transform->status = xmlSecTransformStatusOk;
    res = 0;

done:
    /* cleanup */
    if (tmp_buf_initialized != 0) {
        xmlSecBufferFinalize(&tmp);
    }
    return(res);
}



static int
xmlSecMSCryptoSignatureExecute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr transformCtx) {
    xmlSecMSCryptoSignatureCtxPtr ctx;
    DWORD dwKeySpec;
    xmlSecBufferPtr in, out;
    xmlSecSize inSize, outSize;
    int ret;
    DWORD dwSigLen = 0;
    DWORD dwProbeSigLen;
    BYTE *tmpBuf, *outBuf;

    xmlSecAssert2(xmlSecMSCryptoSignatureCheckId(transform), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationSign) || (transform->operation == xmlSecTransformOperationVerify), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCryptoSignatureSize), -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecMSCryptoSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    in = &(transform->inBuf);
    out = &(transform->outBuf);
    inSize = xmlSecBufferGetSize(in);
    outSize = xmlSecBufferGetSize(out);

    xmlSecAssert2(ctx->digestAlgId != 0, -1);

    if(transform->status == xmlSecTransformStatusNone) {
        HCRYPTPROV hProv;
        HCRYPTPROV hFallbackProv = 0;
        PCRYPT_KEY_PROV_INFO pProviderInfo = NULL;
        int bOk;

        xmlSecAssert2(outSize == 0, -1);

        if (0 == (hProv = xmlSecMSCryptoKeyDataGetMSCryptoProvider(ctx->data))) {
            xmlSecInternalError("xmlSecMSCryptoKeyDataGetMSCryptoProvider",
                                xmlSecTransformGetName(transform));
            return (-1);
        }

        /* First try: create hash with the provider acquired during key adoption or key generation.
         * Zero the out-handle first: it is not guaranteed to be zeroed on failure, so
         * a failed attempt must not leave an indeterminate handle for Finalize to destroy. */
        ctx->mscHash = 0;
        bOk = CryptCreateHash(hProv, ctx->digestAlgId, 0, 0, &(ctx->mscHash));

        /* Second try: use container name, provider name and type from certificate context */
        if(!bOk) {
            pProviderInfo = xmlSecMSCryptoKeyDataGetMSCryptoProviderInfo(ctx->data);
            if(pProviderInfo == NULL) {
                xmlSecInternalError("xmlSecMSCryptoKeyDataGetMSCryptoProviderInfo",
                                   xmlSecTransformGetName(transform));
                return(-1);
            }

            if(!CryptAcquireContextW(&hFallbackProv,
                pProviderInfo->pwszContainerName,
                pProviderInfo->pwszProvName,
                pProviderInfo->dwProvType,
                0)) {

                xmlSecMSCryptoError("CryptAcquireContext",
                                    xmlSecTransformGetName(transform));
                xmlFree(pProviderInfo);
                return(-1);
            }

            ctx->mscHash = 0;
            bOk = CryptCreateHash(hFallbackProv, ctx->digestAlgId, 0, 0, &(ctx->mscHash));
        }

        /* Third try: use PROV_RSA_AES provider type */
        if(!bOk) {
            if (hFallbackProv != 0) {
                CryptReleaseContext(hFallbackProv, 0);
                hFallbackProv = 0;
            }

            if(!CryptAcquireContextW(&hFallbackProv,
                pProviderInfo->pwszContainerName,
                NULL,
                PROV_RSA_AES,
                0)) {
                xmlSecMSCryptoError("CryptAcquireContext",
                                    xmlSecTransformGetName(transform));
                xmlFree(pProviderInfo);
                return(-1);
            }

            ctx->mscHash = 0;
            bOk = CryptCreateHash(hFallbackProv, ctx->digestAlgId, 0, 0, &(ctx->mscHash));
        }

        if(pProviderInfo != NULL) {
            xmlFree(pProviderInfo);
        }

        if(!bOk) {
            if (hFallbackProv != 0) {
                CryptReleaseContext(hFallbackProv, 0);
            }
            xmlSecMSCryptoError("CryptCreateHash",
                                xmlSecTransformGetName(transform));
            return(-1);
        }

        /* Store the fallback provider so it gets released in Finalize */
        ctx->hFallbackProv = hFallbackProv;

        transform->status = xmlSecTransformStatusWorking;
    }

    if((transform->status == xmlSecTransformStatusWorking) && (inSize > 0)) {
        DWORD dwInSize;

        xmlSecAssert2(outSize == 0, -1);

        XMLSEC_SAFE_CAST_SIZE_TO_ULONG(inSize, dwInSize, return(-1),
                                       xmlSecTransformGetName(transform));
        if (!CryptHashData(ctx->mscHash, xmlSecBufferGetData(in), dwInSize, 0)) {
            xmlSecMSCryptoError("CryptHashData",
                                xmlSecTransformGetName(transform));
            return(-1);
        }

        ret = xmlSecBufferRemoveHead(in, inSize);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferRemoveHead", xmlSecTransformGetName(transform));
            return(-1);
        }
    }

    if((transform->status == xmlSecTransformStatusWorking) && (last != 0)) {
        xmlSecBuffer tmp;

        xmlSecAssert2(outSize == 0, -1);

        if(transform->operation == xmlSecTransformOperationSign) {
            xmlSecAssert2(ctx->data != NULL, -1);
            dwKeySpec = xmlSecMSCryptoKeyDataGetMSCryptoKeySpec(ctx->data);
            if((dwKeySpec != AT_SIGNATURE) && (dwKeySpec != AT_KEYEXCHANGE)) {
                xmlSecUnsupportedEnumValueError("dwKeySpec", dwKeySpec, xmlSecTransformGetName(transform));
                return(-1);
            }
            if (!CryptSignHash(ctx->mscHash, dwKeySpec, NULL, 0, NULL, &dwSigLen)) {
                xmlSecMSCryptoError("CryptSignHash",
                                    xmlSecTransformGetName(transform));
                return(-1);
            }
            dwProbeSigLen = dwSigLen;
            XMLSEC_SAFE_CAST_ULONG_TO_SIZE(dwSigLen, outSize, return(-1),
                                           xmlSecTransformGetName(transform));

            ret = xmlSecBufferInitialize(&tmp, outSize);
            if(ret < 0) {
                xmlSecInternalError2("xmlSecBufferInitialize",
                                     xmlSecTransformGetName(transform),
                                     "size=" XMLSEC_SIZE_FMT, outSize);
                return(-1);
            }
            tmpBuf = xmlSecBufferGetData(&tmp);
            if(tmpBuf == NULL) {
                /* Defensive check: tmp was just initialized with a non-zero size, so
                 * the data pointer should not be NULL here. */
                xmlSecInternalError("xmlSecBufferGetData", xmlSecTransformGetName(transform));
                xmlSecBufferFinalize(&tmp);
                return(-1);
            }

            if (!CryptSignHash(ctx->mscHash, dwKeySpec, NULL, 0, tmpBuf, &dwSigLen)) {
                xmlSecMSCryptoError("CryptSignHash",
                                    xmlSecTransformGetName(transform));
                xmlSecBufferFinalize(&tmp);
                return(-1);
            }
            if(dwSigLen > dwProbeSigLen) {
                xmlSecInvalidSizeMoreThanError("Signature", (xmlSecSize)dwSigLen, (xmlSecSize)dwProbeSigLen,
                                               xmlSecTransformGetName(transform));
                xmlSecBufferFinalize(&tmp);
                return(-1);
            }
            XMLSEC_SAFE_CAST_ULONG_TO_SIZE(dwSigLen, outSize, { xmlSecBufferFinalize(&tmp); return(-1); },
                                           xmlSecTransformGetName(transform));

            ret = xmlSecBufferSetSize(out, outSize);
            if(ret < 0) {
                xmlSecInternalError2("xmlSecBufferSetSize", xmlSecTransformGetName(transform),
                    "size=" XMLSEC_SIZE_FMT, outSize);
                xmlSecBufferFinalize(&tmp);
                return(-1);
            }
            outBuf = xmlSecBufferGetData(out);
            if(outBuf == NULL) {
                /* Defensive check: out was just resized to a non-zero size, so
                 * the data pointer should not be NULL here. */
                xmlSecInternalError("xmlSecBufferGetData", xmlSecTransformGetName(transform));
                xmlSecBufferFinalize(&tmp);
                return(-1);
            }

            /* Reverse the sig - Windows stores integers as octet streams in little endian
             * order.  The I2OSP algorithm used by XMLDSig to store integers is big endian */
#ifndef XMLSEC_NO_RSA

#ifndef XMLSEC_NO_MD5
            if (xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaMd5Id)) {
                ret = xmlSecMSCryptoConvertEndian(tmpBuf, outBuf, outSize);
            } else
#endif /* XMLSEC_NO_MD5 */

#ifndef XMLSEC_NO_SHA1
            if (xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaSha1Id)) {
                ret = xmlSecMSCryptoConvertEndian(tmpBuf, outBuf, outSize);
            } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
            if (xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaSha256Id)) {
                ret = xmlSecMSCryptoConvertEndian(tmpBuf, outBuf, outSize);
            } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
            if (xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaSha384Id)) {
                ret = xmlSecMSCryptoConvertEndian(tmpBuf, outBuf, outSize);
            } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
            if (xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformRsaSha512Id)) {
                ret = xmlSecMSCryptoConvertEndian(tmpBuf, outBuf, outSize);
            } else
#endif /* XMLSEC_NO_SHA512 */

#endif /* XMLSEC_NO_RSA */

#ifndef XMLSEC_NO_DSA
            if (xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformDsaSha1Id)) {
                /* classic CAPI DSA signatures are always 40 bytes (r||s, 20 bytes
                 * each); reject an unexpected size here instead of falling through
                 * to the "Invalid signature algorithm" error below */
                if(outSize != (2 * XMLSEC_MSCRYPTO_SIGNATURE_DSA_SHA1_HALF_LEN)) {
                    xmlSecInvalidSizeError("Signature", outSize, (2 * XMLSEC_MSCRYPTO_SIGNATURE_DSA_SHA1_HALF_LEN),
                        xmlSecTransformGetName(transform));
                    xmlSecBufferFinalize(&tmp);
                    return(-1);
                }
                ret = xmlSecMSCryptoConvertEndian(tmpBuf, outBuf, XMLSEC_MSCRYPTO_SIGNATURE_DSA_SHA1_HALF_LEN);
                if(ret >= 0) {
                    ret = xmlSecMSCryptoConvertEndian(tmpBuf + XMLSEC_MSCRYPTO_SIGNATURE_DSA_SHA1_HALF_LEN, outBuf + XMLSEC_MSCRYPTO_SIGNATURE_DSA_SHA1_HALF_LEN, XMLSEC_MSCRYPTO_SIGNATURE_DSA_SHA1_HALF_LEN);
                }
            } else
#endif /* XMLSEC_NO_DSA */

#ifndef XMLSEC_NO_GOST
            /* The CAPI GOST R 34.10-2001 signature blob stores r followed by s, both
             * in little-endian, so reversing the whole buffer (rather than each
             * integer half) produces the s-first big-endian order of the XML signature
             * value defined by RFC 4491. */
            if (xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformGost2001GostR3411_94Id)) {
                ret = xmlSecMSCryptoConvertEndian(tmpBuf, outBuf, outSize);
            } else
#endif /* XMLSEC_NO_GOST */

#ifndef XMLSEC_NO_GOST2012
            /* Same blob layout as GOST R 34.10-2001: r followed by s, both in
             * little-endian, so the whole-buffer reversal produces the s-first
             * big-endian order of the XML signature value defined by RFC 9215. */
            if (xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformGost2012_256Id) ||
                xmlSecTransformCheckId(transform, xmlSecMSCryptoTransformGost2012_512Id)) {
                ret = xmlSecMSCryptoConvertEndian(tmpBuf, outBuf, outSize);
            } else
#endif /* XMLSEC_NO_GOST2012 */

            {
                /* We should never get here */
                xmlSecInvalidTypeError("Invalid signature algorithm", xmlSecTransformGetName(transform));
                xmlSecBufferFinalize(&tmp);
                return(-1);
            }

            /* the matching branch of the chain above stores the conversion
             * result in ret; a failed conversion must not be written out as
             * the signature */
            if (ret < 0) {
                xmlSecInternalError("xmlSecMSCryptoConvertEndian", xmlSecTransformGetName(transform));
                xmlSecBufferFinalize(&tmp);
                return(-1);
            }
            xmlSecBufferFinalize(&tmp);
        }
        transform->status = xmlSecTransformStatusFinished;
    }

    if((transform->status == xmlSecTransformStatusWorking) || (transform->status == xmlSecTransformStatusFinished)) {
        /* the only way we can get here is if there is no input */
        xmlSecAssert2(xmlSecBufferGetSize(&(transform->inBuf)) == 0, -1);
    } else {
        xmlSecInvalidTransformStatusError(transform);
        return(-1);
    }

    return(0);
}


#ifndef XMLSEC_NO_RSA

#ifndef XMLSEC_NO_MD5
/******************************************************************************
 *
 * RSA-MD5 signature transform
 *
 *****************************************************************************/
static xmlSecTransformKlass xmlSecMSCryptoRsaMd5Klass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecMSCryptoSignatureSize,                /* xmlSecSize objSize */

    xmlSecNameRsaMd5,                          /* const xmlChar* name; */
    xmlSecHrefRsaMd5,                          /* const xmlChar* href; */
    xmlSecTransformUsageSignatureMethod,        /* xmlSecTransformUsage usage; */

    xmlSecMSCryptoSignatureInitialize,          /* xmlSecTransformInitializeMethod initialize; */
    xmlSecMSCryptoSignatureFinalize,            /* xmlSecTransformFinalizeMethod finalize; */
    NULL,                                       /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    xmlSecMSCryptoSignatureSetKeyReq,           /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    xmlSecMSCryptoSignatureSetKey,              /* xmlSecTransformSetKeyMethod setKey; */
    xmlSecMSCryptoSignatureVerify,              /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecMSCryptoSignatureExecute,             /* xmlSecTransformExecuteMethod execute; */
    NULL,                                       /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief The RSA-MD5 signature transform klass.
 * @return RSA-MD5 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCryptoTransformRsaMd5GetKlass(void) {
    return(&xmlSecMSCryptoRsaMd5Klass);
}
#endif /* XMLSEC_NO_MD5 */

#ifndef XMLSEC_NO_SHA1
/******************************************************************************
 *
 * RSA-SHA1 signature transform
 *
 *****************************************************************************/
static xmlSecTransformKlass xmlSecMSCryptoRsaSha1Klass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecMSCryptoSignatureSize,                /* xmlSecSize objSize */

    xmlSecNameRsaSha1,                          /* const xmlChar* name; */
    xmlSecHrefRsaSha1,                          /* const xmlChar* href; */
    xmlSecTransformUsageSignatureMethod,        /* xmlSecTransformUsage usage; */

    xmlSecMSCryptoSignatureInitialize,          /* xmlSecTransformInitializeMethod initialize; */
    xmlSecMSCryptoSignatureFinalize,            /* xmlSecTransformFinalizeMethod finalize; */
    NULL,                                       /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    xmlSecMSCryptoSignatureSetKeyReq,           /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    xmlSecMSCryptoSignatureSetKey,              /* xmlSecTransformSetKeyMethod setKey; */
    xmlSecMSCryptoSignatureVerify,              /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecMSCryptoSignatureExecute,             /* xmlSecTransformExecuteMethod execute; */
    NULL,                                       /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief The RSA-SHA1 signature transform klass.
 * @return RSA-SHA1 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCryptoTransformRsaSha1GetKlass(void) {
    return(&xmlSecMSCryptoRsaSha1Klass);
}
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
/******************************************************************************
 *
 * RSA-SHA2-256 signature transform
 *
 *****************************************************************************/
static xmlSecTransformKlass xmlSecMSCryptoRsaSha256Klass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecMSCryptoSignatureSize,                /* xmlSecSize objSize */

    xmlSecNameRsaSha256,                        /* const xmlChar* name; */
    xmlSecHrefRsaSha256,                        /* const xmlChar* href; */
    xmlSecTransformUsageSignatureMethod,        /* xmlSecTransformUsage usage; */

    xmlSecMSCryptoSignatureInitialize,          /* xmlSecTransformInitializeMethod initialize; */
    xmlSecMSCryptoSignatureFinalize,            /* xmlSecTransformFinalizeMethod finalize; */
    NULL,                                       /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    xmlSecMSCryptoSignatureSetKeyReq,           /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    xmlSecMSCryptoSignatureSetKey,              /* xmlSecTransformSetKeyMethod setKey; */
    xmlSecMSCryptoSignatureVerify,              /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecMSCryptoSignatureExecute,             /* xmlSecTransformExecuteMethod execute; */
    NULL,                                       /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief The RSA-SHA2-256 signature transform klass.
 * @return RSA-SHA2-256 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCryptoTransformRsaSha256GetKlass(void) {
    return(&xmlSecMSCryptoRsaSha256Klass);
}
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
/******************************************************************************
 *
 * RSA-SHA2-384 signature transform
 *
 *****************************************************************************/
static xmlSecTransformKlass xmlSecMSCryptoRsaSha384Klass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecMSCryptoSignatureSize,                /* xmlSecSize objSize */

    xmlSecNameRsaSha384,                        /* const xmlChar* name; */
    xmlSecHrefRsaSha384,                        /* const xmlChar* href; */
    xmlSecTransformUsageSignatureMethod,        /* xmlSecTransformUsage usage; */

    xmlSecMSCryptoSignatureInitialize,          /* xmlSecTransformInitializeMethod initialize; */
    xmlSecMSCryptoSignatureFinalize,            /* xmlSecTransformFinalizeMethod finalize; */
    NULL,                                       /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    xmlSecMSCryptoSignatureSetKeyReq,           /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    xmlSecMSCryptoSignatureSetKey,              /* xmlSecTransformSetKeyMethod setKey; */
    xmlSecMSCryptoSignatureVerify,              /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecMSCryptoSignatureExecute,             /* xmlSecTransformExecuteMethod execute; */
    NULL,                                       /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief The RSA-SHA2-384 signature transform klass.
 * @return RSA-SHA2-384 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCryptoTransformRsaSha384GetKlass(void) {
    return(&xmlSecMSCryptoRsaSha384Klass);
}
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
/******************************************************************************
 *
 * RSA-SHA2-512 signature transform
 *
 *****************************************************************************/
static xmlSecTransformKlass xmlSecMSCryptoRsaSha512Klass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecMSCryptoSignatureSize,                /* xmlSecSize objSize */

    xmlSecNameRsaSha512,                        /* const xmlChar* name; */
    xmlSecHrefRsaSha512,                        /* const xmlChar* href; */
    xmlSecTransformUsageSignatureMethod,        /* xmlSecTransformUsage usage; */

    xmlSecMSCryptoSignatureInitialize,          /* xmlSecTransformInitializeMethod initialize; */
    xmlSecMSCryptoSignatureFinalize,            /* xmlSecTransformFinalizeMethod finalize; */
    NULL,                                       /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    xmlSecMSCryptoSignatureSetKeyReq,           /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    xmlSecMSCryptoSignatureSetKey,              /* xmlSecTransformSetKeyMethod setKey; */
    xmlSecMSCryptoSignatureVerify,              /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecMSCryptoSignatureExecute,             /* xmlSecTransformExecuteMethod execute; */
    NULL,                                       /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief The RSA-SHA2-512 signature transform klass.
 * @return RSA-SHA2-512 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCryptoTransformRsaSha512GetKlass(void) {
    return(&xmlSecMSCryptoRsaSha512Klass);
}
#endif /* XMLSEC_NO_SHA512 */

#endif /* XMLSEC_NO_RSA */

#ifndef XMLSEC_NO_DSA
/******************************************************************************
 *
 * DSA-SHA1 signature transform
 *
 *****************************************************************************/

static xmlSecTransformKlass xmlSecMSCryptoDsaSha1Klass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecMSCryptoSignatureSize,                /* xmlSecSize objSize */

    xmlSecNameDsaSha1,                          /* const xmlChar* name; */
    xmlSecHrefDsaSha1,                          /* const xmlChar* href; */
    xmlSecTransformUsageSignatureMethod,        /* xmlSecTransformUsage usage; */

    xmlSecMSCryptoSignatureInitialize,          /* xmlSecTransformInitializeMethod initialize; */
    xmlSecMSCryptoSignatureFinalize,            /* xmlSecTransformFinalizeMethod finalize; */
    NULL,                                       /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    xmlSecMSCryptoSignatureSetKeyReq,           /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    xmlSecMSCryptoSignatureSetKey,              /* xmlSecTransformSetKeyMethod setKey; */
    xmlSecMSCryptoSignatureVerify,              /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecMSCryptoSignatureExecute,             /* xmlSecTransformExecuteMethod execute; */
    NULL,                                       /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief The DSA-SHA1 signature transform klass.
 * @return DSA-SHA1 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCryptoTransformDsaSha1GetKlass(void) {
    return(&xmlSecMSCryptoDsaSha1Klass);
}

#endif /* XMLSEC_NO_DSA */

#ifndef XMLSEC_NO_GOST
/******************************************************************************
 *
 * GOST2001-GOSTR3411_94 signature transform
 *
 *****************************************************************************/

static xmlSecTransformKlass xmlSecMSCryptoGost2001GostR3411_94Klass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecMSCryptoSignatureSize,                /* xmlSecSize objSize */

    xmlSecNameGost2001GostR3411_94,                             /* const xmlChar* name; */
    xmlSecHrefGost2001GostR3411_94,                             /* const xmlChar* href; */
    xmlSecTransformUsageSignatureMethod,        /* xmlSecTransformUsage usage; */

    xmlSecMSCryptoSignatureInitialize,          /* xmlSecTransformInitializeMethod initialize; */
    xmlSecMSCryptoSignatureFinalize,            /* xmlSecTransformFinalizeMethod finalize; */
    NULL,                                       /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    xmlSecMSCryptoSignatureSetKeyReq,           /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    xmlSecMSCryptoSignatureSetKey,              /* xmlSecTransformSetKeyMethod setKey; */
    xmlSecMSCryptoSignatureVerify,              /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecMSCryptoSignatureExecute,             /* xmlSecTransformExecuteMethod execute; */
    NULL,                                       /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief The GOST2001-GOSTR3411_94 signature transform klass.
 * @details The GOST2001-GOSTR3411_94 signature transform klass.
 * @return GOST2001-GOSTR3411_94 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCryptoTransformGost2001GostR3411_94GetKlass(void) {
    return(&xmlSecMSCryptoGost2001GostR3411_94Klass);
}

#endif /* XMLSEC_NO_GOST */


#ifndef XMLSEC_NO_GOST2012

/******************************************************************************
 *
 * GOST R 34.10-2012 256 signature transform
 *
 *****************************************************************************/

static xmlSecTransformKlass xmlSecMSCryptoGost2012_256Klass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecMSCryptoSignatureSize,                /* xmlSecSize objSize */

    xmlSecNameGostR3410_2012GostR3411_2012_256, /* const xmlChar* name; */
    xmlSecHrefGostR3410_2012GostR3411_2012_256, /* const xmlChar* href; */
    xmlSecTransformUsageSignatureMethod,        /* xmlSecTransformUsage usage; */

    xmlSecMSCryptoSignatureInitialize,          /* xmlSecTransformInitializeMethod initialize; */
    xmlSecMSCryptoSignatureFinalize,            /* xmlSecTransformFinalizeMethod finalize; */
    NULL,                                       /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    xmlSecMSCryptoSignatureSetKeyReq,           /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    xmlSecMSCryptoSignatureSetKey,              /* xmlSecTransformSetKeyMethod setKey; */
    xmlSecMSCryptoSignatureVerify,              /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecMSCryptoSignatureExecute,             /* xmlSecTransformExecuteMethod execute; */
    NULL,                                       /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief The GOST R 34.10-2012 signature transform klass (256 bit).
 * @return GOST R 34.10-2012 signature transform klass (256 bit).
 */
xmlSecTransformId
xmlSecMSCryptoTransformGost2012_256GetKlass(void) {
    return(&xmlSecMSCryptoGost2012_256Klass);
}

/******************************************************************************
 *
 * GOST R 34.10-2012 512 signature transform
 *
 *****************************************************************************/

static xmlSecTransformKlass xmlSecMSCryptoGost2012_512Klass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecMSCryptoSignatureSize,                /* xmlSecSize objSize */

    xmlSecNameGostR3410_2012GostR3411_2012_512, /* const xmlChar* name; */
    xmlSecHrefGostR3410_2012GostR3411_2012_512, /* const xmlChar* href; */
    xmlSecTransformUsageSignatureMethod,        /* xmlSecTransformUsage usage; */

    xmlSecMSCryptoSignatureInitialize,          /* xmlSecTransformInitializeMethod initialize; */
    xmlSecMSCryptoSignatureFinalize,            /* xmlSecTransformFinalizeMethod finalize; */
    NULL,                                       /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    xmlSecMSCryptoSignatureSetKeyReq,           /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    xmlSecMSCryptoSignatureSetKey,              /* xmlSecTransformSetKeyMethod setKey; */
    xmlSecMSCryptoSignatureVerify,              /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecMSCryptoSignatureExecute,             /* xmlSecTransformExecuteMethod execute; */
    NULL,                                       /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief The GOST R 34.10-2012 signature transform klass (512 bit).
 * @return GOST R 34.10-2012 signature transform klass (512 bit).
 */
xmlSecTransformId
xmlSecMSCryptoTransformGost2012_512GetKlass(void) {
    return(&xmlSecMSCryptoGost2012_512Klass);
}

#endif /* XMLSEC_NO_GOST2012 */
