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
 * @brief Signatures implementation for MSCng.
 */
#include "globals.h"

#include <string.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>
#include <xmlsec/transforms.h>
#include <xmlsec/errors.h>

#include <xmlsec/mscng/crypto.h>
#include <xmlsec/mscng/certkeys.h>

#include "../cast_helpers.h"
#include "private.h"

/******************************************************************************
 *
 * DSA
 *
 * https://www.w3.org/TR/xmldsig-core1/#sec-DSA
 * The output of the DSA algorithm consists of a pair of integers usually referred to as the pair (r, s).
 * DSA-SHA1: Integer to octet-stream conversion must be done according to the I2OSP operation defined
 *           in the RFC 3447 [PKCS1] specification with a l parameter equal to 20
 * DSA-SHA256: The pairs (2048, 256) and (3072, 256) correspond to the algorithm DSAwithSHA256
 *****************************************************************************/
#define XMLSEC_MSCNG_SIGNATURE_DSA_SHA1_HALF_LEN              (160 / 8)
#define XMLSEC_MSCNG_SIGNATURE_DSA_SHA256_HALF_LEN            (256 / 8)

/******************************************************************************
 *
 * Internal MSCng signatures ctx
 *
 *****************************************************************************/
typedef struct _xmlSecMSCngSignatureCtx      xmlSecMSCngSignatureCtx,
                                             *xmlSecMSCngSignatureCtxPtr;
struct _xmlSecMSCngSignatureCtx {
    xmlSecKeyDataPtr    data;
    xmlSecKeyDataId     keyId;
    DWORD               signatureHalfSize;
    LPCWSTR pszHashAlgId;
    DWORD cbHash;
    PBYTE pbHash;
    BCRYPT_ALG_HANDLE hHashAlg;
    PBYTE pbHashObject;
    BCRYPT_HASH_HANDLE hHash;
    ULONG dwInfoFlags;
    ULONG dwRsaPssSaltSize;
    xmlSecBuffer preSignBuffer; /* ML-DSA (FIPS 204): the raw message, signed/verified without a hash */
};

/******************************************************************************
 *
 * Signature transforms
 *
 *****************************************************************************/
XMLSEC_TRANSFORM_DECLARE(MSCngSignature, xmlSecMSCngSignatureCtx)
#define xmlSecMSCngSignatureSize XMLSEC_TRANSFORM_SIZE(MSCngSignature)

static int      xmlSecMSCngSignatureCheckId             (xmlSecTransformPtr transform);
static int      xmlSecMSCngSignatureInitialize          (xmlSecTransformPtr transform);
static void     xmlSecMSCngSignatureFinalize            (xmlSecTransformPtr transform);
static int      xmlSecMSCngSignatureSetKeyReq           (xmlSecTransformPtr transform,
                                                         xmlSecKeyReqPtr keyReq);
static int      xmlSecMSCngSignatureSetKey              (xmlSecTransformPtr transform,
                                                         xmlSecKeyPtr key);
static int      xmlSecMSCngSignatureVerify              (xmlSecTransformPtr transform,
                                                         const xmlSecByte* data,
                                                         xmlSecSize dataSize,
                                                         xmlSecTransformCtxPtr transformCtx);
static int      xmlSecMSCngSignatureExecute             (xmlSecTransformPtr transform,
                                                         int last,
                                                         xmlSecTransformCtxPtr transformCtx);
#ifndef XMLSEC_NO_MLDSA
static const WCHAR* xmlSecMSCngSignatureGetMlDsaExpectedParamSet(xmlSecTransformPtr transform);
static int      xmlSecMSCngSignatureGetMlDsaKeyParamSet (xmlSecKeyDataPtr data,
                                                         WCHAR* paramSet,
                                                         xmlSecSize paramSetSize);
#endif /* XMLSEC_NO_MLDSA */


/* Helper macros to define the transform klass */

#define XMLSEC_MSCNG_SIGNATURE_KLASS_EX(name, readNode)                                                         \
static xmlSecTransformKlass xmlSecMSCng ## name ## Klass = {                                                    \
    sizeof(xmlSecTransformKlass),              /* xmlSecSize klassSize */                                       \
    xmlSecMSCngSignatureSize,                  /* xmlSecSize objSize */                                         \
    xmlSecName ## name,                        /* const xmlChar* name; */                                       \
    xmlSecHref ## name,                        /* const xmlChar* href; */                                       \
    xmlSecTransformUsageSignatureMethod,       /* xmlSecTransformUsage usage; */                                \
    xmlSecMSCngSignatureInitialize,            /* xmlSecTransformInitializeMethod initialize; */                \
    xmlSecMSCngSignatureFinalize,              /* xmlSecTransformFinalizeMethod finalize; */                    \
    readNode,                                  /* xmlSecTransformNodeReadMethod readNode; */                    \
    NULL,                                      /* xmlSecTransformNodeWriteMethod writeNode; */                  \
    xmlSecMSCngSignatureSetKeyReq,             /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */         \
    xmlSecMSCngSignatureSetKey,                /* xmlSecTransformSetKeyMethod setKey; */                        \
    xmlSecMSCngSignatureVerify,                /* xmlSecTransformVerifyMethod verify; */                        \
    xmlSecTransformDefaultGetDataType,         /* xmlSecTransformGetDataTypeMethod getDataType; */              \
    xmlSecTransformDefaultPushBin,             /* xmlSecTransformPushBinMethod pushBin; */                      \
    xmlSecTransformDefaultPopBin,              /* xmlSecTransformPopBinMethod popBin; */                        \
    NULL,                                      /* xmlSecTransformPushXmlMethod pushXml; */                      \
    NULL,                                      /* xmlSecTransformPopXmlMethod popXml; */                        \
    xmlSecMSCngSignatureExecute,               /* xmlSecTransformExecuteMethod execute; */                      \
    NULL,                                      /* void* reserved0; */                                           \
    NULL,                                      /* void* reserved1; */                                           \
};

#define XMLSEC_MSCNG_SIGNATURE_KLASS(name)                                                           \
    XMLSEC_MSCNG_SIGNATURE_KLASS_EX(name, NULL)


static int xmlSecMSCngSignatureCheckId(xmlSecTransformPtr transform) {

#ifndef XMLSEC_NO_DSA

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformDsaSha1Id)) {
       return(1);
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformDsaSha256Id)) {
       return(1);
    } else
#endif /* XMLSEC_NO_SHA256 */

#endif /* XMLSEC_NO_DSA */

#ifndef XMLSEC_NO_RSA

#ifndef XMLSEC_NO_MD5
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaMd5Id)) {
       return(1);
    } else
#endif /* XMLSEC_NO_MD5 */

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaSha1Id)) {
       return(1);
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaSha256Id)) {
       return(1);
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaSha384Id)) {
       return(1);
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaSha512Id)) {
       return(1);
    } else
#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA1
    if (xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaPssSha1Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
    if (xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaPssSha256Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if (xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaPssSha384Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if (xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaPssSha512Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA3
    if (xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaPssSha3_256Id)) {
        return(1);
    } else
    if (xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaPssSha3_384Id)) {
        return(1);
    } else
    if (xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaPssSha3_512Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA3 */

#endif /* XMLSEC_NO_RSA */

#ifndef XMLSEC_NO_EC

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformEcdsaSha1Id)) {
       return(1);
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformEcdsaSha256Id)) {
       return(1);
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformEcdsaSha384Id)) {
       return(1);
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformEcdsaSha512Id)) {
       return(1);
    } else
#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA3
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformEcdsaSha3_256Id)) {
       return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformEcdsaSha3_384Id)) {
       return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformEcdsaSha3_512Id)) {
       return(1);
    } else
#endif /* XMLSEC_NO_SHA3 */

#endif /* XMLSEC_NO_EC */

#ifndef XMLSEC_NO_MLDSA
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformMLDSA44Id)) {
       return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformMLDSA65Id)) {
       return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformMLDSA87Id)) {
       return(1);
    } else
#endif /* XMLSEC_NO_MLDSA */

    /* not found */
    return(0);
}

static int xmlSecMSCngSignatureInitialize(xmlSecTransformPtr transform) {
    xmlSecMSCngSignatureCtxPtr ctx;

    xmlSecAssert2(xmlSecMSCngSignatureCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngSignatureSize), -1);

    ctx = xmlSecMSCngSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    memset(ctx, 0, sizeof(xmlSecMSCngSignatureCtx));

#ifndef XMLSEC_NO_DSA

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformDsaSha1Id)) {
        ctx->pszHashAlgId = BCRYPT_SHA1_ALGORITHM;
        ctx->keyId = xmlSecMSCngKeyDataDsaId;
        ctx->signatureHalfSize = XMLSEC_MSCNG_SIGNATURE_DSA_SHA1_HALF_LEN;
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformDsaSha256Id)) {
        ctx->pszHashAlgId = BCRYPT_SHA256_ALGORITHM;
        ctx->keyId = xmlSecMSCngKeyDataDsaId;
        ctx->signatureHalfSize = XMLSEC_MSCNG_SIGNATURE_DSA_SHA256_HALF_LEN;
    } else
#endif /* XMLSEC_NO_SHA256 */

#endif /* XMLSEC_NO_DSA */

#ifndef XMLSEC_NO_RSA

#ifndef XMLSEC_NO_MD5
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaMd5Id)) {
        ctx->pszHashAlgId = BCRYPT_MD5_ALGORITHM;
        ctx->keyId = xmlSecMSCngKeyDataRsaId;
        ctx->dwInfoFlags = BCRYPT_PAD_PKCS1;
    } else
#endif /* XMLSEC_NO_MD5 */

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaSha1Id)) {
        ctx->pszHashAlgId = BCRYPT_SHA1_ALGORITHM;
        ctx->keyId = xmlSecMSCngKeyDataRsaId;
        ctx->dwInfoFlags = BCRYPT_PAD_PKCS1;
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaSha256Id)) {
        ctx->pszHashAlgId = BCRYPT_SHA256_ALGORITHM;
        ctx->keyId = xmlSecMSCngKeyDataRsaId;
        ctx->dwInfoFlags = BCRYPT_PAD_PKCS1;
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaSha384Id)) {
        ctx->pszHashAlgId = BCRYPT_SHA384_ALGORITHM;
        ctx->keyId = xmlSecMSCngKeyDataRsaId;
        ctx->dwInfoFlags = BCRYPT_PAD_PKCS1;
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaSha512Id)) {
        ctx->pszHashAlgId = BCRYPT_SHA512_ALGORITHM;
        ctx->keyId = xmlSecMSCngKeyDataRsaId;
        ctx->dwInfoFlags = BCRYPT_PAD_PKCS1;
    } else
#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA1
    if (xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaPssSha1Id)) {
        ctx->pszHashAlgId = BCRYPT_SHA1_ALGORITHM;
        ctx->keyId = xmlSecMSCngKeyDataRsaId;
        ctx->dwInfoFlags = BCRYPT_PAD_PSS;
        ctx->dwRsaPssSaltSize = 20; /* The default salt length is the length of the hash function. */
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
    if (xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaPssSha256Id)) {
        ctx->pszHashAlgId = BCRYPT_SHA256_ALGORITHM;
        ctx->keyId = xmlSecMSCngKeyDataRsaId;
        ctx->dwInfoFlags = BCRYPT_PAD_PSS;
        ctx->dwRsaPssSaltSize = 32; /* The default salt length is the length of the hash function. */
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if (xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaPssSha384Id)) {
        ctx->pszHashAlgId = BCRYPT_SHA384_ALGORITHM;
        ctx->keyId = xmlSecMSCngKeyDataRsaId;
        ctx->dwInfoFlags = BCRYPT_PAD_PSS;
        ctx->dwRsaPssSaltSize = 48; /* The default salt length is the length of the hash function. */
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if (xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaPssSha512Id)) {
        ctx->pszHashAlgId = BCRYPT_SHA512_ALGORITHM;
        ctx->keyId = xmlSecMSCngKeyDataRsaId;
        ctx->dwInfoFlags = BCRYPT_PAD_PSS;
        ctx->dwRsaPssSaltSize = 64; /* The default salt length is the length of the hash function. */
    } else
#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA3
    if (xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaPssSha3_256Id)) {
        ctx->pszHashAlgId = BCRYPT_SHA3_256_ALGORITHM;
        ctx->keyId = xmlSecMSCngKeyDataRsaId;
        ctx->dwInfoFlags = BCRYPT_PAD_PSS;
        ctx->dwRsaPssSaltSize = 32; /* The default salt length is the length of the hash function. */
    } else
    if (xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaPssSha3_384Id)) {
        ctx->pszHashAlgId = BCRYPT_SHA3_384_ALGORITHM;
        ctx->keyId = xmlSecMSCngKeyDataRsaId;
        ctx->dwInfoFlags = BCRYPT_PAD_PSS;
        ctx->dwRsaPssSaltSize = 48; /* The default salt length is the length of the hash function. */
    } else
    if (xmlSecTransformCheckId(transform, xmlSecMSCngTransformRsaPssSha3_512Id)) {
        ctx->pszHashAlgId = BCRYPT_SHA3_512_ALGORITHM;
        ctx->keyId = xmlSecMSCngKeyDataRsaId;
        ctx->dwInfoFlags = BCRYPT_PAD_PSS;
        ctx->dwRsaPssSaltSize = 64; /* The default salt length is the length of the hash function. */
    } else
#endif /* XMLSEC_NO_SHA3 */

#endif /* XMLSEC_NO_RSA */

#ifndef XMLSEC_NO_EC

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformEcdsaSha1Id)) {
        ctx->pszHashAlgId = BCRYPT_SHA1_ALGORITHM;
        ctx->keyId = xmlSecMSCngKeyDataEcId;
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformEcdsaSha256Id)) {
        ctx->pszHashAlgId = BCRYPT_SHA256_ALGORITHM;
        ctx->keyId = xmlSecMSCngKeyDataEcId;
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformEcdsaSha384Id)) {
        ctx->pszHashAlgId = BCRYPT_SHA384_ALGORITHM;
        ctx->keyId = xmlSecMSCngKeyDataEcId;
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformEcdsaSha512Id)) {
        ctx->pszHashAlgId = BCRYPT_SHA512_ALGORITHM;
        ctx->keyId = xmlSecMSCngKeyDataEcId;
    } else
#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA3
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformEcdsaSha3_256Id)) {
        ctx->pszHashAlgId = BCRYPT_SHA3_256_ALGORITHM;
        ctx->keyId = xmlSecMSCngKeyDataEcId;
    } else
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformEcdsaSha3_384Id)) {
        ctx->pszHashAlgId = BCRYPT_SHA3_384_ALGORITHM;
        ctx->keyId = xmlSecMSCngKeyDataEcId;
    } else
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformEcdsaSha3_512Id)) {
        ctx->pszHashAlgId = BCRYPT_SHA3_512_ALGORITHM;
        ctx->keyId = xmlSecMSCngKeyDataEcId;
    } else
#endif /* XMLSEC_NO_SHA3 */

#endif /* XMLSEC_NO_EC */

#ifndef XMLSEC_NO_MLDSA
    /* ML-DSA (FIPS 204) signs the raw message without a hash */
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformMLDSA44Id)) {
        ctx->keyId = xmlSecMSCngKeyDataMLDSAId;
        ctx->dwInfoFlags = BCRYPT_PAD_PQDSA;
    } else
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformMLDSA65Id)) {
        ctx->keyId = xmlSecMSCngKeyDataMLDSAId;
        ctx->dwInfoFlags = BCRYPT_PAD_PQDSA;
    } else
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformMLDSA87Id)) {
        ctx->keyId = xmlSecMSCngKeyDataMLDSAId;
        ctx->dwInfoFlags = BCRYPT_PAD_PQDSA;
    } else
#endif /* XMLSEC_NO_MLDSA */

    /* not found */
    {
        xmlSecInvalidTransformError(transform);
        return(-1);
    }

#ifndef XMLSEC_NO_MLDSA
    if(ctx->keyId == xmlSecMSCngKeyDataMLDSAId) {
        /* ML-DSA accumulates the raw message in preSignBuffer */
        if(xmlSecBufferInitialize(&ctx->preSignBuffer, 0) < 0) {
            xmlSecInternalError("xmlSecBufferInitialize(preSignBuffer)", xmlSecTransformGetName(transform));
            return(-1);
        }
        ctx->preSignBuffer.allocMode = xmlSecAllocModeDouble; /* this buffer accumulates the whole message and might need to grow */
    }
#endif /* XMLSEC_NO_MLDSA */

    return(0);
}

static void xmlSecMSCngSignatureFinalize(xmlSecTransformPtr transform) {
    xmlSecMSCngSignatureCtxPtr ctx;
    NTSTATUS status;

    xmlSecAssert(xmlSecMSCngSignatureCheckId(transform));
    xmlSecAssert(xmlSecTransformCheckSize(transform, xmlSecMSCngSignatureSize));

    ctx = xmlSecMSCngSignatureGetCtx(transform);
    xmlSecAssert(ctx != NULL);

    if(ctx->data != NULL) {
        xmlSecKeyDataDestroy(ctx->data);
    }

    /* Destroy the hash, close the algorithm provider, then free the hash object and buffer. */
    if(ctx->hHash != 0) {
        status = BCryptDestroyHash(ctx->hHash);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptDestroyHash", NULL, status);
        }
    }

    if(ctx->hHashAlg != 0) {
        status = BCryptCloseAlgorithmProvider(ctx->hHashAlg, 0);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptCloseAlgorithmProvider", NULL, status);
        }
    }

    if(ctx->pbHashObject != NULL) {
        xmlFree(ctx->pbHashObject);
    }

    if(ctx->pbHash != NULL) {
        xmlFree(ctx->pbHash);
    }

#ifndef XMLSEC_NO_MLDSA
    xmlSecBufferFinalize(&ctx->preSignBuffer);
#endif /* XMLSEC_NO_MLDSA */

    memset(ctx, 0, sizeof(xmlSecMSCngSignatureCtx));
}

static int
xmlSecMSCngSignatureSetKey(xmlSecTransformPtr transform, xmlSecKeyPtr key) {
    xmlSecMSCngSignatureCtxPtr ctx;
    xmlSecKeyDataPtr value;

    xmlSecAssert2(xmlSecMSCngSignatureCheckId(transform), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationSign) || (transform->operation == xmlSecTransformOperationVerify), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngSignatureSize), -1);
    xmlSecAssert2(key != NULL, -1);

    ctx = xmlSecMSCngSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->keyId != NULL, -1);
#ifndef XMLSEC_NO_MLDSA
    /* ML-DSA (FIPS 204) signs the raw message without a hash */
    if(ctx->keyId == xmlSecMSCngKeyDataMLDSAId) {
        xmlSecAssert2(ctx->pszHashAlgId == 0, -1);
    } else
#endif /* XMLSEC_NO_MLDSA */
    {
        xmlSecAssert2(ctx->pszHashAlgId != 0, -1);
    }
    xmlSecAssert2(xmlSecKeyCheckId(key, ctx->keyId), -1);

    value = xmlSecKeyGetValue(key);
    xmlSecAssert2(value != NULL, -1);

#ifndef XMLSEC_NO_MLDSA
    if(ctx->keyId == xmlSecMSCngKeyDataMLDSAId) {
        const WCHAR* expectedParamSet;
        WCHAR actualParamSet[8];
        int ret;

        expectedParamSet = xmlSecMSCngSignatureGetMlDsaExpectedParamSet(transform);
        if(expectedParamSet == NULL) {
            xmlSecInvalidTransformError(transform);
            return(-1);
        }

        ret = xmlSecMSCngSignatureGetMlDsaKeyParamSet(value, actualParamSet,
            sizeof(actualParamSet) / sizeof(actualParamSet[0]));
        if(ret < 0) {
            xmlSecInternalError("xmlSecMSCngSignatureGetMlDsaKeyParamSet", xmlSecTransformGetName(transform));
            return(-1);
        }

        if(wcscmp(expectedParamSet, actualParamSet) != 0) {
            xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_KEY_DATA,
                xmlSecTransformGetName(transform),
                "ML-DSA transform/key parameter set mismatch");
            return(-1);
        }
    }
#endif /* XMLSEC_NO_MLDSA */

#ifndef XMLSEC_NO_DSA
    /* the xmlsec DSA signature layout is fixed at 2 * signatureHalfSize bytes
     * for the transform (see xmlSecMSCngSignatureInitialize) while the CNG
     * signature size is 2 * qSize; only officially supported DSA parameter
     * sets are accepted (XMLDSIG11 Section 6.4.1): DSA-SHA1 is defined for the
     * (1024, 160) set only and DSA-SHA256 for the (2048, 256) and (3072, 256)
     * sets only; the (2048, 224) set is not used by the specification, so the
     * key q size must match the transform half size exactly and any other
     * combination is rejected up front, so that the mismatch produces a clear
     * diagnostic instead of a confusing CNG error during signing or
     * verification */
    if(ctx->keyId == xmlSecMSCngKeyDataDsaId) {
        BCRYPT_KEY_HANDLE pubkey;
        DWORD qSize = 0;
        int ret;

        pubkey = xmlSecMSCngKeyDataGetPubkey(value);
        if(pubkey == 0) {
            xmlSecInternalError("xmlSecMSCngKeyDataGetPubkey", xmlSecTransformGetName(transform));
            return(-1);
        }

        ret = xmlSecMSCngDsaGetQSizeInBytes(pubkey, &qSize);
        if(ret < 0) {
            xmlSecInternalError("xmlSecMSCngDsaGetQSizeInBytes", xmlSecTransformGetName(transform));
            return(-1);
        }

        if(qSize != ctx->signatureHalfSize) {
            xmlSecOtherError3(XMLSEC_ERRORS_R_INVALID_KEY_DATA, xmlSecTransformGetName(transform),
                "DSA key q size (%lu bytes) does not match the transform signature "
                "half size (%lu bytes); only officially supported DSA parameter "
                "sets are accepted", (unsigned long)qSize,
                (unsigned long)ctx->signatureHalfSize);
            return(-1);
        }
    }
#endif /* XMLSEC_NO_DSA */

    /* free previous value (if any) */
    if(ctx->data != NULL) {
        xmlSecKeyDataDestroy(ctx->data);
        ctx->data = NULL;
    }

    ctx->data = xmlSecKeyDataDuplicate(value);
    if(ctx->data == NULL) {
        xmlSecInternalError("xmlSecKeyDataDuplicate", xmlSecTransformGetName(transform));
        return(-1);
    }

    return(0);
}

#ifndef XMLSEC_NO_MLDSA
/* Returns the expected ML-DSA parameter set name for the current transform. */
static const WCHAR*
xmlSecMSCngSignatureGetMlDsaExpectedParamSet(xmlSecTransformPtr transform) {
    xmlSecAssert2(transform != NULL, NULL);

    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformMLDSA44Id)) {
        return(L"44");
    }
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformMLDSA65Id)) {
        return(L"65");
    }
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformMLDSA87Id)) {
        return(L"87");
    }

    return(NULL);
}

/* Extracts ML-DSA parameter set name from a CNG PQDSA public key blob. */
static int
xmlSecMSCngSignatureGetMlDsaKeyParamSet(xmlSecKeyDataPtr data,
    WCHAR* paramSet, xmlSecSize paramSetSize) {
    BCRYPT_KEY_HANDLE pubkey;
    PUCHAR pbBlob = NULL;
    DWORD cbBlob = 0;
    DWORD cbParamSet;
    DWORD cbData;
    DWORD cbChars;
    NTSTATUS status;
    int ret = -1;

    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(paramSet != NULL, -1);
    xmlSecAssert2(paramSetSize > 0, -1);

    pubkey = xmlSecMSCngKeyDataGetPubkey(data);
    if(pubkey == 0) {
        xmlSecOtherError(XMLSEC_ERRORS_R_KEY_NOT_FOUND, NULL,
            "ML-DSA key data doesn't contain a public key handle");
        return(-1);
    }

    status = BCryptExportKey(pubkey, NULL, BCRYPT_PQDSA_PUBLIC_BLOB,
        NULL, 0, &cbBlob, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptExportKey(ML-DSA size)", NULL, status);
        goto done;
    }
    if(cbBlob <= 12) {
        /* the blob must be larger than the 12-byte header that precedes
         * the parameter set name (checked below) */
        xmlSecInvalidSizeLessThanError("BCryptExportKey(ML-DSA) blob size",
            (xmlSecSize)cbBlob, (xmlSecSize)13, NULL);
        goto done;
    }

    pbBlob = (PUCHAR)xmlMalloc(cbBlob);
    if(pbBlob == NULL) {
        xmlSecMallocError(cbBlob, NULL);
        goto done;
    }

    status = BCryptExportKey(pubkey, NULL, BCRYPT_PQDSA_PUBLIC_BLOB,
        pbBlob, cbBlob, &cbData, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptExportKey(ML-DSA data)", NULL, status);
        goto done;
    }
    if(cbData != cbBlob) {
        xmlSecInvalidSizeError("BCryptExportKey(ML-DSA) blob size",
            (xmlSecSize)cbData, (xmlSecSize)cbBlob, NULL);
        goto done;
    }

    memcpy(&cbParamSet, pbBlob + 4, sizeof(cbParamSet));
    if((cbParamSet < sizeof(WCHAR)) || (cbParamSet > (cbBlob - 12)) ||
       ((cbParamSet % sizeof(WCHAR)) != 0)) {
        xmlSecInvalidSizeDataError("ML-DSA key param set size", (xmlSecSize)cbParamSet,
            "a valid WCHAR string length", NULL);
        goto done;
    }

    cbChars = cbParamSet / sizeof(WCHAR);
    if((xmlSecSize)cbChars > paramSetSize) {
        xmlSecInvalidSizeMoreThanError("ML-DSA key param set size", (xmlSecSize)cbChars,
            paramSetSize, NULL);
        goto done;
    }

    memcpy(paramSet, pbBlob + 12, cbParamSet);
    if((paramSet[cbChars - 1] != L'\0') || (paramSet[0] == L'\0')) {
        xmlSecInvalidDataError("ML-DSA key param set string", NULL);
        goto done;
    }

    ret = 0;

done:
    if(pbBlob != NULL) {
        xmlFree(pbBlob);
    }
    return(ret);
}
#endif /* XMLSEC_NO_MLDSA */

static int xmlSecMSCngSignatureSetKeyReq(xmlSecTransformPtr transform,  xmlSecKeyReqPtr keyReq) {
    xmlSecMSCngSignatureCtxPtr ctx;

    xmlSecAssert2(xmlSecMSCngSignatureCheckId(transform), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationSign) || (transform->operation == xmlSecTransformOperationVerify), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngSignatureSize), -1);
    xmlSecAssert2(keyReq != NULL, -1);

    ctx = xmlSecMSCngSignatureGetCtx(transform);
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
 * Fixes DSA/ECDSA signature values produced by implementations (e.g. Java)
 * that cut or add leading zeros to r and s. Per
 * https://www.w3.org/TR/xmldsig-core1/#sec-DSA and
 * https://www.w3.org/TR/xmldsig-core1/#sec-ECDSA the signature value consists
 * of the concatenation of the octet-encodings of r and s, each of a fixed
 * size: for DSA the hash-derived signature half size (see the DSA section
 * comment above: 20 bytes for DSA-SHA1, 32 bytes for DSA-SHA256) or the size
 * of the base point order of the curve in bytes for ECDSA (e.g. 32 for the
 * P-256 curve and 66 for the P-521 curve). The input is left unchanged when it
 * already has the expected length; otherwise the leading zeros are added (too
 * short) or stripped (too long, after verifying they are actually zero).
*/
static int
xmlSecMSCngSignatureFixBrokenJava(xmlSecMSCngSignatureCtxPtr ctx,
    const xmlSecByte* data, xmlSecSize dataSize,
    const xmlSecByte** out, xmlSecSize* outSize
) {
    xmlSecSize halfSize;
    xmlSecSize keySize;
    xmlSecByte* res;
    xmlSecSize offset;
    xmlSecSize i;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->data != NULL, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2(outSize != NULL, -1);

#ifndef XMLSEC_NO_DSA
    if (ctx->keyId == xmlSecMSCngKeyDataDsaId) {
        halfSize = ctx->signatureHalfSize;
    } else
#endif /* XMLSEC_NO_DSA */

#ifndef XMLSEC_NO_EC
    if (ctx->keyId == xmlSecMSCngKeyDataEcId) {
        keySize = xmlSecMSCngCertKeyDataGetSizeInBits(ctx->data);
        if (keySize == 0) {
            xmlSecInternalError("xmlSecMSCngCertKeyDataGetSizeInBits", NULL);
            return(-1);
        }
        halfSize = XMLSEC_BITS_TO_BYTES(keySize);
    } else
#endif /* XMLSEC_NO_EC */

    {
        /* nothing to do: this only applies to DSA and ECDSA signatures */
        return(0);
    }

    /* check the size: we expect the DSA/ECDSA r and s to be the same size and either have
     * fixed size (DSA) or match the size of the key (ECDSA) */
    if (2 * halfSize == dataSize) {
        return(0);
    }

    /* limitation: the total length difference alone cannot tell how many
     * leading zeros were cut (or added) by r and s individually, so both
     * fixes below assume that the difference is split evenly between the
     * two halves. If the halves were trimmed or extended by different
     * amounts, the reconstructed r/s values are wrong and the signature is
     * rejected later by CNG (fail-closed: no verification bypass, only a
     * possible false rejection) */
    if ((dataSize < 2 * halfSize) && (dataSize % 2 == 0)) {
        /* however some implementations (e.g. Java) cut leading zeros:
         * https://github.com/lsh123/xmlsec/issues/228 */

        /* let's fix it! */
        res = (xmlSecByte*)xmlMalloc(2 * halfSize);
        if (res == NULL) {
            xmlSecMallocError(2 * halfSize, NULL);
            return(-1);
        }
        memset(res, 0, 2 * halfSize);

        /* add zeros at the beginning of both r and s */
        offset = (2 * halfSize - dataSize) / 2;
        memcpy(res + offset, data, dataSize / 2);
        memcpy(res + halfSize + offset, data + dataSize / 2, dataSize / 2);

        /* success */
        (*out) = res;
        (*outSize) = 2 * halfSize;
    } else if ((dataSize > 2 * halfSize) && (dataSize % 2 == 0)) {
        /* however some implementations (e.g. Java) add leading zeros:
         * https://github.com/lsh123/xmlsec/issues/941 */
        offset = (dataSize - 2 * halfSize) / 2;

        /* the stripped bytes must actually be zeros; non-zero leading bytes mean
         * the original r/s values are out of range and the signature is rejected */
        for(i = 0; i < offset; i++) {
            if((data[i] != 0) || (data[dataSize / 2 + i] != 0)) {
                xmlSecInvalidDataError("DSA/ECDSA signature has non-zero leading bytes", NULL);
                return(-1);
            }
        }

        /* let's fix it! */
        res = (xmlSecByte*)xmlMalloc(2 * halfSize);
        if (res == NULL) {
            xmlSecMallocError(2 * halfSize, NULL);
            return(-1);
        }
        memset(res, 0, 2 * halfSize);

        /* remove zeros at the beginning of both r and s */
        memcpy(res, data + offset, halfSize);
        memcpy(res + halfSize, data + dataSize / 2 + offset, halfSize);

        /* success */
        (*out) = res;
        (*outSize) = 2 * halfSize;
    } else {
        xmlSecInternalError3("xmlSecMSCngSignatureFixBrokenJava", NULL,
            "expectedSignLen=" XMLSEC_SIZE_FMT "; actualSignLen=" XMLSEC_SIZE_FMT, 2 * halfSize, dataSize);
        return(-1);
    }

    /* done */
    return(0);
}

#ifndef XMLSEC_NO_EC
static int
xmlSecMSCngSignatureFixBrokenASN1(xmlSecMSCngSignatureCtxPtr ctx,
    const xmlSecByte* data, xmlSecSize dataSize,
    const xmlSecByte** out, xmlSecSize* outSize
) {
    xmlSecSize keySize;
    xmlSecSize halfSize;
    DWORD dwHalfSize;
    PCERT_ECC_SIGNATURE eccSignature = NULL;
    DWORD eccSignatureLen = 0;
    DWORD encodedLen = 0;
    DWORD dataLen;
    BOOL status;
    xmlSecByte* res;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->data != NULL, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2(outSize != NULL, -1);

    /* only ECDSA signatures are supported for ASN1 */
    if (ctx->keyId != xmlSecMSCngKeyDataEcId) {
        xmlSecNotImplementedError("MSCNG only supports ASN1 signature values for ECDSA");
        return(-1);
    }

    /* get half signature size */
    keySize = xmlSecMSCngCertKeyDataGetSizeInBits(ctx->data);
    if (keySize == 0) {
        xmlSecInternalError("xmlSecMSCngCertKeyDataGetSizeInBits", NULL);
        return(-1);
    }

    halfSize = XMLSEC_BITS_TO_BYTES(keySize);
    xmlSecAssert2(halfSize > 0, -1);
    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(halfSize, dwHalfSize, return(-1), NULL);

    /* parse asn1 structure, see https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/ns-wincrypt-cert_ecc_signature */
    XMLSEC_SAFE_CAST_SIZE_TO_UINT(dataSize, dataLen, return(-1), NULL);
    status = CryptDecodeObjectEx(
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        X509_ECC_SIGNATURE,
        data,
        dataLen,
        CRYPT_DECODE_ALLOC_FLAG,
        NULL,
        &eccSignature,
        &eccSignatureLen
    );
    if ((status != TRUE) || (eccSignature == NULL) || (eccSignatureLen == 0)) {
        xmlSecMSCngLastError("CryptDecodeObjectEx(X509_ECC_SIGNATURE)", NULL);
        if(eccSignature != NULL) {
            LocalFree(eccSignature);
        }
        return(-1);
    }

    /* check sizes */
    if ((eccSignature->r.cbData == 0) || (halfSize < eccSignature->r.cbData)) {
        xmlSecInternalError3("xmlSecMSCngSignatureFixBrokenASN1", NULL,
            "halfSize=" XMLSEC_SIZE_FMT "; eccSignature->r.cbData=" XMLSEC_SIZE_FMT, halfSize, (xmlSecSize)eccSignature->r.cbData);
        LocalFree(eccSignature);
        return(-1);
    }
    if ((eccSignature->s.cbData == 0) || (halfSize < eccSignature->s.cbData)) {
        xmlSecInternalError3("xmlSecMSCngSignatureFixBrokenASN1", NULL,
            "halfSize=" XMLSEC_SIZE_FMT "; eccSignature->s.cbData=" XMLSEC_SIZE_FMT, halfSize, (xmlSecSize)eccSignature->s.cbData);
        LocalFree(eccSignature);
        return(-1);
    }

    /* CryptDecodeObjectEx() tolerates trailing bytes after the DER structure, so
     * re-encode the parsed r/s and require the size to match the input exactly;
     * otherwise a SignatureValue with garbage appended after a valid
     * ECDSA-Sig-Value would be accepted. */
    status = CryptEncodeObjectEx(
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        X509_ECC_SIGNATURE,
        eccSignature,
        0,
        NULL,
        NULL,
        &encodedLen
    );
    if (status != TRUE) {
        xmlSecMSCngLastError("CryptEncodeObjectEx(X509_ECC_SIGNATURE)", NULL);
        LocalFree(eccSignature);
        return(-1);
    }
    if (encodedLen != dataLen) {
        xmlSecInternalError3("xmlSecMSCngSignatureFixBrokenASN1", NULL,
            "expectedSignLen=" XMLSEC_SIZE_FMT "; actualSignLen=" XMLSEC_SIZE_FMT, (xmlSecSize)encodedLen, (xmlSecSize)dataLen);
        LocalFree(eccSignature);
        return(-1);
    }

    /* copy r and s over */
    res = (xmlSecByte*)xmlMalloc(2 * halfSize);
    if (res == NULL) {
        xmlSecMallocError(2 * halfSize, NULL);
        LocalFree(eccSignature);
        return(-1);
    }
    memset(res, 0, 2 * halfSize);

    /* r and s are in little-endian order */
    memcpy(res, eccSignature->r.pbData, eccSignature->r.cbData);
    xmlSecMSCngReverseBytes(res, dwHalfSize);

    memcpy(res + halfSize, eccSignature->s.pbData, eccSignature->s.cbData);
    xmlSecMSCngReverseBytes(res + halfSize, dwHalfSize);

    /* success */
    (*out) = res;
    (*outSize) = 2 * halfSize;
    LocalFree(eccSignature);
    return(0);
}
#endif /* XMLSEC_NO_EC */

static int
xmlSecMSCngSignatureVerify(xmlSecTransformPtr transform,
    const xmlSecByte* data, xmlSecSize dataSize,
    xmlSecTransformCtxPtr transformCtx
) {
    xmlSecMSCngSignatureCtxPtr ctx;
    BCRYPT_KEY_HANDLE pubkey;
    NTSTATUS status;
    BCRYPT_PKCS1_PADDING_INFO pkcs1PaddingInfo;
    BCRYPT_PSS_PADDING_INFO pssPaddingInfo;
    VOID* pPaddingInfo = NULL;
    xmlSecByte* fixedData = NULL;
    xmlSecSize fixedDataSize = 0;
    xmlSecByte* dsaSig = NULL;
    DWORD cbHash;
    DWORD dwDataSize;
    int ret;
    int res = -1;

    xmlSecAssert2(xmlSecMSCngSignatureCheckId(transform), -1);
    xmlSecAssert2(transform->operation == xmlSecTransformOperationVerify, -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngSignatureSize), -1);
    xmlSecAssert2(transform->status == xmlSecTransformStatusFinished, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(dataSize > 0, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecMSCngSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    pubkey = xmlSecMSCngKeyDataGetPubkey(ctx->data);
    if(pubkey == 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataGetPubkey", xmlSecTransformGetName(transform));
        goto done;
    }

#ifndef XMLSEC_NO_MLDSA
    /* ML-DSA (FIPS 204) verifies the raw message accumulated in preSignBuffer;
     * the signature is computed over the message directly, without a hash
     * (https://learn.microsoft.com/en-us/windows/win32/seccng/cng-mldsa-examples)
     */
    if(ctx->keyId == xmlSecMSCngKeyDataMLDSAId) {
        xmlSecMSCngPqdsaPaddingInfo pqdsaPaddingInfo;
        xmlSecByte* msgData;
        DWORD dwMsgSize;
        xmlSecByte dummy = 0;

        msgData = xmlSecBufferGetData(&ctx->preSignBuffer);
        XMLSEC_SAFE_CAST_SIZE_TO_ULONG(xmlSecBufferGetSize(&ctx->preSignBuffer), dwMsgSize, goto done, xmlSecTransformGetName(transform));
        if((msgData == NULL) && (dwMsgSize == 0)) {
            /* empty message: BCryptVerifySignature requires a non-NULL
             * pointer even when the size is zero */
            msgData = &dummy;
        }
        xmlSecAssert2(msgData != NULL, -1);
        XMLSEC_SAFE_CAST_SIZE_TO_ULONG(dataSize, dwDataSize, goto done, xmlSecTransformGetName(transform));

        /* no signature context, no prehash algorithm */
        pqdsaPaddingInfo.pbCtx = NULL;
        pqdsaPaddingInfo.cbCtx = 0;
        pqdsaPaddingInfo.pszPrehashAlgId = NULL;

        status = BCryptVerifySignature(
            pubkey,
            &pqdsaPaddingInfo,
            (PBYTE)msgData,
            dwMsgSize,
            (PBYTE)data,
            dwDataSize,
            BCRYPT_PAD_PQDSA);
        if(status != STATUS_SUCCESS) {
            if(status == STATUS_INVALID_SIGNATURE) {
                xmlSecOtherError(XMLSEC_ERRORS_R_DATA_NOT_MATCH,
                    xmlSecTransformGetName(transform),
                    "BCryptVerifySignature: the signature was not verified");
                transform->status = xmlSecTransformStatusFail;
                res = 0;
                goto done;
            } else {
                xmlSecMSCngNtError("BCryptVerifySignature",
                    xmlSecTransformGetName(transform), status);
                goto done;
            }
        }

        /* success */
        transform->status = xmlSecTransformStatusOk;
        res = 0;
        goto done;
    }
#endif /* XMLSEC_NO_MLDSA */

    /* RSA needs explicit padding, otherwise STATUS_INVALID_PARAMETER is
     * returned */
    if(ctx->dwInfoFlags == BCRYPT_PAD_PKCS1) {
        pkcs1PaddingInfo.pszAlgId = ctx->pszHashAlgId;
        pPaddingInfo = &pkcs1PaddingInfo;
    } else if (ctx->dwInfoFlags == BCRYPT_PAD_PSS) {
        pssPaddingInfo.pszAlgId = ctx->pszHashAlgId;
        pssPaddingInfo.cbSalt = ctx->dwRsaPssSaltSize;
        pPaddingInfo = &pssPaddingInfo;
    } else

#ifndef XMLSEC_NO_EC
    if ((ctx->keyId == xmlSecMSCngKeyDataEcId) &&
            ((transformCtx->flags & XMLSEC_TRANSFORMCTX_FLAGS_SUPPORT_ASN1_SIGNATURE_VALUES) != 0)) {
        /* however some implementations (e.g. Java) just put an ASN1 structure in the signature
         * https://github.com/lsh123/xmlsec/issues/995 */
        ret = xmlSecMSCngSignatureFixBrokenASN1(ctx, data, dataSize, (const xmlSecByte**)&fixedData, &fixedDataSize);
        if (ret < 0) {
            xmlSecInternalError("xmlSecMSCngSignatureFixBrokenASN1", xmlSecTransformGetName(transform));
            goto done;
        }
        if ((fixedData != NULL) && (fixedDataSize > 0)) {
            data = fixedData;
            dataSize = fixedDataSize;
        }
    } else
#endif /* XMLSEC_NO_EC */

    {
        /* we expect the DSA/ECDSA r and s to be the same size and either have fixed size (DSA) or match
         * the size of the key (ECDSA); however some implementations (e.g. Java) cut or add leading zeros */
        ret = xmlSecMSCngSignatureFixBrokenJava(ctx, data, dataSize, (const xmlSecByte**)&fixedData, &fixedDataSize);
        if (ret < 0) {
            xmlSecInternalError("xmlSecMSCngSignatureFixBrokenJava", xmlSecTransformGetName(transform));
            goto done;
        }
        if ((fixedData != NULL) && (fixedDataSize > 0)) {
            data = fixedData;
            dataSize = fixedDataSize;
        }
    }

    /* for DSA signatures CNG requires the hash to be no longer than the group
     * (q) size and the signature to be exactly 2 * qSize bytes; FIPS 186-4
     * requires truncating a hash larger than q to its leftmost q-size bits,
     * and an r||s signature must be converted from the xmlsec size
     * (2 * halfSize) to the CNG size (2 * qSize); xmlSecMSCngSignatureSetKey
     * rejects keys whose q size differs from halfSize, so qSize == halfSize
     * here: an input signature shorter than 2 * halfSize is rejected and an
     * oversized one is trimmed to 2 * qSize bytes. The hash truncation and
     * the per-half leading-byte stripping below implement the conversion in
     * the general case and are kept as defensive handling */
    cbHash = ctx->cbHash;
#ifndef XMLSEC_NO_DSA
    if((ctx->keyId == xmlSecMSCngKeyDataDsaId) && (ctx->cbHash > XMLSEC_MSCNG_DSA_MAX_Q_SIZE)) {
        DWORD qSize = 0;
        xmlSecSize stripSize;
        xmlSecSize ii;

        ret = xmlSecMSCngDsaGetQSizeInBytes(pubkey, &qSize);
        if(ret < 0) {
            xmlSecInternalError("xmlSecMSCngDsaGetQSizeInBytes", xmlSecTransformGetName(transform));
            goto done;
        }
        if(ctx->cbHash > qSize) {
            cbHash = qSize;
        }
        if(dataSize != (xmlSecSize)(2 * qSize)) {
            if(qSize > ctx->signatureHalfSize) {
                xmlSecInvalidSizeLessThanError("Signature", (xmlSecSize)(2 * ctx->signatureHalfSize),
                    (xmlSecSize)(2 * qSize), xmlSecTransformGetName(transform));
                goto done;
            }
            if(dataSize < (xmlSecSize)(2 * ctx->signatureHalfSize)) {
                xmlSecInvalidSizeLessThanError("Signature", dataSize, (xmlSecSize)(2 * ctx->signatureHalfSize),
                    xmlSecTransformGetName(transform));
                goto done;
            }
            dsaSig = (xmlSecByte*)xmlMalloc(2 * qSize);
            if(dsaSig == NULL) {
                xmlSecMallocError(2 * qSize, NULL);
                goto done;
            }
            /* drop the leading bytes of each half; they must actually be zeros,
             * otherwise the original r or s value is out of range (>= q) and
             * the signature must be rejected instead of being reduced modulo
             * q before being handed to CNG */
            stripSize = ctx->signatureHalfSize - (xmlSecSize)qSize;
            for(ii = 0; ii < stripSize; ii++) {
                if((data[ii] != 0) || (data[ctx->signatureHalfSize + ii] != 0)) {
                    xmlSecInvalidDataError("DSA signature has non-zero leading bytes", NULL);
                    goto done;
                }
            }
            memcpy(dsaSig, data + stripSize, qSize);
            memcpy(dsaSig + qSize, data + ctx->signatureHalfSize + stripSize, qSize);
            data = dsaSig;
            dataSize = 2 * qSize;
        }
    }
#endif /* XMLSEC_NO_DSA */

    /* for non-DSA keys (e.g. ECDSA) the full hash length (cbHash) is passed
     * to CNG: when the hash is longer than the EC field size, CNG is expected
     * to truncate it to the leftmost bits per SEC1 v2, the same
     * truncation that is applied explicitly above for DSA */
    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(dataSize, dwDataSize, goto done, xmlSecTransformGetName(transform));
    status = BCryptVerifySignature(
        pubkey,
        pPaddingInfo,
        ctx->pbHash,
        cbHash,
        (PBYTE)data,
        dwDataSize,
        ctx->dwInfoFlags);
    if(status != STATUS_SUCCESS) {
        if(status == STATUS_INVALID_SIGNATURE) {
            xmlSecOtherError(XMLSEC_ERRORS_R_DATA_NOT_MATCH,
                xmlSecTransformGetName(transform),
                "BCryptVerifySignature: the signature was not verified");
            transform->status = xmlSecTransformStatusFail;
            res = 0;
            goto done;
        } else {
            xmlSecMSCngNtError("BCryptVerifySignature",
                xmlSecTransformGetName(transform), status);
            goto done;
        }
    }

    /* success */
    transform->status = xmlSecTransformStatusOk;
    res = 0;

done:
    if (fixedData != NULL) {
        xmlFree(fixedData);
    }
    if (dsaSig != NULL) {
        xmlFree(dsaSig);
    }
    return(res);
}

#ifndef XMLSEC_NO_EC
static int
xmlSecMSCngSignatureConvertToASN1(xmlSecMSCngSignatureCtxPtr ctx, xmlSecBufferPtr buf) {
    xmlSecByte* data;
    xmlSecSize dataSize, halfSize;
    CERT_ECC_SIGNATURE eccSignature;
    xmlSecByte* encodedData = NULL;
    DWORD dwHalfSize;
    DWORD encodedDataSize = 0;
    BOOL status;
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);

    /* only ECDSA signatures are supported for ASN1 */
    if (ctx->keyId != xmlSecMSCngKeyDataEcId) {
        xmlSecNotImplementedError("MSCNG only supports ASN1 signature values for ECDSA");
        return(-1);
    }

    /* CERT_ECC_SIGNATURE carries little-endian integers; CryptEncodeObjectEx
     * encodes them as minimal DER INTEGERs (leading zero bytes are stripped; see
     * the X509_MULTI_BYTE_UINT entry of
     * https://learn.microsoft.com/en-us/windows/win32/seccrypto/constants-for-cryptencodeobject-and-cryptdecodeobject,
     * verified empirically), so full half-size r/s values are safe. */
    data = xmlSecBufferGetData(buf);
    dataSize = xmlSecBufferGetSize(buf);
    halfSize = dataSize / 2;
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(dataSize > 0, -1);
    xmlSecAssert2((dataSize % 2) == 0, -1);

    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(halfSize, dwHalfSize, return(-1), NULL);
    xmlSecMSCngReverseBytes(data, dwHalfSize);
    xmlSecMSCngReverseBytes(data + halfSize, dwHalfSize);

    /* encode */
    memset(&eccSignature, 0, sizeof(eccSignature));
    eccSignature.r.cbData = dwHalfSize;
    eccSignature.r.pbData = data;
    eccSignature.s.cbData = dwHalfSize;
    eccSignature.s.pbData = data + halfSize;

    status = CryptEncodeObjectEx(
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        X509_ECC_SIGNATURE,
        &eccSignature,
        CRYPT_ENCODE_ALLOC_FLAG,
        NULL,
        &encodedData,
        &encodedDataSize
    );
    if ((status != TRUE) || (encodedData == NULL) || (encodedDataSize == 0)) {
        xmlSecMSCngLastError("CryptEncodeObjectEx(X509_ECC_SIGNATURE)", NULL);
        if (encodedData != NULL) {
            LocalFree(encodedData); /* CRYPT_ENCODE_ALLOC_FLAG may allocate even when the call fails */
        }
        return(-1);
    }

    ret = xmlSecBufferSetData(buf, encodedData, encodedDataSize);
    if (ret < 0) {
        xmlSecInternalError("xmlSecBufferSetData", NULL);
        LocalFree(encodedData);
        return(-1);
    }

    /* done */
    LocalFree(encodedData);
    return(0);
}
#endif /* XMLSEC_NO_EC */

static int
xmlSecMSCngSignatureSign(
    xmlSecTransformPtr transform,
    xmlSecMSCngSignatureCtxPtr ctx,
    xmlSecTransformCtxPtr transformCtx
) {
    NCRYPT_KEY_HANDLE privkey;
    BCRYPT_PKCS1_PADDING_INFO pkcs1PaddingInfo;
    BCRYPT_PSS_PADDING_INFO pssPaddingInfo;
    VOID* pPaddingInfo = NULL;
    DWORD cbHash;
    DWORD cbSignature;
    NTSTATUS status;
    xmlSecSize outSize;
    int ret;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    outSize = xmlSecBufferGetSize(&transform->outBuf);
    xmlSecAssert2(outSize == 0, -1);


    privkey = xmlSecMSCngKeyDataGetPrivkey(ctx->data);
    if (privkey == 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataGetPrivkey", xmlSecTransformGetName(transform));
        return(-1);
    }

#ifndef XMLSEC_NO_MLDSA
    /* ML-DSA (FIPS 204) signs the raw message accumulated in preSignBuffer;
     * the signature is computed over the message directly, without a hash
     * (https://learn.microsoft.com/en-us/windows/win32/seccng/cng-mldsa-examples)
     */
    if(ctx->keyId == xmlSecMSCngKeyDataMLDSAId) {
        xmlSecMSCngPqdsaPaddingInfo pqdsaPaddingInfo;
        xmlSecByte* msgData;
        DWORD dwMsgSize;
        DWORD dwSigSize;
        xmlSecByte dummy = 0;

        msgData = xmlSecBufferGetData(&ctx->preSignBuffer);
        XMLSEC_SAFE_CAST_SIZE_TO_ULONG(xmlSecBufferGetSize(&ctx->preSignBuffer), dwMsgSize, return(-1), xmlSecTransformGetName(transform));
        if((msgData == NULL) && (dwMsgSize == 0)) {
            /* empty message: NCryptSignHash requires a non-NULL pointer
             * even when the size is zero */
            msgData = &dummy;
        }
        xmlSecAssert2(msgData != NULL, -1);

        /* no signature context, no prehash algorithm */
        pqdsaPaddingInfo.pbCtx = NULL;
        pqdsaPaddingInfo.cbCtx = 0;
        pqdsaPaddingInfo.pszPrehashAlgId = NULL;

        /* calculate the length of the signature */
        status = NCryptSignHash(
            privkey,
            &pqdsaPaddingInfo,
            msgData,
            dwMsgSize,
            NULL,
            0,
            &dwSigSize,
            BCRYPT_PAD_PQDSA);
        if (status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("NCryptSignHash", xmlSecTransformGetName(transform), status);
            return(-1);
        }

        XMLSEC_SAFE_CAST_ULONG_TO_SIZE(dwSigSize, outSize, return(-1), xmlSecTransformGetName(transform));

        /* allocate the signature buffer on the heap */
        ret = xmlSecBufferSetSize(&(transform->outBuf), outSize);
        if (ret < 0) {
            xmlSecInternalError2("xmlSecBufferSetSize", xmlSecTransformGetName(transform),
                "size=" XMLSEC_SIZE_FMT, outSize);
            return(-1);
        }

        /* sign the raw message */
        status = NCryptSignHash(
            privkey,
            &pqdsaPaddingInfo,
            msgData,
            dwMsgSize,
            (PBYTE)xmlSecBufferGetData(&(transform->outBuf)),
            dwSigSize,
            &dwSigSize,
            BCRYPT_PAD_PQDSA);
        if (status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("NCryptSignHash", xmlSecTransformGetName(transform), status);
            return(-1);
        }

        /* the PQDSA signature size is fixed; trim the out buffer if the
         * provider reported a shorter signature */
        if ((xmlSecSize)dwSigSize < outSize) {
            ret = xmlSecBufferSetSize(&(transform->outBuf), (xmlSecSize)dwSigSize);
            if (ret < 0) {
                xmlSecInternalError2("xmlSecBufferSetSize", xmlSecTransformGetName(transform),
                    "size=" XMLSEC_SIZE_FMT, (xmlSecSize)dwSigSize);
                return(-1);
            }
        }

        /* done */
        return(0);
    }
#endif /* XMLSEC_NO_MLDSA */

    /* for DSA signatures CNG requires the hash to be no longer than the group
     * (q) size; when the DSA hash is larger than q (e.g. SHA-256 with a
     * 160-bit q key) FIPS 186-4 requires truncating the hash to its leftmost
     * q-size bits */
    cbHash = ctx->cbHash;
#ifndef XMLSEC_NO_DSA
    if((ctx->keyId == xmlSecMSCngKeyDataDsaId) && (ctx->cbHash > XMLSEC_MSCNG_DSA_MAX_Q_SIZE)) {
        BCRYPT_KEY_HANDLE pubkey;
        DWORD qSize = 0;

        pubkey = xmlSecMSCngKeyDataGetPubkey(ctx->data);
        if(pubkey == 0) {
            xmlSecInternalError("xmlSecMSCngKeyDataGetPubkey", xmlSecTransformGetName(transform));
            return(-1);
        }
        ret = xmlSecMSCngDsaGetQSizeInBytes(pubkey, &qSize);
        if(ret < 0) {
            xmlSecInternalError("xmlSecMSCngDsaGetQSizeInBytes", xmlSecTransformGetName(transform));
            return(-1);
        }
        if(ctx->cbHash > qSize) {
            cbHash = qSize;
        }
    }
#endif /* XMLSEC_NO_DSA */

    /* for non-DSA keys (e.g. ECDSA) the full hash length (cbHash) is passed
     * to CNG: when the hash is longer than the EC field size, CNG is expected
     * to truncate it to the leftmost bits per SEC1 v2, the same
     * truncation that is applied explicitly above for DSA */
    /* calculate the length of the signature; this size probe passes
     * pPaddingInfo=NULL and dwFlags=0 on purpose - NCryptSignHash only needs
     * the hash to report the signature size, and the real call below supplies
     * the explicit padding (RSA requires explicit padding, otherwise
     * STATUS_INVALID_PARAMETER is returned) */
    status = NCryptSignHash(
        privkey,
        NULL,
        ctx->pbHash,
        cbHash,
        NULL,
        0,
        &cbSignature,
        0);
    if (status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("NCryptSignHash", xmlSecTransformGetName(transform), status);
        return(-1);
    }

    /* for DSA signatures the CNG signature size is 2 * qSize, which may differ
     * from the xmlsec size of 2 * halfSize; however xmlSecMSCngSignatureSetKey
     * rejects keys whose q size differs from halfSize, so qSize == halfSize
     * here and the condition below never holds in the normal flow. The
     * conversion (sign into a temporary buffer and zero-pad each r/s half on
     * the left to the xmlsec size) implements the general case and is kept as
     * defensive handling */
#ifndef XMLSEC_NO_DSA
    if((ctx->keyId == xmlSecMSCngKeyDataDsaId) && (cbSignature != (DWORD)(2 * ctx->signatureHalfSize))) {
        xmlSecByte* cngSignature;
        PBYTE outData;

        if(cbSignature > (DWORD)(2 * ctx->signatureHalfSize)) {
            xmlSecInvalidSizeMoreThanError("Signature", (xmlSecSize)cbSignature,
                (xmlSecSize)(2 * ctx->signatureHalfSize), xmlSecTransformGetName(transform));
            return(-1);
        }
        cngSignature = (xmlSecByte*)xmlMalloc(cbSignature);
        if(cngSignature == NULL) {
            xmlSecMallocError(cbSignature, NULL);
            return(-1);
        }
        status = NCryptSignHash(
            privkey,
            NULL,
            ctx->pbHash,
            cbHash,
            cngSignature,
            cbSignature,
            &cbSignature,
            ctx->dwInfoFlags);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("NCryptSignHash", xmlSecTransformGetName(transform), status);
            xmlFree(cngSignature);
            return(-1);
        }
        /* DSA signatures have a fixed size of 2 * qSize; the real call must
         * report an even size no larger than the xmlsec size so that the r/s
         * halves can be converted to the xmlsec layout */
        if((((xmlSecSize)cbSignature % 2) != 0) || ((xmlSecSize)cbSignature > (xmlSecSize)(2 * ctx->signatureHalfSize))) {
            xmlSecInternalError2("NCryptSignHash", xmlSecTransformGetName(transform),
                "unexpected signature size=" XMLSEC_SIZE_FMT, (xmlSecSize)cbSignature);
            xmlFree(cngSignature);
            return(-1);
        }
        outSize = 2 * ctx->signatureHalfSize;
        ret = xmlSecBufferSetSize(&(transform->outBuf), outSize);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBufferSetSize", xmlSecTransformGetName(transform),
                "size=" XMLSEC_SIZE_FMT, outSize);
            xmlFree(cngSignature);
            return(-1);
        }
        outData = (PBYTE)xmlSecBufferGetData(&(transform->outBuf));
        memset(outData, 0, outSize);
        memcpy(outData + (ctx->signatureHalfSize - cbSignature / 2), cngSignature, cbSignature / 2);
        memcpy(outData + ctx->signatureHalfSize + (ctx->signatureHalfSize - cbSignature / 2),
            cngSignature + cbSignature / 2, cbSignature / 2);
        xmlFree(cngSignature);
        return(0);
    }
#endif /* XMLSEC_NO_DSA */

    XMLSEC_SAFE_CAST_ULONG_TO_SIZE(cbSignature, outSize, return(-1), xmlSecTransformGetName(transform));

    /* allocate the signature buffer on the heap */
    ret = xmlSecBufferSetSize(&(transform->outBuf), outSize);
    if (ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetSize", xmlSecTransformGetName(transform),
            "size=" XMLSEC_SIZE_FMT, outSize);
        return(-1);
    }

    /* RSA needs explicit padding, otherwise STATUS_INVALID_PARAMETER is
     * returned */
    if (ctx->dwInfoFlags == BCRYPT_PAD_PKCS1) {
        pkcs1PaddingInfo.pszAlgId = ctx->pszHashAlgId;
        pPaddingInfo = &pkcs1PaddingInfo;
    }
    else if (ctx->dwInfoFlags == BCRYPT_PAD_PSS) {
        pssPaddingInfo.pszAlgId = ctx->pszHashAlgId;
        pssPaddingInfo.cbSalt = ctx->dwRsaPssSaltSize;
        pPaddingInfo = &pssPaddingInfo;
    }

    /* sign the hash */
    status = NCryptSignHash(
        privkey,
        pPaddingInfo,
        ctx->pbHash,
        cbHash,
        (PBYTE)xmlSecBufferGetData(&(transform->outBuf)),
        cbSignature,
        &cbSignature,
        ctx->dwInfoFlags);
    if (status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("NCryptSignHash", xmlSecTransformGetName(transform), status);
        return(-1);
    }

    /* the real call rewrites cbSignature; re-validate it against the capacity
     * sized from the probe and trim the out buffer if the provider reported
     * a shorter signature */
    if ((xmlSecSize)cbSignature > outSize) {
        xmlSecInvalidSizeMoreThanError("Signature", (xmlSecSize)cbSignature, outSize,
            xmlSecTransformGetName(transform));
        return(-1);
    }
    if ((xmlSecSize)cbSignature < outSize) {
        ret = xmlSecBufferSetSize(&(transform->outBuf), (xmlSecSize)cbSignature);
        if (ret < 0) {
            xmlSecInternalError2("xmlSecBufferSetSize", xmlSecTransformGetName(transform),
                "size=" XMLSEC_SIZE_FMT, (xmlSecSize)cbSignature);
            return(-1);
        }
    }

#ifndef XMLSEC_NO_EC
    if ((ctx->keyId == xmlSecMSCngKeyDataEcId) &&
            ((transformCtx->flags & XMLSEC_TRANSFORMCTX_FLAGS_SUPPORT_ASN1_SIGNATURE_VALUES) != 0)
    ) {
        /* some implementations (e.g. Java) expect the signature value to be
         * an ASN1 structure, so convert the raw r||s output to ASN1 DER
         * https://github.com/lsh123/xmlsec/issues/995 */
        ret = xmlSecMSCngSignatureConvertToASN1(ctx, &(transform->outBuf));
        if (ret < 0) {
            xmlSecInternalError("xmlSecMSCngSignatureConvertToASN1", xmlSecTransformGetName(transform));
            return(-1);
        }
    }
#endif /* XMLSEC_NO_EC */

    /* done */
    return(0);
}

static int
xmlSecMSCngSignatureStartHash(
    xmlSecTransformPtr transform,
    xmlSecMSCngSignatureCtxPtr ctx)
{
    NTSTATUS status;
    DWORD cbData = 0;
    DWORD cbHashObject = 0;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->pszHashAlgId != NULL, -1);

    /* Note: the error paths below may leave hHashAlg/pbHashObject/pbHash
     * partially acquired on purpose; xmlSecTransformDestroy() invokes this
     * klass's finalize() unconditionally when the transform is destroyed,
     * and it releases any of these resources. */
    xmlSecAssert2(ctx->hHashAlg == 0, -1);

    /* open an algorithm handle */
    status = BCryptOpenAlgorithmProvider(
        &ctx->hHashAlg,
        ctx->pszHashAlgId,
        NULL,
        0);
    if (status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptOpenAlgorithmProvider",
            xmlSecTransformGetName(transform), status);
        /* the out-handle is not guaranteed to be zeroed on failure; reset it so
         * finalize() does not attempt to close an indeterminate handle */
        ctx->hHashAlg = 0;
        return(-1);
    }

    /* calculate the size of the buffer to hold the hash object */
    status = BCryptGetProperty(
        ctx->hHashAlg,
        BCRYPT_OBJECT_LENGTH,
        (PBYTE)&cbHashObject,
        sizeof(DWORD),
        &cbData,
        0);
    if (status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptGetProperty",
            xmlSecTransformGetName(transform), status);
        return(-1);
    }
    xmlSecAssert2(cbData == sizeof(DWORD), -1);
    if (cbHashObject == 0) {
        xmlSecInternalError2("BCryptGetProperty",
            xmlSecTransformGetName(transform),
            "unexpected hash object size=" XMLSEC_SIZE_FMT, (xmlSecSize)cbHashObject);
        return(-1);
    }

    /* allocate the hash object on the heap */
    xmlSecAssert2(ctx->pbHashObject == NULL, -1);
    ctx->pbHashObject = (PBYTE)xmlMalloc(cbHashObject);
    if (ctx->pbHashObject == NULL) {
        xmlSecMallocError(cbHashObject, NULL);
        return(-1);
    }

    /* calculate the length of the hash */
    status = BCryptGetProperty(
        ctx->hHashAlg,
        BCRYPT_HASH_LENGTH,
        (PBYTE)&ctx->cbHash,
        sizeof(DWORD),
        &cbData,
        0);
    if (status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptGetProperty", xmlSecTransformGetName(transform), status);
        return(-1);
    }
    xmlSecAssert2(cbData == sizeof(DWORD), -1);
    if ((ctx->cbHash == 0) || (ctx->cbHash > XMLSEC_MSCNG_MAX_DIGEST_SIZE)) {
        xmlSecInternalError2("BCryptGetProperty", xmlSecTransformGetName(transform),
            "unexpected hash length=" XMLSEC_SIZE_FMT, (xmlSecSize)ctx->cbHash);
        return(-1);
    }

    /* allocate the hash buffer on the heap */
    xmlSecAssert2(ctx->pbHash == NULL, -1);
    ctx->pbHash = (PBYTE)xmlMalloc(ctx->cbHash);
    if (ctx->pbHash == NULL) {
        xmlSecMallocError(ctx->cbHash, NULL);
        return(-1);
    }

    /* create the hash */
    xmlSecAssert2(ctx->hHash == 0, -1);
    status = BCryptCreateHash(
        ctx->hHashAlg,
        &ctx->hHash,
        ctx->pbHashObject,
        cbHashObject,
        NULL,
        0,
        0);
    if (status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptCreateHash", xmlSecTransformGetName(transform), status);
        /* the out-handle is not guaranteed to be zeroed on failure; reset it so
         * finalize() does not attempt to destroy an indeterminate handle */
        ctx->hHash = 0;
        return(-1);
    }

    /* done */
    return (0);
}


static int
xmlSecMSCngSignatureUpdateHash(
    xmlSecTransformPtr transform,
    xmlSecMSCngSignatureCtxPtr ctx)
{
    xmlSecByte* inData;
    xmlSecSize inSize;
    DWORD dwInSize;
    NTSTATUS status;
    int ret;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(ctx != NULL, -1);

    inData = xmlSecBufferGetData(&transform->inBuf);
    inSize = xmlSecBufferGetSize(&transform->inBuf);
    if ((inData == NULL) || (inSize == 0)) {
        /* nothing to do */
        return(0);
    }

    /* hash some data */
    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(inSize, dwInSize, return(-1), xmlSecTransformGetName(transform));
    status = BCryptHashData(
        ctx->hHash,
        (PBYTE)inData,
        dwInSize,
        0);
    if (status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptHashData", xmlSecTransformGetName(transform), status);
        return(-1);
    }

    /* remove processed data */
    ret = xmlSecBufferRemoveHead(&transform->inBuf, inSize);
    if (ret < 0) {
        xmlSecInternalError("xmlSecBufferRemoveHead", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* done */
    return(0);
}

static int
xmlSecMSCngSignatureFinishHash(
    xmlSecTransformPtr transform,
    xmlSecMSCngSignatureCtxPtr ctx)
{
    NTSTATUS status;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(ctx != NULL, -1);

    status = BCryptFinishHash(
        ctx->hHash,
        ctx->pbHash,
        ctx->cbHash,
        0);
    if (status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptFinishHash", xmlSecTransformGetName(transform), status);
        return(-1);
    }

    xmlSecAssert2(ctx->cbHash > 0, -1);
    return(0);
}


#ifndef XMLSEC_NO_MLDSA
/* Append the inBuf contents to the ctx preSignBuffer and remove the processed
 * data from inBuf. ML-DSA (FIPS 204) signs the raw message directly, so no
 * hash is used. */
static int
xmlSecMSCngSignatureAppendPreSignData(
    xmlSecTransformPtr transform,
    xmlSecMSCngSignatureCtxPtr ctx)
{
    xmlSecByte* inData;
    xmlSecSize inSize;
    int ret;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(ctx != NULL, -1);

    inData = xmlSecBufferGetData(&transform->inBuf);
    inSize = xmlSecBufferGetSize(&transform->inBuf);
    if((inData == NULL) || (inSize == 0)) {
        /* nothing to do */
        return(0);
    }

    ret = xmlSecBufferAppend(&ctx->preSignBuffer, inData, inSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferAppend(preSignBuffer)", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* remove processed data */
    ret = xmlSecBufferRemoveHead(&transform->inBuf, inSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferRemoveHead", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* done */
    return(0);
}
#endif /* XMLSEC_NO_MLDSA */

static int
xmlSecMSCngSignatureExecute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr transformCtx) {
    xmlSecMSCngSignatureCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecMSCngSignatureCheckId(transform), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationSign) || (transform->operation == xmlSecTransformOperationVerify), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngSignatureSize), -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecMSCngSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    if(transform->status == xmlSecTransformStatusNone) {
#ifndef XMLSEC_NO_MLDSA
        /* ML-DSA (FIPS 204) signs the raw message without a hash */
        if(ctx->keyId == xmlSecMSCngKeyDataMLDSAId) {
            transform->status = xmlSecTransformStatusWorking;
        } else
#endif /* XMLSEC_NO_MLDSA */
        {
            /* start hash */
            ret = xmlSecMSCngSignatureStartHash(transform, ctx);
            if (ret < 0) {
                xmlSecInternalError("xmlSecMSCngSignatureStartHash", xmlSecTransformGetName(transform));
                return(-1);
            }

            transform->status = xmlSecTransformStatusWorking;
        }
    }

    if(transform->status == xmlSecTransformStatusWorking) {
#ifndef XMLSEC_NO_MLDSA
        /* ML-DSA (FIPS 204): accumulate the raw message and sign it directly */
        if(ctx->keyId == xmlSecMSCngKeyDataMLDSAId) {
            ret = xmlSecMSCngSignatureAppendPreSignData(transform, ctx);
            if (ret < 0) {
                xmlSecInternalError("xmlSecMSCngSignatureAppendPreSignData", xmlSecTransformGetName(transform));
                return(-1);
            }

            if(last != 0) {
                /* create signature if needed */
                if(transform->operation == xmlSecTransformOperationSign) {
                    ret = xmlSecMSCngSignatureSign(transform, ctx, transformCtx);
                    if (ret < 0) {
                        xmlSecInternalError("xmlSecMSCngSignatureSign", xmlSecTransformGetName(transform));
                        return(-1);
                    }
                }

                /* done */
                transform->status = xmlSecTransformStatusFinished;
            }
        } else
#endif /* XMLSEC_NO_MLDSA */
        {
            /* update hash (if we have data) */
            ret = xmlSecMSCngSignatureUpdateHash(transform, ctx);
            if (ret < 0) {
                xmlSecInternalError("xmlSecMSCngSignatureUpdateHash", xmlSecTransformGetName(transform));
                return(-1);
            }

            if(last != 0) {
                /* finish the hash */
                ret = xmlSecMSCngSignatureFinishHash(transform, ctx);
                if (ret < 0) {
                    xmlSecInternalError("xmlSecMSCngSignatureFinishHash", xmlSecTransformGetName(transform));
                    return(-1);
                }

                /* create signature if needed */
                if(transform->operation == xmlSecTransformOperationSign) {
                    ret = xmlSecMSCngSignatureSign(transform, ctx, transformCtx);
                    if (ret < 0) {
                        xmlSecInternalError("xmlSecMSCngSignatureSign", xmlSecTransformGetName(transform));
                        return(-1);
                    }
                }

                /* done */
                transform->status = xmlSecTransformStatusFinished;
            }
        }
    }

    /* check state */
    if((transform->status == xmlSecTransformStatusWorking) || (transform->status == xmlSecTransformStatusFinished)) {
        xmlSecAssert2(xmlSecBufferGetSize(&transform->inBuf) == 0, -1);
    } else {
        xmlSecInvalidTransformStatusError(transform);
        return(-1);
    }

    /* done */
    return(0);
}

#ifndef XMLSEC_NO_DSA

#ifndef XMLSEC_NO_SHA1
/******************************************************************************
 *
 * DSA-SHA1 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(DsaSha1)

/**
 * @brief The DSA-SHA1 signature transform klass.
 * @return DSA-SHA1 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformDsaSha1GetKlass(void) {
    return(&xmlSecMSCngDsaSha1Klass);
}
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
/******************************************************************************
 *
 * DSA-SHA2-256 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(DsaSha256)

/**
 * @brief The DSA-SHA2-256 signature transform klass.
 * @return DSA-SHA2-256 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformDsaSha256GetKlass(void) {
    return(&xmlSecMSCngDsaSha256Klass);
}
#endif /* XMLSEC_NO_SHA256 */

#endif /* XMLSEC_NO_DSA */

#ifndef XMLSEC_NO_RSA

#ifndef XMLSEC_NO_MD5
/******************************************************************************
 *
 * RSA-MD5 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(RsaMd5)

/**
 * @brief The RSA-MD5 signature transform klass.
 * @return RSA-MD5 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformRsaMd5GetKlass(void) {
    return(&xmlSecMSCngRsaMd5Klass);
}
#endif /* XMLSEC_NO_MD5 */

#ifndef XMLSEC_NO_SHA1
/******************************************************************************
 *
 * RSA-SHA1 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(RsaSha1)

/**
 * @brief The RSA-SHA1 signature transform klass.
 * @return RSA-SHA1 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformRsaSha1GetKlass(void) {
    return(&xmlSecMSCngRsaSha1Klass);
}
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
/******************************************************************************
 *
 * RSA-SHA2-256 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(RsaSha256)

/**
 * @brief The RSA-SHA2-256 signature transform klass.
 * @return RSA-SHA2-256 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformRsaSha256GetKlass(void) {
    return(&xmlSecMSCngRsaSha256Klass);
}
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
/******************************************************************************
 *
 * RSA-SHA2-384 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(RsaSha384)

/**
 * @brief The RSA-SHA2-384 signature transform klass.
 * @return RSA-SHA2-384 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformRsaSha384GetKlass(void) {
    return(&xmlSecMSCngRsaSha384Klass);
}
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
/******************************************************************************
 *
 * RSA-SHA2-512 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(RsaSha512)

/**
 * @brief The RSA-SHA2-512 signature transform klass.
 * @return RSA-SHA2-512 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformRsaSha512GetKlass(void) {
    return(&xmlSecMSCngRsaSha512Klass);
}
#endif /* XMLSEC_NO_SHA512 */


#ifndef XMLSEC_NO_SHA1
/******************************************************************************
 *
 * RSA-PSS-SHA1 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(RsaPssSha1)

/**
 * @brief The RSA-PSS-SHA1 signature transform klass.
 * @return RSA-PSS-SHA1 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformRsaPssSha1GetKlass(void) {
    return(&xmlSecMSCngRsaPssSha1Klass);
}
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
/******************************************************************************
 *
 * RSA-PSS-SHA2-256 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(RsaPssSha256)

/**
 * @brief The RSA-PSS-SHA2-256 signature transform klass.
 * @return RSA-PSS-SHA2-256 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformRsaPssSha256GetKlass(void) {
    return(&xmlSecMSCngRsaPssSha256Klass);
}
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
/******************************************************************************
 *
 * RSA-PSS-SHA2-384 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(RsaPssSha384)

/**
 * @brief The RSA-PSS-SHA2-384 signature transform klass.
 * @return RSA-PSS-SHA2-384 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformRsaPssSha384GetKlass(void) {
    return(&xmlSecMSCngRsaPssSha384Klass);
}
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
/******************************************************************************
 *
 * RSA-PSS-SHA2-512 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(RsaPssSha512)

/**
 * @brief The RSA-PSS-SHA2-512 signature transform klass.
 * @return RSA-PSS-SHA2-512 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformRsaPssSha512GetKlass(void) {
    return(&xmlSecMSCngRsaPssSha512Klass);
}
#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA3
/******************************************************************************
 *
 * RSA-PSS-SHA3-256 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(RsaPssSha3_256)

/**
 * @brief The RSA-PSS-SHA3-256 signature transform klass.
 * @return RSA-PSS-SHA3-256 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformRsaPssSha3_256GetKlass(void) {
    return(&xmlSecMSCngRsaPssSha3_256Klass);
}

/******************************************************************************
 *
 * RSA-PSS-SHA3-384 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(RsaPssSha3_384)

/**
 * @brief The RSA-PSS-SHA3-384 signature transform klass.
 * @return RSA-PSS-SHA3-384 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformRsaPssSha3_384GetKlass(void) {
    return(&xmlSecMSCngRsaPssSha3_384Klass);
}

/******************************************************************************
 *
 * RSA-PSS-SHA3-512 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(RsaPssSha3_512)

/**
 * @brief The RSA-PSS-SHA3-512 signature transform klass.
 * @return RSA-PSS-SHA3-512 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformRsaPssSha3_512GetKlass(void) {
    return(&xmlSecMSCngRsaPssSha3_512Klass);
}
#endif /* XMLSEC_NO_SHA3 */

#endif /* XMLSEC_NO_RSA */

#ifndef XMLSEC_NO_EC

#ifndef XMLSEC_NO_SHA1
/******************************************************************************
 *
 * ECDSA-SHA1 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(EcdsaSha1)

/**
 * @brief The ECDSA-SHA1 signature transform klass.
 * @return ECDSA-SHA1 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformEcdsaSha1GetKlass(void) {
    return(&xmlSecMSCngEcdsaSha1Klass);
}
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
/******************************************************************************
 *
 * ECDSA-SHA2-256 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(EcdsaSha256)

/**
 * @brief The ECDSA-SHA2-256 signature transform klass.
 * @return ECDSA-SHA2-256 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformEcdsaSha256GetKlass(void) {
    return(&xmlSecMSCngEcdsaSha256Klass);
}
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
/******************************************************************************
 *
 * ECDSA-SHA2-384 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(EcdsaSha384)

/**
 * @brief The ECDSA-SHA2-384 signature transform klass.
 * @return ECDSA-SHA2-384 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformEcdsaSha384GetKlass(void) {
    return(&xmlSecMSCngEcdsaSha384Klass);
}
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
/******************************************************************************
 *
 * ECDSA-SHA2-512 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(EcdsaSha512)

/**
 * @brief The ECDSA-SHA2-512 signature transform klass.
 * @return ECDSA-SHA2-512 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformEcdsaSha512GetKlass(void) {
    return(&xmlSecMSCngEcdsaSha512Klass);
}
#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA3
/******************************************************************************
 *
 * ECDSA-SHA3-256 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(EcdsaSha3_256)

/**
 * @brief The ECDSA-SHA3-256 signature transform klass.
 * @return ECDSA-SHA3-256 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformEcdsaSha3_256GetKlass(void) {
    return(&xmlSecMSCngEcdsaSha3_256Klass);
}

/******************************************************************************
 *
 * ECDSA-SHA3-384 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(EcdsaSha3_384)

/**
 * @brief The ECDSA-SHA3-384 signature transform klass.
 * @return ECDSA-SHA3-384 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformEcdsaSha3_384GetKlass(void) {
    return(&xmlSecMSCngEcdsaSha3_384Klass);
}

/******************************************************************************
 *
 * ECDSA-SHA3-512 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(EcdsaSha3_512)

/**
 * @brief The ECDSA-SHA3-512 signature transform klass.
 * @return ECDSA-SHA3-512 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformEcdsaSha3_512GetKlass(void) {
    return(&xmlSecMSCngEcdsaSha3_512Klass);
}
#endif /* XMLSEC_NO_SHA3 */

#endif /* XMLSEC_NO_EC */


/******************************************************************************
 *
 * ML-DSA (FIPS 204) signature transforms
 *
 * https://www.ietf.org/archive/id/draft-ietf-cfrg-ml-dsa-xml-02.html
 * The ML-DSA algorithm signs the message directly, without a hash; the
 * signature is the base64 encoding of the raw PQDSA signature value.
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_MLDSA

/******************************************************************************
 *
 * ML-DSA-44 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(MLDSA44)

/**
 * @brief The ML-DSA-44 (FIPS 204) signature transform klass.
 * @return ML-DSA-44 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformMLDSA44GetKlass(void) {
    return(&xmlSecMSCngMLDSA44Klass);
}

/******************************************************************************
 *
 * ML-DSA-65 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(MLDSA65)

/**
 * @brief The ML-DSA-65 (FIPS 204) signature transform klass.
 * @return ML-DSA-65 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformMLDSA65GetKlass(void) {
    return(&xmlSecMSCngMLDSA65Klass);
}

/******************************************************************************
 *
 * ML-DSA-87 signature transform
 *
 *****************************************************************************/
XMLSEC_MSCNG_SIGNATURE_KLASS(MLDSA87)

/**
 * @brief The ML-DSA-87 (FIPS 204) signature transform klass.
 * @return ML-DSA-87 signature transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformMLDSA87GetKlass(void) {
    return(&xmlSecMSCngMLDSA87Klass);
}

#endif /* XMLSEC_NO_MLDSA */
