/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2018-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_mscng_crypto
 * @brief KDF (key derivation) transforms implementation for MSCng.
 */
#if !defined(XMLSEC_NO_PBKDF2) || !defined(XMLSEC_NO_HKDF)

#include "globals.h"

#include <string.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>
#include <xmlsec/errors.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/mscng/crypto.h>
#include <xmlsec/private/keys.h>
#include <xmlsec/private/transforms.h>

#include "../cast_helpers.h"
#include "../keysdata_helpers.h"
#include "../transform_helpers.h"
#include "private.h"

/******************************************************************************
 *
 * Unified KDF transform context (used for both PBKDF2 and HKDF)
 *
 *****************************************************************************/
#define XMLSEC_MSCNG_KDF_DEFAULT_BUF_SIZE 64

typedef struct _xmlSecMSCngKdfCtx    xmlSecMSCngKdfCtx, *xmlSecMSCngKdfCtxPtr;
struct _xmlSecMSCngKdfCtx {
    xmlSecKeyDataId keyId;
    LPCWSTR pszAlgId;
    xmlSecBuffer key;
#ifndef XMLSEC_NO_PBKDF2
    xmlSecTransformPbkdf2Params pbkdf2Params;
#endif /* XMLSEC_NO_PBKDF2 */
#ifndef XMLSEC_NO_HKDF
    xmlSecTransformHkdfParams hkdfParams;
#endif /* XMLSEC_NO_HKDF */

    /* the extra algorithms: the KDF PRF transform id and the NULL terminator;
     * checked against the enabled transforms list by xmlSecTransformNodeRead()
     * after the transform is read */
    xmlSecTransformId extraAlgorithms[2];
};
XMLSEC_TRANSFORM_DECLARE(MSCngKdf, xmlSecMSCngKdfCtx)
#define xmlSecMSCngKdfCtxSize XMLSEC_TRANSFORM_SIZE(MSCngKdf)

static int      xmlSecMSCngKdfCheckId                      (xmlSecTransformPtr transform);
static int      xmlSecMSCngKdfInitialize                   (xmlSecTransformPtr transform);
static void     xmlSecMSCngKdfFinalize                     (xmlSecTransformPtr transform);
static const xmlSecTransformId*
                xmlSecMSCngKdfGetExtraAlgorithms            (xmlSecTransformPtr transform);
static int      xmlSecMSCngKdfSetKeyReq                    (xmlSecTransformPtr transform,
                                                            xmlSecKeyReqPtr keyReq);
static int      xmlSecMSCngKdfSetKey                       (xmlSecTransformPtr transform,
                                                            xmlSecKeyPtr key);
static int      xmlSecMSCngKdfExecute                      (xmlSecTransformPtr transform,
                                                            int last,
                                                            xmlSecTransformCtxPtr transformCtx);

#ifndef XMLSEC_NO_PBKDF2
static int      xmlSecMSCngPbkdf2NodeRead                  (xmlSecTransformPtr transform,
                                                            xmlNodePtr node,
                                                            xmlSecTransformCtxPtr transformCtx);
static int      xmlSecMSCngPbkdf2Derive                    (xmlSecMSCngKdfCtxPtr ctx,
                                                            xmlSecBufferPtr out);
#endif /* XMLSEC_NO_PBKDF2 */

#ifndef XMLSEC_NO_HKDF
static int      xmlSecMSCngHkdfNodeRead                    (xmlSecTransformPtr transform,
                                                            xmlNodePtr node,
                                                            xmlSecTransformCtxPtr transformCtx);
static int      xmlSecMSCngHkdfDerive                      (xmlSecMSCngKdfCtxPtr ctx,
                                                            xmlSecBufferPtr out,
                                                            xmlSecSize outSize);
#endif /* XMLSEC_NO_HKDF */


/******************************************************************************
 *
 * Shared KDF functions
 *
 *****************************************************************************/

static int
xmlSecMSCngKdfCheckId(xmlSecTransformPtr transform) {
#ifndef XMLSEC_NO_PBKDF2
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformPbkdf2Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_PBKDF2 */

#ifndef XMLSEC_NO_HKDF
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformHkdfId)) {
        return(1);
    }
#endif /* XMLSEC_NO_HKDF */

    /* not found */
    return(0);
}

/* Returns the KDF extra algorithms (the PRF transform id resolved in the
 * NodeRead method) for checking against the enabled transforms list. */
static const xmlSecTransformId*
xmlSecMSCngKdfGetExtraAlgorithms(xmlSecTransformPtr transform) {
    xmlSecMSCngKdfCtxPtr ctx;

    xmlSecAssert2(xmlSecMSCngKdfCheckId(transform), NULL);

    ctx = xmlSecMSCngKdfGetCtx(transform);
    xmlSecAssert2(ctx != NULL, NULL);

    return(ctx->extraAlgorithms);
}

static int
xmlSecMSCngKdfInitialize(xmlSecTransformPtr transform) {
    xmlSecMSCngKdfCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecMSCngKdfCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngKdfCtxSize), -1);

    ctx = xmlSecMSCngKdfGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    /* initialize context */
    memset(ctx, 0, sizeof(xmlSecMSCngKdfCtx));

    ret = xmlSecBufferInitialize(&(ctx->key), XMLSEC_MSCNG_KDF_DEFAULT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize", NULL);
        xmlSecMSCngKdfFinalize(transform);
        return(-1);
    }
    xmlSecBufferMakeSecure(&(ctx->key));

#ifndef XMLSEC_NO_PBKDF2
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformPbkdf2Id)) {
        ctx->keyId = xmlSecMSCngKeyDataPbkdf2Id;
        ret = xmlSecTransformPbkdf2ParamsInitialize(&(ctx->pbkdf2Params));
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformPbkdf2ParamsInitialize", NULL);
            xmlSecMSCngKdfFinalize(transform);
            return(-1);
        }
    } else
#endif /* XMLSEC_NO_PBKDF2 */

#ifndef XMLSEC_NO_HKDF
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformHkdfId)) {
        ctx->keyId = xmlSecMSCngKeyDataHkdfId;
        ret = xmlSecTransformHkdfParamsInitialize(&(ctx->hkdfParams));
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformHkdfParamsInitialize", NULL);
            xmlSecMSCngKdfFinalize(transform);
            return(-1);
        }
    } else
#endif /* XMLSEC_NO_HKDF */

    {
        xmlSecInvalidTransformError(transform);
        return(-1);
    }

    /* done */
    return(0);
}

static void
xmlSecMSCngKdfFinalize(xmlSecTransformPtr transform) {
    xmlSecMSCngKdfCtxPtr ctx;

    xmlSecAssert(xmlSecMSCngKdfCheckId(transform));
    xmlSecAssert(xmlSecTransformCheckSize(transform, xmlSecMSCngKdfCtxSize));

    ctx = xmlSecMSCngKdfGetCtx(transform);
    xmlSecAssert(ctx != NULL);

    xmlSecBufferFinalize(&(ctx->key));

#ifndef XMLSEC_NO_PBKDF2
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformPbkdf2Id)) {
        xmlSecTransformPbkdf2ParamsFinalize(&(ctx->pbkdf2Params));
    }
#endif /* XMLSEC_NO_PBKDF2 */

#ifndef XMLSEC_NO_HKDF
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformHkdfId)) {
        xmlSecTransformHkdfParamsFinalize(&(ctx->hkdfParams));
    }
#endif /* XMLSEC_NO_HKDF */

    memset(ctx, 0, sizeof(xmlSecMSCngKdfCtx));
}


static int
xmlSecMSCngKdfSetKeyReq(xmlSecTransformPtr transform, xmlSecKeyReqPtr keyReq) {
    xmlSecMSCngKdfCtxPtr ctx;

    xmlSecAssert2(xmlSecMSCngKdfCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngKdfCtxSize), -1);
    xmlSecAssert2(keyReq != NULL, -1);

    ctx = xmlSecMSCngKdfGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->keyId != NULL, -1);

    keyReq->keyId       = ctx->keyId;
    keyReq->keyType     = xmlSecKeyDataTypeSymmetric;
    keyReq->keyUsage    = xmlSecKeyUsageKeyDerive;
    return(0);
}

static int
xmlSecMSCngKdfSetKey(xmlSecTransformPtr transform, xmlSecKeyPtr key) {
    xmlSecMSCngKdfCtxPtr ctx;
    xmlSecKeyDataPtr keyValue;
    xmlSecBufferPtr keyBuffer;
    xmlSecByte * keyData;
    xmlSecSize keySize;
    int ret;

    xmlSecAssert2(xmlSecMSCngKdfCheckId(transform), -1);
    xmlSecAssert2(((transform->operation == xmlSecTransformOperationEncrypt) || (transform->operation == xmlSecTransformOperationDecrypt)), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngKdfCtxSize), -1);
    xmlSecAssert2(key != NULL, -1);

    ctx = xmlSecMSCngKdfGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->keyId != NULL, -1);
    xmlSecAssert2(xmlSecKeyCheckId(key, ctx->keyId), -1);

    keyValue = xmlSecKeyGetValue(key);
    xmlSecAssert2(keyValue != NULL, -1);

    keyBuffer = xmlSecKeyDataBinaryValueGetBuffer(keyValue);
    xmlSecAssert2(keyBuffer != NULL, -1);

    keyData = xmlSecBufferGetData(keyBuffer);
    keySize = xmlSecBufferGetSize(keyBuffer);
    if((keyData == NULL) || (keySize == 0)) {
        xmlSecInvalidZeroKeyDataSizeError(xmlSecTransformGetName(transform));
        return(-1);
    }

    ret = xmlSecBufferSetData(&(ctx->key), keyData, keySize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferSetData(key)", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* success */
    return(0);
}


/* Convert PRF algorithm href to MSCNG hash algo. MSCNG does not support SHA224. */
static LPCWSTR
xmlSecMSCngKdfGetHashAlgoFromHref(const xmlChar* href) {
    /* xmlSecTransformPbkdf2ParamsRead and xmlSecTransformHkdfParamsRead require a non-NULL PRF href */
    xmlSecAssert2(href != NULL, NULL);

#ifndef XMLSEC_NO_SHA1
    if(xmlStrcmp(href, xmlSecHrefHmacSha1) == 0) {
        return(BCRYPT_SHA1_ALGORITHM);
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
    if(xmlStrcmp(href, xmlSecHrefHmacSha256) == 0) {
        return(BCRYPT_SHA256_ALGORITHM);
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(xmlStrcmp(href, xmlSecHrefHmacSha384) == 0) {
        return(BCRYPT_SHA384_ALGORITHM);
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(xmlStrcmp(href, xmlSecHrefHmacSha512) == 0) {
        return(BCRYPT_SHA512_ALGORITHM);
    } else
#endif /* XMLSEC_NO_SHA512 */

    {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_ALGORITHM, NULL,
            "href=%s", xmlSecErrorsSafeString(href));
        return(NULL);
    }
}


/******************************************************************************
 *
 * PBKDF2 specific functions
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_PBKDF2

static int
xmlSecMSCngPbkdf2NodeRead(xmlSecTransformPtr transform, xmlNodePtr node,
                          xmlSecTransformCtxPtr transformCtx XMLSEC_ATTRIBUTE_UNUSED) {
    xmlSecMSCngKdfCtxPtr ctx;
    xmlNodePtr cur;
    xmlSecTransformId prfId;
    int ret;

    xmlSecAssert2(xmlSecTransformCheckId(transform, xmlSecMSCngTransformPbkdf2Id), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngKdfCtxSize), -1);
    xmlSecAssert2(node != NULL, -1);
    XMLSEC_UNREFERENCED(transformCtx);

    ctx = xmlSecMSCngKdfGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    /* first (and only) node is required Pbkdf2Params */
    cur  = xmlSecGetNextElementNode(node->children);
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodePbkdf2Params, xmlSecEnc11Ns))) {
        xmlSecInvalidNodeError(cur, xmlSecNodePbkdf2Params, NULL);
        return(-1);
    }
    ret = xmlSecTransformPbkdf2ParamsRead(&(ctx->pbkdf2Params), cur);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformPbkdf2ParamsRead", NULL);
        return(-1);
    }

    /* if we have something else then it's an error */
    cur = xmlSecGetNextElementNode(cur->next);
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }

    /* set hash algorithm */
    /* the helper reports the invalid algorithm href itself */
    ctx->pszAlgId = xmlSecMSCngKdfGetHashAlgoFromHref(ctx->pbkdf2Params.prfAlgorithmHref);
    if(ctx->pszAlgId == NULL) {
        return(-1);
    }

    /* resolve the extra algorithms (the PRF (HMAC) transform); fails if the
     * corresponding transform is not globally registered (for example, when
     * it was not compiled in) */
    ret = xmlSecTransformPbkdf2ParamsGetExtraAlgorithms(&(ctx->pbkdf2Params), &prfId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformPbkdf2ParamsGetExtraAlgorithms", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* record the resolved PRF transform id in the extra algorithms list
     * (checked against the enabled transforms list by xmlSecTransformNodeRead) */
    ctx->extraAlgorithms[0] = prfId;
    ctx->extraAlgorithms[1] = xmlSecTransformIdUnknown;

    /* success */
    return(0);
}

static int
xmlSecMSCngPbkdf2PerformKeyDerivation(
    LPCWSTR pszHashAlgo,
    PBYTE pbSecret, ULONG cbSecret,
    PBYTE pbSalt, ULONG cbSalt,
    ULONGLONG cbIterationCount,
    PBYTE pbOut, ULONG cbOut
) {
    NTSTATUS status;
    BCRYPT_ALG_HANDLE hKdfAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    DWORD cbResultLength = 0;
    BCryptBuffer paramBufferPBKDF2[3];
    BCryptBufferDesc paramsPBKDF2;
    int res = -1;

    xmlSecAssert2(pszHashAlgo != NULL, -1);
    xmlSecAssert2(pbSecret != NULL, -1);
    xmlSecAssert2(cbSecret > 0, -1);
    xmlSecAssert2(pbSalt != NULL, -1);
    xmlSecAssert2(cbSalt > 0, -1);
    xmlSecAssert2(cbIterationCount > 0, -1);
    xmlSecAssert2(pbOut != NULL, -1);
    xmlSecAssert2(cbOut > 0, -1);

    paramBufferPBKDF2[0].cbBuffer = cbSalt;
    paramBufferPBKDF2[0].BufferType = KDF_SALT;
    paramBufferPBKDF2[0].pvBuffer = pbSalt;
    /* The buffer is a KDF parameter that contains the ULONGLONG to use as the Iteration Count
     * parameter to PBKDF2 (https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/ns-bcrypt-bcryptbuffer) */
    paramBufferPBKDF2[1].cbBuffer = sizeof(cbIterationCount);
    paramBufferPBKDF2[1].BufferType = KDF_ITERATION_COUNT;
    paramBufferPBKDF2[1].pvBuffer = (PBYTE)&cbIterationCount;
    paramBufferPBKDF2[2].cbBuffer = ((ULONG)wcslen(pszHashAlgo) + 1) * sizeof(WCHAR);
    paramBufferPBKDF2[2].BufferType = KDF_HASH_ALGORITHM;
    paramBufferPBKDF2[2].pvBuffer = (LPWSTR)pszHashAlgo;

    paramsPBKDF2.ulVersion = BCRYPTBUFFER_VERSION;
    paramsPBKDF2.cBuffers = 3;
    paramsPBKDF2.pBuffers = paramBufferPBKDF2;

    /* get algo provider */
    status = BCryptOpenAlgorithmProvider(
        &hKdfAlg,
        BCRYPT_PBKDF2_ALGORITHM,
        NULL,
        0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptOpenAlgorithmProvider", NULL, status);
        goto done;
    }

    /* create key for PBKDF2 */
    status = BCryptGenerateSymmetricKey(
        hKdfAlg,
        &hKey,
        NULL,
        0,
        pbSecret,
        cbSecret,
        0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptGenerateSymmetricKey", NULL, status);
        goto done;
    }

    /* generate the output key */
    status = BCryptKeyDerivation(
        hKey,
        &paramsPBKDF2,
        pbOut,
        cbOut,
        &cbResultLength,
        0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptKeyDerivation", NULL, status);
        goto done;
    }
    if (cbResultLength != cbOut) {
        xmlSecInvalidSizeError("Derived key length doesn't match the requested length",
            (xmlSecSize)cbResultLength, (xmlSecSize)cbOut, NULL);
        goto done;
    }

    /* success */
    res = 0;

done:
    if(NULL != hKey) {
        BCryptDestroyKey(hKey);
    }

    if(NULL != hKdfAlg) {
        BCryptCloseAlgorithmProvider(hKdfAlg, 0);
    }
    return(res);
}

static int
xmlSecMSCngPbkdf2Derive(xmlSecMSCngKdfCtxPtr ctx, xmlSecBufferPtr out) {
    xmlSecByte* passData;
    xmlSecSize passSize;
    ULONG passLen;
    xmlSecByte* saltData;
    xmlSecSize saltSize;
    ULONG saltLen;
    xmlSecByte* outData;
    ULONG outLen;
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->pszAlgId != NULL, -1);
    xmlSecAssert2(ctx->pbkdf2Params.keyLength > 0, -1);
    xmlSecAssert2(out != NULL, -1);

    /* get data */
    passData = xmlSecBufferGetData(&(ctx->key));
    passSize = xmlSecBufferGetSize(&(ctx->key));
    xmlSecAssert2(passData != NULL, -1);
    xmlSecAssert2(passSize > 0, -1);
    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(passSize, passLen, return(-1), NULL);

    saltData = xmlSecBufferGetData(&(ctx->pbkdf2Params.salt));
    saltSize = xmlSecBufferGetSize(&(ctx->pbkdf2Params.salt));
    /* The core param reader (xmlSecTransformPbkdf2ParamsReadSalt) rejects a
     * missing or empty <enc:Salt> with an error before reaching here, so the
     * non-empty-salt asserts below only guard an unreachable state. */
    xmlSecAssert2(saltData != NULL, -1);
    xmlSecAssert2(saltSize > 0, -1);
    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(saltSize, saltLen, return(-1), NULL);
    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(ctx->pbkdf2Params.keyLength, outLen, return(-1), NULL);

    /* allocate output buffer */
    ret = xmlSecBufferSetSize(out, ctx->pbkdf2Params.keyLength);
    if (ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetSize", NULL,
            "size=" XMLSEC_SIZE_FMT, ctx->pbkdf2Params.keyLength);
        return(-1);
    }
    outData = xmlSecBufferGetData(out);
    xmlSecAssert2(outData != NULL, -1);

    ret = xmlSecMSCngPbkdf2PerformKeyDerivation(
        ctx->pszAlgId,
        passData, passLen,
        saltData, saltLen,
        ctx->pbkdf2Params.iterationCount,
        outData, outLen
    );
    if (ret < 0) {
        xmlSecInternalError2("xmlSecMSCngPbkdf2PerformKeyDerivation", NULL,
            "size=" XMLSEC_SIZE_FMT, ctx->pbkdf2Params.keyLength);
        return(-1);
    }

    /* success */
    return(0);
}

#endif /* XMLSEC_NO_PBKDF2 */


/******************************************************************************
 *
 * HKDF specific functions
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_HKDF

static int
xmlSecMSCngHkdfNodeRead(xmlSecTransformPtr transform, xmlNodePtr node,
                        xmlSecTransformCtxPtr transformCtx XMLSEC_ATTRIBUTE_UNUSED) {
    xmlSecMSCngKdfCtxPtr ctx;
    xmlNodePtr cur;
    xmlSecTransformId prfId;
    int ret;

    xmlSecAssert2(xmlSecTransformCheckId(transform, xmlSecMSCngTransformHkdfId), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngKdfCtxSize), -1);
    xmlSecAssert2(node != NULL, -1);
    XMLSEC_UNREFERENCED(transformCtx);

    ctx = xmlSecMSCngKdfGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    /* first (and only) node is required HKDFParams */
    cur = xmlSecGetNextElementNode(node->children);
    if((cur == NULL) || (!xmlSecCheckNodeName(cur, xmlSecNodeHkdfParams, xmlSecDSig2021MoreNs))) {
        xmlSecInvalidNodeError(cur, xmlSecNodeHkdfParams, NULL);
        return(-1);
    }
    ret = xmlSecTransformHkdfParamsRead(&(ctx->hkdfParams), cur);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformHkdfParamsRead", NULL);
        return(-1);
    }

    /* if we have something else then it's an error */
    cur = xmlSecGetNextElementNode(cur->next);
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }

    /* set hash algorithm */
    ctx->pszAlgId = xmlSecMSCngKdfGetHashAlgoFromHref(ctx->hkdfParams.prfAlgorithmHref);
    if(ctx->pszAlgId == NULL) {
        return(-1);
    }

    /* resolve the extra algorithms (the PRF (HMAC) transform); fails if the
     * corresponding transform is not globally registered (for example, when
     * it was not compiled in) */
    ret = xmlSecTransformHkdfParamsGetExtraAlgorithms(&(ctx->hkdfParams), &prfId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformHkdfParamsGetExtraAlgorithms", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* record the resolved PRF transform id in the extra algorithms list
     * (checked against the enabled transforms list by xmlSecTransformNodeRead) */
    ctx->extraAlgorithms[0] = prfId;
    ctx->extraAlgorithms[1] = xmlSecTransformIdUnknown;

    /* success */
    return(0);
}

static int
xmlSecMSCngHkdfPerformKeyDerivation(
    LPCWSTR pszHashAlgo,
    PBYTE pbIkm, ULONG cbIkm,
    PBYTE pbSalt, ULONG cbSalt,
    PBYTE pbInfo, ULONG cbInfo,
    PBYTE pbOut, ULONG cbOut
) {
    NTSTATUS status;
    BCRYPT_ALG_HANDLE hKdfAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    DWORD cbResultLength = 0;
    ULONG hashAlgoLen;
    BCryptBuffer paramBuffer[1];
    BCryptBufferDesc paramsHKDF;
    PBYTE pbSaltToUse = pbSalt;
    ULONG cbSaltToUse = cbSalt;
    PBYTE pbZeroSalt = NULL;
    int res = -1;

    xmlSecAssert2(pszHashAlgo != NULL, -1);
    xmlSecAssert2(pbIkm != NULL, -1);
    xmlSecAssert2(cbIkm > 0, -1);
    xmlSecAssert2(pbOut != NULL, -1);
    xmlSecAssert2(cbOut > 0, -1);

    /* get HKDF algo provider */
    status = BCryptOpenAlgorithmProvider(
        &hKdfAlg,
        BCRYPT_HKDF_ALGORITHM,
        NULL,
        0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptOpenAlgorithmProvider", NULL, status);
        goto done;
    }

    /* create key from IKM (input keying material) */
    status = BCryptGenerateSymmetricKey(
        hKdfAlg,
        &hKey,
        NULL,
        0,
        pbIkm,
        cbIkm,
        0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptGenerateSymmetricKey", NULL, status);
        goto done;
    }

    /* set hash algorithm property (required) */
    hashAlgoLen = ((ULONG)wcslen(pszHashAlgo) + 1) * sizeof(WCHAR);
    status = BCryptSetProperty(
        hKey,
        BCRYPT_HKDF_HASH_ALGORITHM,
        (PBYTE)pszHashAlgo,
        hashAlgoLen,
        0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptSetProperty(BCRYPT_HKDF_HASH_ALGORITHM)", NULL, status);
        goto done;
    }

    /* reject inconsistent salt input */
    if((pbSalt == NULL) && (cbSalt > 0)) {
        xmlSecInvalidSizeError("HKDF salt size with NULL salt buffer",
            (xmlSecSize)cbSalt, (xmlSecSize)0, NULL);
        goto done;
    }

    /* If no salt is provided, use a zero-filled salt of HashLen bytes (per
     * RFC 5869 section 2.2, HKDF-Extract). This branch is mandatory: CNG's HKDF provider
     * requires the salt property to be set (BCryptKeyDerivation fails with
     * STATUS_INVALID_PARAMETER otherwise). The core param reader yields an
     * empty salt for both a missing and an empty <dsig-more:Salt> element, so both
     * cases reach this branch. Salts of any length are passed to CNG as-is:
     * CNG uses the salt as the HMAC key and normalizes over-long keys per
     * RFC 2104, which reproduces the RFC 5869 A.2 test vector (its 80-byte
     * salt is used as the full HMAC key). Verified empirically against a
     * reference HKDF implementation for salt lengths 16..80 bytes. */
    if((pbSalt == NULL) || (cbSalt == 0)) {
        BCRYPT_ALG_HANDLE hHashAlg = NULL;
        DWORD hashLen = 0;
        DWORD propLen = 0;

        status = BCryptOpenAlgorithmProvider(&hHashAlg, pszHashAlgo, NULL, 0);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptOpenAlgorithmProvider(hash)", NULL, status);
            goto done;
        }
        status = BCryptGetProperty(hHashAlg, BCRYPT_HASH_LENGTH,
            (PBYTE)&hashLen, sizeof(hashLen), &propLen, 0);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptGetProperty(BCRYPT_HASH_LENGTH)", NULL, status);
            BCryptCloseAlgorithmProvider(hHashAlg, 0);
            goto done;
        }
        if((hashLen == 0) || (hashLen > XMLSEC_MSCNG_MAX_DIGEST_SIZE)) {
            xmlSecInternalError2("BCryptGetProperty", NULL,
                "unexpected hash length=" XMLSEC_SIZE_FMT, (xmlSecSize)hashLen);
            BCryptCloseAlgorithmProvider(hHashAlg, 0);
            goto done;
        }
        BCryptCloseAlgorithmProvider(hHashAlg, 0);

        pbZeroSalt = (PBYTE)xmlMalloc(hashLen);
        if(pbZeroSalt == NULL) {
            xmlSecMallocError(hashLen, NULL);
            goto done;
        }
        memset(pbZeroSalt, 0, hashLen);
        pbSaltToUse = pbZeroSalt;
        cbSaltToUse = hashLen;
    }

    /* set salt and finalize the key */
    status = BCryptSetProperty(
        hKey,
        BCRYPT_HKDF_SALT_AND_FINALIZE,
        pbSaltToUse,
        cbSaltToUse,
        0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptSetProperty(BCRYPT_HKDF_SALT_AND_FINALIZE)", NULL, status);
        goto done;
    }

    /* reject inconsistent info input */
    if((pbInfo == NULL) && (cbInfo > 0)) {
        xmlSecInvalidSizeError("HKDF info size with NULL info buffer",
            (xmlSecSize)cbInfo, (xmlSecSize)0, NULL);
        goto done;
    }

    /* build params: info (optional) */
    paramsHKDF.ulVersion = BCRYPTBUFFER_VERSION;
    if((pbInfo != NULL) && (cbInfo > 0)) {
        paramBuffer[0].cbBuffer = cbInfo;
        paramBuffer[0].BufferType = KDF_HKDF_INFO;
        paramBuffer[0].pvBuffer = pbInfo;
        paramsHKDF.cBuffers = 1;
        paramsHKDF.pBuffers = paramBuffer;
    } else {
        paramsHKDF.cBuffers = 0;
        paramsHKDF.pBuffers = NULL;
    }

    /* derive the output key */
    status = BCryptKeyDerivation(
        hKey,
        &paramsHKDF,
        pbOut,
        cbOut,
        &cbResultLength,
        0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptKeyDerivation", NULL, status);
        goto done;
    }
    if(cbResultLength != cbOut) {
        xmlSecInvalidSizeError("Derived key length doesn't match the requested length",
            (xmlSecSize)cbResultLength, (xmlSecSize)cbOut, NULL);
        goto done;
    }

    /* success */
    res = 0;

done:
    if(pbZeroSalt != NULL) {
        xmlFree(pbZeroSalt);
    }
    if(NULL != hKey) {
        BCryptDestroyKey(hKey);
    }
    if(NULL != hKdfAlg) {
        BCryptCloseAlgorithmProvider(hKdfAlg, 0);
    }
    return(res);
}

static int
xmlSecMSCngHkdfDerive(xmlSecMSCngKdfCtxPtr ctx, xmlSecBufferPtr out, xmlSecSize outSize) {
    xmlSecByte* ikmData;
    xmlSecSize ikmSize;
    ULONG ikmLen;
    xmlSecByte* saltData;
    xmlSecSize saltSize;
    ULONG saltLen;
    xmlSecByte* infoData;
    xmlSecSize infoSize;
    ULONG infoLen;
    xmlSecByte* outData;
    ULONG outLen;
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->pszAlgId != NULL, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2(outSize > 0, -1);

    /* get IKM (input keying material) */
    ikmData = xmlSecBufferGetData(&(ctx->key));
    ikmSize = xmlSecBufferGetSize(&(ctx->key));
    xmlSecAssert2(ikmData != NULL, -1);
    xmlSecAssert2(ikmSize > 0, -1);
    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(ikmSize, ikmLen, return(-1), NULL);

    /* get optional salt */
    saltData = xmlSecBufferGetData(&(ctx->hkdfParams.salt));
    saltSize = xmlSecBufferGetSize(&(ctx->hkdfParams.salt));
    if((saltData != NULL) && (saltSize > 0)) {
        XMLSEC_SAFE_CAST_SIZE_TO_ULONG(saltSize, saltLen, return(-1), NULL);
    } else {
        saltData = NULL;
        saltLen = 0;
    }

    /* get optional info */
    infoData = xmlSecBufferGetData(&(ctx->hkdfParams.info));
    infoSize = xmlSecBufferGetSize(&(ctx->hkdfParams.info));
    if((infoData != NULL) && (infoSize > 0)) {
        XMLSEC_SAFE_CAST_SIZE_TO_ULONG(infoSize, infoLen, return(-1), NULL);
    } else {
        infoData = NULL;
        infoLen = 0;
    }
    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(outSize, outLen, return(-1), NULL);

    /* allocate output buffer */
    ret = xmlSecBufferSetSize(out, outSize);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetSize", NULL,
            "size=" XMLSEC_SIZE_FMT, outSize);
        return(-1);
    }
    outData = xmlSecBufferGetData(out);
    xmlSecAssert2(outData != NULL, -1);

    ret = xmlSecMSCngHkdfPerformKeyDerivation(
        ctx->pszAlgId,
        ikmData, ikmLen,
        saltData, saltLen,
        infoData, infoLen,
        outData, outLen
    );
    if(ret < 0) {
        xmlSecInternalError2("xmlSecMSCngHkdfPerformKeyDerivation", NULL,
            "size=" XMLSEC_SIZE_FMT, outSize);
        return(-1);
    }

    /* success */
    return(0);
}

#endif /* XMLSEC_NO_HKDF */


/******************************************************************************
 *
 * Unified KDF execute function
 *
 *****************************************************************************/

static int
xmlSecMSCngKdfExecute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr transformCtx) {
    xmlSecMSCngKdfCtxPtr ctx;
    xmlSecBufferPtr in, out;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(((transform->operation == xmlSecTransformOperationEncrypt) || (transform->operation == xmlSecTransformOperationDecrypt)), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngKdfCtxSize), -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    /* the KDF derives a key from the keying material only: it never consumes
     * transform input; data pushed into the transform is a caller error and
     * must not be silently dropped */
    in = &(transform->inBuf);
    out = &(transform->outBuf);
    xmlSecAssert2(xmlSecBufferGetSize(in) == 0, -1);
    xmlSecAssert2(xmlSecBufferIsSecure(out), -1);

    ctx = xmlSecMSCngKdfGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    if(transform->status == xmlSecTransformStatusNone) {
        /* we should already be initialized when we set key */
        transform->status = xmlSecTransformStatusWorking;
    }

    if((transform->status == xmlSecTransformStatusWorking) && (last == 0)) {
        /* do nothing */
    } else if((transform->status == xmlSecTransformStatusWorking) && (last != 0)) {
        /* verify params */
        if(transform->expectedOutputSize == 0) {
            xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_SIZE, NULL, "KDF output key size is not specified");
            return(-1);
        }

#ifndef XMLSEC_NO_PBKDF2
        if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformPbkdf2Id)) {
            if((ctx->pbkdf2Params.keyLength > 0) && (ctx->pbkdf2Params.keyLength != transform->expectedOutputSize)) {
                xmlSecInvalidSizeError("Output KDF size doesn't match the expected size",
                    transform->expectedOutputSize, ctx->pbkdf2Params.keyLength, xmlSecTransformGetName(transform));
                return(-1);
            }
            ctx->pbkdf2Params.keyLength = transform->expectedOutputSize;

            /* derive */
            ret = xmlSecMSCngPbkdf2Derive(ctx, out);
            if(ret < 0) {
                xmlSecInternalError("xmlSecMSCngPbkdf2Derive", xmlSecTransformGetName(transform));
                return(-1);
            }
        } else
#endif /* XMLSEC_NO_PBKDF2 */

#ifndef XMLSEC_NO_HKDF
        if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformHkdfId)) {
            if((ctx->hkdfParams.keyLength > 0) && (ctx->hkdfParams.keyLength != transform->expectedOutputSize)) {
                xmlSecInvalidSizeError("Output KDF size doesn't match the expected size",
                    transform->expectedOutputSize, ctx->hkdfParams.keyLength, xmlSecTransformGetName(transform));
                return(-1);
            }

            /* derive */
            ret = xmlSecMSCngHkdfDerive(ctx, out, transform->expectedOutputSize);
            if(ret < 0) {
                xmlSecInternalError("xmlSecMSCngHkdfDerive", xmlSecTransformGetName(transform));
                return(-1);
            }
        } else
#endif /* XMLSEC_NO_HKDF */

        {
            xmlSecInvalidTransformError(transform);
            return(-1);
        }

        /* done */
        transform->status = xmlSecTransformStatusFinished;
        return(0);
    } else if(transform->status == xmlSecTransformStatusFinished) {
        /* the only way we can get here is if there is no input */
        xmlSecAssert2(xmlSecBufferGetSize(in) == 0, -1);
    } else {
        xmlSecInvalidTransformStatusError(transform);
        return(-1);
    }

    return(0);
}


/******************************************************************************
 *
 * PBKDF2 key derivation algorithm klass
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_PBKDF2

static xmlSecTransformKlass xmlSecMSCngPbkdf2Klass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),                   /* xmlSecSize klassSize */
    xmlSecMSCngKdfCtxSize,                          /* xmlSecSize objSize */

    /* data */
    xmlSecNamePbkdf2,                               /* const xmlChar* name; */
    xmlSecHrefPbkdf2,                               /* const xmlChar* href; */
    xmlSecTransformUsageKeyDerivationMethod,        /* xmlSecTransformUsage usage; */

    xmlSecMSCngKdfInitialize,                       /* xmlSecTransformInitializeMethod initialize; */
    xmlSecMSCngKdfFinalize,                         /* xmlSecTransformFinalizeMethod finalize; */
    xmlSecMSCngPbkdf2NodeRead,                      /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                           /* xmlSecTransformNodeWriteMethod writeNode; */
    xmlSecMSCngKdfSetKeyReq,                        /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    xmlSecMSCngKdfSetKey,                           /* xmlSecTransformSetKeyMethod setKey; */
    NULL,                                           /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,              /* xmlSecTransformGetDataTypeMethod getDataType; */
    xmlSecTransformDefaultPushBin,                  /* xmlSecTransformPushBinMethod pushBin; */
    xmlSecTransformDefaultPopBin,                   /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                           /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                           /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecMSCngKdfExecute,                          /* xmlSecTransformExecuteMethod execute; */
    xmlSecMSCngKdfGetExtraAlgorithms,               /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */
    NULL,                                           /* void* reserved1; */
};

/**
 * @brief The PBKDF2 key derivation transform klass.
 * @return the PBKDF2 key derivation transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformPbkdf2GetKlass(void) {
    return(&xmlSecMSCngPbkdf2Klass);
}

#endif /* XMLSEC_NO_PBKDF2 */


/******************************************************************************
 *
 * HKDF key derivation algorithm klass
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_HKDF

static xmlSecTransformKlass xmlSecMSCngHkdfKlass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),                   /* xmlSecSize klassSize */
    xmlSecMSCngKdfCtxSize,                          /* xmlSecSize objSize */

    /* data */
    xmlSecNameHkdf,                                 /* const xmlChar* name; */
    xmlSecHrefHkdf,                                 /* const xmlChar* href; */
    xmlSecTransformUsageKeyDerivationMethod,        /* xmlSecTransformUsage usage; */

    xmlSecMSCngKdfInitialize,                       /* xmlSecTransformInitializeMethod initialize; */
    xmlSecMSCngKdfFinalize,                         /* xmlSecTransformFinalizeMethod finalize; */
    xmlSecMSCngHkdfNodeRead,                        /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                           /* xmlSecTransformNodeWriteMethod writeNode; */
    xmlSecMSCngKdfSetKeyReq,                        /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    xmlSecMSCngKdfSetKey,                           /* xmlSecTransformSetKeyMethod setKey; */
    NULL,                                           /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,              /* xmlSecTransformGetDataTypeMethod getDataType; */
    xmlSecTransformDefaultPushBin,                  /* xmlSecTransformPushBinMethod pushBin; */
    xmlSecTransformDefaultPopBin,                   /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                           /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                           /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecMSCngKdfExecute,                          /* xmlSecTransformExecuteMethod execute; */
    xmlSecMSCngKdfGetExtraAlgorithms,               /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */
    NULL,                                           /* void* reserved1; */
};

/**
 * @brief The HKDF key derivation transform klass.
 * @return the HKDF key derivation transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformHkdfGetKlass(void) {
    return(&xmlSecMSCngHkdfKlass);
}

#endif /* XMLSEC_NO_HKDF */


#else /* !defined(XMLSEC_NO_PBKDF2) || !defined(XMLSEC_NO_HKDF) */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* !defined(XMLSEC_NO_PBKDF2) || !defined(XMLSEC_NO_HKDF) */
