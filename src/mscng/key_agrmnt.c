/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2018-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_mscng_crypto
 * @brief Key agreement transforms implementation for MSCng.
 */
#include "globals.h"

#include <stdlib.h>
#include <string.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>
#include <xmlsec/private/keys.h>
#include <xmlsec/errors.h>
#include <xmlsec/private.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/private/transforms.h>
#include <xmlsec/private/transforms_ctx.h>
#include <xmlsec/private/keydata.h>


#include <xmlsec/mscng/crypto.h>
#include <xmlsec/mscng/certkeys.h>

#include "private.h"
#include "../cast_helpers.h"
#include "../transform_helpers.h"

#if !defined(XMLSEC_NO_EC) || !defined(XMLSEC_NO_DH) || !defined(XMLSEC_NO_XDH)


/******************************************************************************
 *
 * KeyAgreement context.
 * - ECDH spec: https://www.w3.org/TR/xmlenc-core1/#sec-ECDH-ES
 * - DH-ES and X25519 spec: https://www.w3.org/TR/xmldsig-more/
 *
 *****************************************************************************/

typedef struct _xmlSecMSCngKeyAgreementCtx    xmlSecMSCngKeyAgreementCtx, *xmlSecMSCngKeyAgreementCtxPtr;
struct _xmlSecMSCngKeyAgreementCtx {
    xmlSecTransformKAM params;
    xmlSecKeyDataId keyDataId;          /* Key data type (EC, DH, or XDH) */
};

/******************************************************************************
 *
 * KeyAgreement transforms
 *
 *****************************************************************************/
XMLSEC_TRANSFORM_DECLARE(MSCngKeyAgreement, xmlSecMSCngKeyAgreementCtx)
#define xmlSecMSCngKeyAgreementSize XMLSEC_TRANSFORM_SIZE(MSCngKeyAgreement)

static int      xmlSecMSCngKeyAgreementInitialize                   (xmlSecTransformPtr transform);
static void     xmlSecMSCngKeyAgreementFinalize                     (xmlSecTransformPtr transform);

static int      xmlSecMSCngKeyAgreementNodeRead                     (xmlSecTransformPtr transform,
                                                             xmlNodePtr node,
                                                             xmlSecTransformCtxPtr transformCtx);
static int     xmlSecMSCngKeyAgreementNodeWrite                     (xmlSecTransformPtr transform,
                                                             xmlNodePtr node,
                                                             xmlSecTransformCtxPtr transformCtx);

static int      xmlSecMSCngKeyAgreementSetKeyReq                    (xmlSecTransformPtr transform,
                                                             xmlSecKeyReqPtr keyReq);
static int      xmlSecMSCngKeyAgreementSetKey                       (xmlSecTransformPtr transform,
                                                             xmlSecKeyPtr key);
static int      xmlSecMSCngKeyAgreementExecute                      (xmlSecTransformPtr transform,
                                                             int last,
                                                             xmlSecTransformCtxPtr transformCtx);

#define XMLSEC_MSCNG_KEY_AGREEMENT_KLASS_EX(name)                                                                         \
static xmlSecTransformKlass xmlSecMSCng ## name ## Klass = {                                                              \
    /* klass/object sizes */                                                                                              \
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */                                                \
    xmlSecMSCngKeyAgreementSize,                /* xmlSecSize objSize */                                                  \
                                                                                                                          \
    xmlSecName ## name,                         /* const xmlChar* name; */                                                \
    xmlSecHref ## name,                         /* const xmlChar* href; */                                                \
    xmlSecTransformUsageAgreementMethod,        /* xmlSecTransformUsage usage; */                                         \
                                                                                                                          \
    xmlSecMSCngKeyAgreementInitialize,          /* xmlSecTransformInitializeMethod initialize; */                         \
    xmlSecMSCngKeyAgreementFinalize,            /* xmlSecTransformFinalizeMethod finalize; */                             \
    xmlSecMSCngKeyAgreementNodeRead,            /* xmlSecTransformNodeReadMethod readNode; */                             \
    xmlSecMSCngKeyAgreementNodeWrite,           /* xmlSecTransformNodeWriteMethod writeNode; */                           \
    xmlSecMSCngKeyAgreementSetKeyReq,           /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */                  \
    xmlSecMSCngKeyAgreementSetKey,              /* xmlSecTransformSetKeyMethod setKey; */                                 \
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */                                 \
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */                       \
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */                               \
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */                                 \
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */                               \
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */                                 \
    xmlSecMSCngKeyAgreementExecute,             /* xmlSecTransformExecuteMethod execute; */                               \
                                                                                                                          \
    NULL,                                       /* void* reserved0; */                                                    \
    NULL,                                       /* void* reserved1; */                                                    \
};

static int
xmlSecMSCngKeyAgreementInitialize(xmlSecTransformPtr transform) {
    xmlSecMSCngKeyAgreementCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngKeyAgreementSize), -1);

    ctx = xmlSecMSCngKeyAgreementGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    /* initialize context */
    memset(ctx, 0, sizeof(xmlSecMSCngKeyAgreementCtx));

    /* initialize algorithm-specific configuration */
#ifndef XMLSEC_NO_EC
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformEcdhId)) {
        ctx->keyDataId = xmlSecMSCngKeyDataEcId;
    } else
#endif /* XMLSEC_NO_EC */
#ifndef XMLSEC_NO_DH
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformDhEsId)) {
        ctx->keyDataId = xmlSecMSCngKeyDataDhId;
    } else
#endif /* XMLSEC_NO_DH */
#ifndef XMLSEC_NO_XDH
    if(xmlSecTransformCheckId(transform, xmlSecMSCngTransformX25519Id)) {
        ctx->keyDataId = xmlSecMSCngKeyDataXdhId;
    } else
#endif /* XMLSEC_NO_XDH */
    {
        xmlSecInternalError("Unknown key agreement transform",
                            xmlSecTransformGetName(transform));
        xmlSecMSCngKeyAgreementFinalize(transform);
        return(-1);
    }

    ret = xmlSecTransformKAMInitialize(&(ctx->params));
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformKAMInitialize", xmlSecTransformGetName(transform));
        xmlSecMSCngKeyAgreementFinalize(transform);
        return(-1);
    }

    /* done */
    return(0);
}

static void
xmlSecMSCngKeyAgreementFinalize(xmlSecTransformPtr transform) {
    xmlSecMSCngKeyAgreementCtxPtr ctx;

    xmlSecAssert(xmlSecTransformIsValid(transform));
    xmlSecAssert(xmlSecTransformCheckSize(transform, xmlSecMSCngKeyAgreementSize));

    ctx = xmlSecMSCngKeyAgreementGetCtx(transform);
    xmlSecAssert(ctx != NULL);

    xmlSecTransformKAMFinalize(&(ctx->params));
    memset(ctx, 0, sizeof(xmlSecMSCngKeyAgreementCtx));
}


static int
xmlSecMSCngKeyAgreementSetKeyReq(xmlSecTransformPtr transform, xmlSecKeyReqPtr keyReq) {
    xmlSecMSCngKeyAgreementCtxPtr ctx;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngKeyAgreementSize), -1);
    xmlSecAssert2(keyReq != NULL, -1);

    ctx = xmlSecMSCngKeyAgreementGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    keyReq->keyId    = ctx->keyDataId;
    keyReq->keyType  = xmlSecKeyDataTypePrivate;    /* we need 2 keys: private for ourselves and public for the other party */
    keyReq->keyUsage = xmlSecKeyUsageKeyAgreement;
    return(0);
}

static int
xmlSecMSCngKeyAgreementSetKey(xmlSecTransformPtr transform, xmlSecKeyPtr key) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngKeyAgreementSize), -1);
    xmlSecAssert2(key != NULL, -1);

    /* key agreement uses two keys from transformCtx->extraKeyData (KAM key data) */
    return(0);
}

static int
xmlSecMSCngKeyAgreementNodeRead(xmlSecTransformPtr transform, xmlNodePtr node, xmlSecTransformCtxPtr transformCtx) {
    xmlSecMSCngKeyAgreementCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngKeyAgreementSize), -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecMSCngKeyAgreementGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    ret = xmlSecTransformKAMRead(&(ctx->params), node, transform, transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformKAMRead", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* done */
    return(0);
}

static int
xmlSecMSCngKeyAgreementNodeWrite(xmlSecTransformPtr transform, xmlNodePtr node, xmlSecTransformCtxPtr transformCtx) {
    xmlSecMSCngKeyAgreementCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngKeyAgreementSize), -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecMSCngKeyAgreementGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    ret = xmlSecTransformKAMWrite(&(ctx->params), node, transform, transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformKAMWrite", xmlSecTransformGetName(transform));
        return(-1);
    }

    return(0);
}

/**
 * @brief Imports a key value's public key as an NCrypt key handle.
 * @details Exports the public key of @p keyValue as a BCRYPT public key blob
 * (re-tagging an ECDSA magic to the corresponding ECDH magic when
 * needed) and imports it via NCryptImportKey() into the same
 * provider as @p hPrivKey.
 * @param keyValue the key data to get the public key from (EC, DH or XDH).
 * @param hPrivKey the local NCrypt private key handle; its provider is reused.
 * @return the imported NCrypt public key handle, or 0 on failure. The caller
 *         is responsible for freeing the handle with NCryptFreeObject.
 */
static NCRYPT_KEY_HANDLE
xmlSecMSCngKeyAgreementGetPublicKey(xmlSecKeyDataPtr keyValue, NCRYPT_KEY_HANDLE hPrivKey) {
    BCRYPT_KEY_HANDLE hBCryptKey = 0;
    NCRYPT_PROV_HANDLE hProvider = 0;
    NCRYPT_KEY_HANDLE hNCryptKey = 0;
    BCRYPT_KEY_BLOB* pKeyBlob;
    LPCWSTR pszBlobId;
    DWORD cbBlob = 0;
    PUCHAR pbBlob = NULL;
    DWORD size = 0;
    NTSTATUS status;

    xmlSecAssert2(keyValue != NULL, 0);
    xmlSecAssert2(hPrivKey != 0, 0);

    /* export bcrypt key */
    hBCryptKey = xmlSecMSCngKeyDataGetPubkey(keyValue);
    if(hBCryptKey == 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataGetPubkey", NULL);
        goto done;
    }
    status = BCryptExportKey(hBCryptKey,
        NULL,
        BCRYPT_PUBLIC_KEY_BLOB,
        NULL,
        0,
        &cbBlob,
        0);
    if((status != STATUS_SUCCESS) || (cbBlob == 0)) {
        xmlSecMSCngNtError2("BCryptExportKey(size)", NULL, status, "cbBlob=%lu", cbBlob);
        goto done;
    }
    pbBlob = (PUCHAR)xmlMalloc(cbBlob);
    if(pbBlob == NULL) {
        xmlSecMallocError(cbBlob, NULL);
        goto done;
    }
    status = BCryptExportKey(hBCryptKey,
        NULL,
        BCRYPT_PUBLIC_KEY_BLOB,
        pbBlob,
        cbBlob,
        &cbBlob,
        0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptExportKey", NULL, status);
        goto done;
    }

    /* support EC, XDH and DH keys.
     *
     * The exported public-key blob may carry an ECDSA magic
     * (BCRYPT_ECDSA_PUBLIC_*_MAGIC) even though it is used for ECDH key
     * agreement. NCryptImportKey() with BCRYPT_ECCPUBLIC_BLOB requires an
     * ECDH magic, so each ECDSA case re-tags the blob to the corresponding
     * ECDH magic. The ECDSA and ECDH magics are distinct values (e.g. P256:
     * 0x31534345 'ECS1' vs 0x314B4345 'ECK1'), so this is a required
     * conversion, not a no-op. */
    /* the blob must hold at least the key-blob header before Magic is read */
    if(cbBlob < sizeof(BCRYPT_KEY_BLOB)) {
        xmlSecInvalidSizeLessThanError("BCryptExportKey blob size",
            (xmlSecSize)cbBlob, (xmlSecSize)sizeof(BCRYPT_KEY_BLOB), NULL);
        goto done;
    }
    pKeyBlob = (BCRYPT_KEY_BLOB*)pbBlob;
    switch (pKeyBlob->Magic) {
#ifndef XMLSEC_NO_EC
    case BCRYPT_ECDSA_PUBLIC_P256_MAGIC:
    case BCRYPT_ECDH_PUBLIC_P256_MAGIC:
        pszBlobId = BCRYPT_ECCPUBLIC_BLOB;
        ((BCRYPT_KEY_BLOB*)pbBlob)->Magic = BCRYPT_ECDH_PUBLIC_P256_MAGIC;
        break;
    case BCRYPT_ECDSA_PUBLIC_P384_MAGIC:
    case BCRYPT_ECDH_PUBLIC_P384_MAGIC:
        pszBlobId = BCRYPT_ECCPUBLIC_BLOB;
        ((BCRYPT_KEY_BLOB*)pbBlob)->Magic = BCRYPT_ECDH_PUBLIC_P384_MAGIC;
        break;
    case BCRYPT_ECDSA_PUBLIC_P521_MAGIC:
    case BCRYPT_ECDH_PUBLIC_P521_MAGIC:
        pszBlobId = BCRYPT_ECCPUBLIC_BLOB;
        ((BCRYPT_KEY_BLOB*)pbBlob)->Magic = BCRYPT_ECDH_PUBLIC_P521_MAGIC;
        break;
    case BCRYPT_ECDSA_PUBLIC_GENERIC_MAGIC:
        pszBlobId = BCRYPT_ECCPUBLIC_BLOB;
        ((BCRYPT_KEY_BLOB*)pbBlob)->Magic = BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC;
        break;
#endif /* XMLSEC_NO_EC */
#if !defined(XMLSEC_NO_EC) || !defined(XMLSEC_NO_XDH)
    case BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC:
        pszBlobId = BCRYPT_ECCPUBLIC_BLOB;
        break;
#endif /* !defined(XMLSEC_NO_EC) || !defined(XMLSEC_NO_XDH) */
#ifndef XMLSEC_NO_DH
    case BCRYPT_DH_PUBLIC_MAGIC:
        pszBlobId = BCRYPT_DH_PUBLIC_BLOB;
        break;
#endif /* XMLSEC_NO_DH */
    default:
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_DATA, NULL,
            "unexpected key magic value: %llu", (unsigned long long)(pKeyBlob->Magic));
        goto done;
    }

    /* use same provider as the one for private key */
    status = NCryptGetProperty(
        hPrivKey,
        NCRYPT_PROVIDER_HANDLE_PROPERTY,
        (PBYTE)&(hProvider),
        sizeof(hProvider),
        &size,
        0);
    if((status != STATUS_SUCCESS) || (hProvider == 0) || (size != sizeof(hProvider))) {
        xmlSecMSCngNtError("NCryptGetProperty(provider handle)",
            NULL, status);
        goto done;
    }
    status = NCryptImportKey(
        hProvider,
        0,
        pszBlobId,
        NULL,
        &hNCryptKey,
        pbBlob,
        cbBlob,
        0);
    if((status != STATUS_SUCCESS) || (hNCryptKey == 0)) {
        xmlSecMSCngNtError("NCryptImportKey", NULL, status);
        /* NCryptImportKey does not document that the out handle is left
         * untouched on failure; free and clear it defensively so that the
         * caller cannot use a partially imported key */
        if(hNCryptKey != 0) {
            NCryptFreeObject(hNCryptKey);
            hNCryptKey = 0;
        }
        goto done;
    }

    /* success! */

done:
    if(pbBlob != NULL) {
        xmlFree(pbBlob);
    }
    if(hProvider != 0) {
        /* ignore error */
        NCryptFreeObject(hProvider);
    }
    return(hNCryptKey);
}

/* The X25519 key agreement secret size in bytes (RFC 7748/8410); fixed for
 * XDH keys, unlike EC and DH where the secret size equals the peer public
 * key size (see xmlSecMSCngKeyAgreementGetExpectedSecretSize below). */
#define XMLSEC_MSCNG_KEY_AGREEMENT_XDH_SECRET_SIZE  32

/**
 * @brief Gets the expected size of the key agreement secret.
 * @details Exports the public key of @p keyValue as a CNG blob and returns
 * the key size from the blob header: the coordinate size for EC keys
 * (BCRYPT_ECCKEY_BLOB.cbKey) or the prime size for DH keys
 * (BCRYPT_DH_KEY_BLOB.cbKey, i.e. the size of P in bytes). The
 * derived secret is expected to have exactly this many bytes; CNG
 * may return it shorter when the high-order bytes of the shared
 * value are zeros, so the caller validates and pads the secret back
 * to this size (xmlenc-core1 requires a fixed-width secret; the
 * OpenSSL backend enforces the same width for EC and DH).
 * @param keyValue the key data with the public key (EC or DH).
 * @param expectedSize where to store the expected secret size in bytes.
 * @return 0 on success or a negative value on failure.
 */
static int
xmlSecMSCngKeyAgreementGetExpectedSecretSize(xmlSecKeyDataPtr keyValue, xmlSecSize* expectedSize) {
    BCRYPT_KEY_HANDLE hPubKey = 0;
    PUCHAR pbBlob = NULL;
    LPCWSTR pszBlobType = NULL;
    DWORD cbBlob = 0;
    DWORD cbKey = 0;
#ifndef XMLSEC_NO_DH
    int isDh = 0;
#endif /* XMLSEC_NO_DH */
    NTSTATUS status;
    int res = -1;

    xmlSecAssert2(keyValue != NULL, -1);
    xmlSecAssert2(expectedSize != NULL, -1);

    /* determine the blob type from the key data */
#ifndef XMLSEC_NO_DH
    if(xmlSecKeyDataCheckId(keyValue, xmlSecMSCngKeyDataDhId)) {
        pszBlobType = BCRYPT_DH_PUBLIC_BLOB;
        isDh = 1;
    } else
#endif /* XMLSEC_NO_DH */
#ifndef XMLSEC_NO_EC
    if(xmlSecKeyDataCheckId(keyValue, xmlSecMSCngKeyDataEcId)) {
        pszBlobType = BCRYPT_ECCPUBLIC_BLOB;
    } else
#endif /* XMLSEC_NO_EC */
    {
        xmlSecInternalError2("xmlSecMSCngKeyAgreementGetExpectedSecretSize", NULL,
            "unsupported key data \"%s\"",
            xmlSecErrorsSafeString(xmlSecKeyDataGetName(keyValue)));
        goto done;
    }

    /* the public key handle is borrowed: the key data owns it */
    hPubKey = xmlSecMSCngKeyDataGetPubkey(keyValue);
    if(hPubKey == 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataGetPubkey", NULL);
        goto done;
    }

    /* export the public key blob: the first call gets the blob size,
     * the second call exports the blob data */
    status = BCryptExportKey(hPubKey, NULL, pszBlobType, NULL, 0, &cbBlob, 0);
    if((status != STATUS_SUCCESS) || (cbBlob == 0)) {
        xmlSecMSCngNtError2("BCryptExportKey(size)", NULL, status, "cbBlob=%lu", cbBlob);
        goto done;
    }
    pbBlob = (PUCHAR)xmlMalloc(cbBlob);
    if(pbBlob == NULL) {
        xmlSecMallocError(cbBlob, NULL);
        goto done;
    }
    status = BCryptExportKey(hPubKey, NULL, pszBlobType, pbBlob, cbBlob, &cbBlob, 0);
    if((status != STATUS_SUCCESS) || (cbBlob == 0)) {
        xmlSecMSCngNtError2("BCryptExportKey(data)", NULL, status, "cbBlob=%lu", cbBlob);
        goto done;
    }

    /* parse the blob header: BCRYPT_ECCKEY_BLOB and BCRYPT_DH_KEY_BLOB both
     * start with a magic value followed by cbKey, the key size in bytes */
    if(cbBlob < sizeof(BCRYPT_ECCKEY_BLOB)) {
        xmlSecInvalidSizeLessThanError("BCryptExportKey blob size",
            (xmlSecSize)cbBlob, (xmlSecSize)sizeof(BCRYPT_ECCKEY_BLOB), NULL);
        goto done;
    }
#ifndef XMLSEC_NO_DH
    if(isDh != 0) {
        BCRYPT_DH_KEY_BLOB* dhkey = (BCRYPT_DH_KEY_BLOB*)pbBlob;
        if(dhkey->dwMagic != BCRYPT_DH_PUBLIC_MAGIC) {
            xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_DATA, NULL,
                "unexpected DH blob magic: 0x%08lX", (unsigned long)dhkey->dwMagic);
            goto done;
        }
        cbKey = dhkey->cbKey;
    } else
#endif /* XMLSEC_NO_DH */
    {
        BCRYPT_ECCKEY_BLOB* eckey = (BCRYPT_ECCKEY_BLOB*)pbBlob;
        /* the EC key data imports keys only with the three ECDSA magics
         * (g_xmlSecMSCngKeyDataEccCurveNameAndMagic in certkeys.c; the
         * generic XDH magics never reach this function) */
        if(
            (eckey->dwMagic != BCRYPT_ECDSA_PUBLIC_P256_MAGIC) &&
            (eckey->dwMagic != BCRYPT_ECDSA_PUBLIC_P384_MAGIC) &&
            (eckey->dwMagic != BCRYPT_ECDSA_PUBLIC_P521_MAGIC)
        ) {
            xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_DATA, NULL,
                "unexpected EC blob magic: 0x%08lX", (unsigned long)eckey->dwMagic);
            goto done;
        }
        cbKey = eckey->cbKey;
    }
    if(cbKey == 0) {
        xmlSecInternalError("BCryptExportKey blob: cbKey is zero", NULL);
        goto done;
    }

    XMLSEC_SAFE_CAST_UINT_TO_SIZE(cbKey, *expectedSize, goto done, NULL);

    /* success */
    res = 0;

done:
    if(pbBlob != NULL) {
        xmlFree(pbBlob);
    }
    return(res);
}

/**
 * @brief Validates the derived secret size and pads it to the expected size.
 * @details CNG may return the raw key agreement secret shorter than the full
 * key size when the high-order bytes of the shared value are zeros
 * (this backend's certkeys_xdh.c left-pads the derived X25519
 * u-coordinate because "CNG may report cbDerived smaller than 32").
 * xmlenc-core1 requires the shared secret as a fixed-width octet
 * string, so a short secret must be padded back to the expected size
 * before it reaches the KDF and the KeySize transform. The secret
 * buffer holds the standard wire format at this point (big-endian
 * for DH and EC, little-endian for X25519), so the missing
 * high-order bytes are appended at the tail for X25519 (its wire
 * format is little-endian) and prepended for DH and EC (big-endian
 * wire format).
 * @param secret the secure buffer holding the derived secret.
 * @param expectedSize the expected size of the secret in bytes.
 * @param isLittleEndian non-zero if the wire format is little-endian (X25519).
 * @return 0 on success or a negative value on failure.
 */
static int
xmlSecMSCngKeyAgreementNormalizeSecret(xmlSecBufferPtr secret, xmlSecSize expectedSize, int isLittleEndian) {
    xmlSecSize secretSize, padSize;
    xmlSecByte* secretData;
    int ret;

    xmlSecAssert2(secret != NULL, -1);

    secretSize = xmlSecBufferGetSize(secret);
    if(secretSize > expectedSize) {
        /* defensive: CNG should never return more bytes than the key size */
        xmlSecInvalidSizeMoreThanError("key agreement secret size", secretSize, expectedSize, NULL);
        return(-1);
    }
    if(secretSize == expectedSize) {
        return(0);
    }

    padSize = expectedSize - secretSize;
    ret = xmlSecBufferSetSize(secret, expectedSize);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetSize", NULL,
            "size=" XMLSEC_SIZE_FMT, expectedSize);
        return(-1);
    }

    /* re-fetch the data pointer: xmlSecBufferSetSize may have reallocated
     * the buffer when growing beyond the current maximum */
    secretData = xmlSecBufferGetData(secret);
    if(secretData == NULL) {
        xmlSecInternalError("xmlSecBufferGetData", NULL);
        return(-1);
    }

    if(isLittleEndian != 0) {
        /* little-endian wire format (X25519): the missing high-order bytes
         * are the last bytes of the buffer; zero them explicitly because the
         * buffer area beyond the previous size is not guaranteed to be zeroed */
        memset(secretData + secretSize, 0, padSize);
    } else {
        /* big-endian wire format (DH, EC): shift the secret to the tail of
         * the buffer and zero the prepended high-order bytes */
        memmove(secretData + padSize, secretData, secretSize);
        memset(secretData, 0, padSize);
    }

    return(0);
}

#ifndef XMLSEC_NO_XDH
/**
 * @brief Rejects an all-zero derived secret for XDH key agreement.
 * @details RFC 7748 Section 6.1 recommends aborting when the computed shared
 * secret is the all-zero value, and RFC 8446 Section 7.4.2 (TLS 1.3)
 * makes rejecting it mandatory: a peer public key lying in a
 * small-order subgroup (X25519 has cofactor 8)
 * forces the shared secret into a tiny, fully known set, and the
 * all-zero result is the most visible case of that. CNG does not
 * document rejecting low-order or identity peer keys for
 * BCryptSecretAgreement / NCryptSecretAgreement, and the only X25519
 * validation performed at import time (the canonical u-coordinate
 * check in certkeys_xdh.c) passes low-order points (u = 0, 1, ...),
 * so the check is performed here as well; the sibling OpenSSL
 * backend performs the same check. Note that a full rejection of
 * all low-order peer points would require curve-specific
 * peer-value checks that CNG does not expose, so a small-order peer
 * point that produces a non-zero secret is not caught here.
 * XMLSec performs only this basic all-zero check; broader small-order
 * rejection is the responsibility of the application or of CNG.
 * @param secret the secure buffer holding the derived secret.
 * @return 0 on success or a negative value on failure.
 */
static int
xmlSecMSCngKeyAgreementCheckNonZeroXdhSecret(xmlSecBufferPtr secret) {
    xmlSecSize secretSize;
    xmlSecByte* secretData;
    xmlSecSize ii;

    xmlSecAssert2(secret != NULL, -1);

    secretSize = xmlSecBufferGetSize(secret);
    xmlSecAssert2(secretSize > 0, -1);

    secretData = xmlSecBufferGetData(secret);
    xmlSecAssert2(secretData != NULL, -1);

    for(ii = 0; ii < secretSize; ++ii) {
        if(secretData[ii] != 0) {
            return(0);
        }
    }

    xmlSecInvalidDataError("Invalid peer key agreement public key: the derived shared secret is all zeros", NULL);
    return(-1);
}
#endif /* XMLSEC_NO_XDH */

/**
 * @brief Generates the key agreement secret (the raw shared value Z).
 * @details Computes the shared secret between the local private key and the
 * other party's public key from the KAM key data @p kamKeyData
 * (EC, DH or XDH). The BCrypt path is used when the local private
 * key is a BCrypt key (e.g. loaded from DER/PKCS8); otherwise the
 * NCrypt path is used. The resulting secret is written to @p secret
 * (a secure buffer) in the standard wire-format representation; it is
 * validated against the expected size and padded with zero bytes if
 * CNG trimmed the high-order zero bytes of the shared value.
 * @param ctx the key agreement transform context.
 * @param transform the key agreement transform.
 * @param operation the transform operation (encrypt or decrypt), selecting
 * which side holds the local private key.
 * @param kamKeyData the KAM key data (keyOriginator and keyRecipient).
 * @param secret the secure buffer to receive the secret.
 * @return 0 on success, -1 on failure.
 */
static int
xmlSecMSCngKeyAgreementGenerateSecret(xmlSecMSCngKeyAgreementCtxPtr ctx, xmlSecTransformPtr transform, xmlSecTransformOperation operation, xmlSecKeyDataPtr kamKeyData, xmlSecBufferPtr secret) {
    xmlSecKeyDataKAM* kamData;
    xmlSecKeyDataPtr myKeyValue, otherKeyValue;
    NCRYPT_KEY_HANDLE hMyPrivKey = 0;
    NCRYPT_KEY_HANDLE hOtherPubKey = 0;
    NCRYPT_SECRET_HANDLE hSecret = 0;
    DWORD dwSecretLen = 0;
    xmlSecByte* secretData;
    xmlSecSize secretSize;
    xmlSecSize expectedSecretLen = 0;
    NTSTATUS status;
    int ret;
    int isLittleEndian = 0; /* the wire format is little-endian for X25519 (RFC 7748/8410) */
    int res = -1;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(kamKeyData != NULL, -1);
    xmlSecAssert2(xmlSecKeyDataCheckId(kamKeyData, xmlSecKeyDataKAMId), -1);
    xmlSecAssert2(secret != NULL, -1);
    xmlSecAssert2(xmlSecBufferIsSecure(secret), -1); /* we expect secure buffer for the secret */

    kamData = (xmlSecKeyDataKAM*)kamKeyData;
    xmlSecAssert2(kamData != NULL, -1);
    xmlSecAssert2(kamData->keyOriginator != NULL, -1);
    xmlSecAssert2(kamData->keyRecipient != NULL, -1);

    /* get key values */
    if(operation == xmlSecTransformOperationEncrypt) {
        /* encrypting on originator side who needs priv key */
        myKeyValue = xmlSecKeyGetValue(kamData->keyOriginator);
        if(myKeyValue == NULL) {
            xmlSecInternalError("xmlSecKeyGetValue(keyOriginator)", NULL);
            goto done;
        }
        otherKeyValue = xmlSecKeyGetValue(kamData->keyRecipient);
        if(otherKeyValue == NULL) {
            xmlSecInternalError("xmlSecKeyGetValue(keyRecipient)", NULL);
            goto done;
        }
    } else {
        /* decrypting on recipient side who needs priv key */
        myKeyValue = xmlSecKeyGetValue(kamData->keyRecipient);
        if(myKeyValue == NULL) {
            xmlSecInternalError("xmlSecKeyGetValue(keyRecipient)", NULL);
            goto done;
        }
        otherKeyValue = xmlSecKeyGetValue(kamData->keyOriginator);
        if(otherKeyValue == NULL) {
            xmlSecInternalError("xmlSecKeyGetValue(keyOriginator)", NULL);
            goto done;
        }
    }

    /* check that the KAM key data is compatible with the transform:
     * ctx->keyDataId is set from the transform id in Initialize, so
     * without this check a pre-populated KAM key of the wrong type
     * (e.g. DH key data under an EC transform) would be silently used
     * and derive a wrong secret */
    if(!xmlSecKeyDataCheckId(myKeyValue, ctx->keyDataId)) {
        xmlSecInvalidTransformError2(transform,
            "key data \"%s\" is not compatible with this key agreement transform",
            xmlSecErrorsSafeString(xmlSecKeyDataGetName(myKeyValue)));
        goto done;
    }
    if(!xmlSecKeyDataCheckId(otherKeyValue, ctx->keyDataId)) {
        xmlSecInvalidTransformError2(transform,
            "peer key data \"%s\" is not compatible with this key agreement transform",
            xmlSecErrorsSafeString(xmlSecKeyDataGetName(otherKeyValue)));
        goto done;
    }

    /* get key handles */
#ifndef XMLSEC_NO_DH
    if(ctx->keyDataId == xmlSecMSCngKeyDataDhId) {
        ret = xmlSecMSCngKeyDataDhEnsureValidAgreement(myKeyValue, otherKeyValue);
        if(ret < 0) {
            xmlSecInternalError("xmlSecMSCngKeyDataDhEnsureValidAgreement", NULL);
            goto done;
        }
    }
#endif /* XMLSEC_NO_DH */

    /* compute the expected secret size: X25519 has a fixed 32-byte secret;
     * for EC and DH the secret size equals the peer public key size (the
     * coordinate size for EC, the size of P for DH). CNG may return the
     * derived secret trimmed when the high-order bytes of the shared value
     * are zeros, so validate and pad the secret back to this size below */
#ifndef XMLSEC_NO_XDH
    if(ctx->keyDataId == xmlSecMSCngKeyDataXdhId) {
        expectedSecretLen = XMLSEC_MSCNG_KEY_AGREEMENT_XDH_SECRET_SIZE;
        isLittleEndian = 1;
    } else
#endif /* XMLSEC_NO_XDH */
    {
        ret = xmlSecMSCngKeyAgreementGetExpectedSecretSize(otherKeyValue, &expectedSecretLen);
        if(ret < 0) {
            xmlSecInternalError("xmlSecMSCngKeyAgreementGetExpectedSecretSize", NULL);
            goto done;
        }
    }

#if !defined(XMLSEC_NO_DH) || !defined(XMLSEC_NO_XDH)
    /* BCrypt path: used when private key was loaded from DER/PKCS8 (BCrypt, not NCrypt) */
    {
        BCRYPT_KEY_HANDLE hMyBCryptPrivKey = xmlSecMSCngKeyDataGetBCryptPrivKey(myKeyValue);
        if(hMyBCryptPrivKey != NULL) {
            BCRYPT_KEY_HANDLE hOtherBCryptPubKey = 0;
            BCRYPT_SECRET_HANDLE hBCryptSecret = NULL;
            DWORD dwBCryptSecretLen = 0;

            hOtherBCryptPubKey = xmlSecMSCngKeyDataGetPubkey(otherKeyValue);
            if(hOtherBCryptPubKey == 0) {
                xmlSecInternalError("xmlSecMSCngKeyDataGetPubkey(BCrypt)", NULL);
                goto done;
            }

            status = BCryptSecretAgreement(hMyBCryptPrivKey, hOtherBCryptPubKey, &hBCryptSecret, 0);
            if((status != STATUS_SUCCESS) || (hBCryptSecret == NULL)) {
                xmlSecMSCngNtError("BCryptSecretAgreement", NULL, status);
                /* BCryptSecretAgreement does not document that the out handle
                 * is left untouched on failure; destroy it defensively if set
                 * (the later failure paths below do the same) */
                if(hBCryptSecret != NULL) {
                    BCryptDestroySecret(hBCryptSecret);
                }
                goto done;
            }

            /* get size */
            status = BCryptDeriveKey(hBCryptSecret, BCRYPT_KDF_RAW_SECRET, NULL, NULL, 0, &dwBCryptSecretLen, 0);
            if((status != STATUS_SUCCESS) || (dwBCryptSecretLen == 0)) {
                xmlSecMSCngNtError("BCryptDeriveKey(size)", NULL, status);
                BCryptDestroySecret(hBCryptSecret);
                goto done;
            }

            XMLSEC_SAFE_CAST_UINT_TO_SIZE(dwBCryptSecretLen, secretSize, { BCryptDestroySecret(hBCryptSecret); goto done; }, NULL);
            ret = xmlSecBufferSetSize(secret, secretSize);
            if(ret < 0) {
                xmlSecInternalError2("xmlSecBufferSetSize(BCrypt)", NULL,
                    "size=" XMLSEC_SIZE_FMT, secretSize);
                BCryptDestroySecret(hBCryptSecret);
                goto done;
            }
            secretData = xmlSecBufferGetData(secret);
            if(secretData == NULL) {
                xmlSecInternalError("xmlSecBufferGetData", NULL);
                BCryptDestroySecret(hBCryptSecret);
                goto done;
            }

            /* get key agreement secret */
            status = BCryptDeriveKey(hBCryptSecret, BCRYPT_KDF_RAW_SECRET, NULL,
                secretData, dwBCryptSecretLen, &dwBCryptSecretLen, 0);
            BCryptDestroySecret(hBCryptSecret);
            if((status != STATUS_SUCCESS) || (dwBCryptSecretLen == 0)) {
                xmlSecMSCngNtError("BCryptDeriveKey(data)", NULL, status);
                goto done;
            }

            /* set size again just in case */
            XMLSEC_SAFE_CAST_UINT_TO_SIZE(dwBCryptSecretLen, secretSize, goto done, NULL);
            ret = xmlSecBufferSetSize(secret, secretSize);
            if(ret < 0) {
                xmlSecInternalError2("xmlSecBufferSetSize(BCrypt)", NULL,
                    "size=" XMLSEC_SIZE_FMT, secretSize);
                goto done;
            }
            /* re-fetch the data pointer defensively: the size set above is within
             * the already-allocated buffer maximum, so xmlSecBufferSetSize could
             * not have reallocated the buffer */
            secretData = xmlSecBufferGetData(secret);
            if(secretData == NULL) {
                xmlSecInternalError("xmlSecBufferGetData", NULL);
                goto done;
            }

            /* CNG returns the raw shared secret as the byte reversal of the standard
             * wire format, so reverse it to produce Z in the standard representation
             * that ConcatKDF / other backends expect. This branch is only reachable
             * for DH/X25519 private keys (EC private keys are stored as NCRYPT
             * handles and take the NCryptSecretAgreement/NCryptDeriveKey path
             * below). The X25519 wire format per RFC 7748/8410 is little-endian, so
             * CNG returns it big-endian (byte-reversed) and we reverse it to the
             * standard little-endian wire format; for DH it returns little-endian
             * (the byte reversal of the big-endian wire format). Verified with
             * known-answer tests against the Python cryptography library. */
            xmlSecMSCngReverseBytes(secretData, dwBCryptSecretLen);

            /* validate the secret size and pad it to the expected size if CNG
             * trimmed the high-order zero bytes of the shared value */
            ret = xmlSecMSCngKeyAgreementNormalizeSecret(secret, expectedSecretLen, isLittleEndian);
            if(ret < 0) {
                xmlSecInternalError("xmlSecMSCngKeyAgreementNormalizeSecret", NULL);
                goto done;
            }

#ifndef XMLSEC_NO_XDH
            /* reject an all-zero XDH secret; the helper reports the error itself */
            if(ctx->keyDataId == xmlSecMSCngKeyDataXdhId) {
                ret = xmlSecMSCngKeyAgreementCheckNonZeroXdhSecret(secret);
                if(ret < 0) {
                    goto done;
                }
            }
#endif /* XMLSEC_NO_XDH */

            res = 0;
            goto done;
        }
    }
#endif /* !defined(XMLSEC_NO_DH) || !defined(XMLSEC_NO_XDH) */

    hMyPrivKey = xmlSecMSCngKeyDataGetPrivkey(myKeyValue);
    if(hMyPrivKey == 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataGetPrivkey", NULL);
        goto done;
    }
    /* the pubkey is a BCRYPT handle; we need to convert it to an NCRYPT handle */
    hOtherPubKey = xmlSecMSCngKeyAgreementGetPublicKey(otherKeyValue, hMyPrivKey);
    if(hOtherPubKey == 0) {
        xmlSecInternalError("xmlSecMSCngKeyAgreementGetPublicKey", NULL);
        goto done;
    }

    status = NCryptSecretAgreement(hMyPrivKey, hOtherPubKey, &hSecret, NCRYPT_SILENT_FLAG);
    if((status != STATUS_SUCCESS) || (hSecret == 0)) {
        xmlSecMSCngNtError("NCryptSecretAgreement", NULL, status);
        goto done;
    }

    /* get size and allocate buffer */
    status = NCryptDeriveKey(
        hSecret,
        BCRYPT_KDF_RAW_SECRET,
        NULL,
        NULL,
        0,
        &dwSecretLen,
        0);
    if((status != STATUS_SUCCESS) || (dwSecretLen == 0)) {
        xmlSecMSCngNtError("NCryptDeriveKey(size)", NULL, status);
        goto done;
    }
    XMLSEC_SAFE_CAST_UINT_TO_SIZE(dwSecretLen, secretSize, goto done, NULL);
    ret = xmlSecBufferSetSize(secret, secretSize);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetSize", NULL,
            "size=" XMLSEC_SIZE_FMT, secretSize);
        goto done;
    }
    secretData = xmlSecBufferGetData(secret);
    if(secretData == NULL) {
        xmlSecInternalError("xmlSecBufferGetData", NULL);
        goto done;
    }

    /* get key agreement secret */
    status = NCryptDeriveKey(
        hSecret,
        BCRYPT_KDF_RAW_SECRET,
        NULL,
        secretData,
        dwSecretLen,
        &dwSecretLen,
        0);
    if((status != STATUS_SUCCESS) || (dwSecretLen == 0)) {
        xmlSecMSCngNtError("NCryptDeriveKey(data)", NULL, status);
        goto done;
    }

    /* set size again just in case */
    XMLSEC_SAFE_CAST_UINT_TO_SIZE(dwSecretLen, secretSize, goto done, NULL);
    ret = xmlSecBufferSetSize(secret, secretSize);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetSize", NULL,
            "size=" XMLSEC_SIZE_FMT, secretSize);
        goto done;
    }
    /* re-fetch the data pointer defensively: the size set above is within
     * the already-allocated buffer maximum, so xmlSecBufferSetSize could
     * not have reallocated the buffer */
    secretData = xmlSecBufferGetData(secret);
    if(secretData == NULL) {
        xmlSecInternalError("xmlSecBufferGetData", NULL);
        goto done;
    }

    /* the raw secret comes back as the byte reversal of the standard wire format
     * (CNG's native byte order); swap it to the standard representation ConcatKDF /
     * other backends expect. Verified with known-answer tests against the Python
     * cryptography library. */
    xmlSecMSCngReverseBytes(secretData, dwSecretLen);

    /* validate the secret size and pad it to the expected size if CNG
     * trimmed the high-order zero bytes of the shared value */
    ret = xmlSecMSCngKeyAgreementNormalizeSecret(secret, expectedSecretLen, isLittleEndian);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeyAgreementNormalizeSecret", NULL);
        goto done;
    }

#ifndef XMLSEC_NO_XDH
    /* reject an all-zero XDH secret; the helper reports the error itself */
    if(ctx->keyDataId == xmlSecMSCngKeyDataXdhId) {
        ret = xmlSecMSCngKeyAgreementCheckNonZeroXdhSecret(secret);
        if(ret < 0) {
            goto done;
        }
    }
#endif /* XMLSEC_NO_XDH */

    /* success */
    res = 0;

done:
    if(hSecret) {
        status = NCryptFreeObject(hSecret);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("NCryptFreeObject(hSecret)", NULL, status);
            /* ignore error */
        }
    }
    if(hOtherPubKey) {
        status = NCryptFreeObject(hOtherPubKey);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("NCryptFreeObject(hOtherPubKey)", NULL, status);
            /* ignore error */
        }
    }
    return(res);
}

static int
xmlSecMSCngKeyAgreementExecute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr transformCtx) {
    xmlSecMSCngKeyAgreementCtxPtr ctx;
    xmlSecKeyDataPtr kamKeyData;
    xmlSecBufferPtr in, out;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(((transform->operation == xmlSecTransformOperationEncrypt) || (transform->operation == xmlSecTransformOperationDecrypt)), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecMSCngKeyAgreementSize), -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    in = &(transform->inBuf);
    out = &(transform->outBuf);

    ctx = xmlSecMSCngKeyAgreementGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    if(transform->status == xmlSecTransformStatusNone) {
        /* we should already be initialized when the key is set */
        transform->status = xmlSecTransformStatusWorking;
    }

    if((transform->status == xmlSecTransformStatusWorking) && (last == 0)) {
        /* do nothing */
    } else if((transform->status == xmlSecTransformStatusWorking) && (last != 0)) {
        xmlSecBuffer secret;

        ret = xmlSecBufferInitialize(&secret, XMLSEC_TRANSFORM_KAM_DEFAULT_SECRET_BUFFER_SIZE);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferInitialize", xmlSecTransformGetName(transform));
            return(-1);
        }
        xmlSecBufferMakeSecure(&secret);

        /* step 1: generate secret with key agreement */
        kamKeyData = xmlSecTransformCtxExtraKeyDataGet(transformCtx, xmlSecKeyDataKAMId);
        if(kamKeyData == NULL) {
            xmlSecInternalError("xmlSecTransformCtxExtraKeyDataGet", xmlSecTransformGetName(transform));
            xmlSecBufferFinalize(&secret);
            return(-1);
        }
        ret = xmlSecMSCngKeyAgreementGenerateSecret(ctx, transform, transform->operation, kamKeyData, &secret);
        if(ret < 0) {
            xmlSecInternalError("xmlSecMSCngKeyAgreementGenerateSecret", xmlSecTransformGetName(transform));
            xmlSecBufferFinalize(&secret);
            return(-1);
        }

        /* step 2: generate key with kdf from secret */
        ret = xmlSecTransformKAMExecuteKdf(&(ctx->params), transform->operation, &secret, out,
            transform->expectedOutputSize, transformCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformKAMExecuteKdf", xmlSecTransformGetName(transform));
            xmlSecBufferFinalize(&secret);
            return(-1);
        }

        /* done */
        xmlSecBufferFinalize(&secret);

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
 * ECDH key agreement klass
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_EC
XMLSEC_MSCNG_KEY_AGREEMENT_KLASS_EX(Ecdh)

/**
 * @brief The ECDH key agreement transform klass.
 * @return the ECDH key agreement transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformEcdhGetKlass(void) {
    return(&xmlSecMSCngEcdhKlass);
}
#endif /* XMLSEC_NO_EC */

/******************************************************************************
 *
 * DH-ES key agreement klass
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_DH
XMLSEC_MSCNG_KEY_AGREEMENT_KLASS_EX(DhEs)

/**
 * @brief The DH-ES key agreement transform klass.
 * @return the DH-ES key agreement transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformDhEsGetKlass(void) {
    return(&xmlSecMSCngDhEsKlass);
}
#endif /* XMLSEC_NO_DH */

/******************************************************************************
 *
 * X25519 key agreement klass
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_XDH
XMLSEC_MSCNG_KEY_AGREEMENT_KLASS_EX(X25519)

/**
 * @brief The X25519 key agreement transform klass.
 * @return the X25519 key agreement transform klass.
 */
xmlSecTransformId
xmlSecMSCngTransformX25519GetKlass(void) {
    return(&xmlSecMSCngX25519Klass);
}
#endif /* XMLSEC_NO_XDH */

#else /* !defined(XMLSEC_NO_EC) || !defined(XMLSEC_NO_DH) || !defined(XMLSEC_NO_XDH) */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* !defined(XMLSEC_NO_EC) || !defined(XMLSEC_NO_DH) || !defined(XMLSEC_NO_XDH) */
