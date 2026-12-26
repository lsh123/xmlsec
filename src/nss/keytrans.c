/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2003-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 * Copyright (c) 2003 America Online, Inc.  All rights reserved.
 */
/**
 * @addtogroup xmlsec_nss_crypto
 * @brief RSA Key Transport transforms implementation for NSS.
 */
#include "globals.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <nss.h>
#include <pk11pub.h>
#include <keyhi.h>
#include <hasht.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>
#include <xmlsec/private/keys.h>
#include <xmlsec/private.h>
#include <xmlsec/private/transforms.h>
#include <xmlsec/errors.h>
#include <xmlsec/private/keydata.h>

#include <xmlsec/nss/crypto.h>
#include <xmlsec/nss/pkikeys.h>

#include "../cast_helpers.h"
#include "../transform_helpers.h"

#ifndef XMLSEC_NO_RSA

/******************************************************************************
 *
 * Key transport transforms context
 *
 *****************************************************************************/
typedef struct _xmlSecNssKeyTransportCtx       xmlSecNssKeyTransportCtx;
typedef struct _xmlSecNssKeyTransportCtx*      xmlSecNssKeyTransportCtxPtr;

struct _xmlSecNssKeyTransportCtx {
        CK_MECHANISM_TYPE               cipher;
        SECKEYPublicKey*                pubkey;
        SECKEYPrivateKey*               prikey;
        xmlSecKeyDataId                 keyId;
        xmlSecBufferPtr                 material; /* to be encrypted/decrypted material */

#ifndef XMLSEC_NO_RSA_OAEP
        /* RSA OAEP */
        CK_MECHANISM_TYPE               oaepHashAlg;
        CK_RSA_PKCS_MGF_TYPE            oaepMgf;
        xmlSecBuffer                    oaepParams;
#endif /* XMLSEC_NO_RSA_OAEP */
};

/******************************************************************************
 *
 * Key transport transform
 *
 *****************************************************************************/
XMLSEC_TRANSFORM_DECLARE(NssKeyTransport, xmlSecNssKeyTransportCtx)
#define xmlSecNssKeyTransportSize XMLSEC_TRANSFORM_SIZE(NssKeyTransport)

static int      xmlSecNssKeyTransportInitialize         (xmlSecTransformPtr transform);
static void     xmlSecNssKeyTransportFinalize           (xmlSecTransformPtr transform);
static int      xmlSecNssKeyTransportSetKeyReq          (xmlSecTransformPtr transform,
                                                         xmlSecKeyReqPtr keyReq);
static int      xmlSecNssKeyTransportSetKey             (xmlSecTransformPtr transform,
                                                         xmlSecKeyPtr key);
static int      xmlSecNssKeyTransportExecute            (xmlSecTransformPtr transform,
                                                         int last,
                                                         xmlSecTransformCtxPtr transformCtx);

static int
xmlSecNssKeyTransportCheckId(xmlSecTransformPtr transform) {

#ifndef XMLSEC_NO_RSA_PKCS15
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaPkcs1Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_RSA_PKCS15 */

#ifndef XMLSEC_NO_RSA_OAEP
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaOaepId)) {
        return(1);
    }

    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaOaepEnc11Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_RSA_OAEP */

    /* not found */
    return(0);
}

static int
xmlSecNssKeyTransportInitialize(xmlSecTransformPtr transform) {
    xmlSecNssKeyTransportCtxPtr context;
#ifndef XMLSEC_NO_RSA_OAEP
    int ret;
#endif /* XMLSEC_NO_RSA_OAEP */

    xmlSecAssert2(xmlSecNssKeyTransportCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssKeyTransportSize), -1);

    context = xmlSecNssKeyTransportGetCtx(transform);
    xmlSecAssert2(context != NULL, -1);

    /* initialize context */
    memset(context, 0, sizeof(xmlSecNssKeyTransportCtx));

#ifndef XMLSEC_NO_RSA_PKCS15
    if(transform->id == xmlSecNssTransformRsaPkcs1Id) {
        context->cipher = CKM_RSA_PKCS;
        context->keyId = xmlSecNssKeyDataRsaId;
    } else
#endif /* XMLSEC_NO_RSA_PKCS15 */

#ifndef XMLSEC_NO_RSA_OAEP
    /* The RSA-OAEP transforms default to the SHA-1 digest and MGF1
     * prescribed by the XML Encryption spec; xmlSecNssRsaOaepNodeRead
     * overrides these when an explicit digest is provided. With
     * XMLSEC_NO_SHA1 the defaults are left at 0 and the klass remains
     * registered as available; the failure is then reported at runtime by
     * xmlSecNssKeyTransportSetOaepParams as a DISABLED error (un-registering
     * the klass in such a build would require reworking the availability
     * reporting) */
    if(transform->id == xmlSecNssTransformRsaOaepId) {
        context->cipher = CKM_RSA_PKCS_OAEP;
        context->keyId = xmlSecNssKeyDataRsaId;
#ifndef XMLSEC_NO_SHA1
        context->oaepHashAlg = CKM_SHA_1;
        context->oaepMgf = CKG_MGF1_SHA1;
#endif /* XMLSEC_NO_SHA1 */
    } else if(transform->id == xmlSecNssTransformRsaOaepEnc11Id) {
        context->cipher = CKM_RSA_PKCS_OAEP;
        context->keyId = xmlSecNssKeyDataRsaId;
#ifndef XMLSEC_NO_SHA1
        context->oaepHashAlg = CKM_SHA_1;
        context->oaepMgf = CKG_MGF1_SHA1;
#endif /* XMLSEC_NO_SHA1 */
    } else
#endif /* XMLSEC_NO_RSA_OAEP */

    /* not found */
    {
        context->cipher = CKM_INVALID_MECHANISM;
        xmlSecInvalidTransformError(transform);
        return(-1);
    }

#ifndef XMLSEC_NO_RSA_OAEP
    ret = xmlSecBufferInitialize(&(context->oaepParams), 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize",
            xmlSecTransformGetName(transform));
        return(-1);
    }
#endif /* XMLSEC_NO_RSA_OAEP */

    return(0);
}

static void
xmlSecNssKeyTransportFinalize(xmlSecTransformPtr transform) {
    xmlSecNssKeyTransportCtxPtr context;

    xmlSecAssert(xmlSecNssKeyTransportCheckId(transform));
    xmlSecAssert(xmlSecTransformCheckSize(transform, xmlSecNssKeyTransportSize));

    context = xmlSecNssKeyTransportGetCtx(transform);
    xmlSecAssert(context != NULL);

    if(context->pubkey != NULL) {
        SECKEY_DestroyPublicKey(context->pubkey);
        context->pubkey = NULL;
    }

    if(context->prikey != NULL) {
        SECKEY_DestroyPrivateKey(context->prikey);
        context->prikey = NULL;
    }

    if(context->material != NULL) {
        /* automatically cleansed by xmlSecBufferDestroy */
        xmlSecBufferDestroy(context->material);
        context->material = NULL;
    }

    context->cipher = CKM_INVALID_MECHANISM;
    context->keyId = NULL;

#ifndef XMLSEC_NO_RSA_OAEP
    xmlSecBufferFinalize(&(context->oaepParams));
#endif /* XMLSEC_NO_RSA_OAEP */
}

static int
xmlSecNssKeyTransportSetKeyReq(xmlSecTransformPtr transform,  xmlSecKeyReqPtr keyReq) {
    xmlSecNssKeyTransportCtxPtr context;

    xmlSecAssert2(xmlSecNssKeyTransportCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssKeyTransportSize), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationEncrypt) || (transform->operation == xmlSecTransformOperationDecrypt), -1);
    xmlSecAssert2(keyReq != NULL, -1);

    context = xmlSecNssKeyTransportGetCtx(transform);
    xmlSecAssert2(context != NULL, -1);

    keyReq->keyId = context->keyId;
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
xmlSecNssKeyTransportSetKey(xmlSecTransformPtr transform, xmlSecKeyPtr key) {
    xmlSecNssKeyTransportCtxPtr context = NULL;
    xmlSecKeyDataPtr  keyData = NULL;
    SECKEYPublicKey*  pubkey = NULL;
    SECKEYPrivateKey* prikey = NULL;

    xmlSecAssert2(xmlSecNssKeyTransportCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssKeyTransportSize), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationEncrypt) || (transform->operation == xmlSecTransformOperationDecrypt), -1);
    xmlSecAssert2(key != NULL, -1);

    context = xmlSecNssKeyTransportGetCtx(transform);
    if((context == NULL) || (context->keyId == NULL) || ((context->pubkey != NULL) || (context->prikey != NULL))) {
        xmlSecInternalError("xmlSecNssKeyTransportSetKey", xmlSecTransformGetName(transform));
        return(-1);
    }
    xmlSecAssert2(xmlSecKeyCheckId(key, context->keyId), -1);

    keyData = xmlSecKeyGetValue(key);
    if(keyData == NULL) {
        xmlSecInternalError("xmlSecKeyGetValue", xmlSecTransformGetName(transform));
        return(-1);
    }

    if(transform->operation == xmlSecTransformOperationEncrypt) {
        pubkey = xmlSecNssPKIKeyDataGetPubKey(keyData);
        if(pubkey == NULL) {
            xmlSecInternalError("xmlSecNssPKIKeyDataGetPubKey", xmlSecKeyDataGetName(keyData));
            return(-1);
        }
        context->pubkey = pubkey;
    } else {
        prikey = xmlSecNssPKIKeyDataGetPrivKey(keyData);
        if(prikey == NULL) {
            xmlSecInternalError("xmlSecNssPKIKeyDataGetPrivKey", xmlSecKeyDataGetName(keyData));
            return(-1);
        }
        context->prikey = prikey;
    }

    /* done */
    return(0);
}

/* Computes the size of the encoded key blob (the RSA modulus size in bytes)
 * for the key held by @p ctx. Returns 0 on success or a negative value on
 * error; on success @p blockSize is set. */
static int
xmlSecNssKeyTransportGetBlockSize(xmlSecNssKeyTransportCtxPtr ctx, xmlSecSize* blockSize) {
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(blockSize != NULL, -1);

    if(ctx->pubkey != NULL) {
        (*blockSize) = SECKEY_PublicKeyStrength(ctx->pubkey);
        if((*blockSize) == 0) {
            xmlSecNssError("SECKEY_PublicKeyStrength", NULL);
            return(-1);
        }
    } else if(ctx->prikey != NULL) {
        int blockLen;

        blockLen = PK11_SignatureLen(ctx->prikey);
        if(blockLen <= 0) {
            xmlSecNssError("PK11_SignatureLen", NULL);
            return(-1);
        }
        XMLSEC_SAFE_CAST_INT_TO_SIZE(blockLen, (*blockSize), return(-1), NULL);
    } else {
        xmlSecOtherError(XMLSEC_ERRORS_R_KEY_NOT_FOUND, NULL,
            "neither public nor private keys are set");
        return(-1);
    }

    /* done */
    return(0);
}

/* Returns the digest length in bytes for the given PKCS#11 digest
 * mechanism used as the RSA-OAEP hash algorithm and 0 if the mechanism
 * is not supported. NSS does not provide a public API to convert a
 * mechanism to the digest length it produces. */
#ifndef XMLSEC_NO_RSA_OAEP
static xmlSecSize
xmlSecNssKeyTransportOaepHashLen(CK_MECHANISM_TYPE hashAlg) {
    switch(hashAlg) {
#ifndef XMLSEC_NO_SHA1
        case CKM_SHA_1:
            return(SHA1_LENGTH);
#endif /* XMLSEC_NO_SHA1 */
#ifndef XMLSEC_NO_SHA224
        case CKM_SHA224:
            return(SHA224_LENGTH);
#endif /* XMLSEC_NO_SHA224 */
#ifndef XMLSEC_NO_SHA256
        case CKM_SHA256:
            return(SHA256_LENGTH);
#endif /* XMLSEC_NO_SHA256 */
#ifndef XMLSEC_NO_SHA384
        case CKM_SHA384:
            return(SHA384_LENGTH);
#endif /* XMLSEC_NO_SHA384 */
#ifndef XMLSEC_NO_SHA512
        case CKM_SHA512:
            return(SHA512_LENGTH);
#endif /* XMLSEC_NO_SHA512 */
#ifndef XMLSEC_NO_SHA3
        case CKM_SHA3_224:
            return(SHA3_224_LENGTH);
        case CKM_SHA3_256:
            return(SHA3_256_LENGTH);
        case CKM_SHA3_384:
            return(SHA3_384_LENGTH);
        case CKM_SHA3_512:
            return(SHA3_512_LENGTH);
#endif /* XMLSEC_NO_SHA3 */
        default:
            /* unsupported mechanism */
            return(0);
    }
}
#endif /* XMLSEC_NO_RSA_OAEP */

/* Returns the maximum size of the raw key material that can be wrapped
 * with the cipher configured in @p ctx (PKCS#1 v1.5: blockSize - 11,
 * RSA-OAEP: blockSize - 2 - 2*hashLen, where hashLen is the length of the
 * OAEP digest) and stores it in @p maxMaterialSize. Returns 0 on success
 * or a negative value on error. If the RSA-OAEP digest algorithm has not
 * been set yet (for example when the SHA-1 digest is disabled and no
 * explicit digest was specified), the limit is set to the modulus size,
 * which the caller already enforces, so that the specific error is
 * reported by xmlSecNssKeyTransportSetOaepParams. */
static int
xmlSecNssKeyTransportGetMaxMaterialSize(xmlSecNssKeyTransportCtxPtr ctx, xmlSecSize* maxMaterialSize) {
    xmlSecSize blockSize;
    xmlSecSize overhead;
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(maxMaterialSize != NULL, -1);

    ret = xmlSecNssKeyTransportGetBlockSize(ctx, &blockSize);
    if(ret < 0) {
        return(ret);
    }

    if(ctx->cipher == CKM_RSA_PKCS) {
        /* PKCS#1 v1.5 (EME-PKCS1-v1_5): 0x00 || 0x02 || PS (>= 8 bytes) || 0x00 */
        overhead = 11;
    } else
#ifndef XMLSEC_NO_RSA_OAEP
    if(ctx->cipher == CKM_RSA_PKCS_OAEP) {
        xmlSecSize hashLen;

        if(ctx->oaepHashAlg == 0) {
            /* the digest algorithm has not been set; fall back to the
             * modulus size so that xmlSecNssKeyTransportSetOaepParams
             * reports the specific error */
            (*maxMaterialSize) = blockSize;
            return(0);
        }

        hashLen = xmlSecNssKeyTransportOaepHashLen(ctx->oaepHashAlg);
        if(hashLen == 0) {
            xmlSecInternalError2("xmlSecNssKeyTransportOaepHashLen", NULL,
                "hashAlg=0x%08x", (unsigned int)ctx->oaepHashAlg);
            return(-1);
        }
        /* EME-OAEP: 0x00 || lHash (hashLen) || seed (hashLen) || ... || 0x01 */
        overhead = 2 + 2*hashLen;
    } else
#endif /* XMLSEC_NO_RSA_OAEP */
    {
        xmlSecInternalError2("unsupported keywrap cipher", NULL,
            "cipher=0x%08x", (unsigned int)ctx->cipher);
        return(-1);
    }

    if(blockSize <= overhead) {
        xmlSecInternalError3("key too small for the keywrap cipher", NULL,
            "blockSize=" XMLSEC_SIZE_FMT ", overhead=" XMLSEC_SIZE_FMT,
            blockSize, overhead);
        return(-1);
    }

    (*maxMaterialSize) = blockSize - overhead;

    /* done */
    return(0);
}

static int
xmlSecNssKeyTransportCtxInit(xmlSecNssKeyTransportCtxPtr ctx, xmlSecBufferPtr in, xmlSecBufferPtr out,
                             int encrypt, xmlSecTransformCtxPtr transformCtx) {
    xmlSecSize blockSize;
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->cipher != CKM_INVALID_MECHANISM, -1);
    xmlSecAssert2((ctx->pubkey != NULL && encrypt) || (ctx->prikey != NULL && !encrypt), -1);
    xmlSecAssert2(ctx->keyId != NULL, -1);
    xmlSecAssert2(ctx->material == NULL, -1);
    xmlSecAssert2(in != NULL, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ret = xmlSecNssKeyTransportGetBlockSize(ctx, &blockSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssKeyTransportGetBlockSize", NULL);
        return(-1);
    }

    /* the encoded key blob is exactly the modulus size: reject the input
     * that cannot possibly fit before buffering it (matches the OpenSSL
     * backend behavior, see src/openssl/kt_rsa.c) */
    if(xmlSecBufferGetSize(in) > blockSize) {
        xmlSecInvalidSizeMoreThanError("Input data", xmlSecBufferGetSize(in), blockSize, NULL);
        return(-1);
    }

    ctx->material = xmlSecBufferCreate(blockSize);
    if(ctx->material == NULL) {
        xmlSecInternalError2("xmlSecBufferCreate", NULL,
            "size=" XMLSEC_SIZE_FMT, blockSize);
        return(-1);
    }
    xmlSecBufferMakeSecure(ctx->material);

    /* read raw key material into context */
    if(xmlSecBufferSetData(ctx->material, xmlSecBufferGetData(in), xmlSecBufferGetSize(in)) < 0) {
        xmlSecInternalError2("xmlSecBufferSetData", NULL,
            "size=" XMLSEC_SIZE_FMT, xmlSecBufferGetSize(in));
        return(-1);
    }

    if(xmlSecBufferRemoveHead(in, xmlSecBufferGetSize(in)) < 0) {
        xmlSecInternalError2("xmlSecBufferRemoveHead", NULL,
            "size=" XMLSEC_SIZE_FMT, xmlSecBufferGetSize(in));
        return(-1);
    }

    return(0);
}

static int
xmlSecNssKeyTransportCtxUpdate(xmlSecNssKeyTransportCtxPtr ctx, xmlSecBufferPtr in, xmlSecBufferPtr out,
                               int encrypt, xmlSecTransformCtxPtr transformCtx) {
    xmlSecSize blockSize;
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->cipher != CKM_INVALID_MECHANISM, -1);
    xmlSecAssert2((ctx->pubkey != NULL && encrypt) || (ctx->prikey != NULL && !encrypt), -1);
    xmlSecAssert2(ctx->keyId != NULL, -1);
    xmlSecAssert2(ctx->material != NULL, -1);
    xmlSecAssert2(in != NULL, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    /* the encoded key blob is exactly the modulus size: never let the
     * accumulated material grow past it (see xmlSecNssKeyTransportCtxInit) */
    ret = xmlSecNssKeyTransportGetBlockSize(ctx, &blockSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssKeyTransportGetBlockSize", NULL);
        return(-1);
    }
    if((xmlSecBufferGetSize(ctx->material) + xmlSecBufferGetSize(in)) > blockSize) {
        xmlSecInvalidSizeMoreThanError("Accumulated input data",
            (xmlSecBufferGetSize(ctx->material) + xmlSecBufferGetSize(in)), blockSize, NULL);
        return(-1);
    }

    /* read raw key material and append into context */
    if(xmlSecBufferAppend(ctx->material, xmlSecBufferGetData(in), xmlSecBufferGetSize(in)) < 0) {
        xmlSecInternalError2("xmlSecBufferAppend", NULL,
            "size=" XMLSEC_SIZE_FMT, xmlSecBufferGetSize(in));
        return(-1);
    }

    if(xmlSecBufferRemoveHead(in, xmlSecBufferGetSize(in)) < 0) {
        xmlSecInternalError2("xmlSecBufferRemoveHead", NULL,
            "size=" XMLSEC_SIZE_FMT, xmlSecBufferGetSize(in));
        return(-1);
    }
    return(0);
}

#ifndef XMLSEC_NO_RSA_OAEP
static int
xmlSecNssKeyTransportSetOaepParams(xmlSecNssKeyTransportCtxPtr ctx, CK_RSA_PKCS_OAEP_PARAMS* oaepParams) {
    xmlSecSize size;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(oaepParams != NULL, -1);

    /* the digest algorithm must have been set either by
     * xmlSecNssRsaOaepNodeRead or by the defaults in
     * xmlSecNssKeyTransportInitialize; a zero value means the default SHA-1
     * digest is disabled and no explicit digest was specified */
    if(ctx->oaepHashAlg == 0) {
        xmlSecOtherError(XMLSEC_ERRORS_R_DISABLED, NULL,
            "OAEP digest algorithm is not set and the default SHA1 digest is disabled");
        return(-1);
    }

    /* the same applies to the MGF1 digest algorithm; the two fields are set
     * together today, but a zeroed MGF must not be passed to NSS */
    if(ctx->oaepMgf == 0) {
        xmlSecOtherError(XMLSEC_ERRORS_R_DISABLED, NULL,
            "OAEP mgf1 digest algorithm is not set and the default SHA1 digest is disabled");
        return(-1);
    }

    oaepParams->hashAlg = ctx->oaepHashAlg;
    oaepParams->mgf     = ctx->oaepMgf;
    oaepParams->source  = CKZ_DATA_SPECIFIED;

    /* NSS (softoken) rejects a zero-length label passed with a non-NULL
     * pSourceData, and xmlSecBufferGetData() returns the allocated
     * pointer of a buffer that was ever grown, so normalize the empty
     * label to pSourceData == NULL */
    size = xmlSecBufferGetSize(&(ctx->oaepParams));
    oaepParams->pSourceData = (size > 0)? xmlSecBufferGetData(&(ctx->oaepParams)) : NULL;
    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(size, oaepParams->ulSourceDataLen, return(-1), NULL);
    return(0);
}
#endif /* XMLSEC_NO_RSA_OAEP */

static PK11SymKey*
xmlSecNssKeyTransportLoadSymKeyUsingPublicKeySlot(
    xmlSecNssKeyTransportCtxPtr ctx,
    SECItem* oriskv,
    PK11SlotInfo** outSlot
) {
    PK11SlotInfo* slot = NULL;
    PK11SymKey* symKey = NULL;

    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(ctx->pubkey != NULL, NULL);
    xmlSecAssert2(oriskv != NULL, NULL);

    if(ctx->pubkey->pkcs11Slot == NULL) {
        slot = PK11_GetBestSlot(ctx->cipher, NULL);
        if(slot == NULL) {
            xmlSecNssError("PK11_GetBestSlot", NULL);
            return(NULL);
        }
    }

    /* the symKey is only a raw-value carrier for the wrap: the actual wrap
     * mechanism is passed separately to PK11_PubWrapSymKey* below, so import
     * the key as a generic secret key (mirroring the unwrap side) instead of
     * the wrap mechanism itself; importing CKM_RSA_PKCS would create a
     * CKK_RSA-typed secret-key object that a strict PKCS#11 token may reject
     * (CKM_RSA_PKCS_OAEP would fall back to CKK_GENERIC_SECRET anyway, so
     * the generic import keeps both mechanisms uniform) */
    symKey = PK11_ImportSymKey(
        ctx->pubkey->pkcs11Slot != NULL ? ctx->pubkey->pkcs11Slot : slot,
        CKM_GENERIC_SECRET_KEY_GEN,
        PK11_OriginUnwrap,
        CKA_WRAP,
        oriskv,
        NULL);
    if(symKey == NULL) {
        xmlSecNssError("PK11_ImportSymKey", NULL);
        if(slot != NULL) {
            PK11_FreeSlot(slot);
        }
        return(NULL);
    }

    /* success: the caller takes ownership of the slot the symmetric key was
     * created in. There is no need to import the public key into this slot:
     * PK11_PubWrapSymKey/PK11_PubWrapSymKeyWithMechanism take the public key
     * directly and re-import it into the wrap slot internally. */
    (*outSlot) = slot;
    return(symKey);
}

static int
xmlSecNssKeyTransportCtxFinal(
    xmlSecNssKeyTransportCtxPtr ctx,
    xmlSecBufferPtr in,
    xmlSecBufferPtr out,
    int encrypt,
    xmlSecTransformCtxPtr transformCtx
) {
    PK11SymKey* symKey = NULL;
    PK11SlotInfo* slot = NULL;
    SECItem oriskv = { siBuffer, NULL, 0 };
    xmlSecSize blockSize, materialSize, resultSize;
    unsigned int resultLen;
    xmlSecBufferPtr result = NULL;
    SECStatus rv;
    int ret;
    int res = -1;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->cipher != CKM_INVALID_MECHANISM, -1);
    xmlSecAssert2((ctx->pubkey != NULL && encrypt) || (ctx->prikey != NULL && !encrypt), -1);
    xmlSecAssert2(ctx->keyId != NULL, -1);
    xmlSecAssert2(ctx->material != NULL, -1);
    xmlSecAssert2(in != NULL, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    /* the encoded key blob is exactly the modulus size: never let the
     * accumulated material grow past it (see xmlSecNssKeyTransportCtxInit) */
    ret = xmlSecNssKeyTransportGetBlockSize(ctx, &blockSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssKeyTransportGetBlockSize", NULL);
        return(-1);
    }
    if((xmlSecBufferGetSize(ctx->material) + xmlSecBufferGetSize(in)) > blockSize) {
        xmlSecInvalidSizeMoreThanError("Accumulated input data",
            (xmlSecBufferGetSize(ctx->material) + xmlSecBufferGetSize(in)), blockSize, NULL);
        return(-1);
    }

    /* read raw key material and append into context */
    if(xmlSecBufferAppend(ctx->material, xmlSecBufferGetData(in), xmlSecBufferGetSize(in)) < 0) {
        xmlSecInternalError2("xmlSecBufferAppend", NULL,
            "size=" XMLSEC_SIZE_FMT, xmlSecBufferGetSize(in));
        return(-1);
    }
    materialSize = xmlSecBufferGetSize(ctx->material);

    if(xmlSecBufferRemoveHead(in, xmlSecBufferGetSize(in)) < 0) {
        xmlSecInternalError2("xmlSecBufferRemoveHead", NULL,
            "size=" XMLSEC_SIZE_FMT, xmlSecBufferGetSize(in));
        return(-1);
    }

    /* Now we get all of the key material */
    /* from now on we will wrap or unwrap the key */
    if(encrypt == 0) {
        /* a valid ciphertext is exactly the modulus size; empty and short
         * encodings are rejected through the unified decrypt error channel
         * (NSS would zero-pad short inputs and unwrap them as the same RSA
         * integer, making the ciphertext malleable; the OpenSSL backend
         * enforces the exact size too, see src/openssl/kt_rsa.c) */
        if(materialSize != blockSize) {
            xmlSecInvalidSizeError("Encrypted input data", materialSize, blockSize, NULL);
            return(-1);
        }
    } else if(materialSize == 0) {
        /* empty key material is never a valid key to wrap */
        xmlSecInvalidZeroKeyDataSizeError(NULL);
        return(-1);
    } else {
        /* the encoded key blob is at most the modulus size minus the cipher
         * padding overhead, so reject the material that cannot possibly fit
         * before the wrap is attempted (matches the OpenSSL backend
         * behavior, see src/openssl/kt_rsa.c) */
        xmlSecSize maxMaterialSize;

        ret = xmlSecNssKeyTransportGetMaxMaterialSize(ctx, &maxMaterialSize);
        if(ret < 0) {
            return(-1);
        }
        if(materialSize > maxMaterialSize) {
            xmlSecInvalidSizeMoreThanError("Input data", materialSize, maxMaterialSize, NULL);
            return(-1);
        }
    }

    result = xmlSecBufferCreate(blockSize);
    if(result == NULL) {
        xmlSecInternalError("xmlSecBufferCreate", NULL);
        return(-1);
    }
    xmlSecBufferMakeSecure(result);

    resultSize = xmlSecBufferGetMaxSize(result);
    XMLSEC_SAFE_CAST_SIZE_TO_UINT(resultSize, resultLen, goto done, NULL);

    oriskv.type = siBuffer;
    oriskv.data = xmlSecBufferGetData(ctx->material);
    XMLSEC_SAFE_CAST_SIZE_TO_UINT(materialSize, oriskv.len, goto done, NULL);

    if(encrypt != 0) {
        SECItem wrpskv = { siBuffer, NULL, 0 };

        /* Create template symmetric key from material */
        symKey = xmlSecNssKeyTransportLoadSymKeyUsingPublicKeySlot(ctx, &oriskv, &slot);
        if (symKey == NULL) {
            xmlSecInternalError("xmlSecNssKeyTransportLoadSymKeyUsingPublicKeySlot", NULL);
            goto done;
        }

        wrpskv.type = siBuffer;
        wrpskv.data = xmlSecBufferGetData(result);
        wrpskv.len  = resultLen;

        if(ctx->cipher == CKM_RSA_PKCS) {
            rv = PK11_PubWrapSymKey(CKM_RSA_PKCS, ctx->pubkey, symKey, &wrpskv);
            if (rv != SECSuccess) {
                xmlSecNssError("PK11_PubWrapSymKey", NULL);
                goto done;
            }
        } else

#ifndef XMLSEC_NO_RSA_OAEP
        if(ctx->cipher == CKM_RSA_PKCS_OAEP) {
            CK_RSA_PKCS_OAEP_PARAMS oaep_params;
            SECItem param = {siBuffer, (unsigned char*)&oaep_params, sizeof(oaep_params)};

            ret = xmlSecNssKeyTransportSetOaepParams(ctx, &oaep_params);
            if (ret < 0) {
                xmlSecInternalError("xmlSecNssKeyTransportSetOaepParams", NULL);
                goto done;
            }
            rv = PK11_PubWrapSymKeyWithMechanism(ctx->pubkey, CKM_RSA_PKCS_OAEP, &param, symKey, &wrpskv);
            if (rv != SECSuccess) {
                xmlSecNssError("PK11_PubWrapSymKeyWithMechanism", NULL);
                goto done;
            }
        } else
#endif /* XMLSEC_NO_RSA_OAEP */
        {
            xmlSecInvalidTypeError("Invalid keywrap algorithm", NULL);
            goto done;
        }

        if(xmlSecBufferSetSize(result, wrpskv.len) < 0) {
            xmlSecInternalError2("xmlSecBufferSetSize", NULL,
                "size=%u", wrpskv.len);
            goto done;
        }
    } else {
        SECItem* keyItem;

        /* pay attention to mechanism */
        if(ctx->cipher == CKM_RSA_PKCS) {
            /* For CKM_RSA_PKCS, NSS softoken applies implicit rejection
             * (a Bleichenbacher countermeasure): RSA_DecryptBlock always reports
             * success and, for invalid PKCS#1 v1.5 padding, returns a
             * deterministic synthetic plaintext instead of failing. A corrupted
             * or tampered ciphertext of exactly the modulus size therefore
             * "unwraps" successfully and the synthetic key is returned as the
             * recovered session key. NSS offers no parameter to disable this
             * (the OpenSSL backend sets OSSL_PKEY_PARAM_IMPLICIT_REJECTION so
             * that bad padding fails loudly). The OAEP path below is unaffected:
             * NSS RSA_DecryptOAEP uses explicit rejection and fails on bad
             * padding. A successful decrypt therefore does not guarantee that
             * the ciphertext carried valid padding; callers are expected to
             * validate the recovered key or the decrypted output downstream
             * (the same expectation NSS documents for RSA_DecryptBlock). */
            /* target is the mechanism of the unwrapped symmetric key, which is
             * unknown here, so pass CKM_GENERIC_SECRET_KEY_GEN */
            symKey = PK11_PubUnwrapSymKey(ctx->prikey, &oriskv, CKM_GENERIC_SECRET_KEY_GEN, CKA_UNWRAP, 0);
            if(symKey == NULL) {
                xmlSecNssError("PK11_PubUnwrapSymKey", NULL);
                goto done;
            }
        } else

#ifndef XMLSEC_NO_RSA_OAEP
        if(ctx->cipher == CKM_RSA_PKCS_OAEP) {
            CK_RSA_PKCS_OAEP_PARAMS oaep_params;
            SECItem param = {siBuffer, (unsigned char*)&oaep_params, sizeof(oaep_params)};

            ret = xmlSecNssKeyTransportSetOaepParams(ctx, &oaep_params);
            if (ret < 0) {
                xmlSecInternalError("xmlSecNssKeyTransportSetOaepParams", NULL);
                goto done;
            }

            /* target is the mechanism of the unwrapped symmetric key, which is
             * unknown here, so pass CKM_GENERIC_SECRET_KEY_GEN */
            symKey = PK11_PubUnwrapSymKeyWithMechanism(ctx->prikey, CKM_RSA_PKCS_OAEP, &param, &oriskv, CKM_GENERIC_SECRET_KEY_GEN, CKA_UNWRAP, 0);
            if(symKey == NULL) {
                xmlSecNssError("PK11_PubUnwrapSymKeyWithMechanism", NULL);
                goto done;
            }
        } else
#endif /* XMLSEC_NO_RSA_OAEP */
        {
            xmlSecInvalidTypeError("Invalid keywrap algorithm", NULL);
            goto done;
        }

        /* Extract raw data from symmetric key */
        if(PK11_ExtractKeyValue(symKey) != SECSuccess) {
            xmlSecNssError("PK11_ExtractKeyValue", NULL);
            goto done;
        }

        keyItem = PK11_GetKeyData(symKey);
        if(keyItem == NULL) {
            xmlSecNssError("PK11_GetKeyData", NULL);
            goto done;
        }

        if((keyItem->len == 0) || (keyItem->data == NULL)) {
            /* empty key material is never a valid key to unwrap; this mirrors
             * the encrypt-side check above. A ciphertext with valid padding
             * can encode zero-length plaintext (possible for both PKCS#1 v1.5
             * and OAEP), so reject it explicitly here. */
            xmlSecInvalidZeroKeyDataSizeError(NULL);
            goto done;
        }

        if(xmlSecBufferSetData(result, keyItem->data, keyItem->len) < 0) {
            xmlSecInternalError2("xmlSecBufferSetData", NULL,
                "size=%u", keyItem->len);
            goto done;
        }
    }

    /* Write output */
    if(xmlSecBufferAppend(out, xmlSecBufferGetData(result), xmlSecBufferGetSize(result)) < 0) {
        xmlSecInternalError2("xmlSecBufferAppend", NULL,
            "size=" XMLSEC_SIZE_FMT, xmlSecBufferGetSize(result));
        goto done;
    }
    if(encrypt == 0) {
        /* decrypted buffer contains key */
        xmlSecBufferMakeSecure(out);
    }

    /* success */
    res = 0;

done:
    /* cleanup */
    if(slot != NULL) {
        PK11_FreeSlot(slot);
    }
    if(result != NULL) {
        xmlSecBufferDestroy(result);
    }
    if(symKey != NULL) {
        PK11_FreeSymKey(symKey);
    }
    return(res);
}

static int
xmlSecNssKeyTransportExecute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr transformCtx) {
    xmlSecNssKeyTransportCtxPtr context = NULL;
    xmlSecBufferPtr  inBuf, outBuf;
    int operation;
    int rtv;

    xmlSecAssert2(xmlSecNssKeyTransportCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssKeyTransportSize), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationEncrypt) || (transform->operation == xmlSecTransformOperationDecrypt), -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    context = xmlSecNssKeyTransportGetCtx(transform);
    if(context == NULL) {
        xmlSecInternalError("xmlSecNssKeyTransportGetCtx",
                            xmlSecTransformGetName(transform));
        return(-1);
    }

    inBuf = &(transform->inBuf);
    outBuf = &(transform->outBuf);

    if(transform->status == xmlSecTransformStatusNone) {
        transform->status = xmlSecTransformStatusWorking;
    }

    operation = (transform->operation == xmlSecTransformOperationEncrypt) ? 1 : 0;
    if(transform->status == xmlSecTransformStatusWorking) {
        if(context->material == NULL) {
            rtv = xmlSecNssKeyTransportCtxInit(context, inBuf, outBuf, operation, transformCtx);
            if(rtv < 0) {
                xmlSecInternalError("xmlSecNssKeyTransportCtxInit",
                        xmlSecTransformGetName(transform));
                return(-1);
            }
        }
        xmlSecAssert2(context->material != NULL, -1);

        rtv = xmlSecNssKeyTransportCtxUpdate(context, inBuf, outBuf, operation, transformCtx);
        if(rtv < 0) {
            xmlSecInternalError("xmlSecNssKeyTransportCtxUpdate",
                    xmlSecTransformGetName(transform));
            return(-1);
        }

        if(last) {
            rtv = xmlSecNssKeyTransportCtxFinal(context, inBuf, outBuf, operation, transformCtx);
            if(rtv < 0) {
                xmlSecInternalError("xmlSecNssKeyTransportCtxFinal",
                        xmlSecTransformGetName(transform));
                return(-1);
            }
            transform->status = xmlSecTransformStatusFinished;
        }
    } else if(transform->status == xmlSecTransformStatusFinished) {
        if(xmlSecBufferGetSize(inBuf) != 0) {
            xmlSecInvalidTransformStatusError2(transform,
                    "More data available in the input buffer");
            return(-1);
        }
    } else {
        xmlSecInvalidTransformStatusError(transform);
        return(-1);
    }

    return(0);
}


#ifndef XMLSEC_NO_RSA_PKCS15

static xmlSecTransformKlass xmlSecNssRsaPkcs1Klass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecNssKeyTransportSize,                  /* xmlSecSize objSize */

    xmlSecNameRsaPkcs1,                         /* const xmlChar* name; */
    xmlSecHrefRsaPkcs1,                         /* const xmlChar* href; */
    xmlSecTransformUsageEncryptionMethod,       /* xmlSecTransformUsage usage; */

    xmlSecNssKeyTransportInitialize,            /* xmlSecTransformInitializeMethod initialize; */
    xmlSecNssKeyTransportFinalize,              /* xmlSecTransformFinalizeMethod finalize; */
    NULL,                                       /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    xmlSecNssKeyTransportSetKeyReq,             /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    xmlSecNssKeyTransportSetKey,                /* xmlSecTransformSetKeyMethod setKey; */
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecNssKeyTransportExecute,               /* xmlSecTransformExecuteMethod execute; */

    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief The RSA-PKCS1 key transport transform klass.
 * @return RSA-PKCS1 key transport transform klass.
 */
xmlSecTransformId
xmlSecNssTransformRsaPkcs1GetKlass(void) {
    return(&xmlSecNssRsaPkcs1Klass);
}
#endif /* XMLSEC_NO_RSA_PKCS15 */

#ifndef XMLSEC_NO_RSA_OAEP

static int xmlSecNssRsaOaepNodeRead             (xmlSecTransformPtr transform,
                                                xmlNodePtr node,
                                                xmlSecTransformCtxPtr transformCtx);

static xmlSecTransformKlass xmlSecNssRsaOaepKlass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecNssKeyTransportSize,                  /* xmlSecSize objSize */

    xmlSecNameRsaOaep,                          /* const xmlChar* name; */
    xmlSecHrefRsaOaep,                          /* const xmlChar* href; */
    xmlSecTransformUsageEncryptionMethod,       /* xmlSecTransformUsage usage; */

    xmlSecNssKeyTransportInitialize,            /* xmlSecTransformInitializeMethod initialize; */
    xmlSecNssKeyTransportFinalize,              /* xmlSecTransformFinalizeMethod finalize; */
    xmlSecNssRsaOaepNodeRead,                   /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    xmlSecNssKeyTransportSetKeyReq,             /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    xmlSecNssKeyTransportSetKey,                /* xmlSecTransformSetKeyMethod setKey; */
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecNssKeyTransportExecute,               /* xmlSecTransformExecuteMethod execute; */

    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief RSA-OAEP key transport klass for XMLEnc 1.0.
 * @details The RSA-OAEP key transport transform klass (XMLEnc 1.0).
 * @return RSA-OAEP key transport transform klass.
 */
xmlSecTransformId
xmlSecNssTransformRsaOaepGetKlass(void) {
    return(&xmlSecNssRsaOaepKlass);
}

static xmlSecTransformKlass xmlSecNssRsaOaepEnc11Klass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecNssKeyTransportSize,                  /* xmlSecSize objSize */

    xmlSecNameRsaOaepEnc11,                     /* const xmlChar* name; */
    xmlSecHrefRsaOaepEnc11,                     /* const xmlChar* href; */
    xmlSecTransformUsageEncryptionMethod,       /* xmlSecTransformUsage usage; */

    xmlSecNssKeyTransportInitialize,            /* xmlSecTransformInitializeMethod initialize; */
    xmlSecNssKeyTransportFinalize,              /* xmlSecTransformFinalizeMethod finalize; */
    xmlSecNssRsaOaepNodeRead,                   /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    xmlSecNssKeyTransportSetKeyReq,             /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    xmlSecNssKeyTransportSetKey,                /* xmlSecTransformSetKeyMethod setKey; */
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecNssKeyTransportExecute,               /* xmlSecTransformExecuteMethod execute; */

    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief RSA-OAEP key transport klass for XMLEnc 1.1.
 * @details The RSA-OAEP key transport transform klass (XMLEnc 1.1).
 * @return RSA-OAEP key transport transform klass.
 */
xmlSecTransformId
xmlSecNssTransformRsaOaepEnc11GetKlass(void) {
    return(&xmlSecNssRsaOaepEnc11Klass);
}

static int
xmlSecNssRsaOaepNodeRead(xmlSecTransformPtr transform, xmlNodePtr node,
                         xmlSecTransformCtxPtr transformCtx XMLSEC_ATTRIBUTE_UNUSED) {
    xmlSecNssKeyTransportCtxPtr ctx;
    xmlSecTransformRsaOaepParams oaepParams;
    int ret;

    xmlSecAssert2(xmlSecNssKeyTransportCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssKeyTransportSize), -1);
    xmlSecAssert2(node != NULL, -1);
    XMLSEC_UNREFERENCED(transformCtx);

    ctx = xmlSecNssKeyTransportGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(xmlSecBufferGetSize(&(ctx->oaepParams)) == 0, -1);

    ret = xmlSecTransformRsaOaepParamsInitialize(&oaepParams);
    if (ret < 0) {
        xmlSecInternalError("xmlSecTransformRsaOaepParamsInitialize",
            xmlSecTransformGetName(transform));
        return(-1);
    }

    ret = xmlSecTransformRsaOaepParamsRead(&oaepParams, node);
    if (ret < 0) {
        xmlSecInternalError("xmlSecTransformRsaOaepParamsRead",
            xmlSecTransformGetName(transform));
        xmlSecTransformRsaOaepParamsFinalize(&oaepParams);
        return(-1);
    }

    /* digest algorithm. Note: MD5 and RIPEMD160 are intentionally not
     * mapped: the NSS softoken only accepts the SHA-1/224/256/384/512
     * digests for OAEP, so any other mapping would be rejected at runtime
     * anyway. The SHA-3 digests below are an exception to that rule:
     * the softoken also rejects them for OAEP (verified against NSS 3.120),
     * yet they are still mapped because the wrap/unwrap operations below
     * go through the PK11 layer and the token that executes them is selected
     * by NSS based on the mechanism, so a non-softoken token (e.g. a hardware
     * PKCS#11 module) whose OAEP implementation does support SHA-3
     * will handle such a request; with the softoken the operation is
     * simply rejected with an NSS crypto error (it fails closed, with
     * no silent fallback to another digest) */
    if (oaepParams.digestAlgorithm == NULL) {
#ifndef XMLSEC_NO_SHA1
        ctx->oaepHashAlg = CKM_SHA_1;
#else  /* XMLSEC_NO_SHA1 */
        xmlSecOtherError(XMLSEC_ERRORS_R_DISABLED, NULL, "No OAEP digest algorithm is specified and the default SHA1 digest is disabled");
        xmlSecTransformRsaOaepParamsFinalize(&oaepParams);
        return(-1);
#endif /* XMLSEC_NO_SHA1 */
    } else

#ifndef XMLSEC_NO_SHA1
    if (xmlStrcmp(oaepParams.digestAlgorithm, xmlSecHrefSha1) == 0) {
        ctx->oaepHashAlg = CKM_SHA_1;
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA224
    if (xmlStrcmp(oaepParams.digestAlgorithm, xmlSecHrefSha224) == 0) {
        ctx->oaepHashAlg = CKM_SHA224;
    } else
#endif /* XMLSEC_NO_SHA224 */

#ifndef XMLSEC_NO_SHA256
    if (xmlStrcmp(oaepParams.digestAlgorithm, xmlSecHrefSha256) == 0) {
        ctx->oaepHashAlg = CKM_SHA256;
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if (xmlStrcmp(oaepParams.digestAlgorithm, xmlSecHrefSha384) == 0) {
        ctx->oaepHashAlg = CKM_SHA384;
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if (xmlStrcmp(oaepParams.digestAlgorithm, xmlSecHrefSha512) == 0) {
        ctx->oaepHashAlg = CKM_SHA512;
    } else
#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA3
    if (xmlStrcmp(oaepParams.digestAlgorithm, xmlSecHrefSha3_224) == 0) {
        ctx->oaepHashAlg = CKM_SHA3_224;
    } else
    if (xmlStrcmp(oaepParams.digestAlgorithm, xmlSecHrefSha3_256) == 0) {
        ctx->oaepHashAlg = CKM_SHA3_256;
    } else
    if (xmlStrcmp(oaepParams.digestAlgorithm, xmlSecHrefSha3_384) == 0) {
        ctx->oaepHashAlg = CKM_SHA3_384;
    } else
    if (xmlStrcmp(oaepParams.digestAlgorithm, xmlSecHrefSha3_512) == 0) {
        ctx->oaepHashAlg = CKM_SHA3_512;
    } else
#endif /* XMLSEC_NO_SHA3 */
    {
        xmlSecInvalidTransformError2(transform,
            "digest algorithm=\"%s\" is not supported for rsa/oaep",
            xmlSecErrorsSafeString(oaepParams.digestAlgorithm));
        xmlSecTransformRsaOaepParamsFinalize(&oaepParams);
        return(-1);
    }

    /* mgf1 algorithm */
    if (oaepParams.mgf1DigestAlgorithm == NULL) {
#ifndef XMLSEC_NO_SHA1
        ctx->oaepMgf = CKG_MGF1_SHA1;
#else  /* XMLSEC_NO_SHA1 */
        xmlSecOtherError(XMLSEC_ERRORS_R_DISABLED, NULL, "No OAEP mgf1 digest algorithm is specified and the default SHA1 digest is disabled");
        xmlSecTransformRsaOaepParamsFinalize(&oaepParams);
        return(-1);
#endif /* XMLSEC_NO_SHA1 */
    } else
#ifndef XMLSEC_NO_SHA1
    if (xmlStrcmp(oaepParams.mgf1DigestAlgorithm, xmlSecHrefMgf1Sha1) == 0) {
        ctx->oaepMgf = CKG_MGF1_SHA1;
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA224
    if (xmlStrcmp(oaepParams.mgf1DigestAlgorithm, xmlSecHrefMgf1Sha224) == 0) {
        ctx->oaepMgf = CKG_MGF1_SHA224;
    } else
#endif /* XMLSEC_NO_SHA224 */

#ifndef XMLSEC_NO_SHA256
    if (xmlStrcmp(oaepParams.mgf1DigestAlgorithm, xmlSecHrefMgf1Sha256) == 0) {
        ctx->oaepMgf = CKG_MGF1_SHA256;
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if (xmlStrcmp(oaepParams.mgf1DigestAlgorithm, xmlSecHrefMgf1Sha384) == 0) {
        ctx->oaepMgf = CKG_MGF1_SHA384;
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if (xmlStrcmp(oaepParams.mgf1DigestAlgorithm, xmlSecHrefMgf1Sha512) == 0) {
        ctx->oaepMgf = CKG_MGF1_SHA512;
    } else
#endif /* XMLSEC_NO_SHA512 */
    {
        xmlSecInvalidTransformError2(transform,
            "mgf1 digest algorithm=\"%s\" is not supported for rsa/oaep",
            xmlSecErrorsSafeString(oaepParams.mgf1DigestAlgorithm));
        xmlSecTransformRsaOaepParamsFinalize(&oaepParams);
        return(-1);
    }

    /* put oaep params buffer into ctx */
    xmlSecBufferSwap(&(oaepParams.oaepParams), &(ctx->oaepParams));

    /* cleanup */
    xmlSecTransformRsaOaepParamsFinalize(&oaepParams);
    return(0);
}
#endif /* XMLSEC_NO_RSA_OAEP */

#else /* XMLSEC_NO_RSA */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* XMLSEC_NO_RSA */
