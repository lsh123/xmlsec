/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_nss_crypto
 * @brief Key agreement transforms implementation for NSS.
 */
#include "globals.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <pk11pub.h>
#include <keyhi.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>
#include <xmlsec/errors.h>
#include <xmlsec/xmltree.h>

#include <xmlsec/private/keys.h>
#include <xmlsec/private/transforms.h>
#include <xmlsec/private/transforms_ctx.h>
#include <xmlsec/private/keydata.h>

#include <xmlsec/nss/crypto.h>

#include <xmlsec/nss/pkikeys.h>

#include "../cast_helpers.h"
#include "../keysdata_helpers.h"
#include "../transform_helpers.h"

#if !defined(XMLSEC_NO_EC) || !defined(XMLSEC_NO_XDH)


/*
 * NSS uses CKM_ECDH1_DERIVE (0x00001050) for key agreement on all elliptic-curve
 * types, including Montgomery-curve keys (X25519). This matches the PKCS#11
 * v3.0 design: Montgomery-curve key agreement (X25519/X448) uses the generic
 * CKM_ECDH1_DERIVE mechanism with CKK_EC_MONTGOMERY keys, and the standard
 * defines no dedicated X25519/X448 key-agreement mechanism. (Note that the
 * value 0x00001044 is CKM_ECDSA_SHA256 in both the PKCS#11 and NSS pkcs11t.h
 * headers, so a mechanism at that numeric value would be unusable anyway.)
 */

/******************************************************************************
 *
 * Key Agreement context (ECDH and XDH)
 * - ECDH spec: https://www.w3.org/TR/xmlenc-core1/#sec-ECDH-ES
 * - XDH spec: https://www.w3.org/2021/04/xmldsig-more (X25519, RFC 7748)
 *
 *****************************************************************************/

typedef struct _xmlSecNssKeyAgreementCtx    xmlSecNssKeyAgreementCtx, *xmlSecNssKeyAgreementCtxPtr;
struct _xmlSecNssKeyAgreementCtx {
    xmlSecTransformKAM params;
    xmlSecSize expected_secret_len; /* 32 for X25519 */
};

/* Unified transform functions */
static int              xmlSecNssKeyAgreementInitialize         (xmlSecTransformPtr transform);
static void             xmlSecNssKeyAgreementFinalize           (xmlSecTransformPtr transform);
static int              xmlSecNssKeyAgreementSetKeyReq          (xmlSecTransformPtr transform,
                                                                  xmlSecKeyReqPtr keyReq);
static int              xmlSecNssKeyAgreementSetKey             (xmlSecTransformPtr transform,
                                                                  xmlSecKeyPtr key);
static int              xmlSecNssKeyAgreementNodeRead           (xmlSecTransformPtr transform,
                                                                  xmlNodePtr node,
                                                                  xmlSecTransformCtxPtr transformCtx);
static int              xmlSecNssKeyAgreementNodeWrite          (xmlSecTransformPtr transform,
                                                                  xmlNodePtr node,
                                                                  xmlSecTransformCtxPtr transformCtx);
static int              xmlSecNssKeyAgreementExecute            (xmlSecTransformPtr transform,
                                                                  int last,
                                                                  xmlSecTransformCtxPtr transformCtx);

/* Helper functions */
static int              xmlSecNssKeyAgreementGenerateSecret     (xmlSecNssKeyAgreementCtxPtr ctx,
                                                                  xmlSecTransformOperation operation,
                                                                  xmlSecTransformPtr transform,
                                                                  xmlSecKeyDataPtr kamKeyData,
                                                                  xmlSecBufferPtr secret);
/******************************************************************************
 *
 * Key Agreement unified context
 *
 *****************************************************************************/
XMLSEC_TRANSFORM_DECLARE(NssKeyAgreement, xmlSecNssKeyAgreementCtx)
#define xmlSecNssKeyAgreementSize XMLSEC_TRANSFORM_SIZE(NssKeyAgreement)

/******************************************************************************
 *
 * Unified transform lifecycle functions
 *
 *****************************************************************************/

static int
xmlSecNssKeyAgreementInitialize(xmlSecTransformPtr transform) {
    xmlSecNssKeyAgreementCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssKeyAgreementSize), -1);

    ctx = xmlSecNssKeyAgreementGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    /* initialize context */
    memset(ctx, 0, sizeof(xmlSecNssKeyAgreementCtx));

    /* set algorithm-specific parameters */
#ifndef XMLSEC_NO_EC
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformEcdhId)) {
        ctx->expected_secret_len = 0;  /* dynamic - depends on curve */
    } else
#endif /* XMLSEC_NO_EC */
#ifndef XMLSEC_NO_XDH
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformX25519Id)) {
        ctx->expected_secret_len = 32;
    } else
#endif /* XMLSEC_NO_XDH */
    {
        xmlSecInternalError("Unknown key agreement transform",
                            xmlSecTransformGetName(transform));
        xmlSecNssKeyAgreementFinalize(transform);
        return(-1);
    }

    ret = xmlSecTransformKAMInitialize(&(ctx->params));
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformKAMInitialize",
                            xmlSecTransformGetName(transform));
        xmlSecNssKeyAgreementFinalize(transform);
        return(-1);
    }

    /* done */
    return(0);
}

static void
xmlSecNssKeyAgreementFinalize(xmlSecTransformPtr transform) {
    xmlSecNssKeyAgreementCtxPtr ctx;

    xmlSecAssert(xmlSecTransformIsValid(transform));
    xmlSecAssert(xmlSecTransformCheckSize(transform, xmlSecNssKeyAgreementSize));

    ctx = xmlSecNssKeyAgreementGetCtx(transform);
    xmlSecAssert(ctx != NULL);

    xmlSecTransformKAMFinalize(&(ctx->params));
    memset(ctx, 0, sizeof(xmlSecNssKeyAgreementCtx));
}

static int
xmlSecNssKeyAgreementSetKeyReq(xmlSecTransformPtr transform, xmlSecKeyReqPtr keyReq) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssKeyAgreementSize), -1);
    xmlSecAssert2(keyReq != NULL, -1);

    keyReq->keyType  = xmlSecKeyDataTypePrivate;
    keyReq->keyUsage = xmlSecKeyUsageKeyAgreement;
#ifndef XMLSEC_NO_EC
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformEcdhId)) {
        keyReq->keyId = xmlSecNssKeyDataEcId;
    } else
#endif /* XMLSEC_NO_EC */
#ifndef XMLSEC_NO_XDH
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformX25519Id)) {
        keyReq->keyId = xmlSecNssKeyDataXdhId;
    } else
#endif /* XMLSEC_NO_XDH */
    {
        xmlSecInternalError("Unknown key agreement transform",
                            xmlSecTransformGetName(transform));
        return(-1);
    }
    return(0);
}

static int
xmlSecNssKeyAgreementSetKey(xmlSecTransformPtr transform, xmlSecKeyPtr key) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssKeyAgreementSize), -1);
    xmlSecAssert2(key != NULL, -1);

    /* key agreement uses two keys from transformCtx->extraKeyData (KAM key data) */
    return(0);
}

static int
xmlSecNssKeyAgreementNodeRead(xmlSecTransformPtr transform, xmlNodePtr node, xmlSecTransformCtxPtr transformCtx) {
    xmlSecNssKeyAgreementCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssKeyAgreementSize), -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecNssKeyAgreementGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    ret = xmlSecTransformKAMRead(&(ctx->params), node, transform, transformCtx);
    if(ret < 0) {
        /*
         * no cleanup needed here: xmlSecTransformNodeRead() destroys the
         * transform when readNode fails, which triggers
         * xmlSecNssKeyAgreementFinalize() and, in turn,
         * xmlSecTransformKAMFinalize() to release the partially initialized
         * KAM parameters
         */
        xmlSecInternalError("xmlSecTransformKAMRead", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* done */
    return(0);
}

static int
xmlSecNssKeyAgreementNodeWrite(xmlSecTransformPtr transform, xmlNodePtr node, xmlSecTransformCtxPtr transformCtx) {
    xmlSecNssKeyAgreementCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssKeyAgreementSize), -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecNssKeyAgreementGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    ret = xmlSecTransformKAMWrite(&(ctx->params), node, transform, transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformKAMWrite", xmlSecTransformGetName(transform));
        return(-1);
    }

    return(0);
}

static int
xmlSecNssKeyAgreementExecute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr transformCtx) {
    xmlSecNssKeyAgreementCtxPtr ctx;
    xmlSecKeyDataPtr kamKeyData;
    xmlSecBufferPtr in, out;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssKeyAgreementSize), -1);
    xmlSecAssert2(((transform->operation == xmlSecTransformOperationEncrypt) ||
                   (transform->operation == xmlSecTransformOperationDecrypt)), -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    in = &(transform->inBuf);
    out = &(transform->outBuf);

    ctx = xmlSecNssKeyAgreementGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    if(transform->status == xmlSecTransformStatusNone) {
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

        /* Step 1: derive shared secret using NSS ECDH derive support */
        kamKeyData = xmlSecTransformCtxExtraKeyDataGet(transformCtx, xmlSecKeyDataKAMId);
        if(kamKeyData == NULL) {
            xmlSecInternalError("xmlSecTransformCtxExtraKeyDataGet", xmlSecTransformGetName(transform));
            xmlSecBufferFinalize(&secret);
            return(-1);
        }
        ret = xmlSecNssKeyAgreementGenerateSecret(ctx, transform->operation, transform, kamKeyData, &secret);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNssKeyAgreementGenerateSecret", xmlSecTransformGetName(transform));
            xmlSecBufferFinalize(&secret);
            return(-1);
        }

        /* Step 2: derive output key with KDF (ConcatKDF) */
        ret = xmlSecTransformKAMExecuteKdf(&(ctx->params), transform->operation, &secret, out,
            transform->expectedOutputSize, transformCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformKAMExecuteKdf", xmlSecTransformGetName(transform));
            xmlSecBufferFinalize(&secret);
            return(-1);
        }
        /* automatically cleansed on finalize */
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

/* Derive shared secret using NSS PK11_PubDeriveWithKDF with CKM_ECDH1_DERIVE.
 * XMLSec does not validate peer keys (EC on-curve / subgroup
 * membership, DH public key ranges, or X25519/X448 small-order
 * values); validation of key material is the responsibility of the
 * application or of NSS / the PKCS#11 token. Only the derived secret
 * length is checked below. */
static int
xmlSecNssKeyAgreementGenerateSecret(xmlSecNssKeyAgreementCtxPtr ctx,
                                     xmlSecTransformOperation operation,
                                     xmlSecTransformPtr transform,
                                     xmlSecKeyDataPtr kamKeyData,
                                     xmlSecBufferPtr secret) {
    xmlSecKeyDataKAM* kamData;
    xmlSecKeyDataPtr myKeyValue, otherKeyValue;
    SECKEYPrivateKey *myPrivKey = NULL;
    SECKEYPublicKey  *otherPubKey = NULL;
    PK11SymKey *symKey = NULL;
    SECItem *keyData = NULL;
    SECStatus rv;
    xmlSecSize secretSize;
    xmlSecSize expectedSecretLen;
    xmlSecKeyDataId expectedKeyId;
    unsigned int keyStrength;
    int ret;
    int res = -1;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(kamKeyData != NULL, -1);
    xmlSecAssert2(xmlSecKeyDataCheckId(kamKeyData, xmlSecKeyDataKAMId), -1);
    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(secret != NULL, -1);
    xmlSecAssert2(xmlSecBufferIsSecure(secret), -1); /* we expect secure buffer for the secret */

    kamData = (xmlSecKeyDataKAM*)kamKeyData;
    xmlSecAssert2(kamData != NULL, -1);
    xmlSecAssert2(kamData->keyOriginator != NULL, -1);
    xmlSecAssert2(kamData->keyRecipient != NULL, -1);

    /* determine which key is ours (has private key) based on operation */
    if(operation == xmlSecTransformOperationEncrypt) {
        /* originator side: our private key + recipient's public key */
        myKeyValue    = xmlSecKeyGetValue(kamData->keyOriginator);
        otherKeyValue = xmlSecKeyGetValue(kamData->keyRecipient);
    } else {
        /* recipient side: our private key + originator's public key */
        myKeyValue    = xmlSecKeyGetValue(kamData->keyRecipient);
        otherKeyValue = xmlSecKeyGetValue(kamData->keyOriginator);
    }

    if(myKeyValue == NULL) {
        xmlSecInternalError("xmlSecKeyGetValue(my key)", NULL);
        goto done;
    }
    if(otherKeyValue == NULL) {
        xmlSecInternalError("xmlSecKeyGetValue(other key)", NULL);
        goto done;
    }

    /* check that the KAM key data is compatible with the transform: the
     * Ecdh transform is for regular EC keys and the X25519 transform is for
     * Montgomery-curve (X25519) keys; without this check a key pair on a
     * curve different from the one the algorithm identifier declares
     * (e.g. a P-256 key pair with the X25519 transform) would be accepted,
     * since its 32-byte shared secret passes the length check below */
#ifndef XMLSEC_NO_EC
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformEcdhId)) {
        expectedKeyId = xmlSecNssKeyDataEcId;
    } else
#endif /* XMLSEC_NO_EC */
#ifndef XMLSEC_NO_XDH
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformX25519Id)) {
        expectedKeyId = xmlSecNssKeyDataXdhId;
    } else
#endif /* XMLSEC_NO_XDH */
    {
        xmlSecInternalError("Unknown key agreement transform",
                            xmlSecTransformGetName(transform));
        goto done;
    }

    if(!xmlSecKeyDataCheckId(myKeyValue, expectedKeyId)) {
        xmlSecInvalidTransformError2(transform,
            "key data \"%s\" is not compatible with this key agreement transform",
            xmlSecErrorsSafeString(xmlSecKeyDataGetName(myKeyValue)));
        goto done;
    }
    if(!xmlSecKeyDataCheckId(otherKeyValue, expectedKeyId)) {
        xmlSecInvalidTransformError2(transform,
            "peer key data \"%s\" is not compatible with this key agreement transform",
            xmlSecErrorsSafeString(xmlSecKeyDataGetName(otherKeyValue)));
        goto done;
    }

    /* get the NSS key handles (caller owns them; destroy on exit) */
    myPrivKey = xmlSecNssPKIKeyDataGetPrivKey(myKeyValue);
    if(myPrivKey == NULL) {
        xmlSecInternalError("xmlSecNssPKIKeyDataGetPrivKey", NULL);
        goto done;
    }

    otherPubKey = xmlSecNssPKIKeyDataGetPubKey(otherKeyValue);
    if(otherPubKey == NULL) {
        xmlSecInternalError("xmlSecNssPKIKeyDataGetPubKey", NULL);
        goto done;
    }

    /* determine the expected shared-secret length. X25519 always yields 32
     * bytes (set in Initialize); ECDH depends on the curve, so derive the
     * field size in bytes from the peer's public key (SECKEY_PublicKeyStrength
     * returns 0 for unknown curve OIDs, which keeps the check disabled). This
     * catches token providers that strip leading zero bytes from the X9.63
     * shared secret, which xmlenc-core1 forbids (fixed-width, left-padded). */
    expectedSecretLen = ctx->expected_secret_len;
    if(expectedSecretLen == 0) {
        keyStrength = SECKEY_PublicKeyStrength(otherPubKey);
        if(keyStrength > 0) {
            XMLSEC_SAFE_CAST_UINT_TO_SIZE(keyStrength, expectedSecretLen, goto done, NULL);
        }
    }

    /* Derive shared secret via PKCS#11 CKM_ECDH1_DERIVE; NSS routes this to the
     * correct ECDH operation for both regular EC and Montgomery-curve (X25519)
     * keys based on the key type, not the mechanism alone. Note: routing of
     * ecMontKey (X25519) keys through this path requires a recent NSS (added
     * after 3.102); on older NSS the X25519 key agreement fails at runtime. */
    symKey = PK11_PubDeriveWithKDF(
        myPrivKey, otherPubKey,
        PR_FALSE,       /* isSender: not relevant for ECDH-type */
        NULL,           /* randomA */
        NULL,           /* randomB */
        CKM_ECDH1_DERIVE, /* derive mechanism (also works for ecMontKey in NSS) */
        CKM_GENERIC_SECRET_KEY_GEN, /* target mechanism */
        CKA_DERIVE,     /* operation */
        0,              /* keySize: 0 = use mechanism default (curve-dependent for ECDH; 32 bytes for X25519) */
        CKD_NULL,       /* no PKCS#11-level KDF; ConcatKDF is applied above */
        NULL,           /* sharedData */
        NULL            /* wincx */
    );
    if(symKey == NULL) {
        xmlSecNssError("PK11_PubDeriveWithKDF(CKM_ECDH1_DERIVE)", NULL);
        goto done;
    }

    /* make the key extractable; if the key lives on a hardware token that
     * prohibits extraction, move it to the software slot first */
    rv = PK11_ExtractKeyValue(symKey);
    if(rv != SECSuccess) {
        PK11SlotInfo *internalSlot;
        PK11SymKey *movedKey;

        internalSlot = PK11_GetInternalSlot();
        if(internalSlot == NULL) {
            xmlSecNssError("PK11_GetInternalSlot", NULL);
            goto done;
        }
        /* PK11_MoveSymKey does not destroy the original key, so free it
         * explicitly on success; on failure symKey remains valid and is
         * freed in the done block */
        movedKey = PK11_MoveSymKey(internalSlot, CKA_DERIVE, 0, PR_FALSE, symKey);
        if(movedKey == NULL) {
            xmlSecNssError("PK11_MoveSymKey", NULL);
            PK11_FreeSlot(internalSlot);
            goto done;
        }
        PK11_FreeSlot(internalSlot);
        PK11_FreeSymKey(symKey);
        symKey = movedKey;

        rv = PK11_ExtractKeyValue(symKey);
    }
    if(rv != SECSuccess) {
        xmlSecNssError("PK11_ExtractKeyValue", NULL);
        goto done;
    }

    keyData = PK11_GetKeyData(symKey);
    if(keyData == NULL || keyData->data == NULL || keyData->len == 0) {
        xmlSecInternalError("PK11_GetKeyData", NULL);
        goto done;
    }

    /* validate secret length */
    XMLSEC_SAFE_CAST_UINT_TO_SIZE(keyData->len, secretSize, goto done, NULL);
    if((expectedSecretLen != 0) && (secretSize != expectedSecretLen)) {
        char expectedLenStr[32];

        ret = xmlStrPrintf(BAD_CAST expectedLenStr, sizeof(expectedLenStr), XMLSEC_SIZE_FMT, expectedSecretLen);
        if(ret < 0) {
            xmlSecInternalError("xmlStrPrintf", NULL);
            goto done;
        }
        xmlSecInvalidSizeDataError("PK11_GetKeyData secret size",
            secretSize, expectedLenStr, NULL);
        goto done;
    }

    /* copy to output buffer */
    ret = xmlSecBufferSetData(secret, keyData->data, secretSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferSetData(secret)", NULL);
        goto done;
    }

    /* success */
    res = 0;

done:
    if(symKey != NULL) {
        /* securely wipe the key material before freeing */
        SECItem *kd = PK11_GetKeyData(symKey);
        if(kd != NULL && kd->data != NULL) {
            xmlSecMemCleanse(kd->data, kd->len);
        }
        PK11_FreeSymKey(symKey);
    }
    if(myPrivKey != NULL) {
        SECKEY_DestroyPrivateKey(myPrivKey);
    }
    if(otherPubKey != NULL) {
        SECKEY_DestroyPublicKey(otherPubKey);
    }

    return(res);
}

/* Helper macros to define the key agreement transform klass */
#define XMLSEC_NSS_KEY_AGREEMENT_KLASS_EX(name, transformName, transformHref)                                        \
static xmlSecTransformKlass xmlSecNss ## name ## Klass = {                                                           \
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */                                           \
    xmlSecNssKeyAgreementSize,                  /* xmlSecSize objSize */                                             \
    transformName,                              /* const xmlChar* name; */                                           \
    transformHref,                              /* const xmlChar* href; */                                           \
    xmlSecTransformUsageAgreementMethod,        /* xmlSecTransformUsage usage; */                                    \
    xmlSecNssKeyAgreementInitialize,            /* xmlSecTransformInitializeMethod initialize; */                    \
    xmlSecNssKeyAgreementFinalize,              /* xmlSecTransformFinalizeMethod finalize; */                        \
    xmlSecNssKeyAgreementNodeRead,              /* xmlSecTransformNodeReadMethod readNode; */                        \
    xmlSecNssKeyAgreementNodeWrite,             /* xmlSecTransformNodeWriteMethod writeNode; */                      \
    xmlSecNssKeyAgreementSetKeyReq,             /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */             \
    xmlSecNssKeyAgreementSetKey,                /* xmlSecTransformSetKeyMethod setKey; */                            \
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */                            \
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */                  \
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */                          \
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */                            \
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */                          \
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */                            \
    xmlSecNssKeyAgreementExecute,               /* xmlSecTransformExecuteMethod execute; */                          \
    NULL,                                       /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */                                               \
    NULL,                                       /* void* reserved1; */                                               \
};

#define XMLSEC_NSS_KEY_AGREEMENT_KLASS(name)                                                            \
    XMLSEC_NSS_KEY_AGREEMENT_KLASS_EX(name, xmlSecName ## name, xmlSecHref ## name)


/******************************************************************************
 *
 * ECDH key agreement transform
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_EC
XMLSEC_NSS_KEY_AGREEMENT_KLASS(Ecdh)

/**
 * @brief The ECDH key agreement transform klass.
 * @return the ECDH key agreement transform klass.
 */
xmlSecTransformId
xmlSecNssTransformEcdhGetKlass(void) {
    return(&xmlSecNssEcdhKlass);
}
#endif /* XMLSEC_NO_EC */


/******************************************************************************
 *
 * X25519 key agreement transform
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_XDH
XMLSEC_NSS_KEY_AGREEMENT_KLASS(X25519)

/**
 * @brief The X25519 key agreement transform klass.
 * @return the X25519 key agreement transform klass.
 */
xmlSecTransformId
xmlSecNssTransformX25519GetKlass(void) {
    return(&xmlSecNssX25519Klass);
}
#endif /* XMLSEC_NO_XDH */

#else

typedef int make_iso_compilers_happy;

#endif /* !defined(XMLSEC_NO_EC) || !defined(XMLSEC_NO_XDH) */
