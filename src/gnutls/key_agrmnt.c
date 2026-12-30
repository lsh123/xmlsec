/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_gnutls_crypto
 * @brief Key agreement transforms implementation for GnuTLS.
 */
#if !defined(XMLSEC_NO_XDH) || !defined(XMLSEC_NO_EC)

#include "globals.h"

#include <string.h>

#include <gnutls/gnutls.h>
#include <gnutls/abstract.h>
#include <gnutls/crypto.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>
#include <xmlsec/errors.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/gnutls/crypto.h>
#include <xmlsec/private/keys.h>
#include <xmlsec/private/transforms.h>
#include <xmlsec/private/transforms_ctx.h>
#include <xmlsec/private/keydata.h>

#include "../cast_helpers.h"
#include "../keysdata_helpers.h"
#include "../transform_helpers.h"


/******************************************************************************
 *
 * Key Agreement context (ECDH and XDH)
 * - ECDH spec: https://www.w3.org/TR/xmlenc-core1/#sec-ECDH-ES
 * - XDH spec: https://www.w3.org/2021/04/xmldsig-more
 *
 *****************************************************************************/

typedef struct _xmlSecGnuTLSKeyAgreementCtx    xmlSecGnuTLSKeyAgreementCtx, *xmlSecGnuTLSKeyAgreementCtxPtr;
struct _xmlSecGnuTLSKeyAgreementCtx {
    xmlSecTransformKAM params;
    xmlSecSize expected_secret_len; /* 32 for X25519, 56 for X448, 0 for ECDH (derived from the peer key) */
};

/* Unified transform functions */
static int              xmlSecGnuTLSKeyAgreementInitialize      (xmlSecTransformPtr transform);
static void             xmlSecGnuTLSKeyAgreementFinalize        (xmlSecTransformPtr transform);
static int              xmlSecGnuTLSKeyAgreementSetKeyReq       (xmlSecTransformPtr transform,
                                                                  xmlSecKeyReqPtr keyReq);
static int              xmlSecGnuTLSKeyAgreementSetKey          (xmlSecTransformPtr transform,
                                                                  xmlSecKeyPtr key);
static int              xmlSecGnuTLSKeyAgreementNodeRead        (xmlSecTransformPtr transform,
                                                                  xmlNodePtr node,
                                                                  xmlSecTransformCtxPtr transformCtx);
static int              xmlSecGnuTLSKeyAgreementNodeWrite       (xmlSecTransformPtr transform,
                                                                  xmlNodePtr node,
                                                                  xmlSecTransformCtxPtr transformCtx);
static int              xmlSecGnuTLSKeyAgreementExecute         (xmlSecTransformPtr transform,
                                                                  int last,
                                                                  xmlSecTransformCtxPtr transformCtx);

/* Helper functions */
static int              xmlSecGnuTLSKeyAgreementGenerateSecret  (xmlSecGnuTLSKeyAgreementCtxPtr ctx,
                                                                  xmlSecTransformOperation operation,
                                                                  xmlSecTransformPtr transform,
                                                                  xmlSecKeyDataPtr kamKeyData,
                                                                  xmlSecBufferPtr secret);
/******************************************************************************
 *
 * Key Agreement unified context
 *
 *****************************************************************************/
XMLSEC_TRANSFORM_DECLARE(GnuTLSKeyAgreement, xmlSecGnuTLSKeyAgreementCtx)
#define xmlSecGnuTLSKeyAgreementSize XMLSEC_TRANSFORM_SIZE(GnuTLSKeyAgreement)

/******************************************************************************
 *
 * Unified transform lifecycle functions
 *
 *****************************************************************************/

static int
xmlSecGnuTLSKeyAgreementInitialize(xmlSecTransformPtr transform) {
    xmlSecGnuTLSKeyAgreementCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecGnuTLSKeyAgreementSize), -1);

    ctx = xmlSecGnuTLSKeyAgreementGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    /* initialize context */
    memset(ctx, 0, sizeof(xmlSecGnuTLSKeyAgreementCtx));

    /* set algorithm-specific parameters */
#ifndef XMLSEC_NO_EC
    if(xmlSecTransformCheckId(transform, xmlSecGnuTLSTransformEcdhId)) {
        ctx->expected_secret_len = 0;  /* dynamic: 32 bytes for P-256, 48 for P-384, 66 for P-521 */
    } else
#endif /* XMLSEC_NO_EC */
#ifndef XMLSEC_NO_XDH
    if(xmlSecTransformCheckId(transform, xmlSecGnuTLSTransformX25519Id)) {
        ctx->expected_secret_len = 32;
    } else if(xmlSecTransformCheckId(transform, xmlSecGnuTLSTransformX448Id)) {
        ctx->expected_secret_len = 56;
    } else
#endif /* XMLSEC_NO_XDH */
    {
        xmlSecInternalError("Unknown key agreement transform",
                            xmlSecTransformGetName(transform));
        xmlSecGnuTLSKeyAgreementFinalize(transform);
        return(-1);
    }

    ret = xmlSecTransformKAMInitialize(&(ctx->params));
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformKAMInitialize",
                            xmlSecTransformGetName(transform));
        xmlSecGnuTLSKeyAgreementFinalize(transform);
        return(-1);
    }

    /* done */
    return(0);
}

static void
xmlSecGnuTLSKeyAgreementFinalize(xmlSecTransformPtr transform) {
    xmlSecGnuTLSKeyAgreementCtxPtr ctx;

    xmlSecAssert(xmlSecTransformIsValid(transform));
    xmlSecAssert(xmlSecTransformCheckSize(transform, xmlSecGnuTLSKeyAgreementSize));

    ctx = xmlSecGnuTLSKeyAgreementGetCtx(transform);
    xmlSecAssert(ctx != NULL);

    xmlSecTransformKAMFinalize(&(ctx->params));
    xmlSecMemCleanse(ctx, sizeof(xmlSecGnuTLSKeyAgreementCtx));
}

static int
xmlSecGnuTLSKeyAgreementSetKeyReq(xmlSecTransformPtr transform, xmlSecKeyReqPtr keyReq) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecGnuTLSKeyAgreementSize), -1);
    xmlSecAssert2(keyReq != NULL, -1);

#ifndef XMLSEC_NO_EC
    if(xmlSecTransformCheckId(transform, xmlSecGnuTLSTransformEcdhId)) {
        keyReq->keyId = xmlSecGnuTLSKeyDataEcId;
    } else
#endif /* XMLSEC_NO_EC */
#ifndef XMLSEC_NO_XDH
    if(xmlSecTransformCheckId(transform, xmlSecGnuTLSTransformX25519Id) ||
       xmlSecTransformCheckId(transform, xmlSecGnuTLSTransformX448Id)) {
        keyReq->keyId = xmlSecGnuTLSKeyDataXdhId;
    } else
#endif /* XMLSEC_NO_XDH */
    {
        xmlSecInternalError("Unknown key agreement transform",
                            xmlSecTransformGetName(transform));
        return(-1);
    }

    keyReq->keyType  = xmlSecKeyDataTypePrivate;
    keyReq->keyUsage = xmlSecKeyUsageKeyAgreement;
    return(0);
}

static int
xmlSecGnuTLSKeyAgreementSetKey(xmlSecTransformPtr transform, xmlSecKeyPtr key) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecGnuTLSKeyAgreementSize), -1);
    xmlSecAssert2(key != NULL, -1);

    /* key agreement uses two keys from transformCtx->extraKeyData (KAM key data) */
    return(0);
}

static int
xmlSecGnuTLSKeyAgreementNodeRead(xmlSecTransformPtr transform, xmlNodePtr node, xmlSecTransformCtxPtr transformCtx) {
    xmlSecGnuTLSKeyAgreementCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecGnuTLSKeyAgreementSize), -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecGnuTLSKeyAgreementGetCtx(transform);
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
xmlSecGnuTLSKeyAgreementNodeWrite(xmlSecTransformPtr transform, xmlNodePtr node, xmlSecTransformCtxPtr transformCtx) {
    xmlSecGnuTLSKeyAgreementCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecGnuTLSKeyAgreementSize), -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecGnuTLSKeyAgreementGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    ret = xmlSecTransformKAMWrite(&(ctx->params), node, transform, transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformKAMWrite", xmlSecTransformGetName(transform));
        return(-1);
    }

    return(0);
}

static int
xmlSecGnuTLSKeyAgreementExecute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr transformCtx) {
    xmlSecGnuTLSKeyAgreementCtxPtr ctx;
    xmlSecKeyDataPtr kamKeyData;
    xmlSecBufferPtr in, out;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecGnuTLSKeyAgreementSize), -1);
    xmlSecAssert2(((transform->operation == xmlSecTransformOperationEncrypt) ||
                   (transform->operation == xmlSecTransformOperationDecrypt)), -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    in = &(transform->inBuf);
    out = &(transform->outBuf);

    ctx = xmlSecGnuTLSKeyAgreementGetCtx(transform);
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

        /* Step 1: derive shared secret using gnutls_privkey_derive_secret */
        kamKeyData = xmlSecTransformCtxExtraKeyDataGet(transformCtx, xmlSecKeyDataKAMId);
        if(kamKeyData == NULL) {
            xmlSecInternalError("xmlSecTransformCtxExtraKeyDataGet", xmlSecTransformGetName(transform));
            xmlSecBufferFinalize(&secret);
            return(-1);
        }
        ret = xmlSecGnuTLSKeyAgreementGenerateSecret(ctx, transform->operation, transform, kamKeyData, &secret);
        if(ret < 0) {
            xmlSecInternalError("xmlSecGnuTLSKeyAgreementGenerateSecret", xmlSecTransformGetName(transform));
            xmlSecBufferFinalize(&secret);
            return(-1);
        }

        /* Step 2: derive output key with the KDF specified by the KeyDerivationMethod element */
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

/* Derive shared secret using gnutls_privkey_derive_secret */
static int
xmlSecGnuTLSKeyAgreementGenerateSecret(xmlSecGnuTLSKeyAgreementCtxPtr ctx, xmlSecTransformOperation operation,
    xmlSecTransformPtr transform, xmlSecKeyDataPtr kamKeyData, xmlSecBufferPtr secret
) {
    xmlSecKeyDataKAM* kamData;
    xmlSecKeyDataPtr myKeyValue, otherKeyValue;
    gnutls_privkey_t myPrivKey;
    gnutls_pubkey_t otherPubKey;
    gnutls_datum_t secretDatum = { NULL, 0 };
    xmlSecSize secretSize;
    xmlSecSize expectedSecretLen;
#ifndef XMLSEC_NO_EC
    unsigned int peerKeyBits;
    gnutls_ecc_curve_t myKeyCurve = GNUTLS_ECC_CURVE_INVALID;
    gnutls_ecc_curve_t peerKeyCurve = GNUTLS_ECC_CURVE_INVALID;
#endif /* XMLSEC_NO_EC */
#ifndef XMLSEC_NO_XDH
    int expectedPkAlgo;
#endif /* XMLSEC_NO_XDH */
    int err;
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

    /* the expected shared secret length: fixed for XDH (set in Initialize),
     * derived from the peer key for ECDH */
    expectedSecretLen = ctx->expected_secret_len;

    /* determine which key is ours (has private key) based on operation */
    if(operation == xmlSecTransformOperationEncrypt) {
        /* originator side: our private key + recipient's public key */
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
        /* recipient side: our private key + originator's public key */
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

    /* get the GnuTLS key handles based on key data type */
#ifndef XMLSEC_NO_EC
    if(xmlSecKeyDataCheckId(myKeyValue, xmlSecGnuTLSKeyDataEcId)) {
        if(!xmlSecTransformCheckId(transform, xmlSecGnuTLSTransformEcdhId)) {
            xmlSecInvalidTransformError2(transform,
                "key data \"%s\" is not compatible with this key agreement transform",
                xmlSecErrorsSafeString(xmlSecKeyDataGetName(myKeyValue)));
            goto done;
        }

        myPrivKey = xmlSecGnuTLSKeyDataEcGetPrivateKey(myKeyValue);
        if(myPrivKey == NULL) {
            xmlSecInternalError("xmlSecGnuTLSKeyDataEcGetPrivateKey", NULL);
            goto done;
        }

        if(!xmlSecKeyDataCheckId(otherKeyValue, xmlSecGnuTLSKeyDataEcId)) {
            xmlSecInvalidDataError("other key is not EC key data", NULL);
            goto done;
        }

        otherPubKey = xmlSecGnuTLSKeyDataEcGetPublicKey(otherKeyValue);
        if(otherPubKey == NULL) {
            xmlSecInternalError("xmlSecGnuTLSKeyDataEcGetPublicKey", NULL);
            goto done;
        }

        /* check that our key and the peer key curves match: the ecdh-es
         * transform does not specify a curve (unlike the x25519/x448
         * transforms checked below). gnutls_privkey_derive_secret() also
         * rejects a mismatch, but check it explicitly for a precise error
         * message */
        err = gnutls_privkey_export_ecc_raw2(myPrivKey, &myKeyCurve, NULL, NULL, NULL, 0);
        if(err != GNUTLS_E_SUCCESS) {
            xmlSecGnuTLSError("gnutls_privkey_export_ecc_raw2", err, xmlSecTransformGetName(transform));
            goto done;
        }
        err = gnutls_pubkey_export_ecc_raw2(otherPubKey, &peerKeyCurve, NULL, NULL, 0);
        if(err != GNUTLS_E_SUCCESS) {
            xmlSecGnuTLSError("gnutls_pubkey_export_ecc_raw2", err, xmlSecTransformGetName(transform));
            goto done;
        }
        if(myKeyCurve != peerKeyCurve) {
            const char *myCurveName = gnutls_ecc_curve_get_name(myKeyCurve);
            const char *peerCurveName = gnutls_ecc_curve_get_name(peerKeyCurve);
            xmlSecInvalidTransformError3(transform,
                "key data curve \"%s\" does not match the peer key data curve \"%s\"",
                xmlSecErrorsSafeString(myCurveName),
                xmlSecErrorsSafeString(peerCurveName));
            goto done;
        }

        /* defensive double check the peer key algorithm: EC key data holds ECDSA keys only
         * (see xmlSecGnuTLSKeyDataEcAdoptKey) and the ecdh-es transform
         * performs raw ECDH on them */
        ret = gnutls_pubkey_get_pk_algorithm(otherPubKey, NULL);
        if(ret < 0) {
            xmlSecGnuTLSError("gnutls_pubkey_get_pk_algorithm", ret, xmlSecTransformGetName(transform));
            goto done;
        }
        if(ret != GNUTLS_PK_ECDSA) {
            const char *actualAlgoName = gnutls_pk_algorithm_get_name((gnutls_pk_algorithm_t)ret);
            xmlSecInvalidTransformError2(transform,
                "peer key data algorithm \"%s\" is not supported for this key agreement transform",
                xmlSecErrorsSafeString(actualAlgoName));
            goto done;
        }

        /* derive the expected shared-secret length from the peer key's curve:
         * the field size in bytes (32 for P-256, 48 for P-384, 66 for P-521).
         * The curves match (checked above) and the export succeeded, so the
         * curve size is known and non-zero */
        peerKeyBits = (unsigned int)gnutls_ecc_curve_get_size(peerKeyCurve) * 8;
        if(peerKeyBits == 0) {
            xmlSecInternalError("gnutls_ecc_curve_get_size returned zero", xmlSecTransformGetName(transform));
            goto done;
        }
        expectedSecretLen = XMLSEC_BITS_TO_BYTES(peerKeyBits);
    } else
#endif /* XMLSEC_NO_EC */
#ifndef XMLSEC_NO_XDH
    if(xmlSecKeyDataCheckId(myKeyValue, xmlSecGnuTLSKeyDataXdhId)) {
        if(!(xmlSecTransformCheckId(transform, xmlSecGnuTLSTransformX25519Id) ||
             xmlSecTransformCheckId(transform, xmlSecGnuTLSTransformX448Id))) {
            xmlSecInvalidTransformError2(transform,
                "key data \"%s\" is not compatible with this key agreement transform",
                xmlSecErrorsSafeString(xmlSecKeyDataGetName(myKeyValue)));
            goto done;
        }

        myPrivKey = xmlSecGnuTLSKeyDataXdhGetPrivateKey(myKeyValue);
        if(myPrivKey == NULL) {
            xmlSecInternalError("xmlSecGnuTLSKeyDataXdhGetPrivateKey", NULL);
            goto done;
        }

        if(!xmlSecKeyDataCheckId(otherKeyValue, xmlSecGnuTLSKeyDataXdhId)) {
            xmlSecInvalidDataError("other key is not XDH key data", NULL);
            goto done;
        }

        otherPubKey = xmlSecGnuTLSKeyDataXdhGetPublicKey(otherKeyValue);
        if(otherPubKey == NULL) {
            xmlSecInternalError("xmlSecGnuTLSKeyDataXdhGetPublicKey", NULL);
            goto done;
        }

        /* check that the keys match the transform's curve */
        if(xmlSecTransformCheckId(transform, xmlSecGnuTLSTransformX25519Id)) {
            expectedPkAlgo = GNUTLS_PK_ECDH_X25519;
        } else {
            expectedPkAlgo = GNUTLS_PK_ECDH_X448;
        }
        ret = gnutls_privkey_get_pk_algorithm(myPrivKey, NULL);
        if(ret < 0) {
            xmlSecGnuTLSError("gnutls_privkey_get_pk_algorithm", ret, xmlSecTransformGetName(transform));
            goto done;
        }
        if(ret != expectedPkAlgo) {
            const char *actualAlgoName = gnutls_pk_algorithm_get_name((gnutls_pk_algorithm_t)ret);
            xmlSecInvalidTransformError2(transform,
                "key data curve \"%s\" does not match the key agreement transform",
                xmlSecErrorsSafeString(actualAlgoName));
            goto done;
        }
        ret = gnutls_pubkey_get_pk_algorithm(otherPubKey, NULL);
        if(ret < 0) {
            xmlSecGnuTLSError("gnutls_pubkey_get_pk_algorithm", ret, xmlSecTransformGetName(transform));
            goto done;
        }
        if(ret != expectedPkAlgo) {
            const char *actualAlgoName = gnutls_pk_algorithm_get_name((gnutls_pk_algorithm_t)ret);
            xmlSecInvalidTransformError2(transform,
                "peer key data curve \"%s\" does not match the key agreement transform",
                xmlSecErrorsSafeString(actualAlgoName));
            goto done;
        }
    } else
#endif /* XMLSEC_NO_XDH */
    {
        xmlSecInternalError("Unknown key data type", NULL);
        goto done;
    }

    /* XMLSec does not validate peer keys (EC on-curve / subgroup
     * membership or X25519/X448 small-order values); validation of key
     * material is the responsibility of the application or of GnuTLS.
     * Only the basic all-zero shared secret rejection performed by
     * GnuTLS and the derived secret length check below are retained. */
    /* derive shared secret; GnuTLS allocates secretDatum.data */
    err = gnutls_privkey_derive_secret(myPrivKey, otherPubKey, NULL, &secretDatum, 0);
    if(err != GNUTLS_E_SUCCESS) {
        xmlSecGnuTLSError("gnutls_privkey_derive_secret", err, NULL);
        /* GnuTLS may free its output buffer internally before returning an
         * error (e.g. the all-zero shared secret case on the X25519/X448
         * path, triggered by an identity or small-order peer public key),
         * leaving secretDatum.data dangling: clear it so the done cleanup
         * below does not write to or free freed memory */
        secretDatum.data = NULL;
        goto done;
    }
    if((secretDatum.data == NULL) || (secretDatum.size == 0)) {
        xmlSecInternalError("gnutls_privkey_derive_secret returned no data", NULL);
        goto done;
    }

    /* validate secret length: this catches providers that strip leading zero
     * bytes from the shared secret, which xmlenc-core1 forbids (fixed-width,
     * left-padded secrets) */
    XMLSEC_SAFE_CAST_UINT_TO_SIZE(secretDatum.size, secretSize, goto done, NULL);
    if((expectedSecretLen != 0) && (secretSize != expectedSecretLen)) {
        char expectedLenStr[32];

        ret = xmlStrPrintf(BAD_CAST expectedLenStr, sizeof(expectedLenStr), XMLSEC_SIZE_FMT, expectedSecretLen);
        if(ret < 0) {
            xmlSecInternalError("xmlStrPrintf", NULL);
            goto done;
        }
        xmlSecInvalidSizeDataError("gnutls_privkey_derive_secret secret size",
            secretSize, expectedLenStr, NULL);
        goto done;
    }

    /* copy to output buffer */
    ret = xmlSecBufferSetData(secret, secretDatum.data, secretSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferSetData(secret)", NULL);
        goto done;
    }

    /* success */
    res = 0;

done:
    if(secretDatum.data != NULL) {
        /* securely wipe and free the GnuTLS-allocated secret */
        xmlSecMemCleanse(secretDatum.data, secretDatum.size);
        gnutls_free(secretDatum.data);
    }
    return(res);
}

/* Helper macros to define the key agreement transform klass */
#define XMLSEC_GNUTLS_KEY_AGREEMENT_KLASS_EX(name, transformName, transformHref)                                   \
static xmlSecTransformKlass xmlSecGnuTLS ## name ## Klass = {                                                      \
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */                                         \
    xmlSecGnuTLSKeyAgreementSize,               /* xmlSecSize objSize */                                           \
    transformName,                              /* const xmlChar* name; */                                         \
    transformHref,                              /* const xmlChar* href; */                                         \
    xmlSecTransformUsageAgreementMethod,        /* xmlSecTransformUsage usage; */                                  \
    xmlSecGnuTLSKeyAgreementInitialize,         /* xmlSecTransformInitializeMethod initialize; */                  \
    xmlSecGnuTLSKeyAgreementFinalize,           /* xmlSecTransformFinalizeMethod finalize; */                      \
    xmlSecGnuTLSKeyAgreementNodeRead,           /* xmlSecTransformNodeReadMethod readNode; */                      \
    xmlSecGnuTLSKeyAgreementNodeWrite,          /* xmlSecTransformNodeWriteMethod writeNode; */                    \
    xmlSecGnuTLSKeyAgreementSetKeyReq,          /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */           \
    xmlSecGnuTLSKeyAgreementSetKey,             /* xmlSecTransformSetKeyMethod setKey; */                          \
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */                          \
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */                \
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */                        \
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */                          \
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */                        \
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */                          \
    xmlSecGnuTLSKeyAgreementExecute,            /* xmlSecTransformExecuteMethod execute; */                        \
    NULL,                                       /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */                                             \
    NULL,                                       /* void* reserved1; */                                             \
};

#define XMLSEC_GNUTLS_KEY_AGREEMENT_KLASS(name)                                                         \
    XMLSEC_GNUTLS_KEY_AGREEMENT_KLASS_EX(name, xmlSecName ## name, xmlSecHref ## name)


/******************************************************************************
 *
 * ECDH key agreement transform
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_EC
XMLSEC_GNUTLS_KEY_AGREEMENT_KLASS(Ecdh)

/**
 * @brief The ECDH key agreement transform klass.
 * @return the ECDH key agreement transform klass.
 */
xmlSecTransformId
xmlSecGnuTLSTransformEcdhGetKlass(void) {
    return(&xmlSecGnuTLSEcdhKlass);
}
#endif /* XMLSEC_NO_EC */

/******************************************************************************
 *
 * X25519 key agreement transform
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_XDH
XMLSEC_GNUTLS_KEY_AGREEMENT_KLASS(X25519)

/**
 * @brief The X25519 key agreement transform klass.
 * @return the X25519 key agreement transform klass.
 */
xmlSecTransformId
xmlSecGnuTLSTransformX25519GetKlass(void) {
    return(&xmlSecGnuTLSX25519Klass);
}


/******************************************************************************
 *
 * X448 key agreement transform
 *
 *****************************************************************************/
XMLSEC_GNUTLS_KEY_AGREEMENT_KLASS(X448)

/**
 * @brief The X448 key agreement transform klass.
 * @return the X448 key agreement transform klass.
 */
xmlSecTransformId
xmlSecGnuTLSTransformX448GetKlass(void) {
    return(&xmlSecGnuTLSX448Klass);
}
#endif /* XMLSEC_NO_XDH */

#else /* !defined(XMLSEC_NO_XDH) || !defined(XMLSEC_NO_EC) */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* !defined(XMLSEC_NO_XDH) || !defined(XMLSEC_NO_EC) */
