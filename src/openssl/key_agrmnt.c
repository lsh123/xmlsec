/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_openssl_crypto
 * @brief Key agreement transforms implementation for OpenSSL.
 */
#include "globals.h"

#include <string.h>

#ifndef XMLSEC_NO_DH
#include <openssl/dh.h>
#endif /* XMLSEC_NO_DH */

#if defined(XMLSEC_OPENSSL_API_111) && !defined(XMLSEC_NO_EC)
#include <openssl/ec.h>
#endif /* defined(XMLSEC_OPENSSL_API_111) && !defined(XMLSEC_NO_EC) */

#if !defined(XMLSEC_OPENSSL_API_111)
#include <openssl/core_names.h>
#include <openssl/bn.h>
#endif /* !defined(XMLSEC_OPENSSL_API_111) */

#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>
#include <xmlsec/errors.h>
#include <xmlsec/private.h>
#include <xmlsec/xmltree.h>

#include <xmlsec/openssl/crypto.h>
#include <xmlsec/openssl/evp.h>
#include "openssl_compat.h"

#include "../cast_helpers.h"
#include "../keysdata_helpers.h"
#include "../transform_helpers.h"

#if !defined(XMLSEC_NO_EC) || !defined(XMLSEC_NO_DH) || !defined(XMLSEC_NO_XDH)


/******************************************************************************
 *
 * Generic Key Agreement Framework
 * - Unified implementation for ECDH, DH, and XDH (X25519/X448) key agreements
 *
 *****************************************************************************/

typedef struct _xmlSecOpenSSLKeyAgreementCtx    xmlSecOpenSSLKeyAgreementCtx, *xmlSecOpenSSLKeyAgreementCtxPtr;
struct _xmlSecOpenSSLKeyAgreementCtx {
    xmlSecTransformKAM params;
    xmlSecKeyDataId keyDataId;          /* Key data type (EC, DH, or XDH) */
    xmlSecSize expected_secret_len;     /* Expected secret length (0 = dynamic) */
};

/* Unified transform functions */
static int              xmlSecOpenSSLKeyAgreementInitialize             (xmlSecTransformPtr transform);
static void             xmlSecOpenSSLKeyAgreementFinalize               (xmlSecTransformPtr transform);
static int              xmlSecOpenSSLKeyAgreementSetKeyReq              (xmlSecTransformPtr transform,
                                                                         xmlSecKeyReqPtr keyReq);
static int              xmlSecOpenSSLKeyAgreementSetKey                 (xmlSecTransformPtr transform,
                                                                         xmlSecKeyPtr key);
static int              xmlSecOpenSSLKeyAgreementNodeRead               (xmlSecTransformPtr transform,
                                                                         xmlNodePtr node,
                                                                         xmlSecTransformCtxPtr transformCtx);
static int              xmlSecOpenSSLKeyAgreementNodeWrite              (xmlSecTransformPtr transform,
                                                                         xmlNodePtr node,
                                                                         xmlSecTransformCtxPtr transformCtx);
static int              xmlSecOpenSSLKeyAgreementExecute                (xmlSecTransformPtr transform,
                                                                         int last,
                                                                         xmlSecTransformCtxPtr transformCtx);

/* Helper functions */
static int              xmlSecOpenSSLKeyAgreementGenerateSecret         (xmlSecOpenSSLKeyAgreementCtxPtr ctx,
                                                                         xmlSecTransformOperation operation,
                                                                         xmlSecTransformPtr transform,
                                                                         xmlSecKeyDataPtr kamKeyData,
                                                                         xmlSecBufferPtr secret);

/******************************************************************************
 *
 * Key Agreement transforms - unified context structure
 *
 *****************************************************************************/
XMLSEC_TRANSFORM_DECLARE(OpenSSLKeyAgreement, xmlSecOpenSSLKeyAgreementCtx)
#define xmlSecOpenSSLKeyAgreementSize XMLSEC_TRANSFORM_SIZE(OpenSSLKeyAgreement)

/******************************************************************************
 *
 * Unified transform lifecycle functions (used by ECDH, DH, and XDH)
 *
 *****************************************************************************/

static int
xmlSecOpenSSLKeyAgreementInitialize(xmlSecTransformPtr transform) {
    xmlSecOpenSSLKeyAgreementCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecOpenSSLKeyAgreementSize), -1);

    ctx = xmlSecOpenSSLKeyAgreementGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    /* initialize context */
    memset(ctx, 0, sizeof(xmlSecOpenSSLKeyAgreementCtx));

    /* initialize algorithm-specific configuration */
#ifndef XMLSEC_NO_EC
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEcdhId)) {
        ctx->keyDataId = xmlSecOpenSSLKeyDataEcId;
        ctx->expected_secret_len = 0;  /* dynamic */
    } else
#endif /* XMLSEC_NO_EC */
#ifndef XMLSEC_NO_DH
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformDhEsId)) {
        ctx->keyDataId = xmlSecOpenSSLKeyDataDhId;
        ctx->expected_secret_len = 0;  /* dynamic */
    } else
#endif /* XMLSEC_NO_DH */
#ifndef XMLSEC_NO_XDH
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformX25519Id)) {
        ctx->keyDataId = xmlSecOpenSSLKeyDataXdhId;
        ctx->expected_secret_len = 32;
    } else if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformX448Id)) {
        ctx->keyDataId = xmlSecOpenSSLKeyDataXdhId;
        ctx->expected_secret_len = 56;
    } else
#endif /* XMLSEC_NO_XDH */
    {
        xmlSecInternalError("Unknown key agreement transform",
                            xmlSecTransformGetName(transform));
        xmlSecOpenSSLKeyAgreementFinalize(transform);
        return(-1);
    }

    ret = xmlSecTransformKAMInitialize(&(ctx->params));
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformKAMInitialize",
                            xmlSecTransformGetName(transform));
        xmlSecOpenSSLKeyAgreementFinalize(transform);
        return(-1);
    }

    /* done */
    return(0);
}

static void
xmlSecOpenSSLKeyAgreementFinalize(xmlSecTransformPtr transform) {
    xmlSecOpenSSLKeyAgreementCtxPtr ctx;

    xmlSecAssert(xmlSecTransformIsValid(transform));
    xmlSecAssert(xmlSecTransformCheckSize(transform, xmlSecOpenSSLKeyAgreementSize));

    ctx = xmlSecOpenSSLKeyAgreementGetCtx(transform);
    xmlSecAssert(ctx != NULL);

    xmlSecTransformKAMFinalize(&(ctx->params));
    OPENSSL_cleanse(ctx, sizeof(xmlSecOpenSSLKeyAgreementCtx));
}

static int
xmlSecOpenSSLKeyAgreementSetKeyReq(xmlSecTransformPtr transform, xmlSecKeyReqPtr keyReq) {
    xmlSecOpenSSLKeyAgreementCtxPtr ctx;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecOpenSSLKeyAgreementSize), -1);
    xmlSecAssert2(keyReq != NULL, -1);

    ctx = xmlSecOpenSSLKeyAgreementGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    keyReq->keyId    = ctx->keyDataId;
    keyReq->keyType  = xmlSecKeyDataTypePrivate;
    keyReq->keyUsage = xmlSecKeyUsageKeyAgreement;
    return(0);
}

static int
xmlSecOpenSSLKeyAgreementSetKey(xmlSecTransformPtr transform, xmlSecKeyPtr key) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecOpenSSLKeyAgreementSize), -1);
    xmlSecAssert2(key != NULL, -1);

    /* key agreement uses two keys from transformCtx->extraKeyData (KAM key data) */
    return(0);
}

static int
xmlSecOpenSSLKeyAgreementNodeRead(xmlSecTransformPtr transform, xmlNodePtr node, xmlSecTransformCtxPtr transformCtx) {
    xmlSecOpenSSLKeyAgreementCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecOpenSSLKeyAgreementSize), -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecOpenSSLKeyAgreementGetCtx(transform);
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
xmlSecOpenSSLKeyAgreementNodeWrite(xmlSecTransformPtr transform, xmlNodePtr node, xmlSecTransformCtxPtr transformCtx) {
    xmlSecOpenSSLKeyAgreementCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecOpenSSLKeyAgreementSize), -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecOpenSSLKeyAgreementGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    ret = xmlSecTransformKAMWrite(&(ctx->params), node, transform, transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformKAMWrite", xmlSecTransformGetName(transform));
        return(-1);
    }

    return(0);
}

static int
xmlSecOpenSSLKeyAgreementExecute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr transformCtx) {
    xmlSecOpenSSLKeyAgreementCtxPtr ctx;
    xmlSecKeyDataPtr kamKeyData;
    xmlSecBufferPtr in, out;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(((transform->operation == xmlSecTransformOperationEncrypt) ||
                   (transform->operation == xmlSecTransformOperationDecrypt)), -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    in = &(transform->inBuf);
    out = &(transform->outBuf);

    ctx = xmlSecOpenSSLKeyAgreementGetCtx(transform);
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

        /* Step 1: derive shared secret */
        kamKeyData = xmlSecTransformCtxExtraKeyDataGet(transformCtx, xmlSecKeyDataKAMId);
        if(kamKeyData == NULL) {
            xmlSecInternalError("xmlSecTransformCtxExtraKeyDataGet", xmlSecTransformGetName(transform));
            xmlSecBufferFinalize(&secret);
            return(-1);
        }

        ret = xmlSecOpenSSLKeyAgreementGenerateSecret(ctx, transform->operation, transform, kamKeyData, &secret);
        if(ret < 0) {
            xmlSecInternalError("xmlSecOpenSSLKeyAgreementGenerateSecret", xmlSecTransformGetName(transform));
            xmlSecBufferFinalize(&secret);
            return(-1);
        }

        /* Step 2: generate key with KDF from secret */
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


/* Generate shared secret using key agreement (unified for ECDH/DH/XDH) */
static int
xmlSecOpenSSLKeyAgreementGenerateSecret(
    xmlSecOpenSSLKeyAgreementCtxPtr ctx,
    xmlSecTransformOperation operation,
    xmlSecTransformPtr transform,
    xmlSecKeyDataPtr kamKeyData,
    xmlSecBufferPtr secret
) {
    xmlSecKeyDataKAM* kamData;
    EVP_PKEY_CTX* pKeyCtx = NULL;
    xmlSecKeyDataPtr myKeyValue, otherKeyValue;
    EVP_PKEY* myPrivKey;
    EVP_PKEY* otherPubKey;
    xmlSecByte* secretData;
    xmlSecSize secretSize;
    xmlSecSize fullSecretSize;
    xmlSecSize expectedSecretLen;
    int ret;
    int res = -1;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(kamKeyData != NULL, -1);
    xmlSecAssert2(xmlSecKeyDataCheckId(kamKeyData, xmlSecKeyDataKAMId), -1);
    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(secret != NULL, -1);
    xmlSecAssert2(xmlSecBufferIsSecure(secret), -1); /* we expect secure buffer for the secret */

    kamData = (xmlSecKeyDataKAM*)kamKeyData;
    xmlSecAssert2(kamData->keyOriginator != NULL, -1);
    xmlSecAssert2(kamData->keyRecipient != NULL, -1);

    /* get key values */
    if(operation == xmlSecTransformOperationEncrypt) {
        /* encrypting on originator side which needs private key */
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
        /* decrypting on recipient side which needs private key */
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

    /* check that the KAM key data is compatible with the transform: the
     * ecdh-es transform is for EC key data, the dh-es transform is for DH
     * key data, and the x25519/x448 transforms are for XDH key data
     * (ctx->keyDataId is set from the transform id in Initialize). Without
     * this check a pre-populated key of the wrong type (e.g. a P-256 EC key
     * pair with the x25519 transform, whose 32-byte secret passes the
     * x25519 size validation below, or EC/DH/XDH key data with the
     * ecdh-es/dh-es transform) would be accepted or reported with a less
     * specific error: on OpenSSL 1.1.1 the expected secret length
     * derivation below rejects the wrong-type keys, but on 3.x the EC and
     * DH key managers publish the curve/group prime under the same "p"
     * parameter name, so the derivation lets the EC<->DH cross-family
     * mismatches through and this check is the only guard there. Note
     * that the x25519/x448 cross-mismatch (both are XDH key data) is not
     * caught here; it is rejected by EVP_PKEY_derive_set_peer() below,
     * which refuses a peer key of a different type or length. */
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

    /* get pkeys - use generic EVP getter that works for all key types */
    myPrivKey = xmlSecOpenSSLEvpKeyDataGetEvp(myKeyValue);
    if(myPrivKey == NULL) {
        xmlSecInternalError("xmlSecOpenSSLEvpKeyDataGetEvp(myKey)", NULL);
        goto done;
    }
    otherPubKey = xmlSecOpenSSLEvpKeyDataGetEvp(otherKeyValue);
    if(otherPubKey == NULL) {
        xmlSecInternalError("xmlSecOpenSSLEvpKeyDataGetEvp(otherKey)", NULL);
        goto done;
    }

    /* create and init pkey ctx */
    pKeyCtx = EVP_PKEY_CTX_new_from_pkey(xmlSecOpenSSLGetLibCtx(), myPrivKey, NULL);
    if(pKeyCtx == NULL) {
        xmlSecOpenSSLError("EVP_PKEY_CTX_new_from_pkey", NULL);
        goto done;
    }

    ret = EVP_PKEY_derive_init(pKeyCtx);
    if(ret != 1) {
        xmlSecOpenSSLError("EVP_PKEY_derive_init", NULL);
        goto done;
    }
    /*
     * EVP_PKEY_derive_set_peer() validates the peer key: it checks that the peer
     * has the same key type and matching parameters (all OpenSSL versions), and
     * performs a public key check (OpenSSL 3.0+; for DH and EC keys on OpenSSL
     * < 3.0 the public key check is not performed and is done explicitly below).
     */
    ret = EVP_PKEY_derive_set_peer(pKeyCtx, otherPubKey);
    if(ret != 1) {
        xmlSecOpenSSLError("EVP_PKEY_derive_set_peer", NULL);
        goto done;
    }

#if defined(XMLSEC_OPENSSL_API_111)
#ifndef XMLSEC_NO_DH
    /*
     * On OpenSSL < 3.0 the peer DH public value is not validated by
     * EVP_PKEY_derive_set_peer(), so check it explicitly to reject degenerate
     * values (e.g. 0, 1, or a value outside the valid range) from an
     * untrusted document
     */
    if((EVP_PKEY_id(otherPubKey) == EVP_PKEY_DH) || (EVP_PKEY_id(otherPubKey) == EVP_PKEY_DHX)) {
        const DH* peerDh;
        const BIGNUM* peerPubKey;

        peerDh = EVP_PKEY_get0_DH(otherPubKey);
        if(peerDh == NULL) {
            xmlSecOpenSSLError("EVP_PKEY_get0_DH", NULL);
            goto done;
        }
        peerPubKey = DH_get0_pub_key(peerDh);
        if(peerPubKey == NULL) {
            xmlSecOpenSSLError("DH_get0_pub_key", NULL);
            goto done;
        }
        {
            int codes = 0;

            ret = DH_check_pub_key(peerDh, peerPubKey, &codes);
            if((ret != 1) || (codes != 0)) {
                /*
                 * DH_check_pub_key() returns 1 even when the public key is
                 * invalid; degenerate values (e.g. 0, 1, or a value outside
                 * the valid range) are reported through the codes flags
                 * (DH_CHECK_PUBKEY_TOO_SMALL, DH_CHECK_PUBKEY_TOO_LARGE,
                 * DH_CHECK_PUBKEY_INVALID) and 0 is returned only on
                 * internal error. Note that the function also unconditionally
                 * dereferences the codes pointer, so a non-NULL local must
                 * be passed.
                 */
                xmlSecInvalidDataError("Invalid peer DH public key", NULL);
                goto done;
            }
        }
    }
#endif /* XMLSEC_NO_DH */
#ifndef XMLSEC_NO_EC
    /*
     * On OpenSSL < 3.0 the peer EC public key is not validated by
     * EVP_PKEY_derive_set_peer() either, so check it explicitly to reject an
     * off-curve (or degenerate) peer point from an untrusted document.
     */
    if(EVP_PKEY_id(otherPubKey) == EVP_PKEY_EC) {
        const EC_KEY* peerEc;
        const EC_GROUP* peerGroup;
        const EC_POINT* peerPubKey;

        peerEc = EVP_PKEY_get0_EC_KEY(otherPubKey);
        if(peerEc == NULL) {
            xmlSecOpenSSLError("EVP_PKEY_get0_EC_KEY", NULL);
            goto done;
        }
        peerGroup = EC_KEY_get0_group(peerEc);
        if(peerGroup == NULL) {
            xmlSecOpenSSLError("EC_KEY_get0_group", NULL);
            goto done;
        }
        peerPubKey = EC_KEY_get0_public_key(peerEc);
        if(peerPubKey == NULL) {
            xmlSecOpenSSLError("EC_KEY_get0_public_key", NULL);
            goto done;
        }
        /*
         * EC_POINT_is_on_curve() returns 1 if the point is on the curve
         * or if the point is at infinity, so the latter is rejected explicitly.
         */
        if((EC_POINT_is_on_curve(peerGroup, peerPubKey, NULL) != 1)
            || (EC_POINT_is_at_infinity(peerGroup, peerPubKey) == 1)) {
            xmlSecInvalidDataError("Invalid peer EC public key", NULL);
            goto done;
        }
    }
#endif /* XMLSEC_NO_EC */
#endif /* defined(XMLSEC_OPENSSL_API_111) */

    /* determine output buffer size */
    ret = EVP_PKEY_derive(pKeyCtx, NULL, &secretSize);
    if((ret != 1) || (secretSize == 0)) {
        xmlSecOpenSSLError("EVP_PKEY_derive", NULL);
        goto done;
    }
    fullSecretSize = secretSize;

    /* derive the expected secret length for ECDH and DH from the peer key:
     * the field size in bytes for EC (32 for P-256, 48 for P-384, 66 for
     * P-521) and the modulus size in bytes for DH, as the sibling GnuTLS
     * and NSS backends do. The X25519/X448 expected lengths are fixed
     * (32/56 bytes) and stored in the context. OpenSSL reports the full
     * field/modulus width from the size query above for all key agreement
     * families, so this is defense-in-depth against a future OpenSSL
     * change or a non-default provider reporting a short secret width
     * that the KDF would then consume without complaint. */
    expectedSecretLen = ctx->expected_secret_len;
#ifndef XMLSEC_NO_EC
    if((expectedSecretLen == 0) && (ctx->keyDataId == xmlSecOpenSSLKeyDataEcId)) {
#if defined(XMLSEC_OPENSSL_API_111)
        const EC_KEY* peerEc;
        const EC_GROUP* peerGroup;
        int peerDegree;

        peerEc = EVP_PKEY_get0_EC_KEY(otherPubKey);
        if(peerEc == NULL) {
            xmlSecOpenSSLError("EVP_PKEY_get0_EC_KEY", NULL);
            goto done;
        }
        peerGroup = EC_KEY_get0_group(peerEc);
        if(peerGroup == NULL) {
            xmlSecOpenSSLError("EC_KEY_get0_group", NULL);
            goto done;
        }
        /* the explicit cast is for BoringSSL/AWS-LC where
         * EC_GROUP_get_degree() returns unsigned int */
        peerDegree = (int)EC_GROUP_get_degree(peerGroup);
        if(peerDegree <= 0) {
            xmlSecOpenSSLError("EC_GROUP_get_degree", NULL);
            goto done;
        }
        expectedSecretLen = (xmlSecSize)((peerDegree + 7) / 8);
#else /* defined(XMLSEC_OPENSSL_API_111) */
        BIGNUM* peerP = NULL;
        int peerPSize;

        ret = EVP_PKEY_get_bn_param(otherPubKey, OSSL_PKEY_PARAM_EC_P, &peerP);
        if((ret != 1) || (peerP == NULL)) {
            xmlSecOpenSSLError("EVP_PKEY_get_bn_param(EC P)", NULL);
            goto done;
        }
        peerPSize = BN_num_bytes(peerP);
        BN_clear_free(peerP);
        if(peerPSize <= 0) {
            xmlSecInternalError("BN_num_bytes(peer EC P)", NULL);
            goto done;
        }
        expectedSecretLen = (xmlSecSize)peerPSize;
#endif /* defined(XMLSEC_OPENSSL_API_111) */
    }
#endif /* XMLSEC_NO_EC */
#ifndef XMLSEC_NO_DH
    if((expectedSecretLen == 0) && (ctx->keyDataId == xmlSecOpenSSLKeyDataDhId)) {
#if defined(XMLSEC_OPENSSL_API_111)
        const DH* peerDh;
        const BIGNUM* peerP;
        int peerPSize;

        peerDh = EVP_PKEY_get0_DH(otherPubKey);
        if(peerDh == NULL) {
            xmlSecOpenSSLError("EVP_PKEY_get0_DH", NULL);
            goto done;
        }
        peerP = DH_get0_p(peerDh);
        if(peerP == NULL) {
            xmlSecOpenSSLError("DH_get0_p", NULL);
            goto done;
        }
        peerPSize = BN_num_bytes(peerP);
        if(peerPSize <= 0) {
            xmlSecInternalError("BN_num_bytes(peer DH P)", NULL);
            goto done;
        }
        expectedSecretLen = (xmlSecSize)peerPSize;
#else /* defined(XMLSEC_OPENSSL_API_111) */
        BIGNUM* peerP = NULL;
        int peerPSize;

        ret = EVP_PKEY_get_bn_param(otherPubKey, OSSL_PKEY_PARAM_FFC_P, &peerP);
        if((ret != 1) || (peerP == NULL)) {
            xmlSecOpenSSLError("EVP_PKEY_get_bn_param(DH P)", NULL);
            goto done;
        }
        peerPSize = BN_num_bytes(peerP);
        BN_clear_free(peerP);
        if(peerPSize <= 0) {
            xmlSecInternalError("BN_num_bytes(peer DH P)", NULL);
            goto done;
        }
        expectedSecretLen = (xmlSecSize)peerPSize;
#endif /* defined(XMLSEC_OPENSSL_API_111) */
    }
#endif /* XMLSEC_NO_DH */

    /* validate the secret size reported by the size query above against
     * the expected length derived above */
    if((expectedSecretLen != 0) && (fullSecretSize != expectedSecretLen)) {
        char expectedLenStr[32];

        ret = xmlStrPrintf(BAD_CAST expectedLenStr, sizeof(expectedLenStr), XMLSEC_SIZE_FMT, expectedSecretLen);
        if(ret < 0) {
            xmlSecInternalError("xmlStrPrintf", NULL);
            goto done;
        }
        xmlSecInvalidSizeDataError("EVP_PKEY_derive secret size", fullSecretSize, expectedLenStr, NULL);
        goto done;
    }

    /* allocate buffer */
    ret = xmlSecBufferSetSize(secret, fullSecretSize);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetSize", NULL, "size=" XMLSEC_SIZE_FMT, fullSecretSize);
        goto done;
    }
    secretData = xmlSecBufferGetData(secret);
    if(secretData == NULL) {
        xmlSecInternalError("xmlSecBufferGetData", NULL);
        goto done;
    }

    /* derive the shared secret */
    ret = EVP_PKEY_derive(pKeyCtx, secretData, &secretSize);
    if(ret != 1) {
        xmlSecOpenSSLError("EVP_PKEY_derive", NULL);
        goto done;
    }
    if((secretSize == 0) || (secretSize > fullSecretSize)) {
        /* defensive: the size must match the size query above; if it
         * does not, the library misbehaved, not the key material */
        xmlSecInternalError3("EVP_PKEY_derive secret size", NULL,
            "size=" XMLSEC_SIZE_FMT " expected<=" XMLSEC_SIZE_FMT,
            secretSize, fullSecretSize);
        goto done;
    }

    /*
     * For DH, DH_compute_key() strips leading zero bytes, so
     * EVP_PKEY_derive() may report a size smaller than the group modulus
     * size, with the secret left-justified at the front of the buffer
     * (OpenSSL zeroes the trailing bytes, but the API does not
     * document this); ECDH and XDH secrets are
     * always reported at the full field/key width (OpenSSL left-pads
     * the ECDH shared X coordinate to the field size), so the padding
     * below is a defensive no-op for them. xmlenc-core1 requires the
     * shared secret as a fixed-width, left-padded octet string (as the
     * sibling GnuTLS and NSS backends enforce), so the padding below
     * right-justifies (left-pads with zero bytes) the secret to the
     * full size reported by the size query.
     */
    if(secretSize < fullSecretSize) {
        memmove(secretData + (fullSecretSize - secretSize), secretData, secretSize);
        memset(secretData, 0, fullSecretSize - secretSize);
    }

#ifndef XMLSEC_NO_XDH
    /*
     * Reject an all-zero shared secret for X25519/X448. Unlike the EC and
     * DH peer keys (validated explicitly on OpenSSL < 3.0 and via
     * EVP_PKEY_derive_set_peer() on 3.0+), OpenSSL does not validate the
     * XDH peer public value at all, and a peer key lying in a small-order
     * subgroup (X25519 has cofactor 8, X448 has cofactor 4) forces the
     * shared secret into a tiny, fully known set; the all-zero result is
     * the most visible case of that (RFC 7748 §6.1 recommends checking
     * for it, TLS 1.3 RFC 8446 §7.4.2 makes rejecting it mandatory). The
     * sibling GnuTLS backend rejects identity shared secrets as well.
     * Note that a full rejection of all low-order peer points would
     * require curve-specific peer-value checks that OpenSSL does not
     * expose, so a small-order peer point that produces a non-zero secret
     * is not caught here.
     */
    if(
        xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformX25519Id) ||
        xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformX448Id)
    ) {
        xmlSecSize ii;
        int allZero = 1;

        for(ii = 0; ii < fullSecretSize; ++ii) {
            if(secretData[ii] != 0) {
                allZero = 0;
                break;
            }
        }
        if(allZero != 0) {
            xmlSecInvalidDataError("Invalid peer key agreement public key: the derived shared secret is all zeros", NULL);
            goto done;
        }
    }
#endif /* XMLSEC_NO_XDH */

    /* success */
    res = 0;

done:
    if(pKeyCtx != NULL) {
        EVP_PKEY_CTX_free(pKeyCtx);
    }
    return(res);
}

/* Helper macros to define the key agreement transform klass */

#define XMLSEC_OPENSSL_KEY_AGREEMENT_KLASS_EX(name, transformName, transformHref)                                    \
static xmlSecTransformKlass xmlSecOpenSSL ## name ## Klass = {                                                       \
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */                                           \
    xmlSecOpenSSLKeyAgreementSize,              /* xmlSecSize objSize */                                             \
    transformName,                              /* const xmlChar* name; */                                           \
    transformHref,                              /* const xmlChar* href; */                                           \
    xmlSecTransformUsageAgreementMethod,        /* xmlSecTransformUsage usage; */                                    \
    xmlSecOpenSSLKeyAgreementInitialize,        /* xmlSecTransformInitializeMethod initialize; */                    \
    xmlSecOpenSSLKeyAgreementFinalize,          /* xmlSecTransformFinalizeMethod finalize; */                        \
    xmlSecOpenSSLKeyAgreementNodeRead,          /* xmlSecTransformNodeReadMethod readNode; */                        \
    xmlSecOpenSSLKeyAgreementNodeWrite,         /* xmlSecTransformNodeWriteMethod writeNode; */                      \
    xmlSecOpenSSLKeyAgreementSetKeyReq,         /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */             \
    xmlSecOpenSSLKeyAgreementSetKey,            /* xmlSecTransformSetKeyMethod setKey; */                            \
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */                            \
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */                  \
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */                          \
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */                            \
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */                          \
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */                            \
    xmlSecOpenSSLKeyAgreementExecute,           /* xmlSecTransformExecuteMethod execute; */                          \
    NULL,                                       /* void* reserved0; */                                               \
    NULL,                                       /* void* reserved1; */                                               \
};

#define XMLSEC_OPENSSL_KEY_AGREEMENT_KLASS(name)                                                        \
    XMLSEC_OPENSSL_KEY_AGREEMENT_KLASS_EX(name, xmlSecName ## name, xmlSecHref ## name)

#ifndef XMLSEC_NO_EC

/******************************************************************************
 *
 * ECDH KeyAgreement transform klass.
 * - OpenSSL doc: https://wiki.openssl.org/index.php/Elliptic_Curve_Diffie_Hellman
 * - XMLEnc spec: https://www.w3.org/TR/xmlenc-core1/#sec-ECDH-ES
 *
 *****************************************************************************/

/******************************************************************************
 *
 * Ecdh key agreement algorithm
 *
 *****************************************************************************/
XMLSEC_OPENSSL_KEY_AGREEMENT_KLASS(Ecdh)

/**
 * @brief The ECDH key agreement transform klass.
 * @return the ECDH key agreement transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformEcdhGetKlass(void) {
    return(&xmlSecOpenSSLEcdhKlass);
}

#endif /* XMLSEC_NO_EC */


#ifndef XMLSEC_NO_DH

/******************************************************************************
 *
 * DH KeyAgreement transform klass.
 * - OpenSSL doc: https://wiki.openssl.org/index.php/Diffie_Hellman
 * - XMLEnc spec: https://www.w3.org/TR/xmlenc-core1/#sec-DHKeyAgreementExplicitKDF
 *
 *****************************************************************************/

/******************************************************************************
 *
 * Dh key agreement algorithm
 *
 *****************************************************************************/
XMLSEC_OPENSSL_KEY_AGREEMENT_KLASS_EX(Dh, xmlSecNameDhEs, xmlSecHrefDhEs)

/**
 * @brief The DH key agreement transform klass.
 * @return the DH key agreement transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformDhEsGetKlass(void) {
    return(&xmlSecOpenSSLDhKlass);
}

#endif /* XMLSEC_NO_DH */


#ifndef XMLSEC_NO_XDH

/******************************************************************************
 *
 * XDH KeyAgreement transform klass (X25519 and X448)
 *
 *****************************************************************************/

/* X25519 Transform Klass */
XMLSEC_OPENSSL_KEY_AGREEMENT_KLASS(X25519)

/**
 * @brief The X25519 key agreement transform klass.
 * @return the X25519 key agreement transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformX25519GetKlass(void) {
    return(&xmlSecOpenSSLX25519Klass);
}

/* X448 Transform Klass */
XMLSEC_OPENSSL_KEY_AGREEMENT_KLASS(X448)

/**
 * @brief The X448 key agreement transform klass.
 * @return the X448 key agreement transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformX448GetKlass(void) {
    return(&xmlSecOpenSSLX448Klass);
}

#endif /* XMLSEC_NO_XDH */

#else /* !defined(XMLSEC_NO_EC) || !defined(XMLSEC_NO_DH) || !defined(XMLSEC_NO_XDH) */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* !defined(XMLSEC_NO_EC) || !defined(XMLSEC_NO_DH) || !defined(XMLSEC_NO_XDH) */
