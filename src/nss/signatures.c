/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 * Copyright (c) 2003 America Online, Inc.  All rights reserved.
 */
/**
 * @addtogroup xmlsec_nss_crypto
 * @brief Signatures implementation for NSS.
 */
#include "globals.h"

#include <string.h>

#include <cryptohi.h>
#include <keyhi.h>
#include <sechash.h>
#include <secerr.h>
#include <prmem.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>
#include <xmlsec/transforms.h>
#include <xmlsec/errors.h>
#include <xmlsec/private.h>

#include <xmlsec/nss/crypto.h>
#include <xmlsec/nss/pkikeys.h>

#include "../cast_helpers.h"
#include "../transform_helpers.h"

/******************************************************************************
 *
 * Internal NSS signatures ctx
 *
 *****************************************************************************/
typedef struct _xmlSecNssSignatureCtx   xmlSecNssSignatureCtx,
                                        *xmlSecNssSignatureCtxPtr;
struct _xmlSecNssSignatureCtx {
    xmlSecKeyDataId     keyId;
    SECOidTag           alg;

    /* RSA-PSS */
    SECAlgorithmID      algId;
    PLArenaPool*        arena;
    SECOidTag           pssHashAlgTag;
    SECOidTag           pssMaskAlgTag;
    unsigned int        pssSaltLength;

    /* ML-DSA and EdDSA use PK11 APIs directly without streaming contexts
     * and require the complete signed data in a buffer */
    xmlSecBuffer        preSignBuffer;

    int                 isEdDSA;
    int                 isMlDsa;
    xmlSecBufferPtr     signatureContext;

    union {
        struct {
            SGNContext         *sigctx;
            SECKEYPrivateKey   *privkey;
        } sig;

        struct {
            VFYContext         *vfyctx;
            SECKEYPublicKey    *pubkey;
        } vfy;
    } u;
};

/******************************************************************************
 *
 * Signature transforms
 *
 *****************************************************************************/
XMLSEC_TRANSFORM_DECLARE(NssSignature, xmlSecNssSignatureCtx)
#define xmlSecNssSignatureSize XMLSEC_TRANSFORM_SIZE(NssSignature)

static int      xmlSecNssSignatureCheckId               (xmlSecTransformPtr transform);
static int      xmlSecNssSignatureInitialize            (xmlSecTransformPtr transform);
static void     xmlSecNssSignatureFinalize              (xmlSecTransformPtr transform);
static int      xmlSecNssSignatureSetKeyReq             (xmlSecTransformPtr transform,
                                                                 xmlSecKeyReqPtr keyReq);
static int      xmlSecNssSignatureSetKey                        (xmlSecTransformPtr transform,
                                                                 xmlSecKeyPtr key);
static int      xmlSecNssSignatureVerify                        (xmlSecTransformPtr transform,
                                                                 const xmlSecByte* data,
                                                                 xmlSecSize dataSize,
                                                                 xmlSecTransformCtxPtr transformCtx);
static int      xmlSecNssSignatureExecute               (xmlSecTransformPtr transform,
                                                                 int last,
                                                                 xmlSecTransformCtxPtr transformCtx);

static int
xmlSecNssSignatureCheckId(xmlSecTransformPtr transform) {
#ifndef XMLSEC_NO_DSA
#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformDsaSha1Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA1 */
#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformDsaSha256Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA256 */
#endif /* XMLSEC_NO_DSA */

#ifndef XMLSEC_NO_EC
#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformEcdsaSha1Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA1 */
#ifndef XMLSEC_NO_SHA224
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformEcdsaSha224Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA224 */
#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformEcdsaSha256Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA256 */
#ifndef XMLSEC_NO_SHA384
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformEcdsaSha384Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA384 */
#ifndef XMLSEC_NO_SHA512
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformEcdsaSha512Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA512 */
#endif /* XMLSEC_NO_EC */

#ifndef XMLSEC_NO_EDDSA
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformEdDSAEd25519Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_EDDSA */

#ifndef XMLSEC_NO_MLDSA
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformMLDSA44Id)) {
        return(1);
    }
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformMLDSA65Id)) {
        return(1);
    }
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformMLDSA87Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_MLDSA */

#ifndef XMLSEC_NO_RSA

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaSha1Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA224
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaSha224Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA224 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaSha256Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaSha384Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaSha512Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaPssSha1Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA224
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaPssSha224Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA224 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaPssSha256Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaPssSha384Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaPssSha512Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA512 */

#endif /* XMLSEC_NO_RSA */

    return(0);
}

static int
xmlSecNssSignatureInitialize(xmlSecTransformPtr transform) {
    xmlSecNssSignatureCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecNssSignatureCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssSignatureSize), -1);
    ctx = xmlSecNssSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    memset(ctx, 0, sizeof(xmlSecNssSignatureCtx));

#ifndef XMLSEC_NO_DSA
#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformDsaSha1Id)) {
        ctx->keyId      = xmlSecNssKeyDataDsaId;
        /* This creates a signature which is ASN1 encoded */
        ctx->alg        = SEC_OID_ANSIX9_DSA_SIGNATURE_WITH_SHA1_DIGEST;
    } else
#endif /* XMLSEC_NO_SHA1 */
#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformDsaSha256Id)) {
        ctx->keyId      = xmlSecNssKeyDataDsaId;
        /* This creates a signature which is ASN1 encoded. Note that the DSA
         * key order q size is checked in xmlSecNssSignatureSetKey(): only the
         * officially supported (2048, 256) and (3072, 256) parameter sets are
         * accepted for this transform (XMLDSIG11 Section 6.4.1); the
         * (2048, 224) set is not used by the specification */
        ctx->alg        = SEC_OID_NIST_DSA_SIGNATURE_WITH_SHA256_DIGEST;
    } else
#endif /* XMLSEC_NO_SHA256 */
#endif /* XMLSEC_NO_DSA */

#ifndef XMLSEC_NO_EC
#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformEcdsaSha1Id)) {
        ctx->keyId = xmlSecNssKeyDataEcId;
        /* This creates a signature which is ASN1 encoded */
        ctx->alg = SEC_OID_ANSIX962_ECDSA_SHA1_SIGNATURE;
    } else
#endif /* XMLSEC_NO_SHA1 */
#ifndef XMLSEC_NO_SHA224
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformEcdsaSha224Id)) {
        ctx->keyId = xmlSecNssKeyDataEcId;
        /* This creates a signature which is ASN1 encoded */
        ctx->alg = SEC_OID_ANSIX962_ECDSA_SHA224_SIGNATURE;
    } else
#endif /* XMLSEC_NO_SHA224 */
#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformEcdsaSha256Id)) {
        ctx->keyId = xmlSecNssKeyDataEcId;
        /* This creates a signature which is ASN1 encoded */
        ctx->alg = SEC_OID_ANSIX962_ECDSA_SHA256_SIGNATURE;
    } else
#endif /* XMLSEC_NO_SHA256 */
#ifndef XMLSEC_NO_SHA384
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformEcdsaSha384Id)) {
        ctx->keyId = xmlSecNssKeyDataEcId;
        /* This creates a signature which is ASN1 encoded */
        ctx->alg = SEC_OID_ANSIX962_ECDSA_SHA384_SIGNATURE;
    } else
#endif /* XMLSEC_NO_SHA384 */
#ifndef XMLSEC_NO_SHA512
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformEcdsaSha512Id)) {
        ctx->keyId = xmlSecNssKeyDataEcId;
        /* This creates a signature which is ASN1 encoded */
        ctx->alg = SEC_OID_ANSIX962_ECDSA_SHA512_SIGNATURE;
    } else
#endif /* XMLSEC_NO_SHA512 */
#endif /* XMLSEC_NO_EC */

#ifndef XMLSEC_NO_EDDSA
    /* EdDSA uses its own internally defined hash so no need to have digest here */
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformEdDSAEd25519Id)) {
        ctx->keyId      = xmlSecNssKeyDataEdDSAId;
        ctx->alg        = SEC_OID_ED25519_SIGNATURE;
        ctx->isEdDSA    = 1;
    } else
#endif /* XMLSEC_NO_EDDSA */

#ifndef XMLSEC_NO_MLDSA
    /* ML-DSA uses its own internally defined hash so no need to have digest here */
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformMLDSA44Id)) {
        ctx->keyId      = xmlSecNssKeyDataMLDSAId;
        ctx->alg        = SEC_OID_ML_DSA_44;
        ctx->isMlDsa    = 1;
    } else if(xmlSecTransformCheckId(transform, xmlSecNssTransformMLDSA65Id)) {
        ctx->keyId      = xmlSecNssKeyDataMLDSAId;
        ctx->alg        = SEC_OID_ML_DSA_65;
        ctx->isMlDsa    = 1;
    } else if(xmlSecTransformCheckId(transform, xmlSecNssTransformMLDSA87Id)) {
        ctx->keyId      = xmlSecNssKeyDataMLDSAId;
        ctx->alg        = SEC_OID_ML_DSA_87;
        ctx->isMlDsa    = 1;
    } else
#endif /* XMLSEC_NO_MLDSA */

#ifndef XMLSEC_NO_RSA

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaSha1Id)) {
        ctx->keyId      = xmlSecNssKeyDataRsaId;
        ctx->alg        = SEC_OID_PKCS1_SHA1_WITH_RSA_ENCRYPTION;
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA224
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaSha224Id)) {
        ctx->keyId      = xmlSecNssKeyDataRsaId;
        ctx->alg        = SEC_OID_PKCS1_SHA224_WITH_RSA_ENCRYPTION;
    } else
#endif /* XMLSEC_NO_SHA224 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaSha256Id)) {
        ctx->keyId      = xmlSecNssKeyDataRsaId;
        ctx->alg        = SEC_OID_PKCS1_SHA256_WITH_RSA_ENCRYPTION;
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaSha384Id)) {
        ctx->keyId      = xmlSecNssKeyDataRsaId;
        ctx->alg        = SEC_OID_PKCS1_SHA384_WITH_RSA_ENCRYPTION;
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaSha512Id)) {
        ctx->keyId      = xmlSecNssKeyDataRsaId;
        ctx->alg        = SEC_OID_PKCS1_SHA512_WITH_RSA_ENCRYPTION;
    } else
#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaPssSha1Id)) {
        ctx->keyId         = xmlSecNssKeyDataRsaId;
        ctx->alg           = SEC_OID_PKCS1_RSA_PSS_SIGNATURE;
        ctx->pssHashAlgTag = SEC_OID_SHA1;
        ctx->pssMaskAlgTag = SEC_OID_SHA1;
        ctx->pssSaltLength = HASH_ResultLenByOidTag(SEC_OID_SHA1); /* The default salt length is the length of the hash function */

    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA224
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaPssSha224Id)) {
        ctx->keyId         = xmlSecNssKeyDataRsaId;
        ctx->alg           = SEC_OID_PKCS1_RSA_PSS_SIGNATURE;
        ctx->pssHashAlgTag = SEC_OID_SHA224;
        ctx->pssMaskAlgTag = SEC_OID_SHA224;
        ctx->pssSaltLength = HASH_ResultLenByOidTag(SEC_OID_SHA224); /* The default salt length is the length of the hash function */

    } else
#endif /* XMLSEC_NO_SHA224 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaPssSha256Id)) {
        ctx->keyId         = xmlSecNssKeyDataRsaId;
        ctx->alg           = SEC_OID_PKCS1_RSA_PSS_SIGNATURE;
        ctx->pssHashAlgTag = SEC_OID_SHA256;
        ctx->pssMaskAlgTag = SEC_OID_SHA256;
        ctx->pssSaltLength = HASH_ResultLenByOidTag(SEC_OID_SHA256); /* The default salt length is the length of the hash function */

    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaPssSha384Id)) {
        ctx->keyId         = xmlSecNssKeyDataRsaId;
        ctx->alg           = SEC_OID_PKCS1_RSA_PSS_SIGNATURE;
        ctx->pssHashAlgTag = SEC_OID_SHA384;
        ctx->pssMaskAlgTag = SEC_OID_SHA384;
        ctx->pssSaltLength = HASH_ResultLenByOidTag(SEC_OID_SHA384); /* The default salt length is the length of the hash function */

    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformRsaPssSha512Id)) {
        ctx->keyId         = xmlSecNssKeyDataRsaId;
        ctx->alg           = SEC_OID_PKCS1_RSA_PSS_SIGNATURE;
        ctx->pssHashAlgTag = SEC_OID_SHA512;
        ctx->pssMaskAlgTag = SEC_OID_SHA512;
        ctx->pssSaltLength = HASH_ResultLenByOidTag(SEC_OID_SHA512); /* The default salt length is the length of the hash function */

    } else
#endif /* XMLSEC_NO_SHA512 */

#endif /* XMLSEC_NO_RSA */

    if(1) {
        xmlSecInvalidTransformError(transform);
        return(-1);
    }

    ctx->arena = PORT_NewArena(DER_DEFAULT_CHUNKSIZE);
    if (!ctx->arena) {
        xmlSecNssError("PORT_NewArena", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* EdDSA and ML-DSA need a buffer for message data: NSS provides no
     * incremental sign/verify context for these algorithms, so the entire
     * document is accumulated here and signed/verified in a single one-shot
     * PK11_Sign/PK11_SignWithMechanism/PK11_Verify/PK11_VerifyWithMechanism
     * call; for large documents this doubles peak memory compared to the
     * streaming SGN/VFY contexts used for the other algorithms */
    if ((ctx->isEdDSA != 0) || (ctx->isMlDsa != 0)) {
        ret = xmlSecBufferInitialize(&(ctx->preSignBuffer), 0);
        if (ret < 0) {
            xmlSecInternalError("xmlSecBufferInitialize", xmlSecTransformGetName(transform));
            PORT_FreeArena(ctx->arena, PR_FALSE);
            ctx->arena = NULL;
            return(-1);
        }
        ctx->preSignBuffer.allocMode = xmlSecAllocModeDouble; /* this buffer accumulates the whole message and might need to grow */
    }

    return(0);
}

static void
xmlSecNssSignatureFinalize(xmlSecTransformPtr transform) {
    xmlSecNssSignatureCtxPtr ctx;

    xmlSecAssert(xmlSecNssSignatureCheckId(transform));
    xmlSecAssert(xmlSecTransformCheckSize(transform, xmlSecNssSignatureSize));

    ctx = xmlSecNssSignatureGetCtx(transform);
    xmlSecAssert(ctx != NULL);

    if (transform->operation == xmlSecTransformOperationSign) {
        if (ctx->u.sig.sigctx != NULL) {
            SGN_DestroyContext(ctx->u.sig.sigctx, PR_TRUE);
            ctx->u.sig.sigctx = NULL;
        }
        if (ctx->u.sig.privkey != NULL) {
            SECKEY_DestroyPrivateKey(ctx->u.sig.privkey);
            ctx->u.sig.privkey = NULL;
        }
    } else if (transform->operation == xmlSecTransformOperationVerify) {
        if (ctx->u.vfy.vfyctx != NULL) {
            VFY_DestroyContext(ctx->u.vfy.vfyctx, PR_TRUE);
            ctx->u.vfy.vfyctx = NULL;
        }
        if (ctx->u.vfy.pubkey != NULL) {
            SECKEY_DestroyPublicKey(ctx->u.vfy.pubkey);
            ctx->u.vfy.pubkey = NULL;
        }
    } else if (transform->operation != xmlSecTransformOperationNone) {
        xmlSecInternalError("invalid transform operation", xmlSecTransformGetName(transform));
        /* ignore error and continue cleanup */
    }

    if(ctx->arena != NULL) {
        PORT_FreeArena(ctx->arena, PR_FALSE);
    }

    if ((ctx->isEdDSA != 0) || (ctx->isMlDsa != 0)) {
        xmlSecBufferFinalize(&(ctx->preSignBuffer));
    }
    if (ctx->signatureContext != NULL) {
        xmlSecBufferDestroy(ctx->signatureContext);
        ctx->signatureContext = NULL;
    }

    memset(ctx, 0, sizeof(xmlSecNssSignatureCtx));
}

static SECItem*
xmlSecNssSignatureCreatePssParams(xmlSecNssSignatureCtxPtr ctx) {
    SECKEYRSAPSSParams params;
    SECAlgorithmID maskHashAlg;
    SECItem *maskHashAlgItem;
    SECItem *saltLengthItem;
    long saltLength;
    SECStatus rv;
    SECItem* res;

    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(ctx->arena != NULL, NULL);
    xmlSecAssert2(ctx->pssSaltLength > 0, NULL);

    PORT_Memset(&params, 0, sizeof(SECKEYRSAPSSParams));

    /* pss hash algorithm */
    params.hashAlg = (SECAlgorithmID *)PORT_ArenaZAlloc(ctx->arena, sizeof(SECAlgorithmID));
    if(params.hashAlg == NULL) {
        xmlSecNssError("PORT_ArenaZAlloc(hashAlg)", NULL);
        return(NULL);
    }
    rv = SECOID_SetAlgorithmID(ctx->arena, params.hashAlg, ctx->pssHashAlgTag, NULL);
    if(rv != SECSuccess) {
        xmlSecNssError("SECOID_SetAlgorithmID(hashAlg)", NULL);
        return(NULL);
    }

    /* pss mask mgf1 hash algorithm */
    PORT_Memset(&maskHashAlg, 0, sizeof(maskHashAlg));
    rv = SECOID_SetAlgorithmID(ctx->arena, &maskHashAlg, ctx->pssMaskAlgTag, NULL);
    if(rv != SECSuccess) {
        xmlSecNssError("SECOID_SetAlgorithmID(maskHashAlg)", NULL);
        return(NULL);
    }
    maskHashAlgItem = SEC_ASN1EncodeItem(ctx->arena, NULL, &maskHashAlg, SEC_ASN1_GET(SECOID_AlgorithmIDTemplate));
    if(maskHashAlgItem == NULL) {
        xmlSecNssError("SEC_ASN1EncodeItem(maskHashAlg)", NULL);
        return(NULL);
    }

    params.maskAlg = (SECAlgorithmID *)PORT_ArenaZAlloc(ctx->arena, sizeof(SECAlgorithmID));
    if(params.maskAlg == NULL) {
        xmlSecNssError("PORT_ArenaZAlloc(maskAlg)", NULL);
        return(NULL);
    }
    rv = SECOID_SetAlgorithmID(ctx->arena, params.maskAlg, SEC_OID_PKCS1_MGF1, maskHashAlgItem);
    if(rv != SECSuccess) {
        xmlSecNssError("SECOID_SetAlgorithmID(maskAlg)", NULL);
        return(NULL);
    }

    /* salt length */
    XMLSEC_SAFE_CAST_UINT_TO_LONG(ctx->pssSaltLength, saltLength, return(NULL), NULL);
    saltLengthItem = SEC_ASN1EncodeInteger(ctx->arena, &(params.saltLength), saltLength);
    if(saltLengthItem != &(params.saltLength)) {
        xmlSecNssError("SEC_ASN1EncodeInteger(saltLength)", NULL);
        return(NULL);
    }

    /* done */
    res = SEC_ASN1EncodeItem(ctx->arena, NULL, &params, SEC_ASN1_GET(SECKEY_RSAPSSParamsTemplate));
    if(res == NULL) {
        xmlSecNssError("SEC_ASN1EncodeItem(params)", NULL);
        return(NULL);
    }

    /* success */
    return(res);
}

static int
xmlSecNssSignatureCreatePssAlgId(xmlSecNssSignatureCtxPtr ctx) {
    SECItem* params;
    SECStatus rv;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->arena != NULL, -1);

    /* note: this is re-run on every SetKey and each run allocates the PSS
     * params and algorithm ID in the context arena, which is only freed in
     * Finalize; SetKey is called once per transform in practice, so the
     * accumulation is negligible */
    params = xmlSecNssSignatureCreatePssParams(ctx);
    if (params == NULL) {
        xmlSecInternalError("xmlSecNssSignatureCreatePssParams", NULL);
        return(-1);
    }

    PORT_Memset(&(ctx->algId), 0, sizeof(ctx->algId));
    rv = SECOID_SetAlgorithmID(ctx->arena, &(ctx->algId), ctx->alg, params);
    if (rv != SECSuccess) {
        xmlSecNssError("SECOID_SetAlgorithmID", NULL);
        return(-1);
    }

    /* success */
    return(0);
}

#ifndef XMLSEC_NO_DSA
/* only officially supported DSA parameter sets are accepted (XMLDSIG11
 * Section 6.4.1): DSA-SHA1 is defined for the (1024, 160) set only and
 * DSA-SHA256 for the (2048, 256) and (3072, 256) sets only; the
 * (2048, 224) set is not used by the specification, so the key order q
 * size must match the requirement of this transform */
static int
xmlSecNssSignatureCheckDsaKeyQSize(xmlSecTransformPtr transform, xmlSecKeyDataPtr key_data) {
    SECKEYPublicKey* pubkey;
    int expectedBits = 0;
    int qBits;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(key_data != NULL, -1);

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformDsaSha1Id)) {
        expectedBits = 160;
    } else
#endif /* XMLSEC_NO_SHA1 */
#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformDsaSha256Id)) {
        expectedBits = 256;
    } else
#endif /* XMLSEC_NO_SHA256 */
    {
        xmlSecInternalError("unexpected DSA signature transform", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* the key data always holds the public key part: it is derived from
     * the private key when needed */
    pubkey = xmlSecNssPKIKeyDataGetPubKey(key_data);
    if(pubkey == NULL) {
        xmlSecInternalError("xmlSecNssPKIKeyDataGetPubKey", xmlSecTransformGetName(transform));
        return(-1);
    }

    if(pubkey->keyType != dsaKey) {
        xmlSecInternalError2("DSA signature transform got a key of an unexpected type",
            xmlSecTransformGetName(transform),
            "keyType=%u", (unsigned int)pubkey->keyType);
        SECKEY_DestroyPublicKey(pubkey);
        return(-1);
    }

    /* SECKEY_SignatureLen() returns the DSA signature length in bytes, i.e.
     * twice the stored byte length of the key order q, so half of it converted
     * to bits is the q size. Note that this is the raw stored length, not the
     * exact significant size of q: if q is stored with a leading zero byte
     * (possible when the public key is derived from a PKCS#11 token
     * CKA_SUBPRIME attribute), the size is overestimated by 8 bits and such
     * a key is rejected here. This is consistent with the NSS verification
     * code, which computes the expected signature length from the raw q byte
     * length, while the freebl DSA verification code demands the length
     * computed from the significant q bytes, so keys with a padded q value
     * fail to verify in NSS anyway. */
    qBits = (int)((SECKEY_SignatureLen(pubkey) / 2) * 8);
    if(qBits != expectedBits) {
        xmlSecOtherError3(XMLSEC_ERRORS_R_INVALID_KEY_DATA, xmlSecTransformGetName(transform),
            "DSA key order q size (%d bits) does not match the %d bits required by this transform; "
            "only officially supported DSA parameter sets are accepted", qBits, expectedBits);
        SECKEY_DestroyPublicKey(pubkey);
        return(-1);
    }

    /* success */
    SECKEY_DestroyPublicKey(pubkey);
    return(0);
}
#endif /* XMLSEC_NO_DSA */

static int
xmlSecNssSignatureSetKey(xmlSecTransformPtr transform, xmlSecKeyPtr key) {
    xmlSecNssSignatureCtxPtr ctx;
    xmlSecKeyDataPtr value;
    int ret;

    xmlSecAssert2(xmlSecNssSignatureCheckId(transform), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationSign) || (transform->operation == xmlSecTransformOperationVerify), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssSignatureSize), -1);
    xmlSecAssert2(key != NULL, -1);

    ctx = xmlSecNssSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->arena != NULL, -1);
    xmlSecAssert2(ctx->keyId != NULL, -1);
    xmlSecAssert2(xmlSecKeyCheckId(key, ctx->keyId), -1);

    value = xmlSecKeyGetValue(key);
    xmlSecAssert2(value != NULL, -1);

#ifndef XMLSEC_NO_DSA
    /* reject DSA keys whose order q size does not match the officially
     * supported parameter sets for this transform */
    if(ctx->keyId == xmlSecNssKeyDataDsaId) {
        ret = xmlSecNssSignatureCheckDsaKeyQSize(transform, value);
        if(ret < 0) {
            return(-1);
        }
    }
#endif /* XMLSEC_NO_DSA */

    if (transform->operation == xmlSecTransformOperationSign) {
        if (ctx->u.sig.sigctx) {
            SGN_DestroyContext(ctx->u.sig.sigctx, PR_TRUE);
            ctx->u.sig.sigctx = NULL;
        }
        if (ctx->u.sig.privkey) {
            SECKEY_DestroyPrivateKey(ctx->u.sig.privkey);
            ctx->u.sig.privkey = NULL;
        }

        ctx->u.sig.privkey = xmlSecNssPKIKeyDataGetPrivKey(value);
        if(ctx->u.sig.privkey == NULL) {
            xmlSecInternalError("xmlSecNssPKIKeyDataGetPrivKey", xmlSecTransformGetName(transform));
            return(-1);
        }

        /* EdDSA and ML-DSA use PK11 APIs directly, no streaming context needed */
        if (ctx->isEdDSA) {
            /* Nothing to do here, will sign in Execute */
        } else if (ctx->isMlDsa) {
            int signatureLen;
            unsigned int expectedSignatureLen;

            /* ML-DSA: the private key has no parameter set getter, so verify
             * that the parameter set matches the transform variant by comparing
             * the signature length */
            if (ctx->alg == SEC_OID_ML_DSA_44) {
                expectedSignatureLen = ML_DSA_44_SIGNATURE_LEN;
            } else if (ctx->alg == SEC_OID_ML_DSA_65) {
                expectedSignatureLen = ML_DSA_65_SIGNATURE_LEN;
            } else { /* ctx->alg == SEC_OID_ML_DSA_87 */
                expectedSignatureLen = ML_DSA_87_SIGNATURE_LEN;
            }
            signatureLen = PK11_SignatureLen(ctx->u.sig.privkey);
            if (signatureLen <= 0) {
                xmlSecNssError("PK11_SignatureLen", xmlSecTransformGetName(transform));
                return(-1);
            }
            if ((unsigned int)signatureLen != expectedSignatureLen) {
                xmlSecInternalError3("ML-DSA private key parameter set mismatch",
                    xmlSecTransformGetName(transform),
                    "signatureLen=%d expectedSignatureLen=%u", signatureLen, expectedSignatureLen);
                return(-1);
            }
        } else if(ctx->alg == SEC_OID_PKCS1_RSA_PSS_SIGNATURE) {
            ret = xmlSecNssSignatureCreatePssAlgId(ctx);
            if (ret != 0) {
                xmlSecInternalError("xmlSecNssSignatureCreatePssAlgId", xmlSecTransformGetName(transform));
                return(-1);
            }

            ctx->u.sig.sigctx = SGN_NewContextWithAlgorithmID(&(ctx->algId), ctx->u.sig.privkey);
            if (ctx->u.sig.sigctx == NULL) {
                xmlSecNssError("SGN_NewContextWithAlgorithmID", xmlSecTransformGetName(transform));
                return(-1);
            }
        } else {
            ctx->u.sig.sigctx = SGN_NewContext(ctx->alg, ctx->u.sig.privkey);
            if (ctx->u.sig.sigctx == NULL) {
                xmlSecNssError("SGN_NewContext", xmlSecTransformGetName(transform));
                return(-1);
            }
        }
    } else {
        if (ctx->u.vfy.vfyctx != NULL) {
            VFY_DestroyContext(ctx->u.vfy.vfyctx, PR_TRUE);
            ctx->u.vfy.vfyctx = NULL;
        }
        if (ctx->u.vfy.pubkey != NULL) {
            SECKEY_DestroyPublicKey(ctx->u.vfy.pubkey);
            ctx->u.vfy.pubkey = NULL;
        }

        ctx->u.vfy.pubkey = xmlSecNssPKIKeyDataGetPubKey(value);
        if(ctx->u.vfy.pubkey == NULL) {
            xmlSecInternalError("xmlSecNssPKIKeyDataGetPubKey",
                                xmlSecTransformGetName(transform));
            return(-1);
        }

        /* EdDSA and ML-DSA use PK11 APIs directly, no streaming context needed */
        if (ctx->isEdDSA) {
            /* Nothing to do here, will verify in Verify */
        } else if (ctx->isMlDsa) {
            /* ML-DSA: verify that the public key is an ML-DSA key and that its
             * parameter set matches the transform variant */
            if (ctx->u.vfy.pubkey->keyType != mldsaKey) {
                xmlSecInternalError2("ML-DSA public key has an unexpected key type",
                    xmlSecTransformGetName(transform),
                    "keyType=%u", (unsigned int)ctx->u.vfy.pubkey->keyType);
                return(-1);
            }
            if (ctx->u.vfy.pubkey->u.mldsa.paramSet != ctx->alg) {
                xmlSecInternalError3("ML-DSA public key parameter set mismatch",
                    xmlSecTransformGetName(transform),
                    "paramSet=%u alg=%u", (unsigned int)ctx->u.vfy.pubkey->u.mldsa.paramSet, (unsigned int)ctx->alg);
                return(-1);
            }
        } else if(ctx->alg == SEC_OID_PKCS1_RSA_PSS_SIGNATURE) {
            ret = xmlSecNssSignatureCreatePssAlgId(ctx);
            if (ret != 0) {
                xmlSecInternalError("xmlSecNssSignatureCreatePssAlgId", xmlSecTransformGetName(transform));
                return(-1);
            }

            ctx->u.vfy.vfyctx = VFY_CreateContextWithAlgorithmID(
                ctx->u.vfy.pubkey,
                NULL,
                &(ctx->algId),
                NULL,
                NULL);
            if (ctx->u.vfy.vfyctx == NULL) {
                xmlSecNssError("VFY_CreateContextWithAlgorithmID", xmlSecTransformGetName(transform));
                return(-1);
            }
        } else {
            ctx->u.vfy.vfyctx = VFY_CreateContext(
                ctx->u.vfy.pubkey,
                NULL,
                ctx->alg,
                NULL);
            if (ctx->u.vfy.vfyctx == NULL) {
                xmlSecNssError("VFY_CreateContext", xmlSecTransformGetName(transform));
                return(-1);
            }
        }
    }

    return(0);
}

static int
xmlSecNssSignatureSetKeyReq(xmlSecTransformPtr transform, xmlSecKeyReqPtr keyReq) {
    xmlSecNssSignatureCtxPtr ctx;

    xmlSecAssert2(xmlSecNssSignatureCheckId(transform), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationSign) || (transform->operation == xmlSecTransformOperationVerify), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssSignatureSize), -1);
    xmlSecAssert2(keyReq != NULL, -1);

    ctx = xmlSecNssSignatureGetCtx(transform);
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

/**
 * @brief Determines if the given algorithm requires a signature which is ASN1 encoded.
 */
static int
xmlSecNssSignatureAlgorithmEncoded(xmlSecTransformCtxPtr transformCtx, SECOidTag alg) {

    /* However, some implementations (e.g. Java) just put the ASN1 structure in the signature
     * and in this case we ALREADY have ASN1
     * https://github.com/lsh123/xmlsec/issues/995 */
    if((transformCtx->flags & XMLSEC_TRANSFORMCTX_FLAGS_SUPPORT_ASN1_SIGNATURE_VALUES) != 0) {
        return(0);
    }

    switch(alg) {
    case SEC_OID_ANSIX9_DSA_SIGNATURE_WITH_SHA1_DIGEST:
    case SEC_OID_NIST_DSA_SIGNATURE_WITH_SHA256_DIGEST:
    case SEC_OID_ANSIX962_ECDSA_SHA1_SIGNATURE:
    case SEC_OID_ANSIX962_ECDSA_SHA224_SIGNATURE:
    case SEC_OID_ANSIX962_ECDSA_SHA256_SIGNATURE:
    case SEC_OID_ANSIX962_ECDSA_SHA384_SIGNATURE:
    case SEC_OID_ANSIX962_ECDSA_SHA512_SIGNATURE:
        return(1);
    default:
        return(0);
    }
}

static int
xmlSecNssSignatureVerify(xmlSecTransformPtr transform,
                        const xmlSecByte* data, xmlSecSize dataSize,
                        xmlSecTransformCtxPtr transformCtx) {
    xmlSecNssSignatureCtxPtr ctx;
    SECStatus status;
    SECItem   signature = { siBuffer, NULL, 0 };

    xmlSecAssert2(xmlSecNssSignatureCheckId(transform), -1);
    xmlSecAssert2(transform->operation == xmlSecTransformOperationVerify, -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssSignatureSize), -1);
    xmlSecAssert2(transform->status == xmlSecTransformStatusFinished, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecNssSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    signature.data = (unsigned char *)data;
    XMLSEC_SAFE_CAST_SIZE_TO_UINT(dataSize, signature.len, return(-1), xmlSecTransformGetName(transform));

    if (ctx->isEdDSA) {
        /* EdDSA: verify using PK11_Verify with the entire message */
        xmlSecSize eddsaDataSize;
        SECItem dataItem = { siBuffer, NULL, 0 };

        /* Ed25519 signatures have a fixed length (RFC 8032). A wrong-length
         * signature would otherwise make NSS fail with SEC_ERROR_INVALID_ARGS,
         * which is not classified as a verification failure below and would
         * abort the run with a processing error. Report it up front as a
         * verification failure, consistent with the DSA/ECDSA odd-length
         * handling. */
        if(signature.len != ED25519_SIGN_LEN) {
            xmlSecOtherError(XMLSEC_ERRORS_R_DATA_NOT_MATCH,
                             xmlSecTransformGetName(transform),
                             "signature verification failed");
            transform->status = xmlSecTransformStatusFail;
            return(0);
        }

        eddsaDataSize = xmlSecBufferGetSize(&(ctx->preSignBuffer));
        XMLSEC_SAFE_CAST_SIZE_TO_UINT(eddsaDataSize, dataItem.len, return(-1), xmlSecTransformGetName(transform));

        dataItem.data = xmlSecBufferGetData(&(ctx->preSignBuffer));
        if((dataItem.len == 0) && (dataItem.data == NULL)) {
            /* empty message: use a valid empty buffer to avoid passing a NULL
             * data pointer to NSS */
            static const xmlSecByte emptyData = 0;
            dataItem.data = (unsigned char *)&emptyData;
        }

        status = PK11_Verify(ctx->u.vfy.pubkey, &signature, &dataItem, NULL);
    } else if (ctx->isMlDsa) {
        /* ML-DSA: verify using PK11_VerifyWithMechanism with the entire message */
        xmlSecSize mldsaDataSize;
        SECItem dataItem = { siBuffer, NULL, 0 };
        CK_SIGN_ADDITIONAL_CONTEXT mldsaParam;
        SECItem mldsaParamItem;
        const SECItem* mldsaParamPtr = NULL;
        unsigned int expectedSignatureLen;

        /* ML-DSA signatures have a fixed length per parameter set
         * (FIPS 204). A wrong-length signature would otherwise make NSS
         * fail with an error outside the verification-failure whitelist
         * below and abort the run with a processing error. Report it up
         * front as a verification failure, consistent with the EdDSA
         * pre-check. */
        if (ctx->alg == SEC_OID_ML_DSA_44) {
            expectedSignatureLen = ML_DSA_44_SIGNATURE_LEN;
        } else if (ctx->alg == SEC_OID_ML_DSA_65) {
            expectedSignatureLen = ML_DSA_65_SIGNATURE_LEN;
        } else { /* ctx->alg == SEC_OID_ML_DSA_87 */
            expectedSignatureLen = ML_DSA_87_SIGNATURE_LEN;
        }
        if (signature.len != expectedSignatureLen) {
            xmlSecOtherError(XMLSEC_ERRORS_R_DATA_NOT_MATCH,
                             xmlSecTransformGetName(transform),
                             "signature verification failed");
            transform->status = xmlSecTransformStatusFail;
            return(0);
        }

        mldsaDataSize = xmlSecBufferGetSize(&(ctx->preSignBuffer));
        XMLSEC_SAFE_CAST_SIZE_TO_UINT(mldsaDataSize, dataItem.len, return(-1), xmlSecTransformGetName(transform));

        dataItem.data = xmlSecBufferGetData(&(ctx->preSignBuffer));
        if((dataItem.len == 0) && (dataItem.data == NULL)) {
            /* empty message: use a valid empty buffer to avoid passing a NULL
             * data pointer to NSS */
            static const xmlSecByte emptyData = 0;
            dataItem.data = (unsigned char *)&emptyData;
        }

        /* an empty (0-byte) context is treated as absent, not passed as a
           zero-length context: per FIPS 204 the signed message is M' = C ||
           M, so an empty context is byte-identical to no context and the
           signatures are the same (the OpenSSL backend passes a zero-length
           context and produces identical signatures). Omitting
           CK_SIGN_ADDITIONAL_CONTEXT is also more conservative, since the
           NSS behavior for ulContextLen == 0 is not exercised by any code
           path */
        if((ctx->signatureContext != NULL) && (xmlSecBufferGetSize(ctx->signatureContext) > 0)) {
            mldsaParam.hedgeVariant = CKH_HEDGE_PREFERRED;
            mldsaParam.pContext = xmlSecBufferGetData(ctx->signatureContext);
            mldsaParam.ulContextLen = xmlSecBufferGetSize(ctx->signatureContext);
            memset(&mldsaParamItem, 0, sizeof(mldsaParamItem));
            mldsaParamItem.type = siBuffer;
            mldsaParamItem.data = (unsigned char*)&mldsaParam;
            mldsaParamItem.len = sizeof(mldsaParam);
            mldsaParamPtr = &mldsaParamItem;
        }

        status = PK11_VerifyWithMechanism(ctx->u.vfy.pubkey, CKM_ML_DSA, mldsaParamPtr, &signature, &dataItem, NULL);
    } else if(xmlSecNssSignatureAlgorithmEncoded(transformCtx, ctx->alg)) {
        /* This creates a signature which is ASN1 encoded */
        SECItem   signatureDer = { siBuffer, NULL, 0 };
        SECStatus statusDer;

        statusDer = DSAU_EncodeDerSigWithLen(&signatureDer, &signature, signature.len);
        if(statusDer != SECSuccess) {
            /* an invalid argument error means the raw signature value is malformed
             * (e.g. it has an odd length); report it as a verification failure
             * instead of a processing error */
            if(PORT_GetError() == PR_INVALID_ARGUMENT_ERROR) {
                xmlSecOtherError(XMLSEC_ERRORS_R_DATA_NOT_MATCH,
                                 xmlSecTransformGetName(transform),
                                 "signature verification failed");
                transform->status = xmlSecTransformStatusFail;
                return(0);
            }
            xmlSecNssError("DSAU_EncodeDerSigWithLen",
                           xmlSecTransformGetName(transform));
            return(-1);
        }
        status = VFY_EndWithSignature(ctx->u.vfy.vfyctx, &signatureDer);
        SECITEM_FreeItem(&signatureDer, PR_FALSE);
    } else {
        status = VFY_EndWithSignature(ctx->u.vfy.vfyctx, &signature);
    }

    if (status != SECSuccess) {
        PRErrorCode err;

        err = PORT_GetError();
        /* SEC_ERROR_BAD_DER means the DSA/ECDSA signature value is malformed
         * (e.g. r or s exceeds the key field size); treat it the same as a
         * plain bad signature */
        if((err == SEC_ERROR_BAD_SIGNATURE) ||
           (err == SEC_ERROR_PKCS7_BAD_SIGNATURE) ||
           (err == SEC_ERROR_BAD_DER)
        ) {
            xmlSecOtherError(XMLSEC_ERRORS_R_DATA_NOT_MATCH,
                             xmlSecTransformGetName(transform),
                             "signature verification failed");
            transform->status = xmlSecTransformStatusFail;
            return(0);
        } else if (ctx->isEdDSA) {
            xmlSecNssError("PK11_Verify",
                           xmlSecTransformGetName(transform));
        } else if (ctx->isMlDsa) {
            xmlSecNssError("PK11_VerifyWithMechanism",
                           xmlSecTransformGetName(transform));
        } else {
            xmlSecNssError("VFY_EndWithSignature",
                           xmlSecTransformGetName(transform));
        }
        return(-1);
    }

    transform->status = xmlSecTransformStatusOk;
    return(0);
}

/* This decodes a DER-encoded signature into its raw (unencoded) form */
static SECItem*
xmlSecNssSignatureDecode(xmlSecNssSignatureCtxPtr ctx, SECItem* signature) {
    int signatureLen;
    unsigned int signatureSize;
    SECItem* res = NULL;

    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(signature != NULL, NULL);

    switch(ctx->alg) {
    case SEC_OID_ANSIX9_DSA_SIGNATURE_WITH_SHA1_DIGEST:
    case SEC_OID_NIST_DSA_SIGNATURE_WITH_SHA256_DIGEST:
    case SEC_OID_ANSIX962_ECDSA_SHA1_SIGNATURE:
    case SEC_OID_ANSIX962_ECDSA_SHA224_SIGNATURE:
    case SEC_OID_ANSIX962_ECDSA_SHA256_SIGNATURE:
    case SEC_OID_ANSIX962_ECDSA_SHA384_SIGNATURE:
    case SEC_OID_ANSIX962_ECDSA_SHA512_SIGNATURE:
        /* In these cases the signature length depends on the key parameters. */
        signatureLen = PK11_SignatureLen(ctx->u.sig.privkey);
        if(signatureLen < 1) {
            xmlSecNssError("PK11_SignatureLen", NULL);
            return(NULL);
        }
        XMLSEC_SAFE_CAST_INT_TO_UINT(signatureLen, signatureSize, return(NULL), NULL);

        res = DSAU_DecodeDerSigToLen(signature, signatureSize);
        if(res == NULL) {
            xmlSecNssError("DSAU_DecodeDerSigToLen", NULL);
            return(NULL);
        }
        break;
    default:
        xmlSecInternalError2("xmlSecNssSignatureDecode", NULL,
            "unknown algorithm=%u", ctx->alg);
        return(NULL);
    }
    return(res);
}

static int
xmlSecNssSignatureExecute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr transformCtx) {
    xmlSecNssSignatureCtxPtr ctx;
    xmlSecBufferPtr in, out;
    xmlSecSize inSize, outSize;
    SECStatus status;
    SECItem signature = { siBuffer, NULL, 0 };
    int ret;

    xmlSecAssert2(xmlSecNssSignatureCheckId(transform), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationSign) || (transform->operation == xmlSecTransformOperationVerify), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssSignatureSize), -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecNssSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    in = &(transform->inBuf);
    out = &(transform->outBuf);
    inSize = xmlSecBufferGetSize(in);
    outSize = xmlSecBufferGetSize(out);

    if(transform->operation == xmlSecTransformOperationSign) {
        if (!(ctx->isEdDSA || ctx->isMlDsa)) {
            xmlSecAssert2(ctx->u.sig.sigctx != NULL, -1);
        }
        xmlSecAssert2(ctx->u.sig.privkey != NULL, -1);
    } else {
        if (!(ctx->isEdDSA || ctx->isMlDsa)) {
            xmlSecAssert2(ctx->u.vfy.vfyctx != NULL, -1);
        }
        xmlSecAssert2(ctx->u.vfy.pubkey != NULL, -1);
    }

    if(transform->status == xmlSecTransformStatusNone) {
        xmlSecAssert2(outSize == 0, -1);

        if ((ctx->isEdDSA) || (ctx->isMlDsa)) {
            /* EdDSA/ML-DSA: no Begin needed, just collect data */
        } else if(transform->operation == xmlSecTransformOperationSign) {
            status = SGN_Begin(ctx->u.sig.sigctx);
            if(status != SECSuccess) {
                xmlSecNssError("SGN_Begin",
                               xmlSecTransformGetName(transform));
                return(-1);
            }
        } else {
            status = VFY_Begin(ctx->u.vfy.vfyctx);
            if(status != SECSuccess) {
                xmlSecNssError("VFY_Begin",
                               xmlSecTransformGetName(transform));
                return(-1);
            }
        }
        transform->status = xmlSecTransformStatusWorking;
    }

    if((transform->status == xmlSecTransformStatusWorking) && (inSize > 0)) {
        unsigned int inLen;

        xmlSecAssert2(outSize == 0, -1);

        XMLSEC_SAFE_CAST_SIZE_TO_UINT(inSize, inLen, return(-1), xmlSecTransformGetName(transform));
        if ((ctx->isEdDSA != 0) || (ctx->isMlDsa != 0)) {
            /* accumulate data in buffer */
            ret = xmlSecBufferAppend(&(ctx->preSignBuffer), xmlSecBufferGetData(in), inSize);
            if (ret < 0) {
                xmlSecInternalError("xmlSecBufferAppend",
                                   xmlSecTransformGetName(transform));
                return(-1);
            }
        } else if(transform->operation == xmlSecTransformOperationSign) {
            status = SGN_Update(ctx->u.sig.sigctx, xmlSecBufferGetData(in), inLen);
            if(status != SECSuccess) {
                xmlSecNssError("SGN_Update",
                               xmlSecTransformGetName(transform));
                return(-1);
            }
        } else {
            status = VFY_Update(ctx->u.vfy.vfyctx, xmlSecBufferGetData(in), inLen);
            if(status != SECSuccess) {
                xmlSecNssError("VFY_Update",
                               xmlSecTransformGetName(transform));
                return(-1);
            }
        }

        ret = xmlSecBufferRemoveHead(in, inLen);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferRemoveHead",
                                xmlSecTransformGetName(transform));
            return(-1);
        }
    }

    if((transform->status == xmlSecTransformStatusWorking) && (last != 0)) {
        xmlSecAssert2(outSize == 0, -1);
        if(transform->operation == xmlSecTransformOperationSign) {
            if (ctx->isEdDSA) {
                /* EdDSA: sign the entire message using PK11_Sign */
                xmlSecSize eddsaDataSize;
                SECItem dataItem = { siBuffer, NULL, 0 };
                unsigned int sigLen = 0;
                int signatureLen;

                eddsaDataSize = xmlSecBufferGetSize(&(ctx->preSignBuffer));
                XMLSEC_SAFE_CAST_SIZE_TO_UINT(eddsaDataSize, dataItem.len, return(-1), xmlSecTransformGetName(transform));

                dataItem.data = xmlSecBufferGetData(&(ctx->preSignBuffer));
                if((dataItem.len == 0) && (dataItem.data == NULL)) {
                    /* empty message: use a valid empty buffer to avoid passing a
                     * NULL data pointer to NSS */
                    static const xmlSecByte emptyData = 0;
                    dataItem.data = (unsigned char *)&emptyData;
                }

                /* Get signature length */
                signatureLen = PK11_SignatureLen(ctx->u.sig.privkey);
                if (signatureLen <= 0) {
                    xmlSecNssError("PK11_SignatureLen", xmlSecTransformGetName(transform));
                    return(-1);
                }
                XMLSEC_SAFE_CAST_INT_TO_UINT(signatureLen, sigLen, return(-1), xmlSecTransformGetName(transform));

                /* Allocate signature buffer */
                memset(&signature, 0, sizeof(signature));
                signature.type = siBuffer;
                signature.data = (unsigned char *)PORT_Alloc(sigLen);
                if (signature.data == NULL) {
                    xmlSecNssError2("PORT_Alloc", xmlSecTransformGetName(transform),
                                   "size=%u", sigLen);
                    return(-1);
                }
                signature.len = sigLen;

                /* Sign the data */
                status = PK11_Sign(ctx->u.sig.privkey, &signature, &dataItem);
                if (status != SECSuccess) {
                    xmlSecNssError("PK11_Sign", xmlSecTransformGetName(transform));
                    PORT_Free(signature.data);
                    return(-1);
                }

                /* Output signature */
                ret = xmlSecBufferSetData(out, signature.data, signature.len);
                if (ret < 0) {
                    xmlSecInternalError2("xmlSecBufferSetData",
                        xmlSecTransformGetName(transform),
                        "size=%u", signature.len);
                    PORT_Free(signature.data);
                    return(-1);
                }

                PORT_Free(signature.data);
            } else if (ctx->isMlDsa) {
                /* ML-DSA: sign the entire message using PK11_SignWithMechanism */
                xmlSecSize mldsaDataSize;
                SECItem dataItem = { siBuffer, NULL, 0 };
                CK_SIGN_ADDITIONAL_CONTEXT mldsaParam;
                SECItem mldsaParamItem;
                const SECItem* mldsaParamPtr = NULL;
                unsigned int sigLen = 0;
                int signatureLen;

                mldsaDataSize = xmlSecBufferGetSize(&(ctx->preSignBuffer));
                XMLSEC_SAFE_CAST_SIZE_TO_UINT(mldsaDataSize, dataItem.len, return(-1), xmlSecTransformGetName(transform));

                dataItem.data = xmlSecBufferGetData(&(ctx->preSignBuffer));
                if((dataItem.len == 0) && (dataItem.data == NULL)) {
                    /* empty message: use a valid empty buffer to avoid passing a
                     * NULL data pointer to NSS */
                    static const xmlSecByte emptyData = 0;
                    dataItem.data = (unsigned char *)&emptyData;
                }

                /* an empty (0-byte) context is treated as absent, not passed
                   as a zero-length context: per FIPS 204 the signed message
                   is M' = C || M, so an empty context is byte-identical to
                   no context and the signatures are the same (the OpenSSL
                   backend passes a zero-length context and produces identical
                   signatures). Omitting CK_SIGN_ADDITIONAL_CONTEXT is also
                   more conservative, since the NSS behavior for ulContextLen
                   == 0 is not exercised by any code path */
                if((ctx->signatureContext != NULL) && (xmlSecBufferGetSize(ctx->signatureContext) > 0)) {
                    mldsaParam.hedgeVariant = CKH_HEDGE_PREFERRED;
                    mldsaParam.pContext = xmlSecBufferGetData(ctx->signatureContext);
                    mldsaParam.ulContextLen = xmlSecBufferGetSize(ctx->signatureContext);
                    memset(&mldsaParamItem, 0, sizeof(mldsaParamItem));
                    mldsaParamItem.type = siBuffer;
                    mldsaParamItem.data = (unsigned char*)&mldsaParam;
                    mldsaParamItem.len = sizeof(mldsaParam);
                    mldsaParamPtr = &mldsaParamItem;
                }

                /* Get signature length */
                signatureLen = PK11_SignatureLen(ctx->u.sig.privkey);
                if (signatureLen <= 0) {
                    xmlSecNssError("PK11_SignatureLen", xmlSecTransformGetName(transform));
                    return(-1);
                }
                XMLSEC_SAFE_CAST_INT_TO_UINT(signatureLen, sigLen, return(-1), xmlSecTransformGetName(transform));

                /* Allocate signature buffer */
                memset(&signature, 0, sizeof(signature));
                signature.type = siBuffer;
                signature.data = (unsigned char *)PORT_Alloc(sigLen);
                if (signature.data == NULL) {
                    xmlSecNssError2("PORT_Alloc", xmlSecTransformGetName(transform),
                                   "size=%u", sigLen);
                    return(-1);
                }
                signature.len = sigLen;

                /* Sign the data */
                status = PK11_SignWithMechanism(ctx->u.sig.privkey, CKM_ML_DSA, mldsaParamPtr, &signature, &dataItem);
                if (status != SECSuccess) {
                    xmlSecNssError("PK11_SignWithMechanism", xmlSecTransformGetName(transform));
                    PORT_Free(signature.data);
                    return(-1);
                }

                /* Output signature */
                ret = xmlSecBufferSetData(out, signature.data, signature.len);
                if (ret < 0) {
                    xmlSecInternalError2("xmlSecBufferSetData",
                        xmlSecTransformGetName(transform),
                        "size=%u", signature.len);
                    PORT_Free(signature.data);
                    return(-1);
                }

                PORT_Free(signature.data);
            } else {
                memset(&signature, 0, sizeof(signature));
                status = SGN_End(ctx->u.sig.sigctx, &signature);
                if(status != SECSuccess) {
                    xmlSecNssError("SGN_End",
                                   xmlSecTransformGetName(transform));
                    return(-1);
                }

                if(xmlSecNssSignatureAlgorithmEncoded(transformCtx, ctx->alg)) {
                    /* This creates a signature which is ASN1 encoded */
                    SECItem * signatureClr;

                    signatureClr = xmlSecNssSignatureDecode(ctx, &signature);
                    if(signatureClr == NULL) {
                        xmlSecInternalError("xmlSecNssSignatureDecode", xmlSecTransformGetName(transform));
                        SECITEM_FreeItem(&signature, PR_FALSE);
                        return(-1);
                    }

                    ret = xmlSecBufferSetData(out, signatureClr->data, signatureClr->len);
                    if(ret < 0) {
                        xmlSecInternalError2("xmlSecBufferSetData", xmlSecTransformGetName(transform), "size=%u", signatureClr->len);
                        SECITEM_FreeItem(&signature, PR_FALSE);
                        SECITEM_FreeItem(signatureClr, PR_TRUE);
                        return(-1);
                    }

                    SECITEM_FreeItem(signatureClr, PR_TRUE);
                } else {
                    /* This signature is used as-is */
                    ret = xmlSecBufferSetData(out, signature.data, signature.len);
                    if(ret < 0) {
                        xmlSecInternalError2("xmlSecBufferSetData", xmlSecTransformGetName(transform), "size=%u", signature.len);
                        SECITEM_FreeItem(&signature, PR_FALSE);
                        return(-1);
                    }
                }

                /* cleanup */
                SECITEM_FreeItem(&signature, PR_FALSE);
            }
        }
        transform->status = xmlSecTransformStatusFinished;
    }


    if((transform->status == xmlSecTransformStatusWorking) || (transform->status == xmlSecTransformStatusFinished)) {
        /* the input buffer must be empty at this point */
        xmlSecAssert2(xmlSecBufferGetSize(&(transform->inBuf)) == 0, -1);
    } else {
        xmlSecInvalidTransformStatusError(transform);
        return(-1);
    }

    return(0);
}

/* Helper macros to define the transform klass */

#define XMLSEC_NSS_SIGNATURE_KLASS_EX(name, readNode)                                                              \
static xmlSecTransformKlass xmlSecNss ## name ## Klass = {                                                         \
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */                                         \
    xmlSecNssSignatureSize,                     /* xmlSecSize objSize */                                           \
    xmlSecName ## name,                         /* const xmlChar* name; */                                         \
    xmlSecHref ## name,                         /* const xmlChar* href; */                                         \
    xmlSecTransformUsageSignatureMethod,        /* xmlSecTransformUsage usage; */                                  \
    xmlSecNssSignatureInitialize,               /* xmlSecTransformInitializeMethod initialize; */                  \
    xmlSecNssSignatureFinalize,                 /* xmlSecTransformFinalizeMethod finalize; */                      \
    readNode,                                   /* xmlSecTransformNodeReadMethod readNode; */                      \
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */                    \
    xmlSecNssSignatureSetKeyReq,                /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */           \
    xmlSecNssSignatureSetKey,                   /* xmlSecTransformSetKeyMethod setKey; */                          \
    xmlSecNssSignatureVerify,                   /* xmlSecTransformVerifyMethod verify; */                          \
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */                \
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */                        \
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */                          \
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */                        \
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */                          \
    xmlSecNssSignatureExecute,                  /* xmlSecTransformExecuteMethod execute; */                        \
    NULL,                                       /* void* reserved0; */                                             \
    NULL,                                       /* void* reserved1; */                                             \
};

#define XMLSEC_NSS_SIGNATURE_KLASS(name)                                                                \
    XMLSEC_NSS_SIGNATURE_KLASS_EX(name, NULL)

#ifndef XMLSEC_NO_DSA
#ifndef XMLSEC_NO_SHA1
/* DSA-SHA1 signature transform: xmlSecNssDsaSha1Klass */
XMLSEC_NSS_SIGNATURE_KLASS(DsaSha1)

/**
 * @brief The DSA-SHA1 signature transform klass.
 * @return DSA-SHA1 signature transform klass.
 */
xmlSecTransformId
xmlSecNssTransformDsaSha1GetKlass(void) {
    return(&xmlSecNssDsaSha1Klass);
}
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
/* DSA-SHA2-256 signature transform: xmlSecNssDsaSha256Klass */
XMLSEC_NSS_SIGNATURE_KLASS(DsaSha256)

/**
 * @brief The DSA-SHA2-256 signature transform klass.
 * @return DSA-SHA2-256 signature transform klass.
 */
xmlSecTransformId
xmlSecNssTransformDsaSha256GetKlass(void) {
    return(&xmlSecNssDsaSha256Klass);
}
#endif /* XMLSEC_NO_SHA256 */

#endif /* XMLSEC_NO_DSA */

#ifndef XMLSEC_NO_EC
#ifndef XMLSEC_NO_SHA1
/* ECDSA-SHA1 signature transform: xmlSecNssEcdsaSha1Klass */
XMLSEC_NSS_SIGNATURE_KLASS(EcdsaSha1)

/**
 * @brief The ECDSA-SHA1 signature transform klass.
 * @return ECDSA-SHA1 signature transform klass.
 */
xmlSecTransformId
xmlSecNssTransformEcdsaSha1GetKlass(void) {
    return(&xmlSecNssEcdsaSha1Klass);
}

#endif /* XMLSEC_NO_SHA1 */
#ifndef XMLSEC_NO_SHA224
/* ECDSA-SHA2-224 signature transform: xmlSecNssEcdsaSha224Klass */
XMLSEC_NSS_SIGNATURE_KLASS(EcdsaSha224)

/**
 * @brief The ECDSA-SHA2-224 signature transform klass.
 * @return ECDSA-SHA2-224 signature transform klass.
 */
xmlSecTransformId
xmlSecNssTransformEcdsaSha224GetKlass(void) {
    return(&xmlSecNssEcdsaSha224Klass);
}

#endif /* XMLSEC_NO_SHA224 */
#ifndef XMLSEC_NO_SHA256
/* ECDSA-SHA2-256 signature transform: xmlSecNssEcdsaSha256Klass */
XMLSEC_NSS_SIGNATURE_KLASS(EcdsaSha256)

/**
 * @brief The ECDSA-SHA2-256 signature transform klass.
 * @return ECDSA-SHA2-256 signature transform klass.
 */
xmlSecTransformId
xmlSecNssTransformEcdsaSha256GetKlass(void) {
    return(&xmlSecNssEcdsaSha256Klass);
}

#endif /* XMLSEC_NO_SHA256 */
#ifndef XMLSEC_NO_SHA384
/* ECDSA-SHA2-384 signature transform: xmlSecNssEcdsaSha384Klass */
XMLSEC_NSS_SIGNATURE_KLASS(EcdsaSha384)

/**
 * @brief The ECDSA-SHA2-384 signature transform klass.
 * @return ECDSA-SHA2-384 signature transform klass.
 */
xmlSecTransformId
xmlSecNssTransformEcdsaSha384GetKlass(void) {
    return(&xmlSecNssEcdsaSha384Klass);
}

#endif /* XMLSEC_NO_SHA384 */
#ifndef XMLSEC_NO_SHA512
/* ECDSA-SHA2-512 signature transform: xmlSecNssEcdsaSha512Klass */
XMLSEC_NSS_SIGNATURE_KLASS(EcdsaSha512)

/**
 * @brief The ECDSA-SHA2-512 signature transform klass.
 * @return ECDSA-SHA2-512 signature transform klass.
 */
xmlSecTransformId
xmlSecNssTransformEcdsaSha512GetKlass(void) {
    return(&xmlSecNssEcdsaSha512Klass);
}

#endif /* XMLSEC_NO_SHA512 */

#endif /* XMLSEC_NO_EC */

#ifndef XMLSEC_NO_EDDSA
/* EdDSA-Ed25519 signature transform: xmlSecNssEdDSAEd25519Klass */
XMLSEC_NSS_SIGNATURE_KLASS(EdDSAEd25519)

/**
 * @brief The EdDSA-Ed25519 signature transform klass.
 * @return EdDSA-Ed25519 signature transform klass.
 */
xmlSecTransformId
xmlSecNssTransformEdDSAEd25519GetKlass(void) {
    return(&xmlSecNssEdDSAEd25519Klass);
}
#endif /* XMLSEC_NO_EDDSA */

#ifndef XMLSEC_NO_MLDSA

static int
xmlSecNssTransformMLDSANodeRead(
    xmlSecTransformPtr transform,
    xmlNodePtr node,
    xmlSecTransformCtxPtr transformCtx XMLSEC_ATTRIBUTE_UNUSED
) {
    xmlSecNssSignatureCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecNssSignatureCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssSignatureSize), -1);
    XMLSEC_UNREFERENCED(transformCtx);

    ctx = xmlSecNssSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->signatureContext == NULL, -1);

    /* set max size to make sure we have non-NULL buffer for the mechanism params */
    ctx->signatureContext = xmlSecBufferCreate(XMLSEC_SIGNATURE_CONTEXT_MAX_SIZE);
    if (ctx->signatureContext == NULL) {
        xmlSecInternalError("xmlSecBufferCreate", xmlSecTransformGetName(transform));
        return(-1);
    }

    ret = xmlSecTransformReadSignatureContext(node, ctx->signatureContext);
    if (ret < 0) {
        xmlSecInternalError("xmlSecTransformReadSignatureContext", xmlSecTransformGetName(transform));
        return(-1);
    }

    return(0);
}

/* ML-DSA-44 signature transform: xmlSecNssMLDSA44Klass */
XMLSEC_NSS_SIGNATURE_KLASS_EX(MLDSA44, xmlSecNssTransformMLDSANodeRead)

/**
 * @brief The ML-DSA-44 signature transform klass.
 * @return ML-DSA-44 signature transform klass.
 */
xmlSecTransformId
xmlSecNssTransformMLDSA44GetKlass(void) {
    return(&xmlSecNssMLDSA44Klass);
}

/* ML-DSA-65 signature transform: xmlSecNssMLDSA65Klass */
XMLSEC_NSS_SIGNATURE_KLASS_EX(MLDSA65, xmlSecNssTransformMLDSANodeRead)

/**
 * @brief The ML-DSA-65 signature transform klass.
 * @return ML-DSA-65 signature transform klass.
 */
xmlSecTransformId
xmlSecNssTransformMLDSA65GetKlass(void) {
    return(&xmlSecNssMLDSA65Klass);
}

/* ML-DSA-87 signature transform: xmlSecNssMLDSA87Klass */
XMLSEC_NSS_SIGNATURE_KLASS_EX(MLDSA87, xmlSecNssTransformMLDSANodeRead)

/**
 * @brief The ML-DSA-87 signature transform klass.
 * @return ML-DSA-87 signature transform klass.
 */
xmlSecTransformId
xmlSecNssTransformMLDSA87GetKlass(void) {
    return(&xmlSecNssMLDSA87Klass);
}

#endif /* XMLSEC_NO_MLDSA */

#ifndef XMLSEC_NO_RSA

#ifndef XMLSEC_NO_SHA1
/* RSA-SHA1 signature transform: xmlSecNssRsaSha1Klass */
XMLSEC_NSS_SIGNATURE_KLASS(RsaSha1)

/**
 * @brief The RSA-SHA1 signature transform klass.
 * @return RSA-SHA1 signature transform klass.
 */
xmlSecTransformId
xmlSecNssTransformRsaSha1GetKlass(void) {
    return(&xmlSecNssRsaSha1Klass);
}

#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA224
/* RSA-SHA2-224 signature transform: xmlSecNssRsaSha224Klass */
XMLSEC_NSS_SIGNATURE_KLASS(RsaSha224)

/**
 * @brief The RSA-SHA2-224 signature transform klass.
 * @return RSA-SHA2-224 signature transform klass.
 */
xmlSecTransformId
xmlSecNssTransformRsaSha224GetKlass(void) {
    return(&xmlSecNssRsaSha224Klass);
}

#endif /* XMLSEC_NO_SHA224 */
#ifndef XMLSEC_NO_SHA256
/* RSA-SHA2-256 signature transform: xmlSecNssRsaSha256Klass */
XMLSEC_NSS_SIGNATURE_KLASS(RsaSha256)

/**
 * @brief The RSA-SHA2-256 signature transform klass.
 * @return RSA-SHA2-256 signature transform klass.
 */
xmlSecTransformId
xmlSecNssTransformRsaSha256GetKlass(void) {
    return(&xmlSecNssRsaSha256Klass);
}

#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
/* RSA-SHA2-384 signature transform: xmlSecNssRsaSha384Klass */
XMLSEC_NSS_SIGNATURE_KLASS(RsaSha384)

/**
 * @brief The RSA-SHA2-384 signature transform klass.
 * @return RSA-SHA2-384 signature transform klass.
 */
xmlSecTransformId
xmlSecNssTransformRsaSha384GetKlass(void) {
    return(&xmlSecNssRsaSha384Klass);
}

#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
/* RSA-SHA2-512 signature transform: xmlSecNssRsaSha512Klass */
XMLSEC_NSS_SIGNATURE_KLASS(RsaSha512)

/**
 * @brief The RSA-SHA2-512 signature transform klass.
 * @return RSA-SHA2-512 signature transform klass.
 */
xmlSecTransformId
xmlSecNssTransformRsaSha512GetKlass(void) {
    return(&xmlSecNssRsaSha512Klass);
}

#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA1
/* RSA-PSS-SHA1 signature transform: xmlSecNssRsaPssSha1Klass */
XMLSEC_NSS_SIGNATURE_KLASS(RsaPssSha1)

/**
 * @brief The RSA-PSS-SHA1 signature transform klass.
 * @return RSA-PSS-SHA1 signature transform klass.
 */
xmlSecTransformId
xmlSecNssTransformRsaPssSha1GetKlass(void) {
    return(&xmlSecNssRsaPssSha1Klass);
}

#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA224
/* RSA-PSS-SHA2-224 signature transform: xmlSecNssRsaPssSha224Klass */
XMLSEC_NSS_SIGNATURE_KLASS(RsaPssSha224)

/**
 * @brief The RSA-PSS-SHA2-224 signature transform klass.
 * @return RSA-PSS-SHA2-224 signature transform klass.
 */
xmlSecTransformId
xmlSecNssTransformRsaPssSha224GetKlass(void) {
    return(&xmlSecNssRsaPssSha224Klass);
}

#endif /* XMLSEC_NO_SHA224 */
#ifndef XMLSEC_NO_SHA256
/* RSA-PSS-SHA2-256 signature transform: xmlSecNssRsaPssSha256Klass */
XMLSEC_NSS_SIGNATURE_KLASS(RsaPssSha256)

/**
 * @brief The RSA-PSS-SHA2-256 signature transform klass.
 * @return RSA-PSS-SHA2-256 signature transform klass.
 */
xmlSecTransformId
xmlSecNssTransformRsaPssSha256GetKlass(void) {
    return(&xmlSecNssRsaPssSha256Klass);
}

#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
/* RSA-PSS-SHA2-384 signature transform: xmlSecNssRsaPssSha384Klass */
XMLSEC_NSS_SIGNATURE_KLASS(RsaPssSha384)

/**
 * @brief The RSA-PSS-SHA2-384 signature transform klass.
 * @return RSA-PSS-SHA2-384 signature transform klass.
 */
xmlSecTransformId
xmlSecNssTransformRsaPssSha384GetKlass(void) {
    return(&xmlSecNssRsaPssSha384Klass);
}

#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
/* RSA-PSS-SHA2-512 signature transform: xmlSecNssRsaPssSha512Klass */
XMLSEC_NSS_SIGNATURE_KLASS(RsaPssSha512)

/**
 * @brief The RSA-PSS-SHA2-512 signature transform klass.
 * @return RSA-PSS-SHA2-512 signature transform klass.
 */
xmlSecTransformId
xmlSecNssTransformRsaPssSha512GetKlass(void) {
    return(&xmlSecNssRsaPssSha512Klass);
}

#endif /* XMLSEC_NO_SHA512 */

#endif /* XMLSEC_NO_RSA */
