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
    int                 pssAlgIdCreated; /* algId already built in arena */
    SECOidTag           pssHashAlgTag;
    SECOidTag           pssMaskAlgTag;
    unsigned int        pssSaltLength;

    /* ML-DSA and EdDSA use PK11 APIs directly without streaming contexts
     * and require the complete signed data in a buffer */
    xmlSecBuffer        preSignBuffer;

#ifndef XMLSEC_NO_EDDSA
    int                 isEdDSA;
#endif /* XMLSEC_NO_EDDSA */

#ifndef XMLSEC_NO_MLDSA
    int                 isMlDsa;
#endif /* XMLSEC_NO_MLDSA */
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

static int      xmlSecNssSignatureCheckId                   (xmlSecTransformPtr transform);
static int      xmlSecNssSignatureInitialize                (xmlSecTransformPtr transform);
static void     xmlSecNssSignatureFinalize                  (xmlSecTransformPtr transform);
static int      xmlSecNssSignatureSetKeyReq                 (xmlSecTransformPtr transform,
                                                             xmlSecKeyReqPtr keyReq);
static int      xmlSecNssSignatureSetKey                    (xmlSecTransformPtr transform,
                                                             xmlSecKeyPtr key);
static int      xmlSecNssSignatureVerify                    (xmlSecTransformPtr transform,
                                                             const xmlSecByte* data,
                                                             xmlSecSize dataSize,
                                                             xmlSecTransformCtxPtr transformCtx);
static int      xmlSecNssSignatureExecute                   (xmlSecTransformPtr transform,
                                                             int last,
                                                             xmlSecTransformCtxPtr transformCtx);

/* Helper functions for the incremental (streaming) signature / verify operations
 * (used by all signature algorithms except EdDSA / ML-DSA) */
static int      xmlSecNssSignatureIncrementalSetKey         (xmlSecTransformPtr transform,
                                                             xmlSecKeyDataPtr value);
static int      xmlSecNssSignatureIncrementalBegin          (xmlSecNssSignatureCtxPtr ctx,
                                                             xmlSecTransformOperation operation);
static int      xmlSecNssSignatureIncrementalUpdate         (xmlSecNssSignatureCtxPtr ctx,
                                                             xmlSecTransformOperation operation,
                                                             const xmlSecByte* data,
                                                             unsigned int dataSize);
static int      xmlSecNssSignatureIncrementalSign           (xmlSecNssSignatureCtxPtr ctx,
                                                             xmlSecTransformCtxPtr transformCtx,
                                                             SECItem * signature);
static int      xmlSecNssSignatureIncrementalVerify         (xmlSecNssSignatureCtxPtr ctx,
                                                             xmlSecTransformCtxPtr transformCtx,
                                                             SECItem * signature);

/* Some signature algorithms require the complete signed data in a buffer for signature / verify operations */
static int      xmlSecNssSignatureIsBuffered                (xmlSecNssSignatureCtxPtr ctx);
static int      xmlSecNssSignatureBufferedSetKey            (xmlSecTransformPtr transform,
                                                             xmlSecKeyDataPtr value);
static int      xmlSecNssSignatureSignBuffer                (xmlSecNssSignatureCtxPtr ctx,
                                                             SECItem * signature);
static int      xmlSecNssSignatureVerifyBuffer              (xmlSecNssSignatureCtxPtr ctx,
                                                             SECItem * signature);


static inline int
xmlSecNssSignatureIsValidOperation(xmlSecTransformPtr transform) {
    xmlSecAssert2(transform != NULL, 0);

    if(transform->operation == xmlSecTransformOperationSign) {
        return(1);
    } else if(transform->operation == xmlSecTransformOperationVerify) {
        return(1);
    }

    /* Invalid operation */
    return(0);
}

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
    if (xmlSecNssSignatureIsBuffered(ctx) == 1) {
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

    if (xmlSecNssSignatureIsBuffered(ctx) == 1) {
        xmlSecBufferFinalize(&(ctx->preSignBuffer));
    }
    if (ctx->signatureContext != NULL) {
        xmlSecBufferDestroy(ctx->signatureContext);
        ctx->signatureContext = NULL;
    }

    memset(ctx, 0, sizeof(xmlSecNssSignatureCtx));
}

#ifndef XMLSEC_NO_RSA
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

    /* The PSS parameters depend only on the transform configuration
     * (hash, mask hash and salt length), not on the key, so build the
     * algorithm ID once. Rebuilding it on every SetKey would allocate
     * fresh params in the context arena, which is only freed in
     * Finalize, and accumulate one copy per SetKey call. */
    if(ctx->pssAlgIdCreated != 0) {
        return(0);
    }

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

    ctx->pssAlgIdCreated = 1;
    /* success */
    return(0);
}
#endif /* XMLSEC_NO_RSA */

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

    if(!xmlSecNssSignatureIsValidOperation(transform)) {
        xmlSecInvalidTransformError2(transform,
            "Unsupported operation for Signature transform (operation=%d)",
            (int)transform->operation);
        return(-1);
    }

    /* EdDSA / ML-DSA store the key for the one-shot PK11_Sign / PK11_Verify
     * calls; the other algorithms set up incremental SGN / VFY contexts */
    if(xmlSecNssSignatureIsBuffered(ctx) == 1) {
        ret = xmlSecNssSignatureBufferedSetKey(transform, value);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNssSignatureBufferedSetKey", xmlSecTransformGetName(transform));
            return(-1);
        }
    } else {
        ret = xmlSecNssSignatureIncrementalSetKey(transform, value);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNssSignatureIncrementalSetKey", xmlSecTransformGetName(transform));
            return(-1);
        }
    }

    /* done */
    return(0);
}

static int
xmlSecNssSignatureSetKeyReq(xmlSecTransformPtr transform, xmlSecKeyReqPtr keyReq) {
    xmlSecNssSignatureCtxPtr ctx;

    xmlSecAssert2(xmlSecNssSignatureCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssSignatureSize), -1);
    xmlSecAssert2(keyReq != NULL, -1);

    ctx = xmlSecNssSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->keyId != NULL, -1);

    keyReq->keyId        = ctx->keyId;
    if(transform->operation == xmlSecTransformOperationSign) {
        keyReq->keyType  = xmlSecKeyDataTypePrivate;
        keyReq->keyUsage = xmlSecKeyUsageSign;
    } else if(transform->operation == xmlSecTransformOperationVerify) {
        keyReq->keyType  = xmlSecKeyDataTypePublic;
        keyReq->keyUsage = xmlSecKeyUsageVerify;
    } else {
        xmlSecInvalidTransformError2(transform,
            "Unsupported operation for Signature transform (operation=%d)",
            (int)transform->operation);
        return(-1);
    }

    return(0);
}
static int
xmlSecNssSignatureVerify(
    xmlSecTransformPtr transform,
    const xmlSecByte* data,
    xmlSecSize dataSize,
    xmlSecTransformCtxPtr transformCtx
) {
    xmlSecNssSignatureCtxPtr ctx;
    SECItem   signature = { siBuffer, NULL, 0 };
    int ret;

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

    if(xmlSecNssSignatureIsBuffered(ctx) == 1) {
        ret = xmlSecNssSignatureVerifyBuffer(ctx, &signature);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNssSignatureVerifyBuffer",
                xmlSecTransformGetName(transform));
            transform->status = xmlSecTransformStatusFail;
            return(-1);
        }
    } else {
        ret = xmlSecNssSignatureIncrementalVerify(ctx, transformCtx, &signature);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNssSignatureIncrementalVerify",
                xmlSecTransformGetName(transform));
            transform->status = xmlSecTransformStatusFail;
            return(-1);
        }
    }

    if(ret != 1) {
        /* signature didn't match */
        xmlSecOtherError(XMLSEC_ERRORS_R_DATA_NOT_MATCH,
            xmlSecTransformGetName(transform),
            "signature verification failed");
        transform->status = xmlSecTransformStatusFail;
        return(0);
    }

    /* verification succeeded */
    transform->status = xmlSecTransformStatusOk;
    return(0);
}

static int
xmlSecNssSignatureExecute(
    xmlSecTransformPtr transform,
    int last,
    xmlSecTransformCtxPtr transformCtx
) {
    xmlSecNssSignatureCtxPtr ctx;
    xmlSecBufferPtr in, out;
    xmlSecSize inSize, outSize;
    SECItem signature = { siBuffer, NULL, 0 };
    int ret;

    xmlSecAssert2(xmlSecNssSignatureCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssSignatureSize), -1);
    xmlSecAssert2(xmlSecNssSignatureIsValidOperation(transform), -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecNssSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    in = &(transform->inBuf);
    out = &(transform->outBuf);
    inSize = xmlSecBufferGetSize(in);
    outSize = xmlSecBufferGetSize(out);

    if(transform->status == xmlSecTransformStatusNone) {
        xmlSecAssert2(outSize == 0, -1);

        if (xmlSecNssSignatureIsBuffered(ctx) == 1) {
            /* EdDSA/ML-DSA: no begin needed, just collect data */
        } else {
            ret = xmlSecNssSignatureIncrementalBegin(ctx, transform->operation);
            if(ret < 0) {
                xmlSecInternalError("xmlSecNssSignatureIncrementalBegin",
                    xmlSecTransformGetName(transform));
                return(-1);
            }
        }

        /* done with initialization */
        transform->status = xmlSecTransformStatusWorking;
    }

    if((transform->status == xmlSecTransformStatusWorking) && (inSize > 0)) {
        unsigned int inLen;

        xmlSecAssert2(outSize == 0, -1);

        /* consume the input data */
        XMLSEC_SAFE_CAST_SIZE_TO_UINT(inSize, inLen, return(-1), xmlSecTransformGetName(transform));
        if (xmlSecNssSignatureIsBuffered(ctx) == 1) {
            /* accumulate data in buffer */
            ret = xmlSecBufferAppend(&(ctx->preSignBuffer), xmlSecBufferGetData(in), inSize);
            if (ret < 0) {
                xmlSecInternalError("xmlSecBufferAppend", xmlSecTransformGetName(transform));
                return(-1);
            }
        } else {
            ret = xmlSecNssSignatureIncrementalUpdate(ctx, transform->operation,
                xmlSecBufferGetData(in), inLen);
            if(ret < 0) {
                xmlSecInternalError("xmlSecNssSignatureIncrementalUpdate",
                    xmlSecTransformGetName(transform));
                return(-1);
            }
        }

        /* remove data from the input buffer */
        ret = xmlSecBufferRemoveHead(in, inLen);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferRemoveHead", xmlSecTransformGetName(transform));
            return(-1);
        }
    }

    if((transform->status == xmlSecTransformStatusWorking) && (last != 0)) {
        xmlSecAssert2(outSize == 0, -1);

        if(transform->operation == xmlSecTransformOperationSign) {
            if(xmlSecNssSignatureIsBuffered(ctx) == 1) {
                ret = xmlSecNssSignatureSignBuffer(ctx, &signature);
                if(ret < 0) {
                    xmlSecInternalError("xmlSecNssSignatureSignBuffer",
                        xmlSecTransformGetName(transform));
                    SECITEM_FreeItem(&signature, PR_FALSE);
                    return(-1);
                }
            } else {
                ret = xmlSecNssSignatureIncrementalSign(ctx, transformCtx, &signature);
                if(ret < 0) {
                    xmlSecInternalError("xmlSecNssSignatureIncrementalSign",
                        xmlSecTransformGetName(transform));
                    SECITEM_FreeItem(&signature, PR_FALSE);
                    return(-1);
                }
            }

            /* Make sure we have a valid signature */
            if((signature.data == NULL) || (signature.len == 0)) {
                xmlSecInternalError("empty signature",
                    xmlSecTransformGetName(transform));
                SECITEM_FreeItem(&signature, PR_FALSE);
                return(-1);
            }

            /* Output signature */
            ret = xmlSecBufferSetData(out, signature.data, signature.len);
            if (ret < 0) {
                xmlSecInternalError2("xmlSecBufferSetData",
                    xmlSecTransformGetName(transform),
                    "size=%u", signature.len);
                SECITEM_FreeItem(&signature, PR_FALSE);
                return(-1);
            }

            /* cleanup */
            SECITEM_FreeItem(&signature, PR_FALSE);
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



/* returns 1 if this is a signature verification error, 0 otherwise */
static int
xmlSecNssSignatureIsBadSignature(void) {
    PRErrorCode err = PORT_GetError();

    /* SEC_ERROR_BAD_DER means the DSA/ECDSA signature value is malformed
     * (e.g. r or s exceeds the key field size); treat it the same as a
     * plain bad signature */
    if(
        (err == SEC_ERROR_BAD_SIGNATURE) ||
        (err == SEC_ERROR_PKCS7_BAD_SIGNATURE) ||
        (err == SEC_ERROR_BAD_DER)
    ) {
        return(1);
    } else {
        return(0);
    }
}

/**
 * @brief Determines if the given algorithm requires a signature which is ASN1 encoded.
 */
static int
xmlSecNssSignatureAlgorithmEncoded(xmlSecTransformCtxPtr transformCtx, SECOidTag alg) {
    xmlSecAssert2(transformCtx != NULL, 0);
    xmlSecAssert2(alg != SEC_OID_UNKNOWN, 0);

    /* However, some implementations (e.g. Java) just put the ASN1 structure in the signature
     * and in this case we ALREADY have ASN1
     * https://github.com/lsh123/xmlsec/issues/995 */
    if((transformCtx->flags & XMLSEC_TRANSFORMCTX_FLAGS_SUPPORT_ASN1_SIGNATURE_VALUES) != 0) {
        return(0);
    }

#ifndef XMLSEC_NO_DSA
#ifndef XMLSEC_NO_SHA1
    if(alg == SEC_OID_ANSIX9_DSA_SIGNATURE_WITH_SHA1_DIGEST) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA1 */
#ifndef XMLSEC_NO_SHA256
    if(alg == SEC_OID_NIST_DSA_SIGNATURE_WITH_SHA256_DIGEST) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA256 */
#endif /* XMLSEC_NO_DSA */

#ifndef XMLSEC_NO_EC
#ifndef XMLSEC_NO_SHA1
    if(alg == SEC_OID_ANSIX962_ECDSA_SHA1_SIGNATURE) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA1 */
#ifndef XMLSEC_NO_SHA224
    if(alg == SEC_OID_ANSIX962_ECDSA_SHA224_SIGNATURE) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA224 */
#ifndef XMLSEC_NO_SHA256
    if(alg == SEC_OID_ANSIX962_ECDSA_SHA256_SIGNATURE) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA256 */
#ifndef XMLSEC_NO_SHA384
    if(alg == SEC_OID_ANSIX962_ECDSA_SHA384_SIGNATURE) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA384 */
#ifndef XMLSEC_NO_SHA512
    if(alg == SEC_OID_ANSIX962_ECDSA_SHA512_SIGNATURE) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA512 */
#endif /* XMLSEC_NO_EC */
    {
        return(0);
    }
}

/************************************************************************************************
 *
 * Incremental signature processing
 *
 ************************************************************************************************/

/* Sets up the key for the incremental (streaming) signature / verify mechanisms:
 * stores the key in the context and creates the SGN / VFY context used by the
 * incremental operations. The transform operation is validated by the caller
 * (xmlSecNssSignatureSetKey) */
static int
xmlSecNssSignatureIncrementalSetKey(xmlSecTransformPtr transform, xmlSecKeyDataPtr value) {
    xmlSecNssSignatureCtxPtr ctx;

    xmlSecAssert2(xmlSecNssSignatureIsValidOperation(transform), -1);

    ctx = xmlSecNssSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(xmlSecNssSignatureIsBuffered(ctx) == 0, -1);
    xmlSecAssert2(value != NULL, -1);

    if(transform->operation == xmlSecTransformOperationSign) {
        /* set key for signing */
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

#ifndef XMLSEC_NO_RSA
        if(ctx->alg == SEC_OID_PKCS1_RSA_PSS_SIGNATURE) {
            int ret;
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
        } else
#endif /* XMLSEC_NO_RSA */

        {
            ctx->u.sig.sigctx = SGN_NewContext(ctx->alg, ctx->u.sig.privkey);
            if (ctx->u.sig.sigctx == NULL) {
                xmlSecNssError("SGN_NewContext", xmlSecTransformGetName(transform));
                return(-1);
            }
        }

    } else {
        /* set key for verification */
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

#ifndef XMLSEC_NO_RSA
        if(ctx->alg == SEC_OID_PKCS1_RSA_PSS_SIGNATURE) {
            int ret;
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
        } else
#endif /* XMLSEC_NO_RSA */

        {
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

/* Begins the incremental (streaming) signature / verify operation:
 * SGN_Begin for signing, VFY_Begin for verification */
static int
xmlSecNssSignatureIncrementalBegin(xmlSecNssSignatureCtxPtr ctx, xmlSecTransformOperation operation) {
    SECStatus status;

    xmlSecAssert2(ctx != NULL, -1);

    if(operation == xmlSecTransformOperationSign) {
        xmlSecAssert2(ctx->u.sig.sigctx != NULL, -1);

        status = SGN_Begin(ctx->u.sig.sigctx);
        if(status != SECSuccess) {
            xmlSecNssError("SGN_Begin", NULL);
            return(-1);
        }
    } else if(operation == xmlSecTransformOperationVerify) {
        xmlSecAssert2(ctx->u.vfy.vfyctx != NULL, -1);

        status = VFY_Begin(ctx->u.vfy.vfyctx);
        if(status != SECSuccess) {
            xmlSecNssError("VFY_Begin", NULL);
            return(-1);
        }
    } else {
        xmlSecInternalError("Unsupported operation", NULL);
        return(-1);
    }

    /* done */
    return(0);
}

/* Updates the incremental (streaming) signature / verify operation with the next chunk of
 * data: SGN_Update for signing, VFY_Update for verification */
static int
xmlSecNssSignatureIncrementalUpdate(
    xmlSecNssSignatureCtxPtr ctx,
    xmlSecTransformOperation operation,
    const xmlSecByte* data,
    unsigned int dataSize
) {
    SECStatus status;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(data != NULL, -1);

    if(operation == xmlSecTransformOperationSign) {
        xmlSecAssert2(ctx->u.sig.sigctx != NULL, -1);

        status = SGN_Update(ctx->u.sig.sigctx, data, dataSize);
        if(status != SECSuccess) {
            xmlSecNssError("SGN_Update", NULL);
            return(-1);
        }
    } else if(operation == xmlSecTransformOperationVerify) {
        xmlSecAssert2(ctx->u.vfy.vfyctx != NULL, -1);

        status = VFY_Update(ctx->u.vfy.vfyctx, data, dataSize);
        if(status != SECSuccess) {
            xmlSecNssError("VFY_Update", NULL);
            return(-1);
        }
    } else {
        xmlSecInternalError("Unsupported operation", NULL);
        return(-1);
    }

    /* done */
    return(0);
}

/* signs the entire message using SGN_End; for algorithms which require the signature
 * to be ASN1 encoded (DSA/ECDSA), decodes it to the raw form and swaps it with the
 * encoded signature; the caller is responsible for signature cleanup */
static int
xmlSecNssSignatureIncrementalSign(
    xmlSecNssSignatureCtxPtr ctx,
    xmlSecTransformCtxPtr transformCtx,
    SECItem * signature
) {
    SECStatus status;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->u.sig.sigctx != NULL, -1);
    xmlSecAssert2(ctx->u.sig.privkey != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);
    xmlSecAssert2(signature != NULL, -1);

    status = SGN_End(ctx->u.sig.sigctx, signature);
    if(status != SECSuccess) {
        xmlSecNssError("SGN_End", NULL);
        return(-1);
    }

    if(xmlSecNssSignatureAlgorithmEncoded(transformCtx, ctx->alg)) {
        /* This creates a signature which is ASN1 encoded; decode it to the
         * raw form and swap it with the encoded signature (the encoded
         * signature is not needed anymore and is freed here) */
        SECItem* signatureClr;
        int signatureLen;
        unsigned int signatureSize;

        /* In these cases the signature length depends on the key parameters. */
        signatureLen = PK11_SignatureLen(ctx->u.sig.privkey);
        if(signatureLen < 1) {
            xmlSecNssError("PK11_SignatureLen", NULL);
            return(-1);
        }
        XMLSEC_SAFE_CAST_INT_TO_UINT(signatureLen, signatureSize, return(-1), NULL);

        signatureClr = DSAU_DecodeDerSigToLen(signature, signatureSize);
        if(signatureClr == NULL) {
            xmlSecNssError("DSAU_DecodeDerSigToLen", NULL);
            return(-1);
        }

        /* Free the original encoded signature and set it to the raw signature */
        SECITEM_FreeItem(signature, PR_FALSE);
        (*signature) = (*signatureClr);
        PORT_Free(signatureClr);
    }

    /* done */
    return(0);
}

/* returns 1 if signature verified, 0 otherwise, or -1 on error; verifies the signature
 * using VFY_EndWithSignature */
static int
xmlSecNssSignatureIncrementalVerify(xmlSecNssSignatureCtxPtr ctx, xmlSecTransformCtxPtr transformCtx, SECItem * signature) {
    SECStatus status;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->u.vfy.vfyctx != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);
    xmlSecAssert2(signature != NULL, -1);

    if(xmlSecNssSignatureAlgorithmEncoded(transformCtx, ctx->alg)) {
        /* This creates a signature which is ASN1 encoded */
        SECItem   signatureDer = { siBuffer, NULL, 0 };
        SECStatus statusDer;

        /* A raw signature with an odd length is malformed: DSAU_EncodeDerSigWithLen
         * reports it with PR_INVALID_ARGUMENT_ERROR. Check the length directly
         * instead of relying on PORT_GetError() after a failure, which may
         * still hold a stale error from an earlier call if the encode failed
         * without setting one (e.g. on allocation failure). */
        if((signature->len % 2) != 0) {
            return(0);
        }
        statusDer = DSAU_EncodeDerSigWithLen(&signatureDer, signature, signature->len);
        if(statusDer != SECSuccess) {
            xmlSecNssError("DSAU_EncodeDerSigWithLen", NULL);
            return(-1);
        }
        status = VFY_EndWithSignature(ctx->u.vfy.vfyctx, &signatureDer);
        SECITEM_FreeItem(&signatureDer, PR_FALSE);
    } else {
        status = VFY_EndWithSignature(ctx->u.vfy.vfyctx, signature);
    }

    if(status != SECSuccess) {
        if(xmlSecNssSignatureIsBadSignature()) {
            return(0); /* signature verification failed */
        } else {
            xmlSecNssError("VFY_EndWithSignature", NULL);
            return(-1);
        }
    }

    /* success, signature verified */
    return(1);
}

/************************************************************************************************
 *
 * Buffered signature processing
 *
 ************************************************************************************************/

/* Some signature algorithms require the complete signed data in a buffer for signature / verify operations */
static int
xmlSecNssSignatureIsBuffered(xmlSecNssSignatureCtxPtr ctx) {
    xmlSecAssert2(ctx != NULL, 0);

#ifndef XMLSEC_NO_EDDSA
    if (ctx->isEdDSA) {
        return(1);
    } else
#endif /* XMLSEC_NO_EDDSA */

#ifndef XMLSEC_NO_MLDSA
    if ((ctx->isMlDsa)) {
        return(1);
    } else
#endif /* XMLSEC_NO_MLDSA */
    {
        return(0);
    }
}


/* Sets up the key for the buffered signature / verify mechanisms (EdDSA / ML-DSA):
 * NSS provides no incremental context for these algorithms, so the key is stored
 * in the context for the one-shot PK11_Sign / PK11_Verify calls. The transform
 * operation is validated by the caller (xmlSecNssSignatureSetKey) */
static int
xmlSecNssSignatureBufferedSetKey(xmlSecTransformPtr transform, xmlSecKeyDataPtr value) {
    xmlSecNssSignatureCtxPtr ctx;

    xmlSecAssert2(xmlSecNssSignatureIsValidOperation(transform), -1);

    ctx = xmlSecNssSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(xmlSecNssSignatureIsBuffered(ctx) == 1, -1);
    xmlSecAssert2(value != NULL, -1);

    if(transform->operation == xmlSecTransformOperationSign) {
        /* set key for signing */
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

#ifndef XMLSEC_NO_EDDSA
        if (ctx->isEdDSA) {
            /* Nothing to do here, will sign in Execute */
        }
#endif /* XMLSEC_NO_EDDSA */

#ifndef XMLSEC_NO_MLDSA
        if (ctx->isMlDsa) {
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
        }
#endif /* XMLSEC_NO_MLDSA */

    } else {
        /* set key for verification */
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

#ifndef XMLSEC_NO_EDDSA
        if (ctx->isEdDSA) {
            /* Nothing to do here, will verify in Verify */
        }
#endif /* XMLSEC_NO_EDDSA */

#ifndef XMLSEC_NO_MLDSA
        if (ctx->isMlDsa) {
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
        }
#endif /* XMLSEC_NO_MLDSA */
    }

    return(0);
}

/* sign the entire message using PK11_Sign / PK11_SignWithMechanism; the caller is responsible for
 * signature cleanup */
static int
xmlSecNssSignatureSignBuffer(xmlSecNssSignatureCtxPtr ctx, SECItem * signature) {
    static const xmlSecByte emptyData = 0;
    xmlSecSize dataSize;
    SECItem dataItem = { siBuffer, NULL, 0 };
    unsigned int sigLen = 0;
    int signatureLen;
    SECStatus status;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(xmlSecNssSignatureIsBuffered(ctx) == 1, -1);
    xmlSecAssert2(ctx->u.sig.privkey != NULL, -1);
    xmlSecAssert2(signature != NULL, -1);

    /* Get data to be signed from the buffer */
    dataItem.data = xmlSecBufferGetData(&(ctx->preSignBuffer));
    dataSize = xmlSecBufferGetSize(&(ctx->preSignBuffer));
    XMLSEC_SAFE_CAST_SIZE_TO_UINT(dataSize, dataItem.len, return(-1), NULL);

    if((dataItem.len == 0) && (dataItem.data == NULL)) {
        /* empty message: use a valid empty buffer to avoid passing a
         * NULL data pointer to NSS */
        dataItem.data = (unsigned char *)&emptyData;
    }

    /* Get signature length */
    signatureLen = PK11_SignatureLen(ctx->u.sig.privkey);
    if (signatureLen <= 0) {
        xmlSecNssError("PK11_SignatureLen", NULL);
        return(-1);
    }
    XMLSEC_SAFE_CAST_INT_TO_UINT(signatureLen, sigLen, return(-1), NULL);

    /* Allocate signature buffer (the caller is responsible for the cleanup) */
    signature->type = siBuffer;
    signature->data = (unsigned char *)PORT_Alloc(sigLen);
    if (signature->data == NULL) {
        xmlSecNssError2("PORT_Alloc", NULL, "size=%u", sigLen);
        return(-1);
    }
    signature->len = sigLen;

    /* Sign the data */
#ifndef XMLSEC_NO_EDDSA
    if (ctx->isEdDSA) {
        status = PK11_Sign(ctx->u.sig.privkey, signature, &dataItem);
        if (status != SECSuccess) {
            xmlSecNssError("PK11_Sign", NULL);
            return(-1);
        }
    } else
#endif /* XMLSEC_NO_EDDSA */

#ifndef XMLSEC_NO_MLDSA
    if (ctx->isMlDsa) {
        /* ML-DSA: sign the entire message using PK11_SignWithMechanism */
        CK_SIGN_ADDITIONAL_CONTEXT mldsaParam;
        SECItem mldsaParamItem;
        const SECItem* mldsaParamPtr = NULL;
        xmlSecSize contextSize;

        /* an empty (0-byte) context is treated as absent, not passed
            as a zero-length context: per FIPS 204 the signed message
            is M' = C || M, so an empty context is byte-identical to
            no context and the signatures are the same (the OpenSSL
            backend passes a zero-length context and produces identical
            signatures). Omitting CK_SIGN_ADDITIONAL_CONTEXT is also
            more conservative, since the NSS behavior for ulContextLen
            == 0 is not exercised by any code path */
        contextSize = (ctx->signatureContext != NULL) ? xmlSecBufferGetSize(ctx->signatureContext) : (xmlSecSize)0;
        if(contextSize > 0) {
            mldsaParam.hedgeVariant = CKH_HEDGE_PREFERRED;
            mldsaParam.pContext = xmlSecBufferGetData(ctx->signatureContext);
            XMLSEC_SAFE_CAST_SIZE_TO_ULONG(contextSize, mldsaParam.ulContextLen, return(-1), NULL);
            memset(&mldsaParamItem, 0, sizeof(mldsaParamItem));
            mldsaParamItem.type = siBuffer;
            mldsaParamItem.data = (unsigned char*)&mldsaParam;
            mldsaParamItem.len = sizeof(mldsaParam);
            mldsaParamPtr = &mldsaParamItem;
        }

        /* Sign the data */
        status = PK11_SignWithMechanism(ctx->u.sig.privkey, CKM_ML_DSA, mldsaParamPtr, signature, &dataItem);
        if (status != SECSuccess) {
            xmlSecNssError("PK11_SignWithMechanism", NULL);
            return(-1);
        }
    } else
#endif /* XMLSEC_NO_MLDSA */

    {
        XMLSEC_UNREFERENCED(status);
        xmlSecInternalError("Unsupported signature mechanism", NULL);
        return(-1);
    }

    /* done */
    return(0);
}

/* returns 1 if signature verified, 0 otherwise, or -1 on error*/
static int
xmlSecNssSignatureVerifyBuffer(xmlSecNssSignatureCtxPtr ctx, SECItem * signature) {
    static const xmlSecByte emptyData = 0;
    xmlSecSize dataSize;
    SECItem dataItem = { siBuffer, NULL, 0 };
    SECStatus status;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(xmlSecNssSignatureIsBuffered(ctx) == 1, -1);
    xmlSecAssert2(ctx->u.vfy.pubkey != NULL, -1);
    xmlSecAssert2(signature != NULL, -1);

    /* Get data to be verified from the buffer */
    dataSize = xmlSecBufferGetSize(&(ctx->preSignBuffer));
    XMLSEC_SAFE_CAST_SIZE_TO_UINT(dataSize, dataItem.len, return(-1), NULL);

    dataItem.data = xmlSecBufferGetData(&(ctx->preSignBuffer));
    if((dataItem.len == 0) && (dataItem.data == NULL)) {
        /* empty message: use a valid empty buffer to avoid passing a NULL
         * data pointer to NSS */
        dataItem.data = (unsigned char *)&emptyData;
    }

#ifndef XMLSEC_NO_EDDSA
    if (ctx->isEdDSA) {
        /* Ed25519 signatures have a fixed length (RFC 8032). A wrong-length
         * signature would otherwise make NSS fail with SEC_ERROR_INVALID_ARGS,
         * which is not classified as a verification failure below and would
         * abort the run with a processing error. Report it up front as a
         * verification failure, consistent with the DSA/ECDSA odd-length
         * handling. */
        if(signature->len != ED25519_SIGN_LEN) {
            return(0);
        }

        status = PK11_Verify(ctx->u.vfy.pubkey, signature, &dataItem, NULL);
        if(status != SECSuccess) {
            if(xmlSecNssSignatureIsBadSignature()) {
                return(0); /* signature verification failed */
            } else {
                xmlSecNssError("PK11_Verify", NULL);
                return(-1);
            }
        }
    } else
#endif /* XMLSEC_NO_EDDSA */

#ifndef XMLSEC_NO_MLDSA
    if (ctx->isMlDsa) {
        CK_SIGN_ADDITIONAL_CONTEXT mldsaParam;
        SECItem mldsaParamItem;
        const SECItem* mldsaParamPtr = NULL;
        unsigned int expectedSignatureLen;
        xmlSecSize contextSize;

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
        if (signature->len != expectedSignatureLen) {
            return(0);
        }

        /* an empty (0-byte) context is treated as absent, not passed as a
           zero-length context: per FIPS 204 the signed message is M' = C ||
           M, so an empty context is byte-identical to no context and the
           signatures are the same (the OpenSSL backend passes a zero-length
           context and produces identical signatures). Omitting
           CK_SIGN_ADDITIONAL_CONTEXT is also more conservative, since the
           NSS behavior for ulContextLen == 0 is not exercised by any code
           path */
        contextSize = (ctx->signatureContext != NULL) ? xmlSecBufferGetSize(ctx->signatureContext) : (xmlSecSize)0;
        if(contextSize > 0) {
            mldsaParam.hedgeVariant = CKH_HEDGE_PREFERRED;
            mldsaParam.pContext = xmlSecBufferGetData(ctx->signatureContext);
            XMLSEC_SAFE_CAST_SIZE_TO_ULONG(contextSize, mldsaParam.ulContextLen, return(-1), NULL);
            memset(&mldsaParamItem, 0, sizeof(mldsaParamItem));
            mldsaParamItem.type = siBuffer;
            mldsaParamItem.data = (unsigned char*)&mldsaParam;
            mldsaParamItem.len = sizeof(mldsaParam);
            mldsaParamPtr = &mldsaParamItem;
        }

        status = PK11_VerifyWithMechanism(
            ctx->u.vfy.pubkey,
            CKM_ML_DSA,
            mldsaParamPtr,
            signature,
            &dataItem,
            NULL
        );
        if(status != SECSuccess) {
            if(xmlSecNssSignatureIsBadSignature()) {
                return(0); /* signature verification failed */
            } else {
                xmlSecNssError("PK11_VerifyWithMechanism", NULL);
                return(-1);
            }
        }
    } else
#endif /* XMLSEC_NO_MLDSA */

    {
        XMLSEC_UNREFERENCED(status);
        xmlSecInternalError("Unsupported signature mechanism", NULL);
        return(-1);
    }

    /* success, signature verified */
    return(1);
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
