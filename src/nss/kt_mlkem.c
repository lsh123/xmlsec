/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_nss_crypto
 * @brief ML-KEM Key Transport transforms implementation for NSS.
 *
 * ML-KEM (FIPS 203) key transport via the standard &lt;enc:EncryptedKey/&gt; element
 * (https://www.w3.org/TR/xmlenc-core1/#sec-EncryptedKey): the &lt;enc:EncryptionMethod/&gt;
 * references one of the ML-KEM transforms and the &lt;enc:CipherValue/&gt; holds the
 * base64 encoded FIPS 203 ciphertext; the resulting 32-byte shared secret becomes
 * the content encryption key (CEK).
 *
 *  - Encrypt (encapsulate): encapsulate(recipient public key) -> (ct, ss);
 *    the shared secret becomes the CEK and the ciphertext is stored in the
 *    KEM key data of the transform context, to be serialized into
 *    &lt;enc:CipherValue/&gt; by the EncryptedKey write code;
 *  - Decrypt (decapsulate): decapsulate(recipient private key, ct) -> ss (CEK).
 */
#include "globals.h"

#include <string.h>

#include <nss.h>
#include <pk11pub.h>
#include <keyhi.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/buffer.h>
#include <xmlsec/errors.h>
#include <xmlsec/keys.h>
#include <xmlsec/private/keys.h>
#include <xmlsec/private.h>
#include <xmlsec/private/transforms.h>
#include <xmlsec/private/transforms_ctx.h>
#include <xmlsec/private/keydata.h>

#include <xmlsec/nss/crypto.h>
#include <xmlsec/nss/pkikeys.h>

#include "../cast_helpers.h"
#include "../keysdata_helpers.h"

/* ML-KEM key transport requires NSS >= 3.129: that release added ML-KEM-512
   support to freebl and softoken (older NSS already supports the ML-KEM-768
   and ML-KEM-1024 variants, but XMLSEC_NO_MLKEM is defined for all NSS
   versions below 3.129; the kyber.h and pk11pub.h declarations used below
   are present earlier and are not the limiting factor). When
   XMLSEC_NO_MLKEM is defined (include/xmlsec/nss/crypto.h) this file
   compiles to a no-op */
#ifndef XMLSEC_NO_MLKEM

#include <kyber.h>


/******************************************************************************
 *
 * Internal NSS ML-KEM CTX
 *
 *****************************************************************************/
typedef struct _xmlSecNssMLKEMCtx             xmlSecNssMLKEMCtx,
                                             *xmlSecNssMLKEMCtxPtr;
struct _xmlSecNssMLKEMCtx {
    SECKEYPublicKey*    pubKey;         /**< recipient public key (encapsulate) */
    SECKEYPrivateKey*   privKey;        /**< recipient private key (decapsulate) */
    KyberParams         params;         /**< the ML-KEM parameter set for this variant */
    xmlSecSize          ciphertextSize; /**< size of the FIPS 203 ciphertext for this variant */
};

/******************************************************************************
 *
 * ML-KEM key transport transform
 *
 *****************************************************************************/
XMLSEC_TRANSFORM_DECLARE(NssMLKEM, xmlSecNssMLKEMCtx)
#define xmlSecNssMLKEMSize XMLSEC_TRANSFORM_SIZE(NssMLKEM)

static int      xmlSecNssMLKEMCheckId                       (xmlSecTransformPtr transform);
static int      xmlSecNssMLKEMInitialize                    (xmlSecTransformPtr transform);
static void     xmlSecNssMLKEMFinalize                      (xmlSecTransformPtr transform);
static int      xmlSecNssMLKEMSetKeyReq                     (xmlSecTransformPtr transform,
                                                             xmlSecKeyReqPtr keyReq);
static int      xmlSecNssMLKEMSetKey                        (xmlSecTransformPtr transform,
                                                             xmlSecKeyPtr key);
static int      xmlSecNssMLKEMExecute                       (xmlSecTransformPtr transform,
                                                             int last,
                                                             xmlSecTransformCtxPtr transformCtx);
static int      xmlSecNssMLKEMEncapsulate                   (xmlSecNssMLKEMCtxPtr ctx,
                                                             xmlSecBufferPtr cipherTextOut,
                                                             xmlSecBufferPtr sharedSecretOut);
static int      xmlSecNssMLKEMDecapsulate                   (xmlSecNssMLKEMCtxPtr ctx,
                                                             xmlSecBufferPtr cipherTextIn,
                                                             xmlSecBufferPtr sharedSecretOut);
static int      xmlSecNssMLKEMProcess                       (xmlSecTransformPtr transform,
                                                             xmlSecTransformCtxPtr transformCtx);

#define XMLSEC_NSS_ML_KEM_KLASS_EX(name)                                                                         \
static xmlSecTransformKlass xmlSecNss ## name ## Klass = {                                                       \
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */                                       \
    xmlSecNssMLKEMSize,                         /* xmlSecSize objSize */                                         \
    xmlSecName ## name,                         /* const xmlChar* name; */                                       \
    xmlSecHref ## name,                         /* const xmlChar* href; */                                       \
    xmlSecTransformUsageEncryptionMethod,                                                                        \
                                                 /* xmlSecTransformUsage usage; */                               \
    xmlSecNssMLKEMInitialize,                   /* xmlSecTransformInitializeMethod initialize; */                \
    xmlSecNssMLKEMFinalize,                     /* xmlSecTransformFinalizeMethod finalize; */                    \
    NULL,                                       /* xmlSecTransformNodeReadMethod readNode; */                    \
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */                  \
    xmlSecNssMLKEMSetKeyReq,                    /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */         \
    xmlSecNssMLKEMSetKey,                       /* xmlSecTransformSetKeyMethod setKey; */                        \
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */                        \
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */              \
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */                      \
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */                        \
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */                      \
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */                        \
    xmlSecNssMLKEMExecute,                      /* xmlSecTransformExecuteMethod execute; */                      \
    NULL,                                       /* void* reserved0; */                                           \
    NULL,                                       /* void* reserved1; */                                           \
};

/* ML-KEM-512 key transport: xmlSecNssMLKEM512Klass */
XMLSEC_NSS_ML_KEM_KLASS_EX(MLKEM512)

/**
 * @brief The ML-KEM-512 key transport transform klass.
 * @return ML-KEM-512 key transport transform klass.
 */
xmlSecTransformId
xmlSecNssTransformMLKEM512GetKlass(void) {
    return(&xmlSecNssMLKEM512Klass);
}

/* ML-KEM-768 key transport: xmlSecNssMLKEM768Klass */
XMLSEC_NSS_ML_KEM_KLASS_EX(MLKEM768)

/**
 * @brief The ML-KEM-768 key transport transform klass.
 * @return ML-KEM-768 key transport transform klass.
 */
xmlSecTransformId
xmlSecNssTransformMLKEM768GetKlass(void) {
    return(&xmlSecNssMLKEM768Klass);
}

/* ML-KEM-1024 key transport: xmlSecNssMLKEM1024Klass */
XMLSEC_NSS_ML_KEM_KLASS_EX(MLKEM1024)

/**
 * @brief The ML-KEM-1024 key transport transform klass.
 * @return ML-KEM-1024 key transport transform klass.
 */
xmlSecTransformId
xmlSecNssTransformMLKEM1024GetKlass(void) {
    return(&xmlSecNssMLKEM1024Klass);
}

static int
xmlSecNssMLKEMCheckId(xmlSecTransformPtr transform) {
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformMLKEM512Id)) {
        return(1);
    } else if(xmlSecTransformCheckId(transform, xmlSecNssTransformMLKEM768Id)) {
        return(1);
    } else if(xmlSecTransformCheckId(transform, xmlSecNssTransformMLKEM1024Id)) {
        return(1);
    }

    /* not found */
    return(0);
}

static int
xmlSecNssMLKEMInitialize(xmlSecTransformPtr transform) {
    xmlSecNssMLKEMCtxPtr ctx;

    xmlSecAssert2(xmlSecNssMLKEMCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssMLKEMSize), -1);

    ctx = xmlSecNssMLKEMGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    memset(ctx, 0, sizeof(xmlSecNssMLKEMCtx));

    if(xmlSecTransformCheckId(transform, xmlSecNssTransformMLKEM512Id)) {
        ctx->params = params_ml_kem512;
        ctx->ciphertextSize = MLKEM512_CIPHERTEXT_BYTES;
    } else if(xmlSecTransformCheckId(transform, xmlSecNssTransformMLKEM768Id)) {
        ctx->params = params_ml_kem768;
        /* NSS kyber.h ships no MLKEM768 macros (the 768 variant kept the
         * legacy KYBER768 names); align these lines with the MLKEM512 and
         * MLKEM1024 naming above and below if a future NSS adds the
         * MLKEM768 macros */
        ctx->ciphertextSize = KYBER768_CIPHERTEXT_BYTES;
    } else if(xmlSecTransformCheckId(transform, xmlSecNssTransformMLKEM1024Id)) {
        ctx->params = params_ml_kem1024;
        ctx->ciphertextSize = MLKEM1024_CIPHERTEXT_BYTES;
    } else {
        xmlSecInvalidTransformError(transform);
        return(-1);
    }

    return(0);
}

static void
xmlSecNssMLKEMFinalize(xmlSecTransformPtr transform) {
    xmlSecNssMLKEMCtxPtr ctx;

    xmlSecAssert(xmlSecNssMLKEMCheckId(transform));
    xmlSecAssert(xmlSecTransformCheckSize(transform, xmlSecNssMLKEMSize));

    ctx = xmlSecNssMLKEMGetCtx(transform);
    xmlSecAssert(ctx != NULL);

    if(ctx->pubKey != NULL) {
        SECKEY_DestroyPublicKey(ctx->pubKey);
        ctx->pubKey = NULL;
    }
    if(ctx->privKey != NULL) {
        SECKEY_DestroyPrivateKey(ctx->privKey);
        ctx->privKey = NULL;
    }
    memset(ctx, 0, sizeof(xmlSecNssMLKEMCtx));
}

static int
xmlSecNssMLKEMSetKeyReq(xmlSecTransformPtr transform, xmlSecKeyReqPtr keyReq) {
    xmlSecNssMLKEMCtxPtr ctx;

    xmlSecAssert2(xmlSecNssMLKEMCheckId(transform), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationEncrypt) ||
                  (transform->operation == xmlSecTransformOperationDecrypt), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssMLKEMSize), -1);
    xmlSecAssert2(keyReq != NULL, -1);

    ctx = xmlSecNssMLKEMGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    keyReq->keyUsage = xmlSecKeyUsageKeyEncapsulate;
    keyReq->keyId = xmlSecNssKeyDataMLKEMId;
    if(transform->operation == xmlSecTransformOperationEncrypt) {
        /* encapsulate: at least public key required */
        keyReq->keyType  = xmlSecKeyDataTypePrivate | xmlSecKeyDataTypePublic;
    } else {
        /* decapsulate: private key required */
        keyReq->keyType  = xmlSecKeyDataTypePrivate;
    }

    return(0);
}

/* returns 0 on success or a negative value otherwise (on failure the transform state is
 * undefined and the transform should not be used) */
static int
xmlSecNssMLKEMSetKey(xmlSecTransformPtr transform, xmlSecKeyPtr key) {
    xmlSecNssMLKEMCtxPtr ctx;

    xmlSecAssert2(xmlSecNssMLKEMCheckId(transform), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationEncrypt) ||
                  (transform->operation == xmlSecTransformOperationDecrypt), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssMLKEMSize), -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(xmlSecKeyDataCheckId(xmlSecKeyGetValue(key), xmlSecNssKeyDataMLKEMId), -1);

    ctx = xmlSecNssMLKEMGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    /* the key can only be set once */
    xmlSecAssert2((ctx->pubKey == NULL) && (ctx->privKey == NULL), -1);

    /*
     * Store both the public and the private key (if present), regardless of
     * the transform operation: the encapsulation/decapsulation direction is
     * determined by the transform operation at the execution time (see
     * xmlSecNssMLKEMProcess). A public-only key cannot be used for
     * decapsulation and a private-only key cannot be used for encapsulation;
     * a clear error is reported at the execution time in either case.
     */
    if((xmlSecKeyGetType(key) & xmlSecKeyDataTypePublic) != 0) {
        ctx->pubKey = xmlSecNssPKIKeyDataGetPubKey(xmlSecKeyGetValue(key));
        if(ctx->pubKey == NULL) {
            xmlSecInternalError("xmlSecNssPKIKeyDataGetPubKey",
                xmlSecTransformGetName(transform));
            return(-1);
        }
        /* verify that the public key parameter set matches the transform variant */
        if(ctx->pubKey->u.kyber.params != ctx->params) {
            xmlSecInvalidTypeError("ML-KEM public key parameter set mismatch",
                xmlSecTransformGetName(transform));
            return(-1);
        }
    }

    /*
     * The private key is optional: a public-only key cannot be used for
     * decapsulation (a clear error is reported at the execution time in
     * that case).
     */
    if((xmlSecKeyGetType(key) & xmlSecKeyDataTypePrivate) != 0) {
        xmlSecSize expectedPrivKeySize;
        unsigned int privKeyStrengthInBits;

        ctx->privKey = xmlSecNssPKIKeyDataGetPrivKey(xmlSecKeyGetValue(key));
        if(ctx->privKey == NULL) {
            xmlSecInternalError("xmlSecNssPKIKeyDataGetPrivKey",
                xmlSecTransformGetName(transform));
            return(-1);
        }

        /* verify that the private key parameter set matches the transform variant;
         * NSS does not expose the parameter set of a private key directly, so
         * compare the key strength (the private key value size in bits, derived
         * from the CKA_PARAMETER_SET attribute) with the expected size for this
         * variant; a zero strength means the parameter set cannot be
         * determined, in which case the check is skipped and NSS will report a
         * decapsulation error at the execution time if the key does not match */
        if(ctx->params == params_ml_kem512) {
            expectedPrivKeySize = MLKEM512_PRIVATE_KEY_BYTES;
        } else if(ctx->params == params_ml_kem768) {
            expectedPrivKeySize = KYBER768_PRIVATE_KEY_BYTES;
        } else { /* ctx->params == params_ml_kem1024 */
            expectedPrivKeySize = MLKEM1024_PRIVATE_KEY_BYTES;
        }
        privKeyStrengthInBits = SECKEY_PrivateKeyStrengthInBits(ctx->privKey);
        if((privKeyStrengthInBits != 0) && ((xmlSecSize)privKeyStrengthInBits != (8 * expectedPrivKeySize))) {
            xmlSecInvalidTypeError("ML-KEM private key parameter set mismatch",
                xmlSecTransformGetName(transform));
            return(-1);
        }
    }

    if((ctx->pubKey == NULL) && (ctx->privKey == NULL)) {
        xmlSecInternalError("the ML-KEM key has neither a public nor a private key",
            xmlSecTransformGetName(transform));
        return(-1);
    }

    /* success */
    return(0);
}

/**
 * This function can be called either from xmlSecKeyDataEncryptedKeyXmlRead()
 * or from xmlSecEncCtxEncryptedKeyXmlWrite().
 */
static int
xmlSecNssMLKEMExecute(
    xmlSecTransformPtr transform,
    int last,
    xmlSecTransformCtxPtr transformCtx
) {
    int ret;

    xmlSecAssert2(xmlSecNssMLKEMCheckId(transform), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationEncrypt) ||
                  (transform->operation == xmlSecTransformOperationDecrypt), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssMLKEMSize), -1);

    if(transform->status == xmlSecTransformStatusNone) {
        transform->status = xmlSecTransformStatusWorking;
    }

    if((transform->status == xmlSecTransformStatusWorking) && (last == 0)) {
        /* just do nothing */
    } else if((transform->status == xmlSecTransformStatusWorking) && (last != 0)) {
        ret = xmlSecNssMLKEMProcess(transform, transformCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNssMLKEMProcess", xmlSecTransformGetName(transform));
            return(-1);
        }
        transform->status = xmlSecTransformStatusFinished;
    } else if(transform->status == xmlSecTransformStatusFinished) {
        /* the only way we can get here is if there is no input */
        xmlSecAssert2(xmlSecBufferGetSize(&(transform->inBuf)) == 0, -1);
    } else {
        xmlSecInvalidTransformStatusError(transform);
        return(-1);
    }
    return(0);
}

static int
xmlSecNssMLKEMEncapsulate(
    xmlSecNssMLKEMCtxPtr ctx,
    xmlSecBufferPtr cipherTextOut,
    xmlSecBufferPtr sharedSecretOut
) {
    PK11SymKey* symKey = NULL;
    SECItem* ciphertext = NULL;
    SECItem* keyItem;
    int res = -1;

    xmlSecAssert2(ctx != NULL, -1);
    if(ctx->pubKey == NULL) {
        xmlSecInvalidDataError("encapsulation requires the ML-KEM public key", NULL);
        return(-1);
    }
    xmlSecAssert2(ctx->ciphertextSize > 0, -1);
    xmlSecAssert2(cipherTextOut != NULL, -1);
    xmlSecAssert2(xmlSecBufferIsSecure(cipherTextOut), -1);
    xmlSecAssert2(sharedSecretOut != NULL, -1);
    xmlSecAssert2(xmlSecBufferIsSecure(sharedSecretOut), -1);

    /* perform encapsulation */
    if(PK11_Encapsulate(ctx->pubKey, CKM_GENERIC_SECRET_KEY_GEN, 0, 0, &symKey, &ciphertext) != SECSuccess) {
        xmlSecNssError("PK11_Encapsulate", NULL);
        goto done;
    }

    /* extract the raw shared secret from the generated symmetric key */
    if(PK11_ExtractKeyValue(symKey) != SECSuccess) {
        xmlSecNssError("PK11_ExtractKeyValue", NULL);
        goto done;
    }
    keyItem = PK11_GetKeyData(symKey);
    if(keyItem == NULL) {
        xmlSecNssError("PK11_GetKeyData", NULL);
        goto done;
    }

    /* validate the shared secret size against the FIPS 203 value (32 bytes
     * for all ML-KEM variants); an unexpected size would otherwise produce
     * a malformed CEK that only fails later with a confusing error at
     * content decryption */
    if(keyItem->len != KYBER_SHARED_SECRET_BYTES) {
        xmlSecInvalidSizeError("Shared secret", (xmlSecSize)keyItem->len,
            (xmlSecSize)KYBER_SHARED_SECRET_BYTES, NULL);
        goto done;
    }

    /* validate the ciphertext size before writing either output so a
     * mismatched ciphertext does not leave the shared secret behind in the
     * output buffer (matches the OpenSSL and MSCng backends) */
    if((xmlSecSize)ciphertext->len != ctx->ciphertextSize) {
        xmlSecInvalidSizeError("Output ciphertext", (xmlSecSize)ciphertext->len,
            ctx->ciphertextSize, NULL);
        goto done;
    }

    /* write the shared secret so the caller can use it as the CEK */
    if(xmlSecBufferSetData(sharedSecretOut, keyItem->data, keyItem->len) < 0) {
        xmlSecInternalError2("xmlSecBufferSetData(ss)", NULL,
            "size=%u", keyItem->len);
        goto done;
    }

    /* write the ciphertext */
    if(xmlSecBufferSetData(cipherTextOut, ciphertext->data, ciphertext->len) < 0) {
        xmlSecInternalError2("xmlSecBufferSetData(ct)", NULL,
            "size=%u", ciphertext->len);
        goto done;
    }

    /* done */
    res = 0;

done:
    if(ciphertext != NULL) {
        SECITEM_FreeItem(ciphertext, PR_TRUE);
    }
    if(symKey != NULL) {
        PK11_FreeSymKey(symKey);
    }
    return(res);
}

static int
xmlSecNssMLKEMDecapsulate(
    xmlSecNssMLKEMCtxPtr ctx,
    xmlSecBufferPtr cipherTextIn,
    xmlSecBufferPtr sharedSecretOut
) {
    PK11SymKey* symKey = NULL;
    SECItem* keyItem;
    SECItem ciphertext;
    xmlSecSize inSize;
    int res = -1;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->privKey != NULL, -1);
    xmlSecAssert2(ctx->ciphertextSize > 0, -1);
    xmlSecAssert2(cipherTextIn != NULL, -1);
    xmlSecAssert2(sharedSecretOut != NULL, -1);
    xmlSecAssert2(xmlSecBufferIsSecure(sharedSecretOut), -1);

    inSize = xmlSecBufferGetSize(cipherTextIn);
    if(inSize != ctx->ciphertextSize) {
        xmlSecInvalidSizeError("Input ciphertext", inSize, ctx->ciphertextSize, NULL);
        return(-1);
    }

    memset(&ciphertext, 0, sizeof(ciphertext));
    ciphertext.type = siBuffer;
    ciphertext.data = xmlSecBufferGetData(cipherTextIn);
    XMLSEC_SAFE_CAST_SIZE_TO_UINT(inSize, ciphertext.len, return(-1), NULL);

    /* perform decapsulation */
    if(PK11_Decapsulate(ctx->privKey, &ciphertext, CKM_GENERIC_SECRET_KEY_GEN, 0, 0, &symKey) != SECSuccess) {
        xmlSecNssError("PK11_Decapsulate", NULL);
        goto done;
    }

    /* extract the raw shared secret from the generated symmetric key */
    if(PK11_ExtractKeyValue(symKey) != SECSuccess) {
        xmlSecNssError("PK11_ExtractKeyValue", NULL);
        goto done;
    }
    keyItem = PK11_GetKeyData(symKey);
    if(keyItem == NULL) {
        xmlSecNssError("PK11_GetKeyData", NULL);
        goto done;
    }

    /* validate the shared secret size against the FIPS 203 value (32 bytes
     * for all ML-KEM variants); an unexpected size would otherwise produce
     * a malformed CEK that only fails later with a confusing error at
     * content decryption */
    if(keyItem->len != KYBER_SHARED_SECRET_BYTES) {
        xmlSecInvalidSizeError("Shared secret", (xmlSecSize)keyItem->len,
            (xmlSecSize)KYBER_SHARED_SECRET_BYTES, NULL);
        goto done;
    }

    /* write the shared secret: this becomes the CEK for content decryption */
    if(xmlSecBufferSetData(sharedSecretOut, keyItem->data, keyItem->len) < 0) {
        xmlSecInternalError2("xmlSecBufferSetData(ss)", NULL,
            "size=%u", keyItem->len);
        goto done;
    }

    /* done */
    res = 0;

done:
    if(symKey != NULL) {
        PK11_FreeSymKey(symKey);
    }
    return(res);
}

/**
 * This function can be called either from xmlSecKeyDataEncryptedKeyXmlRead()
 * or from xmlSecEncCtxEncryptedKeyXmlWrite():
 * - Parent Sign read: Encrypt + no input -> encapsulate
 * - Parent Sign write: Encrypt + KEM key data present -> write ciphertext
 * - Parent Verify read: Decrypt + input present -> decapsulate
 * - Parent Encrypt read: Encrypt + no input -> encapsulate
 * - Parent Encrypt write: Encrypt + KEM key data present -> write ciphertext
 * - Parent Decrypt read: Decrypt + input present -> decapsulate
 */
static int
xmlSecNssMLKEMProcess(xmlSecTransformPtr transform, xmlSecTransformCtxPtr transformCtx) {
    xmlSecNssMLKEMCtxPtr ctx;
    xmlSecBufferPtr in, out;
    xmlSecSize inSize;
    int ret;

    xmlSecAssert2(xmlSecNssMLKEMCheckId(transform), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationEncrypt) || (transform->operation == xmlSecTransformOperationDecrypt), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssMLKEMSize), -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecNssMLKEMGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->ciphertextSize > 0, -1);

    in = &(transform->inBuf);
    out = &(transform->outBuf);
    inSize = xmlSecBufferGetSize(in);
    xmlSecAssert2(xmlSecBufferGetSize(out) == 0, -1);

    /* encapsulate or decapsulate shared secret into output buffer,
     * so it must be marked secure before the first allocation */
    xmlSecBufferMakeSecure(out);

    if(transform->operation == xmlSecTransformOperationEncrypt) {
        xmlSecKeyDataPtr kemKeyData;
        xmlSecBufferPtr ciphertext;

        kemKeyData = xmlSecTransformCtxExtraKeyDataEnsure(transformCtx, xmlSecKeyDataKEMId);
        if(kemKeyData == NULL) {
            xmlSecInternalError("xmlSecTransformCtxExtraKeyDataEnsure(xmlSecKeyDataKEMId)", NULL);
            return(-1);
        }

        ciphertext = xmlSecKeyDataKEMGetCiphertext(kemKeyData);
        if(ciphertext == NULL) {
            xmlSecInternalError("xmlSecKeyDataKEMGetCiphertext", NULL);
            return(-1);
        }

        /* check if we already have KEM key data available and we just need to write it */
        if(xmlSecBufferIsEmpty(ciphertext)) {
            /* encapsulation takes no input and produces a fresh ciphertext; the
             * ciphertext is stored in the KEM key data of the transform context
             * and serialized into <enc:CipherValue/> by the EncryptedKey write code */
            if(inSize != 0) {
                xmlSecInvalidDataError("Unexpected input for KEM encapsulation", NULL);
                return(-1);
            }

            ret = xmlSecNssMLKEMEncapsulate(ctx, ciphertext, out);
            if(ret < 0) {
                xmlSecInternalError("xmlSecNssMLKEMEncapsulate", xmlSecTransformGetName(transform));
                return(-1);
            }
        } else {
            /* ignore input data, we are writing the ciphertext from previous encapsulation */
            if(xmlSecBufferGetSize(ciphertext) != ctx->ciphertextSize) {
                xmlSecInvalidSizeError("KEM ciphertext", xmlSecBufferGetSize(ciphertext), ctx->ciphertextSize, NULL);
                return(-1);
            }

            ret = xmlSecBufferSetData(out, xmlSecBufferGetData(ciphertext), xmlSecBufferGetSize(ciphertext));
            if(ret < 0) {
                xmlSecInternalError("xmlSecBufferSetData", NULL);
                return(-1);
            }
        }
    } else if(transform->operation == xmlSecTransformOperationDecrypt) {
        /* decapsulation consumes the ciphertext from the input buffer */
        if(inSize == 0) {
            xmlSecInvalidDataError("Empty KEM ciphertext", NULL);
            return(-1);
        }
        if(ctx->privKey == NULL) {
            xmlSecInvalidDataError("decapsulation requires the ML-KEM private key",
                                   xmlSecTransformGetName(transform));
            return(-1);
        }

        ret = xmlSecNssMLKEMDecapsulate(ctx, in, out);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNssMLKEMDecapsulate", xmlSecTransformGetName(transform));
            return(-1);
        }
    } else {
        xmlSecInvalidTransformError2(transform,
            "Unsupported operation for ML-KEM transform (operation=%d)",
            (int)transform->operation);
        return(-1);
    }

    /* the input has been consumed */
    xmlSecBufferClear(in);

    /*
     * Truncate the shared secret to the expected content-decryption key size
     * if the KEM output is longer (e.g. the 32-byte ML-KEM shared secret vs.
     * a 16-byte AES-128 CEK); a mismatch larger than the KEM output is
     * rejected outright.
     */
    if(transform->expectedOutputSize > 0) {
        xmlSecSize outSize = xmlSecBufferGetSize(out);
        if(transform->expectedOutputSize > outSize) {
            xmlSecInvalidSizeLessThanError("Output data", outSize, transform->expectedOutputSize,
                xmlSecTransformGetName(transform));
            return(-1);
        }
        if(transform->expectedOutputSize < outSize) {
            ret = xmlSecBufferSetSize(out, transform->expectedOutputSize);
            if(ret < 0) {
                xmlSecInternalError2("xmlSecBufferSetSize", xmlSecTransformGetName(transform),
                    "size=" XMLSEC_SIZE_FMT, transform->expectedOutputSize);
                return(-1);
            }
        }
    }

    /* done */
    return(0);
}

#else /* XMLSEC_NO_MLKEM */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* XMLSEC_NO_MLKEM */
