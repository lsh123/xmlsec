/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_openssl_crypto
 * @brief Private/public (EVP) signatures implementation for OpenSSL.
 */
#include "globals.h"

#include <string.h>

#include <openssl/evp.h>
#include <openssl/rand.h>


#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>
#include <xmlsec/transforms.h>
#include <xmlsec/errors.h>
#include <xmlsec/private.h>

#include <xmlsec/openssl/crypto.h>
#include <xmlsec/openssl/evp.h>
#include "openssl_compat.h"


#if !defined(XMLSEC_OPENSSL_API_111)
#include <openssl/core_names.h>
#include <openssl/provider.h>
#endif /* !defined(XMLSEC_OPENSSL_API_111) */

#include "../cast_helpers.h"
#include "../transform_helpers.h"
#include "private.h"

/*
 * The ECDSA signatures are implemented in this file for OpenSSL 3.0.0 and newer;
 * on OpenSSL 1.1.x the ECDSA support is disabled here and is provided by
 * src/openssl/signatures_legacy.c instead.
 *
 * https://www.openssl.org/docs/manmaster/man7/EVP_SIGNATURE-ECDSA.html
 */
#if defined(XMLSEC_OPENSSL_API_111)
#define XMLSEC_NO_EC 1
#endif /* defined(XMLSEC_OPENSSL_API_111) */


#ifndef XMLSEC_NO_DSA
#include <openssl/dsa.h>
#endif /* XMLSEC_NO_DSA */

#ifndef XMLSEC_NO_EC
#include <openssl/ec.h>
#endif /* XMLSEC_NO_EC */

/******************************************************************************
 *
 * Internal OpenSSL evp signatures ctx
 *
 *****************************************************************************/

typedef enum {
    xmlSecOpenSSLEvpSignatureFormat_DoNothing,        /* do nothing */
    xmlSecOpenSSLEvpSignatureFormat_Dsa,              /* dsa signatures: r+s are concatenated using fixed size */
    xmlSecOpenSSLEvpSignatureFormat_Ecdsa,            /* ecdsa signatures: r+s are concatenated using size of the key */
} xmlSecOpenSSLEvpSignatureFormat;

typedef struct _xmlSecOpenSSLEvpSignatureCtx    xmlSecOpenSSLEvpSignatureCtx,
                                                *xmlSecOpenSSLEvpSignatureCtxPtr;
struct _xmlSecOpenSSLEvpSignatureCtx {
    /* key  */
    xmlSecKeyDataId     keyId;
    EVP_PKEY*           pKey;
    xmlSecSize          keySizeBits;
#ifndef XMLSEC_NO_DSA
    /* the DSA order q size in bits: the DSA r/s I2OSP width comes from it (RFC 6931);
     * note that keySizeBits is the DSA prime p size, which is not the same */
    xmlSecSize          keyOrderSizeBits;
#endif /* XMLSEC_NO_DSA */

    /* digest (if any) */
    const EVP_MD*       digest;
    int                 digestNeedsToBeFreed;
    EVP_MD_CTX*         digestCtx;

    /* either digest of content; or the content to be signed */
    xmlSecBuffer        preSignBuffer;

    /* signature */
#if defined(XMLSEC_OPENSSL_API_350)
    const char*         signatureName;
    xmlSecBufferPtr     signatureContext;
#endif /* defined(XMLSEC_OPENSSL_API_350) */

    /* signature format and padding (if any) */
    xmlSecOpenSSLEvpSignatureFormat signatureFormat;
    int                 rsaPadding;
};


#ifndef XMLSEC_NO_DSA
static int      xmlSecOpenSSLEvpSignatureDsa_XmlDSig2OpenSSL    (xmlSecTransformCtxPtr transformCtx,
                                                                 xmlSecSize keyOrderSizeBits,
                                                                 const xmlSecByte * data,
                                                                 xmlSecSize dataSize,
                                                                 unsigned char ** out,
                                                                 int * outLen);
static int      xmlSecOpenSSLEvpSignatureDsa_OpenSSL2XmlDSig    (xmlSecTransformCtxPtr transformCtx,
                                                                 xmlSecSize keyOrderSizeBits,
                                                                 xmlSecBufferPtr data);
#endif /* XMLSEC_NO_DSA */

#ifndef XMLSEC_NO_EC
static int      xmlSecOpenSSLEvpSignatureEcdsa_XmlDSig2OpenSSL  (xmlSecTransformCtxPtr transformCtx,
                                                                 xmlSecSize keySizeBits,
                                                                 const xmlSecByte * data,
                                                                 xmlSecSize dataSize,
                                                                 unsigned char ** out,
                                                                 int * outLen);
static int      xmlSecOpenSSLEvpSignatureEcdsa_OpenSSL2XmlDSig  (xmlSecTransformCtxPtr transformCtx,
                                                                 xmlSecSize keySizeBits,
                                                                 xmlSecBufferPtr data);
#endif /* XMLSEC_NO_EC */

/******************************************************************************
 *
 * EVP Signature transforms
 *
 *****************************************************************************/
XMLSEC_TRANSFORM_DECLARE(OpenSSLEvpSignature, xmlSecOpenSSLEvpSignatureCtx)
#define xmlSecOpenSSLEvpSignatureSize XMLSEC_TRANSFORM_SIZE(OpenSSLEvpSignature)

static int      xmlSecOpenSSLEvpSignatureCheckId                (xmlSecTransformPtr transform);
static int      xmlSecOpenSSLEvpSignatureInitialize             (xmlSecTransformPtr transform);
static void     xmlSecOpenSSLEvpSignatureFinalize               (xmlSecTransformPtr transform);
static int      xmlSecOpenSSLEvpSignatureSetKeyReq              (xmlSecTransformPtr transform,
                                                                 xmlSecKeyReqPtr keyReq);
static int      xmlSecOpenSSLEvpSignatureSetKey                 (xmlSecTransformPtr transform,
                                                                 xmlSecKeyPtr key);
static int      xmlSecOpenSSLEvpSignatureVerify                 (xmlSecTransformPtr transform,
                                                                 const xmlSecByte* data,
                                                                 xmlSecSize dataSize,
                                                                 xmlSecTransformCtxPtr transformCtx);
static int      xmlSecOpenSSLEvpSignatureExecute                (xmlSecTransformPtr transform,
                                                                 int last,
                                                                 xmlSecTransformCtxPtr transformCtx);


/* Helper macros to define the transform klass */

#define XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS_EX(name, readNode)                                                      \
static xmlSecTransformKlass xmlSecOpenSSL ## name ## Klass = {                                                     \
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */                                         \
    xmlSecOpenSSLEvpSignatureSize,              /* xmlSecSize objSize */                                           \
    xmlSecName ## name,                         /* const xmlChar* name; */                                         \
    xmlSecHref ## name,                         /* const xmlChar* href; */                                         \
    xmlSecTransformUsageSignatureMethod,        /* xmlSecTransformUsage usage; */                                  \
    xmlSecOpenSSLEvpSignatureInitialize,        /* xmlSecTransformInitializeMethod initialize; */                  \
    xmlSecOpenSSLEvpSignatureFinalize,          /* xmlSecTransformFinalizeMethod finalize; */                      \
    readNode,                                   /* xmlSecTransformNodeReadMethod readNode; */                      \
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */                    \
    xmlSecOpenSSLEvpSignatureSetKeyReq,         /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */           \
    xmlSecOpenSSLEvpSignatureSetKey,            /* xmlSecTransformSetKeyMethod setKey; */                          \
    xmlSecOpenSSLEvpSignatureVerify,            /* xmlSecTransformVerifyMethod verify; */                          \
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */                \
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */                        \
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */                          \
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */                        \
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */                          \
    xmlSecOpenSSLEvpSignatureExecute,           /* xmlSecTransformExecuteMethod execute; */                        \
    NULL,                                       /* void* reserved0; */                                             \
    NULL,                                       /* void* reserved1; */                                             \
};

#define XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(name)                                                        \
    XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS_EX(name, NULL)

static int
xmlSecOpenSSLEvpSignatureCheckId(xmlSecTransformPtr transform) {
    /******************************************************************************
     *
     * RSA
     *
     *****************************************************************************/
#ifndef XMLSEC_NO_RSA

#ifndef XMLSEC_NO_MD5
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaMd5Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_MD5 */

#ifndef XMLSEC_NO_RIPEMD160
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaRipemd160Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_RIPEMD160 */

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaSha1Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA224
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaSha224Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA224 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaSha256Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaSha384Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaSha512Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaPssSha1Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA224
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaPssSha224Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA224 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaPssSha256Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaPssSha384Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaPssSha512Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA3
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaPssSha3_224Id)) {
        return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaPssSha3_256Id)) {
        return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaPssSha3_384Id)) {
        return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaPssSha3_512Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA3 */

#endif /* XMLSEC_NO_RSA */


    /******************************************************************************
     *
     * DSA
     *
     *****************************************************************************/
#ifndef XMLSEC_NO_DSA

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformDsaSha1Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformDsaSha256Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA256 */

#endif /* XMLSEC_NO_DSA */

    /******************************************************************************
     *
     * EC
     *
     *****************************************************************************/
#ifndef XMLSEC_NO_EC

#ifndef XMLSEC_NO_RIPEMD160
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEcdsaRipemd160Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_RIPEMD160 */

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEcdsaSha1Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA224
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEcdsaSha224Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA224 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEcdsaSha256Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEcdsaSha384Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEcdsaSha512Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA3
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEcdsaSha3_224Id)) {
        return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEcdsaSha3_256Id)) {
        return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEcdsaSha3_384Id)) {
        return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEcdsaSha3_512Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SHA3 */

#endif /* XMLSEC_NO_EC */

    /******************************************************************************
     *
     * GOST
     *
     *****************************************************************************/
#ifndef XMLSEC_NO_GOST
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformGost2001GostR3411_94Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_GOST */

#ifndef XMLSEC_NO_GOST2012
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformGostR3410_2012GostR3411_2012_256Id)) {
        return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformGostR3410_2012GostR3411_2012_512Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_GOST2012 */

    /******************************************************************************
     *
     * ML-DSA
     *
     *****************************************************************************/
#ifndef XMLSEC_NO_MLDSA
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformMLDSA44Id)) {
        return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformMLDSA65Id)) {
        return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformMLDSA87Id)) {
        return(1);
    } else
#endif /* XMLSEC_NO_MLDSA */

    /******************************************************************************
     *
     * SLH-DSA
     *
     *****************************************************************************/
#ifndef XMLSEC_NO_SLHDSA
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformSLHDSA_SHA2_128fId)) {
        return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformSLHDSA_SHA2_128sId)) {
        return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformSLHDSA_SHA2_192fId)) {
        return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformSLHDSA_SHA2_192sId)) {
        return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformSLHDSA_SHA2_256fId)) {
        return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformSLHDSA_SHA2_256sId)) {
        return(1);
    } else
#endif /* XMLSEC_NO_SLHDSA */

    /******************************************************************************
     *
     * EdDSA
     *
     *****************************************************************************/
#ifndef XMLSEC_NO_EDDSA
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEdDSAEd25519Id)) {
        return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEdDSAEd25519ctxId)) {
        return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEdDSAEd25519phId)) {
        return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEdDSAEd448Id)) {
        return(1);
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEdDSAEd448phId)) {
        return(1);
    } else
#endif /* XMLSEC_NO_EDDSA */

    /******************************************************************************
     *
     * Unknown
     *
     *****************************************************************************/
    {
        return(0);
    }
}

/* small helper macro to reduce clutter in the code */
#if !defined(XMLSEC_OPENSSL_API_111)

static int
xmlSecOpenSSLEvpSignatureSetByName(xmlSecOpenSSLEvpSignatureCtxPtr ctx, const char * digestName) {
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->digest == NULL, -1);
    xmlSecAssert2(digestName != NULL, -1);

    ctx->digest = EVP_MD_fetch(xmlSecOpenSSLGetLibCtx(), digestName, NULL);
    if(ctx->digest == NULL) {
        xmlSecOpenSSLError2("EVP_MD_fetch", NULL, "digestName=%s", xmlSecErrorsSafeString(digestName));
        return(-1);
    }
    ctx->digestNeedsToBeFreed = 1;
    return(0);
}
#define XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, digestVal, digestName)      \
    if (xmlSecOpenSSLEvpSignatureSetByName((ctx), (digestName)) < 0) {                      \
        xmlSecInternalError2("xmlSecOpenSSLEvpSignatureSetByName",                          \
            xmlSecTransformGetName(transform),                                              \
            "digestName=%s", xmlSecErrorsSafeString(digestName));                           \
        xmlSecOpenSSLEvpSignatureFinalize(transform);                                       \
        return(-1);                                                                         \
    }

#else /* !defined(XMLSEC_OPENSSL_API_111) */

#define XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, digestVal, digestName)          \
    (ctx)->digest = (digestVal)

#endif /* !defined(XMLSEC_OPENSSL_API_111) */

#if !defined(XMLSEC_NO_GOST) || !defined(XMLSEC_NO_GOST2012)
/* Not all algorithms have been converted to the new providers design (e.g. GOST) */
static int
xmlSecOpenSSLEvpSignatureSetGostDigestByName(xmlSecOpenSSLEvpSignatureCtxPtr ctx, const char * digestName) {
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->digest == NULL, -1);
    xmlSecAssert2(digestName != NULL, -1);

    ctx->digest = EVP_get_digestbyname(digestName);
    if (ctx->digest == NULL) {
        xmlSecOpenSSLError2("EVP_get_digestbyname", NULL, "digestName=%s", xmlSecErrorsSafeString(digestName));
        return(-1);
    }

    return(0);
}

#define XMLSEC_OPENSSL_EVP_SIGNATURE_SET_GOST_DIGEST(transform, ctx, digestName)            \
    if (xmlSecOpenSSLEvpSignatureSetGostDigestByName((ctx), (digestName)) < 0) {            \
        xmlSecInternalError2("xmlSecOpenSSLEvpSignatureSetGostDigestByName",                \
            xmlSecTransformGetName(transform),                                              \
            "digestName=%s", xmlSecErrorsSafeString(digestName));                           \
        xmlSecOpenSSLEvpSignatureFinalize(transform);                                       \
        return(-1);                                                                         \
    }

#endif /* !defined(XMLSEC_NO_GOST) || !defined(XMLSEC_NO_GOST2012) */

static int
xmlSecOpenSSLEvpSignatureInitialize(xmlSecTransformPtr transform) {
    xmlSecOpenSSLEvpSignatureCtxPtr ctx;

    xmlSecAssert2(xmlSecOpenSSLEvpSignatureCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecOpenSSLEvpSignatureSize), -1);

    ctx = xmlSecOpenSSLEvpSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    memset(ctx, 0, sizeof(xmlSecOpenSSLEvpSignatureCtx));

    /******************************************************************************
     *
     * RSA
     *
     *****************************************************************************/
#ifndef XMLSEC_NO_RSA

#ifndef XMLSEC_NO_MD5
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaMd5Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_md5(), OSSL_DIGEST_NAME_MD5);
        ctx->keyId           = xmlSecOpenSSLKeyDataRsaId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->rsaPadding      = RSA_PKCS1_PADDING;
    } else
#endif /* XMLSEC_NO_MD5 */

#ifndef XMLSEC_NO_RIPEMD160
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaRipemd160Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_ripemd160(), OSSL_DIGEST_NAME_RIPEMD160);
        ctx->keyId           = xmlSecOpenSSLKeyDataRsaId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->rsaPadding      = RSA_PKCS1_PADDING;
    } else
#endif /* XMLSEC_NO_RIPEMD160 */

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaSha1Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha1(), OSSL_DIGEST_NAME_SHA1);
        ctx->keyId           = xmlSecOpenSSLKeyDataRsaId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->rsaPadding      = RSA_PKCS1_PADDING;
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA224
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaSha224Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha224(), OSSL_DIGEST_NAME_SHA2_224);
        ctx->keyId           = xmlSecOpenSSLKeyDataRsaId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->rsaPadding      = RSA_PKCS1_PADDING;
    } else
#endif /* XMLSEC_NO_SHA224 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaSha256Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha256(), OSSL_DIGEST_NAME_SHA2_256);
        ctx->keyId           = xmlSecOpenSSLKeyDataRsaId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->rsaPadding      = RSA_PKCS1_PADDING;
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaSha384Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha384(), OSSL_DIGEST_NAME_SHA2_384);
        ctx->keyId           = xmlSecOpenSSLKeyDataRsaId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->rsaPadding      = RSA_PKCS1_PADDING;
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaSha512Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha512(), OSSL_DIGEST_NAME_SHA2_512);
        ctx->keyId           = xmlSecOpenSSLKeyDataRsaId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->rsaPadding      = RSA_PKCS1_PADDING;
    } else
#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaPssSha1Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha1(), OSSL_DIGEST_NAME_SHA1);
        ctx->keyId           = xmlSecOpenSSLKeyDataRsaId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->rsaPadding      = RSA_PKCS1_PSS_PADDING;
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA224
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaPssSha224Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha224(), OSSL_DIGEST_NAME_SHA2_224);
        ctx->keyId           = xmlSecOpenSSLKeyDataRsaId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->rsaPadding      = RSA_PKCS1_PSS_PADDING;
    } else
#endif /* XMLSEC_NO_SHA224 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaPssSha256Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha256(), OSSL_DIGEST_NAME_SHA2_256);
        ctx->keyId           = xmlSecOpenSSLKeyDataRsaId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->rsaPadding      = RSA_PKCS1_PSS_PADDING;
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaPssSha384Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha384(), OSSL_DIGEST_NAME_SHA2_384);
        ctx->keyId           = xmlSecOpenSSLKeyDataRsaId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->rsaPadding      = RSA_PKCS1_PSS_PADDING;
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaPssSha512Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha512(), OSSL_DIGEST_NAME_SHA2_512);
        ctx->keyId           = xmlSecOpenSSLKeyDataRsaId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->rsaPadding      = RSA_PKCS1_PSS_PADDING;
    } else
#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA3
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaPssSha3_224Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha3_224(), OSSL_DIGEST_NAME_SHA3_224);
        ctx->keyId           = xmlSecOpenSSLKeyDataRsaId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->rsaPadding      = RSA_PKCS1_PSS_PADDING;
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaPssSha3_256Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha3_256(), OSSL_DIGEST_NAME_SHA3_256);
        ctx->keyId           = xmlSecOpenSSLKeyDataRsaId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->rsaPadding      = RSA_PKCS1_PSS_PADDING;
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaPssSha3_384Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha3_384(), OSSL_DIGEST_NAME_SHA3_384);
        ctx->keyId           = xmlSecOpenSSLKeyDataRsaId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->rsaPadding      = RSA_PKCS1_PSS_PADDING;
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformRsaPssSha3_512Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha3_512(), OSSL_DIGEST_NAME_SHA3_512);
        ctx->keyId           = xmlSecOpenSSLKeyDataRsaId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->rsaPadding      = RSA_PKCS1_PSS_PADDING;
    } else
#endif /* XMLSEC_NO_SHA3 */

#endif /* XMLSEC_NO_RSA */

    /******************************************************************************
     *
     * DSA
     *
     *****************************************************************************/
#ifndef XMLSEC_NO_DSA

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformDsaSha1Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha1(), OSSL_DIGEST_NAME_SHA1);
        ctx->keyId           = xmlSecOpenSSLKeyDataDsaId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_Dsa;
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformDsaSha256Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha256(), OSSL_DIGEST_NAME_SHA2_256);
        ctx->keyId           = xmlSecOpenSSLKeyDataDsaId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_Dsa;
    } else
#endif /* XMLSEC_NO_SHA256 */

#endif /* XMLSEC_NO_DSA */

    /******************************************************************************
     *
     * EC
     *
     *****************************************************************************/

#ifndef XMLSEC_NO_EC

#ifndef XMLSEC_NO_RIPEMD160
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEcdsaRipemd160Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_ripemd160(), OSSL_DIGEST_NAME_RIPEMD160);
        ctx->keyId           = xmlSecOpenSSLKeyDataEcId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_Ecdsa;
    } else
#endif /* XMLSEC_NO_RIPEMD160 */

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEcdsaSha1Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha1(), OSSL_DIGEST_NAME_SHA1);
        ctx->keyId           = xmlSecOpenSSLKeyDataEcId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_Ecdsa;
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA224
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEcdsaSha224Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha224(), OSSL_DIGEST_NAME_SHA2_224);
        ctx->keyId           = xmlSecOpenSSLKeyDataEcId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_Ecdsa;
    } else
#endif /* XMLSEC_NO_SHA224 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEcdsaSha256Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha256(), OSSL_DIGEST_NAME_SHA2_256);
        ctx->keyId           = xmlSecOpenSSLKeyDataEcId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_Ecdsa;
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEcdsaSha384Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha384(), OSSL_DIGEST_NAME_SHA2_384);
        ctx->keyId           = xmlSecOpenSSLKeyDataEcId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_Ecdsa;
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEcdsaSha512Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha512(), OSSL_DIGEST_NAME_SHA2_512);
        ctx->keyId           = xmlSecOpenSSLKeyDataEcId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_Ecdsa;
    } else
#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA3
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEcdsaSha3_224Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha3_224(), OSSL_DIGEST_NAME_SHA3_224);
        ctx->keyId           = xmlSecOpenSSLKeyDataEcId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_Ecdsa;
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEcdsaSha3_256Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha3_256(), OSSL_DIGEST_NAME_SHA3_256);
        ctx->keyId           = xmlSecOpenSSLKeyDataEcId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_Ecdsa;
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEcdsaSha3_384Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha3_384(), OSSL_DIGEST_NAME_SHA3_384);
        ctx->keyId           = xmlSecOpenSSLKeyDataEcId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_Ecdsa;
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEcdsaSha3_512Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_DIGEST(transform, ctx, EVP_sha3_512(), OSSL_DIGEST_NAME_SHA3_512);
        ctx->keyId           = xmlSecOpenSSLKeyDataEcId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_Ecdsa;
    } else
#endif /* XMLSEC_NO_SHA3 */

#endif /* XMLSEC_NO_EC */


    /******************************************************************************
     *
     * ML-DSA
     *
     *****************************************************************************/
#ifndef XMLSEC_NO_MLDSA
    /* ML-DSA uses hard coded SHAKE-128 and SHAKE-256 so no need to have digest here */
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformMLDSA44Id)) {
        ctx->keyId           = xmlSecOpenSSLKeyDataMLDSAId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->signatureName   = LN_ML_DSA_44;
    } else if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformMLDSA65Id)) {
        ctx->keyId           = xmlSecOpenSSLKeyDataMLDSAId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->signatureName   = LN_ML_DSA_65;
    } else if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformMLDSA87Id)) {
        ctx->keyId           = xmlSecOpenSSLKeyDataMLDSAId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->signatureName   = LN_ML_DSA_87;
    } else
#endif /* XMLSEC_NO_MLDSA */

    /******************************************************************************
     *
     * SLH-DSA
     *
     *****************************************************************************/
#ifndef XMLSEC_NO_SLHDSA
    /* SLH-DSA uses hard coded SHA2 so no need to have digest here */
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformSLHDSA_SHA2_128fId)) {
        ctx->keyId           = xmlSecOpenSSLKeyDataSLHDSAId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->signatureName   = LN_SLH_DSA_SHA2_128f;
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformSLHDSA_SHA2_128sId)) {
        ctx->keyId           = xmlSecOpenSSLKeyDataSLHDSAId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->signatureName   = LN_SLH_DSA_SHA2_128s;
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformSLHDSA_SHA2_192fId)) {
        ctx->keyId           = xmlSecOpenSSLKeyDataSLHDSAId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->signatureName   = LN_SLH_DSA_SHA2_192f;
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformSLHDSA_SHA2_192sId)) {
        ctx->keyId           = xmlSecOpenSSLKeyDataSLHDSAId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->signatureName   = LN_SLH_DSA_SHA2_192s;
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformSLHDSA_SHA2_256fId)) {
        ctx->keyId           = xmlSecOpenSSLKeyDataSLHDSAId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->signatureName   = LN_SLH_DSA_SHA2_256f;
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformSLHDSA_SHA2_256sId)) {
        ctx->keyId           = xmlSecOpenSSLKeyDataSLHDSAId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->signatureName   = LN_SLH_DSA_SHA2_256s;
    } else
#endif /* XMLSEC_NO_SLHDSA */

    /******************************************************************************
     *
     * EdDSA
     *
     *****************************************************************************/
#ifndef XMLSEC_NO_EDDSA
    /* EdDSA does not use a separate digest */
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEdDSAEd25519Id)) {
        ctx->keyId           = xmlSecOpenSSLKeyDataEdDSAId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->signatureName   = SN_ED25519;
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEdDSAEd25519ctxId)) {
        ctx->keyId           = xmlSecOpenSSLKeyDataEdDSAId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->signatureName   = "ED25519ctx";
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEdDSAEd25519phId)) {
        ctx->keyId           = xmlSecOpenSSLKeyDataEdDSAId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->signatureName   = "ED25519ph";
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEdDSAEd448Id)) {
        ctx->keyId           = xmlSecOpenSSLKeyDataEdDSAId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->signatureName   = SN_ED448;
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEdDSAEd448phId)) {
        ctx->keyId           = xmlSecOpenSSLKeyDataEdDSAId;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
        ctx->signatureName   = "ED448ph";
    } else
#endif /* XMLSEC_NO_EDDSA */

    /******************************************************************************
     *
     * GOST
     *
     *****************************************************************************/
#ifndef XMLSEC_NO_GOST
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformGost2001GostR3411_94Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_GOST_DIGEST(transform, ctx, XMLSEC_OPENSSL_DIGEST_NAME_GOST94);
        ctx->keyId           = xmlSecOpenSSLKeyDataGost2001Id;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
    } else
#endif /* XMLSEC_NO_GOST */

#ifndef XMLSEC_NO_GOST2012
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformGostR3410_2012GostR3411_2012_256Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_GOST_DIGEST(transform, ctx, XMLSEC_OPENSSL_DIGEST_NAME_GOST12_256);
        ctx->keyId           = xmlSecOpenSSLKeyDataGostR3410_2012_256Id;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
    } else
    if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformGostR3410_2012GostR3411_2012_512Id)) {
        XMLSEC_OPENSSL_EVP_SIGNATURE_SET_GOST_DIGEST(transform, ctx, XMLSEC_OPENSSL_DIGEST_NAME_GOST12_512);
        ctx->keyId           = xmlSecOpenSSLKeyDataGostR3410_2012_512Id;
        ctx->signatureFormat = xmlSecOpenSSLEvpSignatureFormat_DoNothing;
    } else
#endif /* XMLSEC_NO_GOST2012 */

    /******************************************************************************
     *
     * Unknown
     *
     *****************************************************************************/
    if(1) {
        xmlSecInvalidTransformError(transform);
        xmlSecOpenSSLEvpSignatureFinalize(transform);
        return(-1);
    }

    /******************************************************************************
     *
     * Finish setup
     *
     *****************************************************************************/

    /* create digest CTX if needed */
    if(ctx->digest != NULL) {
        ctx->digestCtx = EVP_MD_CTX_new();
        if(ctx->digestCtx == NULL) {
            xmlSecOpenSSLError("EVP_MD_CTX_new", xmlSecTransformGetName(transform));
            xmlSecOpenSSLEvpSignatureFinalize(transform);
            return(-1);
        }
    }

    /* create buffer to hold digest or whole message */
    if(xmlSecBufferInitialize(&(ctx->preSignBuffer), 0) < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(preSignBuffer)", xmlSecTransformGetName(transform));
        xmlSecOpenSSLEvpSignatureFinalize(transform);
        return(-1);
    }
    ctx->preSignBuffer.allocMode = xmlSecAllocModeDouble; /* this buffer might need to grow to hold the whole message for algorithms without a built-in digest */

    /* done */
    return(0);
}

static void
xmlSecOpenSSLEvpSignatureFinalize(xmlSecTransformPtr transform) {
    xmlSecOpenSSLEvpSignatureCtxPtr ctx;

    xmlSecAssert(xmlSecOpenSSLEvpSignatureCheckId(transform));
    xmlSecAssert(xmlSecTransformCheckSize(transform, xmlSecOpenSSLEvpSignatureSize));

    ctx = xmlSecOpenSSLEvpSignatureGetCtx(transform);
    xmlSecAssert(ctx != NULL);

    if(ctx->pKey != NULL) {
        EVP_PKEY_free(ctx->pKey);
    }

    if(ctx->digestCtx != NULL) {
        EVP_MD_CTX_free(ctx->digestCtx);
    }
#if !defined(XMLSEC_OPENSSL_API_111)
    if((ctx->digest != NULL) && (ctx->digestNeedsToBeFreed == 1)) {
        EVP_MD_free((EVP_MD*)ctx->digest);
    }
#endif /* !defined(XMLSEC_OPENSSL_API_111) */

    /* cleanup buffer if needed */
    xmlSecBufferFinalize(&(ctx->preSignBuffer));

#if defined(XMLSEC_OPENSSL_API_350)
    if(ctx->signatureContext != NULL) {
        xmlSecBufferDestroy(ctx->signatureContext);
    }
#endif /* defined(XMLSEC_OPENSSL_API_350) */

    /* done */
    OPENSSL_cleanse(ctx, sizeof(xmlSecOpenSSLEvpSignatureCtx));
}

static int
xmlSecOpenSSLEvpSignatureSetKey(xmlSecTransformPtr transform, xmlSecKeyPtr key) {
    xmlSecOpenSSLEvpSignatureCtxPtr ctx;
    EVP_PKEY* pKey;

    xmlSecAssert2(xmlSecOpenSSLEvpSignatureCheckId(transform), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationSign) || (transform->operation == xmlSecTransformOperationVerify), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecOpenSSLEvpSignatureSize), -1);
    xmlSecAssert2(key != NULL, -1);

    ctx = xmlSecOpenSSLEvpSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->keyId != NULL, -1);
    xmlSecAssert2(xmlSecKeyCheckId(key, ctx->keyId), -1);

    ctx->keySizeBits = xmlSecKeyGetSize(key);
    if(ctx->keySizeBits == 0) {
        xmlSecInternalError("xmlSecKeyGetSize", xmlSecTransformGetName(transform));
        return(-1);
    }

    pKey = xmlSecOpenSSLKeyGetEvp(key);
    if(pKey == NULL) {
        xmlSecInternalError("xmlSecOpenSSLKeyGetEvp", xmlSecTransformGetName(transform));
        return(-1);
    }

    if(ctx->pKey != NULL) {
        EVP_PKEY_free(ctx->pKey);
    }

    ctx->pKey = xmlSecOpenSSLEvpKeyDup(pKey);
    if(ctx->pKey == NULL) {
        xmlSecInternalError("xmlSecOpenSSLEvpKeyDup", xmlSecTransformGetName(transform));
        return(-1);
    }

#ifndef XMLSEC_NO_DSA
    if(ctx->signatureFormat == xmlSecOpenSSLEvpSignatureFormat_Dsa) {
        /* the DSA r/s I2OSP width comes from the order q size (RFC 6931), which is
         * not the key size reported by xmlSecKeyGetSize() above: that is the prime
         * p size (e.g. the (3072, 256) set has a 3072-bit p and a 256-bit q) */
        int numBits;
#if !defined(XMLSEC_OPENSSL_API_111)
        BIGNUM* order = NULL;
        int ret;

        ret = EVP_PKEY_get_bn_param(ctx->pKey, OSSL_PKEY_PARAM_FFC_Q, &order);
        if((ret != 1) || (order == NULL)) {
            xmlSecOpenSSLError("EVP_PKEY_get_bn_param(q)", xmlSecTransformGetName(transform));
            return(-1);
        }
        numBits = BN_num_bits(order);
        BN_clear_free(order);
#else /* XMLSEC_OPENSSL_API_111 */
        DSA* dsa;
        const BIGNUM* order;

        dsa = EVP_PKEY_get0_DSA(ctx->pKey);
        if(dsa == NULL) {
            xmlSecOpenSSLError("EVP_PKEY_get0_DSA", xmlSecTransformGetName(transform));
            return(-1);
        }

        DSA_get0_pqg(dsa, NULL, &order, NULL);
        if(order == NULL) {
            xmlSecOpenSSLError("DSA_get0_pqg", xmlSecTransformGetName(transform));
            return(-1);
        }

        numBits = BN_num_bits(order);
#endif /* XMLSEC_OPENSSL_API_111 */

        if(numBits <= 0) {
            xmlSecOpenSSLError("BN_num_bits", xmlSecTransformGetName(transform));
            return(-1);
        }

        /* only officially supported DSA key sizes are accepted (XMLDSIG11 Section 6.4.1):
         * DSA-SHA1 is defined for the (1024, 160) parameter set only and DSA-SHA256 for the
         * (2048, 256) and (3072, 256) sets only; the (2048, 224) set is not used by the
         * specification, so any other q size is rejected with a clear error */
#ifndef XMLSEC_NO_SHA1
        if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformDsaSha1Id)) {
            if(numBits != 160) {
                xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_KEY_DATA, xmlSecTransformGetName(transform),
                    "DSA key order q size (%d bits) is not supported by DSA-SHA1; "
                    "only 160-bit q (the (1024, 160) parameter set) is supported", numBits);
                return(-1);
            }
        } else
#endif /* XMLSEC_NO_SHA1 */
#ifndef XMLSEC_NO_SHA256
        if(xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformDsaSha256Id)) {
            if(numBits != 256) {
                xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_KEY_DATA, xmlSecTransformGetName(transform),
                    "DSA key order q size (%d bits) is not supported by DSA-SHA256; "
                    "only 256-bit q (the (2048, 256) and (3072, 256) parameter sets) is supported", numBits);
                return(-1);
            }
        } else
#endif /* XMLSEC_NO_SHA256 */
        {
            xmlSecInternalError("unexpected DSA signature transform", xmlSecTransformGetName(transform));
            return(-1);
        }

        XMLSEC_SAFE_CAST_INT_TO_SIZE(numBits, ctx->keyOrderSizeBits, return(-1),
            xmlSecTransformGetName(transform));
    }
#endif /* XMLSEC_NO_DSA */

    return(0);
}

static int
xmlSecOpenSSLEvpSignatureSetKeyReq(xmlSecTransformPtr transform,  xmlSecKeyReqPtr keyReq) {
    xmlSecOpenSSLEvpSignatureCtxPtr ctx;

    xmlSecAssert2(xmlSecOpenSSLEvpSignatureCheckId(transform), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationSign) || (transform->operation == xmlSecTransformOperationVerify), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecOpenSSLEvpSignatureSize), -1);
    xmlSecAssert2(keyReq != NULL, -1);

    ctx = xmlSecOpenSSLEvpSignatureGetCtx(transform);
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

static EVP_PKEY_CTX*
xmlSecOpenSSLEvpSignatureCreatePkeyCtx(xmlSecTransformPtr transform, xmlSecOpenSSLEvpSignatureCtxPtr ctx) {
    EVP_PKEY_CTX *pKeyCtx = NULL;
    int ret;

    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(ctx->pKey != NULL, NULL);

    pKeyCtx = EVP_PKEY_CTX_new_from_pkey(xmlSecOpenSSLGetLibCtx(), ctx->pKey, NULL);
    if (pKeyCtx == NULL) {
        xmlSecOpenSSLError("EVP_PKEY_CTX_new_from_pkey", xmlSecTransformGetName(transform));
        goto error;
    }

    if(ctx->digest != NULL) {
        if(transform->operation == xmlSecTransformOperationSign) {
            ret = EVP_PKEY_sign_init(pKeyCtx);
            if(ret <= 0) {
                xmlSecOpenSSLError2("EVP_PKEY_sign_init", xmlSecTransformGetName(transform),
                    "ret=%d", ret);
                goto error;
            }
        } else {
            ret = EVP_PKEY_verify_init(pKeyCtx);
            if(ret <= 0) {
                xmlSecOpenSSLError2("EVP_PKEY_verify_init", xmlSecTransformGetName(transform),
                    "ret=%d", ret);
                goto error;
            }
        }

        ret = EVP_PKEY_CTX_set_signature_md(pKeyCtx, ctx->digest);
        if(ret <= 0) {
            xmlSecOpenSSLError2("EVP_PKEY_CTX_set_signature_md", xmlSecTransformGetName(transform),
                "ret=%d", ret);
            goto error;
        }
    }
#if defined(XMLSEC_OPENSSL_API_350)
    else if(ctx->signatureName != NULL) {
        OSSL_PARAM params[2];
        int paramsPos = 0;
        EVP_SIGNATURE *sigAlg;
        xmlChar providerQueryBuffer[256];
        const xmlChar* providerQuery = NULL;

        /* setup params */
        if ((ctx->signatureContext != NULL) && (xmlSecBufferGetData(ctx->signatureContext) != NULL)) {
            params[paramsPos++] = OSSL_PARAM_construct_octet_string(
                OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                xmlSecBufferGetData(ctx->signatureContext),
                xmlSecBufferGetSize(ctx->signatureContext)
            );
        }
        params[paramsPos++] = OSSL_PARAM_construct_end();

        /* Fetch the signature implementation from the key's owning provider.
         * Otherwise, pass NULL to EVP_SIGNATURE_fetch to use the default provider. */
        providerQuery = xmlSecOpenSSLEvpGetProviderQuery(pKeyCtx, providerQueryBuffer, sizeof(providerQueryBuffer));
        sigAlg = EVP_SIGNATURE_fetch(xmlSecOpenSSLGetLibCtx(), ctx->signatureName, (const char*)providerQuery);
        if(sigAlg == NULL) {
            xmlSecOpenSSLError2("EVP_SIGNATURE_fetch", xmlSecTransformGetName(transform),
                "name=%s", xmlSecErrorsSafeString(ctx->signatureName));
            goto error;
        }
        if(transform->operation == xmlSecTransformOperationSign) {
            ret = EVP_PKEY_sign_message_init(pKeyCtx, sigAlg, params);
            if(ret <= 0) {
                xmlSecOpenSSLError2("EVP_PKEY_sign_message_init", xmlSecTransformGetName(transform), "ret=%d", ret);
                EVP_SIGNATURE_free(sigAlg);
                goto error;
            }
        } else {
            ret = EVP_PKEY_verify_message_init(pKeyCtx, sigAlg, params);
            if(ret <= 0) {
                xmlSecOpenSSLError2("EVP_PKEY_verify_message_init", xmlSecTransformGetName(transform), "ret=%d", ret);
                EVP_SIGNATURE_free(sigAlg);
                goto error;
            }
        }
        EVP_SIGNATURE_free(sigAlg);
    }
#endif /* defined(XMLSEC_OPENSSL_API_350) */
    else {
        xmlSecInternalError("Signature digest is not specified", xmlSecTransformGetName(transform));
        goto error;
    }

    if(ctx->rsaPadding > 0) {
        ret = EVP_PKEY_CTX_set_rsa_padding(pKeyCtx, ctx->rsaPadding);
        if(ret <= 0) {
            xmlSecOpenSSLError2("EVP_PKEY_CTX_set_rsa_padding", xmlSecTransformGetName(transform),
                "ret=%d", ret);
            goto error;
        }

        if(ctx->rsaPadding == RSA_PKCS1_PSS_PADDING) {
            xmlSecOpenSSLSizeT mdSize;
            int saltlen;

            /* The default salt length is the length of the hash function. */
            mdSize = EVP_MD_size(ctx->digest);
            if (mdSize <= 0) {
                xmlSecOpenSSLError("EVP_MD_size", xmlSecTransformGetName(transform));
                goto error;
            }
            XMLSEC_OPENSSL_SAFE_CAST_SIZE_T_TO_INT(mdSize, saltlen, goto error, xmlSecTransformGetName(transform));

            ret = EVP_PKEY_CTX_set_rsa_pss_saltlen(pKeyCtx, saltlen);
            if(ret <= 0) {
                xmlSecOpenSSLError2("EVP_PKEY_CTX_set_rsa_pss_saltlen", xmlSecTransformGetName(transform), "ret=%d", ret);
                goto error;
            }
        }
    }

    /* success */
    return (pKeyCtx);

error:
    if(pKeyCtx != NULL) {
        EVP_PKEY_CTX_free(pKeyCtx);
    }
    return(NULL);
}

#ifndef XMLSEC_NO_RSA

/* The DER encoded DigestInfo is built with short form lengths only so can't exceed 127 bytes. */
#define XMLSEC_OPENSSL_RSA_PKCS1_DIGEST_INFO_MAX_LEN            127

/* Add extra 2 bytes for SEQUENCE header */
#define XMLSEC_OPENSSL_RSA_PKCS1_DIGEST_INFO_TOTAL_MAX_SIZE     (XMLSEC_OPENSSL_RSA_PKCS1_DIGEST_INFO_MAX_LEN + 2)

/*
 * RFC 8017 section 9.2 encodes the DigestInfo digest algorithm parameters as ASN.1 NULL,
 * which OpenSSL requires. Some older implementations omitted the parameters instead: this
 * function recovers the DigestInfo from the signature and accepts it only if it matches
 * exactly the DER encoding of the expected digest with absent parameters.
 *
 * Returns 1 if the signature matches, 0 if it does not match, or a negative value if an error occurs.
 */
static int
xmlSecOpenSSLEvpSignatureRsaPkcs1VerifyAbsentDigestParams(
    xmlSecTransformPtr transform,
    xmlSecOpenSSLEvpSignatureCtxPtr ctx,
    const xmlSecByte* data,
    unsigned int dataLen,
    const xmlSecByte* digest,
    xmlSecSize digestSize
) {
    xmlSecByte expected[XMLSEC_OPENSSL_RSA_PKCS1_DIGEST_INFO_TOTAL_MAX_SIZE];
    xmlSecByte * expectedPtr;
    xmlSecSize expectedSize;
    const ASN1_OBJECT * digestOid;
    xmlSecSize oidSize;
    int oidLen;
    xmlSecByte * recovered = NULL;
    size_t recoveredSize = 0;
    EVP_PKEY_CTX *pKeyCtx = NULL;
    int ret;
    int res = -1;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->pKey != NULL, -1);
    xmlSecAssert2(ctx->digest != NULL, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(digest != NULL, -1);
    xmlSecAssert2(digestSize > 0, -1);

    /* get the oid size */
    digestOid = OBJ_nid2obj(EVP_MD_type(ctx->digest));
    if(digestOid == NULL) {
        xmlSecOpenSSLError("OBJ_nid2obj", xmlSecTransformGetName(transform));
        goto done;
    }
    oidLen = i2d_ASN1_OBJECT(digestOid, NULL);
    if(oidLen <= 0) {
        xmlSecOpenSSLError("i2d_ASN1_OBJECT", xmlSecTransformGetName(transform));
        goto done;
    }
    XMLSEC_SAFE_CAST_INT_TO_SIZE(oidLen, oidSize, goto done, xmlSecTransformGetName(transform));

    /* ensure total buffer size is big enough */
    if(
        (oidSize > XMLSEC_OPENSSL_RSA_PKCS1_DIGEST_INFO_MAX_LEN) ||
        (digestSize > XMLSEC_OPENSSL_RSA_PKCS1_DIGEST_INFO_MAX_LEN) ||
        (oidSize + digestSize + 4 > XMLSEC_OPENSSL_RSA_PKCS1_DIGEST_INFO_MAX_LEN)
    ) {
        xmlSecInvalidSizeMoreThanError("DigestInfo", oidSize + digestSize + 4,
            (xmlSecSize)XMLSEC_OPENSSL_RSA_PKCS1_DIGEST_INFO_MAX_LEN, xmlSecTransformGetName(transform));
        goto done;
    }
    /* total size is 2 + (2 + oidSize) + (2 + digestSize) <= 2 + XMLSEC_OPENSSL_RSA_PKCS1_DIGEST_INFO_MAX_LEN
     * which is exactly buffer size XMLSEC_OPENSSL_RSA_PKCS1_DIGEST_INFO_TOTAL_MAX_SIZE */
    expectedSize = 2 + (2 + oidSize) + (2 + digestSize);
    expectedPtr = expected;

    /* build the expected DigestInfo: SEQUENCE { SEQUENCE { OID }, OCTET STRING digest } */

    /* SEQUENCE (with total size not including the SEQUENCE header) */
    *(expectedPtr++) = 0x30;
    *(expectedPtr++) = (xmlSecByte)(oidSize + digestSize + 4);

    /* SEQUENCE (with oid size): 2 + oidSize */
    *(expectedPtr++) = 0x30;
    *(expectedPtr++) = (xmlSecByte)oidSize;
    ret = i2d_ASN1_OBJECT(digestOid, &expectedPtr);
    if(ret != oidLen) {
        xmlSecOpenSSLError("i2d_ASN1_OBJECT", xmlSecTransformGetName(transform));
        goto done;
    }

    /* OCTET STRING (with digest size): 2 + digestSize */
    *(expectedPtr++) = 0x04;
    *(expectedPtr++) = (xmlSecByte)digestSize;
    memcpy(expectedPtr, digest, digestSize);

    /* recover the DigestInfo from the signature */
    pKeyCtx = EVP_PKEY_CTX_new_from_pkey(xmlSecOpenSSLGetLibCtx(), ctx->pKey, NULL);
    if(pKeyCtx == NULL) {
        xmlSecOpenSSLError("EVP_PKEY_CTX_new_from_pkey", xmlSecTransformGetName(transform));
        goto done;
    }
    ret = EVP_PKEY_verify_recover_init(pKeyCtx);
    if(ret <= 0) {
        xmlSecOpenSSLError2("EVP_PKEY_verify_recover_init", xmlSecTransformGetName(transform),
            "ret=%d", ret);
        goto done;
    }
    ret = EVP_PKEY_CTX_set_rsa_padding(pKeyCtx, RSA_PKCS1_PADDING);
    if(ret <= 0) {
        xmlSecOpenSSLError2("EVP_PKEY_CTX_set_rsa_padding", xmlSecTransformGetName(transform),
            "ret=%d", ret);
        goto done;
    }
    ret = EVP_PKEY_verify_recover(pKeyCtx, NULL, &recoveredSize, data, dataLen);
    if((ret <= 0) || (recoveredSize == 0)) {
        /* recovery is not possible for this key (e.g. the operation is not
         * supported): the signature can't be confirmed with the absent DigestInfo
         * parameters encoding, so treat it as a mismatch rather than an error */
        xmlSecOpenSSLError2("EVP_PKEY_verify_recover", xmlSecTransformGetName(transform),
            "ret=%d", ret);
        res = 0;
        goto done;
    }
    recovered = (xmlSecByte*)OPENSSL_malloc(recoveredSize);
    if(recovered == NULL) {
        xmlSecOpenSSLError("OPENSSL_malloc", xmlSecTransformGetName(transform));
        goto done;
    }
    ret = EVP_PKEY_verify_recover(pKeyCtx, recovered, &recoveredSize, data, dataLen);
    if(ret <= 0) {
        /* invalid padding: the signature does not match */
        res = 0;
        goto done;
    }

    if((recoveredSize == expectedSize) && (CRYPTO_memcmp(recovered, expected, expectedSize) == 0)) {
        res = 1;
    } else {
        res = 0;
    }

done:
    if(recovered != NULL) {
        OPENSSL_free(recovered);
    }
    if(pKeyCtx != NULL) {
        EVP_PKEY_CTX_free(pKeyCtx);
    }
    return(res);
}

#endif /* XMLSEC_NO_RSA */

static int
xmlSecOpenSSLEvpSignatureVerify(xmlSecTransformPtr transform,
                        const xmlSecByte* data, xmlSecSize dataSize,
                        xmlSecTransformCtxPtr transformCtx) {
    xmlSecOpenSSLEvpSignatureCtxPtr ctx;
    EVP_PKEY_CTX *pKeyCtx = NULL;
#if !defined(XMLSEC_NO_DSA) || !defined(XMLSEC_NO_EC)
    unsigned char * fixedData = NULL;
    int fixedDataLen = 0;
#endif
    const xmlSecByte * dataToSign = NULL;
    xmlSecSize dataToSignSize = 0;
    unsigned int dataLen;
    int ret;
    int res = -1;

    xmlSecAssert2(xmlSecOpenSSLEvpSignatureCheckId(transform), -1);
    xmlSecAssert2(transform->operation == xmlSecTransformOperationVerify, -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecOpenSSLEvpSignatureSize), -1);
    xmlSecAssert2(transform->status == xmlSecTransformStatusFinished, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecOpenSSLEvpSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->pKey != NULL, -1);
    xmlSecAssert2(ctx->keySizeBits > 0, -1);

    /* get data */
    dataToSign = xmlSecBufferGetData(&(ctx->preSignBuffer));
    dataToSignSize = xmlSecBufferGetSize(&(ctx->preSignBuffer));
    if(ctx->digest == NULL) {
        /* message-based signature (e.g. EdDSA): an empty message is a valid
         * input (RFC 8032), so the buffer may be empty (NULL data, size 0) */
        xmlSecAssert2((dataToSign != NULL) || (dataToSignSize == 0), -1);
    } else {
        /* digest-based signature: the buffer must contain the digest */
        xmlSecAssert2(dataToSign != NULL, -1);
        xmlSecAssert2(dataToSignSize > 0, -1);
    }

    /* create and setup verification context */
    pKeyCtx = xmlSecOpenSSLEvpSignatureCreatePkeyCtx(transform, ctx);
    if(pKeyCtx == NULL) {
        xmlSecInternalError("xmlSecOpenSSLEvpSignatureCreatePkeyCtx", xmlSecTransformGetName(transform));
        goto done;
    }

    switch(ctx->signatureFormat) {
    case xmlSecOpenSSLEvpSignatureFormat_DoNothing:
        /* signature is saved to XML as it was generated by OpenSSL */
        XMLSEC_SAFE_CAST_SIZE_TO_UINT(dataSize, dataLen, goto done, xmlSecTransformGetName(transform));
        ret = EVP_PKEY_verify(pKeyCtx, data, dataLen, dataToSign, dataToSignSize);
#ifndef XMLSEC_NO_RSA
        /* the key type is checked in addition to the padding to make sure
         * that the fallback is applied to RSA keys only */
        if((ret == 0) && (ctx->keyId == xmlSecOpenSSLKeyDataRsaId) &&
           (ctx->rsaPadding == RSA_PKCS1_PADDING) && (ctx->digest != NULL) &&
           ((transformCtx->flags & XMLSEC_TRANSFORMCTX_FLAGS_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS) != 0)) {
            ret = xmlSecOpenSSLEvpSignatureRsaPkcs1VerifyAbsentDigestParams(transform, ctx,
                data, dataLen, dataToSign, dataToSignSize);
        }
#endif /* XMLSEC_NO_RSA */
        break;

    case xmlSecOpenSSLEvpSignatureFormat_Dsa:
#ifndef XMLSEC_NO_DSA
        /* convert XMLDSig data to the format expected by OpenSSL */
        ret = xmlSecOpenSSLEvpSignatureDsa_XmlDSig2OpenSSL(transformCtx, ctx->keyOrderSizeBits, data, dataSize, &fixedData, &fixedDataLen);
        if((ret < 0) || (fixedData == NULL) || (fixedDataLen <= 0)) {
            xmlSecInternalError("xmlSecOpenSSLEvpSignatureDsa_XmlDSig2OpenSSL", xmlSecTransformGetName(transform));
            goto done;
        }
        XMLSEC_SAFE_CAST_INT_TO_UINT(fixedDataLen, dataLen, goto done, xmlSecTransformGetName(transform));
        ret = EVP_PKEY_verify(pKeyCtx, fixedData, dataLen, dataToSign, dataToSignSize);
        break;
#else  /* XMLSEC_NO_DSA */
        xmlSecNotImplementedError("DSA signatures support is disabled during compilation");
        goto done;
#endif /* XMLSEC_NO_DSA */

    case xmlSecOpenSSLEvpSignatureFormat_Ecdsa:
#ifndef XMLSEC_NO_EC
        /* convert XMLDSig data to the format expected by OpenSSL */
        ret = xmlSecOpenSSLEvpSignatureEcdsa_XmlDSig2OpenSSL(transformCtx, ctx->keySizeBits, data, dataSize, &fixedData, &fixedDataLen);
        if((ret < 0) || (fixedData == NULL) || (fixedDataLen <= 0)) {
            xmlSecInternalError("xmlSecOpenSSLEvpSignatureEcdsa_XmlDSig2OpenSSL", xmlSecTransformGetName(transform));
            goto done;
        }
        XMLSEC_SAFE_CAST_INT_TO_UINT(fixedDataLen, dataLen, goto done, xmlSecTransformGetName(transform));
        ret = EVP_PKEY_verify(pKeyCtx, fixedData, dataLen, dataToSign, dataToSignSize);
        break;
#else  /* XMLSEC_NO_EC */
        xmlSecNotImplementedError("ECDSA signatures support is disabled during compilation");
        goto done;
#endif /* XMLSEC_NO_EC */
    default:
        /* make compiler happy */
        xmlSecNotImplementedError("Signature format is not implemented");
        goto done;
    }

    /* Verify: ret == 1 is success, ret == 0 is verification failed, ret < 0 is an error  */
    if(ret < 0) {
        /* error */
        xmlSecOpenSSLError("EVP_PKEY_verify", xmlSecTransformGetName(transform));
        goto done;
    }
    if(ret == 1) {
        /* verification succeeded */
        transform->status = xmlSecTransformStatusOk;
    } else {
        /* verification failed */
        xmlSecOtherError(XMLSEC_ERRORS_R_DATA_NOT_MATCH, xmlSecTransformGetName(transform), "Signature verification failed");
        transform->status = xmlSecTransformStatusFail;
    }
    res = 0;

done:
#if !defined(XMLSEC_NO_DSA) || !defined(XMLSEC_NO_EC)
    if(fixedData != NULL) {
        OPENSSL_free(fixedData);
    }
#endif
    if(pKeyCtx != NULL) {
        EVP_PKEY_CTX_free(pKeyCtx);
    }

    return(res);
}

static int
xmlSecOpenSSLEvpSignatureSign(xmlSecTransformPtr transform, xmlSecTransformCtxPtr transformCtx, xmlSecOpenSSLEvpSignatureCtxPtr ctx, xmlSecBufferPtr out) {
    EVP_PKEY_CTX *pKeyCtx = NULL;
    const xmlSecByte * dataToSign = NULL;
    xmlSecSize dataToSignSize = 0;
    xmlSecSize signSize = 0;
    int ret;
    int res = -1;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->pKey != NULL, -1);
    xmlSecAssert2(ctx->keySizeBits > 0, -1);
    xmlSecAssert2(out != NULL, -1);

    /* get data */
    dataToSign = xmlSecBufferGetData(&(ctx->preSignBuffer));
    dataToSignSize = xmlSecBufferGetSize(&(ctx->preSignBuffer));
    if(ctx->digest == NULL) {
        /* message-based signature (e.g. EdDSA): an empty message is a valid
         * input (RFC 8032), so the buffer may be empty (NULL data, size 0) */
        xmlSecAssert2((dataToSign != NULL) || (dataToSignSize == 0), -1);
    } else {
        /* digest-based signature: the buffer must contain the digest */
        xmlSecAssert2(dataToSign != NULL, -1);
        xmlSecAssert2(dataToSignSize > 0, -1);
    }

    /* create and setup signature context */
    pKeyCtx = xmlSecOpenSSLEvpSignatureCreatePkeyCtx(transform, ctx);
    if(pKeyCtx == NULL) {
        xmlSecInternalError("xmlSecOpenSSLEvpSignatureCreatePkeyCtx", xmlSecTransformGetName(transform));
        goto done;
    }

    /* get output signature length */
    ret = EVP_PKEY_sign(pKeyCtx, NULL, &signSize, dataToSign, dataToSignSize);
    if(ret <= 0) {
        xmlSecOpenSSLError2("EVP_PKEY_sign", xmlSecTransformGetName(transform),
            "ret=%d", ret);
        goto done;
    }

    ret = xmlSecBufferSetMaxSize(out, signSize);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetMaxSize", xmlSecTransformGetName(transform),
                "size=" XMLSEC_SIZE_FMT, signSize);
        goto done;
    }

    /* create signature */
    ret = EVP_PKEY_sign(pKeyCtx, xmlSecBufferGetData(out), &signSize, dataToSign, dataToSignSize);
    if(ret <= 0) {
        xmlSecOpenSSLError2("EVP_PKEY_sign", xmlSecTransformGetName(transform),
            "ret=%d", ret);
        goto done;
    }

    ret = xmlSecBufferSetSize(out, signSize);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetSize", xmlSecTransformGetName(transform),
                "size=" XMLSEC_SIZE_FMT, signSize);
        goto done;
    }

    /* fix signature if needed */
    switch(ctx->signatureFormat) {
    case xmlSecOpenSSLEvpSignatureFormat_DoNothing:
        /* signature is saved to XML as it was generated by OpenSSL */
        break;

    case xmlSecOpenSSLEvpSignatureFormat_Dsa:
#ifndef XMLSEC_NO_DSA
        /* convert OpenSSL data to the format expected by XMLDSig */
        ret = xmlSecOpenSSLEvpSignatureDsa_OpenSSL2XmlDSig(transformCtx, ctx->keyOrderSizeBits, out);
        if(ret < 0) {
            xmlSecInternalError("xmlSecOpenSSLEvpSignatureDsa_OpenSSL2XmlDSig", xmlSecTransformGetName(transform));
            goto done;
        }
        break;
#else  /* XMLSEC_NO_DSA */
        xmlSecNotImplementedError("DSA signatures support is disabled during compilation");
        goto done;
#endif /* XMLSEC_NO_DSA */

    case xmlSecOpenSSLEvpSignatureFormat_Ecdsa:
#ifndef XMLSEC_NO_EC
        /* convert OpenSSL data to the format expected by XMLDSig */
        ret = xmlSecOpenSSLEvpSignatureEcdsa_OpenSSL2XmlDSig(transformCtx, ctx->keySizeBits, out);
        if(ret < 0) {
            xmlSecInternalError("xmlSecOpenSSLEvpSignatureEcdsa_OpenSSL2XmlDSig", xmlSecTransformGetName(transform));
            goto done;
        }
        break;
#else  /* XMLSEC_NO_EC */
        xmlSecNotImplementedError("ECDSA signatures support is disabled during compilation");
        goto done;
#endif /* XMLSEC_NO_EC */
    default:
        /* make compiler happy */
        xmlSecNotImplementedError("Signature format is not implemented");
        goto done;
    }

    /* success */
    res = 0;

done:
    if(pKeyCtx != NULL) {
        EVP_PKEY_CTX_free(pKeyCtx);
    }

    return(res);
}

static int
xmlSecOpenSSLEvpSignatureStart(xmlSecTransformPtr transform, xmlSecOpenSSLEvpSignatureCtxPtr ctx)
{
    int ret;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(ctx != NULL, -1);

    /* some signatures have digest as part of the algorithm */
    if(ctx->digest != NULL) {
        xmlSecAssert2(ctx->digestCtx != NULL, -1);

        ret = EVP_DigestInit(ctx->digestCtx, ctx->digest);
        if(ret != 1) {
            xmlSecOpenSSLError("EVP_DigestInit", xmlSecTransformGetName(transform));
            return(-1);
        }
    }

    /* done */
    return(0);
}

static int
xmlSecOpenSSLEvpSignatureUpdate(xmlSecTransformPtr transform, xmlSecOpenSSLEvpSignatureCtxPtr ctx, xmlSecBufferPtr in)
{
    const xmlSecByte* inData;
    xmlSecSize inSize;
    int ret;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(in != NULL, -1);

    inData = xmlSecBufferGetData(in);
    inSize = xmlSecBufferGetSize(in);
    if((inData == NULL) || (inSize == 0)) {
        return(0);
    }

    /* some signatures have digest as part of the algorithm */
    if(ctx->digest != NULL) {
        xmlSecAssert2(ctx->digestCtx != NULL, -1);

        ret = EVP_DigestUpdate(ctx->digestCtx, inData, inSize);
        if(ret != 1) {
            xmlSecOpenSSLError2("EVP_DigestUpdate", xmlSecTransformGetName(transform),
                "size=" XMLSEC_SIZE_FMT, inSize);
            return(-1);
        }
    }
    else {
        ret = xmlSecBufferAppend(&(ctx->preSignBuffer), inData, inSize);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferAppend", xmlSecTransformGetName(transform));
            return(-1);
        }
    }

    ret = xmlSecBufferRemoveHead(in, inSize);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferRemoveHead", xmlSecTransformGetName(transform),
            "size=" XMLSEC_SIZE_FMT, inSize);
        return(-1);
    }

    /* done */
    return(0);
}


static int
xmlSecOpenSSLEvpSignatureFinish(xmlSecTransformPtr transform, xmlSecOpenSSLEvpSignatureCtxPtr ctx) {
    int ret;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(ctx != NULL, -1);

    if(ctx->digest != NULL) {
        xmlSecOpenSSLSizeT mdSize;
        xmlSecByte* outData;
        unsigned int outSize;

        xmlSecAssert2(xmlSecBufferGetSize(&(ctx->preSignBuffer)) == 0, -1);

        mdSize = EVP_MD_size(ctx->digest);
        if (mdSize <= 0) {
            xmlSecOpenSSLError("EVP_MD_size", xmlSecTransformGetName(transform));
            return(-1);
        }
        XMLSEC_OPENSSL_SAFE_CAST_SIZE_T_TO_UINT(mdSize, outSize, return(-1), xmlSecTransformGetName(transform));
        xmlSecAssert2(outSize > 0, -1);

        ret = xmlSecBufferSetSize(&(ctx->preSignBuffer), outSize);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferSetSize", xmlSecTransformGetName(transform));
            return(-1);
        }

        outData = xmlSecBufferGetData(&(ctx->preSignBuffer));
        xmlSecAssert2(outData != NULL, -1);

        ret = EVP_DigestFinal(ctx->digestCtx, outData, &outSize);
        if(ret != 1) {
            xmlSecOpenSSLError("EVP_DigestFinal", xmlSecTransformGetName(transform));
            return(-1);
        }
        xmlSecAssert2(outSize > 0, -1);
        xmlSecAssert2(outSize <= xmlSecBufferGetSize(&(ctx->preSignBuffer)), -1);

        ret = xmlSecBufferSetSize(&(ctx->preSignBuffer), outSize);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferSetSize", xmlSecTransformGetName(transform));
            return(-1);
        }
    }

    /* success */
    return(0);
}


static int
xmlSecOpenSSLEvpSignatureExecute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr transformCtx) {
    xmlSecOpenSSLEvpSignatureCtxPtr ctx;
    xmlSecBufferPtr in, out;
    xmlSecSize outSize;
    int ret;

    xmlSecAssert2(xmlSecOpenSSLEvpSignatureCheckId(transform), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationSign) || (transform->operation == xmlSecTransformOperationVerify), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecOpenSSLEvpSignatureSize), -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecOpenSSLEvpSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    in = &(transform->inBuf);
    out = &(transform->outBuf);
    outSize = xmlSecBufferGetSize(out);

    xmlSecAssert2(ctx->pKey != NULL, -1);

    if(transform->status == xmlSecTransformStatusNone) {
        xmlSecAssert2(outSize == 0, -1);

        ret = xmlSecOpenSSLEvpSignatureStart(transform, ctx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecOpenSSLEvpSignatureStart", xmlSecTransformGetName(transform));
            return(-1);
        }
        transform->status = xmlSecTransformStatusWorking;
    }

    /* update digest */
    if(transform->status == xmlSecTransformStatusWorking) {
        xmlSecAssert2(outSize == 0, -1);

        ret = xmlSecOpenSSLEvpSignatureUpdate(transform, ctx, in);
        if(ret < 0) {
            xmlSecInternalError("xmlSecOpenSSLEvpSignatureUpdate", xmlSecTransformGetName(transform));
            return(-1);
        }
    }

    if((transform->status == xmlSecTransformStatusWorking) && (last != 0)) {
        ret = xmlSecOpenSSLEvpSignatureFinish(transform, ctx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecOpenSSLEvpSignatureFinish", xmlSecTransformGetName(transform));
            return(-1);
        }

        /* sign */
        xmlSecAssert2(outSize == 0, -1);
        if(transform->operation == xmlSecTransformOperationSign) {
            ret = xmlSecOpenSSLEvpSignatureSign(transform, transformCtx, ctx, out);
            if(ret < 0) {
                xmlSecInternalError("xmlSecOpenSSLEvpSignatureSign", xmlSecTransformGetName(transform));
                return(-1);
            }
        }
        transform->status = xmlSecTransformStatusFinished;
    }

    if((transform->status == xmlSecTransformStatusWorking) || (transform->status == xmlSecTransformStatusFinished)) {
        /* the only way we can get here is if there is no input */
        xmlSecAssert2(xmlSecBufferGetSize(&(transform->inBuf)) == 0, -1);
    } else {
        xmlSecInvalidTransformStatusError(transform);
        return(-1);
    }

    return(0);
}


/******************************************************************************
 *
 * RSA
 *
 *****************************************************************************/

#ifndef XMLSEC_NO_RSA

#ifndef XMLSEC_NO_MD5
/* RSA-MD5 signature transform: xmlSecOpenSSLRsaMd5Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(RsaMd5)

/**
 * @brief The RSA-MD5 signature transform klass.
 * @return RSA-MD5 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformRsaMd5GetKlass(void) {
    return(&xmlSecOpenSSLRsaMd5Klass);
}

#endif /* XMLSEC_NO_MD5 */

#ifndef XMLSEC_NO_RIPEMD160
/* RSA-RIPEMD160 signature transform: xmlSecOpenSSLRsaRipemd160Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(RsaRipemd160)

/**
 * @brief The RSA-RIPEMD160 signature transform klass.
 * @return RSA-RIPEMD160 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformRsaRipemd160GetKlass(void) {
    return(&xmlSecOpenSSLRsaRipemd160Klass);
}

#endif /* XMLSEC_NO_RIPEMD160 */

#ifndef XMLSEC_NO_SHA1
/* RSA-SHA1 signature transform: xmlSecOpenSSLRsaSha1Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(RsaSha1)

/**
 * @brief The RSA-SHA1 signature transform klass.
 * @return RSA-SHA1 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformRsaSha1GetKlass(void) {
    return(&xmlSecOpenSSLRsaSha1Klass);
}

#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA224
/* RSA-SHA2-224 signature transform: xmlSecOpenSSLRsaSha224Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(RsaSha224)

/**
 * @brief The RSA-SHA2-224 signature transform klass.
 * @return RSA-SHA2-224 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformRsaSha224GetKlass(void) {
    return(&xmlSecOpenSSLRsaSha224Klass);
}

#endif /* XMLSEC_NO_SHA224 */

#ifndef XMLSEC_NO_SHA256
/* RSA-SHA2-256 signature transform: xmlSecOpenSSLRsaSha256Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(RsaSha256)

/**
 * @brief The RSA-SHA2-256 signature transform klass.
 * @return RSA-SHA2-256 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformRsaSha256GetKlass(void) {
    return(&xmlSecOpenSSLRsaSha256Klass);
}

#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
/* RSA-SHA2-384 signature transform: xmlSecOpenSSLRsaSha384Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(RsaSha384)

/**
 * @brief The RSA-SHA2-384 signature transform klass.
 * @return RSA-SHA2-384 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformRsaSha384GetKlass(void) {
    return(&xmlSecOpenSSLRsaSha384Klass);
}

#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
/* RSA-SHA2-512 signature transform: xmlSecOpenSSLRsaSha512Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(RsaSha512)

/**
 * @brief The RSA-SHA2-512 signature transform klass.
 * @return RSA-SHA2-512 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformRsaSha512GetKlass(void) {
    return(&xmlSecOpenSSLRsaSha512Klass);
}

#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA1
/* RSA-PSS-SHA1 signature transform: xmlSecOpenSSLRsaPssSha1Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(RsaPssSha1)

/**
 * @brief The RSA-PSS-SHA1 signature transform klass.
 * @return RSA-PSS-SHA1 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformRsaPssSha1GetKlass(void) {
    return(&xmlSecOpenSSLRsaPssSha1Klass);
}

#endif /* XMLSEC_NO_SHA1 */


#ifndef XMLSEC_NO_SHA224
/* RSA-PSS-SHA2-224 signature transform: xmlSecOpenSSLRsaPssSha224Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(RsaPssSha224)

/**
 * @brief The RSA-PSS-SHA2-224 signature transform klass.
 * @return RSA-PSS-SHA2-224 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformRsaPssSha224GetKlass(void) {
    return(&xmlSecOpenSSLRsaPssSha224Klass);
}

#endif /* XMLSEC_NO_SHA224 */

#ifndef XMLSEC_NO_SHA256
/* RSA-PSS-SHA2-256 signature transform: xmlSecOpenSSLRsaPssSha256Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(RsaPssSha256)

/**
 * @brief The RSA-PSS-SHA2-256 signature transform klass.
 * @return RSA-PSS-SHA2-256 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformRsaPssSha256GetKlass(void) {
    return(&xmlSecOpenSSLRsaPssSha256Klass);
}

#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
/* RSA-PSS-SHA2-384 signature transform: xmlSecOpenSSLRsaPssSha384Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(RsaPssSha384)

/**
 * @brief The RSA-PSS-SHA2-384 signature transform klass.
 * @return RSA-PSS-SHA2-384 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformRsaPssSha384GetKlass(void) {
    return(&xmlSecOpenSSLRsaPssSha384Klass);
}

#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
/* RSA-PSS-SHA2-512 signature transform: xmlSecOpenSSLRsaPssSha512Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(RsaPssSha512)

/**
 * @brief The RSA-PSS-SHA2-512 signature transform klass.
 * @return RSA-PSS-SHA2-512 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformRsaPssSha512GetKlass(void) {
    return(&xmlSecOpenSSLRsaPssSha512Klass);
}

#endif /* XMLSEC_NO_SHA512 */


#ifndef XMLSEC_NO_SHA3
/* RSA-PSS-SHA3-224 signature transform: xmlSecOpenSSLRsaPssSha3_224Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(RsaPssSha3_224)


/**
 * @brief The RSA-PSS-SHA3-224 signature transform klass.
 * @return RSA-PSS-SHA3-224 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformRsaPssSha3_224GetKlass(void) {
    return(&xmlSecOpenSSLRsaPssSha3_224Klass);
}

/* RSA-PSS-SHA3-256 signature transform: xmlSecOpenSSLRsaPssSha3_256Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(RsaPssSha3_256)

/**
 * @brief The RSA-PSS-SHA3-256 signature transform klass.
 * @return RSA-PSS-SHA3-256 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformRsaPssSha3_256GetKlass(void) {
    return(&xmlSecOpenSSLRsaPssSha3_256Klass);
}

/* RSA-PSS-SHA3-384 signature transform: xmlSecOpenSSLRsaPssSha3_384Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(RsaPssSha3_384)

/**
 * @brief The RSA-PSS-SHA3-384 signature transform klass.
 * @return RSA-PSS-SHA3-384 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformRsaPssSha3_384GetKlass(void) {
    return(&xmlSecOpenSSLRsaPssSha3_384Klass);
}

/* RSA-PSS-SHA3-512 signature transform: xmlSecOpenSSLRsaPssSha3_512Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(RsaPssSha3_512)

/**
 * @brief The RSA-PSS-SHA3-512 signature transform klass.
 * @return RSA-PSS-SHA3-512 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformRsaPssSha3_512GetKlass(void) {
    return(&xmlSecOpenSSLRsaPssSha3_512Klass);
}

#endif /* XMLSEC_NO_SHA3 */

#endif /* XMLSEC_NO_RSA */

/******************************************************************************
 *
 * DSA EVP
 *
 * https://www.w3.org/TR/xmldsig-core1/#sec-DSA
 * The output of the DSA algorithm consists of a pair of integers usually referred to as the pair (r, s).
 * The r and s values are saved as the concatenation of two I2OSP octet-streams
 * (RFC 3447 [PKCS1]) with the l parameter equal to the size of the DSA order q
 * in bytes (RFC 6931): 20 bytes for q of 160 bits, 28 bytes for q of 224 bits
 * and 32 bytes for q of 256 bits.
 *****************************************************************************/

#if !defined(XMLSEC_NO_DSA) || !defined(XMLSEC_NO_EC)

/* return the number of significant bytes in the @data buffer of @len bytes:
 * leading zero bytes do not contribute to the integer value */
static int
xmlSecOpenSSLEvpSignatureSignificantBytes(const xmlSecByte* data, int len) {
    int ii = 0;

    xmlSecAssert2(data != NULL, 0);
    xmlSecAssert2(len >= 0, 0);

    while((ii < len) && (data[ii] == 0)) {
        ii++;
    }
    return(len - ii);
}

#endif /* !defined(XMLSEC_NO_DSA) || !defined(XMLSEC_NO_EC) */

#ifndef XMLSEC_NO_DSA


/* however some implementations (e.g. Java) just put ASN1 structure in the signature
 * https://github.com/lsh123/xmlsec/issues/995 */
static int
xmlSecOpenSSLEvpSignatureDsa_XmlDSig2OpenSSL_WithASN1(const xmlSecByte * data, xmlSecSize dataSize, unsigned char ** out, int * outLen)
{
    DSA_SIG* sig = NULL;
    const unsigned char *signData = data;
    int dataLen;
    ptrdiff_t consumed;
    xmlSecSize consumedSize;
    int res = -1;
    int ret;

    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(dataSize > 0, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2((*out) == NULL, -1);
    xmlSecAssert2(outLen != NULL, -1);

    XMLSEC_SAFE_CAST_SIZE_TO_INT(dataSize, dataLen, return(-1), NULL);

    sig = d2i_DSA_SIG(NULL, &signData, dataLen);
    if (sig == NULL) {
        xmlSecOpenSSLError("d2i_DSA_SIG", NULL);
        goto done;
    }

    /* check that no bytes remain */
    consumed = signData - data;
    XMLSEC_SAFE_CAST_PTRDIFF_TO_SIZE(consumed, consumedSize, goto done, NULL);
    if(consumedSize < dataSize) {
        xmlSecInvalidSizeDataError("Remaining bytes", (dataSize - consumedSize), "0 bytes", NULL);
        goto done;
    }

    ret = i2d_DSA_SIG(sig, out); /* ret is size of signature on success */
    if (ret < 0) {
        xmlSecOpenSSLError("i2d_DSA_SIG", NULL);
        goto done;
    }

    /* success */
    (*outLen) = ret;
    res = 0;

done:
    if(sig != NULL) {
        DSA_SIG_free(sig);
    }
    return(res);
}

static int
xmlSecOpenSSLEvpSignatureDsa_XmlDSig2OpenSSL(xmlSecTransformCtxPtr transformCtx, xmlSecSize keyOrderSizeBits,
    const xmlSecByte * data, xmlSecSize dataSize,
    unsigned char ** out, int * outLen
) {
    xmlSecSize keySizeBytes;
    DSA_SIG* sig = NULL;
    BIGNUM* rr = NULL;
    BIGNUM* ss = NULL;
    int signLen, signHalfLen, keyHalfLen;
    int rLen, sLen;
    int res = -1;
    int ret;

    xmlSecAssert2(transformCtx != NULL, -1);
    xmlSecAssert2(keyOrderSizeBits > 0, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(dataSize > 0, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2((*out) == NULL, -1);
    xmlSecAssert2(outLen != NULL, -1);

    /* if we need to support ASN1 signatures then simply re-parse it in the output */
    if((transformCtx->flags & XMLSEC_TRANSFORMCTX_FLAGS_SUPPORT_ASN1_SIGNATURE_VALUES) != 0) {
        ret = xmlSecOpenSSLEvpSignatureDsa_XmlDSig2OpenSSL_WithASN1(data, dataSize, out, outLen);
        if(ret < 0) {
            xmlSecInternalError("xmlSecOpenSSLEvpSignatureDsa_XmlDSig2OpenSSL_WithASN1", NULL);
            return(-1);
        }
        return(0);
    }

    /* get half of signature size in bytes: the DSA r/s I2OSP width comes from
     * the order q size (RFC 6931), not from the digest size */
    keySizeBytes = XMLSEC_BITS_TO_BYTES(keyOrderSizeBits);
    xmlSecAssert2(keySizeBytes > 0, -1);
    XMLSEC_SAFE_CAST_SIZE_TO_INT(keySizeBytes, signHalfLen, goto done, NULL);
    keyHalfLen = signHalfLen;  /* order-q based half length, before the lenient split below */

    /* check size: we expect the r and s to be the same size and match the size of
     * the key (RFC 6931) */
    XMLSEC_SAFE_CAST_SIZE_TO_INT(dataSize, signLen, goto done, NULL);
    if(signLen == 2 * signHalfLen) {
        /* good, do nothing */
    } else if((signLen < 2 * signHalfLen) && (signLen % 2 == 0)) {
        /* however some implementations (e.g. Java) cut leading zeros:
         * https://github.com/lsh123/xmlsec/issues/228 */
        signHalfLen = signLen / 2;
    } else if((signLen > 2 * signHalfLen) && (signLen % 2 == 0)) {
        /* however some implementations (e.g. Java) add leading zeros:
         * https://github.com/lsh123/xmlsec/issues/941 */
        signHalfLen = signLen / 2;
    } else {
        xmlSecInternalError3("xmlSecOpenSSLEvpSignatureDsa_XmlDSig2OpenSSL", NULL,
            "signLen=%d; signHalfLen=%d", signLen, signHalfLen);
        goto done;
    }

    /* malleability guard: r and s must fit within the half length derived from the
     * DSA order q size (RFC 6931: I2OSP with xLen equal to the order size). This rejects
     * padded/shifted encodings whose extra bytes are not pure zero padding,
     * while keeping the documented lenient leading-zero encodings above.
     * The check is performed on the raw data before BN_bin2bn() so that
     * oversized signatures are rejected without allocating memory
     * proportional to the supplied signature length */
    rLen = xmlSecOpenSSLEvpSignatureSignificantBytes(data, signHalfLen);
    sLen = xmlSecOpenSSLEvpSignatureSignificantBytes(data + signHalfLen, signHalfLen);
    if((rLen <= 0) || (rLen > keyHalfLen) || (sLen <= 0) || (sLen > keyHalfLen)) {
        xmlSecInvalidIntegerDataError2("Signature r length", rLen, "Signature s length", sLen,
            "greater than 0 and less than or equal to the key half length", NULL);
        goto done;
    }

    /* create/read signature: leading zeros are skipped because they do not
     * affect the r/s values; passing only the significant bytes keeps the
     * BN_bin2bn() allocations bounded by the key half length */
    rr = BN_bin2bn(data + (signHalfLen - rLen), rLen, NULL);
    if(rr == NULL) {
        xmlSecOpenSSLError("BN_bin2bn(rr)", NULL);
        goto done;
    }
    ss = BN_bin2bn(data + signHalfLen + (signHalfLen - sLen), sLen, NULL);
    if(ss == NULL) {
        xmlSecOpenSSLError("BN_bin2bn(ss)", NULL);
        goto done;
    }

    sig = DSA_SIG_new();
    if (sig == NULL) {
        xmlSecOpenSSLError("DSA_SIG_new", NULL);
        goto done;
    }
    ret = DSA_SIG_set0(sig, rr, ss);
    if(ret == 0) {
        xmlSecOpenSSLError("DSA_SIG_set0", NULL);
        goto done;
    }
    rr = NULL; /* owned by sig now */
    ss = NULL; /* owned by sig now */

    ret = i2d_DSA_SIG(sig, out); /* ret is size of signature on success */
    if (ret < 0) {
        xmlSecOpenSSLError("i2d_DSA_SIG", NULL);
        goto done;
    }

    /* success */
    (*outLen) = ret;
    res = 0;

done:
    /* cleanup */
    if (sig != NULL) {
        DSA_SIG_free(sig);
    }
    if(rr != NULL) {
        BN_clear_free(rr);
    }
    if(ss != NULL) {
        BN_clear_free(ss);
    }
    /* done */
    return(res);
}

static int
xmlSecOpenSSLEvpSignatureDsa_OpenSSL2XmlDSig(xmlSecTransformCtxPtr transformCtx, xmlSecSize keyOrderSizeBits, xmlSecBufferPtr data) {
    xmlSecByte * buf;
    xmlSecSize bufSize, bufHalfSize, keySizeBytes;
    int bufLen, signHalfLen, rLen, sLen;
    DSA_SIG* sig = NULL;
    ptrdiff_t consumed;
    xmlSecSize consumedSize;
    const BIGNUM* rr = NULL;
    const BIGNUM* ss = NULL;
    int ret;
    int res = -1;

    xmlSecAssert2(transformCtx != NULL, -1);
    xmlSecAssert2(keyOrderSizeBits > 0, -1);
    xmlSecAssert2(data != NULL, -1);

    /* if we need to generate ASN1 signatures then simply do nothing since OpenSSL already did it for us */
    if((transformCtx->flags & XMLSEC_TRANSFORMCTX_FLAGS_SUPPORT_ASN1_SIGNATURE_VALUES) != 0) {
        return(0);
    }

    buf = xmlSecBufferGetData(data);
    bufSize = xmlSecBufferGetSize(data);
    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(bufSize > 0, -1);

    /* get half of signature size in bytes: the DSA r/s I2OSP width comes from
     * the order q size (RFC 6931), not from the digest size */
    keySizeBytes = XMLSEC_BITS_TO_BYTES(keyOrderSizeBits);
    xmlSecAssert2(keySizeBytes > 0, -1);
    XMLSEC_SAFE_CAST_SIZE_TO_INT(keySizeBytes, signHalfLen, goto done, NULL);

    /* extract signature */
    XMLSEC_SAFE_CAST_SIZE_TO_INT(bufSize, bufLen, goto done, NULL);
    sig = d2i_DSA_SIG(NULL, (const unsigned char **)&buf, bufLen);
    if (sig == NULL) {
        xmlSecOpenSSLError("d2i_DSA_SIG", NULL);
        goto done;
    }

    /* check that no bytes remain */
    consumed = buf - xmlSecBufferGetData(data);
    XMLSEC_SAFE_CAST_PTRDIFF_TO_SIZE(consumed, consumedSize, goto done, NULL);
    if(consumedSize < bufSize) {
        xmlSecInvalidSizeDataError("Remaining bytes", (bufSize - consumedSize), "0 bytes", NULL);
        goto done;
    }

    /* extract signature values */
    DSA_SIG_get0(sig, &rr, &ss);
    if((rr == NULL) || (ss == NULL)) {
        xmlSecOpenSSLError("DSA_SIG_get0", NULL);
        goto done;
    }

    /* check sizes */
    rLen = BN_num_bytes(rr);
    if ((rLen <= 0) || (rLen > signHalfLen)) {
        xmlSecOpenSSLError3("BN_num_bytes(rr)", NULL, "signHalfLen=%d; rLen=%d", signHalfLen, rLen);
        goto done;
    }
    sLen = BN_num_bytes(ss);
    if ((sLen <= 0) || (sLen > signHalfLen)) {
        xmlSecOpenSSLError3("BN_num_bytes(ss)", NULL, "signHalfLen=%d; sLen=%d", signHalfLen, sLen);
        goto done;
    }

    /* adjust the buffer size; safe-cast the half length first so the doubling
     * happens on xmlSecSize rather than as a signed int multiplication */
    XMLSEC_SAFE_CAST_INT_TO_SIZE(signHalfLen, bufHalfSize, goto done, NULL);
    bufSize = 2 * bufHalfSize;
    ret = xmlSecBufferSetSize(data, bufSize);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetSize", NULL, "size=" XMLSEC_SIZE_FMT, bufSize);
        goto done;
    }
    buf = xmlSecBufferGetData(data);
    xmlSecAssert2(buf != NULL, -1);

    /* write components */
    xmlSecAssert2((rLen + sLen) <= 2 * signHalfLen, -1);
    memset(buf, 0, bufSize);
    ret = BN_bn2bin(rr, buf + signHalfLen - rLen);
    if(ret <= 0) {
        xmlSecOpenSSLError("BN_bn2bin(rr)", NULL);
        goto done;
    }
    ret = BN_bn2bin(ss, buf + 2 * signHalfLen - sLen);
    if(ret <= 0) {
        xmlSecOpenSSLError("BN_bn2bin(ss)", NULL);
        goto done;
    }

    /* success */
    res = 0;

done:
    /* cleanup */
    if (sig != NULL) {
        DSA_SIG_free(sig);
    }
    /* done */
    return(res);
}



#ifndef XMLSEC_NO_SHA1
/* DSA-SHA1 signature transform: xmlSecOpenSSLDsaSha1Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(DsaSha1)

/**
 * @brief The DSA-SHA1 signature transform klass.
 * @return DSA-SHA1 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformDsaSha1GetKlass(void) {
    return(&xmlSecOpenSSLDsaSha1Klass);
}

#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA256
/* DSA-SHA256 signature transform: xmlSecOpenSSLDsaSha256Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(DsaSha256)

/**
 * @brief The DSA-SHA256 signature transform klass.
 * @return DSA-SHA256 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformDsaSha256GetKlass(void) {
    return(&xmlSecOpenSSLDsaSha256Klass);
}

#endif /* XMLSEC_NO_SHA256 */

#endif /* XMLSEC_NO_DSA */

/******************************************************************************
 *
 * ECDSA EVP
 *
 * https://www.w3.org/TR/xmldsig-core1/#sec-ECDSA
 *
 * The output of the ECDSA algorithm consists of a pair of integers usually
 * referred to as the pair (r, s). The signature value consists of the base64
 * encoding of the concatenation of two octet-streams that respectively result
 * from the octet-encoding of the values r and s in that order. Integer to
 * octet-stream conversion must be done according to the I2OSP operation defined
 * in the RFC 3447 [PKCS1] specification with the l parameter equal to the size of
 * the base point order of the curve in bytes (e.g. 32 for the P-256 curve and 66
 * for the P-521 curve).
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_EC

/* however some implementations (e.g. Java) just put ASN1 structure in the signature
 * https://github.com/lsh123/xmlsec/issues/995 */
static int
xmlSecOpenSSLEvpSignatureEcdsa_XmlDSig2OpenSSL_WithASN1(const xmlSecByte * data, xmlSecSize dataSize, unsigned char ** out, int * outLen)
{
    ECDSA_SIG* sig = NULL;
    const unsigned char *signData = data;
    int dataLen;
    ptrdiff_t consumed;
    xmlSecSize consumedSize;
    int res = -1;
    int ret;

    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(dataSize > 0, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2((*out) == NULL, -1);
    xmlSecAssert2(outLen != NULL, -1);

    XMLSEC_SAFE_CAST_SIZE_TO_INT(dataSize, dataLen, return(-1), NULL);

    sig = d2i_ECDSA_SIG(NULL, &signData, dataLen);
    if (sig == NULL) {
        xmlSecOpenSSLError("d2i_ECDSA_SIG", NULL);
        goto done;
    }

    /* check that no bytes remain */
    consumed = signData - data;
    XMLSEC_SAFE_CAST_PTRDIFF_TO_SIZE(consumed, consumedSize, goto done, NULL);
    if(consumedSize < dataSize) {
        xmlSecInvalidSizeDataError("Remaining bytes", (dataSize - consumedSize), "0 bytes", NULL);
        goto done;
    }

    ret = i2d_ECDSA_SIG(sig, out); /* ret is size of signature on success */
    if (ret < 0) {
        xmlSecOpenSSLError("i2d_ECDSA_SIG", NULL);
        goto done;
    }

    /* success */
    (*outLen) = ret;
    res = 0;

done:
    if(sig != NULL) {
        ECDSA_SIG_free(sig);
    }
    return(res);
}

static int
xmlSecOpenSSLEvpSignatureEcdsa_XmlDSig2OpenSSL(
    xmlSecTransformCtxPtr transformCtx,
    xmlSecSize keySizeBits,
    const xmlSecByte * data,
    xmlSecSize dataSize,
    unsigned char ** out,
    int * outLen
) {
    xmlSecSize keySizeBytes;
    ECDSA_SIG* sig = NULL;
    BIGNUM* rr = NULL;
    BIGNUM* ss = NULL;
    int signLen, signHalfLen, keyHalfLen;
    int rLen, sLen;
    int res = -1;
    int ret;

    xmlSecAssert2(transformCtx != NULL, -1);
    xmlSecAssert2(keySizeBits > 0, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(dataSize > 0, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2((*out) == NULL, -1);
    xmlSecAssert2(outLen != NULL, -1);

    /* if we need to support ASN1 signatures then simply re-parse it in the output */
    if((transformCtx->flags & XMLSEC_TRANSFORMCTX_FLAGS_SUPPORT_ASN1_SIGNATURE_VALUES) != 0) {
        ret = xmlSecOpenSSLEvpSignatureEcdsa_XmlDSig2OpenSSL_WithASN1(data, dataSize, out, outLen);
        if(ret < 0) {
            xmlSecInternalError("xmlSecOpenSSLEvpSignatureEcdsa_XmlDSig2OpenSSL_WithASN1", NULL);
            return(-1);
        }
        return(0);
    }

    /* get half of signature size in bytes */
    keySizeBytes = XMLSEC_BITS_TO_BYTES(keySizeBits);
    xmlSecAssert2(keySizeBytes > 0, -1);
    XMLSEC_SAFE_CAST_SIZE_TO_INT(keySizeBytes, signHalfLen, goto done, NULL);
    keyHalfLen = signHalfLen;  /* key-based half length, before the lenient split below */

    /* check size: we expect the r and s to be the same size and match the size of
     * the key (RFC 6931) */
    XMLSEC_SAFE_CAST_SIZE_TO_INT(dataSize, signLen, goto done, NULL);
    if(signLen == 2 * signHalfLen) {
        /* good, do nothing */
    } else if((signLen < 2 * signHalfLen) && (signLen % 2 == 0)) {
        /* however some implementations (e.g. Java) cut leading zeros:
         * https://github.com/lsh123/xmlsec/issues/228 */
        signHalfLen = signLen / 2;
    } else if((signLen > 2 * signHalfLen) && (signLen % 2 == 0)) {
        /* however some implementations (e.g. Java) add leading zeros:
         * https://github.com/lsh123/xmlsec/issues/941 */
        signHalfLen = signLen / 2;
    } else {
        xmlSecInternalError3("xmlSecOpenSSLEvpSignatureEcdsa_XmlDSig2OpenSSL", NULL,
            "signLen=%d; signHalfLen=%d", signLen, signHalfLen);
        goto done;
    }

    /* malleability guard: r and s must fit within the half length derived from the
     * key size (RFC 6931: I2OSP with xLen equal to the key size). This rejects
     * padded/shifted encodings whose extra bytes are not pure zero padding,
     * while keeping the documented lenient leading-zero encodings above.
     * The check is performed on the raw data before BN_bin2bn() so that
     * oversized signatures are rejected without allocating memory
     * proportional to the supplied signature length */
    rLen = xmlSecOpenSSLEvpSignatureSignificantBytes(data, signHalfLen);
    sLen = xmlSecOpenSSLEvpSignatureSignificantBytes(data + signHalfLen, signHalfLen);
    if((rLen <= 0) || (rLen > keyHalfLen) || (sLen <= 0) || (sLen > keyHalfLen)) {
        xmlSecInvalidIntegerDataError2("Signature r length", rLen, "Signature s length", sLen,
            "greater than 0 and less than or equal to the key half length", NULL);
        goto done;
    }

    /* create/read signature: leading zeros are skipped because they do not
     * affect the r/s values; passing only the significant bytes keeps the
     * BN_bin2bn() allocations bounded by the key half length */
    rr = BN_bin2bn(data + (signHalfLen - rLen), rLen, NULL);
    if(rr == NULL) {
        xmlSecOpenSSLError("BN_bin2bn(rr)", NULL);
        goto done;
    }
    ss = BN_bin2bn(data + signHalfLen + (signHalfLen - sLen), sLen, NULL);
    if(ss == NULL) {
        xmlSecOpenSSLError("BN_bin2bn(ss)", NULL);
        goto done;
    }

    sig = ECDSA_SIG_new();
    if (sig == NULL) {
        xmlSecOpenSSLError("ECDSA_SIG_new", NULL);
        goto done;
    }
    ret = ECDSA_SIG_set0(sig, rr, ss);
    if(ret == 0) {
        xmlSecOpenSSLError("ECDSA_SIG_set0", NULL);
        goto done;
    }
    rr = NULL; /* owned by sig now */
    ss = NULL; /* owned by sig now */

    ret = i2d_ECDSA_SIG(sig, out); /* ret is size of signature on success */
    if (ret < 0) {
        xmlSecOpenSSLError("i2d_ECDSA_SIG", NULL);
        goto done;
    }

    /* success */
    (*outLen) = ret;
    res = 0;

done:
    /* cleanup */
    if (sig != NULL) {
        ECDSA_SIG_free(sig);
    }
    if(rr != NULL) {
        BN_clear_free(rr);
    }
    if(ss != NULL) {
        BN_clear_free(ss);
    }
    /* done */
    return(res);
}

static int
xmlSecOpenSSLEvpSignatureEcdsa_OpenSSL2XmlDSig(xmlSecTransformCtxPtr transformCtx, xmlSecSize keySizeBits, xmlSecBufferPtr data) {
    xmlSecSize keySizeBytes;
    xmlSecByte * buf;
    xmlSecSize bufSize, bufHalfSize;
    int bufLen, signHalfLen, rLen, sLen;
    ECDSA_SIG* sig = NULL;
    ptrdiff_t consumed;
    xmlSecSize consumedSize;
    const BIGNUM* rr = NULL;
    const BIGNUM* ss = NULL;
    int ret;
    int res = -1;

    xmlSecAssert2(transformCtx != NULL, -1);
    xmlSecAssert2(keySizeBits > 0, -1);
    xmlSecAssert2(data != NULL, -1);

    /* if we need to generate ASN1 signatures then simply do nothing since OpenSSL already did it for us */
    if((transformCtx->flags & XMLSEC_TRANSFORMCTX_FLAGS_SUPPORT_ASN1_SIGNATURE_VALUES) != 0) {
        return(0);
    }

    /* Otherwise, re-parse the signature */
    buf = xmlSecBufferGetData(data);
    bufSize = xmlSecBufferGetSize(data);
    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(bufSize > 0, -1);

    /* get half of signature size in bytes */
    keySizeBytes = XMLSEC_BITS_TO_BYTES(keySizeBits);
    xmlSecAssert2(keySizeBytes > 0, -1);
    XMLSEC_SAFE_CAST_SIZE_TO_INT(keySizeBytes, signHalfLen, goto done, NULL);

    /* extract signature */
    XMLSEC_SAFE_CAST_SIZE_TO_INT(bufSize, bufLen, goto done, NULL);
    sig = d2i_ECDSA_SIG(NULL, (const unsigned char **)&buf, bufLen);
    if (sig == NULL) {
        xmlSecOpenSSLError("d2i_ECDSA_SIG", NULL);
        goto done;
    }

    /* check that no bytes remain */
    consumed = buf - xmlSecBufferGetData(data);
    XMLSEC_SAFE_CAST_PTRDIFF_TO_SIZE(consumed, consumedSize, goto done, NULL);
    if(consumedSize < bufSize) {
        xmlSecInvalidSizeDataError("Remaining bytes", (bufSize - consumedSize), "0 bytes", NULL);
        goto done;
    }

    /* extract signature values */
    ECDSA_SIG_get0(sig, &rr, &ss);
    if((rr == NULL) || (ss == NULL)) {
        xmlSecOpenSSLError("ECDSA_SIG_get0", NULL);
        goto done;
    }

    /* check sizes */
    rLen = BN_num_bytes(rr);
    if ((rLen <= 0) || (rLen > signHalfLen)) {
        xmlSecOpenSSLError3("BN_num_bytes(rr)", NULL,
            "signHalfLen=%d; rLen=%d", signHalfLen, rLen);
        goto done;
    }
    sLen = BN_num_bytes(ss);
    if ((sLen <= 0) || (sLen > signHalfLen)) {
        xmlSecOpenSSLError3("BN_num_bytes(ss)", NULL, "signHalfLen=%d; sLen=%d", signHalfLen, sLen);
        goto done;
    }

    /* adjust the buffer size; safe-cast the half length first so the doubling
     * happens on xmlSecSize rather than as a signed int multiplication */
    XMLSEC_SAFE_CAST_INT_TO_SIZE(signHalfLen, bufHalfSize, goto done, NULL);
    bufSize = 2 * bufHalfSize;
    ret = xmlSecBufferSetSize(data, bufSize);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetSize", NULL, "size=" XMLSEC_SIZE_FMT, bufSize);
        goto done;
    }
    buf = xmlSecBufferGetData(data);
    xmlSecAssert2(buf != NULL, -1);

    /* write components */
    xmlSecAssert2((rLen + sLen) <= 2 * signHalfLen, -1);
    memset(buf, 0, bufSize);
    ret = BN_bn2bin(rr, buf + signHalfLen - rLen);
    if(ret <= 0) {
        xmlSecOpenSSLError("BN_bn2bin(rr)", NULL);
        goto done;
    }
    ret = BN_bn2bin(ss, buf + 2 * signHalfLen - sLen);
    if(ret <= 0) {
        xmlSecOpenSSLError("BN_bn2bin(ss)", NULL);
        goto done;
    }

    /* success */
    res = 0;

done:
    /* cleanup */
    if (sig != NULL) {
        ECDSA_SIG_free(sig);
    }
    /* done */
    return(res);
}

#ifndef XMLSEC_NO_RIPEMD160
/* ECDSA-RIPEMD160 signature transform: xmlSecOpenSSLEcdsaRipemd160Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(EcdsaRipemd160)

/**
 * @brief The ECDSA-RIPEMD160 signature transform klass.
 * @return ECDSA-RIPEMD160 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformEcdsaRipemd160GetKlass(void) {
    return(&xmlSecOpenSSLEcdsaRipemd160Klass);
}

#endif /* XMLSEC_NO_RIPEMD160 */

#ifndef XMLSEC_NO_SHA1
/* ECDSA-SHA1 signature transform: xmlSecOpenSSLEcdsaSha1Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(EcdsaSha1)

/**
 * @brief The ECDSA-SHA1 signature transform klass.
 * @return ECDSA-SHA1 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformEcdsaSha1GetKlass(void) {
    return(&xmlSecOpenSSLEcdsaSha1Klass);
}

#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA224
/* ECDSA-SHA2-224 signature transform: xmlSecOpenSSLEcdsaSha224Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(EcdsaSha224)

/**
 * @brief The ECDSA-SHA2-224 signature transform klass.
 * @return ECDSA-SHA2-224 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformEcdsaSha224GetKlass(void) {
    return(&xmlSecOpenSSLEcdsaSha224Klass);
}

#endif /* XMLSEC_NO_SHA224 */

#ifndef XMLSEC_NO_SHA256
/* ECDSA-SHA2-256 signature transform: xmlSecOpenSSLEcdsaSha256Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(EcdsaSha256)

/**
 * @brief The ECDSA-SHA2-256 signature transform klass.
 * @return ECDSA-SHA2-256 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformEcdsaSha256GetKlass(void) {
    return(&xmlSecOpenSSLEcdsaSha256Klass);
}

#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
/* ECDSA-SHA2-384 signature transform: xmlSecOpenSSLEcdsaSha384Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(EcdsaSha384)

/**
 * @brief The ECDSA-SHA2-384 signature transform klass.
 * @return ECDSA-SHA2-384 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformEcdsaSha384GetKlass(void) {
    return(&xmlSecOpenSSLEcdsaSha384Klass);
}

#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
/* ECDSA-SHA2-512 signature transform: xmlSecOpenSSLEcdsaSha512Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(EcdsaSha512)

/**
 * @brief The ECDSA-SHA2-512 signature transform klass.
 * @return ECDSA-SHA2-512 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformEcdsaSha512GetKlass(void) {
    return(&xmlSecOpenSSLEcdsaSha512Klass);
}

#endif /* XMLSEC_NO_SHA512 */


#ifndef XMLSEC_NO_SHA3
/* ECDSA-SHA3-224 signature transform: xmlSecOpenSSLEcdsaSha3_224Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(EcdsaSha3_224)

/**
 * @brief The ECDSA-SHA3-224 signature transform klass.
 * @return ECDSA-SHA3-224 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformEcdsaSha3_224GetKlass(void) {
    return(&xmlSecOpenSSLEcdsaSha3_224Klass);
}

/* ECDSA-SHA3-256 signature transform: xmlSecOpenSSLEcdsaSha3_256Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(EcdsaSha3_256)

/**
 * @brief The ECDSA-SHA3-256 signature transform klass.
 * @return ECDSA-SHA3-256 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformEcdsaSha3_256GetKlass(void) {
    return(&xmlSecOpenSSLEcdsaSha3_256Klass);
}

/* ECDSA-SHA3-384 signature transform: xmlSecOpenSSLEcdsaSha3_384Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(EcdsaSha3_384)

/**
 * @brief The ECDSA-SHA3-384 signature transform klass.
 * @return ECDSA-SHA3-384 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformEcdsaSha3_384GetKlass(void) {
    return(&xmlSecOpenSSLEcdsaSha3_384Klass);
}

/* ECDSA-SHA3-512 signature transform: xmlSecOpenSSLEcdsaSha3_512Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(EcdsaSha3_512)


/**
 * @brief The ECDSA-SHA3-512 signature transform klass.
 * @return ECDSA-SHA3-512 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformEcdsaSha3_512GetKlass(void) {
    return(&xmlSecOpenSSLEcdsaSha3_512Klass);
}

#endif /* XMLSEC_NO_SHA3 */

#endif /* XMLSEC_NO_EC */


/******************************************************************************
 *
 * ML-DSA (https://datatracker.ietf.org/doc/draft-eastlake-rfc9231bis-xmlsec-uris/)
 *
 *****************************************************************************/

#ifndef XMLSEC_NO_MLDSA

static int
xmlSecOpenSSLTransformMLDSANodeRead(
    xmlSecTransformPtr transform,
    xmlNodePtr node,
    xmlSecTransformCtxPtr transformCtx XMLSEC_ATTRIBUTE_UNUSED
) {
    xmlSecOpenSSLEvpSignatureCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecOpenSSLEvpSignatureCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecOpenSSLEvpSignatureSize), -1);
    XMLSEC_UNREFERENCED(transformCtx);

    ctx = xmlSecOpenSSLEvpSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->signatureContext == NULL, -1);

    /* set max size to make sure we have non-NULL buffer for OpenSSL params */
    ctx->signatureContext = xmlSecBufferCreate(XMLSEC_SIGNATURE_CONTEXT_MAX_SIZE);
    if (ctx->signatureContext == NULL) {
        xmlSecInternalError("xmlSecBufferCreate()", xmlSecTransformGetName(transform));
        return(-1);
    }

    ret = xmlSecTransformReadSignatureContext(node, ctx->signatureContext);
    if (ret < 0) {
        xmlSecInternalError("xmlSecTransformReadSignatureContext()", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* done */
    return(0);
}

/* ML-DSA-44 signature transform: xmlSecOpenSSLMLDSA44Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS_EX(MLDSA44, xmlSecOpenSSLTransformMLDSANodeRead)

/**
 * @brief The ML-DSA-44 signature transform klass.
 * @return ML-DSA-44 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformMLDSA44GetKlass(void) {
    return(&xmlSecOpenSSLMLDSA44Klass);
}



/* ML-DSA-65 signature transform: xmlSecOpenSSLMLDSA65Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS_EX(MLDSA65, xmlSecOpenSSLTransformMLDSANodeRead)

/**
 * @brief The ML-DSA-65 signature transform klass.
 * @return ML-DSA-65 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformMLDSA65GetKlass(void) {
    return(&xmlSecOpenSSLMLDSA65Klass);
}

/* ML-DSA-87 signature transform: xmlSecOpenSSLMLDSA87Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS_EX(MLDSA87, xmlSecOpenSSLTransformMLDSANodeRead)

/**
 * @brief The ML-DSA-87 signature transform klass.
 * @return ML-DSA-87 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformMLDSA87GetKlass(void) {
    return(&xmlSecOpenSSLMLDSA87Klass);
}

#endif /* XMLSEC_NO_MLDSA */


/******************************************************************************
 *
 * SLH-DSA (https://datatracker.ietf.org/doc/draft-eastlake-rfc9231bis-xmlsec-uris/)
 *
 *****************************************************************************/

#ifndef XMLSEC_NO_SLHDSA

static int
xmlSecOpenSSLTransformSLHDSANodeRead(
    xmlSecTransformPtr transform,
    xmlNodePtr node,
    xmlSecTransformCtxPtr transformCtx XMLSEC_ATTRIBUTE_UNUSED
) {
    xmlSecOpenSSLEvpSignatureCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecOpenSSLEvpSignatureCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecOpenSSLEvpSignatureSize), -1);
    XMLSEC_UNREFERENCED(transformCtx);

    ctx = xmlSecOpenSSLEvpSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->signatureContext == NULL, -1);

    /* set max size to make sure we have non-NULL buffer for OpenSSL params */
    ctx->signatureContext = xmlSecBufferCreate(XMLSEC_SIGNATURE_CONTEXT_MAX_SIZE);
    if (ctx->signatureContext == NULL) {
        xmlSecInternalError("xmlSecBufferCreate()", xmlSecTransformGetName(transform));
        return(-1);
    }

    ret = xmlSecTransformReadSignatureContext(node, ctx->signatureContext);
    if (ret < 0) {
        xmlSecInternalError("xmlSecTransformReadSignatureContext()", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* done */
    return(0);
}

/* SLH-DSA-SHA2-128f signature transform: xmlSecOpenSSLSLHDSA_SHA2_128fKlass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS_EX(SLHDSA_SHA2_128f, xmlSecOpenSSLTransformSLHDSANodeRead)

/**
 * @brief The SLH-DSA-SHA2-128f signature transform klass.
 * @return SLH-DSA-SHA2-128f signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformSLHDSA_SHA2_128fGetKlass(void) {
    return(&xmlSecOpenSSLSLHDSA_SHA2_128fKlass);
}

/* SLH-DSA-SHA2-128s signature transform: xmlSecOpenSSLSLHDSA_SHA2_128sKlass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS_EX(SLHDSA_SHA2_128s, xmlSecOpenSSLTransformSLHDSANodeRead)

/**
 * @brief The SLH-DSA-SHA2-128s signature transform klass.
 * @return SLH-DSA-SHA2-128s signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformSLHDSA_SHA2_128sGetKlass(void) {
    return(&xmlSecOpenSSLSLHDSA_SHA2_128sKlass);
}

/* SLH-DSA-SHA2-192f signature transform: xmlSecOpenSSLSLHDSA_SHA2_192fKlass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS_EX(SLHDSA_SHA2_192f, xmlSecOpenSSLTransformSLHDSANodeRead)

/**
 * @brief The SLH-DSA-SHA2-192f signature transform klass.
 * @return SLH-DSA-SHA2-192f signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformSLHDSA_SHA2_192fGetKlass(void) {
    return(&xmlSecOpenSSLSLHDSA_SHA2_192fKlass);
}

/* SLH-DSA-SHA2-192s signature transform: xmlSecOpenSSLSLHDSA_SHA2_192sKlass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS_EX(SLHDSA_SHA2_192s, xmlSecOpenSSLTransformSLHDSANodeRead)

/**
 * @brief The SLH-DSA-SHA2-192s signature transform klass.
 * @return SLH-DSA-SHA2-192s signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformSLHDSA_SHA2_192sGetKlass(void) {
    return(&xmlSecOpenSSLSLHDSA_SHA2_192sKlass);
}

/* SLH-DSA-SHA2-256f signature transform: xmlSecOpenSSLSLHDSA_SHA2_256fKlass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS_EX(SLHDSA_SHA2_256f, xmlSecOpenSSLTransformSLHDSANodeRead)

/**
 * @brief The SLH-DSA-SHA2-256f signature transform klass.
 * @return SLH-DSA-SHA2-256f signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformSLHDSA_SHA2_256fGetKlass(void) {
    return(&xmlSecOpenSSLSLHDSA_SHA2_256fKlass);
}

/* SLH-DSA-SHA2-256s signature transform: xmlSecOpenSSLSLHDSA_SHA2_256sKlass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS_EX(SLHDSA_SHA2_256s, xmlSecOpenSSLTransformSLHDSANodeRead)

/**
 * @brief The SLH-DSA-SHA2-256s signature transform klass.
 * @return SLH-DSA-SHA2-256s signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformSLHDSA_SHA2_256sGetKlass(void) {
    return(&xmlSecOpenSSLSLHDSA_SHA2_256sKlass);
}

#endif /* XMLSEC_NO_SLHDSA */



/******************************************************************************
 *
 * EdDSA
 *
 *****************************************************************************/

#ifndef XMLSEC_NO_EDDSA

static int
xmlSecOpenSSLTransformEdDSANodeRead(
    xmlSecTransformPtr transform,
    xmlNodePtr node,
    xmlSecTransformCtxPtr transformCtx XMLSEC_ATTRIBUTE_UNUSED
) {
    xmlSecOpenSSLEvpSignatureCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecOpenSSLEvpSignatureCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecOpenSSLEvpSignatureSize), -1);
    XMLSEC_UNREFERENCED(transformCtx);

    ctx = xmlSecOpenSSLEvpSignatureGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->signatureContext == NULL, -1);

    /* set max size to make sure we have non-NULL buffer for OpenSSL params */
    ctx->signatureContext = xmlSecBufferCreate(XMLSEC_SIGNATURE_CONTEXT_MAX_SIZE);
    if (ctx->signatureContext == NULL) {
        xmlSecInternalError("xmlSecBufferCreate()", xmlSecTransformGetName(transform));
        return(-1);
    }

    ret = xmlSecTransformReadSignatureContext(node, ctx->signatureContext);
    if (ret < 0) {
        xmlSecInternalError("xmlSecTransformReadSignatureContext()", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* RFC 8032 requires a non-empty context string for eddsa-ed25519ctx;
     * see draft-eastlake-rfc9231bis-xmlsec-uris Section 3.3.17. */
    if (xmlSecTransformCheckId(transform, xmlSecOpenSSLTransformEdDSAEd25519ctxId) &&
        xmlSecBufferIsEmpty(ctx->signatureContext)) {
        xmlSecInvalidNodeContentError(node, xmlSecTransformGetName(transform),
            "eddsa-ed25519ctx requires a non-empty SignatureContext");
        return(-1);
    }

    /* done */
    return(0);
}

/* EdDSA-Ed25519 signature transform: xmlSecOpenSSLEdDSAEd25519Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(EdDSAEd25519)

/**
 * @brief The EdDSA-Ed25519 signature transform klass.
 * @return EdDSA-Ed25519 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformEdDSAEd25519GetKlass(void) {
    return(&xmlSecOpenSSLEdDSAEd25519Klass);
}

/* EdDSA-Ed25519ctx signature transform: xmlSecOpenSSLEdDSAEd25519ctxKlass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS_EX(EdDSAEd25519ctx, xmlSecOpenSSLTransformEdDSANodeRead)

/**
 * @brief The EdDSA-Ed25519ctx signature transform klass.
 * @return EdDSA-Ed25519ctx signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformEdDSAEd25519ctxGetKlass(void) {
    return(&xmlSecOpenSSLEdDSAEd25519ctxKlass);
}

/* EdDSA-Ed25519ph signature transform: xmlSecOpenSSLEdDSAEd25519phKlass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS_EX(EdDSAEd25519ph, xmlSecOpenSSLTransformEdDSANodeRead)

/**
 * @brief The EdDSA-Ed25519ph signature transform klass.
 * @note The signature context is read from the XML, but the klass has no writeNode
 * method, so a signature context is never emitted when signing with this transform.
 * @return EdDSA-Ed25519ph signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformEdDSAEd25519phGetKlass(void) {
    return(&xmlSecOpenSSLEdDSAEd25519phKlass);
}

/* EdDSA-Ed448 signature transform: xmlSecOpenSSLEdDSAEd448Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(EdDSAEd448)

/**
 * @brief The EdDSA-Ed448 signature transform klass.
 * @return EdDSA-Ed448 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformEdDSAEd448GetKlass(void) {
    return(&xmlSecOpenSSLEdDSAEd448Klass);
}

/* EdDSA-Ed448ph signature transform: xmlSecOpenSSLEdDSAEd448phKlass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS_EX(EdDSAEd448ph, xmlSecOpenSSLTransformEdDSANodeRead)

/**
 * @brief The EdDSA-Ed448ph signature transform klass.
 * @note The signature context is read from the XML, but the klass has no writeNode
 * method, so a signature context is never emitted when signing with this transform.
 * @return EdDSA-Ed448ph signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformEdDSAEd448phGetKlass(void) {
    return(&xmlSecOpenSSLEdDSAEd448phKlass);
}

#endif /* XMLSEC_NO_EDDSA */



/******************************************************************************
 *
 * GOST
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_GOST
/* GOST2001-GOSTR3411_94 signature transform: xmlSecOpenSSLGost2001GostR3411_94Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(Gost2001GostR3411_94)

/**
 * @brief GOST2001-GOSTR3411_94 signature transform klass.
 * @details The GOST2001-GOSTR3411_94 signature transform klass.
 * @return GOST2001-GOSTR3411_94 signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformGost2001GostR3411_94GetKlass(void) {
    return(&xmlSecOpenSSLGost2001GostR3411_94Klass);
}
#endif /* XMLSEC_NO_GOST */

#ifndef XMLSEC_NO_GOST2012

/* GOST R 34.10-2012 - GOST R 34.11-2012 256 bit signature transform: xmlSecOpenSSLGostR3410_2012GostR3411_2012_256Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(GostR3410_2012GostR3411_2012_256)

/**
 * @brief GOST R 34.10-2012 signature klass (256 bit).
 * @details The GOST R 34.10-2012 - GOST R 34.11-2012 256 bit signature transform klass.
 * @return GOST R 34.10-2012 - GOST R 34.11-2012 256 bit signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformGostR3410_2012GostR3411_2012_256GetKlass(void) {
    return(&xmlSecOpenSSLGostR3410_2012GostR3411_2012_256Klass);
}

/* GOST R 34.10-2012 - GOST R 34.11-2012 512 bit signature transform: xmlSecOpenSSLGostR3410_2012GostR3411_2012_512Klass */
XMLSEC_OPENSSL_EVP_SIGNATURE_KLASS(GostR3410_2012GostR3411_2012_512)

/**
 * @brief GOST R 34.10-2012 signature klass (512 bit).
 * @details The GOST R 34.10-2012 - GOST R 34.11-2012 512 bit signature transform klass.
 * @return GOST R 34.10-2012 - GOST R 34.11-2012 512 bit signature transform klass.
 */
xmlSecTransformId
xmlSecOpenSSLTransformGostR3410_2012GostR3411_2012_512GetKlass(void) {
    return(&xmlSecOpenSSLGostR3410_2012GostR3411_2012_512Klass);
}

#endif /* XMLSEC_NO_GOST2012 */

