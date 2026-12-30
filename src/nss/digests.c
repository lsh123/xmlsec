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
 * @brief Digests transforms implementation for NSS.
 */
#include "globals.h"

#include <string.h>

#include <nspr.h>
#include <nss.h>
#include <secoid.h>
#include <pk11pub.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/buffer.h>
#include <xmlsec/keys.h>
#include <xmlsec/errors.h>
#include <xmlsec/nss/app.h>
#include <xmlsec/nss/crypto.h>
#include <xmlsec/private/transforms.h>

#include "../cast_helpers.h"
#include "private.h"

/******************************************************************************
 *
 * Internal NSS Digest CTX
 *
 *****************************************************************************/
typedef struct _xmlSecNssDigestCtx              xmlSecNssDigestCtx, *xmlSecNssDigestCtxPtr;
struct _xmlSecNssDigestCtx {
    PK11Context*        digestCtx;
    xmlSecByte          dgst[XMLSEC_NSS_MAX_DIGEST_SIZE];
    xmlSecSize          dgstSize;       /* dgst size in bytes */
};

/******************************************************************************
 *
 * Digest transforms
 *
 * xmlSecTransform + xmlSecNssDigestCtx
 *
 *****************************************************************************/
XMLSEC_TRANSFORM_DECLARE(NssDigest, xmlSecNssDigestCtx)
#define xmlSecNssDigestSize XMLSEC_TRANSFORM_SIZE(NssDigest)

static int      xmlSecNssDigestCheckId                  (xmlSecTransformPtr transform);
static int      xmlSecNssDigestInitialize               (xmlSecTransformPtr transform);
static void     xmlSecNssDigestFinalize                 (xmlSecTransformPtr transform);
static int      xmlSecNssDigestVerify                   (xmlSecTransformPtr transform,
                                                         const xmlSecByte* data,
                                                         xmlSecSize dataSize,
                                                         xmlSecTransformCtxPtr transformCtx);
static int      xmlSecNssDigestExecute                  (xmlSecTransformPtr transform,
                                                         int last,
                                                         xmlSecTransformCtxPtr transformCtx);

/* Helper macros to define the transform klass */
#define XMLSEC_NSS_DIGEST_KLASS_EX(name, readNode)                                                                 \
static xmlSecTransformKlass xmlSecNss ## name ## Klass = {                                                         \
    /* klass/object sizes */                                                                                       \
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */                                         \
    xmlSecNssDigestSize,                        /* xmlSecSize objSize */                                           \
    /* data */                                                                                                     \
    xmlSecName ## name,                         /* const xmlChar* name; */                                         \
    xmlSecHref ## name,                         /* const xmlChar* href; */                                         \
    xmlSecTransformUsageDigestMethod,           /* xmlSecTransformUsage usage; */                                  \
    /* methods */                                                                                                  \
    xmlSecNssDigestInitialize,                  /* xmlSecTransformInitializeMethod initialize; */                  \
    xmlSecNssDigestFinalize,                    /* xmlSecTransformFinalizeMethod finalize; */                      \
    readNode,                                   /* xmlSecTransformNodeReadMethod readNode; */                      \
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */                    \
    NULL,                                       /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */           \
    NULL,                                       /* xmlSecTransformSetKeyMethod setKey; */                          \
    xmlSecNssDigestVerify,                      /* xmlSecTransformVerifyMethod verify; */                          \
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */                \
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */                        \
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */                          \
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */                        \
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */                          \
    xmlSecNssDigestExecute,                     /* xmlSecTransformExecuteMethod execute; */                        \
    NULL,                                       /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */                                             \
    NULL,                                       /* void* reserved1; */                                             \
};

#define XMLSEC_NSS_DIGEST_KLASS(name)                                                                   \
    XMLSEC_NSS_DIGEST_KLASS_EX(name, NULL)

/* Maps the digest href to the NSS OID tag without consulting the NSS
 * algorithm policy; see xmlSecNssGetDigestFromHref. */
static SECOidTag
xmlSecNssGetDigestFromHrefInternal(const xmlChar* href) {
    if(href == NULL) {
#ifndef XMLSEC_NO_SHA256
        return(SEC_OID_SHA256);
#else  /* XMLSEC_NO_SHA256 */
        xmlSecOtherError(XMLSEC_ERRORS_R_DISABLED, NULL,
            "no digest algorithm is specified and the default SHA256 digest is disabled");
        return(SEC_OID_UNKNOWN);
#endif /* XMLSEC_NO_SHA256 */
    } else

#ifndef XMLSEC_NO_SHA1
    if(xmlStrcmp(href, xmlSecHrefSha1) == 0) {
        return(SEC_OID_SHA1);
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA224
    if(xmlStrcmp(href, xmlSecHrefSha224) == 0) {
        return(SEC_OID_SHA224);
    } else
#endif /* XMLSEC_NO_SHA224 */

#ifndef XMLSEC_NO_SHA256
    if(xmlStrcmp(href, xmlSecHrefSha256) == 0) {
        return(SEC_OID_SHA256);
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(xmlStrcmp(href, xmlSecHrefSha384) == 0) {
        return(SEC_OID_SHA384);
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(xmlStrcmp(href, xmlSecHrefSha512) == 0) {
        return(SEC_OID_SHA512);
    } else
#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA3
    if(xmlStrcmp(href, xmlSecHrefSha3_224) == 0) {
        return(SEC_OID_SHA3_224);
    } else if(xmlStrcmp(href, xmlSecHrefSha3_256) == 0) {
        return(SEC_OID_SHA3_256);
    } else if(xmlStrcmp(href, xmlSecHrefSha3_384) == 0) {
        return(SEC_OID_SHA3_384);
    } else if(xmlStrcmp(href, xmlSecHrefSha3_512) == 0) {
        return(SEC_OID_SHA3_512);
    } else
#endif /* XMLSEC_NO_SHA3 */

    {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_ALGORITHM, NULL,
            "href=%s", xmlSecErrorsSafeString(href));
        return(SEC_OID_UNKNOWN);
    }
}

/**
 * @brief Gets the NSS OID tag for the given digest href.
 * @param href the digest href, or NULL to use the default digest (SHA-256).
 * @return the SECOidTag corresponding to @p href, or SEC_OID_UNKNOWN if the
 * href is not recognized or the corresponding digest algorithm is disabled.
 */
SECOidTag
xmlSecNssGetDigestFromHref(const xmlChar* href) {
    SECOidTag digestAlg;

    digestAlg = xmlSecNssGetDigestFromHrefInternal(href);
    if((digestAlg != SEC_OID_UNKNOWN) && !xmlSecNssCryptoCheckAlgorithm(digestAlg)) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_DISABLED, NULL,
            "digest algorithm is disabled by NSS policy; href=%s",
            xmlSecErrorsSafeString(href));
        return(SEC_OID_UNKNOWN);
    }

    return(digestAlg);
}

/* The NSS digest algorithm constants for the supported digest transforms
 * (see xmlSecNssGetDigest). */
#ifndef XMLSEC_NO_SHA1
static const xmlSecNssDigestAlgorithms xmlSecNssDigestAlgorithmsSha1 = {
    SEC_OID_SHA1, CKM_SHA_1, CKG_MGF1_SHA1
};
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA224
static const xmlSecNssDigestAlgorithms xmlSecNssDigestAlgorithmsSha224 = {
    SEC_OID_SHA224, CKM_SHA224, CKG_MGF1_SHA224
};
#endif /* XMLSEC_NO_SHA224 */

#ifndef XMLSEC_NO_SHA256
static const xmlSecNssDigestAlgorithms xmlSecNssDigestAlgorithmsSha256 = {
    SEC_OID_SHA256, CKM_SHA256, CKG_MGF1_SHA256
};
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
static const xmlSecNssDigestAlgorithms xmlSecNssDigestAlgorithmsSha384 = {
    SEC_OID_SHA384, CKM_SHA384, CKG_MGF1_SHA384
};
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
static const xmlSecNssDigestAlgorithms xmlSecNssDigestAlgorithmsSha512 = {
    SEC_OID_SHA512, CKM_SHA512, CKG_MGF1_SHA512
};
#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA3
static const xmlSecNssDigestAlgorithms xmlSecNssDigestAlgorithmsSha3_224 = {
    SEC_OID_SHA3_224, CKM_SHA3_224, CKG_MGF1_SHA3_224
};
static const xmlSecNssDigestAlgorithms xmlSecNssDigestAlgorithmsSha3_256 = {
    SEC_OID_SHA3_256, CKM_SHA3_256, CKG_MGF1_SHA3_256
};
static const xmlSecNssDigestAlgorithms xmlSecNssDigestAlgorithmsSha3_384 = {
    SEC_OID_SHA3_384, CKM_SHA3_384, CKG_MGF1_SHA3_384
};
static const xmlSecNssDigestAlgorithms xmlSecNssDigestAlgorithmsSha3_512 = {
    SEC_OID_SHA3_512, CKM_SHA3_512, CKG_MGF1_SHA3_512
};
#endif /* XMLSEC_NO_SHA3 */

/**
 * @brief Returns the NSS digest algorithm constants corresponding to the
 * specified transform id.
 * @details Returns the digest algorithm constants for the supported digest
 * transform ids: the OID tag used by the digest transforms (the same mapping
 * that the digest transform initialize method uses), the PKCS#11 mechanism
 * constant for the RSA-OAEP hash algorithm and the PKCS#11 MGF1 type
 * constant for the RSA-OAEP MGF1 digest. Unlike xmlSecNssGetDigestFromHref,
 * this function does not consult the NSS algorithm policy.
 * @param id the transform id.
 *
 * @return the pointer to the digest algorithm constants or NULL if @p id is
 * not a supported digest transform id.
 */
const xmlSecNssDigestAlgorithms*
xmlSecNssGetDigest(xmlSecTransformId id) {
    xmlSecAssert2(id != NULL, NULL);

#ifndef XMLSEC_NO_SHA1
    if(id == xmlSecNssTransformSha1Id) {
        return(&xmlSecNssDigestAlgorithmsSha1);
    } else
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA224
    if(id == xmlSecNssTransformSha224Id) {
        return(&xmlSecNssDigestAlgorithmsSha224);
    } else
#endif /* XMLSEC_NO_SHA224 */

#ifndef XMLSEC_NO_SHA256
    if(id == xmlSecNssTransformSha256Id) {
        return(&xmlSecNssDigestAlgorithmsSha256);
    } else
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(id == xmlSecNssTransformSha384Id) {
        return(&xmlSecNssDigestAlgorithmsSha384);
    } else
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(id == xmlSecNssTransformSha512Id) {
        return(&xmlSecNssDigestAlgorithmsSha512);
    } else
#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA3
    if(id == xmlSecNssTransformSha3_224Id) {
        return(&xmlSecNssDigestAlgorithmsSha3_224);
    } else if(id == xmlSecNssTransformSha3_256Id) {
        return(&xmlSecNssDigestAlgorithmsSha3_256);
    } else if(id == xmlSecNssTransformSha3_384Id) {
        return(&xmlSecNssDigestAlgorithmsSha3_384);
    } else if(id == xmlSecNssTransformSha3_512Id) {
        return(&xmlSecNssDigestAlgorithmsSha3_512);
    } else
#endif /* XMLSEC_NO_SHA3 */

    {
        return(NULL);
    }
}

static int
xmlSecNssDigestCheckId(xmlSecTransformPtr transform) {

#ifndef XMLSEC_NO_SHA1
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformSha1Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA224
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformSha224Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA224 */

#ifndef XMLSEC_NO_SHA256
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformSha256Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformSha384Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformSha512Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA3
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformSha3_224Id)) {
        return(1);
    }
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformSha3_256Id)) {
        return(1);
    }
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformSha3_384Id)) {
        return(1);
    }
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformSha3_512Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_SHA3 */

    /* the transform is only referenced by the per-algorithm checks above; keep
     * the parameter "used" when every digest algorithm is disabled */
    XMLSEC_UNREFERENCED(transform);
    return(0);
}

static int
xmlSecNssDigestInitialize(xmlSecTransformPtr transform) {
    xmlSecNssDigestCtxPtr ctx;
    const xmlSecNssDigestAlgorithms* digest;

    xmlSecAssert2(xmlSecNssDigestCheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssDigestSize), -1);

    ctx = xmlSecNssDigestGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    /* initialize context */
    memset(ctx, 0, sizeof(xmlSecNssDigestCtx));

    digest = xmlSecNssGetDigest(transform->id);
    if(digest == NULL) {
        xmlSecInvalidTransformError(transform);
        return(-1);
    }

    ctx->digestCtx = PK11_CreateDigestContext(digest->digestTag);
    if(ctx->digestCtx == NULL) {
        xmlSecNssError("PK11_CreateDigestContext", xmlSecTransformGetName(transform));
        return(-1);
    }

    return(0);
}

static void
xmlSecNssDigestFinalize(xmlSecTransformPtr transform) {
    xmlSecNssDigestCtxPtr ctx;

    xmlSecAssert(xmlSecNssDigestCheckId(transform));
    xmlSecAssert(xmlSecTransformCheckSize(transform, xmlSecNssDigestSize));

    ctx = xmlSecNssDigestGetCtx(transform);
    xmlSecAssert(ctx != NULL);

    if(ctx->digestCtx != NULL) {
        PK11_DestroyContext(ctx->digestCtx, PR_TRUE);
    }
    xmlSecMemCleanse(ctx, sizeof(xmlSecNssDigestCtx));
}

static int
xmlSecNssDigestVerify(xmlSecTransformPtr transform,
                        const xmlSecByte* data, xmlSecSize dataSize,
                        xmlSecTransformCtxPtr transformCtx) {
    xmlSecNssDigestCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecNssDigestCheckId(transform), -1);
    xmlSecAssert2(transform->operation == xmlSecTransformOperationVerify, -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssDigestSize), -1);
    xmlSecAssert2(transform->status == xmlSecTransformStatusFinished, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecNssDigestGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->dgstSize > 0, -1);

    if(dataSize != ctx->dgstSize) {
        xmlSecInvalidSizeDataError2("dataSize", dataSize,
                "dgstSize", ctx->dgstSize, "dataSize == dgstSize",
                xmlSecTransformGetName(transform));
        transform->status = xmlSecTransformStatusFail;
        return(0);
    }

    ret = xmlSecMemEqual(ctx->dgst, data, dataSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMemEqual", xmlSecTransformGetName(transform));
        return(-1);
    }
    if(ret == 0) {
        xmlSecInvalidDataError("data and digest do not match",
                xmlSecTransformGetName(transform));
        transform->status = xmlSecTransformStatusFail;
        return(0);
    }

    transform->status = xmlSecTransformStatusOk;
    return(0);
}

static int
xmlSecNssDigestExecute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr transformCtx) {
    xmlSecNssDigestCtxPtr ctx;
    xmlSecBufferPtr in, out;
    SECStatus rv;
    int ret;

    xmlSecAssert2(xmlSecNssDigestCheckId(transform), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationSign) || (transform->operation == xmlSecTransformOperationVerify), -1);
    xmlSecAssert2(transformCtx != NULL, -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssDigestSize), -1);

    ctx = xmlSecNssDigestGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->digestCtx != NULL, -1);

    in = &(transform->inBuf);
    out = &(transform->outBuf);

    if(transform->status == xmlSecTransformStatusNone) {
        rv = PK11_DigestBegin(ctx->digestCtx);
        if(rv != SECSuccess) {
            xmlSecNssError("PK11_DigestBegin", xmlSecTransformGetName(transform));
            return(-1);
        }
        transform->status = xmlSecTransformStatusWorking;
    }

    if(transform->status == xmlSecTransformStatusWorking) {
        xmlSecSize inSize;

        inSize = xmlSecBufferGetSize(in);
        if(inSize > 0) {
            unsigned int inLen;

            XMLSEC_SAFE_CAST_SIZE_TO_UINT(inSize, inLen, return(-1), xmlSecTransformGetName(transform));
            rv = PK11_DigestOp(ctx->digestCtx, xmlSecBufferGetData(in), inLen);
            if(rv != SECSuccess) {
                xmlSecNssError("PK11_DigestOp", xmlSecTransformGetName(transform));
                return(-1);
            }

            ret = xmlSecBufferRemoveHead(in, inLen);
            if(ret < 0) {
                xmlSecInternalError2("xmlSecBufferRemoveHead",
                                     xmlSecTransformGetName(transform),
                                     "size=%u", inLen);
                return(-1);
            }
        }
        if(last) {
            unsigned int dgstSize;

            rv = PK11_DigestFinal(ctx->digestCtx, ctx->dgst, &dgstSize, sizeof(ctx->dgst));
            if(rv != SECSuccess) {
                xmlSecNssError("PK11_DigestFinal", xmlSecTransformGetName(transform));
                return(-1);
            }
            xmlSecAssert2(dgstSize > 0, -1);
            /* the dgst buffer is XMLSEC_NSS_MAX_DIGEST_SIZE bytes, which is
             * larger than the output of any NSS digest, so it cannot be
             * overflowed; keep the invariant explicit */
            xmlSecAssert2(dgstSize <= sizeof(ctx->dgst), -1);
            ctx->dgstSize = dgstSize;

            if(transform->operation == xmlSecTransformOperationSign) {
                ret = xmlSecBufferAppend(out, ctx->dgst, ctx->dgstSize);
                if(ret < 0) {
                    xmlSecInternalError2("xmlSecBufferAppend", xmlSecTransformGetName(transform),
                        "size=" XMLSEC_SIZE_FMT, ctx->dgstSize);
                    return(-1);
                }
            }
            transform->status = xmlSecTransformStatusFinished;
        }
    } else if(transform->status == xmlSecTransformStatusFinished) {
        /* the only way we can get here is if there is no input */
        xmlSecAssert2(xmlSecBufferGetSize(in) == 0, -1);
    } else {
        xmlSecInvalidTransformStatusError(transform);
        return(-1);
    }

    return(0);
}

#ifndef XMLSEC_NO_SHA1
/******************************************************************************
 *
 * SHA1 Digest transforms
 *
 *****************************************************************************/
XMLSEC_NSS_DIGEST_KLASS(Sha1)

/**
 * @brief SHA-1 digest transform klass.
 * @return pointer to SHA-1 digest transform klass.
 */
xmlSecTransformId
xmlSecNssTransformSha1GetKlass(void) {
    return(&xmlSecNssSha1Klass);
}
#endif /* XMLSEC_NO_SHA1 */

#ifndef XMLSEC_NO_SHA224
/******************************************************************************
 *
 * SHA-224 digest transforms
 *
 *****************************************************************************/
XMLSEC_NSS_DIGEST_KLASS(Sha224)

/**
 * @brief SHA-224 digest transform klass.
 * @return pointer to SHA-224 digest transform klass.
 */
xmlSecTransformId
xmlSecNssTransformSha224GetKlass(void) {
    return(&xmlSecNssSha224Klass);
}
#endif /* XMLSEC_NO_SHA224 */

#ifndef XMLSEC_NO_SHA256
/******************************************************************************
 *
 * SHA-256 digest transforms
 *
 *****************************************************************************/
XMLSEC_NSS_DIGEST_KLASS(Sha256)

/**
 * @brief SHA-256 digest transform klass.
 * @return pointer to SHA-256 digest transform klass.
 */
xmlSecTransformId
xmlSecNssTransformSha256GetKlass(void) {
    return(&xmlSecNssSha256Klass);
}
#endif /* XMLSEC_NO_SHA256 */

#ifndef XMLSEC_NO_SHA384
/******************************************************************************
 *
 * SHA-384 digest transforms
 *
 *****************************************************************************/
XMLSEC_NSS_DIGEST_KLASS(Sha384)

/**
 * @brief SHA-384 digest transform klass.
 * @return pointer to SHA-384 digest transform klass.
 */
xmlSecTransformId
xmlSecNssTransformSha384GetKlass(void) {
    return(&xmlSecNssSha384Klass);
}
#endif /* XMLSEC_NO_SHA384 */

#ifndef XMLSEC_NO_SHA512
/******************************************************************************
 *
 * SHA-512 digest transforms
 *
 *****************************************************************************/
XMLSEC_NSS_DIGEST_KLASS(Sha512)

/**
 * @brief SHA-512 digest transform klass.
 * @return pointer to SHA-512 digest transform klass.
 */
xmlSecTransformId
xmlSecNssTransformSha512GetKlass(void) {
    return(&xmlSecNssSha512Klass);
}
#endif /* XMLSEC_NO_SHA512 */

#ifndef XMLSEC_NO_SHA3
/******************************************************************************
 *
 * SHA3 digest transforms
 *
 *****************************************************************************/
XMLSEC_NSS_DIGEST_KLASS(Sha3_224)

/**
 * @brief SHA3-224 digest transform klass.
 * @return pointer to SHA3-224 digest transform klass.
 */
xmlSecTransformId
xmlSecNssTransformSha3_224GetKlass(void) {
    return(&xmlSecNssSha3_224Klass);
}

XMLSEC_NSS_DIGEST_KLASS(Sha3_256)

/**
 * @brief SHA3-256 digest transform klass.
 * @return pointer to SHA3-256 digest transform klass.
 */
xmlSecTransformId
xmlSecNssTransformSha3_256GetKlass(void) {
    return(&xmlSecNssSha3_256Klass);
}

XMLSEC_NSS_DIGEST_KLASS(Sha3_384)

/**
 * @brief SHA3-384 digest transform klass.
 * @return pointer to SHA3-384 digest transform klass.
 */
xmlSecTransformId
xmlSecNssTransformSha3_384GetKlass(void) {
    return(&xmlSecNssSha3_384Klass);
}

XMLSEC_NSS_DIGEST_KLASS(Sha3_512)

/**
 * @brief SHA3-512 digest transform klass.
 * @return pointer to SHA3-512 digest transform klass.
 */
xmlSecTransformId
xmlSecNssTransformSha3_512GetKlass(void) {
    return(&xmlSecNssSha3_512Klass);
}
#endif /* XMLSEC_NO_SHA3 */
