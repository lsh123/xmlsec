/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (c) 2003 America Online, Inc.  All rights reserved.
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_nss_crypto
 * @brief AES/Camellia Key Wrap (RFC 3394) implementation for NSS.
 */
#include "globals.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <nss.h>
#include <pk11pub.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>
#include <xmlsec/errors.h>
#include <xmlsec/nss/crypto.h>
#include <xmlsec/private/transforms.h>

#include "../kw_helpers.h"
#include "../cast_helpers.h"
#include "../keysdata_helpers.h"

#if !defined(XMLSEC_NO_AES) || !defined(XMLSEC_NO_CAMELLIA)


/*
 * NSS (softoken) natively supports CKM_AES_KEY_WRAP, but this
 * implementation performs the RFC 3394 key wrap block by block through
 * the shared xmlSecKWRfc3394 helpers, the same way the other backends do;
 * see the note in xmlSecNssKWRfc3394CipherOp for why a new PKCS#11 context
 * is created for each block.
 *
 * Also see http://bugzilla.mozilla.org/show_bug.cgi?id=213795
 */
/******************************************************************************
 *
 * AES/Camellia KW implementation (RFC 3394)
 *
 *****************************************************************************/
static int        xmlSecNssKWRfc3394BlockEncrypt            (xmlSecTransformPtr transform,
                                                             const xmlSecByte * in,
                                                             xmlSecSize inSize,
                                                             xmlSecByte * out,
                                                             xmlSecSize outSize,
                                                             xmlSecSize * outWritten);
static int        xmlSecNssKWRfc3394BlockDecrypt            (xmlSecTransformPtr transform,
                                                             const xmlSecByte * in,
                                                             xmlSecSize inSize,
                                                             xmlSecByte * out,
                                                             xmlSecSize outSize,
                                                             xmlSecSize * outWritten);
static xmlSecKWRfc3394Klass xmlSecNssKWRfc3394Klass = {
    /* callbacks */
    xmlSecNssKWRfc3394BlockEncrypt,     /* xmlSecKWRfc3394BlockEncryptMethod       encrypt; */
    xmlSecNssKWRfc3394BlockDecrypt,     /* xmlSecKWRfc3394BlockDecryptMethod       decrypt; */

    /* for the future */
    NULL,                               /* void*                               reserved0; */
    NULL                                /* void*                               reserved1; */
};

/******************************************************************************
 *
 * AES/Camellia KW transforms context
 *
 *****************************************************************************/
typedef struct _xmlSecNssKWRfc3394Ctx   xmlSecNssKWRfc3394Ctx,
                                        *xmlSecNssKWRfc3394CtxPtr;

struct _xmlSecNssKWRfc3394Ctx {
    xmlSecTransformKWRfc3394Ctx parentCtx;
    PK11SymKey* symKey;
    CK_ATTRIBUTE_TYPE symKeyOp;
    CK_MECHANISM_TYPE cipherMech;
    SECItem* secParam;
    xmlSecByte scratchIn[XMLSEC_KW_RFC3394_BLOCK_SIZE];
};

static int              xmlSecNssKWRfc3394EnsureKey     (xmlSecNssKWRfc3394CtxPtr ctx,
                                                         CK_ATTRIBUTE_TYPE symKeyOp);
static int              xmlSecNssKWRfc3394CipherOp      (xmlSecNssKWRfc3394CtxPtr ctx,
                                                         const xmlSecByte * in,
                                                         xmlSecByte * out);


/******************************************************************************
 *
 * AES/Camellia KW transforms
 *
 *****************************************************************************/
XMLSEC_TRANSFORM_DECLARE(NssKWRfc3394, xmlSecNssKWRfc3394Ctx)
#define xmlSecNssKWRfc3394Size XMLSEC_TRANSFORM_SIZE(NssKWRfc3394)


static int              xmlSecNssKWRfc3394CheckId       (xmlSecTransformPtr transform);
static int              xmlSecNssKWRfc3394Initialize    (xmlSecTransformPtr transform);
static void             xmlSecNssKWRfc3394Finalize      (xmlSecTransformPtr transform);
static int              xmlSecNssKWRfc3394SetKeyReq     (xmlSecTransformPtr transform,
                                                         xmlSecKeyReqPtr keyReq);
static int              xmlSecNssKWRfc3394SetKey        (xmlSecTransformPtr transform,
                                                         xmlSecKeyPtr key);
static int              xmlSecNssKWRfc3394Execute       (xmlSecTransformPtr transform,
                                                         int last,
                                                         xmlSecTransformCtxPtr transformCtx);

/* Helper macro to define the RFC 3394 KW transform klass */
#define XMLSEC_NSS_KW_RFC3394_KLASS(name)                                                                              \
static xmlSecTransformKlass xmlSecNssKW ## name ## Klass = {                                                           \
    /* klass/object sizes */                                                                                           \
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */                                             \
    xmlSecNssKWRfc3394Size,                     /* xmlSecSize objSize */                                               \
    xmlSecNameKW ## name,                       /* const xmlChar* name; */                                             \
    xmlSecHrefKW ## name,                       /* const xmlChar* href; */                                             \
    xmlSecTransformUsageEncryptionMethod,       /* xmlSecTransformUsage usage; */                                      \
    xmlSecNssKWRfc3394Initialize,               /* xmlSecTransformInitializeMethod initialize; */                      \
    xmlSecNssKWRfc3394Finalize,                 /* xmlSecTransformFinalizeMethod finalize; */                          \
    NULL,                                       /* xmlSecTransformNodeReadMethod readNode; */                          \
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */                        \
    xmlSecNssKWRfc3394SetKeyReq,                /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */               \
    xmlSecNssKWRfc3394SetKey,                   /* xmlSecTransformSetKeyMethod setKey; */                              \
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */                              \
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */                    \
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */                            \
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */                              \
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */                            \
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */                              \
    xmlSecNssKWRfc3394Execute,                  /* xmlSecTransformExecuteMethod execute; */                            \
    NULL,                                       /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */                                                 \
    NULL,                                       /* void* reserved1; */                                                 \
};



static int
xmlSecNssKWRfc3394CheckId(xmlSecTransformPtr transform) {
#ifndef XMLSEC_NO_AES
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformKWAes128Id) ||
       xmlSecTransformCheckId(transform, xmlSecNssTransformKWAes192Id) ||
       xmlSecTransformCheckId(transform, xmlSecNssTransformKWAes256Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_AES */

#ifndef XMLSEC_NO_CAMELLIA
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformKWCamellia128Id) ||
       xmlSecTransformCheckId(transform, xmlSecNssTransformKWCamellia192Id) ||
       xmlSecTransformCheckId(transform, xmlSecNssTransformKWCamellia256Id)) {
        return(1);
    }
#endif /* XMLSEC_NO_CAMELLIA */

    return(0);
}

static int
xmlSecNssKWRfc3394Initialize(xmlSecTransformPtr transform) {
    xmlSecNssKWRfc3394CtxPtr ctx;
    xmlSecKeyDataId keyId = NULL;
    xmlSecSize keyExpectedSize = 0;
    int ret;

    xmlSecAssert2(xmlSecNssKWRfc3394CheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssKWRfc3394Size), -1);

    ctx = xmlSecNssKWRfc3394GetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    memset(ctx, 0, sizeof(xmlSecNssKWRfc3394Ctx));

#ifndef XMLSEC_NO_AES
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformKWAes128Id)) {
        keyId = xmlSecNssKeyDataAesId;
        ctx->cipherMech = CKM_AES_ECB;
        keyExpectedSize = XMLSEC_BINARY_KEY_BYTES_FOR_128_BITS;
    } else if(xmlSecTransformCheckId(transform, xmlSecNssTransformKWAes192Id)) {
        keyId = xmlSecNssKeyDataAesId;
        ctx->cipherMech = CKM_AES_ECB;
        keyExpectedSize = XMLSEC_BINARY_KEY_BYTES_FOR_192_BITS;
    } else if(xmlSecTransformCheckId(transform, xmlSecNssTransformKWAes256Id)) {
        keyId = xmlSecNssKeyDataAesId;
        ctx->cipherMech = CKM_AES_ECB;
        keyExpectedSize = XMLSEC_BINARY_KEY_BYTES_FOR_256_BITS;
    } else
#endif /* XMLSEC_NO_AES */

#ifndef XMLSEC_NO_CAMELLIA
    if(xmlSecTransformCheckId(transform, xmlSecNssTransformKWCamellia128Id)) {
        keyId = xmlSecNssKeyDataCamelliaId;
        ctx->cipherMech = CKM_CAMELLIA_ECB;
        keyExpectedSize = XMLSEC_BINARY_KEY_BYTES_FOR_128_BITS;
    } else if(xmlSecTransformCheckId(transform, xmlSecNssTransformKWCamellia192Id)) {
        keyId = xmlSecNssKeyDataCamelliaId;
        ctx->cipherMech = CKM_CAMELLIA_ECB;
        keyExpectedSize = XMLSEC_BINARY_KEY_BYTES_FOR_192_BITS;
    } else if(xmlSecTransformCheckId(transform, xmlSecNssTransformKWCamellia256Id)) {
        keyId = xmlSecNssKeyDataCamelliaId;
        ctx->cipherMech = CKM_CAMELLIA_ECB;
        keyExpectedSize = XMLSEC_BINARY_KEY_BYTES_FOR_256_BITS;
    } else
#endif /* XMLSEC_NO_CAMELLIA */

    {
        xmlSecInvalidTransformError(transform);
        return(-1);
    }

    xmlSecAssert2(keyExpectedSize > 0, -1);

    /* the cipher mechanism is fixed for the lifetime of the transform, so
       the mechanism parameter is created once and reused for every block
       operation; the parameter is empty (len == 0), so NSS does not retain
       a copy of it (an empty parameter maps to a static pk11_null_params
       inside the PKCS#11 context), and it is safe to free it in
       xmlSecNssKWRfc3394Finalize */
    ctx->secParam = PK11_ParamFromIV(ctx->cipherMech, NULL);
    if(ctx->secParam == NULL) {
        xmlSecNssError("PK11_ParamFromIV", NULL);
        xmlSecNssKWRfc3394Finalize(transform);
        return(-1);
    }

    ret = xmlSecTransformKWRfc3394Initialize(transform, &(ctx->parentCtx),
        &xmlSecNssKWRfc3394Klass, keyId,
        keyExpectedSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformKWRfc3394Initialize", xmlSecTransformGetName(transform));
        xmlSecNssKWRfc3394Finalize(transform);
        return(-1);
    }

    /* done */
    return(0);
}


static void
xmlSecNssKWRfc3394Finalize(xmlSecTransformPtr transform) {
    xmlSecNssKWRfc3394CtxPtr ctx;

    xmlSecAssert(xmlSecNssKWRfc3394CheckId(transform));
    xmlSecAssert(xmlSecTransformCheckSize(transform, xmlSecNssKWRfc3394Size));

    ctx = xmlSecNssKWRfc3394GetCtx(transform);
    xmlSecAssert(ctx != NULL);

    if(ctx->symKey != NULL) {
        PK11_FreeSymKey(ctx->symKey);
    }
    if(ctx->secParam != NULL) {
        SECITEM_FreeItem(ctx->secParam, PR_TRUE);
        ctx->secParam = NULL;
    }

    xmlSecTransformKWRfc3394Finalize(transform, &(ctx->parentCtx));
    xmlSecMemCleanse(ctx->scratchIn, sizeof(ctx->scratchIn));

    memset(ctx, 0, sizeof(xmlSecNssKWRfc3394Ctx));
}

static int
xmlSecNssKWRfc3394SetKeyReq(xmlSecTransformPtr transform, xmlSecKeyReqPtr keyReq) {
    xmlSecNssKWRfc3394CtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecNssKWRfc3394CheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssKWRfc3394Size), -1);

    ctx = xmlSecNssKWRfc3394GetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    ret = xmlSecTransformKWRfc3394SetKeyReq(transform, &(ctx->parentCtx), keyReq);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformKWRfc3394SetKeyReq", xmlSecTransformGetName(transform));
        return(-1);
    }
    return(0);
}

static int
xmlSecNssKWRfc3394SetKey(xmlSecTransformPtr transform, xmlSecKeyPtr key) {
    xmlSecNssKWRfc3394CtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecNssKWRfc3394CheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssKWRfc3394Size), -1);

    ctx = xmlSecNssKWRfc3394GetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    ret = xmlSecTransformKWRfc3394SetKey(transform, &(ctx->parentCtx), key);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformKWRfc3394SetKey", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* the cached symmetric key was created with the previous key material;
       release it so it is re-created with the new key on the next block operation */
    if(ctx->symKey != NULL) {
        PK11_FreeSymKey(ctx->symKey);
        ctx->symKey = NULL;
        ctx->symKeyOp = 0;
    }

    return(0);
}

static int
xmlSecNssKWRfc3394Execute(xmlSecTransformPtr transform, int last,
                          xmlSecTransformCtxPtr transformCtx XMLSEC_ATTRIBUTE_UNUSED) {
    xmlSecNssKWRfc3394CtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecNssKWRfc3394CheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssKWRfc3394Size), -1);
    XMLSEC_UNREFERENCED(transformCtx);

    ctx = xmlSecNssKWRfc3394GetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    ret = xmlSecTransformKWRfc3394Execute(transform, &(ctx->parentCtx), last);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformKWRfc3394Execute", xmlSecTransformGetName(transform));
        return(-1);
    }
    return(0);
}

static int
xmlSecNssKWRfc3394BlockEncrypt(xmlSecTransformPtr transform, const xmlSecByte * in, xmlSecSize inSize,
                               xmlSecByte * out, xmlSecSize outSize,
                               xmlSecSize * outWritten) {
    xmlSecNssKWRfc3394CtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecNssKWRfc3394CheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssKWRfc3394Size), -1);
    xmlSecAssert2(in != NULL, -1);
    xmlSecAssert2(inSize == XMLSEC_KW_RFC3394_BLOCK_SIZE, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2(outSize >= XMLSEC_KW_RFC3394_BLOCK_SIZE, -1);
    xmlSecAssert2(outWritten != NULL, -1);

    ctx = xmlSecNssKWRfc3394GetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->parentCtx.keyId != NULL, -1);

    /* create key if needed */
    ret = xmlSecNssKWRfc3394EnsureKey(ctx, CKA_ENCRYPT);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssKWRfc3394EnsureKey", NULL);
        return(-1);
    }
    xmlSecAssert2(ctx->symKey != NULL, -1);
    xmlSecAssert2(ctx->symKeyOp == CKA_ENCRYPT, -1);

    /* one block */
    ret = xmlSecNssKWRfc3394CipherOp(ctx, in, out);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssKWRfc3394CipherOp", NULL);
        return(-1);
    }
    (*outWritten) = XMLSEC_KW_RFC3394_BLOCK_SIZE;
    return(0);
}

static int
xmlSecNssKWRfc3394BlockDecrypt(xmlSecTransformPtr transform, const xmlSecByte * in, xmlSecSize inSize,
                               xmlSecByte * out, xmlSecSize outSize,
                               xmlSecSize * outWritten) {
    xmlSecNssKWRfc3394CtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecNssKWRfc3394CheckId(transform), -1);
    xmlSecAssert2(xmlSecTransformCheckSize(transform, xmlSecNssKWRfc3394Size), -1);
    xmlSecAssert2(in != NULL, -1);
    xmlSecAssert2(inSize == XMLSEC_KW_RFC3394_BLOCK_SIZE, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2(outSize >= XMLSEC_KW_RFC3394_BLOCK_SIZE, -1);
    xmlSecAssert2(outWritten != NULL, -1);

    ctx = xmlSecNssKWRfc3394GetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->parentCtx.keyId != NULL, -1);

    /* create key if needed */
    ret = xmlSecNssKWRfc3394EnsureKey(ctx, CKA_DECRYPT);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssKWRfc3394EnsureKey", NULL);
        return(-1);
    }
    xmlSecAssert2(ctx->symKey != NULL, -1);
    xmlSecAssert2(ctx->symKeyOp == CKA_DECRYPT, -1);

    /* one block */
    ret = xmlSecNssKWRfc3394CipherOp(ctx, in, out);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssKWRfc3394CipherOp", NULL);
        return(-1);
    }
    (*outWritten) = XMLSEC_KW_RFC3394_BLOCK_SIZE;
    return(0);
}

static int
xmlSecNssKWRfc3394EnsureKey(xmlSecNssKWRfc3394CtxPtr ctx, CK_ATTRIBUTE_TYPE symKeyOp) {
    xmlSecByte* keyData;
    xmlSecSize keySize;
    PK11SlotInfo* slot = NULL;
    SECItem  keyItem = { siBuffer, NULL, 0 };
    int res = -1;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->parentCtx.keyId != NULL, -1);

    /* the cached symmetric key has the operation (CKA_ENCRYPT/CKA_DECRYPT)
     * baked in at import time, so it can only be reused for the same
     * operation */
    if((ctx->symKey != NULL) && (ctx->symKeyOp == symKeyOp)) {
        return(0);
    }
    if(ctx->symKey != NULL) {
        PK11_FreeSymKey(ctx->symKey);
        ctx->symKey = NULL;
        ctx->symKeyOp = 0;
    }

    keyData = xmlSecBufferGetData(&(ctx->parentCtx.keyBuffer));
    keySize = xmlSecBufferGetSize(&(ctx->parentCtx.keyBuffer));
    xmlSecAssert2(keyData != NULL, -1);
    xmlSecAssert2(keySize > 0, -1);
    xmlSecAssert2(keySize == ctx->parentCtx.keyExpectedSize, -1);

    slot = PK11_GetBestSlot(ctx->cipherMech, NULL);
    if (slot == NULL) {
        xmlSecNssError("PK11_GetBestSlot", NULL);
        goto done;
    }

    keyItem.data = keyData;
    XMLSEC_SAFE_CAST_SIZE_TO_UINT(keySize, keyItem.len, goto done, NULL);

    ctx->symKey = PK11_ImportSymKey(slot, ctx->cipherMech, PK11_OriginUnwrap, symKeyOp, &keyItem, NULL);
    if (ctx->symKey == NULL) {
        xmlSecNssError("PK11_ImportSymKey", NULL);
        goto done;
    }
    ctx->symKeyOp = symKeyOp;

    /* success */
    res = 0;

done:
    if (slot) {
        PK11_FreeSlot(slot);
    }
    return(res);
}

/* encrypt/decrypt a block (XMLSEC_KW_RFC3394_BLOCK_SIZE); in and out may be
   the same buffer (in-place processing is staged through the scratch buffer
   in the transform context) */
static int
xmlSecNssKWRfc3394CipherOp(xmlSecNssKWRfc3394CtxPtr ctx, const xmlSecByte * in, xmlSecByte * out) {
    PK11Context*       ctxt = NULL;
    SECStatus          rv;
    int                outlen;
    xmlSecSize         outLen;
    int                ret = -1;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->symKey != NULL, -1);
    xmlSecAssert2(ctx->secParam != NULL, -1);
    xmlSecAssert2(in != NULL, -1);
    xmlSecAssert2(out != NULL, -1);

    /* note: the PKCS#11 context is created per block. This is not forced by
       the PK11 API: PK11_CipherOp is a multipart operation, so a context can
       be cached and reused across the block operations (24 for a 256-bit
       key) the way the OpenSSL backend caches its cipher context, but
       creating and finalizing a fresh context per block keeps this
       implementation self-contained; the tradeoff is that a wrap/unwrap is
       noticeably slower than the OpenSSL/gcrypt parallels */
    ctxt = PK11_CreateContextBySymKey(ctx->cipherMech, ctx->symKeyOp, ctx->symKey, ctx->secParam);
    if (ctxt == NULL) {
        xmlSecNssError("PK11_CreateContextBySymKey", NULL);
        goto done;
    }

    /* NSS does not promise in-place (in == out) processing, so stage the
       block through the scratch buffer in the transform context; the buffer
       is cleansed before this function returns on every path */
    memcpy(ctx->scratchIn, in, sizeof(ctx->scratchIn));
    outlen = 0;
    rv = PK11_CipherOp(ctxt, out, &outlen, sizeof(ctx->scratchIn), ctx->scratchIn, sizeof(ctx->scratchIn));
    if (rv != SECSuccess) {
        xmlSecNssError("PK11_CipherOp", NULL);
        goto done;
    }
    XMLSEC_SAFE_CAST_INT_TO_SIZE(outlen, outLen, goto done, NULL);

    /* the cipher call must write exactly one block */
    if (outLen != sizeof(ctx->scratchIn)) {
        xmlSecInternalError3("PK11_CipherOp", NULL,
            "outLen=" XMLSEC_SIZE_FMT ", expected " XMLSEC_SIZE_FMT,
            outLen, (xmlSecSize)sizeof(ctx->scratchIn));
        goto done;
    }

    rv = PK11_Finalize(ctxt);
    if (rv != SECSuccess) {
        xmlSecNssError("PK11_Finalize", NULL);
        goto done;
    }

    /* done - success! */
    ret = 0;

done:
    if (ctxt) {
        PK11_DestroyContext(ctxt, PR_TRUE);
    }

    xmlSecMemCleanse(ctx->scratchIn, sizeof(ctx->scratchIn));

    return (ret);
}

/******************************************************************************
 *
 * AES KW implementation
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_AES
XMLSEC_NSS_KW_RFC3394_KLASS(Aes128)

/**
 * @brief The AES-128 key wrapper transform klass.
 * @return AES-128 key wrapper transform klass.
 */
xmlSecTransformId
xmlSecNssTransformKWAes128GetKlass(void) {
    return(&xmlSecNssKWAes128Klass);
}

XMLSEC_NSS_KW_RFC3394_KLASS(Aes192)

/**
 * @brief The AES-192 key wrapper transform klass.
 * @return AES-192 key wrapper transform klass.
 */
xmlSecTransformId
xmlSecNssTransformKWAes192GetKlass(void) {
    return(&xmlSecNssKWAes192Klass);
}

XMLSEC_NSS_KW_RFC3394_KLASS(Aes256)

/**
 * @brief The AES-256 key wrapper transform klass.
 * @return AES-256 key wrapper transform klass.
 */
xmlSecTransformId
xmlSecNssTransformKWAes256GetKlass(void) {
    return(&xmlSecNssKWAes256Klass);
}

#endif /* XMLSEC_NO_AES */

/******************************************************************************
 *
 * Camellia KW implementation
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_CAMELLIA
XMLSEC_NSS_KW_RFC3394_KLASS(Camellia128)

/**
 * @brief The Camellia-128 key wrapper transform klass.
 * @return Camellia-128 key wrapper transform klass.
 */
xmlSecTransformId
xmlSecNssTransformKWCamellia128GetKlass(void) {
    return(&xmlSecNssKWCamellia128Klass);
}

XMLSEC_NSS_KW_RFC3394_KLASS(Camellia192)

/**
 * @brief The Camellia-192 key wrapper transform klass.
 * @return Camellia-192 key wrapper transform klass.
 */
xmlSecTransformId
xmlSecNssTransformKWCamellia192GetKlass(void) {
    return(&xmlSecNssKWCamellia192Klass);
}

XMLSEC_NSS_KW_RFC3394_KLASS(Camellia256)

/**
 * @brief The Camellia-256 key wrapper transform klass.
 * @return Camellia-256 key wrapper transform klass.
 */
xmlSecTransformId
xmlSecNssTransformKWCamellia256GetKlass(void) {
    return(&xmlSecNssKWCamellia256Klass);
}
#endif /* XMLSEC_NO_CAMELLIA */

#else /* !defined(XMLSEC_NO_AES) || !defined(XMLSEC_NO_CAMELLIA) */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* !defined(XMLSEC_NO_AES) || !defined(XMLSEC_NO_CAMELLIA) */
