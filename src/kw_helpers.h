/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief Internal helper functions for AES/DES/Camellia key wrap implementations.
 */
#ifndef XMLSEC_KW_HELPERS_H
#define XMLSEC_KW_HELPERS_H

#ifndef XMLSEC_PRIVATE
#error "kw_helpers.h file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries"
#endif /* XMLSEC_PRIVATE */

#include <xmlsec/exports.h>
#include <xmlsec/transforms.h>
#include "keysdata_helpers.h"

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

#ifndef XMLSEC_NO_DES
/******************************************************************************
 *
 * KW DES
 *
 *****************************************************************************/
#define XMLSEC_KW_DES3_KEY_LENGTH                   ((xmlSecSize)24)
#define XMLSEC_KW_DES3_IV_LENGTH                    ((xmlSecSize)8)
#define XMLSEC_KW_DES3_BLOCK_LENGTH                 ((xmlSecSize)8)
#define XMLSEC_KW_DES3_SHA_DIGEST_LENGTH            ((xmlSecSize)20)

/* Check if the length of the cipher text is reasonable given the key type,
 * per the W3C XML Encryption Core specification
 * (https://www.w3.org/TR/2002/REC-xmlenc-core-20021210/): it must be 40 bytes
 * for a 168 bit key and either 32, 40, or 48 bytes for a 128, 192, or 256 bit key.
 */

/* the unwrapped key is at least 16 bytes (a 128-bit key), so the size of the
 * wrapped data (the KW DES3 transform input / wrap output) must be at least
 * the key plus the 8-byte IV and the 8-byte key checksum (CKS) */
#define XMLSEC_KW_DES3_MIN_OUTPUT_SIZE              ((xmlSecSize)(16 + XMLSEC_KW_DES3_IV_LENGTH + XMLSEC_KW_DES3_BLOCK_LENGTH))

/* the unwrapped key is at most 32 bytes (a 256-bit key), so the size of the
 * wrapped data (the KW DES3 transform input / wrap output) must be at most
 * the key plus the 8-byte IV and the 8-byte key checksum (CKS) */
#define XMLSEC_KW_DES3_MAX_OUTPUT_SIZE              ((xmlSecSize)(32 + XMLSEC_KW_DES3_IV_LENGTH + XMLSEC_KW_DES3_BLOCK_LENGTH))


typedef int  (*xmlSecKWDes3Sha1Method)              (xmlSecTransformPtr transform,
                                                     const xmlSecByte * in,
                                                     xmlSecSize inSize,
                                                     xmlSecByte * out,
                                                     xmlSecSize outSize,
                                                     xmlSecSize * outWritten);
typedef int  (*xmlSecKWDes3GenerateRandomMethod)    (xmlSecTransformPtr transform,
                                                     xmlSecByte * out,
                                                     xmlSecSize outSize,
                                                     xmlSecSize * outWritten);
typedef int  (*xmlSecKWDes3BlockEncryptMethod)      (xmlSecTransformPtr transform,
                                                     const xmlSecByte * iv,
                                                     xmlSecSize ivSize,
                                                     const xmlSecByte * in,
                                                     xmlSecSize inSize,
                                                     xmlSecByte * out,
                                                     xmlSecSize outSize,
                                                     xmlSecSize * outWritten);
typedef int  (*xmlSecKWDes3BlockDecryptMethod)      (xmlSecTransformPtr transform,
                                                     const xmlSecByte * iv,
                                                     xmlSecSize ivSize,
                                                     const xmlSecByte * in,
                                                     xmlSecSize inSize,
                                                     xmlSecByte * out,
                                                     xmlSecSize outSize,
                                                     xmlSecSize * outWritten);


struct _xmlSecKWDes3Klass {
    /* callbacks */
    xmlSecKWDes3GenerateRandomMethod    generateRandom;
    xmlSecKWDes3Sha1Method              sha1;
    xmlSecKWDes3BlockEncryptMethod      encrypt;
    xmlSecKWDes3BlockDecryptMethod      decrypt;

    /* for the future */
    void*                               reserved0;
    void*                               reserved1;
};
typedef const struct _xmlSecKWDes3Klass              xmlSecKWDes3Klass,
                                                    *xmlSecKWDes3Id;

#define xmlSecKWDes3CheckId(id) \
    ( \
     ((id) != NULL) && \
     ((id)->generateRandom != NULL) && \
     ((id)->sha1 != NULL) && \
     ((id)->encrypt != NULL) && \
     ((id)->decrypt != NULL) \
    )


/******************************************************************************
 *
 * Triple DES Key Wrap transform
 *
 *****************************************************************************/

typedef struct _xmlSecTransformKWDes3Ctx     xmlSecTransformKWDes3Ctx,
                                            *xmlSecTransformKWDes3CtxPtr;
struct _xmlSecTransformKWDes3Ctx {
    xmlSecKWDes3Id      kwDes3Id;
    xmlSecKeyDataId     keyId;
    xmlSecBuffer        keyBuffer;
};

XMLSEC_EXPORT int      xmlSecTransformKWDes3Initialize          (xmlSecTransformPtr transform,
                                                                 xmlSecTransformKWDes3CtxPtr ctx,
                                                                 xmlSecKWDes3Id kwDes3Id,
                                                                 xmlSecKeyDataId keyId);
XMLSEC_EXPORT void     xmlSecTransformKWDes3Finalize            (xmlSecTransformPtr transform,
                                                                 xmlSecTransformKWDes3CtxPtr ctx);
XMLSEC_EXPORT int      xmlSecTransformKWDes3SetKeyReq           (xmlSecTransformPtr transform,
                                                                 xmlSecTransformKWDes3CtxPtr ctx,
                                                                 xmlSecKeyReqPtr keyReq);
XMLSEC_EXPORT int      xmlSecTransformKWDes3SetKey              (xmlSecTransformPtr transform,
                                                                 xmlSecTransformKWDes3CtxPtr ctx,
                                                                 xmlSecKeyPtr key);
XMLSEC_EXPORT int      xmlSecTransformKWDes3Execute             (xmlSecTransformPtr transform,
                                                                 xmlSecTransformKWDes3CtxPtr ctx,
                                                                 int last);
#endif /* XMLSEC_NO_DES */

#if !defined(XMLSEC_NO_AES) || !defined(XMLSEC_NO_CAMELLIA)
/******************************************************************************
 *
 * KW RFC 3394 (AES and Camellia)
 *
 *****************************************************************************/
/* RFC 3394 processes the wrapped key as a sequence of 64-bit (8 byte) data
 * blocks; note that XMLSEC_KW_RFC3394_BLOCK_SIZE below is the full AES block
 * (the 128-bit register passed to the encrypt/decrypt callbacks), not the
 * RFC 3394 data block size */
#define XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE               ((xmlSecSize)8)
#define XMLSEC_KW_RFC3394_MAGIC_BLOCK_SIZE              XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE
#define XMLSEC_KW_RFC3394_BLOCK_SIZE                    ((xmlSecSize)16)

typedef int  (*xmlSecKWRfc3394BlockEncryptMethod)       (xmlSecTransformPtr transform,
                                                         const xmlSecByte * in,
                                                         xmlSecSize inSize,
                                                         xmlSecByte * out,
                                                         xmlSecSize outSize,
                                                         xmlSecSize * outWritten);
typedef int  (*xmlSecKWRfc3394BlockDecryptMethod)       (xmlSecTransformPtr transform,
                                                         const xmlSecByte * in,
                                                         xmlSecSize inSize,
                                                         xmlSecByte * out,
                                                         xmlSecSize outSize,
                                                         xmlSecSize * outWritten);


struct _xmlSecKWRfc3394Klass {
    /* callbacks */
    xmlSecKWRfc3394BlockEncryptMethod       encrypt;
    xmlSecKWRfc3394BlockDecryptMethod       decrypt;

    /* for the future */
    void*                               reserved0;
    void*                               reserved1;
};
typedef const struct _xmlSecKWRfc3394Klass          xmlSecKWRfc3394Klass,
                                                    *xmlSecKWRfc3394Id;

#define xmlSecKWRfc3394CheckId(id) \
    ( \
     ((id) != NULL) && \
     ((id)->encrypt != NULL) && \
     ((id)->decrypt != NULL) \
    )


/******************************************************************************
 *
 * RFC 3394 KW transforms context (AES and Camellia)
 *
 *****************************************************************************/
typedef struct _xmlSecTransformKWRfc3394Ctx xmlSecTransformKWRfc3394Ctx,
                                           *xmlSecTransformKWRfc3394CtxPtr;
struct _xmlSecTransformKWRfc3394Ctx {
    xmlSecKWRfc3394Id   kwRfc3394Id;
    xmlSecKeyDataId     keyId;
    xmlSecBuffer        keyBuffer;
    xmlSecSize          keyExpectedSize;
};


XMLSEC_EXPORT int       xmlSecTransformKWRfc3394Initialize  (xmlSecTransformPtr transform,
                                                             xmlSecTransformKWRfc3394CtxPtr ctx,
                                                             xmlSecKWRfc3394Id kwRfc3394Id,
                                                             xmlSecKeyDataId keyId,
                                                             xmlSecSize keyExpectedSize);
XMLSEC_EXPORT void      xmlSecTransformKWRfc3394Finalize    (xmlSecTransformPtr transform,
                                                             xmlSecTransformKWRfc3394CtxPtr ctx);
XMLSEC_EXPORT int       xmlSecTransformKWRfc3394SetKeyReq   (xmlSecTransformPtr transform,
                                                             xmlSecTransformKWRfc3394CtxPtr ctx,
                                                             xmlSecKeyReqPtr keyReq);
XMLSEC_EXPORT int       xmlSecTransformKWRfc3394SetKey      (xmlSecTransformPtr transform,
                                                             xmlSecTransformKWRfc3394CtxPtr ctx,
                                                             xmlSecKeyPtr key);
XMLSEC_EXPORT int       xmlSecTransformKWRfc3394Execute     (xmlSecTransformPtr transform,
                                                             xmlSecTransformKWRfc3394CtxPtr ctx,
                                                             int last);

#endif /* !XMLSEC_NO_AES || !XMLSEC_NO_CAMELLIA */


#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_KW_HELPERS_H */
