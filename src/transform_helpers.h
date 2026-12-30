/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief Internal helper functions for transform implementations.
 */
#ifndef XMLSEC_TRANSFORM_HELPERS_H
#define XMLSEC_TRANSFORM_HELPERS_H


#ifndef XMLSEC_PRIVATE
#error "transform_helpers.h file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries"
#endif /* XMLSEC_PRIVATE */

#include <xmlsec/xmlsec.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/transforms.h>
#include <xmlsec/private/buffer.h>
#include <xmlsec/private/keyinfo.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */


/* Internal helper to clear transform references to the nodeset */
void                        xmlSecTransformCtxClearNodeRefs     (xmlSecTransformCtxPtr ctx,
                                                                 xmlSecNodeSetPtr nodes);

/* Internal helper to check that the transform reached the end of the data stream
 * (the end-of-stream part of the transform klass contract; defined in transforms.c
 * and shared with the transforms chain context code) */
int                         xmlSecTransformCheckFinished        (xmlSecTransformPtr transform);


/* Internal helpers used by key-agreement code: read / write key info inside transforms */
/**
 * @brief Reads the key from a key info node.
 * @return the pointer to the key (the caller must call xmlSecKeyDestroy) or NULL on failure.
 */
xmlSecKeyPtr                xmlSecTransformReadKeyInfoNode       (xmlSecKeyDataType keyType,
                                                                  xmlNodePtr node,
                                                                  xmlSecTransformPtr transform,
                                                                  xmlSecTransformCtxPtr transformCtx);
/**
 * @brief Writes the key to a key info node.
 * @return 0 on success or a negative value if an error occurs.
 */
int                         xmlSecTransformWriteKeyInfoNode      (xmlSecKeyPtr key,
                                                                  xmlNodePtr node,
                                                                  xmlSecTransformPtr transform,
                                                                  xmlSecTransformCtxPtr transformCtx);


/******************************************************************************
 *
 * Key Agreement Method (KAM) Transform:
 * - The transform parameters (e.g. kdf transform) are stored in the
 * xmlSecTransformKAM structure.
 * - The originator and recipient keys are cached in the xmlSecKeyDataKAM
 * structure stored in the transform context (transformCtx->extraKeyData);
 * a duplicate of that key data is attached to the derived-key object so
 * it can be re-adopted into the transform context on the write path,
 * avoiding re-parsing of the AgreementMethod node and repeated key-store
 * lookups.
 *
 *****************************************************************************/

#define XMLSEC_TRANSFORM_KAM_DEFAULT_SECRET_BUFFER_SIZE     ((xmlSecSize)2048)

/**
 * @brief Key Agreement transform parameters.
 *
 * Contains the parsed key agreement parameters (excluding the originator / recipient
 * keys which are cached in the xmlSecKeyDataKAM structure). The kdfKeyInfoCtx is
 * initialized in xmlSecTransformKAMInitialize and the kdfTransform / memBufTransform
 * are populated during xmlSecTransformKAMRead, then used by
 * xmlSecTransformKAMExecuteKdf during Execute.
 * Note that kdfTransform / memBufTransform are freed only in xmlSecTransformKAMFinalize,
 * so the caller must call xmlSecTransformKAMFinalize on error (e.g. if
 * xmlSecTransformKAMRead fails).
 */
struct _xmlSecTransformKAM {
    xmlSecTransformPtr      kdfTransform;      /**< Key Derivation Function transform */
    xmlSecKeyInfoCtx        kdfKeyInfoCtx;     /**< Context for KDF key info */
    xmlSecTransformPtr      memBufTransform;   /**< memBuf transform used to collect KDF output */
    xmlSecSize              defaultOutputSize; /**< default derived key size in bytes, used when the caller does not specify one; 0 means not specified */
};
typedef struct _xmlSecTransformKAM   xmlSecTransformKAM, *xmlSecTransformKAMPtr;

XMLSEC_EXPORT int   xmlSecTransformKAMInitialize            (xmlSecTransformKAMPtr params);
XMLSEC_EXPORT void  xmlSecTransformKAMFinalize              (xmlSecTransformKAMPtr params);
XMLSEC_EXPORT int   xmlSecTransformKAMRead                  (xmlSecTransformKAMPtr params,
                                                             xmlNodePtr node,
                                                             xmlSecTransformPtr kamTransform,
                                                             xmlSecTransformCtxPtr transformCtx);
XMLSEC_EXPORT int   xmlSecTransformKAMWrite                 (xmlSecTransformKAMPtr params,
                                                             xmlNodePtr node,
                                                             xmlSecTransformPtr kamTransform,
                                                             xmlSecTransformCtxPtr transformCtx);


XMLSEC_EXPORT int   xmlSecTransformKAMExecuteKdf            (xmlSecTransformKAMPtr params,
                                                             xmlSecTransformOperation operation,
                                                             xmlSecBufferPtr secret,
                                                             xmlSecBufferPtr out,
                                                             xmlSecSize expectedOutputSize,
                                                             xmlSecTransformCtxPtr transformCtx);




/* ConcatKDF */
#ifndef XMLSEC_NO_CONCATKDF

struct _xmlSecTransformConcatKdfParams {
    xmlChar* digestMethod;
    xmlSecBuffer bufAlgorithmID;
    xmlSecBuffer bufPartyUInfo;
    xmlSecBuffer bufPartyVInfo;
    xmlSecBuffer bufSuppPubInfo;
    xmlSecBuffer bufSuppPrivInfo;
};
typedef struct _xmlSecTransformConcatKdfParams   xmlSecTransformConcatKdfParams, *xmlSecTransformConcatKdfParamsPtr;

XMLSEC_EXPORT int   xmlSecTransformConcatKdfParamsInitialize    (xmlSecTransformConcatKdfParamsPtr params);
XMLSEC_EXPORT void  xmlSecTransformConcatKdfParamsFinalize      (xmlSecTransformConcatKdfParamsPtr params);
XMLSEC_EXPORT int   xmlSecTransformConcatKdfParamsRead          (xmlSecTransformConcatKdfParamsPtr params,
                                                                 xmlNodePtr node);
XMLSEC_EXPORT int   xmlSecTransformConcatKdfParamsGetFixedInfo  (xmlSecTransformConcatKdfParamsPtr params,
                                                                 xmlSecBufferPtr bufFixedInfo);
XMLSEC_EXPORT int   xmlSecTransformConcatKdfParamsGetExtraAlgorithms (xmlSecTransformConcatKdfParamsPtr params,
                                                                      xmlSecTransformId* digestId);

#endif /* XMLSEC_NO_CONCATKDF */


/* HMAC */
#ifndef XMLSEC_NO_HMAC

/* max HMAC output size in bytes */
#define XMLSEC_TRANSFORM_HMAC_MAX_OUTPUT_SIZE       ((xmlSecSize)128)


XMLSEC_EXPORT int   xmlSecTransformHmacReadOutputBitsSize (xmlNodePtr node,
                                                           xmlSecSize defaultSize,
                                                           xmlSecSize* res);
XMLSEC_EXPORT int   xmlSecTransformHmacWriteOutput        (const xmlSecByte *hmac,
                                                           xmlSecSize hmacSizeInBits,
                                                           xmlSecSize hmacMaxSizeInBytes,
                                                           xmlSecBufferPtr out);
XMLSEC_EXPORT int   xmlSecTransformHmacVerify             (const xmlSecByte *data,
                                                           xmlSecSize dataSize,
                                                           const xmlSecByte *hmac,
                                                           xmlSecSize hmacSizeInBits,
                                                           xmlSecSize hmacMaxSizeInBytes);

#endif /* XMLSEC_NO_HMAC */


#if !defined(XMLSEC_NO_MLDSA) || !defined(XMLSEC_NO_SLHDSA) || !defined(XMLSEC_NO_EDDSA)

/**
 * SignatureContext element parser.
 *
 * CURRENT RFC DRAFT: https://datatracker.ietf.org/doc/draft-eastlake-rfc9231bis-xmlsec-uris/
 */

 /* The decoded signature context MUST NOT exceed 255 octets. */
#define XMLSEC_SIGNATURE_CONTEXT_MAX_SIZE                   ((xmlSecSize)255)

XMLSEC_EXPORT int   xmlSecTransformReadSignatureContext     (xmlNodePtr signatureMethodNode,
                                                             xmlSecBufferPtr res);
#endif /* !defined(XMLSEC_NO_MLDSA) || !defined(XMLSEC_NO_SLHDSA) || !defined(XMLSEC_NO_EDDSA) */


/* PBKDF2 */
#ifndef XMLSEC_NO_PBKDF2

/*
 * The maximum number of PBKDF2 iterations accepted by
 * xmlSecTransformPbkdf2ParamsRead(). Iteration counts above this
 * limit are rejected to protect against CPU exhaustion (denial
 * of service) when processing untrusted documents.
 */
#if !defined(XMLSEC_PBKDF2_MAX_ITERATIONS)
#define XMLSEC_PBKDF2_MAX_ITERATIONS  ((xmlSecSize)1000000)
#endif /* !defined(XMLSEC_PBKDF2_MAX_ITERATIONS) */

/*
 * The maximum derived key length (in bytes) accepted by
 * xmlSecTransformPbkdf2ParamsRead(). Key lengths above this
 * limit are rejected to protect against oversized derived-key
 * buffer allocations (denial of service) when processing
 * untrusted documents.
 */
#if !defined(XMLSEC_PBKDF2_MAX_KEY_LENGTH)
#define XMLSEC_PBKDF2_MAX_KEY_LENGTH  ((xmlSecSize)4096)
#endif /* !defined(XMLSEC_PBKDF2_MAX_KEY_LENGTH) */

/*
 * The maximum salt length (in bytes) accepted by
 * xmlSecTransformPbkdf2ParamsRead(). Salt lengths above this limit are
 * rejected to protect against oversized buffer allocations (denial of
 * service) when processing untrusted documents. The limit matches the
 * one for the derived key length.
 */
#if !defined(XMLSEC_PBKDF2_MAX_SALT_LENGTH)
#define XMLSEC_PBKDF2_MAX_SALT_LENGTH  ((xmlSecSize)4096)
#endif /* !defined(XMLSEC_PBKDF2_MAX_SALT_LENGTH) */

struct _xmlSecTransformPbkdf2Params {
    xmlSecBuffer salt;
    xmlSecSize iterationCount;
    xmlSecSize keyLength;
    xmlChar* prfAlgorithmHref;
};
typedef struct _xmlSecTransformPbkdf2Params   xmlSecTransformPbkdf2Params, *xmlSecTransformPbkdf2ParamsPtr;

XMLSEC_EXPORT xmlSecTransformPbkdf2ParamsPtr xmlSecTransformPbkdf2ParamsCreate (void);
XMLSEC_EXPORT void  xmlSecTransformPbkdf2ParamsDestroy      (xmlSecTransformPbkdf2ParamsPtr params);
XMLSEC_EXPORT int   xmlSecTransformPbkdf2ParamsInitialize    (xmlSecTransformPbkdf2ParamsPtr params);
XMLSEC_EXPORT void  xmlSecTransformPbkdf2ParamsFinalize      (xmlSecTransformPbkdf2ParamsPtr params);
XMLSEC_EXPORT int   xmlSecTransformPbkdf2ParamsRead          (xmlSecTransformPbkdf2ParamsPtr params,
                                                              xmlNodePtr node);
XMLSEC_EXPORT int   xmlSecTransformPbkdf2ParamsGetExtraAlgorithms (xmlSecTransformPbkdf2ParamsPtr params,
                                                                   xmlSecTransformId* prfId);

#endif /* XMLSEC_NO_PBKDF2 */


/* HKDF */
#ifndef XMLSEC_NO_HKDF

/*
 * The maximum derived key length (in bytes) accepted by
 * xmlSecTransformHkdfParamsRead(). Key lengths above this
 * limit are rejected to protect against oversized derived-key
 * buffer allocations (denial of service) when processing
 * untrusted documents. RFC 5869 permits up to 255 × HashLen bytes
 * (for SHA-512, 16320 bytes).
 */
#if !defined(XMLSEC_HKDF_MAX_KEY_LENGTH)
#define XMLSEC_HKDF_MAX_KEY_LENGTH  ((xmlSecSize)16320)
#endif /* !defined(XMLSEC_HKDF_MAX_KEY_LENGTH) */

/*
 * The maximum salt and info lengths (in bytes) accepted by
 * xmlSecTransformHkdfParamsRead(). Longer values are rejected to protect
 * against oversized buffer allocations (denial of service) when processing
 * untrusted documents. RFC 5869 does not cap the salt length (its test
 * vector A.2 uses an 80-octet salt with SHA-256) and the info value is a
 * signature context, so these limits are well above any legitimate use.
 */
#if !defined(XMLSEC_HKDF_MAX_SALT_LENGTH)
#define XMLSEC_HKDF_MAX_SALT_LENGTH  ((xmlSecSize)4096)
#endif /* !defined(XMLSEC_HKDF_MAX_SALT_LENGTH) */

#if !defined(XMLSEC_HKDF_MAX_INFO_LENGTH)
#define XMLSEC_HKDF_MAX_INFO_LENGTH  ((xmlSecSize)4096)
#endif /* !defined(XMLSEC_HKDF_MAX_INFO_LENGTH) */

struct _xmlSecTransformHkdfParams {
    xmlChar*        prfAlgorithmHref;
    xmlSecBuffer    salt;
    xmlSecBuffer    info;
    xmlSecSize      keyLength;
};
typedef struct _xmlSecTransformHkdfParams   xmlSecTransformHkdfParams, *xmlSecTransformHkdfParamsPtr;

XMLSEC_EXPORT xmlSecTransformHkdfParamsPtr xmlSecTransformHkdfParamsCreate (void);
XMLSEC_EXPORT void  xmlSecTransformHkdfParamsDestroy   (xmlSecTransformHkdfParamsPtr params);
XMLSEC_EXPORT int   xmlSecTransformHkdfParamsInitialize (xmlSecTransformHkdfParamsPtr params);
XMLSEC_EXPORT void  xmlSecTransformHkdfParamsFinalize   (xmlSecTransformHkdfParamsPtr params);
XMLSEC_EXPORT int   xmlSecTransformHkdfParamsRead       (xmlSecTransformHkdfParamsPtr params,
                                                         xmlNodePtr node);
XMLSEC_EXPORT int   xmlSecTransformHkdfParamsGetExtraAlgorithms (xmlSecTransformHkdfParamsPtr params,
                                                                 xmlSecTransformId* prfId);

#endif /* XMLSEC_NO_HKDF */


/* ChaCha20 */
#ifndef XMLSEC_NO_CHACHA20

#define XMLSEC_CHACHA20_NONCE_SIZE              ((xmlSecSize)12)
#define XMLSEC_CHACHA20_COUNTER_SIZE            ((xmlSecSize)4)
#define XMLSEC_CHACHA20_IV_SIZE                 (XMLSEC_CHACHA20_NONCE_SIZE + XMLSEC_CHACHA20_COUNTER_SIZE)
#define XMLSEC_CHACHA20_KEY_SIZE                ((xmlSecSize)32)
#define XMLSEC_CHACHA20_POLY1305_TAG_SIZE       ((xmlSecSize)16)

/* the maximum size of the additional authenticated data (AAD) element
 * content, in bytes; bounds the memory allocated for attacker-controlled
 * document content */
#define XMLSEC_CHACHA20_POLY1305_AAD_MAX_SIZE   ((xmlSecSize)65536)


XMLSEC_EXPORT int   xmlSecTransformChaCha20ParamsRead               (xmlNodePtr node,
                                                                     xmlSecByte *iv,
                                                                     xmlSecSize ivSize,
                                                                     xmlSecSize *ivSizeOut,
                                                                     int *noncePresent);

XMLSEC_EXPORT int   xmlSecTransformChaCha20ParamsWrite              (xmlNodePtr node,
                                                                     const xmlSecByte *iv,
                                                                     xmlSecSize ivSize);

XMLSEC_EXPORT int   xmlSecTransformChaCha20Poly1305ParamsRead       (xmlNodePtr node,
                                                                     xmlSecBufferPtr aad,
                                                                     xmlSecByte *iv,
                                                                     xmlSecSize ivSize,
                                                                     xmlSecSize *ivSizeOut,
                                                                     int *noncePresent);

XMLSEC_EXPORT int   xmlSecTransformChaCha20Poly1305ParamsWrite      (xmlNodePtr node,
                                                                     const xmlSecByte *iv,
                                                                     xmlSecSize ivSize);
#endif /* XMLSEC_NO_CHACHA20 */


/* RSA */
#ifndef XMLSEC_NO_RSA
#ifndef XMLSEC_NO_RSA_OAEP

/* the maximum size of the decoded OAEPparams (L-label) content, in bytes;
 * bounds the memory allocated for attacker-controlled document content */
#define XMLSEC_RSA_OAEP_PARAMS_MAX_SIZE         ((xmlSecSize)1024)

/* All OAEP params in one place */
struct _xmlSecTransformRsaOaepParams {
    xmlSecBuffer oaepParams;
    xmlChar *    digestAlgorithm;
    xmlChar *    mgf1DigestAlgorithm;
};
typedef struct _xmlSecTransformRsaOaepParams   xmlSecTransformRsaOaepParams, *xmlSecTransformRsaOaepParamsPtr;

XMLSEC_EXPORT int  xmlSecTransformRsaOaepParamsInitialize   (xmlSecTransformRsaOaepParamsPtr oaepParams);
XMLSEC_EXPORT void xmlSecTransformRsaOaepParamsFinalize     (xmlSecTransformRsaOaepParamsPtr oaepParams);
XMLSEC_EXPORT int  xmlSecTransformRsaOaepParamsRead         (xmlSecTransformRsaOaepParamsPtr oaepParams,
                                                             xmlNodePtr node);

/* the maximum number of entries in the extra algorithms list reported by
 * the RSA-OAEP transforms: the OAEP digest transform id, the MGF1 digest
 * transform id (the list has a single entry when the two ids are the same)
 * and the NULL terminator */
#define XMLSEC_RSA_OAEP_EXTRA_ALGORITHMS_MAX_SIZE   ((xmlSecSize)3)

XMLSEC_EXPORT const xmlChar*  xmlSecTransformMgf1HrefGetDigestHref           (const xmlChar* mgf1Href);
XMLSEC_EXPORT int             xmlSecTransformRsaOaepParamsGetExtraAlgorithms (xmlSecTransformRsaOaepParamsPtr oaepParams,
                                                                              xmlSecTransformId* digestId,
                                                                              xmlSecTransformId* mgf1Id);

#endif /* XMLSEC_NO_RSA_OAEP */
#endif /* XMLSEC_NO_RSA */

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_TRANSFORM_HELPERS_H */
