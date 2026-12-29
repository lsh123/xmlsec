/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief Internal helper functions for key data implementations.
 */
#ifndef XMLSEC_KEYSDATA_HELPERS_H
#define XMLSEC_KEYSDATA_HELPERS_H


#ifndef XMLSEC_PRIVATE
#error "keysdata_helpers.h file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries"
#endif /* XMLSEC_PRIVATE */

#include <xmlsec/keyinfo.h>
#include <xmlsec/keysdata.h>
#include <xmlsec/private/keydata.h>
#include <xmlsec/private/buffer.h>


#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * @brief The initial size (in bytes) of a buffer used to read a key, certificate
 * or CRL file into memory.
 */
#define XMLSEC_KEY_DATA_FILE_READ_INIT_BUF_SIZE             4096

/******************************************************************************
 *
 * Debug dump helpers
 *
 *****************************************************************************/

XMLSEC_EXPORT void              xmlSecKeyDataDebugDumpImpl      (xmlSecKeyDataPtr data,
                                                                 FILE* output);
XMLSEC_EXPORT void              xmlSecKeyDataDebugXmlDumpImpl   (xmlSecKeyDataPtr data,
                                                                 FILE* output);

/******************************************************************************
 *
 * xmlSecKeyDataBinary (for HMAC, AES, DES, ...)
 *
 * xmlSecKeyData + xmlSecBuffer (key)
 *
 *****************************************************************************/

/******************************************************************************
 *
 * Binary key sizes (in bytes); the numbers in the XMLSEC_BINARY_KEY_BYTES_FOR_NNN_BITS
 * macro names are the key sizes in bits, the values are the sizes in bytes
 *
 *****************************************************************************/
#define XMLSEC_BINARY_KEY_BYTES_FOR_128_BITS        ((xmlSecSize)16)
#define XMLSEC_BINARY_KEY_BYTES_FOR_192_BITS        ((xmlSecSize)24)
#define XMLSEC_BINARY_KEY_BYTES_FOR_256_BITS        ((xmlSecSize)32)
#define XMLSEC_BINARY_KEY_BYTES_SIZE_MAX            ((xmlSecSize)256)

/**
 * @brief The binary key data (e.g. HMAC key).
 */
typedef struct _xmlSecKeyDataBinary {
    xmlSecKeyData  keyData;  /**< the key data (xmlSecKeyData). */
    xmlSecBuffer   buffer;  /**< the key's binary value (xmlSecBuffer). */
} xmlSecKeyDataBinary;

/**
 * @brief The binary key data object size.
 */
#define xmlSecKeyDataBinarySize (sizeof(xmlSecKeyDataBinary))

XMLSEC_EXPORT int               xmlSecKeyDataBinaryValueInitialize      (xmlSecKeyDataPtr data);
XMLSEC_EXPORT int               xmlSecKeyDataBinaryValueDuplicate       (xmlSecKeyDataPtr dst,
                                                                        xmlSecKeyDataPtr src);
XMLSEC_EXPORT void              xmlSecKeyDataBinaryValueFinalize        (xmlSecKeyDataPtr data);
XMLSEC_EXPORT int               xmlSecKeyDataBinaryValueXmlRead         (xmlSecKeyDataId id,
                                                                         xmlSecKeyPtr key,
                                                                         xmlNodePtr node,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int               xmlSecKeyDataBinaryValueXmlWrite        (xmlSecKeyDataId id,
                                                                         xmlSecKeyPtr key,
                                                                         xmlNodePtr node,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int               xmlSecKeyDataBinaryValueBinRead         (xmlSecKeyDataId id,
                                                                         xmlSecKeyPtr key,
                                                                         const xmlSecByte* buf,
                                                                         xmlSecSize bufSize,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int               xmlSecKeyDataBinaryValueBinWrite        (xmlSecKeyDataId id,
                                                                         xmlSecKeyPtr key,
                                                                         xmlSecByte** buf,
                                                                         xmlSecSize* bufSize,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT void              xmlSecKeyDataBinaryValueDebugDump       (xmlSecKeyDataPtr data,
                                                                        FILE* output);
XMLSEC_EXPORT void              xmlSecKeyDataBinaryValueDebugXmlDump    (xmlSecKeyDataPtr data,
                                                                         FILE* output);

/******************************************************************************
 *
 * DER Encoded value helpers
 *
 *****************************************************************************/
#define XMLSEC_KEYDATA_DER_ENCODED_VALUE_DEFAULT_BUFFER_SIZE 2048

#if !defined(XMLSEC_NO_EC)
/******************************************************************************
 *
 * Helper functions to read/write EC keys
 *
 *****************************************************************************/
/**
 * @brief The EC key value.
 */
typedef struct _xmlSecKeyValueEc {
    xmlChar* curve;  /**< the curve name. */
    xmlSecBuffer pubkey;  /**< the full public key (uncompressed point, prefixed with 0x04). */
    xmlSecBuffer pub_x;  /**< the public key X coordinate. */
    xmlSecBuffer pub_y;  /**< the public key Y coordinate. */
} xmlSecKeyValueEc, *xmlSecKeyValueEcPtr;

/**
 * @brief Creates xmlSecKeyData from #xmlSecKeyValueEc.
 * @param id the key data ID.
 * @param ecValue the pointer to input xmlSecKeyValueEc.
 * @return the pointer to xmlSecKeyData or NULL if an error occurs.
 */
typedef xmlSecKeyDataPtr       (*xmlSecKeyDataEcRead)                   (xmlSecKeyDataId id,
                                                                         xmlSecKeyValueEcPtr ecValue);

/**
 * @brief Writes xmlSecKeyData to #xmlSecKeyValueEc.
 * @param id the key data ID.
 * @param data the pointer to input xmlSecKeyData.
 * @param ecValue the pointer to the xmlSecKeyValueEc value struct to be filled by the callback.
 * @return 0 on success or a negative value if an error occurs.
 */
typedef int                    (*xmlSecKeyDataEcWrite)                  (xmlSecKeyDataId id,
                                                                         xmlSecKeyDataPtr data,
                                                                         xmlSecKeyValueEcPtr ecValue);


XMLSEC_EXPORT int               xmlSecKeyDataEcPublicKeySplitComponents   (xmlSecKeyValueEcPtr ecValue);
XMLSEC_EXPORT int               xmlSecKeyDataEcPublicKeyCombineComponents (xmlSecKeyValueEcPtr ecValue);


XMLSEC_EXPORT int               xmlSecKeyDataEcXmlRead                  (xmlSecKeyDataId id,
                                                                         xmlSecKeyPtr key,
                                                                         xmlNodePtr node,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                         xmlSecKeyDataEcRead readFunc);
XMLSEC_EXPORT int               xmlSecKeyDataEcXmlWrite                 (xmlSecKeyDataId id,
                                                                         xmlSecKeyPtr key,
                                                                         xmlNodePtr node,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                         int base64LineSize,
                                                                         int addLineBreaks,
                                                                         xmlSecKeyDataEcWrite writeFunc);

#endif /* !defined(XMLSEC_NO_EC) */

#if !defined(XMLSEC_NO_RSA)
/******************************************************************************
 *
 * Helper functions to read/write RSA keys
 *
 *****************************************************************************/
/**
 * @brief The RSA key value.
 */
typedef struct _xmlSecKeyValueRsa {
    xmlSecBuffer   modulus;  /**< the RSA modulus. */
    xmlSecBuffer   publicExponent;  /**< the RSA public exponent. */
    xmlSecBuffer   privateExponent;  /**< the RSA private exponent. */
} xmlSecKeyValueRsa, *xmlSecKeyValueRsaPtr;

/**
 * @brief Creates xmlSecKeyData from #xmlSecKeyValueRsa.
 * @param id the key data ID.
 * @param rsaValue the pointer to input xmlSecKeyValueRsa.
 * @return the pointer to xmlSecKeyData or NULL if an error occurs.
 */
typedef xmlSecKeyDataPtr       (*xmlSecKeyDataRsaRead)                  (xmlSecKeyDataId id,
                                                                         xmlSecKeyValueRsaPtr rsaValue);

/**
 * @brief Writes xmlSecKeyData to #xmlSecKeyValueRsa.
 * @param id the key data ID.
 * @param data the pointer to input xmlSecKeyData.
 * @param rsaValue the pointer to the xmlSecKeyValueRsa value struct to be filled by the callback.
 * @param writePrivateKey the flag indicating if private key component should be output or not.
 * @return 0 on success or a negative value if an error occurs.
 */
typedef int                    (*xmlSecKeyDataRsaWrite)                 (xmlSecKeyDataId id,
                                                                         xmlSecKeyDataPtr data,
                                                                         xmlSecKeyValueRsaPtr rsaValue,
                                                                         int writePrivateKey);


XMLSEC_EXPORT int               xmlSecKeyDataRsaXmlRead                 (xmlSecKeyDataId id,
                                                                         xmlSecKeyPtr key,
                                                                         xmlNodePtr node,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                         xmlSecKeyDataRsaRead readFunc);
XMLSEC_EXPORT int               xmlSecKeyDataRsaXmlWrite                (xmlSecKeyDataId id,
                                                                         xmlSecKeyPtr key,
                                                                         xmlNodePtr node,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                         int base64LineSize,
                                                                         int addLineBreaks,
                                                                         xmlSecKeyDataRsaWrite writeFunc);
#endif /* !defined(XMLSEC_NO_RSA) */

#if !defined(XMLSEC_NO_DH)
/******************************************************************************
 *
 * Helper functions to read/write DH keys
 *
 *****************************************************************************/
/**
 * @brief The DH key value.
 */
typedef struct _xmlSecKeyValueDh {
    xmlSecBuffer p;  /**< the DH prime. */
    xmlSecBuffer q;  /**< the DH subgroup order. */
    xmlSecBuffer generator;  /**< the DH generator. */
    xmlSecBuffer pub;  /**< the DH public value. */
    xmlSecBuffer seed;  /**< the DH seed. */
    xmlSecBuffer pgenCounter;  /**< the DH pgen counter. */
} xmlSecKeyValueDh, *xmlSecKeyValueDhPtr;

/**
 * @brief Creates xmlSecKeyData from #xmlSecKeyValueDh.
 * @param id the key data ID.
 * @param dhValue the pointer to input xmlSecKeyValueDh.
 * @return the pointer to xmlSecKeyData or NULL if an error occurs.
 */
typedef xmlSecKeyDataPtr       (*xmlSecKeyDataDhRead)                   (xmlSecKeyDataId id,
                                                                         xmlSecKeyValueDhPtr dhValue);

/**
 * @brief Writes xmlSecKeyData to #xmlSecKeyValueDh.
 * @param id the key data ID.
 * @param data the pointer to input xmlSecKeyData.
 * @param dhValue the pointer to the xmlSecKeyValueDh value struct to be filled by the callback.
 * @param writePrivateKey the flag (not used; the DH key value has no private components).
 * @return 0 on success or a negative value if an error occurs.
 */
typedef int                    (*xmlSecKeyDataDhWrite)                  (xmlSecKeyDataId id,
                                                                         xmlSecKeyDataPtr data,
                                                                         xmlSecKeyValueDhPtr dhValue,
                                                                         int writePrivateKey);

XMLSEC_EXPORT int               xmlSecKeyDataDhXmlRead                  (xmlSecKeyDataId id,
                                                                         xmlSecKeyPtr key,
                                                                         xmlNodePtr node,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                         xmlSecKeyDataDhRead readFunc);
XMLSEC_EXPORT int               xmlSecKeyDataDhXmlWrite                 (xmlSecKeyDataId id,
                                                                         xmlSecKeyPtr key,
                                                                         xmlNodePtr node,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                         int base64LineSize,
                                                                         int addLineBreaks,
                                                                         xmlSecKeyDataDhWrite writeFunc);
#endif /* !defined(XMLSEC_NO_DH) */


#if !defined(XMLSEC_NO_DSA)
/******************************************************************************
 *
 * Helper functions to read/write DSA keys
 *
 *****************************************************************************/
/**
 * @brief The DSA key value.
 */
typedef struct _xmlSecKeyValueDsa {
    xmlSecBuffer p;  /**< the DSA prime. */
    xmlSecBuffer q;  /**< the DSA subgroup order. */
    xmlSecBuffer g;  /**< the DSA generator. */
    xmlSecBuffer x;  /**< the DSA private value. */
    xmlSecBuffer y;  /**< the DSA public value. */
} xmlSecKeyValueDsa, *xmlSecKeyValueDsaPtr;

/**
 * @brief Creates xmlSecKeyData from #xmlSecKeyValueDsa.
 * @param id the key data ID.
 * @param dsaValue the pointer to input xmlSecKeyValueDsa.
 * @return the pointer to xmlSecKeyData or NULL if an error occurs.
 */
typedef xmlSecKeyDataPtr       (*xmlSecKeyDataDsaRead)                  (xmlSecKeyDataId id,
                                                                         xmlSecKeyValueDsaPtr dsaValue);

/**
 * @brief Writes xmlSecKeyData to #xmlSecKeyValueDsa.
 * @param id the key data ID.
 * @param data the pointer to input xmlSecKeyData.
 * @param dsaValue the pointer to the xmlSecKeyValueDsa value struct to be filled by the callback.
 * @param writePrivateKey the flag indicating if private key component should be output or not.
 * @return 0 on success or a negative value if an error occurs.
 */
typedef int                    (*xmlSecKeyDataDsaWrite)                 (xmlSecKeyDataId id,
                                                                         xmlSecKeyDataPtr data,
                                                                         xmlSecKeyValueDsaPtr dsaValue,
                                                                         int writePrivateKey);

XMLSEC_EXPORT int               xmlSecKeyDataDsaXmlRead                 (xmlSecKeyDataId id,
                                                                         xmlSecKeyPtr key,
                                                                         xmlNodePtr node,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                         xmlSecKeyDataDsaRead readFunc);
XMLSEC_EXPORT int               xmlSecKeyDataDsaXmlWrite                (xmlSecKeyDataId id,
                                                                         xmlSecKeyPtr key,
                                                                         xmlNodePtr node,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                         int base64LineSize,
                                                                         int addLineBreaks,
                                                                         xmlSecKeyDataDsaWrite writeFunc);
#endif /* !defined(XMLSEC_NO_DSA) */

/**
 * @brief Key agreement params cached in a key object.
 *
 * After a successful key-agreement Execute, the originator and recipient keys
 * are stored here and a duplicate of this key data is attached to the
 * derived-key object. On the subsequent write path the cached key data is
 * retrieved from the key object and pre-populates the enc context's transform
 * context (transformCtx->extraKeyData), so that xmlSecTransformKAMWrite can
 * serialize the cached keys without re-parsing the AgreementMethod node or
 * doing repeated key-store lookups.
 */
typedef struct _xmlSecKeyDataKAM {
    xmlSecKeyData   keyData;          /**< base key data (MUST be first) */
    xmlSecKeyPtr    keyOriginator;    /**< originator key */
    xmlSecKeyPtr    keyRecipient;     /**< recipient key */
} xmlSecKeyDataKAM;


/** @brief The KAM params key data klass ID. */
#define xmlSecKeyDataKAMId      xmlSecKeyDataKAMGetKlass()

XMLSEC_EXPORT xmlSecKeyDataId   xmlSecKeyDataKAMGetKlass           (void);


#if !defined(XMLSEC_NO_MLKEM)
/**
 * @brief KEM ciphertext data attached to the encapsulated key.
 *
 * After a successful key encapsulation (e.g. ML-KEM), the KEM ciphertext
 * is stored here: during the key generation (read) phase it is produced by
 * the KEM transform and cached in the transform context's extra key data,
 * then a duplicate is attached to the encapsulated (content encryption) key
 * so that it can be serialized into enc:CipherData/enc:CipherValue in the
 * subsequent write phase without re-encapsulating.
 */
typedef struct _xmlSecKeyDataKEM {
    xmlSecKeyData   keyData;          /**< base key data (MUST be first) */
    xmlSecBuffer    ciphertext;       /**< KEM ciphertext written into enc:CipherData/enc:CipherValue */
} xmlSecKeyDataKEM;

/** @brief The KEM key data klass ID. */
#define xmlSecKeyDataKEMId      xmlSecKeyDataKEMGetKlass()
XMLSEC_EXPORT xmlSecKeyDataId   xmlSecKeyDataKEMGetKlass           (void);
XMLSEC_EXPORT xmlSecBufferPtr   xmlSecKeyDataKEMGetCiphertext      (xmlSecKeyDataPtr data);

#endif /* !defined(XMLSEC_NO_MLKEM) */


#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_KEYSDATA_HELPERS_H */
