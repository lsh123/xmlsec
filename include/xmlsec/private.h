/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_PRIVATE_H
#define XMLSEC_PRIVATE_H
/**
 * @brief Internal declarations — do not use outside of xmlsec.
 */

#ifndef XMLSEC_PRIVATE
#error "this file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries"
#endif /* XMLSEC_PRIVATE */

#include <xmlsec/xmlsec.h>
#include <xmlsec/list.h>
#include <xmlsec/keysdata.h>
#include <xmlsec/keys.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/transforms.h>
#include <xmlsec/errors.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/******************************************************************************
 *
 * Crypto Init/shutdown
 *
 *****************************************************************************/
/**
 * @brief xmlsec-crypto library initialization method.
 * @return 0 on success or a negative value otherwise.
 */
typedef int                     (*xmlSecCryptoInitMethod)               (void);
/**
 * @brief xmlsec-crypto library shutdown method.
 * @return 0 on success or a negative value otherwise.
 */
typedef int                     (*xmlSecCryptoShutdownMethod)           (void);
/**
 * @brief Initializes the keys manager with xmlsec-crypto library data.
 * @details Initializes @p mngr with xmlsec-crypto library specific data.
 * @param mngr the pointer to keys manager.
 * @return 0 on success or a negative value otherwise.
 */
typedef int                     (*xmlSecCryptoKeysMngrInitMethod)       (xmlSecKeysMngrPtr mngr);


/******************************************************************************
 *
 * Errors
 *
 *****************************************************************************/
XMLSEC_EXPORT void              xmlSecErrorsSetSystemCallback         (xmlSecErrorsCallback callback);

/******************************************************************************
 *
 * Key data ids
 *
 *****************************************************************************/
/**
 * @brief Gets the key data klass.
 * @return pointer to key data klass or NULL if an error occurs
 * (the xmlsec-crypto library is not loaded or this key data klass is not
 * implemented).
 */
typedef xmlSecKeyDataId         (*xmlSecCryptoKeyDataGetKlassMethod)    (void);

/******************************************************************************
 *
 * Key data store ids
 *
 *****************************************************************************/
/**
 * @brief Gets the key data store klass.
 * @return pointer to key data store klass or NULL if an error occurs
 * (the xmlsec-crypto library is not loaded or this key data store klass is not
 * implemented).
 */
typedef xmlSecKeyDataStoreId    (*xmlSecCryptoKeyDataStoreGetKlassMethod)
                                                                        (void);

/******************************************************************************
 *
 * Crypto transforms ids
 *
 *****************************************************************************/
/**
 * @brief Gets the transform klass.
 * @return pointer to transform klass or NULL if an error occurs
 * (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
typedef xmlSecTransformId       (*xmlSecCryptoTransformGetKlassMethod)  (void);

/******************************************************************************
 *
 * High-level routines for the xmlsec command-line utility
 *
 *****************************************************************************/
/**
 * @brief General crypto engine initialization (called after xmlSecInit).
 * @details General crypto engine initialization. This function is used
 * by the XMLSec command-line utility and is called after the
 * #xmlSecInit function.
 * @param config the path to crypto library configuration.
 * @return 0 on success or a negative value otherwise.
 */
typedef int                     (*xmlSecCryptoAppInitMethod)            (const char* config);
/**
 * @brief General crypto engine shutdown (called before xmlSecShutdown).
 * @details General crypto engine shutdown. This function is used
 * by the XMLSec command-line utility and is called before the
 * #xmlSecShutdown function.
 * @return 0 on success or a negative value otherwise.
 */
typedef int                     (*xmlSecCryptoAppShutdownMethod)        (void);
/**
 * @brief Initializes the keys manager with a back-end specific keys store.
 * @details Initializes @p mngr with the back-end specific keys store
 * (e.g. #xmlSecOpenSSLKeysStoreId, #xmlSecNssKeysStoreId,
 * #xmlSecGnuTLSKeysStoreId, #xmlSecMSCngKeysStoreId or
 * #xmlSecMSCryptoKeysStoreId) and the default crypto key data stores.
 * @param mngr the pointer to keys manager.
 * @return 0 on success or a negative value otherwise.
 */
typedef int                     (*xmlSecCryptoAppDefaultKeysMngrInitMethod)
                                                                        (xmlSecKeysMngrPtr mngr);
/**
 * @brief Adds a key to the keys manager.
 * @details Adds @p key to the keys manager @p mngr.
 * @param mngr the pointer to keys manager.
 * @param key the pointer to key.
 * @return 0 on success or a negative value otherwise.
 */
typedef int                     (*xmlSecCryptoAppDefaultKeysMngrAdoptKeyMethod)
                                                                        (xmlSecKeysMngrPtr mngr,
                                                                         xmlSecKeyPtr key);
/**
 * @brief Verifies a key with the keys manager.
 * @details Verifies @p key with the keys manager @p mngr:
 * - Checks that the key certificate is present
 * - Checks that the key certificate is valid
 * @param mngr the pointer to keys manager.
 * @param key the pointer to key.
 * @param keyInfoCtx the key info context for verification.
 * @return 1 if key is verified, 0 otherwise, or a negative value if an error occurs.
 */
typedef int                     (*xmlSecCryptoAppDefaultKeysMngrVerifyKeyMethod)
                                                                        (xmlSecKeysMngrPtr mngr,
                                                                         xmlSecKeyPtr key,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);
/**
 * @brief Loads an XML keys file into the keys manager.
 * @details Loads XML keys file from @p uri to the keys manager @p mngr.
 * @param mngr the pointer to keys manager.
 * @param uri the uri.
 * @return 0 on success or a negative value otherwise.
 */
typedef int                     (*xmlSecCryptoAppDefaultKeysMngrLoadMethod)
                                                                        (xmlSecKeysMngrPtr mngr,
                                                                         const char* uri);
/**
 * @brief Saves keys from @p mngr to XML keys file.
 * @param mngr the pointer to keys manager.
 * @param filename the destination filename.
 * @param type the type of keys to save (public/private/symmetric).
 * @return 0 on success or a negative value otherwise.
 */
typedef int                     (*xmlSecCryptoAppDefaultKeysMngrSaveMethod)
                                                                        (xmlSecKeysMngrPtr mngr,
                                                                         const char* filename,
                                                                         xmlSecKeyDataType type);
/**
 * @brief Reads a cert from a file and adds it to the keys manager.
 * @details Reads cert from @p filename and adds to the list of trusted or known
 * untrusted certs in @p mngr.
 * @param mngr the keys manager.
 * @param filename the certificate file.
 * @param format the certificate file format.
 * @param type the flag indicating whether the certificate in @p filename is trusted or not.
 * @return 0 on success or a negative value otherwise.
 */
typedef int                     (*xmlSecCryptoAppKeysMngrCertLoadMethod)(xmlSecKeysMngrPtr mngr,
                                                                         const char *filename,
                                                                         xmlSecKeyDataFormat format,
                                                                         xmlSecKeyDataType type);
/**
 * @brief Reads a cert from memory and adds it to the keys manager.
 * @details Reads cert from @p data and adds to the list of trusted or known
 * untrusted certs in @p mngr.
 * @param mngr the keys manager.
 * @param data the certificate data.
 * @param dataSize the certificate data size.
 * @param format the certificate data format.
 * @param type the flag indicating whether the certificate in @p data is trusted or not.
 * @return 0 on success or a negative value otherwise.
 */
typedef int                     (*xmlSecCryptoAppKeysMngrCertLoadMemoryMethod)(xmlSecKeysMngrPtr mngr,
                                                                         const xmlSecByte* data,
                                                                         xmlSecSize dataSize,
                                                                         xmlSecKeyDataFormat format,
                                                                         xmlSecKeyDataType type);
/**
 * @brief Reads CRLs from a file and adds them to the keys manager.
 * @details Reads CRLs from @p filename and adds to the list of CRLs in @p mngr.
 * @param mngr the keys manager.
 * @param filename the CRL file.
 * @param format the CRL file format.
 * @return 0 on success or a negative value otherwise.
 */
typedef int                     (*xmlSecCryptoAppKeysMngrCrlLoadMethod)(xmlSecKeysMngrPtr mngr,
                                                                         const char *filename,
                                                                         xmlSecKeyDataFormat format);
/**
 * @brief Reads CRLs from memory and adds them to the keys manager.
 * @details Reads CRLs from @p data and adds to the list of CRLs in @p mngr.
 * @param mngr the keys manager.
 * @param data the CRL data.
 * @param dataSize the CRL data size.
 * @param format the CRL data format.
 * @return 0 on success or a negative value otherwise.
 */
typedef int                     (*xmlSecCryptoAppKeysMngrCrlLoadMemoryMethod)(xmlSecKeysMngrPtr mngr,
                                                                         const xmlSecByte* data,
                                                                         xmlSecSize dataSize,
                                                                         xmlSecKeyDataFormat format);

/**
 * @brief Atomically loads and verifies a CRL from a file.
 * @details Atomically loads and verifies a CRL from @p filename.
 * @param mngr the keys manager.
 * @param filename the CRL file.
 * @param format the CRL file format.
 * @param keyInfoCtx the key info context for verification parameters.
 * @return 0 on success or a negative value if an error occurs.
 */
typedef int                     (*xmlSecCryptoAppKeysMngrCrlLoadAndVerifyMethod)(xmlSecKeysMngrPtr mngr,
                                                                         const char *filename,
                                                                         xmlSecKeyDataFormat format,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);

/**
 * @brief Reads a key from a file.
 * @deprecated Use xmlSecCryptoAppKeyLoadExMethod instead. No crypto backend
 * assigns this method, so it can never be invoked; it is retained only for
 * ABI compatibility.
 * @param filename the key filename.
 * @param format the key file format.
 * @param pwd the key file password.
 * @param pwdCallback the key password callback.
 * @param pwdCallbackCtx the user context for password callback.
 * @return pointer to the key or NULL if an error occurs.
 */
typedef xmlSecKeyPtr            (*xmlSecCryptoAppKeyLoadMethod)         (const char *filename,
                                                                         xmlSecKeyDataFormat format,
                                                                         const char *pwd,
                                                                         void* pwdCallback,
                                                                         void* pwdCallbackCtx);

/**
 * @brief Reads a key of the expected type from a file.
 * @param filename the key filename.
 * @param type the expected key type.
 * @param format the key file format.
 * @param pwd the key file password.
 * @param pwdCallback the key password callback.
 * @param pwdCallbackCtx the user context for password callback.
 * @return pointer to the key or NULL if an error occurs.
 */
typedef xmlSecKeyPtr            (*xmlSecCryptoAppKeyLoadExMethod)       (const char *filename,
                                                                         xmlSecKeyDataType type,
                                                                         xmlSecKeyDataFormat format,
                                                                         const char *pwd,
                                                                         void* pwdCallback,
                                                                         void* pwdCallbackCtx);

/**
 * @brief Reads a key from the binary data buffer.
 * @param data the key data.
 * @param dataSize the key data size.
 * @param format the key data format.
 * @param pwd the key data password.
 * @param pwdCallback the key password callback.
 * @param pwdCallbackCtx the user context for password callback.
 * @return pointer to the key or NULL if an error occurs.
 */
typedef xmlSecKeyPtr            (*xmlSecCryptoAppKeyLoadMemoryMethod)   (const xmlSecByte* data,
                                                                         xmlSecSize dataSize,
                                                                         xmlSecKeyDataFormat format,
                                                                         const char *pwd,
                                                                         void* pwdCallback,
                                                                         void* pwdCallbackCtx);


/**
 * @brief Reads a key and certificates from a PKCS12 file.
 * @details Reads a key and all associated certificates from the PKCS12 file.
 * For uniformity, use the xmlSecCryptoAppKeyLoadExMethod method instead of
 * this one. Pass in format=xmlSecKeyDataFormatPkcs12.
 * @param filename the PKCS12 key filename.
 * @param pwd the PKCS12 file password.
 * @param pwdCallback the password callback.
 * @param pwdCallbackCtx the user context for password callback.
 * @return pointer to the key or NULL if an error occurs.
 */
typedef xmlSecKeyPtr            (*xmlSecCryptoAppPkcs12LoadMethod)      (const char* filename,
                                                                         const char* pwd,
                                                                         void* pwdCallback,
                                                                         void* pwdCallbackCtx);
/**
 * @brief Reads a key and certificates from PKCS12 binary data.
 * @details Reads a key and all associated certificates from the PKCS12 binary data.
 * For uniformity, use the xmlSecCryptoAppKeyLoadMemoryMethod method instead of
 * this one. Pass in format=xmlSecKeyDataFormatPkcs12.
 * @param data the PKCS12 data.
 * @param dataSize the PKCS12 data size.
 * @param pwd the PKCS12 data password.
 * @param pwdCallback the password callback.
 * @param pwdCallbackCtx the user context for password callback.
 * @return pointer to the key or NULL if an error occurs.
 */
typedef xmlSecKeyPtr            (*xmlSecCryptoAppPkcs12LoadMemoryMethod)(const xmlSecByte* data,
                                                                         xmlSecSize dataSize,
                                                                         const char* pwd,
                                                                         void* pwdCallback,
                                                                         void* pwdCallbackCtx);
/**
 * @brief Reads a cert from a file and adds it to the key.
 * @details Reads the certificate from @p filename and adds it to the key.
 * @param key the pointer to key.
 * @param filename the certificate filename.
 * @param format the certificate file format.
 * @return 0 on success or a negative value otherwise.
 */
typedef int                     (*xmlSecCryptoAppKeyCertLoadMethod)     (xmlSecKeyPtr key,
                                                                         const char* filename,
                                                                         xmlSecKeyDataFormat format);

/**
 * @brief Reads a cert from memory and adds it to the key.
 * @details Reads the certificate from the binary @p data buffer and adds it to the key.
 * @param key the pointer to key.
 * @param data the cert data.
 * @param dataSize the cert data size.
 * @param format the certificate data format.
 * @return 0 on success or a negative value otherwise.
 */
typedef int                     (*xmlSecCryptoAppKeyCertLoadMemoryMethod)(xmlSecKeyPtr key,
                                                                         const xmlSecByte* data,
                                                                         xmlSecSize dataSize,
                                                                         xmlSecKeyDataFormat format);
/**
 * @brief The list of crypto engine functions, key data and transform classes.
 * @details The list of crypto engine functions, key data and transform classes.
 */
struct _xmlSecCryptoDLFunctions {
    /* Version information */
    int                                         versionMajor;  /**< the major version number. */
    int                                         versionMinor;  /**< the minor version number. */
    int                                         versionSubminor;  /**< the subminor version number. */

    /* Crypto Init/shutdown */
    xmlSecCryptoInitMethod                       cryptoInit;  /**< the xmlsec-crypto library initialization method. */
    xmlSecCryptoShutdownMethod                   cryptoShutdown;  /**< the xmlsec-crypto library shutdown method. */
    xmlSecCryptoKeysMngrInitMethod               cryptoKeysMngrInit;  /**< the xmlsec-crypto library keys manager init method. */

    /* Key data ids */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataAesGetKlass;  /**< the method to get pointer to AES key data klass. */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataCamelliaGetKlass;  /**< the method to get pointer to Camellia key data klass. */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataChaCha20GetKlass;  /**< the method to get pointer to ChaCha20 key data klass. */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataConcatKdfGetKlass;  /**< the method to get pointer to ConcatKDF key data klass. */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataDesGetKlass;  /**< the method to get pointer to DES key data klass. */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataDhGetKlass;  /**< the method to get pointer to DH key data klass. */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataDsaGetKlass;  /**< the method to get pointer to DSA key data klass. */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataEcGetKlass;  /**< the method to get pointer to EC key data klass. */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataGost2001GetKlass;  /**< the method to get pointer to GOST 2001 key data klass. */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataGostR3410_2012_256GetKlass;  /**< the method to get pointer to GOST R 34.10-2012 256 bit key data klass. */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataGostR3410_2012_512GetKlass;  /**< the method to get pointer to GOST R 34.10-2012 512 bit key data klass. */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataHkdfGetKlass;  /**< the method to get pointer to HKDF key data klass. */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataHmacGetKlass;  /**< the method to get pointer to HMAC key data klass. */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataMLDSAGetKlass;  /**< the method to get pointer to ML-DSA key data klass. */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataMLKEMGetKlass;  /**< the method to get pointer to ML-KEM key data klass. */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataPbkdf2GetKlass;  /**< the method to get pointer to PBKDF2 key data klass. */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataRsaGetKlass;  /**< the method to get pointer to RSA key data klass. */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataSLHDSAGetKlass;  /**< the method to get pointer to SLH-DSA key data klass. */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataEdDSAGetKlass;  /**< the method to get pointer to EdDSA key data klass. */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataXdhGetKlass;  /**< the method to get pointer to XDH key data klass. */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataX509GetKlass;  /**< the method to get pointer to X509 key data klass. */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataRawX509CertGetKlass;  /**< the method to get pointer to raw X509 cert key data klass. */
    xmlSecCryptoKeyDataGetKlassMethod            keyDataDEREncodedKeyValueGetKlass;  /**< the method to get pointer to DER encoded key value key data klass. */

    /* Key data store ids */
    xmlSecCryptoKeyDataStoreGetKlassMethod       x509StoreGetKlass;  /**< the method to get pointer to X509 key data store klass. */

    /* Crypto transforms ids */
    xmlSecCryptoTransformGetKlassMethod          transformAes128CbcGetKlass;  /**< the method to get pointer to AES 128 CBC encryption transform. */
    xmlSecCryptoTransformGetKlassMethod          transformAes192CbcGetKlass;  /**< the method to get pointer to AES 192 CBC encryption transform. */
    xmlSecCryptoTransformGetKlassMethod          transformAes256CbcGetKlass;  /**< the method to get pointer to AES 256 CBC encryption transform. */
    xmlSecCryptoTransformGetKlassMethod          transformAes128GcmGetKlass;  /**< the method to get pointer to AES 128 GCM encryption transform. */
    xmlSecCryptoTransformGetKlassMethod          transformAes192GcmGetKlass;  /**< the method to get pointer to AES 192 GCM encryption transform. */
    xmlSecCryptoTransformGetKlassMethod          transformAes256GcmGetKlass;  /**< the method to get pointer to AES 256 GCM encryption transform. */

    xmlSecCryptoTransformGetKlassMethod          transformKWAes128GetKlass;  /**< the method to get pointer to AES 128 key wrapper transform. */
    xmlSecCryptoTransformGetKlassMethod          transformKWAes192GetKlass;  /**< the method to get pointer to AES 192 key wrapper transform. */
    xmlSecCryptoTransformGetKlassMethod          transformKWAes256GetKlass;  /**< the method to get pointer to AES 256 key wrapper transform. */

    xmlSecCryptoTransformGetKlassMethod          transformCamellia128CbcGetKlass;  /**< the method to get pointer to Camellia 128 CBC encryption transform. */
    xmlSecCryptoTransformGetKlassMethod          transformCamellia192CbcGetKlass;  /**< the method to get pointer to Camellia 192 CBC encryption transform. */
    xmlSecCryptoTransformGetKlassMethod          transformCamellia256CbcGetKlass;  /**< the method to get pointer to Camellia 256 CBC encryption transform. */

    xmlSecCryptoTransformGetKlassMethod          transformKWCamellia128GetKlass;  /**< the method to get pointer to Camellia 128 key wrapper transform. */
    xmlSecCryptoTransformGetKlassMethod          transformKWCamellia192GetKlass;  /**< the method to get pointer to Camellia 192 key wrapper transform. */
    xmlSecCryptoTransformGetKlassMethod          transformKWCamellia256GetKlass;  /**< the method to get pointer to Camellia 256 key wrapper transform. */

    xmlSecCryptoTransformGetKlassMethod          transformChaCha20GetKlass;  /**< the method to get pointer to ChaCha20 stream cipher encryption transform. */
    xmlSecCryptoTransformGetKlassMethod          transformChaCha20Poly1305GetKlass;  /**< the method to get pointer to ChaCha20-Poly1305 AEAD encryption transform. */

    xmlSecCryptoTransformGetKlassMethod          transformConcatKdfGetKlass;  /**< the method to get pointer to ConcatKDF KDF transform. */

    xmlSecCryptoTransformGetKlassMethod          transformDes3CbcGetKlass;  /**< the method to get pointer to Triple DES encryption transform. */
    xmlSecCryptoTransformGetKlassMethod          transformKWDes3GetKlass;  /**< the method to get pointer to Triple DES key wrapper transform. */

    xmlSecCryptoTransformGetKlassMethod          transformDhEsGetKlass;  /**< the method to get pointer to DH-ES key agreement transform. */

    xmlSecCryptoTransformGetKlassMethod          transformDsaSha1GetKlass;  /**< the method to get pointer to DSA-SHA1 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformDsaSha256GetKlass;  /**< the method to get pointer to DSA-SHA2-256 signature transform. */

    xmlSecCryptoTransformGetKlassMethod          transformEcdhGetKlass;  /**< the method to get pointer to ECDH key agreement transform. */

    xmlSecCryptoTransformGetKlassMethod          transformEcdsaRipemd160GetKlass;  /**< the method to get pointer to ECDSA-RIPEMD160 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformEcdsaSha1GetKlass;  /**< the method to get pointer to ECDSA-SHA1 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformEcdsaSha224GetKlass;  /**< the method to get pointer to ECDSA-SHA2-224 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformEcdsaSha256GetKlass;  /**< the method to get pointer to ECDSA-SHA2-256 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformEcdsaSha384GetKlass;  /**< the method to get pointer to ECDSA-SHA2-384 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformEcdsaSha512GetKlass;  /**< the method to get pointer to ECDSA-SHA2-512 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformEcdsaSha3_224GetKlass;  /**< the method to get pointer to ECDSA-SHA3-224 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformEcdsaSha3_256GetKlass;  /**< the method to get pointer to ECDSA-SHA3-256 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformEcdsaSha3_384GetKlass;  /**< the method to get pointer to ECDSA-SHA3-384 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformEcdsaSha3_512GetKlass;  /**< the method to get pointer to ECDSA-SHA3-512 signature transform. */

    xmlSecCryptoTransformGetKlassMethod          transformGost2001GostR3411_94GetKlass;  /**< the method to get pointer to GOST 2001 - GOST R 34.11-94 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformGostR3410_2012GostR3411_2012_256GetKlass;  /**< the method to get pointer to GOST R 34.10-2012 - GOST R 34.11-2012 256 bit transform. */
    xmlSecCryptoTransformGetKlassMethod          transformGostR3410_2012GostR3411_2012_512GetKlass;  /**< the method to get pointer to GOST R 34.10-2012 - GOST R 34.11-2012 512 bit transform. */

    xmlSecCryptoTransformGetKlassMethod          transformGostR3411_94GetKlass;  /**< the method to get pointer to GOST R 34.11-94 transform. */
    xmlSecCryptoTransformGetKlassMethod          transformGostR3411_2012_256GetKlass;  /**< the method to get pointer to GOST R 34.11-2012 256 bit transform. */
    xmlSecCryptoTransformGetKlassMethod          transformGostR3411_2012_512GetKlass;  /**< the method to get pointer to GOST R 34.11-2012 512 bit transform. */


    xmlSecCryptoTransformGetKlassMethod          transformHkdfGetKlass;  /**< the method to get pointer to HKDF KDF transform. */

    xmlSecCryptoTransformGetKlassMethod          transformHmacMd5GetKlass;  /**< the method to get pointer to HMAC-MD5 transform. */
    xmlSecCryptoTransformGetKlassMethod          transformHmacRipemd160GetKlass;  /**< the method to get pointer to HMAC-RIPEMD160 transform. */
    xmlSecCryptoTransformGetKlassMethod          transformHmacSha1GetKlass;  /**< the method to get pointer to HMAC-SHA1 transform. */
    xmlSecCryptoTransformGetKlassMethod          transformHmacSha224GetKlass;  /**< the method to get pointer to HMAC-SHA224 transform. */
    xmlSecCryptoTransformGetKlassMethod          transformHmacSha256GetKlass;  /**< the method to get pointer to HMAC-SHA256 transform. */
    xmlSecCryptoTransformGetKlassMethod          transformHmacSha384GetKlass;  /**< the method to get pointer to HMAC-SHA384 transform. */
    xmlSecCryptoTransformGetKlassMethod          transformHmacSha512GetKlass;  /**< the method to get pointer to HMAC-SHA512 transform. */

    xmlSecCryptoTransformGetKlassMethod          transformMLDSA44GetKlass;  /**< the method to get pointer to ML-DSA-44 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformMLDSA65GetKlass;  /**< the method to get pointer to ML-DSA-65 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformMLDSA87GetKlass;  /**< the method to get pointer to ML-DSA-87 signature transform. */

    xmlSecCryptoTransformGetKlassMethod          transformMLKEM512GetKlass;  /**< the method to get pointer to ML-KEM-512 key transport transform. */
    xmlSecCryptoTransformGetKlassMethod          transformMLKEM768GetKlass;  /**< the method to get pointer to ML-KEM-768 key transport transform. */
    xmlSecCryptoTransformGetKlassMethod          transformMLKEM1024GetKlass;  /**< the method to get pointer to ML-KEM-1024 key transport transform. */

    xmlSecCryptoTransformGetKlassMethod          transformMd5GetKlass;  /**< the method to get pointer to MD5 digest transform. */
    xmlSecCryptoTransformGetKlassMethod          transformPbkdf2GetKlass;  /**< the method to get pointer to PBKDF2 KDF transform. */
    xmlSecCryptoTransformGetKlassMethod          transformRipemd160GetKlass;  /**< the method to get pointer to RIPEMD160 digest transform. */

    xmlSecCryptoTransformGetKlassMethod          transformRsaMd5GetKlass;  /**< the method to get pointer to RSA-MD5 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformRsaRipemd160GetKlass;  /**< the method to get pointer to RSA-RIPEMD160 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformRsaSha1GetKlass;  /**< the method to get pointer to RSA-SHA1 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformRsaSha224GetKlass;  /**< the method to get pointer to RSA-SHA2-224 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformRsaSha256GetKlass;  /**< the method to get pointer to RSA-SHA2-256 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformRsaSha384GetKlass;  /**< the method to get pointer to RSA-SHA2-384 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformRsaSha512GetKlass;  /**< the method to get pointer to RSA-SHA2-512 signature transform. */

    xmlSecCryptoTransformGetKlassMethod          transformRsaPssSha1GetKlass;  /**< the method to get pointer to RSA-PSS-SHA1 signature transform. */

    xmlSecCryptoTransformGetKlassMethod          transformRsaPssSha224GetKlass;  /**< the method to get pointer to RSA-PSS-SHA2-224 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformRsaPssSha256GetKlass;  /**< the method to get pointer to RSA-PSS-SHA2-256 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformRsaPssSha384GetKlass;  /**< the method to get pointer to RSA-PSS-SHA2-384 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformRsaPssSha512GetKlass;  /**< the method to get pointer to RSA-PSS-SHA2-512 signature transform. */

    xmlSecCryptoTransformGetKlassMethod          transformRsaPssSha3_224GetKlass;  /**< the method to get pointer to RSA-PSS-SHA3-224 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformRsaPssSha3_256GetKlass;  /**< the method to get pointer to RSA-PSS-SHA3-256 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformRsaPssSha3_384GetKlass;  /**< the method to get pointer to RSA-PSS-SHA3-384 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformRsaPssSha3_512GetKlass;  /**< the method to get pointer to RSA-PSS-SHA3-512 signature transform. */

    xmlSecCryptoTransformGetKlassMethod          transformRsaPkcs1GetKlass;  /**< the method to get pointer to RSA-PKCS1 key transport transform. */
    xmlSecCryptoTransformGetKlassMethod          transformRsaOaepGetKlass;  /**< the method to get pointer to RSA-OAEP key transport transform (XMLEnc 1.0). */
    xmlSecCryptoTransformGetKlassMethod          transformRsaOaepEnc11GetKlass;  /**< the method to get pointer to RSA-OAEP key transport transform (XMLEnc 1.1). */

    xmlSecCryptoTransformGetKlassMethod          transformSLHDSA_SHA2_128fGetKlass;  /**< the method to get pointer to SLH-DSA-SHA2-128f signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformSLHDSA_SHA2_128sGetKlass;  /**< the method to get pointer to SLH-DSA-SHA2-128s signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformSLHDSA_SHA2_192fGetKlass;  /**< the method to get pointer to SLH-DSA-SHA2-192f signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformSLHDSA_SHA2_192sGetKlass;  /**< the method to get pointer to SLH-DSA-SHA2-192s signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformSLHDSA_SHA2_256fGetKlass;  /**< the method to get pointer to SLH-DSA-SHA2-256f signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformSLHDSA_SHA2_256sGetKlass;  /**< the method to get pointer to SLH-DSA-SHA2-256s signature transform. */

    xmlSecCryptoTransformGetKlassMethod          transformEdDSAEd25519GetKlass;  /**< the method to get pointer to EdDSA-Ed25519 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformEdDSAEd25519ctxGetKlass;  /**< the method to get pointer to EdDSA-Ed25519ctx signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformEdDSAEd25519phGetKlass;  /**< the method to get pointer to EdDSA-Ed25519ph signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformEdDSAEd448GetKlass;  /**< the method to get pointer to EdDSA-Ed448 signature transform. */
    xmlSecCryptoTransformGetKlassMethod          transformEdDSAEd448phGetKlass;  /**< the method to get pointer to EdDSA-Ed448ph signature transform. */

    xmlSecCryptoTransformGetKlassMethod          transformSha1GetKlass;  /**< the method to get pointer to SHA1 digest transform. */

    xmlSecCryptoTransformGetKlassMethod          transformSha224GetKlass;  /**< the method to get pointer to SHA2-224 digest transform. */
    xmlSecCryptoTransformGetKlassMethod          transformSha256GetKlass;  /**< the method to get pointer to SHA2-256 digest transform. */
    xmlSecCryptoTransformGetKlassMethod          transformSha384GetKlass;  /**< the method to get pointer to SHA2-384 digest transform. */
    xmlSecCryptoTransformGetKlassMethod          transformSha512GetKlass;  /**< the method to get pointer to SHA2-512 digest transform. */

    xmlSecCryptoTransformGetKlassMethod          transformSha3_224GetKlass;  /**< the method to get pointer to SHA3-224 digest transform. */
    xmlSecCryptoTransformGetKlassMethod          transformSha3_256GetKlass;  /**< the method to get pointer to SHA3-256 digest transform. */
    xmlSecCryptoTransformGetKlassMethod          transformSha3_384GetKlass;  /**< the method to get pointer to SHA3-384 digest transform. */
    xmlSecCryptoTransformGetKlassMethod          transformSha3_512GetKlass;  /**< the method to get pointer to SHA3-512 digest transform. */

    xmlSecCryptoTransformGetKlassMethod          transformX25519GetKlass;  /**< the method to get pointer to X25519 key agreement transform. */
    xmlSecCryptoTransformGetKlassMethod          transformX448GetKlass;  /**< the method to get pointer to X448 key agreement transform. */

    /* High-level routines for the xmlsec command-line utility */
    xmlSecCryptoAppInitMethod                    cryptoAppInit;  /**< the default crypto engine initialization method. */
    xmlSecCryptoAppShutdownMethod                cryptoAppShutdown;  /**< the default crypto engine shutdown method. */
    xmlSecCryptoAppDefaultKeysMngrInitMethod     cryptoAppDefaultKeysMngrInit;  /**< the default keys manager init method. */
    xmlSecCryptoAppDefaultKeysMngrAdoptKeyMethod cryptoAppDefaultKeysMngrAdoptKey;  /**< the default keys manager adopt key method. */
    xmlSecCryptoAppDefaultKeysMngrVerifyKeyMethod cryptoAppDefaultKeysMngrVerifyKey;  /**< the default keys manager verify key method. */
    xmlSecCryptoAppDefaultKeysMngrLoadMethod     cryptoAppDefaultKeysMngrLoad;  /**< the default keys manager load method. */
    xmlSecCryptoAppDefaultKeysMngrSaveMethod     cryptoAppDefaultKeysMngrSave;  /**< the default keys manager save method. */
    xmlSecCryptoAppKeysMngrCertLoadMethod        cryptoAppKeysMngrCertLoad;  /**< the default keys manager file cert load method. */
    xmlSecCryptoAppKeysMngrCertLoadMemoryMethod  cryptoAppKeysMngrCertLoadMemory;  /**< the default keys manager memory cert load method. */
    xmlSecCryptoAppKeysMngrCrlLoadMethod         cryptoAppKeysMngrCrlLoad;  /**< the default keys manager file crl load method. */
    xmlSecCryptoAppKeysMngrCrlLoadAndVerifyMethod cryptoAppKeysMngrCrlLoadAndVerify;  /**< the default keys manager file crl load and verify method. */
    xmlSecCryptoAppKeysMngrCrlLoadMemoryMethod   cryptoAppKeysMngrCrlLoadMemory;  /**< the default keys manager memory crl load method. */
    xmlSecCryptoAppKeyLoadMethod                 cryptoAppKeyLoad XMLSEC_DEPRECATED_MEMBER;  /**< DEPRECATED: the key file load method. Use cryptoAppKeyLoadEx instead. */
    xmlSecCryptoAppKeyLoadExMethod               cryptoAppKeyLoadEx;  /**< the key file load method (with expected key type). */
    xmlSecCryptoAppKeyLoadMemoryMethod           cryptoAppKeyLoadMemory;  /**< the memory key load method. */
    xmlSecCryptoAppPkcs12LoadMethod              cryptoAppPkcs12Load;  /**< the pkcs12 file load method. */
    xmlSecCryptoAppPkcs12LoadMemoryMethod        cryptoAppPkcs12LoadMemory;  /**< the memory pkcs12 load method. */
    xmlSecCryptoAppKeyCertLoadMethod             cryptoAppKeyCertLoad;  /**< the cert file load method. */
    xmlSecCryptoAppKeyCertLoadMemoryMethod       cryptoAppKeyCertLoadMemory;  /**< the memory cert load method. */
    void*                                        cryptoAppDefaultPwdCallback;  /**< the default password callback. */
};

/**
 * @brief Macro used to signal unused function parameters
 */
#ifndef XMLSEC_ATTRIBUTE_UNUSED
#if defined(__GNUC__) || defined(__clang__)
#define XMLSEC_ATTRIBUTE_UNUSED __attribute__((unused))
#else  /*  defined(__GNUC__) || defined(__clang__) */
#define XMLSEC_ATTRIBUTE_UNUSED
#endif /*  defined(__GNUC__) || defined(__clang__) */
#endif  /* XMLSEC_ATTRIBUTE_UNUSED */

/**
 * @brief Macro used to signal unused function parameters or unused variables.
 * @param param the parameter or variable without references.
 */
#ifndef XMLSEC_UNREFERENCED
#define XMLSEC_UNREFERENCED(param)   ((void)(param))
#endif /* XMLSEC_UNREFERENCED */

/******************************************************************************
 *
 * Various constants used throughout the XMLSec library. All these constants
 * are defined with reasonable default values but can be overridden at compile
 * time using -D&lt;CONSTANT_NAME&gt;=&lt;value&gt; CFLAGS or similar mechanisms.
 *
 *****************************************************************************/

/**
 * @brief The maximum size (in bytes) of a BN value converted to a string
 * for the #xmlSecBnToString function.
 * @details The BN string conversion routines process the input byte by byte
 * and the total cost grows with the square of the BN size. The actual usage
 * in the XMLSec library is limited to writing X509 serial numbers, whose
 * length is limited to 20 octets (160 bits) by RFC 5280.
 */
#ifndef XMLSEC_BN_TO_STRING_MAX_SIZE
#define XMLSEC_BN_TO_STRING_MAX_SIZE                            ((xmlSecSize)256)
#endif /* XMLSEC_BN_TO_STRING_MAX_SIZE */

/**
 * @brief The maximum length of the input string for the #xmlSecBnFromString function.
 * @details The BN string parsing routines process the input digit by digit and
 * the total cost grows with the square of the string length. The actual
 * usage in the XMLSec library is limited to parsing X509 serial numbers,
 * whose length is limited to 20 octets (160 bits) by RFC 5280.
 *
 * The default value is the number of characters of the longest string
 * #xmlSecBnToString produces for a BN of #XMLSEC_BN_TO_STRING_MAX_SIZE bytes
 * (the smallest supported base, 2, needs 8 characters per byte), so that every
 * string the library writes can be read back in any supported base. Note that
 * the reverse is not true: a string of this length in a base greater than 2 can
 * describe a value that needs more than #XMLSEC_BN_TO_STRING_MAX_SIZE bytes and
 * #xmlSecBnToString will reject such a value.
 */
#ifndef XMLSEC_BN_FROM_STRING_MAX_LEN
#define XMLSEC_BN_FROM_STRING_MAX_LEN                            (XMLSEC_BN_TO_STRING_MAX_SIZE * 8)
#endif /* XMLSEC_BN_FROM_STRING_MAX_LEN */

/**
 * @brief The default max number of &lt;dsig:KeyInfo/&gt; child elements.
 * @details This limit is applied when reading &lt;dsig:KeyInfo/&gt; elements to prevent
 * excessive processing of child elements. The default max number of &lt;dsig:KeyInfo/&gt; child
 * elements processed when reading is 10 but it can be changed at compile time or
 * at runtime by setting the maxKeyInfoChildren field of the xmlSecKeyInfoCtx struct.
 * Note: 0 disables the limit.
 */
#if !defined(XMLSEC_KEYINFO_DEFAULT_MAX_KEYINFO_CHILDREN)
#define XMLSEC_KEYINFO_DEFAULT_MAX_KEYINFO_CHILDREN             10
#endif /* !defined(XMLSEC_KEYINFO_DEFAULT_MAX_KEYINFO_CHILDREN) */

/**
 * @brief The default max number of &lt;dsig:X509Data/&gt; child elements.
 * @details This limit is applied when reading &lt;dsig:X509Data/&gt; elements to prevent
 * excessive processing of child elements. The default max number of &lt;dsig:X509Data/&gt; child
 * elements processed when reading is 10 but it can be changed at compile time or
 * at runtime by setting the maxX509DataChildren field of the xmlSecKeyInfoCtx struct.
 * Note: 0 disables the limit.
 */
#if !defined(XMLSEC_KEYINFO_DEFAULT_MAX_X509DATA_CHILDREN)
#define XMLSEC_KEYINFO_DEFAULT_MAX_X509DATA_CHILDREN            10
#endif /* !defined(XMLSEC_KEYINFO_DEFAULT_MAX_X509DATA_CHILDREN) */

/**
 * @brief The default max recursion level for &lt;dsig11:KeyInfoReference/&gt; elements.
 * @details The default max recursion level when processing &lt;dsig11:KeyInfoReference/&gt; element
 * is 1 but it can be changed at compile time or at runtime by
 * setting the maxKeyInfoReferenceLevel field of the xmlSecKeyInfoCtx struct.
 */
#if !defined(XMLSEC_KEYINFO_DEFAULT_MAX_KEYINFO_REFERENCE_LEVEL)
#define XMLSEC_KEYINFO_DEFAULT_MAX_KEYINFO_REFERENCE_LEVEL      1
#endif /* !defined(XMLSEC_KEYINFO_DEFAULT_MAX_KEYINFO_REFERENCE_LEVEL) */

/**
 * @brief The default max recursion level for &lt;dsig:RetrievalMethod/&gt; elements.
 * @details The default max recursion level when processing &lt;dsig:RetrievalMethod/&gt; element
 * is 1 but it can be changed at compile or at runtime by  setting the maxRetrievalMethodLevel
 * field of the xmlSecKeyInfoCtx struct.
 */
#if !defined(XMLSEC_KEYINFO_DEFAULT_MAX_RETRIEVAL_METHOD_LEVEL)
#define XMLSEC_KEYINFO_DEFAULT_MAX_RETRIEVAL_METHOD_LEVEL       1
#endif /* !defined(XMLSEC_KEYINFO_DEFAULT_MAX_RETRIEVAL_METHOD_LEVEL) */

#ifndef XMLSEC_NO_XMLENC
/**
 * @brief The default max recursion level for &lt;enc:EncryptedKey/&gt;, &lt;enc11:DerivedKey/&gt;
 * or &lt;enc:AgreementMethod/&gt; elements.
 * @details The default max recursion level when processing &lt;enc:EncryptedKey/&gt;,
 * &lt;enc11:DerivedKey/&gt; or &lt;enc:AgreementMethod/&gt; elements is 1 but it can be
 * changed at compile or at runtime by setting the maxEncryptedKeyLevel field of
 * the xmlSecKeyInfoCtx struct.
 */
#if !defined(XMLSEC_KEYINFO_DEFAULT_MAX_ENCRYPTED_KEY_LEVEL)
#define XMLSEC_KEYINFO_DEFAULT_MAX_ENCRYPTED_KEY_LEVEL          1
#endif /* !defined(XMLSEC_KEYINFO_DEFAULT_MAX_ENCRYPTED_KEY_LEVEL) */
#endif /* XMLSEC_NO_XMLENC */

/**
 * @brief The max number of the SourceId values collected from the
 * &lt;mdssi:RelationshipReference/&gt; elements of a relationship transform.
 * @details Every &lt;Relationship&gt; element of the document being transformed
 * is looked up in the SourceId list, so the total lookup cost grows with the
 * product of the number of SourceId values and the number of Relationship
 * elements, both controlled by the attacker. Each accepted
 * &lt;mdssi:RelationshipReference/&gt; element contributes exactly one SourceId
 * value, so this limit also caps the number of such elements processed from
 * the transform definition. Real-world signed packages reference only a
 * handful of relationships, so the default limit of 100 is generous.
 */
#ifndef XMLSEC_RELATIONSHIP_MAX_SOURCE_IDS
#define XMLSEC_RELATIONSHIP_MAX_SOURCE_IDS                      ((xmlSecSize)100)
#endif /* XMLSEC_RELATIONSHIP_MAX_SOURCE_IDS */

#ifndef XMLSEC_NO_X509
/**
 * @brief The default max certificate chain length.
 * @details The default max certificate chain length is 9 but it can be changed at compile
 * or at runtime by setting the certsVerificationDepth field of the xmlSecKeyInfoCtx struct.
 */
#if !defined(XMLSEC_KEYINFO_DEFAULT_MAX_CERT_VERIFICATION_DEPTH)
#define XMLSEC_KEYINFO_DEFAULT_MAX_CERT_VERIFICATION_DEPTH      9
#endif /* !defined(XMLSEC_KEYINFO_DEFAULT_MAX_CERT_VERIFICATION_DEPTH) */
#endif /* XMLSEC_NO_X509 */

/**
 * @brief The default max total number of &lt;dsig:Reference/&gt; elements per signature.
 * @details This limit is applied when processing &lt;dsig:Signature/&gt; elements to prevent
 * excessive processing of references: it covers both the &lt;dsig:SignedInfo/&gt; and the
 * &lt;dsig:Manifest/&gt; references. The default max total number of references processed
 * per signature is 10 but it can be changed at compile time or at runtime by setting
 * the maxReferences field of the xmlSecDSigCtx struct.
 * Note: 0 disables the limit.
 */
#if !defined(XMLSEC_DSIG_CTX_DEFAULT_MAX_REFERENCES)
#define XMLSEC_DSIG_CTX_DEFAULT_MAX_REFERENCES                  10
#endif /* !defined(XMLSEC_DSIG_CTX_DEFAULT_MAX_REFERENCES) */

/**
 * @brief The default binary chunk size for transform contexts.
 * @details The default binary chunk size is 64 KB but it can be changed at compile
 * time or at runtime using the #xmlSecTransformCtxSetDefaultBinaryChunkSize function.
 */
#if !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_BINARY_CHUNK_SIZE)
#define XMLSEC_TRANSFORM_CTX_DEFAULT_BINARY_CHUNK_SIZE          ((xmlSecSize)64*1024)
#endif /* !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_BINARY_CHUNK_SIZE) */

/**
 * @brief The default maximum depth for transform contexts.
 * @details The default max depth is 16 levels but it can be changed at compile
 * time or at runtime using the #xmlSecTransformCtxSetDefaultMaxDepth function.
 */
#if !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_DEPTH)
#define XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_DEPTH                  16u
#endif /* !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_DEPTH) */

/**
 * @brief The default limit on the total number of bytes read from a uri for transform contexts.
 * @details By default the limit is disabled (0) because many applications read large documents
 * from a uri. It can be changed at compile time or at runtime using the
 * #xmlSecTransformCtxSetDefaultUriReadBytesLimit function.
 * Note: 0 means unlimited.
 */
#if !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_URI_READ_BYTES_LIMIT)
#define XMLSEC_TRANSFORM_CTX_DEFAULT_URI_READ_BYTES_LIMIT       ((xmlSecSize)0)
#endif /* !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_URI_READ_BYTES_LIMIT) */

/**
 * @brief The default XPath operations limit for transform contexts.
 * @details The default XPath operations limit is 1000000 but it can be changed at compile
 * time or at runtime using the #xmlSecTransformCtxSetDefaultXpathOpsLimit function.
 * Note: 0 means unlimited.
 */
#if !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_XPATH_OPS_LIMIT)
#define XMLSEC_TRANSFORM_CTX_DEFAULT_XPATH_OPS_LIMIT            ((xmlSecSize)1000000)
#endif /* !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_XPATH_OPS_LIMIT) */

/**
 * @brief The default max number of &lt;dsig:Transforms/&gt; child elements for transform contexts.
 * @details The default max number of Transforms child elements (ie &lt;dsig:Transform/&gt; elements)
 * is 10 but it can be changed at compile time or at runtime using the
 * #xmlSecTransformCtxSetDefaultMaxTransforms function.
 * Note: 0 disables the limit.
 */
#if !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_TRANSFORMS_CHILDREN)
#define XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_TRANSFORMS_CHILDREN    ((xmlSecSize)10)
#endif /* !defined(XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_TRANSFORMS_CHILDREN) */


/******************************************************************************
 *
 * Helpers to convert from void* to function pointer, this silences
 * the gcc warning
 *
 *     warning: ISO C forbids conversion of object pointer to function
 *     pointer type
 *
 * The workaround is to declare a union that does the conversion. Note that
 * the C standard does not guarantee that object pointers and function
 * pointers have the same representation, so this is technically undefined
 * behavior; in practice it works on all supported platforms.
 *
 *****************************************************************************/

/**
 * @brief Declares helper functions to convert void* to function pointer.
 * @details Macro declares helper functions to convert from "void *" pointer to
 * function pointer.
 * @param func_type the function type.
 */
#define XMLSEC_PTR_TO_FUNC_IMPL(func_type) \
    union xmlSecPtrToFuncUnion_ ##func_type { \
        void *ptr; \
        func_type * func; \
    } ; \
    static func_type * xmlSecPtrToFunc_ ##func_type(void * ptr) { \
         union xmlSecPtrToFuncUnion_ ##func_type x; \
         x.ptr = ptr; \
         return (x.func); \
    }

/**
 * @brief Converts a void* pointer to a function pointer.
 * @details Macro converts from "void*" pointer to "func_type" function pointer.
 * @param func_type the function type.
 * @param ptr the "void*" pointer to be converted.
 */
#define XMLSEC_PTR_TO_FUNC(func_type, ptr) \
    xmlSecPtrToFunc_ ##func_type((ptr))

/**
 * @brief Declares helper functions to convert function pointer to void*.
 * @details Macro declares helper functions to convert from function pointer to
 * "void *" pointer.
 * @param func_type the function type.
 */
#define XMLSEC_FUNC_TO_PTR_IMPL(func_type) \
    union xmlSecFuncToPtrUnion_ ##func_type { \
        void *ptr; \
        func_type * func; \
    } ; \
    static void * xmlSecFuncToPtr_ ##func_type(func_type * func) { \
         union xmlSecFuncToPtrUnion_ ##func_type x; \
         x.func = func; \
         return (x.ptr); \
    }

/**
 * @brief Converts a function pointer to a void* pointer.
 * @details Macro converts from "func_type" function pointer to "void*" pointer.
 * @param func_type the function type.
 * @param func the "func_type" function pointer to be converted.
 */
#define XMLSEC_FUNC_TO_PTR(func_type, func) \
    xmlSecFuncToPtr_ ##func_type((func))


/**
 * @brief Flag: dsig:X509Certificate node found or written back.
 * @details &lt;dsig:X509Certificate/&gt; node found or would be written back.
 */
#define XMLSEC_X509DATA_CERTIFICATE_NODE                        0x00000001
/**
 * @brief Flag: dsig:X509SubjectName node found or written back.
 * @details &lt;dsig:X509SubjectName/&gt; node found or would be written back.
 */
#define XMLSEC_X509DATA_SUBJECTNAME_NODE                        0x00000002
/**
 * @brief Flag: dsig:X509IssuerSerial node found or written back.
 * @details &lt;dsig:X509IssuerSerial/&gt; node found or would be written back.
 */
#define XMLSEC_X509DATA_ISSUERSERIAL_NODE                       0x00000004
/**
 * @brief Flag: dsig:X509SKI node found or written back.
 * @details &lt;dsig:X509SKI/&gt; node found or would be written back.
 */
#define XMLSEC_X509DATA_SKI_NODE                                0x00000008
/**
 * @brief Flag: dsig:X509CRL node found or written back.
 * @details &lt;dsig:X509CRL/&gt; node found or would be written back.
 */
#define XMLSEC_X509DATA_CRL_NODE                                0x00000010
/**
 * @brief Flag: dsig:X509Digest node found or written back.
 * @details &lt;dsig:X509Digest/&gt; node found or would be written back.
 */
#define XMLSEC_X509DATA_DIGEST_NODE                             0x00000020

/**
 * @brief Default set of nodes to write for an empty X509Data template.
 * @details Default set of nodes to write in case of empty
 * &lt;dsig:X509Data/&gt; node template.
 */
#define XMLSEC_X509DATA_DEFAULT \
        (XMLSEC_X509DATA_CERTIFICATE_NODE | XMLSEC_X509DATA_CRL_NODE)



/**
 * @brief The bit shift used to derive the "node present and not empty" flag bits from the node flags.
 */
#define XMLSEC_X509DATA_SHIFT_IF_NOT_EMPTY                      16


/* helper macros */
#define XMLSEC_X509DATA_HAS_EMPTY_NODE(content, flag)       ( ((content) & (flag)) != 0 )
#define XMLSEC_X509DATA_HAS_NON_EMPTY_NODE(content, flag)   ( ((content) & ((flag) << XMLSEC_X509DATA_SHIFT_IF_NOT_EMPTY)) != 0 )
#define XMLSEC_X509DATA_HAS_NODE(content, flag)             ( XMLSEC_X509DATA_HAS_EMPTY_NODE(content, flag) || XMLSEC_X509DATA_HAS_NON_EMPTY_NODE(content, flag))

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_PRIVATE_H */
