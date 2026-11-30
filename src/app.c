/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_app
 * @brief High-level helper functions for application integration.
 * @note All the @c *GetKlass() functions in this module return klass ids
 * (#xmlSecKeyDataId, #xmlSecKeyDataStoreId or #xmlSecTransformId) pointing
 * to structures owned by the loaded crypto back-end. Like the default
 * password callback (see xmlSecCryptoAppGetDefaultPwdCallback()), such
 * klass ids are only guaranteed to be valid while the crypto back-end
 * remains loaded and MUST NOT be stored across crypto shutdown or a call
 * to xmlSecCryptoDLUnloadLibrary(), otherwise they may become dangling
 * pointers.
 */
#include "globals.h"

#ifndef XMLSEC_NO_CRYPTO_DYNAMIC_LOADING

#include <xmlsec/xmlsec.h>
#include <xmlsec/app.h>
#include <xmlsec/dl.h>
#include <xmlsec/keysdata.h>
#include <xmlsec/keys.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/transforms.h>
#include <xmlsec/private.h>
#include <xmlsec/errors.h>

static const char missingMethodError[] = "Crypto library was not loaded or the method is missing in the dynamically loaded library: %s";

/******************************************************************************
 *
 * Crypto Init/shutdown
 *
 *****************************************************************************/
/**
 * @brief Initializes the XMLSec crypto engine.
 * @details XMLSec library specific crypto engine initialization.
 *
 * Note: The application SHOULD NOT initialize the XML Security Library
 * more than once per process.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecCryptoInit(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->cryptoInit == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "cryptoInit");
        return(-1);
    }

    return(functions->cryptoInit());
}

/**
 * @brief Shuts down the XMLSec crypto engine.
 * @details XMLSec library specific crypto engine shutdown.
 *
 * Note: Once this function has been called it might be
 * impossible to reinitialize the library correctly.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecCryptoShutdown(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->cryptoShutdown == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "cryptoShutdown");
        return(-1);
    }

    return(functions->cryptoShutdown());
}

/**
 * @brief Initializes the keys manager with xmlsec-crypto library data.
 * @details Initializes @p mngr with xmlsec-crypto library specific data.
 * @param mngr the pointer to keys manager.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecCryptoKeysMngrInit(xmlSecKeysMngrPtr mngr) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->cryptoKeysMngrInit == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "cryptoKeysMngrInit");
        return(-1);
    }

    return(functions->cryptoKeysMngrInit(mngr));
}

/******************************************************************************
 *
 * Key data ids
 *
 * Note: the returned klass ids point to structures owned by the loaded
 * crypto back-end; do not store them across crypto shutdown or crypto
 * library unload (see xmlSecCryptoDLUnloadLibrary()).
 *
 *****************************************************************************/
/**
 * @brief The AES key data klass.
 * @return AES key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the AES key data
 * klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataAesGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataAesGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataAesGetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataAesGetKlass());
}

/**
 * @brief The Camellia key data klass.
 * @return Camellia key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the Camellia key data
 * klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataCamelliaGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataCamelliaGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataCamelliaGetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataCamelliaGetKlass());
}

/**
 * @brief The ChaCha20 key data klass.
 * @return ChaCha20 key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the ChaCha20 key data
 * klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataChaCha20GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataChaCha20GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataChaCha20GetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataChaCha20GetKlass());
}

/**
 * @brief The ConcatKDF key data klass.
 * @return ConcatKDF key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the ConcatKDF key data
 * klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataConcatKdfGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataConcatKdfGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataConcatKdfGetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataConcatKdfGetKlass());
}

/**
 * @brief The DES key data klass.
 * @return DES key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the DES key data
 * klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataDesGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataDesGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataDesGetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataDesGetKlass());
}

/**
 * @brief The DH key data klass.
 * @return DH key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the DH key data
 * klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataDhGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataDhGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataDhGetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataDhGetKlass());
}

/**
 * @brief The DSA key data klass.
 * @return DSA key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the DSA key data
 * klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataDsaGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataDsaGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataDsaGetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataDsaGetKlass());
}

/**
 * @brief The EC key data klass.
 * @return EC key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the EC key data
 * klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataEcGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataEcGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataEcGetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataEcGetKlass());
}

/**
 * @brief The GOST2001 key data klass.
 * @return GOST2001 key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the GOST2001 key data
 * klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataGost2001GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataGost2001GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataGost2001GetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataGost2001GetKlass());
}

/**
 * @brief The GOST R 34.10-2012 256 bit key data klass.
 * @return GOST R 34.10-2012 256 bit key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the GOST R 34.10-2012 256 bit key
 * data klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataGostR3410_2012_256GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataGostR3410_2012_256GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataGostR3410_2012_256GetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataGostR3410_2012_256GetKlass());
}

/**
 * @brief The GOST R 34.10-2012 512 bit key data klass.
 * @return GOST R 34.10-2012 512 bit key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the GOST R 34.10-2012 512 bit key
 * data klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataGostR3410_2012_512GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataGostR3410_2012_512GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataGostR3410_2012_512GetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataGostR3410_2012_512GetKlass());
}

/**
 * @brief The HMAC key data klass.
 * @return HMAC key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the HMAC key data
 * klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataHmacGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataHmacGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataHmacGetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataHmacGetKlass());
}

/**
 * @brief The HKDF key data klass.
 * @return HKDF key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the HKDF key data
 * klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataHkdfGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataHkdfGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataHkdfGetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataHkdfGetKlass());
}

/**
 * @brief The ML-DSA key data klass.
 * @return ML-DSA key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the ML-DSA key data
 * klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataMLDSAGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataMLDSAGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataMLDSAGetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataMLDSAGetKlass());
}

/**
 * @brief The ML-KEM key data klass.
 * @return ML-KEM key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the ML-KEM key data
 * klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataMLKEMGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataMLKEMGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataMLKEMGetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataMLKEMGetKlass());
}

/**
 * @brief The PBKDF2 key data klass.
 * @return PBKDF2 key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the PBKDF2 key data
 * klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataPbkdf2GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataPbkdf2GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataPbkdf2GetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataPbkdf2GetKlass());
}

/**
 * @brief The RSA key data klass.
 * @return RSA key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the RSA key data
 * klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataRsaGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataRsaGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataRsaGetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataRsaGetKlass());
}

/**
 * @brief The SLH-DSA key data klass.
 * @return SLH-DSA key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the SLH-DSA key data
 * klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataSLHDSAGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataSLHDSAGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataSLHDSAGetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataSLHDSAGetKlass());
}

/**
 * @brief The EdDSA key data klass.
 * @return EdDSA key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the EdDSA key data
 * klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataEdDSAGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataEdDSAGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataEdDSAGetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataEdDSAGetKlass());
}

/**
 * @brief The XDH key data klass.
 * @return XDH key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the XDH key data
 * klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataXdhGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataXdhGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataXdhGetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataXdhGetKlass());
}

/**
 * @brief The X509 key data klass.
 * @return X509 key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the X509 key data
 * klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataX509GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataX509GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataX509GetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataX509GetKlass());
}

/**
 * @brief The raw X509 cert key data klass.
 * @return raw X509 cert key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the raw X509 cert key data
 * klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataRawX509CertGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataRawX509CertGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataRawX509CertGetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataRawX509CertGetKlass());
}

/**
 * @brief The DEREncodedKeyValue key data klass.
 * @return DEREncodedKeyValue key data klass or NULL if an error occurs
 * (xmlsec-crypto library is not loaded or the DEREncodedKeyValue key data
 * klass is not implemented).
 */
xmlSecKeyDataId
xmlSecKeyDataDEREncodedKeyValueGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->keyDataDEREncodedKeyValueGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "keyDataDEREncodedKeyValueGetKlass");
        return(xmlSecKeyDataIdUnknown);
    }

    return(functions->keyDataDEREncodedKeyValueGetKlass());
}

/******************************************************************************
 *
 * Key data store ids
 *
 * Note: the returned klass ids point to structures owned by the loaded
 * crypto back-end; do not store them across crypto shutdown or crypto
 * library unload (see xmlSecCryptoDLUnloadLibrary()).
 *
 *****************************************************************************/
/**
 * @brief The X509 certificates key data store klass.
 * @return pointer to X509 certificates key data store klass or NULL if
 * an error occurs (xmlsec-crypto library is not loaded or the X509
 * certificates key data store klass is not implemented).
 */
xmlSecKeyDataStoreId
xmlSecX509StoreGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->x509StoreGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "x509StoreGetKlass");
        return(xmlSecKeyDataStoreIdUnknown);
    }

    return(functions->x509StoreGetKlass());
}

/******************************************************************************
 *
 * Crypto transforms ids
 *
 * Note: the returned klass ids point to structures owned by the loaded
 * crypto back-end; do not store them across crypto shutdown or crypto
 * library unload (see xmlSecCryptoDLUnloadLibrary()).
 *
 *****************************************************************************/
/**
 * @brief AES 128 CBC encryption transform klass.
 * @return pointer to AES 128 CBC encryption transform or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformAes128CbcGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformAes128CbcGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformAes128CbcGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformAes128CbcGetKlass());
}

/**
 * @brief AES 192 CBC encryption transform klass.
 * @return pointer to AES 192 CBC encryption transform or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformAes192CbcGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformAes192CbcGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformAes192CbcGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformAes192CbcGetKlass());
}

/**
 * @brief AES 256 CBC encryption transform klass.
 * @return pointer to AES 256 CBC encryption transform or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformAes256CbcGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformAes256CbcGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformAes256CbcGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformAes256CbcGetKlass());
}

/**
 * @brief AES 128 GCM encryption transform klass.
 * @return pointer to AES 128 GCM encryption transform or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformAes128GcmGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformAes128GcmGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformAes128GcmGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformAes128GcmGetKlass());
}

/**
 * @brief AES 192 GCM encryption transform klass.
 * @return pointer to AES 192 GCM encryption transform or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformAes192GcmGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformAes192GcmGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformAes192GcmGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformAes192GcmGetKlass());
}

/**
 * @brief AES 256 GCM encryption transform klass.
 * @return pointer to AES 256 GCM encryption transform or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformAes256GcmGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformAes256GcmGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformAes256GcmGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformAes256GcmGetKlass());
}

/**
 * @brief The AES-128 key wrapper transform klass.
 * @return AES-128 key wrapper transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformKWAes128GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformKWAes128GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformKWAes128GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformKWAes128GetKlass());
}

/**
 * @brief The AES-192 key wrapper transform klass.
 * @return AES-192 key wrapper transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformKWAes192GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformKWAes192GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformKWAes192GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformKWAes192GetKlass());
}

/**
 * @brief The AES-256 key wrapper transform klass.
 * @return AES-256 key wrapper transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformKWAes256GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformKWAes256GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformKWAes256GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformKWAes256GetKlass());
}

/**
 * @brief Camellia 128 CBC encryption transform klass.
 * @return pointer to Camellia 128 CBC encryption transform or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformCamellia128CbcGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformCamellia128CbcGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformCamellia128CbcGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformCamellia128CbcGetKlass());
}

/**
 * @brief Camellia 192 CBC encryption transform klass.
 * @return pointer to Camellia 192 CBC encryption transform or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformCamellia192CbcGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformCamellia192CbcGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformCamellia192CbcGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformCamellia192CbcGetKlass());
}

/**
 * @brief Camellia 256 CBC encryption transform klass.
 * @return pointer to Camellia 256 CBC encryption transform or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformCamellia256CbcGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformCamellia256CbcGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformCamellia256CbcGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformCamellia256CbcGetKlass());
}

/**
 * @brief Camellia 128 key wrapper transform klass.
 * @return pointer to Camellia 128 key wrapper transform or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformKWCamellia128GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformKWCamellia128GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformKWCamellia128GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformKWCamellia128GetKlass());
}

/**
 * @brief Camellia 192 key wrapper transform klass.
 * @return pointer to Camellia 192 key wrapper transform or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformKWCamellia192GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformKWCamellia192GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformKWCamellia192GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformKWCamellia192GetKlass());
}

/**
 * @brief Camellia 256 key wrapper transform klass.
 * @return pointer to Camellia 256 key wrapper transform or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformKWCamellia256GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformKWCamellia256GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformKWCamellia256GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformKWCamellia256GetKlass());
}

/**
 * @brief ChaCha20 stream cipher encryption transform klass.
 * @return pointer to ChaCha20 stream cipher encryption transform or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformChaCha20GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformChaCha20GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformChaCha20GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformChaCha20GetKlass());
}

/**
 * @brief ChaCha20-Poly1305 AEAD encryption transform klass.
 * @return pointer to ChaCha20-Poly1305 AEAD encryption transform or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformChaCha20Poly1305GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformChaCha20Poly1305GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformChaCha20Poly1305GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformChaCha20Poly1305GetKlass());
}

/**
 * @brief ConcatKDF key derivation transform klass.
 * @return pointer to ConcatKDF key derivation transform or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformConcatKdfGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformConcatKdfGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformConcatKdfGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformConcatKdfGetKlass());
}

/**
 * @brief Triple DES CBC encryption transform klass.
 * @return pointer to Triple DES encryption transform or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformDes3CbcGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformDes3CbcGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformDes3CbcGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformDes3CbcGetKlass());
}

/**
 * @brief The Triple DES key wrapper transform klass.
 * @return Triple DES key wrapper transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformKWDes3GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformKWDes3GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformKWDes3GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformKWDes3GetKlass());
}

/**
 * @brief DH-ES key agreement transform klass.
 * @return pointer to DH-ES key agreement transform or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformDhEsGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformDhEsGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformDhEsGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformDhEsGetKlass());
}

/**
 * @brief HKDF key derivation transform klass.
 * @return pointer to HKDF key derivation transform or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformHkdfGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformHkdfGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformHkdfGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformHkdfGetKlass());
}

/**
 * @brief The DSA-SHA1 signature transform klass.
 * @return DSA-SHA1 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformDsaSha1GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformDsaSha1GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformDsaSha1GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformDsaSha1GetKlass());
}

/**
 * @brief The DSA-SHA2-256 signature transform klass.
 * @return DSA-SHA2-256 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformDsaSha256GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformDsaSha256GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformDsaSha256GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformDsaSha256GetKlass());
}

/**
 * @brief ECDH key agreement transform klass.
 * @return pointer to ECDH key agreement transform or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformEcdhGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformEcdhGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformEcdhGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformEcdhGetKlass());
}

/**
 * @brief X25519 key agreement transform klass.
 * @return pointer to X25519 key agreement transform or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformX25519GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformX25519GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformX25519GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformX25519GetKlass());
}

/**
 * @brief X448 key agreement transform klass.
 * @return pointer to X448 key agreement transform or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformX448GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformX448GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformX448GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformX448GetKlass());
}

/**
 * @brief The ECDSA-SHA1 signature transform klass.
 * @return ECDSA-SHA1 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformEcdsaSha1GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformEcdsaSha1GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformEcdsaSha1GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformEcdsaSha1GetKlass());
}

/**
 * @brief The ECDSA-SHA2-224 signature transform klass.
 * @return ECDSA-SHA2-224 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformEcdsaSha224GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformEcdsaSha224GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformEcdsaSha224GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformEcdsaSha224GetKlass());
}

/**
 * @brief The ECDSA-SHA2-256 signature transform klass.
 * @return ECDSA-SHA2-256 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformEcdsaSha256GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformEcdsaSha256GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformEcdsaSha256GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformEcdsaSha256GetKlass());
}

/**
 * @brief The ECDSA-SHA2-384 signature transform klass.
 * @return ECDSA-SHA2-384 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformEcdsaSha384GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformEcdsaSha384GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformEcdsaSha384GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformEcdsaSha384GetKlass());
}

/**
 * @brief The ECDSA-SHA2-512 signature transform klass.
 * @return ECDSA-SHA2-512 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformEcdsaSha512GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformEcdsaSha512GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformEcdsaSha512GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformEcdsaSha512GetKlass());
}

/**
 * @brief The ECDSA-SHA3-224 signature transform klass.
 * @return ECDSA-SHA3-224 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformEcdsaSha3_224GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformEcdsaSha3_224GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformEcdsaSha3_224GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformEcdsaSha3_224GetKlass());
}

/**
 * @brief The ECDSA-SHA3-256 signature transform klass.
 * @return ECDSA-SHA3-256 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformEcdsaSha3_256GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformEcdsaSha3_256GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformEcdsaSha3_256GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformEcdsaSha3_256GetKlass());
}

/**
 * @brief The ECDSA-SHA3-384 signature transform klass.
 * @return ECDSA-SHA3-384 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformEcdsaSha3_384GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformEcdsaSha3_384GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformEcdsaSha3_384GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformEcdsaSha3_384GetKlass());
}

/**
 * @brief The ECDSA-SHA3-512 signature transform klass.
 * @return ECDSA-SHA3-512 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformEcdsaSha3_512GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformEcdsaSha3_512GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformEcdsaSha3_512GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformEcdsaSha3_512GetKlass());
}

/**
 * @brief The ECDSA-RIPEMD160 signature transform klass.
 * @return ECDSA-RIPEMD160 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformEcdsaRipemd160GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformEcdsaRipemd160GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformEcdsaRipemd160GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformEcdsaRipemd160GetKlass());
}

/**
 * @brief Gets the GOST2001-GOSTR3411_94 signature transform klass.
 * @details The GOST2001-GOSTR3411_94 signature transform klass.
 * @return GOST2001-GOSTR3411_94 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformGost2001GostR3411_94GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformGost2001GostR3411_94GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformGost2001GostR3411_94GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformGost2001GostR3411_94GetKlass());
}

/**
 * @brief Gets the GOST R 34.10-2012/R 34.11-2012 256 bit signature transform klass.
 * @details The GOST R 34.10-2012/R 34.11-2012 256 bit signature transform klass.
 * @return GOST R 34.10-2012/R 34.11-2012 256 bit signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformGostR3410_2012GostR3411_2012_256GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformGostR3410_2012GostR3411_2012_256GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformGostR3410_2012GostR3411_2012_256GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformGostR3410_2012GostR3411_2012_256GetKlass());
}

/**
 * @brief Gets the GOST R 34.10-2012/R 34.11-2012 512 bit signature transform klass.
 * @details The GOST R 34.10-2012/R 34.11-2012 512 bit signature transform klass.
 * @return GOST R 34.10-2012/R 34.11-2012 512 bit signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformGostR3410_2012GostR3411_2012_512GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformGostR3410_2012GostR3411_2012_512GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformGostR3410_2012GostR3411_2012_512GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformGostR3410_2012GostR3411_2012_512GetKlass());
}

/**
 * @brief The HMAC-MD5 transform klass.
 * @return the HMAC-MD5 transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformHmacMd5GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformHmacMd5GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformHmacMd5GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformHmacMd5GetKlass());
}

/**
 * @brief The HMAC-RIPEMD160 transform klass.
 * @return the HMAC-RIPEMD160 transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformHmacRipemd160GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformHmacRipemd160GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformHmacRipemd160GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformHmacRipemd160GetKlass());
}

/**
 * @brief The HMAC-SHA1 transform klass.
 * @return the HMAC-SHA1 transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformHmacSha1GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformHmacSha1GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformHmacSha1GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformHmacSha1GetKlass());
}

/**
 * @brief The HMAC-SHA224 transform klass.
 * @return the HMAC-SHA224 transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformHmacSha224GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformHmacSha224GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformHmacSha224GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformHmacSha224GetKlass());
}

/**
 * @brief The HMAC-SHA256 transform klass.
 * @return the HMAC-SHA256 transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformHmacSha256GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformHmacSha256GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformHmacSha256GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformHmacSha256GetKlass());
}

/**
 * @brief The HMAC-SHA384 transform klass.
 * @return the HMAC-SHA384 transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformHmacSha384GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformHmacSha384GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformHmacSha384GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformHmacSha384GetKlass());
}

/**
 * @brief The HMAC-SHA512 transform klass.
 * @return the HMAC-SHA512 transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformHmacSha512GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformHmacSha512GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformHmacSha512GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformHmacSha512GetKlass());
}

/**
 * @brief MD5 digest transform klass.
 * @return pointer to MD5 digest transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformMd5GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformMd5GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformMd5GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformMd5GetKlass());
}

/**
 * @brief The ML-DSA-44 signature transform klass.
 * @return ML-DSA-44 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformMLDSA44GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformMLDSA44GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformMLDSA44GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformMLDSA44GetKlass());
}

/**
 * @brief The ML-DSA-65 signature transform klass.
 * @return ML-DSA-65 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformMLDSA65GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformMLDSA65GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformMLDSA65GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformMLDSA65GetKlass());
}

/**
 * @brief The ML-DSA-87 signature transform klass.
 * @return ML-DSA-87 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformMLDSA87GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformMLDSA87GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformMLDSA87GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformMLDSA87GetKlass());
}

/**
 * @brief The ML-KEM-512 key transport transform klass.
 * @return ML-KEM-512 key transport transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformMLKEM512GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformMLKEM512GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformMLKEM512GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformMLKEM512GetKlass());
}

/**
 * @brief The ML-KEM-768 key transport transform klass.
 * @return ML-KEM-768 key transport transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformMLKEM768GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformMLKEM768GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformMLKEM768GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformMLKEM768GetKlass());
}

/**
 * @brief The ML-KEM-1024 key transport transform klass.
 * @return ML-KEM-1024 key transport transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformMLKEM1024GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformMLKEM1024GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformMLKEM1024GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformMLKEM1024GetKlass());
}

/**
 * @brief PBKDF2 key derivation transform klass.
 * @return pointer to PBKDF2 key derivation transform or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformPbkdf2GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformPbkdf2GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformPbkdf2GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformPbkdf2GetKlass());
}

/**
 * @brief RIPEMD-160 digest transform klass.
 * @return pointer to RIPEMD-160 digest transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformRipemd160GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformRipemd160GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformRipemd160GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformRipemd160GetKlass());
}

/**
 * @brief The RSA-MD5 signature transform klass.
 * @return RSA-MD5 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformRsaMd5GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformRsaMd5GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformRsaMd5GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformRsaMd5GetKlass());
}

/**
 * @brief The RSA-RIPEMD160 signature transform klass.
 * @return RSA-RIPEMD160 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformRsaRipemd160GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformRsaRipemd160GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformRsaRipemd160GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformRsaRipemd160GetKlass());
}

/**
 * @brief The RSA-SHA1 signature transform klass.
 * @return RSA-SHA1 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformRsaSha1GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformRsaSha1GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformRsaSha1GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformRsaSha1GetKlass());
}

/**
 * @brief The RSA-SHA2-224 signature transform klass.
 * @return RSA-SHA2-224 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformRsaSha224GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformRsaSha224GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformRsaSha224GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformRsaSha224GetKlass());
}

/**
 * @brief The RSA-SHA2-256 signature transform klass.
 * @return RSA-SHA2-256 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformRsaSha256GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformRsaSha256GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformRsaSha256GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformRsaSha256GetKlass());
}

/**
 * @brief The RSA-SHA2-384 signature transform klass.
 * @return RSA-SHA2-384 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformRsaSha384GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformRsaSha384GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformRsaSha384GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformRsaSha384GetKlass());
}

/**
 * @brief The RSA-SHA2-512 signature transform klass.
 * @return RSA-SHA2-512 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformRsaSha512GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformRsaSha512GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformRsaSha512GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformRsaSha512GetKlass());
}

/**
 * @brief The RSA-PSS-SHA1 signature transform klass.
 * @return RSA-PSS-SHA1 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformRsaPssSha1GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformRsaPssSha1GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformRsaPssSha1GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformRsaPssSha1GetKlass());
}

/**
 * @brief The RSA-PSS-SHA2-224 signature transform klass.
 * @return RSA-PSS-SHA2-224 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformRsaPssSha224GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformRsaPssSha224GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformRsaPssSha224GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformRsaPssSha224GetKlass());
}

/**
 * @brief The RSA-PSS-SHA2-256 signature transform klass.
 * @return RSA-PSS-SHA2-256 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformRsaPssSha256GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformRsaPssSha256GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformRsaPssSha256GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformRsaPssSha256GetKlass());
}

/**
 * @brief The RSA-PSS-SHA2-384 signature transform klass.
 * @return RSA-PSS-SHA2-384 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformRsaPssSha384GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformRsaPssSha384GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformRsaPssSha384GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformRsaPssSha384GetKlass());
}

/**
 * @brief The RSA-PSS-SHA2-512 signature transform klass.
 * @return RSA-PSS-SHA2-512 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformRsaPssSha512GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformRsaPssSha512GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformRsaPssSha512GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformRsaPssSha512GetKlass());
}

/**
 * @brief The RSA-PSS-SHA3-224 signature transform klass.
 * @return RSA-PSS-SHA3-224 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformRsaPssSha3_224GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformRsaPssSha3_224GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformRsaPssSha3_224GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformRsaPssSha3_224GetKlass());
}

/**
 * @brief The RSA-PSS-SHA3-256 signature transform klass.
 * @return RSA-PSS-SHA3-256 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformRsaPssSha3_256GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformRsaPssSha3_256GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformRsaPssSha3_256GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformRsaPssSha3_256GetKlass());
}

/**
 * @brief The RSA-PSS-SHA3-384 signature transform klass.
 * @return RSA-PSS-SHA3-384 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformRsaPssSha3_384GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformRsaPssSha3_384GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformRsaPssSha3_384GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformRsaPssSha3_384GetKlass());
}

/**
 * @brief The RSA-PSS-SHA3-512 signature transform klass.
 * @return RSA-PSS-SHA3-512 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformRsaPssSha3_512GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformRsaPssSha3_512GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformRsaPssSha3_512GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformRsaPssSha3_512GetKlass());
}

/**
 * @brief The RSA-PKCS1 key transport transform klass.
 * @return RSA-PKCS1 key transport transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformRsaPkcs1GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformRsaPkcs1GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformRsaPkcs1GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformRsaPkcs1GetKlass());
}

/**
 * @brief Gets the RSA-OAEP key transport transform klass (XMLEnc 1.0).
 * @details The RSA-OAEP key transport transform klass (XMLEnc 1.0).
 * @return RSA-OAEP key transport (XMLEnc 1.0) transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformRsaOaepGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformRsaOaepGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformRsaOaepGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformRsaOaepGetKlass());
}

/**
 * @brief Gets the RSA-OAEP key transport transform klass (XMLEnc 1.1).
 * @details The RSA-OAEP key transport transform klass (XMLEnc 1.1).
 * @return RSA-OAEP key transport transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformRsaOaepEnc11GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformRsaOaepEnc11GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformRsaOaepEnc11GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformRsaOaepEnc11GetKlass());
}

/**
 * @brief The SLH-DSA-SHA2-128f signature transform klass.
 * @return SLH-DSA-SHA2-128f signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformSLHDSA_SHA2_128fGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformSLHDSA_SHA2_128fGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformSLHDSA_SHA2_128fGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformSLHDSA_SHA2_128fGetKlass());
}

/**
 * @brief The SLH-DSA-SHA2-128s signature transform klass.
 * @return SLH-DSA-SHA2-128s signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformSLHDSA_SHA2_128sGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformSLHDSA_SHA2_128sGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformSLHDSA_SHA2_128sGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformSLHDSA_SHA2_128sGetKlass());
}

/**
 * @brief The SLH-DSA-SHA2-192f signature transform klass.
 * @return SLH-DSA-SHA2-192f signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformSLHDSA_SHA2_192fGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformSLHDSA_SHA2_192fGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformSLHDSA_SHA2_192fGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformSLHDSA_SHA2_192fGetKlass());
}

/**
 * @brief The SLH-DSA-SHA2-192s signature transform klass.
 * @return SLH-DSA-SHA2-192s signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformSLHDSA_SHA2_192sGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformSLHDSA_SHA2_192sGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformSLHDSA_SHA2_192sGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformSLHDSA_SHA2_192sGetKlass());
}

/**
 * @brief The SLH-DSA-SHA2-256f signature transform klass.
 * @return SLH-DSA-SHA2-256f signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformSLHDSA_SHA2_256fGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformSLHDSA_SHA2_256fGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformSLHDSA_SHA2_256fGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformSLHDSA_SHA2_256fGetKlass());
}

/**
 * @brief The SLH-DSA-SHA2-256s signature transform klass.
 * @return SLH-DSA-SHA2-256s signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformSLHDSA_SHA2_256sGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformSLHDSA_SHA2_256sGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformSLHDSA_SHA2_256sGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformSLHDSA_SHA2_256sGetKlass());
}

/**
 * @brief The EdDSA-Ed25519 signature transform klass.
 * @return EdDSA-Ed25519 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformEdDSAEd25519GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformEdDSAEd25519GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformEdDSAEd25519GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformEdDSAEd25519GetKlass());
}

/**
 * @brief The EdDSA-Ed25519ctx signature transform klass.
 * @return EdDSA-Ed25519ctx signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformEdDSAEd25519ctxGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformEdDSAEd25519ctxGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformEdDSAEd25519ctxGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformEdDSAEd25519ctxGetKlass());
}

/**
 * @brief The EdDSA-Ed25519ph signature transform klass.
 * @return EdDSA-Ed25519ph signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformEdDSAEd25519phGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformEdDSAEd25519phGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformEdDSAEd25519phGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformEdDSAEd25519phGetKlass());
}

/**
 * @brief The EdDSA-Ed448 signature transform klass.
 * @return EdDSA-Ed448 signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformEdDSAEd448GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformEdDSAEd448GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformEdDSAEd448GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformEdDSAEd448GetKlass());
}

/**
 * @brief The EdDSA-Ed448ph signature transform klass.
 * @return EdDSA-Ed448ph signature transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformEdDSAEd448phGetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformEdDSAEd448phGetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformEdDSAEd448phGetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformEdDSAEd448phGetKlass());
}

/**
 * @brief GOST R 34.11-94 digest transform klass.
 * @return pointer to GOST R 34.11-94 digest transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformGostR3411_94GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformGostR3411_94GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformGostR3411_94GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformGostR3411_94GetKlass());
}

/**
 * @brief GOST R 34.11-2012 256 bit digest transform klass.
 * @return pointer to GOST R 34.11-2012 256 bit digest transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformGostR3411_2012_256GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformGostR3411_2012_256GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformGostR3411_2012_256GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformGostR3411_2012_256GetKlass());
}

/**
 * @brief GOST R 34.11-2012 512 bit digest transform klass.
 * @return pointer to GOST R 34.11-2012 512 bit digest transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformGostR3411_2012_512GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformGostR3411_2012_512GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformGostR3411_2012_512GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformGostR3411_2012_512GetKlass());
}

/**
 * @brief SHA1 digest transform klass.
 * @return pointer to SHA1 digest transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformSha1GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformSha1GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformSha1GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformSha1GetKlass());
}

/**
 * @brief SHA2-224 digest transform klass.
 * @return pointer to SHA2-224 digest transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformSha224GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformSha224GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformSha224GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformSha224GetKlass());
}

/**
 * @brief SHA2-256 digest transform klass.
 * @return pointer to SHA2-256 digest transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformSha256GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformSha256GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformSha256GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformSha256GetKlass());
}

/**
 * @brief SHA2-384 digest transform klass.
 * @return pointer to SHA2-384 digest transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformSha384GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformSha384GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformSha384GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformSha384GetKlass());
}

/**
 * @brief SHA2-512 digest transform klass.
 * @return pointer to SHA2-512 digest transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformSha512GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformSha512GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformSha512GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformSha512GetKlass());
}

/**
 * @brief SHA3-224 digest transform klass.
 * @return pointer to SHA3-224 digest transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformSha3_224GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformSha3_224GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformSha3_224GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformSha3_224GetKlass());
}

/**
 * @brief SHA3-256 digest transform klass.
 * @return pointer to SHA3-256 digest transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformSha3_256GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformSha3_256GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformSha3_256GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformSha3_256GetKlass());
}

/**
 * @brief SHA3-384 digest transform klass.
 * @return pointer to SHA3-384 digest transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformSha3_384GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformSha3_384GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformSha3_384GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformSha3_384GetKlass());
}

/**
 * @brief SHA3-512 digest transform klass.
 * @return pointer to SHA3-512 digest transform klass or NULL if an error
 * occurs (the xmlsec-crypto library is not loaded or this transform is not
 * implemented).
 */
xmlSecTransformId
xmlSecTransformSha3_512GetKlass(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->transformSha3_512GetKlass == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "transformSha3_512GetKlass");
        return(xmlSecTransformIdUnknown);
    }

    return(functions->transformSha3_512GetKlass());
}

/******************************************************************************
 *
 * High-level routines for the xmlsec command-line utility
 *
 *****************************************************************************/
/**
 * @brief Initializes the crypto engine for the command-line utility.
 * @details General crypto engine initialization. This function is used
 * by the XMLSec command-line utility and is called after the
 * #xmlSecInit function.
 *
 * Note: The application SHOULD NOT initialize the XML Security Library
 * more than once per process.
 *
 * @param config the path to crypto library configuration.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecCryptoAppInit(const char* config) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->cryptoAppInit == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "cryptoAppInit");
        return(-1);
    }

    return(functions->cryptoAppInit(config));
}

/**
 * @brief Shuts down the crypto engine for the command-line utility.
 * @details General crypto engine shutdown. This function is used
 * by the XMLSec command-line utility and is called before the
 * #xmlSecShutdown function.
 *
 * Note: Once this function has been called it might be
 * impossible to reinitialize the library correctly.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecCryptoAppShutdown(void) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->cryptoAppShutdown == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "cryptoAppShutdown");
        return(-1);
    }

    return(functions->cryptoAppShutdown());
}

/**
 * @brief Initializes the keys manager with default stores.
 * @details Initializes @p mngr with the default keys store for the loaded
 * crypto back-end (a back-end specific keys store that wraps a simple keys
 * store #xmlSecSimpleKeysStoreId internally, except for the GCrypt back-end
 * which uses the simple keys store directly) and default crypto key data
 * stores.
 * @param mngr the pointer to keys manager.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecCryptoAppDefaultKeysMngrInit(xmlSecKeysMngrPtr mngr) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->cryptoAppDefaultKeysMngrInit == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "cryptoAppDefaultKeysMngrInit");
        return(-1);
    }

    return(functions->cryptoAppDefaultKeysMngrInit(mngr));
}

/**
 * @brief Adds a key to the keys manager.
 * @details Adds @p key to the keys manager @p mngr created with #xmlSecCryptoAppDefaultKeysMngrInit
 * function.
 * @param mngr the pointer to keys manager.
 * @param key the pointer to key.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecCryptoAppDefaultKeysMngrAdoptKey(xmlSecKeysMngrPtr mngr, xmlSecKeyPtr key) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->cryptoAppDefaultKeysMngrAdoptKey == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "cryptoAppDefaultKeysMngrAdoptKey");
        return(-1);
    }

    return(functions->cryptoAppDefaultKeysMngrAdoptKey(mngr, key));
}

/**
 * @brief Verifies a key using the keys manager.
 * @details Verifies @p key with the keys manager @p mngr created with #xmlSecCryptoAppDefaultKeysMngrInit
 * function:
 * - Checks that the key certificate is present
 * - Checks that the key certificate is valid
 * @param mngr the pointer to keys manager.
 * @param key the pointer to key.
 * @param keyInfoCtx the key info context for verification.
 * @return 1 if key is verified, 0 otherwise, or a negative value if an error occurs.
 */
int
xmlSecCryptoAppDefaultKeysMngrVerifyKey(xmlSecKeysMngrPtr mngr, xmlSecKeyPtr key, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->cryptoAppDefaultKeysMngrVerifyKey == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "cryptoAppDefaultKeysMngrVerifyKey");
        return(-1);
    }

    return(functions->cryptoAppDefaultKeysMngrVerifyKey(mngr, key, keyInfoCtx));
}

/**
 * @brief Loads a keys file into the keys manager.
 * @details Loads XML keys file from @p uri to the keys manager @p mngr created
 * with #xmlSecCryptoAppDefaultKeysMngrInit function.
 * @param mngr the pointer to keys manager.
 * @param uri the uri.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecCryptoAppDefaultKeysMngrLoad(xmlSecKeysMngrPtr mngr, const char* uri) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->cryptoAppDefaultKeysMngrLoad == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "cryptoAppDefaultKeysMngrLoad");
        return(-1);
    }

    return(functions->cryptoAppDefaultKeysMngrLoad(mngr, uri));
}

/**
 * @brief Saves keys from @p mngr to XML keys file.
 * @param mngr the pointer to keys manager.
 * @param filename the destination filename.
 * @param type the type of keys to save (public/private/symmetric).
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecCryptoAppDefaultKeysMngrSave(xmlSecKeysMngrPtr mngr, const char* filename,
                                   xmlSecKeyDataType type) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->cryptoAppDefaultKeysMngrSave == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "cryptoAppDefaultKeysMngrSave");
        return(-1);
    }

    return(functions->cryptoAppDefaultKeysMngrSave(mngr, filename, type));
}

/**
 * @brief Loads a certificate into the keys manager.
 * @details Reads the certificate from @p filename and adds it to the list of trusted or known
 * untrusted certs in @p mngr.
 * @param mngr the keys manager.
 * @param filename the certificate file.
 * @param format the certificate file format.
 * @param type the flag that indicates whether the certificate in @p filename is trusted or not.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecCryptoAppKeysMngrCertLoad(xmlSecKeysMngrPtr mngr, const char *filename,
                                xmlSecKeyDataFormat format, xmlSecKeyDataType type) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->cryptoAppKeysMngrCertLoad == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "cryptoAppKeysMngrCertLoad");
        return(-1);
    }

    return(functions->cryptoAppKeysMngrCertLoad(mngr, filename, format, type));
}

/**
 * @brief Loads a certificate from memory into the keys manager.
 * @details Reads the certificate from binary buffer @p data and adds it to the list of trusted or known
 * untrusted certs in @p mngr.
 * @param mngr the keys manager.
 * @param data the certificate binary data.
 * @param dataSize the certificate binary data size.
 * @param format the certificate data format.
 * @param type the flag that indicates whether the certificate is trusted or not.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecCryptoAppKeysMngrCertLoadMemory(xmlSecKeysMngrPtr mngr, const xmlSecByte* data,
                                     xmlSecSize dataSize, xmlSecKeyDataFormat format,
                                     xmlSecKeyDataType type) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->cryptoAppKeysMngrCertLoadMemory == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "cryptoAppKeysMngrCertLoadMemory");
        return(-1);
    }

    return(functions->cryptoAppKeysMngrCertLoadMemory(mngr, data, dataSize, format, type));
}

/**
 * @brief Loads CRLs from a file into the keys manager.
 * @details Reads CRLs from @p filename and adds them to the list of CRLs in @p mngr.
 * @param mngr the keys manager.
 * @param filename the CRL file.
 * @param format the CRL file format.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecCryptoAppKeysMngrCrlLoad(xmlSecKeysMngrPtr mngr, const char *filename, xmlSecKeyDataFormat format) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->cryptoAppKeysMngrCrlLoad == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "cryptoAppKeysMngrCrlLoad");
        return(-1);
    }

    return(functions->cryptoAppKeysMngrCrlLoad(mngr, filename, format));
}

/**
 * @brief Loads and verifies a CRL into the keys manager.
 * @details Reads and verifies the CRL from @p filename. If verification is successful, the CRL is added to
 * the keys manager @p mngr.
 * @param mngr the keys manager.
 * @param filename the CRL file.
 * @param format the CRL file format.
 * @param keyInfoCtx the key info context for verification parameters.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecCryptoAppKeysMngrCrlLoadAndVerify(xmlSecKeysMngrPtr mngr, const char *filename,
    xmlSecKeyDataFormat format, xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->cryptoAppKeysMngrCrlLoadAndVerify == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "cryptoAppKeysMngrCrlLoadAndVerify");
        return(-1);
    }

    return(functions->cryptoAppKeysMngrCrlLoadAndVerify(mngr, filename, format, keyInfoCtx));
}

/**
 * @brief Loads CRLs from memory into the keys manager.
 * @details Reads CRLs from binary buffer @p data and adds them to the list of CRLs in @p mngr.
 * @param mngr the keys manager.
 * @param data the CRL binary data.
 * @param dataSize the CRL binary data size.
 * @param format the CRL data format.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecCryptoAppKeysMngrCrlLoadMemory(xmlSecKeysMngrPtr mngr, const xmlSecByte* data, xmlSecSize dataSize,
    xmlSecKeyDataFormat format
) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->cryptoAppKeysMngrCrlLoadMemory == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "cryptoAppKeysMngrCrlLoadMemory");
        return(-1);
    }

    return(functions->cryptoAppKeysMngrCrlLoadMemory(mngr, data, dataSize, format));
}

/**
 * @brief Reads a key from a file.
 * @param filename the key filename.
 * @param type the key type (public / private).
 * @param format the key file format.
 * @param pwd the key file password.
 * @param pwdCallback the key password callback.
 * @param pwdCallbackCtx the user context for password callback.
 * @return pointer to the key or NULL if an error occurs.
 */
xmlSecKeyPtr
xmlSecCryptoAppKeyLoadEx(const char *filename, xmlSecKeyDataType type, xmlSecKeyDataFormat format,
                        const char *pwd, void* pwdCallback, void* pwdCallbackCtx) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->cryptoAppKeyLoadEx == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "cryptoAppKeyLoadEx");
        return(NULL);
    }

    return(functions->cryptoAppKeyLoadEx(filename, type, format, pwd, pwdCallback, pwdCallbackCtx));
}

/**
 * @brief Reads a key from the memory buffer.
 * @param data the binary key data.
 * @param dataSize the size of binary key.
 * @param format the key data format.
 * @param pwd the key password.
 * @param pwdCallback the key password callback.
 * @param pwdCallbackCtx the user context for password callback.
 * @return pointer to the key or NULL if an error occurs.
 */
xmlSecKeyPtr
xmlSecCryptoAppKeyLoadMemory(const xmlSecByte* data, xmlSecSize dataSize, xmlSecKeyDataFormat format,
                          const char *pwd, void* pwdCallback, void* pwdCallbackCtx) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->cryptoAppKeyLoadMemory == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "cryptoAppKeyLoadMemory");
        return(NULL);
    }

    return(functions->cryptoAppKeyLoadMemory(data, dataSize, format, pwd, pwdCallback, pwdCallbackCtx));
}

/**
 * @brief Reads a key and certificates from a PKCS12 file.
 * @details Reads a key and all associated certificates from the PKCS12 file.
 * For uniformity, call xmlSecCryptoAppKeyLoadEx instead of this function. Pass
 * in format=xmlSecKeyDataFormatPkcs12.
 * @param filename the PKCS12 key filename.
 * @param pwd the PKCS12 file password.
 * @param pwdCallback the password callback.
 * @param pwdCallbackCtx the user context for password callback.
 * @return pointer to the key or NULL if an error occurs.
 */
xmlSecKeyPtr
xmlSecCryptoAppPkcs12Load(const char* filename, const char* pwd, void* pwdCallback,
                          void* pwdCallbackCtx) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->cryptoAppPkcs12Load == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "cryptoAppPkcs12Load");
        return(NULL);
    }

    return(functions->cryptoAppPkcs12Load(filename, pwd, pwdCallback, pwdCallbackCtx));
}

/**
 * @brief Reads a key and certificates from a PKCS12 memory buffer.
 * @details Reads a key and all associated certificates from the PKCS12 data in the memory buffer.
 * For uniformity, call xmlSecCryptoAppKeyLoadMemory instead of this function. Pass
 * in format=xmlSecKeyDataFormatPkcs12.
 * @param data the PKCS12 binary data.
 * @param dataSize the PKCS12 binary data size.
 * @param pwd the PKCS12 password.
 * @param pwdCallback the password callback.
 * @param pwdCallbackCtx the user context for password callback.
 * @return pointer to the key or NULL if an error occurs.
 */
xmlSecKeyPtr
xmlSecCryptoAppPkcs12LoadMemory(const xmlSecByte* data, xmlSecSize dataSize,
                                const char *pwd, void* pwdCallback,
                                void* pwdCallbackCtx) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->cryptoAppPkcs12LoadMemory == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "cryptoAppPkcs12LoadMemory");
        return(NULL);
    }

    return(functions->cryptoAppPkcs12LoadMemory(data, dataSize, pwd, pwdCallback, pwdCallbackCtx));
}

/**
 * @brief Loads a certificate and adds it to a key.
 * @details Reads the certificate from @p filename and adds it to the key.
 * @param key the pointer to key.
 * @param filename the certificate filename.
 * @param format the certificate file format.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecCryptoAppKeyCertLoad(xmlSecKeyPtr key, const char* filename, xmlSecKeyDataFormat format) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->cryptoAppKeyCertLoad == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "cryptoAppKeyCertLoad");
        return(-1);
    }

    return(functions->cryptoAppKeyCertLoad(key, filename, format));
}

/**
 * @brief Loads a certificate from memory and adds it to a key.
 * @details Reads the certificate from memory buffer and adds it to the key.
 * @param key the pointer to key.
 * @param data the certificate binary data.
 * @param dataSize the certificate binary data size.
 * @param format the certificate data format.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecCryptoAppKeyCertLoadMemory(xmlSecKeyPtr key, const xmlSecByte* data, xmlSecSize dataSize,
                                 xmlSecKeyDataFormat format) {
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if((functions == NULL) || (functions->cryptoAppKeyCertLoadMemory == NULL)) {
        xmlSecNotImplementedError2(missingMethodError, "cryptoAppKeyCertLoadMemory");
        return(-1);
    }

    return(functions->cryptoAppKeyCertLoadMemory(key, data, dataSize, format));
}

/**
 * @brief Gets the default password callback.
 * @details The returned pointer points to a callback function provided by the
 * loaded crypto back-end. It is only guaranteed to be valid while the crypto
 * back-end remains loaded and initialized; callers MUST NOT store the returned
 * pointer across crypto shutdown or crypto library unload, otherwise it may
 * become a dangling function pointer.
 * @return default password callback or NULL if the xmlsec-crypto library is
 * not loaded (an error, reported on the error stack) or the loaded crypto
 * back-end does not provide a default password callback (not an error).
 */
void*
xmlSecCryptoAppGetDefaultPwdCallback(void) {
    /* default password callback can be NULL */
    xmlSecCryptoDLFunctionsPtr functions = xmlSecCryptoDLGetFunctions();
    if(functions == NULL) {
        /* use the same message template as all other dispatchers; the field
         * name identifies what is unavailable: here only the crypto library
         * itself can be missing
         */
        xmlSecNotImplementedError2(missingMethodError, "cryptoAppDefaultPwdCallback");
        return(NULL);
    }

    return(functions->cryptoAppDefaultPwdCallback);
}

#else /* XMLSEC_NO_CRYPTO_DYNAMIC_LOADING */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* XMLSEC_NO_CRYPTO_DYNAMIC_LOADING */
