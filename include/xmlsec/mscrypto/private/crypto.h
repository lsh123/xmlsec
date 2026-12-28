/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2003-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_MSCRYPTO_PRIVATE_CRYPTO_H
#define XMLSEC_MSCRYPTO_PRIVATE_CRYPTO_H

/* Private file warning */
#ifndef XMLSEC_ALLOW_PRIVATE_HEADERS
#ifndef XMLSEC_PRIVATE
#pragma message("This file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-mscrypto libraries. The API in this file is unstable and subject to change without notice.")
#endif /* XMLSEC_PRIVATE */
#endif /* XMLSEC_ALLOW_PRIVATE_HEADERS */


#include <windows.h>
#include <wincrypt.h>

#include <xmlsec/mscrypto/crypto.h>
#ifndef XMLSEC_NO_X509
#include <xmlsec/mscrypto/x509.h>
#endif /* XMLSEC_NO_X509 */

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */


/******************************************************************************
 *
 * Internal helpers
 *
 *****************************************************************************/
XMLSEC_CRYPTO_EXPORT int                xmlSecMSCryptoGenerateRandom    (xmlSecBufferPtr buffer,
                                                                         xmlSecSize size);

XMLSEC_CRYPTO_EXPORT void               xmlSecMSCryptoErrorsDefaultCallback (const char* file,
                                                                             int line,
                                                                             const char* func,
                                                                             const char* errorObject,
                                                                             const char* errorSubject,
                                                                             int reason,
                                                                             const char* msg);


/* This getter returns LPCTSTR (const TCHAR*). The width of TCHAR is fixed at
 * compile time by the UNICODE/_UNICODE macro: wchar_t (2 bytes) when UNICODE
 * is defined, char (1 byte) otherwise. The underlying string is allocated by
 * the library with the library's own TCHAR width, so the consuming application
 * must be compiled with the same UNICODE/_UNICODE setting as the xmlsec
 * library. If the character sets mismatch, the returned pointer misinterprets
 * the string (e.g. a wide string read as a narrow one), which is undefined
 * behavior. */
XMLSEC_CRYPTO_EXPORT LPCTSTR    xmlSecMSCryptoAppGetCertStoreName               (void);

XMLSEC_CRYPTO_EXPORT HCRYPTKEY          xmlSecMSCryptoKeyDataGetDecryptKey (xmlSecKeyDataPtr data);
XMLSEC_CRYPTO_EXPORT PCCERT_CONTEXT     xmlSecMSCryptoCertDup           (PCCERT_CONTEXT pCert);

XMLSEC_CRYPTO_EXPORT HCRYPTPROV           xmlSecMSCryptoKeyDataGetMSCryptoProvider    (xmlSecKeyDataPtr data);
XMLSEC_CRYPTO_EXPORT DWORD                xmlSecMSCryptoKeyDataGetMSCryptoKeySpec     (xmlSecKeyDataPtr data);
XMLSEC_CRYPTO_EXPORT PCRYPT_KEY_PROV_INFO xmlSecMSCryptoKeyDataGetMSCryptoProviderInfo(xmlSecKeyDataPtr data);

#ifndef XMLSEC_NO_X509

XMLSEC_CRYPTO_EXPORT XMLSEC_DEPRECATED xmlSecSize         xmlSecMSCryptoKeyDataX509GetCertsSize (xmlSecKeyDataPtr data);
XMLSEC_CRYPTO_EXPORT XMLSEC_DEPRECATED PCCERT_CONTEXT     xmlSecMSCryptoKeyDataX509GetCert      (xmlSecKeyDataPtr data,
                                                                                                 xmlSecSize pos);
XMLSEC_CRYPTO_EXPORT XMLSEC_DEPRECATED xmlSecSize         xmlSecMSCryptoKeyDataX509GetCrlsSize  (xmlSecKeyDataPtr data);
XMLSEC_CRYPTO_EXPORT XMLSEC_DEPRECATED PCCRL_CONTEXT      xmlSecMSCryptoKeyDataX509GetCrl       (xmlSecKeyDataPtr data,
                                                                                                 xmlSecSize pos);
#endif /* XMLSEC_NO_X509 */

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_MSCRYPTO_PRIVATE_CRYPTO_H */
