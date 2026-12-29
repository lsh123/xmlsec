/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2018-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_MSCNG_PRIVATE_CRYPTO_H
#define XMLSEC_MSCNG_PRIVATE_CRYPTO_H

/* Private file warning */
#ifndef XMLSEC_ALLOW_PRIVATE_HEADERS
#ifndef XMLSEC_PRIVATE
#pragma message("This file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-mscng libraries. The API in this file is unstable and subject to change without notice.")
#endif /* XMLSEC_PRIVATE */
#endif /* XMLSEC_ALLOW_PRIVATE_HEADERS */

#include <xmlsec/mscng/crypto.h>
#include <xmlsec/mscng/certkeys.h>
#ifndef XMLSEC_NO_X509
#include <xmlsec/mscng/x509.h>
#endif /* XMLSEC_NO_X509 */

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */


/******************************************************************************
 *
 * Internal helpers
 *
 *****************************************************************************/
XMLSEC_CRYPTO_EXPORT int        xmlSecMSCngGenerateRandom           (xmlSecBufferPtr buffer,
                                                                     xmlSecSize size);

/* These getters return LPCTSTR (const TCHAR*). The width of TCHAR is fixed at
 * compile time by the UNICODE/_UNICODE macro: wchar_t (2 bytes) when UNICODE
 * is defined, char (1 byte) otherwise. The underlying strings are allocated by
 * the library with the library's own TCHAR width, so the consuming application
 * must be compiled with the same UNICODE/_UNICODE setting as the xmlsec
 * library. If the character sets mismatch, the returned pointer misinterprets
 * the string (e.g. a wide string read as a narrow one), which is undefined
 * behavior. */
XMLSEC_CRYPTO_EXPORT LPCTSTR    xmlSecMSCngAppGetCurrentUserCertStoreName(void);
XMLSEC_CRYPTO_EXPORT LPCTSTR    xmlSecMSCngAppGetLocalMachineCertStoreName(void);

/**
 * @brief Deprecated alias for xmlSecMSCngAppGetLocalMachineCertStoreName.
 */
#define xmlSecMSCngAppGetCertStoreName  xmlSecMSCngAppGetLocalMachineCertStoreName


/**
 * @brief Deprecated alias for xmlSecMSCngKeyDataGetPubkey.
 */
#define xmlSecMSCngKeyDataGetPubKey  xmlSecMSCngKeyDataGetPubkey
/**
 * @brief Deprecated alias for xmlSecMSCngKeyDataGetPrivkey.
 */
#define xmlSecMSCngKeyDataGetPrivKey  xmlSecMSCngKeyDataGetPrivkey

#ifndef XMLSEC_NO_X509

XMLSEC_CRYPTO_EXPORT int                xmlSecMSCngX509StoreVerifyCrl        (xmlSecKeyDataStorePtr store,
                                                                              PCCRL_CONTEXT crl,
                                                                              xmlSecKeyInfoCtxPtr keyInfoCtx);

XMLSEC_CRYPTO_EXPORT PCCERT_CONTEXT     xmlSecMSCngX509StoreVerify           (xmlSecKeyDataStorePtr store,
                                                                              HCERTSTORE certStore,
                                                                              xmlSecKeyInfoCtxPtr keyInfoCtx);

/******************************************************************************
 *
 * DEPRECATED
 *
 *****************************************************************************/
XMLSEC_CRYPTO_EXPORT XMLSEC_DEPRECATED PCCERT_CONTEXT xmlSecMSCngX509StoreFindCert     (xmlSecKeyDataStorePtr store,
                                                                                        xmlChar* subjectName,
                                                                                        xmlChar* issuerName,
                                                                                        xmlChar* issuerSerial,
                                                                                        xmlChar* ski,
                                                                                        xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_CRYPTO_EXPORT XMLSEC_DEPRECATED PCCERT_CONTEXT xmlSecMSCngX509StoreFindCert_ex  (xmlSecKeyDataStorePtr store,
                                                                                        xmlChar* subjectName,
                                                                                        xmlChar* issuerName,
                                                                                        xmlChar* issuerSerial,
                                                                                        xmlSecByte* ski,
                                                                                        xmlSecSize skiSize,
                                                                                        xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_CRYPTO_EXPORT XMLSEC_DEPRECATED PCCERT_CONTEXT xmlSecMSCngX509FindCertBySubject (HCERTSTORE store,
                                                                                        LPTSTR wcSubject,
                                                                                        DWORD dwCertEncodingType);
#endif /* XMLSEC_NO_X509 */


#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_MSCNG_PRIVATE_CRYPTO_H */
