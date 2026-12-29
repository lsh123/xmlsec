/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_GNUTLS_PRIVATE_CRYPTO_H
#define XMLSEC_GNUTLS_PRIVATE_CRYPTO_H

/* Private file warning */
#ifndef XMLSEC_ALLOW_PRIVATE_HEADERS
#ifndef XMLSEC_PRIVATE
#pragma message("This file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-gnutls libraries. The API in this file is unstable and subject to change without notice.")
#endif /* XMLSEC_PRIVATE */
#endif /* XMLSEC_ALLOW_PRIVATE_HEADERS */

#include <xmlsec/private/list.h>
#include <xmlsec/gnutls/crypto.h>

#ifndef XMLSEC_NO_X509
#include <xmlsec/gnutls/x509.h>
#endif /* XMLSEC_NO_X509 */

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */


/******************************************************************************
 *
 * Internal helpers
 *
 *****************************************************************************/
XMLSEC_CRYPTO_EXPORT int                xmlSecGnuTLSGenerateRandom      (xmlSecBufferPtr buffer,
                                                                         xmlSecSize size);

/******************************************************************************
 *
 * DEPRECATED
 *
 *****************************************************************************/
/**
 * @brief Deprecated alias for xmlSecGnuTLSAsymmetricKeyCreatePub. Retained for source compatibility with the name released in 1.3.0.
 */
#define xmlSecGCryptAsymetricKeyCreatePub  xmlSecGnuTLSAsymmetricKeyCreatePub
/**
 * @brief Deprecated alias for xmlSecGnuTLSAsymmetricKeyCreatePriv. Retained for source compatibility with the name released in 1.3.0.
 */
#define xmlSecGCryptAsymetricKeyCreatePriv  xmlSecGnuTLSAsymmetricKeyCreatePriv

/**
 * @brief Deprecated alias for xmlSecGnuTLSAsymmetricKeyGetPub. Retained for source compatibility with the name released in 1.3.0.
 */
#define xmlSecGCryptAsymetricKeyGetPub  xmlSecGnuTLSAsymmetricKeyGetPub
/**
 * @brief Deprecated alias for xmlSecGnuTLSAsymmetricKeyGetPriv. Retained for source compatibility with the name released in 1.3.0.
 */
#define xmlSecGCryptAsymetricKeyGetPriv  xmlSecGnuTLSAsymmetricKeyGetPriv

#ifndef XMLSEC_NO_X509
XMLSEC_CRYPTO_EXPORT xmlSecKeyDataPtr   xmlSecGnuTLSX509CertGetKey      (gnutls_x509_crt_t cert);

XMLSEC_CRYPTO_EXPORT gnutls_x509_crt_t  xmlSecGnuTLSKeyDataX509GetCert          (xmlSecKeyDataPtr data,
                                                                                 xmlSecSize pos);
XMLSEC_CRYPTO_EXPORT xmlSecSize         xmlSecGnuTLSKeyDataX509GetCertsSize     (xmlSecKeyDataPtr data);
XMLSEC_CRYPTO_EXPORT gnutls_x509_crl_t  xmlSecGnuTLSKeyDataX509GetCrl           (xmlSecKeyDataPtr data,
                                                                                 xmlSecSize pos);
XMLSEC_CRYPTO_EXPORT xmlSecSize         xmlSecGnuTLSKeyDataX509GetCrlsSize      (xmlSecKeyDataPtr data);


XMLSEC_CRYPTO_EXPORT gnutls_x509_crt_t  xmlSecGnuTLSX509StoreVerify             (xmlSecKeyDataStorePtr store,
                                                                                 xmlSecPtrListPtr certs,
                                                                                 xmlSecPtrListPtr crls,
                                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_CRYPTO_EXPORT int                xmlSecGnuTLSX509StoreVerifyCrl          (xmlSecKeyDataStorePtr store,
                                                                                 gnutls_x509_crl_t crl,
                                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);
#endif /* XMLSEC_NO_X509 */

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_GNUTLS_PRIVATE_CRYPTO_H */
