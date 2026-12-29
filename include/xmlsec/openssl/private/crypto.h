/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_OPENSSL_PRIVATE_CRYPTO_H
#define XMLSEC_OPENSSL_PRIVATE_CRYPTO_H

/* Private file warning */
#ifndef XMLSEC_ALLOW_PRIVATE_HEADERS
#ifndef XMLSEC_PRIVATE
#pragma message("This file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-openssl libraries. The API in this file is unstable and subject to change without notice.")
#endif /* XMLSEC_PRIVATE */
#endif /* XMLSEC_ALLOW_PRIVATE_HEADERS */

#include <xmlsec/openssl/crypto.h>

#ifndef XMLSEC_NO_X509
#include <xmlsec/openssl/x509.h>
#endif /* XMLSEC_NO_X509 */

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */


/******************************************************************************
 *
 * Helpers
 *
 *****************************************************************************/


XMLSEC_CRYPTO_EXPORT int                xmlSecOpenSSLGenerateRandom     (xmlSecBufferPtr buffer,
                                                                         xmlSecSize size);

XMLSEC_CRYPTO_EXPORT BIO*               xmlSecOpenSSLCreateMemBio       (void);
XMLSEC_CRYPTO_EXPORT BIO*               xmlSecOpenSSLCreateMemBufBio    (const xmlSecByte* buf,
                                                                         xmlSecSize bufSize);
XMLSEC_CRYPTO_EXPORT BIO*               xmlSecOpenSSLCreateReadFileBio  (const char* path);

XMLSEC_CRYPTO_EXPORT void               xmlSecOpenSSLErrorsDefaultCallback (const char* file,
                                                                            int line,
                                                                            const char* func,
                                                                            const char* errorObject,
                                                                            const char* errorSubject,
                                                                            int reason,
                                                                            const char* msg);


#ifndef XMLSEC_NO_X509


/**
 * @brief Stack of X509 certificates.
 * DEPRECATED. Use STACK_OF(X509) directly.
 */
#define XMLSEC_STACK_OF_X509            STACK_OF(X509)

/**
 * @brief Stack of X509 CRLs.
 * DEPRECATED. Use STACK_OF(X509_CRL) directly.
 */
#define XMLSEC_STACK_OF_X509_CRL        STACK_OF(X509_CRL)



XMLSEC_CRYPTO_EXPORT xmlSecKeyDataPtr   xmlSecOpenSSLX509CertGetKey     (X509* cert);

XMLSEC_CRYPTO_EXPORT X509*              xmlSecOpenSSLKeyDataX509GetCert         (xmlSecKeyDataPtr data,
                                                                                 xmlSecSize pos);
XMLSEC_CRYPTO_EXPORT xmlSecSize         xmlSecOpenSSLKeyDataX509GetCertsSize    (xmlSecKeyDataPtr data);
XMLSEC_CRYPTO_EXPORT X509_CRL*          xmlSecOpenSSLKeyDataX509GetCrl          (xmlSecKeyDataPtr data,
                                                                                 xmlSecSize pos);
XMLSEC_CRYPTO_EXPORT xmlSecSize         xmlSecOpenSSLKeyDataX509GetCrlsSize     (xmlSecKeyDataPtr data);

XMLSEC_CRYPTO_EXPORT X509*              xmlSecOpenSSLX509StoreVerify    (xmlSecKeyDataStorePtr store,
                                                                         STACK_OF(X509)* certs,
                                                                         STACK_OF(X509_CRL)* crls,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_CRYPTO_EXPORT int                xmlSecOpenSSLX509StoreVerifyKey (xmlSecKeyDataStorePtr store,
                                                                         xmlSecKeyPtr key,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_CRYPTO_EXPORT int                xmlSecOpenSSLX509StoreVerifyCrl(xmlSecKeyDataStorePtr store,
                                                                        X509_CRL* crl,
                                                                        xmlSecKeyInfoCtxPtr keyInfoCtx);


/******************************************************************************
 *
 * DEPRECATED
 *
 *****************************************************************************/
XMLSEC_CRYPTO_EXPORT XMLSEC_DEPRECATED X509* xmlSecOpenSSLX509StoreFindCert(xmlSecKeyDataStorePtr store,
                                                                            xmlChar* subjectName,
                                                                            xmlChar* issuerName,
                                                                            xmlChar* issuerSerial,
                                                                            xmlChar* ski,
                                                                            xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_CRYPTO_EXPORT XMLSEC_DEPRECATED X509* xmlSecOpenSSLX509StoreFindCert_ex(xmlSecKeyDataStorePtr store,
                                                                               xmlChar* subjectName,
                                                                               xmlChar* issuerName,
                                                                               xmlChar* issuerSerial,
                                                                               xmlSecByte* ski,
                                                                               xmlSecSize skiSize,
                                                                               xmlSecKeyInfoCtxPtr keyInfoCtx);

#endif /* XMLSEC_NO_X509 */

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_OPENSSL_PRIVATE_CRYPTO_H */
