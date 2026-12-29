/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_NSS_PRIVATE_CRYPTO_H
#define XMLSEC_NSS_PRIVATE_CRYPTO_H

/* Private file warning */
#ifndef XMLSEC_ALLOW_PRIVATE_HEADERS
#ifndef XMLSEC_PRIVATE
#pragma message("This file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-nss libraries. The API in this file is unstable and subject to change without notice.")
#endif /* XMLSEC_PRIVATE */
#endif /* XMLSEC_ALLOW_PRIVATE_HEADERS */

#include <xmlsec/nss/crypto.h>

#ifndef XMLSEC_NO_X509
#include <xmlsec/nss/x509.h>
#endif /* XMLSEC_NO_X509 */

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */


/******************************************************************************
 *
 * Internal helpers
 *
 *****************************************************************************/
XMLSEC_CRYPTO_EXPORT int                xmlSecNssGenerateRandom         (xmlSecBufferPtr buffer,
                                                                         xmlSecSize size);

XMLSEC_CRYPTO_EXPORT void               xmlSecNssErrorsDefaultCallback  (const char* file,
                                                                        int line,
                                                                        const char* func,
                                                                        const char* errorObject,
                                                                        const char* errorSubject,
                                                                        int reason,
                                                                        const char* msg);

XMLSEC_CRYPTO_EXPORT PK11SlotInfo *     xmlSecNssGetInternalKeySlot     (void);

XMLSEC_CRYPTO_EXPORT int                xmlSecNssPKIKeyDataDuplicate    (xmlSecKeyDataPtr dst,
                                                                         xmlSecKeyDataPtr src);

#ifndef XMLSEC_NO_X509

XMLSEC_CRYPTO_EXPORT xmlSecKeyDataPtr   xmlSecNssX509CertGetKey         (CERTCertificate* cert);

XMLSEC_CRYPTO_EXPORT CERTCertificate*   xmlSecNssKeyDataX509GetCert             (xmlSecKeyDataPtr data,
                                                                                 xmlSecSize pos);
XMLSEC_CRYPTO_EXPORT xmlSecSize         xmlSecNssKeyDataX509GetCertsSize        (xmlSecKeyDataPtr data);
XMLSEC_CRYPTO_EXPORT CERTSignedCrl*     xmlSecNssKeyDataX509GetCrl              (xmlSecKeyDataPtr data,
                                                                                 xmlSecSize pos);
XMLSEC_CRYPTO_EXPORT xmlSecSize         xmlSecNssKeyDataX509GetCrlsSize         (xmlSecKeyDataPtr data);

/******************************************************************************
 *
 * DEPRECATED
 *
 *****************************************************************************/
XMLSEC_CRYPTO_EXPORT XMLSEC_DEPRECATED CERTCertificate* xmlSecNssX509StoreVerify(xmlSecKeyDataStorePtr store,
                                                                                 CERTCertList* certs,
                                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_CRYPTO_EXPORT XMLSEC_DEPRECATED CERTCertificate* xmlSecNssX509StoreFindCert(xmlSecKeyDataStorePtr store,
                                                                                   xmlChar *subjectName,
                                                                                   xmlChar *issuerName,
                                                                                   xmlChar *issuerSerial,
                                                                                   xmlChar *ski,
                                                                                   xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_CRYPTO_EXPORT XMLSEC_DEPRECATED CERTCertificate* xmlSecNssX509StoreFindCert_ex(xmlSecKeyDataStorePtr store,
                                                                                      xmlChar *subjectName,
                                                                                      xmlChar *issuerName,
                                                                                      xmlChar *issuerSerial,
                                                                                      xmlSecByte *ski,
                                                                                      xmlSecSize skiSize,
                                                                                      xmlSecKeyInfoCtxPtr keyInfoCtx);
#endif /* XMLSEC_NO_X509 */

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_NSS_PRIVATE_CRYPTO_H */
