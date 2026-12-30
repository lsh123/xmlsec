/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief Internal private header for OpenSSL.
 */
#ifndef XMLSEC_OPENSSL_PRIVATE_H
#define XMLSEC_OPENSSL_PRIVATE_H

#ifndef XMLSEC_PRIVATE
#error "openssl/private.h file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-openssl libraries"
#endif /* XMLSEC_PRIVATE */


#include <time.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/keysdata.h>

#include <xmlsec/private/list.h>
#ifndef XMLSEC_NO_X509
#include <xmlsec/private/x509.h>
#endif /* XMLSEC_NO_X509 */

#include <xmlsec/openssl/crypto.h>

#include <xmlsec/openssl/private/crypto.h>
#include <xmlsec/openssl/private/evp.h>

#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/bio.h>
#include <openssl/asn1.h>

#include "openssl_compat.h"

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */


/******************************************************************************
 *
 * RSA Util functions
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_RSA

int             xmlSecOpenSSLKeyValueRsaCheckKeyType            (EVP_PKEY* pKey);

#endif /* XMLSEC_NO_RSA */

/******************************************************************************
 *
 * X509 Util functions
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_X509

typedef struct _xmlSecOpenSSLX509FindCertCtx {
    X509_NAME * subjectName;
    X509_NAME * issuerName;
    ASN1_INTEGER * issuerSerial;
    ASN1_OCTET_STRING * ski;

    const xmlSecByte * digestValue; /* NOT OWNED */
    unsigned int digestLen;
    const EVP_MD * digestMd; /* NOT OWNED */
} xmlSecOpenSSLX509FindCertCtx, *xmlSecOpenSSLX509FindCertCtxPtr;

int             xmlSecOpenSSLX509FindCertCtxInitialize          (xmlSecOpenSSLX509FindCertCtxPtr ctx,
                                                                 const xmlChar *subjectName,
                                                                 const xmlChar *issuerName,
                                                                 const xmlChar *issuerSerial,
                                                                 const xmlSecByte * ski,
                                                                 xmlSecSize skiSize);
int             xmlSecOpenSSLX509FindCertCtxInitializeFromValue (xmlSecOpenSSLX509FindCertCtxPtr ctx,
                                                                 xmlSecKeyX509DataValuePtr x509Value);
void            xmlSecOpenSSLX509FindCertCtxFinalize            (xmlSecOpenSSLX509FindCertCtxPtr ctx);

int             xmlSecOpenSSLX509FindCertCtxMatch               (xmlSecOpenSSLX509FindCertCtxPtr ctx,
                                                                 X509* cert);



X509*           xmlSecOpenSSLX509StoreFindCertByValue           (xmlSecKeyDataStorePtr store,
                                                                 xmlSecKeyX509DataValuePtr x509Value);


xmlSecKeyPtr    xmlSecOpenSSLX509FindKeyByValue                 (xmlSecPtrListPtr keysList,
                                                                 xmlSecKeyX509DataValuePtr x509Value);

const EVP_MD *  xmlSecOpenSSLX509GetDigestFromAlgorithm         (const xmlChar* href);



X509*           xmlSecOpenSSLX509CertLoadBIO                    (BIO* bio,
                                                                 xmlSecKeyDataFormat format);
X509_CRL*       xmlSecOpenSSLX509CrlLoadBIO                     (BIO* bio,
                                                                 xmlSecKeyDataFormat format);

int             xmlSecOpenSSLX509Asn1TimeToTime                 (const ASN1_TIME * t,
                                                                 time_t * res);
int             xmlSecOpenSSLX509NameToString                   (XMLSEC_OPENSSL400_CONST X509_NAME* name,
                                                                 char* buf,
                                                                 int bufLen);


STACK_OF(X509)*        xmlSecOpenSSLKeyDataX509GetCerts         (xmlSecKeyDataPtr data);
STACK_OF(X509_CRL)*    xmlSecOpenSSLKeyDataX509GetCrls          (xmlSecKeyDataPtr data);

#endif /* XMLSEC_NO_X509 */

/******************************************************************************
 *
 * Digest Util functions
 *
 *****************************************************************************/
#if !defined(XMLSEC_OPENSSL_API_111)

const char*     xmlSecOpenSSLGetDigest                 (xmlSecTransformId id);

#else /* !defined(XMLSEC_OPENSSL_API_111) */

const EVP_MD *  xmlSecOpenSSLGetDigest                 (xmlSecTransformId id);

#endif /* !defined(XMLSEC_OPENSSL_API_111) */

/******************************************************************************
 *
 * EVP Util functions
 *
 *****************************************************************************/
#if defined(XMLSEC_OPENSSL_API_350)

const xmlChar*  xmlSecOpenSSLEvpGetProviderQuery                 (EVP_PKEY_CTX* pKeyCtx,
                                                                  xmlChar* buf,
                                                                  int bufSize);

#endif /* defined(XMLSEC_OPENSSL_API_350) */

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_OPENSSL_PRIVATE_H */
