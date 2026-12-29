/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_openssl_x509
 * @brief X509 certificates verification support functions for OpenSSL.
 */
#include "globals.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/errors.h>
#include <xmlsec/xmltree.h>

#include <xmlsec/private/keyinfo.h>
#include <xmlsec/private/base64.h>
#include <xmlsec/private/keydata.h>

#include <xmlsec/openssl/crypto.h>
#include <xmlsec/openssl/x509.h>

#include <xmlsec/openssl/private/crypto.h>
#include <xmlsec/openssl/private/evp.h>

#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#include "../cast_helpers.h"
#include "../x509_helpers.h"
#include "openssl_compat.h"
#include "private.h"

#ifndef XMLSEC_NO_X509



static int              xmlSecOpenSSLX509VerifyCRLTimeValidity          (X509_CRL *crl,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);
static int              xmlSecOpenSSLX509VerifyCRL                      (X509_STORE* xst,
                                                                         X509_STORE_CTX* xsc,
                                                                         STACK_OF(X509)* untrusted,
                                                                         X509_CRL *crl,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);
static int              xmlSecOpenSSLX509GetCertsHashes                 (STACK_OF(X509)* chain,
                                                                         unsigned long** subject_hashes,
                                                                         unsigned long** issuer_hashes);
static int              xmlSecOpenSSLX509FindChildCert                  (X509 *cert,
                                                                         STACK_OF(X509) *chain,
                                                                         const unsigned long* subject_hashes,
                                                                         const unsigned long* issuer_hashes,
                                                                         X509** child_cert);
static X509_NAME*       xmlSecOpenSSLX509NameRead                       (const xmlChar *str);

static int              xmlSecOpenSSLX509NamesCompare                   (XMLSEC_OPENSSL400_CONST X509_NAME *a,
                                                                         XMLSEC_OPENSSL400_CONST X509_NAME *b,
                                                                         int* comparisonResult);
static int              xmlSecOpenSSLX509_NAME_ENTRIES_cmp              (STACK_OF(X509_NAME_ENTRY) * a,
                                                                         STACK_OF(X509_NAME_ENTRY) * b);
static int              xmlSecOpenSSLX509_NAME_ENTRY_cmp                (const X509_NAME_ENTRY * const *a,
                                                                         const X509_NAME_ENTRY * const *b);
static STACK_OF(X509)*  xmlSecOpenSSLX509StoreCombineCerts              (STACK_OF(X509)* certs1,
                                                                         STACK_OF(X509)* certs2);
static STACK_OF(X509_NAME_ENTRY)*  xmlSecOpenSSLX509_NAME_ENTRIES_copy  (XMLSEC_OPENSSL400_CONST X509_NAME *a);



/******************************************************************************
 *
 * Internal OpenSSL X509 store CTX
 *
 *****************************************************************************/
typedef struct _xmlSecOpenSSLX509StoreCtx               xmlSecOpenSSLX509StoreCtx,
                                                        *xmlSecOpenSSLX509StoreCtxPtr;
struct _xmlSecOpenSSLX509StoreCtx {
    X509_STORE*         xst;
    STACK_OF(X509)*     untrusted;
    STACK_OF(X509_CRL)* crls;
    X509_VERIFY_PARAM * vpm;
};


/******************************************************************************
 *
 * xmlSecOpenSSLKeyDataStoreX509Id:
 *
 *****************************************************************************/
XMLSEC_KEY_DATA_STORE_DECLARE(OpenSSLX509Store, xmlSecOpenSSLX509StoreCtx)
#define xmlSecOpenSSLX509StoreSize XMLSEC_KEY_DATA_STORE_SIZE(OpenSSLX509Store)

static int              xmlSecOpenSSLX509StoreInitialize        (xmlSecKeyDataStorePtr store);
static void             xmlSecOpenSSLX509StoreFinalize          (xmlSecKeyDataStorePtr store);

static xmlSecKeyDataStoreKlass xmlSecOpenSSLX509StoreKlass = {
    sizeof(xmlSecKeyDataStoreKlass),
    xmlSecOpenSSLX509StoreSize,

    /* data */
    xmlSecNameX509Store,                        /* const xmlChar* name; */

    /* constructors/destructor */
    xmlSecOpenSSLX509StoreInitialize,           /* xmlSecKeyDataStoreInitializeMethod initialize; */
    xmlSecOpenSSLX509StoreFinalize,             /* xmlSecKeyDataStoreFinalizeMethod finalize; */

    /* reserved for the future */
    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief The OpenSSL X509 certificates store klass.
 * @details The OpenSSL X509 certificates key data store klass.
 * @return pointer to OpenSSL X509 certificates key data store klass.
 */
xmlSecKeyDataStoreId
xmlSecOpenSSLX509StoreGetKlass(void) {
    return(&xmlSecOpenSSLX509StoreKlass);
}

/**
 * @brief Deprecated. Searches @p store for a certificate that matches given criteria.
 * @param store the pointer to the X509 key data store.
 * @param subjectName the desired certificate name.
 * @param issuerName the desired certificate issuer name.
 * @param issuerSerial the desired certificate issuer serial number.
 * @param ski the desired certificate SKI.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return a borrowed pointer to the found certificate, or NULL if certificate is not found
 * or an error occurs; the caller must NOT free it.
 */
X509*
xmlSecOpenSSLX509StoreFindCert(xmlSecKeyDataStorePtr store, xmlChar *subjectName,
                                xmlChar *issuerName, xmlChar *issuerSerial,
                                xmlChar *ski, xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    if(ski != NULL) {
        xmlSecSize skiDecodedSize = 0;
        int ret;

        /* our usual trick with base64 decode */
        ret = xmlSecBase64DecodeInPlace(ski, &skiDecodedSize);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBase64DecodeInPlace", NULL,
                "ski=%s", xmlSecErrorsSafeString(ski));
            return(NULL);
        }

        return(xmlSecOpenSSLX509StoreFindCert_ex(store, subjectName, issuerName, issuerSerial,
            (xmlSecByte*)ski, skiDecodedSize, keyInfoCtx));
    } else {
        return(xmlSecOpenSSLX509StoreFindCert_ex(store, subjectName, issuerName, issuerSerial,
            NULL, 0, keyInfoCtx));
    }
}

/**
 * @brief Deprecated. Searches @p store for a certificate that matches given criteria.
 * @param store the pointer to the X509 key data store.
 * @param subjectName the desired certificate name.
 * @param issuerName the desired certificate issuer name.
 * @param issuerSerial the desired certificate issuer serial number.
 * @param ski the desired certificate SKI.
 * @param skiSize the desired certificate SKI size.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return a borrowed pointer to the found certificate, or NULL if certificate is not found
 * or an error occurs; the caller must NOT free it.
 */
X509*
xmlSecOpenSSLX509StoreFindCert_ex(xmlSecKeyDataStorePtr store,
    xmlChar *subjectName,
    xmlChar *issuerName, xmlChar *issuerSerial,
    xmlSecByte * ski, xmlSecSize skiSize,
    xmlSecKeyInfoCtxPtr keyInfoCtx XMLSEC_ATTRIBUTE_UNUSED
) {
    xmlSecOpenSSLX509StoreCtxPtr ctx;
    xmlSecOpenSSLX509FindCertCtx findCertCtx;
    xmlSecOpenSSLSizeT ii;
    int ret;
    X509* res = NULL;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecOpenSSLX509StoreId), NULL);
    XMLSEC_UNREFERENCED(keyInfoCtx);

    ctx = xmlSecOpenSSLX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, NULL);

    /* do we have any certs at all? */
    if(ctx->untrusted == NULL) {
        return(NULL);
    }
    ret = xmlSecOpenSSLX509FindCertCtxInitialize(&findCertCtx,
            subjectName,
            issuerName, issuerSerial,
            ski, skiSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509FindCertCtxInitialize", NULL);
        xmlSecOpenSSLX509FindCertCtxFinalize(&findCertCtx);
        return(NULL);
    }
    for(ii = 0; ii < sk_X509_num(ctx->untrusted); ++ii) {
        X509 * cert = sk_X509_value(ctx->untrusted, ii);
        if(cert == NULL) {
            continue;
        }

        ret = xmlSecOpenSSLX509FindCertCtxMatch(&findCertCtx, cert);
        if(ret < 0) {
            xmlSecInternalError("xmlSecOpenSSLX509FindCertCtxMatch", NULL);
            xmlSecOpenSSLX509FindCertCtxFinalize(&findCertCtx);
            return(NULL);
        } else if(ret == 1) {
            res = cert;
            break;
        }
    }

    /* done */
    xmlSecOpenSSLX509FindCertCtxFinalize(&findCertCtx);
    return(res);
}

X509*
xmlSecOpenSSLX509StoreFindCertByValue(xmlSecKeyDataStorePtr store, xmlSecKeyX509DataValuePtr x509Value) {
    xmlSecOpenSSLX509StoreCtxPtr ctx;
    xmlSecOpenSSLX509FindCertCtx findCertCtx;
    xmlSecOpenSSLSizeT ii;
    int ret;
    X509* res = NULL;

    xmlSecAssert2(store != NULL, NULL);
    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecOpenSSLX509StoreId), NULL);
    xmlSecAssert2(x509Value != NULL, NULL);

    ctx = xmlSecOpenSSLX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, NULL);

    /* do we have any certs at all? */
    if(ctx->untrusted == NULL) {
        return(NULL);
    }
    ret = xmlSecOpenSSLX509FindCertCtxInitializeFromValue(&findCertCtx, x509Value);
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509FindCertCtxInitializeFromValue", NULL);
        xmlSecOpenSSLX509FindCertCtxFinalize(&findCertCtx);
        return(NULL);
    }
    for(ii = 0; ii < sk_X509_num(ctx->untrusted); ++ii) {
        X509 * cert = sk_X509_value(ctx->untrusted, ii);
        if(cert == NULL) {
            continue;
        }

        ret = xmlSecOpenSSLX509FindCertCtxMatch(&findCertCtx, cert);
        if(ret < 0) {
            xmlSecInternalError("xmlSecOpenSSLX509FindCertCtxMatch", NULL);
            xmlSecOpenSSLX509FindCertCtxFinalize(&findCertCtx);
            return(NULL);
        } else if(ret == 1) {
            res = cert;
            break;
        }
    }

    /* done */
    xmlSecOpenSSLX509FindCertCtxFinalize(&findCertCtx);
    return(res);
}

xmlSecKeyPtr
xmlSecOpenSSLX509FindKeyByValue(xmlSecPtrListPtr keysList, xmlSecKeyX509DataValuePtr x509Value) {
    xmlSecOpenSSLX509FindCertCtx findCertCtx;
    xmlSecSize keysListSize, ii;
    xmlSecKeyPtr res = NULL;
    int ret;

    xmlSecAssert2(keysList != NULL, NULL);
    xmlSecAssert2(x509Value != NULL, NULL);

    ret = xmlSecOpenSSLX509FindCertCtxInitializeFromValue(&findCertCtx, x509Value);
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509FindCertCtxInitializeFromValue", NULL);
        xmlSecOpenSSLX509FindCertCtxFinalize(&findCertCtx);
        return(NULL);
    }

    keysListSize = xmlSecPtrListGetSize(keysList);
    for(ii = 0; ii < keysListSize; ++ii) {
        xmlSecKeyPtr key;
        xmlSecKeyDataPtr keyData;
        X509* keyCert;

        /* get key's cert from x509 key data */
        key = (xmlSecKeyPtr)xmlSecPtrListGetItem(keysList, ii);
        if(key == NULL) {
            continue;
        }
        keyData = xmlSecKeyGetData(key, xmlSecOpenSSLKeyDataX509Id);
        if(keyData == NULL) {
            continue;
        }
        keyCert = xmlSecOpenSSLKeyDataX509GetKeyCert(keyData);
        if(keyCert == NULL) {
            continue;
        }

        /* does it match? */
        ret = xmlSecOpenSSLX509FindCertCtxMatch(&findCertCtx, keyCert);
        if(ret < 0) {
            xmlSecInternalError("xmlSecOpenSSLX509FindCertCtxMatch", NULL);
            xmlSecOpenSSLX509FindCertCtxFinalize(&findCertCtx);
            return(NULL);
        } else if(ret == 1) {
            res = key;
            break;
        }
    }

    /* done */
    xmlSecOpenSSLX509FindCertCtxFinalize(&findCertCtx);
    return(res);
}


static int
xmlSecOpenSSLX509StoreVerifyAndCopyCrls(
    X509_STORE* xst,
    X509_STORE_CTX* xsc,
    STACK_OF(X509)* untrusted,
    STACK_OF(X509_CRL)* crls,
    xmlSecKeyInfoCtxPtr keyInfoCtx,
    STACK_OF(X509_CRL)** out_crls
) {
    STACK_OF(X509_CRL)* verified_crls = NULL;
    xmlSecOpenSSLSizeT ii, num, num2;
    int ret;

    xmlSecAssert2(xst != NULL, -1);
    xmlSecAssert2(xsc != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(out_crls != NULL, -1);

    (*out_crls) = NULL;

    /* check if we have anything to copy */
    if(crls == NULL) {
        return(0);
    }
    num = sk_X509_CRL_num(crls);
    if(num <= 0) {
        return(0);
    }

    /* create output crls list */
    verified_crls = sk_X509_CRL_new_null();
    if(verified_crls == NULL) {
        xmlSecOpenSSLError("sk_X509_CRL_new_null", NULL);
        return(-1);
    }
    ret = sk_X509_CRL_reserve(verified_crls, num);
    if(ret != 1) {
        xmlSecOpenSSLError("sk_X509_CRL_reserve", NULL);
        sk_X509_CRL_free(verified_crls);
        return(-1);
    }

    /* verify and copy crls pointers (verified_crls doesn't own the crl pointer!) */
    for(ii = 0; ii < num; ++ii) {
        X509_CRL* crl = sk_X509_CRL_value(crls, ii);
        if(crl == NULL) {
            continue;
        }

        ret = xmlSecOpenSSLX509VerifyCRL(xst, xsc, untrusted, crl, keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecOpenSSLX509VerifyCRL", NULL);
            sk_X509_CRL_free(verified_crls);
            return(-1);
        } else if (ret != 1) {
            /* crl failed verification: this is a hard failure because we expect CRLs to be valid */
            xmlSecOtherError(XMLSEC_ERRORS_R_CRL_VERIFY_FAILED, NULL,
                "xmlSecOpenSSLX509VerifyCRL");
            sk_X509_CRL_free(verified_crls);
            return(-1);
        }
        /* don't duplicate or up_ref the crl since we own
         * the pointer to it */
        num2 = sk_X509_CRL_push(verified_crls, crl);
        if(num2 <= 0) {
            xmlSecOpenSSLError("sk_X509_CRL_push", NULL);
            sk_X509_CRL_free(verified_crls);
            return(-1);
        }
    }

    /* done! */
    (*out_crls) = verified_crls;
    return(0);
}


/* X509_cmp_time is deprecated in OpenSSL 4.0.0. The two APIs have incompatible
   return-value conventions:
     - ASN1_TIME_cmp_time_t() (OpenSSL 4.0): -1 before, 0 equal, 1 after, -2 error
     - X509_cmp_time() (older): -1 before-or-equal, 1 after, 0 error
   This helper reports whether (a) is after (b), normalizing both to:
     1    : (a) is after (b)
     0    : (a) is before or equal to (b)
     < 0  : error */
static int
xmlSecOpenSSLAsn1TimeIsAfter(const ASN1_TIME * a, time_t * b) {
#if defined(XMLSEC_OPENSSL_API_400)
    int ret = ASN1_TIME_cmp_time_t(a, *b);
    if(ret < 0) {
        /* -2 is an error; -1 means (a) is before (b) */
        return(ret == -2 ? -1 : 0);
    }
    /* ret >= 0: 0 means equal, 1 means after */
    return(ret > 0 ? 1 : 0);
#else /* defined(XMLSEC_OPENSSL_API_400) */
    int ret = X509_cmp_time(a, b);
    if(ret < 0) {
        /* before-or-equal */
        return(0);
    }
    if(ret == 0) {
        /* error */
        return(-1);
    }
    /* after */
    return(1);
#endif /* defined(XMLSEC_OPENSSL_API_400) */
}

/* returns outComparisonResult 0 if the verification time (based on the keyInfoCtx) is within
 * the [beginTime, endTime) interval (beginTime <= verification time < endTime);
 * -1 if the verification time is before beginTime;
 * +1 if the verification time is at or after endTime */
static int
xmlSecOpenSSLX509VerifyTime(
    const ASN1_TIME *beginTime,
    const ASN1_TIME *endTime,
    xmlSecKeyInfoCtxPtr keyInfoCtx,
    int *outComparisonResult
) {
    time_t verification_time;

    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(outComparisonResult != NULL, -1);

    /* get verification time */
    if(keyInfoCtx->certsVerificationTime > 0) {
        verification_time = keyInfoCtx->certsVerificationTime;
    } else {
        verification_time = time(NULL);
    }

    if(beginTime != NULL) {
        int ret = xmlSecOpenSSLAsn1TimeIsAfter(beginTime, &verification_time);
        if(ret < 0) {
            xmlSecOpenSSLError("xmlSecOpenSSLAsn1TimeIsAfter(beginTime)", NULL);
            return(-1);
        } else if(ret > 0) {
            /* beginTime is after the verification time: the verification time is before beginTime */
            (*outComparisonResult) = -1;
            return(0);
        }
    }
    if(endTime != NULL) {
        int ret = xmlSecOpenSSLAsn1TimeIsAfter(endTime, &verification_time);
        if(ret < 0) {
            xmlSecOpenSSLError("xmlSecOpenSSLAsn1TimeIsAfter(endTime)", NULL);
            return(-1);
        } else if(ret == 0) {
            /* endTime is at or before the verification time: the verification time is at or after endTime */
            (*outComparisonResult) = 1;
            return(0);
        }
    }

    /* verification time is within the interval */
    (*outComparisonResult) = 0;
    return(0);
}


/* Checks the optional CRL entry certificateIssuer extension (RFC 5280,
 * section 5.3.3): when present, it restricts the entry to certificates
 * issued by one of the listed names. The callers of this function only pass
 * CRLs whose issuer matches the certificate issuer (see
 * xmlSecOpenSSLX509StoreVerifyCertAgainstCrls()), so entries without the
 * extension always apply.
 *
 * Returns 1 if the entry applies to the certificate, 0 if it does not, or
 * a negative value on error. */
static int
xmlSecOpenSSLX509RevokedIssuerMatches(
    X509_REVOKED* revoked_cert,
    XMLSEC_OPENSSL400_CONST X509_NAME* cert_issuer
) {
    GENERAL_NAMES* issuers;
    int crit = -1;
    xmlSecOpenSSLSizeT ii, num;
    int comparisonResult;
    int ret;
    int result = -1;

    xmlSecAssert2(revoked_cert != NULL, -1);
    xmlSecAssert2(cert_issuer != NULL, -1);

    issuers = (GENERAL_NAMES*)X509_REVOKED_get_ext_d2i(revoked_cert, NID_certificate_issuer, &(crit), NULL);
    if((issuers == NULL) && (crit != -1)) {
        /* the extension is present but can not be decoded */
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_DATA, NULL,
            "CRL entry certificateIssuer extension can not be decoded");
        return(-1);
    }
    if(issuers == NULL) {
        /* no certificateIssuer extension: the entry applies to the CRL issuer */
        return(1);
    }

    result = 0;
    num = sk_GENERAL_NAME_num(issuers);
    for(ii = 0; ii < num; ++ii) {
        GENERAL_NAME* gen = sk_GENERAL_NAME_value(issuers, ii);

        if((gen == NULL) || (gen->type != GEN_DIRNAME)) {
            continue;
        }
        ret = xmlSecOpenSSLX509NamesCompare(cert_issuer, gen->d.directoryName, &(comparisonResult));
        if(ret < 0) {
            xmlSecInternalError("xmlSecOpenSSLX509NamesCompare", NULL);
            GENERAL_NAMES_free(issuers);
            return(-1);
        }
        if(comparisonResult == 0) {
            result = 1;
            break;
        }
    }
    GENERAL_NAMES_free(issuers);

    return(result);
}

/* Checks whether the CRL entry carries the removeFromCRL reason code
 * (RFC 5280, section 5.3.1): such entries un-revoke the certificate.
 *
 * Returns 1 if the entry is marked removeFromCRL, 0 if it is not marked
 * (or has no reasonCode extension), or a negative value on error. */
static int
xmlSecOpenSSLX509RevokedIsRemoveFromCrl(X509_REVOKED* revoked_cert) {
    ASN1_ENUMERATED* reason;
    int crit = -1;
    int result = 0;

    xmlSecAssert2(revoked_cert != NULL, -1);

    reason = (ASN1_ENUMERATED*)X509_REVOKED_get_ext_d2i(revoked_cert, NID_crl_reason, &(crit), NULL);
    if((reason == NULL) && (crit != -1)) {
        /* the extension is present but can not be decoded */
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_DATA, NULL,
            "CRL entry reasonCode extension can not be decoded");
        return(-1);
    }
    if(reason != NULL) {
        result = (ASN1_ENUMERATED_get(reason) == CRL_REASON_REMOVE_FROM_CRL);
        ASN1_ENUMERATED_free(reason);
    }

    return(result);
}

static int
xmlSecOpenSSLX509StoreVerifyCertAgainstRevoked(
    X509 * cert,
    STACK_OF(X509_REVOKED) *revoked_certs,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    X509_REVOKED * revoked_cert;
    const ASN1_INTEGER * revoked_cert_serial;
    const ASN1_INTEGER * cert_serial;
    XMLSEC_OPENSSL400_CONST X509_NAME* cert_issuer;
    xmlSecOpenSSLSizeT ii, num;
    int ret;

    xmlSecAssert2(cert != NULL, -1);
    xmlSecAssert2(revoked_certs != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    cert_serial = X509_get_serialNumber(cert);
    if(cert_serial == NULL) {
        xmlSecOpenSSLError("X509_get_serialNumber(cert)", NULL);
        return(-1);
    }

    cert_issuer = X509_get_issuer_name(cert);
    if(cert_issuer == NULL) {
        xmlSecOpenSSLError("X509_get_issuer_name(cert)", NULL);
        return(-1);
    }

    num = sk_X509_REVOKED_num(revoked_certs);
    for(ii = 0; ii < num; ++ii) {
        revoked_cert = sk_X509_REVOKED_value(revoked_certs, ii);
        if(revoked_cert == NULL) {
            continue;
        }

        revoked_cert_serial = X509_REVOKED_get0_serialNumber(revoked_cert);
        if(revoked_cert_serial == NULL) {
            xmlSecOpenSSLError("X509_REVOKED_get0_serialNumber(revoked_cert)", NULL);
            return(-1);
        }

        /* revocation matching policy: this backend matches revocations by
         * serial number, the optional CRL entry certificateIssuer extension
         * and the removeFromCRL reason code, mirroring OpenSSL's CRL lookup
         * (X509_CRL_get0_by_cert()) and its revocation checks; unlike
         * OpenSSL, which does not inspect entry dates at all, this backend
         * also enforces the revocation date against the explicit verification
         * time or the current time unless SKIP_TIME_CHECKS is set. */
        if (ASN1_INTEGER_cmp(cert_serial, revoked_cert_serial) != 0) {
            continue;
        }

        /* the optional certificateIssuer extension restricts the entry to
         * certificates issued by one of the listed names: an entry for a
         * different issuer is not a revocation of this certificate */
        ret = xmlSecOpenSSLX509RevokedIssuerMatches(revoked_cert, cert_issuer);
        if(ret < 0) {
            xmlSecInternalError("xmlSecOpenSSLX509RevokedIssuerMatches", NULL);
            return(-1);
        } else if(ret == 0) {
            continue;
        }

        /* entries marked with the removeFromCRL reason code un-revoke the
         * certificate: treat them as not revoked */
        ret = xmlSecOpenSSLX509RevokedIsRemoveFromCrl(revoked_cert);
        if(ret < 0) {
            xmlSecInternalError("xmlSecOpenSSLX509RevokedIsRemoveFromCrl", NULL);
            return(-1);
        } else if(ret != 0) {
            continue;
        }

        /* honor the SKIP_TIME_CHECKS flag: a matching entry is treated as
         * revoked regardless of its revocation date */
        if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_SKIP_TIME_CHECKS) == 0) {
            const ASN1_TIME* revocationDate;
            int comparisonResult = 0;

            /* the revocation date is a required field in the CRL entry
             * grammar (RFC 5280, section 5.1): a matching entry without
             * it is malformed, so fail instead of silently treating the
             * cert as revoked */
            revocationDate = X509_REVOKED_get0_revocationDate(revoked_cert);
            if(revocationDate == NULL) {
                xmlSecOpenSSLError("X509_REVOKED_get0_revocationDate(revoked_cert)", NULL);
                return(-1);
            }

            ret = xmlSecOpenSSLX509VerifyTime(
                revocationDate,
                NULL,
                keyInfoCtx,
                &comparisonResult
            );
            if(ret < 0) {
                xmlSecInternalError("xmlSecOpenSSLX509VerifyTime", NULL);
                return(-1);
            }
            if(comparisonResult < 0) {
                /* verification time is before the revocation date: the cert is not revoked
                 * ( a forward-dated revocation entry has not taken effect yet) */
                continue;
            }
        }

        /* time checks are skipped or verification time is at / after the revocation date
         * and the cert is revoked */
        return(0);
    }

    /* success: no match */
    return(1);
}

/* Checks the given certificate against every CRL issued by its issuer in
 * @p crls. The input stacks are already filtered by time validity and CRL
 * signatures by the callers (see xmlSecOpenSSLX509StoreFilterAndVerifyCrls()
 * and xmlSecOpenSSLX509StoreVerifyAndCopyCrls()).
 *
 * All matching CRLs are consulted, not just the newest one: a newer CRL of
 * the same issuer does not necessarily supersede an older one. For example,
 * a complete Base CRL and a newer Delta CRL that does not repeat all of the
 * Base CRL revocations (RFC 5280 section 5.2.4) may coexist in a CRL store;
 * consulting only the latest CRL would silently lose the revocations that
 * are present only in the older CRL. Checking all of them fails closed: a
 * certificate that was un-revoked by a newer complete CRL is still rejected
 * while an older CRL that lists it remains in the store and is within its
 * validity window.
 *
 * Returns 1 if the certificate is not revoked, 0 if the certificate is
 * revoked, or a negative value on error. A certificate with no CRL for its
 * issuer is reported as not revoked: the manual check succeeds with "nothing
 * to revoke" on purpose (OpenSSL's built-in path fails when no CRL exists).
 * Callers cannot distinguish fully-checked from no-CRL-available; this is
 * the intentional policy of this backend. */
static int
xmlSecOpenSSLX509StoreVerifyCertAgainstCrls(STACK_OF(X509_CRL) *crls, X509* cert, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    XMLSEC_OPENSSL400_CONST X509_NAME *cert_issuer;
    XMLSEC_OPENSSL400_CONST X509_NAME *crl_issuer;
    X509_CRL *crl;
    STACK_OF(X509_REVOKED) * revoked_certs;
    xmlSecOpenSSLSizeT ii, num;
    int comparisonResult;
    int ret;

    xmlSecAssert2(crls != NULL, -1);
    xmlSecAssert2(cert != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    cert_issuer = X509_get_issuer_name(cert);
    if(cert_issuer == NULL) {
        xmlSecOpenSSLError("X509_get_issuer_name", NULL);
        return(-1);
    }

    num = sk_X509_CRL_num(crls);
    for(ii = 0; ii < num; ++ii) {
        crl = sk_X509_CRL_value(crls, ii);
        if(crl == NULL) {
            continue;
        }

        crl_issuer = X509_CRL_get_issuer(crl);
        if(crl_issuer == NULL) {
            continue;
        }

        /* is this CRL from same issuer? */
        comparisonResult = 0;
        ret = xmlSecOpenSSLX509NamesCompare(crl_issuer, cert_issuer, &comparisonResult);
        if(ret < 0) {
            xmlSecInternalError("xmlSecOpenSSLX509NamesCompare", NULL);
            return(-1);
        }
        if(comparisonResult != 0) {
            /* not the same issuer */
            continue;
        }

        revoked_certs = X509_CRL_get_REVOKED(crl);
        if(revoked_certs == NULL) {
            /* the OPTIONAL 'revoked' field may be absent from a perfectly valid CRL:
             * treat it as an empty revocation set rather than a hard error */
            continue;
        }

        ret = xmlSecOpenSSLX509StoreVerifyCertAgainstRevoked(cert, revoked_certs, keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecOpenSSLX509StoreVerifyCertAgainstRevoked", NULL);
            return(-1);
        } else if(ret != 1) {
            char subject[256], issuer[256];
            int retSubject, retIssuer;

            /* cert is revoked, fail */
            retSubject = xmlSecOpenSSLX509NameToString(X509_get_subject_name(cert), subject, sizeof(subject));
            retIssuer = xmlSecOpenSSLX509NameToString(X509_get_issuer_name(cert), issuer, sizeof(issuer));
            xmlSecOtherError3(XMLSEC_ERRORS_R_CERT_REVOKED, NULL,
                    "subject=%s; issuer=%s",
                    ((retSubject >= 0) ? subject : "unknown"),
                    ((retIssuer >= 0) ? issuer : "unknown"));
            return(0);
        }
    }

    /* success: verified! */
    return(1);
}


static int
xmlSecOpenSSLX509StoreVerifyCertsAgainstCrls(STACK_OF(X509)* chain, STACK_OF(X509_CRL)* crls, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    X509 * cert;
    xmlSecOpenSSLSizeT ii, num_certs;
    int ret;

    xmlSecAssert2(chain != NULL, -1);
    xmlSecAssert2(crls != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* find all CRLs that apply to each cert */
    num_certs = sk_X509_num(chain);
    for(ii = 0; ii < num_certs; ++ii) {
        cert = sk_X509_value(chain, ii);
        if(cert == NULL) {
            continue;
        }
        ret = xmlSecOpenSSLX509StoreVerifyCertAgainstCrls(crls, cert, keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecOpenSSLX509StoreVerifyCertAgainstCrls", NULL);
            return(-1);
        } else if(ret != 1) {
            /* cert was revoked */
            return(0);
        }
    }

    /* success! */
    return(1);
}

static int
xmlSecOpenSSLX509StoreSetCtx(X509_STORE_CTX* xsc, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    X509_VERIFY_PARAM * vpm = NULL;
    unsigned long vpm_flags = 0;
    int ret;

    xmlSecAssert2(xsc != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* set verification params: we verify CRLs manually because OpenSSL fails cert verification if there is no CRL */
    vpm = X509_VERIFY_PARAM_new();
    if(vpm == NULL) {
        xmlSecOpenSSLError("X509_VERIFY_PARAM_new", NULL);
        return(-1);
    }
    vpm_flags = X509_VERIFY_PARAM_get_flags(vpm);
    vpm_flags &= (~((unsigned long)X509_V_FLAG_CRL_CHECK));
    if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_SKIP_TIME_CHECKS) != 0) {
        /*
         * SKIP_TIME_CHECKS takes precedence over certsVerificationTime: setting
         * both X509_V_FLAG_USE_CHECK_TIME and X509_V_FLAG_NO_CHECK_TIME on the
         * same param is a contradictory combination that OpenSSL resolves
         * differently across versions (1.1.1t/3.x check the cert against the
         * given time, 4.x skips the check altogether). Skipping the time checks
         * is what the flag explicitly requests and matches the CRL time checks
         * in xmlSecOpenSSLX509VerifyCRLTimeValidity() as well as the GnuTLS and
         * MSCrypto backends.
         */
        vpm_flags |= X509_V_FLAG_NO_CHECK_TIME;
    } else
    if(keyInfoCtx->certsVerificationTime > 0) {
        vpm_flags |= X509_V_FLAG_USE_CHECK_TIME;
        X509_VERIFY_PARAM_set_time(vpm, keyInfoCtx->certsVerificationTime);
    }

    /* X509_VERIFY_PARAM_set_time() and X509_VERIFY_PARAM_set_depth() return void
     * (they cannot fail), so only set_flags() needs a return value check */
    ret = X509_VERIFY_PARAM_set_flags(vpm, vpm_flags);
    if(ret != 1) {
        xmlSecOpenSSLError("X509_VERIFY_PARAM_set_flags", NULL);
        X509_VERIFY_PARAM_free(vpm);
        return(-1);
    }
    X509_VERIFY_PARAM_set_depth(vpm, keyInfoCtx->certsVerificationDepth);

    X509_STORE_CTX_set0_param(xsc, vpm);
    vpm = NULL; /* owned by xsc now */

    /* done */
    return(0);
}

static int
xmlSecOpenSSLX509StoreVerifyCert(
    X509* cert,
    X509_STORE* xst,
    X509_STORE_CTX* xsc,
    STACK_OF(X509)* untrusted,
    STACK_OF(X509_CRL)* crls,
    STACK_OF(X509_CRL)* crls2,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    STACK_OF(X509)* chain;
    int ret;
    int res = -1;

    xmlSecAssert2(cert != NULL, -1);
    xmlSecAssert2(xst != NULL, -1);
    xmlSecAssert2(xsc != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* init context and set verification params from keyinfo ctx*/
    ret = X509_STORE_CTX_init(xsc, xst, cert, untrusted);
    if(ret != 1) {
        xmlSecOpenSSLError("X509_STORE_CTX_init", NULL);
        goto done;
    }
    ret = xmlSecOpenSSLX509StoreSetCtx(xsc, keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509StoreSetCtx", NULL);
        goto done;
    }

    /* verify */
    ret = X509_verify_cert(xsc);
    if(ret < 0) {
        xmlSecOpenSSLError("X509_verify_cert", NULL);
        goto done;
    } else if(ret != 1) {
        X509 * err_cert = NULL;
        int err = 0;

        /* not verified: get error */
        err_cert = X509_STORE_CTX_get_current_cert(xsc);
        err = X509_STORE_CTX_get_error(xsc);
        if((err != 0) && (err_cert != NULL)) {
            const char* err_msg;
            char subject[256], issuer[256];
            int retSubject, retIssuer;

            retSubject = xmlSecOpenSSLX509NameToString(X509_get_subject_name(err_cert), subject, sizeof(subject));
            retIssuer = xmlSecOpenSSLX509NameToString(X509_get_issuer_name(err_cert), issuer, sizeof(issuer));
            err_msg = X509_verify_cert_error_string(err);

            switch (err) {
            case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT:
                xmlSecOtherError5(XMLSEC_ERRORS_R_CERT_ISSUER_FAILED, NULL,
                    "subject=%s; issuer=%s; err=%d; msg=%s",
                    ((retSubject >= 0) ? subject : "unknown"),
                    ((retIssuer >= 0) ? issuer : "unknown"),
                    err,
                    xmlSecErrorsSafeString(err_msg));
                break;
            case X509_V_ERR_CERT_NOT_YET_VALID:
            case X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD:
                xmlSecOtherError5(XMLSEC_ERRORS_R_CERT_NOT_YET_VALID, NULL,
                    "subject=%s; issuer=%s; err=%d; msg=%s",
                    ((retSubject >= 0) ? subject : "unknown"),
                    ((retIssuer >= 0) ? issuer : "unknown"),
                    err,
                    xmlSecErrorsSafeString(err_msg));
                break;
            case X509_V_ERR_CERT_HAS_EXPIRED:
            case X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD:
                xmlSecOtherError5(XMLSEC_ERRORS_R_CERT_HAS_EXPIRED, NULL,
                    "subject=%s; issuer=%s; err=%d; msg=%s",
                    ((retSubject >= 0) ? subject : "unknown"),
                    ((retIssuer >= 0) ? issuer : "unknown"),
                    err,
                    xmlSecErrorsSafeString(err_msg));
                break;
            default:
                xmlSecOtherError5(XMLSEC_ERRORS_R_CERT_VERIFY_FAILED, NULL,
                    "subject=%s; issuer=%s; err=%d; msg=%s",
                    ((retSubject >= 0) ? subject : "unknown"),
                    ((retIssuer >= 0) ? issuer : "unknown"),
                    err,
                    xmlSecErrorsSafeString(err_msg));
                break;
            }
        } else if(err != 0) {
            const char* err_msg;

            err_msg = X509_verify_cert_error_string(err);
            xmlSecOtherError3(XMLSEC_ERRORS_R_CERT_VERIFY_FAILED, NULL,
                "err=%d; msg=%s", err, xmlSecErrorsSafeString(err_msg));
        } else {
            xmlSecOtherError(XMLSEC_ERRORS_R_CERT_VERIFY_FAILED, NULL, "cert verification failed");
        }

        /* not verified */
        res = 0;
        goto done;
    }

    chain = X509_STORE_CTX_get0_chain(xsc);
    if(chain == NULL) {
        xmlSecOpenSSLError("X509_STORE_CTX_get0_chain", NULL);
        goto done;
    }

    /* now check against crls */
    if(crls != NULL) {
        ret = xmlSecOpenSSLX509StoreVerifyCertsAgainstCrls(chain, crls, keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecOpenSSLX509StoreVerifyCertsAgainstCrls(crls)", NULL);
            goto done;
        } else if(ret != 1) {
            /* not verified */
            res = 0;
            goto done;
        }
    }
    if(crls2 != NULL) {
        ret = xmlSecOpenSSLX509StoreVerifyCertsAgainstCrls(chain, crls2, keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecOpenSSLX509StoreVerifyCertsAgainstCrls(crls2)", NULL);
            goto done;
        } else if(ret != 1) {
            /* not verified */
            res = 0;
            goto done;
        }
    }

    /* success: verified */
    res = 1;

done:
    X509_STORE_CTX_cleanup(xsc);
    return(res);
}

/*
 * Filters a store CRL stack by time validity and verifies the signatures of
 * the CRLs that pass the time check; the result is stored in *out_crls as a
 * new stack that contains only CRLs that are both time-valid
 * (thisUpdate <= verification_time < nextUpdate) and signature-verified.
 *
 * CRLs that fail any check are skipped (the reason is logged by
 * xmlSecOpenSSLX509VerifyCRL() and its helpers): store CRLs are adopted
 * without verification (see xmlSecOpenSSLX509StoreAdoptCrl() and the
 * generic app loaders), so an unverifiable CRL must not drive revocation
 * decisions. Otherwise a forged CRL inside its validity window could falsely
 * revoke valid certificates (revocation checks consult every time-valid CRL
 * of the certificate's issuer, see xmlSecOpenSSLX509StoreVerifyCertAgainstCrls()).
 * CRLs whose issuer certificate is not available (not in the trusted store nor in
 * the untrusted set) cannot be signature-verified and are skipped as well,
 * matching the "no CRL for this issuer" policy of
 * xmlSecOpenSSLX509StoreVerifyCertAgainstCrls().
 *
 * Returns 0 on success and -1 on failure.
 * Sets *out_crls to NULL if the input stack is NULL/empty.
 * The returned stack does not own the CRL pointers.
 */
static int
xmlSecOpenSSLX509StoreFilterAndVerifyCrls(X509_STORE* xst, X509_STORE_CTX* xsc, STACK_OF(X509)* untrusted,
    STACK_OF(X509_CRL)* crls, xmlSecKeyInfoCtxPtr keyInfoCtx, STACK_OF(X509_CRL)** out_crls
) {
    STACK_OF(X509_CRL)* res = NULL;
    xmlSecOpenSSLSizeT ii, num;
    int ret;

    xmlSecAssert2(xst != NULL, -1);
    xmlSecAssert2(xsc != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(out_crls != NULL, -1);

    (*out_crls) = NULL;

    if(crls == NULL) {
        return(0);
    }
    num = sk_X509_CRL_num(crls);
    if(num <= 0) {
        return(0);
    }

    res = sk_X509_CRL_new_null();
    if(res == NULL) {
        xmlSecOpenSSLError("sk_X509_CRL_new_null", NULL);
        return(-1);
    }

    for(ii = 0; ii < num; ++ii) {
        X509_CRL* crl = sk_X509_CRL_value(crls, ii);
        if(crl == NULL) {
            continue;
        }

        /* time validity + signature verification; the failure reasons are
         * logged inside */
        ret = xmlSecOpenSSLX509VerifyCRL(xst, xsc, untrusted, crl, keyInfoCtx);
        if(ret < 0) {
            /* don't abort on error, just continue since errors can be triggered by
             * bad CRL structure, etc. (see the comment above the function) */
            xmlSecInternalError("xmlSecOpenSSLX509VerifyCRL", NULL);
            continue;
        } else if(ret != 1) {
            /* CRL is not time-valid or not verified: skip it (see the
             * comment above the function) */
            continue;
        }

        if(sk_X509_CRL_push(res, crl) <= 0) {
            xmlSecOpenSSLError("sk_X509_CRL_push", NULL);
            sk_X509_CRL_free(res);
            return(-1);
        }
    }

    (*out_crls) = res;
    return(0);
}

/**
 * @brief Verifies the given certificates list against the store.
 * @param store the pointer to the X509 key data store.
 * @param certs the untrusted certificates stack.
 * @param crls the CRLs stack.
 * @param keyInfoCtx the pointer to the &lt;dsig:KeyInfo/&gt; element processing context.
 * @return a borrowed pointer to the first verified certificate, or NULL if the cert is not verified or an error occurs; the caller must NOT free it.
 */
X509*
xmlSecOpenSSLX509StoreVerify(
    xmlSecKeyDataStorePtr store,
    STACK_OF(X509)* certs,
    STACK_OF(X509_CRL)* crls,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlSecOpenSSLX509StoreCtxPtr ctx;
    STACK_OF(X509)* all_untrusted_certs = NULL;
    STACK_OF(X509_CRL)* verified_crls = NULL;
    STACK_OF(X509_CRL)* verified_store_crls = NULL;
    unsigned long* all_untrusted_subject_hashes = NULL;
    unsigned long* all_untrusted_issuer_hashes = NULL;
    X509 * res = NULL;
    X509 * cert;
    X509* childCert;
    X509_STORE_CTX *xsc = NULL;
    xmlSecOpenSSLSizeT ii, num;
    int ret;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecOpenSSLX509StoreId), NULL);
    xmlSecAssert2(certs != NULL, NULL);
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    ctx = xmlSecOpenSSLX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(ctx->xst != NULL, NULL);

    /* reuse xsc for both crls and certs verification */
    xsc = X509_STORE_CTX_new_ex(xmlSecOpenSSLGetLibCtx(), NULL);
    if(xsc == NULL) {
        xmlSecOpenSSLError("X509_STORE_CTX_new_ex", xmlSecKeyDataStoreGetName(store));
        goto done;
    }

    /* create a combined list of all untrusted certs (new list doesn't OWN certs) */
    all_untrusted_certs = xmlSecOpenSSLX509StoreCombineCerts(certs, ctx->untrusted);
    if(all_untrusted_certs == NULL) {
        xmlSecInternalError("xmlSecOpenSSLX509StoreCombineCerts", NULL);
        goto done;
    }

    /* if cert verification is disabled, return the first leaf cert without
     * touching CRLs, hashes, or other verification-only state.
     */
    if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_DONT_VERIFY_CERTS) != 0) {
        num = sk_X509_num(certs);
        for(ii = 0; ii < num; ++ii) {
            cert = sk_X509_value(certs, ii);
            if(cert == NULL) {
                continue;
            }

            ret = xmlSecOpenSSLX509FindChildCert(
                cert,
                all_untrusted_certs,
                NULL,
                NULL,
                &childCert
            );
            if(ret != 0) {
                xmlSecInternalError("xmlSecOpenSSLX509FindChildCert", NULL);
                goto done;
            }
            if(childCert != NULL) {
                continue;
            }

            res = cert;
            goto done;
        }

        goto done;
    }

    /* precompute the name hashes for the combined list once: FindChildCert()
     * is called once per cert below and would otherwise recompute
     * X509_NAME_hash_ex() for every combined-list entry on every call */
    ret = xmlSecOpenSSLX509GetCertsHashes(
        all_untrusted_certs,
        &(all_untrusted_subject_hashes),
        &(all_untrusted_issuer_hashes)
    );
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509GetCertsHashes", NULL);
        goto done;
    }

    /* copy and verify the KeyInfo CRLs (a CRL that fails verification is a hard error) */
    ret = xmlSecOpenSSLX509StoreVerifyAndCopyCrls(ctx->xst, xsc, all_untrusted_certs, crls, keyInfoCtx, &verified_crls);
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509StoreVerifyAndCopyCrls", xmlSecKeyDataStoreGetName(store));
        goto done;
    }

    /* filter the store CRLs by time validity and verify their signatures:
     * CRLs that are not time-valid or not verified are skipped (store CRLs
     * are adopted without verification, see xmlSecOpenSSLX509StoreAdoptCrl)
     */
    ret = xmlSecOpenSSLX509StoreFilterAndVerifyCrls(ctx->xst, xsc, all_untrusted_certs, ctx->crls, keyInfoCtx, &verified_store_crls);
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509StoreFilterAndVerifyCrls", xmlSecKeyDataStoreGetName(store));
        goto done;
    }

    /* get one cert after another and try to verify */
    num = sk_X509_num(certs);
    for(ii = 0; ii < num; ++ii) {
        cert = sk_X509_value(certs, ii);
        if(cert == NULL) {
            continue;
        }

        /* we only attempt to verify "leaf" certs without children */
        ret = xmlSecOpenSSLX509FindChildCert(
            cert,
            all_untrusted_certs,
            all_untrusted_subject_hashes,
            all_untrusted_issuer_hashes,
            &childCert
        );
        if(ret != 0) {
            xmlSecInternalError("xmlSecOpenSSLX509FindChildCert", NULL);
            goto done;
        }
        if(childCert != NULL) {
            continue;
        }

        ret = xmlSecOpenSSLX509StoreVerifyCert(
            cert,
            ctx->xst,
            xsc,
            all_untrusted_certs,
            verified_crls,
            verified_store_crls,
            keyInfoCtx
        );
        if(ret < 0) {
            xmlSecInternalError("xmlSecOpenSSLX509StoreVerifyCert", xmlSecKeyDataStoreGetName(store));
            goto done;
        } else if(ret != 1) {
            continue;
        }

        /* success! */
        res = cert;
        break;
    }

done:
    /* only free sk_* structures, not the certs or crls because caller owns pointers
     * or the store does and we didn't up_ref / dup certs when creating the sk_*'s.
     */
    if(all_untrusted_certs != NULL) {
        sk_X509_free(all_untrusted_certs);
    }
    if(all_untrusted_subject_hashes != NULL) {
        OPENSSL_free(all_untrusted_subject_hashes);
    }
    if(all_untrusted_issuer_hashes != NULL) {
        OPENSSL_free(all_untrusted_issuer_hashes);
    }
    if(verified_crls != NULL) {
        sk_X509_CRL_free(verified_crls);
    }
    if(verified_store_crls != NULL) {
        sk_X509_CRL_free(verified_store_crls);
    }
    if(xsc != NULL) {
        X509_STORE_CTX_free(xsc);
    }
    return(res);
}

/**
 * @brief Verifies @p key against the X509 store.
 * @param store the pointer to the X509 key data store.
 * @param key the pointer to the key.
 * @param keyInfoCtx the pointer to the &lt;dsig:KeyInfo/&gt; element processing context.
 *
 * The function:
 * - Checks that the key certificate is present
 * - Checks that the key certificate is valid
 *
 * @return 1 if the key is verified, 0 otherwise, or a negative value if an error occurs.
 */
int
xmlSecOpenSSLX509StoreVerifyKey(
    xmlSecKeyDataStorePtr store,
    xmlSecKeyPtr key,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlSecOpenSSLX509StoreCtxPtr ctx;
    xmlSecKeyDataPtr x509Data;
    X509* keyCert;
    STACK_OF(X509)* certs;
    STACK_OF(X509_CRL)* crls;
    X509_STORE_CTX *xsc = NULL;
    STACK_OF(X509)* all_untrusted_certs = NULL;
    STACK_OF(X509_CRL)* verified_crls = NULL;
    STACK_OF(X509_CRL)* verified_store_crls = NULL;
    int ret;
    int res = -1;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecOpenSSLX509StoreId), -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);


    ctx = xmlSecOpenSSLX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->xst != NULL, -1);

    /* retrieve X509 data and get key cert */
    x509Data = xmlSecKeyGetData(key, xmlSecOpenSSLKeyDataX509Id);
    if(x509Data == NULL) {
        /* policy note: a key without the X509 key-data component is an internal
         * error (-1) while a component without a key cert is "not verified"
         * (0). Both fail closed; the distinction reflects that this function
         * is only expected to run for keys that carry X509 data. */
        xmlSecInternalError("xmlSecKeyGetData(xmlSecOpenSSLKeyDataX509Id)",
            xmlSecKeyDataStoreGetName(store));
        return(-1);
    }
    keyCert = xmlSecOpenSSLKeyDataX509GetKeyCert(x509Data);
    if(keyCert == NULL) {
        xmlSecInternalError("xmlSecOpenSSLKeyDataX509GetKeyCert",
            xmlSecKeyDataStoreGetName(store));
        res = 0; /* verification failed */
        goto done;
    }

    /* do we even need to verify the key cert? */
    if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_DONT_VERIFY_CERTS) != 0) {
        res = 1;
        goto done;
    }

    certs = xmlSecOpenSSLKeyDataX509GetCerts(x509Data);
    crls = xmlSecOpenSSLKeyDataX509GetCrls(x509Data);

    /* reuse xsc for both crls and certs verification */
    xsc = X509_STORE_CTX_new_ex(xmlSecOpenSSLGetLibCtx(), NULL);
    if(xsc == NULL) {
        xmlSecOpenSSLError("X509_STORE_CTX_new_ex",
            xmlSecKeyDataStoreGetName(store));
        goto done;
    }

    /* create a combined list of all untrusted certs (new list doesn't OWN certs) */
    all_untrusted_certs = xmlSecOpenSSLX509StoreCombineCerts(certs, ctx->untrusted);
    if(all_untrusted_certs == NULL) {
        xmlSecInternalError("xmlSecOpenSSLX509StoreCombineCerts",
            xmlSecKeyDataStoreGetName(store));
        goto done;
    }

    /* copy and verify the KeyInfo CRLs (a CRL that fails verification is a hard error) */
    ret = xmlSecOpenSSLX509StoreVerifyAndCopyCrls(ctx->xst, xsc, all_untrusted_certs, crls, keyInfoCtx, &verified_crls);
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509StoreVerifyAndCopyCrls",
            xmlSecKeyDataStoreGetName(store));
        goto done;
    }

    /* filter the store CRLs by time validity and verify their signatures:
     * CRLs that are not time-valid or not verified are skipped (store CRLs
     * are adopted without verification, see xmlSecOpenSSLX509StoreAdoptCrl)
     */
    ret = xmlSecOpenSSLX509StoreFilterAndVerifyCrls(
        ctx->xst,
        xsc,
        all_untrusted_certs,
        ctx->crls,
        keyInfoCtx,
        &verified_store_crls
    );
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509StoreFilterAndVerifyCrls",
            xmlSecKeyDataStoreGetName(store));
        goto done;
    }

    /* verify */
    ret = xmlSecOpenSSLX509StoreVerifyCert(
        keyCert,
        ctx->xst,
        xsc,
        all_untrusted_certs,
        verified_crls,
        verified_store_crls,
        keyInfoCtx
    );
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509StoreVerifyCert",
            xmlSecKeyDataStoreGetName(store));
        goto done;
    } else if(ret != 1) {
        res = 0; /* verification failed */
        goto done;
    }

    /* success! */
    res = 1;

done:
    /* only free sk_* structures, not the certs or crls because caller owns pointers
     * or the store does and we didn't up_ref / dup certs when creating the sk_*'s.
     */
    if(all_untrusted_certs != NULL) {
        sk_X509_free(all_untrusted_certs);
    }
    if(verified_crls != NULL) {
        sk_X509_CRL_free(verified_crls);
    }
    if(verified_store_crls != NULL) {
        sk_X509_CRL_free(verified_store_crls);
    }
    if(xsc != NULL) {
        X509_STORE_CTX_free(xsc);
    }
    return(res);
}

/**
 * @brief Verifies @p crl by checking:
 * @param store the pointer to the X509 key data store.
 * @param crl the CRL to verify.
 * @param keyInfoCtx the key info context for verification parameters.
 *
 * 1. Signature is valid (signed by an issuer cert found among the untrusted certificates or
 *    the trusted store)
 * 2. thisUpdate <= verification_time < nextUpdate
 *
 * @return 1 if verified, 0 if not verified, or a negative value on error.
 */
int
xmlSecOpenSSLX509StoreVerifyCrl(xmlSecKeyDataStorePtr store, X509_CRL* crl,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlSecOpenSSLX509StoreCtxPtr ctx;
    X509_STORE_CTX *xsc = NULL;
    int ret;
    int res = -1;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecOpenSSLX509StoreId), -1);
    xmlSecAssert2(crl != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* do we even need to verify the CRL? */
    if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_DONT_VERIFY_CERTS) != 0) {
        return(1);
    }

    ctx = xmlSecOpenSSLX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->xst != NULL, -1);

    /* Create store context */
    xsc = X509_STORE_CTX_new_ex(xmlSecOpenSSLGetLibCtx(), NULL);
    if(xsc == NULL) {
        xmlSecOpenSSLError("X509_STORE_CTX_new_ex", xmlSecKeyDataStoreGetName(store));
        goto done;
    }

    /* Verify CRL signature, issuer, and time validity */
    ret = xmlSecOpenSSLX509VerifyCRL(ctx->xst, xsc, ctx->untrusted, crl, keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509VerifyCRL", xmlSecKeyDataStoreGetName(store));
        goto done;
    } else if(ret != 1) {
        /* Verification failed */
        res = 0;
        goto done;
    }

    /* Success */
    res = 1;

done:
    if(xsc != NULL) {
        X509_STORE_CTX_free(xsc);
    }
    return(res);
}

/**
 * @brief Adds cert to the trusted or untrusted store.
 * @details On success, ownership of @p cert transfers to the store; on failure the caller retains ownership.
 * @param store the pointer to the X509 key data store.
 * @param cert the pointer to OpenSSL X509 certificate.
 * @param type the certificate type (trusted/untrusted).
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecOpenSSLX509StoreAdoptCert(xmlSecKeyDataStorePtr store, X509* cert, xmlSecKeyDataType type) {
    xmlSecOpenSSLX509StoreCtxPtr ctx;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecOpenSSLX509StoreId), -1);
    xmlSecAssert2(cert != NULL, -1);

    ctx = xmlSecOpenSSLX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);

    if((type & xmlSecKeyDataTypeTrusted) != 0) {
        int ret;

        xmlSecAssert2(ctx->xst != NULL, -1);

        ret = X509_STORE_add_cert(ctx->xst, cert);
        if(ret != 1) {
            xmlSecOpenSSLError("X509_STORE_add_cert",
                               xmlSecKeyDataStoreGetName(store));
            return(-1);
        }
        /* add cert increments the reference */
        X509_free(cert);
    } else {
        xmlSecOpenSSLSizeT ret;

        xmlSecAssert2(ctx->untrusted != NULL, -1);

        ret = sk_X509_push(ctx->untrusted, cert);
        if(ret <= 0) {
            xmlSecOpenSSLError("sk_X509_push", xmlSecKeyDataStoreGetName(store));
            return(-1);
        }
    }
    return(0);
}

/**
 * @brief Adds X509 CRL to the store.
 * @details On success, ownership of @p crl transfers to the store; on failure the caller retains ownership.
 * @param store the pointer to the X509 key data store.
 * @param crl the pointer to OpenSSL X509_CRL.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecOpenSSLX509StoreAdoptCrl(xmlSecKeyDataStorePtr store, X509_CRL* crl) {
    xmlSecOpenSSLX509StoreCtxPtr ctx;
    xmlSecOpenSSLSizeT ret;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecOpenSSLX509StoreId), -1);
    xmlSecAssert2(crl != NULL, -1);

    ctx = xmlSecOpenSSLX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->crls != NULL, -1);

    ret = sk_X509_CRL_push(ctx->crls, crl);
    if(ret <= 0) {
        xmlSecOpenSSLError("sk_X509_CRL_push", xmlSecKeyDataStoreGetName(store));
        return(-1);
    }

    return (0);
}

/**
 * @brief Adds all certs in the @p path to the list of trusted certs in @p store.
 * @param store the pointer to OpenSSL x509 store.
 * @param path the path to the certs dir.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecOpenSSLX509StoreAddCertsPath(xmlSecKeyDataStorePtr store, const char *path) {
    xmlSecOpenSSLX509StoreCtxPtr ctx;
    X509_LOOKUP *lookup = NULL;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecOpenSSLX509StoreId), -1);
    xmlSecAssert2(path != NULL, -1);

    ctx = xmlSecOpenSSLX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->xst != NULL, -1);

    lookup = X509_STORE_add_lookup(ctx->xst, X509_LOOKUP_hash_dir());
    if(lookup == NULL) {
        xmlSecOpenSSLError("X509_STORE_add_lookup",
                           xmlSecKeyDataStoreGetName(store));
        return(-1);
    }
    if(!X509_LOOKUP_add_dir(lookup, path, X509_FILETYPE_PEM)) {
        xmlSecOpenSSLError2("X509_LOOKUP_add_dir",
                            xmlSecKeyDataStoreGetName(store),
                            "path='%s'",
                            xmlSecErrorsSafeString(path));
        return(-1);
    }
    return(0);
}

/**
 * @brief Adds all certs in the file to the list of trusted certs in @p store.
 * @param store the pointer to OpenSSL x509 store.
 * @param filename the certs file.
 *
 * It is possible for the file to contain multiple certs.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecOpenSSLX509StoreAddCertsFile(xmlSecKeyDataStorePtr store, const char *filename) {
    xmlSecOpenSSLX509StoreCtxPtr ctx;
    X509_LOOKUP *lookup = NULL;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecOpenSSLX509StoreId), -1);
    xmlSecAssert2(filename != NULL, -1);

    ctx = xmlSecOpenSSLX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->xst != NULL, -1);

    lookup = X509_STORE_add_lookup(ctx->xst, X509_LOOKUP_file());
    if(lookup == NULL) {
        xmlSecOpenSSLError("X509_STORE_add_lookup",
                           xmlSecKeyDataStoreGetName(store));
        return(-1);
    }
    if(!X509_LOOKUP_load_file(lookup, filename, X509_FILETYPE_PEM)) {
        xmlSecOpenSSLError2("X509_LOOKUP_load_file",
                            xmlSecKeyDataStoreGetName(store),
                            "filename='%s'",
                            xmlSecErrorsSafeString(filename));
        return(-1);
    }
    return(0);
}

static int
xmlSecOpenSSLX509StoreInitialize(xmlSecKeyDataStorePtr store) {
    const xmlChar* path;
    X509_LOOKUP *lookup = NULL;
    int ret;

    xmlSecOpenSSLX509StoreCtxPtr ctx;
    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecOpenSSLX509StoreId), -1);

    ctx = xmlSecOpenSSLX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);

    memset(ctx, 0, sizeof(xmlSecOpenSSLX509StoreCtx));

    ctx->xst = X509_STORE_new();
    if(ctx->xst == NULL) {
        xmlSecOpenSSLError("X509_STORE_new", xmlSecKeyDataStoreGetName(store));
        return(-1);
    }

    ret = X509_STORE_set_default_paths_ex(ctx->xst, xmlSecOpenSSLGetLibCtx(), NULL);
    if(ret != 1) {
        xmlSecOpenSSLError("X509_STORE_set_default_paths_ex", xmlSecKeyDataStoreGetName(store));
        return(-1);
    }


    lookup = X509_STORE_add_lookup(ctx->xst, X509_LOOKUP_hash_dir());
    if(lookup == NULL) {
        xmlSecOpenSSLError("X509_STORE_add_lookup",
                           xmlSecKeyDataStoreGetName(store));
        return(-1);
    }

    path = xmlSecOpenSSLGetDefaultTrustedCertsFolder();
    if(path != NULL) {
        if(!X509_LOOKUP_add_dir(lookup, (char*)path, X509_FILETYPE_PEM)) {
            xmlSecOpenSSLError2("X509_LOOKUP_add_dir",
                                xmlSecKeyDataStoreGetName(store),
                                "path='%s'",
                                xmlSecErrorsSafeString(path));
            return(-1);
        }
    } else {
        if(!X509_LOOKUP_add_dir(lookup, NULL, X509_FILETYPE_DEFAULT)) {
            xmlSecOpenSSLError("X509_LOOKUP_add_dir", xmlSecKeyDataStoreGetName(store));
            return(-1);
        }
    }

    ctx->untrusted = sk_X509_new_null();
    if(ctx->untrusted == NULL) {
        xmlSecOpenSSLError("sk_X509_new_null", xmlSecKeyDataStoreGetName(store));
        return(-1);
    }

    ctx->crls = sk_X509_CRL_new_null();
    if(ctx->crls == NULL) {
        xmlSecOpenSSLError("sk_X509_CRL_new_null", xmlSecKeyDataStoreGetName(store));
        return(-1);
    }

    ctx->vpm = X509_VERIFY_PARAM_new();
    if(ctx->vpm == NULL) {
        xmlSecOpenSSLError("X509_VERIFY_PARAM_new", xmlSecKeyDataStoreGetName(store));
        return(-1);
    }
    X509_VERIFY_PARAM_set_depth(ctx->vpm, XMLSEC_KEYINFO_DEFAULT_MAX_CERT_VERIFICATION_DEPTH); /* the default maximum cert verification depth in xmlsec */
    ret = X509_STORE_set1_param(ctx->xst, ctx->vpm);
    if(ret != 1) {
        xmlSecOpenSSLError("X509_STORE_set1_param", xmlSecKeyDataStoreGetName(store));
        return(-1);
    }


    return(0);
}

static void
xmlSecOpenSSLX509StoreFinalize(xmlSecKeyDataStorePtr store) {
    xmlSecOpenSSLX509StoreCtxPtr ctx;
    xmlSecAssert(xmlSecKeyDataStoreCheckId(store, xmlSecOpenSSLX509StoreId));

    ctx = xmlSecOpenSSLX509StoreGetCtx(store);
    xmlSecAssert(ctx != NULL);


    if(ctx->xst != NULL) {
        X509_STORE_free(ctx->xst);
    }
    if(ctx->untrusted != NULL) {
        sk_X509_pop_free(ctx->untrusted, X509_free);
    }
    if(ctx->crls != NULL) {
        sk_X509_CRL_pop_free(ctx->crls, X509_CRL_free);
    }
    if(ctx->vpm != NULL) {
        X509_VERIFY_PARAM_free(ctx->vpm);
    }

    OPENSSL_cleanse(ctx, sizeof(xmlSecOpenSSLX509StoreCtx));
}


/******************************************************************************
 *
 * Low-level x509 functions
 *
 *****************************************************************************/

/*
 * Checks whether a certificate from the trusted store may be used as a CRL
 * issuer: the certificate validity period must contain the verification time.
 * The CRL signing key usage is checked by the caller (see xmlSecOpenSSLX509CertCanSignCrl()).
 * The verification time selection and the SKIP_TIME_CHECKS flag are handled
 * the same way as in xmlSecOpenSSLX509VerifyCRLTimeValidity().
 *
 * Returns 1 if the certificate is acceptable, 0 if it is not acceptable
 * (not yet valid or expired), or a negative value on error.
 */
static int
xmlSecOpenSSLX509TrustedIssuerCertIsValid(X509* cert, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    int timeComparisonResult = 0;
    int ret;

    xmlSecAssert2(cert != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* honor the SKIP_TIME_CHECKS flag: the certificate path honors it via
     * X509_V_FLAG_NO_CHECK_TIME (see xmlSecOpenSSLX509StoreSetCtx) */
    if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_SKIP_TIME_CHECKS) != 0) {
        return(1);
    }

    /* notBefore and notAfter are REQUIRED in the certificate grammar (RFC
     * 5280 section 4.1.2.5), so the NULL handling below is only defensive
     * for malformed certificates and treats a missing bound as unbounded */
    ret = xmlSecOpenSSLX509VerifyTime(
        X509_get0_notBefore(cert),
        X509_get0_notAfter(cert),
        keyInfoCtx,
        &timeComparisonResult
    );
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509VerifyTime", NULL);
        return(-1);
    }
    if(timeComparisonResult != 0) {
        /* not yet valid or expired */
        return(0);
    }

    /* success */
    return(1);
}

/*
 * Checks whether the certificate may be used to sign CRLs.
 * Returns 1 if the keyUsage extension is absent or asserts the cRLSign bit,
 * 0 if the keyUsage extension is present but does not assert cRLSign
 * (RFC 5280 section 6.3.3), or a negative value on error.
 *
 * Errors are not reported through the xmlsec error log so that callers can
 * quietly probe issuer certificate candidates and reject bad ones.
 */
static int
xmlSecOpenSSLX509CertCanSignCrl(X509* cert) {
    XMLSEC_OPENSSL400_CONST X509_EXTENSION* ext;
    ASN1_BIT_STRING* keyUsage;
    int index;
    int res = -1;

    xmlSecAssert2(cert != NULL, -1);

    index = X509_get_ext_by_NID(cert, NID_key_usage, -1);
    if(index < 0) {
        /* no keyUsage extension: no restriction on the key usage */
        return(1);
    }
    ext = X509_get_ext(cert, index);
    if(ext == NULL) {
        return(-1);
    }
    keyUsage = (ASN1_BIT_STRING*)X509V3_EXT_d2i(ext);
    if(keyUsage == NULL) {
        /* fail-closed: the keyUsage extension is present but cannot be parsed */
        return(-1);
    }

    /* cRLSign is bit 6 (0-based, RFC 5280 section 4.2.1.3) */
    res = (ASN1_BIT_STRING_get_bit(keyUsage, 6) != 0) ? 1 : 0;
    ASN1_BIT_STRING_free(keyUsage);
    return(res);
}

enum {
    xmlSecOpenSSLCrlIssuerLookup_SubjectMatch = 1,
    xmlSecOpenSSLCrlIssuerLookup_KeyUsageRejected = 2
};

/*
 * Checks whether the CRL was signed by the given issuer certificate candidate:
 * the certificate must be allowed to sign CRLs (RFC 5280 section 6.3.3) and
 * its public key must verify the CRL signature.
 *
 * Several certificates may share the CRL issuer DN (e.g. CA key rollover or
 * cross-signed CAs) and the untrusted candidates come from the document. Thus,
 * a candidate that can't be used for any reason (including a malformed keyUsage
 * extension or public key) is only rejected and it must not prevent the caller
 * from trying the remaining candidates. Rejected candidates do not emit xmlsec
 * errors and clear the OpenSSL error queue so a later successful verification
 * is not reported as a failure or left with stale crypto library errors.
 *
 * The @p flags parameter accumulates lookup status bits (xmlSecOpenSSLCrlIssuerLookup_*)
 * used for error reporting if no candidate succeeds; existing bits are never cleared.
 *
 * Returns 1 if the CRL is signed by the candidate or 0 otherwise.
 */
static int
xmlSecOpenSSLX509IsCrlSignedByCert(X509_CRL* crl, X509* cert, unsigned int* flags) {
    EVP_PKEY* pKey;
    int ret;

    xmlSecAssert2(crl != NULL, 0);
    xmlSecAssert2(cert != NULL, 0);
    xmlSecAssert2(flags != NULL, 0);

    ret = xmlSecOpenSSLX509CertCanSignCrl(cert);
    if(ret != 1) {
        *flags |= xmlSecOpenSSLCrlIssuerLookup_KeyUsageRejected;
        ERR_clear_error();
        return(0);
    }

    pKey = X509_get_pubkey(cert);
    if(pKey == NULL) {
        ERR_clear_error();
        return(0);
    }

    /* Note: X509_CRL_verify() returns 0 on signature mismatch and a negative
     * value on other failures (e.g. key type mismatch); neither is fatal when
     * probing candidates, so treat both as candidate rejection */
    ret = X509_CRL_verify(crl, pKey);
    EVP_PKEY_free(pKey);
    if(ret != 1) {
        ERR_clear_error();
        return(0);
    }

    /* success: the CRL is signed by this candidate */
    return(1);
}

/* Returns the trusted certificate that signed the CRL or NULL if there is none */
static X509*
xmlSecOpenSSLX509FindTrustedIssuer(
    X509_STORE* xst,
    X509_CRL* crl,
    xmlSecKeyInfoCtxPtr keyInfoCtx,
    unsigned int* lookupFlags
) {
    X509_STORE_CTX* xsc = NULL;
    STACK_OF(X509)* certs = NULL;
    X509* issuer_cert = NULL;
    xmlSecOpenSSLSizeT ii, num;
    int ret;

    xmlSecAssert2(xst != NULL, NULL);
    xmlSecAssert2(crl != NULL, NULL);
    xmlSecAssert2(keyInfoCtx != NULL, NULL);
    xmlSecAssert2(lookupFlags != NULL, NULL);

    /* Create a temporary store context: X509_STORE_CTX_get1_certs() needs
     * it to search both the store objects (added via X509_STORE_add_cert())
     * and the store lookups (the certs loaded from files or directories via
     * X509_STORE_add_lookup()) */
    xsc = X509_STORE_CTX_new_ex(xmlSecOpenSSLGetLibCtx(), NULL);
    if(xsc == NULL) {
        xmlSecOpenSSLError("X509_STORE_CTX_new_ex", NULL);
        return(NULL);
    }

    ret = X509_STORE_CTX_init(xsc, xst, NULL, NULL);
    if(ret != 1) {
        xmlSecOpenSSLError("X509_STORE_CTX_init", NULL);
        goto done;
    }

    /* Get all certs with a matching subject: several trusted certs may share
     * the same subject DN (e.g. key rollover), so all candidates must be
     * checked below, not just the first one. The returned stack holds a
     * reference to every cert and must be freed with sk_X509_pop_free().
     * Note: on OpenSSL 1.1.1, a NULL result also means "no match", so NULL
     * is treated as "not found" and the caller reports the missing issuer */
    certs = X509_STORE_CTX_get1_certs(xsc, X509_CRL_get_issuer(crl));
    if(certs == NULL) {
        goto done;
    }

    num = sk_X509_num(certs);
    for(ii = 0; ii < num; ++ii) {
        X509* cert = sk_X509_value(certs, ii);
        if(cert == NULL) {
            /* defensive: skip NULL stack entries */
            continue;
        }
        *lookupFlags |= xmlSecOpenSSLCrlIssuerLookup_SubjectMatch;

        /* The candidate must pass the validity check before it can be used
         * (an expired or not yet valid trusted cert must not validate CRLs) */
        ret = xmlSecOpenSSLX509TrustedIssuerCertIsValid(cert, keyInfoCtx);
        if(ret < 0) {
            /* a hard failure is not the same as an invalid candidate:
             * report it and stop trying the remaining candidates */
            xmlSecInternalError("xmlSecOpenSSLX509TrustedIssuerCertIsValid", NULL);
            goto done;
        }
        if((ret == 1) && (xmlSecOpenSSLX509IsCrlSignedByCert(crl, cert, lookupFlags) == 1)) {
            /* duplicate and return: the caller gets its own reference and
             * the stack cleanup below releases the stack reference */
            issuer_cert = X509_dup(cert);
            if(issuer_cert == NULL) {
                xmlSecOpenSSLError("X509_dup", NULL);
            }
            goto done;
        }

        /* the candidate is not acceptable: try the next one */
    }

done:
    /* free the stack and drop the references it holds */
    if(certs != NULL) {
        sk_X509_pop_free(certs, X509_free);
    }
    if(xsc != NULL) {
        X509_STORE_CTX_free(xsc);
    }

    /* done */
    return(issuer_cert);
}

/*
 * Returns the certificate from the untrusted list that signed the CRL and has
 * a verified chain to a trusted root, or NULL if there is none.
 */
static X509*
xmlSecOpenSSLX509FindUntrustedIssuer(
    X509_CRL* crl,
    X509_STORE* xst,
    X509_STORE_CTX* xsc,
    STACK_OF(X509)* untrusted,
    xmlSecKeyInfoCtxPtr keyInfoCtx,
    unsigned int* lookupFlags
) {
    X509* issuer_cert = NULL;
    xmlSecOpenSSLSizeT ii, num;
    int ret;
    int ctx_initialized = 0;

    xmlSecAssert2(xst != NULL, NULL);
    xmlSecAssert2(xsc != NULL, NULL);
    xmlSecAssert2(crl != NULL, NULL);
    xmlSecAssert2(keyInfoCtx != NULL, NULL);
    xmlSecAssert2(lookupFlags != NULL, NULL);

    if(untrusted == NULL) {
        return(NULL);
    }

    num = sk_X509_num(untrusted);
    for(ii = 0; ii < num; ++ii) {
        X509* cert = sk_X509_value(untrusted, ii);
        XMLSEC_OPENSSL400_CONST X509_NAME* cert_subject;

        if(cert == NULL) {
            continue;
        }

        cert_subject = X509_get_subject_name(cert);
        if(cert_subject == NULL) {
            continue;
        }

        /* Check if subject matches the issuer we're looking for */
        if(X509_NAME_cmp(cert_subject, X509_CRL_get_issuer(crl)) != 0) {
            continue;
        }
        *lookupFlags |= xmlSecOpenSSLCrlIssuerLookup_SubjectMatch;

        /* Check the CRL signature before building the chain: other certs with
         * the same subject (e.g. from a CA key rollover) must be skipped */
        if(xmlSecOpenSSLX509IsCrlSignedByCert(crl, cert, lookupFlags) != 1) {
            continue;
        }

        /* Found a candidate, verify the chain to a trusted root using passed xsc */
        ret = X509_STORE_CTX_init(xsc, xst, cert, untrusted);
        if(ret != 1) {
            xmlSecOpenSSLError("X509_STORE_CTX_init", NULL);
            goto done;
        }
        ctx_initialized = 1;

        ret = xmlSecOpenSSLX509StoreSetCtx(xsc, keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecOpenSSLX509StoreSetCtx", NULL);
            goto done;
        }

        ret = X509_verify_cert(xsc);
        if(ret < 0) {
            /* A hard failure (e.g. a low-level memory error) is not the same
             * as an unverified chain: report it and stop trying the
             * remaining candidates */
            xmlSecOpenSSLError("X509_verify_cert", NULL);
            goto done;
        }

        if(ret == 1) {
            /* Chain verified successfully, return a copy */
            issuer_cert = X509_dup(cert);
            if(issuer_cert == NULL) {
                xmlSecOpenSSLError("X509_dup", NULL);
            }
            goto done;
        }

        /* Chain verification failed, try next candidate */
        X509_STORE_CTX_cleanup(xsc);
        ctx_initialized = 0;
    }

done:
    if(ctx_initialized != 0) {
        X509_STORE_CTX_cleanup(xsc);
    }
    return(issuer_cert);
}

/* Returns the verified certificate that signed the CRL or NULL if there is none */
static X509*
xmlSecOpenSSLX509FindIssuer(
    X509_CRL* crl,
    X509_STORE* xst,
    X509_STORE_CTX* xsc,
    STACK_OF(X509)* untrusted,
    xmlSecKeyInfoCtxPtr keyInfoCtx,
    unsigned int* lookupFlags
) {
    X509* issuer_cert = NULL;

    xmlSecAssert2(xst != NULL, NULL);
    xmlSecAssert2(xsc != NULL, NULL);
    xmlSecAssert2(crl != NULL, NULL);
    xmlSecAssert2(keyInfoCtx != NULL, NULL);
    xmlSecAssert2(lookupFlags != NULL, NULL);

    /* First, search in the untrusted certificates */
    issuer_cert = xmlSecOpenSSLX509FindUntrustedIssuer(crl, xst, xsc, untrusted, keyInfoCtx, lookupFlags);
    if(issuer_cert != NULL) {
        return(issuer_cert);
    }

    /* Not found in untrusted certs, search in trusted store */
    issuer_cert = xmlSecOpenSSLX509FindTrustedIssuer(xst, crl, keyInfoCtx, lookupFlags);
    if(issuer_cert != NULL) {
        return(issuer_cert);
    }

    /* no luck */
    return(NULL);
}

static int
xmlSecOpenSSLX509VerifyCRLTimeValidity(X509_CRL *crl, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    int timeComparisonResult = 0;
    int ret;

    xmlSecAssert2(crl != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* honor the SKIP_TIME_CHECKS flag: the certificate path honors it via
     * X509_V_FLAG_NO_CHECK_TIME (see xmlSecOpenSSLX509StoreSetCtx), and the
     * mscrypto/gnutls backends skip the CRL time checks the same way */
    if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_SKIP_TIME_CHECKS) != 0) {
        return(1);
    }

    /* Policy note: nextUpdate is OPTIONAL in the CRL grammar while thisUpdate
     * is required, so the NULL handling below is only defensive for malformed
     * CRLs. A CRL that omits a bound is treated as unbounded on that side and
     * passes the time-validity check: this is deliberately more permissive than
     * OpenSSL's built-in CRL handling (which requires both timestamps), chosen
     * to match real-world issuer-provided CRLs. */
    ret = xmlSecOpenSSLX509VerifyTime(
        X509_CRL_get0_lastUpdate(crl),
        X509_CRL_get0_nextUpdate(crl),
        keyInfoCtx,
        &timeComparisonResult
    );
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509VerifyTime", NULL);
        return(-1);
    }

    if(timeComparisonResult < 0) {
        /* lastUpdate is after the verification time: CRL not yet valid */
        char issuer[256];

        ret = xmlSecOpenSSLX509NameToString(X509_CRL_get_issuer(crl), issuer, sizeof(issuer));
        xmlSecOtherError2(XMLSEC_ERRORS_R_CRL_NOT_YET_VALID, NULL,
            "issuer=%s", ((ret >= 0) ? issuer : "unknown"));
        return(0);
    } else if(timeComparisonResult > 0) {
        /* nextUpdate is at or before the verification time: CRL expired  */
        char issuer[256];

        ret = xmlSecOpenSSLX509NameToString(X509_CRL_get_issuer(crl), issuer, sizeof(issuer));
        xmlSecOtherError2(XMLSEC_ERRORS_R_CRL_HAS_EXPIRED, NULL,
            "issuer=%s", ((ret >= 0) ? issuer : "unknown"));
        return(0);
    }

    /* Success */
    return(1);
}

static int
xmlSecOpenSSLX509VerifyCRLSignature(X509_STORE* xst, X509_STORE_CTX* xsc, STACK_OF(X509)* untrusted, X509_CRL *crl, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    X509 *issuer_cert = NULL;
    unsigned int lookupFlags = 0;

    xmlSecAssert2(xst != NULL, -1);
    xmlSecAssert2(xsc != NULL, -1);
    xmlSecAssert2(crl != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* Find the certificate that signed the CRL (searches untrusted first, then
     * trusted): the lookup checks cRLSign key usage and the CRL signature for
     * every certificate with the matching subject */
    issuer_cert = xmlSecOpenSSLX509FindIssuer(crl, xst, xsc, untrusted, keyInfoCtx, &lookupFlags);
    if(issuer_cert == NULL) {
        char issuer[256];
        int ret;

        ret = xmlSecOpenSSLX509NameToString(X509_CRL_get_issuer(crl), issuer, sizeof(issuer));
        if((lookupFlags & xmlSecOpenSSLCrlIssuerLookup_SubjectMatch) == 0) {
            xmlSecOtherError2(XMLSEC_ERRORS_R_CERT_NOT_FOUND, NULL,
                "issuer=%s", ((ret >= 0) ? issuer : "unknown"));
        } else if((lookupFlags & xmlSecOpenSSLCrlIssuerLookup_KeyUsageRejected) != 0) {
            xmlSecOtherError2(XMLSEC_ERRORS_R_CRL_VERIFY_FAILED, NULL,
                "issuer=%s; no valid issuer certificate for the CRL signature "
                "(cRLSign key usage is not asserted or keyUsage is invalid for some candidates)",
                ((ret >= 0) ? issuer : "unknown"));
        } else {
            xmlSecOtherError2(XMLSEC_ERRORS_R_CRL_VERIFY_FAILED, NULL,
                "issuer=%s; no valid issuer certificate for the CRL signature",
                ((ret >= 0) ? issuer : "unknown"));
        }
        return(0); /* not verified */
    }

    /* success: verified */
    X509_free(issuer_cert);
    return(1);
}

static int
xmlSecOpenSSLX509VerifyCRL(X509_STORE* xst, X509_STORE_CTX* xsc, STACK_OF(X509)* untrusted, X509_CRL *crl, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    int ret;

    xmlSecAssert2(xst != NULL, -1);
    xmlSecAssert2(xsc != NULL, -1);
    xmlSecAssert2(crl != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* Verify time validity first (fast check) */
    ret = xmlSecOpenSSLX509VerifyCRLTimeValidity(crl, keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509VerifyCRLTimeValidity", NULL);
        return(-1);
    } else if(ret != 1) {
        /* Time validity check failed */
        return(0);
    }

    /* Verify CRL signature (slower check) */
    ret = xmlSecOpenSSLX509VerifyCRLSignature(xst, xsc, untrusted, crl, keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509VerifyCRLSignature", NULL);
        return(-1);
    } else if(ret != 1) {
        /* Signature verification failed */
        return(0);
    }

    /* success: verified */
    return(1);
}

int
xmlSecOpenSSLX509FindCertCtxInitialize(xmlSecOpenSSLX509FindCertCtxPtr ctx,
    const xmlChar *subjectName,
    const xmlChar *issuerName, const xmlChar *issuerSerial,
    const xmlSecByte * ski, xmlSecSize skiSize
) {
    int skiLen;
    int ret;

    xmlSecAssert2(ctx != NULL, -1);

    memset(ctx, 0, sizeof(*ctx));

    /* cast first */
    XMLSEC_SAFE_CAST_SIZE_TO_INT(skiSize, skiLen, return(-1), NULL);

    /* Subject name */
    if(subjectName != NULL) {
        ctx->subjectName = xmlSecOpenSSLX509NameRead(subjectName);
        if(ctx->subjectName == NULL) {
            xmlSecInternalError2("xmlSecOpenSSLX509NameRead", NULL,
                "subject=%s", xmlSecErrorsSafeString(subjectName));
            xmlSecOpenSSLX509FindCertCtxFinalize(ctx);
            return(-1);
        }
    }

    /* Issuer name / serial */
    if((issuerName != NULL) && (issuerSerial != NULL)) {
        BIGNUM *bn = NULL;
        const xmlChar* p;

        ctx->issuerName = xmlSecOpenSSLX509NameRead(issuerName);
        if(ctx->issuerName == NULL) {
            xmlSecInternalError2("xmlSecOpenSSLX509NameRead", NULL,
                "issuer=%s", xmlSecErrorsSafeString(issuerName));
            xmlSecOpenSSLX509FindCertCtxFinalize(ctx);
            return(-1);
        }

        /* BN_dec2bn() silently ignores trailing garbage after leading
         * digits, so validate that the serial number is a non-empty
         * string of digits before parsing it; otherwise a malformed
         * X509IssuerSerial such as "12abc" would be accepted as serial
         * 12 and could match an unintended certificate */
        if((*issuerSerial) == '\0') {
            xmlSecInvalidDataError("the X509IssuerSerial serial number is empty", NULL);
            xmlSecOpenSSLX509FindCertCtxFinalize(ctx);
            return(-1);
        }
        for(p = issuerSerial; (*p) != '\0'; ++p) {
            if(((*p) < '0') || ((*p) > '9')) {
                xmlSecInvalidDataError("the X509IssuerSerial serial number is not a decimal integer", NULL);
                xmlSecOpenSSLX509FindCertCtxFinalize(ctx);
                return(-1);
            }
        }

        bn = BN_new();
        if(bn == NULL) {
            xmlSecOpenSSLError("BN_new", NULL);
            xmlSecOpenSSLX509FindCertCtxFinalize(ctx);
            return(-1);
        }
        if(BN_dec2bn(&bn, (char*)issuerSerial) == 0) {
            xmlSecOpenSSLError("BN_dec2bn", NULL);
            BN_clear_free(bn);
            xmlSecOpenSSLX509FindCertCtxFinalize(ctx);
            return(-1);
        }
        ctx->issuerSerial = BN_to_ASN1_INTEGER(bn, NULL);
        if(ctx->issuerSerial == NULL) {
            xmlSecOpenSSLError("BN_to_ASN1_INTEGER", NULL);
            BN_clear_free(bn);
            xmlSecOpenSSLX509FindCertCtxFinalize(ctx);
            return(-1);
        }
        BN_clear_free(bn);
    }

    /* SKI */
    if((ski != NULL) && (skiLen > 0)) {
        ctx->ski = ASN1_OCTET_STRING_new();
        if(ctx->ski == NULL) {
            xmlSecOpenSSLError("ASN1_OCTET_STRING_new", NULL);
            xmlSecOpenSSLX509FindCertCtxFinalize(ctx);
            return(-1);
        }
        ret = ASN1_OCTET_STRING_set(ctx->ski, ski, skiLen);
        if(ret != 1) {
            xmlSecOpenSSLError("ASN1_OCTET_STRING_set", NULL);
            xmlSecOpenSSLX509FindCertCtxFinalize(ctx);
            return(-1);
        }
    }


    /* done! */
    return(0);
}

int
xmlSecOpenSSLX509FindCertCtxInitializeFromValue(xmlSecOpenSSLX509FindCertCtxPtr ctx, xmlSecKeyX509DataValuePtr x509Value) {
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(x509Value != NULL, -1);

    ret = xmlSecOpenSSLX509FindCertCtxInitialize(ctx,
                x509Value->subject,
                x509Value->issuerName, x509Value->issuerSerial,
                xmlSecBufferGetData(&(x509Value->ski)), xmlSecBufferGetSize(&(x509Value->ski))
    );
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509FindCertCtxInitialize", NULL);
        xmlSecOpenSSLX509FindCertCtxFinalize(ctx);
        return(-1);
    }

    if((!xmlSecBufferIsEmpty(&(x509Value->digest))) && (x509Value->digestAlgorithm != NULL)) {
        xmlSecSize digestSize;

        ctx->digestValue = xmlSecBufferGetData(&(x509Value->digest));
        digestSize = xmlSecBufferGetSize(&(x509Value->digest));
        XMLSEC_SAFE_CAST_SIZE_TO_UINT(digestSize, ctx->digestLen, xmlSecOpenSSLX509FindCertCtxFinalize(ctx);return(-1), NULL);

        ctx->digestMd = xmlSecOpenSSLX509GetDigestFromAlgorithm(x509Value->digestAlgorithm);
        if(ctx->digestMd == NULL) {
            xmlSecInternalError("xmlSecOpenSSLX509GetDigestFromAlgorithm", NULL);
            xmlSecOpenSSLX509FindCertCtxFinalize(ctx);
            return(-1);
        }
    }

    return(0);
}

void xmlSecOpenSSLX509FindCertCtxFinalize(xmlSecOpenSSLX509FindCertCtxPtr ctx) {
    xmlSecAssert(ctx != NULL);

    if(ctx->subjectName != NULL) {
        X509_NAME_free(ctx->subjectName);
    }
    if(ctx->issuerName != NULL) {
        X509_NAME_free(ctx->issuerName);
    }
    if(ctx->issuerSerial != NULL) {
        ASN1_INTEGER_free(ctx->issuerSerial);
    }
    if(ctx->ski != NULL) {
        ASN1_OCTET_STRING_free(ctx->ski);
    }
    OPENSSL_cleanse(ctx, sizeof(*ctx));
}


static int
xmlSecOpenSSLX509MatchBySubjectName(X509* cert, XMLSEC_OPENSSL400_CONST X509_NAME* subjectName) {
    XMLSEC_OPENSSL400_CONST X509_NAME * certSubjectName;
    int comparisonResult = 0;
    int ret;

    xmlSecAssert2(cert != NULL, -1);

    if(subjectName == NULL) {
        return(0);
    }

    certSubjectName = X509_get_subject_name(cert);
    if(certSubjectName == NULL) {
        return(0);
    }

    ret = xmlSecOpenSSLX509NamesCompare(subjectName, certSubjectName, &comparisonResult);
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509NamesCompare", NULL);
        return(-1);
    }

    /* done */
    return((comparisonResult == 0) ? 1 : 0);
}

static int
xmlSecOpenSSLX509MatchByIssuer(X509* cert, XMLSEC_OPENSSL400_CONST X509_NAME* issuerName, ASN1_INTEGER* issuerSerial) {
    ASN1_INTEGER* certSerial;
    XMLSEC_OPENSSL400_CONST X509_NAME* certName;
    int comparisonResult = 0;
    int ret;

    xmlSecAssert2(cert != NULL, -1);

    if((issuerName == NULL) || (issuerSerial == NULL)) {
        return(0);
    }

    certSerial = X509_get_serialNumber(cert);
    if((certSerial == NULL) || (ASN1_INTEGER_cmp(certSerial, issuerSerial) != 0)) {
        return(0);
    }
    certName = X509_get_issuer_name(cert);
    if(certName == NULL) {
        return(0);
    }

    ret = xmlSecOpenSSLX509NamesCompare(certName, issuerName, &comparisonResult);
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509NamesCompare", NULL);
        return(-1);
    }

    /* done */
    return ((comparisonResult == 0) ? 1 : 0);
}

static int
xmlSecOpenSSLX509MatchBySki(X509* cert, ASN1_OCTET_STRING* ski) {
    XMLSEC_OPENSSL400_CONST X509_EXTENSION* ext;
    ASN1_OCTET_STRING* keyId;
    int ret;
    int index;

    xmlSecAssert2(cert != NULL, -1);

    if(ski == NULL){
        return(0);
    }

    index = X509_get_ext_by_NID(cert, NID_subject_key_identifier, -1);
    if(index < 0) {
        return(0);
    }
    ext = X509_get_ext(cert, index);
    if(ext == NULL) {
        return(0);
    }
    keyId = (ASN1_OCTET_STRING *)X509V3_EXT_d2i(ext);
    if(keyId == NULL) {
        return(0);
    }

    ret = ASN1_OCTET_STRING_cmp(keyId, ski);
    if(ret != 0) {
        ASN1_OCTET_STRING_free(keyId);
        return(0);
    }
    ASN1_OCTET_STRING_free(keyId);

    /* success */
    return(1);
}

static int
xmlSecOpenSSLX509MatchByDigest(X509* cert, const xmlSecByte * digestValue, unsigned int digestLen, const EVP_MD* digest) {
    xmlSecByte md[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    int ret;

    xmlSecAssert2(cert != NULL, -1);

    if((digestValue == NULL) || (digestLen == 0) || (digest == NULL)) {
        return(0);
    }

    ret = X509_digest(cert, digest, md, &len);
    if((ret != 1) || (len == 0)) {
        xmlSecOpenSSLError("X509_digest", NULL);
        return(-1);
    }

    if((len != digestLen) || (memcmp(md, digestValue, digestLen) != 0)) {
        return(0);
    }

    /* success */
    return(1);
}

/* returns 1 for match, 0 for no match, and a negative value if an error occurs */
int
xmlSecOpenSSLX509FindCertCtxMatch(xmlSecOpenSSLX509FindCertCtxPtr ctx, X509* cert) {
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(cert != NULL, -1);

    ret = xmlSecOpenSSLX509MatchBySubjectName(cert, ctx->subjectName);
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509MatchBySubjectName", NULL);
        return(-1);
    } else if(ret == 1) {
        /* success! */
        return(1);
    }

    ret = xmlSecOpenSSLX509MatchByIssuer(cert, ctx->issuerName, ctx->issuerSerial);
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509MatchByIssuer", NULL);
        return(-1);
    } else if(ret == 1) {
        /* success! */
        return(1);
    }

    ret = xmlSecOpenSSLX509MatchBySki(cert, ctx->ski);
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509MatchBySki", NULL);
        return(-1);
    } else if(ret == 1) {
        /* success! */
        return(1);
    }

    ret = xmlSecOpenSSLX509MatchByDigest(cert, ctx->digestValue, ctx->digestLen, ctx->digestMd);
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509MatchByDigest", NULL);
        return(-1);
    } else if(ret == 1) {
        /* success! */
        return(1);
    }

    /* not found */
    return(0);
}

#if !defined(XMLSEC_OPENSSL_API_111)

/* Returns 0 on success or a negative value on failure. */
static int
xmlSecOpenSSLX509GetSubjectHash(X509* x, unsigned long * res) {
    XMLSEC_OPENSSL400_CONST X509_NAME* name;
    unsigned long hash;
    int ok = 0;

    xmlSecAssert2(x != NULL, -1);
    xmlSecAssert2(res != NULL, -1);

    name = X509_get_subject_name(x);
    if(name == NULL) {
        xmlSecOpenSSLError("X509_get_subject_name", NULL);
        return(-1);
    }

    hash = X509_NAME_hash_ex(name, xmlSecOpenSSLGetLibCtx(), NULL, &ok);
    if(ok == 0) {
        xmlSecOpenSSLError("X509_NAME_hash_ex", NULL);
        return(-1);
    }

    /* done */
    (*res) = hash;
    return(0);
}

/* Returns 0 on success or a negative value on failure. */
static int
xmlSecOpenSSLX509GetIssuerHash(X509* x, unsigned long * res) {
    XMLSEC_OPENSSL400_CONST X509_NAME* name;
    unsigned long hash;
    int ok = 0;

    xmlSecAssert2(x != NULL, -1);
    xmlSecAssert2(res != NULL, -1);

    name = X509_get_issuer_name(x);
    if(name == NULL) {
        xmlSecOpenSSLError("X509_get_issuer_name", NULL);
        return(-1);
    }

    hash = X509_NAME_hash_ex(name, xmlSecOpenSSLGetLibCtx(), NULL, &ok);
    if(ok == 0) {
        xmlSecOpenSSLError("X509_NAME_hash_ex", NULL);
        return(-1);
    }

    /* done */
    (*res) = hash;
    return(0);
}

#else  /* !defined(XMLSEC_OPENSSL_API_111) */

/* Returns 0 on success or a negative value on failure. */
static int
xmlSecOpenSSLX509GetSubjectHash(X509* x, unsigned long * res) {
    X509_NAME* name;
    unsigned long hash;

    xmlSecAssert2(x != NULL, -1);
    xmlSecAssert2(res != NULL, -1);

    name = X509_get_subject_name(x);
    if(name == NULL) {
        xmlSecOpenSSLError("X509_get_subject_name", NULL);
        return(-1);
    }

    /* returns 0 on both failure and real 0 hash, and cannot distinguish
    * the two cases. If you have a 0 hash, then you are out of luck */
    hash = X509_NAME_hash(name);
    if(hash == 0) {
        xmlSecOpenSSLError("X509_NAME_hash", NULL);
        return(-1);
    }

    /* done */
    (*res) = hash;
    return(0);
}

/* Returns 0 on success or a negative value on failure. */
static int
xmlSecOpenSSLX509GetIssuerHash(X509* x, unsigned long * res) {
    X509_NAME* name;
    unsigned long hash;

    xmlSecAssert2(x != NULL, -1);
    xmlSecAssert2(res != NULL, -1);

    name = X509_get_issuer_name(x);
    if(name == NULL) {
        xmlSecOpenSSLError("X509_get_issuer_name", NULL);
        return(-1);
    }

    /* returns 0 on both failure and real 0 hash, and cannot distinguish
    * the two cases. If you have a 0 hash, then you are out of luck */
    hash = X509_NAME_hash(name);
    if(hash == 0) {
        xmlSecOpenSSLError("X509_NAME_hash", NULL);
        return(-1);
    }

    /* done */
    (*res) = hash;
    return(0);
}

#endif /* !defined(XMLSEC_OPENSSL_API_111) */


/* new list doesn't OWN certs */
static STACK_OF(X509)*
xmlSecOpenSSLX509StoreCombineCerts(STACK_OF(X509)* certs1, STACK_OF(X509)* certs2) {
#if !defined(XMLSEC_OPENSSL_API_111)
    STACK_OF(X509)* res = NULL;
    int ret;

    res = sk_X509_new_null();
    if (res == NULL) {
        xmlSecOpenSSLError("sk_X509_new_null", NULL);
        return(NULL);
    }

    /* certs 1 (we assume there are no NULL entries) */
    ret = X509_add_certs(res, certs1, 0);
    if (ret != 1) {
        xmlSecOpenSSLError("X509_add_certs(certs1)", NULL);
        sk_X509_free(res);
        return(NULL);
    }


    /* certs 2 (we assume there are no NULL entries) */
    ret = X509_add_certs(res, certs2, 0);
    if (ret != 1) {
        xmlSecOpenSSLError("X509_add_certs(certs2)", NULL);
        sk_X509_free(res);
        return(NULL);
    }

    /* done
    */
    return (res);

#else /* !defined(XMLSEC_OPENSSL_API_111) */
    STACK_OF(X509)* res = NULL;

    /* certs1 */
    if((res == NULL) && (certs1 != NULL)) {
        res = sk_X509_dup(certs1);
        if(res == NULL) {
            xmlSecOpenSSLError("sk_X509_dup(certs1)", NULL);
            return(NULL);
        }
    }

    /* certs2 */
    if((res == NULL) && (certs2 != NULL)) {
        res = sk_X509_dup(certs2);
        if(res == NULL) {
            xmlSecOpenSSLError("sk_X509_dup(certs2)", NULL);
            return(NULL);
        }
    } else if(certs2 != NULL) {
        X509 * cert;
        xmlSecOpenSSLSizeT ii, num;
        xmlSecOpenSSLSizeT ret;

        /* append certs2 to result */
        num = sk_X509_num(certs2);
        ret = sk_X509_reserve(res, num); /* allocates additional memory for num additional certs */
        if(ret != 1) {
            xmlSecOpenSSLError2("sk_X509_reserve(res)", NULL,
                "size=%d", (int)(num));
            sk_X509_free(res);
            return(NULL);
        }

        for(ii = 0; ii < num; ++ii) {
            cert = sk_X509_value(certs2, ii);
            if(cert == NULL) {
                continue;
            }
            ret = sk_X509_push(res, cert);
            if(ret <= 0) {
                xmlSecOpenSSLError("sk_X509_push(res)", NULL);
                sk_X509_free(res);
                return(NULL);
            }
        }
    }

    /* done */
    return(res);
#endif /* !defined(XMLSEC_OPENSSL_API_111) */
}


/* Precompute the subject and issuer name hashes for all certs in the chain
 * (one hash per stack entry, indexed by the stack position). FindChildCert()
 * is called once per cert and would otherwise recompute X509_NAME_hash_ex()
 * (i2d encoding + digest) for every chain entry on every call, which is
 * quadratic in the size of the chain.
 *
 * The hashes arrays are allocated with OPENSSL_malloc() and must be freed by
 * the caller with OPENSSL_free(); both are set to NULL for an empty chain. */
static int
xmlSecOpenSSLX509GetCertsHashes(
    STACK_OF(X509)* chain,
    unsigned long** subject_hashes,
    unsigned long** issuer_hashes
) {
    unsigned long* subject;
    unsigned long* issuer;
    xmlSecOpenSSLSizeT ii, num;

    xmlSecAssert2(chain != NULL, -1);
    xmlSecAssert2(subject_hashes != NULL, -1);
    xmlSecAssert2(issuer_hashes != NULL, -1);

    (*subject_hashes) = NULL;
    (*issuer_hashes) = NULL;

    num = sk_X509_num(chain);
    if(num == 0) {
        return(0);
    }

    subject = (unsigned long*)OPENSSL_malloc(((size_t)num) * sizeof(unsigned long));
    if(subject == NULL) {
        xmlSecOpenSSLError("OPENSSL_malloc", NULL);
        return(-1);
    }
    issuer = (unsigned long*)OPENSSL_malloc(((size_t)num) * sizeof(unsigned long));
    if(issuer == NULL) {
        xmlSecOpenSSLError("OPENSSL_malloc", NULL);
        OPENSSL_free(subject);
        return(-1);
    }

    for(ii = 0; ii < num; ++ii) {
        X509* cert = sk_X509_value(chain, ii);

        if(cert == NULL) {
            /* defensive: FindChildCert() skips NULL entries, so the hashes
             * are never read for them */
            subject[ii] = 0;
            issuer[ii] = 0;
            continue;
        }

        if(xmlSecOpenSSLX509GetSubjectHash(cert, &(subject[ii])) < 0) {
            xmlSecInternalError("xmlSecOpenSSLX509GetSubjectHash", NULL);
            OPENSSL_free(subject);
            OPENSSL_free(issuer);
            return(-1);
        }
        if(xmlSecOpenSSLX509GetIssuerHash(cert, &(issuer[ii])) < 0) {
            xmlSecInternalError("xmlSecOpenSSLX509GetIssuerHash", NULL);
            OPENSSL_free(subject);
            OPENSSL_free(issuer);
            return(-1);
        }
    }

    (*subject_hashes) = subject;
    (*issuer_hashes) = issuer;
    return(0);
}

/* Try to find child for the cert (i.e. cert with an issuer matching cert
 * subject). The subject_hashes and issuer_hashes arrays hold the precomputed
 * name hashes for the chain entries (see xmlSecOpenSSLX509GetCertsHashes()).
 * If either array is NULL, the corresponding hash is computed on demand. */
static int
xmlSecOpenSSLX509FindChildCert(
    X509 *cert,
    STACK_OF(X509) *chain,
    const unsigned long* subject_hashes,
    const unsigned long* issuer_hashes,
    X509 ** child_cert
) {
    unsigned long certNameHash;
    unsigned long certNameHash2;
    xmlSecOpenSSLSizeT ii;
    int ret;

    xmlSecAssert2(cert != NULL, -1);
    xmlSecAssert2(chain != NULL, -1);
    xmlSecAssert2(child_cert != NULL, -1);

    ret = xmlSecOpenSSLX509GetSubjectHash(cert, &certNameHash);
    if(ret < 0) {
        xmlSecInternalError("xmlSecOpenSSLX509GetSubjectHash", NULL);
        (*child_cert) = NULL;
        return(-1);
    }
    for(ii = 0; ii < sk_X509_num(chain); ++ii) {
        X509* cert_ii = sk_X509_value(chain, ii);
        if(cert_ii == NULL) {
            /* skip NULL entries defensively, so a NULL entry is simply
             * not a candidate parent */
            continue;
        }

        if(cert == cert_ii) {
            /* same cert, skip for self-signed certs */
            continue;
        }

        if(subject_hashes != NULL) {
            certNameHash2 = subject_hashes[ii];
        } else {
            ret = xmlSecOpenSSLX509GetSubjectHash(cert_ii, &certNameHash2);
            if(ret < 0) {
                xmlSecInternalError("xmlSecOpenSSLX509GetSubjectHash", NULL);
                (*child_cert) = NULL;
                return(-1);
            }
        }
        if(certNameHash == certNameHash2) {
            /* same cert but different copy, skip for self-signed certs;
             * the name hash is only 32 bits, so a full name comparison is
             * used to avoid skipping a cert on a hash collision */
            if(X509_NAME_cmp(X509_get_subject_name(cert), X509_get_subject_name(cert_ii)) == 0) {
                continue;
            }
        }

        if(issuer_hashes != NULL) {
            certNameHash2 = issuer_hashes[ii];
        } else {
            ret = xmlSecOpenSSLX509GetIssuerHash(cert_ii, &certNameHash2);
            if(ret < 0) {
                xmlSecInternalError("xmlSecOpenSSLX509GetIssuerHash", NULL);
                (*child_cert) = NULL;
                return(-1);
            }
        }
        if(certNameHash != certNameHash2) {
            /* issuer doesn't match */
            continue;
        }

        /* the name hash is only 32 bits: confirm the match with a full name
         * comparison to avoid a false positive on a hash collision */
        if(X509_NAME_cmp(X509_get_subject_name(cert), X509_get_issuer_name(cert_ii)) != 0) {
            /* issuer doesn't match */
            continue;
        }

        /* found it! cert_ii issuer matches cert */
        (*child_cert) = cert_ii;
        return(0);
    }

    /* not found */
    (*child_cert) = NULL;
    return(0);
}

static int
xmlSecOpenSSLX509NameReadCallback(
    const xmlSecByte * name,
    const xmlSecByte * value,
    xmlSecSize valueSize,
    int type,
    void * context
) {
    X509_NAME *nm = NULL;
    int valueLen;
    int valueType;
    int ret;

    xmlSecAssert2(name != NULL, -1);
    xmlSecAssert2(value != NULL, -1);
    xmlSecAssert2(context != NULL, -1);

    nm = (X509_NAME *)context;
    xmlSecAssert2(nm != NULL, -1);

    switch(type) {
    case XMLSEC_X509_VALUE_TYPE_UTF8_STRING:
        valueType = MBSTRING_UTF8 ;
        break;
    case XMLSEC_X509_VALUE_TYPE_OCTET_STRING:
        /*
         * X509_NAME_ENTRY values are MSTRING items that only accept tags
         * from the B_ASN1_PRINTABLE mask, so OCTET STRING is rejected by
         * X509_NAME_add_entry_by_txt(). Store the raw octets in a T61String
         * entry instead: its Latin-1 value domain covers all 256 octet
         * values and the bytes are preserved byte-exactly on every supported
         * backend. The DN comparison only looks at the entry value bytes,
         * so the carrier tag doesn't affect matching.
         */
        valueType = V_ASN1_T61STRING;
        break;
    default:
        xmlSecInvalidIntegerDataError("type", type, "should be either utf8 or octet string", NULL);
        return(-1);
    }

    /* add to X509_NAME */
    XMLSEC_SAFE_CAST_SIZE_TO_INT(valueSize, valueLen, return(-1), NULL);
    ret = X509_NAME_add_entry_by_txt(nm, (char*)name, valueType, value, valueLen, -1, 0);
    if(ret != 1) {
        xmlSecOpenSSLError3("X509_NAME_add_entry_by_txt", NULL, "name=%s; type=%d", xmlSecErrorsSafeString(name), type);
        return(-1);
    }

    /* success */
    return(0);
}


/* OpenSSL doesn't accept "E" so we need to replace it */
static xmlSecX509NameReplacements xmlSecOpenSSLX509NameReplacements[] = {
    { BAD_CAST "E", BAD_CAST "emailAddress"},
    { BAD_CAST "SERIALNUMBER", BAD_CAST "serialNumber"},
    { NULL, NULL }
};

static X509_NAME *
xmlSecOpenSSLX509NameRead(const xmlChar *str) {
    X509_NAME *nm = NULL;
    int ret;

    xmlSecAssert2(str != NULL, NULL);

    nm = X509_NAME_new();
    if(nm == NULL) {
        xmlSecOpenSSLError("X509_NAME_new", NULL);
        return(NULL);
    }

    ret = xmlSecX509NameRead(str, xmlSecOpenSSLX509NameReplacements, xmlSecOpenSSLX509NameReadCallback, (void*)nm);
    if(ret < 0) {
        xmlSecInternalError("xmlSecX509NameRead", NULL);
        X509_NAME_free(nm);
        return(NULL);
    }

    /* success */
    return(nm);
}

/*
 * This function CREATES duplicates for X509_NAME_ENTRY objects!
 */
static STACK_OF(X509_NAME_ENTRY)*
xmlSecOpenSSLX509_NAME_ENTRIES_copy(XMLSEC_OPENSSL400_CONST X509_NAME * a) {
    STACK_OF(X509_NAME_ENTRY) * res = NULL;
    int ii;
    xmlSecOpenSSLSizeT ret;

    res = sk_X509_NAME_ENTRY_new(xmlSecOpenSSLX509_NAME_ENTRY_cmp);
    if(res == NULL) {
        xmlSecOpenSSLError("sk_X509_NAME_ENTRY_new", NULL);
        return(NULL);
    }

    for (ii = X509_NAME_entry_count(a) - 1; ii >= 0; --ii) {
        XMLSEC_OPENSSL400_CONST X509_NAME_ENTRY* entry = X509_NAME_get_entry(a, ii);
        X509_NAME_ENTRY* entry_dup = X509_NAME_ENTRY_dup(entry);
        if(entry_dup == NULL) {
            xmlSecOpenSSLError("X509_NAME_ENTRY_dup", NULL);
            sk_X509_NAME_ENTRY_pop_free(res, X509_NAME_ENTRY_free);
            return(NULL);
        }

        ret = sk_X509_NAME_ENTRY_push(res, entry_dup);
        if(ret <= 0) {
            xmlSecOpenSSLError("sk_X509_NAME_ENTRY_push", NULL);
            sk_X509_NAME_ENTRY_pop_free(res, X509_NAME_ENTRY_free);
            X509_NAME_ENTRY_free(entry_dup); /* the push failed: the dup is not owned by res, free it */
            return(NULL);
        }
    }

    return (res);
}

/* returns 0 if equal */
static
int xmlSecOpenSSLX509_NAME_ENTRIES_cmp(STACK_OF(X509_NAME_ENTRY)* a, STACK_OF(X509_NAME_ENTRY)* b) {
    const X509_NAME_ENTRY *na;
    const X509_NAME_ENTRY *nb;
    xmlSecOpenSSLSizeT ii;
    xmlSecOpenSSLSizeT num_a, num_b;
    int ret;

    xmlSecAssert2(a != NULL, -1);
    xmlSecAssert2(b != NULL, 1);

    num_a = sk_X509_NAME_ENTRY_num(a);
    num_b = sk_X509_NAME_ENTRY_num(b);
    if (num_a > num_b) {
        return(1);
    } else if (num_a < num_b) {
        return(-1);
    }

    /* num_a == num_b */
    for (ii = 0; ii < num_a; ++ii) {
        na = sk_X509_NAME_ENTRY_value(a, ii);
        nb = sk_X509_NAME_ENTRY_value(b, ii);

        ret = xmlSecOpenSSLX509_NAME_ENTRY_cmp(&na, &nb);
        if(ret != 0) {
            return(ret);
        }
    }

    /* same */
    return(0);
}


/**
 * @brief We have to sort X509_NAME entries to get correct results.
 * This is ugly but OpenSSL does not support it
 *
 * Returns 0 if comparison succeeded and the res contains the result, or a negative value otherwise
 */
static int
xmlSecOpenSSLX509NamesCompare(XMLSEC_OPENSSL400_CONST X509_NAME *a, XMLSEC_OPENSSL400_CONST X509_NAME *b, int *comparisonResult) {
    STACK_OF(X509_NAME_ENTRY) *a1 = NULL;
    STACK_OF(X509_NAME_ENTRY) *b1 = NULL;

    xmlSecAssert2(comparisonResult != NULL, -1);

    /* simple case */
    if((a == NULL) && (b != NULL)) {
        (*comparisonResult) = -1;
        return(0);
    } else if((a != NULL) && (b == NULL)) {
        (*comparisonResult) = 1;
        return(0);
    } else if((a == NULL) && (b == NULL)) {
        (*comparisonResult) = 0;
        return(0);
    }
    xmlSecAssert2(a != NULL, -1);
    xmlSecAssert2(b != NULL, -1);

    a1 = xmlSecOpenSSLX509_NAME_ENTRIES_copy(a);
    if(a1 == NULL) {
        xmlSecInternalError("xmlSecOpenSSLX509_NAME_ENTRIES_copy", NULL);
        return(-1);
    }
    b1 = xmlSecOpenSSLX509_NAME_ENTRIES_copy(b);
    if(b1 == NULL) {
        xmlSecInternalError("xmlSecOpenSSLX509_NAME_ENTRIES_copy", NULL);
        sk_X509_NAME_ENTRY_pop_free(a1, X509_NAME_ENTRY_free);
        return(-1);
    }

    /* sort both */
    (void)sk_X509_NAME_ENTRY_set_cmp_func(a1, xmlSecOpenSSLX509_NAME_ENTRY_cmp);
    sk_X509_NAME_ENTRY_sort(a1);
    (void)sk_X509_NAME_ENTRY_set_cmp_func(b1, xmlSecOpenSSLX509_NAME_ENTRY_cmp);
    sk_X509_NAME_ENTRY_sort(b1);

    /* actually compare, returns 0 if equal */
    (*comparisonResult) = xmlSecOpenSSLX509_NAME_ENTRIES_cmp(a1, b1);

    /* cleanup */
    sk_X509_NAME_ENTRY_pop_free(a1, X509_NAME_ENTRY_free);
    sk_X509_NAME_ENTRY_pop_free(b1, X509_NAME_ENTRY_free);
    return(0);
}

/* returns 0 if equal */
static int
xmlSecOpenSSLX509_NAME_ENTRY_cmp(const X509_NAME_ENTRY * const *a, const X509_NAME_ENTRY * const *b) {
    XMLSEC_OPENSSL400_CONST ASN1_STRING *a_value, *b_value;
    XMLSEC_OPENSSL400_CONST ASN1_OBJECT *a_name, *b_name;
#ifndef XMLSEC_OPENSSL_API_410
    int a_len, b_len;
#endif /* XMLSEC_OPENSSL_API_410 */
    xmlSecSize a_size, b_size;
    int ret;

    xmlSecAssert2(a != NULL, -1);
    xmlSecAssert2(b != NULL, 1);
    xmlSecAssert2((*a) != NULL, -1);
    xmlSecAssert2((*b) != NULL, 1);


    /* first compare values */
    a_value = X509_NAME_ENTRY_get_data((X509_NAME_ENTRY*)(*a));
    b_value = X509_NAME_ENTRY_get_data((X509_NAME_ENTRY*)(*b));

    if((a_value == NULL) && (b_value != NULL)) {
        return(-1);
    } else if((a_value != NULL) && (b_value == NULL)) {
        return(1);
    } else if((a_value == NULL) && (b_value == NULL)) {
        return(0);
    }

#ifndef XMLSEC_OPENSSL_API_410
    a_len = ASN1_STRING_length(a_value);
    b_len = ASN1_STRING_length(b_value);
    if(a_len != b_len) {
        return((a_len < b_len) ? -1 : 1);
    }

    /* return different values since this is a comparator function (see xmlSecAssert2 above) */
    XMLSEC_SAFE_CAST_INT_TO_SIZE(a_len, a_size, return(-1), NULL);
    XMLSEC_SAFE_CAST_INT_TO_SIZE(b_len, b_size, return(1), NULL);
#else  /* XMLSEC_OPENSSL_API_410 */
    a_size = ASN1_STRING_get_length(a_value);
    b_size = ASN1_STRING_get_length(b_value);
#endif /* XMLSEC_OPENSSL_API_410 */
    if(a_size < b_size) {
        return(-1);
    } else if(a_size > b_size) {
        return(1);
    }

    if(a_size > 0) {
        ret = memcmp(ASN1_STRING_get0_data(a_value), ASN1_STRING_get0_data(b_value), a_size);
        if(ret != 0) {
            return(ret);
        }
    }

    /* next compare names */
    a_name = X509_NAME_ENTRY_get_object((X509_NAME_ENTRY*)(*a));
    b_name = X509_NAME_ENTRY_get_object((X509_NAME_ENTRY*)(*b));

    if((a_name == NULL) && (b_name != NULL)) {
        return(-1);
    } else if((a_name != NULL) && (b_name == NULL)) {
        return(1);
    } else if((a_name == NULL) && (b_name == NULL)) {
        return(0);
    }

    return(OBJ_cmp(a_name, b_name));
}

#else /* XMLSEC_NO_X509 */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* XMLSEC_NO_X509 */
