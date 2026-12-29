/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2018-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 * Copyright (C) 2018 Miklos Vajna. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_mscng_x509
 * @brief X509 certificates implementation for MSCng.
 */
#include "globals.h"

#ifndef XMLSEC_NO_X509

#include <string.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/errors.h>
#include <xmlsec/keys.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/xmltree.h>

#include <xmlsec/mscng/crypto.h>
#include <xmlsec/mscng/x509.h>

#include <xmlsec/mscng/private/certkeys.h>
#include <xmlsec/mscng/private/crypto.h>

#include <xmlsec/private/base64.h>
#include <xmlsec/private/bn.h>
#include <xmlsec/private/keys.h>
#include <xmlsec/private/keyinfo.h>
#include <xmlsec/private/x509.h>
#include <xmlsec/private/keydata.h>
#include <xmlsec/private/xmltree.h>

#include "../cast_helpers.h"
#include "../x509_helpers.h"
#include "private.h"

typedef struct _xmlSecMSCngX509DataCtx xmlSecMSCngX509DataCtx,
                                       *xmlSecMSCngX509DataCtxPtr;

struct _xmlSecMSCngX509DataCtx {
    HCERTSTORE hMemStore;
    PCCERT_CONTEXT keyCert; /* owned by ctx; freed in finalize */
};

XMLSEC_KEY_DATA_DECLARE(MSCngX509Data, xmlSecMSCngX509DataCtx)
#define xmlSecMSCngX509DataSize XMLSEC_KEY_DATA_SIZE(MSCngX509Data)

static int
xmlSecMSCngKeyDataX509Initialize(xmlSecKeyDataPtr data) {
    xmlSecMSCngX509DataCtxPtr ctx;

    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataX509Id), -1);
    ctx = xmlSecMSCngX509DataGetCtx(data);
    xmlSecAssert2(ctx != NULL, -1);
    memset(ctx, 0, sizeof(xmlSecMSCngX509DataCtx));

    ctx->hMemStore = CertOpenStore(CERT_STORE_PROV_MEMORY,
        0,
        0,
        CERT_STORE_CREATE_NEW_FLAG,
        NULL);
    if(ctx->hMemStore == 0) {
        xmlSecMSCngLastError("CertOpenStore", xmlSecKeyDataGetName(data));
        return(-1);
    }

    return(0);
}

static void
xmlSecMSCngKeyDataX509Finalize(xmlSecKeyDataPtr data) {
    xmlSecMSCngX509DataCtxPtr ctx;

    xmlSecAssert(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataX509Id));

    ctx = xmlSecMSCngX509DataGetCtx(data);
    xmlSecAssert(ctx != NULL);

    if (ctx->keyCert != NULL) {
        CertFreeCertificateContext(ctx->keyCert);
        ctx->keyCert = NULL;
    }

    if (ctx->hMemStore != 0) {
        if (!CertCloseStore(ctx->hMemStore, XMLSEC_CLOSE_STORE_FLAG)) {
            xmlSecMSCngLastError("CertCloseStore", NULL);
            /* ignore error */
        }
    }

    memset(ctx, 0, sizeof(xmlSecMSCngX509DataCtx));
}

static int
xmlSecMSCngKeyDataX509Duplicate(xmlSecKeyDataPtr dst, xmlSecKeyDataPtr src) {
    PCCERT_CONTEXT srcCert = NULL;
    PCCERT_CONTEXT dstCert = NULL;
    PCCRL_CONTEXT srcCrl = NULL;
    PCCRL_CONTEXT dstCrl = NULL;
    xmlSecMSCngX509DataCtxPtr srcCtx;
    xmlSecMSCngX509DataCtxPtr dstCtx;
    int ret;

    xmlSecAssert2(xmlSecKeyDataCheckId(dst, xmlSecMSCngKeyDataX509Id), -1);
    xmlSecAssert2(xmlSecKeyDataCheckId(src, xmlSecMSCngKeyDataX509Id), -1);

    srcCtx = xmlSecMSCngX509DataGetCtx(src);
    xmlSecAssert2(srcCtx != NULL, -1);
    dstCtx = xmlSecMSCngX509DataGetCtx(dst);
    xmlSecAssert2(dstCtx != NULL, -1);

    /* duplicate the certificate store: CertEnumCertificatesInStore automatically frees the previous certificate context (see
     * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certenumcertificatesinstore)
     */
    while((srcCert = CertEnumCertificatesInStore(srcCtx->hMemStore, srcCert)) != NULL) {
        dstCert = CertDuplicateCertificateContext(srcCert);
        if(dstCert == NULL) {
            xmlSecMSCngLastError("CertDuplicateCertificateContext", NULL);
            CertFreeCertificateContext(srcCert);
            return(-1);
        }

        /* ensure to handle keyCert */
        if ((srcCtx->keyCert != NULL) && (srcCtx->keyCert->pCertInfo != NULL) && (srcCert->pCertInfo != NULL) && (CertCompareCertificate(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, srcCert->pCertInfo, srcCtx->keyCert->pCertInfo) == TRUE)) {
            ret = xmlSecMSCngKeyDataX509AdoptKeyCert(dst, dstCert);
            if (ret < 0) {
                xmlSecInternalError("xmlSecMSCngKeyDataX509AdoptKeyCert", NULL);
                CertFreeCertificateContext(srcCert);
                CertFreeCertificateContext(dstCert);
                return(-1);
            }
        } else {
            ret = xmlSecMSCngKeyDataX509AdoptCert(dst, dstCert);
            if (ret < 0) {
                xmlSecInternalError("xmlSecMSCngKeyDataX509AdoptCert", NULL);
                CertFreeCertificateContext(srcCert);
                CertFreeCertificateContext(dstCert);
                return(-1);
            }
        }
        dstCert = NULL; /* owned by dst now */
    }

    /* duplicate the CRLs: CertEnumCRLsInStore automatically frees the previous CRL context (see
     * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certenumcrlsinstore) */
    while((srcCrl = CertEnumCRLsInStore(srcCtx->hMemStore, srcCrl)) != NULL) {
        dstCrl = CertDuplicateCRLContext(srcCrl);
        if(dstCrl == NULL) {
            xmlSecMSCngLastError("CertDuplicateCRLContext", NULL);
            CertFreeCRLContext(srcCrl);
            return(-1);
        }

        ret = xmlSecMSCngKeyDataX509AdoptCrl(dst, dstCrl);
        if (ret < 0) {
            xmlSecInternalError("xmlSecMSCngKeyDataX509AdoptCrl", NULL);
            CertFreeCRLContext(srcCrl);
            CertFreeCRLContext(dstCrl);
            return(-1);
        }
        dstCrl = NULL; /* owned by dst now */
    }

    /* done */
    return(0);
}

/**
 * @brief The MSCng reader for the binary (DER-encoded) X509 certificate content.
 */
static PCCERT_CONTEXT
xmlSecMSCngX509CertDerRead(const xmlSecByte* buf, xmlSecSize size) {
    PCCERT_CONTEXT cert;
    DWORD dwSize;

    xmlSecAssert2(buf != NULL, NULL);
    xmlSecAssert2(size > 0, NULL);

    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(size, dwSize, return(NULL), NULL);
    cert = CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, buf, dwSize);
    if(cert == NULL) {
        xmlSecMSCngLastError("CertCreateCertificateContext", NULL);
        return(NULL);
    }

    return(cert);
}

/**
 * @brief Adds certificate to the X509 key data and sets it as the key's
 * certificate in @p data. On success, the @p data owns the cert.
 * @param data the pointer to key data.
 * @param cert the pointer to certificate.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecMSCngKeyDataX509AdoptKeyCert(xmlSecKeyDataPtr data, PCCERT_CONTEXT cert) {
    xmlSecMSCngX509DataCtxPtr ctx;
    BOOL res;

    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataX509Id), -1);
    xmlSecAssert2(cert != NULL, -1);

    ctx = xmlSecMSCngX509DataGetCtx(data);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->hMemStore != 0, -1);
    xmlSecAssert2(ctx->keyCert == NULL, -1);

    /* CertAddCertificateContextToStore creates a new copy of the certificate context
     * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certaddcertificatecontexttostore */
    res = CertAddCertificateContextToStore(ctx->hMemStore, cert, CERT_STORE_ADD_USE_EXISTING, &(ctx->keyCert));
    if((res == FALSE) || (ctx->keyCert == NULL)) {
        xmlSecMSCngLastError("CertAddCertificateContextToStore", NULL);
        return(-1);
    }

    /* caller expects data to own the cert on success. */
    CertFreeCertificateContext(cert);
    return(0);
}

/**
 * @brief Adds a certificate to @p data.
 * @details Adds @p cert to @p data as a certificate. On success, @p data owns the @p cert.
 * @param data the pointer to key data.
 * @param cert the pointer to the certificate.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecMSCngKeyDataX509AdoptCert(xmlSecKeyDataPtr data, PCCERT_CONTEXT cert) {
    xmlSecMSCngX509DataCtxPtr ctx;

    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataX509Id), -1);
    xmlSecAssert2(cert != NULL, -1);

    ctx = xmlSecMSCngX509DataGetCtx(data);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->hMemStore != 0, -1);

    if (ctx->keyCert == cert) {
        /* the caller passes the key cert itself; it is already owned by the
         * data, so there is nothing to free */
        return(0);
    }

    /* pkcs12 files sometimes have key cert twice: as the key cert and as the cert in the chain */
    if ((ctx->keyCert != NULL) && (cert->pCertInfo != NULL) && (ctx->keyCert->pCertInfo != NULL) &&
        (CertCompareCertificate(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, cert->pCertInfo, ctx->keyCert->pCertInfo) == TRUE)) {
        /* the cert is already owned by ctx->keyCert; the caller expects data to own the cert on success. */
        CertFreeCertificateContext(cert);
        return(0);
    }

    /* CertAddCertificateContextToStore creates a new copy of the certificate context
     * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certaddcertificatecontexttostore */
    if (!CertAddCertificateContextToStore(ctx->hMemStore, cert, CERT_STORE_ADD_USE_EXISTING, NULL)) {
        xmlSecMSCngLastError("CertAddCertificateContextToStore", NULL);
        return(-1);
    }

    /* caller expects data to own the cert on success. */
    CertFreeCertificateContext(cert);
    return(0);
}

/**
 * @brief Adds CRL to the X509 key data.
 * @param data the pointer to X509 key data.
 * @param crl the pointer to MSCng X509 CRL.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecMSCngKeyDataX509AdoptCrl(xmlSecKeyDataPtr data, PCCRL_CONTEXT crl) {
    xmlSecMSCngX509DataCtxPtr ctx;

    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataX509Id), -1);
    xmlSecAssert2(crl != NULL, -1);

    ctx = xmlSecMSCngX509DataGetCtx(data);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->hMemStore != 0, -1);

    /* CertAddCRLContextToStore creates a new copy of the CRL context
     * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certaddcrlcontexttostore */
    if (!CertAddCRLContextToStore(ctx->hMemStore, crl, CERT_STORE_ADD_USE_EXISTING, NULL)) {
        xmlSecMSCngLastError("CertAddCRLContextToStore", NULL);
        return(-1);
    }

    /* caller expects data to own the crl on success. */
    CertFreeCRLContext(crl);
    return(0);
}

/**
 * @brief Gets the certificate from which the key was extracted.
 * @param data the pointer to X509 key data.
 * @return the key's certificate or NULL if key data was not used for key
 * extraction. The returned PCCERT_CONTEXT is owned by the key data and
 * must NOT be CertFreeCertificateContext()-ed by the caller.
 */
PCCERT_CONTEXT
xmlSecMSCngKeyDataX509GetKeyCert(xmlSecKeyDataPtr data) {
    xmlSecMSCngX509DataCtxPtr ctx;

    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataX509Id), NULL);

    ctx = xmlSecMSCngX509DataGetCtx(data);
    xmlSecAssert2(ctx != NULL, NULL);

    return(ctx->keyCert);
}

/**
 * @brief Gets the certificate store for the X509 key data.
 * @param data the pointer to X509 key data.
 * @return the pointer to the certificate store that contains the X509 key
 * data certificates or NULL on failure.
 */
HCERTSTORE
xmlSecMSCngKeyDataX509GetCertStore(xmlSecKeyDataPtr data) {
    xmlSecMSCngX509DataCtxPtr ctx;

    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataX509Id), NULL);

    ctx = xmlSecMSCngX509DataGetCtx(data);
    xmlSecAssert2(ctx != NULL, NULL);

    return(ctx->hMemStore);
}


/**
 * @brief The MSCng reader for the binary (DER-encoded) X509 CRL content.
 */
PCCRL_CONTEXT
xmlSecMSCngX509CrlDerRead(const xmlSecByte* buf, xmlSecSize size) {
    PCCRL_CONTEXT crl = NULL;
    DWORD dwSize;

    xmlSecAssert2(buf != NULL, NULL);
    xmlSecAssert2(size > 0, NULL);

    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(size, dwSize, return(NULL), NULL);
    crl = CertCreateCRLContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, buf, dwSize);
    if(crl == NULL) {
        xmlSecMSCngLastError("CertCreateCRLContext", NULL);
        return(NULL);
    }

    return(crl);
}

/**
 * @brief Converts FILETIME timestamp into time_t. See
 * <https://msdn.microsoft.com/en-us/library/windows/desktop/ms724284(v=vs.85).aspx>
 * for details.
 */
static int
xmlSecMSCngX509CertGetTime(FILETIME in, time_t* out) {
    ULONGLONG ticks;
    LONGLONG result;
    time_t t;

    xmlSecAssert2(out != NULL, -1);

    /* Combine the 64-bit FILETIME in unsigned arithmetic: left-shifting a
     * signed value into the sign bit is implementation-defined (it would wrap
     * negative for FILETIME >= 2^63, i.e. dates beyond ~year 30848). The tick
     * count divided by 10^7 always fits in a signed 64-bit integer, so the
     * epoch conversion below stays well-defined and preserves the signed
     * (negative-for-pre-1970) semantics. */
    ticks = ((ULONGLONG)in.dwHighDateTime << 32) | in.dwLowDateTime;
    /* 100 nanoseconds -> seconds */
    ticks /= 10000000;
    /* 1601-01-01 epoch -> 1970-01-01 epoch */
    result = (LONGLONG)ticks;
    result -= 11644473600LL;

    /* time_t is 32-bit on some configurations (the 32-bit MinGW runtime, or MSVC
     * with _USE_32BIT_TIME_T); detect the narrowing so a date outside the time_t
     * range fails instead of silently wrapping to the opposite side of "now".
     * The round-trip cast is exact when time_t is 64-bit, so there is no behavior
     * change on those builds. */
    t = (time_t)result;
    if((LONGLONG)t != result) {
        xmlSecInvalidDataError("date out of time_t range", NULL);
        return(-1);
    }

    /* success */
    (*out) = t;
    return(0);
}

/* returns 1 if cert was found and verified and also data was adopted, 0 if not, or negative value if an error occurs */
static int
xmlSecMSCngVerifyAndAdoptX509KeyData(xmlSecKeyPtr key, xmlSecKeyDataPtr data, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecMSCngX509DataCtxPtr ctx;
    xmlSecKeyDataStorePtr x509Store;
    xmlSecKeyDataPtr keyValue;
    PCCERT_CONTEXT cert;
    PCCERT_CONTEXT certCopy;
    int ret;

    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataX509Id), -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* keyInfoCtx->keysMngr is optional (see xmlSecKeyInfoCtxCreate) */
    if(keyInfoCtx->keysMngr == NULL) {
        return(0);
    }

    /* optimization (see xmlSecKeyCheckAndSetValue): the key value may already be set by
     * an earlier element in the same <ds:KeyInfo>; skip this element in that case
     */
    if(xmlSecKeyGetValue(key) != NULL) {
        return(0);
    }

    ctx = xmlSecMSCngX509DataGetCtx(data);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->hMemStore != 0, -1);
    xmlSecAssert2(ctx->keyCert == NULL, -1);

    /* let's find a cert we can verify */
    x509Store = xmlSecKeysMngrDataStoresGet(keyInfoCtx->keysMngr, xmlSecMSCngX509StoreId);
    if(x509Store == NULL) {
        xmlSecInternalError("xmlSecKeysMngrDataStoresGet", xmlSecKeyDataGetName(data));
        return(-1);
    }
    cert = xmlSecMSCngX509StoreVerify(x509Store, ctx->hMemStore, keyInfoCtx);
    if (cert == NULL) {
        /* check if we want to fail if cert is not found */
        if ((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_STOP_ON_INVALID_CERT) != 0) {
            xmlSecOtherError(XMLSEC_ERRORS_R_CERT_NOT_FOUND, xmlSecKeyDataGetName(data), NULL);
            return(-1);
        }
        return(0);
    }

    /* set cert into the x509 data, we don't know if the cert is already in KeyData or not
     * so assume we need to add it again. */
    ret = xmlSecMSCngKeyDataX509AdoptKeyCert(data, cert);
    if (ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataX509AdoptKeyCert", xmlSecKeyDataGetName(data));
        CertFreeCertificateContext(cert);
        return(-1);
    }
    cert = NULL; /* we should be using ctx->keyCert for everything */

    /* extract key from cert (need to copy the certificate, so it can be adopted according to the key value data) */
    certCopy = CertDuplicateCertificateContext(ctx->keyCert);
    if(certCopy == NULL) {
        xmlSecMSCngLastError("CertDuplicateCertificateContext", xmlSecKeyDataGetName(data));
        return(-1);
    }
    if((keyInfoCtx->keyReq.keyType & xmlSecKeyDataTypePrivate) != 0) {
        keyValue = xmlSecMSCngCertAdopt(certCopy, xmlSecKeyDataTypePrivate);
        if(keyValue == NULL) {
            xmlSecInternalError("xmlSecMSCngCertAdopt", xmlSecKeyDataGetName(data));
            CertFreeCertificateContext(certCopy);
            return(-1);
        }
    } else {
        /* assume we want a public key (if we don't want private) */
        keyValue = xmlSecMSCngCertAdopt(certCopy, xmlSecKeyDataTypePublic);
        if(keyValue == NULL) {
            xmlSecInternalError("xmlSecMSCngCertAdopt", xmlSecKeyDataGetName(data));
            CertFreeCertificateContext(certCopy);
            return(-1);
        }
    }
    certCopy = NULL; /* owned by key value now */

    /* set the key value only if it matches the key requirement; not matching
    * requirements is a hard failure since we don't expect unrelated keys in the KeyInfo */
    ret = xmlSecKeyCheckAndSetValue(key, keyValue, &(keyInfoCtx->keyReq));
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyCheckAndSetValue", xmlSecKeyDataGetName(data));
        xmlSecKeyDataDestroy(keyValue);
        return(-1);
    }
    keyValue = NULL; /* owned by key now */

    /* copy cert not before / not after times from the cert */
    if (ctx->keyCert->pCertInfo == NULL) {
        xmlSecInvalidDataError("X509 cert context has no pCertInfo", xmlSecKeyDataGetName(data));
        return(-1);
    }
    /* xmlSecMSCngX509CertGetTime() writes the output only on success (it fails
     * when the out parameter is NULL, which is asserted non-NULL, or when the
     * date is outside the time_t range), so the original values are not saved
     * and restored on failure, unlike the openssl and gnutls backends */
    ret = xmlSecMSCngX509CertGetTime(ctx->keyCert->pCertInfo->NotBefore, &(key->notValidBefore));
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngX509CertGetTime", xmlSecKeyDataGetName(data));
        return(-1);
    }
    ret = xmlSecMSCngX509CertGetTime(ctx->keyCert->pCertInfo->NotAfter, &(key->notValidAfter));
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngX509CertGetTime", xmlSecKeyDataGetName(data));
        return(-1);
    }

    /* THIS MUST BE THE LAST THING WE DO: add data to the key
     * if we do it sooner and fail later then both the caller and the key will free data
     * which would lead to double free */
    ret = xmlSecKeyDataListAdopt(key, data);
    if (ret < 0) {
        xmlSecInternalError("xmlSecKeyDataListAdopt", xmlSecKeyDataGetName(data));
        return(-1);
    }

    /* success: cert found and data was adopted */
    return(1);
}

/* xmlSecKeyDataX509Read: 0 on success and a negative value otherwise */
static int
xmlSecMSCngKeyDataX509Read(xmlSecKeyDataPtr data, xmlSecKeyX509DataValuePtr x509Value,
    xmlSecKeysMngrPtr keysMngr, unsigned int flags) {
    PCCERT_CONTEXT cert = NULL;
    PCCRL_CONTEXT crl = NULL;
    int ret;
    int res = -1;

    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataX509Id), -1);
    xmlSecAssert2(x509Value != NULL, -1);
    xmlSecAssert2(keysMngr != NULL, -1);

    /* read CERT or CRL */
    if (xmlSecBufferGetSize(&(x509Value->cert)) > 0) {
        cert = xmlSecMSCngX509CertDerRead(xmlSecBufferGetData(&(x509Value->cert)),
            xmlSecBufferGetSize(&(x509Value->cert)));
        if (cert == NULL) {
            xmlSecInternalError("xmlSecMSCngX509CertDerRead", xmlSecKeyDataGetName(data));
            goto done;
        }
    }
    if (xmlSecBufferGetSize(&(x509Value->crl)) > 0) {
        crl = xmlSecMSCngX509CrlDerRead(xmlSecBufferGetData(&(x509Value->crl)),
            xmlSecBufferGetSize(&(x509Value->crl)));
        if (crl == NULL) {
            xmlSecInternalError("xmlSecMSCngX509CrlDerRead", xmlSecKeyDataGetName(data));
            goto done;
        }
    }

    /* if there is no cert in the X509Data node then try to find one */
    if (cert == NULL) {
        xmlSecKeyDataStorePtr x509Store;
        int stopOnUnknownCert = 0;

        x509Store = xmlSecKeysMngrDataStoresGet(keysMngr, xmlSecMSCngX509StoreId);
        if (x509Store == NULL) {
            xmlSecInternalError("xmlSecKeysMngrDataStoresGet", xmlSecKeyDataGetName(data));
            goto done;
        }
        /* determine what to do */
        if ((flags & XMLSEC_KEYINFO_FLAGS_X509DATA_STOP_ON_UNKNOWN_CERT) != 0) {
            stopOnUnknownCert = 1;
        }

        cert = xmlSecMSCngX509StoreFindCertByValue(x509Store, x509Value);
        if ((cert == NULL) && (stopOnUnknownCert != 0)) {
            xmlSecOtherError(XMLSEC_ERRORS_R_CERT_NOT_FOUND, xmlSecKeyDataGetName(data), "cert lookup");
            goto done;
        }
    }

    /* if we found a cert or a crl, then add it to the data */
    if (cert != NULL) {
        ret = xmlSecMSCngKeyDataX509AdoptCert(data, cert);
        if (ret < 0) {
            xmlSecInternalError("xmlSecMSCngKeyDataX509AdoptCert", xmlSecKeyDataGetName(data));
            goto done;
        }
        cert = NULL; /* owned by data now */
    }
    if (crl != NULL) {
        ret = xmlSecMSCngKeyDataX509AdoptCrl(data, crl);
        if (ret < 0) {
            xmlSecInternalError("xmlSecMSCngKeyDataX509AdoptCrl", xmlSecKeyDataGetName(data));
            goto done;
        }
        crl = NULL; /* owned by data now */
    }

    /* success */
    res = 0;

done:
    /* cleanup */
    if (cert != NULL) {
        CertFreeCertificateContext(cert);
    }
    if (crl != NULL) {
        CertFreeCRLContext(crl);
    }
    return(res);
}

static int
xmlSecMSCngKeyDataX509XmlRead(xmlSecKeyDataId id, xmlSecKeyPtr key,
                              xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecKeyDataPtr data;
    int ret;

    xmlSecAssert2(id == xmlSecMSCngKeyDataX509Id, -1);
    xmlSecAssert2(key != NULL, -1);

    data = xmlSecKeyDataCreate(xmlSecMSCngKeyDataX509Id);
    if (data == NULL) {
        xmlSecInternalError("xmlSecKeyDataCreate(xmlSecMSCngKeyDataX509Id)", xmlSecKeyDataIdGetName(id));
        return(-1);
    }

    ret = xmlSecKeyDataX509XmlRead(key, data, node, keyInfoCtx, xmlSecMSCngKeyDataX509Read);
    if (ret < 0) {
        xmlSecInternalError("xmlSecKeyDataX509XmlRead", xmlSecKeyDataIdGetName(id));
        xmlSecKeyDataDestroy(data);
        return(-1);
    }

    /* try to extract the key from certificates */
    ret = xmlSecMSCngVerifyAndAdoptX509KeyData(key, data, keyInfoCtx);
    if (ret < 0) {
        xmlSecInternalError("xmlSecMSCngVerifyAndAdoptX509KeyData", xmlSecKeyDataIdGetName(id));
        xmlSecKeyDataDestroy(data);
        return(-1);
    } else if (ret != 1) {
        /* no errors but key was not found and data was not adopted */
        xmlSecKeyDataDestroy(data);
        return(0);
    }
    data = NULL; /* owned by key now */

    /* success */
    return(0);
}

static xmlChar*
xmlSecMSCngX509NameWrite(PCERT_NAME_BLOB nm) {
    LPTSTR resT = NULL;
    xmlChar *res = NULL;
    DWORD csz;

    xmlSecAssert2(nm != NULL, NULL);
    xmlSecAssert2(nm->pbData != NULL, NULL);
    xmlSecAssert2(nm->cbData > 0, NULL);

    csz = CertNameToStr(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, nm, CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG, NULL, 0);
    if(csz == 0) {
        xmlSecMSCngLastError("CertNameToStr", NULL);
        return(NULL);
    }

    /* cast to xmlSecSize before adding 1 so the allocation size cannot wrap on a
     * (theoretical) maximum DWORD character count */
    resT = (LPTSTR)xmlMalloc(sizeof(TCHAR) * ((xmlSecSize)csz + 1));
    if (NULL == resT) {
        xmlSecMallocError(sizeof(TCHAR) * ((xmlSecSize)csz + 1), NULL);
        return (NULL);
    }

    csz = CertNameToStr(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, nm, CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG, resT, csz + 1);
    if (csz == 0) {
        xmlSecMSCngLastError("CertNameToStr", NULL);
        xmlFree(resT);
        return(NULL);
    }

    res = xmlSecWin32ConvertTstrToUtf8(resT);
    if (NULL == res) {
        xmlSecInternalError("xmlSecWin32ConvertTstrToUtf8", NULL);
        xmlFree(resT);
        return(NULL);
    }

    xmlFree(resT);
    return(res);
}

static xmlChar*
xmlSecMSCngASN1IntegerWrite(PCRYPT_INTEGER_BLOB num) {
    xmlSecBn bn;
    xmlChar* res;
    int ret;

    xmlSecAssert2(num != NULL, NULL);

    /* cast to xmlSecSize before adding 1 so the size cannot wrap on a
     * (theoretical) maximum DWORD byte count */
    ret = xmlSecBnInitialize(&bn, (xmlSecSize)num->cbData + 1);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBnInitialize", NULL, "size=" XMLSEC_SIZE_FMT,
            (xmlSecSize)num->cbData + 1);
        return(NULL);
    }

    ret = xmlSecBnSetData(&bn, num->pbData, num->cbData);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBnSetData", NULL);
        xmlSecBnFinalize(&bn);
        return(NULL);
    }

    /* SerialNumber is little-endian, see <https://msdn.microsoft.com/en-us/library/windows/desktop/aa377200(v=vs.85).aspx>.
     * xmldsig wants big-endian, so reverse */
    ret = xmlSecBnReverse(&bn);
    if (ret < 0) {
        xmlSecInternalError("xmlSecBnReverse", NULL);
        xmlSecBnFinalize(&bn);
        return(NULL);
    }

    res = xmlSecBnToDecString(&bn);
    if (res == NULL) {
        xmlSecInternalError("xmlSecBnToDecString", NULL);
        xmlSecBnFinalize(&bn);
        return(NULL);
    }

    /* done */
    xmlSecBnFinalize(&bn);
    return(res);
}

static int
xmlSecMSCngX509SKIWrite(PCCERT_CONTEXT cert, xmlSecBufferPtr buf) {
    PCERT_EXTENSION pCertExt;
    DWORD dwSize = 0;
    BOOL rv;
    int ret;

    xmlSecAssert2(cert != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(cert->pCertInfo != NULL, -1);

    /* First check if the SKI extension actually exists, otherwise we get the SHA-1 hash of the public key */
    pCertExt = CertFindExtension(szOID_SUBJECT_KEY_IDENTIFIER, cert->pCertInfo->cExtension, cert->pCertInfo->rgExtension);
    if (pCertExt == NULL) {
        /* no SKI extension: nothing to write */
        return (0);
    }

    rv = CertGetCertificateContextProperty(cert, CERT_KEY_IDENTIFIER_PROP_ID, NULL, &dwSize);
    if(!rv) {
        xmlSecMSCngLastError("CertGetCertificateContextProperty", NULL);
        return(-1);
    }
    if(dwSize == 0) {
        /* the call succeeded but reported a zero-length property; there is no
         * Win32 error for this call, so reporting GetLastError() here would
         * surface a stale unrelated value */
        xmlSecInternalError("CertGetCertificateContextProperty: zero-length property", NULL);
        return(-1);
    }

    ret = xmlSecBufferSetMaxSize(buf, dwSize);
    if (ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetMaxSize", NULL,
            "size=%lu", dwSize);
        return(-1);
    }

    if (!CertGetCertificateContextProperty(cert, CERT_KEY_IDENTIFIER_PROP_ID, xmlSecBufferGetData(buf), &dwSize)) {
        xmlSecMSCngLastError("CertGetCertificateContextProperty", NULL);
        return(-1);
    }

    ret = xmlSecBufferSetSize(buf, dwSize);
    if (ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetSize", NULL,
            "size=%lu", dwSize);
        return(-1);
    }
    return(0);
}

#define XMLSEC_MSCNG_SHA1_DIGEST_SIZE 20
#define XMLSEC_MSCNG_SHA256_DIGEST_SIZE 32

static int
xmlSecMSCngX509DigestWrite(PCCERT_CONTEXT cert, const xmlChar* algorithm, xmlSecBufferPtr buf) {
    DWORD certHashPropId;
    DWORD digestSize;
    xmlSecByte md[XMLSEC_MSCNG_SHA256_DIGEST_SIZE];
    DWORD mdLen = sizeof(md);
    BOOL status;
    int ret;

    xmlSecAssert2(cert != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);

    /* SHA1 and SHA256 algorithms are currently supported */
    if (xmlStrcmp(algorithm, xmlSecHrefSha1) == 0) {
        certHashPropId = CERT_SHA1_HASH_PROP_ID;
        digestSize = XMLSEC_MSCNG_SHA1_DIGEST_SIZE;
    } else if (xmlStrcmp(algorithm, xmlSecHrefSha256) == 0) {
        certHashPropId = CERT_SHA256_HASH_PROP_ID;
        digestSize = XMLSEC_MSCNG_SHA256_DIGEST_SIZE;
    } else {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_ALGORITHM, NULL,
            "href=%s", xmlSecErrorsSafeString(algorithm));
        return(-1);
    }

    status = CertGetCertificateContextProperty(cert, certHashPropId, md, &mdLen);
    if ((!status) || (mdLen != digestSize)) {
        xmlSecMSCngLastError("CertGetCertificateContextProperty", NULL);
        return(-1);
    }

    ret = xmlSecBufferSetData(buf, md, mdLen);
    if (ret < 0) {
        xmlSecInternalError("xmlSecBufferSetData", NULL);
        return(-1);
    }

    /* success */
    return(0);
}


typedef struct _xmlSecMSCngKeyDataX509WriteContext {
    HCERTSTORE store;
    PCCERT_CONTEXT crt;
    PCCRL_CONTEXT crl;
    int doneCrts;
    int doneCrls;
} xmlSecMSCngKeyDataX509WriteContext;

static int
xmlSecMSCngKeyDataX509WriteContextInitialize(xmlSecMSCngKeyDataX509WriteContext* ctx, HCERTSTORE store) {
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(store != NULL, -1);

    memset(ctx, 0, sizeof(xmlSecMSCngKeyDataX509WriteContext));
    ctx->store = store;

    return(0);
}

static void
xmlSecMSCngKeyDataX509WriteContextFinalize(xmlSecMSCngKeyDataX509WriteContext* ctx) {
    xmlSecAssert(ctx != NULL);

    if(ctx->crt != NULL) {
        CertFreeCertificateContext(ctx->crt);
        ctx->crt = NULL;
    }
    if(ctx->crl != NULL) {
        CertFreeCRLContext(ctx->crl);
        ctx->crl = NULL;
    }
    ctx->store = 0;
    ctx->doneCrts = 0;
    ctx->doneCrls = 0;
}

/* xmlSecKeyDataX509Write: returns 1 on success, 0 if no more certs/crls are available,
 * or a negative value if an error occurs.
 */
static int
xmlSecMSCngKeyDataX509Write(xmlSecKeyDataPtr data, xmlSecKeyX509DataValuePtr x509Value, int content, void* context) {
    xmlSecMSCngKeyDataX509WriteContext* ctx;
    int ret;

    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataX509Id), -1);
    xmlSecAssert2(x509Value != NULL, -1);
    xmlSecAssert2(context != NULL, -1);

    ctx = (xmlSecMSCngKeyDataX509WriteContext*)context;
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->store != NULL, -1);

    /* try to get and write the next cert if available */
    if (ctx->doneCrts == 0) {
        /* CertEnumCertificatesInStore automatically frees the previous certificate context (see
         * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certenumcertificatesinstore) */
        ctx->crt = CertEnumCertificatesInStore(ctx->store, ctx->crt);
        if (ctx->crt != NULL) {
            if (XMLSEC_X509DATA_HAS_EMPTY_NODE(content, XMLSEC_X509DATA_CERTIFICATE_NODE)) {
                xmlSecAssert2(ctx->crt->pbCertEncoded != NULL, -1);
                xmlSecAssert2(ctx->crt->cbCertEncoded > 0, -1);

                ret = xmlSecBufferSetData(&(x509Value->cert), ctx->crt->pbCertEncoded, ctx->crt->cbCertEncoded);
                if (ret < 0) {
                    xmlSecInternalError("xmlSecBufferSetData", xmlSecKeyDataGetName(data));
                    return(-1);
                }
            }
            if (XMLSEC_X509DATA_HAS_EMPTY_NODE(content, XMLSEC_X509DATA_SKI_NODE)) {
                ret = xmlSecMSCngX509SKIWrite(ctx->crt, &(x509Value->ski));
                if (ret < 0) {
                    xmlSecInternalError("xmlSecMSCngX509SKIWrite", xmlSecKeyDataGetName(data));
                    return(-1);
                }
            }
            if (XMLSEC_X509DATA_HAS_EMPTY_NODE(content, XMLSEC_X509DATA_SUBJECTNAME_NODE)) {
                xmlSecAssert2(x509Value->subject == NULL, -1);
                xmlSecAssert2(ctx->crt->pCertInfo != NULL, -1);

                x509Value->subject = xmlSecMSCngX509NameWrite(&(ctx->crt->pCertInfo->Subject));
                if (x509Value->subject == NULL) {
                    xmlSecInternalError("xmlSecMSCngX509NameWrite(subject)", xmlSecKeyDataGetName(data));
                    return(-1);
                }
            }
            if (XMLSEC_X509DATA_HAS_EMPTY_NODE(content, XMLSEC_X509DATA_ISSUERSERIAL_NODE)) {
                xmlSecAssert2(x509Value->issuerName == NULL, -1);
                xmlSecAssert2(x509Value->issuerSerial == NULL, -1);
                xmlSecAssert2(ctx->crt->pCertInfo != NULL, -1);

                x509Value->issuerName = xmlSecMSCngX509NameWrite(&(ctx->crt->pCertInfo->Issuer));
                if (x509Value->issuerName == NULL) {
                    xmlSecInternalError("xmlSecMSCngX509NameWrite(issuer name)", xmlSecKeyDataGetName(data));
                    return(-1);
                }
                x509Value->issuerSerial = xmlSecMSCngASN1IntegerWrite(&(ctx->crt->pCertInfo->SerialNumber));
                if (x509Value->issuerSerial == NULL) {
                    xmlSecInternalError("xmlSecMSCngASN1IntegerWrite(issuer serial)", xmlSecKeyDataGetName(data));
                    return(-1);
                }
            }
            if( (XMLSEC_X509DATA_HAS_EMPTY_NODE(content, XMLSEC_X509DATA_DIGEST_NODE)) && (x509Value->digestAlgorithm != NULL)) {
                ret = xmlSecMSCngX509DigestWrite(ctx->crt, x509Value->digestAlgorithm, &(x509Value->digest));
                if (ret < 0) {
                    xmlSecInternalError("xmlSecMSCngX509DigestWrite", xmlSecKeyDataGetName(data));
                    return(-1);
                }
            }
            /* done */
            return(1);
        } else {
            ctx->doneCrts = 1;
        }
    }

    /* try to get and write the next crl if available */
    if (ctx->doneCrls == 0) {
        /* CertEnumCRLsInStore automatically frees the previous CRL context (see
         * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certenumcrlsinstore) */
        ctx->crl = CertEnumCRLsInStore(ctx->store, ctx->crl);
        if (ctx->crl != NULL) {
            if (XMLSEC_X509DATA_HAS_EMPTY_NODE(content, XMLSEC_X509DATA_CRL_NODE)) {
                xmlSecAssert2(ctx->crl->pbCrlEncoded != NULL, -1);
                xmlSecAssert2(ctx->crl->cbCrlEncoded > 0, -1);

                ret = xmlSecBufferSetData(&(x509Value->crl), ctx->crl->pbCrlEncoded, ctx->crl->cbCrlEncoded);
                if (ret < 0) {
                    xmlSecInternalError("xmlSecBufferSetData", xmlSecKeyDataGetName(data));
                    return(-1);
                }
            }
            /* done */
            return(1);
        } else {
            ctx->doneCrls = 1;
        }
    }

    /* no more certs or crls */
    xmlSecAssert2(ctx->doneCrts != 0, -1);
    xmlSecAssert2(ctx->doneCrls != 0, -1);
    return(0);
}

static int
xmlSecMSCngKeyDataX509XmlWrite(xmlSecKeyDataId id, xmlSecKeyPtr key,
                               xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecMSCngKeyDataX509WriteContext context;
    xmlSecMSCngX509DataCtxPtr x509DataCtx;
    xmlSecKeyDataPtr data;
    int ret;

    xmlSecAssert2(id == xmlSecMSCngKeyDataX509Id, -1);
    xmlSecAssert2(key != NULL, -1);

    /* get x509 data */
    data = xmlSecKeyDataListGet(key, id);
    if (data == NULL) {
        /* no x509 data in the key */
        return(0);
    }
    x509DataCtx = xmlSecMSCngX509DataGetCtx(data);
    xmlSecAssert2(x509DataCtx != NULL, -1);

    /* setup context */
    ret = xmlSecMSCngKeyDataX509WriteContextInitialize(&context, x509DataCtx->hMemStore);
    if (ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataX509WriteContextInitialize", xmlSecKeyDataIdGetName(id));
        return(-1);
    }

    ret = xmlSecKeyDataX509XmlWrite(data, node, keyInfoCtx,
        xmlSecBase64GetDefaultLineSize(), 1, /* add line breaks */
        xmlSecMSCngKeyDataX509Write, &context);
    if (ret < 0) {
        xmlSecInternalError("xmlSecKeyDataX509XmlWrite", xmlSecKeyDataIdGetName(id));
        xmlSecMSCngKeyDataX509WriteContextFinalize(&context);
        return(-1);
    }

    /* success */
    xmlSecMSCngKeyDataX509WriteContextFinalize(&context);
    return(0);
}

static void
xmlSecMSCngX509CertDebugDump(PCCERT_CONTEXT cert, FILE* output) {
    xmlChar* subject = NULL;
    xmlChar* issuer = NULL;
    PCRYPT_INTEGER_BLOB sn;
    DWORD ii;

    xmlSecAssert(cert != NULL);
    xmlSecAssert(output != NULL);

    if(cert->pCertInfo == NULL) {
        return;
    }

    fprintf(output, "=== X509 Certificate\n");

    /* subject */
    subject = xmlSecMSCngX509NameWrite(&(cert->pCertInfo->Subject));
    if(subject == NULL) {
        xmlSecInternalError("xmlSecMSCngX509NameWrite(subject)", NULL);
        goto done;
    }
    fprintf(output, "==== Subject Name: %s\n", subject);

    /* issuer */
    issuer = xmlSecMSCngX509NameWrite(&(cert->pCertInfo->Issuer));
    if(issuer == NULL) {
        xmlSecInternalError("xmlSecMSCngX509NameWrite(issuer)", NULL);
        goto done;
    }
    fprintf(output, "==== Issuer Name: %s\n", issuer);

    /* serial number (CRYPT_INTEGER_BLOB is little-endian; print in big-endian X.509 order) */
    sn = &(cert->pCertInfo->SerialNumber);
    fprintf(output, "==== Serial Number: ");
    for(ii = sn->cbData; ii > 0; ii--) {
        if(ii != 1) {
            fprintf(output, "%02x:", sn->pbData[ii - 1]);
        } else {
            fprintf(output, "%02x", sn->pbData[ii - 1]);
        }
    }
    fprintf(output, "\n");

done:
    if(subject != NULL) xmlFree(subject);
    if(issuer != NULL) xmlFree(issuer);
}

static void
xmlSecMSCngX509CertDebugXmlDump(PCCERT_CONTEXT cert, FILE* output) {
    xmlChar* subject = NULL;
    xmlChar* issuer = NULL;
    PCRYPT_INTEGER_BLOB sn;
    DWORD ii;

    xmlSecAssert(cert != NULL);
    xmlSecAssert(output != NULL);

    if(cert->pCertInfo == NULL) {
        return;
    }

    /* subject */
    subject = xmlSecMSCngX509NameWrite(&(cert->pCertInfo->Subject));
    if(subject == NULL) {
        xmlSecInternalError("xmlSecMSCngX509NameWrite(subject)", NULL);
        goto done;
    }
    fprintf(output, "<SubjectName>");
    xmlSecPrintXmlString(output, subject);
    fprintf(output, "</SubjectName>\n");

    /* issuer */
    issuer = xmlSecMSCngX509NameWrite(&(cert->pCertInfo->Issuer));
    if(issuer == NULL) {
        xmlSecInternalError("xmlSecMSCngX509NameWrite(issuer)", NULL);
        goto done;
    }
    fprintf(output, "<IssuerName>");
    xmlSecPrintXmlString(output, issuer);
    fprintf(output, "</IssuerName>\n");

    /* serial number (CRYPT_INTEGER_BLOB is little-endian; print in big-endian X.509 order) */
    fprintf(output, "<SerialNumber>");
    sn = &(cert->pCertInfo->SerialNumber);
    for(ii = sn->cbData; ii > 0; ii--) {
        if(ii != 1) {
            fprintf(output, "%02x:", sn->pbData[ii - 1]);
        } else {
            fprintf(output, "%02x", sn->pbData[ii - 1]);
        }
    }
    fprintf(output, "</SerialNumber>\n");

done:
    if(subject != NULL) xmlFree(subject);
    if(issuer != NULL) xmlFree(issuer);
}

static void
xmlSecMSCngKeyDataX509DebugDump(xmlSecKeyDataPtr data, FILE* output) {
    xmlSecMSCngX509DataCtxPtr ctx;
    PCCERT_CONTEXT cert = NULL;

    xmlSecAssert(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataX509Id));
    xmlSecAssert(output != NULL);

    ctx = xmlSecMSCngX509DataGetCtx(data);
    xmlSecAssert(ctx != NULL);

    fprintf(output, "=== X509 Data:\n");
    /* CertEnumCertificatesInStore automatically frees the previous certificate context (see
     * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certenumcertificatesinstore) */
    while((cert = CertEnumCertificatesInStore(ctx->hMemStore, cert)) != NULL) {
        if((ctx->keyCert != NULL) && (cert->pCertInfo != NULL) && (ctx->keyCert->pCertInfo != NULL) &&
           (CertCompareCertificate(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                cert->pCertInfo, ctx->keyCert->pCertInfo) == TRUE)) {
            fprintf(output, "==== Key Certificate:\n");
        } else {
            fprintf(output, "==== Certificate:\n");
        }
        xmlSecMSCngX509CertDebugDump(cert, output);
    }
    /* we don't print out crls */
}

static void
xmlSecMSCngKeyDataX509DebugXmlDump(xmlSecKeyDataPtr data, FILE* output) {
    xmlSecMSCngX509DataCtxPtr ctx;
    PCCERT_CONTEXT cert = NULL;

    xmlSecAssert(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataX509Id));
    xmlSecAssert(output != NULL);

    ctx = xmlSecMSCngX509DataGetCtx(data);
    xmlSecAssert(ctx != NULL);

    fprintf(output, "<X509Data>\n");
    /* CertEnumCertificatesInStore automatically frees the previous certificate context (see
     * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certenumcertificatesinstore) */
    while((cert = CertEnumCertificatesInStore(ctx->hMemStore, cert)) != NULL) {
        if((ctx->keyCert != NULL) && (cert->pCertInfo != NULL) && (ctx->keyCert->pCertInfo != NULL) &&
           (CertCompareCertificate(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                cert->pCertInfo, ctx->keyCert->pCertInfo) == TRUE)) {
            fprintf(output, "<KeyCertificate>\n");
            xmlSecMSCngX509CertDebugXmlDump(cert, output);
            fprintf(output, "</KeyCertificate>\n");
        } else {
            fprintf(output, "<Certificate>\n");
            xmlSecMSCngX509CertDebugXmlDump(cert, output);
            fprintf(output, "</Certificate>\n");
        }
    }
    /* we don't print out crls */
    fprintf(output, "</X509Data>\n");
}

static xmlSecKeyDataKlass xmlSecMSCngKeyDataX509Klass = {
    sizeof(xmlSecKeyDataKlass),
    xmlSecMSCngX509DataSize,

    /* data */
    xmlSecNameX509Data,
    xmlSecKeyDataUsageReadFromFile | xmlSecKeyDataUsageKeyInfoNode | xmlSecKeyDataUsageRetrievalMethodNodeXml,
                                                /* xmlSecKeyDataUsage usage; */
    xmlSecHrefX509Data,                         /* const xmlChar* href; */
    xmlSecNodeX509Data,                         /* const xmlChar* dataNodeName; */
    xmlSecDSigNs,                               /* const xmlChar* dataNodeNs; */

    /* constructors/destructor */
    xmlSecMSCngKeyDataX509Initialize,           /* xmlSecKeyDataInitMethod initialize; */
    xmlSecMSCngKeyDataX509Duplicate,            /* xmlSecKeyDataDuplicateMethod duplicate; */
    xmlSecMSCngKeyDataX509Finalize,             /* xmlSecKeyDataFinalizeMethod finalize; */
    NULL,                                       /* xmlSecKeyDataGenerateMethod generate; */

    /* get info */
    NULL,                                       /* xmlSecKeyDataGetTypeMethod getType; */
    NULL,                                       /* xmlSecKeyDataGetSizeMethod getSize; */
    NULL,                                       /* DEPRECATED xmlSecKeyDataGetIdentifier getIdentifier; */

    /* read/write */
    xmlSecMSCngKeyDataX509XmlRead,              /* xmlSecKeyDataXmlReadMethod xmlRead; */
    xmlSecMSCngKeyDataX509XmlWrite,             /* xmlSecKeyDataXmlWriteMethod xmlWrite; */
    NULL,                                       /* xmlSecKeyDataBinReadMethod binRead; */
    NULL,                                       /* xmlSecKeyDataBinWriteMethod binWrite; */

    /* debug */
    xmlSecMSCngKeyDataX509DebugDump,            /* xmlSecKeyDataDebugDumpMethod debugDump; */
    xmlSecMSCngKeyDataX509DebugXmlDump,         /* xmlSecKeyDataDebugDumpMethod debugXmlDump; */

    /* reserved for the future */
    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief The MSCng X509 key data klass.
 * @return the X509 data klass.
 */
xmlSecKeyDataId
xmlSecMSCngKeyDataX509GetKlass(void) {
    return(&xmlSecMSCngKeyDataX509Klass);
}

/******************************************************************************
 *
 * Raw X509 Certificate processing
 *
 *
 *****************************************************************************/
static int
xmlSecMSCngKeyDataRawX509CertBinRead(xmlSecKeyDataId id, xmlSecKeyPtr key,
        const xmlSecByte* buf, xmlSecSize bufSize,
        xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecKeyDataPtr data;
    PCCERT_CONTEXT cert;
    int ret;

    xmlSecAssert2(id == xmlSecMSCngKeyDataRawX509CertId, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(bufSize > 0, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    cert = xmlSecMSCngX509CertDerRead(buf, bufSize);
    if(cert == NULL) {
        xmlSecInternalError("xmlSecMSCngX509CertDerRead", NULL);
        return(-1);
    }

    data = xmlSecKeyDataCreate(xmlSecMSCngKeyDataX509Id);
    if(data == NULL) {
        xmlSecInternalError("xmlSecKeyDataCreate(xmlSecMSCngKeyDataX509Id)", xmlSecKeyDataIdGetName(id));
        CertFreeCertificateContext(cert);
        return(-1);
    }

    ret = xmlSecMSCngKeyDataX509AdoptCert(data, cert);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataX509AdoptCert", xmlSecKeyDataIdGetName(id));
        CertFreeCertificateContext(cert);
        xmlSecKeyDataDestroy(data);
        return(-1);
    }
    cert = NULL; /* owned by data now */

    ret = xmlSecMSCngVerifyAndAdoptX509KeyData(key, data, keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngVerifyAndAdoptX509KeyData", xmlSecKeyDataIdGetName(id));
        xmlSecKeyDataDestroy(data);
        return(-1);
    } else if (ret != 1) {
        /* no errors but key was not found and data was not adopted */
        xmlSecKeyDataDestroy(data);
        return(0);
    }
    data = NULL; /* owned by key now */

    /* success */
    return(0);
}

static xmlSecKeyDataKlass xmlSecMSCngKeyDataRawX509CertKlass = {
    sizeof(xmlSecKeyDataKlass),
    sizeof(xmlSecKeyData),

    /* data */
    xmlSecNameRawX509Cert,
    xmlSecKeyDataUsageReadFromFile | xmlSecKeyDataUsageRetrievalMethodNodeBin,
                                                /* xmlSecKeyDataUsage usage; */
    xmlSecHrefRawX509Cert,                      /* const xmlChar* href; */
    NULL,                                       /* const xmlChar* dataNodeName; */
    xmlSecDSigNs,                               /* const xmlChar* dataNodeNs; */

    /* constructors/destructor */
    NULL,                                       /* xmlSecKeyDataInitMethod initialize; */
    NULL,                                       /* xmlSecKeyDataDuplicateMethod duplicate; */
    NULL,                                       /* xmlSecKeyDataFinalizeMethod finalize; */
    NULL,                                       /* xmlSecKeyDataGenerateMethod generate; */

    /* get info */
    NULL,                                       /* xmlSecKeyDataGetTypeMethod getType; */
    NULL,                                       /* xmlSecKeyDataGetSizeMethod getSize; */
    NULL,                                       /* DEPRECATED xmlSecKeyDataGetIdentifier getIdentifier; */

    /* read/write */
    NULL,                                       /* xmlSecKeyDataXmlReadMethod xmlRead; */
    NULL,                                       /* xmlSecKeyDataXmlWriteMethod xmlWrite; */
    xmlSecMSCngKeyDataRawX509CertBinRead,       /* xmlSecKeyDataBinReadMethod binRead; */
    NULL,                                       /* xmlSecKeyDataBinWriteMethod binWrite; */

    /* debug */
    NULL,                                       /* xmlSecKeyDataDebugDumpMethod debugDump; */
    NULL,                                       /* xmlSecKeyDataDebugDumpMethod debugXmlDump; */

    /* reserved for the future */
    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief The raw X509 certificates key data klass.
 * @return raw X509 certificates key data klass.
 */
xmlSecKeyDataId
xmlSecMSCngKeyDataRawX509CertGetKlass(void) {
    return(&xmlSecMSCngKeyDataRawX509CertKlass);
}

#else /* XMLSEC_NO_X509 */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* XMLSEC_NO_X509 */
