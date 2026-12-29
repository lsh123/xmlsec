/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2003 Cordys R&D BV, All rights reserved.
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_mscrypto_x509
 * @brief X509 certificates verification support functions for MSCrypto.
 */
#include "globals.h"

#ifndef XMLSEC_NO_X509

#include <string.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/private/keyinfo.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/private/bn.h>
#include <xmlsec/errors.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/private.h>
#include <xmlsec/private/keydata.h>

#include <xmlsec/mscrypto/crypto.h>
#include <xmlsec/mscrypto/x509.h>

#include "private.h"
#include "../cast_helpers.h"
#include "../x509_helpers.h"


/******************************************************************************
 *
 * Internal MSCRYPTO X509 store CTX
 *
 *****************************************************************************/
typedef struct _xmlSecMSCryptoX509StoreCtx    xmlSecMSCryptoX509StoreCtx,
                        *xmlSecMSCryptoX509StoreCtxPtr;
struct _xmlSecMSCryptoX509StoreCtx {
    HCERTSTORE trusted;
    HCERTSTORE untrusted;
    HCERTSTORE hTrustedMemStore;
    HCERTSTORE hUntrustedMemStore;
    int        dont_use_system_trusted_certs;
};

/******************************************************************************
 *
 * xmlSecMSCryptoKeyDataStoreX509Id:
 *
 *****************************************************************************/
XMLSEC_KEY_DATA_STORE_DECLARE(MSCryptoX509Store, xmlSecMSCryptoX509StoreCtx)
#define xmlSecMSCryptoX509StoreSize XMLSEC_KEY_DATA_STORE_SIZE(MSCryptoX509Store)

static int         xmlSecMSCryptoX509StoreInitialize    (xmlSecKeyDataStorePtr store);
static void        xmlSecMSCryptoX509StoreFinalize      (xmlSecKeyDataStorePtr store);
static int         xmlSecMSCryptoBuildCertChain         (PCCERT_CONTEXT cert,
                                                         LPFILETIME pfTime,
                                                         HCERTSTORE trustedStore,
                                                         HCERTSTORE untrustedStore,
                                                         HCERTSTORE certStore,
                                                         xmlSecKeyDataStorePtr store,
                                                         int checkRevocation);

static xmlSecKeyDataStoreKlass xmlSecMSCryptoX509StoreKlass = {
    sizeof(xmlSecKeyDataStoreKlass),
    xmlSecMSCryptoX509StoreSize,

    /* data */
    xmlSecNameX509Store,                    /* const xmlChar* name; */

    /* constructors/destructor */
    xmlSecMSCryptoX509StoreInitialize,      /* xmlSecKeyDataStoreInitializeMethod initialize; */
    xmlSecMSCryptoX509StoreFinalize,        /* xmlSecKeyDataStoreFinalizeMethod finalize; */

    /* reserved for the future */
    NULL,                    /* void* reserved0; */
    NULL,                    /* void* reserved1; */
};

static PCCERT_CONTEXT xmlSecMSCryptoX509FindCert(HCERTSTORE store,
                         const xmlChar *subjectName,
                         const xmlChar *issuerName, const xmlChar *issuerSerial,
                         const xmlSecByte* ski, xmlSecSize skiSize);

static int xmlSecMSCryptoX509StoreIsCrlIssuerCert(PCCERT_CONTEXT issuerCert);


/**
 * @brief The MSCrypto X509 certificates store klass.
 * @details The MSCrypto X509 certificates key data store klass.
 * @return pointer to MSCrypto X509 certificates key data store klass.
 */
xmlSecKeyDataStoreId
xmlSecMSCryptoX509StoreGetKlass(void) {
    return(&xmlSecMSCryptoX509StoreKlass);
}


/**
 * @brief Searches @p store for a certificate that matches given criteria.
 * @param store the pointer to the X509 key data store instance.
 * @param subjectName the desired certificate name.
 * @param issuerName the desired certificate issuer name.
 * @param issuerSerial the desired certificate issuer serial number.
 * @param ski the desired certificate SKI.
 * @param skiSize the desired certificate SKI size.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 *
 *
 * @return pointer to found certificate or NULL if certificate is not found
 * or an error occurs.
 */
PCCERT_CONTEXT
xmlSecMSCryptoX509StoreFindCert(
    xmlSecKeyDataStorePtr store,
    const xmlChar* subjectName,
    const xmlChar* issuerName,
    const xmlChar* issuerSerial,
    const xmlSecByte* ski, xmlSecSize skiSize,
    xmlSecKeyInfoCtxPtr keyInfoCtx XMLSEC_ATTRIBUTE_UNUSED
) {
    xmlSecMSCryptoX509StoreCtxPtr ctx;
    PCCERT_CONTEXT pCert = NULL;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecMSCryptoX509StoreId), NULL);
    XMLSEC_UNREFERENCED(keyInfoCtx);

    ctx = xmlSecMSCryptoX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, NULL);

    /* search untrusted certs store */
    if ((ctx->untrusted != NULL) && (pCert == NULL)) {
        pCert = xmlSecMSCryptoX509FindCert(ctx->untrusted, subjectName,
            issuerName, issuerSerial, ski, skiSize);
    }

    /* search trusted certs store */
    if ((ctx->trusted != NULL) && (pCert == NULL)) {
        pCert = xmlSecMSCryptoX509FindCert(ctx->trusted, subjectName,
            issuerName, issuerSerial, ski, skiSize);
    }

    return pCert;
}


static int
xmlSecMSCryptoUnixTimeToFileTime(time_t t, LPFILETIME pft) {
    /* Note that LONGLONG is a 64-bit value */
    LONGLONG ll;

    xmlSecAssert2(pft != NULL, -1);

    /* FILETIME counts 100-nanosecond intervals since 1601-01-01 in a 64-bit
     * value; reject time stamps that cannot be represented (before 1601-01-01
     * or above the signed 64-bit limit of the FILETIME conversion below)
     * instead of silently overflowing */
    if ((LONGLONG)t > 910692730085LL || (LONGLONG)t < -11644473600LL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_DATA, NULL,
            "time stamp out of FILETIME representable range");
        return(-1);
    }

    ll = t * 10000000LL + 116444736000000000LL;
    pft->dwLowDateTime  = (DWORD)ll;
    pft->dwHighDateTime = (DWORD)(ll >> 32);
    return(0);
}

/* Returns 1 if the certificate is time valid (NotBefore <= time <= NotAfter),
 * 0 if the certificate is not yet valid (NotBefore is in the future), and a
 * negative value if the certificate is expired (NotAfter is in the past).
 * A NULL time skips the check (skip-time-checks flag). */
static int
xmlSecMSCryptoVerifyCertTime(PCCERT_CONTEXT pCert, LPFILETIME pfTime) {
    xmlSecAssert2(pCert != NULL, -1);
    xmlSecAssert2(pCert->pCertInfo != NULL, -1);

    if (pfTime == NULL) {
        return(1);
    }

    if(1 == CompareFileTime(&(pCert->pCertInfo->NotBefore), pfTime)) {
        return(0);
    }
    if(-1 == CompareFileTime(&(pCert->pCertInfo->NotAfter), pfTime)) {
        return(-1);
    }

    return(1);
}

/* Returns TRUE if the CRL is time valid (thisUpdate <= time <= nextUpdate),
 * FALSE otherwise. A NULL time skips the check (skip-time-checks flag). */
static BOOL
xmlSecMSCryptoVerifyCrlTime(PCCRL_CONTEXT pCrl, LPFILETIME pfTime) {
    xmlSecAssert2(pCrl != NULL, FALSE);
    xmlSecAssert2(pCrl->pCrlInfo != NULL, FALSE);

    if (pfTime == NULL) {
        return(TRUE);
    }

    if (CompareFileTime(pfTime, &(pCrl->pCrlInfo->ThisUpdate)) < 0) {
        return(FALSE);
    }

    if ((pCrl->pCrlInfo->NextUpdate.dwLowDateTime != 0) ||
            (pCrl->pCrlInfo->NextUpdate.dwHighDateTime != 0)) {
        if (CompareFileTime(pfTime, &(pCrl->pCrlInfo->NextUpdate)) > 0) {
            return(FALSE);
        }
    }

    return(TRUE);
}

/* Returns 1 if the CRL signature verifies against a trusted issuer
 * certificate, 0 if it does not, or a negative value on error. An issuer
 * found in the trusted store must additionally be time valid when pfTime is
 * not NULL. Issuers found outside the trusted store must still chain to
 * trust, but that chain validation skips revocation to avoid recursively
 * consulting the CRL being verified. Candidate issuer certificates must also
 * be authorized to sign CRLs (xmlSecMSCryptoX509StoreIsCrlIssuerCert);
 * issuers that are not are skipped. */
static int
xmlSecMSCryptoVerifyCrlSignature(
    HCERTSTORE trustedStore,
    HCERTSTORE untrustedStore,
    HCERTSTORE certStore,
    PCCRL_CONTEXT pCrl,
    LPFILETIME pfTime
) {
    PCCERT_CONTEXT issuerCert = NULL;
    HCERTSTORE stores[2];
    int numStores = 0;
    int ii;

    xmlSecAssert2(trustedStore != NULL, -1);
    xmlSecAssert2(pCrl != NULL, -1);
    xmlSecAssert2(pCrl->pCrlInfo != NULL, -1);

    issuerCert = CertFindCertificateInStore(trustedStore,
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        0,
        CERT_FIND_SUBJECT_NAME,
        &(pCrl->pCrlInfo->Issuer),
        NULL);
    while (issuerCert != NULL) {
        int timeRet;
        int crlIssuerRet;

        /* the CRL issuer must be authorized to sign CRLs (RFC 5280 section
         * 6.3.3); otherwise an end-entity certificate whose subject matches
         * the CRL issuer name could sign an accepted CRL */
        crlIssuerRet = xmlSecMSCryptoX509StoreIsCrlIssuerCert(issuerCert);
        if(crlIssuerRet < 0) {
            xmlSecInternalError("xmlSecMSCryptoX509StoreIsCrlIssuerCert", NULL);
            CertFreeCertificateContext(issuerCert);
            return(-1);
        }

        if(crlIssuerRet == 1) {
            /* an issuer found in the trusted store must be time valid when a
             * verification time is in effect (matches the mscng backend); an
             * issuer that is not time valid is skipped and the next matching
             * certificate is tried */
            timeRet = xmlSecMSCryptoVerifyCertTime(issuerCert, pfTime);
            if(timeRet > 0) {
                if (CryptVerifyCertificateSignatureEx(
                    (HCRYPTPROV_LEGACY)NULL,
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    CRYPT_VERIFY_CERT_SIGN_SUBJECT_CRL, (void*)pCrl,
                    CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT, (void*)issuerCert,
                    0, NULL) == TRUE) {
                    CertFreeCertificateContext(issuerCert);
                    return(1);
                }
            }
        }

        /* try next matching cert; CertFindCertificateInStore frees issuerCert
         * (see https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certfindcertificateinstore) */
        issuerCert = CertFindCertificateInStore(trustedStore,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            CERT_FIND_SUBJECT_NAME,
            &(pCrl->pCrlInfo->Issuer),
            issuerCert);
    }

    if ((certStore != NULL) && (certStore != trustedStore)) {
        stores[numStores++] = certStore;
    }
    if ((untrustedStore != NULL) && (untrustedStore != trustedStore) && (untrustedStore != certStore)) {
        stores[numStores++] = untrustedStore;
    }

    for (ii = 0; ii < numStores; ++ii) {
        issuerCert = CertFindCertificateInStore(stores[ii],
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            CERT_FIND_SUBJECT_NAME,
            &(pCrl->pCrlInfo->Issuer),
            NULL);
        while (issuerCert != NULL) {
            int crlIssuerRet;

            /* the CRL issuer must be authorized to sign CRLs (RFC 5280 section
             * 6.3.3); BuildCertChain checks the CA-ness of the issuer links
             * below the start certificate but not the start certificate
             * itself, so an end-entity certificate whose subject matches the
             * CRL issuer name could otherwise sign an accepted CRL */
            crlIssuerRet = xmlSecMSCryptoX509StoreIsCrlIssuerCert(issuerCert);
            if(crlIssuerRet < 0) {
                xmlSecInternalError("xmlSecMSCryptoX509StoreIsCrlIssuerCert", NULL);
                CertFreeCertificateContext(issuerCert);
                return(-1);
            }

            if(crlIssuerRet == 1) {
                if (CryptVerifyCertificateSignatureEx(
                    (HCRYPTPROV_LEGACY)NULL,
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    CRYPT_VERIFY_CERT_SIGN_SUBJECT_CRL, (void*)pCrl,
                    CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT, (void*)issuerCert,
                    0, NULL) == TRUE) {
                    int ret;

                    ret = xmlSecMSCryptoBuildCertChain(
                        issuerCert, pfTime, trustedStore, untrustedStore, certStore,
                        NULL, 0); /* do not check for revocation when verifying CRL to avoid infinite recursion */
                    if(ret < 0) {
                        xmlSecInternalError("xmlSecMSCryptoBuildCertChain", NULL);
                        CertFreeCertificateContext(issuerCert);
                        return(-1);
                    }
                    if(ret == 1) {
                        CertFreeCertificateContext(issuerCert);
                        return(1);
                    }
                }
            }

            issuerCert = CertFindCertificateInStore(stores[ii],
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                CERT_FIND_SUBJECT_NAME,
                &(pCrl->pCrlInfo->Issuer),
                issuerCert);
        }
    }

    /* no matching issuer found, none of the matching issuers verified the CRL
     * signature, or the issuer certificate does not chain to a trusted root */
    return(0);
}

/* Returns 1 if the certificate is not listed in any time-valid, verified CRL,
 * 0 if the certificate is revoked (listed in a CRL), or a negative value on
 * an internal error (CRL signature verification failure or CRL search
 * failure). */
static int
xmlSecMSCryptoCheckRevocation(HCERTSTORE hStore, PCCERT_CONTEXT pCert,
    LPFILETIME pfTime, HCERTSTORE trustedStore, HCERTSTORE untrustedStore,
    HCERTSTORE certStore) {
    PCCRL_CONTEXT pCrl = NULL;
    PCRL_ENTRY pCrlEntry = NULL;
    BOOL ret;
    int sigRet;

    xmlSecAssert2(pCert != NULL, -1);
    xmlSecAssert2(hStore != NULL, -1);

    /* CertEnumCRLsInStore automatically frees the previous CRL context (see
     * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certenumcrlsinstore) */
    while((pCrl = CertEnumCRLsInStore(hStore, pCrl)) != NULL) {
        /* check CRL time validity (thisUpdate <= time <= nextUpdate); skip a
         * CRL that is not yet valid or has expired */
        if (!xmlSecMSCryptoVerifyCrlTime(pCrl, pfTime)) {
            continue;
        }

        /* verify the CRL signature against a trusted issuer; a CRL embedded in
         * the document is controlled by the document author, so an unverified
         * (forged) CRL must not be able to revoke a certificate */
        sigRet = xmlSecMSCryptoVerifyCrlSignature(trustedStore,
            untrustedStore, certStore, pCrl, pfTime);
        if (sigRet < 0) {
            xmlSecInternalError("xmlSecMSCryptoVerifyCrlSignature", NULL);
            CertFreeCRLContext(pCrl);
            return(-1);
        }
        if (sigRet == 0) {
            continue;
        }

        /* a CRL can only list certificates issued by its own issuer; a CRL
         * issued by a different CA must not affect this certificate */
        if (!CertCompareCertificateName(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                &(pCrl->pCrlInfo->Issuer),
                &(pCert->pCertInfo->Issuer))) {
            continue;
        }

        /* pCrlEntry will point to the entry for the certificate in the CRL if it exists; it doesn't need
         * to be freed manually (see https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certfindcertificateincrl) */
        ret = CertFindCertificateInCRL(pCert, pCrl, 0, NULL, &pCrlEntry);
        if (ret == FALSE) {
            /* Per MSDN, CertFindCertificateInCRL returns TRUE when the CRL was searched
             * (with pCrlEntry set to NULL if the cert is not listed) and FALSE only when
             * the search cannot be performed, so fail closed instead of skipping the
             * CRL. */
            xmlSecMSCryptoError("CertFindCertificateInCRL", NULL);
            CertFreeCRLContext(pCrl);
            return(-1);
        }
        if (pCrlEntry != NULL) {
            xmlSecOtherError(XMLSEC_ERRORS_R_CERT_VERIFY_FAILED, NULL, "CertFindCertificateInCRL: cert found in CRL list");
            CertFreeCRLContext(pCrl);
            return(0);
        }
        /* cert is not listed in this CRL, continue to the next CRL */
    }

    return(1);
}


/* Trust status bits caused only by certificate/CRL time validity checks. */
#define XMLSEC_MSCRYPTO_X509_CHAIN_TIME_ERROR_FLAGS \
    (CERT_TRUST_IS_NOT_TIME_VALID | CERT_TRUST_IS_NOT_TIME_NESTED | CERT_TRUST_CTL_IS_NOT_TIME_VALID)

/**
 * @brief Builds certificates chain using Windows API.
 * @param cert the certificate we check
 * @param pfTime pointer to FILETIME that we are interested in
 * @param store_untrusted untrusted certificates added via API
 * @param store_doc untrusted certificates/CRLs extracted from a document
 * @return TRUE on success or FALSE otherwise.
 */
static BOOL
xmlSecMSCryptoBuildChainUsingWinapi (PCCERT_CONTEXT cert, LPFILETIME pfTime,
                HCERTSTORE store_untrusted, HCERTSTORE store_doc)
{
    PCCERT_CHAIN_CONTEXT     pChainContext = NULL;
    CERT_CHAIN_PARA          chainPara;
    BOOL rc = FALSE;
    HCERTSTORE store_add = NULL;
    DWORD ignoredErrorStatus = 0;

    /* Initialize data structures. */
    memset(&chainPara, 0, sizeof(CERT_CHAIN_PARA));
    chainPara.cbSize = sizeof(CERT_CHAIN_PARA);

    /* Create additional store for CertGetCertificateChain() */
    store_add = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
    if (!store_add) {
        xmlSecMSCryptoError("CertOpenStore", NULL);
        goto end;
    }
    if (!CertAddStoreToCollection(store_add, store_doc, 0, 0)) {
        xmlSecMSCryptoError("CertAddStoreToCollection", NULL);
        goto end;
    }
    if (!CertAddStoreToCollection(store_add, store_untrusted, 0, 0)) {
        xmlSecMSCryptoError("CertAddStoreToCollection", NULL);
        goto end;
    }

    /* Build a chain using CertGetCertificateChain
     and the certificate retrieved.
     Note: the default chain engine (NULL engine) may retrieve missing
     intermediate certificates via AIA and CRLs/OCSP responses via CDP over
     the network, to URLs embedded in the supplied certificates; the retry
     below behaves the same. This is intentional and matches the mscng
     backend; use CERT_CHAIN_DISABLE_AIA / CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL
     or a restricted chain engine if offline verification is required. */
    if(!CertGetCertificateChain(NULL,  /* use the default chain engine */
                                cert,
                                pfTime,
                                store_add,
                                &chainPara,
                                CERT_CHAIN_REVOCATION_CHECK_CHAIN,
                                NULL,
                                &pChainContext)) {
        xmlSecMSCryptoError("CertGetCertificateChain", NULL);
        goto end;
    }
    /* retry excluding the root if the revocation status is unknown; the
     * unknown bit may be combined with other ignorable bits, so use a mask
     * rather than an exact equality to avoid skipping the retry */
    if ((pChainContext->TrustStatus.dwErrorStatus & CERT_TRUST_REVOCATION_STATUS_UNKNOWN) != 0) {
        CertFreeCertificateChain(pChainContext);
        pChainContext = NULL;
        if(!CertGetCertificateChain(NULL,   /* use the default chain engine */
                                    cert,
                                    pfTime,
                                    store_add,
                                    &chainPara,
                                    CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
                                    NULL,
                                    &pChainContext)) {
            xmlSecMSCryptoError("CertGetCertificateChain", NULL);
            goto end;
        }
    }

    if (pfTime == NULL) {
        /* the caller explicitly requested to skip certificate/CRL time checks;
         * CertGetCertificateChain() still evaluates the chain at the current
         * system time, so ignore only the time-related trust status bits */
        ignoredErrorStatus = XMLSEC_MSCRYPTO_X509_CHAIN_TIME_ERROR_FLAGS;
    }

    if ((pChainContext->TrustStatus.dwErrorStatus & (~ignoredErrorStatus)) == CERT_TRUST_NO_ERROR) {
        rc = TRUE;
    }

end:
    if (pChainContext) {
        CertFreeCertificateChain(pChainContext);
    }
    if (store_add) {
        if(!CertCloseStore(store_add, XMLSEC_CLOSE_STORE_FLAG)) {
            xmlSecMSCryptoError("CertCloseStore", NULL);
            /* the store cannot be closed; nothing else can be done here */
        }
    }
    return (rc);
}



/* Returns 1 if @p issuerCert is allowed to sign other certificates: the basic
 * constraints extension must have the cA flag set and, if the key usage extension
 * is present, it must include keyCertSign (RFC 5280, sections 4.2.1.3 and 4.2.1.9).
 * A version 1 certificate whose subject and issuer names match (version 1
 * certificates can't have extensions) is accepted as an issuer, as the other
 * backends do for old-style root certificates; the self-signature is not
 * verified, but this is safe because a certificate chain must still reach the
 * trusted store to be accepted.
 * Returns 0 if @p issuerCert can't sign certificates or a negative value if an error occurs. */
static int
xmlSecMSCryptoX509StoreIsCaCert(PCCERT_CONTEXT issuerCert) {
    PCERT_EXTENSION ext;
    CERT_BASIC_CONSTRAINTS2_INFO basicConstraints;
    DWORD basicConstraintsSize = sizeof(basicConstraints);
    BYTE keyUsage = 0;
    BOOL ret;

    xmlSecAssert2(issuerCert != NULL, -1);
    xmlSecAssert2(issuerCert->pCertInfo != NULL, -1);

    /* key usage (if present) must allow signing certificates */
    ext = CertFindExtension(szOID_KEY_USAGE, issuerCert->pCertInfo->cExtension,
        issuerCert->pCertInfo->rgExtension);
    if(ext != NULL) {
        ret = CertGetIntendedKeyUsage(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            issuerCert->pCertInfo, &keyUsage, sizeof(keyUsage));
        if((ret != TRUE) || ((keyUsage & CERT_KEY_CERT_SIGN_KEY_USAGE) == 0)) {
            xmlSecOtherError(XMLSEC_ERRORS_R_CERT_VERIFY_FAILED, NULL,
                "issuer certificate key usage does not allow signing certificates");
            return(0);
        }
    }

    /* basic constraints must be present and have the cA flag set */
    ext = CertFindExtension(szOID_BASIC_CONSTRAINTS2, issuerCert->pCertInfo->cExtension,
        issuerCert->pCertInfo->rgExtension);
    if(ext == NULL) {
        if((issuerCert->pCertInfo->dwVersion == CERT_V1) &&
           (CertCompareCertificateName(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                &(issuerCert->pCertInfo->Subject), &(issuerCert->pCertInfo->Issuer)) == TRUE)
        ) {
            return(1);
        }
        xmlSecOtherError(XMLSEC_ERRORS_R_CERT_VERIFY_FAILED, NULL,
            "issuer certificate has no basic constraints extension");
        return(0);
    }
    memset(&basicConstraints, 0, sizeof(basicConstraints));
    ret = CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        X509_BASIC_CONSTRAINTS2, ext->Value.pbData, ext->Value.cbData,
        0, NULL, &basicConstraints, &basicConstraintsSize);
    if(ret != TRUE) {
        /* a malformed extension in a certificate from the document is a verification
         * failure rather than an error */
        xmlSecMSCryptoError("CryptDecodeObjectEx(X509_BASIC_CONSTRAINTS2)", NULL);
        return(0);
    }
    if(basicConstraints.fCA != TRUE) {
        xmlSecOtherError(XMLSEC_ERRORS_R_CERT_VERIFY_FAILED, NULL,
            "issuer certificate is not a CA certificate");
        return(0);
    }

    /* success */
    return(1);
}

/* Returns 1 if @p issuerCert is allowed to sign CRLs: the basic constraints
 * extension must have the cA flag set and, if the key usage extension is
 * present, it must include cRLSign (RFC 5280, sections 4.2.1.3, 4.2.1.9 and
 * 6.3.3). A version 1 certificate whose subject and issuer names match
 * (version 1 certificates can't have extensions) is accepted as in
 * xmlSecMSCryptoX509StoreIsCaCert; the self-signature is not verified, but
 * this is safe because a certificate chain must still reach the trusted
 * store to be accepted.
 * Returns 0 if @p issuerCert can't sign CRLs or a negative value if an error occurs. */
static int
xmlSecMSCryptoX509StoreIsCrlIssuerCert(PCCERT_CONTEXT issuerCert) {
    PCERT_EXTENSION ext;
    CERT_BASIC_CONSTRAINTS2_INFO basicConstraints;
    DWORD basicConstraintsSize = sizeof(basicConstraints);
    BYTE keyUsage = 0;
    BOOL ret;

    xmlSecAssert2(issuerCert != NULL, -1);
    xmlSecAssert2(issuerCert->pCertInfo != NULL, -1);

    /* key usage (if present) must allow signing CRLs */
    ext = CertFindExtension(szOID_KEY_USAGE, issuerCert->pCertInfo->cExtension,
        issuerCert->pCertInfo->rgExtension);
    if(ext != NULL) {
        ret = CertGetIntendedKeyUsage(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            issuerCert->pCertInfo, &keyUsage, sizeof(keyUsage));
        if((ret != TRUE) || ((keyUsage & CERT_CRL_SIGN_KEY_USAGE) == 0)) {
            xmlSecOtherError(XMLSEC_ERRORS_R_CERT_VERIFY_FAILED, NULL,
                "CRL issuer certificate key usage does not allow signing CRLs");
            return(0);
        }
    }

    /* basic constraints must be present and have the cA flag set */
    ext = CertFindExtension(szOID_BASIC_CONSTRAINTS2, issuerCert->pCertInfo->cExtension,
        issuerCert->pCertInfo->rgExtension);
    if(ext == NULL) {
        if((issuerCert->pCertInfo->dwVersion == CERT_V1) &&
           (CertCompareCertificateName(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                &(issuerCert->pCertInfo->Subject), &(issuerCert->pCertInfo->Issuer)) == TRUE)
        ) {
            return(1);
        }
        xmlSecOtherError(XMLSEC_ERRORS_R_CERT_VERIFY_FAILED, NULL,
            "CRL issuer certificate has no basic constraints extension");
        return(0);
    }
    memset(&basicConstraints, 0, sizeof(basicConstraints));
    ret = CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        X509_BASIC_CONSTRAINTS2, ext->Value.pbData, ext->Value.cbData,
        0, NULL, &basicConstraints, &basicConstraintsSize);
    if(ret != TRUE) {
        /* a malformed extension in a certificate from the document is a verification
         * failure rather than an error */
        xmlSecMSCryptoError("CryptDecodeObjectEx(X509_BASIC_CONSTRAINTS2)", NULL);
        return(0);
    }
    if(basicConstraints.fCA != TRUE) {
        xmlSecOtherError(XMLSEC_ERRORS_R_CERT_VERIFY_FAILED, NULL,
            "CRL issuer certificate is not a CA certificate");
        return(0);
    }

    /* success */
    return(1);
}

/* Checks the basicConstraints pathLenConstraint of the issuer certificate @p issuerCert
 * against the number of intermediate CA certificates below it on the current chain
 * branch. @p intermediatesBelow is the depth of the certificate that @p issuerCert
 * issued: by the time this function is called, every certificate between the branch's
 * start certificate and that issuer (both excluded) has been validated as a CA
 * certificate (xmlSecMSCryptoX509StoreVerifySubject checks the cA flag and the
 * keyCertSign bit), so the count equals the depth. Note that self-issued
 * certificates (e.g. a CA re-key pair with the same subject name) are included
 * in the count, while RFC 5280 section 4.2.1.9 counts only non-self-issued
 * ones, so the enforcement is deliberately stricter than the RFC and fails
 * closed.
 * Returns 1 if the constraint is satisfied or absent, 0 if it is violated, or a negative
 * value if an error occurs. */
static int
xmlSecMSCryptoX509StoreVerifyPathLenConstraint(
    PCCERT_CONTEXT issuerCert,
    xmlSecSize intermediatesBelow
) {
    PCERT_EXTENSION ext;
    CERT_BASIC_CONSTRAINTS2_INFO basicConstraints;
    DWORD basicConstraintsSize = sizeof(basicConstraints);
    BOOL ret;

    xmlSecAssert2(issuerCert != NULL, -1);
    xmlSecAssert2(issuerCert->pCertInfo != NULL, -1);

    /* no basic constraints extension means no pathLenConstraint (the issuer has already
     * been validated as a CA certificate by xmlSecMSCryptoX509StoreIsCaCert) */
    ext = CertFindExtension(szOID_BASIC_CONSTRAINTS2, issuerCert->pCertInfo->cExtension,
        issuerCert->pCertInfo->rgExtension);
    if(ext == NULL) {
        return(1);
    }

    memset(&basicConstraints, 0, sizeof(basicConstraints));
    ret = CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        X509_BASIC_CONSTRAINTS2, ext->Value.pbData, ext->Value.cbData,
        0, NULL, &basicConstraints, &basicConstraintsSize);
    if(ret != TRUE) {
        xmlSecMSCryptoError("CryptDecodeObjectEx(X509_BASIC_CONSTRAINTS2)", NULL);
        return(-1);
    }

    if(basicConstraints.fPathLenConstraint &&
       (basicConstraints.dwPathLenConstraint < intermediatesBelow)) {
        xmlSecOtherError(XMLSEC_ERRORS_R_CERT_VERIFY_FAILED, NULL,
            "issuer certificate pathLenConstraint is exceeded");
        return(0);
    }

    /* success */
    return(1);
}

/* this function does NOT check for time validity (see xmlSecMSCryptoVerifyCertTime)
*  returns <0 if there is an error; 0 if verification failed and >0 if verification succeeded */
static int
xmlSecMSCryptoX509StoreVerifySubject(PCCERT_CONTEXT cert, PCCERT_CONTEXT issuerCert) {
    DWORD flags;
    BOOL ret;

    xmlSecAssert2(cert != NULL, -1);
    xmlSecAssert2(issuerCert != NULL, -1);

    flags = CERT_STORE_REVOCATION_FLAG | CERT_STORE_SIGNATURE_FLAG;
    ret = CertVerifySubjectCertificateContext(cert, issuerCert, &flags);
    if (!ret) {
        xmlSecMSCryptoError("CertVerifySubjectCertificateContext", NULL);
        return(-1);
    }

    /* parse returned flags: https://learn.microsoft.com/en-us/previous-versions/windows/embedded/ms883939(v=msdn.10) */
    if ((flags & CERT_STORE_SIGNATURE_FLAG) != 0) {
        xmlSecOtherError(XMLSEC_ERRORS_R_CERT_VERIFY_FAILED, NULL,
            "CertVerifySubjectCertificateContext: CERT_STORE_SIGNATURE_FLAG");
        return(0);
    }
    else if (((flags & CERT_STORE_REVOCATION_FLAG) != 0) && ((flags & CERT_STORE_NO_CRL_FLAG) == 0)) {
        /* If CERT_STORE_REVOCATION_FLAG is enabled and the issuer does not have a CRL in the store,
        then CERT_STORE_NO_CRL_FLAG is set in addition to CERT_STORE_REVOCATION_FLAG. */
        xmlSecOtherError(XMLSEC_ERRORS_R_CERT_VERIFY_FAILED, NULL,
            "CertVerifySubjectCertificateContext: CERT_STORE_REVOCATION_FLAG");
        return(0);
    }

    /* CertVerifySubjectCertificateContext() only checks the signature and the
     * revocation status: unless @p cert is verified against itself (a self-signed
     * trusted certificate), make sure @p issuerCert is allowed to issue certificates.
     * Otherwise, the holder of any end-entity certificate from a trusted CA can
     * issue a certificate for an arbitrary subject and get it accepted. */
    if((cert->cbCertEncoded != issuerCert->cbCertEncoded) ||
       (memcmp(cert->pbCertEncoded, issuerCert->pbCertEncoded, cert->cbCertEncoded) != 0)
    ) {
        int res;

        res = xmlSecMSCryptoX509StoreIsCaCert(issuerCert);
        if(res < 0) {
            xmlSecInternalError("xmlSecMSCryptoX509StoreIsCaCert", NULL);
            return(-1);
        } else if(res == 0) {
            return(0);
        }
    }

    /* success */
    return(1);
}

/**
 * @brief Searches the store for a certificate with the given subject name and
 * checks whether it signs @p cert.
 * @param store the certificate store
 * @param name the name of the subject to search for
 * @param cert the certificate
 * @param ppStoreCert if not NULL and a matching certificate is found, receives the
 * matched store certificate; the caller then owns it and must release it with
 * CertFreeCertificateContext(). If NULL, the matched certificate is released
 * internally. Only meaningful on a return value of 1.
 * @return 1 if a certificate with the subject name @p name is found and
 * successfully signs @p cert (xmlSecMSCryptoX509StoreVerifySubject), 0 if no
 * such certificate exists, or a negative value if an error occurs.
 */
static int
xmlSecMSCryptoX509StoreContainsCert(
    HCERTSTORE store,
    CERT_NAME_BLOB* name,
    PCCERT_CONTEXT cert,
    PCCERT_CONTEXT* ppStoreCert
) {
    PCCERT_CONTEXT storeCert = NULL;
    int ret;

    xmlSecAssert2(store != NULL, -1);
    xmlSecAssert2(name != NULL, -1);
    xmlSecAssert2(cert != NULL, -1);

    while (TRUE) {
        /* CertFindCertificateInStore automatically frees the previous certificate context (see
         * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certfindcertificateinstore) */
        storeCert = CertFindCertificateInStore(store,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            CERT_FIND_SUBJECT_NAME,
            name,
            storeCert);
        if (storeCert == NULL) {
            return (0);
        }

        ret = xmlSecMSCryptoX509StoreVerifySubject(cert, storeCert);
        if (ret < 0) {
            xmlSecInternalError("xmlSecMSCryptoX509StoreVerifySubject", NULL);
            CertFreeCertificateContext(storeCert);
            return(-1);
        } else if (ret == 0) {
            xmlSecOtherError(XMLSEC_ERRORS_R_CERT_VERIFY_FAILED, NULL,
                "xmlSecMSCryptoX509StoreVerifySubject");
            continue;
        }

        /* success */
        if(ppStoreCert != NULL) {
            (*ppStoreCert) = storeCert;
        } else {
            CertFreeCertificateContext(storeCert);
        }
        return(1);
    }
}

static PCCERT_CONTEXT
xmlSecMSCryptoX509StoreFindIssuer(HCERTSTORE store, PCCERT_CONTEXT cert) {
    PCCERT_CONTEXT issuerCert = NULL;
    int ret;

    xmlSecAssert2(store != NULL, NULL);
    xmlSecAssert2(cert != NULL, NULL);

    while (TRUE) {
        /* CertFindCertificateInStore automatically frees the previous certificate context (see
         * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certfindcertificateinstore) */
        issuerCert = CertFindCertificateInStore(store,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            CERT_FIND_SUBJECT_NAME,
            &(cert->pCertInfo->Issuer),
            issuerCert);
        if (issuerCert == NULL) {
            return(NULL);
        }

        ret = xmlSecMSCryptoX509StoreVerifySubject(cert, issuerCert);
        if (ret < 0) {
            xmlSecInternalError("xmlSecMSCryptoX509StoreVerifySubject", NULL);
            /* internal error, not a verification failure: stop scanning (align
             * with mscng); free the handle explicitly since no further
             * CertFindCertificateInStore call will auto-free it */
            CertFreeCertificateContext(issuerCert);
            return(NULL);
        } else if (ret == 0) {
            xmlSecOtherError(XMLSEC_ERRORS_R_CERT_VERIFY_FAILED, NULL, "xmlSecMSCryptoX509StoreVerifySubject");
            continue;
        }

        /* success */
        return(issuerCert);
    }
}

struct xmlSecMSCryptoBuildCertChainStep {
    PCCERT_CONTEXT cert;
    BOOL freeCert;
    xmlSecSize depth;
};
#define XMLSEC_MSCRYPTO_BUILD_CERT_CHAIN_STEP_SIZE 32
#define XMLSEC_MSCRYPTO_BUILD_CERT_CHAIN_MAX_DEPTH 100
#define XMLSEC_MSCRYPTO_X509_CERT_HASH_SIZE 20

/* Returns the SHA1 hash of @p pCert in @p pHash. Returns 0 on success, -1 on error. */
static int
xmlSecMSCryptoX509GetCertHash(PCCERT_CONTEXT pCert, BYTE* pHash, DWORD* hashSize) {
    BOOL ret;

    xmlSecAssert2(pCert != NULL, -1);
    xmlSecAssert2(pHash != NULL, -1);
    xmlSecAssert2(hashSize != NULL, -1);

    ret = CertGetCertificateContextProperty(pCert, CERT_HASH_PROP_ID, pHash, hashSize);
    if((ret == FALSE) || (*hashSize != (DWORD)XMLSEC_MSCRYPTO_X509_CERT_HASH_SIZE)) {
        xmlSecMSCryptoError("CertGetCertificateContextProperty(CERT_HASH_PROP_ID)", NULL);
        return(-1);
    }
    return(0);
}

/* Builds the certificate chain for @p theCert, searching for issuers in @p certStore
 * and @p untrustedStore until a certificate (or its issuer) is found in @p trustedStore.
 * Each certificate is checked for time validity and, when @p checkRevocation is
 * non-zero, also for revocation; the basicConstraints pathLenConstraint of the
 * certificates used as issuers is enforced as well (see
 * xmlSecMSCryptoX509StoreVerifyPathLenConstraint). Passing 0 for @p checkRevocation
 * skips the revocation checks; this is used for CRL issuer certificates to avoid
 * recursively consulting the CRL currently being verified. Note: the RFC 5280 name
 * constraints extension (section 4.2.1.10) is not enforced here, so a chain falling
 * outside a trusted CA's name constraints is accepted as long as it chains to
 * @p trustedStore. Returns 1 if @p theCert chains to @p trustedStore, 0 if no
 * trusted chain is found, or a negative value on error. */
static int
xmlSecMSCryptoBuildCertChain(
    PCCERT_CONTEXT theCert,
    LPFILETIME pfTime,
    HCERTSTORE trustedStore,
    HCERTSTORE untrustedStore,
    HCERTSTORE certStore,
    xmlSecKeyDataStorePtr store,
    int checkRevocation
) {
    struct xmlSecMSCryptoBuildCertChainStep * queue = NULL;
    xmlSecSize queueSize = 0, queueMaxSize = 0;
    BYTE seenHashes[XMLSEC_MSCRYPTO_BUILD_CERT_CHAIN_MAX_DEPTH][XMLSEC_MSCRYPTO_X509_CERT_HASH_SIZE];
    xmlSecSize seenSize = 0;
    BYTE hash[XMLSEC_MSCRYPTO_X509_CERT_HASH_SIZE];
    DWORD hashSize;
    PCCERT_CONTEXT currentCert = NULL;
    BOOL freeCurrentCert = FALSE;
    const xmlChar* storeName = (store != NULL) ? xmlSecKeyDataStoreGetName(store) : NULL;
    int res = -1;
    int ret;

    xmlSecAssert2(theCert != NULL, -1);
    xmlSecAssert2(trustedStore != NULL, -1);
    xmlSecAssert2(untrustedStore != NULL, -1);
    xmlSecAssert2(certStore != NULL, -1);
    xmlSecAssert2((checkRevocation == 0) || (store != NULL), -1);

    /* setup queue */
    queue = (struct xmlSecMSCryptoBuildCertChainStep*)xmlMalloc(
        sizeof(struct xmlSecMSCryptoBuildCertChainStep) * XMLSEC_MSCRYPTO_BUILD_CERT_CHAIN_STEP_SIZE);
    if(queue == NULL) {
        xmlSecMallocError(
            sizeof(struct xmlSecMSCryptoBuildCertChainStep) * XMLSEC_MSCRYPTO_BUILD_CERT_CHAIN_STEP_SIZE, NULL);
        return(-1);
    }
    queueMaxSize = XMLSEC_MSCRYPTO_BUILD_CERT_CHAIN_STEP_SIZE;

    queue[0].cert = theCert;
    queue[0].freeCert = FALSE;
    queue[0].depth = 0;
    queueSize = 1;

    while(queueSize > 0) {
        PCCERT_CONTEXT issuerCert = NULL;
        xmlSecSize ii;
        xmlSecSize depth;
        BOOL alreadySeen = FALSE;

        currentCert = queue[queueSize - 1].cert;
        freeCurrentCert = queue[queueSize - 1].freeCert;
        depth = queue[queueSize - 1].depth;
        --queueSize;

        /* limit the number of distinct certificates processed to avoid
         * excessive work on crafted inputs */
        if(seenSize >= XMLSEC_MSCRYPTO_BUILD_CERT_CHAIN_MAX_DEPTH) {
            xmlSecOtherError(XMLSEC_ERRORS_R_CERT_VERIFY_FAILED, storeName,
                "too many distinct certificates in the verification chain");
            res = 0;
            goto done;
        }

        /* cycle detection: make sure we have not seen this certificate before */
        hashSize = sizeof(hash);
        ret = xmlSecMSCryptoX509GetCertHash(currentCert, hash, &hashSize);
        if((ret < 0) || (hashSize != XMLSEC_MSCRYPTO_X509_CERT_HASH_SIZE)) {
            xmlSecInternalError("xmlSecMSCryptoX509GetCertHash", NULL);
            goto done;
        }
        for(ii = 0; ii < seenSize; ++ii) {
            if(memcmp(&seenHashes[ii], hash, XMLSEC_MSCRYPTO_X509_CERT_HASH_SIZE) == 0) {
                alreadySeen = TRUE;
                break;
            }
        }
        if(alreadySeen) {
            /* The same certificate can be reached through multiple stores/branches;
             * we only need to process each cert once. */
            if(freeCurrentCert == TRUE) {
                CertFreeCertificateContext(currentCert);
            }
            currentCert = NULL;
            freeCurrentCert = FALSE;
            continue;
        }

        /* remember this certificate */
        memcpy(&seenHashes[seenSize], hash, XMLSEC_MSCRYPTO_X509_CERT_HASH_SIZE);
        ++seenSize;

        /* check certificate validity and revocation; an expired/revoked cert
         * cannot be part of a valid chain, so skip this branch (and its issuer)
         * and continue searching the other branches in the queue. */
        ret = xmlSecMSCryptoVerifyCertTime(currentCert, pfTime);
        if(ret <= 0) {
            if(ret == 0) {
                xmlSecOtherError(XMLSEC_ERRORS_R_CERT_NOT_YET_VALID,
                    storeName,
                    "certificate not yet valid");
            } else {
                xmlSecOtherError(XMLSEC_ERRORS_R_CERT_HAS_EXPIRED,
                    storeName,
                    "certificate expired");
            }
            if(freeCurrentCert == TRUE) {
                CertFreeCertificateContext(currentCert);
            }
            currentCert = NULL;
            freeCurrentCert = FALSE;
            continue;
        }

        if(checkRevocation != 0) {
            ret = xmlSecMSCryptoCheckRevocation(certStore, currentCert, pfTime,
                    trustedStore, untrustedStore, certStore);
            if(ret < 0) {
                /* an internal error (e.g. CRL search or verification
                 * failure): abort the whole chain build (the mscng sibling
                 * does the same) instead of skipping this branch, so the
                 * error is not masked by another branch that verifies
                 * successfully */
                xmlSecInternalError("xmlSecMSCryptoCheckRevocation", storeName);
                goto done;
            } else if(ret == 0) {
                xmlSecOtherError(XMLSEC_ERRORS_R_CRL_VERIFY_FAILED,
                    storeName,
                    "certificate revoked");
                if(freeCurrentCert == TRUE) {
                    CertFreeCertificateContext(currentCert);
                }
                currentCert = NULL;
                freeCurrentCert = FALSE;
                continue;
            }
        }

        /* Trust decision: members of the trusted store are taken exactly as the
         * user declared them. A root matched by Subject/Issuer below is accepted
         * without time-window checking it against pfTime, unlike the queue-popped
         * chain certs checked by xmlSecMSCryptoVerifyCertTime above. This is
         * intentional and matches the mscng backend: a user-declared trust anchor
         * is trusted regardless of its validity window, so an expired root or
         * intermediate deliberately added to the trusted store still anchors
         * chains (the WinAPI chain-engine path time-checks every element
         * instead). Note this deviates from a strict RFC 5280 section 4.1.2.5
         * reading but matches common trust-anchor semantics. */
        /* does trustedStore contain cert directly? */
        ret = xmlSecMSCryptoX509StoreContainsCert(trustedStore, &(currentCert->pCertInfo->Subject), currentCert, &issuerCert);
        if (ret < 0) {
            xmlSecInternalError("xmlSecMSCryptoX509StoreContainsCert", NULL);
            goto done;
        } else if (ret == 1) {
            /* Enforce the basicConstraints pathLenConstraint of the matched
             * trusted certificate against the number of intermediate CA
             * certificates below it on this branch. If the matched certificate
             * is currentCert itself, @p depth includes currentCert and must be
             * decremented so that the certificate is not counted below itself.
             * The lookup is by subject name, so the matched certificate may
             * instead be a different trusted certificate with the same subject
             * that issued currentCert (e.g. a CA key-rollover renewal); in that
             * case, @p depth already describes the CAs below the trust anchor */
            if((issuerCert->cbCertEncoded == currentCert->cbCertEncoded) &&
               (memcmp(issuerCert->pbCertEncoded, currentCert->pbCertEncoded, currentCert->cbCertEncoded) == 0)) {
                ret = xmlSecMSCryptoX509StoreVerifyPathLenConstraint(issuerCert,
                    (depth > 0) ? depth - 1 : 0);
            } else {
                ret = xmlSecMSCryptoX509StoreVerifyPathLenConstraint(issuerCert, depth);
            }
            CertFreeCertificateContext(issuerCert);
            issuerCert = NULL;
            if(ret < 0) {
                xmlSecInternalError("xmlSecMSCryptoX509StoreVerifyPathLenConstraint", NULL);
                goto done;
            }
            if(ret == 1) {
                /* success */
                res = 1;
                goto done;
            }
            /* pathLenConstraint violated: this trusted certificate cannot anchor a
             * chain of this length; report no trust and keep searching for one */
        }

        /* does trustedStore contain the issuer cert? */
        ret = xmlSecMSCryptoX509StoreContainsCert(trustedStore, &(currentCert->pCertInfo->Issuer), currentCert, &issuerCert);
        if (ret < 0) {
            xmlSecInternalError("xmlSecMSCryptoX509StoreContainsCert", NULL);
            goto done;
        } else if (ret == 1) {
            /* Enforce the basicConstraints pathLenConstraint of the trusted issuer
             * against the number of intermediate CA certificates below it on this
             * branch (equal to depth) */
            ret = xmlSecMSCryptoX509StoreVerifyPathLenConstraint(issuerCert, depth);
            CertFreeCertificateContext(issuerCert);
            issuerCert = NULL;
            if(ret < 0) {
                xmlSecInternalError("xmlSecMSCryptoX509StoreVerifyPathLenConstraint", NULL);
                goto done;
            }
            if(ret == 1) {
                /* success */
                res = 1;
                goto done;
            }
            /* pathLenConstraint violated: this trusted issuer cannot anchor a
             * chain of this length; report no trust so that the search continues
             * in the document stores */
        }

        /* is cert self-signed? no further chain building in that case */
        if (CertCompareCertificateName(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            &(currentCert->pCertInfo->Subject),
            &(currentCert->pCertInfo->Issuer)) == FALSE
        ) {
            /* we need space for at most 2 certificates */
            if(queueSize + 2 > queueMaxSize) {
                struct xmlSecMSCryptoBuildCertChainStep * newQueue;
                xmlSecSize newQueueMaxSize = queueMaxSize + XMLSEC_MSCRYPTO_BUILD_CERT_CHAIN_STEP_SIZE;

                newQueue = (struct xmlSecMSCryptoBuildCertChainStep*)xmlRealloc(queue,
                    sizeof(struct xmlSecMSCryptoBuildCertChainStep) * newQueueMaxSize);
                if(newQueue == NULL) {
                    xmlSecMallocError(
                        sizeof(struct xmlSecMSCryptoBuildCertChainStep) * newQueueMaxSize, NULL);
                    goto done;
                }
                queue = newQueue;
                queueMaxSize = newQueueMaxSize;
            }

            /* try the untrusted certs in the chain */
            issuerCert = xmlSecMSCryptoX509StoreFindIssuer(certStore, currentCert);
            if(issuerCert != NULL) {
                /* enforce the issuer's basicConstraints pathLenConstraint: the number of
                 * intermediate CA certificates below it on this branch is equal to the
                 * depth of the certificate it issued */
                ret = xmlSecMSCryptoX509StoreVerifyPathLenConstraint(issuerCert, depth);
                if(ret < 0) {
                    CertFreeCertificateContext(issuerCert);
                    xmlSecInternalError("xmlSecMSCryptoX509StoreVerifyPathLenConstraint", NULL);
                    goto done;
                }
                if(ret == 1) {
                    if (queueSize >= queueMaxSize) {
                        /* queue growth above should guarantee space; treat as internal
                         * error routed through the done: cleanup so nothing leaks */
                        xmlSecInternalError("xmlSecMSCryptoX509StoreFindIssuer queue capacity invariant violated", NULL);
                        CertFreeCertificateContext(issuerCert);
                        goto done;
                    }
                    queue[queueSize].cert = issuerCert;
                    queue[queueSize].freeCert = TRUE;
                    queue[queueSize].depth = depth + 1;
                    ++queueSize;
                } else {
                    /* pathLenConstraint violated on this branch; skip this issuer and
                     * try the other store below */
                    CertFreeCertificateContext(issuerCert);
                }
            }

            /* try the untrusted certs in the store */
            issuerCert = xmlSecMSCryptoX509StoreFindIssuer(untrustedStore, currentCert);
            if(issuerCert != NULL) {
                /* see the pathLenConstraint check for the certStore issuer above */
                ret = xmlSecMSCryptoX509StoreVerifyPathLenConstraint(issuerCert, depth);
                if(ret < 0) {
                    CertFreeCertificateContext(issuerCert);
                    xmlSecInternalError("xmlSecMSCryptoX509StoreVerifyPathLenConstraint", NULL);
                    goto done;
                }
                if(ret == 1) {
                    if (queueSize >= queueMaxSize) {
                        xmlSecInternalError("xmlSecMSCryptoX509StoreFindIssuer queue capacity invariant violated", NULL);
                        CertFreeCertificateContext(issuerCert);
                        goto done;
                    }
                    queue[queueSize].cert = issuerCert;
                    queue[queueSize].freeCert = TRUE;
                    queue[queueSize].depth = depth + 1;
                    ++queueSize;
                } else {
                    /* pathLenConstraint violated on this branch; skip this issuer and
                     * try the other store below */
                    CertFreeCertificateContext(issuerCert);
                }
            }
        }

        if(freeCurrentCert == TRUE) {
            CertFreeCertificateContext(currentCert);
        }
        currentCert = NULL;
        freeCurrentCert = FALSE;
    }

    /*  not verified */
    res = 0;

done:
    if((currentCert != NULL) && (freeCurrentCert == TRUE)) {
        CertFreeCertificateContext(currentCert);
    }
    if(queue != NULL) {
        xmlSecSize ii;
        for(ii = 0; ii < queueSize; ++ii) {
            if((queue[ii].cert != NULL) && (queue[ii].freeCert == TRUE)) {
                CertFreeCertificateContext(queue[ii].cert);
            }
        }
        xmlFree(queue);
    }
    return(res);
}

/**
 * @brief Builds certificates chain manually.
 * @param theCert the certificate we check
 * @param pfTime pointer to FILETIME that we are interested in
 * @param store_trusted trusted certificates added via API
 * @param store_untrusted untrusted certificates added via API
 * @param certs untrusted certificates/CRLs extracted from a document
 * @param store the pointer to the X509 key data store instance (passed to error functions)
 * @return TRUE on success or FALSE otherwise.
 */
static BOOL
xmlSecMSCryptoBuildCertChainManually (PCCERT_CONTEXT theCert, LPFILETIME pfTime,
        HCERTSTORE store_trusted, HCERTSTORE store_untrusted, HCERTSTORE certs,
        xmlSecKeyDataStorePtr store) {
    int ret;

    ret = xmlSecMSCryptoBuildCertChain(theCert, pfTime,
        store_trusted, store_untrusted, certs, store, 1); /* check for revocation when building the certificate chain */
    if(ret < 0) {
        return(FALSE);
    }
    return((ret == 1) ? TRUE : FALSE);
}

static BOOL
xmlSecMSCryptoX509StoreConstructCertsChain(xmlSecKeyDataStorePtr store, PCCERT_CONTEXT cert, HCERTSTORE certs,
                              xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecMSCryptoX509StoreCtxPtr ctx;
    PCCERT_CONTEXT tempCert = NULL;
    FILETIME fTime;
    FILETIME* pfTime;
    BOOL res = FALSE;
    int ret;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecMSCryptoX509StoreId), FALSE);
    xmlSecAssert2(cert != NULL, FALSE);
    xmlSecAssert2(cert->pCertInfo != NULL, FALSE);
    xmlSecAssert2(certs != NULL, FALSE);
    xmlSecAssert2(keyInfoCtx != NULL, FALSE);

    ctx = xmlSecMSCryptoX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, FALSE);
    xmlSecAssert2(ctx->trusted != NULL, FALSE);
    xmlSecAssert2(ctx->untrusted != NULL, FALSE);



    /* honor the skip-time-checks flag: pass NULL so the chain builders skip
     * the certificate notBefore/notAfter checks */
    if ((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_SKIP_TIME_CHECKS) == 0) {
        /* get time and convert to FILETIME*/
        if(keyInfoCtx->certsVerificationTime > 0) {
            ret = xmlSecMSCryptoUnixTimeToFileTime(keyInfoCtx->certsVerificationTime, &fTime);
            if(ret < 0) {
                xmlSecInternalError("xmlSecMSCryptoUnixTimeToFileTime", NULL);
                return(FALSE);
            }
        } else {
            /* Defaults to current time. GetSystemTimeAsFileTime effectively never
            * fails, so its return value is not checked.
            * https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemtimeasfiletime */
            GetSystemTimeAsFileTime(&fTime);
        }
        pfTime = &fTime;
    } else {
        pfTime = NULL;
    }

    /* try the certificates in the keys manager */
    if(!res) {
        /* CertEnumCertificatesInStore automatically frees the previous certificate context (see
         * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certenumcertificatesinstore) */
        tempCert = CertEnumCertificatesInStore(ctx->trusted, NULL);
        if(tempCert) {
            CertFreeCertificateContext(tempCert);
            res = xmlSecMSCryptoBuildCertChainManually(cert, pfTime, ctx->trusted, ctx->untrusted, certs, store);
        }
    }

    /* try the certificates in the system */
    if(!res && !ctx->dont_use_system_trusted_certs) {
        res = xmlSecMSCryptoBuildChainUsingWinapi(cert, pfTime, ctx->untrusted, certs);
    }

    /* done */
    return res;
}

/**
 * @brief Checks whether @p cert is the issuer of any other certificate in @p certs.
 * @details A certificate in @p certs is considered to be issued by @p cert when its
 * issuer name matches @p cert's subject name and @p cert actually signed it.
 * Self-signed certificates (subject name equal to issuer name) are ignored, and the
 * issuer name match alone is not trusted because it can be forged, so the signature
 * is verified.
 * @param certs the store of certificates to search.
 * @param cert the certificate to check.
 * @return 1 if @p cert is the issuer of another (non-self-signed) certificate in
 * @p certs, 0 otherwise.
 */
static BOOL
xmlSecMSCryptoCertIsIssuerOfAnyOtherCert(HCERTSTORE certs, PCCERT_CONTEXT cert) {
    PCCERT_CONTEXT tmpCert = NULL;

    xmlSecAssert2(certs != NULL, FALSE);
    xmlSecAssert2(cert != NULL, FALSE);
    xmlSecAssert2(cert->pCertInfo != NULL, FALSE);

    /* CertFindCertificateInStore automatically frees the previous certificate context (see
     * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certfindcertificateinstore) */
    while((tmpCert = CertFindCertificateInStore(certs,
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    0,
                    CERT_FIND_ISSUER_NAME,
                    &(cert->pCertInfo->Subject),
                    tmpCert)) != NULL)
    {
        /* skip self-signed certs: a cert is its own issuer */
        if(CertCompareCertificateName(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    &(tmpCert->pCertInfo->Subject),
                    &(tmpCert->pCertInfo->Issuer)) == TRUE
        ) {
            continue;
        }

        /* make sure tmpCert is actually signed by cert; the issuer name
         * match alone can be forged and would skip a legitimate key cert */
        if(CryptVerifyCertificateSignatureEx(
                    (HCRYPTPROV_LEGACY)NULL,
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT, (void*)tmpCert,
                    CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT, (void*)cert,
                    0, NULL) != TRUE)
        {
            continue;
        }

        /* found the non-self signed cert tmpCert that is actually signed by cert */
        CertFreeCertificateContext(tmpCert);
        return(TRUE);
    }

    /* tmpCert is NULL here, meaning no other certificate was found that is issued by cert */
    return(FALSE);
}

/**
 * @brief Verifies @p certs list.
 * @param store the pointer to the X509 key data store instance.
 * @param certs the untrusted certificates stack.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return pointer to the first verified certificate from @p certs; when
 * XMLSEC_KEYINFO_FLAGS_X509DATA_DONT_VERIFY_CERTS is set in @p keyInfoCtx,
 * certificate verification is skipped and the first eligible certificate (one
 * that is not the issuer of any other certificate in @p certs) is returned
 * unverified.
 */
PCCERT_CONTEXT
xmlSecMSCryptoX509StoreVerify(xmlSecKeyDataStorePtr store, HCERTSTORE certs,
                  xmlSecKeyInfoCtxPtr keyInfoCtx) {
    PCCERT_CONTEXT cert = NULL;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecMSCryptoX509StoreId), NULL);
    xmlSecAssert2(certs != NULL, NULL);
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    /* CertEnumCertificatesInStore automatically frees the previous certificate context (see
     * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certenumcertificatesinstore) */
    while((cert = CertEnumCertificatesInStore(certs, cert)) != NULL){
        if (cert->pCertInfo == NULL) {
            /* malformed store context: skip it; the next CertEnumCertificatesInStore
             * call frees this handle (and the final one is freed by the loop exit) */
            continue;
        }

        /* skip the cert if it is the issuer of any other cert in the list; a
         * self-signed cert is not considered to be issued by itself */
        if(xmlSecMSCryptoCertIsIssuerOfAnyOtherCert(certs, cert)) {
            continue;
        }

        if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_DONT_VERIFY_CERTS) != 0) {
            /* skip cert verification */
            return(cert);
        }
        if(xmlSecMSCryptoX509StoreConstructCertsChain(store, cert, certs, keyInfoCtx)) {
            /* successfully constructed and verified the certificate chain */
            return(cert);
        }
    }

    return (NULL);
}

/**
 * @brief Adds trusted or untrusted certificate to the store.
 * @details Adds trusted (root) or untrusted certificate to the store.
 * @param store the pointer to the X509 key data store instance.
 * @param pCert the pointer to PCCERT_CONTEXT X509 certificate.
 * @param type the certificate type (trusted/untrusted).
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecMSCryptoX509StoreAdoptCert(xmlSecKeyDataStorePtr store, PCCERT_CONTEXT pCert, xmlSecKeyDataType type) {
    xmlSecMSCryptoX509StoreCtxPtr ctx;
    HCERTSTORE certStore;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecMSCryptoX509StoreId), -1);
    xmlSecAssert2(pCert != NULL, -1);

    ctx = xmlSecMSCryptoX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->trusted != NULL, -1);
    xmlSecAssert2(ctx->untrusted != NULL, -1);

    if(type == xmlSecKeyDataTypeTrusted) {
        certStore = ctx->trusted;
    } else if(type == xmlSecKeyDataTypeNone) {
        certStore = ctx->untrusted;
    } else {
        xmlSecUnsupportedEnumValueError("key data type", type, xmlSecKeyDataStoreGetName(store));
        return(-1);
    }

    /* CertAddCertificateContextToStore copies the certificate into the store,
     * so the input context can be freed after a successful add. */
    xmlSecAssert2(certStore != NULL, -1);
    if (!CertAddCertificateContextToStore(certStore, pCert, CERT_STORE_ADD_USE_EXISTING, NULL)) {
        xmlSecMSCryptoError("CertAddCertificateContextToStore", xmlSecKeyDataStoreGetName(store));
        return(-1);
    }

    /* caller expects data to own the cert on success. */
    CertFreeCertificateContext(pCert);
    return(0);
}


/**
 * @brief Adds @p keyStore to the list of key stores.
 * @param store the pointer to the X509 key data store instance.
 * @param keyStore the pointer to keys store.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecMSCryptoX509StoreAdoptKeyStore (xmlSecKeyDataStorePtr store, HCERTSTORE keyStore) {
    xmlSecMSCryptoX509StoreCtxPtr ctx;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecMSCryptoX509StoreId), -1);
    xmlSecAssert2( keyStore != NULL, -1);

    ctx = xmlSecMSCryptoX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->trusted != NULL, -1);

    /* 4th arg is dwPriority (not dwReserved); the non-zero value is intentional.
     * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certaddstoretocollection */
    if(!CertAddStoreToCollection ( ctx->trusted , keyStore , CERT_PHYSICAL_STORE_ADD_ENABLE_FLAG , 2)) {
        xmlSecMSCryptoError("CertAddStoreToCollection",
                            xmlSecKeyDataStoreGetName(store));
        return(-1);
    }

    return(0);
}

/**
 * @brief Adds @p trustedStore to the trusted certs list.
 * @details Adds @p trustedStore to the list of trusted certs stores.
 * Revocation checking is best-effort: the manual chain builder only
 * consults CRLs embedded in the document, and the WinAPI chain-engine path
 * (which performs CDP-based revocation checking) runs only when the manual
 * path fails. A chain anchored in a trusted store with no document CRLs
 * therefore undergoes no revocation check. (The mscng backend differs here:
 * its manual builder consults CRLs loaded via xmlSecMSCngAppKeysMngrCrlLoad*
 * into a separate memory store rather than document CRLs, and runtime CRL
 * loading is unimplemented in mscrypto.)
 * @param store the pointer to the X509 key data store instance.
 * @param trustedStore the pointer to certs store.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecMSCryptoX509StoreAdoptTrustedStore (xmlSecKeyDataStorePtr store, HCERTSTORE trustedStore) {
    xmlSecMSCryptoX509StoreCtxPtr ctx;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecMSCryptoX509StoreId), -1);
    xmlSecAssert2( trustedStore != NULL, -1);

    ctx = xmlSecMSCryptoX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->trusted != NULL, -1);

    /* 4th arg is dwPriority (not dwReserved); the non-zero value is intentional.
     * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certaddstoretocollection */
    if( !CertAddStoreToCollection ( ctx->trusted , trustedStore , CERT_PHYSICAL_STORE_ADD_ENABLE_FLAG , 3 ) ) {
        xmlSecMSCryptoError("CertAddStoreToCollection",
                            xmlSecKeyDataStoreGetName(store));
        return(-1);
    }

    return(0);
}

/**
 * @brief Adds @p untrustedStore to the untrusted certs list.
 * @details Adds @p untrustedStore to the list of untrusted certs stores.
 * @param store the pointer to the X509 key data store instance.
 * @param untrustedStore the pointer to certs store.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecMSCryptoX509StoreAdoptUntrustedStore (xmlSecKeyDataStorePtr store, HCERTSTORE untrustedStore) {
    xmlSecMSCryptoX509StoreCtxPtr ctx;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecMSCryptoX509StoreId), -1);
    xmlSecAssert2( untrustedStore != NULL, -1);

    ctx = xmlSecMSCryptoX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->untrusted != NULL, -1);

    /* 4th arg is dwPriority (not dwReserved); the non-zero value is intentional.
     * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certaddstoretocollection */
    if( !CertAddStoreToCollection ( ctx->untrusted , untrustedStore , CERT_PHYSICAL_STORE_ADD_ENABLE_FLAG , 2 ) ) {
        xmlSecMSCryptoError("CertAddStoreToCollection",
                            xmlSecKeyDataStoreGetName(store));
        return(-1);
    }

    return(0);
}

/**
 * @brief Enables/disables the system trusted certs.
 * @details When the manual chain build fails and system trusted certs are
 * enabled, the WinAPI chain engine builds the chain: it performs CDP-based
 * revocation checking, but the default engine may also retrieve missing
 * intermediates (AIA) and CRLs/OCSP responses (CDP) over the network. The
 * manual path's revocation coverage is limited to the CRLs embedded in the
 * document (see xmlSecMSCryptoX509StoreAdoptTrustedStore).
 * @param store the pointer to the X509 key data store instance.
 * @param val the enable/disable flag
 */
void
xmlSecMSCryptoX509StoreEnableSystemTrustedCerts (xmlSecKeyDataStorePtr store, int val) {
    xmlSecMSCryptoX509StoreCtxPtr ctx;

    xmlSecAssert(xmlSecKeyDataStoreCheckId(store, xmlSecMSCryptoX509StoreId));

    ctx = xmlSecMSCryptoX509StoreGetCtx(store);
    xmlSecAssert(ctx != NULL);
    /* ctx->untrusted is asserted because the flag set below gates
     * xmlSecMSCryptoBuildChainUsingWinapi(), which consumes ctx->untrusted. */
    xmlSecAssert(ctx->untrusted != NULL);

    /* it is the other way around to make default value 0 mimic old behaviour */
    ctx->dont_use_system_trusted_certs = !val;
}

static int
xmlSecMSCryptoX509StoreInitialize(xmlSecKeyDataStorePtr store) {
    xmlSecMSCryptoX509StoreCtxPtr ctx;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecMSCryptoX509StoreId), -1);

    ctx = xmlSecMSCryptoX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);

    memset(ctx, 0, sizeof(xmlSecMSCryptoX509StoreCtx));

    /* create trusted certs store collection */
    ctx->trusted = CertOpenStore(CERT_STORE_PROV_COLLECTION,
                   0,
                   0,
                   0,
                   NULL);
    if(ctx->trusted == NULL) {
        xmlSecMSCryptoError("CertOpenStore", xmlSecKeyDataStoreGetName(store));
        return(-1);
    }

    /* create trusted certs store */
    ctx->hTrustedMemStore = CertOpenStore(CERT_STORE_PROV_MEMORY,
                   X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                   0,
                   CERT_STORE_CREATE_NEW_FLAG,
                   NULL);
    if(ctx->hTrustedMemStore == NULL) {
        xmlSecMSCryptoError("CertOpenStore", xmlSecKeyDataStoreGetName(store));
        if(!CertCloseStore(ctx->trusted, XMLSEC_CLOSE_STORE_FLAG)) {
            xmlSecMSCryptoError("CertCloseStore", xmlSecKeyDataStoreGetName(store));
            /* the store cannot be closed; nothing else can be done here */
        }
        ctx->trusted = NULL ;
        return(-1);
    }

    /* add the memory trusted certs store to trusted certs store collection */
    /* 4th arg is dwPriority (not dwReserved); the non-zero value is intentional.
     * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certaddstoretocollection */
    if( !CertAddStoreToCollection(ctx->trusted, ctx->hTrustedMemStore, CERT_PHYSICAL_STORE_ADD_ENABLE_FLAG, 1 ) ) {
        xmlSecMSCryptoError("CertAddStoreToCollection", xmlSecKeyDataStoreGetName(store));
        if(!CertCloseStore(ctx->trusted, XMLSEC_CLOSE_STORE_FLAG)) {
            xmlSecMSCryptoError("CertCloseStore", xmlSecKeyDataStoreGetName(store));
            /* the store cannot be closed; nothing else can be done here */
        }
        if(!CertCloseStore(ctx->hTrustedMemStore, XMLSEC_CLOSE_STORE_FLAG)) {
            xmlSecMSCryptoError("CertCloseStore", xmlSecKeyDataStoreGetName(store));
            /* the store cannot be closed; nothing else can be done here */
        }
        ctx->trusted = NULL ;
        ctx->hTrustedMemStore = NULL;
        return(-1);
    }

    /* create untrusted certs store collection */
    ctx->untrusted = CertOpenStore(CERT_STORE_PROV_COLLECTION,
                   0,
                   0,
                   0,
                   NULL);
    if(ctx->untrusted == NULL) {
        xmlSecMSCryptoError("CertOpenStore", xmlSecKeyDataStoreGetName(store));
        if(!CertCloseStore(ctx->trusted, XMLSEC_CLOSE_STORE_FLAG)) {
            xmlSecMSCryptoError("CertCloseStore", xmlSecKeyDataStoreGetName(store));
            /* the store cannot be closed; nothing else can be done here */
        }
        if(!CertCloseStore(ctx->hTrustedMemStore, XMLSEC_CLOSE_STORE_FLAG)) {
            xmlSecMSCryptoError("CertCloseStore", xmlSecKeyDataStoreGetName(store));
            /* the store cannot be closed; nothing else can be done here */
        }
        ctx->trusted = NULL ;
        ctx->hTrustedMemStore = NULL;
        return(-1);
    }

    /* create untrusted certs store */
    ctx->hUntrustedMemStore = CertOpenStore(CERT_STORE_PROV_MEMORY,
                   X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                   0,
                   CERT_STORE_CREATE_NEW_FLAG,
                   NULL);
    if(ctx->hUntrustedMemStore == NULL) {
        xmlSecMSCryptoError("CertOpenStore", xmlSecKeyDataStoreGetName(store));
        if(!CertCloseStore(ctx->trusted, XMLSEC_CLOSE_STORE_FLAG)) {
            xmlSecMSCryptoError("CertCloseStore", xmlSecKeyDataStoreGetName(store));
            /* the store cannot be closed; nothing else can be done here */
        }
        if(!CertCloseStore(ctx->untrusted, XMLSEC_CLOSE_STORE_FLAG)) {
            xmlSecMSCryptoError("CertCloseStore", xmlSecKeyDataStoreGetName(store));
            /* the store cannot be closed; nothing else can be done here */
        }
        if(!CertCloseStore(ctx->hTrustedMemStore, XMLSEC_CLOSE_STORE_FLAG)) {
            xmlSecMSCryptoError("CertCloseStore", xmlSecKeyDataStoreGetName(store));
            /* the store cannot be closed; nothing else can be done here */
        }
        ctx->trusted = NULL ;
        ctx->untrusted = NULL ;
        ctx->hTrustedMemStore = NULL;
        return(-1);
    }

    /* add the memory untrusted certs store to untrusted certs store collection */
    /* 4th arg is dwPriority (not dwReserved); the non-zero value is intentional.
     * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certaddstoretocollection */
    if( !CertAddStoreToCollection( ctx->untrusted, ctx->hUntrustedMemStore, CERT_PHYSICAL_STORE_ADD_ENABLE_FLAG, 1 ) ) {
        xmlSecMSCryptoError("CertAddStoreToCollection", xmlSecKeyDataStoreGetName(store));
        if(!CertCloseStore(ctx->trusted, XMLSEC_CLOSE_STORE_FLAG)) {
            xmlSecMSCryptoError("CertCloseStore", xmlSecKeyDataStoreGetName(store));
            /* the store cannot be closed; nothing else can be done here */
        }
        if(!CertCloseStore(ctx->untrusted, XMLSEC_CLOSE_STORE_FLAG)) {
            xmlSecMSCryptoError("CertCloseStore", xmlSecKeyDataStoreGetName(store));
            /* the store cannot be closed; nothing else can be done here */
        }
        if(!CertCloseStore(ctx->hTrustedMemStore, XMLSEC_CLOSE_STORE_FLAG)) {
            xmlSecMSCryptoError("CertCloseStore", xmlSecKeyDataStoreGetName(store));
            /* the store cannot be closed; nothing else can be done here */
        }
        if(!CertCloseStore(ctx->hUntrustedMemStore, XMLSEC_CLOSE_STORE_FLAG)) {
            xmlSecMSCryptoError("CertCloseStore", xmlSecKeyDataStoreGetName(store));
            /* the store cannot be closed; nothing else can be done here */
        }
        ctx->trusted = NULL ;
        ctx->untrusted = NULL ;
        ctx->hTrustedMemStore = NULL;
        ctx->hUntrustedMemStore = NULL;
        return(-1);
    }

    /* done */
    return(0);
}

static void
xmlSecMSCryptoX509StoreFinalize(xmlSecKeyDataStorePtr store) {
    xmlSecMSCryptoX509StoreCtxPtr ctx;
    xmlSecAssert(xmlSecKeyDataStoreCheckId(store, xmlSecMSCryptoX509StoreId));

    ctx = xmlSecMSCryptoX509StoreGetCtx(store);
    xmlSecAssert(ctx != NULL);

    if (ctx->trusted) {
        if(!CertCloseStore(ctx->trusted, XMLSEC_CLOSE_STORE_FLAG)) {
            xmlSecMSCryptoError("CertCloseStore", xmlSecKeyDataStoreGetName(store));
            /* the store cannot be closed; nothing else can be done here */
        }
    }
    if(ctx->hTrustedMemStore) {
        if(!CertCloseStore(ctx->hTrustedMemStore, XMLSEC_CLOSE_STORE_FLAG)) {
            xmlSecMSCryptoError("CertCloseStore", xmlSecKeyDataStoreGetName(store));
            /* the store cannot be closed; nothing else can be done here */
        }
    }

    if (ctx->untrusted) {
        if(!CertCloseStore(ctx->untrusted, XMLSEC_CLOSE_STORE_FLAG)) {
            xmlSecMSCryptoError("CertCloseStore", xmlSecKeyDataStoreGetName(store));
            /* the store cannot be closed; nothing else can be done here */
        }
    }
    if(ctx->hUntrustedMemStore) {
        if(!CertCloseStore(ctx->hUntrustedMemStore, XMLSEC_CLOSE_STORE_FLAG)) {
            xmlSecMSCryptoError("CertCloseStore", xmlSecKeyDataStoreGetName(store));
            /* the store cannot be closed; nothing else can be done here */
        }
    }

    memset(ctx, 0, sizeof(xmlSecMSCryptoX509StoreCtx));
}


/******************************************************************************
 *
 * Low-level x509 functions
 *
 *****************************************************************************/
/**
 * @brief Converts an input string to a cert name.
 * @details Converts input string to name by calling CertStrToName function.
 * @param dwCertEncodingType the encoding used.
 * @param pszX500 the string to convert.
 * @param dwStrType the string type.
 * @param len the result len.
 * @return a pointer to newly allocated string or NULL if an error occurs.
 */
static BYTE*
xmlSecMSCryptoCertStrToName(DWORD dwCertEncodingType, LPCTSTR pszX500, DWORD dwStrType, DWORD* len) {
    BYTE* str = NULL;

    xmlSecAssert2(pszX500 != NULL, NULL);
    xmlSecAssert2(len != NULL, NULL);

    /* CertStrToName's pcbEncoded parameter is [in, out]: before the sizing
     * call below (pbEncoded == NULL) it must contain the size of the output
     * buffer, which is 0 for a sizing call (see the sizing-call example in
     * the documentation); initialize *len so that an uninitialized value
     * from the callers is never read */
    (*len) = 0;

    /* CertStrToName's pcbEncoded out-parameter is a byte count (not a TCHAR count), per
     * the SDK SAL annotation _Out_writes_bytes_to_opt_(*pcbEncoded, *pcbEncoded). So the
     * callers can assign *len directly to CERT_NAME_BLOB.cbData / CERT_INFO.Issuer.cbData
     * (both byte counts), even in a Unicode build where sizeof(TCHAR) == 2; the buffer
     * below is sized as sizeof(TCHAR) * (*len + 1), which is always >= *len + 1 bytes.
     * See https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certstrtoname */
    if (!CertStrToName(dwCertEncodingType, pszX500, dwStrType, NULL, NULL, len, NULL)) {
        /* this might not be an error, string might just not exist */
        return(NULL);
    }

    str = (BYTE *)xmlMalloc(sizeof(TCHAR) * ((*len) + 1));
    if(str == NULL) {
        xmlSecMallocError(sizeof(TCHAR) * ((*len) + 1), NULL);
        return(NULL);
    }
    memset(str, 0, sizeof(TCHAR) * ((*len) + 1));

    if (!CertStrToName(dwCertEncodingType, pszX500, dwStrType, NULL, str, len, NULL)) {
        xmlSecMSCryptoError("CertStrToName", NULL);
        xmlFree(str);
        return(NULL);
    }

    return(str);
}


/**
 * @brief Searches for a cert by @p wcSubject in the @p store.
 * @details Searches for a cert with given @p wcSubject in the @p store
 * @param store the pointer to certs store
 * @param wcSubject the cert subject
 * @param dwCertEncodingType the cert encoding type
 * @return cert handle on success or NULL otherwise
 */
PCCERT_CONTEXT
xmlSecMSCryptoX509FindCertBySubject(HCERTSTORE store, LPCTSTR wcSubject, DWORD dwCertEncodingType) {
    PCCERT_CONTEXT res = NULL;
    CERT_NAME_BLOB cnb;
    BYTE* bdata;
    DWORD len;

    xmlSecAssert2(store != NULL, NULL);
    xmlSecAssert2(wcSubject != NULL, NULL);

    /* CASE 1: UTF8, DN */
    if (NULL == res) {
        bdata = xmlSecMSCryptoCertStrToName(dwCertEncodingType,
                    wcSubject,
                    CERT_NAME_STR_ENABLE_UTF8_UNICODE_FLAG | CERT_OID_NAME_STR,
                    &len);
        if(bdata != NULL) {
            cnb.cbData = len;
            cnb.pbData = bdata;

            res = CertFindCertificateInStore(store,
                        dwCertEncodingType,
                        0,
                        CERT_FIND_SUBJECT_NAME,
                        &cnb,
                        NULL);
            xmlFree(bdata);
        }
    }

    /* CASE 2: UTF8, REVERSE DN */
    if (NULL == res) {
        bdata = xmlSecMSCryptoCertStrToName(dwCertEncodingType,
                    wcSubject,
                    CERT_NAME_STR_ENABLE_UTF8_UNICODE_FLAG | CERT_OID_NAME_STR | CERT_NAME_STR_REVERSE_FLAG,
                    &len);
        if(bdata != NULL) {
            cnb.cbData = len;
            cnb.pbData = bdata;

            res = CertFindCertificateInStore(store,
                        dwCertEncodingType,
                        0,
                        CERT_FIND_SUBJECT_NAME,
                        &cnb,
                        NULL);
            xmlFree(bdata);
        }
    }

    /* CASE 3: FORCE UTF8, DN */
    if (NULL == res) {
        bdata = xmlSecMSCryptoCertStrToName(dwCertEncodingType,
                    wcSubject,
                    CERT_NAME_STR_FORCE_UTF8_DIR_STR_FLAG | CERT_OID_NAME_STR,
                    &len);
        if(bdata != NULL) {
            cnb.cbData = len;
            cnb.pbData = bdata;

            res = CertFindCertificateInStore(store,
                        dwCertEncodingType,
                        0,
                        CERT_FIND_SUBJECT_NAME,
                        &cnb,
                        NULL);
            xmlFree(bdata);
        }
    }

    /* CASE 4: FORCE UTF8, REVERSE DN */
    if (NULL == res) {
        bdata = xmlSecMSCryptoCertStrToName(dwCertEncodingType,
                    wcSubject,
                    CERT_NAME_STR_FORCE_UTF8_DIR_STR_FLAG  | CERT_OID_NAME_STR | CERT_NAME_STR_REVERSE_FLAG,
                    &len);
        if(bdata != NULL) {
            cnb.cbData = len;
            cnb.pbData = bdata;

            res = CertFindCertificateInStore(store,
                        dwCertEncodingType,
                        0,
                        CERT_FIND_SUBJECT_NAME,
                        &cnb,
                        NULL);
            xmlFree(bdata);
        }
    }

    /* CASE 5: UNICODE, DN */
    if (NULL == res) {
        bdata = xmlSecMSCryptoCertStrToName(dwCertEncodingType,
                    wcSubject,
                    CERT_OID_NAME_STR,
                    &len);
        if(bdata != NULL) {
            cnb.cbData = len;
            cnb.pbData = bdata;

            res = CertFindCertificateInStore(store,
                        dwCertEncodingType,
                        0,
                        CERT_FIND_SUBJECT_NAME,
                        &cnb,
                        NULL);
            xmlFree(bdata);
        }
    }

    /* CASE 6: UNICODE, REVERSE DN */
    if (NULL == res) {
        bdata = xmlSecMSCryptoCertStrToName(dwCertEncodingType,
                    wcSubject,
                    CERT_OID_NAME_STR | CERT_NAME_STR_REVERSE_FLAG,
                    &len);
        if(bdata != NULL) {
            cnb.cbData = len;
            cnb.pbData = bdata;

            res = CertFindCertificateInStore(store,
                        dwCertEncodingType,
                        0,
                        CERT_FIND_SUBJECT_NAME,
                        &cnb,
                        NULL);
            xmlFree(bdata);
        }
    }


    /* done */
    return (res);
}

/**
 * @brief Searches for a cert by @p issuer in the @p store.
 * @details Searches for a cert with given @p issuer in the @p store
 * @param store the pointer to certs store
 * @param wcIssuer the cert issuer (Unicode)
 * @param issuerSerialBn the serial number of the cert being searched
 * @param dwCertEncodingType the cert encoding type
 * @return cert handle on success or NULL otherwise
 */
static PCCERT_CONTEXT
xmlSecMSCryptoX509FindCertByIssuer(HCERTSTORE store, const LPTSTR wcIssuer,
                                   xmlSecBnPtr issuerSerialBn, DWORD dwCertEncodingType) {

    PCCERT_CONTEXT res = NULL;
    xmlSecSize size;
    CERT_INFO certInfo = {0};
    BYTE* bdata;
    DWORD len;


    xmlSecAssert2(store != NULL, NULL);
    xmlSecAssert2(wcIssuer != NULL, NULL);
    xmlSecAssert2(issuerSerialBn != NULL, NULL);

    certInfo.SerialNumber.pbData = xmlSecBnGetData(issuerSerialBn);

    size = xmlSecBnGetSize(issuerSerialBn);
    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(size, certInfo.SerialNumber.cbData, return(NULL), NULL);

    /* certInfo.Issuer + certInfo.SerialNumber are matched below via
     * CERT_FIND_SUBJECT_CERT: with a CERT_INFO in pvFindPara this flag matches
     * a cert whose issuer and serial number equal certInfo.Issuer and
     * certInfo.SerialNumber (there is no CERT_FIND_ISSUER_CERT).
     * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certfindcertificateinstore */

    /* CASE 1: UTF8, DN */
    if (NULL == res) {
        bdata = xmlSecMSCryptoCertStrToName(dwCertEncodingType,
                    wcIssuer,
                    CERT_NAME_STR_ENABLE_UTF8_UNICODE_FLAG | CERT_OID_NAME_STR,
                    &len);
        if(bdata != NULL) {
            certInfo.Issuer.cbData = len;
            certInfo.Issuer.pbData = bdata;

            res = CertFindCertificateInStore(store,
                        dwCertEncodingType,
                        0,
                        CERT_FIND_SUBJECT_CERT,
                        &certInfo,
                        NULL);
            xmlFree(bdata);
        }
    }

    /* CASE 2: UTF8, REVERSE DN */
    if (NULL == res) {
        bdata = xmlSecMSCryptoCertStrToName(dwCertEncodingType,
                    wcIssuer,
                    CERT_NAME_STR_ENABLE_UTF8_UNICODE_FLAG | CERT_OID_NAME_STR | CERT_NAME_STR_REVERSE_FLAG,
                    &len);
        if(bdata != NULL) {
            certInfo.Issuer.cbData = len;
            certInfo.Issuer.pbData = bdata;

            res = CertFindCertificateInStore(store,
                        dwCertEncodingType,
                        0,
                        CERT_FIND_SUBJECT_CERT,
                        &certInfo,
                        NULL);
            xmlFree(bdata);
        }
    }

    /* CASE 3: FORCE UTF8, DN */
    if (NULL == res) {
        bdata = xmlSecMSCryptoCertStrToName(dwCertEncodingType,
                    wcIssuer,
                    CERT_NAME_STR_FORCE_UTF8_DIR_STR_FLAG | CERT_OID_NAME_STR,
                    &len);
        if(bdata != NULL) {
            certInfo.Issuer.cbData = len;
            certInfo.Issuer.pbData = bdata;

            res = CertFindCertificateInStore(store,
                        dwCertEncodingType,
                        0,
                        CERT_FIND_SUBJECT_CERT,
                        &certInfo,
                        NULL);
            xmlFree(bdata);
        }
    }

    /* CASE 4: FORCE UTF8, REVERSE DN */
    if (NULL == res) {
        bdata = xmlSecMSCryptoCertStrToName(dwCertEncodingType,
                    wcIssuer,
                    CERT_NAME_STR_FORCE_UTF8_DIR_STR_FLAG | CERT_OID_NAME_STR | CERT_NAME_STR_REVERSE_FLAG,
                    &len);
        if(bdata != NULL) {
            certInfo.Issuer.cbData = len;
            certInfo.Issuer.pbData = bdata;

            res = CertFindCertificateInStore(store,
                        dwCertEncodingType,
                        0,
                        CERT_FIND_SUBJECT_CERT,
                        &certInfo,
                        NULL);
            xmlFree(bdata);
        }
    }
    /* CASE 5: UNICODE, DN */
    if (NULL == res) {
        bdata = xmlSecMSCryptoCertStrToName(dwCertEncodingType,
                    wcIssuer,
                    CERT_OID_NAME_STR,
                    &len);
        if(bdata != NULL) {
            certInfo.Issuer.cbData = len;
            certInfo.Issuer.pbData = bdata;

            res = CertFindCertificateInStore(store,
                        dwCertEncodingType,
                        0,
                        CERT_FIND_SUBJECT_CERT,
                        &certInfo,
                        NULL);
            xmlFree(bdata);
        }
    }

    /* CASE 6: UNICODE, REVERSE DN */
    if (NULL == res) {
        bdata = xmlSecMSCryptoCertStrToName(dwCertEncodingType,
                    wcIssuer,
                    CERT_OID_NAME_STR | CERT_NAME_STR_REVERSE_FLAG,
                    &len);
        if(bdata != NULL) {
            certInfo.Issuer.cbData = len;
            certInfo.Issuer.pbData = bdata;

            res = CertFindCertificateInStore(store,
                        dwCertEncodingType,
                        0,
                        CERT_FIND_SUBJECT_CERT,
                        &certInfo,
                        NULL);
            xmlFree(bdata);
        }
    }


    /* done */
    return (res);
}

static LPTSTR
xmlSecMSCryptoX509GetCertName(const xmlChar * name) {
    xmlChar *name2 = NULL;
    xmlChar *p = NULL;
    xmlChar *cursor = NULL;
    LPTSTR res = NULL;

    xmlSecAssert2(name != 0, NULL);

    /* MSCrypto doesn't support "emailAddress" attribute (see NSS as well).
     * This code is not bullet proof and may produce incorrect results if someone has
     * "emailAddress=" string in one of the fields, but it is best I can suggest to fix
     * this problem.
     * The search cursor is advanced past each replacement instead of restarting the search
     * from the beginning of the string on every iteration: occurrences of "emailAddress="
     * can't be closer than 13 chars to each other (the string has no self-overlaps) and the
     * 13-char replacement can't contain a new occurrence, so skipping ahead never misses an
     * occurrence; restarting the search from the beginning on every iteration made this loop
     * quadratic in the number of occurrences, which could be amplified by an attacker with
     * a large X509SubjectName hint containing many repeated emailAddress RDNs.
     */
    name2 = xmlStrdup(name);
    if(name2 == NULL) {
        xmlSecStrdupError(name, NULL);
        return(NULL);
    }
    cursor = name2;
    while((p = (xmlChar*)xmlStrstr(cursor, BAD_CAST "emailAddress=")) != NULL) {
        /* replace the 13-char "emailAddress=" with a 13-char dummy so the DN length is
         * preserved; MSCrypto does not support the emailAddress attribute. */
        memcpy(p, "           E=", 13);
        cursor = p + 13;
    }

    /* get name */
    res = xmlSecWin32ConvertUtf8ToTstr(name2);
    if(res == NULL) {
        xmlSecInternalError("xmlSecWin32ConvertUtf8ToTstr", NULL);
        xmlFree(name2);
        return(NULL);
    }

    /* done */
    xmlFree(name2);
    return(res);
}


static PCCERT_CONTEXT
xmlSecMSCryptoX509FindCertBySki(HCERTSTORE store, const xmlSecByte* ski, xmlSecSize skiSize) {
    CRYPT_HASH_BLOB blob;

    xmlSecAssert2(store != 0, NULL);
    xmlSecAssert2(ski != NULL, NULL);
    xmlSecAssert2(skiSize > 0, NULL);

    blob.pbData = (xmlSecByte*)ski;
    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(skiSize, blob.cbData, return(NULL), NULL);

    return(CertFindCertificateInStore(store,
        PKCS_7_ASN_ENCODING | X509_ASN_ENCODING,
        0,
        CERT_FIND_KEY_IDENTIFIER,
        &blob,
        NULL));
}

static PCCERT_CONTEXT
xmlSecMSCryptoX509FindCert(HCERTSTORE store, const xmlChar *subjectName,
                const xmlChar *issuerName, const xmlChar *issuerSerial,
                const xmlSecByte* ski, xmlSecSize skiSize) {
    PCCERT_CONTEXT pCert = NULL;
    int ret;

    xmlSecAssert2(store != 0, NULL);

    if((pCert == NULL) && (NULL != subjectName)) {
        LPTSTR wcSubjectName = NULL;

        /* get unicode subject name */
        wcSubjectName = xmlSecMSCryptoX509GetCertName(subjectName);
        if(wcSubjectName == NULL) {
            xmlSecInternalError("xmlSecMSCryptoX509GetCertName(subjectName)", NULL);
            return(NULL);
        }

        /* search */
        pCert = xmlSecMSCryptoX509FindCertBySubject(store,
            wcSubjectName,
            PKCS_7_ASN_ENCODING | X509_ASN_ENCODING);


        /* cleanup */
        xmlFree(wcSubjectName);
    }

    if((pCert == NULL) && (NULL != issuerName) && (NULL != issuerSerial)) {
        xmlSecBn issuerSerialBn;
        LPTSTR wcIssuerName = NULL;

        /* get serial number */
        ret = xmlSecBnInitialize(&issuerSerialBn, 0);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBnInitialize", NULL);
            return(NULL);
        }

        /* the decimal-string conversion assumes a positive serial number:
         * xmlSecBnFromDecString rejects sign characters (a negative serial in
         * the document fails closed with an internal error) and RFC 5280
         * section 4.1.2.2 requires conforming CAs to issue positive serials;
         * the conversion is identical to the mscng backend */
        ret = xmlSecBnFromDecString(&issuerSerialBn, issuerSerial);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBnFromDecString", NULL);
            xmlSecBnFinalize(&issuerSerialBn);
            return(NULL);
        }

        /* the certificate serial number is a DER INTEGER, which carries a leading
         * 0x00 byte when the most significant bit is set; add it so the blob
         * matches the serial number stored in the certificate */
        ret = xmlSecBnPrependZeroIfMsbSet(&issuerSerialBn);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBnPrependZeroIfMsbSet", NULL);
            xmlSecBnFinalize(&issuerSerialBn);
            return(NULL);
        }

        /* I have no clue why at a sudden a swap is needed to
        * convert from lsb... This code is purely based upon
        * trial and error :( WK
        */
        ret = xmlSecBnReverse(&issuerSerialBn);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBnReverse", NULL);
            xmlSecBnFinalize(&issuerSerialBn);
            return(NULL);
        }

        /* get issuer name */
        wcIssuerName = xmlSecMSCryptoX509GetCertName(issuerName);
        if(wcIssuerName == NULL) {
            xmlSecInternalError("xmlSecMSCryptoX509GetCertName(issuerName)", NULL);
            xmlSecBnFinalize(&issuerSerialBn);
            return(NULL);
        }

        /* search */
        pCert = xmlSecMSCryptoX509FindCertByIssuer(store,
                        wcIssuerName,
                        &issuerSerialBn,
                        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING);

        xmlFree(wcIssuerName);

        /* cleanup */
        xmlSecBnFinalize(&issuerSerialBn);
    }

    if((pCert == NULL) && (ski != NULL) && (skiSize > 0)) {
        pCert = xmlSecMSCryptoX509FindCertBySki(store, ski, skiSize);
    }

    return(pCert);
}


/**
 * @brief Gets the certificate name string.
 * @details Gets the name string for certificate (see CertGetNameString description in MSDN).
 * @param pCertContext the pointer to cert
 * @param dwType the type (see CertGetNameString description in MSDN)
 * @param dwFlags the flags (see CertGetNameString description in MSDN)
 * @param pvTypePara the type parameter (see CertGetNameString description in MSDN)
 * @return name string (should be freed with xmlFree) or NULL if failed.
 */
xmlChar *
xmlSecMSCryptoX509GetNameString(PCCERT_CONTEXT pCertContext, DWORD dwType, DWORD dwFlags, void *pvTypePara) {
    LPTSTR name = NULL;
    xmlChar * res = NULL;
    DWORD dwSize;

    xmlSecAssert2(pCertContext != NULL, NULL);

    /* get size first */
    dwSize = CertGetNameString(pCertContext, dwType, dwFlags, pvTypePara, NULL, 0);
    if(dwSize == 0) {
        xmlSecMSCryptoError("CertGetNameString", NULL);
        return (NULL);
    }

    /* allocate buffer */
    name = (LPTSTR)xmlMalloc(sizeof(TCHAR) * (dwSize + 1));
    if(name == NULL) {
        xmlSecMallocError(sizeof(TCHAR) * (dwSize + 1), NULL);
        return (NULL);
    }

    /* actually get the name */
    dwSize = CertGetNameString(pCertContext, dwType, dwFlags, pvTypePara, name, dwSize);
    if(dwSize == 0) {
        xmlSecMSCryptoError("CertGetNameString", NULL);
        xmlFree(name);
        return (NULL);
    }

    res = xmlSecWin32ConvertTstrToUtf8(name);
    if(res == NULL) {
        xmlSecInternalError("xmlSecWin32ConvertTstrToUtf8", NULL);
        xmlFree(name);
        return (NULL);
    }
    /* done */
    xmlFree(name);
    return (res);
}

#else /* XMLSEC_NO_X509 */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* XMLSEC_NO_X509 */
