/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2003-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 * Copyright (c) 2003 America Online, Inc.  All rights reserved.
 */
/**
 * @addtogroup xmlsec_nss_x509
 * @brief X509 certificates verification support functions for NSS.
 */
#include "globals.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>

#include <cert.h>
#include <secerr.h>
#include <secder.h>
#include <sechash.h>
#include <keyhi.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/errors.h>
#include <xmlsec/xmltree.h>

#include <xmlsec/private/keyinfo.h>
#include <xmlsec/private/base64.h>
#include <xmlsec/private/keydata.h>

#include <xmlsec/nss/crypto.h>
#include <xmlsec/nss/x509.h>

#include <xmlsec/nss/private/crypto.h>

#include "../cast_helpers.h"
#include "../x509_helpers.h"
#include "private.h"

#ifndef XMLSEC_NO_X509

/******************************************************************************
 *
 * Internal NSS X509 store CTX
 *
 *****************************************************************************/
typedef struct _xmlSecNssX509StoreCtx           xmlSecNssX509StoreCtx,
                                                *xmlSecNssX509StoreCtxPtr;
struct _xmlSecNssX509StoreCtx {
    /* Two uses:
     *
     * 1) Just keeping a reference to destroy later.
     *
     * 2) NSS doesn't update its cache correctly when new certs are added
     *          https://bugzilla.mozilla.org/show_bug.cgi?id=211051
     *    we use this list to perform search ourselves.
     */
    CERTCertList* certsList;
    xmlSecNssX509CrlNodePtr crlsList;
    xmlSecNssX509CrlNodePtr crlsTail; /* last node of crlsList, for O(1) appends */
    CERTCertDBHandle *certDb;
};

/******************************************************************************
 *
 * xmlSecNssKeyDataStoreX509Id:
 *
 *****************************************************************************/
XMLSEC_KEY_DATA_STORE_DECLARE(NssX509Store, xmlSecNssX509StoreCtx)
#define xmlSecNssX509StoreSize XMLSEC_KEY_DATA_STORE_SIZE(NssX509Store)

static int              xmlSecNssX509StoreInitialize    (xmlSecKeyDataStorePtr store);
static void             xmlSecNssX509StoreFinalize      (xmlSecKeyDataStorePtr store);


static xmlSecKeyDataStoreKlass xmlSecNssX509StoreKlass = {
    sizeof(xmlSecKeyDataStoreKlass),
    xmlSecNssX509StoreSize,

    /* data */
    xmlSecNameX509Store,                        /* const xmlChar* name; */

    /* constructors/destructor */
    xmlSecNssX509StoreInitialize,               /* xmlSecKeyDataStoreInitializeMethod initialize; */
    xmlSecNssX509StoreFinalize,                 /* xmlSecKeyDataStoreFinalizeMethod finalize; */

    /* reserved for the future */
    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

static CERTCertificate*         xmlSecNssX509FindCert(CERTCertList* certsList, xmlSecNssX509FindCertCtxPtr findCertCtx);
static int                      xmlSecNssX509VerifyCRLTimeValidity          (const CERTSignedCrl* crl,
                                                                             xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                             int reportErrors);
static int                      xmlSecNssX509SerialNumbersAreEqual          (const SECItem *aa,
                                                                             const SECItem *bb);


/**
 * @brief The NSS X509 certificates key data store klass.
 * @return pointer to NSS X509 certificates key data store klass.
 */
xmlSecKeyDataStoreId
xmlSecNssX509StoreGetKlass(void) {
    return(&xmlSecNssX509StoreKlass);
}

/**
 * @brief Deprecated. Searches @p store for a certificate that matches given criteria.
 * @param store the pointer to X509 key data store.
 * @param subjectName the desired certificate name.
 * @param issuerName the desired certificate issuer name.
 * @param issuerSerial the desired certificate issuer serial number.
 * @param ski the desired certificate SKI.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 *
 * @return pointer to found certificate or NULL if certificate is not found
 * or an error occurs.
 */
CERTCertificate *
xmlSecNssX509StoreFindCert(xmlSecKeyDataStorePtr store, xmlChar *subjectName,
                                xmlChar *issuerName, xmlChar *issuerSerial,
                                xmlChar *ski, xmlSecKeyInfoCtxPtr keyInfoCtx) {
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

        return(xmlSecNssX509StoreFindCert_ex(store, subjectName, issuerName, issuerSerial,
            (xmlSecByte*)ski, skiDecodedSize, keyInfoCtx));
    } else {
        return(xmlSecNssX509StoreFindCert_ex(store, subjectName, issuerName, issuerSerial,
            NULL, 0, keyInfoCtx));

    }
}


/**
 * @brief Deprecated. Searches @p store for a certificate that matches given criteria.
 * @param store the pointer to X509 key data store.
 * @param subjectName the desired certificate name.
 * @param issuerName the desired certificate issuer name.
 * @param issuerSerial the desired certificate issuer serial number.
 * @param ski the desired certificate SKI.
 * @param skiSize the desired certificate SKI size.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 *
 * @return pointer to found certificate or NULL if certificate is not found
 * or an error occurs.
 */
CERTCertificate *
xmlSecNssX509StoreFindCert_ex(
    xmlSecKeyDataStorePtr store,
    xmlChar *subjectName,
    xmlChar *issuerName,
    xmlChar *issuerSerial,
    xmlSecByte * ski, xmlSecSize skiSize,
    xmlSecKeyInfoCtxPtr keyInfoCtx XMLSEC_ATTRIBUTE_UNUSED
) {
    xmlSecNssX509StoreCtxPtr ctx;
    xmlSecNssX509FindCertCtx findCertCtx;
    CERTCertificate * cert;
    int ret;

    xmlSecAssert2(store != NULL, NULL);
    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecNssX509StoreId), NULL);
    XMLSEC_UNREFERENCED(keyInfoCtx);

    ctx = xmlSecNssX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(ctx->certDb != NULL, NULL);

    /* ctx->certsList CAN be NULL since we are searching NSSDB as well */

    ret = xmlSecNssX509FindCertCtxInitialize(&findCertCtx,
            ctx->certDb,
            subjectName,
            issuerName, issuerSerial,
            ski, skiSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssX509FindCertCtxInitialize", NULL);
        xmlSecNssX509FindCertCtxFinalize(&findCertCtx);
        return(NULL);
    }

    cert = xmlSecNssX509FindCert(ctx->certsList, &findCertCtx);

    /* done */
    xmlSecNssX509FindCertCtxFinalize(&findCertCtx);
    return(cert);
}

CERTCertificate *
xmlSecNssX509StoreFindCertByValue(xmlSecKeyDataStorePtr store, xmlSecKeyX509DataValuePtr x509Value) {
    xmlSecNssX509StoreCtxPtr ctx;
    xmlSecNssX509FindCertCtx findCertCtx;
    CERTCertificate * cert;
    int ret;

    xmlSecAssert2(store != NULL, NULL);
    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecNssX509StoreId), NULL);
    xmlSecAssert2(x509Value != NULL, NULL);

    ctx = xmlSecNssX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(ctx->certDb != NULL, NULL);

    /* ctx->certsList CAN be NULL since we are searching NSSDB as well */

    ret = xmlSecNssX509FindCertCtxInitializeFromValue(&findCertCtx, ctx->certDb, x509Value);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssX509FindCertCtxInitializeFromValue", NULL);
        xmlSecNssX509FindCertCtxFinalize(&findCertCtx);
        return(NULL);
    }

    cert = xmlSecNssX509FindCert(ctx->certsList, &findCertCtx);

    /* done */
    xmlSecNssX509FindCertCtxFinalize(&findCertCtx);
    return(cert);
}

/* returns 1 if cert was revoked, 0 if not, and a negative value if an error occurs */
static int
xmlSecNssX509StoreCheckIfCertIsRevoked(CERTCertificate* cert, const CERTSignedCrl* crl, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    CERTCrlEntry *entry;
    SECStatus rv;
    int ret;
    int ii;

    xmlSecAssert2(cert != NULL, -1);
    xmlSecAssert2(crl != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* do we have any revocation entries? */
    if (crl->crl.entries == NULL) {
        return(0);
    }
    for(ii = 0; ((entry = crl->crl.entries[ii]) != NULL); ++ii) {
        /* same tolerant serial number comparison as the certificate lookup
         * path so non-minimally encoded serials are handled consistently */
        if (!xmlSecNssX509SerialNumbersAreEqual(&(cert->serialNumber), &(entry->serialNumber))) {
            continue;
        }
        /* check revocation date: if we are checking against current time, we assume
         * that CRL and revocation do NOT come from the future and we don't need to check
         * the timestamps */
        if(keyInfoCtx->certsVerificationTime > 0) {
            PRTime revocationDate = 0;
            time_t revocationTs = 0;

            rv = DER_DecodeTimeChoice(&revocationDate, &(entry->revocationDate));
            if((rv != SECSuccess) || (revocationDate == 0)) {
                xmlSecNssError("DER_DecodeTimeChoice(revocationDate)", NULL);
                return(-1);
            }
            ret = xmlSecNssX509CertGetTime(&revocationDate, &revocationTs);
            if((ret < 0) || (revocationTs == 0)) {
                xmlSecInternalError("xmlSecNssX509CertGetTime(revocationDate)", NULL);
                return(-1);
            }
            if(keyInfoCtx->certsVerificationTime < revocationTs) {
                /* verification time before revocation ts, this doesn't apply */
                continue;
            }
        }

        /* we found a valid revocation entry for this cert */
        return(1);
    }

    /* not found */
    return(0);
}

/* Checks @p cert against @p crl. The CRL is consulted only if it is issued
 * for the cert's issuer and is time-valid at the verification time; CRLs
 * that do not apply are skipped (an out-of-window CRL is not a verification
 * failure, so it is skipped silently).
 * Returns 1 if the cert is revoked in @p crl, 0 if it is not (or if @p crl
 * does not apply), and a negative value if an error occurs. */
static int
xmlSecNssX509StoreCheckCertAgainstCrl(
    CERTCertificate* cert,
    const CERTSignedCrl* crl,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    int timeRet;

    xmlSecAssert2(cert != NULL, -1);
    xmlSecAssert2(crl != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* is this CRL from the same issuer? */
    if (SECITEM_CompareItem(&(cert->derIssuer), &(crl->crl.derName)) != SECEqual) {
        return(0);
    }

    /* skip CRLs that are not yet valid or have expired; this is not a
     * verification failure, so out-of-window CRLs are skipped silently */
    timeRet = xmlSecNssX509VerifyCRLTimeValidity(crl, keyInfoCtx, 0);
    if(timeRet < 0) {
        xmlSecInternalError("xmlSecNssX509VerifyCRLTimeValidity", NULL);
        return(-1);
    } else if(timeRet != 1) {
        return(0);
    }

    return(xmlSecNssX509StoreCheckIfCertIsRevoked(cert, crl, keyInfoCtx));
}

/* Checks @p cert against every CRL issued by its issuer in the store's CRLs
 * and in @p keyInfoCrls (a NULL-terminated array or NULL).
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
 * Returns 1 if the cert is revoked in any of the CRLs, 0 if it is not
 * revoked (or if there is no applicable CRL), and a negative value if an
 * error occurs. */
static int
xmlSecNssX509StoreCheckCertAgainstCrls(
    xmlSecNssX509StoreCtxPtr x509StoreCtx,
    CERTCertificate* cert,
    const CERTSignedCrl* const* keyInfoCrls,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlSecNssX509CrlNodePtr cur;
    int ret;
    int ii;

    xmlSecAssert2(x509StoreCtx != NULL, -1);
    xmlSecAssert2(cert != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* check the store's CRLs */
    for(cur = x509StoreCtx->crlsList; cur != NULL; cur = cur->next) {
        if(cur->crl == NULL) {
            continue;
        }
        ret = xmlSecNssX509StoreCheckCertAgainstCrl(cert, cur->crl, keyInfoCtx);
        if(ret < 0) {
            return(-1);
        } else if(ret != 0) {
            /* cert is revoked in this CRL */
            return(1);
        }
    }

    /* check the keyInfo CRLs */
    for(ii = 0; (keyInfoCrls != NULL) && (keyInfoCrls[ii] != NULL); ++ii) {
        ret = xmlSecNssX509StoreCheckCertAgainstCrl(cert, keyInfoCrls[ii], keyInfoCtx);
        if(ret < 0) {
            return(-1);
        } else if(ret != 0) {
            /* cert is revoked in this CRL */
            return(1);
        }
    }

    /* done: not revoked in any applicable CRL */
    return(0);
}

static int
xmlSecNssX509StoreRemoveRevokedCerts(
    xmlSecNssX509StoreCtxPtr x509StoreCtx,
    CERTCertList* certs,
    const CERTSignedCrl* const* keyInfoCrls,
    CERTCertList** res,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    CERTCertListNode* cur;
    CERTCertificate* cert;
    SECStatus rv;
    int ret;

    xmlSecAssert2(x509StoreCtx != NULL, -1);
    xmlSecAssert2(certs != NULL, -1);
    xmlSecAssert2(res != NULL, -1);
    xmlSecAssert2((*res) == NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    (*res) = CERT_NewCertList();
    if((*res) == NULL) {
        xmlSecNssError("CERT_NewCertList", NULL);
        return(-1);
    }

    for (cur = CERT_LIST_HEAD(certs); !CERT_LIST_END(cur, certs); cur = CERT_LIST_NEXT(cur)) {
        if(cur->cert == NULL) {
            continue;
        }

        ret = xmlSecNssX509StoreCheckCertAgainstCrls(x509StoreCtx, cur->cert, keyInfoCrls, keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNssX509StoreCheckCertAgainstCrls", NULL);
            return(-1);
        } else if(ret != 0) {
            /* cert was revoked */
            continue;
        }

        /* add to the output */
        cert = CERT_DupCertificate(cur->cert);
        if(cert == NULL) {
            xmlSecNssError("CERT_DupCertificate", NULL);
            return(-1);
        }
        rv = CERT_AddCertToListTail((*res), cert);
        if(rv != SECSuccess) {
            xmlSecNssError("CERT_AddCertToListTail", NULL);
            CERT_DestroyCertificate(cert);
            return(-1);
        }
    }

    /* done */
    return(0);
}

static CERTCertificate *
xmlSecNssX509StoreFindChildCert(CERTCertificate* cert, CERTCertList* certs) {
    CERTCertListNode* cur;

    xmlSecAssert2(cert != NULL, NULL);
    xmlSecAssert2(certs != NULL, NULL);

    for (cur = CERT_LIST_HEAD(certs); !CERT_LIST_END(cur, certs); cur = CERT_LIST_NEXT(cur)) {
        if(cur->cert == NULL) {
            continue;
        }
        /* allow self signed certs: skip the cert itself, whether it is the
         * same object or a duplicate with identical DER */
        if(cur->cert == cert) {
            continue;
        }
        if(SECITEM_CompareItem(&(cur->cert->derCert), &(cert->derCert)) == SECEqual) {
            continue;
        }
        if (SECITEM_CompareItem(&(cur->cert->derIssuer), &(cert->derSubject)) == SECEqual) {
            return(cur->cert);
        }
    }
    return(NULL);
}

static int64
xmlSecNssX509StoreGetVerificationTime(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, 0);

    if(keyInfoCtx->certsVerificationTime > 0) {
        /* convert the time since epoch in seconds to microseconds */
        return (int64)keyInfoCtx->certsVerificationTime * PR_USEC_PER_SEC;
    } else {
        return PR_Now();
    }
}

/* Checks every certificate in the chain resolved from @p cert (the leaf up to
 * the root, including intermediate certificates that NSS pulled from the
 * certificate database during chain building) against the store's CRLs and
 * the @p keyInfoCrls (a NULL-terminated array or NULL).
 * Returns 1 if none of the certificates is revoked, 0 if any of them is
 * revoked, and a negative value if an error occurs. */
static int
xmlSecNssX509StoreVerifyChainAgainstCrls(
    xmlSecNssX509StoreCtxPtr x509StoreCtx,
    CERTCertificate* cert,
    const CERTSignedCrl* const* keyInfoCrls,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    CERTCertList* chain = NULL;
    int ret;
    CERTCertListNode* node;
    int64 verificationTime;
    int res = 1;

    xmlSecAssert2(x509StoreCtx != NULL, -1);
    xmlSecAssert2(cert != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* do we even need to check the chain for revocations? */
    if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_DONT_VERIFY_CERTS) != 0) {
        return(1);
    }

    /* no CRLs in the store and no keyInfo CRLs, nothing to check */
    if((x509StoreCtx->crlsList == NULL) && (keyInfoCrls == NULL)) {
        return(1);
    }

    verificationTime = xmlSecNssX509StoreGetVerificationTime(keyInfoCtx);

    /* CERT_GetCertChainFromCert takes the old SECCertUsage enum, not the new
     * SECCertificateUsage bitfield */
    chain = CERT_GetCertChainFromCert(cert, verificationTime, certUsageEmailSigner);
    if(chain == NULL) {
        xmlSecNssError("CERT_GetCertChainFromCert", NULL);
        return(-1);
    }

    for(node = CERT_LIST_HEAD(chain); !CERT_LIST_END(node, chain); node = CERT_LIST_NEXT(node)) {
        if(node->cert == NULL) {
            continue;
        }

        ret = xmlSecNssX509StoreCheckCertAgainstCrls(x509StoreCtx, node->cert, keyInfoCrls, keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNssX509StoreCheckCertAgainstCrls", NULL);
            res = -1;
            goto done;
        } else if(ret != 0) {
            /* a certificate in the chain was revoked */
            res = 0;
            goto done;
        }
    }

done:
    CERT_DestroyCertList(chain);
    return(res);
}

/* returns 1 if verified, 0 if not verified, and a value < 0 if an error occurs */
static int
xmlSecNssX509StoreVerifyCert(
    CERTCertDBHandle *handle,
    CERTCertificate* cert,
    xmlSecKeyInfoCtxPtr keyInfoCtx,
    SECCertificateUsage usage
) {
    int64 verificationTime;
    SECStatus status;
    PRErrorCode err;

    xmlSecAssert2(handle != NULL, -1);
    xmlSecAssert2(cert != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* do we need to verify anything at all? */
    if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_DONT_VERIFY_CERTS) != 0) {
        return(1);
    }

    /* get verification time */
    verificationTime = xmlSecNssX509StoreGetVerificationTime(keyInfoCtx);

    /* it's important to set the usage here, otherwise no real verification
     * is performed. */
    status = CERT_VerifyCertificate(handle, cert, PR_TRUE,
                usage,
                verificationTime, NULL, NULL, NULL);
    if(status == SECSuccess) {
        return(1);
    }

    /* not verified, print an error and bail out */
    err = PORT_GetError();
    switch(err) {
        case SEC_ERROR_EXPIRED_ISSUER_CERTIFICATE:
        case SEC_ERROR_CA_CERT_INVALID:
        case SEC_ERROR_UNKNOWN_ISSUER:
        case SEC_ERROR_UNKNOWN_SIGNER:
            xmlSecOtherError2(XMLSEC_ERRORS_R_CERT_ISSUER_FAILED, NULL,
                "subject=\"%s\"; reason=the issuer's cert is expired/invalid or not found",
                xmlSecErrorsSafeString(cert->subjectName));
            break;
        case SEC_ERROR_EXPIRED_CERTIFICATE:
            xmlSecOtherError2(XMLSEC_ERRORS_R_CERT_HAS_EXPIRED, NULL,
                "subject=\"%s\"; reason=expired",
                xmlSecErrorsSafeString(cert->subjectName));
            break;
        case SEC_ERROR_REVOKED_CERTIFICATE:
            xmlSecOtherError2(XMLSEC_ERRORS_R_CERT_REVOKED, NULL,
                "subject=\"%s\"; reason=revoked",
                xmlSecErrorsSafeString(cert->subjectName));
            break;
        default:
            xmlSecOtherError3(XMLSEC_ERRORS_R_CERT_VERIFY_FAILED, NULL,
                "subject=\"%s\"; reason=%d",
                xmlSecErrorsSafeString(cert->subjectName),
                err);
            break;
    }
    return(0);
}

/**
 * @brief Verifies @p key against the X509 store.
 * @param store the pointer to X509 key data store.
 * @param key the pointer to key.
 * @param keyInfoCtx the key info context for verification.
 *
 * function:
 * - Checks that the key certificate is present
 * - Checks that the key certificate is valid
 *
 * @return 1 if key is verified, 0 otherwise, or a negative value if an error occurs.
 */
int
xmlSecNssX509StoreVerifyKey(
    xmlSecKeyDataStorePtr store,
    xmlSecKeyPtr key,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlSecNssX509StoreCtxPtr ctx;
    xmlSecKeyDataPtr x509Data;
    CERTCertificate* key_cert;
    const CERTSignedCrl* const* keyInfoCrls = NULL;
    int ret;
    int res;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecNssX509StoreId), -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    ctx = xmlSecNssX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->certDb != NULL, -1);

    /* retrieve X509 data and get key cert, other certs and crls */
    x509Data = xmlSecKeyDataListGet(key, xmlSecNssKeyDataX509Id);
    if(x509Data == NULL) {
        /* policy note: a key without the X509 key-data component is an internal
         * error (-1) while a component without a key cert is "not verified"
         * (0). Both fail closed; the distinction reflects that this function
         * is only expected to run for keys that carry X509 data. */
        xmlSecInternalError("xmlSecKeyDataListGet(xmlSecNssKeyDataX509Id)", xmlSecKeyDataStoreGetName(store));
        return(-1);
    }
    key_cert = xmlSecNssKeyDataX509GetKeyCert(x509Data);
    if(key_cert == NULL) {
        xmlSecInternalError("xmlSecNssKeyDataX509GetKeyCert", xmlSecKeyDataStoreGetName(store));
        return(0); /* key cannot be verified w/o key cert */
    }

    /* verify the key-info CRLs and keep the verified ones for the revocation
     * checks below; the CRLs that fail verification are skipped */
    ret = xmlSecNssX509DataVerifyAndCopyKeyInfoCrls(store, x509Data, keyInfoCtx, &keyInfoCrls);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssX509DataVerifyAndCopyKeyInfoCrls", xmlSecKeyDataStoreGetName(store));
        return(-1);
    }

    ret = xmlSecNssX509StoreVerifyCert(ctx->certDb, key_cert, keyInfoCtx, certificateUsageEmailSigner);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssX509StoreVerifyCert", xmlSecKeyDataStoreGetName(store));
        res = -1;
        goto done;
    } else if(ret != 1) {
        res = 0; /* cert verification failed */
        goto done;
    }

    /* make sure no certificate in the resolved chain (including intermediate
     * certificates that NSS pulled from the certificate database) is revoked
     * by a store or key-info CRL */
    ret = xmlSecNssX509StoreVerifyChainAgainstCrls(ctx, key_cert, keyInfoCrls, keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssX509StoreVerifyChainAgainstCrls", xmlSecKeyDataStoreGetName(store));
        res = -1;
        goto done;
    } else if(ret != 1) {
        res = 0; /* a certificate in the chain was revoked */
        goto done;
    }

    /* success */
    res = 1;

done:
    if(keyInfoCrls != NULL) {
        xmlFree((void*)keyInfoCrls);
    }
    return(res);
}

/**
 * @brief Deprecated. Verifies @p certs list.
 * @param store the pointer to X509 key data store.
 * @param certs the untrusted certificates stack.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return pointer to the first verified certificate from @p certs.
 */
CERTCertificate *
xmlSecNssX509StoreVerify(
    xmlSecKeyDataStorePtr store,
    CERTCertList* certs,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    return(xmlSecNssX509StoreVerifyCerts(store, certs, NULL, keyInfoCtx));
}


/**
 * @brief Verifies @p certs list.
 * @param store the pointer to X509 key data store.
 * @param certs the untrusted certificates stack.
 * @param crls an optional NULL-terminated array of additional CRLs (e.g. the
 * verified CRLs from the key info) to use for the revocation checks; pass
 * NULL if there are no additional CRLs. The caller keeps ownership of the
 * CRLs.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return pointer to the first verified certificate from @p certs.
 */
CERTCertificate *
xmlSecNssX509StoreVerifyCerts(
    xmlSecKeyDataStorePtr store,
    CERTCertList* certs,
    const CERTSignedCrl* const* crls,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlSecNssX509StoreCtxPtr ctx;
    CERTCertListNode* cur;
    CERTCertList* good_certs = NULL;
    CERTCertificate* res = NULL;
    int ret;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecNssX509StoreId), NULL);
    xmlSecAssert2(certs != NULL, NULL);
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    ctx = xmlSecNssX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(ctx->certDb != NULL, NULL);

    /* do we need to verify anything at all? */
    if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_DONT_VERIFY_CERTS) != 0) {
        good_certs = certs;
    } else {
        /* look through the certs and remove all revoked certs */
        ret = xmlSecNssX509StoreRemoveRevokedCerts(ctx, certs, crls, &good_certs, keyInfoCtx);
        if((ret < 0) || (good_certs == NULL)) {
            xmlSecInternalError("xmlSecNssX509StoreRemoveRevokedCerts", xmlSecKeyDataStoreGetName(store));
            goto done;
        }
    }

    /* now go through all good certs we have and try to verify them */
    for (cur = CERT_LIST_HEAD(good_certs); (!CERT_LIST_END(cur, good_certs)) && (res == NULL); cur = CERT_LIST_NEXT(cur)) {
        CERTCertificate* cert = cur->cert;

        /* if cert is the issuer of any other cert in the list, then it is
         * to be skipped (note that we are using the bigger "certs" list instead of good_certs!) */
        if(xmlSecNssX509StoreFindChildCert(cert, certs) != NULL) {
            /* found a child, skip */
            continue;
        }

        ret = xmlSecNssX509StoreVerifyCert(ctx->certDb, cert, keyInfoCtx, certificateUsageEmailSigner);
        if(ret < 0) {
            /* an internal error (as opposed to a clean "not verified"
             * result): fail the whole verification (the openssl sibling
             * treats it the same way) */
            xmlSecInternalError("xmlSecNssX509StoreVerifyCert", xmlSecKeyDataStoreGetName(store));
            goto done;
        } else if(ret != 1) {
            continue; /* the cert is not verified: try the other certs */
        }

        /* the revocation check above only covered the caller-supplied certs;
         * make sure no certificate in the resolved chain (including
         * intermediate certificates that NSS pulled from the certificate
         * database) is revoked by a store or key-info CRL */
        ret = xmlSecNssX509StoreVerifyChainAgainstCrls(ctx, cert, crls, keyInfoCtx);
        if(ret < 0) {
            /* an internal error (as opposed to a "revoked" result):
             * fail the whole verification (the openssl sibling treats it
             * the same way) */
            xmlSecInternalError("xmlSecNssX509StoreVerifyChainAgainstCrls", xmlSecKeyDataStoreGetName(store));
            goto done;
        } else if(ret != 1) {
            continue; /* a certificate in the chain was revoked */
        }

        /* DONE! */
        res = cert;
    }


done:
    /* SMALL HACK: we are using the fact that NSS implements certs as ref counted objects
     * and CERT_DupCertificate() simply bumps the counter. Otherwise, the "cert"
     * might belong to good_certs and will be destroyed here. But exactly the
     * same pointer is in certs as well so we are good. Otherwise we will need to find
     * a certificate in "certs" that matches "cert" and return that pointer instead.
     */
    if((good_certs != certs) && (good_certs != NULL)) {
        CERT_DestroyCertList(good_certs);
    }
    return(res);
}

/**
 * @brief Adds cert to the trusted or untrusted store.
 * @details Adds trusted (root) or untrusted certificate to the store. On
 * success, ownership of @p cert transfers to the store; on failure the
 * caller retains ownership.
 * @param store the pointer to X509 key data store.
 * @param cert the pointer to NSS X509 certificate.
 * @param type the certificate type (trusted/untrusted).
 * @return 0 on success or a negative value if an error occurs (on failure,
 * the state of the store and the certificate trust is undefined).
 */
int
xmlSecNssX509StoreAdoptCert(xmlSecKeyDataStorePtr store, CERTCertificate* cert, xmlSecKeyDataType type) {
    xmlSecNssX509StoreCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecNssX509StoreId), -1);
    xmlSecAssert2(cert != NULL, -1);

    ctx = xmlSecNssX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->certDb != NULL, -1);

    if(type == xmlSecKeyDataTypeTrusted) {
        SECStatus status;

        /* if requested, mark the certificate as trusted; this is done before
         * adding the cert to the list so that on failure the caller can still
         * safely free the cert (the store does not hold a reference to it yet).
         * Note that the object-signing column (the 3rd one) must use "C"
         * (CERTDB_TRUSTED_CA) as well, because NSS requires that trust flag
         * for the object-signer usage (CERT_TrustFlagsForCACertUsage); "T"
         * (CERTDB_TRUSTED_CLIENT_CA) alone is not sufficient there. */
        CERTCertTrust trust;
        status = CERT_DecodeTrustString(&trust, "TCu,Cu,TCu");
        if(status != SECSuccess) {
            xmlSecNssError("CERT_DecodeTrustString", xmlSecKeyDataStoreGetName(store));
            return(-1);
        }
        status = CERT_ChangeCertTrust(ctx->certDb, cert, &trust);
        if(status != SECSuccess) {
            xmlSecNssError("CERT_ChangeCertTrust", xmlSecKeyDataStoreGetName(store));
            return(-1);
        }
    }

    if(ctx->certsList == NULL) {
        ctx->certsList = CERT_NewCertList();
        if(ctx->certsList == NULL) {
            xmlSecNssError("CERT_NewCertList", xmlSecKeyDataStoreGetName(store));
            return(-1);
        }
    }

    ret = CERT_AddCertToListTail(ctx->certsList, cert);
    if(ret != SECSuccess) {
        xmlSecNssError("CERT_AddCertToListTail", xmlSecKeyDataStoreGetName(store));
        return(-1);
    }

    /* success */
    return(0);
}


/**
 * @brief Adds CRL to the store.
 * @details The store's revocation checking (xmlSecNssX509StoreVerifyKey,
 * xmlSecNssX509StoreVerifyCerts) only validates the CRL time range, not its
 * signature. CRLs added here are assumed to have been verified beforehand;
 * use xmlSecNssX509StoreVerifyCrl() to verify a CRL's signature and validity
 * period before adopting it, otherwise a forged CRL could influence revocation
 * decisions.
 * @param store the pointer to X509 key data store.
 * @param crl the pointer to NSS X509 CRL.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecNssX509StoreAdoptCrl(xmlSecKeyDataStorePtr store, CERTSignedCrl * crl) {
    xmlSecNssX509StoreCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecNssX509StoreId), -1);
    xmlSecAssert2(crl != NULL, -1);

    ctx = xmlSecNssX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);

    ret = xmlSecNssX509CrlListAdoptCrl(&(ctx->crlsList), &(ctx->crlsTail), crl);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssX509CrlListAdoptCrl", xmlSecKeyDataStoreGetName(store));
        return(-1);
    }
    return(0);
}

/* Helper function to verify CRL time validity.
 * Returns 1 if the CRL is valid at the verification time, 0 if it is not yet
 * valid or has expired (not an error: the caller skips the CRL or reports the
 * verification outcome), and a negative value if an error occurs.
 * The out-of-window outcomes are only reported when @p reportErrors is set;
 * the revocation scan (xmlSecNssX509StoreCheckCertAgainstCrl) passes zero,
 * otherwise every out-of-window CRL in the store prints a misleading message.
 * The XMLSEC_KEYINFO_FLAGS_X509DATA_SKIP_TIME_CHECKS flag skips the time
 * window checks altogether (the CRL is then taken as valid). On NSS the
 * flag only affects the CRL time windows: CERT_VerifyCertificate() (used
 * for the certificate path) has no equivalent of openssl's
 * X509_V_FLAG_NO_CHECK_TIME and always enforces the certificate validity
 * window, so a certificate outside its validity window still fails
 * verification even when the flag is set. */
static int
xmlSecNssX509VerifyCRLTimeValidity(const CERTSignedCrl* crl, xmlSecKeyInfoCtxPtr keyInfoCtx, int reportErrors) {
    PRTime verification_time;
    PRTime thisUpdate = 0;
    PRTime nextUpdate = 0;
    SECStatus rv;

    xmlSecAssert2(crl != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* honor the skip-time-checks flag: it covers the CRL time windows as well,
     * the same way the openssl (X509_V_FLAG_NO_CHECK_TIME), gnutls and mscrypto
     * backends skip the CRL time checks */
    if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_SKIP_TIME_CHECKS) != 0) {
        return(1);
    }

    /* Get verification time */
    verification_time = xmlSecNssX509StoreGetVerificationTime(keyInfoCtx);

    /* Get thisUpdate: thisUpdate is a required field in a CRL (RFC 5280) */
    if(crl->crl.lastUpdate.data == NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_DATA, NULL, "CRL is missing the thisUpdate (lastUpdate) field");
        return(-1);
    }
    rv = DER_DecodeTimeChoice(&thisUpdate, &(crl->crl.lastUpdate));
    if(rv != SECSuccess) {
        xmlSecNssError("DER_DecodeTimeChoice(thisUpdate)", NULL);
        return(-1);
    }

    /* Verify thisUpdate <= verification_time */
    if(thisUpdate > verification_time) {
        /* CRL not yet valid: not an error, the caller skips this CRL */
        if(reportErrors != 0) {
            xmlSecOtherError(XMLSEC_ERRORS_R_CRL_NOT_YET_VALID, NULL, NULL);
        }
        return(0);
    }

    /* Get nextUpdate if present */
    if(crl->crl.nextUpdate.data != NULL) {
        rv = DER_DecodeTimeChoice(&nextUpdate, &(crl->crl.nextUpdate));
        if(rv != SECSuccess) {
            xmlSecNssError("DER_DecodeTimeChoice(nextUpdate)", NULL);
            return(-1);
        }

        /* Verify verification_time <= nextUpdate */
        if(verification_time > nextUpdate) {
            /* CRL expired: not an error, the caller skips this CRL */
            if(reportErrors != 0) {
                xmlSecOtherError(XMLSEC_ERRORS_R_CRL_HAS_EXPIRED, NULL, NULL);
            }
            return(0);
        }
    }

    /* Success */
    return(1);
}

/*
 * Checks whether the certificate may be used to sign CRLs.
 * Returns 1 if the keyUsage extension is absent or asserts the cRLSign bit,
 * 0 if the keyUsage extension is present but does not assert cRLSign
 * (RFC 5280 section 6.3.3), or a negative value on error.
 */
static int
xmlSecNssX509CertCanSignCrl(const CERTCertificate* cert) {
    xmlSecAssert2(cert != NULL, -1);

    if(!cert->keyUsagePresent) {
        /* no keyUsage extension: no restriction on the key usage */
        return(1);
    }

    /* cRLSign must be asserted (KU_CRL_SIGN, bit 6 of the keyUsage bit
     * string, RFC 5280 section 4.2.1.3); NSS parses the keyUsage bits into
     * cert->keyUsage when the certificate is decoded (CERT_DecodeDERCertificate) */
    return(((cert->keyUsage & KU_CRL_SIGN) != 0) ? 1 : 0);
}

/* Verifies the CRL signature with a single candidate issuer certificate: the
 * issuer certificate is verified first (chain and validity), then the CRL
 * signature is checked against it. The caller retains ownership of
 * @p issuer_cert. Returns 1 if the CRL signature was verified, 0 if this
 * candidate does not verify the CRL, and a negative value if an error occurs. */
static int
xmlSecNssX509VerifyCRLSignatureWithIssuerCert(
    xmlSecNssX509StoreCtxPtr ctx,
    CERTSignedCrl* crl,
    CERTCertificate* issuer_cert,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    SECStatus rv;
    int64 verificationTime;
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->certDb != NULL, -1);
    xmlSecAssert2(crl != NULL, -1);
    xmlSecAssert2(issuer_cert != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* the issuer cert must be verified itself (chain and validity) before it
     * can be used to verify the CRL signature; it is a CA cert, so use a CA
     * usage that actually verifies the cert chain. certificateUsageVerifyCA
     * must not be used here: NSS skips the key-usage, trust-anchor and chain
     * checks for that usage and only runs the time-validity check, which would
     * defeat this verification. */
    ret = xmlSecNssX509StoreVerifyCert(ctx->certDb, issuer_cert, keyInfoCtx, certificateUsageSSLCA);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssX509StoreVerifyCert", NULL);
        return(-1);
    } else if(ret != 1) {
        /* the issuer cert is not verified, so the CRL signature cannot be verified */
        return(0);
    }

    /* RFC 5280 section 6.3.3: if the keyUsage extension is present in the
     * CRL issuer certificate, the cRLSign bit must be asserted; NSS does not
     * enforce this for certificateUsageSSLCA, so check it explicitly */
    ret = xmlSecNssX509CertCanSignCrl(issuer_cert);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssX509CertCanSignCrl", NULL);
        return(-1);
    } else if(ret != 1) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_CRL_VERIFY_FAILED, NULL,
            "issuer=\"%s\"; cRLSign key usage is not asserted",
            xmlSecErrorsSafeString(issuer_cert->subjectName));
        return(0);
    }

    /* get verification time */
    verificationTime = xmlSecNssX509StoreGetVerificationTime(keyInfoCtx);

    /* Verify the CRL signature */
    rv = CERT_VerifySignedData(&(crl->signatureWrap), issuer_cert, verificationTime, NULL);
    if(rv != SECSuccess) {
        xmlSecNssError("CERT_VerifySignedData", NULL);
        /* Verification failed */
        return(0);
    }

    /* Success: verified */
    return(1);
}

/* Helper function to verify CRL signature: tries every certificate with the
 * CRL issuer's subject name (the store and the NSS database may hold several
 * such certificates, e.g. after a CA rekey) until one verifies the signature */
static int
xmlSecNssX509VerifyCRLSignature(xmlSecNssX509StoreCtxPtr ctx, CERTSignedCrl* crl, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    CERTCertificate* issuer_cert = NULL;
    CERTCertList* db_certs = NULL;
    CERTCertListNode* node;
    int64 verificationTime;
    int ret;
    int res = -1;
    int found = 0;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->certDb != NULL, -1);
    xmlSecAssert2(crl != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    if((crl->crl.derName.data == NULL) || (crl->crl.derName.len <= 0)) {
        xmlSecOtherError(XMLSEC_ERRORS_R_CERT_NOT_FOUND, NULL, "CRL has no issuer name");
        goto done;
    }

    verificationTime = xmlSecNssX509StoreGetVerificationTime(keyInfoCtx);

    /* search in the store's certs list first */
    if(ctx->certsList != NULL) {
        for(node = CERT_LIST_HEAD(ctx->certsList);
            (res != 1) && !CERT_LIST_END(node, ctx->certsList);
            node = CERT_LIST_NEXT(node)) {
            if(node->cert == NULL) {
                continue;
            }
            /* Compare CRL issuer (derName) with certificate subject (derSubject) */
            if(SECITEM_CompareItem(&(crl->crl.derName), &(node->cert->derSubject)) != SECEqual) {
                continue;
            }

            issuer_cert = CERT_DupCertificate(node->cert);
            if(issuer_cert == NULL) {
                xmlSecNssError("CERT_DupCertificate", NULL);
                goto done;
            }
            found = 1;
            ret = xmlSecNssX509VerifyCRLSignatureWithIssuerCert(ctx, crl, issuer_cert, keyInfoCtx);
            if(ret < 0) {
                xmlSecInternalError("xmlSecNssX509VerifyCRLSignatureWithIssuerCert", NULL);
                goto done;
            } else if(ret == 1) {
                res = 1; /* the CRL signature was verified */
            } else {
                /* this candidate does not verify the CRL signature, try the next one */
                CERT_DestroyCertificate(issuer_cert);
                issuer_cert = NULL;
            }
        }
    }

    /* if the store's certs did not verify the CRL signature, try the
     * certificates from the NSS database with the same subject name */
    if(res != 1) {
        db_certs = CERT_CreateSubjectCertList(NULL, ctx->certDb, &(crl->crl.derName),
            verificationTime, PR_FALSE);
        if(db_certs != NULL) {
            for(node = CERT_LIST_HEAD(db_certs);
                (res != 1) && !CERT_LIST_END(node, db_certs);
                node = CERT_LIST_NEXT(node)) {
                if(node->cert == NULL) {
                    continue;
                }

                issuer_cert = CERT_DupCertificate(node->cert);
                if(issuer_cert == NULL) {
                    xmlSecNssError("CERT_DupCertificate", NULL);
                    goto done;
                }
                found = 1;
                ret = xmlSecNssX509VerifyCRLSignatureWithIssuerCert(ctx, crl, issuer_cert, keyInfoCtx);
                if(ret < 0) {
                    xmlSecInternalError("xmlSecNssX509VerifyCRLSignatureWithIssuerCert", NULL);
                    goto done;
                } else if(ret == 1) {
                    res = 1; /* the CRL signature was verified */
                } else {
                    /* this candidate does not verify the CRL signature, try the next one */
                    CERT_DestroyCertificate(issuer_cert);
                    issuer_cert = NULL;
                }
            }
        }
    }

    if(res != 1) {
        if(found == 0) {
            /* no issuer certificate was found at all: report it but treat the
               CRL as not verified (res = 0), not as an internal error, so that
               a CRL whose issuer is simply not available does not abort the
               whole verification (matching the OpenSSL backend and the
               documented return contract) */
            xmlSecOtherError(XMLSEC_ERRORS_R_CERT_NOT_FOUND, NULL, "CRL issuer certificate not found");
        }
        res = 0; /* none of the issuer certificates (if any) verified the CRL signature */
    }

done:
    if(issuer_cert != NULL) {
        CERT_DestroyCertificate(issuer_cert);
    }
    if(db_certs != NULL) {
        CERT_DestroyCertList(db_certs);
    }
    return(res);
}

/**
 * @brief Verifies @p crl by checking its signature and validity period.
 * @param store the pointer to X509 key data store.
 * @param crl the CRL to verify.
 * @param keyInfoCtx the key info context for verification parameters.
 *
 * 1. Signature is valid (signed by one of the issuer certs found in the store
 *    or in the NSS database)
 * 2. thisUpdate <= verification_time <= nextUpdate
 *
 * @return 1 if verified, 0 if not verified, or a negative value on error.
 */
int
xmlSecNssX509StoreVerifyCrl(xmlSecKeyDataStorePtr store, CERTSignedCrl* crl,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlSecNssX509StoreCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecNssX509StoreId), -1);
    xmlSecAssert2(crl != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* do we even need to verify the CRL? */
    if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_DONT_VERIFY_CERTS) != 0) {
        return(1);
    }

    ctx = xmlSecNssX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);

    /* Verify time validity first (fast check) */
    ret = xmlSecNssX509VerifyCRLTimeValidity(crl, keyInfoCtx, 1);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssX509VerifyCRLTimeValidity", xmlSecKeyDataStoreGetName(store));
        return(-1);
    } else if(ret != 1) {
        /* Time validity check failed */
        return(0);
    }

    /* Verify CRL signature (slower check) */
    ret = xmlSecNssX509VerifyCRLSignature(ctx, crl, keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssX509VerifyCRLSignature", xmlSecKeyDataStoreGetName(store));
        return(-1);
    } else if(ret != 1) {
        /* Signature verification failed */
        return(0);
    }

    /* Success */
    return(1);
}

static int
xmlSecNssX509StoreInitialize(xmlSecKeyDataStorePtr store) {
    xmlSecNssX509StoreCtxPtr ctx;
    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecNssX509StoreId), -1);

    ctx = xmlSecNssX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);

    memset(ctx, 0, sizeof(xmlSecNssX509StoreCtx));

    ctx->certDb = CERT_GetDefaultCertDB();
    if(ctx->certDb == NULL) {
        xmlSecNssError("CERT_GetDefaultCertDB", xmlSecKeyDataStoreGetName(store));
        return(-1);
    }

    /* success */
    return(0);
}

static void
xmlSecNssX509StoreFinalize(xmlSecKeyDataStorePtr store) {
    xmlSecNssX509StoreCtxPtr ctx;
    xmlSecAssert(xmlSecKeyDataStoreCheckId(store, xmlSecNssX509StoreId));

    ctx = xmlSecNssX509StoreGetCtx(store);
    xmlSecAssert(ctx != NULL);

    if (ctx->certsList) {
        CERT_DestroyCertList(ctx->certsList);
        ctx->certsList = NULL;
    }
    if (ctx->crlsList != NULL) {
        xmlSecNssX509CrlListDestroy(ctx->crlsList);
        ctx->crlsList = NULL;
    }

    memset(ctx, 0, sizeof(xmlSecNssX509StoreCtx));
}


/******************************************************************************
 *
 * Low-level x509 functions
 *
 *****************************************************************************/
static CERTName *
xmlSecNssGetCertName(const xmlChar * name) {
    xmlChar *name2;
    xmlChar *p;
    xmlChar *cursor;
    CERTName *res;

    xmlSecAssert2(name != NULL, NULL);

    /* nss doesn't support emailAddress (see https://bugzilla.mozilla.org/show_bug.cgi?id=561689)
     * This code is not bullet proof and may produce incorrect results if someone has
     * "emailAddress=" string in one of the fields, but it is the best I can suggest to fix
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
        memcpy(p, "           E=", 13);
        cursor = p + 13;
    }
    res = CERT_AsciiToName((char*)name2);
    if (res == NULL) {
        xmlSecNssError2("CERT_AsciiToName", NULL, "name2=\"%s\"", xmlSecErrorsSafeString((char*)name2));
        xmlFree(name2);
        return(NULL);
    }

    xmlFree(name2);
    return(res);
}

static CERTCertificate*
xmlSecNssX509FindCert(CERTCertList* certsList, xmlSecNssX509FindCertCtxPtr findCertCtx) {
    CERTCertificate * cert = NULL;
    int ret;

    /* certsList can be NULL */
    xmlSecAssert2(findCertCtx != NULL, NULL);
    xmlSecAssert2(findCertCtx->certDb != NULL, NULL);

    /* try to search in our list - NSS doesn't update its cache correctly
     * when new certs are added https://bugzilla.mozilla.org/show_bug.cgi?id=211051
     */
    if(certsList != NULL) {
        CERTCertListNode* curCertNode;

        for(curCertNode = CERT_LIST_HEAD(certsList);
            (cert == NULL) && !CERT_LIST_END(curCertNode, certsList) &&
            (curCertNode != NULL);
            curCertNode = CERT_LIST_NEXT(curCertNode)
        ) {
            if(curCertNode->cert == NULL) {
                continue;
            }
            ret = xmlSecNssX509FindCertCtxMatch(findCertCtx, curCertNode->cert);
            if(ret < 0) {
                xmlSecInternalError("xmlSecNssX509FindCertCtxMatch", NULL);
                return(NULL);
            } else if(ret == 1) {
                cert = CERT_DupCertificate(curCertNode->cert);
                if(cert == NULL) {
                    xmlSecNssError("CERT_DupCertificate", NULL);
                    return(NULL);
                }
                return(cert);
            }
        }
    }

    /* search in the NSS DB */

    /* search by subject name if available */
    if ((cert == NULL) && (findCertCtx->subjectNameItem != NULL)) {
        cert = CERT_FindCertByName(findCertCtx->certDb, findCertCtx->subjectNameItem);
    }

    /* search by issuer name+serial if available */
    if((cert == NULL) && (findCertCtx->issuerAndSNInitialized == 1)) {
        cert = CERT_FindCertByIssuerAndSN(findCertCtx->certDb, &(findCertCtx->issuerAndSN));
    }

    /* search by SKI if available */
    if((cert == NULL) && (findCertCtx->skiItem.data != NULL) && (findCertCtx->skiItem.len > 0)) {
        cert = CERT_FindCertBySubjectKeyID(findCertCtx->certDb, &(findCertCtx->skiItem));
    }

    /* done */
    return(cert);
}

xmlSecKeyPtr
xmlSecNssX509FindKeyByValue(CERTCertDBHandle *certDb, xmlSecPtrListPtr keysList, xmlSecKeyX509DataValuePtr x509Value) {
    xmlSecNssX509FindCertCtx findCertCtx;
    xmlSecSize keysListSize, ii;
    xmlSecKeyPtr res = NULL;
    int ret;

    xmlSecAssert2(certDb != NULL, NULL);
    xmlSecAssert2(keysList != NULL, NULL);
    xmlSecAssert2(x509Value != NULL, NULL);

    ret = xmlSecNssX509FindCertCtxInitializeFromValue(&findCertCtx, certDb, x509Value);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssX509FindCertCtxInitializeFromValue", NULL);
        xmlSecNssX509FindCertCtxFinalize(&findCertCtx);
        return(NULL);
    }

    keysListSize = xmlSecPtrListGetSize(keysList);
    for(ii = 0; ii < keysListSize; ++ii) {
        xmlSecKeyPtr key;
        xmlSecKeyDataPtr keyData;
        CERTCertificate* keyCert;

        /* get key's cert from x509 key data */
        key = (xmlSecKeyPtr)xmlSecPtrListGetItem(keysList, ii);
        if(key == NULL) {
            continue;
        }
        keyData = xmlSecKeyDataListGet(key, xmlSecNssKeyDataX509Id);
        if(keyData == NULL) {
            continue;
        }
        keyCert = xmlSecNssKeyDataX509GetKeyCert(keyData);
        if(keyCert == NULL) {
            continue;
        }

        /* does it match? */
        ret = xmlSecNssX509FindCertCtxMatch(&findCertCtx, keyCert);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNssX509FindCertCtxMatch", NULL);
            xmlSecNssX509FindCertCtxFinalize(&findCertCtx);
            return(NULL);
        } else if(ret == 1) {
            res = key;
            break;
        }
    }

    /* done */
    xmlSecNssX509FindCertCtxFinalize(&findCertCtx);
    return(res);
}

/******************************************************************************
 *
 * xmlSecNssX509FindCertCtx
 *
 *****************************************************************************/
static int
xmlSecNssX509SerialNumberRead(const xmlChar *str, SECItem *res, PLArenaPool *arena) {
    xmlSecByte buf[XMLSEC_X509_MAX_SERIAL_NUMBER_BYTES + 1];
    xmlSecSize written = 0;
    unsigned int uwritten;
    int ret;

    xmlSecAssert2(str != NULL, -1);
    xmlSecAssert2(res != NULL, -1);
    xmlSecAssert2(arena != NULL, -1);

    ret = xmlSecX509SerialNumberRead(str, buf, sizeof(buf), &written);
    if(ret < 0) {
        xmlSecInternalError("xmlSecX509SerialNumberRead", NULL);
        return(-1);
    }
    xmlSecAssert2(written > 0, -1);
    XMLSEC_SAFE_CAST_SIZE_TO_UINT(written, uwritten, return(-1), NULL);

    res->data = (unsigned char *)PORT_ArenaAlloc(arena, uwritten);
    if(res->data == NULL) {
        xmlSecNssError("PORT_ArenaAlloc", NULL);
        return(-1);
    }

    memcpy(res->data, buf, written);
    res->len = uwritten;
    res->type = siBuffer;
    return(0);
}

int xmlSecNssX509FindCertCtxInitialize(
    xmlSecNssX509FindCertCtxPtr ctx,
    CERTCertDBHandle *certDb,
    const xmlChar *subjectName,
    const xmlChar *issuerName, const xmlChar *issuerSerial,
    xmlSecByte * ski, xmlSecSize skiSize
) {
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(certDb != NULL, -1);

    memset(ctx, 0, sizeof(*ctx));
    ctx->certDb = certDb;

    /* ski (easy first) */
    if((ski != NULL) && (skiSize > 0)) {
        ctx->skiItem.type = siBuffer;
        ctx->skiItem.data = ski;
        XMLSEC_SAFE_CAST_SIZE_TO_UINT(skiSize, ctx->skiItem.len, return(-1), NULL);
    }

    ctx->arena = PORT_NewArena(DER_DEFAULT_CHUNKSIZE);
    if (ctx->arena == NULL) {
        xmlSecNssError("PORT_NewArena", NULL);
        xmlSecNssX509FindCertCtxFinalize(ctx);
        return(-1);
    }

    /* subject name */
    if(subjectName != NULL) {
        ctx->subjectName = xmlSecNssGetCertName(subjectName);
        if(ctx->subjectName == NULL) {
            xmlSecInternalError2("xmlSecNssGetCertName", NULL,
                "subjectName=%s", xmlSecErrorsSafeString(subjectName));
            xmlSecNssX509FindCertCtxFinalize(ctx);
            return(-1);
        }
        ctx->subjectNameItem = SEC_ASN1EncodeItem(ctx->arena, NULL, (void *)ctx->subjectName, SEC_ASN1_GET(CERT_NameTemplate));
        if (ctx->subjectNameItem == NULL) {
            xmlSecNssError2("SEC_ASN1EncodeItem(subjectName)", NULL,
                "subjectName=%s", xmlSecErrorsSafeString(subjectName));
            xmlSecNssX509FindCertCtxFinalize(ctx);
            return(-1);
        }
    }

    /* issuer name + serial  */
    if((issuerName != NULL) && (issuerSerial != NULL)) {
        memset(&ctx->issuerAndSN, 0, sizeof(ctx->issuerAndSN));

        ctx->issuerName = xmlSecNssGetCertName(issuerName);
        if(ctx->issuerName == NULL) {
            xmlSecInternalError2("xmlSecNssGetCertName", NULL,
                "issuerName=%s", xmlSecErrorsSafeString(issuerName));
            xmlSecNssX509FindCertCtxFinalize(ctx);
            return(-1);
        }
        ctx->issuerNameItem = SEC_ASN1EncodeItem(ctx->arena, NULL, (void *)ctx->issuerName, SEC_ASN1_GET(CERT_NameTemplate));
        if (ctx->issuerNameItem == NULL) {
            xmlSecNssError2("SEC_ASN1EncodeItem(issuerName)", NULL,
                "issuerName=%s", xmlSecErrorsSafeString(issuerName));
            xmlSecNssX509FindCertCtxFinalize(ctx);
            return(-1);
        }
        ctx->issuerAndSN.derIssuer.type = ctx->issuerNameItem->type;
        ctx->issuerAndSN.derIssuer.data = ctx->issuerNameItem->data;
        ctx->issuerAndSN.derIssuer.len  = ctx->issuerNameItem->len;

        ret = xmlSecNssX509SerialNumberRead(issuerSerial, &(ctx->issuerAndSN.serialNumber), ctx->arena);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNssX509SerialNumberRead", NULL);
            xmlSecNssX509FindCertCtxFinalize(ctx);
            return(-1);
        }
        ctx->issuerAndSNInitialized = 1;
    }

    /* done! */
    return(0);
}

int
xmlSecNssX509FindCertCtxInitializeFromValue(
    xmlSecNssX509FindCertCtxPtr ctx,
    CERTCertDBHandle *certDb,
    xmlSecKeyX509DataValuePtr x509Value
) {
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(certDb != NULL, -1);
    xmlSecAssert2(x509Value != NULL, -1);

    ret = xmlSecNssX509FindCertCtxInitialize(ctx,
                certDb,
                x509Value->subject,
                x509Value->issuerName, x509Value->issuerSerial,
                xmlSecBufferGetData(&(x509Value->ski)), xmlSecBufferGetSize(&(x509Value->ski))
    );
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssX509FindCertCtxInitialize", NULL);
        xmlSecNssX509FindCertCtxFinalize(ctx);
        return(-1);
    }

    if((!xmlSecBufferIsEmpty(&(x509Value->digest))) && (x509Value->digestAlgorithm != NULL)) {
        xmlSecSize digestSize;

        ctx->digestValue = xmlSecBufferGetData(&(x509Value->digest));
        digestSize = xmlSecBufferGetSize(&(x509Value->digest));
        XMLSEC_SAFE_CAST_SIZE_TO_UINT(digestSize, ctx->digestLen, { xmlSecNssX509FindCertCtxFinalize(ctx); return(-1); }, NULL);

        ctx->digestAlg = xmlSecNssGetDigestFromHref(x509Value->digestAlgorithm);
        if(ctx->digestAlg == SEC_OID_UNKNOWN) {
            xmlSecInternalError("xmlSecNssGetDigestFromHref", NULL);
            xmlSecNssX509FindCertCtxFinalize(ctx);
            return(-1);
        }
    }

    return(0);
}

void
xmlSecNssX509FindCertCtxFinalize(xmlSecNssX509FindCertCtxPtr ctx) {
    xmlSecAssert(ctx != NULL);

    if(ctx->subjectName != NULL) {
        CERT_DestroyName(ctx->subjectName);
    }
    if(ctx->issuerName != NULL) {
        CERT_DestroyName(ctx->issuerName);
    }
    if (ctx->arena != NULL) {
        PORT_FreeArena(ctx->arena, PR_FALSE);
    }
    memset(ctx, 0, sizeof(*ctx));
}

/* returns 1 for match, 0 for no match (or the criterion is not set), and a negative value if an error occurs */
static int
xmlSecNssX509MatchBySubjectName(xmlSecNssX509FindCertCtxPtr ctx, CERTCertificate* cert) {
    xmlSecAssert2(cert != NULL, -1);

    if(ctx->subjectNameItem == NULL) {
        /* the criterion is not set */
        return(0);
    }

    if(SECITEM_ItemsAreEqual(&(cert->derSubject), ctx->subjectNameItem)) {
        /* found a match */
        return(1);
    }

    /* no match */
    return(0);
}

/* Compares two DER integer values (certificate serial numbers) ignoring any
 * redundant leading zero bytes, so a non-minimally encoded serial still matches
 * its minimal encoding. Serial numbers are non-negative, so stripping the
 * leading zero bytes from both values and comparing the remainders (where an
 * empty remainder means zero) is a correct numeric comparison.
 * Returns 1 for match, 0 for no match. */
static int
xmlSecNssX509SerialNumbersAreEqual(const SECItem *aa, const SECItem *bb) {
    unsigned int ia = 0;
    unsigned int ib = 0;
    unsigned int la;
    unsigned int lb;

    xmlSecAssert2(aa != NULL, 0);
    xmlSecAssert2((aa->data != NULL) || (aa->len == 0), 0);
    xmlSecAssert2(bb != NULL, 0);
    xmlSecAssert2((bb->data != NULL) || (bb->len == 0), 0);

    /* skip redundant leading zero bytes */
    while((ia < aa->len) && (aa->data[ia] == 0x00)) {
        ++ia;
    }
    while((ib < bb->len) && (bb->data[ib] == 0x00)) {
        ++ib;
    }
    la = aa->len - ia;
    lb = bb->len - ib;
    if(la != lb) {
        return(0);
    }
    if(la == 0) {
        /* both values are zero */
        return(1);
    }
    return(memcmp(aa->data + ia, bb->data + ib, (size_t)la) == 0) ? 1 : 0;
}

/* returns 1 for match, 0 for no match (or the criterion is not set), and a negative value if an error occurs */
static int
xmlSecNssX509MatchByIssuer(xmlSecNssX509FindCertCtxPtr ctx, CERTCertificate* cert) {
    xmlSecAssert2(cert != NULL, -1);

    if(ctx->issuerAndSNInitialized == 0) {
        /* the criterion is not set */
        return(0);
    }

    if (
        SECITEM_ItemsAreEqual(&(cert->derIssuer), &(ctx->issuerAndSN.derIssuer)) &&
        xmlSecNssX509SerialNumbersAreEqual(&(cert->serialNumber), &(ctx->issuerAndSN.serialNumber))
    ) {
        /* found a match */
        return(1);
    }

    /* no match */
    return(0);
}

/* returns 1 for match, 0 for no match (or the criterion is not set), and a negative value if an error occurs */
static int
xmlSecNssX509MatchBySki(xmlSecNssX509FindCertCtxPtr ctx, CERTCertificate* cert) {
    SECStatus status;
    SECItem tmpitem;

    xmlSecAssert2(cert != NULL, -1);

    if( (ctx->skiItem.data == NULL) || (ctx->skiItem.len <= 0)) {
        /* the criterion is not set */
        return(0);
    }

    memset(&tmpitem, 0, sizeof(tmpitem));
    status = CERT_FindSubjectKeyIDExtension(cert, &tmpitem);
    if(status != SECSuccess) {
        /* the certificate has no SubjectKeyIdentifier extension, so it cannot match */
        return(0);
    }

    if((tmpitem.len != ctx->skiItem.len) || (memcmp(tmpitem.data, ctx->skiItem.data, ctx->skiItem.len) != 0)) {
        /* no match */
        SECITEM_FreeItem(&tmpitem, PR_FALSE);
        return(0);
    }
    SECITEM_FreeItem(&tmpitem, PR_FALSE);

    /* found a match */
    return(1);
}

/* returns 1 for match, 0 for no match (or the criterion is not set), and a negative value if an error occurs */
static int
xmlSecNssX509MatchByDigest(xmlSecNssX509FindCertCtxPtr ctx, CERTCertificate* cert) {
    xmlSecByte digest[XMLSEC_NSS_MAX_DIGEST_SIZE];
    unsigned int digestLen;
    SECStatus status;

    xmlSecAssert2(cert != NULL, -1);

    if(
        (ctx->digestAlg == SEC_OID_UNKNOWN) || (ctx->digestValue == NULL) || (ctx->digestLen <= 0) ||
        (cert->derCert.type != siBuffer) || (cert->derCert.data == NULL) || (cert->derCert.len <= 0)
    ) {
        /* the criterion is not set or the certificate DER is not available */
        return(0);
    }

    digestLen = HASH_ResultLenByOidTag(ctx->digestAlg);
    if((digestLen == 0) || (digestLen > sizeof(digest))) {
        xmlSecNssError3("HASH_ResultLenByOidTag", NULL,
            "digestAlgOid=%d; len=%u", (int)ctx->digestAlg, digestLen);
        return(-1);
    }
    status = PK11_HashBuf(ctx->digestAlg, digest, cert->derCert.data, (PRInt32)cert->derCert.len);
    if (status != SECSuccess) {
        xmlSecNssError2("PK11_HashBuf(cert->derCert)", NULL,
            "digestAlgOid=%d", (int)ctx->digestAlg);
        return(-1);
    }

    if((digestLen != ctx->digestLen) || (memcmp(digest, ctx->digestValue, ctx->digestLen) != 0)) {
        /* no match */
        return(0);
    }

    /* found a match */
    return(1);
}

/* returns 1 for match, 0 for no match, and a negative value if an error occurs */
int
xmlSecNssX509FindCertCtxMatch(xmlSecNssX509FindCertCtxPtr ctx, CERTCertificate* cert) {
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(cert != NULL, -1);

    /* try all criteria and match on any one of them */

    ret = xmlSecNssX509MatchBySubjectName(ctx, cert);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssX509MatchBySubjectName", NULL);
        return(-1);
    } else if(ret == 1) {
        /* found a match */
        return(1);
    }

    ret = xmlSecNssX509MatchByIssuer(ctx, cert);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssX509MatchByIssuer", NULL);
        return(-1);
    } else if(ret == 1) {
        /* found a match */
        return(1);
    }

    ret = xmlSecNssX509MatchBySki(ctx, cert);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssX509MatchBySki", NULL);
        return(-1);
    } else if(ret == 1) {
        /* found a match */
        return(1);
    }

    ret = xmlSecNssX509MatchByDigest(ctx, cert);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssX509MatchByDigest", NULL);
        return(-1);
    } else if(ret == 1) {
        /* found a match */
        return(1);
    }

    /* not found */
    return(0);
}

#else /* XMLSEC_NO_X509 */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* XMLSEC_NO_X509 */
