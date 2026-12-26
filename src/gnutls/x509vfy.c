/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_gnutls_x509
 * @brief X509 certificates verification support functions for GnuTLS.
 */
#include "globals.h"

#ifndef XMLSEC_NO_X509

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/private/keyinfo.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/private/base64.h>
#include <xmlsec/errors.h>
#include <xmlsec/private.h>
#include <xmlsec/private/keydata.h>

#include <xmlsec/gnutls/crypto.h>
#include <xmlsec/gnutls/x509.h>

#include "private.h"
#include "../cast_helpers.h"

/******************************************************************************
 *
 * Internal GnuTLS X509 store CTX
 *
 *****************************************************************************/
typedef struct _xmlSecGnuTLSX509StoreCtx                xmlSecGnuTLSX509StoreCtx,
                                                        *xmlSecGnuTLSX509StoreCtxPtr;
struct _xmlSecGnuTLSX509StoreCtx {
    xmlSecPtrList certsTrusted;
    xmlSecPtrList certsUntrusted;
    xmlSecPtrList crls;
};

/******************************************************************************
 *
 * xmlSecGnuTLSKeyDataStoreX509Id:
 *
 *****************************************************************************/
XMLSEC_KEY_DATA_STORE_DECLARE(GnuTLSX509Store, xmlSecGnuTLSX509StoreCtx)
#define xmlSecGnuTLSX509StoreSize XMLSEC_KEY_DATA_STORE_SIZE(GnuTLSX509Store)

static int              xmlSecGnuTLSX509StoreInitialize                 (xmlSecKeyDataStorePtr store);
static void             xmlSecGnuTLSX509StoreFinalize                   (xmlSecKeyDataStorePtr store);

static xmlSecKeyDataStoreKlass xmlSecGnuTLSX509StoreKlass = {
    sizeof(xmlSecKeyDataStoreKlass),
    xmlSecGnuTLSX509StoreSize,

    /* data */
    xmlSecNameX509Store,                        /* const xmlChar* name; */

    /* constructors/destructor */
    xmlSecGnuTLSX509StoreInitialize,            /* xmlSecKeyDataStoreInitializeMethod initialize; */
    xmlSecGnuTLSX509StoreFinalize,              /* xmlSecKeyDataStoreFinalizeMethod finalize; */

    /* reserved for the future */
    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

static gnutls_x509_crt_t    xmlSecGnuTLSX509FindCert                    (xmlSecPtrListPtr certs,
                                                                         xmlSecGnuTLSX509FindCertCtxPtr findCertCtx);
static gnutls_x509_crt_t    xmlSecGnuTLSX509FindSignedCert              (xmlSecPtrListPtr certs,
                                                                         gnutls_x509_crt_t cert);
static gnutls_x509_crt_t    xmlSecGnuTLSX509FindSignerCert              (xmlSecPtrListPtr certs,
                                                                         gnutls_x509_crt_t cert);
static int                  xmlSecGnuTLSX509CertAkiMatchesSki           (gnutls_x509_crt_t cert,
                                                                         gnutls_x509_crt_t issuer);
static int                  xmlSecGnuTLSX509StoreVerifyCert             (xmlSecGnuTLSX509StoreCtxPtr ctx,
                                                                         gnutls_x509_crt_t* certs_chain,
                                                                         xmlSecSize certs_chain_size,
                                                                         gnutls_x509_crt_t* trusted,
                                                                         xmlSecSize trusted_size,
                                                                         gnutls_x509_crl_t* crls,
                                                                         xmlSecSize crls_size,
                                                                         const xmlSecKeyInfoCtx* keyInfoCtx);
static int                  xmlSecGnuTLSX509StoreVerifyCrlInternal      (xmlSecKeyDataStorePtr store,
                                                                         gnutls_x509_crl_t crl,
                                                                         xmlSecPtrListPtr extra_certs,
                                                                         const xmlSecKeyInfoCtx* keyInfoCtx);


/**
 * @brief The GnuTLS X509 certificates key data store klass.
 * @return pointer to GnuTLS X509 certificates key data store klass.
 */
xmlSecKeyDataStoreId
xmlSecGnuTLSX509StoreGetKlass(void) {
    return(&xmlSecGnuTLSX509StoreKlass);
}

gnutls_x509_crt_t
xmlSecGnuTLSX509StoreFindCertByValue(xmlSecKeyDataStorePtr store, xmlSecKeyX509DataValuePtr x509Value) {
    xmlSecGnuTLSX509StoreCtxPtr ctx;
    xmlSecGnuTLSX509FindCertCtx findCertCtx;
    int ret;
    gnutls_x509_crt_t res = NULL;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecGnuTLSX509StoreId), NULL);

    ctx = xmlSecGnuTLSX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, NULL);

    ret = xmlSecGnuTLSX509FindCertCtxInitializeFromValue(&findCertCtx, x509Value);
    if(ret < 0) {
        xmlSecInternalError("xmlSecGnuTLSX509FindCertCtxInitializeFromValue", NULL);
        xmlSecGnuTLSX509FindCertCtxFinalize(&findCertCtx);
        return(NULL);
    }

    res = xmlSecGnuTLSX509FindCert(&(ctx->certsTrusted), &findCertCtx);
    if(res == NULL) {
        res = xmlSecGnuTLSX509FindCert(&(ctx->certsUntrusted), &findCertCtx);
    }

    /* done */
    xmlSecGnuTLSX509FindCertCtxFinalize(&findCertCtx);
    return(res);
}

xmlSecKeyPtr
xmlSecGnuTLSX509FindKeyByValue(xmlSecPtrListPtr keysList, xmlSecKeyX509DataValuePtr x509Value) {
    xmlSecGnuTLSX509FindCertCtx findCertCtx;
    xmlSecSize keysListSize, ii;
    xmlSecKeyPtr res = NULL;
    int ret;

    xmlSecAssert2(keysList != NULL, NULL);
    xmlSecAssert2(x509Value != NULL, NULL);

    ret = xmlSecGnuTLSX509FindCertCtxInitializeFromValue(&findCertCtx, x509Value);
    if(ret < 0) {
        xmlSecInternalError("xmlSecGnuTLSX509FindCertCtxInitializeFromValue", NULL);
        xmlSecGnuTLSX509FindCertCtxFinalize(&findCertCtx);
        return(NULL);
    }

    keysListSize = xmlSecPtrListGetSize(keysList);
    for(ii = 0; ii < keysListSize; ++ii) {
        xmlSecKeyPtr key;
        xmlSecKeyDataPtr keyData;
        gnutls_x509_crt_t keyCert;

        /* get key's cert from x509 key data */
        key = (xmlSecKeyPtr)xmlSecPtrListGetItem(keysList, ii);
        if(key == NULL) {
            continue;
        }
        keyData = xmlSecKeyGetData(key, xmlSecGnuTLSKeyDataX509Id);
        if(keyData == NULL) {
            continue;
        }
        keyCert = xmlSecGnuTLSKeyDataX509GetKeyCert(keyData);
        if(keyCert == NULL) {
            continue;
        }

        /* does it match? */
        ret = xmlSecGnuTLSX509FindCertCtxMatch(&findCertCtx, keyCert);
        if(ret < 0) {
            xmlSecInternalError("xmlSecGnuTLSX509FindCertCtxMatch", NULL);
            xmlSecGnuTLSX509FindCertCtxFinalize(&findCertCtx);
            return(NULL);
        } else if(ret == 1) {
            res = key;
            break;
        }
    }

    /* done */
    xmlSecGnuTLSX509FindCertCtxFinalize(&findCertCtx);
    return(res);
}

static int
xmlSecGnuTLSX509CheckCrtTime(const gnutls_x509_crt_t cert, time_t ts) {
    time_t notValidBefore, notValidAfter;
    xmlChar * subject = NULL;

    xmlSecAssert2(cert != NULL, -1);
    xmlSecAssert2(ts >= 0, -1);

    /* get expiration times */
    notValidBefore = gnutls_x509_crt_get_activation_time(cert);
    if(notValidBefore == (time_t)-1) {
        xmlSecInternalError("gnutls_x509_crt_get_activation_time (failed to get certificate activation time)",
            NULL);
        return(-1);
    }
    notValidAfter = gnutls_x509_crt_get_expiration_time(cert);
    if(notValidAfter == (time_t)-1) {
        xmlSecInternalError("gnutls_x509_crt_get_expiration_time (failed to get certificate expiration time)",
            NULL);
        return(-1);
    }

    /* check */
    if(ts < notValidBefore) {
        /* certificate is not yet valid; log the subject to identify it */
        subject = xmlSecGnuTLSX509CertGetSubjectDN(cert);
        xmlSecOtherError2(XMLSEC_ERRORS_R_CERT_NOT_YET_VALID, NULL,
            "subject=%s", xmlSecErrorsSafeString(subject));
        xmlFree(subject);
        return(0);
    }
    if(ts > notValidAfter) {
        /* certificate has expired; log the subject to identify it */
        subject = xmlSecGnuTLSX509CertGetSubjectDN(cert);
        xmlSecOtherError2(XMLSEC_ERRORS_R_CERT_HAS_EXPIRED, NULL,
            "subject=%s", xmlSecErrorsSafeString(subject));
        xmlFree(subject);
        return(0);
    }

    /* good! */
    return(1);
}


static int
xmlSecGnuTLSX509CheckCrtsTime(const gnutls_x509_crt_t * cert_list, xmlSecSize cert_list_size, time_t ts) {
    xmlSecSize ii;
    int ret;

    xmlSecAssert2(cert_list != NULL, -1);

    for(ii = 0; ii < cert_list_size; ++ii) {
        const gnutls_x509_crt_t cert = cert_list[ii];
        if(cert == NULL) {
            continue;
        }

        ret = xmlSecGnuTLSX509CheckCrtTime(cert, ts);
        if(ret < 0) {
            xmlSecInternalError("xmlSecGnuTLSX509CheckCrtTime", NULL);
            return(-1);
        } else if(ret == 0) {
            /* cert not valid yet or expired */
            return(0);
        }
    }

    /* GOOD! */
    return(1);
}

/**
 * @brief Checks that the trust anchor(s) of @p certs_chain are time valid at @p ts.
 *
 * The anchor(s) checked here are the trusted certs that issued the topmost
 * chain cert (as determined by gnutls_x509_crt_check_issuer()). A self-signed
 * last chain cert is ignored, matching GnuTLS, which drops it before
 * verifying the chain against the trusted list. The rest of the trusted store
 * is irrelevant to this chain and is not checked: an unrelated expired or
 * future-dated cert in the store must not break the verification of a valid
 * chain.
 *
 * Remaining limitations:
 * - gnutls_x509_crt_check_issuer() matches only on the raw DN and AKI/SKI (a
 *   missing AKI in the chain cert or a missing SKI in the trusted cert counts
 *   as a match) and does not verify signatures, so a same-DN different-key
 *   decoy in the trusted store cannot be ruled out when the AKI/SKI pair is
 *   absent: if such a decoy is time valid at @p ts, it would keep the chain
 *   accepted even when the actual signer is not. Ruling it out would require
 *   verifying the topmost chain cert signature against each candidate anchor.
 * - GnuTLS may also anchor the chain via its name+key chain-truncation path
 *   (a trusted cert sharing a subject DN and public key with a non-topmost
 *   chain cert, e.g. a CA upgraded from intermediate CA to self-signed CA;
 *   see _gnutls_check_if_same_key() in lib/x509/verify.c), which
 *   gnutls_x509_crt_check_issuer() does not match. Such an anchor is
 *   therefore not collected here and is not time checked. Reproducing that
 *   path would require comparing raw SPKI blobs, which GnuTLS does not
 *   expose: its public API has no accessor for the raw subjectPublicKeyInfo
 *   of a certificate.
 *
 * Both limitations only matter for a non-default verification time (@p ts
 * comes from keyInfoCtx->certsVerificationTime; the function is not called
 * when GnuTLS performs its own time checks) and require the relevant cert to
 * be loaded in the operator-managed trusted store.
 *
 * @return 1 if at least one anchor cert is time valid (or no anchor was found
 * in the trusted store), 0 if no anchor cert is time valid, or a negative value
 * if an error occurs.
 */
static int
xmlSecGnuTLSX509CheckChainAnchorTime(
    const gnutls_x509_crt_t* trusted, xmlSecSize trusted_size,
    const gnutls_x509_crt_t* certs_chain, xmlSecSize certs_chain_size,
    time_t ts
) {
    gnutls_x509_crt_t* anchors = NULL;
    xmlSecSize anchorsSize = 0;
    xmlSecSize topmostIndex;
    xmlSecSize ii;
    int res = -1;

    xmlSecAssert2(certs_chain != NULL, -1);
    xmlSecAssert2(certs_chain_size >= 1, -1);
    if(certs_chain[certs_chain_size - 1] == NULL) {
        xmlSecInternalError("topmost chain cert is NULL", NULL);
        return(-1);
    }
    topmostIndex = certs_chain_size - 1;

    /* GnuTLS drops a self-signed last certificate before verifying the chain
     * against the trusted list (see _gnutls_verify_crt_status() in
     * lib/x509/verify.c): search for the anchors of the new topmost cert in
     * that case */
    if((certs_chain_size > 1) &&
       (gnutls_x509_crt_check_issuer(certs_chain[certs_chain_size - 1],
                                     certs_chain[certs_chain_size - 1]) == 1)) {
        topmostIndex = certs_chain_size - 2;
    }

    /* collect the trusted certs that issued the topmost chain cert; these are
     * the issuer-based trust anchors. Note that GnuTLS may also anchor the
     * chain via its name+key truncation path (a trusted cert sharing a subject
     * DN and public key with a non-topmost chain cert), which
     * gnutls_x509_crt_check_issuer() does not match and which is therefore not
     * collected here; see the function comment for the resulting limitation */
    for(ii = 0; ii < trusted_size; ++ii) {
        const gnutls_x509_crt_t crt = trusted[ii];
        gnutls_x509_crt_t* tmp;
        int is_anchor;

        if(crt == NULL) {
            continue;
        }

        is_anchor = (gnutls_x509_crt_check_issuer(certs_chain[topmostIndex], crt) == 1);
        if(is_anchor == 0) {
            continue;
        }

        tmp = xmlRealloc(anchors, (anchorsSize + 1) * sizeof(gnutls_x509_crt_t));
        if(tmp == NULL) {
            xmlSecMallocError((anchorsSize + 1) * sizeof(gnutls_x509_crt_t), NULL);
            goto done;
        }
        anchors = tmp;
        anchors[anchorsSize] = crt;
        ++anchorsSize;
    }

    /* time-check the collected anchor certs; if no trusted cert issued the
     * topmost chain cert (e.g. the topmost chain cert is a self-signed root
     * that is not in the store) there is nothing more to check, as the chain
     * certs were already checked by the caller. If several anchor candidates
     * exist (e.g. cross-signed roots with different validity periods), the
     * chain is accepted if at least one of them is time valid: GnuTLS itself
     * picks a time valid issuer when several trusted certs match (the
     * find_issuer() function in lib/x509/verify.c) */
    res = 1;
    for(ii = 0; ii < anchorsSize; ++ii) {
        int ret;

        ret = xmlSecGnuTLSX509CheckCrtTime(anchors[ii], ts);
        if(ret < 0) {
            xmlSecInternalError("xmlSecGnuTLSX509CheckCrtTime(anchor)", NULL);
            res = -1;
            break;
        } else if(ret == 0) {
            /* cert not valid yet or expired; keep looking for a time valid
             * anchor candidate */
            res = 0;
        } else {
            /* cert is time valid */
            res = 1;
            break;
        }
    }

done:
    if(anchors != NULL) {
        xmlFree(anchors);
    }
    return(res);
}

static int
xmlSecGnuTLSX509StoreGetTrustedCerts(xmlSecGnuTLSX509StoreCtxPtr ctx,
    gnutls_x509_crt_t** trusted, xmlSecSize* trusted_size
) {
    gnutls_x509_crt_t* res;
    xmlSecSize ii, res_size;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(trusted != NULL, -1);
    xmlSecAssert2(trusted_size != NULL, -1);

    /* get sizes */
    res_size = xmlSecPtrListGetSize(&(ctx->certsTrusted));
    if(res_size == 0) {
        (*trusted) = NULL;
        (*trusted_size) = 0;
        return(0);
    }

    /* copy list */
    res = (gnutls_x509_crt_t *)xmlMalloc(sizeof(gnutls_x509_crt_t) * res_size);
    if(res == NULL) {
        xmlSecMallocError(sizeof(gnutls_x509_crt_t) * res_size, NULL);
        return(-1);
    }
    for(ii = 0; ii < res_size; ++ii) {
        res[ii] = xmlSecPtrListGetItem(&(ctx->certsTrusted), ii);
        if(res[ii] == NULL) {
            xmlSecInternalError("xmlSecPtrListGetItem(certsTrusted)", NULL);
            xmlFree(res);
            return(-1);
        }
    }

    /* done */
    (*trusted) = res;
    (*trusted_size) = res_size;
    return(0);
}

/*
 * Get the verification time used for CRL time checks: the explicit
 * verification time from the context if set, otherwise the current
 * system time. Returns (time_t)-1 on error.
 */
static time_t
xmlSecGnuTLSX509StoreGetCrlVerificationTime(
    const xmlSecKeyInfoCtx* keyInfoCtx,
    const xmlChar* storeName
) {
    time_t verification_time;

    xmlSecAssert2(keyInfoCtx != NULL, (time_t)-1);

    if(keyInfoCtx->certsVerificationTime > 0) {
        return(keyInfoCtx->certsVerificationTime);
    }

    verification_time = time(NULL);
    if(verification_time == (time_t)-1) {
        xmlSecInternalError("time", storeName);
        return((time_t)-1);
    }
    return(verification_time);
}


static int
xmlSecGnuTLSX509StoreGetCrls(
    xmlSecKeyDataStorePtr store,
    xmlSecGnuTLSX509StoreCtxPtr ctx,
    xmlSecPtrListPtr extra_crls,
    xmlSecPtrListPtr extra_certs,
    const xmlSecKeyInfoCtx* keyInfoCtx,
    gnutls_x509_crl_t** crls, xmlSecSize* crls_size
) {
    gnutls_x509_crl_t* res;
    xmlSecSize ii, res_size, res_pos = 0;
    xmlSecSize extra_crls_size, ctx_crls_size;
    int ret;

    xmlSecAssert2(store != NULL, -1);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(extra_crls != NULL, -1);
    xmlSecAssert2(extra_certs != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(crls != NULL, -1);
    xmlSecAssert2(crls_size != NULL, -1);

    /* get sizes */
    extra_crls_size = xmlSecPtrListGetSize(extra_crls);
    ctx_crls_size = xmlSecPtrListGetSize(&(ctx->crls));
    res_size = extra_crls_size + ctx_crls_size;
    if(res_size == 0) {
        (*crls) = NULL;
        (*crls_size) = 0;
        return(0);
    }

    /* copy lists, verifying caller-supplied crls before use */
    res = (gnutls_x509_crl_t *)xmlMalloc(sizeof(gnutls_x509_crl_t) * res_size);
    if(res == NULL) {
        xmlSecMallocError(sizeof(gnutls_x509_crl_t) * res_size, NULL);
        return(-1);
    }
    for(ii = 0; ii < extra_crls_size; ++ii) {
        gnutls_x509_crl_t crl;

        crl = xmlSecPtrListGetItem(extra_crls, ii);
        if(crl == NULL) {
            xmlSecInternalError("xmlSecPtrListGetItem(extra_crls)", NULL);
            xmlFree(res);
            return(-1);
        }

        /* verify caller-supplied crl (time + signature); fail closed if it fails */
        ret = xmlSecGnuTLSX509StoreVerifyCrlInternal(store, crl, extra_certs, keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecGnuTLSX509StoreVerifyCrlInternal", NULL);
            xmlFree(res);
            return(-1);
        } else if(ret != 1) {
            /* crl failed verification: this is a hard failure because we expect CRLs to be valid */
            xmlFree(res);
            return(-1);
        }
        res[res_pos] = crl;
        ++res_pos;
    }
    /* gnutls assumes CRLs used for revocation decisions were verified
     * before (its revocation scan does not check CRL signatures or the
     * CRL time window), so store CRLs must be verified here: a CRL loaded
     * through the generic API is adopted unverified and a forged one could
     * falsely revoke valid certificates. Store CRLs that fail verification
     * (e.g. not yet valid, expired or with a bad signature) are skipped,
     * the same way store CRLs outside their validity window were skipped
     * before. */
    for(ii = 0; ii < ctx_crls_size; ++ii) {
        gnutls_x509_crl_t crl;

        crl = xmlSecPtrListGetItem(&(ctx->crls), ii);
        if(crl == NULL) {
            xmlSecInternalError("xmlSecPtrListGetItem(crls)", NULL);
            xmlFree(res);
            return(-1);
        }

        /* verify store crl (time + signature); skip it if it fails */
        ret = xmlSecGnuTLSX509StoreVerifyCrlInternal(store, crl, extra_certs, keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecGnuTLSX509StoreVerifyCrlInternal", NULL);
            xmlFree(res);
            return(-1);
        } else if(ret != 1) {
            /* store crl failed verification: skip it */
            continue;
        }
        res[res_pos] = crl;
        ++res_pos;
    }

    if(res_pos == 0) {
        xmlFree(res);
        (*crls) = NULL;
        (*crls_size) = 0;
        return(0);
    }

    /* done */
    (*crls) = res;
    (*crls_size) = res_pos;
    return(0);
}

static int
xmlSecGnuTLSX509StoreGetCertsChain(xmlSecGnuTLSX509StoreCtxPtr ctx, gnutls_x509_crt_t cert_to_verify,
    xmlSecPtrListPtr extra_certs,
    gnutls_x509_crt_t* certs_chain, xmlSecSize certs_chain_max_size, xmlSecSize* certs_chain_cur_size
) {
    gnutls_x509_crt_t cert, tmp;
    xmlSecSize ii, extra_certs_size, ctx_certs_size;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(extra_certs != NULL, -1);
    xmlSecAssert2(cert_to_verify != NULL, -1);
    xmlSecAssert2(certs_chain != NULL, -1);
    xmlSecAssert2(certs_chain_cur_size != NULL, -1);

    /* get sizes */
    extra_certs_size = xmlSecPtrListGetSize(extra_certs);
    ctx_certs_size = xmlSecPtrListGetSize(&(ctx->certsUntrusted));
    if((extra_certs_size + ctx_certs_size + 1) > certs_chain_max_size) {
        xmlSecInternalError4("xmlSecGnuTLSX509StoreGetCertsChain", NULL,
            "extraCertsSize=" XMLSEC_SIZE_FMT "; ctxCertsSize=" XMLSEC_SIZE_FMT "; maxChainSize=" XMLSEC_SIZE_FMT,
            extra_certs_size, ctx_certs_size, certs_chain_max_size);
        return(-1);
    }

    /* construct the chain starting at cert_to_verify */
    for(cert = cert_to_verify, ii = 0; ((cert != NULL) && (ii < certs_chain_max_size)); ) {
        certs_chain[ii] = cert;
        /* count the cert we just stored: increment before deciding whether
         * to stop, so a chain that ends at a self-signed cert (or any cert
         * we store) is counted in certs_chain_cur_size */
        ++ii;

        /* find the cert that signed this one */
        tmp = xmlSecGnuTLSX509FindSignerCert(extra_certs, cert);
        if(tmp == NULL) {
            tmp = xmlSecGnuTLSX509FindSignerCert(&(ctx->certsUntrusted), cert);
        }

        if(tmp == cert) {
            break;
        }
        cert = tmp;
    }

    (*certs_chain_cur_size) = ii;
    return(0);
}

static int
xmlSecGnuTLSX509GetVerificationFlags(const xmlSecKeyInfoCtx* keyInfoCtx, unsigned int * flags)
{
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(flags != NULL, -1);

    (*flags) = 0;

    /* gnutls doesn't allow specifying a "verification" timestamp, so when
     * one is set the gnutls time checks are disabled here and the callers
     * perform them manually: the certificate chain and trust anchor time
     * checks (xmlSecGnuTLSX509CheckCrtsTime/
     * xmlSecGnuTLSX509CheckChainAnchorTime) and the CRL time window check
     * (xmlSecGnuTLSX509StoreVerifyCrlTimeValidity), plus the trusted CRL
     * issuer cert validity period check, since gnutls_x509_crl_verify()
     * never checks the issuer cert validity period. When no timestamp is
     * set, gnutls checks the time windows against the current time (with
     * the same exception for the trusted CRL issuer cert, which the CRL
     * verification path checks manually as well).
     * See https://github.com/lsh123/xmlsec/issues/579 */
    if(keyInfoCtx->certsVerificationTime > 0) {
        (*flags) |= GNUTLS_VERIFY_DISABLE_TIME_CHECKS;
    }
    if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_SKIP_TIME_CHECKS) != 0) {
        (*flags) |= GNUTLS_VERIFY_DISABLE_TIME_CHECKS;
    }

    if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_SKIP_STRICT_CHECKS) != 0) {
        /* Compatibility mode requested by the caller/test harness. */
        (*flags) |= GNUTLS_VERIFY_ALLOW_SIGN_RSA_MD2;
        (*flags) |= GNUTLS_VERIFY_ALLOW_SIGN_RSA_MD5;
        (*flags) |= GNUTLS_VERIFY_ALLOW_SIGN_WITH_SHA1;
    }

    return(0);
}

/* Verify issuer certificate chain against trusted certs: 1 if valid, 0 if not, < 0 if error.
 * The chain is built from the store's untrusted certs and the caller-supplied
 * @p extra_certs, so an issuer cert that needs intermediate certs provided by
 * the caller can still be verified. */
static int
xmlSecGnuTLSX509StoreVerifyIssuerCert(
    xmlSecGnuTLSX509StoreCtxPtr ctx,
    gnutls_x509_crt_t issuer_cert,
    xmlSecPtrListPtr extra_certs,
    const xmlSecKeyInfoCtx* keyInfoCtx
) {
    gnutls_x509_crt_t* certs_chain = NULL;
    xmlSecSize certs_chain_size, certs_chain_cur_size = 0;
    gnutls_x509_crt_t* trusted = NULL;
    xmlSecSize trusted_size = 0;
    int ret;
    int res = -1;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(issuer_cert != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    ret = xmlSecGnuTLSX509StoreGetTrustedCerts(ctx, &trusted, &trusted_size);
    if(ret < 0) {
        xmlSecInternalError("xmlSecGnuTLSX509StoreGetTrustedCerts", NULL);
        goto done;
    }
    if(trusted_size == 0) {
        res = 0;
        goto done;
    }

    certs_chain_size = xmlSecPtrListGetSize(&(ctx->certsUntrusted)) +
                       ((extra_certs != NULL) ? xmlSecPtrListGetSize(extra_certs) : 0) + 1;
    certs_chain = (gnutls_x509_crt_t*)xmlMalloc(sizeof(gnutls_x509_crt_t) * certs_chain_size);
    if(certs_chain == NULL) {
        xmlSecMallocError(sizeof(gnutls_x509_crt_t) * certs_chain_size, NULL);
        goto done;
    }

    /* Build issuer chain using untrusted certs from store and the caller-supplied certs. */
    certs_chain[0] = issuer_cert;
    certs_chain_cur_size = 1;
    if((xmlSecGnuTLSX509CertIsSelfSigned(issuer_cert) != 1) && (certs_chain_size > 1)) {
        xmlSecSize ii;
        gnutls_x509_crt_t cert = issuer_cert;

        for(ii = 1; ii < certs_chain_size; ++ii) {
            gnutls_x509_crt_t tmp;

            /* search the caller-supplied certs first and the store's untrusted
             * certs second (the same order as in
             * xmlSecGnuTLSX509StoreGetCertsChain) */
            tmp = NULL;
            if(extra_certs != NULL) {
                tmp = xmlSecGnuTLSX509FindSignerCert(extra_certs, cert);
            }
            if(tmp == NULL) {
                tmp = xmlSecGnuTLSX509FindSignerCert(&(ctx->certsUntrusted), cert);
            }
            if((tmp == NULL) || (tmp == cert)) {
                break;
            }
            certs_chain[ii] = tmp;
            certs_chain_cur_size = ii + 1;
            cert = tmp;
        }
    }

    ret = xmlSecGnuTLSX509StoreVerifyCert(ctx,
        certs_chain, certs_chain_cur_size,
        trusted, trusted_size,
        NULL, 0,
        keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecGnuTLSX509StoreVerifyCert", NULL);
        goto done;
    }

    res = ret;

done:
    if(certs_chain != NULL) {
        xmlFree(certs_chain);
    }
    if(trusted != NULL) {
        xmlFree(trusted);
    }
    return(res);
}

/* returns 1 if verified, 0 if not, and < 0 value if an error occurs */
static int
xmlSecGnuTLSX509StoreVerifyCert(xmlSecGnuTLSX509StoreCtxPtr ctx,
    gnutls_x509_crt_t* certs_chain, xmlSecSize certs_chain_size,
    gnutls_x509_crt_t* trusted, xmlSecSize trusted_size,
    gnutls_x509_crl_t* crls, xmlSecSize crls_size,
    const xmlSecKeyInfoCtx* keyInfoCtx
) {
    unsigned int certs_chain_len, trusted_len, crls_len;
    unsigned int flags = 0;
    unsigned int verify = 0;
    xmlSecSize intermediatesSize;
    int err;
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(certs_chain != NULL, -1);
    xmlSecAssert2(certs_chain_size >= 1, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* do we even need to verify the cert? */
    if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_DONT_VERIFY_CERTS) != 0) {
        return(1);
    }

    /* enforce the requested maximum certificate chain length: count the
     * intermediate certificates only (the chain certs after the leaf, minus a
     * self-signed tail which GnuTLS drops before verifying the chain),
     * matching the OpenSSL backend, which enforces the same limit via
     * X509_VERIFY_PARAM_set_depth (intermediate certificates only) */
    intermediatesSize = certs_chain_size - 1;
    if((certs_chain_size > 1) &&
        (gnutls_x509_crt_check_issuer(certs_chain[certs_chain_size - 1],
                                        certs_chain[certs_chain_size - 1]) == 1)) {
        /* GnuTLS drops a self-signed last certificate before verifying the
            * chain against the trusted list: it does not count towards the
            * depth */
        --intermediatesSize;
    }
    if((keyInfoCtx->certsVerificationDepth > 0) &&
        (intermediatesSize > (xmlSecSize)keyInfoCtx->certsVerificationDepth)) {
        xmlSecOtherError3(XMLSEC_ERRORS_R_CERT_VERIFY_FAILED, NULL,
            "certificate chain intermediate certificates count " XMLSEC_SIZE_FMT " exceeds the requested maximum depth %d",
            intermediatesSize, keyInfoCtx->certsVerificationDepth);
        return(0);
    }

    ret = xmlSecGnuTLSX509GetVerificationFlags(keyInfoCtx, &flags);
    if (ret < 0) {
        xmlSecInternalError("xmlSecGnuTLSX509GetVerificationFlags", NULL);
        return(-1);
    }

    XMLSEC_SAFE_CAST_SIZE_TO_UINT(certs_chain_size, certs_chain_len, return(-1), NULL);
    XMLSEC_SAFE_CAST_SIZE_TO_UINT(trusted_size, trusted_len, return(-1), NULL);
    XMLSEC_SAFE_CAST_SIZE_TO_UINT(crls_size, crls_len, return(-1), NULL);
    err = gnutls_x509_crt_list_verify(
            certs_chain, certs_chain_len,
            trusted, trusted_len,
            crls, crls_len,
            flags,
            &verify);
    if(err != GNUTLS_E_SUCCESS) {
        xmlSecGnuTLSError("gnutls_x509_crt_list_verify", err, NULL);
        return(-1);
    }

    /* The certificate verification output will be put in verify and will be one or more of the
     * gnutls_certificate_status_t enumerated elements bitwise or'd. */
    if(verify != 0) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_CERT_VERIFY_FAILED, NULL,
            "gnutls_x509_crt_list_verify: verification failed: status=%u", verify);
        return(0);
    }

    /* gnutls doesn't allow specifying a "verification" timestamp so
     * we have to do it ourselves; GNUTLS_VERIFY_DISABLE_TIME_CHECKS makes
     * gnutls skip the time checks for the trusted certs as well, so the
     * chain's trust anchor(s) have to be checked here too. The flag is also
     * set by xmlSecGnuTLSX509GetVerificationFlags when the caller requested
     * to skip the time checks altogether, in which case these manual checks
     * are skipped as well. */
    if((keyInfoCtx->certsVerificationTime > 0) &&
       ((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_SKIP_TIME_CHECKS) == 0)) {
        ret = xmlSecGnuTLSX509CheckCrtsTime(certs_chain, certs_chain_size, keyInfoCtx->certsVerificationTime);
        if(ret < 0) {
            xmlSecInternalError("xmlSecGnuTLSX509CheckCrtsTime", NULL);
            return(-1);
        }
        if(ret != 1) {
            return(0);
        }
        if(trusted_size > 0) {
            ret = xmlSecGnuTLSX509CheckChainAnchorTime(trusted, trusted_size,
                certs_chain, certs_chain_size, keyInfoCtx->certsVerificationTime);
            if(ret < 0) {
                xmlSecInternalError("xmlSecGnuTLSX509CheckChainAnchorTime", NULL);
                return(-1);
            }
            if(ret != 1) {
                return(0);
            }
        }
    }

    /* done! */
    return(1);
}

/**
 * @brief Verifies @p key.
 * @details Checks that the key's X509 data contains a key certificate and verifies
 * that certificate (using the other certificates and CRLs from the key's X509 data)
 * against the trusted certificates and CRLs in the store.
 * @param store the pointer to X509 key data store.
 * @param key the pointer to key.
 * @param keyInfoCtx the key info context for verification.
 * @return 1 if key is verified, 0 otherwise, or a negative value if an error occurs.
 */
int
xmlSecGnuTLSX509StoreVerifyKey(xmlSecKeyDataStorePtr store, xmlSecKeyPtr key, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecGnuTLSX509StoreCtxPtr ctx;
    xmlSecKeyDataPtr x509Data;
    gnutls_x509_crt_t key_cert;
    xmlSecPtrListPtr key_certs;
    xmlSecPtrListPtr key_crls;
    gnutls_x509_crt_t * certs_chain = NULL;
    xmlSecSize certs_chain_size = 0;
    xmlSecSize certs_chain_cur_size = 0;
    gnutls_x509_crt_t* trusted = NULL;
    xmlSecSize trusted_size = 0;
    gnutls_x509_crl_t* crls = NULL;
    xmlSecSize crls_size = 0;
    int ret;
    int res = -1;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecGnuTLSX509StoreId), -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    ctx = xmlSecGnuTLSX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);

    /* retrieve X509 data and get key cert, other certs and crls */
    x509Data = xmlSecKeyGetData(key, xmlSecGnuTLSKeyDataX509Id);
    if(x509Data == NULL) {
        /* policy note: a key without the X509 key-data component is an internal
         * error (-1) while a component without a key cert is "not verified"
         * (0). Both fail closed; the distinction reflects that this function
         * is only expected to run for keys that carry X509 data. */
        xmlSecInternalError("xmlSecKeyGetData(xmlSecGnuTLSKeyDataX509Id)", xmlSecKeyDataStoreGetName(store));
        return(-1);
    }
    key_cert = xmlSecGnuTLSKeyDataX509GetKeyCert(x509Data);
    if(key_cert == NULL) {
        xmlSecInternalError("xmlSecGnuTLSKeyDataX509GetKeyCert", xmlSecKeyDataStoreGetName(store));
        res = 0; /* key cannot be verified w/o key cert */
        goto done;
    }
    key_certs = xmlSecGnuTLSKeyDataX509GetCerts(x509Data);
    if(key_certs == NULL) {
        xmlSecInternalError("xmlSecGnuTLSKeyDataX509GetCerts", xmlSecKeyDataStoreGetName(store));
        goto done;
    }
    key_crls = xmlSecGnuTLSKeyDataX509GetCrls(x509Data);
    if(key_crls == NULL) {
        xmlSecInternalError("xmlSecGnuTLSKeyDataX509GetCrls", xmlSecKeyDataStoreGetName(store));
        goto done;
    }

    /* get trusted certs and crls lists */
    ret = xmlSecGnuTLSX509StoreGetTrustedCerts(ctx, &trusted, &trusted_size);
    if(ret < 0) {
        xmlSecInternalError("xmlSecGnuTLSX509StoreGetTrustedCerts", xmlSecKeyDataStoreGetName(store));
        goto done;
    }

    ret = xmlSecGnuTLSX509StoreGetCrls(store, ctx, key_crls, key_certs, keyInfoCtx, &crls, &crls_size);
    if(ret < 0) {
        xmlSecInternalError("xmlSecGnuTLSX509StoreGetCrls", xmlSecKeyDataStoreGetName(store));
        goto done;
    }

    /* prepare buffer for the certs chain */
    certs_chain_size = xmlSecPtrListGetSize(key_certs) + xmlSecPtrListGetSize(&(ctx->certsUntrusted)) + 1;
    certs_chain = (gnutls_x509_crt_t *)xmlMalloc(sizeof(gnutls_x509_crt_t) * certs_chain_size);
    if(certs_chain == NULL) {
        xmlSecMallocError(sizeof(gnutls_x509_crt_t) * certs_chain_size, xmlSecKeyDataStoreGetName(store));
        goto done;
    }

    /* build the chain */
    ret = xmlSecGnuTLSX509StoreGetCertsChain(ctx, key_cert, key_certs, certs_chain, certs_chain_size, &certs_chain_cur_size);
    if(ret < 0) {
        xmlSecInternalError("xmlSecGnuTLSX509StoreGetCertsChain", xmlSecKeyDataStoreGetName(store));
        goto done;
    }

    /* try to verify */
    ret = xmlSecGnuTLSX509StoreVerifyCert(ctx,
        certs_chain, certs_chain_cur_size,
        trusted, trusted_size,
        crls, crls_size,
        keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecGnuTLSX509StoreVerifyCert(certs)", xmlSecKeyDataStoreGetName(store));
        goto done;
    }

    /* done! */
    if(ret == 1) {
        res = 1;
    } else {
        res = 0;
    }

done:
    /* cleanup */
    if(certs_chain != NULL) {
        xmlFree(certs_chain);
    }
    if(trusted != NULL) {
        xmlFree(trusted);
    }
    if(crls != NULL) {
        xmlFree(crls);
    }
    return(res);
}


/**
 * @brief Verifies @p certs list.
 * @details Unlike the OpenSSL backend equivalent, @p crls must not be NULL:
 * verification is always performed against the given CRLs, and a NULL @p crls
 * results in an immediate failure (NULL return).
 * @param store the pointer to X509 key data store.
 * @param certs the untrusted certificates.
 * @param crls the CRLs (must not be NULL).
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return pointer to the first verified certificate from @p certs, or NULL if
 * verification fails.
 */
gnutls_x509_crt_t
xmlSecGnuTLSX509StoreVerify(
    xmlSecKeyDataStorePtr store,
    xmlSecPtrListPtr certs,
    xmlSecPtrListPtr crls,
    const xmlSecKeyInfoCtx* keyInfoCtx
) {
    xmlSecGnuTLSX509StoreCtxPtr ctx;
    gnutls_x509_crt_t res = NULL;
    xmlSecSize certs_size = 0;
    gnutls_x509_crt_t * certs_chain = NULL;
    xmlSecSize certs_chain_size = 0;
    gnutls_x509_crt_t * trusted = NULL;
    xmlSecSize trusted_size = 0;
    gnutls_x509_crl_t * all_crls = NULL;
    xmlSecSize all_crls_size = 0;
    xmlSecSize ii;
    int ret;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecGnuTLSX509StoreId), NULL);
    xmlSecAssert2(certs != NULL, NULL);
    xmlSecAssert2(crls != NULL, NULL);
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    certs_size = xmlSecPtrListGetSize(certs);
    if(certs_size == 0) {
        /* nothing to do */
        return(NULL);
    }

    ctx = xmlSecGnuTLSX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, NULL);

    /* get trusted certs and crls lists */
    ret = xmlSecGnuTLSX509StoreGetTrustedCerts(ctx, &trusted, &trusted_size);
    if(ret < 0) {
        xmlSecInternalError("xmlSecGnuTLSX509StoreGetTrustedCerts", xmlSecKeyDataStoreGetName(store));
        goto done;
    }
    ret = xmlSecGnuTLSX509StoreGetCrls(store, ctx, crls, certs, keyInfoCtx, &all_crls, &all_crls_size);
    if(ret < 0) {
        xmlSecInternalError("xmlSecGnuTLSX509StoreGetCrls", xmlSecKeyDataStoreGetName(store));
        goto done;
    }

    /* prepare buffer for the certs chain */
    certs_chain_size = certs_size + xmlSecPtrListGetSize(&(ctx->certsUntrusted)) + 1;
    certs_chain = (gnutls_x509_crt_t *)xmlMalloc(sizeof(gnutls_x509_crt_t) * certs_chain_size);
    if(certs_chain == NULL) {
        xmlSecMallocError(sizeof(gnutls_x509_crt_t) * certs_chain_size, xmlSecKeyDataStoreGetName(store));
        goto done;
    }

    /* we are going to build all possible cert chains and try to verify them */
    for(ii = 0; (ii < certs_size) && (res == NULL); ++ii) {
        gnutls_x509_crt_t cert;
        xmlSecSize certs_chain_cur_size = 0;

        cert = xmlSecPtrListGetItem(certs, ii);
        if(cert == NULL) {
            /* skip the corrupted list entry; the remaining certs can still
             * be verified */
            xmlSecInternalError("xmlSecPtrListGetItem(certs)", xmlSecKeyDataStoreGetName(store));
            continue;
        }

        if(xmlSecGnuTLSX509CertIsSelfSigned(cert) != 1) {
            /* check if we are the "leaf" node in the certs chain: a cert that
             * signed another cert from the caller's list or from the store's
             * untrusted list is not a leaf and cannot start the chain (the
             * same combined set that the chain builder searches for signers) */
            if((xmlSecGnuTLSX509FindSignedCert(certs, cert) != NULL) ||
               (xmlSecGnuTLSX509FindSignedCert(&(ctx->certsUntrusted), cert) != NULL)) {
                continue;
            }

            /* build the chain */
            ret = xmlSecGnuTLSX509StoreGetCertsChain(ctx, cert, certs, certs_chain, certs_chain_size, &certs_chain_cur_size);
            if(ret < 0) {
                xmlSecInternalError("xmlSecGnuTLSX509StoreGetCertsChain", xmlSecKeyDataStoreGetName(store));
                goto done;
            }
        } else if (certs_size == 1) {
            /* only do self signed cert when it is the only cert */
            /* chain for self signed cert is easy */
            certs_chain[0] = cert;
            certs_chain_cur_size = 1;
        } else {
            continue;
        }

        /* try to verify */
        ret = xmlSecGnuTLSX509StoreVerifyCert(ctx,
            certs_chain, certs_chain_cur_size,
            trusted, trusted_size,
            all_crls, all_crls_size,
            keyInfoCtx);
        if(ret < 0) {
            /* a hard error, stop and report */
            xmlSecInternalError("xmlSecGnuTLSX509StoreVerifyCert(certs)", xmlSecKeyDataStoreGetName(store));
            goto done;
        } else if (ret != 1) {
            /* ignore if chain can't be verified, don't stop, continue! */
            continue;
        }

        /* DONE! */
        res = cert;
    }

done:
    /* cleanup */
    if(certs_chain != NULL) {
        xmlFree(certs_chain);
    }
    if(trusted != NULL) {
        xmlFree(trusted);
    }
    if(all_crls != NULL) {
        xmlFree(all_crls);
    }
    return(res);
}

/**
 * @brief Adds cert to the trusted or untrusted store.
 * @details Adds trusted (root) or untrusted certificate to the store.
 * @param store the pointer to X509 key data store.
 * @param cert the pointer to GnuTLS X509 certificate.
 * @param type the certificate type (trusted/untrusted).
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecGnuTLSX509StoreAdoptCert(xmlSecKeyDataStorePtr store, gnutls_x509_crt_t cert, xmlSecKeyDataType type) {
    xmlSecGnuTLSX509StoreCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecGnuTLSX509StoreId), -1);
    xmlSecAssert2(cert != NULL, -1);

    ctx = xmlSecGnuTLSX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);

    if((type & xmlSecKeyDataTypeTrusted) != 0) {
        ret = xmlSecPtrListAdd(&(ctx->certsTrusted), cert);
        if(ret < 0) {
            xmlSecInternalError("xmlSecPtrListAdd(trusted)", xmlSecKeyDataStoreGetName(store));
            return(-1);
        }
    } else {
        ret = xmlSecPtrListAdd(&(ctx->certsUntrusted), cert);
        if(ret < 0) {
            xmlSecInternalError("xmlSecPtrListAdd(untrusted)", xmlSecKeyDataStoreGetName(store));
            return(-1);
        }
    }

    /* done */
    return(0);
}


/**
 * @brief Adds CRL to the store.
 * @param store the pointer to X509 key data store.
 * @param crl the pointer to GnuTLS X509 CRL.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecGnuTLSX509StoreAdoptCrl(xmlSecKeyDataStorePtr store, gnutls_x509_crl_t crl) {
    xmlSecGnuTLSX509StoreCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecGnuTLSX509StoreId), -1);
    xmlSecAssert2(crl != NULL, -1);

    ctx = xmlSecGnuTLSX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);

    ret = xmlSecPtrListAdd(&(ctx->crls), crl);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListAdd(crls)", xmlSecKeyDataStoreGetName(store));
        return(-1);
    }

    /* done */
    return(0);
}

/* Verify CRL time validity: 1 if valid, 0 if not valid, < 0 if error */
static int
xmlSecGnuTLSX509StoreVerifyCrlTimeValidity(
    gnutls_x509_crl_t crl,
    const xmlSecKeyInfoCtx* keyInfoCtx,
    const xmlChar* storeName
) {
    time_t this_update, next_update, verification_time;
    int err;

    xmlSecAssert2(crl != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* honor the skip-time-checks flag: it covers CRL time windows as well
     * (the OpenSSL backend maps it to X509_V_FLAG_NO_CHECK_TIME, which covers CRLs) */
    if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_SKIP_TIME_CHECKS) != 0) {
        return(1);
    }

    /* Get verification time */
    verification_time = xmlSecGnuTLSX509StoreGetCrlVerificationTime(keyInfoCtx, storeName);
    if(verification_time == (time_t)-1) {
        return(-1);
    }

    /* Verify this_update */
    this_update = gnutls_x509_crl_get_this_update(crl);
    if(this_update == (time_t)-1) {
        xmlSecInternalError("gnutls_x509_crl_get_this_update (failed to get CRL thisUpdate time)",
            storeName);
        return(-1);
    }

    if(this_update > verification_time) {
        /* CRL not yet valid */
        size_t dn_size = 256;
        char dn_buf[256];

        err = gnutls_x509_crl_get_issuer_dn(crl, dn_buf, &dn_size);
        if(err == GNUTLS_E_SUCCESS) {
            xmlSecOtherError2(XMLSEC_ERRORS_R_CRL_NOT_YET_VALID, storeName,
                "issuer=%s", dn_buf);
        } else {
            xmlSecOtherError(XMLSEC_ERRORS_R_CRL_NOT_YET_VALID, storeName, NULL);
        }
        return(0);
    }

    /* Verify next_update: a CRL whose nextUpdate is before or equal to the
     * verification time is expired (the OpenSSL backend uses the same
     * boundary). gnutls_x509_crl_get_next_update() returns (time_t)-1 both
     * on error and when the nextUpdate field is absent; a missing nextUpdate
     * means the CRL has no expiration (RFC 5280), so the expiration check is
     * skipped in that case. */
    next_update = gnutls_x509_crl_get_next_update(crl);
    if(next_update != (time_t)-1) {
        if(next_update <= verification_time) {
            /* CRL expired */
            size_t dn_size = 256;
            char dn_buf[256];

            err = gnutls_x509_crl_get_issuer_dn(crl, dn_buf, &dn_size);
            if(err == GNUTLS_E_SUCCESS) {
                xmlSecOtherError2(XMLSEC_ERRORS_R_CRL_HAS_EXPIRED, storeName,
                    "issuer=%s", dn_buf);
            } else {
                xmlSecOtherError(XMLSEC_ERRORS_R_CRL_HAS_EXPIRED, storeName, NULL);
            }
            return(0);
        }
    }

    /* Success */
    return(1);
}

/* Verify @p crl's signature against a single issuer candidate @p issuer_cert:
 * 1 if the CRL verifies against this candidate (with @p verify_result holding
 * the post-filtering gnutls status flags), 0 if the CRL does not verify
 * against this candidate (the caller should try the next DN-matching
 * candidate), < 0 on error.
 */
static int
xmlSecGnuTLSX509StoreVerifyCrlWithIssuer(
    gnutls_x509_crl_t crl,
    gnutls_x509_crt_t issuer_cert,
    const xmlSecKeyInfoCtx* keyInfoCtx,
    const xmlChar* storeName,
    unsigned int* verify_result
) {
    unsigned int flags = 0;
    unsigned int result = 0;
    int err;
    int ret;

    xmlSecAssert2(crl != NULL, -1);
    xmlSecAssert2(issuer_cert != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(verify_result != NULL, -1);

    ret = xmlSecGnuTLSX509GetVerificationFlags(keyInfoCtx, &flags);
    if (ret < 0) {
        xmlSecInternalError("xmlSecGnuTLSX509GetVerificationFlags", storeName);
        return(-1);
    }

    err = gnutls_x509_crl_verify(crl, &issuer_cert, 1, flags, &result);
    if(err != GNUTLS_E_SUCCESS) {
        xmlSecGnuTLSError("gnutls_x509_crl_verify", err, storeName);
        return(-1);
    }

    /* gnutls_x509_crl_verify always compares the CRL's thisUpdate/nextUpdate
     * against the current time (not gated by GNUTLS_VERIFY_DISABLE_TIME_CHECKS).
     * When a verification timestamp is set, time validity was already checked
     * against that timestamp by xmlSecGnuTLSX509StoreVerifyCrlTimeValidity, so
     * ignore the time-based failure flags here. The skip-time-checks flag
     * skips the CRL time window checks altogether.
     */
    if((keyInfoCtx->certsVerificationTime > 0) ||
        ((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_SKIP_TIME_CHECKS) != 0)) {
        const unsigned int ignored_verify_result =
            (unsigned int)(GNUTLS_CERT_REVOCATION_DATA_ISSUED_IN_FUTURE |
                           GNUTLS_CERT_REVOCATION_DATA_SUPERSEDED);
        if((result & ignored_verify_result) != 0) {
            /*
             * gnutls_x509_crl_verify() also sets GNUTLS_CERT_INVALID when any
             * specific status flag is present. If we want to ignore all specific
             * flags above, then GNUTLS_CERT_INVALID must be ignored too.
             */
            result &= ~(ignored_verify_result | (unsigned int)GNUTLS_CERT_INVALID);
        }
    }

    (*verify_result) = result;
    return((result == 0) ? 1 : 0);
}

/* Verify CRL signature: 1 if verified, 0 if not verified, < 0 if error */
static int
xmlSecGnuTLSX509StoreVerifyCrlSignature(
    xmlSecGnuTLSX509StoreCtxPtr ctx,
    gnutls_x509_crl_t crl,
    xmlSecPtrListPtr extra_certs,
    const xmlSecKeyInfoCtx* keyInfoCtx,
    const xmlChar* storeName
) {
    xmlSecPtrListPtr certs_lists[3];
    int certs_verify_issuer[3];
    xmlChar *issuer_dn = NULL;
    unsigned int verify_result = 0;
    int found_issuer = 0;
    int tier_ii;
    int res = -1;
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(crl != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* Search for the CRL issuer certificate. The CRL may be signed by any of
     * the certificates whose subject DN matches the CRL issuer DN (e.g.
     * cross-signed or re-issued CAs share the issuer DN), and the DN check
     * (gnutls_x509_crl_check_issuer) cannot tell the candidates apart, so
     * every DN-matching candidate is tried against gnutls_x509_crl_verify()
     * and the first candidate that verifies wins. The tiers are searched in
     * priority order: trusted certs first (trust anchors need no chain
     * verification, but their own validity period is checked), then untrusted
     * certs and caller-supplied (e.g. KeyInfo) certs (their chains must
     * verify). In the latter two tiers the CRL signature check runs before
     * the issuer chain verification (see below) to keep the search cheap. */
    certs_lists[0] = &(ctx->certsTrusted);
    certs_verify_issuer[0] = 0;
    certs_lists[1] = &(ctx->certsUntrusted);
    certs_verify_issuer[1] = 1;
    certs_lists[2] = extra_certs;
    certs_verify_issuer[2] = 1;

    for(tier_ii = 0; tier_ii < 3; ++tier_ii) {
        xmlSecPtrListPtr certs = certs_lists[tier_ii];
        xmlSecSize certs_size, ii;
        gnutls_x509_crt_t cert;

        if(certs == NULL) {
            continue;
        }

        certs_size = xmlSecPtrListGetSize(certs);
        for(ii = 0; ii < certs_size; ++ii) {
            cert = xmlSecPtrListGetItem(certs, ii);

            if(cert == NULL) {
                continue;
            }

            if(gnutls_x509_crl_check_issuer(crl, cert) != 1) {
                continue;
            }
            found_issuer = 1;

            if(certs_verify_issuer[tier_ii] != 0) {
                /* try the cheap, decisive check first: does this candidate's
                 * key actually sign the CRL? The CRL signature check is a
                 * single signature verification, while the issuer chain
                 * verification below rebuilds and verifies a whole chain;
                 * checking the signature first avoids a full chain
                 * verification for every DN-matching candidate that does not
                 * sign the CRL (bounded CPU amplification from
                 * attacker-supplied same-DN certs). The outcome is unchanged:
                 * a candidate wins only if both checks pass, and the
                 * candidates are tried in the same order. */
                ret = xmlSecGnuTLSX509StoreVerifyCrlWithIssuer(crl, cert, keyInfoCtx, storeName,
                    &verify_result);
                if(ret < 0) {
                    goto done;
                } else if(ret != 1) {
                    /* this candidate does not sign the CRL: try the next one */
                    continue;
                }

                /* the candidate signs the CRL: the issuer cert's chain must
                 * verify before the cert can be used */
                ret = xmlSecGnuTLSX509StoreVerifyIssuerCert(ctx, cert, extra_certs, keyInfoCtx);
                if(ret < 0) {
                    xmlSecInternalError("xmlSecGnuTLSX509StoreVerifyIssuerCert", storeName);
                    goto done;
                } else if(ret != 1) {
                    continue;
                }

                /* Success */
                res = 1;
                goto done;
            } else if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_SKIP_TIME_CHECKS) == 0) {
                /* gnutls_x509_crl_verify() never checks the issuer cert's own
                 * validity period (unlike gnutls_x509_crt_list_verify()), so it
                 * must be checked here for the trusted certs. The untrusted and
                 * caller-supplied tiers verify the issuer's chain, which
                 * includes its time window, so only the trusted issuer certs
                 * still need to be checked. This mirrors the chain path's
                 * manual time check of the trust anchor(s)
                 * (xmlSecGnuTLSX509CheckChainAnchorTime), which applies under
                 * the same conditions: when a verification timestamp is set
                 * the check runs against it, and otherwise gnutls uses the
                 * current time for its own CRL time checks, so the issuer cert
                 * is checked against the current time as well. A candidate
                 * that fails the time check is skipped: another DN-matching
                 * candidate may still verify the CRL. */
                time_t verification_time;

                verification_time = xmlSecGnuTLSX509StoreGetCrlVerificationTime(keyInfoCtx, storeName);
                if(verification_time == (time_t)-1) {
                    goto done;
                }

                ret = xmlSecGnuTLSX509CheckCrtsTime(&cert, 1, verification_time);
                if(ret < 0) {
                    xmlSecInternalError("xmlSecGnuTLSX509CheckCrtsTime(trusted CRL issuer)", storeName);
                    goto done;
                } else if(ret != 1) {
                    /* trusted CRL issuer cert is not yet valid or has expired */
                    continue;
                }
            }

            ret = xmlSecGnuTLSX509StoreVerifyCrlWithIssuer(crl, cert, keyInfoCtx, storeName,
                &verify_result);
            if(ret < 0) {
                goto done;
            }
            if(ret == 1) {
                /* Success */
                res = 1;
                goto done;
            }

            /* This candidate does not verify the CRL: verify_result holds the
             * post-filtering status flags for the error message below; try
             * the next candidate. */
        }
    }

    if(found_issuer == 0) {
        /* Try to get issuer DN for error message */
        issuer_dn = xmlSecGnuTLSX509CrlGetIssuerDN(crl);
        if(issuer_dn != NULL) {
            xmlSecOtherError2(XMLSEC_ERRORS_R_CERT_NOT_FOUND, storeName,
                "issuer=%s", xmlSecErrorsSafeString((const char*)issuer_dn));
        } else {
            xmlSecOtherError(XMLSEC_ERRORS_R_CERT_NOT_FOUND, storeName, NULL);
        }
        res = 0;
        goto done;
    }

    /* Check if verification failed */
    if(verify_result != 0) {
        /* CRL verification failed - try to get issuer DN for error message */
        if(issuer_dn == NULL) {
            issuer_dn = xmlSecGnuTLSX509CrlGetIssuerDN(crl);
        }
        if(issuer_dn != NULL) {
            xmlSecOtherError3(XMLSEC_ERRORS_R_CRL_VERIFY_FAILED, storeName,
                "verify_result=%u; issuer=%s", verify_result, xmlSecErrorsSafeString((const char*)issuer_dn));
        } else {
            xmlSecOtherError2(XMLSEC_ERRORS_R_CRL_VERIFY_FAILED, storeName,
                "verify_result=%u", verify_result);
        }
        res = 0;
        goto done;
    }

    /* No candidate won: every DN-matching candidate was either skipped
     * (trusted time check) or failed the issuer chain verification despite
     * verifying the CRL signature: fail closed instead of accepting the CRL
     * unverified. */
    issuer_dn = xmlSecGnuTLSX509CrlGetIssuerDN(crl);
    if(issuer_dn != NULL) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_CRL_VERIFY_FAILED, storeName,
            "no issuer candidate could be used to verify the CRL; issuer=%s",
            xmlSecErrorsSafeString((const char*)issuer_dn));
    } else {
        xmlSecOtherError(XMLSEC_ERRORS_R_CRL_VERIFY_FAILED, storeName,
            "no issuer candidate could be used to verify the CRL");
    }
    res = 0;

done:
    if(issuer_dn != NULL) {
        xmlFree(issuer_dn);
    }
    return(res);
}

/**
 * @brief Verifies @p crl by checking its time validity (thisUpdate/nextUpdate) first, then the CRL signature.
 * @param store the pointer to X509 key data store.
 * @param crl the CRL to verify.
 * @param keyInfoCtx the key info context for verification parameters.
 * @return 1 if verified, 0 if not verified, or a negative value on error.
 */
int
xmlSecGnuTLSX509StoreVerifyCrl(
    xmlSecKeyDataStorePtr store,
    gnutls_x509_crl_t crl,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    return(xmlSecGnuTLSX509StoreVerifyCrlInternal(store, crl, NULL, keyInfoCtx));
}

/* Verifies a CRL (time validity first, then signature), searching @p extra_certs
 * for the CRL issuer: 1 if verified, 0 if not verified, < 0 if error */
static int
xmlSecGnuTLSX509StoreVerifyCrlInternal(
    xmlSecKeyDataStorePtr store,
    gnutls_x509_crl_t crl,
    xmlSecPtrListPtr extra_certs,
    const xmlSecKeyInfoCtx* keyInfoCtx
) {
    xmlSecGnuTLSX509StoreCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecGnuTLSX509StoreId), -1);
    xmlSecAssert2(crl != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* do we even need to verify the CRL? */
    if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_DONT_VERIFY_CERTS) != 0) {
        return(1);
    }

    ctx = xmlSecGnuTLSX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);

    /* Verify time validity first (fast check) */
    ret = xmlSecGnuTLSX509StoreVerifyCrlTimeValidity(crl, keyInfoCtx, xmlSecKeyDataStoreGetName(store));
    if(ret < 0) {
        xmlSecInternalError("xmlSecGnuTLSX509StoreVerifyCrlTimeValidity", xmlSecKeyDataStoreGetName(store));
        return(-1);
    } else if(ret != 1) {
        /* Time validity check failed */
        return(0);
    }

    /* Verify CRL signature (slower check) */
    ret = xmlSecGnuTLSX509StoreVerifyCrlSignature(ctx, crl, extra_certs, keyInfoCtx, xmlSecKeyDataStoreGetName(store));
    if(ret < 0) {
        xmlSecInternalError("xmlSecGnuTLSX509StoreVerifyCrlSignature", xmlSecKeyDataStoreGetName(store));
        return(-1);
    } else if(ret != 1) {
        /* Signature verification failed */
        return(0);
    }

    /* Success: verified */
    return(1);
}


static int
xmlSecGnuTLSX509StoreInitialize(xmlSecKeyDataStorePtr store) {
    xmlSecGnuTLSX509StoreCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecKeyDataStoreCheckId(store, xmlSecGnuTLSX509StoreId), -1);

    ctx = xmlSecGnuTLSX509StoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);

    memset(ctx, 0, sizeof(xmlSecGnuTLSX509StoreCtx));

    ret = xmlSecPtrListInitialize(&(ctx->certsTrusted), xmlSecGnuTLSX509CrtListId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListInitialize(trusted)",
                            xmlSecKeyDataStoreGetName(store));
        return(-1);
    }

    ret = xmlSecPtrListInitialize(&(ctx->certsUntrusted), xmlSecGnuTLSX509CrtListId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListInitialize(untrusted)",
                            xmlSecKeyDataStoreGetName(store));
        return(-1);
    }

    ret = xmlSecPtrListInitialize(&(ctx->crls), xmlSecGnuTLSX509CrlListId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListInitialize(crls)",
                            xmlSecKeyDataStoreGetName(store));
        return(-1);
    }

    return(0);
}

static void
xmlSecGnuTLSX509StoreFinalize(xmlSecKeyDataStorePtr store) {
    xmlSecGnuTLSX509StoreCtxPtr ctx;
    xmlSecAssert(xmlSecKeyDataStoreCheckId(store, xmlSecGnuTLSX509StoreId));

    ctx = xmlSecGnuTLSX509StoreGetCtx(store);
    xmlSecAssert(ctx != NULL);

    xmlSecPtrListFinalize(&(ctx->certsTrusted));
    xmlSecPtrListFinalize(&(ctx->certsUntrusted));
    xmlSecPtrListFinalize(&(ctx->crls));

    memset(ctx, 0, sizeof(xmlSecGnuTLSX509StoreCtx));
}


/******************************************************************************
 *
 * Low-level x509 functions
 *
 *****************************************************************************/
#define XMLSEC_GNUTLS_DN_ATTRS_SIZE             1024

int
xmlSecGnuTLSX509DnsEqual(const xmlChar * left, const xmlChar * right) {
    xmlSecGnuTLSDnAttr * left_attrs = NULL;
    xmlSecGnuTLSDnAttr * right_attrs = NULL;
    int ret;
    int res = -1;

    xmlSecAssert2(left != NULL, -1);
    xmlSecAssert2(right != NULL, -1);

    /* fast version first */
    if(xmlStrEqual(left, right)) {
        return(1);
    }

    /* prepare */
    left_attrs = (xmlSecGnuTLSDnAttr *)xmlMalloc(XMLSEC_GNUTLS_DN_ATTRS_SIZE * sizeof(xmlSecGnuTLSDnAttr));
    if(left_attrs == NULL) {
        xmlSecMallocError(XMLSEC_GNUTLS_DN_ATTRS_SIZE * sizeof(xmlSecGnuTLSDnAttr), NULL);
        goto done;
    }
    xmlSecGnuTLSDnAttrsInitialize(left_attrs, XMLSEC_GNUTLS_DN_ATTRS_SIZE);

    right_attrs = (xmlSecGnuTLSDnAttr *)xmlMalloc(XMLSEC_GNUTLS_DN_ATTRS_SIZE * sizeof(xmlSecGnuTLSDnAttr));
    if(right_attrs == NULL) {
        xmlSecMallocError(XMLSEC_GNUTLS_DN_ATTRS_SIZE * sizeof(xmlSecGnuTLSDnAttr), NULL);
        goto done;
    }
    xmlSecGnuTLSDnAttrsInitialize(right_attrs, XMLSEC_GNUTLS_DN_ATTRS_SIZE);

    /* parse */
    ret = xmlSecGnuTLSDnAttrsParse(left, left_attrs, XMLSEC_GNUTLS_DN_ATTRS_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecGnuTLSDnAttrsParse(left)", NULL);
        goto done;
    }

    ret = xmlSecGnuTLSDnAttrsParse(right, right_attrs, XMLSEC_GNUTLS_DN_ATTRS_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecGnuTLSDnAttrsParse(right)", NULL);
        goto done;
    }

    /* compare */
    ret = xmlSecGnuTLSDnAttrsEqual(left_attrs, XMLSEC_GNUTLS_DN_ATTRS_SIZE,
                                    right_attrs, XMLSEC_GNUTLS_DN_ATTRS_SIZE);
    if(ret == 1) {
        res = 1;
    } else if(ret == 0) {
        res = 0;
    } else {
        xmlSecInternalError("xmlSecGnuTLSDnAttrsEqual", NULL);
        goto done;
    }

done:
    if(left_attrs != NULL) {
        xmlSecGnuTLSDnAttrsDeinitialize(left_attrs, XMLSEC_GNUTLS_DN_ATTRS_SIZE);
        xmlFree(left_attrs);
    }
    if(right_attrs != NULL) {
        xmlSecGnuTLSDnAttrsDeinitialize(right_attrs, XMLSEC_GNUTLS_DN_ATTRS_SIZE);
        xmlFree(right_attrs);
    }
    return(res);
}


/**
 * @brief Returns 1 if SKI matches, 0 if SKI doesn't match, and a negative value if an error occurs.
 */
int
xmlSecGnuTLSX509CertCompareSKI(gnutls_x509_crt_t cert, const xmlSecByte * ski, xmlSecSize skiSize) {
    xmlSecByte* buf = NULL;
    xmlSecSize bufSize;
    unsigned int critical = 0;
    int err;
    int res = -1;

    xmlSecAssert2(cert != NULL, -1);
    xmlSecAssert2(ski != NULL, -1);
    xmlSecAssert2(skiSize > 0, -1);

    /* get ski size */
    err = gnutls_x509_crt_get_subject_key_id(cert, NULL, &bufSize, &critical);
    if(err == GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE) {
        /* no SKI extension in the certificate, no match */
        res = 0;
        goto done;
    } else if((err != GNUTLS_E_SUCCESS) && (err != GNUTLS_E_SHORT_MEMORY_BUFFER)) {
        xmlSecGnuTLSError("gnutls_x509_crt_get_subject_key_id", err, NULL);
        goto done;
    }
    /* on GNUTLS_E_SUCCESS the SKI extension is present but empty (bufSize == 0);
     * the size comparison below rejects it against the caller's non-zero SKI,
     * as GnuTLS' is_issuer() does */

    if(skiSize != bufSize) {
        /* doesn't match */
        res = 0;
        goto done;
    }

    /* allocate buffer */
    buf = (xmlSecByte *)xmlMalloc(bufSize);
    if(buf == NULL) {
        xmlSecMallocError(bufSize, NULL);
        goto done;
    }

    /* write ski out */
    err = gnutls_x509_crt_get_subject_key_id(cert, buf, &bufSize, &critical);
    if(err != GNUTLS_E_SUCCESS) {
        xmlSecGnuTLSError("gnutls_x509_crt_get_subject_key_id", err, NULL);
        goto done;
    }

    /* compare */
    if(memcmp(ski, buf, bufSize) != 0) {
        /* doesn't match */
        res = 0;
        goto done;
    }

    /* match! */
    res = 1;

done:
    /* cleanup */
    if(buf != NULL) {
        xmlFree(buf);
    }
    return(res);
}

static gnutls_x509_crt_t
xmlSecGnuTLSX509FindCert(xmlSecPtrListPtr certs, xmlSecGnuTLSX509FindCertCtxPtr findCertCtx) {
    xmlSecSize ii, sz;
    int ret;

    xmlSecAssert2(certs != NULL, NULL);
    xmlSecAssert2(findCertCtx != NULL, NULL);

    /* todo: this is not the fastest way to search certs */
    sz = xmlSecPtrListGetSize(certs);
    for(ii = 0; (ii < sz); ++ii) {
        gnutls_x509_crt_t cert = xmlSecPtrListGetItem(certs, ii);
        if(cert == NULL) {
            xmlSecInternalError2("xmlSecPtrListGetItem", NULL, "pos=" XMLSEC_SIZE_FMT, ii);
            return(NULL);
        }


        /* returns 1 for match, 0 for no match, and a negative value if an error occurs */
        ret = xmlSecGnuTLSX509FindCertCtxMatch(findCertCtx, cert);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecGnuTLSX509FindCertCtxMatch", NULL, "pos=" XMLSEC_SIZE_FMT, ii);
            return(NULL);
        } else if(ret == 1) {
            return(cert);
        }
    }
    /* not found */
    return(NULL);
}

/* signed cert has issuer dn equal to our subject dn */
static gnutls_x509_crt_t
xmlSecGnuTLSX509FindSignedCert(xmlSecPtrListPtr certs, gnutls_x509_crt_t cert) {
    gnutls_x509_crt_t res = NULL;
    xmlChar * subject = NULL;
    xmlSecSize ii, sz;
    int ret;

    xmlSecAssert2(certs != NULL, NULL);
    xmlSecAssert2(cert != NULL, NULL);

    /* get subject */
    subject = xmlSecGnuTLSX509CertGetSubjectDN(cert);
    if(subject == NULL) {
        xmlSecInternalError("xmlSecGnuTLSX509CertGetSubjectDN", NULL);
        goto done;
    }

    /* todo: this is not the fastest way to search certs */
    sz = xmlSecPtrListGetSize(certs);
    for(ii = 0; (ii < sz) && (res == NULL); ++ii) {
        gnutls_x509_crt_t tmp;
        xmlChar * issuer;

        tmp = xmlSecPtrListGetItem(certs, ii);
        if(tmp == NULL) {
            xmlSecInternalError2("xmlSecPtrListGetItem", NULL,
                "pos=" XMLSEC_SIZE_FMT, ii);
            goto done;
        }

        if(tmp == cert) {
            /* same cert, skip for self-issued certs */
            continue;
        }

        issuer = xmlSecGnuTLSX509CertGetIssuerDN(tmp);
        if(issuer == NULL) {
            xmlSecInternalError2("xmlSecGnuTLSX509CertGetIssuerDN", NULL,
                "pos=" XMLSEC_SIZE_FMT, ii);
            goto done;
        }

        /* are we done? */
        ret = xmlSecGnuTLSX509DnsEqual(subject, issuer);
        if(ret < 0) {
            xmlSecInternalError("xmlSecGnuTLSX509DnsEqual", NULL);
            xmlFree(issuer);
            goto done;
        } else if(ret == 1) {
            /* the DNs match; also check the AKI/SKI pair in the dual direction
             * (the signed cert's AKI against our SKI), mirroring the check that
             * xmlSecGnuTLSX509FindSignerCert() applies, so that a cert which
             * merely shares our subject DN without actually being issued by us
             * does not make us look like a non-leaf */
            ret = xmlSecGnuTLSX509CertAkiMatchesSki(tmp, cert);
            if(ret < 0) {
                xmlSecInternalError("xmlSecGnuTLSX509CertAkiMatchesSki", NULL);
                xmlFree(issuer);
                goto done;
            }
            if(ret == 1) {
                res = tmp;
            }
        }
        xmlFree(issuer);
    }

done:
    if(subject != NULL) {
        xmlFree(subject);
    }
    return(res);
}

/* Check the AKI of @p cert against the SKI of @p issuer, the same check
 * that GnuTLS' find_issuer() performs in addition to the DN comparison.
 * Returns 1 if the identifiers match, or if either one is missing (the
 * check cannot be applied); returns 0 if both are present and do not
 * match, and a negative value if an error occurs. */
static int
xmlSecGnuTLSX509CertAkiMatchesSki(gnutls_x509_crt_t cert, gnutls_x509_crt_t issuer) {
    xmlSecByte* aki = NULL;
    xmlSecByte* ski = NULL;
    xmlSecSize akiSize = 0;
    xmlSecSize skiSize = 0;
    unsigned int critical = 0;
    int err;
    int res = -1;

    xmlSecAssert2(cert != NULL, -1);
    xmlSecAssert2(issuer != NULL, -1);

    /* get AKI size */
    err = gnutls_x509_crt_get_authority_key_id(cert, NULL, &akiSize, &critical);
    if((err == GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE) || (err == GNUTLS_E_X509_UNSUPPORTED_EXTENSION)) {
        /* no AKI key identifier in the certificate: either there is no AKI at
         * all, or the AKI carries the issuer name and serial number instead
         * of a key identifier (legal per RFC 5280); the check cannot be
         * applied, assume a match (GnuTLS' is_issuer() assumes a match in
         * this situation as well, though it does so for any negative result;
         * here other failures are reported as errors) */
        return(1);
    } else if((err != GNUTLS_E_SUCCESS) && (err != GNUTLS_E_SHORT_MEMORY_BUFFER)) {
        xmlSecGnuTLSError("gnutls_x509_crt_get_authority_key_id", err, NULL);
        goto done;
    }
    /* on GNUTLS_E_SUCCESS the key identifier is present but empty: akiSize
     * stays 0 and the size comparison below treats two empty identifiers as a
     * match and a zero-size identifier as a mismatch against a non-zero one,
     * exactly as GnuTLS' is_issuer() does */

    /* get SKI size */
    err = gnutls_x509_crt_get_subject_key_id(issuer, NULL, &skiSize, &critical);
    if(err == GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE) {
        /* no SKI in the issuer certificate: the check cannot be applied, assume a match */
        res = 1;
        goto done;
    } else if((err != GNUTLS_E_SUCCESS) && (err != GNUTLS_E_SHORT_MEMORY_BUFFER)) {
        xmlSecGnuTLSError("gnutls_x509_crt_get_subject_key_id", err, NULL);
        goto done;
    }
    /* on GNUTLS_E_SUCCESS the SKI extension is present but empty: skiSize
     * stays 0 and the size comparison below handles it */

    if(akiSize != skiSize) {
        /* doesn't match */
        res = 0;
        goto done;
    }

    if(akiSize == 0) {
        /* both key identifiers are present but empty: they match (a
           zero-length memcmp of two empty identifiers succeeds, exactly as in
           GnuTLS' is_issuer()); this also avoids the zero-size allocations
           below, since xmlMalloc(0) may return NULL */
        res = 1;
        goto done;
    }

    /* allocate buffers */
    aki = (xmlSecByte *)xmlMalloc(akiSize);
    if(aki == NULL) {
        xmlSecMallocError(akiSize, NULL);
        goto done;
    }
    ski = (xmlSecByte *)xmlMalloc(skiSize);
    if(ski == NULL) {
        xmlSecMallocError(skiSize, NULL);
        goto done;
    }

    /* read the identifiers */
    err = gnutls_x509_crt_get_authority_key_id(cert, aki, &akiSize, &critical);
    if(err != GNUTLS_E_SUCCESS) {
        xmlSecGnuTLSError("gnutls_x509_crt_get_authority_key_id", err, NULL);
        goto done;
    }
    err = gnutls_x509_crt_get_subject_key_id(issuer, ski, &skiSize, &critical);
    if(err != GNUTLS_E_SUCCESS) {
        xmlSecGnuTLSError("gnutls_x509_crt_get_subject_key_id", err, NULL);
        goto done;
    }

    /* compare */
    res = (memcmp(aki, ski, akiSize) == 0) ? 1 : 0;

done:
    if(aki != NULL) {
        xmlFree(aki);
    }
    if(ski != NULL) {
        xmlFree(ski);
    }
    return(res);
}

/* signer cert has subject dn equal to our issuer dn, and (when both are
 * present) its SKI matches our AKI */
static gnutls_x509_crt_t
xmlSecGnuTLSX509FindSignerCert(xmlSecPtrListPtr certs, gnutls_x509_crt_t cert) {
    gnutls_x509_crt_t res = NULL;
    xmlChar * issuer = NULL;
    xmlSecSize ii, sz;
    int ret;

    xmlSecAssert2(certs != NULL, NULL);
    xmlSecAssert2(cert != NULL, NULL);

    /* get issuer */
    issuer = xmlSecGnuTLSX509CertGetIssuerDN(cert);
    if(issuer == NULL) {
        xmlSecInternalError("xmlSecGnuTLSX509CertGetIssuerDN", NULL);
        goto done;
    }

    /* todo: this is not the fastest way to search certs */
    sz = xmlSecPtrListGetSize(certs);
    for(ii = 0; (ii < sz) && (res == NULL); ++ii) {
        gnutls_x509_crt_t tmp;
        xmlChar * subject;

        tmp = xmlSecPtrListGetItem(certs, ii);
        if(tmp == NULL) {
            xmlSecInternalError2("xmlSecPtrListGetItem", NULL,
                "pos=" XMLSEC_SIZE_FMT, ii);
            goto done;
        }

        subject = xmlSecGnuTLSX509CertGetSubjectDN(tmp);
        if(subject == NULL) {
            xmlSecInternalError2("xmlSecGnuTLSX509CertGetSubjectDN", NULL,
                "pos=" XMLSEC_SIZE_FMT, ii);
            goto done;
        }

        /* are we done? */
        ret = xmlSecGnuTLSX509DnsEqual(issuer, subject);
        if(ret < 0) {
            xmlSecInternalError("xmlSecGnuTLSX509DnsEqual", NULL);
            xmlFree(subject);
            goto done;
        } else if(ret == 1) {
            /* the DNs match; also check the AKI/SKI pair to disambiguate
             * candidates that share the same subject DN */
            ret = xmlSecGnuTLSX509CertAkiMatchesSki(cert, tmp);
            if(ret < 0) {
                xmlSecInternalError("xmlSecGnuTLSX509CertAkiMatchesSki", NULL);
                xmlFree(subject);
                goto done;
            }
            if(ret == 1) {
                res = tmp;
            }
        }
        xmlFree(subject);
    }

done:
    if(issuer != NULL) {
        xmlFree(issuer);
    }
    return(res);
}

#else /* XMLSEC_NO_X509 */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* XMLSEC_NO_X509 */
