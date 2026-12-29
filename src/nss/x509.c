/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 * Copyright (c) 2003 America Online, Inc.  All rights reserved.
 */
/**
 * @addtogroup xmlsec_nss_x509
 * @brief X509 certificates implementation for NSS.
 */
#include "globals.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <prmem.h>
#include <keyhi.h>
#include <cert.h>
#include <certdb.h>
#include <pk11pub.h>
#include <sechash.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/errors.h>
#include <xmlsec/xmltree.h>

#include <xmlsec/nss/crypto.h>
#include <xmlsec/nss/x509.h>

#include <xmlsec/private/base64.h>
#include <xmlsec/private/keys.h>
#include <xmlsec/private/keyinfo.h>
#include <xmlsec/private/x509.h>
#include <xmlsec/private/keydata.h>
#include <xmlsec/private/xmltree.h>

#include <xmlsec/nss/private/crypto.h>
#include <xmlsec/nss/private/pkikeys.h>

#include "../cast_helpers.h"
#include "../x509_helpers.h"
#include "private.h"

#ifndef XMLSEC_NO_X509

/******************************************************************************
 *
 * X509 utility functions
 *
 *****************************************************************************/
static int              xmlSecNssVerifyAndAdoptX509KeyData     (xmlSecKeyPtr key,
                                                                xmlSecKeyDataPtr data,
                                                                xmlSecKeyInfoCtxPtr keyInfoCtx);

static int              xmlSecNssX509SECItemWrite               (SECItem* secItem,
                                                                 xmlSecBufferPtr buf);
static xmlChar*         xmlSecNssX509NameWrite                  (CERTName* nm);

static int              xmlSecNssX509DigestWrite                (CERTCertificate* cert,
                                                                 const xmlChar* algorithm,
                                                                 xmlSecBufferPtr buf);
static void             xmlSecNssX509CertDebugDump              (CERTCertificate* cert,
                                                                 FILE* output);
static void             xmlSecNssX509CertDebugXmlDump           (CERTCertificate* cert,
                                                                 FILE* output);


/******************************************************************************
 *
 * Internal NSS X509 data CTX
 *
 *****************************************************************************/
typedef struct _xmlSecNssX509DataCtx {
    CERTCertificate*  keyCert;  /* OWNED BY certsList */

    CERTCertList*    certsList;
    unsigned int     numCerts;

    xmlSecNssX509CrlNodePtr crlsList;
    xmlSecNssX509CrlNodePtr crlsTail; /* last node of crlsList, for O(1) appends */
    unsigned int     numCrls;
} xmlSecNssX509DataCtx, *xmlSecNssX509DataCtxPtr;

/******************************************************************************
 *
 * &lt;dsig:X509Data/&gt; processing (http://www.w3.org/TR/xmldsig-core/#sec-X509Data)
 *
 *****************************************************************************/
XMLSEC_KEY_DATA_DECLARE(NssX509Data, xmlSecNssX509DataCtx)
#define xmlSecNssX509DataSize XMLSEC_KEY_DATA_SIZE(NssX509Data)

static int              xmlSecNssKeyDataX509Initialize  (xmlSecKeyDataPtr data);
static int              xmlSecNssKeyDataX509Duplicate   (xmlSecKeyDataPtr dst,
                                                         xmlSecKeyDataPtr src);
static void             xmlSecNssKeyDataX509Finalize    (xmlSecKeyDataPtr data);
static int              xmlSecNssKeyDataX509XmlRead     (xmlSecKeyDataId id,
                                                         xmlSecKeyPtr key,
                                                         xmlNodePtr node,
                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);
static int              xmlSecNssKeyDataX509XmlWrite    (xmlSecKeyDataId id,
                                                         xmlSecKeyPtr key,
                                                         xmlNodePtr node,
                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);

static void             xmlSecNssKeyDataX509DebugDump   (xmlSecKeyDataPtr data,
                                                         FILE* output);
static void             xmlSecNssKeyDataX509DebugXmlDump(xmlSecKeyDataPtr data,
                                                         FILE* output);

typedef struct _xmlSecNssDataX509Context {
    xmlSecSize crtPos;
    xmlSecSize crtSize;
    xmlSecSize crlPos;
    xmlSecSize crlSize;
    /* Iterators over the lists, advanced as items are written in order,
     * so writing all items is O(n) instead of rescanning from the head
     * for every position. */
    CERTCertListNode* curCert;
    xmlSecNssX509CrlNodePtr curCrl;
} xmlSecNssDataX509Context;

static int              xmlSecNssKeyDataX509Read        (xmlSecKeyDataPtr data,
                                                         xmlSecKeyX509DataValuePtr x509Value,
                                                         xmlSecKeysMngrPtr keysMngr,
                                                         unsigned int flags);
static int              xmlSecNssKeyDataX509Write        (xmlSecKeyDataPtr data,
                                                         xmlSecKeyX509DataValuePtr x509Value,
                                                         int content,
                                                         void* context);

static xmlSecKeyDataKlass xmlSecNssKeyDataX509Klass = {
    sizeof(xmlSecKeyDataKlass),
    xmlSecNssX509DataSize,

    /* data */
    xmlSecNameX509Data,
    xmlSecKeyDataUsageReadFromFile | xmlSecKeyDataUsageKeyInfoNode | xmlSecKeyDataUsageRetrievalMethodNodeXml,
                                                /* xmlSecKeyDataUsage usage; */
    xmlSecHrefX509Data,                         /* const xmlChar* href; */
    xmlSecNodeX509Data,                         /* const xmlChar* dataNodeName; */
    xmlSecDSigNs,                               /* const xmlChar* dataNodeNs; */

    /* constructors/destructor */
    xmlSecNssKeyDataX509Initialize,             /* xmlSecKeyDataInitMethod initialize; */
    xmlSecNssKeyDataX509Duplicate,              /* xmlSecKeyDataDuplicateMethod duplicate; */
    xmlSecNssKeyDataX509Finalize,               /* xmlSecKeyDataFinalizeMethod finalize; */
    NULL,                                       /* xmlSecKeyDataGenerateMethod generate; */

    /* get info */
    NULL,                                       /* xmlSecKeyDataGetTypeMethod getType; */
    NULL,                                       /* xmlSecKeyDataGetSizeMethod getSize; */
    NULL,                                       /* DEPRECATED xmlSecKeyDataGetIdentifier getIdentifier; */

    /* read/write */
    xmlSecNssKeyDataX509XmlRead,                /* xmlSecKeyDataXmlReadMethod xmlRead; */
    xmlSecNssKeyDataX509XmlWrite,               /* xmlSecKeyDataXmlWriteMethod xmlWrite; */
    NULL,                                       /* xmlSecKeyDataBinReadMethod binRead; */
    NULL,                                       /* xmlSecKeyDataBinWriteMethod binWrite; */

    /* debug */
    xmlSecNssKeyDataX509DebugDump,              /* xmlSecKeyDataDebugDumpMethod debugDump; */
    xmlSecNssKeyDataX509DebugXmlDump,           /* xmlSecKeyDataDebugDumpMethod debugXmlDump; */

    /* reserved for the future */
    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief The NSS X509 key data klass.
 * @details The NSS X509 key data klass (http://www.w3.org/TR/xmldsig-core/#sec-X509Data).
 * @return the X509 data klass.
 */
xmlSecKeyDataId
xmlSecNssKeyDataX509GetKlass(void) {
    return(&xmlSecNssKeyDataX509Klass);
}

/**
 * @brief Gets the certificate from which the key was extracted.
 * @param data the pointer to X509 key data.
 *
 *
 * @return a borrowed pointer to the key's certificate, or NULL if key data
 * was not used for key extraction or an error occurs; the caller must NOT
 * free it.
 */
CERTCertificate*
xmlSecNssKeyDataX509GetKeyCert(xmlSecKeyDataPtr data) {
    xmlSecNssX509DataCtxPtr ctx;

    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecNssKeyDataX509Id), NULL);

    ctx = xmlSecNssX509DataGetCtx(data);
    xmlSecAssert2(ctx != NULL, NULL);

    return(ctx->keyCert);
}

/**
 * @brief Gets the list of CRLs in @p data.
 * @param data the pointer to X509 key data.
 * @return a borrowed pointer to the list of CRLs in @p data or NULL if there
 * are no CRLs; the caller must NOT free it.
 */
xmlSecNssX509CrlNodePtr
xmlSecNssKeyDataX509GetCrls(xmlSecKeyDataPtr data) {
    xmlSecNssX509DataCtxPtr ctx;

    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecNssKeyDataX509Id), NULL);

    ctx = xmlSecNssX509DataGetCtx(data);
    xmlSecAssert2(ctx != NULL, NULL);

    return(ctx->crlsList);
}

/* Verifies the CRLs attached to @p data with @p store and copies the verified
 * ones to a new NULL-terminated array of borrowed CERTSignedCrl* pointers.
 * The CRLs that fail verification are silently skipped.
 * Returns 0 on success, -1 on error; *res receives the new array (the caller
 * must free it with xmlFree()) or NULL if there are no CRLs or none of them was
 * verified. */
int
xmlSecNssX509DataVerifyAndCopyKeyInfoCrls(
    xmlSecKeyDataStorePtr store,
    xmlSecKeyDataPtr data,
    xmlSecKeyInfoCtxPtr keyInfoCtx,
    const CERTSignedCrl* const** res
) {
    xmlSecNssX509CrlNodePtr cur;
    xmlSecNssX509CrlNodePtr crlsList;
    const CERTSignedCrl** arr;
    xmlSecSize numCrls = 0;
    xmlSecSize numVerified = 0;
    int ret;

    xmlSecAssert2(store != NULL, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(res != NULL, -1);
    xmlSecAssert2(*res == NULL, -1);

    *res = NULL;

    crlsList = xmlSecNssKeyDataX509GetCrls(data);
    if(crlsList == NULL) {
        return(0);
    }

    /* count the CRLs */
    for(cur = crlsList; cur != NULL; cur = cur->next) {
        if(cur->crl != NULL) {
            ++numCrls;
        }
    }
    if(numCrls == 0) {
        return(0);
    }

    arr = (const CERTSignedCrl**)xmlMalloc((numCrls + 1) * sizeof(CERTSignedCrl*));
    if(arr == NULL) {
        xmlSecMallocError((numCrls + 1) * sizeof(CERTSignedCrl*), NULL);
        return(-1);
    }

    /* verify each CRL and keep the verified ones */
    for(cur = crlsList; cur != NULL; cur = cur->next) {
        if(cur->crl == NULL) {
            continue;
        }
        ret = xmlSecNssX509StoreVerifyCrl(store, cur->crl, keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNssX509StoreVerifyCrl", NULL);
            xmlFree(arr);
            return(-1);
        } else if(ret != 1) {
            /* skip the CRLs that fail verification */
            continue;
        }
        arr[numVerified] = cur->crl;
        ++numVerified;
    }
    arr[numVerified] = NULL;

    if(numVerified == 0) {
        /* none of the CRLs was verified, nothing to report */
        xmlFree(arr);
    } else {
        *res = arr;
    }

    /* success */
    return(0);
}

static CERTCertListNode*
xmlSecNssKeyDataX509FindCertInternal(xmlSecNssX509DataCtxPtr ctx, CERTCertificate* cert) {
    CERTCertListNode* cur;

    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(cert != NULL, NULL);

    if(ctx->certsList == NULL) {
        return(NULL);
    }
    /* only the exact same cert object is matched here: content-equal certs with
     * distinct pointers are NOT deduplicated (matching the OpenSSL and GnuTLS
     * backends, which only remove the exact pointer); comparing the full DER
     * of every list element would make adopting n certs O(n^2) */
    for(cur = CERT_LIST_HEAD(ctx->certsList); !CERT_LIST_END(cur, ctx->certsList); cur = CERT_LIST_NEXT(cur)) {
        if(cur->cert == cert) {
            return(cur);
        }
    }
    return(NULL);
}

static int
xmlSecNssKeyDataX509AddCertInternal(xmlSecNssX509DataCtxPtr ctx, CERTCertificate* cert, int isKeyCert) {
    CERTCertListNode* existingCertNode;
    SECStatus rv;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(cert != NULL, -1);

    if(ctx->certsList == NULL) {
        ctx->certsList = CERT_NewCertList();
        if(ctx->certsList == NULL) {
            xmlSecNssError("CERT_NewCertList", NULL);
            return(-1);
        }
    }

    /* we don't want the exact same cert object twice: if this cert is already
     * in the list, remove it so it can be re-inserted below (e.g. when a cert
     * previously adopted as a chain cert becomes the key cert); see
     * xmlSecNssKeyDataX509FindCertInternal for the matching rules.
     * NOTE: CERT_RemoveCertListNode() drops the list's reference to the
     * certificate (via CERT_DestroyCertificate()), so when the incoming cert
     * pointer is the one being removed, the caller must own an additional
     * reference (the internal callers obtain one via CERT_DupCertificate())
     * so the certificate stays alive for re-insertion below. */
    existingCertNode = xmlSecNssKeyDataX509FindCertInternal(ctx, cert);
    if(existingCertNode != NULL) {
        CERT_RemoveCertListNode(existingCertNode);
        --ctx->numCerts;
    }

    /* ensure that key cert is the first one */
    if(isKeyCert != 0) {
        rv = CERT_AddCertToListHead(ctx->certsList, cert);
        if(rv != SECSuccess) {
            xmlSecNssError("CERT_AddCertToListHead", NULL);
            return(-1);
        }
    } else {
        rv = CERT_AddCertToListTail(ctx->certsList, cert);
        if(rv != SECSuccess) {
            xmlSecNssError("CERT_AddCertToListTail", NULL);
            return(-1);
        }
    }
    ++ctx->numCerts;

    /* done */
    return(0);
}

/**
 * @brief Adds certificate to the X509 key data and sets it as the key's certificate in @p data.
 * @param data the pointer to X509 key data.
 * @param cert the pointer to NSS X509 certificate.
 *
 * On success, the @p data owns the cert.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecNssKeyDataX509AdoptKeyCert(xmlSecKeyDataPtr data, CERTCertificate* cert) {
    xmlSecNssX509DataCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecNssKeyDataX509Id), -1);
    xmlSecAssert2(cert != NULL, -1);

    ctx = xmlSecNssX509DataGetCtx(data);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->keyCert == NULL, -1);

    ret = xmlSecNssKeyDataX509AddCertInternal(ctx, cert, 1); /* key cert */
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssKeyDataX509AddCertInternal", NULL);
        return(-1);
    }

    /* cert is now owned by data, we can't fail or there will be a double free */
    ctx->keyCert = cert;
    return(0);
}

/**
 * @brief Adds certificate to the X509 key data.
 * @param data the pointer to X509 key data.
 * @param cert the pointer to NSS X509 certificate.
 *
 * On success, the @p data owns the cert.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecNssKeyDataX509AdoptCert(xmlSecKeyDataPtr data, CERTCertificate* cert) {
    xmlSecNssX509DataCtxPtr ctx;

    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecNssKeyDataX509Id), -1);
    xmlSecAssert2(cert != NULL, -1);

    ctx = xmlSecNssX509DataGetCtx(data);
    xmlSecAssert2(ctx != NULL, -1);

    /* pkcs12 files sometimes have key cert twice: as the key cert and as the cert in the chain */
    if((ctx->keyCert != NULL) && ((ctx->keyCert == cert) || (CERT_CompareCerts(cert, ctx->keyCert) == PR_TRUE))) {
        CERT_DestroyCertificate(cert); /* caller expects data to own the cert on success. */
        return(0);
    }

    return(xmlSecNssKeyDataX509AddCertInternal(ctx, cert, 0)); /* not a key cert */
}

/**
 * @brief Gets a certificate from X509 key data.
 * @param data the pointer to X509 key data.
 * @param pos the desired certificate position.
 *
 *
 * @return a borrowed pointer to the certificate, or NULL if @p pos is larger
 * than the number of certificates in @p data or an error occurs; the caller
 * must NOT free it.
 */
CERTCertificate*
xmlSecNssKeyDataX509GetCert(xmlSecKeyDataPtr data, xmlSecSize pos) {
    xmlSecNssX509DataCtxPtr ctx;
    CERTCertListNode* cur;

    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecNssKeyDataX509Id), NULL);

    ctx = xmlSecNssX509DataGetCtx(data);
    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(ctx->certsList != NULL, NULL);
    xmlSecAssert2(pos < ctx->numCerts, NULL);

    /* to ensure that key cert is always first we put it at the top of the list
     * in xmlSecNssKeyDataX509AddCertInternal */
    for(cur = CERT_LIST_HEAD(ctx->certsList); !CERT_LIST_END(cur, ctx->certsList); cur = CERT_LIST_NEXT(cur)) {
        if(pos == 0) {
            return(cur->cert);
        }
        --pos;
    }

    /* not found: should not be here */
    return (NULL);
}

/**
 * @brief Gets the number of certificates in @p data.
 * @param data the pointer to X509 key data.
 * @return the number of certificates in @p data.
 */
xmlSecSize
xmlSecNssKeyDataX509GetCertsSize(xmlSecKeyDataPtr data) {
    xmlSecNssX509DataCtxPtr ctx;

    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecNssKeyDataX509Id), 0);

    ctx = xmlSecNssX509DataGetCtx(data);
    xmlSecAssert2(ctx != NULL, 0);
    return(ctx->numCerts);
}

/**
 * @brief Adds CRL to the X509 key data.
 * @param data the pointer to X509 key data.
 * @param crl the pointer to NSS X509 CRL.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecNssKeyDataX509AdoptCrl(xmlSecKeyDataPtr data, CERTSignedCrl* crl) {
    xmlSecNssX509DataCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecNssKeyDataX509Id), -1);
    xmlSecAssert2(crl != NULL, -1);

    ctx = xmlSecNssX509DataGetCtx(data);
    xmlSecAssert2(ctx != NULL, -1);

    ret = xmlSecNssX509CrlListAdoptCrl(&(ctx->crlsList), &(ctx->crlsTail), crl);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssX509CrlListAdoptCrl", xmlSecKeyDataGetName(data));
        return(-1);
    }
    /* keep the counter updated */
    ctx->numCrls++;
    return(0);
}

/**
 * @brief Gets a CRL from X509 key data.
 * @param data the pointer to X509 key data.
 * @param pos the desired CRL position.
 *
 *
 * @return a borrowed pointer to the CRL, or NULL if @p pos is larger than
 * the number of CRLs in @p data or an error occurs; the caller must NOT free
 * it.
 */
CERTSignedCrl *
xmlSecNssKeyDataX509GetCrl(xmlSecKeyDataPtr data, xmlSecSize pos) {
    xmlSecNssX509DataCtxPtr ctx;
    xmlSecNssX509CrlNodePtr head;

    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecNssKeyDataX509Id), NULL);
    ctx = xmlSecNssX509DataGetCtx(data);
    xmlSecAssert2(ctx != NULL, NULL);

    xmlSecAssert2(ctx->crlsList != NULL, NULL);
    xmlSecAssert2(pos < ctx->numCrls, NULL);

    head = ctx->crlsList;
    while (pos > 0)
    {
        head = head->next;
        pos--;
    }

    return (head->crl);
}

/**
 * @brief Gets the number of CRLs in @p data.
 * @param data the pointer to X509 key data.
 * @return the number of CRLs in @p data.
 */
xmlSecSize
xmlSecNssKeyDataX509GetCrlsSize(xmlSecKeyDataPtr data) {
    xmlSecNssX509DataCtxPtr ctx;

    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecNssKeyDataX509Id), 0);

    ctx = xmlSecNssX509DataGetCtx(data);
    xmlSecAssert2(ctx != NULL, 0);

    return(ctx->numCrls);
}

static int
xmlSecNssKeyDataX509Initialize(xmlSecKeyDataPtr data) {
    xmlSecNssX509DataCtxPtr ctx;

    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecNssKeyDataX509Id), -1);

    ctx = xmlSecNssX509DataGetCtx(data);
    xmlSecAssert2(ctx != NULL, -1);

    memset(ctx, 0, sizeof(xmlSecNssX509DataCtx));
    return(0);
}

static void
xmlSecNssKeyDataX509Finalize(xmlSecKeyDataPtr data) {
    xmlSecNssX509DataCtxPtr ctx;

    xmlSecAssert(xmlSecKeyDataCheckId(data, xmlSecNssKeyDataX509Id));

    ctx = xmlSecNssX509DataGetCtx(data);
    xmlSecAssert(ctx != NULL);

    if(ctx->certsList != NULL) {
        CERT_DestroyCertList(ctx->certsList);
        ctx->certsList = NULL;
    }
    if(ctx->crlsList != NULL) {
        xmlSecNssX509CrlListDestroy(ctx->crlsList);
        ctx->crlsList = NULL;
    }

    memset(ctx, 0, sizeof(xmlSecNssX509DataCtx));
}

static int
xmlSecNssKeyDataX509Duplicate(xmlSecKeyDataPtr dst, xmlSecKeyDataPtr src) {
    xmlSecNssX509DataCtxPtr ctxSrc, ctxDst;
    int ret;

    xmlSecAssert2(xmlSecKeyDataCheckId(dst, xmlSecNssKeyDataX509Id), -1);
    xmlSecAssert2(xmlSecKeyDataCheckId(src, xmlSecNssKeyDataX509Id), -1);

    ctxSrc = xmlSecNssX509DataGetCtx(src);
    xmlSecAssert2(ctxSrc != NULL, -1);

    /* dst should not have any data */
    ctxDst = xmlSecNssX509DataGetCtx(dst);
    xmlSecAssert2(ctxDst != NULL, -1);
    xmlSecAssert2(ctxDst->keyCert == NULL, -1);
    xmlSecAssert2(ctxDst->certsList == NULL, -1);
    xmlSecAssert2(ctxDst->crlsList == NULL, -1);
    xmlSecAssert2(ctxDst->crlsTail == NULL, -1);

    /* certs */
    if(ctxSrc->certsList != NULL) {
        CERTCertListNode* cur;
        CERTCertificate* cert;

        for(cur = CERT_LIST_HEAD(ctxSrc->certsList); !CERT_LIST_END(cur, ctxSrc->certsList); cur = CERT_LIST_NEXT(cur)) {
            xmlSecAssert2(cur->cert != NULL, -1);
            cert = CERT_DupCertificate(cur->cert);
            if(cert == NULL) {
                xmlSecNssError("CERT_DupCertificate", NULL);
                return(-1);
            }

            /* handle key cert */
            if(cur->cert == ctxSrc->keyCert) {
                ret = xmlSecNssKeyDataX509AdoptKeyCert(dst, cert);
                if(ret < 0) {
                    xmlSecInternalError("xmlSecNssKeyDataX509AdoptKeyCert", NULL);
                    CERT_DestroyCertificate(cert);
                    return(-1);
                }
            } else {
                ret = xmlSecNssKeyDataX509AdoptCert(dst, cert);
                if(ret < 0) {
                    xmlSecInternalError("xmlSecNssKeyDataX509AdoptCert", NULL);
                    CERT_DestroyCertificate(cert);
                    return(-1);
                }
            }
            /* cert is owned by dst now */
        }
    }

    /* crls */
    if(ctxSrc->crlsList != NULL) {
        xmlSecNssX509CrlNodePtr crlsTail = NULL;

        ctxDst->crlsList = xmlSecNssX509CrlListDuplicate(ctxSrc->crlsList, &crlsTail);
        if(ctxDst->crlsList == NULL) {
            xmlSecInternalError("xmlSecNssX509CrlListDuplicate", NULL);
            return(-1);
        }
        ctxDst->crlsTail = crlsTail;
        ctxDst->numCrls = ctxSrc->numCrls;
    }

    /* done */
    return(0);
}


static int
xmlSecNssKeyDataX509XmlRead(
    xmlSecKeyDataId id,
    xmlSecKeyPtr key,
    xmlNodePtr node,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlSecKeyDataPtr data;
    int ret;

    xmlSecAssert2(id == xmlSecNssKeyDataX509Id, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    data = xmlSecKeyDataCreate(xmlSecNssKeyDataX509Id);
    if(data == NULL) {
        xmlSecInternalError("xmlSecKeyDataCreate(xmlSecNssKeyDataX509Id)", xmlSecKeyDataIdGetName(id));
        return(-1);
    }

    ret = xmlSecKeyDataX509XmlRead(key, data, node, keyInfoCtx, xmlSecNssKeyDataX509Read);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyDataX509XmlRead", xmlSecKeyDataIdGetName(id));
        xmlSecKeyDataDestroy(data);
        return(-1);
    }

    /* try to extract the key from certificates */
    ret = xmlSecNssVerifyAndAdoptX509KeyData(key, data, keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssVerifyAndAdoptX509KeyData", xmlSecKeyDataIdGetName(id));
        xmlSecKeyDataDestroy(data);
        return(-1);
    } else if(ret != 1) {
        /* no errors but key was not found and data was not adopted */
        xmlSecKeyDataDestroy(data);
        return(0);
    }
    data = NULL; /* owned by key now */

    /* success */
    return(0);
}

static int
xmlSecNssKeyDataX509XmlWrite(
    xmlSecKeyDataId id,
    xmlSecKeyPtr key,
    xmlNodePtr node,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlSecKeyDataPtr data;
    xmlSecNssDataX509Context context;
    xmlSecNssX509DataCtxPtr x509Ctx;
    int ret;

    xmlSecAssert2(id == xmlSecNssKeyDataX509Id, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* get x509 data */
    data = xmlSecKeyDataListGet(key, id);
    if(data == NULL) {
        /* no x509 data in the key */
        return(0);
    }
    x509Ctx = xmlSecNssX509DataGetCtx(data);
    xmlSecAssert2(x509Ctx != NULL, -1);

    /* setup context */
    context.crtPos = context.crlPos = 0;
    context.crtSize = xmlSecNssKeyDataX509GetCertsSize(data);
    context.crlSize = xmlSecNssKeyDataX509GetCrlsSize(data);
    context.curCert = NULL;
    context.curCrl = NULL;

    /* CERT_LIST_HEAD() returns the list sentinel, not NULL, for an empty
     * list, so only start iterating when the list is non-empty */
    if((x509Ctx->certsList != NULL) && (!CERT_LIST_EMPTY(x509Ctx->certsList))) {
        context.curCert = CERT_LIST_HEAD(x509Ctx->certsList);
    }
    context.curCrl = x509Ctx->crlsList;

    ret = xmlSecKeyDataX509XmlWrite(data, node, keyInfoCtx,
        xmlSecBase64GetDefaultLineSize(), 1, /* add line breaks */
        xmlSecNssKeyDataX509Write, &context);
    if(ret < 0) {
        xmlSecInternalError3("xmlSecKeyDataX509XmlWrite",
            xmlSecKeyDataIdGetName(id),
            "crtSize=" XMLSEC_SIZE_FMT "; crlSize=" XMLSEC_SIZE_FMT,
            context.crtSize, context.crlSize);
        return(-1);
    }

    /* success */
    return(0);
}

static void
xmlSecNssKeyDataX509DebugDump(xmlSecKeyDataPtr data, FILE* output) {
    CERTCertificate* cert;
    xmlSecNssX509DataCtxPtr ctx;
    CERTCertListNode* cur;

    xmlSecAssert(xmlSecKeyDataCheckId(data, xmlSecNssKeyDataX509Id));
    xmlSecAssert(output != NULL);

    fprintf(output, "=== X509 Data:\n");
    cert = xmlSecNssKeyDataX509GetKeyCert(data);
    if(cert != NULL) {
        fprintf(output, "==== Key Certificate:\n");
        xmlSecNssX509CertDebugDump(cert, output);
    }

    /* walk the list directly instead of indexed access, which
     * rescans from the head for every position */
    ctx = xmlSecNssX509DataGetCtx(data);
    xmlSecAssert(ctx != NULL);
    if(ctx->certsList != NULL) {
        for(cur = CERT_LIST_HEAD(ctx->certsList); !CERT_LIST_END(cur, ctx->certsList); cur = CERT_LIST_NEXT(cur)) {
            if(cur->cert == NULL) {
                xmlSecInternalError("xmlSecNssX509CertDebugDump", xmlSecKeyDataGetName(data));
                return;
            }
            fprintf(output, "==== Certificate:\n");
            xmlSecNssX509CertDebugDump(cur->cert, output);
        }
    }

    /* we don't print out crls */
}

static void
xmlSecNssKeyDataX509DebugXmlDump(xmlSecKeyDataPtr data, FILE* output) {
    CERTCertificate* cert;
    xmlSecNssX509DataCtxPtr ctx;
    CERTCertListNode* cur;

    xmlSecAssert(xmlSecKeyDataCheckId(data, xmlSecNssKeyDataX509Id));
    xmlSecAssert(output != NULL);

    fprintf(output, "<X509Data>\n");
    cert = xmlSecNssKeyDataX509GetKeyCert(data);
    if(cert != NULL) {
        fprintf(output, "<KeyCertificate>\n");
        xmlSecNssX509CertDebugXmlDump(cert, output);
        fprintf(output, "</KeyCertificate>\n");
    }

    /* walk the list directly, as in xmlSecNssKeyDataX509DebugDump */
    ctx = xmlSecNssX509DataGetCtx(data);
    xmlSecAssert(ctx != NULL);
    if(ctx->certsList != NULL) {
        for(cur = CERT_LIST_HEAD(ctx->certsList); !CERT_LIST_END(cur, ctx->certsList); cur = CERT_LIST_NEXT(cur)) {
            if(cur->cert == NULL) {
                xmlSecInternalError("xmlSecNssX509CertDebugXmlDump", xmlSecKeyDataGetName(data));
                return;
            }
            fprintf(output, "<Certificate>\n");
            xmlSecNssX509CertDebugXmlDump(cur->cert, output);
            fprintf(output, "</Certificate>\n");
        }
    }

    /* we don't print out crls */
    fprintf(output, "</X509Data>\n");
}

/* xmlSecKeyDataX509Read: 0 on success and a negative value otherwise */
static int
xmlSecNssKeyDataX509Read(
    xmlSecKeyDataPtr data,
    xmlSecKeyX509DataValuePtr x509Value,
    xmlSecKeysMngrPtr keysMngr,
    unsigned int flags
) {
    CERTCertDBHandle *certDb;
    CERTCertificate* cert = NULL;
    CERTSignedCrl* crl = NULL;
    int ret;
    int res = -1;

    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecNssKeyDataX509Id), -1);
    xmlSecAssert2(x509Value != NULL, -1);
    xmlSecAssert2(keysMngr != NULL, -1);

    certDb = CERT_GetDefaultCertDB();
    if(certDb == NULL) {
        xmlSecNssError("CERT_GetDefaultCertDB", xmlSecKeyDataGetName(data));
        goto done;
    }

    /* read CRT or CRL */
    if(xmlSecBufferGetSize(&(x509Value->cert)) > 0) {
        cert = xmlSecNssX509CertDerRead(certDb,
            xmlSecBufferGetData(&(x509Value->cert)),
            xmlSecBufferGetSize(&(x509Value->cert))
        );
        if(cert == NULL) {
            xmlSecInternalError("xmlSecNssX509CertDerRead", xmlSecKeyDataGetName(data));
            goto done;
        }
    }
    if(xmlSecBufferGetSize(&(x509Value->crl)) > 0) {
        crl = xmlSecNssX509CrlDerRead(xmlSecBufferGetData(&(x509Value->crl)),
            xmlSecBufferGetSize(&(x509Value->crl)), flags);
        if(crl == NULL) {
            xmlSecInternalError("xmlSecNssX509CrlDerRead", xmlSecKeyDataGetName(data));
            goto done;
        }
    }

    /* if there is no cert in the X509Data node then try to find one */
    if(cert == NULL) {
        xmlSecKeyDataStorePtr x509Store;
        int stopOnUnknownCert = 0;

        x509Store = xmlSecKeysMngrDataStoresGet(keysMngr, xmlSecNssX509StoreId);
        if(x509Store == NULL) {
            xmlSecInternalError("xmlSecKeysMngrDataStoresGet", xmlSecKeyDataGetName(data));
            goto done;
        }

        /* determine what to do */
        if((flags & XMLSEC_KEYINFO_FLAGS_X509DATA_STOP_ON_UNKNOWN_CERT) != 0) {
            stopOnUnknownCert = 1;
        }
        cert = xmlSecNssX509StoreFindCertByValue(x509Store, x509Value);
        if((cert == NULL) && (stopOnUnknownCert != 0)) {
            xmlSecOtherError(XMLSEC_ERRORS_R_CERT_NOT_FOUND, xmlSecKeyDataGetName(data), "cert lookup");
            goto done;
        }
    }

    /* if we found a cert or a crl, then add it to the data */
    if(cert != NULL) {
        ret = xmlSecNssKeyDataX509AdoptCert(data, cert);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNssKeyDataX509AdoptCert", xmlSecKeyDataGetName(data));
            goto done;
        }
        cert = NULL; /* owned by data now */
    }
    if(crl != NULL) {
        ret = xmlSecNssKeyDataX509AdoptCrl(data, crl);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNssKeyDataX509AdoptCrl", xmlSecKeyDataGetName(data));
            goto done;
        }
        crl = NULL; /* owned by data now */
    }

    /* success */
    res = 0;

done:
    /* cleanup */
    if(cert != NULL) {
        CERT_DestroyCertificate(cert);
    }
    if(crl != NULL) {
        SEC_DestroyCrl(crl);
    }
    return(res);
}

/* xmlSecKeyDataX509Write: returns 1 on success, 0 if no more certs/crls are available,
 * or a negative value if an error occurs.
 */
static int
xmlSecNssKeyDataX509Write(
    xmlSecKeyDataPtr data,
    xmlSecKeyX509DataValuePtr x509Value,
    int content,
    void* context
) {
    xmlSecNssDataX509Context* ctx;
    int ret;

    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecNssKeyDataX509Id), -1);
    xmlSecAssert2(x509Value != NULL, -1);
    xmlSecAssert2(context != NULL, -1);

    ctx = (xmlSecNssDataX509Context*)context;

    if(ctx->crtPos < ctx->crtSize) {
        /* write cert: items are written in order, so use the iterator
         * instead of rescanning the list from the head each time */
        CERTCertificate* cert = (ctx->curCert != NULL) ? ctx->curCert->cert : NULL;
        if(cert == NULL) {
            xmlSecInternalError2("xmlSecNssKeyDataX509GetCert",
                xmlSecKeyDataGetName(data),
                "pos=" XMLSEC_SIZE_FMT, ctx->crtPos);
            return(-1);
        }
        if (XMLSEC_X509DATA_HAS_EMPTY_NODE(content, XMLSEC_X509DATA_CERTIFICATE_NODE)) {
            ret = xmlSecNssX509SECItemWrite(&(cert->derCert), &(x509Value->cert));
            if(ret < 0) {
                xmlSecInternalError2("xmlSecNssX509SECItemWrite(cert)",
                    xmlSecKeyDataGetName(data),
                    "pos=" XMLSEC_SIZE_FMT, ctx->crtPos);
                return(-1);
            }
        }
        if (XMLSEC_X509DATA_HAS_EMPTY_NODE(content, XMLSEC_X509DATA_SKI_NODE)) {
            SECItem ski = { siBuffer, NULL, 0 };
            SECStatus rv;

            rv = CERT_FindSubjectKeyIDExtension(cert, &ski);
            if (rv != SECSuccess) {
                xmlSecNssError("CERT_FindSubjectKeyIDExtension", NULL);
                return(-1);
            }

            ret = xmlSecNssX509SECItemWrite(&ski, &(x509Value->ski));
            if(ret < 0) {
                xmlSecInternalError2("xmlSecNssX509SECItemWrite(ski)",
                    xmlSecKeyDataGetName(data),
                    "pos=" XMLSEC_SIZE_FMT, ctx->crtPos);
                SECITEM_FreeItem(&ski, PR_FALSE);
                return(-1);
            }
            SECITEM_FreeItem(&ski, PR_FALSE);
        }
        if (XMLSEC_X509DATA_HAS_EMPTY_NODE(content, XMLSEC_X509DATA_SUBJECTNAME_NODE)) {
            xmlSecAssert2(x509Value->subject == NULL, -1);

            x509Value->subject = xmlSecNssX509NameWrite(&(cert->subject));
            if(x509Value->subject == NULL) {
                xmlSecInternalError2("xmlSecNssX509NameWrite(subject)",
                    xmlSecKeyDataGetName(data),
                    "pos=" XMLSEC_SIZE_FMT, ctx->crtPos);
                return(-1);
            }
        }
        if (XMLSEC_X509DATA_HAS_EMPTY_NODE(content, XMLSEC_X509DATA_ISSUERSERIAL_NODE)) {
            xmlSecAssert2(x509Value->issuerName == NULL, -1);
            xmlSecAssert2(x509Value->issuerSerial == NULL, -1);

            x509Value->issuerName = xmlSecNssX509NameWrite(&(cert->issuer));
            if(x509Value->issuerName == NULL) {
                xmlSecInternalError2("xmlSecNssX509NameWrite(issuer)",
                    xmlSecKeyDataGetName(data),
                    "pos=" XMLSEC_SIZE_FMT, ctx->crtPos);
                return(-1);
            }
            x509Value->issuerSerial = xmlSecX509SerialNumberWrite(cert->serialNumber.data, (xmlSecSize)cert->serialNumber.len);
            if(x509Value->issuerSerial == NULL) {
                xmlSecInternalError2("xmlSecX509SerialNumberWrite(serialNumber)",
                    xmlSecKeyDataGetName(data),
                    "pos=" XMLSEC_SIZE_FMT, ctx->crtPos);
                return(-1);
            }
        }
        if((XMLSEC_X509DATA_HAS_EMPTY_NODE(content, XMLSEC_X509DATA_DIGEST_NODE)) && (x509Value->digestAlgorithm != NULL)) {
            ret = xmlSecNssX509DigestWrite(cert, x509Value->digestAlgorithm, &(x509Value->digest));
            if(ret < 0) {
                xmlSecInternalError2("xmlSecNssX509DigestWrite",
                    xmlSecKeyDataGetName(data),
                    "pos=" XMLSEC_SIZE_FMT, ctx->crtPos);
                return(-1);
            }
        }
        ++ctx->crtPos;
        if(ctx->curCert != NULL) {
            ctx->curCert = CERT_LIST_NEXT(ctx->curCert);
        }
    } else if(ctx->crlPos < ctx->crlSize) {
        /* write crl, in order: use the iterator, as for certs above */
        CERTSignedCrl* crl = (ctx->curCrl != NULL) ? ctx->curCrl->crl : NULL;
        if(crl == NULL) {
            xmlSecInternalError2("xmlSecNssKeyDataX509GetCrl",
                xmlSecKeyDataGetName(data),
                "pos=" XMLSEC_SIZE_FMT, ctx->crlPos);
            return(-1);
        }

        if(XMLSEC_X509DATA_HAS_EMPTY_NODE(content, XMLSEC_X509DATA_CRL_NODE)) {
            ret = xmlSecNssX509SECItemWrite(crl->derCrl, &(x509Value->crl));
            if(ret < 0) {
                xmlSecInternalError2("xmlSecNssX509SECItemWrite(crl)",
                    xmlSecKeyDataGetName(data),
                    "pos=" XMLSEC_SIZE_FMT, ctx->crlPos);
                return(-1);
            }
        }
        ++ctx->crlPos;
        if(ctx->curCrl != NULL) {
            ctx->curCrl = ctx->curCrl->next;
        }
    } else {
        /* no more certs or crls */
        return(0);
    }

    /* success */
    return(1);
}

/* returns 1 if cert was found and verified and also data was adopted, 0 if not, or negative value if an error occurs */
static int
xmlSecNssVerifyAndAdoptX509KeyData(xmlSecKeyPtr key, xmlSecKeyDataPtr data, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecNssX509DataCtxPtr ctx;
    xmlSecKeyDataStorePtr x509Store;
    xmlSecKeyDataPtr keyValue;
    CERTCertificate* cert;
    CERTCertificate* keyCert;
    const CERTSignedCrl* const* keyInfoCrls = NULL;
    int ret;
    SECStatus status;
    PRTime notBefore, notAfter;
    time_t origNotValidBefore, origNotValidAfter;

    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecNssKeyDataX509Id), -1);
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

    ctx = xmlSecNssX509DataGetCtx(data);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->keyCert == NULL, -1);

    if(ctx->certsList == NULL) {
        /* no certs -> nothing to do (this shouldn't really happen) */
        return(0);
    }

    /* let's find a cert we can verify */
    x509Store = xmlSecKeysMngrDataStoresGet(keyInfoCtx->keysMngr, xmlSecNssX509StoreId);
    if(x509Store == NULL) {
        xmlSecInternalError("xmlSecKeysMngrDataStoresGet", xmlSecKeyDataGetName(data));
        return(-1);
    }

    /* verify the key-info CRLs and keep the verified ones for the revocation
     * checks in xmlSecNssX509StoreVerify; the CRLs that fail verification
     * are skipped */
    ret = xmlSecNssX509DataVerifyAndCopyKeyInfoCrls(x509Store, data, keyInfoCtx, &keyInfoCrls);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssX509DataVerifyAndCopyKeyInfoCrls", xmlSecKeyDataGetName(data));
        return(-1);
    }

    cert = xmlSecNssX509StoreVerifyCerts(x509Store, ctx->certsList, keyInfoCrls, keyInfoCtx);
    if(keyInfoCrls != NULL) {
        xmlFree((void*)keyInfoCrls);
    }
    if(cert == NULL) {
        /* check if we want to fail if cert is not found */
        if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_X509DATA_STOP_ON_INVALID_CERT) != 0) {
            xmlSecOtherError(XMLSEC_ERRORS_R_CERT_NOT_FOUND, xmlSecKeyDataGetName(data), NULL);
            return(-1);
        }
        return(0);
    }

    /* set cert into the x509 data, we don't know if the cert is already in KeyData or not
     * so assume we need to add it again.
     */
    keyCert = CERT_DupCertificate(cert);
    if(keyCert == NULL) {
        xmlSecNssError("CERT_DupCertificate", xmlSecKeyDataGetName(data));
        return(-1);
    }
    ret = xmlSecNssKeyDataX509AdoptKeyCert(data, keyCert);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssKeyDataX509AdoptKeyCert", xmlSecKeyDataGetName(data));
        CERT_DestroyCertificate(keyCert);
        return(-1);
    }
    cert = keyCert = NULL; /* we should be using ctx->keyCert for everything */

    /* extract key from cert and verify that the key matches our expectations */
    keyValue = xmlSecNssX509CertGetKey(ctx->keyCert);
    if(keyValue == NULL) {
        xmlSecInternalError("xmlSecNssX509CertGetKey", xmlSecKeyDataGetName(data));
        return(-1);
    }
    /*
     * from this point on we mutate the caller's key (set its value and validity
     * times). save the original validity times so we can restore the key if a
     * later step fails; the key value is guaranteed to be NULL here (see the
     * check at the beginning of this function)
     */
    origNotValidBefore = key->notValidBefore;
    origNotValidAfter = key->notValidAfter;

    /* set the key value only if it matches the key requirement; not matching
    * requirements is a hard failure since we don't expect unrelated keys in the KeyInfo */
    ret = xmlSecKeyCheckAndSetValue(key, keyValue, &(keyInfoCtx->keyReq));
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyCheckAndSetValue", xmlSecKeyDataGetName(data));
        xmlSecKeyDataDestroy(keyValue);
        return(-1);
    }
    keyValue = NULL; /* owned by key now */

    /* copy cert not before / not after times from the cert; the ret < 0
     * checks below are live defensive code: xmlSecNssX509CertGetTime()
     * returns -1 if its asserts fail (they log and return instead of
     * aborting), consistent with the codebase idiom of checking every
     * return value */
    status = CERT_GetCertTimes(ctx->keyCert, &notBefore, &notAfter);
    if (status == SECSuccess) {
        ret = xmlSecNssX509CertGetTime(&notBefore, &(key->notValidBefore));
        if(ret < 0) {
            xmlSecInternalError("xmlSecNssX509CertGetTime(notValidBefore)", xmlSecKeyDataGetName(data));
            goto restore;
        }
        ret = xmlSecNssX509CertGetTime(&notAfter, &(key->notValidAfter));
        if(ret < 0) {
            xmlSecInternalError("xmlSecNssX509CertGetTime(notValidAfter)", xmlSecKeyDataGetName(data));
            goto restore;
        }
    } else {
        key->notValidBefore = key->notValidAfter = 0;
    }

    /* THIS MUST BE THE LAST THING WE DO: add data to the key
     * if we do it sooner and fail later then both the caller and the key will free data
     * which would lead to double free */
    ret = xmlSecKeyDataListAdopt(key, data);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyDataListAdopt", xmlSecKeyDataGetName(data));
        goto restore;
    }

    /* success: cert found and data was adopted */
    return(1);

restore:
    /* restore the key to its original state */
    ret = xmlSecKeySetValue(key, NULL);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeySetValue", xmlSecKeyDataGetName(data));
        /* continue restoring the original state even if setting the value to NULL failed */
    }
    key->notValidBefore = origNotValidBefore;
    key->notValidAfter = origNotValidAfter;
    return(-1);
}

/**
 * @brief Converts an NSS PRTime timestamp to seconds since the epoch.
 * @param t the pointer to the PRTime timestamp (microseconds since the epoch).
 * @param res the pointer to the result (seconds since the epoch).
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecNssX509CertGetTime(PRTime* t, time_t* res) {
    xmlSecAssert2(t != NULL, -1);
    xmlSecAssert2(res != NULL, -1);

    /* PRTime is the number of microseconds since the epoch, convert to
     * seconds, rounding toward negative infinity: C division truncates
     * toward zero, which would report pre-epoch times up to one second
     * too late. */
    (*res) = (time_t)(*t / PR_USEC_PER_SEC);
    if((*t < 0) && ((*t % PR_USEC_PER_SEC) != 0)) {
        --(*res);
    }
    return(0);
}

/**
 * @brief Extracts public key from the @p cert.
 * @param cert the certificate.
 * @return public key value or NULL if an error occurs.
 */
xmlSecKeyDataPtr
xmlSecNssX509CertGetKey(CERTCertificate* cert) {
    xmlSecKeyDataPtr data;
    SECKEYPublicKey *pubkey = NULL;
    SECKEYPrivateKey *privkey = NULL;

    xmlSecAssert2(cert != NULL, NULL);

    pubkey = CERT_ExtractPublicKey(cert);
    if(pubkey == NULL) {
        xmlSecNssError("CERT_ExtractPublicKey", NULL);
        return(NULL);
    }

    /* Look for a matching private key too. A NULL result is acceptable: it means no
     * private key is associated with this cert (this function primarily extracts the
     * public key), and xmlSecNssPKIAdoptKey handles a NULL privkey by yielding a
     * public-key-only key. */
    privkey = PK11_FindKeyByAnyCert(cert, NULL);

    data = xmlSecNssPKIAdoptKey(privkey, pubkey);
    if(data == NULL) {
        xmlSecInternalError("xmlSecNssPKIAdoptKey", NULL);
        SECKEY_DestroyPublicKey(pubkey);
        if(privkey != NULL) {
            SECKEY_DestroyPrivateKey(privkey);
        }
        return(NULL);
    }

    return(data);
}

static int
xmlSecNssX509SECItemWrite(SECItem* secItem, xmlSecBufferPtr buf) {
    xmlSecAssert2(secItem != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);

    if((secItem->data == NULL) && (secItem->len > 0)) {
        /* an inconsistent item: a length without data */
        xmlSecInvalidDataError("inconsistent SECItem", NULL);
        return(-1);
    }

    if(secItem->len > 0) {
        int ret;

        ret = xmlSecBufferSetData(buf, secItem->data, secItem->len);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBufferSetData", NULL,
                "size=%u", secItem->len);
            return(-1);
        }
    } else {
        xmlSecBufferClear(buf);
    }
    return(0);
}

/**
 * @brief Reads a DER-encoded X509 certificate.
 * @param handle the certificate database handle.
 * @param buf the buffer with the DER-encoded certificate.
 * @param size the size of the buffer in bytes.
 * @return the certificate or NULL if an error occurs.
 */
CERTCertificate*
xmlSecNssX509CertDerRead(CERTCertDBHandle *handle, xmlSecByte* buf, xmlSecSize size) {
    CERTCertificate *cert;
    SECItem  derCert = { siBuffer, NULL, 0 };

    xmlSecAssert2(handle != NULL, NULL);
    xmlSecAssert2(buf != NULL, NULL);
    xmlSecAssert2(size > 0, NULL);

    derCert.data = buf;
    XMLSEC_SAFE_CAST_SIZE_TO_UINT(size, derCert.len, return(NULL), NULL);

    /* decode cert and import to temporary cert db */
    cert = CERT_NewTempCertificate(handle, &derCert, NULL, PR_FALSE, PR_TRUE);
    if(cert == NULL) {
        xmlSecNssError("CERT_NewTempCertificate", NULL);
        return(NULL);
    }

    return(cert);
}

/**
 * @brief Reads a DER-encoded X509 CRL.
 * @param buf the buffer with the DER-encoded CRL.
 * @param size the size of the buffer in bytes.
 * @param flags the flags for CRL processing.
 * @return the CRL or NULL if an error occurs.
 */
CERTSignedCrl*
xmlSecNssX509CrlDerRead(xmlSecByte* buf, xmlSecSize size, unsigned int flags) {
    CERTSignedCrl *crl = NULL;
    SECItem derCrl = { siBuffer, NULL, 0 };
    PK11SlotInfo *slot = NULL;
    PRInt32 importOptions = CRL_IMPORT_DEFAULT_OPTIONS;

    xmlSecAssert2(buf != NULL, NULL);
    xmlSecAssert2(size > 0, NULL);

    derCrl.data = buf;
    XMLSEC_SAFE_CAST_SIZE_TO_UINT(size, derCrl.len, return(NULL), NULL);

    /* we're importing a CRL, it is ok to use the internal slot.
     * crlutil does it :)
     */
    slot = xmlSecNssGetInternalKeySlot();
    if (slot == NULL) {
        xmlSecInternalError("xmlSecNssGetInternalKeySlot", NULL);
        return NULL;
    }

    if((flags & XMLSEC_KEYINFO_FLAGS_X509DATA_SKIP_STRICT_CHECKS) != 0) {
        importOptions |= CRL_IMPORT_BYPASS_CHECKS;
    }

    crl = PK11_ImportCRL(slot, &derCrl, NULL, SEC_CRL_TYPE, NULL,
                         importOptions, NULL, CRL_DECODE_DEFAULT_OPTIONS);
    if(crl == NULL) {
        xmlSecNssError("PK11_ImportCRL", NULL);
        PK11_FreeSlot(slot);
        return(NULL);
    }

    PK11_FreeSlot(slot);
    return(crl);
}

typedef struct _xmlSecNssX509CertReadResult {
    PLArenaPool* arena;
    SECItem cert;
} xmlSecNssX509CertReadResult;


static SECStatus
xmlSecNssX509CertReadCallback(void *arg, SECItem **certs, int numcerts) {
    xmlSecNssX509CertReadResult* result = (xmlSecNssX509CertReadResult *)arg;

    xmlSecAssert2(result != NULL, SECFailure);
    xmlSecAssert2(result->arena != NULL, SECFailure);
    xmlSecAssert2(numcerts > 0, SECFailure);
    xmlSecAssert2(certs != NULL, SECFailure);
    xmlSecAssert2(certs[0] != NULL, SECFailure);

    if(result->cert.data != NULL) {
        /* we are going to get the first cert and ignore the rest. */
        return(SECSuccess);
    }
    return SECITEM_CopyItem(result->arena, &(result->cert), *certs);
}


/**
 * @brief Reads a PEM-encoded X509 certificate.
 * @param handle the certificate database handle.
 * @param buf the buffer with the PEM-encoded certificate.
 * @param size the size of the buffer in bytes.
 * @return the certificate or NULL if an error occurs.
 */
CERTCertificate*
xmlSecNssX509CertPemRead(CERTCertDBHandle *handle, xmlSecByte* buf, xmlSecSize size) {
    xmlSecNssX509CertReadResult result;
    CERTCertificate *cert = NULL;
    int len;
    SECStatus rv;

    xmlSecAssert2(handle != NULL, NULL);
    xmlSecAssert2(buf != NULL, NULL);
    xmlSecAssert2(size > 0, NULL);

    XMLSEC_SAFE_CAST_SIZE_TO_INT(size, len, return(NULL), NULL);

    result.arena = PORT_NewArena(DER_DEFAULT_CHUNKSIZE);
    if(result.arena == NULL) {
        xmlSecNssError("PORT_NewArena", NULL);
        return(NULL);
    }
    memset(&(result.cert), 0, sizeof(result.cert));
    result.cert.type = siBuffer;

    rv = CERT_DecodeCertPackage((char*)buf, len, xmlSecNssX509CertReadCallback, (void *)(&result));
    if(rv != SECSuccess) {
        xmlSecNssError("CERT_DecodeCertPackage", NULL);
        PORT_FreeArena(result.arena, PR_FALSE);
        return(NULL);
    }

    cert = CERT_NewTempCertificate(handle, &(result.cert), NULL, PR_FALSE, PR_TRUE);
    if(cert == NULL) {
        xmlSecNssError("CERT_NewTempCertificate", NULL);
        PORT_FreeArena(result.arena, PR_FALSE);
        return(NULL);
    }

    /* done */
    PORT_FreeArena(result.arena, PR_FALSE);
    return (cert);
}

static xmlChar*
xmlSecNssX509NameWrite(CERTName* nm) {
    xmlChar *res = NULL;
    char *str;

    xmlSecAssert2(nm != NULL, NULL);

    str = CERT_NameToAscii(nm);
    if (str == NULL) {
        xmlSecNssError("CERT_NameToAscii", NULL);
        return(NULL);
    }

    res = xmlStrdup(BAD_CAST str);
    if(res == NULL) {
        xmlSecStrdupError(BAD_CAST str, NULL);
        PORT_Free(str);
        return(NULL);
    }
    PORT_Free(str);
    return(res);
}


static int
xmlSecNssX509DigestWrite(CERTCertificate* cert, const xmlChar* algorithm, xmlSecBufferPtr buf) {
    SECOidTag digestAlg;
    xmlSecByte digest[XMLSEC_NSS_MAX_DIGEST_SIZE];
    unsigned int digestLen;
    PRInt32 derCertLen;
    SECStatus status;
    int ret;

    xmlSecAssert2(cert != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);

    if((cert->derCert.type != siBuffer) || (cert->derCert.data == NULL) || (cert->derCert.len == 0)) {
        xmlSecInvalidDataError("cert->derCert is invalid", NULL);
        return(-1);
    }

    digestAlg = xmlSecNssGetDigestFromHref(algorithm);
    if(digestAlg == SEC_OID_UNKNOWN) {
        xmlSecInternalError("xmlSecNssGetDigestFromHref", NULL);
        return(-1);
    }

    digestLen = HASH_ResultLenByOidTag(digestAlg);
    if((digestLen == 0) || (digestLen > sizeof(digest))) {
        xmlSecNssError3("HASH_ResultLenByOidTag", NULL,
            "digestAlgOid=%d; len=%u", (int)digestAlg, digestLen);
        return(-1);
    }
    XMLSEC_SAFE_CAST_UINT_TO_INT(cert->derCert.len, derCertLen, return(-1), NULL);
    status = PK11_HashBuf(digestAlg, digest, cert->derCert.data, derCertLen);
    if (status != SECSuccess) {
        xmlSecNssError2("PK11_HashBuf(cert->derCert)", NULL,
            "digestAlgOid=%d", (int)digestAlg);
        return(-1);
    }

    ret = xmlSecBufferSetData(buf, digest, digestLen);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferSetData", NULL);
        return(-1);
    }

    /* success */
    return(0);
}

static void
xmlSecNssX509CertDebugDump(CERTCertificate* cert, FILE* output) {
    SECItem *sn;
    unsigned int i;

    xmlSecAssert(cert != NULL);
    xmlSecAssert(output != NULL);

    fprintf(output, "==== Subject Name: %s\n", (cert->subjectName != NULL) ? cert->subjectName : "");
    fprintf(output, "==== Issuer Name: %s\n", (cert->issuerName != NULL) ? cert->issuerName : "");
    sn = &(cert->serialNumber);
    if((sn->len > 0) && (sn->data == NULL)) {
        xmlSecInternalError("xmlSecNssX509CertDebugDump", NULL);
        return;
    }

    for (i = 0; i < sn->len; i++) {
        if (i != sn->len - 1) {
            fprintf(output, "%02x:", sn->data[i]);
        } else {
            fprintf(output, "%02x", sn->data[i]);
        }
    }
    fprintf(output, "\n");
}


static void
xmlSecNssX509CertDebugXmlDump(CERTCertificate* cert, FILE* output) {
    SECItem *sn;
    unsigned int i;

    xmlSecAssert(cert != NULL);
    xmlSecAssert(output != NULL);

    fprintf(output, "<SubjectName>");
    xmlSecPrintXmlString(output, BAD_CAST cert->subjectName);
    fprintf(output, "</SubjectName>\n");

    fprintf(output, "<IssuerName>");
    xmlSecPrintXmlString(output, BAD_CAST cert->issuerName);
    fprintf(output, "</IssuerName>\n");

    sn = &(cert->serialNumber);
    if((sn->len > 0) && (sn->data == NULL)) {
        xmlSecInternalError("xmlSecNssX509CertDebugXmlDump", NULL);
        return;
    }
    fprintf(output, "<SerialNumber>");
    for (i = 0; i < sn->len; i++) {
        if (i != sn->len - 1) {
            fprintf(output, "%02x:", sn->data[i]);
        } else {
            fprintf(output, "%02x", sn->data[i]);
        }
    }
    fprintf(output, "</SerialNumber>\n");
}

/**
 * @brief Duplicates the list of CRLs.
 * @param head the pointer to the head of the list.
 * @param tail on success, set to the last node of the duplicated list.
 * @return the duplicated list or NULL if an error occurs.
 */
xmlSecNssX509CrlNodePtr
xmlSecNssX509CrlListDuplicate(
    xmlSecNssX509CrlNodePtr head,
    xmlSecNssX509CrlNodePtr * tail
) {
    xmlSecNssX509CrlNodePtr newHead = NULL;
    xmlSecNssX509CrlNodePtr newTail = NULL;
    xmlSecNssX509CrlNodePtr cur;
    CERTSignedCrl* crl;
    int ret;

    xmlSecAssert2(head != NULL, NULL);
    xmlSecAssert2(tail != NULL, NULL);
    (*tail) = NULL;

    for(cur = head; cur != NULL; cur = cur->next) {
        xmlSecAssert2(cur->crl != NULL, NULL);

        crl = SEC_DupCrl(cur->crl);
        if(crl == NULL) {
            xmlSecNssError("SEC_DupCrl", NULL);
            xmlSecNssX509CrlListDestroy(newHead);
            return(NULL);
        }

        ret = xmlSecNssX509CrlListAdoptCrl(&newHead, &newTail, crl);
        if(ret < 0) {
            xmlSecInternalError("xmlSecNssX509CrlListAdoptCrl", NULL);
            SEC_DestroyCrl(crl);
            xmlSecNssX509CrlListDestroy(newHead);
            return(NULL);
        }
        /* crl is owned by newHead now */
    }
    (*tail) = newTail;

    /* done */
    return(newHead);
}

/**
 * @brief Destroys the list of CRLs.
 * @param head the pointer to the head of the list.
 */
void
xmlSecNssX509CrlListDestroy(xmlSecNssX509CrlNodePtr head) {
    xmlSecNssX509CrlNodePtr tmp;

    while(head != NULL) {
        tmp = head->next;
        SEC_DestroyCrl(head->crl);
        PR_Free(head);
        head = tmp;
    }
}

/**
 * @brief Appends a CRL to the list.
 * @param head the pointer to the head of the list.
 * @param tail the pointer to the last node of the list, updated to the
 * new node on success; must be NULL when @p *head is NULL.
 * @param crl the pointer to the CRL to append.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecNssX509CrlListAdoptCrl(
    xmlSecNssX509CrlNodePtr * head,
    xmlSecNssX509CrlNodePtr * tail,
    CERTSignedCrl* crl
) {
    xmlSecNssX509CrlNodePtr crlnode;

    xmlSecAssert2(head != NULL, -1);
    xmlSecAssert2(tail != NULL, -1);
    xmlSecAssert2(crl != NULL, -1);
    xmlSecAssert2((*head == NULL) == (*tail == NULL), -1);

    crlnode = (xmlSecNssX509CrlNodePtr)PR_Malloc(sizeof(xmlSecNssX509CrlNode));
    if(crlnode == NULL) {
        xmlSecMallocError(sizeof(xmlSecNssX509CrlNode), NULL);
        return(-1);
    }

    memset(crlnode, 0, sizeof(xmlSecNssX509CrlNode));
    crlnode->crl = crl;

    /* append at the tail (preserving the order in which the CRLs are
     * read) using the tracked tail instead of scanning the list */
    if((*head) == NULL) {
        (*head) = crlnode;
    } else {
        (*tail)->next = crlnode;
    }
    (*tail) = crlnode;
    return(0);
}

/******************************************************************************
 *
 * Raw X509 Certificate processing
 *
 *
 *****************************************************************************/
static int              xmlSecNssKeyDataRawX509CertBinRead      (xmlSecKeyDataId id,
                                                                 xmlSecKeyPtr key,
                                                                 const xmlSecByte* buf,
                                                                 xmlSecSize bufSize,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);

static xmlSecKeyDataKlass xmlSecNssKeyDataRawX509CertKlass = {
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
    xmlSecNssKeyDataRawX509CertBinRead,         /* xmlSecKeyDataBinReadMethod binRead; */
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
xmlSecNssKeyDataRawX509CertGetKlass(void) {
    return(&xmlSecNssKeyDataRawX509CertKlass);
}

static int
xmlSecNssKeyDataRawX509CertBinRead(
    xmlSecKeyDataId id,
    xmlSecKeyPtr key,
    const xmlSecByte* buf, xmlSecSize bufSize,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    CERTCertDBHandle *certDb;
    xmlSecKeyDataPtr data;
    CERTCertificate* cert;
    int ret;

    xmlSecAssert2(id == xmlSecNssKeyDataRawX509CertId, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(bufSize > 0, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    certDb = CERT_GetDefaultCertDB();
    if(certDb == NULL) {
        xmlSecNssError("CERT_GetDefaultCertDB", NULL);
        return(-1);
    }

    cert = xmlSecNssX509CertDerRead(certDb, (xmlSecByte*)buf, bufSize);
    if(cert == NULL) {
        xmlSecInternalError("xmlSecNssX509CertDerRead", NULL);
        return(-1);
    }

    data = xmlSecKeyDataCreate(xmlSecNssKeyDataX509Id);
    if(data == NULL) {
        xmlSecInternalError("xmlSecKeyDataCreate(xmlSecNssKeyDataX509Id)", xmlSecKeyDataIdGetName(id));
        CERT_DestroyCertificate(cert);
        return(-1);
    }

    ret = xmlSecNssKeyDataX509AdoptCert(data, cert);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssKeyDataX509AdoptCert", xmlSecKeyDataIdGetName(id));
        CERT_DestroyCertificate(cert);
        xmlSecKeyDataDestroy(data);
        return(-1);
    }
    cert = NULL; /* owned by data now */

    ret = xmlSecNssVerifyAndAdoptX509KeyData(key, data, keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNssVerifyAndAdoptX509KeyData", xmlSecKeyDataIdGetName(id));
        xmlSecKeyDataDestroy(data);
        return(-1);
    } else if(ret != 1) {
        /* no errors but key was not found and data was not adopted */
        xmlSecKeyDataDestroy(data);
        return(0);
    }
    data = NULL; /* owned by key now */

    /* success */
    return(0);
}

#else /* XMLSEC_NO_X509 */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* XMLSEC_NO_X509 */
