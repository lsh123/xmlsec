/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2018-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 * Copyright (C) 2018 Miklos Vajna. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_mscng_keysstore
 * @brief Keys store implementation for Microsoft Cryptography API: Next Generation (CNG).
 */
#include "globals.h"

#include <string.h>
#include <wchar.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/errors.h>
#include <xmlsec/keys.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/xmltree.h>

#include <xmlsec/private/keys.h>
#include <xmlsec/private/keyinfo.h>
#include <xmlsec/private/keymngr.h>

#include <xmlsec/mscng/app.h>
#include <xmlsec/mscng/keysstore.h>
#include <xmlsec/mscng/x509.h>

#include <xmlsec/mscng/private/certkeys.h>
#include <xmlsec/mscng/private/crypto.h>

#include "../cast_helpers.h"
#include "private.h"

/* Default system store names, used when the crypto config does not specify
 * any: "MY" (current user) holds personal certificates/keys, and "ROOT"
 * (local machine) exposes the system trust anchors without configuration.
 * Both values can be overridden via the crypto config; machine personal
 * certificates (LM\MY) require such an override. */
#define XMLSEC_MSCNG_APP_DEFAULT_CURRENT_USER_CERT_STORE_NAME   TEXT("MY")
#define XMLSEC_MSCNG_APP_DEFAULT_LOCAL_MACHINE_CERT_STORE_NAME  TEXT("ROOT")

/* CERT_STORE_PROV_SYSTEM is defined unconditionally as CERT_STORE_PROV_SYSTEM_W
 * in the Windows SDK (and mingw-w64); it is not a TCHAR-based macro.  Select the
 * variant matching LPCTSTR explicitly (_W in Unicode builds, _A in ANSI builds):
 * in a non-Unicode (ANSI) build LPCTSTR is char*, so the bare macro would
 * silently pass a wide provider name where char* is expected. */
#ifdef UNICODE
#define XMLSEC_MSCNG_CERT_STORE_PROV_SYSTEM CERT_STORE_PROV_SYSTEM_W
#else  /* UNICODE */
#define XMLSEC_MSCNG_CERT_STORE_PROV_SYSTEM CERT_STORE_PROV_SYSTEM_A
#endif /* UNICODE */

/******************************************************************************
 *
 * Helper: open a CERT_STORE_PROV_COLLECTION aggregating both the local
 * machine and current user system stores for the given store name (e.g. "MY").
 * Current user is added at priority 2 and therefore searched first; local
 * machine is added at priority 1 and searched second. Per the
 * CertAddStoreToCollection() documentation, dwPriority sets the store's
 * priority level (zero is the lowest and is appended last) and the priority
 * levels determine the search order, so the higher value (2) is searched
 * before the lower one (1):
 * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certaddstoretocollection
 * (empirically verified: the higher-priority store is searched first)
 * Opening either individual store is treated as a soft failure - an error is
 * logged but the other store is still tried.  Returns 0 on success or -1 if
 * neither store could be opened.
 *
 *****************************************************************************/
typedef struct _xmlSecMSCngCertStoreCtx {
    HCERTSTORE hCollection;
    HCERTSTORE hLocalMachine;
    HCERTSTORE hCurrentUser;
} xmlSecMSCngCertStoreCtx;


static int
xmlSecMSCngCertStoreCtxInitialize(xmlSecMSCngCertStoreCtx* ctx, LPCTSTR localMachineStoreName, LPCTSTR currentUserStoreName) {
    BOOL ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(localMachineStoreName != NULL, -1);
    xmlSecAssert2(currentUserStoreName != NULL, -1);

    memset(ctx, 0, sizeof(xmlSecMSCngCertStoreCtx));

    /* collection store - aggregates the two physical stores */
    ctx->hCollection = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
    if(ctx->hCollection == NULL) {
        xmlSecMSCngLastError("CertOpenStore(CERT_STORE_PROV_COLLECTION)", NULL);
        return(-1);
    }

    /* local machine store (soft failure: may require elevation).
     * CERT_STORE_OPEN_EXISTING_FLAG makes CertOpenStore fail if the named store does not
     * exist, so an absent store is tolerated here (the collection degrades gracefully).
     * See https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certopenstore */
    ctx->hLocalMachine = CertOpenStore(
        XMLSEC_MSCNG_CERT_STORE_PROV_SYSTEM,
        0,
        0,
        CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG,
        localMachineStoreName);
    if(ctx->hLocalMachine == NULL) {
        xmlSecMSCngLastError("CertOpenStore(LocalMachine)", NULL);
    } else {
        ret = CertAddStoreToCollection(ctx->hCollection, ctx->hLocalMachine,
            CERT_PHYSICAL_STORE_ADD_ENABLE_FLAG, 1);
        if(ret == FALSE) {
            xmlSecMSCngLastError("CertAddStoreToCollection(LocalMachine)", NULL);
            /* non-fatal - continue without local machine store */
            if(!CertCloseStore(ctx->hLocalMachine, XMLSEC_CLOSE_STORE_FLAG)) {
                xmlSecMSCngLastError("CertCloseStore", NULL);
                /* ignore error */
            }
            ctx->hLocalMachine = NULL;
        }
    }

    /* current user store (soft failure) */
    ctx->hCurrentUser = CertOpenStore(
        XMLSEC_MSCNG_CERT_STORE_PROV_SYSTEM,
        0,
        0,
        CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG,
        currentUserStoreName);
    if(ctx->hCurrentUser == NULL) {
        xmlSecMSCngLastError("CertOpenStore(CurrentUser)", NULL);
    } else {
        ret = CertAddStoreToCollection(ctx->hCollection, ctx->hCurrentUser,
            CERT_PHYSICAL_STORE_ADD_ENABLE_FLAG, 2);
        if(ret == FALSE) {
            xmlSecMSCngLastError("CertAddStoreToCollection(CurrentUser)", NULL);
            /* non-fatal */
            if(!CertCloseStore(ctx->hCurrentUser, XMLSEC_CLOSE_STORE_FLAG)) {
                xmlSecMSCngLastError("CertCloseStore", NULL);
                /* ignore error */
            }
            ctx->hCurrentUser = NULL;
        }
    }

    /* fail only if both individual stores are unavailable */
    if(ctx->hLocalMachine == NULL && ctx->hCurrentUser == NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_CRYPTO_FAILED, NULL,
            "neither LocalMachine nor CurrentUser store could be opened or added to the collection");
        if(!CertCloseStore(ctx->hCollection, XMLSEC_CLOSE_STORE_FLAG)) {
            xmlSecMSCngLastError("CertCloseStore", NULL);
            /* ignore error */
        }
        ctx->hCollection = NULL;
        return(-1);
    }

    return(0);
}

static void
xmlSecMSCngCertStoreCtxFinalize(xmlSecMSCngCertStoreCtx* ctx) {
    if(ctx == NULL) {
        return;
    }
    if(ctx->hCollection != NULL) {
        if(!CertCloseStore(ctx->hCollection, XMLSEC_CLOSE_STORE_FLAG)) {
            xmlSecMSCngLastError("CertCloseStore", NULL);
            /* ignore error */
        }
        ctx->hCollection = NULL;
    }
    if(ctx->hLocalMachine != NULL) {
        if(!CertCloseStore(ctx->hLocalMachine, XMLSEC_CLOSE_STORE_FLAG)) {
            xmlSecMSCngLastError("CertCloseStore", NULL);
            /* ignore error */
        }
        ctx->hLocalMachine = NULL;
    }
    if(ctx->hCurrentUser != NULL) {
        if(!CertCloseStore(ctx->hCurrentUser, XMLSEC_CLOSE_STORE_FLAG)) {
            xmlSecMSCngLastError("CertCloseStore", NULL);
            /* ignore error */
        }
        ctx->hCurrentUser = NULL;
    }
}

/******************************************************************************
 *
 * MSCng Keys Store. Uses Simple Keys Store under the hood
 *
 *****************************************************************************/
typedef struct _xmlSecMSCngKeysStoreCtx {
    xmlSecKeyStorePtr       simpleKeyStore;
    xmlSecMSCngCertStoreCtx certStoreCtx;
} xmlSecMSCngKeysStoreCtx;

XMLSEC_KEY_STORE_DECLARE(MSCngKeysStore, xmlSecMSCngKeysStoreCtx)
#define xmlSecMSCngKeysStoreSize XMLSEC_KEY_STORE_SIZE(MSCngKeysStore)

static int
xmlSecMSCngKeysStoreInitialize(xmlSecKeyStorePtr store) {
    xmlSecMSCngKeysStoreCtx* ctx;
    LPCTSTR currentUserStoreName;
    LPCTSTR localMachineStoreName;
    int ret;

    xmlSecAssert2(xmlSecKeyStoreCheckId(store, xmlSecMSCngKeysStoreId), -1);

    ctx = xmlSecMSCngKeysStoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->simpleKeyStore == NULL, -1);

    ctx->simpleKeyStore = xmlSecKeyStoreCreate(xmlSecSimpleKeysStoreId);
    if(ctx->simpleKeyStore == NULL) {
        xmlSecInternalError("xmlSecKeyStoreCreate", xmlSecKeyStoreGetName(store));
        return(-1);
    }

    currentUserStoreName = xmlSecMSCngAppGetCurrentUserCertStoreName();
    if(currentUserStoreName == NULL) {
        currentUserStoreName = XMLSEC_MSCNG_APP_DEFAULT_CURRENT_USER_CERT_STORE_NAME;
    }
    localMachineStoreName = xmlSecMSCngAppGetLocalMachineCertStoreName();
    if(localMachineStoreName == NULL) {
        localMachineStoreName = XMLSEC_MSCNG_APP_DEFAULT_LOCAL_MACHINE_CERT_STORE_NAME;
    }
    ret = xmlSecMSCngCertStoreCtxInitialize(&ctx->certStoreCtx, localMachineStoreName, currentUserStoreName);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngCertStoreCtxInitialize", xmlSecKeyStoreGetName(store));
        xmlSecKeyStoreDestroy(ctx->simpleKeyStore);
        ctx->simpleKeyStore = NULL;
        return(-1);
    }

    return(0);
}

static void
xmlSecMSCngKeysStoreFinalize(xmlSecKeyStorePtr store) {
    xmlSecMSCngKeysStoreCtx* ctx;

    xmlSecAssert(xmlSecKeyStoreCheckId(store, xmlSecMSCngKeysStoreId));

    ctx = xmlSecMSCngKeysStoreGetCtx(store);
    if(ctx == NULL) {
        return;
    }
    if(ctx->simpleKeyStore != NULL) {
        xmlSecKeyStoreDestroy(ctx->simpleKeyStore);
        ctx->simpleKeyStore = NULL;
    }
    xmlSecMSCngCertStoreCtxFinalize(&ctx->certStoreCtx);
}

static PCCERT_CONTEXT
xmlSecMSCngKeysStoreFindCert(xmlSecKeyStorePtr store, const xmlChar* name, xmlSecKeyInfoCtxPtr keyInfoCtx) {
#ifndef XMLSEC_NO_X509
    xmlSecMSCngKeysStoreCtx* ctx;
    xmlSecMSCngX509FindCertCtx findCertCtx;
    PCCERT_CONTEXT cert = NULL;
    LPWSTR lpwName = NULL;
    int ret;

    xmlSecAssert2(xmlSecKeyStoreCheckId(store, xmlSecMSCngKeysStoreId), NULL);
    xmlSecAssert2(name != NULL, NULL);
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    ctx = xmlSecMSCngKeysStoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(ctx->certStoreCtx.hCollection != NULL, NULL);

    /* convert name to unicode */
    lpwName = xmlSecWin32ConvertUtf8ToUnicode(name);
    if (lpwName == NULL) {
        xmlSecInternalError("xmlSecWin32ConvertUtf8ToUnicode(name)",
            xmlSecKeyStoreGetName(store));
        goto done;
    }

    /* find cert based on subject */
    ret = xmlSecMSCngX509FindCertCtxInitialize(&findCertCtx, name, NULL, NULL, NULL, 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngX509FindCertCtxInitialize", xmlSecKeyStoreGetName(store));
        xmlSecMSCngX509FindCertCtxFinalize(&findCertCtx);
        goto done;
    }
    cert = xmlSecMSCngX509FindCert(ctx->certStoreCtx.hCollection, &findCertCtx);
    xmlSecMSCngX509FindCertCtxFinalize(&findCertCtx);

    /* find cert based on friendly name. This is an O(N) enumeration over the collection
     * store: a targeted CertFindCertificateInStore() match is not possible because
     * CERT_FIND_PROPERTY is an existence check (pvFindPara is a DWORD PROP_ID), not a
     * value match on the friendly-name string.
     * See https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certfindcertificateinstore */
    if(cert == NULL) {
        PCCERT_CONTEXT pCertCtxIter = NULL;

        while (1) {
            LPCWSTR lpwFriendlyName;

            /* CertEnumCertificatesInStore automatically frees the previous certificate context (see
             * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certenumcertificatesinstore) */
            pCertCtxIter = CertEnumCertificatesInStore(ctx->certStoreCtx.hCollection, pCertCtxIter);
            if(pCertCtxIter == NULL) {
                break;
            }

            lpwFriendlyName = xmlSecMSCngX509GetFriendlyNameUnicode(pCertCtxIter);
            if (lpwFriendlyName == NULL) {
                continue;
            }

            /* Compare FriendlyName to name; use the ordinal (WCHAR-by-WCHAR)
             * comparison wcscmp instead of the locale-dependent lstrcmpW so
             * that the exactness of the match does not depend on the thread
             * locale */
            if(wcscmp(lpwName, lpwFriendlyName) == 0) {
                cert = pCertCtxIter;
                xmlFree((void*)lpwFriendlyName);
                break;
            }

            xmlFree((void*)lpwFriendlyName);
        }
    }

    /* find cert based on the subject string (case-insensitive substring match) */
    if(cert == NULL) {
        cert = CertFindCertificateInStore(
            ctx->certStoreCtx.hCollection,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            CERT_FIND_SUBJECT_STR_W,
            lpwName,
            NULL);
    }

    /* done */

done:
    if (lpwName != NULL) {
        xmlFree(lpwName);
    }

    return(cert);
#else  /* XMLSEC_NO_X509 */
    /* X509-based certificate lookup is unavailable when X509 support is disabled */
    XMLSEC_UNREFERENCED(store);
    XMLSEC_UNREFERENCED(name);
    XMLSEC_UNREFERENCED(keyInfoCtx);
    return(NULL);
#endif /* XMLSEC_NO_X509 */
}


static int
xmlSecMSCngKeysStoreAddCertDataToKey(xmlSecKeyPtr key, PCCERT_CONTEXT cert) {
#ifndef XMLSEC_NO_X509
    xmlSecKeyDataPtr x509Data = NULL;
    PCCERT_CONTEXT certTmp = NULL;
    int ret;

    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(cert != NULL, -1);

    /* create x509 data */
    x509Data = xmlSecKeyDataCreate(xmlSecMSCngKeyDataX509Id);
    if (x509Data == NULL) {
        xmlSecInternalError("xmlSecKeyDataCreate", NULL);
        return(-1);
    }

    /* set cert as the key cert */
    certTmp = CertDuplicateCertificateContext(cert);
    if (certTmp == NULL) {
        xmlSecMSCngLastError("CertDuplicateCertificateContext", NULL);
        xmlSecKeyDataDestroy(x509Data);
        return(-1);
    }
    ret = xmlSecMSCngKeyDataX509AdoptKeyCert(x509Data, certTmp);
    if (ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataX509AdoptKeyCert", NULL);
        if (!CertFreeCertificateContext(certTmp)) {
            xmlSecMSCngLastError("CertFreeCertificateContext", NULL);
            /* ignore error */
        }
        xmlSecKeyDataDestroy(x509Data);
        return(-1);
    }
    certTmp = NULL; /* owned by x509Data */

    /* lastly, add x509 data to the key */
    ret = xmlSecKeyDataListAdopt(key, x509Data);
    if (ret < 0) {
        xmlSecInternalError("xmlSecKeyDataListAdopt", NULL);
        xmlSecKeyDataDestroy(x509Data);
        return(-1);
    }
    x509Data = NULL; /* owned by key */
    /* success */
    return(0);
#else  /* XMLSEC_NO_X509 */
    /* X509-based key data is unavailable when X509 support is disabled */
    XMLSEC_UNREFERENCED(key);
    XMLSEC_UNREFERENCED(cert);
    return(-1);
#endif /* XMLSEC_NO_X509 */
}


static int
xmlSecMSCngKeysStoreSetKeyValueFromCert(xmlSecKeyPtr key, PCCERT_CONTEXT cert, xmlSecKeyReqPtr keyReq) {
    PCCERT_CONTEXT certTmp;
    xmlSecKeyDataPtr keyValue;
    int ret;

    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(cert != NULL, -1);
    xmlSecAssert2(keyReq != NULL, -1);

    /* create key value data from cert */
    certTmp = CertDuplicateCertificateContext(cert);
    if (certTmp == NULL) {
        xmlSecMSCngLastError("CertDuplicateCertificateContext", NULL);
        return(-1);
    }

    keyValue = xmlSecMSCngCertAdopt(certTmp, keyReq->keyType);
    if (keyValue == NULL) {
        xmlSecInternalError("xmlSecMSCngCertAdopt", NULL);
        if (!CertFreeCertificateContext(certTmp)) {
            xmlSecMSCngLastError("CertFreeCertificateContext", NULL);
            /* ignore error */
        }
        return(-1);
    }
    certTmp = NULL; /* owned by key value now */

    /* add key value data to the key */
    ret = xmlSecKeySetValue(key, keyValue);
    if (ret < 0) {
        xmlSecInternalError("xmlSecKeySetValue", NULL);
        xmlSecKeyDataDestroy(keyValue);
        return(-1);
    }
    keyValue = NULL; /* owned by key now */

    /* success */
    return(0);
}

static xmlSecKeyPtr
xmlSecMSCngKeysStoreCreateKeyFromCert(PCCERT_CONTEXT cert, xmlSecKeyReqPtr keyReq) {
    xmlSecKeyPtr key = NULL;
    int ret;

    xmlSecAssert2(cert != NULL, NULL);
    xmlSecAssert2(keyReq != NULL, NULL);

    /* create key */
    key = xmlSecKeyCreate();
    if (key == NULL) {
        xmlSecInternalError("xmlSecKeyCreate", NULL);
        return(NULL);
    }

    /* set key value */
    ret = xmlSecMSCngKeysStoreSetKeyValueFromCert(key, cert, keyReq);
    if (ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeysStoreSetKeyValueFromCert", NULL);
        xmlSecKeyDestroy(key);
        return(NULL);
    }

    /* create and add x509 data to the key */
    ret = xmlSecMSCngKeysStoreAddCertDataToKey(key, cert);
    if (ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeysStoreAddCertDataToKey", NULL);
        xmlSecKeyDestroy(key);
        return(NULL);
    }

    /* success */
    return(key);
}

static xmlSecKeyPtr
xmlSecMSCngKeysStoreFindKey(xmlSecKeyStorePtr store, const xmlChar* name, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecMSCngKeysStoreCtx* ctx;
    xmlSecKeyReqPtr keyReq = NULL;
    PCCERT_CONTEXT cert = NULL;
    xmlSecKeyPtr key = NULL;
    xmlSecKeyPtr res = NULL;
    int ret;

    xmlSecAssert2(xmlSecKeyStoreCheckId(store, xmlSecMSCngKeysStoreId), NULL);
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    ctx = xmlSecMSCngKeysStoreGetCtx(store);
    xmlSecAssert2(((ctx != NULL) && (ctx->simpleKeyStore != NULL)), NULL);

    /* look for the key in the simple store */
    key = xmlSecKeyStoreFindKey(ctx->simpleKeyStore, name, keyInfoCtx);
    if(key != NULL) {
        return(key);
    }

    /* look for a named public or private key in the OS store */
    if(name == NULL) {
        goto done;
    }

    keyReq = &(keyInfoCtx->keyReq);
    if(!(keyReq->keyType & (xmlSecKeyDataTypePublic | xmlSecKeyDataTypePrivate))) {
        goto done;
    }

    cert = xmlSecMSCngKeysStoreFindCert(store, name, keyInfoCtx);
    if(cert == NULL) {
        /* cert not found */
        goto done;
    }

    key = xmlSecMSCngKeysStoreCreateKeyFromCert(cert, keyReq);
    if (key == NULL) {
        xmlSecInternalError("xmlSecMSCngKeysStoreCreateKeyFromCert", xmlSecKeyStoreGetName(store));
        goto done;
    }

    /* set the name of the key to the given name */
    ret = xmlSecKeySetName(key, name);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeySetName", xmlSecKeyStoreGetName(store));
        goto done;
    }

    /* now that we have a key, make sure it is valid */
    if(xmlSecKeyIsValid(key)) {
        res = key;
        key = NULL;
    }

done:
    if(cert != NULL) {
        if(!CertFreeCertificateContext(cert)) {
            xmlSecMSCngLastError("CertFreeCertificateContext", NULL);
            /* ignore error */
        }
    }
    if(key != NULL) {
        xmlSecKeyDestroy(key);
    }
    return(res);
}

static xmlSecKeyPtr
xmlSecMSCngKeysStoreFindKeyFromX509Data(xmlSecKeyStorePtr store, xmlSecKeyX509DataValuePtr x509Data, xmlSecKeyInfoCtxPtr keyInfoCtx) {
#ifndef XMLSEC_NO_X509
    xmlSecMSCngKeysStoreCtx* ctx;
    xmlSecMSCngX509FindCertCtx findCertCtx;
    xmlSecKeyReqPtr keyReq;
    PCCERT_CONTEXT cert = NULL;
    xmlSecKeyPtr key;
    int ret;

    xmlSecAssert2(xmlSecKeyStoreCheckId(store, xmlSecMSCngKeysStoreId), NULL);
    xmlSecAssert2(x509Data != NULL, NULL);
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    ctx = xmlSecMSCngKeysStoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(ctx->certStoreCtx.hCollection != NULL, NULL);

    /* only public or private keys can be created from a certificate */
    keyReq = &(keyInfoCtx->keyReq);
    if(!(keyReq->keyType & (xmlSecKeyDataTypePublic | xmlSecKeyDataTypePrivate))) {
        return(NULL);
    }

    /* init find cert ctx */
    ret = xmlSecMSCngX509FindCertCtxInitializeFromValue(&findCertCtx, x509Data);
    if (ret < 0) {
        xmlSecInternalError("xmlSecMSCngX509FindCertCtxInitializeFromValue", xmlSecKeyStoreGetName(store));
        xmlSecMSCngX509FindCertCtxFinalize(&findCertCtx);
        return(NULL);
    }

    /* do we have a cert we can use? not an error if we don't! */
    cert = xmlSecMSCngX509FindCert(ctx->certStoreCtx.hCollection, &findCertCtx);
    if (cert == NULL) {
        xmlSecMSCngX509FindCertCtxFinalize(&findCertCtx);
        return(NULL);
    }

    /* create a key */
    key = xmlSecMSCngKeysStoreCreateKeyFromCert(cert, keyReq);
    if (key == NULL) {
        xmlSecInternalError("xmlSecMSCngKeysStoreCreateKeyFromCert", xmlSecKeyStoreGetName(store));
        if (!CertFreeCertificateContext(cert)) {
            xmlSecMSCngLastError("CertFreeCertificateContext", NULL);
            /* ignore error */
        }
        xmlSecMSCngX509FindCertCtxFinalize(&findCertCtx);
        return(NULL);
    }

    /* done! */
    if (!CertFreeCertificateContext(cert)) {
        xmlSecMSCngLastError("CertFreeCertificateContext", NULL);
        /* ignore error */
    }
    xmlSecMSCngX509FindCertCtxFinalize(&findCertCtx);
    return(key);
#else  /* XMLSEC_NO_X509 */
    /* X509-based key lookup is unavailable when X509 support is disabled */
    XMLSEC_UNREFERENCED(store);
    XMLSEC_UNREFERENCED(x509Data);
    XMLSEC_UNREFERENCED(keyInfoCtx);
    return(NULL);
#endif /* XMLSEC_NO_X509 */
}


static xmlSecKeyStoreKlass xmlSecMSCngKeysStoreKlass = {
    sizeof(xmlSecKeyStoreKlass),
    xmlSecMSCngKeysStoreSize,

    /* data */
    BAD_CAST "MSCng-keys-store",                /* const xmlChar* name; */

    /* constructors/destructor */
    xmlSecMSCngKeysStoreInitialize,             /* xmlSecKeyStoreInitializeMethod initialize; */
    xmlSecMSCngKeysStoreFinalize,               /* xmlSecKeyStoreFinalizeMethod finalize; */
    xmlSecMSCngKeysStoreFindKey,                /* xmlSecKeyStoreFindKeyMethod findKey; */
    xmlSecMSCngKeysStoreFindKeyFromX509Data,    /* xmlSecKeyStoreFindKeyFromX509DataMethod findKeyFromX509Data; */

    /* reserved for the future */
    NULL,                                       /* void* reserved0; */
};

/**
 * @brief The MSCng keys store klass.
 * @return MSCng keys store klass.
 */
xmlSecKeyStoreId
xmlSecMSCngKeysStoreGetKlass(void) {
    return(&xmlSecMSCngKeysStoreKlass);
}

/**
 * @brief Adds @p key to the @p store.
 * @param store the pointer to the MSCng keys store.
 * @param key the pointer to key.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecMSCngKeysStoreAdoptKey(xmlSecKeyStorePtr store, xmlSecKeyPtr key) {
    xmlSecMSCngKeysStoreCtx* ctx;

    xmlSecAssert2(xmlSecKeyStoreCheckId(store, xmlSecMSCngKeysStoreId), -1);
    xmlSecAssert2((key != NULL), -1);

    ctx = xmlSecMSCngKeysStoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->simpleKeyStore != NULL, -1);
    xmlSecAssert2(xmlSecKeyStoreCheckId(ctx->simpleKeyStore, xmlSecSimpleKeysStoreId), -1);

    return(xmlSecSimpleKeysStoreAdoptKey(ctx->simpleKeyStore, key));
}

/**
 * @brief Reads keys from an XML file.
 * @param store the pointer to the MSCng keys store.
 * @param uri the filename.
 * @param keysMngr the pointer to associated keys manager.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecMSCngKeysStoreLoad(xmlSecKeyStorePtr store, const char *uri, xmlSecKeysMngrPtr keysMngr) {
    xmlSecAssert2(xmlSecKeyStoreCheckId(store, xmlSecMSCngKeysStoreId), -1);
    return(xmlSecSimpleKeysStoreLoad_ex(store, uri, keysMngr, xmlSecMSCngKeysStoreAdoptKey));
}

/**
 * @brief Writes keys from @p store to an XML file.
 * @param store the pointer to the MSCng keys store.
 * @param filename the filename.
 * @param type the saved keys type (public, private, ...).
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecMSCngKeysStoreSave(xmlSecKeyStorePtr store, const char *filename, xmlSecKeyDataType type) {
    xmlSecMSCngKeysStoreCtx* ctx;

    xmlSecAssert2(xmlSecKeyStoreCheckId(store, xmlSecMSCngKeysStoreId), -1);
    xmlSecAssert2((filename != NULL), -1);

    ctx = xmlSecMSCngKeysStoreGetCtx(store);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->simpleKeyStore != NULL, -1);
    xmlSecAssert2(xmlSecKeyStoreCheckId(ctx->simpleKeyStore, xmlSecSimpleKeysStoreId), -1);

    return(xmlSecSimpleKeysStoreSave(ctx->simpleKeyStore, filename, type));
}
