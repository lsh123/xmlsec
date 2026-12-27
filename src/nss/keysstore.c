/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2003-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 * Copyright (c) 2003 America Online, Inc.  All rights reserved.
 */
/**
 * @addtogroup xmlsec_nss_keysstore
 * @brief Keys store implementation for NSS.
 * @details Nss keys store that uses Simple Keys Store under the hood.
 * Uses the NSS DB as a backing store for finding keys, but the NSS DB is
 * not written to by the keys store. So, if store->findKey is called and the key is
 * not found in the simple keys store, the NSS DB is looked up. If the store is called
 * to adopt a key, that key is not written to the NSS DB. Thus, the NSS DB can be
 * used to pre-load keys and becomes an alternate source of keys for xmlsec.
 */
#include "globals.h"

#include <nss.h>
#include <cert.h>
#include <pk11pub.h>
#include <keyhi.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/errors.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/private/keymngr.h>
#include <xmlsec/private.h>
#include <xmlsec/private/keyinfo.h>
#include <xmlsec/private/keys.h>

#include <xmlsec/nss/crypto.h>
#include <xmlsec/nss/keysstore.h>
#include <xmlsec/nss/x509.h>
#include <xmlsec/nss/pkikeys.h>

#include "private.h"
#include "../cast_helpers.h"

/******************************************************************************
 *
 * Nss Keys Store. Uses Simple Keys Store under the hood
 *
 * xmlSecKeyStore + xmlSecKeyStorePtr(Simple Keys Store ptr)
 *
 *****************************************************************************/
XMLSEC_KEY_STORE_DECLARE(NssKeysStore, xmlSecKeyStorePtr)
#define xmlSecNssKeysStoreSize XMLSEC_KEY_STORE_SIZE(NssKeysStore)

static int                      xmlSecNssKeysStoreInitialize    (xmlSecKeyStorePtr store);
static void                     xmlSecNssKeysStoreFinalize      (xmlSecKeyStorePtr store);
static xmlSecKeyPtr             xmlSecNssKeysStoreFindKey       (xmlSecKeyStorePtr store,
                                                                 const xmlChar* name,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);
static xmlSecKeyPtr            xmlSecNssKeysStoreFindKeyFromX509Data
                                                                (xmlSecKeyStorePtr store,
                                                                 xmlSecKeyX509DataValuePtr x509Data,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);

static xmlSecKeyStoreKlass xmlSecNssKeysStoreKlass = {
    sizeof(xmlSecKeyStoreKlass),
    xmlSecNssKeysStoreSize,

    /* data */
    BAD_CAST "NSS-keys-store",          /* const xmlChar* name; */

    /* constructors/destructor */
    xmlSecNssKeysStoreInitialize,       /* xmlSecKeyStoreInitializeMethod initialize; */
    xmlSecNssKeysStoreFinalize,         /* xmlSecKeyStoreFinalizeMethod finalize; */
    xmlSecNssKeysStoreFindKey,          /* xmlSecKeyStoreFindKeyMethod findKey; */
    xmlSecNssKeysStoreFindKeyFromX509Data,  /* xmlSecKeyStoreFindKeyFromX509DataMethod findKeyFromX509Data; */

    /* reserved for the future */
    NULL,                               /* void* reserved0; */
};

/**
 * @brief The Nss keys store klass.
 * @return Nss keys store klass.
 */
xmlSecKeyStoreId
xmlSecNssKeysStoreGetKlass(void) {
    return(&xmlSecNssKeysStoreKlass);
}

/**
 * @brief Adds @p key to the @p store.
 * @param store the pointer to Nss keys store.
 * @param key the pointer to key.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecNssKeysStoreAdoptKey(xmlSecKeyStorePtr store, xmlSecKeyPtr key) {
    xmlSecKeyStorePtr *ss;

    xmlSecAssert2(xmlSecKeyStoreCheckId(store, xmlSecNssKeysStoreId), -1);
    xmlSecAssert2((key != NULL), -1);

    ss = xmlSecNssKeysStoreGetCtx(store);
    xmlSecAssert2(((ss != NULL) && (*ss != NULL) &&
                   (xmlSecKeyStoreCheckId(*ss, xmlSecSimpleKeysStoreId))), -1);

    return (xmlSecSimpleKeysStoreAdoptKey(*ss, key));
}

/**
 * @brief Reads keys from an XML file.
 * @param store the pointer to Nss keys store.
 * @param uri the filename.
 * @param keysMngr the pointer to associated keys manager.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecNssKeysStoreLoad(xmlSecKeyStorePtr store, const char *uri,
                            xmlSecKeysMngrPtr keysMngr XMLSEC_ATTRIBUTE_UNUSED) {
    xmlSecAssert2(xmlSecKeyStoreCheckId(store, xmlSecNssKeysStoreId), -1);
    return(xmlSecSimpleKeysStoreLoad_ex(store, uri, keysMngr, xmlSecNssKeysStoreAdoptKey));
}

/**
 * @brief Writes keys from @p store to an XML file.
 * @param store the pointer to Nss keys store.
 * @param filename the filename.
 * @param type the saved keys type (public, private, ...).
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecNssKeysStoreSave(xmlSecKeyStorePtr store, const char *filename, xmlSecKeyDataType type) {
    xmlSecKeyStorePtr *ss;

    xmlSecAssert2(xmlSecKeyStoreCheckId(store, xmlSecNssKeysStoreId), -1);
    xmlSecAssert2((filename != NULL), -1);

    ss = xmlSecNssKeysStoreGetCtx(store);
    xmlSecAssert2(((ss != NULL) && (*ss != NULL) &&
                   (xmlSecKeyStoreCheckId(*ss, xmlSecSimpleKeysStoreId))), -1);

    return (xmlSecSimpleKeysStoreSave(*ss, filename, type));
}

static int
xmlSecNssKeysStoreInitialize(xmlSecKeyStorePtr store) {
    xmlSecKeyStorePtr *ss;

    xmlSecAssert2(xmlSecKeyStoreCheckId(store, xmlSecNssKeysStoreId), -1);

    ss = xmlSecNssKeysStoreGetCtx(store);
    xmlSecAssert2(((ss != NULL) && (*ss == NULL)), -1);

    *ss = xmlSecKeyStoreCreate(xmlSecSimpleKeysStoreId);
    if(*ss == NULL) {
        xmlSecInternalError("xmlSecKeyStoreCreate(xmlSecSimpleKeysStoreId)",
                            xmlSecKeyStoreGetName(store));
        return(-1);
    }

    return(0);
}

static void
xmlSecNssKeysStoreFinalize(xmlSecKeyStorePtr store) {
    xmlSecKeyStorePtr *ss;

    xmlSecAssert(xmlSecKeyStoreCheckId(store, xmlSecNssKeysStoreId));

    ss = xmlSecNssKeysStoreGetCtx(store);
    xmlSecAssert(ss != NULL);

    /* (*ss) may be NULL if Initialize failed (e.g. OOM in xmlSecKeyStoreCreate);
     * xmlSecKeyStoreCreate still calls finalize in that case, so guard against it. */
    if((*ss) != NULL) {
        xmlSecKeyStoreDestroy(*ss);
        (*ss) = NULL;
    }
}

#ifndef XMLSEC_NO_X509
static void
xmlSecNssKeysStoreSetKeyValidityTimes(xmlSecKeyPtr key, CERTCertificate* cert) {
    PRTime notBefore = 0;
    PRTime notAfter = 0;
    SECStatus status;

    xmlSecAssert(key != NULL);
    xmlSecAssert(cert != NULL);

    /* copy the certificate validity times into the key; if the times cannot
     * be read, leave the key unrestricted (0/0) */
    status = CERT_GetCertTimes(cert, &notBefore, &notAfter);
    if (status == SECSuccess) {
        if (xmlSecNssX509CertGetTime(&notBefore, &(key->notValidBefore)) < 0) {
            xmlSecInternalError("xmlSecNssX509CertGetTime(notValidBefore)", NULL);
            key->notValidBefore = 0;
        }
        if (xmlSecNssX509CertGetTime(&notAfter, &(key->notValidAfter)) < 0) {
            xmlSecInternalError("xmlSecNssX509CertGetTime(notValidAfter)", NULL);
            key->notValidAfter = 0;
        }
    } else {
        key->notValidBefore = key->notValidAfter = 0;
    }
}
#endif /* XMLSEC_NO_X509 */

static xmlSecKeyPtr
xmlSecNssKeysStoreFindKey(xmlSecKeyStorePtr store, const xmlChar* name, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecKeyStorePtr* ss;
    xmlSecKeyPtr key = NULL;
    xmlSecKeyPtr retval = NULL;
    xmlSecKeyReqPtr keyReq = NULL;
    CERTCertDBHandle *certDb = NULL;
    CERTCertificate *cert = NULL;
    SECKEYPublicKey *pubkey = NULL;
    SECKEYPrivateKey *privkey = NULL;
    xmlSecKeyDataPtr data = NULL;
    xmlSecKeyDataPtr x509Data = NULL;
    int match;
    int ret;

    xmlSecAssert2(xmlSecKeyStoreCheckId(store, xmlSecNssKeysStoreId), NULL);
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    ss = xmlSecNssKeysStoreGetCtx(store);
    xmlSecAssert2(((ss != NULL) && (*ss != NULL)), NULL);

    key = xmlSecKeyStoreFindKey(*ss, name, keyInfoCtx);
    if (key != NULL) {
        return (key);
    }

    /* Try to find the key in the NSS DB, and construct an xmlSecKey.
     * We must have a name to look up keys in the NSS DB.
     */
    if (name == NULL) {
        goto done;
    }

    /* What type of key are we looking for?
     *
     * The name is used as a cert nickname: that is how keys in the NSS DB
     * are identified, so a name that is not a nickname simply does not
     * resolve (the lookup fails silently); value-based key lookups are
     * handled by the X509Data path (xmlSecNssKeysStoreFindKeyFromX509Data).
     * TBD: For now, we'll look only for public/private keys. Later on, we
     * can attempt to find symmetric keys using PK11_FindFixedKey.
     */
    keyReq = &(keyInfoCtx->keyReq);
    if (keyReq->keyType & (xmlSecKeyDataTypePublic | xmlSecKeyDataTypePrivate)) {
        certDb = CERT_GetDefaultCertDB();
        if (certDb == NULL) {
            xmlSecNssError("CERT_GetDefaultCertDB", xmlSecKeyStoreGetName(store));
            goto done;
        }

        cert = CERT_FindCertByNickname(certDb, (const char *)name);
        if (cert == NULL) {
            goto done;
        }

        if ((keyReq->keyType & xmlSecKeyDataTypePublic) != 0) {
            pubkey = CERT_ExtractPublicKey(cert);
            if (pubkey == NULL) {
                xmlSecNssError("CERT_ExtractPublicKey", xmlSecKeyStoreGetName(store));
                goto done;
            }
        }

        if ((keyReq->keyType & xmlSecKeyDataTypePrivate) != 0) {
            privkey = PK11_FindKeyByAnyCert(cert, NULL);
            if ((privkey == NULL) && (pubkey == NULL)) {
                /* no private key found and no public key was requested,
                 * so the lookup has failed */
                xmlSecNssError("PK11_FindKeyByAnyCert", xmlSecKeyStoreGetName(store));
                goto done;
            }
        }

        data = xmlSecNssPKIAdoptKey(privkey, pubkey);
        if(data == NULL) {
            xmlSecInternalError("xmlSecNssPKIAdoptKey", xmlSecKeyStoreGetName(store));
            goto done;
        }
        privkey = NULL;
        pubkey = NULL;

        key = xmlSecKeyCreate();
        if (key == NULL) {
            xmlSecInternalError("xmlSecKeyCreate", xmlSecKeyStoreGetName(store));
            goto done;
        }

#ifndef XMLSEC_NO_X509
        x509Data = xmlSecKeyDataCreate(xmlSecNssKeyDataX509Id);
        if(x509Data == NULL) {
            xmlSecInternalError("xmlSecKeyDataCreate", xmlSecKeyStoreGetName(store));
            goto done;
        }

        ret = xmlSecNssKeyDataX509AdoptKeyCert(x509Data, cert);
        if (ret < 0) {
            xmlSecInternalError("xmlSecNssKeyDataX509AdoptKeyCert", xmlSecKeyStoreGetName(store));
            goto done;
        }

        /* copy the cert validity times into the key; the cert is now owned
         * by the x509 data, but it is still valid while we have the pointer */
        xmlSecNssKeysStoreSetKeyValidityTimes(key, cert);

        cert = NULL; /* owned by x509 data */

        ret = xmlSecKeyDataListAdopt(key, x509Data);
        if (ret < 0) {
            xmlSecInternalError("xmlSecKeyDataListAdopt", xmlSecKeyStoreGetName(store));
            goto done;
        }
        x509Data = NULL;
#endif /* XMLSEC_NO_X509 */

        ret = xmlSecKeySetValue(key, data);
        if (ret < 0) {
            xmlSecInternalError("xmlSecKeySetValue", xmlSecKeyStoreGetName(store));
            goto done;
        }
        data = NULL;

        ret = xmlSecKeySetName(key, name);
        if (ret < 0) {
            xmlSecInternalError("xmlSecKeySetName", xmlSecKeyStoreGetName(store));
            goto done;
        }

        /* the key built from the NSS DB might not satisfy the request
         * (e.g. a different key data klass or key bits size); filter it
         * out the same way the simple keys store does, so callers do not
         * have to discard it. Note that the guard above only rejects a
         * lookup that produced no key at all: a Public|Private request
         * with a missing private key still yields a public-only key that
         * reaches this filter, and since the type check in xmlSecKeyMatch
         * is AND-based, only the keyId/keyBitsSize checks can filter such
         * a key out. xmlSecKeyMatch can return -1 on an internal error
         * (its asserts log and return instead of aborting), so the
         * "match < 0" branch below is live defensive code, consistent
         * with the codebase idiom of checking every return value */
        match = xmlSecKeyMatch(key, name, keyReq);
        if(match < 0) {
            xmlSecInternalError("xmlSecKeyMatch", xmlSecKeyStoreGetName(store));
            goto done;
        }
        if(match != 1) {
            /* the key does not match the request: discard it */
            goto done;
        }

        retval = key;
        key = NULL;
    }

done:
    if (cert != NULL) {
        CERT_DestroyCertificate(cert);
    }
    if (pubkey != NULL) {
        SECKEY_DestroyPublicKey(pubkey);
    }
    if (privkey != NULL) {
        SECKEY_DestroyPrivateKey(privkey);
    }
    if (data != NULL) {
        xmlSecKeyDataDestroy(data);
    }
    if (x509Data != NULL) {
        xmlSecKeyDataDestroy(x509Data);
    }
    if (key != NULL) {
        xmlSecKeyDestroy(key);
    }

    return (retval);
}

static xmlSecKeyPtr
xmlSecNssKeysStoreFindKeyFromX509Data(
    xmlSecKeyStorePtr store,
    xmlSecKeyX509DataValuePtr x509Data,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
#ifndef XMLSEC_NO_X509
    xmlSecKeyStorePtr* simplekeystore;
    xmlSecPtrListPtr keysList;
    xmlSecKeyPtr key, res;
    CERTCertDBHandle *certDb;

    xmlSecAssert2(xmlSecKeyStoreCheckId(store, xmlSecNssKeysStoreId), NULL);
    xmlSecAssert2(x509Data != NULL, NULL);
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    simplekeystore = xmlSecNssKeysStoreGetCtx(store);
    xmlSecAssert2(((simplekeystore != NULL) && (*simplekeystore != NULL)), NULL);

    keysList = xmlSecSimpleKeysStoreGetKeys(*simplekeystore);
    if(keysList == NULL) {
        xmlSecInternalError("xmlSecSimpleKeysStoreGetKeys", xmlSecKeyStoreGetName(store));
        return(NULL);
    }

    certDb = CERT_GetDefaultCertDB();
    if(certDb == NULL) {
        xmlSecNssError("CERT_GetDefaultCertDB", xmlSecKeyStoreGetName(store));
        return(NULL);
    }

    /* The key is searched only in the in-memory simple key store, not in
     * the NSS DB (certDb is used only to initialize the cert matching
     * context). This is deliberate: the core reads the X509Data value
     * incrementally (xmlSecKeyDataX509XmlRead, src/x509_helpers.c), so this
     * function is called with a single, not yet accumulated, value and a
     * DB lookup by one partial criterion (e.g. just the X509SubjectName)
     * is ambiguous (a trusted root CA present in the DB would match and
     * the wrong key would be selected). Correct key selection for X509Data
     * is handled by the dedicated X509 key data path
     * (xmlSecNssVerifyAndAdoptX509KeyData in x509.c); the OpenSSL and
     * GnuTLS twins search the in-memory key store only, as well. */
    key = xmlSecNssX509FindKeyByValue(certDb, keysList, x509Data);
    if(key == NULL) {
        /* not found or an error occurred (the error is already logged by the callee) */
        return(NULL);
    }

    /* since not all key stores can return a key owned by someone else, we need to duplicate the key */
    res = xmlSecKeyDuplicate(key);
    if(res == NULL) {
        xmlSecInternalError("xmlSecKeyDuplicate", xmlSecKeyStoreGetName(store));
        return(NULL);
    }

    return(res);
#else  /* XMLSEC_NO_X509 */
    xmlSecAssert2(xmlSecKeyStoreCheckId(store, xmlSecNssKeysStoreId), NULL);
    xmlSecAssert2(x509Data != NULL, NULL);
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    xmlSecNotImplementedError("X509 support is disabled during compilation");
    return(NULL);
#endif /* XMLSEC_NO_X509 */
}
