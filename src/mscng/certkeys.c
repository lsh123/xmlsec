/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2018-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 * Copyright (C) 2018 Miklos Vajna. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_mscng_certkeys
 * @brief Certificate keys support functions for Microsoft Cryptography API: Next Generation (CNG).
 */
#include "globals.h"

#include <string.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/private/base64.h>
#include <xmlsec/private/bn.h>
#include <xmlsec/errors.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/keys.h>
#include <xmlsec/transforms.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/private.h>
#include <xmlsec/private/keydata.h>

#include <xmlsec/mscng/certkeys.h>
#include <xmlsec/mscng/crypto.h>

#include "../cast_helpers.h"
#include "../keysdata_helpers.h"
#include "private.h"

typedef struct _xmlSecMSCngKeyDataCtx xmlSecMSCngKeyDataCtx,
                                      *xmlSecMSCngKeyDataCtxPtr;

struct _xmlSecMSCngKeyDataCtx {
    PCCERT_CONTEXT cert;
    NCRYPT_KEY_HANDLE privkey;
    BCRYPT_KEY_HANDLE pubkey;
    BOOL privkeyNeedsFree;
    BCRYPT_KEY_HANDLE bcryptPrivkey; /* BCrypt DH/XDH/ML-KEM private key (loaded from DER/PKCS8) */
    xmlSecBuffer dhQ;
};

XMLSEC_KEY_DATA_DECLARE(MSCngKeyData, xmlSecMSCngKeyDataCtx)
#define xmlSecMSCngKeyDataSize XMLSEC_KEY_DATA_SIZE(MSCngKeyData)

int
xmlSecMSCngKeyDataCertGetPubkey(PCERT_PUBLIC_KEY_INFO spki, BCRYPT_KEY_HANDLE* key) {
    xmlSecAssert2(spki != NULL, -1);
    xmlSecAssert2(key != NULL, -1);

    /* make sure the output handle is clean on all failure paths */
    (*key) = NULL;

    /* Try the standard API first: works for RSA, EC, and DSA up to 1024-bit.
     * For DSA > 1024-bit it fails (E_INVALIDARG) due to legacy CryptoAPI limits. */
    if(CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, spki, 0, NULL, key)) {
        return(0);
    }

#ifndef XMLSEC_NO_DSA
    /* CryptImportPublicKeyInfoEx2 fails for DSA > 1024-bit. For large DSA keys
     * fall back to BCryptImportKeyPair with a manually constructed blob. */
    if((spki->Algorithm.pszObjId != NULL) && (strcmp(spki->Algorithm.pszObjId, szOID_X957_DSA) == 0)) {
        return(xmlSecMSCngKeyDataCertGetDsaPubkey(spki, key));
    }
#endif /* XMLSEC_NO_DSA */

#ifndef XMLSEC_NO_DH
    /* CryptImportPublicKeyInfoEx2 does not support the X9.42 DH OID, so fall
     * back to BCryptImportKeyPair with a manually constructed blob. */
    if((spki->Algorithm.pszObjId != NULL) && (strcmp(spki->Algorithm.pszObjId, szOID_X942_DH) == 0)) {
        return(xmlSecMSCngKeyDataCertGetDhPubkey(spki, key, NULL, NULL));
    }
#endif /* XMLSEC_NO_DH */


#ifndef XMLSEC_NO_XDH
    /* X25519 (OID 1.3.101.110) uses a 32-byte raw u-coordinate in SubjectPublicKey;
     * CryptImportPublicKeyInfoEx2 does not support this OID. */
    if((spki->Algorithm.pszObjId != NULL) && (strcmp(spki->Algorithm.pszObjId, szOID_X25519) == 0)) {
        return(xmlSecMSCngKeyDataCertGetXdhPubkey(spki, key));
    }
#endif /* XMLSEC_NO_XDH */

#ifndef XMLSEC_NO_MLDSA
    /* ML-DSA (FIPS 204) public keys are imported from the raw key bytes in
     * SubjectPublicKey; CryptImportPublicKeyInfoEx2 does not support the
     * ML-DSA OIDs. */
    if((spki->Algorithm.pszObjId != NULL) &&
       (strcmp(spki->Algorithm.pszObjId, XMLSEC_MSCNG_OID_MLDSA_44) == 0 ||
        strcmp(spki->Algorithm.pszObjId, XMLSEC_MSCNG_OID_MLDSA_65) == 0 ||
        strcmp(spki->Algorithm.pszObjId, XMLSEC_MSCNG_OID_MLDSA_87) == 0)) {
        return(xmlSecMSCngKeyDataCertGetMlDsaPubkey(spki, key));
    }
#endif /* XMLSEC_NO_MLDSA */

#ifndef XMLSEC_NO_MLKEM
    /* ML-KEM (FIPS 203) public keys are imported from the raw key bytes in
     * SubjectPublicKey; CryptImportPublicKeyInfoEx2 does not support the
     * ML-KEM OIDs. */
    if((spki->Algorithm.pszObjId != NULL) &&
       (strcmp(spki->Algorithm.pszObjId, XMLSEC_MSCNG_OID_MLKEM_512) == 0 ||
        strcmp(spki->Algorithm.pszObjId, XMLSEC_MSCNG_OID_MLKEM_768) == 0 ||
        strcmp(spki->Algorithm.pszObjId, XMLSEC_MSCNG_OID_MLKEM_1024) == 0)) {
        return(xmlSecMSCngKeyDataCertGetMlKemPubkey(spki, key));
    }
#endif /* XMLSEC_NO_MLKEM */

    xmlSecMSCngLastError("CryptImportPublicKeyInfoEx2", NULL);
    return(-1);
}

static int
xmlSecMSCngKeyDataCertGetPrivkey(PCCERT_CONTEXT cert, NCRYPT_KEY_HANDLE* key, BOOL* needsFree) {
    int ret;
    CERT_KEY_CONTEXT ckc;
    DWORD dwCkcLen = sizeof(ckc);
    BOOL res;

    xmlSecAssert2(cert != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(needsFree != NULL, -1);

    /* make sure the output handle is clean on all failure paths */
    (*key) = 0;

    /* try non persistent key */
    res = CertGetCertificateContextProperty(cert, CERT_KEY_CONTEXT_PROP_ID, &ckc, &dwCkcLen);
    /* CERT_KEY_CONTEXT is a union selected by dwKeySpec; only accept a CNG key
     * handle, a legacy CryptoAPI provider handle must not be passed to NCrypt */
    if (res && (ckc.dwKeySpec == CERT_NCRYPT_KEY_SPEC) && (ckc.hNCryptKey != 0)) {
        (*key) = ckc.hNCryptKey;
        (*needsFree) = FALSE; /* this key doesn't need NCryptFreeObject */
        return(0);
    }

    /* try persistent key: don't require CERT_KEY_SPEC_PROP_ID, a certificate
     * decoded from DER (e.g. from X509Certificate) has no key properties, but
     * CryptAcquireCertificatePrivateKey() can still find its key by the key
     * identifier */
    DWORD keySpec = 0;
    BOOL fCallerFreeProvOrNCryptKey = FALSE;
    ret = CryptAcquireCertificatePrivateKey(
        cert,
        CRYPT_ACQUIRE_COMPARE_KEY_FLAG | CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG,
        NULL,
        key,
        &keySpec,
        &fCallerFreeProvOrNCryptKey);
    if (ret == FALSE) {
        if (GetLastError() == (DWORD)CRYPT_E_NO_KEY_PROPERTY) {
            /* no luck: the certificate doesn't have a private key */
            xmlSecOtherError(XMLSEC_ERRORS_R_KEY_NOT_FOUND, NULL, "the certificate doesn't have a private key");
        } else {
            xmlSecMSCngLastError("CryptAcquireCertificatePrivateKey", NULL);
        }
        return(-1);
    }
    (*needsFree) = fCallerFreeProvOrNCryptKey;
    return(0);
}

/**
 * @brief Sets the value of key data.
 * @param data the pointer to MSCng pccert data.
 * @param cert the pointer to the certificate context.
 * @param type the key data type (public/private) to mark the certificate's key as.
 * @return 0 on success or a negative value otherwise.
 */
static int
xmlSecMSCngKeyDataAdoptCert(xmlSecKeyDataPtr data, PCCERT_CONTEXT cert, xmlSecKeyDataType type) {
    xmlSecMSCngKeyDataCtxPtr ctx;
    BCRYPT_KEY_HANDLE hPubKey;
#ifndef XMLSEC_NO_DH
    const xmlSecByte* pQ = NULL;
    DWORD pQLen = 0;
#endif /* XMLSEC_NO_DH */
    int ret;

    xmlSecAssert2(xmlSecKeyDataIsValid(data), -1);
    xmlSecAssert2(xmlSecKeyDataCheckSize(data, xmlSecMSCngKeyDataSize), -1);
    xmlSecAssert2(cert != NULL, -1);
    xmlSecAssert2(cert->pCertInfo != NULL, -1);
    xmlSecAssert2((type & (xmlSecKeyDataTypePublic | xmlSecKeyDataTypePrivate)) != 0, -1);

    ctx = xmlSecMSCngKeyDataGetCtx(data);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->pubkey == NULL, -1);
    xmlSecAssert2(ctx->cert == NULL, -1);

    /* acquire the CNG key handle from the certificate */
    if((type & xmlSecKeyDataTypePrivate) != 0) {
        NCRYPT_KEY_HANDLE hPrivKey = 0;
        BOOL needsFree = TRUE;

        ret = xmlSecMSCngKeyDataCertGetPrivkey(cert, &hPrivKey, &needsFree);
        if(ret < 0) {
            xmlSecInternalError("xmlSecMSCngKeyDataCertGetPrivkey", NULL);
            return(-1);
        }

        ctx->privkey = hPrivKey;
        ctx->privkeyNeedsFree = needsFree;
    }

#ifndef XMLSEC_NO_DH
    if(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataDhId)) {
        ret = xmlSecMSCngKeyDataCertGetDhPubkey(&(cert->pCertInfo->SubjectPublicKeyInfo), &hPubKey, &pQ, &pQLen);
        if(ret < 0) {
            xmlSecInternalError("xmlSecMSCngKeyDataCertGetDhPubkey", NULL);
            return(-1);
        }
    } else
#endif /* XMLSEC_NO_DH */
    {
        ret = xmlSecMSCngKeyDataCertGetPubkey(&(cert->pCertInfo->SubjectPublicKeyInfo), &hPubKey);
        if(ret < 0) {
            xmlSecInternalError("xmlSecMSCngKeyDataCertGetPubkey", NULL);
            return(-1);
        }
    }

    ctx->pubkey = hPubKey;
#ifndef XMLSEC_NO_DH
    if(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataDhId)) {
        ret = xmlSecMSCngKeyDataSetDhQ(data, pQ, pQLen);
        if(ret < 0) {
            xmlSecInternalError("xmlSecMSCngKeyDataSetDhQ", NULL);
            return(-1);
        }
    }
#endif /* XMLSEC_NO_DH */
    ctx->cert = cert;

    return(0);
}

int
xmlSecMSCngKeyDataAdoptKey(xmlSecKeyDataPtr data, BCRYPT_KEY_HANDLE hPubKey) {
    xmlSecMSCngKeyDataCtxPtr ctx;

    xmlSecAssert2(xmlSecKeyDataIsValid(data), -1);
    xmlSecAssert2(xmlSecKeyDataCheckSize(data, xmlSecMSCngKeyDataSize), -1);
    xmlSecAssert2(hPubKey != NULL, -1);

    ctx = xmlSecMSCngKeyDataGetCtx(data);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->pubkey == NULL, -1);

    ctx->pubkey = hPubKey;

    return(0);
}

int
xmlSecMSCngKeyDataAdoptBCryptPrivKey(xmlSecKeyDataPtr data, BCRYPT_KEY_HANDLE hKey) {
    xmlSecMSCngKeyDataCtxPtr ctx;

    xmlSecAssert2(xmlSecKeyDataIsValid(data), -1);
    xmlSecAssert2(xmlSecKeyDataCheckSize(data, xmlSecMSCngKeyDataSize), -1);
    xmlSecAssert2(hKey != NULL, -1);

    ctx = xmlSecMSCngKeyDataGetCtx(data);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->bcryptPrivkey == NULL, -1);

    ctx->bcryptPrivkey = hKey;
    return(0);
}

/**
 * @brief BCrypt private key retrieval for DH/XDH/ML-KEM keys loaded from DER/PKCS8.
 * @param data the key data.
 *
 * The returned key must not be destroyed by the caller.
 *
 * @return key handle on success or NULL otherwise.
 */
BCRYPT_KEY_HANDLE
xmlSecMSCngKeyDataGetBCryptPrivKey(xmlSecKeyDataPtr data) {
    xmlSecMSCngKeyDataCtxPtr ctx;

    xmlSecAssert2(xmlSecKeyDataIsValid(data), NULL);
    xmlSecAssert2(xmlSecKeyDataCheckSize(data, xmlSecMSCngKeyDataSize), NULL);

    ctx = xmlSecMSCngKeyDataGetCtx(data);
    xmlSecAssert2(ctx != NULL, NULL);

    return(ctx->bcryptPrivkey);
}

#ifndef XMLSEC_NO_DH
int
xmlSecMSCngKeyDataSetDhQ(xmlSecKeyDataPtr data, const xmlSecByte* q, DWORD qLen) {
    xmlSecMSCngKeyDataCtxPtr ctx;
    xmlSecSize qSize;
    int ret;

    xmlSecAssert2(xmlSecKeyDataIsValid(data), -1);
    xmlSecAssert2(xmlSecKeyDataCheckSize(data, xmlSecMSCngKeyDataSize), -1);
    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataDhId), -1);

    ctx = xmlSecMSCngKeyDataGetCtx(data);
    xmlSecAssert2(ctx != NULL, -1);

    if((q == NULL) || (qLen == 0)) {
        xmlSecBufferClear(&(ctx->dhQ));
        return(0);
    }

    XMLSEC_SAFE_CAST_ULONG_TO_SIZE(qLen, qSize, return(-1), NULL);
    ret = xmlSecBufferSetData(&(ctx->dhQ), q, qSize);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetData(dhQ)", NULL,
            "size=" XMLSEC_SIZE_FMT, qSize);
        return(-1);
    }

    return(0);
}
#endif /* XMLSEC_NO_DH */

/* pszObjId is always ANSI (LPSTR) per CAPI design, even in UNICODE builds,
 * and the szOID_* constants are ANSI literals; hence LPSTR and strcmp. */
xmlSecKeyDataPtr
xmlSecMSCngKeyDataFromAlgorithm(LPSTR pszObjId) {
    xmlSecKeyDataPtr data = NULL;

    xmlSecAssert2(pszObjId != NULL, NULL);

#ifndef XMLSEC_NO_DSA
    if (!strcmp(pszObjId, szOID_X957_DSA)) {
        data = xmlSecKeyDataCreate(xmlSecMSCngKeyDataDsaId);
        if (data == NULL) {
            xmlSecInternalError("xmlSecKeyDataCreate(KeyDataDsaId)", NULL);
            return(NULL);
        }
    }
#endif /* XMLSEC_NO_DSA */

#ifndef XMLSEC_NO_RSA
    if (!strcmp(pszObjId, szOID_RSA_RSA)) {
        data = xmlSecKeyDataCreate(xmlSecMSCngKeyDataRsaId);
        if (data == NULL) {
            xmlSecInternalError("xmlSecKeyDataCreate(KeyDataRsaId)", NULL);
            return(NULL);
        }
    }
#endif /* XMLSEC_NO_RSA */

#ifndef XMLSEC_NO_EC
    if (!strcmp(pszObjId, szOID_ECC_PUBLIC_KEY)) {
        data = xmlSecKeyDataCreate(xmlSecMSCngKeyDataEcId);
        if (data == NULL) {
            xmlSecInternalError("xmlSecKeyDataCreate(KeyDataEcId)", NULL);
            return(NULL);
        }
    }
#endif /* XMLSEC_NO_EC */

#ifndef XMLSEC_NO_DH
    /* OID for DH public key (X9.42 dhPublicKey, RFC 3279) */
    if (!strcmp(pszObjId, szOID_X942_DH)) {
        data = xmlSecKeyDataCreate(xmlSecMSCngKeyDataDhId);
        if (data == NULL) {
            xmlSecInternalError("xmlSecKeyDataCreate(KeyDataDhId)", NULL);
            return(NULL);
        }
    }
#endif /* XMLSEC_NO_DH */

#ifndef XMLSEC_NO_XDH
    /* OID for X25519 public key (id-X25519, RFC 8410) */
    if (!strcmp(pszObjId, szOID_X25519)) {
        data = xmlSecKeyDataCreate(xmlSecMSCngKeyDataXdhId);
        if (data == NULL) {
            xmlSecInternalError("xmlSecKeyDataCreate(KeyDataXdhId)", NULL);
            return(NULL);
        }
    }
#endif /* XMLSEC_NO_XDH */

#ifndef XMLSEC_NO_MLDSA
    /* OIDs for the ML-DSA (FIPS 204) parameter sets */
    if (!strcmp(pszObjId, XMLSEC_MSCNG_OID_MLDSA_44) ||
        !strcmp(pszObjId, XMLSEC_MSCNG_OID_MLDSA_65) ||
        !strcmp(pszObjId, XMLSEC_MSCNG_OID_MLDSA_87)) {
        data = xmlSecKeyDataCreate(xmlSecMSCngKeyDataMLDSAId);
        if (data == NULL) {
            xmlSecInternalError("xmlSecKeyDataCreate(KeyDataMLDSAId)", NULL);
            return(NULL);
        }
    }
#endif /* XMLSEC_NO_MLDSA */

#ifndef XMLSEC_NO_MLKEM
    /* OIDs for the ML-KEM (FIPS 203) parameter sets */
    if (!strcmp(pszObjId, XMLSEC_MSCNG_OID_MLKEM_512) ||
        !strcmp(pszObjId, XMLSEC_MSCNG_OID_MLKEM_768) ||
        !strcmp(pszObjId, XMLSEC_MSCNG_OID_MLKEM_1024)) {
        data = xmlSecKeyDataCreate(xmlSecMSCngKeyDataMLKEMId);
        if (data == NULL) {
            xmlSecInternalError("xmlSecKeyDataCreate(KeyDataMLKEMId)", NULL);
            return(NULL);
        }
    }
#endif /* XMLSEC_NO_MLKEM */

    if (data == NULL) {
        xmlSecInvalidStringTypeError("Algorithm",
            pszObjId,
            "unsupported keytype",
            NULL);
        return(NULL);
    }

    return(data);
}

/**
 * @brief Creates key data value from the cert.
 * @param pCert the pointer to cert.
 * @param type the expected key type.
 *
 * @details On success, the function takes ownership of the certificate context; the caller
 * must not free it afterwards.
 *
 * @return the newly created key data on success or NULL if an error occurs.
 * The returned key data must be destroyed by the caller.
 */
xmlSecKeyDataPtr
xmlSecMSCngCertAdopt(PCCERT_CONTEXT pCert, xmlSecKeyDataType type) {
    xmlSecKeyDataPtr data = NULL;
    int ret;

    xmlSecAssert2(pCert != NULL, NULL);
    xmlSecAssert2(pCert->pCertInfo != NULL, NULL);
    xmlSecAssert2(pCert->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId != NULL, NULL);

    data = xmlSecMSCngKeyDataFromAlgorithm(pCert->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId);
    if (data == NULL) {
        xmlSecInternalError("xmlSecMSCngKeyDataFromAlgorithm", NULL);
        return(NULL);
    }

    ret = xmlSecMSCngKeyDataAdoptCert(data, pCert, type);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataAdoptCert", NULL);
        xmlSecKeyDataDestroy(data);
        return(NULL);
    }

    return(data);
}

/**
 * @brief Native MSCng public key retrieval from xmlsec keydata. The returned key must not be destroyed by the caller.
 * @param data the key data to retrieve public key from.
 *
 * @return key on success or 0 otherwise.
 */
BCRYPT_KEY_HANDLE
xmlSecMSCngKeyDataGetPubkey(xmlSecKeyDataPtr data) {
    xmlSecMSCngKeyDataCtxPtr ctx;

    xmlSecAssert2(xmlSecKeyDataIsValid(data), 0);
    xmlSecAssert2(xmlSecKeyDataCheckSize(data, xmlSecMSCngKeyDataSize), 0);

    ctx = xmlSecMSCngKeyDataGetCtx(data);
    xmlSecAssert2(ctx != NULL, 0);

    return(ctx->pubkey);
}

/**
 * @brief Gets the native MSCng private key from the key data.
 * @param data the key data to retrieve the private key from.
 *
 * @return the private key on success or 0 otherwise. The returned key is
 * owned by the key data; the caller must not destroy it. Note that DH, X25519
 * and ML-KEM private keys are stored as a BCRYPT_KEY_HANDLE (not an
 * NCRYPT_KEY_HANDLE) and are not accessible via this function; it returns 0
 * for such keys.
 */
NCRYPT_KEY_HANDLE
xmlSecMSCngKeyDataGetPrivkey(xmlSecKeyDataPtr data) {
    xmlSecMSCngKeyDataCtxPtr ctx;

    xmlSecAssert2(xmlSecKeyDataIsValid(data), 0);
    xmlSecAssert2(xmlSecKeyDataCheckSize(data, xmlSecMSCngKeyDataSize), 0);

    ctx = xmlSecMSCngKeyDataGetCtx(data);
    xmlSecAssert2(ctx != NULL, 0);

    return(ctx->privkey);
}

/**
 * @brief Imports the private key material of a BCrypt key pair as a new NCRYPT key.
 * @param hKey the BCrypt key pair handle that contains the private key material.
 * @param hNcryptKey receives the new NCRYPT key handle; the caller must free it
 * with NCryptFreeObject() when it is no longer needed.
 *
 * @return 0 on success or a negative value otherwise.
 */
static int
xmlSecMSCngKeyDataImportNcryptPrivkey(BCRYPT_KEY_HANDLE hKey, NCRYPT_KEY_HANDLE* hNcryptKey) {
    NCRYPT_PROV_HANDLE hProv = 0;
    PUCHAR pbBlob = NULL;
    DWORD cbBlob = 0;
    DWORD cbBlobAlloc = 0;
    NTSTATUS status;
    int res = -1;

    xmlSecAssert2(hKey != NULL, -1);
    xmlSecAssert2(hNcryptKey != NULL, -1);
    *hNcryptKey = 0;

    /* export the private key blob; the first call queries the size */
    status = BCryptExportKey(hKey, NULL, BCRYPT_PRIVATE_KEY_BLOB, NULL, 0, &cbBlob, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptExportKey(size)", NULL, status);
        goto done;
    }

    pbBlob = (PUCHAR)xmlMalloc(cbBlob);
    if(pbBlob == NULL) {
        xmlSecMallocError(cbBlob, NULL);
        goto done;
    }
    cbBlobAlloc = cbBlob;

    status = BCryptExportKey(hKey, NULL, BCRYPT_PRIVATE_KEY_BLOB, pbBlob, cbBlob, &cbBlob, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptExportKey", NULL, status);
        goto done;
    }

    status = NCryptOpenStorageProvider(&hProv, MS_KEY_STORAGE_PROVIDER, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("NCryptOpenStorageProvider", NULL, status);
        goto done;
    }

    status = NCryptImportKey(hProv, 0, BCRYPT_PRIVATE_KEY_BLOB, NULL, hNcryptKey, pbBlob, cbBlob, 0);
    if((status != STATUS_SUCCESS) || (*hNcryptKey == 0)) {
        xmlSecMSCngNtError("NCryptImportKey", NULL, status);
        /* NCryptImportKey does not document that the out handle is left
         * untouched on failure; free and clear it defensively so that the
         * caller cannot use a partially imported key */
        if(*hNcryptKey != 0) {
            NCryptFreeObject(*hNcryptKey);
            *hNcryptKey = 0;
        }
        goto done;
    }

    /* success */
    res = 0;

done:
    if(pbBlob != NULL) {
        xmlSecMemCleanse(pbBlob, cbBlobAlloc);
        xmlFree(pbBlob);
    }
    if(hProv != 0) {
        NCryptFreeObject(hProv);
    }

    return(res);
}

static int
xmlSecMSCngCertKeyDataInitialize(xmlSecKeyDataPtr data) {
    xmlSecMSCngKeyDataCtxPtr ctx;
    int ret;

    xmlSecAssert2(xmlSecKeyDataIsValid(data), -1);
    xmlSecAssert2(xmlSecKeyDataCheckSize(data, xmlSecMSCngKeyDataSize), -1);

    ctx = xmlSecMSCngKeyDataGetCtx(data);
    xmlSecAssert2(ctx != NULL, -1);

    memset(ctx, 0, sizeof(xmlSecMSCngKeyDataCtx));

    ret = xmlSecBufferInitialize(&(ctx->dhQ), 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(dhQ)", NULL);
        return(-1);
    }

    return(0);
}

static void
xmlSecMSCngCertKeyDataFinalize(xmlSecKeyDataPtr data) {
    xmlSecMSCngKeyDataCtxPtr ctx;
    NTSTATUS status;

    xmlSecAssert(xmlSecKeyDataIsValid(data));
    xmlSecAssert(xmlSecKeyDataCheckSize(data, xmlSecMSCngKeyDataSize));

    ctx = xmlSecMSCngKeyDataGetCtx(data);
    xmlSecAssert(ctx != NULL);

    if((ctx->privkey != 0) && (ctx->privkeyNeedsFree == TRUE)) {
        status = NCryptFreeObject(ctx->privkey);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("NCryptFreeObject", NULL, status);
            /* ignore error */
        }
    }

    if(ctx->pubkey != 0) {
        status = BCryptDestroyKey(ctx->pubkey);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptDestroyKey", NULL, status);
            /* ignore error */
        }
    }

    if(ctx->bcryptPrivkey != 0) {
        status = BCryptDestroyKey(ctx->bcryptPrivkey);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptDestroyKey(bcryptPrivkey)", NULL, status);
            /* ignore error */
        }
    }

    xmlSecBufferFinalize(&(ctx->dhQ));

    if(ctx->cert != NULL) {
        CertFreeCertificateContext(ctx->cert);
    }

    memset(ctx, 0, sizeof(xmlSecMSCngKeyDataCtx));
}

static int
xmlSecMSCngCertKeyDataDuplicate(xmlSecKeyDataPtr dst, xmlSecKeyDataPtr src) {
    xmlSecMSCngKeyDataCtxPtr dstCtx;
    xmlSecMSCngKeyDataCtxPtr srcCtx;
    NTSTATUS status;
    DWORD cbBlob = 0;
    PUCHAR pbBlob;
    BCRYPT_ALG_HANDLE hAlg = NULL;
    LPCWSTR pszAlgId;
    LPCWSTR pszCurveName = NULL;  /* non-NULL iff a curve property must be set before import */
    LPCWSTR pszBlobType = BCRYPT_PUBLIC_KEY_BLOB;  /* import blob format; ML-DSA public keys need their own format */
    int ret;

    xmlSecAssert2(xmlSecKeyDataIsValid(dst), -1);
    xmlSecAssert2(xmlSecKeyDataCheckSize(dst, xmlSecMSCngKeyDataSize), -1);
    xmlSecAssert2(xmlSecKeyDataIsValid(src), -1);
    xmlSecAssert2(xmlSecKeyDataCheckSize(src, xmlSecMSCngKeyDataSize), -1);

    dstCtx = xmlSecMSCngKeyDataGetCtx(dst);
    xmlSecAssert2(dstCtx != NULL, -1);
    xmlSecAssert2(dstCtx->cert == NULL, -1);
    xmlSecAssert2(dstCtx->privkey == 0, -1);
    xmlSecAssert2(dstCtx->pubkey == NULL, -1);
    xmlSecAssert2(dstCtx->bcryptPrivkey == NULL, -1);
    xmlSecAssert2(xmlSecBufferGetSize(&(dstCtx->dhQ)) == 0, -1);

    srcCtx = xmlSecMSCngKeyDataGetCtx(src);
    xmlSecAssert2(srcCtx != NULL, -1);

    if(srcCtx->cert != NULL) {
        dstCtx->cert = CertDuplicateCertificateContext(srcCtx->cert);
        if(dstCtx->cert == NULL) {
            xmlSecMSCngLastError("CertDuplicateCertificateContext", NULL);
            return(-1);
        }
    }

    if(srcCtx->privkey != 0) {
        if(srcCtx->cert != NULL) {
            NCRYPT_KEY_HANDLE hPrivKey = 0;
            BOOL needsFree = TRUE;

            ret = xmlSecMSCngKeyDataCertGetPrivkey(dstCtx->cert, &hPrivKey, &needsFree);
            if(ret < 0) {
                xmlSecInternalError("xmlSecMSCngKeyDataCertGetPrivkey", NULL);
                return(-1);
            }

            dstCtx->privkey = hPrivKey;
            dstCtx->privkeyNeedsFree = needsFree;
        } else {
            /* a key without a certificate can only have a private key if it was
             * generated, in which case the BCrypt key pair (srcCtx->pubkey)
             * contains the private key material; re-import it as a new NCRYPT key */
            xmlSecAssert2(srcCtx->pubkey != NULL, -1);
            ret = xmlSecMSCngKeyDataImportNcryptPrivkey(srcCtx->pubkey, &dstCtx->privkey);
            if(ret < 0) {
                xmlSecInternalError("xmlSecMSCngKeyDataImportNcryptPrivkey", NULL);
                return(-1);
            }
            dstCtx->privkeyNeedsFree = TRUE;
        }
    }

    if(dstCtx->cert != NULL) {
        /* re-derive the public key from the certificate SPKI (the certificate is the source of truth) */
        ret = xmlSecMSCngKeyDataCertGetPubkey(&(dstCtx->cert->pCertInfo->SubjectPublicKeyInfo), &dstCtx->pubkey);
        if(ret < 0) {
            xmlSecInternalError("xmlSecMSCngKeyDataCertGetPubkey", NULL);
            return(-1);
        }
    } else if(srcCtx->pubkey != NULL) {
#ifndef XMLSEC_NO_MLKEM
        /* ML-KEM keys do not support the generic BCRYPT_PUBLIC_KEY_BLOB export
         * format; duplicate via the ML-KEM-specific blob instead */
        if(xmlSecKeyDataCheckId(src, xmlSecMSCngKeyDataMLKEMId)) {
            ret = xmlSecMSCngKeyDataDuplicateMlKemPubKey(srcCtx->pubkey, &dstCtx->pubkey);
            if(ret < 0) {
                xmlSecInternalError("xmlSecMSCngKeyDataDuplicateMlKemPubKey", NULL);
                return(-1);
            }
        } else
#endif /* XMLSEC_NO_MLKEM */
        {
        /* re-import the public key under a fresh algorithm provider; the algorithm
         * is determined from the exported blob magic */
        status = BCryptExportKey(srcCtx->pubkey,
            NULL,
            BCRYPT_PUBLIC_KEY_BLOB,
            NULL,
            0,
            &cbBlob,
            0);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptExportKey", NULL, status);
            return(-1);
        }

        pbBlob = (PUCHAR)xmlMalloc(cbBlob);
        if(pbBlob == NULL) {
            xmlSecMallocError(cbBlob, NULL);
            return(-1);
        }

        status = BCryptExportKey(srcCtx->pubkey,
            NULL,
            BCRYPT_PUBLIC_KEY_BLOB,
            pbBlob,
            cbBlob,
            &cbBlob,
            0);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptExportKey", NULL, status);
            xmlFree(pbBlob);
            return(-1);
        }

        switch(((BCRYPT_KEY_BLOB*)pbBlob)->Magic) {
#ifndef XMLSEC_NO_DSA
            case BCRYPT_DSA_PUBLIC_MAGIC:
#if XMLSEC_MSCNG_HAVE_DSA_V2
            case BCRYPT_DSA_PUBLIC_MAGIC_V2:
#endif /* XMLSEC_MSCNG_HAVE_DSA_V2 */
                pszAlgId = BCRYPT_DSA_ALGORITHM;
                break;
#endif /* XMLSEC_NO_DSA */

#ifndef XMLSEC_NO_RSA
            case BCRYPT_RSAPUBLIC_MAGIC:
                pszAlgId = BCRYPT_RSA_ALGORITHM;
                break;
#endif /* XMLSEC_NO_RSA */

#ifndef XMLSEC_NO_EC
            case BCRYPT_ECDH_PUBLIC_P256_MAGIC:
            case BCRYPT_ECDSA_PUBLIC_P256_MAGIC:
                pszAlgId = BCRYPT_ECDSA_P256_ALGORITHM;
                break;
            case BCRYPT_ECDH_PUBLIC_P384_MAGIC:
            case BCRYPT_ECDSA_PUBLIC_P384_MAGIC:
                pszAlgId = BCRYPT_ECDSA_P384_ALGORITHM;
                break;
            case BCRYPT_ECDH_PUBLIC_P521_MAGIC:
            case BCRYPT_ECDSA_PUBLIC_P521_MAGIC:
                pszAlgId = BCRYPT_ECDSA_P521_ALGORITHM;
                break;
#endif /* XMLSEC_NO_EC */

#ifndef XMLSEC_NO_DH
            case BCRYPT_DH_PUBLIC_MAGIC:
                pszAlgId = BCRYPT_DH_ALGORITHM;
                break;
#endif /* XMLSEC_NO_DH */

#ifndef XMLSEC_NO_XDH
            case BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC:
                pszAlgId = BCRYPT_ECDH_ALGORITHM;
                pszCurveName = BCRYPT_ECC_CURVE_25519;
                break;
#endif /* XMLSEC_NO_XDH */

#ifndef XMLSEC_NO_MLDSA
            case BCRYPT_PQDSA_PUBLIC_MAGIC:
                /* ML-DSA public keys are exported in the generic format but must be
                 * imported with the PQDSA-specific blob format */
                pszAlgId = BCRYPT_MLDSA_ALGORITHM;
                pszBlobType = BCRYPT_PQDSA_PUBLIC_BLOB;
                break;
#endif /* XMLSEC_NO_MLDSA */

            default:
                xmlSecNotImplementedError2("Unexpected key magic value: %llu", (unsigned long long)(((BCRYPT_KEY_BLOB*)pbBlob)->Magic));
                xmlFree(pbBlob);
                return(-1);
        }

        status = BCryptOpenAlgorithmProvider(
            &hAlg,
            pszAlgId,
            NULL,
            0);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptOpenAlgorithmProvider", NULL, status);
            xmlFree(pbBlob);
            return(-1);
        }

        /* For generic-curve algorithms (e.g. X25519), set the curve name property */
        if(pszCurveName != NULL) {
            status = BCryptSetProperty(hAlg, BCRYPT_ECC_CURVE_NAME,
                (PUCHAR)pszCurveName, (ULONG)((wcslen(pszCurveName) + 1) * sizeof(WCHAR)), 0);
            if(status != STATUS_SUCCESS) {
                xmlSecMSCngNtError("BCryptSetProperty(BCRYPT_ECC_CURVE_NAME)", NULL, status);
                xmlFree(pbBlob);
                BCryptCloseAlgorithmProvider(hAlg, 0);
                return(-1);
            }
        }

        status = BCryptImportKeyPair(
            hAlg,
            NULL,
            pszBlobType,
            &dstCtx->pubkey,
            pbBlob,
            cbBlob,
            0);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptImportKeyPair", NULL, status);
            xmlFree(pbBlob);
            BCryptCloseAlgorithmProvider(hAlg, 0);
            return(-1);
        }

        xmlFree(pbBlob);
        BCryptCloseAlgorithmProvider(hAlg, 0);
        }
    }

    if(srcCtx->bcryptPrivkey != NULL) {
#ifndef XMLSEC_NO_DH
        if(xmlSecKeyDataCheckId(src, xmlSecMSCngKeyDataDhId)) {
            ret = xmlSecMSCngKeyDataDuplicateBCryptDhPrivKey(srcCtx->bcryptPrivkey, &dstCtx->bcryptPrivkey);
            if(ret < 0) {
                xmlSecInternalError("xmlSecMSCngKeyDataDuplicateBCryptDhPrivKey", NULL);
                return(-1);
            }
        } else
#endif /* XMLSEC_NO_DH */
#ifndef XMLSEC_NO_XDH
        if(xmlSecKeyDataCheckId(src, xmlSecMSCngKeyDataXdhId)) {
            ret = xmlSecMSCngKeyDataDuplicateBCryptXdhPrivKey(srcCtx->bcryptPrivkey, &dstCtx->bcryptPrivkey);
            if(ret < 0) {
                xmlSecInternalError("xmlSecMSCngKeyDataDuplicateBCryptXdhPrivKey", NULL);
                return(-1);
            }
        } else
#endif /* XMLSEC_NO_XDH */
#ifndef XMLSEC_NO_MLKEM
        if(xmlSecKeyDataCheckId(src, xmlSecMSCngKeyDataMLKEMId)) {
            ret = xmlSecMSCngKeyDataDuplicateMlKemPrivKey(srcCtx->bcryptPrivkey, &dstCtx->bcryptPrivkey);
            if(ret < 0) {
                xmlSecInternalError("xmlSecMSCngKeyDataDuplicateMlKemPrivKey", NULL);
                return(-1);
            }
        } else
#endif /* XMLSEC_NO_MLKEM */
        {
            xmlSecNotImplementedError("BCrypt private key duplication for unknown key type");
            return(-1);
        }
    }

    if(xmlSecBufferGetSize(&(srcCtx->dhQ)) > 0) {
        ret = xmlSecBufferSetData(&(dstCtx->dhQ),
            xmlSecBufferGetData(&(srcCtx->dhQ)),
            xmlSecBufferGetSize(&(srcCtx->dhQ)));
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferSetData(dhQ)", NULL);
            return(-1);
        }
    }

    return(0);
}


static xmlSecKeyDataType
xmlSecMSCngCertKeyDataGetType(xmlSecKeyDataPtr data) {
    xmlSecMSCngKeyDataCtxPtr ctx;

    xmlSecAssert2(xmlSecKeyDataIsValid(data), xmlSecKeyDataTypeUnknown);
    xmlSecAssert2(xmlSecKeyDataCheckSize(data, xmlSecMSCngKeyDataSize), xmlSecKeyDataTypeUnknown);

    ctx = xmlSecMSCngKeyDataGetCtx(data);
    xmlSecAssert2(ctx != NULL, xmlSecKeyDataTypeUnknown);

    if(ctx->privkey != 0) {
        return(xmlSecKeyDataTypePrivate | xmlSecKeyDataTypePublic);
    }

    if(ctx->bcryptPrivkey != 0) {
        return(xmlSecKeyDataTypePrivate | xmlSecKeyDataTypePublic);
    }

    return(xmlSecKeyDataTypePublic);
}

/**
 * @brief Gets the key strength (in bits) of a CNG public key handle.
 * @param hKey the CNG public key handle.
 * @return the key strength in bits, or 0 on failure.
 */
static xmlSecSize
xmlSecMSCngGetPubkeyStrengthInBits(BCRYPT_KEY_HANDLE hKey) {
    NTSTATUS status;
    DWORD length = 0;
    DWORD lenlen = sizeof(length);
    xmlSecSize res;

    /* Returns the number of bits in the key
     * https://learn.microsoft.com/en-us/windows/win32/seccng/cng-property-identifiers */
    status = BCryptGetProperty(hKey,
        BCRYPT_KEY_STRENGTH,
        (PUCHAR)&length,
        lenlen,
        &lenlen,
        0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptGetProperty", NULL, status);
        return(0);
    }
    xmlSecAssert2(lenlen == sizeof(length), 0);

    XMLSEC_SAFE_CAST_ULONG_TO_SIZE(length, res, return(0), NULL);
    return(res);
}

xmlSecSize
xmlSecMSCngCertKeyDataGetSizeInBits(xmlSecKeyDataPtr data) {
    xmlSecMSCngKeyDataCtxPtr ctx;
    DWORD length = 0;
    xmlSecSize res;

    xmlSecAssert2(xmlSecKeyDataIsValid(data), 0);
    xmlSecAssert2(xmlSecKeyDataCheckSize(data, xmlSecMSCngKeyDataSize), 0);

    ctx = xmlSecMSCngKeyDataGetCtx(data);
    xmlSecAssert2(ctx != NULL, 0);

    if(ctx->cert != NULL) {
        xmlSecAssert2(ctx->cert->pCertInfo != NULL, 0);
        /* Returns the length of the public/private keys in bits
         * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certgetpublickeylength */
        length = CertGetPublicKeyLength(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            &ctx->cert->pCertInfo->SubjectPublicKeyInfo);
        if(length != 0) {
            XMLSEC_SAFE_CAST_ULONG_TO_SIZE(length, res, return(0), NULL);
            return(res);
        }
        /* CertGetPublicKeyLength only understands RSA and some legacy EC/DSA
         * encodings; it fails for X25519, DH (X9.42) and DSA > 1024.
         * Fall back to the CNG key strength when the public key handle is available. */
        if(ctx->pubkey != 0) {
            return(xmlSecMSCngGetPubkeyStrengthInBits(ctx->pubkey));
        }
        xmlSecMSCngLastError("CertGetPublicKeyLength", NULL);
        return(0);
    }

    if(ctx->pubkey != 0) {
        return(xmlSecMSCngGetPubkeyStrengthInBits(ctx->pubkey));
    }

    if(ctx->privkey != 0) {
        xmlSecNotImplementedError("MSCNG doesn't support getting key length from private key");
        return(0);
    }

    return(0);
}

#define XMLSEC_MSCNG_CERTKEY_KLASS_EX2(klassVarName, keyDataName, keyDataHref, usage, dataNodeName, dataNodeNs, generate, xmlRead, xmlWrite) \
static xmlSecKeyDataKlass klassVarName  = {                                                              \
    sizeof(xmlSecKeyDataKlass),                 /* xmlSecSize klassSize */                               \
    xmlSecMSCngKeyDataSize,                     /* xmlSecSize objSize */                                 \
                                                                                                         \
    /* data */                                                                                           \
    keyDataName,                                /* const xmlChar* name; */                               \
    usage,                                      /* xmlSecKeyDataUsage usage; */                          \
    keyDataHref,                                /* const xmlChar* href; */                               \
    dataNodeName,                               /* const xmlChar* dataNodeName; */                       \
    dataNodeNs,                                 /* const xmlChar* dataNodeNs; */                         \
                                                                                                         \
    /* constructors/destructor */                                                                        \
    xmlSecMSCngCertKeyDataInitialize,           /* xmlSecKeyDataInitMethod initialize; */                \
    xmlSecMSCngCertKeyDataDuplicate,            /* xmlSecKeyDataDuplicateMethod duplicate; */            \
    xmlSecMSCngCertKeyDataFinalize,             /* xmlSecKeyDataFinalizeMethod finalize; */              \
    generate,                                   /* xmlSecKeyDataGenerateMethod generate; */              \
                                                                                                         \
    /* get info */                                                                                       \
    xmlSecMSCngCertKeyDataGetType,              /* xmlSecKeyDataGetTypeMethod getType; */                \
    xmlSecMSCngCertKeyDataGetSizeInBits,        /* xmlSecKeyDataGetSizeMethod getSize; */                \
    NULL,                                       /* DEPRECATED xmlSecKeyDataGetIdentifier getIdentifier; */ \
                                                                                                         \
    /* read/write */                                                                                     \
    xmlRead,                                    /* xmlSecKeyDataXmlReadMethod xmlRead; */                \
    xmlWrite,                                   /* xmlSecKeyDataXmlWriteMethod xmlWrite; */              \
    NULL,                                       /* xmlSecKeyDataBinReadMethod binRead; */                \
    NULL,                                       /* xmlSecKeyDataBinWriteMethod binWrite; */              \
                                                                                                         \
    /* debug */                                                                                          \
    xmlSecKeyDataDebugDumpImpl,                 /* xmlSecKeyDataDebugDumpMethod debugDump; */            \
    xmlSecKeyDataDebugXmlDumpImpl,              /* xmlSecKeyDataDebugDumpMethod debugXmlDump; */         \
                                                                                                         \
    /* reserved for the future */                                                                        \
    NULL,                                       /* void* reserved0; */                                   \
    NULL,                                       /* void* reserved1; */                                   \
};


#define XMLSEC_MSCNG_CERTKEY_KLASS_EX(klassName, xmlName, usage, dataNodeName, dataNodeNs, generate, xmlRead, xmlWrite) \
    XMLSEC_MSCNG_CERTKEY_KLASS_EX2(                     \
        xmlSecMSCngKeyData ## klassName ## Klass,       \
        xmlSecName ## xmlName ## KeyValue,              \
        xmlSecHref ## xmlName ## KeyValue,              \
        usage,                                          \
        dataNodeName,                                   \
        dataNodeNs,                                     \
        generate,                                       \
        xmlRead,                                        \
        xmlWrite                                        \
    )

#ifndef XMLSEC_NO_DSA

static int
xmlSecMSCngKeyDataDsaWrite(xmlSecKeyDataId id, xmlSecKeyDataPtr data,
                        xmlSecKeyValueDsaPtr dsaValue,
                        int writePrivateKey XMLSEC_ATTRIBUTE_UNUSED) {
    xmlSecMSCngKeyDataCtxPtr ctx;
    int ret;

    xmlSecAssert2(id == xmlSecMSCngKeyDataDsaId, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataDsaId), -1);
    xmlSecAssert2(dsaValue != NULL, -1);
    XMLSEC_UNREFERENCED(writePrivateKey);

    ctx = xmlSecMSCngKeyDataGetCtx(data);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->pubkey, -1);

    ret = xmlSecMSCngKeyDataDsaPubkeyWrite(ctx->pubkey, dsaValue);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataDsaPubkeyWrite", xmlSecKeyDataKlassGetName(id));
        return(-1);
    }
    return(0);
}

static int
xmlSecMSCngKeyDataDsaXmlRead(xmlSecKeyDataId id, xmlSecKeyPtr key,
        xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(id == xmlSecMSCngKeyDataDsaId, -1);
    return(xmlSecKeyDataDsaXmlRead(id, key, node, keyInfoCtx,
        xmlSecMSCngKeyDataDsaRead));
}

static int
xmlSecMSCngKeyDataDsaXmlWrite(xmlSecKeyDataId id, xmlSecKeyPtr key,
          xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(id == xmlSecMSCngKeyDataDsaId, -1);
    return(xmlSecKeyDataDsaXmlWrite(id, key, node, keyInfoCtx,
        xmlSecBase64GetDefaultLineSize(), 1, /* add line breaks */
        xmlSecMSCngKeyDataDsaWrite));
}

static int
xmlSecMSCngKeyDataDsaGenerate(xmlSecKeyDataPtr data, xmlSecSize sizeBits,
        xmlSecKeyDataType type) {
    XMLSEC_UNREFERENCED(type);
    xmlSecMSCngKeyDataCtxPtr ctx;
    BCRYPT_ALG_HANDLE hAlg = 0;
    BCRYPT_KEY_HANDLE hKey = 0;
    NTSTATUS status;
    DWORD dwSizeBits;
    int ret;
    int res = -1;

    xmlSecAssert2(xmlSecKeyDataIsValid(data), -1);
    xmlSecAssert2(xmlSecKeyDataCheckSize(data, xmlSecMSCngKeyDataSize), -1);
    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataDsaId), -1);
    xmlSecAssert2(sizeBits > 0, -1);

    ctx = xmlSecMSCngKeyDataGetCtx(data);
    xmlSecAssert2(ctx != NULL, -1);

    status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_DSA_ALGORITHM, NULL, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptOpenAlgorithmProvider", xmlSecKeyDataGetName(data), status);
        goto done;
    }

    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(sizeBits, dwSizeBits, goto done, xmlSecKeyDataGetName(data));
    status = BCryptGenerateKeyPair(hAlg, &hKey, dwSizeBits, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptGenerateKeyPair", xmlSecKeyDataGetName(data),
            status);
        goto done;
    }

    /* need to finalize the key before it can be used */
    status = BCryptFinalizeKeyPair(hKey, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptFinalizeKeyPair", xmlSecKeyDataGetName(data),
            status);
        goto done;
    }

    ret = xmlSecMSCngKeyDataAdoptKey(data, hKey);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataAdoptKey",
            xmlSecKeyDataGetName(data));
        goto done;
    }
    hKey = 0;

    /* the generated key pair contains the private key material; import it
     * as a new NCRYPT key so that the key can be used for signing */
    ret = xmlSecMSCngKeyDataImportNcryptPrivkey(ctx->pubkey, &ctx->privkey);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataImportNcryptPrivkey",
            xmlSecKeyDataGetName(data));
        goto done;
    }
    ctx->privkeyNeedsFree = TRUE;

    /* success */
    res = 0;

done:
    if (hKey != 0) {
        BCryptDestroyKey(hKey);
    }

    if (hAlg != 0) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }

    return(res);
}

XMLSEC_MSCNG_CERTKEY_KLASS_EX(Dsa, DSA,
    xmlSecKeyDataUsageReadFromFile | xmlSecKeyDataUsageKeyValueNode | xmlSecKeyDataUsageRetrievalMethodNodeXml,
    xmlSecNodeDSAKeyValue, xmlSecDSigNs,
    xmlSecMSCngKeyDataDsaGenerate,
    xmlSecMSCngKeyDataDsaXmlRead,
    xmlSecMSCngKeyDataDsaXmlWrite)

/**
 * @brief The MSCng DSA CertKey data klass.
 * @return pointer to MSCng DSA key data klass.
 */
xmlSecKeyDataId
xmlSecMSCngKeyDataDsaGetKlass(void) {
    return(&xmlSecMSCngKeyDataDsaKlass);
}
#endif /* XMLSEC_NO_DSA */

#ifndef XMLSEC_NO_RSA
static xmlSecKeyDataPtr
xmlSecMSCngKeyDataRsaRead(xmlSecKeyDataId id, xmlSecKeyValueRsaPtr rsaValue) {
    xmlSecKeyDataPtr data = NULL;
    xmlSecKeyDataPtr res = NULL;
    xmlSecBuffer blob;
    int blobInitialized = 0;
    xmlSecSize blobBufferSize, offset;
    xmlSecSize mSize, peSize;
    xmlSecByte* blobData;
    DWORD dwSize;
    BCRYPT_RSAKEY_BLOB* rsakey;
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = 0;
    NTSTATUS status;
    int ret;

    xmlSecAssert2(id == xmlSecMSCngKeyDataRsaId, NULL);
    xmlSecAssert2(rsaValue != NULL, NULL);

    /* don't reverse blobs as both the XML and CNG work with big-endian */
    mSize = xmlSecBufferGetSize(&(rsaValue->modulus));
    peSize = xmlSecBufferGetSize(&(rsaValue->publicExponent));
    if((xmlSecBufferGetData(&(rsaValue->modulus)) == NULL) || (mSize <= 0) ||
       (xmlSecBufferGetData(&(rsaValue->publicExponent)) == NULL) || (peSize <= 0)) {
        /* the base64 node reader succeeds on empty node content, so an empty
         * <Modulus> or <Exponent> element reaches here; report it as invalid
         * key data instead of an internal error */
        xmlSecInvalidDataError("invalid RSA key data (empty modulus or public exponent)", NULL);
        goto done;
    }

    /* BCRYPT_RSAKEY_BLOB.BitLength is a DWORD, so reject modulus values whose
     * bit count (mSize * 8) does not fit in that field. */
    if(mSize > (ULONG_MAX / 8)) {
        xmlSecInternalError2("xmlSecMSCngKeyDataRsaRead", xmlSecKeyDataKlassGetName(id),
            "size=" XMLSEC_SIZE_FMT, mSize);
        goto done;
    }

    /* the blob size arithmetic below must not wrap on 32-bit builds (size_t is
     * 32-bit there): peSize (the public exponent length) is bounded only
     * indirectly by allocation failure, so reject sizes whose sum with the
     * blob header would overflow (XMLSEC_SAFE_CAST_SIZE_TO_ULONG degenerates
     * to an unchecked cast on 32-bit builds) */
    if(peSize > (XMLSEC_SIZE_MAX - sizeof(BCRYPT_RSAKEY_BLOB))) {
        xmlSecInternalError2("xmlSecMSCngKeyDataRsaRead", xmlSecKeyDataKlassGetName(id),
            "size=" XMLSEC_SIZE_FMT, peSize);
        goto done;
    }
    /* the check below relies on the one above: sizeof(header) + peSize is
     * known to fit in size_t there, so the subtraction does not underflow */
    if(mSize > (XMLSEC_SIZE_MAX - sizeof(BCRYPT_RSAKEY_BLOB) - peSize)) {
        xmlSecInternalError2("xmlSecMSCngKeyDataRsaRead", xmlSecKeyDataKlassGetName(id),
            "size=" XMLSEC_SIZE_FMT, mSize);
        goto done;
    }

    /* turn the read data into a public key blob, as documented at
     * <https://msdn.microsoft.com/en-us/library/windows/desktop/aa375531(v=vs.85).aspx>:
     * need to write exponent and modulus after the struct */
    blobBufferSize = sizeof(BCRYPT_RSAKEY_BLOB) + mSize + peSize;

    ret = xmlSecBufferInitialize(&blob, blobBufferSize);
    if (ret < 0) {
        xmlSecInternalError2("xmlSecBufferInitialize", xmlSecKeyDataKlassGetName(id),
            "size=" XMLSEC_SIZE_FMT, blobBufferSize);
        goto done;
    }
    blobInitialized = 1;

    ret = xmlSecBufferSetSize(&blob, blobBufferSize);
    if (ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetSize", NULL,
            "size=" XMLSEC_SIZE_FMT, blobBufferSize);
        goto done;
    }
    blobData = xmlSecBufferGetData(&blob);
    if (blobData == NULL) {
        xmlSecInternalError2("xmlSecBufferGetData", xmlSecKeyDataKlassGetName(id),
            "size=" XMLSEC_SIZE_FMT, blobBufferSize);
        goto done;
    }
    /* zero out the buffer so that all padding bytes are 0 */
    memset(blobData, 0, blobBufferSize);

    rsakey = (BCRYPT_RSAKEY_BLOB*)blobData;
    rsakey->Magic = BCRYPT_RSAPUBLIC_MAGIC;

    XMLSEC_SAFE_CAST_SIZE_TO_ULONG((mSize * 8), rsakey->BitLength, goto done, xmlSecKeyDataKlassGetName(id));
    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(peSize, rsakey->cbPublicExp, goto done, xmlSecKeyDataKlassGetName(id));
    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(mSize, rsakey->cbModulus, goto done, xmlSecKeyDataKlassGetName(id));
    offset = sizeof(BCRYPT_RSAKEY_BLOB);

    /* public exponent */
    memcpy(blobData + offset, xmlSecBufferGetData(&(rsaValue->publicExponent)), peSize);
    offset += peSize;

    /* modulus */
    memcpy(blobData + offset, xmlSecBufferGetData(&(rsaValue->modulus)), mSize);
    offset += mSize;

    /* Now that we have the blob, import */
    status = BCryptOpenAlgorithmProvider(
        &hAlg,
        BCRYPT_RSA_ALGORITHM,
        NULL,
        0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptOpenAlgorithmProvider", xmlSecKeyDataKlassGetName(id), status);
        goto done;
    }

    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(blobBufferSize, dwSize, goto done, xmlSecKeyDataKlassGetName(id));
    status = BCryptImportKeyPair(
        hAlg,
        NULL,
        BCRYPT_RSAPUBLIC_BLOB,
        &hKey,
        blobData,
        dwSize,
        0);
    if (status != STATUS_SUCCESS) {
        xmlSecMSCngNtError2("BCryptImportKeyPair", xmlSecKeyDataKlassGetName(id),
            status, "dwSize=%lu", dwSize);
        goto done;
    }

    data = xmlSecKeyDataCreate(id);
    if (data == NULL) {
        xmlSecInternalError("xmlSecKeyDataCreate", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    ret = xmlSecMSCngKeyDataAdoptKey(data, hKey);
    if (ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataAdoptKey", xmlSecKeyDataGetName(data));
        goto done;
    }
    hKey = 0; /* now owned by data */

    /* success */
    res = data;
    data = NULL;

done:
    if (data != NULL) {
        xmlSecKeyDataDestroy(data);
    }
    if (hKey != 0) {
        BCryptDestroyKey(hKey);
    }
    if (hAlg != 0) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    if (blobInitialized != 0) {
        xmlSecBufferFinalize(&blob);
    }
    return(res);
}

static int
xmlSecMSCngKeyDataRsaWrite(xmlSecKeyDataId id, xmlSecKeyDataPtr data,
                           xmlSecKeyValueRsaPtr rsaValue,
                           int writePrivateKey XMLSEC_ATTRIBUTE_UNUSED) {
    xmlSecMSCngKeyDataCtxPtr ctx;
    NTSTATUS status;
    xmlSecBuffer buf;
    int bufInitialized = 0;
    xmlSecByte* bufData;
    DWORD bufLen = 0;
    BCRYPT_RSAKEY_BLOB* rsakey;
    int ret;
    int res = -1;

    xmlSecAssert2(id == xmlSecMSCngKeyDataRsaId, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataRsaId), -1);
    xmlSecAssert2(rsaValue != NULL, -1);
    XMLSEC_UNREFERENCED(writePrivateKey);

    ctx = xmlSecMSCngKeyDataGetCtx(data);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->pubkey, -1);

    /* turn ctx->pubkey into rsakey */
    status = BCryptExportKey(ctx->pubkey,
        NULL,
        BCRYPT_RSAPUBLIC_BLOB,
        NULL,
        0,
        &bufLen,
        0);
    if ((status != STATUS_SUCCESS) || (bufLen == 0)) {
        xmlSecMSCngNtError2("BCryptExportKey", xmlSecKeyDataKlassGetName(id),
            status, "bufLen=%lu", bufLen);
        goto done;
    }

    ret = xmlSecBufferInitialize(&buf, bufLen);
    if (ret < 0) {
        xmlSecInternalError2("xmlSecBufferInitialize", xmlSecKeyDataKlassGetName(id),
            "size=%lu", bufLen);
        goto done;
    }
    bufInitialized = 1;

    bufData = xmlSecBufferGetData(&buf);
    if (bufData == NULL) {
        xmlSecInternalError("xmlSecBufferGetData", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    status = BCryptExportKey(ctx->pubkey,
        NULL,
        BCRYPT_RSAPUBLIC_BLOB,
        bufData,
        bufLen,
        &bufLen,
        0);
    if ((status != STATUS_SUCCESS) || (bufLen == 0)) {
        xmlSecMSCngNtError2("BCryptExportKey", xmlSecKeyDataKlassGetName(id),
            status, "bufLen=%lu", bufLen);
        goto done;
    }

    ret = xmlSecBufferSetSize(&buf, bufLen);
    if (ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetSize", xmlSecKeyDataKlassGetName(id),
            "size=%lu", bufLen);
        goto done;
    }

    /* check BCRYPT_RSAKEY_BLOB */
    if (bufLen < sizeof(BCRYPT_RSAKEY_BLOB)) {
        xmlSecInternalError2("BCRYPT_RSAKEY_BLOB", xmlSecKeyDataKlassGetName(id),
            "dwBlobLen=%lu", bufLen);
        goto done;
    }
    rsakey = (BCRYPT_RSAKEY_BLOB*)bufData;

    /* check sizes */
    if (bufLen < (sizeof(BCRYPT_RSAKEY_BLOB) + rsakey->cbPublicExp + rsakey->cbModulus)) {
        xmlSecInternalError4("BCryptExportKey", xmlSecKeyDataKlassGetName(id),
            "dwBlobLen: %lu; cbPublicExp: %lu; cbModulus: %lu", bufLen, rsakey->cbPublicExp, rsakey->cbModulus);
        goto done;

    }
    bufData += sizeof(BCRYPT_RSAKEY_BLOB);

    /* public exponent */
    ret = xmlSecBufferSetData(&(rsaValue->publicExponent), bufData, rsakey->cbPublicExp);
    if (ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetData(publicExponent)", xmlSecKeyDataKlassGetName(id),
            "cbPublicExp=%lu", rsakey->cbPublicExp);
        goto done;
    }
    bufData += rsakey->cbPublicExp;

    /* modulus */
    ret = xmlSecBufferSetData(&(rsaValue->modulus), bufData, rsakey->cbModulus);
    if (ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetData(modulus)", xmlSecKeyDataKlassGetName(id),
            "cbModulus=%lu", rsakey->cbModulus);
        goto done;
    }
    bufData += rsakey->cbModulus;

    /* next is PrivateExponent node: not supported in MSCng */

    /* don't reverse blobs as both the XML and CNG work with big-endian */
    /* success */
    res = 0;

done:
    if (bufInitialized != 0) {
        xmlSecBufferFinalize(&buf);
    }
    return(res);
}

static int
xmlSecMSCngKeyDataRsaXmlRead(xmlSecKeyDataId id, xmlSecKeyPtr key,
        xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(id == xmlSecMSCngKeyDataRsaId, -1);
    return(xmlSecKeyDataRsaXmlRead(id, key, node, keyInfoCtx,
        xmlSecMSCngKeyDataRsaRead));
}

static int
xmlSecMSCngKeyDataRsaXmlWrite(xmlSecKeyDataId id, xmlSecKeyPtr key,
          xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(id == xmlSecMSCngKeyDataRsaId, -1);
    return(xmlSecKeyDataRsaXmlWrite(id, key, node, keyInfoCtx,
        xmlSecBase64GetDefaultLineSize(), 1, /* add line breaks */
        xmlSecMSCngKeyDataRsaWrite));
}

static int
xmlSecMSCngKeyDataRsaGenerate(xmlSecKeyDataPtr data, xmlSecSize sizeBits,
        xmlSecKeyDataType type) {
    XMLSEC_UNREFERENCED(type);
    xmlSecMSCngKeyDataCtxPtr ctx;
    BCRYPT_ALG_HANDLE hAlg = 0;
    BCRYPT_KEY_HANDLE hKey = 0;
    DWORD dwSizeBits;
    NTSTATUS status;
    int ret;
    int res = -1;

    xmlSecAssert2(xmlSecKeyDataIsValid(data), -1);
    xmlSecAssert2(xmlSecKeyDataCheckSize(data, xmlSecMSCngKeyDataSize), -1);
    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataRsaId), -1);
    xmlSecAssert2(sizeBits > 0, -1);

    ctx = xmlSecMSCngKeyDataGetCtx(data);
    xmlSecAssert2(ctx != NULL, -1);

    status = BCryptOpenAlgorithmProvider(
        &hAlg,
        BCRYPT_RSA_ALGORITHM,
        NULL,
        0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptOpenAlgorithmProvider", xmlSecKeyDataGetName(data), status);
        goto done;
    }

    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(sizeBits, dwSizeBits, goto done, xmlSecKeyDataGetName(data));
    status = BCryptGenerateKeyPair(hAlg, &hKey, dwSizeBits, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptGenerateKeyPair", xmlSecKeyDataGetName(data), status);
        goto done;
    }

    /* need to finalize the key before it can be used */
    status = BCryptFinalizeKeyPair(hKey, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptFinalizeKeyPair", xmlSecKeyDataGetName(data), status);
        goto done;
    }

    ret = xmlSecMSCngKeyDataAdoptKey(data, hKey);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataAdoptKey", xmlSecKeyDataGetName(data));
        goto done;
    }
    /* hKey is owned by data now */
    hKey = 0;

    /* the generated key pair contains the private key material; import it
     * as a new NCRYPT key so that the key can be used for signing */
    ret = xmlSecMSCngKeyDataImportNcryptPrivkey(ctx->pubkey, &ctx->privkey);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataImportNcryptPrivkey",
            xmlSecKeyDataGetName(data));
        goto done;
    }
    ctx->privkeyNeedsFree = TRUE;

    /* success */
    res = 0;

done:
    if (hKey != 0) {
        BCryptDestroyKey(hKey);
    }
    if (hAlg != 0) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return(res);
}

XMLSEC_MSCNG_CERTKEY_KLASS_EX(Rsa, RSA,
    xmlSecKeyDataUsageReadFromFile | xmlSecKeyDataUsageKeyValueNode | xmlSecKeyDataUsageRetrievalMethodNodeXml,
    xmlSecNodeRSAKeyValue, xmlSecDSigNs,
    xmlSecMSCngKeyDataRsaGenerate,
    xmlSecMSCngKeyDataRsaXmlRead,
    xmlSecMSCngKeyDataRsaXmlWrite)

/**
 * @brief The MSCng RSA CertKey data klass.
 * @return pointer to MSCng RSA key data klass.
 */
xmlSecKeyDataId
xmlSecMSCngKeyDataRsaGetKlass(void) {
    return(&xmlSecMSCngKeyDataRsaKlass);
}
#endif /* XMLSEC_NO_RSA */

#ifndef XMLSEC_NO_EC
typedef struct _xmlSecMSCngKeyDataEccCurveNameAndMagic {
    ULONG magic;
    LPCWSTR algId;
    xmlChar oid[128];
} xmlSecMSCngKeyDataEccCurveNameAndMagic;

/* https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/ns-bcrypt-bcrypt_ecckey_blob */
static const xmlSecMSCngKeyDataEccCurveNameAndMagic g_xmlSecMSCngKeyDataEccCurveNameAndMagic[] = {
    { BCRYPT_ECDSA_PUBLIC_P256_MAGIC, BCRYPT_ECDSA_P256_ALGORITHM, "1.2.840.10045.3.1.7" }, /* prime256v1 */
    { BCRYPT_ECDSA_PUBLIC_P384_MAGIC, BCRYPT_ECDSA_P384_ALGORITHM, "1.3.132.0.34" }, /* secp384r1 */
    { BCRYPT_ECDSA_PUBLIC_P521_MAGIC, BCRYPT_ECDSA_P521_ALGORITHM, "1.3.132.0.35" }  /* secp521r1 */
};


static const xmlChar*
xmlSecMSCngKeyDataEcGetOidFromMagic(ULONG magic) {
    xmlSecSize size = sizeof(g_xmlSecMSCngKeyDataEccCurveNameAndMagic) / sizeof(g_xmlSecMSCngKeyDataEccCurveNameAndMagic[0]);

    xmlSecAssert2(magic != 0, NULL);

    for (xmlSecSize ii = 0; ii < size; ++ii) {
        if (magic == g_xmlSecMSCngKeyDataEccCurveNameAndMagic[ii].magic) {
            return(g_xmlSecMSCngKeyDataEccCurveNameAndMagic[ii].oid);
        }
    }
    return(NULL);
}

static LPCWSTR
xmlSecMSCngKeyDataEcGetTypeAndMagicFromOid(const xmlChar* oid, ULONG * magic) {
    xmlSecSize size = sizeof(g_xmlSecMSCngKeyDataEccCurveNameAndMagic) / sizeof(g_xmlSecMSCngKeyDataEccCurveNameAndMagic[0]);

    xmlSecAssert2(oid != NULL, 0);
    xmlSecAssert2(magic != NULL, 0);

    for (xmlSecSize ii = 0; ii < size; ++ii) {
        if (xmlStrcmp(oid, g_xmlSecMSCngKeyDataEccCurveNameAndMagic[ii].oid) == 0) {
            (*magic) = g_xmlSecMSCngKeyDataEccCurveNameAndMagic[ii].magic;
            return(g_xmlSecMSCngKeyDataEccCurveNameAndMagic[ii].algId);
        }
    }
    return(0);
}

static xmlSecKeyDataPtr
xmlSecMSCngKeyDataEcRead(xmlSecKeyDataId id, xmlSecKeyValueEcPtr ecValue) {
    xmlSecKeyDataPtr data = NULL;
    xmlSecKeyDataPtr res = NULL;
    xmlSecBuffer blob;
    int blobInitialized = 0;
    xmlSecByte* blobData;
    xmlSecByte* pubkeyData;
    xmlSecSize pubkeySize;
    xmlSecSize offset, blobSize;
    DWORD dwBlobSize;
    BCRYPT_ECCKEY_BLOB* eckey;
    LPCWSTR blobType;
    BCRYPT_KEY_HANDLE hKey = NULL;
    NTSTATUS status;
    BCRYPT_ALG_HANDLE hAlg = NULL;
    int ret;

    xmlSecAssert2(id == xmlSecMSCngKeyDataEcId, NULL);
    xmlSecAssert2(ecValue != NULL, NULL);
    xmlSecAssert2(ecValue->curve != NULL, NULL);

    /* first byte in ecValue->pubkey is the uncompressed point marker (0x04), we don't need it */
    pubkeyData = xmlSecBufferGetData(&(ecValue->pubkey));
    pubkeySize = xmlSecBufferGetSize(&(ecValue->pubkey));
    if((pubkeyData == NULL) || (pubkeySize <= 1)) {
        /* the base64 node reader succeeds on empty node content, so an empty
         * <PublicKey> element reaches here; report it as invalid key data
         * instead of an internal error */
        xmlSecInvalidDataError("invalid EC key data (empty public key)", NULL);
        goto done;
    }
    if(pubkeyData[0] != 0x04) {
        xmlSecInvalidIntegerDataError("EC public key point marker", (int)pubkeyData[0],
            "0x04 (uncompressed point)", xmlSecKeyDataKlassGetName(id));
        goto done;
    }
    pubkeyData += 1;
    pubkeySize -= 1;

    /* the blob size arithmetic below must not wrap on 32-bit builds (size_t is
     * 32-bit there): reject a pubkey size whose sum with the blob header would
     * overflow before allocating and copying the full size */
    if(pubkeySize > (XMLSEC_SIZE_MAX - sizeof(BCRYPT_ECCKEY_BLOB))) {
        xmlSecInternalError2("xmlSecMSCngKeyDataEcRead", xmlSecKeyDataKlassGetName(id),
            "size=" XMLSEC_SIZE_FMT, pubkeySize);
        goto done;
    }

    /* turn the read data into a public key blob, as documented at
     * https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/ns-bcrypt-bcrypt_ecckey_blob
     *
     * don't reverse blobs as both the XML and CNG work with big-endian
     *
     */
    offset = sizeof(BCRYPT_ECCKEY_BLOB);
    blobSize = offset + pubkeySize;

    ret = xmlSecBufferInitialize(&blob, blobSize);
    if (ret < 0) {
        xmlSecInternalError2("xmlSecBufferInitialize", xmlSecKeyDataKlassGetName(id),
            "size=" XMLSEC_SIZE_FMT, blobSize);
        goto done;
    }
    blobInitialized = 1;

    ret = xmlSecBufferSetSize(&blob, blobSize);
    if (ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetSize", xmlSecKeyDataKlassGetName(id),
            "size=" XMLSEC_SIZE_FMT, blobSize);
        goto done;
    }
    blobData = xmlSecBufferGetData(&blob);
    if (blobData == NULL) {
        xmlSecInternalError2("xmlSecBufferGetData", xmlSecKeyDataKlassGetName(id),
            "size=" XMLSEC_SIZE_FMT, blobSize);
        goto done;
    }
    /* zero out the buffer so that all padding bytes are 0 */
    memset(blobData, 0, blobSize);

    eckey = (BCRYPT_ECCKEY_BLOB*)blobData;
    blobType = xmlSecMSCngKeyDataEcGetTypeAndMagicFromOid(ecValue->curve, &(eckey->dwMagic));
    if ((blobType == NULL) || (eckey->dwMagic == 0)) {
        xmlSecInternalError2("xmlSecMSCngKeyDataEcGetTypeAndMagicFromOid", xmlSecKeyDataKlassGetName(id),
            "curve=%s", xmlSecErrorsSafeString(ecValue->curve));
        goto done;
    }
    if((pubkeySize % 2) != 0) {
        xmlSecInvalidSizeNotMultipleOfError("EC public key size", pubkeySize, (xmlSecSize)2, xmlSecKeyDataKlassGetName(id));
        goto done;
    }
    XMLSEC_SAFE_CAST_SIZE_TO_UINT(pubkeySize / 2, eckey->cbKey, goto done, xmlSecKeyDataKlassGetName(id));

    /* pubkey */
    memcpy(blobData + offset, pubkeyData, pubkeySize);

    /* import the key blob */
    status = BCryptOpenAlgorithmProvider(
        &hAlg,
        blobType,
        NULL,
        0);
    if (status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptOpenAlgorithmProvider", xmlSecKeyDataKlassGetName(id), status);
        goto done;
    }

    XMLSEC_SAFE_CAST_SIZE_TO_UINT(blobSize, dwBlobSize, goto done, xmlSecKeyDataKlassGetName(id));
    status = BCryptImportKeyPair(
        hAlg,
        NULL,
        BCRYPT_ECCPUBLIC_BLOB,
        &hKey,
        blobData,
        dwBlobSize,
        0);
    if (status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptImportKeyPair", xmlSecKeyDataKlassGetName(id), status);
        goto done;
    }

    data = xmlSecKeyDataCreate(id);
    if (data == NULL) {
        xmlSecInternalError("xmlSecKeyDataCreate", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    ret = xmlSecMSCngKeyDataAdoptKey(data, hKey);
    if (ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataAdoptKey", xmlSecKeyDataGetName(data));
        goto done;
    }
    hKey = 0; /* now owned by data */

    /* success */
    res = data;
    data = NULL;

done:
    if (data != NULL) {
        xmlSecKeyDataDestroy(data);
    }
    if (hAlg != 0) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    if (hKey != 0) {
        BCryptDestroyKey(hKey);
    }
    if (blobInitialized != 0) {
        xmlSecBufferFinalize(&blob);
    }
    return(res);
}

static int
xmlSecMSCngKeyDataEcWrite(xmlSecKeyDataId id, xmlSecKeyDataPtr data, xmlSecKeyValueEcPtr ecValue)
{
    xmlSecMSCngKeyDataCtxPtr ctx;
    NTSTATUS status;
    xmlSecBuffer buf;
    int bufInitialized = 0;
    xmlSecByte* bufData;
    DWORD bufLen = 0;
    BCRYPT_ECCKEY_BLOB* eckey;
    const xmlChar* curve;
    int ret;
    int res = -1;

    xmlSecAssert2(id == xmlSecMSCngKeyDataEcId, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataEcId), -1);
    xmlSecAssert2(ecValue != NULL, -1);

    ctx = xmlSecMSCngKeyDataGetCtx(data);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->pubkey, -1);

    /* turn ctx->pubkey into eckey */
    status = BCryptExportKey(ctx->pubkey,
        NULL,
        BCRYPT_ECCPUBLIC_BLOB,
        NULL,
        0,
        &bufLen,
        0);
    if ((status != STATUS_SUCCESS) || (bufLen == 0)) {
        xmlSecMSCngNtError2("BCryptExportKey", xmlSecKeyDataKlassGetName(id),
            status, "bufLen=%lu", bufLen);
        goto done;
    }

    ret = xmlSecBufferInitialize(&buf, bufLen);
    if (ret < 0) {
        xmlSecInternalError2("xmlSecBufferInitialize", xmlSecKeyDataKlassGetName(id),
            "size=%lu", bufLen);
        goto done;
    }
    bufInitialized = 1;

    bufData = xmlSecBufferGetData(&buf);
    if (bufData == NULL) {
        xmlSecInternalError("xmlSecBufferGetData", xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    status = BCryptExportKey(ctx->pubkey,
        NULL,
        BCRYPT_ECCPUBLIC_BLOB,
        bufData,
        bufLen,
        &bufLen,
        0);
    if ((status != STATUS_SUCCESS) || (bufLen == 0)) {
        xmlSecMSCngNtError2("BCryptExportKey", xmlSecKeyDataKlassGetName(id),
            status, "bufLen=%lu", bufLen);
        goto done;
    }

    /* check BCRYPT_ECCKEY_BLOB */
    if (bufLen < sizeof(BCRYPT_ECCKEY_BLOB)) {
        xmlSecInternalError2("BCRYPT_ECCKEY_BLOB", xmlSecKeyDataKlassGetName(id),
            "dwBlobLen=%lu", bufLen);
        goto done;
    }
    eckey = (BCRYPT_ECCKEY_BLOB*)bufData;
    bufData += sizeof(BCRYPT_ECCKEY_BLOB);
    bufLen  -= (DWORD)sizeof(BCRYPT_ECCKEY_BLOB);
    if (bufLen != 2 * eckey->cbKey) {
        xmlSecInternalError3("BCRYPT_ECCKEY_BLOB", xmlSecKeyDataKlassGetName(id),
            "bufLen=%lu, eckey->cbKey=%lu", bufLen, eckey->cbKey);
        goto done;
    }
    /* curve */
    curve = xmlSecMSCngKeyDataEcGetOidFromMagic(eckey->dwMagic);
    if (curve == NULL) {
        xmlSecInternalError2("xmlSecMSCngKeyDataEcGetOidFromMagic", xmlSecKeyDataKlassGetName(id),
            "magic=%lu", eckey->dwMagic);
        goto done;
    }
    ecValue->curve = xmlStrdup(curve);
    if (ecValue->curve == NULL) {
        xmlSecStrdupError(curve, xmlSecKeyDataKlassGetName(id));
        goto done;
    }

    /* public key is prefixed with magic 0x04 */
    xmlSecByte magic[] = { 0x04 };
    ret = xmlSecBufferSetData(&(ecValue->pubkey), magic, sizeof(magic));
    if (ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetData(pubkey)", xmlSecKeyDataKlassGetName(id),
            "magic size=%d", (int)sizeof(magic));
        goto done;
    }
    ret = xmlSecBufferAppend(&(ecValue->pubkey), bufData, bufLen);
    if (ret < 0) {
        xmlSecInternalError2("xmlSecBufferAppend(pubkey)", xmlSecKeyDataKlassGetName(id),
            "bufLen=%lu", bufLen);
        goto done;
    }

    /* don't reverse blobs as both the XML and CNG work with big-endian */

    /* success */
    res = 0;

done:
    if (bufInitialized != 0) {
        xmlSecBufferFinalize(&buf);
    }
    return(res);
}


static int
xmlSecMSCngKeyDataEcXmlRead(xmlSecKeyDataId id, xmlSecKeyPtr key,
    xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(id == xmlSecMSCngKeyDataEcId, -1);
    return(xmlSecKeyDataEcXmlRead(id, key, node, keyInfoCtx,
        xmlSecMSCngKeyDataEcRead));
}

static int
xmlSecMSCngKeyDataEcXmlWrite(xmlSecKeyDataId id, xmlSecKeyPtr key,
    xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(id == xmlSecMSCngKeyDataEcId, -1);
    return(xmlSecKeyDataEcXmlWrite(id, key, node, keyInfoCtx,
        xmlSecBase64GetDefaultLineSize(), 1, /* add line breaks */
        xmlSecMSCngKeyDataEcWrite));
}

XMLSEC_MSCNG_CERTKEY_KLASS_EX(Ec, EC,
    xmlSecKeyDataUsageReadFromFile | xmlSecKeyDataUsageKeyValueNode | xmlSecKeyDataUsageRetrievalMethodNodeXml,
    xmlSecNodeECKeyValue, xmlSecDSig11Ns,
    NULL,
    xmlSecMSCngKeyDataEcXmlRead,
    xmlSecMSCngKeyDataEcXmlWrite)

/**
 * @brief The MSCng EC CertKey data klass.
 * @return pointer to MSCng EC key data klass.
 */
xmlSecKeyDataId
xmlSecMSCngKeyDataEcGetKlass(void) {
    return(&xmlSecMSCngKeyDataEcKlass);
}

#endif /* XMLSEC_NO_EC */

/******************************************************************************
 *
 * DH key data
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_DH

static int
xmlSecMSCngKeyDataDhWrite(xmlSecKeyDataId id, xmlSecKeyDataPtr data,
                        xmlSecKeyValueDhPtr dhValue,
                        int writePrivateKey XMLSEC_ATTRIBUTE_UNUSED) {
    xmlSecMSCngKeyDataCtxPtr ctx;
    int ret;

    XMLSEC_UNREFERENCED(writePrivateKey);

    xmlSecAssert2(id == xmlSecMSCngKeyDataDhId, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataDhId), -1);
    xmlSecAssert2(dhValue != NULL, -1);

    ctx = xmlSecMSCngKeyDataGetCtx(data);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->pubkey, -1);

    ret = xmlSecMSCngKeyDataDhPubkeyWrite(ctx->pubkey, dhValue);
    if (ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataDhPubkeyWrite", xmlSecKeyDataKlassGetName(id));
        return(-1);
    }

    if(xmlSecBufferGetSize(&(ctx->dhQ)) > 0) {
        ret = xmlSecBufferSetData(&(dhValue->q),
            xmlSecBufferGetData(&(ctx->dhQ)),
            xmlSecBufferGetSize(&(ctx->dhQ)));
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferSetData(q)", xmlSecKeyDataKlassGetName(id));
            return(-1);
        }
    }

    /* done */
    return(0);
}


static int
xmlSecMSCngKeyDataDhXmlRead(xmlSecKeyDataId id, xmlSecKeyPtr key,
    xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(id == xmlSecMSCngKeyDataDhId, -1);
    return(xmlSecKeyDataDhXmlRead(id, key, node, keyInfoCtx,
        xmlSecMSCngKeyDataDhRead));
}

static int
xmlSecMSCngKeyDataDhXmlWrite(xmlSecKeyDataId id, xmlSecKeyPtr key,
    xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(id == xmlSecMSCngKeyDataDhId, -1);
    return(xmlSecKeyDataDhXmlWrite(id, key, node, keyInfoCtx,
        xmlSecBase64GetDefaultLineSize(), 1, /* add line breaks */
        xmlSecMSCngKeyDataDhWrite));
}

XMLSEC_MSCNG_CERTKEY_KLASS_EX(Dh, DH,
    xmlSecKeyDataUsageReadFromFile | xmlSecKeyDataUsageKeyValueNode | xmlSecKeyDataUsageRetrievalMethodNodeXml,
    xmlSecNodeDHKeyValue, xmlSecEncNs,
    NULL,
    xmlSecMSCngKeyDataDhXmlRead,
    xmlSecMSCngKeyDataDhXmlWrite)

/**
 * @brief The MSCng DH CertKey data klass.
 * @return pointer to MSCng DH key data klass.
 */
xmlSecKeyDataId
xmlSecMSCngKeyDataDhGetKlass(void) {
    return(&xmlSecMSCngKeyDataDhKlass);
}

#endif /* XMLSEC_NO_DH */

#ifndef XMLSEC_NO_DH
static int
xmlSecMSCngDhValueInitialize(xmlSecKeyValueDhPtr dhValue) {
    int ret;

    xmlSecAssert2(dhValue != NULL, -1);
    memset(dhValue, 0, sizeof(*dhValue));

    ret = xmlSecBufferInitialize(&(dhValue->p), 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(p)", NULL);
        return(-1);
    }
    ret = xmlSecBufferInitialize(&(dhValue->q), 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(q)", NULL);
        xmlSecBufferFinalize(&(dhValue->p));
        return(-1);
    }
    ret = xmlSecBufferInitialize(&(dhValue->generator), 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(generator)", NULL);
        xmlSecBufferFinalize(&(dhValue->q));
        xmlSecBufferFinalize(&(dhValue->p));
        return(-1);
    }
    ret = xmlSecBufferInitialize(&(dhValue->pub), 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(pub)", NULL);
        xmlSecBufferFinalize(&(dhValue->generator));
        xmlSecBufferFinalize(&(dhValue->q));
        xmlSecBufferFinalize(&(dhValue->p));
        return(-1);
    }
    ret = xmlSecBufferInitialize(&(dhValue->seed), 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(seed)", NULL);
        xmlSecBufferFinalize(&(dhValue->pub));
        xmlSecBufferFinalize(&(dhValue->generator));
        xmlSecBufferFinalize(&(dhValue->q));
        xmlSecBufferFinalize(&(dhValue->p));
        return(-1);
    }
    ret = xmlSecBufferInitialize(&(dhValue->pgenCounter), 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize(pgenCounter)", NULL);
        xmlSecBufferFinalize(&(dhValue->seed));
        xmlSecBufferFinalize(&(dhValue->pub));
        xmlSecBufferFinalize(&(dhValue->generator));
        xmlSecBufferFinalize(&(dhValue->q));
        xmlSecBufferFinalize(&(dhValue->p));
        return(-1);
    }

    return(0);
}

static void
xmlSecMSCngDhValueFinalize(xmlSecKeyValueDhPtr dhValue) {
    xmlSecAssert(dhValue != NULL);

    xmlSecBufferFinalize(&(dhValue->p));
    xmlSecBufferFinalize(&(dhValue->q));
    xmlSecBufferFinalize(&(dhValue->generator));
    xmlSecBufferFinalize(&(dhValue->pub));
    xmlSecBufferFinalize(&(dhValue->seed));
    xmlSecBufferFinalize(&(dhValue->pgenCounter));
    memset(dhValue, 0, sizeof(*dhValue));
}

static int
xmlSecMSCngKeyDataDhExportValue(xmlSecKeyDataPtr data, xmlSecKeyValueDhPtr dhValue) {
    xmlSecMSCngKeyDataCtxPtr ctx;
    int ret;

    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataDhId), -1);
    xmlSecAssert2(dhValue != NULL, -1);

    ctx = xmlSecMSCngKeyDataGetCtx(data);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->pubkey != NULL, -1);

    ret = xmlSecMSCngKeyDataDhPubkeyWrite(ctx->pubkey, dhValue);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataDhPubkeyWrite", NULL);
        return(-1);
    }

    if(xmlSecBufferGetSize(&(ctx->dhQ)) > 0) {
        ret = xmlSecBufferSetData(&(dhValue->q),
            xmlSecBufferGetData(&(ctx->dhQ)),
            xmlSecBufferGetSize(&(ctx->dhQ)));
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferSetData(q)", NULL);
            return(-1);
        }
    }

    return(0);
}

static int
xmlSecMSCngDhEnsureEqualParam(xmlSecBufferPtr left, xmlSecBufferPtr right, const char* name) {
    int cmp;

    xmlSecAssert2(left != NULL, -1);
    xmlSecAssert2(right != NULL, -1);

    cmp = xmlSecMSCngDhCompareBigNums(
        xmlSecBufferGetData(left), xmlSecBufferGetSize(left),
        xmlSecBufferGetData(right), xmlSecBufferGetSize(right));
    if(cmp != 0) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_DATA, NULL,
            "DH group parameter mismatch: %s", xmlSecErrorsSafeString(name));
        return(-1);
    }
    return(0);
}

/* Validate the DH public value Y against the prime P: reject Y < 2 or Y > P - 2.
 * The values are big-endian, as in the DER encoding and the CNG key blob layout.
 * Shared by the SPKI import path in this file and the PKCS8/derived-Y path in
 * certkeys_dh.c (declaration in private.h). */
int
xmlSecMSCngDhValidatePublicRangeRaw(const xmlSecByte* p, xmlSecSize pSize,
    const xmlSecByte* publicValue, xmlSecSize publicValueSize) {
    static const xmlSecByte two[] = { 0x02 };
    xmlSecBn pMinusTwo;
    int bnInitialized = 0;
    int cmp;
    int ret;

    xmlSecAssert2(p != NULL, -1);
    xmlSecAssert2(publicValue != NULL, -1);

    cmp = xmlSecMSCngDhCompareBigNums(publicValue, publicValueSize, two, sizeof(two));
    if(cmp < 0) {
        xmlSecInvalidDataError("DH public key is smaller than 2", NULL);
        return(-1);
    }

    ret = xmlSecBnInitialize(&pMinusTwo, pSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBnInitialize", NULL);
        return(-1);
    }
    bnInitialized = 1;

    ret = xmlSecBnSetData(&pMinusTwo, p, pSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBnSetData", NULL);
        goto done;
    }

    ret = xmlSecBnAdd(&pMinusTwo, -2);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBnAdd", NULL);
        goto done;
    }

    cmp = xmlSecBnCompare(&pMinusTwo, publicValue, publicValueSize);
    if(cmp < 0) {
        xmlSecInvalidDataError("DH public key is greater than p - 2", NULL);
        ret = -1;
        goto done;
    }

    ret = 0;

done:
    if(bnInitialized != 0) {
        xmlSecBnFinalize(&pMinusTwo);
    }
    return(ret);
}

static int
xmlSecMSCngDhValidatePublicRange(xmlSecBufferPtr p, xmlSecBufferPtr publicValue) {
    return xmlSecMSCngDhValidatePublicRangeRaw(
        xmlSecBufferGetData(p), xmlSecBufferGetSize(p),
        xmlSecBufferGetData(publicValue), xmlSecBufferGetSize(publicValue));
}

static int
xmlSecMSCngDhValidatePublicSubgroup(xmlSecBufferPtr p, xmlSecBufferPtr g,
    xmlSecBufferPtr q, BCRYPT_KEY_HANDLE publicKey) {
    DWORD cbKey;
    DWORD cbPrivBlob = 0;
    BCRYPT_DH_KEY_BLOB* dhPriv;
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hQPrivKey = NULL;
    BCRYPT_SECRET_HANDLE hSecret = NULL;
    PUCHAR pbPrivBlob = NULL;
    PUCHAR pbSecret = NULL;
    DWORD cbSecret = 0;
    DWORD cbSecretAlloc = 0;
    NTSTATUS status;
    int ret = -1;

    xmlSecAssert2(p != NULL, -1);
    xmlSecAssert2(g != NULL, -1);
    xmlSecAssert2(q != NULL, -1);
    xmlSecAssert2(publicKey != NULL, -1);
    xmlSecAssert2(xmlSecBufferGetSize(p) > 0, -1);
    xmlSecAssert2(xmlSecBufferGetSize(g) > 0, -1);
    xmlSecAssert2(xmlSecBufferGetSize(q) > 0, -1);

    XMLSEC_SAFE_CAST_SIZE_TO_UINT(xmlSecBufferGetSize(p), cbKey, return(-1), NULL);
    if(cbKey > XMLSEC_MSCNG_DH_MAX_P_SIZE) {
        xmlSecInvalidSizeMoreThanError("DH P size", (xmlSecSize)cbKey, (xmlSecSize)XMLSEC_MSCNG_DH_MAX_P_SIZE, NULL);
        goto done;
    }
    cbPrivBlob = (DWORD)sizeof(BCRYPT_DH_KEY_BLOB) + cbKey * 4U;

    pbPrivBlob = (PUCHAR)xmlMalloc(cbPrivBlob);
    if(pbPrivBlob == NULL) {
        xmlSecMallocError(cbPrivBlob, NULL);
        goto done;
    }
    memset(pbPrivBlob, 0, cbPrivBlob);

    /* BCRYPT_DH_PRIVATE_BLOB layout is P, G, Y, X; the self-agreement below
     * uses q as the private exponent, so the shared secret is the peer's
     * public key raised to q mod p, which is 1 only if the peer's public
     * key belongs to the subgroup */
    dhPriv = (BCRYPT_DH_KEY_BLOB*)pbPrivBlob;
    dhPriv->dwMagic = BCRYPT_DH_PRIVATE_MAGIC;
    dhPriv->cbKey = cbKey;

    ret = xmlSecMSCngDhBlobCopy(pbPrivBlob + sizeof(BCRYPT_DH_KEY_BLOB), cbKey,
        xmlSecBufferGetData(p), cbKey);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngDhBlobCopy(P)", NULL);
        goto done;
    }
    ret = xmlSecMSCngDhBlobCopy(pbPrivBlob + sizeof(BCRYPT_DH_KEY_BLOB) + cbKey, cbKey,
        xmlSecBufferGetData(g), xmlSecBufferGetSize(g));
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngDhBlobCopy(G)", NULL);
        goto done;
    }
    ret = xmlSecMSCngDhBlobCopy(pbPrivBlob + sizeof(BCRYPT_DH_KEY_BLOB) + cbKey * 2, cbKey,
        xmlSecBufferGetData(g), xmlSecBufferGetSize(g));
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngDhBlobCopy(Y-placeholder)", NULL);
        goto done;
    }
    ret = xmlSecMSCngDhBlobCopy(pbPrivBlob + sizeof(BCRYPT_DH_KEY_BLOB) + cbKey * 3, cbKey,
        xmlSecBufferGetData(q), xmlSecBufferGetSize(q));
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngDhBlobCopy(X)", NULL);
        goto done;
    }

    status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_DH_ALGORITHM, NULL, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptOpenAlgorithmProvider(DH subgroup)", NULL, status);
        goto done;
    }

    status = BCryptImportKeyPair(hAlg, NULL, BCRYPT_DH_PRIVATE_BLOB,
        &hQPrivKey, pbPrivBlob, cbPrivBlob, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptImportKeyPair(DH subgroup)", NULL, status);
        goto done;
    }

    status = BCryptSecretAgreement(hQPrivKey, publicKey, &hSecret, 0);
    if((status != STATUS_SUCCESS) || (hSecret == NULL)) {
        xmlSecMSCngNtError("BCryptSecretAgreement(DH subgroup)", NULL, status);
        goto done;
    }

    status = BCryptDeriveKey(hSecret, BCRYPT_KDF_RAW_SECRET, NULL, NULL, 0, &cbSecret, 0);
    if((status != STATUS_SUCCESS) || (cbSecret == 0)) {
        xmlSecMSCngNtError("BCryptDeriveKey(DH subgroup size)", NULL, status);
        goto done;
    }

    pbSecret = (PUCHAR)xmlMalloc(cbSecret);
    if(pbSecret == NULL) {
        xmlSecMallocError(cbSecret, NULL);
        goto done;
    }
    cbSecretAlloc = cbSecret;

    status = BCryptDeriveKey(hSecret, BCRYPT_KDF_RAW_SECRET, NULL,
        pbSecret, cbSecret, &cbSecret, 0);
    if((status != STATUS_SUCCESS) || (cbSecret == 0)) {
        xmlSecMSCngNtError("BCryptDeriveKey(DH subgroup data)", NULL, status);
        goto done;
    }

    /* BCryptDeriveKey with BCRYPT_KDF_RAW_SECRET returns the DH shared secret in
     * little-endian (LSB-first) order, so the value 1 is 0x01 followed by zero bytes */
    if(pbSecret[0] != 0x01) {
        xmlSecInvalidDataError("DH public key is not in the expected subgroup", NULL);
        goto done;
    }
    while(cbSecret > 1) {
        --cbSecret;
        if(pbSecret[cbSecret] != 0x00) {
            xmlSecInvalidDataError("DH public key is not in the expected subgroup", NULL);
            goto done;
        }
    }

    ret = 0;

done:
    if(pbSecret != NULL) {
        xmlSecMemCleanse(pbSecret, cbSecretAlloc);
        xmlFree(pbSecret);
    }
    if(hSecret != NULL) {
        BCryptDestroySecret(hSecret);
    }
    if(hQPrivKey != NULL) {
        BCryptDestroyKey(hQPrivKey);
    }
    if(hAlg != NULL) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    if(pbPrivBlob != NULL) {
        xmlSecMemCleanse(pbPrivBlob, cbPrivBlob);
        xmlFree(pbPrivBlob);
    }
    return(ret);
}

int
xmlSecMSCngKeyDataDhEnsureValidAgreement(xmlSecKeyDataPtr myData, xmlSecKeyDataPtr otherData) {
    xmlSecMSCngKeyDataCtxPtr myCtx;
    xmlSecMSCngKeyDataCtxPtr otherCtx;
    xmlSecKeyValueDh myDh;
    xmlSecKeyValueDh otherDh;
    int myDhInitialized = 0;
    int otherDhInitialized = 0;
    int ret;

    xmlSecAssert2(myData != NULL, -1);
    xmlSecAssert2(otherData != NULL, -1);
    xmlSecAssert2(xmlSecKeyDataCheckId(myData, xmlSecMSCngKeyDataDhId), -1);
    xmlSecAssert2(xmlSecKeyDataCheckId(otherData, xmlSecMSCngKeyDataDhId), -1);

    myCtx = xmlSecMSCngKeyDataGetCtx(myData);
    otherCtx = xmlSecMSCngKeyDataGetCtx(otherData);
    xmlSecAssert2(myCtx != NULL, -1);
    xmlSecAssert2(otherCtx != NULL, -1);
    xmlSecAssert2(myCtx->pubkey != NULL, -1);
    xmlSecAssert2(otherCtx->pubkey != NULL, -1);

    ret = xmlSecMSCngDhValueInitialize(&myDh);
    if(ret < 0) {
        return(-1);
    }
    myDhInitialized = 1;

    ret = xmlSecMSCngDhValueInitialize(&otherDh);
    if(ret < 0) {
        goto done;
    }
    otherDhInitialized = 1;

    ret = xmlSecMSCngKeyDataDhExportValue(myData, &myDh);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataDhExportValue(my)", NULL);
        goto done;
    }
    ret = xmlSecMSCngKeyDataDhExportValue(otherData, &otherDh);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataDhExportValue(other)", NULL);
        goto done;
    }

    if((xmlSecBufferGetSize(&(myDh.q)) == 0) || (xmlSecBufferGetSize(&(otherDh.q)) == 0)) {
        xmlSecInvalidDataError("DH subgroup order q is required for DH-ES", NULL);
        ret = -1;
        goto done;
    }

    ret = xmlSecMSCngDhEnsureEqualParam(&(myDh.p), &(otherDh.p), "p");
    if(ret < 0) {
        goto done;
    }
    ret = xmlSecMSCngDhEnsureEqualParam(&(myDh.generator), &(otherDh.generator), "g");
    if(ret < 0) {
        goto done;
    }
    ret = xmlSecMSCngDhEnsureEqualParam(&(myDh.q), &(otherDh.q), "q");
    if(ret < 0) {
        goto done;
    }

    ret = xmlSecMSCngDhValidatePublicRange(&(myDh.p), &(myDh.pub));
    if(ret < 0) {
        goto done;
    }
    ret = xmlSecMSCngDhValidatePublicRange(&(otherDh.p), &(otherDh.pub));
    if(ret < 0) {
        goto done;
    }

    ret = xmlSecMSCngDhValidatePublicSubgroup(&(myDh.p), &(myDh.generator), &(myDh.q), myCtx->pubkey);
    if(ret < 0) {
        goto done;
    }
    ret = xmlSecMSCngDhValidatePublicSubgroup(&(otherDh.p), &(otherDh.generator), &(otherDh.q), otherCtx->pubkey);
    if(ret < 0) {
        goto done;
    }

    ret = 0;

done:
    if(otherDhInitialized != 0) {
        xmlSecMSCngDhValueFinalize(&otherDh);
    }
    if(myDhInitialized != 0) {
        xmlSecMSCngDhValueFinalize(&myDh);
    }
    return(ret);
}
#endif /* XMLSEC_NO_DH */

/**
 * @brief Exports a BCrypt public key as DER SPKI blob.
 * @details Exports a BCrypt public key as a DER-encoded SubjectPublicKeyInfo blob.
 * @param data the MSCng key data.
 * @param ppDer output pointer for the DER-encoded SubjectPublicKeyInfo blob (caller must LocalFree).
 * @param pcbDer output length of the DER blob.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecMSCngCreateDerForBCryptPubkey(xmlSecKeyDataPtr data, LPVOID* ppDer, DWORD* pcbDer) {
    BCRYPT_KEY_HANDLE hPubkey;
    PUCHAR pInfo = NULL;
    DWORD cbInfo = 0;
    BOOL status;
#ifndef XMLSEC_NO_DSA
    int ret;
#endif /* XMLSEC_NO_DSA */

    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(ppDer != NULL, -1);
    xmlSecAssert2(pcbDer != NULL, -1);

    /* just in case, initialize output parameters */
    (*ppDer) = NULL;
    (*pcbDer) = 0;


    hPubkey = xmlSecMSCngKeyDataGetPubkey(data);
    if(hPubkey == 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataGetPubkey", NULL);
        return(-1);
    }


#ifndef XMLSEC_NO_XDH
    /* CryptExportPublicKeyInfoFromBCryptKeyHandle does not support the X25519 OID and
     * would emit an incorrect (generic EC) SPKI, so reject XDH keys explicitly. */
    if(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataXdhId)) {
        xmlSecNotImplementedError("MSCNG doesn't support DER export of X25519 (XDH) public keys");
        return(-1);
    }
#endif /* XMLSEC_NO_XDH */

#ifndef XMLSEC_NO_DH
    /* CryptExportPublicKeyInfoFromBCryptKeyHandle does not support X9.42 DH keys
     * (it returns ERROR_NOT_SUPPORTED), so reject DH keys explicitly. */
    if(xmlSecKeyDataCheckId(data, xmlSecMSCngKeyDataDhId)) {
        xmlSecNotImplementedError("MSCNG doesn't support DER export of DH public keys");
        return(-1);
    }
#endif /* XMLSEC_NO_DH */

#ifndef XMLSEC_NO_DSA
    ret = xmlSecMSCngIsDsaBcryptKey(hPubkey);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngIsDsaBcryptKey", NULL);
        return(-1);
    }
    if(ret == 1) {
        return(xmlSecMSCngDsaBuildSubjectPublicKeyInfoDer(hPubkey, ppDer, pcbDer));
    }

#endif /* XMLSEC_NO_DSA */

    /* Note: ML-DSA and ML-KEM public keys (on OSes with CNG post-quantum support)
     * are exported through the generic CryptExportPublicKeyInfoFromBCryptKeyHandle
     * path below. Correctness of the exported SPKI for PQ OIDs depends on the OS
     * CAPI2 layer mapping them correctly (like the X25519 case above); if a given
     * OS version is found to emit an incorrect SPKI, reject such keys explicitly
     * here, like the XDH and DH cases. */
    status = CryptExportPublicKeyInfoFromBCryptKeyHandle(
        hPubkey,
        X509_ASN_ENCODING,
        NULL,
        0,
        NULL,
        NULL,
        &cbInfo
    );
    if((status != TRUE) || (cbInfo == 0)) {
        xmlSecMSCngLastError("CryptExportPublicKeyInfoFromBCryptKeyHandle", NULL);
        goto done;
    }

    pInfo = (PUCHAR)xmlMalloc(cbInfo);
    if(pInfo == NULL) {
        xmlSecMallocError(cbInfo, NULL);
        goto done;
    }

    status = CryptExportPublicKeyInfoFromBCryptKeyHandle(
        hPubkey,
        X509_ASN_ENCODING,
        NULL,
        0,
        NULL,
        (PCERT_PUBLIC_KEY_INFO)pInfo,
        &cbInfo
    );
    if((status != TRUE) || (cbInfo == 0)) {
        xmlSecMSCngLastError("CryptExportPublicKeyInfoFromBCryptKeyHandle", NULL);
        goto done;
    }

    status = CryptEncodeObjectEx(
        X509_ASN_ENCODING,
        X509_PUBLIC_KEY_INFO,
        pInfo,
        CRYPT_ENCODE_ALLOC_FLAG,
        NULL,
        ppDer,
        pcbDer
    );
    if((status != TRUE) || (*ppDer == NULL) || (*pcbDer <= 0)) {
        xmlSecMSCngLastError("CryptEncodeObjectEx", NULL);
        goto done;
    }

    xmlFree(pInfo);
    return(0);

done:
    if(pInfo != NULL) {
        xmlFree(pInfo);
    }
    if(*ppDer != NULL) {
        LocalFree(*ppDer);
        *ppDer = NULL;
    }
    *pcbDer = 0;
    return(-1);
}


#ifndef XMLSEC_NO_DH
/**
 * @brief Imports a DH (X9.42) public key from a certificate SubjectPublicKeyInfo.
 * @param spki SubjectPublicKeyInfo of the certificate.
 * @param key receives the imported BCRYPT key handle on success.
 * @param q receives the parsed subgroup order q pointer on success (optional).
 * @param qLen receives the parsed subgroup order q length on success (optional).
 * @return 0 on success or a negative value if an error occurs.
 *
 * CryptImportPublicKeyInfoEx2 does not support the szOID_X942_DH OID, so the
 * group parameters and the public value are decoded manually and a
 * BCRYPT_DH_KEY_BLOB is constructed and imported with BCryptImportKeyPair.
 * This mirrors the DH handling in xmlSecMSCngAppKeyReadPubKeyFromDer.
 */
int
xmlSecMSCngKeyDataCertGetDhPubkey(
    PCERT_PUBLIC_KEY_INFO spki,
    BCRYPT_KEY_HANDLE* key,
    const xmlSecByte** q,
    DWORD* qLen
) {
    const xmlSecByte* pP = NULL;
    DWORD pPLen = 0;
    const xmlSecByte* pG = NULL;
    DWORD pGLen = 0;
    const xmlSecByte* pQ = NULL;
    DWORD pQLen = 0;
    const xmlSecByte* pY = NULL;
    DWORD pYLen = 0;
    DWORD cbKey;
    PUCHAR pbPubBlob = NULL;
    DWORD cbPubBlob;
    BCRYPT_DH_KEY_BLOB* dhPub;
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    NTSTATUS status;
    int ret = -1;

    xmlSecAssert2(spki != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    if((q == NULL) != (qLen == NULL)) {
        xmlSecInternalError("DH SPKI: q and qLen outputs must both be NULL or non-NULL", NULL);
        return(-1);
    }

    (*key) = NULL;
    if(q != NULL) {
        (*q) = NULL;
        (*qLen) = 0;
    }

    if((spki->Algorithm.Parameters.cbData == 0) || (spki->Algorithm.Parameters.pbData == NULL)) {
        xmlSecInternalError("DH SPKI: missing AlgorithmIdentifier.Parameters", NULL);
        return(-1);
    }
    if((spki->PublicKey.cbData == 0) || (spki->PublicKey.pbData == NULL)) {
        xmlSecInternalError("DH SPKI: missing PublicKey bits", NULL);
        return(-1);
    }

    /* The DH SubjectPublicKey BIT STRING has no unused bits; a non-zero value
     * would make the trailing padding bits part of the parsed Y value, so
     * reject such SPKIs (matching the other SPKI parsers in this backend). */
    if(spki->PublicKey.cUnusedBits != 0) {
        xmlSecInvalidDataError("DH SPKI: PublicKey BIT STRING has unused bits", NULL);
        return(-1);
    }

    ret = xmlSecMSCngDhParseDhParameters(
        spki->Algorithm.Parameters.pbData, spki->Algorithm.Parameters.cbData,
        &pP, &pPLen, &pG, &pGLen, &pQ, &pQLen);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngDhParseDhParameters", NULL);
        return(-1);
    }

    /* Parse Y from PublicKey bits (BIT STRING content = DER INTEGER Y;
     * xmlSecMSCngDerDecodeInteger parses the TLV and strips the sign byte) */
    pY = xmlSecMSCngDerDecodeInteger(spki->PublicKey.pbData,
        spki->PublicKey.pbData + spki->PublicKey.cbData, &pYLen);
    if(pY == NULL) {
        xmlSecInternalError("DH SPKI: failed to parse public key INTEGER Y", NULL);
        return(-1);
    }

    /* validate the public value at import time: 2 <= Y <= P - 2 */
    ret = xmlSecMSCngDhValidatePublicRangeRaw(pP, (xmlSecSize)pPLen, pY, (xmlSecSize)pYLen);
    if(ret < 0) {
        return(-1);
    }

    cbKey = pPLen;
    if(cbKey > XMLSEC_MSCNG_DH_MAX_P_SIZE) {
        xmlSecInvalidSizeMoreThanError("DH P size", (xmlSecSize)cbKey, (xmlSecSize)XMLSEC_MSCNG_DH_MAX_P_SIZE, NULL);
        return(-1);
    }

    cbPubBlob = sizeof(BCRYPT_DH_KEY_BLOB) + cbKey * 3;
    pbPubBlob = (PUCHAR)xmlMalloc(cbPubBlob);
    if(pbPubBlob == NULL) {
        xmlSecMallocError(cbPubBlob, NULL);
        goto done;
    }
    memset(pbPubBlob, 0, cbPubBlob);
    dhPub = (BCRYPT_DH_KEY_BLOB*)pbPubBlob;
    dhPub->dwMagic = BCRYPT_DH_PUBLIC_MAGIC;
    dhPub->cbKey = cbKey;
    ret = xmlSecMSCngDhBlobCopy(pbPubBlob + sizeof(BCRYPT_DH_KEY_BLOB),             cbKey, pP, pPLen);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngDhBlobCopy(P)", NULL);
        goto done;
    }
    ret = xmlSecMSCngDhBlobCopy(pbPubBlob + sizeof(BCRYPT_DH_KEY_BLOB) + cbKey,     cbKey, pG, pGLen);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngDhBlobCopy(G)", NULL);
        goto done;
    }
    ret = xmlSecMSCngDhBlobCopy(pbPubBlob + sizeof(BCRYPT_DH_KEY_BLOB) + cbKey * 2, cbKey, pY, pYLen);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngDhBlobCopy(Y)", NULL);
        goto done;
    }

    status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_DH_ALGORITHM, NULL, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptOpenAlgorithmProvider(DH pub)", NULL, status);
        goto done;
    }
    status = BCryptImportKeyPair(hAlg, NULL, BCRYPT_DH_PUBLIC_BLOB, &hKey, pbPubBlob, cbPubBlob, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptImportKeyPair(DH pub cert)", NULL, status);
        goto done;
    }

    (*key) = hKey;
    hKey = NULL; /* ownership transferred to the caller */
    if(q != NULL) {
        (*q) = pQ;
        (*qLen) = pQLen;
    }
    ret = 0;

done:
    if(pbPubBlob != NULL) {
        xmlFree(pbPubBlob);
    }
    if(hAlg != NULL) {
        status = BCryptCloseAlgorithmProvider(hAlg, 0);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptCloseAlgorithmProvider(hAlg)", NULL, status);
            /* ignore error */
        }
    }
    if(hKey != NULL) {
        BCryptDestroyKey(hKey);
    }
    return(ret);
}
#endif /* XMLSEC_NO_DH */


/**
 * @brief Loads a public key of any supported type (RSA, DSA, EC, DH, X25519, ML-DSA, ML-KEM) from a raw SubjectPublicKeyInfo DER blob.
 * @param derData DER-encoded SubjectPublicKeyInfo.
 * @param derDataSize length of @p derData.
 *
 * @return new key data or NULL on failure.
 */
xmlSecKeyDataPtr
xmlSecMSCngAppKeyReadPubKeyFromDer(const xmlSecByte* derData, xmlSecSize derDataSize) {
    xmlSecKeyDataPtr data = NULL;
    xmlSecKeyDataPtr res = NULL;
    CERT_PUBLIC_KEY_INFO* spki = NULL;
    DWORD dwDerDataSize = 0;
    DWORD spkiLen = 0;
    BCRYPT_KEY_HANDLE hPubKey = NULL;
    int ret;

    xmlSecAssert2(derData != NULL, NULL);
    xmlSecAssert2(derDataSize > 0, NULL);

    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(derDataSize, dwDerDataSize, return(NULL), NULL);

    /* Decode SubjectPublicKeyInfo */
    if(!CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            X509_PUBLIC_KEY_INFO, derData, dwDerDataSize,
            CRYPT_DECODE_ALLOC_FLAG | CRYPT_DECODE_NOCOPY_FLAG,
            NULL, &spki, &spkiLen)) {
        xmlSecMSCngLastError("CryptDecodeObjectEx(SPKI)", NULL);
        goto done;
    }
    if(spki == NULL || spki->Algorithm.pszObjId == NULL) {
        xmlSecInternalError("CryptDecodeObjectEx returned NULL or no OID", NULL);
        goto done;
    }

#ifndef XMLSEC_NO_DH
    /* DH public keys require custom BCrypt blob construction since
     * CryptImportPublicKeyInfoEx2 does not support X9.42 DH (szOID_X942_DH). */
    if(strcmp(spki->Algorithm.pszObjId, szOID_X942_DH) == 0) {
        const xmlSecByte* pP = NULL;
        DWORD pPLen = 0;
        const xmlSecByte* pG = NULL;
        DWORD pGLen = 0;
        const xmlSecByte* pY = NULL;
        DWORD pYLen = 0;
        DWORD cbKey;
        PUCHAR pbPubBlob = NULL;
        DWORD cbPubBlob;
        BCRYPT_DH_KEY_BLOB* dhPub;
        BCRYPT_ALG_HANDLE hAlg = NULL;
        NTSTATUS status;

        if(spki->Algorithm.Parameters.cbData == 0 || spki->Algorithm.Parameters.pbData == NULL) {
            xmlSecInternalError("DH SPKI: missing AlgorithmIdentifier.Parameters", NULL);
            goto done;
        }
        if(spki->PublicKey.cbData == 0 || spki->PublicKey.pbData == NULL) {
            xmlSecInternalError("DH SPKI: missing PublicKey bits", NULL);
            goto done;
        }

        /* The DH SubjectPublicKey BIT STRING has no unused bits; a non-zero value
         * would make the trailing padding bits part of the parsed Y value, so
         * reject such SPKIs (matching the other SPKI parsers in this backend). */
        if(spki->PublicKey.cUnusedBits != 0) {
            xmlSecInvalidDataError("DH SPKI: PublicKey BIT STRING has unused bits", NULL);
            goto done;
        }

        const xmlSecByte* pQ = NULL;
        DWORD pQLen = 0;

        ret = xmlSecMSCngDhParseDhParameters(
            spki->Algorithm.Parameters.pbData, spki->Algorithm.Parameters.cbData,
            &pP, &pPLen, &pG, &pGLen, &pQ, &pQLen);
        if(ret < 0) {
            xmlSecInternalError("xmlSecMSCngDhParseDhParameters", NULL);
            goto done;
        }

        /* Parse Y from PublicKey bits (BIT STRING content = DER INTEGER Y;
         * xmlSecMSCngDerDecodeInteger parses the TLV and strips the sign byte) */
        pY = xmlSecMSCngDerDecodeInteger(spki->PublicKey.pbData,
            spki->PublicKey.pbData + spki->PublicKey.cbData, &pYLen);
        if(pY == NULL) {
            xmlSecInternalError("DH SPKI: failed to parse public key INTEGER Y", NULL);
            goto done;
        }

        /* validate the public value at import time: 2 <= Y <= P - 2 */
        ret = xmlSecMSCngDhValidatePublicRangeRaw(pP, (xmlSecSize)pPLen, pY, (xmlSecSize)pYLen);
        if(ret < 0) {
            goto done;
        }

        cbKey = pPLen;
        if(cbKey > XMLSEC_MSCNG_DH_MAX_P_SIZE) {
            xmlSecInvalidSizeMoreThanError("DH P size", (xmlSecSize)cbKey, (xmlSecSize)XMLSEC_MSCNG_DH_MAX_P_SIZE, NULL);
            goto done;
        }
        cbPubBlob = sizeof(BCRYPT_DH_KEY_BLOB) + cbKey * 3;
        pbPubBlob = (PUCHAR)xmlMalloc(cbPubBlob);
        if(pbPubBlob == NULL) {
            xmlSecMallocError(cbPubBlob, NULL);
            goto done;
        }
        memset(pbPubBlob, 0, cbPubBlob);
        dhPub = (BCRYPT_DH_KEY_BLOB*)pbPubBlob;
        dhPub->dwMagic = BCRYPT_DH_PUBLIC_MAGIC;
        dhPub->cbKey = cbKey;
        ret = xmlSecMSCngDhBlobCopy(pbPubBlob + sizeof(BCRYPT_DH_KEY_BLOB),             cbKey, pP, pPLen);
        if(ret < 0) {
            xmlSecInternalError("xmlSecMSCngDhBlobCopy(P)", NULL);
            xmlFree(pbPubBlob);
            goto done;
        }
        ret = xmlSecMSCngDhBlobCopy(pbPubBlob + sizeof(BCRYPT_DH_KEY_BLOB) + cbKey,     cbKey, pG, pGLen);
        if(ret < 0) {
            xmlSecInternalError("xmlSecMSCngDhBlobCopy(G)", NULL);
            xmlFree(pbPubBlob);
            goto done;
        }
        ret = xmlSecMSCngDhBlobCopy(pbPubBlob + sizeof(BCRYPT_DH_KEY_BLOB) + cbKey * 2, cbKey, pY, pYLen);
        if(ret < 0) {
            xmlSecInternalError("xmlSecMSCngDhBlobCopy(Y)", NULL);
            xmlFree(pbPubBlob);
            goto done;
        }

        status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_DH_ALGORITHM, NULL, 0);
        if(status != STATUS_SUCCESS) {
            xmlFree(pbPubBlob);
            xmlSecMSCngNtError("BCryptOpenAlgorithmProvider(DH pub)", NULL, status);
            goto done;
        }
        status = BCryptImportKeyPair(hAlg, NULL, BCRYPT_DH_PUBLIC_BLOB, &hPubKey, pbPubBlob, cbPubBlob, 0);
        BCryptCloseAlgorithmProvider(hAlg, 0);
        xmlFree(pbPubBlob);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptImportKeyPair(DH pub SPKI)", NULL, status);
            goto done;
        }

        data = xmlSecKeyDataCreate(xmlSecMSCngKeyDataDhId);
        if(data == NULL) {
            xmlSecInternalError("xmlSecKeyDataCreate(DH)", NULL);
            goto done;
        }
        ret = xmlSecMSCngKeyDataAdoptKey(data, hPubKey);
        if(ret < 0) {
            xmlSecInternalError("xmlSecMSCngKeyDataAdoptKey(DH pub)", NULL);
            goto done;
        }
        hPubKey = NULL; /* owned by data */

        ret = xmlSecMSCngKeyDataSetDhQ(data, pQ, pQLen);
        if(ret < 0) {
            xmlSecInternalError("xmlSecMSCngKeyDataSetDhQ", NULL);
            goto done;
        }
        res = data;
        data = NULL;
        goto done;
    }
#endif /* XMLSEC_NO_DH */

    /* All other key types: RSA, DSA, EC, ML-DSA, ML-KEM */
    ret = xmlSecMSCngKeyDataCertGetPubkey(spki, &hPubKey);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataCertGetPubkey", NULL);
        goto done;
    }

    data = xmlSecMSCngKeyDataFromAlgorithm(spki->Algorithm.pszObjId);
    if(data == NULL) {
        xmlSecInternalError("xmlSecMSCngKeyDataFromAlgorithm", NULL);
        goto done;
    }

    ret = xmlSecMSCngKeyDataAdoptKey(data, hPubKey);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataAdoptKey", NULL);
        goto done;
    }
    hPubKey = NULL; /* owned by data */

    res = data;
    data = NULL;

done:
    if(hPubKey != NULL) {
        BCryptDestroyKey(hPubKey);
    }
    if(data != NULL) {
        xmlSecKeyDataDestroy(data);
    }
    if(spki != NULL) {
        LocalFree(spki);
    }
    return(res);
}


/**
 * @brief Loads a private key from a raw PKCS8 PrivateKeyInfo DER blob.
 * @param data DER-encoded PKCS8 PrivateKeyInfo blob.
 * @param dataSize length of @p data.
 *
 * Currently only DH, XDH (X25519), and ML-KEM private keys are supported.
 * If @p data is not a PKCS8 PrivateKeyInfo blob at all, no error is logged
 * (the caller is expected to fall back to a public key reader, which
 * reports the failure in that case).
 *
 * @return new key data or NULL on failure.
 */
xmlSecKeyDataPtr
xmlSecMSCngAppKeyReadPrivKeyFromDer(const xmlSecByte* data, xmlSecSize dataSize) {
    DWORD dwDataSize = 0;
    xmlSecKeyDataPtr res = NULL;
    CRYPT_PRIVATE_KEY_INFO* pki = NULL;
    DWORD pkiLen = 0;

    xmlSecAssert2(data != NULL, NULL);
    xmlSecAssert2(dataSize > 0, NULL);

    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(dataSize, dwDataSize, return(NULL), NULL);

    /* Decode the PKCS8 PrivateKeyInfo once so that we can dispatch on the OID.
     * If this fails the data is not a PKCS8 PrivateKeyInfo blob at all (e.g. a
     * SubjectPublicKeyInfo public key); do not log an error here, the caller
     * falls back to the public key reader which reports the failure. */
    if(!CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            PKCS_PRIVATE_KEY_INFO,
            data, dwDataSize,
            CRYPT_DECODE_ALLOC_FLAG | CRYPT_DECODE_NOCOPY_FLAG,
            NULL, &pki, &pkiLen)) {
        goto done;
    }
    if(pki == NULL || pki->Algorithm.pszObjId == NULL) {
        xmlSecInternalError("CryptDecodeObjectEx returned NULL or no OID", NULL);
        goto done;
    }

#ifndef XMLSEC_NO_DH
    if(strcmp(pki->Algorithm.pszObjId, szOID_X942_DH) == 0) {
        res = xmlSecMSCngKeyDataDhReadFromPkcs8Der(data, dwDataSize);
        if(res == NULL) {
            xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_DATA, NULL, "Failed to read DH private key from PKCS8 DER");
            goto done;
        }
    } else
#endif /* XMLSEC_NO_DH */

#ifndef XMLSEC_NO_XDH
    if(strcmp(pki->Algorithm.pszObjId, szOID_X25519) == 0) {
        res = xmlSecMSCngKeyDataXdhReadFromPkcs8Der(data, dwDataSize);
        if(res == NULL) {
            xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_DATA, NULL, "Failed to read XDH private key from PKCS8 DER");
            goto done;
        }
    } else
#endif /* XMLSEC_NO_XDH */

#ifndef XMLSEC_NO_MLKEM
    if(
        strcmp(pki->Algorithm.pszObjId, XMLSEC_MSCNG_OID_MLKEM_512) == 0 ||
        strcmp(pki->Algorithm.pszObjId, XMLSEC_MSCNG_OID_MLKEM_768) == 0 ||
        strcmp(pki->Algorithm.pszObjId, XMLSEC_MSCNG_OID_MLKEM_1024) == 0
    ) {
        res = xmlSecMSCngKeyDataMlKemReadFromPkcs8Der(data, dwDataSize);
        if(res == NULL) {
            xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_DATA, NULL, "Failed to read ML-KEM private key from PKCS8 DER");
            goto done;
        }
    } else
#endif /* XMLSEC_NO_MLKEM */

    {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_DATA, NULL, "Unsupported private key algorithm: %s", pki->Algorithm.pszObjId);
    }

done:
    if(pki != NULL) {
        SecureZeroMemory(pki, pkiLen);
        LocalFree(pki);
    }
    return(res);
}

/******************************************************************************
 * XDH (X25519) key data
 *****************************************************************************/
#ifndef XMLSEC_NO_XDH

XMLSEC_MSCNG_CERTKEY_KLASS_EX(Xdh, XDH,
    xmlSecKeyDataUsageReadFromFile | xmlSecKeyDataUsageRetrievalMethodNodeXml,
    NULL,         /* dataNodeName */
    NULL,         /* dataNodeNs */
    NULL,         /* generate (not supported) */
    NULL,         /* xmlRead */
    NULL)         /* xmlWrite */

/**
 * @brief The MSCng XDH (X25519) key data klass.
 * @return pointer to MSCng XDH key data klass.
 */
xmlSecKeyDataId
xmlSecMSCngKeyDataXdhGetKlass(void) {
    return(&xmlSecMSCngKeyDataXdhKlass);
}

#endif /* XMLSEC_NO_XDH */


/******************************************************************************
 * ML-DSA (FIPS 204) key data
 *****************************************************************************/
#ifndef XMLSEC_NO_MLDSA

XMLSEC_MSCNG_CERTKEY_KLASS_EX2(
    xmlSecMSCngKeyDataMlDsaKlass,
    xmlSecNameMLDSAKeyValue,
    NULL,         /* keyDataHref */
    xmlSecKeyDataUsageReadFromFile | xmlSecKeyDataUsageRetrievalMethodNodeXml,
    NULL,         /* dataNodeName */
    NULL,         /* dataNodeNs */
    NULL,         /* generate (not supported) */
    NULL,         /* xmlRead */
    NULL)         /* xmlWrite */

/**
 * @brief The MSCng ML-DSA (FIPS 204) key data klass.
 * @return pointer to MSCng ML-DSA key data klass.
 */
xmlSecKeyDataId
xmlSecMSCngKeyDataMLDSAGetKlass(void) {
    return(&xmlSecMSCngKeyDataMlDsaKlass);
}

#endif /* XMLSEC_NO_MLDSA */


/******************************************************************************
 * ML-KEM (FIPS 203) key data
 *****************************************************************************/
#ifndef XMLSEC_NO_MLKEM

XMLSEC_MSCNG_CERTKEY_KLASS_EX2(
    xmlSecMSCngKeyDataMlKemKlass,
    xmlSecNameMLKEMKeyValue,
    NULL,         /* keyDataHref */
    xmlSecKeyDataUsageReadFromFile | xmlSecKeyDataUsageRetrievalMethodNodeXml,
    NULL,         /* dataNodeName */
    NULL,         /* dataNodeNs */
    NULL,         /* generate (not supported) */
    NULL,         /* xmlRead */
    NULL)         /* xmlWrite */

/**
 * @brief The MSCng ML-KEM (FIPS 203) key data klass.
 * @return pointer to MSCng ML-KEM key data klass.
 */
xmlSecKeyDataId
xmlSecMSCngKeyDataMLKEMGetKlass(void) {
    return(&xmlSecMSCngKeyDataMlKemKlass);
}

#endif /* XMLSEC_NO_MLKEM */
