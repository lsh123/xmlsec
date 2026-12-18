/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2018-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_mscng_certkeys
 * @brief XDH (X25519) key support functions for Microsoft Cryptography API: Next Generation (CNG).
 */
#include "globals.h"

#include <string.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/errors.h>
#include <xmlsec/keys.h>
#include <xmlsec/private.h>
#include <xmlsec/buffer.h>

#include <xmlsec/mscng/certkeys.h>
#include <xmlsec/mscng/crypto.h>

#include "../cast_helpers.h"
#include "../keysdata_helpers.h"
#include "private.h"

#ifndef XMLSEC_NO_XDH

#define XMLSEC_MSCNG_XDH_CBKEY_SIZE 32

/**
 * @brief Reduces a 32-byte little-endian X25519 u-coordinate modulo the Curve25519 field prime.
 * @details CNG rejects public keys with a non-canonical u-coordinate (u >= p = 2^255 - 19)
 * at import time, while RFC 7748 section 5 requires implementations to accept such values
 * and process them reduced modulo the field prime. Since u < 2^256 and 2p = 2^256 - 38,
 * at most two subtractions of p are needed.
 * @param u pointer to a 32-byte little-endian u-coordinate, reduced modulo p in place.
 */
static void
xmlSecMSCngXdhReduceUModP(xmlSecByte* u) {
    static const xmlSecByte pBytes[XMLSEC_MSCNG_XDH_CBKEY_SIZE] = {
        0xED, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F
    };   /* Curve25519 field prime p = 2^255 - 19, little-endian */
    int iter;
    int i;
    int borrow;

    for(iter = 0; iter < 2; iter++) {
        /* compare u and p as little-endian values (most significant byte first) */
        for(i = XMLSEC_MSCNG_XDH_CBKEY_SIZE - 1; i >= 0; i--) {
            if(u[i] != pBytes[i]) {
                break;
            }
        }
        if((i >= 0) && (u[i] < pBytes[i])) {
            /* u < p: the value is already canonical */
            return;
        }

        /* u >= p: subtract p (little-endian subtraction with borrow) */
        borrow = 0;
        for(i = 0; i < XMLSEC_MSCNG_XDH_CBKEY_SIZE; i++) {
            int diff = (int)u[i] - (int)pBytes[i] - borrow;
            u[i] = (xmlSecByte)(diff & 0xFF);
            borrow = (diff < 0) ? 1 : 0;
        }
    }
}

/**
 * @brief Imports an X25519 public key into a BCrypt handle.
 * @details Imports a raw 32-byte Curve25519 u-coordinate as a BCrypt X25519 public key handle.
 * @param pubKeyBytes pointer to 32-byte X25519 public key (u-coordinate, little-endian).
 * @param pubKeyLen must be 32.
 * @return BCrypt key handle on success, or NULL on failure.
 */
BCRYPT_KEY_HANDLE
xmlSecMSCngKeyDataXdhImportPublicKey(const xmlSecByte* pubKeyBytes, DWORD pubKeyLen) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    BCRYPT_ECCKEY_BLOB* pBlob;
    PUCHAR pbBlob = NULL;
    DWORD cbBlob;
    NTSTATUS status;

    xmlSecAssert2(pubKeyBytes != NULL, 0);
    xmlSecAssert2(pubKeyLen == XMLSEC_MSCNG_XDH_CBKEY_SIZE, 0);

    /* Allocate BCRYPT_ECCKEY_BLOB header + u-coord (32) + v-coord (32) = 72 bytes.
     * BCrypt X25519 public blobs use the 2*cbKey layout (u, v) matching BCryptExportKey output.
     * The v-coordinate is unused for Montgomery curves and stays zero. */
    cbBlob = sizeof(BCRYPT_ECCKEY_BLOB) + (2 * XMLSEC_MSCNG_XDH_CBKEY_SIZE);   /* header + u(32) + v(32) */
    pbBlob = (PUCHAR)xmlMalloc(cbBlob);
    if(pbBlob == NULL) {
        xmlSecMallocError(cbBlob, NULL);
        goto done;
    }
    memset(pbBlob, 0, cbBlob);

    pBlob = (BCRYPT_ECCKEY_BLOB*)pbBlob;
    pBlob->dwMagic = BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC;
    pBlob->cbKey = XMLSEC_MSCNG_XDH_CBKEY_SIZE;
    /* BCRYPT_ECCPUBLIC_BLOB stores the u-coordinate in the same byte order as the
     * standard X25519 wire format (little-endian per RFC 7748/8410).  Copy as-is. */
    memcpy(pbBlob + sizeof(BCRYPT_ECCKEY_BLOB), pubKeyBytes, XMLSEC_MSCNG_XDH_CBKEY_SIZE); /* u-coord at offset 8; v stays zero */
    /* RFC 7748 section 5 requires masking the top bit when decoding X25519 u-coordinates. */
    pbBlob[sizeof(BCRYPT_ECCKEY_BLOB) + (XMLSEC_MSCNG_XDH_CBKEY_SIZE - 1)] &= 0x7F;
    /* CNG rejects a non-canonical u-coordinate (u >= p) at import time, while RFC 7748
     * section 5 requires accepting it reduced modulo the field prime; canonicalize in place */
    xmlSecMSCngXdhReduceUModP(pbBlob + sizeof(BCRYPT_ECCKEY_BLOB));

    /* Open ECDH algorithm provider and set Curve25519 */
    status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_ECDH_ALGORITHM, NULL, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptOpenAlgorithmProvider(X25519 pub)", NULL, status);
        goto done;
    }
    status = BCryptSetProperty(hAlg, BCRYPT_ECC_CURVE_NAME,
        (PUCHAR)BCRYPT_ECC_CURVE_25519, sizeof(BCRYPT_ECC_CURVE_25519), 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptSetProperty(BCRYPT_ECC_CURVE_NAME, curve25519)", NULL, status);
        goto done;
    }

    status = BCryptImportKeyPair(hAlg, NULL, BCRYPT_ECCPUBLIC_BLOB, &hKey, pbBlob, cbBlob, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptImportKeyPair(X25519 pub)", NULL, status);
        goto done;
    }

done:
    if(hAlg != NULL) {
        status = BCryptCloseAlgorithmProvider(hAlg, 0);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptCloseAlgorithmProvider", NULL, status);
            /* ignore error */
        }
    }
    if(pbBlob != NULL) {
        xmlFree(pbBlob);
    }
    return(hKey);
}

/**
 * @brief Duplicates a BCrypt X25519 private key.
 * @details Duplicates a BCrypt Curve25519 private key by export and re-import.
 * @param src source BCrypt X25519 private key handle.
 * @param dst destination pointer; receives the duplicated key handle on success.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecMSCngKeyDataDuplicateBCryptXdhPrivKey(BCRYPT_KEY_HANDLE src, BCRYPT_KEY_HANDLE* dst) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    DWORD cbPrivBlob = 0;
    DWORD cbPrivBlobAlloc = 0;
    PUCHAR pbPrivBlob = NULL;
    NTSTATUS status;
    int res = -1;

    xmlSecAssert2(src != NULL, -1);
    xmlSecAssert2(dst != NULL, -1);

    (*dst) = NULL;

    /* export X25519 private key blob */
    status = BCryptExportKey(src, NULL, BCRYPT_ECCPRIVATE_BLOB, NULL, 0, &cbPrivBlob, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptExportKey(X25519 priv, size)", NULL, status);
        goto done;
    }
    pbPrivBlob = (PUCHAR)xmlMalloc(cbPrivBlob);
    if(pbPrivBlob == NULL) {
        xmlSecMallocError(cbPrivBlob, NULL);
        goto done;
    }
    cbPrivBlobAlloc = cbPrivBlob;

    status = BCryptExportKey(src, NULL, BCRYPT_ECCPRIVATE_BLOB, pbPrivBlob, cbPrivBlobAlloc, &cbPrivBlob, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptExportKey(X25519 priv, data)", NULL, status);
        goto done;
    }

    /* Open ECDH provider with Curve25519 and re-import */
    status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_ECDH_ALGORITHM, NULL, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptOpenAlgorithmProvider(X25519 priv dup)", NULL, status);
        goto done;
    }
    status = BCryptSetProperty(hAlg, BCRYPT_ECC_CURVE_NAME, (PUCHAR)BCRYPT_ECC_CURVE_25519, sizeof(BCRYPT_ECC_CURVE_25519), 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptSetProperty(curve25519 priv dup)", NULL, status);
        goto done;
    }

    status = BCryptImportKeyPair(hAlg, NULL, BCRYPT_ECCPRIVATE_BLOB, dst, pbPrivBlob, cbPrivBlob, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptImportKeyPair(X25519 priv dup)", NULL, status);
        goto done;
    }

    /* success */
    res = 0;

done:
    if(pbPrivBlob != NULL) {
        xmlSecMemCleanse(pbPrivBlob, cbPrivBlobAlloc);
        xmlFree(pbPrivBlob);
    }
    if(hAlg != NULL) {
        status = BCryptCloseAlgorithmProvider(hAlg, 0);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptCloseAlgorithmProvider", NULL, status);
            /* ignore error */
        }
    }
    return(res);
}

/**
 * @brief Builds a BCRYPT_ECCPRIVATE_BLOB for an X25519 key and imports it with a placeholder public key.
 * @details Allocates and fills a BCRYPT_ECCPRIVATE_BLOB (header + u + v + d) from the given private
 *          scalar, using the Curve25519 base point (u=9) as a placeholder public key, then imports it
 *          with BCRYPT_NO_KEY_VALIDATION so BCrypt accepts the blob. The caller owns the returned blob
 *          and temp key handle and must free/destroy them.
 * @param hAlg open ECDH algorithm provider configured for Curve25519.
 * @param pScalar raw 32-byte X25519 private scalar (little-endian).
 * @param pbPrivBlob receives the allocated blob; caller frees with xmlSecMemCleanse + xmlFree.
 * @param cbPrivBlob receives the blob size in bytes.
 * @param hPrivKeyTemp receives the imported temp key handle; caller destroys with BCryptDestroyKey.
 * @return 0 on success, -1 on failure.
 */
static int
xmlSecMSCngXdhBuildPrivBlobAndImport(BCRYPT_ALG_HANDLE hAlg, const xmlSecByte* pScalar,
    PUCHAR* pbPrivBlob, DWORD* cbPrivBlob, BCRYPT_KEY_HANDLE* hPrivKeyTemp
) {
    PUCHAR pb = NULL;
    BCRYPT_ECCKEY_BLOB* pHdr;
    DWORD cb;
    xmlSecByte* dd;
    NTSTATUS status;
    int res = -1;

    xmlSecAssert2(hAlg != NULL, -1);
    xmlSecAssert2(pScalar != NULL, -1);
    xmlSecAssert2(pbPrivBlob != NULL, -1);
    xmlSecAssert2(cbPrivBlob != NULL, -1);
    xmlSecAssert2(hPrivKeyTemp != NULL, -1);

    /* header (8) + u-coord (32) + v-coord (32) + private scalar (32) = 104 bytes.
     * BCrypt X25519 private blobs always use the 3*cbKey layout (u, v, d) even though X25519 is a
     * Montgomery curve and v is unused (kept as zero).  The correct public key u-coordinate is
     * derived and filled in before the final re-import; BCRYPT_NO_KEY_VALIDATION lets BCrypt accept
     * any placeholder public key for the temporary first import. */
    cb = sizeof(BCRYPT_ECCKEY_BLOB) + 3 * XMLSEC_MSCNG_XDH_CBKEY_SIZE;   /* header + u(32) + v(32) + d(32) */
    pb = (PUCHAR)xmlMalloc(cb);
    if(pb == NULL) {
        xmlSecMallocError(cb, NULL);
        goto done;
    }
    xmlSecMemCleanse(pb, cb);

    /* header */
    pHdr = (BCRYPT_ECCKEY_BLOB*)pb;
    pHdr->dwMagic = BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC;
    pHdr->cbKey = XMLSEC_MSCNG_XDH_CBKEY_SIZE;

    /* u-coord: base point u=9 (LE), placeholder until the real public key is derived */
    pb[sizeof(BCRYPT_ECCKEY_BLOB)] = 0x09;
    /* v-coord (offset 40) stays zero (unused for Montgomery curve) */
    /* private scalar d */
    memcpy(pb + sizeof(BCRYPT_ECCKEY_BLOB) + 2 * XMLSEC_MSCNG_XDH_CBKEY_SIZE, pScalar, XMLSEC_MSCNG_XDH_CBKEY_SIZE);

    /* Apply RFC 7748 §5 scalar clamping to the copied scalar */
    dd = pb + sizeof(BCRYPT_ECCKEY_BLOB) + 2 * XMLSEC_MSCNG_XDH_CBKEY_SIZE;
    dd[0] &= 0xF8;
    dd[XMLSEC_MSCNG_XDH_CBKEY_SIZE - 1] &= 0x7F;
    dd[XMLSEC_MSCNG_XDH_CBKEY_SIZE - 1] |= 0x40;

    /* Import private key with a placeholder public key (base point u=9); skip public
     * key validation so BCrypt accepts the blob.
     * On Windows 10 1709+ BCRYPT_NO_KEY_VALIDATION is supported for ECDH curves. */
    status = BCryptImportKeyPair(
        hAlg,
        NULL,
        BCRYPT_ECCPRIVATE_BLOB,
        hPrivKeyTemp,
        pb,
        cb,
        BCRYPT_NO_KEY_VALIDATION
    );
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptImportKeyPair(X25519 priv, no-validate)", NULL, status);
        goto done;
    }

    /* success */
    (*pbPrivBlob) = pb;
    (*cbPrivBlob) = cb;
    pb = NULL; /* ownership transferred to caller */
    res = 0;

done:
    if(pb != NULL) {
        xmlSecMemCleanse(pb, cb);
        xmlFree(pb);
    }
    return(res);
}

/**
 * @brief Derives the X25519 public key u-coordinate as u = X25519(d, 9).
 * @details Performs a self-agreement between the private key and the Curve25519 base point (u=9)
 *          to compute the public key u-coordinate. The result is returned in BCrypt's native
 *          (big-endian) byte order, i.e. the byte-reverse of the little-endian RFC 7748/8410
 *          wire format; the caller reverses it when writing into the little-endian blob.
 * @param hAlg open ECDH algorithm provider configured for Curve25519.
 * @param hPrivKeyTemp imported X25519 private key handle (from xmlSecMSCngXdhBuildPrivBlobAndImport).
 * @param pubKeyU receives the derived 32-byte u-coordinate (big-endian, i.e. the byte-reverse of
 *          the little-endian RFC 7748/8410 wire format).
 * @param pubKeyULen size of the pubKeyU buffer in bytes; must be 32.
 * @return 0 on success, -1 on failure.
 */
static int
xmlSecMSCngXdhDerivePubKeyU(BCRYPT_ALG_HANDLE hAlg, BCRYPT_KEY_HANDLE hPrivKeyTemp, xmlSecByte* pubKeyU, DWORD pubKeyULen) {
    BCRYPT_KEY_HANDLE hBasePoint = NULL;
    BCRYPT_SECRET_HANDLE hSelfSecret = NULL;
    BCRYPT_ECCKEY_BLOB* pHdr;
    xmlSecByte basePointBlob[sizeof(BCRYPT_ECCKEY_BLOB) + 2 * XMLSEC_MSCNG_XDH_CBKEY_SIZE]; /* header + u(32) + v(32) */
    DWORD cbDerived = 0;
    NTSTATUS status;
    int res = -1;

    xmlSecAssert2(hAlg != NULL, -1);
    xmlSecAssert2(hPrivKeyTemp != NULL, -1);
    xmlSecAssert2(pubKeyU != NULL, -1);
    xmlSecAssert2(pubKeyULen == XMLSEC_MSCNG_XDH_CBKEY_SIZE, -1);

    /* Build the Curve25519 base point (u=9 in little-endian: first byte 0x09, rest 0x00). */
    memset(basePointBlob, 0, sizeof(basePointBlob));

    /* header */
    pHdr = (BCRYPT_ECCKEY_BLOB*)basePointBlob;
    pHdr->dwMagic = BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC;
    pHdr->cbKey = XMLSEC_MSCNG_XDH_CBKEY_SIZE;

    /* base point u = 9 (little-endian); v stays zero */
    basePointBlob[sizeof(BCRYPT_ECCKEY_BLOB)] = 0x09;

    status = BCryptImportKeyPair(
        hAlg,
        NULL,
        BCRYPT_ECCPUBLIC_BLOB,
        &hBasePoint,
        (PUCHAR)basePointBlob,
        sizeof(basePointBlob),
        0
    );
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptImportKeyPair(X25519 base point)", NULL, status);
        goto done;
    }
    xmlSecAssert2(hBasePoint != NULL, -1);

    status = BCryptSecretAgreement(hPrivKeyTemp, hBasePoint, &hSelfSecret, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptSecretAgreement(X25519 self u)", NULL, status);
        goto done;
    }
    xmlSecAssert2(hSelfSecret != NULL, -1); /* defensive check */

    /* BCryptDeriveKey with BCRYPT_KDF_RAW_SECRET gives us X25519(d, 9) = u in big-endian
     * (CNG returns the raw secret as the byte-reverse of the standard wire format;
     * the X25519 wire format per RFC 7748/8410 is little-endian). */
    status = BCryptDeriveKey(hSelfSecret, BCRYPT_KDF_RAW_SECRET, NULL, NULL, 0, &cbDerived, 0);
    if((status != STATUS_SUCCESS) || (cbDerived == 0)) {
        xmlSecMSCngNtError("BCryptDeriveKey(X25519 u size)", NULL, status);
        goto done;
    }

    /* prepend zeros if needed */
    memset(pubKeyU, 0, pubKeyULen);
    if(cbDerived > pubKeyULen) {
        cbDerived = pubKeyULen; /* safety guard (min() written out: lowercase min/max is not standard before C23 and the Windows headers only provide uppercase MIN/MAX macros) */
    }
    status = BCryptDeriveKey(
        hSelfSecret,
        BCRYPT_KDF_RAW_SECRET,
        NULL,
        pubKeyU + (pubKeyULen - cbDerived),
        cbDerived,
        &cbDerived,
        0
    );
    if((status != STATUS_SUCCESS) || (cbDerived == 0)) {
        xmlSecMSCngNtError("BCryptDeriveKey(X25519 u data)", NULL, status);
        goto done;
    }

    /* BCryptDeriveKey returns the derived u in big-endian (byte-reverse of the little-endian
     * RFC 7748/8410 wire format). Keep it as-is for now; it is reversed when written into
     * the little-endian ECC blob by the caller. */
    res = 0;

done:
    if(hSelfSecret != NULL) {
        status = BCryptDestroySecret(hSelfSecret);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptDestroySecret", NULL, status);
            /* ignore error */
        }
    }
    if(hBasePoint != NULL) {
        status = BCryptDestroyKey(hBasePoint);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptDestroyKey", NULL, status);
            /* ignore error */
        }
    }
    return(res);
}

/**
 * @brief Imports an X25519 public key handle from a successfully imported private key.
 * @details Round-trips through BCrypt's own ECCPUBLIC_BLOB: exports the public portion from the
 *          private key and re-imports it as a standalone public key handle. Deriving the public key
 *          ourselves and crafting an ECCPUBLIC_BLOB is fragile (byte-order, canonicity constraints);
 *          exporting from hPrivKey guarantees a valid, re-importable blob.
 * @param hAlg open ECDH algorithm provider configured for Curve25519.
 * @param hPrivKey imported X25519 private key handle (with correct public key).
 * @param hPubKey receives the imported public key handle; caller destroys with BCryptDestroyKey.
 * @return 0 on success, -1 on failure.
 */
static int
xmlSecMSCngXdhImportPubKeyHandle(BCRYPT_ALG_HANDLE hAlg, BCRYPT_KEY_HANDLE hPrivKey, BCRYPT_KEY_HANDLE* hPubKey) {
    PUCHAR pbPubBlob = NULL;
    DWORD cbPubBlob = 0;
    NTSTATUS status;
    int res = -1;

    xmlSecAssert2(hAlg != NULL, -1);
    xmlSecAssert2(hPrivKey != NULL, -1);
    xmlSecAssert2(hPubKey != NULL, -1);

    /* just to make sure */
    (*hPubKey) = NULL;

    status = BCryptExportKey(hPrivKey, NULL, BCRYPT_ECCPUBLIC_BLOB, NULL, 0, &cbPubBlob, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptExportKey(X25519 pub from priv, size)", NULL, status);
        goto done;
    }
    pbPubBlob = (PUCHAR)xmlMalloc(cbPubBlob);
    if(pbPubBlob == NULL) {
        xmlSecMallocError(cbPubBlob, NULL);
        goto done;
    }
    status = BCryptExportKey(hPrivKey, NULL, BCRYPT_ECCPUBLIC_BLOB, pbPubBlob, cbPubBlob, &cbPubBlob, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptExportKey(X25519 pub from priv, data)", NULL, status);
        goto done;
    }
    status = BCryptImportKeyPair(hAlg, NULL, BCRYPT_ECCPUBLIC_BLOB, hPubKey, pbPubBlob, cbPubBlob, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptImportKeyPair(X25519 pub from priv)", NULL, status);
        goto done;
    }

    /* success */
    res = 0;

done:
    if(pbPubBlob != NULL) {
        xmlFree(pbPubBlob);
    }
    return(res);
}

/**
 * @brief Loads an X25519 private key from a PKCS8 DER blob.
 * @details Loads an X25519 private key (and derives the public key) from a PKCS8 DER blob.
 * @param derData DER-encoded PKCS8 OneAsymmetricKey for an X25519 key (RFC 8410).
 * @param derDataLen length of @p derData.
 * @return new key data on success, or NULL on failure.
 */
xmlSecKeyDataPtr
xmlSecMSCngKeyDataXdhReadFromPkcs8Der(const xmlSecByte* derData, DWORD derDataLen) {
    xmlSecKeyDataPtr data = NULL;
    xmlSecKeyDataPtr res = NULL;
    CRYPT_PRIVATE_KEY_INFO* pki = NULL;
    DWORD pkiLen = 0;
    const xmlSecByte* pScalar = NULL;   /* raw 32-byte private scalar */
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hPrivKeyTemp = NULL;
    BCRYPT_KEY_HANDLE hPrivKey = NULL;
    BCRYPT_KEY_HANDLE hPubKey = NULL;
    PUCHAR pbPrivBlob = NULL;
    DWORD cbPrivBlob = 0;
    xmlSecByte pubKeyU[XMLSEC_MSCNG_XDH_CBKEY_SIZE];             /* derived public key u-coordinate (BE) */
    NTSTATUS status;
    int ret;

    xmlSecAssert2(derData != NULL, NULL);
    xmlSecAssert2(derDataLen > 0, NULL);

    /* Decode PKCS8 PrivateKeyInfo */
    if(!CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            PKCS_PRIVATE_KEY_INFO,
            derData, derDataLen,
            CRYPT_DECODE_ALLOC_FLAG | CRYPT_DECODE_NOCOPY_FLAG,
            NULL, &pki, &pkiLen)
    ) {
        xmlSecMSCngLastError("CryptDecodeObjectEx(PKCS8)", NULL);
        goto done;
    }
    if(pki == NULL) {
        xmlSecInternalError("CryptDecodeObjectEx returned NULL", NULL);
        goto done;
    }
    /* Must be X25519 OID "1.3.101.110" */
    if(pki->Algorithm.pszObjId == NULL || strcmp(pki->Algorithm.pszObjId, szOID_X25519) != 0) {
        /* not an X25519 key - fail so callers can try other formats */
        xmlSecInternalError("X25519 PKCS8: unexpected algorithm OID", NULL);
        goto done;
    }

    /* RFC 8410: the parameters field of the AlgorithmIdentifier must be absent
     * for X25519.  CryptDecodeObjectEx leaves Parameters empty when the field
     * is absent or explicitly NULL, so only a non-empty value is rejected. */
    if(pki->Algorithm.Parameters.cbData != 0) {
        xmlSecInvalidDataError("X25519 PKCS8: AlgorithmIdentifier.Parameters must be absent", NULL);
        goto done;
    }

    /* PrivateKey field (RFC 8410): outer OCTET STRING wraps inner CurvePrivateKey ::= OCTET STRING */
    if(pki->PrivateKey.cbData < 2 ||
       pki->PrivateKey.pbData == NULL ||
       pki->PrivateKey.pbData[0] != 0x04 /* OCTET STRING */ ||
       pki->PrivateKey.pbData[1] != XMLSEC_MSCNG_XDH_CBKEY_SIZE   /* length */ ||
       pki->PrivateKey.cbData != (XMLSEC_MSCNG_XDH_CBKEY_SIZE + 2)
    ) {
        xmlSecInternalError("X25519 PKCS8: malformed or non-32-byte CurvePrivateKey", NULL);
        goto done;
    }
    pScalar = pki->PrivateKey.pbData + 2;  /* 32-byte little-endian private scalar */

    /* Open ECDH algorithm provider with Curve25519 (shared by all steps below) */
    status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_ECDH_ALGORITHM, NULL, 0);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptOpenAlgorithmProvider(X25519 PKCS8)", NULL, status);
        goto done;
    }
    status = BCryptSetProperty(
        hAlg,
        BCRYPT_ECC_CURVE_NAME,
        (PUCHAR)BCRYPT_ECC_CURVE_25519,
        sizeof(BCRYPT_ECC_CURVE_25519),
        0
    );
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptSetProperty(curve25519 PKCS8)", NULL, status);
        goto done;
    }

    /* Build the BCRYPT_ECCPRIVATE_BLOB (placeholder public key) and import the private key */
    ret = xmlSecMSCngXdhBuildPrivBlobAndImport(hAlg, pScalar, &pbPrivBlob, &cbPrivBlob, &hPrivKeyTemp);
    if(ret < 0) {
        goto done;
    }

    /* Derive the public key u = X25519(d, 9) via self-agreement with the base point */
    ret = xmlSecMSCngXdhDerivePubKeyU(hAlg, hPrivKeyTemp, pubKeyU, sizeof(pubKeyU));
    if(ret < 0) {
        goto done;
    }

    /* Destroy the temp key (had wrong public key) and re-import with correct public key */
    status = BCryptDestroyKey(hPrivKeyTemp);
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptDestroyKey(X25519 PKCS8 temp)", NULL, status);
        goto done;
    }
    hPrivKeyTemp = NULL;

    /* Write the correct public key u-coordinate into the blob.
     * The ECC blob stores the Curve25519 u-coordinate in little-endian (the RFC 7748
     * wire format, matching the public-import path above), but BCryptDeriveKey returned
     * it in big-endian (byte-reverse of the wire format).  Reverse to match the blob's
     * little-endian representation. */
    xmlSecMSCngReverseCopy(pbPrivBlob + sizeof(BCRYPT_ECCKEY_BLOB), pubKeyU, XMLSEC_MSCNG_XDH_CBKEY_SIZE);

    /* Re-import with the correct public key */
    status = BCryptImportKeyPair(
        hAlg,
        NULL,
        BCRYPT_ECCPRIVATE_BLOB,
        &hPrivKey,
        pbPrivBlob,
        cbPrivBlob,
        0
    );
    if(status != STATUS_SUCCESS) {
        xmlSecMSCngNtError("BCryptImportKeyPair(X25519 priv PKCS8, final)", NULL, status);
        goto done;
    }

    /* Import the public key handle by round-tripping through BCrypt's own ECCPUBLIC_BLOB */
    ret = xmlSecMSCngXdhImportPubKeyHandle(hAlg, hPrivKey, &hPubKey);
    if(ret < 0) {
        goto done;
    }

    /* Assemble XDH key data */
    data = xmlSecKeyDataCreate(xmlSecMSCngKeyDataXdhId);
    if(data == NULL) {
        xmlSecInternalError("xmlSecKeyDataCreate(XdhId)", NULL);
        goto done;
    }
    ret = xmlSecMSCngKeyDataAdoptKey(data, hPubKey);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataAdoptKey(X25519 pub)", NULL);
        goto done;
    }
    hPubKey = NULL; /* owned by data */

    ret = xmlSecMSCngKeyDataAdoptBCryptPrivKey(data, hPrivKey);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataAdoptBCryptPrivKey(X25519 priv)", NULL);
        goto done;
    }
    hPrivKey = NULL; /* owned by data */

    /* success! */
    res = data;
    data = NULL;

done:
    /* wipe the derived public key u-coordinate from the stack */
    SecureZeroMemory(pubKeyU, sizeof(pubKeyU));

    /* Destroy the temp key. hPrivKeyTemp is non-NULL here only when the step that
     * destroys it did not run or failed: DerivePubKeyU failed (the handle was never
     * destroyed and is still valid, so this is its first destroy), or the
     * BCryptDestroyKey above failed (a legitimate retry). On success hPrivKeyTemp is
     * set to NULL, so this block is skipped and there is no double-destroy. */
    if(hPrivKeyTemp != NULL) {
        status = BCryptDestroyKey(hPrivKeyTemp);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptDestroyKey(hPrivKeyTemp)", NULL, status);
            /* ignore error */
        }
    }
    if(hPrivKey != NULL) {
        status = BCryptDestroyKey(hPrivKey);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptDestroyKey(hPrivKey)", NULL, status);
            /* ignore error */
        }
    }
    if(hPubKey != NULL) {
        status = BCryptDestroyKey(hPubKey);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptDestroyKey(hPubKey)", NULL, status);
            /* ignore error */
        }
    }
    if(hAlg != NULL) {
        status = BCryptCloseAlgorithmProvider(hAlg, 0);
        if(status != STATUS_SUCCESS) {
            xmlSecMSCngNtError("BCryptCloseAlgorithmProvider", NULL, status);
            /* ignore error */
        }
    }
    if(pbPrivBlob != NULL) {
        xmlSecMemCleanse(pbPrivBlob, cbPrivBlob);
        xmlFree(pbPrivBlob);
    }
    if(pki != NULL) {
        /* LocalFree also frees pki->Algorithm.pszObjId: CryptDecodeObjectEx
         * (CRYPT_DECODE_ALLOC_FLAG) allocates it inside the pki block */
        SecureZeroMemory(pki, pkiLen);
        LocalFree(pki);
    }
    if(data != NULL) {
        xmlSecKeyDataDestroy(data);
    }
    return(res);
}

/**
 * @brief Imports an X25519 public key from a SubjectPublicKeyInfo.
 * @details Extracts the raw 32-byte u-coordinate from the SPKI SubjectPublicKey BIT STRING
 *          (skipping the optional 0x00 unused-bits prefix byte) and imports it via
 *          xmlSecMSCngKeyDataXdhImportPublicKey().
 * @param spki SubjectPublicKeyInfo of the certificate.
 * @param key receives the imported BCRYPT key handle on success.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecMSCngKeyDataCertGetXdhPubkey(PCERT_PUBLIC_KEY_INFO spki, BCRYPT_KEY_HANDLE* key) {
    const xmlSecByte* pKeyBytes;
    DWORD keyBytesLen;

    xmlSecAssert2(spki != NULL, -1);
    xmlSecAssert2(key != NULL, -1);

    (*key) = NULL;
    if((spki->PublicKey.cbData == 0) || (spki->PublicKey.pbData == NULL)) {
        xmlSecInvalidDataError("X25519 SPKI: PublicKey empty", NULL);
        return(-1);
    }

    /* The X25519 SubjectPublicKey BIT STRING has no unused bits; a non-zero
     * value would leave trailing padding bits in the last byte of the 32-byte
     * key, so reject such SPKIs. */
    if(spki->PublicKey.cUnusedBits != 0) {
        xmlSecInvalidDataError("X25519 SPKI: PublicKey BIT STRING has unused bits", NULL);
        return(-1);
    }

    pKeyBytes   = spki->PublicKey.pbData;
    keyBytesLen = spki->PublicKey.cbData;

    /* CryptDecodeObjectEx() decodes the BIT STRING content without the
     * unused-bits prefix byte: the unused-bits count is tracked separately
     * in spki->PublicKey.cUnusedBits, so the content of a well-formed
     * X25519 SPKI is exactly the 32-byte key. The skip below is a defensive
     * check that is not expected to trigger for valid data. */
    if((keyBytesLen > XMLSEC_MSCNG_XDH_CBKEY_SIZE) && (pKeyBytes[0] == 0x00)) {
        pKeyBytes++;
        keyBytesLen--;
    }
    if(keyBytesLen != XMLSEC_MSCNG_XDH_CBKEY_SIZE) {
        xmlSecInvalidSizeDataError("X25519 SPKI: PublicKey size", (xmlSecSize)keyBytesLen,
            "32 bytes", NULL);
        return(-1);
    }

    *key = xmlSecMSCngKeyDataXdhImportPublicKey(pKeyBytes, XMLSEC_MSCNG_XDH_CBKEY_SIZE);
    if(*key == NULL) {
        xmlSecInternalError("xmlSecMSCngKeyDataXdhImportPublicKey", NULL);
        return(-1);
    }
    return(0);
}

#else /* XMLSEC_NO_XDH */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* XMLSEC_NO_XDH */
