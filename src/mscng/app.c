/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2018-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 * Copyright (C) 2018 Miklos Vajna. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_mscng_app
 * @brief Application support functions for MSCng.
 * @details Common functions for the xmlsec1 command-line utility for the Microsoft Cryptography API: Next Generation (CNG).
 */
#include "globals.h"

#include <string.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>
#include <xmlsec/errors.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/transforms.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/mscng/app.h>
#include <xmlsec/mscng/crypto.h>
#include <xmlsec/mscng/keysstore.h>
#include <xmlsec/mscng/symbols.h>
#include <xmlsec/mscng/x509.h>
#include <xmlsec/private/keymngr.h>
#include <xmlsec/private/keydata.h>

#include <xmlsec/mscng/private/certkeys.h>
#include <xmlsec/mscng/private/crypto.h>

#include "../cast_helpers.h"
#include "../keysdata_helpers.h"
#include "private.h"

/* config info for the mscng keysstore */
static LPTSTR gXmlSecMSCngAppCurrentUserCertStoreName = NULL;
static LPTSTR gXmlSecMSCngAppLocalMachineCertStoreName = NULL;

static int
xmlSecMSCngAppParseConfig(const char* config, LPTSTR* pCurrentUserStoreName, LPTSTR* pLocalMachineStoreName)
{
    const char* colonPos;

    xmlSecAssert2(config != NULL, -1);
    xmlSecAssert2(pCurrentUserStoreName != NULL, -1);
    xmlSecAssert2(pLocalMachineStoreName != NULL, -1);

    *pCurrentUserStoreName = NULL;
    *pLocalMachineStoreName = NULL;

    colonPos = strchr(config, ':');
    if(colonPos == NULL) {
        /* single name: use for both current user and local machine */
        if(strlen(config) > 0) {
            *pCurrentUserStoreName = xmlSecWin32ConvertUtf8ToTstr((const xmlChar*)config);
            if(*pCurrentUserStoreName == NULL) {
                xmlSecInternalError2("xmlSecWin32ConvertUtf8ToTstr(currentUser)", NULL,
                    "config=%s", xmlSecErrorsSafeString(config));
                return(-1);
            }
            *pLocalMachineStoreName = xmlSecWin32ConvertUtf8ToTstr((const xmlChar*)config);
            if(*pLocalMachineStoreName == NULL) {
                xmlSecInternalError2("xmlSecWin32ConvertUtf8ToTstr(localMachine)", NULL,
                    "config=%s", xmlSecErrorsSafeString(config));
                xmlFree(*pCurrentUserStoreName);
                *pCurrentUserStoreName = NULL;
                return(-1);
            }
        }
    } else {
        /* two-part format: <current-user>:<local-machine> */
        xmlSecSize currentUserLen;
        const char* localMachinePart = colonPos + 1;

        XMLSEC_SAFE_CAST_PTRDIFF_TO_SIZE((colonPos - config), currentUserLen, return(-1), NULL);

        if(currentUserLen > 0) {
            char* tmp = (char*)xmlMalloc(currentUserLen + 1);
            if(tmp == NULL) {
                xmlSecMallocError(currentUserLen + 1, NULL);
                return(-1);
            }
            memcpy(tmp, config, currentUserLen);
            tmp[currentUserLen] = '\0';

            *pCurrentUserStoreName = xmlSecWin32ConvertUtf8ToTstr((const xmlChar*)tmp);
            xmlFree(tmp);
            if(*pCurrentUserStoreName == NULL) {
                xmlSecInternalError2("xmlSecWin32ConvertUtf8ToTstr(currentUser)", NULL,
                    "config=%s", xmlSecErrorsSafeString(config));
                return(-1);
            }
        }

        if(strlen(localMachinePart) > 0) {
            *pLocalMachineStoreName = xmlSecWin32ConvertUtf8ToTstr((const xmlChar*)localMachinePart);
            if(*pLocalMachineStoreName == NULL) {
                xmlSecInternalError2("xmlSecWin32ConvertUtf8ToTstr(localMachine)", NULL,
                    "config=%s", xmlSecErrorsSafeString(config));
                if(*pCurrentUserStoreName != NULL) {
                    xmlFree(*pCurrentUserStoreName);
                    *pCurrentUserStoreName = NULL;
                }
                return(-1);
            }
        }
    }

    if((*pCurrentUserStoreName == NULL) && (*pLocalMachineStoreName == NULL)) {
        /* a config that specifies no cert store names at all (e.g. ":") is invalid:
         * reject it so that the double-initialization guard in xmlSecMSCngAppInit
         * cannot be bypassed by a degenerate config */
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_CONFIG, NULL,
            "config=%s does not specify any cert store names", xmlSecErrorsSafeString(config));
        return(-1);
    }

    return(0);
}

/**
 * @brief Initializes the MSCng crypto engine.
 * @details General crypto engine initialization. This function is used
 * by the XMLSec command-line utility and is called after the
 * #xmlSecInit function.
 *
 * @param config the cert store name (or a &lt;user&gt;:&lt;machine&gt; pair of names)
 * in the format parsed by xmlSecMSCngAppParseConfig, or NULL.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecMSCngAppInit(const char* config) {
    int ret;

    /* initialize MSCng crypto engine */

    /* config parameter is an ms cert store name (or pair of names) */
    if(config != NULL && strlen(config) > 0) {
        if(gXmlSecMSCngAppCurrentUserCertStoreName != NULL || gXmlSecMSCngAppLocalMachineCertStoreName != NULL) {
            /* deny double initialization */
            xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_CONFIG, NULL, "config=%s, config already set", xmlSecErrorsSafeString(config));
            return(-1);
        }

        ret = xmlSecMSCngAppParseConfig(config, &gXmlSecMSCngAppCurrentUserCertStoreName, &gXmlSecMSCngAppLocalMachineCertStoreName);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecMSCngAppParseConfig", NULL, "config=%s", xmlSecErrorsSafeString(config));
            return(-1);
        }
    }

    return(0);
}

/**
 * @brief Shuts down the MSCng crypto engine.
 * @details General crypto engine shutdown. This function is used
 * by the XMLSec command-line utility and is called before the
 * #xmlSecShutdown function.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecMSCngAppShutdown(void) {
    /* shutdown MSCng crypto engine */
    if(gXmlSecMSCngAppCurrentUserCertStoreName != NULL) {
        xmlFree(gXmlSecMSCngAppCurrentUserCertStoreName);
        gXmlSecMSCngAppCurrentUserCertStoreName = NULL;
    }
    if(gXmlSecMSCngAppLocalMachineCertStoreName != NULL) {
        xmlFree(gXmlSecMSCngAppLocalMachineCertStoreName);
        gXmlSecMSCngAppLocalMachineCertStoreName = NULL;
    }
    return(0);
}

/**
 * @brief Gets the MSCng cert store name for the current user.
 *
 * @return the cert store name set by #xmlSecMSCngAppInit or NULL if it was
 * not set. The returned string is owned by the library and is freed by
 * #xmlSecMSCngAppShutdown; do not free it. Copy it before shutdown if it
 * is needed afterwards.
 */
LPCTSTR
xmlSecMSCngAppGetCurrentUserCertStoreName(void) {
    return(gXmlSecMSCngAppCurrentUserCertStoreName);
}

/**
 * @brief Gets the MSCng cert store name for the local machine.
 *
 * @return the cert store name set by #xmlSecMSCngAppInit or NULL if it was
 * not set. The returned string is owned by the library and is freed by
 * #xmlSecMSCngAppShutdown; do not free it. Copy it before shutdown if it
 * is needed afterwards.
 */
LPCTSTR
xmlSecMSCngAppGetLocalMachineCertStoreName(void) {
    return(gXmlSecMSCngAppLocalMachineCertStoreName);
}


/**
 * @brief Reads a key from a file.
 *
 * @param filename the key filename.
 * @param type the expected key type. Not used by the MSCng back-end and ignored.
 * @param format the key file format.
 * @param pwd the key file password.
 * @param pwdCallback the key password callback. Not supported by the MSCng
 * back-end and ignored; the password must be supplied via @p pwd.
 * @param pwdCallbackCtx the user context for password callback. Not supported
 * by the MSCng back-end and ignored.
 *
 * @return pointer to the key or NULL if an error occurs.
 */
xmlSecKeyPtr
xmlSecMSCngAppKeyLoadEx(const char *filename, xmlSecKeyDataType type, xmlSecKeyDataFormat format,
    const char *pwd, void* pwdCallback, void* pwdCallbackCtx
) {
    xmlSecBuffer buffer;
    xmlSecKeyPtr key = NULL;
    const xmlSecByte* bufferData;
    xmlSecSize bufferSize;
    int ret;

    xmlSecAssert2(filename != NULL, NULL);
    xmlSecAssert2(format != xmlSecKeyDataFormatUnknown, NULL);
    XMLSEC_UNREFERENCED(type);

    switch(format) {
#ifndef XMLSEC_NO_X509
    case xmlSecKeyDataFormatPkcs12:
        key = xmlSecMSCngAppPkcs12Load(filename, pwd, pwdCallback,
            pwdCallbackCtx);
        if(key == NULL) {
            xmlSecInternalError("xmlSecMSCngAppPkcs12Load", NULL);
            return(NULL);
        }
        break;
#endif /* XMLSEC_NO_X509 */
    case xmlSecKeyDataFormatCertDer:
        ret = xmlSecBufferInitialize(&buffer, XMLSEC_KEY_DATA_FILE_READ_INIT_BUF_SIZE);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferInitialize", NULL);
            return(NULL);
        }

        ret = xmlSecBufferReadFile(&buffer, filename);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBufferReadFile", NULL,
                "filename=%s", xmlSecErrorsSafeString(filename));
            xmlSecBufferFinalize(&buffer);
            return(NULL);
        }

        bufferData = xmlSecBufferGetData(&buffer);
        bufferSize = xmlSecBufferGetSize(&buffer);
        if((bufferData == NULL) || (bufferSize == 0)) {
            xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_DATA, NULL,
                "empty file: %s", xmlSecErrorsSafeString(filename));
            xmlSecBufferFinalize(&buffer);
            return(NULL);
        }

        key = xmlSecMSCngAppKeyLoadMemory(bufferData, bufferSize, format, pwd, pwdCallback, pwdCallbackCtx);
        if(key == NULL) {
            xmlSecInternalError("xmlSecMSCngAppKeyLoadMemory", NULL);
            xmlSecBufferFinalize(&buffer);
            return(NULL);
        }
        xmlSecBufferFinalize(&buffer);
        break;
    case xmlSecKeyDataFormatDer: {
        xmlSecKeyDataPtr keyData = NULL;

        ret = xmlSecBufferInitialize(&buffer, XMLSEC_KEY_DATA_FILE_READ_INIT_BUF_SIZE);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferInitialize(DER)", NULL);
            return(NULL);
        }
        ret = xmlSecBufferReadFile(&buffer, filename);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBufferReadFile(DER)", NULL,
                "filename=%s", xmlSecErrorsSafeString(filename));
            xmlSecBufferFinalize(&buffer);
            return(NULL);
        }

        bufferData = xmlSecBufferGetData(&buffer);
        bufferSize = xmlSecBufferGetSize(&buffer);
        if((bufferData == NULL) || (bufferSize == 0)) {
            xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_DATA, NULL,
                "empty file: %s", xmlSecErrorsSafeString(filename));
            xmlSecBufferFinalize(&buffer);
            return(NULL);
        }

        /* Try to read a private key first; if that fails, try the public key.
         *
         * Note: xmlSecMSCngAppKeyReadPrivKeyFromDer() only supports DH, X25519, and ML-KEM
         * private keys; other private key types (RSA/EC/DSA) are not supported in DER form
         * by this backend. Public-key DER files are handled by xmlSecMSCngAppKeyReadPubKeyFromDer(). */
        keyData = xmlSecMSCngAppKeyReadPrivKeyFromDer(bufferData, bufferSize);
        if(keyData == NULL) {
            keyData = xmlSecMSCngAppKeyReadPubKeyFromDer(bufferData, bufferSize);
        }
        if(keyData == NULL) {
            xmlSecBufferFinalize(&buffer);
            return(NULL);
        }
        xmlSecBufferFinalize(&buffer);

        key = xmlSecKeyCreate();
        if(key == NULL) {
            xmlSecInternalError("xmlSecKeyCreate", NULL);
            xmlSecKeyDataDestroy(keyData);
            return(NULL);
        }
        ret = xmlSecKeySetValue(key, keyData);
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeySetValue", NULL);
            xmlSecKeyDataDestroy(keyData);
            xmlSecKeyDestroy(key);
            return(NULL);
        }
        break;
    }
    default:
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_FORMAT, NULL,
            "format=" XMLSEC_ENUM_FMT, XMLSEC_ENUM_CAST(format));
        return(NULL);
    }

    return(key);
}

/**
 * @brief Reads a key from the binary @p data.
 * @param data the key binary data.
 * @param dataSize the key binary data size.
 * @param format the key data format.
 * @param pwd the key data password.
 * @param pwdCallback the key password callback. Not supported by the MSCng
 * back-end and ignored; the password must be supplied via @p pwd.
 * @param pwdCallbackCtx the user context for password callback. Not supported
 * by the MSCng back-end and ignored.
 * @return pointer to the key or NULL if an error occurs.
 */
xmlSecKeyPtr
xmlSecMSCngAppKeyLoadMemory(const xmlSecByte* data, xmlSecSize dataSize, xmlSecKeyDataFormat format,
                            const char *pwd, void* pwdCallback, void* pwdCallbackCtx) {
#ifndef XMLSEC_NO_X509
    PCCERT_CONTEXT pCert = NULL;
    PCCERT_CONTEXT pKeyCert = NULL;
    xmlSecKeyDataPtr x509Data = NULL;
    xmlSecKeyDataPtr keyData = NULL;
    xmlSecKeyPtr key = NULL;
    xmlSecKeyPtr res = NULL;
    DWORD dwDataSize;
    int ret;

    xmlSecAssert2(data != NULL, NULL);
    xmlSecAssert2(dataSize > 0, NULL);
    if(format != xmlSecKeyDataFormatCertDer) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_FORMAT, NULL,
            "format=" XMLSEC_ENUM_FMT, XMLSEC_ENUM_CAST(format));
        return(NULL);
    }
    XMLSEC_UNREFERENCED(pwd);
    XMLSEC_UNREFERENCED(pwdCallback);
    XMLSEC_UNREFERENCED(pwdCallbackCtx);

    /* read cert and make a copy for keyCert */
    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(dataSize, dwDataSize, goto done, NULL);
    pCert = CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, data, dwDataSize);
    if(pCert == NULL) {
        xmlSecMSCngLastError("CertCreateCertificateContext", NULL);
        goto done;
    }
    pKeyCert = CertDuplicateCertificateContext(pCert);
    if(pKeyCert == NULL) {
        xmlSecMSCngLastError("CertDuplicateCertificateContext", NULL);
        goto done;
    }

    /* create key */
    key = xmlSecKeyCreate();
    if(key == NULL) {
        xmlSecInternalError("xmlSecKeyCreate", NULL);
        goto done;
    }

    keyData = xmlSecMSCngCertAdopt(pCert, xmlSecKeyDataTypePublic);
    if(keyData == NULL) {
        xmlSecInternalError("xmlSecMSCngCertAdopt", NULL);
        goto done;
    }
    pCert = NULL;  /* owned by keyData now */

    ret = xmlSecKeySetValue(key, keyData);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeySetValue", NULL);
        goto done;
    }
    keyData = NULL;

    /* add keyCert to x509 data and add it to the key */
    x509Data = xmlSecKeyDataCreate(xmlSecMSCngKeyDataX509Id);
    if(x509Data == NULL) {
        xmlSecInternalError("xmlSecKeyDataCreate", NULL);
        goto done;
    }

    ret = xmlSecMSCngKeyDataX509AdoptKeyCert(x509Data, pKeyCert);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeyDataX509AdoptKeyCert", NULL);
        goto done;
    }
    pKeyCert = NULL; /* owned by x509Data now */

    ret = xmlSecKeyDataListAdopt(key, x509Data);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyDataListAdopt", NULL);
        goto done;
    }
    x509Data = NULL;

    /* success */
    res = key;
    key = NULL;

done:
    if(pCert != NULL) {
        CertFreeCertificateContext(pCert);
    }
    if(pKeyCert != NULL) {
        CertFreeCertificateContext(pKeyCert);
    }
    if(x509Data != NULL) {
        xmlSecKeyDataDestroy(x509Data);
    }
    if(keyData != NULL) {
        xmlSecKeyDataDestroy(keyData);
    }
    if(key != NULL) {
        xmlSecKeyDestroy(key);
    }

    return(res);
#else  /* XMLSEC_NO_X509 */

    xmlSecAssert2(data != NULL, NULL);
    xmlSecAssert2(dataSize > 0, NULL);
    if(format != xmlSecKeyDataFormatCertDer) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_FORMAT, NULL,
            "format=" XMLSEC_ENUM_FMT, XMLSEC_ENUM_CAST(format));
        return(NULL);
    }
    XMLSEC_UNREFERENCED(pwd);
    XMLSEC_UNREFERENCED(pwdCallback);
    XMLSEC_UNREFERENCED(pwdCallbackCtx);

    xmlSecNotImplementedError("X509 support is disabled during compilation");
    return(NULL);

#endif /* XMLSEC_NO_X509 */
}


#ifndef XMLSEC_NO_X509
/**
 * @brief Reads the certificate from a file and adds to key.
 * @details Reads the certificate from @p filename and adds it to key.
 *
 * @param key the pointer to key.
 * @param filename the certificate filename.
 * @param format the certificate file format.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecMSCngAppKeyCertLoad(
    xmlSecKeyPtr key,
    const char* filename,
    xmlSecKeyDataFormat format
) {
    xmlSecBuffer buffer;
    const xmlSecByte* bufferData;
    xmlSecSize bufferSize;
    int ret;

    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(filename != NULL, -1);
    xmlSecAssert2(format != xmlSecKeyDataFormatUnknown, -1);

    ret = xmlSecBufferInitialize(&buffer, XMLSEC_KEY_DATA_FILE_READ_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize", NULL);
        return(-1);
    }

    ret = xmlSecBufferReadFile(&buffer, filename);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferReadFile", NULL,
            "filename=%s", xmlSecErrorsSafeString(filename));
        xmlSecBufferFinalize(&buffer);
        return(-1);
    }

    bufferData = xmlSecBufferGetData(&buffer);
    bufferSize = xmlSecBufferGetSize(&buffer);
    if((bufferData == NULL) || (bufferSize == 0)) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_DATA, NULL,
            "empty file: %s", xmlSecErrorsSafeString(filename));
        xmlSecBufferFinalize(&buffer);
        return(-1);
    }

    ret = xmlSecMSCngAppKeyCertLoadMemory(key, bufferData, bufferSize, format);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngAppKeyCertLoadMemory", NULL);
        xmlSecBufferFinalize(&buffer);
        return(-1);
    }

    /* done */
    xmlSecBufferFinalize(&buffer);
    return(0);
}

/**
 * @brief Reads the certificate from memory and adds to key.
 * @details Reads the certificate from memory buffer and adds it to key.
 *
 * @param key the pointer to key.
 * @param data the certificate binary data.
 * @param dataSize the certificate binary data size.
 * @param format the certificate file format.
 * @return 0 on success or a negative value otherwise (on failure the key state is
 * undefined and the key should not be used).
 */
int
xmlSecMSCngAppKeyCertLoadMemory(
    xmlSecKeyPtr key,
    const xmlSecByte* data,
    xmlSecSize dataSize,
    xmlSecKeyDataFormat format
) {
    PCCERT_CONTEXT pCert = NULL;
    PCCERT_CONTEXT pKeyCert = NULL;
    xmlSecKeyDataPtr kdata;
    DWORD dwDataSize;
    int ret;

    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(dataSize > 0, -1);
    xmlSecAssert2(format != xmlSecKeyDataFormatUnknown, -1);

    kdata = xmlSecKeyDataListEnsure(key, xmlSecMSCngKeyDataX509Id);
    if(kdata == NULL) {
        xmlSecInternalError("xmlSecKeyDataListEnsure(xmlSecMSCngKeyDataX509Id)", NULL);
        return(-1);
    }

    /* For now only DER certificates are supported */
    switch(format) {
    case xmlSecKeyDataFormatDer:
    case xmlSecKeyDataFormatCertDer:
        XMLSEC_SAFE_CAST_SIZE_TO_ULONG(dataSize, dwDataSize, return(-1), NULL);

        /* read cert and make a copy for key cert */
        pCert = CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, data, dwDataSize);
        if(pCert == NULL) {
            xmlSecMSCngLastError("CertCreateCertificateContext", xmlSecKeyDataGetName(kdata));
            return(-1);
        }
        pKeyCert = CertDuplicateCertificateContext(pCert);
        if(pKeyCert == NULL) {
            xmlSecMSCngLastError("CertDuplicateCertificateContext", xmlSecKeyDataGetName(kdata));
            CertFreeCertificateContext(pCert);
            return(-1);
        }

        /* set the key cert only if the key does not have one yet; otherwise
         * keep the existing key cert and add this cert to the chain only.
         * The key cert is adopted first so that a failure of this step leaves
         * the key unmodified; a failure of the subsequent chain adoption does
         * not (see function documentation above). */
        if(xmlSecMSCngKeyDataX509GetKeyCert(kdata) == NULL) {
            ret = xmlSecMSCngKeyDataX509AdoptKeyCert(kdata, pKeyCert);
            if(ret < 0) {
                xmlSecInternalError("xmlSecMSCngKeyDataX509AdoptKeyCert", xmlSecKeyDataGetName(kdata));
                CertFreeCertificateContext(pKeyCert);
                CertFreeCertificateContext(pCert);
                return(-1);
            }
            pKeyCert = NULL; /* owned by kdata */
        } else {
            CertFreeCertificateContext(pKeyCert);
            pKeyCert = NULL;
        }

        /* add cert to the chain; when the key cert was just adopted above,
         * this is a no-op because the store already holds an identical cert
         * (see the CertCompareCertificate dedup in AdoptCert) */
        ret = xmlSecMSCngKeyDataX509AdoptCert(kdata, pCert);
        if(ret < 0) {
            xmlSecInternalError("xmlSecMSCngKeyDataX509AdoptCert", xmlSecKeyDataGetName(kdata));
            CertFreeCertificateContext(pCert);
            return(-1);
        }
        pCert = NULL; /* owned by kdata */

        break;
    default:
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_FORMAT, xmlSecKeyDataGetName(kdata),
            "format=" XMLSEC_ENUM_FMT, XMLSEC_ENUM_CAST(format));
        return(-1);
    }

    return(0);
}

/**
 * @brief Reads key and certificates from PKCS12 file.
 * @details Reads a key and all associated certificates from the PKCS12 file.
 * For uniformity, call #xmlSecMSCngAppKeyLoadEx instead of this function. Pass
 * in format=xmlSecKeyDataFormatPkcs12.
 *
 * @param filename the PKCS12 key filename.
 * @param pwd the PKCS12 file password (UTF-8 encoded).
 * @param pwdCallback the password callback. Not supported by the MSCng
 * back-end and ignored; the password must be supplied via @p pwd.
 * @param pwdCallbackCtx the user context for password callback. Not supported
 * by the MSCng back-end and ignored.
 * @return pointer to the key or NULL if an error occurs.
 */
xmlSecKeyPtr
xmlSecMSCngAppPkcs12Load(
    const char *filename,
    const char *pwd,
    void* pwdCallback, void* pwdCallbackCtx
) {
    xmlSecBuffer buffer;
    xmlSecByte* data;
    xmlSecKeyPtr key;
    int ret;

    xmlSecAssert2(filename != NULL, NULL);
    if(pwd == NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_DATA, NULL,
            "password is required; password callbacks are not supported by the MSCng back-end");
        return(NULL);
    }

    ret = xmlSecBufferInitialize(&buffer, XMLSEC_KEY_DATA_FILE_READ_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize", NULL);
        return(NULL);
    }

    ret = xmlSecBufferReadFile(&buffer, filename);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferReadFile", NULL, "filename=%s", xmlSecErrorsSafeString(filename));
        xmlSecBufferFinalize(&buffer);
        return(NULL);
    }

    data = xmlSecBufferGetData(&buffer);
    if((data == NULL) || (xmlSecBufferGetSize(&buffer) == 0)) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_DATA, NULL, "empty file: %s", xmlSecErrorsSafeString(filename));
        xmlSecBufferFinalize(&buffer);
        return(NULL);
    }

    key = xmlSecMSCngAppPkcs12LoadMemory(data, xmlSecBufferGetSize(&buffer),
        pwd, pwdCallback, pwdCallbackCtx);
    if(key == NULL) {
        xmlSecInternalError("xmlSecMSCngAppPkcs12LoadMemory", NULL);
        xmlSecBufferFinalize(&buffer);
        return(NULL);
    }

    xmlSecBufferFinalize(&buffer);
    return(key);
}

static BOOL
xmlSecMSCngIsPrivateKeyCert(PCCERT_CONTEXT cert, BOOL isPersistentKey) {
    xmlSecAssert2(cert != NULL, FALSE);

    if (isPersistentKey) {
        /* CERT_KEY_SPEC_PROP_ID is a derived property: it returns the key spec from
         * CERT_KEY_CONTEXT_PROP_ID if that property exists, otherwise from
         * CERT_KEY_PROV_INFO_PROP_ID
         * (https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certgetcertificatecontextproperty).
         * Hence it is set for a certificate with an associated private key whether or not
         * the key is persistent, and the key handle itself is resolved later by
         * xmlSecMSCngKeyDataCertGetPrivkey(). Verified on Windows 11 (build 26200) with a
         * PKCS12_ALWAYS_CNG_KSP import: CERT_KEY_SPEC_PROP_ID is TRUE for both a persistent
         * key (dwKeySpec=AT_KEYEXCHANGE) and a PKCS12_NO_PERSIST_KEY import
         * (dwKeySpec=CERT_NCRYPT_KEY_SPEC, CERT_KEY_CONTEXT_PROP_ID set). */
        DWORD dwData = 0;
        DWORD dwDataLen = sizeof(dwData);
        return(CertGetCertificateContextProperty(cert, CERT_KEY_SPEC_PROP_ID, &dwData, &dwDataLen));
    } else {
        CERT_KEY_CONTEXT ckc;
        DWORD dwDataLen = sizeof(ckc);
        /* Only the presence of CERT_KEY_CONTEXT_PROP_ID is checked here; the CNG key
         * context it points to is validated later by xmlSecMSCngKeyDataCertGetPrivkey()
         * (which requires a CNG key spec and ckc.hNCryptKey != 0). A CAPI-only context
         * cannot arise from the CNG PKCS12 import used by this backend.
         * See https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/ns-wincrypt-cert_context_property_id */
        return(CertGetCertificateContextProperty(cert, CERT_KEY_CONTEXT_PROP_ID, &ckc, &dwDataLen));
    }
}

/**
 * @brief Reads key and certs from PKCS12 binary data.
 * @details Reads a key and all associated certificates from the PKCS12 binary data.
 * For uniformity, call #xmlSecMSCngAppKeyLoadEx instead of this function. Pass
 * in format=xmlSecKeyDataFormatPkcs12.
 *
 * @param data the key binary data.
 * @param dataSize the key binary data size.
 * @param pwd the PKCS12 password (UTF-8 encoded).
 * @param pwdCallback the password callback. Not supported by the MSCng
 * back-end and ignored; the password must be supplied via @p pwd.
 * @param pwdCallbackCtx the user context for password callback. Not supported
 * by the MSCng back-end and ignored.
 * @return pointer to the key or NULL if an error occurs.
 */
xmlSecKeyPtr
xmlSecMSCngAppPkcs12LoadMemory(
    const xmlSecByte* data, xmlSecSize dataSize,
    const char *pwd,
    void *pwdCallback, void* pwdCallbackCtx
) {
    XMLSEC_UNREFERENCED(pwdCallback);
    XMLSEC_UNREFERENCED(pwdCallbackCtx);
    CRYPT_DATA_BLOB pfx;
    xmlSecKeyPtr key = NULL;
    WCHAR* pwdWideChar = NULL;
    DWORD pwdWideCharLen = 0;
    HCERTSTORE certStore = NULL;
    xmlSecKeyDataPtr keyData = NULL;
    xmlSecKeyDataPtr privKeyData = NULL;
    PCCERT_CONTEXT cert = NULL;
    PCCERT_CONTEXT certDuplicate = NULL;
    xmlChar* keyName = NULL;
    int persistKey;
    DWORD flags;
    int ret;

    xmlSecAssert2(data != NULL, NULL);
    xmlSecAssert2(dataSize > 0, NULL);
    if(pwd == NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_DATA, NULL,
            "password is required; password callbacks are not supported by the MSCng back-end");
        return(NULL);
    }

    memset(&pfx, 0, sizeof(pfx));
    pfx.pbData = (BYTE *)data;
    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(dataSize, pfx.cbData, return(NULL), NULL);

    ret = PFXIsPFXBlob(&pfx);
    if(ret == FALSE) {
        xmlSecMSCngLastError("PFXIsPFXBlob", NULL);
        return(NULL);
    }

    pwdWideChar = xmlSecWin32ConvertUtf8ToUnicode((const xmlChar*)pwd);
    if(pwdWideChar == NULL) {
        xmlSecInternalError("xmlSecWin32ConvertUtf8ToUnicode", NULL);
        goto cleanup;
    }
    /* remember the exact wide-string size so cleanup can wipe the plaintext password */
    pwdWideCharLen = (DWORD)MultiByteToWideChar(CP_UTF8, 0, (LPCCH)pwd, -1, NULL, 0);
    if(pwdWideCharLen == 0) {
        xmlSecMSCngLastError("MultiByteToWideChar", NULL);
        goto cleanup;
    }

    ret = PFXVerifyPassword(&pfx, pwdWideChar, 0);
    if(ret == FALSE) {
        xmlSecMSCngLastError("PFXVerifyPassword", NULL);
        goto cleanup;
    }

    /* read the persist-key setting once so the import flags below and the
     * private-key predicate in the enumeration loop below use a consistent
     * value even if the global import setting were changed between the uses */
    persistKey = xmlSecImportGetPersistKey();
    flags = CRYPT_EXPORTABLE | PKCS12_ALWAYS_CNG_KSP;
    if (!persistKey) {
        flags |= PKCS12_NO_PERSIST_KEY;
    }
    certStore = PFXImportCertStore(&pfx, pwdWideChar, flags);
    if(certStore == NULL) {
        xmlSecMSCngLastError("PFXImportCertStore", NULL);
        goto cleanup;
    }

    keyData = xmlSecKeyDataCreate(xmlSecMSCngKeyDataX509Id);
    if(keyData == NULL) {
        xmlSecInternalError("xmlSecKeyDataCreate", NULL);
        goto cleanup;
    }

    /* enumerate over certificates in the store: CertEnumCertificatesInStore automatically frees the previous certificate context (see
     * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certenumcertificatesinstore) */
    while((cert = CertEnumCertificatesInStore(certStore, cert)) != NULL) {
        /* multiple private keys, use the first one */
        if ((privKeyData == NULL) && (xmlSecMSCngIsPrivateKeyCert(cert, persistKey) == TRUE)) {
            /* get key name */
            if (keyName == NULL) {
                keyName = xmlSecMSCngX509GetFriendlyNameUtf8(cert);
            }

            /* adopt private key */
            certDuplicate = CertDuplicateCertificateContext(cert);
            if (certDuplicate == NULL) {
                xmlSecMSCngLastError("CertDuplicateCertificateContext", NULL);
                goto cleanup;
            }

            privKeyData = xmlSecMSCngCertAdopt(certDuplicate, xmlSecKeyDataTypePrivate | xmlSecKeyDataTypePublic);
            if (privKeyData == NULL) {
                xmlSecInternalError("xmlSecMSCngCertAdopt", NULL);
                goto cleanup;
            }
            certDuplicate = NULL;

            /* adopt key certificate */
            certDuplicate = CertDuplicateCertificateContext(cert);
            if (certDuplicate == NULL) {
                xmlSecMSCngLastError("CertDuplicateCertificateContext", NULL);
                goto cleanup;
            }

            ret = xmlSecMSCngKeyDataX509AdoptKeyCert(keyData, certDuplicate);
            if (ret < 0) {
                xmlSecInternalError("xmlSecMSCngKeyDataX509AdoptKeyCert", NULL);
                goto cleanup;
            }
            certDuplicate = NULL;
        } else {
            /* adopt certificate */
            certDuplicate = CertDuplicateCertificateContext(cert);
            if (certDuplicate == NULL) {
                xmlSecMSCngLastError("CertDuplicateCertificateContext", NULL);
                goto cleanup;
            }

            ret = xmlSecMSCngKeyDataX509AdoptCert(keyData, certDuplicate);
            if (ret < 0) {
                xmlSecInternalError("xmlSecMSCngKeyDataX509AdoptCert", NULL);
                goto cleanup;
            }
            certDuplicate = NULL;
        }
    }

    /* at this point we should have a private key */
    if(privKeyData == NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_DATA, NULL, "private key not found in PKCS12 file");
        goto cleanup;
    }

    key = xmlSecKeyCreate();
    if(key == NULL) {
        xmlSecInternalError("xmlSecKeyCreate", NULL);
        goto cleanup;
    }

    ret = xmlSecKeySetValue(key, privKeyData);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeySetValue", NULL);
        xmlSecKeyDestroy(key);
        key = NULL;
        goto cleanup;
    }
    privKeyData = NULL;

    ret = xmlSecKeyDataListAdopt(key, keyData);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyDataListAdopt", NULL);
        xmlSecKeyDestroy(key);
        key = NULL;
        goto cleanup;
    }
    keyData = NULL;

    if (keyName != NULL) {
        ret = xmlSecKeySetName(key, keyName);
        if (ret < 0) {
            xmlSecInternalError("xmlSecKeySetName", NULL);
            xmlSecKeyDestroy(key);
            key = NULL;
            goto cleanup;
        }
    }

cleanup:
    if(pwdWideChar != NULL) {
        /* wipe the plaintext password before releasing the buffer */
        if(pwdWideCharLen > 0) {
            SecureZeroMemory(pwdWideChar, pwdWideCharLen * sizeof(WCHAR));
        }
        xmlFree(pwdWideChar);
    }
    if (keyName != NULL) {
        xmlFree(keyName);
    }
    if(keyData != NULL) {
        xmlSecKeyDataDestroy(keyData);
    }
    if(privKeyData != NULL) {
        xmlSecKeyDataDestroy(privKeyData);
    }
    if(cert != NULL) {
        CertFreeCertificateContext(cert);
    }
    if(certDuplicate != NULL) {
        CertFreeCertificateContext(certDuplicate);
    }
    if(certStore != NULL) {
        /* The private key certificate context adopted from the PKCS12 store into
         * the returned key is intentionally kept alive beyond this function, so
         * CERT_CLOSE_STORE_CHECK_FLAG cannot be used here: it always fails with
         * CRYPT_E_PENDING_CLOSE in that case (the store itself is closed either
         * way and the contexts remain valid). Key and chain certs are copies in
         * an internal memory store and do not reference this store. See
         * https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certclosestore */
        if (!CertCloseStore(certStore, 0)) {
            xmlSecMSCngLastError("CertCloseStore", NULL);
            /* the store cannot be closed; nothing else can be done here */
        }
    }
    return(key);
}

/**
 * @brief Reads a cert from a file and adds to the key store.
 * @details Reads cert from @p filename and adds to the list of trusted or known
 * untrusted certs in @p mngr.
 *
 * @param mngr the keys manager.
 * @param filename the certificate file.
 * @param format the certificate file format.
 * @param type the flag indicating whether the certificate in @p filename
 *                      is trusted or not.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecMSCngAppKeysMngrCertLoad(xmlSecKeysMngrPtr mngr, const char *filename,
                               xmlSecKeyDataFormat format,
                               xmlSecKeyDataType type) {
    xmlSecBuffer buffer;
    int ret;

    xmlSecAssert2(mngr != NULL, -1);
    xmlSecAssert2(filename != NULL, -1);
    xmlSecAssert2(format != xmlSecKeyDataFormatUnknown, -1);

    ret = xmlSecBufferInitialize(&buffer, XMLSEC_KEY_DATA_FILE_READ_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize", NULL);
        return(-1);
    }

    ret = xmlSecBufferReadFile(&buffer, filename);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferReadFile", NULL,
                             "filename=%s", xmlSecErrorsSafeString(filename));
        xmlSecBufferFinalize(&buffer);
        return(-1);
    }

    if((xmlSecBufferGetData(&buffer) == NULL) || (xmlSecBufferGetSize(&buffer) == 0)) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_DATA, NULL,
            "empty file: %s", xmlSecErrorsSafeString(filename));
        xmlSecBufferFinalize(&buffer);
        return(-1);
    }

    ret = xmlSecMSCngAppKeysMngrCertLoadMemory(mngr, xmlSecBufferGetData(&buffer),
        xmlSecBufferGetSize(&buffer), format, type);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecMSCngAppKeysMngrCertLoadMemory", NULL,
                             "filename=%s", xmlSecErrorsSafeString(filename));
        xmlSecBufferFinalize(&buffer);
        return(-1);
    }

    xmlSecBufferFinalize(&buffer);
    return(ret);
}

/**
 * @brief Reads cert from buffer and adds to the key store.
 * @details Reads cert from @p data and adds to the list of trusted or known
 * untrusted certs in @p mngr.
 *
 * @param mngr the pointer to keys manager.
 * @param data the certificate data.
 * @param dataSize the certificate data size.
 * @param format the certificate format (DER).
 * @param type the certificate type (trusted/untrusted).
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecMSCngAppKeysMngrCertLoadMemory(xmlSecKeysMngrPtr mngr, const xmlSecByte* data,
    xmlSecSize dataSize, xmlSecKeyDataFormat format, xmlSecKeyDataType type
) {
    xmlSecKeyDataStorePtr x509Store;
    PCCERT_CONTEXT pCert = NULL;
    DWORD dwDataSize;
    int ret;

    xmlSecAssert2(mngr != NULL, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(dataSize > 0, -1);
    xmlSecAssert2(format != xmlSecKeyDataFormatUnknown, -1);

    x509Store = xmlSecKeysMngrDataStoresGet(mngr, xmlSecMSCngX509StoreId);
    if(x509Store == NULL) {
        xmlSecInternalError("xmlSecKeysMngrDataStoresGet(xmlSecMSCngX509StoreId)", NULL);
        return(-1);
    }

    XMLSEC_SAFE_CAST_SIZE_TO_ULONG(dataSize,dwDataSize, return(-1), NULL);

    switch (format) {
        case xmlSecKeyDataFormatDer:
        case xmlSecKeyDataFormatCertDer:
            pCert = CertCreateCertificateContext(
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                data,
                dwDataSize);
            if(pCert == NULL) {
                xmlSecMSCngLastError("CertCreateCertificateContext", NULL);
                return(-1);
            }
            break;
        default:
            xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_FORMAT, NULL,
                "format=" XMLSEC_ENUM_FMT, XMLSEC_ENUM_CAST(format));
            return(-1);
    }

    ret = xmlSecMSCngX509StoreAdoptCert(x509Store, pCert, type);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngX509StoreAdoptCert", NULL);
        CertFreeCertificateContext(pCert);
        return(-1);
    }

    return(0);
}

/**
 * @brief Reads a CRL from a file and adds to the store.
 * @details Reads crl from @p filename and adds to the list of crls in @p mngr.
 *
 * @param mngr the keys manager.
 * @param filename the CRL file.
 * @param format the CRL file format.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecMSCngAppKeysMngrCrlLoad(xmlSecKeysMngrPtr mngr, const char *filename, xmlSecKeyDataFormat format) {
    xmlSecBuffer buffer;
    const xmlSecByte* bufferData;
    xmlSecSize bufferSize;
    int ret;

    xmlSecAssert2(mngr != NULL, -1);
    xmlSecAssert2(filename != NULL, -1);
    xmlSecAssert2(format != xmlSecKeyDataFormatUnknown, -1);

    ret = xmlSecBufferInitialize(&buffer, XMLSEC_KEY_DATA_FILE_READ_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize", NULL);
        return(-1);
    }

    ret = xmlSecBufferReadFile(&buffer, filename);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferReadFile", NULL,
                             "filename=%s", xmlSecErrorsSafeString(filename));
        xmlSecBufferFinalize(&buffer);
        return(-1);
    }

    bufferData = xmlSecBufferGetData(&buffer);
    bufferSize = xmlSecBufferGetSize(&buffer);
    if((bufferData == NULL) || (bufferSize == 0)) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_DATA, NULL,
            "empty file: %s", xmlSecErrorsSafeString(filename));
        xmlSecBufferFinalize(&buffer);
        return(-1);
    }

    ret = xmlSecMSCngAppKeysMngrCrlLoadMemory(mngr, bufferData, bufferSize, format);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecMSCngAppKeysMngrCrlLoadMemory", NULL,
                             "filename=%s", xmlSecErrorsSafeString(filename));
        xmlSecBufferFinalize(&buffer);
        return(-1);
    }

    xmlSecBufferFinalize(&buffer);
    return(ret);
}

/* Reads a CRL from raw input data for supported formats. */
static PCCRL_CONTEXT
xmlSecMSCngReadCrlFromBuffer(const xmlSecByte* data, xmlSecSize dataSize,
    xmlSecKeyDataFormat format
) {
    PCCRL_CONTEXT pCrl = NULL;

    xmlSecAssert2(data != NULL, NULL);
    xmlSecAssert2(dataSize > 0, NULL);
    xmlSecAssert2(format != xmlSecKeyDataFormatUnknown, NULL);

    switch(format) {
        case xmlSecKeyDataFormatDer:
            pCrl = xmlSecMSCngX509CrlDerRead(data, dataSize);
            if(pCrl == NULL) {
                xmlSecInternalError("xmlSecMSCngX509CrlDerRead", NULL);
                return(NULL);
            }
            break;
        case xmlSecKeyDataFormatPem:
            xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_FORMAT, NULL,
                "PEM format is not supported for CRL loading in MSCng");
            return(NULL);
        default:
            xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_FORMAT, NULL,
                "format=" XMLSEC_ENUM_FMT, XMLSEC_ENUM_CAST(format));
            return(NULL);
    }

    return(pCrl);
}

/**
 * @brief Loads and verifies a CRL from a file.
 * @details Atomically loads and verifies a CRL from @p filename.
 *
 * @param mngr the keys manager.
 * @param filename the CRL filename.
 * @param format the CRL format (DER).
 * @param keyInfoCtx the key info context for verification parameters.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecMSCngAppKeysMngrCrlLoadAndVerify(
    xmlSecKeysMngrPtr mngr,
    const char *filename,
    xmlSecKeyDataFormat format,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlSecKeyDataStorePtr x509Store;
    xmlSecBuffer buffer;
    const xmlSecByte* bufferData;
    xmlSecSize bufferSize;
    PCCRL_CONTEXT pCrl = NULL;
    int ret;
    int res = -1;

    xmlSecAssert2(mngr != NULL, -1);
    xmlSecAssert2(filename != NULL, -1);
    xmlSecAssert2(format != xmlSecKeyDataFormatUnknown, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    x509Store = xmlSecKeysMngrDataStoresGet(mngr, xmlSecMSCngX509StoreId);
    if(x509Store == NULL) {
        xmlSecInternalError("xmlSecKeysMngrDataStoresGet(xmlSecMSCngX509StoreId)", NULL);
        return(-1);
    }

    ret = xmlSecBufferInitialize(&buffer, XMLSEC_KEY_DATA_FILE_READ_INIT_BUF_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize", NULL);
        return(-1);
    }

    ret = xmlSecBufferReadFile(&buffer, filename);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferReadFile", NULL, "filename=%s", xmlSecErrorsSafeString(filename));
        goto done;
    }

    bufferData = xmlSecBufferGetData(&buffer);
    bufferSize = xmlSecBufferGetSize(&buffer);
    if((bufferData == NULL) || (bufferSize == 0)) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_DATA, NULL, "empty file: %s", xmlSecErrorsSafeString(filename));
        goto done;
    }

    pCrl = xmlSecMSCngReadCrlFromBuffer(bufferData, bufferSize, format);
    if(pCrl == NULL) {
        xmlSecInternalError2("xmlSecMSCngReadCrlFromBuffer", NULL, "filename=%s", xmlSecErrorsSafeString(filename));
        goto done;
    }

    ret = xmlSecMSCngX509StoreVerifyCrl(x509Store, pCrl, keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecMSCngX509StoreVerifyCrl", NULL, "filename=%s", xmlSecErrorsSafeString(filename));
        goto done;
    } else if(ret != 1) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_DATA, NULL, "filename=%s", xmlSecErrorsSafeString(filename));
        goto done;
    }

    ret = xmlSecMSCngX509StoreAdoptCrl(x509Store, pCrl);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecMSCngX509StoreAdoptCrl", NULL, "filename=%s", xmlSecErrorsSafeString(filename));
        goto done;
    }
    pCrl = NULL; /* owned by the store now */

    res = 0;
done:
    if(pCrl != NULL) {
        CertFreeCRLContext(pCrl);
    }
    xmlSecBufferFinalize(&buffer);
    return(res);
}

/**
 * @brief Reads a CRL from memory and adds to the store.
 * @details Reads crl from @p data and adds to the list of crls in @p mngr.
 *
 * @param mngr the pointer to keys manager.
 * @param data the CRL data.
 * @param dataSize the CRL data size.
 * @param format the CRL format (DER).
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecMSCngAppKeysMngrCrlLoadMemory(xmlSecKeysMngrPtr mngr, const xmlSecByte* data, xmlSecSize dataSize, xmlSecKeyDataFormat format) {
    xmlSecKeyDataStorePtr x509Store;
    PCCRL_CONTEXT pCrl = NULL;
    int ret;

    xmlSecAssert2(mngr != NULL, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(dataSize > 0, -1);
    xmlSecAssert2(format != xmlSecKeyDataFormatUnknown, -1);

    x509Store = xmlSecKeysMngrDataStoresGet(mngr, xmlSecMSCngX509StoreId);
    if(x509Store == NULL) {
        xmlSecInternalError("xmlSecKeysMngrDataStoresGet(xmlSecMSCngX509StoreId)", NULL);
        return(-1);
    }

    pCrl = xmlSecMSCngReadCrlFromBuffer(data, dataSize, format);
    if(pCrl == NULL) {
        xmlSecInternalError("xmlSecMSCngReadCrlFromBuffer", NULL);
        return(-1);
    }

    ret = xmlSecMSCngX509StoreAdoptCrl(x509Store, pCrl);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngX509StoreAdoptCrl", NULL);
        CertFreeCRLContext(pCrl);
        return(-1);
    }

    return(0);
}


#endif /* XMLSEC_NO_X509 */

/**
 * @brief Initializes the default key manager for MSCng.
 * @details Initializes @p mngr with the MSCng keys store #xmlSecMSCngKeysStoreId
 * and the default MSCng crypto key data stores.
 *
 * @param mngr the pointer to keys manager.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecMSCngAppDefaultKeysMngrInit(xmlSecKeysMngrPtr mngr) {
    int ret;

    xmlSecAssert2(mngr != NULL, -1);

    /* create MSCng keys store if needed */
    if(xmlSecKeysMngrGetKeysStore(mngr) == NULL) {
        xmlSecKeyStorePtr keysStore;

        keysStore = xmlSecKeyStoreCreate(xmlSecMSCngKeysStoreId);
        if(keysStore == NULL) {
            xmlSecInternalError("xmlSecKeyStoreCreate(xmlSecMSCngKeysStoreId)", NULL);
            return(-1);
        }

        ret = xmlSecKeysMngrAdoptKeysStore(mngr, keysStore);
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeysMngrAdoptKeysStore", NULL);
            xmlSecKeyStoreDestroy(keysStore);
            return(-1);
        }
    }

    ret = xmlSecMSCngKeysMngrInit(mngr);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeysMngrInit", NULL);
        return(-1);
    }

    mngr->getKey = xmlSecKeysMngrGetKey;
    return(0);
}

/**
 * @brief Adds @p key to the keys manager.
 * @details Adds @p key to the keys manager @p mngr created with #xmlSecMSCngAppDefaultKeysMngrInit
 * function.
 *
 * @param mngr the pointer to keys manager.
 * @param key the pointer to key.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecMSCngAppDefaultKeysMngrAdoptKey(xmlSecKeysMngrPtr mngr, xmlSecKeyPtr key) {
    xmlSecKeyStorePtr store;
    int ret;

    xmlSecAssert2(mngr != NULL, -1);
    xmlSecAssert2(key != NULL, -1);

    store = xmlSecKeysMngrGetKeysStore(mngr);
    if(store == NULL) {
        xmlSecInternalError("xmlSecKeysMngrGetKeysStore", NULL);
        return(-1);
    }

    ret = xmlSecMSCngKeysStoreAdoptKey(store, key);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMSCngKeysStoreAdoptKey", NULL);
        return(-1);
    }

    return(0);
}

/**
 * @brief Verifies @p key using the keys manager.
 * @details Verifies @p key with the keys manager @p mngr created with #xmlSecMSCngAppDefaultKeysMngrInit
 * function:
 * - Checks that the key certificate is present
 * - Checks that the key certificate is valid
 *
 * @param mngr the pointer to keys manager.
 * @param key the pointer to key.
 * @param keyInfoCtx the key info context for verification.
 * @return 1 if key is verified, 0 otherwise, or a negative value if an error occurs.
 */
int
xmlSecMSCngAppDefaultKeysMngrVerifyKey(xmlSecKeysMngrPtr mngr, xmlSecKeyPtr key, xmlSecKeyInfoCtxPtr keyInfoCtx) {
#ifndef XMLSEC_NO_X509
    xmlSecKeyDataStorePtr x509Store;

    xmlSecAssert2(mngr != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    x509Store = xmlSecKeysMngrDataStoresGet(mngr, xmlSecMSCngX509StoreId);
    if (x509Store == NULL) {
        xmlSecInternalError("xmlSecKeysMngrDataStoresGet(xmlSecMSCngX509StoreId)", NULL);
        return(-1);
    }

    return(xmlSecMSCngX509StoreVerifyKey(x509Store, key, keyInfoCtx));

#else  /* XMLSEC_NO_X509 */

    xmlSecAssert2(mngr != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    xmlSecNotImplementedError("X509 support is disabled during compilation");
    return(-1);

#endif /* XMLSEC_NO_X509 */
}

/**
 * @brief Loads the XML keys file into the keys manager.
 * @details Loads XML keys file from @p uri to the keys manager @p mngr created
 * with #xmlSecMSCngAppDefaultKeysMngrInit function.
 *
 * @param mngr the pointer to keys manager.
 * @param uri the uri.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecMSCngAppDefaultKeysMngrLoad(xmlSecKeysMngrPtr mngr, const char* uri) {
    xmlSecKeyStorePtr store;
    int ret;

    xmlSecAssert2(mngr != NULL, -1);
    xmlSecAssert2(uri != NULL, -1);

    store = xmlSecKeysMngrGetKeysStore(mngr);
    if(store == NULL) {
        xmlSecInternalError("xmlSecKeysMngrGetKeysStore", NULL);
        return(-1);
    }

    ret = xmlSecMSCngKeysStoreLoad(store, uri, mngr);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecMSCngKeysStoreLoad", NULL, "uri=%s",
            xmlSecErrorsSafeString(uri));
        return(-1);
    }

    return(0);
}

/**
 * @brief Saves keys from @p mngr to XML keys file.
 * @param mngr the pointer to keys manager.
 * @param filename the destination filename.
 * @param type the type of keys to save (public/private/symmetric).
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecMSCngAppDefaultKeysMngrSave(xmlSecKeysMngrPtr mngr, const char* filename, xmlSecKeyDataType type) {
    xmlSecKeyStorePtr store;
    int ret;

    xmlSecAssert2(mngr != NULL, -1);
    xmlSecAssert2(filename != NULL, -1);

    store = xmlSecKeysMngrGetKeysStore(mngr);
    if(store == NULL) {
        xmlSecInternalError("xmlSecKeysMngrGetKeysStore", NULL);
        return(-1);
    }

    ret = xmlSecMSCngKeysStoreSave(store, filename, type);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecMSCngKeysStoreSave", NULL, "filename=%s",
            xmlSecErrorsSafeString(filename));
        return(-1);
    }

    return(0);
}

/**
 * @brief Gets default password callback.
 *
 * @return default password callback.
 */
void*
xmlSecMSCngAppGetDefaultPwdCallback(void) {
    /* The MSCng backend does not support password callbacks; the password (if any)
     * must be supplied explicitly via the pwd parameter of the load functions. */
    return(NULL);
}
