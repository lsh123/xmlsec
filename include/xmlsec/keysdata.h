/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_KEYSDATA_H
#define XMLSEC_KEYSDATA_H

/**
 * @defgroup xmlsec_core_keysdata Key Data
 * @ingroup xmlsec_core
 * @brief Key data containers and key-data processing.
 * @{
 */

#include <stdio.h>

#include <libxml/tree.h>

#include <xmlsec/exports.h>
#include <xmlsec/xmlsec.h>
#include <xmlsec/buffer.h>
#include <xmlsec/private/list.h>
#include <xmlsec/x509.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/******************************************************************************
 *
 * Forward declarations
 *
 *****************************************************************************/
/**
 * @brief Pointer to #xmlSecKeyDataKlass.
 */
typedef const struct _xmlSecKeyDataKlass                *xmlSecKeyDataId;
/**
 * @brief Pointer to #xmlSecKeyDataStoreKlass.
 */
typedef const struct _xmlSecKeyDataStoreKlass           *xmlSecKeyDataStoreId;

/**
 * @brief The "unknown" id.
 */
#define xmlSecKeyDataIdUnknown                  ((xmlSecKeyDataId)NULL)

/**
 * @brief The "unknown" id.
 */
#define xmlSecKeyDataStoreIdUnknown             ((xmlSecKeyDataStoreId)NULL)



/******************************************************************************
 *
 * xmlSecKeyDataUsage
 *
 *****************************************************************************/
/**
 * @brief The key data usage bitmask.
 * @details The bitmask that determines possible key data usage.
 */
typedef unsigned int                                    xmlSecKeyDataUsage;

/**
 * @brief The key data usage is unknown.
 */
#define xmlSecKeyDataUsageUnknown                       0x0000

/**
 * @brief The key data can be read from a KeyInfo child.
 * @details The key data could be read from a &lt;dsig:KeyInfo/&gt; child.
 */
#define xmlSecKeyDataUsageKeyInfoNodeRead               0x0001

/**
 * @brief The key data can be written to a KeyInfo child.
 * @details The key data could be written to a &lt;dsig:KeyInfo/&gt; child.
 */
#define xmlSecKeyDataUsageKeyInfoNodeWrite              0x0002

/**
 * @brief The key data can be read from a KeyValue child.
 * @details The key data could be read from a &lt;dsig:KeyValue/&gt; child.
 */
#define xmlSecKeyDataUsageKeyValueNodeRead              0x0004

/**
 * @brief The key data can be written to a KeyValue child.
 * @details The key data could be written to a &lt;dsig:KeyValue/&gt; child.
 */
#define xmlSecKeyDataUsageKeyValueNodeWrite             0x0008

/**
 * @brief The key data can be retrieved via RetrievalMethod in XML format.
 * @details The key data could be retrieved using &lt;dsig:RetrievalMethod/&gt; node
 * in XML format.
 */
#define xmlSecKeyDataUsageRetrievalMethodNodeXml        0x0010

/**
 * @brief The key data can be retrieved via RetrievalMethod in binary format.
 * @details The key data could be retrieved using &lt;dsig:RetrievalMethod/&gt; node
 * in binary format.
 */
#define xmlSecKeyDataUsageRetrievalMethodNodeBin        0x0020

/**
 * @brief The key data could be read from a file.
 */
#define xmlSecKeyDataUsageReadFromFile                  0x0040

/**
 * @brief Any key data usage.
 */
#define xmlSecKeyDataUsageAny                           0xFFFF

/**
 * @brief The key data can be read and written from/to a KeyInfo child.
 * @details The key data could be read and written from/to a &lt;dsig:KeyInfo/&gt; child.
 */
#define xmlSecKeyDataUsageKeyInfoNode                   \
        (xmlSecKeyDataUsageKeyInfoNodeRead | xmlSecKeyDataUsageKeyInfoNodeWrite)

/**
 * @brief The key data can be read and written from/to a KeyValue child.
 * @details The key data could be read and written from/to a &lt;dsig:KeyValue/&gt; child.
 */
#define xmlSecKeyDataUsageKeyValueNode                  \
        (xmlSecKeyDataUsageKeyValueNodeRead | xmlSecKeyDataUsageKeyValueNodeWrite)

/**
 * @brief The key data can be retrieved via RetrievalMethod in any format.
 * @details The key data could be retrieved using &lt;dsig:RetrievalMethod/&gt; node
 * in any format.
 */
#define xmlSecKeyDataUsageRetrievalMethodNode           \
        (xmlSecKeyDataUsageRetrievalMethodNodeXml | xmlSecKeyDataUsageRetrievalMethodNodeBin)

/******************************************************************************
 *
 * xmlSecKeyDataType
 *
 *****************************************************************************/
/**
 * @brief The key data type.
 * @details The key data type (public/private, session/permanent, etc.).
 */
typedef unsigned int                            xmlSecKeyDataType;

/**
 * @brief The key data type is unknown (same as none).
 * @details The key data type is unknown (same as #xmlSecKeyDataTypeNone).
 */
#define xmlSecKeyDataTypeUnknown                        0x0000

/**
 * @brief The key data type is none (same as unknown).
 * @details The key data type is none (same as #xmlSecKeyDataTypeUnknown).
 */
#define xmlSecKeyDataTypeNone                           xmlSecKeyDataTypeUnknown

/**
 * @brief The key data contains a public key.
 */
#define xmlSecKeyDataTypePublic                         0x0001

/**
 * @brief The key data contains a private key.
 */
#define xmlSecKeyDataTypePrivate                        0x0002

/**
 * @brief The key data contains a symmetric key.
 */
#define xmlSecKeyDataTypeSymmetric                      0x0004

/**
 * @brief The key data contains a session (one-time) key.
 * @details The key data contains a session key (one-time key, not stored in keys manager).
 */
#define xmlSecKeyDataTypeSession                        0x0008

/**
 * @brief The key data contains a permanent key.
 * @details The key data contains a permanent key (stored in keys manager).
 */
#define xmlSecKeyDataTypePermanent                      0x0010

/**
 * @brief The key data is trusted.
 */
#define xmlSecKeyDataTypeTrusted                        0x0100

/**
 * @brief Any key data.
 */
#define xmlSecKeyDataTypeAny                            0xFFFF

/******************************************************************************
 *
 * xmlSecKeyDataFormat
 *
 *****************************************************************************/
/**
 * @brief The key data format (binary, DER, PEM, etc.).
 */
typedef enum {
    xmlSecKeyDataFormatUnknown = 0,  /**< the key data format is unknown. */
    xmlSecKeyDataFormatBinary,  /**< the binary key data. */
    xmlSecKeyDataFormatPem,  /**< the PEM key data (cert or public/private key). */
    xmlSecKeyDataFormatDer,  /**< the DER key data (cert or public/private key). */
    xmlSecKeyDataFormatPkcs8Pem,  /**< the PKCS8 PEM private key. */
    xmlSecKeyDataFormatPkcs8Der,  /**< the PKCS8 DER private key. */
    xmlSecKeyDataFormatPkcs12,  /**< the PKCS12 format (bag of keys and certs). */
    xmlSecKeyDataFormatCertPem,  /**< the PEM cert. */
    xmlSecKeyDataFormatCertDer,  /**< the DER cert. */
    xmlSecKeyDataFormatEngine,  /**< the crypto engine (e.g. OpenSSL ENGINE). */
    xmlSecKeyDataFormatStore  /**< the crypto store (e.g. OpenSSL ossl_store). */
} xmlSecKeyDataFormat;

/******************************************************************************
 *
 * Global xmlSecKeyDataIds methods
 *
 *****************************************************************************/
XMLSEC_EXPORT xmlSecPtrListPtr  xmlSecKeyDataIdsGet             (void);
XMLSEC_EXPORT xmlSecKeyDataId*  xmlSecKeyDataIdsGetEnabled      (void);
XMLSEC_EXPORT int               xmlSecKeyDataIdsInit            (void);
XMLSEC_EXPORT void              xmlSecKeyDataIdsShutdown        (void);
XMLSEC_EXPORT int               xmlSecKeyDataIdsRegisterDefault (void);
XMLSEC_EXPORT int               xmlSecKeyDataIdsRegister        (xmlSecKeyDataId id);
XMLSEC_EXPORT int               xmlSecKeyDataIdsRegisterDisabled(xmlSecKeyDataId id);
XMLSEC_EXPORT xmlSecKeyDataId   xmlSecKeyDataIdsFindEnabledByNode
                                                                (const xmlChar* nodeName,
                                                                 const xmlChar* nodeNs,
                                                                 xmlSecKeyDataUsage usage);
XMLSEC_EXPORT xmlSecKeyDataId   xmlSecKeyDataIdsFindEnabledByHref
                                                                (const xmlChar* href,
                                                                 xmlSecKeyDataUsage usage);
XMLSEC_EXPORT xmlSecKeyDataId   xmlSecKeyDataIdsFindByName      (const xmlChar* name,
                                                                 xmlSecKeyDataUsage usage);


/******************************************************************************
 *
 * xmlSecKeyData
 *
 *****************************************************************************/
XMLSEC_EXPORT xmlSecKeyDataPtr  xmlSecKeyDataCreate             (xmlSecKeyDataId id);
XMLSEC_EXPORT xmlSecKeyDataPtr  xmlSecKeyDataDuplicate          (xmlSecKeyDataPtr data);
XMLSEC_EXPORT void              xmlSecKeyDataDestroy            (xmlSecKeyDataPtr data);
XMLSEC_EXPORT int               xmlSecKeyDataGenerate           (xmlSecKeyDataPtr data,
                                                                 xmlSecSize sizeBits,
                                                                 xmlSecKeyDataType type);
XMLSEC_EXPORT xmlSecKeyDataType xmlSecKeyDataGetType            (xmlSecKeyDataPtr data);
XMLSEC_EXPORT xmlSecSize        xmlSecKeyDataGetSize            (xmlSecKeyDataPtr data);

XMLSEC_EXPORT void              xmlSecKeyDataDebugDump          (xmlSecKeyDataPtr data,
                                                                  FILE* output);
XMLSEC_EXPORT void              xmlSecKeyDataDebugXmlDump       (xmlSecKeyDataPtr data,
                                                                  FILE* output);

XMLSEC_EXPORT int               xmlSecKeyDataXmlRead            (xmlSecKeyDataId id,
                                                                 xmlSecKeyPtr key,
                                                                 xmlNodePtr node,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int               xmlSecKeyDataXmlWrite           (xmlSecKeyDataId id,
                                                                 xmlSecKeyPtr key,
                                                                 xmlNodePtr node,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);

XMLSEC_EXPORT int               xmlSecKeyDataBinRead            (xmlSecKeyDataId id,
                                                                 xmlSecKeyPtr key,
                                                                 const xmlSecByte* buf,
                                                                 xmlSecSize bufSize,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);

XMLSEC_EXPORT int               xmlSecKeyDataBinWrite           (xmlSecKeyDataId id,
                                                                 xmlSecKeyPtr key,
                                                                 xmlSecByte** buf,
                                                                 xmlSecSize* bufSize,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);


/******************************************************************************
 *
 * Key Data list
 *
 *****************************************************************************/
/**
 * @brief The key data list klass id.
 */
#define xmlSecKeyDataListId     xmlSecKeyDataListGetKlass()
XMLSEC_EXPORT xmlSecPtrListId   xmlSecKeyDataListGetKlass       (void);

/******************************************************************************
 *
 * Key Data Ids list
 *
 *****************************************************************************/
/**
 * @brief The key data ids list klass id.
 */
#define xmlSecKeyDataIdListId   xmlSecKeyDataIdListGetKlass()
XMLSEC_EXPORT xmlSecPtrListId   xmlSecKeyDataIdListGetKlass     (void);
XMLSEC_EXPORT int               xmlSecKeyDataIdListFind         (xmlSecPtrListPtr list,
                                                                 xmlSecKeyDataId dataId);
XMLSEC_EXPORT XMLSEC_DEPRECATED xmlSecKeyDataId xmlSecKeyDataIdListFindByNode
                                                                (xmlSecPtrListPtr list,
                                                                 const xmlChar* nodeName,
                                                                 const xmlChar* nodeNs,
                                                                 xmlSecKeyDataUsage usage);
XMLSEC_EXPORT XMLSEC_DEPRECATED xmlSecKeyDataId   xmlSecKeyDataIdListFindByHref
                                                                (xmlSecPtrListPtr list,
                                                                 const xmlChar* href,
                                                                 xmlSecKeyDataUsage usage);
XMLSEC_EXPORT XMLSEC_DEPRECATED xmlSecKeyDataId   xmlSecKeyDataIdListFindByName
                                                                (xmlSecPtrListPtr list,
                                                                 const xmlChar* name,
                                                                 xmlSecKeyDataUsage usage);
XMLSEC_EXPORT void              xmlSecKeyDataIdListDebugDump    (xmlSecPtrListPtr list,
                                                                 FILE* output);
XMLSEC_EXPORT void              xmlSecKeyDataIdListDebugXmlDump (xmlSecPtrListPtr list,
                                                                 FILE* output);


/******************************************************************************
 *
 * xmlSecKeyDataStore
 *
 *****************************************************************************/
XMLSEC_EXPORT xmlSecKeyDataStorePtr xmlSecKeyDataStoreCreate    (xmlSecKeyDataStoreId id);
XMLSEC_EXPORT void              xmlSecKeyDataStoreDestroy       (xmlSecKeyDataStorePtr store);

/******************************************************************************
 *
 * Key Data Store list
 *
 *****************************************************************************/
/**
 * @brief The key data store list id (klass).
 */
#define xmlSecKeyDataStorePtrListId     xmlSecKeyDataStorePtrListGetKlass()
XMLSEC_EXPORT xmlSecPtrListId   xmlSecKeyDataStorePtrListGetKlass       (void);

/******************************************************************************
 *
 * Key import
 *
 *****************************************************************************/
XMLSEC_EXPORT void              xmlSecImportSetPersistKey               (void);
XMLSEC_EXPORT int               xmlSecImportGetPersistKey               (void);


/******************************************************************************
 *
 * DEPRECATED
 *
 *****************************************************************************/
XMLSEC_EXPORT XMLSEC_DEPRECATED const xmlChar*    xmlSecKeyDataGetIdentifier      (xmlSecKeyDataPtr data);

/******************************************************************************
 *
 * Core key data classes (key name, etc.)
 *
 *****************************************************************************/
/**
 * @brief The dsig:KeyName processing class.
 */
#define xmlSecKeyDataNameId             xmlSecKeyDataNameGetKlass()
XMLSEC_EXPORT xmlSecKeyDataId           xmlSecKeyDataNameGetKlass       (void);

/**
 * @brief The dsig:KeyValue processing class.
 */
#define xmlSecKeyDataValueId            xmlSecKeyDataValueGetKlass()
XMLSEC_EXPORT xmlSecKeyDataId           xmlSecKeyDataValueGetKlass      (void);

/**
 * @brief The dsig:RetrievalMethod processing class.
 */
#define xmlSecKeyDataRetrievalMethodId  xmlSecKeyDataRetrievalMethodGetKlass()
XMLSEC_EXPORT xmlSecKeyDataId           xmlSecKeyDataRetrievalMethodGetKlass(void);

/**
 * @brief The dsig11:KeyInfoReference processing class.
 */
#define xmlSecKeyDataKeyInfoReferenceId xmlSecKeyDataKeyInfoReferenceGetKlass()
XMLSEC_EXPORT xmlSecKeyDataId           xmlSecKeyDataKeyInfoReferenceGetKlass(void);

#ifndef XMLSEC_NO_XMLENC
/**
 * @brief The enc:EncryptedKey element processing class.
 */
#define xmlSecKeyDataEncryptedKeyId     xmlSecKeyDataEncryptedKeyGetKlass()
XMLSEC_EXPORT xmlSecKeyDataId           xmlSecKeyDataEncryptedKeyGetKlass(void);

/**
 * @brief The enc:AgreementMethod processing class.
 */
#define xmlSecKeyDataAgreementMethodId  xmlSecKeyDataAgreementMethodGetKlass()
XMLSEC_EXPORT xmlSecKeyDataId           xmlSecKeyDataAgreementMethodGetKlass(void);

/**
 * @brief The enc11:DerivedKey processing class.
 */
#define xmlSecKeyDataDerivedKeyId       xmlSecKeyDataDerivedKeyGetKlass()
XMLSEC_EXPORT xmlSecKeyDataId           xmlSecKeyDataDerivedKeyGetKlass(void);
#endif /* XMLSEC_NO_XMLENC */

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** @} */ /* xmlsec_core_keysdata */

#endif /* XMLSEC_KEYSDATA_H */
