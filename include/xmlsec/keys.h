/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_KEYS_H
#define XMLSEC_KEYS_H

/**
 * @defgroup xmlsec_core_keys Keys
 * @ingroup xmlsec_core
 * @brief Key objects and key management.
 * @{
 */

#include <stdio.h>
#include <time.h>

#include <xmlsec/exports.h>
#include <xmlsec/xmlsec.h>
#include <xmlsec/keysdata.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/******************************************************************************
 *
 * xmlSecKeyUsage
 *
 *****************************************************************************/

/**
 * @brief The key usage.
 */
typedef unsigned int                    xmlSecKeyUsage;

/**
 * xmlSecKeyUsageUnknown:
 *
 * Unknown key usage.
 */
#define xmlSecKeyUsageUnknown           0x00000000

/**
 * @brief Key for signing.
 */
#define xmlSecKeyUsageSign              0x00000001

/**
 * @brief Key for signature verification.
 */
#define xmlSecKeyUsageVerify            0x00000002

/**
 * @brief An encryption key.
 */
#define xmlSecKeyUsageEncrypt           0x00000004

/**
 * @brief A decryption key.
 */
#define xmlSecKeyUsageDecrypt           0x00000008

/**
 * @brief Deprecated. The key is used for key exchange.
 */
#define xmlSecKeyUsageKeyExchange       0x00000010

/**
 * @brief The key is used for key derivation.
 */
#define xmlSecKeyUsageKeyDerive         0x00000020

/**
 * @brief The key is used for key agreement.
 */
#define xmlSecKeyUsageKeyAgreement      0x00000040

/**
 * @brief The key is used for key encapsulation (KEM).
 */
#define xmlSecKeyUsageKeyEncapsulate    0x00000080

/**
 * @brief Key can be used in any way.
 */
#define xmlSecKeyUsageAny               0xFFFFFFFF


/******************************************************************************
 *
 * xmlSecKeyReq
 *
 *****************************************************************************/


XMLSEC_EXPORT xmlSecKeyReqPtr   xmlSecKeyReqCreate     (void);
XMLSEC_EXPORT void              xmlSecKeyReqDestroy    (xmlSecKeyReqPtr keyReq);
XMLSEC_EXPORT void              xmlSecKeyReqReset      (xmlSecKeyReqPtr keyReq);
XMLSEC_EXPORT int               xmlSecKeyReqCopy       (xmlSecKeyReqPtr dst,
                                                        xmlSecKeyReqPtr src);

/* field accessors (the xmlSecKeyReq struct itself is defined in the private header) */
XMLSEC_EXPORT xmlSecKeyDataId   xmlSecKeyReqGetKeyId         (xmlSecKeyReqPtr keyReq);
XMLSEC_EXPORT int               xmlSecKeyReqSetKeyId         (xmlSecKeyReqPtr keyReq,
                                                              xmlSecKeyDataId keyId);
XMLSEC_EXPORT xmlSecKeyDataType xmlSecKeyReqGetKeyType       (xmlSecKeyReqPtr keyReq);
XMLSEC_EXPORT int               xmlSecKeyReqSetKeyType       (xmlSecKeyReqPtr keyReq,
                                                              xmlSecKeyDataType keyType);
XMLSEC_EXPORT xmlSecKeyUsage    xmlSecKeyReqGetKeyUsage      (xmlSecKeyReqPtr keyReq);
XMLSEC_EXPORT int               xmlSecKeyReqSetKeyUsage      (xmlSecKeyReqPtr keyReq,
                                                              xmlSecKeyUsage keyUsage);
XMLSEC_EXPORT xmlSecSize        xmlSecKeyReqGetKeyBitsSize   (xmlSecKeyReqPtr keyReq);
XMLSEC_EXPORT int               xmlSecKeyReqSetKeyBitsSize   (xmlSecKeyReqPtr keyReq,
                                                              xmlSecSize keyBitsSize);

XMLSEC_EXPORT int               xmlSecKeyReqMatchKey   (xmlSecKeyReqPtr keyReq,
                                                        xmlSecKeyPtr key);
XMLSEC_EXPORT int               xmlSecKeyReqMatchKeyValue(xmlSecKeyReqPtr keyReq,
                                                         xmlSecKeyDataPtr value);
XMLSEC_EXPORT void              xmlSecKeyReqDebugDump   (xmlSecKeyReqPtr keyReq,
                                                         FILE* output);
XMLSEC_EXPORT void              xmlSecKeyReqDebugXmlDump(xmlSecKeyReqPtr keyReq,
                                                         FILE* output);

/******************************************************************************
 *
 * xmlSecKey
 *
 *****************************************************************************/

XMLSEC_EXPORT xmlSecKeyPtr      xmlSecKeyCreate         (void);
XMLSEC_EXPORT void              xmlSecKeyDestroy        (xmlSecKeyPtr key);
XMLSEC_EXPORT void              xmlSecKeyClear          (xmlSecKeyPtr key);
XMLSEC_EXPORT xmlSecKeyPtr      xmlSecKeyDuplicate      (xmlSecKeyPtr key);
XMLSEC_EXPORT int               xmlSecKeyCopy           (xmlSecKeyPtr keyDst,
                                                         xmlSecKeyPtr keySrc);
XMLSEC_EXPORT int               xmlSecKeySwap           (xmlSecKeyPtr key1,
                                                         xmlSecKeyPtr key2);
XMLSEC_EXPORT xmlSecKeyPtr      xmlSecKeyGenerate       (xmlSecKeyDataId dataId,
                                                         xmlSecSize sizeBits,
                                                         xmlSecKeyDataType type);
XMLSEC_EXPORT const xmlChar*    xmlSecKeyGetName        (xmlSecKeyPtr key);
XMLSEC_EXPORT int               xmlSecKeySetName        (xmlSecKeyPtr key,
                                                         const xmlChar* name);
XMLSEC_EXPORT int               xmlSecKeySetNameEx      (xmlSecKeyPtr key,
                                                         const xmlChar* name,
                                                         xmlSecSize nameSize);
XMLSEC_EXPORT xmlSecKeyDataType xmlSecKeyGetType        (xmlSecKeyPtr key);

/* field accessors (the xmlSecKey struct itself is defined in the private header) */
XMLSEC_EXPORT xmlSecKeyUsage    xmlSecKeyGetUsage           (xmlSecKeyPtr key);
XMLSEC_EXPORT int               xmlSecKeySetUsage           (xmlSecKeyPtr key,
                                                             xmlSecKeyUsage usage);
XMLSEC_EXPORT time_t            xmlSecKeyGetNotValidBefore  (xmlSecKeyPtr key);
XMLSEC_EXPORT int               xmlSecKeySetNotValidBefore  (xmlSecKeyPtr key,
                                                             time_t notValidBefore);
XMLSEC_EXPORT time_t            xmlSecKeyGetNotValidAfter   (xmlSecKeyPtr key);
XMLSEC_EXPORT int               xmlSecKeySetNotValidAfter   (xmlSecKeyPtr key,
                                                             time_t notValidAfter);

XMLSEC_EXPORT xmlSecKeyDataPtr  xmlSecKeyGetValue       (xmlSecKeyPtr key);
XMLSEC_EXPORT int               xmlSecKeySetValue       (xmlSecKeyPtr key,
                                                         xmlSecKeyDataPtr value);
XMLSEC_EXPORT int               xmlSecKeyCheckAndSetValue
                                                        (xmlSecKeyPtr key,
                                                         xmlSecKeyDataPtr value,
                                                         xmlSecKeyReqPtr keyReq);

XMLSEC_EXPORT xmlSecSize        xmlSecKeyGetSize        (xmlSecKeyPtr key);


XMLSEC_EXPORT int               xmlSecKeyMatch          (xmlSecKeyPtr key,
                                                         const xmlChar* name,
                                                         xmlSecKeyReqPtr keyReq);

XMLSEC_EXPORT xmlSecKeyPtr      xmlSecKeyReadBuffer     (xmlSecKeyDataId dataId,
                                                         xmlSecBufferPtr buffer);
XMLSEC_EXPORT xmlSecKeyPtr      xmlSecKeyReadBinaryFile (xmlSecKeyDataId dataId,
                                                         const char* filename);
XMLSEC_EXPORT xmlSecKeyPtr      xmlSecKeyReadMemory     (xmlSecKeyDataId dataId,
                                                         const xmlSecByte* data,
                                                         xmlSecSize dataSize);

XMLSEC_EXPORT xmlSecKeyDataPtr  xmlSecKeyDataListGet    (xmlSecKeyPtr key,
                                                         xmlSecKeyDataId dataId);
XMLSEC_EXPORT xmlSecKeyDataPtr  xmlSecKeyDataListEnsure (xmlSecKeyPtr key,
                                                         xmlSecKeyDataId dataId);
XMLSEC_EXPORT int               xmlSecKeyDataListAdopt  (xmlSecKeyPtr key,
                                                         xmlSecKeyDataPtr data);
XMLSEC_EXPORT xmlSecSize        xmlSecKeyDataListGetSize(xmlSecKeyPtr key);
XMLSEC_EXPORT xmlSecKeyDataPtr  xmlSecKeyDataListGetAt  (xmlSecKeyPtr key,
                                                         xmlSecSize pos);

XMLSEC_EXPORT void              xmlSecKeyDebugDump      (xmlSecKeyPtr key,
                                                         FILE* output);
XMLSEC_EXPORT void              xmlSecKeyDebugXmlDump   (xmlSecKeyPtr key,
                                                         FILE* output);




#ifdef __cplusplus
}
#endif /* __cplusplus */

/** @} */ /* xmlsec_core_keys */

#endif /* XMLSEC_KEYS_H */
