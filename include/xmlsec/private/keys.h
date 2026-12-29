/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_PRIVATE_KEYS_H
#define XMLSEC_PRIVATE_KEYS_H

/* Private file warning */
#ifndef XMLSEC_ALLOW_PRIVATE_HEADERS
#ifndef XMLSEC_PRIVATE
#pragma message("This file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries. The API in this file is unstable and subject to change without notice.")
#endif /* XMLSEC_PRIVATE */
#endif /* XMLSEC_ALLOW_PRIVATE_HEADERS */

#include <time.h>

#include <xmlsec/keys.h>
#include <xmlsec/private/list.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/******************************************************************************
 *
 * xmlSecKeyReq - what key are we looking for?
 *
 *****************************************************************************/
/**
 * @brief The key requirements information.
 */
typedef struct _xmlSecKeyReq {
    xmlSecKeyDataId             keyId;  /**< the desired key data value klass. */
    xmlSecKeyDataType           keyType;  /**< the desired key type. */
    xmlSecKeyUsage              keyUsage;  /**< the desired key usage. */
    xmlSecSize                  keyBitsSize;  /**< the desired key size (in bits!). */
} xmlSecKeyReq;

XMLSEC_EXPORT int       xmlSecKeyReqInitialize                  (xmlSecKeyReqPtr keyReq);
XMLSEC_EXPORT void      xmlSecKeyReqFinalize                    (xmlSecKeyReqPtr keyReq);

/******************************************************************************
 *
 * xmlSecKey
 *
 *****************************************************************************/
/**
 * @brief The key.
 */
typedef struct _xmlSecKey {
    xmlChar*                            name;  /**< the key name. */
    xmlSecKeyDataPtr                    value;  /**< the key value. */
    xmlSecPtrListPtr                    dataList;  /**< the key data list. */
    xmlSecKeyUsage                      usage;  /**< the key usage. */
    time_t                              notValidBefore;  /**< the start of the key validity interval. */
    time_t                              notValidAfter;  /**< the end of the key validity interval. */
} xmlSecKey;

XMLSEC_EXPORT xmlSecKeyPtr      xmlSecKeyGenerateByName (const xmlChar* name,
                                                         xmlSecSize sizeBits,
                                                         xmlSecKeyDataType type);
XMLSEC_EXPORT int               xmlSecKeyMatch          (xmlSecKeyPtr key,
                                                         const xmlChar* name,
                                                         xmlSecKeyReqPtr keyReq);
XMLSEC_EXPORT int               xmlSecKeyCheckAndSetValue
                                                        (xmlSecKeyPtr key,
                                                         xmlSecKeyDataPtr value,
                                                         xmlSecKeyReqPtr keyReq);
/**
 * @brief Macro. Returns 1 if @p key is valid.
 * @details Macro. Returns 1 if @p key is not NULL, @p key->value is not NULL
 * and @p key->value->id is not NULL, or 0 otherwise.
 * @param key the pointer to key.
 */
#define xmlSecKeyIsValid(key) \
        ((( key ) != NULL) && \
         (( key )->value != NULL) && \
         ((( key )->value->id) != NULL))
/**
 * @brief Macro. Returns 1 if @p key's id equals @p keyId.
 * @details Macro. Returns 1 if @p key is valid and @p key's id is equal to @p keyId.
 * @param key the pointer to key.
 * @param keyId the key Id.
 */
#define xmlSecKeyCheckId(key, keyId) \
        (xmlSecKeyIsValid(( key )) && \
        ((( key )->value->id) == ( keyId )))


/******************************************************************************
 *
 * Keys list
 *
 *****************************************************************************/
/**
 * @brief The keys list klass.
 */
#define xmlSecKeyPtrListId      xmlSecKeyPtrListGetKlass()
XMLSEC_EXPORT xmlSecPtrListId   xmlSecKeyPtrListGetKlass                (void);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_PRIVATE_KEYS_H */
