/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_KEYSMNGR_H
#define XMLSEC_KEYSMNGR_H

/**
 * @defgroup xmlsec_core_keysmngr Keys Manager
 * @ingroup xmlsec_core
 * @brief Keys manager — locating and verifying keys.
 * @{
 */

#include <xmlsec/exports.h>
#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>
#include <xmlsec/keysdata.h>
#include <xmlsec/keyinfo.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * @brief Pointer to #xmlSecKeyStoreKlass.
 */
typedef const struct _xmlSecKeyStoreKlass               *xmlSecKeyStoreId;

/**
 * @brief The "unknown" id.
 */
#define xmlSecKeyStoreIdUnknown                         ((xmlSecKeyStoreId)NULL)


/******************************************************************************
 *
 * Keys Manager
 *
 *****************************************************************************/
XMLSEC_EXPORT xmlSecKeysMngrPtr         xmlSecKeysMngrCreate            (void);
XMLSEC_EXPORT void                      xmlSecKeysMngrDestroy           (xmlSecKeysMngrPtr mngr);

XMLSEC_EXPORT xmlSecKeyPtr              xmlSecKeysMngrFindKey           (xmlSecKeysMngrPtr mngr,
                                                                         const xmlChar* name,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);

XMLSEC_EXPORT xmlSecKeyPtr              xmlSecKeysMngrFindKeyFromX509Data(xmlSecKeysMngrPtr mngr,
                                                                         xmlSecKeyX509DataValuePtr x509Data,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);

XMLSEC_EXPORT int                       xmlSecKeysMngrAdoptKeysStore    (xmlSecKeysMngrPtr mngr,
                                                                         xmlSecKeyStorePtr store);
XMLSEC_EXPORT xmlSecKeyStorePtr         xmlSecKeysMngrGetKeysStore      (xmlSecKeysMngrPtr mngr);

XMLSEC_EXPORT int                       xmlSecKeysMngrDataStoresAdopt   (xmlSecKeysMngrPtr mngr,
                                                                         xmlSecKeyDataStorePtr store);
XMLSEC_EXPORT xmlSecKeyDataStorePtr     xmlSecKeysMngrDataStoresGet     (xmlSecKeysMngrPtr mngr,
                                                                         xmlSecKeyDataStoreId id);
XMLSEC_EXPORT void                      xmlSecKeysMngrDataStoresClear   (xmlSecKeysMngrPtr mngr);
XMLSEC_EXPORT xmlSecSize                xmlSecKeysMngrDataStoresGetSize (xmlSecKeysMngrPtr mngr);
XMLSEC_EXPORT xmlSecKeyDataStorePtr     xmlSecKeysMngrDataStoresGetAt   (xmlSecKeysMngrPtr mngr,
                                                                         xmlSecSize pos);

/******************************************************************************
 *
 * xmlSecKeyStore
 *
 *****************************************************************************/
XMLSEC_EXPORT xmlSecKeyStorePtr xmlSecKeyStoreCreate            (xmlSecKeyStoreId id);
XMLSEC_EXPORT void              xmlSecKeyStoreDestroy           (xmlSecKeyStorePtr store);


/******************************************************************************
 *
 * xmlSecKeyDataStore
 *
 *****************************************************************************/
XMLSEC_EXPORT xmlSecKeyDataStorePtr xmlSecKeyDataStoreCreate    (xmlSecKeyDataStoreId id);
XMLSEC_EXPORT void              xmlSecKeyDataStoreDestroy       (xmlSecKeyDataStorePtr store);

/******************************************************************************
 *
 * Simple Keys Store
 *
 *****************************************************************************/

/**
 * @brief A simple keys store klass id.
 */
#define xmlSecSimpleKeysStoreId         xmlSecSimpleKeysStoreGetKlass()
XMLSEC_EXPORT xmlSecKeyStoreId          xmlSecSimpleKeysStoreGetKlass   (void);

XMLSEC_EXPORT int                       xmlSecSimpleKeysStoreAdoptKey   (xmlSecKeyStorePtr store,
                                                                         xmlSecKeyPtr key);


#ifdef __cplusplus
}
#endif /* __cplusplus */

/** @} */ /* xmlsec_core_keysmngr */

#endif /* XMLSEC_KEYSMNGR_H */
