/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_PRIVATE_KEYMNGR_H
#define XMLSEC_PRIVATE_KEYMNGR_H

/* Private file warning */
#ifndef XMLSEC_ALLOW_PRIVATE_HEADERS
#ifndef XMLSEC_PRIVATE
#pragma message("This file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries. The API in this file is unstable and subject to change without notice.")
#endif /* XMLSEC_PRIVATE */
#endif /* XMLSEC_ALLOW_PRIVATE_HEADERS */

#include <xmlsec/keysmngr.h>
#include <xmlsec/private/list.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/******************************************************************************
 *
 * Keys Manager
 *
 *****************************************************************************/
/**
 * @brief Reads the &lt;dsig:KeyInfo/&gt; node and extracts the key.
 * @details Reads the &lt;dsig:KeyInfo/&gt; node @p keyInfoNode and extracts the key.
 * The caller is responsible for destroying the returned key using
 * #xmlSecKeyDestroy method.
 * @param keyInfoNode the pointer to the &lt;dsig:KeyInfo/&gt; node or NULL.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; node processing context.
 * @return the pointer to a key or NULL if the key is not found or an error occurs.
 */
typedef xmlSecKeyPtr    (*xmlSecGetKeyCallback)         (xmlNodePtr keyInfoNode,
                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);

/**
 * @brief The keys manager structure.
 */
typedef struct _xmlSecKeysMngr {
    xmlSecKeyStorePtr           keysStore;   /**< the key store (list of keys known to keys manager). */
    xmlSecPtrList               storesList;  /**< the list of key data stores known to keys manager. */
    xmlSecGetKeyCallback        getKey;      /**< the callback used to read the &lt;dsig:KeyInfo/&gt; node. */
} xmlSecKeysMngr;

XMLSEC_EXPORT xmlSecKeyPtr              xmlSecKeysMngrGetKey            (xmlNodePtr keyInfoNode,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);

XMLSEC_EXPORT xmlSecKeyPtr              xmlSecKeysMngrFindKey           (xmlSecKeysMngrPtr mngr,
                                                                         const xmlChar* name,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);

XMLSEC_EXPORT xmlSecKeyPtr              xmlSecKeysMngrFindKeyFromX509Data(xmlSecKeysMngrPtr mngr,
                                                                         xmlSecKeyX509DataValuePtr x509Data,
                                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);

/******************************************************************************
 *
 * xmlSecKeyStore
 *
 *****************************************************************************/
/**
 * @brief The keys store.
 */
typedef struct _xmlSecKeyStore {
    xmlSecKeyStoreId                    id;  /**< the store id (#xmlSecKeyStoreId). */

    /* for the future */
    void*                               reserved0;  /**< reserved for the future. */
    void*                               reserved1;  /**< reserved for the future. */
} xmlSecKeyStore;

XMLSEC_EXPORT xmlSecKeyPtr      xmlSecKeyStoreFindKey           (xmlSecKeyStorePtr store,
                                                                 const xmlChar* name,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT xmlSecKeyPtr      xmlSecKeyStoreFindKeyFromX509Data(xmlSecKeyStorePtr store,
                                                                 xmlSecKeyX509DataValuePtr x509Data,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);
/**
 * @brief Macro. Returns the key store name.
 * @param store the pointer to the store.
 */
#define xmlSecKeyStoreGetName(store) \
    ((xmlSecKeyStoreIsValid((store))) ? \
      xmlSecKeyStoreIdGetName((store)->id) : NULL)

/**
 * @brief Macro. Returns 1 if @p store is valid.
 * @details Macro. Returns 1 if @p store is not NULL, @p store->id is not NULL,
 * @p store->id->klassSize is at least sizeof(xmlSecKeyStoreKlass),
 * @p store->id->objSize is at least sizeof(xmlSecKeyStore) and
 * @p store->id->name is not NULL, or 0 otherwise.
 * @param store the pointer to the store.
 */
#define xmlSecKeyStoreIsValid(store) \
        ((( store ) != NULL) && \
         (( store )->id != NULL) && \
         (( store )->id->klassSize >= sizeof(xmlSecKeyStoreKlass)) && \
         (( store )->id->objSize >= sizeof(xmlSecKeyStore)) && \
         (( store )->id->name != NULL))
/**
 * @brief Macro. Returns 1 if @p store is valid and @p store's id matches @p storeId.
 * @details Macro. Returns 1 if @p store is valid and @p store's id is equal to @p storeId.
 * @param store the pointer to the store.
 * @param storeId the store id.
 */
#define xmlSecKeyStoreCheckId(store, storeId) \
        (xmlSecKeyStoreIsValid(( store )) && \
        ((( store )->id) == ( storeId )))

/**
 * @brief Macro. Returns 1 if @p store is valid and @p store's object has at least @p size bytes.
 * @details Macro. Returns 1 if @p store is valid and @p store's object has at least @p size bytes.
 * @param store the pointer to store.
 * @param size the minimum size.
 */
#define xmlSecKeyStoreCheckSize(store, size) \
        (xmlSecKeyStoreIsValid(( store )) && \
          (( store )->id->objSize >= ( size )))

/******************************************************************************
 *
 * xmlSecKeyStoreKlass
 *
 *****************************************************************************/

/**
 * @brief Keys store specific initialization method.
 * @param store the store.
 * @return 0 on success or a negative value if an error occurs.
 */
typedef int                     (*xmlSecKeyStoreInitializeMethod)     (xmlSecKeyStorePtr store);

/**
 * @brief Keys store specific finalization (destroy) method.
 * @param store the store.
 */
typedef void                    (*xmlSecKeyStoreFinalizeMethod)       (xmlSecKeyStorePtr store);

/**
 * @brief Keys store specific find method by key name.
 * @details Keys store specific find method. The caller is responsible for destroying
 * the returned key using #xmlSecKeyDestroy method.
 * @param store the store.
 * @param name the desired key name.
 * @param keyInfoCtx the pointer to key info context.
 * @return the pointer to a key or NULL if key is not found or an error occurs.
 */
typedef xmlSecKeyPtr            (*xmlSecKeyStoreFindKeyMethod)        (xmlSecKeyStorePtr store,
                                                                        const xmlChar* name,
                                                                        xmlSecKeyInfoCtxPtr keyInfoCtx);


/**
 * @brief Keys store specific find method by X509 data.
 * @details Keys store specific find method. The caller is responsible for destroying
 * the returned key using #xmlSecKeyDestroy method.
 * @param store the store.
 * @param x509Data the x509 data to look up the key.
 * @param keyInfoCtx the pointer to key info context.
 * @return the pointer to a key or NULL if key is not found or an error occurs.
 */
typedef xmlSecKeyPtr            (*xmlSecKeyStoreFindKeyFromX509DataMethod)(xmlSecKeyStorePtr store,
                                                                        xmlSecKeyX509DataValuePtr x509Data,
                                                                        xmlSecKeyInfoCtxPtr keyInfoCtx);

/**
 * @brief The keys store id (klass).
 */
typedef const struct _xmlSecKeyStoreKlass {
    xmlSecSize                          klassSize;  /**< the store klass size. */
    xmlSecSize                          objSize;  /**< the store obj size. */

    /* data */
    const xmlChar*                      name;  /**< the store's name. */

    /* constructors/destructor */
    xmlSecKeyStoreInitializeMethod              initialize;  /**< the store's initialization method. */
    xmlSecKeyStoreFinalizeMethod                finalize;  /**< the store's finalization (destroy) method. */

    /* key lookup */
    xmlSecKeyStoreFindKeyMethod                 findKey;  /**< the store's method to find a key by key name. */
    xmlSecKeyStoreFindKeyFromX509DataMethod     findKeyFromX509Data;  /**< the store's method to find a key based on x509 data. */

    /* for the future */
    void*                               reserved0;  /**< reserved for the future. */
} xmlSecKeyStoreKlass;

/******************************************************************************
 *
 * xmlSecKeyDataStore
 *
 *****************************************************************************/
/**
 * @brief The key data store (holds common data for key processing).
 * @details The key data store. Key data store holds common key data specific information
 * required for key data processing. For example, an X509 data store may hold
 * information about trusted (root) certificates.
 */
typedef struct _xmlSecKeyDataStore {
    xmlSecKeyDataStoreId                id;  /**< the store id (#xmlSecKeyDataStoreId). */

    /* for the future */
    void*                               reserved0;  /**< reserved for the future. */
    void*                               reserved1;  /**< reserved for the future. */
} xmlSecKeyDataStore;

/******************************************************************************
 *
 * xmlSecKeyDataStoreKlass
 *
 *****************************************************************************/

/**
 * @brief Key data store specific initialization method.
 * @param store the data store.
 * @return 0 on success or a negative value if an error occurs.
 */
typedef int                     (*xmlSecKeyDataStoreInitializeMethod)   (xmlSecKeyDataStorePtr store);

/**
 * @brief Key data store specific finalization method.
 * @details Key data store specific finalization (destroy) method.
 * @param store the data store.
 */
typedef void                    (*xmlSecKeyDataStoreFinalizeMethod)     (xmlSecKeyDataStorePtr store);

/**
 * @brief The data store id (klass).
 */
typedef const struct _xmlSecKeyDataStoreKlass {
    xmlSecSize                          klassSize;  /**< the data store klass size. */
    xmlSecSize                          objSize;  /**< the data store obj size. */

    /* data */
    const xmlChar*                      name;  /**< the store's name. */

    /* constructors/destructor */
    xmlSecKeyDataStoreInitializeMethod  initialize;  /**< the store's initialization method. */
    xmlSecKeyDataStoreFinalizeMethod    finalize;  /**< the store's finalization (destroy) method. */

    /* for the future */
    void*                               reserved0;  /**< reserved for the future. */
    void*                               reserved1;  /**< reserved for the future. */
} xmlSecKeyDataStoreKlass;

/**
 * @brief Macro. Returns key data store name.
 * @param store the pointer to store.
 */
#define xmlSecKeyDataStoreGetName(store) \
    ((xmlSecKeyDataStoreIsValid((store))) ? \
      xmlSecKeyDataStoreIdGetName((store)->id) : NULL)

/**
 * @brief Macro. Returns 1 if @p store is valid.
 * @details Macro. Returns 1 if @p store is not NULL, @p store->id is not NULL,
 * @p store->id->klassSize is at least sizeof(xmlSecKeyDataStoreKlass),
 * @p store->id->objSize is at least sizeof(xmlSecKeyDataStore) and
 * @p store->id->name is not NULL, or 0 otherwise.
 * @param store the pointer to store.
 */
#define xmlSecKeyDataStoreIsValid(store) \
        ((( store ) != NULL) && \
         (( store )->id != NULL) && \
         (( store )->id->klassSize >= sizeof(xmlSecKeyDataStoreKlass)) && \
         (( store )->id->objSize >= sizeof(xmlSecKeyDataStore)) && \
         (( store )->id->name != NULL))
/**
 * @brief Macro. Returns 1 if @p store's id equals @p storeId.
 * @details Macro. Returns 1 if @p store is valid and @p store's id is equal to @p storeId.
 * @param store the pointer to store.
 * @param storeId the store Id.
 */
#define xmlSecKeyDataStoreCheckId(store, storeId) \
        (xmlSecKeyDataStoreIsValid(( store )) && \
        ((( store )->id) == ( storeId )))

/**
 * @brief Macro. Returns 1 if @p store's object has at least @p size bytes.
 * @details Macro. Returns 1 if @p store is valid and @p store's object has at least @p size bytes.
 * @param store the pointer to store.
 * @param size the expected size.
 */
#define xmlSecKeyDataStoreCheckSize(store, size) \
        (xmlSecKeyDataStoreIsValid(( store )) && \
         (( store )->id->objSize >= ( size )))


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
 * Simple Keys Store
 *
 *****************************************************************************/

/**
 * @brief Adds @p key to the @p store.
 * @details Adds @p key to the @p store. On success, the @p store owns the @p key.
 * Adopting a key with a name that is already present in the @p store fails
 * with an error; keys without a name are not indexed by name.
 * @param store the pointer to key store.
 * @param key the pointer to key.
 * @return 0 on success or a negative value if an error occurs.
 */
typedef int                    (*xmlSecSimpleKeysStoreAdoptKeyFunc)     (xmlSecKeyStorePtr store,
                                                                         xmlSecKeyPtr key);

XMLSEC_EXPORT XMLSEC_DEPRECATED int     xmlSecSimpleKeysStoreLoad       (xmlSecKeyStorePtr store,
                                                                         const char *uri,
                                                                         xmlSecKeysMngrPtr keysMngr);
XMLSEC_EXPORT XMLSEC_DEPRECATED int     xmlSecSimpleKeysStoreLoad_ex    (xmlSecKeyStorePtr store,
                                                                         const char *uri,
                                                                         xmlSecKeysMngrPtr keysMngr,
                                                                         xmlSecSimpleKeysStoreAdoptKeyFunc adoptKeyFunc);
XMLSEC_EXPORT XMLSEC_DEPRECATED int     xmlSecSimpleKeysStoreSave       (xmlSecKeyStorePtr store,
                                                                         const char *filename,
                                                                         xmlSecKeyDataType type);
XMLSEC_EXPORT xmlSecPtrListPtr          xmlSecSimpleKeysStoreGetKeys    (xmlSecKeyStorePtr store);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_PRIVATE_KEYMNGR_H */
