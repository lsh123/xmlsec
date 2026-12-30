/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_keyinfo
 * @brief &lt;dsig:KeyInfo/&gt; node parser functions.
 * [KeyInfo](https://www.w3.org/TR/xmldsig-core/#sec-KeyInfo) is an
 * optional element that enables the recipient(s) to obtain
 * the key needed to validate the signature.  KeyInfo may contain keys,
 * names, certificates and other public key management information, such as
 * in-band key distribution or key agreement data.
 * Schema Definition:
 * @code{.xml}
 *  <element name="KeyInfo" type="ds:KeyInfoType"/>
 *  <complexType name="KeyInfoType" mixed="true">
 *    <choice maxOccurs="unbounded">
 *       <element ref="ds:KeyName"/>
 *       <element ref="ds:KeyValue"/>
 *       <element ref="ds:RetrievalMethod"/>
 *       <element ref="ds:X509Data"/>
 *       <element ref="ds:PGPData"/>
 *       <element ref="ds:SPKIData"/>
 *       <element ref="ds:MgmtData"/>
 *       <any processContents="lax" namespace="##other"/>
 *       <!-- (1,1) elements from (0,unbounded) namespaces -->
 *    </choice>
 *    <attribute name=&quot;Id&quot; type="ID" use="optional"/>
 *  </complexType>
 * @endcode
 * DTD:
 * @code{.xml}
 * <!ELEMENT KeyInfo (#PCDATA|KeyName|KeyValue|RetrievalMethod|
 *                    X509Data|PGPData|SPKIData|MgmtData %KeyInfo.ANY;)* >
 * <!ATTLIST KeyInfo  Id  ID   #IMPLIED >
 * @endcode
 */
#include "globals.h"

#include <stdlib.h>
#include <string.h>

#include <libxml/tree.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/keys.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/parser.h>
#include <xmlsec/xmlenc.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/errors.h>
#include <xmlsec/private/base64.h>
#include <xmlsec/private/keys.h>
#include <xmlsec/private/transforms_ctx.h>
#include <xmlsec/private/xmlenc.h>
#include <xmlsec/private/keyinfo.h>
#include <xmlsec/private/keydata.h>
#include <xmlsec/private/xmltree.h>

#include "cast_helpers.h"
#include "keysdata_helpers.h"
#include "xmlenc_helpers.h"


/******************************************************************************
 *
 * Enabled key data helpers
 *
 *****************************************************************************/
/* Creates the context's enabled key data on demand and returns it, or
 * returns the existing object. NULL means no local enabled key data has
 * been created yet, which is equivalent to an empty set: the global
 * enabled key data collection is used. */
static xmlSecPtrHashSetPtr
xmlSecKeyInfoCtxEnsureEnabledKeyData(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    if(keyInfoCtx->enabledKeyData == NULL) {
        keyInfoCtx->enabledKeyData = xmlSecPtrHashSetCreate();
        if(keyInfoCtx->enabledKeyData == NULL) {
            xmlSecInternalError("xmlSecPtrHashSetCreate", NULL);
            return(NULL);
        }
    }
    return(keyInfoCtx->enabledKeyData);
}

/**
 * @brief Checks whether a key data klass is effectively enabled for processing in a KeyInfo context.
 * @details Returns 1 if @p dataId should be accepted during processing of
 * @p keyInfoCtx: when no key data have been explicitly enabled in the local
 * enabled key data set of @p keyInfoCtx (the set is NULL or empty), the
 * global enabled collection is consulted via #xmlSecKeyDataIdsIsEnabled()
 * (so klasses registered with #xmlSecKeyDataIdsRegisterDisabled() are
 * rejected unless the application explicitly enables them); otherwise only
 * the key data added with #xmlSecKeyInfoCtxAddEnabledKeyData() are accepted.
 * This is the effective check used by processing code; the lookup functions
 * (#xmlSecKeyDataIdsFindByNode() and #xmlSecKeyDataIdsFindByHref()) report
 * klasses regardless of their enabled state. Note that the lookup is always
 * performed against the global collection of registered key data, so a local
 * enabled set only affects klasses that are already globally registered (see
 * #xmlSecKeyInfoCtxAddEnabledKeyData()).
 * @param keyInfoCtx the pointer to the &lt;dsig:KeyInfo/&gt; element processing context.
 * @param dataId the key data klass to check.
 * @return 1 if the key data is effectively enabled, 0 if it is disabled, or
 * a negative value if an error occurs.
 */
static int
xmlSecKeyInfoCtxIsKeyDataEnabled(xmlSecKeyInfoCtxPtr keyInfoCtx, xmlSecKeyDataId dataId) {
    int ret;

    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(dataId != xmlSecKeyDataIdUnknown, -1);

    /* no local enabled key data have been added yet: fall back to the global
     * enabled collection (klasses registered disabled are rejected unless the
     * application explicitly enables them; klasses that are not registered at
     * all are reported as disabled) */
    if(xmlSecPtrHashSetIsEmpty(keyInfoCtx->enabledKeyData)) {
        ret = xmlSecKeyDataIdsIsEnabled(dataId);
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeyDataIdsIsEnabled", NULL);
            return(-1);
        }
    } else {
        ret = xmlSecPtrHashSetContains(keyInfoCtx->enabledKeyData, (xmlSecPtr)dataId);
        if(ret < 0) {
            xmlSecInternalError("xmlSecPtrHashSetContains(enabledKeyData)", NULL);
            return(-1);
        }
    }
    return(ret);
}

/* Looks up the key data klass of an XML node in the global collection and
 * checks whether it is enabled in @p keyInfoCtx.
 *
 * Stores the registered klass in @p dataId (or xmlSecKeyDataIdUnknown when the
 * node is not registered). Returns 1 if the klass is found and enabled, 0 if
 * the node is unknown or its klass is disabled, or -1 if an internal error
 * occurs. When the return value is 0, a non-unknown @p dataId identifies the
 * disabled klass for error reporting; callers must not process @p dataId
 * unless the return value is 1. */
static int
xmlSecKeyInfoCtxFindDataIdByNode(
    xmlSecKeyInfoCtxPtr keyInfoCtx,
    const xmlChar* nodeName,
    const xmlChar* nodeNs,
    xmlSecKeyDataUsage usage,
    xmlSecKeyDataId* dataId
) {
    int ret;

    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(nodeName != NULL, -1);
    xmlSecAssert2(dataId != NULL, -1);

    (*dataId) = xmlSecKeyDataIdsFindByNode(nodeName, nodeNs, usage);
    if((*dataId) == xmlSecKeyDataIdUnknown) {
        return(0);
    }

    /* check that the key data is enabled */
    ret = xmlSecKeyInfoCtxIsKeyDataEnabled(keyInfoCtx, *dataId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoCtxIsKeyDataEnabled", xmlSecKeyDataIdGetName(*dataId));
        (*dataId) = xmlSecKeyDataIdUnknown;
        return(-1);
    }
    if(ret != 1) {
        return(0);
    }

    /* success */
    return(1);
}

/* Looks up the key data klass of an href in the global collection and checks
 * whether it is enabled in @p keyInfoCtx.
 *
 * Stores the registered klass in @p dataId (or xmlSecKeyDataIdUnknown when the
 * href is not registered). Returns 1 if the klass is found and enabled, 0 if
 * the href is unknown or its klass is disabled, or -1 if an internal error
 * occurs. When the return value is 0, a non-unknown @p dataId identifies the
 * disabled klass for error reporting; callers must not process @p dataId
 * unless the return value is 1. */
static int
xmlSecKeyInfoCtxFindDataIdByHref(
    xmlSecKeyInfoCtxPtr keyInfoCtx,
    const xmlChar* href,
    xmlSecKeyDataUsage usage,
    xmlSecKeyDataId* dataId
) {
    int ret;

    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(href != NULL, -1);
    xmlSecAssert2(dataId != NULL, -1);

    (*dataId) = xmlSecKeyDataIdsFindByHref(href, usage);
    if((*dataId) == xmlSecKeyDataIdUnknown) {
        return(0);
    }

    /* check that the key data is enabled */
    ret = xmlSecKeyInfoCtxIsKeyDataEnabled(keyInfoCtx, *dataId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoCtxIsKeyDataEnabled", xmlSecKeyDataIdGetName(*dataId));
        (*dataId) = xmlSecKeyDataIdUnknown;
        return(-1);
    }
    if(ret != 1) {
        return(0);
    }

    /* success */
    return(1);
}

/******************************************************************************
 *
 * High-level functions
 *
 *****************************************************************************/
/**
 * @brief Reads and parses a KeyInfo node to extract key data.
 * @details Parses the &lt;dsig:KeyInfo/&gt; element @p keyInfoNode, extracts the key data
 * and stores it into @p key.
 * @param keyInfoNode the pointer to &lt;dsig:KeyInfo/&gt; node.
 * @param key the pointer to result key object.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 *
 * @return 0 on success or -1 if an error occurs.
 */
int
xmlSecKeyInfoNodeRead(xmlNodePtr keyInfoNode, xmlSecKeyPtr key, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecKeyDataId dataId;
    xmlNodePtr cur;
    xmlSecSize childrenCount;
    int ret;

    xmlSecAssert2(keyInfoNode != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->mode == xmlSecKeyInfoModeRead, -1);

    childrenCount = 0;
    for(cur = xmlSecGetNextElementNode(keyInfoNode->children); cur != NULL; cur = xmlSecGetNextElementNode(cur->next)) {
        /* stop processing the next nodes if the key already matches
         * the requirements (unless the DONT_STOP_ON_KEY_FOUND flag is set) */
        if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_DONT_STOP_ON_KEY_FOUND) == 0) {
            if(xmlSecKeyIsValid(key) != 0) {
                ret = xmlSecKeyMatch(key, NULL, &(keyInfoCtx->keyReq));
                if(ret < 0) {
                    xmlSecInternalError("xmlSecKeyMatch", xmlSecKeyDataIdGetName(key->value->id));
                    return(-1);
                }
                if(ret != 0) {
                    break;
                }
            }
        }

        /* stop processing when the max number of <dsig:KeyInfo /> child elements is reached */
        ++childrenCount;
        if((keyInfoCtx->maxKeyInfoChildren != 0) && (childrenCount > keyInfoCtx->maxKeyInfoChildren)) {
            xmlSecOtherError3(XMLSEC_ERRORS_R_MAX_KEYINFO_CHILDREN, "KeyInfo",
                "cur=" XMLSEC_SIZE_FMT ";max=" XMLSEC_SIZE_FMT, childrenCount, keyInfoCtx->maxKeyInfoChildren);
            return(-1);
        }

        /* find data id */
        ret = xmlSecKeyInfoCtxFindDataIdByNode(
            keyInfoCtx,
            cur->name,
            xmlSecGetNodeNsHref(cur),
            xmlSecKeyDataUsageKeyInfoNodeRead,
            &dataId
        );
        if(ret < 0) {
            return(-1);
        }
        if(ret == 0) {
            if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_STOP_ON_UNKNOWN_CHILD) != 0) {
                /* strict schema validation: abort */
                if(dataId != xmlSecKeyDataIdUnknown) {
                    xmlSecOtherError(XMLSEC_ERRORS_R_KEYDATA_DISABLED,
                        xmlSecKeyDataIdGetName(dataId), XMLSEC_ERRORS_NO_MESSAGE);
                } else {
                    xmlSecUnexpectedNodeError(cur, xmlSecErrorsSafeString(xmlSecNodeGetName(keyInfoNode)));
                }
                return(-1);
            }
            /* lax schema validation: skip this key data child node (undefined or disabled) and
             * process the next one */
            continue;
        }
        xmlSecAssert2(dataId != xmlSecKeyDataIdUnknown, -1); /* defensive check, should not be possible */

        /* read data node */
        ret = xmlSecKeyDataXmlRead(dataId, key, cur, keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecKeyDataXmlRead", xmlSecKeyDataIdGetName(dataId),
                "node=%s", xmlSecErrorsSafeString(xmlSecNodeGetName(cur)));
            return(-1);
        }
    }

    return(0);
}

/**
 * @brief Writes a key into a KeyInfo node template.
 * @details Writes the @p key into the &lt;dsig:KeyInfo/&gt; element template @p keyInfoNode.
 * Reference style key data (&lt;dsig:RetrievalMethod/&gt; and
 * &lt;dsig11:KeyInfoReference/&gt;) is not generated: the mandatory attributes
 * (e.g. the 'URI' attribute) must already be present in the template.
 * @param keyInfoNode the pointer to &lt;dsig:KeyInfo/&gt; node.
 * @param key the pointer to key object.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 *
 * @return 0 on success or -1 if an error occurs.
 */
int
xmlSecKeyInfoNodeWrite(xmlNodePtr keyInfoNode, xmlSecKeyPtr key, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecKeyDataId dataId;
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(keyInfoNode != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->mode == xmlSecKeyInfoModeWrite, -1);

    /* This loop does not enforce keyInfoCtx->maxKeyInfoChildren: the field is documented
     * as the limit applied when *reading* <dsig:KeyInfo/>. */
    for(cur = xmlSecGetNextElementNode(keyInfoNode->children); cur != NULL; cur = xmlSecGetNextElementNode(cur->next)) {
        /* find data id */
        ret = xmlSecKeyInfoCtxFindDataIdByNode(
            keyInfoCtx,
            cur->name,
            xmlSecGetNodeNsHref(cur),
            xmlSecKeyDataUsageKeyInfoNodeWrite,
            &dataId
        );
        if(ret < 0) {
            return(-1);
        }
        if(ret == 0) {
            if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_STOP_ON_UNKNOWN_CHILD) != 0) {
                /* strict schema validation: abort */
                if(dataId != xmlSecKeyDataIdUnknown) {
                    xmlSecOtherError(XMLSEC_ERRORS_R_KEYDATA_DISABLED,
                        xmlSecKeyDataIdGetName(dataId), XMLSEC_ERRORS_NO_MESSAGE);
                } else {
                    xmlSecUnexpectedNodeError(cur, xmlSecErrorsSafeString(xmlSecNodeGetName(keyInfoNode)));
                }
                return(-1);
            }
            /* lax schema validation: skip this key data child node (undefined or disabled) and
             * process the next one */
            continue;
        }
        xmlSecAssert2(dataId != xmlSecKeyDataIdUnknown, -1); /* defensive check, should not be possible */

        ret = xmlSecKeyDataXmlWrite(dataId, key, cur, keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecKeyDataXmlWrite", xmlSecKeyDataIdGetName(dataId),
                "node=%s", xmlSecErrorsSafeString(cur->name));
            return(-1);
        }
    }

    return(0);
}

/******************************************************************************
 *
 * KeyInfo context
 *
 *****************************************************************************/
/**
 * @brief Allocates and initializes a KeyInfo processing context.
 * @details Allocates and initializes &lt;dsig:KeyInfo/&gt; element processing context.
 * Caller is responsible for freeing it by calling #xmlSecKeyInfoCtxDestroy
 * function.
 * @param keysMngr the pointer to keys manager (may be NULL).
 *
 * @return pointer to newly allocated object or NULL if an error occurs.
 */
xmlSecKeyInfoCtxPtr
xmlSecKeyInfoCtxCreate(xmlSecKeysMngrPtr keysMngr) {
    xmlSecKeyInfoCtxPtr keyInfoCtx;
    int ret;

    /* Allocate a new xmlSecKeyInfoCtx and fill the fields. */
    keyInfoCtx = (xmlSecKeyInfoCtxPtr)xmlMalloc(sizeof(xmlSecKeyInfoCtx));
    if(keyInfoCtx == NULL) {
        xmlSecMallocError(sizeof(xmlSecKeyInfoCtx), NULL);
        return(NULL);
    }

    ret = xmlSecKeyInfoCtxInitialize(keyInfoCtx, keysMngr);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoCtxInitialize", NULL);
        /* xmlSecKeyInfoCtxInitialize() cleans up everything it initialized before failing,
         * so there is nothing to finalize here. */
        xmlFree(keyInfoCtx);
        return(NULL);
    }

    return(keyInfoCtx);
}

/**
 * @brief Destroys a KeyInfo processing context.
 * @details Destroys @p keyInfoCtx object created with #xmlSecKeyInfoCtxCreate function.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 */
void
xmlSecKeyInfoCtxDestroy(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert(keyInfoCtx != NULL);

    xmlSecKeyInfoCtxFinalize(keyInfoCtx);
    xmlFree(keyInfoCtx);
}

/**
 * @brief Initializes a KeyInfo processing context.
 * @details Initializes &lt;dsig:KeyInfo/&gt; element processing context. Caller is
 * responsible for cleaning it up by xmlSecKeyInfoCtxFinalize function. If an error
 * occurs then everything initialized before the error is cleaned up and the caller
 * does not need to call xmlSecKeyInfoCtxFinalize function.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param keysMngr the pointer to keys manager (may be NULL).
 *
 * @return 0 on success or -1 if an error occurs.
 */
int
xmlSecKeyInfoCtxInitialize(xmlSecKeyInfoCtxPtr keyInfoCtx, xmlSecKeysMngrPtr keysMngr) {
    int ret;

    xmlSecAssert2(keyInfoCtx != NULL, -1);

    memset(keyInfoCtx, 0, sizeof(xmlSecKeyInfoCtx));
    keyInfoCtx->keysMngr = keysMngr;
    keyInfoCtx->flags = XMLSEC_KEYINFO_FLAGS_DEFAULT;
    keyInfoCtx->base64LineSize = xmlSecBase64GetDefaultLineSize();
    keyInfoCtx->maxKeyInfoChildren = XMLSEC_KEYINFO_DEFAULT_MAX_KEYINFO_CHILDREN;
    keyInfoCtx->maxRetrievalMethodLevel = XMLSEC_KEYINFO_DEFAULT_MAX_RETRIEVAL_METHOD_LEVEL;
    keyInfoCtx->maxKeyInfoReferenceLevel = XMLSEC_KEYINFO_DEFAULT_MAX_KEYINFO_REFERENCE_LEVEL;

#ifndef XMLSEC_NO_XMLENC
    keyInfoCtx->maxEncryptedKeyLevel = XMLSEC_KEYINFO_DEFAULT_MAX_ENCRYPTED_KEY_LEVEL;
    keyInfoCtx->encCtxTransformCtxFlags = XMLSEC_TRANSFORMCTX_FLAGS_DEFAULT;
#endif /* XMLSEC_NO_XMLENC */

#ifndef XMLSEC_NO_X509
    keyInfoCtx->certsVerificationDepth = XMLSEC_KEYINFO_DEFAULT_MAX_CERT_VERIFICATION_DEPTH;
    keyInfoCtx->maxX509DataChildren = XMLSEC_KEYINFO_DEFAULT_MAX_X509DATA_CHILDREN;
#endif /* XMLSEC_NO_X509 */

    ret = xmlSecKeyReqInitialize(&(keyInfoCtx->keyReq));
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyReqInitialize", NULL);
        return(-1);
    }

    return(0);
}

/**
 * @brief Cleans up a KeyInfo processing context.
 * @details Cleans up the @p keyInfoCtx initialized with xmlSecKeyInfoCtxInitialize
 * function.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 */
void
xmlSecKeyInfoCtxFinalize(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert(keyInfoCtx != NULL);

    if(keyInfoCtx->retrievalMethodCtx != NULL) {
        xmlSecTransformCtxDestroy(keyInfoCtx->retrievalMethodCtx);
        keyInfoCtx->retrievalMethodCtx = NULL;
    }
    if(keyInfoCtx->keyInfoReferenceCtx != NULL) {
        xmlSecTransformCtxDestroy(keyInfoCtx->keyInfoReferenceCtx);
        keyInfoCtx->keyInfoReferenceCtx = NULL;
    }
    xmlSecKeyReqFinalize(&(keyInfoCtx->keyReq));

    if(keyInfoCtx->enabledKeyData != NULL) {
        xmlSecPtrHashSetDestroy(keyInfoCtx->enabledKeyData);
        keyInfoCtx->enabledKeyData = NULL;
    }

#ifndef XMLSEC_NO_XMLENC
    if(keyInfoCtx->encCtx != NULL) {
        xmlSecEncCtxDestroy(keyInfoCtx->encCtx);
    }
    if(keyInfoCtx->encCtxEnabledTransforms != NULL) {
        xmlSecPtrHashSetDestroy(keyInfoCtx->encCtxEnabledTransforms);
        keyInfoCtx->encCtxEnabledTransforms = NULL;
    }
#endif /* XMLSEC_NO_XMLENC */

    memset(keyInfoCtx, 0, sizeof(xmlSecKeyInfoCtx));
}

/**
 * @brief Resets the KeyInfo context state.
 * @details Resets the @p keyInfoCtx state. User settings are not changed.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 */
void
xmlSecKeyInfoCtxReset(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert(keyInfoCtx != NULL);

    if(keyInfoCtx->retrievalMethodCtx != NULL) {
        xmlSecTransformCtxReset(keyInfoCtx->retrievalMethodCtx);
    }
    keyInfoCtx->curRetrievalMethodLevel = 0;

    if(keyInfoCtx->keyInfoReferenceCtx != NULL) {
        xmlSecTransformCtxReset(keyInfoCtx->keyInfoReferenceCtx);
    }
    keyInfoCtx->curKeyInfoReferenceLevel = 0;

#ifndef XMLSEC_NO_XMLENC
    keyInfoCtx->curEncryptedKeyLevel = 0;
#endif /* XMLSEC_NO_XMLENC */

    keyInfoCtx->operation = xmlSecTransformOperationNone;

#ifndef XMLSEC_NO_XMLENC
    if(keyInfoCtx->encCtx != NULL) {
        xmlSecEncCtxReset(keyInfoCtx->encCtx);
    }
#endif /* XMLSEC_NO_XMLENC */

    xmlSecKeyReqReset(&(keyInfoCtx->keyReq));
}

#ifndef XMLSEC_NO_XMLENC
/* Applies keyInfoCtx->encCtxEnabledTransforms to the transform context of
 * keyInfoCtx->encCtx: replaces its local enabled transforms with the configured
 * set, or empties it when no transforms were explicitly added so that processing
 * falls back to the global enabled transforms collection. */
static int
xmlSecKeyInfoCtxApplyEncCtxEnabledTransforms(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecPtrHashSetPtr set;
    xmlSecTransformCtxPtr transformCtx;
    xmlSecSize ii;
    int ret;

    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->encCtx != NULL, -1);

    set = keyInfoCtx->encCtxEnabledTransforms;
    transformCtx = &(keyInfoCtx->encCtx->transformCtx);

    xmlSecTransformCtxEnabledTransformsClear(transformCtx);
    if(set == NULL) {
        return(0);
    }

    for(ii = 0; ii < set->size; ++ii) {
        if(set->data[ii] == NULL) {
            continue;
        }
        ret = xmlSecTransformCtxEnabledTransformsAdd(transformCtx, (xmlSecTransformId)set->data[ii]);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformCtxEnabledTransformsAdd", NULL);
            return(-1);
        }
    }
    return(0);
}
#endif /* XMLSEC_NO_XMLENC */

/**
 * @brief Creates or resets an encryption context for KeyInfo processing.
 * @details Creates or resets an encryption context for processing the
 * &lt;enc:EncryptedKey/&gt;, &lt;enc11:DerivedKey/&gt;, or &lt;enc:AgreementMethod/&gt;
 * child of the &lt;dsig:KeyInfo/&gt; element.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 *
 * @return 0 on success or -1 if an error occurs.
 */
int
xmlSecKeyInfoCtxCreateEncCtx(xmlSecKeyInfoCtxPtr keyInfoCtx) {
#ifndef XMLSEC_NO_XMLENC
    int ret;

    xmlSecAssert2(keyInfoCtx != NULL, -1);

    /* create or reset enc context */
    if(keyInfoCtx->encCtx == NULL) {
        keyInfoCtx->encCtx = xmlSecEncCtxCreate(keyInfoCtx->keysMngr);
        if(keyInfoCtx->encCtx == NULL) {
            xmlSecInternalError("xmlSecEncCtxCreate", NULL);
            return(-1);
        }

        /* apply the stored transform flags when we create encCtx and
         * encCtx->transformCtx: the enc context is created lazily here (not
         * by the application), so it does not inherit them by itself. When
         * the enc context already exists it is reset instead (see below) and
         * its current transform flags are kept, since the user could have
         * changed encCtx->transformCtx.flags directly and
         * xmlSecEncCtxReset() does not reset transform context flags. */
        keyInfoCtx->encCtx->transformCtx.flags = keyInfoCtx->encCtxTransformCtxFlags;
    } else {
        /* the reset keeps the user settings of the inner key info contexts, but these
         * settings are overwritten by the copy of our preferences below (the copy
         * empties the destination lists before filling them in) */
        xmlSecEncCtxReset(keyInfoCtx->encCtx);
    }

    /* set the mode to indicate we are processing an EncryptedKey */
    keyInfoCtx->encCtx->mode = xmlSecEncCtxModeEncryptedKey;

    /* setup enc operation */
    keyInfoCtx->encCtx->operation = xmlSecEncCtxMapOperation(keyInfoCtx->operation);
    keyInfoCtx->encCtx->keyInfoReadCtx.operation = keyInfoCtx->encCtx->operation;
    keyInfoCtx->encCtx->keyInfoWriteCtx.operation = keyInfoCtx->encCtx->operation;

    /* setup current recursion levels for the read/write key info contexts */
    keyInfoCtx->encCtx->keyInfoReadCtx.curKeyInfoReferenceLevel = keyInfoCtx->curKeyInfoReferenceLevel;
    keyInfoCtx->encCtx->keyInfoWriteCtx.curKeyInfoReferenceLevel = keyInfoCtx->curKeyInfoReferenceLevel;

    keyInfoCtx->encCtx->keyInfoReadCtx.curRetrievalMethodLevel = keyInfoCtx->curRetrievalMethodLevel;
    keyInfoCtx->encCtx->keyInfoWriteCtx.curRetrievalMethodLevel = keyInfoCtx->curRetrievalMethodLevel;

    keyInfoCtx->encCtx->keyInfoReadCtx.curEncryptedKeyLevel = keyInfoCtx->curEncryptedKeyLevel + 1;
    keyInfoCtx->encCtx->keyInfoWriteCtx.curEncryptedKeyLevel = keyInfoCtx->curEncryptedKeyLevel + 1;

    /* copy user preferences from our current ctx */
    switch(keyInfoCtx->mode) {
        case xmlSecKeyInfoModeRead:
            ret = xmlSecKeyInfoCtxCopyUserPref(&(keyInfoCtx->encCtx->keyInfoReadCtx), keyInfoCtx);
            if(ret < 0) {
                xmlSecInternalError("xmlSecKeyInfoCtxCopyUserPref", NULL);
                xmlSecEncCtxDestroy(keyInfoCtx->encCtx);
                keyInfoCtx->encCtx = NULL;
                return(-1);
            }
            break;
        case xmlSecKeyInfoModeWrite:
            ret = xmlSecKeyInfoCtxCopyUserPref(&(keyInfoCtx->encCtx->keyInfoWriteCtx), keyInfoCtx);
            if(ret < 0) {
                xmlSecInternalError("xmlSecKeyInfoCtxCopyUserPref", NULL);
                xmlSecEncCtxDestroy(keyInfoCtx->encCtx);
                keyInfoCtx->encCtx = NULL;
                return(-1);
            }
            /* the inner <enc:EncryptedKey> KeyInfo is read through the read
             * context, so the user preferences have to be copied there as well */
            ret = xmlSecKeyInfoCtxCopyUserPref(&(keyInfoCtx->encCtx->keyInfoReadCtx), keyInfoCtx);
            if(ret < 0) {
                xmlSecInternalError("xmlSecKeyInfoCtxCopyUserPref", NULL);
                xmlSecEncCtxDestroy(keyInfoCtx->encCtx);
                keyInfoCtx->encCtx = NULL;
                return(-1);
            }
            break;
        default:
            /* xmlSecKeyInfoMode only has Read and Write values */
            break;
    }

    /* apply the explicitly enabled transforms for the encryption methods
     * context (an empty set defers to the global enabled collection) */
    ret = xmlSecKeyInfoCtxApplyEncCtxEnabledTransforms(keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoCtxApplyEncCtxEnabledTransforms", NULL);
        return(-1);
    }

    /* success */
    return(0);
#else /* XMLSEC_NO_XMLENC */

    xmlSecOtherError(XMLSEC_ERRORS_R_DISABLED, NULL, "xml encryption");
    return(-1);
#endif /* XMLSEC_NO_XMLENC */
}

/**
 * @brief Adds a key data klass to the enabled key data of a KeyInfo context.
 * @details Adds @p dataId to the context's enabled key data (created on
 * demand if needed). Adding the same klass more than once is a no-op.
 *
 * The klass must be registered globally with #xmlSecKeyDataIdsRegister() or
 * #xmlSecKeyDataIdsRegisterDisabled(): processing looks up key data klasses
 * in the global collection first and uses the local set only to check the
 * effective enabled state, so a klass that is not globally registered is
 * never found even if it was added to the local set. XML node keys and hrefs
 * are unique among registered klasses (registration rejects a different
 * klass with an already registered href, node key or name), so enabling a
 * klass in the local set never overrides another klass's node or href.
 *
 * @param keyInfoCtx the pointer to the &lt;dsig:KeyInfo/&gt; element processing context.
 * @param dataId the key data klass to enable.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyInfoCtxAddEnabledKeyData(xmlSecKeyInfoCtxPtr keyInfoCtx, xmlSecKeyDataId dataId) {
    xmlSecPtrHashSetPtr enabledKeyData;
    int ret;

    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(dataId != xmlSecKeyDataIdUnknown, -1);

    enabledKeyData = xmlSecKeyInfoCtxEnsureEnabledKeyData(keyInfoCtx);
    if(enabledKeyData == NULL) {
        return(-1);
    }

    ret = xmlSecPtrHashSetAdd(enabledKeyData, (xmlSecPtr)dataId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrHashSetAdd(enabledKeyData)", xmlSecKeyDataIdGetName(dataId));
        return(-1);
    }
    return(0);
}

/**
 * @brief Gets the enabled key data of a KeyInfo context.
 * @details Returns the NULL terminated array of the enabled klasses of @p
 * keyInfoCtx in the unspecified order of the underlying set. The caller is
 * responsible for deallocating the returned array with xmlFree() function.
 *
 * @param keyInfoCtx the pointer to the &lt;dsig:KeyInfo/&gt; element processing context.
 *
 * @return the pointer to the enabled key data, or NULL if an error occurs.
 */
xmlSecKeyDataId*
xmlSecKeyInfoCtxGetEnabledKeyData(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecPtr * res;
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    if(keyInfoCtx->enabledKeyData == NULL) {
        /* no local enabled key data was created yet: return an empty
         * (NULL terminated) array, as for an empty set */
        res = (xmlSecPtr*)xmlMalloc(sizeof(xmlSecPtr));
        if(res == NULL) {
            xmlSecMallocError(sizeof(xmlSecPtr), NULL);
            return(NULL);
        }
        res[0] = NULL;
        return((xmlSecKeyDataId*)res);
    }

    res = xmlSecPtrHashSetGetAll(keyInfoCtx->enabledKeyData);
    if(res == NULL) {
        xmlSecInternalError("xmlSecPtrHashSetGetAll(enabledKeyData)", NULL);
        return(NULL);
    }
    return((xmlSecKeyDataId*)res);
}

/**
 * @brief Clears the enabled key data of a KeyInfo context.
 * @details Removes all klasses added with #xmlSecKeyInfoCtxAddEnabledKeyData.
 * After clearing, the enabled key data is empty, so processing falls back to
 * the global enabled collection (klasses registered with
 * #xmlSecKeyDataIdsRegisterDisabled() remain disabled unless explicitly enabled
 * in the context).
 * @param keyInfoCtx the pointer to the &lt;dsig:KeyInfo/&gt; element processing context.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyInfoCtxClearEnabledKeyData(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    if(keyInfoCtx->enabledKeyData != NULL) {
        xmlSecPtrHashSetClear(keyInfoCtx->enabledKeyData);
    }
    return(0);
}

/******************************************************************************
 *
 * xmlSecKeyInfoCtx field accessors
 *
 *****************************************************************************/

/**
 * @brief Gets the user data pointer of a KeyInfo context.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return the user data pointer set with #xmlSecKeyInfoCtxSetUserData, or NULL.
 */
void*
xmlSecKeyInfoCtxGetUserData(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    return(keyInfoCtx->userData);
}

/**
 * @brief Sets the user data pointer of a KeyInfo context.
 * @details The library does not modify the pointed-to data and does not take
 * ownership of the pointer.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param userData the pointer to user data.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyInfoCtxSetUserData(xmlSecKeyInfoCtxPtr keyInfoCtx, void* userData) {
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    keyInfoCtx->userData = userData;
    return(0);
}

/**
 * @brief Gets the KeyInfo processing flags of a context.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return the flags set with #xmlSecKeyInfoCtxSetFlags, or 0 if @p keyInfoCtx is NULL.
 */
unsigned int
xmlSecKeyInfoCtxGetFlags(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, 0);

    return(keyInfoCtx->flags);
}

/**
 * @brief Sets the KeyInfo processing flags of a context.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param flags the KeyInfo processing flags.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyInfoCtxSetFlags(xmlSecKeyInfoCtxPtr keyInfoCtx, unsigned int flags) {
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    keyInfoCtx->flags = flags;
    return(0);
}

/**
 * @brief Gets the keys manager of a KeyInfo context.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return the keys manager set with #xmlSecKeyInfoCtxSetKeysMngr, or NULL
 * if @p keyInfoCtx is NULL or no keys manager is set. The returned keys
 * manager is not owned by @p keyInfoCtx; do not destroy it.
 */
xmlSecKeysMngrPtr
xmlSecKeyInfoCtxGetKeysMngr(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    return(keyInfoCtx->keysMngr);
}

/**
 * @brief Sets the keys manager of a KeyInfo context.
 * @details The context does not take ownership of @p keysMngr; do not destroy
 * it while the context is in use. Pass NULL to clear the keys manager.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param keysMngr the pointer to keys manager, or NULL.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyInfoCtxSetKeysMngr(xmlSecKeyInfoCtxPtr keyInfoCtx, xmlSecKeysMngrPtr keysMngr) {
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    keyInfoCtx->keysMngr = keysMngr;
    return(0);
}

/**
 * @brief Gets the mode of a KeyInfo context.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return the mode set with #xmlSecKeyInfoCtxSetMode, or
 * #xmlSecKeyInfoModeRead if @p keyInfoCtx is NULL.
 */
xmlSecKeyInfoMode
xmlSecKeyInfoCtxGetMode(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, xmlSecKeyInfoModeRead);

    return(keyInfoCtx->mode);
}

/**
 * @brief Sets the mode of a KeyInfo context.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param mode the mode (#xmlSecKeyInfoModeRead or #xmlSecKeyInfoModeWrite).
 * On failure the previous value is kept.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyInfoCtxSetMode(xmlSecKeyInfoCtxPtr keyInfoCtx, xmlSecKeyInfoMode mode) {
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2((mode == xmlSecKeyInfoModeRead) || (mode == xmlSecKeyInfoModeWrite), -1);

    keyInfoCtx->mode = mode;
    return(0);
}

/**
 * @brief Gets the maximum base64 line size of a KeyInfo context.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return the maximum base64 line size set with
 * #xmlSecKeyInfoCtxSetBase64LineSize, or -1 if @p keyInfoCtx is NULL.
 */
int
xmlSecKeyInfoCtxGetBase64LineSize(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    return(keyInfoCtx->base64LineSize);
}

/**
 * @brief Sets the maximum base64 line size of a KeyInfo context.
 * @details Use 0 for no line breaks or a value greater than 1; on failure
 * the previous value is kept.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param base64LineSize the maximum base64 line size.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyInfoCtxSetBase64LineSize(xmlSecKeyInfoCtxPtr keyInfoCtx, int base64LineSize) {
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2((base64LineSize == 0) || (base64LineSize > 1), -1);

    keyInfoCtx->base64LineSize = base64LineSize;
    return(0);
}

/**
 * @brief Gets the maximum number of &lt;dsig:KeyInfo/&gt; child elements of a context.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return the maximum number of child elements set with
 * #xmlSecKeyInfoCtxSetMaxKeyInfoChildren, or 0 if @p keyInfoCtx is NULL.
 * 0 disables the limit.
 */
xmlSecSize
xmlSecKeyInfoCtxGetMaxKeyInfoChildren(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, 0);

    return(keyInfoCtx->maxKeyInfoChildren);
}

/**
 * @brief Sets the maximum number of &lt;dsig:KeyInfo/&gt; child elements of a context.
 * @details Use 0 to disable the limit.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param maxKeyInfoChildren the maximum number of child elements.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyInfoCtxSetMaxKeyInfoChildren(xmlSecKeyInfoCtxPtr keyInfoCtx, xmlSecSize maxKeyInfoChildren) {
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    keyInfoCtx->maxKeyInfoChildren = maxKeyInfoChildren;
    return(0);
}

/**
 * @brief Gets the &lt;dsig:RetrievalMethod/&gt; transforms context of a KeyInfo context.
 * @details The returned context is owned by @p keyInfoCtx: do not destroy
 * or finalize it. It is created on demand by
 * #xmlSecKeyInfoCtxEnsureRetrievalMethodCtx() or by
 * &lt;dsig:RetrievalMethod/&gt; processing, so the returned pointer may be
 * NULL until then; use #xmlSecKeyInfoCtxEnsureRetrievalMethodCtx() when a
 * context is needed before any &lt;dsig:RetrievalMethod/&gt; element is
 * processed. Its address is stable until @p keyInfoCtx is finalized
 * or destroyed.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return the pointer to the transforms context, or NULL if @p keyInfoCtx
 * is NULL or the transforms context has not been created yet.
 */
xmlSecTransformCtxPtr
xmlSecKeyInfoCtxGetRetrievalMethodCtx(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    return(keyInfoCtx->retrievalMethodCtx);
}

/**
 * @brief Creates the &lt;dsig:RetrievalMethod/&gt; transforms context of a KeyInfo context on demand.
 * @details Returns the context's &lt;dsig:RetrievalMethod/&gt; transforms
 * context, creating it on demand if it has not been created yet (see
 * #xmlSecKeyInfoCtxGetRetrievalMethodCtx()). The returned context is owned
 * by @p keyInfoCtx: do not destroy or finalize it.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return the pointer to the transforms context, or NULL if @p keyInfoCtx
 * is NULL or an error occurs.
 */
xmlSecTransformCtxPtr
xmlSecKeyInfoCtxEnsureRetrievalMethodCtx(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    if(keyInfoCtx->retrievalMethodCtx == NULL) {
        keyInfoCtx->retrievalMethodCtx = xmlSecTransformCtxCreate();
        if(keyInfoCtx->retrievalMethodCtx == NULL) {
            xmlSecInternalError("xmlSecTransformCtxCreate", NULL);
            return(NULL);
        }
    }
    return(keyInfoCtx->retrievalMethodCtx);
}

/**
 * @brief Gets the maximum &lt;dsig:RetrievalMethod/&gt; recursion level of a context.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return the maximum recursion level set with
 * #xmlSecKeyInfoCtxSetMaxRetrievalMethodLevel, or -1 if @p keyInfoCtx is NULL.
 */
int
xmlSecKeyInfoCtxGetMaxRetrievalMethodLevel(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    return(keyInfoCtx->maxRetrievalMethodLevel);
}

/**
 * @brief Sets the maximum &lt;dsig:RetrievalMethod/&gt; recursion level of a context.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param maxRetrievalMethodLevel the maximum recursion level (must not be
 * negative). On failure the previous value is kept.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyInfoCtxSetMaxRetrievalMethodLevel(xmlSecKeyInfoCtxPtr keyInfoCtx, int maxRetrievalMethodLevel) {
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(maxRetrievalMethodLevel >= 0, -1);

    keyInfoCtx->maxRetrievalMethodLevel = maxRetrievalMethodLevel;
    return(0);
}

/**
 * @brief Gets the &lt;dsig11:KeyInfoReference/&gt; transforms context of a KeyInfo context.
 * @details The returned context is owned by @p keyInfoCtx: do not destroy
 * or finalize it. It is created on demand by
 * #xmlSecKeyInfoCtxEnsureKeyInfoReferenceCtx() or by
 * &lt;dsig11:KeyInfoReference/&gt; processing, so the returned pointer may be
 * NULL until then; use #xmlSecKeyInfoCtxEnsureKeyInfoReferenceCtx() when a
 * context is needed before any &lt;dsig11:KeyInfoReference/&gt; element is
 * processed. Its address is stable until @p keyInfoCtx is finalized
 * or destroyed.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return the pointer to the transforms context, or NULL if @p keyInfoCtx
 * is NULL or the transforms context has not been created yet.
 */
xmlSecTransformCtxPtr
xmlSecKeyInfoCtxGetKeyInfoReferenceCtx(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    return(keyInfoCtx->keyInfoReferenceCtx);
}

/**
 * @brief Creates the &lt;dsig11:KeyInfoReference/&gt; transforms context of a KeyInfo context on demand.
 * @details Returns the context's &lt;dsig11:KeyInfoReference/&gt; transforms
 * context, creating it on demand if it has not been created yet (see
 * #xmlSecKeyInfoCtxGetKeyInfoReferenceCtx()). The returned context is owned
 * by @p keyInfoCtx: do not destroy or finalize it.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return the pointer to the transforms context, or NULL if @p keyInfoCtx
 * is NULL or an error occurs.
 */
xmlSecTransformCtxPtr
xmlSecKeyInfoCtxEnsureKeyInfoReferenceCtx(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    if(keyInfoCtx->keyInfoReferenceCtx == NULL) {
        keyInfoCtx->keyInfoReferenceCtx = xmlSecTransformCtxCreate();
        if(keyInfoCtx->keyInfoReferenceCtx == NULL) {
            xmlSecInternalError("xmlSecTransformCtxCreate", NULL);
            return(NULL);
        }
    }
    return(keyInfoCtx->keyInfoReferenceCtx);
}

/**
 * @brief Gets the maximum &lt;dsig11:KeyInfoReference/&gt; recursion level of a context.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return the maximum recursion level set with
 * #xmlSecKeyInfoCtxSetMaxKeyInfoReferenceLevel, or -1 if @p keyInfoCtx is NULL.
 */
int
xmlSecKeyInfoCtxGetMaxKeyInfoReferenceLevel(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    return(keyInfoCtx->maxKeyInfoReferenceLevel);
}

/**
 * @brief Sets the maximum &lt;dsig11:KeyInfoReference/&gt; recursion level of a context.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param maxKeyInfoReferenceLevel the maximum recursion level (must not be
 * negative). On failure the previous value is kept.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyInfoCtxSetMaxKeyInfoReferenceLevel(xmlSecKeyInfoCtxPtr keyInfoCtx, int maxKeyInfoReferenceLevel) {
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(maxKeyInfoReferenceLevel >= 0, -1);

    keyInfoCtx->maxKeyInfoReferenceLevel = maxKeyInfoReferenceLevel;
    return(0);
}

#ifndef XMLSEC_NO_XMLENC
/**
 * @brief Gets the encryption context of a KeyInfo context.
 * @details The returned context is owned by @p keyInfoCtx and is created
 * lazily as needed; do not destroy it.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return the pointer to the encryption context, or NULL if @p keyInfoCtx
 * is NULL or the encryption context has not been created yet.
 */
xmlSecEncCtxPtr
xmlSecKeyInfoCtxGetEncCtx(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    return(keyInfoCtx->encCtx);
}

/**
 * @brief Gets the transform context flags applied to a lazily created encryption context.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return the flags set with #xmlSecKeyInfoCtxSetEncCtxTransformCtxFlags,
 * or 0 if @p keyInfoCtx is NULL.
 */
unsigned int
xmlSecKeyInfoCtxGetEncCtxTransformCtxFlags(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, 0);

    return(keyInfoCtx->encCtxTransformCtxFlags);
}

/**
 * @brief Sets the transform context flags.
 * @details The flags are applied either immediately (if encryption context was already
 * created) or when encryption context will be lazily created..
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param encCtxTransformCtxFlags the transform context flags.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyInfoCtxSetEncCtxTransformCtxFlags(xmlSecKeyInfoCtxPtr keyInfoCtx, unsigned int encCtxTransformCtxFlags) {
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    keyInfoCtx->encCtxTransformCtxFlags = encCtxTransformCtxFlags;
    if(keyInfoCtx->encCtx != NULL) {
        keyInfoCtx->encCtx->transformCtx.flags = keyInfoCtx->encCtxTransformCtxFlags;
    }
    return(0);
}

/**
 * @brief Gets the maximum &lt;enc:EncryptedKey/&gt; recursion level of a context.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return the maximum recursion level set with
 * #xmlSecKeyInfoCtxSetMaxEncryptedKeyLevel, or -1 if @p keyInfoCtx is NULL.
 */
int
xmlSecKeyInfoCtxGetMaxEncryptedKeyLevel(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    return(keyInfoCtx->maxEncryptedKeyLevel);
}

/**
 * @brief Sets the maximum &lt;enc:EncryptedKey/&gt; recursion level of a context.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param maxEncryptedKeyLevel the maximum recursion level (must not be
 * negative). On failure the previous value is kept.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyInfoCtxSetMaxEncryptedKeyLevel(xmlSecKeyInfoCtxPtr keyInfoCtx, int maxEncryptedKeyLevel) {
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(maxEncryptedKeyLevel >= 0, -1);

    keyInfoCtx->maxEncryptedKeyLevel = maxEncryptedKeyLevel;
    return(0);
}

/**
 * @brief Adds a transform to the enabled transforms of the encryption context used for KeyInfo processing.
 * @details Adds @p transformId to the context's enabled transforms set for the
 * encryption context used when processing &lt;enc:EncryptedKey/&gt;,
 * &lt;enc11:DerivedKey/&gt; or &lt;enc:AgreementMethod/&gt; children of
 * &lt;dsig:KeyInfo/&gt; (created on demand if needed). Adding the same transform
 * more than once is a no-op.
 *
 * When no transforms are added to this set (the set is NULL or empty), the
 * encryption context's transform context has no local enabled transforms and
 * processing consults the global enabled transforms collection
 * (#xmlSecTransformIdsIsEnabled()). Once at least one transform is added, only
 * the transforms in this set are accepted for &lt;enc:EncryptionMethod/&gt;,
 * &lt;enc:AgreementMethod/&gt; and &lt;enc11:KeyDerivationMethod/&gt; elements
 * (and their nested key derivation transforms). A non-empty local set overrides
 * the global default and can enable a transform registered disabled globally.
 *
 * The setting is applied to #encCtx immediately if it already exists, and to
 * the encryption context created by #xmlSecKeyInfoCtxCreateEncCtx() otherwise.
 * It is also propagated by #xmlSecKeyInfoCtxCopyUserPref() and copied to nested
 * KeyInfo contexts of encryption contexts so that nested &lt;dsig:KeyInfo/&gt;
 * elements follow the same rule.
 *
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param transformId the transform klass to enable.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyInfoCtxAddEncCtxEnabledTransform(xmlSecKeyInfoCtxPtr keyInfoCtx, xmlSecTransformId transformId) {
    int ret;

    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(transformId != xmlSecTransformIdUnknown, -1);

    if(keyInfoCtx->encCtxEnabledTransforms == NULL) {
        keyInfoCtx->encCtxEnabledTransforms = xmlSecPtrHashSetCreate();
        if(keyInfoCtx->encCtxEnabledTransforms == NULL) {
            xmlSecInternalError("xmlSecPtrHashSetCreate(encCtxEnabledTransforms)", NULL);
            return(-1);
        }
    }

    ret = xmlSecPtrHashSetAdd(keyInfoCtx->encCtxEnabledTransforms, (xmlSecPtr)transformId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrHashSetAdd(encCtxEnabledTransforms)", xmlSecTransformIdGetName(transformId));
        return(-1);
    }

    if(keyInfoCtx->encCtx != NULL) {
        ret = xmlSecKeyInfoCtxApplyEncCtxEnabledTransforms(keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeyInfoCtxApplyEncCtxEnabledTransforms", NULL);
            return(-1);
        }
    }
    return(0);
}

/**
 * @brief Clears the enabled transforms of the encryption context used for KeyInfo processing.
 * @details Removes all transforms added with #xmlSecKeyInfoCtxAddEncCtxEnabledTransform()
 * from @p keyInfoCtx. After clearing, the set is empty and processing falls back
 * to the global enabled transforms collection (#xmlSecTransformIdsIsEnabled()),
 * not to all transforms. The set itself is kept (only its contents are cleared)
 * if it was created, and any already existing #encCtx is updated.
 *
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyInfoCtxClearEncCtxEnabledTransforms(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    int ret;

    xmlSecAssert2(keyInfoCtx != NULL, -1);

    if(keyInfoCtx->encCtxEnabledTransforms != NULL) {
        xmlSecPtrHashSetClear(keyInfoCtx->encCtxEnabledTransforms);
    }
    if(keyInfoCtx->encCtx != NULL) {
        ret = xmlSecKeyInfoCtxApplyEncCtxEnabledTransforms(keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeyInfoCtxApplyEncCtxEnabledTransforms", NULL);
            return(-1);
        }
    }
    return(0);
}

/**
 * @brief Gets the enabled transforms of the encryption context used for KeyInfo processing.
 * @details Returns the NULL terminated array of the transform klasses explicitly
 * added to the context's enabled transforms set for its encryption context in
 * unspecified order (an array containing only NULL when no transforms were added).
 * The caller is responsible for deallocating the returned array with xmlFree().
 * Only the local set is returned: when it is empty, global enabled transforms
 * apply during processing (see #xmlSecKeyInfoCtxAddEncCtxEnabledTransform()).
 *
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return the NULL terminated array of enabled transform ids, or NULL if an error occurs.
 */
xmlSecTransformId*
xmlSecKeyInfoCtxGetEncCtxEnabledTransforms(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecPtr* res;

    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    if(keyInfoCtx->encCtxEnabledTransforms == NULL) {
        res = (xmlSecPtr*)xmlMalloc(sizeof(xmlSecPtr));
        if(res == NULL) {
            xmlSecMallocError(sizeof(xmlSecPtr), NULL);
            return(NULL);
        }
        res[0] = NULL;
        return((xmlSecTransformId*)res);
    }

    res = xmlSecPtrHashSetGetAll(keyInfoCtx->encCtxEnabledTransforms);
    if(res == NULL) {
        xmlSecInternalError("xmlSecPtrHashSetGetAll(encCtxEnabledTransforms)", NULL);
        return(NULL);
    }
    return((xmlSecTransformId*)res);
}
#endif /* XMLSEC_NO_XMLENC */

#ifndef XMLSEC_NO_X509
/**
 * @brief Gets the time used for X.509 certificate verification of a context.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return the verification time set with
 * #xmlSecKeyInfoCtxSetCertsVerificationTime, or 0 if @p keyInfoCtx is NULL.
 * A value that is not positive means the system clock "now" is used.
 */
time_t
xmlSecKeyInfoCtxGetCertsVerificationTime(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, (time_t)0);

    return(keyInfoCtx->certsVerificationTime);
}

/**
 * @brief Sets the time used for X.509 certificate verification of a context.
 * @details Use a value that is not positive (0 by default) to verify
 * certificates against the system clock "now".
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param certsVerificationTime the verification time.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyInfoCtxSetCertsVerificationTime(xmlSecKeyInfoCtxPtr keyInfoCtx, time_t certsVerificationTime) {
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    keyInfoCtx->certsVerificationTime = certsVerificationTime;
    return(0);
}

/**
 * @brief Gets the maximum certificate chain length of a context.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return the maximum certificate chain length set with
 * #xmlSecKeyInfoCtxSetCertsVerificationDepth, or -1 if @p keyInfoCtx is NULL.
 */
int
xmlSecKeyInfoCtxGetCertsVerificationDepth(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    return(keyInfoCtx->certsVerificationDepth);
}

/**
 * @brief Sets the maximum certificate chain length of a context.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param certsVerificationDepth the maximum certificate chain length (must
 * not be negative). On failure the previous value is kept.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyInfoCtxSetCertsVerificationDepth(xmlSecKeyInfoCtxPtr keyInfoCtx, int certsVerificationDepth) {
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(certsVerificationDepth >= 0, -1);

    keyInfoCtx->certsVerificationDepth = certsVerificationDepth;
    return(0);
}

/**
 * @brief Gets the maximum number of &lt;dsig:X509Data/&gt; child elements of a context.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return the maximum number of child elements set with
 * #xmlSecKeyInfoCtxSetMaxX509DataChildren, or 0 if @p keyInfoCtx is NULL.
 * 0 disables the limit.
 */
xmlSecSize
xmlSecKeyInfoCtxGetMaxX509DataChildren(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, 0);

    return(keyInfoCtx->maxX509DataChildren);
}

/**
 * @brief Sets the maximum number of &lt;dsig:X509Data/&gt; child elements of a context.
 * @details Use 0 to disable the limit.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param maxX509DataChildren the maximum number of child elements.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecKeyInfoCtxSetMaxX509DataChildren(xmlSecKeyInfoCtxPtr keyInfoCtx, xmlSecSize maxX509DataChildren) {
    xmlSecAssert2(keyInfoCtx != NULL, -1);

    keyInfoCtx->maxX509DataChildren = maxX509DataChildren;
    return(0);
}
#endif /* XMLSEC_NO_X509 */

/**
 * @brief Gets the transform operation of a KeyInfo context.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return the operation set by a signature or encryption function, or
 * #xmlSecTransformOperationNone if @p keyInfoCtx is NULL.
 */
xmlSecTransformOperation
xmlSecKeyInfoCtxGetOperation(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, xmlSecTransformOperationNone);

    return(keyInfoCtx->operation);
}

/**
 * @brief Gets the key requirements of a KeyInfo context.
 * @details The returned requirements are embedded in @p keyInfoCtx and owned
 * by it: do not destroy or finalize them. Its address is stable until
 * @p keyInfoCtx is finalized or destroyed. Use the xmlSecKeyReqGet* /
 * xmlSecKeyReqSet* accessors to read and change the individual requirements.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @return the pointer to the key requirements, or NULL if @p keyInfoCtx is NULL.
 */
xmlSecKeyReqPtr
xmlSecKeyInfoCtxGetKeyReq(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(keyInfoCtx != NULL, NULL);

    return(&(keyInfoCtx->keyReq));
}

/**
 * @brief Copies user preferences between KeyInfo contexts.
 * @details Copies user preferences from @p src context to @p dst context. Does not
 * copy the current recursion counters (curRetrievalMethodLevel, curKeyInfoReferenceLevel,
 * curEncryptedKeyLevel)
 * @param dst the pointer to destination context object.
 * @param src the pointer to source context object.
 *
 * @return 0 on success or -1 if an error occurs.
 */
int
xmlSecKeyInfoCtxCopyUserPref(xmlSecKeyInfoCtxPtr dst, xmlSecKeyInfoCtxPtr src) {
    int ret;

    xmlSecAssert2(dst != NULL, -1);
    xmlSecAssert2(src != NULL, -1);

    dst->userData           = src->userData;
    dst->flags              = src->flags;
    dst->keysMngr           = src->keysMngr;
    dst->base64LineSize     = src->base64LineSize;
    dst->maxKeyInfoChildren = src->maxKeyInfoChildren;

    /* enabled key data */
    if(src->enabledKeyData != NULL) {
        /* create a copy first (this can fail) */
        xmlSecPtrHashSetPtr res = xmlSecPtrHashSetDuplicate(src->enabledKeyData);
        if(res == NULL) {
            xmlSecInternalError("xmlSecPtrHashSetDuplicate(enabledKeyData)", NULL);
            return(-1);
        }
        /* destroy dst data (this can not fail) */
        if(dst->enabledKeyData != NULL) {
            xmlSecPtrHashSetDestroy(dst->enabledKeyData);
            dst->enabledKeyData = NULL;
        }
        dst->enabledKeyData = res;
    } else if(dst->enabledKeyData != NULL) {
        /* destroying is the same as NULL: an empty set defers to the
         * global enabled collection */
        xmlSecPtrHashSetDestroy(dst->enabledKeyData);
        dst->enabledKeyData = NULL;
    }
    /* both are NULL */

    /* &lt;dsig:RetrievalMethod/&gt; */
    dst->maxRetrievalMethodLevel = src->maxRetrievalMethodLevel;
    if(src->retrievalMethodCtx != NULL) {
        /* copy src to dst */
        xmlSecTransformCtxPtr res = xmlSecKeyInfoCtxEnsureRetrievalMethodCtx(dst);
        if(res == NULL) {
            xmlSecInternalError("xmlSecKeyInfoCtxEnsureRetrievalMethodCtx", NULL);
            return(-1);
        }
        ret = xmlSecTransformCtxCopyUserPref(res, src->retrievalMethodCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformCtxCopyUserPref(retrievalMethodCtx)", NULL);
            return(-1);
        }
    } else if(dst->retrievalMethodCtx != NULL) {
        /* a NULL source context is the default state */
        xmlSecTransformCtxDestroy(dst->retrievalMethodCtx);
        dst->retrievalMethodCtx = NULL;
    }
    /* both are NULL */

    /* &lt;dsig:KeyInfoReference/&gt; */
    dst->maxKeyInfoReferenceLevel = src->maxKeyInfoReferenceLevel;
    if(src->keyInfoReferenceCtx != NULL) {
        /* copy src to dst */
        xmlSecTransformCtxPtr res = xmlSecKeyInfoCtxEnsureKeyInfoReferenceCtx(dst);
        if(res == NULL) {
            xmlSecInternalError("xmlSecKeyInfoCtxEnsureKeyInfoReferenceCtx", NULL);
            return(-1);
        }
        ret = xmlSecTransformCtxCopyUserPref(res, src->keyInfoReferenceCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformCtxCopyUserPref(keyInfoReferenceCtx)", NULL);
            return(-1);
        }
    } else if(dst->keyInfoReferenceCtx != NULL) {
        /* a NULL source context is the default state */
        xmlSecTransformCtxDestroy(dst->keyInfoReferenceCtx);
        dst->keyInfoReferenceCtx = NULL;
    }
    /* both are NULL */

    /* <enc:EncryptedKey /> */
#ifndef XMLSEC_NO_XMLENC
    /* enabled transforms for the encryption context */
    if(src->encCtxEnabledTransforms != NULL) {
        /* create a copy first (this can fail) */
        xmlSecPtrHashSetPtr res = xmlSecPtrHashSetDuplicate(src->encCtxEnabledTransforms);
        if(res == NULL) {
            xmlSecInternalError("xmlSecPtrHashSetDuplicate(encCtxEnabledTransforms)", NULL);
            return(-1);
        }
        /* destroy dst data (this can not fail) */
        if(dst->encCtxEnabledTransforms != NULL) {
            xmlSecPtrHashSetDestroy(dst->encCtxEnabledTransforms);
            dst->encCtxEnabledTransforms = NULL;
        }
        dst->encCtxEnabledTransforms = res;
    } else if(dst->encCtxEnabledTransforms != NULL) {
        /* destroying is the same as NULL: an empty set defers to the
         * global enabled collection */
        xmlSecPtrHashSetDestroy(dst->encCtxEnabledTransforms);
        dst->encCtxEnabledTransforms = NULL;
    }
    /* both are NULL */

    dst->encCtxTransformCtxFlags = src->encCtxTransformCtxFlags;
    if((src->encCtx != NULL) && (dst->encCtx != NULL)) {
        ret = xmlSecEncCtxCopyUserPref(dst->encCtx, src->encCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecEncCtxCopyUserPref", NULL);
            return(-1);
        }
        dst->encCtx->mode = xmlSecEncCtxModeEncryptedKey;
    }
    /* keep any already existing encCtx transform context in sync with the
     * copied preferences (this runs after xmlSecEncCtxCopyUserPref() above
     * so its transform context copy does not overwrite the set) */
    if(dst->encCtx != NULL) {
        ret = xmlSecKeyInfoCtxApplyEncCtxEnabledTransforms(dst);
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeyInfoCtxApplyEncCtxEnabledTransforms", NULL);
            return(-1);
        }
    }
    dst->maxEncryptedKeyLevel   = src->maxEncryptedKeyLevel;
#endif /* XMLSEC_NO_XMLENC */

    /* <dsig:X509Data /> */
#ifndef XMLSEC_NO_X509
    dst->certsVerificationTime  = src->certsVerificationTime;
    dst->certsVerificationDepth = src->certsVerificationDepth;
    dst->maxX509DataChildren    = src->maxX509DataChildren;
#endif /* XMLSEC_NO_X509 */

    return(0);
}

/**
 * Looks up the key data class of an XML node in the global collection of all registered key
 * data (regardless of the enabled state) and then verifies it against the KeyInfo context.
 *
 * On return @p dataId holds the key data class of @p node, or #xmlSecKeyDataIdUnknown when
 * @p node is not a known key data element for @p usage or when its key data is disabled and
 * skipped; the caller must skip such a node.
 *
 * @return 0 if @p node can be processed or must be skipped (the "unknown node" and the
 * "disabled key data" cases under the lax schema validation) or -1 if @p node has to be
 * rejected (an unknown node or a disabled key data when the strict schema validation flag
 * is set).
 */
static inline int
xmlSecKeyInfoCtxFindDataIdForNode(
    xmlSecKeyDataId typeId,
    xmlSecKeyInfoCtxPtr keyInfoCtx,
    xmlNodePtr node,
    xmlSecKeyDataUsage usage,
    xmlSecKeyDataId* dataId
) {
    int ret;

    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(dataId != NULL, -1);

    ret = xmlSecKeyInfoCtxFindDataIdByNode(
        keyInfoCtx,
        node->name,
        xmlSecGetNodeNsHref(node),
        usage,
        dataId
    );
    if(ret < 0) {
        return(-1);
    }
    if(ret == 0) {
        if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_STOP_ON_UNKNOWN_CHILD) != 0) {
            /* strict schema validation: abort */
            if((*dataId) != xmlSecKeyDataIdUnknown) {
                xmlSecOtherError(XMLSEC_ERRORS_R_KEYDATA_DISABLED,
                    xmlSecKeyDataIdGetName(*dataId), XMLSEC_ERRORS_NO_MESSAGE);
            } else {
                xmlSecUnexpectedNodeError(node, xmlSecKeyDataIdGetName(typeId));
            }
            (*dataId) = xmlSecKeyDataIdUnknown;
            return(-1);
        }
        /* lax schema validation: skip this node (undefined or disabled) */
        (*dataId) = xmlSecKeyDataIdUnknown;
        return(0);
    }
    xmlSecAssert2((*dataId) != xmlSecKeyDataIdUnknown, -1); /* defensive check, should not be possible */

    /* check against expected type (application can disable it) */
    if((typeId != xmlSecKeyDataIdUnknown) && (typeId != (*dataId))) {
        if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_RETRMETHOD_STOP_ON_MISMATCH_HREF) != 0) {
            xmlSecOtherError3(XMLSEC_ERRORS_R_RETRIEVAL_TYPE_MISMATCH, NULL,
                "expectedType=%s,actualType=%s",
                xmlSecErrorsSafeString(xmlSecKeyDataIdGetName(typeId)),
                xmlSecErrorsSafeString(xmlSecKeyDataIdGetName(*dataId))
            );
            return(-1);
        }
    }

    /* success */
    return(0);
}

/* Prints the names of the enabled key data klasses of @p set to @p output
 * (in hash-table slot order, which is not insertion order). The caller
 * prints the prefix; this function prints the trailing newline. */
static void
xmlSecKeyInfoCtxDebugDumpEnabledKeyData(xmlSecPtrHashSetPtr set, FILE* output) {
    xmlSecSize ii;
    int first = 1;

    xmlSecAssert(set != NULL);
    xmlSecAssert(output != NULL);

    for(ii = 0; ii < set->size; ++ii) {
        if(set->data[ii] == NULL) {
            continue;
        }
        if(!first) {
            fputs(",", output);
        }
        fprintf(output, "\"%s\"", (const char*)xmlSecKeyDataIdGetName((xmlSecKeyDataId)set->data[ii]));
        first = 0;
    }
    fputc('\n', output);
}

/* Prints the enabled key data klasses of @p set to @p output as XML entries
 * (in the unspecified order of the underlying set). The caller prints the
 * surrounding tags. */
static void
xmlSecKeyInfoCtxDebugXmlDumpEnabledKeyData(xmlSecPtrHashSetPtr set, FILE* output) {
    xmlSecSize ii;

    xmlSecAssert(set != NULL);
    xmlSecAssert(output != NULL);

    for(ii = 0; ii < set->size; ++ii) {
        if(set->data[ii] == NULL) {
            continue;
        }
        fprintf(output, "<DataId name=\"");
        xmlSecPrintXmlString(output, xmlSecKeyDataIdGetName((xmlSecKeyDataId)set->data[ii]));
        fprintf(output, "\"/>\n");
    }
}

/**
 * @brief Prints KeyInfo context state for debugging.
 * @details Prints user settings and current context state to @p output.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param output the output file pointer.
 */
void
xmlSecKeyInfoCtxDebugDump(xmlSecKeyInfoCtxPtr keyInfoCtx, FILE* output) {
    xmlSecAssert(keyInfoCtx != NULL);
    xmlSecAssert(output != NULL);

    switch(keyInfoCtx->mode) {
        case xmlSecKeyInfoModeRead:
            fprintf(output, "= KEY INFO READ CONTEXT\n");
            break;
        case xmlSecKeyInfoModeWrite:
            fprintf(output, "= KEY INFO WRITE CONTEXT\n");
            break;
    }

    fprintf(output, "== flags: 0x%08x\n", keyInfoCtx->flags);
    if(xmlSecPtrHashSetIsEmpty(keyInfoCtx->enabledKeyData) == 0) {
        fprintf(output, "== enabled key data: ");
        xmlSecKeyInfoCtxDebugDumpEnabledKeyData(keyInfoCtx->enabledKeyData, output);
    }

    fprintf(output, "== maxKeyInfoChildren: " XMLSEC_SIZE_FMT "\n", keyInfoCtx->maxKeyInfoChildren);
#ifndef XMLSEC_NO_X509
    fprintf(output, "== maxX509DataChildren: " XMLSEC_SIZE_FMT "\n", keyInfoCtx->maxX509DataChildren);
    fprintf(output, "== certsVerificationDepth: %d\n", keyInfoCtx->certsVerificationDepth);
#endif /* XMLSEC_NO_X509 */

    fprintf(output, "== RetrievalMethod level (cur/max): %d/%d\n",
            keyInfoCtx->curRetrievalMethodLevel, keyInfoCtx->maxRetrievalMethodLevel);
    if(keyInfoCtx->retrievalMethodCtx != NULL) {
        xmlSecTransformCtxDebugDump(keyInfoCtx->retrievalMethodCtx, output);
    }

    fprintf(output, "== KeyInfoReference level (cur/max): %d/%d\n",
            keyInfoCtx->curKeyInfoReferenceLevel, keyInfoCtx->maxKeyInfoReferenceLevel);
    if(keyInfoCtx->keyInfoReferenceCtx != NULL) {
        xmlSecTransformCtxDebugDump(keyInfoCtx->keyInfoReferenceCtx, output);
    }

#ifndef XMLSEC_NO_XMLENC
    fprintf(output, "== EncryptedKey level (cur/max): %d/%d\n",
            keyInfoCtx->curEncryptedKeyLevel, keyInfoCtx->maxEncryptedKeyLevel);
    fprintf(output, "== encCtxTransformCtxFlags: 0x%08x\n", keyInfoCtx->encCtxTransformCtxFlags);
    if(keyInfoCtx->encCtx != NULL) {
        xmlSecEncCtxDebugDump(keyInfoCtx->encCtx, output);
    }
#endif /* XMLSEC_NO_XMLENC */

    xmlSecKeyReqDebugDump(&(keyInfoCtx->keyReq), output);
}

/**
 * @brief Prints KeyInfo context state in XML format for debugging.
 * @details Prints user settings and current context state in XML format to @p output.
 * @param keyInfoCtx the pointer to &lt;dsig:KeyInfo/&gt; element processing context.
 * @param output the output file pointer.
 */
void
xmlSecKeyInfoCtxDebugXmlDump(xmlSecKeyInfoCtxPtr keyInfoCtx, FILE* output) {
    xmlSecAssert(keyInfoCtx != NULL);
    xmlSecAssert(output != NULL);

    switch(keyInfoCtx->mode) {
        case xmlSecKeyInfoModeRead:
            fprintf(output, "<KeyInfoReadContext>\n");
            break;
        case xmlSecKeyInfoModeWrite:
            fprintf(output, "<KeyInfoWriteContext>\n");
            break;
    }

    fprintf(output, "<Flags>%08x</Flags>\n", keyInfoCtx->flags);
    if(xmlSecPtrHashSetIsEmpty(keyInfoCtx->enabledKeyData) == 0) {
        fprintf(output, "<EnabledKeyData>\n");
        xmlSecKeyInfoCtxDebugXmlDumpEnabledKeyData(keyInfoCtx->enabledKeyData, output);
        fprintf(output, "</EnabledKeyData>\n");
    }

    fprintf(output, "<MaxKeyInfoChildren>" XMLSEC_SIZE_FMT "</MaxKeyInfoChildren>\n", keyInfoCtx->maxKeyInfoChildren);
#ifndef XMLSEC_NO_X509
    fprintf(output, "<MaxX509DataChildren>" XMLSEC_SIZE_FMT "</MaxX509DataChildren>\n", keyInfoCtx->maxX509DataChildren);
    fprintf(output, "<CertsVerificationDepth>%d</CertsVerificationDepth>\n", keyInfoCtx->certsVerificationDepth);
#endif /* XMLSEC_NO_X509 */

    fprintf(output, "<RetrievalMethodLevel cur=\"%d\" max=\"%d\" />\n",
        keyInfoCtx->curRetrievalMethodLevel, keyInfoCtx->maxRetrievalMethodLevel);
    if(keyInfoCtx->retrievalMethodCtx != NULL) {
        xmlSecTransformCtxDebugXmlDump(keyInfoCtx->retrievalMethodCtx, output);
    }

    fprintf(output, "<KeyInfoReferenceLevel cur=\"%d\" max=\"%d\" />\n",
        keyInfoCtx->curKeyInfoReferenceLevel, keyInfoCtx->maxKeyInfoReferenceLevel);
    if(keyInfoCtx->keyInfoReferenceCtx != NULL) {
        xmlSecTransformCtxDebugXmlDump(keyInfoCtx->keyInfoReferenceCtx, output);
    }

#ifndef XMLSEC_NO_XMLENC
    fprintf(output, "<EncryptedKeyLevel cur=\"%d\" max=\"%d\" />\n",
        keyInfoCtx->curEncryptedKeyLevel, keyInfoCtx->maxEncryptedKeyLevel);
    fprintf(output, "<EncCtxTransformCtxFlags>%08x</EncCtxTransformCtxFlags>\n",
        keyInfoCtx->encCtxTransformCtxFlags);
    if(keyInfoCtx->encCtx != NULL) {
        xmlSecEncCtxDebugXmlDump(keyInfoCtx->encCtx, output);
    }
#endif /* XMLSEC_NO_XMLENC */

    xmlSecKeyReqDebugXmlDump(&(keyInfoCtx->keyReq), output);
    switch(keyInfoCtx->mode) {
        case xmlSecKeyInfoModeRead:
            fprintf(output, "</KeyInfoReadContext>\n");
            break;
        case xmlSecKeyInfoModeWrite:
            fprintf(output, "</KeyInfoWriteContext>\n");
            break;
    }
}

/******************************************************************************
 *
 * &lt;dsig:KeyName/&gt; processing
 *
 *****************************************************************************/
static int                      xmlSecKeyDataNameXmlRead        (xmlSecKeyDataId id,
                                                                 xmlSecKeyPtr key,
                                                                 xmlNodePtr node,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);
static int                      xmlSecKeyDataNameXmlWrite       (xmlSecKeyDataId id,
                                                                 xmlSecKeyPtr key,
                                                                 xmlNodePtr node,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);

static xmlSecKeyDataKlass xmlSecKeyDataNameKlass = {
    sizeof(xmlSecKeyDataKlass),
    sizeof(xmlSecKeyData),

    /* data */
    xmlSecNameKeyName,
    xmlSecKeyDataUsageKeyInfoNode | xmlSecKeyDataUsageRetrievalMethodNodeXml, /* xmlSecKeyDataUsage usage; */
    NULL,                                       /* const xmlChar* href; */
    xmlSecNodeKeyName,                          /* const xmlChar* dataNodeName; */
    xmlSecDSigNs,                               /* const xmlChar* dataNodeNs; */

    /* constructors/destructor */
    NULL,                                       /* xmlSecKeyDataInitMethod initialize; */
    NULL,                                       /* xmlSecKeyDataDuplicateMethod duplicate; */
    NULL,                                       /* xmlSecKeyDataFinalizeMethod finalize; */
    NULL,                                       /* xmlSecKeyDataGenerateMethod generate; */

    /* get info */
    NULL,                                       /* xmlSecKeyDataGetTypeMethod getType; */
    NULL,                                       /* xmlSecKeyDataGetSizeMethod getSize; */
    NULL,                                       /* DEPRECATED xmlSecKeyDataGetIdentifier getIdentifier; */

    /* read/write */
    xmlSecKeyDataNameXmlRead,                   /* xmlSecKeyDataXmlReadMethod xmlRead; */
    xmlSecKeyDataNameXmlWrite,                  /* xmlSecKeyDataXmlWriteMethod xmlWrite; */
    NULL,                                       /* xmlSecKeyDataBinReadMethod binRead; */
    NULL,                                       /* xmlSecKeyDataBinWriteMethod binWrite; */

    /* debug */
    NULL,                                       /* xmlSecKeyDataDebugDumpMethod debugDump; */
    NULL,                                       /* xmlSecKeyDataDebugDumpMethod debugXmlDump; */

    /* reserved for the future */
    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief Gets the KeyName element key data klass.
 * @details The &lt;dsig:KeyName/&gt; element key data klass
 * (http://www.w3.org/TR/xmldsig-core/#sec-KeyName):
 *
 * The KeyName element contains a string value (in which white space is
 * significant) which may be used by the signer to communicate a key
 * identifier to the recipient. Typically, KeyName contains an identifier
 * related to the key pair used to sign the message, but it may contain
 * other protocol-related information that indirectly identifies a key pair.
 * (Common uses of KeyName include simple string names for keys, a key index,
 * a distinguished name (DN), an email address, etc.)
 *
 * @return the &lt;dsig:KeyName/&gt; element processing key data klass.
 */
xmlSecKeyDataId
xmlSecKeyDataNameGetKlass(void) {
    return(&xmlSecKeyDataNameKlass);
}

static int
xmlSecKeyDataNameXmlRead(xmlSecKeyDataId id, xmlSecKeyPtr key, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlChar* newName;
    const xmlChar* oldName;
    int ret;

    xmlSecAssert2(id == xmlSecKeyDataNameId, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->mode == xmlSecKeyInfoModeRead, -1);

    /* read key name */
    newName = xmlSecGetNodeContentAndTrim(node);
    if((newName == NULL) || (newName[0] == '\0')) {
        xmlSecInvalidNodeContentError(node, xmlSecKeyDataIdGetName(id), "empty");
        if(newName != NULL) {
            xmlFree(newName);
        }
        return(-1);
    }

    /* try to find key in the manager */
    if((xmlSecKeyGetValue(key) == NULL) && (keyInfoCtx->keysMngr != NULL)) {
        xmlSecKeyPtr tmpKey;

        tmpKey = xmlSecKeysMngrFindKey(keyInfoCtx->keysMngr, newName, keyInfoCtx);
        if(tmpKey != NULL) {
            /* set results, do not use xmlSecKeyCheckAndSetValue() because key from keys manager wins
             * and we already checked key requirements */
            ret = xmlSecKeySwap(key, tmpKey);
            if(ret < 0) {
                xmlSecInternalError("xmlSecKeySwap", xmlSecKeyDataIdGetName(id));
                xmlSecKeyDestroy(tmpKey);
                xmlFree(newName);
                return(-1);
            }
            xmlSecKeyDestroy(tmpKey);
            tmpKey = NULL;

            /* and set the key name */
            ret = xmlSecKeySetName(key, newName);
            if(ret < 0) {
                xmlSecInternalError("xmlSecKeySetName", xmlSecKeyDataIdGetName(id));
                xmlFree(newName);
                return(-1);
            }

            /* done */
            xmlFree(newName);
            return(0);
        }
        /* key not found in the manager; fall through to set the name anyway */
    }

    /* if we already have a keyname, make sure that it matches or set it */
    oldName = xmlSecKeyGetName(key);
    if(oldName != NULL) {
        if(!xmlStrEqual(oldName, newName)) {
            xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_KEY_DATA, xmlSecKeyDataIdGetName(id), "key name mismatch");
            xmlFree(newName);
            return(-1);
        }
    } else {
        ret = xmlSecKeySetName(key, newName);
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeySetName", xmlSecKeyDataIdGetName(id));
            xmlFree(newName);
            return(-1);
        }
    }

    /* done */
    xmlFree(newName);
    return(0);
}

static int
xmlSecKeyDataNameXmlWrite(xmlSecKeyDataId id, xmlSecKeyPtr key, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    const xmlChar* name;
    int ret;

    xmlSecAssert2(id == xmlSecKeyDataNameId, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->mode == xmlSecKeyInfoModeWrite, -1);

    name = xmlSecKeyGetName(key);
    if(name == NULL) {
        return(0);
    }

    if(!xmlSecIsEmptyNode(node)) {
        return(0);
    }

    ret = xmlSecNodeEncodeAndSetContent(node, name);
    if(ret < 0) {
        xmlSecInternalError("xmlSecNodeEncodeAndSetContent", NULL);
        return(-1);
    }

    /* done */
    return(0);
}

/******************************************************************************
 *
 * &lt;dsig:KeyValue/&gt; processing
 *
 *****************************************************************************/
static int                      xmlSecKeyDataValueXmlRead       (xmlSecKeyDataId id,
                                                                 xmlSecKeyPtr key,
                                                                 xmlNodePtr node,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);
static int                      xmlSecKeyDataValueXmlWrite      (xmlSecKeyDataId id,
                                                                 xmlSecKeyPtr key,
                                                                 xmlNodePtr node,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);

static xmlSecKeyDataKlass xmlSecKeyDataValueKlass = {
    sizeof(xmlSecKeyDataKlass),
    sizeof(xmlSecKeyData),

    /* data */
    xmlSecNameKeyValue,
    xmlSecKeyDataUsageKeyInfoNode | xmlSecKeyDataUsageRetrievalMethodNodeXml, /* xmlSecKeyDataUsage usage; */
    NULL,                                       /* const xmlChar* href; */
    xmlSecNodeKeyValue,                         /* const xmlChar* dataNodeName; */
    xmlSecDSigNs,                               /* const xmlChar* dataNodeNs; */

    /* constructors/destructor */
    NULL,                                       /* xmlSecKeyDataInitMethod initialize; */
    NULL,                                       /* xmlSecKeyDataDuplicateMethod duplicate; */
    NULL,                                       /* xmlSecKeyDataFinalizeMethod finalize; */
    NULL,                                       /* xmlSecKeyDataGenerateMethod generate; */

    /* get info */
    NULL,                                       /* xmlSecKeyDataGetTypeMethod getType; */
    NULL,                                       /* xmlSecKeyDataGetSizeMethod getSize; */
    NULL,                                       /* DEPRECATED xmlSecKeyDataGetIdentifier getIdentifier; */

    /* read/write */
    xmlSecKeyDataValueXmlRead,                  /* xmlSecKeyDataXmlReadMethod xmlRead; */
    xmlSecKeyDataValueXmlWrite,                 /* xmlSecKeyDataXmlWriteMethod xmlWrite; */
    NULL,                                       /* xmlSecKeyDataBinReadMethod binRead; */
    NULL,                                       /* xmlSecKeyDataBinWriteMethod binWrite; */

    /* debug */
    NULL,                                       /* xmlSecKeyDataDebugDumpMethod debugDump; */
    NULL,                                       /* xmlSecKeyDataDebugDumpMethod debugXmlDump; */

    /* reserved for the future */
    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief Gets the KeyValue element key data klass.
 * @details The &lt;dsig:KeyValue/&gt; element key data klass
 * (http://www.w3.org/TR/xmldsig-core/#sec-KeyValue):
 *
 * The KeyValue element contains a single public key that may be useful in
 * validating the signature.
 *
 * @return the &lt;dsig:KeyValue/&gt; element processing key data klass.
 */
xmlSecKeyDataId
xmlSecKeyDataValueGetKlass(void) {
    return(&xmlSecKeyDataValueKlass);
}

static int
xmlSecKeyDataValueXmlRead(xmlSecKeyDataId id, xmlSecKeyPtr key, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecKeyDataId dataId;
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(id == xmlSecKeyDataValueId, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->mode == xmlSecKeyInfoModeRead, -1);

    cur = xmlSecGetNextElementNode(node->children);
    if(cur == NULL) {
        /* just an empty node */
        if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_STOP_ON_EMPTY_NODE) != 0) {
            xmlSecInvalidNodeContentError(node, xmlSecKeyDataIdGetName(id), "empty");
            return(-1);
        }
        return(0);
    }

    /* find data id */
    ret = xmlSecKeyInfoCtxFindDataIdByNode(
        keyInfoCtx,
        cur->name,
        xmlSecGetNodeNsHref(cur),
        xmlSecKeyDataUsageKeyValueNodeRead,
        &dataId
    );
    if(ret < 0) {
        return(-1);
    }
    if(ret == 1) {
        xmlSecAssert2(dataId != xmlSecKeyDataIdUnknown, -1); /* defensive check, should not be possible */

        /* read data node */
        ret = xmlSecKeyDataXmlRead(dataId, key, cur, keyInfoCtx);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecKeyDataXmlRead", xmlSecKeyDataIdGetName(dataId),
                "node=%s", xmlSecErrorsSafeString(cur->name));
            return(-1);
        }
    } else {
        if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_KEYVALUE_STOP_ON_UNKNOWN_CHILD) != 0) {
            /* strict schema validation: abort */
            if(dataId != xmlSecKeyDataIdUnknown) {
                xmlSecOtherError(XMLSEC_ERRORS_R_KEYDATA_DISABLED,
                    xmlSecKeyDataIdGetName(dataId), XMLSEC_ERRORS_NO_MESSAGE);
            } else {
                xmlSecUnexpectedNodeError(cur, xmlSecKeyDataIdGetName(id));
            }
            return(-1);
        }
        /* lax schema validation - ignore this node */
    }

    /* &lt;dsig:KeyValue/&gt; may have only one node */
    cur = xmlSecGetNextElementNode(cur->next);
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, xmlSecKeyDataIdGetName(id));
        return(-1);
    }

    return(0);
}

static int
xmlSecKeyDataValueXmlWrite(xmlSecKeyDataId id, xmlSecKeyPtr key, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    const xmlChar* nodeName;
    const xmlChar* nodeNs;
    xmlNodePtr cur;
    int ret;

    xmlSecAssert2(id == xmlSecKeyDataValueId, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->mode == xmlSecKeyInfoModeWrite, -1);

    if(!xmlSecKeyDataIsValid(key->value) ||
       !xmlSecKeyDataCheckUsage(key->value, xmlSecKeyDataUsageKeyValueNodeWrite)) {
        /* nothing to write */
        return(0);
    }
    if(xmlSecPtrHashSetIsEmpty(keyInfoCtx->enabledKeyData) == 0) {
        ret = xmlSecPtrHashSetContains(keyInfoCtx->enabledKeyData, (xmlSecPtr)key->value->id);
        if(ret < 0) {
            xmlSecInternalError("xmlSecPtrHashSetContains(enabledKeyData)", xmlSecKeyDataIdGetName(id));
            return(-1);
        }
        if(ret == 0) {
            /* we are not enabled to write out key data with this id */
            return(0);
        }
    }
    ret = xmlSecKeyReqMatchKey(&(keyInfoCtx->keyReq), key);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyReqMatchKey", xmlSecKeyDataIdGetName(id));
        return(-1);
    }
    if(ret == 0) {
        /* we are not allowed to write out this key */
        return(0);
    }

    nodeName = key->value->id->dataNodeName;
    nodeNs = key->value->id->dataNodeNs;
    xmlSecAssert2(nodeName != NULL, -1);

    /* remove all existing key value */
    if(xmlSecNodeSetContent(node, NULL) < 0) {
        return(-1);
    }

    /* create key node */
    cur = xmlSecAddChild(node, nodeName, nodeNs);
    if(cur == NULL) {
        xmlSecInternalError2("xmlSecAddChild",
                             xmlSecKeyDataIdGetName(id),
                             "node=%s",
                             xmlSecErrorsSafeString(xmlSecNodeGetName(node)));
        return(-1);
    }

    ret = xmlSecKeyDataXmlWrite(key->value->id, key, cur, keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecKeyDataXmlWrite",
                             xmlSecKeyDataIdGetName(id),
                             "node=%s",
                             xmlSecErrorsSafeString(xmlSecNodeGetName(cur)));
        return(-1);
    }

    return(0);
}

/******************************************************************************
 *
 * &lt;dsig:RetrievalMethod/&gt; processing
 *
 *****************************************************************************/
static int                      xmlSecKeyDataRetrievalMethodXmlRead(xmlSecKeyDataId id,
                                                                 xmlSecKeyPtr key,
                                                                 xmlNodePtr node,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);
static int                      xmlSecKeyDataRetrievalMethodXmlWrite(xmlSecKeyDataId id,
                                                                 xmlSecKeyPtr key,
                                                                 xmlNodePtr node,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);



static xmlSecKeyDataKlass xmlSecKeyDataRetrievalMethodKlass = {
    sizeof(xmlSecKeyDataKlass),
    sizeof(xmlSecKeyData),

    /* data */
    xmlSecNameRetrievalMethod,
    xmlSecKeyDataUsageKeyInfoNode | xmlSecKeyDataUsageRetrievalMethodNodeXml, /* xmlSecKeyDataUsage usage; */
    NULL,                                       /* const xmlChar* href; */
    xmlSecNodeRetrievalMethod,                  /* const xmlChar* dataNodeName; */
    xmlSecDSigNs,                               /* const xmlChar* dataNodeNs; */

    /* constructors/destructor */
    NULL,                                       /* xmlSecKeyDataInitMethod initialize; */
    NULL,                                       /* xmlSecKeyDataDuplicateMethod duplicate; */
    NULL,                                       /* xmlSecKeyDataFinalizeMethod finalize; */
    NULL,                                       /* xmlSecKeyDataGenerateMethod generate; */

    /* get info */
    NULL,                                       /* xmlSecKeyDataGetTypeMethod getType; */
    NULL,                                       /* xmlSecKeyDataGetSizeMethod getSize; */
    NULL,                                       /* DEPRECATED xmlSecKeyDataGetIdentifier getIdentifier; */

    /* read/write */
    xmlSecKeyDataRetrievalMethodXmlRead,        /* xmlSecKeyDataXmlReadMethod xmlRead; */
    xmlSecKeyDataRetrievalMethodXmlWrite,       /* xmlSecKeyDataXmlWriteMethod xmlWrite; */
    NULL,                                       /* xmlSecKeyDataBinReadMethod binRead; */
    NULL,                                       /* xmlSecKeyDataBinWriteMethod binWrite; */

    /* debug */
    NULL,                                       /* xmlSecKeyDataDebugDumpMethod debugDump; */
    NULL,                                       /* xmlSecKeyDataDebugDumpMethod debugXmlDump; */

    /* reserved for the future */
    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

static int                      xmlSecKeyDataRetrievalMethodReadXmlResult(xmlSecKeyDataId typeId,
                                                                 xmlSecKeyPtr key,
                                                                 const xmlChar* buffer,
                                                                 xmlSecSize bufferSize,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);
static int                      xmlSecKeyDataRetrievalMethodCheckIfXml(const xmlChar* buffer,
                                                                 xmlSecSize bufferSize);

/**
 * @brief Gets the RetrievalMethod element key data klass.
 * @details The &lt;dsig:RetrievalMethod/&gt; element key data klass
 * (http://www.w3.org/TR/xmldsig-core/#sec-RetrievalMethod):
 * A RetrievalMethod element within KeyInfo is used to convey a reference to
 * KeyInfo information that is stored at another location. For example,
 * several signatures in a document might use a key verified by an X.509v3
 * certificate chain appearing once in the document or remotely outside the
 * document; each signature's KeyInfo can reference this chain using a single
 * RetrievalMethod element instead of including the entire chain with a
 * sequence of X509Certificate elements.
 *
 * RetrievalMethod uses the same syntax and dereferencing behavior as
 * Reference's URI and The Reference Processing Model.
 *
 * @return the &lt;dsig:RetrievalMethod/&gt; element processing key data klass.
 */
xmlSecKeyDataId
xmlSecKeyDataRetrievalMethodGetKlass(void) {
    return(&xmlSecKeyDataRetrievalMethodKlass);
}

static int
xmlSecKeyDataRetrievalMethodXmlRead(xmlSecKeyDataId id, xmlSecKeyPtr key, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecKeyDataId dataId = xmlSecKeyDataIdUnknown;
    xmlSecTransformCtxPtr retrievalMethodCtx = NULL;
    xmlChar *retrType = NULL;
    xmlChar *uri = NULL;
    xmlNodePtr cur;
    xmlAttrPtr attr;
    xmlSecBuffer resultBuffer;
    int resultBufferInitialized = 0;
    int res = -1;
    int ret;

    xmlSecAssert2(id == xmlSecKeyDataRetrievalMethodId, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(node->doc != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->mode == xmlSecKeyInfoModeRead, -1);

    /* check retrieval level */
    if(keyInfoCtx->curRetrievalMethodLevel >= keyInfoCtx->maxRetrievalMethodLevel) {
        xmlSecOtherError3(XMLSEC_ERRORS_R_MAX_RETRIEVALS_LEVEL, xmlSecKeyDataIdGetName(id),
            "cur=%d;max=%d", keyInfoCtx->curRetrievalMethodLevel, keyInfoCtx->maxRetrievalMethodLevel);
        return(-1);
    }
    ++keyInfoCtx->curRetrievalMethodLevel;

    ret = xmlSecBufferInitialize(&resultBuffer, 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize", xmlSecKeyDataIdGetName(id));
        goto done;
    }
    resultBufferInitialized = 1;

    /* the unqualified Type attribute is optional per the XML Signature schema */
    attr = xmlHasNsProp(node, xmlSecAttrType, NULL);
    if((attr != NULL) && (attr->type == XML_ATTRIBUTE_NODE) && (attr->children != NULL)) {
        retrType = xmlNodeListGetString(attr->doc, attr->children, 1);
        if(retrType == NULL) {
            xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(node));
            goto done;
        }
    }
    if(retrType != NULL) {
        ret = xmlSecKeyInfoCtxFindDataIdByHref(keyInfoCtx, retrType,
            xmlSecKeyDataUsageRetrievalMethodNode, &dataId);
        if(ret < 0) {
            /* hard abord on errors */
            xmlSecInternalError("xmlSecKeyInfoCtxFindDataIdByHref", xmlSecErrorsSafeString(retrType));
            goto done;
        }
        if(ret == 0) {
            /* hard abort on unknown or disabled data */
            goto done;
        }
    }

    /* the Type attribute is optional per the XML Signature schema; with the flag set
     * a missing or unregistered Type is rejected too (fail-closed, see the flag
     * documentation); a registered but disabled Type is rejected above in both modes */
    if(
        (dataId == xmlSecKeyDataIdUnknown) &&
        ((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_RETRMETHOD_STOP_ON_UNKNOWN_HREF) != 0)
    ) {
        xmlSecInvalidNodeAttributeError(node, xmlSecAttrType, xmlSecKeyDataIdGetName(id),
            (retrType != NULL) ? "retrieval type is unknown" : "missing");
        goto done;
    }

    /* reset prev retrieval method context (created on demand) */
    retrievalMethodCtx = xmlSecKeyInfoCtxEnsureRetrievalMethodCtx(keyInfoCtx);
    if(retrievalMethodCtx == NULL) {
        xmlSecInternalError("xmlSecKeyInfoCtxEnsureRetrievalMethodCtx", xmlSecKeyDataIdGetName(id));
        goto done;
    }
    xmlSecTransformCtxReset(retrievalMethodCtx);

    /* the unqualified URI attribute is required per the XML Signature schema */
    attr = xmlHasNsProp(node, xmlSecAttrURI, NULL);
    if((attr == NULL) || (attr->type != XML_ATTRIBUTE_NODE) || (attr->children == NULL)) {
        xmlSecInvalidNodeAttributeError(node, xmlSecAttrURI, xmlSecKeyDataIdGetName(id),
            "empty or missing");
        goto done;
    }
    uri = xmlNodeListGetString(attr->doc, attr->children, 1);
    if(uri == NULL) {
        xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(node));
        goto done;
    }

    /* set start URI and check that it is enabled */
    ret = xmlSecTransformCtxSetUri(retrievalMethodCtx, uri, node);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecTransformCtxSetUri", xmlSecKeyDataIdGetName(id),
            "uri=%s", xmlSecErrorsSafeString(uri));
        goto done;
    }

    /* the only child node is the optional Transforms node */
    cur = xmlSecGetNextElementNode(node->children);
    if((cur != NULL) && (xmlSecCheckNodeName(cur, xmlSecNodeTransforms, xmlSecDSigNs))) {
        ret = xmlSecTransformCtxNodesListRead(
            retrievalMethodCtx,
            cur,
            xmlSecTransformUsageDSigTransform
        );
        if(ret < 0) {
            xmlSecInternalError2("xmlSecTransformCtxNodesListRead", xmlSecKeyDataIdGetName(id),
                "node=%s", xmlSecErrorsSafeString(xmlSecNodeGetName(cur)));
            goto done;
        }
        cur = xmlSecGetNextElementNode(cur->next);
    }

    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, xmlSecKeyDataIdGetName(id));
        goto done;
    }

    /* finally get transforms results */
    ret = xmlSecTransformCtxExecute(retrievalMethodCtx, node->doc);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxExecute", xmlSecKeyDataIdGetName(id));
        goto done;
    }
    if(xmlSecBufferIsEmpty(retrievalMethodCtx->result)) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_RESULT, xmlSecKeyDataIdGetName(id),
            "transform result is empty");
        goto done;
    }

    /* copy the transform result and reset the transforms context right away:
     * the result buffer is owned by the transforms chain, the nested handlers
     * below may re-enter this klass with the same @p keyInfoCtx and reset
     * (destroying) the context, so the bytes must not be referenced after
     * this point */
    ret = xmlSecBufferSetData(
        &resultBuffer,
        xmlSecBufferGetData(retrievalMethodCtx->result),
        xmlSecBufferGetSize(retrievalMethodCtx->result)
    );
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferSetData", xmlSecKeyDataIdGetName(id));
        goto done;
    }
    xmlSecTransformCtxReset(retrievalMethodCtx);

    /* assume that the data is in XML if we cannot find id */
    if((dataId == xmlSecKeyDataIdUnknown) || ((dataId->usage & xmlSecKeyDataUsageRetrievalMethodNodeXml) != 0)) {

        ret = xmlSecKeyDataRetrievalMethodReadXmlResult(
                dataId,
                key,
                xmlSecBufferGetData(&resultBuffer),
                xmlSecBufferGetSize(&resultBuffer),
                keyInfoCtx
        );
        if(ret < 0) {
            goto done;
        }
    } else {
        /* the 'Type' attribute declares a key data class that can only be read in binary form,
         * so make sure that the dereferenced data is not an XML key data element */
        if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_RETRMETHOD_STOP_ON_MISMATCH_HREF) != 0) {
            ret = xmlSecKeyDataRetrievalMethodCheckIfXml(xmlSecBufferGetData(&resultBuffer), xmlSecBufferGetSize(&resultBuffer));
            if(ret < 0) {
                xmlSecInternalError("xmlSecKeyDataRetrievalMethodCheckIfXml", xmlSecKeyDataIdGetName(id));
                goto done;
            } else if (ret != 0) {
                xmlSecOtherError2(XMLSEC_ERRORS_R_RETRIEVAL_TYPE_MISMATCH, xmlSecKeyDataIdGetName(id),
                    "declaredType=%s requires binary data but the dereferenced data is an XML element",
                    xmlSecErrorsSafeString(xmlSecKeyDataIdGetName(dataId)));
                goto done;
            }
        }

        ret = xmlSecKeyDataBinRead(
                dataId, key,
                xmlSecBufferGetData(&resultBuffer),
                xmlSecBufferGetSize(&resultBuffer),
                keyInfoCtx
        );
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeyDataBinRead", xmlSecKeyDataIdGetName(id));
            goto done;
        }
    }

    res = 0;
done:
    --keyInfoCtx->curRetrievalMethodLevel;

    if(resultBufferInitialized != 0) {
        xmlSecBufferFinalize(&resultBuffer);
    }
    if(uri != NULL) {
        xmlFree(uri);
    }
    if(retrType != NULL) {
        xmlFree(retrType);
    }
    return(res);
}

static int
xmlSecKeyDataRetrievalMethodXmlWrite(xmlSecKeyDataId id, xmlSecKeyPtr key, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(id == xmlSecKeyDataRetrievalMethodId, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->mode == xmlSecKeyInfoModeWrite, -1);

    /* do nothing: <dsig:RetrievalMethod/> is a reference to key data located
     * elsewhere (identified by the mandatory 'URI' attribute and optionally
     * transformed by the &lt;dsig:Transforms/&gt; child list and typed by the
     * optional 'Type' attribute), so the application's &lt;dsig:KeyInfo/&gt;
     * template must already contain all that data */
    return(0);
}

static int
xmlSecKeyDataRetrievalMethodReadXmlResult(
    xmlSecKeyDataId typeId,
    xmlSecKeyPtr key,
    const xmlChar* buffer,
    xmlSecSize bufferSize,
    xmlSecKeyInfoCtxPtr keyInfoCtx
) {
    xmlSecKeyDataId dataId = xmlSecKeyDataIdUnknown;
    xmlDocPtr doc;
    xmlNodePtr cur;
    int bufferLen;
    int options;
    int ret;

    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(buffer != NULL, -1);
    xmlSecAssert2(bufferSize > 0, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->mode == xmlSecKeyInfoModeRead, -1);

    /* read doc: the dereferenced data is parsed strictly (without XML_PARSE_RECOVER): the key data
     * must not be extracted from a malformed document by guessing its structure; the
     * dereferenced bytes are untrusted, so entity substitution, external DTD
     * loading and relaxed text/entity limits (XML_PARSE_HUGE) are disabled as
     * in xmlSecKeyDataRetrievalMethodCheckIfXml() */
    XMLSEC_SAFE_CAST_SIZE_TO_INT(bufferSize, bufferLen, return(-1), NULL);
    options = xmlSecParserGetDefaultOptions();
    options &= ~(XML_PARSE_NOENT | XML_PARSE_DTDLOAD | XML_PARSE_DTDATTR | XML_PARSE_HUGE | XML_PARSE_RECOVER);
    doc = xmlReadMemory((const char*)buffer, bufferLen, NULL, NULL, options);
    if(doc == NULL) {
        xmlSecXmlError("xmlReadMemory", xmlSecKeyDataIdGetName(typeId));
        return(-1);
    }

    cur = xmlDocGetRootElement(doc);
    if(cur == NULL) {
        xmlSecXmlError("xmlDocGetRootElement", xmlSecKeyDataIdGetName(typeId));
        xmlFreeDoc(doc);
        return(-1);
    }

    /* find data id for the current node and validate it */
    ret = xmlSecKeyInfoCtxFindDataIdForNode(
        typeId,
        keyInfoCtx,
        cur,
        xmlSecKeyDataUsageRetrievalMethodNodeXml,
        &dataId
    );
    if(ret < 0) {
        xmlFreeDoc(doc);
        return(-1);
    }
    /* skip unknown data node */
    if(dataId == xmlSecKeyDataIdUnknown) {
        xmlFreeDoc(doc);
        return(0);
    }

    /* read data node */
    ret = xmlSecKeyDataXmlRead(dataId, key, cur, keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecKeyDataXmlRead", xmlSecKeyDataIdGetName(dataId),
            "node=%s", xmlSecErrorsSafeString(xmlSecNodeGetName(cur)));
        xmlFreeDoc(doc);
        return(-1);
    }

    /* done */
    xmlFreeDoc(doc);
    return(0);
}

/**
 * Checks that the data dereferenced by a &lt;dsig:RetrievalMethod/&gt; element can be parsed
 * as XML data.
 *
 * @return 1 if the data can be parsed as XML; 0 if the data is not an XML; and -1 if an error
 * occurs
 */
static int
xmlSecKeyDataRetrievalMethodCheckIfXml(const xmlChar* buffer, xmlSecSize bufferSize) {
    xmlDocPtr doc;
    xmlNodePtr cur;
    xmlSecSize ii;
    int bufferLen;
    int options;

    /* empty buffer is not XML */
    if((buffer == NULL) || (bufferSize == 0)) {
        return(0);
    }

    /* binary data (a DER encoded certificate for example) never starts with '<'
     * skip spaces and see if the first non-space character is '<' */
    for(ii = 0; ii < bufferSize; ++ii) {
        if((buffer[ii] != ' ') && (buffer[ii] != '\t') && (buffer[ii] != '\n') && (buffer[ii] != '\r')) {
            break;
        }
    }
    if((ii >= bufferSize) || (buffer[ii] != '<')) {
        return(0);
    }

    /* the data looks like XML: find out whether we can read it.
     *
     * Note: this is a "sniffing" parse of untrusted dereferenced data that we do not even
     * expect to be XML, so we use a minimal set of parser options: neither entity substitution
     * (XML_PARSE_NOENT) nor external DTD loading (XML_PARSE_DTDLOAD | XML_PARSE_DTDATTR) is
     * needed to look at the root element and both are attack vectors, and we keep libxml2's
     * own limits in place (no XML_PARSE_HUGE) to avoid spending time on a huge input.
     */
    XMLSEC_SAFE_CAST_SIZE_TO_INT(bufferSize, bufferLen, return(0), NULL); /* assume that huge buffer is not XML */
    options = xmlSecParserGetDefaultOptions();
    options &= ~(XML_PARSE_NOENT | XML_PARSE_DTDLOAD | XML_PARSE_DTDATTR | XML_PARSE_HUGE | XML_PARSE_RECOVER);
    doc = xmlReadMemory((const char*)buffer, bufferLen, NULL, NULL, options);
    if(doc == NULL) {
        /* don't log anything, this is an expected error */
        return(0);
    }
    cur = xmlDocGetRootElement(doc);
    if(cur == NULL) {
        /* this is not XML if there is no root element */
        xmlFreeDoc(doc);
        return(0);
    }
    xmlFreeDoc(doc);

    /* this is an XML document with a root element: we consider it an XML key data element */
    return(1);
}


/******************************************************************************
 *
 * &lt;dsig11:KeyInfoReference/&gt; element processing
 *
 *****************************************************************************/
static int                      xmlSecKeyDataKeyInfoReferenceXmlRead(xmlSecKeyDataId id,
                                                                 xmlSecKeyPtr key,
                                                                 xmlNodePtr node,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);
static int                      xmlSecKeyDataKeyInfoReferenceXmlWrite(xmlSecKeyDataId id,
                                                                 xmlSecKeyPtr key,
                                                                 xmlNodePtr node,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);



static xmlSecKeyDataKlass xmlSecKeyDataKeyInfoReferenceKlass = {
    sizeof(xmlSecKeyDataKlass),
    sizeof(xmlSecKeyData),

    /* data */
    xmlSecNameKeyInfoReference,
    xmlSecKeyDataUsageKeyInfoNode | xmlSecKeyDataUsageRetrievalMethodNodeXml, /* xmlSecKeyDataUsage usage; */
    NULL,                                       /* const xmlChar* href; */
    xmlSecNodeKeyInfoReference,                 /* const xmlChar* dataNodeName; */
    xmlSecDSig11Ns,                             /* const xmlChar* dataNodeNs; */

    /* constructors/destructor */
    NULL,                                       /* xmlSecKeyDataInitMethod initialize; */
    NULL,                                       /* xmlSecKeyDataDuplicateMethod duplicate; */
    NULL,                                       /* xmlSecKeyDataFinalizeMethod finalize; */
    NULL,                                       /* xmlSecKeyDataGenerateMethod generate; */

    /* get info */
    NULL,                                       /* xmlSecKeyDataGetTypeMethod getType; */
    NULL,                                       /* xmlSecKeyDataGetSizeMethod getSize; */
    NULL,                                       /* DEPRECATED xmlSecKeyDataGetIdentifier getIdentifier; */

    /* read/write */
    xmlSecKeyDataKeyInfoReferenceXmlRead,        /* xmlSecKeyDataXmlReadMethod xmlRead; */
    xmlSecKeyDataKeyInfoReferenceXmlWrite,       /* xmlSecKeyDataXmlWriteMethod xmlWrite; */
    NULL,                                       /* xmlSecKeyDataBinReadMethod binRead; */
    NULL,                                       /* xmlSecKeyDataBinWriteMethod binWrite; */

    /* debug */
    NULL,                                       /* xmlSecKeyDataDebugDumpMethod debugDump; */
    NULL,                                       /* xmlSecKeyDataDebugDumpMethod debugXmlDump; */

    /* reserved for the future */
    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

static int                      xmlSecKeyDataKeyInfoReferenceReadXmlResult(xmlSecKeyDataId typeId,
                                                                 xmlSecKeyPtr key,
                                                                 const xmlChar* buffer,
                                                                 xmlSecSize bufferSize,
                                                                 xmlSecKeyInfoCtxPtr keyInfoCtx);

/**
 * @brief Gets the KeyInfoReference element key data klass.
 * @details A KeyInfoReference element within KeyInfo is used to convey a reference to
 * a KeyInfo element at another location in the same or different document.
 *
 * KeyInfoReference uses the same syntax and dereferencing behavior as Reference's URI
 * and the Reference Processing Model except that there are no child elements and
 * the presence of the URI attribute is mandatory.
 *
 * The result of dereferencing a KeyInfoReference MUST be a KeyInfo element, or an XML
 * document with a KeyInfo element as the root.
 *
 * @code{.xml}
 *      <!-- targetNamespace="http://www.w3.org/2009/xmldsig11#" -->
 *      <element name="KeyInfoReference" type="dsig11:KeyInfoReferenceType"/>
 *      <complexType name="KeyInfoReferenceType">
 *          <attribute name="URI" type="anyURI" use="required"/>
 *          <attribute name=&quot;Id&quot; type="ID" use="optional"/>
 *      </complexType>
 * @endcode
 *
 * https://www.w3.org/TR/xmldsig-core1/#sec-KeyInfoReference
 *
 * @return the &lt;dsig11:KeyInfoReference/&gt; element processing key data klass.
 */
xmlSecKeyDataId
xmlSecKeyDataKeyInfoReferenceGetKlass(void) {
    return(&xmlSecKeyDataKeyInfoReferenceKlass);
}

static int
xmlSecKeyDataKeyInfoReferenceXmlRead(xmlSecKeyDataId id, xmlSecKeyPtr key, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecTransformCtxPtr keyInfoReferenceCtx = NULL;
    xmlChar *uri = NULL;
    xmlNodePtr cur;
    xmlAttrPtr attr;
    int res = -1;
    int ret;

    xmlSecAssert2(id == xmlSecKeyDataKeyInfoReferenceId, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(node->doc != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->mode == xmlSecKeyInfoModeRead, -1);

    /* check key info reference level */
    if(keyInfoCtx->curKeyInfoReferenceLevel >= keyInfoCtx->maxKeyInfoReferenceLevel) {
        xmlSecOtherError3(XMLSEC_ERRORS_R_MAX_KEYINFOREFERENCE_LEVEL, xmlSecKeyDataIdGetName(id),
            "cur=%d;max=%d", keyInfoCtx->curKeyInfoReferenceLevel, keyInfoCtx->maxKeyInfoReferenceLevel);
        return(-1);
    }
    ++keyInfoCtx->curKeyInfoReferenceLevel;

    /* the unqualified URI attribute is required per the XML Signature 1.1 schema */
    attr = xmlHasNsProp(node, xmlSecAttrURI, NULL);
    if((attr == NULL) || (attr->type != XML_ATTRIBUTE_NODE) || (attr->children == NULL)) {
        xmlSecInvalidNodeAttributeError(node, xmlSecAttrURI, xmlSecKeyDataIdGetName(id),
            "empty or missing");
        goto done;
    }
    uri = xmlNodeListGetString(attr->doc, attr->children, 1);
    if(uri == NULL) {
        xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(node));
        goto done;
    }

    /* reset prev key info reference context if any (created on demand) and set start URI */
    keyInfoReferenceCtx = xmlSecKeyInfoCtxEnsureKeyInfoReferenceCtx(keyInfoCtx);
    if(keyInfoReferenceCtx == NULL) {
        xmlSecInternalError("xmlSecKeyInfoCtxEnsureKeyInfoReferenceCtx", xmlSecKeyDataIdGetName(id));
        goto done;
    }
    xmlSecTransformCtxReset(keyInfoReferenceCtx);
    ret = xmlSecTransformCtxSetUri(keyInfoReferenceCtx, uri, node);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecTransformCtxSetUri", xmlSecKeyDataIdGetName(id),
            "uri=%s", xmlSecErrorsSafeString(uri));
        goto done;
    }

    /* no children are expected */
    cur = xmlSecGetNextElementNode(node->children);
    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, xmlSecKeyDataIdGetName(id));
        goto done;
    }

    /* get transforms results */
    ret = xmlSecTransformCtxExecute(keyInfoReferenceCtx, node->doc);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxExecute", xmlSecKeyDataIdGetName(id));
        goto done;
    }
    if(xmlSecBufferIsEmpty(keyInfoReferenceCtx->result)) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_RESULT, xmlSecKeyDataIdGetName(id),
            "transform result is empty");
        goto done;
    }

    /* The result of dereferencing a KeyInfoReference MUST be a KeyInfo element,
     * or an XML document with a KeyInfo element as the root */
    ret = xmlSecKeyDataKeyInfoReferenceReadXmlResult(
            id,
            key,
            xmlSecBufferGetData(keyInfoReferenceCtx->result),
            xmlSecBufferGetSize(keyInfoReferenceCtx->result),
            keyInfoCtx
    );
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyDataKeyInfoReferenceReadXmlResult", xmlSecKeyDataIdGetName(id));
        goto done;
    }

    res = 0;

done:
    --keyInfoCtx->curKeyInfoReferenceLevel;
    if(uri != NULL) {
        xmlFree(uri);
    }
    return(res);
}

static int
xmlSecKeyDataKeyInfoReferenceXmlWrite(xmlSecKeyDataId id, xmlSecKeyPtr key, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(id == xmlSecKeyDataKeyInfoReferenceId, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->mode == xmlSecKeyInfoModeWrite, -1);

    /* do nothing: <dsig11:KeyInfoReference/> is a reference to another
     * &lt;dsig:KeyInfo/&gt; element located elsewhere (identified by the
     * mandatory 'URI' attribute), so the application's &lt;dsig:KeyInfo/&gt;
     * template must already contain that attribute */
    return(0);
}

static int
xmlSecKeyDataKeyInfoReferenceReadXmlResult(xmlSecKeyDataId typeId, xmlSecKeyPtr key,
                                          const xmlChar* buffer, xmlSecSize bufferSize,
                                          xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlDocPtr doc;
    xmlNodePtr cur;
    int bufferLen;
    int options;
    int ret;

    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(buffer != NULL, -1);
    xmlSecAssert2(bufferSize > 0, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->mode == xmlSecKeyInfoModeRead, -1);


    XMLSEC_SAFE_CAST_SIZE_TO_INT(bufferSize, bufferLen, return(-1), NULL);

    /* Note: the dereferenced data is parsed strictly (without XML_PARSE_RECOVER): the key data
     * must not be extracted from a malformed document by guessing its structure; the
     * dereferenced bytes are untrusted, so entity substitution, external DTD
     * loading and relaxed text/entity limits (XML_PARSE_HUGE) are disabled as
     * in xmlSecKeyDataRetrievalMethodCheckIfXml() */
    options = xmlSecParserGetDefaultOptions();
    options &= ~(XML_PARSE_NOENT | XML_PARSE_DTDLOAD | XML_PARSE_DTDATTR | XML_PARSE_HUGE | XML_PARSE_RECOVER);
    doc = xmlReadMemory((const char*)buffer, bufferLen, NULL, NULL, options);
    if(doc == NULL) {
        xmlSecXmlError("xmlReadMemory", xmlSecKeyDataIdGetName(typeId));
        return(-1);
    }

    cur = xmlDocGetRootElement(doc);
    if(cur == NULL) {
        xmlSecXmlError("xmlDocGetRootElement", xmlSecKeyDataIdGetName(typeId));
        xmlFreeDoc(doc);
        return(-1);
    }

    /* The result of dereferencing a KeyInfoReference MUST be a KeyInfo element, or
     * an XML document with a KeyInfo element as the root */
    if(!xmlSecCheckNodeName(cur, xmlSecNodeKeyInfo, xmlSecDSigNs)) {
        xmlSecInvalidNodeError(cur, xmlSecNodeKeyInfo, xmlSecKeyDataIdGetName(typeId));
        xmlFreeDoc(doc);
        return(-1);
    }

    ret = xmlSecKeyInfoNodeRead(cur, key, keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoNodeRead", xmlSecKeyDataIdGetName(typeId));
        xmlFreeDoc(doc);
        return(-1);
    }

    /* success */
    xmlFreeDoc(doc);
    return(0);
}


#ifndef XMLSEC_NO_XMLENC

/******************************************************************************
 *
 * &lt;enc:EncryptedKey/&gt; processing
 *
 *****************************************************************************/
static int      xmlSecKeyDataEncryptedKeyXmlRead        (xmlSecKeyDataId id,
                                                         xmlSecKeyPtr key,
                                                         xmlNodePtr node,
                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);
static int      xmlSecKeyDataEncryptedKeyXmlWrite       (xmlSecKeyDataId id,
                                                         xmlSecKeyPtr key,
                                                         xmlNodePtr node,
                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);



static xmlSecKeyDataKlass xmlSecKeyDataEncryptedKeyKlass = {
    sizeof(xmlSecKeyDataKlass),
    sizeof(xmlSecKeyData),

    /* data */
    xmlSecNameEncryptedKey,
    xmlSecKeyDataUsageKeyInfoNode | xmlSecKeyDataUsageRetrievalMethodNodeXml,
                                                /* xmlSecKeyDataUsage usage; */
    xmlSecHrefEncryptedKey,                     /* const xmlChar* href; */
    xmlSecNodeEncryptedKey,                     /* const xmlChar* dataNodeName; */
    xmlSecEncNs,                                /* const xmlChar* dataNodeNs; */

    /* constructors/destructor */
    NULL,                                       /* xmlSecKeyDataInitMethod initialize; */
    NULL,                                       /* xmlSecKeyDataDuplicateMethod duplicate; */
    NULL,                                       /* xmlSecKeyDataFinalizeMethod finalize; */
    NULL,                                       /* xmlSecKeyDataGenerateMethod generate; */

    /* get info */
    NULL,                                       /* xmlSecKeyDataGetTypeMethod getType; */
    NULL,                                       /* xmlSecKeyDataGetSizeMethod getSize; */
    NULL,                                       /* DEPRECATED xmlSecKeyDataGetIdentifier getIdentifier; */

    /* read/write */
    xmlSecKeyDataEncryptedKeyXmlRead,           /* xmlSecKeyDataXmlReadMethod xmlRead; */
    xmlSecKeyDataEncryptedKeyXmlWrite,          /* xmlSecKeyDataXmlWriteMethod xmlWrite; */
    NULL,                                       /* xmlSecKeyDataBinReadMethod binRead; */
    NULL,                                       /* xmlSecKeyDataBinWriteMethod binWrite; */

    /* debug */
    NULL,                                       /* xmlSecKeyDataDebugDumpMethod debugDump; */
    NULL,                                       /* xmlSecKeyDataDebugDumpMethod debugXmlDump; */

    /* reserved for the future */
    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief Gets the EncryptedKey element key data klass.
 * @details The &lt;enc:EncryptedKey/&gt; element key data klass
 * (http://www.w3.org/TR/xmlenc-core/#sec-EncryptedKey):
 *
 * The EncryptedKey element is used to transport encryption keys from
 * the originator to a known recipient(s). It may be used as a stand-alone
 * XML document, be placed within an application document, or appear inside
 * an EncryptedData element as a child of a ds:KeyInfo element. The key value
 * is always encrypted to the recipient(s). When EncryptedKey is decrypted the
 * resulting octets are made available to the EncryptionMethod algorithm
 * without any additional processing.
 *
 * @return the &lt;enc:EncryptedKey/&gt; element processing key data klass.
 */
xmlSecKeyDataId
xmlSecKeyDataEncryptedKeyGetKlass(void) {
    return(&xmlSecKeyDataEncryptedKeyKlass);
}


static int
xmlSecKeyDataEncryptedKeyXmlRead(xmlSecKeyDataId id, xmlSecKeyPtr key, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    int ret;

    xmlSecAssert2(id == xmlSecKeyDataEncryptedKeyId, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->mode == xmlSecKeyInfoModeRead, -1);

    /* optimization (see xmlSecKeyCheckAndSetValue): the key value may already be set by
     * an earlier element in the same <ds:KeyInfo>; skip this element in that case
     */
    if(xmlSecKeyGetValue(key) != NULL) {
        return(0);
    }

    /* check the enc level */
    if(keyInfoCtx->curEncryptedKeyLevel >= keyInfoCtx->maxEncryptedKeyLevel) {
        xmlSecOtherError3(XMLSEC_ERRORS_R_MAX_ENCKEY_LEVEL, xmlSecKeyDataIdGetName(id),
            "cur=%d;max=%d", keyInfoCtx->curEncryptedKeyLevel, keyInfoCtx->maxEncryptedKeyLevel);
        return(-1);
    }

    /* setup Enc context */
    ret = xmlSecKeyInfoCtxCreateEncCtx(keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoCtxCreateEncCtx", xmlSecKeyDataIdGetName(id));
        return(-1);
    }
    xmlSecAssert2(keyInfoCtx->encCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->encCtx->operation != xmlSecTransformOperationNone, -1);

    /* double check the recursion level */
    xmlSecAssert2(keyInfoCtx->encCtx->keyInfoReadCtx.curEncryptedKeyLevel == (keyInfoCtx->curEncryptedKeyLevel + 1), -1);

    /* keep a pointer to the parent key info context so that the key transport
     * transforms (e.g. ML-KEM) can derive the expected CEK size from the
     * up-level key requirements and trim the shared secret to match it */
    keyInfoCtx->encCtx->transformCtx.parentKeyInfoCtx = keyInfoCtx;

    /* read the EncryptedKey node */
    ret = xmlSecEncCtxEncryptedKeyXmlRead(keyInfoCtx->encCtx, node, key, keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecEncCtxEncryptedKeyXmlRead", xmlSecKeyDataIdGetName(id));
        return(-1);
    }

    /* done */
    return(0);
}

static int
xmlSecKeyDataEncryptedKeyXmlWrite(xmlSecKeyDataId id, xmlSecKeyPtr key, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    int ret;

    xmlSecAssert2(id == xmlSecKeyDataEncryptedKeyId, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(xmlSecKeyIsValid(key), -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->mode == xmlSecKeyInfoModeWrite, -1);

    /* check the enc level */
    if(keyInfoCtx->curEncryptedKeyLevel >= keyInfoCtx->maxEncryptedKeyLevel) {
        xmlSecOtherError3(XMLSEC_ERRORS_R_MAX_ENCKEY_LEVEL, xmlSecKeyDataIdGetName(id),
            "cur=%d;max=%d", keyInfoCtx->curEncryptedKeyLevel, keyInfoCtx->maxEncryptedKeyLevel);
        return(-1);
    }

    /* setup Enc context */
    ret = xmlSecKeyInfoCtxCreateEncCtx(keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoCtxCreateEncCtx", xmlSecKeyDataIdGetName(id));
        return(-1);
    }
    xmlSecAssert2(keyInfoCtx->encCtx != NULL, -1);

    /* double check the recursion level */
    xmlSecAssert2(keyInfoCtx->encCtx->keyInfoWriteCtx.curEncryptedKeyLevel == (keyInfoCtx->curEncryptedKeyLevel + 1), -1);

    /* write the EncryptedKey node */
    ret = xmlSecEncCtxEncryptedKeyXmlWrite(keyInfoCtx->encCtx, node, key, keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecEncCtxEncryptedKeyXmlWrite", xmlSecKeyDataIdGetName(id));
        return(-1);
    }

    return(0);
}


/******************************************************************************
 *
 * &lt;enc11:DerivedKey/&gt; element processing
 *
 *****************************************************************************/
static int      xmlSecKeyDataDerivedKeyXmlRead          (xmlSecKeyDataId id,
                                                         xmlSecKeyPtr key,
                                                         xmlNodePtr node,
                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);
static int      xmlSecKeyDataDerivedKeyXmlWrite         (xmlSecKeyDataId id,
                                                         xmlSecKeyPtr key,
                                                         xmlNodePtr node,
                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);



static xmlSecKeyDataKlass xmlSecKeyDataDerivedKeyKlass = {
    sizeof(xmlSecKeyDataKlass),
    sizeof(xmlSecKeyData),

    /* data */
    xmlSecNameDerivedKey,
    xmlSecKeyDataUsageKeyInfoNode | xmlSecKeyDataUsageRetrievalMethodNodeXml,
                                                /* xmlSecKeyDataUsage usage; */
    xmlSecHrefDerivedKey,                       /* const xmlChar* href; */
    xmlSecNodeDerivedKey,                       /* const xmlChar* dataNodeName; */
    xmlSecEnc11Ns,                              /* const xmlChar* dataNodeNs; */

    /* constructors/destructor */
    NULL,                                       /* xmlSecKeyDataInitMethod initialize; */
    NULL,                                       /* xmlSecKeyDataDuplicateMethod duplicate; */
    NULL,                                       /* xmlSecKeyDataFinalizeMethod finalize; */
    NULL,                                       /* xmlSecKeyDataGenerateMethod generate; */

    /* get info */
    NULL,                                       /* xmlSecKeyDataGetTypeMethod getType; */
    NULL,                                       /* xmlSecKeyDataGetSizeMethod getSize; */
    NULL,                                       /* DEPRECATED xmlSecKeyDataGetIdentifier getIdentifier; */

    /* read/write */
    xmlSecKeyDataDerivedKeyXmlRead,             /* xmlSecKeyDataXmlReadMethod xmlRead; */
    xmlSecKeyDataDerivedKeyXmlWrite,            /* xmlSecKeyDataXmlWriteMethod xmlWrite; */
    NULL,                                       /* xmlSecKeyDataBinReadMethod binRead; */
    NULL,                                       /* xmlSecKeyDataBinWriteMethod binWrite; */

    /* debug */
    NULL,                                       /* xmlSecKeyDataDebugDumpMethod debugDump; */
    NULL,                                       /* xmlSecKeyDataDebugDumpMethod debugXmlDump; */

    /* reserved for the future */
    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief Gets the DerivedKey element key data klass.
 * @details The &lt;enc11:DerivedKey/&gt; element key data klass
 * (https://www.w3.org/TR/xmlenc-core1/#sec-DerivedKey)
 *
 * The DerivedKey element is used to transport information about
 * a derived key from the originator to recipient(s). It may be
 * used as a stand-alone XML document, be placed within an application
 * document, or appear inside an EncryptedData or Signature element as
 * a child of a ds:KeyInfo element. The key value itself is never sent
 * by the originator. Rather, the originator provides information to
 * the recipient(s) by which the recipient(s) can derive the same key value.
 * When the key has been derived the resulting octets are made available
 * to the EncryptionMethod or SignatureMethod algorithm without
 * any additional processing.
 *
 * @return the &lt;enc11:DerivedKey/&gt; element processing key data klass.
 */
xmlSecKeyDataId
xmlSecKeyDataDerivedKeyGetKlass(void) {
    return(&xmlSecKeyDataDerivedKeyKlass);
}

static int
xmlSecKeyDataDerivedKeyXmlRead(xmlSecKeyDataId id, xmlSecKeyPtr key, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecKeyPtr generatedKey;
    int ret;

    xmlSecAssert2(id == xmlSecKeyDataDerivedKeyId, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->mode == xmlSecKeyInfoModeRead, -1);

    /* optimization (see xmlSecKeyCheckAndSetValue): the key value may already be set by
     * an earlier element in the same <ds:KeyInfo>; skip this element in that case
     */
    if(xmlSecKeyGetValue(key) != NULL) {
        return(0);
    }

    /* check the enc level */
    if(keyInfoCtx->curEncryptedKeyLevel >= keyInfoCtx->maxEncryptedKeyLevel) {
        xmlSecOtherError3(XMLSEC_ERRORS_R_MAX_ENCKEY_LEVEL, xmlSecKeyDataIdGetName(id),
            "cur=%d;max=%d", keyInfoCtx->curEncryptedKeyLevel, keyInfoCtx->maxEncryptedKeyLevel);
        return(-1);
    }

    /* setup Enc context */
    ret = xmlSecKeyInfoCtxCreateEncCtx(keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoCtxCreateEncCtx", xmlSecKeyDataIdGetName(id));
        return(-1);
    }
    xmlSecAssert2(keyInfoCtx->encCtx != NULL, -1);

    /* double check the recursion level */
    xmlSecAssert2(keyInfoCtx->encCtx->keyInfoReadCtx.curEncryptedKeyLevel == (keyInfoCtx->curEncryptedKeyLevel + 1), -1);

    /* generate derived key */
    generatedKey = xmlSecEncCtxDerivedKeyGenerate(keyInfoCtx->encCtx, keyInfoCtx->keyReq.keyId, node, keyInfoCtx);
    if(generatedKey == NULL) {
        /* We might have multiple DerivedKey elements, derived
         * for different recipients but application can enforce
         * correct enc key.
         */
        if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_ENCKEY_STOP_ON_FAILED_DECRYPTION) != 0) {
            xmlSecInternalError("xmlSecEncCtxDerivedKeyGenerate", xmlSecKeyDataIdGetName(id));
            return(-1);
        }
        return(0);
    }

    /* TODO: store derived keys in keyInfoCtx so one can reference
     * the key by name from ds:KeyName
     * BTW this should happen even if the key doesn't match the current request
     * (https://github.com/lsh123/xmlsec/issues/515)
     */

    /* explicitly check requirements and use xmlSecKeySwap instead of xmlSecKeyCheckAndSetValue
     * since all generated keys should not carry any other data from the XML */
    ret = xmlSecKeyReqMatchKey(&(keyInfoCtx->keyReq), generatedKey);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyReqMatchKey", xmlSecKeyDataIdGetName(id));
        xmlSecKeyDestroy(generatedKey);
        return(-1);
    }
    if(ret == 0) {
        /* we are not allowed to use this key, ignore and continue */
        xmlSecKeyDestroy(generatedKey);
        return(0);
    }

    /* set the result key */
    ret = xmlSecKeySwap(key, generatedKey);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeySwap", xmlSecKeyDataIdGetName(id));
        xmlSecKeyDestroy(generatedKey);
        return(-1);
    }
    xmlSecKeyDestroy(generatedKey);

    /* success */
    return(0);
}

static int
xmlSecKeyDataDerivedKeyXmlWrite(xmlSecKeyDataId id, xmlSecKeyPtr key, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAssert2(id == xmlSecKeyDataDerivedKeyId, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(xmlSecKeyIsValid(key), -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->mode == xmlSecKeyInfoModeWrite, -1);

    /* do nothing, the template should already have all the necessary data to generate the key correctly */
    return(0);
}


/******************************************************************************
 *
 * &lt;enc:AgreementMethod/&gt; processing
 *
 *****************************************************************************/
static int      xmlSecKeyDataAgreementMethodXmlRead     (xmlSecKeyDataId id,
                                                         xmlSecKeyPtr key,
                                                         xmlNodePtr node,
                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);
static int      xmlSecKeyDataAgreementMethodXmlWrite    (xmlSecKeyDataId id,
                                                         xmlSecKeyPtr key,
                                                         xmlNodePtr node,
                                                         xmlSecKeyInfoCtxPtr keyInfoCtx);



static xmlSecKeyDataKlass xmlSecKeyDataAgreementMethodKlass = {
    sizeof(xmlSecKeyDataKlass),
    sizeof(xmlSecKeyData),

    /* data */
    xmlSecNameAgreementMethod,
    xmlSecKeyDataUsageKeyInfoNode,
                                                /* xmlSecKeyDataUsage usage; */
    NULL,                                       /* const xmlChar* href; */
    xmlSecNodeAgreementMethod,                  /* const xmlChar* dataNodeName; */
    xmlSecEncNs,                                /* const xmlChar* dataNodeNs; */

    /* constructors/destructor */
    NULL,                                       /* xmlSecKeyDataInitMethod initialize; */
    NULL,                                       /* xmlSecKeyDataDuplicateMethod duplicate; */
    NULL,                                       /* xmlSecKeyDataFinalizeMethod finalize; */
    NULL,                                       /* xmlSecKeyDataGenerateMethod generate; */

    /* get info */
    NULL,                                       /* xmlSecKeyDataGetTypeMethod getType; */
    NULL,                                       /* xmlSecKeyDataGetSizeMethod getSize; */
    NULL,                                       /* DEPRECATED xmlSecKeyDataGetIdentifier getIdentifier; */

    /* read/write */
    xmlSecKeyDataAgreementMethodXmlRead,        /* xmlSecKeyDataXmlReadMethod xmlRead; */
    xmlSecKeyDataAgreementMethodXmlWrite,       /* xmlSecKeyDataXmlWriteMethod xmlWrite; */
    NULL,                                       /* xmlSecKeyDataBinReadMethod binRead; */
    NULL,                                       /* xmlSecKeyDataBinWriteMethod binWrite; */

    /* debug */
    NULL,                                       /* xmlSecKeyDataDebugDumpMethod debugDump; */
    NULL,                                       /* xmlSecKeyDataDebugDumpMethod debugXmlDump; */

    /* reserved for the future */
    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief Gets the AgreementMethod element key data klass.
 * @details The &lt;enc:AgreementMethod/&gt; element key data klass
 * (https://www.w3.org/TR/xmlenc-core1/#sec-Alg-KeyAgreement)
 *
 * A Key Agreement algorithm provides for the derivation of a shared secret key based on
 * a shared secret computed from certain types of compatible public keys from both the sender
 * and the recipient. Information from the originator to determine the secret is indicated by
 * an optional OriginatorKeyInfo parameter child of an AgreementMethod element while that associated
 * with the recipient is indicated by an optional RecipientKeyInfo. A shared key is derived from
 * this shared secret by a method determined by the Key Agreement algorithm.
 *
 * @return the &lt;enc:AgreementMethod/&gt; element processing key data klass.
 */
xmlSecKeyDataId
xmlSecKeyDataAgreementMethodGetKlass(void) {
    return(&xmlSecKeyDataAgreementMethodKlass);
}

static int
xmlSecKeyDataAgreementMethodXmlRead(xmlSecKeyDataId id, xmlSecKeyPtr key, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecKeyPtr generatedKey;
    xmlSecKeyDataPtr kamKeyData;
    int ret;

    xmlSecAssert2(id == xmlSecKeyDataAgreementMethodId, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->mode == xmlSecKeyInfoModeRead, -1);

    /* optimization (see xmlSecKeyCheckAndSetValue): the key value may already be set by
     * an earlier element in the same <ds:KeyInfo>; skip this element in that case
     */
    if(xmlSecKeyGetValue(key) != NULL) {
        return(0);
    }

    /* check the enc level */
    if(keyInfoCtx->curEncryptedKeyLevel >= keyInfoCtx->maxEncryptedKeyLevel) {
        xmlSecOtherError3(XMLSEC_ERRORS_R_MAX_ENCKEY_LEVEL, xmlSecKeyDataIdGetName(id),
            "cur=%d;max=%d", keyInfoCtx->curEncryptedKeyLevel, keyInfoCtx->maxEncryptedKeyLevel);
        return(-1);
    }

    /* setup Enc context */
    ret = xmlSecKeyInfoCtxCreateEncCtx(keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoCtxCreateEncCtx", xmlSecKeyDataIdGetName(id));
        return(-1);
    }
    xmlSecAssert2(keyInfoCtx->encCtx != NULL, -1);

    /* double check the recursion level */
    xmlSecAssert2(keyInfoCtx->encCtx->keyInfoReadCtx.curEncryptedKeyLevel == (keyInfoCtx->curEncryptedKeyLevel + 1), -1);

    /* generate key agreement key */
    generatedKey = xmlSecEncCtxAgreementMethodGenerate(keyInfoCtx->encCtx, keyInfoCtx->keyReq.keyId, node, keyInfoCtx);
    if(generatedKey == NULL) {
        /* We might have multiple AgreementMethod elements, agreed
         * for different recipients but application can enforce
         * correct enc key.
         */
        if((keyInfoCtx->flags & XMLSEC_KEYINFO_FLAGS_ENCKEY_STOP_ON_FAILED_DECRYPTION) != 0) {
            xmlSecInternalError("xmlSecEncCtxAgreementMethodGenerate", xmlSecKeyDataIdGetName(id));
            return(-1);
        }
        return(0);
    }

    /* explicitly check requirements and use xmlSecKeySwap instead of xmlSecKeyCheckAndSetValue
     * since all generated keys should not carry any other data from the XML */
    ret = xmlSecKeyReqMatchKey(&(keyInfoCtx->keyReq), generatedKey);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyReqMatchKey", xmlSecKeyDataIdGetName(id));
        xmlSecKeyDestroy(generatedKey);
        return(-1);
    }
    if(ret == 0) {
        /* we are not allowed to use this key, ignore and continue */
        xmlSecKeyDestroy(generatedKey);
        return(0);
    }

    /* set the result key */
    ret = xmlSecKeySwap(key, generatedKey);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeySwap", xmlSecKeyDataIdGetName(id));
        xmlSecKeyDestroy(generatedKey);
        return(-1);
    }
    xmlSecKeyDestroy(generatedKey);

    /* if the KA transform set kamKeyData, attach a duplicate to the key */
    kamKeyData = xmlSecTransformCtxExtraKeyDataGet(&keyInfoCtx->encCtx->transformCtx, xmlSecKeyDataKAMId);
    if(kamKeyData != NULL) {
        xmlSecKeyDataPtr kamKeyDataDup = xmlSecKeyDataDuplicate(kamKeyData);
        if(kamKeyDataDup == NULL) {
            xmlSecInternalError("xmlSecKeyDataDuplicate(kamKeyData)", xmlSecKeyDataIdGetName(id));
            return(-1);
        }
        ret = xmlSecKeyAdoptData(key, kamKeyDataDup);
        if(ret < 0) {
            xmlSecInternalError("xmlSecKeyAdoptData", xmlSecKeyDataIdGetName(id));
            xmlSecKeyDataDestroy(kamKeyDataDup);
            return(-1);
        }
        /* kamKeyDataDup is now owned by the key */
    }

    /* done */
    return(0);
}

static int
xmlSecKeyDataAgreementMethodXmlWrite(xmlSecKeyDataId id, xmlSecKeyPtr key, xmlNodePtr node, xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecKeyDataPtr kamKeyData;
    int ret;

    xmlSecAssert2(id == xmlSecKeyDataAgreementMethodId, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(xmlSecKeyIsValid(key), -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(keyInfoCtx != NULL, -1);
    xmlSecAssert2(keyInfoCtx->mode == xmlSecKeyInfoModeWrite, -1);

    /* check the enc level */
    if(keyInfoCtx->curEncryptedKeyLevel >= keyInfoCtx->maxEncryptedKeyLevel) {
        xmlSecOtherError3(XMLSEC_ERRORS_R_MAX_ENCKEY_LEVEL, xmlSecKeyDataIdGetName(id),
            "cur=%d;max=%d", keyInfoCtx->curEncryptedKeyLevel, keyInfoCtx->maxEncryptedKeyLevel);
        return(-1);
    }

    /* setup Enc context */
    ret = xmlSecKeyInfoCtxCreateEncCtx(keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKeyInfoCtxCreateEncCtx", xmlSecKeyDataIdGetName(id));
        return(-1);
    }
    xmlSecAssert2(keyInfoCtx->encCtx != NULL, -1);

    /* double check the recursion level */
    xmlSecAssert2(keyInfoCtx->encCtx->keyInfoWriteCtx.curEncryptedKeyLevel == (keyInfoCtx->curEncryptedKeyLevel + 1), -1);

    /* if the key has cached KAM data, pre-populate transformCtx so NodeRead can skip XML parsing */
    kamKeyData = xmlSecKeyGetData(key, xmlSecKeyDataKAMId);
    if(kamKeyData != NULL) {
        xmlSecKeyDataPtr kamKeyDataDup;

        kamKeyDataDup = xmlSecKeyDataDuplicate(kamKeyData);
        if(kamKeyDataDup == NULL) {
            xmlSecInternalError("xmlSecKeyDataDuplicate(kamKeyData)", xmlSecKeyDataIdGetName(id));
            return(-1);
        }

        ret = xmlSecTransformCtxExtraKeyDataAdopt(&(keyInfoCtx->encCtx->transformCtx), kamKeyDataDup);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformCtxExtraKeyDataAdopt", xmlSecKeyDataIdGetName(id));
            xmlSecKeyDataDestroy(kamKeyDataDup);
            return(-1);
        }
        /* kamKeyDataDup is now owned by the transform context */
    }

    /* write the agreement method */
    ret = xmlSecEncCtxAgreementMethodXmlWrite(keyInfoCtx->encCtx, node, keyInfoCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecEncCtxAgreementMethodXmlWrite", xmlSecKeyDataIdGetName(id));
        return(-1);
    }

    return(0);
}

#endif /* XMLSEC_NO_XMLENC */
