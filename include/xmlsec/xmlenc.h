/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_XMLENC_H
#define XMLSEC_XMLENC_H

/**
 * @defgroup xmlsec_core_xmlenc XML Encryption
 * @ingroup xmlsec_core
 * @brief XML Encryption (XMLEnc) implementation.
 * @{
 */

#ifndef XMLSEC_NO_XMLENC

#include <stdio.h>

#include <libxml/tree.h>
#include <libxml/parser.h>

#include <xmlsec/exports.h>
#include <xmlsec/xmlsec.h>
#include <xmlsec/buffer.h>
#include <xmlsec/keys.h>
#include <xmlsec/keysdata.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/transforms.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/******************************************************************************
 *
 * xmlSecEncCtx enums
 *
 *****************************************************************************/

/**
 * @brief The xmlSecEncCtx mode.
 */
typedef enum {
    xmlSecEncCtxModeEncryptedData = 0,  /**< the &lt;enc:EncryptedData/&gt; element processing. */
    xmlSecEncCtxModeEncryptedKey  /**< the &lt;enc:EncryptedKey/&gt; element processing. */
} xmlSecEncCtxMode;

/**
 * @brief XML Encryption processing failure reason.
 * @details The application should use the returned value from the encrypt/decrypt
 * functions to find out whether the operation succeeded or failed first; on failure
 * the specific reason (if known) is stored in the failureReason field of xmlSecEncCtx.
 */
typedef enum {
    xmlSecEncFailureReasonUnknown = 0,  /**< the failure reason is unknown. */
    xmlSecEncFailureReasonKeyNotFound,  /**< the key is not found. */
} xmlSecEncFailureReason;

/******************************************************************************
 *
 * XMLSEC_ENC_FLAGS_*
 *
 *****************************************************************************/
/**
 * @brief If set, the replaced node will be returned in replacedNodeList.
 * @details If this flag is set, then the replaced node will be returned in the replacedNodeList.
 */
#define XMLSEC_ENC_FLAGS_RETURN_REPLACED_NODE               0x00000001


/******************************************************************************
 *
 * xmlSecEncCtx
 *
 *****************************************************************************/

XMLSEC_EXPORT xmlSecEncCtxPtr   xmlSecEncCtxCreate                  (xmlSecKeysMngrPtr keysMngr);
XMLSEC_EXPORT void              xmlSecEncCtxDestroy                 (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT int               xmlSecEncCtxCopyUserPref            (xmlSecEncCtxPtr dst,
                                                                     xmlSecEncCtxPtr src);
XMLSEC_EXPORT void              xmlSecEncCtxReset                   (xmlSecEncCtxPtr encCtx);

/* field accessors (the xmlSecEncCtx struct itself is defined in the private header) */
XMLSEC_EXPORT void*             xmlSecEncCtxGetUserData             (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT int               xmlSecEncCtxSetUserData             (xmlSecEncCtxPtr encCtx,
                                                                     void* userData);
XMLSEC_EXPORT unsigned int      xmlSecEncCtxGetFlags                (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT int               xmlSecEncCtxSetFlags                (xmlSecEncCtxPtr encCtx,
                                                                     unsigned int flags);
XMLSEC_EXPORT xmlSecEncCtxMode  xmlSecEncCtxGetMode                 (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT int               xmlSecEncCtxSetMode                 (xmlSecEncCtxPtr encCtx,
                                                                     xmlSecEncCtxMode mode);
XMLSEC_EXPORT xmlSecKeyInfoCtxPtr xmlSecEncCtxGetKeyInfoReadCtx     (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT int               xmlSecEncCtxSetKeyInfoReadCtx       (xmlSecEncCtxPtr encCtx,
                                                                     xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT xmlSecKeyInfoCtxPtr xmlSecEncCtxGetKeyInfoWriteCtx    (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT int               xmlSecEncCtxSetKeyInfoWriteCtx      (xmlSecEncCtxPtr encCtx,
                                                                     xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT xmlSecTransformCtxPtr xmlSecEncCtxGetTransformCtx     (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT int               xmlSecEncCtxSetTransformCtx         (xmlSecEncCtxPtr encCtx,
                                                                     xmlSecTransformCtxPtr transformCtx);
XMLSEC_EXPORT xmlSecTransformId xmlSecEncCtxGetDefEncMethodId       (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT int               xmlSecEncCtxSetDefEncMethodId       (xmlSecEncCtxPtr encCtx,
                                                                     xmlSecTransformId defEncMethodId);
XMLSEC_EXPORT xmlSecKeyPtr      xmlSecEncCtxGetEncKey               (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT int               xmlSecEncCtxSetEncKey               (xmlSecEncCtxPtr encCtx,
                                                                     xmlSecKeyPtr encKey);

/* returned data (read-only) */
XMLSEC_EXPORT xmlSecTransformOperation xmlSecEncCtxGetOperation     (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT xmlSecBufferPtr   xmlSecEncCtxGetResult               (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT int               xmlSecEncCtxGetResultBase64Encoded  (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT int               xmlSecEncCtxGetResultReplaced       (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT xmlNodePtr        xmlSecEncCtxGetReplacedNodeList     (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT xmlSecTransformPtr xmlSecEncCtxGetEncMethod           (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT const xmlChar*    xmlSecEncCtxGetId                   (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT const xmlChar*    xmlSecEncCtxGetType                 (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT const xmlChar*    xmlSecEncCtxGetMimeType             (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT const xmlChar*    xmlSecEncCtxGetEncoding             (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT const xmlChar*    xmlSecEncCtxGetRecipient            (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT const xmlChar*    xmlSecEncCtxGetCarriedKeyName       (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT xmlNodePtr        xmlSecEncCtxGetEncDataNode          (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT xmlNodePtr        xmlSecEncCtxGetEncMethodNode        (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT xmlNodePtr        xmlSecEncCtxGetKeyInfoNode          (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT xmlNodePtr        xmlSecEncCtxGetCipherValueNode      (xmlSecEncCtxPtr encCtx);

XMLSEC_EXPORT int               xmlSecEncCtxBinaryEncrypt           (xmlSecEncCtxPtr encCtx,
                                                                     xmlNodePtr tmpl,
                                                                     const xmlSecByte* data,
                                                                     xmlSecSize dataSize);
XMLSEC_EXPORT int               xmlSecEncCtxXmlEncrypt              (xmlSecEncCtxPtr encCtx,
                                                                     xmlNodePtr tmpl,
                                                                     xmlNodePtr node);
XMLSEC_EXPORT int               xmlSecEncCtxUriEncrypt              (xmlSecEncCtxPtr encCtx,
                                                                     xmlNodePtr tmpl,
                                                                     const xmlChar* uri);
XMLSEC_EXPORT int               xmlSecEncCtxDecrypt                 (xmlSecEncCtxPtr encCtx,
                                                                     xmlNodePtr node);
XMLSEC_EXPORT xmlSecBufferPtr   xmlSecEncCtxDecryptToBuffer         (xmlSecEncCtxPtr encCtx,
                                                                     xmlNodePtr node);

XMLSEC_EXPORT int               xmlSecEncCtxEncryptedKeyXmlRead     (xmlSecEncCtxPtr encCtx,
                                                                     xmlNodePtr node,
                                                                     xmlSecKeyPtr key,
                                                                     xmlSecKeyInfoCtxPtr keyInfoCtx);

XMLSEC_EXPORT int               xmlSecEncCtxEncryptedKeyXmlWrite    (xmlSecEncCtxPtr encCtx,
                                                                     xmlNodePtr node,
                                                                     xmlSecKeyPtr key,
                                                                     xmlSecKeyInfoCtxPtr keyInfoCtx);

XMLSEC_EXPORT xmlSecEncFailureReason xmlSecEncCtxGetFailureReason   (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT const char*       xmlSecEncCtxGetFailureReasonString  (xmlSecEncFailureReason failureReason);

XMLSEC_EXPORT void              xmlSecEncCtxDebugDump               (xmlSecEncCtxPtr encCtx,
                                                                     FILE* output);
XMLSEC_EXPORT void              xmlSecEncCtxDebugXmlDump            (xmlSecEncCtxPtr encCtx,
                                                                     FILE* output);


#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_NO_XMLENC */

/** @} */ /* xmlsec_core_xmlenc */

#endif /* XMLSEC_XMLENC_H */
