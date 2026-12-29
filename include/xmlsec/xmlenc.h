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
