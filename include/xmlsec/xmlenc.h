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
#include <xmlsec/private/keyinfo.h>
#include <xmlsec/private/transforms_ctx.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * @brief The xmlSecEncCtx mode.
 */
typedef enum {
    xmlSecEncCtxModeEncryptedData = 0,  /**< the &lt;enc:EncryptedData/&gt; element processing. */
    xmlSecEncCtxModeEncryptedKey  /**< the &lt;enc:EncryptedKey/&gt; element processing. */
} xmlSecEncCtxMode;

/** @brief Deprecated. Use xmlSecEncCtxModeEncryptedData instead. */
#define xmlEncCtxModeEncryptedData  xmlSecEncCtxModeEncryptedData

/** @brief Deprecated. Use xmlSecEncCtxModeEncryptedKey instead. */
#define xmlEncCtxModeEncryptedKey   xmlSecEncCtxModeEncryptedKey


/** @brief Deprecated. Use xmlSecEncCtxMode instead. */
#define xmlEncCtxMode               xmlSecEncCtxMode


/**
 * @brief XML Encryption processing failure reason.
 * @details The application should use the returned value from the encrypt/decrypt
 * functions to find out whether the operation succeeded or failed first; on failure
 * the specific reason (if known) is stored in the failureReason field of #_xmlSecEncCtx.
 */
typedef enum {
    xmlSecEncFailureReasonUnknown = 0,  /**< the failure reason is unknown. */
    xmlSecEncFailureReasonKeyNotFound,  /**< the key is not found. */
} xmlSecEncFailureReason;

/**
 * @brief If set, the replaced node will be returned in replacedNodeList.
 * @details If this flag is set, then the replaced node will be returned in the replacedNodeList.
 */
#define XMLSEC_ENC_FLAGS_RETURN_REPLACED_NODE               0x00000001

/** @brief Deprecated. Use XMLSEC_ENC_FLAGS_RETURN_REPLACED_NODE instead. */
#define XMLSEC_ENC_RETURN_REPLACED_NODE                     XMLSEC_ENC_FLAGS_RETURN_REPLACED_NODE

/**
 * @brief XML Encryption context.
 */
struct _xmlSecEncCtx {
    /* data the user can set before performing the operation */
    void*                       userData;  /**< the pointer to user data (xmlsec and xmlsec-crypto libraries never touch this). */
    unsigned int                flags;  /**< the XML Encryption processing flags. */
    unsigned int                flags2;  /**< reserved for future. */
    xmlSecEncCtxMode            mode;  /**< the mode. */
    xmlSecKeyInfoCtx            keyInfoReadCtx;  /**< the reading key context. */
    xmlSecKeyInfoCtx            keyInfoWriteCtx;  /**< the writing key context (not used for decryption). */
    xmlSecTransformCtx          transformCtx;  /**< the transforms processing context. */
    xmlSecTransformId           defEncMethodId;  /**< the default encryption method (used if &lt;enc:EncryptionMethod/&gt; node is not present). */

    /* these data are returned */
    xmlSecKeyPtr                encKey;  /**< the encryption key; application may set #encKey before calling encryption/decryption functions. The library takes ownership of the key and destroys it when the context is reset, finalized or destroyed (see #xmlSecEncCtxReset, #xmlSecEncCtxFinalize and #xmlSecEncCtxDestroy). */
    xmlSecTransformOperation    operation;  /**< the operation: encrypt or decrypt. */
    xmlSecBufferPtr             result;  /**< the pointer to the encrypted/decrypted data buffer (valid after a successful encrypt/decrypt operation). The buffer is owned by the context and freed when the context is reset or finalized, so the pointer returned by #xmlSecEncCtxDecryptToBuffer becomes invalid after #xmlSecEncCtxReset or #xmlSecEncCtxFinalize. When encrypting with an &lt;enc:CipherReference/&gt; template this buffer is also the only place where the produced ciphertext can be found: the library never writes the ciphertext to the referenced URI. */
    int                         resultBase64Encoded;  /**< the flag: if set, then the result in #result is base64 encoded. */
    int                         resultReplaced;  /**< the flag: if set then the original &lt;enc:EncryptedData/&gt; or &lt;enc:EncryptedKey/&gt; node was replaced. */
    xmlSecTransformPtr          encMethod;  /**< the pointer to encryption transform. */
    xmlSecEncFailureReason      failureReason;  /**< the detailed failure reason. */

    /* attributes from EncryptedData or EncryptedKey */
    xmlChar*                    id;  /**< the ID attribute of &lt;enc:EncryptedData/&gt; or &lt;enc:EncryptedKey/&gt; node. */
    xmlChar*                    type;  /**< the Type attribute of &lt;enc:EncryptedData/&gt; or &lt;enc:EncryptedKey/&gt; node. */
    xmlChar*                    mimeType;  /**< the MimeType attribute of &lt;enc:EncryptedData/&gt; or &lt;enc:EncryptedKey/&gt; node. */
    xmlChar*                    encoding;  /**< the Encoding attribute of &lt;enc:EncryptedData/&gt; or &lt;enc:EncryptedKey/&gt; node. */
    xmlChar*                    recipient;  /**< the Recipient attribute of &lt;enc:EncryptedKey/&gt; node. */
    xmlChar*                    carriedKeyName;  /**< the CarriedKeyName element of the &lt;enc:EncryptedKey/&gt; node. */

    /* these are internal data, nobody should change them except us */
    xmlNodePtr                  encDataNode;  /**< the pointer to &lt;enc:EncryptedData/&gt; or &lt;enc:EncryptedKey/&gt; node. */
    xmlNodePtr                  encMethodNode;  /**< the pointer to &lt;enc:EncryptionMethod/&gt; node. */
    xmlNodePtr                  keyInfoNode;  /**< the pointer to &lt;enc:KeyInfo/&gt; node. */
    xmlNodePtr                  cipherValueNode;  /**< the pointer to &lt;enc:CipherValue/&gt; node. */

    xmlNodePtr                  replacedNodeList;  /**< the first node of the list of replaced nodes (populated when the #XMLSEC_ENC_FLAGS_RETURN_REPLACED_NODE flag is set). The library frees every node in the list when the context is reset or finalized (see #xmlSecEncCtxReset and #xmlSecEncCtxFinalize), so the application must not free the returned nodes itself and must consume them before resetting the context. */
    void*                       reserved1;  /**< reserved for the future. */
};

XMLSEC_EXPORT xmlSecEncCtxPtr   xmlSecEncCtxCreate                  (xmlSecKeysMngrPtr keysMngr);
XMLSEC_EXPORT void              xmlSecEncCtxDestroy                 (xmlSecEncCtxPtr encCtx);
XMLSEC_EXPORT int               xmlSecEncCtxInitialize              (xmlSecEncCtxPtr encCtx,
                                                                     xmlSecKeysMngrPtr keysMngr);
XMLSEC_EXPORT void              xmlSecEncCtxFinalize                (xmlSecEncCtxPtr encCtx);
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
XMLSEC_EXPORT void              xmlSecEncCtxDebugDump               (xmlSecEncCtxPtr encCtx,
                                                                     FILE* output);
XMLSEC_EXPORT void              xmlSecEncCtxDebugXmlDump            (xmlSecEncCtxPtr encCtx,
                                                                     FILE* output);

XMLSEC_EXPORT const char*       xmlSecEncCtxGetFailureReasonString  (xmlSecEncFailureReason failureReason);



XMLSEC_EXPORT int               xmlSecEncCtxEncryptedKeyXmlRead     (xmlSecEncCtxPtr encCtx,
                                                                     xmlNodePtr node,
                                                                     xmlSecKeyPtr key,
                                                                     xmlSecKeyInfoCtxPtr keyInfoCtx);

XMLSEC_EXPORT int               xmlSecEncCtxEncryptedKeyXmlWrite    (xmlSecEncCtxPtr encCtx,
                                                                     xmlNodePtr node,
                                                                     xmlSecKeyPtr key,
                                                                     xmlSecKeyInfoCtxPtr keyInfoCtx);

XMLSEC_EXPORT xmlSecKeyPtr      xmlSecEncCtxDerivedKeyGenerate      (xmlSecEncCtxPtr encCtx,
                                                                     xmlSecKeyDataId keyId,
                                                                     xmlNodePtr node,
                                                                     xmlSecKeyInfoCtxPtr keyInfoCtx);

XMLSEC_EXPORT xmlSecKeyPtr      xmlSecEncCtxAgreementMethodGenerate (xmlSecEncCtxPtr encCtx,
                                                                     xmlSecKeyDataId keyId,
                                                                     xmlNodePtr node,
                                                                     xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int               xmlSecEncCtxAgreementMethodXmlWrite (xmlSecEncCtxPtr encCtx,
                                                                     xmlNodePtr node,
                                                                     xmlSecKeyInfoCtxPtr keyInfoCtx);


#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_NO_XMLENC */

/** @} */ /* xmlsec_core_xmlenc */

#endif /* XMLSEC_XMLENC_H */
