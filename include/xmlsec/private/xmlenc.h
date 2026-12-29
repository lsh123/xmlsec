/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_PRIVATE_XMLENC_H
#define XMLSEC_PRIVATE_XMLENC_H

/* Private file warning */
#ifndef XMLSEC_ALLOW_PRIVATE_HEADERS
#ifndef XMLSEC_PRIVATE
#pragma message("This file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries. The API in this file is unstable and subject to change without notice.")
#endif /* XMLSEC_PRIVATE */
#endif /* XMLSEC_ALLOW_PRIVATE_HEADERS */

#ifndef XMLSEC_NO_XMLENC

#include <xmlsec/xmlenc.h>
#include <xmlsec/buffer.h>
#include <xmlsec/private/keyinfo.h>
#include <xmlsec/private/transforms_ctx.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/******************************************************************************
 *
 * xmlSecEncCtx
 *
 *****************************************************************************/

/**
 * @brief XML Encryption context.
 */
typedef struct _xmlSecEncCtx {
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
    xmlNodePtr                  replacedNodeList;  /**< the first node of the list of replaced nodes (populated when the #XMLSEC_ENC_FLAGS_RETURN_REPLACED_NODE flag is set). The library frees every node in the list when the context is reset or finalized (see #xmlSecEncCtxReset and #xmlSecEncCtxFinalize), so the application must not free the returned nodes itself and must consume them before resetting the context. */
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
} xmlSecEncCtx;

XMLSEC_EXPORT int               xmlSecEncCtxInitialize              (xmlSecEncCtxPtr encCtx,
                                                                     xmlSecKeysMngrPtr keysMngr);
XMLSEC_EXPORT void              xmlSecEncCtxFinalize                (xmlSecEncCtxPtr encCtx);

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

#endif /* XMLSEC_PRIVATE_XMLENC_H */
