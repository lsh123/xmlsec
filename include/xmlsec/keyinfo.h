/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_KEYINFO_H
#define XMLSEC_KEYINFO_H

/**
 * @defgroup xmlsec_core_keyinfo KeyInfo Processing
 * @ingroup xmlsec_core
 * @brief &lt;dsig:KeyInfo&gt; node processing.
 * @{
 */

#include <stdio.h>
#include <time.h>

#include <libxml/tree.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/keysdata.h>
#include <xmlsec/keys.h>
#include <xmlsec/transforms.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/******************************************************************************
 *
 * xmlSecKeyInfoMode
 *
 *****************************************************************************/

/**
 * @brief The KeyInfo context operation mode.
 * @details The key info context operation mode (read or write).
 */
typedef enum {
    xmlSecKeyInfoModeRead = 0,  /**< read <dsig:KeyInfo /> element. */
    xmlSecKeyInfoModeWrite  /**< write <dsig:KeyInfo /> element. */
} xmlSecKeyInfoMode;

/******************************************************************************
 *
 * XMLSEC_KEYINFO_FLAGS_*
 *
 *****************************************************************************/

 /**
 * @brief Continue reading KeyInfo after key is found.
 * @details If flag is set then we will continue reading <dsig:KeyInfo />
 * element even when key is already found.
 */
#define XMLSEC_KEYINFO_FLAGS_DONT_STOP_ON_KEY_FOUND             0x00000001

/**
 * @brief Abort on unknown or disabled KeyInfo child element.
 * @details If flag is set then we abort if an unknown <dsig:KeyInfo />
 * child is found or if the key data class of a known <dsig:KeyInfo />
 * child is disabled (not enabled in the KeyInfo context or globally).
 * Without the flag, unknown and disabled children are skipped.
 */
#define XMLSEC_KEYINFO_FLAGS_STOP_ON_UNKNOWN_CHILD              0x00000002

/**
 * @brief Deprecated. Abort on unknown KeyName content.
 * @details Deprecated, do not use. If flag is set then we abort if an unknown key name
 * (content of <dsig:KeyName /> element) is found.
 */
#define XMLSEC_KEYINFO_FLAGS_KEYNAME_STOP_ON_UNKNOWN            0x00000004

/**
 * @brief Abort on unknown or disabled KeyValue child element.
 * @details If flag is set then we abort if an unknown <dsig:KeyValue />
 * child is found or if the key data class of a known <dsig:KeyValue />
 * child is disabled (not enabled in the KeyInfo context or globally).
 * Without the flag, unknown and disabled children are skipped.
 */
#define XMLSEC_KEYINFO_FLAGS_KEYVALUE_STOP_ON_UNKNOWN_CHILD     0x00000008

/**
 * @brief Abort on missing RetrievalMethod Type.
 * @details If flag is set then we abort if the Type attribute of a
 * dsig:RetrievalMethod element is not specified. Without the flag, the
 * retrieved data is read as XML, using the key data class of its root element
 * (which must itself be enabled).
 */
#define XMLSEC_KEYINFO_FLAGS_RETRMETHOD_STOP_ON_UNKNOWN_HREF    0x00000010

/**
 * @brief Abort when href doesn't match actual key data type.
 * @details If flag is set then we abort if an href attribute of <dsig:RetrievalMethod />
 * element does not match the real key data type: both the class of the referenced element
 * and the format of the dereferenced data (XML or binary) have to agree with the declared
 * type.
 *
 * This flag is enabled by default; clear it to go back to the lax behaviour where the
 * "Type" attribute is treated as a hint and the key data class of the referenced element
 * is used regardless of the declared type.
 */
#define XMLSEC_KEYINFO_FLAGS_RETRMETHOD_STOP_ON_MISMATCH_HREF   0x00000020

/**
 * @brief Abort on unknown X509Data child element.
 * @details If flag is set then we abort if an unknown <dsig:X509Data />
 * child is found.
 */
#define XMLSEC_KEYINFO_FLAGS_X509DATA_STOP_ON_UNKNOWN_CHILD     0x00000100

/**
 * @brief Load certificates/CRLs without verification.
 * @details If flag is set then we'll load certificates or CRLs from <dsig:X509Data />
 * element without verification.
 */
#define XMLSEC_KEYINFO_FLAGS_X509DATA_DONT_VERIFY_CERTS         0x00000200

/**
 * @brief Stop on unresolved X509 certificate reference.
 * @details If flag is set then we'll stop when we cannot resolve reference
 * to certificate from <dsig:X509IssuerSerial />, <dsig:X509SKI /> or
 * <dsig:X509SubjectName /> elements.
 */
#define XMLSEC_KEYINFO_FLAGS_X509DATA_STOP_ON_UNKNOWN_CERT      0x00000400

/**
 * @brief Stop when X509Data returns no verified certificate.
 * @details If the flag is set then we'll stop when <dsig:X509Data /> element
 * processing does not return a verified certificate.
 */
#define XMLSEC_KEYINFO_FLAGS_X509DATA_STOP_ON_INVALID_CERT      0x00000800

/**
 * @brief Stop when key recovery, derivation, or generation fails.
 * @details If the flag is set then we'll stop when the key cannot be recovered from an
 * <enc:EncryptedKey /> element, or derived from an <enc11:DerivedKey /> element, or
 * generated from an <enc:AgreementMethod /> element. Other processing errors always
 * cause an abort regardless of this flag.
 */
#define XMLSEC_KEYINFO_FLAGS_ENCKEY_STOP_ON_FAILED_DECRYPTION   0x00001000

/**
 * @brief Deprecated. Use XMLSEC_KEYINFO_FLAGS_ENCKEY_STOP_ON_FAILED_DECRYPTION instead.
 * @details Deprecated, do not use. The old name ("DONT_STOP") contradicted the actual behavior (set = stop); it is
 * kept only for source compatibility and maps to the same value.
 */
#define XMLSEC_KEYINFO_FLAGS_ENCKEY_DONT_STOP_ON_FAILED_DECRYPTION \
    XMLSEC_KEYINFO_FLAGS_ENCKEY_STOP_ON_FAILED_DECRYPTION

/**
 * @brief Stop when an empty node is found.
 * @details If the flag is set then we'll stop when we find an empty node.
 * Otherwise we just ignore it.
 */
#define XMLSEC_KEYINFO_FLAGS_STOP_ON_EMPTY_NODE                 0x00002000

/**
 * @brief Skip strict checking of certificates and CRLs.
 * @details If the flag is set then we'll skip strict checking of certs and CRLs.
 */
#define XMLSEC_KEYINFO_FLAGS_X509DATA_SKIP_STRICT_CHECKS        0x00004000


/**
 * @brief Try any key matching requirements, not just referenced keys.
 * @details If the flag is set then we'll try to find any key that matches requirements
 * (e.g. any RSA public key). In the default strict key search mode, only keys
 * referenced in &lt;dsig:KeyInfo/&gt; (e.g. by KeyName value) are used.
 */
#define XMLSEC_KEYINFO_FLAGS_LAX_KEY_SEARCH                     0x00008000

/**
 * @brief Skip time checks of certificates and CRLs.
 * @details If the flag is set then we'll skip time checks of certs and CRLs.
 */
#define XMLSEC_KEYINFO_FLAGS_X509DATA_SKIP_TIME_CHECKS          0x00010000


/**
 * @brief The default flags for a key info context.
 * @details These flags are used when the key info context is created and can be
 * changed at compile time or at runtime by setting the flags of a key info
 * context with #xmlSecKeyInfoCtxSetFlags.
 */
#if !defined(XMLSEC_KEYINFO_FLAGS_DEFAULT)
#define XMLSEC_KEYINFO_FLAGS_DEFAULT                            (XMLSEC_KEYINFO_FLAGS_RETRMETHOD_STOP_ON_MISMATCH_HREF)
#endif /* !defined(XMLSEC_KEYINFO_FLAGS_DEFAULT) */

/******************************************************************************
 *
 * xmlSecKeyInfoCtx
 *
 *****************************************************************************/

XMLSEC_EXPORT xmlSecKeyInfoCtxPtr       xmlSecKeyInfoCtxCreate              (xmlSecKeysMngrPtr keysMngr);
XMLSEC_EXPORT void                      xmlSecKeyInfoCtxDestroy             (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT void                      xmlSecKeyInfoCtxReset               (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxCopyUserPref        (xmlSecKeyInfoCtxPtr dst,
                                                                             xmlSecKeyInfoCtxPtr src);

XMLSEC_EXPORT int                       xmlSecKeyInfoCtxAddEnabledKeyData   (xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                             xmlSecKeyDataId dataId);
XMLSEC_EXPORT xmlSecKeyDataId*          xmlSecKeyInfoCtxGetEnabledKeyData   (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxClearEnabledKeyData (xmlSecKeyInfoCtxPtr keyInfoCtx);

/* field accessors (the xmlSecKeyInfoCtx struct itself is defined in the private header) */
XMLSEC_EXPORT void*                     xmlSecKeyInfoCtxGetUserData         (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxSetUserData         (xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                             void* userData);
XMLSEC_EXPORT unsigned int              xmlSecKeyInfoCtxGetFlags            (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxSetFlags            (xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                             unsigned int flags);
XMLSEC_EXPORT xmlSecKeysMngrPtr         xmlSecKeyInfoCtxGetKeysMngr         (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxSetKeysMngr         (xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                             xmlSecKeysMngrPtr keysMngr);
XMLSEC_EXPORT xmlSecKeyInfoMode         xmlSecKeyInfoCtxGetMode             (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxSetMode             (xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                             xmlSecKeyInfoMode mode);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxGetBase64LineSize   (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxSetBase64LineSize   (xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                             int base64LineSize);
XMLSEC_EXPORT xmlSecSize                xmlSecKeyInfoCtxGetMaxKeyInfoChildren
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxSetMaxKeyInfoChildren
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                             xmlSecSize maxKeyInfoChildren);

XMLSEC_EXPORT xmlSecTransformOperation  xmlSecKeyInfoCtxGetOperation        (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT xmlSecKeyReqPtr           xmlSecKeyInfoCtxGetKeyReq           (xmlSecKeyInfoCtxPtr keyInfoCtx);


/* RetrievalMethod node processing */
XMLSEC_EXPORT xmlSecTransformCtxPtr     xmlSecKeyInfoCtxGetRetrievalMethodCtx
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT xmlSecTransformCtxPtr     xmlSecKeyInfoCtxEnsureRetrievalMethodCtx
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxGetMaxRetrievalMethodLevel
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxSetMaxRetrievalMethodLevel
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                             int maxRetrievalMethodLevel);

/* KeyInfoReference node processing */
XMLSEC_EXPORT xmlSecTransformCtxPtr     xmlSecKeyInfoCtxGetKeyInfoReferenceCtx
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT xmlSecTransformCtxPtr     xmlSecKeyInfoCtxEnsureKeyInfoReferenceCtx
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxGetMaxKeyInfoReferenceLevel
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxSetMaxKeyInfoReferenceLevel
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                             int maxKeyInfoReferenceLevel);
/* EncryptedKey node processing */
#ifndef XMLSEC_NO_XMLENC
XMLSEC_EXPORT xmlSecEncCtxPtr           xmlSecKeyInfoCtxGetEncCtx           (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT unsigned int              xmlSecKeyInfoCtxGetEncCtxTransformCtxFlags
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxSetEncCtxTransformCtxFlags
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                             unsigned int encCtxTransformCtxFlags);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxAddEncCtxEnabledTransform
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                             xmlSecTransformId transformId);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxClearEncCtxEnabledTransforms
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT xmlSecTransformId*        xmlSecKeyInfoCtxGetEncCtxEnabledTransforms
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxGetMaxEncryptedKeyLevel
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxSetMaxEncryptedKeyLevel
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                             int maxEncryptedKeyLevel);
#endif /* XMLSEC_NO_XMLENC */

/* X509Data node processing */
#ifndef XMLSEC_NO_X509
XMLSEC_EXPORT time_t                    xmlSecKeyInfoCtxGetCertsVerificationTime
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxSetCertsVerificationTime
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                             time_t certsVerificationTime);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxGetCertsVerificationDepth
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxSetCertsVerificationDepth
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                             int certsVerificationDepth);

XMLSEC_EXPORT xmlSecSize                xmlSecKeyInfoCtxGetMaxX509DataChildren
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx);
XMLSEC_EXPORT int                       xmlSecKeyInfoCtxSetMaxX509DataChildren
                                                                            (xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                             xmlSecSize maxX509DataChildren);
#endif /* XMLSEC_NO_X509 */

/* debugging */
XMLSEC_EXPORT void                      xmlSecKeyInfoCtxDebugDump           (xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                             FILE* output);
XMLSEC_EXPORT void                      xmlSecKeyInfoCtxDebugXmlDump        (xmlSecKeyInfoCtxPtr keyInfoCtx,
                                                                             FILE* output);

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** @} */ /* xmlsec_core_keyinfo */

#endif /* XMLSEC_KEYINFO_H */
