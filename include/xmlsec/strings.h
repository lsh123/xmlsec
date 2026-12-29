/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise
 * wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_STRINGS_H
#define XMLSEC_STRINGS_H

/**
 * @brief XMLDSig/XMLEnc string constants.
 * @details XMLDSig/XMLEnc string constants. These are internal XMLSec library constants
 * and are specifically excluded from the external documentation.
 *
 * Each macro expands to a string literal. The macros keep the names of the
 * string variables they replace, so existing uses of these names as
 * `const xmlChar *` values continue to work unchanged. The string literals
 * are not separately exported symbols, so code that took the address of a
 * former variable (or used `sizeof` on it) must be updated. Pointer identity
 * with these macros is not guaranteed across translation units or shared
 * library boundaries, so compare the strings by value.
 */

#include <libxml/tree.h>

#include <xmlsec/platforms.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */


/******************************************************************************
 *
 * Global Namespaces
 *
 *****************************************************************************/

/**
 * @brief The `http://www.aleksey.com/xmlsec/2002` namespace URI.
 * @details Defined in the XMLSec library proprietary extension (xmlSecNs namespace);
 * not defined by a W3C or IETF specification.
 */
#define xmlSecNs ((const xmlChar *)"http://www.aleksey.com/xmlsec/2002")

/**
 * @brief The `http://www.w3.org/2000/09/xmldsig#` namespace URI.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 1.3 (Versions, Namespaces and Identifiers).
 */
#define xmlSecDSigNs ((const xmlChar *)"http://www.w3.org/2000/09/xmldsig#")

/**
 * @brief The `http://www.w3.org/2009/xmldsig11#` namespace URI.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 1.3 (Versions, Namespaces and Identifiers).
 */
#define xmlSecDSig11Ns ((const xmlChar *)"http://www.w3.org/2009/xmldsig11#")

/**
 * @brief The `http://www.w3.org/2001/04/xmlenc#` namespace URI.
 * @details Defined in XML Encryption Syntax and Processing (XMLEnc Core),
 * section 1.3 (Versions, Namespaces, URIs, and Identifiers).
 */
#define xmlSecEncNs ((const xmlChar *)"http://www.w3.org/2001/04/xmlenc#")

/**
 * @brief The `http://www.w3.org/2009/xmlenc11#` namespace URI.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 1.3 (Versions, Namespaces, URIs, and Identifiers).
 */
#define xmlSecEnc11Ns ((const xmlChar *)"http://www.w3.org/2009/xmlenc11#")

/**
 * @brief Transform identifier URI `http://www.w3.org/TR/1999/REC-xpath-19991116`.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 6.6.3 (XPath Filtering); the identifier is the URI of XML Path Language (XPath)
 * Version 1.0.
 */
#define xmlSecXPathNs ((const xmlChar *)"http://www.w3.org/TR/1999/REC-xpath-19991116")

/**
 * @brief The `http://www.w3.org/2002/06/xmldsig-filter2` namespace URI.
 * @details Defined in XML-Signature XPath Filter 2.0, section 3.1 (Algorithm Identifier).
 */
#define xmlSecXPath2Ns ((const xmlChar *)"http://www.w3.org/2002/06/xmldsig-filter2")

/**
 * @brief Transform identifier URI `http://www.w3.org/2001/04/xmldsig-more#xptr`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs),
 * section 2.5.1 (XPointer).
 */
#define xmlSecXPointerNs ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#xptr")

/**
 * @brief Transform identifier URI `http://www.w3.org/2001/04/xmldsig-more/xptr`.
 * @details Defined in RFC 4051, Additional XML Security URIs, section 2.5.1 (XPointer).
 */
#define xmlSecXPointerLegacyNs ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more/xptr")

/**
 * @brief The `http://www.w3.org/2021/04/xmldsig-more#` namespace URI.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform
 * Resource Identifiers (URIs), section 3 (2021/04 xmldsig-more namespace).
 */
#define xmlSecDSig2021MoreNs ((const xmlChar *)"http://www.w3.org/2021/04/xmldsig-more#")

/**
 * @brief Deprecated. Use xmlSecDSig2021MoreNs instead.
 * @details Alias for xmlSecDSig2021MoreNs (see its definition for the specification
 * reference).
 */
#define xmlSecXmldsig2021MoreNs  xmlSecDSig2021MoreNs


/******************************************************************************
 *
 * DSig Nodes
 *
 *****************************************************************************/

/**
 * @brief The `Signature` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.1 (The Signature element).
 */
#define xmlSecNodeSignature ((const xmlChar *)"Signature")

/**
 * @brief The `SignedInfo` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.3 (The SignedInfo Element).
 */
#define xmlSecNodeSignedInfo ((const xmlChar *)"SignedInfo")

/**
 * @brief The `SignatureValue` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.2 (The SignatureValue Element).
 */
#define xmlSecNodeSignatureValue ((const xmlChar *)"SignatureValue")

/**
 * @brief The `CanonicalizationMethod` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.3.1 (The CanonicalizationMethod Element).
 */
#define xmlSecNodeCanonicalizationMethod ((const xmlChar *)"CanonicalizationMethod")

/**
 * @brief The `SignatureMethod` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.3.2 (The SignatureMethod Element).
 */
#define xmlSecNodeSignatureMethod ((const xmlChar *)"SignatureMethod")

/**
 * @brief The `DigestMethod` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.3.3.5 (The DigestMethod Element).
 */
#define xmlSecNodeDigestMethod ((const xmlChar *)"DigestMethod")

/**
 * @brief The `DigestValue` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.3.3.6 (The DigestValue Element).
 */
#define xmlSecNodeDigestValue ((const xmlChar *)"DigestValue")

/**
 * @brief The `Object` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.5 (The Object Element).
 */
#define xmlSecNodeObject ((const xmlChar *)"Object")

/**
 * @brief The `Manifest` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 5.1 (The Manifest Element).
 */
#define xmlSecNodeManifest ((const xmlChar *)"Manifest")

/**
 * @brief The `SignatureProperties` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 5.2 (The SignatureProperties Element).
 */
#define xmlSecNodeSignatureProperties ((const xmlChar *)"SignatureProperties")


/******************************************************************************
 *
 * Encryption Nodes
 *
 *****************************************************************************/

/**
 * @brief The `EncryptedData` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.4 (The EncryptedData Element).
 */
#define xmlSecNodeEncryptedData ((const xmlChar *)"EncryptedData")

/**
 * @brief The `EncryptionMethod` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.2 (The EncryptionMethod Element).
 */
#define xmlSecNodeEncryptionMethod ((const xmlChar *)"EncryptionMethod")

/**
 * @brief The `EncryptionProperties` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.7 (The EncryptionProperties Element).
 */
#define xmlSecNodeEncryptionProperties ((const xmlChar *)"EncryptionProperties")

/**
 * @brief The `EncryptionProperty` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.7 (The EncryptionProperties Element).
 */
#define xmlSecNodeEncryptionProperty ((const xmlChar *)"EncryptionProperty")

/**
 * @brief The `CipherData` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.3 (The CipherData Element).
 */
#define xmlSecNodeCipherData ((const xmlChar *)"CipherData")

/**
 * @brief The `CipherValue` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.3 (The CipherData Element).
 */
#define xmlSecNodeCipherValue ((const xmlChar *)"CipherValue")

/**
 * @brief The `CipherReference` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.3.1 (The CipherReference Element).
 */
#define xmlSecNodeCipherReference ((const xmlChar *)"CipherReference")

/**
 * @brief The `ReferenceList` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.6 (The ReferenceList Element).
 */
#define xmlSecNodeReferenceList ((const xmlChar *)"ReferenceList")

/**
 * @brief The `DataReference` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.6 (The ReferenceList Element).
 */
#define xmlSecNodeDataReference ((const xmlChar *)"DataReference")

/**
 * @brief The `KeyReference` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.6 (The ReferenceList Element).
 */
#define xmlSecNodeKeyReference ((const xmlChar *)"KeyReference")

/**
 * @brief The `CarriedKeyName` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.5.1 (The EncryptedKey Element).
 */
#define xmlSecNodeCarriedKeyName ((const xmlChar *)"CarriedKeyName")

/**
 * @brief The well-known Type value `http://www.w3.org/2001/04/xmlenc#Content`.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 4.2 (Well-known Type parameter values).
 */
#define xmlSecTypeEncContent ((const xmlChar *)"http://www.w3.org/2001/04/xmlenc#Content")

/**
 * @brief The well-known Type value `http://www.w3.org/2001/04/xmlenc#Element`.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 4.2 (Well-known Type parameter values).
 */
#define xmlSecTypeEncElement ((const xmlChar *)"http://www.w3.org/2001/04/xmlenc#Element")


/******************************************************************************
 *
 * KeyInfo and Transform Nodes
 *
 *****************************************************************************/

/**
 * @brief The `KeyInfo` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4 (The KeyInfo Element).
 */
#define xmlSecNodeKeyInfo ((const xmlChar *)"KeyInfo")

/**
 * @brief The `Reference` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.3.3 (The Reference Element).
 */
#define xmlSecNodeReference ((const xmlChar *)"Reference")

/**
 * @brief The `Transforms` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.3.3.4 (The Transforms Element).
 */
#define xmlSecNodeTransforms ((const xmlChar *)"Transforms")

/**
 * @brief The `Transform` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.3.3.4 (The Transforms Element).
 */
#define xmlSecNodeTransform ((const xmlChar *)"Transform")


/******************************************************************************
 *
 * Attributes
 *
 *****************************************************************************/

/**
 * @brief The `Id` attribute name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.1 (The Signature element; Id attribute, also used on other signature and
 * encryption elements).
 */
#define xmlSecAttrId ((const xmlChar *)"Id")

/**
 * @brief The `URI` attribute name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.3.3.1 (The URI Attribute).
 */
#define xmlSecAttrURI ((const xmlChar *)"URI")

/**
 * @brief The `Type` attribute name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.1 (The EncryptedType Element).
 */
#define xmlSecAttrType ((const xmlChar *)"Type")

/**
 * @brief The `MimeType` attribute name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.1 (The EncryptedType Element).
 */
#define xmlSecAttrMimeType ((const xmlChar *)"MimeType")

/**
 * @brief The `Encoding` attribute name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.1 (The EncryptedType Element).
 */
#define xmlSecAttrEncoding ((const xmlChar *)"Encoding")

/**
 * @brief The `Algorithm` attribute name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 6.1 (Algorithm Identifiers and Implementation Requirements); also XML Encryption
 * Syntax and Processing Version 1.1 (XMLEnc Core 1.1), section 3.2 (The EncryptionMethod
 * Element).
 */
#define xmlSecAttrAlgorithm ((const xmlChar *)"Algorithm")

/**
 * @brief The `Target` attribute name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 5.2 (The SignatureProperties Element); also XML Encryption Syntax and Processing
 * Version 1.1 (XMLEnc Core 1.1), section 3.7 (The EncryptionProperties Element).
 */
#define xmlSecAttrTarget ((const xmlChar *)"Target")

/**
 * @brief The `Filter` attribute name.
 * @details Defined in XML-Signature XPath Filter 2.0, section 3.2 (Syntax of Signature
 * Filter Transform).
 */
#define xmlSecAttrFilter ((const xmlChar *)"Filter")

/**
 * @brief The `Recipient` attribute name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.5.1 (The EncryptedKey Element); also XML Encryption Syntax and Processing
 * Version 1.1 (XMLEnc Core 1.1), section 3.5.2 (The DerivedKey Element).
 */
#define xmlSecAttrRecipient ((const xmlChar *)"Recipient")


/******************************************************************************
 *
 * Shared SignatureContext element
 *
 *****************************************************************************/

/**
 * @brief The `http://www.w3.org/2026/08/xmldsig-more#` namespace URI.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.17 (Signature Context; 2026/08
 * xmldsig-more namespace).
 */
#define xmlSecNsSignatureContext ((const xmlChar *)"http://www.w3.org/2026/08/xmldsig-more#")

/**
 * @brief The `SignatureContext` element name.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.17 (Signature Context).
 */
#define xmlSecNodeSignatureContext ((const xmlChar *)"SignatureContext")


/******************************************************************************
 *
 * AES strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `aes` for the corresponding algorithm or key type.
 * @details Defined in the XMLSec library proprietary extension (xmlSecNs namespace); not
 * defined by a W3C or IETF specification.
 */
#define xmlSecNameAESKeyValue ((const xmlChar *)"aes")

/**
 * @brief The `AESKeyValue` element name.
 * @details Defined in the XMLSec library proprietary extension (xmlSecNs namespace); not
 * defined by a W3C or IETF specification.
 */
#define xmlSecNodeAESKeyValue ((const xmlChar *)"AESKeyValue")

/**
 * @brief Identifier URI `http://www.aleksey.com/xmlsec/2002#AESKeyValue`.
 * @details Defined in the XMLSec library proprietary extension (xmlSecNs namespace); not
 * defined by a W3C or IETF specification.
 */
#define xmlSecHrefAESKeyValue ((const xmlChar *)"http://www.aleksey.com/xmlsec/2002#AESKeyValue")

/**
 * @brief Internal short name `aes128-cbc` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing (XMLEnc Core), section 5.2.2
 * (AES); reused in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.2.3 (AES).
 */
#define xmlSecNameAes128Cbc ((const xmlChar *)"aes128-cbc")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmlenc#aes128-cbc`.
 * @details Defined in XML Encryption Syntax and Processing (XMLEnc Core), section 5.2.2
 * (AES); reused in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.2.3 (AES).
 */
#define xmlSecHrefAes128Cbc ((const xmlChar *)"http://www.w3.org/2001/04/xmlenc#aes128-cbc")

/**
 * @brief Internal short name `aes192-cbc` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing (XMLEnc Core), section 5.2.2
 * (AES); reused in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.2.3 (AES).
 */
#define xmlSecNameAes192Cbc ((const xmlChar *)"aes192-cbc")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmlenc#aes192-cbc`.
 * @details Defined in XML Encryption Syntax and Processing (XMLEnc Core), section 5.2.2
 * (AES); reused in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.2.3 (AES).
 */
#define xmlSecHrefAes192Cbc ((const xmlChar *)"http://www.w3.org/2001/04/xmlenc#aes192-cbc")

/**
 * @brief Internal short name `aes256-cbc` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing (XMLEnc Core), section 5.2.2
 * (AES); reused in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.2.3 (AES).
 */
#define xmlSecNameAes256Cbc ((const xmlChar *)"aes256-cbc")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmlenc#aes256-cbc`.
 * @details Defined in XML Encryption Syntax and Processing (XMLEnc Core), section 5.2.2
 * (AES); reused in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.2.3 (AES).
 */
#define xmlSecHrefAes256Cbc ((const xmlChar *)"http://www.w3.org/2001/04/xmlenc#aes256-cbc")

/**
 * @brief Internal short name `aes128-gcm` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.2.4 (AES-GCM).
 */
#define xmlSecNameAes128Gcm ((const xmlChar *)"aes128-gcm")

/**
 * @brief Identifier URI `http://www.w3.org/2009/xmlenc11#aes128-gcm`.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.2.4 (AES-GCM).
 */
#define xmlSecHrefAes128Gcm ((const xmlChar *)"http://www.w3.org/2009/xmlenc11#aes128-gcm")

/**
 * @brief Internal short name `aes192-gcm` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.2.4 (AES-GCM).
 */
#define xmlSecNameAes192Gcm ((const xmlChar *)"aes192-gcm")

/**
 * @brief Identifier URI `http://www.w3.org/2009/xmlenc11#aes192-gcm`.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.2.4 (AES-GCM).
 */
#define xmlSecHrefAes192Gcm ((const xmlChar *)"http://www.w3.org/2009/xmlenc11#aes192-gcm")

/**
 * @brief Internal short name `aes256-gcm` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.2.4 (AES-GCM).
 */
#define xmlSecNameAes256Gcm ((const xmlChar *)"aes256-gcm")

/**
 * @brief Identifier URI `http://www.w3.org/2009/xmlenc11#aes256-gcm`.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.2.4 (AES-GCM).
 */
#define xmlSecHrefAes256Gcm ((const xmlChar *)"http://www.w3.org/2009/xmlenc11#aes256-gcm")

/**
 * @brief Internal short name `kw-aes128` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing (XMLEnc Core), section 5.6.3
 * (AES KeyWrap); reused in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core
 * 1.1), section 5.7.2 (AES KeyWrap).
 */
#define xmlSecNameKWAes128 ((const xmlChar *)"kw-aes128")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmlenc#kw-aes128`.
 * @details Defined in XML Encryption Syntax and Processing (XMLEnc Core), section 5.6.3
 * (AES KeyWrap); reused in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core
 * 1.1), section 5.7.2 (AES KeyWrap).
 */
#define xmlSecHrefKWAes128 ((const xmlChar *)"http://www.w3.org/2001/04/xmlenc#kw-aes128")

/**
 * @brief Internal short name `kw-aes192` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing (XMLEnc Core), section 5.6.3
 * (AES KeyWrap); reused in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core
 * 1.1), section 5.7.2 (AES KeyWrap).
 */
#define xmlSecNameKWAes192 ((const xmlChar *)"kw-aes192")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmlenc#kw-aes192`.
 * @details Defined in XML Encryption Syntax and Processing (XMLEnc Core), section 5.6.3
 * (AES KeyWrap); reused in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core
 * 1.1), section 5.7.2 (AES KeyWrap).
 */
#define xmlSecHrefKWAes192 ((const xmlChar *)"http://www.w3.org/2001/04/xmlenc#kw-aes192")

/**
 * @brief Internal short name `kw-aes256` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing (XMLEnc Core), section 5.6.3
 * (AES KeyWrap); reused in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core
 * 1.1), section 5.7.2 (AES KeyWrap).
 */
#define xmlSecNameKWAes256 ((const xmlChar *)"kw-aes256")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmlenc#kw-aes256`.
 * @details Defined in XML Encryption Syntax and Processing (XMLEnc Core), section 5.6.3
 * (AES KeyWrap); reused in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core
 * 1.1), section 5.7.2 (AES KeyWrap).
 */
#define xmlSecHrefKWAes256 ((const xmlChar *)"http://www.w3.org/2001/04/xmlenc#kw-aes256")

#ifndef XMLSEC_NO_CAMELLIA

/******************************************************************************
 *
 * Camellia strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `camellia` for the corresponding algorithm or key type.
 * @details Defined in the XMLSec library proprietary extension (xmlSecNs namespace); not
 * defined by a W3C or IETF specification.
 */
#define xmlSecNameCamelliaKeyValue ((const xmlChar *)"camellia")

/**
 * @brief The `CamelliaKeyValue` element name.
 * @details Defined in the XMLSec library proprietary extension (xmlSecNs namespace); not
 * defined by a W3C or IETF specification.
 */
#define xmlSecNodeCamelliaKeyValue ((const xmlChar *)"CamelliaKeyValue")

/**
 * @brief Identifier URI `http://www.aleksey.com/xmlsec/2002#CamelliaKeyValue`.
 * @details Defined in the XMLSec library proprietary extension (xmlSecNs namespace); not
 * defined by a W3C or IETF specification.
 */
#define xmlSecHrefCamelliaKeyValue ((const xmlChar *)"http://www.aleksey.com/xmlsec/2002#CamelliaKeyValue")

/**
 * @brief Internal short name `camellia128-cbc` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.6.2 (Camellia Block Encryption).
 */
#define xmlSecNameCamellia128Cbc ((const xmlChar *)"camellia128-cbc")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#camellia128-cbc`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.6.2 (Camellia Block Encryption).
 */
#define xmlSecHrefCamellia128Cbc ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#camellia128-cbc")

/**
 * @brief Internal short name `camellia192-cbc` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.6.2 (Camellia Block Encryption).
 */
#define xmlSecNameCamellia192Cbc ((const xmlChar *)"camellia192-cbc")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#camellia192-cbc`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.6.2 (Camellia Block Encryption).
 */
#define xmlSecHrefCamellia192Cbc ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#camellia192-cbc")

/**
 * @brief Internal short name `camellia256-cbc` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.6.2 (Camellia Block Encryption).
 */
#define xmlSecNameCamellia256Cbc ((const xmlChar *)"camellia256-cbc")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#camellia256-cbc`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.6.2 (Camellia Block Encryption).
 */
#define xmlSecHrefCamellia256Cbc ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#camellia256-cbc")

/**
 * @brief Internal short name `kw-camellia128` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.6.3 (Camellia Key Wrap).
 */
#define xmlSecNameKWCamellia128 ((const xmlChar *)"kw-camellia128")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#kw-camellia128`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.6.3 (Camellia Key Wrap).
 */
#define xmlSecHrefKWCamellia128 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#kw-camellia128")

/**
 * @brief Internal short name `kw-camellia192` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.6.3 (Camellia Key Wrap).
 */
#define xmlSecNameKWCamellia192 ((const xmlChar *)"kw-camellia192")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#kw-camellia192`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.6.3 (Camellia Key Wrap).
 */
#define xmlSecHrefKWCamellia192 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#kw-camellia192")

/**
 * @brief Internal short name `kw-camellia256` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.6.3 (Camellia Key Wrap).
 */
#define xmlSecNameKWCamellia256 ((const xmlChar *)"kw-camellia256")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#kw-camellia256`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.6.3 (Camellia Key Wrap).
 */
#define xmlSecHrefKWCamellia256 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#kw-camellia256")

#endif /* XMLSEC_NO_CAMELLIA */
#ifndef XMLSEC_NO_CHACHA20

/******************************************************************************
 *
 * ChaCha20 strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `chacha20` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.6.7 (ChaCha20); draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML
 * Security Uniform Resource Identifiers (URIs), section 3.6.7 (ChaCha20).
 */
#define xmlSecNameChaCha20 ((const xmlChar *)"chacha20")

/**
 * @brief Identifier URI `http://www.w3.org/2021/04/xmldsig-more#chacha20`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.6.7 (ChaCha20); draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML
 * Security Uniform Resource Identifiers (URIs), section 3.6.7 (ChaCha20).
 */
#define xmlSecHrefChaCha20 ((const xmlChar *)"http://www.w3.org/2021/04/xmldsig-more#chacha20")

/**
 * @brief The `Nonce` element name.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.6.7 (ChaCha20).
 */
#define xmlSecNodeChaCha20Nonce ((const xmlChar *)"Nonce")

/**
 * @brief The `Counter` element name.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.6.7 (ChaCha20).
 */
#define xmlSecNodeChaCha20Counter ((const xmlChar *)"Counter")

/**
 * @brief Internal short name `chacha20` for the corresponding algorithm or key type.
 * @details Defined in the XMLSec library proprietary extension (xmlSecNs namespace); not
 * defined by a W3C or IETF specification.
 */
#define xmlSecNameChaCha20KeyValue ((const xmlChar *)"chacha20")

/**
 * @brief The `ChaCha20KeyValue` element name.
 * @details Defined in the XMLSec library proprietary extension (xmlSecNs namespace); not
 * defined by a W3C or IETF specification.
 */
#define xmlSecNodeChaCha20KeyValue ((const xmlChar *)"ChaCha20KeyValue")

/**
 * @brief Identifier URI `http://www.aleksey.com/xmlsec/2002#ChaCha20KeyValue`.
 * @details Defined in the XMLSec library proprietary extension (xmlSecNs namespace); not
 * defined by a W3C or IETF specification.
 */
#define xmlSecHrefChaCha20KeyValue ((const xmlChar *)"http://www.aleksey.com/xmlsec/2002#ChaCha20KeyValue")

/**
 * @brief Internal short name `chacha20-poly1305` for the corresponding algorithm or key
 * type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.6.8 (ChaCha20+Poly1305); draft-eastlake-rfc9231bis-xmlsec-uris,
 * Additional XML Security Uniform Resource Identifiers (URIs), section 3.6.8
 * (ChaCha20+Poly1305).
 */
#define xmlSecNameChaCha20Poly1305 ((const xmlChar *)"chacha20-poly1305")

/**
 * @brief Identifier URI `http://www.w3.org/2021/04/xmldsig-more#chacha20poly1305`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.6.8 (ChaCha20+Poly1305); draft-eastlake-rfc9231bis-xmlsec-uris,
 * Additional XML Security Uniform Resource Identifiers (URIs), section 3.6.8
 * (ChaCha20+Poly1305).
 */
#define xmlSecHrefChaCha20Poly1305 ((const xmlChar *)"http://www.w3.org/2021/04/xmldsig-more#chacha20poly1305")

/**
 * @brief The `AAD` element name.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.6.8 (ChaCha20+Poly1305).
 */
#define xmlSecNodeChaCha20Poly1305AAD ((const xmlChar *)"AAD")

#endif /* XMLSEC_NO_CHACHA20 */

/******************************************************************************
 *
 * BASE64 strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `base64` for the corresponding algorithm or key type.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 6.6.2 (Base64).
 */
#define xmlSecNameBase64 ((const xmlChar *)"base64")

/**
 * @brief Identifier URI `http://www.w3.org/2000/09/xmldsig#base64`.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 6.6.2 (Base64).
 */
#define xmlSecHrefBase64 ((const xmlChar *)"http://www.w3.org/2000/09/xmldsig#base64")


/******************************************************************************
 *
 * C14N strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `c14n` for the corresponding algorithm or key type.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 6.5.1 (Canonical XML 1.0).
 */
#define xmlSecNameC14N ((const xmlChar *)"c14n")

/**
 * @brief Identifier URI `http://www.w3.org/TR/2001/REC-xml-c14n-20010315`.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 6.5.1 (Canonical XML 1.0).
 */
#define xmlSecHrefC14N ((const xmlChar *)"http://www.w3.org/TR/2001/REC-xml-c14n-20010315")

/**
 * @brief Internal short name `c14n-with-comments` for the corresponding algorithm or key
 * type.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 6.5.1 (Canonical XML 1.0, with comments).
 */
#define xmlSecNameC14NWithComments ((const xmlChar *)"c14n-with-comments")

/**
 * @brief Identifier URI `http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments`.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 6.5.1 (Canonical XML 1.0, with comments).
 */
#define xmlSecHrefC14NWithComments ((const xmlChar *)"http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments")

/**
 * @brief Internal short name `c14n11` for the corresponding algorithm or key type.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 6.5.2 (Canonical XML 1.1).
 */
#define xmlSecNameC14N11 ((const xmlChar *)"c14n11")

/**
 * @brief Identifier URI `http://www.w3.org/2006/12/xml-c14n11`.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 6.5.2 (Canonical XML 1.1).
 */
#define xmlSecHrefC14N11 ((const xmlChar *)"http://www.w3.org/2006/12/xml-c14n11")

/**
 * @brief Internal short name `c14n11-with-comments` for the corresponding algorithm or key
 * type.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 6.5.2 (Canonical XML 1.1, with comments).
 */
#define xmlSecNameC14N11WithComments ((const xmlChar *)"c14n11-with-comments")

/**
 * @brief Identifier URI `http://www.w3.org/2006/12/xml-c14n11#WithComments`.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 6.5.2 (Canonical XML 1.1, with comments).
 */
#define xmlSecHrefC14N11WithComments ((const xmlChar *)"http://www.w3.org/2006/12/xml-c14n11#WithComments")

/**
 * @brief Internal short name `exc-c14n` for the corresponding algorithm or key type.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 6.5.3 (Exclusive XML Canonicalization 1.0); Exclusive XML Canonicalization
 * Version 1.0, section 3 (Specification of Exclusive XML Canonicalization).
 */
#define xmlSecNameExcC14N ((const xmlChar *)"exc-c14n")

/**
 * @brief Identifier URI `http://www.w3.org/2001/10/xml-exc-c14n#`.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 6.5.3 (Exclusive XML Canonicalization 1.0); Exclusive XML Canonicalization
 * Version 1.0, section 3 (Specification of Exclusive XML Canonicalization).
 */
#define xmlSecHrefExcC14N ((const xmlChar *)"http://www.w3.org/2001/10/xml-exc-c14n#")

/**
 * @brief Internal short name `exc-c14n-with-comments` for the corresponding algorithm or
 * key type.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 6.5.3 (Exclusive XML Canonicalization 1.0, with comments).
 */
#define xmlSecNameExcC14NWithComments ((const xmlChar *)"exc-c14n-with-comments")

/**
 * @brief Identifier URI `http://www.w3.org/2001/10/xml-exc-c14n#WithComments`.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 6.5.3 (Exclusive XML Canonicalization 1.0, with comments).
 */
#define xmlSecHrefExcC14NWithComments ((const xmlChar *)"http://www.w3.org/2001/10/xml-exc-c14n#WithComments")

/**
 * @brief The `http://www.w3.org/2001/10/xml-exc-c14n#` namespace URI.
 * @details Defined in Exclusive XML Canonicalization Version 1.0, section 4 (Use in XML
 * Security).
 */
#define xmlSecNsExcC14N ((const xmlChar *)"http://www.w3.org/2001/10/xml-exc-c14n#")

/**
 * @brief The `InclusiveNamespaces` element name.
 * @details Defined in Exclusive XML Canonicalization Version 1.0, section 4 (Use in XML
 * Security).
 */
#define xmlSecNodeInclusiveNamespaces ((const xmlChar *)"InclusiveNamespaces")

/**
 * @brief The `PrefixList` attribute name.
 * @details Defined in Exclusive XML Canonicalization Version 1.0, section 4 (Use in XML
 * Security).
 */
#define xmlSecAttrPrefixList ((const xmlChar *)"PrefixList")


/******************************************************************************
 *
 * ConcatKDF strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `concatkdf` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.4.1 (ConcatKDF).
 */
#define xmlSecNameConcatKdf ((const xmlChar *)"concatkdf")

/**
 * @brief Identifier URI `http://www.w3.org/2009/xmlenc11#ConcatKDF`.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.4.1 (ConcatKDF).
 */
#define xmlSecHrefConcatKdf ((const xmlChar *)"http://www.w3.org/2009/xmlenc11#ConcatKDF")

/**
 * @brief The `ConcatKDFParams` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.4.1 (ConcatKDF).
 */
#define xmlSecNodeConcatKDFParams ((const xmlChar *)"ConcatKDFParams")

/**
 * @brief The `AlgorithmID` attribute name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.4.1 (ConcatKDF).
 */
#define xmlSecAttrConcatKDFAlgorithmID ((const xmlChar *)"AlgorithmID")

/**
 * @brief The `PartyUInfo` attribute name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.4.1 (ConcatKDF).
 */
#define xmlSecAttrConcatKDFPartyUInfo ((const xmlChar *)"PartyUInfo")

/**
 * @brief The `PartyVInfo` attribute name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.4.1 (ConcatKDF).
 */
#define xmlSecAttrConcatKDFPartyVInfo ((const xmlChar *)"PartyVInfo")

/**
 * @brief The `SuppPubInfo` attribute name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.4.1 (ConcatKDF).
 */
#define xmlSecAttrConcatKDFSuppPubInfo ((const xmlChar *)"SuppPubInfo")

/**
 * @brief The `SuppPrivInfo` attribute name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.4.1 (ConcatKDF).
 */
#define xmlSecAttrConcatKDFSuppPrivInfo ((const xmlChar *)"SuppPrivInfo")

/**
 * @brief Deprecated. Use xmlSecAttrConcatKDFAlgorithmID instead.
 * @details Alias for xmlSecAttrConcatKDFAlgorithmID (see its definition for the
 * specification reference).
 */
#define xmlSecNodeConcatKDFAttrAlgorithmID  xmlSecAttrConcatKDFAlgorithmID

/**
 * @brief Deprecated. Use xmlSecAttrConcatKDFPartyUInfo instead.
 * @details Alias for xmlSecAttrConcatKDFPartyUInfo (see its definition for the
 * specification reference).
 */
#define xmlSecNodeConcatKDFAttrPartyUInfo   xmlSecAttrConcatKDFPartyUInfo

/**
 * @brief Deprecated. Use xmlSecAttrConcatKDFPartyVInfo instead.
 * @details Alias for xmlSecAttrConcatKDFPartyVInfo (see its definition for the
 * specification reference).
 */
#define xmlSecNodeConcatKDFAttrPartyVInfo   xmlSecAttrConcatKDFPartyVInfo

/**
 * @brief Deprecated. Use xmlSecAttrConcatKDFSuppPubInfo instead.
 * @details Alias for xmlSecAttrConcatKDFSuppPubInfo (see its definition for the
 * specification reference).
 */
#define xmlSecNodeConcatKDFAttrSuppPubInfo  xmlSecAttrConcatKDFSuppPubInfo

/**
 * @brief Deprecated. Use xmlSecAttrConcatKDFSuppPrivInfo instead.
 * @details Alias for xmlSecAttrConcatKDFSuppPrivInfo (see its definition for the
 * specification reference).
 */
#define xmlSecNodeConcatKDFAttrSuppPrivInfo xmlSecAttrConcatKDFSuppPrivInfo


/******************************************************************************
 *
 * DEREncodedKeyValue strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `der-encoded-key-value` for the corresponding algorithm or key
 * type.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 4.5.9 (The DEREncodedKeyValue Element).
 */
#define xmlSecNameDEREncodedKeyValue ((const xmlChar *)"der-encoded-key-value")

/**
 * @brief The `DEREncodedKeyValue` element name.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 4.5.9 (The DEREncodedKeyValue Element).
 */
#define xmlSecNodeDEREncodedKeyValue ((const xmlChar *)"DEREncodedKeyValue")

/**
 * @brief Identifier URI `http://www.w3.org/2009/xmldsig11#DEREncodedKeyValue`.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 4.5.9 (The DEREncodedKeyValue Element).
 */
#define xmlSecHrefDEREncodedKeyValue ((const xmlChar *)"http://www.w3.org/2009/xmldsig11#DEREncodedKeyValue")


/******************************************************************************
 *
 * DES strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `des` for the corresponding algorithm or key type.
 * @details Defined in the XMLSec library proprietary extension (xmlSecNs namespace); not
 * defined by a W3C or IETF specification.
 */
#define xmlSecNameDESKeyValue ((const xmlChar *)"des")

/**
 * @brief The `DESKeyValue` element name.
 * @details Defined in the XMLSec library proprietary extension (xmlSecNs namespace); not
 * defined by a W3C or IETF specification.
 */
#define xmlSecNodeDESKeyValue ((const xmlChar *)"DESKeyValue")

/**
 * @brief Identifier URI `http://www.aleksey.com/xmlsec/2002#DESKeyValue`.
 * @details Defined in the XMLSec library proprietary extension (xmlSecNs namespace); not
 * defined by a W3C or IETF specification.
 */
#define xmlSecHrefDESKeyValue ((const xmlChar *)"http://www.aleksey.com/xmlsec/2002#DESKeyValue")

/**
 * @brief Internal short name `tripledes-cbc` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing (XMLEnc Core), section 5.2.1
 * (Triple DES); reused in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core
 * 1.1), section 5.2.2 (Triple DES).
 */
#define xmlSecNameDes3Cbc ((const xmlChar *)"tripledes-cbc")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmlenc#tripledes-cbc`.
 * @details Defined in XML Encryption Syntax and Processing (XMLEnc Core), section 5.2.1
 * (Triple DES); reused in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core
 * 1.1), section 5.2.2 (Triple DES).
 */
#define xmlSecHrefDes3Cbc ((const xmlChar *)"http://www.w3.org/2001/04/xmlenc#tripledes-cbc")

/**
 * @brief Internal short name `kw-tripledes` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing (XMLEnc Core), section 5.6.2
 * (CMS Triple DES Key Wrap); reused in XML Encryption Syntax and Processing Version 1.1
 * (XMLEnc Core 1.1), section 5.7.1 (CMS Triple DES Key Wrap).
 */
#define xmlSecNameKWDes3 ((const xmlChar *)"kw-tripledes")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmlenc#kw-tripledes`.
 * @details Defined in XML Encryption Syntax and Processing (XMLEnc Core), section 5.6.2
 * (CMS Triple DES Key Wrap); reused in XML Encryption Syntax and Processing Version 1.1
 * (XMLEnc Core 1.1), section 5.7.1 (CMS Triple DES Key Wrap).
 */
#define xmlSecHrefKWDes3 ((const xmlChar *)"http://www.w3.org/2001/04/xmlenc#kw-tripledes")


/******************************************************************************
 *
 * DH key strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `dh` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.6.1 (Diffie-Hellman Key Values).
 */
#define xmlSecNameDHKeyValue ((const xmlChar *)"dh")

/**
 * @brief The `DHKeyValue` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.6.1 (Diffie-Hellman Key Values).
 */
#define xmlSecNodeDHKeyValue ((const xmlChar *)"DHKeyValue")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmlenc#DHKeyValue`.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.6.1 (Diffie-Hellman Key Values).
 */
#define xmlSecHrefDHKeyValue ((const xmlChar *)"http://www.w3.org/2001/04/xmlenc#DHKeyValue")

/**
 * @brief The `P` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.6.1 (Diffie-Hellman Key Values).
 */
#define xmlSecNodeDHP ((const xmlChar *)"P")

/**
 * @brief The `Q` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.6.1 (Diffie-Hellman Key Values).
 */
#define xmlSecNodeDHQ ((const xmlChar *)"Q")

/**
 * @brief The `Generator` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.6.1 (Diffie-Hellman Key Values).
 */
#define xmlSecNodeDHGenerator ((const xmlChar *)"Generator")

/**
 * @brief The `Public` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.6.1 (Diffie-Hellman Key Values).
 */
#define xmlSecNodeDHPublic ((const xmlChar *)"Public")

/**
 * @brief The `seed` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.6.1 (Diffie-Hellman Key Values).
 */
#define xmlSecNodeDHSeed ((const xmlChar *)"seed")

/**
 * @brief The `pgenCounter` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.6.1 (Diffie-Hellman Key Values).
 */
#define xmlSecNodeDHPgenCounter ((const xmlChar *)"pgenCounter")


/******************************************************************************
 *
 * DH-ES key agreement strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `dh-es` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.6.2 (Diffie-Hellman Key Agreement).
 */
#define xmlSecNameDhEs ((const xmlChar *)"dh-es")

/**
 * @brief Identifier URI `http://www.w3.org/2009/xmlenc11#dh-es`.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.6.2 (Diffie-Hellman Key Agreement).
 */
#define xmlSecHrefDhEs ((const xmlChar *)"http://www.w3.org/2009/xmlenc11#dh-es")


/******************************************************************************
 *
 * DSA strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `dsa` for the corresponding algorithm or key type.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.2.1 (The DSAKeyValue Element).
 */
#define xmlSecNameDSAKeyValue ((const xmlChar *)"dsa")

/**
 * @brief The `DSAKeyValue` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.2.1 (The DSAKeyValue Element).
 */
#define xmlSecNodeDSAKeyValue ((const xmlChar *)"DSAKeyValue")

/**
 * @brief Identifier URI `http://www.w3.org/2000/09/xmldsig#DSAKeyValue`.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.2.1 (The DSAKeyValue Element).
 */
#define xmlSecHrefDSAKeyValue ((const xmlChar *)"http://www.w3.org/2000/09/xmldsig#DSAKeyValue")

/**
 * @brief The `P` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.2.1 (The DSAKeyValue Element).
 */
#define xmlSecNodeDSAP ((const xmlChar *)"P")

/**
 * @brief The `Q` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.2.1 (The DSAKeyValue Element).
 */
#define xmlSecNodeDSAQ ((const xmlChar *)"Q")

/**
 * @brief The `G` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.2.1 (The DSAKeyValue Element).
 */
#define xmlSecNodeDSAG ((const xmlChar *)"G")

/**
 * @brief The `J` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.2.1 (The DSAKeyValue Element).
 */
#define xmlSecNodeDSAJ ((const xmlChar *)"J")

/**
 * @brief The `X` element name.
 * @details Defined in the XMLSec library proprietary extension (xmlSecNs namespace); not
 * defined by a W3C or IETF specification; DEPRECATED.
 */
#define xmlSecNodeDSAX ((const xmlChar *)"X")

/**
 * @brief The `Y` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.2.1 (The DSAKeyValue Element).
 */
#define xmlSecNodeDSAY ((const xmlChar *)"Y")

/**
 * @brief The `Seed` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.2.1 (The DSAKeyValue Element).
 */
#define xmlSecNodeDSASeed ((const xmlChar *)"Seed")

/**
 * @brief The `PgenCounter` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.2.1 (The DSAKeyValue Element).
 */
#define xmlSecNodeDSAPgenCounter ((const xmlChar *)"PgenCounter")

/**
 * @brief Internal short name `dsa-sha1` for the corresponding algorithm or key type.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 6.4.1 (DSA).
 */
#define xmlSecNameDsaSha1 ((const xmlChar *)"dsa-sha1")

/**
 * @brief Identifier URI `http://www.w3.org/2000/09/xmldsig#dsa-sha1`.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 6.4.1 (DSA).
 */
#define xmlSecHrefDsaSha1 ((const xmlChar *)"http://www.w3.org/2000/09/xmldsig#dsa-sha1")

/**
 * @brief Internal short name `dsa-sha256` for the corresponding algorithm or key type.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 6.4.1 (DSA).
 */
#define xmlSecNameDsaSha256 ((const xmlChar *)"dsa-sha256")

/**
 * @brief Identifier URI `http://www.w3.org/2009/xmldsig11#dsa-sha256`.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 6.4.1 (DSA).
 */
#define xmlSecHrefDsaSha256 ((const xmlChar *)"http://www.w3.org/2009/xmldsig11#dsa-sha256")


/******************************************************************************
 *
 * EC key strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `ec` for the corresponding algorithm or key type.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 4.5.2.3 (ECKeyValue).
 */
#define xmlSecNameECKeyValue ((const xmlChar *)"ec")

/**
 * @brief The `ECKeyValue` element name.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 4.5.2.3 (ECKeyValue).
 */
#define xmlSecNodeECKeyValue ((const xmlChar *)"ECKeyValue")

/**
 * @brief Identifier URI `http://www.w3.org/2009/xmldsig11#ECKeyValue`.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 4.5.2.3 (ECKeyValue).
 */
#define xmlSecHrefECKeyValue ((const xmlChar *)"http://www.w3.org/2009/xmldsig11#ECKeyValue")

/**
 * @brief The `NamedCurve` element name.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 4.5.2.3 (ECKeyValue).
 */
#define xmlSecNodeNamedCurve ((const xmlChar *)"NamedCurve")

/**
 * @brief The `PublicKey` element name.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 4.5.2.3 (ECKeyValue).
 */
#define xmlSecNodePublicKey ((const xmlChar *)"PublicKey")


/******************************************************************************
 *
 * ECDH key agreement strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `ecdh-es` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.6.4 (Elliptic Curve Diffie-Hellman (ECDH) Key Agreement (Ephemeral-Static
 * Mode)).
 */
#define xmlSecNameEcdh ((const xmlChar *)"ecdh-es")

/**
 * @brief Identifier URI `http://www.w3.org/2009/xmlenc11#ECDH-ES`.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.6.4 (Elliptic Curve Diffie-Hellman (ECDH) Key Agreement (Ephemeral-Static
 * Mode)).
 */
#define xmlSecHrefEcdh ((const xmlChar *)"http://www.w3.org/2009/xmlenc11#ECDH-ES")


/******************************************************************************
 *
 * X25519 key agreement strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `x25519` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.7.1 (X25519 and X448 Key Agreement);
 * draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security Uniform Resource
 * Identifiers (URIs), section 3.7.1 (X25519 and X448 Key Agreement).
 */
#define xmlSecNameX25519 ((const xmlChar *)"x25519")

/**
 * @brief Identifier URI `http://www.w3.org/2021/04/xmldsig-more#x25519`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.7.1 (X25519 and X448 Key Agreement);
 * draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security Uniform Resource
 * Identifiers (URIs), section 3.7.1 (X25519 and X448 Key Agreement).
 */
#define xmlSecHrefX25519 ((const xmlChar *)"http://www.w3.org/2021/04/xmldsig-more#x25519")


/******************************************************************************
 *
 * X448 key agreement strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `x448` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.7.1 (X25519 and X448 Key Agreement);
 * draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security Uniform Resource
 * Identifiers (URIs), section 3.7.1 (X25519 and X448 Key Agreement).
 */
#define xmlSecNameX448 ((const xmlChar *)"x448")

/**
 * @brief Identifier URI `http://www.w3.org/2021/04/xmldsig-more#x448`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.7.1 (X25519 and X448 Key Agreement);
 * draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security Uniform Resource
 * Identifiers (URIs), section 3.7.1 (X25519 and X448 Key Agreement).
 */
#define xmlSecHrefX448 ((const xmlChar *)"http://www.w3.org/2021/04/xmldsig-more#x448")


/******************************************************************************
 *
 * XDH key strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `xdh` for the corresponding algorithm or key type.
 * @details Defined in XMLSec library experimental extension
 * (http://www.aleksey.com/xmlsec/2025/12/xmldsig-more# namespace); not yet defined by a W3C
 * or IETF specification.
 */
#define xmlSecNameXDHKeyValue ((const xmlChar *)"xdh")

/**
 * @brief Identifier URI `http://www.aleksey.com/xmlsec/2025/12/xmldsig-more#xdh`.
 * @details Defined in XMLSec library experimental extension
 * (http://www.aleksey.com/xmlsec/2025/12/xmldsig-more# namespace); not yet defined by a W3C
 * or IETF specification.
 */
#define xmlSecHrefXDHKeyValue ((const xmlChar *)"http://www.aleksey.com/xmlsec/2025/12/xmldsig-more#xdh")


/******************************************************************************
 *
 * ECDSA signature strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `ecdsa-ripemd160` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.6 (ECDSA-SHA*, ECDSA-RIPEMD160, ECDSA-Whirlpool).
 */
#define xmlSecNameEcdsaRipemd160 ((const xmlChar *)"ecdsa-ripemd160")

/**
 * @brief Identifier URI `http://www.w3.org/2007/05/xmldsig-more#ecdsa-ripemd160`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.6 (ECDSA-SHA*, ECDSA-RIPEMD160, ECDSA-Whirlpool).
 */
#define xmlSecHrefEcdsaRipemd160 ((const xmlChar *)"http://www.w3.org/2007/05/xmldsig-more#ecdsa-ripemd160")

/**
 * @brief Internal short name `ecdsa-sha1` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.6 (ECDSA-SHA*, ECDSA-RIPEMD160, ECDSA-Whirlpool).
 */
#define xmlSecNameEcdsaSha1 ((const xmlChar *)"ecdsa-sha1")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.6 (ECDSA-SHA*, ECDSA-RIPEMD160, ECDSA-Whirlpool).
 */
#define xmlSecHrefEcdsaSha1 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1")

/**
 * @brief Internal short name `ecdsa-sha224` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.6 (ECDSA-SHA*, ECDSA-RIPEMD160, ECDSA-Whirlpool).
 */
#define xmlSecNameEcdsaSha224 ((const xmlChar *)"ecdsa-sha224")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha224`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.6 (ECDSA-SHA*, ECDSA-RIPEMD160, ECDSA-Whirlpool).
 */
#define xmlSecHrefEcdsaSha224 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha224")

/**
 * @brief Internal short name `ecdsa-sha256` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.6 (ECDSA-SHA*, ECDSA-RIPEMD160, ECDSA-Whirlpool).
 */
#define xmlSecNameEcdsaSha256 ((const xmlChar *)"ecdsa-sha256")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.6 (ECDSA-SHA*, ECDSA-RIPEMD160, ECDSA-Whirlpool).
 */
#define xmlSecHrefEcdsaSha256 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256")

/**
 * @brief Internal short name `ecdsa-sha384` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.6 (ECDSA-SHA*, ECDSA-RIPEMD160, ECDSA-Whirlpool).
 */
#define xmlSecNameEcdsaSha384 ((const xmlChar *)"ecdsa-sha384")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.6 (ECDSA-SHA*, ECDSA-RIPEMD160, ECDSA-Whirlpool).
 */
#define xmlSecHrefEcdsaSha384 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384")

/**
 * @brief Internal short name `ecdsa-sha512` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.6 (ECDSA-SHA*, ECDSA-RIPEMD160, ECDSA-Whirlpool).
 */
#define xmlSecNameEcdsaSha512 ((const xmlChar *)"ecdsa-sha512")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.6 (ECDSA-SHA*, ECDSA-RIPEMD160, ECDSA-Whirlpool).
 */
#define xmlSecHrefEcdsaSha512 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512")

/**
 * @brief Internal short name `ecdsa-sha3-224` for the corresponding algorithm or key type.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.6 (ECDSA-SHA*, ECDSA-RIPEMD160,
 * ECDSA-Whirlpool).
 */
#define xmlSecNameEcdsaSha3_224 ((const xmlChar *)"ecdsa-sha3-224")

/**
 * @brief Identifier URI `http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-224`.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.6 (ECDSA-SHA*, ECDSA-RIPEMD160,
 * ECDSA-Whirlpool).
 */
#define xmlSecHrefEcdsaSha3_224 ((const xmlChar *)"http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-224")

/**
 * @brief Internal short name `ecdsa-sha3-256` for the corresponding algorithm or key type.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.6 (ECDSA-SHA*, ECDSA-RIPEMD160,
 * ECDSA-Whirlpool).
 */
#define xmlSecNameEcdsaSha3_256 ((const xmlChar *)"ecdsa-sha3-256")

/**
 * @brief Identifier URI `http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-256`.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.6 (ECDSA-SHA*, ECDSA-RIPEMD160,
 * ECDSA-Whirlpool).
 */
#define xmlSecHrefEcdsaSha3_256 ((const xmlChar *)"http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-256")

/**
 * @brief Internal short name `ecdsa-sha3-384` for the corresponding algorithm or key type.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.6 (ECDSA-SHA*, ECDSA-RIPEMD160,
 * ECDSA-Whirlpool).
 */
#define xmlSecNameEcdsaSha3_384 ((const xmlChar *)"ecdsa-sha3-384")

/**
 * @brief Identifier URI `http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-384`.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.6 (ECDSA-SHA*, ECDSA-RIPEMD160,
 * ECDSA-Whirlpool).
 */
#define xmlSecHrefEcdsaSha3_384 ((const xmlChar *)"http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-384")

/**
 * @brief Internal short name `ecdsa-sha3-512` for the corresponding algorithm or key type.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.6 (ECDSA-SHA*, ECDSA-RIPEMD160,
 * ECDSA-Whirlpool).
 */
#define xmlSecNameEcdsaSha3_512 ((const xmlChar *)"ecdsa-sha3-512")

/**
 * @brief Identifier URI `http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-512`.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.6 (ECDSA-SHA*, ECDSA-RIPEMD160,
 * ECDSA-Whirlpool).
 */
#define xmlSecHrefEcdsaSha3_512 ((const xmlChar *)"http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-512")


/******************************************************************************
 *
 * GOST2001 strings
 *
 *****************************************************************************/

/**
 * Note: the GOST KeyValue hrefs below are not the xmlSecDSigNs namespace,
 * as is also the case for several other KeyValue constants in this file
 * (e.g. DHKeyValue and ECKeyValue). The GOST key data klasses pass NULL for
 * both dataNodeName and dataNodeNs, have no XML write method and lack the
 * KeyInfoNode write usage flag, so xmlsec never writes these elements out:
 * the GOST keys are matched by href (RetrievalMethod Type and URI attributes,
 * key file loading) and the test vectors under tests/aleksey-xmldsig-01/
 * use KeyName plus X509Data instead. The xmlSecNode* constants below are
 * referenced by no klass but are kept because they are part of the public
 * API. These identifiers are xmlsec's de facto dialect (they match the hrefs
 * registered in the backend klass tables) and differ from the wire form of
 * draft-chudov-cryptopro-cpxmldsig-09, which defines a cpxmlsec:GOSTKeyValue
 * element in the urn:ietf:params:xml:ns:cpxmlsec namespace instead.
 * Do not change the values without updating the klasses that register the
 * hrefs and any documents referencing them in lockstep.
 */
/**
 * @brief Internal short name `gost2001` for the corresponding algorithm or key type.
 * @details Defined in draft-chudov-cryptopro-cpxmldsig-09, GOST Support for XML Signature
 * and XML Encryption, section 6.7 (GOST R 34.10-2001 Public Key in KeyValue).
 */
#define xmlSecNameGOST2001KeyValue ((const xmlChar *)"gost2001")

/**
 * @brief The `gostr34102001-gostr3411` element name.
 * @details Defined in draft-chudov-cryptopro-cpxmldsig-09, GOST Support for XML Signature
 * and XML Encryption, section 6.7 (GOST R 34.10-2001 Public Key in KeyValue).
 */
#define xmlSecNodeGOST2001KeyValue ((const xmlChar *)"gostr34102001-gostr3411")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#gostr34102001-gostr3411`.
 * @details Defined in draft-chudov-cryptopro-cpxmldsig-09, GOST Support for XML Signature
 * and XML Encryption, section 6.7 (GOST R 34.10-2001 Public Key in KeyValue).
 */
#define xmlSecHrefGOST2001KeyValue ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#gostr34102001-gostr3411")

/**
 * @brief Internal short name `gostr34102001-gostr3411` for the corresponding algorithm or
 * key type.
 * @details Defined in draft-chudov-cryptopro-cpxmldsig-09, GOST Support for XML Signature
 * and XML Encryption, section 6.5 (GOST R 34.10-2001 Algorithm in SignatureMethod).
 */
#define xmlSecNameGost2001GostR3411_94 ((const xmlChar *)"gostr34102001-gostr3411")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#gostr34102001-gostr3411`.
 * @details Defined in draft-chudov-cryptopro-cpxmldsig-09, GOST Support for XML Signature
 * and XML Encryption, section 6.5 (GOST R 34.10-2001 Algorithm in SignatureMethod).
 */
#define xmlSecHrefGost2001GostR3411_94 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#gostr34102001-gostr3411")


/******************************************************************************
 *
 * GOST R 34.10-2012 strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `gostr34102012-256` for the corresponding algorithm or key
 * type.
 * @details Defined in draft-chudov-cryptopro-cpxmldsig-09, GOST Support for XML Signature
 * and XML Encryption, section 6.6 (GOST R 34.10-2012 Algorithm in SignatureMethod).
 */
#define xmlSecNameGostR3410_2012_256KeyValue ((const xmlChar *)"gostr34102012-256")

/**
 * @brief The `gostr34102012-256` element name.
 * @details Defined in draft-chudov-cryptopro-cpxmldsig-09, GOST Support for XML Signature
 * and XML Encryption, section 6.6 (GOST R 34.10-2012 Algorithm in SignatureMethod).
 */
#define xmlSecNodeGostR3410_2012_256KeyValue ((const xmlChar *)"gostr34102012-256")

/**
 * @brief Identifier URI `urn:ietf:params:xml:ns:cpxmlsec:algorithms:gostr34102012-256`.
 * @details Defined in draft-chudov-cryptopro-cpxmldsig-09, GOST Support for XML Signature
 * and XML Encryption, section 6.6 (GOST R 34.10-2012 Algorithm in SignatureMethod).
 */
#define xmlSecHrefGostR3410_2012_256KeyValue ((const xmlChar *)"urn:ietf:params:xml:ns:cpxmlsec:algorithms:gostr34102012-256")

/**
 * @brief Internal short name `gostr34102012-512` for the corresponding algorithm or key
 * type.
 * @details Defined in draft-chudov-cryptopro-cpxmldsig-09, GOST Support for XML Signature
 * and XML Encryption, section 6.6 (GOST R 34.10-2012 Algorithm in SignatureMethod).
 */
#define xmlSecNameGostR3410_2012_512KeyValue ((const xmlChar *)"gostr34102012-512")

/**
 * @brief The `gostr34102012-512` element name.
 * @details Defined in draft-chudov-cryptopro-cpxmldsig-09, GOST Support for XML Signature
 * and XML Encryption, section 6.6 (GOST R 34.10-2012 Algorithm in SignatureMethod).
 */
#define xmlSecNodeGostR3410_2012_512KeyValue ((const xmlChar *)"gostr34102012-512")

/**
 * @brief Identifier URI `urn:ietf:params:xml:ns:cpxmlsec:algorithms:gostr34102012-512`.
 * @details Defined in draft-chudov-cryptopro-cpxmldsig-09, GOST Support for XML Signature
 * and XML Encryption, section 6.6 (GOST R 34.10-2012 Algorithm in SignatureMethod).
 */
#define xmlSecHrefGostR3410_2012_512KeyValue ((const xmlChar *)"urn:ietf:params:xml:ns:cpxmlsec:algorithms:gostr34102012-512")

/**
 * @brief Internal short name `gostr34102012-gostr34112012-256` for the corresponding
 * algorithm or key type.
 * @details Defined in draft-chudov-cryptopro-cpxmldsig-09, GOST Support for XML Signature
 * and XML Encryption, section 6.6 (GOST R 34.10-2012 Algorithm in SignatureMethod).
 */
#define xmlSecNameGostR3410_2012GostR3411_2012_256 ((const xmlChar *)"gostr34102012-gostr34112012-256")

/**
 * @brief Identifier URI
 * `urn:ietf:params:xml:ns:cpxmlsec:algorithms:gostr34102012-gostr34112012-256`.
 * @details Defined in draft-chudov-cryptopro-cpxmldsig-09, GOST Support for XML Signature
 * and XML Encryption, section 6.6 (GOST R 34.10-2012 Algorithm in SignatureMethod).
 */
#define xmlSecHrefGostR3410_2012GostR3411_2012_256 ((const xmlChar *)"urn:ietf:params:xml:ns:cpxmlsec:algorithms:gostr34102012-gostr34112012-256")

/**
 * @brief Internal short name `gostr34102012-gostr34112012-512` for the corresponding
 * algorithm or key type.
 * @details Defined in draft-chudov-cryptopro-cpxmldsig-09, GOST Support for XML Signature
 * and XML Encryption, section 6.6 (GOST R 34.10-2012 Algorithm in SignatureMethod).
 */
#define xmlSecNameGostR3410_2012GostR3411_2012_512 ((const xmlChar *)"gostr34102012-gostr34112012-512")

/**
 * @brief Identifier URI
 * `urn:ietf:params:xml:ns:cpxmlsec:algorithms:gostr34102012-gostr34112012-512`.
 * @details Defined in draft-chudov-cryptopro-cpxmldsig-09, GOST Support for XML Signature
 * and XML Encryption, section 6.6 (GOST R 34.10-2012 Algorithm in SignatureMethod).
 */
#define xmlSecHrefGostR3410_2012GostR3411_2012_512 ((const xmlChar *)"urn:ietf:params:xml:ns:cpxmlsec:algorithms:gostr34102012-gostr34112012-512")


/******************************************************************************
 *
 * ML-DSA key strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `ml-dsa` for the corresponding algorithm or key type.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.15 (ML-DSA).
 */
#define xmlSecNameMLDSAKeyValue ((const xmlChar *)"ml-dsa")


/******************************************************************************
 *
 * ML-DSA signature transform strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `ml-dsa-44` for the corresponding algorithm or key type.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.15 (ML-DSA).
 */
#define xmlSecNameMLDSA44 ((const xmlChar *)"ml-dsa-44")

/**
 * @brief Identifier URI `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44`.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.15 (ML-DSA).
 */
#define xmlSecHrefMLDSA44 ((const xmlChar *)"http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44")

/**
 * @brief Internal short name `ml-dsa-65` for the corresponding algorithm or key type.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.15 (ML-DSA).
 */
#define xmlSecNameMLDSA65 ((const xmlChar *)"ml-dsa-65")

/**
 * @brief Identifier URI `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65`.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.15 (ML-DSA).
 */
#define xmlSecHrefMLDSA65 ((const xmlChar *)"http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65")

/**
 * @brief Internal short name `ml-dsa-87` for the corresponding algorithm or key type.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.15 (ML-DSA).
 */
#define xmlSecNameMLDSA87 ((const xmlChar *)"ml-dsa-87")

/**
 * @brief Identifier URI `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87`.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.15 (ML-DSA).
 */
#define xmlSecHrefMLDSA87 ((const xmlChar *)"http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87")


/******************************************************************************
 *
 * ML-KEM key strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `ml-kem` for the corresponding algorithm or key type.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.6.9 (ML-KEM).
 */
#define xmlSecNameMLKEMKeyValue ((const xmlChar *)"ml-kem")


/******************************************************************************
 *
 * ML-KEM key transport transform strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `ml-kem-512` for the corresponding algorithm or key type.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.6.9 (ML-KEM).
 */
#define xmlSecNameMLKEM512 ((const xmlChar *)"ml-kem-512")

/**
 * @brief Identifier URI `http://www.w3.org/2026/08/xmldsig-more#ml-kem-512`.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.6.9 (ML-KEM).
 */
#define xmlSecHrefMLKEM512 ((const xmlChar *)"http://www.w3.org/2026/08/xmldsig-more#ml-kem-512")

/**
 * @brief Internal short name `ml-kem-768` for the corresponding algorithm or key type.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.6.9 (ML-KEM).
 */
#define xmlSecNameMLKEM768 ((const xmlChar *)"ml-kem-768")

/**
 * @brief Identifier URI `http://www.w3.org/2026/08/xmldsig-more#ml-kem-768`.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.6.9 (ML-KEM).
 */
#define xmlSecHrefMLKEM768 ((const xmlChar *)"http://www.w3.org/2026/08/xmldsig-more#ml-kem-768")

/**
 * @brief Internal short name `ml-kem-1024` for the corresponding algorithm or key type.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.6.9 (ML-KEM).
 */
#define xmlSecNameMLKEM1024 ((const xmlChar *)"ml-kem-1024")

/**
 * @brief Identifier URI `http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024`.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.6.9 (ML-KEM).
 */
#define xmlSecHrefMLKEM1024 ((const xmlChar *)"http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024")


/******************************************************************************
 *
 * SLH-DSA key strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `slh-dsa` for the corresponding algorithm or key type.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.16 (SLH-DSA).
 */
#define xmlSecNameSLHDSAKeyValue ((const xmlChar *)"slh-dsa")


/******************************************************************************
 *
 * SLH-DSA signature transform strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `slh-dsa-sha2-128f` for the corresponding algorithm or key
 * type.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.16 (SLH-DSA).
 */
#define xmlSecNameSLHDSA_SHA2_128f ((const xmlChar *)"slh-dsa-sha2-128f")

/**
 * @brief Identifier URI `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128f`.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.16 (SLH-DSA).
 */
#define xmlSecHrefSLHDSA_SHA2_128f ((const xmlChar *)"http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128f")

/**
 * @brief Internal short name `slh-dsa-sha2-128s` for the corresponding algorithm or key
 * type.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.16 (SLH-DSA).
 */
#define xmlSecNameSLHDSA_SHA2_128s ((const xmlChar *)"slh-dsa-sha2-128s")

/**
 * @brief Identifier URI `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s`.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.16 (SLH-DSA).
 */
#define xmlSecHrefSLHDSA_SHA2_128s ((const xmlChar *)"http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s")

/**
 * @brief Internal short name `slh-dsa-sha2-192f` for the corresponding algorithm or key
 * type.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.16 (SLH-DSA).
 */
#define xmlSecNameSLHDSA_SHA2_192f ((const xmlChar *)"slh-dsa-sha2-192f")

/**
 * @brief Identifier URI `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-192f`.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.16 (SLH-DSA).
 */
#define xmlSecHrefSLHDSA_SHA2_192f ((const xmlChar *)"http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-192f")

/**
 * @brief Internal short name `slh-dsa-sha2-192s` for the corresponding algorithm or key
 * type.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.16 (SLH-DSA).
 */
#define xmlSecNameSLHDSA_SHA2_192s ((const xmlChar *)"slh-dsa-sha2-192s")

/**
 * @brief Identifier URI `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-192s`.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.16 (SLH-DSA).
 */
#define xmlSecHrefSLHDSA_SHA2_192s ((const xmlChar *)"http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-192s")

/**
 * @brief Internal short name `slh-dsa-sha2-256f` for the corresponding algorithm or key
 * type.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.16 (SLH-DSA).
 */
#define xmlSecNameSLHDSA_SHA2_256f ((const xmlChar *)"slh-dsa-sha2-256f")

/**
 * @brief Identifier URI `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-256f`.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.16 (SLH-DSA).
 */
#define xmlSecHrefSLHDSA_SHA2_256f ((const xmlChar *)"http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-256f")

/**
 * @brief Internal short name `slh-dsa-sha2-256s` for the corresponding algorithm or key
 * type.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.16 (SLH-DSA).
 */
#define xmlSecNameSLHDSA_SHA2_256s ((const xmlChar *)"slh-dsa-sha2-256s")

/**
 * @brief Identifier URI `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-256s`.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.3.16 (SLH-DSA).
 */
#define xmlSecHrefSLHDSA_SHA2_256s ((const xmlChar *)"http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-256s")


/******************************************************************************
 *
 * EdDSA key strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `eddsa` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.12 (Edwards-Curve).
 */
#define xmlSecNameEdDSAKeyValue ((const xmlChar *)"eddsa")


/******************************************************************************
 *
 * EdDSA signature transform strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `eddsa-ed25519` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.12 (Edwards-Curve).
 */
#define xmlSecNameEdDSAEd25519 ((const xmlChar *)"eddsa-ed25519")

/**
 * @brief Identifier URI `http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.12 (Edwards-Curve).
 */
#define xmlSecHrefEdDSAEd25519 ((const xmlChar *)"http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519")

/**
 * @brief Internal short name `eddsa-ed25519ctx` for the corresponding algorithm or key
 * type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.12 (Edwards-Curve).
 */
#define xmlSecNameEdDSAEd25519ctx ((const xmlChar *)"eddsa-ed25519ctx")

/**
 * @brief Identifier URI `http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519ctx`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.12 (Edwards-Curve).
 */
#define xmlSecHrefEdDSAEd25519ctx ((const xmlChar *)"http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519ctx")

/**
 * @brief Internal short name `eddsa-ed25519ph` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.12 (Edwards-Curve).
 */
#define xmlSecNameEdDSAEd25519ph ((const xmlChar *)"eddsa-ed25519ph")

/**
 * @brief Identifier URI `http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519ph`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.12 (Edwards-Curve).
 */
#define xmlSecHrefEdDSAEd25519ph ((const xmlChar *)"http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519ph")

/**
 * @brief Internal short name `eddsa-ed448` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.12 (Edwards-Curve).
 */
#define xmlSecNameEdDSAEd448 ((const xmlChar *)"eddsa-ed448")

/**
 * @brief Identifier URI `http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.12 (Edwards-Curve).
 */
#define xmlSecHrefEdDSAEd448 ((const xmlChar *)"http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448")

/**
 * @brief Internal short name `eddsa-ed448ph` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.12 (Edwards-Curve).
 */
#define xmlSecNameEdDSAEd448ph ((const xmlChar *)"eddsa-ed448ph")

/**
 * @brief Identifier URI `http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448ph`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.12 (Edwards-Curve).
 */
#define xmlSecHrefEdDSAEd448ph ((const xmlChar *)"http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448ph")


/******************************************************************************
 *
 * EncryptedKey
 *
 *****************************************************************************/

/**
 * @brief Internal short name `enc-key` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.5.1 (The EncryptedKey Element).
 */
#define xmlSecNameEncryptedKey ((const xmlChar *)"enc-key")

/**
 * @brief The `EncryptedKey` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.5.1 (The EncryptedKey Element).
 */
#define xmlSecNodeEncryptedKey ((const xmlChar *)"EncryptedKey")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmlenc#EncryptedKey`.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.5.1 (The EncryptedKey Element).
 */
#define xmlSecHrefEncryptedKey ((const xmlChar *)"http://www.w3.org/2001/04/xmlenc#EncryptedKey")


/******************************************************************************
 *
 * DerivedKey
 *
 *****************************************************************************/

/**
 * @brief Internal short name `derived-key` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.5.2 (The DerivedKey Element).
 */
#define xmlSecNameDerivedKey ((const xmlChar *)"derived-key")

/**
 * @brief The `DerivedKey` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.5.2 (The DerivedKey Element).
 */
#define xmlSecNodeDerivedKey ((const xmlChar *)"DerivedKey")

/**
 * @brief Identifier URI `http://www.w3.org/2009/xmlenc11#DerivedKey`.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.5.2 (The DerivedKey Element).
 */
#define xmlSecHrefDerivedKey ((const xmlChar *)"http://www.w3.org/2009/xmlenc11#DerivedKey")

/**
 * @brief The `KeyDerivationMethod` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.5.2 (The DerivedKey Element).
 */
#define xmlSecNodeKeyDerivationMethod ((const xmlChar *)"KeyDerivationMethod")

/**
 * @brief The `DerivedKeyName` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.5.2 (The DerivedKey Element).
 */
#define xmlSecNodeDerivedKeyName ((const xmlChar *)"DerivedKeyName")

/**
 * @brief The `MasterKeyName` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 3.5.2 (The DerivedKey Element).
 */
#define xmlSecNodeMasterKeyName ((const xmlChar *)"MasterKeyName")


/******************************************************************************
 *
 * AgreementMethod
 *
 *****************************************************************************/

/**
 * @brief Internal short name `agreement-method` for the corresponding algorithm or key
 * type.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.6 (Key Agreement).
 */
#define xmlSecNameAgreementMethod ((const xmlChar *)"agreement-method")

/**
 * @brief The `AgreementMethod` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.6 (Key Agreement).
 */
#define xmlSecNodeAgreementMethod ((const xmlChar *)"AgreementMethod")

/**
 * @brief The `OriginatorKeyInfo` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.6.2 (Diffie-Hellman Key Agreement).
 */
#define xmlSecNodeOriginatorKeyInfo ((const xmlChar *)"OriginatorKeyInfo")

/**
 * @brief The `RecipientKeyInfo` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.6.2 (Diffie-Hellman Key Agreement).
 */
#define xmlSecNodeRecipientKeyInfo ((const xmlChar *)"RecipientKeyInfo")

/**
 * @brief The `KA-Nonce` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.6.2 (Diffie-Hellman Key Agreement).
 */
#define xmlSecNodeKANonce ((const xmlChar *)"KA-Nonce")


/******************************************************************************
 *
 * Enveloped transform strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `enveloped-signature` for the corresponding algorithm or key
 * type.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 6.6.4 (Enveloped Signature Transform).
 */
#define xmlSecNameEnveloped ((const xmlChar *)"enveloped-signature")

/**
 * @brief Identifier URI `http://www.w3.org/2000/09/xmldsig#enveloped-signature`.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 6.6.4 (Enveloped Signature Transform).
 */
#define xmlSecHrefEnveloped ((const xmlChar *)"http://www.w3.org/2000/09/xmldsig#enveloped-signature")


/******************************************************************************
 *
 * HMAC strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `hmac` for the corresponding algorithm or key type.
 * @details Defined in the XMLSec library proprietary extension (xmlSecNs namespace); not
 * defined by a W3C or IETF specification.
 */
#define xmlSecNameHMACKeyValue ((const xmlChar *)"hmac")

/**
 * @brief The `HMACKeyValue` element name.
 * @details Defined in the XMLSec library proprietary extension (xmlSecNs namespace); not
 * defined by a W3C or IETF specification.
 */
#define xmlSecNodeHMACKeyValue ((const xmlChar *)"HMACKeyValue")

/**
 * @brief Identifier URI `http://www.aleksey.com/xmlsec/2002#HMACKeyValue`.
 * @details Defined in the XMLSec library proprietary extension (xmlSecNs namespace); not
 * defined by a W3C or IETF specification.
 */
#define xmlSecHrefHMACKeyValue ((const xmlChar *)"http://www.aleksey.com/xmlsec/2002#HMACKeyValue")

/**
 * @brief The `HMACOutputLength` element name.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 6.3.1 (HMAC).
 */
#define xmlSecNodeHMACOutputLength ((const xmlChar *)"HMACOutputLength")

/**
 * @brief Internal short name `hmac-md5` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.2.1 (HMAC-MD5).
 */
#define xmlSecNameHmacMd5 ((const xmlChar *)"hmac-md5")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#hmac-md5`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.2.1 (HMAC-MD5).
 */
#define xmlSecHrefHmacMd5 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#hmac-md5")

/**
 * @brief Internal short name `hmac-ripemd160` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.2.3 (HMAC-RIPEMD160).
 */
#define xmlSecNameHmacRipemd160 ((const xmlChar *)"hmac-ripemd160")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#hmac-ripemd160`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.2.3 (HMAC-RIPEMD160).
 */
#define xmlSecHrefHmacRipemd160 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#hmac-ripemd160")

/**
 * @brief Internal short name `hmac-sha1` for the corresponding algorithm or key type.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 6.3.1 (HMAC).
 */
#define xmlSecNameHmacSha1 ((const xmlChar *)"hmac-sha1")

/**
 * @brief Identifier URI `http://www.w3.org/2000/09/xmldsig#hmac-sha1`.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 6.3.1 (HMAC).
 */
#define xmlSecHrefHmacSha1 ((const xmlChar *)"http://www.w3.org/2000/09/xmldsig#hmac-sha1")

/**
 * @brief Internal short name `hmac-sha224` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.2.2 (HMAC SHA Variations).
 */
#define xmlSecNameHmacSha224 ((const xmlChar *)"hmac-sha224")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#hmac-sha224`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.2.2 (HMAC SHA Variations).
 */
#define xmlSecHrefHmacSha224 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#hmac-sha224")

/**
 * @brief Internal short name `hmac-sha256` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.2.2 (HMAC SHA Variations).
 */
#define xmlSecNameHmacSha256 ((const xmlChar *)"hmac-sha256")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#hmac-sha256`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.2.2 (HMAC SHA Variations).
 */
#define xmlSecHrefHmacSha256 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256")

/**
 * @brief Internal short name `hmac-sha384` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.2.2 (HMAC SHA Variations).
 */
#define xmlSecNameHmacSha384 ((const xmlChar *)"hmac-sha384")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#hmac-sha384`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.2.2 (HMAC SHA Variations).
 */
#define xmlSecHrefHmacSha384 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#hmac-sha384")

/**
 * @brief Internal short name `hmac-sha512` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.2.2 (HMAC SHA Variations).
 */
#define xmlSecNameHmacSha512 ((const xmlChar *)"hmac-sha512")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#hmac-sha512`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.2.2 (HMAC SHA Variations).
 */
#define xmlSecHrefHmacSha512 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#hmac-sha512")


/******************************************************************************
 *
 * KeyInfoReference
 *
 *****************************************************************************/

/**
 * @brief Internal short name `key-info-reference` for the corresponding algorithm or key
 * type.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 4.5.10 (The KeyInfoReference Element).
 */
#define xmlSecNameKeyInfoReference ((const xmlChar *)"key-info-reference")

/**
 * @brief The `KeyInfoReference` element name.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 4.5.10 (The KeyInfoReference Element).
 */
#define xmlSecNodeKeyInfoReference ((const xmlChar *)"KeyInfoReference")


/******************************************************************************
 *
 * KeyName strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `key-name` for the corresponding algorithm or key type.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.1 (The KeyName Element).
 */
#define xmlSecNameKeyName ((const xmlChar *)"key-name")

/**
 * @brief The `KeyName` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.1 (The KeyName Element).
 */
#define xmlSecNodeKeyName ((const xmlChar *)"KeyName")


/******************************************************************************
 *
 * KeyValue strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `key-value` for the corresponding algorithm or key type.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.2 (The KeyValue Element).
 */
#define xmlSecNameKeyValue ((const xmlChar *)"key-value")

/**
 * @brief The `KeyValue` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.2 (The KeyValue Element).
 */
#define xmlSecNodeKeyValue ((const xmlChar *)"KeyValue")


/******************************************************************************
 *
 * Memory Buffer strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `membuf-transform` for the corresponding algorithm or key
 * type.
 * @details Defined in XMLSec library proprietary transform (membuf-transform); not defined
 * by a W3C or IETF specification.
 */
#define xmlSecNameMemBuf ((const xmlChar *)"membuf-transform")


/******************************************************************************
 *
 * MD5 strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `md5` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.1.1 (MD5).
 */
#define xmlSecNameMd5 ((const xmlChar *)"md5")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#md5`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.1.1 (MD5).
 */
#define xmlSecHrefMd5 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#md5")


/******************************************************************************
 *
 * PBKDF2 strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `pbkdf2` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.4.2 (PBKDF2).
 */
#define xmlSecNamePbkdf2 ((const xmlChar *)"pbkdf2")

/**
 * @brief Identifier URI `http://www.w3.org/2009/xmlenc11#pbkdf2`.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.4.2 (PBKDF2).
 */
#define xmlSecHrefPbkdf2 ((const xmlChar *)"http://www.w3.org/2009/xmlenc11#pbkdf2")

/**
 * @brief The `PBKDF2-params` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.4.2 (PBKDF2).
 */
#define xmlSecNodePbkdf2Params ((const xmlChar *)"PBKDF2-params")

/**
 * @brief The `Salt` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.4.2 (PBKDF2).
 */
#define xmlSecNodePbkdf2Salt ((const xmlChar *)"Salt")

/**
 * @brief The `Specified` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.4.2 (PBKDF2).
 */
#define xmlSecNodePbkdf2SaltSpecified ((const xmlChar *)"Specified")

/**
 * @brief The `IterationCount` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.4.2 (PBKDF2).
 */
#define xmlSecNodePbkdf2IterationCount ((const xmlChar *)"IterationCount")

/**
 * @brief The `KeyLength` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.4.2 (PBKDF2).
 */
#define xmlSecNodePbkdf2KeyLength ((const xmlChar *)"KeyLength")

/**
 * @brief The `PRF` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.4.2 (PBKDF2).
 */
#define xmlSecNodePbkdf2PRF ((const xmlChar *)"PRF")


/******************************************************************************
 *
 * HKDF strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `hkdf` for the corresponding algorithm or key type.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.8.1 (HKDF Key Derivation); RFC 9231,
 * Additional XML Security Uniform Resource Identifiers (URIs), section 2.8.1 (HKDF Key
 * Derivation).
 */
#define xmlSecNameHkdf ((const xmlChar *)"hkdf")

/**
 * @brief Identifier URI `http://www.w3.org/2021/04/xmldsig-more#hkdf`.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.8.1 (HKDF Key Derivation); RFC 9231,
 * Additional XML Security Uniform Resource Identifiers (URIs), section 2.8.1 (HKDF Key
 * Derivation).
 */
#define xmlSecHrefHkdf ((const xmlChar *)"http://www.w3.org/2021/04/xmldsig-more#hkdf")

/**
 * @brief The `HKDFParams` element name.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.8.1 (HKDF Key Derivation).
 */
#define xmlSecNodeHkdfParams ((const xmlChar *)"HKDFParams")

/**
 * @brief The `PRF` element name.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.8.1 (HKDF Key Derivation).
 */
#define xmlSecNodeHkdfPRF ((const xmlChar *)"PRF")

/**
 * @brief The `Salt` element name.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.8.1 (HKDF Key Derivation).
 */
#define xmlSecNodeHkdfSalt ((const xmlChar *)"Salt")

/**
 * @brief The `Info` element name.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.8.1 (HKDF Key Derivation).
 */
#define xmlSecNodeHkdfInfo ((const xmlChar *)"Info")

/**
 * @brief The `KeyLength` element name.
 * @details Defined in draft-eastlake-rfc9231bis-xmlsec-uris, Additional XML Security
 * Uniform Resource Identifiers (URIs), section 3.8.1 (HKDF Key Derivation).
 */
#define xmlSecNodeHkdfKeyLength ((const xmlChar *)"KeyLength")


/******************************************************************************
 *
 * RetrievalMethod
 *
 *****************************************************************************/

/**
 * @brief Internal short name `retrieval-method` for the corresponding algorithm or key
 * type.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.3 (The RetrievalMethod Element).
 */
#define xmlSecNameRetrievalMethod ((const xmlChar *)"retrieval-method")

/**
 * @brief The `RetrievalMethod` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.3 (The RetrievalMethod Element).
 */
#define xmlSecNodeRetrievalMethod ((const xmlChar *)"RetrievalMethod")


/******************************************************************************
 *
 * RIPEMD160 strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `ripemd160` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.8.5 (RIPEMD-160).
 */
#define xmlSecNameRipemd160 ((const xmlChar *)"ripemd160")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmlenc#ripemd160`.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.8.5 (RIPEMD-160).
 */
#define xmlSecHrefRipemd160 ((const xmlChar *)"http://www.w3.org/2001/04/xmlenc#ripemd160")


/******************************************************************************
 *
 * RSA strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `rsa` for the corresponding algorithm or key type.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.2.2 (The RSAKeyValue Element).
 */
#define xmlSecNameRSAKeyValue ((const xmlChar *)"rsa")

/**
 * @brief The `RSAKeyValue` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.2.2 (The RSAKeyValue Element).
 */
#define xmlSecNodeRSAKeyValue ((const xmlChar *)"RSAKeyValue")

/**
 * @brief Identifier URI `http://www.w3.org/2000/09/xmldsig#RSAKeyValue`.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.2.2 (The RSAKeyValue Element).
 */
#define xmlSecHrefRSAKeyValue ((const xmlChar *)"http://www.w3.org/2000/09/xmldsig#RSAKeyValue")

/**
 * @brief The `Modulus` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.2.2 (The RSAKeyValue Element).
 */
#define xmlSecNodeRSAModulus ((const xmlChar *)"Modulus")

/**
 * @brief The `Exponent` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.2.2 (The RSAKeyValue Element).
 */
#define xmlSecNodeRSAExponent ((const xmlChar *)"Exponent")

/**
 * @brief The `PrivateExponent` element name.
 * @details Defined in the XMLSec library proprietary extension (xmlSecNs namespace); not
 * defined by a W3C or IETF specification; DEPRECATED.
 */
#define xmlSecNodeRSAPrivateExponent ((const xmlChar *)"PrivateExponent")

/**
 * @brief Internal short name `rsa-md5` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.1 (RSA-MD5).
 */
#define xmlSecNameRsaMd5 ((const xmlChar *)"rsa-md5")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#rsa-md5`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.1 (RSA-MD5).
 */
#define xmlSecHrefRsaMd5 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#rsa-md5")

/**
 * @brief Internal short name `rsa-ripemd160` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.5 (RSA-RIPEMD160).
 */
#define xmlSecNameRsaRipemd160 ((const xmlChar *)"rsa-ripemd160")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#rsa-ripemd160`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.5 (RSA-RIPEMD160).
 * @note The `#` fragment delimiter follows RFC 9231, not RFC 4051, which mistakenly used a
 * slash.
 */
#define xmlSecHrefRsaRipemd160 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#rsa-ripemd160")

/**
 * @brief Internal short name `rsa-sha1` for the corresponding algorithm or key type.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 6.4.2 (PKCS1 (RSA-SHA1)).
 */
#define xmlSecNameRsaSha1 ((const xmlChar *)"rsa-sha1")

/**
 * @brief Identifier URI `http://www.w3.org/2000/09/xmldsig#rsa-sha1`.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 6.4.2 (PKCS1 (RSA-SHA1)).
 */
#define xmlSecHrefRsaSha1 ((const xmlChar *)"http://www.w3.org/2000/09/xmldsig#rsa-sha1")

/**
 * @brief Internal short name `rsa-sha224` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.11 (RSA-SHA224).
 */
#define xmlSecNameRsaSha224 ((const xmlChar *)"rsa-sha224")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#rsa-sha224`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.11 (RSA-SHA224).
 */
#define xmlSecHrefRsaSha224 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#rsa-sha224")

/**
 * @brief Internal short name `rsa-sha256` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.2 (RSA-SHA256).
 */
#define xmlSecNameRsaSha256 ((const xmlChar *)"rsa-sha256")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.2 (RSA-SHA256).
 */
#define xmlSecHrefRsaSha256 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")

/**
 * @brief Internal short name `rsa-sha384` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.3 (RSA-SHA384).
 */
#define xmlSecNameRsaSha384 ((const xmlChar *)"rsa-sha384")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#rsa-sha384`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.3 (RSA-SHA384).
 */
#define xmlSecHrefRsaSha384 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#rsa-sha384")

/**
 * @brief Internal short name `rsa-sha512` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.4 (RSA-SHA512).
 */
#define xmlSecNameRsaSha512 ((const xmlChar *)"rsa-sha512")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#rsa-sha512`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.4 (RSA-SHA512).
 */
#define xmlSecHrefRsaSha512 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512")

/**
 * @brief Internal short name `rsa-1_5` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing (XMLEnc Core), section 5.4.1
 * (RSA Version 1.5); reused in XML Encryption Syntax and Processing Version 1.1 (XMLEnc
 * Core 1.1), section 5.5.1 (RSA Version 1.5).
 */
#define xmlSecNameRsaPkcs1 ((const xmlChar *)"rsa-1_5")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmlenc#rsa-1_5`.
 * @details Defined in XML Encryption Syntax and Processing (XMLEnc Core), section 5.4.1
 * (RSA Version 1.5); reused in XML Encryption Syntax and Processing Version 1.1 (XMLEnc
 * Core 1.1), section 5.5.1 (RSA Version 1.5).
 */
#define xmlSecHrefRsaPkcs1 ((const xmlChar *)"http://www.w3.org/2001/04/xmlenc#rsa-1_5")

/**
 * @brief Internal short name `rsa-oaep-mgf1p` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing (XMLEnc Core), section 5.4.2
 * (RSA-OAEP); reused in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.5.2 (RSA-OAEP).
 */
#define xmlSecNameRsaOaep ((const xmlChar *)"rsa-oaep-mgf1p")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p`.
 * @details Defined in XML Encryption Syntax and Processing (XMLEnc Core), section 5.4.2
 * (RSA-OAEP); reused in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.5.2 (RSA-OAEP).
 */
#define xmlSecHrefRsaOaep ((const xmlChar *)"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p")

/**
 * @brief Internal short name `rsa-oaep-enc11` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.5.2 (RSA-OAEP).
 */
#define xmlSecNameRsaOaepEnc11 ((const xmlChar *)"rsa-oaep-enc11")

/**
 * @brief Identifier URI `http://www.w3.org/2009/xmlenc11#rsa-oaep`.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.5.2 (RSA-OAEP).
 */
#define xmlSecHrefRsaOaepEnc11 ((const xmlChar *)"http://www.w3.org/2009/xmlenc11#rsa-oaep")

/**
 * @brief The `OAEPparams` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.5.2 (RSA-OAEP).
 */
#define xmlSecNodeRsaOAEPparams ((const xmlChar *)"OAEPparams")

/**
 * @brief The `MGF` element name.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.5.2 (RSA-OAEP).
 */
#define xmlSecNodeRsaMGF ((const xmlChar *)"MGF")

/**
 * @brief Identifier URI `http://www.w3.org/2009/xmlenc11#mgf1sha1`.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.5.2 (RSA-OAEP).
 */
#define xmlSecHrefMgf1Sha1 ((const xmlChar *)"http://www.w3.org/2009/xmlenc11#mgf1sha1")

/**
 * @brief Identifier URI `http://www.w3.org/2009/xmlenc11#mgf1sha224`.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.5.2 (RSA-OAEP).
 */
#define xmlSecHrefMgf1Sha224 ((const xmlChar *)"http://www.w3.org/2009/xmlenc11#mgf1sha224")

/**
 * @brief Identifier URI `http://www.w3.org/2009/xmlenc11#mgf1sha256`.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.5.2 (RSA-OAEP).
 */
#define xmlSecHrefMgf1Sha256 ((const xmlChar *)"http://www.w3.org/2009/xmlenc11#mgf1sha256")

/**
 * @brief Identifier URI `http://www.w3.org/2009/xmlenc11#mgf1sha384`.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.5.2 (RSA-OAEP).
 */
#define xmlSecHrefMgf1Sha384 ((const xmlChar *)"http://www.w3.org/2009/xmlenc11#mgf1sha384")

/**
 * @brief Identifier URI `http://www.w3.org/2009/xmlenc11#mgf1sha512`.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.5.2 (RSA-OAEP).
 */
#define xmlSecHrefMgf1Sha512 ((const xmlChar *)"http://www.w3.org/2009/xmlenc11#mgf1sha512")

/**
 * @brief Internal short name `rsa-pss-sha1` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.10 (RSASSA-PSS without Parameters).
 */
#define xmlSecNameRsaPssSha1 ((const xmlChar *)"rsa-pss-sha1")

/**
 * @brief Identifier URI `http://www.w3.org/2007/05/xmldsig-more#sha1-rsa-MGF1`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.10 (RSASSA-PSS without Parameters).
 */
#define xmlSecHrefRsaPssSha1 ((const xmlChar *)"http://www.w3.org/2007/05/xmldsig-more#sha1-rsa-MGF1")

/**
 * @brief Internal short name `rsa-pss-sha224` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.10 (RSASSA-PSS without Parameters).
 */
#define xmlSecNameRsaPssSha224 ((const xmlChar *)"rsa-pss-sha224")

/**
 * @brief Identifier URI `http://www.w3.org/2007/05/xmldsig-more#sha224-rsa-MGF1`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.10 (RSASSA-PSS without Parameters).
 */
#define xmlSecHrefRsaPssSha224 ((const xmlChar *)"http://www.w3.org/2007/05/xmldsig-more#sha224-rsa-MGF1")

/**
 * @brief Internal short name `rsa-pss-sha256` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.10 (RSASSA-PSS without Parameters).
 */
#define xmlSecNameRsaPssSha256 ((const xmlChar *)"rsa-pss-sha256")

/**
 * @brief Identifier URI `http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.10 (RSASSA-PSS without Parameters).
 */
#define xmlSecHrefRsaPssSha256 ((const xmlChar *)"http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1")

/**
 * @brief Internal short name `rsa-pss-sha384` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.10 (RSASSA-PSS without Parameters).
 */
#define xmlSecNameRsaPssSha384 ((const xmlChar *)"rsa-pss-sha384")

/**
 * @brief Identifier URI `http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.10 (RSASSA-PSS without Parameters).
 */
#define xmlSecHrefRsaPssSha384 ((const xmlChar *)"http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1")

/**
 * @brief Internal short name `rsa-pss-sha512` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.10 (RSASSA-PSS without Parameters).
 */
#define xmlSecNameRsaPssSha512 ((const xmlChar *)"rsa-pss-sha512")

/**
 * @brief Identifier URI `http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.10 (RSASSA-PSS without Parameters).
 */
#define xmlSecHrefRsaPssSha512 ((const xmlChar *)"http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1")

/**
 * @brief Internal short name `rsa-pss-sha3-224` for the corresponding algorithm or key
 * type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.10 (RSASSA-PSS without Parameters).
 */
#define xmlSecNameRsaPssSha3_224 ((const xmlChar *)"rsa-pss-sha3-224")

/**
 * @brief Identifier URI `http://www.w3.org/2007/05/xmldsig-more#sha3-224-rsa-MGF1`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.10 (RSASSA-PSS without Parameters).
 */
#define xmlSecHrefRsaPssSha3_224 ((const xmlChar *)"http://www.w3.org/2007/05/xmldsig-more#sha3-224-rsa-MGF1")

/**
 * @brief Internal short name `rsa-pss-sha3-256` for the corresponding algorithm or key
 * type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.10 (RSASSA-PSS without Parameters).
 */
#define xmlSecNameRsaPssSha3_256 ((const xmlChar *)"rsa-pss-sha3-256")

/**
 * @brief Identifier URI `http://www.w3.org/2007/05/xmldsig-more#sha3-256-rsa-MGF1`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.10 (RSASSA-PSS without Parameters).
 */
#define xmlSecHrefRsaPssSha3_256 ((const xmlChar *)"http://www.w3.org/2007/05/xmldsig-more#sha3-256-rsa-MGF1")

/**
 * @brief Internal short name `rsa-pss-sha3-384` for the corresponding algorithm or key
 * type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.10 (RSASSA-PSS without Parameters).
 */
#define xmlSecNameRsaPssSha3_384 ((const xmlChar *)"rsa-pss-sha3-384")

/**
 * @brief Identifier URI `http://www.w3.org/2007/05/xmldsig-more#sha3-384-rsa-MGF1`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.10 (RSASSA-PSS without Parameters).
 */
#define xmlSecHrefRsaPssSha3_384 ((const xmlChar *)"http://www.w3.org/2007/05/xmldsig-more#sha3-384-rsa-MGF1")

/**
 * @brief Internal short name `rsa-pss-sha3-512` for the corresponding algorithm or key
 * type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.10 (RSASSA-PSS without Parameters).
 */
#define xmlSecNameRsaPssSha3_512 ((const xmlChar *)"rsa-pss-sha3-512")

/**
 * @brief Identifier URI `http://www.w3.org/2007/05/xmldsig-more#sha3-512-rsa-MGF1`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.3.10 (RSASSA-PSS without Parameters).
 */
#define xmlSecHrefRsaPssSha3_512 ((const xmlChar *)"http://www.w3.org/2007/05/xmldsig-more#sha3-512-rsa-MGF1")


/******************************************************************************
 *
 * GOSTR3411_94 strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `gostr3411` for the corresponding algorithm or key type.
 * @details Defined in draft-chudov-cryptopro-cpxmldsig-09, GOST Support for XML Signature
 * and XML Encryption, section 6.1 (GOST R 34.11-94 Algorithm in DigestMethod).
 */
#define xmlSecNameGostR3411_94 ((const xmlChar *)"gostr3411")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#gostr3411`.
 * @details Defined in draft-chudov-cryptopro-cpxmldsig-09, GOST Support for XML Signature
 * and XML Encryption, section 6.1 (GOST R 34.11-94 Algorithm in DigestMethod).
 */
#define xmlSecHrefGostR3411_94 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#gostr3411")


/******************************************************************************
 *
 * GOST R 34.11-2012 strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `gostr34112012-256` for the corresponding algorithm or key
 * type.
 * @details Defined in draft-chudov-cryptopro-cpxmldsig-09, GOST Support for XML Signature
 * and XML Encryption, section 6.2 (GOST R 34.11-2012 Algorithm with 256-bit output in
 * DigestMethod).
 */
#define xmlSecNameGostR3411_2012_256 ((const xmlChar *)"gostr34112012-256")

/**
 * @brief Identifier URI `urn:ietf:params:xml:ns:cpxmlsec:algorithms:gostr34112012-256`.
 * @details Defined in draft-chudov-cryptopro-cpxmldsig-09, GOST Support for XML Signature
 * and XML Encryption, section 6.2 (GOST R 34.11-2012 Algorithm with 256-bit output in
 * DigestMethod).
 */
#define xmlSecHrefGostR3411_2012_256 ((const xmlChar *)"urn:ietf:params:xml:ns:cpxmlsec:algorithms:gostr34112012-256")

/**
 * @brief Internal short name `gostr34112012-512` for the corresponding algorithm or key
 * type.
 * @details Defined in draft-chudov-cryptopro-cpxmldsig-09, GOST Support for XML Signature
 * and XML Encryption, section 6.3 (GOST R 34.11-2012 Algorithm with 512-bit output in
 * DigestMethod).
 */
#define xmlSecNameGostR3411_2012_512 ((const xmlChar *)"gostr34112012-512")

/**
 * @brief Identifier URI `urn:ietf:params:xml:ns:cpxmlsec:algorithms:gostr34112012-512`.
 * @details Defined in draft-chudov-cryptopro-cpxmldsig-09, GOST Support for XML Signature
 * and XML Encryption, section 6.3 (GOST R 34.11-2012 Algorithm with 512-bit output in
 * DigestMethod).
 */
#define xmlSecHrefGostR3411_2012_512 ((const xmlChar *)"urn:ietf:params:xml:ns:cpxmlsec:algorithms:gostr34112012-512")


/******************************************************************************
 *
 * SHA1 strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `sha1` for the corresponding algorithm or key type.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 6.2.1 (SHA-1).
 */
#define xmlSecNameSha1 ((const xmlChar *)"sha1")

/**
 * @brief Identifier URI `http://www.w3.org/2000/09/xmldsig#sha1`.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 6.2.1 (SHA-1).
 */
#define xmlSecHrefSha1 ((const xmlChar *)"http://www.w3.org/2000/09/xmldsig#sha1")


/******************************************************************************
 *
 * SHA2 strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `sha224` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.1.2 (SHA-224).
 */
#define xmlSecNameSha224 ((const xmlChar *)"sha224")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#sha224`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.1.2 (SHA-224).
 */
#define xmlSecHrefSha224 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#sha224")

/**
 * @brief Internal short name `sha256` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.8.2 (SHA256).
 */
#define xmlSecNameSha256 ((const xmlChar *)"sha256")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmlenc#sha256`.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.8.2 (SHA256).
 */
#define xmlSecHrefSha256 ((const xmlChar *)"http://www.w3.org/2001/04/xmlenc#sha256")

/**
 * @brief Internal short name `sha384` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.1.3 (SHA-384).
 */
#define xmlSecNameSha384 ((const xmlChar *)"sha384")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmldsig-more#sha384`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.1.3 (SHA-384).
 * @note Follows RFC 9231, not the XML Encryption 1.1 specification.
 */
#define xmlSecHrefSha384 ((const xmlChar *)"http://www.w3.org/2001/04/xmldsig-more#sha384")

/**
 * @brief Internal short name `sha512` for the corresponding algorithm or key type.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.8.4 (SHA512).
 */
#define xmlSecNameSha512 ((const xmlChar *)"sha512")

/**
 * @brief Identifier URI `http://www.w3.org/2001/04/xmlenc#sha512`.
 * @details Defined in XML Encryption Syntax and Processing Version 1.1 (XMLEnc Core 1.1),
 * section 5.8.4 (SHA512).
 */
#define xmlSecHrefSha512 ((const xmlChar *)"http://www.w3.org/2001/04/xmlenc#sha512")


/******************************************************************************
 *
 * SHA3 strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `sha3-224` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.1.5 (SHA-3 Algorithms).
 */
#define xmlSecNameSha3_224 ((const xmlChar *)"sha3-224")

/**
 * @brief Identifier URI `http://www.w3.org/2007/05/xmldsig-more#sha3-224`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.1.5 (SHA-3 Algorithms).
 */
#define xmlSecHrefSha3_224 ((const xmlChar *)"http://www.w3.org/2007/05/xmldsig-more#sha3-224")

/**
 * @brief Internal short name `sha3-256` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.1.5 (SHA-3 Algorithms).
 */
#define xmlSecNameSha3_256 ((const xmlChar *)"sha3-256")

/**
 * @brief Identifier URI `http://www.w3.org/2007/05/xmldsig-more#sha3-256`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.1.5 (SHA-3 Algorithms).
 */
#define xmlSecHrefSha3_256 ((const xmlChar *)"http://www.w3.org/2007/05/xmldsig-more#sha3-256")

/**
 * @brief Internal short name `sha3-384` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.1.5 (SHA-3 Algorithms).
 */
#define xmlSecNameSha3_384 ((const xmlChar *)"sha3-384")

/**
 * @brief Identifier URI `http://www.w3.org/2007/05/xmldsig-more#sha3-384`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.1.5 (SHA-3 Algorithms).
 */
#define xmlSecHrefSha3_384 ((const xmlChar *)"http://www.w3.org/2007/05/xmldsig-more#sha3-384")

/**
 * @brief Internal short name `sha3-512` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.1.5 (SHA-3 Algorithms).
 */
#define xmlSecNameSha3_512 ((const xmlChar *)"sha3-512")

/**
 * @brief Identifier URI `http://www.w3.org/2007/05/xmldsig-more#sha3-512`.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.1.5 (SHA-3 Algorithms).
 */
#define xmlSecHrefSha3_512 ((const xmlChar *)"http://www.w3.org/2007/05/xmldsig-more#sha3-512")


/******************************************************************************
 *
 * X509 strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `x509` for the corresponding algorithm or key type.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.4 (The X509Data Element).
 */
#define xmlSecNameX509Data ((const xmlChar *)"x509")

/**
 * @brief The `X509Data` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.4 (The X509Data Element).
 */
#define xmlSecNodeX509Data ((const xmlChar *)"X509Data")

/**
 * @brief Identifier URI `http://www.w3.org/2000/09/xmldsig#X509Data`.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.4 (The X509Data Element).
 */
#define xmlSecHrefX509Data ((const xmlChar *)"http://www.w3.org/2000/09/xmldsig#X509Data")

/**
 * @brief The `X509Certificate` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.4 (The X509Data Element).
 */
#define xmlSecNodeX509Certificate ((const xmlChar *)"X509Certificate")

/**
 * @brief The `X509CRL` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.4 (The X509Data Element).
 */
#define xmlSecNodeX509CRL ((const xmlChar *)"X509CRL")

/**
 * @brief The `X509SubjectName` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.4 (The X509Data Element).
 */
#define xmlSecNodeX509SubjectName ((const xmlChar *)"X509SubjectName")

/**
 * @brief The `X509IssuerSerial` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.4 (The X509Data Element).
 */
#define xmlSecNodeX509IssuerSerial ((const xmlChar *)"X509IssuerSerial")

/**
 * @brief The `X509IssuerName` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.4 (The X509Data Element).
 */
#define xmlSecNodeX509IssuerName ((const xmlChar *)"X509IssuerName")

/**
 * @brief The `X509SerialNumber` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.4 (The X509Data Element).
 */
#define xmlSecNodeX509SerialNumber ((const xmlChar *)"X509SerialNumber")

/**
 * @brief The `X509SKI` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.4 (The X509Data Element).
 */
#define xmlSecNodeX509SKI ((const xmlChar *)"X509SKI")

/**
 * @brief The `X509Digest` element name.
 * @details Defined in XML Signature Syntax and Processing Version 1.1 (XMLDSig 1.1),
 * section 4.5.4 (The X509Data Element).
 */
#define xmlSecNodeX509Digest ((const xmlChar *)"X509Digest")

/**
 * @brief Internal short name `raw-x509-cert` for the corresponding algorithm or key type.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.4 (The X509Data Element).
 */
#define xmlSecNameRawX509Cert ((const xmlChar *)"raw-x509-cert")

/**
 * @brief Identifier URI `http://www.w3.org/2000/09/xmldsig#rawX509Certificate`.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.4 (The X509Data Element).
 */
#define xmlSecHrefRawX509Cert ((const xmlChar *)"http://www.w3.org/2000/09/xmldsig#rawX509Certificate")

/**
 * @brief Internal short name `x509-store` for the corresponding algorithm or key type.
 * @details Defined in XMLSec library proprietary key store name; not defined by a W3C or
 * IETF specification.
 */
#define xmlSecNameX509Store ((const xmlChar *)"x509-store")


/******************************************************************************
 *
 * DEPRECATED PGP strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `pgp` for the corresponding algorithm or key type.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.5 (The PGPData Element).
 */
#define xmlSecNamePGPData ((const xmlChar *)"pgp")

/**
 * @brief The `PGPData` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.5 (The PGPData Element).
 */
#define xmlSecNodePGPData ((const xmlChar *)"PGPData")

/**
 * @brief Identifier URI `http://www.w3.org/2000/09/xmldsig#PGPData`.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.5 (The PGPData Element).
 */
#define xmlSecHrefPGPData ((const xmlChar *)"http://www.w3.org/2000/09/xmldsig#PGPData")


/******************************************************************************
 *
 * SPKI strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `spki` for the corresponding algorithm or key type.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.6 (The SPKIData Element).
 */
#define xmlSecNameSPKIData ((const xmlChar *)"spki")

/**
 * @brief The `SPKIData` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.6 (The SPKIData Element).
 */
#define xmlSecNodeSPKIData ((const xmlChar *)"SPKIData")

/**
 * @brief Identifier URI `http://www.w3.org/2000/09/xmldsig#SPKIData`.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 4.4.6 (The SPKIData Element).
 */
#define xmlSecHrefSPKIData ((const xmlChar *)"http://www.w3.org/2000/09/xmldsig#SPKIData")


/******************************************************************************
 *
 * XPath/XPointer strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `xpath` for the corresponding algorithm or key type.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 6.6.3 (XPath Filtering).
 */
#define xmlSecNameXPath ((const xmlChar *)"xpath")

/**
 * @brief The `XPath` element name.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 6.6.3 (XPath Filtering).
 */
#define xmlSecNodeXPath ((const xmlChar *)"XPath")

/**
 * @brief Internal short name `xpath2` for the corresponding algorithm or key type.
 * @details Defined in XML-Signature XPath Filter 2.0, section 3.1 (Algorithm Identifier).
 */
#define xmlSecNameXPath2 ((const xmlChar *)"xpath2")

/**
 * @brief The `XPath` element name.
 * @details Defined in XML-Signature XPath Filter 2.0, section 3.2 (Syntax of Signature
 * Filter Transform).
 */
#define xmlSecNodeXPath2 ((const xmlChar *)"XPath")

/**
 * @brief The `intersect` value of the `Filter` attribute of an XPath filter.
 * @details Defined in XML-Signature XPath Filter 2.0, section 3.2 (Syntax of Signature
 * Filter Transform).
 */
#define xmlSecXPath2FilterIntersect ((const xmlChar *)"intersect")

/**
 * @brief The `subtract` value of the `Filter` attribute of an XPath filter.
 * @details Defined in XML-Signature XPath Filter 2.0, section 3.2 (Syntax of Signature
 * Filter Transform).
 */
#define xmlSecXPath2FilterSubtract ((const xmlChar *)"subtract")

/**
 * @brief The `union` value of the `Filter` attribute of an XPath filter.
 * @details Defined in XML-Signature XPath Filter 2.0, section 3.2 (Syntax of Signature
 * Filter Transform).
 */
#define xmlSecXPath2FilterUnion ((const xmlChar *)"union")

/**
 * @brief Internal short name `xpointer` for the corresponding algorithm or key type.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.5.1 (XPointer).
 */
#define xmlSecNameXPointer ((const xmlChar *)"xpointer")

/**
 * @brief Internal short name `xpointer-legacy` for the corresponding algorithm or key type.
 * @details Defined in RFC 4051, Additional XML Security URIs, section 2.5.1 (XPointer).
 */
#define xmlSecNameXPointerLegacy ((const xmlChar *)"xpointer-legacy")

/**
 * @brief The `XPointer` element name.
 * @details Defined in RFC 9231, Additional XML Security Uniform Resource Identifiers
 * (URIs), section 2.5.1 (XPointer).
 */
#define xmlSecNodeXPointer ((const xmlChar *)"XPointer")


/******************************************************************************
 *
 * RelationshipTransform strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `relationship` for the corresponding algorithm or key type.
 * @details Defined in ECMA-376 Part 2, Open Packaging Conventions, section 13.2.4.24
 * (Relationships Transform Algorithm) (the 2006 URI used by implementations; see the note
 * on xmlSecHrefRelationship).
 */
#define xmlSecNameRelationship ((const xmlChar *)"relationship")

/**
 * @brief Identifier URI
 * `http://schemas.openxmlformats.org/package/2006/RelationshipTransform`.
 * @details Defined in ECMA-376 Part 2, Open Packaging Conventions, section 13.2.4.24
 * (Relationships Transform Algorithm) (the 2006 URI used by implementations; see the note
 * below).
 * @note The value used here is what implementations actually produce and consume (e.g.
 * LibreOffice, Apache POI, EPPlus), so it is intentional: do NOT "fix" it to the ECMA-376
 * value `http://schemas.openxmlformats.org/package/2005/06/RelationshipTransform`.
 */
#define xmlSecHrefRelationship ((const xmlChar *)"http://schemas.openxmlformats.org/package/2006/RelationshipTransform")

/**
 * @brief The `Relationship` element name.
 * @details Defined in ECMA-376 Part 2, section 12.2 (Relationships part).
 */
#define xmlSecNodeRelationship ((const xmlChar *)"Relationship")

/**
 * @brief The `RelationshipReference` element name.
 * @details Defined in ECMA-376 Part 2, Open Packaging Conventions, section 13.2.4.24
 * (Relationships Transform Algorithm).
 */
#define xmlSecNodeRelationshipReference ((const xmlChar *)"RelationshipReference")

/**
 * @brief The `http://schemas.openxmlformats.org/package/2006/relationships` namespace URI.
 * @details Defined in ECMA-376 Part 2, section 12.2 (Relationships part).
 */
#define xmlSecRelationshipsNs ((const xmlChar *)"http://schemas.openxmlformats.org/package/2006/relationships")

/**
 * @brief The `http://schemas.openxmlformats.org/package/2006/digital-signature` namespace
 * URI.
 * @details Defined in ECMA-376 Part 2, Open Packaging Conventions, section 13.2.4.24
 * (Relationships Transform Algorithm).
 */
#define xmlSecRelationshipReferenceNs ((const xmlChar *)"http://schemas.openxmlformats.org/package/2006/digital-signature")

/**
 * @brief The `Id` attribute name.
 * @details Defined in ECMA-376 Part 2, section 12.2 (Relationships part).
 */
#define xmlSecRelationshipAttrId ((const xmlChar *)"Id")

/**
 * @brief The `SourceId` attribute name.
 * @details Defined in ECMA-376 Part 2, Open Packaging Conventions, section 13.2.4.24
 * (Relationships Transform Algorithm).
 */
#define xmlSecRelationshipAttrSourceId ((const xmlChar *)"SourceId")

/**
 * @brief The `TargetMode` attribute name.
 * @details Defined in ECMA-376 Part 2, section 12.2 (Relationships part).
 */
#define xmlSecRelationshipAttrTargetMode ((const xmlChar *)"TargetMode")


/******************************************************************************
 *
 * XSLT strings
 *
 *****************************************************************************/

/**
 * @brief Internal short name `xslt` for the corresponding algorithm or key type.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 6.6.5 (XSLT Transform); the identifier is the URI of XSL Transformations (XSLT)
 * Version 1.0.
 */
#define xmlSecNameXslt ((const xmlChar *)"xslt")

/**
 * @brief Identifier URI `http://www.w3.org/TR/1999/REC-xslt-19991116`.
 * @details Defined in XML Signature Syntax and Processing (Second Edition) (XMLDSig Core),
 * section 6.6.5 (XSLT Transform); the identifier is the URI of XSL Transformations (XSLT)
 * Version 1.0.
 */
#define xmlSecHrefXslt ((const xmlChar *)"http://www.w3.org/TR/1999/REC-xslt-19991116")


/******************************************************************************
 *
 * Utility strings
 *
 *****************************************************************************/

/**
 * @brief Internal empty string.
 * @details XMLSec library internal empty string; not defined by a W3C or IETF
 * specification.
 */
#define xmlSecStringEmpty ((const xmlChar *)"")

/**
 * @brief Deprecated internal string (the value is a line feed, not a carriage return).
 * @details XMLSec library internal string; DEPRECATED (the value is a line feed, not a
 * carriage return; use xmlSecStringLF instead).
 */
#define xmlSecStringCR ((const xmlChar *)"\n")

/**
 * @brief Internal line-feed string.
 * @details XMLSec library internal line-feed string; not defined by a W3C or IETF
 * specification.
 */
#define xmlSecStringLF ((const xmlChar *)"\n")

#ifdef __cplusplus
}
#endif /* __cplusplus */


#endif /* XMLSEC_STRINGS_H */
