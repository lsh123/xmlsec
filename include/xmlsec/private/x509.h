/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_PRIVATE_X509_H
#define XMLSEC_PRIVATE_X509_H

/* Private file warning */
#ifndef XMLSEC_ALLOW_PRIVATE_HEADERS
#ifndef XMLSEC_PRIVATE
#pragma message("This file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries. The API in this file is unstable and subject to change without notice.")
#endif /* XMLSEC_PRIVATE */
#endif /* XMLSEC_ALLOW_PRIVATE_HEADERS */

#include <xmlsec/xmlsec.h>
#include <xmlsec/private/buffer.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * @brief The content of an &lt;dsig:X509Data&gt; node.
 * @details Not all values will be set!
 * The structure (and its members) are allocated and freed by the caller;
 * a caller that builds a value for the public find APIs (e.g.
 * #xmlSecKeysMngrFindKeyFromX509Data, #xmlSecKeyStoreFindKeyFromX509Data)
 * owns the structure and all of its members (the buffers and the
 * xmlChar* strings) and must free them.
 */
typedef struct _xmlSecKeyX509DataValue {
    xmlSecBuffer cert;  /**< the certificate from the &lt;dsig:X509Certificate/&gt; node. */
    xmlSecBuffer crl;  /**< the CRL from the &lt;dsig:X509CRL/&gt; node. */

    xmlSecBuffer ski;  /**< the SKI from the &lt;dsig:X509SKI/&gt; node. */

    xmlChar* subject;  /**< the subject name from the &lt;dsig:X509SubjectName/&gt; node. */

    xmlChar* issuerName;  /**< the issuer name from the &lt;dsig:X509IssuerName/&gt; node. */
    xmlChar* issuerSerial;  /**< the serial number from the &lt;dsig:X509SerialNumber/&gt; node. */

    xmlChar* digestAlgorithm;  /**< the digest algorithm URI from the Algorithm attribute of the &lt;dsig11:X509Digest/&gt; node. */
    xmlSecBuffer digest;  /**< the digest from the &lt;dsig11:X509Digest/&gt; node. */
} xmlSecKeyX509DataValue;


/**
 * @brief Flag: dsig:X509Certificate node found or written back.
 * @details &lt;dsig:X509Certificate/&gt; node found or would be written back.
 */
#define XMLSEC_X509DATA_CERTIFICATE_NODE                        0x00000001
/**
 * @brief Flag: dsig:X509SubjectName node found or written back.
 * @details &lt;dsig:X509SubjectName/&gt; node found or would be written back.
 */
#define XMLSEC_X509DATA_SUBJECTNAME_NODE                        0x00000002
/**
 * @brief Flag: dsig:X509IssuerSerial node found or written back.
 * @details &lt;dsig:X509IssuerSerial/&gt; node found or would be written back.
 */
#define XMLSEC_X509DATA_ISSUERSERIAL_NODE                       0x00000004
/**
 * @brief Flag: dsig:X509SKI node found or written back.
 * @details &lt;dsig:X509SKI/&gt; node found or would be written back.
 */
#define XMLSEC_X509DATA_SKI_NODE                                0x00000008
/**
 * @brief Flag: dsig:X509CRL node found or written back.
 * @details &lt;dsig:X509CRL/&gt; node found or would be written back.
 */
#define XMLSEC_X509DATA_CRL_NODE                                0x00000010
/**
 * @brief Flag: dsig:X509Digest node found or written back.
 * @details &lt;dsig:X509Digest/&gt; node found or would be written back.
 */
#define XMLSEC_X509DATA_DIGEST_NODE                             0x00000020

/**
 * @brief Default set of nodes to write for an empty X509Data template.
 * @details Default set of nodes to write in case of empty
 * &lt;dsig:X509Data/&gt; node template.
 */
#define XMLSEC_X509DATA_DEFAULT \
        (XMLSEC_X509DATA_CERTIFICATE_NODE | XMLSEC_X509DATA_CRL_NODE)

/**
 * @brief The bit shift used to derive the "node present and not empty" flag bits from the node flags.
 */
#define XMLSEC_X509DATA_SHIFT_IF_NOT_EMPTY                      16


/* helper macros */
#define XMLSEC_X509DATA_HAS_EMPTY_NODE(content, flag)       ( ((content) & (flag)) != 0 )
#define XMLSEC_X509DATA_HAS_NON_EMPTY_NODE(content, flag)   ( ((content) & ((flag) << XMLSEC_X509DATA_SHIFT_IF_NOT_EMPTY)) != 0 )
#define XMLSEC_X509DATA_HAS_NODE(content, flag)             ( XMLSEC_X509DATA_HAS_EMPTY_NODE(content, flag) || XMLSEC_X509DATA_HAS_NON_EMPTY_NODE(content, flag))


#ifdef __cplusplus
}
#endif /* __cplusplus */


#endif /* XMLSEC_PRIVATE_X509_H */
