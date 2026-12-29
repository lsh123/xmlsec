/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2018-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 * Copyright (C) 2018 Miklos Vajna. All Rights Reserved.
 */
#ifndef XMLSEC_MSCNG_PRIVATE_CERTKEYS_H
#define XMLSEC_MSCNG_PRIVATE_CERTKEYS_H

/* Private file warning */
#ifndef XMLSEC_ALLOW_PRIVATE_HEADERS
#ifndef XMLSEC_PRIVATE
#pragma message("This file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-mscng libraries. The API in this file is unstable and subject to change without notice.")
#endif /* XMLSEC_PRIVATE */
#endif /* XMLSEC_ALLOW_PRIVATE_HEADERS */

#include <xmlsec/exports.h>
#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>

#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <ncrypt.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */


XMLSEC_CRYPTO_EXPORT xmlSecKeyDataPtr   xmlSecMSCngCertAdopt            (PCCERT_CONTEXT pCert,
                                                                         xmlSecKeyDataType type);
XMLSEC_CRYPTO_EXPORT BCRYPT_KEY_HANDLE  xmlSecMSCngKeyDataGetPubkey     (xmlSecKeyDataPtr data);
XMLSEC_CRYPTO_EXPORT NCRYPT_KEY_HANDLE  xmlSecMSCngKeyDataGetPrivkey    (xmlSecKeyDataPtr data);

/**
 * @brief Deprecated alias for xmlSecMSCngKeyDataGetPubkey.
 */
#define xmlSecMSCngKeyDataGetPubKey  xmlSecMSCngKeyDataGetPubkey
/**
 * @brief Deprecated alias for xmlSecMSCngKeyDataGetPrivkey.
 */
#define xmlSecMSCngKeyDataGetPrivKey  xmlSecMSCngKeyDataGetPrivkey

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_MSCNG_PRIVATE_CERTKEYS_H */
