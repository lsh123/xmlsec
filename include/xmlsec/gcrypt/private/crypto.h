/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_GCRYPT_PRIVATE_CRYPTO_H
#define XMLSEC_GCRYPT_PRIVATE_CRYPTO_H

/* Private file warning */
#ifndef XMLSEC_ALLOW_PRIVATE_HEADERS
#ifndef XMLSEC_PRIVATE
#pragma message("This file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-gcrypt libraries. The API in this file is unstable and subject to change without notice.")
#endif /* XMLSEC_PRIVATE */
#endif /* XMLSEC_ALLOW_PRIVATE_HEADERS */

#include <xmlsec/gcrypt/crypto.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */


/******************************************************************************
 *
 * Internal helpers
 *
 *****************************************************************************/
XMLSEC_CRYPTO_EXPORT int                xmlSecGCryptGenerateRandom      (xmlSecBufferPtr buffer,
                                                                         xmlSecSize size);

/******************************************************************************
 *
 * DEPRECATED
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_EC
/**
 * @brief Deprecated alias for xmlSecGCryptKeyDataEcGetKlass. Retained for source compatibility with the misspelled name released in 1.3.0.
 */
#define xmlSecGCryptkeyDataEcGetKlass   xmlSecGCryptKeyDataEcGetKlass
#endif /* XMLSEC_NO_EC */

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_GCRYPT_PRIVATE_CRYPTO_H */
