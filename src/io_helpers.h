/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief Internal helper functions for the I/O implementation.
 */
#ifndef XMLSEC_IO_HELPERS_H
#define XMLSEC_IO_HELPERS_H


#ifndef XMLSEC_PRIVATE
#error "io_helpers.h file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries"
#endif /* XMLSEC_PRIVATE */

#include <xmlsec/xmlsec.h>


#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/** IO helper functions */
int                         xmlSecIOFileIsLocalUri              (const xmlChar* uri,
                                                                 const xmlChar** out);


#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_IO_HELPERS_H */
