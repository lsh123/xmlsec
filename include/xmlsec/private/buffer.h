/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_PRIVATE_BUFFER_H
#define XMLSEC_PRIVATE_BUFFER_H

/* Private file warning */
#ifndef XMLSEC_ALLOW_PRIVATE_HEADERS
#ifndef XMLSEC_PRIVATE
#pragma message("This file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries. The API in this file is unstable and subject to change without notice.")
#endif /* XMLSEC_PRIVATE */
#endif /* XMLSEC_ALLOW_PRIVATE_HEADERS */

#include <xmlsec/buffer.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * @brief Binary data buffer.
 */
typedef struct _xmlSecBuffer {
    xmlSecByte*         data;  /**< the pointer to buffer data; the allocated area past the current size is always zeroed when the buffer grows. */
    xmlSecSize          size;  /**< the current data size. */
    xmlSecSize          maxSize;  /**< the max data size (allocated buffer size). */
    xmlSecAllocMode     allocMode;  /**< the memory allocation mode, default xmlSecAllocModeExact. */
    int                 flags;  /**< the buffer behavior flags. */
} xmlSecBuffer;

XMLSEC_EXPORT int               xmlSecBufferInitialize          (xmlSecBufferPtr buf,
                                                                 xmlSecSize size);
XMLSEC_EXPORT void              xmlSecBufferFinalize            (xmlSecBufferPtr buf);

XMLSEC_EXPORT xmlOutputBufferPtr xmlSecBufferCreateOutputBuffer (xmlSecBufferPtr buf);


#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_PRIVATE_BUFFER_H */
