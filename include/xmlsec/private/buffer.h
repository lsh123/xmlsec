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

#ifndef XMLSEC_BUFFER_GROW_MIN_SIZE_DELTA
/**
 * @brief The min delta used to grow the buffer size, must be greater than 0
 * and, when #XMLSEC_BUFFER_GROW_MAX_SIZE_DELTA is non-zero, must not exceed it (can be
 * changed at compile time).
 */
#define XMLSEC_BUFFER_GROW_MIN_SIZE_DELTA                 4096
#endif /* XMLSEC_BUFFER_GROW_MIN_SIZE_DELTA */

#ifndef XMLSEC_BUFFER_GROW_MAX_SIZE_DELTA
/**
 * @brief The max delta used to grow the buffer size, must be 0 (unlimited) or
 * at least #XMLSEC_BUFFER_GROW_MIN_SIZE_DELTA (can be changed at compile time).
 * @details When non-zero, the delta is capped at this value: once the
 * multiplicative growth (1.5x or 2x) would produce a larger delta, growth
 * flattens to a fixed increment of this value.
 */
#define XMLSEC_BUFFER_GROW_MAX_SIZE_DELTA                 (256*1024*1024)
#endif /* XMLSEC_BUFFER_GROW_MAX_SIZE_DELTA */

/**
 * @brief Binary data buffer.
 */
typedef struct _xmlSecBuffer {
    xmlSecByte*         data;  /**< the pointer to buffer data; the allocated area past the current size is always zeroed when the buffer grows. */
    xmlSecSize          size;  /**< the current data size. */
    xmlSecSize          maxSize;  /**< the max data size (allocated buffer size). */
    xmlSecAllocMode     allocMode;  /**< the memory allocation mode, the project-wide default (see xmlSecAllocModeSetDefault()). */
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
