/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_IO_H
#define XMLSEC_IO_H

/**
 * @defgroup xmlsec_core_io I/O
 * @ingroup xmlsec_core
 * @brief Input/output helper functions.
 * @{
 */

#include <libxml/tree.h>
#include <libxml/xmlIO.h>

#include <xmlsec/platforms.h>
#include <xmlsec/xmlsec.h>
#include <xmlsec/transforms.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/******************************************************************************
 *
 * IO Callbacks
 *
 *****************************************************************************/
XMLSEC_EXPORT void      xmlSecIOCleanupCallbacks                (void);
XMLSEC_EXPORT int       xmlSecIORegisterDefaultCallbacks        (void);
XMLSEC_EXPORT int       xmlSecIORegisterCallbacks               (xmlInputMatchCallback matchFunc,
                                                                 xmlInputOpenCallback openFunc,
                                                                 xmlInputReadCallback readFunc,
                                                                 xmlInputCloseCallback closeFunc);


#ifdef __cplusplus
}
#endif /* __cplusplus */

/** @} */ /* xmlsec_core_io */

#endif /* XMLSEC_IO_H */
