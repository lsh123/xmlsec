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


/**
 * @brief Checks if the given uri is dereferenced to a local file by the compiled-in file I/O callback.
 * @details The file I/O callback dereferences a uri if it has no scheme (a relative
 * reference or a plain path such as "../secret.xml" or "/etc/passwd") or if it has
 * the "file" scheme (matched case-insensitively, with or without the authority
 * slashes: "file:path", "file:/path", "file://path", "file:///path" or
 * "FILE://localhost/path"). Uris with any other scheme (e.g. "http:") are
 * considered remote and are not dereferenced by the file I/O callback.
 * @param uri the uri for checking (must not be NULL).
 *
 * @return 1 if the file I/O callback dereferences @p uri to a local file, 0 otherwise.
 */
int                         xmlSecIOFileIsLocalUri              (const xmlChar* uri,
                                                                 const xmlChar** out);


#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_IO_HELPERS_H */
