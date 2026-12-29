/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_XMLTREE_H
#define XMLSEC_XMLTREE_H

/**
 * @defgroup xmlsec_core_xmltree XML Tree Utilities
 * @ingroup xmlsec_core
 * @brief XML-tree navigation and manipulation helper functions.
 * @{
 */

#include <stdio.h>

#include <libxml/tree.h>

#include <xmlsec/platforms.h>
#include <xmlsec/xmlsec.h>
#include <xmlsec/buffer.h>


#if defined(XMLSEC_WINDOWS)
#include <windows.h>
#endif /* defined(XMLSEC_WINDOWS) */

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */


XMLSEC_EXPORT const xmlChar*    xmlSecGetDefaultLineFeed                (void);
XMLSEC_EXPORT void              xmlSecSetDefaultLineFeed                (const xmlChar *linefeed);

/******************************************************************************
 *
 * XML Tree access
 *
 *****************************************************************************/

XMLSEC_EXPORT const char*       xmlSecNodeGetName                       (const xmlNodePtr node);
XMLSEC_EXPORT const xmlChar*    xmlSecGetNodeNsHref                     (const xmlNodePtr cur);
XMLSEC_EXPORT int               xmlSecCheckNodeName                     (const xmlNodePtr cur,
                                                                         const xmlChar *name,
                                                                         const xmlChar *ns);
XMLSEC_EXPORT int               xmlSecIsEmptyNode                       (xmlNodePtr node);
XMLSEC_EXPORT xmlChar*          xmlSecGetNodeContentAndTrim             (const xmlNodePtr cur);
XMLSEC_EXPORT int               xmlSecGetNodeContentAsSize              (const xmlNodePtr cur,
                                                                         xmlSecSize defValue,
                                                                         xmlSecSize* res);
XMLSEC_EXPORT int               xmlSecGetNodeContentAsHex               (const xmlNodePtr cur,
                                                                         xmlSecBufferPtr res);

XMLSEC_EXPORT xmlNodePtr        xmlSecGetNextElementNode                (xmlNodePtr cur);
XMLSEC_EXPORT xmlNodePtr        xmlSecFindSibling                       (const xmlNodePtr cur,
                                                                         const xmlChar *name,
                                                                         const xmlChar *ns);
XMLSEC_EXPORT xmlNodePtr        xmlSecFindChild                         (const xmlNodePtr parent,
                                                                         const xmlChar *name,
                                                                         const xmlChar *ns);
XMLSEC_EXPORT xmlNodePtr        xmlSecFindParent                        (const xmlNodePtr cur,
                                                                         const xmlChar *name,
                                                                         const xmlChar *ns);
XMLSEC_EXPORT xmlNodePtr        xmlSecFindNode                          (const xmlNodePtr parent,
                                                                         const xmlChar *name,
                                                                         const xmlChar *ns);

/******************************************************************************
 *
 * XML IDs
 *
 *****************************************************************************/

XMLSEC_EXPORT XMLSEC_DEPRECATED void xmlSecAddIDs                       (xmlDocPtr doc,
                                                                         xmlNodePtr node,
                                                                         const xmlChar** ids);
XMLSEC_EXPORT int               xmlSecAddIDsWithNs                      (xmlDocPtr doc,
                                                                         xmlNodePtr node,
                                                                         const xmlChar** ids,
                                                                         const xmlChar* nsHref);
XMLSEC_EXPORT int               xmlSecAddIDsWithNodeName                (xmlDocPtr doc,
                                                                         xmlNodePtr node,
                                                                         const xmlChar** ids,
                                                                         const xmlChar* nodeName,
                                                                         const xmlChar* nodeNsHref);


/******************************************************************************
 *
 * Windows string conversions
 *
 *****************************************************************************/
#if defined(XMLSEC_WINDOWS)
XMLSEC_EXPORT LPWSTR             xmlSecWin32ConvertLocaleToUnicode(const char* str);

XMLSEC_EXPORT LPWSTR             xmlSecWin32ConvertUtf8ToUnicode  (const xmlChar* str);
XMLSEC_EXPORT xmlChar*           xmlSecWin32ConvertUnicodeToUtf8  (LPCWSTR str);

XMLSEC_EXPORT xmlChar*           xmlSecWin32ConvertLocaleToUtf8   (const char* str);
XMLSEC_EXPORT char*              xmlSecWin32ConvertUtf8ToLocale   (const xmlChar* str);

XMLSEC_EXPORT xmlChar*           xmlSecWin32ConvertTstrToUtf8     (LPCTSTR str);
XMLSEC_EXPORT LPTSTR             xmlSecWin32ConvertUtf8ToTstr     (const xmlChar*  str);
#endif /* defined(XMLSEC_WINDOWS) */


#ifdef __cplusplus
}
#endif /* __cplusplus */

/** @} */ /* xmlsec_core_xmltree */

#endif /* XMLSEC_XMLTREE_H */
