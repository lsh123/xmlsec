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

#include <xmlsec/exports.h>
#include <xmlsec/xmlsec.h>
#include <xmlsec/buffer.h>


#if defined(XMLSEC_WINDOWS)
#include <windows.h>
#endif /* defined(XMLSEC_WINDOWS) */

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * @brief Macro. Returns node's name.
 * @param node the pointer to the node.
 */
#define xmlSecNodeGetName(node) \
    (((node)) ? ((const char*)((node)->name)) : NULL)

XMLSEC_EXPORT const xmlChar*    xmlSecGetDefaultLineFeed(void);
XMLSEC_EXPORT void        xmlSecSetDefaultLineFeed(const xmlChar *linefeed);

XMLSEC_EXPORT const xmlChar*    xmlSecGetNodeNsHref     (const xmlNodePtr cur);
XMLSEC_EXPORT xmlChar*          xmlSecGetNodeContentAndTrim(const xmlNodePtr cur);
XMLSEC_EXPORT int               xmlSecGetNodeContentAsSize(const xmlNodePtr cur,
                                                         xmlSecSize defValue,
                                                         xmlSecSize* res);
XMLSEC_EXPORT int               xmlSecGetNodeContentAsHex (const xmlNodePtr cur,
                                                         xmlSecBufferPtr res);
XMLSEC_EXPORT int               xmlSecNodeSetContent    (xmlNodePtr node,
                                                         const xmlChar* content);
XMLSEC_EXPORT int               xmlSecNodeSetContentLen (xmlNodePtr node,
                                                         const xmlChar* content,
                                                         int len);
XMLSEC_EXPORT int               xmlSecNodeAddContent    (xmlNodePtr node,
                                                         const xmlChar* content);
XMLSEC_EXPORT int               xmlSecSetNodeContentAsHex (xmlNodePtr node,
                                                         const xmlSecByte* data,
                                                         xmlSecSize size);
XMLSEC_EXPORT int               xmlSecCheckNodeName     (const xmlNodePtr cur,
                                                         const xmlChar *name,
                                                         const xmlChar *ns);
XMLSEC_EXPORT xmlNodePtr        xmlSecGetNextElementNode(xmlNodePtr cur);
XMLSEC_EXPORT xmlNodePtr        xmlSecFindSibling       (const xmlNodePtr cur,
                                                         const xmlChar *name,
                                                         const xmlChar *ns);
XMLSEC_EXPORT xmlNodePtr        xmlSecFindChild         (const xmlNodePtr parent,
                                                         const xmlChar *name,
                                                         const xmlChar *ns);
XMLSEC_EXPORT xmlNodePtr        xmlSecFindParent        (const xmlNodePtr cur,
                                                         const xmlChar *name,
                                                         const xmlChar *ns);
XMLSEC_EXPORT xmlNodePtr        xmlSecFindNode          (const xmlNodePtr parent,
                                                         const xmlChar *name,
                                                         const xmlChar *ns);
XMLSEC_EXPORT xmlNodePtr        xmlSecAddChild          (xmlNodePtr parent,
                                                         const xmlChar *name,
                                                         const xmlChar *ns);
XMLSEC_EXPORT xmlNodePtr        xmlSecEnsureEmptyChild  (xmlNodePtr parent,
                                                         const xmlChar *name,
                                                         const xmlChar *ns);
XMLSEC_EXPORT xmlNodePtr        xmlSecAddChildNode      (xmlNodePtr parent,
                                                         xmlNodePtr child);
XMLSEC_EXPORT xmlNodePtr        xmlSecAddNextSibling    (xmlNodePtr node,
                                                         const xmlChar *name,
                                                         const xmlChar *ns);
XMLSEC_EXPORT xmlNodePtr        xmlSecAddPrevSibling    (xmlNodePtr node,
                                                         const xmlChar *name,
                                                         const xmlChar *ns);

XMLSEC_EXPORT int               xmlSecReplaceNode       (xmlNodePtr node,
                                                         xmlNodePtr newNode);
XMLSEC_EXPORT int               xmlSecReplaceNodeAndReturn
                                                        (xmlNodePtr node,
                                                         xmlNodePtr newNode,
                                                         xmlNodePtr* replaced);
XMLSEC_EXPORT int               xmlSecReplaceContent    (xmlNodePtr node,
                                                         xmlNodePtr newNode);
XMLSEC_EXPORT int               xmlSecReplaceContentAndReturn
                                                        (xmlNodePtr node,
                                                         xmlNodePtr newNode,
                                                         xmlNodePtr* replaced);
XMLSEC_EXPORT int               xmlSecReplaceNodeBuffer (xmlNodePtr node,
                                                         const xmlSecByte *buffer,
                                                         xmlSecSize size);
XMLSEC_EXPORT int               xmlSecReplaceNodeBufferAndReturn
                                                        (xmlNodePtr node,
                                                         const xmlSecByte *buffer,
                                                         xmlSecSize size,
                                                         xmlNodePtr* replaced);
XMLSEC_EXPORT int               xmlSecNodeEncodeAndSetContent
                                                        (xmlNodePtr node,
                                                         const xmlChar *buffer);
XMLSEC_EXPORT XMLSEC_DEPRECATED void xmlSecAddIDs       (xmlDocPtr doc,
                                                         xmlNodePtr node,
                                                         const xmlChar** ids);
XMLSEC_EXPORT int               xmlSecAddIDsWithNs      (xmlDocPtr doc,
                                                         xmlNodePtr node,
                                                         const xmlChar** ids,
                                                         const xmlChar* nsHref);
XMLSEC_EXPORT xmlDocPtr         xmlSecCreateTree        (const xmlChar* rootNodeName,
                                                         const xmlChar* rootNodeNs);
XMLSEC_EXPORT int               xmlSecIsEmptyNode       (xmlNodePtr node);
XMLSEC_EXPORT int               xmlSecIsEmptyString     (const xmlChar* str);
XMLSEC_EXPORT XMLSEC_DEPRECATED xmlChar*          xmlSecGetQName          (xmlNodePtr node,
                                                         const xmlChar* href,
                                                         const xmlChar* local);


/**
 * @brief Stop the tree walk with an error.
 * @details Return value for #xmlSecTreeWalkCallback: stop the walk with
 * an error.
 */
#define XMLSEC_TREE_WALK_ERROR                     -1

/**
 * @brief Stop the tree walk.
 * @details Return value for #xmlSecTreeWalkCallback: stop the walk
 * successfully.
 */
#define XMLSEC_TREE_WALK_STOP                       0

/**
 * @brief Continue the tree walk.
 * @details Return value for #xmlSecTreeWalkCallback: continue the walk,
 * visiting the children of the current node.
 */
#define XMLSEC_TREE_WALK_CONTINUE                   1

/**
 * @brief Continue the tree walk without visiting children.
 * @details Return value for #xmlSecTreeWalkCallback: continue the walk
 * without visiting the children of the current node.
 */
#define XMLSEC_TREE_WALK_CONTINUE_NO_CHILDREN       2

/**
 * @brief Callback invoked for XML tree walk.
 * @param cur the current XML node.
 * @param data the user data passed to the callback.
 * @return 1 (XMLSEC_TREE_WALK_CONTINUE) to continue the walk, 2 (XMLSEC_TREE_WALK_CONTINUE_NO_CHILDREN)
 * to continue the walk without visiting the children of @p cur, 0 (XMLSEC_TREE_WALK_STOP) to stop the walk,
 * or a negative value to stop the walk with an error.
 */
typedef int (*xmlSecTreeWalkCallback)                   (xmlNodePtr cur,
                                                         void* data);
XMLSEC_EXPORT int               xmlSecDepthFirstTreeWalk(xmlNodePtr node,
                                                         xmlSecTreeWalkCallback callback,
                                                         void* data);

XMLSEC_EXPORT int               xmlSecPrintXmlString    (FILE * file,
                                                         const xmlChar * str);

/**
 * @brief Returns 1 if the character is a hex digit.
 * @details Macro. Returns 1 if @p c is a hex digit or 0 otherwise.
 * @param c the character.
 */
#define xmlSecIsHex(c) \
    (( (('0' <= (c)) && ((c) <= '9')) || \
       (('a' <= (c)) && ((c) <= 'f')) || \
       (('A' <= (c)) && ((c) <= 'F')) ) ? 1 : 0)

/**
 * @brief Deprecated. Use xmlSecFromHex() instead. Returns the hex value of a character.
 * @details Deprecated. Macro. Returns the hex value of the @p ch.
 * @param ch the character.
 */
#define xmlSecGetHex(ch)         xmlSecFromHex(ch)

/**
 * @brief Macro. Returns the hex value of the @p ch.
 * @details Macro. Returns the hex value of the @p ch. Any character that is not a
 * hex digit (0-9, a-f, A-F) silently yields 0.
 * @param ch the character.
 */
#define xmlSecFromHex(ch)                                                       \
        ((xmlSecByte)(                                                          \
            (('0' <= (ch)) && ((ch) <= '9')) ? (ch) - '0' :                     \
                (                                                               \
                    (('a' <= (ch)) && ((ch) <= 'f')) ? (ch) - 'a' + 10 :        \
                    (                                                           \
                        (('A' <= (ch)) && ((ch) <= 'F')) ? (ch) - 'A' + 10 : 0  \
                    )                                                           \
                )                                                               \
        ))

/**
 * @brief Returns the hex value of a two-character pair.
 * @details Macro. Returns the hex value of the pair (@p ch1 @p ch2).
 * @param ch1 the first character.
 * @param ch2 the second character.
 */
#define xmlSecFromHex2(ch1, ch2)   ((xmlSecByte)((xmlSecFromHex(ch1) << 4) | (xmlSecFromHex(ch2))))

/**
 * @brief Macro. Returns the hex character of the @p vv.
 * @details Macro. Returns the hex character of the @p vv. Values outside the 0..15
 * range yield 0 (NUL).
 * @param vv the value.
 */
#define xmlSecToHex(vv)                                                     \
        ((xmlChar)(                                                         \
            ((0 <= (vv)) && ((vv) <= 9)) ? (vv) + '0' :                     \
                (                                                           \
                    ((10 <= (vv)) && ((vv) <= 15)) ? (vv) + 'A' - 10 : 0    \
                )                                                           \
        ))



/******************************************************************************
 *
 * QName <-> Integer mapping (DEPRECATED)
 *
 * Deprecated: these helpers were added for the XKMS support that has been
 * removed from the library and are not used by xmlsec anymore.
 *
 *****************************************************************************/

/**
 * @brief QName <-> Integer conversion definition.
 * @details The mapping array must be NULL-terminated (it must end with an entry
 * whose qnameLocalPart is NULL).
 * @deprecated The QName <-> Integer mapping functions are deprecated and are
 *   kept for the backward compatibility only. The types cannot be marked as
 *   deprecated in a portable way and are deprecated in the documentation only.
 */
typedef struct _xmlSecQName2IntegerInfo         xmlSecQName2IntegerInfo, *xmlSecQName2IntegerInfoPtr;
struct _xmlSecQName2IntegerInfo {
    const xmlChar*      qnameHref;  /**< the QName href */
    const xmlChar*      qnameLocalPart;  /**< the QName local part */
    int                 intValue;  /**< the integer value */
};

/**
 * @brief Pointer to constant QName <-> Integer conversion.
 * @details Pointer to constant QName <-> Integer conversion definition.
 * @deprecated See ::xmlSecQName2IntegerInfo.
 */
typedef const xmlSecQName2IntegerInfo *         xmlSecQName2IntegerInfoConstPtr;

XMLSEC_EXPORT XMLSEC_DEPRECATED xmlSecQName2IntegerInfoConstPtr xmlSecQName2IntegerGetInfo
                                                                (xmlSecQName2IntegerInfoConstPtr info,
                                                                 int intValue);
XMLSEC_EXPORT XMLSEC_DEPRECATED int               xmlSecQName2IntegerGetInteger
                                                                (xmlSecQName2IntegerInfoConstPtr info,
                                                                 const xmlChar* qnameHref,
                                                                 const xmlChar* qnameLocalPart,
                                                                 int* intValue);
XMLSEC_EXPORT XMLSEC_DEPRECATED int               xmlSecQName2IntegerGetIntegerFromString
                                                                (xmlSecQName2IntegerInfoConstPtr info,
                                                                 xmlNodePtr node,
                                                                 const xmlChar* qname,
                                                                 int* intValue);
XMLSEC_EXPORT XMLSEC_DEPRECATED xmlChar*          xmlSecQName2IntegerGetStringFromInteger
                                                                (xmlSecQName2IntegerInfoConstPtr info,
                                                                 xmlNodePtr node,
                                                                 int intValue);
XMLSEC_EXPORT XMLSEC_DEPRECATED int               xmlSecQName2IntegerNodeRead
                                                                (xmlSecQName2IntegerInfoConstPtr info,
                                                                 xmlNodePtr node,
                                                                 int* intValue);
XMLSEC_EXPORT XMLSEC_DEPRECATED int               xmlSecQName2IntegerNodeWrite
                                                                (xmlSecQName2IntegerInfoConstPtr info,
                                                                 xmlNodePtr node,
                                                                 const xmlChar* nodeName,
                                                                 const xmlChar* nodeNs,
                                                                 int intValue);
XMLSEC_EXPORT XMLSEC_DEPRECATED int               xmlSecQName2IntegerAttributeRead
                                                                (xmlSecQName2IntegerInfoConstPtr info,
                                                                 xmlNodePtr node,
                                                                 const xmlChar* attrName,
                                                                 int* intValue);
XMLSEC_EXPORT XMLSEC_DEPRECATED int               xmlSecQName2IntegerAttributeWrite
                                                                (xmlSecQName2IntegerInfoConstPtr info,
                                                                 xmlNodePtr node,
                                                                 const xmlChar* attrName,
                                                                 int intValue);
XMLSEC_EXPORT XMLSEC_DEPRECATED void              xmlSecQName2IntegerDebugDump
                                                                (xmlSecQName2IntegerInfoConstPtr info,
                                                                 int intValue,
                                                                 const xmlChar* name,
                                                                 FILE* output);
XMLSEC_EXPORT XMLSEC_DEPRECATED void              xmlSecQName2IntegerDebugXmlDump
                                                                (xmlSecQName2IntegerInfoConstPtr info,
                                                                 int intValue,
                                                                 const xmlChar* name,
                                                                 FILE* output);

/******************************************************************************
 *
 * QName <-> Bitmask mapping (DEPRECATED)
 *
 * Deprecated: these helpers were added for the XKMS support that has been
 * removed from the library and are not used by xmlsec anymore.
 *
 *****************************************************************************/

/**
 * @brief Bitmask datatype.
 * @deprecated The QName <-> Bitmask mapping functions are deprecated and are
 *   kept for the backward compatibility only.
 */
typedef unsigned int                                    xmlSecBitMask;

/**
 * @brief QName <-> Bitmask conversion definition.
 * @details The mapping array must be NULL-terminated (it must end with an entry
 * whose qnameLocalPart is NULL).
 * @deprecated The QName <-> Bitmask mapping functions are deprecated and are
 *   kept for the backward compatibility only. The types cannot be marked as
 *   deprecated in a portable way and are deprecated in the documentation only.
 */
typedef struct _xmlSecQName2BitMaskInfo         xmlSecQName2BitMaskInfo, *xmlSecQName2BitMaskInfoPtr;

struct _xmlSecQName2BitMaskInfo {
    const xmlChar*      qnameHref;  /**< the QName href */
    const xmlChar*      qnameLocalPart;  /**< the QName local part */
    xmlSecBitMask       mask;  /**< the bitmask value */
};

/**
 * @brief Pointer to constant QName <-> Bitmask conversion.
 * @details Pointer to constant QName <-> Bitmask conversion definition.
 * @deprecated See ::xmlSecQName2BitMaskInfo.
 */
typedef const xmlSecQName2BitMaskInfo*          xmlSecQName2BitMaskInfoConstPtr;

XMLSEC_EXPORT XMLSEC_DEPRECATED xmlSecQName2BitMaskInfoConstPtr xmlSecQName2BitMaskGetInfo
                                                                (xmlSecQName2BitMaskInfoConstPtr info,
                                                                 xmlSecBitMask mask);
XMLSEC_EXPORT XMLSEC_DEPRECATED int               xmlSecQName2BitMaskGetBitMask
                                                                (xmlSecQName2BitMaskInfoConstPtr info,
                                                                 const xmlChar* qnameLocalPart,
                                                                 const xmlChar* qnameHref,
                                                                 xmlSecBitMask* mask);
XMLSEC_EXPORT XMLSEC_DEPRECATED int               xmlSecQName2BitMaskNodesRead
                                                                (xmlSecQName2BitMaskInfoConstPtr info,
                                                                 xmlNodePtr* node,
                                                                 const xmlChar* nodeName,
                                                                 const xmlChar* nodeNs,
                                                                 int stopOnUnknown,
                                                                 xmlSecBitMask* mask);
XMLSEC_EXPORT XMLSEC_DEPRECATED int               xmlSecQName2BitMaskGetBitMaskFromString
                                                                (xmlSecQName2BitMaskInfoConstPtr info,
                                                                 xmlNodePtr node,
                                                                 const xmlChar* qname,
                                                                 xmlSecBitMask* mask);
XMLSEC_EXPORT XMLSEC_DEPRECATED xmlChar*          xmlSecQName2BitMaskGetStringFromBitMask
                                                                (xmlSecQName2BitMaskInfoConstPtr info,
                                                                 xmlNodePtr node,
                                                                 xmlSecBitMask mask);
XMLSEC_EXPORT XMLSEC_DEPRECATED int               xmlSecQName2BitMaskNodesWrite
                                                                (xmlSecQName2BitMaskInfoConstPtr info,
                                                                 xmlNodePtr node,
                                                                 const xmlChar* nodeName,
                                                                 const xmlChar* nodeNs,
                                                                 xmlSecBitMask mask);
XMLSEC_EXPORT XMLSEC_DEPRECATED void              xmlSecQName2BitMaskDebugDump
                                                                (xmlSecQName2BitMaskInfoConstPtr info,
                                                                 xmlSecBitMask mask,
                                                                 const xmlChar* name,
                                                                 FILE* output);
XMLSEC_EXPORT XMLSEC_DEPRECATED void              xmlSecQName2BitMaskDebugXmlDump
                                                                (xmlSecQName2BitMaskInfoConstPtr info,
                                                                 xmlSecBitMask mask,
                                                                 const xmlChar* name,
                                                                 FILE* output);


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
