/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_io
 * @brief Input/output functions.
 */
#include "globals.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <libxml/uri.h>
#include <libxml/tree.h>
#include <libxml/xmlIO.h>

/* check if we want HTTP and FTP support */
#ifndef LIBXML_HTTP_ENABLED
#define XMLSEC_NO_HTTP  1
#endif /* LIBXML_HTTP_ENABLED */

#ifndef LIBXML_FTP_ENABLED
#define XMLSEC_NO_FTP  1
#endif /* LIBXML_FTP_ENABLED */

#ifndef XMLSEC_NO_HTTP
#include <libxml/nanohttp.h>
#endif /* XMLSEC_NO_HTTP */

#ifndef XMLSEC_NO_FTP
#include <libxml/nanoftp.h>
#endif /* XMLSEC_NO_FTP */

#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>
#include <xmlsec/private/transforms.h>
#include <xmlsec/private/transforms_ctx.h>
#include <xmlsec/io.h>
#include <xmlsec/errors.h>
#include <xmlsec/private.h>
#include <xmlsec/xmltree.h>

#include "cast_helpers.h"
#include "io_helpers.h"

/******************************************************************************
 *
 * Input I/O callback sets
 *
 *****************************************************************************/
typedef struct _xmlSecIOCallback {
    xmlInputMatchCallback matchcallback;
    xmlInputOpenCallback opencallback;
    xmlInputReadCallback readcallback;
    xmlInputCloseCallback closecallback;
} xmlSecIOCallback, *xmlSecIOCallbackPtr;

static xmlSecIOCallbackPtr      xmlSecIOCallbackCreate  (xmlInputMatchCallback matchFunc,
                                                         xmlInputOpenCallback openFunc,
                                                         xmlInputReadCallback readFunc,
                                                         xmlInputCloseCallback closeFunc);
static void                     xmlSecIOCallbackDestroy (void *callbacks);

static xmlSecIOCallbackPtr
xmlSecIOCallbackCreate(xmlInputMatchCallback matchFunc, xmlInputOpenCallback openFunc,
                       xmlInputReadCallback readFunc, xmlInputCloseCallback closeFunc) {
    xmlSecIOCallbackPtr callbacks;

    xmlSecAssert2(matchFunc != NULL, NULL);
    xmlSecAssert2(openFunc != NULL, NULL);
    xmlSecAssert2(readFunc != NULL, NULL);
    xmlSecAssert2(closeFunc != NULL, NULL);

    /* Allocate a new xmlSecIOCallback and fill the fields. */
    callbacks = (xmlSecIOCallbackPtr)xmlMalloc(sizeof(xmlSecIOCallback));
    if(callbacks == NULL) {
        xmlSecMallocError(sizeof(xmlSecIOCallback), NULL);
        return(NULL);
    }
    memset(callbacks, 0, sizeof(xmlSecIOCallback));

    callbacks->matchcallback = matchFunc;
    callbacks->opencallback  = openFunc;
    callbacks->readcallback  = readFunc;
    callbacks->closecallback = closeFunc;

    return(callbacks);
}

static void
xmlSecIOCallbackDestroy(void* callbacks) {
    xmlSecAssert(callbacks != NULL);

    memset(callbacks, 0, sizeof(xmlSecIOCallback));
    xmlFree(callbacks);
}

/******************************************************************************
 *
 * Input I/O callback list
 *
 *****************************************************************************/
static xmlSecPtrListKlass xmlSecIOCallbackPtrListKlass = {
    BAD_CAST "io-callbacks-list",
    NULL,                       /* xmlSecPtrDuplicateItemMethod duplicateItem; */
    xmlSecIOCallbackDestroy,    /* xmlSecPtrDestroyItemMethod destroyItem; */
    NULL,                       /* xmlSecPtrDebugDumpItemMethod debugDumpItem; */
    NULL                        /* xmlSecPtrDebugDumpItemMethod debugXmlDumpItem; */
};

#define xmlSecIOCallbackPtrListId       xmlSecIOCallbackPtrListGetKlass()
static xmlSecPtrListId                  xmlSecIOCallbackPtrListGetKlass (void);
static xmlSecIOCallbackPtr              xmlSecIOCallbackPtrListFind     (xmlSecPtrListPtr list,
                                                                         const char* uri);

/**
 * @brief The IO callback list klass.
 * @return IO callback list id.
 */
static xmlSecPtrListId
xmlSecIOCallbackPtrListGetKlass(void) {
    return(&xmlSecIOCallbackPtrListKlass);
}

static xmlSecIOCallbackPtr
xmlSecIOCallbackPtrListFind(xmlSecPtrListPtr list, const char* uri) {
    xmlSecIOCallbackPtr callbacks;
    xmlSecSize i, size;

    xmlSecAssert2(xmlSecPtrListCheckId(list, xmlSecIOCallbackPtrListId), NULL);
    xmlSecAssert2(uri != NULL, NULL);

    /* Search from the end of the list to ensure the newly added entries are picked up first */
    size = xmlSecPtrListGetSize(list);
    for(i = size; i > 0; --i) {
        callbacks = (xmlSecIOCallbackPtr)xmlSecPtrListGetItem(list, i - 1);
        xmlSecAssert2(callbacks != NULL, NULL);
        xmlSecAssert2(callbacks->matchcallback != NULL, NULL);

        if((callbacks->matchcallback(uri)) != 0) {
            return(callbacks);
        }
    }
    return(NULL);
}

static xmlSecPtrList xmlSecAllIOCallbacks;

/**
 * @brief Initializes the IO subsystem.
 * @details The IO initialization (called from #xmlSecInit function).
 * Applications should not call this function directly.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecIOInit(void) {
    int ret;

    ret = xmlSecPtrListInitialize(&xmlSecAllIOCallbacks, xmlSecIOCallbackPtrListId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListInitialize", NULL);
        return(-1);
    }

#ifndef XMLSEC_NO_FTP
    xmlNanoFTPInit();
#endif /* XMLSEC_NO_FTP */

#ifndef XMLSEC_NO_HTTP
    xmlNanoHTTPInit();
#endif /* XMLSEC_NO_HTTP */

    ret = xmlSecIORegisterDefaultCallbacks();
    if(ret < 0) {
        xmlSecInternalError("xmlSecIORegisterDefaultCallbacks", NULL);
        /* roll back the partially-initialized state (callback list, nanoFTP/nanoHTTP) */
        xmlSecIOShutdown();
        return(-1);
    }

    return(0);
}

/**
 * @brief Shuts down the IO subsystem.
 * @details The IO cleanup (called from #xmlSecShutdown function).
 * Applications should not call this function directly.
 *
 * Note: this function is not thread safe: it frees the global callback table
 * and must not be called while another thread is looking up a handler
 * (e.g. inside #xmlSecTransformInputURIOpen) or is using the IO subsystem.
 */
void
xmlSecIOShutdown(void) {

#ifndef XMLSEC_NO_HTTP
    xmlNanoHTTPCleanup();
#endif /* XMLSEC_NO_HTTP */

#ifndef XMLSEC_NO_FTP
    xmlNanoFTPCleanup();
#endif /* XMLSEC_NO_FTP */

    if(xmlSecPtrListIsValid(&xmlSecAllIOCallbacks)) {
        xmlSecPtrListFinalize(&xmlSecAllIOCallbacks);
    }
}

/**
 * @brief Clears all input callbacks.
 * @details Clears the entire input callback table. This includes the
 * compiled-in I/O.
 *
 * Note: this function is not thread safe: it frees the items of the global
 * callback table and must not be called while another thread is looking up a
 * handler (e.g. inside #xmlSecTransformInputURIOpen) or is using a callback
 * set obtained from the table.
 */
void
xmlSecIOCleanupCallbacks(void) {
    if(xmlSecPtrListIsValid(&xmlSecAllIOCallbacks)) {
        xmlSecPtrListClear(&xmlSecAllIOCallbacks);
    }
}

/**
 * @brief Registers I/O callbacks for parser input.
 * @details Registers a new set of I/O callbacks for handling parser input.
 * All four callbacks are required: the call fails if any of them is NULL.
 * @param matchFunc the protocol match callback (required).
 * @param openFunc the open stream callback (required).
 * @param readFunc the read from stream callback (required).
 * @param closeFunc the close stream callback (required).
 *
 * Note: this function is not thread safe: it appends to the global callback
 * table and must not be called while another thread is looking up a handler
 * (e.g. inside #xmlSecTransformInputURIOpen).
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecIORegisterCallbacks(
    xmlInputMatchCallback matchFunc,
    xmlInputOpenCallback openFunc,
    xmlInputReadCallback readFunc,
    xmlInputCloseCallback closeFunc
) {
    xmlSecIOCallbackPtr callbacks;
    int ret;

    xmlSecAssert2(matchFunc != NULL, -1);
    xmlSecAssert2(openFunc != NULL, -1);
    xmlSecAssert2(readFunc != NULL, -1);
    xmlSecAssert2(closeFunc != NULL, -1);

    callbacks = xmlSecIOCallbackCreate(matchFunc, openFunc, readFunc, closeFunc);
    if(callbacks == NULL) {
        xmlSecInternalError("xmlSecIOCallbackCreate", NULL);
        return(-1);
    }

    ret = xmlSecPtrListAdd(&xmlSecAllIOCallbacks, callbacks);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListAdd", NULL);
        xmlSecIOCallbackDestroy(callbacks);
        return(-1);
    }
    return(0);
}

/******************************************************************************
 *
 * File uri helpers
 *
 * Note: these helpers are not guarded by XMLSEC_NO_FILES because they are
 * pure uri string checks (they do not touch the file system):
 * xmlSecIOFileIsLocalUri() is used by xmlSecTransformUriTypeCheck() even in
 * builds without the file I/O.
 *
 *****************************************************************************/

/* Locale-independent ASCII checks for the RFC 3986 scheme scanner below: the
 * locale-aware isalpha()/isdigit() macros could classify bytes >= 0x80 as
 * alphabetic in a non-C locale and misread a UTF-8 path as having a scheme
 * (the RFC 3986 scheme characters are pure ASCII). */
static inline int
xmlSecIOUriIsAsciiAlpha(xmlChar ch) {
    return(((ch >= 'a') && (ch <= 'z')) || ((ch >= 'A') && (ch <= 'Z')));
}

static inline int
xmlSecIOUriIsAsciiDigit(xmlChar ch) {
    return((ch >= '0') && (ch <= '9'));
}

/**
 * @brief Checks if @p uri starts with a URI scheme.
 * @details Checks if @p uri starts with a URI scheme as defined by RFC 3986:
 * ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":". On Windows, a single letter
 * followed by a colon is not reported as a scheme: it is a Windows drive
 * letter (e.g. "C:/file.xml"), which the file I/O callback opens as a local
 * file name.
 * @param uri the uri for checking (must not be NULL).
 *
 * @return 1 if @p uri starts with a scheme, 0 if not.
 */
static int
xmlSecIOUriHasScheme(const xmlChar* uri) {
    xmlSecSize ii;
    unsigned char ch;

    xmlSecAssert2(uri != NULL, 0);

    /* a scheme always starts with a letter */
    if(xmlSecIOUriIsAsciiAlpha(uri[0]) == 0) {
        return(0);
    }

    for(ii = 1; (uri[ii] != '\0'); ++ii) {
        ch = uri[ii];
        if(ch == ':') {
#if defined(XMLSEC_WINDOWS)
            /* a single letter is a Windows drive letter path (e.g. "C:/file.xml"), otherwise it is a scheme */
            return((ii > 1) ? 1 : 0);
#else /* defined(XMLSEC_WINDOWS) */
            /* on all other platforms, single letter schemes are supported (e.g. "a:foo") */
            return(1);
#endif /* defined(XMLSEC_WINDOWS) */
        } else if((xmlSecIOUriIsAsciiAlpha(ch) == 0) && (xmlSecIOUriIsAsciiDigit(ch) == 0) && (ch != '+') && (ch != '-') && (ch != '.')) {
            /* not a scheme character: there is no scheme */
            return(0);
        }
    }

    /* no scheme colon found: there is no scheme */
    return(0);
}

#ifdef XMLSEC_WINDOWS

/* escaping a string converts one char to at most 3 characters ("%XX");
 * for UNC check we need 2 characters (i.e. at most 6 characters in
 * the escaped form); let's take 8 to be safe */
#define XMLSEC_WINDOWS_UNC_PREFIX_CHECK_LEN     8

/* On Windows a path that begins with two separator characters (in any
 * combination of "/" and "\") can be resolved to a UNC network share
 * (e.g. \\attacker.example\share) and trigger an outbound SMB connection
 * authenticated with the credentials of the verifying process, even when
 * the application deliberately allows local uris only. Do not treat such
 * paths as local files; the caller treats them as remote paths that the
 * file I/O callback can still open (fopen() resolves the UNC path).
 * On all other platforms a leading "//" or "\\" is an ordinary local
 * path (a backslash is a regular file name character on Unix), so
 * such paths are accepted there.
 * Returns 1 if UNC, 0 otherwise, or a negative value if an error occurs.
 */
static int
xmlSecIOUriIsWindowsUNC(const xmlChar* uri) {
    char unescaped[XMLSEC_WINDOWS_UNC_PREFIX_CHECK_LEN + 1]; /* extra character for \0 */
    int len;

    xmlSecAssert2(uri != NULL, -1);

    /* we don't need the full URI, just the first few characters to check for UNC */
    len = xmlStrlen(uri);
    if((len <= 0) && ((*uri) != '\0')) {
        /* xmlStrlen returns 0 for strings longer than INT_MAX */
        xmlSecInvalidDataError("URI is too long", NULL);
        return(-1);
    }

    if(len >= XMLSEC_WINDOWS_UNC_PREFIX_CHECK_LEN) {
        len = XMLSEC_WINDOWS_UNC_PREFIX_CHECK_LEN;
    }
    if(xmlURIUnescapeString((const char*)uri, len, unescaped) == NULL) {
        xmlSecXmlError("xmlURIUnescapeString", NULL);
        return(-1);
    }

    /* check for Windows UNC path like "//..." or "\\.." or "\/..." or "/\..." */
    if((unescaped[0] != '/') && (unescaped[0] != '\\')) {
        /* the first char is not \ or /  so not UNC */
        return(0);
    }
    if((unescaped[1] != '/') && (unescaped[1] != '\\')) {
        /* the second char is not \ or /  so not UNC */
        return(0);
    }

    /* if we reached here, the first two characters are \ or /, so this is a UNC path */
    return(1);
}

#endif /* XMLSEC_WINDOWS */

/* Parses a "file:" uri per RFC 8089 (which updates the file scheme definition
 * in RFC 1738 using the RFC 3986 generic syntax):
 *
 *   file-URI       = file-scheme ":" file-hier-part
 *   file-hier-part = ( "//" auth-path ) / local-path
 *   auth-path      = [ file-auth ] path-absolute
 *   local-path     = path-absolute
 *   file-auth      = "localhost" / host
 *
 * @return 0 if @p uri does not start with the "file:" scheme, 1 if @p uri is
 * a local file uri (no authority or the "localhost" authority; RFC 8089
 * section 3), 2 if it is a remote file uri (any other authority names the
 * host the file lives on; RFC 8089 section 3), or a negative value if it is
 * a local file uri without a local path ("file://" or "file://localhost":
 * there is no local path to open).
 * @p path is set to the percent-encoded path portion of @p uri; it points
 * into @p uri and must not be freed:
 * - for a local uri, @p path is the local path portion (path-absolute, except
 *   for the non-standard rootless "file:path" form which has no leading "/";
 *   see xmlSecIOFileExtractFilename());
 * - for a remote uri, @p path is the "//host/path" portion, which on Windows
 *   is a UNC path that fopen() can still resolve.
 */
static int
xmlSecIOFileParseUri(const xmlChar* uri, const xmlChar** path) {
    const xmlChar* p;
    const xmlChar* auth;

    xmlSecAssert2(uri != NULL, -1);
    xmlSecAssert2(path != NULL, -1);

    (*path) = NULL;

    /* the scheme is case-insensitive (RFC 3986 section 3.1) */
    if(xmlStrncasecmp(uri, BAD_CAST "file:", 5) != 0) {
        return(0);
    }
    p = uri + 5;

    if((p[0] == '/') && (p[1] == '/')) {
        /* the authority is present: it ends at the next "/" or at the end of
         * the uri (RFC 3986 section 3.2) */
        auth = p + 2;

        /* an empty authority followed by a path ("file:///path") or the
         * "localhost" authority ("file://localhost/path"): a local file uri
         * (RFC 8089 sections 2 and 3) */
        if((*auth) == '/') {
            (*path) = auth; /* keep the leading "/" for the path */
            return(1);
        } else if(xmlStrncasecmp(auth, BAD_CAST "localhost/", 10) == 0) {
            (*path) = auth + 9; /* keep the leading "/" for the path */
            return(1);
        } else if(((*auth) == '\0') || (xmlStrcasecmp(auth, BAD_CAST "localhost") == 0)) {
            /* an empty authority without a path ("file://") or the "localhost"
             * authority without a path ("file://localhost"): there is no local
             * path to open, this is an error */
            xmlSecInvalidDataError("empty local path for a local file uri", NULL);
            return(-1);
        }

        /* any other authority names a remote host */
        (*path) = p;
        return(2);
    }

    if(p[0] == '/') {
        /* "file:/path": the minimal local form (RFC 8089 section 2) */
        (*path) = p;
        return(1);
    }

    /* the rootless "file:path" form: not valid per RFC 8089 (the file path
     * must be absolute); treat it as a local uri, the path is resolved as
     * a relative one (see xmlSecIOFileExtractFilename()) */
    (*path) = p;
    return(1);
}

/**
 * @brief Checks if the given uri is dereferenced to a local file by the compiled-in
 * file I/O callback.
 * @details The file I/O callback dereferences a uri if it has no scheme (a relative
 * reference or a plain path such as "../secret.xml" or "/etc/passwd"), which is
 * handed to fopen() as-is, or if it has the "file" scheme and is a local file uri
 * per RFC 8089: a uri with no authority ("file:///path" or "file:/path"), with the
 * "localhost" authority ("file://localhost/path"; the scheme and the authority are
 * matched case-insensitively), or in the non-standard rootless form ("file:path",
 * which is not valid per RFC 8089 but is treated as a relative local path; see
 * #xmlSecIOFileExtractFilename()).
 * A "file" uri with any other authority ("file://host/path") names a file on a
 * remote host (RFC 8089 section 3) and is not dereferenced to a local file.
 * A "file" uri that names a local host but has no local path ("file://" or
 * "file://localhost") is an error: there is no local path to open.
 * Uris with any other scheme (e.g. "http:") are considered remote and are not
 * dereferenced by the file I/O callback either.
 * On Windows a path that begins with two path separator characters (in any combination of
 * "/" and "\") is not considered local either: Win32 path handling can resolve such
 * a path to a UNC network share (e.g. \\attacker.example\share) and trigger
 * an outbound connection, so such uris are not dereferenced to a local file
 * (file I/O callback can still open such uris: they are remote, but fopen()
 * resolves the UNC path). This also covers "file:////host/path" (an empty
 * authority with a UNC path); "file://host/path" is remote on all platforms
 * and, on Windows, its "//host/path" portion is such a UNC path.
 *
 * @param uri the uri for checking (must not be NULL).
 * @param out the optional output parameter that will hold the file path if this
 * uri can be opened by the file I/O callback. For a uri with no scheme
 * this is @p uri itself and it is used as the file name verbatim.
 * For a "file:" uri this is the path portion of @p uri: it points into @p uri
 * and is still percent-encoded, so it is not a path that can be passed to
 * fopen(); use #xmlSecIOFileExtractFilename() to get the file name to open.
 * It is set to NULL if the uri can not be opened by the file I/O callback
 * (e.g. a "file://host/path" uri on a non-Windows platform).
 *
 * @return 1 if the file I/O callback dereferences @p uri to a local file,
 * 0 otherwise, or a negative value if an error occurs.
 */
int
xmlSecIOFileIsLocalUri(const xmlChar* uri, const xmlChar** out) {
    const xmlChar* path = NULL;
    int ret;
    xmlSecAssert2(uri != NULL, -1);

    if(out != NULL) {
        (*out) = NULL;
    }

    if(xmlSecIOUriHasScheme(uri) != 0) {
        /* check if this is a file scheme uri and extract its path portion */
        ret = xmlSecIOFileParseUri(uri, &path);
        if(ret < 0) {
            xmlSecInternalError("xmlSecIOFileParseUri", NULL);
            return(-1);
        } else if(ret == 0) {
            /* this is a uri with a non-file scheme, so it is not local */
            return(0);
        } else if(ret != 1) {
            /* a "file:" uri with a non-localhost authority names a file on a
             * remote host (RFC 8089 section 3); on Windows the "//host/path"
             * portion is a UNC path the file I/O callback can still open */
#ifdef XMLSEC_WINDOWS
            if(out != NULL) {
                (*out) = path;
            }
#endif /* XMLSEC_WINDOWS */
            return(0);
        }
    } else {
        /* no scheme: a plain path (a relative reference or an absolute path) */
        path = uri;
    }

    /* check the local path for Windows UNC */
#ifdef XMLSEC_WINDOWS
    ret = xmlSecIOUriIsWindowsUNC(path);
    if(ret < 0) {
        xmlSecInternalError("xmlSecIOUriIsWindowsUNC", NULL);
        return(-1);
    }
    if(ret == 1) {
        /* this is a Windows UNC path, treat it as remote but one we can still open */
        if(out != NULL) {
            (*out) = path;
        }
        return(0);
    }
#endif /* XMLSEC_WINDOWS */

    /* success: the uri is local */
    if(out != NULL) {
        (*out) = path;
    }
    return(1);
}

#ifndef XMLSEC_NO_FILES
/******************************************************************************
 *
 * File I/O
 *
 *****************************************************************************/
/**
 * @brief Extracts the local file name from a file uri.
 * @details Strips the "file:" scheme prefix (case-insensitively) per RFC 8089
 * and percent-decodes the remaining path exactly once. The rootless
 * "file:path" form (not valid per RFC 8089, the file path must be absolute)
 * is treated as a relative path. On Windows a leading
 * slash is ignored before a drive letter (e.g. "file:///C:/file.txt" becomes
 * "C:/file.txt").
 * @param filename the uri or plain file name to process (must not be NULL).
 * @param out the output parameter; set to the newly allocated decoded path
 * (the caller must free it with xmlFree()) for "file:" uris, or to NULL if
 * @p filename has no "file:" scheme and should be handed to fopen() as-is.
 *
 * @return 0 on success or a negative value otherwise.
 */
static int
xmlSecIOFileExtractFilename(const char * filename, char** out) {
    const xmlChar* escaped = NULL;
    char* unescaped = NULL;
    int ii;
    int ret;
#ifdef XMLSEC_WINDOWS
    int len;
#endif /* XMLSEC_WINDOWS */

    xmlSecAssert2(filename != NULL, -1);
    xmlSecAssert2(out != NULL, -1);

    ret = xmlSecIOFileIsLocalUri(BAD_CAST filename, &escaped);
    if(ret < 0) {
        xmlSecInternalError("xmlSecIOFileIsLocalUri", NULL);
        return(-1);
    }

    /* the escaped path returned by xmlSecIOFileIsLocalUri determines if we can open
     * this path or not */
    if(escaped == NULL) {
        /* we probably can't open this as a local file, hope for the best */
        (*out) = NULL;
        return(0);
    } else if(escaped == BAD_CAST filename) {
        /* filename doesn't have a local file URI scheme then we will use it as-is
         * without unescaping (see xmlSecTransformInputURIOpen) */
        (*out) = NULL;
        return(0);
    }

#ifdef XMLSEC_WINDOWS
    /* Ignore the leading slash, as in file:///C:/file.txt */
    len = xmlStrlen(escaped);
    if((len <= 0) && ((*escaped) != '\0')) {
        /* xmlStrlen returns 0 for strings longer than INT_MAX */
        xmlSecInvalidDataError("URI is too long", NULL);
        return(-1);
    }
    if(len >= 4) {
        if((escaped[0] == '/') && (xmlSecIOUriIsAsciiAlpha(escaped[1]) == 1) && (escaped[2] == ':') && ((escaped[3] == '/') || (escaped[3] == '\\'))) {
            escaped += 1;
        }
    }
#endif /* XMLSEC_WINDOWS */

    /* A percent encoded NULL ("%00") makes the decoded path shorter than the path
     * that was requested: fopen() stops at the embedded NULL and a different file
     * would be opened. Reject such a uri instead. Note that the escaped path is a
     * NULL terminated string, so "%00" is the only way the decoded path can get an
     * embedded NULL character. */
    for(ii = 0; escaped[ii] != '\0'; ++ii) {
        if((escaped[ii] == '%') && (escaped[ii + 1] == '0') && (escaped[ii + 2] == '0')) {
            xmlSecInvalidDataError("file uri contains a percent encoded NULL character", NULL);
            (*out) = NULL;
            return(-1);
        }
    }
    unescaped = xmlURIUnescapeString((const char*)escaped, 0, NULL);
    if (unescaped == NULL) {
        xmlSecXmlError("xmlURIUnescapeString", NULL);
        (*out) = NULL;
        return(-1);
    }

    /* done */
    (*out) = unescaped;
    return(0);
}


/*
 * This handler is consulted last, so if it matched everything then any uri that was
 * not handled by a more specific handler would be passed to fopen() verbatim. This is
 * why the handler matches only uris that can be opened by fopen(): local file uris and
 * plain paths on all platforms, plus (on Windows only) remote file uris and UNC paths
 * that fopen() resolves; a uri with a scheme that has no handler is rejected instead
 * of being opened.
 *
 * Returns 1 if the handler can handle the given filename, 0 otherwise.
 */
static int
xmlSecIOFileMatch(char const* filename) {
    const xmlChar* path = NULL;
    int ret;

    xmlSecAssert2(filename != NULL, 0);

    ret = xmlSecIOFileIsLocalUri(BAD_CAST filename, &path);
    if(ret < 0) {
        xmlSecInternalError("xmlSecIOFileIsLocalUri", NULL);
        return(0);
    }
    if(path == NULL) {
        return(0);
    }
    return(1);
}

static void*
xmlSecIOFileOpen(char const* filename) {
    char* tmp = NULL;
    FILE* fd = NULL;
    int ret;

    xmlSecAssert2(filename != NULL, NULL);

    /* extract the filename */
    ret = xmlSecIOFileExtractFilename(filename, &tmp);
    if (ret < 0) {
        xmlSecInternalError("xmlSecIOFileExtractFilename", NULL);
        return(NULL);
    }
    if (tmp != NULL) {
        filename = tmp;
    }

    /* open file; Note: on failure the xmlSecIOError() calls below log
     * the (percent-decoded) filename verbatim, so a local path carrying
     * key material (e.g. a private key file) can end up in application
     * error logs. This matches the raw URI logging in
     * xmlSecTransformInputURIOpen() (see the comment there): the right
     * fix is a shared URI/path-redacting error helper, not a local one. */
    /* Note: the secure CRT functions (_wfopen_s()/fopen_s() and
     * errno_t) are available on MSVC and MinGW only: Cygwin's libc does not
     * implement the Microsoft/Annex-K secure CRT, so Cygwin builds (for which
     * XMLSEC_WINDOWS is also defined, see include/xmlsec/exports.h) fall
     * through to the plain fopen() branch below */
#if defined(XMLSEC_WINDOWS) && defined(UNICODE) && !defined(__CYGWIN__)
    {
        LPTSTR wpath;
        errno_t err;

        wpath = xmlSecWin32ConvertUtf8ToTstr(BAD_CAST filename);
        if (wpath == NULL) {
            xmlSecInternalError("xmlSecWin32ConvertUtf8ToTstr", NULL);
            xmlFree(tmp);
            return(NULL);
        }
        err = _wfopen_s(&fd, wpath, L"rb");
        if ((err != 0) || (fd == NULL)) {
            xmlSecIOError("_wfopen_s", filename, NULL);
            xmlFree(wpath);
            xmlFree(tmp);
            return(NULL);
        }
        xmlFree(wpath);
    }
#elif defined(XMLSEC_WINDOWS) && !defined(__CYGWIN__)
    {
        errno_t err;
        err = fopen_s(&fd, filename, "rb");
        if ((err != 0) || (fd == NULL)) {
            xmlSecIOError("fopen_s", filename, NULL);
            xmlFree(tmp);
            return(NULL);
        }
    }
#else /* non-Windows or Cygwin builds */
    fd = fopen(filename, "rb");
    if (fd == NULL) {
        xmlSecIOError("fopen", filename, NULL);
        xmlFree(tmp);
        return(NULL);
    }
#endif /* defined(XMLSEC_WINDOWS) && defined(UNICODE) && !defined(__CYGWIN__) */

    /* done */
    xmlFree(tmp);
    return(fd);
}

static int
xmlSecIOFileRead(void* context, char* buffer, int len) {
    FILE* fd = (FILE*)context;
    size_t szLen, szBytes;
    int res;

    xmlSecAssert2(fd != NULL, -1);
    xmlSecAssert2(buffer != NULL, -1);

    XMLSEC_SAFE_CAST_INT_TO_SIZE(len, szLen, return(-1), NULL);

    szBytes = fread(buffer, 1, szLen, fd);
    if ((szBytes < szLen) && (ferror(fd))) {
        xmlSecOtherError(XMLSEC_ERRORS_R_IO_FAILED, NULL, "fread failed");
        return(-1);
    }

    XMLSEC_SAFE_CAST_SIZE_TO_INT(szBytes, res, return(-1), NULL);
    return(res);
}

static int
xmlSecIOFileClose(void* context) {
    FILE* fd = (FILE*)context;
    int ret;

    xmlSecAssert2(fd != NULL, -1);

    ret = fclose(fd);
    if (ret != 0) {
        xmlSecIOError("fclose", NULL, NULL);
        return(-1);
    }
    return(0);
}
#endif /* XMLSEC_NO_FILES */

/**
 * @brief Registers the default compiled-in I/O handlers.
 * @details Registers the file, http and ftp callback sets (the ones enabled
 * at build time). If one of the registrations fails, the callback sets
 * registered before the failure remain in the callback table; the caller
 * can clear them by invoking #xmlSecIOCleanupCallbacks. Note that
 * #xmlSecIOInit (which calls this function) rolls back the partially
 * initialized state on failure, so only direct callers of this function
 * are affected by a partial registration.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecIORegisterDefaultCallbacks(void) {
    int ret = 0;

#ifndef XMLSEC_NO_FILES
    /* Callbacks added later are picked up first */
    ret = xmlSecIORegisterCallbacks(
        xmlSecIOFileMatch,
        xmlSecIOFileOpen,
        xmlSecIOFileRead,
        xmlSecIOFileClose
    );
    if(ret < 0) {
        xmlSecInternalError("xmlSecIORegisterCallbacks(file)", NULL);
        return(-1);
    }
#endif /* XMLSEC_NO_FILES */

#ifndef XMLSEC_NO_HTTP
    ret = xmlSecIORegisterCallbacks(
        xmlIOHTTPMatch,
        xmlIOHTTPOpen,
        xmlIOHTTPRead,
        xmlIOHTTPClose
    );
    if(ret < 0) {
        xmlSecInternalError("xmlSecIORegisterCallbacks(http)", NULL);
        return(-1);
    }
#endif /* XMLSEC_NO_HTTP */

#ifndef XMLSEC_NO_FTP
    ret = xmlSecIORegisterCallbacks(
        xmlIOFTPMatch,
        xmlIOFTPOpen,
        xmlIOFTPRead,
        xmlIOFTPClose
    );
    if(ret < 0) {
        xmlSecInternalError("xmlSecIORegisterCallbacks(ftp)", NULL);
        return(-1);
    }
#endif /* XMLSEC_NO_FTP */

    /* ret can be unused here if all of the above is disabled */
    XMLSEC_UNREFERENCED(ret);

    /* done */
    return(0);
}

/******************************************************************************
 *
 * Input URI Transform
 *
 * xmlSecTransform + xmlSecInputURICtx
 *
 *****************************************************************************/
typedef struct _xmlSecInputURICtx                               xmlSecInputURICtx,
                                                                *xmlSecInputURICtxPtr;
struct _xmlSecInputURICtx {
    xmlSecIOCallbackPtr         clbks;
    void*                       clbksCtx;
    xmlSecSize                  totalReadSize;    /* the total number of bytes read from the uri so far */
};

XMLSEC_TRANSFORM_DECLARE(InputUri, xmlSecInputURICtx)
#define xmlSecInputUriSize XMLSEC_TRANSFORM_SIZE(InputUri)

static int              xmlSecTransformInputURIInitialize       (xmlSecTransformPtr transform);
static void             xmlSecTransformInputURIFinalize         (xmlSecTransformPtr transform);
static int              xmlSecTransformInputURIPopBin           (xmlSecTransformPtr transform,
                                                                 xmlSecByte* data,
                                                                 xmlSecSize maxDataSize,
                                                                 xmlSecSize* dataSize,
                                                                 xmlSecTransformCtxPtr transformCtx);

static xmlSecTransformKlass xmlSecTransformInputURIKlass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecInputUriSize,                         /* xmlSecSize objSize */

    BAD_CAST "input-uri",                       /* const xmlChar* name; */
    NULL,                                       /* const xmlChar* href; */
    0,                                          /* xmlSecTransformUsage usage; */

    xmlSecTransformInputURIInitialize,          /* xmlSecTransformInitializeMethod initialize; */
    xmlSecTransformInputURIFinalize,            /* xmlSecTransformFinalizeMethod finalize; */
    NULL,                                       /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    NULL,                                       /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    NULL,                                       /* xmlSecTransformSetKeyMethod setKey; */
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    NULL,                                       /* xmlSecTransformPushBinMethod pushBin; */
    xmlSecTransformInputURIPopBin,              /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */
    NULL,                                       /* xmlSecTransformExecuteMethod execute; */

    NULL,                                       /* void* reserved0; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief Gets the input URI transform klass.
 * @details The input uri transform klass. Reads binary data from a URI.
 * @return input URI transform id.
 */
xmlSecTransformId
xmlSecTransformInputURIGetKlass(void) {
    return(&xmlSecTransformInputURIKlass);
}

/**
 * @brief Opens the given @p uri for reading.
 * @param transform the pointer to IO transform.
 * @param uri the URL to open.
 *
 * Note: the @p uri is passed to the match and open callbacks as-is (without
 * percent-decoding), the open callback is responsible for interpreting the
 * URI. In particular, for "file:" URIs the built-in open callback percent-decodes
 * the path exactly once after stripping the "file:" prefix, and a file name
 * without a scheme is used as-is.
 *
 * Note: in case of failure, the transform is left in a well-defined
 * (unopened) state.
 *
 * Note: the transform keeps its own copy of the matched callback set, so
 * the global callback table may be cleared (#xmlSecIOCleanupCallbacks) or
 * the IO subsystem shut down (#xmlSecIOShutdown) while the transform is
 * open; the copy is freed by #xmlSecTransformInputURIClose.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformInputURIOpen(xmlSecTransformPtr transform, const xmlChar *uri) {
    xmlSecInputURICtxPtr ctx;
    xmlSecIOCallbackPtr callbacks;

    xmlSecAssert2(xmlSecTransformCheckId(transform, xmlSecTransformInputURIId), -1);
    xmlSecAssert2(uri != NULL, -1);

    ctx = xmlSecInputUriGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->clbks == NULL, -1);
    xmlSecAssert2(ctx->clbksCtx == NULL, -1);

    /*
     * Try to find one of the registered I/O callback sets that accepts that scheme.
     * Go in reverse to give precedence to user-defined handlers.
     *
     * The URI is passed to the match and open callbacks as-is (without
     * percent-decoding): the open callback is responsible for interpreting
     * it. The built-in file callback percent-decodes the path exactly once
     * after stripping the "file:" prefix (plain file names without a scheme
     * are used as-is), and the built-in http/ftp callbacks parse the raw URI
     * with xmlParseURI. Decoding the URI here as well would decode it twice:
     * "file:///a%252Fb" (a file literally named "a%2Fb") would end up opening
     * "a/b", and for http/ftp URIs a decoded "%23"/"%3F" would become a
     * fragment/query delimiter, so a different resource would be fetched.
     *
     * The raw uri is echoed into the error messages below and by
     * xmlSecIOError() in xmlSecIOFileOpen(): a uri carrying userinfo or a
     * query-string token ("http://user:pw@host/k?id=...") leaks credentials
     * into application error logs, and any local path (including keystore or
     * private key paths) is logged verbatim. The rest of the library logs uris
     * the same way (e.g. xmlSecTransformCtxSetUri() in transforms_ctx.c), so the
     * right fix is a shared uri-redacting helper in errors.h/errors.c (masking
     * the userinfo and query parts per RFC 3986 section 7.3) rather than a
     * local workaround here; that is a public-header and library-wide decision. */
    callbacks = xmlSecIOCallbackPtrListFind(&xmlSecAllIOCallbacks, (char*)uri);
    if(callbacks == NULL) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_IO_FAILED, xmlSecTransformGetName(transform),
            "no matching handler for URI='%s'", xmlSecErrorsSafeString(uri));
        return(-1);
    }
    xmlSecAssert2(callbacks->opencallback != NULL, -1);

    /* The xmlSecAllIOCallbacks list owns the original struct (it can be freed
     * by xmlSecIOCleanupCallbacks or xmlSecIOShutdown at any time), so the transform
     * keeps its own copy until it is closed. */
    ctx->clbks = (xmlSecIOCallbackPtr)xmlMalloc(sizeof(xmlSecIOCallback));
    if(ctx->clbks == NULL) {
        xmlSecMallocError(sizeof(xmlSecIOCallback), NULL);
        return(-1);
    }
    memcpy(ctx->clbks, callbacks, sizeof(xmlSecIOCallback));

    /* finally open the URI */
    ctx->clbksCtx = ctx->clbks->opencallback((char*)uri);
    if(ctx->clbksCtx == NULL) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_IO_FAILED, xmlSecTransformGetName(transform),
            "ctx->clbks->opencallback failed; uri='%s'", xmlSecErrorsSafeString(uri));
        xmlFree(ctx->clbks);
        ctx->clbks = NULL;
        return(-1);
    }

    /* start counting the bytes read from this uri */
    ctx->totalReadSize = 0;

    /* success */
    return(0);
}


/**
 * @brief Closes the given @p transform.
 * @details Closes the given @p transform and frees up resources.
 * Note: the transform's internal state (including the handle obtained from
 * the open callback) is always reset, even when the close callback fails, so
 * the handle becomes unreachable afterwards. For the built-in file handler
 * fclose() releases the stream even when it reports an error, so nothing
 * leaks there; for a custom close callback, whether it released the underlying
 * resource on failure is callback-specific and cannot be repaired afterwards.
 * @param transform the pointer to IO transform.
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformInputURIClose(xmlSecTransformPtr transform) {
    xmlSecInputURICtxPtr ctx;
    int res = 0;
    int ret;

    xmlSecAssert2(xmlSecTransformCheckId(transform, xmlSecTransformInputURIId), -1);

    ctx = xmlSecInputUriGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    /* close if still open and mark as closed */
    if((ctx->clbksCtx != NULL) && (ctx->clbks != NULL)) {
        xmlSecAssert2(ctx->clbks->closecallback != NULL, -1);

        ret = (ctx->clbks->closecallback)(ctx->clbksCtx);
        if(ret != 0) {
            xmlSecOtherError(XMLSEC_ERRORS_R_IO_FAILED, xmlSecTransformGetName(transform),
                "ctx->clbks->closecallback failed");
            res = -1;
            /* continue with cleanups */
        }
    }
    ctx->clbksCtx = NULL;
    ctx->totalReadSize = 0;

    /* free the copy of the callback set owned by the transform */
    if(ctx->clbks != NULL) {
        xmlFree(ctx->clbks);
        ctx->clbks = NULL;
    }

    /* done */
    return(res);
}

static int
xmlSecTransformInputURIInitialize(xmlSecTransformPtr transform) {
    xmlSecInputURICtxPtr ctx;

    xmlSecAssert2(xmlSecTransformCheckId(transform, xmlSecTransformInputURIId), -1);

    ctx = xmlSecInputUriGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    memset(ctx, 0, sizeof(xmlSecInputURICtx));
    return(0);
}

/* Note: xmlSecTransformInputURIClose() always resets the transform state (see its
 * docs), so a close failure only means the close callback itself failed to
 * release the (by then unreachable) resource; there is nothing an application
 * could clean up afterwards. */
static void
xmlSecTransformInputURIFinalize(xmlSecTransformPtr transform) {
    xmlSecInputURICtxPtr ctx;
    int ret;

    xmlSecAssert(xmlSecTransformCheckId(transform, xmlSecTransformInputURIId));

    ctx = xmlSecInputUriGetCtx(transform);
    xmlSecAssert(ctx != NULL);

    ret = xmlSecTransformInputURIClose(transform);
    if(ret < 0) {
        /* the close callback reported an error; xmlSecTransformInputURIClose()
         * has already dropped the handle and cleared both context fields (for
         * the built-in file handler fclose() releases the stream even when it
         * fails), so the early return below is safe and the final memset is
         * redundant */
        xmlSecInternalError2("xmlSecTransformInputURIClose",
                             xmlSecTransformGetName(transform),
                             "ret=%d", ret);
        return;
    }

    memset(ctx, 0, sizeof(xmlSecInputURICtx));
    return;
}

/* Note: the total number of bytes read from a uri is limited by
 * xmlSecTransformCtx::uriReadBytesLimit (see #xmlSecTransformCtxSetDefaultUriReadBytesLimit,
 * disabled by default) because xmlSecTransformPump() keeps calling this method until a read
 * returns 0 ("end of data"), so a uri naming an endless or blocking source ("/dev/zero",
 * "/dev/urandom", a fifo with no writer, a chunked or never-ending http response) would
 * otherwise make verification or decryption spin or block forever. */
static int
xmlSecTransformInputURIPopBin(
    xmlSecTransformPtr transform,
    xmlSecByte* data,
    xmlSecSize maxDataSize,
    xmlSecSize* dataSize,
    xmlSecTransformCtxPtr transformCtx
) {
    xmlSecInputURICtxPtr ctx;
    int maxDataLen;
    int ret;

    xmlSecAssert2(xmlSecTransformCheckId(transform, xmlSecTransformInputURIId), -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(dataSize != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    /* just in case */
    (*dataSize) = 0;

    ctx = xmlSecInputUriGetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    if((ctx->clbksCtx == NULL) || (ctx->clbks == NULL)) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_OPERATION, xmlSecTransformGetName(transform),
            "uri is not open");
        return(-1);
    }
    xmlSecAssert2(ctx->clbks->readcallback != NULL, -1);

    XMLSEC_SAFE_CAST_SIZE_TO_INT(maxDataSize, maxDataLen, return(-1), xmlSecTransformGetName(transform));
    ret = (ctx->clbks->readcallback)(ctx->clbksCtx, (char*)data, maxDataLen);
    if(ret < 0) {
        xmlSecInternalError("ctx->clbks->readcallback", xmlSecTransformGetName(transform));
        return(-1);
    }
    /* the readcallback must not report more bytes than the requested maxDataLen:
     * passing an oversized length down the transforms chain would risk an
     * out-of-bounds read (the callback may have already written beyond the
     * buffer, so reject instead of clamping) */
    if(((xmlSecSize)ret) > maxDataSize) {
        xmlSecInternalError3("ctx->clbks->readcallback", xmlSecTransformGetName(transform),
            "readcallback returned %d bytes which is more than the requested %d bytes",
            ret, maxDataLen);
        return(-1);
    }
    XMLSEC_SAFE_CAST_INT_TO_SIZE(ret, (*dataSize), return(-1), NULL);

    /* update the total number of bytes read from the uri; fail if adding
     * @p dataSize would overflow the counter (an overflow would require
     * reading more than XMLSEC_SIZE_MAX bytes) */
    if((*dataSize) > (XMLSEC_SIZE_MAX - ctx->totalReadSize)) {
        ctx->totalReadSize = XMLSEC_SIZE_MAX;
        xmlSecOtherError(XMLSEC_ERRORS_R_IO_FAILED, xmlSecTransformGetName(transform),
            "number of bytes read from uri exceeded the XMLSEC_SIZE_MAX");
        return(-1);
    }
    ctx->totalReadSize += (*dataSize);

    /* check the limit (if it is enabled); use > so that a resource whose total
     * size is exactly the limit is accepted */
    if((transformCtx->uriReadBytesLimit != 0) && (ctx->totalReadSize > transformCtx->uriReadBytesLimit)) {
        xmlSecOtherError3(XMLSEC_ERRORS_R_IO_FAILED, xmlSecTransformGetName(transform),
            "number of bytes read from uri=" XMLSEC_SIZE_FMT " at or above limit=" XMLSEC_SIZE_FMT,
            ctx->totalReadSize, transformCtx->uriReadBytesLimit);
        return(-1);
    }

    /* done */
    return(0);
}
