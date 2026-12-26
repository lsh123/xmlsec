/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_helpers
 * @brief Library initialization, shutdown, configuration, and other helper functions and macros.
 */
#include "globals.h"

#include <string.h>

#include <libxml/tree.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/private.h>
#include <xmlsec/keys.h>
#include <xmlsec/transforms.h>
#include <xmlsec/private/dl.h>
#include <xmlsec/io.h>
#include <xmlsec/errors.h>

#include "cast_helpers.h"

/* default external entity loader, pointer saved during xmlSecInit */
static xmlExternalEntityLoader xmlSecDefaultExternalEntityLoader = NULL;

/* xmlSecInit() completed successfully; guards xmlSecShutdown() from tearing
 * down global state that was never initialized (see xmlSecShutdown()) */
static int gXmlSecIsInitialized = 0;

/* new parser option XML_PARSE_NO_XXE available since 2.13.0 */
#if LIBXML_VERSION < 21300
/*
 * Custom external entity handler, denies all external loads except
 * the load of the initial document we're parsing. It relies on undocumented
 * LibXML2 behavior in the historical versions (<2.13.0). Newer LibXML2
 * versions use the documented / supported XML_PARSE_NO_XXE parser option.
 *
 * Limitation: the "initial document" detection below is a heuristic that libxml2
 * < 2.13 cannot make precise; it has two known limitations (XInclude fetches
 * are admitted and initial loads on reused parser contexts are rejected),
 * documented at the heuristic itself.
 */
static xmlParserInputPtr
xmlSecNoXxeExternalEntityLoader(
    const char *URL, const char *ID, xmlParserCtxtPtr ctxt) {
    if(ctxt == NULL) {
        xmlSecInternalError2("xmlSecNoXxeExternalEntityLoader", NULL,
                             "cannot tell whether the load of url='%s' is for the initial "
                             "document: the parser context is NULL",
                             xmlSecErrorsSafeString(URL));
        return(NULL);
    }
    /* Known limitation of this heuristic: libxml2 < 2.13 offers no hook or
     * signal that distinguishes the initial document load from other loads
     * that reach a fresh parser context, so the check both over-admits and
     * over-blocks:
     * - XInclude fetches bypass it: xmlXIncludeParseFile() and
     *   xmlXIncludeLoadTxt() create a fresh parser context and load every
     *   include through the global loader, so each XInclude target passes
     *   this check and is forwarded to the saved loader; an untrusted
     *   document processed with XInclude enabled can therefore pull
     *   arbitrary files or URLs on these libxml2 versions.
     * - Reused contexts over-block: xmlCtxtReset() does not reset
     *   input_id, so xmlCtxtReadFile() on a context that already parsed a
     *   document enters with input_id >= 2 and its legitimate initial load
     *   is rejected here (xmlCtxtReadMemory() and xmlCtxtReadIO() build the
     *   initial input directly and never reach this loader); the failure
     *   direction is fail-closed (spurious parse failures, not a bypass).
     * Blocking the XInclude fetches would require rejecting all loads
     * through contexts xmlsec did not create, which would break legitimate
     * initial loads; a correct fix is an admission state machine that tracks
     * the loads started by xmlsec itself, and that security-critical
     * redesign is deferred to a dedicated change. Note that on libxml2
     * >= 2.13 this loader is not installed at all and the documented
     * XML_PARSE_NO_XXE parser option is used instead.
     */
    if((ctxt->input == NULL) && (ctxt->input_id <= 1)) {
        if(xmlSecDefaultExternalEntityLoader == NULL) {
            xmlSecInternalError2("xmlSecNoXxeExternalEntityLoader", NULL,
                                 "no external entity loader was in effect when xmlSecInit() ran: "
                                 "the initial document url='%s' cannot be loaded; the application "
                                 "must not clear libxml2's global external entity loader before "
                                 "initializing xmlsec",
                                 xmlSecErrorsSafeString(URL));
            return(NULL);
        }
        return xmlSecDefaultExternalEntityLoader(URL, ID, ctxt);
    }
    xmlSecInternalError2("xmlSecNoXxeExternalEntityLoader", NULL,
                         "illegal external entity or DTD subset load='%s'",
                         xmlSecErrorsSafeString(URL));
    return(NULL);
}

#endif /* LIBXML_VERSION < 21300 */

/**
 * @brief Deprecated. Wrapper for xmlSetExternalEntityLoader.
 * @details Deprecated. Wrapper for xmlSetExternalEntityLoader.
 *
 * @param entityLoader the new entity resolver function, or NULL to restore the
 * loader that was in effect when the library was initialized (for builds using
 * libxml2 < 2.13 this also removes xmlsec's XXE protection for the whole
 * process)
 */
void
xmlSecSetExternalEntityLoader(xmlExternalEntityLoader entityLoader) {
    if(entityLoader != NULL) {
        xmlSetExternalEntityLoader(entityLoader);
    } else if(xmlSecDefaultExternalEntityLoader != NULL) {
        xmlSetExternalEntityLoader(xmlSecDefaultExternalEntityLoader);
    } else {
        /* log an error but ignore it (non-critical): there is nothing to restore,
         * because xmlSecInit() never saved a loader (xmlSecInit() was not called,
         * the library has already been shut down, or the application cleared
         * libxml2's global external entity loader before xmlSecInit() ran) */
        xmlSecOtherError(XMLSEC_ERRORS_R_XMLSEC_FAILED, NULL,
            "there is no saved external entity loader to restore: call xmlSecInit() "
            "before xmlSecSetExternalEntityLoader() and do not clear libxml2's global "
            "external entity loader before initializing xmlsec");
    }
}


/**
 * @brief Initializes XML Security Library.
 * @details Initializes XML Security Library. The dependent libraries
 * (LibXML and LibXSLT) must be initialized before calling this function.
 *
 * Not thread safe. Calling this function more than once per process is NOT allowed.
 * In case of failure, the library initialization state is undefined and the application
 * MUST abort the process or otherwise ensure that the library is not used.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecInit(void) {
    /* prevent double initialization (not reliable and not supported, just in case) */
    if(gXmlSecIsInitialized != 0) {
        return(0);
    }

    xmlSecErrorsInit();

    if(xmlSecIOInit() < 0) {
        xmlSecInternalError("xmlSecIOInit", NULL);
        return(-1);
    }

#ifndef XMLSEC_NO_CRYPTO_DYNAMIC_LOADING
    if(xmlSecCryptoDLInit() < 0) {
        xmlSecInternalError("xmlSecCryptoDLInit", NULL);
        return(-1);
    }
#endif /* XMLSEC_NO_CRYPTO_DYNAMIC_LOADING */

    if(xmlSecKeyDataIdsInit() < 0) {
        xmlSecInternalError("xmlSecKeyDataIdsInit", NULL);
        return(-1);
    }

    if(xmlSecTransformIdsInit() < 0) {
        xmlSecInternalError("xmlSecTransformIdsInit", NULL);
        return(-1);
    }

    /* save the default external entity loader: the save is done for all libxml2
     * versions because xmlSecSetExternalEntityLoader() uses the saved value on all
     * of them, while only the restore at shutdown (see xmlSecShutdown()) is
     * limited to libxml2 < 2.13: that is the only case where xmlSecInit()
     * replaces the global loader with its own XXE protection loader
     * and so has to undo it */
    if(xmlSecDefaultExternalEntityLoader == NULL) {
        xmlSecDefaultExternalEntityLoader = xmlGetExternalEntityLoader();
#if LIBXML_VERSION < 21300
        /* never save xmlsec's own XXE protection loader as the "default" */
        if(xmlSecDefaultExternalEntityLoader == xmlSecNoXxeExternalEntityLoader) {
            xmlSecDefaultExternalEntityLoader = NULL;
        }
#endif /* LIBXML_VERSION < 21300 */
    }

    /* libxml2 >= 2.13.0 provides the XML_PARSE_NO_XXE parser option, which is
     * included in xmlsec's default parser options mask (see src/parser.c);
     * for older libxml2 versions the external entity loader below is used
     * instead */
#if LIBXML_VERSION < 21300
    xmlSetExternalEntityLoader(xmlSecNoXxeExternalEntityLoader);
#endif /* LIBXML_VERSION < 21300 */

    /* success */
    gXmlSecIsInitialized = 1;
    return(0);
}

/**
 * @brief Cleans up the XML Security Library.
 * @details Cleans up the XML Security Library.
 *
 * Not thread safe. Calling this function more than once per process is NOT allowed.
 * In case of failure, the library initialization state is undefined and the application
 * MUST abort the process or otherwise ensure that the library is not used.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecShutdown(void) {
    int res = 0;

    /* prevent double shutdown (not reliable and not supported, just in case) */
    if(gXmlSecIsInitialized != 1) {
        return(0);
    }
    gXmlSecIsInitialized = 0;

    /* Reset the system errors callback first: the shutdown below may unload
     * dynamically loaded crypto back-end libraries that the callback can
     * point into, and the error messages reported by the remaining shutdown
     * steps must not go through a callback living in an unmapped library
     * (see xmlSecErrorsShutdown()) */
    xmlSecErrorsShutdown();

    xmlSecTransformIdsShutdown();
    xmlSecKeyDataIdsShutdown();

#ifndef XMLSEC_NO_CRYPTO_DYNAMIC_LOADING
    if(xmlSecCryptoDLShutdown() < 0) {
        xmlSecInternalError("xmlSecCryptoDLShutdown", NULL);
        res = -1;
    }
#endif /* XMLSEC_NO_CRYPTO_DYNAMIC_LOADING */

#if LIBXML_VERSION < 21300
    /* restore the original external entity loader: only libxml2 < 2.13 needs
     * it, because that is the only case where xmlSecInit() replaced the
     * global loader with xmlsec's XXE protection loader. LibXML2 doesn't
     * check for NULL for the external entity loader and there is no
     * way to restore the "default" LibXML2 loader either.
     * Restore it only if the global loader is still xmlsec's XXE protection
     * loader: the application may have installed its own loader after
     * xmlSecInit() (via xmlSetExternalEntityLoader() or
     * xmlSecSetExternalEntityLoader()), in which case that loader must be
     * left in place */
    if((xmlSecDefaultExternalEntityLoader != NULL) &&
       (xmlGetExternalEntityLoader() == xmlSecNoXxeExternalEntityLoader)) {
        xmlSetExternalEntityLoader(xmlSecDefaultExternalEntityLoader);
    }
#endif /* LIBXML_VERSION < 21300 */
    xmlSecDefaultExternalEntityLoader = NULL;

    xmlSecIOShutdown();
    return(res);
}

/**
 * @brief Gets the default crypto engine for the XML Security Library.
 * @details Gets the default crypto engine ("openssl", "nss", etc.) for the XML Security Library.
 *
 * @return the default crypto engine ("openssl", "nss", etc.).
 */
const xmlChar*
xmlSecGetDefaultCrypto(void) {
    return BAD_CAST XMLSEC_DEFAULT_CRYPTO;
}

/**
 * @brief Checks if the loaded xmlsec library version could be used.
 * @param major the major version number.
 * @param minor the minor version number.
 * @param subminor the subminor version number.
 * @param mode the version check mode.
 *
 * @return 1 if the loaded xmlsec library version is OK to use,
 * 0 if it is not.
 */
int
xmlSecCheckVersionExt(int major, int minor, int subminor, xmlSecCheckVersionMode mode) {
    /* we always want to have a match for major version number */
    if(major != XMLSEC_VERSION_MAJOR) {
        xmlSecOtherError3(XMLSEC_ERRORS_R_INVALID_VERSION, NULL,
                "library major version=%d;required major version=%d",
                XMLSEC_VERSION_MAJOR, major);
        return(0);
    }

    switch(mode) {
    case xmlSecCheckVersionExactMatch:
        if((minor != XMLSEC_VERSION_MINOR) || (subminor != XMLSEC_VERSION_SUBMINOR)) {
            xmlSecOtherError5(XMLSEC_ERRORS_R_INVALID_VERSION, NULL,
                    "mode=exact;library minor version=%d;required minor version=%d;library subminor version=%d;required subminor version=%d",
                    XMLSEC_VERSION_MINOR, minor, XMLSEC_VERSION_SUBMINOR, subminor);
            return(0);
        }
        break;
    case xmlSecCheckVersionABICompatible:
        if((minor < 0) || (subminor < 0)) {
            xmlSecOtherError3(XMLSEC_ERRORS_R_INVALID_VERSION, NULL,
                    "mode=abi compatible;negative version component is not allowed;minor version=%d;subminor version=%d",
                    minor, subminor);
            return(0);
        }
        if((minor > XMLSEC_VERSION_MINOR) || ((minor == XMLSEC_VERSION_MINOR) &&
                (subminor > XMLSEC_VERSION_SUBMINOR))) {
            xmlSecOtherError5(XMLSEC_ERRORS_R_INVALID_VERSION, NULL,
                    "mode=abi compatible;library minor version=%d;required minor version=%d;library subminor version=%d;required subminor version=%d",
                    XMLSEC_VERSION_MINOR, minor, XMLSEC_VERSION_SUBMINOR, subminor);
            return(0);
        }
        break;
    default:
        xmlSecUnsupportedEnumValueError("mode", mode, NULL);
        return(0);
    }

    return(1);
}

/**
 * @brief Calculates the length of the string.
 * @details Calculates the length of the string. A NULL string is treated
 * the same way as an empty string.
 * @param str the string (may be NULL).
 *
 * @return the length of the string or 0 if @p str is NULL.
 */
xmlSecSize
xmlSecStrlen(const xmlChar* str) {
    if(str == NULL) {
        return(0);
    }
    return(strlen((const char*)str));
}

/**
 * @brief Formats a string using a template and a fragment.
 * @details The function takes a template string and a fragment string, calculates the required
 * buffer size, and formats the resulting string into a newly allocated buffer.
 * @param tmpl the template string (must contain a single "%s" placeholder).
 * @param str the fragment string.
 *
 * @return a newly allocated string containing the formatted result, or NULL if an error occurs.
 * The caller is responsible for freeing the returned string.
 */
xmlChar *
xmlSecPrintfOneString(const xmlChar* tmpl, const xmlChar* str) {
    const xmlChar* insertionPoint;
    xmlSecSize insertionPointPos, templateSize, fragmentSize, size;
    xmlChar* buf;

    xmlSecAssert2(tmpl != NULL, NULL);
    xmlSecAssert2(str != NULL, NULL);

    insertionPoint = xmlStrstr(tmpl, (const xmlChar*)"%s");
    xmlSecAssert2(insertionPoint != NULL, NULL);
    XMLSEC_SAFE_CAST_PTRDIFF_TO_SIZE((insertionPoint - tmpl), insertionPointPos, return(NULL), NULL);

    /* exact size: the template minus the 2 chars of "%s", plus the fragment, plus the terminating NUL */
    templateSize = strlen((const char*)tmpl);
    fragmentSize = strlen((const char*)str);
    xmlSecAssert2(templateSize >= (insertionPointPos + 2), NULL);
    if(templateSize > (XMLSEC_SIZE_MAX - 1)) {
        xmlSecInvalidSizeMoreThanError("templateSize", (xmlSecSize)templateSize, (xmlSecSize)(XMLSEC_SIZE_MAX - 1), NULL);
        return(NULL);
    }
    if(fragmentSize > (XMLSEC_SIZE_MAX - templateSize + 1)) {
        xmlSecInvalidSizeMoreThanError("fragmentSize", (xmlSecSize)fragmentSize, (xmlSecSize)(XMLSEC_SIZE_MAX - templateSize + 1), NULL);
        return(NULL);
    }
    size = (templateSize - 2) + fragmentSize + 1;

    /* allocate output buffer and write the result */
    buf = (xmlChar*)xmlMalloc(size);
    if(buf == NULL) {
        xmlSecMallocError(size, NULL);
        return(NULL);
    }

    /* avoid xmlStrPrintf since it generates warnings for format */
    memcpy(buf, tmpl, insertionPointPos);
    memcpy(buf + insertionPointPos, str, fragmentSize);
    memcpy(buf + insertionPointPos + fragmentSize, insertionPoint + 2, templateSize - insertionPointPos - 2);
    buf[size - 1] = '\0';

    /* done */
    return(buf);
}

/******************************************************************************
 *
 * Allocation mode: buffers, lists, ... memory growth strategy
 *
 *****************************************************************************/

/* the project-wide default memory allocation mode (see xmlSecAllocModeSetDefault()) */
static xmlSecAllocMode gAllocMode = xmlSecAllocModeOneAndHalf;

/**
 * @brief Gets the project-wide default memory allocation mode.
 * @details Returns the allocation mode currently installed as the
 * project-wide default (see #xmlSecAllocModeSetDefault); it is
 * #xmlSecAllocModeOneAndHalf unless changed during setup.
 *
 * This global state is read without any synchronization.
 *
 * @return the current default allocation mode.
 */
xmlSecAllocMode
xmlSecAllocModeGetDefault(void) {
    return(gAllocMode);
}

/**
 * @brief Sets the project-wide default memory allocation mode.
 * @details Sets the new project-wide default allocation mode used by the
 * xmlSecBuffer, xmlSecPtrList, xmlSecPtrHashSet and xmlSecPtrHashMap objects
 * initialized after this call (the default is #xmlSecAllocModeOneAndHalf);
 * objects initialized before this call keep the mode captured when they were
 * initialized. Note: @p allocMode is not validated here; an invalid value is
 * rejected with an error when a buffer, list, hash set, or hash map actually
 * grows (the allocation mode is validated at use time).
 *
 * This global state is read without any synchronization: call this function
 * during setup only, before starting threads that use XMLSec library.
 *
 * @param allocMode the new default allocation mode.
 */
void
xmlSecAllocModeSetDefault(xmlSecAllocMode allocMode) {
    gAllocMode = allocMode;
}


/**
 * @brief Grows a size according to the memory allocation mode.
 * @details Computes the new size grown from @p size by @p allocMode.
 * The delta is clamped to the [@p minDelta, @p maxDelta] range (with
 * @p maxDelta equal to 0 meaning unlimited). Consequently, for the
 * multiplicative modes (#xmlSecAllocModeOneAndHalf and
 * #xmlSecAllocModeDouble), growth is multiplicative while the computed delta
 * fits within @p maxDelta and flattens to a fixed @p maxDelta increment once
 * the computed delta exceeds it.
 * @param allocMode the memory allocation mode.
 * @param size the current size (0 for the initial growth).
 * @param minDelta the min delta used for growth, must be greater than 0.
 * @param maxDelta the max delta for growth, must be 0 (unlimited) or at least
 * @p minDelta.
 * @return the new size, or 0 if an error occurs (an invalid @p allocMode,
 * invalid delta bounds, or an overflow).
 */
xmlSecSize
xmlSecAllocModeGrowSize(
    xmlSecAllocMode allocMode,
    xmlSecSize size,
    xmlSecSize minDelta,
    xmlSecSize maxDelta
) {
    xmlSecSize delta;

    xmlSecAssert2(minDelta > 0, 0);
    xmlSecAssert2((maxDelta == 0) || (minDelta <= maxDelta), 0);

    switch(allocMode) {
    case xmlSecAllocModeExact:
        /* grow by the min delta (the minimal memory use) */
        delta = minDelta;
        break;
    case xmlSecAllocModeOneAndHalf:
        /* grow by 1.5x */
        delta = size / 2;
        break;
    case xmlSecAllocModeDouble:
        /* grow by 2x */
        delta = size;
        break;
    default:
        xmlSecUnsupportedEnumValueError("alloc mode", allocMode, NULL);
        return(0);
    }

    /* cap delta to [min, max] (maxDelta == 0 means unlimited) */
    if(delta < minDelta) {
        delta = minDelta;
    } else if((maxDelta != 0) && (maxDelta < delta)) {
        delta = maxDelta;
    }

    /* validate new size */
    if(size > (XMLSEC_SIZE_MAX - delta)) {
        xmlSecInvalidSizeMoreThanError("size", size, (XMLSEC_SIZE_MAX - delta), NULL);
        return(0);
    }

    /* done */
    return(size + delta);
}
