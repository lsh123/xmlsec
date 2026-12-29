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
#include <xmlsec/keys.h>
#include <xmlsec/transforms.h>
#include <xmlsec/errors.h>

#include <xmlsec/private/dl.h>
#include <xmlsec/private/io.h>
#include <xmlsec/private/transforms.h>
#include <xmlsec/private/xmltree.h>


#include "cast_helpers.h"

/* xmlSecInit() completed successfully; guards xmlSecShutdown() from tearing
 * down global state that was never initialized (see xmlSecShutdown()) */
static int gXmlSecIsInitialized = 0;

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
 * @details The major version number must always match exactly. In the
 * xmlSecCheckVersionExactMatch mode, the minor and subminor version numbers
 * must match exactly as well. In the xmlSecCheckVersionABICompatible mode,
 * the minor version number must match exactly and the subminor version number
 * of the loaded library must be greater than or equal to the required one.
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
    xmlSecAssert2(major > 0, 0);
    xmlSecAssert2(minor >= 0, 0);
    xmlSecAssert2(subminor >= 0, 0);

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
        if((minor != XMLSEC_VERSION_MINOR) || (subminor > XMLSEC_VERSION_SUBMINOR)) {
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
 * buffers, lists, hash sets and hash maps initialized after this call
 * (the default is #xmlSecAllocModeOneAndHalf);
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
