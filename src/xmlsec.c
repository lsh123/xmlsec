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
#include <xmlsec/dl.h>
#include <xmlsec/io.h>
#include <xmlsec/errors.h>


/* default external entity loader, pointer saved during xmlSecInit */
static xmlExternalEntityLoader xmlSecDefaultExternalEntityLoader = NULL;

/* xmlSecInit() completed successfully; guards xmlSecShutdown() from tearing
 * down global state that was never initialized (see xmlSecShutdown()) */
static int gXmlSecIsInitialized = 0;

/* new parser option XML_PARSE_NO_XXE available since 2.13.0 */
#if LIBXML_VERSION < 21300
/*
 * Custom external entity handler, denies all files except the initial
 * document we're parsing. libxml2 (< 2.13) routes every external load
 * through the process-wide loader set by xmlSetExternalEntityLoader():
 * external general entities, external DTD subsets, and the initial
 * document when loaded via xmlCreateURLParserCtxt(),
 * xmlCreateFileParserCtxt() (an alias for xmlCreateURLParserCtxt()),
 * or xmlCtxtReadFile() (xmlCreateMemoryParserCtxt() creates the
 * document input directly and does not involve the loader). The initial
 * document load invokes the loader on a context with no input on the
 * stack (ctxt->input == NULL) before the document input stream is
 * created; a fresh context starts with ctxt->input_id == 1 and every
 * new input stream increments it (xmlNewInputStream()), so a
 * fresh-context document load is the only case with input_id <= 1 at
 * the loader call. External general entities are loaded in a freshly
 * created context (xmlCreateEntityParserCtxtInternal()) that gets
 * input_id from the context the entity is referenced in, which has
 * input_id > 1 by then, so entity loads are always denied. External DTD
 * subsets are loaded while the document input is already on the stack
 * (ctxt->input != NULL) and are denied as well.
 * Note: the initial document of a reused context (e.g. a second
 * xmlCtxtReadFile() on the same context) is also denied:
 * xmlCtxtReset() does not reset input_id, so at that point the context
 * state (no input on the stack, input_id > 1) is indistinguishable from
 * the fresh entity context above. xmlsec's own parse functions always
 * use fresh parser contexts, so this only affects applications that
 * reuse contexts for direct libxml2 loads.
 *
 * Maintenance: this heuristic depends on undocumented libxml2 internals: the
 * value of ctxt->input_id in a freshly created parser context, the fact that
 * xmlNewInputStream() increments it for every new input stream, and the
 * places where xmlCreateURLParserCtxt() and
 * xmlCreateEntityParserCtxtInternal() create parser contexts and input
 * streams. These assumptions must be re-verified whenever the minimum
 * supported libxml2 version changes or a new libxml2 patch release is used,
 * because a change in any of them breaks the heuristic in one of two
 * directions: an input_id value that stays small for external entity or DTD
 * subset loads would let those loads through (an XXE vulnerability), while an
 * input_id value that grows earlier or gets reset would deny legitimate
 * initial document loads (false denials). The recommended configuration is to
 * deploy with libxml2 >= 2.13: this loader is not compiled at all then and the
 * documented XML_PARSE_NO_XXE parser option is used instead (see src/parser.c).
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
    xmlSecXmlError2("xmlSecNoXxeExternalEntityLoader", NULL,
                    "illegal external entity or DTD subset load='%s'",
                    xmlSecErrorsSafeString(URL));
    return(NULL);
}

#endif /* LIBXML_VERSION < 21300 */

/**
 * @brief Wrapper for xmlSetExternalEntityLoader.
 * @details Wrapper for xmlSetExternalEntityLoader.
 *
 * Note: for builds using libxml2 < 2.13, xmlsec protects the application from
 * XML External Entity (XXE) attacks by installing its own loader that denies
 * all external entities and DTD subsets (see xmlSecInit()). Passing NULL
 * restores the loader that was in effect before xmlSecInit() was called, which
 * removes xmlsec's XXE protection for the whole process, including xmlsec's own
 * document parsing, until xmlSecInit() is called again. There is no public API
 * to re-install xmlsec's loader without re-initializing the library.
 *
 * Note: applications that need a custom entity resolver should install it with
 * a non-NULL @p entityLoader and make sure the custom resolver keeps denying
 * external entities and DTD subsets (for example, it can save the loader that
 * is in effect with xmlGetExternalEntityLoader() and chain to it, or restore a
 * loader that denies external entities when it is done), instead of passing NULL.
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
        /* log an error but ignore it (non critical) */
        xmlSecXmlError("xmlSecSetExternalEntityLoader", NULL);
    }
}


/**
 * @brief Initializes XML Security Library.
 * @details Initializes XML Security Library. The dependent libraries
 * (LibXML and LibXSLT) must be initialized before calling this function.
 *
 * Note: for builds using libxml2 < 2.13 the library saves the external entity
 * loader that is in effect at this point and uses it to load the initial
 * document. The application MUST NOT clear libxml2's global external entity
 * loader (for example, by calling xmlSetExternalEntityLoader(NULL)) before
 * calling this function: the saved loader would be NULL and loading documents
 * from a URL or a file name would fail.
 *
 * Calling this function more than once per process is allowed only when
 * the previous call succeeded: a second call after a successful initialization
 * does nothing and returns 0. Calling this function again after an earlier call
 * failed is not supported: the library is left partially initialized by the
 * failed call (see the note above) and the retry re-runs the sub-initialization
 * routines over the still valid global lists (IO callbacks, key data,
 * transforms), orphaning the first-generation data (the dynamically allocated
 * xmlSecIOCallback structs are never freed) and resulting in a bounded
 * one-time memory leak.
 *
 * Note: in case of failure the library is left partially
 * initialized and this state is not recoverable.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecInit(void) {
    /* prevent double initialization */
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
    if(!xmlSecDefaultExternalEntityLoader) {
        xmlSecDefaultExternalEntityLoader = xmlGetExternalEntityLoader();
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
 * Note: Once this function has been called it might be
 * impossible to reinitialize the library correctly.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecShutdown(void) {
    int res = 0;

    /* prevent double shutdown */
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
     * global loader with xmlsec's XXE protection loader.*/
    xmlSetExternalEntityLoader(xmlSecDefaultExternalEntityLoader);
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
 * @brief Checks if the loaded version of xmlsec library could be used.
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
