/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * Dynamic crypto-engine library loading functions.
 */
#include "globals.h"

#include <string.h>

#include <libxml/tree.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/app.h>
#include <xmlsec/keysdata.h>
#include <xmlsec/keys.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/errors.h>

#include <xmlsec/private/dl.h>
#include <xmlsec/private/list.h>
#include <xmlsec/private/keydata.h>
#include <xmlsec/private/transforms.h>
#include <xmlsec/private/xmltree.h>

#ifndef XMLSEC_NO_CRYPTO_DYNAMIC_LOADING

#ifdef XMLSEC_DL_LIBLTDL
#include <ltdl.h>
#endif /* XMLSEC_DL_LIBLTDL */

#if defined(XMLSEC_WINDOWS) && defined(XMLSEC_DL_WIN32)
#include <windows.h>
#if defined(WINAPI_FAMILY) && (WINAPI_FAMILY != WINAPI_FAMILY_DESKTOP_APP)
#include <windowsapp.h>
#endif /* defined(WINAPI_FAMILY) && (WINAPI_FAMILY != WINAPI_FAMILY_DESKTOP_APP) */
#endif /* defined(XMLSEC_WINDOWS) && defined(XMLSEC_DL_WIN32) */

/* exactly one dynamic loading backend (libltdl or win32) must be selected */
#if defined(XMLSEC_DL_LIBLTDL) && defined(XMLSEC_DL_WIN32)
#error "XMLSEC_DL_LIBLTDL and XMLSEC_DL_WIN32 are mutually exclusive: exactly one dynamic loading backend must be enabled"
#endif /* defined(XMLSEC_DL_LIBLTDL) && defined(XMLSEC_DL_WIN32) */

#if !defined(XMLSEC_DL_LIBLTDL) && !(defined(XMLSEC_WINDOWS) && defined(XMLSEC_DL_WIN32))
#error "no dynamic loading backend selected: exactly one of XMLSEC_DL_LIBLTDL or XMLSEC_DL_WIN32 must be enabled"
#endif /* !defined(XMLSEC_DL_LIBLTDL) && !(defined(XMLSEC_WINDOWS) && defined(XMLSEC_DL_WIN32)) */

#include "cast_helpers.h"

/******************************************************************************
 *
 * loaded libraries list
 *
******************************************************************************/
typedef struct _xmlSecCryptoDLLibrary                                   xmlSecCryptoDLLibrary,
                                                                        *xmlSecCryptoDLLibraryPtr;
struct _xmlSecCryptoDLLibrary {
    xmlChar*    name;
    xmlChar*    filename;
    xmlChar*    getFunctionsName;
    xmlSecCryptoDLFunctionsPtr functions;

    /* only one of the handles is enabled depending on the platform: exactly one
     * dynamic loading backend must be selected (see the compile time check above) */
#ifdef XMLSEC_DL_LIBLTDL
    lt_dlhandle handle;
#endif /* XMLSEC_DL_LIBLTDL */

#if defined(XMLSEC_WINDOWS) && defined(XMLSEC_DL_WIN32)
    HINSTANCE   handle;
#endif /* defined(XMLSEC_WINDOWS) && defined(XMLSEC_DL_WIN32) */
};

static xmlSecCryptoDLLibraryPtr xmlSecCryptoDLLibraryCreate             (const xmlChar* name);
static void                     xmlSecCryptoDLLibraryDestroy            (xmlSecCryptoDLLibraryPtr lib);
static xmlChar*                 xmlSecCryptoDLLibraryConstructFilename  (const xmlChar* name);
static xmlChar*                 xmlSecCryptoDLLibraryConstructGetFunctionsName  (const xmlChar* name);


/* the list calls this through the xmlSecPtr*ItemMethod types, see xmlSecKeyPtrListDestroyItem() */
static void
xmlSecCryptoDLLibrariesListDestroyItem(xmlSecPtr ptr) {
    xmlSecCryptoDLLibraryDestroy((xmlSecCryptoDLLibraryPtr)ptr);
}

static xmlSecPtrListKlass xmlSecCryptoDLLibrariesListKlass = {
    BAD_CAST "dl-libraries-list",
    NULL,                                                       /* xmlSecPtrDuplicateItemMethod duplicateItem; */
    xmlSecCryptoDLLibrariesListDestroyItem,                     /* xmlSecPtrDestroyItemMethod destroyItem; */
    NULL,                                                       /* xmlSecPtrDebugDumpItemMethod debugDumpItem; */
    NULL,                                                       /* xmlSecPtrDebugDumpItemMethod debugXmlDumpItem; */
};
static xmlSecPtrListId          xmlSecCryptoDLLibrariesListGetKlass     (void);
static int                      xmlSecCryptoDLLibrariesListFindByName   (xmlSecPtrListPtr list,
                                                                         const xmlChar* name,
                                                                         xmlSecSize* pos);

typedef xmlSecCryptoDLFunctionsPtr xmlSecCryptoGetFunctionsCallback(void);

/* conversion from ptr to func "the right way" */
XMLSEC_PTR_TO_FUNC_IMPL(xmlSecCryptoGetFunctionsCallback)

#ifdef XMLSEC_DL_LIBLTDL
/**
 * @brief Macro. Reports a libltdl error.
 * @details Macro. Reports a dynamic library loading error on libltdl-based
 * platforms, including the OS-level error message from lt_dlerror().
 * @param errorFunction the failed function name.
 * @param name the library filename or the symbol name.
 */
#define xmlSecDLErrorLibLTDL(errorFunction, name) \
    do {                                          \
        const char* _xmlsec_ltDlError = lt_dlerror(); \
        xmlSecError(XMLSEC_ERRORS_HERE,           \
                    NULL,                        \
                    (errorFunction),             \
                    XMLSEC_ERRORS_R_DL_FAILED,   \
                    "name=\"%s\"; lt_dlerror: %s", \
                    xmlSecErrorsSafeString(name), \
                    xmlSecErrorsSafeString(_xmlsec_ltDlError)); \
    } while(0)

static xmlSecCryptoGetFunctionsCallback *
xmlSecCryptoOpenLibraryAndGetFunctions(xmlSecCryptoDLLibraryPtr lib) {
    void *getFunctionsPtr;

    xmlSecAssert2(lib != NULL, NULL);
    xmlSecAssert2(lib->filename != NULL, NULL);
    xmlSecAssert2(lib->getFunctionsName != NULL, NULL);
    xmlSecAssert2(lib->handle == NULL, NULL);

    lib->handle = lt_dlopenext((char*)lib->filename);
    if(lib->handle == NULL) {
        xmlSecDLErrorLibLTDL("lt_dlopenext", lib->filename);
        return(NULL);
    }

    getFunctionsPtr = lt_dlsym(lib->handle, (char*)lib->getFunctionsName);
    if(getFunctionsPtr == NULL) {
        xmlSecDLErrorLibLTDL("lt_dlsym", lib->getFunctionsName);
        return(NULL);
    }

    return(XMLSEC_PTR_TO_FUNC(xmlSecCryptoGetFunctionsCallback, getFunctionsPtr));
}

#endif /* XMLSEC_DL_LIBLTDL */

#if defined(XMLSEC_WINDOWS) && defined(XMLSEC_DL_WIN32)

/* the default flags for LoadLibraryExW, can be overridden by defining XMLSEC_DL_WIN32_LOAD_LIBRARY_EX_FLAGS
 * at compile time. */
#if !defined(XMLSEC_DL_WIN32_LOAD_LIBRARY_EX_FLAGS)
#define XMLSEC_DL_WIN32_LOAD_LIBRARY_EX_FLAGS       0
#endif /* !defined(XMLSEC_DL_WIN32_LOAD_LIBRARY_EX_FLAGS) */

/**
 * @brief Macro. Reports a Win32 error.
 * @details Macro. Reports a dynamic library loading error on Windows platforms,
 * including the OS-level error code from GetLastError().
 * @param errorFunction the failed function name.
 * @param name the library filename or the function name.
 */
#define xmlSecDLErrorWin32(errorFunction, name) \
    do {                                        \
        DWORD _xmlsec_lastError = GetLastError(); \
        xmlSecError(XMLSEC_ERRORS_HERE,         \
                    NULL,                      \
                    (errorFunction),           \
                    XMLSEC_ERRORS_R_DL_FAILED, \
                    "name=\"%s\"; lasterror=0x%08lx", \
                    xmlSecErrorsSafeString(name), \
                    (unsigned long)(_xmlsec_lastError)); \
    } while(0)

static xmlSecCryptoGetFunctionsCallback *
xmlSecCryptoOpenLibraryAndGetFunctions(xmlSecCryptoDLLibraryPtr lib) {
    LPWSTR wcLibFilename;
    void *getFunctionsPtr;

    xmlSecAssert2(lib != NULL, NULL);
    xmlSecAssert2(lib->filename != NULL, NULL);
    xmlSecAssert2(lib->getFunctionsName != NULL, NULL);
    xmlSecAssert2(lib->handle == NULL, NULL);

    wcLibFilename = xmlSecWin32ConvertUtf8ToUnicode(lib->filename);
    if(wcLibFilename == NULL) {
        xmlSecInternalError("xmlSecWin32ConvertUtf8ToUnicode", lib->filename);
        return(NULL);
    }

#if !defined(WINAPI_FAMILY) || (WINAPI_FAMILY == WINAPI_FAMILY_DESKTOP_APP)
    /* the application is responsible for the policy of loading DLLs (e.g., preventing DLL
     * preloading attacks from the current directory) because we always load the back-end by
     * its bare module name.
     *
     * Note: the default flags value 0 keeps the legacy LoadLibrary search order, which
     * still includes the current directory (after the application/system directories but
     * before the PATH directories), so a back-end DLL planted by an attacker in a writable
     * working directory could be loaded and executed in-process. Hardened flags such as
     * LOAD_LIBRARY_SEARCH_DEFAULT_DIRS would exclude the current directory out of the box,
     * but changing the default could break deployments that rely on the current-directory
     * resolution of the back-end DLL, so the secure default is deferred; applications can
     * already select a hardened search order at compile time by defining
     * XMLSEC_DL_WIN32_LOAD_LIBRARY_EX_FLAGS */
    lib->handle = LoadLibraryExW(wcLibFilename, NULL, XMLSEC_DL_WIN32_LOAD_LIBRARY_EX_FLAGS);
    if(lib->handle == NULL) {
        xmlSecDLErrorWin32("LoadLibraryExW", lib->filename);
        xmlFree(wcLibFilename);
        return(NULL);
    }
#else /* !defined(WINAPI_FAMILY) || (WINAPI_FAMILY == WINAPI_FAMILY_DESKTOP_APP) */
    lib->handle = LoadPackagedLibrary(wcLibFilename, 0);
    if(lib->handle == NULL) {
        xmlSecDLErrorWin32("LoadPackagedLibrary", lib->filename);
        xmlFree(wcLibFilename);
        return(NULL);
    }
#endif /* !defined(WINAPI_FAMILY) || (WINAPI_FAMILY == WINAPI_FAMILY_DESKTOP_APP) */

    /* the library filename is not needed anymore */
    xmlFree(wcLibFilename);

    /* get function pointer */
    getFunctionsPtr = GetProcAddress(lib->handle, (const char*)lib->getFunctionsName);
    if(getFunctionsPtr == NULL) {
        xmlSecDLErrorWin32("GetProcAddress", lib->getFunctionsName);
        return(NULL);
    }

    return(XMLSEC_PTR_TO_FUNC(xmlSecCryptoGetFunctionsCallback, getFunctionsPtr));
}
#endif /* defined(XMLSEC_WINDOWS) && defined(XMLSEC_DL_WIN32) */


static xmlSecCryptoDLLibraryPtr
xmlSecCryptoDLLibraryCreate(const xmlChar* name) {
    xmlSecCryptoDLLibraryPtr lib;
    xmlSecCryptoGetFunctionsCallback * getFunctions = NULL;
    const xmlChar* p;
    int ret;

    xmlSecAssert2(name != NULL, NULL);

    /* the name is embedded into the library filename (see
     * xmlSecCryptoDLLibraryConstructFilename) and into the get-functions
     * symbol name. The fixed "lib<PACKAGE>-" prefix (see XMLSEC_CRYPTO_DL_LIB_TMPL) already makes path
     * traversal impractical, but reject names containing path separators
     * to remove any doubt; a valid crypto name never contains them */
    for(p = name; (*p != '\0'); ++p) {
        if((*p == '/') || (*p == '\\')) {
            xmlSecInvalidDataError("crypto library name contains a path separator", NULL);
            return(NULL);
        }
    }

    /* Allocate a new xmlSecCryptoDLLibrary and fill the fields. */
    lib = (xmlSecCryptoDLLibraryPtr)xmlMalloc(sizeof(xmlSecCryptoDLLibrary));
    if(lib == NULL) {
        xmlSecMallocError(sizeof(xmlSecCryptoDLLibrary), NULL);
        return(NULL);
    }
    memset(lib, 0, sizeof(xmlSecCryptoDLLibrary));

    lib->name = xmlStrdup(name);
    if(lib->name == NULL) {
        xmlSecStrdupError(name, NULL);
        xmlSecCryptoDLLibraryDestroy(lib);
        return(NULL);
    }

    lib->filename = xmlSecCryptoDLLibraryConstructFilename(name);
    if(lib->filename == NULL) {
        xmlSecInternalError("xmlSecCryptoDLLibraryConstructFilename", NULL);
        xmlSecCryptoDLLibraryDestroy(lib);
        return(NULL);
    }

    lib->getFunctionsName = xmlSecCryptoDLLibraryConstructGetFunctionsName(name);
    if(lib->getFunctionsName == NULL) {
        xmlSecInternalError("xmlSecCryptoDLLibraryConstructGetFunctionsName", NULL);
        xmlSecCryptoDLLibraryDestroy(lib);
        return(NULL);
    }

    /* xmlSecCryptoOpenLibraryAndGetFunctions() reports the concrete reason
     * (missing or incompatible library, failed symbol lookup) on every
     * failure path; this is only a summary for the ordinary case of a
     * backend library that could not be loaded */
    getFunctions = xmlSecCryptoOpenLibraryAndGetFunctions(lib);
    if(getFunctions == NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_DL_FAILED, NULL,
            "failed to load the crypto library and obtain its functions");
        xmlSecCryptoDLLibraryDestroy(lib);
        return(NULL);
    }

    lib->functions = getFunctions();
    if(lib->functions == NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_DL_FAILED, NULL,
            "failed to obtain the crypto library functions");
        xmlSecCryptoDLLibraryDestroy(lib);
        return(NULL);
    }

    /* verify version compatibility */
    ret = xmlSecCheckVersionExt(
        lib->functions->versionMajor,
        lib->functions->versionMinor,
        lib->functions->versionSubminor,
        xmlSecCheckVersionExactMatch
    );
    if(ret != 1) {
        xmlSecInternalError("xmlSecCheckVersionExt", NULL);
        xmlSecCryptoDLLibraryDestroy(lib);
        return(NULL);
    }

    /* done */
    return(lib);
}

static void
xmlSecCryptoDLLibraryDestroy(xmlSecCryptoDLLibraryPtr lib) {
    xmlSecAssert(lib != NULL);

    /* close the library handle before freeing the string fields: the
     * error reporting below uses lib->filename */
#ifdef XMLSEC_DL_LIBLTDL
    if(lib->handle != NULL) {
        int ret;

        ret = lt_dlclose(lib->handle);
        if(ret != 0) {
            xmlSecDLErrorLibLTDL("lt_dlclose", lib->filename);
            /* ignore error */
        }
    }
#endif /* XMLSEC_DL_LIBLTDL */

#if defined(XMLSEC_WINDOWS) && defined(XMLSEC_DL_WIN32)
    if(lib->handle != NULL) {
        BOOL res;

        res = FreeLibrary(lib->handle);
        if(!res) {
            xmlSecDLErrorWin32("FreeLibrary", lib->filename);
            /* ignore error */
        }
    }
#endif /* defined(XMLSEC_WINDOWS) && defined(XMLSEC_DL_WIN32) */

    if(lib->name != NULL) {
        xmlFree(lib->name);
    }

    if(lib->filename != NULL) {
        xmlFree(lib->filename);
    }

    if(lib->getFunctionsName != NULL) {
        xmlFree(lib->getFunctionsName);
    }

    xmlFree(lib);
}

#define XMLSEC_CRYPTO_DL_LIB_TMPL   "lib%s-%s"
static xmlChar*
xmlSecCryptoDLLibraryConstructFilename(const xmlChar* name) {
    xmlChar* res;
    xmlSecSize size;
    int len;
    int ret;

    xmlSecAssert2(name != NULL, NULL);

    size = xmlSecStrlen(BAD_CAST PACKAGE) +
           xmlSecStrlen(name) +
           xmlSecStrlen(BAD_CAST XMLSEC_CRYPTO_DL_LIB_TMPL) +
           1; /* the terminating NULL */
    XMLSEC_SAFE_CAST_SIZE_TO_INT(size, len, return(NULL), NULL);

    res = (xmlChar*)xmlMalloc(size);
    if(res == NULL) {
        xmlSecMallocError(size, NULL);
        return(NULL);
    }

    ret = xmlStrPrintf(res, len, XMLSEC_CRYPTO_DL_LIB_TMPL, PACKAGE, name);
    if(ret < 0) {
        xmlSecXmlError("xmlStrPrintf", NULL);
        xmlFree(res);
        return(NULL);
    }

    return(res);
}

#define XMLSEC_CRYPTO_DL_GET_FUNCTIONS_TMPL  "xmlSecCryptoGetFunctions_%s"

static xmlChar*
xmlSecCryptoDLLibraryConstructGetFunctionsName(const xmlChar* name) {
    xmlChar* lCaseName;
    xmlChar* res;

    xmlSecAssert2(name != NULL, NULL);

    /* lower case the name on Windows (see xmlSecCryptoDLLibrariesListFindByName) */
    lCaseName = xmlStrdup(name);
    if(lCaseName == NULL) {
        xmlSecMallocError(xmlSecStrlen(name) + 1, NULL);
        return(NULL);
    }
#ifdef XMLSEC_WINDOWS
    for (xmlChar *p = lCaseName; *p != '\0'; p++) {
        if (*p >= 'A' && *p <= 'Z') {
            *p += ('a' - 'A');
        }
    }
#endif /* XMLSEC_WINDOWS */

    res = xmlSecPrintfOneString(BAD_CAST XMLSEC_CRYPTO_DL_GET_FUNCTIONS_TMPL, lCaseName);
    if(res == NULL) {
        xmlSecInternalError("xmlSecPrintfOneString", NULL);
        xmlFree(lCaseName);
        return(NULL);
    }

    xmlFree(lCaseName);
    return(res);
}

static xmlSecPtrListId
xmlSecCryptoDLLibrariesListGetKlass(void) {
    return(&xmlSecCryptoDLLibrariesListKlass);
}

static int
xmlSecCryptoDLLibrariesListFindByName(xmlSecPtrListPtr list, const xmlChar* name, xmlSecSize* pos) {
    xmlSecSize ii, size;
    xmlSecCryptoDLLibraryPtr lib;

    xmlSecAssert2(xmlSecPtrListCheckId(list, xmlSecCryptoDLLibrariesListGetKlass()), -1);
    xmlSecAssert2(name != NULL, -1);
    xmlSecAssert2(pos != NULL, -1);

    size = xmlSecPtrListGetSize(list);
    for(ii = 0; ii < size; ++ii) {
        lib = (xmlSecCryptoDLLibraryPtr)xmlSecPtrListGetItem(list, ii);
        /* on Windows both the filesystem and the loaded modules lookup are
         * case insensitive, so a library loaded under one name (e.g.
         * "openssl") must also be found when it is requested under a different
         * case (e.g. "OpenSSL"); other platforms have case sensitive file
         * systems and symbol names (also see xmlSecCryptoDLLibraryConstructGetFunctionsName)
         */
#ifdef XMLSEC_WINDOWS
        if((lib != NULL) && (lib->name != NULL) && (xmlStrcasecmp(lib->name, name) == 0)) {
#else /* XMLSEC_WINDOWS */
        if((lib != NULL) && (lib->name != NULL) && (xmlStrcmp(lib->name, name) == 0)) {
#endif /* XMLSEC_WINDOWS */
            (*pos) = ii;
            return(0);
        }
    }
    return(-1);
}

/******************************************************************************
 *
 * Dynamic load functions
 *
******************************************************************************/
static xmlSecCryptoDLFunctionsPtr gXmlSecCryptoDLFunctions = NULL;
static xmlSecPtrList gXmlSecCryptoDLLibraries;

#ifdef XMLSEC_DL_LIBLTDL
/* the libltdl engine is initialized (lt_dlinit() succeeded); guards the
 * matching lt_dlexit() call in xmlSecCryptoDLShutdown() */
static int gXmlSecCryptoDLEngineInitialized = 0;
#endif /* XMLSEC_DL_LIBLTDL */

/**
 * @brief Initializes the dynamic library loading engine.
 * @details Initializes the dynamic library loading engine. This function is
 * normally called by xmlSecInit() and should not be called by the
 * application directly. This function MUST be called no more than once per process.
 * In case of failure the dynamic library loading engine is left
 * in undefined state. This is a critical error and the process should terminate.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecCryptoDLInit(void) {
    int ret;

    /* prevent double initialization */
    if(xmlSecPtrListIsValid(&gXmlSecCryptoDLLibraries)) {
        xmlSecOtherError(XMLSEC_ERRORS_R_DL_FAILED, NULL,
            "the dynamic loading engine is already initialized (xmlSecInit() was called more than once)");
        return(-1);
    }

    ret = xmlSecPtrListInitialize(&gXmlSecCryptoDLLibraries, xmlSecCryptoDLLibrariesListGetKlass());
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListInitialize", NULL);
        return(-1);
    }

#ifdef XMLSEC_DL_LIBLTDL
    ret = lt_dlinit();
    if(ret != 0) {
        /* critical failure, do not attempt to recover; roll the list back so
         * that the "engine initialized" sentinel stays consistent with the
         * failed state and a retry does not see a valid but uninitialized list */
        xmlSecDLErrorLibLTDL("lt_dlinit", NULL);
        xmlSecPtrListFinalize(&gXmlSecCryptoDLLibraries);
        return(-1);
    }
    gXmlSecCryptoDLEngineInitialized = 1;
#endif /* XMLSEC_DL_LIBLTDL */

    return(0);
}


/**
 * @brief Shuts down the dynamic library loading engine.
 * @details Shuts down the dynamic library loading engine. This function is
 * normally called by xmlSecShutdown() and should not be called by the
 * application directly. In case of failure the dynamic library loading engine is left
 * in undefined state. This is a critical error and the process should terminate.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecCryptoDLShutdown(void) {
#ifdef XMLSEC_DL_LIBLTDL
    int ret;
#endif /* XMLSEC_DL_LIBLTDL */
    int res = 0;

    if(!xmlSecPtrListIsValid(&gXmlSecCryptoDLLibraries)) {
        /* the dynamic loading engine was not initialized */
        gXmlSecCryptoDLFunctions = NULL;
        return(0);
    }

    xmlSecPtrListFinalize(&gXmlSecCryptoDLLibraries);
    gXmlSecCryptoDLFunctions = NULL;

#ifdef XMLSEC_DL_LIBLTDL
    if(gXmlSecCryptoDLEngineInitialized != 0) {
        ret = lt_dlexit();
        if(ret != 0) {
            xmlSecDLErrorLibLTDL("lt_dlexit", NULL);
            res = -1;
        }
        gXmlSecCryptoDLEngineInitialized = 0;
    }
#endif /* XMLSEC_DL_LIBLTDL */

    /* done */
    return(res);
}

/**
 * @brief Loads a crypto library and sets it as the global crypto engine.
 * @details Loads the xmlsec-$crypto library and sets its functions table as
 * the global crypto functions table. If @p crypto is NULL then the default
 * crypto engine is used. This function checks that the loaded module was compiled
 * against exactly the same XMLSec library version as the one used to build the
 * core library.
 *
 * This function is NOT thread safe; the application MUST NOT call it
 * concurrently with other crypto library loading or unloading functions.
 *
 * @param crypto the desired crypto library name ("openssl", "nss", ...). If NULL
 *               then the default crypto engine will be used.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecCryptoDLLoadLibrary(const xmlChar* crypto) {
    xmlSecCryptoDLFunctionsPtr functions;
    int ret;

    /* if crypto is not specified, then use the default */
    functions = xmlSecCryptoDLGetLibraryFunctions((crypto != NULL) ? crypto : xmlSecGetDefaultCrypto());
    if(functions == NULL) {
        xmlSecInternalError("xmlSecCryptoDLGetLibraryFunctions", NULL);
        return(-1);
    }

    ret = xmlSecCryptoDLSetFunctions(functions);
    if(ret < 0) {
        xmlSecInternalError("xmlSecCryptoDLSetFunctions", NULL);
        return(-1);
    }

    return(0);
}

/**
 * @brief Loads a crypto library and returns its functions table.
 * @details Loads the xmlsec-$crypto library and returns its global crypto
 * functions/transforms/keys data/keys store table. The returned table pointer
 * becomes invalid after the library is unloaded or after all loaded
 * libraries are unloaded (e.g. by #xmlSecShutdown). Note that unloading
 * and shutting down differ in their side effects on the registered
 * klasses: see the warning in the function that unloads a crypto library.
 * This function checks that the loaded module
 * was compiled against exactly the same XMLSec library version as the one used
 * to build the core library.
 *
 * This function is NOT thread safe; the application MUST NOT call it
 * concurrently with other crypto library loading or unloading functions.
 *
 * @param crypto the desired crypto library name ("openssl", "nss", ...).
 * @return the table or NULL if an error occurs.
 */
xmlSecCryptoDLFunctionsPtr
xmlSecCryptoDLGetLibraryFunctions(const xmlChar* crypto) {
    xmlSecCryptoDLLibraryPtr lib;
    xmlSecSize pos;
    int ret;

    xmlSecAssert2(crypto != NULL, NULL);

    if(!xmlSecPtrListIsValid(&gXmlSecCryptoDLLibraries)) {
        xmlSecOtherError(XMLSEC_ERRORS_R_DL_FAILED, NULL,
            "the dynamic loading engine is not initialized (xmlSecInit() was not called)");
        return(NULL);
    }

    ret = xmlSecCryptoDLLibrariesListFindByName(&gXmlSecCryptoDLLibraries, crypto, &pos);
    if(ret >= 0) {
        lib = (xmlSecCryptoDLLibraryPtr)xmlSecPtrListGetItem(&gXmlSecCryptoDLLibraries, pos);
        xmlSecAssert2(lib != NULL, NULL);
        xmlSecAssert2(lib->functions != NULL, NULL);
        return(lib->functions);
    }

    lib = xmlSecCryptoDLLibraryCreate(crypto);
    if(lib == NULL) {
        xmlSecInternalError2("xmlSecCryptoDLLibraryCreate", NULL,
            "crypto=%s", xmlSecErrorsSafeString(crypto));
        return(NULL);
    }

    ret = xmlSecPtrListAdd(&gXmlSecCryptoDLLibraries, lib);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecPtrListAdd", NULL,
            "crypto=%s", xmlSecErrorsSafeString(crypto));
        xmlSecCryptoDLLibraryDestroy(lib);
        return(NULL);
    }

    return(lib->functions);
}

/**
 * @brief Unloads a crypto library.
 * @details Unloads the xmlsec-$crypto library. All pointers to this library's
 * functions table become invalid.
 *
 * Warning: the transform and key data klasses that the library registered in
 * the core's global id lists are never unregistered (there is no unregister
 * API today), so any later xmlsec use that looks those klasses up (e.g. a
 * transform lookup by href) dereferences unmapped memory: do not use xmlsec
 * after unloading a crypto library. #xmlSecShutdown() is safe in this respect
 * because it clears the id lists before unloading the libraries.
 *
 * This function is NOT thread safe; the application MUST NOT call it
 * concurrently with other crypto library loading or unloading functions.
 * @param crypto the desired crypto library name ("openssl", "nss", ...).
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecCryptoDLUnloadLibrary(const xmlChar* crypto) {
    xmlSecCryptoDLLibraryPtr lib;
    xmlSecCryptoDLFunctionsPtr libFunctions = NULL;
    xmlSecSize pos;
    int ret;

    xmlSecAssert2(crypto != NULL, -1);

    if(!xmlSecPtrListIsValid(&gXmlSecCryptoDLLibraries)) {
        xmlSecOtherError(XMLSEC_ERRORS_R_DL_FAILED, NULL,
            "the dynamic loading engine is not initialized (xmlSecInit() was not called)");
        return(-1);
    }

    ret = xmlSecCryptoDLLibrariesListFindByName(&gXmlSecCryptoDLLibraries, crypto, &pos);
    if(ret < 0) {
        /* the library is not loaded, nothing to unload */
        return(0);
    }

    lib = (xmlSecCryptoDLLibraryPtr)xmlSecPtrListGetItem(&gXmlSecCryptoDLLibraries, pos);
    if(lib != NULL) {
        /* the library is destroyed by the remove below, so remember its
         * functions table before the remove is called */
        libFunctions = lib->functions;
    }

    ret = xmlSecPtrListRemove(&gXmlSecCryptoDLLibraries, pos);
    if(ret < 0) {
        /* the remove failed, so the library is still in the list; keep
         * the global functions table (it still points to a loaded library) */
        xmlSecInternalError("xmlSecPtrListRemove", NULL);
        return(-1);
    }

    /* the library has been removed from the list and destroyed by the remove
     * above, so `lib` must not be dereferenced anymore; use the saved
     * functions table instead (it is NULL iff the library entry was NULL or
     * had no functions table) and invalidate the global functions table if
     * it belongs to the unloaded library */
    if((libFunctions != NULL) && (libFunctions == gXmlSecCryptoDLFunctions)) {
        gXmlSecCryptoDLFunctions = NULL;
    }

    /* Note: unloading the module unmaps its code and static klass
     * structs, but the key data and transform klasses the backend registered
     * in the core's global lists through xmlSecCryptoDLFunctionsRegisterKeyDataAndTransforms()
     * (see transforms.c xmlSecTransformIdsRegister() and keysdata.c
     * xmlSecKeyDataIdsRegister()/xmlSecKeyDataIdsRegisterDisabled()) are never
     * removed: there is no unregister API today. Any later lookup of those
     * klasses (e.g. xmlSecTransformIdsFindByHref()) dereferences unmapped
     * memory, so continuing to use xmlsec after unloading a crypto backend is
     * not safe. The proper fix requires new unregister APIs (public headers
     * plus transforms.c/keysdata.c) and a policy decision about the unload
     * semantics; it is intentionally not attempted here. */

    return(0);
}

/**
 * @brief Sets the global crypto functions table.
 * @details Sets the global crypto functions/transforms/keys data/keys store
 * table.
 * @param functions the new table.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecCryptoDLSetFunctions(xmlSecCryptoDLFunctionsPtr functions) {
    xmlSecAssert2(functions != NULL, -1);

    gXmlSecCryptoDLFunctions = functions;

    return(0);
}

/**
 * @brief Gets the global crypto functions table.
 * @details Gets the global crypto functions/transforms/keys data/keys store
 * table.
 * @return the table.
 */
xmlSecCryptoDLFunctionsPtr
xmlSecCryptoDLGetFunctions(void) {
    return(gXmlSecCryptoDLFunctions);
}

#endif /* XMLSEC_NO_CRYPTO_DYNAMIC_LOADING */


#define XMLSEC_REGISTER_KEY_DATA(name)      \
    do {                                    \
        if((functions->keyData ## name ## GetKlass != NULL) && (xmlSecKeyDataIdsRegister(functions->keyData ## name ## GetKlass()) < 0)) {    \
            xmlSecInternalError("xmlSecKeyDataIdsRegister", xmlSecKeyDataIdGetName(functions->keyData ## name ## GetKlass()));             \
            return(-1);                                                                                                                       \
        }                                                                                                                                     \
    } while(0)

#define XMLSEC_REGISTER_DISABLED_KEY_DATA(name)      \
    do {                                             \
        if((functions->keyData ## name ## GetKlass != NULL) && (xmlSecKeyDataIdsRegisterDisabled(functions->keyData ## name ## GetKlass()) < 0)) {    \
            xmlSecInternalError("xmlSecKeyDataIdsRegisterDisabled", xmlSecKeyDataIdGetName(functions->keyData ## name ## GetKlass()));             \
            return(-1);                                                                                                                       \
        }                                                                                                                                     \
    } while(0)

#define XMLSEC_REGISTER_TRANSFORM(name)     \
    do {                                    \
        if((functions->transform ## name ## GetKlass != NULL) && (xmlSecTransformIdsRegister(functions->transform ## name ## GetKlass()) < 0)) {   \
            xmlSecInternalError("xmlSecTransformIdsRegister", xmlSecTransformIdGetName(functions->transform ## name ## GetKlass()));          \
            return(-1);                                                                                                                          \
        }                                                                                                                                        \
    } while(0)

#define XMLSEC_REGISTER_DISABLED_TRANSFORM(name)     \
    do {                                             \
        if((functions->transform ## name ## GetKlass != NULL) && (xmlSecTransformIdsRegisterDisabled(functions->transform ## name ## GetKlass()) < 0)) {   \
            xmlSecInternalError("xmlSecTransformIdsRegisterDisabled", xmlSecTransformIdGetName(functions->transform ## name ## GetKlass()));          \
            return(-1);                                                                                                                          \
        }                                                                                                                                        \
    } while(0)


/**
 * @brief Registers key data and transforms from a crypto library.
 * @details Registers the key data and transforms klasses from the @p functions table in xmlsec.
 * @param functions the functions table.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecCryptoDLFunctionsRegisterKeyDataAndTransforms(struct _xmlSecCryptoDLFunctions* functions) {
    xmlSecAssert2(functions != NULL, -1);

    /******************************************************************************
     *
     * Register keys
     *
    *****************************************************************************/

    /* raw key values should not be used in production without understanding of the security risks */
    XMLSEC_REGISTER_DISABLED_KEY_DATA(Aes);                         /* keyDataAesGetKlass */
    XMLSEC_REGISTER_DISABLED_KEY_DATA(Camellia);                    /* keyDataCamelliaGetKlass */
    XMLSEC_REGISTER_DISABLED_KEY_DATA(ChaCha20);                    /* keyDataChaCha20GetKlass */
    XMLSEC_REGISTER_DISABLED_KEY_DATA(ConcatKdf);                   /* keyDataConcatKdfGetKlass */
    XMLSEC_REGISTER_DISABLED_KEY_DATA(Des);                         /* keyDataDesGetKlass */
    XMLSEC_REGISTER_DISABLED_KEY_DATA(Dh);                          /* keyDataDhGetKlass */
    XMLSEC_REGISTER_DISABLED_KEY_DATA(Dsa);                         /* keyDataDsaGetKlass */
    XMLSEC_REGISTER_DISABLED_KEY_DATA(Ec);                          /* keyDataEcGetKlass */
    XMLSEC_REGISTER_DISABLED_KEY_DATA(Gost2001);                    /* keyDataGost2001GetKlass */
    XMLSEC_REGISTER_DISABLED_KEY_DATA(GostR3410_2012_256);          /* keyDataGostR3410_2012_256GetKlass */
    XMLSEC_REGISTER_DISABLED_KEY_DATA(GostR3410_2012_512);          /* keyDataGostR3410_2012_512GetKlass */
    XMLSEC_REGISTER_DISABLED_KEY_DATA(Hmac);                        /* keyDataHmacGetKlass */
    XMLSEC_REGISTER_DISABLED_KEY_DATA(Hkdf);                        /* keyDataHkdfGetKlass */
    XMLSEC_REGISTER_DISABLED_KEY_DATA(MLDSA);                       /* keyDataMLDSAGetKlass */
    XMLSEC_REGISTER_DISABLED_KEY_DATA(MLKEM);                       /* keyDataMLKEMGetKlass */
    XMLSEC_REGISTER_DISABLED_KEY_DATA(Pbkdf2);                      /* keyDataPbkdf2GetKlass */
    XMLSEC_REGISTER_DISABLED_KEY_DATA(Rsa);                         /* keyDataRsaGetKlass */
    XMLSEC_REGISTER_DISABLED_KEY_DATA(SLHDSA);                      /* keyDataSLHDSAGetKlass */
    XMLSEC_REGISTER_DISABLED_KEY_DATA(EdDSA);                       /* keyDataEdDSAGetKlass */
    XMLSEC_REGISTER_DISABLED_KEY_DATA(Xdh);                         /* keyDataXdhGetKlass */

    /* DEREncodedKeyValue key data should not be used in production without understanding of the security risks */
    XMLSEC_REGISTER_DISABLED_KEY_DATA(DEREncodedKeyValue);          /* keyDataDEREncodedKeyValueGetKlass */

    XMLSEC_REGISTER_KEY_DATA(X509);                                 /* keyDataX509GetKlass */
    XMLSEC_REGISTER_KEY_DATA(RawX509Cert);                          /* keyDataRawX509CertGetKlass */


    /******************************************************************************
     *
     * Register transforms
     *
    *****************************************************************************/
    XMLSEC_REGISTER_TRANSFORM(Aes128Cbc);                           /* transformAes128CbcGetKlass */
    XMLSEC_REGISTER_TRANSFORM(Aes192Cbc);                           /* transformAes192CbcGetKlass */
    XMLSEC_REGISTER_TRANSFORM(Aes256Cbc);                           /* transformAes256CbcGetKlass */

    XMLSEC_REGISTER_TRANSFORM(Aes128Gcm);                           /* transformAes128GcmGetKlass */
    XMLSEC_REGISTER_TRANSFORM(Aes192Gcm);                           /* transformAes192GcmGetKlass */
    XMLSEC_REGISTER_TRANSFORM(Aes256Gcm);                           /* transformAes256GcmGetKlass */

    XMLSEC_REGISTER_TRANSFORM(ConcatKdf);                           /* transformConcatKdfGetKlass */

    XMLSEC_REGISTER_TRANSFORM(KWAes128);                            /* transformKWAes128GetKlass */
    XMLSEC_REGISTER_TRANSFORM(KWAes192);                            /* transformKWAes192GetKlass */
    XMLSEC_REGISTER_TRANSFORM(KWAes256);                            /* transformKWAes256GetKlass */

    XMLSEC_REGISTER_TRANSFORM(Camellia128Cbc);                      /* transformCamellia128CbcGetKlass */
    XMLSEC_REGISTER_TRANSFORM(Camellia192Cbc);                      /* transformCamellia192CbcGetKlass */
    XMLSEC_REGISTER_TRANSFORM(Camellia256Cbc);                      /* transformCamellia256CbcGetKlass */

    XMLSEC_REGISTER_TRANSFORM(KWCamellia128);                       /* transformKWCamellia128GetKlass */
    XMLSEC_REGISTER_TRANSFORM(KWCamellia192);                       /* transformKWCamellia192GetKlass */
    XMLSEC_REGISTER_TRANSFORM(KWCamellia256);                       /* transformKWCamellia256GetKlass */

    XMLSEC_REGISTER_DISABLED_TRANSFORM(ChaCha20);                   /* transformChaCha20GetKlass */
    XMLSEC_REGISTER_TRANSFORM(ChaCha20Poly1305);                    /* transformChaCha20Poly1305GetKlass */

    XMLSEC_REGISTER_DISABLED_TRANSFORM(Des3Cbc);                    /* transformDes3CbcGetKlass */

    XMLSEC_REGISTER_DISABLED_TRANSFORM(KWDes3);                     /* transformKWDes3GetKlass */

    XMLSEC_REGISTER_DISABLED_TRANSFORM(Gost2001GostR3411_94);       /* transformGost2001GostR3411_94GetKlass */
    XMLSEC_REGISTER_TRANSFORM(GostR3410_2012GostR3411_2012_256);    /* transformGostR3410_2012GostR3411_2012_256GetKlass */
    XMLSEC_REGISTER_TRANSFORM(GostR3410_2012GostR3411_2012_512);    /* transformGostR3410_2012GostR3411_2012_512GetKlass */

    XMLSEC_REGISTER_DISABLED_TRANSFORM(GostR3411_94);               /* transformGostR3411_94GetKlass */
    XMLSEC_REGISTER_TRANSFORM(GostR3411_2012_256);                  /* transformGostR3411_2012_256GetKlass */
    XMLSEC_REGISTER_TRANSFORM(GostR3411_2012_512);                  /* transformGostR3411_2012_512GetKlass */


    XMLSEC_REGISTER_DISABLED_TRANSFORM(DhEs);                       /* transformDhEsGetKlass */

    XMLSEC_REGISTER_DISABLED_TRANSFORM(DsaSha1);                    /* transformDsaSha1GetKlass */
    XMLSEC_REGISTER_TRANSFORM(DsaSha256);                           /* transformDsaSha256GetKlass */

    XMLSEC_REGISTER_TRANSFORM(Ecdh);                                /* transformEcdhGetKlass */

    XMLSEC_REGISTER_TRANSFORM(X25519);                              /* transformX25519GetKlass */
    XMLSEC_REGISTER_TRANSFORM(X448);                                /* transformX448GetKlass */

    XMLSEC_REGISTER_DISABLED_TRANSFORM(EcdsaRipemd160);             /* transformEcdsaRipemd160GetKlass */

    XMLSEC_REGISTER_DISABLED_TRANSFORM(EcdsaSha1);                  /* transformEcdsaSha1GetKlass */

    XMLSEC_REGISTER_TRANSFORM(EcdsaSha224);                         /* transformEcdsaSha224GetKlass */
    XMLSEC_REGISTER_TRANSFORM(EcdsaSha256);                         /* transformEcdsaSha256GetKlass */
    XMLSEC_REGISTER_TRANSFORM(EcdsaSha384);                         /* transformEcdsaSha384GetKlass */
    XMLSEC_REGISTER_TRANSFORM(EcdsaSha512);                         /* transformEcdsaSha512GetKlass */

    XMLSEC_REGISTER_TRANSFORM(EcdsaSha3_224);                       /* transformEcdsaSha3_224GetKlass */
    XMLSEC_REGISTER_TRANSFORM(EcdsaSha3_256);                       /* transformEcdsaSha3_256GetKlass */
    XMLSEC_REGISTER_TRANSFORM(EcdsaSha3_384);                       /* transformEcdsaSha3_384GetKlass */
    XMLSEC_REGISTER_TRANSFORM(EcdsaSha3_512);                       /* transformEcdsaSha3_512GetKlass */

    XMLSEC_REGISTER_DISABLED_TRANSFORM(HmacMd5);                    /* transformHmacMd5GetKlass */

    XMLSEC_REGISTER_DISABLED_TRANSFORM(HmacRipemd160);              /* transformHmacRipemd160GetKlass */

    XMLSEC_REGISTER_TRANSFORM(HmacSha1);                            /* transformHmacSha1GetKlass */

    XMLSEC_REGISTER_TRANSFORM(HmacSha224);                          /* transformHmacSha224GetKlass */
    XMLSEC_REGISTER_TRANSFORM(HmacSha256);                          /* transformHmacSha256GetKlass */
    XMLSEC_REGISTER_TRANSFORM(HmacSha384);                          /* transformHmacSha384GetKlass */
    XMLSEC_REGISTER_TRANSFORM(HmacSha512);                          /* transformHmacSha512GetKlass */

    XMLSEC_REGISTER_DISABLED_TRANSFORM(Md5);                        /* transformMd5GetKlass */

    XMLSEC_REGISTER_TRANSFORM(MLDSA44);                             /* transformMLDSA44GetKlass */
    XMLSEC_REGISTER_TRANSFORM(MLDSA65);                             /* transformMLDSA65GetKlass */
    XMLSEC_REGISTER_TRANSFORM(MLDSA87);                             /* transformMLDSA87GetKlass */

    XMLSEC_REGISTER_TRANSFORM(MLKEM512);                            /* transformMLKEM512GetKlass */
    XMLSEC_REGISTER_TRANSFORM(MLKEM768);                            /* transformMLKEM768GetKlass */
    XMLSEC_REGISTER_TRANSFORM(MLKEM1024);                           /* transformMLKEM1024GetKlass */

    XMLSEC_REGISTER_TRANSFORM(Hkdf);                                /* transformHkdfGetKlass */
    XMLSEC_REGISTER_TRANSFORM(Pbkdf2);                              /* transformPbkdf2GetKlass */

    XMLSEC_REGISTER_DISABLED_TRANSFORM(Ripemd160);                  /* transformRipemd160GetKlass */

    XMLSEC_REGISTER_DISABLED_TRANSFORM(RsaMd5);                     /* transformRsaMd5GetKlass */

    XMLSEC_REGISTER_DISABLED_TRANSFORM(RsaRipemd160);               /* transformRsaRipemd160GetKlass */

    XMLSEC_REGISTER_DISABLED_TRANSFORM(RsaSha1);                    /* transformRsaSha1GetKlass */

    XMLSEC_REGISTER_TRANSFORM(RsaSha224);                           /* transformRsaSha224GetKlass */
    XMLSEC_REGISTER_TRANSFORM(RsaSha256);                           /* transformRsaSha256GetKlass */
    XMLSEC_REGISTER_TRANSFORM(RsaSha384);                           /* transformRsaSha384GetKlass */
    XMLSEC_REGISTER_TRANSFORM(RsaSha512);                           /* transformRsaSha512GetKlass */

    XMLSEC_REGISTER_DISABLED_TRANSFORM(RsaPssSha1);                 /* transformRsaPssSha1GetKlass */

    XMLSEC_REGISTER_TRANSFORM(RsaPssSha224);                        /* transformRsaPssSha224GetKlass */
    XMLSEC_REGISTER_TRANSFORM(RsaPssSha256);                        /* transformRsaPssSha256GetKlass */
    XMLSEC_REGISTER_TRANSFORM(RsaPssSha384);                        /* transformRsaPssSha384GetKlass */
    XMLSEC_REGISTER_TRANSFORM(RsaPssSha512);                        /* transformRsaPssSha512GetKlass */

    XMLSEC_REGISTER_TRANSFORM(RsaPssSha3_224);                      /* transformRsaPssSha3_224GetKlass */
    XMLSEC_REGISTER_TRANSFORM(RsaPssSha3_256);                      /* transformRsaPssSha3_256GetKlass */
    XMLSEC_REGISTER_TRANSFORM(RsaPssSha3_384);                      /* transformRsaPssSha3_384GetKlass */
    XMLSEC_REGISTER_TRANSFORM(RsaPssSha3_512);                      /* transformRsaPssSha3_512GetKlass */

    XMLSEC_REGISTER_DISABLED_TRANSFORM(RsaPkcs1);                   /* transformRsaPkcs1GetKlass */

    XMLSEC_REGISTER_TRANSFORM(RsaOaep);                             /* transformRsaOaepGetKlass */
    XMLSEC_REGISTER_TRANSFORM(RsaOaepEnc11);                        /* transformRsaOaepEnc11GetKlass */

    XMLSEC_REGISTER_TRANSFORM(SLHDSA_SHA2_128f);                    /* transformSLHDSA_SHA2_128fGetKlass */
    XMLSEC_REGISTER_TRANSFORM(SLHDSA_SHA2_128s);                    /* transformSLHDSA_SHA2_128sGetKlass */
    XMLSEC_REGISTER_TRANSFORM(SLHDSA_SHA2_192f);                    /* transformSLHDSA_SHA2_192fGetKlass */
    XMLSEC_REGISTER_TRANSFORM(SLHDSA_SHA2_192s);                    /* transformSLHDSA_SHA2_192sGetKlass */
    XMLSEC_REGISTER_TRANSFORM(SLHDSA_SHA2_256f);                    /* transformSLHDSA_SHA2_256fGetKlass */
    XMLSEC_REGISTER_TRANSFORM(SLHDSA_SHA2_256s);                    /* transformSLHDSA_SHA2_256sGetKlass */

    XMLSEC_REGISTER_TRANSFORM(EdDSAEd25519);                        /* transformEdDSAEd25519GetKlass */
    XMLSEC_REGISTER_TRANSFORM(EdDSAEd25519ctx);                     /* transformEdDSAEd25519ctxGetKlass */
    XMLSEC_REGISTER_TRANSFORM(EdDSAEd25519ph);                      /* transformEdDSAEd25519phGetKlass */
    XMLSEC_REGISTER_TRANSFORM(EdDSAEd448);                          /* transformEdDSAEd448GetKlass */
    XMLSEC_REGISTER_TRANSFORM(EdDSAEd448ph);                        /* transformEdDSAEd448phGetKlass */

    XMLSEC_REGISTER_DISABLED_TRANSFORM(Sha1);                       /* transformSha1GetKlass */

    XMLSEC_REGISTER_TRANSFORM(Sha224);                              /* transformSha224GetKlass */
    XMLSEC_REGISTER_TRANSFORM(Sha256);                              /* transformSha256GetKlass */
    XMLSEC_REGISTER_TRANSFORM(Sha384);                              /* transformSha384GetKlass */
    XMLSEC_REGISTER_TRANSFORM(Sha512);                              /* transformSha512GetKlass */

    XMLSEC_REGISTER_TRANSFORM(Sha3_224);                            /* transformSha3_224GetKlass */
    XMLSEC_REGISTER_TRANSFORM(Sha3_256);                            /* transformSha3_256GetKlass */
    XMLSEC_REGISTER_TRANSFORM(Sha3_384);                            /* transformSha3_384GetKlass */
    XMLSEC_REGISTER_TRANSFORM(Sha3_512);                            /* transformSha3_512GetKlass */

    /* done */
    return(0);
}
