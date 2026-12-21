/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_errors
 * @brief Error reporting and logging functions.
 */
#include "globals.h"

#include <stdarg.h>
#include <string.h>

#include <libxml/tree.h>
#include <libxml/xmlstring.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/private.h>
#include <xmlsec/errors.h>

#define XMLSEC_ERRORS_BUFFER_SIZE       1024

/* Shown when the error message formatting fails; must fit into
 * xmlChar[XMLSEC_ERRORS_BUFFER_SIZE] (see xmlSecError()) */
static const xmlChar fatal_error[] = "Cannot format error message";

typedef struct _xmlSecErrorDescription                  xmlSecErrorDescription, *xmlSecErrorDescriptionPtr;
struct _xmlSecErrorDescription {
    int                 errorCode;
    const char*         errorMsg;
};

static const xmlSecErrorDescription xmlSecErrorsTable[] = {
  { XMLSEC_ERRORS_R_XMLSEC_FAILED,              "xmlsec library function failed" },
  { XMLSEC_ERRORS_R_MALLOC_FAILED,              "malloc function failed" },
  { XMLSEC_ERRORS_R_STRDUP_FAILED,              "strdup function failed" },
  { XMLSEC_ERRORS_R_CRYPTO_FAILED,              "crypto library function failed" },
  { XMLSEC_ERRORS_R_XML_FAILED,                 "libxml2 library function failed" },
  { XMLSEC_ERRORS_R_XSLT_FAILED,                "libxslt library function failed" },
  { XMLSEC_ERRORS_R_IO_FAILED,                  "io function failed" },
  { XMLSEC_ERRORS_R_DISABLED,                   "feature is disabled" },
  { XMLSEC_ERRORS_R_NOT_IMPLEMENTED,            "feature is not implemented" },
  { XMLSEC_ERRORS_R_INVALID_CONFIG,             "invalid configuration" },
  { XMLSEC_ERRORS_R_INVALID_SIZE,               "invalid size" },
  { XMLSEC_ERRORS_R_INVALID_DATA,               "invalid data" },
  { XMLSEC_ERRORS_R_INVALID_RESULT,             "invalid result" },
  { XMLSEC_ERRORS_R_INVALID_TYPE,               "invalid type" },
  { XMLSEC_ERRORS_R_INVALID_OPERATION,          "invalid operation" },
  { XMLSEC_ERRORS_R_INVALID_STATUS,             "invalid status" },
  { XMLSEC_ERRORS_R_INVALID_FORMAT,             "invalid format" },
  { XMLSEC_ERRORS_R_DATA_NOT_MATCH,             "data does not match" },
  { XMLSEC_ERRORS_R_INVALID_VERSION,            "invalid version" },
  { XMLSEC_ERRORS_R_INVALID_NODE,               "invalid node" },
  { XMLSEC_ERRORS_R_INVALID_NODE_CONTENT,       "invalid node content" },
  { XMLSEC_ERRORS_R_INVALID_NODE_ATTRIBUTE,     "invalid node attribute" },
  { XMLSEC_ERRORS_R_MISSING_NODE_ATTRIBUTE,     "missing node attribute" },
  { XMLSEC_ERRORS_R_NODE_ALREADY_PRESENT,       "node already present" },
  { XMLSEC_ERRORS_R_UNEXPECTED_NODE,            "unexpected node" },
  { XMLSEC_ERRORS_R_NODE_NOT_FOUND,             "node not found" },
  { XMLSEC_ERRORS_R_INVALID_TRANSFORM,          "invalid transform" },
  { XMLSEC_ERRORS_R_INVALID_TRANSFORM_KEY,      "invalid transform key" },
  { XMLSEC_ERRORS_R_INVALID_URI_TYPE,           "invalid URI type" },
  { XMLSEC_ERRORS_R_TRANSFORM_SAME_DOCUMENT_REQUIRED,   "same document is required for transform" },
  { XMLSEC_ERRORS_R_TRANSFORM_DISABLED,         "transform is disabled" },
  { XMLSEC_ERRORS_R_INVALID_ALGORITHM,          "invalid or unsupported algorithm" },
  { XMLSEC_ERRORS_R_INVALID_KEY_DATA,           "invalid key data" },
  { XMLSEC_ERRORS_R_KEY_DATA_NOT_FOUND,         "key data is not found" },
  { XMLSEC_ERRORS_R_KEY_DATA_ALREADY_EXIST,     "key data already exists" },
  { XMLSEC_ERRORS_R_INVALID_KEY_DATA_SIZE,      "invalid key data size" },
  { XMLSEC_ERRORS_R_KEY_NOT_FOUND,              "key is not found" },
  { XMLSEC_ERRORS_R_KEYDATA_DISABLED,           "key data is disabled" },
  { XMLSEC_ERRORS_R_MAX_RETRIEVALS_LEVEL,       "maximum key retrieval level" },
  { XMLSEC_ERRORS_R_RETRIEVAL_TYPE_MISMATCH,    "key retrieval type mismatch" },
  { XMLSEC_ERRORS_R_MAX_KEYINFOREFERENCE_LEVEL, "maximum KeyInfoReference level" },
  { XMLSEC_ERRORS_R_MAX_KEYINFO_CHILDREN,       "maximum number of KeyInfo children" },
  { XMLSEC_ERRORS_R_MAX_X509DATA_CHILDREN,      "maximum number of X509Data children" },
  { XMLSEC_ERRORS_R_MAX_TRANSFORMS_CHILDREN,    "maximum number of Transforms children" },
  { XMLSEC_ERRORS_R_MAX_REFERENCES,             "maximum number of references" },
  { XMLSEC_ERRORS_R_MAX_ENCKEY_LEVEL,           "maximum encrypted key level" },
  { XMLSEC_ERRORS_R_CERT_VERIFY_FAILED,         "certificate verification failed" },
  { XMLSEC_ERRORS_R_CERT_NOT_FOUND,             "certificate is not found" },
  { XMLSEC_ERRORS_R_CERT_REVOKED,               "certificate is revoked" },
  { XMLSEC_ERRORS_R_CERT_ISSUER_FAILED,         "certificate issuer check failed" },
  { XMLSEC_ERRORS_R_CERT_NOT_YET_VALID,         "certificate is not yet valid" },
  { XMLSEC_ERRORS_R_CERT_HAS_EXPIRED,           "certificate has expired" },
  { XMLSEC_ERRORS_R_CRL_VERIFY_FAILED,          "CRL verification failed" },
  { XMLSEC_ERRORS_R_CRL_NOT_YET_VALID,          "CRL is not yet valid" },
  { XMLSEC_ERRORS_R_CRL_HAS_EXPIRED,            "CRL has expired" },
  { XMLSEC_ERRORS_R_DSIG_NO_REFERENCES,         "reference nodes are not found" },
  { XMLSEC_ERRORS_R_DSIG_INVALID_REFERENCE,     "reference verification failed" },
  { XMLSEC_ERRORS_R_ASSERTION,                  "assertion" },
  { XMLSEC_ERRORS_R_CAST_IMPOSSIBLE,            "cast from one type to another is impossible" },
  { XMLSEC_ERRORS_R_DL_FAILED,                  "dynamic library loading failed" },
};

/* We have a system callback that can be set by the xmlsec-crypto library and the user callback
 * that the user can set. We always prioritize the user callback if set.
 *
 * NOTE: The global state below (the callbacks, xmlSecErrorsClbkIsSetByUser,
 * xmlSecPrintErrorMessages and gXmlSecErrorsPrintCryptoLibraryLogOnExitIsEnabled) is plain
 * mutable state that is read and written without any synchronization. These functions are therefore NOT thread-safe:
 * calling a setter concurrently while another thread reports an error is a data race. Applications
 * must serialize access to the setters (e.g. configure them before spawning threads). */
static xmlSecErrorsCallback xmlSecErrorsSystemClbk = xmlSecErrorsDefaultCallback;
static xmlSecErrorsCallback xmlSecErrorsUserClbk   = NULL;
static int xmlSecErrorsClbkIsSetByUser = 0;

static int xmlSecPrintErrorMessages = 1;       /* whether the error messages will be printed immediately */

static int gXmlSecErrorsPrintCryptoLibraryLogOnExitIsEnabled = 0;

/**
 * @brief Initializes the errors reporting.
 * @details Initializes the errors reporting. It is called from #xmlSecInit function,
 * and applications must not call this function directly.
 */
void
xmlSecErrorsInit(void) {
}

/**
 * @brief Cleans up the errors reporting.
 * @details Cleans up the errors reporting. It is called from #xmlSecShutdown function,
 * and applications must not call this function directly.
 */
void
xmlSecErrorsShutdown(void) {
    /* Reset the callbacks to the built-in defaults: the system callback may
     * point into a crypto back-end library that is about to be (or has already
     * been) unloaded, and the user callback/precedence flag must go back to
     * the initial state so that a later xmlSecInit() starts fresh */
    xmlSecErrorsSystemClbk = xmlSecErrorsDefaultCallback;
    xmlSecErrorsUserClbk   = NULL;
    xmlSecErrorsClbkIsSetByUser = 0;

    /* reset the rest of the module state the same way (the values the globals
     * start with), so that an xmlSecShutdown() / xmlSecInit() cycle does not
     * leave a previously configured error output configuration behind */
    xmlSecPrintErrorMessages = 1;
    gXmlSecErrorsPrintCryptoLibraryLogOnExitIsEnabled = 0;
}

/**
 * @brief Sets the errors callback function.
 * @details Sets the errors callback function to @p callback that will be called
 * every time an error occurs. If @p callback is NULL then the errors output will be suppressed.
 *
 * This function is not thread-safe (see the module notes).
 * @param callback the new errors callback function, or NULL to suppress error output.
 */
void
xmlSecErrorsSetCallback(xmlSecErrorsCallback callback) {
    xmlSecErrorsUserClbk = callback;
    xmlSecErrorsClbkIsSetByUser = 1;
}

/**
 * @brief Clears the custom errors callback function.
 * @details Clears the custom errors callback function, so the errors are
 * reported through the system errors callback again (see xmlSecErrorsSetSystemCallback).
 * Note that the system callback is not necessarily the built-in default #xmlSecErrorsDefaultCallback:
 * a loaded crypto back-end installs its own system callback (see xmlSecErrorsSetSystemCallback),
 * and that callback is the one used after this function returns.
 * This function is not thread-safe (see the module notes).
 */
void
xmlSecErrorsClearCallback(void) {
    xmlSecErrorsUserClbk = NULL;
    xmlSecErrorsClbkIsSetByUser = 0;
}

/**
 * @brief Sets the system errors callback function.
 * @details Sets the system errors callback function to @p callback that will be
 * called every time an error occurs, unless a custom errors callback is set
 * using #xmlSecErrorsSetCallback (which takes precedence). If @p callback is NULL
 * then the system errors output will be suppressed.
 * This function is not thread-safe (see the module notes).
 * @param callback the new system errors callback function, or NULL to suppress error output.
 */
void
xmlSecErrorsSetSystemCallback(xmlSecErrorsCallback callback) {
    xmlSecErrorsSystemClbk = callback;
}

/**
 * @brief The default error reporting callback using LibXML.
 * @details The default error reporting callback that utilizes the LibXML
 * error reporting xmlGenericError function. Use the
 * #xmlSecErrorsDefaultCallbackEnableOutput function, or install a NULL
 * callback with #xmlSecErrorsSetCallback, to suppress the error output;
 * any non-NULL callback replaces this one instead of silencing it, and
 * #xmlSecErrorsClearCallback restores the system callback.
 * @param file the error location file name (__FILE__ macro).
 * @param line the error location line number (__LINE__ macro).
 * @param func the error location function name (XMLSEC_FUNCTION macro).
 * @param errorObject the specific error object
 * @param errorSubject the specific error subject.
 * @param reason the error code.
 * @param msg the additional error message.
 */
void
xmlSecErrorsDefaultCallback(const char* file, int line, const char* func,
                            const char* errorObject, const char* errorSubject,
                            int reason, const char* msg) {
    if(xmlSecPrintErrorMessages) {
        const char* error_msg = NULL;
        xmlSecSize ii;

        /* find the error message (if any) */
        for(ii = 0; ii < (sizeof(xmlSecErrorsTable) / sizeof(xmlSecErrorsTable[0])); ++ii) {
            const xmlSecErrorDescription * desc = &(xmlSecErrorsTable[ii]);
            if(desc->errorCode == reason) {
                error_msg = desc->errorMsg;
                break;
            }
        }
        if(xmlGenericError != NULL) {
            xmlGenericError(xmlGenericErrorContext,
                "func=%s:file=%s:line=%d:obj=%s:subj=%s:error=%d:%s:%s\n",
                (func != NULL) ? func : "unknown",
                (file != NULL) ? file : "unknown",
                line,
                (errorObject != NULL) ? errorObject : "unknown",
                (errorSubject != NULL) ? errorSubject : "unknown",
                reason,
                (error_msg != NULL) ? error_msg : "",
                (msg != NULL) ? msg : "");
        }
    }
}

/**
 * @brief Enables or disables output from the default errors callback.
 * @details Enables or disables calling the LibXML2 callback from the default
 * errors callback.
 * @param enabled the flag.
 */
void
xmlSecErrorsDefaultCallbackEnableOutput(int enabled) {
    /* normalize to 0/1 */
    xmlSecPrintErrorMessages = (enabled != 0) ? 1 : 0;
}

/**
 * @brief Gets the known error code at position @p pos.
 * @details The known error codes are enumerated by position in the internal
 * table. Positions are an implementation detail and may change between
 * releases (new error codes are inserted into the numeric gaps of the public
 * error codes, which shifts the later positions), so iterate starting from
 * zero until #xmlSecErrorsGetCode returns 0 (or #xmlSecErrorsGetMsg returns
 * NULL) instead of caching or hard-coding positions.
 * @param pos the error position.
 * @return the known error code or 0 if @p pos is greater than or equal to
 * the total number of known error codes.
 */
int
xmlSecErrorsGetCode(xmlSecSize pos) {
    /* cannot use asserts here! */
    if(pos < sizeof(xmlSecErrorsTable) / sizeof(xmlSecErrorsTable[0])) {
        return(xmlSecErrorsTable[pos].errorCode);
    }
    return(0);
}

/**
 * @brief Gets the known error message at position @p pos.
 * @details Positions are only stable within a single release, see
 * #xmlSecErrorsGetCode.
 * @param pos the error position.
 * @return the known error message or NULL if @p pos is greater than or equal to
 * the total number of known error codes.
 */
const char*
xmlSecErrorsGetMsg(xmlSecSize pos) {
    /* cannot use asserts here! */
    if(pos < sizeof(xmlSecErrorsTable) / sizeof(xmlSecErrorsTable[0])) {
        return(xmlSecErrorsTable[pos].errorMsg);
    }
    return(NULL);
}

/**
 * @brief Reports an error to the error callback.
 * @details Reports an error to the application specific callback installed
 * using the #xmlSecErrorsSetCallback function (if set), or to the system
 * callback otherwise. The system callback is installed by the crypto libraries
 * (using the internal xmlSecErrorsSetSystemCallback() function) and defaults
 * to #xmlSecErrorsDefaultCallback.
 * @param file the error location filename (__FILE__).
 * @param line the error location line number (__LINE__).
 * @param func the error location function name (XMLSEC_FUNCTION macro).
 * @param errorObject the specific error object (e.g. transform, key data, etc).
 * @param errorSubject the specific error subject (e.g. failed function name).
 * @param reason the error code.
 * @param msg the error message in printf format (NULL for no message; the
 *        formatted message is truncated to the size of the internal buffer).
 * @param ... the parameters for the @p msg.
 */
void
xmlSecError(
    const char* file, int line, const char* func,
    const char* errorObject, const char* errorSubject,
    int reason, const char* msg, ...
) {
    xmlSecErrorsCallback callback = (xmlSecErrorsClbkIsSetByUser != 0) ? xmlSecErrorsUserClbk : xmlSecErrorsSystemClbk;
    if(callback != NULL) {
        xmlChar error_msg[XMLSEC_ERRORS_BUFFER_SIZE];
        int ret;

        if(msg != NULL) {
            /* Make Coverity and C23 happy */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L
            va_list va = {0};
#else /* defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L */
            va_list va;
#endif /* defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L */

            va_start(va, msg);
            ret = xmlStrVPrintf(error_msg, sizeof(error_msg), msg, va);
            if(ret < 0) {
                /* Can't really report an error from an error callback */
                memcpy(error_msg, fatal_error, sizeof(fatal_error)); /* the terminating NUL is copied too */
            }
            /* If the message was truncated (ret >= (int)sizeof(error_msg)),
             * then xmlStrVPrintf() (like snprintf()) has already written a
             * NUL terminated truncated message into error_msg: keep it because
             * a truncated message is more useful than a generic error */
            error_msg[sizeof(error_msg) - 1] = '\0'; /* just in case */
            va_end(va);
        } else {
            error_msg[0] = '\0';
        }
        callback(file, line, func, errorObject, errorSubject, reason, (char*)error_msg);
    }
}

/**
 * @brief Enables or disables the crypto library error log dump on exit.
 * @details Enables or disables the crypto library error log dump on exit (only supported by OpenSSL).
 * @param enabled the flag.
 */
void
xmlSecErrorsPrintCryptoLibraryLogOnExitSet(int enabled) {
    gXmlSecErrorsPrintCryptoLibraryLogOnExitIsEnabled = (enabled != 0) ? 1 : 0;
}

/**
 * @brief Returns 1 if the crypto library error log dump on exit is enabled.
 * @details Returns 1 if the crypto library error log dump on exit is enabled or 0 otherwise (only supported by OpenSSL).
 * @return 1 if the crypto library error log dump on exit is enabled, 0 otherwise.
 */
int
xmlSecErrorsPrintCryptoLibraryLogOnExitIsEnabled(void) {
    return(gXmlSecErrorsPrintCryptoLibraryLogOnExitIsEnabled);
}
