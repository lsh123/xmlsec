/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief Internal type casting helper macros.
 */
#ifndef XMLSEC_CAST_HELPERS_H
#define XMLSEC_CAST_HELPERS_H


#ifndef XMLSEC_PRIVATE
#error "cast_helpers.h file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries"
#endif /* XMLSEC_PRIVATE */

#include <limits.h>
#include <xmlsec/xmlsec.h>
#include <xmlsec/private/keydata.h>
#include <xmlsec/private/keymngr.h>
#include "errors_helpers.h"

/******************************************************************************
 *
 * Main macros to help with casting. Each macro checks that the source value
 * fits into the destination type's range before casting. The source value is
 * evaluated exactly once.
 *
 * NOTE: errorAction MUST transfer control out of the block (e.g. return or goto),
 * because the assignment (dstVal) = (dstType)(srcVal) executes unconditionally
 * after the if-block.
 *
 *****************************************************************************/
/* we assume that dstMin and dstMax are representable in srcType */
#define XMLSEC_SAFE_CAST_MIN_MAX_CHECK(srcType, srcVal, srcFmt, dstType, dstVal, dstFmt, dstMin, dstMax, errorAction, errorObject) \
    do {                                                                                      \
        srcType _xmlsec_srcVal = (srcVal);                                                    \
        if((_xmlsec_srcVal < (srcType)(dstMin)) || (_xmlsec_srcVal > (srcType)(dstMax))) {    \
            xmlSecImpossibleCastError(srcType, _xmlsec_srcVal, srcFmt,                        \
                dstType, dstMin, dstMax, dstFmt, (errorObject));                              \
            errorAction;                                                                      \
        }                                                                                     \
        (dstVal) = (dstType)_xmlsec_srcVal;                                                   \
    } while(0)

/* we assume that dstType_min <= srcType_min and srcType_max >= dstType_max */
#define XMLSEC_SAFE_CAST_MAX_CHECK(srcType, srcVal, srcFmt, dstType, dstVal, dstFmt, dstMin, dstMax, errorAction, errorObject) \
    do {                                                                      \
        srcType _xmlsec_srcVal = (srcVal);                                    \
        if(_xmlsec_srcVal > (srcType)(dstMax)) {                              \
            xmlSecImpossibleCastError(srcType, _xmlsec_srcVal, srcFmt,        \
                dstType, dstMin, dstMax, dstFmt, (errorObject));              \
            errorAction;                                                      \
        }                                                                     \
        (dstVal) = (dstType)_xmlsec_srcVal;                                   \
    } while(0)


/* we assume that srcType_min <= dstType_min and srcType_max <= dstType_max */
#define XMLSEC_SAFE_CAST_MIN_CHECK(srcType, srcVal, srcFmt, dstType, dstVal, dstFmt, dstMin, dstMax, errorAction, errorObject) \
    do {                                                                      \
        srcType _xmlsec_srcVal = (srcVal);                                    \
        if(_xmlsec_srcVal < (srcType)(dstMin)) {                              \
            xmlSecImpossibleCastError(srcType, _xmlsec_srcVal, srcFmt,        \
                dstType, dstMin, dstMax, dstFmt, (errorObject));              \
            errorAction;                                                      \
        }                                                                     \
        (dstVal) = (dstType)_xmlsec_srcVal;                                   \
    } while(0)


/******************************************************************************
 *
 *  TO_BYTE
 *
 *****************************************************************************/

/* Safe cast with limits check: int -> xmlSecByte (checks both min and max) */
#define XMLSEC_SAFE_CAST_INT_TO_BYTE(srcVal, dstVal, errorAction, errorObject) \
    XMLSEC_SAFE_CAST_MIN_MAX_CHECK(int, (srcVal), "%d",                        \
        xmlSecByte, (dstVal), "%d", 0, 255,                                    \
        errorAction, (errorObject))

/* Safe cast with limits check: unsigned int -> xmlSecByte (unsigned int is non-negative, so only the max is checked) */
#define XMLSEC_SAFE_CAST_UINT_TO_BYTE(srcVal, dstVal, errorAction, errorObject) \
    XMLSEC_SAFE_CAST_MAX_CHECK(unsigned int, (srcVal), "%u",                    \
        xmlSecByte, (dstVal), "%d", 0, 255,                                     \
        errorAction, (errorObject))

/* Safe cast with limits check: xmlSecSize -> xmlSecByte (xmlSecSize is non-negative, so only the max is checked) */
#define XMLSEC_SAFE_CAST_SIZE_TO_BYTE(srcVal, dstVal, errorAction, errorObject) \
    XMLSEC_SAFE_CAST_MAX_CHECK(xmlSecSize, (srcVal), XMLSEC_SIZE_FMT,           \
        xmlSecByte, (dstVal), "%d", 0, 255,                                     \
        errorAction, (errorObject))

/******************************************************************************
 *
 *  TO_INT
 *
 *****************************************************************************/

/* Safe cast with limits check: unsigned int -> int (unsigned int is non-negative, so only the max is checked) */
#define XMLSEC_SAFE_CAST_UINT_TO_INT(srcVal, dstVal, errorAction, errorObject) \
    XMLSEC_SAFE_CAST_MAX_CHECK(unsigned int, (srcVal), "%u",                   \
        int, (dstVal), "%d", INT_MIN, INT_MAX,                                 \
        errorAction, (errorObject))

/* Safe cast with limits check: unsigned long -> int (unsigned long is non-negative, so only the max is checked) */
#define XMLSEC_SAFE_CAST_ULONG_TO_INT(srcVal, dstVal, errorAction, errorObject) \
    XMLSEC_SAFE_CAST_MAX_CHECK(unsigned long, (srcVal), "%lu",                 \
        int, (dstVal), "%d", INT_MIN, INT_MAX,                                 \
        errorAction, (errorObject))

/* Safe cast with limits check: unsigned long long -> int (unsigned long long is non-negative, so only the max is checked) */
#if (ULLONG_MAX > INT_MAX)

#define XMLSEC_SAFE_CAST_ULLONG_TO_INT(srcVal, dstVal, errorAction, errorObject) \
    XMLSEC_SAFE_CAST_MAX_CHECK(unsigned long long, (srcVal), "%llu",             \
        int, (dstVal), "%d", INT_MIN, INT_MAX,                                   \
        errorAction, (errorObject))

#else /* (ULLONG_MAX > INT_MAX) */

#define XMLSEC_SAFE_CAST_ULLONG_TO_INT(srcVal, dstVal, errorAction, errorObject) \
    do {                                                                        \
        (dstVal) = (srcVal); /* errorAction/errorObject unused: cast always fits */ \
    } while(0)

#endif /* (ULLONG_MAX > INT_MAX) */

/* Safe cast with limits check: long -> int (checks both min and max) */
#define XMLSEC_SAFE_CAST_LONG_TO_INT(srcVal, dstVal, errorAction, errorObject) \
    XMLSEC_SAFE_CAST_MIN_MAX_CHECK(long, (srcVal), "%ld",                      \
        int, (dstVal), "%d", INT_MIN, INT_MAX,                                 \
        errorAction, (errorObject))

/* Safe cast with limits check: size_t -> int (size_t is non-negative, so only the max is checked) */
#if (SIZE_MAX > INT_MAX)

#define XMLSEC_SAFE_CAST_SIZE_T_TO_INT(srcVal, dstVal, errorAction, errorObject) \
    XMLSEC_SAFE_CAST_MAX_CHECK(size_t, (srcVal), XMLSEC_SIZE_T_FMT,             \
        int, (dstVal), "%d", INT_MIN, INT_MAX,                                  \
        errorAction, (errorObject))

#else /* (SIZE_MAX > INT_MAX) */

#define XMLSEC_SAFE_CAST_SIZE_T_TO_INT(srcVal, dstVal, errorAction, errorObject) \
    do {                                                                        \
        (dstVal) = (srcVal); /* errorAction/errorObject unused: cast always fits */ \
    } while(0)

#endif /* (SIZE_MAX > INT_MAX) */

/* Safe cast with limits check: xmlSecSize -> int (xmlSecSize is non-negative, so only the max is checked) */
#if (XMLSEC_SIZE_MAX > INT_MAX)

#define XMLSEC_SAFE_CAST_SIZE_TO_INT(srcVal, dstVal, errorAction, errorObject) \
    XMLSEC_SAFE_CAST_MAX_CHECK(xmlSecSize, (srcVal), XMLSEC_SIZE_FMT,          \
        int, (dstVal), "%d", INT_MIN, INT_MAX,                                 \
        errorAction, (errorObject))

#else /* (XMLSEC_SIZE_MAX > INT_MAX) */

#define XMLSEC_SAFE_CAST_SIZE_TO_INT(srcVal, dstVal, errorAction, errorObject) \
    do {                                                                        \
        (dstVal) = (srcVal); /* errorAction/errorObject unused: cast always fits */ \
    } while(0)

#endif /* (XMLSEC_SIZE_MAX > INT_MAX) */

/* Safe cast with limits check: ptrdiff_t -> int. Special case since ptrdiff_t
  * is platform dependent and there is no good way to print it. Cast to long long
  * should be good enough and will only affect output in the logs. */
#define XMLSEC_SAFE_CAST_PTRDIFF_TO_INT(srcVal, dstVal, errorAction, errorObject) \
    do {                                                                        \
        ptrdiff_t _xmlsec_srcVal = (srcVal);                                    \
        if((_xmlsec_srcVal < INT_MIN) || (_xmlsec_srcVal > INT_MAX)) {          \
            xmlSecImpossibleCastError(ptrdiff_t, (long long)_xmlsec_srcVal, "%lld", \
                int, INT_MIN, INT_MAX, "%d", (errorObject));                   \
            errorAction;                                                       \
        }                                                                      \
        (dstVal) = (int)_xmlsec_srcVal;                                        \
    } while(0)

/* Safe cast with limits check: ptrdiff_t -> xmlSecSize (xmlSecSize is non-negative, so the min bound is 0).
   Only the lower bound is checked: on all supported platforms ptrdiff_t and size_t (xmlSecSize) have the
   same width, so any non-negative ptrdiff_t always fits into xmlSecSize and the upper bound would be unreachable.
   Special case since ptrdiff_t is platform dependent and there is no good way to print it. Cast to long long
   should be good enough and will only affect output in the logs. */
#define XMLSEC_SAFE_CAST_PTRDIFF_TO_SIZE(srcVal, dstVal, errorAction, errorObject) \
    do {                                                                        \
        ptrdiff_t _xmlsec_srcVal = (srcVal);                                    \
        if(_xmlsec_srcVal < 0) {                                                 \
            xmlSecImpossibleCastError(ptrdiff_t, (long long)_xmlsec_srcVal, "%lld", \
                xmlSecSize, XMLSEC_SIZE_MIN, XMLSEC_SIZE_MAX, XMLSEC_SIZE_FMT,  \
                (errorObject));                                                 \
            errorAction;                                                        \
        }                                                                       \
        (dstVal) = (xmlSecSize)_xmlsec_srcVal;                                  \
    } while(0)


/******************************************************************************
 *
 *  TO_UINT
 *
 *****************************************************************************/

/* Safe cast with limits check: int -> unsigned int (unsigned int is non-negative, so only the min is checked) */
#define XMLSEC_SAFE_CAST_INT_TO_UINT(srcVal, dstVal, errorAction, errorObject) \
    XMLSEC_SAFE_CAST_MIN_CHECK(int, (srcVal), "%d",                            \
        unsigned int, (dstVal), "%u", 0U, UINT_MAX,                            \
        errorAction, (errorObject))

/* Safe cast with limits check: size_t -> unsigned int (size_t is non-negative, so only the max is checked) */
#if (SIZE_MAX > UINT_MAX)

#define XMLSEC_SAFE_CAST_SIZE_T_TO_UINT(srcVal, dstVal, errorAction, errorObject) \
    XMLSEC_SAFE_CAST_MAX_CHECK(size_t, (srcVal), XMLSEC_SIZE_T_FMT,            \
        unsigned int, (dstVal), "%u", 0U, UINT_MAX,                            \
        errorAction, (errorObject))

#else /* (SIZE_MAX > UINT_MAX) */

#define XMLSEC_SAFE_CAST_SIZE_T_TO_UINT(srcVal, dstVal, errorAction, errorObject) \
    do {                                                                        \
        (dstVal) = (srcVal); /* errorAction/errorObject unused: cast always fits */ \
    } while(0)

#endif /* (SIZE_MAX > UINT_MAX) */

/* Safe cast with limits check: xmlSecSize -> unsigned int (xmlSecSize is non-negative, so only the max is checked) */
#if (XMLSEC_SIZE_MAX > UINT_MAX)

#define XMLSEC_SAFE_CAST_SIZE_TO_UINT(srcVal, dstVal, errorAction, errorObject) \
    XMLSEC_SAFE_CAST_MAX_CHECK(xmlSecSize, (srcVal), XMLSEC_SIZE_FMT,          \
        unsigned int, (dstVal), "%u", 0U, UINT_MAX,                            \
        errorAction, (errorObject))

#else /* (XMLSEC_SIZE_MAX > UINT_MAX) */

#define XMLSEC_SAFE_CAST_SIZE_TO_UINT(srcVal, dstVal, errorAction, errorObject) \
    do {                                                                        \
        (dstVal) = (srcVal); /* errorAction/errorObject unused: cast always fits */ \
    } while(0)

#endif /* (XMLSEC_SIZE_MAX > UINT_MAX) */

/******************************************************************************
 *
 *  TO_LONG
 *
 *****************************************************************************/

/* Safe cast with limits check: unsigned int -> long (unsigned int is non-negative, so only the max is checked) */
#if (UINT_MAX > LONG_MAX)

#define XMLSEC_SAFE_CAST_UINT_TO_LONG(srcVal, dstVal, errorAction, errorObject) \
    XMLSEC_SAFE_CAST_MAX_CHECK(unsigned int, (srcVal), "%u",                    \
        long, (dstVal), "%ld", LONG_MIN, LONG_MAX,                              \
        errorAction, (errorObject))

#else  /* UINT_MAX > LONG_MAX */

#define XMLSEC_SAFE_CAST_UINT_TO_LONG(srcVal, dstVal, errorAction, errorObject) \
    do {                                                                        \
        (dstVal) = (srcVal); /* errorAction/errorObject unused: cast always fits */ \
    } while(0)

#endif /* UINT_MAX > LONG_MAX */


/* Safe cast with limits check: size_t -> long (size_t is non-negative, so only the max is checked) */
#if (SIZE_MAX > LONG_MAX)

#define XMLSEC_SAFE_CAST_SIZE_T_TO_LONG(srcVal, dstVal, errorAction, errorObject) \
    XMLSEC_SAFE_CAST_MAX_CHECK(size_t, (srcVal), XMLSEC_SIZE_T_FMT,            \
        long, (dstVal), "%ld", LONG_MIN, LONG_MAX,                             \
        errorAction, (errorObject))

#else /* (SIZE_MAX > LONG_MAX) */

#define XMLSEC_SAFE_CAST_SIZE_T_TO_LONG(srcVal, dstVal, errorAction, errorObject) \
    do {                                                                        \
        (dstVal) = (srcVal); /* errorAction/errorObject unused: cast always fits */ \
    } while(0)

#endif /* (SIZE_MAX > LONG_MAX) */


/* Safe cast with limits check: xmlSecSize -> long (xmlSecSize is non-negative, so only the max is checked) */
#if (XMLSEC_SIZE_MAX > LONG_MAX)

#define XMLSEC_SAFE_CAST_SIZE_TO_LONG(srcVal, dstVal, errorAction, errorObject) \
    XMLSEC_SAFE_CAST_MAX_CHECK(xmlSecSize, (srcVal), XMLSEC_SIZE_FMT,          \
        long, (dstVal), "%ld", LONG_MIN, LONG_MAX,                             \
        errorAction, (errorObject))

#else /* (XMLSEC_SIZE_MAX > LONG_MAX) */

#define XMLSEC_SAFE_CAST_SIZE_TO_LONG(srcVal, dstVal, errorAction, errorObject) \
    do {                                                                        \
        (dstVal) = (srcVal); /* errorAction/errorObject unused: cast always fits */ \
    } while(0)

#endif /* (XMLSEC_SIZE_MAX > LONG_MAX) */

/******************************************************************************
 *
 *  TO_ULONG
 *
 *****************************************************************************/

/* Safe cast with limits check: xmlSecSize -> unsigned long (xmlSecSize is non-negative, so only the max is checked) */
#if (XMLSEC_SIZE_MAX > ULONG_MAX)

#define XMLSEC_SAFE_CAST_SIZE_TO_ULONG(srcVal, dstVal, errorAction, errorObject) \
    XMLSEC_SAFE_CAST_MAX_CHECK(xmlSecSize, (srcVal), XMLSEC_SIZE_FMT,           \
        unsigned long, (dstVal), "%lu", 0UL, ULONG_MAX,                         \
        errorAction, (errorObject))

#else /* (XMLSEC_SIZE_MAX > ULONG_MAX) */

#define XMLSEC_SAFE_CAST_SIZE_TO_ULONG(srcVal, dstVal, errorAction, errorObject) \
    do {                                                                        \
        (dstVal) = (srcVal); /* errorAction/errorObject unused: cast always fits */ \
    } while(0)

#endif /* (XMLSEC_SIZE_MAX > ULONG_MAX) */

/* Safe cast with limits check: int -> unsigned long (unsigned long is non-negative, so the min bound is 0) */
#if (INT_MAX > ULONG_MAX)

#define XMLSEC_SAFE_CAST_INT_TO_ULONG(srcVal, dstVal, errorAction, errorObject) \
    XMLSEC_SAFE_CAST_MIN_MAX_CHECK(int, (srcVal), "%d",                         \
        unsigned long, (dstVal), "%lu", 0UL, ULONG_MAX,                         \
        errorAction, (errorObject))

#else /* (INT_MAX > ULONG_MAX) */

#define XMLSEC_SAFE_CAST_INT_TO_ULONG(srcVal, dstVal, errorAction, errorObject) \
    XMLSEC_SAFE_CAST_MIN_CHECK(int, (srcVal), "%d",                             \
        unsigned long, (dstVal), "%lu", 0UL, ULONG_MAX,                         \
        errorAction, (errorObject))

#endif /* (INT_MAX > ULONG_MAX) */

/******************************************************************************
 *
 *  TO_SIZE (to xmlSecSize)
 *
 *****************************************************************************/

/* Safe cast with limits check: int -> xmlSecSize (xmlSecSize is non-negative, so the min bound is 0) */
#if (INT_MAX > XMLSEC_SIZE_MAX)

#define XMLSEC_SAFE_CAST_INT_TO_SIZE(srcVal, dstVal, errorAction, errorObject)   \
    XMLSEC_SAFE_CAST_MIN_MAX_CHECK(int, (srcVal), "%d",                          \
        xmlSecSize, (dstVal), XMLSEC_SIZE_FMT, XMLSEC_SIZE_MIN, XMLSEC_SIZE_MAX, \
        errorAction, (errorObject))

#else /* (INT_MAX > XMLSEC_SIZE_MAX) */

#define XMLSEC_SAFE_CAST_INT_TO_SIZE(srcVal, dstVal, errorAction, errorObject)   \
    XMLSEC_SAFE_CAST_MIN_CHECK(int, (srcVal), "%d",                              \
        xmlSecSize, (dstVal), XMLSEC_SIZE_FMT, XMLSEC_SIZE_MIN, XMLSEC_SIZE_MAX, \
        errorAction, (errorObject))

#endif /* (INT_MAX > XMLSEC_SIZE_MAX) */

/* Safe cast with limits check: unsigned int -> xmlSecSize (unsigned int is non-negative, so only the max is checked) */
#if (UINT_MAX > XMLSEC_SIZE_MAX)

#define XMLSEC_SAFE_CAST_UINT_TO_SIZE(srcVal, dstVal, errorAction, errorObject)  \
    XMLSEC_SAFE_CAST_MAX_CHECK(unsigned int, (srcVal), "%u",                     \
        xmlSecSize, (dstVal), XMLSEC_SIZE_FMT, XMLSEC_SIZE_MIN, XMLSEC_SIZE_MAX, \
        errorAction, (errorObject))

#else /* (UINT_MAX > XMLSEC_SIZE_MAX) */

#define XMLSEC_SAFE_CAST_UINT_TO_SIZE(srcVal, dstVal, errorAction, errorObject) \
    do {                                                                        \
        (dstVal) = (srcVal); /* errorAction/errorObject unused: cast always fits */ \
    } while(0)

#endif /* (UINT_MAX > XMLSEC_SIZE_MAX) */

/* Safe cast with limits check: long -> xmlSecSize (xmlSecSize is non-negative, so the min bound is 0) */
#if (LONG_MAX > XMLSEC_SIZE_MAX)

#define XMLSEC_SAFE_CAST_LONG_TO_SIZE(srcVal, dstVal, errorAction, errorObject)  \
    XMLSEC_SAFE_CAST_MIN_MAX_CHECK(long, (srcVal), "%ld",                        \
        xmlSecSize, (dstVal), XMLSEC_SIZE_FMT, XMLSEC_SIZE_MIN, XMLSEC_SIZE_MAX, \
        errorAction, (errorObject))

#else /* (LONG_MAX > XMLSEC_SIZE_MAX) */

#define XMLSEC_SAFE_CAST_LONG_TO_SIZE(srcVal, dstVal, errorAction, errorObject)  \
    XMLSEC_SAFE_CAST_MIN_CHECK(long, (srcVal), "%ld",                            \
        xmlSecSize, (dstVal), XMLSEC_SIZE_FMT, XMLSEC_SIZE_MIN, XMLSEC_SIZE_MAX, \
        errorAction, (errorObject))

#endif /* (LONG_MAX > XMLSEC_SIZE_MAX) */


/* Safe cast with limits check: unsigned long -> xmlSecSize (unsigned long is non-negative, so only the max is checked) */
#if (ULONG_MAX > XMLSEC_SIZE_MAX)

#define XMLSEC_SAFE_CAST_ULONG_TO_SIZE(srcVal, dstVal, errorAction, errorObject) \
    XMLSEC_SAFE_CAST_MAX_CHECK(unsigned long, (srcVal), "%lu",                   \
        xmlSecSize, (dstVal), XMLSEC_SIZE_FMT, XMLSEC_SIZE_MIN, XMLSEC_SIZE_MAX, \
        errorAction, (errorObject))

#else /* (ULONG_MAX > XMLSEC_SIZE_MAX) */

#define XMLSEC_SAFE_CAST_ULONG_TO_SIZE(srcVal, dstVal, errorAction, errorObject) \
    do {                                                                        \
        (dstVal) = (srcVal); /* errorAction/errorObject unused: cast always fits */ \
    } while(0)

#endif /* (ULONG_MAX > XMLSEC_SIZE_MAX) */

/* Safe cast with limits check: unsigned long long -> xmlSecSize (unsigned long long is non-negative, so only the max is checked) */
#if (ULLONG_MAX > XMLSEC_SIZE_MAX)

#define XMLSEC_SAFE_CAST_ULLONG_TO_SIZE(srcVal, dstVal, errorAction, errorObject) \
    XMLSEC_SAFE_CAST_MAX_CHECK(unsigned long long, (srcVal), "%llu",             \
        xmlSecSize, (dstVal), XMLSEC_SIZE_FMT, XMLSEC_SIZE_MIN, XMLSEC_SIZE_MAX, \
        errorAction, (errorObject))

#else /* (ULLONG_MAX > XMLSEC_SIZE_MAX) */

#define XMLSEC_SAFE_CAST_ULLONG_TO_SIZE(srcVal, dstVal, errorAction, errorObject) \
    do {                                                                        \
        (dstVal) = (srcVal); /* errorAction/errorObject unused: cast always fits */ \
    } while(0)

#endif /* (ULLONG_MAX > XMLSEC_SIZE_MAX) */


/******************************************************************************
 *
 *  Helper to convert bits to bytes
 *
 *****************************************************************************/
static inline xmlSecSize
xmlSecBitsToBytes(xmlSecSize bits) {
    return((bits > 0) ? ((bits - 1) / 8 + 1) : 0);
}
#define XMLSEC_BITS_TO_BYTES(bits) xmlSecBitsToBytes(bits)


/******************************************************************************
 *
 * Helpers to convert from void* to function pointer, this silences
 * the gcc warning
 *
 *     warning: ISO C forbids conversion of object pointer to function
 *     pointer type
 *
 * The workaround is to declare a union that does the conversion. Note that
 * the C standard does not guarantee that object pointers and function
 * pointers have the same representation, so this is technically undefined
 * behavior; in practice it works on all supported platforms.
 *
 *****************************************************************************/

/**
 * @brief Declares helper functions to convert void* to function pointer.
 * @details Macro declares helper functions to convert from "void *" pointer to
 * function pointer.
 * @param func_type the function type.
 */
#define XMLSEC_PTR_TO_FUNC_IMPL(func_type) \
    union xmlSecPtrToFuncUnion_ ##func_type { \
        void *ptr; \
        func_type * func; \
    } ; \
    static func_type * xmlSecPtrToFunc_ ##func_type(void * ptr) { \
         union xmlSecPtrToFuncUnion_ ##func_type x; \
         x.ptr = ptr; \
         return (x.func); \
    }

/**
 * @brief Converts a void* pointer to a function pointer.
 * @details Macro converts from "void*" pointer to "func_type" function pointer.
 * @param func_type the function type.
 * @param ptr the "void*" pointer to be converted.
 */
#define XMLSEC_PTR_TO_FUNC(func_type, ptr) \
    xmlSecPtrToFunc_ ##func_type((ptr))

/**
 * @brief Declares helper functions to convert function pointer to void*.
 * @details Macro declares helper functions to convert from function pointer to
 * "void *" pointer.
 * @param func_type the function type.
 */
#define XMLSEC_FUNC_TO_PTR_IMPL(func_type) \
    union xmlSecFuncToPtrUnion_ ##func_type { \
        void *ptr; \
        func_type * func; \
    } ; \
    static void * xmlSecFuncToPtr_ ##func_type(func_type * func) { \
         union xmlSecFuncToPtrUnion_ ##func_type x; \
         x.func = func; \
         return (x.ptr); \
    }

/**
 * @brief Converts a function pointer to a void* pointer.
 * @details Macro converts from "func_type" function pointer to "void*" pointer.
 * @param func_type the function type.
 * @param func the "func_type" function pointer to be converted.
 */
#define XMLSEC_FUNC_TO_PTR(func_type, func) \
    xmlSecFuncToPtr_ ##func_type((func))


/******************************************************************************
 *
 *  Helpers to create child struct with context
 *
 *****************************************************************************/
#define XMLSEC_CHILD_STRUCT_DECLARE(name, postfix, baseType, ctxType, checkSizeFunc) \
typedef struct _ ## xmlSec ## name ## postfix {                                    \
    baseType base;                                                                 \
    ctxType ctx;                                                                   \
} xmlSec ## name ## postfix;                                                       \
static inline ctxType* xmlSec ## name ## GetCtx(baseType* obj) {                   \
    if(checkSizeFunc(obj, sizeof(xmlSec ## name ## postfix))) {                    \
        return(&(((xmlSec ## name ## postfix *)obj)->ctx));                        \
    } else {                                                                       \
        return(NULL);                                                              \
    }                                                                              \
}                                                                                  \

#define XMLSEC_CHILD_STRUCT_SIZE(name, postfix)                                    \
    (sizeof(xmlSec ## name ## postfix))                                            \

/******************************************************************************
 *
 *  Helpers to create transform struct and cast to transform context
 *
 *****************************************************************************/
#define XMLSEC_TRANSFORM_DECLARE(name, ctxType)  \
    XMLSEC_CHILD_STRUCT_DECLARE(name, Transform, xmlSecTransform, ctxType, xmlSecTransformCheckSize)
#define XMLSEC_TRANSFORM_SIZE(name) \
    XMLSEC_CHILD_STRUCT_SIZE(name, Transform)

/******************************************************************************
 *
 *  Helpers to create key data struct and cast to key data context
 *
 *****************************************************************************/
#define XMLSEC_KEY_DATA_DECLARE(name, ctxType)  \
    XMLSEC_CHILD_STRUCT_DECLARE(name, KeyData, xmlSecKeyData, ctxType, xmlSecKeyDataCheckSize)
#define XMLSEC_KEY_DATA_SIZE(name) \
    XMLSEC_CHILD_STRUCT_SIZE(name, KeyData)

/******************************************************************************
 *
 *  Helpers to create key data store struct and cast to key data store context
 *
 *****************************************************************************/
#define XMLSEC_KEY_DATA_STORE_DECLARE(name, ctxType)  \
    XMLSEC_CHILD_STRUCT_DECLARE(name, KeyDataStore, xmlSecKeyDataStore, ctxType, xmlSecKeyDataStoreCheckSize)
#define XMLSEC_KEY_DATA_STORE_SIZE(name) \
    XMLSEC_CHILD_STRUCT_SIZE(name, KeyDataStore)

/******************************************************************************
 *
 *  Helpers to create key store struct and cast to key store context
 *
 *****************************************************************************/
#define XMLSEC_KEY_STORE_DECLARE(name, ctxType) \
    XMLSEC_CHILD_STRUCT_DECLARE(name, KeyStore, xmlSecKeyStore, ctxType, xmlSecKeyStoreCheckSize)
#define XMLSEC_KEY_STORE_SIZE(name) \
    XMLSEC_CHILD_STRUCT_SIZE(name, KeyStore)


#endif /* XMLSEC_CAST_HELPERS_H */
