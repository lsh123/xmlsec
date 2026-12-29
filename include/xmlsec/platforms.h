/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_PLATFORMS_H
#define XMLSEC_PLATFORMS_H
/* \cond Exclude from Doxygen */

/**
 * @brief Platform-specific macros.
 */

#if defined(__cplusplus)
extern "C" {
#endif /* defined(__cplusplus) */

 /**
 * @brief Checks if this is Windows platform.
 * @details There are many variations of Windows builds: MSVC, Cygwin, MinGW, etc.
 * In most cases, the checks for WIN32/WIN64 are sufficient, but just to
 * be thorough, we also check for other Windows-specific macros.
 */
#if !defined(XMLSEC_WINDOWS)
#  if defined(WIN32) || defined(_WIN32) || defined(_WIN64) || defined(WIN64)
#    define XMLSEC_WINDOWS 1
#  elif defined(_MSC_VER)
#    define XMLSEC_WINDOWS 1
#  elif defined(__CYGWIN__)
#    define XMLSEC_WINDOWS 1
#  elif defined(__MINGW32__) || defined(__MINGW64__)
#    define XMLSEC_WINDOWS 1
#  endif /* defined(WIN32) || defined(_WIN32) || defined(_WIN64) || defined(WIN64) */
#endif /* !defined(XMLSEC_WINDOWS) */

 /**
 * @brief Marks a function as exportable from the core xmlsec
 * library (required on Windows platform).
 */
#if !defined(XMLSEC_EXPORT)
#  if defined(XMLSEC_WINDOWS)
/* if we compile libxmlsec itself: */
#    if defined(IN_XMLSEC)
#      if !defined(XMLSEC_STATIC)
#        define XMLSEC_EXPORT __declspec(dllexport)
#      else
#        define XMLSEC_EXPORT extern
#      endif
/* if a client program includes this file: */
#    else
#      if !defined(XMLSEC_STATIC)
#        define XMLSEC_EXPORT __declspec(dllimport)
#      else
#        define XMLSEC_EXPORT extern
#      endif
#    endif /* defined(IN_XMLSEC) */
#  elif defined(__has_attribute)
#    if __has_attribute(visibility)
#      define XMLSEC_EXPORT __attribute__((visibility("default")))
#    else /* __has_attribute(visibility) */
#      define XMLSEC_EXPORT
#    endif /* __has_attribute(visibility) */
#  else
#    define XMLSEC_EXPORT
#  endif /* defined(XMLSEC_WINDOWS) */
#endif /* !defined(XMLSEC_EXPORT) */

/**
 * @brief Marks a function as exportable from the xmlsec-crypto
 * library (required on Windows platform).
 */
#if !defined(XMLSEC_CRYPTO_EXPORT)
#  if defined(XMLSEC_WINDOWS)
/* if we compile xmlsec-crypto library itself: */
#    if defined(IN_XMLSEC_CRYPTO)
#      if !defined(XMLSEC_STATIC)
#        define XMLSEC_CRYPTO_EXPORT __declspec(dllexport)
#      else
#        define XMLSEC_CRYPTO_EXPORT extern
#      endif
/* if a client program includes this file: */
#    else /* defined(IN_XMLSEC_CRYPTO) */
#      if !defined(XMLSEC_STATIC)
#        define XMLSEC_CRYPTO_EXPORT __declspec(dllimport)
#      else
#        define XMLSEC_CRYPTO_EXPORT extern
#      endif
#    endif /* defined(IN_XMLSEC_CRYPTO) */
#  elif defined(__has_attribute)
#    if __has_attribute(visibility)
#      define XMLSEC_CRYPTO_EXPORT __attribute__((visibility("default")))
#    else /* __has_attribute(visibility) */
#      define XMLSEC_CRYPTO_EXPORT
#    endif /* __has_attribute(visibility) */
#  else
#    define XMLSEC_CRYPTO_EXPORT
#  endif /* defined(XMLSEC_WINDOWS) */
#endif /* !defined(XMLSEC_CRYPTO_EXPORT) */

/**
 * @brief Macro used to signal unused function parameters
 */
#if !defined(XMLSEC_ATTRIBUTE_UNUSED)
#  if defined(__has_attribute)
#    if __has_attribute(unused)
#      define XMLSEC_ATTRIBUTE_UNUSED __attribute__((unused))
#    endif /* __has_attribute(unused) */
#  endif /* defined(__has_attribute) */
#  if !defined(XMLSEC_ATTRIBUTE_UNUSED)
#    define XMLSEC_ATTRIBUTE_UNUSED
#  endif /* !defined(XMLSEC_ATTRIBUTE_UNUSED) */
#endif /* !defined(XMLSEC_ATTRIBUTE_UNUSED) */

/**
 * @brief Macro used to signal unused function parameters or unused variables.
 */
#if !defined(XMLSEC_UNREFERENCED)
#define XMLSEC_UNREFERENCED(param)   ((void)(param))
#endif /* !defined(XMLSEC_UNREFERENCED) */

/**
 * @brief Marks a function as deprecated.
 */
#if !defined(XMLSEC_DEPRECATED)
#  if !defined(IN_XMLSEC) && !defined(IN_XMLSEC_CRYPTO)
#    if defined(_MSC_VER)
#      define XMLSEC_DEPRECATED __declspec(deprecated)
#    elif defined(__has_attribute)
#      if __has_attribute(deprecated)
#        define XMLSEC_DEPRECATED __attribute__((deprecated))
#      endif /* __has_attribute(deprecated) */
#    endif /* defined(__has_attribute) */
#  endif /* !defined(IN_XMLSEC) && !defined(IN_XMLSEC_CRYPTO) */
#  if !defined(XMLSEC_DEPRECATED)
#    define XMLSEC_DEPRECATED
#  endif /*  !defined(XMLSEC_DEPRECATED) */
#endif /* !defined(XMLSEC_DEPRECATED) */

/**
 * @brief Marks a struct member as deprecated. Not supported on MSVC because
 * it requires the attribute BEFORE the member declaration, which is not compatible
 * with the current usage.
 */
#if !defined(XMLSEC_DEPRECATED_MEMBER)
#  if !defined(IN_XMLSEC) && !defined(IN_XMLSEC_CRYPTO)
#    if defined(__has_attribute)
#      if __has_attribute(deprecated)
#        define XMLSEC_DEPRECATED_MEMBER __attribute__((deprecated))
#      endif /* __has_attribute(deprecated) */
#    endif /* defined(__has_attribute) */
#  endif /* !defined(IN_XMLSEC) && !defined(IN_XMLSEC_CRYPTO) */
#  if !defined(XMLSEC_DEPRECATED_MEMBER)
#    define XMLSEC_DEPRECATED_MEMBER
#  endif /*  !defined(XMLSEC_DEPRECATED_MEMBER) */
#endif /* !defined(XMLSEC_DEPRECATED_MEMBER) */

/**
 * @brief Printf-style format-string attribute for xmlSecError() (GCC/Clang only).
 */
#if !defined(XMLSEC_PRINTF_ATTRIBUTE)
#  if defined(__has_attribute)
#    if __has_attribute(format)
#      define XMLSEC_PRINTF_ATTRIBUTE(string_index, first_to_check) \
        __attribute__ ((format (printf, string_index, first_to_check)))
#    endif /* __has_attribute(format) */
#  endif /* defined(__has_attribute) */
#  if !defined(XMLSEC_PRINTF_ATTRIBUTE)
#    define XMLSEC_PRINTF_ATTRIBUTE(string_index, first_to_check)
#  endif /* !defined(XMLSEC_PRINTF_ATTRIBUTE) */
#endif /* !defined(XMLSEC_PRINTF_ATTRIBUTE) */

/** @brief The current function name (compiler-specific).
 * @details This macro expands to the name of the current function as a string.
 */
#if !defined(XMLSEC_FUNCTION)
#  if defined(_MSC_VER) && (_MSC_VER >= 1300)
/* __FUNCTION__ is supported by MSVC; the version guard is conservative. */
#    define XMLSEC_FUNCTION __FUNCTION__
#  elif defined(__GNUC__)
/* and for GCC too */
#    define XMLSEC_FUNCTION __func__
#  else
/* fallback: empty string for other compilers */
#    define XMLSEC_FUNCTION ""
#  endif
#endif /* !defined(XMLSEC_FUNCTION) */

#if defined(__cplusplus)
}
#endif /* defined(__cplusplus) */

/* \endcond End exclude from Doxygen */

#endif /* XMLSEC_PLATFORMS_H */
