/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 * Copyright (C) 2003 Cordys R&D BV, All rights reserved.
 */
/**
 * @addtogroup xmlsec_core_bn
 * @brief Big numbers support functions.
 */
#include "globals.h"

#include <stdlib.h>
#include <string.h>
#include <limits.h>

#include <libxml/tree.h>
#include <libxml/chvalid.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/base64.h>
#include <xmlsec/bn.h>
#include <xmlsec/errors.h>
#include <xmlsec/private.h>

#include "cast_helpers.h"

/* table for converting character codes to 4-bit values */
static const int xmlSecBnLookupTable[] =
{
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
     0,  1,  2,  3,  4,  5,  6,  7,  8,  9, -1, -1, -1, -1, -1, -1,
    -1, 10, 11, 12, 13, 14, 15, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, 10, 11, 12, 13, 14, 15, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1
};

#define XMLSEC_BN_REV_MAX  16
static const xmlChar xmlSecBnRevLookupTable[XMLSEC_BN_REV_MAX] =
{
    '0', '1', '2', '3', '4', '5', '6', '7',
    '8', '9', 'A', 'B', 'C', 'D', 'E', 'F'
};

/******************************************************************************
 *
 * xmlSecBn
 *
 *****************************************************************************/
/**
 * @brief Creates a new BN object.
 * @details Creates a new BN object. Caller is responsible for destroying it
 * by calling #xmlSecBnDestroy function.
 * @param size the initial allocated BN size.
 * @return the new BN or NULL if an error occurs.
 */
xmlSecBnPtr
xmlSecBnCreate(xmlSecSize size) {
    return(xmlSecBufferCreate(size));
}

/**
 * @brief Destroys @p bn object.
 * @details Destroys @p bn object created with #xmlSecBnCreate function.
 * @param bn the pointer to BN.
 */
void
xmlSecBnDestroy(xmlSecBnPtr bn) {
    xmlSecBufferDestroy(bn);
}

/**
 * @brief Initializes a BN object.
 * @details Initializes a BN object. Caller is responsible for destroying it
 * by calling #xmlSecBnFinalize function.
 * @param bn the pointer to BN.
 * @param size the initial allocated BN size.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBnInitialize(xmlSecBnPtr bn, xmlSecSize size) {
    return(xmlSecBufferInitialize(bn, size));
}

/**
 * @brief Frees resources for an initialized BN.
 * @details Frees allocated resources for a BN initialized with #xmlSecBnInitialize
 * function.
 * @param bn the pointer to BN.
 */
void
xmlSecBnFinalize(xmlSecBnPtr bn) {
    xmlSecBufferFinalize(bn);
}

/**
 * @brief Gets the pointer to the binary @p bn representation.
 * @param bn the pointer to BN.
 * @return pointer to binary BN data or NULL if the BN buffer has no allocated data.
 */
xmlSecByte*
xmlSecBnGetData(xmlSecBnPtr bn) {
    return(xmlSecBufferGetData(bn));
}

/**
 * @brief Sets the value of @p bn to @p data.
 * @param bn the pointer to BN.
 * @param data the pointer to new BN binary data.
 * @param size the size of new BN data.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBnSetData(xmlSecBnPtr bn, const xmlSecByte* data, xmlSecSize size) {
    return(xmlSecBufferSetData(bn, data, size));
}

/**
 * @brief Gets the size of binary data in @p bn.
 * @param bn the pointer to BN.
 * @return the size of binary data.
 */
xmlSecSize
xmlSecBnGetSize(xmlSecBnPtr bn) {
    return(xmlSecBufferGetSize(bn));
}

/**
 * @brief Removes all data from @p bn.
 * @details Removes all data from @p bn, leaving an empty buffer (size 0).
 * Note that this is not the "canonical zero value" used elsewhere in this
 * file (a single 0x00 byte, see xmlSecBnFromString or xmlSecBnNormalize),
 * so code that expects the canonical representation must not rely on the
 * buffer content after this call.
 * @param bn the pointer to BN.
 */
void
xmlSecBnZero(xmlSecBnPtr bn) {
    xmlSecBufferEmpty(bn);
}

/**
 * @brief Reads @p bn from string @p str in given base.
 * @details Reads @p bn from string @p str assuming it has base @p base. The value is
 * always treated as an unsigned magnitude; a sign character ('+' or '-') is not
 * allowed and will be rejected as an invalid digit. Any whitespace inside
 * @p str, including whitespace in the middle of the value, is ignored; this is
 * intentional because pretty-printed or indented XML element content (e.g. a
 * number split across several indented lines) legitimately contains whitespace
 * inside the value, so rejecting embedded whitespace would break valid
 * documents. The input string length is hard-limited to XMLSEC_BN_FROM_STRING_MAX_LEN
 * characters; a longer string is rejected with an error. That limit is the base 2
 * worst case of the XMLSEC_BN_TO_STRING_MAX_SIZE bound used by #xmlSecBnToString,
 * so a string written by the library can always be read back.
 * An empty or whitespace-only @p str is accepted and produces the canonical
 * zero value: a single 0x00 byte. Note that this differs from the
 * #xmlSecBnBase64 format of #xmlSecBnGetNodeValue, where empty node content
 * yields a zero-length buffer (size 0), so callers that use the BN as a blob
 * via #xmlSecBnGetData / #xmlSecBnGetSize must account for this difference.
 * On error, the value of @p bn is undefined (it may have been cleared or hold a
 * partially parsed prefix) and must not be used.
 * @param bn the pointer to BN.
 * @param str the string with BN.
 * @param base the base for @p str.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBnFromString(xmlSecBnPtr bn, const xmlChar* str, xmlSecSize base) {
    int baseInt, nn;
    xmlSecSize ii, strSize, size;
    xmlSecByte ch;
    int ret;

    xmlSecAssert2(bn != NULL, -1);
    xmlSecAssert2(str != NULL, -1);
    xmlSecAssert2(base > 1, -1);
    xmlSecAssert2(base <= XMLSEC_BN_REV_MAX, -1);

    XMLSEC_SAFE_CAST_SIZE_TO_INT(base, baseInt, return(-1), NULL);

    /* reset the buffer just in case */
    xmlSecBnZero(bn);
    xmlSecAssert2(xmlSecBufferGetSize(bn) == 0, -1);

    /* The result size is bounded by the input length: every non-whitespace
     * char is a digit in a base of at most XMLSEC_BN_REV_MAX (16), so each
     * digit contributes at most 4 bits and the parsed value never needs more
     * than ceil(strSize / 2) bytes. We allocate strSize / 2 + 1 + 1 bytes:
     * the first extra byte covers rounding up an odd number of digits and
     * the second one the canonical single 0x00 byte of a zero value. This
     * capacity is enough for the whole parse: the leading bytes that
     * xmlSecBnMul()/xmlSecBnAdd() prepend while propagating carries always
     * fit into it. Note that this is an allocation-budget claim only, not a
     * memory-safety guarantee: xmlSecBufferSetMaxSize() requests a minimum
     * capacity and xmlSecBufferPrepend() grows the buffer on demand, so the
     * parse cannot overflow the buffer even if the arithmetic above were
     * wrong.
     */
    strSize = xmlSecStrlen(str);
    /* bound the input length: the parsing loop below is quadratic in the
     * number of digits, so the length is capped to keep the CPU cost bounded
     * for untrusted input (e.g. document content). This is a deliberate DoS
     * bound: XMLSEC_BN_FROM_STRING_MAX_LEN. */
    if(strSize > XMLSEC_BN_FROM_STRING_MAX_LEN) {
        xmlSecInvalidSizeMoreThanError("input string length", strSize,
            XMLSEC_BN_FROM_STRING_MAX_LEN, NULL);
        return (-1);
    }

    /* note that the bn was just cleared and has size 0 */
    size = strSize / 2 + 1 + 1;
    ret = xmlSecBufferSetMaxSize(bn, size);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetMaxSize", NULL,
            "size=" XMLSEC_SIZE_FMT, size);
        return (-1);
    }

    /* parse the unsigned number; a sign character is not a valid digit and
     * will be rejected by the lookup table check below.
     *
     * Note: each digit is processed with one multiply and one add, so the
     * total cost is quadratic in the number of digits. This is acceptable:
     * the input length is hard-limited by XMLSEC_BN_FROM_STRING_MAX_LEN
     * (checked above) which keeps the CPU cost bounded even for untrusted
     * input, and the simple schoolbook algorithm avoids pulling in a full
     * bignum parser. */
    ii = 0;
    while(ii < strSize) {
        ch = str[ii++];
        if(xmlIsBlank_ch(ch)) {
            /* whitespace anywhere inside the value is ignored on purpose:
             * see the function docs (pretty-printed node content) */
            continue;
        }

        nn = xmlSecBnLookupTable[ch];
        if((nn < 0) || (nn >= baseInt)) {
            xmlSecInvalidIntegerDataError2("char", ch, "base", baseInt, "0 <= char < base", NULL);
            return (-1);
        }

        ret = xmlSecBnMul(bn, baseInt);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBnMul", NULL, "base=" XMLSEC_SIZE_FMT, base);
            return (-1);
        }

        ret = xmlSecBnAdd(bn, nn);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBnAdd", NULL, "delta=%d", nn);
            return (-1);
        }
    }

    /* ensure the buffer is not empty for a zero value */
    size = xmlSecBufferGetSize(bn);
    if(size == 0) {
        ch = 0;
        ret = xmlSecBufferPrepend(bn, &ch, 1);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferPrepend(1)", NULL);
            return (-1);
        }
    }

    return(0);
}

/**
 * @brief Writes @p bn to string with given base.
 * @details Writes @p bn to string with base @p base. The value is always treated as
 * an unsigned magnitude, so the result never carries a sign. Caller is responsible
 * for freeing returned string with xmlFree.
 * The buffer size is hard-limited to XMLSEC_BN_TO_STRING_MAX_SIZE bytes; a larger
 * buffer is rejected with an error. Note that the #xmlSecBnBase64 format of #xmlSecBnSetNodeValue
 * and #xmlSecBnGetNodeValue has no such limit (it delegates to
 * #xmlSecBufferBase64NodeContentRead / #xmlSecBufferBase64NodeContentWrite).
 * @param bn the pointer to BN.
 * @param base the base for returned string.
 * @return the string representation of BN or NULL if an error occurs.
 */
xmlChar*
xmlSecBnToString(xmlSecBnPtr bn, xmlSecSize base) {
    xmlSecBn bn2;
    xmlChar* res;
    xmlSecSize ii, len, size;
    int baseInt;
    int ret;
    int nn;
    xmlChar ch;

    xmlSecAssert2(bn != NULL, NULL);
    xmlSecAssert2(base > 1, NULL);
    xmlSecAssert2(base <= XMLSEC_BN_REV_MAX, NULL);

    XMLSEC_SAFE_CAST_SIZE_TO_INT(base, baseInt, return(NULL), NULL);

    /* copy bn (treated as an unsigned magnitude) */
    size = xmlSecBufferGetSize(bn);
    /* bound the input size: the conversion loop below is quadratic in the
     * number of bytes, so the size is capped to keep the CPU cost bounded
     * for untrusted input (e.g. document content). This is a deliberate DoS
     * bound: XMLSEC_BN_TO_STRING_MAX_SIZE. */
    if(size > XMLSEC_BN_TO_STRING_MAX_SIZE) {
        xmlSecInvalidSizeMoreThanError("size", size, XMLSEC_BN_TO_STRING_MAX_SIZE, NULL);
        return (NULL);
    }
    ret = xmlSecBnInitialize(&bn2, size);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBnInitialize", NULL, "size=" XMLSEC_SIZE_FMT, size);
        return (NULL);
    }

    ret = xmlSecBnSetData(&bn2, xmlSecBufferGetData(bn), size);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBnSetData", NULL, "size=" XMLSEC_SIZE_FMT, size);
        xmlSecBnFinalize(&bn2);
        return (NULL);
    }

    /* The number of digits in the result string is
     *      len = <bn size> * log_base(256)
     * (each byte contributes log_base(256) digits in the target base).
     * Since the smallest base is 2, log_2(256) = 8, so the result never
     * needs more than
     *      len = 8 * <bn size>
     * digits.
     */
    if(size > (XMLSEC_SIZE_MAX - 2) / 8) {
        /* belt-and-braces check only: 'size' is already bounded by
         * XMLSEC_BN_TO_STRING_MAX_SIZE above, so no overflow is possible
         * today; the guard protects the len = 8 * size + 1 calculation
         * should that bound ever change */
        xmlSecInvalidSizeMoreThanError("size", size, (XMLSEC_SIZE_MAX - 2) / 8, NULL);
        xmlSecBnFinalize(&bn2);
        return (NULL);
    }
    len = 8 * size + 1;
    res = (xmlChar*)xmlMalloc(len + 1);
    if(res == NULL) {
        xmlSecMallocError(len + 1, NULL);
        xmlSecBnFinalize(&bn2);
        return (NULL);
    }
    memset(res, 0, len + 1);

    for(ii = 0; (xmlSecBufferGetSize(&bn2) > 0) && (ii < len); ii++) {
        if(xmlSecBnDiv(&bn2, baseInt, &nn) < 0) {
            xmlSecInternalError2("xmlSecBnDiv", NULL, "base=" XMLSEC_SIZE_FMT, base);
            xmlFree(res);
            xmlSecBnFinalize(&bn2);
            return (NULL);
        }
        /* xmlSecBnDiv() guarantees 0 <= nn < base <= XMLSEC_BN_REV_MAX */
        if((nn < 0) || (nn >= baseInt)) {
            xmlSecInvalidIntegerDataError("remainder", nn,
                "0 <= remainder < base", NULL);
            xmlFree(res);
            xmlSecBnFinalize(&bn2);
            return (NULL);
        }
        res[ii] = xmlSecBnRevLookupTable[nn];

        /* xmlSecBnDiv() normalizes a zero quotient to a single 0x00 byte, so
         * the buffer above only becomes empty if it started empty; stop the
         * loop as soon as the remaining value reaches zero */
        if((xmlSecBufferGetSize(&bn2) == 1) &&
           (xmlSecBufferGetData(&bn2)[0] == 0)) {
            ii++;
            break;
        }
    }
    /* the loop always terminates with ii < len (the number of digits is at
     * most 8 * size < len); check explicitly (instead of xmlSecAssert2) so
     * that res and bn2 are freed before returning NULL should this ever break */
    if(ii >= len) {
        xmlSecInvalidSizeOtherError("cannot convert BN to string: too many digits", NULL);
        xmlFree(res);
        xmlSecBnFinalize(&bn2);
        return (NULL);
    }

    if(ii == 0) {
        res[ii++] = '0';
    }

    len = ii;
    res[len] = '\0';

    /* swap the string because we wrote it in reverse order */
    for(ii = 0; ii < len / 2; ii++) {
        ch = res[ii];
        res[ii] = res[len - ii - 1];
        res[len - ii - 1] = ch;
    }

    xmlSecBnFinalize(&bn2);
    return(res);
}

/**
 * @brief Reads @p bn from hex string @p str.
 * @details Calls #xmlSecBnFromString with radix 16: the input length is
 * limited to XMLSEC_BN_FROM_STRING_MAX_LEN characters, leading zeros and
 * embedded whitespace are normalized away and sign characters are rejected.
 * @param bn the pointer to BN.
 * @param str the string with BN.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBnFromHexString(xmlSecBnPtr bn, const xmlChar* str) {
    return(xmlSecBnFromString(bn, str, 16));
}

/**
 * @brief Writes @p bn to hex string.
 * @details Calls #xmlSecBnToString with radix 16: the size of @p bn is limited
 * to XMLSEC_BN_TO_STRING_MAX_SIZE bytes (the returned string can be longer) and
 * the value is normalized (leading zeros removed). Caller is responsible for
 * freeing returned string with xmlFree.
 * @param bn the pointer to BN.
 * @return the string representation of BN or NULL if an error occurs.
 */
xmlChar*
xmlSecBnToHexString(xmlSecBnPtr bn) {
    return(xmlSecBnToString(bn, 16));
}

/**
 * @brief Reads @p bn from decimal string @p str.
 * @details Calls #xmlSecBnFromString with radix 10: the input length is
 * limited to XMLSEC_BN_FROM_STRING_MAX_LEN characters, leading zeros and
 * embedded whitespace are normalized away and sign characters are rejected.
 * @param bn the pointer to BN.
 * @param str the string with BN.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBnFromDecString(xmlSecBnPtr bn, const xmlChar* str) {
    return(xmlSecBnFromString(bn, str, 10));
}

/**
 * @brief Writes @p bn to decimal string.
 * @details Calls #xmlSecBnToString with radix 10: the size of @p bn is limited
 * to XMLSEC_BN_TO_STRING_MAX_SIZE bytes (the returned string can be longer) and
 * the value is normalized (leading zeros removed). Caller is responsible for
 * freeing returned string with xmlFree.
 * @param bn the pointer to BN.
 * @return the string representation of BN or NULL if an error occurs.
 */
xmlChar*
xmlSecBnToDecString(xmlSecBnPtr bn) {
    return(xmlSecBnToString(bn, 10));
}

/**
 * @brief Multiplies @p bn with @p multiplier.
 * @details @p multiplier must be a positive value. If @p bn is in the
 * canonical form (no leading zero bytes, see #xmlSecBnDiv) the result stays
 * canonical; leading zero bytes already present in @p bn are kept, not
 * removed.
 * @param bn the pointer to BN.
 * @param multiplier the multiplier.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBnMul(xmlSecBnPtr bn, int multiplier) {
    xmlSecByte* data;
    unsigned long long over;
    xmlSecSize ii;
    xmlSecByte ch;
    int ret;

    xmlSecAssert2(bn != NULL, -1);
    xmlSecAssert2(multiplier > 0, -1);

    if(multiplier == 1) {
        return(0);
    }

    data = xmlSecBufferGetData(bn);
    ii = xmlSecBufferGetSize(bn);
    over = 0;
    while(ii > 0) {
        xmlSecAssert2(data != NULL, -1);

        over     = over + (unsigned long long)multiplier * data[--ii];
        data[ii] = (xmlSecByte)(over % 256);
        over     = over / 256;
    }

    while(over > 0) {
        ch      = (xmlSecByte)(over % 256);
        over    = over / 256;

        ret = xmlSecBufferPrepend(bn, &ch, 1);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferPrepend(1)", NULL);
            return (-1);
        }
    }

    return(0);
}

/* removes the leading zero bytes from @p bn and, if the value is zero, leaves
 * a single 0x00 byte (the canonical form of a zero value used by the other
 * BN APIs, e.g. xmlSecBnFromString); returns 0 on success or a negative value
 * if an error occurs. */
static int
xmlSecBnNormalize(xmlSecBnPtr bn) {
    xmlSecByte* data;
    xmlSecSize ii, size;
    xmlSecByte ch;
    int ret;

    xmlSecAssert2(bn != NULL, -1);

    /* remove leading zeros */
    data = xmlSecBufferGetData(bn);
    size = xmlSecBufferGetSize(bn);
    for(ii = 0; ii < size; ii++) {
        xmlSecAssert2(data != NULL, -1);

        if(data[ii] != 0) {
            break;
        }
    }
    if(ii > 0) {
        ret = xmlSecBufferRemoveHead(bn, ii);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBufferRemoveHead", NULL,
                "size=" XMLSEC_SIZE_FMT, ii);
            return (-1);
        }
    }

    /* ensure the buffer is not empty for a zero value (same canonical form
     * as the other BN APIs, e.g. xmlSecBnFromString) */
    size = xmlSecBufferGetSize(bn);
    if(size == 0) {
        ch = 0;
        ret = xmlSecBufferPrepend(bn, &ch, 1);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferPrepend(1)", NULL);
            return (-1);
        }
    }

    /* done */
    return(0);
}

/**
 * @brief Divides @p bn by @p divider.
 * @details Divides @p bn by @p divider and places the remainder into @p mod.
 * @p divider must be a positive value. A zero quotient is normalized to a
 * single 0x00 byte (the canonical form of a zero value used by the other
 * BN APIs, e.g. #xmlSecBnFromString) instead of leaving @p bn empty.
 * @param bn the pointer to BN.
 * @param divider the divider.
 * @param mod the pointer for the remainder result.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBnDiv(xmlSecBnPtr bn, int divider, int* mod) {
    unsigned long long over;
    unsigned long long dividerULL;
    xmlSecSize ii, size;
    xmlSecByte* data;
    int ret;

    xmlSecAssert2(bn != NULL, -1);
    xmlSecAssert2(divider > 0, -1);
    xmlSecAssert2(mod != NULL, -1);

    if(divider == 1) {
        /* dividing by 1 leaves the value unchanged, but the result still has
         * to be normalized to the canonical form (see the function docs) */
        (*mod) = 0;
        ret = xmlSecBnNormalize(bn);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBnNormalize", NULL);
            return(-1);
        }
        return(0);
    }
    dividerULL = (unsigned long long)divider;

    data = xmlSecBufferGetData(bn);
    size = xmlSecBufferGetSize(bn);
    for(over = 0, ii = 0; ii < size; ii++) {
        xmlSecAssert2(data != NULL, -1);

        over     = over * 256 + data[ii];
        data[ii] = (xmlSecByte)(over / dividerULL);
        over     = over % dividerULL;
    }
    XMLSEC_SAFE_CAST_ULLONG_TO_INT(over, (*mod), return(-1), NULL);

    /* normalize the quotient: remove leading zeros and ensure the buffer is
     * not empty for a zero value (see the function docs) */
    ret = xmlSecBnNormalize(bn);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBnNormalize", NULL);
        return(-1);
    }

    /* done */
    return(0);
}

/**
 * @brief Adds @p delta to @p bn.
 * @details The value is treated as an unsigned magnitude. A negative @p delta
 * performs a subtraction; if the result would go below zero an error is returned.
 * On error, the value of @p bn is undefined and must not be used.
 * A negative @p delta trims leading zero bytes to keep the canonical form
 * (no leading zero bytes, see #xmlSecBnDiv); a positive @p delta preserves
 * the canonical form of canonical input but does not remove leading zero
 * bytes already present in @p bn.
 * @param bn the pointer to BN.
 * @param delta the delta.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBnAdd(xmlSecBnPtr bn, int delta) {
    unsigned int over, byteDelta;
    unsigned int tmp;
    xmlSecByte* data;
    xmlSecSize ii, size;
    xmlSecByte ch;
    int ret;

    xmlSecAssert2(bn != NULL, -1);

    if(delta == 0) {
        return(0);
    }

    data = xmlSecBufferGetData(bn);
    if(delta > 0) {
        for(over = (unsigned int)delta, ii = xmlSecBufferGetSize(bn); (ii > 0) && (over > 0) ;) {
            xmlSecAssert2(data != NULL, -1);
            tmp      = data[--ii];
            over    += (unsigned int)tmp;
            data[ii] = (xmlSecByte)(over % 256);
            over     = over / 256;
        }

        while(over > 0) {
            ch       = (xmlSecByte)(over % 256);
            over     = over / 256;

            ret = xmlSecBufferPrepend(bn, &ch, 1);
            if(ret < 0) {
                xmlSecInternalError("xmlSecBufferPrepend(1)", NULL);
                return (-1);
            }
        }
    } else {
        unsigned int absDelta;

        /* avoid undefined behavior from negating INT_MIN */
        absDelta = (delta == INT_MIN) ? (((unsigned int)INT_MAX) + 1U) : (unsigned int)(-delta);

        size = xmlSecBufferGetSize(bn);

        /* subtract |delta| from the least significant bytes; a borrow that runs
         * past the most significant byte (over still non-zero when ii reaches 0)
         * means the value was smaller than |delta|, i.e. the result would go below
         * zero which is not representable for an unsigned BN */
        over = absDelta;
        for(ii = size; (ii > 0) && (over > 0);) {
            xmlSecAssert2(data != NULL, -1);
            tmp = data[--ii];
            byteDelta = over % 256;
            over = over / 256;
            if(tmp < byteDelta) {
                data[ii] = (xmlSecByte)((tmp + 256U) - byteDelta);
                ++over;
            } else {
                data[ii] = (xmlSecByte)(tmp - byteDelta);
            }
        }

        if(over > 0) {
            xmlSecInvalidIntegerDataError("delta", delta, "value >= |delta| (result must not go below zero)", NULL);
            return (-1);
        }

        /* trim leading zeros to keep the canonical form, keeping at least one byte;
         * count them first and remove them in one call because every
         * xmlSecBufferRemoveHead() shifts the whole remaining buffer */
        size = xmlSecBufferGetSize(bn);
        data = xmlSecBufferGetData(bn);
        for(ii = 0; (size > 1) && (data != NULL) && (ii + 1 < size) && (data[ii] == 0x00); ++ii) {
            /* empty */
        }
        if(ii > 0) {
            ret = xmlSecBufferRemoveHead(bn, ii);
            if(ret < 0) {
                xmlSecInternalError2("xmlSecBufferRemoveHead", NULL, "size=" XMLSEC_SIZE_FMT, ii);
                return (-1);
            }
        }
    }
    return(0);
}

/**
 * @brief Reverses the byte order in @p bn.
 * @param bn the pointer to BN.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBnReverse(xmlSecBnPtr bn) {
    return(xmlSecBufferReverse(bn));
}

/**
 * @brief Prepends a 0x00 byte to @p bn if the most significant bit of the first byte is set.
 * @details Makes the buffer a valid DER/ASN.1 INTEGER encoding of a non-negative
 * value, assuming @p bn holds a canonical (minimal) unsigned magnitude with no
 * leading zero bytes (see #xmlSecBnDiv): otherwise the result is non-minimal
 * DER (ITU-T X.690 8.3.1 requires the minimal number of content octets) and
 * strict parsers may reject it.
 * If the most significant bit is not set (or the buffer is empty), the buffer is left unchanged.
 * @param bn the pointer to BN.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBnPrependZeroIfMsbSet(xmlSecBnPtr bn) {
    xmlSecByte* data;
    xmlSecByte ch = 0;
    xmlSecSize size;
    int ret;

    xmlSecAssert2(bn != NULL, -1);

    size = xmlSecBufferGetSize(bn);
    if(size == 0) {
        /* nothing to do for an empty buffer */
        return(0);
    }

    data = xmlSecBufferGetData(bn);
    xmlSecAssert2(data != NULL, -1);
    if(data[0] < 0x80) {
        /* the most significant bit is not set, nothing to do */
        return(0);
    }

    ret = xmlSecBufferPrepend(bn, &ch, 1);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferPrepend(1)", NULL);
        return(-1);
    }

    return(0);
}

/**
 * @brief Compares the @p bn with @p data.
 * @details The @p data pointer may be NULL only when @p dataSize is 0
 * (an empty value); a NULL pointer with a non-zero size is rejected as an
 * inconsistent caller argument.
 * @param bn the pointer to BN.
 * @param data the data to compare BN to.
 * @param dataSize the @p data size.
 * @return 0 if data is equal, negative value if @p bn is less than @p data or
 * if an error occurs, or positive value if @p bn is greater than @p data.
 */
int
xmlSecBnCompare(xmlSecBnPtr bn, const xmlSecByte* data, xmlSecSize dataSize) {
    xmlSecByte* bnData;
    xmlSecSize bnSize;

    xmlSecAssert2(bn != NULL, -1);

    /* a NULL data pointer with a non-zero size is an inconsistent caller
     * argument: reject it instead of silently treating it as the value zero */
    if((data == NULL) && (dataSize > 0)) {
        xmlSecInvalidDataError("data is NULL while dataSize is not zero", NULL);
        return(-1);
    }

    bnData = xmlSecBnGetData(bn);
    bnSize = xmlSecBnGetSize(bn);

    /* skip zeros in the beginning */
    while((dataSize > 0) && (data != NULL) && (data[0] == 0)) {
        ++data;
        --dataSize;
    }
    while((bnSize > 0) && (bnData != NULL) && (bnData[0] == 0)) {
        ++bnData;
        --bnSize;
    }

    if(((bnData == NULL) || (bnSize == 0)) && ((data == NULL) || (dataSize == 0))) {
        return(0);
    } else if((bnData == NULL) || (bnSize == 0)) {
        return(-1);
    } else if((data == NULL) || (dataSize == 0)) {
        return(1);
    } else if(bnSize < dataSize) {
        return(-1);
    } else if(bnSize > dataSize) {
        return(1);
    }

    xmlSecAssert2(bnData != NULL, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(bnSize == dataSize, -1);

    return(memcmp(bnData, data, dataSize));
}

/**
 * @brief Compares the @p bn with reversed @p data.
 * @details The @p data pointer may be NULL only when @p dataSize is 0
 * (an empty value); a NULL pointer with a non-zero size is rejected as an
 * inconsistent caller argument.
 * @param bn the pointer to BN.
 * @param data the data to compare BN to.
 * @param dataSize the @p data size.
 * @return 0 if data is equal, negative value if @p bn is less than @p data or
 * if an error occurs, or positive value if @p bn is greater than @p data.
 */
int
xmlSecBnCompareReverse(xmlSecBnPtr bn, const xmlSecByte* data, xmlSecSize dataSize) {
    xmlSecByte* bnData;
    xmlSecSize bnSize;
    xmlSecSize ii, jj;

    xmlSecAssert2(bn != NULL, -1);

    /* a NULL data pointer with a non-zero size is an inconsistent caller
     * argument: reject it instead of silently treating it as the value zero */
    if((data == NULL) && (dataSize > 0)) {
        xmlSecInvalidDataError("data is NULL while dataSize is not zero", NULL);
        return(-1);
    }

    bnData = xmlSecBnGetData(bn);
    bnSize = xmlSecBnGetSize(bn);

    /* skip leading zeros of the value
     * (trailing zero bytes of the reversed @p data) */
    while((dataSize > 0) && (data != NULL) && (data[dataSize - 1] == 0)) {
        --dataSize;
    }
    while((bnSize > 0) && (bnData != NULL) && (bnData[0] == 0)) {
        ++bnData;
        --bnSize;
    }

    if(((bnData == NULL) || (bnSize == 0)) && ((data == NULL) || (dataSize == 0))) {
        return(0);
    } else if((bnData == NULL) || (bnSize == 0)) {
        return(-1);
    } else if((data == NULL) || (dataSize == 0)) {
        return(1);
    } else if(bnSize < dataSize) {
        return(-1);
    } else if(bnSize > dataSize) {
        return(1);
    }

    xmlSecAssert2(bnData != NULL, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(bnSize == dataSize, -1);
    for(ii = 0, jj = dataSize - 1; ii < dataSize; ++ii, --jj) {
        if(bnData[ii] < data[jj]) {
            return(-1);
        } else if(data[jj] < bnData[ii]) {
            return(1);
        }
    }

    return(0);
}

/**
 * @brief Converts node content to BN value.
 * @details Converts the node content from @p format to @p bn.
 * Note that for the #xmlSecBnBase64 format empty node content produces a
 * zero-length BN, while the #xmlSecBnHex and #xmlSecBnDec formats normalize
 * empty content to the canonical zero value of a single 0x00 byte
 * (see #xmlSecBnFromString).
 * @param bn the pointer to BN.
 * @param cur the pointer to an XML node.
 * @param format the BN format.
 * @param reverse if set, the buffer is reversed after reading.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBnGetNodeValue(xmlSecBnPtr bn, xmlNodePtr cur, xmlSecBnFormat format, int reverse) {
    xmlChar* content;
    int ret;

    xmlSecAssert2(bn != NULL, -1);
    xmlSecAssert2(cur != NULL, -1);

    switch(format) {
    case xmlSecBnBase64:
        ret = xmlSecBufferBase64NodeContentRead(bn, cur);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferBase64NodeContentRead", NULL);
            return(-1);
        }
        break;
    case xmlSecBnHex:
        content = xmlSecGetNodeContentAndTrim(cur);
        if(content == NULL) {
            xmlSecInternalError("xmlSecGetNodeContentAndTrim", NULL);
            return(-1);
        }
        ret = xmlSecBnFromHexString(bn, content);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBnFromHexString", NULL);
            xmlFree(content);
            return(-1);
        }
        xmlFree(content);
        break;
    case xmlSecBnDec:
        content = xmlSecGetNodeContentAndTrim(cur);
        if(content == NULL) {
            xmlSecInternalError("xmlSecGetNodeContentAndTrim", NULL);
            return(-1);
        }
        ret = xmlSecBnFromDecString(bn, content);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBnFromDecString", NULL);
            xmlFree(content);
            return(-1);
        }
        xmlFree(content);
        break;
    default:
        xmlSecInvalidDataError("unsupported BN format", NULL);
        return(-1);
    }

    if(reverse != 0) {
        ret = xmlSecBnReverse(bn);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBnReverse", NULL);
            return(-1);
        }
    }
    return(0);
}

/**
 * @brief Converts the @p bn and sets it to node content.
 * @param bn the pointer to BN.
 * @param cur the pointer to an XML node.
 * @param format the BN format.
 * @param reverse the flag that indicates if to reverse the buffer before writing.
 * @param addLineBreaks the flag; if it is non-zero then linebreaks will be added before and after new buffer content.
 *
 * Note: the existing content of @p cur is replaced. The formatted value is
 * produced before the node is modified, so when the value cannot be formatted
 * the node content is left unchanged (only a later out-of-memory failure while
 * the already formatted value is written to the tree can leave the node with
 * empty content).
 *
 * Note: if @p reverse is non-zero the buffer is reversed in place before it is
 * written; if a later step fails the BN is left reversed (the reversal is not
 * undone on the error path).
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBnSetNodeValue(
    xmlSecBnPtr bn,
    xmlNodePtr cur,
    xmlSecBnFormat format,
    int reverse,
    int addLineBreaks
) {
    const xmlSecByte* data;
    xmlSecSize dataSize;
    xmlChar* content = NULL;
    int ret;

    xmlSecAssert2(bn != NULL, -1);
    xmlSecAssert2(cur != NULL, -1);

    /* validate the format before performing any side effects; the reversal
     * below cannot be undone on error */
    switch(format) {
    case xmlSecBnBase64:
    case xmlSecBnHex:
    case xmlSecBnDec:
        break;
    default:
        xmlSecInvalidDataError("unsupported BN format", NULL);
        return(-1);
    }

    if(reverse != 0) {
        ret = xmlSecBnReverse(bn);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBnReverse", NULL);
            return(-1);
        }
    }

    /* format the value before touching the node: a formatting failure (e.g. a
     * value too large for the xmlSecBnToString() size bound) must not destroy
     * the content the node already had */
    switch(format) {
    case xmlSecBnBase64:
        data = xmlSecBufferGetData(bn);
        dataSize = xmlSecBufferGetSize(bn);
        if((dataSize > 0) && (data == NULL)) {
            xmlSecInternalError("xmlSecBufferGetData", NULL);
            return(-1);
        }
        content = xmlSecBase64Encode(data, dataSize, xmlSecBase64GetDefaultLineSize());
        if(content == NULL) {
            xmlSecInternalError("xmlSecBase64Encode", NULL);
            return(-1);
        }
        break;
    case xmlSecBnHex:
        content = xmlSecBnToHexString(bn);
        if(content == NULL) {
            xmlSecInternalError("xmlSecBnToHexString", NULL);
            return(-1);
        }
        break;
    case xmlSecBnDec:
        content = xmlSecBnToDecString(bn);
        if(content == NULL) {
            xmlSecInternalError("xmlSecBnToDecString", NULL);
            return(-1);
        }
        break;
    default:
        /* cannot happen: the format was validated above */
        xmlSecInvalidDataError("unsupported BN format", NULL);
        return(-1);
    }

    /* replace the node content (with the leading linebreak if addLineBreaks
       is set), the value is appended below */
    if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
        if(xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
            xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
            xmlFree(content);
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
        xmlNodeSetContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
    } else {
#if LIBXML_VERSION >= 21300
        if(xmlNodeSetContent(cur, xmlSecStringEmpty) < 0) {
            xmlSecXmlError("xmlNodeSetContent", xmlSecNodeGetName(cur));
            xmlFree(content);
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeSetContent() returns void and cannot report errors */
        xmlNodeSetContent(cur, xmlSecStringEmpty);
#endif /* LIBXML_VERSION >= 21300 */
    }

    /* append the formatted value to the content replaced above */
#if LIBXML_VERSION >= 21300
    if(xmlNodeAddContent(cur, content) < 0) {
        xmlSecXmlError("xmlNodeAddContent", xmlSecNodeGetName(cur));
        xmlFree(content);
        return(-1);
    }
#else /* LIBXML_VERSION >= 21300 */
    /* libxml2 < 2.13.0: xmlNodeAddContent() returns void and cannot report errors */
    xmlNodeAddContent(cur, content);
#endif /* LIBXML_VERSION >= 21300 */
    xmlFree(content);

    if(addLineBreaks) {
#if LIBXML_VERSION >= 21300
        if(xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed()) < 0) {
            xmlSecXmlError("xmlNodeAddContent", xmlSecNodeGetName(cur));
            return(-1);
        }
#else /* LIBXML_VERSION >= 21300 */
        /* libxml2 < 2.13.0: xmlNodeAddContent() returns void and cannot report errors */
        xmlNodeAddContent(cur, xmlSecGetDefaultLineFeed());
#endif /* LIBXML_VERSION >= 21300 */
    }

    return(0);
}

/**
 * @brief Converts the @p blob and sets it to node content.
 * @param data the pointer to BN blob.
 * @param dataSize the size of BN blob.
 * @param cur the pointer to an XML node.
 * @param format the BN format.
 * @param reverse the flag that indicates if to reverse the buffer before writing.
 * @param addLineBreaks if the flag is non-zero then
 *              linebreaks will be added before and after
 *              new buffer content.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBnBlobSetNodeValue(
    const xmlSecByte* data,
    xmlSecSize dataSize,
    xmlNodePtr cur,
    xmlSecBnFormat format,
    int reverse,
    int addLineBreaks
) {
    xmlSecBn bn;
    int ret;

    xmlSecAssert2((data != NULL) || (dataSize == 0), -1);
    xmlSecAssert2(cur != NULL, -1);

    ret = xmlSecBnInitialize(&bn, dataSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBnInitialize", NULL);
        return(-1);
    }

    ret = xmlSecBnSetData(&bn, data, dataSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBnSetData", NULL);
        xmlSecBnFinalize(&bn);
        return(-1);
    }

    ret = xmlSecBnSetNodeValue(&bn, cur, format, reverse, addLineBreaks);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBnSetNodeValue", NULL);
        xmlSecBnFinalize(&bn);
        return(-1);
    }

    xmlSecBnFinalize(&bn);
    return(0);
}
