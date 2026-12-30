/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core
 * @brief Base64 encoding/decoding functions.
 */
#include "globals.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <libxml/tree.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/errors.h>

#include <xmlsec/private/base64.h>
#include <xmlsec/private/transforms.h>
#include <xmlsec/private/xmltree.h>

#include "cast_helpers.h"


/*
 * the table to map numbers to base64 characters
 */
static const xmlSecByte base64[] =
{
/*   0    1    2    3    4    5    6    7   */
    'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', /* 0 */
    'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', /* 1 */
    'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', /* 2 */
    'Y', 'Z', 'a', 'b', 'c', 'd', 'e', 'f', /* 3 */
    'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', /* 4 */
    'o', 'p', 'q', 'r', 's', 't', 'u', 'v', /* 5 */
    'w', 'x', 'y', 'z', '0', '1', '2', '3', /* 6 */
    '4', '5', '6', '7', '8', '9', '+', '/'  /* 7 */
};


/* a few macros to simplify the code */
#define xmlSecBase64Encode1(a)          (((a) >> 2) & 0x3F)
#define xmlSecBase64Encode2(a, b)       ((((a) << 4) & 0x30) + (((b) >> 4) & 0x0F))
#define xmlSecBase64Encode3(b, c)       ((((b) << 2) & 0x3c) + (((c) >> 6) & 0x03))
#define xmlSecBase64Encode4(c)          ((c) & 0x3F)

#define xmlSecBase64Decode1(a, b)       ((xmlSecByte)(((a) << 2) | (((b) & 0x3F) >> 4)))
#define xmlSecBase64Decode2(b, c)       ((xmlSecByte)(((b) << 4) | (((c) & 0x3F) >> 2)))
#define xmlSecBase64Decode3(c, d)       ((xmlSecByte)(((c) << 6) | ((d) & 0x3F)))

#define xmlSecIsBase64Char(ch)          ((((ch) >= 'A') && ((ch) <= 'Z')) || \
                                         (((ch) >= 'a') && ((ch) <= 'z')) || \
                                         (((ch) >= '0') && ((ch) <= '9')) || \
                                         ((ch) == '+') || ((ch) == '/'))
#define xmlSecIsBase64Space(ch)         (((ch) == ' ') || ((ch) == '\t') || \
                                         ((ch) == '\x0d') || ((ch) == '\x0a'))



/******************************************************************************
 *
 * Base64 Default line size
 *
 *****************************************************************************/
static int g_xmlsec_base64_default_line_size = XMLSEC_BASE64_LINESIZE;

static int
xmlSecBase64IsValidColumns(int columns) {
    return((columns == 0) || (columns > 1));
}

/**
 * @brief Gets the current default line size.
 * @note Not thread-safe: the value is a process-wide global. Set it before
 * concurrent use of the base64 APIs (see xmlSecBase64SetDefaultLineSize).
 * @return The current default line size.
 */
int
xmlSecBase64GetDefaultLineSize(void)
{
    return g_xmlsec_base64_default_line_size;
}

/**
 * @brief Sets the current default line size.
 * @note Not thread-safe: the value is a process-wide global. Call this
 * function before any concurrent use of the base64 encode/decode APIs
 * (e.g. during application initialization) and do not change it while other
 * threads may be encoding.
 * @param columns number of columns; use 0 for no line breaks or a value greater than 1.
 */
void
xmlSecBase64SetDefaultLineSize(int columns)
{
    xmlSecAssert(xmlSecBase64IsValidColumns(columns));

    g_xmlsec_base64_default_line_size = columns;
}


/******************************************************************************
 *
 * Base64 Context
 *
 *****************************************************************************/
typedef enum {
    xmlSecBase64StatusConsumeAndNext  = 0,
    xmlSecBase64StatusConsumeAndRepeat,
    xmlSecBase64StatusNext,
    xmlSecBase64StatusDone,
    xmlSecBase64StatusFailed
} xmlSecBase64Status;

struct _xmlSecBase64Ctx {
    int                 encode;
    xmlSecSize          columns;
    int                 inByte;
    xmlSecSize          inPos;
    xmlSecSize          linePos;
    int                 finished;
};

static xmlSecBase64Status       xmlSecBase64CtxEncodeByte       (xmlSecBase64CtxPtr ctx,
                                                                 xmlSecByte  inByte,
                                                                 xmlSecByte* outByte);
static xmlSecBase64Status       xmlSecBase64CtxEncodeByteFinal  (xmlSecBase64CtxPtr ctx,
                                                                 xmlSecByte* outByte);
static xmlSecBase64Status       xmlSecBase64CtxDecodeByte       (xmlSecBase64CtxPtr ctx,
                                                                 xmlSecByte inByte,
                                                                 xmlSecByte* outByte);
static int                      xmlSecBase64CtxEncode           (xmlSecBase64CtxPtr ctx,
                                                                 const xmlSecByte* inBuf,
                                                                 xmlSecSize inBufSize,
                                                                 xmlSecSize* inBufResSize,
                                                                 xmlSecByte* outBuf,
                                                                 xmlSecSize outBufSize,
                                                                 xmlSecSize* outBufResSize);
static int                      xmlSecBase64CtxEncodeFinal      (xmlSecBase64CtxPtr ctx,
                                                                 xmlSecByte* outBuf,
                                                                 xmlSecSize outBufSize,
                                                                 xmlSecSize* outBufResSize);
static int                      xmlSecBase64CtxDecode           (xmlSecBase64CtxPtr ctx,
                                                                 const xmlSecByte* inBuf,
                                                                 xmlSecSize inBufSize,
                                                                 xmlSecSize* inBufResSize,
                                                                 xmlSecByte* outBuf,
                                                                 xmlSecSize outBufSize,
                                                                 xmlSecSize* outBufResSize);
static int                      xmlSecBase64CtxDecodeFinal      (xmlSecBase64CtxPtr ctx,
                                                                 xmlSecByte* outBuf,
                                                                 xmlSecSize outBufSize,
                                                                 xmlSecSize* outBufResSize);


/**
 * @brief Allocates and initializes new base64 context.
 *
 * @param encode the encode/decode flag (non-zero - encode, zero - decode).
 * @param columns the max line length; use 0 for no line breaks or a value greater than 1.
 *
 * @return a pointer to newly created xmlSecBase64Ctx structure
 * or NULL if an error occurs.
 */
xmlSecBase64CtxPtr
xmlSecBase64CtxCreate(int encode, int columns) {
    xmlSecBase64CtxPtr ctx;
    int ret;

    /*
     * Allocate a new xmlSecBase64CtxPtr and fill the fields.
     */
    ctx = (xmlSecBase64CtxPtr) xmlMalloc(sizeof(xmlSecBase64Ctx));
    if(ctx == NULL) {
        xmlSecMallocError(sizeof(xmlSecBase64Ctx), NULL);
        return(NULL);
    }

    ret = xmlSecBase64CtxInitialize(ctx, encode, columns);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBase64CtxInitialize", NULL);
        xmlSecBase64CtxDestroy(ctx);
        return(NULL);
    }
    return(ctx);
}

/**
 * @brief Destroys base64 context.
 * @param ctx the pointer to xmlSecBase64Ctx structure.
 */
void
xmlSecBase64CtxDestroy(xmlSecBase64CtxPtr ctx) {
    xmlSecAssert(ctx != NULL);

    xmlSecBase64CtxFinalize(ctx);
    xmlFree(ctx);
}

/**
 * @brief Initializes new base64 context.
 * @param ctx the pointer to xmlSecBase64Ctx structure.
 * @param encode the encode/decode flag (non-zero - encode, zero - decode)
 * @param columns the max line length; use 0 for no line breaks or a value greater than 1.
 * @return 0 on success and a negative value otherwise.
 */
int
xmlSecBase64CtxInitialize(xmlSecBase64CtxPtr ctx, int encode, int columns) {
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(xmlSecBase64IsValidColumns(columns), -1);

    memset(ctx, 0, sizeof(xmlSecBase64Ctx));

    ctx->encode  = encode;
    XMLSEC_SAFE_CAST_INT_TO_SIZE(columns, ctx->columns, return(-1), NULL);
    return(0);
}

/**
 * @brief Frees all the resources allocated by @p ctx.
 * @param ctx the pointer to xmlSecBase64Ctx structure.
 */
void
xmlSecBase64CtxFinalize(xmlSecBase64CtxPtr ctx) {
    xmlSecAssert(ctx != NULL);

    memset(ctx, 0, sizeof(xmlSecBase64Ctx));
}

/**
 * @brief Encodes or decodes the next piece of data from the input buffer.
 * @param ctx the pointer to xmlSecBase64Ctx structure
 * @param in the input buffer
 * @param inSize the input buffer size
 * @param out the output buffer
 * @param outSize the output buffer size
 * @param outWritten the pointer to store the number of bytes written into the output
 * @return 0 on success and a negative value otherwise.
 */
int
xmlSecBase64CtxUpdate_ex(xmlSecBase64CtxPtr ctx, const xmlSecByte *in, xmlSecSize inSize,
    xmlSecByte *out, xmlSecSize outSize, xmlSecSize* outWritten) {
    xmlSecSize inRead = 0;
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2((in != NULL) || (inSize == 0), -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2(outWritten != NULL, -1);

    if(inSize == 0) {
        (*outWritten) = 0;
        return(0);
    }

    if(ctx->encode != 0) {
        ret = xmlSecBase64CtxEncode(ctx, in, inSize, &inRead, out, outSize, outWritten);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBase64CtxEncode", NULL);
            return(-1);
        } else if(inRead != inSize) {
            xmlSecInvalidSizeOtherError("output base64 buffer size is too small", NULL);
            return(-1);
        }
    } else {
        ret = xmlSecBase64CtxDecode(ctx, in, inSize, &inRead, out, outSize, outWritten);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBase64CtxDecode", NULL);
            return(-1);
        } else if(inRead != inSize) {
            /* xmlSecBase64CtxDecode() stops early only when xmlSecBase64CtxDecodeByte()
             * reported the end of the base64 data (the padded quad is complete), so
             * anything left in the input is trailing garbage; a too-small output
             * buffer is reported separately inside xmlSecBase64CtxDecode(). */
            xmlSecInvalidSizeOtherError("unconsumed data after end of base64 data", NULL);
            return(-1);
        }
    }

    return(0);
}

/**
 * @brief Finishes encoding or decoding and returns the result.
 * @details Encodes or decodes the last piece of data stored in the context
 * and finalizes the result.
 * @note When there is room, a terminating '\0' is also stored at
 * out[*outWritten]; that byte is not counted in the returned @p outWritten
 * value.
 * @param ctx the pointer to xmlSecBase64Ctx structure
 * @param out the output buffer
 * @param outSize the output buffer size
 * @param outWritten the pointer to store the number of bytes written into the output
 * @return 0 on success and a negative value otherwise.
 */
int
xmlSecBase64CtxFinal_ex(xmlSecBase64CtxPtr ctx, xmlSecByte *out, xmlSecSize outSize, xmlSecSize* outWritten) {
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2(outWritten != NULL, -1);

    if(ctx->encode != 0) {
        ret = xmlSecBase64CtxEncodeFinal(ctx, out, outSize, outWritten);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBase64CtxEncodeFinal", NULL, "outSize=" XMLSEC_SIZE_FMT, outSize);
            return(-1);
        }
    } else {
        ret = xmlSecBase64CtxDecodeFinal(ctx, out, outSize, outWritten);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBase64CtxDecodeFinal", NULL, "outSize=" XMLSEC_SIZE_FMT, outSize);
            return(-1);
        }
    }

    /* add \0 just in case (if we can); this byte is not counted in (*outWritten) */
    if((*outWritten) < outSize) {
        out[(*outWritten)] = '\0';
    }
    return(0);
}

static xmlSecBase64Status
xmlSecBase64CtxEncodeByte(xmlSecBase64CtxPtr ctx, xmlSecByte inByte, xmlSecByte* outByte) {
    xmlSecAssert2(ctx != NULL, xmlSecBase64StatusFailed);
    xmlSecAssert2(outByte != NULL, xmlSecBase64StatusFailed);

    if((ctx->columns > 0) && (ctx->linePos >= ctx->columns)) {
        (*outByte) = '\n';
        ctx->linePos = 0;
        return(xmlSecBase64StatusConsumeAndRepeat);
    } else if(ctx->inPos == 0) {
        /* we just started a new block */
        (*outByte) = base64[xmlSecBase64Encode1(inByte)];
        ctx->inByte = inByte;
        ++ctx->linePos;
        ++ctx->inPos;
        return(xmlSecBase64StatusConsumeAndNext);
    } else if(ctx->inPos == 1) {
        (*outByte) = base64[xmlSecBase64Encode2(ctx->inByte, inByte)];
        ctx->inByte = inByte;
        ++ctx->linePos;
        ++ctx->inPos;
        return(xmlSecBase64StatusConsumeAndNext);
    } else if(ctx->inPos == 2) {
        (*outByte) = base64[xmlSecBase64Encode3(ctx->inByte, inByte)];
        ctx->inByte = inByte;
        ++ctx->linePos;
        ++ctx->inPos;
        return(xmlSecBase64StatusConsumeAndRepeat);
    } else if(ctx->inPos == 3) {
        (*outByte) = base64[xmlSecBase64Encode4(ctx->inByte)];
        ++ctx->linePos;
        ctx->inByte = 0;
        ctx->inPos  = 0;
        return(xmlSecBase64StatusConsumeAndNext);
    }

    xmlSecInvalidSizeDataError("ctx->inPos", ctx->inPos, "0,1,2,3", NULL);
    return(xmlSecBase64StatusFailed);
}

static xmlSecBase64Status
xmlSecBase64CtxEncodeByteFinal(xmlSecBase64CtxPtr ctx, xmlSecByte* outByte) {
    xmlSecAssert2(ctx != NULL, xmlSecBase64StatusFailed);
    xmlSecAssert2(outByte != NULL, xmlSecBase64StatusFailed);

    if(ctx->inPos == 0) {
        return(xmlSecBase64StatusDone);
    } else if((ctx->columns > 0) && (ctx->linePos >= ctx->columns)) {
        (*outByte) = '\n';
        ctx->linePos = 0;
        return(xmlSecBase64StatusConsumeAndRepeat);
    } else if(ctx->finished == 0) {
        ctx->finished = 1;
        return(xmlSecBase64CtxEncodeByte(ctx, 0, outByte));
    } else if(ctx->inPos < 3) {
        (*outByte) = '=';
        ++ctx->inPos;
        ++ctx->linePos;
        return(xmlSecBase64StatusConsumeAndRepeat);
    } else if(ctx->inPos == 3) {
        (*outByte) = '=';
        ++ctx->linePos;
        ctx->inPos = 0;
        return(xmlSecBase64StatusConsumeAndRepeat);
    }

    xmlSecInvalidSizeDataError("ctx->inPos", ctx->inPos, "0,1,2,3", NULL);
    return(xmlSecBase64StatusFailed);
}

static xmlSecBase64Status
xmlSecBase64CtxDecodeByte(xmlSecBase64CtxPtr ctx, xmlSecByte inByte, xmlSecByte* outByte) {
    xmlSecAssert2(ctx != NULL, xmlSecBase64StatusFailed);
    xmlSecAssert2(outByte != NULL, xmlSecBase64StatusFailed);

    if((ctx->finished != 0) && (ctx->inPos == 0)) {
        return(xmlSecBase64StatusDone);
    } else if(inByte == '=') {
        ctx->finished = 1;
        if(ctx->inPos == 2) {
            ++ctx->inPos;
            return(xmlSecBase64StatusNext);
        } else if(ctx->inPos == 3) {
            ctx->inPos = 0;
            return(xmlSecBase64StatusNext);
        } else {
            xmlSecInvalidSizeDataError("ctx->inPos", ctx->inPos, "2,3", NULL);
            return(xmlSecBase64StatusFailed);
        }
    } else if(xmlSecIsBase64Space(inByte)) {
        /* whitespace never changes the state, so it can also split a padding
         * sequence: "QQ= =" and "QQ=\n=" decode exactly like "QQ==". This
         * leniency follows from RFC 2045 ignoring whitespace everywhere (see
         * the note below about the non-zero leftover pad bits). */
        return(xmlSecBase64StatusNext);
    } else if(!xmlSecIsBase64Char(inByte)) {
        xmlSecInvalidIntegerDataError("inByte", inByte, "base64 character", NULL);
        return(xmlSecBase64StatusFailed);
    } else if(ctx->finished != 0) {
        xmlSecInvalidIntegerDataError("inByte", inByte, "no data after padding", NULL);
        return(xmlSecBase64StatusFailed);
    }

    /* convert from character to position in base64 array */
    if((inByte >= 'A') && (inByte <= 'Z')) {
        inByte = (xmlSecByte)(inByte - 'A');
    } else if((inByte >= 'a') && (inByte <= 'z')) {
        inByte = (xmlSecByte)(26 + (inByte - 'a'));
    } else if((inByte >= '0') && (inByte <= '9')) {
        inByte = (xmlSecByte)(52 + (inByte - '0'));
    } else if(inByte == '+') {
        inByte = (xmlSecByte)62;
    } else if(inByte == '/') {
        inByte = (xmlSecByte)63;
    }

    /* XMLDSig spec cites RFC 2045 for base64 encoding/decoding
     * which doesn't reject non-zero leftover bits as RFC 4648 §3.5
     * permits. As an example, both `"QR=="` and `"QQ=="` decode
     * to `0x41` successfully.
     *
     * This lenient behavior is intentional: XMLDSIG 1.1 §6.6.2
     * (https://www.w3.org/TR/xmldsig-core1/) makes RFC 2045 §6.8
     * (http://www.ietf.org/rfc/rfc2045.txt) normative for the base64
     * transform whose output is fed to the digest, and RFC 2045 only
     * tells encoders to pad with zero bits; it never requires decoders
     * to reject non-zero leftover bits. RFC 4648 §3.5
     * (http://www.ietf.org/rfc/rfc4648.txt) likewise merely permits
     * decoders to reject such input.
     * Rejecting it here would make documents that other XMLDSig
     * implementations decode and digest identically to us today fail
     * verification, so treat any change as a deliberate wire-format
     * decision, not a drive-by "tightening". */
    if(ctx->inPos == 0) {
        ctx->inByte = inByte;
        ++ctx->inPos;
        return(xmlSecBase64StatusNext);
    } else if(ctx->inPos == 1) {
        (*outByte) = xmlSecBase64Decode1(ctx->inByte, inByte);
        ctx->inByte = inByte;
        ++ctx->inPos;
        return(xmlSecBase64StatusConsumeAndNext);
    } else if(ctx->inPos == 2) {
        (*outByte) = xmlSecBase64Decode2(ctx->inByte, inByte);
        ctx->inByte = inByte;
        ++ctx->inPos;
        return(xmlSecBase64StatusConsumeAndNext);
    } else if(ctx->inPos == 3) {
        (*outByte) = xmlSecBase64Decode3(ctx->inByte, inByte);
        ctx->inByte = 0;
        ctx->inPos = 0;
        return(xmlSecBase64StatusConsumeAndNext);
    }

    xmlSecInvalidSizeDataError("ctx->inPos", ctx->inPos, "0,1,2,3", NULL);
    return(xmlSecBase64StatusFailed);
}


static int
xmlSecBase64CtxEncode(
    xmlSecBase64CtxPtr ctx,
    const xmlSecByte* inBuf,
    xmlSecSize inBufSize,
    xmlSecSize* inBufResSize,
    xmlSecByte* outBuf,
    xmlSecSize outBufSize,
    xmlSecSize* outBufResSize
) {
    xmlSecBase64Status status = xmlSecBase64StatusNext;
    xmlSecSize inPos, outPos;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(inBuf != NULL, -1);
    xmlSecAssert2(inBufResSize != NULL, -1);
    xmlSecAssert2(outBuf != NULL, -1);
    xmlSecAssert2(outBufResSize != NULL, -1);

    /* encode */
    for(inPos = outPos = 0; (inPos < inBufSize) && (outPos < outBufSize); ) {
        status = xmlSecBase64CtxEncodeByte(ctx, inBuf[inPos], &(outBuf[outPos]));
        switch(status) {
            case xmlSecBase64StatusConsumeAndNext:
                ++inPos;
                ++outPos;
                break;
            case xmlSecBase64StatusConsumeAndRepeat:
                ++outPos;
                break;
            case xmlSecBase64StatusNext:
            case xmlSecBase64StatusDone:
            case xmlSecBase64StatusFailed:
                xmlSecInternalError2("xmlSecBase64CtxEncodeByte", NULL,
                    "status=" XMLSEC_ENUM_FMT, XMLSEC_ENUM_CAST(status));
                return(-1);
        }
    }

    (*inBufResSize)  = inPos;
    (*outBufResSize) = outPos;

    return(0);
}

/* the encode path writes at least one byte when there are pending input
 * bytes (ctx->inPos != 0), so it needs a non-empty buffer in that case */
static int
xmlSecBase64CtxEncodeFinal(
    xmlSecBase64CtxPtr ctx,
    xmlSecByte* outBuf,
    xmlSecSize outBufSize,
    xmlSecSize* outBufResSize
) {

    xmlSecBase64Status status = xmlSecBase64StatusNext;
    xmlSecSize outPos;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(outBuf != NULL, -1);
    xmlSecAssert2(outBufResSize != NULL, -1);

    /* if there are no pending input bytes, nothing needs to be finalized */
    if(ctx->inPos == 0) {
        (*outBufResSize) = 0;
        return(0);
    }

    /* encode final bytes */
    for(outPos = 0; (outPos < outBufSize) && (status != xmlSecBase64StatusDone); ) {
        status = xmlSecBase64CtxEncodeByteFinal(ctx, &(outBuf[outPos]));
        switch(status) {
            case xmlSecBase64StatusConsumeAndNext:
            case xmlSecBase64StatusConsumeAndRepeat:
                ++outPos;
                break;
            case xmlSecBase64StatusDone:
                break;
            case xmlSecBase64StatusNext:
            case xmlSecBase64StatusFailed:
                xmlSecInternalError2("xmlSecBase64CtxEncodeByteFinal", NULL,
                    "status=" XMLSEC_ENUM_FMT, XMLSEC_ENUM_CAST(status));
                return(-1);
        }
    }

    /* the loop stops either after observing xmlSecBase64StatusDone (which takes
     * one extra iteration that writes no byte) or once the output buffer is
     * full; a buffer sized exactly to the remaining output fills up before the
     * Done iteration can run, yet every final byte has been written by then, so
     * completion is signaled by ctx->inPos == 0 (all pending input flushed)
     * rather than by the observed status */
    if(ctx->inPos != 0) {
        xmlSecInvalidSizeOtherError("output base64 buffer size is too small", NULL);
        return(-1);
    }
    if(outPos < outBufSize) {
        outBuf[outPos] = '\0'; /* just in case (xmlSecBase64CtxFinal_ex() will store the same '\0' again) */
    }

    /* done */
    (*outBufResSize) = outPos;
    return(0);
}


static int
xmlSecBase64CtxDecode(
    xmlSecBase64CtxPtr ctx,
    const xmlSecByte* inBuf,
    xmlSecSize inBufSize,
    xmlSecSize* inBufResSize,
    xmlSecByte* outBuf,
    xmlSecSize outBufSize,
    xmlSecSize* outBufResSize
) {
    xmlSecBase64Status status = xmlSecBase64StatusNext;
    xmlSecSize inPos, outPos;
    xmlSecByte nextByte;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(inBuf != NULL, -1);
    xmlSecAssert2(inBufResSize != NULL, -1);
    xmlSecAssert2(outBuf != NULL, -1);
    xmlSecAssert2(outBufResSize != NULL, -1);

    /* decode */
    for(inPos = outPos = 0; (inPos < inBufSize) && (status != xmlSecBase64StatusDone); ) {
        status = xmlSecBase64CtxDecodeByte(ctx, inBuf[inPos], &nextByte);
        switch(status) {
            case xmlSecBase64StatusConsumeAndNext:
                if(outPos >= outBufSize) {
                    xmlSecInvalidSizeOtherError("output base64 buffer size is too small", NULL);
                    return(-1);
                }
                outBuf[outPos] = nextByte;
                ++outPos;
                ++inPos;
                break;
            case xmlSecBase64StatusNext:
                ++inPos;
                break;
            case xmlSecBase64StatusDone:
                break;
            /* this is unreachable since xmlSecBase64CtxDecodeByte() never returns xmlSecBase64StatusConsumeAndRepeat */
            case xmlSecBase64StatusConsumeAndRepeat:
                xmlSecInternalError("xmlSecBase64CtxDecodeByte returned xmlSecBase64StatusConsumeAndRepeat", NULL);
                return(-1);
            case xmlSecBase64StatusFailed:
                xmlSecInternalError2("xmlSecBase64CtxDecodeByte", NULL, "status=" XMLSEC_ENUM_FMT, XMLSEC_ENUM_CAST(status));
                return(-1);
        }
    }

    /* skip spaces at the end */
    while((inPos < inBufSize) && xmlSecIsBase64Space(inBuf[inPos])) {
        ++inPos;
    }

    /* done */
    (*inBufResSize)  = inPos;
    (*outBufResSize) = outPos;
    return(0);
}

/* the decode path should finish decoding of the input 4-character block
 * and nothing needs to be written out
 */
static int
xmlSecBase64CtxDecodeFinal(
    xmlSecBase64CtxPtr ctx,
    xmlSecByte* outBuf,
    xmlSecSize outBufSize XMLSEC_ATTRIBUTE_UNUSED,
    xmlSecSize* outBufResSize
) {
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(outBuf != NULL, -1);
    xmlSecAssert2(outBufResSize != NULL, -1);
    XMLSEC_UNREFERENCED(outBufSize);

    /* previous 4 character block should be completely processed */
    if(ctx->inPos != 0) {
        xmlSecInvalidSizeOtherError("Base64 data is incomplete", NULL);
        return(-1);
    }

    /* done */
    (*outBufResSize) = 0;
    return(0);
}

static xmlSecSize
xmlSecBase64GetEncodeSize(xmlSecSize columnsSize, xmlSecSize inSize) {
    xmlSecSize size;
    xmlSecSize blocks;

    blocks = inSize / 3;
    if((inSize % 3) != 0) {
        ++blocks;
    }
    if(blocks > (XMLSEC_SIZE_MAX / 4)) {
        return(0);
    }
    size = blocks * 4;

    if(columnsSize > 1) {
        /* columnsSize is at least 2, so this is safe */
        if(size > XMLSEC_SIZE_MAX - 1 - (size / columnsSize) - 4) {
            return(0);
        }
        size += (size / columnsSize) + 4;
    }
    if(size > XMLSEC_SIZE_MAX - 1) {
        return(0);
    }
    return(size + 1);
}


static xmlSecSize
xmlSecBase64GetDecodeSize(xmlSecSize inSize) {
    xmlSecSize blocks;

    blocks = inSize / 4;
    if((inSize % 4) != 0) {
        /* this only happens if we have line breaks, etc., so just to be safe */
        ++blocks;
    }

    if(blocks > ((XMLSEC_SIZE_MAX - 8) / 3)) {
        return(0);
    }
    return(3 * blocks + 8);
}

/**
 * @brief Encodes data to a base64 string.
 * @details Encodes the data from the input buffer and allocates the string for the result.
 * The caller is responsible for freeing the returned buffer using
 * the xmlFree() function.
 * @param in the input buffer.
 * @param inSize the input buffer size.
 * @param columns the output max line length; use 0 for no line breaks or a value greater than 1.
 * @return newly allocated string with base64 encoded data
 * or NULL if an error occurs.
 */
xmlChar*
xmlSecBase64Encode(const xmlSecByte *in, xmlSecSize inSize, int columns) {
    xmlSecBase64Ctx ctx;
    int ctx_initialized = 0;
    xmlSecByte* ptr = NULL;
    xmlChar* res = NULL;
    xmlSecSize outSize, outUpdatedSize, outFinalSize;
    int ret;

    xmlSecAssert2((in != NULL) || (inSize == 0), NULL);

    ret = xmlSecBase64CtxInitialize(&ctx, 1, columns);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBase64CtxInitialize", NULL);
        goto done;
    }
    ctx_initialized = 1;

    /* create result buffer */
    outSize = xmlSecBase64GetEncodeSize(ctx.columns, inSize);
    if(outSize == 0) {
        xmlSecInternalError("xmlSecBase64GetEncodeSize", NULL);
        goto done;
    }
    ptr = (xmlSecByte*)xmlMalloc(outSize);
    if(ptr == NULL) {
        xmlSecMallocError(outSize, NULL);
        goto done;
    }

    ret = xmlSecBase64CtxUpdate_ex(&ctx, in, inSize, ptr, outSize, &outUpdatedSize);
    if(ret < 0) {
        xmlSecInternalError3("xmlSecBase64CtxUpdate_ex", NULL,
            "inSize=" XMLSEC_SIZE_FMT "; outSize=" XMLSEC_SIZE_FMT, inSize, outSize);
        goto done;
    }

    ret = xmlSecBase64CtxFinal_ex(&ctx, ptr + outUpdatedSize, outSize - outUpdatedSize,
        &outFinalSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBase64CtxFinal_ex", NULL);
        goto done;
    }

    /* success */
    ptr[outUpdatedSize + outFinalSize] = '\0';
    res = BAD_CAST(ptr);
    ptr = NULL;

done:
    if(ptr != NULL) {
        xmlFree(ptr);
    }
    if(ctx_initialized != 0) {
        xmlSecBase64CtxFinalize(&ctx);
    }
    return(res);
}

/**
 * @brief Decodes a base64 encoded string into the output buffer.
 * @details Decodes the base64 encoded string @p str into @p out. The input
 * must be a NUL-terminated string.
 * @note When the output buffer has room, a terminating '\0' is also stored
 * at out[*outWritten]; that byte is not counted in @p outWritten. Callers
 * that pass a buffer exactly the size of the decoded data get no terminator.
 * @note Decoding is intentionally lenient because XMLDSIG 1.1 §6.6.2 makes
 * RFC 2045 normative for the base64 transform: whitespace is ignored between
 * (and inside) the padding characters and non-zero leftover pad bits are
 * accepted, so different encoded strings may decode to the same octets.
 * Compare decoded octets rather than the encoded text.
 * @param str the NUL-terminated base64 encoded string to decode.
 * @param out the output buffer.
 * @param outSize the size of the output buffer.
 * @param outWritten the pointer to store the number of bytes written into the output.
 * @return 0 on success and a negative value otherwise.
 */
int
xmlSecBase64Decode_ex(const xmlChar* str, xmlSecByte* out, xmlSecSize outSize, xmlSecSize* outWritten) {
    xmlSecBase64Ctx ctx;
    int ctx_initialized = 0;
    xmlSecSize outUpdateSize, outFinalSize;
    int ret;
    int res = -1;

    xmlSecAssert2(str != NULL, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2(outWritten != NULL, -1);

    ret = xmlSecBase64CtxInitialize(&ctx, 0, 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBase64CtxInitialize", NULL);
        goto done;
    }
    ctx_initialized = 1;

    ret = xmlSecBase64CtxUpdate_ex(&ctx, (const xmlSecByte*)str, xmlSecStrlen(str),
        out, outSize, &outUpdateSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBase64CtxUpdate_ex", NULL);
        goto done;
    }

    ret = xmlSecBase64CtxFinal_ex(&ctx, out + outUpdateSize, outSize - outUpdateSize,
        &outFinalSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBase64CtxFinal_ex", NULL);
        goto done;
    }

    /* success */
    (*outWritten) = (outUpdateSize + outFinalSize);
    res = 0;

done:
    if(ctx_initialized != 0) {
        xmlSecBase64CtxFinalize(&ctx);
    }
    return(res);
}

/**
 * @brief Decodes a base64 encoded string in place.
 * @details Decodes the base64 encoded string @p str in place (i.e. puts the
 * result into the @p str buffer). The input must be a NUL-terminated string.
 * Because the buffer is assumed to have room for the existing terminator,
 * the decoded data is always NUL-terminated at @p str[*outWritten].
 * @note Decoding is as lenient as in xmlSecBase64Decode_ex (see its notes):
 * different encoded strings may decode to the same octets.
 * @param str the NUL-terminated base64 encoded string to decode in place.
 * @param outWritten the pointer to store the number of bytes written into the output.
 * @return 0 on success and a negative value otherwise.
 */
int
xmlSecBase64DecodeInPlace(xmlChar* str, xmlSecSize* outWritten) {
    xmlSecAssert2(str != NULL, -1);
    return(xmlSecBase64Decode_ex(str, (xmlSecByte*)str, xmlSecStrlen(str) + 1, outWritten));
}

/******************************************************************************
 *
 * Base64 Transform
 *
 * xmlSecTransform + xmlSecBase64Ctx
 *
 *****************************************************************************/
XMLSEC_TRANSFORM_DECLARE(Base64, xmlSecBase64Ctx)
#define xmlSecBase64Size XMLSEC_TRANSFORM_SIZE(Base64)

static int              xmlSecBase64Initialize          (xmlSecTransformPtr transform);
static void             xmlSecBase64Finalize            (xmlSecTransformPtr transform);
static int              xmlSecBase64Execute             (xmlSecTransformPtr transform,
                                                         int last,
                                                         xmlSecTransformCtxPtr transformCtx);

static xmlSecTransformKlass xmlSecBase64Klass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    xmlSecBase64Size,                           /* xmlSecSize objSize */

    xmlSecNameBase64,                           /* const xmlChar* name; */
    xmlSecHrefBase64,                           /* const xmlChar* href; */
    xmlSecTransformUsageDSigTransform,          /* xmlSecTransformUsage usage; */

    xmlSecBase64Initialize,                     /* xmlSecTransformInitializeMethod initialize; */
    xmlSecBase64Finalize,                       /* xmlSecTransformFinalizeMethod finalize; */
    NULL,                                       /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    NULL,                                       /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    NULL,                                       /* xmlSecTransformSetKeyMethod setKey; */
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    xmlSecTransformDefaultPushBin,              /* xmlSecTransformPushBinMethod pushBin; */
    xmlSecTransformDefaultPopBin,               /* xmlSecTransformPopBinMethod popBin; */
    NULL,                                       /* xmlSecTransformPushXmlMethod pushXml; */
    NULL,                                       /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecBase64Execute,                        /* xmlSecTransformExecuteMethod execute; */
    NULL,                                       /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief Gets the Base64 transform klass.
 * @details The Base64 transform klass (http://www.w3.org/TR/xmldsig-core/#sec-Base-64).
 * The normative specification for base64 decoding transforms is RFC 2045
 * (http://www.ietf.org/rfc/rfc2045.txt). The base64 Transform element has
 * no content. The input is decoded by the algorithm. This transform is
 * useful if an application needs to sign the raw data associated with
 * the encoded content of an element.
 * @return base64 transform id.
 */
xmlSecTransformId
xmlSecTransformBase64GetKlass(void) {
    return(&xmlSecBase64Klass);
}

/**
 * @brief Sets the max line size to @p lineSize.
 * @details The value only affects the encode path: the line breaks are
 * inserted while encoding, and the decode path ignores it. Note that the
 * base64 transform defaults to the decode operation, so callers that want
 * line breaks must also set the operation to encode.
 * @param transform the pointer to the BASE64 transform.
 * @param lineSize the new max line size; use 0 for no line breaks or a value greater than 1.
 */
void
xmlSecTransformBase64SetLineSize(xmlSecTransformPtr transform, xmlSecSize lineSize) {
    xmlSecBase64CtxPtr ctx;
    int lineSizeInt;

    xmlSecAssert(xmlSecTransformCheckId(transform, xmlSecTransformBase64Id));

    XMLSEC_SAFE_CAST_SIZE_TO_INT(lineSize, lineSizeInt, return, xmlSecTransformGetName(transform));
    xmlSecAssert(xmlSecBase64IsValidColumns(lineSizeInt));

    ctx = xmlSecBase64GetCtx(transform);
    xmlSecAssert(ctx != NULL);
    ctx->columns = lineSize;
}

static int
xmlSecBase64Initialize(xmlSecTransformPtr transform) {
    xmlSecBase64CtxPtr ctx;
    int ret;
    int columns;

    xmlSecAssert2(xmlSecTransformCheckId(transform, xmlSecTransformBase64Id), -1);

    ctx = xmlSecBase64GetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    columns = xmlSecBase64GetDefaultLineSize();
    transform->operation = xmlSecTransformOperationDecode;
    ret = xmlSecBase64CtxInitialize(ctx, 0, columns);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBase64CtxInitialize", xmlSecTransformGetName(transform));
        return(-1);
    }

    return(0);
}

static void
xmlSecBase64Finalize(xmlSecTransformPtr transform) {
    xmlSecBase64CtxPtr ctx;

    xmlSecAssert(xmlSecTransformCheckId(transform, xmlSecTransformBase64Id));

    ctx = xmlSecBase64GetCtx(transform);
    xmlSecAssert(ctx != NULL);

    xmlSecBase64CtxFinalize(ctx);
}

static int
xmlSecBase64Execute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr transformCtx) {
    xmlSecBase64CtxPtr ctx;
    xmlSecBufferPtr in, out;
    xmlSecSize inSize, outSize, outMaxLen, outLen;
    int ret;

    xmlSecAssert2(xmlSecTransformCheckId(transform, xmlSecTransformBase64Id), -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationEncode) || (transform->operation == xmlSecTransformOperationDecode), -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ctx = xmlSecBase64GetCtx(transform);
    xmlSecAssert2(ctx != NULL, -1);

    in = &(transform->inBuf);
    out = &(transform->outBuf);

    if(transform->status == xmlSecTransformStatusNone) {
        ctx->encode = (transform->operation == xmlSecTransformOperationEncode) ? 1 : 0;
        transform->status = xmlSecTransformStatusWorking;
    }

    switch(transform->status) {
        case xmlSecTransformStatusWorking:
            inSize = xmlSecBufferGetSize(in);
            outSize = xmlSecBufferGetSize(out);
            if(inSize > 0) {
                if(ctx->encode != 0) {
                    outMaxLen = xmlSecBase64GetEncodeSize(ctx->columns, inSize);
                } else {
                    outMaxLen = xmlSecBase64GetDecodeSize(inSize);
                }
                if(outMaxLen == 0) {
                    xmlSecInternalError2((ctx->encode != 0) ? "xmlSecBase64GetEncodeSize" : "xmlSecBase64GetDecodeSize",
                        xmlSecTransformGetName(transform),
                        "inSize=" XMLSEC_SIZE_FMT, inSize);
                    return(-1);
                }
                if(outSize > XMLSEC_SIZE_MAX - outMaxLen) {
                    xmlSecInternalError3("xmlSecBase64Execute", xmlSecTransformGetName(transform),
                        "outSize=" XMLSEC_SIZE_FMT "; outMaxLen=" XMLSEC_SIZE_FMT, outSize, outMaxLen);
                    return(-1);
                }
                ret = xmlSecBufferSetMaxSize(out, outSize + outMaxLen);
                if(ret < 0) {
                    xmlSecInternalError2("xmlSecBufferSetMaxSize", xmlSecTransformGetName(transform),
                        "size=" XMLSEC_SIZE_FMT, (outSize + outMaxLen));
                    return(-1);
                }

                /* encode/decode the next chunk */
                ret = xmlSecBase64CtxUpdate_ex(ctx, xmlSecBufferGetData(in), inSize,
                    xmlSecBufferGetData(out) + outSize, outMaxLen, &outLen);
                if(ret < 0) {
                    xmlSecInternalError("xmlSecBase64CtxUpdate_ex", xmlSecTransformGetName(transform));
                    return(-1);
                }

                /* set correct size */
                ret = xmlSecBufferSetSize(out, outSize + outLen);
                if(ret < 0) {
                    xmlSecInternalError2("xmlSecBufferSetSize", xmlSecTransformGetName(transform),
                        "size=" XMLSEC_SIZE_FMT, (outSize + outLen));
                    return(-1);
                }

                /* remove chunk from input */
                ret = xmlSecBufferRemoveHead(in, inSize);
                if(ret < 0) {
                    xmlSecInternalError2("xmlSecBufferRemoveHead", xmlSecTransformGetName(transform),
                        "size=" XMLSEC_SIZE_FMT, inSize);
                    return(-1);
                }
            }

            if(last) {
                outSize = xmlSecBufferGetSize(out);
                outMaxLen = 16; /* last block */

                if(outSize > XMLSEC_SIZE_MAX - outMaxLen) {
                    xmlSecInternalError3("xmlSecBase64Execute", xmlSecTransformGetName(transform),
                        "outSize=" XMLSEC_SIZE_FMT "; outMaxLen=" XMLSEC_SIZE_FMT, outSize, outMaxLen);
                    return(-1);
                }
                ret = xmlSecBufferSetMaxSize(out, outSize + outMaxLen);
                if(ret < 0) {
                    xmlSecInternalError2("xmlSecBufferSetMaxSize", xmlSecTransformGetName(transform),
                        "size=" XMLSEC_SIZE_FMT, (outSize + outMaxLen));
                    return(-1);
                }

                /* add the pending input bytes from the context state */
                ret = xmlSecBase64CtxFinal_ex(ctx, xmlSecBufferGetData(out) + outSize,
                    outMaxLen, &outLen);
                if(ret < 0) {
                    xmlSecInternalError("xmlSecBase64CtxFinal_ex", xmlSecTransformGetName(transform));
                    return(-1);
                }

                /* set correct size */
                ret = xmlSecBufferSetSize(out, outSize + outLen);
                if(ret < 0) {
                    xmlSecInternalError2("xmlSecBufferSetSize", xmlSecTransformGetName(transform),
                        "size=" XMLSEC_SIZE_FMT, (outSize + outLen));
                    return(-1);
                }
                transform->status = xmlSecTransformStatusFinished;
            }
            break;
        case xmlSecTransformStatusFinished:
            /* the only way we can get here is if there is no input */
            xmlSecAssert2(xmlSecBufferGetSize(in) == 0, -1);
            break;
        default:
            xmlSecInvalidTransformStatusError(transform);
            return(-1);
    }
    return(0);
}
