/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_buffer
 * @brief Binary memory buffer functions.
 */

/* Required for xmlSecMemCleanse when compiled with -std=c99 or -std=c23 (also see configure.ac) */
#if defined(__GNUC__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif /* defined(__GNUC__) && !defined(_GNU_SOURCE) */

#include "globals.h"


#include <stdlib.h>
#include <string.h>

#include <libxml/tree.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/base64.h>
#include <xmlsec/buffer.h>
#include <xmlsec/errors.h>
#include <xmlsec/exports.h>

#include "cast_helpers.h"

/* SecureZeroMemory() is declared in <windows.h>, this must be included
 * after xmlsec/exports.h file that defines XMLSEC_WINDOWS. */
#if defined(XMLSEC_WINDOWS)
#include <windows.h>
#endif /* defined(XMLSEC_WINDOWS) */



/**
 * @brief Wipe the buffer data with xmlSecMemCleanse() when the buffer is emptied, shrunk, or finalized.
 * @details If this flag is set then the buffer data is wiped using
 * xmlSecMemCleanse() (which cannot be optimized away by the compiler)
 * instead of memset(0) when the buffer is emptied, shrunk, or finalized;
 * when the buffer is grown, the newly allocated area is always zeroed
 * with memset(0), regardless of this flag.
 */
#define XMLSEC_BUFFER_FLAG_SECURE                0x0001


/******************************************************************************
 *
 * xmlSecBuffer
 *
 *****************************************************************************/
static xmlSecAllocMode gAllocMode = xmlSecAllocModeExact;
static xmlSecSize gInitialSize = 1024;

static void
xmlSecBufferWipe(xmlSecBufferPtr buf, xmlSecByte* data, xmlSecSize size) {
    xmlSecAssert(buf != NULL);

    if((data == NULL) || (size == 0)) {
        return;
    }

    if((buf->flags & XMLSEC_BUFFER_FLAG_SECURE) != 0) {
        xmlSecMemCleanse(data, size);
    } else {
        memset(data, 0, size);
    }
}

/**
 * @brief Sets the default buffer allocation mode.
 * @details Sets the new global default allocation mode and minimal initial size.
 * Note: @p defAllocMode is not validated here (consistent with
 * #xmlSecPtrListSetDefaultAllocMode); an invalid value is rejected with an
 * error when a buffer actually grows (the allocation mode is validated at
 * use time by xmlSecBufferSetMaxSize()). If @p defInitialSize is zero then
 * the assertion fails, an error is reported through the error callback and
 * both globals are left unchanged.
 * @param defAllocMode the new default buffer allocation mode.
 * @param defInitialSize the new default buffer minimal initial size.
 */
void
xmlSecBufferSetDefaultAllocMode(xmlSecAllocMode defAllocMode, xmlSecSize defInitialSize) {
    xmlSecAssert(defInitialSize > 0);

    gAllocMode = defAllocMode;
    gInitialSize = defInitialSize;
}

/**
 * @brief Allocates and initializes a new memory buffer.
 * @details Allocates and initializes new memory buffer with given size.
 * Caller is responsible for calling #xmlSecBufferDestroy function
 * to free the buffer.
 * @param size the initial size.
 * @return pointer to newly allocated buffer or NULL if an error occurs.
 */
xmlSecBufferPtr
xmlSecBufferCreate(xmlSecSize size) {
    xmlSecBufferPtr buf;
    int ret;

    buf = (xmlSecBufferPtr)xmlMalloc(sizeof(xmlSecBuffer));
    if(buf == NULL) {
        xmlSecMallocError(sizeof(xmlSecBuffer), NULL);
        return(NULL);
    }

    ret = xmlSecBufferInitialize(buf, size);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferInitialize", NULL, "size=" XMLSEC_SIZE_FMT, size);
        xmlSecBufferDestroy(buf);
        return(NULL);
    }
    return(buf);
}

/**
 * @brief Destroys a buffer object.
 * @details Destroys buffer object created with #xmlSecBufferCreate function.
 * @param buf the pointer to buffer object.
 */
void
xmlSecBufferDestroy(xmlSecBufferPtr buf) {
    xmlSecAssert(buf != NULL);

    xmlSecBufferFinalize(buf);
    xmlFree(buf);
}

/**
 * @brief Initializes a buffer object.
 * @details Initializes buffer object @p buf. Caller is responsible for calling
 * #xmlSecBufferFinalize function to free allocated resources.
 * @param buf the pointer to buffer object.
 * @param size the initial buffer size.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBufferInitialize(xmlSecBufferPtr buf, xmlSecSize size) {
    xmlSecAssert2(buf != NULL, -1);

    buf->data = NULL;
    buf->size = buf->maxSize = 0;
    buf->allocMode = gAllocMode;
    buf->flags = 0;

    return(xmlSecBufferSetMaxSize(buf, size));
}

/**
 * @brief Frees resources for an initialized buffer.
 * @details Frees allocated resources for a buffer initialized with #xmlSecBufferInitialize
 * function.
 * @param buf the pointer to buffer object.
 */
void
xmlSecBufferFinalize(xmlSecBufferPtr buf) {
    xmlSecAssert(buf != NULL);

    xmlSecBufferEmpty(buf);

    if(buf->data != NULL) {
        xmlFree(buf->data);
    }
    buf->data = NULL;
    buf->size = buf->maxSize = 0;
    buf->flags = 0;
}

/**
 * @brief Marks the buffer as secure to ensure memory is cleansed on release.
 * @details Sets the XMLSEC_BUFFER_FLAG_SECURE flag for the buffer.
 * @param buf the pointer to buffer object.
 */
void
xmlSecBufferMakeSecure(xmlSecBufferPtr buf) {
    xmlSecAssert(buf != NULL);

    buf->flags |= XMLSEC_BUFFER_FLAG_SECURE;
}


/**
 * @brief Checks if the buffer is marked as secure.
 * @details Checks if the XMLSEC_BUFFER_FLAG_SECURE flag is set for the buffer.
 * @param buf the pointer to buffer object.
 * @return 1 if the buffer is secure or 0 otherwise.
 */
int
xmlSecBufferIsSecure(xmlSecBufferPtr buf) {
    xmlSecAssert2(buf != NULL, 0);

    return((buf->flags & XMLSEC_BUFFER_FLAG_SECURE) ? 1 : 0);
}

/**
 * @brief Empties the buffer.
 * @param buf the pointer to buffer object.
 */
void
xmlSecBufferEmpty(xmlSecBufferPtr buf) {
    xmlSecAssert(buf != NULL);

    if(buf->data != NULL) {
        xmlSecAssert(buf->maxSize > 0);
        xmlSecBufferWipe(buf, buf->data, buf->maxSize);
    }
    buf->size = 0;
}

/**
 * @brief Checks if the buffer is empty.
 * @details Checks if the @p buf is empty (@p buf is null or @p buf's data is null or @p buf's size is zero).
 * @param buf the pointer to buffer object.
 * @return 1 if buffer is empty or 0 otherwise.
 */
int
xmlSecBufferIsEmpty(xmlSecBufferPtr buf) {
    return (((buf == NULL) || (buf->data == NULL) || (buf->size == 0)) ? 1 : 0);
}

/**
 * @brief Gets pointer to buffer's data.
 * @param buf the pointer to buffer object.
 * @return pointer to buffer's data.
 */
xmlSecByte*
xmlSecBufferGetData(xmlSecBufferPtr buf) {
    xmlSecAssert2(buf != NULL, NULL);

    return(buf->data);
}

/**
 * @brief Sets the value of the buffer to @p data.
 * @details Replaces the buffer content with a copy of @p data. Note: @p data
 * must not point into @p buf's own data: the buffer is wiped (and may be
 * reallocated) before the copy, so aliased input silently produces corrupt
 * data or reads a dangling pointer.
 * @param buf the pointer to buffer object.
 * @param data the data (can be NULL).
 * @param size the data size.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBufferSetData(xmlSecBufferPtr buf, const xmlSecByte* data, xmlSecSize size) {
    int ret;

    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2((data != NULL) || (size == 0), -1);

    xmlSecBufferEmpty(buf);

    if((data != NULL) && (size > 0)) {
        ret = xmlSecBufferSetMaxSize(buf, size);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBufferSetMaxSize", NULL, "size=" XMLSEC_SIZE_FMT, size);
            return(-1);
        }
        memcpy(buf->data, data, size);
    }

    buf->size = (data != NULL) ? size : 0;
    return(0);
}

/**
 * @brief Gets the current buffer data size.
 * @param buf the pointer to buffer object.
 * @return the current data size.
 */
xmlSecSize
xmlSecBufferGetSize(xmlSecBufferPtr buf) {
    xmlSecAssert2(buf != NULL, 0);

    return(buf->size);
}

/**
 * @brief Sets new buffer data size.
 * @details Sets new buffer data size. If necessary, buffer grows to
 * have at least @p size bytes.
 * @param buf the pointer to buffer object.
 * @param size the new data size.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBufferSetSize(xmlSecBufferPtr buf, xmlSecSize size) {
    int ret;

    xmlSecAssert2(buf != NULL, -1);

    ret = xmlSecBufferSetMaxSize(buf, size);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetMaxSize", NULL, "size=" XMLSEC_SIZE_FMT, size);
        return(-1);
    }

    if(size < buf->size) {
        xmlSecAssert2(buf->data != NULL, -1);
        xmlSecBufferWipe(buf, buf->data + size, buf->size - size);
    }

    buf->size = size;
    return(0);
}

/**
 * @brief Gets the maximum (allocated) buffer size.
 * @param buf the pointer to buffer object.
 * @return the maximum (allocated) buffer size.
 */
xmlSecSize
xmlSecBufferGetMaxSize(xmlSecBufferPtr buf) {
    xmlSecAssert2(buf != NULL, 0);

    return(buf->maxSize);
}

/**
 * @brief Sets new buffer maximum size.
 * @details Sets new buffer maximum size. If necessary, buffer grows to
 * have at least @p size bytes.
 * @param buf the pointer to buffer object.
 * @param size the new maximum size.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBufferSetMaxSize(xmlSecBufferPtr buf, xmlSecSize size) {
    xmlSecByte* newData;
    xmlSecSize newSize = 0;

    xmlSecAssert2(buf != NULL, -1);
    if(size <= buf->maxSize) {
        return(0);
    }

    /* determine the new buffer size based on the allocation mode */
    switch(buf->allocMode) {
    case xmlSecAllocModeExact:
        if(size > XMLSEC_SIZE_MAX - 8) {
            xmlSecInvalidSizeMoreThanError("size", size, (XMLSEC_SIZE_MAX - 8), NULL);
            return(-1);
        }
        newSize = size + 8;
        break;
    case xmlSecAllocModeDouble:
        if(size > ((XMLSEC_SIZE_MAX - 32) / 2)) {
            xmlSecInvalidSizeMoreThanError("size", size, ((XMLSEC_SIZE_MAX - 32) / 2), NULL);
            return(-1);
        }
        newSize = 2 * size + 32;
        break;
    default:
        xmlSecUnsupportedEnumValueError("alloc mode", buf->allocMode, NULL);
        return(-1);
    }
    if(newSize < gInitialSize) {
        newSize = gInitialSize;
    }

    /* allocate or reallocate the buffer to the new size */
    if(buf->data == NULL) {
        newData = (xmlSecByte*)xmlMalloc(newSize);
    } else if((buf->flags & XMLSEC_BUFFER_FLAG_SECURE) == 0) {
        newData = (xmlSecByte*)xmlRealloc(buf->data, newSize);
    } else {
        /* perform alloc+memcpy+cleanse+free */
        newData = (xmlSecByte*)xmlMalloc(newSize);
        if(newData != NULL) {
            if(buf->size > 0) {
                memcpy(newData, buf->data, buf->size);
            }
            if(buf->maxSize > 0) {
                xmlSecMemCleanse(buf->data, buf->maxSize);
            }
            xmlFree(buf->data);
        }
    }
    if(newData == NULL) {
        xmlSecMallocError(newSize, NULL);
        return(-1);
    }
    buf->data = newData;
    buf->maxSize = newSize;

    /* zero out the newly allocated area */
    if(buf->size < buf->maxSize) {
        memset(buf->data + buf->size, 0, buf->maxSize - buf->size);
    }

    /* success */
    return(0);
}

#define SWAP(type, a, b) do { type tmp = (a); (a) = (b); (b) = tmp; } while (0)

/**
 * @brief Swaps the content of the two buffers.
 * @param buf1 the pointer to the first buffer object.
 * @param buf2 the pointer to the second buffer object.
 */
void
xmlSecBufferSwap(xmlSecBufferPtr buf1, xmlSecBufferPtr buf2) {
    xmlSecAssert(buf1 != NULL);
    xmlSecAssert(buf2 != NULL);

    SWAP(xmlSecByte*,       buf1->data, buf2->data);
    SWAP(xmlSecSize,        buf1->size, buf2->size);
    SWAP(xmlSecSize,        buf1->maxSize, buf2->maxSize);
    SWAP(xmlSecAllocMode,   buf1->allocMode, buf2->allocMode);
    SWAP(int,               buf1->flags, buf2->flags);
}

/**
 * @brief Appends data to the end of the buffer.
 * @details Appends the @p data after the current data stored in the buffer.
 * Note: @p data must not point into @p buf's own data: the buffer may be
 * reallocated before the copy, leaving @p data dangling.
 * @param buf the pointer to buffer object.
 * @param data the data.
 * @param size the data size.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBufferAppend(xmlSecBufferPtr buf, const xmlSecByte* data, xmlSecSize size) {
    int ret;

    xmlSecAssert2(buf != NULL, -1);

    if(size > 0) {
        xmlSecAssert2(data != NULL, -1);
        if(buf->size > XMLSEC_SIZE_MAX - size) {
            xmlSecInvalidSizeMoreThanError("size", size, (XMLSEC_SIZE_MAX - buf->size), NULL);
            return(-1);
        }

        ret = xmlSecBufferSetMaxSize(buf, buf->size + size);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBufferSetMaxSize", NULL,
                "size=" XMLSEC_SIZE_FMT, (buf->size + size));
            return(-1);
        }

        memcpy(buf->data + buf->size, data, size);
        buf->size += size;
    }

    return(0);
}

/**
 * @brief Prepends data to the beginning of the buffer.
 * @details Prepends the @p data before the current data stored in the buffer.
 * Note: @p data must not point into @p buf's own data: the buffer may be
 * reallocated before the copy, leaving @p data dangling.
 * @param buf the pointer to buffer object.
 * @param data the data.
 * @param size the data size.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBufferPrepend(xmlSecBufferPtr buf, const xmlSecByte* data, xmlSecSize size) {
    int ret;

    xmlSecAssert2(buf != NULL, -1);

    if(size > 0) {
        xmlSecAssert2(data != NULL, -1);
        if(buf->size > XMLSEC_SIZE_MAX - size) {
            xmlSecInvalidSizeMoreThanError("size", size, (XMLSEC_SIZE_MAX - buf->size), NULL);
            return(-1);
        }

        ret = xmlSecBufferSetMaxSize(buf, buf->size + size);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBufferSetMaxSize", NULL,
                "size=" XMLSEC_SIZE_FMT, (buf->size + size));
            return(-1);
        }

        memmove(buf->data + size, buf->data, buf->size);
        memcpy(buf->data, data, size);
        buf->size += size;
    }

    return(0);
}

/**
 * @brief Removes bytes from the beginning of the buffer.
 * @details Removes @p size bytes from the beginning of the current buffer.
 * If @p size is not less than the current data size then the buffer is
 * emptied and success is still returned; callers that must distinguish an
 * oversized removal from a regular one should compare @p size with
 * #xmlSecBufferGetSize() before calling this function.
 * @param buf the pointer to buffer object.
 * @param size the number of bytes to be removed.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBufferRemoveHead(xmlSecBufferPtr buf, xmlSecSize size) {
    xmlSecAssert2(buf != NULL, -1);

    /* do we have anything to do? */
    if(size == 0) {
        return(0);
    }

    if(size < buf->size) {
        xmlSecAssert2(buf->data != NULL, -1);

        buf->size -= size;
        memmove(buf->data, buf->data + size, buf->size);

        xmlSecBufferWipe(buf, buf->data + buf->size, size);
    } else if(buf->data != NULL) {
        xmlSecBufferWipe(buf, buf->data, buf->size);
        buf->size = 0;
    } else {
        /* if buf->data is NULL, the buffer should already be empty */
        xmlSecAssert2(buf->size == 0, -1);
    }

    /* done */
    return(0);
}

/**
 * @brief Removes bytes from the end of the buffer.
 * @details Removes @p size bytes from the end of the current buffer.
 * If @p size is not less than the current data size then the buffer is
 * emptied and success is still returned; callers that must distinguish an
 * oversized removal from a regular one should compare @p size with
 * #xmlSecBufferGetSize() before calling this function.
 * @param buf the pointer to buffer object.
 * @param size the number of bytes to be removed.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBufferRemoveTail(xmlSecBufferPtr buf, xmlSecSize size) {
    xmlSecAssert2(buf != NULL, -1);

    /* do we have anything to do? */
    if(size == 0) {
        return(0);
    }

    if(size < buf->size) {
        xmlSecAssert2(buf->data != NULL, -1);

        buf->size -= size;
        xmlSecBufferWipe(buf, buf->data + buf->size, size);
    } else if(buf->data != NULL) {
        xmlSecBufferWipe(buf, buf->data, buf->size);
        buf->size = 0;
    } else {
        /* if buf->data is NULL, the buffer should already be empty */
        xmlSecAssert2(buf->size == 0, -1);
    }

    /* done */
    return(0);
}

/**
 * @brief Reverses order of bytes in the buffer @p buf.
 * @param buf the pointer to buffer object.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBufferReverse(xmlSecBufferPtr buf) {
    xmlSecByte* pp;
    xmlSecByte* qq;
    xmlSecSize  size;
    xmlSecByte ch;

    xmlSecAssert2(buf != NULL, -1);

    /* trivial case */
    size = xmlSecBufferGetSize(buf);
    if (size <= 1) {
        return(0);
    }

    pp = xmlSecBufferGetData(buf);
    xmlSecAssert2(pp != NULL, -1);

    for (qq = pp + size - 1; pp < qq; ++pp, --qq) {
        ch = *(pp);
        *(pp) = *(qq);
        *(qq) = ch;
    }

    return(0);
}


/**
 * @brief Reads the content of a file into the buffer.
 * @details Appends the content of the file @p filename to the data the buffer
 * already holds (the buffer is not emptied first, unlike
 * #xmlSecBufferHexRead or #xmlSecBufferBase64NodeContentRead).
 * The buffer's allocation mode is permanently switched to
 * #xmlSecAllocModeDouble (fast growth for the appended data) and is not
 * restored afterwards.
 *
 * @param buf the pointer to buffer object.
 * @param filename the filename.
 *
 * @return 0 on success or a negative value if an error occurs. Note: on a
 * mid-stream read or append error the buffer may be left partially filled
 * with the data read before the failure; the caller can only distinguish
 * this from valid data by the return code. There is also no cap on the
 * number of bytes read: the file length is trusted to the caller, so only
 * operator-specified (trusted) files should be read this way.
 */
int
xmlSecBufferReadFile(xmlSecBufferPtr buf, const char* filename) {
    xmlSecByte buffer[1024];
    FILE* f = NULL;
    size_t len;
    int ret;
    int res = -1;

    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(filename != NULL, -1);

    /* we plan to append to the buffer so make sure it's fast */
    buf->allocMode = xmlSecAllocModeDouble;

#ifndef _MSC_VER
    f = fopen(filename, "rb");
#else
    if(fopen_s(&f, filename, "rb") != 0) {
        f = NULL;
    }
#endif /* _MSC_VER */
    if(f == NULL) {
        xmlSecIOError("fopen", filename, NULL);
        goto done;
    }

    while(!feof(f)) {
        len = fread(buffer, 1, sizeof(buffer), f);
        if(ferror(f)) {
            xmlSecIOError("fread", filename, NULL);
            goto done;
        }

        ret = xmlSecBufferAppend(buf, buffer, len);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBufferAppend", NULL, "size=" XMLSEC_SIZE_T_FMT, len);
            goto done;
        }
    }
    if(ferror(f)) {
        xmlSecIOError("fread", filename, NULL);
        goto done;
    }

    /* success */
    res = 0;

done:
    /* wipe the stack scratch buffer: it may hold sensitive data (e.g. key
     * material loaded through xmlSecKeyReadBinaryFile()) and, unlike the heap
     * copy in buf, it is not cleansed by xmlSecBufferFinalize() */
    xmlSecMemCleanse(buffer, sizeof(buffer));

    if(f != NULL) {
        ret = fclose(f);
        if(ret != 0) {
            xmlSecIOError("fclose", filename, NULL);
            /* ignore the error */
        }
    }
    return(res);
}

/**
 * @brief Reads and base64-decodes a node's content into the buffer.
 * @details Reads the content of the @p node, base64 decodes it and stores the
 * result in the buffer.
 * @param buf the pointer to buffer object.
 * @param node the pointer to node.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBufferBase64NodeContentRead(xmlSecBufferPtr buf, xmlNodePtr node) {
    xmlChar* content = NULL;
    xmlSecSize contentLen;
    xmlSecSize outWritten;
    int ret;
    int res = -1;

    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    content = xmlSecGetNodeContentAndTrim(node);
    if(content == NULL) {
        xmlSecInternalError("xmlSecGetNodeContentAndTrim", NULL);
        goto done;
    }
    contentLen = xmlSecStrlen(content);
    if(contentLen == 0) {
        /* empty string is valid base64 for zero-length data */
        ret = xmlSecBufferSetSize(buf, 0);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferSetSize", NULL);
            /* wipe buffer */
            xmlSecBufferEmpty(buf);
            goto done;
        }
        res = 0;
        goto done;
    }

    /* base64 decode size is less than input size: the decoded payload size is derived
     * from attacker-controlled text and the buffer layer has no maximum-size cap. */
    ret = xmlSecBufferSetMaxSize(buf, contentLen);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferSetMaxSize", NULL);
        /* wipe buffer */
        xmlSecBufferEmpty(buf);
        goto done;
    }

    ret = xmlSecBase64Decode_ex(content, xmlSecBufferGetData(buf),
        xmlSecBufferGetMaxSize(buf), &outWritten);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBase64Decode_ex", NULL);
        /* wipe the partially-decoded content; the buffer capacity remains unchanged */
        xmlSecBufferEmpty(buf);
        goto done;
    }

    ret = xmlSecBufferSetSize(buf, outWritten);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetSize", NULL, "size=" XMLSEC_SIZE_FMT, outWritten);
        /* wipe the decoded content; the buffer capacity remains unchanged */
        xmlSecBufferEmpty(buf);
        goto done;
    }

    /* success */
    res = 0;

done:
    if(content != NULL) {
        xmlFree(content);
    }
    return(res);
}

/**
 * @brief Reads and base64-decodes a node's content into the buffer with a maximum size.
 * @details Reads the content of the @p node, base64 decodes it and stores the
 * result in the buffer. The read fails and the buffer is left empty if the
 * decoded data would be longer than @p maxSize bytes. An empty node content
 * decodes to zero-length data and is accepted for any @p maxSize greater than 0.
 * @param buf the pointer to buffer object.
 * @param node the pointer to node.
 * @param maxSize the maximum number of decoded bytes to accept (must be greater than 0).
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBufferBase64NodeContentReadWithMaxSize(
    xmlSecBufferPtr buf,
    xmlNodePtr node,
    xmlSecSize maxSize
) {
    xmlChar* content = NULL;
    xmlSecSize contentLen;
    xmlSecSize outWritten;
    int ret;
    int res = -1;

    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(maxSize > 0, -1);

    content = xmlSecGetNodeContentAndTrim(node);
    if(content == NULL) {
        xmlSecInternalError("xmlSecGetNodeContentAndTrim", NULL);
        goto done;
    }
    contentLen = xmlSecStrlen(content);
    if(contentLen == 0) {
        /* empty string is valid base64 for zero-length data */
        ret = xmlSecBufferSetSize(buf, 0);
        if(ret < 0) {
            xmlSecInternalError("xmlSecBufferSetSize", NULL);
            /* wipe buffer */
            xmlSecBufferEmpty(buf);
            goto done;
        }
        res = 0;
        goto done;
    }

    ret = xmlSecBufferSetMaxSize(buf, maxSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferSetMaxSize", NULL);
        /* wipe buffer */
        xmlSecBufferEmpty(buf);
        goto done;
    }

    ret = xmlSecBase64Decode_ex(content, xmlSecBufferGetData(buf), maxSize, &outWritten);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBase64Decode_ex", NULL);
        /* wipe the partially-decoded content; the buffer capacity remains unchanged */
        xmlSecBufferEmpty(buf);
        goto done;
    }

    ret = xmlSecBufferSetSize(buf, outWritten);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetSize", NULL, "size=" XMLSEC_SIZE_FMT, outWritten);
        /* wipe the decoded content; the buffer capacity remains unchanged */
        xmlSecBufferEmpty(buf);
        goto done;
    }

    /* success */
    res = 0;

done:
    if(content != NULL) {
        xmlFree(content);
    }
    return(res);
}

/**
 * @brief Appends the base64-encoded buffer data to the node content.
 * @details Appends the base64 encoded buffer data to the content of the @p node
 * (the encoded data is added after any content the node already has).
 * @param buf the pointer to buffer object.
 * @param node the pointer to a node.
 * @param columns the max line size for base64 encoded data.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBufferBase64NodeContentWrite(xmlSecBufferPtr buf, xmlNodePtr node, int columns) {
    const xmlSecByte* data;
    xmlSecSize size;
    xmlChar* content;

    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(node != NULL, -1);

    data = xmlSecBufferGetData(buf);
    size = xmlSecBufferGetSize(buf);
    if((size > 0) && (data == NULL)) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_DATA, NULL,
            "buffer size is non-zero but data is NULL");
        return(-1);
    }

    content = xmlSecBase64Encode(data, size, columns);
    if(content == NULL) {
        xmlSecInternalError("xmlSecBase64Encode", NULL);
        return(-1);
    }

#if LIBXML_VERSION >= 21300
    if(xmlNodeAddContent(node, content) < 0) {
        xmlSecXmlError("xmlNodeAddContent", xmlSecNodeGetName(node));
        xmlFree(content);
        return(-1);
    }
#else /* LIBXML_VERSION >= 21300 */
    /* libxml2 < 2.13.0: xmlNodeAddContent() returns void and cannot report errors */
    xmlNodeAddContent(node, content);
#endif /* LIBXML_VERSION >= 21300 */
    xmlFree(content);

    return(0);
}


/**
 * @brief Reads hex-encoded string into the buffer.
 * @details Reads content of hex encoded @p hexStr into @p buf.
 * @param buf the pointer to buffer object.
 * @param hexStr the hex string.
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecBufferHexRead(xmlSecBufferPtr buf, const xmlChar* hexStr) {
    xmlSecSize hexStrSize, bufSize;
    xmlSecByte * data;
    xmlChar ch1, ch2;
    int ret;

    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(hexStr != NULL, -1);

    /* trivial case */
    hexStrSize = xmlSecStrlen(hexStr);
    if(hexStrSize == 0) {
        xmlSecBufferEmpty(buf);
        return(0);
    }

    /* we expect each byte to be represented by 2 chars */
    if((hexStrSize % 2) != 0) {
        xmlSecInvalidSizeDataError("hexStrSize", hexStrSize, "even", NULL);
        return(-1);
    }
    bufSize = hexStrSize / 2;

    ret = xmlSecBufferSetSize(buf, bufSize);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetSize", NULL,
            "bufSize=" XMLSEC_SIZE_FMT, bufSize);
        return(-1);
    }

    data = xmlSecBufferGetData(buf);
    xmlSecAssert2(data != NULL, -1);

    for( ; (*hexStr) != '\0'; ++data) {
        ch1 = *(hexStr++);
        ch2 = *(hexStr++);
        if(!xmlSecIsHex(ch1) || !xmlSecIsHex(ch2)) {
            xmlSecInvalidDataError("Unexpected character (not hex)", NULL);
            /* wipe the partially-decoded content; the buffer capacity remains unchanged */
            xmlSecBufferEmpty(buf);
            return(-1);
        }
        (*data) = xmlSecFromHex2(ch1, ch2);
    }

    /* success */
    return(0);
}

/**
 * @brief Writes the content of the buffer as hex string to the output.
 * @details Writes the content of the @p buf as hex string to the @p output (no more than 32 bytes per line).
 * @param buf the pointer to buffer object.
 * @param output the pointer to output FILE.
 */
void
xmlSecBufferDebugHexDump(xmlSecBufferPtr buf, FILE* output) {
    const xmlSecByte * data;
    xmlSecSize ii, size;

    xmlSecAssert(buf != NULL);
    xmlSecAssert(output != NULL);

    data = xmlSecBufferGetData(buf);
    size = xmlSecBufferGetSize(buf);

    for(ii = 0; ii < size; ++ii) {
        xmlSecAssert(data != NULL);
        fprintf(output, "%02x", data[ii]);
        if((ii + 1) % 32 == 0) {
            fprintf(output, "\n");
        }
    }
}

/******************************************************************************
 *
 * IO buffer
 *
 *****************************************************************************/
static int      xmlSecBufferIOWrite                             (xmlSecBufferPtr buf,
                                                                 const xmlSecByte *data,
                                                                 int len);
static int      xmlSecBufferIOClose                             (xmlSecBufferPtr buf);
static int      xmlSecBufferIOWriteCallback                     (void* context,
                                                                 const char* buffer,
                                                                 int len);
static int      xmlSecBufferIOCloseCallback                     (void* context);

/**
 * @brief Creates a LibXML output buffer to store data in @p buf.
 * @details Creates new LibXML output buffer to store data in the @p buf. Caller is
 * responsible for destroying @p buf when processing is done.
 * The buffer's allocation mode is permanently switched to
 * #xmlSecAllocModeDouble (fast growth for the appended data) and is not
 * restored afterwards.
 *
 * @param buf the pointer to buffer.
 * @return pointer to newly allocated output buffer or NULL if an error
 * occurs. The caller is also responsible for closing the returned output
 * buffer with xmlOutputBufferClose(): the pending data is flushed into
 * @p buf there and the output buffer object itself is freed; without this
 * call the output buffer is leaked and the last chunk of data never reaches
 * @p buf.
 */
xmlOutputBufferPtr
xmlSecBufferCreateOutputBuffer(xmlSecBufferPtr buf) {
    xmlSecAssert2(buf != NULL, NULL);

    /* we plan to append to the buffer so make sure it's fast */
    buf->allocMode = xmlSecAllocModeDouble;

    /* the callbacks have exactly the xmlOutputWriteCallback /
     * xmlOutputCloseCallback signatures (casting the xmlSecBufferPtr-typed
     * handlers directly would be undefined behaviour) */
    return(xmlOutputBufferCreateIO(
        xmlSecBufferIOWriteCallback,
        xmlSecBufferIOCloseCallback,
        buf,
        NULL)
    );
}

static int
xmlSecBufferIOWriteCallback(void* context, const char* buffer, int len) {
    return(xmlSecBufferIOWrite((xmlSecBufferPtr)context, (const xmlSecByte*)buffer, len));
}

static int
xmlSecBufferIOCloseCallback(void* context) {
    return(xmlSecBufferIOClose((xmlSecBufferPtr)context));
}

static int
xmlSecBufferIOWrite(xmlSecBufferPtr buf, const xmlSecByte *data, int len) {
    xmlSecSize size;
    int ret;

    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(len >= 0, -1);

    XMLSEC_SAFE_CAST_INT_TO_SIZE(len, size, return(-1), NULL);
    ret = xmlSecBufferAppend(buf, data, size);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferAppend", NULL, "size=" XMLSEC_SIZE_FMT, size);
        return(-1);
    }
    /* we appended the whole input buffer */
    return(len);
}

static int
xmlSecBufferIOClose(xmlSecBufferPtr buf) {
    xmlSecAssert2(buf != NULL, -1);

    /* just do nothing */
    return(0);
}

/**
 * Helpers
 */

/**
 * @brief Compares two memory blocks in constant time.
 * @details Compares @p buf1 and @p buf2 across exactly @p size bytes without
 * leaking the number of matching leading bytes through timing.
 * @param buf1 the first memory block.
 * @param buf2 the second memory block.
 * @param size the number of bytes to compare.
 * @return 1 if the memory blocks are equal, 0 if they are not equal, or a
 * negative value if an error occurs.
 */
int
xmlSecMemEqual(const xmlSecByte* buf1, const xmlSecByte* buf2, xmlSecSize size) {
    xmlSecByte diff = 0;
    xmlSecSize ii;

    if(size == 0) {
        return(1);
    }

    xmlSecAssert2(buf1 != NULL, -1);
    xmlSecAssert2(buf2 != NULL, -1);

    for(ii = 0; ii < size; ++ii) {
        diff |= (buf1[ii] ^ buf2[ii]);
    }

    return((diff == 0) ? 1 : 0);
}


/**
 * @brief Securely wipes (zeroes) a block of memory.
 * @details Overwrites @p size bytes starting at @p data with zeros, using a
 * platform-specific secure zeroing routine that the compiler cannot optimize
 * away. Use this to clear sensitive data (keys, secrets, intermediate key
 * material) before it is freed or reused.
 * @param data the pointer to the memory to wipe.
 * @param size the number of bytes to wipe.
 */
void
xmlSecMemCleanse(void* data, xmlSecSize size) {
    if((data == NULL) || (size == 0)) {
        return;
    }

#if defined(XMLSEC_WINDOWS)
    SecureZeroMemory(data, size);
#elif defined(HAVE_MEMSET_EXPLICIT) && defined(HAVE_DECL_MEMSET_EXPLICIT) && (HAVE_DECL_MEMSET_EXPLICIT == 1)
    memset_explicit(data, 0, size);
#elif defined(HAVE_EXPLICIT_BZERO) && defined(HAVE_DECL_EXPLICIT_BZERO) && (HAVE_DECL_EXPLICIT_BZERO == 1)
    explicit_bzero(data, size);
#elif defined(HAVE_MEMSET_S) && defined(HAVE_DECL_MEMSET_S) && (HAVE_DECL_MEMSET_S == 1)
    (void)memset_s(data, size, 0, size);
#else
    /* Fallback: zero through a volatile pointer so the compiler cannot
     * optimize the write away. */
    {
        volatile unsigned char* p = (volatile unsigned char*)data;
        while(size > 0) {
            *p++ = 0;
            size--;
        }
    }
#endif
}
