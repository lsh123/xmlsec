/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_transforms
 * @brief Key wrap helper functions (AES/DES/Camellia).
 */
#include "globals.h"

#if !defined(XMLSEC_NO_DES) || !defined(XMLSEC_NO_AES) || !defined(XMLSEC_NO_CAMELLIA)

#include <string.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/errors.h>
#include <xmlsec/private/buffer.h>
#include <xmlsec/private/transforms.h>
#include <xmlsec/private/keydata.h>
#include <xmlsec/private/keys.h>

#include "kw_helpers.h"
#include "keysdata_helpers.h"

#ifndef XMLSEC_NO_DES

/******************************************************************************
 *
 * Triple DES helper functions
 *
 *****************************************************************************/
static int      xmlSecKWDes3Encode                             (xmlSecKWDes3Id kwDes3Id,
                                                                xmlSecTransformPtr transform,
                                                                const xmlSecByte* in,
                                                                xmlSecSize inSize,
                                                                xmlSecByte* out,
                                                                xmlSecSize outSize,
                                                                xmlSecSize* outWritten);
static int      xmlSecKWDes3Decode                             (xmlSecKWDes3Id kwDes3Id,
                                                                xmlSecTransformPtr transform,
                                                                const xmlSecByte* in,
                                                                xmlSecSize inSize,
                                                                xmlSecByte* out,
                                                                xmlSecSize outSize,
                                                                xmlSecSize* outWritten);
static int      xmlSecKWDes3BufferReverse                       (xmlSecByte *buf,
                                                                 xmlSecSize size);

/******************************************************************************
 *
 * Triple DES Key Wrap transform
 *
 *****************************************************************************/
int
xmlSecTransformKWDes3Initialize(xmlSecTransformPtr transform, xmlSecTransformKWDes3CtxPtr ctx,
                    xmlSecKWDes3Id kwDes3Id, xmlSecKeyDataId keyId) {
    int ret;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(kwDes3Id != NULL, -1);
    xmlSecAssert2(keyId != NULL, -1);

    ret = xmlSecBufferInitialize(&(ctx->keyBuffer), 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize", xmlSecTransformGetName(transform));
        return(-1);
    }
    xmlSecBufferMakeSecure(&(ctx->keyBuffer));

    ctx->kwDes3Id = kwDes3Id;
    ctx->keyId    = keyId;

    return(0);
}

void
xmlSecTransformKWDes3Finalize(xmlSecTransformPtr transform, xmlSecTransformKWDes3CtxPtr ctx) {
    xmlSecAssert(transform != NULL);
    xmlSecAssert(ctx != NULL);

    xmlSecBufferFinalize(&(ctx->keyBuffer));
}

int
xmlSecTransformKWDes3SetKeyReq(xmlSecTransformPtr transform, xmlSecTransformKWDes3CtxPtr ctx, xmlSecKeyReqPtr keyReq) {
    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->keyId != NULL, -1);
    xmlSecAssert2(keyReq != NULL, -1);

    keyReq->keyId   = ctx->keyId;
    keyReq->keyType = xmlSecKeyDataTypeSymmetric;
    if(transform->operation == xmlSecTransformOperationEncrypt) {
        keyReq->keyUsage = xmlSecKeyUsageEncrypt;
    } else {
        keyReq->keyUsage = xmlSecKeyUsageDecrypt;
    }
    keyReq->keyBitsSize = 8 * XMLSEC_KW_DES3_KEY_LENGTH;
    return(0);
}

int
xmlSecTransformKWDes3SetKey(
    xmlSecTransformPtr transform,
    xmlSecTransformKWDes3CtxPtr ctx,
    xmlSecKeyPtr key
) {
    xmlSecBufferPtr buffer;
    xmlSecSize keySize;
    int ret;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->keyId != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(xmlSecKeyDataCheckId(xmlSecKeyGetValue(key), ctx->keyId), -1);

    buffer = xmlSecKeyDataBinaryValueGetBuffer(xmlSecKeyGetValue(key));
    xmlSecAssert2(buffer != NULL, -1);

    /* we automatically use the first XMLSEC_KW_DES3_KEY_LENGTH bytes of the key */
    keySize = xmlSecBufferGetSize(buffer);
    if(keySize < XMLSEC_KW_DES3_KEY_LENGTH) {
        xmlSecInvalidKeyDataSizeError(keySize, XMLSEC_KW_DES3_KEY_LENGTH,
                xmlSecTransformGetName(transform));
        return(-1);
    }

    ret = xmlSecBufferSetData(&(ctx->keyBuffer), xmlSecBufferGetData(buffer), XMLSEC_KW_DES3_KEY_LENGTH);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetData", xmlSecTransformGetName(transform),
            "expected-size=" XMLSEC_SIZE_FMT, XMLSEC_KW_DES3_KEY_LENGTH);
        return(-1);
    }

    return(0);
}

int
xmlSecTransformKWDes3Execute(xmlSecTransformPtr transform, xmlSecTransformKWDes3CtxPtr ctx, int last) {
    xmlSecBufferPtr in, out;
    xmlSecSize inSize, outSize, keySize;
    int ret;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationEncrypt) || (transform->operation == xmlSecTransformOperationDecrypt), -1);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->kwDes3Id != NULL, -1);

    keySize = xmlSecBufferGetSize(&(ctx->keyBuffer));
    xmlSecAssert2(keySize == XMLSEC_KW_DES3_KEY_LENGTH, -1);

    in = &(transform->inBuf);
    out = &(transform->outBuf);
    inSize = xmlSecBufferGetSize(in);
    outSize = xmlSecBufferGetSize(out);

    if(transform->status == xmlSecTransformStatusNone) {
        transform->status = xmlSecTransformStatusWorking;
    }

    if((transform->status == xmlSecTransformStatusWorking) && (last == 0)) {
        /* just do nothing */
    } else if((transform->status == xmlSecTransformStatusWorking) && (last != 0)) {
        if((inSize % XMLSEC_KW_DES3_BLOCK_LENGTH) != 0) {
            xmlSecInvalidSizeNotMultipleOfError("Input data",
                                inSize, XMLSEC_KW_DES3_BLOCK_LENGTH,
                                xmlSecTransformGetName(transform));
            return(-1);
        }

        /* bound the size before allocating the output buffer and doing any work:
         * for the decrypt direction the input is an attacker-controlled wrapped blob
         * whose only integrity check (the CMS key checksum) is reached after the whole
         * blob is processed (see XMLSEC_KW_DES3_MIN/MAX_OUTPUT_SIZE) */
        if(transform->operation == xmlSecTransformOperationDecrypt) {
            if(inSize < XMLSEC_KW_DES3_MIN_OUTPUT_SIZE) {
                xmlSecInvalidSizeLessThanError("Input data", inSize,
                    XMLSEC_KW_DES3_MIN_OUTPUT_SIZE, xmlSecTransformGetName(transform));
                return(-1);
            }
            if(inSize > XMLSEC_KW_DES3_MAX_OUTPUT_SIZE) {
                xmlSecInvalidSizeMoreThanError("Input data", inSize,
                    XMLSEC_KW_DES3_MAX_OUTPUT_SIZE, xmlSecTransformGetName(transform));
                return(-1);
            }
        }

        xmlSecAssert2(outSize == 0, -1);
        if(transform->operation == xmlSecTransformOperationEncrypt) {
            /* the encoded key might be 16 bytes longer plus one block just in case */
            outSize = inSize + XMLSEC_KW_DES3_IV_LENGTH +
                               XMLSEC_KW_DES3_BLOCK_LENGTH +
                               XMLSEC_KW_DES3_BLOCK_LENGTH;
        } else {
            /* just in case, add a block */
            outSize = inSize + XMLSEC_KW_DES3_BLOCK_LENGTH;
        }

        ret = xmlSecBufferSetMaxSize(out, outSize);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBufferSetMaxSize",
                                 xmlSecTransformGetName(transform),
                                 "size=" XMLSEC_SIZE_FMT, outSize);
            return(-1);
        }

        if(transform->operation == xmlSecTransformOperationEncrypt) {
            /* the plaintext key is staged into the output buffer before encryption;
             * mark it secure so the memory is cleansed (not just memset) on release */
            xmlSecBufferMakeSecure(out);

            ret = xmlSecKWDes3Encode(ctx->kwDes3Id, transform, xmlSecBufferGetData(in), inSize,
                xmlSecBufferGetData(out), outSize, &outSize);
            if(ret < 0) {
                xmlSecInternalError4("xmlSecKWDes3Encode", xmlSecTransformGetName(transform),
                    "keySize=" XMLSEC_SIZE_FMT "; inSize=" XMLSEC_SIZE_FMT "; outSize=" XMLSEC_SIZE_FMT,
                    keySize, inSize, outSize);

                return(-1);
            }
        } else {
            /* out buffer will contain the decrypted key data */
            xmlSecBufferMakeSecure(out);

            ret = xmlSecKWDes3Decode(ctx->kwDes3Id, transform, xmlSecBufferGetData(in), inSize,
                xmlSecBufferGetData(out), outSize, &outSize);
            if(ret < 0) {
                xmlSecInternalError4("xmlSecKWDes3Decode", xmlSecTransformGetName(transform),
                    "keySize=" XMLSEC_SIZE_FMT "; inSize=" XMLSEC_SIZE_FMT "; outSize=" XMLSEC_SIZE_FMT,
                    keySize, inSize, outSize);

                return(-1);
            }
        }

        ret = xmlSecBufferSetSize(out, outSize);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBufferSetSize", xmlSecTransformGetName(transform),
                "size=" XMLSEC_SIZE_FMT, outSize);
            return(-1);
        }

        ret = xmlSecBufferRemoveHead(in, inSize);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBufferRemoveHead",
                                 xmlSecTransformGetName(transform),
                                 "size=" XMLSEC_SIZE_FMT, inSize);
            return(-1);
        }

        transform->status = xmlSecTransformStatusFinished;
    } else if(transform->status == xmlSecTransformStatusFinished) {
        /* the only way we can get here is if there is no input */
        xmlSecAssert2(xmlSecBufferGetSize(&(transform->inBuf)) == 0, -1);
    } else {
        xmlSecInvalidTransformStatusError(transform);
        return(-1);
    }

    return(0);
}

/******************************************************************************
 *
 * CMS Triple DES Key Wrap
 *
 * http://www.w3.org/TR/xmlenc-core/#sec-Alg-SymmetricKeyWrap
 *
 * The following algorithm wraps (encrypts) a key (the wrapped key, WK)
 * under a TRIPLEDES key-encryption-key (KEK) as specified in [CMS-Algorithms]:
 *
 * 1. Represent the key being wrapped as an octet sequence. If it is a
 *    TRIPLEDES key, this is 24 octets (192 bits) with odd parity bit as
 *    the bottom bit of each octet.
 * 2. Compute the CMS key checksum (section 5.6.1) call this CKS.
 * 3. Let WKCKS = WK || CKS, where || is concatenation.
 * 4. Generate 8 random octets [RANDOM] and call this IV.
 * 5. Encrypt WKCKS in CBC mode using KEK as the key and IV as the
 *    initialization vector. Call the results TEMP1.
 * 6. Let TEMP2 = IV || TEMP1.
 * 7. Reverse the order of the octets in TEMP2 and call the result TEMP3.
 * 8. Encrypt TEMP3 in CBC mode using the KEK and an initialization vector
 *    of 0x4adda22c79e82105. The resulting cipher text is the desired result.
 *    It is 40 octets long if a 168 bit key is being wrapped.
 *
 * The following algorithm unwraps (decrypts) a key as specified in
 * [CMS-Algorithms]:
 *
 * 1. Check if the length of the cipher text is reasonable given the key type.
 *    It must be 40 bytes for a 168 bit key and either 32, 40, or 48 bytes for
 *    a 128, 192, or 256 bit key. If the length is not supported or inconsistent
 *    with the algorithm for which the key is intended, return error.
 * 2. Decrypt the cipher text with TRIPLEDES in CBC mode using the KEK and
 *    an initialization vector (IV) of 0x4adda22c79e82105. Call the output TEMP3.
 * 3. Reverse the order of the octets in TEMP3 and call the result TEMP2.
 * 4. Decompose TEMP2 into IV, the first 8 octets, and TEMP1, the remaining
 *    octets.
 * 5. Decrypt TEMP1 using TRIPLEDES in CBC mode using the KEK and the IV found
 *    in the previous step. Call the result WKCKS.
 * 6. Decompose WKCKS. CKS is the last 8 octets and WK, the wrapped key, are
 *    those octets before the CKS.
 * 7. Calculate a CMS key checksum (section 5.6.1) over the WK and compare
 *    with the CKS extracted in the above step. If they are not equal, return
 *    error.
 * 8. WK is the wrapped key, now extracted for use in data decryption.
 *
 *****************************************************************************/
static const xmlSecByte xmlSecKWDes3Iv[XMLSEC_KW_DES3_IV_LENGTH] = {
    0x4a, 0xdd, 0xa2, 0x2c, 0x79, 0xe8, 0x21, 0x05
};

static int
xmlSecKWDes3Encode(
    xmlSecKWDes3Id kwDes3Id,
    xmlSecTransformPtr transform,
    const xmlSecByte *in, const xmlSecSize inSize,
    xmlSecByte *out, const xmlSecSize outSize,
    xmlSecSize* outWritten
) {
    xmlSecByte sha1[XMLSEC_KW_DES3_SHA_DIGEST_LENGTH];
    xmlSecByte iv[XMLSEC_KW_DES3_IV_LENGTH];
    xmlSecSize tmpSize, outWritten2;
    int ret;

    xmlSecAssert2(xmlSecKWDes3CheckId(kwDes3Id), -1);
    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(in != NULL, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2(outSize >= inSize + XMLSEC_KW_DES3_BLOCK_LENGTH + XMLSEC_KW_DES3_IV_LENGTH, -1);
    xmlSecAssert2(outWritten != NULL, -1);

    /* the wrapped blob is always the input plus the IV and the key checksum octets,
     * so it must stay within the range accepted by xmlSecKWDes3Decode() and the
     * W3C XML Encryption Core spec: otherwise we would produce a blob that our own
     * decoder refuses to unwrap */
    if(inSize > (XMLSEC_KW_DES3_MAX_OUTPUT_SIZE - XMLSEC_KW_DES3_IV_LENGTH - XMLSEC_KW_DES3_BLOCK_LENGTH)) {
        xmlSecInvalidSizeMoreThanError("Input data", inSize,
            (XMLSEC_KW_DES3_MAX_OUTPUT_SIZE - XMLSEC_KW_DES3_IV_LENGTH - XMLSEC_KW_DES3_BLOCK_LENGTH),
            xmlSecTransformGetName(transform));
        return(-1);
    }
    if(inSize < (XMLSEC_KW_DES3_MIN_OUTPUT_SIZE - XMLSEC_KW_DES3_IV_LENGTH - XMLSEC_KW_DES3_BLOCK_LENGTH)) {
        xmlSecInvalidSizeLessThanError("Input data", inSize,
            (XMLSEC_KW_DES3_MIN_OUTPUT_SIZE - XMLSEC_KW_DES3_IV_LENGTH - XMLSEC_KW_DES3_BLOCK_LENGTH),
            xmlSecTransformGetName(transform));
        return(-1);
    }
    /* the wrapped blob (the input plus the IV and the key checksum octets) must be a
     * multiple of the triple DES block size to be unwrappable at all; the decoder has
     * the same check, keep the encoder self-contained */
    if((inSize % XMLSEC_KW_DES3_BLOCK_LENGTH) != 0) {
        xmlSecInvalidSizeNotMultipleOfError("Input data", inSize, XMLSEC_KW_DES3_BLOCK_LENGTH,
            xmlSecTransformGetName(transform));
        return(-1);
    }

    /* step 2: calculate the CMS key checksum CKS (first 8 octets of the SHA-1 digest) */
    outWritten2 = 0;
    ret = kwDes3Id->sha1(transform, in, inSize, sha1, sizeof(sha1), &outWritten2);
    if((ret < 0) || (outWritten2 != sizeof(sha1))) {
        /* the key checksum (sha1) is not needed anymore; wipe it from the stack */
        xmlSecMemCleanse(sha1, sizeof(sha1));
        xmlSecInternalError2("kwDes3Id->sha1", xmlSecTransformGetName(transform),
            "outWritten2=" XMLSEC_SIZE_FMT, outWritten2);
        return(-1);
    }

    /* step 3: construct WKCKS as WK || CKS (memmove so a caller with
     * overlapping input and output buffers is safe) */
    memmove(out, in, inSize);
    memcpy(out + inSize, sha1, XMLSEC_KW_DES3_BLOCK_LENGTH);

    /* the key checksum (sha1) is not needed anymore; wipe it from the stack */
    xmlSecMemCleanse(sha1, sizeof(sha1));

    /* step 4: generate random iv */
    outWritten2 = 0;
    ret = kwDes3Id->generateRandom(transform, iv, sizeof(iv), &outWritten2);
    if((ret < 0) || (outWritten2 != sizeof(iv))) {
        xmlSecInternalError2("kwDes3Id->generateRandom", xmlSecTransformGetName(transform),
            "outWritten2=" XMLSEC_SIZE_FMT, outWritten2);
        xmlSecMemCleanse(iv, sizeof(iv));
        xmlSecMemCleanse(out, outSize);
        return(-1);
    }

    /* step 5: first encryption, result is TEMP1 */
    outWritten2 = 0;
    ret = kwDes3Id->encrypt(transform, iv, sizeof(iv),
        out, inSize + XMLSEC_KW_DES3_BLOCK_LENGTH,
        out, outSize, &outWritten2);
    if(ret < 0) {
        xmlSecInternalError("kwDes3Id->encrypt", xmlSecTransformGetName(transform));
        xmlSecMemCleanse(iv, sizeof(iv));
        xmlSecMemCleanse(out, outSize);
        return(-1);
    }
    if((inSize + XMLSEC_KW_DES3_BLOCK_LENGTH) != outWritten2) {
        xmlSecInvalidSizeError("kwDes3Id->encrypt",
            outWritten2, (inSize + XMLSEC_KW_DES3_BLOCK_LENGTH), xmlSecTransformGetName(transform));
        xmlSecMemCleanse(iv, sizeof(iv));
        xmlSecMemCleanse(out, outSize);
        return(-1);
    }

    /* step 6: construct TEMP2=IV || TEMP1 */
    memmove(out + XMLSEC_KW_DES3_IV_LENGTH, out, outWritten2);
    memcpy(out, iv, XMLSEC_KW_DES3_IV_LENGTH);
    tmpSize = XMLSEC_KW_DES3_IV_LENGTH + outWritten2;

    /* the random IV is not needed anymore; wipe it from the stack */
    xmlSecMemCleanse(iv, sizeof(iv));

    /* step 7: reverse octets order, result is TEMP3 */
    ret = xmlSecKWDes3BufferReverse(out, tmpSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKWDes3BufferReverse", xmlSecTransformGetName(transform));
        xmlSecMemCleanse(out, outSize);
        return(-1);
    }

    /* step 8: second encryption with static IV */
    outWritten2 = 0;
    ret = kwDes3Id->encrypt(transform, xmlSecKWDes3Iv, sizeof(xmlSecKWDes3Iv),
        out, tmpSize, out, outSize, &outWritten2);
    if(ret < 0) {
        xmlSecInternalError("kwDes3Id->encrypt", xmlSecTransformGetName(transform));
        xmlSecMemCleanse(out, outSize);
        return(-1);
    }
    if(tmpSize != outWritten2) {
        xmlSecInvalidSizeError("kwDes3Id->encrypt", outWritten2, tmpSize, xmlSecTransformGetName(transform));
        xmlSecMemCleanse(out, outSize);
        return(-1);
    }
    (*outWritten) = outWritten2;

    /* done */
    return(0);
}

static int
xmlSecKWDes3Decode(
    xmlSecKWDes3Id kwDes3Id,
    xmlSecTransformPtr transform,
    const xmlSecByte *in, const xmlSecSize inSize,
    xmlSecByte *out, const xmlSecSize outSize,
    xmlSecSize* outWritten
) {
    xmlSecByte sha1[XMLSEC_KW_DES3_SHA_DIGEST_LENGTH];
    xmlSecBufferPtr tmp = NULL;
    xmlSecByte* tmpBuf;
    xmlSecSize tmpSize, outSz, outWritten2;
    int ret;
    int res = -1;

    xmlSecAssert2(xmlSecKWDes3CheckId(kwDes3Id), -1);
    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(in != NULL, -1);

    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2(outSize >= inSize, -1);
    xmlSecAssert2(outWritten != NULL, -1);

    /* reject smaller or larger inputs */
    if(inSize < XMLSEC_KW_DES3_MIN_OUTPUT_SIZE) {
        xmlSecInvalidSizeLessThanError("Input data", inSize, XMLSEC_KW_DES3_MIN_OUTPUT_SIZE, xmlSecTransformGetName(transform));
        return(-1);
    } else if(inSize > XMLSEC_KW_DES3_MAX_OUTPUT_SIZE) {
        xmlSecInvalidSizeMoreThanError("Input data", inSize, XMLSEC_KW_DES3_MAX_OUTPUT_SIZE, xmlSecTransformGetName(transform));
        return(-1);
    }

    /* the wrapped data must be a multiple of the triple DES block size; the
     * range checks above do not guarantee this (e.g. 33..47 pass them) and the
     * only caller checks it too (see xmlSecTransformKWDes3Execute()), but keep
     * the decoder self-contained just like xmlSecKWRfc3394Decode() */
    if((inSize % XMLSEC_KW_DES3_BLOCK_LENGTH) != 0) {
        xmlSecInvalidSizeNotMultipleOfError("Input data", inSize, XMLSEC_KW_DES3_BLOCK_LENGTH,
            xmlSecTransformGetName(transform));
        return(-1);
    }

    /* step 2: first decryption with static IV, result is TEMP3 */
    tmp = xmlSecBufferCreate(inSize);
    if(tmp == NULL) {
        xmlSecInternalError2("xmlSecBufferCreate", xmlSecTransformGetName(transform), "inSize=" XMLSEC_SIZE_FMT, inSize);
        goto done;
    }
    /* the temp buffer holds the random IV and the CBC ciphertext of WKCKS (no
     * plaintext key material), but mark it secure so it is cleansed with
     * xmlSecMemCleanse() on destroy, consistent with the other buffers here */
    xmlSecBufferMakeSecure(tmp);
    tmpBuf = xmlSecBufferGetData(tmp);
    tmpSize = xmlSecBufferGetMaxSize(tmp);

    outWritten2 = 0;
    ret = kwDes3Id->decrypt(transform, xmlSecKWDes3Iv, sizeof(xmlSecKWDes3Iv),
        in, inSize, tmpBuf, tmpSize, &outWritten2);
    if(ret < 0) {
        xmlSecInternalError("kwDes3Id->decrypt", xmlSecTransformGetName(transform));
        goto done;
    }
    /* a CBC decryption with padding disabled must return exactly the ciphertext;
     * comparing against tmpSize would not detect anything because tmpSize is the
     * allocated size of the temp buffer (xmlSecBufferSetMaxSize() rounds it up),
     * and the byte reverse, the second decryption and the key checksum compare
     * below all rely on this length being the ciphertext length */
    if(outWritten2 != inSize) {
        xmlSecInvalidSizeError("kwDes3Id->decrypt(iv)", outWritten2, inSize, xmlSecTransformGetName(transform));
        goto done;
    }
    tmpSize = outWritten2;

    /* step 3: reverse octets order in TEMP3, result is TEMP2 */
    ret = xmlSecKWDes3BufferReverse(xmlSecBufferGetData(tmp), tmpSize);
    if(ret < 0) {
        xmlSecInternalError("xmlSecKWDes3BufferReverse", xmlSecTransformGetName(transform));
        goto done;
    }

    /* steps 4 and 5: get IV and decrypt second time, result is WKCKS */
    outWritten2 = 0;
    ret = kwDes3Id->decrypt(transform,
        tmpBuf, XMLSEC_KW_DES3_IV_LENGTH,
        tmpBuf + XMLSEC_KW_DES3_IV_LENGTH,
        tmpSize - XMLSEC_KW_DES3_IV_LENGTH,
        out, outSize, &outWritten2);
    if(ret < 0) {
        xmlSecInternalError("kwDes3Id->decrypt", xmlSecTransformGetName(transform));
        goto done;
    }
    /* the second decryption must return exactly WK || CKS (see the comment on the
     * first decryption above) */
    if(outWritten2 != (tmpSize - XMLSEC_KW_DES3_IV_LENGTH)) {
        xmlSecInvalidSizeError("kwDes3Id->decrypt(block)", outWritten2,
            tmpSize - XMLSEC_KW_DES3_IV_LENGTH, xmlSecTransformGetName(transform));
        goto done;
    }
    outSz = outWritten2 - XMLSEC_KW_DES3_BLOCK_LENGTH;

    /* steps 6 and 7: calculate SHA1 and validate it */
    outWritten2 = 0;
    ret = kwDes3Id->sha1(transform, out, outSz, sha1, sizeof(sha1), &outWritten2);
    if((ret < 0) || (outWritten2 != sizeof(sha1))) {
        xmlSecInternalError2("kwDes3Id->sha1", xmlSecTransformGetName(transform), "outWritten2=" XMLSEC_SIZE_FMT, outWritten2);
        goto done;
    }

    /* check sha1 in constant time: the checksum is derived from the unwrapped
     * key, so the number of matching leading bytes must not leak through timing */
    ret = xmlSecMemEqual(sha1, out + outSz, XMLSEC_KW_DES3_BLOCK_LENGTH);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMemEqual", xmlSecTransformGetName(transform));
        goto done;
    }
    if(ret == 0) {
        xmlSecInvalidDataError("SHA1 does not match", xmlSecTransformGetName(transform));
        goto done;
    }

    /* wipe the key checksum (CKS) left past the delivered key size */
    xmlSecMemCleanse(out + outSz, XMLSEC_KW_DES3_BLOCK_LENGTH);

    /* success */
    (*outWritten) = outSz;
    res = 0;

done:
    /* the key checksum (sha1) is not needed anymore; wipe it from the stack;
     * the cleanse is intentionally unconditional because some error paths get
     * here before @p sha1 is ever written and xmlSecMemCleanse() only writes */
    xmlSecMemCleanse(sha1, sizeof(sha1));
    if(res < 0) {
        /* wipe the unwrapped key from the output buffer before returning */
        xmlSecMemCleanse(out, outSize);
    }
    if(tmp != NULL) {
        xmlSecBufferDestroy(tmp);
    }
    return(res);
}

static int
xmlSecKWDes3BufferReverse(xmlSecByte *buf, xmlSecSize size)
{
    xmlSecByte * p;
    xmlSecByte ch;

    xmlSecAssert2(buf != NULL, -1);
    xmlSecAssert2(size > 0, -1);

    for(p = buf + size - 1; p >= buf; ++buf, --p) {
        ch = (*p);
        (*p) = (*buf);
        (*buf) = ch;
    }
    return(0);
}
#endif /* XMLSEC_NO_DES */

#if !defined(XMLSEC_NO_AES) || !defined(XMLSEC_NO_CAMELLIA)
static int      xmlSecKWRfc3394Encode                   (xmlSecKWRfc3394Id kwRfc3394Id,
                                                    xmlSecTransformPtr transform,
                                                    const xmlSecByte* in,
                                                    xmlSecSize inSize,
                                                    xmlSecByte* out,
                                                    xmlSecSize outSize,
                                                    xmlSecSize* outWritten);

static int      xmlSecKWRfc3394Decode                   (xmlSecKWRfc3394Id kwRfc3394Id,
                                                    xmlSecTransformPtr transform,
                                                    const xmlSecByte* in,
                                                    xmlSecSize inSize,
                                                    xmlSecByte* out,
                                                    xmlSecSize outSize,
                                                    xmlSecSize* outWritten);

int
xmlSecTransformKWRfc3394Initialize(xmlSecTransformPtr transform, xmlSecTransformKWRfc3394CtxPtr ctx,
                               xmlSecKWRfc3394Id kwRfc3394Id, xmlSecKeyDataId keyId,
                               xmlSecSize keyExpectedSize) {
    int ret;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(kwRfc3394Id != NULL, -1);
    xmlSecAssert2(keyId != NULL, -1);
    xmlSecAssert2(keyExpectedSize > 0, -1);

    ret = xmlSecBufferInitialize(&(ctx->keyBuffer), 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize", xmlSecTransformGetName(transform));
        return(-1);
    }
    xmlSecBufferMakeSecure(&(ctx->keyBuffer));

    ctx->kwRfc3394Id     = kwRfc3394Id;
    ctx->keyId           = keyId;
    ctx->keyExpectedSize = keyExpectedSize;

    return(0);
}

void
xmlSecTransformKWRfc3394Finalize(xmlSecTransformPtr transform, xmlSecTransformKWRfc3394CtxPtr ctx) {
    xmlSecAssert(transform != NULL);
    xmlSecAssert(ctx != NULL);

    xmlSecBufferFinalize(&(ctx->keyBuffer));
}

int
xmlSecTransformKWRfc3394SetKeyReq(xmlSecTransformPtr transform, xmlSecTransformKWRfc3394CtxPtr ctx,
                              xmlSecKeyReqPtr keyReq) {
    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->keyId != NULL, -1);
    xmlSecAssert2(ctx->keyExpectedSize < XMLSEC_SIZE_MAX / 8, -1);
    xmlSecAssert2(keyReq != NULL, -1);

    keyReq->keyId   = ctx->keyId;
    keyReq->keyType = xmlSecKeyDataTypeSymmetric;
    if(transform->operation == xmlSecTransformOperationEncrypt) {
        keyReq->keyUsage = xmlSecKeyUsageEncrypt;
    } else {
        keyReq->keyUsage = xmlSecKeyUsageDecrypt;
    }
    keyReq->keyBitsSize = 8 * ctx->keyExpectedSize;
    return(0);
}

int
xmlSecTransformKWRfc3394SetKey(
    xmlSecTransformPtr transform,
    xmlSecTransformKWRfc3394CtxPtr ctx,
    xmlSecKeyPtr key
) {
    xmlSecBufferPtr buffer;
    xmlSecSize keySize;
    int ret;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->keyId != NULL, -1);
    xmlSecAssert2(key != NULL, -1);
    xmlSecAssert2(xmlSecKeyDataCheckId(xmlSecKeyGetValue(key), ctx->keyId), -1);

    buffer = xmlSecKeyDataBinaryValueGetBuffer(xmlSecKeyGetValue(key));
    xmlSecAssert2(buffer != NULL, -1);

    /* we automatically use the first ctx->keyExpectedSize bytes of the key */
    keySize = xmlSecBufferGetSize(buffer);
    if(keySize < ctx->keyExpectedSize) {
        xmlSecInvalidKeyDataSizeError(keySize, ctx->keyExpectedSize,
                xmlSecTransformGetName(transform));
        return(-1);
    }

    ret = xmlSecBufferSetData(&(ctx->keyBuffer), xmlSecBufferGetData(buffer),
        ctx->keyExpectedSize);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecBufferSetData", xmlSecTransformGetName(transform),
            "expected-size=" XMLSEC_SIZE_FMT, ctx->keyExpectedSize);
        return(-1);
    }

    return(0);
}

int
xmlSecTransformKWRfc3394Execute(xmlSecTransformPtr transform, xmlSecTransformKWRfc3394CtxPtr ctx, int last) {
    xmlSecBufferPtr in, out;
    xmlSecSize inSize, outSize, keySize;
    int ret;

    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2((transform->operation == xmlSecTransformOperationEncrypt) || (transform->operation == xmlSecTransformOperationDecrypt), -1);
    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->kwRfc3394Id != NULL, -1);

    keySize = xmlSecBufferGetSize(&(ctx->keyBuffer));
    xmlSecAssert2(keySize == ctx->keyExpectedSize, -1);

    in = &(transform->inBuf);
    out = &(transform->outBuf);
    inSize = xmlSecBufferGetSize(in);
    outSize = xmlSecBufferGetSize(out);

    if(transform->status == xmlSecTransformStatusNone) {
        transform->status = xmlSecTransformStatusWorking;
    }

    if((transform->status == xmlSecTransformStatusWorking) && (last == 0)) {
        /* just do nothing */
    } else if((transform->status == xmlSecTransformStatusWorking) && (last != 0)) {
        if((inSize % XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE) != 0) {
            xmlSecInvalidSizeNotMultipleOfError("Input data",
                inSize, XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE,
                xmlSecTransformGetName(transform));
            return(-1);
        }

        /* bound the size before allocating the output buffer and doing any work:
         * for the decrypt direction the input is an attacker-controlled blob whose
         * only integrity check is available after the whole blob is processed
         * (see XMLSEC_KW_RFC3394_MAX_BLOB_SIZE and XMLSEC_KW_RFC3394_MAX_KEY_SIZE) */
        if(transform->operation == xmlSecTransformOperationEncrypt) {
            if(inSize > XMLSEC_KW_RFC3394_MAX_KEY_SIZE) {
                xmlSecInvalidSizeMoreThanError("Key data", inSize,
                    XMLSEC_KW_RFC3394_MAX_KEY_SIZE, xmlSecTransformGetName(transform));
                return(-1);
            }
        } else if(inSize > XMLSEC_KW_RFC3394_MAX_BLOB_SIZE) {
            xmlSecInvalidSizeMoreThanError("Input data", inSize,
                XMLSEC_KW_RFC3394_MAX_BLOB_SIZE, xmlSecTransformGetName(transform));
            return(-1);
        }

        xmlSecAssert2(outSize == 0, -1);
        if(transform->operation == xmlSecTransformOperationEncrypt) {
            /* the encoded key might be 8 bytes longer plus 16 bytes just in case */
            outSize = inSize + XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE +
                               XMLSEC_KW_RFC3394_BLOCK_SIZE;
        } else {
            outSize = inSize + XMLSEC_KW_RFC3394_BLOCK_SIZE;
        }

        ret = xmlSecBufferSetMaxSize(out, outSize);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBufferSetMaxSize",
                                 xmlSecTransformGetName(transform),
                                 "size=" XMLSEC_SIZE_FMT, outSize);
            return(-1);
        }

        if(transform->operation == xmlSecTransformOperationEncrypt) {
            /* the plaintext key is staged into the output buffer before encryption;
             * mark it secure so the memory is cleansed (not just memset) on release */
            xmlSecBufferMakeSecure(out);

            ret = xmlSecKWRfc3394Encode(ctx->kwRfc3394Id, transform,
                xmlSecBufferGetData(in), inSize,
                xmlSecBufferGetData(out), outSize,
                &outSize);
            if(ret < 0) {
                xmlSecInternalError("xmlSecKWRfc3394Encode", xmlSecTransformGetName(transform));
                return(-1);
            }
        } else {
            /* out buffer will contain the decrypted key data */
            xmlSecBufferMakeSecure(out);

            ret = xmlSecKWRfc3394Decode(ctx->kwRfc3394Id, transform,
                xmlSecBufferGetData(in), inSize,
                xmlSecBufferGetData(out), outSize,
                &outSize);
            if(ret < 0) {
                xmlSecInternalError("xmlSecKWRfc3394Decode", xmlSecTransformGetName(transform));
                return(-1);
            }
        }

        ret = xmlSecBufferSetSize(out, outSize);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBufferSetSize",
                                 xmlSecTransformGetName(transform),
                                 "size=" XMLSEC_SIZE_FMT, outSize);
            return(-1);
        }

        ret = xmlSecBufferRemoveHead(in, inSize);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBufferRemoveHead",
                                 xmlSecTransformGetName(transform),
                                 "size=" XMLSEC_SIZE_FMT, inSize);
            return(-1);
        }

        transform->status = xmlSecTransformStatusFinished;
    } else if(transform->status == xmlSecTransformStatusFinished) {
        /* the only way we can get here is if there is no input */
        xmlSecAssert2(xmlSecBufferGetSize(&(transform->inBuf)) == 0, -1);
    } else {
        xmlSecInvalidTransformStatusError(transform);
        return(-1);
    }
    return(0);
}

/******************************************************************************
 *
 * KW RFC 3394
 *
 * http://www.w3.org/TR/xmlenc-core/#sec-Alg-SymmetricKeyWrap:
 *
 * Assume that the data to be wrapped consists of N 64-bit data blocks
 * denoted P(1), P(2), P(3) ... P(N). The result of wrapping will be N+1
 * 64-bit blocks denoted C(0), C(1), C(2), ... C(N). The key encrypting
 * key is represented by K. Assume integers i, j, and t and intermediate
 * 64-bit register A, 128-bit register B, and array of 64-bit quantities
 * R(1) through R(N).
 *
 * "|" represents concatenation so x|y, where x and y are 64-bit quantities,
 * is the 128-bit quantity with x in the most significant bits and y in the
 * least significant bits. AES(K)enc(x) is the operation of AES encrypting
 * the 128-bit quantity x under the key K. AES(K)dec(x) is the corresponding
 * decryption operation. XOR(x,y) is the bitwise exclusive or of x and y.
 * MSB(x) and LSB(y) are the most significant 64 bits and least significant
 * 64 bits of x and y respectively.
 *
 * If N is 1, a single AES operation is performed for wrap or unwrap.
 * If N>1, then 6*N AES operations are performed for wrap or unwrap.
 *
 * The key wrap algorithm is as follows:
 *
 *   1. If N is 1:
 *          * B=AES(K)enc(0xA6A6A6A6A6A6A6A6|P(1))
 *          * C(0)=MSB(B)
 *          * C(1)=LSB(B)
 *      If N>1, perform the following steps:
 *   2. Initialize variables:
 *          * Set A to 0xA6A6A6A6A6A6A6A6
 *          * For i=1 to N,
 *            R(i)=P(i)
 *   3. Calculate intermediate values:
 *          * For j=0 to 5,
 *                o For i=1 to N,
 *                  t= i + j*N
 *                  B=AES(K)enc(A|R(i))
 *                  A=XOR(t,MSB(B))
 *                  R(i)=LSB(B)
 *   4. Output the results:
 *          * Set C(0)=A
 *          * For i=1 to N,
 *            C(i)=R(i)
 *
 * The key unwrap algorithm is as follows:
 *
 *   1. If N is 1:
 *          * B=AES(K)dec(C(0)|C(1))
 *          * P(1)=LSB(B)
 *          * If MSB(B) is 0xA6A6A6A6A6A6A6A6, return success. Otherwise,
 *            return an integrity check failure error.
 *      If N>1, perform the following steps:
 *   2. Initialize the variables:
 *          * A=C(0)
 *          * For i=1 to N,
 *            R(i)=C(i)
 *   3. Calculate intermediate values:
 *          * For j=5 to 0,
 *                o For i=N to 1,
 *                  t= i + j*N
 *                  B=AES(K)dec(XOR(t,A)|R(i))
 *                  A=MSB(B)
 *                  R(i)=LSB(B)
 *   4. Output the results:
 *          * For i=1 to N,
 *            P(i)=R(i)
 *          * If A is 0xA6A6A6A6A6A6A6A6, return success. Otherwise, return
 *            an integrity check failure error.
 *****************************************************************************/

static const xmlSecByte xmlSecKWRfc3394MagicBlock[XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE] = {
    0xA6,  0xA6,  0xA6,  0xA6,  0xA6,  0xA6,  0xA6,  0xA6
};

/* XORs the full 64-bit counter @p counter into the 8-byte A register @p block
 * (big-endian), as required by RFC 3394. The low byte alone is not enough: for
 * N >= 43 the counter t exceeds 255 and the high bytes must be mixed in too. */
static void
xmlSecKWRfc3394XorCounter(xmlSecByte* block, uint64_t counter) {
    xmlSecSize ii;

    xmlSecAssert(block != NULL);

    /* the counter is XORed into the full A register, whose width is the 64 bit
     * data block and not the integrity check value constant */
    for(ii = 0; ii < XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE; ++ii) {
        /* the shift (up to 56) is well-defined */
        block[ii] ^= (xmlSecByte)(counter >> (8 * (XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE - 1 - ii)));
    }
}

static int
xmlSecKWRfc3394Encode(
    xmlSecKWRfc3394Id kwRfc3394Id,
    xmlSecTransformPtr transform,
    const xmlSecByte *in,
    xmlSecSize inSize,
    xmlSecByte *out,
    xmlSecSize outSize,
    xmlSecSize* outWritten
) {
    xmlSecByte block[XMLSEC_KW_RFC3394_BLOCK_SIZE];
    xmlSecByte *p;
    xmlSecSize NN, ii, jj, tt, outWritten2;
    int ret;

    xmlSecAssert2(xmlSecKWRfc3394CheckId(kwRfc3394Id), -1);
    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(in != NULL, -1);
    xmlSecAssert2((inSize % XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE) == 0, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2(outSize >= inSize + XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE, -1);
    xmlSecAssert2(outWritten != NULL, -1);

    /* a key to wrap must contain at least one data block: a zero length input
     * would produce a magic-block-only blob that our own decoder rejects
     * (see the minimum blob size check in xmlSecKWRfc3394Decode) */
    if(inSize < XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE) {
        xmlSecInvalidSizeLessThanError("Key data", inSize, XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE,
            xmlSecTransformGetName(transform));
        return(-1);
    }

    /* keep the encoder self-contained and refuse to wrap a key that our own
     * decoder would reject (see XMLSEC_KW_RFC3394_MAX_KEY_SIZE) */
    if(inSize > XMLSEC_KW_RFC3394_MAX_KEY_SIZE) {
        xmlSecInvalidSizeMoreThanError("Key data", inSize, XMLSEC_KW_RFC3394_MAX_KEY_SIZE,
            xmlSecTransformGetName(transform));
        return(-1);
    }

    /* prepend magic block (memmove because the input and output buffers
     * might overlap) */
    memmove(out + XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE, in, inSize);
    memcpy(out, xmlSecKWRfc3394MagicBlock, XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE);

    NN = (inSize / XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE);
    if(NN == 1) {
        outWritten2 = 0;
        ret = kwRfc3394Id->encrypt(transform, out, inSize + XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE,
            out, outSize, &outWritten2);
        if(ret < 0) {
            xmlSecInternalError("kwRfc3394Id->encrypt", xmlSecTransformGetName(transform));
            /* wipe the plaintext key from the output buffer before returning */
            xmlSecMemCleanse(out, inSize + XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE);
            return(-1);
        }
        if(outWritten2 != XMLSEC_KW_RFC3394_BLOCK_SIZE) {
            xmlSecInvalidSizeError("kwRfc3394Id->encrypt", outWritten2,
                XMLSEC_KW_RFC3394_BLOCK_SIZE, xmlSecTransformGetName(transform));
            /* wipe the plaintext key from the output buffer before returning */
            xmlSecMemCleanse(out, inSize + XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE);
            return(-1);
        }
    } else {
        for(jj = 0; jj <= 5; ++jj) {
            for(ii = 1; ii <= NN; ++ii) {
                tt = ii + (jj * NN);
                p = out + ii * 8;

                memcpy(block, out, 8);
                memcpy(block + 8, p, 8);

                outWritten2 = 0;
                ret = kwRfc3394Id->encrypt(transform, block, sizeof(block), block, sizeof(block), &outWritten2);
                if(ret < 0) {
                    xmlSecInternalError("kwRfc3394Id->encrypt", xmlSecTransformGetName(transform));
                    /* wipe the plaintext key from the output buffer before returning */
                    xmlSecMemCleanse(out, inSize + XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE);
                    /* wipe the local temporary block before returning */
                    xmlSecMemCleanse(block, sizeof(block));
                    return(-1);
                }
                if(outWritten2 != XMLSEC_KW_RFC3394_BLOCK_SIZE) {
                    xmlSecInvalidSizeError("kwRfc3394Id->encrypt", outWritten2,
                        XMLSEC_KW_RFC3394_BLOCK_SIZE, xmlSecTransformGetName(transform));
                    /* wipe the plaintext key from the output buffer before returning */
                    xmlSecMemCleanse(out, inSize + XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE);
                    /* wipe the local temporary block before returning */
                    xmlSecMemCleanse(block, sizeof(block));
                    return(-1);
                }
                xmlSecKWRfc3394XorCounter(block, tt);
                memcpy(out, block, 8);
                memcpy(p, block + 8, 8);
            }
        }
    }
    /* wipe the local temporary block holding the last AES intermediate; the
     * cleanse is intentionally unconditional because the NN == 1 path never
     * writes @p block and xmlSecMemCleanse() only writes */
    xmlSecMemCleanse(block, sizeof(block));
    /* don't forget the magic block */
    (*outWritten) = inSize + XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE;
    return(0);
}

static int
xmlSecKWRfc3394Decode(
    xmlSecKWRfc3394Id kwRfc3394Id,
    xmlSecTransformPtr transform,
    const xmlSecByte *in,
    xmlSecSize inSize,
    xmlSecByte *out,
    xmlSecSize outSize,
    xmlSecSize* outWritten
) {
    xmlSecByte block[XMLSEC_KW_RFC3394_BLOCK_SIZE];
    xmlSecByte *p;
    xmlSecSize NN, ii, jj, tt, outWritten2;
    int ret;

    xmlSecAssert2(xmlSecKWRfc3394CheckId(kwRfc3394Id), -1);
    xmlSecAssert2(transform != NULL, -1);
    xmlSecAssert2(in != NULL, -1);
    xmlSecAssert2(out != NULL, -1);
    xmlSecAssert2(outSize >= inSize, -1);
    xmlSecAssert2(outWritten != NULL, -1);

    /* a valid wrapped key is at least the magic block plus one data block;
     * reject a bare magic block (NN == 0) which would otherwise "unwrap" to a
     * zero-length key without any decryption or integrity check */
    if(inSize < XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE + XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE) {
        xmlSecInvalidSizeLessThanError("Input data", inSize,
            XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE + XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE,
            xmlSecTransformGetName(transform));
        return(-1);
    }
    /* the magic block is the only integrity check and it is only available after
     * the whole blob has been processed, so bound the blob size before doing any
     * work (see XMLSEC_KW_RFC3394_MAX_BLOB_SIZE); the size is checked by the only
     * caller (xmlSecTransformKWRfc3394Execute()) too, but keep the decoder
     * self-contained just like xmlSecKWDes3Decode() */
    if(inSize > XMLSEC_KW_RFC3394_MAX_BLOB_SIZE) {
        xmlSecInvalidSizeMoreThanError("Input data", inSize, XMLSEC_KW_RFC3394_MAX_BLOB_SIZE,
            xmlSecTransformGetName(transform));
        return(-1);
    }
    xmlSecAssert2((inSize % XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE) == 0, -1);

    /* copy input (memmove because the input and output buffers might overlap) */
    memmove(out, in, inSize);

    NN = (inSize / XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE) - 1;
    if(NN == 1) {
        outWritten2 = 0;
        ret = kwRfc3394Id->decrypt(transform, out, inSize,
            out, outSize, &outWritten2);
        if(ret < 0) {
            xmlSecInternalError("kwRfc3394Id->decrypt", xmlSecTransformGetName(transform));
            /* wipe the partially unwrapped data from the output buffer before returning */
            xmlSecMemCleanse(out, inSize);
            return(-1);
        }
        if(outWritten2 != XMLSEC_KW_RFC3394_BLOCK_SIZE) {
            xmlSecInvalidSizeError("kwRfc3394Id->decrypt", outWritten2,
                XMLSEC_KW_RFC3394_BLOCK_SIZE, xmlSecTransformGetName(transform));
            /* wipe the partially unwrapped data from the output buffer before returning */
            xmlSecMemCleanse(out, inSize);
            return(-1);
        }
    } else {
        for(jj = 6; jj > 0; --jj) {
            for(ii = NN; ii > 0; --ii) {
                tt = ii + ((jj - 1) * NN);
                p = out + ii * 8;

                memcpy(block, out, 8);
                memcpy(block + 8, p, 8);
                xmlSecKWRfc3394XorCounter(block, tt);

                outWritten2 = 0;
                ret = kwRfc3394Id->decrypt(transform, block, sizeof(block),
                    block, sizeof(block), &outWritten2);
                if(ret < 0) {
                    xmlSecInternalError("kwRfc3394Id->decrypt", xmlSecTransformGetName(transform));
                    /* wipe the partially unwrapped data from the output buffer before returning */
                    xmlSecMemCleanse(out, inSize);
                    /* wipe the local temporary block before returning */
                    xmlSecMemCleanse(block, sizeof(block));
                    return(-1);
                }
                if(outWritten2 != XMLSEC_KW_RFC3394_BLOCK_SIZE) {
                    xmlSecInvalidSizeError("kwRfc3394Id->decrypt", outWritten2,
                        XMLSEC_KW_RFC3394_BLOCK_SIZE, xmlSecTransformGetName(transform));
                    /* wipe the partially unwrapped data from the output buffer before returning */
                    xmlSecMemCleanse(out, inSize);
                    /* wipe the local temporary block before returning */
                    xmlSecMemCleanse(block, sizeof(block));
                    return(-1);
                }
                memcpy(out, block, 8);
                memcpy(p, block + 8, 8);
            }
        }
    }
    /* wipe the local temporary block used during unwrapping; the unwrapped
     * key itself is delivered in the output buffer; the cleanse is intentionally
     * unconditional because the NN == 1 path never writes @p block and
     * xmlSecMemCleanse() only writes */
    xmlSecMemCleanse(block, sizeof(block));

    /* check the output */
    ret = xmlSecMemEqual(xmlSecKWRfc3394MagicBlock, out, XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE);
    if(ret < 0) {
        xmlSecInternalError("xmlSecMemEqual", xmlSecTransformGetName(transform));
        /* wipe the unvalidated key candidate from the output buffer before returning */
        xmlSecMemCleanse(out, inSize);
        return(-1);
    }
    if(ret == 0) {
        xmlSecInvalidDataError("bad magic block", xmlSecTransformGetName(transform));
        /* wipe the unvalidated key candidate from the output buffer before returning */
        xmlSecMemCleanse(out, inSize);
        return(-1);
    }

    /* get rid of magic block */
    memmove(out, out + XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE, inSize - XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE);
    /* wipe the old key block tail left in place by the memmove above; it sits
     * past the delivered key size */
    xmlSecMemCleanse(out + inSize - XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE, XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE);
    (*outWritten) = inSize - XMLSEC_KW_RFC3394_DATA_BLOCK_SIZE;
    return(0);
}

#endif /* !XMLSEC_NO_AES || !XMLSEC_NO_CAMELLIA */

#else /* !defined(XMLSEC_NO_DES) || !defined(XMLSEC_NO_AES) || !defined(XMLSEC_NO_CAMELLIA) */

/* ISO C forbids an empty translation unit */
typedef int make_iso_compilers_happy;

#endif /* !defined(XMLSEC_NO_DES) || !defined(XMLSEC_NO_AES) || !defined(XMLSEC_NO_CAMELLIA) */
