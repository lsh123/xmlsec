/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_gcrypt_crypto
 * @brief ASN1 support functions for GCrypt.
 */
#include "globals.h"

#include <string.h>

#include <gcrypt.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/keys.h>
#include <xmlsec/errors.h>
#include <xmlsec/private.h>

#include <xmlsec/gcrypt/crypto.h>

#include "asn1.h"
#include "../cast_helpers.h"

/******************************************************************************
 *
 * ASN.1 parser is taken from GCrypt tests
 *
 *****************************************************************************/

/* ASN.1 classes.  */
enum
{
  UNIVERSAL = 0,
  APPLICATION = 1,
  ASNCONTEXT = 2,
  PRIVATE = 3
};


/* ASN.1 tags.  */
enum
{
  TAG_NONE = 0,
  TAG_BOOLEAN = 1,
  TAG_INTEGER = 2,
  TAG_BIT_STRING = 3,
  TAG_OCTET_STRING = 4,
  TAG_NULL = 5,
  TAG_OBJECT_ID = 6,
  TAG_OBJECT_DESCRIPTOR = 7,
  TAG_EXTERNAL = 8,
  TAG_REAL = 9,
  TAG_ENUMERATED = 10,
  TAG_EMBEDDED_PDV = 11,
  TAG_UTF8_STRING = 12,
  TAG_RELATIVE_OID = 13,
  TAG_SEQUENCE = 16,
  TAG_SET = 17,
  TAG_NUMERIC_STRING = 18,
  TAG_PRINTABLE_STRING = 19,
  TAG_TELETEX_STRING = 20,
  TAG_VIDEOTEX_STRING = 21,
  TAG_IA5_STRING = 22,
  TAG_UTC_TIME = 23,
  TAG_GENERALIZED_TIME = 24,
  TAG_GRAPHIC_STRING = 25,
  TAG_VISIBLE_STRING = 26,
  TAG_GENERAL_STRING = 27,
  TAG_UNIVERSAL_STRING = 28,
  TAG_CHARACTER_STRING = 29,
  TAG_BMP_STRING = 30
};

/* ASN.1 Parser object.  */
struct tag_info
{
  int class;             /* Object class.  */
  unsigned long tag;     /* The tag of the object.  */
  unsigned long length;  /* Length of the values.  */
  unsigned int ndef:1;   /* The object has an indefinite length.  */
  unsigned int cons:1;   /* This is a constructed object.  */
};

/* Parse the buffer at the address BUFFER which consists of the number
   of octets as stored at BUFLEN.  Return the tag and the length part
   from the TLV triplet.  Update BUFFER and BUFLEN on success.  Checks
   that the encoded length does not exhaust the length of the provided
   buffer. */
static int
xmlSecGCryptAsn1ParseTag (xmlSecByte const **buffer, unsigned long *buflen, struct tag_info *ti)
{
    unsigned long c;
    unsigned long tag;
    const xmlSecByte *buf;
    unsigned long length;

    xmlSecAssert2(buffer != NULL, -1);
    xmlSecAssert2((*buffer) != NULL, -1);
    xmlSecAssert2(buflen != NULL, -1);
    xmlSecAssert2(ti != NULL, -1);

    /* initialize */
    buf = *buffer;
    length = *buflen;

    ti->length = 0;
    ti->ndef = 0;

    /* Get the tag */
    if (length == 0) {
        return(-1); /* Premature EOF.  */
    }
    c = *buf++;
    length--;

    ti->class = (c & 0xc0) >> 6;
    ti->cons  = !!(c & 0x20);
    tag       = (c & 0x1f);

    if (tag == 0x1f) {
        tag = 0;
        int num_tag_bytes = 0;
        do {
            /* Bound the number of continuation bytes to reject absurdly long
             * tags (a sanity/DoS limit). Left-shifting an unsigned value is
             * well defined in C — the result wraps modulo 2^N — so this is not
             * a guard against undefined behavior. */
            if(num_tag_bytes >= 4) {
                return(-1); /* Tag too long. */
            }
            tag <<= 7;
            if (length == 0) {
                return(-1); /* Premature EOF.  */
            }
            c = *buf++;
            length--;
            /* DER requires minimal tag encoding: the first continuation byte
             * must not have its 7 value bits all zero (rejects e.g. 0x00 ...). */
            if((num_tag_bytes == 0) && ((c & 0x7f) == 0)) {
                return(-1); /* Invalid tag encoding. */
            }
            tag |= (c & 0x7f);
            num_tag_bytes++;
        } while ( (c & 0x80) );
        /* DER requires minimal tag encoding: the tag value must not fit in
         * the initial 5 bits (rejects e.g. 0x3f 0x02); tag number 31 (0x1f)
         * is the smallest value that requires the high form, so it is valid. */
        if(tag < 0x1f) {
            return(-1); /* Invalid tag encoding. */
        }
    }
    ti->tag = tag;

    /* Get the length */
    if(length == 0) {
        return -1; /* Premature EOF. */
    }
    c = *buf++;
    length--;

    if ( !(c & 0x80) ) {
        ti->length = c;
    } else if (c == 0x80) {
        ti->ndef = 1;
    } else {
        unsigned long len = 0;
        int count = c & 0x7f;

        /* DER requires minimal length encoding; more than 4 length bytes is not
         * needed for any real data (4 bytes cover up to 32 bits). Left-shifting
         * an unsigned value is well defined in C, so this is a sanity limit on
         * the length encoding, not a guard against undefined behavior. */
        if(count > 4) {
            return -1; /* Invalid length encoding. */
        }

        if (length == 0) {
            return -1; /* Premature EOF.  */
        }
        len = *buf++; length--;
        /* DER requires minimal length encoding: the first length byte must be
         * non-zero, and a single length byte is only allowed when the value
         * does not fit in the short form. */
        if((len == 0) || ((count == 1) && (len < 0x80))) {
            return -1; /* Invalid length encoding. */
        }
        for(count--; count; count--) {
            len <<= 8;
            if (length == 0) {
                return -1; /* Premature EOF.  */
            }
            c = *buf++; length--;
            len |= (c & 0xff);
        }
        ti->length = len;
    }

    if (ti->class == UNIVERSAL && !ti->tag) {
        ti->length = 0;
    }

    if (ti->length > length) {
        return(-1); /* Data larger than buffer.  */
    }

    /* done */
    *buffer = buf;
    *buflen = length;
    return(0);
}

#define XMLSEC_GCRYPT_ASN1_MAX_OBJECT_ID_SIZE    32
#define XMLSEC_GCRYPT_ASN1_MAX_RECURSION_LEVEL   4
typedef struct _xmlSecGCryptAsn1ObjectId {
    xmlSecByte data[XMLSEC_GCRYPT_ASN1_MAX_OBJECT_ID_SIZE];
    xmlSecSize length;
} xmlSecGCryptAsn1ObjectId;

typedef struct _xmlSecGCryptAsn1EcObjectIdToCurve {
    char curve[20];
    xmlSecGCryptAsn1ObjectId objectId;
} xmlSecGCryptAsn1EcObjectIdToCurve;

static const xmlSecGCryptAsn1EcObjectIdToCurve g_xmlSecGCryptAsn1EcObjectIdToCurves[] = {
    { "prime192v1",      { { 0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x01 }, 8 } }, /* OBJ_X9_62_prime192v1 (1.2.840.10045.3.1.1) */
    { "secp224r1",       { { 0x2B,0x81,0x04,0x00,0x21 }, 5 } },                /* OBJ_secp224r1 (1.3.132.0.33) */
    { "prime256v1",      { { 0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x07 }, 8 } }, /* OBJ_X9_62_prime256v1 (1.2.840.10045.3.1.7) */
    { "secp384r1",       { { 0x2B,0x81,0x04,0x00,0x22 }, 5 } },                /* OBJ_secp384r1 (1.3.132.0.34) */
    { "secp521r1",       { { 0x2B,0x81,0x04,0x00,0x23 }, 5 } },                /* OBJ_secp521r1 (1.3.132.0.35) */
    { "brainpoolP160r1", { { 0x2B,0x24,0x03,0x03,0x02,0x08,0x01,0x01,0x01 }, 9 } }, /* OBJ_brainpoolP160r1 (1.3.36.3.3.2.8.1.1.1) */
    { "brainpoolP192r1", { { 0x2B,0x24,0x03,0x03,0x02,0x08,0x01,0x01,0x03 }, 9 } }, /* OBJ_brainpoolP192r1 (1.3.36.3.3.2.8.1.1.3) */
    { "brainpoolP224r1", { { 0x2B,0x24,0x03,0x03,0x02,0x08,0x01,0x01,0x05 }, 9 } }, /* OBJ_brainpoolP224r1 (1.3.36.3.3.2.8.1.1.5) */
    { "brainpoolP256r1", { { 0x2B,0x24,0x03,0x03,0x02,0x08,0x01,0x01,0x07 }, 9 } }, /* OBJ_brainpoolP256r1 (1.3.36.3.3.2.8.1.1.7) */
    { "brainpoolP320r1", { { 0x2B,0x24,0x03,0x03,0x02,0x08,0x01,0x01,0x09 }, 9 } }, /* OBJ_brainpoolP320r1 (1.3.36.3.3.2.8.1.1.9) */
    { "brainpoolP384r1", { { 0x2B,0x24,0x03,0x03,0x02,0x08,0x01,0x01,0x0B }, 9 } }, /* OBJ_brainpoolP384r1 (1.3.36.3.3.2.8.1.1.11) */
    { "brainpoolP512r1", { { 0x2B,0x24,0x03,0x03,0x02,0x08,0x01,0x01,0x0D }, 9 } }, /* OBJ_brainpoolP512r1 (1.3.36.3.3.2.8.1.1.13) */
    /* libgcrypt added the secp256k1 curve only in 1.6.1, while xmlsec supports
       libgcrypt >= 1.5.0 (GCRYPT_MIN_VERSION, see configure.ac), so on older
       libgcrypt the OID is treated as unknown and the key is cleanly rejected
       at load time; on libgcrypt >= 1.6.1 the behavior is unchanged */
#if GCRYPT_VERSION_NUMBER >= 0x010601
    { "secp256k1",       { { 0x2B,0x81,0x04,0x00,0x0A }, 5 } },                /* OBJ_secp256k1 (1.3.132.0.10) */
#endif /* GCRYPT_VERSION_NUMBER >= 0x010601 */
};

static const char*
xmlSecGCryptAsn1GetCurveFromObjectId(xmlSecGCryptAsn1ObjectId objectid) {
    int size = sizeof(g_xmlSecGCryptAsn1EcObjectIdToCurves) / sizeof(g_xmlSecGCryptAsn1EcObjectIdToCurves[0]);
    int ii;
    for(ii = 0; ii < size; ++ii) {
        if((objectid.length == g_xmlSecGCryptAsn1EcObjectIdToCurves[ii].objectId.length) && (memcmp(objectid.data, g_xmlSecGCryptAsn1EcObjectIdToCurves[ii].objectId.data, objectid.length) == 0)) {
            return(g_xmlSecGCryptAsn1EcObjectIdToCurves[ii].curve);
        }
    }
    return(NULL);
}

static int
xmlSecGCryptAsn1IsECKey(xmlSecGCryptAsn1ObjectId * objectids, xmlSecSize objectids_num) {
    const char* ecCurve = NULL;
    xmlSecAssert2(objectids != NULL, 0);

    /* EC key should have the curve object id */
    for(xmlSecSize ii = 0; (ii < objectids_num) && (ecCurve == NULL); ++ii) {
        ecCurve = xmlSecGCryptAsn1GetCurveFromObjectId(objectids[ii]);
    }
    return(ecCurve != NULL ? 1 : 0);
}


static int
xmlSecGCryptAsn1ParseIntegerSequence(
    int level,
    xmlSecByte const **buffer, xmlSecSize * buflen,
    gcry_mpi_t * integers, xmlSecSize integers_size, xmlSecSize * integers_out_size,
    unsigned long * integers_tags,
    xmlSecGCryptAsn1ObjectId * objectids, xmlSecSize objectids_size, xmlSecSize * objectids_out_size
) {
    const xmlSecByte *buf;
    unsigned long length;
    struct tag_info ti;
    gcry_error_t err;
    int idx = 0;
    int ret;

    xmlSecAssert2(buffer != NULL, -1);
    xmlSecAssert2((*buffer) != NULL, -1);
    xmlSecAssert2(buflen != NULL, -1);
    xmlSecAssert2(integers != NULL, -1);
    xmlSecAssert2(integers_size > 0, -1);
    xmlSecAssert2(integers_out_size != NULL, -1);
    xmlSecAssert2(integers_tags != NULL, -1);
    xmlSecAssert2(objectids != NULL, -1);
    xmlSecAssert2(objectids_size > 0, -1);
    xmlSecAssert2(objectids_out_size != NULL, -1);
    xmlSecAssert2(level >= 0, -1);

    if(level > XMLSEC_GCRYPT_ASN1_MAX_RECURSION_LEVEL) {
        xmlSecInternalError2("xmlSecGCryptAsn1ParseIntegerSequence", NULL,
            "recursion level exceeded: level=%d", level);
        return(-1);
    }

    /* initialize */
    buf = *buffer;
    XMLSEC_SAFE_CAST_SIZE_TO_ULONG((*buflen), length, return(-1), NULL);

    /* read SEQUENCE */
    memset(&ti, 0, sizeof(ti));

    if(level == 0) {
        ret = xmlSecGCryptAsn1ParseTag (&buf, &length, &ti);
        if((ret != 0)  || (ti.tag != TAG_SEQUENCE) || ti.class || !ti.cons || ti.ndef) {
            xmlSecInternalError2("xmlSecGCryptAsn1ParseTag", NULL,
                "TAG_SEQUENCE is expected: tag=%lu", ti.tag);
            return(-1);
        }

        /* The top-level SEQUENCE must consume the entire buffer: any bytes
         * left after its declared content are rejected instead of being
         * parsed as extra TLVs (which could change the guessed key type or
         * the key built from the parsed values). */
        if(length != ti.length) {
            xmlSecInternalError3("xmlSecGCryptAsn1ParseIntegerSequence", NULL,
                "trailing data after the top-level SEQUENCE: sequence_len=%lu, remaining=%lu", ti.length, length);
            return(-1);
        }
    }

    /* read sequence */
    for (idx = 0;  (length > 0); idx++) {
        memset(&ti, 0, sizeof(ti));
        ret = xmlSecGCryptAsn1ParseTag (&buf, &length, &ti);
        if((ret != 0) || (ti.ndef != 0)) {
            xmlSecInternalError2("xmlSecGCryptAsn1ParseTag", NULL, "index=%d", idx);
            return(-1);
        }

        if(ti.cons != 0) {
            const xmlSecByte* buf2 = buf;
            xmlSecSize buf2len;

            XMLSEC_SAFE_CAST_ULONG_TO_SIZE(ti.length, buf2len, return(-1), NULL);
            ret = xmlSecGCryptAsn1ParseIntegerSequence(
                    level + 1, &buf2, &buf2len,
                    integers, integers_size, integers_out_size,
                    integers_tags,
                    objectids, objectids_size, objectids_out_size);
            if(ret != 0) {
                xmlSecInternalError3("xmlSecGCryptAsn1ParseIntegerSequence", NULL, "level=%d, index=%d", level, idx);
                return(-1);
            }
        } else {
            switch(ti.tag) {
                case TAG_BIT_STRING:
                case TAG_INTEGER:
                case TAG_OCTET_STRING:
                    if((*integers_out_size) >= integers_size) {
                        xmlSecInternalError2("xmlSecGCryptAsn1ParseIntegerSequence", NULL, "sequence too long, integers_size=" XMLSEC_SIZE_FMT, integers_size);
                        return(-1);
                    }

                    const xmlSecByte* value = buf;
                    unsigned long value_len = ti.length;

                    /* A DSA public key (SubjectPublicKeyInfo) wraps the public value (y) in a
                     * BIT STRING that contains an INTEGER: <unused-bits byte><INTEGER y>. Skip the
                     * unused-bits byte and the INTEGER tag/length header to reach the value. EC keys
                     * also use BIT_STRING but their content is the raw point encoding preceded by
                     * an unused-bits octet, handled below. */
                    if((ti.tag == TAG_BIT_STRING) && (xmlSecGCryptAsn1IsECKey(objectids, *objectids_out_size) == 0)) {
                        const xmlSecByte* p = buf;
                        unsigned long remaining = ti.length;

                        /* skip the unused-bits byte; it must be 0, the
                           same check as in the EC branch below */
                        if(remaining < 1) {
                            xmlSecInternalError2("xmlSecGCryptAsn1ParseIntegerSequence", NULL, "invalid DSA key BIT STRING: too short to contain an unused-bits byte, len=%lu", ti.length);
                            return(-1);
                        }
                        if(*p != 0) {
                            xmlSecInternalError2("xmlSecGCryptAsn1ParseIntegerSequence", NULL, "invalid DSA key BIT STRING: the unused-bits byte must be 0, len=%lu", ti.length);
                            return(-1);
                        }
                        p++; remaining--;

                        /* expect an INTEGER tag */
                        if((remaining < 1) || (*p != TAG_INTEGER)) {
                            if((remaining >= 1) && (*p == 0x30)) {
                                /* a SEQUENCE inside the BIT STRING indicates an
                                   unsupported key format, e.g. an RSA key in
                                   SPKI/SubjectPublicKeyInfo form; only the
                                   traditional (PKCS#1) RSA formats are supported */
                                xmlSecInvalidDataError("unsupported key format: a SEQUENCE was found inside a BIT STRING (e.g. an RSA key in SPKI/SubjectPublicKeyInfo form); use the traditional PKCS#1 format instead", NULL);
                            } else if((remaining >= 1) && ((*p == 0x04) || (*p == 0x03))) {
                                if((*objectids_out_size) > 0) {
                                    /* at least one OID was seen (e.g. the
                                       ecPublicKey algorithm OID), but none
                                       of them is a supported curve OID:
                                       either the curve OID is missing or
                                       it is not in the list of supported
                                       curves */
                                    xmlSecInvalidDataError("EC key curve OID is missing or not supported (the namedCurve OID in the [0] ECParameters field is missing or is not in the list of supported curves); the key cannot be loaded", NULL);
                                } else {
                                    /* the EC point prefixes (0x04 uncompressed,
                                       0x03 or 0x02 compressed; 0x03 is also the
                                       BIT STRING tag value but here it is data,
                                       not a tag; 0x02 is never seen here since
                                       it equals TAG_INTEGER and is parsed as an
                                       INTEGER instead) indicate an EC key without
                                       a curve OID: this branch is only reached
                                       when no EC curve OID was seen, so the
                                       namedCurve OID (normally carried in the
                                       [0] ECParameters field of an
                                       ECPrivateKey) is missing and the key
                                       cannot be loaded without it */
                                    xmlSecInvalidDataError("EC key is missing the curve OID (the namedCurve OID in the [0] ECParameters field of an ECPrivateKey); the key cannot be loaded without it", NULL);
                                }
                            } else {
                                xmlSecInternalError2("xmlSecGCryptAsn1ParseIntegerSequence", NULL, "INTEGER expected inside BIT STRING, remaining=%lu", remaining);
                            }
                            return(-1);
                        }
                        p++; remaining--;

                        /* INTEGER must contain at least one length byte. */
                        if(remaining < 1) {
                            xmlSecInternalError2("xmlSecGCryptAsn1ParseIntegerSequence", NULL, "missing INTEGER length inside BIT STRING, remaining=%lu", remaining);
                            return(-1);
                        }

                        /* parse the INTEGER length (short or long form) */
                        unsigned long int_len = 0;
                        if(*p < 0x80) {
                            int_len = *p;
                            p++; remaining--;
                        } else {
                            unsigned int num_len_bytes = *p & 0x7f;
                            if((num_len_bytes == 0) || (num_len_bytes > 4) || (remaining < (1 + num_len_bytes))) {
                                xmlSecInternalError2("xmlSecGCryptAsn1ParseIntegerSequence", NULL, "invalid INTEGER length inside BIT STRING, len_bytes=%u", num_len_bytes);
                                return(-1);
                            }
                            p++; remaining--;
                            int_len = *p & 0xff;
                            /* DER requires minimal length encoding: the first
                             * length byte must be non-zero, and a single
                             * length byte is only allowed when the value
                             * does not fit in the short form (the same
                             * checks as in xmlSecGCryptAsn1ParseTag) */
                            if((int_len == 0) || ((num_len_bytes == 1) && (int_len < 0x80))) {
                                xmlSecInternalError2("xmlSecGCryptAsn1ParseIntegerSequence", NULL, "non-minimal INTEGER length inside BIT STRING, first_len_byte=%lu", int_len);
                                return(-1);
                            }
                            p++; remaining--;
                            for(unsigned int ii = 1; ii < num_len_bytes; ++ii) {
                                int_len = (int_len << 8) | (*p & 0xff);
                                p++; remaining--;
                            }
                        }

                        /* DER requires the INTEGER to consume the whole BIT STRING
                         * content; both a value larger than the content and trailing
                         * bytes after the value are rejected */
                        if(int_len != remaining) {
                            xmlSecInternalError3("xmlSecGCryptAsn1ParseIntegerSequence", NULL, "INTEGER does not consume the whole BIT STRING content, int_len=%lu, remaining=%lu", int_len, remaining);
                            return(-1);
                        }
                        value = p;
                        value_len = int_len;
                    } else if(ti.tag == TAG_BIT_STRING) {
                        /* EC key: the BIT STRING content is the raw point encoding,
                           preceded by an unused-bits octet, which must be 0;
                           at least one point byte must follow the octet */
                        if((ti.length < 2) || (buf[0] != 0)) {
                            xmlSecInternalError2("xmlSecGCryptAsn1ParseIntegerSequence", NULL, "invalid EC key BIT STRING, len=%lu", ti.length);
                            return(-1);
                        }
                        value = buf + 1;
                        value_len = ti.length - 1;
                    }

                    /* libgcrypt accepts a zero-length GCRYMPI_FMT_USG buffer and returns
                       a zero MPI; reject empty values instead of building a key with
                       zero-valued components (all-zero values are rejected after the
                       parse in xmlSecGCryptParseDer, which knows the key type) */
                    if(value_len == 0) {
                        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_DATA, NULL,
                            "empty value (len=0) in key data (tag=0x%02x)", (unsigned int)ti.tag);
                        return(-1);
                    }

                    err = gcry_mpi_scan(&(integers[(*integers_out_size)]), GCRYMPI_FMT_USG, value, value_len, NULL);
                    if((err != GPG_ERR_NO_ERROR) || (integers[(*integers_out_size)] == NULL)) {
                        xmlSecGCryptError("gcry_mpi_scan", err, NULL);
                        return(-1);
                    }
                    /* record the tag of the TLV that carried the value: the
                       key type checks below need to tell a public point
                       (BIT STRING) apart from a version field or a private
                       scalar (INTEGER / OCTET STRING) */
                    integers_tags[(*integers_out_size)] = ti.tag;
                    ++(*integers_out_size);
                    break;

                case TAG_OBJECT_ID:
                    if((*objectids_out_size) >= objectids_size) {
                        xmlSecInternalError2("xmlSecGCryptAsn1ParseIntegerSequence", NULL, "sequence too long, objectids_size=" XMLSEC_SIZE_FMT, objectids_size);
                        return(-1);
                    }
                    if(ti.length == 0) {
                        xmlSecInternalError2("xmlSecGCryptAsn1ParseIntegerSequence", NULL, "zero-length object id (invalid DER), len=%lu", ti.length);
                        return(-1);
                    }
                    if(ti.length > XMLSEC_GCRYPT_ASN1_MAX_OBJECT_ID_SIZE) {
                        xmlSecInternalError2("xmlSecGCryptAsn1ParseIntegerSequence", NULL, "object id too long, len=%lu", ti.length);
                        return(-1);
                    }
                    memcpy(objectids[(*objectids_out_size)].data, buf, ti.length);
                    objectids[(*objectids_out_size)].length = ti.length;
                    ++(*objectids_out_size);
                    break;

                case TAG_NULL:
                    /* do nothing */
                    break;

                default:
                    xmlSecInternalError3("xmlSecGCryptAsn1ParseIntegerSequence", NULL,
                        "unexpected ASN1 tag=%lu at index=%d", ti.tag, idx);
                    return(-1);
            }
        }

        buf += ti.length;
        length -= ti.length;
    }

    /* done */
    *buffer = buf;
    XMLSEC_SAFE_CAST_ULONG_TO_SIZE(length, (*buflen), return(-1), NULL);
    return(0);
}

/* expected number of integers for various keys */
#define XMLSEC_GCRYPT_ASN1_DSA_PUB_NUM          4U
#define XMLSEC_GCRYPT_ASN1_DSA_PRIV_NUM         6U

#define XMLSEC_GCRYPT_ASN1_ECDSA_PUB_NUM        1U
#define XMLSEC_GCRYPT_ASN1_ECDSA_PRIV_NUM       3U

#define XMLSEC_GCRYPT_ASN1_RSA_PUB_NUM          2U
#define XMLSEC_GCRYPT_ASN1_RSA_PRIV_NUM         9U

static enum xmlSecGCryptDerKeyType
xmlSecGCryptAsn1GuessKeyType(
    gcry_mpi_t * integers, xmlSecSize integers_num,
    xmlSecGCryptAsn1ObjectId * objectids, xmlSecSize objectids_num
) {
    xmlSecAssert2(integers != NULL, xmlSecGCryptDerKeyTypeAuto);
    xmlSecAssert2(objectids != NULL, xmlSecGCryptDerKeyTypeAuto);

    /* EC key should have the curve object id */
#ifndef XMLSEC_NO_EC
    if(xmlSecGCryptAsn1IsECKey(objectids, objectids_num) != 0) {
        if(integers_num > XMLSEC_GCRYPT_ASN1_ECDSA_PUB_NUM) {
            /* 2 or more integers: a private key (version + d, with or without the
             * optional [1] publicKey). A public key has exactly one integer (q). */
            return(xmlSecGCryptDerKeyTypePrivateEc);
        } else if(integers_num >= XMLSEC_GCRYPT_ASN1_ECDSA_PUB_NUM) {
            /* a single integer may be the public point q of an SPKI public key;
             * the Public EC case below rejects it when the integer is not a
             * BIT STRING (e.g. an EC private key missing its version field) */
            return(xmlSecGCryptDerKeyTypePublicEc);
        } else {
            return(xmlSecGCryptDerKeyTypeAuto);
        }
    }
#else
    /* EC keys are not recognized in this build (see the note below), so the
     * object id count is not used */
    XMLSEC_UNREFERENCED(objectids_num);
#endif /* XMLSEC_NO_EC */

    /* try other keys */
    /* Note: this guessing is inherently heuristic. An RSA public key is only
     * recognized when the first integer (the modulus) is at least 512 bits long;
     * a 2-integer key with a small first integer (for example, an EC private key
     * missing both its curve OID and its optional public point, which flattens to
     * version + d) is not treated as an RSA key and is rejected with a
     * "number of parameters" error below instead of a garbage key being built.
     * Key types disabled in this build via XMLSEC_NO_DSA, XMLSEC_NO_RSA or
     * XMLSEC_NO_EC are not guessed (their cases in the switch below and in
     * xmlSecGCryptParseDer are compiled out), so a key of a disabled algorithm
     * is reported as an unknown key shape instead of hitting an
     * "unsupported key type" error for a valid enum value. */
    switch(integers_num) {
#ifndef XMLSEC_NO_DSA
    case XMLSEC_GCRYPT_ASN1_DSA_PUB_NUM:
        return(xmlSecGCryptDerKeyTypePublicDsa);
    case XMLSEC_GCRYPT_ASN1_DSA_PRIV_NUM:
        return(xmlSecGCryptDerKeyTypePrivateDsa);
#endif /* XMLSEC_NO_DSA */

#ifndef XMLSEC_NO_RSA
    case XMLSEC_GCRYPT_ASN1_RSA_PUB_NUM:
        /* a real RSA modulus is at least 512 bits long; 512 is a heuristic
           threshold (libgcrypt itself accepts smaller moduli), used to tell a
           valid RSAPublicKey apart from other 2-integer shapes, e.g. an EC
           private key (version + d) missing its curve OID */
        if(gcry_mpi_get_nbits(integers[0]) >= 512) {
            return(xmlSecGCryptDerKeyTypePublicRsa);
        }
        return(xmlSecGCryptDerKeyTypeAuto);
    case XMLSEC_GCRYPT_ASN1_RSA_PRIV_NUM:
        return(xmlSecGCryptDerKeyTypePrivateRsa);
#endif /* XMLSEC_NO_RSA */
    default:
        return(xmlSecGCryptDerKeyTypeAuto);
    }
}

/**
 * @brief Parses a DER-encoded public or private key.
 * @details Supported formats are PKCS#1 RSAPrivateKey/RSAPublicKey, traditional DSAPrivateKey, traditional ECPrivateKey, and SPKI DSA/EC public keys. PKCS#8-wrapped private keys (the standard output of "openssl pkey -outform DER") are not supported and are rejected with an error; use one of the traditional formats above instead.
 * @param der the DER-encoded key data.
 * @param derlen the size of the DER-encoded key data.
 * @param type the expected key type, or xmlSecGCryptDerKeyTypeAuto to guess it from the data.
 * @return pointer to the key data or NULL if an error occurs.
 */
xmlSecKeyDataPtr
xmlSecGCryptParseDer(
    const xmlSecByte * der,
    xmlSecSize derlen,
    enum xmlSecGCryptDerKeyType type
) {
    xmlSecKeyDataPtr key_data = NULL;
    gcry_sexp_t s_pub_key = NULL;
    gcry_sexp_t s_priv_key = NULL;
#if !defined(XMLSEC_NO_DSA) || !defined(XMLSEC_NO_RSA) || !defined(XMLSEC_NO_EC)
    /* at least one key algorithm is enabled and its case below uses err */
    gcry_error_t err;
#endif /* !defined(XMLSEC_NO_DSA) || !defined(XMLSEC_NO_RSA) || !defined(XMLSEC_NO_EC) */
    gcry_mpi_t integers[20];
    xmlSecSize integers_num = 0;
    unsigned long integers_tags[20];
    xmlSecGCryptAsn1ObjectId objectids[20];
    xmlSecSize objectids_num = 0;
    xmlSecSize first_component;
    xmlSecSize jj;
    unsigned int idx;
#ifndef XMLSEC_NO_EC
    const char* ecCurve = NULL;
#endif /* XMLSEC_NO_EC */
    int ret;

    xmlSecAssert2(der != NULL, NULL);
    xmlSecAssert2(derlen > 0, NULL);

    /* Parse the ASN.1 structure.  */
    memset(&integers, 0, sizeof(integers));
    memset(&integers_tags, 0, sizeof(integers_tags));
    memset(&objectids, 0, sizeof(objectids));
    ret = xmlSecGCryptAsn1ParseIntegerSequence(
        0, &der, &derlen,
        integers,  sizeof(integers) / sizeof(integers[0]), &integers_num,
        integers_tags,
        objectids,  sizeof(objectids) / sizeof(objectids[0]), &objectids_num
    );
    if(ret < 0) {
        xmlSecInternalError("xmlSecGCryptAsn1ParseIntegerSequence", NULL);
        goto done;
    }

    /* do we need to guess the key type? not robust but the best we can do */
    if(type == xmlSecGCryptDerKeyTypeAuto) {
        type = xmlSecGCryptAsn1GuessKeyType(integers, integers_num, objectids, objectids_num);
        if(type == xmlSecGCryptDerKeyTypeAuto) {
            /* unknown */
            xmlSecInvalidSizeDataError("integers_num", integers_num,
                "the number of parameters matching a key type", NULL);
            goto done;
        }
    }

    /* PKCS#8-wrapped private keys (PrivateKeyInfo) are not supported and would be
     * misparsed into a garbage key: they always flatten to at least two integers
     * starting with version(0) and carry an algorithm object id. For a PKCS#8 RSA
     * key the shape is exactly two integers [version(0), <raw-key blob>], but a
     * PKCS#8 DSA key flattens to more (the DSA parameters p, q, g are collected
     * from the algorithm-params SEQUENCE), so detect any such shape (version(0) +
     * >=1 more integer + an OID present) and fail instead of building a wrong key.
     * No supported traditional format matches this shape: PKCS#1 RSA and
     * traditional DSA keys carry no OIDs; an EC private key does carry the
     * namedCurve OID, but its first integer is version(1), not version(0);
     * a SPKI DSA public key has integers[0]=p (non-zero); and a SPKI EC
     * public key has exactly one integer. */
    if((integers_num >= 2) && (objectids_num >= 1) && (gcry_mpi_get_nbits(integers[0]) == 0)) {
        xmlSecInvalidDataError("PKCS#8 private keys are not supported; use a traditional format (PKCS#1 RSAPrivateKey, DSAPrivateKey, or ECPrivateKey)", NULL);
        goto done;
    }

    /* Reject zero-valued key components: gcry_mpi_scan() scans an all-zero
     * value into a zero MPI and gcry_sexp_build() stores a zero MPI as an
     * empty s-expression element, so such a key would be adopted with empty
     * components and only fail later at key use. The first integer of a
     * private key is the version field (0 for PKCS#1 RSA and traditional DSA,
     * 1 for EC private keys), which is not a key component and is exempt;
     * every integer of a public key is a key component. */
    if(
        (type == xmlSecGCryptDerKeyTypePrivateDsa) ||
        (type == xmlSecGCryptDerKeyTypePrivateRsa) ||
        (type == xmlSecGCryptDerKeyTypePrivateEc)
    ) {
        first_component = 1;
    } else {
        first_component = 0;
    }
    for(jj = first_component; jj < integers_num; ++jj) {
        if(gcry_mpi_cmp_ui(integers[jj], 0) == 0) {
            xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_DATA, NULL,
                "zero value in key data (tag=0x%02x)", (unsigned int)integers_tags[jj]);
            goto done;
        }
    }

    switch(type) {
#ifndef XMLSEC_NO_DSA
    case xmlSecGCryptDerKeyTypePrivateDsa:
        /* check we have enough integers */
        if(integers_num != XMLSEC_GCRYPT_ASN1_DSA_PRIV_NUM) {
            xmlSecInvalidSizeError("Private DSA key params",
                integers_num, (xmlSecSize)XMLSEC_GCRYPT_ASN1_DSA_PRIV_NUM, NULL);
            goto done;
        }

        /* first is always 0, ignore */

        /* The last two integers are the DSA public value y and the private
         * exponent x. The traditional DSA-PrivateKey format (X.9.57 /
         * OpenSSL DSAprivateinfo) fixes their order as p, q, g, y, x, so
         * integers[4] holds y and integers[5] holds x; the S-expression
         * built below expects x first and y second */

        /* Build the S-expressions  */
        /* order in the DER file: p, q, g, y, x */
        err = gcry_sexp_build (&s_priv_key, NULL,
                "(private-key(dsa(p%m)(q%m)(g%m)(x%m)(y%m)))",
                integers[1], integers[2], integers[3], integers[5], integers[4]
        );
        if((err != GPG_ERR_NO_ERROR) || (s_priv_key == NULL)) {
            xmlSecGCryptError("gcry_sexp_build(private-key/dsa)", err, NULL);
            goto done;
        }

        err = gcry_sexp_build (&s_pub_key, NULL,
                "(public-key(dsa(p%m)(q%m)(g%m)(y%m)))",
                integers[1], integers[2], integers[3], integers[4]
        );
        if((err != GPG_ERR_NO_ERROR) || (s_pub_key == NULL)) {
            xmlSecGCryptError("gcry_sexp_build(public-key/dsa)", err, NULL);
            goto done;
        }

        /* construct key and key data */
        key_data = xmlSecKeyDataCreate(xmlSecGCryptKeyDataDsaId);
        if(key_data == NULL) {
            xmlSecInternalError("xmlSecKeyDataCreate(xmlSecGCryptKeyDataDsaId)", NULL);
            goto done;
        }

        ret = xmlSecGCryptKeyDataDsaAdoptKeyPair(key_data, s_pub_key, s_priv_key);
        if(ret < 0) {
            xmlSecInternalError("xmlSecGCryptKeyDataDsaAdoptKeyPair(xmlSecGCryptKeyDataDsaId)", NULL);
            xmlSecKeyDataDestroy(key_data);
            key_data = NULL;
            goto done;
        }
        s_pub_key = NULL; /* owned by key_data now */
        s_priv_key = NULL; /* owned by key_data now */
        break;

    case xmlSecGCryptDerKeyTypePublicDsa:
        /* check we have enough integers */
        if(integers_num != XMLSEC_GCRYPT_ASN1_DSA_PUB_NUM) {
            xmlSecInvalidSizeError("Public DSA key params",
                integers_num, (xmlSecSize)XMLSEC_GCRYPT_ASN1_DSA_PUB_NUM, NULL);
            goto done;
        }

        /* Build the S-expression.  */
        /* order in the DER file: p, q, g, y */
        err = gcry_sexp_build (&s_pub_key, NULL,
                "(public-key(dsa(p%m)(q%m)(g%m)(y%m)))",
                integers[0], integers[1], integers[2], integers[3]
        );
        if((err != GPG_ERR_NO_ERROR) || (s_pub_key == NULL)) {
            xmlSecGCryptError("gcry_sexp_build(public-key/dsa)", err, NULL);
            goto done;
        }

        /* construct key and key data */
        key_data = xmlSecKeyDataCreate(xmlSecGCryptKeyDataDsaId);
        if(key_data == NULL) {
            xmlSecInternalError("xmlSecKeyDataCreate(xmlSecGCryptKeyDataDsaId)", NULL);
            goto done;
        }

        ret = xmlSecGCryptKeyDataDsaAdoptKeyPair(key_data, s_pub_key, NULL);
        if(ret < 0) {
            xmlSecInternalError("xmlSecGCryptKeyDataDsaAdoptKeyPair(xmlSecGCryptKeyDataDsaId)", NULL);
            xmlSecKeyDataDestroy(key_data);
            key_data = NULL;
            goto done;
        }
        s_pub_key = NULL; /* owned by key_data now */
        break;
#endif /* XMLSEC_NO_DSA */

#ifndef XMLSEC_NO_RSA
    case xmlSecGCryptDerKeyTypePrivateRsa:
        /* check we have enough integers */
        if(integers_num < XMLSEC_GCRYPT_ASN1_RSA_PRIV_NUM) {
            xmlSecInvalidSizeLessThanError("Private RSA key params",
                (xmlSecSize)integers_num, (xmlSecSize)XMLSEC_GCRYPT_ASN1_RSA_PRIV_NUM, NULL);
            goto done;
        }

        /* first integer is 0, just skip it */

        /* Build the S-expression.  */
        err = gcry_sexp_build (&s_priv_key, NULL,
                         "(private-key(rsa(n%m)(e%m)(d%m)))",
                         integers[1], integers[2], integers[3]
        );
        if((err != GPG_ERR_NO_ERROR) || (s_priv_key == NULL)) {
            xmlSecGCryptError("gcry_sexp_build(private-key/rsa)", err, NULL);
            goto done;
        }

        err = gcry_sexp_build (&s_pub_key, NULL,
                         "(public-key(rsa(n%m)(e%m)))",
                         integers[1], integers[2]
        );
        if((err != GPG_ERR_NO_ERROR) || (s_pub_key == NULL)) {
            xmlSecGCryptError("gcry_sexp_build(public-key/rsa)", err, NULL);
            goto done;
        }

        /* construct key and key data */
        key_data = xmlSecKeyDataCreate(xmlSecGCryptKeyDataRsaId);
        if(key_data == NULL) {
            xmlSecInternalError("xmlSecKeyDataCreate(xmlSecGCryptKeyDataRsaId)", NULL);
            goto done;
        }

        ret = xmlSecGCryptKeyDataRsaAdoptKeyPair(key_data, s_pub_key, s_priv_key);
        if(ret < 0) {
            xmlSecInternalError("xmlSecGCryptKeyDataRsaAdoptKeyPair(xmlSecGCryptKeyDataRsaId)", NULL);
            xmlSecKeyDataDestroy(key_data);
            key_data = NULL;
            goto done;
        }
        s_pub_key = NULL; /* owned by key_data now */
        s_priv_key = NULL; /* owned by key_data now */
        break;

    case xmlSecGCryptDerKeyTypePublicRsa:
        /* check we have enough integers */
        if(integers_num != XMLSEC_GCRYPT_ASN1_RSA_PUB_NUM) {
            xmlSecInvalidSizeError("Public RSA key params",
                integers_num, (xmlSecSize)XMLSEC_GCRYPT_ASN1_RSA_PUB_NUM, NULL);
            goto done;
        }

        /* Build the S-expression.  */
        err = gcry_sexp_build (&s_pub_key, NULL,
                         "(public-key(rsa(n%m)(e%m)))",
                         integers[0], integers[1]
        );
        if((err != GPG_ERR_NO_ERROR) || (s_pub_key == NULL)) {
            xmlSecGCryptError("gcry_sexp_build(public-key/rsa)", err, NULL);
            goto done;
        }

        /* construct key and key data */
        key_data = xmlSecKeyDataCreate(xmlSecGCryptKeyDataRsaId);
        if(key_data == NULL) {
            xmlSecInternalError("xmlSecKeyDataCreate(xmlSecGCryptKeyDataRsaId)", NULL);
            goto done;
        }

        ret = xmlSecGCryptKeyDataRsaAdoptKeyPair(key_data, s_pub_key, NULL);
        if(ret < 0) {
            xmlSecInternalError("xmlSecGCryptKeyDataRsaAdoptKeyPair(xmlSecGCryptKeyDataRsaId)", NULL);
            xmlSecKeyDataDestroy(key_data);
            key_data = NULL;
            goto done;
        }
        s_pub_key = NULL; /* owned by key_data now */
        break;
#endif /* XMLSEC_NO_RSA */

#ifndef XMLSEC_NO_EC
    case xmlSecGCryptDerKeyTypePrivateEc:
        /* check we have object id and enough integers */
        if(objectids_num < 1U) {
            xmlSecInvalidSizeError("Private EC requires object ID for curve",
                (xmlSecSize)objectids_num, (xmlSecSize)1U, NULL);
            goto done;
        }
        if(integers_num < XMLSEC_GCRYPT_ASN1_ECDSA_PRIV_NUM) {
            if(integers_num == XMLSEC_GCRYPT_ASN1_ECDSA_PRIV_NUM - 1) {
                if(integers_tags[1] == TAG_BIT_STRING) {
                    /* the second integer is the public point q, so the first
                       integer is either the version INTEGER or the private
                       scalar d; the field that is absent is the other one.
                       A conformant version field is always 1 (ecPrivkeyVer1),
                       so an INTEGER with any other value can only be the
                       private scalar (a non-conformant encoding) */
                    if((integers_tags[0] == TAG_INTEGER)
                            && (gcry_mpi_cmp_ui(integers[0], 1) == 0)) {
                        xmlSecInvalidDataError("EC private key is missing the private scalar field; re-encode the key to include the private scalar OCTET STRING", NULL);
                    } else {
                        xmlSecInvalidDataError("EC private key is missing the version field; re-encode the key to include the version INTEGER", NULL);
                    }
                } else {
                    /* two integers (version, d): the optional [1] publicKey
                       field is missing */
                    xmlSecInvalidDataError("EC private key is missing the optional [1] publicKey field; re-encode the key to include the public point", NULL);
                }
            } else {
                xmlSecInvalidSizeLessThanError("Private EC key params",
                    (xmlSecSize)integers_num, (xmlSecSize)XMLSEC_GCRYPT_ASN1_ECDSA_PRIV_NUM, NULL);
            }
            goto done;
        }

        /* first integer is the version field, which must be 1 (ecPrivkeyVer1);
           any other value means the data is not a valid ECPrivateKey and the
           remaining integers cannot be trusted as (d, q) */
        if(gcry_mpi_cmp_ui(integers[0], 1) != 0) {
            xmlSecInvalidDataError("EC private key version must be 1 (ecPrivkeyVer1)", NULL);
            goto done;
        }

        /* in the SEC1 ECPrivateKey encoding the private scalar is an OCTET
           STRING and the optional [1] publicKey field is a BIT STRING; check
           the tags of integers[1] (d) and integers[2] (q) before building the
           S-expression, as the PublicEc case below does for the public point */
        if((integers_tags[1] != TAG_OCTET_STRING) || (integers_tags[2] != TAG_BIT_STRING)) {
            xmlSecInvalidDataError("EC private key fields must be an OCTET STRING (private scalar) followed by a BIT STRING (public point); the key cannot be loaded", NULL);
            goto done;
        }

        /* search through all object ids to find the curve name */
        for(xmlSecSize ii = 0; (ii < objectids_num) && (ecCurve == NULL); ++ii) {
            ecCurve = xmlSecGCryptAsn1GetCurveFromObjectId(objectids[ii]);
        }
        if(ecCurve == NULL) {
            xmlSecInvalidDataError("Unknown EC curve Object ID", NULL);
            goto done;
        }

        /* Build the S-expression.  */
        err = gcry_sexp_build (&s_priv_key, NULL,
            "(private-key (ecdsa"
            " (curve %s)"
            " (d %m)"
            " (q %m)"
            " ))",
            ecCurve, integers[1], integers[2]
        );
        if((err != GPG_ERR_NO_ERROR) || (s_priv_key == NULL)) {
            xmlSecGCryptError("gcry_sexp_build(private-key/ecdsa)", err, NULL);
            goto done;
        }

        err = gcry_sexp_build (&s_pub_key, NULL,
            "(public-key (ecdsa"
            " (curve %s)"
            " (q %m)"
            " ))",
            ecCurve, integers[2]
        );
        if((err != GPG_ERR_NO_ERROR) || (s_pub_key == NULL)) {
            xmlSecGCryptError("gcry_sexp_build(public-key/ecdsa)", err, NULL);
            goto done;
        }

        /* construct key and key data */
        key_data = xmlSecKeyDataCreate(xmlSecGCryptKeyDataEcId);
        if(key_data == NULL) {
            xmlSecInternalError("xmlSecKeyDataCreate(xmlSecGCryptKeyDataEcId)", NULL);
            goto done;
        }

        ret = xmlSecGCryptKeyDataEcAdoptKeyPair(key_data, s_pub_key, s_priv_key);
        if(ret < 0) {
            xmlSecInternalError("xmlSecGCryptKeyDataEcAdoptKeyPair(xmlSecGCryptKeyDataEcId)", NULL);
            xmlSecKeyDataDestroy(key_data);
            key_data = NULL;
            goto done;
        }
        s_pub_key = NULL; /* owned by key_data now */
        s_priv_key = NULL; /* owned by key_data now */
        break;

    case xmlSecGCryptDerKeyTypePublicEc:
        /* check we have object id and enough integers */
        if(objectids_num < 1U) {
            xmlSecInvalidSizeError("Public EC requires object ID for curve",
                (xmlSecSize)objectids_num, (xmlSecSize)1U, NULL);
            goto done;
        }
        /* a public key has exactly one integer (the public point q); any
         * other count means the data is not a public key (e.g. an EC private
         * key, whose last integer would be misparsed as the public point) */
        if(integers_num != XMLSEC_GCRYPT_ASN1_ECDSA_PUB_NUM) {
            xmlSecInvalidSizeError("Public EC key params",
                (xmlSecSize)integers_num, (xmlSecSize)XMLSEC_GCRYPT_ASN1_ECDSA_PUB_NUM, NULL);
            goto done;
        }

        /* the public point must be the BIT STRING value (the SPKI
         * subjectPublicKey field); a single INTEGER or OCTET STRING here is
         * the private scalar d of an EC private key missing its version field
         * (and its optional [1] publicKey field) and must not be treated as
         * the public point, or the private key would leak as a "public key" */
        if(integers_tags[0] != TAG_BIT_STRING) {
            xmlSecInvalidDataError("EC public key point must be a BIT STRING; the data looks like an EC private key missing its version field (and its optional [1] publicKey field); the key cannot be loaded", NULL);
            goto done;
        }

        /* search through all object ids to find the curve name */
        for(xmlSecSize ii = 0; (ii < objectids_num) && (ecCurve == NULL); ++ii) {
            ecCurve = xmlSecGCryptAsn1GetCurveFromObjectId(objectids[ii]);
        }
        if(ecCurve == NULL) {
            xmlSecInvalidDataError("Unknown EC curve Object ID", NULL);
            goto done;
        }

        /* Build the S-expression.  */
        err = gcry_sexp_build (&s_pub_key, NULL,
            "(public-key"
            " (ecdsa"
            " (curve %s)"
            " (q %m)"
            " ))",
            ecCurve, integers[0]
        );
        if((err != GPG_ERR_NO_ERROR) || (s_pub_key == NULL)) {
            xmlSecGCryptError("gcry_sexp_build(public-key/ecdsa)", err, NULL);
            goto done;
        }

        /* construct key and key data */
        key_data = xmlSecKeyDataCreate(xmlSecGCryptKeyDataEcId);
        if(key_data == NULL) {
            xmlSecInternalError("xmlSecKeyDataCreate(xmlSecGCryptKeyDataEcId)", NULL);
            goto done;
        }

        ret = xmlSecGCryptKeyDataEcAdoptKeyPair(key_data, s_pub_key, NULL);
        if(ret < 0) {
            xmlSecInternalError("xmlSecGCryptKeyDataEcAdoptKeyPair(xmlSecGCryptKeyDataEcId)", NULL);
            xmlSecKeyDataDestroy(key_data);
            key_data = NULL;
            goto done;
        }
        s_pub_key = NULL; /* owned by key_data now */
        break;
#endif /* XMLSEC_NO_EC */

    default:
        xmlSecUnsupportedEnumValueError("key_type", type, NULL);
        goto done;
    }

done:
    if(s_priv_key != NULL) {
        gcry_sexp_release(s_priv_key);
    }
    if(s_pub_key != NULL) {
        gcry_sexp_release(s_pub_key);
    }
    for (idx = 0; idx < sizeof(integers) / sizeof(integers[0]); idx++) {
        if(integers[idx] != NULL) {
            gcry_mpi_release (integers[idx]);
        }
    }

    return(key_data);
}
