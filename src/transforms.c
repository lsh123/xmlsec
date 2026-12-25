/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_transforms
 * @brief XMLDsig and XMLEnc transforms.
 * @details The [Transforms Element](http://www.w3.org/TR/xmldsig-core/#sec-Transforms)
 * contains an ordered list of Transform elements; these describe how the signer
 * obtained the data object that was digested.
 * Schema Definition:
 * @code{.xml}
 *  <element name="Transforms" type="ds:TransformsType"/>
 *  <complexType name="TransformsType">
 *    <sequence>
 *      <element ref="ds:Transform" maxOccurs="unbounded"/>
 *    </sequence>
 *   </complexType>
 *  <element name="Transform" type="ds:TransformType"/>
 *  <complexType name="TransformType" mixed="true">
 *    <choice minOccurs="0" maxOccurs="unbounded">
 *      <any namespace="##other" processContents="lax"/>
 *      <!-- (1,1) elements from (0,unbounded) namespaces -->
 *      <element name="XPath" type="string"/>
 *    </choice>
 *    <attribute name="Algorithm" type="anyURI" use="required"/>
 *  </complexType>
 * @endcode
 * DTD:
 * @code{.xml}
 *  <!ELEMENT Transforms (Transform+)>
 *  <!ELEMENT Transform (#PCDATA|XPath %Transform.ANY;)* >
 *  <!ATTLIST Transform Algorithm    CDATA    #REQUIRED >
 *  <!ELEMENT XPath (#PCDATA) >
 * @endcode
 */
#include "globals.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stddef.h>

#include <libxml/tree.h>
#include <libxml/hash.h>
#include <libxml/xpath.h>
#include <libxml/xpointer.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/private/buffer.h>
#include <xmlsec/private/hash_set.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/keysdata.h>
#include <xmlsec/keys.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/transforms.h>
#include <xmlsec/private/base64.h>
#include <xmlsec/io.h>
#include <xmlsec/membuf.h>
#include <xmlsec/parser.h>
#include <xmlsec/errors.h>
#include <xmlsec/private.h>

#include "cast_helpers.h"
#include "io_helpers.h"
#include "transform_helpers.h"
#include "xslt_helpers.h"

#define XMLSEC_TRANSFORM_XPOINTER_TMPL "xpointer(id(\'%s\'))"

/******************************************************************************
 *
 * Global xmlSecTransformIds list functions
 *
 *****************************************************************************/
/* This list holds raw pointers to transform klass structs owned by xmlsec
 * itself and by dynamically loaded crypto backends. When a backend module is
 * unloaded these pointers become dangling. */
static xmlSecPtrList xmlSecAllTransformIds;

#ifndef XMLSEC_TRANSFORM_IDS_HASH_SIZE
#define XMLSEC_TRANSFORM_IDS_HASH_SIZE 32
#endif /* XMLSEC_TRANSFORM_IDS_HASH_SIZE */

/* Lookup index into xmlSecAllTransformIds (see the note above): the list
 * remains the authoritative collection of the registered klasses, the hash
 * only maps a href to the klass in the list, so its payloads are borrowed
 * pointers owned by the klasses themselves and are not freed separately.
 * A href is unique among the registered klasses (see
 * xmlSecTransformIdsRegister()), so each hash entry holds a single klass;
 * the first klass registered for a href keeps the entry. Klasses with no
 * href are not present in the index. */
static xmlHashTablePtr xmlSecTransformIdsByHref;


/**
 * @brief Gets global registered transform klasses list.
 *
 * @return the pointer to list of all registered transform klasses.
 */
xmlSecPtrListPtr
xmlSecTransformIdsGet(void) {
    return(&xmlSecAllTransformIds);
}

/**
 * @brief Initializes the transform klasses.
 * @details Initializes the transform klasses. This function is called from the
 * #xmlSecInit function and the application should not call it directly.
 *
 * @return 0 on success or a negative value if an error occurs (in case of failure,
 * the state of the transform registry is undefined and the application should terminate).
 */
int
xmlSecTransformIdsInit(void) {
    int ret;

    ret = xmlSecPtrListInitialize(xmlSecTransformIdsGet(), xmlSecTransformIdListId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListInitialize(xmlSecTransformIdListId)", NULL);
        return(-1);
    }

    xmlSecTransformIdsByHref = xmlHashCreate(XMLSEC_TRANSFORM_IDS_HASH_SIZE);
    if(xmlSecTransformIdsByHref == NULL) {
        xmlSecInternalError("xmlHashCreate(&xmlSecTransformIdsByHref)", NULL);
        xmlSecPtrListFinalize(xmlSecTransformIdsGet());
        return(-1);
    }

    ret = xmlSecTransformIdsRegisterDefault();
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegisterDefault", NULL);

        /* undo the list and index initialization so that a failed
         * initialization can be retried */
        xmlHashFree(xmlSecTransformIdsByHref, NULL);
        xmlSecTransformIdsByHref = NULL;
        xmlSecPtrListFinalize(xmlSecTransformIdsGet());
        return(-1);
    }

#ifndef XMLSEC_NO_XSLT
    ret = xmlSecTransformXsltInitialize();
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformXsltInitialize", NULL);
        return(-1);
    }
#endif /* XMLSEC_NO_XSLT */

    return(0);
}

/**
 * @brief Shuts down the transform klasses.
 * @details Shuts down the transform klasses. This function is called from the
 * #xmlSecShutdown function and the application should not call it directly.
 */
void
xmlSecTransformIdsShutdown(void) {
#ifndef XMLSEC_NO_XSLT
    xmlSecTransformXsltShutdown();
#endif /* XMLSEC_NO_XSLT */

    /* free the index first, before the list it points into is torn down;
     * a NULL deallocator keeps the payloads (the klasses) owned by the
     * klasses themselves */
    if(xmlSecTransformIdsByHref != NULL) {
        xmlHashFree(xmlSecTransformIdsByHref, NULL);
        xmlSecTransformIdsByHref = NULL;
    }
    xmlSecPtrListFinalize(xmlSecTransformIdsGet());
}

/* Indexes @p id in xmlSecTransformIdsByHref under its href. The href is
 * unique among the registered klasses, so an existing entry (from a klass
 * registered earlier for the same href) is left untouched: the first
 * registered klass keeps the entry, matching the first-match order of a
 * linear scan of the list. Returns 0 on success and a negative value
 * on error. */
static int
xmlSecTransformIdsIndexByHref(xmlSecTransformId id) {
    int ret;

    xmlSecAssert2(id != xmlSecTransformIdUnknown, -1);
    xmlSecAssert2(id->href != NULL, -1);
    xmlSecAssert2(xmlSecTransformIdsByHref != NULL, -1);

    if(xmlHashLookup(xmlSecTransformIdsByHref, id->href) != NULL) {
        return(0);
    }

    ret = xmlHashAddEntry(xmlSecTransformIdsByHref, id->href, (void*)id);
    if(ret < 0) {
        xmlSecXmlError("xmlHashAddEntry", xmlSecTransformKlassGetName(id));
        return(-1);
    }
    return(0);
}

/**
 * @brief Registers a transform klass in the global list.
 * @details Registers @p id in the global list of transform klasses and indexes
 * it by href for #xmlSecTransformIdsFindByHref(). Registering the same klass
 * more than once is a no-op: the list is shared by the whole process and is
 * never trimmed (there is no unregistration API), so an application that registers
 * its custom klasses every time it sets up a keys manager must not grow the list
 * forever. The first klass matching the requested href/name wins, so registering
 * two different klasses for the same href and usage is not supported: the
 * second one would never be used.
 *
 * Note: this function is not thread safe: it modifies a process-wide list and must
 * not be called while another thread is using the library (register the custom
 * klasses during the application initialization, between #xmlSecInit and
 * #xmlSecShutdown).
 *
 * @param id the transform klass.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformIdsRegister(xmlSecTransformId id) {
    int ret;

    xmlSecAssert2(id != xmlSecTransformIdUnknown, -1);

    /* do not store the same klass twice: every lookup would have to scan the
     * duplicates for the lifetime of the process (see the note above) */
    ret = xmlSecTransformIdListFind(xmlSecTransformIdsGet(), id);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformIdListFind",
                            xmlSecTransformKlassGetName(id));
        return(-1);
    } else if(ret == 1) {
        return(0);
    }

    ret = xmlSecPtrListAdd(xmlSecTransformIdsGet(), (xmlSecPtr)id);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListAdd",
                            xmlSecTransformKlassGetName(id));
        return(-1);
    }

    if(id->href != NULL) {
        ret = xmlSecTransformIdsIndexByHref(id);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformIdsIndexByHref",
                                xmlSecTransformKlassGetName(id));

            /* roll back the add to the list: the klass was just appended,
             * so it is the last item in the list */
            if(xmlSecPtrListPopLast(xmlSecTransformIdsGet()) == NULL) {
                xmlSecInternalError("xmlSecPtrListPopLast",
                                    xmlSecTransformKlassGetName(id));
            }
            return(-1);
        }
    }

    return(0);
}

/**
 * @brief Looks up a global transform klass by href and usage.
 * @details Looks up a klass in the global list (see
 * #xmlSecTransformIdsGet()) with the given @p href and @p usage, using
 * the href hash index built by #xmlSecTransformIdsRegister() instead of
 * scanning the list.
 *
 * @param href the desired transform klass href.
 * @param usage the desired transform usage.
 *
 * @return the transform klass if found or xmlSecTransformIdUnknown otherwise.
 */
xmlSecTransformId
xmlSecTransformIdsFindByHref(const xmlChar* href, xmlSecTransformUsage usage) {
    xmlSecTransformId transformId;

    xmlSecAssert2(href != NULL, xmlSecTransformIdUnknown);
    xmlSecAssert2(xmlSecTransformIdsByHref != NULL, xmlSecTransformIdUnknown);

    transformId = (xmlSecTransformId)xmlHashLookup(xmlSecTransformIdsByHref, href);
    if(transformId == xmlSecTransformIdUnknown) {
        return(xmlSecTransformIdUnknown);
    }

    if((usage & transformId->usage) == 0) {
        return(xmlSecTransformIdUnknown);
    }
    return(transformId);
}

/**
 * @brief Registers default XML Security Library transform klasses.
 * @details Registers default (implemented by XML Security Library)
 * transform klasses: XPath transform, Base64 transform, ...
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformIdsRegisterDefault(void) {
    if(xmlSecTransformIdsRegister(xmlSecTransformBase64Id) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformBase64Id)", NULL);
        return(-1);
    }

    if(xmlSecTransformIdsRegister(xmlSecTransformEnvelopedId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformEnvelopedId)", NULL);
        return(-1);
    }

    /* c14n methods */
    if(xmlSecTransformIdsRegister(xmlSecTransformInclC14NId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformInclC14NId)", NULL);
        return(-1);
    }
    if(xmlSecTransformIdsRegister(xmlSecTransformInclC14NWithCommentsId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformInclC14NWithCommentsId)", NULL);
        return(-1);
    }
    if(xmlSecTransformIdsRegister(xmlSecTransformInclC14N11Id) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformInclC14N11Id)", NULL);
        return(-1);
    }
    if(xmlSecTransformIdsRegister(xmlSecTransformInclC14N11WithCommentsId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformInclC14N11WithCommentsId)", NULL);
        return(-1);
    }
    if(xmlSecTransformIdsRegister(xmlSecTransformExclC14NId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformExclC14NId)", NULL);
        return(-1);
    }
    if(xmlSecTransformIdsRegister(xmlSecTransformExclC14NWithCommentsId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformExclC14NWithCommentsId)", NULL);
        return(-1);
    }

    if(xmlSecTransformIdsRegister(xmlSecTransformXPathId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformXPathId)", NULL);
        return(-1);
    }

    if(xmlSecTransformIdsRegister(xmlSecTransformXPath2Id) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformXPath2Id)", NULL);
        return(-1);
    }

    if(xmlSecTransformIdsRegister(xmlSecTransformXPointerId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformXPointerId)", NULL);
        return(-1);
    }
    if(xmlSecTransformIdsRegister(xmlSecTransformXPointerLegacyId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformXPointerLegacyId)", NULL);
        return(-1);
    }

    if(xmlSecTransformIdsRegister(xmlSecTransformRelationshipId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformRelationshipId)", NULL);
        return(-1);
    }

#ifndef XMLSEC_NO_XSLT
    if(xmlSecTransformIdsRegister(xmlSecTransformXsltId) < 0) {
        xmlSecInternalError("xmlSecTransformIdsRegister(xmlSecTransformXsltId)", NULL);
        return(-1);
    }
#endif /* XMLSEC_NO_XSLT */

    return(0);
}

/******************************************************************************
 *
 * utils
 *
 *****************************************************************************/

/**
 * @brief Checks if @p uri matches expected type @p type.
 * @param type the expected URI type.
 * @param uri the uri for checking.
 *
 * @return 1 if @p uri matches @p type, 0 if not, or a negative value if an error occurs.
 */
int
xmlSecTransformUriTypeCheck(xmlSecTransformUriType type, const xmlChar* uri) {
    xmlSecTransformUriType uriType;
    int ret;

    if((uri == NULL) || (xmlSecStrlen(uri) == 0)) {
        uriType = xmlSecTransformUriTypeEmpty;
    } else if(uri[0] == '#') {
        uriType = xmlSecTransformUriTypeSameDocument;
    } else {
        ret = xmlSecIOFileIsLocalUri(uri, NULL);
        if(ret < 0) {
            xmlSecInternalError("xmlSecIOFileIsLocalUri", NULL);
            return(-1);
        }
        if(ret != 0) {
            uriType = xmlSecTransformUriTypeLocal;
        } else {
            uriType = xmlSecTransformUriTypeRemote;
        }
    }
    return(((uriType & type) != 0) ? 1 : 0);
}



/******************************************************************************
 *
 * xmlSecTransformCtx
 *
 *****************************************************************************/


static xmlSecSize g_xmlSecTransformCtxDefaultBinaryChunkSize = XMLSEC_TRANSFORM_CTX_DEFAULT_BINARY_CHUNK_SIZE;
static unsigned int g_xmlSecTransformCtxDefaultMaxDepth = XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_DEPTH;
static xmlSecSize g_xmlSecTransformCtxDefaultUriReadBytesLimit = XMLSEC_TRANSFORM_CTX_DEFAULT_URI_READ_BYTES_LIMIT; /* 0 means unlimited */
static xmlSecSize g_xmlSecTransformCtxDefaultXpathOpsLimit = XMLSEC_TRANSFORM_CTX_DEFAULT_XPATH_OPS_LIMIT; /* 0 means unlimited */
static xmlSecSize g_xmlSecTransformCtxDefaultMaxTransformsChildren = XMLSEC_TRANSFORM_CTX_DEFAULT_MAX_TRANSFORMS_CHILDREN; /* 0 means unlimited */


static int      xmlSecTransformCtxCheckFinished         (xmlSecTransformCtxPtr ctx);
static int      xmlSecTransformCheckFinished            (xmlSecTransformPtr transform);

/**
 * @brief Gets the default binary chunk size.
 * @details Gets the binary chunk size. Increasing the chunk size improves
 * XMLSec library performance at the expense of increased memory usage.
 *
 * @return the current binary processing chunk size.
 */
xmlSecSize
xmlSecTransformCtxGetDefaultBinaryChunkSize(void) {
    return(g_xmlSecTransformCtxDefaultBinaryChunkSize);
}


/**
 * @brief Sets the default binary chunk size.
 * @details Sets the default binary chunk size. Increasing the chunk size improves
 * XMLSec library performance at the expense of increased memory usage.
 * This function is not thread safe and should only be called during initialization.
 * @param binaryChunkSize the new binary chunk size (must be greater than zero).
 */
void
xmlSecTransformCtxSetDefaultBinaryChunkSize(xmlSecSize binaryChunkSize) {
    xmlSecAssert(binaryChunkSize > 0);
    if(binaryChunkSize > 0) {
        g_xmlSecTransformCtxDefaultBinaryChunkSize = binaryChunkSize;
    }
}


/**
 * @brief Gets the default max depth.
 * @details Gets the max depth for transform context execution.
 *
 * @return the current max depth value.
 */
unsigned int
xmlSecTransformCtxGetDefaultMaxDepth(void) {
    return(g_xmlSecTransformCtxDefaultMaxDepth);
}


/**
 * @brief Sets the default max depth.
 * @details Sets the max depth for transform context execution. If set to 0,
 * max depth check is disabled.
 * This function is not thread safe and should only be called during initialization.
 * @param maxDepth the new max depth value.
 */
void
xmlSecTransformCtxSetDefaultMaxDepth(unsigned int maxDepth) {
    g_xmlSecTransformCtxDefaultMaxDepth = maxDepth;
}

/**
 * @brief Gets the default limit on the total number of bytes read from a uri.
 * @details Gets the default limit on the total number of bytes read from a data source uri
 * while the data is processed.
 *
 * @return the current default uri read bytes limit value (0 means unlimited).
 */
xmlSecSize
xmlSecTransformCtxGetDefaultUriReadBytesLimit(void) {
    return(g_xmlSecTransformCtxDefaultUriReadBytesLimit);
}


/**
 * @brief Sets the default limit on the total number of bytes read from a uri.
 * @details Sets the default limit on the total number of bytes read from a data source uri
 * while the data is processed. The limit allows an application to protect itself from the
 * data sources that are too large or that never end (for example, "/dev/zero" or a
 * never-ending HTTP response). If set to 0, the limit is disabled.
 * This function is not thread safe and should only be called during initialization.
 * @param uriReadBytesLimit the new default uri read bytes limit value.
 */
void
xmlSecTransformCtxSetDefaultUriReadBytesLimit(xmlSecSize uriReadBytesLimit) {
    g_xmlSecTransformCtxDefaultUriReadBytesLimit = uriReadBytesLimit;
}

/**
 * @brief Gets the default XPath operations limit.
 * @details Gets the default limit on the number of XPath operations performed by
 * XPath, XPath2 and XPointer transforms.
 *
 * @return the current default XPath operations limit value (0 means unlimited).
 */
xmlSecSize
xmlSecTransformCtxGetDefaultXpathOpsLimit(void) {
    return(g_xmlSecTransformCtxDefaultXpathOpsLimit);
}


/**
 * @brief Sets the default XPath operations limit.
 * @details Sets the default limit on the number of XPath operations per XPath expression
 * performed by XPath, XPath2 and XPointer transforms. An XPath2 transform with multiple
 * filter elements gets a separate budget of this many operations for each expression.
 * If set to 0, the limit is disabled.
 * This function is not thread safe and should only be called during initialization.
 * @param xpathOpsLimit the new default XPath operations limit value.
 */
void
xmlSecTransformCtxSetDefaultXpathOpsLimit(xmlSecSize xpathOpsLimit) {
    g_xmlSecTransformCtxDefaultXpathOpsLimit = xpathOpsLimit;
}

/**
 * @brief Gets the default max number of Transforms child elements.
 * @details Gets the default limit on the number of &lt;dsig:Transforms/&gt; child elements
 * (ie &lt;dsig:Transform/&gt; elements) processed when reading.
 *
 * @return the current default max Transforms children value (0 means unlimited).
 */
xmlSecSize
xmlSecTransformCtxGetDefaultMaxTransforms(void) {
    return(g_xmlSecTransformCtxDefaultMaxTransformsChildren);
}


/**
 * @brief Sets the default max number of Transforms child elements.
 * @details Sets the default limit on the number of &lt;dsig:Transforms/&gt; child elements
 * (ie &lt;dsig:Transform/&gt; elements) processed when reading. The limit allows an application
 * to protect itself from the documents with an excessive number of transforms.
 * If set to 0, the limit check is disabled.
 * This function is not thread safe and should only be called during initialization.
 * @param maxTransforms the new default max Transforms children value.
 */
void
xmlSecTransformCtxSetDefaultMaxTransforms(xmlSecSize maxTransforms) {
    g_xmlSecTransformCtxDefaultMaxTransformsChildren = maxTransforms;
}

/**
 * @brief Gets extra key data with a given @p dataId from the transforms context.
 * @details Returns the existing key data object with klass @p dataId from
 * @p ctx->extraKeyData list, or NULL if the list is empty or no matching entry
 * is found.
 * @param ctx the pointer to transforms chain processing context.
 * @param dataId the requested key data klass.
 *
 * @return pointer to key data or NULL if not found.
 */
xmlSecKeyDataPtr
xmlSecTransformCtxExtraKeyDataGet(xmlSecTransformCtxPtr ctx, xmlSecKeyDataId dataId) {
    xmlSecKeyDataPtr data;
    xmlSecSize pos, size;

    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(dataId != xmlSecKeyDataIdUnknown, NULL);

    if(ctx->extraKeyData == NULL) {
        return(NULL);
    }

    size = xmlSecPtrListGetSize(ctx->extraKeyData);
    for(pos = 0; pos < size; ++pos) {
        data = (xmlSecKeyDataPtr)xmlSecPtrListGetItem(ctx->extraKeyData, pos);
        if((data != NULL) && (data->id == dataId)) {
            return(data);
        }
    }
    return(NULL);
}

/**
 * @brief Ensures extra key data with a given @p dataId exists in the transforms context.
 * @details Returns the existing key data object with klass @p dataId from
 * @p ctx->extraKeyData, or creates and adds a new one if not present.
 * The @p ctx takes ownership of any newly created key data.
 * @param ctx the pointer to transforms chain processing context.
 * @param dataId the requested key data klass.
 *
 * @return pointer to key data or NULL if an error occurs.
 */
xmlSecKeyDataPtr
xmlSecTransformCtxExtraKeyDataEnsure(xmlSecTransformCtxPtr ctx, xmlSecKeyDataId dataId) {
    xmlSecKeyDataPtr data;
    int ret;

    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(dataId != xmlSecKeyDataIdUnknown, NULL);

    /* check if the key data already exists */
    data = xmlSecTransformCtxExtraKeyDataGet(ctx, dataId);
    if(data != NULL) {
        return(data);
    }

    /* create list if needed */
    if(ctx->extraKeyData == NULL) {
        ctx->extraKeyData = xmlSecPtrListCreate(xmlSecKeyDataListId);
        if(ctx->extraKeyData == NULL) {
            xmlSecInternalError("xmlSecPtrListCreate(xmlSecKeyDataListId)", NULL);
            return(NULL);
        }
    }

    /* create key data */
    data = xmlSecKeyDataCreate(dataId);
    if(data == NULL) {
        xmlSecInternalError2("xmlSecKeyDataCreate", NULL, "dataId=%s", xmlSecErrorsSafeString(xmlSecKeyDataKlassGetName(dataId)));
        return(NULL);
    }

    /* and add it to the list */
    ret = xmlSecPtrListAdd(ctx->extraKeyData, data);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListAdd", NULL);
        xmlSecKeyDataDestroy(data);
        return(NULL);
    }

    /* done */
    return(data);
}


/**
 * @brief Adopts key data into the transforms context extra key data list.
 * @details Adds @p data to @p ctx->extraKeyData list. On success, the context
 * takes ownership of @p data. Returns an error if key data of the same type
 * already exists in the list.
 * @param ctx the pointer to transforms chain processing context.
 * @param data the key data to adopt (must not be NULL).
 *
 * @return 0 on success or a negative value if an error occurs (including
 * when key data of the same type is already present).
 */
int
xmlSecTransformCtxExtraKeyDataAdopt(xmlSecTransformCtxPtr ctx, xmlSecKeyDataPtr data) {
    xmlSecKeyDataPtr existingData;
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(data->id != xmlSecKeyDataIdUnknown, -1);

    /* return an error if key data of this type already exists */
    existingData = xmlSecTransformCtxExtraKeyDataGet(ctx, data->id);
    if(existingData != NULL) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_DATA, NULL,
            "extra key data of type '%s' already exists",
            xmlSecErrorsSafeString(xmlSecKeyDataKlassGetName(data->id)));
        return(-1);
    }

    /* create list if needed */
    if(ctx->extraKeyData == NULL) {
        ctx->extraKeyData = xmlSecPtrListCreate(xmlSecKeyDataListId);
        if(ctx->extraKeyData == NULL) {
            xmlSecInternalError("xmlSecPtrListCreate(xmlSecKeyDataListId)", NULL);
            return(-1);
        }
    }

    /* add to list (list takes ownership) */
    ret = xmlSecPtrListAdd(ctx->extraKeyData, data);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrListAdd", NULL);
        return(-1);
    }

    return(0);
}


/**
 * @brief Creates a transforms chain processing context.
 * @details Creates transforms chain processing context.
 * The caller is responsible for destroying returned object by calling
 * #xmlSecTransformCtxDestroy function.
 *
 * @return pointer to newly allocated context object or NULL if an error
 * occurs.
 */
xmlSecTransformCtxPtr
xmlSecTransformCtxCreate(void) {
    xmlSecTransformCtxPtr ctx;
    int ret;

    /* Allocate a new xmlSecTransformCtx and fill the fields. */
    ctx = (xmlSecTransformCtxPtr)xmlMalloc(sizeof(xmlSecTransformCtx));
    if(ctx == NULL) {
        xmlSecMallocError(sizeof(xmlSecTransformCtx), NULL);
        return(NULL);
    }

    ret = xmlSecTransformCtxInitialize(ctx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxInitialize", NULL);
        xmlSecTransformCtxDestroy(ctx);
        return(NULL);
    }

    return(ctx);
}

/**
 * @brief Destroys a transforms chain processing context.
 * @details Destroy context object created with #xmlSecTransformCtxCreate function.
 * @param ctx the pointer to transforms chain processing context.
 */
void
xmlSecTransformCtxDestroy(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert(ctx != NULL);

    xmlSecTransformCtxFinalize(ctx);
    xmlFree(ctx);
}

/**
 * @brief Initializes a transforms chain processing context.
 * @details Initializes transforms chain processing context.
 * If this function fails, the caller is responsible for cleaning up the
 * object by calling #xmlSecTransformCtxFinalize (or #xmlSecTransformCtxDestroy
 * if the object was allocated by #xmlSecTransformCtxCreate).
 * @param ctx the pointer to transforms chain processing context.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformCtxInitialize(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert2(ctx != NULL, -1);

    memset(ctx, 0, sizeof(xmlSecTransformCtx));

    /* Allow only empty and same-document URIs. Applications needing remote/local dereference
    can explicitly opt in. */
    ctx->enabledUris = xmlSecTransformUriTypeEmpty | xmlSecTransformUriTypeSameDocument;
    ctx->binaryChunkSize = xmlSecTransformCtxGetDefaultBinaryChunkSize();
    ctx->maxDepth = xmlSecTransformCtxGetDefaultMaxDepth();
    ctx->uriReadBytesLimit = xmlSecTransformCtxGetDefaultUriReadBytesLimit();
    ctx->xpathOpsLimit = xmlSecTransformCtxGetDefaultXpathOpsLimit();
    ctx->maxTransforms = xmlSecTransformCtxGetDefaultMaxTransforms();
    ctx->flags = XMLSEC_TRANSFORMCTX_FLAGS_DEFAULT;

    /* done */
    return(0);
}

/**
 * @brief Cleans up a transforms chain processing context.
 * @details Cleans up @p ctx object initialized with #xmlSecTransformCtxInitialize function.
 * @param ctx the pointer to transforms chain processing context.
 */
void
xmlSecTransformCtxFinalize(xmlSecTransformCtxPtr ctx) {
    xmlSecAssert(ctx != NULL);

    xmlSecTransformCtxReset(ctx);
    if(ctx->enabledTransforms != NULL) {
        xmlSecPtrHashSetDestroy(ctx->enabledTransforms);
        ctx->enabledTransforms = NULL;
    }
    memset(ctx, 0, sizeof(xmlSecTransformCtx));
}

/**
 * @brief Adds a transform to the enabled transforms of a transforms context.
 * @details Adds @p transformId to @p ctx->enabledTransforms. Adding the same
 * transform twice is a no-op.
 *
 * @param ctx the pointer to transforms chain processing context.
 * @param transformId the transform klass to enable.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformCtxAddEnabledTransform(xmlSecTransformCtxPtr ctx, xmlSecTransformId transformId) {
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(transformId != xmlSecTransformIdUnknown, -1);

    if(ctx->enabledTransforms == NULL) {
        ctx->enabledTransforms = xmlSecPtrHashSetCreate();
        if(ctx->enabledTransforms == NULL) {
            xmlSecInternalError("xmlSecPtrHashSetCreate", NULL);
            return(-1);
        }
    }

    ret = xmlSecPtrHashSetAdd(ctx->enabledTransforms, (xmlSecPtr)transformId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrHashSetAdd", xmlSecTransformKlassGetName(transformId));
        return(-1);
    }
    return(0);
}

/**
 * @brief Checks whether a transform is enabled in a transforms context.
 * @details Returns 1 if @p transformId is enabled in @p ctx: when no
 * transforms are enabled (the default) all registered transforms are
 * considered enabled, otherwise only the transforms added with
 * #xmlSecTransformCtxAddEnabledTransform().
 *
 * @param ctx the pointer to transforms chain processing context.
 * @param transformId the transform klass to check.
 *
 * @return 1 if the transform is enabled, 0 if it is disabled, or a negative
 * value if an error occurs.
 */
int
xmlSecTransformCtxIsEnabledTransform(xmlSecTransformCtxPtr ctx, xmlSecTransformId transformId) {
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(transformId != xmlSecTransformIdUnknown, -1);

    /* no enabled transforms have been added yet: all are enabled */
    if(xmlSecPtrHashSetIsEmpty(ctx->enabledTransforms)) {
        return(1);
    }
    ret = xmlSecPtrHashSetContains(ctx->enabledTransforms, (xmlSecPtr)transformId);
    if(ret < 0) {
        xmlSecInternalError("xmlSecPtrHashSetContains", xmlSecTransformKlassGetName(transformId));
        return(-1);
    }
    return(ret);
}

/**
 * @brief Resets transforms context for new processing.
 * @param ctx the pointer to transforms chain processing context.
 */
void
xmlSecTransformCtxReset(xmlSecTransformCtxPtr ctx) {
    xmlSecTransformPtr transform, tmp;

    xmlSecAssert(ctx != NULL);

    ctx->result = NULL;
    ctx->status = xmlSecTransformStatusNone;

    /* destroy extra key data */
    if(ctx->extraKeyData != NULL) {
        xmlSecPtrListDestroy(ctx->extraKeyData);
        ctx->extraKeyData = NULL;
    }

    /* destroy uri */
    if(ctx->uri != NULL) {
        xmlFree(ctx->uri);
        ctx->uri = NULL;
    }
    if(ctx->xptrExpr != NULL) {
        xmlFree(ctx->xptrExpr);
        ctx->xptrExpr = NULL;
    }

    /* destroy transforms chain */
    for(transform = ctx->first; transform != NULL; transform = tmp) {
        tmp = transform->next;
        xmlSecTransformDestroy(transform);
    }
    ctx->first = ctx->last = NULL;

    /* the parent key info context belongs to the caller and must not survive a reset */
    ctx->parentKeyInfoCtx = NULL;
}

/**
 * @brief Copies user settings from @p src context to @p dst.
 * @details Copies user settings from @p src context to @p dst.
 * @param dst the pointer to destination transforms chain processing context.
 * @param src the pointer to source transforms chain processing context.
 *
 * @return 0 on success or a negative value otherwise (on failure the transform context
 * state is undefined and it should be destroyed or finalized).
 */
int
xmlSecTransformCtxCopyUserPref(xmlSecTransformCtxPtr dst, xmlSecTransformCtxPtr src) {
    xmlSecPtrHashSetPtr enabledTransforms = NULL;
    xmlSecAssert2(dst != NULL, -1);
    xmlSecAssert2(src != NULL, -1);

    /* create copies first (these can fail) */
    if(src->enabledTransforms != NULL) {
        enabledTransforms = xmlSecPtrHashSetDuplicate(src->enabledTransforms);
        if(enabledTransforms == NULL) {
            xmlSecInternalError("xmlSecPtrHashSetDuplicate(enabledTransforms)", NULL);
            return(-1);
        }
    }

    /* destroy dst data (these can not fail) */
    if(dst->enabledTransforms != NULL) {
        xmlSecPtrHashSetDestroy(dst->enabledTransforms);
        dst->enabledTransforms = NULL;
    }

    /* copy user data (these can not fail) */
    dst->userData               = src->userData;
    dst->flags                  = src->flags;
    dst->maxDepth               = src->maxDepth;
    dst->binaryChunkSize        = src->binaryChunkSize;
    dst->uriReadBytesLimit      = src->uriReadBytesLimit;
    dst->xpathOpsLimit          = src->xpathOpsLimit;
    dst->maxTransforms          = src->maxTransforms;
    dst->enabledUris            = src->enabledUris;
    dst->preExecCallback        = src->preExecCallback;
    dst->enabledTransforms       = enabledTransforms;

    return(0);
}
/**
 * @brief Checks that @p transform can be added to the transforms chain in @p ctx.
 * @details A transform can be a part of one transforms chain only: connecting a
 * transform that is already linked would drop an existing link or create a loop
 * and corrupt the transforms teardown.
 * @param ctx the pointer to transforms chain context.
 * @param transform the pointer to transform to check.
 * @return 0 if the transform can be added to the chain, or a negative value if
 * an error occurs.
 */
static int
xmlSecTransformCtxCheckFreeTransform(xmlSecTransformCtxPtr ctx, xmlSecTransformPtr transform) {
    xmlSecTransformPtr cur;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);

    if((transform->next != NULL) || (transform->prev != NULL)) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_OPERATION, xmlSecTransformGetName(transform),
            "transform is already connected to a transforms chain");
        return(-1);
    }
    for(cur = ctx->first; cur != NULL; cur = cur->next) {
        if(cur == transform) {
            xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_OPERATION, xmlSecTransformGetName(transform),
                "transform is already connected to this transforms chain");
            return(-1);
        }
    }
    return(0);
}

/**
 * @brief Connects a transform to the end of the chain in @p ctx.
 * @details Connects the @p transform to the end of the chain of transforms in the @p ctx
 * (see #xmlSecTransformConnect function for details).
 * @param ctx the pointer to transforms chain processing context.
 * @param transform the pointer to new transform.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformCtxAppend(xmlSecTransformCtxPtr ctx, xmlSecTransformPtr transform) {
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, -1);
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);

    /* a transform can be a part of one chain only */
    ret = xmlSecTransformCtxCheckFreeTransform(ctx, transform);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxCheckFreeTransform", xmlSecTransformGetName(transform));
        return(-1);
    }

    if(ctx->last != NULL) {
        ret = xmlSecTransformConnect(ctx->last, transform, ctx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformConnect",
                                xmlSecTransformGetName(transform));
            return(-1);
        }
    } else {
        xmlSecAssert2(ctx->first == NULL, -1);
        ctx->first = transform;
    }
    ctx->last = transform;

    return(0);
}

/**
 * @brief Connects a transform to the beginning of the chain in @p ctx.
 * @details Connects the @p transform to the beginning of the chain of transforms in the @p ctx
 * (see #xmlSecTransformConnect function for details).
 * @param ctx the pointer to transforms chain processing context.
 * @param transform the pointer to new transform.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformCtxPrepend(xmlSecTransformCtxPtr ctx, xmlSecTransformPtr transform) {
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, -1);
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);

    /* a transform can be a part of one chain only */
    ret = xmlSecTransformCtxCheckFreeTransform(ctx, transform);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxCheckFreeTransform", xmlSecTransformGetName(transform));
        return(-1);
    }

    if(ctx->first != NULL) {
        ret = xmlSecTransformConnect(transform, ctx->first, ctx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformConnect",
                                xmlSecTransformGetName(transform));
            return(-1);
        }
    } else {
        xmlSecAssert2(ctx->last == NULL, -1);
        ctx->last = transform;
    }
    ctx->first = transform;

    return(0);
}

/**
 * @brief Creates a transform and appends it to the chain in @p ctx.
 * @details Creates new transform and connects it to the end of the chain of
 * transforms in the @p ctx (see #xmlSecTransformConnect function for details).
 * @param ctx the pointer to transforms chain processing context.
 * @param id the new transform klass.
 *
 * @return pointer to newly created transform or NULL if an error occurs.
 */
xmlSecTransformPtr
xmlSecTransformCtxCreateAndAppend(xmlSecTransformCtxPtr ctx, xmlSecTransformId id) {
    xmlSecTransformPtr transform;
    int ret;

    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, NULL);
    xmlSecAssert2(id != xmlSecTransformIdUnknown, NULL);

    transform = xmlSecTransformCreate(id);
    if(!xmlSecTransformIsValid(transform)) {
        xmlSecInternalError("xmlSecTransformCreate",
                            xmlSecTransformKlassGetName(id));
        return(NULL);
    }

    ret = xmlSecTransformCtxAppend(ctx, transform);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxAppend",
                            xmlSecTransformKlassGetName(id));
        xmlSecTransformDestroy(transform);
        return(NULL);
    }

    return(transform);
}

/**
 * @brief Creates a transform and prepends it to the chain in @p ctx.
 * @details Creates new transform and connects it to the beginning of the chain of
 * transforms in the @p ctx (see #xmlSecTransformConnect function for details).
 * @param ctx the pointer to transforms chain processing context.
 * @param id the new transform klass.
 *
 * @return pointer to newly created transform or NULL if an error occurs.
 */
xmlSecTransformPtr
xmlSecTransformCtxCreateAndPrepend(xmlSecTransformCtxPtr ctx, xmlSecTransformId id) {
    xmlSecTransformPtr transform;
    int ret;

    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, NULL);
    xmlSecAssert2(id != xmlSecTransformIdUnknown, NULL);

    transform = xmlSecTransformCreate(id);
    if(!xmlSecTransformIsValid(transform)) {
        xmlSecInternalError("xmlSecTransformCreate",
                            xmlSecTransformKlassGetName(id));
        return(NULL);
    }

    ret = xmlSecTransformCtxPrepend(ctx, transform);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxPrepend",
                            xmlSecTransformGetName(transform));
        xmlSecTransformDestroy(transform);
        return(NULL);
    }

    return(transform);
}

/**
 * @brief Reads a transform from a node and appends it to the chain.
 * @details Reads the transform from the @p node and appends it to the current chain
 * of transforms in @p ctx.
 * @param ctx the pointer to transforms chain processing context.
 * @param node the pointer to transform's node.
 * @param usage the transform's usage (signature, encryption, etc.).
 *
 * @return pointer to newly created transform or NULL if an error occurs.
 */
xmlSecTransformPtr
xmlSecTransformCtxNodeRead(xmlSecTransformCtxPtr ctx, xmlNodePtr node,
                           xmlSecTransformUsage usage) {
    xmlSecTransformPtr transform;
    int ret;

    xmlSecAssert2(ctx != NULL, NULL);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, NULL);
    xmlSecAssert2(node != NULL, NULL);

    transform = xmlSecTransformNodeRead(node, usage, ctx);
    if(transform == NULL) {
        xmlSecInternalError("xmlSecTransformNodeRead",
                            xmlSecNodeGetName(node));
        return(NULL);
    }

    ret = xmlSecTransformCtxAppend(ctx, transform);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxAppend",
                            xmlSecTransformGetName(transform));
        xmlSecTransformDestroy(transform);
        return(NULL);
    }

    return(transform);
}

/**
 * @brief Reads transforms from &lt;dsig:Transform/&gt; children and appends to chain.
 * @details Reads transforms from the &lt;dsig:Transform/&gt; children of the @p node and
 * appends them to the current transforms chain in @p ctx object.
 * The number of children processed is limited by ctx-&gt;maxTransforms
 * (0 disables the limit): processing is aborted with the
 * #XMLSEC_ERRORS_R_MAX_TRANSFORMS_CHILDREN error when the limit is reached.
 * @param ctx the pointer to transforms chain processing context.
 * @param node the pointer to &lt;dsig:Transform/&gt; nodes parent node.
 * @param usage the transform's usage (signature, encryption, etc.).
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformCtxNodesListRead(xmlSecTransformCtxPtr ctx, xmlNodePtr node, xmlSecTransformUsage usage) {
    xmlSecTransformPtr transform;
    xmlNodePtr cur;
    xmlSecSize childrenCount = 0;
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, -1);
    xmlSecAssert2(node != NULL, -1);

    cur = xmlSecGetNextElementNode(node->children);
    while((cur != NULL) && xmlSecCheckNodeName(cur, xmlSecNodeTransform, xmlSecDSigNs)) {
        /* stop processing when the max number of <dsig:Transforms /> child elements is reached */
        ++childrenCount;
        if((ctx->maxTransforms != 0) && (childrenCount > ctx->maxTransforms)) {
            xmlSecOtherError3(XMLSEC_ERRORS_R_MAX_TRANSFORMS_CHILDREN, "Transforms",
                "cur=" XMLSEC_SIZE_FMT ";max=" XMLSEC_SIZE_FMT, childrenCount, ctx->maxTransforms);
            return(-1);
        }

        transform = xmlSecTransformNodeRead(cur, usage, ctx);
        if(transform == NULL) {
            xmlSecInternalError("xmlSecTransformNodeRead",
                                xmlSecNodeGetName(cur));
            return(-1);
        }
        /* the flag is exposed for the application (e.g. to tell user-specified
         * transforms from library-inserted ones in the pre-exec callback, see the
         * examples); nothing in the library internals inspects it */
        transform->flags |= XMLSEC_TRANSFORM_FLAGS_USER_SPECIFIED;

        ret = xmlSecTransformCtxAppend(ctx, transform);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformCtxAppend",
                                xmlSecTransformGetName(transform));
            xmlSecTransformDestroy(transform);
            return(-1);
        }
        cur = xmlSecGetNextElementNode(cur->next);
    }

    if(cur != NULL) {
        xmlSecUnexpectedNodeError(cur, NULL);
        return(-1);
    }
    return(0);
}

/* returns 1 if str starts with prefix, 0 otherwise */
static inline int
xmlSecStartsWith(const xmlChar* str, const xmlChar* prefix) {
    xmlSecAssert2(prefix != NULL, 0);
    return((xmlStrncmp(str, prefix, xmlStrlen(prefix)) == 0) ? 1 : 0);
}

/**
 * @brief Parses URI and adds xpointer transforms if required.
 * @details Parses uri and adds xpointer transforms if required.
 *
 * The following examples demonstrate what the URI attribute identifies and
 * how it is dereferenced
 * (http://www.w3.org/TR/xmldsig-core/#sec-ReferenceProcessingModel):
 *
 * - `URI="http://example.com/bar.xml"`
 * identifies the octets that represent the external resource
 * `http://example.com/bar.xml`, that is probably an XML document given
 * its file extension.
 *
 * - `URI="http://example.com/bar.xml#chapter1"`
 * identifies the element with ID attribute value 'chapter1' of the
 * external XML resource `http://example.com/bar.xml`, provided as an
 * octet stream. Again, for the sake of interoperability, the element
 * identified as 'chapter1' should be obtained using an XPath transform
 * rather than a URI fragment (barename XPointer resolution in external
 * resources is not REQUIRED in this specification).
 *
 * - `URI=""`
 * identifies the node-set (minus any comment nodes) of the XML resource
 * containing the signature
 *
 * - `URI="#chapter1"`
 * identifies a node-set containing the element with ID attribute value
 * 'chapter1' of the XML resource containing the signature. XML Signature
 * (and its applications) modify this node-set to include the element plus
 * all descendants including namespaces and attributes -- but not comments.
 *
 * Note: in case of failure, the transform context state is undefined until
 * one of the #xmlSecTransformCtxDestroy or #xmlSecTransformCtxFinalize functions is called.
 *
 * @param ctx the pointer to transforms chain processing context.
 * @param uri the URI.
 * @param hereNode the pointer to "here" node required by some XML transforms (must not be NULL).
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformCtxSetUri(xmlSecTransformCtxPtr ctx, const xmlChar* uri, xmlNodePtr hereNode) {
    xmlSecNodeSetType nodeSetType = xmlSecNodeSetTree;
    const xmlChar* xptr;
    xmlChar* buf = NULL;
    int uriLen;
    int useVisa3DHack = 0;
    int ret;
    int res = -1;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->uri == NULL, -1);
    xmlSecAssert2(ctx->xptrExpr == NULL, -1);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, -1);
    xmlSecAssert2(hereNode != NULL, -1);

    /* check uri */
    ret = xmlSecTransformUriTypeCheck(ctx->enabledUris, uri);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformUriTypeCheck", xmlSecErrorsSafeString(uri));
        goto done;
    }
    if(ret != 1) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_URI_TYPE, NULL, "uri=%s", xmlSecErrorsSafeString(uri));
        goto done;
    }

    /* is it an empty uri? */
    if((uri == NULL) || (xmlSecStrlen(uri) == 0)) {
        res = 0;
        goto done;
    }

    /* do we have barename or full xpointer? */
    xptr = xmlStrchr(uri, '#');
    if(xptr == NULL) {
        ctx->uri = xmlStrdup(uri);
        if(ctx->uri == NULL) {
            xmlSecStrdupError(uri, NULL);
            goto done;
        }
        /* nothing else to do */
        res = 0;
        goto done;
    } else if(xmlStrcmp(uri, BAD_CAST "#xpointer(/)") == 0) {
        /* keep the fragment (including the leading '#'); no xpointer transform is
         * prepended for this case since "/" means whole tree */
        ctx->xptrExpr = xmlStrdup(uri);
        if(ctx->xptrExpr == NULL) {
            xmlSecStrdupError(uri, NULL);
            goto done;
        }
        /* nothing else to do */
        res = 0;
        goto done;
    } else if(xptr[1] == '\0') {
        /* a trailing empty fragment ("#" or "uri#") identifies the whole
         * document, so treat it as a URI with no fragment at all
         * (RFC 3986 4.1/5); ctx->xptrExpr stays NULL */
        XMLSEC_SAFE_CAST_PTRDIFF_TO_INT((xptr - uri), uriLen, goto done, NULL);
        ctx->uri = xmlStrndup(uri, uriLen);
        if(ctx->uri == NULL) {
            xmlSecStrdupError(uri, NULL);
            goto done;
        }
        /* nothing else to do */
        res = 0;
        goto done;
    }
    /* defensive check: xptr should not be NULL here */
    xmlSecAssert2(xptr != NULL, -1);

    XMLSEC_SAFE_CAST_PTRDIFF_TO_INT((xptr - uri), uriLen, goto done, NULL);
    ctx->uri = xmlStrndup(uri, uriLen);
    if(ctx->uri == NULL) {
        xmlSecStrdupError(uri, NULL);
        goto done;
    }

    /* the raw uri fragment (including the leading '#') is stored here for
     * diagnostics and for xmlSecTransformCtxExecute()'s fragment check; the
     * expression actually handed to the XPointer transform below is the text
     * after '#' (or an "xpointer(id('...'))" expansion for barename fragments) */
    ctx->xptrExpr = xmlStrdup(xptr);
    if(ctx->xptrExpr == NULL) {
        xmlSecStrdupError(xptr, NULL);
        goto done;
    }

    if((xmlSecStartsWith(xptr, BAD_CAST "#xpointer(") == 1) || (xmlSecStartsWith(xptr, BAD_CAST "#xmlns(") == 1)) {
        ++xptr;
        nodeSetType = xmlSecNodeSetTree;
    } else if((ctx->flags & XMLSEC_TRANSFORMCTX_FLAGS_USE_VISA3D_HACK) != 0) {
        ++xptr;
        nodeSetType = xmlSecNodeSetTreeWithoutComments;
        useVisa3DHack = 1;
    } else {
        const xmlChar* p;

        /* the remaining fragment forms are treated as a "barename" (shortname)
         * XPointer, i.e. an element ID value (XML-DSIG sec. 4.3.3.1). Reject
         * fragments containing characters that would escape the id('...') string
         * literal or the function call in the template below and smuggle an
         * arbitrary XPath expression into it; also reject '%' so that a future
         * percent-decoding step cannot turn "%XX" escapes into such
         * characters (XML IDs per the Name production never contain '%', so no
         * legitimate document is affected; full "#xpointer(...)"/"#xmlns(...)"
         * expressions are accepted verbatim above, so this closes no capability
         * gap -- it just keeps templating strictly fail-closed) */
        for(p = xptr + 1; *p != '\0'; ++p) {
            if((*p == '\'') || (*p == '(') || (*p == ')') || (*p == '%')) {
                xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_FORMAT, NULL,
                    "invalid character in barename xpointer fragment: uri=%s",
                    xmlSecErrorsSafeString(uri));
                goto done;
            }
        }

        /* we need to add "xpointer(id('..'))" because otherwise we have
         * problems with numeric ("111" and so on) and other "strange" ids */
        buf = xmlSecPrintfOneString(BAD_CAST XMLSEC_TRANSFORM_XPOINTER_TMPL, xptr + 1);
        if(buf == NULL) {
            xmlSecInternalError("xmlSecPrintfOneString", xmlSecErrorsSafeString(uri));
            goto done;
        }
        xptr = buf;
        nodeSetType = xmlSecNodeSetTreeWithoutComments;
    }

    if(useVisa3DHack == 0) {
        xmlSecTransformPtr transform;

        /* check with enabled transforms list */
        ret = xmlSecTransformCtxIsEnabledTransform(ctx, xmlSecTransformXPointerId);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformCtxIsEnabledTransform",
                xmlSecTransformKlassGetName(xmlSecTransformXPointerId));
            goto done;
        } else if(ret == 0) {
            xmlSecOtherError2(XMLSEC_ERRORS_R_TRANSFORM_DISABLED,
                xmlSecTransformKlassGetName(xmlSecTransformXPointerId),
                "uri=%s", xmlSecErrorsSafeString(uri));
            goto done;
        }

        /* we need to create XPointer transform to execute expr */
        transform = xmlSecTransformCtxCreateAndPrepend(ctx, xmlSecTransformXPointerId);
        if(!xmlSecTransformIsValid(transform)) {
            xmlSecInternalError("xmlSecTransformCtxCreateAndPrepend",
                xmlSecTransformKlassGetName(xmlSecTransformXPointerId));
            goto done;
        }

        ret = xmlSecTransformXPointerSetExpr(transform, xptr, nodeSetType, hereNode);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformXPointerSetExpr", xmlSecTransformGetName(transform));
            goto done;
        }
    } else {
        /* Visa3D protocol doesn't follow XML/XPointer/XMLDSig specs
         * and allows invalid XPointer expressions (e.g. "#12345") in
         * the URI attribute.
         * Since we couldn't evaluate such expressions through the
         * XPath/XPointer engine, we need to have this hack here
         */
        xmlSecTransformPtr transform;

        /* check with enabled transforms list */
        ret = xmlSecTransformCtxIsEnabledTransform(ctx, xmlSecTransformVisa3DHackId);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformCtxIsEnabledTransform",
                xmlSecTransformKlassGetName(xmlSecTransformVisa3DHackId));
            goto done;
        } else if(ret == 0) {
            xmlSecOtherError2(XMLSEC_ERRORS_R_TRANSFORM_DISABLED,
                xmlSecTransformKlassGetName(xmlSecTransformVisa3DHackId),
                "uri=%s", xmlSecErrorsSafeString(uri));
            goto done;
        }

        transform = xmlSecTransformCtxCreateAndPrepend(ctx, xmlSecTransformVisa3DHackId);
        if(!xmlSecTransformIsValid(transform)) {
            xmlSecInternalError("xmlSecTransformCtxCreateAndPrepend",
                xmlSecTransformKlassGetName(xmlSecTransformVisa3DHackId));
            goto done;
        }

        ret = xmlSecTransformVisa3DHackSetID(transform, xptr);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformVisa3DHackSetID",
                xmlSecTransformGetName(transform));
            goto done;
        }
    }

    /* success */
    res = 0;

done:
    if(buf != NULL) {
        xmlFree(buf);
    }
    return(res);
}

/**
 * @brief Prepares the transform context for processing data.
 * @details Prepares the transform context for processing data of @p inputDataType.
 * @param ctx the pointer to transforms chain processing context.
 * @param inputDataType the expected input type.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformCtxPrepare(xmlSecTransformCtxPtr ctx, xmlSecTransformDataType inputDataType) {
    xmlSecTransformDataType firstType;
    xmlSecTransformPtr transform;
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->result == NULL, -1);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, -1);

    /* The transforms auto-inserted below (the "MemBuf" result sink and the XML<->binary
     * data conversions) are engine-internal or defined by the XMLDSig / XMLEnc specifications.
     * They are intentionally not checked against ctx->enabledTransforms. */

    /* add binary buffer to store result */
    transform = xmlSecTransformCtxCreateAndAppend(ctx, xmlSecTransformMemBufId);
    if(!xmlSecTransformIsValid(transform)) {
        xmlSecInternalError("xmlSecTransformCtxCreateAndAppend(xmlSecTransformMemBufId)", NULL);
        return(-1);
    }
    ctx->result = xmlSecTransformMemBufGetBuffer(transform);
    if(ctx->result == NULL) {
        xmlSecInternalError("xmlSecTransformMemBufGetBuffer(xmlSecTransformMemBufId)",
            xmlSecTransformGetName(transform));
        /* roll back the appended transform so that a retry of this function
         * starts from the same chain state (without the membuf transform) */
        if(transform->prev != NULL) {
            ctx->last = transform->prev;
        } else {
            ctx->first = NULL;
            ctx->last = NULL;
        }
        xmlSecTransformRemove(transform);
        xmlSecTransformDestroy(transform);
        return(-1);
    }

    firstType = xmlSecTransformGetDataType(ctx->first, xmlSecTransformModePush, ctx);
    if(((firstType & xmlSecTransformDataTypeBin) == 0) &&
       ((inputDataType & xmlSecTransformDataTypeBin) != 0)) {

        /* need to add parser transform */
        transform = xmlSecTransformCtxCreateAndPrepend(ctx, xmlSecTransformXmlParserId);
        if(!xmlSecTransformIsValid(transform)) {
            xmlSecInternalError("xmlSecTransformCtxCreateAndPrepend(xmlSecTransformXmlParserId)", NULL);
            return(-1);
        }
    } else if(((firstType & xmlSecTransformDataTypeXml) == 0) &&
       ((inputDataType & xmlSecTransformDataTypeXml) != 0)) {

        /* need to add c14n transform */
        transform = xmlSecTransformCtxCreateAndPrepend(ctx, xmlSecTransformInclC14NId);
        if(!xmlSecTransformIsValid(transform)) {
            xmlSecInternalError("xmlSecTransformCtxCreateAndPrepend(xmlSecTransformInclC14NId)", NULL);
            return(-1);
        }
    }
    /*
     * Note that "firstType" may legitimately have neither the Bin nor the Xml bit
     * set: a source transform that is only ever "popped from" (e.g. the InputURI
     * transform prepended by xmlSecTransformCtxUriExecute) has no push methods at
     * all. In that case no conversion transform is required and we simply fall
     * through; if the chain really cannot be connected, xmlSecTransformPump() reports
     * the mismatch.
     */

    /* finally give the application a chance to verify that it is ok to
     * execute this transforms chain */
    if(ctx->preExecCallback != NULL) {
        ret = (ctx->preExecCallback)(ctx);
        if(ret < 0) {
            xmlSecInternalError("ctx->preExecCallback", NULL);
            return(-1);
        }
    }

    ctx->status = xmlSecTransformStatusWorking;
    return(0);
}

/**
 * @brief Processes binary data using transforms chain in @p ctx.
 * @details Processes binary data using transforms chain in the @p ctx.
 * @param ctx the pointer to transforms chain processing context.
 * @param data the input binary data buffer.
 * @param dataSize the input data size.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformCtxBinaryExecute(
    xmlSecTransformCtxPtr ctx,
    const xmlSecByte* data,
    xmlSecSize dataSize
) {
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->result == NULL, -1);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, -1);

    /* we should not have uri stored in ctx */
    xmlSecAssert2(ctx->uri == NULL, -1);

    ret = xmlSecTransformCtxPrepare(ctx, xmlSecTransformDataTypeBin);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxPrepare(TypeBin)", NULL);
        return(-1);
    }

    ret = xmlSecTransformPushBin(ctx->first, data, dataSize, 1, ctx);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecTransformPushBin", NULL,
            "dataSize=" XMLSEC_SIZE_FMT, dataSize);
        return(-1);
    }

    /* make sure the whole data stream was processed through the chain */
    ret = xmlSecTransformCtxCheckFinished(ctx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxCheckFinished", NULL);
        return(-1);
    }

    ctx->status = xmlSecTransformStatusFinished;
    return(0);
}

/**
 * @brief Processes binary data from URI using transforms chain in @p ctx.
 * @details Processes binary data from the URI using the transforms chain in @p ctx.
 * @param ctx the pointer to transforms chain processing context.
 * @param uri the URI.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformCtxUriExecute(xmlSecTransformCtxPtr ctx, const xmlChar* uri) {
    xmlSecTransformPtr uriTransform;
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, -1);
    xmlSecAssert2(uri != NULL, -1);

    /* we should not execute transform for a different uri */
    xmlSecAssert2((ctx->uri == NULL) || (uri == ctx->uri) || xmlStrEqual(uri, ctx->uri), -1);

    /* the InputURI source transform is engine-internal and not checked against
     * ctx->enabledTransforms. */
    uriTransform = xmlSecTransformCtxCreateAndPrepend(ctx, xmlSecTransformInputURIId);
    if(!xmlSecTransformIsValid(uriTransform)) {
        xmlSecInternalError("xmlSecTransformCtxCreateAndPrepend(xmlSecTransformInputURIId)", NULL);
        return(-1);
    }

    ret = xmlSecTransformInputURIOpen(uriTransform, uri);
    if(ret < 0) {
        xmlSecInternalError2("xmlSecTransformInputURIOpen", xmlSecTransformGetName(uriTransform),
            "uri=%s", xmlSecErrorsSafeString(uri));
        return(-1);
    }

    /* we do not need to do something special for this transform */
    ret = xmlSecTransformCtxPrepare(ctx, xmlSecTransformDataTypeUnknown);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxPrepare(TypeUnknown)", xmlSecTransformGetName(uriTransform));

        /* close the stream to release the file handle / network connection */
        ret = xmlSecTransformInputURIClose(uriTransform);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformInputURIClose", xmlSecTransformGetName(uriTransform));
            /* ignore error */
        }
        return(-1);
    }

    /* Now we have a choice: we either can push from first transform or pop
     * from last. Our C14N transforms prefer push, so push data!
     */
    ret = xmlSecTransformPump(uriTransform, uriTransform->next, ctx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformPump", xmlSecTransformGetName(uriTransform));

        /* close the stream to release the file handle / network connection */
        ret = xmlSecTransformInputURIClose(uriTransform);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformInputURIClose", xmlSecTransformGetName(uriTransform));
            /* ignore error */
        }
        return(-1);
    }

    /* Close to free up file handle */
    ret = xmlSecTransformInputURIClose(uriTransform);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformInputURIClose", xmlSecTransformGetName(uriTransform));
        return(-1);
    }

    /* make sure the whole data stream was processed through the chain */
    ret = xmlSecTransformCtxCheckFinished(ctx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxCheckFinished", xmlSecTransformGetName(uriTransform));
        return(-1);
    }

    /* Done */
    ctx->status = xmlSecTransformStatusFinished;
    return(0);
}

/**
 * @brief Processes nodes using transforms chain in @p ctx.
 * @details Processes @p nodes using the transforms chain in @p ctx.
 * @param ctx the pointer to transforms chain processing context.
 * @param nodes the input node set.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformCtxXmlExecute(xmlSecTransformCtxPtr ctx, xmlSecNodeSetPtr nodes) {
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->result == NULL, -1);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, -1);
    xmlSecAssert2(nodes != NULL, -1);

    xmlSecAssert2((ctx->uri == NULL) || (xmlStrlen(ctx->uri) == 0), -1);

    ret = xmlSecTransformCtxPrepare(ctx, xmlSecTransformDataTypeXml);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxPrepare(TypeXml)", NULL);
        return(-1);
    }

    /* it's better to do push than pop because all XML transforms
     * just don't care and c14n likes push more than pop */
    ret = xmlSecTransformPushXml(ctx->first, nodes, ctx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformPushXml", xmlSecTransformGetName(ctx->first));
        return(-1);
    }

    /* make sure the whole data stream was processed through the chain */
    ret = xmlSecTransformCtxCheckFinished(ctx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxCheckFinished", xmlSecTransformGetName(ctx->first));
        return(-1);
    }

    ctx->status = xmlSecTransformStatusFinished;
    return(0);
}

/**
 * @brief Clears references to @p nodes in the transforms chain in @p ctx.
 * @details Clears input and output node set references pointing to @p nodes in
 * all transforms of the chain in @p ctx.
 * @param ctx the pointer to transforms chain processing context.
 * @param nodes the node set to clear references to.
 */
void
xmlSecTransformCtxClearNodeRefs(xmlSecTransformCtxPtr ctx, xmlSecNodeSetPtr nodes) {
    xmlSecTransformPtr transform;

    xmlSecAssert(ctx != NULL);
    xmlSecAssert(nodes != NULL);

    for(transform = ctx->first; transform != NULL; transform = transform->next) {
        if(transform->inNodes == nodes) {
            transform->inNodes = NULL;
        }
        if(transform->outNodes == nodes) {
            transform->outNodes = NULL;
        }
    }
}

/**
 * @brief Executes transforms chain in @p ctx.
 * @param ctx the pointer to transforms chain processing context.
 * @param doc the pointer to input document.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformCtxExecute(xmlSecTransformCtxPtr ctx, xmlDocPtr doc) {
    int ret;

    xmlSecAssert2(ctx != NULL, -1);
    xmlSecAssert2(ctx->result == NULL, -1);
    xmlSecAssert2(ctx->status == xmlSecTransformStatusNone, -1);
    xmlSecAssert2(doc != NULL, -1);

    if((ctx->uri == NULL) || (xmlSecStrlen(ctx->uri) == 0)) {
        xmlSecNodeSetPtr nodes;

        if((ctx->xptrExpr != NULL) && (xmlSecStrlen(ctx->xptrExpr) > 0)) {
            /* we create the whole-tree node set here; in the general case the
             * xpointer transform prepended to the chain takes care of providing
             * the correct node set (intersecting it with this full-document
             * input is a no-op), while in the "#xpointer(/)" case no xpointer
             * transform is created since the whole tree is selected */
            nodes = xmlSecNodeSetCreate(doc, NULL, xmlSecNodeSetNormal);
            if(nodes == NULL) {
                xmlSecInternalError("xmlSecNodeSetCreate", NULL);
                return(-1);
            }

        } else {
            /* we do not want to have comments for empty URI see
             * https://www.w3.org/TR/xmldsig-core1/#sec-ReferenceProcessingModel
             * URI="" Identifies the node-set (minus any comment nodes) of the XML
             * resource containing the signature.
             * Use a NULL node list (the whole document) with the
             * TreeWithoutComments type, like the XmlParser transform does
             * for external URIs: xmlSecNodeSetContainsNode() drops comment nodes
             * for this type and xmlSecNodeSetCheckNodeOrParent() returns
             * 1 immediately for a NULL node list, so no ancestor walk is needed. */
            nodes = xmlSecNodeSetCreate(doc, NULL, xmlSecNodeSetTreeWithoutComments);
            if(nodes == NULL) {
                xmlSecInternalError("xmlSecNodeSetCreate", NULL);
                return(-1);
            }
        }
        ret = xmlSecTransformCtxXmlExecute(ctx, nodes);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformCtxXmlExecute", NULL);
            xmlSecTransformCtxClearNodeRefs(ctx, nodes);
            xmlSecNodeSetDestroy(nodes);
            return(-1);
        }

        xmlSecTransformCtxClearNodeRefs(ctx, nodes);
        xmlSecNodeSetDestroy(nodes);
    } else {
        ret = xmlSecTransformCtxUriExecute(ctx, ctx->uri);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformCtxUriExecute", NULL);
            return(-1);
        }
    }

    return(0);
}

/**
 * @brief Verifies that the transforms chain in @p ctx processed the whole data stream.
 * @details Verifies the end-of-stream invariant of every transform in the chain
 * in @p ctx (see xmlSecTransformCheckFinished()): all input data is processed,
 * all output data is pushed to the next transform and every transform that tracks
 * its status reports a final state. Without this check a transform klass that does
 * not drain its input or does not flush its output on the last data chunk would
 * silently truncate the digested, signed, encrypted or decrypted data, exactly like
 * the empty (0-length) input rejected by #xmlSecTransformExecute.
 * This is an internal function called by the transforms chain execution functions
 * (#xmlSecTransformCtxBinaryExecute(), #xmlSecTransformCtxXmlExecute() and
 * #xmlSecTransformCtxUriExecute()) before the chain is declared successful.
 * @param ctx the pointer to transforms chain processing context.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
static int
xmlSecTransformCtxCheckFinished(xmlSecTransformCtxPtr ctx) {
    xmlSecTransformPtr transform;

    xmlSecAssert2(ctx != NULL, -1);

    for(transform = ctx->first; transform != NULL; transform = transform->next) {
        if(xmlSecTransformCheckFinished(transform) != 1) {
            xmlSecInternalError("xmlSecTransformCheckFinished", xmlSecTransformGetName(transform));
            return(-1);
        }
    }
    return(0);
}

/* Prints the enabled transforms in @p set (in hash-table slot order, which
 * is not insertion order). The caller prints the prefix and the trailing
 * newline. */
static void
xmlSecTransformCtxDebugDumpEnabledTransforms(xmlSecPtrHashSetPtr set, FILE* output) {
    xmlSecSize ii;
    int first = 1;

    xmlSecAssert(set != NULL);
    xmlSecAssert(output != NULL);

    for(ii = 0; ii < set->size; ++ii) {
        if(set->data[ii] == NULL) {
            continue;
        }
        if(!first) {
            fputs(",", output);
        }
        fprintf(output, "\"%s\"", (const char*)xmlSecTransformKlassGetName((xmlSecTransformId)set->data[ii]));
        first = 0;
    }
    fputc('\n', output);
}

static void
xmlSecTransformCtxDebugXmlDumpEnabledTransforms(xmlSecPtrHashSetPtr set, FILE* output) {
    xmlSecSize ii;

    xmlSecAssert(set != NULL);
    xmlSecAssert(output != NULL);

    for(ii = 0; ii < set->size; ++ii) {
        if(set->data[ii] == NULL) {
            continue;
        }
        fprintf(output, "<TransformId name=\"");
        xmlSecPrintXmlString(output, xmlSecTransformKlassGetName((xmlSecTransformId)set->data[ii]));
        fprintf(output, "\" />\n");
    }
}

/**
 * @brief Prints transforms context debug information to @p output.
 * @details Prints transforms context debug information to @p output.
 * @param ctx the pointer to transforms chain processing context.
 * @param output the pointer to output FILE.
 */
void
xmlSecTransformCtxDebugDump(xmlSecTransformCtxPtr ctx, FILE* output) {
    xmlSecTransformPtr transform;

    xmlSecAssert(ctx != NULL);
    xmlSecAssert(output != NULL);

    fprintf(output, "== TRANSFORMS CTX (status=" XMLSEC_ENUM_FMT ")\n",
        XMLSEC_ENUM_CAST(ctx->status));

    fprintf(output, "== flags: 0x%08x\n", ctx->flags);
    fprintf(output, "== maxDepth: %u\n", ctx->maxDepth);
    fprintf(output, "== maxTransforms: " XMLSEC_SIZE_FMT "\n", ctx->maxTransforms);
    fprintf(output, "== uriReadBytesLimit: " XMLSEC_SIZE_FMT "\n", ctx->uriReadBytesLimit);
    fprintf(output, "== xpathOpsLimit: " XMLSEC_SIZE_FMT "\n", ctx->xpathOpsLimit);
    fprintf(output, "== enabled uris: 0x%08x\n", (unsigned int)ctx->enabledUris);
    if(!xmlSecPtrHashSetIsEmpty(ctx->enabledTransforms)) {
        fprintf(output, "== enabled transforms: ");
        xmlSecTransformCtxDebugDumpEnabledTransforms(ctx->enabledTransforms, output);
    } else {
        fprintf(output, "== enabled transforms: all\n");
    }

    fprintf(output, "=== uri: %s\n",
            (ctx->uri != NULL) ? ctx->uri : BAD_CAST "NULL");
    fprintf(output, "=== uri xpointer expr: %s\n",
            (ctx->xptrExpr != NULL) ? ctx->xptrExpr : BAD_CAST "NULL");
    for(transform = ctx->first; transform != NULL; transform = transform->next) {
        xmlSecTransformDebugDump(transform, output);
    }
}

/**
 * @brief Prints transforms context debug information to @p output in XML format.
 * @details Prints transforms context debug information to @p output in XML format.
 * @param ctx the pointer to transforms chain processing context.
 * @param output the pointer to output FILE.
 */
void
xmlSecTransformCtxDebugXmlDump(xmlSecTransformCtxPtr ctx, FILE* output) {
    xmlSecTransformPtr transform;

    xmlSecAssert(ctx != NULL);
    xmlSecAssert(output != NULL);

    fprintf(output, "<TransformCtx status=\"" XMLSEC_ENUM_FMT "\">\n",
        XMLSEC_ENUM_CAST(ctx->status));

    fprintf(output, "<Flags>%08x</Flags>\n", ctx->flags);
    fprintf(output, "<MaxDepth>%u</MaxDepth>\n", ctx->maxDepth);
    fprintf(output, "<MaxTransforms>" XMLSEC_SIZE_FMT "</MaxTransforms>\n", ctx->maxTransforms);
    fprintf(output, "<UriReadBytesLimit>" XMLSEC_SIZE_FMT "</UriReadBytesLimit>\n", ctx->uriReadBytesLimit);
    fprintf(output, "<XPathOpsLimit>" XMLSEC_SIZE_FMT "</XPathOpsLimit>\n", ctx->xpathOpsLimit);
    fprintf(output, "<EnabledUris>0x%08x</EnabledUris>\n", (unsigned int)ctx->enabledUris);
    if(!xmlSecPtrHashSetIsEmpty(ctx->enabledTransforms)) {
        fprintf(output, "<EnabledTransforms>\n");
        xmlSecTransformCtxDebugXmlDumpEnabledTransforms(ctx->enabledTransforms, output);
        fprintf(output, "</EnabledTransforms>\n");
    } else {
        fprintf(output, "<EnabledTransforms>all</EnabledTransforms>\n");
    }


    fprintf(output, "<Uri>");
    xmlSecPrintXmlString(output, ctx->uri);
    fprintf(output, "</Uri>\n");

    fprintf(output, "<UriXPointer>");
    xmlSecPrintXmlString(output, ctx->xptrExpr);
    fprintf(output, "</UriXPointer>\n");

    for(transform = ctx->first; transform != NULL; transform = transform->next) {
        xmlSecTransformDebugXmlDump(transform, output);
    }
    fprintf(output, "</TransformCtx>\n");
}

/******************************************************************************
 *
 * xmlSecTransform
 *
 *****************************************************************************/
/**
 * @brief Creates a new transform of the specified klass.
 * @details Creates new transform of the @p id klass. The caller is responsible for
 * destroying returned transform using #xmlSecTransformDestroy function.
 * @param id the transform id to create.
 *
 * @return pointer to newly created transform or NULL if an error occurs.
 */
xmlSecTransformPtr
xmlSecTransformCreate(xmlSecTransformId id) {
    xmlSecTransformPtr transform;
    int ret;

    xmlSecAssert2(id != NULL, NULL);
    xmlSecAssert2(id->klassSize >= sizeof(xmlSecTransformKlass), NULL);
    xmlSecAssert2(id->objSize >= sizeof(xmlSecTransform), NULL);
    xmlSecAssert2(id->name != NULL, NULL);

    /* Allocate a new xmlSecTransform and fill the fields. */
    transform = (xmlSecTransformPtr)xmlMalloc(id->objSize);
    if(transform == NULL) {
        xmlSecMallocError(id->objSize, NULL);
        return(NULL);
    }
    memset(transform, 0, id->objSize);
    transform->id = id;

    if(id->initialize != NULL) {
        ret = (id->initialize)(transform);
        if(ret < 0) {
            xmlSecInternalError("id->initialize", xmlSecTransformGetName(transform));
            xmlSecTransformDestroy(transform);
            return(NULL);
        }
    }

    ret = xmlSecBufferInitialize(&(transform->inBuf), 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize", xmlSecTransformGetName(transform));
        xmlSecTransformDestroy(transform);
        return(NULL);
    }
    transform->inBuf.allocMode = xmlSecAllocModeDouble; /* this buffer might need to grow to accommodate input data */

    ret = xmlSecBufferInitialize(&(transform->outBuf), 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize", xmlSecTransformGetName(transform));
        xmlSecTransformDestroy(transform);
        return(NULL);
    }
    transform->outBuf.allocMode = xmlSecAllocModeDouble; /* this buffer might need to grow to accommodate output data */

    if(((transform->id->usage & xmlSecTransformUsageKeyDerivationMethod) != 0) ||
       ((transform->id->usage & xmlSecTransformUsageAgreementMethod) != 0)
    ) {
        /* the input (eg the shared secret fed into a KDF) and the output
         * (the derived key) are both sensitive */
        xmlSecBufferMakeSecure(&(transform->inBuf));
        xmlSecBufferMakeSecure(&(transform->outBuf));
    }

    return(transform);
}

/**
 * @brief Destroys a transform object.
 * @details Destroys transform created with #xmlSecTransformCreate function.
 * If the transform is part of a transforms chain context, then
 * the caller is responsible for updating context pointers.
 * @param transform the pointer to transform.
 */
void
xmlSecTransformDestroy(xmlSecTransformPtr transform) {
    xmlSecAssert(xmlSecTransformIsValid(transform));
    xmlSecAssert(transform->id->objSize > 0);

    /* first need to remove ourselves from chain */
    xmlSecTransformRemove(transform);

    xmlSecBufferFinalize(&(transform->inBuf));
    xmlSecBufferFinalize(&(transform->outBuf));

    /* we never destroy input nodes, output nodes
     * are destroyed if and only if they are different
     * from input nodes
     */
    if((transform->outNodes != NULL) && (transform->outNodes != transform->inNodes)) {
        xmlSecNodeSetDestroy(transform->outNodes);
    }
    if(transform->id->finalize != NULL) {
        (transform->id->finalize)(transform);
    }
    memset(transform, 0, transform->id->objSize);
    xmlFree(transform);
}

/**
 * @brief Reads a transform from a node.
 * @details Reads transform from the @p node as follows:
 *
 *    1) reads "Algorithm" attribute;
 *
 *    2) checks the lists of known and allowed transforms;
 *
 *    3) calls transform's create method;
 *
 *    4) calls transform's read transform node method.
 * @param node the pointer to the transform's node.
 * @param usage the transform usage (signature, encryption, ...).
 * @param transformCtx the transform's chain processing context.
 *
 * @return pointer to newly created transform or NULL if an error occurs.
 */
xmlSecTransformPtr
xmlSecTransformNodeRead(xmlNodePtr node, xmlSecTransformUsage usage, xmlSecTransformCtxPtr transformCtx) {
    xmlSecTransformPtr transform;
    xmlSecTransformId id;
    xmlChar *href;
    xmlAttrPtr attr;
    int ret;

    xmlSecAssert2(node != NULL, NULL);
    xmlSecAssert2(transformCtx != NULL, NULL);

    /* the unqualified Algorithm attribute is required and must not be empty
     * per the XML Signature schema */
    attr = xmlHasNsProp(node, xmlSecAttrAlgorithm, NULL);
    if((attr == NULL) || (attr->type != XML_ATTRIBUTE_NODE) || (attr->children == NULL)) {
        xmlSecInvalidNodeAttributeError(node, xmlSecAttrAlgorithm, NULL,
            "empty or missing");
        return(NULL);
    }
    href = xmlNodeListGetString(attr->doc, attr->children, 1);
    if(href == NULL) {
        xmlSecXmlError("xmlNodeListGetString", xmlSecNodeGetName(node));
        return(NULL);
    }
    if((*href) == '\0') {
        xmlSecInvalidNodeAttributeError(node, xmlSecAttrAlgorithm, NULL, "empty");
        xmlFree(href);
        return(NULL);
    }

    id = xmlSecTransformIdsFindByHref(href, usage);
    if(id == xmlSecTransformIdUnknown) {
        xmlSecInternalError2("xmlSecTransformIdsFindByHref", NULL,
                             "href=%s", xmlSecErrorsSafeString(href));
        xmlFree(href);
        return(NULL);
    }

    /* check with enabled transforms list */
    ret = xmlSecTransformCtxIsEnabledTransform(transformCtx, id);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformCtxIsEnabledTransform", xmlSecTransformKlassGetName(id));
        xmlFree(href);
        return(NULL);
    } else if(ret == 0) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_TRANSFORM_DISABLED,
                          xmlSecTransformKlassGetName(id),
                          "href=%s", xmlSecErrorsSafeString(href));
        xmlFree(href);
        return(NULL);
    }

    transform = xmlSecTransformCreate(id);
    if(!xmlSecTransformIsValid(transform)) {
        xmlSecInternalError("xmlSecTransformCreate(id)",
                            xmlSecTransformKlassGetName(id));
        xmlFree(href);
        return(NULL);
    }

    if(transform->id->readNode != NULL) {
        ret = transform->id->readNode(transform, node, transformCtx);
        if(ret < 0) {
            xmlSecInternalError("readNode",
                                xmlSecTransformGetName(transform));
            xmlSecTransformDestroy(transform);
            xmlFree(href);
            return(NULL);
        }
    }

    /* finally remember the transform node */
    transform->hereNode = node;
    xmlFree(href);
    return(transform);
}

/**
 * @brief Pops data from left transform and pushes to right transform.
 * @details Pops data from @p left transform and pushes it to @p right transform.
 * For binary data the pop/push cycle is repeated until @p left reports the end of
 * the data stream by returning no data; the 0-length result is only accepted when
 * @p left itself finished the data stream (see xmlSecTransformCheckFinished()),
 * so that a source transform that stops producing data early fails instead of
 * silently truncating the data.
 * For XML data exactly one pop/push cycle is performed.
 * @param left the source pumping transform.
 * @param right the destination pumping transform.
 * @param transformCtx the transform's chain processing context.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformPump(
    xmlSecTransformPtr left,
    xmlSecTransformPtr right,
    xmlSecTransformCtxPtr transformCtx
) {
    xmlSecTransformDataType leftType;
    xmlSecTransformDataType rightType;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(left), -1);
    xmlSecAssert2(xmlSecTransformIsValid(right), -1);
    xmlSecAssert2(transformCtx != NULL, -1);
    xmlSecAssert2(transformCtx->binaryChunkSize > 0, -1);

    leftType = xmlSecTransformGetDataType(left, xmlSecTransformModePop, transformCtx);
    rightType = xmlSecTransformGetDataType(right, xmlSecTransformModePush, transformCtx);

    if(((leftType & xmlSecTransformDataTypeXml) != 0) && ((rightType & xmlSecTransformDataTypeXml) != 0)) {
       xmlSecNodeSetPtr nodes = NULL;

        /* the node set may either still be referenced by left->outNodes
         * (the default popXml keeps ownership with left) or the popXml
         * method may transfer its ownership to us (e.g. the xmlParser
         * transform); in the latter case we must release the nodes on
         * error */
        ret = xmlSecTransformPopXml(left, &nodes, transformCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformPopXml", xmlSecTransformGetName(left));
            return(-1);
        }
        if(nodes == NULL) {
            xmlSecInternalError2("xmlSecTransformPopXml", NULL,
                "left transform \"%s\" returned no nodes",
                xmlSecErrorsSafeString(xmlSecTransformGetName(left)));
            return(-1);
        }

        ret = xmlSecTransformPushXml(right, nodes, transformCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformPushXml", xmlSecTransformGetName(right));
            /* if left still owns the nodes (the default popXml keeps
             * left->outNodes set), we must not destroy them; otherwise the
             * ownership was transferred to us (e.g. by the xmlParser transform),
             * so clear all references to the nodes and destroy them */
            if(nodes != left->outNodes) {
                xmlSecTransformCtxClearNodeRefs(transformCtx, nodes);
                xmlSecNodeSetDestroy(nodes);
            }
            return(-1);
        }
        /* if left still owns the nodes (the default popXml keeps
         * left->outNodes set), we must not destroy them; otherwise the
         * ownership was transferred to us (e.g. by the xmlParser transform),
         * so clear all references to the nodes and destroy them */
        if(nodes != left->outNodes) {
            xmlSecTransformCtxClearNodeRefs(transformCtx, nodes);
            xmlSecNodeSetDestroy(nodes);
        }
    }  else if(((leftType & xmlSecTransformDataTypeBin) != 0) && ((rightType & xmlSecTransformDataTypeBin) != 0)) {
        xmlSecByte* buf;
        int final = 0;

        buf = xmlMalloc(transformCtx->binaryChunkSize);
        if(buf == NULL) {
            xmlSecMallocError(transformCtx->binaryChunkSize, NULL);
            return(-1);
        }

        do {
            xmlSecSize bufSize = 0;
            ret = xmlSecTransformPopBin(left, buf, transformCtx->binaryChunkSize, &bufSize, transformCtx);
            if(ret < 0) {
                xmlSecInternalError("xmlSecTransformPopBin", xmlSecTransformGetName(left));
                xmlFree(buf);
                return(-1);
            }
            if(bufSize == 0) {
                /* The source transform returned no data. Accept this as the end of the data
                 * stream only if the source itself is done with it: otherwise a klass that
                 * simply stops producing data (while keeping unprocessed input or unreturned
                 * output, or while reporting a non final status) would silently truncate
                 * the data pushed through the chain (see xmlSecTransformCheckFinished()). */
                if(xmlSecTransformCheckFinished(left) != 1) {
                    xmlSecInternalError("xmlSecTransformCheckFinished", xmlSecTransformGetName(left));
                    xmlFree(buf);
                    return(-1);
                }
                final = 1;
            } else {
                final = 0;
            }
            ret = xmlSecTransformPushBin(right, buf, bufSize, final, transformCtx);
            if(ret < 0) {
                xmlSecInternalError("xmlSecTransformPushBin", xmlSecTransformGetName(right));
                xmlFree(buf);
                return(-1);
            }
        } while(final == 0);

        xmlFree(buf);
    } else {
        xmlSecInvalidTransformError2(left,
            "transforms input/output data formats do not match, right transform=\"%s\"",
            xmlSecErrorsSafeString(xmlSecTransformGetName(right)));
        return(-1);
    }
    return(0);
}


/**
 * @brief Sets the transform's key.
 * @param transform the pointer to transform.
 * @param key the pointer to key.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformSetKey(xmlSecTransformPtr transform, xmlSecKeyPtr key) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(key != NULL, -1);

    if(transform->id->setKey != NULL) {
        return((transform->id->setKey)(transform, key));
    }
    return(0);
}

/**
 * @brief Sets the key requirements for @p transform in @p keyReq.
 * @details Sets the key requirements for @p transform in the @p keyReq.
 * @param transform the pointer to transform.
 * @param keyReq the pointer to keys requirements object.
 *
 * @return 0 on success or a negative value otherwise.
 */
int
xmlSecTransformSetKeyReq(xmlSecTransformPtr transform, xmlSecKeyReqPtr keyReq) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(keyReq != NULL, -1);

    keyReq->keyId       = xmlSecKeyDataIdUnknown;
    keyReq->keyType     = xmlSecKeyDataTypeUnknown;
    keyReq->keyUsage    = xmlSecKeyUsageAny;
    keyReq->keyBitsSize = 0;

    if(transform->id->setKeyReq != NULL) {
        return((transform->id->setKeyReq)(transform, keyReq));
    }
    return(0);
}

/**
 * @brief Verifies data against the transform's processing results.
 * @details Verifies the data with transform's processing results
 * (for digest, HMAC and signature transforms). The verification
 * result is stored in the @p status member of xmlSecTransform object.
 * @param transform the pointer to transform.
 * @param data the binary data for verification.
 * @param dataSize the data size.
 * @param transformCtx the transform's chain processing context.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformVerify(xmlSecTransformPtr transform, const xmlSecByte* data,
                    xmlSecSize dataSize, xmlSecTransformCtxPtr transformCtx) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(transform->id->verify != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    return((transform->id->verify)(transform, data, dataSize, transformCtx));
}

/**
 * @brief Verifies binary results from base64-decoded node content.
 * @details Gets the @p node content, base64 decodes it and calls #xmlSecTransformVerify
 * function to verify binary results.
 * @param transform the pointer to transform.
 * @param node the pointer to node.
 * @param transformCtx the transform's chain processing context.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformVerifyNodeContent(
    xmlSecTransformPtr transform,
    xmlNodePtr node,
    xmlSecTransformCtxPtr transformCtx
) {
    xmlSecBuffer buffer;
    const xmlSecByte* data;
    xmlSecSize dataSize;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(node != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    ret = xmlSecBufferInitialize(&buffer, 0);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferInitialize", xmlSecTransformGetName(transform));
        return(-1);
    }

    ret = xmlSecBufferBase64NodeContentRead(&buffer, node);
    if(ret < 0) {
        xmlSecInternalError("xmlSecBufferBase64NodeContentRead", xmlSecTransformGetName(transform));
        xmlSecBufferFinalize(&buffer);
        return(-1);
    }

    data = xmlSecBufferGetData(&buffer);
    dataSize = xmlSecBufferGetSize(&buffer);
    if((data == NULL) || (dataSize == 0)) {
        xmlSecInvalidNodeContentError(node, xmlSecTransformGetName(transform),
            "empty content: the base64 data produced no binary data");
        xmlSecBufferFinalize(&buffer);
        return(-1);
    }

    ret = xmlSecTransformVerify(transform, data, dataSize, transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformVerify", xmlSecTransformGetName(transform));
        xmlSecBufferFinalize(&buffer);
        return(-1);
    }

    xmlSecBufferFinalize(&buffer);
    return(0);
}

/**
 * @brief Gets transform input or output data type (binary or XML).
 * @details Gets transform input (@p mode is "push") or output (@p mode is "pop") data
 * type (binary or XML).
 * @param transform the pointer to transform.
 * @param mode the data mode (push or pop).
 * @param transformCtx the transform's chain processing context.
 *
 * @return the transform's data type for the @p mode operation.
 */
xmlSecTransformDataType
xmlSecTransformGetDataType(xmlSecTransformPtr transform, xmlSecTransformMode mode,
                    xmlSecTransformCtxPtr transformCtx) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), xmlSecTransformDataTypeUnknown);
    xmlSecAssert2(transform->id->getDataType != NULL, xmlSecTransformDataTypeUnknown);

    return((transform->id->getDataType)(transform, mode, transformCtx));
}

/**
 * @brief Processes binary data and pushes results to next transform.
 * @details Processes binary @p data and pushes results to next transform.
 * @param transform the pointer to transform object.
 * @param data the input binary data.
 * @param dataSize the input data size.
 * @param final the flag: if set to 1 then it's the last
 *                      data chunk.
 * @param transformCtx the pointer to transform context object.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformPushBin(xmlSecTransformPtr transform, const xmlSecByte* data,
                    xmlSecSize dataSize, int final, xmlSecTransformCtxPtr transformCtx) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(transform->id->pushBin != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    return((transform->id->pushBin)(transform, data, dataSize, final, transformCtx));
}

/**
 * @brief Pops data from previous transform, processes it, and returns result.
 * @details Pops data from previous transform in the chain, processes data and
 * returns result in the @p data buffer. The size of returned data is
 * placed in the @p dataSize.
 * @param transform the pointer to transform object.
 * @param data the buffer to store result data.
 * @param maxDataSize the size of the buffer @p data.
 * @param dataSize the pointer to returned data size.
 * @param transformCtx the pointer to transform context object.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformPopBin(xmlSecTransformPtr transform, xmlSecByte* data,
                    xmlSecSize maxDataSize, xmlSecSize* dataSize, xmlSecTransformCtxPtr transformCtx) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(transform->id->popBin != NULL, -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(dataSize != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    return((transform->id->popBin)(transform, data, maxDataSize, dataSize, transformCtx));
}

/**
 * @brief Processes nodes and pushes result to the next transform.
 * @details Processes @p nodes and pushes result to the next transform in the chain.
 * @param transform the pointer to transform object.
 * @param nodes the input nodes.
 * @param transformCtx the pointer to transform context object.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformPushXml(xmlSecTransformPtr transform, xmlSecNodeSetPtr nodes,
                    xmlSecTransformCtxPtr transformCtx) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(transform->id->pushXml != NULL, -1);
    xmlSecAssert2(nodes != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    return((transform->id->pushXml)(transform, nodes, transformCtx));
}

/**
 * @brief Pops data from previous transform, processes it, and returns nodes.
 * @details Pops data from previous transform in the chain, processes the data and
 * returns result in @p nodes.
 * @param transform the pointer to transform object.
 * @param nodes the pointer to store pointer to result nodes.
 * @param transformCtx the pointer to transform context object.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformPopXml(xmlSecTransformPtr transform, xmlSecNodeSetPtr* nodes,
                    xmlSecTransformCtxPtr transformCtx) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(transform->id->popXml != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    return((transform->id->popXml)(transform, nodes, transformCtx));
}

/* returns 1 if the transform is a digest or signature method, 0 otherwise */
static int
xmlSecTransformIsDigestOrSignature(xmlSecTransformPtr transform) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), 0);

    if((transform->id->usage & xmlSecTransformUsageDigestMethod) != 0) {
        return(1);
    }
    if((transform->id->usage & xmlSecTransformUsageSignatureMethod) != 0) {
        return(1);
    }
    return(0);
}

/*
 * Returns 1 if the input data is ok, 0 if the input is empty and not allowed,
 * or a negative value if an error occurs.
 *
 * Note: this check relies on "transform->inTotalSize", which is maintained by the
 * default implementations of the binary data methods
 * (xmlSecTransformDefaultPushBin() and xmlSecTransformDefaultPopBin()). A transform
 * klass that overrides pushBin or popBin must keep "inTotalSize" up to date for all
 * the input data it receives, otherwise valid non empty input is rejected as empty
 * at the final execute (the check fails closed).
 */
static int
xmlSecTransformCheckNonEmptyInput(xmlSecTransformPtr transform, xmlSecTransformCtxPtr transformCtx) {
    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    /* only digest and signature transforms are affected */
    if(xmlSecTransformIsDigestOrSignature(transform) != 1) {
        return(1);
    }

    /* empty input is allowed if the flag is set */
    if((transformCtx->flags & XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT) != 0) {
        return(1);
    }

    /* if the input is non empty we are good */
    if(transform->inTotalSize > 0) {
        return(1);
    }

    return(0);
}

/*
 * Returns 1 if the transform finished the data stream, 0 if it did not,
 * or a negative value if an error occurs.
 *
 * This is the end-of-stream part of the transform klass contract (see
 * xmlSecTransformCtxCheckFinished()): when the end of the data stream is reached
 * the transform must have consumed everything pushed to (or popped into) it and
 * must have returned everything it produced, otherwise the produced data is
 * silently truncated.
 *
 * Note: only the data pushed through the default binary methods is tracked in
 * "inBuf"/"outBuf" so a klass with custom binary methods is checked for the
 * data types it actually uses (both buffers are simply empty for the klasses
 * that don't use them, e.g. the XML parser transform). A klass that does not
 * track its "status" at all (e.g. the InputURI source transform or the XML only
 * transforms like Enveloped or XPath) is left with xmlSecTransformStatusNone and
 * is accepted: there is nothing to verify for such a klass.
 */
static int
xmlSecTransformCheckFinished(xmlSecTransformPtr transform) {
    xmlSecSize size;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);

    /* everything pushed to (or popped into) the transform must be processed */
    size = xmlSecBufferGetSize(&(transform->inBuf));
    if(size != 0) {
        xmlSecInvalidTransformError2(transform,
            "end of data stream reached with unprocessed input data of size=" XMLSEC_SIZE_FMT, size);
        return(0);
    }

    /* everything the transform produced must be pushed to the next transform;
     * for the last transform in the chain the default push method consumes the
     * output itself (see xmlSecTransformDefaultPushBin()) */
    size = xmlSecBufferGetSize(&(transform->outBuf));
    if(size != 0) {
        xmlSecInvalidTransformError2(transform,
            "end of data stream reached with unpushed output data of size=" XMLSEC_SIZE_FMT, size);
        return(0);
    }

    /* a klass that tracks its status must reach a final state; "Ok" is set by
     * the verify method (see xmlSecTransformVerifyMethod) and is final too,
     * "Working" or "Fail" mean the stream was not processed to the end */
    switch(transform->status) {
        case xmlSecTransformStatusNone:
        case xmlSecTransformStatusOk:
        case xmlSecTransformStatusFinished:
            break;
        default:
            xmlSecInvalidTransformStatusError2(transform,
                "end of data stream reached and the transform is not finished");
            return(0);
    }
    return(1);
}

/**
 * @brief Executes a transform (used by default push/pop methods).
 * @details Executes transform (used by default popBin/pushBin/popXml/pushXml methods).
 * Empty (0-length) input for digest and signature transforms is rejected with
 * an error unless the XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT flag is set
 * in the transform context.
 * @param transform the pointer to transform.
 * @param last the flag: if set to 1 then it's the last data chunk.
 * @param transformCtx the transform's chain processing context.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformExecute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr transformCtx) {
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(transform->id->execute != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    /* reject empty (0-length) input for digest and signature transforms
     * (unless explicitly allowed via the transform context flags) */
    if(last != 0) {
        ret = xmlSecTransformCheckNonEmptyInput(transform, transformCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformCheckNonEmptyInput", xmlSecTransformGetName(transform));
            return(-1);
        } else if(ret == 0) {
            xmlSecInvalidDataError("empty (0-length) input is not allowed for digest and signature transforms", xmlSecTransformGetName(transform));
            return(-1);
        }
    }

    return((transform->id->execute)(transform, last, transformCtx));
}

/**
 * @brief Prints transform's debug information to @p output.
 * @param transform the pointer to transform.
 * @param output the pointer to output FILE.
 */
void
xmlSecTransformDebugDump(xmlSecTransformPtr transform, FILE* output) {
    xmlSecAssert(xmlSecTransformIsValid(transform));
    xmlSecAssert(output != NULL);

    fprintf(output, "=== Transform: %s (href=%s)\n",
                xmlSecErrorsSafeString(transform->id->name),
                xmlSecErrorsSafeString(transform->id->href));
}

/**
 * @brief Prints transform's debug information to @p output in XML format.
 * @details Prints transform's debug information to @p output in XML format.
 * @param transform the pointer to transform.
 * @param output the pointer to output FILE.
 */
void
xmlSecTransformDebugXmlDump(xmlSecTransformPtr transform, FILE* output) {
    xmlSecAssert(xmlSecTransformIsValid(transform));
    xmlSecAssert(output != NULL);

    fprintf(output, "<Transform name=\"");
    xmlSecPrintXmlString(output, transform->id->name);
    fprintf(output, "\" href=\"");
    xmlSecPrintXmlString(output, transform->id->href);
    fprintf(output, "\" />\n");
}

/******************************************************************************
 *
 * Operations on transforms chain
 *
 *****************************************************************************/
/**
 * @brief Connects two transforms in the chain, inserting a conversion if needed.
 * @details If the data object is a node-set and the next transform requires octets,
 * the signature application MUST attempt to convert the node-set to an octet
 * stream using Canonical XML [XML-C14N].
 *
 * The story is different if the right transform is base64 decode
 * (http://www.w3.org/TR/xmldsig-core/#sec-Base-64):
 *
 * This transform requires an octet stream for input. If an XPath node-set
 * (or sufficiently functional alternative) is given as input, then it is
 * converted to an octet stream by performing operations logically equivalent
 * to 1) applying an XPath transform with expression self::text(), then 2)
 * taking the string-value of the node-set. Thus, if an XML element is
 * identified by a barename XPointer in the Reference URI, and its content
 * consists solely of base64 encoded character data, then this transform
 * automatically strips away the start and end tags of the identified element
 * and any of its descendant elements as well as any descendant comments and
 * processing instructions. The output of this transform is an octet stream.
 * @param left the pointer to left (prev) transform.
 * @param right the pointer to right (next) transform.
 * @param transformCtx the transform's chain processing context.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformConnect(
    xmlSecTransformPtr left,
    xmlSecTransformPtr right,
    xmlSecTransformCtxPtr transformCtx
) {
    xmlSecTransformDataType leftType;
    xmlSecTransformDataType rightType;
    xmlSecTransformId middleId;
    xmlSecTransformPtr middle;

    xmlSecAssert2(xmlSecTransformIsValid(left), -1);
    xmlSecAssert2(xmlSecTransformIsValid(right), -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    /* both transforms must be free: connecting a transform that already has a
     * neighbor would drop that link and corrupt the chains, and connecting a
     * transform to itself creates a loop the teardown cannot walk out of */
    if(left == right) {
        xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_OPERATION, xmlSecTransformGetName(left),
            "transform cannot be connected to itself");
        return(-1);
    }
    if((left->next != NULL) || (right->prev != NULL)) {
        xmlSecOtherError2(XMLSEC_ERRORS_R_INVALID_OPERATION, xmlSecTransformGetName(right),
            "transform already has a neighbor, left=\"%s\"",
            xmlSecErrorsSafeString(xmlSecTransformGetName(left)));
        return(-1);
    }
    /* @p left and @p right must not already belong to the same chain:
     * connecting the tail of a chain to its head would close a cycle
     * that teardown and traversal loops cannot walk out of. Walk the
     * chain starting at @p right (its ->next links are intact, as
     * @p left->next == NULL was checked above) and reject if @p left
     * is found. */
    if((left->prev != NULL) && (right->next != NULL)) {
        xmlSecTransformPtr cur;

        for(cur = right; cur != NULL; cur = cur->next) {
            if(cur == left) {
                xmlSecOtherError(XMLSEC_ERRORS_R_INVALID_OPERATION, xmlSecTransformGetName(left),
                    "transforms already belong to the same chain");
                return(-1);
            }
        }
    }

    leftType = xmlSecTransformGetDataType(left, xmlSecTransformModePop, transformCtx);
    rightType = xmlSecTransformGetDataType(right, xmlSecTransformModePush, transformCtx);

    /* happy case first: nothing needs to be done */
    if(
        (((leftType & xmlSecTransformDataTypeBin) != 0) && ((rightType & xmlSecTransformDataTypeBin) != 0)) ||
        (((leftType & xmlSecTransformDataTypeXml) != 0) && ((rightType & xmlSecTransformDataTypeXml) != 0))
    ) {

        left->next = right;
        right->prev = left;
        return(0);
    }

    if(((leftType & xmlSecTransformDataTypeBin) != 0) &&
        ((rightType & xmlSecTransformDataTypeXml) != 0)) {

        /* need to insert parser */
        middleId = xmlSecTransformXmlParserId;
    } else if(((leftType & xmlSecTransformDataTypeXml) != 0) &&
        ((rightType & xmlSecTransformDataTypeBin) != 0)) {

        /* need to insert c14n or special pre-base64 transform */
        if(xmlSecTransformCheckId(right, xmlSecTransformBase64Id)) {
            middleId = xmlSecTransformRemoveXmlTagsC14NId;
        } else {
            middleId = xmlSecTransformInclC14NId;
        }
    } else {
        xmlSecInvalidTransformError2(left,
            "transforms types do not match, right transform=\"%s\"",
            xmlSecErrorsSafeString(xmlSecTransformGetName(right)));
        return(-1);
    }

    /* Insert transform: the conversions chosen above (XML parser, Canonical XML, or
     * the special pre-Base64 string-value conversion) are mandated by the XML-DSIG
     * reference processing model (sec. 4.3.3.2) and are selected by the engine from
     * the chain data types. They are deliberately exempt from the ctx->enabledTransforms
     * allow-list checks. */
    middle = xmlSecTransformCreate(middleId);
    if(middle == NULL) {
        xmlSecInternalError("xmlSecTransformCreate", xmlSecTransformKlassGetName(middleId));
        return(-1);
    }
    left->next = middle;
    middle->prev = left;
    middle->next = right;
    right->prev = middle;
    return(0);
}

/**
 * @brief Removes @p transform from the chain.
 * @details If the transform is part of a transforms chain context, then
 * the caller is responsible for updating context pointers.
 * @param transform the pointer to xmlSecTransform structure.
 */
void
xmlSecTransformRemove(xmlSecTransformPtr transform) {
    xmlSecAssert(xmlSecTransformIsValid(transform));

    if(transform->next != NULL) {
        transform->next->prev = transform->prev;
    }
    if(transform->prev != NULL) {
        transform->prev->next = transform->next;
    }
    transform->next = transform->prev = NULL;
}


/******************************************************************************
 *
 * Default callbacks, most of the transforms can use them
 *
 *****************************************************************************/
/**
 * @brief Gets transform data type by analyzing available push/pop methods.
 * @details Gets transform input (@p mode is "push") or output (@p mode is "pop") data
 * type (binary or XML) by analyzing available pushBin/popBin/pushXml/popXml
 * methods.
 * @param transform the pointer to transform.
 * @param mode the data mode (push or pop).
 * @param transformCtx the transform's chain processing context.
 *
 * @return the transform's data type for the @p mode operation.
 */
xmlSecTransformDataType
xmlSecTransformDefaultGetDataType(xmlSecTransformPtr transform, xmlSecTransformMode mode,
                                  xmlSecTransformCtxPtr transformCtx) {
    xmlSecTransformDataType type = xmlSecTransformDataTypeUnknown;

    xmlSecAssert2(xmlSecTransformIsValid(transform), xmlSecTransformDataTypeUnknown);
    xmlSecAssert2(transformCtx != NULL, xmlSecTransformDataTypeUnknown);

    /* we'll try to guess the data type based on the handlers we have */
    switch(mode) {
        case xmlSecTransformModePush:
            if(transform->id->pushBin != NULL) {
                type |= xmlSecTransformDataTypeBin;
            }
            if(transform->id->pushXml != NULL) {
                type |= xmlSecTransformDataTypeXml;
            }
            break;
        case xmlSecTransformModePop:
            if(transform->id->popBin != NULL) {
                type |= xmlSecTransformDataTypeBin;
            }
            if(transform->id->popXml != NULL) {
                type |= xmlSecTransformDataTypeXml;
            }
            break;
        default:
            xmlSecUnsupportedEnumValueError("mode", mode, xmlSecTransformGetName(transform));
            return(xmlSecTransformDataTypeUnknown);
    }

    return(type);
}

/**
 * @brief Processes binary data via execute method and pushes results.
 * @details Processes binary @p data by calling transform's execute method and pushes
 * results to next transform. When @p transform is the last in the chain (i.e. its
 * next transform is NULL), the produced output is consumed (removed from the
 * transform's output buffer) instead of being pushed; this is required for the
 * processing loop to terminate. A transform that uses this method as the last one
 * in a chain must therefore store its results elsewhere (e.g. in a dedicated
 * buffer, as the membuf transform does).
 * The loop keeps calling the execute method until all input data is processed
 * (@p transform's input buffer is empty) and all produced output is pushed to the
 * next transform; the execute method is called with @p last set to 1 only once all
 * the input data is received. The transform klass must produce its final output and
 * consume its input in that call: a klass that leaves data in its input or output
 * buffer is rejected by xmlSecTransformCtxCheckFinished() when the chain finishes
 * (otherwise the data would be silently truncated).
 * @param transform the pointer to transform object.
 * @param data the input binary data.
 * @param dataSize the input data size.
 * @param final the flag: if set to 1 then it's the last
 *                      data chunk.
 * @param transformCtx the pointer to transform context object.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformDefaultPushBin(
    xmlSecTransformPtr transform,
    const xmlSecByte* data,
    xmlSecSize dataSize,
    int final,
    xmlSecTransformCtxPtr transformCtx
) {
    xmlSecSize inSize = 0;
    xmlSecSize outSize = 0;
    int finalData = 0;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(transformCtx != NULL, -1);
    xmlSecAssert2(transformCtx->binaryChunkSize > 0, -1);

    do {
        /* append data to input buffer */
        if(dataSize > 0) {
            xmlSecSize chunkSize;

            xmlSecAssert2(data != NULL, -1);

            chunkSize = dataSize;
            if(chunkSize > transformCtx->binaryChunkSize) {
                chunkSize = transformCtx->binaryChunkSize;
            }

            ret = xmlSecBufferAppend(&(transform->inBuf), data, chunkSize);
            if(ret < 0) {
                xmlSecInternalError2("xmlSecBufferAppend", xmlSecTransformGetName(transform),
                    "size=" XMLSEC_SIZE_FMT, chunkSize);
                return(-1);
            }

            /* keep track of the total input size received (saturated) */
            if(transform->inTotalSize <= (XMLSEC_SIZE_MAX - chunkSize)) {
                transform->inTotalSize += chunkSize;
            } else {
                transform->inTotalSize = XMLSEC_SIZE_MAX;
            }

            dataSize -= chunkSize;
            data += chunkSize;
        }

        /* process data */
        finalData = (((dataSize == 0) && (final != 0)) ? 1 : 0);
        ret = xmlSecTransformExecute(transform, finalData, transformCtx);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecTransformExecute", xmlSecTransformGetName(transform),
                "finalData=%d", finalData);
            return(-1);
        }

        /* push data to the next transform */
        inSize = xmlSecBufferGetSize(&(transform->inBuf));
        outSize = xmlSecBufferGetSize(&(transform->outBuf));
        if(inSize > 0) {
            finalData = 0;
        }

        /* we don't want to push too much */
        if(outSize > transformCtx->binaryChunkSize) {
            outSize = transformCtx->binaryChunkSize;
            finalData = 0;
        }
        if((transform->next != NULL) && ((outSize > 0) || (finalData != 0))) {
            ret = xmlSecTransformPushBin(transform->next,
                            xmlSecBufferGetData(&(transform->outBuf)),
                            outSize,
                            finalData,
                            transformCtx);
            if(ret < 0) {
                xmlSecInternalError3("xmlSecTransformPushBin", xmlSecTransformGetName(transform->next),
                    "final=%d;outSize=" XMLSEC_SIZE_FMT, finalData, outSize);
                return(-1);
            }
        }

        /* remove data anyway */
        if(outSize > 0) {
            ret = xmlSecBufferRemoveHead(&(transform->outBuf), outSize);
            if(ret < 0) {
                xmlSecInternalError2("xmlSecBufferRemoveHead", xmlSecTransformGetName(transform),
                    "size=" XMLSEC_SIZE_FMT, outSize);
                return(-1);
            }
        }
    } while((dataSize > 0) || (outSize > 0));

    return(0);
}

/**
 * @brief Pops and processes data via execute method, returns result.
 * @details Pops data from previous transform in the chain, processes data by calling
 * transform's execute method and returns result in the @p data buffer. The
 * size of returned data is placed in the @p dataSize.
 * The data from the previous transform is pulled until the previous transform
 * reports the end of the data stream (returns no data); the execute method is
 * called with @p last set to 1 in the iteration that received no more data.
 * The transform klass must produce its final output and consume its input in
 * that call: a klass that leaves data in its input or output buffer or that does
 * not report a final status is rejected by xmlSecTransformCtxCheckFinished()
 * (for push driven chains) or by xmlSecTransformPump() (for pull driven chains),
 * otherwise the data would be silently truncated.
 * @param transform the pointer to transform object.
 * @param data the buffer to store result data.
 * @param maxDataSize the size of the buffer @p data.
 * @param dataSize the pointer to returned data size.
 * @param transformCtx the pointer to transform context object.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformDefaultPopBin(
    xmlSecTransformPtr transform,
    xmlSecByte* data,
    xmlSecSize maxDataSize,
    xmlSecSize* dataSize,
    xmlSecTransformCtxPtr transformCtx
) {
    xmlSecSize outSize;
    int final = 0;
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(data != NULL, -1);
    xmlSecAssert2(dataSize != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);
    xmlSecAssert2(transformCtx->binaryChunkSize > 0, -1);

    while((xmlSecBufferGetSize(&(transform->outBuf)) == 0) && (final == 0)) {
        /* read data from previous transform if exist */
        if(transform->prev != NULL) {
            xmlSecSize inSize, chunkSize;

            inSize = xmlSecBufferGetSize(&(transform->inBuf));
            chunkSize = transformCtx->binaryChunkSize;

            /* make sure (inSize + chunkSize) does not overflow */
            if(inSize > (XMLSEC_SIZE_MAX - chunkSize)) {
                xmlSecInvalidSizeMoreThanError("inSize", inSize, (XMLSEC_SIZE_MAX - chunkSize), NULL);
                return(-1);
            }

            /* ensure that we have space for at least one data chunk */
            ret = xmlSecBufferSetMaxSize(&(transform->inBuf), inSize + chunkSize);
            if(ret < 0) {
                xmlSecInternalError2("xmlSecBufferSetMaxSize", xmlSecTransformGetName(transform),
                    "size=" XMLSEC_SIZE_FMT, (inSize + chunkSize));
                return(-1);
            }

            /* get data from previous transform */
            ret = xmlSecTransformPopBin(
                transform->prev,
                xmlSecBufferGetData(&(transform->inBuf)) + inSize,
                chunkSize,
                &chunkSize,
                transformCtx
            );
            if(ret < 0) {
                xmlSecInternalError("xmlSecTransformPopBin", xmlSecTransformGetName(transform->prev));
                return(-1);
            }

            /* adjust our size if needed */
            if(chunkSize > 0) {
                ret = xmlSecBufferSetSize(&(transform->inBuf), inSize + chunkSize);
                if(ret < 0) {
                    xmlSecInternalError2("xmlSecBufferSetSize", xmlSecTransformGetName(transform),
                        "size=" XMLSEC_SIZE_FMT, (inSize + chunkSize));
                    return(-1);
                }

                /* keep track of the total input size received (saturated) */
                if(transform->inTotalSize <= (XMLSEC_SIZE_MAX - chunkSize)) {
                    transform->inTotalSize += chunkSize;
                } else {
                    transform->inTotalSize = XMLSEC_SIZE_MAX;
                }

                /* the previous transform returned some data so we are not final:
                 * the loop condition guarantees that "final" is still 0 here */
            } else {
                /* the previous transform returned no data: accept this as the end of
                 * the data stream only if the previous transform itself is done with
                 * it, otherwise a klass that simply stops producing data (while
                 * keeping unprocessed input or unreturned output) would silently
                 * truncate the data (see xmlSecTransformPump()) */
                if(xmlSecTransformCheckFinished(transform->prev) != 1) {
                    xmlSecInternalError("xmlSecTransformCheckFinished",
                        xmlSecTransformGetName(transform->prev));
                    return(-1);
                }
                final = 1; /* the previous transform is done, we are done too */
            }
        } else {
            final = 1; /* no previous transform, we are "permanently final" */
        }

        /* execute our transform */
        ret = xmlSecTransformExecute(transform, final, transformCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformExecute", xmlSecTransformGetName(transform));
            return(-1);
        }
    }

    /* copy result (if any) */
    outSize = xmlSecBufferGetSize(&(transform->outBuf));
    if(outSize > maxDataSize) {
        outSize = maxDataSize;
    }

    /* we don't want to put too much */
    if(outSize > transformCtx->binaryChunkSize) {
        outSize = transformCtx->binaryChunkSize;
    }
    if(outSize > 0) {
        xmlSecAssert2(xmlSecBufferGetData(&(transform->outBuf)), -1);

        memcpy(data, xmlSecBufferGetData(&(transform->outBuf)), outSize);

        ret = xmlSecBufferRemoveHead(&(transform->outBuf), outSize);
        if(ret < 0) {
            xmlSecInternalError2("xmlSecBufferRemoveHead", xmlSecTransformGetName(transform),
                "size=" XMLSEC_SIZE_FMT, outSize);
            return(-1);
        }
    }

    /* set the result size */
    (*dataSize) = outSize;
    return(0);
}

/**
 * @brief Processes nodes via execute method and pushes result.
 * @details Processes @p nodes by calling transform's execute method and pushes
 * result to the next transform in the chain.
 * @param transform the pointer to transform object.
 * @param nodes the input nodes.
 * @param transformCtx the pointer to transform context object.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformDefaultPushXml(
    xmlSecTransformPtr transform,
    xmlSecNodeSetPtr nodes,
    xmlSecTransformCtxPtr transformCtx
) {
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(transform->inNodes == NULL, -1);
    xmlSecAssert2(transform->outNodes == NULL, -1);
    xmlSecAssert2(nodes != NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    /* execute our transform */
    transform->inNodes = nodes;
    ret = xmlSecTransformExecute(transform, 1, transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformExecute", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* push result to the next transform (if exists) */
    if(transform->next != NULL) {
        if(transform->outNodes == NULL) {
            xmlSecInvalidTransformError2(transform,
                "transform \"%s\" produced no output nodes",
                xmlSecErrorsSafeString(xmlSecTransformGetName(transform)));
            return(-1);
        }
        ret = xmlSecTransformPushXml(transform->next, transform->outNodes, transformCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformPushXml", xmlSecTransformGetName(transform->next));
            return(-1);
        }
    }
    return(0);
}

/**
 * @brief Pops data, processes via execute method, and returns result nodes.
 * @details Pops data from previous transform in the chain, processes the data
 * by calling transform's execute method and returns result in @p nodes.
 * @param transform the pointer to transform object.
 * @param nodes the pointer to store pointer to result nodes.
 * @param transformCtx the pointer to transform context object.
 *
 * @return 0 on success or a negative value if an error occurs.
 */
int
xmlSecTransformDefaultPopXml(
    xmlSecTransformPtr transform,
    xmlSecNodeSetPtr* nodes,
    xmlSecTransformCtxPtr transformCtx
) {
    int ret;

    xmlSecAssert2(xmlSecTransformIsValid(transform), -1);
    xmlSecAssert2(transform->inNodes == NULL, -1);
    xmlSecAssert2(transform->outNodes == NULL, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    /* pop result from the prev transform (if exists) */
    if(transform->prev != NULL) {
        ret = xmlSecTransformPopXml(transform->prev, &(transform->inNodes), transformCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformPopXml", xmlSecTransformGetName(transform->prev));
            return(-1);
        }
    }

    /* execute our transform */
    ret = xmlSecTransformExecute(transform, 1, transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformExecute", xmlSecTransformGetName(transform));
        return(-1);
    }

    /* return result if requested */
    if(nodes != NULL) {
        (*nodes) = transform->outNodes;
    }

    return(0);
}

/******************************************************************************
 *
 * Transform Ids list
 *
 *****************************************************************************/
static xmlSecPtrListKlass xmlSecTransformIdListKlass = {
    BAD_CAST "transform-ids-list",
    NULL,                                                       /* xmlSecPtrDuplicateItemMethod duplicateItem; */
    NULL,                                                       /* xmlSecPtrDestroyItemMethod destroyItem; */
    NULL,                                                       /* xmlSecPtrDebugDumpItemMethod debugDumpItem; */
    NULL,                                                       /* xmlSecPtrDebugDumpItemMethod debugXmlDumpItem; */
};

/**
 * @brief Gets the transform id list klass.
 *
 * @return pointer to the transform id list klass.
 */
xmlSecPtrListId
xmlSecTransformIdListGetKlass(void) {
    return(&xmlSecTransformIdListKlass);
}

/**
 * @brief Looks up @p transformId in @p list.
 * @param list the pointer to transform ids list.
 * @param transformId the transform klass.
 *
 * @return 1 if @p transformId is found in the @p list, 0 if not and a negative
 * value if an error occurs.
 */
int
xmlSecTransformIdListFind(xmlSecPtrListPtr list, xmlSecTransformId transformId) {
    xmlSecSize i, size;

    xmlSecAssert2(xmlSecPtrListCheckId(list, xmlSecTransformIdListId), -1);
    xmlSecAssert2(transformId != NULL, -1);

    size = xmlSecPtrListGetSize(list);
    for(i = 0; i < size; ++i) {
        if((xmlSecTransformId)xmlSecPtrListGetItem(list, i) == transformId) {
            return(1);
        }
    }
    return(0);
}

/**
 * @brief Looks up a transform klass by href and usage in the list.
 * @details Looks up a transform klass in the list with given @p href and @p usage in @p list.
 * @param list the pointer to transform ids list.
 * @param href the desired transform klass href.
 * @param usage the desired transform usage.
 *
 * @return the transform klass if found or xmlSecTransformIdUnknown otherwise.
 */
xmlSecTransformId
xmlSecTransformIdListFindByHref(xmlSecPtrListPtr list, const xmlChar* href,
                            xmlSecTransformUsage usage) {
    xmlSecTransformId transformId;
    xmlSecSize i, size;

    xmlSecAssert2(xmlSecPtrListCheckId(list, xmlSecTransformIdListId), xmlSecTransformIdUnknown);
    xmlSecAssert2(href != NULL, xmlSecTransformIdUnknown);

    size = xmlSecPtrListGetSize(list);
    for(i = 0; i < size; ++i) {
        transformId = (xmlSecTransformId)xmlSecPtrListGetItem(list, i);
        xmlSecAssert2(transformId != xmlSecTransformIdUnknown, xmlSecTransformIdUnknown);

        if(((usage & transformId->usage) != 0) && (transformId->href != NULL) &&
           xmlStrEqual(href, transformId->href)) {
           return(transformId);
        }
    }
    return(xmlSecTransformIdUnknown);
}

/**
 * @brief Looks up a transform klass by name and usage in the list.
 * @details Looks up a transform klass in the list with given @p name and @p usage in @p list.
 * @param list the pointer to transform ids list.
 * @param name the desired transform klass name.
 * @param usage the desired transform usage.
 *
 * @return the transform klass if found or xmlSecTransformIdUnknown otherwise.
 */
xmlSecTransformId
xmlSecTransformIdListFindByName(xmlSecPtrListPtr list, const xmlChar* name,
                            xmlSecTransformUsage usage) {
    xmlSecTransformId transformId;
    xmlSecSize i, size;

    xmlSecAssert2(xmlSecPtrListCheckId(list, xmlSecTransformIdListId), xmlSecTransformIdUnknown);
    xmlSecAssert2(name != NULL, xmlSecTransformIdUnknown);

    size = xmlSecPtrListGetSize(list);
    for(i = 0; i < size; ++i) {
        transformId = (xmlSecTransformId)xmlSecPtrListGetItem(list, i);
        xmlSecAssert2(transformId != xmlSecTransformIdUnknown, xmlSecTransformIdUnknown);

        if(
            ((usage & transformId->usage) != 0) &&
            (transformId->name != NULL) &&
            xmlStrEqual(name, transformId->name)
        ) {

           return(transformId);
        }
    }
    return(xmlSecTransformIdUnknown);
}

/**
 * @brief Prints transform ids list debug information to @p output.
 * @details Prints transform ids list debug information to @p output.
 * @param list the pointer to transform ids list.
 * @param output the pointer to output FILE.
 */
void
xmlSecTransformIdListDebugDump(xmlSecPtrListPtr list, FILE* output) {
    xmlSecTransformId transformId;
    xmlSecSize i, size;

    xmlSecAssert(xmlSecPtrListCheckId(list, xmlSecTransformIdListId));
    xmlSecAssert(output != NULL);

    size = xmlSecPtrListGetSize(list);
    for(i = 0; i < size; ++i) {
        transformId = (xmlSecTransformId)xmlSecPtrListGetItem(list, i);
        xmlSecAssert(transformId != NULL);
        xmlSecAssert(transformId->name != NULL);

        if(i > 0) {
            fprintf(output, ",\"%s\"", (const char*)transformId->name);
        } else {
            fprintf(output, "\"%s\"", (const char*)transformId->name);
        }
    }
    fprintf(output, "\n");
}

/**
 * @brief Prints transform ids list debug information to @p output in XML format.
 * @details Prints transform ids list debug information to @p output in XML format.
 * @param list the pointer to transform ids list.
 * @param output the pointer to output FILE.
 */
void
xmlSecTransformIdListDebugXmlDump(xmlSecPtrListPtr list, FILE* output) {
    xmlSecTransformId transformId;
    xmlSecSize i, size;

    xmlSecAssert(xmlSecPtrListCheckId(list, xmlSecTransformIdListId));
    xmlSecAssert(output != NULL);

    fprintf(output, "<TransformIdsList>\n");
    size = xmlSecPtrListGetSize(list);
    for(i = 0; i < size; ++i) {
        transformId = (xmlSecTransformId)xmlSecPtrListGetItem(list, i);
        xmlSecAssert(transformId != NULL);
        xmlSecAssert(transformId->name != NULL);

        fprintf(output, "<TransformId name=\"");
        xmlSecPrintXmlString(output, transformId->name);
        fprintf(output, "\" />\n");
    }
    fprintf(output, "</TransformIdsList>\n");
}

/******************************************************************************
 *
 * IO buffers for transforms
 *
 *****************************************************************************/
typedef struct _xmlSecTransformIOBuffer                 xmlSecTransformIOBuffer,
                                                        *xmlSecTransformIOBufferPtr;
typedef enum {
    xmlSecTransformIOBufferModeRead,
    xmlSecTransformIOBufferModeWrite
} xmlSecTransformIOBufferMode;

struct _xmlSecTransformIOBuffer {
    xmlSecTransformIOBufferMode         mode;
    xmlSecTransformPtr                  transform;
    xmlSecTransformCtxPtr               transformCtx;
};

static xmlSecTransformIOBufferPtr xmlSecTransformIOBufferCreate (xmlSecTransformIOBufferMode mode,
                                                                 xmlSecTransformPtr transform,
                                                                 xmlSecTransformCtxPtr transformCtx);
static void     xmlSecTransformIOBufferDestroy                  (xmlSecTransformIOBufferPtr buffer);
static int      xmlSecTransformIOBufferRead                     (xmlSecTransformIOBufferPtr buffer,
                                                                 xmlSecByte *buf,
                                                                 int len);
static int      xmlSecTransformIOBufferWrite                    (xmlSecTransformIOBufferPtr buffer,
                                                                 const xmlSecByte *buf,
                                                                 int len);
static int      xmlSecTransformIOBufferClose                    (xmlSecTransformIOBufferPtr buffer);


/**
 * @brief Creates an output buffer to write data to @p transform.
 * @details Creates output buffer to write data to @p transform.
 * @param transform the pointer to transform.
 * @param transformCtx the pointer to transform context object.
 *
 * @return pointer to new output buffer or NULL if an error occurs.
 */
xmlOutputBufferPtr
xmlSecTransformCreateOutputBuffer(xmlSecTransformPtr transform, xmlSecTransformCtxPtr transformCtx) {
    xmlSecTransformIOBufferPtr buffer;
    xmlSecTransformDataType type;
    xmlOutputBufferPtr output;

    xmlSecAssert2(xmlSecTransformIsValid(transform), NULL);
    xmlSecAssert2(transformCtx != NULL, NULL);

    /* check that we have binary push method for this transform */
    type = xmlSecTransformGetDataType(transform, xmlSecTransformModePush, transformCtx);
    if((type & xmlSecTransformDataTypeBin) == 0) {
        xmlSecInvalidTransformError2(transform,
            "push binary data not supported, type=\"" XMLSEC_ENUM_FMT "\"",
            XMLSEC_ENUM_CAST(type));
        return(NULL);
    }

    buffer = xmlSecTransformIOBufferCreate(xmlSecTransformIOBufferModeWrite, transform, transformCtx);
    if(buffer == NULL) {
        xmlSecInternalError("xmlSecTransformIOBufferCreate",
                            xmlSecTransformGetName(transform));
        return(NULL);
    }

    output = xmlOutputBufferCreateIO((xmlOutputWriteCallback)xmlSecTransformIOBufferWrite,
                                     (xmlOutputCloseCallback)xmlSecTransformIOBufferClose,
                                     buffer,
                                     NULL);
    if(output == NULL) {
        xmlSecXmlError("xmlOutputBufferCreateIO", xmlSecTransformGetName(transform));
        xmlSecTransformIOBufferDestroy(buffer);
        return(NULL);
    }

    return(output);
}

/**
 * @brief Creates an input buffer to read data from @p transform.
 * @details Creates input buffer to read data from @p transform.
 * @param transform the pointer to transform.
 * @param transformCtx the pointer to transform context object.
 *
 * @return pointer to new input buffer or NULL if an error occurs.
 */
xmlParserInputBufferPtr
xmlSecTransformCreateInputBuffer(xmlSecTransformPtr transform, xmlSecTransformCtxPtr transformCtx) {
    xmlSecTransformIOBufferPtr buffer;
    xmlSecTransformDataType type;
    xmlParserInputBufferPtr input;

    xmlSecAssert2(xmlSecTransformIsValid(transform), NULL);
    xmlSecAssert2(transformCtx != NULL, NULL);

    /* check that we have binary pop method for this transform */
    type = xmlSecTransformGetDataType(transform, xmlSecTransformModePop, transformCtx);
    if((type & xmlSecTransformDataTypeBin) == 0) {
        xmlSecInvalidTransformError2(transform,
            "pop binary data not supported, type=\"" XMLSEC_ENUM_FMT "\"",
            XMLSEC_ENUM_CAST(type));
        return(NULL);
    }

    buffer = xmlSecTransformIOBufferCreate(xmlSecTransformIOBufferModeRead, transform, transformCtx);
    if(buffer == NULL) {
        xmlSecInternalError("xmlSecTransformIOBufferCreate",
                            xmlSecTransformGetName(transform));
        return(NULL);
    }

    input = xmlParserInputBufferCreateIO((xmlInputReadCallback)xmlSecTransformIOBufferRead,
                                     (xmlInputCloseCallback)xmlSecTransformIOBufferClose,
                                     buffer,
                                     XML_CHAR_ENCODING_NONE);
    if(input == NULL) {
        xmlSecXmlError("xmlParserInputBufferCreateIO", xmlSecTransformGetName(transform));
        xmlSecTransformIOBufferDestroy(buffer);
        return(NULL);
    }

    return(input);
}

static xmlSecTransformIOBufferPtr
xmlSecTransformIOBufferCreate(xmlSecTransformIOBufferMode mode, xmlSecTransformPtr transform,
                              xmlSecTransformCtxPtr transformCtx) {
    xmlSecTransformIOBufferPtr buffer;

    xmlSecAssert2(xmlSecTransformIsValid(transform), NULL);
    xmlSecAssert2(transformCtx != NULL, NULL);

    buffer = (xmlSecTransformIOBufferPtr)xmlMalloc(sizeof(xmlSecTransformIOBuffer));
    if(buffer == NULL) {
        xmlSecMallocError(sizeof(xmlSecTransformIOBuffer), NULL);
        return(NULL);
    }
    memset(buffer, 0, sizeof(xmlSecTransformIOBuffer));

    buffer->mode = mode;
    buffer->transform = transform;
    buffer->transformCtx = transformCtx;

    return(buffer);
}

static void
xmlSecTransformIOBufferDestroy(xmlSecTransformIOBufferPtr buffer) {
    xmlSecAssert(buffer != NULL);

    memset(buffer, 0, sizeof(xmlSecTransformIOBuffer));
    xmlFree(buffer);
}

static int
xmlSecTransformIOBufferRead(xmlSecTransformIOBufferPtr buffer, xmlSecByte *buf, int len) {
    xmlSecSize size;
    int ret;
    int res;

    xmlSecAssert2(buffer != NULL, -1);
    xmlSecAssert2(buffer->mode == xmlSecTransformIOBufferModeRead, -1);
    xmlSecAssert2(xmlSecTransformIsValid(buffer->transform), -1);
    xmlSecAssert2(buffer->transformCtx != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);

    XMLSEC_SAFE_CAST_INT_TO_SIZE(len, size, return(-1), xmlSecTransformGetName(buffer->transform));
    ret = xmlSecTransformPopBin(buffer->transform, buf, size, &size, buffer->transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformPopBin", xmlSecTransformGetName(buffer->transform));
        return(-1);
    }

    /* IO transform may return less data than requested or even no data at all (eg waiting for more input) */
    XMLSEC_SAFE_CAST_SIZE_TO_INT(size, res, return(-1), NULL);
    return(res);
}

static int
xmlSecTransformIOBufferWrite(xmlSecTransformIOBufferPtr buffer,
                            const xmlSecByte *buf, int len) {
    xmlSecSize size;
    int ret;
    int res;

    xmlSecAssert2(buffer != NULL, -1);
    xmlSecAssert2(buffer->mode == xmlSecTransformIOBufferModeWrite, -1);
    xmlSecAssert2(xmlSecTransformIsValid(buffer->transform), -1);
    xmlSecAssert2(buffer->transformCtx != NULL, -1);
    xmlSecAssert2(buf != NULL, -1);

    XMLSEC_SAFE_CAST_INT_TO_SIZE(len, size, return(-1), xmlSecTransformGetName(buffer->transform));
    ret = xmlSecTransformPushBin(buffer->transform, buf, size, 0, buffer->transformCtx);
    if(ret < 0) {
        xmlSecInternalError("xmlSecTransformPushBin",
                            xmlSecTransformGetName(buffer->transform));
        return(-1);
    }
    XMLSEC_SAFE_CAST_SIZE_TO_INT(size, res, return(-1), NULL);
    return(res);
}

static int
xmlSecTransformIOBufferClose(xmlSecTransformIOBufferPtr buffer) {
    int ret;

    xmlSecAssert2(buffer != NULL, -1);
    xmlSecAssert2(xmlSecTransformIsValid(buffer->transform), -1);
    xmlSecAssert2(buffer->transformCtx != NULL, -1);

    /* need to flush write buffer before destroying */
    if(buffer->mode == xmlSecTransformIOBufferModeWrite) {
        ret = xmlSecTransformPushBin(buffer->transform, NULL, 0, 1, buffer->transformCtx);
        if(ret < 0) {
            xmlSecInternalError("xmlSecTransformPushBin", xmlSecTransformGetName(buffer->transform));
            xmlSecTransformIOBufferDestroy(buffer);
            return(-1);
        }
    }

    xmlSecTransformIOBufferDestroy(buffer);
    return(0);
}
