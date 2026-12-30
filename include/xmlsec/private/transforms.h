/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_PRIVATE_TRANSFORMS_H
#define XMLSEC_PRIVATE_TRANSFORMS_H

/* Private file warning */
#ifndef XMLSEC_ALLOW_PRIVATE_HEADERS
#ifndef XMLSEC_PRIVATE
#pragma message("This file contains private xmlsec definitions and should not be used outside xmlsec or xmlsec-crypto libraries. The API in this file is unstable and subject to change without notice.")
#endif /* XMLSEC_PRIVATE */
#endif /* XMLSEC_ALLOW_PRIVATE_HEADERS */

#include <libxml/hash.h>

#include <xmlsec/transforms.h>

#include <xmlsec/private/buffer.h>
#include <xmlsec/private/hashset.h>
#include <xmlsec/private/nodeset.h>
#include <xmlsec/private/transforms_ctx.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/******************************************************************************
 *
 * xmlSecTransform
 *
 *****************************************************************************/

/**
 * @brief The transform structure.
 */
typedef struct _xmlSecTransform {
    xmlSecTransformId                   id;  /**< the transform id (pointer to the transform klass). */
    xmlSecTransformOperation            operation;  /**< the transform's operation. */
    xmlSecTransformStatus               status;  /**< the current status. */
    xmlNodePtr                          hereNode;  /**< the pointer to transform's &lt;dsig:Transform/&gt; node. */

    /* transforms chain */
    xmlSecTransformPtr                  next;  /**< the pointer to next transform in the chain. */
    xmlSecTransformPtr                  prev;  /**< the pointer to previous transform in the chain. */

    /* binary data */
    xmlSecBuffer                        inBuf;  /**< the input binary data buffer. */
    xmlSecBuffer                        outBuf;  /**< the output binary data buffer. */

    /* xml data */
    xmlSecNodeSetPtr                    inNodes;  /**< the input XML nodes. */
    xmlSecNodeSetPtr                    outNodes;  /**< the output XML nodes. */

    /* used for some transform (e.g. KDF) to determine the desired output size */
    xmlSecSize                          expectedOutputSize;  /**< the expected transform output size (e.g. for KDF transforms). */

    /* transform flags */
    unsigned int                        flags;  /**< the transform flags (eg user specified vs inserted by XMLSec). */

    /* used for empty input checks */
    xmlSecSize                          inTotalSize;  /**< the total size of the input binary data received by the transform so far. */

    /* reserved for the future */
    void*                               reserved0;  /**< reserved for the future. */
} xmlSecTransform;

/**
 * @brief Macro. Returns transform name.
 * @param transform the pointer to transform.
 */
#define xmlSecTransformGetName(transform) \
        ((xmlSecTransformIsValid((transform))) ? \
          xmlSecTransformIdGetName((transform)->id) : NULL)

/**
 * @brief Macro. Returns 1 if @p transform is valid.
 * @details Macro. Returns 1 if the @p transform is valid or 0 otherwise.
 * @param transform the pointer to transform.
 */
#define xmlSecTransformIsValid(transform) \
        ((( transform ) != NULL) && \
         (( transform )->id != NULL) && \
         (( transform )->id->klassSize >= sizeof(xmlSecTransformKlass)) && \
         (( transform )->id->objSize >= sizeof(xmlSecTransform)) && \
         (( transform )->id->name != NULL))

/**
 * @brief Macro. Returns 1 if @p transform has id @p i.
 * @details Macro. Returns 1 if the @p transform is valid and has specified id @p i
 * or 0 otherwise.
 * @param transform the pointer to transform.
 * @param i the transform id.
 */
#define xmlSecTransformCheckId(transform, i) \
        (xmlSecTransformIsValid(( transform )) && \
        ((((const xmlSecTransformId) (( transform )->id))) == ( i )))

/**
 * @brief Macro. Returns 1 if @p transform has at least @p size bytes.
 * @details Macro. Returns 1 if the @p transform is valid and has at least @p size
 * bytes or 0 otherwise.
 * @param transform the pointer to transform.
 * @param size the transform object size.
 */
#define xmlSecTransformCheckSize(transform, size) \
        (xmlSecTransformIsValid(( transform )) && \
        ((( transform )->id->objSize) >= ( size )))

XMLSEC_EXPORT xmlSecTransformPtr        xmlSecTransformCreate           (xmlSecTransformId id);
XMLSEC_EXPORT void                      xmlSecTransformDestroy          (xmlSecTransformPtr transform);

XMLSEC_EXPORT int                       xmlSecTransformUriTypeCheck     (xmlSecTransformUriType type,
                                                                         const xmlChar* uri);
XMLSEC_EXPORT xmlSecTransformPtr        xmlSecTransformNodeRead         (xmlNodePtr node,
                                                                         xmlSecTransformUsage usage,
                                                                         xmlSecTransformCtxPtr transformCtx);
XMLSEC_EXPORT int                       xmlSecTransformPump             (xmlSecTransformPtr left,
                                                                         xmlSecTransformPtr right,
                                                                         xmlSecTransformCtxPtr transformCtx);
XMLSEC_EXPORT int                       xmlSecTransformSetKey           (xmlSecTransformPtr transform,
                                                                         xmlSecKeyPtr key);
XMLSEC_EXPORT int                       xmlSecTransformSetKeyReq        (xmlSecTransformPtr transform,
                                                                         xmlSecKeyReqPtr keyReq);
XMLSEC_EXPORT xmlSecTransformDataType   xmlSecTransformGetDataType      (xmlSecTransformPtr transform,
                                                                         xmlSecTransformMode mode,
                                                                         xmlSecTransformCtxPtr transformCtx);
XMLSEC_EXPORT const xmlSecTransformId*  xmlSecTransformGetExtraAlgorithms(xmlSecTransformPtr transform);

XMLSEC_EXPORT int                       xmlSecTransformPushBin          (xmlSecTransformPtr transform,
                                                                         const xmlSecByte* data,
                                                                         xmlSecSize dataSize,
                                                                         int final,
                                                                         xmlSecTransformCtxPtr transformCtx);
XMLSEC_EXPORT int                       xmlSecTransformPopBin           (xmlSecTransformPtr transform,
                                                                         xmlSecByte* data,
                                                                         xmlSecSize maxDataSize,
                                                                         xmlSecSize* dataSize,
                                                                         xmlSecTransformCtxPtr transformCtx);
XMLSEC_EXPORT int                       xmlSecTransformPushXml          (xmlSecTransformPtr transform,
                                                                         xmlSecNodeSetPtr nodes,
                                                                         xmlSecTransformCtxPtr transformCtx);
XMLSEC_EXPORT int                       xmlSecTransformPopXml           (xmlSecTransformPtr transform,
                                                                         xmlSecNodeSetPtr* nodes,
                                                                         xmlSecTransformCtxPtr transformCtx);
XMLSEC_EXPORT int                       xmlSecTransformExecute          (xmlSecTransformPtr transform,
                                                                         int last,
                                                                         xmlSecTransformCtxPtr transformCtx);
XMLSEC_EXPORT int                       xmlSecTransformVerify           (xmlSecTransformPtr transform,
                                                                         const xmlSecByte* data,
                                                                         xmlSecSize dataSize,
                                                                         xmlSecTransformCtxPtr transformCtx);
XMLSEC_EXPORT int                       xmlSecTransformVerifyNodeContent(xmlSecTransformPtr transform,
                                                                         xmlNodePtr node,
                                                                         xmlSecTransformCtxPtr transformCtx);

XMLSEC_EXPORT int                       xmlSecTransformConnect          (xmlSecTransformPtr left,
                                                                         xmlSecTransformPtr right,
                                                                         xmlSecTransformCtxPtr transformCtx);
XMLSEC_EXPORT void                      xmlSecTransformRemove           (xmlSecTransformPtr transform);


/******************************************************************************
 *
 * Default callbacks, most of the transforms can use them
 *
 *****************************************************************************/
XMLSEC_EXPORT xmlSecTransformDataType   xmlSecTransformDefaultGetDataType(xmlSecTransformPtr transform,
                                                                 xmlSecTransformMode mode,
                                                                 xmlSecTransformCtxPtr transformCtx);
XMLSEC_EXPORT int                       xmlSecTransformDefaultPushBin(xmlSecTransformPtr transform,
                                                                 const xmlSecByte* data,
                                                                 xmlSecSize dataSize,
                                                                 int final,
                                                                 xmlSecTransformCtxPtr transformCtx);
XMLSEC_EXPORT int                       xmlSecTransformDefaultPopBin(xmlSecTransformPtr transform,
                                                                 xmlSecByte* data,
                                                                 xmlSecSize maxDataSize,
                                                                 xmlSecSize* dataSize,
                                                                 xmlSecTransformCtxPtr transformCtx);
XMLSEC_EXPORT int                       xmlSecTransformDefaultPushXml(xmlSecTransformPtr transform,
                                                                 xmlSecNodeSetPtr nodes,
                                                                 xmlSecTransformCtxPtr transformCtx);
XMLSEC_EXPORT int                       xmlSecTransformDefaultPopXml(xmlSecTransformPtr transform,
                                                                 xmlSecNodeSetPtr* nodes,
                                                                 xmlSecTransformCtxPtr transformCtx);

/******************************************************************************
 *
 * IO buffers for transforms
 *
 *****************************************************************************/
XMLSEC_EXPORT xmlOutputBufferPtr        xmlSecTransformCreateOutputBuffer(xmlSecTransformPtr transform,
                                                                 xmlSecTransformCtxPtr transformCtx);
XMLSEC_EXPORT xmlParserInputBufferPtr   xmlSecTransformCreateInputBuffer(xmlSecTransformPtr transform,
                                                                 xmlSecTransformCtxPtr transformCtx);

/******************************************************************************
 *
 * xmlSecTransformKlass
 *
 *****************************************************************************/

/**
 * @brief The transform klass.
 */
typedef const struct _xmlSecTransformKlass              xmlSecTransformKlass;


/**
 * @brief The transform specific initialization method.
 * @param transform the pointer to transform object.
 * @return 0 on success or a negative value otherwise.
 */
typedef int             (*xmlSecTransformInitializeMethod)      (xmlSecTransformPtr transform);

/**
 * @brief The transform specific destroy method.
 * @param transform the pointer to transform object.
 */
typedef void            (*xmlSecTransformFinalizeMethod)        (xmlSecTransformPtr transform);

/**
 * @brief The transform specific method to query data type in a mode.
 * @details The transform specific method to query information about transform
 * data type in specified mode @p mode.
 * @param transform the pointer to transform object.
 * @param mode the mode.
 * @param transformCtx the pointer to transform context object.
 * @return transform data type.
 */
typedef xmlSecTransformDataType (*xmlSecTransformGetDataTypeMethod)(xmlSecTransformPtr transform,
                                                                 xmlSecTransformMode mode,
                                                                 xmlSecTransformCtxPtr transformCtx);

/**
 * @brief The transform specific method to read data from XML node.
 * @details The transform specific method to read the transform data from
 * the @p node.
 * @param transform the pointer to transform object.
 * @param node the pointer to &lt;dsig:Transform/&gt; node.
 * @param transformCtx the pointer to transform context object.
 * @return 0 on success or a negative value otherwise.
 */
typedef int             (*xmlSecTransformNodeReadMethod)        (xmlSecTransformPtr transform,
                                                                 xmlNodePtr node,
                                                                 xmlSecTransformCtxPtr transformCtx);

/**
 * @brief The transform specific method to write transform info to XML.
 * @details The transform specific method to write transform information to an XML node @p node.
 * @param transform the pointer to transform object.
 * @param node the pointer to &lt;dsig:Transform/&gt; node.
 * @param transformCtx the pointer to transform context object.
 * @return 0 on success or a negative value otherwise.
 */
typedef int             (*xmlSecTransformNodeWriteMethod)       (xmlSecTransformPtr transform,
                                                                 xmlNodePtr node,
                                                                 xmlSecTransformCtxPtr transformCtx);

/**
 * @brief Transform specific method to set key requirements.
 * @details Transform specific method to set transform's key requirements.
 * @param transform the pointer to transform object.
 * @param keyReq the pointer to key requirements structure.
 * @return 0 on success or a negative value otherwise.
 */
typedef int             (*xmlSecTransformSetKeyRequirementsMethod)(xmlSecTransformPtr transform,
                                                                 xmlSecKeyReqPtr keyReq);

/**
 * @brief The transform specific method to set the key.
 * @details The transform specific method to set the key for use.
 * @param transform the pointer to transform object.
 * @param key the pointer to key.
 * @return 0 on success or a negative value otherwise.
 */
typedef int             (*xmlSecTransformSetKeyMethod)          (xmlSecTransformPtr transform,
                                                                 xmlSecKeyPtr key);

/**
 * @brief The transform specific method to verify processing results.
 * @details The transform specific method to verify transform processing results
 * (used by digest and signature transforms). This method sets the status
 * member of the xmlSecTransform structure to either #xmlSecTransformStatusOk
 * if verification succeeded or #xmlSecTransformStatusFail otherwise.
 * @param transform the pointer to transform object.
 * @param data the input buffer.
 * @param dataSize the size of input buffer @p data.
 * @param transformCtx the pointer to transform context object.
 * @return 0 on success or a negative value otherwise.
 */
typedef int             (*xmlSecTransformVerifyMethod)          (xmlSecTransformPtr transform,
                                                                 const xmlSecByte* data,
                                                                 xmlSecSize dataSize,
                                                                 xmlSecTransformCtxPtr transformCtx);
/**
 * @brief The transform specific method to push binary data down the chain.
 * @details The transform specific method to process data from @p data and push
 * result to the next transform in the chain. A custom method must update the transform's
 * "inTotalSize" member the way #xmlSecTransformDefaultPushBin does, otherwise the empty input
 * check in xmlSecTransformExecute fails closed and rejects valid non empty input.
 * When @p final is set to 1 the method must consume all the input data and push all the
 * produced output to the next transform, otherwise the transforms chain execution fails
 * with an error instead of silently truncating the data (see #xmlSecTransformExecuteMethod).
 * @param transform the pointer to transform object.
 * @param data the input binary data.
 * @param dataSize the input data size.
 * @param final the flag: if set to 1 then it's the last
 *                              data chunk.
 * @param transformCtx the pointer to transform context object.
 * @return 0 on success or a negative value otherwise.
 */
typedef int             (*xmlSecTransformPushBinMethod)         (xmlSecTransformPtr transform,
                                                                 const xmlSecByte* data,
                                                                 xmlSecSize dataSize,
                                                                 int final,
                                                                 xmlSecTransformCtxPtr transformCtx);
/**
 * @brief The transform specific method to pop binary data from the chain.
 * @details The transform specific method to pop data from the previous transform
 * in the chain and return the result in the @p data buffer. The size of returned
 * data is placed in the @p dataSize. A custom method must update the transform's
 * "inTotalSize" member the way #xmlSecTransformDefaultPopBin does, otherwise the empty input
 * check in xmlSecTransformExecute fails closed and rejects valid non empty input.
 * Once the previous transform reports the end of the data stream (returns no data) the method
 * must return the transform's final output, otherwise the transforms chain execution or
 * #xmlSecTransformPump fails with an error instead of silently truncating the data
 * (see #xmlSecTransformExecuteMethod).
 * @param transform the pointer to transform object.
 * @param data the buffer to store result data.
 * @param maxDataSize the size of the buffer @p data.
 * @param dataSize the pointer to returned data size.
 * @param transformCtx the pointer to transform context object.
 * @return 0 on success or a negative value otherwise.
 */
typedef int             (*xmlSecTransformPopBinMethod)          (xmlSecTransformPtr transform,
                                                                 xmlSecByte* data,
                                                                 xmlSecSize maxDataSize,
                                                                 xmlSecSize* dataSize,
                                                                 xmlSecTransformCtxPtr transformCtx);
/**
 * @brief The transform specific method to push XML nodes down the chain.
 * @details The transform specific method to process @p nodes and push result to the next
 * transform in the chain.
 * @param transform the pointer to transform object.
 * @param nodes the input nodes.
 * @param transformCtx the pointer to transform context object.
 * @return 0 on success or a negative value otherwise.
 */
typedef int             (*xmlSecTransformPushXmlMethod)         (xmlSecTransformPtr transform,
                                                                 xmlSecNodeSetPtr nodes,
                                                                 xmlSecTransformCtxPtr transformCtx);
/**
 * @brief The transform specific method to pop XML nodes from the chain.
 * @details The transform specific method to pop data from previous transform in the chain,
 * process the data and return result in @p nodes.
 * @param transform the pointer to transform object.
 * @param nodes the pointer to store pointer to result nodes.
 * @param transformCtx the pointer to transform context object.
 * @return 0 on success or a negative value otherwise.
 */
typedef int             (*xmlSecTransformPopXmlMethod)          (xmlSecTransformPtr transform,
                                                                 xmlSecNodeSetPtr* nodes,
                                                                 xmlSecTransformCtxPtr transformCtx);
/**
 * @brief Transform specific data processing method.
 * @details Transform specific method to process a chunk of data.
 * When @p last is set to 1 the method must process all the data received so far:
 * the transform's input buffer must be empty and everything the transform produced
 * must be in its output buffer (or pushed to the next transform) when this method
 * returns. The transforms chain execution functions verify that no data is left in
 * the buffers of any transform in the chain when the data stream ends and fail with
 * an error instead of silently truncating the processed data.
 * @param transform the pointer to transform object.
 * @param last the flag: if set to 1 then it's the last data chunk.
 * @param transformCtx the pointer to transform context object.
 * @return 0 on success or a negative value otherwise.
 */
typedef int             (*xmlSecTransformExecuteMethod)         (xmlSecTransformPtr transform,
                                                                 int last,
                                                                 xmlSecTransformCtxPtr transformCtx);
/**
 * @brief The transform specific method to get the extra algorithms.
 * @details The transform specific method to get the list of the extra algorithms
 * (transform ids) associated with the transform. The returned list must be NULL
 * terminated; the method must return NULL if there are no extra algorithms.
 * @param transform the pointer to transform object.
 * @return NULL terminated list of transform ids or NULL if there are no extra algorithms.
 */
typedef const xmlSecTransformId* (*xmlSecTransformGetExtraAlgorithmsMethod)
                                                                (xmlSecTransformPtr transform);
/**
 * @brief The transform klass description structure.
 */
typedef const struct _xmlSecTransformKlass {
    /* data */
    xmlSecSize                          klassSize;  /**< the transform klass structure size. */
    xmlSecSize                          objSize;    /**< the transform object size. */
    const xmlChar*                      name;   /**< the transform's name. */
    const xmlChar*                      href;   /**< the transform's identification string (href). */
    xmlSecTransformUsage                usage;  /**< the allowed transform usages. */

    /* methods */
    xmlSecTransformInitializeMethod     initialize; /**< the initialization method. */
    xmlSecTransformFinalizeMethod       finalize;   /**< the finalization (destroy) function. */

    xmlSecTransformNodeReadMethod       readNode;   /**< the XML node read method. */
    xmlSecTransformNodeWriteMethod      writeNode;  /**< the XML node write method. */

    xmlSecTransformSetKeyRequirementsMethod     setKeyReq;  /**< the set key requirements method. */
    xmlSecTransformSetKeyMethod         setKey;  /**< the set key method. */
    xmlSecTransformVerifyMethod         verify;  /**< the verify method (for digest and signature transforms). */
    xmlSecTransformGetDataTypeMethod    getDataType;  /**< the input/output data type query method. */

    xmlSecTransformPushBinMethod        pushBin; /**< the binary data "push through chain" processing method. */
    xmlSecTransformPopBinMethod         popBin;  /**< the binary data "pop from chain" processing method. */
    xmlSecTransformPushXmlMethod        pushXml; /**< the XML data "push through chain" processing method. */
    xmlSecTransformPopXmlMethod         popXml;  /**< the XML data "pop from chain" processing method. */

    /* low level method */
    xmlSecTransformExecuteMethod        execute;  /**< the low level data processing method used by default implementations of #pushBin, #popBin, #pushXml and #popXml. */
    xmlSecTransformGetExtraAlgorithmsMethod     getExtraAlgorithms;  /**< the extra algorithms method (NULL terminated list of transform ids or NULL). */

    /* reserved for the future */
    void*                               reserved1;  /**< reserved for the future. */
} xmlSecTransformKlass;

/**
 * @brief Macro. Returns 1 if @p id is a valid transform klass.
 * @details Macro. Returns 1 if @p id is not NULL, @p id->klassSize is at
 * least sizeof(xmlSecTransformKlass), @p id->objSize is at least
 * sizeof(xmlSecTransform) and @p id->name is not NULL, or 0 otherwise.
 * @param id the pointer to transform klass.
 */
#define xmlSecTransformKlassIsValid(id) \
        ((( id ) != NULL) && \
         (( id )->klassSize >= sizeof(xmlSecTransformKlass)) && \
         (( id )->objSize >= sizeof(xmlSecTransform)) && \
         (( id )->name != NULL))

XMLSEC_EXPORT xmlSecPtrHashSetPtr xmlSecTransformIdsGet         (void);
XMLSEC_EXPORT int               xmlSecTransformIdsInit          (void);
XMLSEC_EXPORT void              xmlSecTransformIdsShutdown      (void);
XMLSEC_EXPORT int               xmlSecTransformIdsRegisterDefault(void);
XMLSEC_EXPORT int               xmlSecTransformIdsRegister      (xmlSecTransformId id);


/******************************************************************************
 *
 * Transform Ids list
 *
 *****************************************************************************/
/**
 * @brief Transform klasses list klass.
 */
#define xmlSecTransformIdListId xmlSecTransformIdListGetKlass()
XMLSEC_EXPORT xmlSecPtrListId   xmlSecTransformIdListGetKlass   (void);

XMLSEC_EXPORT int               xmlSecTransformIdListFind       (xmlSecPtrListPtr list,
                                                                 xmlSecTransformId transformId);
XMLSEC_EXPORT xmlSecTransformId xmlSecTransformIdListFindByHref (xmlSecPtrListPtr list,
                                                                 const xmlChar* href,
                                                                 xmlSecTransformUsage usage);

XMLSEC_EXPORT xmlSecTransformId xmlSecTransformIdListFindByName (xmlSecPtrListPtr list,
                                                                 const xmlChar* name,
                                                                 xmlSecTransformUsage usage);
XMLSEC_EXPORT void              xmlSecTransformIdListDebugDump  (xmlSecPtrListPtr list,
                                                                 FILE* output);
XMLSEC_EXPORT void              xmlSecTransformIdListDebugXmlDump(xmlSecPtrListPtr list,
                                                                 FILE* output);


/******************************************************************************
 *
 * xmlSecTransform defaults
 *
 *****************************************************************************/

/**
 * @brief The max number of distinct SourceId values collected from the
 * &lt;mdssi:RelationshipReference/&gt; elements of a relationship transform.
 * @details SourceId values are stored in a hash table, so this limit caps the
 * number of distinct SourceId values (and thus the size of the hash table);
 * duplicate values map to an existing entry and are not counted against the
 * limit. Real-world signed packages reference only a handful of
 * relationships, so the default limit of 100 is generous.
 */
#ifndef XMLSEC_TRANSFORMS_RELATIONSHIP_MAX_SOURCE_IDS
#define XMLSEC_TRANSFORMS_RELATIONSHIP_MAX_SOURCE_IDS           100
#endif /* XMLSEC_TRANSFORMS_RELATIONSHIP_MAX_SOURCE_IDS */


/******************************************************************************
 *
 * XMLSec transform helpers
 *
 *****************************************************************************/
XMLSEC_EXPORT void              xmlSecTransformBase64SetLineSize        (xmlSecTransformPtr transform,
                                                                         xmlSecSize lineSize);

XMLSEC_EXPORT int               xmlSecTransformInputURIOpen             (xmlSecTransformPtr transform,
                                                                         const xmlChar* uri);
XMLSEC_EXPORT int               xmlSecTransformInputURIClose            (xmlSecTransformPtr transform);

XMLSEC_EXPORT xmlSecBufferPtr   xmlSecTransformMemBufGetBuffer          (xmlSecTransformPtr transform);
XMLSEC_EXPORT void              xmlSecTransformMemBufMakeSecure         (xmlSecTransformPtr transform);

XMLSEC_EXPORT int               xmlSecTransformXPointerSetExpr          (xmlSecTransformPtr transform,
                                                                         const xmlChar* expr,
                                                                         xmlSecNodeSetType nodeSetType,
                                                                         xmlNodePtr hereNode);

XMLSEC_EXPORT XMLSEC_DEPRECATED int               xmlSecTransformVisa3DHackSetID        (xmlSecTransformPtr transform,
                                                                                         const xmlChar* id);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_PRIVATE_TRANSFORMS_H */
