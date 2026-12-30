/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @addtogroup xmlsec_core_transforms
 * @brief [Enveloped signature transform](https://www.w3.org/TR/xmldsig-core1/#sec-EnvelopedSignature) implementation.
 */
#include "globals.h"

#include <libxml/tree.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/errors.h>
#include <xmlsec/private/transforms.h>

/******************************************************************************
 *
 *  Enveloped transform
 *
 *****************************************************************************/
static int      xmlSecTransformEnvelopedExecute         (xmlSecTransformPtr transform,
                                                         int last,
                                                         xmlSecTransformCtxPtr transformCtx);


static xmlSecTransformKlass xmlSecTransformEnvelopedKlass = {
    /* klass/object sizes */
    sizeof(xmlSecTransformKlass),               /* xmlSecSize klassSize */
    sizeof(xmlSecTransform),                    /* xmlSecSize objSize */

    xmlSecNameEnveloped,                        /* const xmlChar* name; */
    xmlSecHrefEnveloped,                        /* const xmlChar* href; */
    xmlSecTransformUsageDSigTransform,          /* xmlSecTransformUsage usage; */

    NULL,                                       /* xmlSecTransformInitializeMethod initialize; */
    NULL,                                       /* xmlSecTransformFinalizeMethod finalize; */
    NULL,                                       /* xmlSecTransformNodeReadMethod readNode; */
    NULL,                                       /* xmlSecTransformNodeWriteMethod writeNode; */
    NULL,                                       /* xmlSecTransformSetKeyRequirementsMethod setKeyReq; */
    NULL,                                       /* xmlSecTransformSetKeyMethod setKey; */
    NULL,                                       /* xmlSecTransformVerifyMethod verify; */
    xmlSecTransformDefaultGetDataType,          /* xmlSecTransformGetDataTypeMethod getDataType; */
    NULL,                                       /* xmlSecTransformPushBinMethod pushBin; */
    NULL,                                       /* xmlSecTransformPopBinMethod popBin; */
    xmlSecTransformDefaultPushXml,              /* xmlSecTransformPushXmlMethod pushXml; */
    xmlSecTransformDefaultPopXml,               /* xmlSecTransformPopXmlMethod popXml; */
    xmlSecTransformEnvelopedExecute,            /* xmlSecTransformExecuteMethod execute; */
    NULL,                                       /* xmlSecTransformGetExtraAlgorithmsMethod getExtraAlgorithms; */
    NULL,                                       /* void* reserved1; */
};

/**
 * @brief Gets the enveloped signature transform klass.
 * @details The enveloped transform klass (https://www.w3.org/TR/xmldsig-core1/#sec-EnvelopedSignature):
 *
 * An enveloped signature transform T removes the whole Signature element
 * containing T from the digest calculation of the Reference element
 * containing T. The entire string of characters used by an XML processor
 * to match the Signature with the XML production element is removed.
 * The output of the transform is equivalent to the output that would
 * result from replacing T with an XPath transform containing the following
 * XPath parameter element:
 *
 * @code{.xml}
 *   <XPath xmlns:dsig="...">
 *     count(ancestor-or-self::dsig:Signature |
 *     here()/ancestor::dsig:Signature[1]) >
 *     count(ancestor-or-self::dsig:Signature)
 *   </XPath>
 * @endcode
 *
 * The input and output requirements of this transform are identical to
 * those of the XPath transform, but may only be applied to a node-set from
 * its parent XML document. Note that it is not necessary to use an XPath
 * expression evaluator to create this transform. However, this transform
 * MUST produce output in exactly the same manner as the XPath transform
 * parameterized by the XPath expression above.
 *
 * @return enveloped transform klass.
 */
xmlSecTransformId
xmlSecTransformEnvelopedGetKlass(void) {
    return(&xmlSecTransformEnvelopedKlass);
}

static int
xmlSecTransformEnvelopedExecute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr transformCtx) {
    xmlNodePtr signatureNode;
    xmlSecNodeSetPtr nodesExceptSignature;

    xmlSecAssert2(xmlSecTransformCheckId(transform, xmlSecTransformEnvelopedId), -1);
    xmlSecAssert2(transform->hereNode != NULL, -1);
    xmlSecAssert2(transform->outNodes == NULL, -1);
    xmlSecAssert2(last != 0, -1);
    xmlSecAssert2(transformCtx != NULL, -1);

    /* a detached subtree has a NULL doc everywhere, so the pointer-equality
     * document checks below would both pass (NULL == NULL) and the node set
     * would be built from a NULL document */
    if(transform->hereNode->doc == NULL) {
        xmlSecOtherError(XMLSEC_ERRORS_R_TRANSFORM_SAME_DOCUMENT_REQUIRED, xmlSecTransformGetName(transform),
            "enveloped transform node is not attached to a document");
        return(-1);
    }

    if((transform->inNodes != NULL) && (transform->inNodes->doc != transform->hereNode->doc)) {
        xmlSecOtherError(XMLSEC_ERRORS_R_TRANSFORM_SAME_DOCUMENT_REQUIRED, xmlSecTransformGetName(transform),
            "enveloped transform input must be from the same document");
        return(-1);
    }

    /* find signature node and build a nodes set with all document nodes except the signature subtree */
    signatureNode = xmlSecFindParent(transform->hereNode, xmlSecNodeSignature, xmlSecDSigNs);
    if(signatureNode == NULL) {
        xmlSecNodeNotFoundError("xmlSecFindParent", transform->hereNode, xmlSecNodeSignature,
            xmlSecTransformGetName(transform));
        return(-1);
    }

    /* the nodes set below is built from the signature node's document, so make
     * sure that it is the document of the transform's "here" node too: doc
     * pointers can go stale after manual tree surgery (unlink or re-parent
     * without a recursive doc fix-up) and the mismatch would otherwise go
     * undetected when there is no input node set: the internal assert inside
     * xmlSecNodeSetAdd() that checks document equality is only reached when
     * an input node set is present */
    if(signatureNode->doc != transform->hereNode->doc) {
        xmlSecOtherError(XMLSEC_ERRORS_R_TRANSFORM_SAME_DOCUMENT_REQUIRED, xmlSecTransformGetName(transform),
            "enveloped transform signature node must be from the same document as the transform node");
        return(-1);
    }

    nodesExceptSignature = xmlSecNodeSetGetChildren(signatureNode->doc, signatureNode, 1, 1);
    if(nodesExceptSignature == NULL) {
        xmlSecInternalError2("xmlSecNodeSetGetChildren", xmlSecTransformGetName(transform),
            "node=%s", xmlSecErrorsSafeString(xmlSecNodeGetName(signatureNode)));
        return(-1);
    }

    /* intersect all document nodes except the <dsig:Signature/> subtree with input nodes (if they exist) */
    transform->outNodes = xmlSecNodeSetAdd(transform->inNodes, nodesExceptSignature, xmlSecNodeSetIntersection);
    if(transform->outNodes == NULL) {
        xmlSecInternalError("xmlSecNodeSetAdd", xmlSecTransformGetName(transform));
        xmlSecNodeSetDestroy(nodesExceptSignature);
        return(-1);
    }

    return(0);
}
