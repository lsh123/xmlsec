/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library command line utility: command line parsing routines.
 */
#ifndef XMLSEC_APPS_CMDLINE_H
#define XMLSEC_APPS_CMDLINE_H

#include <stdio.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

typedef struct _xmlSecAppCmdLineParam           xmlSecAppCmdLineParam,
                                                *xmlSecAppCmdLineParamPtr;
typedef struct _xmlSecAppCmdLineValue           xmlSecAppCmdLineValue,
                                                *xmlSecAppCmdLineValuePtr;
typedef struct _xmlSecAppCmdLineFlag            xmlSecAppCmdLineFlag,
                                                *xmlSecAppCmdLineFlagPtr;
typedef unsigned int                            xmlSecAppCmdLineTopic;

#define xmlSecAppCmdLineParamFlagNone                   0x0000
#define xmlSecAppCmdLineParamFlagParamNameValue         0x0001
#define xmlSecAppCmdLineParamFlagMultipleValues         0x0002

#define XMLSEC_STDOUT_FILENAME                          "-"

typedef enum {
    xmlSecAppCmdLineParamTypeFlag,
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamTypeNumber,
    xmlSecAppCmdLineParamTypeTime,
    xmlSecAppCmdLineParamTypeGmtTime
} xmlSecAppCmdLineParamType;

struct _xmlSecAppCmdLineParam {
    xmlSecAppCmdLineTopic       topics;
    const char*                 fullName;
    const char*                 shortName;
    const char*                 help;
    xmlSecAppCmdLineParamType   type;
    int                         flags;
    xmlSecAppCmdLineValuePtr    value;
};

/**
 * A single entry of the flags table used by xmlSecAppCmdLineParamGetFlags():
 * it maps a flag name used on the command line to the bit (or bits) this
 * name stands for in a flags bit mask.
 */
struct _xmlSecAppCmdLineFlag {
    const char*                 name;   /**< the command line name of the flag. */
    unsigned int                flag;   /**< the bit mask this name stands for. */
};

int             xmlSecAppCmdLineParamIsSet              (xmlSecAppCmdLineParamPtr param);
const char*     xmlSecAppCmdLineParamGetString          (xmlSecAppCmdLineParamPtr param);
const char*     xmlSecAppCmdLineParamGetStringList      (xmlSecAppCmdLineParamPtr param);
int             xmlSecAppCmdLineParamGetInt             (xmlSecAppCmdLineParamPtr param,
                                                         int def);
time_t          xmlSecAppCmdLineParamGetTime            (xmlSecAppCmdLineParamPtr param,
                                                         time_t def);
int             xmlSecAppCmdLineParamGetFlags           (xmlSecAppCmdLineParamPtr param,
                                                         const xmlSecAppCmdLineFlag table[],
                                                         unsigned int* flags);

int             xmlSecAppCmdLineParamsListParse         (xmlSecAppCmdLineParamPtr* params,
                                                         xmlSecAppCmdLineTopic topics,
                                                         int argc,
                                                         const char** argv,
                                                         int pos);
void            xmlSecAppCmdLineParamsListClean         (xmlSecAppCmdLineParamPtr* params);
void            xmlSecAppCmdLineParamsListPrint         (xmlSecAppCmdLineParamPtr* params,
                                                         xmlSecAppCmdLineTopic topics,
                                                         FILE* output);

struct _xmlSecAppCmdLineValue {
    xmlSecAppCmdLineParamPtr    param;
    const char*                 paramNameValue;
    const char*                 strValue;
    const char*                 strListValue;
    int                         intValue;
    time_t                      timeValue;
    xmlSecAppCmdLineValuePtr    next;
};


xmlSecAppCmdLineValuePtr xmlSecAppCmdLineValueCreate    (xmlSecAppCmdLineParamPtr param);
void                     xmlSecAppCmdLineValueDestroy   (xmlSecAppCmdLineValuePtr value);


#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_APPS_CMDLINE_H */
