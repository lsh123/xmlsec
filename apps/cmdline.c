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
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <time.h>
#include <string.h>
#include <assert.h>
#include <errno.h>
#include <limits.h>

#include <xmlsec/xmlsec.h>
#include "cmdline.h"

static int                      xmlSecAppCmdLineMatchParam      (const char* argvParam,
                                                                 const char* paramName,
                                                                 int canHaveNameString);
static xmlSecAppCmdLineParamPtr xmlSecAppCmdLineParamsListFind  (xmlSecAppCmdLineParamPtr* params,
                                                                 xmlSecAppCmdLineTopic topics,
                                                                 const char* name);
static int                      xmlSecAppCmdLineParamRead       (xmlSecAppCmdLineParamPtr param,
                                                                 const char** argv,
                                                                 int argc,
                                                                 int pos);
static int                      xmlSecAppCmdLineIntParamRead    (const char* str,
                                                                  int* value);
static int                      xmlSecAppCmdLineTimeParamRead   (const char* str,
                                                                  time_t* t,
                                                                  int is_gmt_time);
static const char*              xmlSecAppCmdLineParamGetName    (xmlSecAppCmdLineParamPtr param);

#if defined(_MSC_VER)
#define XMLSEC_MKGMTIME  _mkgmtime
#else /* defined(_MSC_VER) */
#define XMLSEC_MKGMTIME  xmlSecAppGetGmtTime

static time_t                   xmlSecAppGetGmtTime             (struct tm* timeptr);
#endif /* defined(_MSC_VER) */

int
xmlSecAppCmdLineParamIsSet(xmlSecAppCmdLineParamPtr param) {
    return(((param != NULL) && (param->value != NULL)) ? 1 : 0);
}

/*
 * Returns a human-readable name for error messages: the full name if
 * defined, otherwise the short name. The parameter struct allows either
 * name to be NULL, so this must not be used as a plain "%s" argument.
 */
static const char*
xmlSecAppCmdLineParamGetName(xmlSecAppCmdLineParamPtr param) {
    if(param->fullName != NULL) {
        return(param->fullName);
    }
    if(param->shortName != NULL) {
        return(param->shortName);
    }
    return("unknown");
}

/**< Returns the value as a string. Prints an error message to stderr and returns NULL if the parameter is not a string. */
const char*
xmlSecAppCmdLineParamGetString(xmlSecAppCmdLineParamPtr param) {
    if(param == NULL) {
        fprintf(stderr, "Error: parameter is NULL.\n");
        return(NULL);
    }
    if(param->type != xmlSecAppCmdLineParamTypeString) {
        fprintf(stderr, "Error: parameter \"%s\" is not a string.\n", xmlSecAppCmdLineParamGetName(param));
        return(NULL);
    }
    return((param->value != NULL) ? param->value->strValue : NULL);
}

/**< Returns the value as a NUL-separated list of strings (with a terminating NUL).
 * Note: for parameters declared with the multiple-values flag, only the first
 * value's list is returned; callers that need every value must walk the
 * parameter's value list (param->value) directly. */
const char*
xmlSecAppCmdLineParamGetStringList(xmlSecAppCmdLineParamPtr param) {
    if(param == NULL) {
        fprintf(stderr, "Error: parameter is NULL.\n");
        return(NULL);
    }
    if(param->type != xmlSecAppCmdLineParamTypeStringList) {
        fprintf(stderr, "Error: parameter \"%s\" is not a string list.\n", xmlSecAppCmdLineParamGetName(param));
        return(NULL);
    }
    return((param->value != NULL) ? param->value->strListValue : NULL);
}

/**< Returns the value as an integer. Prints an error message to stderr and returns def if the parameter is not an integer. */
int
xmlSecAppCmdLineParamGetInt(xmlSecAppCmdLineParamPtr param, int def) {
    if(param == NULL) {
        fprintf(stderr, "Error: parameter is NULL.\n");
        return(def);
    }
    if(param->type != xmlSecAppCmdLineParamTypeNumber) {
        fprintf(stderr, "Error: parameter \"%s\" is not an integer.\n", xmlSecAppCmdLineParamGetName(param));
        return(def);
    }
    return((param->value != NULL) ? param->value->intValue : def);
}

/**< Returns the value as a time. Prints an error message to stderr and returns def if the parameter is not a time. */
time_t
xmlSecAppCmdLineParamGetTime(xmlSecAppCmdLineParamPtr param, time_t def) {
    if(param == NULL) {
        fprintf(stderr, "Error: parameter is NULL.\n");
        return(def);
    }
    if((param->type != xmlSecAppCmdLineParamTypeTime) && (param->type != xmlSecAppCmdLineParamTypeGmtTime)) {
        fprintf(stderr, "Error: parameter \"%s\" is not a time.\n", xmlSecAppCmdLineParamGetName(param));
        return(def);
    }
    return((param->value != NULL) ? param->value->timeValue : def);
}

/**< Applies the values of a string list parameter to the given flags bit mask: every name found in
 * @p table sets the corresponding bits and a name prefixed with "no-" clears them. The value of
 * @p flags on entry is used as a starting point, so passing the default flags value allows overriding
 * just a part of the defaults. @p table must be an array of flags with the last
 * element of the array having the NULL name.
 *
 * All the values of the parameter are applied in the order they were read (a parameter can hold
 * more than one value when it has the #xmlSecAppCmdLineParamFlagMultipleValues flag), so a name
 * in a later value may override the same bit set by an earlier one.
 *
 * Prints an error message to stderr and returns -1 if the parameter is
 * not a string list or contains a name that is not in @p table. */
int
xmlSecAppCmdLineParamGetFlags(
    xmlSecAppCmdLineParamPtr param,
    const xmlSecAppCmdLineFlag table[],
    unsigned int* flags
) {
    xmlSecAppCmdLineValuePtr value;
    const xmlSecAppCmdLineFlag* flag;
    const char* string;
    const char* name;
    int negate;

    if((param == NULL) || (table == NULL) || (flags == NULL)) {
        fprintf(stderr, "Error: parameter or flags are NULL.\n");
        return(-1);
    }
    if(param->type != xmlSecAppCmdLineParamTypeStringList) {
        fprintf(stderr, "Error: parameter \"%s\" is not a string list.\n",
            xmlSecAppCmdLineParamGetName(param));
        return(-1);
    }

    for(value = param->value; value != NULL; value = value->next) {
        string = value->strListValue;
        while((string != NULL) && (string[0] != '\0')) {
            name = string;
            negate = 0;
            if(strncmp(name, "no-", 3) == 0) {
                name += 3;
                negate = 1;
            }
            for(flag = table; flag->name != NULL; ++flag) {
                if(strcmp(name, flag->name) == 0) {
                    break;
                }
            }
            if(flag->name == NULL) {
                fprintf(stderr, "Error: invalid flag \"%s\" for option \"%s\".\n", string,
                    xmlSecAppCmdLineParamGetName(param));
                fprintf(stderr, "The valid flags for option \"%s\" are:",
                    xmlSecAppCmdLineParamGetName(param));
                for(flag = table; flag->name != NULL; ++flag) {
                    fprintf(stderr, " %s", flag->name);
                }
                fprintf(stderr, " (a flag can be prefixed with \"no-\" to clear it).\n");
                return(-1);
            }
            if(negate != 0) {
                (*flags) &= ~(flag->flag);
            } else {
                (*flags) |= flag->flag;
            }
            string += strlen(string) + 1;
        }
    }
    return(0);
}

/** @p params specifies the list of command line parameters to parse and should be
 * NULL terminated.
 */
int
xmlSecAppCmdLineParamsListParse(
    xmlSecAppCmdLineParamPtr* params,
    xmlSecAppCmdLineTopic topics,
    int argc,
    const char** argv,
    int pos
) {
    xmlSecAppCmdLineParamPtr param;
    int ii;
    int ret;

    assert(params != NULL);
    assert(argv != NULL);

    while((pos < argc) && (argv[pos][0] == '-') && (strcmp(argv[pos], XMLSEC_STDOUT_FILENAME) != 0)) {
        param = xmlSecAppCmdLineParamsListFind(params, topics, argv[pos]);
        if(param == NULL) {
            fprintf(stderr, "Error: parameter \"%s\" is not supported or the requested feature might have been disabled during compilation.\n", argv[pos]);
            return(-1);
        }

        ret = xmlSecAppCmdLineParamRead(param, argv, argc, pos);
        if(ret < pos) {
            fprintf(stderr, "Error: failed to parse parameter \"%s\".\n", argv[pos]);
            return(-1);
        }
        pos = ret + 1;
    }

    /* check that all parameters at the end are filenames */
    for(ii = pos; (ii < argc); ++ii) {
        if((argv[ii][0] == '-') && (strcmp(argv[ii], XMLSEC_STDOUT_FILENAME) != 0)) {
            fprintf(stderr, "Error: filename is expected instead of parameter \"%s\".\n", argv[ii]);
            return(-1);
        }
    }

    /* done */
    return(pos);
}

void
xmlSecAppCmdLineParamsListClean(xmlSecAppCmdLineParamPtr* params) {
    xmlSecAppCmdLineValuePtr tmp;
    size_t i;

    assert(params != NULL);

    for(i = 0; params[i] != NULL; ++i) {
        while(params[i]->value != NULL) {
            tmp = params[i]->value;
            params[i]->value = params[i]->value->next;
            xmlSecAppCmdLineValueDestroy(tmp);
        }
    }
}

void
xmlSecAppCmdLineParamsListPrint(xmlSecAppCmdLineParamPtr* params,
                                xmlSecAppCmdLineTopic topics,
                                FILE* output) {
    size_t i;

    assert(params != NULL);
    assert(output != NULL);

    for(i = 0; params[i] != NULL; ++i) {
        if(((params[i]->topics & topics) != 0) && (params[i]->help != NULL)) {
            fprintf(output, "  %s\n", params[i]->help);
        }
    }
}

xmlSecAppCmdLineValuePtr
xmlSecAppCmdLineValueCreate(xmlSecAppCmdLineParamPtr param) {
    xmlSecAppCmdLineValuePtr value;

    assert(param != NULL);
    value = (xmlSecAppCmdLineValuePtr) malloc(sizeof(xmlSecAppCmdLineValue));
    if(value == NULL) {
        fprintf(stderr, "Error: malloc failed (" XMLSEC_SIZE_T_FMT " bytes).\n",
            sizeof(xmlSecAppCmdLineValue));
        return(NULL);
    }
    memset(value, 0, sizeof(xmlSecAppCmdLineValue));

    value->param = param;
    return(value);
}

void
xmlSecAppCmdLineValueDestroy(xmlSecAppCmdLineValuePtr value) {
    assert(value != NULL);

    if(value->strListValue != NULL) {
        free((void*)value->strListValue);
    }
    free(value);
}

/* removes the last value from the parameter's value list and destroys it; used to
 * roll back a partially parsed value when parsing fails after the value has been
 * linked into the list (note: strValue/paramNameValue point into argv and are not
 * freed by xmlSecAppCmdLineValueDestroy()) */
static void
xmlSecAppCmdLineParamValueRemoveLast(xmlSecAppCmdLineParamPtr param) {
    xmlSecAppCmdLineValuePtr cur;
    xmlSecAppCmdLineValuePtr prev = NULL;

    assert(param != NULL);
    assert(param->value != NULL);

    cur = param->value;
    while(cur->next != NULL) {
        prev = cur;
        cur = cur->next;
    }
    if(prev != NULL) {
        prev->next = NULL;
    } else {
        param->value = NULL;
    }
    xmlSecAppCmdLineValueDestroy(cur);
}

static int
xmlSecAppCmdLineMatchParam(const char* argvParam, const char* paramName,
                           int canHaveNameString) {
    assert(argvParam != NULL);
    assert(paramName != NULL);

    if(canHaveNameString != 0) {
        size_t len = strlen(paramName);
        if(strncmp(argvParam, paramName, len) != 0) {
            return(0);
        }
        if((argvParam[len] != '\0') && (argvParam[len] != ':')) {
            return(0);
        }
        return(1);
    } else if(strcmp(argvParam, paramName) == 0) {
        return(1);
    }
    return(0);
}

/** @p params should be NULL-terminated. */
static xmlSecAppCmdLineParamPtr
xmlSecAppCmdLineParamsListFind(
    xmlSecAppCmdLineParamPtr* params,
    xmlSecAppCmdLineTopic topics,
    const char* name
) {
    size_t ii;
    int canHaveNameString;

    assert(params != NULL);
    assert(name != NULL);

    for(ii = 0; (params[ii] != NULL); ++ii) {
        const xmlSecAppCmdLineParamPtr param = params[ii];

        if((param->topics & topics) == 0) {
            continue;
        }
        canHaveNameString = ((param->flags & xmlSecAppCmdLineParamFlagParamNameValue) != 0) ? 1 : 0;
        if(param->fullName != NULL) {
            if(xmlSecAppCmdLineMatchParam(name, param->fullName, canHaveNameString) == 1) {
                return(param);
            }
        }
        if(param->shortName != NULL) {
            if(xmlSecAppCmdLineMatchParam(name, param->shortName, canHaveNameString) == 1) {
                return(param);
            }
        }
    }

    return(NULL);
}

static int
xmlSecAppCmdLineParamRead(xmlSecAppCmdLineParamPtr param, const char** argv, int argc, int pos) {
    xmlSecAppCmdLineValuePtr value;
    xmlSecAppCmdLineValuePtr prev = NULL;
    char* buf;
    size_t strValueLen;

    assert(param != NULL);
    assert(argv != NULL);
    assert(pos < argc);

    /* first find the previous value in the list */
    if((param->flags & xmlSecAppCmdLineParamFlagMultipleValues) != 0) {
        prev = param->value;
        while((prev != NULL) && (prev->next != NULL)) {
            prev = prev->next;
        }
    } else if(param->value != NULL) {
        fprintf(stderr, "Error: only one parameter \"%s\" is allowed.\n", argv[pos]);
        return(-1);
    }

    /* create new value and add to the list */
    value = xmlSecAppCmdLineValueCreate(param);
    if(value == NULL) {
        fprintf(stderr, "Error: failed to create value for parameter \"%s\".\n", argv[pos]);
        return(-1);
    }
    if(prev != NULL) {
        assert(prev->next == NULL);
        prev->next = value;
    } else {
        param->value = value;
    }

    /* if we can have a string value after the name, parse it */
    if((param->flags & xmlSecAppCmdLineParamFlagParamNameValue) != 0) {
        /* argv[] entries are const char*, while strchr() takes a non-const
         * char*; the cast is safe because strchr() does not modify the string. */
        value->paramNameValue = strchr((char*)argv[pos], ':');
        if(value->paramNameValue != NULL) {
            ++value->paramNameValue;
        }
    }

    switch(param->type) {
        case xmlSecAppCmdLineParamTypeFlag:
            /* do nothing */
            break;
        case xmlSecAppCmdLineParamTypeString:
            if(pos + 1 >= argc) {
                fprintf(stderr, "Error: string argument expected for parameter \"%s\".\n", argv[pos]);
                xmlSecAppCmdLineParamValueRemoveLast(param);
                return(-1);
            }
            value->strValue = argv[++pos];
            break;
        case xmlSecAppCmdLineParamTypeStringList:
            if(pos + 1 >= argc) {
                fprintf(stderr, "Error: string list argument expected for parameter \"%s\".\n", argv[pos]);
                xmlSecAppCmdLineParamValueRemoveLast(param);
                return(-1);
            }
            value->strValue = argv[++pos];
            strValueLen = strlen(value->strValue);
            /*
             * reject lists with empty entries (an empty string, a leading or
             * a trailing comma, or a doubled comma) before the NUL conversion
             * below; a zero-length entry would silently truncate the list
             * walk in the consumers of the list
             */
            if((value->strValue[0] == '\0') || (value->strValue[0] == ',') ||
               (strstr(value->strValue, ",,") != NULL) ||
               ((strValueLen > 1) && (value->strValue[strValueLen - 1] == ','))) {
                fprintf(stderr, "Error: empty entry found in the comma-separated list for parameter \"%s\".\n", argv[pos - 1]);
                xmlSecAppCmdLineParamValueRemoveLast(param);
                return(-1);
            }
            /* we need +2 here to include \0 for the end of the string itself plus additional \0 to indicate end of the list */
            buf = (char*)malloc(strValueLen + 2);
            if(buf == NULL) {
                fprintf(stderr, "Error: failed to allocate memory (" XMLSEC_SIZE_T_FMT " bytes).\n",
                    strValueLen + 2);
                xmlSecAppCmdLineParamValueRemoveLast(param);
                return(-1);
            }
            memset(buf, 0, strValueLen + 2);
            memcpy(buf, value->strValue, strValueLen);
            value->strListValue = buf;
            while((*buf) != '\0') {
                if((*buf) == ',') {
                    (*buf) = '\0';
                }
                ++buf;
            }
            break;
        case xmlSecAppCmdLineParamTypeNumber:
            if(pos + 1 >= argc) {
                fprintf(stderr, "Error: integer argument expected for parameter \"%s\".\n", argv[pos]);
                xmlSecAppCmdLineParamValueRemoveLast(param);
                return(-1);
            }
            value->strValue = argv[++pos];
            if(xmlSecAppCmdLineIntParamRead(value->strValue, &(value->intValue)) < 0) {
                fprintf(stderr, "Error: integer argument \"%s\" is invalid.\n", value->strValue);
                xmlSecAppCmdLineParamValueRemoveLast(param);
                return(-1);
            }
            break;
        case xmlSecAppCmdLineParamTypeTime:
            if(pos + 1 >= argc) {
                fprintf(stderr, "Error: time argument expected for parameter \"%s\".\n", argv[pos]);
                xmlSecAppCmdLineParamValueRemoveLast(param);
                return(-1);
            }
            value->strValue = argv[++pos];
            if(xmlSecAppCmdLineTimeParamRead(value->strValue, &(value->timeValue), 0) < 0) {
                fprintf(stderr, "Error: time argument \"%s\" is invalid, expected format is \"YYYY-MM-DD HH:MM:SS\").\n", value->strValue);
                xmlSecAppCmdLineParamValueRemoveLast(param);
                return(-1);
            }
            break;
        case xmlSecAppCmdLineParamTypeGmtTime:
            if(pos + 1 >= argc) {
                fprintf(stderr, "Error: gmt time argument expected for parameter \"%s\".\n", argv[pos]);
                xmlSecAppCmdLineParamValueRemoveLast(param);
                return(-1);
            }
            value->strValue = argv[++pos];
            if(xmlSecAppCmdLineTimeParamRead(value->strValue, &(value->timeValue), 1) < 0) {
                fprintf(stderr, "Error: gmt time argument \"%s\" is invalid, expected format is \"YYYY-MM-DD HH:MM:SS\").\n", value->strValue);
                xmlSecAppCmdLineParamValueRemoveLast(param);
                return(-1);
            }
            break;
        default:
            fprintf(stderr, "Error: unsupported parameter type %d for parameter \"%s\".\n",
                    (int)param->type, argv[pos]);
            xmlSecAppCmdLineParamValueRemoveLast(param);
            return(-1);
    }
    return(pos);
}

#if !defined(_MSC_VER)
static time_t
xmlSecAppGetGmtTime(struct tm* timeptr) {
    long long year, month, day;
    long long era, yoe, doy, doe, days, secs;
    time_t res;

    if(timeptr == NULL) {
        return(-1);
    }

    /* Compute the GMT time_t directly from the civil date, independent of the
     * local timezone. The previous mktime()/gmtime()/mktime() round-trip was
     * off by the DST delta (1 hour) for times that fall in the local DST
     * period, because gmtime() sets tm_isdst=0 and the second mktime() then
     * forces the standard-time offset. */
    year  = timeptr->tm_year + 1900;
    month = timeptr->tm_mon + 1;
    day   = timeptr->tm_mday;

    year -= (month <= 2) ? 1 : 0;
    era   = (year >= 0) ? year / 400 : (year - 399) / 400;
    yoe   = year - era * 400;
    doy   = (153 * (month + ((month > 2) ? -3 : 9)) + 2) / 5 + day - 1;
    doe   = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    days  = era * 146097 + doe - 719468;

    secs  = days * 86400LL
          + (long long)timeptr->tm_hour * 3600LL
          + (long long)timeptr->tm_min * 60LL
          + timeptr->tm_sec;
    res = (time_t)secs;
    if(((long long)res) != secs) {
        return(-1);
    }
    return(res);
}
#endif /* !defined(_MSC_VER) */

static int
xmlSecAppCmdLineIntParamRead(const char* str, int* value) {
    char* end = NULL;
    long v;

    if((str == NULL) || (value == NULL)) {
        return(-1);
    }

    /* strtol() rejects out-of-range values (errno=ERANGE) and reports the
     * first unparsed character, unlike sscanf("%d") which is undefined
     * behavior on overflow. */
    errno = 0;
    v = strtol(str, &end, 10);
    if((end == str) || (*end != '\0') || (errno == ERANGE) ||
       (v < INT_MIN) || (v > INT_MAX)) {
        return(-1);
    }

    (*value) = (int)v;
    return(0);
}

static int
xmlSecAppIsValidDate(int year, int month, int day) {
    static const int daysInMonth[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    int maxDay;

    if((month < 1) || (month > 12)) {
        return(0);
    }
    maxDay = daysInMonth[month - 1];
    if((month == 2) && (((year % 4) == 0) && (((year % 100) != 0) || ((year % 400) == 0)))) {
        maxDay = 29;
    }
    return((day >= 1) && (day <= maxDay));
}

/**
 * Reads 1 to maxDigits digits from *pp, advancing *pp past them.
 * Returns the numeric value, or -1 if no digit is present.
 */
static int
xmlSecAppCmdLineParseDigits(const char** pp, int maxDigits) {
    int value = 0;
    int count = 0;
    const char* p = *pp;

    while((count < maxDigits) && (*p >= '0') && (*p <= '9')) {
        value = (value * 10) + (*p - '0');
        p++;
        count++;
    }
    if(count == 0) {
        return(-1);
    }
    *pp = p;
    return(value);
}

static int
xmlSecAppCmdLineTimeParamRead(const char* str, time_t* t, int is_gmt_time) {
    struct tm tm;
    int year, month, day, hour, minute, second;
    const char* p;

    if((str == NULL) || (t == NULL)) {
        return(-1);
    }
    memset(&tm, 0, sizeof(tm));
    tm.tm_isdst = -1;

    /* Parse the documented "YYYY-MM-DD HH:MM:SS" format. The date and time
     * parts are separated by a single character (any character, e.g. a space,
     * 'T', or '+'), followed by optional whitespace. Parsing is done manually
     * (rather than with sscanf("%n")) so that it behaves identically on MSVC,
     * where sscanf_s does not support the %n specifier. */
    p = str;

    year = xmlSecAppCmdLineParseDigits(&p, 4);
    if((year < 0) || (*p != '-')) {
        return(-1);
    }
    p++;

    month = xmlSecAppCmdLineParseDigits(&p, 2);
    if((month < 0) || (*p != '-')) {
        return(-1);
    }
    p++;

    day = xmlSecAppCmdLineParseDigits(&p, 2);
    if(day < 0) {
        return(-1);
    }

    /* Skip exactly one separator character between the date and the time,
     * matching the original sscanf "%*c" (which accepts any single character,
     * e.g. a space, 'T', or '+'), then any additional leading whitespace. */
    if(*p == '\0') {
        return(-1);
    }
    p++;
    while(isspace((unsigned char)*p)) {
        p++;
    }

    hour = xmlSecAppCmdLineParseDigits(&p, 2);
    if((hour < 0) || (*p != ':')) {
        return(-1);
    }
    p++;

    minute = xmlSecAppCmdLineParseDigits(&p, 2);
    if((minute < 0) || (*p != ':')) {
        return(-1);
    }
    p++;

    second = xmlSecAppCmdLineParseDigits(&p, 2);
    if(second < 0) {
        return(-1);
    }

    /* reject trailing garbage (trailing whitespace is allowed) */
    while(isspace((unsigned char)*p)) {
        p++;
    }
    if((*p) != '\0') {
        return(-1);
    }

    /* check values for basic validity */
    if((year < 1900)
      || (month  < 1) || (month  > 12)
      || (day    < 1) || (day    > 31)
      || (hour   < 0) || (hour   > 23)
      || (minute < 0) || (minute > 59)
      || (second < 0) || (second > 61)
    ) {
        return(-1);
    }

    /* reject invalid calendar dates (e.g. "2020-02-30") that the field
     * range checks above would otherwise let mktime() silently normalize */
    if(xmlSecAppIsValidDate(year, month, day) == 0) {
        return(-1);
    }

    tm.tm_year = year - 1900; /* tm_year is years since 1900 */
    tm.tm_mon  = month - 1; /* tm_mon is 0-based (0-11) */
    tm.tm_mday = day;
    tm.tm_hour = hour;
    tm.tm_min  = minute;
    tm.tm_sec  = second;

    if(is_gmt_time != 0) {
        (*t) = XMLSEC_MKGMTIME(&tm);
    } else {
        (*t) = mktime(&tm);
    }
    if((*t) == (time_t)-1) {
        return(-1);
    }
    return(0);
}
