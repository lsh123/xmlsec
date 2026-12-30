/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
/**
 * @brief XML Security Library command line utility.
 */
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <limits.h>
#include <assert.h>

#if !defined(_MSC_VER)
#include <libgen.h>
#endif /* defined(_MSC_VER) */

#include <libxml/tree.h>
#include <libxml/xmlmemory.h>
#include <libxml/parser.h>
#include <libxml/xpath.h>
#include <libxml/xmlsave.h>
#include <libxml/xpathInternals.h>

#ifndef XMLSEC_NO_XSLT
#include <libxslt/xslt.h>
#include <libxslt/extensions.h>
#include <libxslt/xsltInternals.h>
#include <libxslt/xsltutils.h>
#include <libxslt/security.h>
#include <libexslt/exslt.h>
#endif /* XMLSEC_NO_XSLT */

#include <xmlsec/xmlsec.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/keys.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/io.h>
#include <xmlsec/xmldsig.h>
#include <xmlsec/xmlenc.h>
#include <xmlsec/parser.h>
#include <xmlsec/errors.h>

#include "crypto.h"
#include "cmdline.h"


#if defined(_MSC_VER) && defined(_CRTDBG_MAP_ALLOC)
#include <crtdbg.h>
#endif /*defined(_MSC_VER) && defined(_CRTDBG_MAP_ALLOC) */

static const char copyright[] =
    "Written by Aleksey Sanin <aleksey@aleksey.com>.\n\n"
    "Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.\n"
    "This is free software: see the source for copying information.\n";

static const char bugs[] =
    "Report bugs to http://www.aleksey.com/xmlsec/bugs.html\n";

static const char helpCommands1[] =
    "Usage: xmlsec1 <command> [<options>] [<files>]\n"
    "\n"
    "xmlsec is a command line tool for signing, verifying, encrypting and\n"
    "decrypting XML documents. The allowed <command> values are:\n"
    "  --help                      "    "\tdisplay this help information and exit\n"
    "  --help-all                  "    "\tdisplay help information for all commands/options and exit\n"
    "  --help-<cmd>                "    "\tdisplay help information for command <cmd> and exit\n"
    "  --version                   "    "\tprint version information and exit\n"
    "  --list-key-data             "    "\tprint the list of known key data klasses and exit\n"
    "  --list-enabled-key-data     "    "\tprint the list of enabled key data klasses and exit\n"
    "  --check-key-data            "    "\tcheck the given key-data against the known key data klasses and exit\n"
    "  --check-enabled-key-data    "    "\tcheck the given key-data against the enabled key data klasses and exit\n"
    "  --list-transforms           "    "\tprint the list of known transform klasses and exit\n"
    "  --list-enabled-transforms   "    "\tprint the list of enabled transform klasses and exit\n"
    "  --check-transforms          "    "\tcheck the given transforms against the known transform klasses and exit\n"
    "  --check-enabled-transforms  "    "\tcheck the given transforms against the enabled transform klasses and exit\n";

static const char helpCommands2[] =
#ifndef XMLSEC_NO_XMLDSIG
    "  --sign                      "    "\tsign data and output XML document\n"
    "  --verify                    "    "\tverify signed document\n"
#endif /* XMLSEC_NO_XMLDSIG */
#ifndef XMLSEC_NO_XMLENC
    "  --encrypt                   "    "\tencrypt data and output XML document\n"
    "  --decrypt                   "    "\tdecrypt data from XML document\n"
#endif /* XMLSEC_NO_XMLENC */
    ""
    ;

static const char helpVersion[] =
    "Usage: xmlsec1 version\n"
    "Prints version information and exits\n";

static const char helpSign[] =
    "Usage: xmlsec1 sign [<options>] <file>\n"
    "Calculates XML Digital Signature using template file <file>\n";

static const char helpVerify[] =
    "Usage: xmlsec1 verify [<options>] <file>\n"
    "Verifies XML Digital Signature in the <file>\n";

static const char helpEncrypt[] =
    "Usage: xmlsec1 encrypt [<options>] <file>\n"
    "Encrypts data and creates XML Encryption using template file <file>\n";

static const char helpDecrypt[] =
    "Usage: xmlsec1 decrypt [<options>] <file>\n"
    "Decrypts XML Encryption data in the <file>\n";

static const char helpListKeyData[] =
    "Usage: xmlsec1 list-key-data\n"
    "Prints the list of known key data klasses\n";

static const char helpListEnabledKeyData[] =
    "Usage: xmlsec1 list-enabled-key-data\n"
    "Prints the list of enabled key data klasses\n";

static const char helpCheckKeyData[] =
    "Usage: xmlsec1 check-key-data <key-data-name> [<key-data-name> ... ]\n"
    "Checks the given key-data against the list of known key-data klasses\n";

static const char helpCheckEnabledKeyData[] =
    "Usage: xmlsec1 check-enabled-key-data <key-data-name> [<key-data-name> ... ]\n"
    "Checks the given key-data against the list of enabled key-data klasses\n";

static const char helpListTransforms[] =
    "Usage: xmlsec1 list-transforms\n"
    "Prints the list of known transform klasses\n";

static const char helpListEnabledTransforms[] =
    "Usage: xmlsec1 list-enabled-transforms\n"
    "Prints the list of enabled transform klasses\n";

static const char helpCheckTransforms[] =
    "Usage: xmlsec1 check-transforms <transform-name> [<transform-name> ... ]\n"
    "Checks the given transforms against the list of known transform klasses\n";

static const char helpCheckEnabledTransforms[] =
    "Usage: xmlsec1 check-enabled-transforms <transform-name> [<transform-name> ... ]\n"
    "Checks the given transforms against the list of enabled transform klasses\n";

#define xmlSecAppCmdLineTopicGeneral            0x0001
#define xmlSecAppCmdLineTopicDSigCommon         0x0002
#define xmlSecAppCmdLineTopicDSigSign           0x0004
#define xmlSecAppCmdLineTopicDSigVerify         0x0008
#define xmlSecAppCmdLineTopicEncCommon          0x0010
#define xmlSecAppCmdLineTopicEncEncrypt         0x0020
#define xmlSecAppCmdLineTopicEncDecrypt         0x0040
#define xmlSecAppCmdLineTopicKeysMngr           0x1000
#define xmlSecAppCmdLineTopicX509Certs          0x2000
#define xmlSecAppCmdLineTopicVersion            0x4000
#define xmlSecAppCmdLineTopicCryptoConfig       0x8000
#define xmlSecAppCmdLineTopicAll                0xFFFF

/******************************************************************************
 *
 * General configuration params
 *
 *****************************************************************************/
static xmlSecAppCmdLineParam helpParam = {
    xmlSecAppCmdLineTopicGeneral,
    "--help",
    "-h",
    "--help"
    "\n\tprint help information about the command",
    xmlSecAppCmdLineParamTypeFlag,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam cryptoParam = {
    xmlSecAppCmdLineTopicCryptoConfig,
    "--crypto",
    NULL,
    "--crypto <name>"
    "\n\tthe name of the crypto engine to use from the following"
    "\n\tlist: openssl, mscrypto, nss, gnutls, mscng, gcrypt (if no crypto engine is"
    "\n\tspecified then the default one is used)",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam cryptoConfigParam = {
    xmlSecAppCmdLineTopicCryptoConfig,
    "--crypto-config",
    NULL,
    "--crypto-config <path>"
    "\n\tcrypto engine configuration:"
    "\n\t  openssl: the path to the OpenSSL trusted certificates folder;"
    "\n\t  nss:     the path to the NSS database;"
    "\n\t  mscng:   the Windows certificate store name (default \"MY:ROOT\"), one of:"
    "\n\t    <name>              use <name> for both CurrentUser and LocalMachine stores"
    "\n\t    <user>:<machine>    use <user> for CurrentUser, <machine> for LocalMachine;"
    "\n\t  gnutls:  the parameter is ignored, GnuTLS uses the system default trusted certificates store",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam repeatParam = {
    xmlSecAppCmdLineTopicCryptoConfig,
    "--repeat",
    "-r",
    "--repeat <number>"
    "\n\trepeat the operation <number> times",
    xmlSecAppCmdLineParamTypeNumber,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam base64LineSizeParam = {
    xmlSecAppCmdLineTopicCryptoConfig,
    "--base64-line-size",
    NULL,
    "--base64-line-size <size>"
    "\n\tsets the max line size for base64 encodings to <size>; use 0 to disable"
    "\n\tline breaks, otherwise <size> must be greater than 1",
    xmlSecAppCmdLineParamTypeNumber,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};
static xmlSecAppCmdLineParam transformBinChunkSizeParam = {
    xmlSecAppCmdLineTopicCryptoConfig,
    "--transform-binary-chunk-size",
    NULL,
    "--transform-binary-chunk-size <size>"
    "\n\tsets the transforms binary processing chunk size to <size>; "
    "\n\tincreasing chunk size might improve performance at the expense"
    "\n\tof increased memory usage",
    xmlSecAppCmdLineParamTypeNumber,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam transformMaxDepthParam = {
    xmlSecAppCmdLineTopicCryptoConfig,
    "--transform-max-depth",
    NULL,
    "--transform-max-depth <depth>"
    "\n\tsets the max depth for transforms execution to <depth>; "
    "\n\tset to 0 to disable max depth check",
    xmlSecAppCmdLineParamTypeNumber,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam optimizeForMemoryParam = {
    xmlSecAppCmdLineTopicCryptoConfig,
    "--optimize-for-memory",
    NULL,
    "--optimize-for-memory"
    "\n\toptimize for memory instead of speed when processing transforms node-sets"
    "\n\t(off by default); by default node-set hash tables are pre-computed to"
    "\n\tmake membership tests faster at the expense of additional memory, while"
    "\n\tthis option disables the pre-computation to reduce memory usage at the"
    "\n\texpense of slower canonicalization and node-set processing",
    xmlSecAppCmdLineParamTypeFlag,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam uriReadBytesLimitParam = {
    xmlSecAppCmdLineTopicCryptoConfig,
    "--uri-read-bytes-limit",
    NULL,
    "--uri-read-bytes-limit <limit>"
    "\n\tsets the limit on the total number of bytes read from a data source uri to <limit>; "
    "\n\tset to 0 to disable the limit (default)",
    xmlSecAppCmdLineParamTypeNumber,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam xpathOpsLimitParam = {
    xmlSecAppCmdLineTopicCryptoConfig,
    "--xpath-ops-limit",
    NULL,
    "--xpath-ops-limit <limit>"
    "\n\tsets the limit on the number of XPath expression performed by XPath, "
    "\n\tXPath2 and XPointer transforms to <limit>; default: 1000000; "
    "\n\tset to 0 to disable the limit",
    xmlSecAppCmdLineParamTypeNumber,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam maxTransformsChildrenParam = {
    xmlSecAppCmdLineTopicCryptoConfig,
    "--max-transforms",
    NULL,
    "--max-transforms <count>"
    "\n\tlimits the number of <dsig:Transforms /> child elements (ie <dsig:Transform /> elements)"
    "\n\tprocessed when reading (up to <count>); default is 10; set to 0 to disable the limit",
    xmlSecAppCmdLineParamTypeNumber,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam verboseParam = {
    xmlSecAppCmdLineTopicGeneral,
    "--verbose",
    NULL,
    "--verbose"
    "\n\tprint detailed error messages",
    xmlSecAppCmdLineParamTypeFlag,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam printCryptoErrorsParam = {
    xmlSecAppCmdLineTopicGeneral,
    "--print-crypto-library-errors",
    NULL,
    "--print-crypto-library-errors"
    "\n\tprint errors from crypto library (OpenSSL only)",
    xmlSecAppCmdLineParamTypeFlag,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};


/******************************************************************************
 *
 * Keys Manager params
 *
 *****************************************************************************/
static xmlSecAppCmdLineParam genKeyParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--gen-key",
    "-g",
    "--gen-key[:<name>] <keyKlass>-<keySize>"
    "\n\tgenerate new <keyKlass> key of <keySize> bits size,"
    "\n\tset the key name to <name> and add the result to keys"
    "\n\tmanager (for example, \"--gen-key:MyKeyName rsa-1024\" generates"
    "\n\ta new 1024 bits RSA key and sets its name to \"MyKeyName\")",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};

static xmlSecAppCmdLineParam privkeyParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--privkey-pem",
    "--privkey",
    "--privkey-pem[:<name>] <file>[,<cafile>[,<cafile>[...]]]"
    "\n\tload private key from PEM file and certificates"
    "\n\tthat verify this key",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};

static xmlSecAppCmdLineParam privkeyDerParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--privkey-der",
    NULL,
    "--privkey-der[:<name>] <file>[,<cafile>[,<cafile>[...]]]"
    "\n\tload private key from DER file and certificates"
    "\n\tthat verify this key",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};

static xmlSecAppCmdLineParam pkcs8PemParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--pkcs8-pem",
    "--privkey-p8-pem",
    "--pkcs8-pem[:<name>] <file>[,<cafile>[,<cafile>[...]]]"
    "\n\tload private key from PKCS8 PEM file and PEM certificates"
    "\n\tthat verify this key",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};

static xmlSecAppCmdLineParam pkcs8DerParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--pkcs8-der",
    "--privkey-p8-der",
    "--pkcs8-der[:<name>] <file>[,<cafile>[,<cafile>[...]]]"
    "\n\tload private key from PKCS8 DER file and DER certificates"
    "\n\tthat verify this key",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};

/* openssl specific privkey options */
static xmlSecAppCmdLineParam privkeyOpensslStoreParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--privkey-openssl-store",
    NULL,
    "--privkey-openssl-store[:<name>] <uri>"
    "\n\tload private key and certs through OpenSSL ossl_store interface (e.g. from HSM)",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};

static xmlSecAppCmdLineParam privkeyOpensslEngineParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--privkey-openssl-engine",
    NULL,
    "--privkey-openssl-engine[:<name>] <openssl-engine>;<openssl-key-id>[,<crtfile>[,<crtfile>[...]]]"
    "\n\tload private key by OpenSSL ENGINE interface; specify the name of engine"
    "\n\t(like with -engine params), the key specs (like with -inkey or -key params)"
    "\n\tand optionally certificates that verify this key",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};


static xmlSecAppCmdLineParam pubkeyParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--pubkey-pem",
    "--pubkey",
    "--pubkey-pem[:<name>] <file>"
    "\n\tload public key from PEM file",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};

static xmlSecAppCmdLineParam pubkeyDerParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--pubkey-der",
    NULL,
    "--pubkey-der[:<name>] <file>"
    "\n\tload public key from DER file",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};

/* openssl specific pubkey options */
static xmlSecAppCmdLineParam pubkeyOpensslStoreParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--pubkey-openssl-store",
    NULL,
    "--pubkey-openssl-store[:<name>] <uri>"
    "\n\tload public key and certs through OpenSSL ossl_store interface (e.g. from HSM)",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};

static xmlSecAppCmdLineParam pubkeyOpensslEngineParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--pubkey-openssl-engine",
    NULL,
    "--pubkey-openssl-engine[:<name>] <openssl-engine>;<openssl-key-id>[,<crtfile>[,<crtfile>[...]]]"
    "\n\tload public key by OpenSSL ENGINE interface; specify the name of engine"
    "\n\t(like with -engine params), the key specs (like with -inkey or -key params)"
    "\n\tand optionally certificates that verify this key",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};


#ifndef XMLSEC_NO_AES
static xmlSecAppCmdLineParam aesKeyParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--aes-key",
    "--aeskey",
    "--aes-key[:<name>] <file>"
    "\n\tload AES key from binary file <file>",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};
#endif /* XMLSEC_NO_AES */

#ifndef XMLSEC_NO_CAMELLIA
static xmlSecAppCmdLineParam camelliaKeyParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--camellia-key",
    "--camelliakey",
    "--camellia-key[:<name>] <file>"
    "\n\tload Camellia key from binary file <file>",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};
#endif /* XMLSEC_NO_CAMELLIA */

#ifndef XMLSEC_NO_CHACHA20
static xmlSecAppCmdLineParam chacha20KeyParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--chacha20-key",
    "--chacha20key",
    "--chacha20-key[:<name>] <file>"
    "\n\tload ChaCha20 key from binary file <file>",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};
#endif /* XMLSEC_NO_CHACHA20 */

#ifndef XMLSEC_NO_CONCATKDF
static xmlSecAppCmdLineParam concatKdfKeyParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--concatkdf-key",
    "--concatkdfkey",
    "--concatkdf-key[:<name>] <file>"
    "\n\tload ConcatKDF key from binary file <file>",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};
#endif /* XMLSEC_NO_CONCATKDF */

#ifndef XMLSEC_NO_DES
static xmlSecAppCmdLineParam desKeyParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--des-key",
    "--deskey",
    "--des-key[:<name>] <file>"
    "\n\tload DES key from binary file <file>",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};
#endif /* XMLSEC_NO_DES */

#ifndef XMLSEC_NO_HMAC
static xmlSecAppCmdLineParam hmacKeyParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--hmac-key",
    "--hmackey",
    "--hmac-key[:<name>] <file>"
    "\n\tload HMAC key from binary file <file>",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};

static xmlSecAppCmdLineParam hmacMinOutputLenParam = {
    xmlSecAppCmdLineTopicDSigCommon,
    "--hmac-min-out-len",
    NULL,
    "--hmac-min-out-len <bits>"
    "\n\tsets minimum HMAC output length to <bits> (0 disables the check,"
    "\n\ta value above 1024 is capped at 1024)",
    xmlSecAppCmdLineParamTypeNumber,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};
#endif /* XMLSEC_NO_HMAC */


#ifndef XMLSEC_NO_PBKDF2
static xmlSecAppCmdLineParam pbkdf2KeyParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--pbkdf2-key",
    "--pbkdf2key",
    "--pbkdf2-key[:<name>] <file>"
    "\n\tload PBKDF2 key from binary file <file>",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};
#endif /* XMLSEC_NO_PBKDF2 */

#ifndef XMLSEC_NO_HKDF
static xmlSecAppCmdLineParam hkdfKeyParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--hkdf-key",
    "--hkdfkey",
    "--hkdf-key[:<name>] <file>"
    "\n\tload HKDF key (IKM) from binary file <file>",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};
#endif /* XMLSEC_NO_HKDF */


static xmlSecAppCmdLineParam pwdParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--pwd",
    NULL,
    "--pwd <password>"
    "\n\tthe password to use for reading keys and certs",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam enabledKeyDataParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--enabled-key-data",
    NULL,
    "--enabled-key-data <list>"
    "\n\tcomma-separated list of key-data types to enable."
    "\n\tExample:"
    "\n\t  rsa,key-value,x509  -> populates <RSAKeyValue> and keeps <X509Data>"
    "\n\t                         when <KeyValue/> and <X509Data/> placeholders"
    "\n\t                         are present in the template."
    "\n\tUse \"--list-key-data\" to view the full list of registered key data klasses."
    "\n\tBy default, all registered key data are enabled.",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

#ifndef XMLSEC_NO_XMLENC
static xmlSecAppCmdLineParam enabledEncTransformsParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--enabled-enc-transforms",
    NULL,
    "--enabled-enc-transforms <list>"
    "\n\tcomma-separated list of transforms to enable for <EncryptionMethod>,"
    "\n\t<AgreementMethod> and <KeyDerivationMethod> elements inside <dsig:KeyInfo/>"
    "\n\t(<EncryptedKey/>, <DerivedKey/> and <AgreementMethod/>). When set, only"
    "\n\tthe listed transforms are enabled for those methods; by default, all"
    "\n\tglobally enabled transforms are used."
    "\n\tUse \"--list-transforms\" to view transform names.",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};
#endif /* XMLSEC_NO_XMLENC */

static xmlSecAppCmdLineParam enabledRetrievalMethodUrisParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--enabled-retrieval-method-uris",
    NULL,
    "--enabled-retrieval-method-uris <list>"
    "\n\tcomma separated list of the following values:"
    "\n\t\"empty\", \"same-doc\", \"local\", \"remote\", \"any\" to restrict possible URI"
    "\n\tattribute values for the <dsig:RetrievalMethod> element.",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam enabledKeyInfoReferenceUrisParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--enabled-key-info-reference-uris",
    NULL,
    "--enabled-key-info-reference-uris <list>"
    "\n\tcomma separated list of the following values:"
    "\n\t\"empty\", \"same-doc\", \"local\", \"remote\", \"any\" to restrict possible URI"
    "\n\tattribute values for the <dsig11:KeyInfoReference> element.",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam enabledRetrievalMethodTransformsParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--enabled-retrieval-method-transforms",
    NULL,
    "--enabled-retrieval-method-transforms <list>"
    "\n\tcomma-separated list of transforms to enable for <dsig:Transform/>"
    "\n\telements inside the <dsig:Transforms/> child of <dsig:RetrievalMethod/>."
    "\n\tWhen set, only the listed transforms are enabled for the RetrievalMethod"
    "\n\ttransform chain; by default, all globally enabled transforms are used."
    "\n\tUse \"--list-transforms\" to view transform names.",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam enabledKeyInfoReferenceTransformsParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--enabled-key-info-reference-transforms",
    NULL,
    "--enabled-key-info-reference-transforms <list>"
    "\n\tcomma-separated list of transforms to enable for <dsig:Transform/>"
    "\n\telements inside the <dsig:Transforms/> child of <dsig11:KeyInfoReference/>."
    "\n\tWhen set, only the listed transforms are enabled for the KeyInfoReference"
    "\n\ttransform chain; by default, all globally enabled transforms are used."
    "\n\tUse \"--list-transforms\" to view transform names.",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam laxKeySearchParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--lax-key-search",
    NULL,
    "--lax-key-search"
    "\n\tenable lax key search (e.g. by key type like \"rsa\") vs default strict key search"
    "\n\tmode using only information from <dsig:KeyInfo/> node (e.g. key name)",
    xmlSecAppCmdLineParamTypeFlag,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam verifyKeysParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--verify-keys",
    NULL,
    "--verify-keys"
    "\n\tforce verification of public/private keys loaded from the command: keys are required"
    "\n\tto have a key certificate that will be verified against the certificates in the key store",
    xmlSecAppCmdLineParamTypeFlag,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

/******************************************************************************
 *
 * Common params
 *
 *****************************************************************************/
static xmlSecAppCmdLineParam sessionKeyParam = {
    xmlSecAppCmdLineTopicDSigSign | xmlSecAppCmdLineTopicEncEncrypt,
    "--session-key",
    NULL,
    "--session-key <keyKlass>-<keySize>"
    "\n\tgenerate new session <keyKlass> key of <keySize> bits size"
    "\n\t(for example, \"--session-key aes-256\" generates a new 256 bits"
    "\n\tAES key for encryption)",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam outputParam = {
    xmlSecAppCmdLineTopicDSigSign |
    xmlSecAppCmdLineTopicEncCommon,
    "--output",
    "-o",
    "--output <filename>"
    "\n\twrite result document to file <filename>; the <filename> can"
    "\n\tbe a template and include '{inputfile}' which will be replaced"
    "\n\twith the input file basename (on POSIX the file extension is"
    "\n\tstripped)",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam nodeIdParam = {
    xmlSecAppCmdLineTopicDSigCommon |
    xmlSecAppCmdLineTopicEncCommon,
    "--node-id",
    NULL,
    "--node-id <id>"
    "\n\tset the operation start point to the node with given <id>",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam nodeNameParam = {
    xmlSecAppCmdLineTopicDSigCommon |
    xmlSecAppCmdLineTopicEncCommon,
    "--node-name",
    NULL,
    "--node-name [<namespace-uri>:]<name>"
    "\n\tset the operation start point to the first node"
    "\n\twith given <name> and <namespace> URI",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam nodeXPathParam = {
    xmlSecAppCmdLineTopicDSigCommon |
    xmlSecAppCmdLineTopicEncCommon,
    "--node-xpath",
    NULL,
    "--node-xpath <expr>"
    "\n\tset the operation start point to the first node"
    "\n\tselected by the specified XPath expression",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam dtdFileParam = {
    xmlSecAppCmdLineTopicDSigCommon |
    xmlSecAppCmdLineTopicEncCommon,
    "--dtd-file",
    NULL,
    "--dtd-file <file>"
    "\n\tload the specified file as the DTD",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam printDebugParam = {
    xmlSecAppCmdLineTopicDSigCommon |
    xmlSecAppCmdLineTopicEncCommon,
    "--print-debug",
    NULL,
    "--print-debug"
    "\n\tprint debug information to stdout",
    xmlSecAppCmdLineParamTypeFlag,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam printXmlDebugParam = {
    xmlSecAppCmdLineTopicDSigCommon |
    xmlSecAppCmdLineTopicEncCommon,
    "--print-xml-debug",
    NULL,
    "--print-xml-debug"
    "\n\tprint debug information to stdout in xml format",
    xmlSecAppCmdLineParamTypeFlag,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam idAttrParam = {
    xmlSecAppCmdLineTopicDSigCommon |
    xmlSecAppCmdLineTopicEncCommon,
    "--id-attr",
    NULL,
    "--id-attr[:<attr-name>] [<node-namespace-uri>:]<node-name>"
    "\n\tadds attributes <attr-name> (default value \"id\") from all nodes"
    "\n\twith <node-name> and namespace <node-namespace-uri> to the list of"
    "\n\tknown ID attributes; this is a hack and if you can use DTD or schema"
    "\n\tto declare ID attributes instead (see \"--dtd-file\" option)",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};

static xmlSecAppCmdLineParam addIdAttrParam = {
    xmlSecAppCmdLineTopicDSigCommon |
    xmlSecAppCmdLineTopicEncCommon,
    "--add-id-attr",
    NULL,
    "--add-id-attr <id-attribute-name>"
    "\n\tadds attribute <id-attribute-name> to all nodes in the document;"
    "\n\tthis is a hack and if you can use DTD or schema to declare ID attributes"
    "\n\tinstead (see \"--dtd-file\" option)",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};

static xmlSecAppCmdLineParam enabledTransformsParam = {
    xmlSecAppCmdLineTopicDSigCommon |
    xmlSecAppCmdLineTopicEncCommon,
    "--enabled-transforms",
    NULL,
    "--enabled-transforms <list>"
    "\n\tcomma-separated list of transforms to enable for all transform contexts"
    "\n\tused by the operation: for sign/verify, <dsig:CanonicalizationMethod>,"
    "\n\t<dsig:SignatureMethod>, <dsig:Transform/> and <dsig:DigestMethod> (and"
    "\n\tKeyInfo encryption, RetrievalMethod and KeyInfoReference transforms);"
    "\n\tfor encrypt/decrypt, <enc:EncryptionMethod> and <enc:CipherReference>"
    "\n\ttransforms (and KeyInfo encryption, RetrievalMethod and KeyInfoReference"
    "\n\ttransforms). When set, only the listed transforms are enabled for those"
    "\n\tcontexts; by default, all globally enabled transforms are used."
    "\n\tMore specific options add to their respective sets only:"
    "\n\t--enabled-signature-transforms and --enabled-reference-transforms add to"
    "\n\tthe sign/verify signature-level and reference sets;"
    "\n\t--enabled-enc-transforms adds to the KeyInfo encryption contexts only"
    "\n\t(not top-level <enc:EncryptionMethod>); and"
    "\n\t--enabled-retrieval-method-transforms and"
    "\n\t--enabled-key-info-reference-transforms add to the RetrievalMethod and"
    "\n\tKeyInfoReference transform sets respectively."
    "\n\tUse \"--list-transforms\" to view transform names.",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam xxeParam = {
    xmlSecAppCmdLineTopicAll,
    "--xxe",
    NULL,
    "--xxe"
    "\n\tenable External Entity resolution."
    "\n\tWARNING: this may allow the reading of arbitrary files and URLs,"
    "\n\tcontrolled by the input XML document.  Use with caution!",
    xmlSecAppCmdLineParamTypeFlag,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam urlMapParam = {
    xmlSecAppCmdLineTopicDSigCommon |
    xmlSecAppCmdLineTopicEncCommon,
    "--url-map",
    NULL,
    "--url-map:<url> <file>"
    "\n\tmaps a given <url> to the given <file> for loading external resources",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};

#ifndef XMLSEC_NO_XMLENC
static xmlSecAppCmdLineParam maxEncryptedKeyLevelParam = {
    xmlSecAppCmdLineTopicDSigCommon |
    xmlSecAppCmdLineTopicEncCommon,
    "--max-encrypted-key-level",
    NULL,
    "--max-encrypted-key-level <level>"
    "\n\tsets the max depth level when processing encrypted keys, key agreements, etc."
    "\n\tto <level>; default is 1",
    xmlSecAppCmdLineParamTypeNumber,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};
#endif /* XMLSEC_NO_XMLENC */

static xmlSecAppCmdLineParam maxKeyInfoChildrenParam = {
    xmlSecAppCmdLineTopicDSigCommon |
    xmlSecAppCmdLineTopicEncCommon,
    "--max-key-info-children",
    NULL,
    "--max-key-info-children <count>"
    "\n\tlimits the number of <dsig:KeyInfo /> child elements processed when"
    "\n\treading to <count>; set to 0 to disable the limit; default is 10",
    xmlSecAppCmdLineParamTypeNumber,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam keyInfoFlagsParam = {
    xmlSecAppCmdLineTopicDSigCommon |
    xmlSecAppCmdLineTopicEncCommon,
    "--keyinfo-flags",
    NULL,
    "--keyinfo-flags <list>"
    "\n\tcomma separated list of the <dsig:KeyInfo /> processing flags to"
    "\n\tenable (or disable when prefixed with \"no-\") on top of the default flags:"
    "\n\t\"dont-stop-on-key-found\", \"stop-on-unknown-child\","
    "\n\t\"keyvalue-stop-on-unknown-child\", \"retrieval-method-stop-on-unknown-href\","
    "\n\t\"retrieval-method-stop-on-mismatch-href\", \"x509data-stop-on-unknown-child\","
    "\n\t\"x509data-stop-on-unknown-cert\", \"x509data-stop-on-invalid-cert\","
    "\n\t\"enckey-stop-on-failed-decryption\", \"stop-on-empty-node\".",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

/**
 * The subset of the #xmlSecKeyInfoCtx flags that has no dedicated command line
 * option and can only be controlled via the "--keyinfo-flags" option.
 */
static const xmlSecAppCmdLineFlag keyInfoFlagsTable[] = {
    { "dont-stop-on-key-found",                 XMLSEC_KEYINFO_FLAGS_DONT_STOP_ON_KEY_FOUND             },
    { "stop-on-unknown-child",                  XMLSEC_KEYINFO_FLAGS_STOP_ON_UNKNOWN_CHILD              },
    { "keyvalue-stop-on-unknown-child",         XMLSEC_KEYINFO_FLAGS_KEYVALUE_STOP_ON_UNKNOWN_CHILD     },
    { "retrieval-method-stop-on-unknown-href",  XMLSEC_KEYINFO_FLAGS_RETRMETHOD_STOP_ON_UNKNOWN_HREF    },
    { "retrieval-method-stop-on-mismatch-href", XMLSEC_KEYINFO_FLAGS_RETRMETHOD_STOP_ON_MISMATCH_HREF   },
    { "x509data-stop-on-unknown-child",         XMLSEC_KEYINFO_FLAGS_X509DATA_STOP_ON_UNKNOWN_CHILD     },
    { "x509data-stop-on-unknown-cert",          XMLSEC_KEYINFO_FLAGS_X509DATA_STOP_ON_UNKNOWN_CERT      },
    { "x509data-stop-on-invalid-cert",          XMLSEC_KEYINFO_FLAGS_X509DATA_STOP_ON_INVALID_CERT      },
    { "enckey-stop-on-failed-decryption",       XMLSEC_KEYINFO_FLAGS_ENCKEY_STOP_ON_FAILED_DECRYPTION   },
    { "stop-on-empty-node",                     XMLSEC_KEYINFO_FLAGS_STOP_ON_EMPTY_NODE                 },
    { NULL,                                     0                                                       }
};


/******************************************************************************
 *
 * Common dsig params
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_XMLDSIG
static xmlSecAppCmdLineParam ignoreManifestsParam = {
    xmlSecAppCmdLineTopicDSigCommon,
    "--ignore-manifests",
    NULL,
    "--ignore-manifests"
    "\n\tdo not process <dsig:Manifest> elements",
    xmlSecAppCmdLineParamTypeFlag,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam storeReferencesParam = {
    xmlSecAppCmdLineTopicDSigCommon,
    "--store-references",
    NULL,
    "--store-references"
    "\n\tstore and print the result of <dsig:Reference/> element processing"
    "\n\tjust before calculating digest",
    xmlSecAppCmdLineParamTypeFlag,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam storeSignaturesParam = {
    xmlSecAppCmdLineTopicDSigCommon,
    "--store-signatures",
    NULL,
    "--store-signatures"
    "\n\tstore and print the result of <dsig:Signature> processing"
    "\n\tjust before calculating signature",
    xmlSecAppCmdLineParamTypeFlag,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam enabledRefUrisParam = {
    xmlSecAppCmdLineTopicDSigCommon,
    "--enabled-reference-uris",
    NULL,
    "--enabled-reference-uris <list>"
    "\n\tcomma separated list of the following values:"
    "\n\t\"empty\", \"same-doc\", \"local\", \"remote\", \"any\" to restrict possible URI"
    "\n\tattribute values for the <dsig:Reference> element",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam enabledSignatureTransformsParam = {
    xmlSecAppCmdLineTopicDSigCommon,
    "--enabled-signature-transforms",
    NULL,
    "--enabled-signature-transforms <list>"
    "\n\tcomma-separated list of transforms to enable for <dsig:CanonicalizationMethod>"
    "\n\tand <dsig:SignatureMethod> elements in <dsig:SignedInfo>. When set, only"
    "\n\tthe listed transforms are enabled for SignedInfo processing; by default,"
    "\n\tall globally enabled transforms are used."
    "\n\tUse \"--list-transforms\" to view transform names.",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam enabledReferenceTransformsParam = {
    xmlSecAppCmdLineTopicDSigCommon,
    "--enabled-reference-transforms",
    NULL,
    "--enabled-reference-transforms <list>"
    "\n\tcomma-separated list of transforms to enable for <dsig:Transform/> elements"
    "\n\tinside <dsig:Transforms/> and <dsig:DigestMethod> of <dsig:Reference> (and"
    "\n\t<dsig:Manifest> reference) elements. When set, only the listed transforms"
    "\n\tare enabled for Reference processing; by default, all globally enabled"
    "\n\ttransforms are used."
    "\n\tUse \"--list-transforms\" to view transform names.",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam maxReferencesParam = {
    xmlSecAppCmdLineTopicDSigCommon,
    "--max-references",
    NULL,
    "--max-references <count>"
    "\n\tlimits the total number of <dsig:Reference/> elements processed per signature"
    "\n\t(both in <dsig:SignedInfo> and <dsig:Manifest> elements) to <count>;"
    "\n\tdefault is 10; set to 0 to disable the limit",
    xmlSecAppCmdLineParamTypeNumber,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam enableVisa3DHackParam = {
    xmlSecAppCmdLineTopicDSigCommon,
    "--enable-visa3d-hack",
    NULL,
    "--enable-visa3d-hack"
    "\n\tdeprecated, enables Visa3D protocol specific hack for URI attributes processing"
    "\n\twhen we are trying not to use XPath/XPointer engine; this is a hack"
    "\n\tand I don't know what else might be broken in your application when"
    "\n\tyou use it (also check \"--id-attr\" option because you might need it)",
    xmlSecAppCmdLineParamTypeFlag,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam enableAsn1SignaturesHackParam = {
    xmlSecAppCmdLineTopicDSigCommon,
    "--enable-asn1-signatures-hack",
    NULL,
    "--enable-asn1-signatures-hack"
    "\n\tenables support for ASN1 signature values generated by some XMLDsig"
    "\n\timplementations.",
    xmlSecAppCmdLineParamTypeFlag,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam allowEmptyInputParam = {
    xmlSecAppCmdLineTopicDSigCommon,
    "--allow-empty-input",
    NULL,
    "--allow-empty-input"
    "\n\tallow empty (0-length) input for digest and signature transforms. By default"
    "\n\tdigest and signature transforms reject empty (0-length) input with an error.",
    xmlSecAppCmdLineParamTypeFlag,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam rsaPkcs1AllowAbsentDigestParamsParam = {
    xmlSecAppCmdLineTopicDSigCommon,
    "--rsa-pkcs1-allow-absent-digest-params",
    NULL,
    "--rsa-pkcs1-allow-absent-digest-params"
    "\n\taccept RSA PKCS#1 v1.5 signatures where the DigestInfo digest algorithm"
    "\n\tparameters are absent instead of ASN.1 NULL, as created by some older"
    "\n\timplementations (currently only supported by the OpenSSL backend).",
    xmlSecAppCmdLineParamTypeFlag,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};


#endif /* XMLSEC_NO_XMLDSIG */

/******************************************************************************
 *
 * Enc params
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_XMLENC
static xmlSecAppCmdLineParam enabledCipherRefUrisParam = {
    xmlSecAppCmdLineTopicEncCommon,
    "--enabled-cipher-reference-uris",
    NULL,
    "--enabled-cipher-reference-uris <list>"
    "\n\tcomma separated list of the following values:"
    "\n\t\"empty\", \"same-doc\", \"local\", \"remote\", \"any\" to restrict possible URI"
    "\n\tattribute values for the <enc:CipherReference> element",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam binaryDataParam = {
    xmlSecAppCmdLineTopicEncEncrypt,
    "--binary-data",
    "--binary",
    "--binary-data <file>"
    "\n\tbinary <file> to encrypt",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam xmlDataParam = {
    xmlSecAppCmdLineTopicEncEncrypt,
    "--xml-data",
    NULL,
    "--xml-data <file>"
    "\n\tXML <file> to encrypt",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};
#endif /* XMLSEC_NO_XMLENC */


/******************************************************************************
 *
 * X509 params
 *
 *****************************************************************************/
#ifndef XMLSEC_NO_X509
static xmlSecAppCmdLineParam pkcs12Param = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--pkcs12",
    NULL,
    "--pkcs12[:<name>] <file>"
    "\n\tload private key from pkcs12 file <file>",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};

static xmlSecAppCmdLineParam pkcs12PersistParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--pkcs12-persist",
    NULL,
    "--pkcs12-persist"
    "\n\tpersist loaded private key",
    xmlSecAppCmdLineParamTypeFlag,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam pubkeyCertParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--pubkey-cert-pem",
    "--pubkey-cert",
    "--pubkey-cert-pem[:<name>] <file>"
    "\n\tload public key from PEM cert file",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};

static xmlSecAppCmdLineParam pubkeyCertDerParam = {
    xmlSecAppCmdLineTopicKeysMngr,
    "--pubkey-cert-der",
    NULL,
    "--pubkey-cert-der[:<name>] <file>"
    "\n\tload public key from DER cert file",
    xmlSecAppCmdLineParamTypeStringList,
    xmlSecAppCmdLineParamFlagParamNameValue | xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};

static xmlSecAppCmdLineParam trustedParam = {
    xmlSecAppCmdLineTopicX509Certs,
    "--trusted-pem",
    "--trusted",
    "--trusted-pem <file>"
    "\n\tload trusted (root) certificate from PEM file <file>",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};

static xmlSecAppCmdLineParam trustedDerParam = {
    xmlSecAppCmdLineTopicX509Certs,
    "--trusted-der",
    NULL,
    "--trusted-der <file>"
    "\n\tload trusted (root) certificate from DER file <file>",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};

static xmlSecAppCmdLineParam untrustedParam = {
    xmlSecAppCmdLineTopicX509Certs,
    "--untrusted-pem",
    "--untrusted",
    "--untrusted-pem <file>"
    "\n\tload untrusted certificate from PEM file <file>",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};

static xmlSecAppCmdLineParam untrustedDerParam = {
    xmlSecAppCmdLineTopicX509Certs,
    "--untrusted-der",
    NULL,
    "--untrusted-der <file>"
    "\n\tload untrusted certificate from DER file <file>",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};

static xmlSecAppCmdLineParam crlPemParam = {
    xmlSecAppCmdLineTopicX509Certs,
    "--crl-pem",
    "--crl",
    "--crl-pem <file>"
    "\n\tload CRLs from PEM file <file>",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};

static xmlSecAppCmdLineParam crlDerParam = {
    xmlSecAppCmdLineTopicX509Certs,
    "--crl-der",
    NULL,
    "--crl-der <file>"
    "\n\tload CRLs from DER file <file>",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagMultipleValues,
    NULL
};

static xmlSecAppCmdLineParam verifyCrlsParam = {
    xmlSecAppCmdLineTopicX509Certs,
    "--verify-crls",
    NULL,
    "--verify-crls"
    "\n\tforce verification of loaded CRLs: CRLs are required to have a valid signature"
    "\n\tfrom an issuer certificate in the trusted or untrusted certificate store, and"
    "\n\tmust be within their validity period (thisUpdate/nextUpdate)",
    xmlSecAppCmdLineParamTypeFlag,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam verificationTimeParam = {
    xmlSecAppCmdLineTopicX509Certs,
    "--verification-time",
    NULL,
    "--verification-time <time>"
    "\n\tthe local time in \"YYYY-MM-DD HH:MM:SS\" format"
    "\n\tused for certificates verification",
    xmlSecAppCmdLineParamTypeTime,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam verificationGmtTimeParam = {
    xmlSecAppCmdLineTopicX509Certs,
    "--verification-gmt-time",
    NULL,
    "--verification-gmt-time <time>"
    "\n\tthe GMT time in \"YYYY-MM-DD HH:MM:SS\" format"
    "\n\tused for certificates verification",
    xmlSecAppCmdLineParamTypeGmtTime,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam X509SkipTimeChecksParam = {
    xmlSecAppCmdLineTopicX509Certs,
    "--X509-skip-time-checks",
    NULL,
    "--X509-skip-time-checks"
    "\n\tskip time checking of X509 certificates and CRLs",
    xmlSecAppCmdLineParamTypeFlag,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam depthParam = {
    xmlSecAppCmdLineTopicX509Certs,
    "--depth",
    NULL,
    "--depth <number>"
    "\n\tmaximum certificates chain depth",
    xmlSecAppCmdLineParamTypeNumber,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam maxX509DataChildrenParam = {
    xmlSecAppCmdLineTopicX509Certs,
    "--max-x509-data-children",
    NULL,
    "--max-x509-data-children <count>"
    "\n\tlimits the number of <dsig:X509Data /> child elements processed when"
    "\n\treading (up to <count>); set to 0 to disable the limit; default is 10",
    xmlSecAppCmdLineParamTypeNumber,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam X509SkipStrictChecksParam = {
    xmlSecAppCmdLineTopicX509Certs,
    "--X509-skip-strict-checks",
    NULL,
    "--X509-skip-strict-checks"
    "\n\tskip strict checking of X509 data",
    xmlSecAppCmdLineParamTypeFlag,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};

static xmlSecAppCmdLineParam X509DontVerifyCertsParam = {
    xmlSecAppCmdLineTopicX509Certs,
    "--insecure",
    NULL,
    "--insecure"
    "\n\tdo not verify certificates or CRLs",
    xmlSecAppCmdLineParamTypeFlag,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};
#endif /* XMLSEC_NO_X509 */

static xmlSecAppCmdLineParamPtr parameters[] = {
    /* common dsig params */
#ifndef XMLSEC_NO_XMLDSIG
    &ignoreManifestsParam,
    &storeReferencesParam,
    &storeSignaturesParam,
    &enabledRefUrisParam,
    &enabledSignatureTransformsParam,
    &enabledReferenceTransformsParam,
    &maxReferencesParam,
    &enableVisa3DHackParam,
    &enableAsn1SignaturesHackParam,
    &allowEmptyInputParam,
    &rsaPkcs1AllowAbsentDigestParamsParam,

#ifndef XMLSEC_NO_HMAC
    &hmacMinOutputLenParam,
#endif  /* XMLSEC_NO_HMAC */

#endif /* XMLSEC_NO_XMLDSIG */

    /* enc params */
#ifndef XMLSEC_NO_XMLENC
    &binaryDataParam,
    &xmlDataParam,
    &enabledCipherRefUrisParam,
#endif /* XMLSEC_NO_XMLENC */

    /* common dsig and enc parameters */
    &sessionKeyParam,
    &outputParam,
    &printDebugParam,
    &printXmlDebugParam,
    &dtdFileParam,
    &nodeIdParam,
    &nodeNameParam,
    &nodeXPathParam,
    &idAttrParam,
    &addIdAttrParam,
    &enabledTransformsParam,
#ifndef XMLSEC_NO_XMLENC
    &maxEncryptedKeyLevelParam,
    &enabledEncTransformsParam,
#endif /* XMLSEC_NO_XMLENC */
    &maxKeyInfoChildrenParam,
    &keyInfoFlagsParam,

    /* Keys Manager params */
    &enabledKeyDataParam,
    &enabledRetrievalMethodUrisParam,
    &enabledKeyInfoReferenceUrisParam,
    &enabledRetrievalMethodTransformsParam,
    &enabledKeyInfoReferenceTransformsParam,
    &genKeyParam,
    &privkeyParam,
    &privkeyDerParam,
    &pkcs8PemParam,
    &pkcs8DerParam,
    &privkeyOpensslStoreParam,
    &privkeyOpensslEngineParam,
    &pubkeyParam,
    &pubkeyDerParam,
    &pubkeyOpensslStoreParam,
    &pubkeyOpensslEngineParam,
    &pwdParam,
    &laxKeySearchParam,
    &verifyKeysParam,

#ifndef XMLSEC_NO_AES
    &aesKeyParam,
#endif  /* XMLSEC_NO_AES */

#ifndef XMLSEC_NO_CAMELLIA
    &camelliaKeyParam,
#endif  /* XMLSEC_NO_CAMELLIA */

#ifndef XMLSEC_NO_CHACHA20
    &chacha20KeyParam,
#endif  /* XMLSEC_NO_CHACHA20 */

#ifndef XMLSEC_NO_CONCATKDF
    &concatKdfKeyParam,
#endif  /* XMLSEC_NO_CONCATKDF */

#ifndef XMLSEC_NO_DES
    &desKeyParam,
#endif  /* XMLSEC_NO_DES */

#ifndef XMLSEC_NO_HMAC
    &hmacKeyParam,
#endif  /* XMLSEC_NO_HMAC */

#ifndef XMLSEC_NO_PBKDF2
    &pbkdf2KeyParam,
#endif  /* XMLSEC_NO_PBKDF2 */

#ifndef XMLSEC_NO_HKDF
    &hkdfKeyParam,
#endif  /* XMLSEC_NO_HKDF */

#ifndef XMLSEC_NO_X509
    &pkcs12Param,
    &pkcs12PersistParam,
    &pubkeyCertParam,
    &pubkeyCertDerParam,
    &trustedParam,
    &untrustedParam,
    &trustedDerParam,
    &untrustedDerParam,
    &crlPemParam,
    &crlDerParam,
    &verifyCrlsParam,
    &verificationTimeParam,
    &verificationGmtTimeParam,
    &X509SkipTimeChecksParam,
    &depthParam,
    &maxX509DataChildrenParam,
    &X509SkipStrictChecksParam,
    &X509DontVerifyCertsParam,
#endif /* XMLSEC_NO_X509 */


    /* General configuration params */
    &cryptoParam,
    &cryptoConfigParam,
    &verboseParam,
    &printCryptoErrorsParam,
    &repeatParam,
    &base64LineSizeParam,
    &transformBinChunkSizeParam,
    &transformMaxDepthParam,
    &optimizeForMemoryParam,
    &uriReadBytesLimitParam,
    &xpathOpsLimitParam,
    &maxTransformsChildrenParam,
    &xxeParam,
    &urlMapParam,
    &helpParam,

    /* MUST be the last one */
    NULL
};

typedef enum {
    xmlSecAppCommandUnknown = 0,
    xmlSecAppCommandHelp,
    xmlSecAppCommandListKeyData,
    xmlSecAppCommandListEnabledKeyData,
    xmlSecAppCommandCheckKeyData,
    xmlSecAppCommandCheckEnabledKeyData,
    xmlSecAppCommandListTransforms,
    xmlSecAppCommandListEnabledTransforms,
    xmlSecAppCommandCheckTransforms,
    xmlSecAppCommandCheckEnabledTransforms,
    xmlSecAppCommandVersion,
    xmlSecAppCommandSign,
    xmlSecAppCommandVerify,
    xmlSecAppCommandEncrypt,
    xmlSecAppCommandDecrypt
} xmlSecAppCommand;

#define XMLSEC_APP_PARSE_COMMAND_MAX_LEVEL 2

typedef struct _xmlSecAppXmlData                                xmlSecAppXmlData,
                                                                *xmlSecAppXmlDataPtr;
struct _xmlSecAppXmlData {
    xmlDocPtr   doc;
    xmlDtdPtr   dtd;
    xmlNodePtr  startNode;
};

static xmlSecAppXmlDataPtr      xmlSecAppXmlDataCreate          (const char* filename,
                                                                 const xmlChar* defStartNodeName,
                                                                 const xmlChar* defStartNodeNs);
static void                     xmlSecAppXmlDataDestroy         (xmlSecAppXmlDataPtr data);


static xmlSecAppCommand         xmlSecAppParseCommand           (const char* cmd,
                                                                 int level,
                                                                 xmlSecAppCmdLineTopic* topics,
                                                                 xmlSecAppCommand* subCommand);
static void                     xmlSecAppPrintHelp              (xmlSecAppCommand command,
                                                                 xmlSecAppCmdLineTopic topics);
#define                         xmlSecAppPrintUsage()           xmlSecAppPrintHelp(xmlSecAppCommandUnknown, 0)
static int                      xmlSecAppInit                   (void);
static void                     xmlSecAppShutdown               (void);
static int                      xmlSecAppLoadKeys               (void);
static int                      xmlSecAppPrepareKeyInfoCtx      (xmlSecKeyInfoCtxPtr ctx);
static int                      xmlSecAppDebugOutputRequested   (void);

#ifndef XMLSEC_NO_XMLDSIG
static int                      xmlSecAppSignFile               (const char* inputFileName,
                                                                 const char* outputFileNameTmpl);
static int                      xmlSecAppVerifyFile             (const char* inputFileName);
static int                      xmlSecAppPrepareDSigCtx         (xmlSecDSigCtxPtr dsigCtx);
static void                     xmlSecAppPrintDSigCtx           (xmlSecDSigCtxPtr dsigCtx);
#endif /* XMLSEC_NO_XMLDSIG */

#ifndef XMLSEC_NO_XMLENC
static int                      xmlSecAppEncryptFile            (const char* inputFileName,
                                                                 const char* outputFileNameTmpl);
static int                      xmlSecAppDecryptFile            (const char* inputFileName,
                                                                 const char* outputFileNameTmpl);
static int                      xmlSecAppPrepareEncCtx          (xmlSecEncCtxPtr encCtx);
static void                     xmlSecAppPrintEncCtx            (xmlSecEncCtxPtr encCtx);
#endif /* XMLSEC_NO_XMLENC */

static int                      xmlSecAppListKeyData            (void);
static int                      xmlSecAppListEnabledKeyData      (void);
static int                      xmlSecAppCheckKeyData           (const char * name);
static int                      xmlSecAppCheckEnabledKeyData     (const char * name);
static int                      xmlSecAppListTransforms         (void);
static int                      xmlSecAppListEnabledTransforms   (void);
static int                      xmlSecAppCheckTransform         (const char * name);
static int                      xmlSecAppCheckEnabledTransform   (const char * name);

static xmlSecTransformUriType   xmlSecAppGetUriType             (const char* string);
static xmlOutputBufferPtr       xmlSecAppOpenFile               (const char* filename, const char* encoding);
static int                      xmlSecAppWriteResult            (const char* inputFileName,
                                                                 const char* outputFileNameTmpl,
                                                                 xmlDocPtr doc,
                                                                 xmlSecBufferPtr buffer,
                                                                 const xmlChar* encoding);
static int                      xmlSecAppInputMatchCallback     (char const * filename);
static void*                    xmlSecAppInputOpenCallback      (char const * filename);
static int                      xmlSecAppInputReadCallback      (void * context,
                                                                 char * buffer,
                                                                 int len);
static int                      xmlSecAppInputCloseCallback     (void * context);

static int                      xmlSecAppExecute                (xmlSecAppCommand command,
                                                                const char** utf8_argv,
                                                                int argc);


#if defined(XMLSEC_WINDOWS) && defined(UNICODE) && defined(__MINGW32__)
int wmain(int argc, wchar_t* argv[]);
#endif /* defined(XMLSEC_WINDOWS) && defined(UNICODE) && defined(__MINGW32__) */

xmlSecKeysMngrPtr g_keysManager = NULL;
int g_repeats = 1;
int g_printDebug = 0;
int g_printVerboseDebug = 0;
clock_t g_totalTime = 0;
const char* g_xmlSecCryptoLibrary = NULL;
const char* gOutputFilename = NULL;

#if defined(_MSC_VER) && defined(_CRTDBG_MAP_ALLOC)
static _CrtMemState g_memStateAfterInit;
static int g_memStateAfterInitSet = 0;
#endif /* defined(_MSC_VER) && defined(_CRTDBG_MAP_ALLOC) */

/* returns 1 if the user requested debug output (via --print-debug,
 * --print-xml-debug, or --store-references/--store-signatures which
 * enable debug output) or --verbose (which only enables verbose error
 * output), and 0 otherwise */
static int
xmlSecAppDebugOutputRequested(void) {
    return ((g_printDebug != 0) ||
            (xmlSecAppCmdLineParamIsSet(&verboseParam)) ||
            (xmlSecAppCmdLineParamIsSet(&printDebugParam)) ||
            (xmlSecAppCmdLineParamIsSet(&printXmlDebugParam))) ? 1 : 0;
}

#if defined(XMLSEC_WINDOWS) && defined(UNICODE)
int wmain(int argc, wchar_t *argv[]) {
#else /* defined(XMLSEC_WINDOWS) && defined(UNICODE) */
int main(int argc, const char **argv) {
#endif /* defined(XMLSEC_WINDOWS) && defined(UNICODE) */
#if defined(XMLSEC_WINDOWS)
    size_t utf8_argv_size;
    int ii;
#endif /* defined(XMLSEC_WINDOWS) */
    const char** utf8_argv = NULL; /* TODO: this should be xmlChar** but it will break things downstream */
    xmlSecAppCmdLineTopic cmdLineTopics;
    xmlSecAppCommand command, subCommand;
    int pos;
    int res = 1;
    int ret;

#if defined(_MSC_VER) && defined(_CRTDBG_MAP_ALLOC)
    fprintf(stderr, "Enabling memory leaks detection\n");
    _CrtSetDbgFlag(_CRTDBG_ALLOC_MEM_DF | _CRTDBG_CHECK_ALWAYS_DF | _CRTDBG_DELAY_FREE_MEM_DF);
#endif /* defined(_MSC_VER) && defined(_CRTDBG_MAP_ALLOC) */

#if defined(XMLSEC_WINDOWS)
    /* convert command line to UTF8 from locale or UNICODE */
    utf8_argv_size = sizeof(char*) * (size_t)argc;
    utf8_argv = (const char**)xmlMalloc(utf8_argv_size);
    if(utf8_argv == NULL) {
        fprintf(stderr, "Error: can not allocate memory (" XMLSEC_SIZE_T_FMT " bytes)\n",
            utf8_argv_size);
        goto done;
    }
    memset((char**)utf8_argv, 0, utf8_argv_size);
    for(ii = 0; ii < argc; ++ii) {
        utf8_argv[ii] = (const char*)xmlSecWin32ConvertTstrToUtf8(argv[ii]);
        if(utf8_argv[ii] == NULL) {
            fprintf(stderr, "Error: can not convert command line parameter at position %d to UTF8\n", ii);
            goto done;
        }
    }
#else /* defined(XMLSEC_WINDOWS) */
    utf8_argv = argv;
#endif /* defined(XMLSEC_WINDOWS) */

    /* read the command (first argument) */
    if(argc < 2) {
        fprintf(stderr, "Error: not enough arguments\n");
        xmlSecAppPrintUsage();
        goto done;
    }
    command = xmlSecAppParseCommand(utf8_argv[1], 0, &cmdLineTopics, &subCommand);
    if(command == xmlSecAppCommandUnknown) {
        fprintf(stderr, "Error: unknown command \"%s\"\n", utf8_argv[1]);
        xmlSecAppPrintUsage();
        goto done;
    }

    /* do as much as we can w/o initialization */
    if(command == xmlSecAppCommandHelp) {
        /* plain "help"/"--help" and "help-all" do not have a sub command,
         * so print the general help (the Unknown case is reserved for the
         * unknown command error) */
        xmlSecAppPrintHelp((subCommand == xmlSecAppCommandUnknown) ? command : subCommand, cmdLineTopics);
        res = 0;
        goto done;
    } else if(command == xmlSecAppCommandVersion) {
        fprintf(stdout, "%s %s (%s)\n", PACKAGE, XMLSEC_VERSION, xmlSecGetDefaultCrypto());
        res = 0;
        goto done;
    }

    /* parse command line */
    pos = xmlSecAppCmdLineParamsListParse(parameters, cmdLineTopics, argc, utf8_argv, 2);
    if(pos < 0) {
        fprintf(stderr, "Error: invalid parameters\n");
        xmlSecAppPrintUsage();
        goto done;
    }

    /* is it a help request? */
    if(xmlSecAppCmdLineParamIsSet(&helpParam)) {
        xmlSecAppPrintHelp(command, cmdLineTopics);
        res = 0;
        goto done;
    }

    /* we need to have some files at the end */
    switch(command) {
        case xmlSecAppCommandSign:
        case xmlSecAppCommandVerify:
        case xmlSecAppCommandEncrypt:
        case xmlSecAppCommandDecrypt:
            if(pos >= argc) {
                fprintf(stderr, "Error: <file> parameter is required for this command\n");
                xmlSecAppPrintUsage();
                goto done;
            }
            break;
        case xmlSecAppCommandCheckKeyData:
        case xmlSecAppCommandCheckEnabledKeyData:
        case xmlSecAppCommandCheckTransforms:
        case xmlSecAppCommandCheckEnabledTransforms:
            if(pos >= argc) {
                fprintf(stderr, "Error: at least one <name> parameter is required for this command\n");
                xmlSecAppPrintUsage();
                goto done;
            }
            break;
        default:
            break;
    }

    /* actual processing: skip all the parameters we already parsed */
    ret = xmlSecAppExecute(command, utf8_argv + pos, argc - pos);
    if(ret < 0) {
        goto done;
    }

    /* success! */
    res = 0;

done:

    xmlSecAppCmdLineParamsListClean(parameters);
#if defined(XMLSEC_WINDOWS)
    if(utf8_argv != NULL) {
        for(ii = 0; ii < argc; ++ii) {
            if(utf8_argv[ii] != NULL) {
                xmlFree(BAD_CAST utf8_argv[ii]);
                utf8_argv[ii] = NULL;
            }
        }
        xmlFree(BAD_CAST utf8_argv);
        utf8_argv = NULL;
    }
#endif /* defined(XMLSEC_WINDOWS) */

#if defined(_MSC_VER) && defined(_CRTDBG_MAP_ALLOC)
    _CrtSetReportMode(_CRT_WARN,    _CRTDBG_MODE_FILE);
    _CrtSetReportMode(_CRT_ERROR,   _CRTDBG_MODE_FILE);
    _CrtSetReportMode(_CRT_ASSERT,  _CRTDBG_MODE_FILE);

    _CrtSetReportFile(_CRT_WARN,    _CRTDBG_FILE_STDERR);
    _CrtSetReportFile(_CRT_ERROR,   _CRTDBG_FILE_STDERR);
    _CrtSetReportFile(_CRT_ASSERT,  _CRTDBG_FILE_STDERR);

    if(g_memStateAfterInitSet) {
        /* Use checkpoint-based comparison to exclude crypto library init
         * allocations that survive their own cleanup (e.g. OpenSSL 3.x
         * providers loaded via OPENSSL_CONF). _CrtMemDifference() computes
         * the third argument minus the second, so the (after-init, now)
         * argument order makes blocks leaked after the checkpoint positive.
         * Use (ptrdiff_t) cast because lCounts is size_t (unsigned) and the
         * difference can be negative when pre-checkpoint blocks are freed. */
        _CrtMemState memStateNow, memStateDiff;
        _CrtMemCheckpoint(&memStateNow);
        if (_CrtMemDifference(&memStateDiff, &g_memStateAfterInit, &memStateNow)
            && ((ptrdiff_t)memStateDiff.lCounts[_NORMAL_BLOCK] > 0 || (ptrdiff_t)memStateDiff.lCounts[_CLIENT_BLOCK] > 0)) {
            fprintf(stderr, "Printing memory leaks detected:\n");
            _CrtMemDumpAllObjectsSince(&g_memStateAfterInit);
            fprintf(stderr, "Finished printing memory leaks detected\n");
            return(1);
        }
        fprintf(stderr, "No memory leaks detected\n");
    } else {
        /* Fallback: no checkpoint was taken (init failed early) */
        fprintf(stderr, "Printing memory leaks detected:\n");
        if (_CrtDumpMemoryLeaks()) {
            fprintf(stderr, "Finished printing memory leaks detected\n");
            return(1);
        }
        fprintf(stderr, "No memory leaks detected\n");
    }
#endif /*  defined(_MSC_VER) && defined(_CRTDBG_MAP_ALLOC) */

    return(res);
}


static int
xmlSecAppExecute(xmlSecAppCommand command, const char** utf8_argv, int argc) {
    const char* tmp = NULL;
    int res = - 1;
    int ii;

    /* now init the xmlsec and all other libs */
    /* check "--crypto": if dynamic loading is unavailable, a non-default value is an error */
    tmp = xmlSecAppCmdLineParamGetString(&cryptoParam);
#if !defined(XMLSEC_NO_CRYPTO_DYNAMIC_LOADING) && defined(XMLSEC_CRYPTO_DYNAMIC_LOADING)
    if((tmp != NULL) && (strcmp(tmp, "default") != 0)) {
        g_xmlSecCryptoLibrary = tmp;
    }
#else /* !defined(XMLSEC_NO_CRYPTO_DYNAMIC_LOADING) && defined(XMLSEC_CRYPTO_DYNAMIC_LOADING) */
    if((tmp != NULL) && (xmlStrcmp(BAD_CAST tmp, xmlSecGetDefaultCrypto()) != 0) && (xmlStrcmp(BAD_CAST tmp, BAD_CAST "default") != 0)) {
        fprintf(stderr, "Error: dynamic xmlsec-crypto library loading is disabled and the only available crypto library is '%s'\n", BAD_CAST xmlSecGetDefaultCrypto());
        xmlSecAppPrintUsage();
        goto done;
    }
#endif /* !defined(XMLSEC_NO_CRYPTO_DYNAMIC_LOADING) && defined(XMLSEC_CRYPTO_DYNAMIC_LOADING) */

    if(xmlSecAppInit() < 0) {
        fprintf(stderr, "Error: initialization failed\n");
        xmlSecAppPrintUsage();
        goto done;
    }

#if defined(_MSC_VER) && defined(_CRTDBG_MAP_ALLOC)
    /* Take checkpoint after full crypto/library initialization.
     * This excludes 3rd party library allocations (e.g. OpenSSL 3.x
     * providers loaded via OPENSSL_CONF) from the leak report.
     * Also trigger libxml2 thread-local state (xmlNewGlobalState)
     * which is allocated lazily on first xmlNewParserCtxt(). */
    {
        xmlParserCtxtPtr warmupCtxt = xmlNewParserCtxt();
        if(warmupCtxt != NULL) { xmlFreeParserCtxt(warmupCtxt); }
    }
    _CrtMemCheckpoint(&g_memStateAfterInit);
    g_memStateAfterInitSet = 1;
#endif /* defined(_MSC_VER) && defined(_CRTDBG_MAP_ALLOC) */

    /* enable XXE? */
    if(xmlSecAppCmdLineParamIsSet(&xxeParam)) {
        int options = xmlSecParserGetDefaultOptions();
        options &= (~(XML_PARSE_NO_XXE));
        xmlSecParserSetDefaultOptions(options);
    }

    /* enable verbose mode? */
    if(xmlSecAppCmdLineParamIsSet(&verboseParam)) {
        g_printVerboseDebug = 1;
        xmlSecErrorsDefaultCallbackEnableOutput(1);
    } else {
        g_printVerboseDebug = 0;
        xmlSecErrorsDefaultCallbackEnableOutput(0);
    }

    /* enable detailed crypto library errors on exit */
    if(xmlSecAppCmdLineParamIsSet(&printCryptoErrorsParam)) {
        xmlSecErrorsPrintCryptoLibraryLogOnExitSet(1);
    }


    /* base64 line size */
    if(xmlSecAppCmdLineParamIsSet(&base64LineSizeParam)) {
        int lineSize = xmlSecAppCmdLineParamGetInt(&base64LineSizeParam, 0);
        if((lineSize != 0) && (lineSize <= 1)) {
            fprintf(stderr, "Error: base64 line size should be 0 or greater than 1\n");
            xmlSecAppPrintUsage();
            goto done;
        }
        xmlSecBase64SetDefaultLineSize(lineSize);
    }

    /* transform bin chunk size */
    if(xmlSecAppCmdLineParamIsSet(&transformBinChunkSizeParam)) {
        int chunkSize = xmlSecAppCmdLineParamGetInt(&transformBinChunkSizeParam, 0);
        if(chunkSize <= 0) {
            fprintf(stderr, "Error: transform binary chunk size should be greater than zero\n");
            xmlSecAppPrintUsage();
            goto done;
        }
        xmlSecTransformCtxSetDefaultBinaryChunkSize((xmlSecSize)chunkSize);
    }

    /* transform max depth */
    if(xmlSecAppCmdLineParamIsSet(&transformMaxDepthParam)) {
        int maxDepth = xmlSecAppCmdLineParamGetInt(&transformMaxDepthParam, 0);
        if(maxDepth < 0) {
            fprintf(stderr, "Error: transform max depth should be greater than or equal to zero\n");
            xmlSecAppPrintUsage();
            goto done;
        }
        xmlSecTransformCtxSetDefaultMaxDepth((unsigned int)maxDepth);
    }

    /* uri read bytes limit */
    if(xmlSecAppCmdLineParamIsSet(&uriReadBytesLimitParam)) {
        int limit = xmlSecAppCmdLineParamGetInt(&uriReadBytesLimitParam, 0);
        if(limit < 0) {
            fprintf(stderr, "Error: uri read bytes limit should be greater than or equal to zero\n");
            xmlSecAppPrintUsage();
            goto done;
        }
        xmlSecTransformCtxSetDefaultUriReadBytesLimit((xmlSecSize)limit);
    }

    /* xpath operations limit */
    if(xmlSecAppCmdLineParamIsSet(&xpathOpsLimitParam)) {
        int limit = xmlSecAppCmdLineParamGetInt(&xpathOpsLimitParam, 0);
        if(limit < 0) {
            fprintf(stderr, "Error: xpath operations limit should be greater than or equal to zero\n");
            xmlSecAppPrintUsage();
            goto done;
        }
        xmlSecTransformCtxSetDefaultXpathOpsLimit((xmlSecSize)limit);
    }

    /* transforms children limit */
    if(xmlSecAppCmdLineParamIsSet(&maxTransformsChildrenParam)) {
        int limit = xmlSecAppCmdLineParamGetInt(&maxTransformsChildrenParam, 0);
        if(limit < 0) {
            fprintf(stderr, "Error: max number of Transforms children should be greater than or equal to zero\n");
            xmlSecAppPrintUsage();
            goto done;
        }
        xmlSecTransformCtxSetDefaultMaxTransforms((xmlSecSize)limit);
    }

    /* load keys */
    if(xmlSecAppLoadKeys() < 0) {
        fprintf(stderr, "Error: keys manager creation failed\n");
        xmlSecAppPrintUsage();
        goto done;
    }

    /* get the "g_repeats" number */
    if(xmlSecAppCmdLineParamIsSet(&repeatParam)) {
        int repeats = xmlSecAppCmdLineParamGetInt(&repeatParam, 1);
        if(repeats <= 0) {
            fprintf(stderr, "Error: repeat count should be greater than zero\n");
            xmlSecAppPrintUsage();
            goto done;
        }
        g_repeats = repeats;
    }

    /* get the output file */
    gOutputFilename = xmlSecAppCmdLineParamGetString(&outputParam);

    /* execute requested number of times */
    for(; g_repeats > 0; --g_repeats) {
        switch(command) {
        case xmlSecAppCommandListKeyData:
            if(xmlSecAppListKeyData() < 0) {
                fprintf(stderr, "Error: printing key data IDs failed\n");
                goto done;
            }
            break;
        case xmlSecAppCommandListEnabledKeyData:
            if(xmlSecAppListEnabledKeyData() < 0) {
                fprintf(stderr, "Error: printing enabled key data IDs failed\n");
                goto done;
            }
            break;
        case xmlSecAppCommandCheckKeyData:
            for(ii = 0; ii < argc; ++ii) {
                if(xmlSecAppCheckKeyData(utf8_argv[ii]) < 0) {
                    fprintf(stderr, "Error: key data \"%s\" not found\n", utf8_argv[ii]);
                    goto done;
                } else {
                    fprintf(stdout, "Key data \"%s\" found\n", utf8_argv[ii]);
                }
            }
            break;
        case xmlSecAppCommandCheckEnabledKeyData:
            for(ii = 0; ii < argc; ++ii) {
                if(xmlSecAppCheckEnabledKeyData(utf8_argv[ii]) < 0) {
                    fprintf(stderr, "Error: key data \"%s\" not found or not enabled\n", utf8_argv[ii]);
                    goto done;
                } else {
                    fprintf(stdout, "Key data \"%s\" found and enabled\n", utf8_argv[ii]);
                }
            }
            break;
        case xmlSecAppCommandListTransforms:
            if(xmlSecAppListTransforms() < 0) {
                fprintf(stderr, "Error: printing transform IDs failed\n");
                goto done;
            }
            break;
        case xmlSecAppCommandListEnabledTransforms:
            if(xmlSecAppListEnabledTransforms() < 0) {
                fprintf(stderr, "Error: printing enabled transform IDs failed\n");
                goto done;
            }
            break;
        case xmlSecAppCommandCheckTransforms:
            for(ii = 0; ii < argc; ++ii) {
                if(xmlSecAppCheckTransform(utf8_argv[ii]) < 0) {
                    fprintf(stderr, "Error: transform \"%s\" not found\n", utf8_argv[ii]);
                    goto done;
                } else {
                    fprintf(stdout, "Transform \"%s\" found\n", utf8_argv[ii]);
                }
            }
            break;
        case xmlSecAppCommandCheckEnabledTransforms:
            for(ii = 0; ii < argc; ++ii) {
                if(xmlSecAppCheckEnabledTransform(utf8_argv[ii]) < 0) {
                    fprintf(stderr, "Error: transform \"%s\" not found or not enabled\n", utf8_argv[ii]);
                    goto done;
                } else {
                    fprintf(stdout, "Transform \"%s\" found and enabled\n", utf8_argv[ii]);
                }
            }
            break;
#ifndef XMLSEC_NO_XMLDSIG
        case xmlSecAppCommandSign:
            for(ii = 0; ii < argc; ++ii) {
                if(xmlSecAppSignFile(utf8_argv[ii], gOutputFilename) < 0) {
                    fprintf(stderr, "Error: failed to sign file \"%s\"\n", utf8_argv[ii]);
                    goto done;
                }
            }
            break;
        case xmlSecAppCommandVerify:
            for(ii = 0; ii < argc; ++ii) {
                if(xmlSecAppVerifyFile(utf8_argv[ii]) < 0) {
                    fprintf(stderr, "Error: failed to verify file \"%s\"\n", utf8_argv[ii]);
                    goto done;
                }
            }
            break;
#endif /* XMLSEC_NO_XMLDSIG */

#ifndef XMLSEC_NO_XMLENC
        case xmlSecAppCommandEncrypt:
            for(ii = 0; ii < argc; ++ii) {
                if(xmlSecAppEncryptFile(utf8_argv[ii], gOutputFilename) < 0) {
                    fprintf(stderr, "Error: failed to encrypt using template \"%s\"\n", utf8_argv[ii]);
                    goto done;
                }
            }
            break;
        case xmlSecAppCommandDecrypt:
            for(ii = 0; ii < argc; ++ii) {
                if(xmlSecAppDecryptFile(utf8_argv[ii], gOutputFilename) < 0) {
                    fprintf(stderr, "Error: failed to decrypt file \"%s\"\n", utf8_argv[ii]);
                    goto done;
                }
            }
            break;
#endif /* XMLSEC_NO_XMLENC */

        default:
            fprintf(stderr, "Error: invalid command %d\n", (int)command);
            xmlSecAppPrintUsage();
            goto done;
        }
    }

    /* print perf stats results */
    if(xmlSecAppCmdLineParamIsSet(&repeatParam) &&
       (xmlSecAppCmdLineParamGetInt(&repeatParam, 1) > 0)) {
        long double msecs;

        g_repeats = xmlSecAppCmdLineParamGetInt(&repeatParam, 1);
        msecs = (1000 * (long double)g_totalTime) / (long double)CLOCKS_PER_SEC;
        fprintf(stderr, "Executed %d operations in %.2f msec\n", g_repeats, (double)msecs);
    }

    /* success! */
    res = 0;

done:
    if(g_keysManager != NULL) {
        xmlSecKeysMngrDestroy(g_keysManager);
        g_keysManager = NULL;
    }
    xmlSecAppShutdown();
    return(res);
}

/* Adds transforms from a string-list parameter to a context through the given
 * add method. Does nothing when @p param is not set. Returns 0 on success or
 * a negative value on error. */
typedef int (*xmlSecAppEnabledTransformAddMethod)(void* ctx, xmlSecTransformId transformId);

static int
xmlSecAppEnabledTransformAddTransformCtx(void* ctx, xmlSecTransformId transformId) {
    return(xmlSecTransformCtxEnabledTransformsAdd((xmlSecTransformCtxPtr)ctx, transformId));
}

#ifndef XMLSEC_NO_XMLDSIG
static int
xmlSecAppEnabledTransformAddDSigSignature(void* ctx, xmlSecTransformId transformId) {
    return(xmlSecDSigCtxEnabledSignatureTransformsAdd((xmlSecDSigCtxPtr)ctx, transformId));
}

static int
xmlSecAppEnabledTransformAddDSigReference(void* ctx, xmlSecTransformId transformId) {
    return(xmlSecDSigCtxEnabledReferenceTransformsAdd((xmlSecDSigCtxPtr)ctx, transformId));
}
#endif /* XMLSEC_NO_XMLDSIG */

#ifndef XMLSEC_NO_XMLENC
static int
xmlSecAppEnabledTransformAddKeyInfoEnc(void* ctx, xmlSecTransformId transformId) {
    return(xmlSecKeyInfoCtxAddEncCtxEnabledTransform((xmlSecKeyInfoCtxPtr)ctx, transformId));
}
#endif /* XMLSEC_NO_XMLENC */

static int
xmlSecAppAddEnabledTransforms(
    xmlSecAppCmdLineParamPtr param,
    void* ctx,
    xmlSecAppEnabledTransformAddMethod addMethod
) {
    xmlSecAppCmdLineValuePtr value;
    const char* p;

    if((param == NULL) || (ctx == NULL) || (addMethod == NULL)) {
        return(-1);
    }

    for(value = param->value; value != NULL; value = value->next) {
        if(value->strListValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n", param->fullName);
            return(-1);
        }

        for(p = value->strListValue; (p != NULL) && ((*p) != '\0'); p += strlen(p) + 1) {
            xmlSecTransformId transformId;

            transformId = xmlSecTransformIdsFindByName(BAD_CAST p, xmlSecTransformUsageAny);
            if(transformId == xmlSecTransformIdUnknown) {
                fprintf(stderr, "Error: transform \"%s\" is unknown.\n", p);
                return(-1);
            }
            if(addMethod(ctx, transformId) < 0) {
                fprintf(stderr, "Error: failed to enable transform \"%s\".\n", p);
                return(-1);
            }
        }
    }
    return(0);
}

#ifndef XMLSEC_NO_XMLDSIG
static int
xmlSecAppSignFile(const char* inputFileName, const char* outputFileNameTmpl) {
    xmlSecAppXmlDataPtr data = NULL;
    xmlSecDSigCtxPtr dsigCtx = NULL;
    clock_t start_time;
    int res = -1;

    if(inputFileName == NULL) {
        fprintf(stderr, "Error: input filename is not specified\n");
        return(-1);
    }

    dsigCtx = xmlSecDSigCtxCreate(g_keysManager);
    if(dsigCtx == NULL) {
        fprintf(stderr, "Error: dsig context creation failed\n");
        return(-1);
    }

    if(xmlSecAppPrepareDSigCtx(dsigCtx) < 0) {
        fprintf(stderr, "Error: dsig context preparation failed\n");
        goto done;
    }

    /* parse template and select start node */
    data = xmlSecAppXmlDataCreate(inputFileName, xmlSecNodeSignature, xmlSecDSigNs);
    if(data == NULL) {
        fprintf(stderr, "Error: failed to load template \"%s\"\n", inputFileName);
        goto done;
    }


    /* sign */
    start_time = clock();
    if(xmlSecDSigCtxSign(dsigCtx, data->startNode) < 0) {
        /* caller will print the error */
        goto done;
    }
    g_totalTime += clock() - start_time;

    /* return an error if signature failed */
    if(xmlSecDSigCtxGetStatus(dsigCtx) != xmlSecDSigStatusSucceeded) {
        goto done;
    }

    if(g_repeats <= 1) {
        int ret;

        ret = xmlSecAppWriteResult(inputFileName, outputFileNameTmpl, data->doc, NULL, data->doc->encoding);
        if(ret < 0) {
            goto done;
        }
    }

    res = 0;

done:
    if(dsigCtx != NULL) {
        fprintf(stderr, "Signature status: %s\n", xmlSecDSigCtxGetStatusString(xmlSecDSigCtxGetStatus(dsigCtx)));
        if((xmlSecDSigCtxGetStatus(dsigCtx) == xmlSecDSigStatusInvalid) && (xmlSecDSigCtxGetFailureReason(dsigCtx) != xmlSecDSigFailureReasonUnknown)) {
            fprintf(stderr, "Failure reason: %s\n", xmlSecDSigCtxGetFailureReasonString(xmlSecDSigCtxGetFailureReason(dsigCtx)));
        }

        /* print debug info if requested */
        if(xmlSecAppDebugOutputRequested()) {
            xmlSecAppPrintDSigCtx(dsigCtx);
        }
        xmlSecDSigCtxDestroy(dsigCtx);
    }
    if(data != NULL) {
        xmlSecAppXmlDataDestroy(data);
    }
    return(res);
}

static int
xmlSecAppVerifyFile(const char* inputFileName) {
    xmlSecAppXmlDataPtr data = NULL;
    xmlSecDSigCtxPtr dsigCtx = NULL;
    clock_t start_time;
    int res = -1;

    if(inputFileName == NULL) {
        fprintf(stderr, "Error: input filename is not specified\n");
        return(-1);
    }

    dsigCtx = xmlSecDSigCtxCreate(g_keysManager);
    if(dsigCtx == NULL) {
        fprintf(stderr, "Error: dsig context creation failed\n");
        return(-1);
    }
    if(xmlSecAppPrepareDSigCtx(dsigCtx) < 0) {
        fprintf(stderr, "Error: dsig context preparation failed\n");
        goto done;
    }

    /* parse template and select start node */
    data = xmlSecAppXmlDataCreate(inputFileName, xmlSecNodeSignature, xmlSecDSigNs);
    if(data == NULL) {
        fprintf(stderr, "Error: failed to load document \"%s\"\n", inputFileName);
        goto done;
    }

    /* verify */
    start_time = clock();
    if(xmlSecDSigCtxVerify(dsigCtx, data->startNode) < 0) {
        /* caller will print the error */
        goto done;
    }
    g_totalTime += clock() - start_time;

    /* return an error if verification failed */
    if(xmlSecDSigCtxGetStatus(dsigCtx) != xmlSecDSigStatusSucceeded) {
        goto done;
    }

    res = 0;

done:
    if(dsigCtx != NULL) {
        fprintf(stderr, "Verification status: %s\n", xmlSecDSigCtxGetStatusString(xmlSecDSigCtxGetStatus(dsigCtx)));
        if((xmlSecDSigCtxGetStatus(dsigCtx) == xmlSecDSigStatusInvalid) && (xmlSecDSigCtxGetFailureReason(dsigCtx) != xmlSecDSigFailureReasonUnknown)) {
            fprintf(stderr, "Failure reason: %s\n", xmlSecDSigCtxGetFailureReasonString(xmlSecDSigCtxGetFailureReason(dsigCtx)));
        }

        /* print debug info if requested */
        if(xmlSecAppDebugOutputRequested()) {
            xmlSecDSigReferenceCtxPtr dsigRefCtx;
            xmlSecSize good, i, size;

            /* print stats about # of good/bad references/manifests */
            size = xmlSecDSigCtxSignedInfoReferencesGetSize(dsigCtx);
            for(i = good = 0; i < size; ++i) {
                dsigRefCtx = xmlSecDSigCtxSignedInfoReferencesGetAt(dsigCtx, i);
                if(dsigRefCtx == NULL) {
                    fprintf(stderr, "Error: reference ctx is null\n");
                    goto done2;
                }
                if(xmlSecDSigReferenceCtxGetStatus(dsigRefCtx) == xmlSecDSigStatusSucceeded) {
                    ++good;
                }
            }
            fprintf(stderr, "SignedInfo References (ok/all): " XMLSEC_SIZE_FMT "/" XMLSEC_SIZE_FMT "\n",
                good, size);

            size = xmlSecDSigCtxManifestReferencesGetSize(dsigCtx);
            for(i = good = 0; i < size; ++i) {
                dsigRefCtx = xmlSecDSigCtxManifestReferencesGetAt(dsigCtx, i);
                if(dsigRefCtx == NULL) {
                    fprintf(stderr, "Error: reference ctx is null\n");
                    goto done2;
                }
                if(xmlSecDSigReferenceCtxGetStatus(dsigRefCtx) == xmlSecDSigStatusSucceeded) {
                    ++good;
                }
            }
            fprintf(stderr, "Manifests References (ok/all): " XMLSEC_SIZE_FMT "/" XMLSEC_SIZE_FMT "\n",
                good, size);

            xmlSecAppPrintDSigCtx(dsigCtx);
        }
    }

done2:
    if(dsigCtx != NULL) {
        xmlSecDSigCtxDestroy(dsigCtx);
    }
    if(data != NULL) {
        xmlSecAppXmlDataDestroy(data);
    }
    return(res);
}

static int
xmlSecAppPrepareDSigCtx(xmlSecDSigCtxPtr dsigCtx) {
    xmlSecTransformCtxPtr transformCtx;
    xmlSecKeyInfoCtxPtr keyInfoCtx;
    xmlSecKeyPtr signKey = NULL;
    unsigned int flags;

    if(dsigCtx == NULL) {
        fprintf(stderr, "Error: dsig context is null\n");
        return(-1);
    }

    /* set key info params */
    keyInfoCtx = xmlSecDSigCtxGetKeyInfoReadCtx(dsigCtx);
    assert(keyInfoCtx);
    if(xmlSecAppPrepareKeyInfoCtx(keyInfoCtx) < 0) {
        fprintf(stderr, "Error: failed to prepare read key info context\n");
        return(-1);
    }
    keyInfoCtx = xmlSecDSigCtxGetKeyInfoWriteCtx(dsigCtx);
    assert(keyInfoCtx);
    if(xmlSecAppPrepareKeyInfoCtx(keyInfoCtx) < 0) {
        fprintf(stderr, "Error: failed to prepare write key info context\n");
        return(-1);
    }

    if(xmlSecAppCmdLineParamGetString(&sessionKeyParam) != NULL) {
        signKey = xmlSecAppCryptoKeyGenerate(xmlSecAppCmdLineParamGetString(&sessionKeyParam),
                                NULL, xmlSecKeyDataTypeSession);
        if(signKey == NULL) {
            fprintf(stderr, "Error: failed to generate a session key \"%s\"\n",
                    xmlSecAppCmdLineParamGetString(&sessionKeyParam));
            return(-1);
        }
        if(xmlSecDSigCtxSetSignKey(dsigCtx, signKey) < 0) {
            fprintf(stderr, "Error: failed to set the session key \"%s\"\n",
                    xmlSecAppCmdLineParamGetString(&sessionKeyParam));
            xmlSecKeyDestroy(signKey);
            return(-1);
        }
    }

    /* set dsig params */
    transformCtx = xmlSecDSigCtxGetTransformCtx(dsigCtx);
    assert(transformCtx);
    if(xmlSecAppCmdLineParamIsSet(&optimizeForMemoryParam)) {
        unsigned int transformCtxFlags = xmlSecTransformCtxGetFlags(transformCtx);

        /* skip pre-computing node-set hash tables in C14N and other transforms to
         * save memory */
        transformCtxFlags |= XMLSEC_TRANSFORMCTX_FLAGS_OPTIMIZE_FOR_MEMORY;
        if(xmlSecTransformCtxSetFlags(transformCtx, transformCtxFlags) < 0) {
            fprintf(stderr, "Error: failed to set transform context flags\n");
            return(-1);
        }
    }

    flags = xmlSecDSigCtxGetFlags(dsigCtx);
    if(xmlSecAppCmdLineParamIsSet(&ignoreManifestsParam)) {
        flags |= XMLSEC_DSIG_FLAGS_IGNORE_MANIFESTS;
    }
    if(xmlSecAppCmdLineParamIsSet(&storeReferencesParam)) {
        flags |= XMLSEC_DSIG_FLAGS_STORE_SIGNEDINFO_REFERENCES |
                 XMLSEC_DSIG_FLAGS_STORE_MANIFEST_REFERENCES;
        g_printDebug = 1;
    }
    if(xmlSecAppCmdLineParamIsSet(&storeSignaturesParam)) {
        flags |= XMLSEC_DSIG_FLAGS_STORE_SIGNATURE;
        g_printDebug = 1;
    }
    if(xmlSecAppCmdLineParamIsSet(&enableVisa3DHackParam)) {
        flags |= XMLSEC_DSIG_FLAGS_USE_VISA3D_HACK;
    }
    if(xmlSecAppCmdLineParamIsSet(&enableAsn1SignaturesHackParam)) {
        flags |= XMLSEC_DSIG_FLAGS_USE_ASN1_SIGNATURE_VALUES;
    }
    if(xmlSecAppCmdLineParamIsSet(&allowEmptyInputParam)) {
        flags |= XMLSEC_DSIG_FLAGS_ALLOW_EMPTY_INPUT;
    }
    if(xmlSecAppCmdLineParamIsSet(&rsaPkcs1AllowAbsentDigestParamsParam)) {
        flags |= XMLSEC_DSIG_FLAGS_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS;
    }
    if(xmlSecDSigCtxSetFlags(dsigCtx, flags) < 0) {
        fprintf(stderr, "Error: failed to set dsig context flags\n");
        return(-1);
    }

#ifndef XMLSEC_NO_HMAC
    if(xmlSecAppCmdLineParamIsSet(&hmacMinOutputLenParam)) {
        int minHmacOutLen =  (int)xmlSecTransformHmacGetMinOutputBitsSize();

        minHmacOutLen = xmlSecAppCmdLineParamGetInt(&hmacMinOutputLenParam, minHmacOutLen);
        if(minHmacOutLen < 0) {
            fprintf(stderr, "Error: hmac min output length should be greater than or equal to zero\n");
            return(-1);
        }
        xmlSecTransformHmacSetMinOutputBitsSize((xmlSecSize)minHmacOutLen);
    }
#endif  /* XMLSEC_NO_HMAC */

    if(xmlSecAppCmdLineParamGetStringList(&enabledRefUrisParam) != NULL) {
        xmlSecTransformUriType enabledReferenceUris = xmlSecAppGetUriType(
                    xmlSecAppCmdLineParamGetStringList(&enabledRefUrisParam));
        if(xmlSecDSigCtxSetEnabledReferenceUris(dsigCtx, enabledReferenceUris) < 0) {
            fprintf(stderr, "Error: failed to set enabled reference URIs\n");
            return(-1);
        }
        if(enabledReferenceUris == xmlSecTransformUriTypeNone) {
            fprintf(stderr, "Error: failed to parse \"%s\"\n",
                    xmlSecAppCmdLineParamGetStringList(&enabledRefUrisParam));
            return(-1);
        }
    }

    /* read enabled transforms for SignedInfo (CanonicalizationMethod and SignatureMethod) */
    if(xmlSecAppAddEnabledTransforms(&enabledSignatureTransformsParam, dsigCtx,
                                     xmlSecAppEnabledTransformAddDSigSignature) < 0) {
        return(-1);
    }

    /* read enabled transforms for Reference (Transforms chain and DigestMethod) */
    if(xmlSecAppAddEnabledTransforms(&enabledReferenceTransformsParam, dsigCtx,
                                     xmlSecAppEnabledTransformAddDSigReference) < 0) {
        return(-1);
    }

    /* --enabled-transforms sets both signature-level and reference transform sets
     * (the KeyInfo encryption, RetrievalMethod and KeyInfoReference transform
     * contexts are set in xmlSecAppPrepareKeyInfoCtx()) */
    if(xmlSecAppAddEnabledTransforms(&enabledTransformsParam, dsigCtx,
                                     xmlSecAppEnabledTransformAddDSigSignature) < 0) {
        return(-1);
    }
    if(xmlSecAppAddEnabledTransforms(&enabledTransformsParam, dsigCtx,
                                     xmlSecAppEnabledTransformAddDSigReference) < 0) {
        return(-1);
    }

    if(xmlSecAppCmdLineParamIsSet(&maxReferencesParam)) {
        int maxReferences = xmlSecAppCmdLineParamGetInt(&maxReferencesParam, 0);
        if(maxReferences < 0) {
            fprintf(stderr, "Error: max number of references should be greater than or equal to zero\n");
            return(-1);
        }
        if(xmlSecDSigCtxSetMaxReferences(dsigCtx, (xmlSecSize)maxReferences) < 0) {
            fprintf(stderr, "Error: failed to set max number of references\n");
            return(-1);
        }
    }

    return(0);
}

static void
xmlSecAppPrintDSigCtx(xmlSecDSigCtxPtr dsigCtx) {
    if(dsigCtx == NULL) {
        return;
    }

    /* print debug info if requested */
    if((g_printDebug != 0) || xmlSecAppCmdLineParamIsSet(&printDebugParam)) {
        xmlSecDSigCtxDebugDump(dsigCtx, stdout);
    }

    if(xmlSecAppCmdLineParamIsSet(&printXmlDebugParam)) {
        xmlSecDSigCtxDebugXmlDump(dsigCtx, stdout);
    }
}

#endif /* XMLSEC_NO_XMLDSIG */

#ifndef XMLSEC_NO_XMLENC
static int
xmlSecAppEncryptFile(const char* inputFileName, const char* outputFileNameTmpl) {
    xmlSecAppXmlDataPtr data = NULL;
    xmlSecEncCtxPtr encCtx = NULL;
    xmlDocPtr doc = NULL;
    xmlNodePtr startTmplNode;
    clock_t start_time;
    int res = -1;

    if(inputFileName == NULL) {
        fprintf(stderr, "Error: input filename is not specified\n");
        return(-1);
    }

    encCtx = xmlSecEncCtxCreate(g_keysManager);
    if(encCtx == NULL) {
        fprintf(stderr, "Error: enc context creation failed\n");
        return(-1);
    }
    if(xmlSecAppPrepareEncCtx(encCtx) < 0) {
        fprintf(stderr, "Error: enc context preparation failed\n");
        goto done;
    }

    /* parse the template and find the <EncryptedData> node to fill. The
     * --node-id/--node-name/--node-xpath options select the node in the
     * --xml-data file (handled below), not the template node, so the template
     * always uses the default <EncryptedData> node. The --dtd-file, --id-attr
     * and --add-id-attr options are also ignored for the template: they are
     * applied only to the --xml-data document (via xmlSecAppXmlDataCreate())
     * and not at all for --binary-data. */
    doc = xmlSecParseFile(inputFileName);
    if(doc == NULL) {
        fprintf(stderr, "Error: failed to parse xml file \"%s\"\n", inputFileName);
        goto done;
    }
    startTmplNode = xmlSecFindNode(xmlDocGetRootElement(doc), xmlSecNodeEncryptedData, xmlSecEncNs);
    if(startTmplNode == NULL) {
        fprintf(stderr, "Error: failed to find default node with name=\"%s\"\n", BAD_CAST xmlSecNodeEncryptedData);
        goto done;
    }

    if(xmlSecAppCmdLineParamGetString(&binaryDataParam) != NULL) {
        /* encrypt */
        start_time = clock();
        if(xmlSecEncCtxUriEncrypt(encCtx, startTmplNode, BAD_CAST xmlSecAppCmdLineParamGetString(&binaryDataParam)) < 0) {
            fprintf(stderr, "Error: failed to encrypt file \"%s\"\n", xmlSecAppCmdLineParamGetString(&binaryDataParam));
            goto done;
        }
        g_totalTime += clock() - start_time;
    } else if(xmlSecAppCmdLineParamGetString(&xmlDataParam) != NULL) {
        /* parse file and select node for encryption */
        data = xmlSecAppXmlDataCreate(xmlSecAppCmdLineParamGetString(&xmlDataParam), NULL, NULL);
        if(data == NULL) {
            fprintf(stderr, "Error: failed to load file \"%s\"\n", xmlSecAppCmdLineParamGetString(&xmlDataParam));
            goto done;
        }

        /* encrypt */
        start_time = clock();
        if(xmlSecEncCtxXmlEncrypt(encCtx, startTmplNode, data->startNode) < 0) {
            fprintf(stderr, "Error: failed to encrypt xml file \"%s\"\n", xmlSecAppCmdLineParamGetString(&xmlDataParam));
            xmlUnlinkNode(startTmplNode);
            xmlFreeNode(startTmplNode);
            goto done;
        }
        g_totalTime += clock() - start_time;
    } else {
        fprintf(stderr, "Error: encryption data not specified (use \"--xml-data\" or \"--binary-data\" options)\n");
        goto done;
    }

    /* print out result only once per execution */
    if(g_repeats <= 1) {
        if(xmlSecEncCtxGetResultReplaced(encCtx)) {
            if(xmlSecAppWriteResult(inputFileName, outputFileNameTmpl, (data != NULL) ? data->doc : doc, NULL, (data != NULL) ? data->doc->encoding : doc->encoding) < 0) {
                goto done;
            }
        } else {
            /* raw binary results must be written without charset conversion */
            if(xmlSecAppWriteResult(inputFileName, outputFileNameTmpl, NULL, xmlSecEncCtxGetResult(encCtx), NULL) < 0) {
                goto done;
            }
        }
    }
    res = 0;

done:
    if(encCtx != NULL) {
        if(xmlSecEncCtxGetFailureReason(encCtx) != xmlSecEncFailureReasonUnknown) {
            fprintf(stderr, "Failure reason: %s\n", xmlSecEncCtxGetFailureReasonString(xmlSecEncCtxGetFailureReason(encCtx)));
        }

        /* print debug info if requested */
        if(xmlSecAppDebugOutputRequested()) {
            xmlSecAppPrintEncCtx(encCtx);
        }
        xmlSecEncCtxDestroy(encCtx);
    }

    if(data != NULL) {
        xmlSecAppXmlDataDestroy(data);
    }
    if(doc != NULL) {
        xmlFreeDoc(doc);
    }
    return(res);
}

static int
xmlSecAppDecryptFile(const char* inputFileName, const char* outputFileNameTmpl) {
    xmlSecAppXmlDataPtr data = NULL;
    xmlSecEncCtxPtr encCtx = NULL;
    clock_t start_time;
    int res = -1;

    if(inputFileName == NULL) {
        fprintf(stderr, "Error: input filename is not specified\n");
        return(-1);
    }

    encCtx = xmlSecEncCtxCreate(g_keysManager);
    if(encCtx == NULL) {
        fprintf(stderr, "Error: enc context creation failed\n");
        return(-1);
    }
    if(xmlSecAppPrepareEncCtx(encCtx) < 0) {
        fprintf(stderr, "Error: enc context preparation failed\n");
        goto done;
    }

    /* parse the file to decrypt and select the start node */
    data = xmlSecAppXmlDataCreate(inputFileName, xmlSecNodeEncryptedData, xmlSecEncNs);
    if(data == NULL) {
        fprintf(stderr, "Error: failed to load the file to decrypt \"%s\"\n", inputFileName);
        goto done;
    }

    start_time = clock();
    if(xmlSecEncCtxDecrypt(encCtx, data->startNode) < 0) {
        fprintf(stderr, "Error: failed to decrypt file\n");
        goto done;
    }
    g_totalTime += clock() - start_time;

    /* print out result only once per execution */
    if(g_repeats <= 1) {
        if(xmlSecEncCtxGetResultReplaced(encCtx)) {
            if(xmlSecAppWriteResult(inputFileName, outputFileNameTmpl, data->doc, NULL, data->doc->encoding) < 0) {
                goto done;
            }
        } else {
            /* raw binary results must be written without charset conversion */
            if(xmlSecAppWriteResult(inputFileName, outputFileNameTmpl, NULL, xmlSecEncCtxGetResult(encCtx), NULL) < 0) {
                goto done;
            }
        }
    }
    res = 0;

done:
    if(encCtx != NULL) {
        if(xmlSecEncCtxGetFailureReason(encCtx) != xmlSecEncFailureReasonUnknown) {
            fprintf(stderr, "Failure reason: %s\n", xmlSecEncCtxGetFailureReasonString(xmlSecEncCtxGetFailureReason(encCtx)));
        }

        /* print debug info if requested */
        if(xmlSecAppDebugOutputRequested()) {
            xmlSecAppPrintEncCtx(encCtx);
        }
        xmlSecEncCtxDestroy(encCtx);
    }

    if(data != NULL) {
        xmlSecAppXmlDataDestroy(data);
    }
    return(res);
}

static int
xmlSecAppPrepareEncCtx(xmlSecEncCtxPtr encCtx) {
    xmlSecTransformCtxPtr transformCtx;
    xmlSecKeyInfoCtxPtr keyInfoCtx;
    xmlSecKeyPtr encKey = NULL;

    if(encCtx == NULL) {
        fprintf(stderr, "Error: enc context is null\n");
        return(-1);
    }

    /* set key info params */
    keyInfoCtx = xmlSecEncCtxGetKeyInfoReadCtx(encCtx);
    assert(keyInfoCtx);
    if(xmlSecAppPrepareKeyInfoCtx(keyInfoCtx) < 0) {
        fprintf(stderr, "Error: failed to prepare read key info context\n");
        return(-1);
    }
    keyInfoCtx = xmlSecEncCtxGetKeyInfoWriteCtx(encCtx);
    assert(keyInfoCtx);
    if(xmlSecAppPrepareKeyInfoCtx(keyInfoCtx) < 0) {
        fprintf(stderr, "Error: failed to prepare write key info context\n");
        return(-1);
    }

    if(xmlSecAppCmdLineParamGetString(&sessionKeyParam) != NULL) {
        encKey = xmlSecAppCryptoKeyGenerate(xmlSecAppCmdLineParamGetString(&sessionKeyParam),
                                NULL, xmlSecKeyDataTypeSession);
        if(encKey == NULL) {
            fprintf(stderr, "Error: failed to generate a session key \"%s\"\n",
                    xmlSecAppCmdLineParamGetString(&sessionKeyParam));
            return(-1);
        }
        if(xmlSecEncCtxSetEncKey(encCtx, encKey) < 0) {
            fprintf(stderr, "Error: failed to set the session key \"%s\"\n",
                    xmlSecAppCmdLineParamGetString(&sessionKeyParam));
            xmlSecKeyDestroy(encKey);
            return(-1);
        }
    }

    transformCtx = xmlSecEncCtxGetTransformCtx(encCtx);
    assert(transformCtx);
    if(xmlSecAppCmdLineParamIsSet(&optimizeForMemoryParam)) {
        unsigned int transformCtxFlags = xmlSecTransformCtxGetFlags(transformCtx);

        /* skip pre-computing node-set hash tables in transforms to save memory */
        transformCtxFlags |= XMLSEC_TRANSFORMCTX_FLAGS_OPTIMIZE_FOR_MEMORY;
        if(xmlSecTransformCtxSetFlags(transformCtx, transformCtxFlags) < 0) {
            fprintf(stderr, "Error: failed to set transform context flags\n");
            return(-1);
        }
    }

    if(xmlSecAppCmdLineParamGetStringList(&enabledCipherRefUrisParam) != NULL) {
        xmlSecTransformUriType enabledUris = xmlSecAppGetUriType(
                    xmlSecAppCmdLineParamGetStringList(&enabledCipherRefUrisParam));
        if(xmlSecTransformCtxSetEnabledUris(transformCtx, enabledUris) < 0) {
            fprintf(stderr, "Error: failed to set transform context enabled URIs\n");
            return(-1);
        }
        if(enabledUris == xmlSecTransformUriTypeNone) {
            fprintf(stderr, "Error: failed to parse \"%s\"\n",
                    xmlSecAppCmdLineParamGetStringList(&enabledCipherRefUrisParam));
            return(-1);
        }
    }

    /* --enabled-transforms sets the enc transform context (the KeyInfo
     * encryption, RetrievalMethod and KeyInfoReference transform contexts
     * are set in xmlSecAppPrepareKeyInfoCtx()) */
    if(xmlSecAppAddEnabledTransforms(&enabledTransformsParam, transformCtx,
                                     xmlSecAppEnabledTransformAddTransformCtx) < 0) {
        return(-1);
    }
    return(0);
}

static void
xmlSecAppPrintEncCtx(xmlSecEncCtxPtr encCtx) {
    if(encCtx == NULL) {
        return;
    }

    /* print debug info if requested */
    if((g_printDebug != 0) || xmlSecAppCmdLineParamIsSet(&printDebugParam)) {
        xmlSecEncCtxDebugDump(encCtx, stdout);
    }

    if(xmlSecAppCmdLineParamIsSet(&printXmlDebugParam)) {
        xmlSecEncCtxDebugXmlDump(encCtx, stdout);
    }
}

#endif /* XMLSEC_NO_XMLENC */

static int
xmlSecAppListKeyData(void) {
    xmlSecKeyDataId* ids;
    xmlSecKeyDataId* cur;
    xmlSecSize count = 0;
    const xmlChar* name;

    ids = xmlSecKeyDataIdsGetAllRegistered();
    if(ids == NULL) {
        return(-1);
    }
    fprintf(stdout, "Registered key data klasses:\n");
    for(cur = ids; *cur != NULL; ++cur) {
        name = xmlSecKeyDataIdGetName(*cur);
        if(name == NULL) {
            continue;
        }
        if(count == 0) {
            fprintf(stdout, "\"%s\"", (const char*)name);
        } else {
            fprintf(stdout, ",\"%s\"", (const char*)name);
        }
        ++count;
    }
    fprintf(stdout, "\n");
    xmlFree(ids);
    return(0);
}

static int
xmlSecAppListEnabledKeyData(void) {
    xmlSecKeyDataId* ids;
    xmlSecKeyDataId* cur;
    xmlSecSize count = 0;
    const xmlChar* name;

    ids = xmlSecKeyDataIdsGetAllEnabled();
    if(ids == NULL) {
        return(-1);
    }
    fprintf(stdout, "Enabled key data klasses:\n");
    for(cur = ids; *cur != NULL; ++cur) {
        name = xmlSecKeyDataIdGetName(*cur);
        if(name == NULL) {
            continue;
        }
        if(count == 0) {
            fprintf(stdout, "\"%s\"", (const char*)name);
        } else {
            fprintf(stdout, ",\"%s\"", (const char*)name);
        }
        ++count;
    }
    fprintf(stdout, "\n");
    xmlFree(ids);
    return(0);
}

static int
xmlSecAppCheckKeyData(const char * name) {
    if(xmlSecKeyDataIdsFindByName(BAD_CAST name, xmlSecKeyDataUsageAny) == xmlSecKeyDataIdUnknown) {
        return -1;
    }
    return 0;
}

static int
xmlSecAppCheckEnabledKeyData(const char * name) {
    xmlSecKeyDataId id;

    id = xmlSecKeyDataIdsFindByName(BAD_CAST name, xmlSecKeyDataUsageAny);
    if(id == xmlSecKeyDataIdUnknown) {
        return -1;
    }
    return(xmlSecKeyDataIdsIsEnabled(id) == 1) ? 0 : -1;
}

static int
xmlSecAppListTransforms(void) {
    xmlSecTransformId* ids;
    xmlSecTransformId* cur;
    xmlSecSize count = 0;
    const xmlChar* name;

    ids = xmlSecTransformIdsGetRegistered();
    if(ids == NULL) {
        return(-1);
    }
    fprintf(stdout, "Registered transform klasses:\n");
    for(cur = ids; *cur != NULL; ++cur) {
        name = xmlSecTransformIdGetName(*cur);
        if(name == NULL) {
            continue;
        }
        if(count == 0) {
            fprintf(stdout, "\"%s\"", (const char*)name);
        } else {
            fprintf(stdout, ",\"%s\"", (const char*)name);
        }
        ++count;
    }
    fprintf(stdout, "\n");
    xmlFree(ids);
    return(0);
}

static int
xmlSecAppListEnabledTransforms(void) {
    xmlSecTransformId* ids;
    xmlSecTransformId* cur;
    xmlSecSize count = 0;
    const xmlChar* name;

    ids = xmlSecTransformIdsGetEnabled();
    if(ids == NULL) {
        return(-1);
    }
    fprintf(stdout, "Enabled transform klasses:\n");
    for(cur = ids; *cur != NULL; ++cur) {
        name = xmlSecTransformIdGetName(*cur);
        if(name == NULL) {
            continue;
        }
        if(count == 0) {
            fprintf(stdout, "\"%s\"", (const char*)name);
        } else {
            fprintf(stdout, ",\"%s\"", (const char*)name);
        }
        ++count;
    }
    fprintf(stdout, "\n");
    xmlFree(ids);
    return(0);
}

static int
xmlSecAppCheckTransform(const char * name) {
    if(xmlSecTransformIdsFindByName(BAD_CAST name, xmlSecTransformUsageAny) == xmlSecTransformIdUnknown) {
        return -1;
    }
    return 0;
}

static int
xmlSecAppCheckEnabledTransform(const char * name) {
    xmlSecTransformId id;

    id = xmlSecTransformIdsFindByName(BAD_CAST name, xmlSecTransformUsageAny);
    if(id == xmlSecTransformIdUnknown) {
        return -1;
    }
    return(xmlSecTransformIdsIsEnabled(id) == 1) ? 0 : -1;
}

static int
xmlSecAppPrepareKeyInfoCtx(xmlSecKeyInfoCtxPtr keyInfoCtx) {
    xmlSecAppCmdLineValuePtr value;
    xmlSecTransformUriType enabledUris;
    unsigned int flags;
    unsigned int retrievalMethodCtxFlags;
    unsigned int keyInfoReferenceCtxFlags;
    int ret;
    xmlSecKeyDataId dataId;
    const char* p;

    if(keyInfoCtx == NULL) {
        fprintf(stderr, "Error: key info context is null\n");
        return(-1);
    }


    flags = xmlSecKeyInfoCtxGetFlags(keyInfoCtx);
#ifndef XMLSEC_NO_X509
    if(xmlSecAppCmdLineParamIsSet(&verificationTimeParam)) {
        if(xmlSecKeyInfoCtxSetCertsVerificationTime(keyInfoCtx,
                xmlSecAppCmdLineParamGetTime(&verificationTimeParam, 0)) < 0) {
            fprintf(stderr, "Error: failed to set certificate verification time\n");
            return(-1);
        }
    }
    if(xmlSecAppCmdLineParamIsSet(&verificationGmtTimeParam)) {
        if(xmlSecKeyInfoCtxSetCertsVerificationTime(keyInfoCtx,
                xmlSecAppCmdLineParamGetTime(&verificationGmtTimeParam, 0)) < 0) {
            fprintf(stderr, "Error: failed to set certificate verification time\n");
            return(-1);
        }
    }
    if(xmlSecAppCmdLineParamIsSet(&X509SkipTimeChecksParam)) {
        flags |= XMLSEC_KEYINFO_FLAGS_X509DATA_SKIP_TIME_CHECKS;
        if(xmlSecKeyInfoCtxSetFlags(keyInfoCtx, flags) < 0) {
            fprintf(stderr, "Error: failed to set key info flags\n");
            return(-1);
        }
    }
    if(xmlSecAppCmdLineParamIsSet(&depthParam)) {
        int depth = xmlSecAppCmdLineParamGetInt(&depthParam, 0);
        if(depth < 0) {
            fprintf(stderr, "Error: certificate verification depth should be greater than or equal to zero\n");
            return(-1);
        }
        if(xmlSecKeyInfoCtxSetCertsVerificationDepth(keyInfoCtx, depth) < 0) {
            fprintf(stderr, "Error: failed to set certificate verification depth\n");
            return(-1);
        }
    }
    if(xmlSecAppCmdLineParamIsSet(&maxX509DataChildrenParam)) {
        int maxX509DataChildren = xmlSecAppCmdLineParamGetInt(&maxX509DataChildrenParam, 0);
        if(maxX509DataChildren < 0) {
            fprintf(stderr, "Error: max number of X509Data children should be greater than or equal to zero\n");
            return(-1);
        }
        if(xmlSecKeyInfoCtxSetMaxX509DataChildren(keyInfoCtx, (xmlSecSize)maxX509DataChildren) < 0) {
            fprintf(stderr, "Error: failed to set max number of X509Data children\n");
            return(-1);
        }
    }
    if(xmlSecAppCmdLineParamIsSet(&X509SkipStrictChecksParam)) {
        flags |= XMLSEC_KEYINFO_FLAGS_X509DATA_SKIP_STRICT_CHECKS;
        if(xmlSecKeyInfoCtxSetFlags(keyInfoCtx, flags) < 0) {
            fprintf(stderr, "Error: failed to set key info flags\n");
            return(-1);
        }
    }
    if(xmlSecAppCmdLineParamIsSet(&X509DontVerifyCertsParam)) {
        flags |= XMLSEC_KEYINFO_FLAGS_X509DATA_DONT_VERIFY_CERTS;
        if(xmlSecKeyInfoCtxSetFlags(keyInfoCtx, flags) < 0) {
            fprintf(stderr, "Error: failed to set key info flags\n");
            return(-1);
        }
    }
#endif /* XMLSEC_NO_X509 */

    if(xmlSecAppCmdLineParamIsSet(&optimizeForMemoryParam)) {
        xmlSecTransformCtxPtr retrievalMethodCtx;
        xmlSecTransformCtxPtr keyInfoReferenceCtx;

#ifndef XMLSEC_NO_XMLENC
        unsigned int encCtxTransformCtxFlags;
#endif /* XMLSEC_NO_XMLENC */

        retrievalMethodCtx = xmlSecKeyInfoCtxEnsureRetrievalMethodCtx(keyInfoCtx);
        if(retrievalMethodCtx == NULL) {
            fprintf(stderr, "Error: failed to create RetrievalMethod transform context\n");
            return(-1);
        }
        keyInfoReferenceCtx = xmlSecKeyInfoCtxEnsureKeyInfoReferenceCtx(keyInfoCtx);
        if(keyInfoReferenceCtx == NULL) {
            fprintf(stderr, "Error: failed to create KeyInfoReference transform context\n");
            return(-1);
        }

        /* skip pre-computing node-set hash tables in KeyInfo transforms to save memory */
        retrievalMethodCtxFlags = xmlSecTransformCtxGetFlags(retrievalMethodCtx);
        keyInfoReferenceCtxFlags = xmlSecTransformCtxGetFlags(keyInfoReferenceCtx);

        retrievalMethodCtxFlags |= XMLSEC_TRANSFORMCTX_FLAGS_OPTIMIZE_FOR_MEMORY;
        if(xmlSecTransformCtxSetFlags(retrievalMethodCtx, retrievalMethodCtxFlags) < 0) {
            fprintf(stderr, "Error: failed to set RetrievalMethod transform flags\n");
            return(-1);
        }
        keyInfoReferenceCtxFlags |= XMLSEC_TRANSFORMCTX_FLAGS_OPTIMIZE_FOR_MEMORY;
        if(xmlSecTransformCtxSetFlags(keyInfoReferenceCtx, keyInfoReferenceCtxFlags) < 0) {
            fprintf(stderr, "Error: failed to set KeyInfoReference transform flags\n");
            return(-1);
        }
#ifndef XMLSEC_NO_XMLENC
        encCtxTransformCtxFlags = xmlSecKeyInfoCtxGetEncCtxTransformCtxFlags(keyInfoCtx);
        encCtxTransformCtxFlags |= XMLSEC_TRANSFORMCTX_FLAGS_OPTIMIZE_FOR_MEMORY;
        if(xmlSecKeyInfoCtxSetEncCtxTransformCtxFlags(keyInfoCtx, encCtxTransformCtxFlags) < 0) {
            fprintf(stderr, "Error: failed to set encryption transform flags\n");
            return(-1);
        }
#endif /* XMLSEC_NO_XMLENC */
    }

    if(xmlSecAppCmdLineParamIsSet(&laxKeySearchParam)) {
        flags |= XMLSEC_KEYINFO_FLAGS_LAX_KEY_SEARCH;
        if(xmlSecKeyInfoCtxSetFlags(keyInfoCtx, flags) < 0) {
            fprintf(stderr, "Error: failed to set key info flags\n");
            return(-1);
        }
    }

    if(xmlSecAppCmdLineParamIsSet(&maxKeyInfoChildrenParam)) {
        int maxKeyInfoChildren = xmlSecAppCmdLineParamGetInt(&maxKeyInfoChildrenParam, 0);
        if(maxKeyInfoChildren < 0) {
            fprintf(stderr, "Error: max number of KeyInfo children should be greater than or equal to zero\n");
            return(-1);
        }
        if(xmlSecKeyInfoCtxSetMaxKeyInfoChildren(keyInfoCtx, (xmlSecSize)maxKeyInfoChildren) < 0) {
            fprintf(stderr, "Error: failed to set max number of KeyInfo children\n");
            return(-1);
        }
    }

    if(xmlSecAppCmdLineParamIsSet(&keyInfoFlagsParam)) {
        flags = xmlSecKeyInfoCtxGetFlags(keyInfoCtx);
        ret = xmlSecAppCmdLineParamGetFlags(&keyInfoFlagsParam, keyInfoFlagsTable, &flags);
        if(ret < 0) {
            fprintf(stderr, "Error: failed to read key info flags\n");
            return(-1);
        }
        if(xmlSecKeyInfoCtxSetFlags(keyInfoCtx, flags) < 0) {
            fprintf(stderr, "Error: failed to set key info flags\n");
            return(-1);
        }
    }

#ifndef XMLSEC_NO_XMLENC
    if(xmlSecAppCmdLineParamIsSet(&maxEncryptedKeyLevelParam)) {
        int level = xmlSecAppCmdLineParamGetInt(&maxEncryptedKeyLevelParam, 1);
        if(level < 1) {
            fprintf(stderr, "Error: max encrypted key level should be greater than zero\n");
            return(-1);
        }
        if(xmlSecKeyInfoCtxSetMaxEncryptedKeyLevel(keyInfoCtx, level) < 0) {
            fprintf(stderr, "Error: failed to set max encrypted key level\n");
            return(-1);
        }
    }
#endif /* XMLSEC_NO_XMLENC */

    /* read enabled key data list */
    for(value = enabledKeyDataParam.value; value != NULL; value = value->next) {
        if(value->strListValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                    enabledKeyDataParam.fullName);
            return(-1);
        }

        for(p = value->strListValue; (p != NULL) && ((*p) != '\0'); p += strlen(p) + 1) {
            dataId = xmlSecKeyDataIdsFindByName(BAD_CAST p, xmlSecKeyDataUsageAny);
            if(dataId == xmlSecKeyDataIdUnknown) {
                fprintf(stderr, "Error: key data \"%s\" is unknown.\n", p);
                return(-1);
            }
            ret = xmlSecKeyInfoCtxAddEnabledKeyData(keyInfoCtx, dataId);
            if(ret < 0) {
                fprintf(stderr, "Error: failed to enable key data \"%s\".\n", p);
                return(-1);
            }
        }
    }

#ifndef XMLSEC_NO_XMLENC
    /* read enabled transforms for KeyInfo encryption contexts */
    for(value = enabledEncTransformsParam.value; value != NULL; value = value->next) {
        if(value->strListValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                    enabledEncTransformsParam.fullName);
            return(-1);
        }

        for(p = value->strListValue; (p != NULL) && ((*p) != '\0'); p += strlen(p) + 1) {
            xmlSecTransformId transformId;

            transformId = xmlSecTransformIdsFindByName(BAD_CAST p, xmlSecTransformUsageAny);
            if(transformId == xmlSecTransformIdUnknown) {
                fprintf(stderr, "Error: transform \"%s\" is unknown.\n", p);
                return(-1);
            }
            ret = xmlSecKeyInfoCtxAddEncCtxEnabledTransform(keyInfoCtx, transformId);
            if(ret < 0) {
                fprintf(stderr, "Error: failed to enable transform \"%s\".\n", p);
                return(-1);
            }
        }
    }

    /* --enabled-transforms also sets the KeyInfo encryption contexts */
    if(xmlSecAppAddEnabledTransforms(&enabledTransformsParam, keyInfoCtx,
                                     xmlSecAppEnabledTransformAddKeyInfoEnc) < 0) {
        return(-1);
    }
#endif /* XMLSEC_NO_XMLENC */

    /* --enabled-transforms also sets RetrievalMethod and KeyInfoReference transform contexts */
    if(xmlSecAppCmdLineParamIsSet(&enabledTransformsParam)) {
        xmlSecTransformCtxPtr retrievalMethodCtx;
        xmlSecTransformCtxPtr keyInfoReferenceCtx;

        retrievalMethodCtx = xmlSecKeyInfoCtxEnsureRetrievalMethodCtx(keyInfoCtx);
        if(retrievalMethodCtx == NULL) {
            fprintf(stderr, "Error: failed to create RetrievalMethod transform context\n");
            return(-1);
        }
        keyInfoReferenceCtx = xmlSecKeyInfoCtxEnsureKeyInfoReferenceCtx(keyInfoCtx);
        if(keyInfoReferenceCtx == NULL) {
            fprintf(stderr, "Error: failed to create KeyInfoReference transform context\n");
            return(-1);
        }
        if(xmlSecAppAddEnabledTransforms(&enabledTransformsParam, retrievalMethodCtx,
                                         xmlSecAppEnabledTransformAddTransformCtx) < 0) {
            return(-1);
        }
        if(xmlSecAppAddEnabledTransforms(&enabledTransformsParam, keyInfoReferenceCtx,
                                         xmlSecAppEnabledTransformAddTransformCtx) < 0) {
            return(-1);
        }
    }

    /* read enabled RetrievalMethod uris */
    if(xmlSecAppCmdLineParamGetStringList(&enabledRetrievalMethodUrisParam) != NULL) {
        xmlSecTransformCtxPtr retrievalMethodCtx;

        retrievalMethodCtx = xmlSecKeyInfoCtxEnsureRetrievalMethodCtx(keyInfoCtx);
        if(retrievalMethodCtx == NULL) {
            fprintf(stderr, "Error: failed to create RetrievalMethod transform context\n");
            return(-1);
        }

        enabledUris = xmlSecAppGetUriType(
                    xmlSecAppCmdLineParamGetStringList(&enabledRetrievalMethodUrisParam));
        if(xmlSecTransformCtxSetEnabledUris(retrievalMethodCtx, enabledUris) < 0) {
            fprintf(stderr, "Error: failed to set enabled RetrievalMethod uris\n");
            return(-1);
        }
        if(enabledUris == xmlSecTransformUriTypeNone) {
            fprintf(stderr, "Error: failed to parse \"%s\"\n",
                    xmlSecAppCmdLineParamGetStringList(&enabledRetrievalMethodUrisParam));
            return(-1);
        }
    }

    /* read enabled transforms for RetrievalMethod */
    if(xmlSecAppCmdLineParamIsSet(&enabledRetrievalMethodTransformsParam)) {
        xmlSecTransformCtxPtr retrievalMethodCtx;

        retrievalMethodCtx = xmlSecKeyInfoCtxEnsureRetrievalMethodCtx(keyInfoCtx);
        if(retrievalMethodCtx == NULL) {
            fprintf(stderr, "Error: failed to create RetrievalMethod transform context\n");
            return(-1);
        }

        for(value = enabledRetrievalMethodTransformsParam.value; value != NULL; value = value->next) {
            if(value->strListValue == NULL) {
                fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                        enabledRetrievalMethodTransformsParam.fullName);
                return(-1);
            }

            for(p = value->strListValue; (p != NULL) && ((*p) != '\0'); p += strlen(p) + 1) {
                xmlSecTransformId transformId;

                transformId = xmlSecTransformIdsFindByName(BAD_CAST p, xmlSecTransformUsageAny);
                if(transformId == xmlSecTransformIdUnknown) {
                    fprintf(stderr, "Error: transform \"%s\" is unknown.\n", p);
                    return(-1);
                }
                ret = xmlSecTransformCtxEnabledTransformsAdd(retrievalMethodCtx, transformId);
                if(ret < 0) {
                    fprintf(stderr, "Error: failed to enable transform \"%s\".\n", p);
                    return(-1);
                }
            }
        }
    }

    /* read enabled KeyInfoReference uris */
    if(xmlSecAppCmdLineParamGetStringList(&enabledKeyInfoReferenceUrisParam) != NULL) {
        xmlSecTransformCtxPtr keyInfoReferenceCtx;

        keyInfoReferenceCtx = xmlSecKeyInfoCtxEnsureKeyInfoReferenceCtx(keyInfoCtx);
        if(keyInfoReferenceCtx == NULL) {
            fprintf(stderr, "Error: failed to create KeyInfoReference transform context\n");
            return(-1);
        }

        enabledUris = xmlSecAppGetUriType(
                    xmlSecAppCmdLineParamGetStringList(&enabledKeyInfoReferenceUrisParam));
        if(xmlSecTransformCtxSetEnabledUris(keyInfoReferenceCtx, enabledUris) < 0) {
            fprintf(stderr, "Error: failed to set enabled KeyInfoReference uris\n");
            return(-1);
        }
        if(enabledUris == xmlSecTransformUriTypeNone) {
            fprintf(stderr, "Error: failed to parse \"%s\"\n",
                    xmlSecAppCmdLineParamGetStringList(&enabledKeyInfoReferenceUrisParam));
            return(-1);
        }
    }

    /* read enabled transforms for KeyInfoReference */
    if(xmlSecAppCmdLineParamIsSet(&enabledKeyInfoReferenceTransformsParam)) {
        xmlSecTransformCtxPtr keyInfoReferenceCtx;

        keyInfoReferenceCtx = xmlSecKeyInfoCtxEnsureKeyInfoReferenceCtx(keyInfoCtx);
        if(keyInfoReferenceCtx == NULL) {
            fprintf(stderr, "Error: failed to create KeyInfoReference transform context\n");
            return(-1);
        }

        for(value = enabledKeyInfoReferenceTransformsParam.value; value != NULL; value = value->next) {
            if(value->strListValue == NULL) {
                fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                        enabledKeyInfoReferenceTransformsParam.fullName);
                return(-1);
            }

            for(p = value->strListValue; (p != NULL) && ((*p) != '\0'); p += strlen(p) + 1) {
                xmlSecTransformId transformId;

                transformId = xmlSecTransformIdsFindByName(BAD_CAST p, xmlSecTransformUsageAny);
                if(transformId == xmlSecTransformIdUnknown) {
                    fprintf(stderr, "Error: transform \"%s\" is unknown.\n", p);
                    return(-1);
                }
                ret = xmlSecTransformCtxEnabledTransformsAdd(keyInfoReferenceCtx, transformId);
                if(ret < 0) {
                    fprintf(stderr, "Error: failed to enable transform \"%s\".\n", p);
                    return(-1);
                }
            }
        }
    }

    return(0);
}

static int
xmlSecAppLoadKeys(void) {
    xmlSecAppCmdLineValuePtr value;
    xmlSecKeyInfoCtxPtr keyInfoCtx;
    int verifyKeys = 0;
    int ret;

    if(g_keysManager != NULL) {
        fprintf(stderr, "Error: keys manager already initialized.\n");
        return(-1);
    }

    /* create and initialize keys manager */
    g_keysManager = xmlSecKeysMngrCreate();
    if(g_keysManager == NULL) {
        fprintf(stderr, "Error: failed to create keys manager.\n");
        return(-1);
    }
    if(xmlSecAppCryptoSimpleKeysMngrInit(g_keysManager) < 0) {
        fprintf(stderr, "Error: failed to initialize keys manager.\n");
        return(-1);
    }

    /* create and initialize key info ctx */
    keyInfoCtx = xmlSecKeyInfoCtxCreate(g_keysManager);
    if(keyInfoCtx == NULL) {
        fprintf(stderr, "Error: failed to create key info ctx.\n");
        return(-1);
    }
    ret = xmlSecAppPrepareKeyInfoCtx(keyInfoCtx);
    if(ret < 0) {
        fprintf(stderr, "Error: failed to read key info ctx params.\n");
        xmlSecKeyInfoCtxDestroy(keyInfoCtx);
        return(-1);
    }

    /* do we need to verify public/private keys? */
    if(xmlSecAppCmdLineParamIsSet(&verifyKeysParam)) {
        verifyKeys = 1;
    }

    /* do we need to verify CRLs? */
#ifndef XMLSEC_NO_X509
    int verifyCrls = 0;
    if(xmlSecAppCmdLineParamIsSet(&verifyCrlsParam)) {
        verifyCrls = 1;
    }
#endif /* XMLSEC_NO_X509 */

    /* generate new keys */
    for(value = genKeyParam.value; value != NULL; value = value->next) {
        if(value->strValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n", genKeyParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrKeyGenerate(g_keysManager, value->strValue, value->paramNameValue) < 0) {
            fprintf(stderr, "Error: failed to generate key \"%s\".\n", value->strValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }


    /******************************************************************************
     *
     * FIRST, READ ALL CERTIFICATES
     *
     *****************************************************************************/

#ifndef XMLSEC_NO_X509
    /* read all trusted certs */
    for(value = trustedParam.value; value != NULL; value = value->next) {
        if(value->strValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n", trustedParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrCertLoad(g_keysManager,
                    value->strValue, xmlSecKeyDataFormatPem,
                    xmlSecKeyDataTypeTrusted) < 0) {
            fprintf(stderr, "Error: failed to load trusted cert from \"%s\".\n",
                    value->strValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }
    for(value = trustedDerParam.value; value != NULL; value = value->next) {
        if(value->strValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n", trustedDerParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrCertLoad(g_keysManager,
                    value->strValue, xmlSecKeyDataFormatDer,
                    xmlSecKeyDataTypeTrusted) < 0) {
            fprintf(stderr, "Error: failed to load trusted cert from \"%s\".\n",
                    value->strValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }

    /* read all untrusted certs */
    for(value = untrustedParam.value; value != NULL; value = value->next) {
        if(value->strValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n", untrustedParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrCertLoad(g_keysManager,
                    value->strValue, xmlSecKeyDataFormatPem,
                    xmlSecKeyDataTypeNone) < 0) {
            fprintf(stderr, "Error: failed to load untrusted cert from \"%s\".\n",
                    value->strValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }
    for(value = untrustedDerParam.value; value != NULL; value = value->next) {
        if(value->strValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n", untrustedDerParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrCertLoad(g_keysManager,
                    value->strValue, xmlSecKeyDataFormatDer,
                    xmlSecKeyDataTypeNone) < 0) {
            fprintf(stderr, "Error: failed to load untrusted cert from \"%s\".\n",
                    value->strValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }

    /* read all crls */
    if((verifyCrls == 0) &&
       ((crlPemParam.value != NULL) || (crlDerParam.value != NULL))) {
        fprintf(stderr, "Warning: CRLs are loaded without verification;"
                " use --verify-crls to verify CRL signatures and validity periods\n");
    }
    for(value = crlPemParam.value; value != NULL; value = value->next) {
        if(value->strValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n", crlPemParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
        if(verifyCrls != 0) {
            if(xmlSecAppCryptoSimpleKeysMngrCrlLoadAndVerify(g_keysManager,
                        value->strValue, xmlSecKeyDataFormatPem, keyInfoCtx) < 0) {
                fprintf(stderr, "Error: failed to load CRLs from \"%s\".\n",
                        value->strValue);
                xmlSecKeyInfoCtxDestroy(keyInfoCtx);
                return(-1);
            }
        } else {
            if(xmlSecAppCryptoSimpleKeysMngrCrlLoad(g_keysManager,
                        value->strValue, xmlSecKeyDataFormatPem) < 0) {
                fprintf(stderr, "Error: failed to load CRLs from \"%s\".\n",
                        value->strValue);
                xmlSecKeyInfoCtxDestroy(keyInfoCtx);
                return(-1);
            }
        }
    }
    for(value = crlDerParam.value; value != NULL; value = value->next) {
        if(value->strValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n", crlDerParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
        if(verifyCrls != 0) {
            if(xmlSecAppCryptoSimpleKeysMngrCrlLoadAndVerify(g_keysManager,
                        value->strValue, xmlSecKeyDataFormatDer, keyInfoCtx) < 0) {
                fprintf(stderr, "Error: failed to load CRLs from \"%s\".\n",
                        value->strValue);
                xmlSecKeyInfoCtxDestroy(keyInfoCtx);
                return(-1);
            }
        } else {
            if(xmlSecAppCryptoSimpleKeysMngrCrlLoad(g_keysManager,
                        value->strValue, xmlSecKeyDataFormatDer) < 0) {
                fprintf(stderr, "Error: failed to load CRLs from \"%s\".\n",
                        value->strValue);
                xmlSecKeyInfoCtxDestroy(keyInfoCtx);
                return(-1);
            }
        }
    }
#endif /* XMLSEC_NO_X509 */

    /******************************************************************************
     *
     * PRIVATE KEYS
     *
     *****************************************************************************/
    for(value = privkeyParam.value; value != NULL; value = value->next) {
        if(value->strListValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                    privkeyParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrKeyAndCertsLoad(g_keysManager,
                    value->strListValue,
                    xmlSecAppCmdLineParamGetString(&pwdParam),
                    value->paramNameValue,
                    xmlSecKeyDataTypePrivate,
                    xmlSecKeyDataFormatPem,
                    keyInfoCtx,
                    verifyKeys) < 0) {
            fprintf(stderr, "Error: failed to load private key from \"%s\".\n",
                    value->strListValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }

    for(value = privkeyDerParam.value; value != NULL; value = value->next) {
        if(value->strListValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                    privkeyDerParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrKeyAndCertsLoad(g_keysManager,
                    value->strListValue,
                    xmlSecAppCmdLineParamGetString(&pwdParam),
                    value->paramNameValue,
                    xmlSecKeyDataTypePrivate,
                    xmlSecKeyDataFormatDer,
                    keyInfoCtx,
                    verifyKeys) < 0) {
            fprintf(stderr, "Error: failed to load private key from \"%s\".\n",
                    value->strListValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }

    for(value = pkcs8PemParam.value; value != NULL; value = value->next) {
        if(value->strListValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                    pkcs8PemParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrKeyAndCertsLoad(g_keysManager,
                    value->strListValue,
                    xmlSecAppCmdLineParamGetString(&pwdParam),
                    value->paramNameValue,
                    xmlSecKeyDataTypePrivate,
                    xmlSecKeyDataFormatPkcs8Pem,
                    keyInfoCtx,
                    verifyKeys) < 0) {
            fprintf(stderr, "Error: failed to load private key from \"%s\".\n",
                    value->strListValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }

    for(value = pkcs8DerParam.value; value != NULL; value = value->next) {
        if(value->strListValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                    pkcs8DerParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrKeyAndCertsLoad(g_keysManager,
                    value->strListValue,
                    xmlSecAppCmdLineParamGetString(&pwdParam),
                    value->paramNameValue,
                    xmlSecKeyDataTypePrivate,
                    xmlSecKeyDataFormatPkcs8Der,
                    keyInfoCtx,
                    verifyKeys) < 0) {
            fprintf(stderr, "Error: failed to load private key from \"%s\".\n",
                    value->strListValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }

#ifndef XMLSEC_NO_X509
    /* read all pkcs12 files */
    if(xmlSecAppCmdLineParamIsSet(&pkcs12PersistParam)) {
        xmlSecImportSetPersistKey();
    }
    for(value = pkcs12Param.value; value != NULL; value = value->next) {
        if(value->strValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n", pkcs12Param.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrPkcs12KeyLoad(g_keysManager,
                    value->strValue,
                    xmlSecAppCmdLineParamGetString(&pwdParam),
                    value->paramNameValue,
                    keyInfoCtx,
                    verifyKeys) < 0) {
            fprintf(stderr, "Error: failed to load pkcs12 key from \"%s\".\n",
                    value->strValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }
#endif /* XMLSEC_NO_X509 */

    for(value = privkeyOpensslStoreParam.value; value != NULL; value = value->next) {
        if(value->strListValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                    privkeyOpensslStoreParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrKeyAndCertsLoad(g_keysManager,
                    value->strListValue,
                    xmlSecAppCmdLineParamGetString(&pwdParam),
                    value->paramNameValue,
                    xmlSecKeyDataTypePrivate,
                    xmlSecKeyDataFormatStore,
                    keyInfoCtx,
                    verifyKeys) < 0) {
            fprintf(stderr, "Error: failed to load private key from \"%s\".\n",
                    value->strListValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }

    for(value = privkeyOpensslEngineParam.value; value != NULL; value = value->next) {
        /* we expect at least one parameter for the key's engine+id */
        if(value->strListValue == NULL || value->strListValue[0] == '\0') {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n", privkeyOpensslEngineParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }

        /* the params format is: <openssl-engine>;<openssl-key-id>[,<crtfile>[,<crtfile>[...]]] */
        if(xmlSecAppCryptoSimpleKeysMngrEngineKeyAndCertsLoad(g_keysManager,
                    value->strListValue,
                    value->strListValue + strlen(value->strListValue) + 1,
                    xmlSecAppCmdLineParamGetString(&pwdParam),
                    value->paramNameValue,
                    xmlSecKeyDataTypePrivate,
                    xmlSecKeyDataFormatEngine,
                    xmlSecKeyDataFormatPem,
                    keyInfoCtx,
                    verifyKeys) < 0) {
            fprintf(stderr, "Error: failed to load private key from \"%s\".\n",
                    value->strListValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }

    /******************************************************************************
     *
     * PUBLIC KEYS
     *
     *****************************************************************************/
    for(value = pubkeyParam.value; value != NULL; value = value->next) {
        if(value->strListValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                    pubkeyParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrKeyAndCertsLoad(g_keysManager,
                    value->strListValue,
                    xmlSecAppCmdLineParamGetString(&pwdParam),
                    value->paramNameValue,
                    xmlSecKeyDataTypePrivate | xmlSecKeyDataTypePublic,
                    xmlSecKeyDataFormatPem,
                    keyInfoCtx,
                    verifyKeys) < 0) {
            fprintf(stderr, "Error: failed to load public key from \"%s\".\n",
                    value->strListValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }

    for(value = pubkeyDerParam.value; value != NULL; value = value->next) {
        if(value->strListValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                    pubkeyDerParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrKeyAndCertsLoad(g_keysManager,
                    value->strListValue,
                    xmlSecAppCmdLineParamGetString(&pwdParam),
                    value->paramNameValue,
                    xmlSecKeyDataTypePrivate | xmlSecKeyDataTypePublic,
                    xmlSecKeyDataFormatDer,
                    keyInfoCtx,
                    verifyKeys) < 0) {
            fprintf(stderr, "Error: failed to load public key from \"%s\".\n",
                    value->strListValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }

    for(value = pubkeyOpensslStoreParam.value; value != NULL; value = value->next) {
        if(value->strListValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                    pubkeyOpensslStoreParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrKeyAndCertsLoad(g_keysManager,
                    value->strListValue,
                    xmlSecAppCmdLineParamGetString(&pwdParam),
                    value->paramNameValue,
                    xmlSecKeyDataTypePrivate | xmlSecKeyDataTypePublic,
                    xmlSecKeyDataFormatStore,
                    keyInfoCtx,
                    verifyKeys) < 0) {
            fprintf(stderr, "Error: failed to load public key from \"%s\".\n",
                    value->strListValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }

    for(value = pubkeyOpensslEngineParam.value; value != NULL; value = value->next) {
        /* we expect at least one parameter for the key's engine+id */
        if(value->strListValue == NULL || value->strListValue[0] == '\0') {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n", pubkeyOpensslEngineParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }

        /* the params format is: <openssl-engine>;<openssl-key-id>[,<crtfile>[,<crtfile>[...]]] */
        if(xmlSecAppCryptoSimpleKeysMngrEngineKeyAndCertsLoad(g_keysManager,
                    value->strListValue,
                    value->strListValue + strlen(value->strListValue) + 1,
                    xmlSecAppCmdLineParamGetString(&pwdParam),
                    value->paramNameValue,
                    xmlSecKeyDataTypePublic | xmlSecKeyDataTypePrivate,
                    xmlSecKeyDataFormatEngine,
                    xmlSecKeyDataFormatPem,
                    keyInfoCtx,
                    verifyKeys) < 0) {
            fprintf(stderr, "Error: failed to load public key from \"%s\".\n",
                    value->strListValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }

#ifndef XMLSEC_NO_X509
    /* read all public keys in certs */
    for(value = pubkeyCertParam.value; value != NULL; value = value->next) {
        if(value->strListValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                    pubkeyCertParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrKeyAndCertsLoad(g_keysManager,
                    value->strListValue,
                    xmlSecAppCmdLineParamGetString(&pwdParam),
                    value->paramNameValue,
                    xmlSecKeyDataTypePrivate | xmlSecKeyDataTypePublic,
                    xmlSecKeyDataFormatCertPem,
                    keyInfoCtx,
                    verifyKeys) < 0) {
            fprintf(stderr, "Error: failed to load public key from \"%s\".\n",
                    value->strListValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }

    for(value = pubkeyCertDerParam.value; value != NULL; value = value->next) {
        if(value->strListValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                    pubkeyCertDerParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrKeyAndCertsLoad(g_keysManager,
                    value->strListValue,
                    xmlSecAppCmdLineParamGetString(&pwdParam),
                    value->paramNameValue,
                    xmlSecKeyDataTypePrivate | xmlSecKeyDataTypePublic,
                    xmlSecKeyDataFormatCertDer,
                    keyInfoCtx,
                    verifyKeys) < 0) {
            fprintf(stderr, "Error: failed to load public key from \"%s\".\n",
                    value->strListValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }
#endif /* XMLSEC_NO_X509 */

    /******************************************************************************
     *
     * SYMMETRICAL KEYS
     *
     *****************************************************************************/

#ifndef XMLSEC_NO_AES
    /* read all AES keys */
    for(value = aesKeyParam.value; value != NULL; value = value->next) {
        if(value->strValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                    aesKeyParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrBinaryKeyLoad(g_keysManager,
                    (const char*)xmlSecNameAESKeyValue, value->strValue, value->paramNameValue) < 0) {
            fprintf(stderr, "Error: failed to load AES key from \"%s\".\n",
                    value->strValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }
#endif /* XMLSEC_NO_AES */

#ifndef XMLSEC_NO_CAMELLIA
    /* read all Camellia keys */
    for(value = camelliaKeyParam.value; value != NULL; value = value->next) {
        if(value->strValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                    camelliaKeyParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrBinaryKeyLoad(g_keysManager,
                    (const char*)xmlSecNameCamelliaKeyValue, value->strValue, value->paramNameValue) < 0) {
            fprintf(stderr, "Error: failed to load Camellia key from \"%s\".\n",
                    value->strValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }
#endif /* XMLSEC_NO_CAMELLIA */

#ifndef XMLSEC_NO_CHACHA20
    /* read all ChaCha20 keys */
    for(value = chacha20KeyParam.value; value != NULL; value = value->next) {
        if(value->strValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                    chacha20KeyParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrBinaryKeyLoad(g_keysManager,
                    (const char*)xmlSecNameChaCha20KeyValue, value->strValue, value->paramNameValue) < 0) {
            fprintf(stderr, "Error: failed to load ChaCha20 key from \"%s\".\n",
                    value->strValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }
#endif /* XMLSEC_NO_CHACHA20 */

#ifndef XMLSEC_NO_CONCATKDF
    /* read all ConcatKDF keys */
    for(value = concatKdfKeyParam.value; value != NULL; value = value->next) {
        if(value->strValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                    concatKdfKeyParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrBinaryKeyLoad(g_keysManager,
                    (const char*)xmlSecNameConcatKdf, value->strValue, value->paramNameValue) < 0) {
            fprintf(stderr, "Error: failed to load ConcatKDF key from \"%s\".\n",
                    value->strValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }
#endif /* XMLSEC_NO_CONCATKDF */

#ifndef XMLSEC_NO_DES
    /* read all DES keys */
    for(value = desKeyParam.value; value != NULL; value = value->next) {
        if(value->strValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                    desKeyParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrBinaryKeyLoad(g_keysManager,
                    (const char*)xmlSecNameDESKeyValue, value->strValue, value->paramNameValue) < 0) {
            fprintf(stderr, "Error: failed to load DES key from \"%s\".\n",
                    value->strValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }
#endif /* XMLSEC_NO_DES */

#ifndef XMLSEC_NO_HMAC
    /* read all hmac keys */
    for(value = hmacKeyParam.value; value != NULL; value = value->next) {
        if(value->strValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                    hmacKeyParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrBinaryKeyLoad(g_keysManager,
                    (const char*)xmlSecNameHMACKeyValue, value->strValue, value->paramNameValue) < 0) {
            fprintf(stderr, "Error: failed to load HMAC key from \"%s\".\n",
                    value->strValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }
#endif /* XMLSEC_NO_HMAC */

#ifndef XMLSEC_NO_PBKDF2
    /* read all PBKDF2 keys */
    for(value = pbkdf2KeyParam.value; value != NULL; value = value->next) {
        if(value->strValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                    pbkdf2KeyParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrBinaryKeyLoad(g_keysManager,
                    (const char*)xmlSecNamePbkdf2, value->strValue, value->paramNameValue) < 0) {
            fprintf(stderr, "Error: failed to load PBKDF2 key from \"%s\".\n",
                    value->strValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }
#endif /* XMLSEC_NO_PBKDF2 */

#ifndef XMLSEC_NO_HKDF
    /* read all HKDF keys (IKM) */
    for(value = hkdfKeyParam.value; value != NULL; value = value->next) {
        if(value->strValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                    hkdfKeyParam.fullName);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        } else if(xmlSecAppCryptoSimpleKeysMngrBinaryKeyLoad(g_keysManager,
                    (const char*)xmlSecNameHkdf, value->strValue, value->paramNameValue) < 0) {
            fprintf(stderr, "Error: failed to load HKDF key from \"%s\".\n",
                    value->strValue);
            xmlSecKeyInfoCtxDestroy(keyInfoCtx);
            return(-1);
        }
    }
#endif /* XMLSEC_NO_HKDF */


    /* DONE */
    xmlSecKeyInfoCtxDestroy(keyInfoCtx);
    return(0);
}

/**
 * Callbacks for supporting mapping URLs to files
 */
static int
xmlSecAppInputMatchCallback(char const* filename) {
    xmlSecAppCmdLineValuePtr value;

    if(filename == NULL) {
        return(0);
    }

    for(value = urlMapParam.value; value != NULL; value = value->next) {
        if((value->strValue == NULL) || (value->paramNameValue == NULL)) {
            continue;
        }
        if(strcmp(filename, value->paramNameValue) == 0) {
            if(g_printVerboseDebug != 0) {
                fprintf(stderr, "Debug: found mapped file \"%s\" for url \"%s\"\n", value->strValue, filename);
            }
            return(1);
        }
    }

    return(0);
}

static void*
xmlSecAppInputOpenCallback(char const* filename) {
    xmlSecAppCmdLineValuePtr value;

    if(filename == NULL) {
        return(NULL);
    }

    for(value = urlMapParam.value; value != NULL; value = value->next) {
        if((value->strValue == NULL) || (value->paramNameValue == NULL)) {
            continue;
        }
        if(strcmp(filename, value->paramNameValue) == 0) {
            FILE * f = NULL;
#if defined(_MSC_VER)
            fopen_s(&f, value->strValue, "rb");
#else /* defined(_MSC_VER) */
            f = fopen(value->strValue, "rb");
#endif /* defined(_MSC_VER) */
            if(f == NULL) {
                fprintf(stderr, "Error: can not open file \"%s\" for url \"%s\"\n", value->strValue, filename);
                return(NULL);
            }
            if(g_printVerboseDebug != 0) {
                fprintf(stderr, "Debug: opened file \"%s\" for url \"%s\"\n", value->strValue, filename);
            }
            return(f);
        }
    }
    return(NULL);
}

static int
xmlSecAppInputReadCallback(void* context, char* buffer, int len) {
    FILE* f = (FILE*)context;
    size_t res;

    if((f == NULL) || (len < 0)) {
        return(-1);
    }
    if(feof(f)) {
        return(0);
    }
    res = fread(buffer, 1, (size_t)len, f);
    if(ferror(f)) {
        return(-1);
    }
    return((int)res);
}

static int xmlSecAppInputCloseCallback(void* context) {
    FILE* f = (FILE*)context;
    int ret;

    if(f == NULL) {
        return(-1);
    }
    ret = fclose(f);
    if(ret != 0) {
        return(-1);
    }
    if(g_printVerboseDebug != 0) {
        fprintf(stderr, "Debug: closed file\n");
    }
    return(0);
}


#ifndef XMLSEC_NO_XSLT
static xsltSecurityPrefsPtr xsltSecPrefs = NULL;
#endif /* XMLSEC_NO_XSLT */

/* This function must be called exactly once per process */
static int
xmlSecAppInit(void) {
    int ret;

#if defined(XMLSEC_WINDOWS) && defined(XMLSEC_DL_WIN32)
    /* disable loading the DLL from the current directory to prevent malicious attacks if the
     * app is executed from a directory controlled by the attacker. use PATH environment variable
     * to include the current directory if needed. */
    if(!SetDllDirectoryW(L"")) {
        fprintf(stderr, "Error: failed to set DLL directory.\n");
        return(-1);
    }
#endif /* XMLSEC_WINDOWS && XMLSEC_DL_WIN32 */

    /* Init LibXML2 */
    xmlInitParser();
    LIBXML_TEST_VERSION

    /* Init LibXSLT */
#ifndef XMLSEC_NO_XSLT
    /* disable everything */
    xsltSecPrefs = xsltNewSecurityPrefs();
    if(xsltSecPrefs == NULL) {
        fprintf(stderr, "Error: failed to create XSLT security preferences.\n");
        return(-1);
    }
    if(xsltSetSecurityPrefs(xsltSecPrefs,  XSLT_SECPREF_READ_FILE,        xsltSecurityForbid) < 0) {
        fprintf(stderr, "Error: failed to set XSLT security pref READ_FILE.\n");
        return(-1);
    }
    if(xsltSetSecurityPrefs(xsltSecPrefs,  XSLT_SECPREF_WRITE_FILE,       xsltSecurityForbid) < 0) {
        fprintf(stderr, "Error: failed to set XSLT security pref WRITE_FILE.\n");
        return(-1);
    }
    if(xsltSetSecurityPrefs(xsltSecPrefs,  XSLT_SECPREF_CREATE_DIRECTORY, xsltSecurityForbid) < 0) {
        fprintf(stderr, "Error: failed to set XSLT security pref CREATE_DIRECTORY.\n");
        return(-1);
    }
    if(xsltSetSecurityPrefs(xsltSecPrefs,  XSLT_SECPREF_READ_NETWORK,     xsltSecurityForbid) < 0) {
        fprintf(stderr, "Error: failed to set XSLT security pref READ_NETWORK.\n");
        return(-1);
    }
    if(xsltSetSecurityPrefs(xsltSecPrefs,  XSLT_SECPREF_WRITE_NETWORK,    xsltSecurityForbid) < 0) {
        fprintf(stderr, "Error: failed to set XSLT security pref WRITE_NETWORK.\n");
        return(-1);
    }
    xsltSetDefaultSecurityPrefs(xsltSecPrefs);
#endif /* XMLSEC_NO_XSLT */

    /* Init xmlsec */
    ret = xmlSecInit();
    if(ret < 0) {
        fprintf(stderr, "Error: xmlsec initialization failed.\n");
        return(-1);
    }
    if(xmlSecCheckVersion() != 1) {
        fprintf(stderr, "Error: loaded xmlsec library version is not compatible.\n");
        return(-1);
    }

    /* Setup IO callbacks */
    ret = xmlSecIORegisterCallbacks(xmlSecAppInputMatchCallback,
                                    xmlSecAppInputOpenCallback,
                                    xmlSecAppInputReadCallback,
                                    xmlSecAppInputCloseCallback);
    if(ret < 0) {
        fprintf(stderr, "Error: xmlsec IO callbacks initialization failed.\n");
        return(-1);
    }

#if !defined(XMLSEC_NO_CRYPTO_DYNAMIC_LOADING) && defined(XMLSEC_CRYPTO_DYNAMIC_LOADING)
    if(xmlSecCryptoDLLoadLibrary(BAD_CAST g_xmlSecCryptoLibrary) < 0) {
        fprintf(stderr, "Error: unable to load xmlsec-%s library. Make sure that you have\n"
                        "it installed, check shared libraries path (LD_LIBRARY_PATH)\n"
                        "environment variable or use \"--crypto\" option to specify different\n"
                        "crypto engine.\n",
                        ((g_xmlSecCryptoLibrary != NULL) ? BAD_CAST g_xmlSecCryptoLibrary : xmlSecGetDefaultCrypto())
        );
        return(-1);
    }
#endif /* !defined(XMLSEC_NO_CRYPTO_DYNAMIC_LOADING) && defined(XMLSEC_CRYPTO_DYNAMIC_LOADING) */

    /* Init Crypto */
    if(xmlSecAppCryptoInit(xmlSecAppCmdLineParamGetString(&cryptoConfigParam)) < 0) {
        fprintf(stderr, "Error: xmlsec crypto initialization failed.\n");
        return(-1);
    }
    return(0);
}

static void
xmlSecAppShutdown(void) {
    /* Shutdown Crypto */
    if(xmlSecAppCryptoShutdown() < 0) {
        fprintf(stderr, "Error: xmlsec crypto shutdown failed.\n");
    }

    /* Shutdown xmlsec */
    if(xmlSecShutdown() < 0) {
        fprintf(stderr, "Error: xmlsec shutdown failed.\n");
    }

    /* shutdown LibXSLT / LibXML2 */
#ifndef XMLSEC_NO_XSLT
    xsltFreeSecurityPrefs(xsltSecPrefs);
    xsltCleanupGlobals();
#endif /* XMLSEC_NO_XSLT */
    xmlCleanupParser();
}

static xmlSecAppXmlDataPtr
xmlSecAppXmlDataCreate(const char* filename, const xmlChar* defStartNodeName, const xmlChar* defStartNodeNs) {
    xmlSecAppCmdLineValuePtr value;
    xmlSecAppXmlDataPtr data;
    xmlNodePtr cur = NULL;
    xmlChar* attrName;
    xmlChar* nodeName;
    xmlChar* nsHref;
    xmlChar* buf;
    int ret;

    if(filename == NULL) {
        fprintf(stderr, "Error: xml filename is null\n");
        return(NULL);
    }

    /* create object */
    data = (xmlSecAppXmlDataPtr) xmlMalloc(sizeof(xmlSecAppXmlData));
    if(data == NULL) {
        fprintf(stderr, "Error: failed to create xml data\n");
        return(NULL);
    }
    memset(data, 0, sizeof(xmlSecAppXmlData));

    /* parse doc */
    data->doc = xmlSecParseFile(filename);
    if(data->doc == NULL) {
        fprintf(stderr, "Error: failed to parse xml file \"%s\"\n", filename);
        xmlSecAppXmlDataDestroy(data);
        return(NULL);
    }

    /* load dtd and set default attrs and ids */
    if(xmlSecAppCmdLineParamGetString(&dtdFileParam) != NULL) {
        xmlValidCtxt ctx;

        data->dtd = xmlParseDTD(NULL, BAD_CAST xmlSecAppCmdLineParamGetString(&dtdFileParam));
        if(data->dtd == NULL) {
            fprintf(stderr, "Error: failed to parse dtd file \"%s\"\n",
                xmlSecAppCmdLineParamGetString(&dtdFileParam));
            xmlSecAppXmlDataDestroy(data);
            return(NULL);
        }

        memset(&ctx, 0, sizeof(ctx));
        /* we don't care whether the doc is actually valid or not */
        xmlValidateDtd(&ctx, data->doc, data->dtd);
    }

    /* set ID attributes from command line */
    for(value = idAttrParam.value; value != NULL; value = value->next) {
        if(value->strValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                idAttrParam.fullName);
            xmlSecAppXmlDataDestroy(data);
            return(NULL);
        }
        attrName = (value->paramNameValue != NULL) ? BAD_CAST value->paramNameValue : BAD_CAST "id";

        buf = xmlStrdup(BAD_CAST value->strValue);
        if(buf == NULL) {
            fprintf(stderr, "Error: failed to duplicate string \"%s\"\n",
                value->strValue);
            xmlSecAppXmlDataDestroy(data);
            return(NULL);
        }
        nodeName = (xmlChar*)strrchr((char*)buf, ':');
        if(nodeName != NULL) {
            (*(nodeName++)) = '\0';
            nsHref = buf;
        } else {
            nodeName = buf;
            nsHref = NULL;
        }

        {
            const xmlChar* idAttr[] = { attrName, NULL };

            ret = xmlSecAddIDsWithNodeName(data->doc, NULL, idAttr, nodeName, nsHref);
            if(ret < 0) {
                fprintf(stderr, "Error: failed to add ID attribute \"%s\" for node \"%s\"\n",
                    attrName, value->strValue);
                xmlFree(buf);
                xmlSecAppXmlDataDestroy(data);
                return(NULL);
            }
        }

        xmlFree(buf);
    }

    /* add ID attributes from command line */
    for(value = addIdAttrParam.value; value != NULL; value = value->next) {
        const xmlChar* idAttr[] = { NULL, NULL };

        if(value->strValue == NULL) {
            fprintf(stderr, "Error: invalid value for option \"%s\".\n",
                addIdAttrParam.fullName);
            xmlSecAppXmlDataDestroy(data);
            return(NULL);
        }

        idAttr[0] = BAD_CAST value->strValue;
        ret = xmlSecAddIDsWithNs(data->doc, NULL, idAttr, NULL);
        if(ret < 0) {
            fprintf(stderr, "Error: failed to add ID attribute \"%s\"\n", value->strValue);
            xmlSecAppXmlDataDestroy(data);
            return(NULL);
        }
    }

    /* now find the start node */
    if(xmlSecAppCmdLineParamGetString(&nodeIdParam) != NULL) {
        xmlAttrPtr attr;

        attr = xmlGetID(data->doc, BAD_CAST xmlSecAppCmdLineParamGetString(&nodeIdParam));
        if(attr == NULL) {
            fprintf(stderr, "Error: failed to find node with id=\"%s\"\n",
                xmlSecAppCmdLineParamGetString(&nodeIdParam));
            xmlSecAppXmlDataDestroy(data);
            return(NULL);
        }
        cur = attr->parent;
    } else if(xmlSecAppCmdLineParamGetString(&nodeNameParam) != NULL) {
        xmlChar* name;
        xmlChar* ns;

        buf = xmlStrdup(BAD_CAST xmlSecAppCmdLineParamGetString(&nodeNameParam));
        if(buf == NULL) {
            fprintf(stderr, "Error: failed to duplicate the string \"%s\"\n",
                xmlSecAppCmdLineParamGetString(&nodeNameParam));
            xmlSecAppXmlDataDestroy(data);
            return(NULL);
        }
        name = (xmlChar*)strrchr((char*)buf, ':');
        if(name != NULL) {
            (*(name++)) = '\0';
            ns = buf;
        } else {
            name = buf;
            ns = NULL;
        }

        cur = xmlSecFindNode(xmlDocGetRootElement(data->doc), name, ns);
        if(cur == NULL) {
            fprintf(stderr, "Error: failed to find node with name=\"%s\"\n",
                BAD_CAST name);
            xmlFree(buf);
            xmlSecAppXmlDataDestroy(data);
            return(NULL);
        }
        xmlFree(buf);
    } else if(xmlSecAppCmdLineParamGetString(&nodeXPathParam) != NULL) {
        xmlXPathContextPtr ctx = NULL;
        xmlXPathObjectPtr obj = NULL;
        xmlNodePtr rootNode;
        xmlNsPtr ns;

        rootNode = xmlDocGetRootElement(data->doc);
        if(rootNode == NULL) {
            fprintf(stderr, "Error: the document has no root node\n");
            xmlSecAppXmlDataDestroy(data);
            return(NULL);
        }

        ctx = xmlXPathNewContext(data->doc);
        if(ctx == NULL) {
            fprintf(stderr, "Error: failed to create xpath context\n");
            xmlSecAppXmlDataDestroy(data);
            return(NULL);
        }

        /* register namespaces from the root node */
        for(ns = rootNode->nsDef; ns != NULL; ns = ns->next) {
            if(ns->prefix != NULL){
                ret = xmlXPathRegisterNs(ctx, ns->prefix, ns->href);
                if(ret != 0) {
                    fprintf(stderr, "Error: failed to register namespace \"%s\"\n", BAD_CAST ns->prefix);
                    xmlXPathFreeContext(ctx);
                    xmlSecAppXmlDataDestroy(data);
                    return(NULL);
                }
            }
        }

        obj = xmlXPathEval(BAD_CAST xmlSecAppCmdLineParamGetString(&nodeXPathParam), ctx);
        if(obj == NULL) {
            fprintf(stderr, "Error: failed to evaluate xpath expression\n");
            xmlXPathFreeContext(ctx);
            xmlSecAppXmlDataDestroy(data);
            return(NULL);
        }

        /* the start point is the first node selected by the XPath expression
         * (see the --node-xpath help); we expect (and use) exactly one node
         * selected. */
        if((obj->nodesetval == NULL) || (obj->nodesetval->nodeNr != 1)) {
            fprintf(stderr, "Error: xpath expression evaluation did not return a single node as expected\n");
            xmlXPathFreeObject(obj);
            xmlXPathFreeContext(ctx);
            xmlSecAppXmlDataDestroy(data);
            return(NULL);
        }

        cur = obj->nodesetval->nodeTab[0];
        xmlXPathFreeContext(ctx);
        xmlXPathFreeObject(obj);
    } else {
        cur = xmlDocGetRootElement(data->doc);
        if(cur == NULL) {
            fprintf(stderr, "Error: failed to get root element\n");
            xmlSecAppXmlDataDestroy(data);
            return(NULL);
        }
    }

    if(defStartNodeName != NULL) {
        data->startNode = xmlSecFindNode(cur, defStartNodeName, defStartNodeNs);
        if(data->startNode == NULL) {
            fprintf(stderr, "Error: failed to find default node with name=\"%s\"\n", BAD_CAST defStartNodeName);
            xmlSecAppXmlDataDestroy(data);
            return(NULL);
        }
    } else {
        data->startNode = cur;
    }

    return(data);
}

static void
xmlSecAppXmlDataDestroy(xmlSecAppXmlDataPtr data) {
    if(data == NULL) {
        fprintf(stderr, "Error: xml data is null\n");
        return;
    }
    if(data->dtd != NULL) {
        xmlFreeDtd(data->dtd);
    }
    if(data->doc != NULL) {
        xmlFreeDoc(data->doc);
    }
    memset(data, 0, sizeof(xmlSecAppXmlData));
    xmlFree(data);
}

static xmlSecAppCommand
xmlSecAppParseCommand(const char* cmd, int level, xmlSecAppCmdLineTopic* cmdLineTopics, xmlSecAppCommand* subCommand) {
    if(subCommand != NULL) {
        (*subCommand) = xmlSecAppCommandUnknown;
    }

    if((cmd == NULL) || (cmdLineTopics == NULL) || (level < 0)) {
        return(xmlSecAppCommandUnknown);
    } else

    if(level > XMLSEC_APP_PARSE_COMMAND_MAX_LEVEL) {
        (*cmdLineTopics) = 0;
        return(xmlSecAppCommandUnknown);
    } else

    if((strcmp(cmd, "help") == 0) || (strcmp(cmd, "--help") == 0)) {
        (*cmdLineTopics) = 0;
        return(xmlSecAppCommandHelp);
    } else

    if((strcmp(cmd, "help-all") == 0) || (strcmp(cmd, "--help-all") == 0)) {
        (*cmdLineTopics) = xmlSecAppCmdLineTopicAll;
        return(xmlSecAppCommandHelp);
    } else

    if((strncmp(cmd, "help-", 5) == 0) || (strncmp(cmd, "--help-", 7) == 0)) {
        cmd = (cmd[0] == '-') ? cmd + 7 : cmd + 5;
        if(subCommand) {
            (*subCommand) = xmlSecAppParseCommand(cmd, level + 1, cmdLineTopics, NULL);
        } else {
            (*cmdLineTopics) = 0;
        }
        return(xmlSecAppCommandHelp);
    } else

    if((strcmp(cmd, "version") == 0) || (strcmp(cmd, "--version") == 0)) {
        (*cmdLineTopics) = xmlSecAppCmdLineTopicVersion;
        return(xmlSecAppCommandVersion);
    } else

    if((strcmp(cmd, "list-key-data") == 0) || (strcmp(cmd, "--list-key-data") == 0)) {
        (*cmdLineTopics) = xmlSecAppCmdLineTopicGeneral |
            xmlSecAppCmdLineTopicCryptoConfig;
        return(xmlSecAppCommandListKeyData);
    } else

    if((strcmp(cmd, "list-enabled-key-data") == 0) || (strcmp(cmd, "--list-enabled-key-data") == 0)) {
        (*cmdLineTopics) = xmlSecAppCmdLineTopicGeneral |
            xmlSecAppCmdLineTopicCryptoConfig;
        return(xmlSecAppCommandListEnabledKeyData);
    } else

    if((strcmp(cmd, "check-key-data") == 0) || (strcmp(cmd, "--check-key-data") == 0)) {
        (*cmdLineTopics) = xmlSecAppCmdLineTopicGeneral |
            xmlSecAppCmdLineTopicCryptoConfig;
        return(xmlSecAppCommandCheckKeyData);
    } else

    if((strcmp(cmd, "check-enabled-key-data") == 0) || (strcmp(cmd, "--check-enabled-key-data") == 0)) {
        (*cmdLineTopics) = xmlSecAppCmdLineTopicGeneral |
            xmlSecAppCmdLineTopicCryptoConfig;
        return(xmlSecAppCommandCheckEnabledKeyData);
    } else

    if((strcmp(cmd, "list-transforms") == 0) || (strcmp(cmd, "--list-transforms") == 0)) {
        (*cmdLineTopics) = xmlSecAppCmdLineTopicGeneral |
            xmlSecAppCmdLineTopicCryptoConfig;
        return(xmlSecAppCommandListTransforms);
    } else

    if((strcmp(cmd, "list-enabled-transforms") == 0) || (strcmp(cmd, "--list-enabled-transforms") == 0)) {
        (*cmdLineTopics) = xmlSecAppCmdLineTopicGeneral |
            xmlSecAppCmdLineTopicCryptoConfig;
        return(xmlSecAppCommandListEnabledTransforms);
    } else

    if((strcmp(cmd, "check-transforms") == 0) || (strcmp(cmd, "--check-transforms") == 0)) {
        (*cmdLineTopics) = xmlSecAppCmdLineTopicGeneral |
            xmlSecAppCmdLineTopicCryptoConfig;
        return(xmlSecAppCommandCheckTransforms);
    } else

    if((strcmp(cmd, "check-enabled-transforms") == 0) || (strcmp(cmd, "--check-enabled-transforms") == 0)) {
        (*cmdLineTopics) = xmlSecAppCmdLineTopicGeneral |
            xmlSecAppCmdLineTopicCryptoConfig;
        return(xmlSecAppCommandCheckEnabledTransforms);
    } else

#ifndef XMLSEC_NO_XMLDSIG
    if((strcmp(cmd, "sign") == 0) || (strcmp(cmd, "--sign") == 0)) {
        (*cmdLineTopics) = xmlSecAppCmdLineTopicGeneral |
            xmlSecAppCmdLineTopicCryptoConfig |
            xmlSecAppCmdLineTopicDSigCommon |
            xmlSecAppCmdLineTopicDSigSign |
            xmlSecAppCmdLineTopicKeysMngr |
            xmlSecAppCmdLineTopicX509Certs;
        return(xmlSecAppCommandSign);
    } else

    if((strcmp(cmd, "verify") == 0) || (strcmp(cmd, "--verify") == 0)) {
        (*cmdLineTopics) = xmlSecAppCmdLineTopicGeneral |
            xmlSecAppCmdLineTopicCryptoConfig |
            xmlSecAppCmdLineTopicDSigCommon |
            xmlSecAppCmdLineTopicDSigVerify |
            xmlSecAppCmdLineTopicKeysMngr |
            xmlSecAppCmdLineTopicX509Certs;
        return(xmlSecAppCommandVerify);
    } else

#endif /* XMLSEC_NO_XMLDSIG */

#ifndef XMLSEC_NO_XMLENC
    if((strcmp(cmd, "encrypt") == 0) || (strcmp(cmd, "--encrypt") == 0)) {
        (*cmdLineTopics) = xmlSecAppCmdLineTopicGeneral |
            xmlSecAppCmdLineTopicCryptoConfig |
            xmlSecAppCmdLineTopicEncCommon |
            xmlSecAppCmdLineTopicEncEncrypt |
            xmlSecAppCmdLineTopicKeysMngr |
            xmlSecAppCmdLineTopicX509Certs;
        return(xmlSecAppCommandEncrypt);
    } else

    if((strcmp(cmd, "decrypt") == 0) || (strcmp(cmd, "--decrypt") == 0)) {
        (*cmdLineTopics) = xmlSecAppCmdLineTopicGeneral |
            xmlSecAppCmdLineTopicCryptoConfig |
            xmlSecAppCmdLineTopicEncCommon |
            xmlSecAppCmdLineTopicEncDecrypt |
            xmlSecAppCmdLineTopicKeysMngr |
            xmlSecAppCmdLineTopicX509Certs;
        return(xmlSecAppCommandDecrypt);
    } else

#endif /* XMLSEC_NO_XMLENC */

    if(1) {
        (*cmdLineTopics) = 0;
        return(xmlSecAppCommandUnknown);
    }
}

static void
xmlSecAppPrintHelp(xmlSecAppCommand command, xmlSecAppCmdLineTopic topics) {
    switch(command) {
    case xmlSecAppCommandUnknown:
        fprintf(stderr, "Unknown command\n");
        fprintf(stdout, "%s%s\n", helpCommands1, helpCommands2);
        break;
    case xmlSecAppCommandHelp:
        fprintf(stdout, "%s%s\n", helpCommands1, helpCommands2);
        break;
    case xmlSecAppCommandVersion:
        fprintf(stdout, "%s\n", helpVersion);
        break;
    case xmlSecAppCommandListKeyData:
        fprintf(stdout, "%s\n", helpListKeyData);
        break;
    case xmlSecAppCommandListEnabledKeyData:
        fprintf(stdout, "%s\n", helpListEnabledKeyData);
        break;
    case xmlSecAppCommandCheckKeyData:
        fprintf(stdout, "%s\n", helpCheckKeyData);
        break;
    case xmlSecAppCommandCheckEnabledKeyData:
        fprintf(stdout, "%s\n", helpCheckEnabledKeyData);
        break;
    case xmlSecAppCommandListTransforms:
        fprintf(stdout, "%s\n", helpListTransforms);
        break;
    case xmlSecAppCommandListEnabledTransforms:
        fprintf(stdout, "%s\n", helpListEnabledTransforms);
        break;
    case xmlSecAppCommandCheckTransforms:
        fprintf(stdout, "%s\n", helpCheckTransforms);
        break;
    case xmlSecAppCommandCheckEnabledTransforms:
        fprintf(stdout, "%s\n", helpCheckEnabledTransforms);
        break;
    case xmlSecAppCommandSign:
        fprintf(stdout, "%s\n", helpSign);
        break;
    case xmlSecAppCommandVerify:
        fprintf(stdout, "%s\n", helpVerify);
        break;
    case xmlSecAppCommandEncrypt:
        fprintf(stdout, "%s\n", helpEncrypt);
        break;
    case xmlSecAppCommandDecrypt:
        fprintf(stdout, "%s\n", helpDecrypt);
        break;
    }
    if(topics != 0) {
        fprintf(stdout, "Options:\n");
        xmlSecAppCmdLineParamsListPrint(parameters, topics, stdout);
        fprintf(stdout, "\n");
    }
    fprintf(stdout, "\n%s\n", bugs);
    fprintf(stdout, "%s\n", copyright);
}

static xmlSecTransformUriType
xmlSecAppGetUriType(const char* string) {
    xmlSecTransformUriType type = xmlSecTransformUriTypeNone;

    while((string != NULL) && (string[0] != '\0')) {
        if(strcmp(string, "empty") == 0) {
            type |= xmlSecTransformUriTypeEmpty;
        } else if(strcmp(string, "same-doc") == 0) {
            type |= xmlSecTransformUriTypeSameDocument;
        } else if(strcmp(string, "local") == 0) {
            type |= xmlSecTransformUriTypeLocal;
        } else if(strcmp(string, "remote") == 0) {
            type |= xmlSecTransformUriTypeRemote;
        } else if(strcmp(string, "any") == 0) {
            type |= xmlSecTransformUriTypeAny;
        } else {
            fprintf(stderr, "Error: invalid uri type: \"%s\"\n", string);
            return(xmlSecTransformUriTypeNone);
        }
        string += strlen(string) + 1;
    }
    return(type);
}

static xmlOutputBufferPtr
xmlSecAppOpenFile(const char* filename, const char* encoding) {
    xmlOutputBufferPtr outBuffer = NULL;
    xmlCharEncodingHandlerPtr encoder = NULL;

    if(encoding != NULL) {
        encoder = xmlFindCharEncodingHandler(encoding);
        if(encoder == NULL) {
            fprintf(stderr, "Error: failed to find encoding handler for \"%s\"\n", encoding);
            return(NULL);
        }
    }

    if((filename == NULL) || (strcmp(filename, XMLSEC_STDOUT_FILENAME) == 0)) {
        outBuffer = xmlOutputBufferCreateFile(stdout, encoder);
        if (outBuffer == NULL) {
            fprintf(stderr, "Error: failed to create output buffer for stdout\n");
            return(NULL);
        }
    } else {
        outBuffer = xmlOutputBufferCreateFilename(filename, encoder, 0);
        if (outBuffer == NULL) {
            fprintf(stderr, "Error: failed to open file \"%s\"\n", filename);
            return(NULL);
        }
    }
    return(outBuffer);
}

#define XMLSEC_OUTPUT_TMPL_PARAM  "{inputfile}"
static char*
xmlSecAppGetOutputFilename(const char* inputFileName, const char* outputFileNameTmpl) {
    char* inputFileNameCopy = NULL;
    char* inputBasename;
    const char* outputFileNameTmplPointer;
    size_t resSize;
    char* res = NULL;
#if !defined(_MSC_VER)
    char* tmp2;
#else /* !defined(_MSC_VER) */
    errno_t err;
#endif /* !defined(_MSC_VER) */

    if((inputFileName == NULL) || (outputFileNameTmpl == NULL)) {
        return(NULL);
    }

    /* is there something to replace? */
    outputFileNameTmplPointer = strstr(outputFileNameTmpl, XMLSEC_OUTPUT_TMPL_PARAM);
    if(outputFileNameTmplPointer == NULL) {
        return((char*)xmlStrdup(BAD_CAST outputFileNameTmpl));
    }

    /* get input file */
    inputFileNameCopy = (char*)xmlStrdup(BAD_CAST inputFileName);
    if (inputFileNameCopy == NULL) {
        fprintf(stderr, "Error: failed to duplicate input filename \"%s\"\n", inputFileName);
        goto done;
    }

#if !defined(_MSC_VER)
    inputBasename = basename(inputFileNameCopy);
    if(inputBasename == NULL) {
        fprintf(stderr, "Error: failed to get basename for input filename \"%s\"\n", inputFileName);
        goto done;
    }
    tmp2 = strrchr(inputBasename, '.');
    if((tmp2 != NULL) && (tmp2 != inputBasename)) {
        /** remove extension if any (a leading dot, e.g. in a dotfile name like
         * ".hidden", is not an extension separator) */
        (*tmp2) = '\0';
    }
#else /* !defined(_MSC_VER) */
    inputBasename = inputFileNameCopy;
    err = _splitpath_s(inputFileName, NULL, 0, NULL, 0, inputBasename, strlen(inputFileName) + 1, NULL, 0);
    if(err != 0) {
        fprintf(stderr, "Error: failed to split the input filename \"%s\": %d\n", inputFileName, (int)err);
        goto done;
    }
#endif /* !defined(_MSC_VER) */

    /* create output filename */
    resSize = strlen(outputFileNameTmpl) + strlen(inputBasename) + 1;
    res = (char*)xmlMalloc(resSize);
    if(res == NULL) {
        fprintf(stderr, "Error: cannot allocate " XMLSEC_SIZE_FMT " bytes for the output filename\n", resSize);
        goto done;
    }
    memset(res, 0, resSize);

    /* prefix */
    if ((outputFileNameTmplPointer - outputFileNameTmpl) > 0) {
        memcpy(res, outputFileNameTmpl, (size_t)(outputFileNameTmplPointer - outputFileNameTmpl));
    }
    outputFileNameTmplPointer += strlen(XMLSEC_OUTPUT_TMPL_PARAM);

    /* input filename */
#if !defined(_MSC_VER)
    (void)strcat(res, inputBasename);
#else /* !defined(_MSC_VER) */
    err = strcat_s(res, resSize, inputBasename);
    if(err != 0) {
        fprintf(stderr, "Error: failed to append input basename: %d\n", (int)err);
        goto done;
    }
#endif /* !defined(_MSC_VER) */

    /* suffix */
#if !defined(_MSC_VER)
    (void)strcat(res, outputFileNameTmplPointer);
#else /* !defined(_MSC_VER) */
    err = strcat_s(res, resSize, outputFileNameTmplPointer);
    if(err != 0) {
        fprintf(stderr, "Error: failed to append output template suffix: %d\n", (int)err);
        goto done;
    }
#endif /* !defined(_MSC_VER) */

    /* done */
done:
    if(inputFileNameCopy != NULL) {
        xmlFree(inputFileNameCopy);
    }
    return(res);
}

static int
xmlSecAppWriteResult(const char* inputFileName, const char* outputFileNameTmpl, xmlDocPtr doc, xmlSecBufferPtr buffer, const xmlChar* encoding) {
    char* outputFileName = NULL;
    xmlOutputBufferPtr outBuffer;
    int ret;

    /* get output filename by replacing '{inputfile}' with input file name */
    if((inputFileName != NULL) && (outputFileNameTmpl != NULL)) {
        outputFileName = xmlSecAppGetOutputFilename(inputFileName, outputFileNameTmpl);
        if(outputFileName == NULL) {
            fprintf(stderr, "Error: can't create output filename\n");
            return(-1);
        }
    }

    /* open file */
    outBuffer = xmlSecAppOpenFile(outputFileName != NULL ? outputFileName : outputFileNameTmpl, (const char *)encoding);
    if (outputFileName != NULL) {
        xmlFree(outputFileName);
    }
    if(outBuffer == NULL) {
        return(-1);
    }

    /* dump output */
    if(doc != NULL) {
        ret = xmlSaveFileTo(outBuffer, doc, (const char*)doc->encoding);
        /* xmlSaveFileTo closes the output buffer on both success and error */
        if (ret < 0) {
            fprintf(stderr, "Error: failed to write xml output\n");
            return(-1);
        }
    } else if(buffer != NULL) {
        xmlSecSize bufSize;
        const xmlSecByte* bufData;

        bufData = xmlSecBufferGetData(buffer);
        bufSize = xmlSecBufferGetSize(buffer);
        if((bufData == NULL) && (bufSize != 0)) {
            fprintf(stderr, "Error: buffer data is NULL but buffer size is not zero\n");
            (void)xmlOutputBufferClose(outBuffer);
            return(-1);
        }
        if(bufSize > (size_t)INT_MAX) {
            fprintf(stderr, "Error: binary output size exceeds int limit\n");
            (void)xmlOutputBufferClose(outBuffer);
            return(-1);
        }
        if(bufData != NULL) {
            ret = xmlOutputBufferWrite(outBuffer, (int)bufSize, (const char*)bufData);
            if (ret < 0) {
                fprintf(stderr, "Error: failed to write binary output\n");
                (void)xmlOutputBufferClose(outBuffer);
                return(-1);
            }
        }
        (void)xmlOutputBufferClose(outBuffer);
    } else {
        fprintf(stderr, "Error: both result doc and result buffer are null\n");
        (void)xmlOutputBufferClose(outBuffer);
        return(-1);
    }

    /* done */
    return(0);
}
