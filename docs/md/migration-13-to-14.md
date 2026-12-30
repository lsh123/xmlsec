# Migrating from XML Security Library 1.3 to 1.4

This document summarizes the backward-incompatible header/API changes
between the 1.3.14 headers and the current 1.4 development headers.

Many declarations were moved to different headers (including
`include/xmlsec/private/` and backend `private/` headers). The top-level
headers `base64.h`, `bn.h`, `dl.h`, `export.h`, `list.h`, `membuf.h`,
`nodeset.h`, `private.h`, and `x509.h` no longer exist in `include/xmlsec/`;
their declarations moved to `xmlsec/private/` headers or to other headers
(for example, the declarations from `membuf.h` are now in `transforms.h` and
`private/transforms.h`).

The minimum supported versions of the following dependencies were bumped:
  - LibXML2 version from 2.9.13 to 2.13.5;
  - LibXSLT version from 1.1.35 to 1.1.42;
  - OpenSSL version to 3.5.0 (support for OpenSSL 1.1.1 was removed; OpenSSL forks BoringSSL, AWS-LC,
    and LibreSSL are still based on the OpenSSL 1.1.1 API and remain supported);
  - AWS-LC version to FIPS-2.0.17;
  - BoringSSL version to 0.20241209.0;
  - NSS version from 3.91 to 3.107 and NSPR version from 4.34.1 to 4.35;
  - GnuTLS version from 3.8.4 to 3.8.8;
  - LibGCrypt version from 1.5.0 to 1.11.

## 0. Removed or disabled deprecated and legacy features

### Transforms disabled by default

The following transforms are still registered but disabled by default
because they are considered broken or unsafe
[see NIST SP 800-131Ar3](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar3.ipd.pdf>):
  - All DES3 based algotirhms (`tripledes-cbc` and `kw-tripledes`);
  - All SHA1, SHA2-224, and SHA3-224 based algorithm (`sha1`, `sha224`,
  `sha3-224`, `hmac-sha1`, `hmac-sha224`, `ecdsa-sha3-224`, etc);
  - All DSA based algorithms (`dsa-sha1` and `dsa-sha256`);
  - RSA PKCS #1 v1.5 (`rsa-1_5`);
  - X25519 (`x25519`) and X448 (`x448`) key agreements;
  - Other older algorithms including GOST R 34.10-2001 (`gostr34102001-gostr3411` and
  `gostr3411`), ChaCha20 (`chacha20`), Camellia-CBC (`camellia128-cbc`, etc),
  MD5 based algorithms (`md5`, `hmac-md5`, etc), RIPEMD160 based algorithms
  (`ripemd160`, `hmac-ripemd160`, etc)

(note that all DES, MD5, and RIPEMD160 algorithims were already disabled by default
at compile time).

The disabled algorithms check includes not only direct usage (e.g. in
a dsig:DigestMethod node), but also in other algorithms (e.g. as main digest
and / or MGF1 in the RSA-OAEP algorithm, or as the digest / PRF in the
ConcatKDF / PBKDF2 / HKDF key derivation methods).

Use `--enabled-transforms` (or the more specific `--enabled-*-transforms`
options) in the `xmlsec1` command-line tool, or add transform IDs to the
relevant context's enabled transforms set in your application (for example,
`xmlSecDSigCtxEnabledSignatureTransformsAdd()` and
`xmlSecDSigCtxEnabledReferenceTransformsAdd()` for signatures,
`xmlSecTransformCtxEnabledTransformsAdd()` on a `xmlSecTransformCtx`, or
`xmlSecKeyInfoCtxAddEncCtxEnabledTransform()` for KeyInfo encryption contexts).

Note that once at least one transform is added to a context's local enabled
transforms set, that set **replaces** the global enabled list for the scope it
covers: only the listed transforms are enabled there. Include every transform
used by your document or template in that scope (such as canonicalization,
enveloped-signature, and digest transforms), not just the disabled transform
being re-enabled. See [FAQ question 3.12](faq.md#section_3_12) for details
and examples.

### The `xmlsec1 keys` command and the `--keys-file` option

The `keys` / `--keys` command and the `--keys-file` / `-k` option were
removed from the `xmlsec1` command-line tool.  Use the per-key options
instead (for example `--aeskey`, `--deskey`, `--privkey-pem`, `--pubkey-pem`,
or `--pkcs12`).

### Legacy Relationship transform

The "legacy" Relationship transform mode that was added in 1.3.13 as a temporary backward-compatibility
measure was removed: the `--relationship-legacy` command-line option and the
`XMLSEC_DSIG_FLAGS_RELATIONSHIP_LEGACY` / `XMLSEC_TRANSFORMCTX_FLAGS_RELATIONSHIP_LEGACY`
flags no longer exist; the Relationship transform now always uses behaviour conformant with ECMA-376.

### The `win32/configure.js` script

The `win32/configure.js` script was removed; use the `win32/configure.ps1`
script instead.


## 1. Structure changes

### All structures are now declared in private headers

All public structures from 1.3 that still exist are now defined in private
headers. Use the library accessor functions to access data that was
previously exposed through structure fields; several new accessors were added
for this purpose (for example, `xmlSecDSigCtxEnabledReferenceTransformsAdd()`
and `xmlSecTransformCtxEnabledTransformsAdd()`).

### `xmlSecKeyUseWith`

The `xmlSecKeyUseWith` API was removed. The `xmlSecKeyUseWith` and
`xmlSecKeyUseWithPtr` types, the `_xmlSecKeyUseWith` structure, the
`xmlSecKeyUseWithPtrListId` macro, and the related functions listed in the
"Removed functions" section below no longer exist.

### `xmlSecDSigCtx`

- Removed field `flags2` (`unsigned int`).
- Changed the `enabledReferenceTransforms` field type from `xmlSecPtrListPtr` to `xmlSecPtrHashSetPtr`.

### `xmlSecEncCtx`

- Removed field `flags2` (`unsigned int`).
- Removed field `reserved1` (`void*`).

### `xmlSecKeyInfoCtx`

- Removed field `flags2` (`unsigned int`).
- Changed the `enabledKeyData` field type from `xmlSecPtrList` to `xmlSecPtrHashSetPtr`.
- Changed the `retrievalMethodCtx` field type from `xmlSecTransformCtx` to `xmlSecTransformCtxPtr`.
- Changed the `keyInfoReferenceCtx` field type from `xmlSecTransformCtx` to `xmlSecTransformCtxPtr`.

### `xmlSecKeyReq`

- Removed deprecated field `keyUseWithList` (`xmlSecPtrList`).
- Removed reserved fields `reserved1` and `reserved2` (`void*`).

### `xmlSecNodeSet`

- Removed field `reserved` (`void*`).

### `xmlSecPtrList`

- Renamed `use` to `dataCount`.
- Renamed `max` to `dataCapacity`.

### `xmlSecTransform`

- Changed the `flags` field type from `uintptr_t` to `unsigned int`.

### `xmlSecTransformCtx`

- Changed the `enabledTransforms` field type from `xmlSecPtrList` to `xmlSecPtrHashSetPtr`.
- Removed reserved field `reserved0` (`void*`).

### `xmlSecTransformKlass`

- Replaced reserved field `reserved0` (`void*`) with the new `getExtraAlgorithms`
  field (`xmlSecTransformGetExtraAlgorithmsMethod`). Use the new
  `xmlSecTransformGetExtraAlgorithms()` function to get the NULL-terminated list
  of the extra transform IDs (or NULL if there are none). The extra algorithms
  are the transforms a transform implicitly depends on; `xmlSecTransformNodeRead()`
  now rejects a transform whose extra algorithms are not enabled in the
  transforms context (see `xmlSecTransformCtxIsTransformEnabled()`).
- The RSA-OAEP key transport transforms (`rsa-oaep-mgf1p` and `rsa-oaep-enc11`) report
  the digest and MGF1 digest transforms used for the RSA-OAEP padding as their
  extra algorithms (a single transform ID when both digests are the same). The
  digests actually used are reported, including the SHA-1 defaults prescribed by
  the XML Encryption specification when the document does not specify them. As a
  result, RSA-OAEP that relies on a digest disabled by default (for example, the
  default SHA-1 MGF1 digest) now requires that digest transform to be enabled
  explicitly.
- The key derivation method transforms (`concatkdf`, `pbkdf2` and `hkdf`) report
  the digest (ConcatKDF) or PRF (PBKDF2 and HKDF) transform used for the key
  derivation as their extra algorithms. As a result, a key derivation method that
  specifies a digest or PRF disabled by default (for example, the SHA-1 digest in
  ConcatKDF) now requires that transform to be enabled explicitly.

## 2. Function changes

### Renamed functions

| 1.3 name | 1.4 replacement |
| --- | --- |
| `xmlSecBufferEmpty` | `xmlSecBufferClear` |
| `xmlSecPtrListEmpty` | `xmlSecPtrListClear` |
| `xmlSecKeyEmpty` | `xmlSecKeyClear` |
| `xmlSecDSigCtxEnableReferenceTransform` | `xmlSecDSigCtxEnabledReferenceTransformsAdd` |
| `xmlSecDSigCtxEnableSignatureTransform` | `xmlSecDSigCtxEnabledSignatureTransformsAdd` |
| `xmlSecKeysMngrAdoptDataStore` | `xmlSecKeysMngrDataStoresAdopt` |
| `xmlSecKeysMngrGetDataStore` | `xmlSecKeysMngrDataStoresGet` |

### Function signature changes

| 1.3 function(s) | 1.4 replacement |
| --- | --- |
| `xmlSecBufferSetDefaultAllocMode`, `xmlSecPtrListSetDefaultAllocMode` | `xmlSecAllocModeSetDefault` (without the initial size parameter) |

### Removed functions

* All `*Initialize` and `*Finalize` functions are now private; use corresponding `*Create` and `*Destroy` functions instead.
* The unused `xmlSecKeyUseWith*` API was removed.
* The `xmlSecSetExternalEntityLoader()` function was removed; use the `XML_PARSE_NO_XXE` parser option (available since LibXML2 2.13.0) instead.
* The backend declarations `xmlSecCryptoGetFunctions_*` were removed from installed headers.
* Several previously deprecated functions were removed.

## 3. Macro and exported-data changes

### All exported string constants from `include/xmlsec/strings.h` changed from variables to macros

The string values are unchanged, but the following compatibility issues apply:
- Taking the address of a constant no longer produces a pointer to a static
  array object.
- Pointer identity across translation units and shared-library boundaries is no
  longer guaranteed; compare strings by value using `xmlStrcmp()` or `xmlStrEqual()`
  instead.
- `sizeof(xmlSecNs)` now yields the pointer size.

### All `*KlassGetName` macros were replaced by `*IdGetName` functions

| Removed macro | Replacement |
| --- | --- |
| `xmlSecKeyDataKlassGetName` | `xmlSecKeyDataIdGetName` |
| `xmlSecKeyDataStoreKlassGetName` | `xmlSecKeyDataStoreIdGetName` |
| `xmlSecKeyStoreKlassGetName` | `xmlSecKeyStoreIdGetName` |
| `xmlSecPtrListKlassGetName` | `xmlSecPtrListIdGetName` |
| `xmlSecTransformKlassGetName` | `xmlSecTransformIdGetName` |


### Several internal and previously deprecated macros were removed

Several internal (e.g. `XMLSEC_EXPORT_VAR`) and previously deprecated macros were removed.
