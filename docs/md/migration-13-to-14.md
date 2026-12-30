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

## 0. Removed deprecated and legacy features

### Legacy Relationship transform

The "legacy" Relationship transform mode that was added in 1.3.13 as a temporary backward-compatibility
measure was removed: the `--relationship-legacy` command-line option and the
`XMLSEC_DSIG_FLAGS_RELATIONSHIP_LEGACY` / `XMLSEC_TRANSFORMCTX_FLAGS_RELATIONSHIP_LEGACY`
flags no longer exist; the Relationship transform now always uses behaviour conformant with ECMA-376.

### The `win32/configure.js` script

The `win32/configure.js` script was removed; use the `win32/configure.ps1`
script instead.

### The `xmlsec1 keys` command and the `--keys-file` option

The `keys` / `--keys` command and the `--keys-file` / `-k` option were
removed from the `xmlsec1` command-line tool.  Use the per-key options
instead (for example `--aeskey`, `--deskey`, `--privkey-pem`, `--pubkey-pem`,
or `--pkcs12`).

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
