# Migrating from XML Security Library 1.3 to 1.4

This document summarizes the backward-incompatible header/API changes between
the 1.3.14 headers and the current 1.4 development headers.

Many declarations were moved to different headers (including
`include/xmlsec/private/` and backend `private/` headers). The top-level
headers `base64.h`, `bn.h`, `dl.h`, `list.h`, `membuf.h`, `nodeset.h`,
`private.h`, and `x509.h` no longer exist in `include/xmlsec/`; their
declarations moved to `xmlsec/private/` headers or to other headers (for
example, the declarations from `membuf.h` are now in `transforms.h` and
`private/transforms.h`).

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
- Changed `enabledReferenceTransforms` type from `xmlSecPtrListPtr` to `xmlSecPtrHashSetPtr`.

### `xmlSecEncCtx`

- Removed field `flags2` (`unsigned int`).
- Removed field `reserved1` (`void*`).

### `xmlSecKeyInfoCtx`

- Removed field `flags2` (`unsigned int`).
- Changed `enabledKeyData` type from `xmlSecPtrList` to `xmlSecEnabledKeyDataPtr`.
- Changed `retrievalMethodCtx` type from `xmlSecTransformCtx` to `xmlSecTransformCtxPtr`.
- Changed `keyInfoReferenceCtx` type from `xmlSecTransformCtx` to `xmlSecTransformCtxPtr`.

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

- Changed `enabledTransforms` type from `xmlSecPtrList` to `xmlSecPtrHashSetPtr`.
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

Many declarations were moved to different headers (including
`include/xmlsec/private/` and backend `private/` headers).

| 1.3 name | 1.4 replacement |
| --- | --- |
| `xmlSecBufferSetDefaultAllocMode`, `xmlSecPtrListSetDefaultAllocMode` | `xmlSecAllocModeSetDefault` (without the initial size parameter) |

### Removed functions

* The unused `xmlSecKeyUseWith*` API was removed.
* The backend declarations `xmlSecCryptoGetFunctions_*` were removed from installed headers.
* Several previously deprecated functions were removed.

## 3. Macro and exported-data changes

### All exported string constants from `include/xmlsec/strings.h` changed from variables to macros

The string values are unchanged, but the following compatibility issues apply:
- Taking the address of a constant no longer produces a pointer to a static
  array object.
- Pointer identity across translation units and shared-library boundaries is no
  longer guaranteed; compare strings by value instead using `xmlStrcmp` or `xmlStrEqual`
  functions.
- `sizeof(xmlSecNs)` now yields the pointer size.

### All `*KlassGetName` macros were replaced by `*IdGetName` functions

| Removed macro | Replacement |
| --- | --- |
| `xmlSecKeyDataKlassGetName` | `xmlSecKeyDataIdGetName` |
| `xmlSecKeyDataStoreKlassGetName` | `xmlSecKeyDataStoreIdGetName` |
| `xmlSecKeyStoreKlassGetName` | `xmlSecKeyStoreIdGetName` |
| `xmlSecPtrListKlassGetName` | `xmlSecPtrListIdGetName` |
| `xmlSecTransformKlassGetName` | `xmlSecTransformIdGetName` |

### Previously deprecated macros were removed

Several previously deprecated macros were removed.
