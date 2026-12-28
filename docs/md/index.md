# XML Security Library

The XML Security Library is a C library based on [LibXML2](http://xmlsoft.org/).
The library supports major XML security standards:

- [XML Signature](xmldsig.md)
- [XML Encryption](xmlenc.md)
- [Canonical XML](http://www.w3.org/TR/xml-c14n) (part of [LibXML2](http://xmlsoft.org/))
- [Exclusive Canonical XML](http://www.w3.org/TR/xml-exc-c14n) (part of [LibXML2](http://xmlsoft.org/))
- [Canonical XML 1.1](http://www.w3.org/TR/xml-c14n11/) (part of [LibXML2](http://xmlsoft.org/))

XML Security Library is released under the
[MIT Licence](http://www.opensource.org/licenses/mit-license.html);
see the Copyright file in the distribution for details.

## News

- **TBD**
  The [XML Security Library 1.4.0](download.md) release includes the following changes:
  - TODO
  - Many other small fixes (see [commit log](https://github.com/lsh123/xmlsec/commits/xmlsec_1_4_0) for more details).

- **December 29, 2026**
  The [XML Security Library 1.3.14](download.md) release includes the following changes:
  - (xmlsec-core, **not backward compatible**) ML-KEM, ML-DSA, and SLH-DSA are now enabled
    by default and the implementation follows [RFC9231 draft v12](https://datatracker.ietf.org/doc/draft-eastlake-rfc9231bis-xmlsec-uris/).
  - (xmlsec-core, **not backward compatible**) Digest and signature transforms now reject
    empty (0-length) input with an error. To restore the old behaviour (allow empty
    (0-length) input), use the `--allow-empty-input` command line option or set the
    `XMLSEC_DSIG_FLAGS_ALLOW_EMPTY_INPUT` flag in the `xmlSecDSigCtx` struct / the
    `XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT` flag in the `xmlSecTransformCtx` struct
    in your application code.
  - (xmlsec-core, **not backward compatible**) Key agreement methods with `ConcatKDF` key derivation
    method now fall back to the KDF digest output size as the derived key length when the uplevel
    key requirements do not specify a key size.
  - (xmlsec-core, **not backward compatible**) Added hard cap (adjustable at build time) on
    maximum HKDF derived key length (`XMLSEC_HKDF_MAX_KEY_LENGTH`, 16320 bytes by default).
  - (xmlsec-core) Fixed the XPointer transform identifier, the original one is kept as deprecated and
    will be removed in the future.
  - (xmlsec-core, **not backward compatible**) Added `--xpath-ops-limit` option and `xmlSecTransformCtxSetDefaultXpathOpsLimit`
    helper function to control the limit on the number of XPath operations performed by XPath, XPath2 and XPointer transforms
    (default: `1000000`; `0` disables the limit).
  - (xmlsec-core, **not backward compatible**) Added `--uri-read-bytes-limit` option and `xmlSecTransformCtxSetDefaultUriReadBytesLimit`
    helper function to control the limit on the total number of bytes read from a data source uri
    (default: `0`, meaning the limit is disabled). Additionally, all callbacks for custom URI
    handlers are now required.
  - (xmlsec-core, **not backward compatible**) Added the `--max-key-info-children` option (and the `maxKeyInfoChildren`
    field in the `xmlSecKeyInfoCtx` struct) to limit the number of dsig:KeyInfo child elements
    processed when reading (default: `10`; `0` disables the limit).
  - (xmlsec-core, **not backward compatible**) Added the `--max-x509-data-children` option (and the `maxX509DataChildren`
    field in the `xmlSecKeyInfoCtx` struct) to limit the number of dsig:X509Data child elements
    processed when reading (default: `10`; `0` disables the limit); processing is aborted with an error
    when the limit is reached.
  - (xmlsec-core, **not backward compatible**) Added the `--max-transforms` option (and the `maxTransforms`
    field in the `xmlSecTransformCtx` struct with the `xmlSecTransformCtxSetDefaultMaxTransforms` helper function)
    to limit the number of dsig:Transforms child elements (ie dsig:Transform elements) processed when reading
    (default: `10`; `0` disables the limit); processing is aborted with an error when the limit is reached.
  - (xmlsec-core, **not backward compatible**) Added the `--max-references` option (and the `maxReferences` field in the `xmlSecDSigCtx` struct) to limit the total number of
    dsig:Reference elements processed per signature (in both dsig:SignedInfo and dsig:Manifest elements;
    default: `10`; `0` disables the limit); processing is aborted with an error when the limit is reached.
  - (xmlsec-core, **not backward compatible**) Processing of the `<dsig:RetrievalMethod/>` element now aborts
    when its optional `Type` attribute specifies a key data class different from the class of the referenced
    element. To restore the old behaviour (the `Type` attribute is only a hint), use the new
    `--keyinfo-flags` option with the value `no-retrieval-method-stop-on-mismatch-href` or clear
    XMLSEC_KEYINFO_FLAGS_RETRMETHOD_STOP_ON_MISMATCH_HREF flag in the `flags` field of the `xmlSecKeyInfoCtx`
    struct in your application code.
  - (xmlsec-core, **not backward compatible**) Enforced the `<dsig:KeyInfo/>` node processing rule: the first
    key value matching the key requirements wins and subsequent key values are ignored; a key value not matching
    the key requirements is rejected with an error.
  - (xmlsec-core, **not backward compatible**) Improved URIs classification for local URIs: URIs without
    a scheme (relative references and plain paths such as `../secret.xml` or `C:/file.xml` on Windows) and
    the case-insensitive local forms of the `file:` URI per RFC 8089 (no authority or the `localhost`
    authority: `file:/...`, `file:///...`, `file://localhost/...`, and the non-standard rootless
    `file:...` form) are now classified as `local` instead of `remote`; `file:` URIs with any other
    authority (`file://host/...`) name a file on a remote host and remain `remote`. On Windows, URIs
    that resolve to a UNC network path (a path that begins with two separator characters, such as
    `\\host\share\file.xml`, `file:////host/share/file.xml`, or a percent-encoded
    variant such as `file:///%2F%2Fhost/share/file.xml`) are now classified as
    `remote`, but the built-in file handler can still open them: Win32 path handling
    resolves such a path to an outbound SMB connection authenticated with the
    credentials of the process. Users of the applications or the command line tool can use the command
    line tool options (`--enabled-reference-uris` or `--enabled-retrieval-method-uris`) or set the
    corresponding flags in the `xmlSecDSigCtx` and `xmlSecEncCtx` structs in their application code to
    enable / disable URI types.
  - (xmlsec-core, **not backward compatible**) Added a strict version check for dynamically loaded xmlsec-crypto
    libraries to ensure version compatibility.
  - (xmlsec-core, **not backward compatible**) `xmlSecCheckVersionExt()` with the `xmlSecCheckVersionABICompatible`
    mode (used by the `xmlSecCheckVersion()` macro) now requires an exact match of the minor and subminor version
    numbers, like `xmlSecCheckVersionExactMatch`; previously, a lower minor or subminor version was accepted.
    Applications compiled against an older minor or subminor version now fail the check and should be recompiled
    against the loaded library version.
  - (xmlsec-core, **not backward compatible**) Fixed edge cases in processing XPath / XPath2 transforms.
  - (xmlsec-core, **not backward compatible**) ID attributes (`--add-id-attr` command line option) are now
    registered in the document IDs table only when they are not namespace-qualified. Applications that need to
    register namespaced ID attributes should use the new `xmlSecAddIDsWithNs()` helper.
  - (xmlsec-core, **not backward compatible**) Added a hard cap (adjustable at build time) on the number of
    SourceId values collected from the `mdssi:RelationshipReference` elements processed by the Relationship
    transform (`XMLSEC_RELATIONSHIP_MAX_SOURCE_IDS`, 100 by default).
  - (xmlsec-core) The Visa3D hack (the `xmlSecTransformVisa3DHackId` transform, the
    `XMLSEC_TRANSFORMCTX_FLAGS_USE_VISA3D_HACK` / `XMLSEC_DSIG_FLAGS_USE_VISA3D_HACK` flags and the
    `--enable-visa3d-hack` option) is deprecated and will be removed in the future.
  - (xmlsec-core) The QName <-> Integer and QName <-> Bitmask mapping helpers (the `xmlSecQName2*()`
    functions plus `xmlSecGetQName()`) are deprecated and will be removed in the future.
  - (xmlsec-core, **not backward compatible**) The default buffer allocation mode was changed from
    `xmlSecAllocModeDouble` to `xmlSecAllocModeExact` to reduce the memory used by buffers sized from
    untrusted input. Buffers that grow incrementally inside the library (e.g. reading from files)
    still use the doubling allocation mode internally. To restore the old behaviour, call
    `xmlSecBufferSetDefaultAllocMode(xmlSecAllocModeDouble, 1024)` in the application startup code.
  - (xmlsec-openssl, xmlsec-nss, xmlsec-gnutls, xmlsec-mscng, **not backward compatible**) Enforced
    the officially supported DSA parameter sets ([XML Signature 1.1, section 6.4.1](https://www.w3.org/TR/xmldsig-core1/#sec-DSA)):
    the DSA-SHA1 signature transform accepts only DSA keys with a 160-bit order q and the DSA-SHA256
    signature transform accepts only keys with a 256-bit order q; other combinations (e.g. a 1024-bit key
    with DSA-SHA256 or a 2048-bit or 3072-bit key with DSA-SHA1) are now rejected with an error, matching
    the behaviour of the other crypto backends.
  - (xmlsec-openssl, **not backward compatible**) Bumped the minimum supported version of LibreSSL to 4.0.0
    and BoringSSL to later than Oct 2024.
  - (xmlsec-openssl) Refactored RSA-OAEP implementation and added support for AWS-LC and BoringSSL.
  - (xmlsec-openssl) Added the `--rsa-pkcs1-allow-absent-digest-params` option (and the
    `XMLSEC_DSIG_FLAGS_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS` flag in the `xmlSecDSigCtx` struct / the
    `XMLSEC_TRANSFORMCTX_FLAGS_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS` flag in the `xmlSecTransformCtx` struct)
    to accept RSA PKCS#1 v1.5 signatures where the DigestInfo digest algorithm parameters are absent
    instead of ASN.1 NULL, as created by some older implementations. This is off by default.
  - (xmlsec-nss) Added support for ML-DSA signature and ML-KEM key transport algorithms (requires NSS 3.129 or newer).
  - (xmlsec-mscng) Added support for ML-DSA signature (requires Windows 11 version 25H2 or Windows Server 2025)
    and ChaCha20-Poly1305 encryption algorithm (requires Windows 10 version 1803 or newer).
  - (xmlsec-mscng, xmlsec-mscrypto, **not backward compatible**) Hardened certificates verification:
    an issuer certificate must now be a CA certificate (the basic constraints extension must have
    the cA flag set and, if the key usage extension is present, it must include the keyCertSign bit;
    RFC 5280, sections 4.2.1.3 and 4.2.1.9); and if the basic constraints extension has pathLenConstraint set
    then the certificate chain depth should not exceed it (RFC 5280, section 4.2.1.9).
    Documents signed with certificates that violate the above constraints are now rejected, matching
    the behaviour of the other crypto backends.
  - (xmlsec-gnutls, **not backward compatible**) Bumped the minimum supported GnuTLS version from
    3.8.3 to 3.8.4.
  - (xmlsec-gcrypt, **not backward compatible**) Bumped the minimum supported libgcrypt version from
    1.4.0 to 1.5.0.
  - (xmlsec-build, **not backward compatible**) Disabled Triple DES and Triple DES KeyWrap
    by default (use `--enable-des` option to re-enable both).
  - (xmlsec-windows) Added per-algorithm options to `configure.ps1` (e.g. `aes=yes`, `md5=no`, `gost2012=yes`)
    to enable / disable individual crypto algorithms, mirroring the `--enable-*` options of the `configure`
    script with the same defaults.
  - (xmlsec-docs) GOST-R3410-2001 algorithm is marked as "deprecated" (already disabled by default).
  - (xmlsec-docs) SHA1 (and all derivatives); DSA; RSA-PKCS1 v1.5; ChaCha20 algorithms are marked
    as "use discouraged". These algorithms will be deprecated in the future and disabled by default.
  - (xmlsec-tests) Migrated tests using obsolete cryptographic algorithms to the modern version.
    The ugpraded tests are placed in the `tests/*.modern` folders.
  - Many other small fixes (see [commit log](https://github.com/lsh123/xmlsec/commits/1.3.14) for more details).

- **October 27, 2026**
  The [XML Security Library 1.3.13](download.md) release includes the following changes:
  - (xmlsec-core, **not backward compatible**) Fixed several issues with Relationship transform handling.
    To restore the old (broken) behaviour, use `--relationship-legacy` flag (or set the
    `XMLSEC_DSIG_FLAGS_RELATIONSHIP_LEGACY` flag in the `xmlSecDSigCtx` struct in your application code).
  - (xmlsec-core, **not backward compatible**) Restricted the default enabled reference and transform URIs
    to empty and same document URIs only. Use  `--enabled-reference-uris`, `--enabled-retrieval-method-uris`,
  `--enabled-key-info-reference-uris`, etc. parameters for XMLSec command line tool if local or remote URIs
    usage is required (or set corresponding flag in the `xmlSecDSigCtx` and `xmlSecEncCtx` structs in your
    application code). The `any` value is now accepted by these options to enable all URI types.
  - (xmlsec-core, **not backward compatible**) Enforced restrictions on max depth when processing encrypted keys,
    key agreements, etc. Use the new `--max-encrypted-key-level` option to control the maximum depth level for
    these use cases. (default is 1).
  - (xmlsec-core, **not backward compatible**) Include files have been cleaned up to remove unnecessary includes,
    fix circular dependencies, etc.
  - (xmlsec-core, **not backward compatible**) Removed support for negative values in BN string conversion/parsing helpers;
    values are now treated as unsigned magnitudes.
  - (xmlsec-core, **not backward compatible**) Added hard cap (adjustable at build time) on maximum number of the
    PBKDF2 iterations (1000000 by default).
  - (xmlsec-openssl, xmlsec-nss, xmlsec-gnutls, xmlsec-mscng, xmlsec-mscrypto, xmlsec-gcrypt,
    **not backward compatible**) Reject zero-length CBC padding blocks in all CBC finalization paths.
  - (xmlsec-mscng) Added support for using both current user and local machine certificates store for verifying
    the certificates (new `xmlSecMSCngAppGetCurrentUserCertStoreName()` / `xmlSecMSCngAppGetLocalMachineCertStoreName()`
    APIs; `xmlSecMSCngAppGetCertStoreName` is now a deprecated alias).
  - (xmlsec-nss) Hardened CRL verification: CRLs without `thisUpdate` are rejected, `nextUpdate` is enforced
    when present, and the CRL issuer certificate is chain-verified with CA usage.
  - (xmlsec-mscrypto, **not backward compatible**) Enforced the use of '--crypto-config' command line
  option value when opening certificate stores.
  - (xmlsec-mscrypto, **not backward compatible**) Removed the fallback definitions for the old 32-bit
    MinGW.org toolchain; building the MSCrypto backend now requires the Windows SDK headers provided by
    the toolchain (e.g., MinGW-w64 or MSVC).
  - (xmlsec-build, **not backward compatible**) Added '-std=c23' compiler flag for building the library
    on compilers that support it or '-std=c99' otherwise (this flag was only enabled with --enable-pedantic builds
    in the past).
  - (xmlsec-build, **not backward compatible**) Added `--enable-hardening` option to `configure` script and
    `hardening` option to `configure.ps1` script to enable security hardening flags on GCC, Clang, and MSVC
    when the compiler version and the target architecture support it (default: `yes`).
  - (xmlsec-build) Deprecated the `--enable-secure-memset` option (memory cleansing is now always built in with
    the new `xmlSecMemCleanse()` function) and removed the test-only `--enable-skm` option; the fuzz targets in
    `apps/oss-fuzz/` are now built and run by `make check` / `nmake check` by default.
  - (xmlsec-windows) Added `apps` option to `configure.ps1` to control whether the command-line binaries in
    the `apps/` folder are built (default: `yes`).
  - Many other small fixes (see [commit log](https://github.com/lsh123/xmlsec/commits/xmlsec_1_3_13) for more details).

- **June 23, 2026**
  The [XML Security Library 1.3.12](download.md) release includes the following changes:
  - (xmlsec-openssl) Added experimental ML-KEM support.
  - (xmlsec-nss) Added SHA3 support.
  - (xmlsec-gnutls) Added RSA-OAEP (SHA-256/SHA-384/SHA-512) support.
  - (xmlsec-core) Added `--transform-max-depth` option to control maximum transforms execution depth
    (`0` disables the depth check).
  - Several other small fixes (see [more details](https://github.com/lsh123/xmlsec/commits/1.3.12)).

- **April 22, 2026**
  The [XML Security Library 1.3.11](download.md) release includes the following changes:
  - (xmlsec-openssl) Added support for OpenSSL 4.0.0.
  - (xmlsec-windows) The XMLSec build configuration script on Windows was converted to PowerShell; the JScript version is
    deprecated and will be removed in future versions.
  - (xmlsec-docs) The XMLSec API reference was converted to Doxygen / Pandoc (instead of Gtk-Doc).
  - (xmlsec-docs) The XMLSec API reference, tutorial, and examples had been updated to Markdown files and moved to
    [GitHub Wiki](https://github.com/lsh123/xmlsec/wiki).
  - Several other small fixes (see [more details](https://github.com/lsh123/xmlsec/commits/1.3.11)).

- **April 2, 2026**
  The [XML Security Library 1.3.10](download.md) release includes the following changes:
  - The minimum supported versions for dependencies are now: LibXML2 >= 2.9.13 (February 19, 2022),
    LibXSLT >= 1.1.35 (February 16, 2022), OpenSSL >= 3.0.13 (January 30, 2024), LibreSSL >= 3.9.0 (March 9, 2024),
    NSS >= 3.91 (June 26, 2023), NSPR >= 4.34.1 (June 26, 2023), GnuTLS >= 3.8.3 (January 1, 2024).
  - (xmlsec-core) Disabled all key value data for all key types by default (use `--enabled-key-data` flag to re-enable if needed).
  - (xmlsec-core) Added `--enable-asn1-signatures-hack` option to allow generation / verification of ASN1 signature values.
  - (xmlsec-core) Added `--verify-crls` option to verify CRLs when loading from command line.
  - (xmlsec-openssl) Added support for EdDSA signature algorithm; XDH (X25519 and X448) key agreement algorithms;
    HKDF key derivation algorithm; Camellia block cipher and key wrap algorithms; ChaCha20 and ChaCha20-Poly1305 encryption
    algorithms; and **experimental** ML-DSA and SLH-DSA-SHA2 signature algorithms.
  - (xmlsec-gnutls) Added support for EdDSA signature algorithms; ECDH and XDH (X25519 and X448) key agreement algorithms;
    ConcatKDF, PBKDF2, and HKDF key derivation algorithms; ChaCha20 and ChaCha20-Poly1305 encryption algorithms;
    SHA2-224 and SHA3-224 digest algorithms; and **experimental** support for ML-DSA signature algorithms.
  - (xmlsec-nss) Added support for EdDSA (Ed25519) signature algorithms; ECDH and XDH (X25519) key agreement algorithms;
    ConcatKDF and HKDF key derivation algorithms; ChaCha20-Poly1305 encryption algorithm; and Camellia block cipher and key wrap algorithms.
  - (xmlsec-mscng) Added support for DSA-SHA256 signature algorithm; XDH (X25519) and DH (X9.42 DHX) key agreement algorithms;
    HKDF key derivation algorithm; and SHA3 digest algorithms.
  - (xmlsec-mscng) Added support for loading CRLs from command line.
  - (xmlsec-test) Created scripts to generate keys, regenerated all keys with standard names, and updated tests accordingly.
  - Several other small fixes (see [more details](https://github.com/lsh123/xmlsec/commits/1.3.10)).

- **November 10, 2025**
  The [XML Security Library 1.3.9](download.md) release includes the following changes:
  - (xmlsec-openssl) Added pub/priv key type check for EC and DH keys; improved non-memory EVP keys detection.
  - (xmlsec-openssl) Fixed memory leak in X509 certs verification code.
  - (xmlsec-openssl) Added octet parser in X509 names.
  - (xmlsec-mscng) Added support for non-persistent PKCS12 keys.
  - (xmlsec-windows) Simplified Windows build and removed `with-dl` option for `configure.js`.
  - Several other small fixes (see [more details](https://github.com/lsh123/xmlsec/commits/1.3.9)).

- **October 15, 2025**
  The [XML Security Library 1.3.8](download.md) release includes the following changes:
  - (xmlsec-openssl) Deprecated support for OpenSSL 1.1.1 ([reached its End of Life in September, 2023](https://openssl-corporation.org/post/2023-09-11-eol-111/)).
  - (xmlsec-openssl) Added AWS-LC support.
  - (xmlsec-openssl, xmlsec-gnutls, xmlsec-mscng) Added support for longer than expected DSA and ECDSA signatures to support
    broken Java implementations.
  - (xmlsec command line tool) Added option `--add-id-attr` to add ID attributes by name to all nodes in the document.
  - (xmlsec-core) Added RSA MGF1 and digest template API.
  - (xmlsec-core) Added example of signing / verifying signature by ID attribute.
  - Several other small fixes (see [more details](https://github.com/lsh123/xmlsec/commits/1.3.8)).

- **June 16, 2025**
  The legacy [XML Security Library 1.2.42](download.md) release includes the following changes:
  - (xmlsec-openssl) Ensured that only certificates from XML file are returned after verification.
  - (xmlsec-core) Fixed includes to support latest LibXML2 / LibXSLT.
  - Several other small fixes (see [more details](https://github.com/lsh123/xmlsec/commits/xmlsec-1_2_x)).

- **February 11, 2025**
  The [XML Security Library 1.3.7](download.md) release includes the following changes:
  - (xmlsec-core) Added `XMLSEC_TRANSFORM_FLAGS_USER_SPECIFIED` flag to `xmlSecTransform` to differentiate transforms
    specified in the input XML file vs transforms automatically added by XML Security Library.
  - (xmlsec-core) Added signature result verification to the examples to demonstrate the need to ensure the correct
    data is actually signed.
  - (xmlsec-core) Disabled old crypto algorithms (MD5, RIPEMD160) and the old crypto engines (MSCrypto, GCrypt) by default
    (use `--enable-legacy-features` option to re-enable everything).
  - (xmlsec-openssl) Fixed excess padding in ECDSA signature generation.
  - (xmlsec-openssl) Fixed build warnings for BoringSSL / AWS-LC.
  - (xmlsec-nss) Fixed certificates search in NSS DB.
  - (xmlsec-openssl, xmlsec-gnutls, xmlsec-mscng) Added an option to skip timestamp checks for certificates and CRLs.
  - (xmlsec-windows) Disabled old crypto algorithms (MD5, RIPEMD160), made "mscng" the default crypto engine on Windows, and
    added support for "legacy-features" flag for `configure.js`.
  - Several other small fixes (see [more details](https://github.com/lsh123/xmlsec/commits/1.3.7)).

[News page](news.md)
