# XMLSec Library: XMLSEC-OPENSSL

## What version of OpenSSL?
OpenSSL 3.5.0 is the minimum supported version.

Also AWS-LC (>= FIPS-2.0.17), LibreSSL (>= 4.0.0), and BoringSSL (>= 0.20241209.0)
should work but those libraries have less stable API/ABI and are not tested
as frequently as OpenSSL.

## Keys manager
OpenSSL does not have a keys or certificates storage implementation. The
default xmlsec-openssl key manager uses XMLSEC Simple Keys Store based on
a plain keys list. Trusted certificates are stored in the `X509_STORE`
object and untrusted certificates are stored in `STACK_OF(X509)` structures.
