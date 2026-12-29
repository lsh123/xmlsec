# Security Policy

## Supported Versions

The XMLSec library will provide security updates / fixes for the released versions for 2 years since
[the day of the release](https://www.aleksey.com/xmlsec/news.html). After 2 years, the support MIGHT
be provided on a case-by-case basis. Starting from 1.4.0 release, all subminor releases (e.g. 1.4.x)
WILL have backward compatible API / ABI for all functions and macros declared in the *public* headers.
The functions, structures, and macros declared in the *private* headers (e.g. `xmlsec/private/*.h`)
MIGHT be changed or removed at any time.

The XMLSec library will support dependency libraries for up to 2 years or until the library version is
supported by its developers.

### 1.4.x (master)

| Component/Version | Version   | Release date       | Full Support           | Security Support       |
| ------------------|-----------| -------------------|------------------------|------------------------|
| xmlsec-core       | >= 1.4.0  | TBD                | Yes :white_check_mark: | Yes :white_check_mark: |
| xmlsec-openssl    | >= 1.4.0  | TBD                | Yes :white_check_mark: | Yes :white_check_mark: |
| xmlsec-nss        | >= 1.4.0  | TBD                | Yes :white_check_mark: | Yes :white_check_mark: |
| xmlsec-gnutls     | >= 1.4.0  | TBD                | Yes :white_check_mark: | Yes :white_check_mark: |
| xmlsec-mscng      | >= 1.4.0  | TBD                | Yes :white_check_mark: | Yes :white_check_mark: |
| xmlsec-gcrypt     | >= 1.4.0  | TBD                | No :x:                 | No :x:                 |
| xmlsec-mscrypto   | >= 1.4.0  | TBD                | No :x:                 | No :x:                 |

### 1.3.x (xmlsec_1_3_x branch, maintenance mode from December 2026)

| Component/Version | Version   | Release date       | Full Support           | Security Support       |
| ------------------|-----------| -------------------|------------------------|------------------------|
| xmlsec-core       | 1.3.14    | December 29, 2026  | No :x:                 | Yes :white_check_mark: |
| xmlsec-openssl    | 1.3.14    | December 29, 2026  | No :x:                 | Yes :white_check_mark: |
| xmlsec-nss        | 1.3.14    | December 29, 2026  | No :x:                 | Yes :white_check_mark: |
| xmlsec-gnutls     | 1.3.14    | December 29, 2026  | No :x:                 | Yes :white_check_mark: |
| xmlsec-mscng      | 1.3.14    | December 29, 2026  | No :x:                 | Yes :white_check_mark: |
| xmlsec-gcrypt     | 1.3.14    | December 29, 2026  | No :x:                 | No :x:                 |
| xmlsec-mscrypto   | 1.3.14    | December 29, 2026  | No :x:                 | No :x:                 |

### 1.2.x (xmlsec_1_2_x branch, End-Of-Life from January 2027)

| Component/Version | Version   | Release date       | Full Support           | Security Support       |
| ------------------|-----------| -------------------|------------------------|------------------------|
| all               | 1.2.43    | October 26, 2026   | No :x:                 | No :x:                 |

## Reporting a Vulnerability

Please use [GitHub private vulnerability reporting tool](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
to report any security issues or vulnerabilities.
