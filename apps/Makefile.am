NULL =

bin_PROGRAMS = xmlsec1
noinst_PROGRAMS = xmlsec_unit_tests xmlsec_fuzzer

XMLSEC_LIBS = $(top_builddir)/src/libxmlsec1.la

EXTRA_DIST = \
	oss-fuzz/README.md \
	oss-fuzz/config/xmlsec_fuzzer.options \
	oss-fuzz/config/xmlsec_dsig_verify_fuzzer.options \
	oss-fuzz/config/xmlsec_keyinfo_fuzzer.options \
	oss-fuzz/config/xmlsec_keyload_fuzzer.options \
	oss-fuzz/config/xmlsec_enc_fuzzer.options \
	oss-fuzz/config/xmlsec_relationship_fuzzer.options \
	oss-fuzz/config/xmlsec_keyvalue_fuzzer.options \
	oss-fuzz/config/xmlsec_keyvalue_fuzzer.dict \
	oss-fuzz/config/xmlsec_x509crl_fuzzer.options \
	oss-fuzz/config/xmlsec_x509crl_fuzzer.dict \
	$(wildcard oss-fuzz/*_seed_corpus.txt) \
	$(wildcard oss-fuzz/corpus/*/*) \
	$(NULL)


# check if we use dynamic loading for xmlsec-crypto or not
if XMLSEC_NO_APPS_CRYPTO_DYNAMIC_LOADING

CRYPTO_DEPS = \
	$(top_builddir)/src/@XMLSEC_DEFAULT_CRYPTO@/lib$(XMLSEC_CRYPTO_LIB).la \
	$(NULL)

CRYPTO_INCLUDES = \
	$(XMLSEC_CRYPTO_CFLAGS) \
	$(NULL)

CRYPTO_LD_FLAGS = \
	$(NULL)

CRYPTO_LD_ADD = \
	$(XMLSEC_CRYPTO_LIBS) \
	$(CRYPTO_DEPS) \
	$(NULL)

else

CRYPTO_DEPS = \
	$(NULL)

CRYPTO_INCLUDES = \
	$(NULL)

CRYPTO_LD_FLAGS = \
	$(NULL)

CRYPTO_LD_ADD = \
	$(CRYPTO_DEPS) \
	$(NULL)

endif

AM_CFLAGS = \
	-DPACKAGE=\"@PACKAGE@\" \
	-DXMLSEC_ALLOW_PRIVATE_HEADERS=1 \
	-I../include \
	-I$(top_srcdir)/include \
	$(XMLSEC_DEFINES) \
	$(XMLSEC_APP_DEFINES) \
	$(CRYPTO_INCLUDES) \
	$(LIBXSLT_CFLAGS) \
	$(LIBXML_CFLAGS) \
	$(LIBLTDL_CFLAGS) \
	$(NULL)

# xmlsec command line utility
xmlsec1_SOURCES = \
	xmlsec.c \
	crypto.h \
	crypto.c \
	cmdline.h \
	cmdline.c \
	$(NULL)


xmlsec1_LDFLAGS = \
	@XMLSEC_STATIC_BINARIES@ \
	@XMLSEC_EXTRA_LDFLAGS@ \
	@XMLSEC_APP_EXTRA_LDFLAGS@ \
	$(CRYPTO_LD_FLAGS) \
	$(NULL)

xmlsec1_LDADD = \
	$(LIBXSLT_LIBS) \
	$(LIBXML_LIBS) \
	$(CRYPTO_LD_ADD) \
	$(XMLSEC_LIBS) \
	$(LIBLTDL_LIBS) \
	$(NULL)

xmlsec1_DEPENDENCIES = \
	$(CRYPTO_DEPS) \
	$(XMLSEC_LIBS) \
	$(NULL)

# xmlsec unit tests
xmlsec_unit_tests_SOURCES = \
	unit_tests/base64_unit_tests.c \
	unit_tests/bn_unit_tests.c \
	unit_tests/buffer_unit_tests.c \
	unit_tests/cast_helpers_unit_tests.c \
	unit_tests/errors_unit_tests.c \
	unit_tests/keys_unit_tests.c \
	unit_tests/keysmngr_unit_tests.c \
	unit_tests/hashmap_unit_tests.c \
	unit_tests/hashset_unit_tests.c \
	unit_tests/list_unit_tests.c \
	unit_tests/nodeset_unit_tests.c \
	unit_tests/transform_helpers_unit_tests.c \
	unit_tests/transforms_unit_tests.c \
	unit_tests/x509_unit_tests.c \
	unit_tests/xmltree_unit_tests.c \
	unit_tests/templates_unit_tests.c \
	unit_tests/xmldsig_unit_tests.c \
	unit_tests/xmlenc_unit_tests.c \
	unit_tests/unit_tests.h \
	unit_tests/unit_tests.c \
	unit_tests/xmlsec_unit_tests.c \
	$(NULL)


# The unit tests intentionally exercise deprecated APIs, so do not apply
# the deprecation attribute when they are compiled.
xmlsec_unit_tests_CPPFLAGS = \
	-DXMLSEC_DEPRECATED= \
	-DXMLSEC_ALLOW_PRIVATE_HEADERS=1 \
	$(NULL)

xmlsec_unit_tests_LDFLAGS = \
	@XMLSEC_STATIC_BINARIES@ \
	@XMLSEC_EXTRA_LDFLAGS@ \
	@XMLSEC_APP_EXTRA_LDFLAGS@ \
	$(CRYPTO_LD_FLAGS) \
	$(NULL)

xmlsec_unit_tests_LDADD = \
	$(LIBXSLT_LIBS) \
	$(LIBXML_LIBS) \
	$(CRYPTO_LD_ADD) \
	$(XMLSEC_LIBS) \
	$(LIBLTDL_LIBS) \
	$(NULL)

xmlsec_unit_tests_DEPENDENCIES = \
	$(CRYPTO_DEPS) \
	$(XMLSEC_LIBS) \
	$(NULL)

OSS_FUZZ_CFLAGS = \
	-DXMLSEC_ALLOW_PRIVATE_HEADERS \
	$(NULL)

# xmlsec fuzzer (OSS-Fuzz harness — XML parsing surface, no crypto dependency)
xmlsec_fuzzer_SOURCES = \
	oss-fuzz/xmlsec_target.c \
	oss-fuzz/standalone_fuzz_runner.c \
	$(NULL)

xmlsec_fuzzer_CFLAGS = \
	-DPACKAGE=\"@PACKAGE@\" \
	$(OSS_FUZZ_CFLAGS) \
	-I../include \
	-I$(top_srcdir)/include \
	$(XMLSEC_DEFINES) \
	$(XMLSEC_CRYPTO_CFLAGS) \
	$(LIBXML_CFLAGS) \
	$(NULL)

xmlsec_fuzzer_LDFLAGS = \
	@XMLSEC_STATIC_BINARIES@ \
	@XMLSEC_EXTRA_LDFLAGS@ \
	@XMLSEC_APP_EXTRA_LDFLAGS@ \
	$(NULL)

xmlsec_fuzzer_LDADD = \
	$(LIBXML_LIBS) \
	$(XMLSEC_LIBS) \
	$(NULL)

xmlsec_fuzzer_DEPENDENCIES = \
	$(XMLSEC_LIBS) \
	$(NULL)

# xmlsec OPC Relationship Transform fuzzer
noinst_PROGRAMS += xmlsec_relationship_fuzzer

xmlsec_relationship_fuzzer_SOURCES = \
	oss-fuzz/xmlsec_relationship_target.c \
	oss-fuzz/standalone_fuzz_runner.c \
	$(NULL)

xmlsec_relationship_fuzzer_CFLAGS = \
	-DPACKAGE=\"@PACKAGE@\" \
	$(OSS_FUZZ_CFLAGS) \
	-I../include \
	-I$(top_srcdir)/include \
	$(XMLSEC_DEFINES) \
	$(LIBXML_CFLAGS) \
	$(NULL)

xmlsec_relationship_fuzzer_LDFLAGS = \
	@XMLSEC_STATIC_BINARIES@ \
	@XMLSEC_EXTRA_LDFLAGS@ \
	@XMLSEC_APP_EXTRA_LDFLAGS@ \
	$(NULL)

xmlsec_relationship_fuzzer_LDADD = \
	$(LIBXML_LIBS) \
	$(XMLSEC_LIBS) \
	$(NULL)

xmlsec_relationship_fuzzer_DEPENDENCIES = \
	$(XMLSEC_LIBS) \
	$(NULL)

# xmlsec DSig-verify fuzzer (OSS-Fuzz harness — OpenSSL only)
if !XMLSEC_NO_OPENSSL
noinst_PROGRAMS += xmlsec_dsig_verify_fuzzer

XMLSEC_OPENSSL_LIB = $(top_builddir)/src/openssl/libxmlsec1-openssl.la

xmlsec_dsig_verify_fuzzer_SOURCES = \
	oss-fuzz/xmlsec_dsig_verify_target.c \
	oss-fuzz/standalone_fuzz_runner.c \
	$(NULL)

xmlsec_dsig_verify_fuzzer_CFLAGS = \
	-DPACKAGE=\"@PACKAGE@\" \
	$(OSS_FUZZ_CFLAGS) \
	-I../include \
	-I$(top_srcdir)/include \
	$(XMLSEC_DEFINES) \
	$(XMLSEC_CRYPTO_CFLAGS) \
	$(CRYPTO_INCLUDES) \
	$(LIBXML_CFLAGS) \
	$(NULL)

xmlsec_dsig_verify_fuzzer_LDFLAGS = \
	@XMLSEC_STATIC_BINARIES@ \
	@XMLSEC_EXTRA_LDFLAGS@ \
	@XMLSEC_APP_EXTRA_LDFLAGS@ \
	$(NULL)

xmlsec_dsig_verify_fuzzer_LDADD = \
	$(LIBXML_LIBS) \
	$(OPENSSL_LIBS) \
	$(XMLSEC_OPENSSL_LIB) \
	$(XMLSEC_LIBS) \
	$(NULL)

xmlsec_dsig_verify_fuzzer_DEPENDENCIES = \
	$(XMLSEC_OPENSSL_LIB) \
	$(XMLSEC_LIBS) \
	$(NULL)

# xmlsec KeyInfo fuzzer (OSS-Fuzz harness — OpenSSL only)
noinst_PROGRAMS += xmlsec_keyinfo_fuzzer

xmlsec_keyinfo_fuzzer_SOURCES = \
	oss-fuzz/xmlsec_keyinfo_target.c \
	oss-fuzz/standalone_fuzz_runner.c \
	$(NULL)

xmlsec_keyinfo_fuzzer_CFLAGS = \
	-DPACKAGE=\"@PACKAGE@\" \
	$(OSS_FUZZ_CFLAGS) \
	-I../include \
	-I$(top_srcdir)/include \
	$(XMLSEC_DEFINES) \
	$(XMLSEC_CRYPTO_CFLAGS) \
	$(CRYPTO_INCLUDES) \
	$(LIBXML_CFLAGS) \
	$(NULL)

xmlsec_keyinfo_fuzzer_LDFLAGS = \
	@XMLSEC_STATIC_BINARIES@ \
	@XMLSEC_EXTRA_LDFLAGS@ \
	@XMLSEC_APP_EXTRA_LDFLAGS@ \
	$(NULL)

xmlsec_keyinfo_fuzzer_LDADD = \
	$(LIBXML_LIBS) \
	$(OPENSSL_LIBS) \
	$(XMLSEC_OPENSSL_LIB) \
	$(XMLSEC_LIBS) \
	$(NULL)

xmlsec_keyinfo_fuzzer_DEPENDENCIES = \
	$(XMLSEC_OPENSSL_LIB) \
	$(XMLSEC_LIBS) \
	$(NULL)

# xmlsec key loader fuzzer (OSS-Fuzz harness — OpenSSL only)
noinst_PROGRAMS += xmlsec_keyload_fuzzer

xmlsec_keyload_fuzzer_SOURCES = \
	oss-fuzz/xmlsec_keyload_target.c \
	oss-fuzz/standalone_fuzz_runner.c \
	$(NULL)

xmlsec_keyload_fuzzer_CFLAGS = \
	-DPACKAGE=\"@PACKAGE@\" \
	$(OSS_FUZZ_CFLAGS) \
	-I../include \
	-I$(top_srcdir)/include \
	$(XMLSEC_DEFINES) \
	$(XMLSEC_CRYPTO_CFLAGS) \
	$(CRYPTO_INCLUDES) \
	$(LIBXML_CFLAGS) \
	$(NULL)

xmlsec_keyload_fuzzer_LDFLAGS = \
	@XMLSEC_STATIC_BINARIES@ \
	@XMLSEC_EXTRA_LDFLAGS@ \
	@XMLSEC_APP_EXTRA_LDFLAGS@ \
	$(NULL)

xmlsec_keyload_fuzzer_LDADD = \
	$(LIBXML_LIBS) \
	$(OPENSSL_LIBS) \
	$(XMLSEC_OPENSSL_LIB) \
	$(XMLSEC_LIBS) \
	$(NULL)

xmlsec_keyload_fuzzer_DEPENDENCIES = \
	$(XMLSEC_OPENSSL_LIB) \
	$(XMLSEC_LIBS) \
	$(NULL)

# xmlsec XML Encryption fuzzer (OSS-Fuzz harness — OpenSSL only)
noinst_PROGRAMS += xmlsec_enc_fuzzer

xmlsec_enc_fuzzer_SOURCES = \
	oss-fuzz/xmlsec_enc_target.c \
	oss-fuzz/standalone_fuzz_runner.c \
	$(NULL)

xmlsec_enc_fuzzer_CFLAGS = \
	-DPACKAGE=\"@PACKAGE@\" \
	$(OSS_FUZZ_CFLAGS) \
	-I../include \
	-I$(top_srcdir)/include \
	$(XMLSEC_DEFINES) \
	$(XMLSEC_CRYPTO_CFLAGS) \
	$(CRYPTO_INCLUDES) \
	$(LIBXML_CFLAGS) \
	$(NULL)

xmlsec_enc_fuzzer_LDFLAGS = \
	@XMLSEC_STATIC_BINARIES@ \
	@XMLSEC_EXTRA_LDFLAGS@ \
	@XMLSEC_APP_EXTRA_LDFLAGS@ \
	$(NULL)

xmlsec_enc_fuzzer_LDADD = \
	$(LIBXML_LIBS) \
	$(OPENSSL_LIBS) \
	$(XMLSEC_OPENSSL_LIB) \
	$(XMLSEC_LIBS) \
	$(NULL)

xmlsec_enc_fuzzer_DEPENDENCIES = \
	$(XMLSEC_OPENSSL_LIB) \
	$(XMLSEC_LIBS) \
	$(NULL)

# xmlsec KeyValue fuzzer (OSS-Fuzz harness — OpenSSL only)
noinst_PROGRAMS += xmlsec_keyvalue_fuzzer

xmlsec_keyvalue_fuzzer_SOURCES = \
	oss-fuzz/xmlsec_keyvalue_target.c \
	oss-fuzz/standalone_fuzz_runner.c \
	$(NULL)

xmlsec_keyvalue_fuzzer_CFLAGS = \
	-DPACKAGE=\"@PACKAGE@\" \
	$(OSS_FUZZ_CFLAGS) \
	-I../include \
	-I$(top_srcdir)/include \
	$(XMLSEC_DEFINES) \
	$(XMLSEC_CRYPTO_CFLAGS) \
	$(CRYPTO_INCLUDES) \
	$(LIBXML_CFLAGS) \
	$(NULL)

xmlsec_keyvalue_fuzzer_LDFLAGS = \
	@XMLSEC_STATIC_BINARIES@ \
	@XMLSEC_EXTRA_LDFLAGS@ \
	@XMLSEC_APP_EXTRA_LDFLAGS@ \
	$(NULL)

xmlsec_keyvalue_fuzzer_LDADD = \
	$(LIBXML_LIBS) \
	$(OPENSSL_LIBS) \
	$(XMLSEC_OPENSSL_LIB) \
	$(XMLSEC_LIBS) \
	$(NULL)

xmlsec_keyvalue_fuzzer_DEPENDENCIES = \
	$(XMLSEC_OPENSSL_LIB) \
	$(XMLSEC_LIBS) \
	$(NULL)

# xmlsec X509 CRL fuzzer (OSS-Fuzz harness — OpenSSL only)
noinst_PROGRAMS += xmlsec_x509crl_fuzzer

xmlsec_x509crl_fuzzer_SOURCES = \
	oss-fuzz/xmlsec_x509crl_target.c \
	oss-fuzz/standalone_fuzz_runner.c \
	$(NULL)

xmlsec_x509crl_fuzzer_CFLAGS = \
	-DPACKAGE=\"@PACKAGE@\" \
	$(OSS_FUZZ_CFLAGS) \
	-I../include \
	-I$(top_srcdir)/include \
	$(XMLSEC_DEFINES) \
	$(XMLSEC_CRYPTO_CFLAGS) \
	$(CRYPTO_INCLUDES) \
	$(LIBXML_CFLAGS) \
	$(NULL)

xmlsec_x509crl_fuzzer_LDFLAGS = \
	@XMLSEC_STATIC_BINARIES@ \
	@XMLSEC_EXTRA_LDFLAGS@ \
	@XMLSEC_APP_EXTRA_LDFLAGS@ \
	$(NULL)

xmlsec_x509crl_fuzzer_LDADD = \
	$(LIBXML_LIBS) \
	$(OPENSSL_LIBS) \
	$(XMLSEC_OPENSSL_LIB) \
	$(XMLSEC_LIBS) \
	$(NULL)

xmlsec_x509crl_fuzzer_DEPENDENCIES = \
	$(XMLSEC_OPENSSL_LIB) \
	$(XMLSEC_LIBS) \
	$(NULL)

endif # !XMLSEC_NO_OPENSSL
