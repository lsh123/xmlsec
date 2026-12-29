NULL =

SUBDIRS = . $(XMLSEC_CRYPTO_LIST)

AM_CFLAGS = \
	-DPACKAGE=\"@PACKAGE@\" \
	-DXMLSEC_DEFAULT_CRYPTO=\"@XMLSEC_DEFAULT_CRYPTO@\" \
	-I../include \
	-I$(top_srcdir)/include \
	$(XMLSEC_DEFINES) \
	$(LIBLTDL_CFLAGS) \
	$(LIBXSLT_CFLAGS) \
	$(LIBXML_CFLAGS) \
	$(NULL)

EXTRA_DIST = \
	cast_helpers.h \
	errors_helpers.h \
	io_helpers.h \
	keysdata_helpers.h \
	transform_helpers.h \
	x509_helpers.h \
	globals.h \
	kw_helpers.h \
	xmlenc_helpers.h \
	xslt_helpers.h \
	$(XMLSEC_CRYPTO_DISABLED_LIST) \
	$(NULL)

lib_LTLIBRARIES = \
	libxmlsec1.la \
	$(NULL)

libxmlsec1_la_SOURCES = \
	app.c \
	base64.c \
	bn.c \
	buffer.c \
	c14n.c \
	dl.c \
	enveloped.c \
	errors.c \
	hash_map.c \
	hash_set.c \
	io.c \
	keyinfo.c \
	keys.c \
	keysdata.c \
	keysdata_helpers.c \
	keysdatastore.c \
	keysmngr.c \
	kw_helpers.c \
	list.c \
	membuf.c \
	nodeset.c \
	parser.c \
	relationship.c \
	strings.c \
	templates.c \
	transform_helpers.c \
	transforms.c \
	transforms_ctx.c \
	xmldsig.c \
	xmlenc.c \
	xmlsec.c \
	xmltree.c \
	xpath.c \
	xslt.c \
	x509_helpers.c \
	$(NULL)

libxmlsec1_la_LIBADD = \
	$(LIBXSLT_LIBS) \
	$(LIBXML_LIBS) \
	$(LIBLTDL_LIBS) \
	$(NULL)

libxmlsec1_la_LDFLAGS = \
	@XMLSEC_EXTRA_LDFLAGS@ \
	-version-info @XMLSEC_VERSION_INFO@ \
	$(NULL)
