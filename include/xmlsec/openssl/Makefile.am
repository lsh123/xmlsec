NULL =

SUBDIRS = private

xmlsecopensslincdir = $(includedir)/xmlsec1/xmlsec/openssl

xmlsecopensslinc_HEADERS = \
	app.h \
	crypto.h \
	keysstore.h \
	symbols.h \
	x509.h \
	$(NULL)

install-exec-hook:
	$(mkinstalldirs) $(DESTDIR)$(xmlsecopensslincdir)
