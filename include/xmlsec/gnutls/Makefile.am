NULL =

SUBDIRS = private

xmlsecgnutlsincdir = $(includedir)/xmlsec1/xmlsec/gnutls

xmlsecgnutlsinc_HEADERS = \
	app.h \
	crypto.h \
	keysstore.h \
	symbols.h \
	x509.h \
	$(NULL)

install-exec-hook:
	$(mkinstalldirs) $(DESTDIR)$(xmlsecgnutlsincdir)
