NULL =

SUBDIRS = private

xmlsecnssincdir = $(includedir)/xmlsec1/xmlsec/nss

xmlsecnssinc_HEADERS = \
	app.h \
	crypto.h \
	keysstore.h \
	pkikeys.h \
	symbols.h \
	x509.h \
	$(NULL)

install-exec-hook:
	$(mkinstalldirs) $(DESTDIR)$(xmlsecnssincdir)
