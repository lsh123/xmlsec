NULL =

SUBDIRS = private

xmlsecmscngincdir = $(includedir)/xmlsec1/xmlsec/mscng

xmlsecmscnginc_HEADERS = \
	app.h \
	certkeys.h \
	crypto.h \
	keysstore.h \
	symbols.h \
	x509.h \
	$(NULL)

install-exec-hook:
	$(mkinstalldirs) $(DESTDIR)$(xmlsecmscngincdir)
